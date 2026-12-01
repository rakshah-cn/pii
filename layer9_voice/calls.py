"""Calls: one phone call = one borrower case in the demo console, driven turn by turn through the REAL pipeline (layers 1-7).

   speech --(speech-to-text vendor: sees RAW speech)--> text --> server._message --> detect -> mask -> audit -> LLM (masked text only) --> bot line --> speech
   end of call: masked transcript --> gateway (same masking + audit) --> LLM --> disposition (strictly parsed)

`srv` is the running demo server module (layer8_demo.server), passed in so this file never imports it and tests can hand in a fake. Nothing here edits the server."""
import base64
import concurrent.futures
import io
import json
import os
import re
import threading
import time
import uuid
import wave

from layer9_voice import borrowers as borrowerlib, bot, config, disposition
from layer9_voice.sarvam import SarvamError, lang_code

HERE = os.path.dirname(os.path.abspath(__file__))
PURPOSE = "collections"


class CallError(Exception):
    def __init__(self, reason, status=400):
        super().__init__(reason)
        self.reason, self.status = reason, status


def load_borrowers(path=None):
    """The list of people (see borrowers.py: borrowers.local.json wins over borrowers.example.json)."""
    if path is None:
        return borrowerlib.load()
    with open(path, encoding="utf-8") as f:
        rows = json.load(f)
    ids = [r["id"] for r in rows]
    if len(set(ids)) != len(ids):
        raise CallError("duplicate_borrower_id", 500)
    return rows


def split_sentences(text, min_len=18, max_parts=4):
    """A reply cut into speakable sentences (so they can be turned into speech in parallel). Short fragments (an 'Rs.' abbreviation, 'Thank you.') join the next one."""
    raw = [p.strip() for p in re.split(r"(?<=[.!?\u0964])\s+", text.strip()) if p.strip()]
    parts = []
    for p in raw:
        if parts and (len(parts[-1]) < min_len or re.search(r"\bRs\.$", parts[-1], re.I)):       # a short fragment or an 'Rs.' abbreviation joins what follows
            parts[-1] += " " + p
        else:
            parts.append(p)
    if len(parts) > 1 and len(parts[-1]) < min_len:
        last = parts.pop()                                       # pop FIRST: 'parts[-2] += parts.pop()' shrinks the list before it stores (crashed on exactly two parts)
        parts[-1] += " " + last
    while len(parts) > max_parts:
        last = parts.pop()
        parts[-1] += " " + last
    return parts


def hedged(fn, delay=2.5):
    """Run fn(); if it has not finished after `delay` seconds (or it failed) start one identical second attempt and use whichever succeeds first. Cuts a random slow tail
    (Sarvam text-to-speech was seen at 1.1 s, 6.7 s and 7.6 s for similar lines). The second attempt is only paid for when the first is slow."""
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=2)
    futs = [ex.submit(fn)]
    try:
        done, _ = concurrent.futures.wait(futs, timeout=delay)
        if not done or futs[0].exception() is not None:
            futs.append(ex.submit(fn))
        for f in concurrent.futures.as_completed(futs):
            if f.exception() is None:
                return f.result()
        raise futs[-1].exception()
    finally:
        ex.shutdown(wait=False)


def join_wavs(wavs):
    """Several WAV files with the same format -> one WAV (raises ValueError if the formats differ)."""
    params, frames = None, []
    for w in wavs:
        with wave.open(io.BytesIO(w), "rb") as r:
            p = (r.getnchannels(), r.getsampwidth(), r.getframerate())
            if params not in (None, p):
                raise ValueError("wav_formats_differ")
            params = p
            frames.append(r.readframes(r.getnframes()))
    out = io.BytesIO()
    with wave.open(out, "wb") as o:
        o.setnchannels(params[0])
        o.setsampwidth(params[1])
        o.setframerate(params[2])
        o.writeframes(b"".join(frames))
    return out.getvalue()


def mask_phone(p):
    d = "".join(ch for ch in str(p or "") if ch.isdigit())
    return ("•" * max(0, len(d) - 4)) + d[-4:] if d else ""


class Call:
    def __init__(self, borrower, sid, language, system, channel="voice"):
        self.id = "call-" + uuid.uuid4().hex[:8]
        self.borrower_id, self.sid, self.language, self.system, self.channel = borrower["id"], sid, language, system, channel
        self.llm_history = []                                    # MASKED messages only (see bot.CallLLM)
        self.turns = []                                          # [{"speaker", "masked"}]: what is shown and kept after the call
        self.raw_turns = []                                      # [{"speaker", "text"}]: RAW, held only until the call ends so the gateway can mask the whole transcript in one pass; then wiped
        self.n = 0
        self.status = "active"
        self.disposition = None
        self.disposition_error = None
        self.last_llm_error = None                               # the safe reason the last model call failed (status/code), for the screen
        self.started = time.time()
        self.ended = None
        self.last_activity = self.started                        # the last moment the CUSTOMER did something (spoke, typed): the idle clock runs from here
        self.nudged = False                                      # the "are you still there?" line was sent for this silence
        self.end_reason = None                                   # None (the customer finished) | "no_response" | "operator"


class CallManager:
    def __init__(self, srv, chat=None, stt=None, tts=None, borrowers=None):
        """chat = bot.make_chat(...) result; stt/tts = a SarvamClient (or any object with transcribe / synthesize)."""
        self.srv, self.chat, self.stt, self.tts = srv, chat, stt, tts
        self._borrowers = borrowers
        self.calls = {}
        self._lock = threading.Lock()
        self.tts_hedge = None                                    # None: use limits.tts_hedge_seconds from the config (a number here overrides, for tests)
        self.hedges = 0                                          # how many times that happened (for the numbers)
        self._fixed_audio = {}                                   # (text, language code, sample rate, tts model, tts speaker) -> audio, ONLY for the bot's fixed lines (no customer data in them)

    def forget_session(self, s):
        """The case `s` was erased: no call of it may keep raw speech or the model's memory of it. A call still in progress is ended WITHOUT a disposition (there is nothing left to judge it
        from, and the borrower's data is gone). Before (1 Dec audit) the raw turns stayed until the idle reaper closed the call, about 90 s later."""
        for call in list(self.calls.values()):
            if call.sid != s.sid:
                continue
            call.raw_turns, call.llm_history = [], []
            call.turns = [{"speaker": t.get("speaker"), "masked": ""} for t in call.turns]
            if call.status in ("active", "ending"):
                call.status, call.ended, call.end_reason = "ended", time.time(), "borrower_erased"
                call.disposition_error = "borrower_erased"

    def _remember_bot(self, call, text):
        """Tell the gateway what the bot just said, so Layer 1 reads it as the PREVIOUS turn of the customer's next message (a bare name is only recognised after the question that asked for it).
        The bot's line is placeholder-free by construction. Never breaks a call."""
        try:
            s = self.srv.WS["ws"].borrowers.get(call.sid)
            if s is not None and text:
                s.gw.remember_turn(s.CID, "Agent", text, borrower_id=s.B)
        except Exception:                                                  # noqa: BLE001  a convenience, not a requirement
            pass

    # ---- the list of people ------------------------------------------------------------------------------------
    def borrowers(self):
        return self._borrowers if self._borrowers is not None else load_borrowers()

    def public_borrowers(self):
        return [{"id": b["id"], "name": b["name"], "phone": mask_phone(b.get("phone")), "language": b.get("language", "English"), "product": b.get("product"),
                 "outstanding": b.get("outstanding"), "dpd": b.get("dpd")} for b in self.borrowers()]

    def get(self, call_id):
        c = self.calls.get(call_id)
        if c is None:
            raise CallError("no_such_call", 404)
        return c

    def _session(self, call):
        s = self.srv.WS["ws"].borrowers.get(call.sid)
        if s is None:
            raise CallError("case_not_found", 404)
        return s

    # ---- start ---------------------------------------------------------------------------------------------------
    def start(self, borrower_id, channel="voice"):
        if channel not in ("voice", "chat"):
            raise CallError("unknown_channel", 400)
        b = next((x for x in self.borrowers() if x["id"] == borrower_id), None)
        if b is None:
            raise CallError("unknown_borrower", 404)
        language = b.get("language", "English")
        profile = {"product": bot.safe_product(b.get("product", "Personal loan"), name=b.get("name")), "loan_ref": "••" + str(b.get("loan_last4", "0000"))[-4:], "dpd": b.get("dpd", 0),
                   "outstanding": b.get("outstanding", 0), "language": language, "channel": "Chat" if channel == "chat" else "Voice call", "assignee": "Chat bot" if channel == "chat" else "Voice bot"}
        with self.srv.LOCK:
            s = self.srv.WS["ws"].add(b["name"], profile)
            call = Call(b, s.sid, language, bot.bot_system(profile, channel), channel)
            call.turns.append({"speaker": "Agent", "masked": bot.greeting(language, channel)})
            call.raw_turns.append({"speaker": "Agent", "text": bot.greeting(language, channel)})
            self.calls[call.id] = call
            s.audit.append({"event": "VOICE_CALL_STARTED", "call_id": call.id, "borrower_hash": s.audit.hash_borrower(s.B), "language": lang_code(language), "channel": channel, "model": getattr(self.chat, "provider", "unknown")})
        self._remember_bot(call, bot.greeting(language, channel))
        return {"call_id": call.id, "case_sid": s.sid, "case": s.case, "language": lang_code(language), "channel": channel, "greeting": bot.greeting(language, channel)}

    # ---- one customer utterance ----------------------------------------------------------------------------------
    def turn(self, call_id, text):
        call = self.get(call_id)
        if call.status != "active":
            raise CallError("call_already_ended", 409)
        text = (text or "").strip()
        if not text:
            raise CallError("empty_utterance", 400)
        s = self._session(call)
        t0 = time.perf_counter()
        call.last_activity, call.nudged = time.time(), False
        with self.srv.LOCK, bot.active(call, "bot"):
            res = self.srv._message(s, self.srv.Msg(text=text, speaker="Customer", purpose=PURPOSE))
        call.n += 1
        ok = res.get("status") in ("ok", "degraded")
        l3 = res.get("l3", {})
        out = {"turn": res["turn"], "status": res.get("status"), "reason": res.get("reason"), "pipeline_ms": round((time.perf_counter() - t0) * 1000, 1),
               "found": [{"label": sp["label"], "token": sp.get("token"), "uncertain": sp.get("uncertain")} for sp in res["l1"]["spans"]],     # labels only, never the values
               "customer_masked": l3.get("llm_saw"), "bot_masked": l3.get("reply_logged"), "gateway_ms": l3.get("ms"), "pre_llm_ms": l3.get("pre_llm_ms")}
        closing = bot.customer_closing(text)
        if ok and l3.get("llm_saw"):
            say = bot.speakable(l3.get("reply_logged"), call.language)
            if bot.is_goodbye(say) and not closing:                # the model said goodbye but the customer has not ended it: the conversation goes on
                say = bot.drop_closing(say, call.language)
                if call.llm_history and call.llm_history[-1]["role"] == "assistant":
                    call.llm_history[-1]["content"] = say           # and the model must not see its own goodbye in its memory
                out["closing_removed"] = True
                out["bot_masked"] = bot.drop_closing(l3.get("reply_logged"), call.language)
            out["bot_say"] = say
            call.turns.append({"speaker": "Customer", "masked": l3["llm_saw"]})
            call.raw_turns.append({"speaker": "Customer", "text": text})
            if l3.get("reply_logged"):
                call.turns.append({"speaker": "Agent", "masked": l3["reply_logged"] if not out.get("closing_removed") else say})
                call.raw_turns.append({"speaker": "Agent", "text": say})        # what the customer actually heard: placeholder-free by construction
        else:
            out["bot_say"] = bot.repeat_line(call.language)                # blocked or failed: the bot asks again, and says nothing about why
        self._remember_bot(call, out.get("bot_say"))                       # what the customer actually heard
        out["goodbye"] = bool(ok and closing and bot.is_goodbye(out["bot_say"]))        # the CUSTOMER ended it and the bot closed: the screen may now generate the disposition
        call.last_activity = time.time()
        return out

    # ---- audio path ----------------------------------------------------------------------------------------------
    def _synth(self, text, language, sample_rate):
        """One line -> WAV bytes. Fixed lines are cached. A long reply is spoken as sentences IN PARALLEL (speech time grows with text length, measured 0.4 s for 4 words vs 1.7 s for 25),
        then joined; if that fails in any way the whole text is sent in one call."""
        kw = {"sample_rate": sample_rate} if sample_rate else {}

        def one(x):
            calls_made = []

            def attempt():
                calls_made.append(1)
                return self.tts.synthesize(x, language, **kw)
            out = hedged(attempt, self.tts_hedge if self.tts_hedge is not None else config.limits()["tts_hedge_seconds"])
            if len(calls_made) > 1:
                self.hedges += 1
            return out
        cm = config.get()["models"]
        key = (text, lang_code(language), sample_rate, cm["tts_model"], cm["tts_speaker"])          # the voice is part of the key: after a change in Settings a fixed line is spoken again (1 Dec audit)
        if key in self._fixed_audio:
            return self._fixed_audio[key]
        parts = split_sentences(text)
        if len(parts) > 1 and len(text) > 60:
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(parts)) as ex:
                    audio = join_wavs(list(ex.map(one, parts)))
            except (SarvamError, ValueError, wave.Error, EOFError):
                audio = one(text)
        else:
            audio = one(text)
        if text in bot.fixed_lines():
            self._fixed_audio[key] = audio
        return audio

    def warm(self, sample_rates=(None, 8000)):
        """Speak the fixed lines once per language/rate so the first call does not wait for them. Best effort; never raises."""
        if self.tts is None:
            return 0
        n = 0
        for lang in {b.get("language", "English") for b in self.borrowers()}:
            for line in (bot.greeting(lang), bot.repeat_line(lang), bot.goodbye_line(lang)):
                for rate in sample_rates:
                    try:
                        self._synth(line, lang, rate)
                        n += 1
                    except Exception:                                # noqa: BLE001
                        pass
        return n

    def speak(self, text, call, sample_rate=None):
        """-> (audio_b64 | None, error | None, ms). A text-to-speech failure never stops the call: the text is still returned. sample_rate=8000 for a phone line."""
        if self.tts is None:
            return None, "tts_not_configured", 0
        t = time.perf_counter()
        try:
            audio = self._synth(text, call.language, sample_rate)
        except SarvamError as e:
            return None, str(e), round((time.perf_counter() - t) * 1000, 1)
        return base64.b64encode(audio).decode(), None, round((time.perf_counter() - t) * 1000, 1)

    def turn_from_audio(self, call_id, audio, filename="audio.wav", content_type="audio/wav", sample_rate=None):
        call = self.get(call_id)
        if self.stt is None:
            raise CallError("stt_not_configured", 503)
        t = time.perf_counter()
        try:
            heard = self.stt.transcribe(audio, language=call.language, filename=filename, content_type=content_type)
        except SarvamError as e:
            raise CallError(f"speech_to_text_failed:{e}", 502) from None
        stt_ms = round((time.perf_counter() - t) * 1000, 1)
        if not heard["transcript"]:
            self._remember_bot(call, bot.repeat_line(call.language))
            return {"heard": "", "status": "no_speech", "bot_say": bot.repeat_line(call.language), "stt_ms": stt_ms}
        out = self.turn(call_id, heard["transcript"])
        out.update(heard=heard["transcript"], stt_ms=stt_ms, detected_language=heard.get("language_code"))
        out["bot_audio_b64"], out["tts_error"], out["tts_ms"] = self.speak(out["bot_say"], call, sample_rate)
        return out

    # ---- end -----------------------------------------------------------------------------------------------------
    def nudge(self, call_id):
        """The customer has been silent for a while: the bot asks "are you still there?" ONCE per silence. It does not count as customer activity."""
        call = self.get(call_id)
        if call.status != "active":
            raise CallError("call_already_ended", 409)
        if call.nudged:
            return {"sent": False}
        text = bot.nudge_line(call.language)
        call.nudged = True
        call.turns.append({"speaker": "Agent", "masked": text})
        call.raw_turns.append({"speaker": "Agent", "text": text})
        self._remember_bot(call, text)
        return {"sent": True, "bot_say": text}

    def reap_idle(self, now=None):
        """Close conversations nobody is watching any more (a closed browser tab): idle for idle_end_seconds + a grace period. Returns the call ids closed."""
        lim = config.limits()
        cutoff = lim["idle_end_seconds"] + lim["idle_reaper_grace_seconds"]
        now = now if now is not None else time.time()
        closed = []
        for call in list(self.calls.values()):
            if call.status == "active" and now - call.last_activity > cutoff:
                try:
                    self.end(call.id, "no_response")
                    closed.append(call.id)
                except CallError:
                    pass
        return closed

    def end(self, call_id, reason=None):
        """The conversation is over (the customer ended it, or `reason`='no_response': silent for over a minute, or 'operator'): produce the disposition from the WHOLE conversation.
        The call is CLAIMED atomically ('ending'): a second end() (the idle reaper plus a click, two clicks) gets 409 instead of a second model call, a second audit record and a second stored
        record (1 Dec audit). If ending fails part-way the call goes back to 'active' so it can be ended again."""
        call = self.get(call_id)
        with self._lock:
            if call.status != "active":
                raise CallError("call_already_ended", 409)
            if reason not in (None, "no_response", "operator"):
                raise CallError("unknown_reason", 400)
            call.status = "ending"
        try:
            return self._end(call, reason)
        except BaseException:
            if call.status == "ending":
                call.status = "active"
            raise

    def _end(self, call, reason):
        call.end_reason = reason
        s = self._session(call)
        spoke = any(t["speaker"] == "Customer" for t in call.raw_turns)
        if reason == "no_response" and spoke:
            call.raw_turns.append({"speaker": "System", "text": f"The customer stopped responding for over {bot.duration_words(config.limits()['idle_end_seconds'])} and the conversation was closed."})
        text, trimmed = disposition.build_transcript(call.raw_turns, key="text")       # RAW: the gateway masks it (and a model never sees this text)
        status = {"turns": call.n, "transcript_trimmed": trimmed, "transcript_chars": len(text), "end_reason": reason}

        def run_llm(t):
            with self.srv.LOCK, bot.active(call, "disposition"):
                out = s.gw.handle(s.CID, "Agent", t, audience="internal", borrower_id=s.B, purpose=PURPOSE, internal=True)       # same masking + audit as every other message
            if out.get("status") != "ok":
                raise disposition.DispositionError(f"gateway_{out.get('status')}:{str(out.get('reason'))[:60]}" + (f" [{call.last_llm_error}]" if call.last_llm_error else ""))
            return out["reply_masked"]                                                # tokenised, never rehydrated

        try:
            if not spoke and call.n > 0:                                              # the customer DID speak, but every turn was blocked / failed (a model outage ...): nothing to judge, and NOT 'silence'
                raise disposition.DispositionError("customer_turns_not_processed")
            if not spoke:                                                             # the customer never said anything: decided without a model call
                call.disposition = dict(disposition.NO_RESPONSE)
            else:
                call.disposition = disposition.generate(text, run_llm)
            event = {"disposition": call.disposition["disposition"], "will_pay": call.disposition["will_pay"]}
        except disposition.DispositionError as e:
            call.disposition_error = str(e)
            event = {"disposition": None, "error": str(e)[:120]}
        finally:
            call.raw_turns = []                                                       # the raw transcript does not outlive the call (success or not)
            text = ""
        call.status, call.ended = "ended", time.time()
        with self.srv.LOCK:
            s.audit.append({"event": "VOICE_CALL_ENDED", "call_id": call.id, "borrower_hash": s.audit.hash_borrower(s.B), "turns": call.n, "end_reason": reason or "customer", **event})
            self._record(call, s)
        return {"call_id": call.id, "disposition": call.disposition, "error": call.disposition_error, **status}

    def _record(self, call, s):
        """PostgreSQL mode: the finished call's outcome is stored like any other copy of the borrower's data: through the consent guard, registered in lineage, in the 'calls' store, so an
        erasure finds and deletes it. The record holds the outcome and the disposition (written from the MASKED transcript), no borrower id and no raw turns. A failure never breaks ending a call
        (the consent guard has already put the reason in the audit chain)."""
        record = getattr(self.srv.WS["ws"], "record_call", None)
        if record is None:
            return
        d = call.disposition or {}
        text = json.dumps({k: d.get(k) for k in ("disposition", "will_pay", "promised_amount", "promised_date", "reason", "evidence")}, ensure_ascii=False) if d else (call.disposition_error or "")
        try:
            record(s, call.id, text, {"channel": call.channel, "language": call.language, "status": call.status, "end_reason": call.end_reason, "turns": call.n,
                                      "started": call.started, "ended": call.ended, "disposition_error": call.disposition_error})
        except Exception:                                                              # noqa: BLE001
            pass

    def state(self, call_id):
        c = self.get(call_id)
        return {"call_id": c.id, "case_sid": c.sid, "status": c.status, "turns": c.n, "disposition": c.disposition, "error": c.disposition_error,
                "idle_seconds": round(time.time() - c.last_activity, 1) if c.status == "active" else None, "end_reason": c.end_reason,
                "transcript_masked": [dict(t) for t in c.turns]}
