"""Regression tests for defects found by the INDEPENDENT review of the gateway (a fresh reviewer, read-only, reproduced each one). Every test names the finding and fails on the code as it was
when reviewed.   Run from the project root:   python -m layer3_gateway.test_review_findings"""
import os
os.environ.setdefault("VAULT_ALLOW_EPHEMERAL", "1")      # throw-away vaults on purpose (test_gateway_spec checks the refusal)
import json
import re
import sys
import threading
import time
import traceback

from layer2_vault.compat import _ERASURE
from layer2_vault.schemas.vault_schemas import EraseRequest
from layer3_gateway import audit as au
from layer3_gateway import memcheck
from layer3_gateway import llm as llmmod
from layer3_gateway.context import Ctx
from layer3_gateway.events import MemorySink
from layer3_gateway.graph import Gateway
from layer3_gateway.test_gateway import Stub, llm_spy, sp
from layer3_gateway.vault_client import VaultClient


def mk(**kw):
    kw.setdefault("detector", Stub())
    kw.setdefault("audit_detector", Stub())
    return Gateway(**kw)


class ByText:
    """Detector stand-in that answers by the text of the newest turn, so the result does not depend on which thread asks first."""
    def __init__(self, table):
        self.table, self.calls = table, 0

    def detect_calls(self, calls):
        self.calls += 1
        return [[[] for _ in calls[0][:-1]] + [list(self.table.get(calls[0][-1]["text"], []))]]


def req(text, rid="R-1", borrower="A", conv="c1", purpose="collections", **kw):
    return {"request_id": rid, "borrower_id": borrower, "conversation_id": conv, "purpose": purpose, "text": text, **kw}


def events_of(gw):
    return gw.events.sink.events


# ============================================================ HIGH 1: a number split by separators the tripwire did not know
SEPARATED = ["0 - 1 - 2 - 3 - 4 - 5", "98450/ /12345", "98450­12345", "98450\n12345", "9 — 8 — 4 — 5 — 0 — 1 — 2 — 3 — 4 — 5", "98450 * 12345", "98450‎12345",
             "98450<br>12345", "98450 • 12345", "9845 | 012345", "98450 - 12345", "98450 : 12345", "⁹⁸⁴⁵⁰¹²³⁴⁵", "①②③④⑤⑥⑦⑧", "9 8 4 5 0 1 2 3 4 5", "98450 – 12345", "98450 ~ 12345"]


def test_the_digit_tripwire_sees_a_number_through_any_separator():
    missed = [v for v in SEPARATED if not any(f["label"] == "DIGITS" for f in au.tripwire(v))]
    assert not missed, f"not seen: {missed!r}"


def test_the_digit_tripwire_still_leaves_amounts_dates_years_and_short_numbers_alone():
    for ok in ("I paid Rs 12,345 on 15/08/2024", "see you on 2nd and 15th", "order of 5 items for Rs 2500", "call between 10 - 12 today", "1,50,000 rupees", "FY 2024 - 2025 results",
               "3 loans, 2 cards, 4 accounts", "my score is 7 out of 10", "pay 5,000 by 15.08.2024"):
        assert not any(f["label"] == "DIGITS" for f in au.tripwire(ok)), ok


def test_a_separated_number_never_reaches_the_llm_even_when_the_detector_finds_nothing():
    for v in SEPARATED:
        seen, llm = llm_spy(); gw = mk(llm=llm)
        out = gw.handle("c1", "Customer", f"call me on {v} thanks", borrower_id="A", purpose="collections")
        if seen:
            assert len(re.sub(r"\D", "", seen[-1])) < 4, f"{v!r} reached the LLM as {seen[-1]!r}"
        else:
            assert out["status"] == "blocked"


# ============================================================ HIGH 2: a spoken number split by punctuation the tripwire did not know
WORDS = ["nine", "eight", "four", "five", "zero", "one", "two", "three", "four", "five"]


def test_the_spoken_number_tripwire_is_not_beaten_by_punctuation_or_invisible_characters():
    for sep in ("—", "–", "•", "·", "#", "=", "&", "<br>", "⁣", "*", "|", "~", "…", "­", "_", "+"):
        text = "my number is " + sep.join(WORDS)
        assert any(f["label"] == "DIGIT_WORDS" for f in au.tripwire(text)), repr(sep)
    assert any(f["label"] == "DIGIT_WORDS" for f in au.tripwire("my number is " + " ".join("​".join(w[:2] + "‌" + w[2:]) for w in WORDS))), "invisible characters inside the words"
    assert any(f["label"] == "DIGIT_WORDS" for f in au.tripwire("नौ—आठ—चार—पाँच—शून्य—एक")), "Hindi words with vowel signs, joined by dashes"
    assert any(f["label"] == "DIGIT_WORDS" for f in au.tripwire("नौ आठ चार पाँच शून्य एक")), "plain spaces keep working"


def test_the_spoken_number_tripwire_does_not_fire_on_ordinary_sentences():
    for ok in ("we spoke one time, two days ago, and three weeks before that", "I have two loans and one card", "one, two - I will pay on the five of next month"):
        assert not any(f["label"] == "DIGIT_WORDS" for f in au.tripwire(ok)), ok


def test_a_punctuated_spoken_number_never_reaches_the_llm_when_the_detector_finds_nothing():
    for sep in ("—", "•", "#", "=", "&", "<br>"):
        seen, llm = llm_spy(); gw = mk(llm=llm)
        out = gw.handle("c1", "Customer", "my number is " + sep.join(WORDS), borrower_id="A", purpose="collections")
        assert not seen or "nine" not in seen[-1].lower(), f"{sep!r}: {seen[-1] if seen else ''}"
        assert seen or out["status"] == "blocked"


# ============================================================ HIGH 3: borrower B read borrower A's value through a shared conversation id
def test_a_borrower_cannot_rehydrate_another_borrowers_token_on_a_shared_conversation_id():
    t = "my phone number is 98450 12345"
    gw = mk(detector=ByText({t: [sp(t, "98450 12345", "PHONE")]}), llm=lambda m: "you said " + m)
    assert gw.process(req(t, "R-1", "A", "shared"))["status"] == "success"
    own = gw.process(req("what is <PHONE_1> ?", "R-2", "A", "shared"))
    assert "98450 12345" in own["borrower_reply"], "the owner still gets their own value back"
    other = gw.process(req("what is <PHONE_1> ?", "R-3", "B", "shared"))
    assert other["status"] == "success" and "98450" not in other["borrower_reply"], other["borrower_reply"]


def test_a_token_made_for_one_purpose_is_not_rehydrated_for_another_purpose():
    t = "my phone number is 98450 12345"
    gw = mk(detector=ByText({t: [sp(t, "98450 12345", "PHONE")]}), llm=lambda m: "you said " + m)
    assert gw.process(req(t, "R-1", "A", "c1", "collections"))["status"] == "success"
    other = gw.process(req("what is <PHONE_1> ?", "R-2", "A", "c1", "service"))
    assert other["status"] == "success" and "98450" not in other["borrower_reply"], other["borrower_reply"]
    assert "98450 12345" in gw.process(req("what is <PHONE_1> ?", "R-3", "A", "c1", "collections"))["borrower_reply"]


# ============================================================ HIGH 4: one huge message froze the whole process (and 72 KB broke the shared context)
def test_an_oversized_message_is_refused_before_any_work():
    det = Stub(); gw = mk(detector=det)
    t0 = time.perf_counter(); out = gw.process(req("a-" * 50000)); dt = time.perf_counter() - t0
    assert out["status"] == "blocked" and out["http_status"] == 413 and out["reason"] == "message_too_long" and out["borrower_reply"] == "", out
    assert det.calls == 0 and dt < 0.5, (det.calls, dt)
    ok = gw.process(req("hello " * 600, "R-2"))                                   # 3,600 characters: well inside the limit
    assert ok["status"] == "success", ok


def test_the_independent_audit_patterns_take_linear_time_on_hostile_text():
    for hostile in ("a-" * 10000, "1 " * 10000, "x@" + "a-" * 10000, "a." * 10000, "1" * 20000, "a1-" * 7000, " ".join(["nine"] * 4000), "1st " * 5000 + "nine " * 5000):
        t0 = time.perf_counter(); au.tripwire(hostile); au.family2(hostile); dt = time.perf_counter() - t0
        assert dt < 0.25, f"{hostile[:12]!r}.. {dt:.2f}s"


def test_a_long_context_still_fits_the_vault_size_limit_so_other_processes_keep_the_shared_context():
    long_turn = "बहुत" * 997                                                      # 3,988 Devanagari characters = 3 bytes each: six of them are ~72 KB, over the vault's 64 KB limit
    gw = mk(); vault_saved = []
    real = gw.vault.save_context
    gw.vault.save_context = lambda cid, b, state, **kw: (vault_saved.append(json.dumps(state, ensure_ascii=False)), real(cid, b, state, **kw))[1]
    for i in range(8):
        gw.handle("c1", "Customer", long_turn, borrower_id="A", purpose="collections", request_id=f"R-{i}")
    assert gw.context_stats["save_failed"] == 0 and gw.context_stats["saved"] == 8, dict(gw.context_stats)
    assert all(len(s.encode("utf-8")) <= 65536 for s in vault_saved) and gw.context_stats["trimmed"] > 0


# ============================================================ MEDIUM 5: an erased borrower's name parts stayed in gateway memory
def _memory(gw, *names):
    """Where the gateway PROCESS still holds one of these strings (memcheck): the vault is a separate component and is not searched."""
    return memcheck.find(gw, list(names))


def test_after_an_erasure_the_next_message_leaves_no_name_parts_in_memory():
    t1, t2 = "Ramesh Kumar here", "Suresh Patil here"
    gw = mk(detector=ByText({t1: [sp(t1, "Ramesh Kumar", "PERSON", "model")], t2: [sp(t2, "Suresh Patil", "PERSON", "model")]}))
    assert gw.handle("c1", "Customer", t1, borrower_id="A", purpose="collections")["status"] == "ok" and not _memory(gw, "ramesh"), "never held by the process, only by the vault"
    assert "ramesh" in json.dumps(gw.vault.load_context("c1", "A")[1]).lower(), "(positive control: it IS in the vault's context)"
    assert gw.vault.svc.deletion.erase(EraseRequest(job_id="J-1", borrower_id="A"), _ERASURE).status == "COMPLETED"
    assert gw.vault.load_context("c1", "A") is None, "the erasure took the context with it: at once, no message needed"
    out = gw.handle("c1", "Customer", t2, borrower_id="A", purpose="collections")
    assert out["status"] == "blocked"
    assert not _memory(gw, "ramesh", "suresh"), _memory(gw, "ramesh", "suresh")


def test_a_vault_that_refuses_a_borrower_blocks_the_message_and_nothing_is_held_even_without_conversation_memory():
    t1, t2 = "Ramesh Kumar here", "Suresh Patil here"
    gw = mk(detector=ByText({t1: [sp(t1, "Ramesh Kumar", "PERSON", "model")], t2: [sp(t2, "Suresh Patil", "PERSON", "model")]}), shared_context=False)
    gw.handle("c1", "Customer", t1, borrower_id="A", purpose="collections")
    gw.vault.svc.deletion.erase(EraseRequest(job_id="J-1", borrower_id="A"), _ERASURE)
    assert gw.handle("c1", "Customer", t2, borrower_id="A", purpose="collections")["status"] == "blocked"
    assert not _memory(gw, "ramesh", "suresh"), _memory(gw, "ramesh", "suresh")


def test_memory_made_by_a_blocked_message_goes_to_the_vault_where_the_ttl_covers_it_not_to_the_process():
    t1 = "Ramesh Kumar here"
    gw = mk(detector=ByText({t1: [sp(t1, "Ramesh Kumar", "PERSON", "model")]}), audit_detector=Stub(boom=RuntimeError("audit down")))
    assert gw.handle("c9", "Customer", t1, borrower_id="A", purpose="collections")["status"] == "blocked"       # blocked AFTER detection already learned the name
    assert not _memory(gw, "ramesh"), "the process keeps nothing, however the request ended"
    ver, state = gw.vault.load_context("c9", "A"); assert "ramesh" in state["names"] and state["n"] == 1, "the vault has it (expires with the TTL, goes with the erasure)"


# ============================================================ MEDIUM 6: exceptions escaped instead of blocking
class Boom(VaultClient):
    def __init__(self, what):
        super().__init__(master_key=bytes(range(32)))
        self.what = what

    def scan_text(self, *a, **k):
        if self.what == "scan":
            raise RuntimeError("scan exploded")
        return super().scan_text(*a, **k)

    def tokens(self, *a, **k):
        if self.what == "tokens":
            raise RuntimeError("tokens exploded")
        return super().tokens(*a, **k)

    def rehydrate_many(self, *a, **k):
        if self.what == "rehydrate":
            raise RuntimeError("rehydrate exploded")
        return super().rehydrate_many(*a, **k)


def _blocked_cleanly(gw, out, seen=None):
    assert out["status"] == "blocked" and out["reply"] == "", out
    assert "L3_BLOCKED" in [e["event"] for e in events_of(gw)], [e["event"] for e in events_of(gw)]


def test_an_unexpected_exception_in_any_stage_blocks_instead_of_escaping():
    t = "my number is 98450 12345"
    for name, kw in (("audit detector", dict(audit_detector=Stub(boom=RuntimeError("x")))), ("vault scan", dict(vault=Boom("scan"))), ("vault tokens (sanitise)", dict(vault=Boom("tokens"))),
                     ("vault rehydrate", dict(vault=Boom("rehydrate")))):
        seen, llm = llm_spy(); gw = mk(detector=Stub([sp(t, "98450 12345", "PHONE")]), llm=llm, **kw)
        out = gw.handle("c1", "Customer", t, borrower_id="A", purpose="collections")        # must not raise
        _blocked_cleanly(gw, out)
        assert all("98450" not in s for s in seen), (name, seen)


def test_text_that_cannot_be_encoded_is_refused_not_a_crash_after_the_llm_call():
    seen, llm = llm_spy(); gw = mk(llm=llm)
    out = gw.process(req("hello \ud800 there"))
    assert out["status"] == "blocked" and out["http_status"] == 422 and not seen, out


# ============================================================ LOW 7/8: two requests of one conversation shared 'pending' references
class SlowVault(VaultClient):
    def __init__(self, delay):
        super().__init__(master_key=bytes(range(32)))
        self.delay = delay

    def tokenize_batch(self, *a, **k):
        time.sleep(self.delay)
        return super().tokenize_batch(*a, **k)


def test_two_concurrent_messages_of_one_conversation_never_swap_each_others_tokens():
    """Review finding (a name was rehydrated as a phone number). Each request now works on its OWN copy of the conversation context, so nothing can be swapped; the price is that a message
    that overlaps another one in time does not yet see the other's name ('Kumar' gets its own token, not the one of 'Ramesh Kumar'): what each answer says must still be right."""
    ta, tb = "Ramesh Kumar speaking", "Kumar called from 98450 12345"
    gw = mk(detector=ByText({ta: [sp(ta, "Ramesh Kumar", "PERSON")], tb: [sp(tb, "Kumar", "PERSON"), sp(tb, "98450 12345", "PHONE")]}), vault=SlowVault(0.4))
    res = {}
    a = threading.Thread(target=lambda: res.__setitem__("a", gw.handle("c1", "Customer", ta, borrower_id="A", purpose="collections", internal=True)))
    b = threading.Thread(target=lambda: res.__setitem__("b", gw.handle("c1", "Customer", tb, borrower_id="A", purpose="collections", internal=True)))
    a.start(); time.sleep(0.15); b.start(); a.join(); b.join()
    assert res["a"]["status"] == res["b"]["status"] == "ok"
    assert res["b"]["masked_text"].count("<PHONE_1>") == 1 and res["b"]["masked_text"].endswith("called from <PHONE_1>"), res["b"]["masked_text"]
    assert "<PHONE_1>" not in res["a"]["masked_text"], res["a"]["masked_text"]
    assert "Kumar" in res["b"]["reply"] and "98450 12345" in res["b"]["reply"] and "98450" not in res["a"]["reply"], (res["a"]["reply"], res["b"]["reply"])
    ver, state = gw.vault.load_context("c1", "A")
    assert state["n"] == 2 and sorted(t["text"] for t in state["history"]) == sorted([ta, tb]), "both turns survived the overlapping saves (merged, not overwritten)"


# ============================================================ LOW 9: free text in an identifier reached the events, the store and the audit chain
def test_free_text_in_an_identifier_is_refused_and_never_reaches_an_event_or_a_log():
    for field, bad in (("request_id", "call-98450 12345-now"), ("consent_id", "CID Ramesh Kumar 98450 12345"), ("conversation_id", "conv 98450 12345"), ("borrower_id", "Ramesh Kumar 98450 12345"),
                       ("request_id", "r\n98450"), ("conversation_id", "x" * 200)):
        gw = mk(); out = gw.process(req("hello there", **{field: bad}))
        assert out["status"] == "blocked" and out["http_status"] == 422 and out["reason"] == "invalid_request", (field, out)
        blob = json.dumps([out, events_of(gw), gw.log], default=str)
        assert "98450" not in blob and "Ramesh" not in blob, (field, blob[:300])
    assert mk().process(req("hello there", consent_id="CID-2024-001"))["status"] == "success"


# ============================================================ LOW 10: token-shaped text typed by the user was exempt from the audit
def test_token_shaped_text_typed_by_the_user_cannot_hide_a_number_from_the_audit():
    for sneaky in ("<NINE_EIGHT_FOUR_FIVE_ZERO_ONE_TWO_THREE_1>", "<X_9845012345>", "<PHONE_9845012345>"):
        seen, llm = llm_spy(); gw = mk(llm=llm)
        out = gw.handle("c1", "Customer", f"my number is {sneaky}", borrower_id="A", purpose="collections")
        blob = " ".join(seen)
        assert "NINE_EIGHT" not in blob and "9845012345" not in blob, (sneaky, seen)
        assert seen or out["status"] == "blocked"


# ============================================================ LOW 11: another borrower's request id could block a message
def test_a_request_id_used_by_another_borrower_does_not_block_this_borrower():
    t = "my number is 98450 12345"
    gw = mk(detector=ByText({t: [sp(t, "98450 12345", "PHONE")]}))
    first = gw.process(req(t, "R-1", "A", "c1")); second = gw.process(req(t, "R-1", "B", "c2"))
    assert first["status"] == "success" and second["status"] == "success", (first, second)


# ============================================================ LOW 13: structures that grew without a bound
def test_the_in_memory_event_sink_is_bounded():
    s = MemorySink(cap=50)
    for i in range(500):
        s([{"event": "L3_STARTED", "i": i}])
    assert len(s.events) <= 50 and s.events[-1]["i"] == 499


def test_stuck_llm_calls_are_capped_instead_of_piling_up_threads():
    gate, calls = threading.Event(), []
    def stuck(text):
        calls.append(1); gate.wait(5); return "late"
    for _ in range(2):
        try: llmmod.dispatch(stuck, "x", timeout=0.05, max_abandoned=2)
        except llmmod.LLMTimeout: pass
    n = len(calls)
    try: llmmod.dispatch(stuck, "x", timeout=0.05, max_abandoned=2); raise AssertionError("a third call must be refused while two are still stuck")
    except llmmod.LLMTimeout: pass
    assert len(calls) == n, "no new worker thread was started"
    gate.set()


# ============================================================ found by the browser rehearsal (the demo story): repeating a number in pieces was BLOCKED
def test_a_number_repeated_in_pieces_is_joined_to_the_token_it_already_has_instead_of_blocking():
    from layer1_detection.detector import Detector
    seen = []
    gw = Gateway(detector=Detector(use_rules=True, use_model=False), audit_detector=Detector(use_rules=True, use_model=False), llm=lambda m: (seen.append(m), "noted " + m)[1], sweep_interval=None)
    say = lambda text: gw.handle("c1", "Customer", text, borrower_id="B1", purpose="collections", internal=True)
    a = say("Hi, my mobile number is 9845012345.")
    b = say("Sure, my number is nine eight four five")
    c = say("zero one two three four five")
    assert a["status"] == b["status"] == c["status"] == "ok", (a.get("reason"), b.get("reason"), c.get("reason"))
    assert "<PHONE_1>" in a["masked_text"] and "<PHONE_2>" in b["masked_text"] and c["masked_text"] == "<PHONE_1>", (a["masked_text"], b["masked_text"], c["masked_text"])
    assert "9845012345" in c["reply"], "the borrower's reply to the last piece carries the whole number"
    assert not any(re.search(r"\d{4}|nine|zero", s.lower()) for s in seen), seen


# ============================================================ found by the 1 Dec 2026 audit
def _words(n):
    """n distinct capitalised letter-only words ('Aaaaa', 'Aaaab', ...): stand-ins for names a detector might keep finding."""
    out = []
    for i in range(n):
        s, k = "", i
        for _ in range(5):
            s, k = chr(97 + k % 26) + s, k // 26
        out.append(s.capitalize())
    return out


class NameWords:
    """Detector stand-in: every capitalised word of the newest turn is a NAME."""
    def detect_calls(self, calls):
        t = calls[0][-1]["text"]
        return [[[] for _ in calls[0][:-1]] + [[{"label": "NAME", "start": m.start(), "end": m.end(), "source": "model"} for m in re.finditer(r"\b[A-Z][a-z]{4}\b", t)]]]


def test_the_context_has_an_upper_bound_so_a_long_conversation_of_new_names_never_gets_blocked():
    """A conversation that kept meeting new names grew the context past the vault's 64 KiB limit; the save then failed and every later message that added a name was BLOCKED
    ('context_save_failed') until five idle minutes had passed. Names, name tokens and number records are now bounded like the turns and replies are."""
    from layer2_vault.services.context_service import MAX_BYTES
    from layer3_gateway.context import fit
    state = {"v": 1, "n": 9, "history": [{"speaker": "Customer", "text": "hello"}], "replies": [], "entities": [],
             "names": {w.casefold(): w for w in _words(6000)}, "name_tokens": {w.casefold(): f"<NAME_{i}>" for i, w in enumerate(_words(6000))}}
    snap, trimmed = fit(Ctx(state).to_state(), MAX_BYTES - 1024)
    assert trimmed or len(json.dumps(snap, ensure_ascii=False).encode()) <= MAX_BYTES - 1024
    assert len(json.dumps(snap, ensure_ascii=False, separators=(",", ":")).encode()) <= MAX_BYTES - 1024, "the snapshot must fit what the vault accepts"
    gw = mk(detector=NameWords(), llm=lambda m: "ok")
    words = _words(3000)
    for i in range(100):
        text = "the customer then said that he was also speaking about " + " ".join(words[i * 30:(i + 1) * 30]) + " and nobody else at all today in this long call"
        r = gw.process(req(text, rid=f"R{i}"))
        assert r["status"] == "success", (i, r.get("reason"))
    assert gw.context_stats["save_failed"] == 0, dict(gw.context_stats)


def test_stale_number_records_are_not_carried_in_the_context_forever():
    from layer3_gateway.context import HISTORY_TURNS
    state = {"v": 1, "n": 50, "history": [], "names": {}, "name_tokens": {}, "replies": [],
             "entities": [["old", {"token": "<PHONE_1>", "turn": 3, "joined": None, "pieces": ["1"]}], ["new", {"token": "<PHONE_2>", "turn": 50 - HISTORY_TURNS, "joined": None, "pieces": ["2"]}]]}
    assert [k for k, _ in Ctx(state).to_state()["entities"]] == ["new"], "a number record older than the window can never be joined to again (the gateway ignores it): do not store it"


def test_event_fields_use_the_whole_string_not_a_regex_that_lets_a_trailing_newline_through():
    from layer3_gateway.events import Events, _safe_value
    sink = MemorySink()
    ev = Events(sink=sink).begin("r1", "B1", "service\n")
    ev.add("L3_STARTED", reason="bad\n", ok="fine")
    ev.flush()
    assert sink.events[0]["purpose"] is None and "reason" not in sink.events[0] and sink.events[0]["ok"] == "fine"
    assert _safe_value("x\n") is None and _safe_value("x") == "x"


def test_a_failing_audit_sink_is_counted_and_shown_instead_of_being_lost_silently():
    """In the default (non-strict) mode the message still goes through when the audit event cannot be written - but that loss must be visible to the caller and to an operator."""
    from layer3_gateway.events import Events
    def down(records):
        raise RuntimeError("db down")
    gw = mk(events=Events(sink=down), llm=lambda m: "ok")
    r = gw.process(req("hello there", rid="R-A1"))
    assert r["status"] == "success" and gw.audit_stats["sink_failed"] == 1, dict(gw.audit_stats)
    d = gw.handle("c9", "Customer", "hello again", borrower_id="A", purpose="collections", request_id="R-A2")
    assert "audit_event_not_written" in d["warnings"], d.get("warnings")
    ok = mk(llm=lambda m: "ok"); ok.process(req("hello there", rid="R-A3"))
    assert ok.audit_stats["sink_failed"] == 0 and ok.audit_stats["flushed"] == 1
    strict = mk(events=Events(sink=down, strict=True), llm=lambda m: "ok")
    assert strict.process(req("hello there", rid="R-A4"))["status"] == "blocked", "strict mode still blocks"


def test_the_speaker_label_is_validated_like_every_other_identifier():
    """`speaker` went into the context and the detector unchecked: a 3 MB label, or a non-string, was accepted."""
    gw = mk(llm=lambda m: "ok")
    for bad in ("S" * 3_000_000, {"a": 1}, 7, "line\nbreak", "", "x" * 65):
        out = gw.process(req("hello there", rid="R-S1", speaker=bad))
        assert out["status"] == "blocked" and out["reason"] == "invalid_request", (str(bad)[:20], out)
    assert gw.process(req("hello there", rid="R-S2", speaker="Customer"))["status"] == "success"
    assert gw.process(req("hello there", rid="R-S3", speaker="Agent"))["status"] == "success"
    assert gw.remember_turn("c1", "x" * 65, "hello", borrower_id="A") is False


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    bad = 0
    for name, fn in tests:
        try:
            fn(); print("PASS", name)
        except Exception:
            bad += 1; print("FAIL", name); traceback.print_exc()
    print(f"\n{len(tests) - bad} passed, {bad} failed")
    sys.exit(1 if bad else 0)
