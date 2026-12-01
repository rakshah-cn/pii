"""Layer 3: the gateway as a LangGraph state graph - the single fail-closed checkpoint between people and the LLM.

    START -> initialize(+consent, Layer 4) -> detect(Layer 1) -> tokenise(Layer 2, ONE batch) -> final_audit --(clean)--> llm_dispatch -> sanitise -> rehydrate_route -> END
                    \\--(denied/invalid)->block      \\--(error)->block   \\--(vault error)->block   |  \\--(retry, max 2)--> tokenise     \\--(fail)--> block
Everything that can go wrong ends in `block` (fail closed). Only masked text is ever logged, sent to the LLM or emitted to Layer 7.
Uncertain detections (number fragments, id-shaped guesses) are MASKED by default: there is no review step (Layer 1's policy: if unsure, mask).
The audit has four independent checks on the tokenised text (digit tripwire, spoken-number tripwire, survival of known values, utility/over-masking) plus two extras
(a second pattern family and a re-scan with the Layer-1 rules - extra safety, not required by the spec). Replies are rehydrated only for audience="borrower",
after unknown tokens and invented PII were removed.

STATELESS: the gateway process remembers nothing about any conversation. What it needs between two messages (the last raw turns, name parts, number pieces, the replies kept for client
retries) lives ONLY in the encrypted shared context of the Layer 2 vault, expires CONTEXT_TTL (5 min) after the conversation's last write, and is erased with the borrower. A request loads
it, works on a private copy, merges its changes back, and drops it (layer3_gateway/context.py). So an erasure leaves nothing in any gateway process, and any process can serve any message.
An incoming message that already holds vault placeholders (a masked transcript passed back through) is not masked twice; common words at the edge of a detector span are not swallowed
(layer3_gateway/spans.py).

Use:  gw = Gateway();  out = gw.handle("call-1", "Customer", "my number is 98450 12345")        or   gw.process({"request_id":..., "borrower_id":..., "conversation_id":..., "purpose":..., "text":...})
"""
import collections
import concurrent.futures
import contextlib
import hashlib
import os
import re
import threading
import time
import uuid
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from layer1_detection.detector import Detector
from layer1_detection.name_memory import NameMemory, _parts as _name_parts
from layer1_detection.normalise import normalise
from layer2_vault.core.errors import VaultDenied, VaultError
from layer2_vault.services.context_service import MAX_BYTES as CONTEXT_MAX_BYTES
from layer3_gateway import audit as au
from layer3_gateway import llm as llmmod
from layer3_gateway import router
from layer3_gateway import spans as spanlib
from layer3_gateway.consent import ConsentGate
from layer3_gateway.context import CONTEXT_TTL, HISTORY_TURNS, Ctx, fit
from layer3_gateway.events import Events
from layer3_gateway.vault_client import VaultClient

TOKEN = re.compile(r"<[A-Z_]+_\d+>")
UNCERTAIN = {"NUMBER_FRAGMENT", "ID_ALNUM", "ID_FRAGMENT"}     # masked like everything else; kept only to document which labels Layer 1 is unsure about
MAX_RETRIES = 2
OVERMASK_WARN = 0.6        # a message longer than 20 characters whose tokenised form is more than this share placeholders gets a warning (it is BLOCKED above au.UTILITY_MAX_SHARE = 85%, audit check 4)
DETECT_TIMEOUT = 10.0      # seconds; None is NOT allowed to mean 'wait forever'
MAX_STUCK_DETECTIONS = 3   # abandoned (timed-out) detector calls tolerated before failing closed outright
MAX_MESSAGE_CHARS = int(os.environ.get("GATEWAY_MAX_MESSAGE_CHARS", "4000"))   # a real turn is far shorter (the longest of 210,000 synthetic turns: 392 characters). One huge message must not be able to freeze the process.
LOCK_STRIPES = 64          # same-conversation requests take one of these locks around the final context merge + save only (striped: bounded memory, no clean-up, no lock ordering problem: a request holds one at a time)
NOT_REMEMBERED = ("empty_or_invalid_input", "invalid_request", "message_too_long", "context_unavailable")   # reasons whose raw text must never be kept in memory or in the shared context
_ID = re.compile(r"[A-Za-z0-9_.:\-]{1,128}")
MAX_SPEAKER_CHARS = 64     # a speaker label is 'Customer' / 'Agent': it goes into the context and the detector, so it is validated like an id (length, type, no control characters)


def _is_speaker(v):
    return isinstance(v, str) and 1 <= len(v) <= MAX_SPEAKER_CHARS and v.isprintable()


def _is_id(v):
    """Identifiers go into events, stores and the audit chain: only the safe alphabet is accepted (free text in an id would bypass every 'no free text' rule downstream)."""
    return isinstance(v, str) and _ID.fullmatch(v) is not None


LOG_MAX = 10000            # the in-memory (masked) log keeps the newest entries only
MODEL_CACHE_MAX = 2000     # for a detector that brings its own Layer-1 model cache (the always-on in-memory one): bounded so a long-running gateway cannot grow without limit. make_detector() installs a cache that keeps nothing.
SAFE_KEYS = ("request_id", "conversation_id", "status", "reason", "masked_text", "reply", "reply_masked", "log_entry", "trace", "retries",
             "warnings", "masked_share", "turn_no", "audit_results", "pre_llm_ms")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class GatewayState(TypedDict, total=False):
    request_id: str
    conversation_id: str
    speaker: str
    text: str               # incoming raw text of this turn (memory only)
    work_text: str          # text currently being masked
    spans: list             # spans on work_text
    masked_text: str
    retries: int
    status: str             # ok | blocked | degraded
    reason: str
    reply: str              # rehydrated reply for the borrower only (never stored)
    raw_values: list        # raw values masked on the first pass (memory only; used by the audit survival check)
    issued: list            # tokens the vault issued for THIS message (all attempts): the only token-shaped strings the audit may blank
    audit: str              # clean | retry | fail
    audit_results: dict     # COUNTS per check, never values
    trace: list
    audience: str           # "borrower" (rehydrate) or anything else (never rehydrate)
    borrower_id: Any
    purpose: str            # canonical purpose after the consent check
    consent_id: Any
    turn_no: int
    masked_share: float
    warnings: list
    llm_reply: str
    replayed: bool          # True when the reply came from the retry cache (the LLM was not called again)
    erased: bool            # the vault says this borrower is erased / being erased: nothing about this message may be remembered
    ctx: Any                # this request's private copy of the conversation context (loaded from the vault at the start, merged back at the end; never kept by the gateway)
    preexisting: list       # vault placeholders already present in the incoming text (a masked transcript passed back through): protected from detection, not counted by the over-masking guard
    reply_masked: str       # the tokenised reply: this is what gets logged
    log_entry: str
    pre_llm_ms: float       # entry -> LLM dispatch boundary (the 50 ms budget covers this)
    _ev: Any
    _t0: float


def merge_spans(spans):
    """Union of overlapping spans from different layers (rules, spoken engine, model)."""
    out = []
    for s in sorted(spans, key=lambda x: (x["start"], -x["end"])):
        if out and s["start"] < out[-1]["end"]:
            if s["end"] > out[-1]["end"]:
                out[-1]["end"] = s["end"]
            out[-1]["source"] += "+" + s["source"] if s["source"] not in out[-1]["source"] else ""
            if (s["start"], s["end"]) != (out[-1]["start"], out[-1]["end"]):
                out[-1].pop("token", None)                 # boundaries changed: mint a fresh token for the merged text
        else:
            out.append(dict(s))
    return out


def substitute(text, spans, tokens_by_id):
    """Replace spans (right to left) with their tokens."""
    for s in sorted(spans, key=lambda x: -x["start"]):
        text = text[:s["start"]] + tokens_by_id[id(s)] + text[s["end"]:]
    return text


def _n(v):
    return re.sub(r"[\s-]", "", str(v)).casefold()


class _Pending:
    """Stands for 'the k-th NEW value of this batch' until the vault has answered."""
    __slots__ = ("k",)

    def __init__(self, k):
        self.k = k


def make_detector(model=True, threads=None):
    """Layer-1 detector for the gateway. Model results are NOT cached to disk here (real traffic).
    threads: CPU threads for the model (ONNX intra-op + torch). Layer 1 hard-codes 8 per process, which oversubscribes the machine as soon as you run several gateway processes
    (measured: throughput FELL from 46 to 30 msg/s going from 1 to 8 processes). Give each process roughly cores / processes. Default (None): the GATEWAY_MODEL_THREADS environment variable, else Layer 1's own default."""
    # Fast path: model on the NEWEST turn only (earlier window turns are history for cues/joining, which the
    # rules cover) + int8 ONNX when exported. Measured p50 ~10 ms / p99 ~17 ms per message (synthetic, loaded CPU);
    # the old all-turns setting was p50 33 ms / p99 61 ms. Falls back to the torch model if ONNX is absent.
    onnx = os.path.isdir(os.path.join(ROOT, "models", "chitragupta_onnx"))
    det = Detector(use_rules=True, use_model=model, model_path=os.path.join(ROOT, "models", "chitragupta"),
                   model_last_only=True, model_backend="onnx_int8" if onnx else "torch")
    if det.model:
        det.model.use_cache = False
        det.model.cache = _NoCache()                      # stateless: Layer 1's always-on in-memory cache would index every message by hash for the life of the process
        threads = threads or int(os.environ.get("GATEWAY_MODEL_THREADS", "0")) or None
        if threads and onnx:
            from layer1_detection.model import OrtShim
            det.model._load()
            det.model.m.model = OrtShim(os.path.join(ROOT, "models", "chitragupta_onnx", "model_int8.onnx"), det.model.m.model.config, threads=threads)
            import torch
            torch.set_num_threads(threads)
    return det


# reason code -> HTTP-style status for process()
def http_status(reason):
    r = reason or ""
    if r.startswith("consent_denied") or r == "consent_denied":
        return 403
    if r == "message_too_long":
        return 413
    if r in ("empty_or_invalid_input", "invalid_request"):
        return 422
    if r in ("over_masking", "residual_pii_after_retries"):
        return 422
    return 503          # a dependency (detector, vault, consent service, LLM, audit sink) is unavailable: nothing was sent


class _NoCache(dict):
    """A dict that never stores anything. Layer 1's model keeps an always-on in-memory result cache keyed by an MD5 of every message it reads (use_cache=False only stops the disk copy):
    in a stateless gateway that would be a process-lifetime index of what was said, so make_detector() swaps it for this."""
    def __setitem__(self, k, v):
        pass

    def setdefault(self, k, d=None):
        return d

    def update(self, *a, **k):
        pass


class Gateway:
    def __init__(self, detector=None, audit_detector=None, vault=None, llm=None, detect_timeout=DETECT_TIMEOUT, overmask_action="block",
                 consent=None, events=None, llm_timeout=llmmod.DEFAULT_TIMEOUT, shared_context=True,
                 history_ttl=None, sweep_interval=None, clock=None, persistence=None):
        """STATELESS (see the module note). shared_context=False switches the conversation memory OFF altogether (every message is then read on its own: no joined numbers, no name memory,
        no previous-turn context, no retry replay) - there is no local memory to fall back on any more. history_ttl: seconds the vault keeps a conversation's context after its last write
        (default CONTEXT_TTL = 300; the vault's retention policy is a ceiling). sweep_interval is accepted for old callers and ignored: there is nothing to sweep. clock is kept as a plain
        attribute because the demo console's overview reads gw.clock() (nothing inside the gateway uses it any more)."""
        self.detector = detector or make_detector(model=True)
        self.audit_detector = audit_detector or Detector(use_rules=True, use_model=False)  # fast, deterministic
        self.vault = self._as_client(vault) if vault is not None else VaultClient()   # the modular, database-backed Layer 2 vault: needs VAULT_MASTER_KEY + VAULT_DB_URL / VAULT_DB_PATH (or an explicit dev opt-out)
        self.compliance = None
        if persistence is None:                      # COMPLIANCE_DB_URL set -> the PostgreSQL stores of Layers 4 / 5 / 7 are the default (persistence=False switches them off)
            from layer3_gateway import pg_stack
            self.compliance = pg_stack.build_stack()
            if self.compliance is not None:
                persistence, events = self.compliance.persistence, events or self.compliance.events
        self.consent = consent or ConsentGate()                                            # Layer 4
        self.events = events or Events()                                                   # Layer 7 (in-memory sink by default)
        self.llm = llm or self._stub_llm
        self.llm_timeout = llm_timeout
        self.clock = clock or time.monotonic
        self.detect_timeout = DETECT_TIMEOUT if detect_timeout is None else detect_timeout
        self._stuck = []               # futures of detector calls that timed out and are still running
        self.overmask_action = overmask_action          # "block" (default) or "flag"
        self.log = []                  # masked text only (never rehydrated text)
        self.memory = bool(shared_context) and hasattr(self.vault, "load_context") and hasattr(self.vault, "save_context")
        ttl = CONTEXT_TTL if history_ttl is None else history_ttl
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not ttl > 0:
            raise ValueError("history_ttl must be a positive number of seconds")
        self.context_ttl = float(ttl)
        self.context_stats = collections.Counter()
        self.persistence = persistence or None       # optional layer3_gateway.persist.LogPersistence: tokenised log record via Layer 4's guarded write + Layer 5 lineage (False = off)
        self.persist_stats = collections.Counter()
        self.span_stats = collections.Counter()      # how many spans were trimmed / how many placeholders protected: counts only
        self.audit_stats = collections.Counter()     # audit events written / not written (counts only): a sink that is down must not fail silently in the default non-strict mode
        self._trim_lock = threading.Lock()
        self._stripes = [threading.Lock() for _ in range(LOCK_STRIPES)]
        self.graph = self._build()

    @property
    def shared_context(self):
        return self.memory

    @property
    def history_ttl(self):
        return self.context_ttl

    @property
    def last_seen(self):
        """Compatibility (the demo console reads it): the gateway holds no conversation, so nothing is ever idle in it. The vault expires the context."""
        return {}

    @staticmethod
    def _as_client(vault):
        """The gateway needs batch tokenise + rehydrate_many. A plain ModularVault is upgraded; the old single-file prototype vault is not supported any more."""
        if hasattr(vault, "tokenize_batch") and hasattr(vault, "rehydrate_many"):
            return vault
        if hasattr(vault, "svc"):
            return VaultClient(services=vault.svc)
        raise TypeError("Gateway needs a layer2_vault VaultClient (the modular vault); the legacy single-file Vault is no longer supported")

    def forget(self, conversation_id=None):
        """Kept for old callers. There is nothing to forget: the gateway keeps no conversation in its own memory. The context lives in the vault and goes with the borrower's erasure
        (Layer 6), or by itself CONTEXT_TTL after the last message."""
        return False

    def forget_borrower(self, borrower_id=None):
        """Kept for old callers; see forget(). Always 0: no conversation of any borrower is held here."""
        return 0

    def purge_idle(self):
        """Kept for old callers (there is no idle memory to purge): 0."""
        return 0

    # ---- the LLM call (stub: replace with llm.make_bedrock_llm(...); it only ever receives masked text)
    @staticmethod
    def _stub_llm(masked_text):
        toks = list(dict.fromkeys(TOKEN.findall(masked_text)))
        return "Thank you. We have noted " + ", ".join(toks) + "." if toks else "Thank you. Noted."

    @contextlib.contextmanager
    def _stripe(self, cid, wait=30.0):
        """The lock for one conversation (shared by the conversations that hash to it): taken around the final context merge + save ONLY (a few milliseconds, never around the LLM call), so two
        requests of one conversation in this process cannot overwrite each other's changes. A bounded wait: if it cannot be had the request fails closed."""
        lock = self._stripes[hash(cid) % LOCK_STRIPES]
        if not lock.acquire(timeout=wait):
            raise TimeoutError("conversation_busy")
        try:
            yield
        finally:
            lock.release()

    # ---- the conversation context: loaded from the vault at the start of a request, merged back and saved at the end -------------------------------------------------------
    def _load_ctx(self, cid, borrower_id):
        """-> (Ctx, erased, error). erased=True: the vault says this borrower is ERASED / being erased (nothing about the message may be processed or remembered). error: a code when the
        context store could not be read - the request is then BLOCKED (fail closed: without the context a name said earlier, or the first half of a number, would not be masked)."""
        if not self.memory:
            return Ctx(), False, None
        try:
            res = self.vault.load_context(cid, borrower_id, strict=True)
        except VaultDenied as e:
            if e.code == "borrower_not_active":
                self.context_stats["erased_seen"] += 1
                return Ctx(), True, None
            self.context_stats["load_failed"] += 1
            return Ctx(), False, "context_unavailable"
        except Exception:
            self.context_stats["load_failed"] += 1
            return Ctx(), False, "context_unavailable"
        self.context_stats["loaded"] += 1
        return (Ctx(res[1], res[0]) if res and res[1] is not None else Ctx()), False, None

    def _commit(self, cid, borrower_id, ctx, turns):
        """Merge what this request changed (+ its new raw turns) onto the vault's LATEST context and save it with the TTL. -> None, or a reason code when it could not be saved (the caller
        then withholds the answer: the memory a later message depends on was not stored). ctx=None: nothing but the turns (a crashed request, remember_turn)."""
        if not self.memory:
            return None
        ctx = ctx if ctx is not None else Ctx()
        ctx.new_turns = [dict(t) for t in turns]
        try:
            with self._stripe(cid):
                res = self.vault.load_context(cid, borrower_id, newer_than=ctx.version, strict=True)       # one cheap version check: the context is only decrypted again if someone else changed it
                if res is None:
                    fresh = Ctx()                                  # none exists (never did / expired / conversation erased / re-keyed): start empty - what expired must not come back
                elif res[1] is None:
                    fresh = Ctx(ctx.base_state(), res[0])          # unchanged since this request loaded it
                else:
                    fresh = Ctx(res[1], res[0]); self.context_stats["merged"] += 1
                snap, trimmed = fit(ctx.apply_onto(fresh).to_state(), CONTEXT_MAX_BYTES - 1024)
                self.vault.save_context(cid, borrower_id, snap, ttl_seconds=self.context_ttl)
            if trimmed:
                self.context_stats["trimmed"] += 1
            self.context_stats["saved"] += 1
            return None
        except VaultDenied as e:
            self.context_stats["save_failed"] += 1
            return "vault_error:borrower_not_active" if e.code == "borrower_not_active" else "context_save_failed"
        except Exception:
            self.context_stats["save_failed"] += 1
            return "context_save_failed"

    def _initialize(self, st):
        """Start of the request: events, input validation, and the Layer 4 consent / purpose check. A 'no' (or a Layer 4 that cannot answer) blocks before ANY detection."""
        ids_ok = (_is_id(st.get("request_id")) and _is_id(st.get("conversation_id")) and all(st.get(k) is None or _is_id(st.get(k)) for k in ("borrower_id", "consent_id"))
                  and _is_speaker(st.get("speaker")))
        ev = self.events.begin(st.get("request_id") if _is_id(st.get("request_id")) else None, st.get("borrower_id") if _is_id(st.get("borrower_id")) else None, st.get("purpose"))
        base = {"_ev": ev, "_t0": time.perf_counter(), "trace": ["initialize"]}
        text = st.get("text", "")
        if not ids_ok:                                                     # an identifier with free text in it must never reach an event, a store or the audit chain
            ev.add("L3_STARTED")
            return {**base, "status": "blocked", "reason": "invalid_request"}
        if not isinstance(text, str) or not text.strip():
            ev.add("L3_STARTED")
            return {**base, "status": "blocked", "reason": "empty_or_invalid_input"}
        if len(text) > MAX_MESSAGE_CHARS:
            ev.add("L3_STARTED")
            return {**base, "status": "blocked", "reason": "message_too_long"}
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:                                         # a lone surrogate: it could not be hashed, stored or sent to a model
            ev.add("L3_STARTED")
            return {**base, "status": "blocked", "reason": "empty_or_invalid_input"}
        d = self.consent.check(st.get("borrower_id"), st.get("purpose", "service"), st.get("consent_id"))
        if d.allowed:
            ev.base["purpose"] = d.purpose                   # every event of a request carries the canonical purpose (what Layer 4 and the vault use)
        ev.add("L3_STARTED")
        if not d.allowed:
            ev.add("CONSENT_DENIED", reason=d.reason)
            return {**base, "status": "blocked", "reason": "consent_unavailable" if d.unavailable else f"consent_denied:{d.reason}"}
        assert len(normalise(text)) == len(text)        # offsets stay valid on the original text
        ctx, erased, err = self._load_ctx(st["conversation_id"], st.get("borrower_id"))
        if err:                                                            # the context store is down: fail closed (see _load_ctx)
            ev.add("L3_BLOCKED", reason=err)
            return {**base, "status": "blocked", "reason": err}
        return {**base, "work_text": text, "retries": 0, "status": "ok", "warnings": [], "purpose": d.purpose, "erased": erased, "ctx": ctx, "turn_no": ctx.n}

    def _protected_tokens(self, st, turns):
        """-> (known placeholders found in the window, their regions in the NEWEST turn). 'Known' = held by the vault for THIS borrower and conversation: only those are the gateway's own
        placeholders. One regex pass first, so an ordinary message (no placeholder-shaped text) costs no vault call."""
        if not any(TOKEN.search(t["text"]) for t in turns):
            return set(), []
        try:
            known = set(self.vault.tokens(st["conversation_id"], borrower_id=st.get("borrower_id")))
        except Exception:
            self.span_stats["token_lookup_failed"] += 1                    # no protection is the MORE masking option (the old behaviour): never a leak
            return set(), []
        return known, spanlib.token_regions(turns[-1]["text"], known)

    def _detect(self, st):
        t = time.perf_counter()
        cid, ctx = st["conversation_id"], st["ctx"]
        if st.get("erased"):                                               # the vault says this borrower is erased: nothing about this message may be processed or remembered
            return {"status": "blocked", "reason": "vault_error:borrower_not_active", "trace": st["trace"] + ["detect"]}
        prior = ctx.history[-HISTORY_TURNS:]
        turns = prior + [{"speaker": st["speaker"], "text": st["text"]}]
        known, protected = self._protected_tokens(st, turns)
        if known:                                                          # an already-masked message: the model must not read the vault's placeholders (it turned 'Agent' into an address)
            turns = [dict(x, text=spanlib.hide_regions(x["text"], spanlib.token_regions(x["text"], known))) for x in turns]
        self._stuck = [f for f in self._stuck if not f.done()]
        if len(self._stuck) >= MAX_STUCK_DETECTIONS:                 # detector looks hung: do not pile up more threads
            return {"status": "blocked", "reason": "detector_unhealthy", "trace": st["trace"] + ["detect"]}
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)  # fresh worker per call: a hung call cannot starve the next
        fut = pool.submit(self.detector.detect_calls, [turns])
        pool.shutdown(wait=False)
        try:
            spans = fut.result(timeout=self.detect_timeout)[0][-1]
        except concurrent.futures.TimeoutError:
            self._stuck.append(fut)
            return {"status": "blocked", "reason": "detector_timeout", "trace": st["trace"] + ["detect"]}
        except Exception as e:                           # any detector failure -> fail closed
            return {"status": "blocked", "reason": f"detector_error:{type(e).__name__}", "trace": st["trace"] + ["detect"]}
        self._trim_model_cache()
        # span hygiene BEFORE the name memory learns from the spans (a sloppy 'and Ramesh' must not teach it that 'and' is a name)
        cut_back = spanlib.exclude_regions(spans, protected, st["text"])      # first: no span covers a placeholder (what is left of it is then trimmed like any other span)
        spans = spanlib.trim_stopwords(st["text"], cut_back)
        n_trimmed = sum(1 for a, b in zip(cut_back, spans) if a is not b)
        nm = NameMemory(); nm.parts = ctx.names
        spans = spans + nm.find(st["text"], spans)       # a name said earlier than the window is still masked (source='memory')
        nm.update(st["text"], spans)
        ctx.names = nm.parts
        spans = spanlib.exclude_regions(merge_spans(spans), protected, st["text"])
        if n_trimmed:
            self.span_stats["trimmed"] += n_trimmed
        if protected:
            self.span_stats["protected_tokens"] += len(protected)
        st["_ev"].add("L1_DETECT_COMPLETE", spans=len(spans), ms=round((time.perf_counter() - t) * 1000, 2), trimmed=n_trimmed, protected=len(protected))
        return {"spans": spans, "preexisting": sorted(set(TOKEN.findall(st["text"])) & known), "trace": st["trace"] + ["detect"]}

    def _trim_model_cache(self):
        """Keep Layer 1's always-on model cache bounded. Drops the OLDEST entries only: a concurrent detection reads the entry it has just written (always the newest), so trimming
        old ones can never raise KeyError in another thread - clearing everything could (proved with a widened-window test)."""
        mc = getattr(getattr(self.detector, "model", None), "cache", None)
        if not isinstance(mc, dict) or len(mc) <= MODEL_CACHE_MAX:
            return
        with self._trim_lock:
            try:
                for k in list(mc)[: max(0, len(mc) - MODEL_CACHE_MAX // 2)]:
                    mc.pop(k, None)
            except RuntimeError:                      # another thread changed the dict while we listed it: skip, the next message trims
                pass

    @staticmethod
    def _ok(st):
        return "block" if st.get("status") == "blocked" else "ok"

    def _plan_span(self, st, s, raw, known, items, deferred):
        """Decide what one span becomes WITHOUT calling the vault: an existing token, or 'the k-th new value of the batch'. One token per span - except pieces of ONE
        number (same `entity`, from Layer 1) share a token, and a name part reuses the token of the full name. The memories are this request's private copy of the conversation context."""
        ctx, turn = st["ctx"], st.get("turn_no", 0)

        def new(label, value):
            items.append((label, value))
            return _Pending(len(items) - 1)
        if s.get("token") and s["token"] in known:
            return s["token"]                                          # audit found a surviving copy of a known value
        if s["label"] in ("PERSON", "NAME"):
            parts = ctx.name_tokens
            if raw.casefold() in parts:
                return parts[raw.casefold()]                           # 'Kumar' later (model- or memory-detected) -> same token as 'Ramesh Kumar'
            ref = new(s["label"], raw)
            for part in _name_parts(raw):
                parts.setdefault(part.casefold(), ref)
            return ref
        ent, joined = s.get("entity"), s.get("joined_value")
        if ent is None:
            return new(s["label"], raw)
        rec = ctx.entities.get(ent)
        if rec and turn - rec["turn"] > HISTORY_TURNS:
            rec = None                                                 # entity ids are only meaningful inside one window
        if rec and joined and rec.get("joined") and not (_n(joined).startswith(_n(rec["joined"])) or _n(rec["joined"]).startswith(_n(joined))):
            rec = None                                                 # same id, different number: do not merge
        if rec is None:
            ref = new(s["label"], joined or raw)
            ctx.entities[ent] = {"token": ref, "turn": turn, "joined": joined, "pieces": [_n(raw)]}
            return ref
        if _n(raw) not in rec["pieces"] or joined:                    # a further piece of the same number
            deferred.append((rec["token"], None if joined else raw, joined))
            rec["pieces"].append(_n(raw))
        rec["turn"], rec["joined"] = turn, joined or rec.get("joined")
        return rec["token"]

    @staticmethod
    def _settle_refs(ctx, answers):
        """Replace _Pending references held in the request's context by real tokens (answers = list of tokens), or - when the vault failed (answers=None) - forget them."""
        def fix(v):
            return answers[v.k] if isinstance(v, _Pending) and answers is not None else v
        parts = ctx.name_tokens
        for k in list(parts):
            parts[k] = fix(parts[k])
            if isinstance(parts[k], _Pending):
                del parts[k]
        for k in list(ctx.entities):
            rec = ctx.entities[k]
            rec["token"] = fix(rec["token"])
            if isinstance(rec["token"], _Pending):
                ctx.entities.pop(k, None)

    @staticmethod
    def _idem_key(borrower_id, conversation_id, request_id, attempt):
        """Idempotency key for the vault: a hash of borrower + conversation + request id, so a key always fits what the vault accepts and the ids themselves are not stored there. The borrower and
        conversation are part of it because another borrower reusing the same request id must not collide with (and be refused by) this one. The attempt number is part of it too: an audit
        retry sends a DIFFERENT batch and must not collide with the first."""
        h = hashlib.sha256("\x00".join((str(borrower_id), str(conversation_id), str(request_id))).encode()).hexdigest()[:32]
        return f"gw:{h}:t{attempt}"

    def _tokenise(self, st):
        t = time.perf_counter()
        cid, text, rid, ctx = st["conversation_id"], st["work_text"], st["request_id"], st["ctx"]
        spans = sorted(st.get("spans", []), key=lambda x: x["start"])
        items, deferred, refs = [], [], {}
        try:                                                          # no lock: the pending references live in this request's own context copy, no other request can see them
            known = set(self.vault.tokens(cid, borrower_id=st.get("borrower_id"))) if any(s.get("token") for s in spans) else set()      # THIS borrower's tokens only
            for s in spans:
                refs[id(s)] = self._plan_span(st, s, text[s["start"]:s["end"]], known, items, deferred)
            answers = [tok for tok, _ in self.vault.tokenize_batch(cid, st.get("borrower_id"), st["purpose"], items,
                                                                   idempotency_key=self._idem_key(st.get("borrower_id"), cid, rid, st.get("retries", 0)), request_id=rid)] if items else []
            self._settle_refs(ctx, answers)
            resolve = lambda r: answers[r.k] if isinstance(r, _Pending) else r
            merged = {}
            for ref, piece, joined in deferred:
                cur = resolve(ref)
                got = self.vault.extend(cid, cur, piece=piece, joined=joined)
                if isinstance(got, str) and got != cur:                  # the number, put together, is one already held under another token: THAT token stands for it from now on
                    merged[cur] = got
                    for rec in ctx.entities.values():
                        if rec.get("token") == cur:
                            rec["token"] = got
            resolved = {k: merged.get(resolve(v), resolve(v)) for k, v in refs.items()}
            masked = substitute(text, spans, resolved)
        except VaultError as e:                                   # vault cannot encrypt/store: never send raw
            self._settle_refs(ctx, None)
            out = {"status": "blocked", "reason": f"vault_error:{e.code}", "trace": st["trace"] + ["tokenise"]}
            if e.code == "borrower_not_active":                    # the vault confirms an erasure: nothing of this request may be remembered
                self.context_stats["erased_seen"] += 1
                out["erased"] = True
            return out
        except Exception as e:
            self._settle_refs(ctx, None)
            return {"status": "blocked", "reason": f"vault_error:{type(e).__name__}", "trace": st["trace"] + ["tokenise"]}
        upd = {"masked_text": masked, "trace": st["trace"] + ["tokenise"],
               "issued": sorted(set(st.get("issued", [])) | set(st.get("preexisting", [])) | {v for v in resolved.values() if isinstance(v, str)})}
        if st.get("retries", 0) == 0:                    # first pass: remember what was masked, for the audit survival check
            upd["raw_values"] = [text[s["start"]:s["end"]] for s in spans]
        st["_ev"].add("L2_TOKENISE_COMPLETE", values=len(items), spans=len(spans), ms=round((time.perf_counter() - t) * 1000, 2), attempt=st.get("retries", 0))
        return upd

    def _audit_route(self, st):
        return {"clean": "clean", "retry": "retry"}.get(st.get("audit"), "fail")

    def _final_audit(self, st):
        """Any failure of the audit itself (a broken scanner, an unexpected exception) blocks the message: the audit is a gate, never a best effort."""
        try:
            return self._final_audit_checks(st)
        except Exception as e:
            st["_ev"].add("L3_AUDIT_FAILED", reason="audit_error")
            return {"audit": "fail", "status": "blocked", "reason": f"audit_error:{type(e).__name__}", "trace": st["trace"] + ["final_audit"]}

    def _final_audit_checks(self, st):
        """Independent re-scan of the MASKED text. Anything still found is masked again (max 2 retries) or the message is blocked.
        Checks: 1 digit tripwire, 2 spoken-number tripwire, 3 survival (values this turn + values the vault holds), 4 utility (over-masking); extras: second pattern family, Layer-1 rules re-scan."""
        cid, masked, ev = st["conversation_id"], st["masked_text"], st["_ev"]
        neutral = router._blank(masked, st.get("issued", ()))   # blank ONLY the tokens the vault issued for this message (same length): a token-shaped string the user typed stays visible to the checks
        t = st["trace"] + ["final_audit"]
        trip = au.tripwire(neutral)
        digits, spoken = [f for f in trip if f["label"] == "DIGITS"], [f for f in trip if f["label"] == "DIGIT_WORDS"]
        fam2 = au.family2(neutral)
        rescan = list(self.audit_detector.detect_calls([[{"speaker": "x", "text": neutral}]])[0][0])      # extra: Layer-1 rules re-scan
        survival = []
        try:
            for tok, a, b in self.vault.scan_text(cid, neutral):                                       # any value the vault holds still visible?
                survival.append({"label": "RESIDUAL", "start": a, "end": b, "source": "audit-vault", "token": tok})
        except VaultError as e:
            ev.add("L3_AUDIT_FAILED", reason=f"vault_error:{e.code}")
            return {"audit": "fail", "status": "blocked", "reason": f"vault_error:{e.code}", "trace": t}
        for rawv in {r for r in st.get("raw_values", []) if len(r) >= 4}:                              # raw values from this turn must not survive anywhere
            i = masked.find(rawv)
            while i != -1:
                survival.append({"label": "RESIDUAL", "start": i, "end": i + len(rawv), "source": "audit"})
                i = masked.find(rawv, i + len(rawv))
        util = au.utility(masked, ignore=st.get("preexisting", ()))                                   # the caller's own (already masked) placeholders are not this gateway's over-masking
        results = {"digit_tripwire": len(digits), "spoken_tripwire": len(spoken), "survival": len(survival), "utility_share": util["share"], "utility_ok": util["ok"],
                   "family2": len(fam2), "rules_rescan": len(rescan)}
        warnings = list(st.get("warnings", []))
        if util["length"] > au.UTILITY_MIN_LEN and util["share"] > OVERMASK_WARN and not any(w.startswith("over_masking") for w in warnings):
            warnings.append(f"over_masking:{util['share']:.2f}")
        base = {"audit_results": results, "masked_share": util["share"], "warnings": warnings, "trace": t}
        if not util["ok"] and self.overmask_action == "block":                                          # check 4: nothing re-masking can fix
            ev.add("L3_AUDIT_FAILED", reason="over_masking", **results)
            return {**base, "audit": "fail", "status": "blocked", "reason": "over_masking"}
        found = merge_spans(digits + spoken + fam2 + rescan + survival)
        if not found:
            ev.add("L3_AUDIT_PASSED", retries=st.get("retries", 0), **results)
            return {**base, "audit": "clean", "pre_llm_ms": round((time.perf_counter() - st["_t0"]) * 1000, 2)}
        if st.get("retries", 0) < MAX_RETRIES:
            return {**base, "audit": "retry", "retries": st.get("retries", 0) + 1, "work_text": masked, "spans": found}
        ev.add("L3_AUDIT_FAILED", reason="residual_pii_after_retries", **results)
        ev.add("LEAK_PREVENTED", checks=sum(1 for k in ("digit_tripwire", "spoken_tripwire", "survival", "family2", "rules_rescan") if results[k]))
        return {**base, "audit": "fail", "status": "blocked", "reason": "residual_pii_after_retries"}

    def _llm_dispatch(self, st):
        t = time.perf_counter()
        cached = st["ctx"].find_reply(st["request_id"], hashlib.sha256(st["text"].encode()).hexdigest())
        if cached is not None:                                                  # a retry of a request that already got its answer: no second LLM call
            st["_ev"].add("LLM_RESPONDED", outcome="replayed", ms=0)
            return {"llm_reply": cached, "replayed": True, "trace": st["trace"] + ["llm_dispatch(replayed)"]}
        try:
            reply = llmmod.dispatch(self.llm, st["masked_text"], self.llm_timeout)    # the LLM sees audited, tokenised text only
        except llmmod.LLMTimeout:
            st["_ev"].add("LLM_RESPONDED", outcome="timeout", ms=round((time.perf_counter() - t) * 1000, 2))
            self._log({"conversation_id": st["conversation_id"], "text": st["masked_text"], "degraded": "llm_timeout", "warnings": st.get("warnings", [])})
            return {"status": "degraded", "reason": "llm_timeout", "reply": llmmod.DEGRADED_REPLY, "reply_masked": llmmod.DEGRADED_REPLY, "log_entry": llmmod.DEGRADED_REPLY,
                    "trace": st["trace"] + ["llm_dispatch"]}
        except Exception as e:                                                  # LLM failure: nothing is sent
            st["_ev"].add("LLM_RESPONDED", outcome="error", ms=round((time.perf_counter() - t) * 1000, 2))
            return {"status": "blocked", "reason": f"llm_error:{type(e).__name__}", "trace": st["trace"] + ["llm_dispatch"]}
        st["_ev"].add("LLM_RESPONDED", outcome="ok", ms=round((time.perf_counter() - t) * 1000, 2))
        return {"llm_reply": reply, "trace": st["trace"] + ["llm_dispatch"]}

    def _after_llm(self, st):
        return {"blocked": "block", "degraded": "end"}.get(st.get("status"), "ok")

    def _sanitise(self, st):
        cid = st["conversation_id"]
        try:
            clean, stats = router.sanitise(st["llm_reply"], self.vault.tokens(cid, borrower_id=st.get("borrower_id")), self.audit_detector)       # THIS borrower's tokens only
        except Exception as e:
            reason = f"vault_error:{e.code}" if isinstance(e, VaultError) else f"sanitise_error:{type(e).__name__}"
            return {"status": "blocked", "reason": reason, "trace": st["trace"] + ["sanitise"]}
        # the log gets the masked incoming text + the TOKENISED reply, never rehydrated text
        if not st.get("replayed"):
            self._log({"conversation_id": cid, "text": st["masked_text"], "reply_masked": clean, "warnings": st.get("warnings", [])})
            st["ctx"].add_reply(st["request_id"], hashlib.sha256(st["text"].encode()).hexdigest(), clean)      # only after a successful, sanitised answer (failures are never cached); saved in the vault at the end
        return {"reply_masked": clean, "trace": st["trace"] + ["sanitise"]}

    def _rehydrate_route(self, st):
        cid = st["conversation_id"]
        try:
            reply, log_entry = router.route(st["reply_masked"], st.get("audience", "borrower"),
                                            lambda toks: self.vault.rehydrate_many(cid, toks, borrower_id=st.get("borrower_id"), purpose=st.get("purpose")))     # only THIS borrower's tokens, made for THIS purpose
        except Exception as e:
            return {"status": "blocked", "reply": "", "reason": f"rehydration_failed:{e.code if isinstance(e, VaultError) else type(e).__name__}", "trace": st["trace"] + ["rehydrate_route"]}
        return {"reply": reply, "log_entry": log_entry, "status": "ok", "trace": st["trace"] + ["rehydrate_route"]}

    def _log(self, entry):
        self.log.append(entry)
        if len(self.log) > LOG_MAX:
            del self.log[: LOG_MAX // 10]                 # keep the newest; the masked log must not grow without limit

    def _block(self, st):
        self._log({"conversation_id": st.get("conversation_id") if _is_id(st.get("conversation_id")) else None, "blocked": st.get("reason", "unknown")})
        ev = st.get("_ev")
        if ev:
            ev.add("L3_BLOCKED", reason=(st.get("reason", "unknown").split(":")[0]))
        return {"status": "blocked", "reply": "", "trace": st.get("trace", []) + ["block"]}

    # ---- wiring --------------------------------------------------------------------------------
    def _build(self):
        g = StateGraph(GatewayState)
        for name, fn in (("initialize", self._initialize), ("detect", self._detect), ("tokenise", self._tokenise), ("final_audit", self._final_audit),
                         ("llm_dispatch", self._llm_dispatch), ("sanitise", self._sanitise), ("rehydrate_route", self._rehydrate_route), ("block", self._block)):
            g.add_node(name, fn)
        g.add_edge(START, "initialize")
        g.add_conditional_edges("initialize", self._ok, {"ok": "detect", "block": "block"})
        g.add_conditional_edges("detect", self._ok, {"ok": "tokenise", "block": "block"})
        g.add_conditional_edges("tokenise", self._ok, {"ok": "final_audit", "block": "block"})
        g.add_conditional_edges("final_audit", self._audit_route, {"clean": "llm_dispatch", "retry": "tokenise", "fail": "block"})
        g.add_conditional_edges("llm_dispatch", self._after_llm, {"ok": "sanitise", "block": "block", "end": END})
        g.add_conditional_edges("sanitise", self._ok, {"ok": "rehydrate_route", "block": "block"})
        g.add_conditional_edges("rehydrate_route", self._ok, {"ok": END, "block": "block"})
        g.add_edge("block", END)
        return g.compile()

    def handle(self, conversation_id: str, speaker: str, text: str, audience: str = "borrower", borrower_id=None, purpose: str = "service",
               consent_id=None, internal: bool = False, request_id: str = None) -> dict[str, Any]:
        """Returns a SANITISED result (no raw input, no raw spans/values, and no residual text for blocked messages).
        internal=True returns the whole graph state (raw data included): for tests/diagnostics inside the trust boundary."""
        t0 = time.perf_counter()
        rid = request_id or "gw-" + uuid.uuid4().hex[:12]
        try:
            out = self.graph.invoke({"request_id": rid, "conversation_id": conversation_id, "speaker": speaker, "text": text,
                                     "trace": [], "audience": audience, "borrower_id": borrower_id, "purpose": purpose, "consent_id": consent_id})
        except Exception as e:                                                       # fail closed: whatever escaped a node, the message is BLOCKED and the audit trail says so (it used to raise)
            out = self._crashed(rid, conversation_id, borrower_id, purpose, e)
        ctx = out.pop("ctx", None)                                                    # the private context copy never leaves this method (not even in internal=True results)
        if (isinstance(text, str) and len(text) <= MAX_MESSAGE_CHARS and not out.get("replayed") and not out.get("erased") and out.get("reason") not in NOT_REMEMBERED
                and not str(out.get("reason", "")).startswith("consent") and self._encodable(text)):
            err = self._commit(conversation_id, borrower_id, ctx, [{"speaker": speaker, "text": text}])      # merge into the vault's latest context + save (TTL); the ONLY place a conversation is kept
            if err:                                                                   # what the next message depends on could not be stored: withhold this answer (fail closed), like a failed audit write
                out.update(status="blocked", reason=err, reply="", log_entry="", reply_masked="")
                ev_ = out.get("_ev")
                if ev_ is not None:
                    ev_.add("L3_BLOCKED", reason=err.split(":")[0])
        if self.persistence is not None and borrower_id is not None and out.get("status") in ("ok", "degraded") and not out.get("replayed") and not out.get("erased"):
            try:
                if self.persistence.record(out.get("request_id"), conversation_id, borrower_id, out.get("purpose") or purpose, consent_id, out.get("masked_text"), out.get("reply_masked")):
                    self.persist_stats["recorded"] += 1
                else:
                    self.persist_stats["not_recorded"] += 1
            except Exception:
                self.persist_stats["failed"] += 1                    # persistence must never block or break a conversation
        ev = out.pop("_ev", None)
        out.pop("_t0", None)
        if ev is not None:
            if ev.flush():
                self.audit_stats["flushed"] += 1
            else:
                self.audit_stats["sink_failed"] += 1
                if self.events.strict:                                          # the audit trail could not be written: withhold the answer
                    out.update(status="blocked", reason="audit_sink_failed", reply="", log_entry="")
                else:                                                           # default mode: the message goes through, but the loss is visible to the caller and counted for the operator
                    out["warnings"] = list(out.get("warnings", [])) + ["audit_event_not_written"]
        ms = (time.perf_counter() - t0) * 1000
        if internal:
            out["ms"] = ms
            return out
        safe = {k: out[k] for k in SAFE_KEYS if k in out}
        if safe.get("status") == "blocked":                         # a blocked message may still contain residual PII
            for k in ("masked_text", "reply_masked", "log_entry"):
                safe.pop(k, None)
            safe["reply"] = ""
        safe["ms"] = ms
        return safe

    def remember_turn(self, conversation_id, speaker, text, borrower_id=None):
        """Put a turn that did NOT go through handle() into the conversation window, e.g. a voice bot's own spoken line, so Layer 1 reads it as the PREVIOUS turn of the customer's next
        message (a bare 'Pooja.' is only recognised as a name after the question that asked for it). No detection, no model, no audit event: for text that is not customer data (the bot's
        placeholder-free line) or is already inside the trust boundary. Same limits as handle(): valid ids, text length cap, encodable, borrower not erased. Returns True if remembered."""
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_MESSAGE_CHARS or not self._encodable(text):
            return False
        if not _is_id(conversation_id) or not (borrower_id is None or _is_id(borrower_id)) or not _is_speaker(speaker):
            return False
        if not self.memory:
            return False                                                               # no conversation memory configured: nothing to put the turn into
        try:
            return self._commit(conversation_id, borrower_id, None, [{"speaker": speaker, "text": text}]) is None      # an erased borrower makes the vault refuse: remembered nothing, False
        except Exception:                                                              # a convenience: it must never break a call
            return False

    @staticmethod
    def _encodable(text):
        try:
            text.encode("utf-8")
            return True
        except UnicodeEncodeError:
            return False

    def _crashed(self, rid, cid, borrower_id, purpose, exc):
        """A blocked result for an exception that escaped a node (nothing was sent anywhere unaudited: every node that talks to the model sits behind the audit, which is itself guarded)."""
        reason = f"gateway_error:{type(exc).__name__}"
        safe_rid, safe_cid = (rid if _is_id(rid) else None), (cid if _is_id(cid) else None)
        out = {"status": "blocked", "reason": reason, "reply": "", "request_id": safe_rid, "conversation_id": safe_cid, "trace": ["error"]}
        try:
            ev = self.events.begin(safe_rid, borrower_id if _is_id(borrower_id) else None, purpose)
            ev.add("L3_STARTED")
            ev.add("L3_BLOCKED", reason="gateway_error")
            out["_ev"] = ev
        except Exception:
            pass
        self._log({"conversation_id": safe_cid, "blocked": reason})                  # (no pending token reference can outlive a crashed request: they lived in its private context copy)
        return out

    def process(self, request: dict) -> dict[str, Any]:
        """The gateway API: {request_id, borrower_id, conversation_id, purpose, text[, speaker, audience, consent_id]} ->
        {status: success|degraded|blocked, borrower_reply, log_entry, request_id[, http_status, reason]}. Blocked answers carry a CODE only, never text."""
        need = ("request_id", "borrower_id", "conversation_id", "purpose", "text")
        if not isinstance(request, dict) or any(not isinstance(request.get(k), str) or not request.get(k).strip() for k in need):
            return {"status": "blocked", "http_status": 422, "reason": "invalid_request", "borrower_reply": "", "log_entry": ""}
        r = self.handle(request["conversation_id"], request.get("speaker", "Customer"), request["text"], audience=request.get("audience", "borrower"),
                        borrower_id=request["borrower_id"], purpose=request["purpose"], consent_id=request.get("consent_id"), request_id=request["request_id"])
        if r["status"] == "blocked":
            reason = r.get("reason", "blocked")
            return {"status": "blocked", "http_status": http_status(reason),
                    "reason": reason.split(":")[0] if reason.startswith(("consent", "vault_error", "detector_error", "llm_error", "rehydration_failed", "gateway_error", "audit_error", "sanitise_error")) else reason,
                    "request_id": request["request_id"] if _is_id(request["request_id"]) else None, "borrower_reply": "", "log_entry": ""}
        return {"status": "success" if r["status"] == "ok" else r["status"], "request_id": request["request_id"], "borrower_reply": r.get("reply", ""), "log_entry": r.get("log_entry", ""),
                "pre_llm_ms": r.get("pre_llm_ms")}

    def diagram(self) -> str:
        return self.graph.get_graph().draw_mermaid()
