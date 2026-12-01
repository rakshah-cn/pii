"""Tests for the STATELESS gateway: the conversation context (layer3_gateway/context.py), its merge, and the properties the design is for - any gateway process can serve any message, an
erasure leaves nothing in a process, and a process restart or a client retry on another pod loses nothing.
Run from the project root:   python -m layer3_gateway.test_stateless"""
import os
os.environ.setdefault("VAULT_ALLOW_EPHEMERAL", "1")      # throw-away vaults on purpose
import re
import sys
import threading
import time
import traceback

from layer1_detection.detector import Detector
from layer3_gateway import memcheck
from layer3_gateway.context import CONTEXT_REPLIES, CONTEXT_TTL, HISTORY_TURNS, Ctx, fit
from layer3_gateway.graph import Gateway, _NoCache, make_detector
from layer3_gateway.test_gateway import Stub
from layer3_gateway.vault_client import VaultClient


def state(history=(), n=None, names=None, name_tokens=None, entities=(), replies=()):
    return {"v": 1, "n": len(history) if n is None else n, "history": list(history), "names": names or {}, "name_tokens": name_tokens or {}, "entities": list(entities), "replies": list(replies)}


def turn(text, who="Customer"):
    return {"speaker": who, "text": text}


# ======================================================================== the context object
def test_a_context_round_trips_and_ignores_a_state_it_does_not_understand():
    s = state([turn("a"), turn("b")], names={"kumar": "Kumar"}, name_tokens={"kumar": "<PERSON_1>"}, entities=[["e1", {"token": "<PHONE_1>", "turn": 2, "joined": "12345", "pieces": ["12345"]}]],
              replies=[["R1", "h", "ok <PHONE_1>"]])
    c = Ctx(s, version=7)
    assert c.to_state() == s and c.version == 7 and c.n == 2
    for junk in (None, {}, {"v": 2, "history": [turn("x")]}, "text", []):
        e = Ctx(junk); assert e.history == [] and e.n == 0 and e.version is None


def test_pending_token_references_are_never_written_out():
    c = Ctx(); c.name_tokens["kumar"] = object(); c.name_tokens["ramesh"] = "<PERSON_1>"; c.entities["e1"] = {"token": object(), "turn": 0, "joined": None, "pieces": []}
    st = c.to_state(); assert st["name_tokens"] == {"ramesh": "<PERSON_1>"} and st["entities"] == []


def test_the_merge_puts_this_requests_changes_onto_the_latest_version_and_keeps_what_another_process_wrote():
    loaded = state([turn("t1")], names={"ramesh": "Ramesh"}, replies=[["R0", "h0", "old"]])
    mine = Ctx(loaded, version=1)
    mine.names["kumar"] = "Kumar"; mine.name_tokens["kumar"] = "<PERSON_1>"; mine.entities["e1"] = {"token": "<PHONE_1>", "turn": 1, "joined": None, "pieces": ["98450"]}; mine.add_reply("R1", "h1", "mine <PHONE_1>")
    other = Ctx(state([turn("t1"), turn("t-other")], n=2, names={"ramesh": "Ramesh", "suresh": "Suresh"}, name_tokens={"suresh": "<PERSON_2>"},
                      entities=[["e9", {"token": "<LOAN_1>", "turn": 2, "joined": None, "pieces": []}]], replies=[["R0", "h0", "old"], ["RX", "hx", "theirs"]]), version=2)
    mine.new_turns = [turn("t-mine")]
    merged = mine.apply_onto(other).to_state()
    assert [t["text"] for t in merged["history"]] == ["t1", "t-other", "t-mine"] and merged["n"] == 3, "their turn AND mine, in the order they were saved"
    assert merged["names"] == {"ramesh": "Ramesh", "suresh": "Suresh", "kumar": "Kumar"} and merged["name_tokens"] == {"suresh": "<PERSON_2>", "kumar": "<PERSON_1>"}
    assert {k for k, _ in merged["entities"]} == {"e1", "e9"} and [r[0] for r in merged["replies"]] == ["R0", "RX", "R1"], "nothing of theirs was overwritten, nothing of mine was lost"


def test_the_merge_onto_an_empty_context_brings_back_nothing_that_was_loaded():
    loaded = state([turn("OLD")], names={"oldname": "Oldname"}, name_tokens={"oldname": "<PERSON_1>"}, replies=[["R0", "h0", "old"]])
    mine = Ctx(loaded, version=3); mine.new_turns = [turn("new")]; mine.names["newname"] = "Newname"
    merged = mine.apply_onto(Ctx()).to_state()
    assert [t["text"] for t in merged["history"]] == ["new"] and merged["names"] == {"newname": "Newname"} and merged["replies"] == [] and merged["n"] == 1


def test_the_merge_is_bounded_and_does_not_duplicate_a_reply_both_processes_stored():
    mine = Ctx(state(), version=None); mine.add_reply("R1", "h", "x"); mine.new_turns = [turn(str(i)) for i in range(10)]
    fresh = Ctx(state(replies=[["R1", "h", "x"]] + [[f"Q{i}", "h", "y"] for i in range(20)])); merged = mine.apply_onto(fresh).to_state()
    assert len(merged["history"]) == HISTORY_TURNS and len(merged["replies"]) == CONTEXT_REPLIES and sum(1 for r in merged["replies"] if r[0] == "R1") <= 1


def test_a_context_over_the_size_limit_drops_the_oldest_replies_then_the_oldest_turns():
    big = "x" * 3000
    snap = state([turn(big + str(i)) for i in range(6)], replies=[[f"R{i}", "h", big] for i in range(8)])
    out, trimmed = fit(snap, 20000)
    assert trimmed and len(str(out)) <= 22000 and [t["text"][-1] for t in out["history"]] == list("012345")[-len(out["history"]):] and len(out["replies"]) < 8
    small = state([turn("a")]); assert fit(small, 20000) == (small, False)


# ======================================================================== the gateway keeps nothing
class Rules:
    """Rules (numbers, PAN, pieces of numbers) + a name finder, deterministic, no model."""
    def __init__(self):
        self.rules = Detector(use_rules=True, use_model=False)

    def detect_calls(self, calls):
        out = self.rules.detect_calls(calls); last = calls[0][-1]["text"]
        out[0][-1] = list(out[0][-1]) + [{"label": "PERSON", "start": m.start(), "end": m.end(), "source": "model"} for m in re.finditer(r"Ramesh Kumar", last)]
        return out


SCRIPT = ["this is Ramesh Kumar", "my phone number is 98450", "12345", "Kumar again, thanks", "my PAN is ABCDE1234F", "and the name is Ramesh Kumar", "bye"]


def run(make_gateway, cid="c", b="b1"):
    return [make_gateway(i).handle(cid, "Customer", t, borrower_id=b, purpose="collections", request_id=f"R{i}", internal=True)["masked_text"] for i, t in enumerate(SCRIPT)]


def new_gw(v, **kw):
    return Gateway(detector=Rules(), audit_detector=Detector(use_rules=True, use_model=False), vault=v, llm=lambda m: "ok", **kw)


def test_any_gateway_can_serve_any_message_one_alternating_and_a_new_one_per_message_give_identical_results():
    one = new_gw(VaultClient()); single = run(lambda i: one)
    v = VaultClient(); a, b = new_gw(v), new_gw(v); alternating = run(lambda i: (a, b)[i % 2])
    v = VaultClient(); fresh = run(lambda i: new_gw(v))                                   # a brand-new process for EVERY message (a restart, or a pod that never saw the conversation)
    assert single == alternating == fresh, (single, alternating, fresh)
    assert single[1] == "my phone number is <PHONE_1>" and single[2] == "<PHONE_1>", "the number said in pieces is one token even across gateways"
    assert single[0] == "this is <PERSON_1>" and single[3] == "<PERSON_1> again, thanks", "and so is the name part, from the vault's memory"
    assert "<PAN_1>" in single[4] and "<PERSON_1>" in single[5]


def test_a_gateway_object_holds_no_conversation_state_at_all():
    v = VaultClient(); gw = new_gw(v); run(lambda i: gw)
    assert memcheck.find(gw, ["Ramesh", "Kumar", "98450", "12345", "ABCDE1234F"]) == [], "no raw value or name of the conversation is reachable from the gateway object (the masked log holds wording and placeholders only)"
    own = set(vars(gw)); gone = {"history", "names", "name_tokens", "entity_tokens", "replies", "turns", "owner_of", "last_seen", "ctx_version"}
    assert not (own & gone - {"last_seen"}), own & gone
    assert len(vars(gw)["log"]) >= 1 and all("98450" not in str(x) for x in gw.log)


def test_the_console_overview_reads_still_work_on_a_stateless_gateway():
    """layer8_demo/server.py console_overview does gw.clock(), gw.last_seen.items() and gw.history_ttl. Dropping `clock` made that endpoint a 500 (found when starting the full demo)."""
    gw = new_gw(VaultClient())
    now = gw.clock()
    assert isinstance(now, float)
    assert {c: now - t for c, t in list(gw.last_seen.items())} == {}
    assert gw.history_ttl == CONTEXT_TTL
    ticks = iter([1.0, 2.0])
    assert Gateway(detector=gw.detector, vault=VaultClient(), clock=lambda: next(ticks)).clock() == 1.0, "an injected clock is honoured"


def test_the_private_context_copy_never_leaves_handle_and_the_normal_result_has_no_raw_text():
    gw = new_gw(VaultClient()); out = gw.handle("c", "Customer", "my phone number is 98450 12345", borrower_id="b1", purpose="collections", internal=True)
    assert "ctx" not in out and "history" not in out, "even the internal=True result does not carry the context"
    safe = gw.handle("c", "Customer", "again 98450 12345", borrower_id="b1", purpose="collections", request_id="R2")
    assert "ctx" not in safe and "98450" not in str(safe.get("masked_text", "")) + str(safe.get("log_entry", ""))


def test_every_save_asks_the_vault_for_the_five_minute_ttl():
    seen = []; v = VaultClient(); real = v.save_context
    v.save_context = lambda *a, **k: (seen.append(k.get("ttl_seconds")), real(*a, **k))[1]
    gw = new_gw(v); gw.handle("c", "Customer", "hello", borrower_id="b1", purpose="collections"); gw.remember_turn("c", "Agent", "how can I help", borrower_id="b1")
    assert seen == [300.0, 300.0] and CONTEXT_TTL == 300.0, seen


def test_a_message_that_overlaps_another_one_in_a_different_process_does_not_lose_either_turn():
    v = VaultClient(); slow = new_gw(v); slow.llm = lambda m: (time.sleep(0.5), "ok")[1]; quick = new_gw(v)
    res = {}
    t = threading.Thread(target=lambda: res.__setitem__("a", slow.handle("c", "Customer", "first message", borrower_id="b1", purpose="collections", request_id="RA", internal=True)))
    t.start(); time.sleep(0.15)
    res["b"] = quick.handle("c", "Customer", "second message", borrower_id="b1", purpose="collections", request_id="RB", internal=True); t.join()
    assert res["a"]["status"] == res["b"]["status"] == "ok"
    ver, st = v.load_context("c", "b1")
    assert sorted(x["text"] for x in st["history"]) == ["first message", "second message"] and st["n"] == 2, "the slow request merged onto the quick one's save instead of overwriting it"
    assert slow.context_stats["merged"] == 1 and sorted(r[0] for r in st["replies"]) == ["RA", "RB"], "and both replies are kept for retries"


def test_a_client_retry_on_another_process_after_a_restart_is_still_answered_from_the_vault():
    v = VaultClient(); calls = []
    first = Gateway(detector=Rules(), audit_detector=Detector(use_rules=True, use_model=False), vault=v, llm=lambda m: (calls.append(m), "noted " + m)[1])
    r1 = first.process({"request_id": "REQ-1", "borrower_id": "b1", "conversation_id": "c", "purpose": "collections", "text": "my phone number is 98450 12345"})
    del first                                                                              # the process is gone
    second = Gateway(detector=Rules(), audit_detector=Detector(use_rules=True, use_model=False), vault=v, llm=lambda m: (calls.append(m), "other")[1])
    r2 = second.process({"request_id": "REQ-1", "borrower_id": "b1", "conversation_id": "c", "purpose": "collections", "text": "my phone number is 98450 12345"})
    assert len(calls) == 1 and r1["borrower_reply"] == r2["borrower_reply"] and r2["status"] == "success"
    r3 = second.process({"request_id": "REQ-2", "borrower_id": "b1", "conversation_id": "c", "purpose": "collections", "text": "my phone number is 98450 12345"})
    assert len(calls) == 2, "a NEW request id is a new request, not a replay"


def test_with_conversation_memory_switched_off_each_message_stands_alone_and_nothing_is_stored():
    v = VaultClient(); gw = new_gw(v, shared_context=False); assert gw.memory is False and gw.shared_context is False
    outs = [gw.handle("c", "Customer", t, borrower_id="b1", purpose="collections", request_id=f"R{i}", internal=True) for i, t in enumerate(["my phone number is 98450", "12345"])]
    assert all(o["status"] == "ok" for o in outs) and outs[1]["masked_text"] != "<PHONE_1>", "no memory: the second half is not joined to the first"
    with v.svc.ctx.db.transaction() as tx: assert tx.query("SELECT 1 FROM vault_context") == []
    assert gw.remember_turn("c", "Agent", "hello", borrower_id="b1") is False


# ======================================================================== Layer 1's model cache
def test_the_gateways_own_detector_keeps_no_per_message_cache():
    from layer1_detection.model import ModelDetector

    class FakeM:
        def detect_batch(self, texts): return [[] for _ in texts]
    md = ModelDetector(backend="onnx_int8", cache=False); md.m = FakeM(); md.cache = _NoCache()
    out = md.detect_texts([f"distinct message number {i}" for i in range(500)])
    assert len(md.cache) == 0 and len(out) == 500, "results are returned, nothing is kept"
    det = make_detector(model=True)
    if det.model is not None:
        assert isinstance(det.model.cache, _NoCache) and det.model.use_cache is False, "make_detector() installs the no-store cache (Layer 1's own is an always-on dict keyed by an MD5 of every message)"
    nc = _NoCache(); nc["k"] = [1]; nc.setdefault("k2", []); nc.update({"k3": 1}); assert len(nc) == 0 and nc.get("k") is None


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
