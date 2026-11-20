"""Gateway.remember_turn: a turn that did NOT go through handle() (a voice bot's own spoken line) joins the conversation window, so Layer 1 reads it as the previous turn.
python -m layer3_gateway.test_remember_turn"""
import os
os.environ.setdefault("VAULT_ALLOW_EPHEMERAL", "1")
import sys
import traceback

from layer1_detection.detector import Detector
from layer3_gateway.graph import Gateway, MAX_MESSAGE_CHARS


class Rec:
    """Detector stand-in that records the window it is given (and finds nothing)."""
    def __init__(self): self.windows = []
    def detect_calls(self, calls):
        self.windows.append([(t["speaker"], t["text"]) for t in calls[0]])
        return [[[] for _ in c] for c in calls]


def mk(**kw):
    rec = Rec()
    return Gateway(detector=rec, audit_detector=Detector(use_rules=True, use_model=False), llm=lambda m: "ok", sweep_interval=None, **kw), rec


def test_a_remembered_bot_line_is_the_previous_turn_of_the_next_customer_message():
    gw, rec = mk()
    assert gw.remember_turn("c1", "Agent", "May I know your name?", borrower_id="b1") is True
    gw.handle("c1", "Customer", "Pooja.", borrower_id="b1", purpose="loan_collection")
    assert rec.windows[-1] == [("Agent", "May I know your name?"), ("Customer", "Pooja.")], rec.windows[-1]


def test_without_it_the_window_has_no_bot_line():
    gw, rec = mk()
    gw.handle("c1", "Customer", "Pooja.", borrower_id="b1", purpose="loan_collection")
    assert rec.windows[-1] == [("Customer", "Pooja.")]


def test_the_window_stays_bounded():
    gw, rec = mk()
    for i in range(30):
        gw.remember_turn("c1", "Agent", f"line {i}", borrower_id="b1")
    gw.handle("c1", "Customer", "ok", borrower_id="b1", purpose="loan_collection")
    assert len(rec.windows[-1]) <= 7 and rec.windows[-1][-2] == ("Agent", "line 29")


def test_bad_input_is_refused_not_remembered():
    gw, rec = mk()
    assert gw.remember_turn("c1", "Agent", "", borrower_id="b1") is False
    assert gw.remember_turn("c1", "Agent", "x" * (MAX_MESSAGE_CHARS + 1), borrower_id="b1") is False
    assert gw.remember_turn("c1", "Agent", "a\ud800b", borrower_id="b1") is False
    assert gw.remember_turn("bad id with spaces", "Agent", "hi", borrower_id="b1") is False
    assert gw.remember_turn("c1", "Agent", 5, borrower_id="b1") is False
    gw.handle("c1", "Customer", "ok", borrower_id="b1", purpose="loan_collection")
    assert rec.windows[-1] == [("Customer", "ok")]


def test_it_runs_no_detector_and_no_model():
    gw, rec = mk()
    gw.remember_turn("c1", "Agent", "May I know your name?", borrower_id="b1")
    assert rec.windows == []


def test_the_bare_name_is_masked_end_to_end_with_the_real_context_path():
    from layer1_detection.test_context import FakeM, name_after_question
    from layer1_detection.model import ModelDetector
    det = Detector(use_rules=True, use_model=False)
    md = ModelDetector(backend="onnx_int8", cache=False); md.m = FakeM(name_after_question); det.model = md
    det.model_last_only = True
    seen = []
    gw = Gateway(detector=det, audit_detector=Detector(use_rules=True, use_model=False), llm=lambda m: (seen.append(m), "noted")[1], sweep_interval=None)
    gw.remember_turn("c1", "Agent", "May I know your name?", borrower_id="b1")
    out = gw.handle("c1", "Customer", "Pooja.", borrower_id="b1", purpose="loan_collection")
    assert out["status"] == "ok" and seen and "Pooja" not in seen[0], (out.get("status"), seen)


def test_a_second_gateway_process_sees_it_through_the_shared_context():
    from layer3_gateway.vault_client import VaultClient
    v = VaultClient(ephemeral=True)
    g1, r1 = mk(vault=v); g2, r2 = mk(vault=v)
    g1.handle("c1", "Customer", "hello", borrower_id="b1", purpose="loan_collection")
    g1.remember_turn("c1", "Agent", "May I know your name?", borrower_id="b1")
    g2.handle("c1", "Customer", "Pooja.", borrower_id="b1", purpose="loan_collection")
    assert ("Agent", "May I know your name?") in r2.windows[-1], r2.windows[-1]


def main():
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for n, f in tests:
        try:
            f(); print("PASS", n)
        except Exception:                                    # noqa: BLE001
            failed += 1; print("FAIL", n); traceback.print_exc(limit=2)
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
