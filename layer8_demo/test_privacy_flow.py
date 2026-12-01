"""The maker-checker privacy-request workflow of the demo server (initiate -> recommend -> approve -> the erasure agent runs).   python -m layer8_demo.test_privacy_flow"""
import sys
import threading
import traceback

from layer8_demo.test_discover import H, setup


def _to_recommended(c, sid):
    rid = c.post("/api/privacy/requests", headers=H(), json={"sid": sid, "reason": "borrower_request", "note": ""}).json()["request_id"]
    assert c.post(f"/api/privacy/requests/{rid}/recommend", headers=H("rohit"), json={"note": "ok"}).status_code == 200
    return rid


def _steps(c, rid):
    return [h["step"] for h in c.get(f"/api/privacy/requests/{rid}", headers=H("meera")).json()["history"]]


def test_an_approval_that_cannot_run_leaves_the_request_recommended_and_records_nothing():
    """1 Dec audit: the server wrote the 'approved' step and set APPROVED, THEN found 'nothing to erase yet': the request stayed APPROVED forever (reject, re-approve and a new request all
    returned 409), with an approval in the audit chain for an erasure that never ran."""
    srv, ws, c = setup()
    a = ws.add("Ramesh Kumar")                                              # a case with no messages
    rid = _to_recommended(c, a.sid)
    r = c.post(f"/api/privacy/requests/{rid}/approve", headers=H("meera"), json={"note": "ok"})
    assert r.status_code == 400, r.text
    got = c.get(f"/api/privacy/requests/{rid}", headers=H("meera")).json()
    assert got["state"] == "RECOMMENDED" and "approved" not in _steps(c, rid), (got["state"], _steps(c, rid))
    assert not [x for x in ws.audit.records() if x.get("event") == "PRIVACY_REQUEST_APPROVED" and x.get("request_id") == rid], "no approval was recorded for an erasure that did not run"
    srv._message(a, srv.Msg(text="My PAN is ABCPK1234L", speaker="Customer"))                  # once there is something to erase ...
    assert c.post(f"/api/privacy/requests/{rid}/approve", headers=H("meera"), json={"note": "ok"}).status_code == 200      # ... the SAME request goes through
    assert c.get(f"/api/privacy/requests/{rid}", headers=H("meera")).json()["state"] == "EXECUTED"


def test_two_simultaneous_approvals_run_the_erasure_once_and_the_request_stays_executed():
    """1 Dec audit: the state check was outside the lock; three simultaneous approvals gave [200, 409, 409], two 'approved' steps, two PRIVACY_REQUEST_APPROVED records, and the final state flipped
    from EXECUTED back to APPROVED."""
    srv, ws, c = setup()
    a = ws.add("Ramesh Kumar"); srv._message(a, srv.Msg(text="My PAN is ABCPK1234L", speaker="Customer"))
    rid = _to_recommended(c, a.sid)
    from starlette.testclient import TestClient
    codes = []

    def go():
        codes.append(TestClient(srv.app).post(f"/api/privacy/requests/{rid}/approve", headers=H("meera"), json={"note": "ok"}).status_code)
    ts = [threading.Thread(target=go) for _ in range(3)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sorted(codes) == [200, 409, 409], codes
    assert c.get(f"/api/privacy/requests/{rid}", headers=H("meera")).json()["state"] == "EXECUTED"
    assert _steps(c, rid).count("approved") == 1, _steps(c, rid)
    assert len([x for x in ws.audit.records() if x.get("event") == "PRIVACY_REQUEST_APPROVED" and x.get("request_id") == rid]) == 1


def test_the_erasure_proof_and_the_audit_view_show_that_the_record_is_signed_and_flag_a_forged_one():
    """1 Dec audit: erasure records are now signed by the erasure process; the proof and the audit screen say so, and a record somebody appended by hand is flagged."""
    srv, ws, c = setup()
    a = ws.add("Ramesh Kumar"); srv._message(a, srv.Msg(text="My PAN is ABCPK1234L", speaker="Customer"))
    rid = _to_recommended(c, a.sid)
    assert c.post(f"/api/privacy/requests/{rid}/approve", headers=H("meera"), json={"note": "ok"}).status_code == 200
    res = c.get(f"/api/privacy/requests/{rid}", headers=H("meera")).json()["result"]
    assert res["signature"] == "valid" and "signature: VALID" in res["proof"], (res.get("signature"), res["proof"][-400:])
    full = c.get("/api/audit/full", headers=H("vikram", sid=a.sid)).json()
    assert full["erasure_signatures"] == {"ok": True, "bad_seq": None, "reason": "erasure_records_signed"}, full["erasure_signatures"]
    assert [r["_verify"].get("sig") for r in full["records"] if r.get("type") == "erasure"] == ["valid"]
    ws.audit.append({"type": "erasure", "request_id": "FORGED", "borrower_hash": "x", "status": "ERASED_VERIFIED", "passes": 1, "stores": [], "vault": {"key_destroyed": True}, "escalate": False})
    full = c.get("/api/audit/full", headers=H("vikram", sid=a.sid)).json()
    assert full["chain"]["ok"] is True and full["erasure_signatures"]["ok"] is False and full["erasure_signatures"]["reason"] == "unsigned_erasure_record", full["erasure_signatures"]
    assert [r["_verify"].get("sig") for r in full["records"] if r.get("type") == "erasure"] == ["valid", "unsigned"]


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]; bad = 0
    for name, fn in tests:
        try: fn(); print("PASS", name)
        except Exception: bad += 1; print("FAIL", name); traceback.print_exc()
    print(f"\n{len(tests) - bad} passed, {bad} failed"); sys.exit(1 if bad else 0)
