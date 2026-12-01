"""GET /api/erasure/discover: the READ-ONLY dry run of the erasure agent's Discover step that the console's walkthrough plays. File mode (no database needed).
   python -m layer8_demo.test_discover"""
import os
import sys
import traceback
import warnings

warnings.filterwarnings("ignore")


def setup():
    os.environ.pop("COMPLIANCE_DB_URL", None)
    os.environ["DEMO_NO_BROWSER"] = "1"
    import layer8_demo.server as srv
    from starlette.testclient import TestClient
    if srv.DET["det"] is None:
        srv.DET["det"] = srv.RecordingDetector(srv.make_detector(model=True))
    ws = srv.WS["ws"] = srv.Workspace()
    return srv, ws, TestClient(srv.app)


def H(user="asha", sid=None):
    return {"x-user": user, **({"x-case": sid} if sid else {})}


def counts(ws, s):
    return {"stores": {a.name: a.count() for a in ws.adapters.values()}, "vault": len(s.vault.entries_for_borrower(s.B)), "key": s.vault.has_key(s.B), "erased": s.erased}


def test_discover_finds_every_copy_including_the_unregistered_ones_and_deletes_nothing():
    srv, ws, c = setup()
    a = ws.add("Ramesh Kumar"); b = ws.add("Priya Nair")
    for s_, t in ((a, "My PAN is ABCPK1234L and my email is ramesh.k@example.com"), (a, "Please call me back"), (b, "my email is priya.n@example.com")):
        srv._message(s_, srv.Msg(text=t, speaker="Customer"))
    assert c.post("/api/plant", headers=H(sid=a.sid), json={}).status_code == 200
    before = counts(ws, a)
    d = c.get("/api/erasure/discover", headers=H(sid=a.sid)); assert d.status_code == 200, d.text
    d = d.json()
    assert set(d) == {"stores", "conversations", "hits", "methods", "new_stores"} and a.CID in d["conversations"] and b.CID not in d["conversations"]
    assert {"logs", "vector_store", "eval_sets"} <= set(d["stores"])
    ev = {h["evidence"] for h in d["hits"]}; assert "registry" in ev, "the registered copies are found through lineage"
    assert any(h["evidence"] != "registry" for h in d["hits"]), "and the planted copies the registry does not know about are found by the other sweeps"
    assert all(set(h) >= {"store", "id", "evidence", "strength"} and h["strength"] in ("certain", "probabilistic", "ambiguous") for h in d["hits"])
    ids = {h["id"] for h in d["hits"]}; assert any(i.startswith("log-") for i in ids) and not [i for i in ids if str(b.case) in i.split("-")[1:2]], "only this borrower's copies"
    assert "ABCPK1234L" not in str(d) and "ramesh.k@example.com" not in str(d), "ids and evidence kinds, never a value"
    assert counts(ws, a) == before, "a dry run deletes nothing: stores, vault entries, key and state are exactly as before"
    assert c.get("/api/erasure/discover", headers=H(sid=a.sid)).json()["hits"] == d["hits"], "and it is repeatable"


def test_an_erased_borrower_cannot_be_previewed():
    srv, ws, c = setup()
    a = ws.add("Ramesh Kumar"); srv._message(a, srv.Msg(text="My PAN is ABCPK1234L", speaker="Customer"))
    r = c.post("/api/privacy/requests", headers=H(), json={"sid": a.sid, "reason": "borrower_request", "note": ""}).json()["request_id"]
    c.post(f"/api/privacy/requests/{r}/recommend", headers=H("rohit"), json={"note": "ok"}); assert c.post(f"/api/privacy/requests/{r}/approve", headers=H("meera"), json={"note": "ok"}).status_code == 200
    assert c.get("/api/erasure/discover", headers=H(sid=a.sid)).status_code == 409


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]; bad = 0
    for name, fn in tests:
        try: fn(); print("PASS", name)
        except Exception: bad += 1; print("FAIL", name); traceback.print_exc()
    print(f"\n{len(tests) - bad} passed, {bad} failed"); sys.exit(1 if bad else 0)
