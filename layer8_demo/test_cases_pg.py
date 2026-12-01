"""The console's borrower CASES and privacy REQUESTS are database records (PostgreSQL mode): they survive a restart, case numbers continue, an erased case stays erased and loses its initials
and profile, and no name or typed note reaches the tables. A "restart" here is a brand-new Workspace with nothing in memory against the same database.
Needs a PostgreSQL server (skipped, and reported SKIPPED, without one):
   COMPLIANCE_TEST_DB_URL='postgresql://USER@/DBNAME?host=/var/run/postgresql' python -m layer8_demo.test_cases_pg      (falls back to VAULT_TEST_DB_URL)"""
import json
import os
import sys
import traceback

import psycopg

from layer8_demo.test_db_showcase import H, Skip, pg_demo, seeded

NOTE = "caller said the number is 9845012345 and is Ramesh's wife"


def q(cfg, sql):
    with psycopg.connect(cfg.dsn, autocommit=True) as c:
        return c.execute(sql).fetchall()


def restart(srv):
    srv.WS["ws"] = srv.Workspace()
    return srv.WS["ws"]


def cases(c):
    return {x["sid"]: x for x in c.get("/api/cases", headers=H("asha")).json()}


def test_the_case_list_comes_from_the_database_and_survives_a_restart():
    with pg_demo() as (srv, ws, c, cfg, vs):
        a, b = seeded(srv, ws)
        before = cases(c)
        assert [r[0] for r in q(cfg, f"SELECT case_no FROM {cfg.comp_schema}.l8_cases ORDER BY case_no")] == [a.case, b.case], "each case is a row"
        ws2 = restart(srv)
        after = cases(c)
        assert ws2 is not ws and set(before) == set(after) == {a.sid, b.sid}
        for sid in before:
            for k in ("case", "hash", "messages", "state", "conversation", "borrower", "profile", "initials", "values", "key_present", "planted"):
                assert before[sid][k] == after[sid][k], (sid, k, before[sid][k], after[sid][k])
        assert after[a.sid]["initials"] == "RK" and after[b.sid]["initials"] == "PN" and after[a.sid]["key_present"] is True, "chips like 'Case 1057 · RK' come from the table"
        d = c.get(f"/api/case/{a.sid}", headers=H("asha")).json()
        assert len(d["history"]) == 2 and all(h["status"] == "ok" and h["text"] == "" and h["restored"] for h in d["history"]), "rebuilt from the masked records: no typed text"
        saw = " ".join(h["l3"]["llm_saw"] for h in d["history"]); assert "<PAN_1>" in saw or "<EMAIL_1>" in saw or "<" in saw
        assert not [x for x in ("ABCPK1234L", "ramesh.k@example.com") if x in json.dumps(d)], "the restored view holds no raw value"
        assert d["summary"]["preview"], "the case preview is the masked text"
        new = ws2.add("Third Person")
        assert new.case == max(a.case, b.case) + 1, "case numbers continue after the highest one in the database"
        assert [r[0] for r in q(cfg, f"SELECT case_no FROM {cfg.comp_schema}.l8_cases ORDER BY case_no")][-1] == new.case


def test_no_name_is_stored_only_initials():
    with pg_demo() as (srv, ws, c, cfg, vs):
        seeded(srv, ws)
        blob = json.dumps(q(cfg, f"SELECT * FROM {cfg.comp_schema}.l8_cases"), default=str) + json.dumps(q(cfg, f"SELECT * FROM {cfg.comp_schema}.l8_privacy_requests"), default=str)
        assert not [x for x in ("Ramesh", "Kumar", "Priya", "Nair") if x in blob], "no name in the case tables"
        assert '"RK"' in blob and '"PN"' in blob


def test_an_erased_case_stays_erased_after_a_restart_and_its_request_is_remembered_without_the_note():
    with pg_demo() as (srv, ws, c, cfg, vs):
        a, b = seeded(srv, ws)
        r = c.post("/api/privacy/requests", headers=H("asha"), json={"sid": a.sid, "reason": "borrower_request", "note": NOTE}); assert r.status_code == 200, r.text
        rid = r.json()["request_id"]
        assert c.post(f"/api/privacy/requests/{rid}/recommend", headers=H("rohit"), json={"note": NOTE}).status_code == 200
        ap = c.post(f"/api/privacy/requests/{rid}/approve", headers=H("meera"), json={"note": NOTE}); assert ap.status_code == 200 and ap.json()["state"] == "EXECUTED", ap.text
        row = q(cfg, f"SELECT state, initials, profile, last_erasure IS NOT NULL, erased_at IS NOT NULL FROM {cfg.comp_schema}.l8_cases WHERE sid = '{a.sid}'")[0]
        assert row == ("ERASED", None, None, True, True), "erasure wiped the initials and profile and kept the ids and state"
        assert q(cfg, f"SELECT initials FROM {cfg.comp_schema}.l8_cases WHERE sid = '{b.sid}'") == [("PN",)], "the other case is untouched"
        stored = json.dumps(q(cfg, f"SELECT history, result, state FROM {cfg.comp_schema}.l8_privacy_requests"), default=str)
        assert "9845012345" not in stored and "Ramesh" not in stored and NOTE not in stored, "the free-text note is not stored"
        ws2 = restart(srv)
        after = cases(c)
        assert after[a.sid]["state"] == "ERASED" and after[a.sid]["initials"] == "" and after[a.sid]["key_present"] is False and after[b.sid]["state"] == "ACTIVE"
        hist = c.get(f"/api/case/{a.sid}", headers=H("asha")).json()["history"]; assert hist and all(h["status"] == "erased" for h in hist), "an erased case shows only that its messages existed"
        reqs = c.get("/api/privacy/requests", headers=H("vikram")).json()
        assert [x["request_id"] for x in reqs] == [rid] and reqs[0]["state"] == "EXECUTED" and reqs[0]["status"] == "ERASED_VERIFIED" and reqs[0]["case"] == a.case
        assert [h["step"] for h in reqs[0]["history"]] == ["initiated", "recommended", "approved"] and all(h["note"] == "" for h in reqs[0]["history"]), "who did what is remembered, the note is not"
        assert ws2.privacy[0]["state"] == "EXECUTED"
        # an erased case cannot be erased again, a still-active one can still be handled after the restart
        assert c.post("/api/privacy/requests", headers=H("asha"), json={"sid": a.sid, "reason": "borrower_request", "note": ""}).status_code == 409
        assert c.post("/api/privacy/requests", headers=H("asha"), json={"sid": b.sid, "reason": "consent_withdrawn", "note": ""}).status_code == 200


def test_sample_cases_are_seeded_once_not_on_every_restart():
    with pg_demo() as (srv, ws, c, cfg, vs):
        assert not ws.borrowers
        srv.seed_workspace(); first = {s.sid for s in ws.borrowers.values()}
        assert len(first) == 4 and len(q(cfg, f"SELECT 1 FROM {cfg.comp_schema}.l8_cases")) == 4
        ws2 = restart(srv); srv.seed_workspace()
        assert {s.sid for s in ws2.borrowers.values()} == first and len(q(cfg, f"SELECT 1 FROM {cfg.comp_schema}.l8_cases")) == 4, "the second start reuses the cases in the database"
        assert ws2.last is not None and not ws2.last.erased


def test_file_mode_is_unchanged():
    import layer8_demo.server as srv
    old = os.environ.pop("COMPLIANCE_DB_URL", None); os.environ["DEMO_NO_BROWSER"] = "1"
    saved = (srv.DET["det"], srv.WS["ws"])
    try:
        if srv.DET["det"] is None:
            srv.DET["det"] = srv.RecordingDetector(srv.make_detector(model=True))
        ws = srv.WS["ws"] = srv.Workspace()
        assert ws.cases is None
        s = ws.add("Asha Patel"); assert s.initials == "AP" and ws.save_case(s) is None and srv.case_summary(s)["initials"] == "AP"
    finally:
        srv.DET["det"], srv.WS["ws"] = saved
        if old is not None: os.environ["COMPLIANCE_DB_URL"] = old


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]; bad = skipped = 0
    for name, fn in tests:
        try: fn(); print("PASS", name)
        except Skip: skipped += 1; print("SKIPPED", name, "(needs PostgreSQL: set COMPLIANCE_TEST_DB_URL)")
        except Exception: bad += 1; print("FAIL", name); traceback.print_exc()
    print(f"\n{len(tests) - bad - skipped} passed, {bad} failed, {skipped} skipped"); sys.exit(1 if bad else 0)
