"""The console's Database screen: the read-only /api/db/* endpoints over a demo workspace in PostgreSQL mode (real layers, throwaway schemas, dropped afterwards).
Needs a PostgreSQL server (skipped, and reported SKIPPED, without one):
   COMPLIANCE_TEST_DB_URL='postgresql://USER@/DBNAME?host=/var/run/postgresql' python -m layer8_demo.test_db_showcase      (falls back to VAULT_TEST_DB_URL)"""
import contextlib
import json
import os
import sys
import traceback
import uuid
import warnings

import psycopg

from shared.compliance_db import config_from_url
from shared.compliance_db.schema import ensure_schema

warnings.filterwarnings("ignore")
URL = os.environ.get("COMPLIANCE_TEST_DB_URL") or os.environ.get("VAULT_TEST_DB_URL")
ENV = {"AUDIT_HMAC_KEY": "a" * 32, "LINEAGE_HMAC_KEY": "l" * 32}
SECRETS = ("ABCPK1234L", "ramesh.k@example.com", "Ramesh")          # raw values typed in the test conversation


class Skip(Exception):
    pass


@contextlib.contextmanager
def pg_demo():
    if not URL:
        raise Skip("no PostgreSQL URL")
    tag = uuid.uuid4().hex[:8]
    sep = "&" if "?" in URL else "?"
    cfg = config_from_url(URL + sep + f"schema=pdc_{tag}&logs_schema=pdl_{tag}")
    with psycopg.connect(cfg.dsn, autocommit=True) as c:
        ensure_schema(c, cfg)
    keys = ("COMPLIANCE_DB_URL", "VAULT_DB_URL", "DEMO_NO_BROWSER", *ENV)
    old = {k: os.environ.get(k) for k in keys}
    os.environ.update({"COMPLIANCE_DB_URL": URL + sep + f"schema={cfg.comp_schema}&logs_schema={cfg.logs_schema}", "VAULT_DB_URL": URL + sep + f"schema=pdv_{tag}", "DEMO_NO_BROWSER": "1", **ENV})
    import layer8_demo.server as srv
    from starlette.testclient import TestClient
    saved = (srv.DET["det"], srv.WS["ws"])
    try:
        if srv.DET["det"] is None:
            srv.DET["det"] = srv.RecordingDetector(srv.make_detector(model=True))
        ws = srv.WS["ws"] = srv.Workspace()
        yield srv, ws, TestClient(srv.app), cfg, f"pdv_{tag}"                 # no `with`: the app's start-up (detector, seeding) is not re-run
    finally:
        srv.DET["det"], srv.WS["ws"] = saved
        for k, v in old.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
        with psycopg.connect(cfg.dsn, autocommit=True) as c:
            for s in (cfg.comp_schema, cfg.logs_schema, f"pdv_{tag}"):
                c.execute(f"DROP SCHEMA IF EXISTS {s} CASCADE")


def H(user): return {"x-user": user}


def seeded(srv, ws):
    """Two borrowers with real messages through the real pipeline."""
    a = ws.add("Ramesh Kumar"); b = ws.add("Priya Nair")
    for s_, text in ((a, "My PAN is ABCPK1234L and my email is ramesh.k@example.com"), (a, "Please call me back about the EMI"), (b, "my email is priya.n@example.com")):
        srv._message(s_, srv.Msg(text=text, speaker="Customer"))
    return a, b


def test_overview_lists_every_schema_and_table_with_counts_and_is_open_to_every_role():
    with pg_demo() as (srv, ws, c, cfg, vs):
        a, b = seeded(srv, ws)
        r = c.get("/api/db/overview", headers=H("asha")); assert r.status_code == 200, r.text
        d = r.json(); assert d["enabled"] is True and d["groups"][0]["key"] == "demo"
        by = {s["role"]: {t["name"]: t for t in s["tables"]} for s in d["groups"][0]["schemas"]}
        assert set(by) == {"vault", "compliance", "masked"}, set(by)
        assert {"vault_records", "token_mappings", "borrower_keys"} <= set(by["vault"]) and {"l5_refs", "l7_audit_log", "l4_consents", "l4_write_decisions"} <= set(by["compliance"])
        assert {"logs", "vectors", "eval_sets", "calls"} <= set(by["masked"])
        assert by["masked"]["logs"]["rows"] >= 3 and by["compliance"]["l5_refs"]["rows"] >= 3 and by["vault"]["vault_records"]["rows"] >= 3
        assert by["masked"]["logs"]["comment"] and by["compliance"]["l4_write_decisions"]["kind"] == "view", "descriptions and the table / view kind come from the catalogue"


def test_the_summary_headline_numbers_and_the_role_gate():
    with pg_demo() as (srv, ws, c, cfg, vs):
        seeded(srv, ws)
        assert c.get("/api/db/summary", headers=H("asha")).status_code == 403, "an agent cannot read stored data"
        d = c.get("/api/db/summary", headers=H("vikram")).json()
        assert d["vault_in_postgres"] and d["encrypted_values"] >= 3 and d["masked"]["logs"] >= 3 and d["borrowers"] == 2 and d["audit_records"] > 0 and d["borrower_keys"].get("ACTIVE") == 2
        assert d["tokens_by_type"] and d["audit_head"], d


def test_a_table_is_paged_and_encrypted_columns_never_come_back_as_bytes():
    with pg_demo() as (srv, ws, c, cfg, vs):
        seeded(srv, ws)
        d = c.get("/api/db/table", params={"schema": vs, "table": "vault_records", "limit": 2}, headers=H("vikram")).json()
        cols = [x["name"] for x in d["columns"]]; assert len(d["rows"]) == 2 and d["total"] >= 3 and d["limit"] == 2
        ct = d["rows"][0][cols.index("ciphertext")]; assert isinstance(ct, str) and ct.startswith("‹") and "B›" in ct and len(ct) < 40, "length and a hex prefix only"
        k = c.get("/api/db/table", params={"schema": vs, "table": "borrower_keys"}, headers=H("vikram")).json()
        assert all(str(r[[x["name"] for x in k["columns"]].index("wrapped_dek")]).startswith("‹") for r in k["rows"]), "wrapped keys are never returned"
        p2 = c.get("/api/db/table", params={"schema": vs, "table": "vault_records", "limit": 2, "offset": 2}, headers=H("vikram")).json()
        assert p2["offset"] == 2 and p2["rows"] and p2["rows"][0] != d["rows"][0], "paging moves"
        assert c.get("/api/db/table", params={"schema": vs, "table": "vault_records"}, headers=H("asha")).status_code == 403


def test_only_the_groups_own_tables_can_be_read():
    with pg_demo() as (srv, ws, c, cfg, vs):
        for schema, table in (("pg_catalog", "pg_authid"), ("public", "anything"), ("information_schema", "tables"), (cfg.comp_schema, "no_such_table"),
                              (cfg.comp_schema, "l7_audit_log; DROP TABLE x"), (cfg.comp_schema + '"; --', "l7_audit_log")):
            r = c.get("/api/db/table", params={"schema": schema, "table": table}, headers=H("vikram"))
            assert r.status_code == 404, (schema, table, r.status_code)
        assert c.get("/api/db/table", params={"schema": cfg.comp_schema, "table": "l7_audit_log", "group": "nope"}, headers=H("vikram")).status_code == 404


def test_one_borrower_shows_tokens_key_and_stored_copies_and_no_raw_value_appears_anywhere():
    with pg_demo() as (srv, ws, c, cfg, vs):
        a, b = seeded(srv, ws)
        lst = c.get("/api/db/borrowers", headers=H("vikram")).json()["borrowers"]; assert {x["id"] for x in lst} == {a.B, b.B} and all(x["conversations"] == 1 for x in lst)
        d = c.get("/api/db/borrower", params={"id": a.B}, headers=H("vikram")).json()
        assert d["state"] == "ACTIVE" and d["key"]["status"] == "ACTIVE" and d["encrypted_values"] >= 2 and d["stored_copies"]["logs"] >= 2 and d["conversations"] == [a.CID]
        assert d["tokens"] and all(t["token"].startswith("<") for ts in d["tokens"].values() for t in ts), "tokens, not values"
        assert d["lineage_refs"].get("log", 0) >= 2
        assert c.get("/api/db/borrower", params={"id": "B-nobody"}, headers=H("vikram")).status_code == 404
        blob = json.dumps([c.get("/api/db/table", params={"schema": s, "table": t, "limit": 100}, headers=H("vikram")).json() for s, t in
                           ((cfg.logs_schema, "logs"), (cfg.comp_schema, "l7_audit_log"), (cfg.comp_schema, "l5_refs"), (vs, "token_mappings"), (vs, "vault_records"))] + [d])
        assert not [x for x in SECRETS if x in blob], "no raw value is reachable through this screen"
        ws.reg.forget_borrower(a.B); ws.reg.save()
        assert c.get("/api/db/borrower", params={"id": a.B}, headers=H("vikram")).status_code in (200, 404)


def test_call_records_are_listed_with_the_parsed_disposition():
    with pg_demo() as (srv, ws, c, cfg, vs):
        a, _ = seeded(srv, ws)
        assert c.get("/api/db/calls", headers=H("vikram")).json()["total"] == 0
        assert ws.record_call(a, "call-t1", json.dumps({"disposition": "PROMISE_TO_PAY", "will_pay": "yes", "promised_amount": "Rs 4,200", "promised_date": "the 7th", "reason": "committed", "evidence": []}),
                              {"channel": "voice", "language": "English", "status": "ended", "end_reason": None, "turns": 6, "started": 1.0, "ended": 2.0, "disposition_error": None}) is True
        assert ws.record_call(a, "call-t2", "gateway_blocked:over_masking", {"channel": "chat", "language": "Hindi", "status": "ended", "turns": 2, "disposition_error": "gateway_blocked:over_masking"}) is True
        d = c.get("/api/db/calls", headers=H("vikram")).json()
        assert d["total"] == 2 and d["by_disposition"] == {"PROMISE_TO_PAY": 1}, d
        first = next(x for x in d["calls"] if x["call"] == "call-t1")
        assert first["disposition"] == "PROMISE_TO_PAY" and first["promised_amount"] == "Rs 4,200" and first["turns"] == 6 and first["channel"] == "voice"
        assert next(x for x in d["calls"] if x["call"] == "call-t2")["error"] == "gateway_blocked:over_masking"


def test_raw_next_to_masked_works_for_the_corpus_run_when_it_exists_and_is_refused_otherwise():
    with pg_demo() as (srv, ws, c, cfg, vs):
        assert c.get("/api/db/compare", params={"group": "demo"}, headers=H("vikram")).status_code == 404, "this server has no raw copy"
        groups = {g["key"]: g for g in c.get("/api/db/overview", headers=H("asha")).json()["groups"]}
        if "corpus" not in groups or not groups["corpus"]["has_raw"]:
            return
        d = c.get("/api/db/compare", params={"group": "corpus", "conv": "random"}, headers=H("vikram")).json()
        assert d["raw_text"] and d["masked_turns"] and d["conversation"] and d["borrower_id"], d.keys()
        assert any("<" in t["text"] for t in d["masked_turns"]) or not d["tokens"]


def test_a_schema_from_an_older_version_without_every_store_table_still_works():
    with pg_demo() as (srv, ws, c, cfg, vs):
        a, _ = seeded(srv, ws)
        with psycopg.connect(cfg.dsn, autocommit=True) as con:                          # what the corpus run's schemas looked like before the vector / eval / call stores existed
            for t in ("vectors", "eval_sets", "calls"):
                con.execute(f"DROP TABLE {cfg.logs_schema}.{t} CASCADE")                   # CASCADE: the per-borrower views depend on these tables (an older schema has neither)
        d = c.get("/api/db/summary", headers=H("vikram")); assert d.status_code == 200, d.text
        assert d.json()["masked"]["vectors"] == 0 and d.json()["masked"]["calls"] == 0 and d.json()["masked"]["logs"] >= 3
        assert c.get("/api/db/calls", headers=H("vikram")).json() == {"group": "demo", "total": 0, "by_disposition": {}, "calls": []}
        b = c.get("/api/db/borrower", params={"id": a.B}, headers=H("vikram")); assert b.status_code == 200 and set(b.json()["stored_copies"]) == {"logs"}, b.text
        ov = c.get("/api/db/overview", headers=H("asha")).json(); names = {t["name"] for s_ in ov["groups"][0]["schemas"] for t in s_["tables"]}
        assert "logs" in names and "calls" not in names


def test_the_borrower_views_show_everything_and_after_an_erasure_only_the_proof_rows_remain():
    with pg_demo() as (srv, ws, c, cfg, vs):
        a, b = seeded(srv, ws); M = cfg.logs_schema
        def rows(sql):
            with psycopg.connect(cfg.dsn, autocommit=True) as con:
                return con.execute(sql).fetchall()
        rec_sql = (f"SELECT state, key_status, encrypted_values, masked_messages, vectors, lineage_refs, tokens::text, masked_conversation, encrypted_records::text, case_no "
                   f"FROM {M}.borrower_record WHERE borrower_id = '{a.B}'")
        before = rows(rec_sql)[0]
        assert before[0] == "ACTIVE" and before[1] == "ACTIVE" and before[2] >= 2 and before[3] == 2 and before[4] == 2 and before[5] == 6 and before[9] == a.case, before
        assert "<PAN_1>" in before[6] and "<EMAIL_1>" in before[6] and "<" in before[7] and before[8].count("ciphertext") == before[2]
        assert not [x for x in SECRETS if x in str(before)], "the record shows placeholders and ciphertext prefixes, never a raw value"
        fp = lambda: {r[0] for r in rows(f"SELECT store FROM {M}.borrower_footprint WHERE borrower_id = '{a.B}'")}
        assert {"vault.borrower_keys", "vault.borrower_state", "vault.vault_records", "vault.token_mappings", "vault.vault_context", "masked.logs", "masked.vectors", "lineage.l5_refs", "case.l8_cases"} <= fp()
        assert rows(f"SELECT count(*) FROM {M}.borrower_footprint WHERE borrower_id = '{a.B}' AND (record_id LIKE '%{b.sid}%' OR detail LIKE '%{b.sid}%')") == [(0,)], "another borrower's records are not in this footprint"
        assert rows(f"SELECT count(*) FROM {M}.borrower_record") == [(2,)]
        r = c.post("/api/privacy/requests", headers=H("asha"), json={"sid": a.sid, "reason": "borrower_request", "note": ""}).json()["request_id"]
        assert c.post(f"/api/privacy/requests/{r}/recommend", headers=H("rohit"), json={"note": "ok"}).status_code == 200
        assert c.post(f"/api/privacy/requests/{r}/approve", headers=H("meera"), json={"note": "ok"}).json()["state"] == "EXECUTED"
        assert rows(rec_sql) == [], "after the erasure the borrower_record query returns NOTHING for this borrower"
        assert rows(f"SELECT count(*) FROM {M}.borrower_record") == [(1,)], "and the other borrower is the only one left in the view"
        assert fp() == {"vault.borrower_keys", "vault.borrower_state", "case.l8_cases"}, "only the proof rows are left: key DESTROYED, state ERASED, case ERASED"
        assert rows(f"SELECT detail FROM {M}.borrower_footprint WHERE borrower_id = '{a.B}' AND store = 'vault.borrower_keys'")[0][0].endswith("key bytes gone")
        assert rows(f"SELECT state FROM {M}.borrower_record WHERE borrower_id = '{b.B}'") == [("ACTIVE",)], "the other borrower is untouched"


def test_without_postgres_mode_the_screen_says_so_instead_of_failing():
    import layer8_demo.server as srv
    from starlette.testclient import TestClient
    old = os.environ.pop("COMPLIANCE_DB_URL", None); os.environ["DEMO_NO_BROWSER"] = "1"
    saved = (srv.DET["det"], srv.WS["ws"])
    try:
        if srv.DET["det"] is None:
            srv.DET["det"] = srv.RecordingDetector(srv.make_detector(model=True))
        srv.WS["ws"] = srv.Workspace(); c = TestClient(srv.app)
        d = c.get("/api/db/overview", headers=H("asha")).json(); assert d["enabled"] is False and "PostgreSQL" in d["message"]
        assert c.get("/api/db/summary", headers=H("vikram")).status_code == 409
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
