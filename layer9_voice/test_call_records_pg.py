"""A finished call's record in PostgreSQL (the demo workspace in PostgreSQL mode, the voice layer driven offline with a fake model - the same harness as test_voice.py).
The record goes through the consent guard, is registered in lineage and sits in the 'calls' store; an erasure of the borrower must remove it.
Needs a PostgreSQL server (skipped, and reported SKIPPED, without one):
   COMPLIANCE_TEST_DB_URL='postgresql://USER@/DBNAME?host=/var/run/postgresql' python -m layer9_voice.test_call_records_pg      (falls back to VAULT_TEST_DB_URL)"""
import contextlib
import json
import os
import sys
import traceback
import uuid
import warnings

import psycopg

from layer9_voice import bot, calls
from layer9_voice.test_voice import GOOD_REPLY, FakeChat, scripted
from shared.compliance_db import config_from_url
from shared.compliance_db.schema import ensure_schema

warnings.filterwarnings("ignore")
URL = os.environ.get("COMPLIANCE_TEST_DB_URL") or os.environ.get("VAULT_TEST_DB_URL")
ENV = {"AUDIT_HMAC_KEY": "a" * 32, "LINEAGE_HMAC_KEY": "l" * 32}


class Skip(Exception):
    pass


@contextlib.contextmanager
def pg_workspace():
    if not URL:
        raise Skip("no PostgreSQL URL")
    tag = uuid.uuid4().hex[:8]
    cfg = config_from_url(URL + ("&" if "?" in URL else "?") + f"schema=pvc_{tag}&logs_schema=pvl_{tag}")
    with psycopg.connect(cfg.dsn, autocommit=True) as c:
        ensure_schema(c, cfg)
    old = {k: os.environ.get(k) for k in ("COMPLIANCE_DB_URL", "DEMO_NO_BROWSER", *ENV)}
    os.environ.update({"COMPLIANCE_DB_URL": URL + ("&" if "?" in URL else "?") + f"schema={cfg.comp_schema}&logs_schema={cfg.logs_schema}", "DEMO_NO_BROWSER": "1", **ENV})
    import layer8_demo.server as srv
    saved = (srv.DET["det"], srv.WS["ws"])
    try:
        if srv.DET["det"] is None:
            srv.DET["det"] = srv.RecordingDetector(srv.make_detector(model=True))
        srv.WS["ws"] = srv.Workspace()
        yield srv, cfg
    finally:
        srv.DET["det"], srv.WS["ws"] = saved
        for k, v in old.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
        with psycopg.connect(cfg.dsn, autocommit=True) as c:
            c.execute(f"DROP SCHEMA IF EXISTS {cfg.comp_schema} CASCADE"); c.execute(f"DROP SCHEMA IF EXISTS {cfg.logs_schema} CASCADE")


def q(cfg, sql):
    with psycopg.connect(cfg.dsn, autocommit=True) as c:
        return c.execute(sql).fetchall()


def test_a_finished_call_is_stored_registered_in_lineage_and_erased_with_the_borrower():
    with pg_workspace() as (srv, cfg):
        ws = srv.WS["ws"]
        assert ws.pg is not None and ws.vecs is ws.pg.vectors and ws.evals is ws.pg.evals, "the demo uses the database stores"
        chat = FakeChat(scripted)
        ws.gw.llm = bot.CallLLM(chat, srv.Gateway._stub_llm)
        mgr = calls.CallManager(srv, chat=chat, stt=None, tts=None, borrowers=[
            {"id": "t-1", "name": "Voice Test Person", "phone": "+919845012345", "language": "English", "product": "Personal loan", "outstanding": 4200, "dpd": 12, "loan_last4": "4821"}])
        start = mgr.start("t-1"); cid = start["call_id"]
        mgr.turn(cid, "Yes this is me.")
        mgr.turn(cid, "My number is nine eight four five zero one two three four five.")
        mgr.turn(cid, "I will pay four thousand two hundred on the seventh, bye.")
        out = mgr.end(cid)
        assert out["disposition"] and out["disposition"]["disposition"] == GOOD_REPLY["disposition"], out
        call = mgr.get(cid); s = ws.borrowers[call.sid]
        rows = q(cfg, f"SELECT log_id, conversation_id, text, purpose, extra FROM {cfg.logs_schema}.calls")
        assert len(rows) == 1 and rows[0][0] == cid and rows[0][1] == s.CID and rows[0][3] == "collections", rows
        extra = rows[0][4]; assert extra["status"] == "ended" and extra["channel"] == "voice" and extra["turns"] == call.n and "borrower" not in json.dumps(extra).lower().replace("borrower_hash", "")
        assert GOOD_REPLY["disposition"] in rows[0][2], "the disposition text is what Layer 6's sweeps read"
        assert "9845" not in str(rows) and "nine eight four" not in str(rows).lower(), "no raw number in the stored call"
        assert q(cfg, f"SELECT borrower_id FROM {cfg.comp_schema}.l5_refs WHERE ref = 'call:{cid}'") == [(s.B,)], "registered in lineage under the case's borrower"
        assert (cid, "write_allowed") == q(cfg, f"SELECT record_id, decision FROM {cfg.comp_schema}.l4_write_decisions WHERE store = 'calls'")[0], "it went through the consent guard"
        assert ws.audit.verify_chain()[0]
        # erasure: the call record must go with the borrower's other copies
        from layer6_erasure.agent import build_agent, erase
        reg_, audit_, catalog_, own = ws.erasure_parts()
        app = build_agent(ws.root, ws.vault, reg_, audit_, registry_path=s.reg_path(), catalog_cls=catalog_)
        rec = erase(app, {"request_id": "ER-CALL", "borrower_id": s.B})["record"]
        assert rec["status"] == "ERASED_VERIFIED", rec
        assert q(cfg, f"SELECT count(*) FROM {cfg.logs_schema}.calls") == [(0,)] and q(cfg, f"SELECT count(*) FROM {cfg.logs_schema}.logs WHERE conversation_id = '{s.CID}'") == [(0,)]
        assert q(cfg, f"SELECT count(*) FROM {cfg.comp_schema}.l5_refs WHERE ref LIKE 'call:%'") == [(0,)] and ws.audit.verify_chain()[0]


def test_in_file_mode_ending_a_call_stores_nothing_extra():
    import layer8_demo.server as srv
    saved = (srv.DET["det"], srv.WS["ws"])
    old = os.environ.pop("COMPLIANCE_DB_URL", None)
    os.environ["DEMO_NO_BROWSER"] = "1"
    try:
        if srv.DET["det"] is None:
            srv.DET["det"] = srv.RecordingDetector(srv.make_detector(model=True))
        srv.WS["ws"] = srv.Workspace()
        assert srv.WS["ws"].pg is None and srv.WS["ws"].record_call(object(), "x", "y", {}) is False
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
