"""The compliance roles and grants (roles.sql + grants.sql) under the REAL adapters: what each login can and cannot do. Needs a SCRATCH PostgreSQL cluster where you are a superuser
(it creates roles, which are cluster-wide, and a throwaway database that it drops again); skipped and reported SKIPPED without one.
   COMPLIANCE_TEST_SUPER_URL='postgresql://SUPERUSER@HOST:PORT/postgres' python -m shared.compliance_db.test_roles        (the scratch cluster must trust the roles' logins, no passwords)"""
import contextlib
import os
import sys
import tempfile
import traceback
import uuid
import warnings
from urllib.parse import urlsplit, urlunsplit

import psycopg

from layer3_gateway.pg_stack import build_erasure_stack, build_stack
from layer3_gateway.test_gateway_spec import PhoneRegex, mk
from layer3_gateway.vault_client import VaultClient
from layer4_consent.pg_registry import PgConsentRegistry
from layer4_consent.guard import guarded_write
from layer4_consent.write_guard import new_tag
from layer6_erasure.agent import build_agent, erase
from layer6_erasure.embed import embed
from shared.compliance_db import config_from_url
from shared.compliance_db.schema import ensure_schema

warnings.filterwarnings("ignore")
SUPER = os.environ.get("COMPLIANCE_TEST_SUPER_URL")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ENV = {"AUDIT_HMAC_KEY": "a" * 32, "LINEAGE_HMAC_KEY": "l" * 32}


class Skip(Exception):
    pass


def _url(role, db):
    p = urlsplit(SUPER)
    host = p.hostname + (f":{p.port}" if p.port else "")
    return urlunsplit((p.scheme, f"{role}@{host}", f"/{db}", "", ""))


@contextlib.contextmanager
def database():
    """A throwaway database with layer2's roles.sql, this layer's roles.sql, the migration run AS vault_migration, then grants.sql."""
    if not SUPER:
        raise Skip("no scratch cluster")
    db = "cdb_" + uuid.uuid4().hex[:8]
    sup = psycopg.connect(SUPER, autocommit=True)
    sup.execute(f"CREATE DATABASE {db}")
    try:
        with psycopg.connect(_url(urlsplit(SUPER).username, db), autocommit=True) as c:
            for f in ("layer2_vault/database/roles.sql", "shared/compliance_db/roles.sql"):
                c.execute(open(os.path.join(ROOT, f), encoding="utf-8").read())
        cfg = config_from_url(_url("vault_migration", db))
        with psycopg.connect(cfg.dsn, autocommit=True) as c:
            ensure_schema(c, cfg)
            c.execute(open(os.path.join(ROOT, "shared/compliance_db/grants.sql"), encoding="utf-8").read())
        yield db
    finally:
        sup.execute(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)"); sup.close()


def denied(role, db, sql):
    with psycopg.connect(_url(role, db), autocommit=True) as c:
        try:
            c.execute(sql)
        except psycopg.errors.InsufficientPrivilege:
            return True
    return False


def allowed(role, db, sql):
    with psycopg.connect(_url(role, db), autocommit=True) as c:
        cur = c.execute(sql)
        return cur.fetchall() if cur.description else cur.rowcount


def _say(gw, cid, b, raw, **kw):
    return gw.handle(cid, "Customer", f"my number is {raw}", borrower_id=b, purpose="loan_collection", **kw)


def test_each_role_can_do_its_job_and_nothing_more():
    with database() as db:
        cfg = config_from_url(_url("vault_app", db) + "?schema=compliance&logs_schema=masked", erasure_url=_url("compliance_erasure", db))
        stack = build_stack(cfg, env=ENV); v = VaultClient(ephemeral=True)
        gw = mk(detector=PhoneRegex(), llm=lambda m: "Noted " + m, vault=v, persistence=stack.persistence, events=stack.events)
        for i, (cid, b, raw) in enumerate([("c1", "b1", "11111 22222"), ("c1", "b1", "11111 99999"), ("c2", "b1", "11111 33333"), ("c3", "b2", "44444 55555")]):
            assert _say(gw, cid, b, raw, request_id=f"R{i}")["status"] == "ok"
        assert stack.persistence.stats["written"] == 4 and stack.persistence.stats["rejected_or_failed"] == 0, dict(stack.persistence.stats)
        assert allowed("vault_readonly", db, "SELECT count(*) FROM compliance.l5_refs") == [(4,)]

        # ---- vault_app (the running gateway): appends and upserts, but cannot rewrite history, read or delete logs, delete lineage, or grant consent
        for sql in ("UPDATE compliance.l7_audit_log SET kind = 'x'", "DELETE FROM compliance.l7_audit_log", "TRUNCATE compliance.l7_audit_log",
                    "SELECT * FROM masked.logs", "DELETE FROM masked.logs", "UPDATE masked.logs SET text = 'x'",
                    "DELETE FROM compliance.l5_refs", "DELETE FROM compliance.l5_ref_tokens", "DELETE FROM compliance.l5_borrowers",
                    "INSERT INTO compliance.l4_consents (consent_id, borrower_id, purposes) VALUES ('C-X','b1','{service}')", "UPDATE compliance.l4_consents SET status = 'active'",
                    "ALTER TABLE compliance.l5_refs ADD COLUMN x int", "DROP TABLE compliance.l7_audit_log"):
            assert denied("vault_app", db, sql), f"vault_app must NOT be able to: {sql}"

        # ---- the consent tool writes consents; the gateway reads them
        admin = PgConsentRegistry(_url("consent_admin", db), "compliance"); admin.grant("C-1", "b1", ["model_improvement"])
        assert stack.consent.check_consent("C-1", "b1", "model_improvement") is True and admin.withdraw("C-1") and stack.consent.check_consent("C-1", "b1", "model_improvement") is False
        assert denied("consent_admin", db, "INSERT INTO compliance.l7_audit_log (seq, ts, prev_hash, hash, record) VALUES (999, 0, 'x', 'y', '{}')") and denied("consent_admin", db, "SELECT * FROM masked.logs")

        # ---- vault_readonly: lineage, audit, consents, views - not the logs, and nothing writable
        assert allowed("vault_readonly", db, "SELECT count(*) FROM compliance.l4_write_decisions") == [(4,)] and allowed("vault_readonly", db, "SELECT count(*) FROM compliance.l7_audit_log")[0][0] >= 4
        for sql in ("SELECT * FROM masked.logs", "INSERT INTO compliance.l5_borrowers VALUES ('z', NULL)", "DELETE FROM compliance.l5_refs", "UPDATE compliance.l7_audit_log SET kind = 'x'"):
            assert denied("vault_readonly", db, sql), f"vault_readonly must NOT be able to: {sql}"

        # ---- compliance_erasure: finds and deletes copies, appends its record - and cannot touch history or write logs / consents
        for sql in ("UPDATE compliance.l7_audit_log SET kind = 'x'", "DELETE FROM compliance.l7_audit_log", "INSERT INTO masked.logs (log_id) VALUES ('forged')",
                    "INSERT INTO compliance.l4_consents (consent_id, borrower_id, purposes) VALUES ('C-X','b1','{service}')", "INSERT INTO compliance.l5_refs VALUES ('log:forged','log','b1',NULL,NULL)"):
            assert denied("compliance_erasure", db, sql), f"compliance_erasure must NOT be able to: {sql}"
        es = build_erasure_stack(cfg, env=ENV)
        app = build_agent(tempfile.mkdtemp(), v, es.registry, es.audit, registry_path=es.registry_path, catalog_cls=es.catalog_cls)
        rec = erase(app, {"request_id": "ER-1", "borrower_id": "b1"})["record"]
        assert rec["status"] == "ERASED_VERIFIED", rec
        assert allowed("vault_readonly", db, "SELECT borrower_id FROM compliance.l5_borrowers") == [("b2",)]
        assert allowed("compliance_erasure", db, "SELECT conversation_id FROM masked.logs ORDER BY seq") == [("c3",)], "b1's rows are gone, b2's remain"
        assert stack.audit.verify_chain()[0] and allowed("vault_readonly", db, "SELECT status FROM compliance.l6_erasure_runs") == [("ERASED_VERIFIED",)]
        assert v.entries_for_borrower("b1") == [] and v.entries_for_borrower("b2")


def test_the_vector_eval_and_call_stores_follow_the_same_rules():
    with database() as db:
        cfg = config_from_url(_url("vault_app", db) + "?schema=compliance&logs_schema=masked", erasure_url=_url("compliance_erasure", db))
        stack = build_stack(cfg, env=ENV); v = VaultClient(ephemeral=True)
        admin = PgConsentRegistry(_url("consent_admin", db), "compliance"); admin.grant("C-9", "b1", ["model_improvement"])
        gw = mk(detector=PhoneRegex(), llm=lambda m: "Noted " + m, vault=v, persistence=stack.persistence, events=stack.events)
        for i, (cid, b, raw) in enumerate([("c1", "b1", "11111 22222"), ("c2", "b2", "44444 55555")]):          # a real message each, so each borrower has a vault key (erasure destroys it)
            assert _say(gw, cid, b, raw, request_id=f"R{i}")["status"] == "ok"
        for b, cid, t in (("b1", "c1", "1"), ("b2", "c2", "2")):
            emb = [round(float(x), 4) for x in embed("masked chunk " + t)]
            for store, adapter, rid, rec in (("vector_store", stack.vectors, f"vec-{t}", {"text": "masked chunk " + t, "embedding": emb, "consent": new_tag("collections", borrower_id=b)}),
                                             ("calls", stack.calls, f"call-{t}", {"text": '{"disposition": "UNCLEAR"}', "consent": new_tag("collections", borrower_id=b)})):
                assert guarded_write(store, {"id": rid, "conversation_id": cid, "borrower_id": b, **rec}, adapter, stack.audit, stack.consent) is True, store
                stack.registry.register_write(b, store, rid, masked_text=rec["text"], conversation_id=cid, purpose="collections")
        assert guarded_write("eval_sets", {"id": "ev-1", "conversation_id": "c1", "borrower_id": "b1", "text": "item", "consent": new_tag("model_improvement", consent_id="C-9", explicit=True, borrower_id="b1")},
                             stack.evals, stack.audit, stack.consent) is True, "the consent was written by consent_admin and CONFIRMED by vault_app"
        stack.registry.register_write("b1", "eval_sets", "ev-1", masked_text="item", conversation_id="c1", purpose="collections"); stack.registry.save()
        for t in ("vectors", "eval_sets", "calls"):                              # vault_app writes them, but cannot read, change or delete a row
            for sql in (f"SELECT * FROM masked.{t}", f"DELETE FROM masked.{t}", f"UPDATE masked.{t} SET text = 'x'"):
                assert denied("vault_app", db, sql), f"vault_app must NOT be able to: {sql}"
            assert denied("vault_readonly", db, f"SELECT * FROM masked.{t}") and denied("compliance_erasure", db, f"INSERT INTO masked.{t} (log_id) VALUES ('forged')")
        es = build_erasure_stack(cfg, env=ENV)
        app = build_agent(tempfile.mkdtemp(), v, es.registry, es.audit, registry_path=es.registry_path, catalog_cls=es.catalog_cls)
        rec = erase(app, {"request_id": "ER-1", "borrower_id": "b1"})["record"]
        assert rec["status"] == "ERASED_VERIFIED", rec
        for t, left in (("vectors", ["vec-2"]), ("eval_sets", []), ("calls", ["call-2"])):
            assert [r[0] for r in allowed("compliance_erasure", db, f"SELECT log_id FROM masked.{t}")] == left, t


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]; bad = skipped = 0
    for name, fn in tests:
        try: fn(); print("PASS", name)
        except Skip: skipped += 1; print("SKIPPED", name, "(needs a scratch PostgreSQL cluster: set COMPLIANCE_TEST_SUPER_URL)")
        except Exception: bad += 1; print("FAIL", name); traceback.print_exc()
    print(f"\n{len(tests) - bad - skipped} passed, {bad} failed, {skipped} skipped"); sys.exit(1 if bad else 0)
