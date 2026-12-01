"""The PostgreSQL compliance stack (Layers 4 / 5 / 6 / 7 in database schemas) with the REAL components: config, audit chain, masked log store, lineage, consent registry,
the gateway default, and a real Layer 6 erasure against the Postgres stores. Each test builds its own temporary schemas and DROPS them afterwards (no litter).
Needs a PostgreSQL server (skipped, and reported SKIPPED, without one):
   COMPLIANCE_TEST_DB_URL='postgresql://USER@/DBNAME?host=/var/run/postgresql' python -m layer3_gateway.test_pg_stack      (falls back to VAULT_TEST_DB_URL)"""
import contextlib
import json
import os
import sys
import tempfile
import threading
import traceback
import uuid
import warnings

import psycopg

from layer3_gateway.pg_stack import build_stack
from layer3_gateway.test_gateway_spec import PhoneRegex, mk
from layer3_gateway.vault_client import VaultClient
from layer4_consent.guard import guarded_write
from layer4_consent.pg_registry import PgConsentRegistry
from layer4_consent.write_guard import new_tag
from layer5_lineage.pg_registry import PgLineageRegistry
from layer5_lineage.registry import ref
from layer6_erasure.agent import build_agent, erase
from layer6_erasure.embed import embed
from layer6_erasure.pg_store import PgLogStore, PgStore
from layer7_audit.pg_chain import PgAuditLog
from shared.compliance_db import ComplianceConfig, config_from_env, config_from_url, key_for
from shared.compliance_db.schema import ensure_schema

warnings.filterwarnings("ignore")
URL = os.environ.get("COMPLIANCE_TEST_DB_URL") or os.environ.get("VAULT_TEST_DB_URL")
ENV = {"AUDIT_HMAC_KEY": "a" * 32, "LINEAGE_HMAC_KEY": "l" * 32}
KEY = b"l" * 32


class Skip(Exception):
    pass


@contextlib.contextmanager
def fresh():
    """Temporary schemas with the real DDL; dropped at the end whatever happens."""
    if not URL:
        raise Skip("no PostgreSQL URL")
    tag = uuid.uuid4().hex[:8]
    cfg = config_from_url(URL + ("&" if "?" in URL else "?") + f"schema=ptc_{tag}&logs_schema=ptl_{tag}")
    with psycopg.connect(cfg.dsn, autocommit=True) as c:
        ensure_schema(c, cfg)
    try:
        yield cfg
    finally:
        with psycopg.connect(cfg.dsn, autocommit=True) as c:
            c.execute(f"DROP SCHEMA IF EXISTS {cfg.comp_schema} CASCADE"); c.execute(f"DROP SCHEMA IF EXISTS {cfg.logs_schema} CASCADE")


def q(cfg, sql, *a):
    with psycopg.connect(cfg.dsn, autocommit=True) as c:
        cur = c.execute(sql, a)
        return cur.fetchall() if cur.description else []


# ------------------------------------------------------------------------------------------------ configuration (no database needed)
def test_configuration_is_parsed_validated_and_off_by_default():
    assert config_from_env({}) is None, "no COMPLIANCE_DB_URL: nothing changes"
    c = config_from_url("postgresql://u@/db?host=/var/run/postgresql&schema=abc&logs_schema=xyz&pool_min=1&sslmode=disable")
    assert (c.comp_schema, c.logs_schema) == ("abc", "xyz") and "schema" not in c.dsn and "pool_min" not in c.dsn and "host=" in c.dsn and "sslmode=disable" in c.dsn
    d = config_from_url("postgresql://u@/db"); assert (d.comp_schema, d.logs_schema, d.save_every, d.strict_audit) == ("compliance", "masked", 1, False)
    for bad in ("mysql://u@/db", "postgresql://u@/db?schema=Bad-Name", "postgresql://u@/db?schema=a;drop", "postgresql://u@/db?logs_schema=x y", "", None):
        try: config_from_url(bad); raise AssertionError(f"accepted {bad!r}")
        except ValueError: pass
    assert key_for("audit", {"AUDIT_HMAC_KEY": "k"}) == b"k"
    try: key_for("audit", {}); raise AssertionError("a missing key must not fall back to a constant")
    except RuntimeError: pass
    a, l = key_for("audit", {"VAULT_MASTER_KEY": "m"}), key_for("lineage", {"VAULT_MASTER_KEY": "m"})
    assert a != l and len(a) == 32 and a == key_for("audit", {"VAULT_MASTER_KEY": "m"}), "derived keys are stable and differ per purpose"


# ------------------------------------------------------------------------------------------------ Layer 7
def test_audit_chain_verifies_detects_tampering_and_concurrent_writers_keep_one_chain():
    with fresh() as cfg:
        a, b = PgAuditLog(cfg.dsn, cfg.comp_schema, b"k" * 32), PgAuditLog(cfg.dsn, cfg.comp_schema, b"k" * 32)
        a.append({"kind": "write_allowed", "borrower_hash": a.hash_borrower("B1")[:16]}); a.append_many([{"kind": "x"}, {"type": "erasure", "borrower_hash": "h"}])
        assert a.verify_chain() == (True, None, "chain_intact") and len(a.records()) == 3 and a.head() == a.records()[-1]["hash"]
        errs = []
        def w(log):
            try:
                for i in range(15): log.append({"kind": "k", "i": i})
            except Exception as e: errs.append(e)
        ts = [threading.Thread(target=w, args=(x,)) for x in (a, b, a, b)]; [t.start() for t in ts]; [t.join() for t in ts]
        assert not errs, errs[:2]
        assert a.verify_chain() == (True, None, "chain_intact") and [r["seq"] for r in b.records()] == list(range(63)), "two writer objects, four threads, ONE valid chain"
        q(cfg, f"UPDATE {cfg.comp_schema}.l7_audit_log SET record = replace(record, '\"x\"', '\"y\"') WHERE seq = 1")
        assert a.verify_chain() == (False, 1, "record_altered"), "an edited record breaks the chain"


def test_the_postgres_chain_keeps_a_callers_reserved_keys_and_checks_its_columns_against_the_signed_record():
    """1 Dec audit: (a) a record with its own 'hash' key broke the chain; (b) verify_chain() checked only the signed `record` text, so UPDATE ... SET type = 'x' hid an erasure run from the
    l6_erasure_runs view and the chain still said intact."""
    with fresh() as cfg:
        a = PgAuditLog(cfg.dsn, cfg.comp_schema, b"k" * 32)
        a.append({"kind": "one"}); a.append({"type": "erasure", "status": "ERASED_VERIFIED", "borrower_hash": "h", "hash": "mine", "seq": 77}); a.append({"kind": "three"})
        assert a.verify_chain() == (True, None, "chain_intact") and a.records()[1]["caller_hash"] == "mine"
        q(cfg, f"UPDATE {cfg.comp_schema}.l7_audit_log SET type = 'x' WHERE seq = 1")
        assert a.verify_chain() == (False, 1, "column_altered"), a.verify_chain()
        q(cfg, f"UPDATE {cfg.comp_schema}.l7_audit_log SET type = 'erasure' WHERE seq = 1")
        assert a.verify_chain() == (True, None, "chain_intact")
        q(cfg, f"UPDATE {cfg.comp_schema}.l7_audit_log SET hash = repeat('a', 64) WHERE seq = 2")
        assert a.verify_chain()[0] is False and a.head() != a.records()[-1]["hash"], "a changed head() column is caught too"


def test_erasing_a_borrower_removes_lineage_rows_another_process_registered_after_this_one_loaded():
    """1 Dec audit: forget_borrower() deleted only the refs / conversations its OWN process knew. The gateway (another process) keeps registering while the erasure process holds an older copy:
    those rows stayed, still linking the borrower id to ids (or the borrower delete failed on the foreign key)."""
    with fresh() as cfg:
        eraser = PgLineageRegistry(cfg.dsn, cfg.comp_schema, KEY); eraser.add_borrower("B1"); eraser.add_conversation("B1", "c1"); eraser.register("B1", "log:L1", conversation_id="c1"); eraser.save()
        eraser.add_borrower("B2"); eraser.add_conversation("B2", "c2"); eraser.register("B2", "log:L2", conversation_id="c2"); eraser.save()
        eraser = PgLineageRegistry.load_pg(cfg.dsn, cfg.comp_schema, KEY)                    # the erasure process loads its copy now ...
        gateway = PgLineageRegistry.load_pg(cfg.dsn, cfg.comp_schema, KEY)                   # ... and the gateway registers MORE for B1 afterwards
        gateway.add_conversation("B1", "c1b"); gateway.register("B1", "log:L9", conversation_id="c1b", parent="log:L1", relation="chunked_from"); gateway.save()
        eraser.forget_borrower("B1"); eraser.save()
        n = lambda sql: q(cfg, sql)[0][0]
        S = cfg.comp_schema
        assert n(f"SELECT count(*) FROM {S}.l5_refs WHERE borrower_id = 'B1'") == 0 and n(f"SELECT count(*) FROM {S}.l5_conversations WHERE borrower_id = 'B1'") == 0
        assert n(f"SELECT count(*) FROM {S}.l5_borrowers WHERE borrower_id = 'B1'") == 0 and n(f"SELECT count(*) FROM {S}.l5_edges") == 0
        assert n(f"SELECT count(*) FROM {S}.l5_refs WHERE borrower_id = 'B2'") == 1, "nobody else is touched"


def test_the_postgres_consent_registry_refuses_revival_and_takeover_and_writes_audit_events():
    """1 Dec audit: grant() was an upsert (revived a withdrawn consent, moved an id to another borrower) and grants / withdrawals left no audit event."""
    with fresh() as cfg:
        audit = PgAuditLog(cfg.dsn, cfg.comp_schema, b"k" * 32)
        c = PgConsentRegistry(cfg.dsn, cfg.comp_schema, audit=audit)
        c.grant("C-1", "B1", ["model_improvement"]); c.grant("C-2", "B1", ["service"], expires_at=2e9)
        try:
            c.grant("C-2", "B2", ["service"]); raise AssertionError("takeover accepted")
        except ValueError as e:
            assert "consent_owned_by_another_borrower" in str(e)
        c.grant("C-2", "B1", ["service", "model_improvement"], expires_at=3e9)                       # renewal by the owner
        assert c.withdraw("C-1") is True and c.withdraw("C-1") is False
        try:
            c.grant("C-1", "B1", ["model_improvement"]); raise AssertionError("revived")
        except ValueError as e:
            assert "consent_withdrawn" in str(e)
        assert not c.check_consent("C-1", "B1", "model_improvement") and c.check_consent("C-2", "B1", "model_improvement") and not c.check_consent("C-2", "B2", "service")
        assert q(cfg, f"SELECT status, withdrawn_at IS NOT NULL FROM {cfg.comp_schema}.l4_consents WHERE consent_id = 'C-1'") == [("withdrawn", True)]
        kinds = [r["kind"] for r in audit.records() if str(r.get("kind", "")).startswith("consent_")]
        assert kinds == ["consent_granted", "consent_granted", "consent_renewed", "consent_withdrawn"], kinds
        assert "B1" not in json.dumps(audit.records()) and audit.verify_chain()[0]


# ------------------------------------------------------------------------------------------------ the masked 'logs' store (Layer 6 adapter)
def test_log_store_round_trips_a_layer_4_record_and_never_keeps_the_borrower_id():
    with fresh() as cfg:
        s = PgLogStore(cfg.dsn, cfg.logs_schema)
        s.put({"id": "log-1", "conversation_id": "c1", "borrower_id": "B-SECRET", "text": "my number is <PHONE_1>", "reply_masked": "ok", "speaker": "Customer",
               "consent": new_tag("collections", note="n", borrower_id="B-SECRET")})
        s.put({"id": "log-2", "conversation_id": None, "text": "planted copy", "consent": new_tag("service")})
        rows = {rid: (text, meta) for rid, text, meta in s.records()}
        assert set(rows) == {"log-1", "log-2"} and rows["log-1"][1]["speaker"] == "Customer" and rows["log-1"][1]["consent"]["purpose"] == "collections" and rows["log-2"][1]["conversation_id"] is None
        assert "B-SECRET" not in json.dumps(rows) and "B-SECRET" not in str(q(cfg, f"SELECT * FROM {cfg.logs_schema}.logs")), "the borrower id never reaches the store"
        assert s.count() == 2 and s.has("log-1") and not s.has("nope") and s.delete(["log-1", "nope"]) == 1 and s.count() == 1


# ------------------------------------------------------------------------------------------------ Layer 5
def _same(x, y):
    assert x.owner == y.owner and x.ref_metadata == y.ref_metadata and x.relation == y.relation and x.name_hash == y.name_hash
    assert {k: v for k, v in x.conversations.items()} == {k: v for k, v in y.conversations.items()} and dict(x.token_index) == dict(y.token_index) and dict(x.conv_index) == dict(y.conv_index)


def test_lineage_saves_only_changes_round_trips_and_forgets_incrementally():
    with fresh() as cfg:
        reg = PgLineageRegistry(cfg.dsn, cfg.comp_schema, KEY)
        reg.add_borrower("B1", name="Ramesh Kumar"); reg.add_conversation("B1", "c1")
        reg.register_write("B1", "logs", "log-1", masked_text="<PHONE_1> and <NAME_1>", conversation_id="c1", purpose="collections", consent_id="C-1")
        reg.register("B1", ref("emb", "e1"), parent=ref("log", "log-1"), relation="embedding_of", conversation_id="c1")
        reg.add_borrower("B2"); reg.add_conversation("B2", "c2")
        reg.register_write("B2", "logs", "log-2", masked_text="<PHONE_1>", conversation_id="c2", purpose="service")
        reg.save()
        _same(reg, PgLineageRegistry.load_pg(cfg.dsn, cfg.comp_schema, KEY))
        n = lambda t: q(cfg, f"SELECT count(*) FROM {cfg.comp_schema}.{t}")[0][0]
        before = {t: n(t) for t in ("l5_borrowers", "l5_conversations", "l5_refs", "l5_ref_tokens", "l5_ref_conversations", "l5_edges")}
        assert before == {"l5_borrowers": 2, "l5_conversations": 2, "l5_refs": 3, "l5_ref_tokens": 3, "l5_ref_conversations": 3, "l5_edges": 1}, before
        reg.save(); assert {t: n(t) for t in before} == before, "a save with nothing changed writes nothing"
        reg.register_write("B2", "logs", "log-3", masked_text="<PHONE_2>", conversation_id="c2", purpose="service"); reg.save()
        assert n("l5_refs") == 4 and n("l5_ref_tokens") == 4
        reg.forget_borrower("B1"); reg.save()
        assert q(cfg, f"SELECT borrower_id FROM {cfg.comp_schema}.l5_borrowers") == [("B2",)] and n("l5_edges") == 0 and n("l5_refs") == 2
        assert q(cfg, f"SELECT conversation_id FROM {cfg.comp_schema}.l5_conversations") == [("c2",)] and "c1" not in str(q(cfg, f"SELECT * FROM {cfg.comp_schema}.l5_ref_conversations"))
        _same(reg, PgLineageRegistry.load_pg(cfg.dsn, cfg.comp_schema, KEY))
        assert "B1" not in str(q(cfg, f"SELECT * FROM {cfg.comp_schema}.l5_refs")) and "log-1" not in str(q(cfg, f"SELECT * FROM {cfg.comp_schema}.l5_ref_tokens"))


def test_a_failed_lineage_save_keeps_the_changes_pending_and_the_next_save_writes_them():
    with fresh() as cfg:
        reg = PgLineageRegistry(cfg.dsn, cfg.comp_schema, KEY); reg.add_borrower("B1"); reg.add_conversation("B1", "c1")
        reg.register_write("B1", "logs", "log-1", masked_text="<PHONE_1>", conversation_id="c1", purpose="service")
        real = reg._pg.transaction
        def boom(): raise psycopg.OperationalError("db went away")
        reg._pg.transaction = boom
        try: reg.save(); raise AssertionError("must raise")
        except psycopg.OperationalError: pass
        assert q(cfg, f"SELECT count(*) FROM {cfg.comp_schema}.l5_refs") == [(0,)]
        reg._pg.transaction = real; reg.save()
        assert q(cfg, f"SELECT ref FROM {cfg.comp_schema}.l5_refs") == [("log:log-1",)], "nothing was lost"


# ------------------------------------------------------------------------------------------------ Layer 4
def test_consent_registry_reads_the_table_and_the_guard_confirms_against_it():
    with fresh() as cfg:
        t = [1000.0]; clock = lambda: t[0]
        c, c2 = PgConsentRegistry(cfg.dsn, cfg.comp_schema, clock=clock), PgConsentRegistry(cfg.dsn, cfg.comp_schema, clock=clock)
        c.grant("C-1", "B1", ["model_improvement", "collection"], expires_at=2000.0)
        assert c.check_consent("C-1", "B1", "model_improvement") and c.check_consent("C-1", "B1", "collection") and c.check_consent("C-1", "B1", "collections"), "purpose aliases"
        assert not c.check_consent("C-1", "B2", "model_improvement") and not c.check_consent("C-1", "B1", "service") and not c.check_consent("C-9", "B1", "service") and not c.check_consent("", "B1", "service")
        t[0] = 2500.0; assert not c.check_consent("C-1", "B1", "model_improvement"), "expired"
        t[0] = 1500.0; assert c.check_consent("C-1", "B1", "model_improvement")
        assert c.withdraw("C-1") is True and c.withdraw("C-nope") is False
        assert not c2.check_consent("C-1", "B1", "model_improvement"), "another process sees the withdrawal at once (the table is the authority)"
        audit, written = PgAuditLog(cfg.dsn, cfg.comp_schema, b"k" * 32), []
        class Sink:
            def put(self, r): written.append(r)
        rec = lambda: {"id": "v1", "text": "x", "borrower_id": "B1", "consent": new_tag("model_improvement", consent_id="C-2", explicit=True, borrower_id="B1")}
        assert guarded_write("vector_store", rec(), Sink(), audit, c) is False, "no such consent in the table: rejected"
        c.grant("C-2", "B1", ["model_improvement"]); assert guarded_write("vector_store", rec(), Sink(), audit, c) is True and len(written) == 1
        c.withdraw("C-2"); assert guarded_write("vector_store", rec(), Sink(), audit, c) is False and len(written) == 1, "a withdrawn consent stops later writes"
        dec = [(d[0], d[1]) for d in q(cfg, f"SELECT decision, reason FROM {cfg.comp_schema}.l4_write_decisions ORDER BY seq")]
        assert dec == [("write_rejected", "consent_invalid"), ("write_allowed", None), ("write_rejected", "consent_invalid")], dec
        down = PgConsentRegistry("postgresql://nobody@/nodb?host=/nonexistent&connect_timeout=2", cfg.comp_schema)
        assert guarded_write("vector_store", rec(), Sink(), audit, down) is False and len(written) == 1, "an unavailable consent database fails closed"
        assert "consent_registry_unavailable" in audit.records()[-1]["reason"]


# ------------------------------------------------------------------------------------------------ the whole chain
def _say(gw, cid, borrower, raw, **kw):
    return gw.handle(cid, "Customer", f"my number is {raw}", borrower_id=borrower, purpose="loan_collection", **kw)


def test_gateway_with_the_postgres_stack_persists_everything_and_layer_6_erases_one_borrower_and_only_that_borrower():
    with fresh() as cfg:
        stack = build_stack(cfg, env=ENV); v = VaultClient(ephemeral=True)
        gw = mk(detector=PhoneRegex(), llm=lambda m: "Noted " + m, vault=v, persistence=stack.persistence, events=stack.events)
        for i, (cid, b, raw) in enumerate([("c1", "b1", "11111 22222"), ("c1", "b1", "11111 99999"), ("c2", "b1", "11111 33333"), ("c3", "b2", "44444 55555"), ("c3", "b2", "44444 66666")]):
            assert _say(gw, cid, b, raw, request_id=f"R{i}")["status"] == "ok"
        n = lambda t: q(cfg, f"SELECT count(*) FROM {t}")[0][0]
        L, C = cfg.logs_schema, cfg.comp_schema
        assert (n(f"{L}.logs"), n(f"{C}.l5_refs"), n(f"{C}.l4_write_decisions")) == (5, 5, 5)
        ev = q(cfg, f"SELECT count(*) FROM {C}.l7_audit_log WHERE record::jsonb ? 'event'")[0][0]
        assert ev >= 5 * 3, f"the gateway's own events (detect / tokenise / audit ...) are in the chain too ({ev})"
        assert stack.audit.verify_chain()[0]
        blob = str(q(cfg, f"SELECT * FROM {L}.logs")) + str(q(cfg, f"SELECT record FROM {C}.l7_audit_log")) + str(q(cfg, f"SELECT * FROM {C}.l5_refs"))
        assert not [r for r in ("11111", "22222", "99999", "33333", "44444", "55555") if r in blob], "no raw number anywhere in the compliance schemas"
        assert "b1" not in str(q(cfg, f"SELECT * FROM {L}.logs")), "the logs store holds no borrower id"
        reg = PgLineageRegistry.load_pg(cfg.dsn, C, KEY)                              # a FRESH process: Layer 6 loads lineage from Postgres
        app = build_agent(tempfile.mkdtemp(), v, reg, stack.audit, registry_path=f"postgres:{C}", catalog_cls=stack.catalog_cls)
        rec = erase(app, {"request_id": "ER-1", "borrower_id": "b1"})["record"]
        assert rec["status"] == "ERASED_VERIFIED", rec
        assert [r[0] for r in q(cfg, f"SELECT conversation_id FROM {L}.logs ORDER BY seq")] == ["c3", "c3"], "b1's three log rows are gone, b2's two are untouched"
        assert q(cfg, f"SELECT borrower_id FROM {C}.l5_borrowers") == [("b2",)] and n(f"{C}.l5_refs") == 2
        assert v.entries_for_borrower("b1") == [] and not v.has_key("b1") and v.entries_for_borrower("b2") and v.has_key("b2")
        assert stack.audit.verify_chain()[0] and q(cfg, f"SELECT status, passes FROM {C}.l6_erasure_runs") == [("ERASED_VERIFIED", 1)], "the erasure is on the same intact chain"
        from layer7_audit.signing import default_signer, verify_log
        assert q(cfg, f"SELECT signed FROM {C}.l6_erasure_runs") == [(True,)] and verify_log(stack.audit, default_signer().public_b64) == (True, None, "erasure_records_signed"), "and it is signed by the erasure process"
        stack.audit.append({"type": "erasure", "request_id": "FORGED", "borrower_hash": "x", "status": "ERASED_VERIFIED", "passes": 1, "stores": [], "vault": {}, "escalate": False})
        assert q(cfg, f"SELECT request_id, signed FROM {C}.l6_erasure_runs ORDER BY seq")[-1] == ("FORGED", False), "a hand-appended 'erasure' row shows signed = false in the view"
        assert verify_log(stack.audit, default_signer().public_b64)[2] == "unsigned_erasure_record"


# ------------------------------------------------------------------------------------------------ the other masked stores
def test_vector_eval_and_call_stores_round_trip_and_the_embedding_probe_works():
    with fresh() as cfg:
        v, e, c = (PgStore(cfg.dsn, cfg.logs_schema, n) for n in ("vector_store", "eval_sets", "calls"))
        texts = ["please call back about <LOAN_1>", "the weather is nice today", "my number is <PHONE_1>"]
        for i, t in enumerate(texts):
            v.put({"id": f"vec-{i}", "conversation_id": f"c{i}", "text": t, "embedding": [round(float(x), 4) for x in embed(t)], "consent": new_tag("service")})
        v.put({"id": "vec-plain", "conversation_id": "c9", "text": "no embedding here", "consent": new_tag("service")})
        assert v.has_embeddings and v.count() == 4 and not e.has_embeddings and len(v.embeddings()) == 3
        rows = {rid: meta for rid, _t, meta in v.records()}
        assert "embedding" not in rows["vec-0"] and rows["vec-0"]["text"] == texts[0], "records() leaves the vector out, like the file store"
        top = v.nearest(embed(texts[0]), k=2, threshold=0.0)
        assert top and top[0][0] == "vec-0" and top[0][1] > 0.99, top
        e.put({"id": "ev-1", "conversation_id": "c1", "text": "labelled item", "consent": new_tag("model_improvement", consent_id="C-1", explicit=True)})
        c.put({"id": "call-1", "conversation_id": "c1", "text": "{}", "consent": new_tag("collections"), "status": "active", "turns": 3})
        c.upsert({"id": "call-1", "conversation_id": "c1", "text": '{"disposition": "PROMISE_TO_PAY"}', "consent": new_tag("collections"), "status": "ended", "turns": 9})
        (rid, text, meta), = list(c.records())
        assert c.count() == 1 and meta["status"] == "ended" and meta["turns"] == 9 and "PROMISE_TO_PAY" in text, "upsert replaces the record, it does not add a second one"
        assert v.delete(["vec-0", "nope"]) == 1 and v.count() == 3 and not v.has("vec-0") and e.has("ev-1")
        try: PgStore(cfg.dsn, cfg.logs_schema, "nonsense"); raise AssertionError("an unknown store name must be refused")
        except ValueError: pass


def test_erasure_also_removes_the_vector_eval_and_call_records_of_the_borrower():
    with fresh() as cfg:
        stack = build_stack(cfg, env=ENV); v = VaultClient(ephemeral=True)
        gw = mk(detector=PhoneRegex(), llm=lambda m: "Noted " + m, vault=v, persistence=stack.persistence, events=stack.events)
        for i, (cid, b, raw) in enumerate([("c1", "b1", "11111 22222"), ("c2", "b2", "44444 55555")]):
            assert _say(gw, cid, b, raw, request_id=f"R{i}")["status"] == "ok"
        stack.consent.grant("C-9", "b1", ["model_improvement"])
        for b, cid, tag in (("b1", "c1", "1"), ("b2", "c2", "2")):
            emb = [round(float(x), 4) for x in embed("masked chunk " + tag)]
            for store, kind, adapter, rid, rec in (
                    ("vector_store", "vector_store", stack.vectors, f"vec-{tag}", {"text": "masked chunk " + tag, "embedding": emb, "consent": new_tag("collections", borrower_id=b)}),
                    ("eval_sets", "eval_sets", stack.evals, f"ev-{tag}", {"text": "item " + tag, "consent": new_tag("model_improvement", consent_id="C-9", explicit=True, borrower_id=b)}),
                    ("calls", "calls", stack.calls, f"call-{tag}", {"text": '{"disposition": "UNCLEAR"}', "consent": new_tag("collections", borrower_id=b), "status": "ended"})):
                if store == "eval_sets" and b != "b1":
                    continue                                              # only b1 has a consent on file for eval sets
                assert guarded_write(store, {"id": rid, "conversation_id": cid, "borrower_id": b, **rec}, adapter, stack.audit, stack.consent) is True, store
                stack.registry.register_write(b, store, rid, masked_text=rec["text"], conversation_id=cid, purpose="collections")
        stack.registry.save()
        n = lambda t: q(cfg, f"SELECT count(*) FROM {cfg.logs_schema}.{t}")[0][0]
        assert (n("logs"), n("vectors"), n("eval_sets"), n("calls")) == (2, 2, 1, 2)
        assert {r[0] for r in q(cfg, f"SELECT kind FROM {cfg.comp_schema}.l5_refs")} == {"log", "chunk", "eval", "call"}
        reg = PgLineageRegistry.load_pg(cfg.dsn, cfg.comp_schema, KEY)
        app = build_agent(tempfile.mkdtemp(), v, reg, stack.audit, registry_path=f"postgres:{cfg.comp_schema}", catalog_cls=stack.catalog_cls)
        rec = erase(app, {"request_id": "ER-1", "borrower_id": "b1"})["record"]
        assert rec["status"] == "ERASED_VERIFIED", rec
        assert (n("logs"), n("vectors"), n("eval_sets"), n("calls")) == (1, 1, 0, 1), "b1's copy is gone from EVERY store, b2's are untouched"
        assert [r[0] for r in q(cfg, f"SELECT log_id FROM {cfg.logs_schema}.vectors")] == ["vec-2"] and [r[0] for r in q(cfg, f"SELECT log_id FROM {cfg.logs_schema}.calls")] == ["call-2"]
        assert q(cfg, f"SELECT borrower_id FROM {cfg.comp_schema}.l5_borrowers") == [("b2",)] and stack.audit.verify_chain()[0]


def test_gateway_uses_the_postgres_stack_by_default_when_compliance_db_url_is_set():
    with fresh() as cfg:
        url = URL + ("&" if "?" in URL else "?") + f"schema={cfg.comp_schema}&logs_schema={cfg.logs_schema}"
        old = {k: os.environ.get(k) for k in ("COMPLIANCE_DB_URL", *ENV)}
        os.environ.update({"COMPLIANCE_DB_URL": url, **ENV})
        try:
            gw = mk(detector=PhoneRegex(), vault=VaultClient(ephemeral=True))
            assert gw.compliance is not None and gw.persistence is gw.compliance.persistence
            assert _say(gw, "c1", "b1", "11111 22222", request_id="R1")["status"] == "ok"
            assert q(cfg, f"SELECT count(*) FROM {cfg.logs_schema}.logs") == [(1,)] and q(cfg, f"SELECT count(*) FROM {cfg.comp_schema}.l5_refs") == [(1,)]
            off = mk(detector=PhoneRegex(), vault=VaultClient(ephemeral=True), persistence=False)
            assert off.persistence is None and off.compliance is None, "persistence=False switches it off"
            os.environ["COMPLIANCE_DB_URL"] = url.replace(cfg.comp_schema, "ptc_missing")
            try: mk(detector=PhoneRegex(), vault=VaultClient(ephemeral=True)); raise AssertionError("a configured but missing schema must be reported, not ignored")
            except RuntimeError as e: assert "migrate" in str(e)
        finally:
            for k, v_ in old.items():
                if v_ is None: os.environ.pop(k, None)
                else: os.environ[k] = v_


def test_without_the_url_the_gateway_keeps_its_old_behaviour():
    old = os.environ.pop("COMPLIANCE_DB_URL", None)
    try:
        gw = mk(detector=PhoneRegex(), vault=VaultClient(ephemeral=True))
        assert gw.compliance is None and gw.persistence is None
    finally:
        if old is not None: os.environ["COMPLIANCE_DB_URL"] = old


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]; bad = skipped = 0
    for name, fn in tests:
        try: fn(); print("PASS", name)
        except Skip: skipped += 1; print("SKIPPED", name, "(needs PostgreSQL: set COMPLIANCE_TEST_DB_URL)")
        except Exception: bad += 1; print("FAIL", name); traceback.print_exc()
    print(f"\n{len(tests) - bad - skipped} passed, {bad} failed, {skipped} skipped"); sys.exit(1 if bad else 0)
