"""Run the synthetic corpus through the REAL pipeline into PostgreSQL schemas:

  text -> Layer 1 detect -> Layer 3 gateway -> Layer 2 vault (encrypted)
                                            -> Layer 4 guarded write -> masked 'logs' store ---\
                                            -> Layer 5 lineage (borrower -> conversation -> log -> tokens)   in PostgreSQL
                                            -> Layer 7 audit chain (consent-guard decisions; --gateway-events adds the gateway's own events)
  <prefix>_raw         INPUT    conversations + answer key as given (plaintext, SYNTHETIC; the 'before' copy; dev + test splits only)
  <prefix>_vault       VAULT    the 13 vault tables
  <prefix>_masked      OUTPUT   logs (masked text; the Layer 6 store), conversations (non-personal metadata), borrower_profile (VIEW)
  <prefix>_compliance  LAYERS   l4_consents, l5_* lineage, l7_audit_log, views l4_write_decisions / l6_erasure_runs     (see shared/compliance_db)
Synthetic borrowers: --group consecutive conversations = one borrower (a made-up grouping, NOT real people).
The FINAL split is read ONLY with --source final, and then it goes to its OWN schemas (corpus_final_*, borrowers FIN-0001 ...), never mixed with the dev + test run.
Resumable: conversations already done are skipped. The master key comes from .env (never printed); AUDIT / LINEAGE keys are derived from it unless set.

  python -m layer8_demo.corpus_to_postgres --limit 500 --reset                       (a sample)
  python -m layer8_demo.corpus_to_postgres --limit 0                                 (all dev + test conversations; resumes)
  python -m layer8_demo.corpus_to_postgres --source final --limit 0                  (the held-out final split, into separate corpus_final_* schemas)
  options: --prefix corpus  --group 5  --db 'postgresql://USER@/DB?host=/var/run/postgresql'  --gateway-events"""
import argparse
import json
import os
import sys
import time

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import psycopg
import psycopg.sql

import common.llm  # noqa: F401,E402  (loads .env: VAULT_MASTER_KEY; never printed)
from shared.compliance_db import config_from_url
from shared.compliance_db.schema import ensure_schema

NOTE = "synthetic grouping of consecutive corpus conversations; NOT real people"
DEFAULT_DB = f"postgresql://{os.environ.get('USER', 'postgres')}@/te03_vault_test?host=/var/run/postgresql"


def schemas(prefix):
    return {"raw": f"{prefix}_raw", "vault": f"{prefix}_vault", "masked": f"{prefix}_masked", "comp": f"{prefix}_compliance"}


SOURCES = {"main": ("corpus_dev.jsonl", "corpus_test.jsonl"), "final": ("corpus_final.jsonl",)}      # the final split is only opened when asked for by name


def read_rows(limit, source="main"):
    out = []
    for fn in SOURCES[source]:
        with open(os.path.join(_ROOT, "data", fn), encoding="utf-8") as f:
            for line in f:
                out.append(json.loads(line))
                if limit and len(out) >= limit:
                    return out
    return out


def setup(con, cfg, S, reset):
    if reset:
        for k in ("masked", "comp", "vault"):
            con.execute(f"DROP SCHEMA IF EXISTS {S[k]} CASCADE")
    con.execute(f"CREATE SCHEMA IF NOT EXISTS {S['vault']}")
    ensure_schema(con, cfg)
    con.execute(f"""CREATE TABLE IF NOT EXISTS {S['masked']}.conversations (
        conv_id text PRIMARY KEY, split text, lang text, scenario text, channel text, form text, difficulty text, n_turns int, n_logged int, n_blocked_turns int)""")
    con.execute(f"ALTER TABLE {S['masked']}.logs ADD COLUMN IF NOT EXISTS turn_no int GENERATED ALWAYS AS (nullif(substring(log_id from '-([0-9]+)$'), '')::int) STORED")
    con.commit()


def load_raw(con, S, source="main"):
    """The plaintext 'before' copy (synthetic): conversations and the labelled answer key. Skipped if it is already there."""
    con.execute(f"CREATE SCHEMA IF NOT EXISTS {S['raw']}")
    if con.execute("select 1 from information_schema.tables where table_schema=%s and table_name='conversations'", (S["raw"],)).fetchone():
        return
    rows = read_rows(0, source)
    con.execute(f"""CREATE TABLE {S['raw']}.conversations (id text PRIMARY KEY, conv_id text, split text, lang text, scenario text, form text, channel text,
        primary_pii text, difficulty text, n_spans int, n_turns int, text text, spans jsonb)""")
    con.execute(f"""CREATE TABLE {S['raw']}.answer_key (id text NOT NULL, span_no int NOT NULL, split text, lang text, pii_type text, value text,
        start_char int, end_char int, turn int, rendering text, noisy boolean, PRIMARY KEY (id, span_no))""")
    with con.cursor() as cur:
        for r in rows:
            sp = r.get("spans") or []
            cur.execute(f"INSERT INTO {S['raw']}.conversations VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (r["id"], r.get("conv_id"), r["split"], r.get("lang"), r.get("scenario"), r.get("form"), r.get("channel"), r.get("primary_pii"), r.get("difficulty"),
                         len(sp), len(r.get("turns") or []), r.get("text"), json.dumps(sp)))
            for i, s in enumerate(sp):
                cur.execute(f"INSERT INTO {S['raw']}.answer_key VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            (r["id"], i, r["split"], r.get("lang"), s.get("type"), s.get("value"), s.get("start"), s.get("end"), s.get("turn"), s.get("rendering"), s.get("noisy")))
    con.commit()


def run(con, cfg, S, limit, group, gateway_events, source="main", borrower_prefix="BRW"):
    os.environ["VAULT_DB_URL"] = cfg.dsn + ("&" if "?" in cfg.dsn else "?") + f"pool_min=2&pool_max=8&schema={S['vault']}"
    from layer1_detection.detector import Detector
    from layer3_gateway.graph import Gateway, make_detector
    from layer3_gateway.pg_stack import build_stack
    from layer3_gateway.vault_client import VaultClient
    vault = VaultClient()
    assert vault.svc.ctx.db.kind == "postgres"
    stack = build_stack(cfg)
    gw = Gateway(detector=make_detector(model=True), audit_detector=Detector(use_rules=True, use_model=False), vault=vault, llm=lambda m: "ok",
                 persistence=stack.persistence, events=stack.events if gateway_events else None)
    con.execute(f"DELETE FROM {S['masked']}.logs WHERE conversation_id NOT IN (SELECT conv_id FROM {S['masked']}.conversations)")      # resume: logs of a conversation that never finished
    con.commit()
    done = {r[0] for r in con.execute(f"SELECT conv_id FROM {S['masked']}.conversations")}
    t0, n_conv, n_msg, n_blocked, pending = time.time(), 0, 0, 0, []

    def flush():
        stack.persistence.flush()                                           # lineage -> database (only what changed)
        for r in pending:
            con.execute(f"INSERT INTO {S['masked']}.conversations VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", r)
        con.commit(); pending.clear()

    for idx, r in enumerate(read_rows(limit, source)):
        cid = r["id"]
        if cid in done:
            continue
        bid = f"{borrower_prefix}-{idx // group + 1:04d}"
        nt = nlog = nb = 0
        for ti, t in enumerate(r["turns"]):
            if not isinstance(t.get("text"), str) or not t["text"].strip():
                continue
            out = gw.handle(cid, t["speaker"], t["text"], borrower_id=bid, purpose="loan_collection", request_id=f"{cid}-{ti}")
            if not gateway_events:
                gw.events.sink.events.clear()
            nt += 1; n_msg += 1
            if out["status"] == "blocked":
                nb += 1; n_blocked += 1
            else:
                nlog += 1
        pending.append((cid, r["split"], r.get("lang"), r.get("scenario"), r.get("channel"), r.get("form"), r.get("difficulty"), nt, nlog, nb))
        n_conv += 1
        if n_conv % 25 == 0:
            flush()
            print(f"  {n_conv} conversations, {n_msg} messages, {n_blocked} blocked, {time.time() - t0:.0f}s  persist={dict(stack.persistence.stats)}", flush=True)
    flush()
    print(f"done: {n_conv} new conversations, {n_msg} messages, {n_blocked} blocked, {time.time() - t0:.0f}s  persist={dict(stack.persistence.stats)}", flush=True)
    return stack


def make_view(con, S, source="main"):
    V, M, C = S["vault"], S["masked"], S["comp"]
    types = [r[0] for r in con.execute(f"select distinct pii_type from {V}.token_mappings order by 1")]
    cols = ",\n  ".join(f"""(SELECT array_agg(m.conversation_id || ':' || m.token ORDER BY m.conversation_id, m.seq) FROM {V}.token_mappings m
        WHERE m.borrower_id = b.borrower_id AND m.pii_type = '{t}' AND m.status = 'ACTIVE') AS {t.lower()}""" for t in types)
    con.execute(f"""CREATE OR REPLACE VIEW {M}.borrower_profile AS
SELECT b.borrower_id, (SELECT count(*) FROM {C}.l5_conversations c WHERE c.borrower_id = b.borrower_id) AS n_conversations,
  {cols}
FROM {C}.l5_borrowers b""")
    notes = {
        f"{M}.conversations": ("TABLE", "Non-personal metadata per conversation (language, scenario, channel, counts). No text, no borrower link (that lives in Layer 5)."),
        f"{M}.borrower_profile": ("VIEW", "Per borrower, the vault TOKENS per PII type as 'conversation:<TOKEN>'. A borrower disappears from it when erased (lineage and vault rows gone)."),
        f"{S['raw']}.conversations": ("TABLE", "INPUT, plaintext, SYNTHETIC. Before detection. " + ("The held-out FINAL split only, kept apart from dev + test." if source == "final" else "Dev + test splits only (the final split is in corpus_final_*).")),
        f"{S['raw']}.answer_key": ("TABLE", "Labelled PII spans of the synthetic corpus (plaintext, synthetic). Used for scoring Layer 1."),
        f"{V}.vault_records": ("TABLE", "ENCRYPTED PII values (AES-GCM ciphertext + nonce), one per token."),
        f"{V}.token_mappings": ("TABLE", "token (<PHONE_1>) -> type, borrower, conversation. No PII."),
        f"{V}.borrower_keys": ("TABLE", "One data key per borrower, stored wrapped under the master key. Erasure destroys it."),
        f"{V}.blind_indexes": ("TABLE", "Keyed digest per value: equality checks without decrypting."),
        f"{V}.vault_context": ("TABLE", "Encrypted short-lived conversation context (previous turns)."),
        f"{V}.vault_operations": ("TABLE", "Vault audit rows: what operation, who, when. No values."),
        f"{V}.vault_idempotency": ("TABLE", "Retry keys so a repeated request cannot create duplicates."),
        f"{V}.key_nonce_state": ("TABLE", "Per-key nonce counter (a nonce never repeats under one key)."),
        f"{V}.borrower_state": ("TABLE", "ACTIVE / ERASURE_PENDING / ERASED per borrower."),
        f"{V}.erasure_jobs": ("TABLE", "Vault-level erasure requests and their outcome."),
        f"{V}.vault_record_tombstones": ("TABLE", "Non-sensitive proof that a record existed and how it ended."),
        f"{V}.vault_key_state": ("TABLE", "Which master-secret version the deployment is on."),
        f"{V}.vault_meta": ("TABLE", "Schema version."),
    }
    for t, (kind, c) in notes.items():
        schema, name = t.split(".")
        if con.execute("select 1 from information_schema.tables where table_schema=%s and table_name=%s", (schema, name)).fetchone():
            con.execute(psycopg.sql.SQL("COMMENT ON {} {} IS {}").format(psycopg.sql.SQL(kind), psycopg.sql.SQL(t), psycopg.sql.Literal(c)))
    con.commit()
    from shared.compliance_db.views import create_borrower_views
    create_borrower_views(con, V, C, M)                                       # borrower_record / borrower_footprint (see shared/compliance_db/views.py)
    con.commit()
    print("view + comments done; PII types in vault:", types)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--limit", type=int, default=500, help="conversations (0 = all dev + test)")
    ap.add_argument("--group", type=int, default=5, help="consecutive conversations per synthetic borrower")
    ap.add_argument("--source", choices=sorted(SOURCES), default="main", help="main = dev + test (default); final = the held-out final split, into its own schemas")
    ap.add_argument("--prefix", default=None, help="schema prefix (default: corpus, or corpus_final with --source final)")
    ap.add_argument("--borrower-prefix", default=None, help="synthetic borrower id prefix (default: BRW, or FIN with --source final)")
    ap.add_argument("--db", default=os.environ.get("CORPUS_DB_URL", DEFAULT_DB), help="libpq URI of the database (no schema options)")
    ap.add_argument("--reset", action="store_true", help="drop and rebuild the vault / compliance / masked schemas first")
    ap.add_argument("--gateway-events", action="store_true", help="also write the gateway's own events (detect / tokenise / audit ...) into the audit chain: much larger")
    a = ap.parse_args(argv)
    a.prefix = a.prefix or ("corpus_final" if a.source == "final" else "corpus")
    if a.source == "final" and a.prefix == "corpus":
        raise SystemExit("the final split must not be loaded into the dev + test schemas: use the default prefix corpus_final (or another one)")
    S = schemas(a.prefix)
    cfg = config_from_url(a.db + ("&" if "?" in a.db else "?") + f"schema={S['comp']}&logs_schema={S['masked']}", save_every=10 ** 9)
    with psycopg.connect(cfg.dsn) as con:
        setup(con, cfg, S, a.reset)
        load_raw(con, S, a.source)
        run(con, cfg, S, a.limit, a.group, a.gateway_events, a.source, a.borrower_prefix or ("FIN" if a.source == "final" else "BRW"))
        make_view(con, S, a.source)
    return 0


if __name__ == "__main__":
    sys.exit(main())
