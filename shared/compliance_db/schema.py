"""DDL for the compliance schemas. Idempotent (CREATE ... IF NOT EXISTS); run at deploy time as the migration role:  python -m shared.compliance_db.migrate

  <schema>.l4_consents          Layer 4  consent records (what PgConsentRegistry reads and writes)
  <schema>.l4_write_decisions   Layer 4  VIEW over the audit chain: every consent-guard decision
  <schema>.l5_*                 Layer 5  lineage: borrowers, conversations, refs (stored copies), token and conversation indexes, derivative edges
  <schema>.l7_audit_log         Layer 7  append-only hash chain
  <schema>.l6_erasure_runs      Layer 6  VIEW over the audit chain: one row per erasure run
  <logs_schema>.logs | vectors | eval_sets | calls   the masked stores: what Layer 4 writes and Layer 6 reads and deletes (placeholders only, no borrower id)
Nothing here holds a raw personal value or a raw borrower-level secret: ids, keyed hashes, tokens, masked text."""
import psycopg.sql

from . import ComplianceConfig


def _tables(C):
    return [
        f"""CREATE TABLE IF NOT EXISTS {C}.l7_audit_log (
            seq bigint PRIMARY KEY, ts double precision NOT NULL, kind text, type text, borrower_hash text,
            prev_hash text NOT NULL, hash text NOT NULL UNIQUE, record text NOT NULL)""",
        f"CREATE TABLE IF NOT EXISTS {C}.l5_borrowers (borrower_id text PRIMARY KEY, name_hash text)",
        f"CREATE TABLE IF NOT EXISTS {C}.l5_conversations (conversation_id text PRIMARY KEY, borrower_id text NOT NULL REFERENCES {C}.l5_borrowers)",
        f"CREATE TABLE IF NOT EXISTS {C}.l5_refs (ref text PRIMARY KEY, kind text NOT NULL, borrower_id text, purpose text, consent_id text)",
        f"CREATE TABLE IF NOT EXISTS {C}.l5_ref_tokens (ref text NOT NULL REFERENCES {C}.l5_refs ON DELETE CASCADE, token text NOT NULL, PRIMARY KEY (ref, token))",
        f"CREATE TABLE IF NOT EXISTS {C}.l5_ref_conversations (ref text NOT NULL REFERENCES {C}.l5_refs ON DELETE CASCADE, conversation_id text NOT NULL, PRIMARY KEY (ref, conversation_id))",
        f"CREATE TABLE IF NOT EXISTS {C}.l5_edges (parent text NOT NULL, child text NOT NULL, relation text, PRIMARY KEY (parent, child))",
        f"""CREATE TABLE IF NOT EXISTS {C}.l4_consents (
            consent_id text PRIMARY KEY, borrower_id text NOT NULL, purposes text[] NOT NULL, status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','withdrawn')),
            expires_at double precision, granted_at double precision NOT NULL DEFAULT extract(epoch from now()), withdrawn_at double precision)""",
        f"""CREATE TABLE IF NOT EXISTS {C}.l8_cases (
            sid text PRIMARY KEY, case_no integer NOT NULL UNIQUE, borrower_id text NOT NULL UNIQUE, conversation_id text NOT NULL UNIQUE,
            initials text, profile jsonb, state text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE','ERASED')), n_messages integer NOT NULL DEFAULT 0,
            planted boolean NOT NULL DEFAULT false, planted_items jsonb, last_erasure jsonb,
            created_at double precision NOT NULL, updated_at double precision NOT NULL, erased_at double precision)""",
        f"""CREATE TABLE IF NOT EXISTS {C}.l8_privacy_requests (
            request_id text PRIMARY KEY, sid text NOT NULL REFERENCES {C}.l8_cases, case_no integer NOT NULL, type text NOT NULL, state text NOT NULL, reason text NOT NULL,
            created_at double precision NOT NULL, updated_at double precision NOT NULL, initiator jsonb, history jsonb, result jsonb, borrower_hash text)""",
        f"""CREATE OR REPLACE VIEW {C}.l4_write_decisions AS
            SELECT seq, to_timestamp(ts) AS at, kind AS decision, (record::jsonb)->>'store' AS store, (record::jsonb)->>'record_id' AS record_id,
                   (record::jsonb)->>'purpose' AS purpose, (record::jsonb)->>'reason' AS reason, borrower_hash
            FROM {C}.l7_audit_log WHERE kind IN ('write_allowed','write_rejected','write_failed')""",
        f"""CREATE OR REPLACE VIEW {C}.l6_erasure_runs AS
            SELECT seq, to_timestamp(ts) AS at, (record::jsonb)->>'request_id' AS request_id, borrower_hash, (record::jsonb)->>'status' AS status,
                   ((record::jsonb)->>'passes')::int AS passes, (record::jsonb)->'vault' AS vault, (record::jsonb)->'stores' AS stores,
                   (record::jsonb)->'methods' AS methods, ((record::jsonb)->>'escalate')::boolean AS escalate,
                   jsonb_exists(record::jsonb, 'sig') AS signed          -- has a signature (layer7_audit/signing.py verify_log checks it: the view only shows whether one is there)
            FROM {C}.l7_audit_log WHERE type = 'erasure'""",
    ]


STORES = ("logs", "vectors", "eval_sets", "calls")         # tables of the masked stores in <logs_schema> (layer6_erasure.pg_store.TABLES)


def _store_tables(M):
    out = []
    for t in STORES:
        out += [
            f"""CREATE TABLE IF NOT EXISTS {M}.{t} (
                seq bigserial UNIQUE, log_id text PRIMARY KEY, conversation_id text,
                text text, reply_masked text, purpose text, consent_id text, lawful_basis text, basis_note text, explicit_consent boolean, collected_at text,
                embedding double precision[], extra jsonb)""",
            f"ALTER TABLE {M}.{t} ADD COLUMN IF NOT EXISTS extra jsonb",                          # tables created by an earlier version
            f"ALTER TABLE {M}.{t} ADD COLUMN IF NOT EXISTS embedding double precision[]",
            f"ALTER TABLE {M}.{t} ALTER COLUMN conversation_id DROP NOT NULL",                    # the demo plants copies that carry no conversation id (that is the point of the demo)
            f"CREATE INDEX IF NOT EXISTS {t}_by_conversation ON {M}.{t} (conversation_id)",
        ]
    return out


COMMENTS = {
    "{C}.l8_cases": "The console's borrower CASES (case number, borrower / conversation ids, initials, loan profile, state, message count). Never the name. Erasure wipes initials and profile and keeps the ids and state.",
    "{C}.l8_privacy_requests": "Privacy (erasure) requests with the maker-checker steps: who did what and when, and the erasure result. Free-text notes are NOT stored (history keeps only that a note existed).",
    "{M}.vectors": "LAYER 6 STORE ('vector_store'): chunks of masked text with their embedding vectors (embedding double precision[]). Same shape as logs.",
    "{M}.eval_sets": "LAYER 6 STORE ('eval_sets'): evaluation items. The consent policy only lets explicit-consent model_improvement data in.",
    "{M}.calls": "LAYER 6 STORE ('calls'): one record per finished voice / chat call (status, language, timings, end reason, disposition in 'extra'). The masked turns are in logs.",
    "{M}.logs": "LAYER 4 STORE ('logs'): one masked message (+ reply) per row, written through the consent guard. Placeholders like <PHONE_1>, never real values, no borrower id. 'extra' = any other fields of the record.",
    "{C}.l4_consents": "Layer 4 consent records: which borrower consented to which purposes, status, expiry. Read by PgConsentRegistry when a write claims or needs explicit consent.",
    "{C}.l4_write_decisions": "VIEW over l7_audit_log: every consent-guard decision (write_allowed / write_rejected / write_failed) with the reason.",
    "{C}.l5_borrowers": "Layer 5 lineage: one row per borrower (keyed name hash if a name was registered).",
    "{C}.l5_conversations": "Layer 5 lineage: which conversation belongs to which borrower.",
    "{C}.l5_refs": "Layer 5 lineage: every stored copy ('log:<id>') with its owner, purpose and consent id.",
    "{C}.l5_ref_tokens": "Layer 5 inverted index: which vault tokens each stored copy mentions.",
    "{C}.l5_ref_conversations": "Layer 5 inverted index: which conversations each stored copy belongs to.",
    "{C}.l5_edges": "Layer 5 lineage: derived-from links between copies (log -> chunk -> embedding ...).",
    "{C}.l7_audit_log": "Layer 7: append-only hash chain (hash = SHA256(previous hash + record)). Ids, keyed borrower hashes, reasons, counts - no personal data.",
    "{C}.l6_erasure_runs": "VIEW over l7_audit_log: one row per Layer 6 erasure run (status, passes, stores found/deleted, vault result).",
}
VIEWS = ("l4_write_decisions", "l6_erasure_runs")


VAULT_COMMENTS = {      # the vault's own migration does not comment its tables; the console's Database screen shows these when the catalogue has none
    "vault_records": "ENCRYPTED PII values (AES-GCM ciphertext + nonce), one per token.",
    "token_mappings": "token (<PHONE_1>) -> type, borrower, conversation. No PII.",
    "borrower_keys": "One data key per borrower, stored wrapped under the master key. Erasure destroys it.",
    "blind_indexes": "Keyed digest per value: equality checks without decrypting.",
    "vault_context": "Encrypted short-lived conversation context (previous turns).",
    "vault_operations": "Vault audit rows: what operation, who, when. No values.",
    "vault_idempotency": "Retry keys so a repeated request cannot create duplicates.",
    "key_nonce_state": "Per-key nonce counter (a nonce never repeats under one key).",
    "borrower_state": "ACTIVE / ERASURE_PENDING / ERASED per borrower.",
    "erasure_jobs": "Vault-level erasure requests and their outcome.",
    "vault_record_tombstones": "Non-sensitive proof that a record existed and how it ended.",
    "vault_key_state": "Which master-secret version the deployment is on.",
    "vault_meta": "Schema version.",
}


def ensure_schema(con, cfg: ComplianceConfig, comments=True):
    """Create / upgrade the tables. `con` is a psycopg connection (autocommit or not: the caller commits). Needs CREATE on the database for a new schema."""
    C, M = cfg.comp_schema, cfg.logs_schema
    for s in (C, M):                              # roles.sql creates the schemas for the restricted roles; CREATE SCHEMA needs CREATE on the DATABASE even when it exists, which the migration role must not have
        if con.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s", (s,)).fetchone() is None:
            con.execute(f"CREATE SCHEMA {s}")
    for sql in _tables(C) + _store_tables(M):
        con.execute(sql)
    if comments:
        for t, c in COMMENTS.items():
            full = t.format(C=C, M=M)
            kind = "VIEW" if full.split(".")[1] in VIEWS else "TABLE"
            con.execute(psycopg.sql.SQL("COMMENT ON {} {} IS {}").format(psycopg.sql.SQL(kind), psycopg.sql.SQL(full), psycopg.sql.Literal(c)))
