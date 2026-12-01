"""Two read-only views that show EVERYTHING stored for a borrower, in the masked schema (so a person with DBeaver can look at one borrower without joining ten tables):

  <masked>.borrower_record      ONE row per borrower: state, key status, counts, the placeholders per PII type (jsonb), the encrypted values (type, size, first 8 bytes), and the whole
                                MASKED conversation as one text. An ERASED borrower has NO row here at all (the query returns nothing); the proof of the erasure is in borrower_footprint.
  <masked>.borrower_footprint   every stored record of a borrower, one line each (store, record id, detail): key, state, encrypted values, tokens, encrypted context, masked
                                messages, vectors, eval items, call records, lineage refs, the console case. After an erasure only the proof rows are left (key DESTROYED, state ERASED, case ERASED).
Ciphertext is shown as a length and a hex prefix, never whole; there is no raw value in any column. Always filter by borrower_id (a full scan of a large run is slow).
Created for the vault / compliance / masked schemas you give; the optional stores (vectors, eval_sets, calls) are included only if their tables exist."""
import os
from urllib.parse import parse_qsl, urlsplit


def vault_schema_from_env(env=None):
    env = os.environ if env is None else env
    for k, v in parse_qsl(urlsplit(env.get("VAULT_DB_URL", "")).query):
        if k == "schema":
            from . import _ident
            return _ident(v, "vault")                       # the name is put into SQL text (the views): only a plain identifier is accepted
    return "vault"


def _exists(con, schema, table):
    return con.execute("SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = %s AND c.relname = %s", (schema, table)).fetchone() is not None


def create_borrower_views(con, V, C, M):
    """(Re)create both views. Returns False (and creates nothing) when the vault schema is not in this database (the vault may still be SQLite)."""
    if not (_exists(con, V, "vault_records") and _exists(con, C, "l5_borrowers") and _exists(con, M, "logs")):
        return False
    stores = [t for t in ("vectors", "eval_sets", "calls") if _exists(con, M, t)]
    has_cases = _exists(con, C, "l8_cases")
    conv = f"JOIN {C}.l5_conversations c ON c.conversation_id = s.conversation_id"
    counts = "".join(f",\n  (SELECT count(*) FROM {M}.{t} s {conv} WHERE c.borrower_id = b.borrower_id) AS {t}" for t in stores)
    con.execute(f"""CREATE OR REPLACE VIEW {M}.borrower_record AS
SELECT b.borrower_id,
  {"cs.case_no" if has_cases else "NULL::integer"} AS case_no,
  coalesce(st.state, 'ACTIVE') AS state,
  k.key_status, k.dek_version, k.usage_count,
  (SELECT count(*) FROM {V}.vault_records r WHERE r.borrower_id = b.borrower_id) AS encrypted_values,
  (SELECT count(*) FROM {C}.l5_conversations c WHERE c.borrower_id = b.borrower_id) AS conversations,
  (SELECT count(*) FROM {M}.logs s {conv} WHERE c.borrower_id = b.borrower_id) AS masked_messages{counts},
  (SELECT count(*) FROM {C}.l5_refs f WHERE f.borrower_id = b.borrower_id) AS lineage_refs,
  (SELECT jsonb_object_agg(x.pii_type, x.toks) FROM (SELECT m.pii_type, array_agg(m.token ORDER BY m.conversation_id, m.seq) AS toks
      FROM {V}.token_mappings m WHERE m.borrower_id = b.borrower_id AND m.status = 'ACTIVE' GROUP BY m.pii_type) x) AS tokens,
  (SELECT jsonb_agg(jsonb_build_object('type', r.pii_type, 'bytes', length(r.ciphertext), 'ciphertext', encode(substr(r.ciphertext, 1, 8), 'hex') || '…') ORDER BY r.created_at)
      FROM {V}.vault_records r WHERE r.borrower_id = b.borrower_id) AS encrypted_records,
  (SELECT string_agg(s.text, E'\\n' ORDER BY s.seq) FROM {M}.logs s {conv} WHERE c.borrower_id = b.borrower_id) AS masked_conversation
FROM (SELECT borrower_id FROM {V}.borrower_state UNION SELECT borrower_id FROM {C}.l5_borrowers) b
LEFT JOIN {V}.borrower_state st ON st.borrower_id = b.borrower_id
{f"LEFT JOIN {C}.l8_cases cs ON cs.borrower_id = b.borrower_id" if has_cases else ""}
LEFT JOIN LATERAL (SELECT kk.key_status, kk.dek_version, kk.usage_count FROM {V}.borrower_keys kk WHERE kk.borrower_id = b.borrower_id ORDER BY kk.created_at DESC LIMIT 1) k ON true
WHERE coalesce(st.state, 'ACTIVE') <> 'ERASED'""")
    parts = [
        f"""SELECT borrower_id, 'vault.borrower_keys' AS store, key_id AS record_id, key_status || ' · DEK v' || dek_version || ' · ' || usage_count || ' uses' ||
              CASE WHEN wrapped_dek IS NULL THEN ' · key bytes gone' ELSE ' · wrapped key ' || length(wrapped_dek) || ' B' END AS detail FROM {V}.borrower_keys""",
        f"SELECT borrower_id, 'vault.borrower_state', borrower_id, state FROM {V}.borrower_state",
        f"SELECT borrower_id, 'vault.vault_records', vault_id, pii_type || ' · ciphertext ' || length(ciphertext) || ' B · ' || encode(substr(ciphertext, 1, 8), 'hex') || '…' FROM {V}.vault_records",
        f"SELECT borrower_id, 'vault.token_mappings', token, pii_type || ' · ' || conversation_id FROM {V}.token_mappings",
        f"SELECT borrower_id, 'vault.vault_context', conversation_id, 'encrypted conversation context · ' || length(ciphertext) || ' B' FROM {V}.vault_context",
        f"SELECT c.borrower_id, 'masked.logs', s.log_id, s.text FROM {M}.logs s {conv}",
    ]
    detail = {"vectors": "left(s.text, 80) || ' · ' || coalesce(array_length(s.embedding, 1), 0) || ' dims'", "eval_sets": "left(s.text, 120)", "calls": "left(s.text, 120)"}
    parts += [f"SELECT c.borrower_id, 'masked.{t}', s.log_id, {detail[t]} FROM {M}.{t} s {conv}" for t in stores]
    parts.append(f"SELECT borrower_id, 'lineage.l5_refs', ref, coalesce(purpose, '') || coalesce(' · consent ' || consent_id, '') FROM {C}.l5_refs")
    if has_cases:
        parts.append(f"SELECT borrower_id, 'case.l8_cases', sid, 'case ' || case_no || ' · ' || state || coalesce(' · ' || initials, '') FROM {C}.l8_cases")
    con.execute(f"CREATE OR REPLACE VIEW {M}.borrower_footprint AS\n" + "\nUNION ALL ".join(parts))
    for name, text in (("borrower_record", "ONE row per borrower: state, key status, counts, the placeholders per PII type, the encrypted values (size + first 8 bytes), and the whole MASKED conversation. An erased borrower has no row. Filter by borrower_id."),
                       ("borrower_footprint", "Every stored record of a borrower, one line each, across the vault, the masked stores and lineage. After erasure only the proof rows remain (key DESTROYED, state ERASED). Filter by borrower_id.")):
        con.execute(f"COMMENT ON VIEW {M}.{name} IS '{text}'")
    return True
