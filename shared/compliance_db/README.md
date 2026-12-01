# Compliance layers in PostgreSQL (Layers 4, 5, 6, 7)

Layers 4 to 7 used to keep their state in files and memory (a JSON lineage file, a JSONL audit log, an in-memory consent registry, JSONL stores).
This package lets them keep it in PostgreSQL instead. It is **off unless `COMPLIANCE_DB_URL` is set**: with it unset, every layer behaves exactly as before.

## Switch it on

```bash
export COMPLIANCE_DB_URL='postgresql://USER@/DB?host=/var/run/postgresql&schema=compliance&logs_schema=masked'
python -m shared.compliance_db.migrate          # creates the tables (as the migration role)
```
`schema` (default `compliance`) holds the Layer 4 / 5 / 7 tables; `logs_schema` (default `masked`) holds the masked `logs` store.
Other query options (`host`, `port`, `sslmode` ...) go to libpq. Also: `COMPLIANCE_SAVE_EVERY` (lineage save cadence, default 1), `COMPLIANCE_AUDIT_STRICT=1`
(block a message whose audit trail could not be written), `COMPLIANCE_ERASURE_DB_URL` (the erasure process's own login). For the demo: `./run_demo.sh --postgres`.

With the URL set, `Gateway()` persists by default: every finished message goes through the **Layer 4 guarded write** into the masked logs, is registered in **Layer 5**
lineage, and the gateway's events go into the **Layer 7** chain. `Gateway(persistence=False)` switches that off.

## What lives where

| Object | Layer | What it is |
|---|---|---|
| `<logs_schema>.logs` | 4 store / 6 | masked messages (placeholders only, **no borrower id**); what Layer 6 reads and deletes. `extra` jsonb holds any other fields of a record |
| `l4_consents` | 4 | consent records; `PgConsentRegistry` reads it on every check, so a withdrawal applies at once |
| `l4_write_decisions` (view) | 4 | every consent-guard decision, from the audit chain |
| `l5_borrowers`, `l5_conversations`, `l5_refs`, `l5_ref_tokens`, `l5_ref_conversations`, `l5_edges` | 5 | lineage: borrower -> conversation -> stored copy -> vault tokens, plus derivative links |
| `l7_audit_log` | 7 | append-only hash chain (`hash = SHA256(previous hash + record)`); `verify_chain()` is the file version's, unchanged |
| `l8_cases` | console | the console's borrower cases: case number, borrower / conversation ids, initials, loan profile, state, message count. **Never the name.** Erasure wipes initials and profile, keeps ids and state |
| `l8_privacy_requests` | console | privacy (erasure) requests and their maker-checker steps. Free-text notes are not stored |
| `l6_erasure_runs` (view) | 6 | one row per erasure run, from the audit chain |

Code: `layer7_audit/pg_chain.py`, `layer5_lineage/pg_registry.py`, `layer4_consent/pg_registry.py`, `layer6_erasure/pg_store.py`, `layer3_gateway/pg_stack.py`
(the factory), `shared/compliance_db/` (config, DDL, migration, roles). Layer 6 takes the Postgres stores through `build_agent(..., catalog_cls=stack.catalog_cls)`.

## Roles (least privilege)

`roles.sql` then (after the migration) `grants.sql`, run after `layer2_vault/database/roles.sql`. Tested in `test_roles.py` on a scratch cluster.

| Login | Can | Cannot |
|---|---|---|
| `vault_app` (the running gateway / demo) | append audit records, upsert lineage, **insert** masked logs, read consents | update or delete an audit record, read or delete a log row, delete lineage, grant a consent |
| `compliance_erasure` (Layer 6) | read and **delete** logs and lineage rows, append its audit record | alter or delete audit history, insert logs or consents |
| `consent_admin` (consent tool) | write `l4_consents` | touch audit, logs, lineage |
| `vault_readonly` / `vault_admin` | read lineage, audit chain, consents, the two views | read the masked logs, write anything |

## See it in the console

`./run_demo.sh --postgres`, then open the console and choose **Postgres storage** (nav group STORAGE). Four tabs, all read-only (`layer8_demo/db_showcase.py`, `/api/db/*`):
**Tables** (every schema and table with row counts, descriptions and a paged data grid; encrypted columns show as a length and a hex prefix), **Borrowers** (tokens per PII type, key status,
stored copies and lineage per borrower), **Call records** (finished calls and their dispositions), **Raw -> masked** (a synthetic corpus row next to what the pipeline stored; needs the corpus run).
If the corpus run's schemas are in the same database the screen offers it as a second group. Row data needs an auditor / privacy-officer / DPO role; the table list is open to every role.

## See one borrower in DBeaver

Two views in the masked schema (`shared/compliance_db/views.py`, created by the migration, the demo start-up and the corpus loader; read-only; ciphertext only as a size and a hex prefix):
```sql
SELECT * FROM demo_masked.borrower_record    WHERE borrower_id = 'B-xxxxxxx';   -- ONE row: state, key status, counts, tokens per type, encrypted values, the masked conversation (use DBeaver's Record button)
SELECT store, record_id, detail FROM demo_masked.borrower_footprint WHERE borrower_id = 'B-xxxxxxx' ORDER BY store, record_id;   -- every stored record, one line each
```
After an erasure `borrower_record` returns NO row for that borrower, and `borrower_footprint` shows only the proof rows (key DESTROYED, state ERASED, case ERASED). Always filter by `borrower_id`.

## Keys

`AUDIT_HMAC_KEY` and `LINEAGE_HMAC_KEY` (production). If unset, a demo key is **derived from `VAULT_MASTER_KEY`** and a warning is issued; use separate keys in production.

## Limits (honest)

- Tested against a local PostgreSQL 16 over a unix socket and a scratch cluster over TCP without TLS; no replication, no managed service, **roles not reviewed by a DBA**.
- A tamperer who can rewrite the whole audit table and recompute every hash defeats a bare chain: anchor `head()` where the writer cannot edit it.
- The lineage registry still works in memory (O(1) lookups for Layer 6) and is saved after changes; a crash between a log write and the next lineage save leaves a log row that lineage
  does not know (Layer 6's conversation and raw-value sweeps are the safety net for that).
- Vectors, eval sets and unregistered stores in the demo stay mock files on purpose (the real layouts are unknown).
- In PostgreSQL mode the demo's case list, case numbers and privacy requests are read from `l8_cases` / `l8_privacy_requests` at start-up (sample cases are seeded only when the table is empty); a restored case shows its conversation rebuilt from the MASKED records (typed text and per-stage detail were never stored). The vault should be in PostgreSQL too (`VAULT_DB_URL`, which `./run_demo.sh --postgres` sets), otherwise restored cases have no vault data behind them.
- The demo uses ONE database login; with `COMPLIANCE_ERASURE_DB_URL` set, the demo's own erase button still uses the normal login.
- Gateway events are persisted only when the gateway writes them through `stack.events` (the default when the URL is set); the bulk corpus loader leaves them off unless `--gateway-events`.
