-- ============================================================================
-- TE-03 database tour  --  open this in DBeaver and step through it.
--
-- Connection : te03_vault_test   (user rakshah, the password you set with \password)
-- How to run : click inside a query, press Ctrl+Enter  -> runs just that query
--              Alt+X                                   -> runs the whole file (many result tabs)
-- Read-only  : every statement below is a SELECT. Nothing here changes data.
--
-- The data is SYNTHETIC (made-up borrowers). The "raw" section shows plaintext
-- on purpose, so you can compare it with the masked version. Do not paste
-- query results from section 1 into chats or slides.
-- ============================================================================


-- ############################################################################
-- 0. ORIENTATION: which schemas, how big
-- ############################################################################

-- 0.1  The schemas of this tour (ignore public, vault_demo, demo_view, t_*, race_*, p_*, m_*)
SELECT schema_name
FROM information_schema.schemata
WHERE schema_name LIKE 'corpus\_%' OR schema_name LIKE 'demo\_%'
ORDER BY 1;

-- 0.2  Exact row count of every table in the four main schemas
--      (DBeaver's "Row Count Estimate" shows 0 because the bulk load never
--       refreshed statistics. This query counts for real.)
SELECT table_schema, table_name,
       (xpath('/row/c/text()',
              query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name),
                           false, true, '')))[1]::text AS exact_rows
FROM information_schema.tables
WHERE table_schema IN ('corpus_raw','corpus_vault','corpus_masked','corpus_compliance')
  AND table_type = 'BASE TABLE'
ORDER BY 1, 2;


-- ############################################################################
-- 1. corpus_raw  --  the test paper (plaintext + answer key)
-- ############################################################################

-- 1.1  One row per conversation (21,250). 'id' is the corpus id used everywhere else.
SELECT id, split, lang, scenario, form, channel, primary_pii, difficulty, n_spans, n_turns
FROM corpus_raw.conversations
ORDER BY id
LIMIT 20;

-- 1.2  The full plaintext of ONE conversation  (click the 'text' cell, then the value panel)
SELECT id, lang, n_turns, text
FROM corpus_raw.conversations
WHERE id = 'dev_000000';

-- 1.3  The answer key for that conversation: every PII value, where it sits, what kind
SELECT span_no, pii_type, value, turn, rendering, noisy, start_char, end_char
FROM corpus_raw.answer_key
WHERE id = 'dev_000000'
ORDER BY span_no;

-- 1.4  How many labelled values of each type (34,321 in total)
SELECT pii_type, count(*) AS n
FROM corpus_raw.answer_key
GROUP BY 1
ORDER BY 2 DESC;


-- ############################################################################
-- 2. corpus_vault  --  the locked room (only ciphertext lives here)
-- ############################################################################

-- 2.1  Encrypted values. Look at 'ciphertext': it is bytes, not readable.
SELECT vault_id, borrower_id, conversation_id, pii_type,
       ciphertext,                          -- unreadable on purpose
       length(ciphertext) AS cipher_bytes,
       key_id, purpose_id, status
FROM corpus_vault.vault_records
WHERE borrower_id = 'BRW-0001'
ORDER BY created_at
LIMIT 20;

-- 2.2  The token the outside world uses for each vault record
SELECT token, pii_type, conversation_id, seq, status, vault_id
FROM corpus_vault.token_mappings
WHERE borrower_id = 'BRW-0001'
ORDER BY conversation_id, seq;

-- 2.3  The one key per borrower. THIS ROW is what erasure destroys.
--      wrapped_dek = the borrower's data key, itself encrypted by the master key.
SELECT borrower_id, key_status, dek_version, kek_version, usage_count,
       length(wrapped_dek) AS wrapped_dek_bytes, destroyed_at, destroy_reason
FROM corpus_vault.borrower_keys
WHERE borrower_id IN ('BRW-0001', 'BRW-0002');

-- 2.4  Is each borrower ACTIVE or ERASED?  (all ACTIVE until you run an erasure)
SELECT state, count(*) FROM corpus_vault.borrower_state GROUP BY 1;

-- 2.5  Blind index: a keyed hash so the vault can ask "seen this value before?"
--      without decrypting anything
SELECT pii_type, index_version, index_digest
FROM corpus_vault.blind_indexes
WHERE borrower_id = 'BRW-0001'
LIMIT 10;

-- 2.6  Per-conversation encrypted context (needed to mask the NEXT turn well)
SELECT borrower_id, conversation_id, length(ciphertext) AS cipher_bytes, version
FROM corpus_vault.vault_context
WHERE borrower_id = 'BRW-0001'
ORDER BY conversation_id;

-- 2.7  What the vault has been asked to do
SELECT operation_type, status, count(*) FROM corpus_vault.vault_operations GROUP BY 1, 2;

-- 2.8  Empty until someone erases a borrower
SELECT * FROM corpus_vault.erasure_jobs;
SELECT * FROM corpus_vault.vault_record_tombstones;


-- ############################################################################
-- 3. corpus_masked  --  what the LLM, logs and analysts see
-- ############################################################################

-- 3.1  One row per conversation
SELECT * FROM corpus_masked.conversations ORDER BY conv_id LIMIT 20;

-- 3.2  The masked messages of ONE conversation, turn by turn
--      Compare with 1.2: the Aadhaar digits became <AADHAAR_1>.
SELECT turn_no, text, purpose, lawful_basis, explicit_consent
FROM corpus_masked.logs
WHERE conversation_id = 'dev_000000'
ORDER BY turn_no;

-- 3.3  Only the lines that contain a token
SELECT conversation_id, turn_no, text
FROM corpus_masked.logs
WHERE text ~ '<[A-Z_]+_[0-9]+>'
ORDER BY seq
LIMIT 30;

-- 3.4  How often each kind of token appears in the logs
SELECT regexp_replace(m[1], '_[0-9]+$', '') AS token_type, count(*) AS n
FROM corpus_masked.logs, regexp_matches(text, '<([A-Z_]+_[0-9]+)>', 'g') AS m
GROUP BY 1
ORDER BY 2 DESC;

-- 3.5  VIEW: per borrower, which tokens appeared in which conversation
SELECT * FROM corpus_masked.borrower_profile WHERE borrower_id = 'BRW-0001';

-- 3.6  VIEW: the whole story of one borrower in a single row
--      (counts, tokens as JSON, encrypted records as size + first bytes, masked conversation)
SELECT * FROM corpus_masked.borrower_record WHERE borrower_id = 'BRW-0001';

-- 3.7  VIEW: every stored record for one borrower, one line each.
--      After an erasure most of these lines disappear.
SELECT store, count(*) AS records
FROM corpus_masked.borrower_footprint
WHERE borrower_id = 'BRW-0001'
GROUP BY 1
ORDER BY 1;

-- 3.8  Empty in the corpus run (the live demo fills them)
SELECT 'calls' AS tbl, count(*) FROM corpus_masked.calls
UNION ALL SELECT 'vectors',   count(*) FROM corpus_masked.vectors
UNION ALL SELECT 'eval_sets', count(*) FROM corpus_masked.eval_sets;


-- ############################################################################
-- 4. corpus_compliance  --  the paper trail
-- ############################################################################

-- 4.1  Who owns which conversation
SELECT * FROM corpus_compliance.l5_conversations WHERE borrower_id = 'BRW-0001' ORDER BY 1;

-- 4.2  Lineage: every stored log record points back to its borrower and purpose
SELECT r.ref, r.kind, r.borrower_id, r.purpose, rc.conversation_id
FROM corpus_compliance.l5_refs r
JOIN corpus_compliance.l5_ref_conversations rc USING (ref)
WHERE r.borrower_id = 'BRW-0001'
ORDER BY r.ref
LIMIT 20;

-- 4.3  Which tokens each record contains
SELECT ref, token FROM corpus_compliance.l5_ref_tokens ORDER BY ref LIMIT 20;

-- 4.4  The audit chain: each row's prev_hash equals the row before's hash
SELECT seq, kind, borrower_hash, prev_hash, hash, record
FROM corpus_compliance.l7_audit_log
ORDER BY seq
LIMIT 10;

-- 4.5  Check the chain links yourself: expect 0 broken links
--      (this checks the links only; it does not recompute the hashes)
SELECT count(*) AS broken_links
FROM (SELECT prev_hash, lag(hash) OVER (ORDER BY seq) AS expected
      FROM corpus_compliance.l7_audit_log) t
WHERE expected IS NOT NULL AND prev_hash <> expected;

-- 4.6  VIEW: the write decisions (all 'write_allowed' in the corpus run)
SELECT decision, store, purpose, count(*)
FROM corpus_compliance.l4_write_decisions
GROUP BY 1, 2, 3;

-- 4.7  Empty in the corpus run (contract basis needs no consent row; demo fills the l8 tables)
SELECT 'l4_consents' AS tbl, count(*) FROM corpus_compliance.l4_consents
UNION ALL SELECT 'l8_cases',            count(*) FROM corpus_compliance.l8_cases
UNION ALL SELECT 'l8_privacy_requests', count(*) FROM corpus_compliance.l8_privacy_requests;


-- ############################################################################
-- 5. FOLLOW ONE VALUE THROUGH ALL FOUR SCHEMAS  (BRW-0001, conversation dev_000000)
-- ############################################################################

-- 5.1  raw: the original value and where it was said
SELECT 'raw' AS layer, turn, pii_type, value AS what_is_stored
FROM corpus_raw.answer_key
WHERE id = 'dev_000000' AND pii_type = 'AADHAAR';

-- 5.2  masked: what the same turns look like after masking
SELECT 'masked' AS layer, turn_no AS turn, 'AADHAAR' AS pii_type, text AS what_is_stored
FROM corpus_masked.logs
WHERE conversation_id = 'dev_000000' AND turn_no IN (5, 7)
ORDER BY turn_no;

-- 5.3  vault: the token and the encrypted record behind it
SELECT 'vault' AS layer, t.token, v.pii_type,
       length(v.ciphertext) || ' bytes encrypted' AS what_is_stored
FROM corpus_vault.token_mappings t
JOIN corpus_vault.vault_records  v ON v.vault_id = t.vault_id
WHERE t.borrower_id = 'BRW-0001' AND t.conversation_id = 'dev_000000'
  AND t.pii_type = 'AADHAAR';

-- 5.4  compliance: the record that says it happened, for whom, why
SELECT 'compliance' AS layer, a.seq, a.kind, a.record
FROM corpus_compliance.l7_audit_log a
WHERE a.record::jsonb ->> 'record_id' = 'log-dev_000000-5';


-- ############################################################################
-- 6. THE COUNTS THAT MUST MATCH  (each row: the numbers should be equal)
-- ############################################################################

SELECT 'one per masked message' AS rule,
       (SELECT count(*) FROM corpus_masked.logs)             AS masked_logs,
       (SELECT count(*) FROM corpus_compliance.l5_refs)      AS lineage_refs,
       (SELECT count(*) FROM corpus_compliance.l7_audit_log) AS audit_rows
UNION ALL
SELECT 'one per stored value',
       (SELECT count(*) FROM corpus_vault.vault_records),
       (SELECT count(*) FROM corpus_vault.token_mappings),
       (SELECT count(*) FROM corpus_vault.blind_indexes)
UNION ALL
SELECT 'one per borrower',
       (SELECT count(*) FROM corpus_vault.borrower_keys),
       (SELECT count(*) FROM corpus_vault.borrower_state),
       (SELECT count(*) FROM corpus_compliance.l5_borrowers);


-- ############################################################################
-- 7. THE OTHER TWO SETS  --  same layout, different prefix
-- ############################################################################
--   corpus_final_raw / _vault / _masked / _compliance   held-out FINAL split
--                                                        (3,750 conversations, borrowers FIN-0001..)
--   demo_vault / demo_masked / demo_compliance          what the live console (port 8808) uses
--
-- To tour them, copy any query above and change the schema prefix, e.g.:
SELECT count(*) AS final_split_masked_messages FROM corpus_final_masked.logs;
SELECT * FROM corpus_final_masked.borrower_record WHERE borrower_id = 'FIN-0001';

-- demo cases (the case chips in the console: "Case 1041 . RK"):
SELECT case_no, borrower_id, initials, state, n_messages
FROM demo_compliance.l8_cases
ORDER BY case_no DESC
LIMIT 10;
