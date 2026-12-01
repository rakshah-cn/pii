-- Compliance schemas: table grants, part 2 of 2. Run as vault_migration (the owner) or a superuser, after python -m shared.compliance_db.migrate and after every schema change.
-- Idempotent. See roles.sql for what each role is for. Each grant below is only what the code does to that table (see layer*/pg_*.py).

-- reset, then grant explicitly: nothing is inherited by accident
REVOKE ALL ON ALL TABLES    IN SCHEMA compliance, masked FROM PUBLIC, vault_app, vault_readonly, vault_admin, compliance_erasure, consent_admin;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA compliance, masked FROM PUBLIC, vault_app, vault_readonly, vault_admin, compliance_erasure, consent_admin;

-- vault_app: the running gateway / demo
GRANT SELECT, INSERT ON compliance.l7_audit_log TO vault_app;                                   -- append-only: NO update, NO delete
GRANT SELECT, INSERT, UPDATE ON compliance.l5_borrowers, compliance.l5_conversations, compliance.l5_refs, compliance.l5_edges TO vault_app;
GRANT SELECT, INSERT ON compliance.l5_ref_tokens, compliance.l5_ref_conversations TO vault_app;  -- these only grow until a borrower is erased (the erasure role deletes)
GRANT SELECT ON compliance.l4_consents TO vault_app;                                            -- reads consents; cannot grant itself one
GRANT SELECT, INSERT, UPDATE ON compliance.l8_cases, compliance.l8_privacy_requests TO vault_app;     -- the console's cases and privacy requests (never deleted)
GRANT SELECT ON compliance.l4_write_decisions TO vault_app;                                     -- the console shows when each message was written
GRANT INSERT ON masked.logs, masked.vectors, masked.eval_sets, masked.calls TO vault_app;      -- writes masked records; cannot read, change or delete them
GRANT USAGE ON SEQUENCE masked.logs_seq_seq, masked.vectors_seq_seq, masked.eval_sets_seq_seq, masked.calls_seq_seq TO vault_app;

-- compliance_erasure: the Layer 6 agent
GRANT SELECT, INSERT ON compliance.l7_audit_log TO compliance_erasure;                          -- reads the chain tail, appends its erasure record; cannot alter history
GRANT SELECT, DELETE ON compliance.l5_borrowers, compliance.l5_conversations, compliance.l5_refs, compliance.l5_ref_tokens, compliance.l5_ref_conversations, compliance.l5_edges TO compliance_erasure;
GRANT SELECT, DELETE ON masked.logs, masked.vectors, masked.eval_sets, masked.calls TO compliance_erasure;      -- reads to find copies, deletes them; cannot insert

-- consent_admin: the consent-management tool
GRANT SELECT, INSERT, UPDATE ON compliance.l4_consents TO consent_admin;

-- vault_readonly (and vault_admin through membership): lineage, audit chain, consents and the two views. Not the masked logs.
GRANT SELECT ON compliance.l7_audit_log, compliance.l5_borrowers, compliance.l5_conversations, compliance.l5_refs, compliance.l5_ref_tokens, compliance.l5_ref_conversations,
                compliance.l5_edges, compliance.l4_consents, compliance.l4_write_decisions, compliance.l6_erasure_runs, compliance.l8_cases, compliance.l8_privacy_requests TO vault_readonly;

-- tables created by later migrations get NO automatic access: add them above and re-run this file
ALTER DEFAULT PRIVILEGES FOR ROLE vault_migration IN SCHEMA compliance, masked REVOKE ALL ON TABLES FROM vault_app, compliance_erasure, consent_admin, vault_readonly;
