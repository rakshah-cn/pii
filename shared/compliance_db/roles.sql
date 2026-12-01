-- Compliance schemas (Layers 4 / 5 / 6 / 7): roles and schemas, part 1 of 2.   Run ONCE per database as a superuser / admin, AFTER layer2_vault/database/roles.sql
-- (it reuses vault_migration, vault_app, vault_readonly, vault_admin from there). Part 2 is grants.sql: run it AFTER python -m shared.compliance_db.migrate
-- and again after every schema change (idempotent).
--
--   vault_migration     owns the schemas and tables; runs the migration (deploy time only)
--   vault_app           what the RUNNING gateway / demo connects as (COMPLIANCE_DB_URL). Appends audit records, upserts lineage, INSERTS masked logs, reads consents.
--                       It can NOT update or delete an audit record, can NOT read or delete a log row, can NOT delete lineage: a compromised gateway cannot cover its tracks.
--   compliance_erasure  the Layer 6 erasure process (COMPLIANCE_ERASURE_DB_URL). Reads and DELETES logs and lineage rows, appends its audit record. Cannot alter or delete audit.
--   consent_admin       whoever records grants / withdrawals of consent (the consent-management tool). Writes l4_consents only.
--   vault_readonly      operators / auditors: lineage + audit chain + consent records + the two views. NOT the masked logs.   vault_admin inherits it.
-- Schemas are called "compliance" and "masked" below; replace them (sed) if COMPLIANCE_DB_URL uses other names.
-- SET PASSWORDS OUT OF BAND (never in this file):  ALTER ROLE vault_app PASSWORD '...';  and require TLS + scram-sha-256 in pg_hba.conf.
-- STATUS: exercised by shared/compliance_db/test_roles.py against a scratch PostgreSQL cluster; NOT reviewed by a DBA, NOT run on a managed service.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'compliance_erasure') THEN CREATE ROLE compliance_erasure LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'consent_admin')      THEN CREATE ROLE consent_admin      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS compliance AUTHORIZATION vault_migration;
CREATE SCHEMA IF NOT EXISTS masked     AUTHORIZATION vault_migration;
REVOKE ALL ON SCHEMA compliance, masked FROM PUBLIC;
GRANT USAGE ON SCHEMA compliance, masked TO vault_app, vault_readonly, vault_admin, compliance_erasure, consent_admin;
GRANT USAGE, CREATE ON SCHEMA compliance, masked TO vault_migration;
