"""Create / upgrade the compliance tables.   python -m shared.compliance_db.migrate            (uses COMPLIANCE_DB_URL; connect as the migration role)
Idempotent. Run it at deploy time, then grants.sql (see shared/compliance_db/README.md)."""
import sys

import psycopg

from . import config_from_env
from .schema import ensure_schema
from .views import create_borrower_views, vault_schema_from_env


def main():
    cfg = config_from_env()
    if cfg is None:
        print("COMPLIANCE_DB_URL is not set"); return 2
    with psycopg.connect(cfg.dsn) as con:
        ensure_schema(con, cfg)
    print(f"compliance schema ready: {cfg.comp_schema} (layers 4/5/7) and {cfg.logs_schema} (masked logs)")
    with psycopg.connect(cfg.dsn, autocommit=True) as con:                      # the per-borrower views need the vault tables too (VAULT_DB_URL's schema); skipped if the vault is not in this database
        if create_borrower_views(con, vault_schema_from_env(), cfg.comp_schema, cfg.logs_schema):
            print(f"borrower views ready: {cfg.logs_schema}.borrower_record, {cfg.logs_schema}.borrower_footprint")
    return 0


if __name__ == "__main__":
    sys.exit(main())
