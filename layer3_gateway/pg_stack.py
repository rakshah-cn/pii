"""The PostgreSQL-backed compliance stack, built from COMPLIANCE_DB_URL (see shared/compliance_db/__init__.py for every setting).

    stack = build_stack()          # None unless COMPLIANCE_DB_URL is set
    stack.persistence              Layer 4 guarded write -> masked 'logs' store -> Layer 5 lineage (consent ids CONFIRMED against stack.consent)
    stack.vectors / evals / calls  the other masked stores (vector store, eval sets, finished-call records); Layer 6 sweeps all of them
    stack.events                   gateway events -> the Layer 7 hash chain (one transaction per request)
    stack.audit / registry / logs / consent    the Layer 7 / 5 / 4 / 'logs' objects (what Layer 6 needs)
    stack.catalog_cls              pass to layer6_erasure.agent.build_agent(..., catalog_cls=stack.catalog_cls) so erasure sweeps the Postgres logs

Gateway() uses it BY DEFAULT when COMPLIANCE_DB_URL is set (Gateway(persistence=False) switches that off). The schema must already exist:
python -m shared.compliance_db.migrate (as the migration role), then shared/compliance_db/grants.sql."""
from types import SimpleNamespace

import psycopg

from layer3_gateway.events import Events, Layer7Sink
from layer3_gateway.persist import LogPersistence
from layer4_consent.pg_registry import PgConsentRegistry
from layer5_lineage.pg_registry import PgLineageRegistry
from layer6_erasure.pg_store import PgStore, make_catalog
from layer7_audit.pg_chain import PgAuditLog
from shared.compliance_db import config_from_env, key_for


def build_stack(cfg=None, audit_cls=PgAuditLog, mixed_catalog=False, env=None):
    """audit_cls: a PgAuditLog subclass (the demo passes one that adds its audit envelope). mixed_catalog=True keeps the file stores (vectors, eval sets, unregistered) in the erasure sweep."""
    cfg = cfg or config_from_env(env)
    if cfg is None:
        return None
    audit = audit_cls(cfg.dsn, cfg.comp_schema, key_for("audit", env))
    try:
        registry = PgLineageRegistry.load_pg(cfg.dsn, cfg.comp_schema, key_for("lineage", env))
    except psycopg.errors.UndefinedTable:
        raise RuntimeError(f"the compliance schema '{cfg.comp_schema}' is not set up: run  python -m shared.compliance_db.migrate  (COMPLIANCE_DB_URL is set)") from None
    logs, vectors, evals, calls = (PgStore(cfg.dsn, cfg.logs_schema, n) for n in ("logs", "vector_store", "eval_sets", "calls"))
    consent = PgConsentRegistry(cfg.dsn, cfg.comp_schema, audit=audit)          # grants, renewals and withdrawals are chain events
    persistence = LogPersistence(logs, registry, audit, registry_path=f"postgres:{cfg.comp_schema}", store="logs", save_every=cfg.save_every, consent_registry=consent)
    events = Events(sink=Layer7Sink(audit), strict=cfg.strict_audit)
    return SimpleNamespace(cfg=cfg, audit=audit, registry=registry, logs=logs, vectors=vectors, evals=evals, calls=calls, consent=consent, persistence=persistence, events=events,
                           catalog_cls=make_catalog(logs, vectors, evals, calls, mixed=mixed_catalog))


def build_erasure_stack(cfg=None, audit_cls=PgAuditLog, mixed_catalog=False, env=None):
    """What the Layer 6 erasure process needs, connected with the ERASURE login (COMPLIANCE_ERASURE_DB_URL, else the normal one): the audit chain, the lineage registry loaded
    fresh from the database, and the catalog of Postgres stores.
        s = build_erasure_stack(); app = build_agent(root, vault, s.registry, s.audit, registry_path=s.registry_path, catalog_cls=s.catalog_cls)"""
    cfg = cfg or config_from_env(env)
    if cfg is None:
        return None
    dsn = cfg.erasure_dsn or cfg.dsn
    audit = audit_cls(dsn, cfg.comp_schema, key_for("audit", env))
    registry = PgLineageRegistry.load_pg(dsn, cfg.comp_schema, key_for("lineage", env))
    stores = [PgStore(dsn, cfg.logs_schema, n) for n in ("logs", "vector_store", "eval_sets", "calls")]
    return SimpleNamespace(cfg=cfg, audit=audit, registry=registry, logs=stores[0], registry_path=f"postgres:{cfg.comp_schema}", catalog_cls=make_catalog(*stores, mixed=mixed_catalog))
