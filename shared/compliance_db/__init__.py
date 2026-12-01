"""PostgreSQL storage for the compliance layers (4, 5, 6, 7): configuration, connection helper, derived keys.

Switched on by ONE environment variable:  COMPLIANCE_DB_URL=postgresql://USER[:PASSWORD]@HOST/DB?host=/var/run/postgresql&schema=compliance&logs_schema=masked
  schema       schema for the Layer 4 / 5 / 7 tables (default 'compliance')
  logs_schema  schema for the masked 'logs' store that Layer 4 writes and Layer 6 erases from (default 'masked')
  (anything else in the query string is passed to libpq: host, port, sslmode ...; the vault's pool_* options do NOT belong here)
  COMPLIANCE_SAVE_EVERY=1       lineage is saved to the database after this many log records (default 1: always current for Layer 6)
  COMPLIANCE_AUDIT_STRICT=1     block a message when its audit trail could not be written (default off, like the in-memory default)
Unset: nothing changes, every layer keeps its file / in-memory behaviour.

Keys: AUDIT_HMAC_KEY and LINEAGE_HMAC_KEY (production). If they are not set a DEMO key is DERIVED from VAULT_MASTER_KEY (labelled HMAC, stable between runs) and a
warning is issued: use separate keys in production so one leaked secret does not open the audit hashes and the vault together."""
import hashlib
import hmac
import os
import re
import warnings
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import psycopg

_IDENT = re.compile(r"[a-z_][a-z0-9_]{0,40}")          # used with fullmatch: "$" would accept a name that ends in a newline
_OWN_PARAMS = ("schema", "logs_schema", "pool_min", "pool_max", "pool_timeout")          # never handed to libpq
_KEY_ENV = {"audit": "AUDIT_HMAC_KEY", "lineage": "LINEAGE_HMAC_KEY"}
_warned = set()


@dataclass(frozen=True)
class ComplianceConfig:
    dsn: str                      # libpq connection URI (our own parameters removed)
    comp_schema: str = "compliance"
    logs_schema: str = "masked"
    save_every: int = 1
    strict_audit: bool = False
    erasure_dsn: str = None       # the erasure process connects with its OWN role (it may delete logs / lineage rows; the running gateway may not); None = same as dsn


def _ident(name, what):
    if not isinstance(name, str) or not _IDENT.fullmatch(name):
        raise ValueError(f"invalid_{what}_schema_name")           # names go into SQL text: lower-case letters, digits, underscore only
    return name


def _libpq(url):
    if not isinstance(url, str) or not url.startswith(("postgresql://", "postgres://")):
        raise ValueError("compliance_db_url_must_be_postgresql")
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query))
    return q, urlunsplit(parts._replace(query=urlencode({k: v for k, v in q.items() if k not in _OWN_PARAMS})))


def config_from_url(url, save_every=1, strict_audit=False, erasure_url=None):
    q, dsn = _libpq(url)
    comp, logs = _ident(q.get("schema", "compliance"), "compliance"), _ident(q.get("logs_schema", "masked"), "logs")
    return ComplianceConfig(dsn, comp, logs, max(1, int(save_every)), bool(strict_audit), _libpq(erasure_url)[1] if erasure_url else None)


def config_from_env(env=None):
    """None unless COMPLIANCE_DB_URL is set (then every layer keeps its file / in-memory behaviour). COMPLIANCE_ERASURE_DB_URL: the erasure process's own login (optional)."""
    env = os.environ if env is None else env
    url = env.get("COMPLIANCE_DB_URL")
    if not url:
        return None
    return config_from_url(url, env.get("COMPLIANCE_SAVE_EVERY", "1"), env.get("COMPLIANCE_AUDIT_STRICT") == "1", env.get("COMPLIANCE_ERASURE_DB_URL") or None)


def key_for(label, env=None):
    """HMAC key for 'audit' or 'lineage': the production variable if set, else a key derived from VAULT_MASTER_KEY (demo convenience, warned once)."""
    env = os.environ if env is None else env
    v = env.get(_KEY_ENV[label])
    if v:
        return v.encode()
    mk = env.get("VAULT_MASTER_KEY")
    if not mk:
        raise RuntimeError(f"{label}_key_missing: set {_KEY_ENV[label]} (or VAULT_MASTER_KEY, from which a demo key is derived)")
    if label not in _warned:
        _warned.add(label)
        warnings.warn(f"{_KEY_ENV[label]} is not set: using a key DERIVED from VAULT_MASTER_KEY (demo only; set a separate key in production)", RuntimeWarning, stacklevel=3)
    return hmac.new(mk.encode(), b"te03-demo-derived:" + label.encode(), hashlib.sha256).digest()


class Pg:
    """One libpq connection, opened lazily and replaced if it was closed or broke (a long-running server must survive a database restart).
    autocommit=True: each statement commits by itself; use `with pg.transaction():` for several statements."""
    def __init__(self, dsn, autocommit=True):
        self.dsn, self.autocommit, self._c = dsn, autocommit, None

    def conn(self):
        if self._c is None or self._c.closed or self._c.broken:
            self._c = psycopg.connect(self.dsn, autocommit=self.autocommit)
        return self._c

    def execute(self, sql, params=None):
        return self.conn().execute(sql, params)

    def cursor(self):
        return self.conn().cursor()

    def transaction(self):
        return self.conn().transaction()

    def close(self):
        if self._c is not None and not self._c.closed:
            self._c.close()
        self._c = None
