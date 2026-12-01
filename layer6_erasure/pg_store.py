"""Layer 6 store adapters for the masked stores in PostgreSQL, plus a catalog that hands them to the erasure agent.

PgStore is a StoreAdapter: records() / delete() / count() / has() / put(), exactly the interface Layer 6 and Layer 4's guarded_write already use for JsonlStore.
One class, one table shape, one table per store (<logs_schema>.logs | vectors | eval_sets | calls):
  logs          the masked transcript: what the gateway / demo write through the consent guard
  vectors       the vector store: chunks + embeddings (embedding double precision[]; embeddings() / nearest() work for Layer 6's embedding probe)
  eval_sets     evaluation items (the policy only lets explicit-consent model_improvement data in)
  calls         one record per finished voice / chat call: outcome metadata + disposition (extra jsonb); the masked turns are already in `logs`
A record is the dict Layer 4 writes: {id, conversation_id, text, reply_masked, embedding, consent{...}, ...}. Known fields live in columns, anything else (e.g. the demo's 'speaker') in
the 'extra' jsonb column, so records() returns the record in the same shape JsonlStore gives it (Layer 6's sweeps need no change). The borrower id is never stored.

make_catalog(*pg_stores, mixed=False) -> a StoreCatalog subclass for build_agent(..., catalog_cls=...):
  mixed=False  the Postgres stores are the only stores
  mixed=True   the Postgres stores REPLACE the file stores of the same name; unregistered file stores under the root are still discovered (the demo keeps one mock folder for that on purpose)."""
import json
import threading

import numpy as np

from shared.compliance_db import Pg

from .adapters import StoreAdapter, StoreCatalog, plain_text
from .embed import DIM

TABLES = {"logs": "logs", "vector_store": "vectors", "eval_sets": "eval_sets", "calls": "calls"}       # store name (Layer 4 / 5 / 6) -> table
_COLUMNS = ("id", "conversation_id", "text", "reply_masked", "consent", "embedding")


class PgStore(StoreAdapter):
    def __init__(self, dsn, schema, name="logs"):
        if name not in TABLES:
            raise ValueError(f"unknown_store:{name}")
        self.name, self.kind, self.schema, self.table, self.registered = name, name, schema, TABLES[name], True
        self.path = f"postgres:{schema}.{self.table}"        # Layer 6's file-grep step asks every store for a path to exclude managed files; this is a label, not a file
        self._pg = Pg(dsn)
        self._lock = threading.Lock()

    @property
    def has_embeddings(self):
        with self._lock:
            return self._pg.execute(f"SELECT EXISTS (SELECT 1 FROM {self.schema}.{self.table} WHERE embedding IS NOT NULL)").fetchone()[0]

    def _values(self, record):
        c = record.get("consent") or {}
        extra = {k: v for k, v in record.items() if k not in _COLUMNS and k != "borrower_id"}      # the borrower id never reaches the store
        emb = record.get("embedding")
        return (record["id"], record.get("conversation_id"), record.get("text"), record.get("reply_masked"), c.get("purpose"), c.get("consent_id"), c.get("lawful_basis"),
                c.get("basis_note"), c.get("explicit_consent"), c.get("collected_at"), [float(x) for x in emb] if emb is not None else None,
                json.dumps(extra, ensure_ascii=False) if extra else None)

    _INSERT = ("(log_id, conversation_id, text, reply_masked, purpose, consent_id, lawful_basis, basis_note, explicit_consent, collected_at, embedding, extra) "
               "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)")

    def put(self, record):
        with self._lock:
            self._pg.execute(f"INSERT INTO {self.schema}.{self.table} {self._INSERT}", self._values(record))

    def upsert(self, record):
        """Insert, or replace the record with the same id (a record that is completed later, e.g. a call that has just ended)."""
        with self._lock:
            self._pg.execute(f"INSERT INTO {self.schema}.{self.table} {self._INSERT} ON CONFLICT (log_id) DO UPDATE SET conversation_id = EXCLUDED.conversation_id, text = EXCLUDED.text, "
                             f"reply_masked = EXCLUDED.reply_masked, purpose = EXCLUDED.purpose, consent_id = EXCLUDED.consent_id, lawful_basis = EXCLUDED.lawful_basis, "
                             f"basis_note = EXCLUDED.basis_note, explicit_consent = EXCLUDED.explicit_consent, collected_at = EXCLUDED.collected_at, embedding = EXCLUDED.embedding, "
                             f"extra = EXCLUDED.extra", self._values(record))

    def records(self):
        with self._lock:
            rows = self._pg.execute(f"SELECT log_id, conversation_id, text, reply_masked, purpose, consent_id, lawful_basis, basis_note, explicit_consent, collected_at, extra "
                                    f"FROM {self.schema}.{self.table} ORDER BY seq").fetchall()
        for lid, cid, text, rep, pur, cons, lb, bn, ex, at, extra in rows:
            body = {"id": lid, "conversation_id": cid, "text": text, "reply_masked": rep,
                    "consent": {"purpose": pur, "consent_id": cons, "collected_at": at, "lawful_basis": lb, "basis_note": bn, "explicit_consent": ex}}
            if extra:
                body.update(extra if isinstance(extra, dict) else json.loads(extra))
            yield lid, plain_text(body), body            # same shape JsonlStore gives Layer 6 (the embedding vector is left out)

    def records_for(self, conversation_id):
        """The records of ONE conversation, oldest first (same shape as records()); an indexed lookup, not a scan of the whole store."""
        with self._lock:
            rows = self._pg.execute(f"SELECT log_id, conversation_id, text, reply_masked, purpose, consent_id, lawful_basis, basis_note, explicit_consent, collected_at, extra "
                                    f"FROM {self.schema}.{self.table} WHERE conversation_id = %s ORDER BY seq", (conversation_id,)).fetchall()
        for lid, cid, text, rep, pur, cons, lb, bn, ex, at, extra in rows:
            body = {"id": lid, "conversation_id": cid, "text": text, "reply_masked": rep,
                    "consent": {"purpose": pur, "consent_id": cons, "collected_at": at, "lawful_basis": lb, "basis_note": bn, "explicit_consent": ex}}
            if extra:
                body.update(extra if isinstance(extra, dict) else json.loads(extra))
            yield lid, plain_text(body), body

    def embeddings(self):
        with self._lock:
            return [(i, list(v)) for i, v in self._pg.execute(f"SELECT log_id, embedding FROM {self.schema}.{self.table} WHERE embedding IS NOT NULL ORDER BY seq").fetchall()]

    def nearest(self, vec, k=50, threshold=0.3):
        rows = self.embeddings()
        if not rows:
            return []
        M = np.asarray([v for _, v in rows], dtype=np.float32)
        if M.shape[1] != DIM:
            return []
        s = M @ vec
        order = np.argsort(-s)[:k]
        return [(rows[i][0], float(s[i])) for i in order if s[i] >= threshold]

    def delete(self, ids):
        with self._lock:
            return self._pg.execute(f"DELETE FROM {self.schema}.{self.table} WHERE log_id = ANY(%s)", (list(ids),)).rowcount

    def count(self):
        with self._lock:
            return self._pg.execute(f"SELECT count(*) FROM {self.schema}.{self.table}").fetchone()[0]

    def has(self, rid):
        with self._lock:
            return self._pg.execute(f"SELECT 1 FROM {self.schema}.{self.table} WHERE log_id = %s", (rid,)).fetchone() is not None

    def _load(self):
        """The demo calls _load() on every adapter after the agent edited files; the database is always current."""

    def close(self):
        self._pg.close()


class PgLogStore(PgStore):
    """The masked 'logs' store (kept under its first name)."""
    def __init__(self, dsn, schema, name="logs"):
        super().__init__(dsn, schema, name)


def make_catalog(*pg_stores, mixed=False):
    by_name = {s.name: s for s in pg_stores}

    class PgStoreCatalog(StoreCatalog):
        def __init__(self, root):
            super().__init__(root)
            file_stores = [a for a in self.registered if a.name not in by_name]
            self.registered = (file_stores + list(pg_stores)) if mixed else list(pg_stores)

        def discover_unregistered(self):
            return super().discover_unregistered() if mixed else []
    return PgStoreCatalog
