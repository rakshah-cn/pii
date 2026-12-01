"""Layer 7 on PostgreSQL: the same append-only hash chain as chain.AuditLog (hash_i = SHA256(hash_{i-1} + canonical_json(record_i))), rows in <schema>.l7_audit_log.

verify_chain() and hash_borrower() are inherited unchanged, so a chain written here verifies with exactly the rule the file version uses.
Writers: every append takes a database advisory lock inside its transaction, so any number of threads or processes can append and the chain stays valid.
append_many() writes a whole batch (e.g. all events of one gateway request) in ONE transaction, so audit never costs one round trip per event.
The database role the app runs as needs INSERT + SELECT on the table and nothing else (shared/compliance_db/grants.sql): the chain is append-only in the database too.
LIMITS (as chain.py): a tamperer who can rewrite the whole table and recompute every hash defeats a bare chain; anchor head() somewhere the writer cannot edit."""
import hashlib
import json
import threading
import time

from shared.compliance_db import Pg

from .chain import GENESIS, AuditLog, _canon

_LOCK_ID = 7000001                         # pg_advisory_xact_lock key shared by every writer of this database


class PgAuditLog(AuditLog):
    def __init__(self, dsn, schema, key):
        self.key, self.schema, self.path = key, schema, f"postgres:{schema}.l7_audit_log"
        self._pg = Pg(dsn)
        self._lock = threading.Lock()

    def _lines(self):
        return [r[0] for r in self._pg.execute(f"SELECT record FROM {self.schema}.l7_audit_log ORDER BY seq").fetchall()]

    def records(self):
        return [json.loads(l) for l in self._lines()]

    def verify_chain(self):
        """The inherited check on the signed `record` text, PLUS: the denormalised columns (seq, ts, kind, type, borrower_hash, prev_hash, hash) that head() and the erasure views read must
        equal the same fields inside the record. Before (1 Dec audit) only the text was checked, so UPDATE ... SET type = 'x' hid an erasure run from the view and the chain still verified."""
        ok, bad, why = super().verify_chain()
        if not ok:
            return ok, bad, why
        rows = self._pg.execute(f"SELECT seq, ts, kind, type, borrower_hash, prev_hash, hash, record FROM {self.schema}.l7_audit_log ORDER BY seq").fetchall()
        for i, (seq, ts, kind, typ, bh, prev, h, text) in enumerate(rows):
            r = json.loads(text)
            if (seq, kind, typ, bh, prev, h) != (r.get("seq"), r.get("kind"), r.get("type"), r.get("borrower_hash"), r.get("prev_hash"), r.get("hash")) or float(ts) != float(r.get("ts")):
                return False, i, "column_altered"
        return True, None, "chain_intact"

    def head(self):
        r = self._pg.execute(f"SELECT hash FROM {self.schema}.l7_audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return r[0] if r else GENESIS

    def append(self, record):
        return self.append_many([record])[0]

    def append_many(self, records):
        records = list(records)
        if not records:
            return []
        with self._lock:
            with self._pg.transaction():
                self._pg.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_ID,))                 # one writer at a time, across processes
                last = self._pg.execute(f"SELECT seq, hash FROM {self.schema}.l7_audit_log ORDER BY seq DESC LIMIT 1").fetchone()
                seq, prev = (last[0] + 1, last[1]) if last else (0, GENESIS)
                bodies, rows = [], []
                for rec in records:
                    body = dict(self._reserve(rec), seq=seq, ts=round(time.time(), 3), prev_hash=prev)
                    body["hash"] = hashlib.sha256((prev + _canon(body)).encode()).hexdigest()
                    rows.append((seq, body["ts"], body.get("kind"), body.get("type"), body.get("borrower_hash"), prev, body["hash"], json.dumps(body, ensure_ascii=False)))
                    bodies.append(body)
                    seq, prev = seq + 1, body["hash"]
                with self._pg.cursor() as cur:
                    cur.executemany(f"INSERT INTO {self.schema}.l7_audit_log (seq, ts, kind, type, borrower_hash, prev_hash, hash, record) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)", rows)
                return bodies
