"""The console's borrower CASES and privacy REQUESTS in PostgreSQL (<compliance schema>.l8_cases / l8_privacy_requests).

What is stored: case number, borrower / conversation ids, initials, the loan profile, state, counters; for a request the maker-checker steps, the reason and the erasure result.
What is NOT stored: the borrower's name, anything typed (raw text, free-text notes: a step keeps only that a note existed). Erasing a case wipes its initials and profile and keeps the ids and state.
Everything else a case shows (the conversation) is rebuilt from the masked records that are already in PostgreSQL."""
import json
import time

from shared.compliance_db import Pg


class CaseRepo:
    def __init__(self, dsn, schema):
        self._s, self._pg = schema, Pg(dsn)

    # ---------------------------------------------------------------- cases
    def load_cases(self):
        cur = self._pg.execute(f"SELECT sid, case_no, borrower_id, conversation_id, initials, profile, state, n_messages, planted, planted_items, last_erasure, created_at, updated_at, erased_at "
                               f"FROM {self._s}.l8_cases ORDER BY case_no")
        cols = [d.name for d in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]

    def save_case(self, d):
        erased = d["state"] == "ERASED"
        now = time.time()
        self._pg.execute(
            f"""INSERT INTO {self._s}.l8_cases (sid, case_no, borrower_id, conversation_id, initials, profile, state, n_messages, planted, planted_items, last_erasure, created_at, updated_at, erased_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (sid) DO UPDATE SET initials = EXCLUDED.initials, profile = EXCLUDED.profile, state = EXCLUDED.state, n_messages = EXCLUDED.n_messages, planted = EXCLUDED.planted,
                planted_items = EXCLUDED.planted_items, last_erasure = EXCLUDED.last_erasure, updated_at = EXCLUDED.updated_at, erased_at = coalesce({self._s}.l8_cases.erased_at, EXCLUDED.erased_at)""",
            (d["sid"], d["case_no"], d["borrower_id"], d["conversation_id"], None if erased else d.get("initials"), None if erased else json.dumps(d.get("profile") or {}),
             d["state"], d["n_messages"], bool(d.get("planted")), json.dumps(d.get("planted_items") or []), json.dumps(d["last_erasure"], default=str) if d.get("last_erasure") else None,
             d.get("created_at") or now, now, now if erased else None))

    def log_times(self, record_ids):
        """{record_id: epoch seconds} of the consent-guard decision that wrote each masked record (the audit chain has the real time; the record itself does not)."""
        if not record_ids:
            return {}
        rows = self._pg.execute(f"SELECT record_id, extract(epoch FROM at)::float8 FROM {self._s}.l4_write_decisions WHERE decision = 'write_allowed' AND store = 'logs' AND record_id = ANY(%s)",
                                (list(record_ids),)).fetchall()
        return {r[0]: r[1] for r in rows}

    # ---------------------------------------------------------------- privacy requests
    @staticmethod
    def _strip(history):
        """A step keeps who / what / when / the audit sequence, never the free-text note."""
        return [{**{k: v for k, v in h.items() if k != "note"}, "note": "", "note_stored": False} for h in (history or [])]

    def load_requests(self):
        cur = self._pg.execute(f"SELECT request_id, sid, case_no, type, state, reason, created_at, updated_at, initiator, history, result, borrower_hash FROM {self._s}.l8_privacy_requests ORDER BY created_at")
        return [{"request_id": r[0], "sid": r[1], "case": r[2], "type": r[3], "state": r[4], "reason": r[5], "note": "", "created": r[6], "updated": r[7], "initiator": r[8],
                 "history": r[9] or [], "result": r[10], "borrower_hash": r[11]} for r in cur.fetchall()]

    def save_request(self, r):
        self._pg.execute(
            f"""INSERT INTO {self._s}.l8_privacy_requests (request_id, sid, case_no, type, state, reason, created_at, updated_at, initiator, history, result, borrower_hash)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (request_id) DO UPDATE SET state = EXCLUDED.state, updated_at = EXCLUDED.updated_at, history = EXCLUDED.history, result = EXCLUDED.result""",
            (r["request_id"], r["sid"], r["case"], r["type"], r["state"], r["reason"], r["created"], r["updated"], json.dumps(r["initiator"]), json.dumps(self._strip(r["history"]), default=str),
             json.dumps(r["result"], default=str) if r.get("result") else None, r.get("borrower_hash")))
