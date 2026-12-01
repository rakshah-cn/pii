"""Layer 4's consent registry on PostgreSQL (<schema>.l4_consents): the interface a real enterprise consent system would implement, backed by a table.

    check_consent(consent_id, borrower_id, purpose) -> bool     True only if the consent is active, unexpired, THIS borrower's and covers `purpose`
Same rules as layer4_consent.registry.ConsentRegistry (which this extends), but the table is the authority: every check reads it, so a withdrawal made by another process
or by a consent-management tool applies at once (the guard calls this only when a write claims or needs explicit consent, so it is not on the hot path).
An unavailable database RAISES (the guard then fails closed: write rejected, reason consent_registry_unavailable). A normal 'no' never raises.
Never stores personal data: ids, purposes, status, expiry."""
import threading
import time

from shared.compliance_db import Pg

from .registry import ConsentRegistry, _canon, _check_expiry, _check_grant


class PgConsentRegistry(ConsentRegistry):
    def __init__(self, dsn, schema, clock=time.time, audit=None):
        super().__init__(clock=clock, audit=audit)
        self._s, self._pg, self._dblock = schema, Pg(dsn), threading.Lock()

    def grant(self, consent_id, borrower_id, purposes, expires_at=None):
        """Same rules as the file registry (insert / renew by the owner / never revive or take over), decided INSIDE one transaction on the locked row, so two processes cannot race past them."""
        _check_expiry(expires_at)
        ps = _check_grant(consent_id, purposes)
        with self._dblock, self._pg.transaction():
            row = self._pg.execute(f"SELECT borrower_id, status FROM {self._s}.l4_consents WHERE consent_id = %s FOR UPDATE", (consent_id,)).fetchone()
            if row is None:
                got = self._pg.execute(f"""INSERT INTO {self._s}.l4_consents (consent_id, borrower_id, purposes, status, expires_at, granted_at, withdrawn_at)
                                           VALUES (%s,%s,%s,'active',%s,%s,NULL) ON CONFLICT (consent_id) DO NOTHING""", (consent_id, borrower_id, ps, expires_at, self._clock())).rowcount
                if got == 0:                                      # another process inserted the same id a moment ago: it is that process's grant, not ours
                    raise ValueError("consent_owned_by_another_borrower")
                kind = "consent_granted"
            elif row[0] != borrower_id:
                raise ValueError("consent_owned_by_another_borrower")
            elif row[1] != "active":
                raise ValueError("consent_withdrawn")
            else:
                self._pg.execute(f"UPDATE {self._s}.l4_consents SET purposes = %s, expires_at = %s, granted_at = %s WHERE consent_id = %s", (ps, expires_at, self._clock(), consent_id))
                kind = "consent_renewed"
        self._emit(kind, consent_id, borrower_id, ps, expires_at)

    def withdraw(self, consent_id):
        """True if THIS call withdrew an active consent; False for an unknown id or one that was already withdrawn (nothing changes, nothing is logged)."""
        with self._dblock:
            row = self._pg.execute(f"UPDATE {self._s}.l4_consents SET status = 'withdrawn', withdrawn_at = %s WHERE consent_id = %s AND status = 'active' RETURNING borrower_id",
                                   (self._clock(), consent_id)).fetchone()
        if row is None:
            return False
        self._emit("consent_withdrawn", consent_id, row[0])
        return True

    def check_consent(self, consent_id, borrower_id, purpose):
        if not (isinstance(consent_id, str) and isinstance(borrower_id, str) and isinstance(purpose, str)) or not consent_id:
            return False
        row = self._pg.execute(f"SELECT borrower_id, purposes, status, expires_at FROM {self._s}.l4_consents WHERE consent_id = %s", (consent_id,)).fetchone()
        if row is None or row[2] != "active":
            return False
        if row[3] is not None and self._clock() >= row[3]:
            return False
        return row[0] == borrower_id and _canon(purpose) in set(row[1])
