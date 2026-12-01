"""Consent registry: the thing that says whether a consent_id REALLY exists, belongs to this borrower and covers this purpose.

This is an in-memory stand-in with the interface a real enterprise consent system would implement:
    check_consent(consent_id, borrower_id, purpose) -> bool       (True only if the consent is active, unexpired, this borrower's, and covers `purpose`)
Anything else (unknown id, wrong borrower, wrong purpose, withdrawn, expired, bad input) is False. It must not raise for a
normal 'no'; an unavailable backend MAY raise, and the guard then fails closed (write rejected, reason consent_registry_unavailable).
Never stores personal data: only ids, purposes and status.
"""
import hashlib
import math
import re
import threading
import time

from shared.constants import PURPOSES

from .policy import ALIASES


def _canon(purpose):
    return ALIASES.get(purpose, purpose)


def _check_expiry(expires_at):
    """None (no expiry) or a finite number of epoch seconds. A NaN would compare False with every clock reading and never expire (1 Dec audit)."""
    if expires_at is not None and (isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)) or not math.isfinite(expires_at)):
        raise ValueError("invalid_expires_at")


_ID_OK = re.compile(r"[A-Za-z0-9_.:\-]{1,128}")


def _check_grant(consent_id, purposes):
    """-> the sorted canonical purposes. A consent id is identifier-shaped (it goes into audit events) and every purpose must be a project purpose."""
    if not isinstance(consent_id, str) or not _ID_OK.fullmatch(consent_id):
        raise ValueError("invalid_consent_id")
    if isinstance(purposes, (str, bytes)) or not purposes or any(not isinstance(p, str) for p in purposes):
        raise ValueError("unknown_purpose")
    out = sorted({_canon(p) for p in purposes})
    if any(p not in PURPOSES for p in out):
        raise ValueError("unknown_purpose")
    return out


class ConsentRegistry:
    """Consent changes follow three rules (1 Dec audit; before, grant() was an upsert):
      * a NEW id is granted;  * the SAME borrower may renew an ACTIVE consent (purposes / expiry);
      * a WITHDRAWN consent stays withdrawn (a new consent needs a new id: ValueError 'consent_withdrawn') and an id that belongs to another borrower cannot be taken
        (ValueError 'consent_owned_by_another_borrower').
    Every grant, renewal and withdrawal is also written as an event to `audit` (a Layer 7 log or anything with append / emit and hash_borrower): kind, consent id, keyed borrower hash,
    purposes, expiry - never the borrower id. A failing audit sink is counted in `audit_failures`; it never undoes a withdrawal."""

    def __init__(self, consents=None, clock=time.time, audit=None):
        """consents: {"C-123": {"borrower_id": "B-001", "purposes": ["model_improvement", "service"], "status": "active"}}
        optional per entry: "expires_at" (epoch seconds)."""
        self._lock = threading.RLock()
        self._clock = clock
        self._audit, self.audit_failures = audit, 0
        self._c = {}
        for cid, c in (consents or {}).items():
            self._c[cid] = {"borrower_id": c["borrower_id"], "purposes": {_canon(p) for p in c["purposes"]},
                            "status": c.get("status", "active"), "expires_at": c.get("expires_at")}

    def _emit(self, kind, consent_id, borrower_id, purposes=None, expires_at=None):
        if self._audit is None:
            return
        try:
            hb = getattr(self._audit, "hash_borrower", None)
            bh = hb(borrower_id)[:16] if callable(hb) else hashlib.sha256(str(borrower_id).encode()).hexdigest()[:16]
            ev = {"kind": kind, "consent_id": consent_id, "borrower_hash": bh}
            if purposes is not None:
                ev["purposes"], ev["expires_at"] = list(purposes), expires_at
            (getattr(self._audit, "emit", None) or self._audit.append)(ev)
        except Exception:
            self.audit_failures += 1

    def grant(self, consent_id, borrower_id, purposes, expires_at=None):
        _check_expiry(expires_at)
        ps = _check_grant(consent_id, purposes)
        with self._lock:
            cur = self._c.get(consent_id)
            if cur is not None and cur["borrower_id"] != borrower_id:
                raise ValueError("consent_owned_by_another_borrower")
            if cur is not None and cur["status"] != "active":
                raise ValueError("consent_withdrawn")
            self._c[consent_id] = {"borrower_id": borrower_id, "purposes": set(ps), "status": "active", "expires_at": expires_at}
        self._emit("consent_granted" if cur is None else "consent_renewed", consent_id, borrower_id, ps, expires_at)

    def withdraw(self, consent_id):
        """The borrower withdrew: every later check is False. True if THIS call withdrew it; False if the id is unknown or was already withdrawn (nothing changed, nothing is logged)."""
        with self._lock:
            c = self._c.get(consent_id)
            if c is None or c["status"] != "active":
                return False
            c["status"] = "withdrawn"
            borrower = c["borrower_id"]
        self._emit("consent_withdrawn", consent_id, borrower)
        return True

    def check_consent(self, consent_id, borrower_id, purpose):
        if not (isinstance(consent_id, str) and isinstance(borrower_id, str) and isinstance(purpose, str)) or not consent_id:
            return False
        with self._lock:
            c = self._c.get(consent_id)
            if c is None or c["status"] != "active":
                return False
            if c["expires_at"] is not None and self._clock() >= c["expires_at"]:
                return False
            return c["borrower_id"] == borrower_id and _canon(purpose) in c["purposes"]
