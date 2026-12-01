"""Signed erasure records (Ed25519).

THE GAP THIS CLOSES (1 Dec 2026 audit): the audit chain is plain SHA-256 and carries no key, so anyone who can append to it, or who can rewrite the file and recompute the hashes, can produce a
record that says a borrower was erased. verify_chain() would call it intact. Now every ERASURE record is signed by the Layer 6 erasure process with a PRIVATE key that only that process holds;
everybody else (auditors, the console, the proof printer) only needs the PUBLIC key to VERIFY, and cannot sign.

  Signer.load()                 the erasure process: key from ERASURE_SIGNING_KEY (base64 of a 32-byte seed), else a private dev file (data/stores/.erasure_signing_key, created 0600, with a warning)
  verify_key_b64()              a verifier: ERASURE_VERIFY_KEY (base64 of the 32-byte public key); in a single-process demo the dev key's public half
  verify_record(rec, pub)       'valid' | 'unsigned' | 'invalid' | 'wrong_key'
  verify_log(log, pub)          (ok, first bad seq, reason): every record with type == 'erasure' must carry a valid signature

WHAT IS SIGNED: the fields Layer 6 owns (SIGNED_FIELDS): request, keyed borrower hash, status, passes, stores, vault outcome, methods, unresolved items, error, escalate. Fields added later by a
wrapper (an enriched envelope with actor / IP / trace id) are covered by the hash chain but not by the signature.
WHAT IT DOES NOT DO: it does not make the chain tamper-proof against deletion of the tail or of whole records (anchor head() externally), and it is only as good as the key custody: in a deployment
give ERASURE_SIGNING_KEY to the erasure process ONLY (never to the gateway or the vault service) and give everyone else ERASURE_VERIFY_KEY. In the single-process demo the same process holds both,
so there the signature shows the mechanism, not the separation."""
import base64
import hashlib
import json
import os
import warnings

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SIGNED_FIELDS = ("type", "request_id", "borrower_hash", "status", "passes", "duration_s", "stores", "vault", "methods", "methods_run", "probabilistic", "unresolved",
                 "unresolved_count", "unregistered_stores_with_hits", "error", "escalate")
DEV_KEY_PATH = "data/stores/.erasure_signing_key"


def _canonical(rec):
    return json.dumps({k: rec.get(k) for k in SIGNED_FIELDS}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _raw_public(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id_of(public_raw):
    return hashlib.sha256(public_raw).hexdigest()[:16]


def _b64_32(text, what):
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        raise ValueError(f"{what}_not_base64") from None
    if len(raw) != 32:
        raise ValueError(f"{what}_must_be_32_bytes")
    return raw


class Signer:
    def __init__(self, private):
        self._k = private
        raw = _raw_public(private.public_key())
        self.public_b64, self.key_id = base64.b64encode(raw).decode(), key_id_of(raw)

    def __repr__(self):
        return f"Signer(key_id={self.key_id})"                                     # never the key

    @classmethod
    def generate(cls):
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed_b64(cls, text):
        return cls(Ed25519PrivateKey.from_private_bytes(_b64_32(text, "erasure_signing_key")))

    def seed(self):
        return self._k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())

    @classmethod
    def load(cls, env=None, key_path=DEV_KEY_PATH):
        """The erasure process's key. ERASURE_SIGNING_KEY if set (a malformed one is refused: ValueError); otherwise a private dev file, created on first use with mode 600 and a warning."""
        env = os.environ if env is None else env
        if env.get("ERASURE_SIGNING_KEY"):
            return cls.from_seed_b64(env["ERASURE_SIGNING_KEY"])
        try:
            os.makedirs(os.path.dirname(key_path) or ".", exist_ok=True)
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(Signer.generate().seed())
            warnings.warn("Layer 7: no ERASURE_SIGNING_KEY set - using a DEV signing key file (set ERASURE_SIGNING_KEY for the erasure process, ERASURE_VERIFY_KEY for verifiers)", RuntimeWarning, stacklevel=2)
        with open(key_path, "rb") as f:
            seed = f.read()
        if len(seed) != 32:
            raise ValueError("erasure_signing_key_file_damaged")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    def sign(self, body):
        """{'sig': base64, 'sig_key': key id}: add these to the erasure record BEFORE it is appended."""
        return {"sig": base64.b64encode(self._k.sign(_canonical(body))).decode(), "sig_key": self.key_id}


_DEFAULT = []


def default_signer():
    """The process-wide signer (loaded once). Layer 6's erasure agent uses it unless it is given one."""
    if not _DEFAULT:
        _DEFAULT.append(Signer.load())
    return _DEFAULT[0]


def verify_key_b64(env=None):
    """The public key verifiers use: ERASURE_VERIFY_KEY, else (single-process demo) the public half of this process's signer, else None."""
    env = os.environ if env is None else env
    if env.get("ERASURE_VERIFY_KEY"):
        _b64_32(env["ERASURE_VERIFY_KEY"], "erasure_verify_key")
        return env["ERASURE_VERIFY_KEY"]
    try:
        return default_signer().public_b64
    except Exception:
        return None


def verify_record(rec, public_b64):
    """'valid' | 'unsigned' (no signature, or no key to check it with) | 'invalid' (the fields do not match the signature) | 'wrong_key' (signed by a different key)."""
    if not public_b64:
        return "unsigned"
    sig = rec.get("sig")
    if not isinstance(sig, str) or not sig:
        return "unsigned"
    pub_raw = _b64_32(public_b64, "erasure_verify_key")
    if rec.get("sig_key") != key_id_of(pub_raw):
        return "wrong_key"
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(base64.b64decode(sig, validate=True), _canonical(rec))
    except (InvalidSignature, ValueError):
        return "invalid"
    return "valid"


_REASON = {"unsigned": "unsigned_erasure_record", "invalid": "invalid_erasure_signature", "wrong_key": "erasure_key_mismatch"}


def verify_log(log, public_b64):
    """(ok, first_bad_seq, reason) over every erasure record in `log` (a file AuditLog or a PgAuditLog): each must carry a valid signature by `public_b64`'s key."""
    for r in log.records():
        if r.get("type") != "erasure":
            continue
        got = verify_record(r, public_b64)
        if got != "valid":
            return False, r.get("seq"), _REASON[got]
    return True, None, "erasure_records_signed"
