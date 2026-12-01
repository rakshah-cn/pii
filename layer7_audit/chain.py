"""Layer 7: append-only, hash-chained audit log.

hash_i = SHA256( hash_{i-1} + canonical_json(record_i) ).  Editing, deleting or reordering any earlier
record breaks every later hash, which verify_chain() detects.
Borrower ids are stored only as a KEYED hash (HMAC-SHA256), so the audit log is not a copy of the data.

WRITING (concurrency + cost): every append takes a thread lock AND an exclusive file lock (fcntl.flock), so any number of threads or processes can append to one log and the chain stays valid
(before, two writers read the same tail and forked the chain: 8 threads left it invalid at entry 2). The previous hash comes from an in-memory tail that is trusted only while the file is
exactly the size our last append left it; otherwise (another writer, another process) it is re-read from the END of the file. Either way an append is O(1) (it used to re-read the whole
file: 160 ms at 100,000 records). The on-disk format is unchanged. verify_chain() and records() still read the whole file (they are for audits, not the hot path).

LIMITS (honest): a tamperer who can rewrite the WHOLE file and recompute every hash defeats a bare chain.
In production anchor the latest hash somewhere the writer cannot edit (WORM storage / external timestamp).
`head()` returns the value to anchor.
"""
import fcntl
import hashlib
import hmac
import json
import os
import threading
import time

GENESIS = "0" * 64
_RESERVED = ("seq", "ts", "prev_hash", "hash")      # the chain's own field names


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class AuditLog:
    def __init__(self, path="data/stores/audit_log.jsonl", key=None, key_path="data/stores/.audit_key"):
        self.path = path
        self.key = key or self._load_key(key_path)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if not os.path.exists(path):
            open(path, "a").close()
        self._lock = threading.Lock()
        self._tail = None             # (seq, hash) of the last record this instance wrote or read
        self._tail_size = -1          # the file size at that moment: if the file is bigger/smaller now, someone else wrote and the tail is re-read

    MIN_KEY_BYTES = 16

    @staticmethod
    def _load_key(key_path):
        """AUDIT_HMAC_KEY, else a random key file (hackathon default). A key shorter than 16 bytes is refused (an empty key file used to be accepted: every borrower hash was then an HMAC with an
        EMPTY key). The key file is created exclusively with mode 600 (before: created world-readable, then chmod'ed, and two starting processes could each write a different key)."""
        k = os.environ.get("AUDIT_HMAC_KEY")
        if k:
            if len(k.encode()) < AuditLog.MIN_KEY_BYTES:
                raise ValueError("audit_key_too_short: AUDIT_HMAC_KEY must be at least 16 bytes")
            return k.encode()
        try:
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass                                              # someone (or an earlier run) made it: read it below
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(os.urandom(32))
        with open(key_path, "rb") as f:
            key = f.read()
        if len(key) < AuditLog.MIN_KEY_BYTES:
            raise ValueError("audit_key_file_too_short: refusing to use it (delete it to make a new one, but then older borrower hashes no longer match)")
        return key

    def hash_borrower(self, borrower_id):
        return hmac.new(self.key, str(borrower_id).encode(), hashlib.sha256).hexdigest()

    def records(self):
        with open(self.path, encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]

    @staticmethod
    def _read_tail(fd, size):
        """(seq, hash) of the LAST READABLE record of the open file, reading only its end. (-1, GENESIS) for an empty file. A torn last line (a crash in the middle of a write) is skipped, not
        fatal: before (1 Dec audit) it made every later append raise, so one bad write stopped the audit log for good."""
        if size == 0:
            return -1, GENESIS
        for window in (min(size, 65536), size):                 # the end of the file first; the whole file only when a record is longer than the window (rare)
            data = os.pread(fd, window, size - window)
            for line in reversed(data.splitlines()):
                if not line.strip():
                    continue
                try:
                    last = json.loads(line)
                    return last["seq"], last["hash"]
                except (ValueError, KeyError, TypeError):
                    continue
            if window == size:
                break
        return -1, GENESIS

    def head(self):
        """The hash of the newest record (the value to anchor). O(1)."""
        fd = os.open(self.path, os.O_RDONLY)
        try:
            return self._read_tail(fd, os.fstat(fd).st_size)[1]
        finally:
            os.close(fd)

    @staticmethod
    def _reserve(record):
        return {(f"caller_{k}" if k in _RESERVED else k): v for k, v in record.items()}

    def append(self, record):
        """Add a record. `record` must not contain raw personal data (callers pass ids/counts only). Safe for many threads and processes; O(1).
        The chain's own field names (seq, ts, prev_hash, hash) are reserved: a caller's value under one of them is kept as `caller_<name>` (before, a caller's own 'hash' key was hashed but then
        replaced, so the chain reported 'record_altered' at an honest record)."""
        record = self._reserve(record)
        with self._lock:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)       # append only: no update/delete API exists
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)                                          # one writer at a time, across processes; released when the fd closes
                size = os.fstat(fd).st_size
                if self._tail is None or size != self._tail_size:
                    self._tail = self._read_tail(fd, size)                              # someone else wrote since our last append (or this is our first)
                seq, prev = self._tail[0] + 1, self._tail[1]
                body = dict(record, seq=seq, ts=round(time.time(), 3), prev_hash=prev)
                body["hash"] = hashlib.sha256((prev + _canon(body)).encode()).hexdigest()
                data = (json.dumps(body, ensure_ascii=False) + "\n").encode("utf-8")
                if size and os.pread(fd, 1, size - 1) != b"\n":                          # a torn last line has no newline: end it, so this record is not glued to it (verify_chain still reports the damage)
                    data = b"\n" + data
                try:
                    view, done = memoryview(data), 0
                    while done < len(data):                                             # os.write may write less than asked (disk full, signals): finish it, or take the partial line back
                        done += os.write(fd, view[done:])
                except OSError:
                    os.ftruncate(fd, size)
                    self._tail = None
                    raise
                self._tail, self._tail_size = (seq, body["hash"]), size + len(data)
                return body
            finally:
                os.close(fd)

    def _lines(self):
        """The stored records as text, oldest first (the file's lines). PgAuditLog overrides this to read its table, so verify_chain() works the same way on both."""
        with open(self.path, encoding="utf-8", errors="replace") as f:
            return [l for l in f if l.strip()]

    def verify_chain(self):
        """Returns (ok, first_bad_seq_or_None, reason). A line that cannot be read is reported ('unreadable_record'), never raised: a damaged log must be reportable."""
        prev = GENESIS
        for i, line in enumerate(self._lines()):
            try:
                r = json.loads(line)
                if not isinstance(r, dict):
                    raise ValueError("not an object")
            except ValueError:
                return False, i, "unreadable_record"
            h = r.get("hash")
            body = {k: v for k, v in r.items() if k != "hash"}
            if r.get("seq") != i:
                return False, i, "sequence_gap_or_reorder"
            if r.get("prev_hash") != prev:
                return False, i, "prev_hash_mismatch"
            if hashlib.sha256((prev + _canon(body)).encode()).hexdigest() != h:
                return False, i, "record_altered"
            prev = h
        return True, None, "chain_intact"
