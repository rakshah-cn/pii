"""Run:  .venv/bin/python -m layer7_audit.test_audit"""
import json
import os
import tempfile

from .chain import AuditLog
from .proof import render_proof


def _log():
    d = tempfile.mkdtemp()
    return AuditLog(os.path.join(d, "a.jsonl"), key=b"k" * 32)


def _rec(i):
    return {"type": "erasure", "request_id": f"R{i}", "borrower_hash": "x", "status": "ERASED_VERIFIED", "passes": 2,
            "duration_s": 1.2, "stores": [{"store": "logs", "found": 3, "deleted": 3, "verified_zero": True}],
            "vault": {"entries_deleted": 4, "key_destroyed": True}}


def test_chain_intact():
    a = _log()
    for i in range(4):
        a.append(_rec(i))
    assert a.verify_chain() == (True, None, "chain_intact")


def test_edit_detected():
    a = _log()
    for i in range(4):
        a.append(_rec(i))
    lines = open(a.path).read().splitlines()
    r = json.loads(lines[1]); r["stores"][0]["found"] = 0          # quietly claim nothing was found
    lines[1] = json.dumps(r)
    open(a.path, "w").write("\n".join(lines) + "\n")
    ok, bad, why = a.verify_chain()
    assert not ok and bad == 1 and why == "record_altered"


def test_delete_and_reorder_detected():
    a = _log()
    for i in range(4):
        a.append(_rec(i))
    lines = open(a.path).read().splitlines()
    open(a.path, "w").write("\n".join(lines[:1] + lines[2:]) + "\n")   # drop record 1
    assert a.verify_chain()[0] is False
    a2 = _log()
    for i in range(3):
        a2.append(_rec(i))
    L = open(a2.path).read().splitlines()
    open(a2.path, "w").write("\n".join([L[1], L[0], L[2]]) + "\n")      # swap order
    assert a2.verify_chain()[0] is False


def test_borrower_hash_is_keyed_and_not_raw():
    a, b = _log(), AuditLog(os.path.join(tempfile.mkdtemp(), "b.jsonl"), key=b"z" * 32)
    h = a.hash_borrower("B0001")
    assert "B0001" not in h and h == a.hash_borrower("B0001") and h != b.hash_borrower("B0001")


def test_proof_renders_and_states_limits():
    a = _log()
    r = a.append(dict(_rec(1), borrower_hash=a.hash_borrower("B1"), methods=["registry"], unresolved=[]))
    txt = render_proof(r, *a.verify_chain()[::2], head=a.head())
    assert "INTACT" in txt and "DOES NOT PROVE" in txt


# ---------------------------------------------------------------- concurrency and cost (stabilisation sprint)
def _build(path, n):
    """Write n valid chained records quickly, in the exact on-disk format (used to test big logs without n^2 appends)."""
    import hashlib
    from .chain import GENESIS, _canon
    prev = GENESIS
    with open(path, "w", encoding="utf-8") as f:
        for i in range(n):
            b = {"event": "X", "request_id": f"R{i}", "seq": i, "ts": 1.0, "prev_hash": prev}
            b["hash"] = hashlib.sha256((prev + _canon(b)).encode()).hexdigest(); prev = b["hash"]
            f.write(json.dumps(b) + "\n")


def test_eight_threads_appending_at_once_leave_a_valid_chain():
    import threading
    a = _log(); errs = []
    def w(k):
        try:
            for i in range(60): a.append({"event": "X", "who": k, "i": i})
        except Exception as e: errs.append(repr(e))
    ts = [threading.Thread(target=w, args=(k,)) for k in range(8)]; [t.start() for t in ts]; [t.join() for t in ts]
    recs = a.records(); assert not errs and len(recs) == 480 and [r["seq"] for r in recs] == list(range(480))
    assert a.verify_chain() == (True, None, "chain_intact")


def test_several_processes_appending_at_once_leave_a_valid_chain():
    import multiprocessing as mp
    d = tempfile.mkdtemp(); path = os.path.join(d, "a.jsonl"); AuditLog(path, key=b"k" * 32)
    ps = [mp.get_context("fork").Process(target=_proc, args=(path, k)) for k in range(4)]; [p.start() for p in ps]; [p.join() for p in ps]
    assert all(p.exitcode == 0 for p in ps)
    a = AuditLog(path, key=b"k" * 32); assert len(a.records()) == 400 and a.verify_chain()[0]


def _proc(path, k):
    a = AuditLog(path, key=b"k" * 32)
    for i in range(100): a.append({"event": "X", "who": k, "i": i})


def test_two_instances_on_one_file_interleave_without_forking_the_chain():
    a = _log(); b = AuditLog(a.path, key=b"k" * 32)
    for i in range(30):
        a.append(_rec(i)); b.append(_rec(i)); a.append(_rec(i))       # a's cached tail is stale after b writes: it must notice and re-read
    assert len(a.records()) == 90 and a.verify_chain()[0] and b.verify_chain()[0]


def test_append_cost_does_not_grow_with_the_size_of_the_log():
    import time
    out = {}
    for n in (1000, 50000):
        d = tempfile.mkdtemp(); p = os.path.join(d, "a.jsonl"); _build(p, n); a = AuditLog(p, key=b"k" * 32)
        t0 = time.perf_counter()
        for i in range(30): a.append(_rec(i))
        out[n] = (time.perf_counter() - t0) / 30 * 1000
        assert a.verify_chain()[0] if n <= 1000 else True
    assert out[50000] < 5.0, f"append at 50,000 records took {out[50000]:.1f} ms (it was 78 ms when the whole file was re-read)"
    assert out[50000] < 4 * max(out[1000], 0.05), out


def test_head_is_the_newest_hash_without_reading_the_whole_log():
    a = _log(); assert a.head() == "0" * 64
    last = [a.append(_rec(i)) for i in range(5)][-1]; assert a.head() == last["hash"]
    d = tempfile.mkdtemp(); p = os.path.join(d, "big.jsonl"); _build(p, 20000); big = AuditLog(p, key=b"k" * 32)
    assert big.head() == big.records()[-1]["hash"]


def test_a_log_written_by_the_old_code_continues_correctly():
    d = tempfile.mkdtemp(); p = os.path.join(d, "old.jsonl"); _build(p, 25)
    a = AuditLog(p, key=b"k" * 32); r = a.append(_rec(1)); assert r["seq"] == 25 and a.verify_chain() == (True, None, "chain_intact")


def test_tampering_with_a_busy_log_is_still_detected():
    import threading
    a = _log()
    ts = [threading.Thread(target=lambda k=k: [a.append({"event": "X", "who": k, "i": i}) for i in range(25)]) for k in range(4)]; [t.start() for t in ts]; [t.join() for t in ts]
    assert a.verify_chain()[0]
    lines = open(a.path).read().splitlines(); rec = json.loads(lines[50]); rec["who"] = 99; lines[50] = json.dumps(rec); open(a.path, "w").write("\n".join(lines) + "\n")
    ok, bad, why = a.verify_chain(); assert not ok and bad == 50


def test_a_record_that_carries_the_chains_own_field_names_cannot_break_the_chain():
    """1 Dec audit: a record with its own 'hash' key was hashed WITH that key and verified WITHOUT it, so the chain reported 'record_altered' at an honest record (it looked like tampering).
    The caller's reserved names are kept under a 'caller_' prefix: the data is not lost, the chain stays valid."""
    a = _log()
    a.append({"event": "one"})
    body = a.append({"event": "two", "hash": "mine", "seq": 99, "prev_hash": "x", "ts": 1})
    a.append({"event": "three"})
    assert a.verify_chain() == (True, None, "chain_intact")
    assert body["caller_hash"] == "mine" and body["caller_seq"] == 99 and body["seq"] == 1 and body["hash"] != "mine"


def test_a_torn_or_garbage_line_is_reported_by_verify_and_does_not_wedge_the_log():
    """1 Dec audit: one torn last line (a crash mid-write) made verify_chain() RAISE instead of reporting, and every later append() raised too: the log could never be written again."""
    a = _log()
    a.append({"event": "one"}); a.append({"event": "two"})
    with open(a.path, "ab") as f:
        f.write(b'{"event":"half-writ')                                   # torn: no closing, no newline
    ok, bad, why = a.verify_chain()
    assert not ok and why == "unreadable_record", (ok, bad, why)
    b = AuditLog(a.path, key=b"k" * 32)
    rec = b.append({"event": "three"})                                    # logging continues ...
    assert rec["prev_hash"] != "0" * 64
    ok, bad, why = b.verify_chain()
    assert not ok and why == "unreadable_record", "... and the damage stays visible: the log is not silently repaired"
    lines = open(a.path, "rb").read().split(b"\n")
    assert json.loads(lines[-2])["event"] == "three", "the new record is on its own line, not glued to the torn one"


def test_the_audit_key_is_never_empty_or_short_and_the_key_file_is_private():
    """1 Dec audit: an empty .audit_key file was accepted (hashes under an empty key), AUDIT_HMAC_KEY of one character was accepted, and the key file was created world-readable first."""
    import stat
    d = tempfile.mkdtemp(); kp = os.path.join(d, ".audit_key")
    old = os.environ.pop("AUDIT_HMAC_KEY", None)
    try:
        a = AuditLog(os.path.join(d, "a.jsonl"), key_path=kp)
        assert len(a.key) == 32 and stat.S_IMODE(os.stat(kp).st_mode) == 0o600
        assert AuditLog(os.path.join(d, "b.jsonl"), key_path=kp).key == a.key, "the same file gives the same key"
        open(kp, "wb").close()                                              # a truncated / empty key file
        try:
            AuditLog(os.path.join(d, "c.jsonl"), key_path=kp); raise AssertionError("accepted an empty key file")
        except ValueError:
            pass
        os.environ["AUDIT_HMAC_KEY"] = "x"
        try:
            AuditLog(os.path.join(d, "d.jsonl"), key_path=kp); raise AssertionError("accepted a 1-byte key")
        except ValueError:
            pass
        os.environ["AUDIT_HMAC_KEY"] = "k" * 32
        assert AuditLog(os.path.join(d, "e.jsonl"), key_path=kp).key == b"k" * 32
    finally:
        os.environ.pop("AUDIT_HMAC_KEY", None)
        if old is not None:
            os.environ["AUDIT_HMAC_KEY"] = old


def _rehash(path):
    """An attacker with write access to the file rewrites it and recomputes every hash (no key is needed for the chain itself)."""
    import hashlib
    from .chain import GENESIS, _canon
    lines, prev, out = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()], GENESIS, []
    for i, r in enumerate(lines):
        r.pop("hash", None); r["seq"], r["prev_hash"] = i, prev
        r["hash"] = hashlib.sha256((prev + _canon(r)).encode()).hexdigest(); prev = r["hash"]; out.append(json.dumps(r, ensure_ascii=False))
    open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")


def test_a_forged_or_edited_erasure_record_is_caught_by_its_signature_not_by_the_chain():
    """1 Dec audit: the chain is plain SHA-256, so anyone who could append (or rewrite the file and recompute the hashes) could produce an erasure proof for a borrower that was never erased and
    `verify_chain()` said intact. Erasure records are now signed with a key only the erasure process holds (Ed25519); everybody else can only VERIFY with the public key."""
    from .signing import Signer, verify_log, verify_record
    sg = Signer.generate()
    a = _log()
    good = _rec(1); good.update(sg.sign(good)); a.append(good)
    a.append({"type": "audit", "event": "something else"})                          # not an erasure record: ignored
    assert verify_record(a.records()[0], sg.public_b64) == "valid" and verify_log(a, sg.public_b64) == (True, None, "erasure_records_signed")
    forged = {"type": "erasure", "request_id": "FORGED", "borrower_hash": "x", "status": "ERASED_VERIFIED", "passes": 1, "duration_s": 0.1, "stores": [], "vault": {"entries_deleted": 0, "key_destroyed": True}, "escalate": False}
    a.append(forged)
    assert a.verify_chain() == (True, None, "chain_intact"), "the chain alone cannot tell: that is the point"
    assert verify_log(a, sg.public_b64) == (False, 2, "unsigned_erasure_record")
    # a record signed by SOMEONE ELSE's key
    other = Signer.generate(); mine = _rec(7); mine.update(other.sign(mine)); b = _log(); b.append(mine)
    assert verify_record(b.records()[0], sg.public_b64) == "wrong_key" and verify_log(b, sg.public_b64)[2] == "erasure_key_mismatch"
    # rewrite a signed record (status says ERASED when it was not) and recompute the whole chain
    c = _log(); rec = _rec(3); rec["status"] = "NOT_ERASED"; rec.update(sg.sign(rec)); c.append(rec); c.append({"type": "audit", "event": "x"})
    lines = [json.loads(l) for l in open(c.path, encoding="utf-8")]
    lines[0]["status"] = "ERASED_VERIFIED"; open(c.path, "w", encoding="utf-8").write("\n".join(json.dumps(l) for l in lines) + "\n"); _rehash(c.path)
    assert c.verify_chain() == (True, None, "chain_intact"), "after a full rewrite the chain verifies again"
    assert verify_log(c, sg.public_b64) == (False, 0, "invalid_erasure_signature"), verify_log(c, sg.public_b64)


def test_the_proof_says_whether_the_erasure_record_is_signed():
    from .signing import Signer, verify_record
    sg = Signer.generate(); a = _log(); r = _rec(1); r.update(sg.sign(r)); body = a.append(r)
    ok = render_proof(body, True, "chain_intact", signature=verify_record(body, sg.public_b64))
    assert "signature: VALID" in ok and sg.key_id in ok
    forged = a.append({k: v for k, v in _rec(2).items()})
    bad = render_proof(forged, True, "chain_intact", signature=verify_record(forged, sg.public_b64))
    assert "signature: MISSING" in bad and "DO NOT RELY" in bad
    assert "signature" in render_proof(body, True, "chain_intact").lower() and "not checked" in render_proof(body, True, "chain_intact").lower()


def test_signing_keys_come_from_the_environment_or_a_private_dev_file_and_a_bad_key_is_refused():
    import base64
    import stat
    import warnings
    from .signing import Signer
    sg = Signer.generate()
    seed = base64.b64encode(sg.seed()).decode()
    assert Signer.load(env={"ERASURE_SIGNING_KEY": seed}).public_b64 == sg.public_b64
    for bad in ("", "short", base64.b64encode(b"x" * 31).decode(), "!!!not base64!!!"):
        try:
            Signer.load(env={"ERASURE_SIGNING_KEY": bad}, key_path=os.path.join(tempfile.mkdtemp(), "k"))
        except ValueError:
            continue
        if bad == "":
            continue                                                         # an empty variable is 'not set'
        raise AssertionError(f"accepted signing key {bad!r}")
    d = tempfile.mkdtemp(); kp = os.path.join(d, ".erasure_signing_key")
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        k1 = Signer.load(env={}, key_path=kp)
    assert any("DEV" in str(x.message) for x in w), "a dev key says so"
    assert stat.S_IMODE(os.stat(kp).st_mode) == 0o600 and Signer.load(env={}, key_path=kp).public_b64 == k1.public_b64
    open(kp, "wb").write(b"short")
    try:
        Signer.load(env={}, key_path=kp); raise AssertionError("accepted a damaged key file")
    except ValueError:
        pass


if __name__ == "__main__":
    n = 0
    for k, v in sorted(globals().items()):
        if k.startswith("test_"):
            v(); print("PASS", k); n += 1
    print(f"\n{n} passed")
