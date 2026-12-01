"""The request context that every audit record of the demo server is stamped with (user, source IP, session id): what an unauthenticated caller can put into the hash-chained audit log.
   python -m layer8_demo.test_request_context"""
import asyncio
import os
import sys
import traceback
import warnings

warnings.filterwarnings("ignore")
os.environ.pop("COMPLIANCE_DB_URL", None)
os.environ["DEMO_NO_BROWSER"] = "1"


def context_for(headers, client=("127.0.0.1", 5000)):
    import layer8_demo.server as srv
    seen = []

    async def inner(scope, receive, send):
        seen.append(dict(srv.REQ.get()))

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        pass
    scope = {"type": "http", "headers": [(k.encode(), v.encode("latin-1")) for k, v in headers.items()], "client": client, "path": "/api/x", "method": "GET"}
    asyncio.run(srv.CaseMiddleware(inner)(scope, receive, send))
    return seen[0]


def test_session_ip_and_user_in_the_audit_context_are_validated_not_copied():
    """1 Dec audit: X-Session (unbounded) and the first X-Forwarded-For value were written as they came into the append-only audit log: an unauthenticated caller could put any text, a 9 KB string
    or a name and a phone number into a record that erasure cannot clean, and forge the source address."""
    ctx = context_for({"x-session": "Ramesh Kumar 9845012345" + "A" * 9000, "x-forwarded-for": "evil-not-an-ip, 10.0.0.1", "x-user": "mallory <script>"})
    assert (ctx["session"], ctx["ip"], ctx["user"]) == ("", "127.0.0.1", "invalid"), (len(ctx["session"]), ctx["ip"], ctx["user"])
    ctx = context_for({"x-session": "S-2026.12_01:ab", "x-forwarded-for": "203.0.113.7, 10.0.0.1", "x-user": "meera"})
    assert (ctx["session"], ctx["ip"], ctx["user"]) == ("S-2026.12_01:ab", "203.0.113.7", "meera"), (ctx["session"], ctx["ip"], ctx["user"])
    assert context_for({"x-forwarded-for": "2001:db8::1"})["ip"] == "2001:db8::1"
    assert context_for({})["user"] == "asha" and context_for({})["ip"] == "127.0.0.1", "defaults are unchanged"
    assert len(context_for({"user-agent": "u" * 1000})["ua"]) <= 120


def test_a_bad_corpus_row_offset_is_a_404_not_a_500():
    """1 Dec audit: /api/data/row?offset= raised (a 500) for a negative offset or one that is not the start of a line."""
    import layer8_demo.server as srv
    from starlette.testclient import TestClient
    c = TestClient(srv.app, raise_server_exceptions=False)
    for off in (-5, 3, 10 ** 12):
        r = c.get(f"/api/data/row?offset={off}", headers={"x-user": "asha"})
        assert r.status_code in (404, 400), (off, r.status_code)


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    bad = 0
    for name, fn in tests:
        try:
            fn(); print("PASS", name)
        except Exception:
            bad += 1; print("FAIL", name); traceback.print_exc()
    print(f"\n{len(tests) - bad} passed, {bad} failed")
    sys.exit(1 if bad else 0)
