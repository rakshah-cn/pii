"""Who may talk to the demo server, and as whom.   python -m layer8_demo.test_access_guard

THE MODEL (1 Dec audit; before, identity was whatever the X-User header said and a missing header meant the agent role, for ANY caller):
  * the presenter's own machine (TCP peer 127.0.0.1 / ::1, Host localhost, no proxy headers) keeps header identity: the console switches between Asha / Rohit / Meera that way;
  * anything else - a tunnel agent forwarding the internet (it connects from localhost but adds proxy headers and the public Host), another machine, a DNS-rebinding page - has NO identity unless it
    presents a bearer token from DEMO_USER_TOKENS (a token IS the identity; the X-User header is ignored);
  * the only routes open without a token are the Twilio webhooks (they verify Twilio's signature themselves) and the TTS audio file served under an unguessable token."""
import json
import os
import sys
import traceback

from starlette.testclient import TestClient

from layer8_demo.test_discover import setup

TOK_MEERA, TOK_ASHA = "meera-" + "m" * 30, "asha-" + "a" * 30


def client(srv, peer="127.0.0.1", base="http://localhost", **headers):
    return TestClient(srv.app, client=(peer, 5000), base_url=base, headers=headers)


class Env:
    def __init__(self, **kw):
        self.kw, self.old = kw, {}

    def __enter__(self):
        for k, v in self.kw.items():
            self.old[k] = os.environ.get(k)
            os.environ[k] = v
        return self

    def __exit__(self, *a):
        for k, v in self.old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


def who(r):
    return r.json()["user"]["id"]


def test_the_presenters_own_machine_keeps_header_identity():
    srv, ws, _ = setup(); ws.add("Ramesh Kumar")
    for h in ({"x-user": "meera"}, {"x-user": "rohit"}, {}):
        r = client(srv).get("/api/status", headers=h)
        assert r.status_code == 200 and who(r) == (h.get("x-user") or "asha"), r.text[:100]
    assert client(srv, peer="::1", base="http://[::1]:8808").get("/api/status", headers={"x-user": "meera"}).status_code == 200


def test_a_tunnel_another_machine_or_a_rebinding_page_gets_no_identity_at_all():
    srv, ws, _ = setup(); ws.add("Ramesh Kumar")
    cases = (("tunnel agent on localhost, forwarding", "127.0.0.1", "http://abc123.ngrok.app", {"x-forwarded-for": "203.0.113.9"}),
             ("tunnel that keeps the local Host but adds a proxy header", "127.0.0.1", "http://localhost", {"x-forwarded-for": "203.0.113.9"}),
             ("RFC 7239 Forwarded header", "127.0.0.1", "http://localhost", {"forwarded": "for=203.0.113.9"}),
             ("Cloudflare header", "127.0.0.1", "http://localhost", {"cf-connecting-ip": "203.0.113.9"}),
             ("another machine on the network", "192.168.1.20", "http://192.168.1.5:8808", {}),
             ("DNS rebinding: local peer, foreign Host", "127.0.0.1", "http://evil.example", {}))
    for name, peer, base, extra in cases:
        c = client(srv, peer, base)
        for path in ("/api/status", "/api/audit/full", "/api/audit/export", "/api/privacy/requests", "/voice/phone/state", "/console"):
            r = c.get(path, headers={"x-user": "vikram", **extra})
            assert r.status_code == 401 and r.json()["detail"] == "authentication_required", (name, path, r.status_code)
        r = c.post("/voice/phone/arm", headers={"x-user": "asha", **extra}, json={"borrower_id": "t-1"})
        assert r.status_code == 401, (name, "arm", r.status_code)
        r = c.post("/api/message", headers={"x-user": "asha", **extra}, json={"text": "hello", "speaker": "Customer"})
        assert r.status_code == 401, (name, "message", r.status_code)


def test_only_the_twilio_webhooks_and_the_audio_file_are_open_without_a_token():
    srv, ws, _ = setup()
    c = client(srv, "127.0.0.1", "http://abc123.ngrok.app", **{"x-forwarded-for": "203.0.113.9"})
    for method, path in (("post", "/voice/phone/incoming"), ("post", "/voice/phone/turn"), ("post", "/voice/phone/status"), ("get", "/voice/phone/audio/abcdef123456.wav")):
        r = getattr(c, method)(path)
        assert r.status_code != 401 or r.json().get("detail") != "authentication_required", (path, "was stopped by the guard")     # (404 here: the phone line is not mounted in this test server; in production its own signature check answers)
    for method, path in (("get", "/voice/phone/state"), ("post", "/voice/phone/arm"), ("delete", "/voice/phone/arm"), ("post", "/voice/phone/incoming/../arm"), ("get", "/voice/phone/audio/x.wav"),
                         ("post", "/voice/phone/incomingX"), ("get", "/voice/status")):
        r = getattr(c, method)(path)
        assert r.status_code == 401 and r.json()["detail"] == "authentication_required", (method, path, r.status_code)


def test_a_bearer_token_is_the_identity_and_the_x_user_header_cannot_change_it():
    srv, ws, _ = setup(); ws.add("Ramesh Kumar")
    with Env(DEMO_USER_TOKENS=json.dumps({"meera": TOK_MEERA, "asha": TOK_ASHA})):
        tunnel = client(srv, "203.0.113.9", "http://abc123.ngrok.app")
        r = tunnel.get("/api/status", headers={"authorization": f"Bearer {TOK_MEERA}", "x-user": "asha"})
        assert r.status_code == 200 and who(r) == "meera", "the token decides, not the header"
        r = tunnel.get("/api/status", headers={"authorization": f"Bearer {TOK_ASHA}", "x-user": "meera"})
        assert who(r) == "asha", "a token for the agent cannot be turned into the DPO by a header"
        for bad in ("Bearer nope", f"Bearer {TOK_MEERA}x", "Bearer ", "Basic abc", ""):
            r = tunnel.get("/api/status", headers={"authorization": bad, "x-user": "meera"})
            assert r.status_code == 401, (bad, r.status_code)
        r = client(srv).get("/api/status", headers={"authorization": f"Bearer {TOK_ASHA}", "x-user": "meera"})
        assert who(r) == "asha", "a token wins on the presenter's machine too"
        assert client(srv).get("/api/status", headers={"x-user": "meera"}).status_code == 200, "no token needed on the presenter's own machine (unless DEMO_REQUIRE_TOKENS=1)"
    with Env(DEMO_USER_TOKENS=json.dumps({"meera": TOK_MEERA}), DEMO_REQUIRE_TOKENS="1"):
        assert client(srv).get("/api/status", headers={"x-user": "meera"}).status_code == 401
        assert client(srv).get("/api/status", headers={"authorization": f"Bearer {TOK_MEERA}"}).status_code == 200


def test_missing_weak_or_malformed_token_configuration_grants_nothing():
    srv, ws, _ = setup(); ws.add("Ramesh Kumar")
    tunnel = client(srv, "203.0.113.9", "http://abc123.ngrok.app")
    for cfg in ("", "not json", "[]", json.dumps({"meera": "short"}), json.dumps({"mallory": TOK_MEERA}), json.dumps({"erasure-agent": TOK_MEERA}), json.dumps({"meera": 12345678901234567890123456})):
        with Env(DEMO_USER_TOKENS=cfg):
            tok = TOK_MEERA if "short" not in cfg else "short"
            r = tunnel.get("/api/status", headers={"authorization": f"Bearer {tok}"})
            assert r.status_code == 401, (cfg[:30], r.status_code)


def test_repeated_failed_tokens_are_throttled():
    srv, ws, _ = setup(); ws.add("Ramesh Kumar")
    srv.ACCESS_THROTTLE._hits.clear()
    with Env(DEMO_USER_TOKENS=json.dumps({"meera": TOK_MEERA})):
        tunnel = client(srv, "203.0.113.77", "http://abc123.ngrok.app")
        codes = [tunnel.get("/api/status", headers={"authorization": f"Bearer guess-{i}"}).status_code for i in range(30)]
        assert codes[:20] == [401] * 20 and 429 in codes[20:], codes
        assert tunnel.get("/api/status", headers={"authorization": f"Bearer {TOK_MEERA}"}).status_code == 429, "a locked-out client learns nothing, even with the right token"
        other = client(srv, "203.0.113.78", "http://abc123.ngrok.app")
        assert other.get("/api/status", headers={"authorization": f"Bearer {TOK_MEERA}"}).status_code == 200, "another client is not affected"
    srv.ACCESS_THROTTLE._hits.clear()


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]; bad = 0
    for name, fn in tests:
        try: fn(); print("PASS", name)
        except Exception: bad += 1; print("FAIL", name); traceback.print_exc()
    print(f"\n{len(tests) - bad} passed, {bad} failed"); sys.exit(1 if bad else 0)
