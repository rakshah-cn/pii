"""The console's idle handling in a REAL browser: the Voice and Chat tabs against a live server (real detector / vault / audit, a scripted model), with the idle limits shortened to 5 s / 10 s.
    .venv/bin/python -m layer9_voice.test_idle_browser          (needs Chrome / Chromium and websocket-client; prints SKIP and exits 0 without them)

What it proves (1 Dec audit: the final console had NO idle timer or nudge, so after 95 s of silence the server ended the call, the page did not know, and the next click showed a bare 409):
  A. a silent customer: the page shows the silence counter, sends the 'are you still there?' nudge ONCE at the nudge time, and closes the call at the end time with a NO_RESPONSE outcome;
  B. a customer who answers in time is not nudged early (the clock restarts at every message);
  C. a call the SERVER already closed (the idle reaper) is noticed by the page within seconds and its outcome is shown, without a click;
  D. the same for the Voice tab;
  E. no JavaScript exception or console error on the way."""
from layer9_voice import _testenv  # noqa: F401  (first)

import copy
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request

try:
    import websocket  # noqa: F401
except ImportError:
    print("SKIP: websocket-client is not installed"); sys.exit(0)

from layer8_demo.rehearse_browser import CDP, find_chrome
from layer9_voice import bot, config, router
from layer9_voice.test_voice import manager, scripted

NUDGE, END = 5, 10


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]


class Rig:
    """A live server (uvicorn in a thread) + a headless Chrome."""
    def __init__(self):
        import uvicorn
        self.srv, self.mgr, self.chat = manager(scripted)[:3]
        cfg = copy.deepcopy(config.get()); cfg["limits"]["idle_nudge_seconds"], cfg["limits"]["idle_end_seconds"] = NUDGE, END
        assert config.save(cfg)[0]
        self.srv.app.include_router(router.build(self.srv, self.mgr))
        self.port = free_port()
        self.server = uvicorn.Server(uvicorn.Config(self.srv.app, host="127.0.0.1", port=self.port, log_level="error"))
        self.thread = threading.Thread(target=self.server.run, daemon=True); self.thread.start()
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/voice/status", timeout=1); break
            except Exception:
                time.sleep(0.1)
        self.srv.WS["ws"].gw.llm = bot.CallLLM(self.chat, self.srv.Gateway._stub_llm)         # the server's startup event builds a FRESH workspace: the scripted model goes onto that one
        chrome, dbg = find_chrome(), free_port()
        self.prof = tempfile.mkdtemp()
        args = [chrome, f"--remote-debugging-port={dbg}", "--no-sandbox", "--disable-gpu", f"--user-data-dir={self.prof}", "--window-size=1440,900", "about:blank"]
        if "headless-shell" not in chrome:
            args.insert(1, "--headless=new")
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        import json
        tabs = None
        for _ in range(80):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{dbg}/json/list", timeout=2)); break
            except Exception:
                time.sleep(0.25)
        assert tabs, "Chrome did not start"
        self.c = CDP(next(t for t in tabs if t["type"] == "page")["webSocketDebuggerUrl"])
        for m in ("Page.enable", "Runtime.enable", "Log.enable"):
            self.c.send(m)
        self.url = f"http://127.0.0.1:{self.port}/console"
        self.c.send("Page.navigate", url=self.url)

    def js(self, expr):
        r = self.c.send("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            return {"__error__": r["exceptionDetails"].get("exception", {}).get("description", "")[:300]}
        return r["result"].get("value")

    def wait(self, cond, secs=20):
        t0 = time.time()
        while time.time() - t0 < secs:
            v = self.js(cond)
            if v and not (isinstance(v, dict) and "__error__" in v):
                return v
            time.sleep(0.25)
        self.c.pump(0.2)
        return None

    def errors(self):
        self.c.pump(0.3)
        out = []
        for e in self.c.events:
            if e.get("method") == "Runtime.exceptionThrown":
                out.append(e["params"]["exceptionDetails"].get("exception", {}).get("description", "exception")[:200])
            if e.get("method") == "Log.entryAdded" and e["params"]["entry"].get("level") == "error" and "favicon" not in e["params"]["entry"].get("url", "") + e["params"]["entry"].get("text", ""):
                text = e["params"]["entry"].get("text", "")
                if "409" in text:                                  # Chrome logs the 409 the server answers when the page's request races with the call being closed: the page handles it (that is scenario C)
                    continue
                out.append("console error: " + text[:160])
        return out

    def close(self):
        try:
            self.c.ws.close()
        except Exception:
            pass
        self.proc.terminate(); self.server.should_exit = True; shutil.rmtree(self.prof, ignore_errors=True)


def open_tab(rig, nav, started):
    rig.js(f"location.hash = '#{nav}'; 1")
    assert rig.wait(f"!!document.querySelector('{started}') && !document.querySelector('{started}').disabled", 25), f"the {nav} tab did not load"


def nudge_text():
    return bot.nudge_line("English")


def run_all():
    rig = Rig()
    ok = []
    try:
        assert rig.wait("document.querySelectorAll('button.nav[data-view]').length > 3", 45), "the console did not load"

        # ---------------------------------------------------------------- A. Chat: a silent customer
        open_tab(rig, "chat", "#chStart")
        assert rig.wait("document.querySelector('#chBor').options.length > 0", 15)
        rig.js("document.querySelector('#chStart').click(); 1")
        assert rig.wait("(document.querySelector('#chIdle')||{}).textContent.includes('Customer silent for')", 10), "no silence counter after the chat started"
        text0 = rig.js("document.querySelector('#chIdle').textContent")
        assert f"at {NUDGE} s" in text0 and f"closes at {END} s" in text0, text0
        t0 = time.time()
        assert rig.wait("document.querySelectorAll('#chMsgs .msg.agent').length >= 2", NUDGE + 6), "no nudge appeared"
        assert NUDGE - 1 <= time.time() - t0 <= NUDGE + 3, f"the nudge came at {time.time() - t0:.1f} s, expected about {NUDGE} s"
        assert rig.js("document.querySelectorAll('#chMsgs .msg.agent')[1].querySelector('.cv').textContent") == nudge_text()
        assert rig.wait("document.querySelector('#chIdle').textContent.includes('sent')", 3), rig.js("document.querySelector('#chIdle').textContent")
        time.sleep(2.5)
        assert rig.js("document.querySelectorAll('#chMsgs .msg.agent').length") == 2, "a second nudge appeared"
        assert rig.wait("!!document.querySelector('#chMsgs .dcard')", END + 6), "the call was not closed at the end time"
        card = rig.js("document.querySelector('#chMsgs .dcard').textContent")
        assert "NO RESPONSE" in card and "did not respond" in card, card[:200]                 # the page prints the disposition without the underscore
        assert "stopped responding" in rig.js("document.querySelector('#chMsgs').textContent")
        assert rig.js("document.querySelector('#chStart').disabled") is False and rig.js("document.querySelector('#chIdle').textContent") == "", "the page is ready for a new chat and the counter is gone"
        ends = [r for r in rig.srv.WS["ws"].audit.records() if r.get("event") == "VOICE_CALL_ENDED"]
        assert ends and ends[-1]["end_reason"] == "no_response", ends[-1:]
        ok.append("A chat: silent customer -> counter, one nudge, closed as no response")

        # ---------------------------------------------------------------- B. Chat: an answer in time restarts the clock
        rig.js("document.querySelector('#chStart').click(); 1")
        assert rig.wait("(document.querySelector('#chIdle')||{}).textContent.includes('Customer silent')", 10), "the chat did not start"       # (the counter appears only once the NEW call exists; old messages are still on screen until then)
        time.sleep(3.0)
        rig.js("var i = document.querySelector('#chInput'); i.value = 'hello there'; document.querySelector('#chForm').requestSubmit(); 1")
        assert rig.wait("document.querySelectorAll('#chMsgs .msg.agent').length >= 2 && document.querySelector('#chSendBtn') !== null && !document.querySelector('#chMsgs .dots')", 20), "no reply"
        t_msg = time.time()
        n_after_reply = rig.js("document.querySelectorAll('#chMsgs .msg.agent').length")
        time.sleep(NUDGE - 2.0)            # 3 s after the message: 6+ s after the start, so a clock that did NOT restart would already have nudged
        assert rig.js("document.querySelectorAll('#chMsgs .msg.agent').length") == n_after_reply, "nudged too early: the clock did not restart at the customer's message"
        assert rig.wait(f"document.querySelectorAll('#chMsgs .msg.agent').length > {n_after_reply}", 6), "no nudge after the silence that followed"
        assert time.time() - t_msg >= NUDGE - 1.5
        rig.js("document.querySelector('#chEnd').click(); 1")                    # the End button still works (its click event must not be taken for a reason)
        assert rig.wait("!!document.querySelector('#chMsgs .dcard')", 15), "End + disposition did nothing"
        assert "PROMISE TO PAY" in rig.js("document.querySelector('#chMsgs .dcard').textContent"), (rig.js("document.querySelector('#chMsgs .dcard').textContent")[:200], [(k, m[-1]["content"][:80]) for k, m in rig.chat.seen[-4:]])
        ends = [r for r in rig.srv.WS["ws"].audit.records() if r.get("event") == "VOICE_CALL_ENDED"]
        assert ends[-1]["end_reason"] == "customer", ends[-1]
        ok.append("B chat: an answer restarts the clock; the End button still ends it as the customer")

        # ---------------------------------------------------------------- C. Chat: the server closed it first
        # the server's reaper closes the call 3.5 s in; the page's nudge (at 5 s) then gets a 409 at the SAME moment its 5-second poll runs. It must still show the outcome right away
        # (an early version skipped the poll while a nudge was in flight, and the nudge's own 409 handler called the same skipped function: the page waited for the next poll)
        rig.js("document.querySelector('#chStart').click(); 1")
        assert rig.wait("(document.querySelector('#chIdle')||{}).textContent.includes('Customer silent')", 10), "the chat did not start"
        t_start = time.time(); cid = list(rig.mgr.calls)[-1]
        assert rig.mgr.get(cid).status == "active", "picked the wrong call"
        time.sleep(3.5)
        rig.mgr.end(cid, "no_response")                                          # what the server's idle reaper does
        assert rig.wait("!!document.querySelector('#chMsgs .dcard')", 6), ("the page never noticed that the server closed the call", rig.js("document.querySelector('#chIdle').textContent"), rig.errors()[:3])
        assert time.time() - t_start <= NUDGE + 3.5, f"noticed after {time.time() - t_start:.1f} s: it waited for a later poll"
        assert rig.js("document.querySelectorAll('#chMsgs .dcard').length") == 1, "the outcome was shown twice"
        assert rig.js("document.querySelector('#chStart').disabled") is False and rig.js("document.querySelector('#chIdle').textContent") == ""
        ok.append("C chat: a call closed by the server shows its outcome (once) as soon as the page's next request hits it")

        # ---------------------------------------------------------------- D. Voice tab, silent customer
        open_tab(rig, "voice", "#vcStart")
        rig.js("document.querySelector('#vcStart').click(); 1")
        assert rig.wait("(document.querySelector('#vcIdle')||{}).textContent.includes('Customer silent for')", 10), "no silence counter in the Voice tab"
        assert rig.wait("document.querySelectorAll('#vcChat .bubble.bot').length >= 2", NUDGE + 6), "no nudge in the Voice tab"
        assert "nudge" in rig.js("document.querySelectorAll('#vcChat .bubble.bot')[1].querySelector('small').textContent")
        assert rig.wait("(document.querySelector('#vcDisp')||{}).textContent.includes('stopped responding')", END + 6), "the Voice call was not closed"
        assert rig.js("document.querySelector('#vcStart').disabled") is False
        ok.append("D voice: silent customer -> counter, nudge, closed as no response")

        errs = rig.errors()
        assert not errs, errs[:5]
        ok.append("E no JavaScript exception or console error")
    finally:
        rig.close()
    return ok


def main():
    try:
        find_chrome()
    except SystemExit:
        print("SKIP: no Chrome / Chromium found"); return 0
    try:
        for line in run_all():
            print("PASS", line)
    except Exception:
        traceback.print_exc(); print("\nFAILED"); return 1
    print("\nall browser checks passed"); return 0


if __name__ == "__main__":
    sys.exit(main())
