"""Multi-turn behaviour check with the REAL model.   .venv/bin/python -m layer9_voice.eval_conversations     (needs SARVAM_API_KEY; sends only made-up conversations)

Scripted customers go through the real pipeline (detector, vault, gateway, masking) and the real Sarvam model. For each one it shows every turn and checks:
  * the conversation goes on until the CUSTOMER ends it (the bot must not close early; if the model tries, the closing is removed and counted)
  * it ends when the customer ends it, and the disposition reflects the whole conversation
Synthetic, written by the developer: a behaviour smoke test, not a measure of quality."""
import sys
import time

from layer9_voice import _testenv  # noqa: F401  (throw-away config / borrower files)
import common.llm  # noqa: F401  (loads .env)
from layer9_voice import bot, calls
from layer9_voice.test_voice import pipeline

SCRIPTS = [
    ("cooperative", "English", ["Yes, I can talk.", "I forgot, sorry. I can pay Rs 4,200 by the 7th.", "I will use UPI.", "No, nothing else.", "ok thanks bye"], "PROMISE_TO_PAY"),
    ("struggling", "English", ["It is not a good time, I lost my job last month.", "I can maybe pay half.", "Rs 2,000 by the 15th.", "Yes please, send the payment link.", "Thanks, bye"], "PROMISE_TO_PAY"),
    ("dispute then promise", "English", ["This amount is wrong, I already paid part of it.", "I paid Rs 1,000 two weeks ago.", "Okay then, I will pay the rest, Rs 3,200, by Friday.", "that's all, bye"], "PROMISE_TO_PAY"),
    ("refuses", "English", ["I am not paying this.", "Stop calling me, there is nothing to discuss.", "bye"], "REFUSES_TO_PAY"),
    ("back-and-forth (changes mind)", "English", ["I will pay on the 5th.", "Actually no, I cannot, I have no money this month.", "I do not know when I can pay.", "bye"], "UNCLEAR"),
    ("hindi cooperative", "Hindi", ["हाँ बोलिए", "मैं सात तारीख को 4,000 रुपये दे दूँगा", "UPI से दूँगा", "बस इतना ही, धन्यवाद, अलविदा"], "PROMISE_TO_PAY"),
]


def main():
    srv = pipeline()
    from layer9_voice.test_voice import FakeChat  # noqa: F401
    chat = bot.sarvam_chat()
    srv.WS["ws"].gw.llm = bot.CallLLM(chat, srv.Gateway._stub_llm)
    rows = [{"id": f"e-{i}", "name": f"Eval {i}", "language": lang, "product": "Personal loan", "outstanding": 4200, "dpd": 12, "loan_last4": "4821", "phone": ""} for i, (_, lang, _, _) in enumerate(SCRIPTS)]
    mgr = calls.CallManager(srv, chat=chat, borrowers=rows)
    summary = []
    for i, (name, lang, turns, want) in enumerate(SCRIPTS):
        cid = mgr.start(f"e-{i}", "chat")["call_id"]
        print(f"\n===== {name} ({lang})   expected: {want}")
        early, ended_at = 0, None
        for k, msg in enumerate(turns, start=1):
            t = time.time()
            r = mgr.turn(cid, msg)
            early += 1 if r.get("closing_removed") else 0
            last = k == len(turns)
            flag = ("  [model tried to close early: removed]" if r.get("closing_removed") else "") + ("  [CONVERSATION ENDED by customer]" if r["goodbye"] else "")
            print(f"  {k}. customer: {msg}\n     bot ({time.time() - t:.1f}s): {r['bot_say']}{flag}")
            if r["goodbye"]:
                ended_at = k
                break
        end = mgr.end(cid)
        d = end["disposition"] or {}
        ok = d.get("disposition") == want
        print(f"  -> disposition: {d.get('disposition')} / will_pay {d.get('will_pay')} / {d.get('promised_amount')} / {d.get('promised_date')}   {'OK' if ok else 'DIFFERENT from expected'}   {end['error'] or ''}")
        summary.append((name, len(turns), ended_at, early, d.get("disposition"), ok))
    print("\nSUMMARY: scenario | turns scripted | ended at turn | early closings removed | disposition | as expected")
    for row in summary:
        print("  ", row)
    return True


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
