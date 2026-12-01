"""Tests for the span hygiene steps (layer3_gateway/spans.py) and how the gateway uses them:
  * an already-masked message is not masked a second time (vault placeholders are protected, text next to them is not),
  * common words at the edge of a detector span are not swallowed by the token - and the cut never exposes a digit or a spelled letter.
Run from the project root:   python -m layer3_gateway.test_spans        (stub detectors for the logic; one test uses the real model if it is installed)"""
import os
os.environ.setdefault("VAULT_ALLOW_EPHEMERAL", "1")      # throw-away vaults on purpose
import random
import re
import sys
import traceback

from layer3_gateway import spans as S
from layer3_gateway.graph import Gateway
from layer3_gateway.test_gateway import Stub, llm_spy, sp
from layer3_gateway.vault_client import VaultClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def span(text, value, label, source="model"):
    i = text.index(value)
    return {"label": label, "start": i, "end": i + len(value), "source": source}


def cut(text, value, label):
    """The text of the span after trimming (None if it vanished)."""
    out = S.trim_stopwords(text, [span(text, value, label)])
    return text[out[0]["start"]:out[0]["end"]] if out else None


# ======================================================================== pure functions
def test_only_placeholders_the_vault_holds_are_protected_not_token_shaped_text_a_user_typed():
    t = "call <PHONE_1> or <X_9845012345> or <PHONE_7>"
    regions = S.token_regions(t, {"<PHONE_1>"})
    assert [t[a:b] for a, b in regions] == ["<PHONE_1>"], "<X_9845012345> and an unknown <PHONE_7> stay ordinary text, visible to the detector and to every audit check"
    assert S.token_regions("no placeholder here", {"<PHONE_1>"}) == [] and S.token_regions(t, set()) == []


def test_hiding_a_placeholder_keeps_every_offset_valid():
    t = "Agent: hello <PERSON_1>, number <PHONE_12>!"
    regions = S.token_regions(t, {"<PERSON_1>", "<PHONE_12>"}); h = S.hide_regions(t, regions)
    assert len(h) == len(t) and h.startswith("Agent: hello xxxxxxxxxx, number xxxxxxxxxx!") and "<" not in h
    assert S.hide_regions(t, []) is t


def test_a_span_is_cut_back_so_it_never_covers_a_placeholder_but_keeps_the_text_next_to_it():
    t = "Ramesh <PHONE_1> and Suresh"; reg = S.token_regions(t, {"<PHONE_1>"})
    inside = {"label": "ADDRESS", "start": 8, "end": 15, "source": "model"}
    assert S.exclude_regions([inside], reg, t) == [], "a span wholly inside a placeholder disappears"
    wide = {"label": "ADDRESS", "start": 0, "end": len(t), "source": "model", "token": "<X_1>"}
    out = S.exclude_regions([wide], reg, t)
    assert [t[s["start"]:s["end"]] for s in out] == ["Ramesh", "and Suresh"] and all("token" not in s for s in out), "the words NEXT to the placeholder are still masked"
    ent = {"label": "PHONE", "start": 0, "end": len(t), "source": "rules", "entity": "e1", "joined_value": "123"}
    assert all("entity" not in s and "joined_value" not in s for s in S.exclude_regions([ent], reg, t)), "two separate values now, no longer pieces of one number"
    untouched = {"label": "PERSON", "start": 20, "end": 26, "source": "model"}
    assert S.exclude_regions([untouched], reg, t)[0] is untouched, "a span that touches no placeholder is returned as it is"
    only_space = {"label": "ADDRESS", "start": 6, "end": 16, "source": "model"}
    assert S.exclude_regions([only_space], reg, t) == [], "what is left (a space) is not a span"


def test_trimming_cuts_the_words_the_detector_let_run_on():
    assert cut("yes my number is 98450 12345 and I will pay", "98450 12345 and I", "PHONE") == "98450 12345"
    assert cut("and I 98450 12345", "I 98450 12345", "PHONE") == "98450 12345", "the leading pronoun"
    assert cut("it is 98450 12345 and", "98450 12345 and", "AADHAAR") == "98450 12345"
    assert cut("number nine eight four five zero and I live", "nine eight four five zero and I", "LOAN") == "nine eight four five zero"
    assert cut("my PAN is A B C D E 1 2 3 4 F and I am sure", "A B C D E 1 2 3 4 F and I", "PAN") == "A B C D E 1 2 3 4 F"
    assert cut("Ramesh Kumar and then", "Ramesh Kumar and", "PERSON") == "Ramesh Kumar" and cut("I Ramesh Kumar here", "I Ramesh Kumar", "PERSON") == "Ramesh Kumar"
    assert cut("at 98450 12345, and I said", "98450 12345, and I", "PHONE") == "98450 12345", "the comma stays outside"
    assert cut("the Orchid Heights and", "the Orchid Heights and", "ADDRESS") == "Orchid Heights"


def test_trimming_never_cuts_a_word_that_may_be_part_of_the_value():
    # a spelled-out PAN may start or end with the letter I: that I is part of the value
    assert cut("pan I B C P K 1 2 3 4 L ok", "I B C P K 1 2 3 4 L", "PAN") == "I B C P K 1 2 3 4 L"
    assert cut("pan A B C P K 1 2 3 4 I ok", "A B C P K 1 2 3 4 I", "PAN") == "A B C P K 1 2 3 4 I"
    assert cut("pan A B C D I and I", "A B C D I and I", "ID_ALNUM") == "A B C D I", "'and I' goes, the spelled I before it stays"
    # block names and name initials
    assert cut("at Flat 4 Sector I", "Flat 4 Sector I", "ADDRESS") == "Flat 4 Sector I" and cut("I Block Rajaji Nagar", "I Block Rajaji Nagar", "ADDRESS") == "I Block Rajaji Nagar"
    assert cut("I. Kumar here", "I. Kumar", "PERSON") == "I. Kumar", "'I.' is an initial, not the pronoun"
    # words that are spoken digits / letter homophones in the word lists are not stop words
    for w in ("to", "for", "too", "ate", "won", "do", "are", "you", "see"):
        assert cut(f"nine eight four {w}", f"nine eight four {w}", "PHONE") == f"nine eight four {w}", w
    # never trimmed to nothing
    assert cut("and I", "and I", "PHONE") == "and I" and cut("I", "I", "PHONE") == "I"
    assert cut("and is the", "and is the", "ADDRESS") is not None


def test_trimming_is_idempotent_marks_what_it_changed_and_does_not_touch_the_input():
    t = "ok 98450 12345 and I will"; s0 = [span(t, "98450 12345 and I", "PHONE")]; snap = [dict(x) for x in s0]
    once = S.trim_stopwords(t, s0); twice = S.trim_stopwords(t, once)
    assert s0 == snap, "the input spans were not modified"
    assert once[0]["trimmed"] == 2 and twice[0] is once[0] and once[0]["label"] == "PHONE" and once[0]["source"] == "model"
    plain = [span(t, "98450 12345", "PHONE")]; assert S.trim_stopwords(t, plain)[0] is plain[0], "an unchanged span is returned as the same object"


def test_a_cut_never_exposes_a_digit_or_a_letter_that_is_not_a_stop_word_fuzz():
    """The safety property of trimming, checked on 30,000 random spans: whatever is cut off consists only of stop words, spaces and punctuation - never a digit, never a spelled letter
    (except the pronoun 'I' where it is provably not part of the value), and the span only ever gets SMALLER."""
    rnd = random.Random(2026)
    vocab = ["98450", "12345", "9", "nine", "eight", "four", "to", "for", "A", "B", "F", "ABCDE1234F", "Ramesh", "Kumar", "Road", "Sector", "and", "is", "I", "I.", "the", "was", "but", "or",
             "I,", "and,", "12345,", ".", "-", "ok", "do", "की", "है", "ಮತ್ತು", "12", "a", "are"]
    labels = ["PHONE", "AADHAAR", "PAN", "ID_ALNUM", "LOAN", "ADDRESS", "PERSON", "SPOKEN_NUMBER", "UNKNOWN_LABEL"]
    stop = S.HARD | S.SOFT
    for _ in range(30000):
        words = [rnd.choice(vocab) for _ in range(rnd.randint(1, 9))]; text = "xx " + " ".join(words) + " yy"; a = 3; b = a + len(" ".join(words))
        label = rnd.choice(labels); s0 = {"label": label, "start": a, "end": b, "source": "model"}
        out = S.trim_stopwords(text, [s0])
        assert len(out) == 1; n = out[0]
        assert a <= n["start"] < n["end"] <= b, (text, label, n)
        removed = text[a:n["start"]] + " " + text[n["end"]:b]
        for w in re.findall(r"\S+", removed):
            core = re.sub(r"^\W+|\W+$", "", w).casefold()
            assert core in stop or core == "", (text, label, w)
            assert not re.search(r"\d", w), (text, label, w)
            if core == "i" and label not in S.NUMERIC and label not in S.NAMES:
                assert label not in S.ADDRESS and re.search(r"\b(and|is|was|the|but|or)\b", removed, re.I), ("an I was cut from a value that may spell it", text, label, w)


# ======================================================================== in the gateway (stub detectors)
class Garbling:
    """Detector stand-in that behaves like the real model did on masked text (measured on the dev split: a span on 81% of such turns): if it is SHOWN a placeholder it flags the whole turn as
    an address; shown plain text (or the filler the gateway puts in place of a placeholder) it flags nothing. Records what it was shown, so a test can prove the placeholder was hidden."""
    def __init__(self):
        self.shown = []

    def detect_calls(self, calls):
        last = calls[0][-1]["text"]; self.shown.append([x["text"] for x in calls[0]])
        spans = [{"label": "ADDRESS", "start": 0, "end": len(last), "source": "model"}] if re.search(r"<[A-Z_]+_\d+>", last) else []
        return [[[] for _ in calls[0][:-1]] + [spans]]


def first_pass(gw, text, cid="c1", b="b1", **kw):
    return gw.handle(cid, "Customer", text, borrower_id=b, purpose="collections", internal=True, **kw)


def phone_gateway(**kw):
    t = "my number is 98450 12345"
    return Gateway(detector=Stub([sp(t, "98450 12345", "PHONE")]), audit_detector=Stub(), **kw), t


def test_a_masked_message_passed_back_through_comes_out_unchanged():
    gw, t = phone_gateway(); first = first_pass(gw, t); assert first["masked_text"] == "my number is <PHONE_1>"
    det = Garbling(); gw.detector = det
    again = first_pass(gw, first["masked_text"], request_id="R2")
    assert again["status"] == "ok" and again["masked_text"] == first["masked_text"], again["masked_text"]
    assert again["preexisting"] == ["<PHONE_1>"] and gw.span_stats["protected_tokens"] == 1
    assert "<PHONE_1>" not in " ".join(det.shown[-1]) and "my number is xxxxxxxxx" in det.shown[-1][-1], "the model was shown filler, never the placeholder"
    assert gw.vault.tokens("c1", borrower_id="b1") == ["<PHONE_1>"], "nothing new went into the vault: no <ADDRESS_1> garble"


def test_text_next_to_a_placeholder_is_still_masked():
    gw, t = phone_gateway(); first_pass(gw, t)
    t2 = "call <PHONE_1> or 98450 99999 now"
    gw.detector = Stub([span(t2, "<PHONE_1> or 98450 99999", "PHONE")])                       # a sloppy span that swallows the placeholder AND a second, real number
    out = first_pass(gw, t2, request_id="R2")
    assert out["masked_text"] == "call <PHONE_1> or <PHONE_2> now", out["masked_text"]
    assert gw.vault.get("c1", "<PHONE_2>") == "98450 99999", "the second number was masked and stored; the placeholder was not re-masked and 'or' was not swallowed"


def test_a_name_next_to_a_placeholder_is_still_masked():
    t1 = "this is Ramesh Kumar, number 98450 12345"
    gw = Gateway(detector=Stub([sp(t1, "Ramesh Kumar", "PERSON"), sp(t1, "98450 12345", "PHONE")]), audit_detector=Stub()); first = first_pass(gw, t1)
    assert first["masked_text"] == "this is <PERSON_1>, number <PHONE_1>"
    t2 = "Suresh Patil <PHONE_1>"; gw.detector = Stub([sp(t2, "Suresh Patil <PHONE_1>", "PERSON")])
    out = first_pass(gw, t2, request_id="R2")
    assert out["status"] == "ok" and out["masked_text"].endswith(" <PHONE_1>") and "Suresh" not in out["masked_text"] and "Patil" not in out["masked_text"], out["masked_text"]


def test_an_unknown_or_foreign_placeholder_is_not_trusted_and_is_masked_as_before():
    gw, t = phone_gateway(); first_pass(gw, t, b="b1")
    det = Garbling(); other = Gateway(detector=det, audit_detector=Stub(), vault=gw.vault)
    out = first_pass(other, "my number is <PHONE_1>", b="b2", request_id="R2")                     # b2 does not hold <PHONE_1>: it belongs to b1 in the same conversation id
    assert out["preexisting"] == [] and "<PHONE_1>" in det.shown[-1][-1], "another borrower's placeholder is not protected: the model was shown it as it is"
    assert out["masked_text"] != "my number is <PHONE_1>", "and it was masked like any other text"
    unknown = first_pass(other, "ref <NAME_5> here", b="b2", request_id="R3")
    assert unknown["preexisting"] == [] and "<NAME_5>" in det.shown[-1][-1], "a placeholder-shaped string the vault never issued is ordinary text"


def test_typed_placeholder_shaped_numbers_are_still_caught_by_the_audit():
    for sneaky in ("<PHONE_9845012345>", "<X_9845012345>", "<NINE_EIGHT_FOUR_FIVE_ZERO_ONE_TWO_THREE_1>"):
        seen, llm = llm_spy(); gw = Gateway(detector=Stub(), audit_detector=Stub(), llm=llm)
        out = gw.handle("c1", "Customer", f"my number is {sneaky}", borrower_id="A", purpose="collections")
        assert "9845012345" not in " ".join(seen) and "NINE_EIGHT" not in " ".join(seen), (sneaky, seen)


def test_a_message_that_is_nothing_but_the_callers_own_placeholders_is_not_refused_as_over_masked():
    t = "my name is Ramesh Kumar my number is 98450 12345"
    gw = Gateway(detector=Stub([sp(t, "Ramesh Kumar", "PERSON"), sp(t, "98450 12345", "PHONE")]), audit_detector=Stub()); first_pass(gw, t)
    gw.detector = Garbling(); solid = "<PERSON_1> <PHONE_1> <PERSON_1> <PHONE_1>"
    out = first_pass(gw, solid, request_id="R2")
    assert out["status"] == "ok" and out["masked_text"] == solid and out["masked_share"] <= 0.0 + 1e-9, (out["status"], out.get("reason"))
    # while this gateway's OWN detector eating a message is still blocked
    t3 = "hello there general kenobi"; gw.detector = Stub([span(t3, "hello there", "ADDRESS"), span(t3, "general kenobi", "ADDRESS")])
    assert first_pass(gw, t3, request_id="R3")["reason"] == "over_masking"


def test_a_long_label_placeholder_is_not_flagged_by_the_audit_as_an_id_when_it_is_the_callers_own():
    t = "my aadhaar is 4567 8901 2345"
    gw = Gateway(detector=Stub([sp(t, "4567 8901 2345", "AADHAAR")]), audit_detector=Stub()); first = first_pass(gw, t)
    assert first["masked_text"] == "my aadhaar is <AADHAAR_1>"
    from layer1_detection.detector import Detector
    gw.audit_detector = Detector(use_rules=True, use_model=False); gw.detector = Stub()
    out = first_pass(gw, "my aadhaar is <AADHAAR_1> ok", request_id="R2")
    assert out["status"] == "ok" and out["retries"] == 0 and out["masked_text"] == "my aadhaar is <AADHAAR_1> ok", (out["status"], out["retries"], out["masked_text"])


def test_the_gateway_trims_a_sloppy_span_and_the_stop_words_stay_in_the_text():
    t = "yes my number is 98450 12345 and I will pay on Monday"
    gw = Gateway(detector=Stub([span(t, "98450 12345 and I", "PHONE")]), audit_detector=Stub())
    out = first_pass(gw, t)
    assert out["masked_text"] == "yes my number is <PHONE_1> and I will pay on Monday", out["masked_text"]
    assert gw.vault.get("c1", "<PHONE_1>") == "98450 12345", "the vault holds the number only, not 'and I'"
    assert gw.span_stats["trimmed"] == 1 and [e for e in gw.events.sink.events if e["event"] == "L1_DETECT_COMPLETE"][0]["trimmed"] == 1, "counted, and the audit event carries the count (a number, never a word)"


def test_a_trimmed_name_span_does_not_teach_the_name_memory_a_stop_word():
    t1 = "and Ramesh Kumar here"
    gw = Gateway(detector=Stub([span(t1, "and Ramesh Kumar", "PERSON")]), audit_detector=Stub()); out = first_pass(gw, t1)
    assert out["masked_text"] == "and <PERSON_1> here", out["masked_text"]
    ver, state = gw.vault.load_context("c1", "b1"); assert "and" not in state["names"] and {"ramesh", "kumar"} <= set(state["names"]), state["names"]
    gw.detector = Stub(); later = first_pass(gw, "And then I paid", request_id="R2")
    assert later["masked_text"] == "And then I paid", "'And' is not masked as a name later in the conversation"


def test_a_spelled_pan_that_starts_with_the_letter_i_is_masked_completely():
    t = "my pan is I B C P K 1 2 3 4 L"
    gw = Gateway(detector=Stub([span(t, "I B C P K 1 2 3 4 L", "PAN")]), audit_detector=Stub()); out = first_pass(gw, t)
    assert out["masked_text"] == "my pan is <PAN_1>" and gw.vault.get("c1", "<PAN_1>") == "I B C P K 1 2 3 4 L"


# ======================================================================== with the real model (skipped when it is not installed)
def test_real_model_a_masked_transcript_is_not_garbled_and_boundary_words_survive():
    if not os.path.isdir(os.path.join(ROOT, "models", "chitragupta")):
        print("   (skipped: models/chitragupta not installed)"); return
    from layer3_gateway.graph import make_detector
    gw = Gateway(detector=make_detector(model=True), llm=lambda m: "ok")
    first = first_pass(gw, "Hi my name is Ramesh Kumar and my number is 98450 12345", cid="r1", b="rb")
    assert "<PHONE_1>" in first["masked_text"] and "Ramesh" not in first["masked_text"]
    for i, line in enumerate(["Agent: Hello, am I speaking with <PERSON_1>?", "Customer: Yes this is <PERSON_1>, my number is <PHONE_1>", "Agent: Thank you, I have noted <PHONE_1>. Please confirm."]):
        out = first_pass(gw, line, cid="r1", b="rb", request_id=f"rq-{i}")
        assert out["status"] == "ok" and out["masked_text"] == line, (line, out["masked_text"])      # before: '<ADDRESS_1>: Hello<ADDRESS_2>'
    out = first_pass(gw, "yes my number is 98450 99999 and I will pay on Monday", cid="r2", b="rb2")
    assert "<PHONE_" in out["masked_text"] and out["masked_text"].endswith("and I will pay on Monday") and "98450" not in out["masked_text"], out["masked_text"]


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
