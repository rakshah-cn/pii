"""Regression tests for defects found by the 1 Dec 2026 audit of Layer 1 (an independent read-only reviewer; every item was reproduced before it was fixed). Rules + spoken engine only
(no model needed).   Run:  .venv/bin/python -m layer1_detection.test_review_findings"""
import sys
import time
import traceback

from layer1_detection.detector import Detector
from layer1_detection.model import clean_model_spans

DET = Detector(use_rules=True, use_model=False)


def found(*turns):
    """-> [(text of the span, label)] for every span of every turn."""
    call = [{"speaker": s, "text": t} for s, t in turns]
    out = DET.detect_calls([call])[0]
    return [(call[i]["text"][s["start"]:s["end"]], s["label"]) for i, ss in enumerate(out) for s in ss]


def covered(text):
    """The characters of one customer turn that are inside any span, as a string."""
    call = [{"speaker": "Customer", "text": text}]
    ss = DET.detect_calls([call])[0][0]
    return "".join(text[i] if any(s["start"] <= i < s["end"] for s in ss) else "·" for i in range(len(text)))


# ---------------------------------------------------------------- the 'amount' exclusion swallowed identifiers
def test_a_long_number_next_to_a_rupee_marker_is_still_an_identifier_not_an_amount():
    """`rs|inr` had no word boundary ('numbers', 'orders', 'hrs' ended in 'rs') and ANY digit run followed by Rs / rupees was an amount, so a 10-12 digit phone / account / Aadhaar next to
    one was not masked at all."""
    assert "1234567890" in covered("Your loan 1234567890 Rs 5000 is due")
    assert "123456789012" in covered("A/c 123456789012 Rs. 2,500 debited")
    assert "123456789012" in covered("orders 123456789012")
    assert "9876543210" in covered("after 5 hrs 9876543210")
    assert "2345 6789 0124" in covered("Aadhaar 2345 6789 0124 Rs 500"), covered("Aadhaar 2345 6789 0124 Rs 500")


def test_real_amounts_are_still_left_alone():
    for t in ("I will pay Rs 4,200 on 12/03/2024", "pay 5000 rupees by friday", "EMI of Rs.12,500 due", "INR 25,00,000 sanctioned", "total 1,25,000 rupees", "₹4,200 only", "Rs 12345678"):
        assert found(("Customer", t)) == [], (t, found(("Customer", t)))


# ---------------------------------------------------------------- spoken digits glued by a hyphen
def test_digit_words_joined_by_hyphens_are_one_spoken_number():
    assert "nine-eight-seven-six-five-four-three-two-one-zero" in covered("my number is nine-eight-seven-six-five-four-three-two-one-zero")
    assert "नौ-आठ-सात-छह-पांच-चार-तीन-दो-एक-शून्य" in covered("मेरा नंबर नौ-आठ-सात-छह-पांच-चार-तीन-दो-एक-शून्य")


def test_a_spoken_amount_with_hyphenated_tens_is_still_an_amount_not_a_number():
    """Found by re-measuring the dev set after the hyphen change: 'eighty-four' became two digit words, so 'three thousand one hundred eighty-four rupees' was masked as a LOAN number (amounts
    touched 4 -> 9 of 1,369). A tens word joined to a unit word ('twenty-one' ... 'ninety-nine') is ONE number."""
    for t in ("your EMI of three thousand one hundred eighty-four rupees for your loan", "your EMI of twenty-four thousand nine hundred ninety-nine rupees for your loan",
              "your EMI of four thousand six hundred fifty-two rupees for your loan"):
        assert found(("Agent", t)) == [], (t, found(("Agent", t)))
    assert "nine-eight-seven-six-five-four-three-two-one-zero" in covered("my number is nine-eight-seven-six-five-four-three-two-one-zero"), "digit words joined by hyphens are still split"


def test_ordinary_hyphenated_words_are_not_numbers():
    for t in ("my two-wheeler loan is overdue", "a well-known bank, mother-in-law said so", "one-time password please", "call-back tomorrow-morning"):
        assert [f for f in found(("Customer", t)) if f[1] != "PERSON"] == [], (t, found(("Customer", t)))


# ---------------------------------------------------------------- invisible characters inside a written number
def test_invisible_format_characters_between_digits_do_not_hide_a_number():
    for sep in ("­", "‎", "‏", "؜", "‪"):
        t = f"my number is 98765{sep}43210"
        assert "98765" in covered(t) and "43210" in covered(t), (repr(sep), covered(t))


# ---------------------------------------------------------------- e-mail local parts
def test_an_email_is_masked_from_its_first_character():
    for t, local in (("mail रमेश@gmail.com now", "रमेश"), ("mail o'brien@gmail.com now", "o'brien"), ("mail anne.d'souza@gmail.com now", "anne.d'souza"), ("mail ramesh.kumar@gmail.com now", "ramesh.kumar")):
        assert local in covered(t), (t, covered(t))


# ---------------------------------------------------------------- odd input
def test_a_turn_without_a_speaker_key_does_not_crash_the_detector():
    out = DET.detect_calls([[{"text": "my number is 9845012345"}]])[0]
    assert out and any(s["label"] == "PHONE" for s in out[0])


def test_a_missing_int8_file_fails_every_time_instead_of_silently_switching_to_the_slow_model():
    """1 Dec audit: _load() assigned the torch model BEFORE building the int8 session, so after the first call raised, the second call found `self.m` set and ran on the torch model (about 1.6 s
    instead of 10 ms per message) without any signal."""
    import os
    import tempfile
    from layer1_detection.model import ModelDetector
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    d = tempfile.mkdtemp()
    os.symlink(os.path.join(root, "models", "chitragupta"), os.path.join(d, "chitragupta"))       # a models folder WITHOUT chitragupta_onnx/model_int8.onnx next to it
    m = ModelDetector(path=os.path.join(d, "chitragupta"), cache=False, backend="onnx_int8")
    for attempt in (1, 2):
        try:
            m._load()
        except Exception:
            assert m.m is None, "no half-loaded model is kept"
            continue
        raise AssertionError(f"attempt {attempt}: loaded without the int8 file (silently on the torch model)")


def test_the_model_key_survives_a_lone_surrogate():
    from layer1_detection.model import ModelDetector
    assert isinstance(ModelDetector._key("bad \ud800 text"), str)


# ---------------------------------------------------------------- the model's filters
def _person(text, word):
    i = text.index(word)
    return [{"label": "PERSON", "start": i, "end": i + len(word)}]


def test_a_company_word_after_a_name_does_not_delete_the_name():
    """suppress_orgs looked at the 12 characters AFTER the name for a company word, so 'Ramesh and my bank ...' lost its name."""
    for text, name in (("My name is Ramesh and my bank account is closed", "Ramesh"), ("Name: Suresh Iyer. Bank: HDFC", "Suresh Iyer"), ("This is Anita Desai, Bank of Baroda customer", "Anita Desai"),
                       ("I am Suresh Kumar, my credit card is blocked", "Suresh Kumar")):
        assert clean_model_spans(text, _person(text, name)), text
    for text, name in (("Sunrise Capital called me", "Sunrise"), ("Mehta Finance Ltd sent it", "Mehta"), ("from Sunrise Finserv today", "Sunrise"), ("Tata Capital Housing", "Tata")):
        assert not clean_model_spans(text, _person(text, name)), text


def test_real_given_names_are_not_treated_as_greetings():
    """The chatter list held Sandhya / Prabhat / Shubh / Shubha: 'मेरा नाम संध्या है' lost the name. A GREETING made of those words ('शुभ प्रभात') is still dropped."""
    for text, name in (("मेरा नाम संध्या है", "संध्या"), ("संध्या जी", "संध्या"), ("मेरा नाम प्रभात है", "प्रभात"), ("ನನ್ನ ಹೆಸರು ಶುಭ", "ಶುಭ")):
        assert clean_model_spans(text, _person(text, name)), text
    for text, name in (("शुभ प्रभात", "शुभ प्रभात"), ("शुभ संध्या सर", "शुभ संध्या"), ("सुप्रभात", "सुप्रभात"), ("namaste ji", "namaste ji")):
        assert not clean_model_spans(text, _person(text, name)), text


# ---------------------------------------------------------------- speed and memory
def test_a_long_run_of_mask_characters_cannot_stall_the_detector():
    """(?:[Xx*•]{2,}[ -]?){1,4} was O(n^4): 250 x's took 2.5 s, 4000 would have run for hours."""
    for ch in ("x", "*", "•", "X"):
        t0 = time.perf_counter()
        DET.detect_calls([[{"speaker": "Customer", "text": ch * 4000}]])
        assert time.perf_counter() - t0 < 1.0, (ch, time.perf_counter() - t0)
    assert covered("card XXXX-XXXX-XXXX-1234 ok").count("X") >= 12, "masked card numbers are still recognised"


def test_the_spoken_engine_word_caches_are_bounded():
    from layer1_detection import spoken_engine as se
    for i in range(se.CACHE_MAX + 500):
        se._fuzzy(f"zzword{i}x")
    info = se._fuzzy.cache_info()
    assert info.currsize <= se.CACHE_MAX, info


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
