"""Written identifiers: regex + checksum shapes. Tuned for RECALL: long digit runs that match no known
format are masked too ('catch-all'), because a leaked partial ID is worse than an extra mask.
Amounts and ordinal dates are carved out first so they are never masked.

Span dicts: {label,start,end,source:'rules'} plus optional `strong` (True = exact format/checksum shape).
Labels produced here: PHONE AADHAAR ACCOUNT NUMBER_FRAGMENT PAN IFSC GSTIN VOTER_ID DRIVING_LICENCE
PASSPORT UPI_ID EMAIL DOB MASKED_ID ID_ALNUM ADDRESS LOAN(cue-based) ACCOUNT(cue-based)."""
import re
import unicodedata

# things that look like numbers but are NOT PII
# An amount is comma-grouped ('4,200', '12,34,567') or has at most 8 digits, and 'rs' / 'inr' must be a WORD. Before (1 Dec audit) 'rs' had no boundary ('numbers', 'orders', 'hrs' ended in it) and
# ANY digit run followed by Rs / rupees counted as an amount, so 'loan 1234567890 Rs 5000' or 'orders 123456789012' left a 10-12 digit identifier unmasked.
_AMT = r"(?:\d{1,3}(?:,\d{2,3})+|\d{1,8})(?:\.\d+)?(?!\d)"
_EXCL = [
    re.compile(rf"(?:₹|\brs\.?|\binr\b)\s?{_AMT}", re.I),
    re.compile(rf"(?<!\d[ \-])\b{_AMT}\s*(?:rupees?\b|\brs\b\.?|\binr\b)", re.I),          # (a last group of a longer spaced number, '2345 6789 0124 Rs 500', is not an amount)
    re.compile(r"\b\d{1,2}(?:st|nd|rd|th)\b", re.I),
    re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\b"),                      # clock times
]
# >= 6 digits, single space/dash allowed; never inside an alphanumeric id ('LAN-2023-00123456', 'ABC1234567')
_NUM_RUN = re.compile(r"(?<![A-Za-z\d₹,.])(?<![A-Za-z][\-/_])\d(?:[ \-]?\d){5,}(?![\d]|[A-Za-z])")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])")
_IFSC = re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])")
_GSTIN = re.compile(r"(?<![A-Za-z0-9])\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Za-z0-9])")
_VOTER = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}\d{7}(?![A-Za-z0-9])")
_PASSPORT = re.compile(r"(?<![A-Za-z0-9])[A-PR-WY][1-9]\d{6}(?![A-Za-z0-9])")
_DL = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}[ -]?\d{2}[ -]?(?:19|20)\d{2}\d{7}(?![A-Za-z0-9])")
_EMAIL = re.compile(r"[\w.+\-'’\u0900-\u0DFF]+@[\w-]+(?:\.[\w-]+)+")           # local part: also Indic letters AND vowel signs (\w misses those) and an apostrophe (o'brien@...)
_UPI = re.compile(r"(?<![\w.+-])[A-Za-z0-9._-]{2,}@[A-Za-z]{2,}(?![\w.-]*\.[A-Za-z])")
# Possessive quantifiers ({n,}+, ?+, ++, {1,4}+): the nested repeats were O(n^4) on a run of x / X / * / • (250 x's took 2.5 s, a 4000-character message would have run for hours and pinned a
# detector thread: 1 Dec audit). Same matches as the old pattern (checked on 60,000 random strings); 4000 characters now take about 5 ms.
_MASKED = re.compile(r"(?<![A-Za-z0-9])(?:[Xx*•]{2,}+[ \-]?+){1,4}+\d{2,6}(?!\d)|(?<![A-Za-z0-9])\d{2,6}[ \-]?(?:[Xx*•]{3,}+[ \-]?+)++")
_ID_SHAPE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{1,14}(?:[/_\-.][A-Za-z0-9]{1,14}){0,5}(?![A-Za-z0-9])")
_MONTH = r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
_YEAR = r"(?:19[3-9]\d|200[0-8])"                                       # adults only: due dates are 2025/26
_DOB_TXT1 = re.compile(rf"(?<!\d)\d{{1,2}}(?:st|nd|rd|th)?\s+(?:of\s+)?{_MONTH}\.?,?\s+{_YEAR}(?!\d)", re.I)
_DOB_TXT2 = re.compile(rf"\b{_MONTH}\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+{_YEAR}(?!\d)", re.I)
_DOB_NUM4 = re.compile(rf"(?<!\d)(?:0?[1-9]|[12]\d|3[01])[/\-.](?:0?[1-9]|1[0-2])[/\-.]{_YEAR}(?!\d)")
_DOB_NUM2 = re.compile(r"(?<!\d)(?:0?[1-9]|[12]\d|3[01])[/\-.](?:0?[1-9]|1[0-2])[/\-.]\d{2}(?!\d)")
_DOB_CUE = re.compile(r"\b(born|dob|birth|birthday|date of birth|janm)\b|जन्म|ಜನ್ಮ|பிறந்த", re.I)
_PASSPORT_CUE = re.compile(r"passport|पासपोर्ट", re.I)
# loan / account cue then the next token(s) containing a digit
_CUE = re.compile(r"\b(loan|lan|agreement|application|reference|ref|account|acct|a/c)\b", re.I)
_CONNECT = {"number", "no", "no.", "num", "is", "was", "of", "the", "id", "it", "its", "ends", "with", "last", "digits",
            "digit", "ending", "my", "your", "our", "ref", "reference", "account", "loan", "a/c", ":", "-", "#", "hai", "है"}
_LOAN_CUES = {"loan", "lan", "agreement", "application", "reference", "ref"}
_TOK = re.compile(r"\S+")


def excluded_ranges(text):
    return [m.span() for p in _EXCL for m in p.finditer(text)]


def overlaps(a, b, ranges):
    return any(a < e and b > s for s, e in ranges)


# ---- address rule helpers ------------------------------------------------------------------------------------------------------------------------------------------
# The words that introduce the house number are part of the address ('Flat 744', 'H.No. 156', 'வீட்டு எண் 172', 'घर क्रमांक 822', 'ಮನೆ ಸಂಖ್ಯೆ 658').
_HM_LATIN = (r"h\.?\s?no\.?|d\.?\s?no\.?|house\s+(?:no\.?|number)|flat(?:\s+(?:no\.?|number))?|plot(?:\s+(?:no\.?|number))?|door(?:\s+(?:no\.?|number))?|"
             r"room(?:\s+(?:no\.?|number))?|shop(?:\s+(?:no\.?|number))?|apt\.?|apartment|unit|block|no\.?|#")
_HM_INDIC = (r"(?:मकान|घर|फ्लैट|फ्लॅट|प्लॉट|दुकान|सदनिका|कमरा|खोली)(?:\s+(?:नंबर|नम्बर|नं\.?|क्रमांक|संख्या|क्र\.?))?"
             r"|(?:ಮನೆ|ಫ್ಲ್ಯಾಟ್|ಫ್ಲಾಟ್|ಪ್ಲಾಟ್|ಅಂಗಡಿ|ರೂಮ್)(?:\s+(?:ಸಂಖ್ಯೆ|ನಂಬರ್|ನಂ\.?|ಸಂ\.?))?"
             r"|(?:வீட்டு|கதவு|அறை|கடை)\s+(?:எண்|நம்பர்)|ப்ளாட்|பிளாட்")
_HM_ROMAN = r"(?:ghar|makan|mane|veetu|kholi|sadanika)\s+(?:number|no\.?|kramank|sankhye|ennu)"
_HOUSE_MARKER = re.compile(rf"(?:{_HM_LATIN}|{_HM_INDIC}|{_HM_ROMAN})[\s.:#\-]*$", re.I)
# a full stop after one of these (or after a single letter / dotted initials: 'T.', 'M.G.') is an abbreviation, not the end of a sentence
_ABBREV = frozenset("opp nr dist tal tq po ps govt dr mr mrs ms smt shri ave mkt".split())
_ABBREV_BEFORE_NUMBER = frozenset("rs no sec ph ext pl apt hno blk bldg".split())          # 'Rs. 5000', 'No. 12', 'Apt. 4': an abbreviation only when a number follows; 'I will pay 5000 Rs. My address ...' is a sentence end
# a colon / semicolon that follows one of these words is part of the address ('landmark: near the temple, Pune', 'Pincode: 560034'), not a field boundary
_ADDRESS_LABELS = frozenset("landmark near city state district dist pin pincode zip postal road street area locality sector block building flat plot village town taluka tal country".split())
_ABBREV_TAIL = re.compile(r"[A-Za-z.]*$")
_COMMA_NOT_IN_NUMBER = re.compile(r"(?<!\d),|,(?!\d{3}(?!\d)|\d{2},\d)")      # a comma inside a number is a thousands / lakh separator ('Rs. 7,200', '1,00,000'), not a part separator; '14,12th Main' is two parts


def _wordchar(c):
    return unicodedata.category(c)[0] in "LMN"


def _house_marker_start(text, start):
    """`start` = where the house number begins. -> the start of the marker word(s) right before it ('Flat ', 'H.No. ', 'வீட்டு எண் '), or `start` itself."""
    lo = max(0, start - 40)                                                  # a marker is at most ~25 characters long
    prefix = text[lo:start]
    m = _HOUSE_MARKER.search(prefix)
    while m and (m.start() > 0 and _wordchar(prefix[m.start() - 1]) or (m.start() == 0 and lo > 0 and _wordchar(text[lo - 1]))):       # the match starts inside another word ('piano 5'): try a later start
        m = _HOUSE_MARKER.search(prefix, m.start() + 1)
    return lo + m.start() if m else start


_NOT_A_HOUSE_NUMBER = re.compile(r"@|[A-Za-z]{2,}-?\d{4,}|\d{4,}-?[A-Za-z]{2,}|[₹$]|^rs\.?$", re.I)      # a PAN, UPI id, masked card, loan id, amount: not a house number
_SEG_WINDOW = 400                                                              # an address is much shorter than this: the scan to the left stops here (keeps the cost linear in a text with many pincodes)


def _segment_start(text, end):
    """Index where the sentence (or field) containing text[end-1] begins: after the last '.', '?', '!' or '।' that really ends a sentence (a '.' after an abbreviation or an initial does
    not), or after the last ':' / ';' (a label or a field separator: 'registered residence: #448, ...') that is not itself part of the address ('Pincode: 560034')."""
    lo = max(0, end - _SEG_WINDOW)
    i = end
    while i > lo:
        i = max(text.rfind(c, lo, i) for c in ".?!:;।॥")
        if i < 0:
            return lo
        c = text[i]
        if c in ":;":
            word = re.search(r"[^\W\d_]*$", text[max(0, i - 12):i]).group().casefold()
            if "," not in text[i + 1:end] or word in _ADDRESS_LABELS:         # nothing address-like between it and the pincode, or an address label: not a boundary
                continue
            return i + 1
        if c != ".":
            return i + 1
        tail = _ABBREV_TAIL.search(text, max(0, i - 8), i).group()           # the word right before this full stop, e.g. 'opp', 'T', 'M.G'
        w = tail.strip(".").casefold()
        nxt = text[i + 1:].lstrip()[:1]
        isabbr = w in _ABBREV or (w in _ABBREV_BEFORE_NUMBER and (nxt.isdigit() or nxt == "#")) or re.fullmatch(r"(?:[A-Za-z]\.)*[A-Za-z]", tail)
        if tail and isabbr and (len(tail) == 1 or not text[max(0, i - len(tail) - 1):i - len(tail)].isalnum()):
            continue                                                         # an abbreviation: keep looking further left
        return i + 1
    return lo


def _addresses(text, excl):
    """Pincode-anchored address: [house no.,] chunk, chunk ... PINCODE (needs at least one comma)."""
    out = []
    for m in re.finditer(r"(?<!\d)\d{6}(?!\d)", text):                 # 6 digits, any script ('४२२४३०'); a pincode never starts with 0
        if overlaps(m.start(), m.end(), excl) or unicodedata.decimal(text[m.start()]) == 0:
            continue
        seg_start = _segment_start(text, m.start())
        parts = _COMMA_NOT_IN_NUMBER.split(text[seg_start:m.start()])
        if len(parts) < 2:
            continue
        first = parts[0].rstrip()
        word = (first.split()[-1] if first.split() else "").lstrip("\"'([{")
        wstart = seg_start + len(first) - len(word)
        if (word and len(word) <= 10 and any(ch.isdigit() for ch in word) and sum(ch.isdigit() for ch in word) <= 6        # '93', '12/B', '772/50', 'A-102'; not a 10-digit phone number
                and not _NOT_A_HOUSE_NUMBER.search(word) and not overlaps(wstart, wstart + len(word), excl)):               # nor a PAN / UPI / loan id, an amount or a date
            start = _house_marker_start(text, wstart)                                  # keep a leading house number and the words that introduce it
        else:
            start = seg_start + len(parts[0]) + 1                # drop 'It is ...' lead-in
            while start < m.start() and text[start] == " ":
                start += 1
        out.append(dict(label="ADDRESS", start=start, end=m.end(), source="rules", strong=True))
    return out


def _cue_ids(text, excl):
    """'loan number is HL-2231', 'account number 20318822': mask the next token(s) that contain a digit."""
    out = []
    toks = [(m.start(), m.end(), m.group()) for m in _TOK.finditer(text)]
    for i, (s, e, w) in enumerate(toks):
        cm = _CUE.fullmatch(w.strip(".,;:!?").lower()) if w.strip(".,;:!?") else None
        if not cm:
            continue
        cue = cm.group(1).lower()
        j, skipped = i + 1, 0
        while j < len(toks) and skipped <= 4:
            ts, te, tw = toks[j]
            core = tw.strip(".,;:!?()[]\"'")
            if core.lower() in _CONNECT or core == "":
                j += 1; skipped += 1
                continue
            if any(ch.isdigit() for ch in core) and len(core) >= 3 and not overlaps(ts, te, excl):
                cs = ts + (len(tw) - len(tw.lstrip(".,;:!?()[]\"'")))
                out.append(dict(label="LOAN" if cue in _LOAN_CUES else "ACCOUNT", start=cs, end=cs + len(core),
                                source="rules", cue=cue))
            break
    return out


def find(text, excl):
    spans = _addresses(text, excl)
    # structured identifiers first (strong shapes)
    for pat, lab in ((_PAN, "PAN"), (_IFSC, "IFSC"), (_GSTIN, "GSTIN"), (_VOTER, "VOTER_ID"), (_DL, "DRIVING_LICENCE")):
        for m in pat.finditer(text):
            spans.append(dict(label=lab, start=m.start(), end=m.end(), source="rules", strong=True))
    for m in _EMAIL.finditer(text):
        spans.append(dict(label="EMAIL", start=m.start(), end=m.end(), source="rules", strong=True))
    for m in _UPI.finditer(text):
        if not any(m.start() < s["end"] and m.end() > s["start"] for s in spans):
            spans.append(dict(label="UPI_ID", start=m.start(), end=m.end(), source="rules", strong=True))
    for m in _MASKED.finditer(text):
        spans.append(dict(label="MASKED_ID", start=m.start(), end=m.end(), source="rules", strong=True))
    has_dob_cue = bool(_DOB_CUE.search(text))
    for pat in (_DOB_TXT1, _DOB_TXT2, _DOB_NUM4) + ((_DOB_NUM2,) if has_dob_cue else ()):
        for m in pat.finditer(text):
            spans.append(dict(label="DOB", start=m.start(), end=m.end(), source="rules", strong=True))
    has_passport = bool(_PASSPORT_CUE.search(text))
    for m in _PASSPORT.finditer(text):
        spans.append(dict(label="PASSPORT" if has_passport else "ID_ALNUM", start=m.start(), end=m.end(),
                          source="rules", strong=has_passport))
    # numeric runs (>= 6 digits)
    for m in _NUM_RUN.finditer(text):
        if overlaps(m.start(), m.end(), excl):
            continue
        d = re.sub(r"\D", "", m.group())
        if len(d) == 10 and d[0] in "6789":
            lab = "PHONE"
        elif (len(d) == 12 and d.startswith("91") and d[2] in "6789") or \
             (len(d) == 11 and d.startswith("0") and d[1] in "6789"):
            lab = "PHONE"            # with country code / leading zero
        elif len(d) == 12:
            lab = "AADHAAR"          # checksum decided later (resolver); mask either way (recall first)
        elif 9 <= len(d) <= 19:
            lab = "ACCOUNT"
        else:
            lab = "NUMBER_FRAGMENT"
        spans.append(dict(label=lab, start=m.start(), end=m.end(), source="rules"))
    # generic id-shape: any alphanumeric token mixing letters and digits (loan / agreement numbers vary a lot:
    # 'AB12345678', 'LAN-2023-00123456', 'PL/BLR/2021/004567', 'HL0012345678')
    for m in _ID_SHAPE.finditer(text):
        tok = m.group()
        alnum = re.sub(r"[^A-Za-z0-9]", "", tok)
        nd, nl = sum(c.isdigit() for c in alnum), sum(c.isalpha() for c in alnum)
        if len(alnum) < 7 or nd < 3 or nl < 1:
            continue
        if overlaps(m.start(), m.end(), excl) or any(
                s.get("strong") and m.start() < s["end"] and m.end() > s["start"] for s in spans):
            continue                      # weaker digit-run spans inside the id are fine: the resolver merges them
        if re.fullmatch(r"\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}", tok):          # plain numeric date
            continue
        spans.append(dict(label="ID_ALNUM", start=m.start(), end=m.end(), source="rules"))
    spans += _cue_ids(text, excl)
    return spans
