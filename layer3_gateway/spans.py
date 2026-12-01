"""Span hygiene between Layer 1 (detection) and Layer 2 (tokenise): three small, pure, testable steps. No state, no vault, no model.

  hide_regions / token_regions   an ALREADY-masked message (it holds vault placeholders such as <PHONE_1>) must not be masked a second time. Measured on the dev split, the model
                                 invents a span on 81% of such turns (it reads '<NAME_1>' as an address and swallows the words around it: 'Agent' became <ADDRESS_1>). The placeholders the
                                 vault really holds for this borrower and conversation are replaced by same-length filler BEFORE the model reads the turn (offsets stay valid) ...
  exclude_regions                ... and whatever span still touches one is cut back so that it never covers a placeholder. Only the placeholder is protected: text next to it is still masked.
  trim_stopwords                 Layer 1 sometimes lets a span run on into the next words ('98450 12345 and I' as one PHONE). Common words at the EDGE of a span are cut off, so the token
                                 does not swallow them ('<PHONE_1> and I will pay'). The cut is deliberately cautious because a wrong cut LEAKS: see the rules below.

Only the vault's own placeholders are protected, never a token-shaped string a user typed (that stays ordinary text, visible to every check): '<X_9845012345>' must not be able to hide a
number. A hostile or unknown placeholder is therefore masked as before; the cost is a less tidy result, never a leak.
"""
import re

TOKEN = re.compile(r"<[A-Z_]+_\d+>")
FILLER = "x"

# --- stop-word trimming ------------------------------------------------------------------------------------------------------------------------------------------------
# HARD: words that can never be part of a number, an id or a spelled-out value, in any label: safe to cut from the edge of ANY span.
# SOFT: 'I' is also a spelled LETTER (a PAN read out as 'I B C P K 1 2 3 4 L' starts with it - found in the dev data: 2 of the 11 span-edge 'I's were part of a PAN), a name initial
#       ('I. Kumar') and a block name ('Sector I'). It is cut only where it provably cannot be part of the value (see _drop_count).
# Words that double as spoken digits in the Layer-1 / audit word lists (to, too, for, ate, won, do ...) and letter homophones (are, you, see ...) are NOT in either list.
HARD = frozenset({"and", "is", "was", "the", "but", "or"})
SOFT = frozenset({"i"})
NUMERIC = frozenset({"PHONE", "AADHAAR", "ACCOUNT", "CARD_NUMBER", "PINCODE", "SPOKEN_NUMBER", "NUMBER_FRAGMENT", "OTP"})      # digits or digit words only: no word of the lists above is part of one
NAMES = frozenset({"PERSON", "NAME"})
ADDRESS = frozenset({"ADDRESS"})
# anything else (PAN, LOAN, ID_ALNUM, ID_FRAGMENT, IFSC, ... and labels not known here) is the 'code' class: letters may be spelled out, so 'I' goes only next to a cut hard word.
_WORD = re.compile(r"\S+")
_EDGE = re.compile(r"^\W+|\W+$")


def token_regions(text, known):
    """[(start, end)] of every placeholder in `text` that is in `known` (the tokens the vault holds for THIS borrower and conversation)."""
    return [m.span() for m in TOKEN.finditer(text) if m.group() in known]


def hide_regions(text, regions):
    """`text` with each region replaced by same-length filler: offsets of every span found on the result are valid on the original."""
    if not regions:
        return text
    out, pos = [], 0
    for a, b in sorted(regions):
        out.append(text[pos:a]); out.append(FILLER * (b - a)); pos = b
    out.append(text[pos:])
    return "".join(out)


def exclude_regions(spans, regions, text):
    """Cut every span back so that it covers none of `regions`. A span wholly inside a region disappears; a span that straddles one keeps the part(s) outside it (shrunk past spaces; a part
    without a letter or digit is dropped). Spans that touch no region are returned as they are (same objects)."""
    if not regions:
        return spans
    out = []
    for s in spans:
        pieces = [(s["start"], s["end"])]
        for a, b in regions:
            nxt = []
            for p, q in pieces:
                if q <= a or p >= b:
                    nxt.append((p, q)); continue
                if p < a:
                    nxt.append((p, a))
                if q > b:
                    nxt.append((b, q))
            pieces = nxt
        if pieces == [(s["start"], s["end"])]:
            out.append(s); continue
        kept = []
        for p, q in pieces:
            while p < q and text[p].isspace():
                p += 1
            while q > p and text[q - 1].isspace():
                q -= 1
            if q > p and re.search(r"\w", text[p:q]):
                kept.append((p, q))
        for p, q in kept:
            piece = dict(s, start=p, end=q, protected_cut=True)
            piece.pop("token", None)                         # boundaries changed: a fresh token is minted for what is left
            if len(kept) > 1:
                piece.pop("entity", None); piece.pop("joined_value", None)       # two separate values now, not pieces of one number
            out.append(piece)
    return out


def _core(word):
    return _EDGE.sub("", word).casefold()


def _drop_count(words, label, from_end):
    """How many words to cut from one edge of the span. `words` = [(raw, start, end)] in reading order."""
    seq = words[::-1] if from_end else words
    run = []                                                 # the stop words from the edge inwards
    for raw, _, _ in seq[:-1]:                               # never the last remaining word: a span is not trimmed to nothing
        c = _core(raw)
        if c in HARD:
            run.append((c, raw))
        elif c in SOFT and not (label in NAMES and raw.rstrip(",;:!?").endswith(".")):      # 'I.' in a name is an initial, not the pronoun
            run.append((c, raw))
        else:
            break
    if not run:
        return 0
    if label in NUMERIC or label in NAMES:
        return len(run)                                      # a stop word is never a digit / digit word / part of a name
    last_hard = max((i for i, (c, _) in enumerate(run) if c in HARD), default=-1)
    if label in ADDRESS:                                     # 'Sector I', 'Phase I': 'I' stays; cut only the hard words on the outside
        n = 0
        for c, _ in run:
            if c not in HARD:
                break
            n += 1
        return n
    return last_hard + 1                                     # code class: up to and including the innermost hard word (a soft word beyond it may be a spelled letter: kept)


def trim_stopwords(text, spans):
    """Cut common words off the edges of spans (see the module note). Returns new span dicts for the ones that changed (marked trimmed=N) and the same objects for the rest.
    The cut words are simply not in any span any more, so they stay in the text next to the token ('<PHONE_1> and I will pay'): nothing needs to be put back."""
    out = []
    for s in spans:
        seg = text[s["start"]:s["end"]]
        words = [(m.group(), s["start"] + m.start(), s["start"] + m.end()) for m in _WORD.finditer(seg)]
        if len(words) < 2:
            out.append(s); continue
        lead, trail = _drop_count(words, s["label"], False), _drop_count(words, s["label"], True)
        if lead + trail >= len(words) or not (lead or trail):
            out.append(s); continue                          # nothing to cut, or the span is stop words only: the detector says it is PII, we cannot tell: leave it (more masking, never less)
        start = words[lead][1]
        end = words[len(words) - 1 - trail][2]
        if trail:                                            # '12345, and I': the comma belongs to the sentence, not to the number
            while end > start + 1 and text[end - 1] in ",;:.!?":
                end -= 1
        if end <= start or not re.search(r"\w", text[start:end]):
            out.append(s); continue
        new = dict(s, start=start, end=end, trimmed=lead + trail)
        new.pop("token", None)
        out.append(new)
    return out
