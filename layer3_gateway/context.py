"""One conversation's working memory FOR ONE REQUEST. The gateway process keeps none of it.

The gateway used to remember each conversation in its own dicts (raw turns, name parts, number pieces, replies) and mirror them into the vault. After an erasure the local copy lived on until
the borrower's next message or a 15-minute timer. Now the vault is the ONLY copy:

    request starts  -> load the encrypted context from the vault (full, every request)      -> Ctx lives in the request's state
    nodes           -> read and change this Ctx (detect: name memory; tokenise: number pieces; sanitise: the reply for retries)
    request ends    -> merge what THIS request changed onto the vault's latest version, save it (TTL = CONTEXT_TTL since the last write), drop the Ctx

so a Layer-6 erasure (which deletes the vault row) leaves nothing behind in any gateway process, at once, and N identical gateway processes can serve one conversation behind any
load balancer. What the context holds is exactly what the old snapshot held (same JSON, schema v=1), so nothing else in the vault had to change.

Merging (a second process may have written while this request ran, e.g. a client retrying while the first attempt waits for the LLM): history gets this request's new turns appended to the
latest history; the name parts / name tokens / number records this request ADDED or CHANGED overwrite the latest; its new reply is appended. Nothing that expired or was erased is brought
back: if the vault has no context any more, the merge starts from an empty one. Limit: two processes saving in the same few milliseconds can still lose one update (last writer wins; a
lost turn costs context for the next message, it can not leak raw text)."""
import copy
import json

HISTORY_TURNS = 6          # earlier raw turns kept so a number said in pieces can be joined and Layer 1 can read the question before an answer
CONTEXT_TTL = 300.0        # seconds: raw turns in the vault live at most this long after the conversation's LAST write (DPDP: no raw text kept longer than needed). The vault's own retention policy is a ceiling.
CONTEXT_REPLIES = 8        # replies per conversation kept for client retries (tokenised, sanitised text only)
CONTEXT_REPLY_MAX_CHARS = 4000
NAMES_MAX = 300            # name parts remembered per conversation (the newest). Without a bound a conversation that keeps meeting new names outgrows the vault's 64 KiB context limit, the save fails, and every later message that adds a name is blocked
ENTITIES_MAX = 64          # number records (a number said in pieces) kept per conversation; one older than the window is dead anyway (see to_state)


class Ctx:
    __slots__ = ("history", "n", "names", "name_tokens", "entities", "replies", "new_turns", "version", "_base")

    def __init__(self, state=None, version=None):
        st = state if isinstance(state, dict) and state.get("v") == 1 else {}
        self.history = [dict(t) for t in st.get("history", [])][-HISTORY_TURNS:]
        self.n = int(st.get("n", len(self.history)))
        self.names = dict(st.get("names", {}))                       # name part (casefold) -> spelling seen: Layer 1's NameMemory.parts
        self.name_tokens = dict(st.get("name_tokens", {}))           # name part (casefold) -> token of the full name
        self.entities = {ent: dict(rec) for ent, rec in st.get("entities", [])}      # number said in pieces: Layer-1 entity id -> {token, turn, joined, pieces}
        self.replies = [list(r) for r in st.get("replies", [])]      # [request_id, sha256(text), tokenised reply]
        self.new_turns = []                                          # raw turns THIS request adds (set at commit time)
        self.version = version                                       # the vault version this was loaded from (None = no context existed)
        self._base = copy.deepcopy(self.to_state())                  # what was loaded: the merge sends only the difference

    # ---- reading / writing the parts
    def find_reply(self, request_id, text_hash):
        for r in self.replies:
            if r[0] == request_id and r[1] == text_hash:
                return r[2]
        return None

    def add_reply(self, request_id, text_hash, reply):
        if len(reply) <= CONTEXT_REPLY_MAX_CHARS:
            self.replies = [r for r in self.replies if not (r[0] == request_id and r[1] == text_hash)] + [[request_id, text_hash, reply]]
            del self.replies[:-CONTEXT_REPLIES]

    def to_state(self):
        """The JSON-able snapshot (schema v=1). Placeholder objects that are not yet real tokens are never written."""
        live = [(k, rec) for k, rec in self.entities.items() if isinstance(rec.get("token"), str) and self.n - rec.get("turn", 0) <= HISTORY_TURNS]    # a record older than the window is ignored by the gateway (entity ids only mean something inside one window): not stored
        return {"v": 1, "n": self.n, "history": list(self.history)[-HISTORY_TURNS:], "names": dict(list(self.names.items())[-NAMES_MAX:]),
                "name_tokens": {k: v for k, v in list(self.name_tokens.items())[-NAMES_MAX:] if isinstance(v, str)},
                "entities": [[k, dict(rec)] for k, rec in live[-ENTITIES_MAX:]],
                "replies": [list(r) for r in self.replies][-CONTEXT_REPLIES:]}

    def base_state(self):
        return copy.deepcopy(self._base)

    # ---- the merge
    def apply_onto(self, fresh):
        """Put what THIS request changed onto `fresh` (the vault's latest version, as a Ctx) and return it."""
        base, mine = self._base, self.to_state()
        fresh.history = (fresh.history + [dict(t) for t in self.new_turns])[-HISTORY_TURNS:]
        fresh.n = fresh.n + len(self.new_turns)
        fresh.names.update({k: v for k, v in mine["names"].items() if base["names"].get(k) != v})
        fresh.name_tokens.update({k: v for k, v in mine["name_tokens"].items() if base["name_tokens"].get(k) != v})
        was = {k: rec for k, rec in base["entities"]}
        for k, rec in mine["entities"]:
            if was.get(k) != rec:
                fresh.entities[k] = dict(rec)
        have = {(r[0], r[1]) for r in fresh.replies}
        seen = {(r[0], r[1]) for r in base["replies"]}
        for r in mine["replies"]:
            if (r[0], r[1]) not in have and (r[0], r[1]) not in seen:
                fresh.replies.append(list(r))
        del fresh.replies[:-CONTEXT_REPLIES]
        return fresh


def fit(snap, limit):
    """The vault refuses a context over its size limit. Drop the OLDEST replies, then the oldest turns, then the oldest number records and name parts, until the snapshot fits. -> (snapshot, trimmed?)
    (Forgetting an old name part only means a later bare mention of it is left to the detector; refusing the save would block the conversation.)"""
    trimmed = False
    while len(json.dumps(snap, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > limit:
        if snap["replies"]:
            snap["replies"].pop(0)
        elif len(snap["history"]) > 1:
            snap["history"].pop(0)
        elif snap["entities"]:
            snap["entities"].pop(0)
        elif snap["names"] or snap["name_tokens"]:
            for k in list(snap["names"] or snap["name_tokens"])[: max(1, len(snap["names"] or snap["name_tokens"]) // 10)]:      # a tenth at a time: a huge snapshot is not re-encoded once per name
                snap["names"].pop(k, None); snap["name_tokens"].pop(k, None)
        else:
            break
        trimmed = True
    return snap, trimmed
