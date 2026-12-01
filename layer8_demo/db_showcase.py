"""Read-only view of everything the layers keep in PostgreSQL, for the console's "Database" screen.

  /api/db/overview               groups (this server's schemas, and the corpus run if its schemas are in the same database), every table / view with its row count and description
  /api/db/summary?group=         headline numbers of a group (encrypted values, masked messages, lineage refs, audit records ...)
  /api/db/table?...              the rows of ONE table (paged). Encrypted / binary columns are shown as a length and a hex prefix, never as bytes; long text is cut
  /api/db/borrowers?group=       borrowers (from Layer 5 lineage)
  /api/db/borrower?group=&id=    one borrower: tokens per PII type, key status, and how many stored copies each masked store holds
  /api/db/calls?group=           finished call records (the 'calls' store)
  /api/db/compare?group=&conv=   a synthetic corpus conversation as given (the 'before' copy) next to its masked messages (needs the corpus run's raw schema)

Safety: only tables of the group schemas are readable (an allowlist built from the database catalogue, never from the request); identifiers are quoted; row data needs an auditor /
privacy-officer / DPO role (the overview is open to every role: names and counts only); nothing here writes. When the server is not in PostgreSQL mode every endpoint says so."""
import json
import os
from urllib.parse import parse_qsl, urlsplit

import psycopg
import psycopg.sql as sql
from fastapi import HTTPException

from shared.compliance_db.schema import VAULT_COMMENTS

RUNS = (("corpus", "Corpus run (synthetic)", "corpus"), ("final", "Final split (held-out, synthetic)", "corpus_final"))      # (group key, title, schema prefix)
MAX_CELL = 200


def cell(v):
    """One database value as something safe to show: bytes -> length + hex prefix (an encrypted value is never returned whole), long text cut, arrays summarised."""
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return f"‹{len(b)} B› {b[:8].hex()}…"
    if isinstance(v, (list, tuple)):
        head = [cell(x) for x in v[:6]]
        return head + ([f"… +{len(v) - 6} more"] if len(v) > 6 else [])
    s = json.dumps(v, ensure_ascii=False) if isinstance(v, dict) else str(v)
    return s if len(s) <= MAX_CELL else s[:MAX_CELL - 1] + f"… (+{len(s) - MAX_CELL + 1})"


def _vault_schema():
    for k, v in parse_qsl(urlsplit(os.environ.get("VAULT_DB_URL", "")).query):
        if k == "schema":
            return v
    return "vault"


def register(app, get_ws, require, audit_read):
    """Adds the endpoints to the demo app. get_ws() -> the running Workspace; require(*roles) is the server's own role check."""

    def pg():
        ws = get_ws()
        if ws is None or getattr(ws, "pg", None) is None:
            raise HTTPException(409, "The server is not in PostgreSQL mode. Start it with ./run_demo.sh --postgres (or set COMPLIANCE_DB_URL).")
        return ws.pg.cfg

    def connect(cfg):
        return psycopg.connect(cfg.dsn, autocommit=True, connect_timeout=5)

    def groups(cfg, con):
        exists = {r[0] for r in con.execute("SELECT schema_name FROM information_schema.schemata").fetchall()}
        vault = _vault_schema()
        gs = [{"key": "demo", "title": "This server", "vault": vault if vault in exists else None, "compliance": cfg.comp_schema, "masked": cfg.logs_schema, "raw": None}]
        for key, title, pre in RUNS:                                                       # the corpus runs, if their schemas are in the same database
            if {f"{pre}_vault", f"{pre}_masked", f"{pre}_compliance"} <= exists and cfg.comp_schema != f"{pre}_compliance":
                gs.append({"key": key, "title": title, "vault": f"{pre}_vault", "compliance": f"{pre}_compliance", "masked": f"{pre}_masked", "raw": f"{pre}_raw" if f"{pre}_raw" in exists else None})
        return gs

    def pick(gs, key):
        g = next((x for x in gs if x["key"] == (key or "demo")), None)
        if g is None:
            raise HTTPException(404, "unknown group")
        return g

    def schemas_of(g):
        return ([("vault", g["vault"])] if g.get("vault") else []) + [("compliance", g["compliance"]), ("masked", g["masked"])] + ([("raw", g["raw"])] if g.get("raw") else [])

    def tables_of(con, g):
        """{schema: {table: {'kind': 'table'|'view', 'comment': str}}} read from the catalogue: this IS the allowlist."""
        out = {}
        for _role, s in schemas_of(g):
            rows = con.execute("""SELECT c.relname, c.relkind, coalesce(obj_description(c.oid, 'pg_class'), ''), c.reltuples::bigint
                                  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = %s AND c.relkind IN ('r', 'v') ORDER BY c.relname""", (s,)).fetchall()
            out[s] = {r[0]: {"kind": "view" if r[1] == "v" else "table", "comment": r[2] or (VAULT_COMMENTS.get(r[0], "") if s == g.get("vault") else ""), "est": r[3]} for r in rows}
        return out

    def count(con, s, t, est):
        if est is not None and est > 500_000:
            return est, True
        return con.execute(sql.SQL("SELECT count(*) FROM {}.{}").format(sql.Identifier(s), sql.Identifier(t))).fetchone()[0], False

    # ---------------------------------------------------------------- overview (open to every role: names and counts only)
    @app.get("/api/db/overview")
    def db_overview():
        try:
            cfg = pg()
        except HTTPException as e:
            return {"enabled": False, "message": e.detail}
        with connect(cfg) as con:
            out = []
            for g in groups(cfg, con):
                sch = []
                for role, s in schemas_of(g):
                    tabs = []
                    for t, m in tables_of(con, g)[s].items():
                        n, approx = count(con, s, t, m["est"]) if m["kind"] == "table" else (None, False)          # a view is not counted: that would run it over the whole database
                        tabs.append({"name": t, "kind": m["kind"], "rows": n, "approx": approx, "comment": m["comment"]})
                    sch.append({"role": role, "schema": s, "tables": tabs})
                out.append({"key": g["key"], "title": g["title"], "schemas": sch, "has_raw": bool(g.get("raw"))})
            return {"enabled": True, "database": cfg.dsn.split("@")[-1].split("?")[0].strip("/") or "postgres", "groups": out}

    def q1(con, s, query, *a):
        return con.execute(query, a).fetchone()

    @app.get("/api/db/summary")
    def db_summary(group: str = "demo"):
        require(*audit_read)
        cfg = pg()
        with connect(cfg) as con:
            g = pick(groups(cfg, con), group); C, M = sql.Identifier(g["compliance"]), sql.Identifier(g["masked"]); V = sql.Identifier(g["vault"]) if g.get("vault") else None
            cat = tables_of(con, g)
            n = lambda s, t, where="": con.execute(sql.SQL("SELECT count(*) FROM {}.{} ").format(s, sql.Identifier(t)) + sql.SQL(where)).fetchone()[0]
            nm = lambda t: n(M, t) if t in cat[g["masked"]] else 0              # a schema created by an older version may not have every store table yet
            head = con.execute(sql.SQL("SELECT hash FROM {}.l7_audit_log ORDER BY seq DESC LIMIT 1").format(C)).fetchone()
            types = con.execute(sql.SQL("SELECT pii_type, count(*) FROM {}.token_mappings WHERE status = 'ACTIVE' GROUP BY 1 ORDER BY 2 DESC LIMIT 8").format(V)).fetchall() if V else []
            keys = con.execute(sql.SQL("SELECT key_status, count(*) FROM {}.borrower_keys GROUP BY 1 ORDER BY 1").format(V)).fetchall() if V else []
            return {"group": g["key"], "vault_in_postgres": V is not None, "encrypted_values": n(V, "vault_records") if V else 0, "tokens": n(V, "token_mappings") if V else 0, "borrower_keys": {k: c for k, c in keys},
                    "masked": {t: nm(t) for t in ("logs", "vectors", "eval_sets", "calls")}, "borrowers": n(C, "l5_borrowers"), "lineage_refs": n(C, "l5_refs"),
                    "audit_records": n(C, "l7_audit_log"), "audit_head": head[0][:16] if head else None, "consents": n(C, "l4_consents") if "l4_consents" in cat[g["compliance"]] else 0, "tokens_by_type": [{"type": t, "n": c} for t, c in types]}

    # ---------------------------------------------------------------- rows of one table
    @app.get("/api/db/table")
    def db_table(schema: str, table: str, group: str = "demo", offset: int = 0, limit: int = 25):
        require(*audit_read)
        cfg = pg()
        limit, offset = max(1, min(int(limit), 100)), max(0, int(offset))
        with connect(cfg) as con:
            g = pick(groups(cfg, con), group)
            meta = tables_of(con, g).get(schema, {}).get(table)
            if meta is None:
                raise HTTPException(404, "not a table of this group")                                   # the allowlist: nothing outside the group's schemas is readable
            is_view = meta["kind"] == "view"
            ident = sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier(table))
            cur = con.execute(sql.SQL("SELECT * FROM {}" + ("" if is_view else " ORDER BY 1") + " LIMIT %s OFFSET %s").format(ident), (limit, offset))      # no sort / no count for a view
            cols = [d.name for d in cur.description]
            types = {r[0]: r[1] for r in con.execute("SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = %s AND table_name = %s", (schema, table)).fetchall()}
            rows = [[cell(v) for v in r] for r in cur.fetchall()]
            total, approx = (None, False) if is_view else count(con, schema, table, meta["est"])
            return {"schema": schema, "table": table, "columns": [{"name": c, "type": types.get(c, "")} for c in cols], "rows": rows, "total": total, "approx": approx, "offset": offset, "limit": limit}

    # ---------------------------------------------------------------- borrowers
    @app.get("/api/db/borrowers")
    def db_borrowers(group: str = "demo", q: str = "", limit: int = 100):
        require(*audit_read)
        cfg = pg()
        with connect(cfg) as con:
            g = pick(groups(cfg, con), group); C = sql.Identifier(g["compliance"])
            rows = con.execute(sql.SQL("""SELECT b.borrower_id, count(c.conversation_id) FROM {}.l5_borrowers b LEFT JOIN {}.l5_conversations c ON c.borrower_id = b.borrower_id
                                           WHERE b.borrower_id ILIKE %s GROUP BY 1 ORDER BY 1 LIMIT %s""").format(C, C), (f"%{q}%", max(1, min(int(limit), 500)))).fetchall()
            return {"group": g["key"], "borrowers": [{"id": r[0], "conversations": r[1]} for r in rows]}

    @app.get("/api/db/borrower")
    def db_borrower(id: str, group: str = "demo"):
        require(*audit_read)
        cfg = pg()
        with connect(cfg) as con:
            g = pick(groups(cfg, con), group); C, M = sql.Identifier(g["compliance"]), sql.Identifier(g["masked"]); V = sql.Identifier(g["vault"]) if g.get("vault") else None
            if con.execute(sql.SQL("SELECT 1 FROM {}.l5_borrowers WHERE borrower_id = %s").format(C), (id,)).fetchone() is None and \
               (V is None or con.execute(sql.SQL("SELECT 1 FROM {}.borrower_state WHERE borrower_id = %s").format(V), (id,)).fetchone() is None):
                raise HTTPException(404, "no such borrower (it may have been erased)")
            convs = [r[0] for r in con.execute(sql.SQL("SELECT conversation_id FROM {}.l5_conversations WHERE borrower_id = %s ORDER BY 1").format(C), (id,)).fetchall()]
            toks = con.execute(sql.SQL("SELECT pii_type, conversation_id, token, status FROM {}.token_mappings WHERE borrower_id = %s ORDER BY pii_type, conversation_id, seq").format(V), (id,)).fetchall() if V else []
            by = {}
            for t, cv, tok, st in toks:
                by.setdefault(t, []).append({"conversation": cv, "token": tok, "status": st})
            key = con.execute(sql.SQL("SELECT key_status, kek_version, dek_version, usage_count, created_at, destroyed_at, destroy_reason FROM {}.borrower_keys WHERE borrower_id = %s ORDER BY created_at DESC LIMIT 1").format(V), (id,)).fetchone() if V else None
            state = con.execute(sql.SQL("SELECT state FROM {}.borrower_state WHERE borrower_id = %s").format(V), (id,)).fetchone() if V else None
            copies = {}
            have = tables_of(con, g)[g["masked"]]
            for t in ("logs", "vectors", "eval_sets", "calls"):
                if t not in have:
                    continue
                copies[t] = con.execute(sql.SQL("SELECT count(*) FROM {}.{} s JOIN {}.l5_conversations c ON c.conversation_id = s.conversation_id WHERE c.borrower_id = %s").format(M, sql.Identifier(t), C), (id,)).fetchone()[0]
            refs = con.execute(sql.SQL("SELECT kind, count(*) FROM {}.l5_refs WHERE borrower_id = %s GROUP BY 1 ORDER BY 1").format(C), (id,)).fetchall()
            vals = con.execute(sql.SQL("SELECT count(*) FROM {}.vault_records WHERE borrower_id = %s").format(V), (id,)).fetchone()[0] if V else 0
            return {"borrower_id": id, "state": state[0] if state else None, "conversations": convs, "tokens": by, "encrypted_values": vals, "stored_copies": copies, "lineage_refs": {k: n for k, n in refs},
                    "key": ({"status": key[0], "kek_version": key[1], "dek_version": key[2], "uses": key[3], "created": key[4], "destroyed": key[5], "reason": key[6]} if key else None)}

    # ---------------------------------------------------------------- finished calls
    @app.get("/api/db/calls")
    def db_calls(group: str = "demo", limit: int = 50):
        require(*audit_read)
        cfg = pg()
        with connect(cfg) as con:
            g = pick(groups(cfg, con), group)
            if "calls" not in tables_of(con, g)[g["masked"]]:
                return {"group": g["key"], "total": 0, "by_disposition": {}, "calls": []}
            rows = con.execute(sql.SQL("SELECT log_id, conversation_id, text, extra FROM {}.calls ORDER BY seq DESC LIMIT %s").format(sql.Identifier(g["masked"])), (max(1, min(int(limit), 200)),)).fetchall()
            out = []
            for cid, conv, text, extra in rows:
                try:
                    d = json.loads(text) if text and text.strip().startswith("{") else {}
                except ValueError:
                    d = {}
                e = extra if isinstance(extra, dict) else {}
                out.append({"call": cid, "conversation": conv, "disposition": d.get("disposition"), "will_pay": d.get("will_pay"), "promised_amount": d.get("promised_amount"), "promised_date": d.get("promised_date"),
                            "reason": d.get("reason"), "status": e.get("status"), "channel": e.get("channel"), "language": e.get("language"), "turns": e.get("turns"), "ended": e.get("ended"),
                            "end_reason": e.get("end_reason"), "error": e.get("disposition_error") or (text if text and not d else None)})
            total = con.execute(sql.SQL("SELECT count(*) FROM {}.calls").format(sql.Identifier(g["masked"]))).fetchone()[0]
            counts = {}
            try:
                for (d,) in con.execute(sql.SQL("SELECT coalesce(text::jsonb->>'disposition', 'none') FROM {}.calls WHERE text LIKE '{{%%'").format(sql.Identifier(g["masked"]))).fetchall():
                    counts[d] = counts.get(d, 0) + 1
            except psycopg.Error:
                counts = {}
            return {"group": g["key"], "total": total, "by_disposition": counts, "calls": out}

    # ---------------------------------------------------------------- raw (synthetic, 'before') next to masked
    @app.get("/api/db/compare")
    def db_compare(group: str = "corpus", conv: str = ""):
        require(*audit_read)
        cfg = pg()
        with connect(cfg) as con:
            g = pick(groups(cfg, con), group)
            if not g.get("raw"):
                raise HTTPException(404, "this group has no raw (synthetic input) schema")
            R, C, M = (sql.Identifier(g[k]) for k in ("raw", "compliance", "masked")); V = sql.Identifier(g["vault"]) if g.get("vault") else None
            if not conv or conv == "random":
                r = con.execute(sql.SQL("SELECT conv_id FROM {}.conversations ORDER BY random() LIMIT 1").format(M)).fetchone()
                if r is None:
                    raise HTTPException(404, "no processed conversation yet")
                conv = r[0]
            raw = con.execute(sql.SQL("SELECT id, lang, scenario, channel, text, split FROM {}.conversations WHERE id = %s").format(R), (conv,)).fetchone()
            if raw is None:
                raise HTTPException(404, "no such conversation in the raw copy")
            turns = con.execute(sql.SQL("SELECT log_id, text, reply_masked FROM {}.logs WHERE conversation_id = %s ORDER BY seq").format(M), (conv,)).fetchall()
            toks = con.execute(sql.SQL("SELECT token, pii_type FROM {}.token_mappings WHERE conversation_id = %s ORDER BY pii_type, seq").format(V), (conv,)).fetchall() if V else []
            b = con.execute(sql.SQL("SELECT borrower_id FROM {}.l5_conversations WHERE conversation_id = %s").format(C), (conv,)).fetchone()
            return {"conversation": raw[0], "lang": raw[1], "scenario": raw[2], "channel": raw[3], "split": raw[5], "borrower_id": b[0] if b else None,
                    "raw_text": (raw[4] or "")[:4000], "masked_turns": [{"id": t[0], "text": t[1]} for t in turns], "tokens": [{"token": t, "type": ty} for t, ty in toks],
                    "note": "The raw side is the synthetic corpus row exactly as given (the 'before' copy). The masked side is what the pipeline stored. Real values exist only encrypted in the vault."}
