"""Layer 5 on PostgreSQL: the same registry logic (layer5_lineage.registry.LineageRegistry, unchanged), persisted in relational tables instead of a JSON file.

Memory is still the working copy (O(1) lookups for Layer 6); the database is the durable one:
  save()      writes ONLY what changed since the last save (upserts, one transaction) and deletes what forget_borrower() removed - cost grows with the change, not with the registry
  load_pg()   rebuilds the registry from the tables (reusing the parent's tested load() through a temporary ids-only file)
  rebuild()   rewrites every table from memory (repair; not needed in normal use)
Tokens / conversation links of a ref only ever GROW until the borrower is erased, so the running app needs INSERT and UPDATE but no DELETE; the erasure role deletes.
Holds ids, keyed hashes and vault placeholders only - never a raw personal value."""
import json
import os
import tempfile
import threading

from shared.compliance_db import Pg

from .registry import LineageRegistry


class PgLineageRegistry(LineageRegistry):
    def __init__(self, dsn, schema, key):
        super().__init__(key=key)
        self._s, self._pg = schema, Pg(dsn, autocommit=False)
        self._db_lock = threading.Lock()                       # one database transaction at a time on this connection
        self._dirty_b, self._dirty_c, self._dirty_r, self._dirty_e = set(), set(), set(), set()
        self._del_b, self._del_c, self._del_r = set(), set(), set()

    # ---- remember what changed since the last save
    def add_borrower(self, borrower_id, name=None):
        super().add_borrower(borrower_id, name)
        self._dirty_b.add(borrower_id)

    def add_conversation(self, borrower_id, conversation_id):
        super().add_conversation(borrower_id, conversation_id)
        self._dirty_b.add(borrower_id); self._dirty_c.add(conversation_id)

    def register(self, borrower_id, r, *a, **kw):
        super().register(borrower_id, r, *a, **kw)
        self._dirty_b.add(borrower_id); self._dirty_r.add(r)

    def link(self, parent, child, relation="derived_from"):
        super().link(parent, child, relation)
        self._dirty_e.add((parent, child))

    def forget_borrower(self, borrower_id):
        with self._lock:
            cand = set(self.borrower_refs.get(borrower_id, ()))
            for r in list(cand):
                cand |= self.descendants(r)
            convs = set(self.conversations.get(borrower_id, ()))
            super().forget_borrower(borrower_id)
            gone = {r for r in cand if r not in self.owner}
            self._del_r |= gone; self._del_c |= convs; self._del_b.add(borrower_id)
            self._dirty_r -= gone; self._dirty_c -= convs; self._dirty_b.discard(borrower_id)
            self._dirty_e = {e for e in self._dirty_e if e[0] not in gone and e[1] not in gone}

    # ---- persistence
    def save(self, path=None):
        """`path` is ignored (callers written for the file version pass one; a label is enough). One transaction."""
        with self._lock:
            b_rows = [(b, self.name_hash.get(b)) for b in self._dirty_b]
            c_rows = [(c, self.conv_owner[c]) for c in self._dirty_c if c in self.conv_owner]
            refs = [r for r in self._dirty_r if r in self.owner]
            r_rows = [(r, r.partition(":")[0], self.owner[r], self.ref_metadata.get(r, {}).get("purpose"), self.ref_metadata.get(r, {}).get("consent_id")) for r in refs]
            t_rows = [(r, t) for r in refs for t in self.ref_tokens.get(r, ())]
            rc_rows = [(r, c) for r in refs for c in self.ref_conv.get(r, ())]
            e_rows = [(p, c, self.relation.get((p, c))) for (p, c) in self._dirty_e if (p, c) in self.relation]
            del_r, del_c, del_b = list(self._del_r), list(self._del_c), list(self._del_b)
            snap = (self._dirty_b, self._dirty_c, self._dirty_r, self._dirty_e, self._del_b, self._del_c, self._del_r)
            self._dirty_b, self._dirty_c, self._dirty_r, self._dirty_e = set(), set(), set(), set()
            self._del_b, self._del_c, self._del_r = set(), set(), set()
        if not (b_rows or c_rows or r_rows or e_rows or del_r or del_c or del_b):
            return
        s = self._s
        try:
            with self._db_lock, self._pg.transaction():
                with self._pg.cursor() as cur:
                    if del_r:
                        cur.execute(f"DELETE FROM {s}.l5_edges WHERE parent = ANY(%s) OR child = ANY(%s)", (del_r, del_r))
                        cur.execute(f"DELETE FROM {s}.l5_refs WHERE ref = ANY(%s)", (del_r,))                  # tokens / conversation links go with it (ON DELETE CASCADE)
                    if del_c:
                        cur.execute(f"DELETE FROM {s}.l5_conversations WHERE conversation_id = ANY(%s)", (del_c,))
                    if del_b:                                                                                # everything the DATABASE holds for the borrower, not only what this process knew
                        mine = f"SELECT ref FROM {s}.l5_refs WHERE borrower_id = ANY(%s)"                    # (another process, e.g. the gateway, may have registered more since this one loaded)
                        cur.execute(f"DELETE FROM {s}.l5_edges WHERE parent IN ({mine}) OR child IN ({mine})", (del_b, del_b))
                        cur.execute(f"DELETE FROM {s}.l5_refs WHERE borrower_id = ANY(%s)", (del_b,))
                        cur.execute(f"DELETE FROM {s}.l5_conversations WHERE borrower_id = ANY(%s)", (del_b,))
                        cur.execute(f"DELETE FROM {s}.l5_borrowers WHERE borrower_id = ANY(%s)", (del_b,))
                    cur.executemany(f"INSERT INTO {s}.l5_borrowers VALUES (%s,%s) ON CONFLICT (borrower_id) DO UPDATE SET name_hash = EXCLUDED.name_hash", b_rows)
                    cur.executemany(f"INSERT INTO {s}.l5_conversations VALUES (%s,%s) ON CONFLICT (conversation_id) DO UPDATE SET borrower_id = EXCLUDED.borrower_id", c_rows)
                    cur.executemany(f"INSERT INTO {s}.l5_refs VALUES (%s,%s,%s,%s,%s) ON CONFLICT (ref) DO UPDATE SET kind = EXCLUDED.kind, borrower_id = EXCLUDED.borrower_id, "
                                    f"purpose = EXCLUDED.purpose, consent_id = EXCLUDED.consent_id", r_rows)
                    cur.executemany(f"INSERT INTO {s}.l5_ref_tokens VALUES (%s,%s) ON CONFLICT DO NOTHING", t_rows)
                    cur.executemany(f"INSERT INTO {s}.l5_ref_conversations VALUES (%s,%s) ON CONFLICT DO NOTHING", rc_rows)
                    cur.executemany(f"INSERT INTO {s}.l5_edges VALUES (%s,%s,%s) ON CONFLICT (parent, child) DO UPDATE SET relation = EXCLUDED.relation", e_rows)
        except Exception:
            with self._lock:                                         # nothing was written: keep the changes pending so the next save retries them
                self._dirty_b |= snap[0]; self._dirty_c |= snap[1]; self._dirty_r |= snap[2]; self._dirty_e |= snap[3]
                self._del_b |= snap[4]; self._del_c |= snap[5]; self._del_r |= snap[6]
            raise

    def rebuild(self):
        """Rewrite every table from memory in one transaction (repair)."""
        with self._lock:
            borrowers = sorted(set(self.conversations) | set(self.borrower_refs) | set(self.name_hash) | set(self.conv_owner.values()))
            b_rows = [(b, self.name_hash.get(b)) for b in borrowers]
            c_rows = list(self.conv_owner.items())
            r_rows = [(r, r.partition(":")[0], b, self.ref_metadata.get(r, {}).get("purpose"), self.ref_metadata.get(r, {}).get("consent_id")) for r, b in self.owner.items()]
            t_rows = [(r, t) for r, ts in self.ref_tokens.items() if r in self.owner for t in ts]
            rc_rows = [(r, c) for r, cs in self.ref_conv.items() if r in self.owner for c in cs]
            e_rows = [(p, c, rel) for (p, c), rel in self.relation.items()]
            self._dirty_b, self._dirty_c, self._dirty_r, self._dirty_e = set(), set(), set(), set()
            self._del_b, self._del_c, self._del_r = set(), set(), set()
        s = self._s
        with self._db_lock, self._pg.transaction():
            for t in ("l5_ref_tokens", "l5_ref_conversations", "l5_edges", "l5_refs", "l5_conversations", "l5_borrowers"):
                self._pg.execute(f"DELETE FROM {s}.{t}")
            with self._pg.cursor() as cur:
                cur.executemany(f"INSERT INTO {s}.l5_borrowers VALUES (%s,%s)", b_rows)
                cur.executemany(f"INSERT INTO {s}.l5_conversations VALUES (%s,%s)", c_rows)
                cur.executemany(f"INSERT INTO {s}.l5_refs VALUES (%s,%s,%s,%s,%s)", r_rows)
                cur.executemany(f"INSERT INTO {s}.l5_ref_tokens VALUES (%s,%s)", t_rows)
                cur.executemany(f"INSERT INTO {s}.l5_ref_conversations VALUES (%s,%s)", rc_rows)
                cur.executemany(f"INSERT INTO {s}.l5_edges VALUES (%s,%s,%s)", e_rows)

    @classmethod
    def load_pg(cls, dsn, schema, key):
        """Rebuild the in-memory registry from the tables (an empty database gives an empty registry)."""
        pg = Pg(dsn)
        q = lambda sql: pg.execute(sql).fetchall()
        d = {"version": 2, "conversations": {}, "owner": {}, "children": {}, "relation": [], "token_index": {}, "conv_index": {}, "name_hash": {}, "ref_metadata": {}}
        for b, nh in q(f"SELECT borrower_id, name_hash FROM {schema}.l5_borrowers"):
            d["conversations"].setdefault(b, [])
            if nh:
                d["name_hash"][b] = nh
        for c, b in q(f"SELECT conversation_id, borrower_id FROM {schema}.l5_conversations"):
            d["conversations"].setdefault(b, []).append(c)
        for r, b, pur, cons in q(f"SELECT ref, borrower_id, purpose, consent_id FROM {schema}.l5_refs"):
            d["owner"][r] = b
            if pur is not None or cons is not None:
                d["ref_metadata"][r] = {"purpose": pur, "consent_id": cons}
        for r, t in q(f"SELECT ref, token FROM {schema}.l5_ref_tokens"):
            d["token_index"].setdefault(t, []).append(r)
        for r, c in q(f"SELECT ref, conversation_id FROM {schema}.l5_ref_conversations"):
            d["conv_index"].setdefault(c, []).append(r)
        for p, c, rel in q(f"SELECT parent, child, relation FROM {schema}.l5_edges"):
            d["children"].setdefault(p, []).append(c)
            d["relation"].append([p, c, rel])
        pg.close()
        fd, tmp = tempfile.mkstemp(suffix=".json"); os.close(fd)
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(d, f)
            plain = LineageRegistry.load(tmp, key=key)
        finally:
            os.remove(tmp)
        reg = cls(dsn, schema, key)
        reg.__dict__.update({k: v for k, v in plain.__dict__.items() if k not in ("key", "using_dev_key", "_lock")})
        return reg
