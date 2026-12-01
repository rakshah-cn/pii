"""Evidence tool: does a gateway object still hold something somebody said?

    from layer3_gateway.memcheck import find
    find(gateway, ["98450 12345", "Ramesh"])      ->  []   (nothing reachable from the gateway contains either string)   |   [("log[3]['text']", "Ramesh"), ...]

It walks everything reachable from the gateway's own attributes (dicts, lists, sets, tuples, deques, plain objects and their slots; strings and bytes are compared case-insensitively) and
reports WHERE a needle was found, never the surrounding text. The attributes that are not the gateway's own memory are skipped by default: the vault (a separate component: encrypted rows),
the detector / audit detector (models), the LLM callable, the consent and persistence adapters and the compiled graph. The Layer-1 model cache is checked separately by name in the tests.
This is a check of what the PROCESS OBJECT references, which is what an operator or auditor can inspect; it cannot see inside the interpreter's freed-but-not-overwritten memory.
Used by the tests and by anyone who wants to show an auditor that an erased borrower is gone from the gateway."""
import collections
import types

SKIP = frozenset({"vault", "detector", "audit_detector", "llm", "consent", "persistence", "graph", "_stripes", "_trim_lock"})
_ATOMS = (int, float, bool, complex, type(None), type, types.ModuleType, types.FunctionType, types.BuiltinFunctionType, types.MethodType)


def find(gateway, needles, skip=SKIP, max_nodes=500_000):
    """[(path, needle)] for every place under `gateway` (minus the `skip` attributes) where a needle occurs as a substring of a string or bytes value."""
    want = [n for n in needles if n]
    wb = [n.encode("utf-8", "replace").lower() for n in want]
    wc = [n.casefold() for n in want]
    hits, seen, nodes = [], set(), 0
    stack = [(v, k) for k, v in vars(gateway).items() if k not in skip]
    while stack:
        obj, path = stack.pop()
        if isinstance(obj, _ATOMS):
            continue
        if isinstance(obj, str):
            f = obj.casefold()
            hits += [(path, n) for n, c in zip(want, wc) if c in f]
            continue
        if isinstance(obj, (bytes, bytearray)):
            f = bytes(obj).lower()
            hits += [(path, n) for n, c in zip(want, wb) if c in f]
            continue
        if id(obj) in seen:
            continue
        seen.add(id(obj)); nodes += 1
        if nodes > max_nodes:
            raise RuntimeError("memcheck: object graph too large to walk")
        if isinstance(obj, dict):
            for k, v in list(obj.items()):
                stack.append((k, f"{path}{{key}}")); stack.append((v, f"{path}[{k!r}]" if isinstance(k, (str, int)) else f"{path}[...]"))
        elif isinstance(obj, (list, tuple, set, frozenset, collections.deque)):
            for i, v in enumerate(list(obj)):
                stack.append((v, f"{path}[{i}]"))
        else:
            for k, v in getattr(obj, "__dict__", {}).items():
                stack.append((v, f"{path}.{k}"))
            for cls in type(obj).__mro__:
                for k in getattr(cls, "__slots__", ()):
                    if hasattr(obj, k):
                        stack.append((getattr(obj, k), f"{path}.{k}"))
    return hits
