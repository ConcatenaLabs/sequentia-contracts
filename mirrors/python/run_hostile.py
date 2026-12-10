"""Answers one case of the hostile vectors (docs/descriptor-vectors/hostile.json)
on one line, as JSON, and on another the steps its reading took and the
deepest its gauges stood: `python3 run_hostile.py <kind> <index>`. The tests
run it in a child process under the file's time and memory limits."""
import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sequentia_address as sa  # noqa: E402
import sequentia_simplicity as ss  # noqa: E402

VECTORS = os.path.join(HERE, "..", "..", "docs", "descriptor-vectors", "hostile.json")
KINDS = ("types", "programs", "descriptors", "files", "spends", "pruned", "words")


def answer(kind, c):
    try:
        if kind == "types":
            return {"leaves": sa.leaf_count(sa.parse_type(c["type"]))}
        if kind == "programs":
            with ss.reading():
                nodes = ss.decode(base64.b64decode(c["program"]))
                return {"cmr": ss.root(nodes), "cost_milli": ss.cost_milli(ss.cost_program(nodes)),
                        "witness_nodes": [ss.structure_brief(n.target) for n in ss.witness_nodes(nodes)]}
        if kind == "descriptors":
            sa.check_descriptor(c["descriptor"])
            return {"read": True}
        if kind == "files":
            sa.loads(c["text"])
            return {"read": True}
        if kind == "spends":
            sa.check_descriptor(c["descriptor"])
            try:
                leaf, values = sa.walk_stack(c["descriptor"], {}, {}, [bytes.fromhex(x) for x in c["stack"]])
            except ValueError as e:
                return {"fails": str(e)}
            text = json.dumps(values, sort_keys=True, separators=(",", ":"))
            return {"leaf": leaf, "values_sha256": hashlib.sha256(text.encode()).hexdigest()}
        if kind == "pruned":
            return {"cost_milli": sa.pruned_cost(bytes.fromhex(c["witness"]), base64.b64decode(c["program"]))}
        if kind == "words":
            with ss.reading():
                w = ss.ty("+", ss.UNIT, ss.UNIT)
                for _ in range(c["log"]):
                    w = ss.ty("*", w, w)
                return {"brief": ss.structure_brief(w)}
    except (ValueError, ss.DecodeError) as e:
        return {"refused": str(e)}
    raise ValueError("no kind %s" % kind)


def expected(kind, c):
    """The answer the vector gives for a case."""
    if kind == "types":
        return {"refused": c["refused"]} if "refused" in c else {"leaves": c["leaves"]}
    if kind == "words":
        return {"brief": c["brief"]}
    return c["answer"]


def agrees(got, want):
    """A refusal holds the vector's phrase; anything else is equal field by field."""
    for k in ("refused", "fails"):
        if k in want:
            return k in got and want[k] in got[k]
    return all(got.get(k) == v for k, v in want.items())


if __name__ == "__main__":
    kind, i = sys.argv[1], int(sys.argv[2])
    a = answer(kind, json.load(open(VECTORS))[kind][i])
    print("HOSTILE-ANSWER " + json.dumps(a))
    print("HOSTILE-COUNTS %d %d %d" % (ss.MOST["steps"], ss.MOST["written"], ss.MOST["program"]))
