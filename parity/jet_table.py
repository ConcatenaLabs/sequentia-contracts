#!/usr/bin/env python3
"""Extracts the Elements jet table from the node's Simplicity library.

The mirrors decode Simplicity programs with no Simplicity library, so they need
the library's own table of jets: each jet's code in a program's encoding, its
commitment root, its source and target types, and its cost. This script reads
them from the node's C sources and writes mirrors/fixtures/elements-jets.json:

    python3 parity/jet_table.py --node <Sequentia>/src/simplicity          # write
    python3 parity/jet_table.py --node <Sequentia>/src/simplicity --check  # compare

With --check it writes nothing and fails when the file differs from what the
node's sources give, which is how CI keeps the mirrors on the node's library.

The file:
  "types": {"<name>": ["1"] | ["+", a, b] | ["*", a, b]}, the library's type
           names (a and b are type names);
  "jets":  [{"name", "code", "cmr", "source", "target", "cost"}], with "code"
           the jet's encoding after its "11" prefix: the bit 0 (core) or 1
           (Elements), then the naturals of each nested choice, and "cost" in
           milli weight units.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "mirrors", "fixtures", "elements-jets.json")


def decode_tree(path, prefix_bit):
    """The jet codes of a decodeXJets.inc: nested switches on naturals."""
    codes = {}
    stack = []  # (indent, natural)
    for line in open(path):
        m = re.match(r"^(\s*)case (\d+):(.*)$", line)
        if not m:
            continue
        indent, n, rest = len(m.group(1)), int(m.group(2)), m.group(3)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        r = re.search(r"\*result = (\w+);", rest)
        if r:
            codes[r.group(1)] = [prefix_bit] + [s[1] for s in stack] + [n]
        else:
            stack.append((indent, n))
    return codes


def jet_nodes(path):
    text = open(path).read()
    out = {}
    for m in re.finditer(
            r"\[(\w+)\] =\s*\{ \.tag = JET\s*, \.jet = \w+\s*, \.cmr = \{\{([^}]*)\}\}\s*"
            r", \.sourceIx = (\w+)\s*, \.targetIx = (\w+)\s*, \.cost = (\d+)", text):
        words = [w.strip().rstrip("u") for w in m.group(2).split(",")]
        cmr = "".join("%08x" % int(w, 16) for w in words)
        out[m.group(1)] = {"cmr": cmr, "source": m.group(3), "target": m.group(4),
                           "cost": int(m.group(5))}
    return out


def type_names(path):
    types = {}
    for line in open(path):
        m = re.match(r"\s*\(\*bound_var\)\[(\w+)\] = .*\.kind = (\w+)(.*)$", line)
        if not m:
            continue
        name, kind, rest = m.groups()
        if kind == "ONE":
            types[name] = ["1"]
        else:
            args = re.findall(r"&\(\*bound_var\)\[(\w+)\]", rest)
            types[name] = ["+" if kind == "SUM" else "*"] + args
    return types


def build(node):
    core = decode_tree(os.path.join(node, "decodeCoreJets.inc"), 0)
    elements = decode_tree(os.path.join(node, "elements", "decodeElementsJets.inc"), 1)
    nodes = jet_nodes(os.path.join(node, "elements", "primitiveJetNode.inc"))
    types = type_names(os.path.join(node, "elements", "primitiveInitTy.inc"))
    jets = []
    for name, code in sorted({**core, **elements}.items(), key=lambda kv: kv[1]):
        n = nodes[name]
        jets.append({"name": name.lower(), "code": code, "cmr": n["cmr"], "source": n["source"],
                     "target": n["target"], "cost": n["cost"]})
    if len(jets) != len(nodes):
        raise SystemExit("%d jets decode, %d have nodes" % (len(jets), len(nodes)))
    return {"about": "The Elements jets of the node's Simplicity library, extracted by "
                     "parity/jet_table.py. Do not edit.",
            "types": types, "jets": jets}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", required=True, help="the node's src/simplicity directory")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    text = json.dumps(build(a.node), indent=1, sort_keys=True) + "\n"
    if a.check:
        if open(OUT).read() != text:
            print("mirrors/fixtures/elements-jets.json differs from the node's library; "
                  "run parity/jet_table.py --node <dir>")
            return 1
        print("elements-jets.json matches the node's library")
        return 0
    open(OUT, "w").write(text)
    print("wrote %s: %d jets" % (OUT, len(json.loads(text)["jets"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
