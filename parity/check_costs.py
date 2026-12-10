#!/usr/bin/env python3
"""Checks every cost a version 3 descriptor or vector states against the node's
own Simplicity library.

    python3 parity/check_costs.py --node <Sequentia>/src/simplicity

It builds parity/cost_bound.c against the node's src/simplicity, and runs it on
every Simplicity program of templates/*/descriptor.v3.json and of
docs/descriptor-vectors/: the committed programs (max_cost_wu), and the
spends' pruned programs with their witness data (the cost of a spend).

A committed program's max_cost_wu is the bound of its cost program: every
case with exactly one arm that cannot succeed has that arm hidden (a fail
cannot succeed, nor can a hidden node, which only ever stands for a fail's
root, a case both of whose arms cannot, or any other combinator with a child
that cannot). The library's decoder refuses a fail node, and accepts the cost
program, which holds none: the script builds it (mirrors/python), encodes it in
canonical order with the committed program's sharing, and requires the
library's root and bound to equal the readers'.
"""
import argparse
import base64
import glob
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "mirrors", "python"))
import sequentia_simplicity as S  # noqa: E402

LIB = ["bitstream.c", "dag.c", "deserialize.c", "eval.c", "frame.c", "jets-secp256k1.c", "jets.c",
       "rsort.c", "sha256.c", "type.c", "typeInference.c", "elements/cmr.c", "elements/env.c",
       "elements/exec.c", "elements/elementsJets.c", "elements/ops.c", "elements/primitive.c",
       "elements/txEnv.c"]


class Writer:
    def __init__(self):
        self.bits = []

    def put(self, value, n):
        self.bits.extend((value >> (n - 1 - i)) & 1 for i in range(n))

    def natural(self, x):
        """The inverse of the library's decodeUptoMaxInt."""
        if x == 1:
            self.put(0, 1)
            return
        m = x.bit_length() - 1
        self.put(1, 1)
        self._upto65535(m)
        self.put(x - (1 << m), m)

    def _prefixed(self, y, inner):
        k = y.bit_length() - 1
        if k == 0:
            self.put(0, 1)
        else:
            self.put(1, 1)
            inner(k)
            self.put(y - (1 << k), k)

    def _upto65535(self, y):
        self._prefixed(y, self._upto15)

    def _upto15(self, z):
        self._prefixed(z, self._upto3)

    def _upto3(self, q):
        if q == 1:
            self.put(0, 1)
        else:
            self.put(0b10, 2)
            self.put(q - 2, 1)

    def bytes(self):
        b = self.bits + [0] * (-len(self.bits) % 8)
        return bytes(int("".join(map(str, b[i:i + 8])), 2) for i in range(0, len(b), 8))


JET_CODES = {}


def jet_code(cmr):
    if not JET_CODES:
        for j in json.load(open(S.JETS_FILE))["jets"]:
            JET_CODES[bytes.fromhex(j["cmr"])] = j["code"]
    return JET_CODES[cmr]


def encode(nodes, fail_as_hidden):
    w = Writer()
    w.natural(len(nodes))
    codes = {"comp": (0, 0), "case": (0, 1), "pair": (0, 2), "injl": (1, 0), "injr": (1, 1),
             "take": (1, 2), "drop": (1, 3)}
    for i, n in enumerate(nodes):
        if n.tag == "jet":
            w.put(0b11, 2)
            code = jet_code(n.jet["cmr"])
            w.put(code[0], 1)
            for c in code[1:]:
                w.natural(c)
        elif n.tag == "word":
            size, value = n.word
            w.put(0b10, 2)
            w.natural(size.bit_length())
            w.put(value, size)
        elif n.tag == "iden":
            w.put(0b01000, 5)
        elif n.tag == "unit":
            w.put(0b01001, 5)
        elif n.tag == "witness":
            w.put(0b0111, 4)
        elif n.tag == "hidden" or n.tag == "fail" and fail_as_hidden:
            w.put(0b0110, 4)
            for b in n.cmr:
                w.put(b, 8)
        elif n.tag == "fail":
            w.put(0b01010, 5)
            for b in n.entropy:
                w.put(b, 8)
        else:
            code, sub = codes[n.tag]
            w.put(0, 1)
            w.put(code, 2)
            w.put(sub, 2)
            for c in n.children:
                w.natural(i - c)
    return w.bytes()


def value_bits(nodes):
    out = []
    for n in nodes:
        if n.tag == "witness":
            out.extend(n.value)
    out += [0] * (-len(out) % 8)
    return bytes(int("".join(map(str, out[i:i + 8])), 2) for i in range(0, len(out), 8))


def programs():
    """(where, program bytes, witness bytes or None, cmr, cost_milli or None, max_cost_wu or None)"""
    out = []

    def leaves(n):
        if "branch" in n:
            for c in n["branch"]:
                yield from leaves(c)
        else:
            yield n
    for path in sorted(glob.glob(os.path.join(ROOT, "templates", "*", "descriptor.v3.json"))):
        d = json.load(open(path))
        for l in leaves(d["template"]["tree"]):
            if "simplicity" in l:
                s = l["simplicity"]
                out.append((os.path.relpath(path, ROOT) + ":" + l["leaf"], base64.b64decode(s["program"]),
                            None, s["cmr"], None, s["max_cost_wu"]))
    vec = os.path.join(ROOT, "docs", "descriptor-vectors")
    for p in json.load(open(os.path.join(vec, "programs.json")))["programs"]:
        if "refused" in p:
            continue  # the readers' refusals; nothing to cost
        out.append(("programs.json:" + p["name"], base64.b64decode(p["program"]), None, p["cmr"],
                    p["cost_milli"], p["max_cost_wu"]))
    for c in json.load(open(os.path.join(vec, "stacks.json")))["cases"]:
        st = [bytes.fromhex(x) for x in c["stack"]]
        out.append(("stacks.json:" + c["name"], st[1], st[0], st[2].hex(), c["cost_milli"], None))
    hostile = json.load(open(os.path.join(vec, "hostile.json")))
    for p in hostile["programs"]:
        a = p["answer"]
        if "refused" in a:
            continue  # refused before any cost is computed
        out.append(("hostile.json:" + p["name"], base64.b64decode(p["program"]), None, a["cmr"],
                    a["cost_milli"], -(-a["cost_milli"] // 1000)))
    for c in hostile["pruned"]:
        if "refused" not in c["answer"]:
            out.append(("hostile.json:" + c["name"], base64.b64decode(c["program"]), bytes.fromhex(c["witness"]),
                        None, c["answer"]["cost_milli"], None))
    for c in hostile["spends"]:
        st = [bytes.fromhex(x) for x in c["stack"]]
        try:
            S.decode(st[1], st[0])
        except S.DecodeError:
            continue  # refused by a stated limit before any cost
        out.append(("hostile.json:" + c["name"], st[1], st[0], None, None, None))
    for name in ("walk.json", "continues.json"):
        for c in json.load(open(os.path.join(vec, name)))["cases"]:
            st = [bytes.fromhex(x) for x in c["stack"]]
            try:
                S.decode(st[1], st[0])
            except S.DecodeError:
                continue  # the vectors' own undecodable spends
            out.append((name + ":" + c["name"], st[1], st[0], None, None, None))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", required=True, help="the node's src/simplicity directory")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="cost_bound.")
    exe = os.path.join(tmp, "cost_bound")
    try:
        subprocess.run(["cc", "-O1", "-std=c11", "-I", a.node, "-I", os.path.join(a.node, "include"),
                        "-o", exe, os.path.join(HERE, "cost_bound.c")]
                       + [os.path.join(a.node, f) for f in LIB], check=True)
        failed = 0
        for where, program, witness, cmr, cost, max_wu in programs():
            nodes = S.decode(program, witness)
            if witness is None:
                # A committed program: its bound is its cost program's.
                cp = S.cost_program(nodes)
                given = encode(cp, False)
                ours = S.cost_milli(cp)
                hidden = sum(n.tag == "hidden" for n in cp)
            else:
                given, ours, hidden = program, S.cost_milli(nodes), 0
            given_hex = given.hex() + ("" if witness is None else " w" + witness.hex())
            r = subprocess.run([exe], input=given_hex, capture_output=True, text=True).stdout.split()
            if r[0] != "cmr":
                print("FAIL %s: the library refuses it: %s" % (where, " ".join(r)))
                failed += 1
                continue
            lib_cmr, lib_cost = r[1], int(r[3])
            ok = lib_cost == ours and (cmr is None or lib_cmr == cmr) and lib_cmr == S.root(nodes)
            ok = ok and (cost is None or cost == lib_cost) and (max_wu is None or max_wu == -(-lib_cost // 1000))
            print("%s %s: library cost %d milli%s%s" % ("ok  " if ok else "FAIL", where, lib_cost,
                                                     ", the cost program with %d hidden nodes" % hidden if hidden else "",
                                                     "" if max_wu is None else ", max_cost_wu %d" % max_wu))
            failed += not ok
        print("%d programs, %d differ" % (len(programs()), failed))
        return 1 if failed else 0
    finally:
        for f in os.listdir(tmp):
            os.unlink(os.path.join(tmp, f))
        os.rmdir(tmp)


if __name__ == "__main__":
    sys.exit(main())
