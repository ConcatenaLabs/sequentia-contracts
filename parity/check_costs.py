#!/usr/bin/env python3
"""Checks every cost a version 3 descriptor or vector states against the node's
own Simplicity library.

    python3 parity/check_costs.py --node <Sequentia>/src/simplicity --seqc target/debug/seqc

It builds parity/cost_bound.c against the node's src/simplicity, and runs it on
every Simplicity program of templates/*/descriptor.v3.json and of
docs/descriptor-vectors/: the committed programs (max_cost_wu), and the
spends' pruned programs with their witness data (the cost of a spend).

A committed program's max_cost_wu is the bound of its cost program: every
case with exactly one arm that cannot succeed has that arm hidden (a fail
cannot succeed, nor can a hidden node, which only ever stands for a fail's
root, a case both of whose arms cannot, or any other combinator with a child
that cannot). The library's decoder refuses a fail node, and accepts the cost
program, which holds none: the Rust reader builds it and encodes it
(`seqc descriptor costs`), and the library's root and bound must equal the
reader's.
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

LIB = ["bitstream.c", "dag.c", "deserialize.c", "eval.c", "frame.c", "jets-secp256k1.c", "jets.c",
       "rsort.c", "sha256.c", "type.c", "typeInference.c", "elements/cmr.c", "elements/env.c",
       "elements/exec.c", "elements/elementsJets.c", "elements/ops.c", "elements/primitive.c",
       "elements/txEnv.c"]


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
        out.append(("hostile.json:" + c["name"], st[1], st[0], None, None, None))
    for name in ("walk.json", "continues.json"):
        for c in json.load(open(os.path.join(vec, name)))["cases"]:
            st = [bytes.fromhex(x) for x in c["stack"]]
            out.append((name + ":" + c["name"], st[1], st[0], None, None, None))
    return out


def readers(seqc, cases):
    """The Rust reader's answer for each case, in one run of seqc."""
    lines = "".join("%s%s\n" % (program.hex(), "" if witness is None else " " + witness.hex())
                    for _, program, witness, _, _, _ in cases)
    out = subprocess.run([seqc, "descriptor", "costs"], input=lines, capture_output=True, text=True, check=True)
    return out.stdout.splitlines()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", required=True, help="the node's src/simplicity directory")
    ap.add_argument("--seqc", required=True, help="the seqc binary (cargo build --bin seqc)")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="cost_bound.")
    exe = os.path.join(tmp, "cost_bound")
    try:
        subprocess.run(["cc", "-O1", "-std=c11", "-I", a.node, "-I", os.path.join(a.node, "include"),
                        "-o", exe, os.path.join(HERE, "cost_bound.c")]
                       + [os.path.join(a.node, f) for f in LIB], check=True)
        cases = programs()
        answers = readers(a.seqc, cases)
        failed = checked = 0
        for (where, program, witness, cmr, cost, max_wu), ans in zip(cases, answers):
            f = ans.split()
            if f[0] == "refused":
                if witness is None:
                    print("FAIL %s: the reader refuses it: %s" % (where, ans))
                    failed += 1
                continue  # a spend the reader refuses before any cost
            ours_cmr, ours = f[1], int(f[3])
            if witness is None:
                given, hidden = bytes.fromhex(f[5]), int(f[7])
            else:
                given, hidden = program, 0
            given_hex = given.hex() + ("" if witness is None else " w" + witness.hex())
            r = subprocess.run([exe], input=given_hex, capture_output=True, text=True).stdout.split()
            checked += 1
            if r[0] != "cmr":
                print("FAIL %s: the library refuses it: %s" % (where, " ".join(r)))
                failed += 1
                continue
            lib_cmr, lib_cost = r[1], int(r[3])
            ok = lib_cost == ours and (cmr is None or lib_cmr == cmr) and lib_cmr == ours_cmr
            ok = ok and (cost is None or cost == lib_cost) and (max_wu is None or max_wu == -(-lib_cost // 1000))
            print("%s %s: library cost %d milli%s%s" % ("ok  " if ok else "FAIL", where, lib_cost,
                                                     ", the cost program with %d hidden nodes" % hidden if hidden else "",
                                                     "" if max_wu is None else ", max_cost_wu %d" % max_wu))
            failed += not ok
        print("%d programs, %d differ" % (checked, failed))
        return 1 if failed else 0
    finally:
        for f in os.listdir(tmp):
            os.unlink(os.path.join(tmp, f))
        os.rmdir(tmp)


if __name__ == "__main__":
    sys.exit(main())
