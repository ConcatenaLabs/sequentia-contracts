#!/usr/bin/env python3
"""Reaches the version 3 reader from Python through the command-line reader:
`seqc descriptor call` takes one JSON request on stdin and writes its JSON
answer (docs/descriptor.md, Reading version 3 from other languages).

    python3 examples/reader.py [path to seqc]

Reads templates/one_key/descriptor.v3.json, derives its first vector's
address, and walks the first spend of docs/descriptor-vectors/walk.json,
checking each answer against the vectors."""
import json
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SEQC = sys.argv[1] if len(sys.argv) > 1 else "seqc"


def call(request):
    out = subprocess.run([SEQC, "descriptor", "call"], input=json.dumps(request),
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


text = open(os.path.join(ROOT, "templates", "one_key", "descriptor.v3.json")).read()
print("read:", call({"op": "read", "descriptor": text}))
vector = json.load(open(os.path.join(ROOT, "templates", "one_key", "vectors.v3.json")))["addresses"][0]
# The address takes the prefix of the caller's network, here the testnet's.
derived = call({"op": "derive", "descriptor": text, "params": vector["params"], "slots": vector["slots"], "hrp": "tb"})
established = derived["established"]
print("derive:", established["address"], "agrees" if established["script_pubkey"] == vector["script_pubkey"] else "DIFFERS")

walks = json.load(open(os.path.join(ROOT, "docs", "descriptor-vectors", "walk.json")))
case = walks["cases"][0]
descriptor = next(d["descriptor"] for d in walks["descriptors"] if d["descriptor"]["template"]["name"] == case["descriptor"])
read = call({"op": "walk", "descriptor": json.dumps(descriptor), "params": case["params"], "slots": case["slots"],
             "stack": case["stack"]})
# What the spend established, put back under the names the template gives
# its leaves and witnesses (labels: the claimed part of the answer).
claimed, established = read["claimed"], read["established"]
named = {"leaf": claimed["leaf_labels"][established["leaf"]["position"]],
         "values": {claimed["witness_labels"][v["witness"]]: v["value"] for v in established["values"]}}
print("walk:", named, "agrees" if named == case["reads"] else "DIFFERS")
