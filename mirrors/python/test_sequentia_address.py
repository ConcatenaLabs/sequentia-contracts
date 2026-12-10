"""Checks the Python mirror against every template's golden vectors, against
version 3's vectors (docs/descriptor-vectors), and against the refusals and
readable forms every reader must give (mirrors/fixtures/refusals.json)."""
import glob
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sequentia_address as sa  # noqa: E402
import sequentia_simplicity as ss  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
FIXTURES = os.path.join(ROOT, "mirrors", "fixtures")
VECTORS3 = os.path.join(ROOT, "docs", "descriptor-vectors")


def descriptor_dirs():
    """Every template, and every fixture that is a descriptor."""
    paths = glob.glob(os.path.join(ROOT, "templates", "*", "descriptor.json"))
    paths += glob.glob(os.path.join(FIXTURES, "*", "descriptor.json"))
    return sorted(os.path.dirname(p) for p in paths)


def read(path):
    with open(path) as f:
        return f.read()


class Vectors(unittest.TestCase):
    def test_every_template_and_fixture(self):
        dirs = descriptor_dirs()
        self.assertTrue(any("one_key_exit" in d for d in dirs))
        for path in dirs:
            d = sa.loads(read(os.path.join(path, "descriptor.json")))
            v = json.loads(read(os.path.join(path, "vectors.json")))
            self.assertEqual(sa.template_hash(d["template"]), d["template_hash"], path)
            self.assertEqual(v["template_hash"], d["template_hash"], path)
            self.assertEqual(v["vectors"], d["descriptor"], path)
            if d["descriptor"] == 1:
                self.assertEqual(v["cmr"], d["template"]["program"]["cmr"], path)
            for case in v["addresses"]:
                got = sa.derive(d, case["params"], case.get("slots", {}))
                want = {k: case[k] for k in got}
                self.assertEqual(set(case) - set(got), {"name", "params"} | ({"slots"} if "slots" in case else set()))
                self.assertEqual(got, want, "%s: %s" % (path, case["name"]))

    def test_bech32m_matches_bip350(self):
        # BIP350's valid segwit v1 example.
        program = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6")
        self.assertEqual(sa.segwit_v1_address("bc", program),
                         "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y")

    def test_a_version_1_template_is_its_version_2_tree(self):
        # The fixture is one_key written as version 2: the same addresses.
        v1 = json.loads(read(os.path.join(ROOT, "templates", "one_key", "vectors.json")))["addresses"]
        v2 = json.loads(read(os.path.join(FIXTURES, "one_key_as_v2", "vectors.json")))["addresses"]
        self.assertEqual(len(v1), len(v2))
        for a, b in zip(v1, v2):
            self.assertEqual(a["params"], b["params"])
            self.assertEqual(a["address"], b["address"])
            self.assertEqual(a["script_pubkey"], b["script_pubkey"])
            self.assertEqual(a["data_leaf"], b["leaves"]["params"]["hash"])
            self.assertEqual(a["program_leaf"], b["leaves"]["program"]["hash"])
            self.assertEqual(a["param_bytes"], b["leaves"]["params"]["data"])


def edit(doc, op):
    *path, last = op["at"]
    target = doc
    for k in path:
        target = target[k]
    if "set" in op:
        target[last] = op["set"]
    elif "delete" in op:
        del target[last]
    elif "append" in op:
        target[last].append(op["append"])
    elif "suffix" in op:
        target[last] = target[last] + op["suffix"]
    elif "repeat" in op:
        target[last] = op["repeat"] * op["times"]
    else:
        raise AssertionError("unknown edit %r" % op)


def base_path(case):
    """A case's base: a template directory's descriptor.json, or the file named."""
    base = os.path.join(ROOT, case["base"])
    return base if base.endswith(".json") else os.path.join(base, "descriptor.json")


def refusal_text(case):
    """The descriptor text a refusal case reads."""
    text = read(base_path(case))
    if "text" in case:
        for old, new in case["text"]:
            assert old in text, (case["name"], old)
            text = text.replace(old, new, 1)
        return text
    d = json.loads(text)
    for op in case["edit"]:
        edit(d, op)
    if case.get("reseal", True):
        d["template_hash"] = sa.template_hash(d["template"])
    return json.dumps(d, indent=2)


def within(seconds, f):
    """f() run in a child process: its answer, or its exception raised here,
    or TimeoutError when it gives none within the time. A reader that hangs
    (even inside the interpreter's own code, which no signal interrupts) fails
    its test rather than stalling the run."""
    import multiprocessing
    ctx = multiprocessing.get_context("fork")
    got, put = ctx.Pipe(duplex=False)

    def run():
        try:
            put.send((True, f()))
        except BaseException as e:  # noqa: BLE001 -- carried to the parent
            put.send((False, e))
    child = ctx.Process(target=run)
    child.start()
    if not got.poll(seconds):
        child.kill()
        child.join()
        raise TimeoutError("no answer within %s s" % seconds)
    ok, value = got.recv()
    child.join()
    if not ok:
        raise value
    return value


class Hostile(unittest.TestCase):
    """docs/descriptor-vectors/hostile.json: each case is answered by
    run_hostile.py in a child process whose address space is limited to the
    file's memory limit (RLIMIT_AS) and which is killed at its time limit, so
    that a blow-up is a failed test and not a stuck or killed run."""

    def run_case(self, kind, i, off=None):
        """A case answered in a child process under the file's limits: the
        answer, and the most steps its readings took. A case names its own
        seconds for a reader whose code is not optimized, as this one is not
        (seconds_unoptimized), where it is one of the largest honest
        readings; a case run with a limit off has OFF_SECONDS."""
        import resource
        import subprocess
        import run_hostile
        v = json.load(open(run_hostile.VECTORS))
        secs, mb = v["limits"]["seconds"], v["limits"]["memory_mb"]
        secs = OFF_SECONDS if off else v[kind][i].get("seconds_unoptimized", secs)

        def limit():
            resource.setrlimit(resource.RLIMIT_AS, (mb << 20, mb << 20))
        runner = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_hostile.py")
        try:
            r = subprocess.run([sys.executable, runner, kind, str(i)] + ([off] if off else []),
                               capture_output=True, text=True, timeout=secs, preexec_fn=limit)
        except subprocess.TimeoutExpired:
            self.fail("%s %d: no answer within %d s" % (kind, i, secs))
        answers = [x for x in r.stdout.splitlines() if x.startswith("HOSTILE-ANSWER ")]
        steps = [x for x in r.stdout.splitlines() if x.startswith("HOSTILE-STEPS ")]
        self.assertTrue(answers, "%s %d: no answer (exit %d): over %d MB? %s" % (kind, i, r.returncode, mb, r.stderr[-300:]))
        return json.loads(answers[0][len("HOSTILE-ANSWER "):]), int(steps[0].split()[1])

    def test_every_hostile_vector_is_answered_within_its_limits(self):
        import run_hostile
        v = json.load(open(run_hostile.VECTORS))
        most = 0
        for kind in ("types", "programs", "descriptors", "spends", "pruned", "words"):
            for i, c in enumerate(v[kind]):
                with self.subTest(kind=kind, case=c.get("name", c.get("log"))):
                    got, steps = self.run_case(kind, i)
                    want = run_hostile.expected(kind, c)
                    self.assertTrue(run_hostile.agrees(got, want), got)
                    if not run_hostile.over_a_limit(want):
                        most = max(most, steps)
        print("\nmost steps of a vector within the stated limits: %d; budget %d" % (most, ss.STEP_BUDGET))
        self.assertLessEqual(4 * most, ss.STEP_BUDGET)

    def test_each_limit_switched_off_is_held_by_the_budget_or_the_gauge(self):
        """With one stated limit switched off, its vector is still answered
        in bounded time and memory: refused by the step budget or the depth
        gauge, or read, nothing in this reader growing past them."""
        import run_hostile
        v = json.load(open(run_hostile.VECTORS))
        for kind in ("types", "programs", "spends"):
            for i, c in enumerate(v[kind]):
                if "limit" not in c:
                    continue
                with self.subTest(kind=kind, case=c["name"], off=c["limit"]):
                    got, steps = self.run_case(kind, i, c["limit"])
                    held = HELD[c["limit"]]
                    if held:
                        message = got.get("refused", "") + got.get("fails", "")
                        self.assertTrue(held in message or (c["limit"] in READ_OR_HELD and "leaf" in got), got)
                    print("\n%s off, %s: %s" % (c["limit"], c["name"], json.dumps(got)[:160]))


# The seconds a case run with a stated limit off is given in this reader:
# the step budget stops a runaway only after as many steps as four of the
# largest honest readings take.
OFF_SECONDS = 300

# What stops each limit's vector in this reader when the limit is off: the
# step budget, the depth gauge, or nothing at all (None: it is read in
# bounded time, nothing growing with what the limit bounds).
# A case whose reading is bounded by its witness bits may also be read
# whole with these limits off; the time and memory of the child process
# are the bound.
READ_OR_HELD = ("leaves,nodes",)
HELD = {
    "leaves,nodes": "steps, over the limit of",
    "nodes": "steps, over the limit of",
    "levels": "levels, over the limit of 64",
    "depth": None,
    "width": None,
}


class Sha256Compression(unittest.TestCase):
    """The compression every commitment root is built from, against SHA-256
    itself: a message of one block, padded, hashes to the compression of that
    block from the standard initial state."""

    def test_the_compression_is_sha256s(self):
        import hashlib
        import random
        import struct
        iv = struct.pack(">8I", *ss._IV)
        rng = random.Random(7)
        messages = [b"", b"abc"] + [bytes(rng.randrange(256) for _ in range(rng.randrange(56))) for _ in range(2000)]
        for m in messages:
            block = m + b"\x80" + bytes(55 - len(m)) + struct.pack(">Q", 8 * len(m))
            self.assertEqual(ss.compress(iv, block), hashlib.sha256(m).digest(), m.hex())
        self.assertEqual(ss.compress(iv, b"abc\x80" + bytes(52) + struct.pack(">Q", 24)).hex(),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


class SharedTypes(unittest.TestCase):
    """A type shared at every level is never walked as a tree: comparing two
    such types visits each pair of parts once, and a part of no width is
    skipped without descending. Here, 2^40 units against the 2^40-bit word."""

    def test_a_shared_type_is_compared_and_skipped_in_time(self):
        def doubled(t):
            for _ in range(40):
                t = ss.ty("*", t, t)
            return t
        units, word = doubled(ss.UNIT), doubled(ss.ty("+", ss.UNIT, ss.UNIT))
        self.assertTrue(within(5, lambda: sa.narrows(units, word)))
        self.assertEqual(within(5, lambda: sa.read_under(sa.parse_type("()"), units, [], 0)), (None, 0))


class Refusals(unittest.TestCase):
    def test_every_refusal(self):
        cases = json.loads(read(os.path.join(FIXTURES, "refusals.json")))["cases"]
        self.assertGreater(len(cases), 50)
        for case in cases:
            text = refusal_text(case)
            with self.subTest(case["name"]):
                if case.get("accept"):
                    within(10, lambda: sa.loads(text) and None)
                    continue
                if "derive" in case:
                    d = within(10, lambda: sa.loads(text))
                    with self.assertRaises(ValueError) as e:
                        sa.derive(d, case["derive"]["params"], case["derive"]["slots"])
                else:
                    with self.assertRaises(ValueError) as e:
                        within(10, lambda: sa.loads(text) and None)
                self.assertIn(case["expect"], str(e.exception), case["name"])

    def test_the_unedited_bases_are_read(self):
        doc = json.loads(read(os.path.join(FIXTURES, "refusals.json")))
        for case in doc["cases"] + doc["forms"]:
            sa.loads(read(base_path(case)))

    def test_every_form(self):
        forms = json.loads(read(os.path.join(FIXTURES, "refusals.json")))["forms"]
        self.assertGreater(len(forms), 20)
        for case in forms:
            with self.subTest(case["name"]):
                d = sa.loads(refusal_text(case))
                self.assertEqual(sa.readable_form(d, case["leaf"], case.get("values")), case["expect"])


class Version3(unittest.TestCase):
    """Version 3's vectors, read from their inputs alone."""

    def load(self, name):
        return json.loads(read(os.path.join(VECTORS3, name)))

    def test_the_re_seals_keep_their_version_2_outputs(self):
        paths = sorted(glob.glob(os.path.join(ROOT, "templates", "*", "descriptor.v3.json")))
        self.assertEqual(len(paths), 9)
        for path in paths:
            d = sa.loads(read(path))
            v = json.loads(read(path.replace("descriptor.v3.json", "vectors.v3.json")))
            old = json.loads(read(path.replace("descriptor.v3.json", "vectors.json")))
            self.assertEqual(v["template_hash"], d["template_hash"], path)
            for case, before in zip(v["addresses"], old["addresses"]):
                got = sa.derive(d, case["params"], case["slots"])
                self.assertEqual(got, {k: case[k] for k in got}, path)
                for k in ("script_pubkey", "address", "output_key", "merkle_root"):
                    self.assertEqual(got[k], before[k], path)

    def test_types_and_values(self):
        v = self.load("types.json")
        for c in v["types"]:
            with self.subTest(c["type"]):
                self.assertEqual(within(5, lambda: sa.leaf_count(sa.parse_type(c["type"]))), c["leaves"])
                t = sa.parse_type(c["type"])
                self.assertEqual(sa.type_text(t), c["type"])
                st = sa.structure(t)
                self.assertEqual(ss.structure_text(st), c["structure"])
                self.assertEqual(ss.bit_width(st), c["bit_width"])
                for x in c["values"]:
                    bits = sa.value_bits(t, x["json"])
                    self.assertEqual("".join(map(str, bits)), x["bits"])
                    self.assertEqual(sa.bits_value(t, bits), (x["json"], len(bits)))
        for bad in v["refused_types"]:
            with self.subTest(bad):
                self.assertRaises(ValueError, sa.parse_type, bad)
        for bad in v["over_limit"]:
            with self.subTest(bad):
                with self.assertRaises(ValueError) as e:
                    within(5, lambda: sa.parse_type(bad))
                self.assertIn("over the limit of 65536", str(e.exception))
        for c in v["refused_values"]:
            with self.subTest(c):
                self.assertRaises(ValueError, sa.value_bits, sa.parse_type(c["type"]), c["json"])

    def test_programs(self):
        import base64
        v = self.load("programs.json")
        for p in v["programs"]:
            with self.subTest(p["name"]):
                raw = base64.b64decode(p["program"])

                def answer():
                    nodes = ss.decode(raw)
                    return (ss.root(nodes), [ss.structure_brief(n.target) for n in ss.witness_nodes(nodes)],
                            ss.cost_milli(ss.cost_program(nodes)), ss.cost_milli(nodes))
                if "refused" in p:
                    with self.assertRaises(ss.DecodeError) as e:
                        within(5, answer)
                    self.assertIn(p["refused"], str(e.exception))
                    continue
                root, types, cost, at_zero = within(5, answer)
                self.assertEqual(root, p["cmr"])
                self.assertEqual(types, [w["structure"] for w in p["witness_nodes"]])
                self.assertEqual(cost, p["cost_milli"])
                self.assertEqual(-(-p["cost_milli"] // 1000), p["max_cost_wu"])
                if "fail_at_zero_milli" in p:
                    self.assertEqual(at_zero, p["fail_at_zero_milli"])
        a, b = v["programs"][0], v["programs"][1]
        self.assertEqual((a["program"], a["cmr"]), (b["program"], b["cmr"]))
        self.assertNotEqual(a["witness_nodes"], b["witness_nodes"])

    def fixtures(self, v):
        return {e["descriptor"]["template"]["name"]: e["descriptor"] for e in v["descriptors"]}

    def test_stacks_and_annexes(self):
        for c in self.load("stacks.json")["cases"]:
            with self.subTest(c["name"]):
                st = [bytes.fromhex(x) for x in c["stack"]]
                cost = sa.pruned_cost(st[0], st[1])
                wu = -(-cost // 1000)
                annex = sa.annex_for(st, wu)
                full = st + ([annex] if annex else [])
                self.assertEqual((sa.stack_size(st), sa.stack_budget(st), cost, wu,
                                  annex.hex() if annex else None, sa.stack_size(full), sa.stack_budget(full)),
                                 (c["size"], c["budget"], c["cost_milli"], c["cost_wu"], c["annex"],
                                  c["final_size"], c["final_budget"]))

    def test_the_walk(self):
        v = self.load("walk.json")
        ds = self.fixtures(v)
        for d in ds.values():
            sa.check_descriptor(d)
        for c in v["cases"]:
            with self.subTest(c["name"]):
                st = [bytes.fromhex(x) for x in c["stack"]]
                d = ds[c["descriptor"]]
                if "fails" in c["reads"]:
                    self.assertRaises(ValueError, sa.walk_stack, d, c["params"], c["slots"], st)
                else:
                    leaf, values = sa.walk_stack(d, c["params"], c["slots"], st)
                    self.assertEqual({"leaf": leaf, "values": values}, c["reads"])

    def test_continues(self):
        v = self.load("continues.json")
        ds = self.fixtures(v)
        for c in v["cases"]:
            with self.subTest(c["name"]):
                got = sa.follow_stack(ds[c["descriptor"]], c["params"], c["slots"],
                                      [bytes.fromhex(x) for x in c["stack"]], c["outputs"])
                if "unknown" in c["next"]:
                    self.assertIn("unknown", got)
                    if UNIT_PART in c["next"]["unknown"]:
                        self.assertIn(UNIT_PART, got["unknown"])
                else:
                    self.assertEqual(got, c["next"])

UNIT_PART = "the reading needs a value from a part that is unit in the spend"


def one_key():
    return json.loads(read(os.path.join(ROOT, "templates", "one_key", "descriptor.json")))


def resealed(d, change):
    d = json.loads(json.dumps(d))
    change(d["template"])
    d["template_hash"] = sa.template_hash(d["template"])
    return d


X_OF_G = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
PK = {"PK": X_OF_G}


class VersionOne(unittest.TestCase):
    def refused(self, d, words):
        with self.assertRaises(ValueError) as e:
            sa.derive(d, PK)
        self.assertIn(words, str(e.exception))

    def test_a_key_path_must_be_declared(self):
        d = one_key()
        self.refused(resealed(d, lambda t: t.update(internal_key=X_OF_G)), "no key path")

        def declare(t):
            t.update(internal_key=X_OF_G, key_path="cooperative")
            t["paths"].append({"name": "cooperative", "who": "the holder of the internal key",
                               "effect": "Spends the output into any transaction that key signs."})
        sa.derive(resealed(d, declare), PK)
        self.refused(resealed(d, lambda t: t.update(internal_key=X_OF_G, key_path="cooperative")), "paths")
        self.refused(resealed(d, lambda t: t.update(key_path="spend")), "NUMS")

    def test_integers_of_2_pow_53_or_more_are_refused(self):
        d = one_key()
        sa.derive(resealed(d, lambda t: t.update(version=2**53 - 1)), PK)
        self.refused(resealed(d, lambda t: t.update(version=2**53)), "2^53")

    def test_hex_with_trailing_junk_is_refused(self):
        d = one_key()
        for bad in (X_OF_G + "zz", X_OF_G + "0", X_OF_G.upper(), X_OF_G[:-2]):
            with self.assertRaises(ValueError):
                sa.derive(d, {"PK": bad})


def unsorted_root(node, leaves):
    """The Merkle root a mirror that does not sort a branch's two hashes would get."""
    if node[0] == "branch":
        return sa.tagged("TapBranch/elements", unsorted_root(node[1], leaves) + unsorted_root(node[2], leaves))
    return bytes.fromhex(leaves[node[1]]["hash"])


class TheVectorsCatchMistakes(unittest.TestCase):
    def test_an_unsorted_branch(self):
        # A mirror that hashes a branch's children in tree order, without
        # sorting, gets some vectors wrong in every template.
        for path in descriptor_dirs():
            d = sa.loads(read(os.path.join(path, "descriptor.json")))
            if d["descriptor"] != 2:
                continue
            tree = sa.model(d)["tree"]
            cases = json.loads(read(os.path.join(path, "vectors.json")))["addresses"]
            wrong = sum(unsorted_root(tree, c["leaves"]).hex() != c["merkle_root"] for c in cases)
            self.assertGreaterEqual(wrong, 2, path)

    def test_a_dropped_parity(self):
        # A mirror that leaves the output key's parity out of a control block
        # gets every vector with an odd output key wrong.
        for path in descriptor_dirs():
            d = sa.loads(read(os.path.join(path, "descriptor.json")))
            if d["descriptor"] != 2:
                continue
            cases = json.loads(read(os.path.join(path, "vectors.json")))["addresses"]
            odd = [c for c in cases if c["output_key_parity"] == 1]
            self.assertTrue(odd, path)
            for c in odd:
                for leaf in c["leaves"].values():
                    if "control_block" in leaf:
                        self.assertEqual(int(leaf["control_block"][:2], 16) & 1, 1)

    def test_a_script_number_is_minimal(self):
        self.assertEqual(sa.script_num(0), b"\x00")
        self.assertEqual(sa.script_num(16), b"\x60")
        self.assertEqual(sa.script_num(17), b"\x01\x11")
        self.assertEqual(sa.script_num(0x80), b"\x02\x80\x00")
        self.assertEqual(sa.script_num(0x400002), b"\x03\x02\x00\x40")


class PoolSplit(unittest.TestCase):
    def test_table_hash_and_payouts_agree_with_their_vectors(self):
        t = json.loads(read(os.path.join(ROOT, "templates", "pool_split", "tables.json")))
        self.assertTrue(t["entries"] and t["payouts"])
        for e in t["entries"]:
            rows = [(bytes.fromhex(r["script"]), r["numerator"]) for r in e["rows"]]
            self.assertEqual(sa.pool_split_table(rows).hex(), e["table"], e["name"])
        for p in t["payouts"]:
            args = (p["numerators"], p["denom"], p["withhold_cap_bp"], int(p["collected"]), int(p["withheld"]))
            if "refused" in p:
                with self.assertRaisesRegex(ValueError, p["refused"]):
                    sa.pool_split_payouts(*args)
            else:
                self.assertEqual([str(x) for x in sa.pool_split_payouts(*args)], p["outputs"], p["name"])


class CappedSale(unittest.TestCase):
    def test_allocation_tree_and_payment_agree_with_their_vectors(self):
        v = json.loads(read(os.path.join(ROOT, "templates", "capped_sale", "allocations.json")))
        self.assertEqual(v["depth"], sa.CAPPED_SALE_DEPTH)
        self.assertTrue(v["trees"] and v["payments"] and v["refusals"])
        for t in v["trees"]:
            e = [(bytes.fromhex(x["key"]), int(x["cap"]), int(x["bought"])) for x in t["entries"]]
            self.assertEqual(sa.capped_sale_root(e).hex(), t["root"], t["name"])
            for p in t["proofs"]:
                self.assertEqual(sa.capped_sale_leaf(*e[p["index"]]).hex(), p["leaf"], t["name"])
                got = [{"sibling": s.hex(), "sibling_is_left": l} for s, l in sa.capped_sale_proof(e, p["index"])]
                self.assertEqual(got, p["proof"], t["name"])
        for p in v["payments"]:
            self.assertEqual(str(sa.capped_sale_payment(int(p["amount"]), int(p["num"]), int(p["den"]))), p["payment"])
        for r in v["refusals"]:
            e = [(bytes.fromhex(x["key"]), int(x["cap"]), int(x["bought"])) for x in r["entries"]]
            with self.assertRaisesRegex(ValueError, r["reason"]):
                sa.capped_sale_root(e)
        for r in v["payment_refusals"]:
            with self.assertRaisesRegex(ValueError, r["reason"]):
                sa.capped_sale_payment(int(r["amount"]), int(r["num"]), int(r["den"]))


class PignusVault(unittest.TestCase):
    def test_liquidation_rule_agrees_with_its_vectors(self):
        v = json.loads(read(os.path.join(ROOT, "templates", "pignus_vault", "rules.json")))
        self.assertTrue(v["healthy"] and v["max_seizure"] and v["max_repay"] and v["liquidation"])
        for e in v["healthy"]:
            self.assertEqual(sa.pignus_vault_healthy(int(e["collateral"]), int(e["debt"]), int(e["price"]),
                                                     e["precision"], e["liq_bp"]), e["healthy"], e["name"])
        for e in v["max_seizure"]:
            self.assertEqual(str(sa.pignus_vault_max_seizure(int(e["repaid"]), int(e["price"]), e["precision"],
                                                             e["bonus_bp"])), e["max_seizure"], e["name"])
        for e in v["max_repay"]:
            self.assertEqual(str(sa.pignus_vault_max_repay(int(e["collateral"]), int(e["debt"]), int(e["price"]),
                                                           e["precision"], e["target_bp"], e["bonus_bp"])),
                             e["max_repay"], e["name"])
        for e in v["liquidation"]:
            args = (int(e["collateral"]), int(e["debt"]), e["last_time"], e["time"], int(e["price"]), e["precision"],
                    e["liq_bp"], e["target_bp"], e["bonus_bp"], int(e["paid"]), int(e["kept"]), e["matured"])
            if "refused" in e:
                with self.assertRaisesRegex(ValueError, "^" + re.escape(e["refused"]) + "$"):
                    sa.pignus_vault_liquidation(*args)
            else:
                out = sa.pignus_vault_liquidation(*args)
                want = e["result"]
                self.assertEqual({k: str(out[k]) if k in ("repaid", "seized", "debt_after") else out[k] for k in want},
                                 want, e["name"])


class OracleBond(unittest.TestCase):
    def test_bond_rules_agree_with_their_vectors(self):
        v = json.loads(read(os.path.join(ROOT, "templates", "oracle_bond", "rules.json")))
        self.assertEqual(tuple(v["reasons"]), sa.ORACLE_BOND_REASONS)
        self.assertEqual(v["burn_script"], sa.ORACLE_BOND_BURN_SCRIPT.hex())
        seen = set()
        for c in v["conflict"]:
            got = sa.oracle_bond_conflict(bytes.fromhex(c["bonded"]), bytes.fromhex(c["m1"]), bytes.fromhex(c["s1"]),
                                          bytes.fromhex(c["m2"]), bytes.fromhex(c["s2"]))
            self.assertEqual(got, c["reason"], c["name"])
            self.assertEqual(got is None, c["conflict"], c["name"])
            seen.add(got or "conflict")
        self.assertEqual(seen, set(sa.ORACLE_BOND_REASONS) | {"conflict"})
        for d in v["digests"]:
            got = sa.oracle_bond_digest(d["kind"], d["genesis"], d["txid"], d["vout"], d["dest"])
            self.assertEqual(got.hex(), d["digest"], d["name"])
            self.assertTrue(sa.bip340_verify(bytes.fromhex(d["key"]), got, bytes.fromhex(d["signature"])), d["name"])
            flipped = bytearray(bytes.fromhex(d["signature"]))
            flipped[63] ^= 1
            self.assertFalse(sa.bip340_verify(bytes.fromhex(d["key"]), got, bytes(flipped)), d["name"])
        for b in v["burn"]:
            self.assertEqual(str(sa.oracle_bond_burn_min(int(b["bond"]))), b["burn_min"])

    def test_bip340_against_the_attestation_vectors(self):
        v = json.loads(read(os.path.join(ROOT, "vectors", "attestations.json")))
        for c in v["v2"]:
            key, digest, sig = (bytes.fromhex(c[k]) for k in ("key", "digest", "signature"))
            self.assertTrue(sa.bip340_verify(key, digest, sig), c["name"])
            self.assertFalse(sa.bip340_verify(key, digest[::-1], sig), c["name"])


if __name__ == "__main__":
    unittest.main()
