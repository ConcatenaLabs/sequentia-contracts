"""Checks the Python mirror against every template's golden vectors, and against
the refusals every reader must make (mirrors/fixtures/refusals.json)."""
import glob
import hashlib
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sequentia_address as sa  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
FIXTURES = os.path.join(ROOT, "mirrors", "fixtures")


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

    def test_the_staker_fee_templates_and_the_script_they_pay(self):
        drip = sa.loads(read(os.path.join(ROOT, "templates", "seqdex_fee_drip", "descriptor.json")))
        spk = sa.derive(drip, {"DRIP_DENOM": "00000000000005a0"}, {})["script_pubkey"]
        self.assertEqual(spk, "5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c")
        for name, version, digest in (
            ("seqdex_order_4", 4, "2dcfaa14368dd11d685fa6bcfd21a3d19828a8714c606b6027942a776c53fc67"),
            ("seqdex_pool_3", 3, "cc8fb0cdf5cee41e10886c99d20bd2c3c021bd65b148ac885cf8a2c4de97c779"),
            ("seqdex_round_order_2", 2, "93541f33d595e17cbe575af174e63c3375c22a7cda05d963cd721266443f0848"),
        ):
            d = sa.loads(read(os.path.join(ROOT, "templates", name, "descriptor.json")))
            self.assertEqual((d["template"]["version"], d["template_hash"]), (version, digest), name)
            vectors = json.loads(read(os.path.join(ROOT, "templates", name, "vectors.json")))
            params = vectors["addresses"][0]["params"]
            self.assertEqual(params["FEE_SCRIPT"], hashlib.sha256(bytes.fromhex(spk)).hexdigest())
            self.assertEqual(params["FEE_BPS"], "0000000000000005")

    def test_the_perpetuals_liquidation_clock_and_auxiliary_escrow(self):
        for name, digest, fields in (
            ("seqdex_perp_liq_init_clock", "3bca869b2b2f19c71945f7e6dbc5c4116e767eca2a67f11c0c035118b828e599",
             "VAULT_TOKEN_ASSET VAULT_ID FUNDING_EPOCH ANCHOR_CMR PRINCIPAL_CMR_SET_HASH CONTEST_CLOCK_CMR"
             " X_T WT_T_1 WT_T_2 WT_T_3 MIN_T0 MATURED"),
            ("seqdex_perp_aux_escrow", "75dd4bb9660d0a4762a588b6531428390076570fea1a537542ce1546d85806b9",
             "VAULT_TOKEN_ASSET VAULT_ID FUNDING_EPOCH ANCHOR_CMR PRINCIPAL_CMR_SET_HASH AUX_ASSET X_T X_L"),
        ):
            d = sa.loads(read(os.path.join(ROOT, "templates", name, "descriptor.json")))
            self.assertEqual((d["template"]["version"], d["template_hash"]), (1, digest), name)
            for case in json.loads(read(os.path.join(ROOT, "templates", name, "vectors.json")))["addresses"]:
                values = {**case["params"], **case["slots"]}
                data = "".join(values[f] for f in fields.split())
                got = sa.derive(d, case["params"], case["slots"])
                self.assertEqual(got["leaves"]["terms"]["data"], data, name)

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


def is_v3(case):
    return case["base"].endswith(".json")


RUST_READER = "read by the Rust reader alone"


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


class Refusals(unittest.TestCase):
    def test_every_refusal(self):
        cases = json.loads(read(os.path.join(FIXTURES, "refusals.json")))["cases"]
        self.assertGreater(len(cases), 50)
        for case in cases:
            text = refusal_text(case)
            with self.subTest(case["name"]):
                if is_v3(case):
                    # Version 3 is the Rust reader's: this reader refuses every
                    # such file, at the lexical layer if its text breaks the
                    # rule there, else by naming the Rust reader.
                    with self.assertRaises(ValueError) as e:
                        sa.loads(text)
                    msg = str(e.exception)
                    self.assertTrue(RUST_READER in msg or case["expect"] in msg, (case["name"], msg))
                    continue
                if case.get("accept"):
                    sa.loads(text)
                    continue
                if "derive" in case:
                    d = sa.loads(text)
                    with self.assertRaises(ValueError) as e:
                        sa.derive(d, case["derive"]["params"], case["derive"]["slots"])
                else:
                    with self.assertRaises(ValueError) as e:
                        sa.loads(text)
                self.assertIn(case["expect"], str(e.exception), case["name"])

    def test_the_unedited_bases_are_read(self):
        for case in json.loads(read(os.path.join(FIXTURES, "refusals.json")))["cases"]:
            if not is_v3(case):
                sa.loads(read(base_path(case)))


def lexical_bytes(case):
    """A lexical case's bytes: its hex, or its recipe."""
    if "hex" in case:
        return bytes.fromhex(case["hex"])
    r = case["recipe"]
    p, f, s = (r[k].encode() for k in ("prefix", "fill", "suffix"))
    return p + f * (r["total"] - len(p) - len(s)) + s


class Lexical(unittest.TestCase):
    """mirrors/fixtures/lexical.json: the lexical rule, on the file's bytes."""

    def test_every_lexical_case(self):
        cases = json.loads(read(os.path.join(FIXTURES, "lexical.json")))["cases"]
        self.assertGreater(len(cases), 70)
        for case in cases:
            with self.subTest(case["name"]):
                data = lexical_bytes(case)
                if "refused" in case:
                    with self.assertRaises(ValueError) as e:
                        sa.parse_json(data)
                    self.assertIn(case["refused"], str(e.exception))
                    self.assertLess(len(str(e.exception)), 200)
                    continue
                v = sa.parse_json(data)
                if "value_sha256" in case:
                    text = json.dumps(v, sort_keys=True, separators=(",", ":")).encode()
                    self.assertEqual(hashlib.sha256(text).hexdigest(), case["value_sha256"])
                else:
                    self.assertEqual(v, case["value"])

    def test_a_version_3_file_names_the_rust_reader(self):
        text = read(os.path.join(ROOT, "templates", "one_key", "descriptor.v3.json"))
        with self.assertRaises(ValueError) as e:
            sa.loads(text)
        self.assertIn(RUST_READER, str(e.exception))

    def test_model_takes_versions_1_and_2_only(self):
        # A version 3 object handed to model() directly, not through loads().
        d = {"descriptor": 3, "template": {"internal_key": "00" * 32, "params": [], "slots": [], "budget": {},
                                           "tree": {"leaf": "d", "data": []}, "paths": []}}
        with self.assertRaises(ValueError) as e:
            sa.model(d)
        self.assertIn(RUST_READER, str(e.exception))

    def test_every_entry_reads_the_version_before_anything_else(self):
        # No template at all, and a number no descriptor may hold: the
        # version is what each entry reads first.
        bare = {"descriptor": 3}
        odd = {"descriptor": 3, "template": {"n": 1.5}}
        for entry, d in [(sa.model, bare), (sa.check_descriptor, odd), (lambda x: sa.derive(x, {}), bare)]:
            with self.assertRaises(ValueError) as e:
                entry(d)
            self.assertIn(RUST_READER, str(e.exception))
        # A version that is 3 only as a float is not version 3.
        with self.assertRaises(ValueError) as e:
            sa.check_descriptor({"descriptor": 3.0})
        self.assertNotIn(RUST_READER, str(e.exception))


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
            if tree[0] != "branch":
                continue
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
            if d["template"]["params"] or d["template"]["slots"]:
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


class SpecialNames(unittest.TestCase):
    def test_proto_chain_and_leaf(self):
        v = json.loads(read(os.path.join(ROOT, "templates", "one_key_exit", "vectors.json")))["addresses"][0]
        base = json.loads(read(os.path.join(ROOT, "templates", "one_key_exit", "descriptor.json")))

        # Chain + Simplicity leaf named __proto__.
        d = json.loads(json.dumps(base))
        d["chains"][0]["name"] = "__proto__"
        d["template"]["tree"]["branch"][0]["branch"][0]["leaf"] = "__proto__"
        d["template"]["paths"][0]["leaf"] = "__proto__"
        d["template_hash"] = sa.template_hash(d["template"])
        got = sa.derive(sa.loads(json.dumps(d)), v["params"], v["slots"])
        self.assertEqual(got["address"]["__proto__"], v["address"]["sequentia-testnet"])
        self.assertEqual(got["leaves"]["__proto__"], v["leaves"]["spend"])

        # Tapscript leaf named __proto__.
        d = json.loads(json.dumps(base))
        d["template"]["tree"]["branch"][1]["leaf"] = "__proto__"
        d["template"]["paths"][1]["leaf"] = "__proto__"
        d["template_hash"] = sa.template_hash(d["template"])
        got = sa.derive(sa.loads(json.dumps(d)), v["params"], v["slots"])
        self.assertEqual(got["leaves"]["__proto__"], v["leaves"]["exit"])

        # Data leaf named __proto__.
        d = json.loads(json.dumps(base))
        d["template"]["tree"]["branch"][0]["branch"][1]["leaf"] = "__proto__"
        d["template_hash"] = sa.template_hash(d["template"])
        got = sa.derive(sa.loads(json.dumps(d)), v["params"], v["slots"])
        self.assertEqual(got["leaves"]["__proto__"], v["leaves"]["params"])


if __name__ == "__main__":
    unittest.main()
