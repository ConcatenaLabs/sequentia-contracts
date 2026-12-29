"""Offline checks of the claim tool: the pool record's rules, the address it
derives, the transaction encoding, and the tapscript twin's claim leaf as
twin_script.py writes it. The tool's claims on a chain are tested by the
harness (p1, p2).

    python3 tools/pool-claim/test_pool_claim.py
"""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import pool_claim as pc  # noqa: E402
import twin_script  # noqa: E402


def record(template="sequentia/pool-split", rows=None, denom=10000, cap=100, version=None):
    rows = rows or [("pool", "0014" + "11" * 20, 500), ("alice", "5120" + "22" * 32, 6000),
                    ("bob", "76a914" + "33" * 20 + "88ac", 3500)]
    r = {"pool_record": 1, "template": template, "denom": denom, "withhold_cap_bp": cap,
         "rows": [{"label": l, "script": s, "numerator": n} for l, s, n in rows]}
    if version is not None:
        r["version"] = version
    return r


class Records(unittest.TestCase):
    def test_a_good_record_derives_the_vectors_table(self):
        with open(os.path.join(ROOT, "templates", "pool_split", "tables.json")) as f:
            e = json.load(f)["entries"][0]
        rows = [(r["script"], r["numerator"]) for r in e["rows"]]
        rec = record(rows=[("row %d" % i, s, n) for i, (s, n) in enumerate(rows)],
                     denom=sum(n for _, n in rows))
        self.assertEqual(pc.Pool(rec).params["TABLE"], e["table"])

    def test_the_address_is_the_vectors(self):
        """A record holding a vector's rows gives that vector's script."""
        with open(os.path.join(ROOT, "templates", "pool_split", "tables.json")) as f:
            entries = {e["table"]: e for e in json.load(f)["entries"]}
        for tdir, ver in [("pool_split", None), ("pool_split_2", 2)]:
            with open(os.path.join(ROOT, "templates", tdir, "vectors.json")) as f:
                vectors = json.load(f)["addresses"]
            checked = 0
            for v in vectors:
                e = entries[v["params"]["TABLE"]]
                rec = record(rows=[("row %d" % i, r["script"], r["numerator"]) for i, r in enumerate(e["rows"])],
                             denom=int(v["params"]["DENOM"], 16), cap=int(v["params"]["WITHHOLD_CAP_BP"], 16),
                             version=ver)
                rec["denom"] = sum(r["numerator"] for r in e["rows"])
                if rec["denom"] != int(v["params"]["DENOM"], 16):
                    continue
                p = pc.Pool(rec)
                self.assertEqual(p.script_pubkey.hex(), v["script_pubkey"], v["name"])
                self.assertEqual(p.address("sequentia-testnet"), v["address"]["sequentia-testnet"])
                checked += 1
            self.assertEqual(checked, len(vectors))

    def test_refusals(self):
        bad = [
            (record(rows=[("a", "51", 1), ("b", "51", 2)], denom=4), "sum to 3"),
            (record(rows=[("a", "51", 0), ("b", "51", 4)], denom=4), "positive"),
            (record(denom=1 << 31, rows=[("a", "51", (1 << 31) - 1), ("b", "51", 1)]), "2\\^31"),
            (record(cap=10001), "10,000"),
            (record(template="sequentia/pool-split-tap3", rows=[("a", "51", 1), ("b", "51", 1)], denom=2), "exactly 3"),
            (record(rows=[("r%d" % i, "51", 1) for i in range(64)], denom=64), "1 to 63"),
            (record(rows=[("a", "5220" + "00" * 32, 1)], denom=1), "version 2"),
            (record(version=3), "unknown version 3"),
            (record(template="sequentia/pool-split-tap3", version=2), "unknown version 2"),
            (record(version=True), "integer"),
        ]
        for rec, why in bad:
            with self.assertRaisesRegex(ValueError, why):
                pc.Pool(rec)

    def test_withheld_over_the_cap_is_refused(self):
        p = pc.Pool(record())
        self.assertEqual(p.cap(1234567), 12345)
        p.payouts(1234567, 12345)
        with self.assertRaisesRegex(pc.Refused, "over the cap"):
            p.payouts(1234567, 12346)


class Transactions(unittest.TestCase):
    def test_round_trip(self):
        t = pc.Tx()
        t.vin = [["ab" * 32, 1, 0xffffffff], ["cd" * 32, 0, 0xfffffffe]]
        t.vout = [pc.TxOut.explicit(b"\x01" * 32, 12345, bytes.fromhex("0014" + "11" * 20)),
                  pc.TxOut.explicit(b"\x01" * 32, 7, b"")]
        t.wit = [[b"\x01" * 8, b"\x02" * 30, b"\xc4" + b"\x03" * 32], [b"x", b"y"]]
        u = pc.Tx.parse(t.hex())
        self.assertEqual(u.hex(), t.hex())
        self.assertEqual(u.txid(), t.txid())
        self.assertEqual([o.value for o in u.vout], [12345, 7])
        self.assertEqual(pc.Tx.parse(t.serialize(False)).wit, [[], []])


class Twin(unittest.TestCase):
    def test_the_descriptor_holds_what_twin_script_writes(self):
        with open(os.path.join(ROOT, "templates", "pool_split_tap3", "descriptor.json")) as f:
            tree = json.load(f)["template"]["tree"]
        claim = [n for n in tree["branch"] if n["leaf"] == "claim"][0]
        self.assertEqual(claim["tapscript"], twin_script.build().to_descriptor())


class WitnessAnnexHandling(unittest.TestCase):
    def _mock_rpc(self, pool, asset_internal, amount=100_000):
        txid = "11" * 32
        utxo = {
            "scriptPubKey": {"hex": pool.script_pubkey.hex()},
            "asset": pc.display_asset(asset_internal),
            "value": "0.00100000",
            "coinbase": False,
            "confirmations": 10,
        }

        def rpc(method, *args):
            if method == "gettxout" and args[0] == txid and args[1] == 0:
                return utxo
            return None

        return txid, rpc

    def _claim_tx(self, pool, txid, asset_internal, collected=100_000, withheld=500):
        t = pc.Tx()
        t.vin = [[txid, 0, 0xffffffff]]
        pay = pool.payouts(collected, withheld)
        for (script, _, _), amt in zip(pool.rows, pay):
            t.vout.append(pc.TxOut.explicit(asset_internal, amt, script))
        t.vout.append(pc.TxOut.explicit(asset_internal, withheld, b""))
        t.wit = [[]]
        return t

    def test_strip_annex_follows_bip341_rule(self):
        # Empty stack and multi-item stack with an empty final item are NOT annexes.
        self.assertEqual(pc.strip_annex([]), [])
        self.assertFalse(pc.has_annex([]))
        self.assertEqual(pc.strip_annex([b"a", b""]), [b"a", b""])
        self.assertFalse(pc.has_annex([b"a", b""]))
        # Single-item stack beginning with 0x50 is NOT an annex (len < 2).
        self.assertEqual(pc.strip_annex([b"\x50\x00" * 4]), [b"\x50\x00" * 4])
        self.assertFalse(pc.has_annex([b"\x50\x00" * 4]))
        # Multi-item stack whose last item begins with 0x50 has its annex stripped.
        s = [pc.le8(0x50), b"\x51", b"\xc4" + b"\x00" * 32]
        self.assertEqual(pc.strip_annex(s), s)
        self.assertEqual(pc.strip_annex(s + [b"\x50\xaa\xbb"]), s)
        self.assertTrue(pc.has_annex(s + [b"\x50"]))

    def test_verify_tapscript_handles_annex_and_checks_claim_stack(self):
        pool = pc.Pool(record(template="sequentia/pool-split-tap3"))
        asset = b"\x42" * 32
        txid, rpc = self._mock_rpc(pool, asset)
        script, cb = pool.leaf("claim")

        # 1. Standard 3-item tapscript witness passes.
        t = self._claim_tx(pool, txid, asset, withheld=0x50)
        t.wit[0] = [pc.le8(0x50), script, cb]
        summary = pc.verify(pool, t, rpc, 100)
        self.assertEqual(summary["withheld"], 0x50)

        # 2. 4-item tapscript witness with a consensus-valid annex attached passes after stripping annex.
        t_annex = self._claim_tx(pool, txid, asset, withheld=0x50)
        t_annex.wit[0] = [pc.le8(0x50), script, cb, b"\x50\xaa\xbb\xcc"]
        self.assertEqual(pc.verify(pool, t_annex, rpc, 100)["withheld"], 0x50)

        # 3. Wrong withheld in an annexed tapscript witness is still refused for its reason.
        t_bad_w = self._claim_tx(pool, txid, asset, withheld=0x50)
        t_bad_w.wit[0] = [pc.le8(0x51), script, cb, b"\x50\xaa"]
        with self.assertRaisesRegex(pc.Refused, "another withheld amount"):
            pc.verify(pool, t_bad_w, rpc, 100)

        # 4. 2-item witness [le8(withheld), annex] (missing script & control block) is refused after stripping annex.
        t_short = self._claim_tx(pool, txid, asset, withheld=0x50)
        t_short.wit[0] = [pc.le8(0x50), b"\x50\xaa"]
        with self.assertRaisesRegex(pc.Refused, "does not spend the claim leaf"):
            pc.verify(pool, t_short, rpc, 100)

    def test_verify_simplicity_v2_refuses_annex_on_leader_and_followers_while_v1_allows_it(self):
        asset = b"\x42" * 32
        txid0, txid1 = "11" * 32, "22" * 32
        for ver, annex_ok in [(1, True), (2, False)]:
            pool = pc.Pool(record(template="sequentia/pool-split", version=ver))
            utxo = {
                "scriptPubKey": {"hex": pool.script_pubkey.hex()},
                "asset": pc.display_asset(asset),
                "value": "0.00100000",
                "coinbase": False,
                "confirmations": 10,
            }

            def rpc(method, *args, u=utxo):
                if method == "gettxout" and args[0] in (txid0, txid1) and args[1] == 0:
                    return u
                return None

            _, cb = pool.leaf("claim")
            fscript, fcb = pool.leaf("follow")
            cmr = bytes.fromhex(pool.model_leaf_cmr())

            def mk_two_coin_tx():
                t = pc.Tx()
                t.vin = [[txid0, 0, 0xffffffff], [txid1, 0, 0xffffffff]]
                pay = pool.payouts(200_000, 500)
                for (script, _, _), amt in zip(pool.rows, pay):
                    t.vout.append(pc.TxOut.explicit(asset, amt, script))
                t.vout.append(pc.TxOut.explicit(asset, 500, b""))
                t.wit = [[b"\x00", b"\x01", cmr, cb], [fscript, fcb]]
                return t

            # Clean 2-coin claim passes on both v1 and v2.
            self.assertEqual(pc.verify(pool, mk_two_coin_tx(), rpc, 100)["coins"], 2)

            # Annex on input 0 (leader): allowed on v1, refused on v2.
            t_leader_annex = mk_two_coin_tx()
            t_leader_annex.wit[0] = [b"\x00", b"\x01", cmr, cb, b"\x50\x00"]
            if annex_ok:
                self.assertEqual(pc.verify(pool, t_leader_annex, rpc, 100)["withheld"], 500)
            else:
                with self.assertRaisesRegex(pc.Refused, "input 0 carries an annex"):
                    pc.verify(pool, t_leader_annex, rpc, 100)

            # Annex on input 1 (follower): allowed on v1 (stripped before checking [fscript, fcb]), refused on v2.
            t_follower_annex = mk_two_coin_tx()
            t_follower_annex.wit[1] = [fscript, fcb, b"\x50\xaa"]
            if annex_ok:
                self.assertEqual(pc.verify(pool, t_follower_annex, rpc, 100)["withheld"], 500)
            else:
                with self.assertRaisesRegex(pc.Refused, "input 1 carries an annex"):
                    pc.verify(pool, t_follower_annex, rpc, 100)

            # Corrupted follower witness is refused on both v1 and v2.
            t_bad_follower = mk_two_coin_tx()
            t_bad_follower.wit[1] = [b"\x51", fcb]
            with self.assertRaisesRegex(pc.Refused, "input 1's witness does not spend the follow leaf"):
                pc.verify(pool, t_bad_follower, rpc, 100)

    def test_v2_claim_shrinks_coin_set_to_witness_budget(self):
        from unittest import mock

        pool = pc.Pool(record(template="sequentia/pool-split", version=2))
        asset = b"\x42" * 32
        genesis = "00" * 32
        # 20 coins with distinct values (10_000 .. 200_000 in shuffled order).
        values = [10_000 * i for i in [15, 2, 20, 1, 18, 5, 12, 3, 19, 4, 17, 6, 16, 7, 14, 8, 13, 9, 11, 10]]
        coins = [
            pc.Coin(f"{i + 1:064x}", 0, pc.TxOut.explicit(asset, v, pool.script_pubkey), 1, False, 200)
            for i, v in enumerate(values)
        ]

        # Stub seqc_run: witness stack [32 B witness, 80 B program, 32 B cmr, 97 B cb]
        # serializes to 246 bytes -> 4 * 246 + 50 = 1,034 WU budget, and each
        # input costs 70 WU, so at most 14 inputs (980 WU <= 1,034 WU < 1,050 WU) fit.
        def fake_seqc_run(_seqc, req):
            n_inputs = len(req["utxos"])
            return {
                "executed": True,
                "witness_hex": "00" * 32,
                "program_hex": "01" * 80,
                "cost_milli": n_inputs * 70 * 1000,
            }

        with mock.patch.object(pc.Pool, "claim_source", return_value="fn main() {}"), \
             mock.patch.object(pc, "seqc_run", side_effect=fake_seqc_run):
            # 1. Explicit coin selection (shrink_to_budget=False) refuses when cost > budget.
            explicit_claim = pc.Claim(pool, coins, genesis, shrink_to_budget=False)
            with self.assertRaisesRegex(pc.Refused, "exceeds the budget"):
                explicit_claim.build(fee=500)

            # 2. Default auto-selection (shrink_to_budget=True) drops the 6 smallest coins
            #    (10_000..60_000) and keeps the 14 richest coins (70_000..200_000).
            auto_claim = pc.Claim(pool, coins, genesis, shrink_to_budget=True)
            tx = auto_claim.build(fee=500)
            self.assertEqual(len(tx.vin), 14)
            self.assertEqual(len(auto_claim.coins), 14)
            kept_values = sorted(c.txout.value for c in auto_claim.coins)
            self.assertEqual(kept_values, [10_000 * i for i in range(7, 21)])
            self.assertLessEqual(auto_claim.cost, auto_claim.budget)
            self.assertIsNone(auto_claim.annex_pad)

        # 3. Even 1 coin exceeding budget still raises Refused.
        def huge_cost_seqc(_seqc, _req):
            return {
                "executed": True,
                "witness_hex": "00" * 32,
                "program_hex": "01" * 80,
                "cost_milli": 50_000 * 1000,
            }

        with mock.patch.object(pc.Pool, "claim_source", return_value="fn main() {}"), \
             mock.patch.object(pc, "seqc_run", side_effect=huge_cost_seqc):
            impossible = pc.Claim(pool, coins, genesis, shrink_to_budget=True)
            with self.assertRaisesRegex(pc.Refused, "exceeds the budget"):
                impossible.build(fee=500)


if __name__ == "__main__":
    unittest.main()
