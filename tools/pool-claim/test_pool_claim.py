"""Offline checks of the claim tool: the pool record's rules, the address it
derives, the transaction encoding, the tapscript twin's claim leaf as
twin_script.py writes it, and claims built against a stand-in node, with the fee
paid from the claimed coins or from a fee coin the claimer brings. The tool's
claims on a chain are tested by the harness (p1, p2).

    python3 tools/pool-claim/test_pool_claim.py
"""
import hashlib
import json
import os
import subprocess
import sys
import unittest
from decimal import Decimal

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


CLAIMED = b"\x42" * 32        # the reward's asset, which no node accepts for fees
FEE_ASSET = b"\x5a" * 32      # an asset the node accepts for fees
CLAIMER = bytes.fromhex("0014" + "99" * 20)
FEE_COIN_SCRIPT = bytes.fromhex("0014" + "77" * 20)
GENESIS = "00" * 32
FAKE_WITNESS = [b"\x30" * 71 + b"\x01", b"\x02" * 33]   # a P2WPKH-shaped signature and key


def pool_coins(pool, values, asset=CLAIMED):
    return [pc.Coin("%064x" % (i + 1), i, pc.TxOut.explicit(asset, v, pool.script_pubkey), 1, False, 2000)
            for i, v in enumerate(values)]


def fee_coin(value, asset=FEE_ASSET, script=FEE_COIN_SCRIPT):
    return pc.Coin("ee" * 32, 3, pc.TxOut.explicit(asset, value, script), 1, False, 50)


def vsize(raw):
    t = pc.Tx.parse(raw)
    return (3 * len(t.serialize(False)) + len(t.serialize()) + 3) // 4


class FakeNode:
    """The RPCs a claim reads: the coins it spends, transaction sizes, and the
    fee exchange rates (reference atoms per COIN), here for FEE_ASSET alone."""

    def __init__(self, coins=(), rates=None, minfee="0.00001", dustrelayfee=None):
        self.coins = {(c.txid, c.vout): c for c in coins}
        self.rates = {pc.display_asset(FEE_ASSET): pc.COIN} if rates is None else rates
        self.minfee = minfee
        self.dustrelayfee = dustrelayfee
        self.calls = []

    def __call__(self, method, *args):
        self.calls.append((method,) + args)
        if method == "decoderawtransaction":
            return {"vsize": vsize(args[0])}
        if method == "getfeeexchangerates":
            return dict(self.rates)
        if method == "dumpassetlabels":
            return {}
        if method == "getmempoolinfo":
            info = {"mempoolminfee": Decimal(self.minfee)}
            if self.dustrelayfee is not None:
                info["dustrelayfee"] = Decimal(self.dustrelayfee)
            return info
        if method == "gettxout":
            c = self.coins.get((args[0], args[1]))
            if c is None:
                return None
            return {"scriptPubKey": {"hex": c.txout.script.hex()}, "asset": pc.display_asset(c.txout.asset),
                    "value": str(Decimal(c.txout.value) / pc.COIN), "coinbase": False, "confirmations": 2000}
        raise AssertionError("unexpected RPC %s" % method)


class FakeSigner:
    """Gives FAKE_WITNESS for the input asked, and records what it was asked."""

    def __init__(self):
        self.calls = []

    def __call__(self, tx, index):
        self.calls.append((index, list(tx.wit[index])))
        return list(FAKE_WITNESS)


def balance(tx, spent):
    """Per asset, what the inputs hold less what the outputs pay."""
    b = {}
    for c in spent:
        b[c.txout.asset] = b.get(c.txout.asset, 0) + c.txout.value
    for o in tx.vout:
        b[o.asset] = b.get(o.asset, 0) - o.value
    return b


class ExternalFeeCoin(unittest.TestCase):
    """A reward in an asset no node accepts for fees, claimed with the fee paid
    from a coin the claimer brings in an accepted asset."""

    def setUp(self):
        self.tap3 = pc.Pool(record(template="sequentia/pool-split-tap3"))

    def check_claim_shape(self, pool, claim, tx, coins, fc, withheld):
        n = len(coins)
        # Inputs: the pool's coins in order, input 0 the leader, the fee coin last.
        self.assertEqual([v[:2] for v in tx.vin], [[c.txid, c.vout] for c in coins] + [[fc.txid, fc.vout]])
        self.assertEqual(claim.fee_index, n)
        fscript, fcb = pool.leaf("follow")
        for i in range(1, n):
            self.assertEqual(tx.wit[i], [fscript, fcb])
        self.assertEqual(tx.wit[n], FAKE_WITNESS)
        for w in tx.wit:
            self.assertFalse(pc.has_annex(w))
        # Outputs: the rows' exact shares of the claimed asset, explicit, no nonce.
        collected = sum(c.txout.value for c in coins)
        self.assertEqual(claim.withheld, withheld)
        for i, ((script, _, _), amount) in enumerate(zip(pool.rows, pool.payouts(collected, withheld))):
            o = tx.vout[i]
            self.assertEqual((o.asset, o.value, o.script, o.nonce), (CLAIMED, amount, script, b"\x00"))
        # Every asset balances: the claimed one between the pool's coins and the
        # rows (and the claimer's kept amount), the fee asset between the fee
        # coin and the fee (and its change).
        self.assertEqual(balance(tx, coins + [fc]), {CLAIMED: 0, FEE_ASSET: 0})
        fee_outs = [o for o in tx.vout if o.script == b""]
        self.assertEqual(len(fee_outs), 1)
        self.assertEqual((fee_outs[0].asset, fee_outs[0].value), (FEE_ASSET, claim.fee))
        self.assertIs(tx.vout[-1], fee_outs[0])

    def test_non_fee_asset_reward_claimed_with_a_fee_coin_with_change(self):
        pool = self.tap3
        coins = pool_coins(pool, [100_000, 50_000, 30_000])
        fc = fee_coin(100_000)
        node = FakeNode(coins + [fc])

        # Without a fee coin, the node accepts no fee in the reward's asset.
        with self.assertRaisesRegex(pc.Refused, "does not accept %s for fees.*--fee-coin"
                                    % pc.display_asset(CLAIMED)):
            pc.Claim(pool, coins, GENESIS).make(node)

        signer = FakeSigner()
        claim = pc.Claim(pool, coins, GENESIS, claimer_script=CLAIMER, fee_coin=fc)
        tx = claim.make(node, signer=signer)
        self.check_claim_shape(pool, claim, tx, coins, fc, withheld=0)
        # The fee is the node's floor (1 atom per vbyte at a 1:1 rate) for the
        # signed transaction's own size, and the change goes to the claimer.
        self.assertEqual(claim.fee, vsize(tx.hex()))
        self.assertEqual(claim.change, 100_000 - claim.fee)
        change = tx.vout[len(pool.rows)]
        self.assertEqual((change.asset, change.value, change.script, change.nonce),
                         (FEE_ASSET, claim.change, CLAIMER, b"\x00"))
        self.assertEqual(len(tx.vout), len(pool.rows) + 2)
        # The tapscript leader states withheld 0: the claimed coins pay nothing.
        script, cb = pool.leaf("claim")
        self.assertEqual(tx.wit[0], [pc.le8(0), script, cb])
        # The rate was read for the fee coin's asset; the signer was asked for
        # the fee coin's input, still unsigned, every round.
        self.assertIn(("getfeeexchangerates",), node.calls)
        self.assertTrue(signer.calls)
        self.assertEqual({(i, tuple(w)) for i, w in signer.calls}, {(len(coins), ())})
        # It checks as a claim, the fee coin reported beside the pool's coins.
        s = pc.verify(pool, tx, node, 100)
        self.assertEqual((s["coins"], s["collected"], s["withheld"]), (3, 180_000, 0))
        self.assertEqual(s["other_inputs"], [{"input": 3, "coin": fc.outpoint(),
                                              "asset": pc.display_asset(FEE_ASSET), "amount": 100_000}])

    def test_fee_coin_with_keep_max_withholds_the_whole_cap_for_the_claimer(self):
        pool = self.tap3
        coins = pool_coins(pool, [1_000_000])
        fc = fee_coin(10_000)
        claim = pc.Claim(pool, coins, GENESIS, "max", CLAIMER, fee_coin=fc)
        tx = claim.make(FakeNode(coins + [fc]), rate=2, signer=FakeSigner())
        self.check_claim_shape(pool, claim, tx, coins, fc, withheld=pool.cap(1_000_000))
        n = len(pool.rows)
        self.assertEqual((tx.vout[n].asset, tx.vout[n].value, tx.vout[n].script),
                         (CLAIMED, pool.cap(1_000_000), CLAIMER))
        self.assertEqual((tx.vout[n + 1].asset, tx.vout[n + 1].value, tx.vout[n + 1].script),
                         (FEE_ASSET, 10_000 - claim.fee, CLAIMER))
        self.assertEqual(claim.fee, 2 * vsize(tx.hex()))
        self.assertEqual(pc.verify(pool, tx, FakeNode(coins + [fc]), 100)["withheld"], pool.cap(1_000_000))

    def test_fee_coin_without_change(self):
        pool = self.tap3
        coins = pool_coins(pool, [100_000, 50_000])
        n = len(pool.rows)
        dust = pc.dust_threshold(FEE_COIN_SCRIPT)
        self.assertEqual(dust, 14)   # (66 + 67) bytes at 100 reference atoms per kvB, rounded up

        # The coin holds the fee exactly: no change output, and without a
        # claimer's script the claim needs none.
        fc = fee_coin(700)
        claim = pc.Claim(pool, coins, GENESIS, fee_coin=fc)
        tx = claim.build(700)
        tx.wit[claim.fee_index] = list(FAKE_WITNESS)
        self.check_claim_shape(pool, claim, tx, coins, fc, withheld=0)
        self.assertEqual((claim.fee, claim.change, len(tx.vout)), (700, 0, n + 1))

        # Change below the dust threshold goes to the fee instead of an output.
        fc = fee_coin(700 + dust - 1)
        claim = pc.Claim(pool, coins, GENESIS, fee_coin=fc)
        tx = claim.build(700)
        self.assertEqual((claim.fee, claim.change, len(tx.vout)), (700 + dust - 1, 0, n + 1))
        self.assertEqual(tx.vout[-1].value, 700 + dust - 1)

        # Change at the threshold is returned, by default to the fee coin's own script.
        fc = fee_coin(700 + dust)
        claim = pc.Claim(pool, coins, GENESIS, fee_coin=fc)
        tx = claim.build(700)
        self.assertEqual((claim.fee, claim.change, len(tx.vout)), (700, dust, n + 2))
        self.assertEqual((tx.vout[n].asset, tx.vout[n].value, tx.vout[n].script),
                         (FEE_ASSET, dust, FEE_COIN_SCRIPT))

        # make() values dust at the node's exchange rate: at 1/1000 reference
        # atom per atom, 14 reference atoms are 14,000 atoms of the asset, so
        # change of 13,000 is added to the fee and the claim has no change.
        node = FakeNode(coins, rates={pc.display_asset(FEE_ASSET): pc.COIN // 1000})
        fc = fee_coin(20_000)
        node.coins[(fc.txid, fc.vout)] = fc
        claim = pc.Claim(pool, coins, GENESIS, claimer_script=CLAIMER, fee_coin=fc)
        rate = pc.fee_rate(node, FEE_ASSET)
        self.assertEqual(rate, 1000)
        probe = claim.make(node, rate=Decimal(7_000) / vsize_of_unchanged(claim), signer=FakeSigner())
        self.assertEqual(claim.dust_limit, 14_000)
        self.assertEqual((claim.fee, claim.change), (20_000, 0))
        self.assertEqual(len(probe.vout), n + 1)
        self.assertEqual(balance(probe, coins + [fc]), {CLAIMED: 0, FEE_ASSET: 0})

    def test_exact_no_change_fee(self):
        coins = pool_coins(self.tap3, [100_000])
        need = vsize_of_unchanged(pc.Claim(self.tap3, coins, GENESIS, fee_coin=fee_coin(1000)))
        fc = fee_coin(need)
        claim = pc.Claim(self.tap3, coins, GENESIS, fee_coin=fc)
        tx = claim.make(FakeNode(), rate=1, signer=FakeSigner())
        self.check_claim_shape(self.tap3, claim, tx, coins, fc, withheld=0)
        self.assertEqual((claim.fee, claim.change), (vsize(tx.hex()), 0))

    def test_no_change_one_atom_short(self):
        coins = pool_coins(self.tap3, [100_000])
        need = vsize_of_unchanged(pc.Claim(self.tap3, coins, GENESIS, fee_coin=fee_coin(1000)))
        claim = pc.Claim(self.tap3, coins, GENESIS, fee_coin=fee_coin(need - 1))
        node = FakeNode()
        with self.assertRaisesRegex(pc.Refused, "short of the fee of %d$" % need):
            claim.make(node, rate=1, signer=FakeSigner())
        last = pc.Tx.parse(node.calls[-1][1])
        self.assertEqual(last.wit[-1], FAKE_WITNESS)
        self.assertEqual(len(last.vout), len(self.tap3.rows) + 1)
        self.assertEqual(last.vout[-1].value, need - 1)

    def test_variable_witness_final_fee(self):
        coins = pool_coins(self.tap3, [100_000])
        claim = pc.Claim(self.tap3, coins, GENESIS, fee_coin=fee_coin(10_000))
        node = FakeNode()
        lengths = iter([64, 68, 72, 72])
        tx = claim.make(node, rate=1.25, signer=lambda tx, i: [bytes(next(lengths))])
        self.assertEqual(tx.wit[-1], [bytes(72)])
        self.assertEqual(node.calls[-1], ("decoderawtransaction", tx.hex()))
        self.assertGreaterEqual(tx.vout[-1].value, (5 * vsize(tx.hex()) + 3) // 4)

    def test_sizing_limit_refuses_unmeasured_candidate(self):
        coins = pool_coins(self.tap3, [100_000])
        claim = pc.Claim(self.tap3, coins, GENESIS, fee_coin=fee_coin(10_000))
        signer = FakeSigner()
        with self.assertRaisesRegex(pc.Refused, "did not converge"):
            claim.make(FakeNode(), rate=1, rounds=2, signer=signer)
        self.assertEqual(len(signer.calls), 2)

    def test_invalid_rate_before_build_or_sign(self):
        from unittest import mock
        coins = pool_coins(self.tap3, [100_000])
        for rate in (0, -1, "NaN", "Infinity"):
            claim = pc.Claim(self.tap3, coins, GENESIS, fee_coin=fee_coin(10_000))
            signer = FakeSigner()
            with self.subTest(rate=rate), mock.patch.object(claim, "build") as build:
                with self.assertRaisesRegex(pc.Refused, "fee rate"):
                    claim.make(FakeNode(), rate=rate, signer=signer)
                build.assert_not_called()
                self.assertEqual(signer.calls, [])

    def test_same_asset_with_keep(self):
        coins = pool_coins(self.tap3, [100_000], asset=FEE_ASSET)
        fc = fee_coin(10_000)
        claim = pc.Claim(self.tap3, coins, GENESIS, 500, CLAIMER, fee_coin=fc)
        node = FakeNode(coins + [fc])
        tx = claim.make(node, signer=FakeSigner())
        self.assertEqual(balance(tx, coins + [fc]), {FEE_ASSET: 0})
        self.assertEqual(pc.verify(self.tap3, tx, node, 100)["withheld"], 500)
        self.assertEqual((tx.vout[-3].script, tx.vout[-3].value), (CLAIMER, 500))
        self.assertEqual(tx.vout[-2].value + tx.vout[-1].value, fc.txout.value)

    def test_empty_fee_coin_is_refused(self):
        from unittest import mock
        import io
        node = FakeNode()
        with mock.patch.object(pc, "cli_rpc", return_value=node), \
             mock.patch.object(pc, "load_pool", return_value=self.tap3), \
             mock.patch.object(sys, "stderr", new_callable=io.StringIO) as err:
            result = pc.main(["claim", "--cli", "cli", "--record", "pool.json",
                              "--maturity", "100", "--fee-coin", "", "--dry-run"])
        self.assertEqual(result, 3)
        self.assertIn("--fee-coin expects TXID:N", err.getvalue())
        self.assertEqual(node.calls, [])

    def test_node_dust_relay_fee(self):
        coins = pool_coins(self.tap3, [100_000])
        for dust, expected in ((None, 14), ("0.00000200", 27), ("0", 0)):
            with self.subTest(dust=dust):
                claim = pc.Claim(self.tap3, coins, GENESIS, fee_coin=fee_coin(10_000))
                claim.make(FakeNode(dustrelayfee=dust), signer=FakeSigner())
                self.assertEqual(claim.dust_limit, expected)

    def test_high_precision_fee_rate_rounds_up_exactly(self):
        from decimal import Decimal
        coins = pool_coins(self.tap3, [100_000])
        fc = fee_coin(50_000)
        rate = Decimal("1.00000000000000000000000000001")
        claim = pc.Claim(self.tap3, coins, GENESIS, fee_coin=fc)
        tx = claim.make(FakeNode(coins + [fc]), rate=rate, signer=FakeSigner())
        actual_vsize = vsize(tx.hex())
        self.assertEqual(claim.fee, actual_vsize + 1)
        # Check extreme exponent/magnitude rates are refused before signing.
        calls = []
        for bad in (Decimal("1e-1000"), Decimal("1e20")):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(pc.Refused, "precision/range"):
                    pc.Claim(self.tap3, coins, GENESIS, fee_coin=fc).make(
                        FakeNode(coins + [fc]), rate=bad, signer=lambda *_: calls.append(1)
                    )
        self.assertEqual(calls, [])

    def test_malformed_cli_fee_rate_exits_via_argparse(self):
        import contextlib
        import io
        for bad in ("abc", "0", "-1", "NaN", "Infinity"):
            with self.subTest(bad=bad):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
                    pc.main(["claim", "--record", "unused.json", "--cli", "unused", "--fee-rate", bad])
                self.assertEqual(cm.exception.code, 2)
                self.assertNotIn("Traceback", err.getvalue())

    def test_repeating_node_fee_rate_is_exact(self):
        from fractions import Fraction
        # mempoolminfee=0.00001000 and exchange_rate=150_000_000 -> exact 2/3 atoms/vB.
        # Decimal division would round up to 0.6666...6667 and overcharge when vsize % 3 == 0.
        node = FakeNode(rates={pc.display_asset(FEE_ASSET): 150_000_000})
        rate = pc.fee_rate(node, FEE_ASSET)
        self.assertIsInstance(rate, Fraction)
        self.assertEqual(rate, Fraction(2, 3))
        self.assertEqual(pc._fee_ceiling(600, rate), 400)
        # Verify exact no-change acceptance through make() using a repeating rate.
        coins = pool_coins(self.tap3, [100_000])
        exact_vsize = vsize_of_unchanged(pc.Claim(self.tap3, coins, GENESIS, fee_coin=fee_coin(10_000)))
        # Choose an exchange rate giving exact_vsize * (1000 / exch_scaled) integral:
        # mempoolminfee=0.00001000 => rate = 100_000_000 / exch atoms/vB.
        # Pick exch = 3 * 50_000_000 = 150_000_000 -> rate = 2/3; add exact ceil(2 * v / 3).
        expected_fee = (2 * exact_vsize + 2) // 3
        fc = fee_coin(expected_fee)
        claim = pc.Claim(self.tap3, coins, GENESIS, fee_coin=fc)
        tx = claim.make(FakeNode(coins + [fc], rates={pc.display_asset(FEE_ASSET): 150_000_000}), signer=FakeSigner())
        self.assertEqual(claim.fee, expected_fee)
        self.assertEqual(claim.change, 0)
        self.assertEqual(vsize(tx.hex()), exact_vsize)

    def test_insufficient_fee_coin_is_refused(self):
        pool = self.tap3
        coins = pool_coins(pool, [100_000, 50_000])
        fc = fee_coin(100)
        claim = pc.Claim(pool, coins, GENESIS, claimer_script=CLAIMER, fee_coin=fc)
        with self.assertRaisesRegex(pc.Refused, "fee coin %s holds 100 of %s, short of the fee of 101"
                                    % (fc.outpoint(), pc.display_asset(FEE_ASSET))):
            claim.build(101)
        # At the node's floor the claim's own size needs more than the coin holds.
        signer = FakeSigner()
        with self.assertRaisesRegex(pc.Refused, "short of the fee"):
            claim.make(FakeNode(coins + [fc]), signer=signer)
        # The claimed coins never make up for it: nothing is withheld from them.
        with self.assertRaisesRegex(pc.Refused, "short of the fee"):
            pc.Claim(pool, coins, GENESIS, "max", CLAIMER, fee_coin=fc).build(101)

    def test_fee_coin_refusals(self):
        pool = self.tap3
        coins = pool_coins(pool, [100_000])
        confidential = pc.Coin("ee" * 32, 0, pc.TxOut(b"\x0a" + b"\x11" * 32, b"\x08" + b"\x22" * 32,
                                                      b"\x02" + b"\x33" * 32, FEE_COIN_SCRIPT), 1, False, 50)
        blinded_value = pc.Coin("ee" * 32, 0, pc.TxOut(b"\x01" + FEE_ASSET, b"\x08" + b"\x22" * 32, b"\x00",
                                                       FEE_COIN_SCRIPT), 1, False, 50)
        at_pool = pc.Coin("ee" * 32, 0, pc.TxOut.explicit(FEE_ASSET, 1000, pool.script_pubkey), 1, False, 50)
        for coin, why in [(confidential, "is confidential"), (blinded_value, "is confidential"),
                          (at_pool, "a coin of the pool's script"), (fee_coin(0), "holds nothing")]:
            with self.assertRaisesRegex(pc.Refused, why):
                pc.Claim(pool, coins, GENESIS, fee_coin=coin)
        # The twin's claim has at most 8 inputs: 8 coins claim alone, or 7 beside a fee coin.
        eight = pool_coins(pool, [10_000] * 8)
        pc.Claim(pool, eight, GENESIS)
        pc.Claim(pool, eight[:7], GENESIS, fee_coin=fee_coin(1000))
        with self.assertRaisesRegex(pc.Refused, "at most 8 inputs, so it spends at most 7 coins beside its fee coin"):
            pc.Claim(pool, eight, GENESIS, fee_coin=fee_coin(1000))

    def test_simplicity_claim_reads_the_fee_coin_as_the_last_input(self):
        from unittest import mock
        coins_seen = []

        def fake_seqc_run(_seqc, req):
            coins_seen.append(req)
            return {"executed": True, "witness_hex": "00" * 32, "program_hex": "01" * 80,
                    "cost_milli": len(req["utxos"]) * 70 * 1000}

        fc = fee_coin(50_000)
        for ver in (1, 2):
            pool = pc.Pool(record(version=ver))
            coins = pool_coins(pool, [100_000, 50_000, 70_000])
            coins_seen.clear()
            with mock.patch.object(pc.Pool, "claim_source", return_value="fn main() {}"), \
                 mock.patch.object(pc, "seqc_run", side_effect=fake_seqc_run):
                claim = pc.Claim(pool, coins, GENESIS, claimer_script=CLAIMER, fee_coin=fc)
                tx = claim.make(FakeNode(coins + [fc]), signer=FakeSigner())
            self.check_claim_shape(pool, claim, tx, coins, fc, withheld=0)
            # The program ran on the claim's inputs as they are: one coin per
            # input, in input order, the fee coin's last, its witness empty.
            for req in coins_seen:
                t = pc.Tx.parse(req["tx"])
                self.assertEqual(req["index"], 0)
                self.assertEqual(len(req["utxos"]), len(t.vin))
                self.assertEqual(req["utxos"], [c.txout.serialize().hex() for c in coins + [fc]])
                self.assertEqual(t.vin[-1][:2], [fc.txid, fc.vout])
                self.assertEqual(t.wit[-1], [])
                self.assertEqual(req["witness"]["WITHHELD"]["value"], "0")
            # 4 inputs cost 280 WU, within the 4-item witness's budget: no annex on any input.
            self.assertEqual(claim.cost, 280)
            self.assertIsNone(claim.annex_pad)
            self.assertEqual(pc.verify(pool, tx, FakeNode(coins + [fc]), 100)["withheld"], 0)

    def test_simplicity_v2_shrinks_the_pool_coins_and_keeps_the_fee_coin(self):
        from unittest import mock
        pool = pc.Pool(record(version=2))
        values = [10_000 * i for i in [15, 2, 20, 1, 18, 5, 12, 3, 19, 4, 17, 6, 16, 7, 14, 8, 13, 9, 11, 10]]
        coins = pool_coins(pool, values)
        fc = fee_coin(50_000)

        def fake_seqc_run(_seqc, req):
            return {"executed": True, "witness_hex": "00" * 32, "program_hex": "01" * 80,
                    "cost_milli": len(req["utxos"]) * 70 * 1000}

        # 14 inputs fit the budget (as in the shrink test above); the fee coin
        # takes one, so 13 coins of the pool are kept, the richest.
        with mock.patch.object(pc.Pool, "claim_source", return_value="fn main() {}"), \
             mock.patch.object(pc, "seqc_run", side_effect=fake_seqc_run):
            claim = pc.Claim(pool, coins, GENESIS, claimer_script=CLAIMER, fee_coin=fc, shrink_to_budget=True)
            tx = claim.build(500)
        self.assertEqual(len(tx.vin), 14)
        self.assertEqual(sorted(c.txout.value for c in claim.coins), [10_000 * i for i in range(8, 21)])
        self.assertEqual(tx.vin[-1][:2], [fc.txid, fc.vout])
        self.assertEqual(claim.fee_index, 13)
        self.assertLessEqual(claim.cost, claim.budget)
        tx.wit[claim.fee_index] = list(FAKE_WITNESS)
        self.check_claim_shape(pool, claim, tx, claim.coins, fc, withheld=0)

    def test_wallet_signer_takes_only_the_fee_coins_witness(self):
        pool = self.tap3
        coins = pool_coins(pool, [100_000, 50_000])
        fc = fee_coin(10_000)
        claim = pc.Claim(pool, coins, GENESIS, fee_coin=fc)
        tx = claim.build(300)
        built = [list(w) for w in tx.wit]

        def wallet(mutate=None, errors=()):
            def rpc(method, *args):
                self.assertEqual(method, "signrawtransactionwithwallet")
                t = pc.Tx.parse(args[0])
                t.wit = [[] for _ in t.vin]        # a wallet that wipes what it cannot sign
                t.wit[claim.fee_index] = list(FAKE_WITNESS)
                if mutate:
                    mutate(t)
                return {"hex": t.hex(), "complete": False, "errors": list(errors)}
            return pc.wallet_signer(rpc)

        self.assertEqual(wallet()(tx, claim.fee_index), FAKE_WITNESS)
        self.assertEqual(tx.wit, built)
        claim_errors = [{"txid": coins[0].txid, "vout": coins[0].vout, "error": "Unable to sign input"}]
        self.assertEqual(wallet(errors=claim_errors)(tx, claim.fee_index), FAKE_WITNESS)
        with self.assertRaisesRegex(pc.Refused, "cannot sign the fee coin"):
            wallet(errors=[{"txid": fc.txid, "vout": fc.vout, "error": "Input not found"}])(tx, claim.fee_index)
        with self.assertRaisesRegex(pc.Refused, "another transaction"):
            wallet(lambda t: t.vout.pop())(tx, claim.fee_index)
        with self.assertRaisesRegex(pc.Refused, "left the fee coin .* unsigned"):
            wallet(lambda t: t.wit.__setitem__(claim.fee_index, []))(tx, claim.fee_index)

    def test_dust_threshold(self):
        p2wpkh, p2pkh = FEE_COIN_SCRIPT, bytes.fromhex("76a914" + "33" * 20 + "88ac")
        p2tr = bytes.fromhex("5120" + "22" * 32)
        self.assertEqual(pc.dust_threshold(p2wpkh), 14)                      # 66 + 67 = 133 bytes
        self.assertEqual(pc.dust_threshold(p2tr), 15)                        # 77 + 67 = 144 bytes
        self.assertEqual(pc.dust_threshold(p2pkh), 22)                       # 69 + 148 = 217 bytes
        self.assertEqual(pc.dust_threshold(p2wpkh, rate=pc.COIN // 2), 28)  # an atom worth half
        self.assertEqual(pc.dust_threshold(p2wpkh, rate=pc.COIN * 3), 5)    # rounded up
        self.assertEqual(pc.dust_threshold(bytes.fromhex("6a0400000000")), 0)
        self.assertTrue(pc.is_witness_program(p2tr))
        self.assertFalse(pc.is_witness_program(p2pkh))


def vsize_of_unchanged(claim):
    """The vsize of `claim` signed, with no change output: its fee coin all fee."""
    t = claim.build(claim.fee_coin.txout.value)
    t.wit[claim.fee_index] = list(FAKE_WITNESS)
    return vsize(t.hex())


class ClaimedCoinFeeUnchanged(unittest.TestCase):
    """Without a fee coin, a claim pays its fee from what it withholds, in the
    claimed asset, exactly as before fee coins: these digests are of the
    transactions the tool built before it took a fee coin."""

    def test_claimed_coin_fee_path_is_byte_identical(self):
        from unittest import mock
        A = CLAIMED
        node = FakeNode(rates={pc.display_asset(A): pc.COIN})
        digest = lambda t: hashlib.sha256(t.serialize()).hexdigest()

        p3 = pc.Pool(record(template="sequentia/pool-split-tap3"))
        c = pc.Claim(p3, pool_coins(p3, [100_000, 50_000]), GENESIS, 500, CLAIMER)
        t = c.build(700)
        self.assertEqual(digest(t), "abb6d0c908542bda205fe7b70f206832417311efaa7ff05e4f75c4e0d768cbbf")
        self.assertEqual(len(t.vin), 2)
        self.assertEqual([(o.asset, o.value, o.script) for o in t.vout[-2:]], [(A, 500, CLAIMER), (A, 700, b"")])
        self.assertEqual((c.fee, c.withheld - c.keep, c.change, c.fee_index), (700, 700, 0, None))
        self.assertEqual(c.fee_asset, A)

        c = pc.Claim(p3, pool_coins(p3, [100_000, 50_000]), GENESIS, "max", CLAIMER)
        t = c.make(node, 2)
        self.assertEqual(digest(t), "e8f0106fb0b95fcd0749151bf76ebfe6af372dc09656bdfd79102ed61ad739b3")
        self.assertEqual(c.withheld, p3.cap(150_000))
        self.assertEqual(c.fee + c.keep, c.withheld)
        self.assertEqual(pc.verify(p3, t, FakeNode(c.coins), 100)["withheld"], c.withheld)
        self.assertNotIn("other_inputs", pc.verify(p3, t, FakeNode(c.coins), 100))

        p2 = pc.Pool(record(version=2))

        def fake(_s, req):
            return {"executed": True, "witness_hex": hashlib.sha256(req["tx"].encode()).hexdigest(),
                    "program_hex": "01" * 80, "cost_milli": 900_000}

        with mock.patch.object(pc.Pool, "claim_source", return_value="fn main() {}"), \
             mock.patch.object(pc, "seqc_run", side_effect=fake):
            c = pc.Claim(p2, pool_coins(p2, [100_000, 50_000, 70_000]), GENESIS)
            t = c.make(node, 1)
        self.assertEqual(digest(t), "577293d623529eab5c6bd0f4c37368ad102ba303aaa6dac75fca4c81f55683fd")
        self.assertEqual(c.withheld, c.fee)
        self.assertEqual((t.vout[-1].asset, t.vout[-1].value, t.vout[-1].script), (A, c.fee, b""))

    def test_the_node_floor_is_read_for_the_claimed_asset(self):
        pool = pc.Pool(record(template="sequentia/pool-split-tap3"))
        coins = pool_coins(pool, [1_000_000])
        node = FakeNode(rates={pc.display_asset(CLAIMED): pc.COIN // 2})
        c = pc.Claim(pool, coins, GENESIS)
        t = c.make(node)
        self.assertEqual(c.fee, 2 * vsize(t.hex()))   # 1 reference atom per vbyte, an atom worth half
        self.assertEqual(c.withheld, c.fee)
        self.assertEqual(len(t.vin), 1)
        self.assertEqual(balance(t, coins), {CLAIMED: 0})
        self.assertNotIn("signrawtransactionwithwallet", [m for m, *_ in node.calls])


if __name__ == "__main__":
    unittest.main()
