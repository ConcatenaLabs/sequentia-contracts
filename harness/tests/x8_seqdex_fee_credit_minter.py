"""X8: the fee credit minter (`templates/seqdex_fee_credit_minter`).

`seqdex/fee-credit-minter` version 1 holds the sole reissuance token of a fee
credit asset. Anyone mints M = floor(10,000 * B / FEE_BPS) of the credit over
2 to 16 confidential shards by paying a lot of B atoms of the quote asset to
the staker fee drip in the same transaction.

The covenant reads commitments and cannot open them: that the shards hold M of
the credit, and nothing else, is what consensus concludes from the explicit
balance the covenant checks. This test therefore makes real commitments, range
proofs and surjection proofs, with the node's `rawblindrawtransaction`, and
shows on a live node:

  1. the genesis transaction: no credit, one explicit atom of the token, which
     goes straight to the covenant at output 0;
  2. mints over 2 and 16 shards, with the fee in another asset and in the quote
     asset, each the coin of the one before it; the recipients unblind their
     shards, which are all of the one credit asset and sum to M; the drip
     spends a lot;
  3. a shard of the first mint spent in an ordinary confidential transfer;
  4. each violation refused in the mempool and in a forced block, beside a
     control the node accepts, and what consensus refuses whatever the covenant
     says: shards that hold an atom more or less than M, or one atom of the
     quote asset in place of the credit's.

Every spend's pruned program is the constant `fills.json` holds.
"""
import json
import os
import sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from simplicity import *  # noqa: E402,F401,F403
from test_framework.key import ECKey  # noqa: E402
from test_framework.messages import CAssetIssuance  # noqa: E402

J, A = "Assertion failed inside jet", "Assertion failed"
AMOUNTS = "bad-txns-in-ne-out"
SLOTS = 17
FEE = 60_000                         # atoms; a mint over 16 shards is about 21,000 vbytes
BPS, DENOM, BASE = 5, 1440, 2048
ZERO = "00" * 32


class X8(SimBase, BitcoinTestFramework):
    NAME = "x8"

    def set_test_params(self):
        self.chain_params()
        # Test drives manual drip spends directly; disable automatic block-assembly drips.
        self.extra_args[0].append("-dripstakerfees=0")

    # -- the instance ----------------------------------------------------------
    def genesis_tx(self, coin, spk=None, token_out=None):
        """Issues no credit and one atom of its token on `coin`, the atom at
        output 0. The ids depend on the coin spent and on nothing else, so the
        first call, which has no covenant yet, is how they are read."""
        outs = [self.out(1, spk or self.p2tr()[0], token_out or self.POL_OUT),
                self.out(coin.amount - FEE, self.wallet_spk(), self.POL_OUT), self.fee(FEE, self.POL_OUT)]
        tx = self.mktx([coin], outs)
        iss = CAssetIssuance()
        iss.nInflationKeys = CTxOutValue(1)
        tx.vin[0].assetIssuance = iss
        return tx

    def initialise(self):
        node = self.node
        coin = self.wallet_utxo(10 * FEE)
        ids = node.decoderawtransaction(self.genesis_tx(coin).serialize().hex())["vin"][0]["issuance"]
        self.entropy, self.credit, self.token = ids["assetEntropy"], ids["asset"], ids["token"]
        self.CREDIT_ID, self.TOKEN_ID = (bytes.fromhex(x)[::-1] for x in (self.credit, self.token))
        self.CREDIT_OUT, self.TOKEN_OUT = self.asset_out(self.credit), self.asset_out(self.token)

        mirror, desc, _, sources = load_template("seqdex_fee_credit_minter")
        text, body = sources["minter"]
        params = {"ASSET": self.X_ID.hex(), "CREDIT_ASSET": self.CREDIT_ID.hex(), "TOKEN": self.TOKEN_ID.hex(),
                  "FEE_BPS": "%016x" % BPS, "DRIP_DENOM": "%016x" % DENOM, "BASE_LOT": "%016x" % BASE}
        x = mirror.derive(desc, params, {})
        self.spk = bytes.fromhex(x["script_pubkey"])
        self.leaf = TreeLeaf(text, bytes.fromhex(body["cmr"]), bytes.fromhex(x["leaves"]["minter"]["control_block"]))
        with open(os.path.join(REPO_ROOT, "templates", "seqdex_fee_credit_minter", "fills.json")) as f:
            self.fills = json.load(f)
        assert self.fills["cmr"] == body["cmr"] and self.fills["template_hash"] == desc["template_hash"]

        mirror, drip, _, drip_sources = load_template("seqdex_fee_drip")
        d = mirror.derive(drip, {"DRIP_DENOM": "%016x" % DENOM}, {})
        self.drip_spk = bytes.fromhex(d["script_pubkey"])
        text, body = drip_sources["fee_drip"]
        self.drip_leaf = TreeLeaf(text, bytes.fromhex(body["cmr"]),
                                  bytes.fromhex(d["leaves"]["fee_drip"]["control_block"]))

        txid = self.send(self.wallet_sign(self.genesis_tx(coin, self.spk, self.TOKEN_OUT)), "genesis", extra={
            "asset": self.credit, "token": self.token, "entropy": self.entropy, "params": params,
            "address": x["address"]["elementsregtest"], "script_pubkey": self.spk.hex()})
        return self.utxo_at(txid, 0)

    # -- recipients --------------------------------------------------------------
    def recipient(self, version=None):
        """(scriptPubKey, blinding public key) of a new wallet address, or of
        a random 32-byte program of witness `version`, whose blinding key the
        wallet is given so that it can read the amount."""
        node = self.node
        if version is None:
            conf = node.getaddressinfo(node.getaddressinfo(node.getnewaddress("", "bech32"))["confidential"])
            return bytes.fromhex(conf["scriptPubKey"]), bytes.fromhex(conf["confidential_key"])
        program = compute_xonly_pubkey(generate_privkey())[0]
        key = ECKey()
        key.generate()
        public = key.get_pubkey().get_bytes()
        address = node.createblindedaddress(program_to_witness(version, program), public.hex())
        node.importblindingkey(address, key.get_bytes().hex())
        return bytes([0x50 + version if version else 0, 32]) + program, public

    # -- transactions ------------------------------------------------------------
    def build(self, coin, lot, shards, funds, fee=None, credit=None, shard_sum=None, token_to=None, drip_to=None,
              extra=(), issue=True):
        """An unblinded mint: the covenant coin, then `funds`; output 0 the
        token, output 1 the lot, the shards, `extra`, the change of each asset
        and the fee. `credit` is the reissued amount and `shard_sum` what the
        shards hold; both are M unless given."""
        m = 10_000 * lot // BPS
        credit = m if credit is None else credit
        total = credit if shard_sum is None else shard_sum
        fee_out = fee or self.Y_OUT
        outs = [self.out(1, token_to or self.spk, self.TOKEN_OUT), self.out(lot, drip_to or self.drip_spk, self.X_OUT)]
        part = total // len(shards)
        for i, (spk, key) in enumerate(shards):
            o = self.out(part if i else total - part * (len(shards) - 1), spk, self.CREDIT_OUT)
            o.nNonce = CTxOutNonce(key)
            outs.append(o)
        outs += list(extra)
        spent = {self.X_OUT: lot}
        spent[fee_out] = spent.get(fee_out, 0) + FEE
        for o in extra:
            a = bytes(o.nAsset.vchCommitment)
            spent[a] = spent.get(a, 0) + o.nValue.getAmount()
        have = {}
        for u in funds:
            a = bytes(u.txout.nAsset.vchCommitment)
            have[a] = have.get(a, 0) + u.amount
        for a, v in have.items():
            if v > spent.get(a, 0):
                outs.append(self.out(v - spent.get(a, 0), self.change_spk, a))
        outs.append(self.fee(FEE, fee_out))
        tx = self.mktx([coin] + list(funds), outs)
        if issue:
            iss = CAssetIssuance()
            iss.assetBlindingNonce = 1
            iss.assetEntropy = int(self.entropy, 16)
            iss.nAmount = CTxOutValue(credit)
            tx.vin[0].assetIssuance = iss
        tx.shards = [spk for spk, _ in shards]
        tx.fee_id = fee_out[1:]
        return tx

    def blind(self, tx):
        """Commitments and proofs for every output with a blinding key."""
        n = len(tx.vin)
        raw = self.node.rawblindrawtransaction(
            tx.serialize().hex(), [ZERO] * n, [Decimal(u.amount) / COIN for u in tx.prev],
            [bytes(u.txout.nAsset.vchCommitment[1:])[::-1].hex() for u in tx.prev], [ZERO] * n, "", False)
        out = Tx.from_hex(raw)
        self.pad(out)
        out.prev, out.shards, out.fee_id = tx.prev, tx.shards, tx.fee_id
        return out

    def witness(self, tx, slots=None):
        def slot(spk):
            return "Some((0x%s, 0x%s))" % (spk[:2].hex(), spk[2:].ljust(32, b"\x00")[:32].hex())
        named = [slot(s) for s in (tx.shards if slots is None else slots)]
        return {"ASSET": v256(self.X_ID), "CREDIT_ASSET": v256(self.CREDIT_ID), "TOKEN": v256(self.TOKEN_ID),
                "FEE_BPS": vu(BPS), "DRIP_DENOM": vu(DENOM), "BASE_LOT": vu(BASE), "FEE_ASSET": v256(tx.fee_id),
                "SHARDS": vraw("[" + ", ".join(named + ["None"] * (SLOTS - len(named))) + "]",
                               "[Option<(u16, u256)>; 17]")}

    def keep(self, tx):
        out = self.wallet_sign(tx)
        out.shards, out.fee_id = tx.shards, tx.fee_id
        return out

    def mint(self, *a, **kw):
        """An accepted mint, blinded and signed, its program the constant one."""
        tx = self.blind(self.build(*a, **kw))
        r = self.sim_satisfy(self.leaf, tx, 0, self.witness(tx))
        assert r["program_hex"] == self.fills["paths"]["mint"]["program"]
        tx = self.keep(tx)
        tx.measured = self.sim_measure(tx, 0, r)
        assert tx.measured["cost_bound_wu"] <= tx.measured["budget_wu"], tx.measured
        tx.measured.pop("program_hex")
        return tx

    def forced(self, tx, slots=None, annex=None):
        """`tx` with the constant program and the witness it would need, which
        no pruning against `tx` could make when the covenant refuses it."""
        r = seqc(self.req(self.leaf, tx, 0, self.witness(tx, slots), prune=False))
        program = bytes.fromhex(self.fills["paths"]["mint"]["program"])
        self.set_sim_wit(tx, 0, self.leaf, program, bytes.fromhex(r["witness_hex"]), annex)
        return self.keep(tx)

    def unblind(self, txid, tx, lot):
        """The recipients' view of the shards: one asset, summing to M."""
        k = len(tx.shards)
        raw = self.node.unblindrawtransaction(self.node.getrawtransaction(txid))["hex"]
        got = Tx.from_hex(raw).vout[2:2 + k]
        assert all(bytes(o.nAsset.vchCommitment) == self.CREDIT_OUT for o in got), got
        atoms = [o.nValue.getAmount() for o in got]
        assert all(v >= 1 for v in atoms) and sum(atoms) == 10_000 * lot // BPS, atoms
        for i in range(2, 2 + k):
            o = tx.vout[i]
            assert o.nAsset.vchCommitment[0] in (10, 11) and o.nValue.vchCommitment[0] in (8, 9), i
        return atoms

    def confirm(self, tx, label, lot):
        txid = self.send(tx, label, extra=dict(tx.measured))
        self.rec(label + "/shards", self.unblind(txid, tx, lot))
        coin = self.utxo_at(txid, 0)
        assert coin.spk == self.spk and coin.amount == 1
        assert bytes(coin.txout.nAsset.vchCommitment) == self.TOKEN_OUT
        return txid, coin

    # -- the test ------------------------------------------------------------------
    def run_test(self):
        self.boot()
        node = self.node
        self.rec("whitelist", self.whitelist(self.X, self.Y))
        self.change_spk = self.wallet_spk()
        coin = self.initialise()
        two = [self.recipient(), self.recipient(1)]

        # ---- two shards, the fee in another asset ----------------------------
        quote, feecoin = self.wallet_utxo(200_000, self.X), self.wallet_utxo(200_000, self.Y)
        funds = [quote, feecoin]
        good = self.mint(coin, BASE, two, funds)

        def refuse(label, expect, slots=None, annex=None, mempool=None, change=None, blind=True, **kw):
            args = dict(lot=BASE, shards=two, funds=funds)
            args.update(kw)
            tx = self.build(coin, **args)
            if blind:
                tx = self.blind(tx)
            if change:
                change(tx)
            self.reject(self.forced(tx, slots, annex), label, expect, mempool=mempool, control=good)

        m = 10_000 * BASE // BPS
        refuse("neg/one_atom_over", A, credit=m + 1)
        refuse("neg/one_atom_under", J, credit=m - 1)
        refuse("neg/lot_not_doubled", J, lot=3 * BASE)
        refuse("neg/lot_below_base", J, lot=BASE // 2)
        refuse("neg/lot_to_the_wallet", J, drip_to=self.wallet_spk())
        refuse("neg/token_to_the_wallet", J, token_to=self.wallet_spk())
        refuse("neg/explicit_shards", A, blind=False, change=self.strip_nonces)
        refuse("neg/no_reissuance", A, issue=False, blind=False, change=self.drop_shards)
        credit_out = [self.out(5, self.wallet_spk(), self.CREDIT_OUT)]
        refuse("neg/explicit_credit", J, extra=credit_out, shard_sum=m - 5)
        refuse("neg/annex", A, annex=bytes(2), mempool="Simplicity annex is larger than the program's cost needs")
        burn = [(CScript([OP_RETURN, bytes(32)]), two[0][1]), two[1]]
        refuse("neg/shard_to_op_return", J, shards=burn)
        refuse("neg/slots_swapped", J, slots=[two[1][0], two[0][0]])

        # What the covenant leaves to consensus: it accepts these programs, and
        # the balance of the commitments refuses the transactions.
        def consensus(label, tx):
            tx = self.blind(tx)
            self.sim_satisfy(self.leaf, tx, 0, self.witness(tx))
            self.reject(self.keep(tx), label, AMOUNTS, control=good)

        consensus("consensus/shards_hold_one_more", self.build(coin, BASE, two, funds, shard_sum=m + 1))
        consensus("consensus/shards_hold_one_less", self.build(coin, BASE, two, funds, shard_sum=m - 1))
        tx = self.build(coin, BASE, two, funds)
        tx.vout[3].nAsset = CTxOutAsset(self.X_OUT)
        consensus("consensus/shard_of_the_quote_asset", tx)

        # The same, with an atom of change moved into a shard so that consensus
        # balances: the covenant's own conservation refuses it.
        tx = self.build(coin, BASE, two, funds)
        tx.vout[3].nAsset = CTxOutAsset(self.X_OUT)
        tx.vout[3].nValue = CTxOutValue(1)
        tx.vout[2].nValue = CTxOutValue(m)
        change = next(o for o in tx.vout[4:] if bytes(o.nAsset.vchCommitment) == self.X_OUT)
        change.nValue = CTxOutValue(change.nValue.getAmount() - 1)
        self.reject(self.forced(self.blind(tx)), "neg/quote_atom_hidden_in_a_shard", J, control=good)

        txid, coin = self.confirm(good, "mint/2_shards", BASE)
        first_lot = self.utxo_at(txid, 1)
        assert first_lot.spk == self.drip_spk and first_lot.amount == BASE

        # ---- a shard moves like any confidential coin --------------------------
        to = node.getaddressinfo(node.getnewaddress("", "bech32"))["confidential"]
        t = node.sendtoaddress(address=to, amount=Decimal(m // 4) / COIN, assetlabel=self.credit,
                               fee_asset_label=BITCOIN_ASSET)
        self.generate(node, 1)
        assert node.getrawtransaction(t, True)["confirmations"] >= 1
        self.rec("transfer_of_a_shard", {"txid": t, "atoms": m // 4})

        # ---- sixteen shards, the fee in the quote asset -------------------------
        lot = 4 * BASE
        sixteen = [self.recipient([None, 1, 0][i % 3]) for i in range(16)]
        tx = self.mint(coin, lot, sixteen, [self.wallet_utxo(200_000, self.X)], fee=self.X_OUT)
        txid, coin = self.confirm(tx, "mint/16_shards", lot)

        # ---- three shards, several funding coins, the exact lot and no change ------
        lot = 2 * BASE
        coins = [self.wallet_utxo(lot - 96, self.X), self.wallet_utxo(96, self.X), self.wallet_utxo(FEE, self.Y)]
        tx = self.mint(coin, lot, [self.recipient() for _ in range(3)], coins)
        txid, coin = self.confirm(tx, "mint/no_change", lot)

        # ---- the drip spends the first lot --------------------------------------
        pay = -(-BASE // DENOM)
        tx = self.mktx([(first_lot, 1)], [self.out(BASE - pay, self.drip_spk, self.X_OUT), self.fee(pay, self.X_OUT)])
        r = seqc(self.req(self.drip_leaf, tx, 0, {"DRIP_DENOM": vu(DENOM)}))
        assert r["executed"], r
        self.set_sim_wit(tx, 0, self.drip_leaf, bytes.fromhex(r["program_hex"]), bytes.fromhex(r["witness_hex"]))
        self.rec("drip_of_a_lot", self.try_block(tx, "drip_of_a_lot", "mined"))

    # -- changes the negatives make ------------------------------------------------
    @staticmethod
    def strip_nonces(tx):
        for o in tx.vout:
            o.nNonce = CTxOutNonce()

    def drop_shards(self, tx):
        tx.vout = [o for o in tx.vout if bytes(o.nAsset.vchCommitment) != self.CREDIT_OUT]
        tx.wit.vtxoutwit = []
        self.pad(tx)


if __name__ == "__main__":
    X8().main()
