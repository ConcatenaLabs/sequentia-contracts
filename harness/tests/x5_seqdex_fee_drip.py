"""X5: the keyless staker fee drip covenant (`templates/seqdex_fee_drip`).

`seqdex/fee-drip` version 1 holds protocol fee coins in any explicit asset at
one Taproot script per denominator (default 1,440):

    P2TR(NUMS, {TapLeaf_0xbe(CMR), H_TapData(DRIP_DENOM)})

A spend aggregates 1..=16 coins at this script in one explicit asset, each at
least 1 block old by its own BIP68 sequence (transaction version >= 2) with no
annex, peg-in or issuance, summing to S >= 1 atoms:

  DRIP   2 outputs. Output 0 re-creates this script with V0 >= 1 atoms of the
         asset, and output 1 pays 1..=ceil(S / DRIP_DENOM) atoms as an explicit
         Elements fee output (empty scriptPubKey), with V0 + V1 == S.
  SWEEP  1 output, allowed only when 1 <= S <= DRIP_DENOM and every input's BIP68
         block-distance lock is at least S blocks (at most 1 atom per block):
         output 0 pays all S atoms as an explicit Elements fee output.

This test derives the address and control block from `descriptor.json` via the
Python mirror, proves on a live `sequentiad` regtest node that:
  1. a same-block respend of a fresh `StakerFeeDrip` coin (or of a rolled
     remainder at output 0) is refused by BIP68 (`non-BIP68-final` in the
     mempool, `bad-txns-nonfinal` in `generateblock`), and any sequence or
     version bypass is refused by the Simplicity program, a 512-second time
     lock that BIP68 already counts as waited out included;
  2. a 1-block-aged multi-input (`m = 16`) drip confirms in a real block, with
     the explicit Elements fee output collected in the block's coinbase, and
     every pruned spend matches `fills.json`;
  3. a dust sweep of `S = 10` atoms is refused before 10 blocks of age (both
     with `nSequence = 10` by BIP68 and with `nSequence = 9` by Simplicity)
     and confirms at age 10 blocks, collecting all 10 atoms in the coinbase;
  4. a 2-input sweep of 50 + 50 atoms waits for the smallest lock of its
     inputs: refused by BIP68 while the younger coin is 99 blocks old, refused
     by Simplicity when either input states 99 (or both state 50), and
     collected in the coinbase once both state 100 and are 100 blocks old;
  5. at 1,441 blocks of age and `nSequence = 1441`, a sweep of 1,440 atoms is
     accepted and mined, and one of 1,441 atoms is refused by the ceiling alone;
  6. every protocol violation (over-drip, `m = 17`, wrong output 0 script,
     non-fee output 1, extra output, mixed assets, foreign input, annex) is
     refused in the mempool and in `generateblock`.

The fee outputs are collected by blocks the node assembles from its mempool.
`generateblock` cannot show that: it builds its coinbase from an empty mempool
and appends the transactions afterwards, so their fees go unclaimed.
"""
import json
import os
import sys
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from simplicity import *  # noqa: E402,F401,F403

J, A = "Assertion failed inside jet", "Assertion failed"
RELAY_ANNEX = "Simplicity annex"
NONFINAL_BLOCK, NONFINAL_MEMPOOL = "bad-txns-nonfinal", "non-BIP68-final"


def ceil_div(total, denom):
    return -(-total // denom)


class X5(SimBase, BitcoinTestFramework):
    NAME = "x5"

    def set_test_params(self):
        self.chain_params()
        # Test drives manual drip spends directly; disable automatic block-assembly drips.
        self.extra_args[0].append("-dripstakerfees=0")

    def attach(self, tx, program_bytes, annex=None):
        """Attach the constant 4-item Simplicity witness stack to every input
        (plus an optional annex on input 0 for negative tests)."""
        for idx in range(len(tx.vin)):
            self.set_sim_wit(
                tx,
                idx,
                self.leaf,
                program_bytes,
                self.denom.to_bytes(8, "big"),
                annex if idx == 0 else None,
            )
        return tx

    def drip_tx(
        self,
        coins,
        fee=None,
        rem=None,
        rem_spk=None,
        rem_asset=None,
        fee_spk=b"",
        fee_asset=None,
        seqs=None,
        version=2,
        extra_outs=(),
    ):
        total = sum(c.amount for c in coins)
        fee = ceil_div(total, self.denom) if fee is None else fee
        rem = total - fee if rem is None else rem
        asset_out = self.X_OUT
        ins = [
            (c, (1 if seqs is None else (seqs[i] if isinstance(seqs, (list, tuple)) else seqs)))
            for i, c in enumerate(coins)
        ]
        fee_out = (
            self.fee(fee, fee_asset or asset_out)
            if fee_spk == b""
            else self.out(fee, fee_spk, fee_asset or asset_out)
        )
        outs = [
            self.out(rem, rem_spk if rem_spk is not None else self.spk, rem_asset or asset_out),
            fee_out,
        ] + list(extra_outs)
        return self.attach(self.mktx(ins, outs, version=version), self.drip_prog)

    def sweep_tx(self, coins, fee=None, fee_spk=b"", fee_asset=None, seqs=None, version=2):
        total = sum(c.amount for c in coins)
        fee = total if fee is None else fee
        default_seq = min(total, 0xFFFF)
        ins = [
            (
                c,
                (
                    default_seq
                    if seqs is None
                    else (seqs[i] if isinstance(seqs, (list, tuple)) else seqs)
                ),
            )
            for i, c in enumerate(coins)
        ]
        fee_out = (
            self.fee(fee, fee_asset or self.X_OUT)
            if fee_spk == b""
            else self.out(fee, fee_spk, fee_asset or self.X_OUT)
        )
        return self.attach(self.mktx(ins, [fee_out], version=version), self.sweep_prog)

    def coinbase_collected_atoms(self, block_hash, asset_hex):
        blk = self.node.getblock(block_hash, 2)
        cb_tx = blk["tx"][0]
        atoms = 0
        for vout in cb_tx["vout"]:
            if vout.get("asset") == asset_hex and "value" in vout:
                atoms += int(round(Decimal(str(vout["value"])) * COIN))
        return atoms

    def confirmations(self, coin):
        return self.node.getrawtransaction(coin.txid, True).get("confirmations", 0)

    def mine_collecting(self, tx, label, extra=None):
        """Broadcast `tx`, mine it from the mempool, and return the atoms of X
        the block's coinbase collects. `tx` is alone in the mempool, so
        every atom of X in the coinbase is its fee."""
        node = self.node
        assert node.getrawmempool() == [], node.getrawmempool()
        txid = node.sendrawtransaction(tx.serialize().hex())
        self.generate(node, 1)
        block_hash = node.getbestblockhash()
        assert txid in node.getblock(block_hash)["tx"], (label, txid, block_hash)
        collected = self.coinbase_collected_atoms(block_hash, self.X)
        self.rec(
            label,
            {
                **self.measure(tx),
                **(extra or {}),
                "txid": txid,
                "block_hash": block_hash,
                "coinbase_collected_x_atoms": collected,
            },
        )
        return collected

    def wait_out_time_lock(self, coin, units):
        """Advance the median time past until BIP68 counts a time lock of
        `units` x 512 seconds on `coin` as satisfied. The lock counts from the
        median time past of the block before the coin's."""
        node = self.node
        header = node.getblockheader(node.getrawtransaction(coin.txid, True)["blockhash"])
        coin_time = node.getblockheader(header["previousblockhash"])["mediantime"]
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        node.setmocktime(tip_time + units * 512 + 60)
        self.generate(node, 11)
        tip_mtp = node.getblockheader(node.getbestblockhash())["mediantime"]
        assert tip_mtp >= coin_time + units * 512, (tip_mtp, coin_time)
        return {"coin_time": coin_time, "tip_median_time": tip_mtp, "waited_seconds": tip_mtp - coin_time}

    def run_test(self):
        self.boot()
        node = self.node
        # Scale X and Y fee exchange rates so even a 10-atom dust sweep clears
        # standard mempool minrelaytxfee as well as block validation.
        rates = dict(self.rates0)
        rates[self.X] = 100 * COIN
        rates[self.Y] = 100 * COIN
        node.setfeeexchangerates(rates)
        self.rec("whitelist", node.getfeeexchangerates())

        self.sa, self.desc, self.vectors, self.sources = load_template("seqdex_fee_drip")
        text, body = self.sources["fee_drip"]
        self.denom = 1440
        values = {"DRIP_DENOM": vraw(str(self.denom), "u64")}
        inst = self.sa.derive(self.desc, {"DRIP_DENOM": "%016x" % self.denom}, {})
        assert inst == {k: self.vectors["addresses"][0][k] for k in inst}
        addr = inst["address"]["elementsregtest"]
        info = node.getaddressinfo(addr)
        assert info["scriptPubKey"] == inst["script_pubkey"], info

        self.spk = bytes.fromhex(inst["script_pubkey"])
        self.leaf = TreeLeaf(
            text,
            bytes.fromhex(body["cmr"]),
            bytes.fromhex(inst["leaves"]["fee_drip"]["control_block"]),
        )
        with open(os.path.join(REPO_ROOT, "templates", "seqdex_fee_drip", "fills.json")) as f:
            fills = json.load(f)
        assert fills["cmr"] == body["cmr"]
        assert fills["template_hash"] == self.desc["template_hash"]
        self.drip_prog = bytes.fromhex(fills["paths"]["drip"]["program"])
        self.sweep_prog = bytes.fromhex(fills["paths"]["sweep"]["program"])
        self.rec(
            "instance",
            {
                "template_hash": self.desc["template_hash"],
                "cmr": body["cmr"],
                "max_cost_wu": body["max_cost_wu"],
                "address": addr,
                "script_pubkey": inst["script_pubkey"],
                "control_block": inst["leaves"]["fee_drip"]["control_block"],
                "drip_program_bytes": len(self.drip_prog),
                "sweep_program_bytes": len(self.sweep_prog),
            },
        )

        pay = lambda atoms, asset_hex=None, mine=False: self.fund(
            self.spk, atoms, asset_hex or self.X, mine=mine
        )

        # ====================================================================
        # 1. Same-block respend of a fresh StakerFeeDrip coin (and of rolled
        #    output 0) is rejected by consensus BIP68 (`non-BIP68-final` /
        #    `bad-txns-nonfinal`), and sequence/version bypasses fail Simplicity.
        # ====================================================================
        fresh_txid = node.sendtoaddress(
            address=addr,
            amount=Decimal(144_000) / COIN,
            assetlabel=self.X,
            fee_asset_label=BITCOIN_ASSET,
        )
        fresh_raw = node.getrawtransaction(fresh_txid)
        c_fresh = self.utxo_of(fresh_txid, self.spk, hexraw=fresh_raw)
        drip_same_block = self.drip_tx([c_fresh])

        # Unconfirmed parent in mempool -> spending child with sequence=1 is
        # refused by mempool as `non-BIP68-final`.
        self.try_mempool(drip_same_block, "same_block_mempool_refused", NONFINAL_MEMPOOL)

        # Forcing [parent, child] together into one block via `generateblock`
        # is refused by consensus BIP68 (`bad-txns-nonfinal`).
        h_before = node.getblockcount()
        try:
            node.generateblock(
                node.getnewaddress(),
                [fresh_raw, drip_same_block.serialize().hex()],
                invalid_call=False,
            )
            raise AssertionError("same-block parent+drip unexpectedly mined")
        except JSONRPCException as e:
            err = "%s (code %s)" % (e.error["message"], e.error["code"])
            assert reason_matches(NONFINAL_BLOCK, err), err
            self.rec("same_block_generateblock_refused", {"rejected": True, "block-error": err})
        assert node.getblockcount() == h_before

        # Mine the parent (block H). Now c_fresh has 1 confirmation at H+1, so
        # drip_same_block becomes our valid control.
        self.generate(node, 1)
        r_check = self.sim_satisfy(self.leaf, self.drip_tx([c_fresh]), 0, values)
        assert bytes.fromhex(r_check["program_hex"]) == self.drip_prog
        assert r_check["witness_hex"] == "%016x" % self.denom

        # Attempting to bypass BIP68 via sequence=0, sequence=0xffffffff,
        # disable-bit 0x80000001, time-flag 0x00400001, or version=1 is refused
        # by Simplicity against the accepted control: a failed comparison is a
        # failed jet, a sequence that is no block lock takes a pruned branch.
        self.reject(
            self.drip_tx([c_fresh], seqs=0),
            "bypass_seq_0",
            J,
            control=drip_same_block,
        )
        self.reject(
            self.drip_tx([c_fresh], seqs=0xFFFFFFFF),
            "bypass_seq_final",
            A,
            control=drip_same_block,
        )
        self.reject(
            self.drip_tx([c_fresh], seqs=0x80000001),
            "bypass_seq_disabled",
            A,
            control=drip_same_block,
        )
        # The time lock is waited out first: otherwise BIP68 refuses the
        # transaction as non-final and the program never runs.
        self.rec("bypass_seq_timelock/waited", self.wait_out_time_lock(c_fresh, 1))
        self.reject(
            self.drip_tx([c_fresh], seqs=0x00400001),
            "bypass_seq_timelock",
            A,
            control=drip_same_block,
        )
        self.reject(
            self.drip_tx([c_fresh], version=1),
            "bypass_tx_version_1",
            J,
            control=drip_same_block,
        )

        # Chaining a second drip on rolled output 0 inside the SAME block is
        # also refused by `generateblock` (`bad-txns-nonfinal`).
        drip_same_hex = drip_same_block.serialize().hex()
        drip_same_block.rehash()
        c_rolled = Utxo(drip_same_block.hash, 0, drip_same_block.vout[0])
        drip_chained = self.drip_tx([c_rolled])
        try:
            node.generateblock(
                node.getnewaddress(),
                [drip_same_hex, drip_chained.serialize().hex()],
                invalid_call=False,
            )
            raise AssertionError("same-block chained drip unexpectedly mined")
        except JSONRPCException as e:
            err = "%s (code %s)" % (e.error["message"], e.error["code"])
            assert reason_matches(NONFINAL_BLOCK, err), err
            self.rec("same_block_chained_drip_refused", {"rejected": True, "block-error": err})

        # Confirm the first drip in block H+1, then confirm the chained drip in H+2.
        self.send(drip_same_block, "single_drip_h1", extra=self.sim_measure(drip_same_block, 0, r_check))
        self.send(drip_chained, "chained_drip_h2")

        # ====================================================================
        # 2. 1-block-aged multi-input (m = 16) drip confirms in a real block
        #    and its explicit FEE output is collected in coinbase; adversarial
        #    variants are refused.
        # ====================================================================
        coins16 = [pay(90_000, self.X, mine=False) for _ in range(16)]
        extra17 = pay(90_000, self.X, mine=False)
        coin_y = pay(90_000, self.Y, mine=False)
        wallet_x = self.wallet_utxo(90_000, self.X)  # mines the block that confirms them all

        drip16 = self.drip_tx(coins16)  # total = 1,440,000 -> V1 = 1,000, V0 = 1,439,000
        attacker_spk = self.wallet_spk()

        # Adversarial rejections against drip16 control:
        self.reject(
            self.drip_tx(coins16 + [extra17]),
            "too_many_inputs_17",
            J,
            control=drip16,
        )
        self.reject(
            self.drip_tx(coins16, fee=1_001, rem=1_438_999),
            "over_drip_by_1_atom",
            J,
            control=drip16,
        )
        self.reject(
            self.drip_tx(coins16, rem_spk=attacker_spk),
            "theft_output0_wrong_spk",
            J,
            control=drip16,
        )
        # Output 1 at a script instead of a fee output leaves the transaction
        # without a fee, so relay refuses it before the program runs; a block
        # holding it is refused by the program.
        no_fee = self.drip_tx(coins16, fee_spk=attacker_spk)
        assert not self.accept(no_fee)["allowed"]
        self.try_block(no_fee, "theft_output1_non_fee", J)
        self.reject(
            self.drip_tx(coins16, rem=1_438_500, extra_outs=[self.out(500, attacker_spk, self.X_OUT)]),
            "extra_output_2",
            A,
            control=drip16,
        )
        # The 16th coin in another asset, paid back out so that the transaction
        # balances in both assets and the refusal is the program's.
        total15 = sum(c.amount for c in coins16[:15])
        fee15 = ceil_div(total15, self.denom)
        self.reject(
            self.drip_tx(
                coins16[:15] + [coin_y],
                fee=fee15,
                rem=total15 - fee15,
                extra_outs=[self.out(coin_y.amount, attacker_spk, self.Y_OUT)],
            ),
            "mixed_asset_input",
            J,
            control=drip16,
        )
        # A wallet coin of the same asset as the 16th input, signed by the wallet.
        self.reject(
            self.wallet_sign(self.drip_tx(coins16[:15] + [wallet_x])),
            "foreign_input_mixed_in",
            J,
            control=drip16,
        )
        self.reject(
            self.drip_tx(coins16, seqs=[1] * 15 + [0]),
            "sibling_input_missing_csv",
            J,
            control=drip16,
        )
        annexed16 = self.drip_tx(coins16)
        self.attach(annexed16, self.drip_prog, annex=b"\xaa\xbb")
        reason = self.accept(annexed16).get("reject-reason") or ""
        relay = reason.split("(", 1)[1].rstrip(")") if RELAY_ANNEX in reason else None
        self.reject(annexed16, "annex_3_bytes", A, mempool=relay, control=drip16)

        # The mempool accepts drip16, and the block mined from the mempool
        # collects its fee of 1,000 atoms of X in the coinbase.
        self.try_mempool(drip16, "drip_16_inputs_mempool", "accepted")
        collected_16 = self.mine_collecting(drip16, "drip_16_inputs_mined")
        assert collected_16 == 1_000, f"expected 1000 atoms of X in coinbase, got {collected_16}"

        # ====================================================================
        # 3. Dust sweep of S = 10 atoms: rejected before 10 blocks of age
        #    (at 1 and 9 confirmations, and with nSequence = 9), and succeeds &
        #    confirms at age 10 blocks, collecting all 10 atoms in coinbase!
        # ====================================================================
        dust10 = pay(10, self.X, mine=False)
        at_floor = pay(1_440, self.X, mine=False)  # both for section 5
        above_dust = pay(1_441, self.X, mine=False)
        self.generate(node, 1)  # age = 1 confirmation

        sweep10 = self.sweep_tx([dust10])  # nSequence = 10
        r_sweep = seqc(self.req(self.leaf, sweep10, 0, values, True))
        assert bytes.fromhex(r_sweep["program_hex"]) == self.sweep_prog
        assert r_sweep["witness_hex"] == "%016x" % self.denom

        # Age 1 block: refused by BIP68 in mempool and in generateblock.
        self.reject(sweep10, "sweep10_at_age_1", NONFINAL_BLOCK, mempool=NONFINAL_MEMPOOL)

        # Advance 8 blocks -> age = 9 confirmations (1 block short of 10).
        self.generate(node, 8)
        self.reject(sweep10, "sweep10_at_age_9", NONFINAL_BLOCK, mempool=NONFINAL_MEMPOOL)

        # Advance 1 more block -> age = 10 confirmations!
        self.generate(node, 1)

        # Even at age >= 10, lowering nSequence to 9 fails Simplicity (`total <= min_seq`).
        self.reject(
            self.sweep_tx([dust10], seqs=9),
            "sweep10_short_seq_9",
            J,
            control=sweep10,
        )

        # The mempool accepts sweep10, and the block mined from the mempool
        # collects all 10 atoms of X in the coinbase.
        self.try_mempool(sweep10, "sweep10_at_age_10_mempool", "accepted")
        collected_sweep = self.mine_collecting(
            sweep10, "sweep10_at_age_10_mined", self.sim_measure(sweep10, 0, r_sweep)
        )
        assert collected_sweep == 10, f"expected 10 atoms of X in coinbase, got {collected_sweep}"

        # ====================================================================
        # 4. A sweep of two 50-atom coins, one confirmed a block after the
        #    other: S = 100, and the smallest lock of the inputs must reach it.
        # ====================================================================
        older = pay(50, mine=True)
        younger = pay(50, mine=True)
        pair = [older, younger]
        self.generate(node, 98)
        assert [self.confirmations(c) for c in pair] == [100, 99]

        # The older coin has waited 100 blocks, the younger one 99.
        sweep_pair = self.sweep_tx(pair)  # nSequence = 100 on both
        self.reject(sweep_pair, "sweep_pair_younger_at_age_99", NONFINAL_BLOCK, mempool=NONFINAL_MEMPOOL)

        # One more block and both have. From here BIP68 passes every sequence
        # up to 100, so what refuses a lower one is `total <= min_seq`, whichever
        # input states it; 50 on both covers each coin's own amount, not S.
        self.generate(node, 1)
        assert [self.confirmations(c) for c in pair] == [101, 100]
        for seqs, label in (
            ([100, 99], "sweep_pair_short_seq_input_1"),
            ([99, 100], "sweep_pair_short_seq_input_0"),
            ([50, 50], "sweep_pair_seq_own_amount_only"),
        ):
            self.reject(self.sweep_tx(pair, seqs=seqs), label, J, control=sweep_pair)

        for idx in range(2):
            r_pair = seqc(self.req(self.leaf, sweep_pair, idx, values, True))
            assert bytes.fromhex(r_pair["program_hex"]) == self.sweep_prog
            assert r_pair["witness_hex"] == "%016x" % self.denom
        self.try_mempool(sweep_pair, "sweep_pair_at_age_100_mempool", "accepted")
        collected_pair = self.mine_collecting(sweep_pair, "sweep_pair_at_age_100_mined")
        assert collected_pair == 100, f"expected 100 atoms of X in coinbase, got {collected_pair}"

        # ====================================================================
        # 5. The 1,440-atom ceiling on its own: both coins are 1,441 blocks old
        #    and both sweeps state nSequence = 1441, so `total <= min_seq` holds
        #    for 1,440 and for 1,441 atoms, and only the amount differs.
        # ====================================================================
        while self.confirmations(above_dust) < 1_441:
            self.generate(node, min(200, 1_441 - self.confirmations(above_dust)))
        sweep_floor = self.sweep_tx([at_floor], seqs=1_441)
        self.reject(
            self.sweep_tx([above_dust], seqs=1_441),
            "sweep_above_dust_floor_1441",
            J,
            control=sweep_floor,
            other_coin=True,
        )
        collected_floor = self.mine_collecting(sweep_floor, "sweep_at_dust_floor_1440_mined")
        assert collected_floor == 1_440, f"expected 1440 atoms of X in coinbase, got {collected_floor}"

        # Reuse both pruned programs with a different data leaf.
        self.denom = 720
        alt = self.sa.derive(self.desc, {"DRIP_DENOM": "%016x" % self.denom}, {})
        assert alt["script_pubkey"] != inst["script_pubkey"]
        self.spk = bytes.fromhex(alt["script_pubkey"])
        self.leaf = TreeLeaf(text, self.leaf.cmr, bytes.fromhex(alt["leaves"]["fee_drip"]["control_block"]))
        coin = pay(144_001, mine=True)
        control = self.drip_tx([coin])
        wrong = self.drip_tx([coin])
        self.set_sim_wit(wrong, 0, self.leaf, self.drip_prog, (719).to_bytes(8, "big"))
        self.reject(wrong, "denom720_wrong_witness", J, control=control)
        self.reject(self.drip_tx([coin], fee=202), "denom720_over_by_one", J, control=control)
        assert self.mine_collecting(control, "denom720_drip") == 201
        dust, above = pay(720), pay(721)
        self.generate(node, 721)
        sweep = self.sweep_tx([dust], seqs=721)
        self.reject(self.sweep_tx([above], seqs=721), "denom720_above_limit", J,
                    control=sweep, other_coin=True)
        assert self.mine_collecting(sweep, "denom720_sweep") == 720


if __name__ == "__main__":
    X5().main()
