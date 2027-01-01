"""X6: the SeqDEX fills that pay the staker fee.

`seqdex/order` version 4, `seqdex/pool` version 3 and `seqdex/round-order`
version 2 by default split a fill's gross payment G: floor(G x 5 / 10,000), which is
floor(G / 2,000), to the keyless `seqdex/fee-drip` version 1 covenant, and the
rest to the maker, both in the asset the fill pays in. The covenant at input k
owns outputs 4k to 4k+3: the taker's, the maker's credit, what stays in the
covenant, and the fee. A G under 2,000 atoms owes no fee and makes no output
for one.

Every instance is derived by the Python mirror from its descriptor, and every
spend is built from `fills.json` with no compiler: the constant program of its
path, and a witness of the terms, PATH and a signature where the path has one.
The compiler prunes each path once more against the transaction it is mined in
and must give the same bytes. On a live node:

  1. an order is filled in part and in whole, two orders in one transaction,
     and refunded whole with no staker fee;
  2. a gross of 1,999 atoms is filled with no fee output, and one of 2,000
     with a fee of one atom, which relays when the network fee is in another
     asset and is dust when it is in the same one;
  3. a pool sells and buys, the fee in QUOTE and then in BASE, and its maker
     withdraws both coins with no staker fee;
  4. a round of an ask filled whole and a bid filled in part clears at one
     price, and the bid's remainder is refunded with no staker fee;
  5. the fee covenant's own program spends two fees these fills paid it, so
     the script they pay is the covenant and not only its bytes.

Every violation is refused by the mempool and in a block forced with
`generateblock`, beside a control the node accepts: a fee or a credit one atom
short, one atom moved between them, a fee left out, in another asset or at
another script, one fee for two orders, an annex, an issuance on the
covenant's input. The network fee is in an issued asset throughout."""
import json
import os
import sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from simplicity import *  # noqa: E402,F401,F403

J, A = "Assertion failed inside jet", "Assertion failed"
RELAY_ANNEX = "Simplicity annex"               # the relay rule's refusals of an annex
FEE = 30_000                                   # the network fee, in atoms of Z
FINAL, LOCKED = 0xffffffff, 0xfffffffe
DRIP_SPK = bytes.fromhex("5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c")


def ceil_div(a, b):
    return -(-a // b)


def split(gross, bps=5):
    """(the maker's credit, the staker fee) of a gross payment."""
    fee = gross * bps // 10_000
    return gross - fee, fee


def internal(display):
    return bytes.fromhex(display)[::-1]


def u64(n):
    return n.to_bytes(8, "big")


def clearing_script(base, quote, n, d):
    return b"\x6a\x4c\x50" + internal(base) + internal(quote) + u64(n) + u64(d)


def pack(s):
    s += "0" * (-len(s) % 8)
    return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))


class Instance:
    """One template's instance: its terms, script, leaf and constant programs."""

    def __init__(self, t, template, params):
        self.t, self.template = t, template
        sa, desc, _, src = t.loaded[template]
        params = {"FEE_BPS": u64(5).hex(), "FEE_SCRIPT": sha256(DRIP_SPK).hex(), **params}
        x = sa.derive(desc, params, {})
        assert t.node.getaddressinfo(x["address"]["elementsregtest"])["scriptPubKey"] == x["script_pubkey"]
        (name, (text, body)), = src.items()
        self.params, self.x, self.body = params, x, body
        self.spk = bytes.fromhex(x["script_pubkey"])
        self.terms = bytes.fromhex(x["leaves"]["terms"]["data"])
        self.leaf = TreeLeaf(text, bytes.fromhex(body["cmr"]), bytes.fromhex(x["leaves"][name]["control_block"]))
        self.paths = t.fills[template]["paths"]

    def stack(self, path, tail="", sig=b"", annex=None):
        """The witness stack of the path `fills.json` calls `path`, built with
        no compiler; `tail` is PATH's bits after the path's own."""
        p = self.paths[path]
        witness = pack(bits_of(self.terms) + p["path_bits"] + tail + bits_of(sig))
        st = [witness, bytes.fromhex(p["program"]), self.leaf.cmr, self.leaf.cb]
        return st + ([b"\x50" + annex] if annex is not None else [])

    def values(self, path, sig_name=None, sig=bytes(64)):
        """The witness values the compiler takes, for the same spend."""
        w = {}
        types = {v["name"]: v["type"] for v in self.body["witness"]}
        for name, ty in types.items():
            if name in self.params:
                raw = self.params[name]
                w[name] = vraw(str(int(raw, 16)) if ty in ("u64", "u32") else "0x" + raw, ty)
            elif ty == "Signature":
                w[name] = vsig(sig if name == sig_name else bytes(64))
        w["PATH"] = vraw(path, types["PATH"])
        return w


class X6(SimBase, BitcoinTestFramework):
    NAME = "x6"

    def set_test_params(self):
        self.chain_params()
        # Test drives manual drip spends directly; disable automatic block-assembly drips.
        self.extra_args[0].append("-dripstakerfees=0")

    # -- coins and transactions ------------------------------------------------
    def coins(self, n, asset, atoms):
        """n wallet coins of `atoms` of `asset`, in one block, locked."""
        node = self.node
        addrs = [node.getnewaddress("", "bech32") for _ in range(n)]
        txid = node.sendmany(dummy="", amounts={a: Decimal(atoms) / COIN for a in addrs},
                             output_assets={a: asset for a in addrs}, fee_asset=self.POL)
        self.generate(node, 1)
        tx = tx_from_hex(node.getrawtransaction(txid))
        spks = [bytes.fromhex(node.getaddressinfo(a)["scriptPubKey"]) for a in addrs]
        out = [Utxo(txid, i, o) for i, o in enumerate(tx.vout) if bytes(o.scriptPubKey) in spks]
        assert len(out) == n
        node.lockunspent(False, [{"txid": u.txid, "vout": u.vout} for u in out])
        return out

    def build(self, covenants, taker, slots, last=None, locktime=0, fee_asset=None, seq=None):
        """A transaction: the covenant coins, then the taker's coins; the
        outputs `slots` pins, by index, the taker's change in every free slot
        and after them, the network fee, and `last`. It always balances, so a
        negative that pays less leaves the rest with the taker."""
        fee_asset = fee_asset or self.Z_OUT
        ins = [(c, seq if seq is not None else FINAL) for c in covenants + taker]
        flows = {fee_asset: -FEE}
        for c, _ in ins:
            a = bytes(c.txout.nAsset.vchCommitment)
            flows[a] = flows.get(a, 0) + c.amount
        for o in slots.values():
            a = bytes(o.nAsset.vchCommitment)
            flows[a] = flows.get(a, 0) - o.nValue.getAmount()
        assert all(v >= 0 for v in flows.values()), flows
        change = [[a, v] for a, v in sorted(flows.items()) if v]
        free = [i for i in range(max(slots, default=-1) + 1) if i not in slots]
        while len(change) < len(free):
            big = max(change, key=lambda c: c[1])
            big[1] -= 1_000
            change.append([big[0], 1_000])
        change = [self.out(v, self.taker_spk, a) for a, v in change]
        outs = [slots[i] if i in slots else change.pop(0) for i in range(max(slots, default=-1) + 1)]
        outs += change + [self.fee(FEE, fee_asset)]
        if last is not None:
            outs.append(self.out(0, last, self.Z_OUT))
        return self.mktx(ins, outs, locktime=locktime)

    def finish(self, tx, stacks):
        """`tx` with the covenant inputs' stacks, its other inputs signed."""
        for i, st in stacks.items():
            self.setwit(tx, i, st)
        return self.wallet_sign(tx)

    def proved(self, tx, spends, label):
        """Mine `tx`. For each covenant input {i: (instance, fills.json's path,
        PATH, signature name, signature)}, the compiler's own pruned program and
        witness are the ones the transaction carries."""
        m = {}
        for i, (inst, name, path, sig_name, sig) in spends.items():
            carried = [bytes(b) for b in tx.wit.vtxinwit[i].scriptWitness.stack]
            r = seqc(self.req(inst.leaf, tx, i, inst.values(path, sig_name, sig)))
            assert r.get("executed"), r.get("exec_error")
            assert bytes.fromhex(r["program_hex"]) == carried[1], "%s: the pruned %s program differs" % (label, name)
            assert bytes.fromhex(r["witness_hex"]) == carried[0], "%s: the witness differs" % label
            d = self.sim_measure(tx, i, r)
            assert d["cost_bound_wu"] < d["budget_wu"]
            m["input_%d" % i] = {"path": name, **{k: v for k, v in d.items() if not k.endswith("_hex")}}
        m["staker_fees"] = [[i, o.nValue.getAmount()] for i, o in enumerate(tx.vout) if bytes(o.scriptPubKey) in (DRIP_SPK, self.alt_spk)]
        return self.send(tx, label, extra=m)

    def reject_annexed(self, tx, label, control, index=0):
        """The block refuses for the program's failed assertion, and the mempool
        for the same or, where the relay rule comes first, for the annex."""
        reason = self.accept(tx).get("reject-reason") or ""
        relay = reason.split("(", 1)[1].rstrip(")") if RELAY_ANNEX in reason else None
        self.reject(tx, label, A, mempool=relay, control=control, index=index)

    def with_issuance(self, tx, stacks):
        """`tx` with an issuance of a new asset on input 0, paid to the taker."""
        # The RPC wants one fee output, the last, which every build here has.
        r = self.node.rawissueasset(tx.serialize().hex(), [
            {"asset_amount": 1, "asset_address": self.node.getnewaddress("", "bech32"), "blind": False}])
        t = Tx.from_hex(r[-1]["hex"])
        self.pad(t)
        t.prev = tx.prev
        assert not t.vin[0].assetIssuance.isNull()
        return self.finish(t, stacks)

    # -- the split's violations --------------------------------------------------
    def fee_violations(self, label, make, control, credit, fee, asset, other, slot=1):
        """The refusals common to every fill. `make(slots, fee_flag)` builds and
        signs the fill with `slots` in place of the split's; `credit(atoms)` is
        the maker's output at `slot`, whose right split is (`credit.atoms`,
        `fee`)."""
        maker = credit.atoms
        drip = lambda n, a=asset, spk=DRIP_SPK: self.out(n, spk, a)
        at = slot + 2
        for name, slots, flag in (
            ("fee_one_atom_short", {slot: credit(maker), at: drip(fee - 1)}, True),
            ("fee_one_atom_over", {slot: credit(maker), at: drip(fee + 1)}, True),
            ("credit_one_atom_short", {slot: credit(maker - 1), at: drip(fee)}, True),
            ("one_atom_of_the_fee_to_the_maker", {slot: credit(maker + 1), at: drip(fee - 1)}, True),
            ("one_atom_of_the_credit_to_the_stakers", {slot: credit(maker - 1), at: drip(fee + 1)}, True),
            ("fee_kept_by_the_taker", {slot: credit(maker)}, False),
            ("fee_kept_by_the_maker", {slot: credit(maker + fee)}, False),
            ("fee_in_another_asset", {slot: credit(maker), at: drip(fee, other)}, True),
            ("fee_at_the_takers_script", {slot: credit(maker), at: drip(fee, spk=self.taker_spk)}, True),
            ("fee_one_output_late", {slot: credit(maker), at + 1: drip(fee)}, True),
        ):
            self.reject(make(slots, flag), "%s/neg_%s" % (label, name), J, control=control)

    # -- the test ----------------------------------------------------------------
    def run_test(self):
        self.boot(issue=("X", "Y", "Z"))
        node = self.node
        self.rec("whitelist", self.whitelist(self.X, self.Y, self.Z))
        self.loaded = {t: load_template(t) for t in ("seqdex_order_4", "seqdex_pool_3", "seqdex_round_order_2")}
        self.fills = {}
        for t, (_, desc, _, src) in self.loaded.items():
            with open(os.path.join(REPO_ROOT, "templates", t, "fills.json")) as f:
                self.fills[t] = json.load(f)
            (_, body), = src.values()
            assert self.fills[t]["cmr"] == body["cmr"] and self.fills[t]["template_hash"] == desc["template_hash"]
            self.rec(t, {"template_hash": desc["template_hash"], "cmr": body["cmr"], "max_cost_wu": body["max_cost_wu"]})
        sa, desc, _, _ = load_template("seqdex_fee_drip")
        drip = sa.derive(desc, {"DRIP_DENOM": u64(1440).hex()}, {})
        alt = sa.derive(desc, {"DRIP_DENOM": u64(720).hex()}, {})
        self.alt_spk = bytes.fromhex(alt["script_pubkey"])
        assert bytes.fromhex(drip["script_pubkey"]) == DRIP_SPK
        self.taker_spk = self.wallet_spk()
        self.sk = {n: generate_privkey() for n in ("refund", "maker", "clearer", "other")}
        self.pk = {n: compute_xonly_pubkey(k)[0].hex() for n, k in self.sk.items()}
        self.F = self.coins(24, self.Z, 200_000).pop
        self.orders()
        self.custom_orders()
        self.pool()
        self.round()
        self.drip(drip)

    # ======== seqdex/order version 4 ================================================
    def order(self, rate, min_lot=1_000, expiry=None, bps=5, destination=DRIP_SPK):
        maker_spk = self.wallet_spk()
        inst = Instance(self, "seqdex_order_4", {
            "ASSET_A": internal(self.X).hex(), "ASSET_B": internal(self.Y).hex(), "RATE_NUM": "%016x" % rate[0],
            "RATE_DEN": "%016x" % rate[1], "MIN_LOT": "%016x" % min_lot, "MAKER": sha256(maker_spk).hex(),
            "FEE_BPS": u64(bps).hex(), "FEE_SCRIPT": sha256(destination).hex(),
            "EXPIRY": "%08x" % (expiry or 400), "REFUND_KEY": self.pk["refund"]})
        inst.maker_spk, inst.rate = maker_spk, rate
        return inst

    def credit_of(self, inst, atoms, asset_out):
        def credit(n):
            return self.out(n, inst.maker_spk, asset_out)
        credit.atoms = atoms
        return credit

    def orders(self):
        X, Y = self.X_OUT, self.Y_OUT
        # Two numbers near 10^13, so that the products are far beyond 2^63.
        o = self.order((23_000_000_000_021, 10_000_000_000_003))
        self.rec("order", {"params": o.params, "address": o.x["address"]["elementsregtest"]})
        LOCKED_X = 9_000_000_000_000
        coin = self.fund(o.spk, LOCKED_X, self.X)
        pay = self.coins(4, self.Y, 12_000_000_000_000)
        fc = self.F()

        # ---- a partial fill ----------------------------------------------------
        fill = 4_000_000_000_001
        gross = ceil_div(fill * o.rate[0], o.rate[1])
        maker, fee = split(gross)
        credit = self.credit_of(o, maker, Y)
        rest = self.out(LOCKED_X - fill, o.spk, X)
        stack = {True: o.stack("fill"), False: o.stack("fill_no_fee")}

        def make(slots, flag=True):
            slots = {2: rest, **slots}
            return self.finish(self.build([coin], [pay[0], fc], slots), {0: stack[flag]})
        good = {1: credit(maker), 3: self.out(fee, DRIP_SPK, Y)}
        part = make(good)
        self.fee_violations("order/partial", make, part, credit, fee, Y, X)
        self.reject(make({1: self.out(maker, self.taker_spk, Y), 3: good[3]}), "order/partial/neg_credit_to_the_taker", J,
                    control=part)
        # Version 3's layout: the credit at output 2k and the remainder at 2k+1.
        self.reject(make({0: credit(maker), 1: rest, 2: self.out(fee, DRIP_SPK, Y)}),
                    "order/partial/neg_two_outputs_to_an_input", J, control=part)
        self.reject(make({**good, 2: self.out(LOCKED_X - fill, self.taker_spk, X)}),
                    "order/partial/neg_remainder_to_the_taker", J, control=part)
        nonced = self.out(fee, DRIP_SPK, Y)
        nonced.nNonce = CTxOutNonce(b"\x02" + bytes.fromhex(self.pk["other"]))
        self.reject(make({1: credit(maker), 3: nonced}), "order/partial/neg_fee_with_a_nonce", A, control=part)
        for n in (3, 1000):
            t = make(good)
            t.wit.vtxinwit[0].scriptWitness.stack.append(b"\x50" + bytes([0xab]) * (n - 1))
            self.reject_annexed(t, "order/partial/neg_annex_of_%d_bytes" % n, part)
        self.reject(self.with_issuance(self.build([coin], [pay[0], fc], {2: rest, **good}), {0: stack[True]}),
                    "order/partial/neg_issuance_on_its_input", A, control=part)
        txid = self.proved(part, {0: (o, "fill", "Left((true, true))", None, b"")}, "order/filled_in_part")
        self.fees = [self.utxo_at(txid, 3)]
        coin = self.utxo_at(txid, 2)
        assert coin.spk == o.spk and coin.amount == LOCKED_X - fill

        # ---- the rest, whole, and another order beside it at input 1 ------------
        o2 = self.order((1, 1))
        coin2 = self.fund(o2.spk, 5_000_000, self.X)
        fc = self.F()
        m1, f1 = split(ceil_div(coin.amount * o.rate[0], o.rate[1]))
        m2, f2 = split(5_000_000)
        slots = {1: self.out(m1, o.maker_spk, Y), 3: self.out(f1, DRIP_SPK, Y),
                 5: self.out(m2, o2.maker_spk, Y), 7: self.out(f2, DRIP_SPK, Y)}

        def two(changed, flag2=True):
            s = {i: x for i, x in {**slots, **changed}.items() if x is not None}
            return self.finish(self.build([coin, coin2], [pay[1], fc], s),
                               {0: o.stack("fill_whole"), 1: o2.stack("fill_whole" if flag2 else "fill_whole_no_fee")})
        pair = two({})
        together = self.out(f1 + f2, DRIP_SPK, Y)
        self.reject(two({3: together, 7: None}, False), "order/two/neg_one_fee_for_both_at_the_first", J, control=pair)
        self.reject(two({3: None, 7: together}), "order/two/neg_one_fee_for_both_at_the_second", J, control=pair)
        self.reject(two({7: None}, False), "order/two/neg_second_fee_left_out", J, control=pair, index=1)
        self.reject(two({5: None}), "order/two/neg_second_credit_left_out", J, control=pair, index=1)
        txid = self.proved(pair, {0: (o, "fill_whole", "Left((false, true))", None, b""),
                                  1: (o2, "fill_whole", "Left((false, true))", None, b"")},
                           "order/two_filled_whole_in_one_transaction")
        self.fees += [self.utxo_at(txid, 3), self.utxo_at(txid, 7)]

        # ---- 1,999 atoms owe nothing and 2,000 owe one ----------------------------
        small = self.order((1, 1), min_lot=1)
        for gross in (1_999, 2_000):
            c = self.fund(small.spk, gross, self.X)
            fc = self.F()
            maker, fee = split(gross)
            assert (maker, fee) == ((1_999, 0) if gross == 1_999 else (1_999, 1))
            paid = {1: self.out(maker, small.maker_spk, Y)}
            if fee:
                paid[3] = self.out(fee, DRIP_SPK, Y)
            name, path = ("fill_whole", "Left((false, true))") if fee else ("fill_whole_no_fee", "Left((false, false))")
            tx = self.finish(self.build([c], [pay[2 if fee else 3], fc], paid), {0: small.stack(name)})
            if fee:
                # Without its one atom, the fee is owed and not paid.
                bad = self.finish(self.build([c], [pay[2], fc], {1: paid[1]}), {0: small.stack("fill_whole_no_fee")})
                self.reject(bad, "order/neg_gross_of_2000_with_no_fee", J, control=tx)
                # Relay's dust rule reads the outputs in the network fee's asset.
                same = self.finish(self.build([c], [pay[2]], paid, fee_asset=Y), {0: small.stack(name)})
                self.try_mempool(same, "order/fee_of_1_atom_beside_a_network_fee_in_its_asset", "dust")
            else:
                zero = self.finish(self.build([c], [pay[3], fc], {**paid, 3: self.out(0, DRIP_SPK, Y)}),
                                   {0: small.stack("fill_whole")})
                # Consensus takes no zero-atom output at a script that can be
                # spent, so a fill that had to make one could never be mined.
                self.try_block(zero, "order/neg_gross_of_1999_with_a_zero_atom_fee_output", "bad-txns-in-ne-out")
                assert not any(bytes(x.scriptPubKey) == DRIP_SPK for x in tx.vout)
            self.proved(tx, {0: (small, name, path, None, b"")}, "order/gross_of_%d" % gross)

        # ---- the refund: everything back, no staker fee ---------------------------
        r = self.order((1, 1), expiry=node_height(self) + 5)
        c = self.fund(r.spk, 7_000_000, self.X)
        self.mine_to(int(r.params["EXPIRY"], 16))
        self.refund(r, c, "order/refunded_whole", X)

    def custom_orders(self):
        gross = 19_999
        for bps, pay in zip((3, 8, 0), self.coins(3, self.Y, 100_000)):
            inst = self.order((1, 1), bps=bps, destination=self.alt_spk)
            coin, fc = self.fund(inst.spk, gross, self.X), self.F()
            _, fee = split(gross, bps)
            label = "order/bps_%d" % bps

            def make(paid, destination=self.alt_spk, change=None):
                slots = {1: self.out(gross - paid, inst.maker_spk, self.Y_OUT)}
                if paid:
                    slots[3] = self.out(paid, destination, self.Y_OUT)
                stack = inst.stack("fill_whole" if paid else "fill_whole_no_fee")
                if change is not None:
                    witness = bytearray(stack[0])
                    witness[change] ^= 1
                    stack[0] = bytes(witness)
                return self.finish(self.build([coin], [pay, fc], slots), {0: stack})

            tx = make(fee)
            # The last byte contains PATH. Flip the low bit of each preceding term.
            for term, offset in (("bps", -34), ("script", -2)):
                self.reject(make(fee, change=offset), label + "_wrong_" + term, J, control=tx)
            self.reject(make(fee + 1), label + "_over", J, control=tx)
            if fee:
                self.reject(make(fee - 1), label + "_short", J, control=tx)
                self.reject(make(fee, DRIP_SPK), label + "_wrong_output", J, control=tx)
            name, path = ("fill_whole", "Left((false, true))") if fee else ("fill_whole_no_fee", "Left((false, false))")
            self.proved(tx, {0: (inst, name, path, None, b"")}, label)

    def refund(self, inst, coin, label, asset_out):
        expiry, fc = int(inst.params["EXPIRY"], 16), self.F()
        back = {0: self.out(coin.amount, inst.maker_spk, asset_out)}

        def make(sk, annex=None):
            tx = self.build([coin], [fc], back, locktime=expiry, seq=LOCKED)
            sig = sign_schnorr(self.sk[sk], self.sim_sighash(inst.leaf, tx, 0, annex=annex))
            return self.finish(tx, {0: inst.stack("refund_height", sig=sig, annex=annex)}), sig
        tx, sig = make("refund")
        assert not any(bytes(o.scriptPubKey) == DRIP_SPK for o in tx.vout)
        self.reject(make("other")[0], label + "/neg_another_key", J, control=tx)
        self.reject_annexed(make("refund", annex=b"\xab" * 2)[0], label + "/neg_annex_the_key_signed", tx)
        self.proved(tx, {0: (inst, "refund_height", "Right(())", "REFUND_SIG", sig)}, label)

    # ======== seqdex/pool version 3 =================================================
    def pool(self):
        X, Y = self.X_OUT, self.Y_OUT
        bid, ask = (9_000_000_000_007, 10_000_000_000_003), (11_000_000_000_017, 10_000_000_000_003)
        nums = {"BID_NUM": bid[0], "BID_DEN": bid[1], "ASK_NUM": ask[0], "ASK_DEN": ask[1], "MIN_LOT": 1_000_000,
                "RESERVE_BASE": 5_000_000_000, "RESERVE_QUOTE": 5_000_000_000}
        p = Instance(self, "seqdex_pool_3", {"BASE": internal(self.X).hex(), "QUOTE": internal(self.Y).hex(),
                                             "MAKER_KEY": self.pk["maker"], **{k: "%016x" % v for k, v in nums.items()}})
        self.rec("pool", {"params": p.params, "address": p.x["address"]["elementsregtest"]})
        x0 = y0 = 20_000_000_000_000
        xc, yc = self.fund(p.spk, x0, self.X), self.fund(p.spk, y0, self.Y)

        # A side: what the pool pays out, the gross, and the coins after it.
        for side, takes, pays, coin_of, amount, price in (
            ("sell", X, Y, lambda a, b: (a, b), 7_000_000_000_001, ask),
            ("buy", Y, X, lambda a, b: (b, a), 3_000_000_000_007, (bid[1], bid[0])),
        ):
            out_coin, in_coin = coin_of(xc, yc)
            gross = ceil_div(amount * price[0], price[1])
            got, fee = split(gross)
            pay, fc = self.coins(1, self.Y if side == "sell" else self.X, 20_000_000_000_000)[0], self.F()

            def credit(n, in_coin=in_coin, pays=pays):
                return self.out(in_coin.amount + n, p.spk, pays)
            credit.atoms = got
            rest = self.out(out_coin.amount - amount, p.spk, takes)

            def make(slots, flag=True, rest=rest, side=side, pay=pay, fc=fc):
                return self.finish(self.build([xc, yc], [pay, fc], {2: rest, **slots}),
                                   {0: p.stack(side if flag else side + "_no_fee"), 1: p.stack("pair")})
            good = {1: credit(got), 3: self.out(fee, DRIP_SPK, pays)}
            tx = make(good)
            self.fee_violations("pool/" + side, make, tx, credit, fee, pays, takes)
            self.reject(make({1: rest, 2: good[1], 3: good[3]}), "pool/%s/neg_the_two_coins_swapped" % side, J, control=tx)
            for i, what in ((0, "base"), (1, "quote")):
                t = make(good)
                t.wit.vtxinwit[i].scriptWitness.stack.append(b"\x50\xab\xab")
                self.reject_annexed(t, "pool/%s/neg_annex_on_the_%s_coin" % (side, what), tx, index=i)
            self.reject(self.with_issuance(self.build([xc, yc], [pay, fc], {2: rest, **good}),
                                           {0: p.stack(side), 1: p.stack("pair")}),
                        "pool/%s/neg_issuance_on_the_base_coin" % side, A, control=tx)
            path = "Left((%s, true))" % ("true" if side == "sell" else "false")
            txid = self.proved(tx, {0: (p, side, path, None, b""), 1: (p, "pair", "Right(Left(()))", None, b"")},
                               "pool/%s" % side)
            if side == "sell":
                self.fees.append(self.utxo_at(txid, 3))
            in_coin, out_coin = self.utxo_at(txid, 1), self.utxo_at(txid, 2)
            assert in_coin.spk == out_coin.spk == p.spk
            xc, yc = (out_coin, in_coin) if side == "sell" else (in_coin, out_coin)

        # ---- the maker withdraws both coins, whole, with no staker fee ------------
        fc = self.F()
        away = {0: self.out(xc.amount, self.wallet_spk(), X), 1: self.out(yc.amount, self.wallet_spk(), Y)}

        def withdraw(sk, annex=None):
            # The annex goes on the BASE coin, whose signature covers it.
            tx = self.build([xc, yc], [fc], away)
            sigs = [sign_schnorr(self.sk[sk], self.sim_sighash(p.leaf, tx, i, annex=None if i else annex)) for i in (0, 1)]
            return self.finish(tx, {i: p.stack("withdraw", sig=sigs[i], annex=None if i else annex) for i in (0, 1)}), sigs
        tx, sigs = withdraw("maker")
        assert not any(bytes(o.scriptPubKey) == DRIP_SPK for o in tx.vout)
        self.reject(withdraw("other")[0], "pool/withdraw/neg_another_key", J, control=tx)
        self.reject_annexed(withdraw("maker", annex=b"\xab" * 2)[0], "pool/withdraw/neg_annex_the_maker_signed", tx)
        self.proved(tx, {i: (p, "withdraw", "Right(Right(()))", "MAKER_SIG", sigs[i]) for i in (0, 1)}, "pool/withdrawn")

    # ======== seqdex/round-order version 2 ==========================================
    def round(self):
        X, Y = self.X_OUT, self.Y_OUT

        def order(a, b, limit, expiry):
            maker_spk = self.wallet_spk()
            inst = Instance(self, "seqdex_round_order_2", {
                "ASSET_A": internal(a).hex(), "ASSET_B": internal(b).hex(), "LIMIT_NUM": "%016x" % limit[0],
                "LIMIT_DEN": "%016x" % limit[1], "MIN_LOT": "%016x" % 1_000, "MAKER": sha256(maker_spk).hex(),
                "EXPIRY": "%08x" % expiry, "REFUND_KEY": self.pk["refund"], "CLEARER": self.pk["clearer"]})
            inst.maker_spk = maker_spk
            return inst
        expiry = node_height(self) + 30
        # 23 Y for 20 X: the ask at its limit, before the fee.
        N, D = 23, 20
        ask, bid = order(self.X, self.Y, (N, D), expiry), order(self.Y, self.X, (100, 125), expiry)
        self.rec("round", {n: {"params": o.params, "address": o.x["address"]["elementsregtest"]}
                           for n, o in (("ask", ask), ("bid", bid))})
        a, b = self.fund(ask.spk, 4_000_000, self.X), self.fund(bid.spk, 9_000_000, self.Y)
        # The bid sells what the ask is owed; the clearer's coins cover rounding.
        sold = ceil_div(4_000_000 * N, D)
        am, af = split(sold)
        bm, bf = split(ceil_div(sold * D, N))
        gap = [self.coins(1, self.X, 10_000)[0], self.coins(1, self.Y, 10_000)[0], self.F()]
        tail = "{:064b}{:064b}".format(N, D)
        good = {1: self.out(am, ask.maker_spk, Y), 3: self.out(af, DRIP_SPK, Y),
                5: self.out(bm, bid.maker_spk, X), 6: self.out(9_000_000 - sold, bid.spk, Y),
                7: self.out(bf, DRIP_SPK, X)}

        def make(changed, flag=True, sk="clearer", price=(N, D), annex=None):
            slots = {i: o for i, o in {**good, **changed}.items() if o is not None}
            tx = self.build([a, b], gap, slots, last=clearing_script(self.X, self.Y, *price))
            req = self.req(ask.leaf, tx, 0)
            if annex is not None:
                req["annex"] = annex.hex()
            digest = bytes.fromhex(seqc(req)["clearing_digest"])
            sig = sign_schnorr(self.sk[sk], digest)
            tx = self.finish(tx, {0: ask.stack("fill_whole" if flag else "fill_whole_no_fee", tail, sig, annex),
                                  1: bid.stack("fill_flip", tail, sig)})
            tx.sig = sig
            return tx
        rnd = make({})
        credit = self.credit_of(ask, am, Y)

        def ask_only(slots, flag):
            return make({1: None, 3: None, **slots}, flag)
        # Output 4 is free, so the fee one output late is only out of its slot.
        self.fee_violations("round", ask_only, rnd, credit, af, Y, X)
        self.reject(make({7: self.out(bf - 1, DRIP_SPK, X)}), "round/neg_the_bids_fee_one_atom_short", J,
                    control=rnd, index=1)
        self.reject(make({7: self.out(af, DRIP_SPK, Y)}), "round/neg_the_bids_fee_in_the_asset_it_sells", J,
                    control=rnd, index=1)
        self.reject(make({}, sk="other"), "round/neg_signed_by_another_key", J, control=rnd)
        self.reject(make({}, price=(N + 1, D)), "round/neg_another_price_published", J, control=rnd)
        self.reject_annexed(make({}, annex=b"\xab" * 2), "round/neg_annex_the_clearer_signed", rnd)
        path = lambda partial, flip: "Left((%s, (true, (%s, (%d, %d)))))" % (partial, flip, N, D)
        txid = self.proved(rnd, {0: (ask, "fill_whole", path("false", "false"), "CLEARER_SIG", rnd.sig),
                                 1: (bid, "fill_flip", path("true", "true"), "CLEARER_SIG", rnd.sig)}, "round/cleared")
        self.fees.append(self.utxo_at(txid, 3))
        rest = self.utxo_at(txid, 6)
        self.mine_to(expiry)
        self.refund(bid, rest, "round/remainder_refunded_whole", Y)

    # ======== the fee covenant spends what the fills paid it ========================
    def drip(self, inst):
        with open(os.path.join(REPO_ROOT, "templates", "seqdex_fee_drip", "fills.json")) as f:
            fills = json.load(f)
        coins = [c for c in self.fees if bytes(c.txout.nAsset.vchCommitment) == self.Y_OUT]
        self.rec("fees_paid_in_y", [[str(c), c.amount] for c in coins])
        coins = sorted(coins, key=lambda c: -c.amount)[:2]
        total = sum(c.amount for c in coins)
        released = ceil_div(total, 1_440)
        tx = self.mktx([(c, 1) for c in coins], [self.out(total - released, DRIP_SPK, self.Y_OUT),
                                                 self.fee(released, self.Y_OUT)])
        cb = bytes.fromhex(inst["leaves"]["fee_drip"]["control_block"])
        for i in range(len(coins)):
            self.setwit(tx, i, [u64(1440), bytes.fromhex(fills["paths"]["drip"]["program"]), bytes.fromhex(fills["cmr"]), cb])
        self.send(tx, "drip/two_fees_released", extra={"inputs": [c.amount for c in coins], "released": released})


def node_height(t):
    return t.node.getblockcount()


if __name__ == "__main__":
    X6().main()
