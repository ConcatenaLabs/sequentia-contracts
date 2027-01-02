"""X10 follows the two vault atoms on X4's anchored chain.

Fund a liquidation snapshot directly, mature its clock, resume an ordinary
contest after withholding, raise its floor, roll into a vault and close it.
X settles, Y is the vault token, AUX is collateral and Z pays fees. Two
separately funded release bonds exercise reveal and timeout. Each refusal
goes to both the mempool and a forced block beside its accepted control.
"""
import struct
from decimal import Decimal

from x4_seqdex_pool_round import X4, FEE, A, J, internal
from simplicity import (COIN, SimProg, bit_replace, compute_xonly_pubkey, generate_privkey,
                        load_template, seqc, sha256, sign_schnorr, tapdata_hash, vraw)

TOTAL, BOND, AUX_BAL = 400_000_000, 100_000_000, 200_000
FEES = 1440  # carried as the new floor on roll, flushed on close
POSITIONS = "(None, list![])"
EMPTY_BOOK = dict(BOOK=POSITIONS, COLLATERAL="(None, None, None)")


def word(b):
    return "0x" + b.hex()


def words(*values):
    return "(" + ", ".join(map(word, values)) + ")"


def tagged(name, data):
    tag = sha256(name)
    return sha256(tag + tag + data)


def pub(sk):
    return compute_xonly_pubkey(sk)[0]


def principal(prog):
    return words(prog.cmr, tapdata_hash(prog.data))


class Template:
    """Check each compiled root and each instance against the address mirror."""
    def __init__(self, t, name, leaf):
        self.sa, self.desc, _, sources = load_template(name)
        source, body = sources[leaf]
        self.leaf = leaf
        self.program = SimProg(source)
        self.cmr = self.program.cmr
        assert self.cmr.hex() == body["cmr"], name
        self.types = {w["name"]: w["type"] for w in body["witness"]}
        t.rec(name, {"cmr": body["cmr"], "commit_program_bytes": self.program.commit_bytes})

    def bind(self, **fields):
        # Numeric fields in a principal suffixed _LE are byte-swapped on
        # entry. The companions read ordinary big-endian numbers throughout.
        raw = {}
        for name, value in fields.items():
            if isinstance(value, int):
                size = int(self.types[name][1:]) // 8
                value = value.to_bytes(size, "little" if name.endswith("_LE") else "big")
            raw[name] = value
        params = {p["name"]: raw[p["name"]].hex() for p in self.desc["template"]["params"]}
        slots = {k: v.hex() for k, v in raw.items() if k not in params}
        instance = self.sa.derive(self.desc, params, slots)
        prog = self.program.with_data(b"".join(raw.values()))
        assert prog.data.hex() == instance["leaves"]["terms"]["data"]
        assert prog.spk.hex() == instance["script_pubkey"]
        assert prog.cb.hex() == instance["leaves"][self.leaf]["control_block"]
        prog.fields = {k: word(v) for k, v in raw.items()}
        prog.types = self.types
        return prog


class X10(X4):
    NAME = "x10"

    def set_test_params(self):
        super().set_test_params()

    def terms(self):
        self.vault = Template(self, "seqdex_perp_vault", "vault")
        self.contest = Template(self, "seqdex_perp_contest", "contest")
        self.liq = Template(self, "seqdex_perp_liq_contest", "liquidation")
        self.anchor = Template(self, "seqdex_perp_principal_anchor", "anchor")
        self.aux = Template(self, "seqdex_perp_aux_escrow", "escrow")
        self.clock = Template(self, "seqdex_perp_contest_clock", "clock")
        self.init = Template(self, "seqdex_perp_liq_init_clock", "clock")
        self.release = Template(self, "seqdex_solvent_release_escrow", "escrow")
        self.roots = (self.vault.cmr, self.contest.cmr, self.liq.cmr)
        self.root_hash = sha256(b"".join(self.roots))
        self.trader, self.clearing = generate_privkey(), generate_privkey()
        self.keys = pub(self.trader), pub(self.clearing)
        self.operator = pub(generate_privkey())
        self.pay_t, self.pay_l = self.wallet_spk(), self.wallet_spk()
        self.change = self.wallet_spk()
        self.chain_hash = internal(self.node.getblockhash(0))
        self.t0 = self.node.getblockchaininfo()["mediantime"] - 1200

        # perp_terms, one auxiliary balance, no pledge. Encode the commitment
        # independently of the typed opening used on the withholding path.
        self.watch = [pub(generate_privkey()) for _ in range(6)]
        signers = [(pub(generate_privkey()), sha256(b"beacon" + bytes([i]))) for i in range(7)]
        payouts = sha256(self.pay_t), sha256(self.pay_l)
        asset, catalog = self.AUX_OUT[1:], sha256(b"catalog")
        data = (b"\x01" + b"".join(self.watch) + b"".join(payouts) + struct.pack("<BQHB", 100, BOND, 10, 1)
                + asset + struct.pack("<HBHHQ", 1, 8, 8000, 9000, AUX_BAL) + bytes(47) + catalog
                + b"".join(key + beacon for key, beacon in signers) + bytes(32)
                + struct.pack("<6H", 120, 60, 30, 16, 60, 7200))
        assert len(data) == 887
        self.epoch_hash = sha256(data)
        self.opening = (f"(({words(*self.watch[:3])}, {words(*self.watch[3:])}), {words(*payouts)}, "
                        f"(100, {BOND}, 10), (Some(({word(asset)}, 1, 8, (8000, 9000), {AUX_BAL})), None), "
                        f"{word(catalog)}, [{', '.join(words(*s) for s in signers)}], {word(bytes(32))})")

    def state(self, epoch, fees=FEES):
        # perp_state, with zero realized PnL, an absent pledge (258 zero
        # bytes) and no positions. Only the state signatures cover this hash.
        trader = TOTAL // 2
        reserve = TOTAL - trader - fees
        data = (self.chain_hash + self.vault_id + struct.pack("<QQII4Q", epoch, 1, self.t0, 0,
                                                              trader, reserve, fees, 0)
                + bytes(16) + struct.pack("<BQQ", 1, 100000000, AUX_BAL) + bytes(258) + b"\x00")
        head = (f"((1, {self.t0}, 0), ({trader}, {reserve}, {fees}, 0), 0, "
                f"(Some((100000000, {AUX_BAL})), None), None, 0)")
        return head, tagged(b"SeqDEX/perp-state", data)

    def vault_fields(self, epoch, floor):
        return dict(VAULT_ID=self.vault_id, FUNDING_EPOCH_LE=epoch, EPOCH_DATA_HASH=self.epoch_hash,
                    TRADER_KEY=self.keys[0], CLEARING_KEY=self.keys[1], OPERATOR_KEY=self.operator,
                    CMR_SET_HASH=self.root_hash, EXPIRY_HEIGHT_LE=5000, EXIT_DELTA_LE=144,
                    SETTLE_ASSET=self.X_OUT[1:], SETTLE_TOTAL_LE=TOTAL, EXIT_FEE_LE=1000,
                    VAULT_TOKEN_ASSET=self.Y_OUT[1:], PLEDGE_PRESENT=0, PLEDGE_TOKEN_ASSET=bytes(32),
                    COMMITTED_FEE_FLOOR_LE=floor)

    def companion(self, epoch):
        return dict(VAULT_TOKEN_ASSET=self.Y_OUT[1:], VAULT_ID=self.vault_id, FUNDING_EPOCH=epoch)

    def companions(self, epoch):
        ids = self.companion(epoch)
        anchor = self.anchor.bind(**ids, PRINCIPAL_CMR_SET_HASH=self.root_hash)
        aux = self.aux.bind(**ids, ANCHOR_CMR=self.anchor.cmr, PRINCIPAL_CMR_SET_HASH=self.root_hash,
                            AUX_ASSET=self.AUX_OUT[1:], X_T=self.keys[0], X_L=self.keys[1])
        return anchor, aux

    def liq_clock(self, matured):
        return self.init.bind(**self.companion(7), ANCHOR_CMR=self.anchor.cmr, PRINCIPAL_CMR_SET_HASH=self.root_hash,
                              CONTEST_CLOCK_CMR=self.clock.cmr, X_T=self.keys[0], WT_T_1=self.watch[0],
                              WT_T_2=self.watch[1], WT_T_3=self.watch[2], MIN_T0=self.t0, MATURED=matured)

    def contest_clock(self, floor):
        return self.clock.bind(**self.companion(7), ANCHOR_CMR=self.anchor.cmr, PRINCIPAL_CMR_SET_HASH=self.root_hash,
                               LIQ_INIT_CLOCK_CMR=self.init.cmr, X_T=self.keys[0], X_L=self.keys[1],
                               WT_T_1=self.watch[0], WT_T_2=self.watch[1], WT_T_3=self.watch[2],
                               WT_L_1=self.watch[3], WT_L_2=self.watch[4], WT_L_3=self.watch[5], T_FLOOR=floor)

    def spend(self, inputs, outputs, locktime=0, distance=None):
        sponsor = next(self.sponsors)
        change = self.out(sponsor.amount - FEE, self.change, self.Z_OUT)
        if distance is not None:
            inputs = [(inputs[0], distance)] + inputs[1:]
            sponsor = (sponsor, distance)
        tx = self.mktx(inputs + [sponsor], outputs + [change, self.fee(FEE, self.Z_OUT)], locktime=locktime)
        tx.r = {}
        return tx

    def witness(self, prog, path, **extra):
        values = dict(prog.fields, PATH=path, **extra)
        assert values.keys() == prog.types.keys()
        return {k: vraw(v, prog.types[k]) for k, v in values.items()}

    def satisfy(self, tx, i, prog, path, **extra):
        assert tx.prev[i].spk == prog.spk
        witness = self.witness(prog, path, **extra)
        tx.r[i] = self.sim_satisfy(prog, tx, i, witness)

    def anchor_spend(self, tx, prog, current, successor=None, epoch=None):
        path = "Right(1)" if successor is None else f"Left(({epoch}, {principal(successor)}))"
        self.satisfy(tx, 1, prog, path, PRINCIPAL_CMRS=words(*self.roots), PRINCIPAL=principal(current))

    def replace(self, control, label, old, new, i=0):
        # A failed spend cannot be pruned. Keep the control's transaction and
        # pruned program, changing just one witness value at its bit offset.
        tx = self.mktx([(u, v.nSequence) for u, v in zip(control.prev, control.vin)],
                       control.vout, control.nLockTime)
        for j in control.r:
            stack = self.stack(control, j)
            if i == j:
                stack[0] = bit_replace(stack[0], old, new)
            self.setwit(tx, j, stack)
        self.reject(self.done(tx), label, J, control=control, index=i)

    def refuse_path(self, control, label, tx, i, prog, path):
        # The same branch with a different opening. Encode it without
        # pruning and run it with the control's pruned program as in X9.
        bad = self.reuse(control, tx)
        r = seqc(self.req(prog, bad, i, self.witness(prog, path), prune=False))
        assert not r["executed"]
        self.set_sim_wit(bad, i, prog, self.stack(control, i)[1], bytes.fromhex(r["witness_hex"]))
        self.reject(bad, label, J, control=control, index=i)

    def locks(self, control, label):
        distance = control.vin[0].nSequence
        assert control.nVersion == 2 and control.vin[-1].nSequence == distance
        # Both coins are already old enough. Even a mature sponsor carrying
        # the full distance cannot supply input 0's relative lock.
        for rule, seq, version, reason in [
                ("short", distance - 1, 2, J), ("version_1", distance, 1, J),
                ("disabled", 0x80000000 | distance, 2, A), ("time", 1 << 22, 2, A)]:
            inputs = list(control.prev)
            inputs[0] = (inputs[0], seq)
            inputs[-1] = (inputs[-1], distance)
            tx = self.mktx(inputs, control.vout, version=version)
            self.reject(self.reuse(control, tx), label + "/" + rule, reason, control=control)

    def snapshot(self):
        cash, = self.coins(1, self.X, TOTAL + BOND)
        token, = self.coins(1, self.Y, 2)
        collateral, = self.coins(1, self.AUX, AUX_BAL)
        self.vault_id = sha256(b"SeqDEX/perp-vault" + self.chain_hash + internal(cash.txid)
                               + struct.pack("<I", cash.vout))
        self.head, self.digest = self.state(7)
        self.anchor7, self.aux7 = self.companions(7)
        self.initial, self.mature = self.liq_clock(0), self.liq_clock(1)
        fields = self.vault_fields(7, 0)
        roots = {}
        for i in range(1, 6):
            roots[f"INDEX_{i}"] = i
            roots[f"TIME_{i}_LE"] = self.t0 + i - 1
            roots[f"ROOT_{i}"] = sha256(b"root" + bytes([i]))
        self.liquidation = self.liq.bind(**fields, STATE_DIGEST=self.digest, HOP_LE=0, CHALLENGER_BOND_BAL_LE=0,
                                         CHALLENGER_SPK_HASH=bytes(32), **roots, BTC_CREDIT_ACTIVE_T0=0)
        self.ordinary = self.contest.bind(**fields, STATE_DIGEST=self.digest, HOP_LE=1,
                                          CHALLENGER_BOND_LE=0, CHALLENGER_SPK_HASH=bytes(32))
        self.first_clock = self.contest_clock(self.t0)
        assert len(self.liquidation.data) == 589 and len(self.ordinary.data) == 403
        tx = self.spend([cash, token, collateral], [
            self.out(TOTAL + BOND, self.liquidation.spk, self.X_OUT),
            self.out(1, self.anchor7.spk, self.Y_OUT),
            self.out(1, self.initial.spk, self.Y_OUT),
            self.out(AUX_BAL, self.aux7.spk, self.AUX_OUT)])
        return self.send(self.done(tx), "fund_snapshot")

    def maturation(self, coin):
        tx = self.spend([coin], [self.out(1, self.mature.spk, self.Y_OUT)], distance=30)
        self.satisfy(tx, 0, self.initial, "Left(())")
        control = self.done(tx)
        self.locks(control, "mature")
        wrong = self.mktx([(coin, 30), (control.prev[-1], 30)], [coin.txout] + control.vout[1:])
        self.reject(self.reuse(control, wrong), "mature/unchanged", J, control=control)
        return self.utxo_at(self.ok(control, "mature/30_blocks"), 0)

    def resume(self, funding, clock):
        # The clock moved independently. Only the principal and anchor
        # must still be siblings. The trader receives the bond at output 9.
        cash, anchor, aux = [self.utxo_at(funding, i) for i in (0, 1, 3)]
        sponsor = next(self.sponsors)
        inputs = [(cash, 180), anchor, clock, aux, (sponsor, 180)]
        change = self.out((sponsor.amount - FEE) // 5, self.change, self.Z_OUT)
        outputs = [self.out(TOTAL, self.ordinary.spk, self.X_OUT), anchor.txout, change,
                   self.out(1, self.first_clock.spk, self.Y_OUT), change, aux.txout, change, change, change,
                   self.out(BOND, self.pay_t, self.X_OUT), self.fee(FEE, self.Z_OUT)]
        tx = self.mktx(inputs, outputs)
        tx.r = {}
        self.satisfy(tx, 0, self.liquidation, f"Right(Left(({POSITIONS}, None)))", HEAD=self.head,
                     TERMS=self.opening, MATURED="1", CONTEST_CMR=word(self.contest.cmr), **EMPTY_BOOK)
        self.anchor_spend(tx, self.anchor7, self.liquidation, self.ordinary, 7)
        self.satisfy(tx, 2, self.mature, f"Right(Right((1, Left({word(tapdata_hash(self.first_clock.data))}))))")
        self.satisfy(tx, 3, self.aux7, "Left(1)")
        control = self.done(tx)
        self.locks(control, "withhold")
        for label, i, amount, asset in [("bond", 9, BOND, self.X_OUT), ("collateral", 5, AUX_BAL, self.AUX_OUT)]:
            bad = list(outputs)
            bad[i] = self.out(amount, self.pay_l, asset)
            self.reject(self.reuse(control, self.mktx(inputs, bad)), "withhold/" + label, J, control=control)
        self.replace(control, "anchor/wrong_principal", tapdata_hash(self.liquidation.data),
                     tapdata_hash(self.ordinary.data), i=1)
        # Input 2 is a clock with the right token and amount, but not the anchor.
        self.refuse_path(control, "aux/clock_instead_of_anchor", self.mktx(inputs, outputs), 3, self.aux7, "Left(2)")
        return self.ok(control, "withhold/resume_at_hop_1")

    def bump(self, coin):
        now = self.t0 + 600
        self.raised = self.contest_clock(now)
        tx = self.spend([coin], [self.out(1, self.raised.spk, self.Y_OUT)], locktime=now)
        # The clock signs its outpoint (big-endian vout) and little-endian
        # time under its own tag, independent of the fee input.
        body = b"\x01" + self.chain_hash + internal(coin.txid) + struct.pack(">I", coin.vout)
        digest = tagged(b"SeqDEX/perp/clock", body + struct.pack("<I", now))
        sig = sign_schnorr(self.trader, digest)
        self.satisfy(tx, 0, self.first_clock, f"Left(({now}, Left(Left({word(sig)}))))")
        control = self.done(tx)
        self.replace(control, "bump/wrong_key", sig, sign_schnorr(self.clearing, digest))
        short = self.mktx(control.prev, control.vout, locktime=now - 1)
        self.reject(self.reuse(control, short), "bump/locktime_short", J, control=control)
        # Sign the proposed floor and commit it in the new output. The
        # transaction locktime covers it but the increase is a second short.
        early = self.mktx(control.prev, control.vout, locktime=now)
        early.vout[0] = self.out(1, self.contest_clock(now - 1).spk, self.Y_OUT)
        sig = sign_schnorr(self.trader, tagged(b"SeqDEX/perp/clock", body + struct.pack("<I", now - 1)))
        self.refuse_path(control, "bump/599_seconds", early, 0, self.first_clock,
                         f"Left(({now - 1}, Left(Left({word(sig)}))))")
        return self.utxo_at(self.ok(control, "bump/600_seconds"), 0)

    def cosign(self, digest):
        return sign_schnorr(self.trader, digest), sign_schnorr(self.clearing, digest)

    def roll(self, contest, clock):
        cash, anchor, aux = [self.utxo_at(contest, i) for i in (0, 1, 5)]
        self.anchor8, self.aux8 = self.companions(8)
        self.idle = self.vault.bind(**self.vault_fields(8, FEES))
        assert len(self.idle.data) == 327
        tx = self.spend([cash, anchor, clock, aux], [
            self.out(TOTAL, self.idle.spk, self.X_OUT), self.out(2, self.anchor8.spk, self.Y_OUT),
            self.out(AUX_BAL, self.aux8.spk, self.AUX_OUT)])
        state = self.cosign(self.digest)
        sigs = self.cosign(self.sim_sighash(self.ordinary, tx, 0))
        after = f"({word(self.epoch_hash)}, {word(self.operator)}, 5000, 144, {TOTAL}, 1000)"
        path = f"Left(({POSITIONS}, {words(*state)}, {words(*sigs)}, Right(({after}, None))))"
        self.satisfy(tx, 0, self.ordinary, path, PRINCIPAL_CMRS=words(self.vault.cmr, self.liq.cmr),
                     STATE=self.head, **EMPTY_BOOK)
        self.anchor_spend(tx, self.anchor7, self.ordinary, self.idle, 8)
        self.satisfy(tx, 2, self.raised, "Right((1, Right(Left(8))))")
        self.satisfy(tx, 3, self.aux7, "Left(1)")
        control = self.done(tx)
        self.replace(control, "contest/state_as_tx_signature", sigs[1], state[1])
        self.replace(control, "contest/wrong_principal_set", self.liq.cmr, self.vault.cmr)
        self.replace(control, "anchor/wrong_successor", tapdata_hash(self.idle.data),
                     tapdata_hash(self.ordinary.data), i=1)
        return self.ok(control, "contest/roll_and_merge", extra={"epoch": 8, "floor": FEES})

    def close(self, funding):
        cash, anchor, aux = [self.utxo_at(funding, i) for i in range(3)]
        assert cash.amount == TOTAL and anchor.amount == 2 and aux.amount == AUX_BAL
        sa, desc, _, _ = load_template("seqdex_fee_drip")
        drip = bytes.fromhex(sa.derive(desc, {"DRIP_DENOM": struct.pack(">Q", 1440).hex()}, {})["script_pubkey"])
        tx = self.spend([cash, anchor, aux], [
            self.out(TOTAL - FEES, self.pay_t, self.X_OUT), self.out(2, b"\x6a", self.Y_OUT),
            self.out(FEES, drip, self.X_OUT), self.out(AUX_BAL, self.pay_l, self.AUX_OUT)])
        head, digest = self.state(8)
        state = self.cosign(digest)
        sigs = self.cosign(self.sim_sighash(self.idle, tx, 0))
        escrow = self.cosign(self.sim_sighash(self.aux8, tx, 2))
        path = f"Left(({POSITIONS}, {words(*sigs)}, Left(None)))"
        self.satisfy(tx, 0, self.idle, path, CONTEST_CMRS=words(*self.roots[1:]),
                     STATE=f"({head}, {words(*state)})", **EMPTY_BOOK)
        self.anchor_spend(tx, self.anchor8, self.idle)
        self.satisfy(tx, 2, self.aux8, f"Right({words(*escrow)})")
        control = self.done(tx)
        self.replace(control, "vault/prior_epoch", state[0], sign_schnorr(self.trader, self.digest))
        self.replace(control, "vault/wrong_clearing", sigs[1], sigs[0])
        self.replace(control, "aux/vault_signature", escrow[0], sigs[0], i=2)
        self.replace(control, "aux/wrong_clearing", escrow[1], escrow[0], i=2)

        # Both inputs sign each changed transaction. For the lower fee
        # also sign a balanced state that agrees with the smaller drip.
        for label, amount, dest in [("divert_drip", FEES, self.pay_l), ("below_floor", FEES - 1, drip)]:
            bad = self.mktx(control.prev, control.vout)
            bad.vout[0] = self.out(TOTAL - amount, self.pay_t, self.X_OUT)
            bad.vout[2] = self.out(amount, dest, self.X_OUT)
            self.setwit(bad, 1, self.stack(control, 1))
            for i, prog, old in [(0, self.idle, sigs), (2, self.aux8, escrow)]:
                stack = self.stack(control, i)
                new = self.cosign(self.sim_sighash(prog, bad, i))
                stack[0] = bit_replace(stack[0], b"".join(old), b"".join(new))
                if i == 0 and amount != FEES:
                    # In the typed head the reserve and fee are adjacent u64s.
                    reserve = TOTAL // 2 - FEES
                    stack[0] = bit_replace(stack[0], struct.pack(">QQ", reserve, FEES),
                                           struct.pack(">QQ", TOTAL // 2 - amount, amount))
                    signed = self.cosign(self.state(8, amount)[1])
                    stack[0] = bit_replace(stack[0], b"".join(state), b"".join(signed))
                self.setwit(bad, i, stack)
            self.reject(self.done(bad), "vault/" + label, J, control=control)
        txid = self.ok(control, "vault/close_and_burn")
        assert self.utxo_at(txid, 1).spk == b"\x6a" and self.utxo_at(txid, 2).spk == drip

    def bonds(self, prog, preimage, reveal, timeout):
        # Input 0 times out to the trader at 0. Input 1 reveals to the
        # clearing maker at 2, with the sponsor's change between them.
        sponsor = next(self.sponsors)
        inputs = [(timeout, 72), reveal, (sponsor, 72)]
        outputs = [self.out(BOND, self.pay_t, self.X_OUT), self.out(sponsor.amount - FEE, self.change, self.Z_OUT),
                   self.out(BOND, self.pay_l, self.X_OUT), self.fee(FEE, self.Z_OUT)]
        tx = self.mktx(inputs, outputs)
        tx.r = {}
        self.satisfy(tx, 0, prog, "Right(())")
        self.satisfy(tx, 1, prog, f"Left({word(preimage)})")
        control = self.done(tx)
        self.locks(control, "timeout")
        self.replace(control, "reveal/wrong_preimage", preimage, bytes(32), i=1)
        for i, label in enumerate(("timeout", "reveal")):
            bad = list(outputs)
            bad[2 * i] = outputs[2 * (1 - i)]
            self.reject(self.reuse(control, self.mktx(inputs, bad)), label + "/wrong_payee", J,
                        control=control, index=i)
        short = list(outputs)
        short[0] = self.out(BOND + 1, self.pay_t, self.X_OUT)
        short[2] = self.out(BOND - 1, self.pay_l, self.X_OUT)
        self.reject(self.reuse(control, self.mktx(inputs, short)), "reveal/short", J, control=control, index=1)
        self.ok(control, "release/timeout_and_reveal")

    def run_test(self):
        self.boot(("X", "Z", "AUX"))
        # Exactly two vault atoms exist, with no reissuance token.
        self.Y = self.node.issueasset(assetamount=Decimal(2) / COIN, tokenamount=0,
                                      blind=False, fee_asset=self.POL)["asset"]
        self.generate(self.node, 1)
        self.Y_OUT = self.asset_out(self.Y)
        self.whitelist(self.Z)
        self.terms()
        self.sponsors = iter(self.coins(7, self.Z, 200_000))
        preimage = sha256(b"release")
        bond = self.release.bind(SETTLE_ASSET=self.X_OUT[1:], H_REL=sha256(preimage),
                                 CLEARING_SPK_HASH=sha256(self.pay_l), TRADER_SPK_HASH=sha256(self.pay_t))
        reveal = self.fund(bond.spk, BOND, self.X)
        timeout = self.fund(bond.spk, BOND, self.X)
        funding = self.snapshot()
        height = self.node.getblockcount()
        # A coin confirmed at height h has distance d in block h + d.
        self.mine_to(height + 29)
        clock = self.maturation(self.utxo_at(funding, 2))
        self.mine_to(height + 179)
        contest = self.resume(funding, clock)
        raised = self.bump(self.utxo_at(contest, 3))
        vault = self.roll(contest, raised)
        self.close(vault)
        self.bonds(bond, preimage, reveal, timeout)


if __name__ == "__main__":
    X10().main()
