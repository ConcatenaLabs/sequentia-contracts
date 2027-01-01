"""X9 mines two cooperative receipt spends on X4's anchored regtest chain.

X is the pledge token, Y the vault token and Z pays fees. Wallet inputs stand
in for the funding coins. Each negative is signed for its own transaction and
refused by the mempool and by a forced block beside an accepted control.
"""
import struct
from typing import NamedTuple

from x4_seqdex_pool_round import X4, FEE, J
from simplicity import (SimProg, compute_xonly_pubkey, generate_privkey, load_template,
                        seqc, sha256, sign_schnorr, v256, vraw, vu)


def word(b):
    return "0x" + b.hex()


class State(NamedTuple):
    epoch: int = 7
    credit: int = 0
    seize: int = 0
    status: int = 0
    expected: bytes = bytes(32)

    def data(self):
        return struct.pack("<QBBB", self.epoch, self.credit, self.seize, self.status) + self.expected


class X9(X4):
    NAME = "x9"

    def set_test_params(self):
        super().set_test_params()

    def terms(self):
        source, body = load_template("seqdex_btc_pledge_receipt")[3]["receipt"]
        self.program = SimProg(source)
        assert self.program.cmr.hex() == body["cmr"]
        self.types = {w["name"]: w["type"] for w in body["witness"]}
        self.rec("receipt", {"cmr": body["cmr"], "commit_program_bytes": self.program.commit_bytes})

        def root(template, leaf):
            return bytes.fromhex(load_template(template)[3][leaf][1]["cmr"])

        terms = (self.Y_OUT[1:], root("seqdex_perp_principal_anchor", "anchor"),
                 sha256(b"principals"), root("seqdex_oracle_bond_2", "bond"))
        self.binding = sha256(b"".join(terms))
        self.binding_value = "(" + ", ".join(map(word, terms)) + ")"

        # Encode PledgeStatic independently of the typed witness.
        self.trader, self.clearing = generate_privkey(), generate_privkey()
        trader, clearing = (compute_xonly_pubkey(sk)[0] for sk in (self.trader, self.clearing))
        asset, registration, coin = self.X_OUT[1:], sha256(b"registration"), sha256(b"coin")
        spk, release, vault = b"\x51\x20" + clearing, sha256(b"release"), sha256(b"vault")
        output_key = compute_xonly_pubkey(generate_privkey())[0]
        keys = [compute_xonly_pubkey(generate_privkey())[0] for _ in range(7)]
        self.static = sha256(b"\x01" + asset + registration + struct.pack("<IQ", 1, 250000)
                             + coin + struct.pack("<I", 3) + trader + clearing + bytes([len(spk)]) + spk
                             + release + struct.pack("<IIQ", 950000, 954400, 10000000000)
                             + output_key + vault + b"".join(keys))
        self.pledge = (f"({word(asset)}, ({word(registration)}, 1), 250000, ({word(coin)}, 3), "
                       f"({word(trader)}, {word(clearing)}), list![{', '.join(map(str, spk))}], "
                       f"{word(release)}, (950000, 954400), 10000000000, {word(output_key)}, "
                       f"{word(vault)}, [{', '.join(map(word, keys))}])")

    def receipt(self, state):
        data = self.static + self.binding + state.data()
        assert len(data) == 107
        return self.program.with_data(data)

    def splice(self, coin, state, vault, rebind=None, *, target=None, wrong=None, clock=None, control=None):
        """Input 1 holds the vault token. Input 2 is the receipt, recreated at output 2."""
        prog = self.receipt(state)
        assert coin.spk == prog.spk
        if rebind is None:
            step, after = "None", state._replace(status=1, expected=bytes(32))
        else:
            step, after = "Some((%d, %d, %d))" % rebind, State(*rebind)
        inputs = [self.sponsor, vault, coin]
        outputs = [
            self.out(self.sponsor.amount - FEE, self.change, self.Z_OUT),
            vault.txout,
            self.out(1, self.receipt(target or after).spk, self.X_OUT)]
        if clock:
            inputs.append(clock)
            outputs.append(clock.txout)
        tx = self.mktx(inputs, outputs + [self.fee(FEE, self.Z_OUT)])
        digest = self.sim_sighash(prog, tx, 2)
        sig_t = sign_schnorr(generate_privkey() if wrong == "trader" else self.trader, digest)
        sig_l = sign_schnorr(generate_privkey() if wrong == "clearing" else self.clearing, digest)
        path = f"Right(({self.binding_value}, 1, 2, Right(({step}, {word(sig_t)}, {word(sig_l)}))))"
        values = dict(PLEDGE_STATIC_HASH=v256(self.static), VAULT_BINDING_HASH=v256(self.binding),
                      BOUND_FUNDING_EPOCH_LE=vu(int.from_bytes(state.data()[:8], "big")),
                      CREDIT_EXPIRED=vu(state.credit, 8), SEIZE_EXPIRED=vu(state.seize, 8),
                      STATUS=vu(state.status, 8), EXPECTED_SHA_OUTPUTS=v256(state.expected),
                      PLEDGE=vraw(self.pledge, self.types["PLEDGE"]), PATH=vraw(path, self.types["PATH"]))
        if control is None:
            tx.r = {2: self.sim_satisfy(prog, tx, 2, values)}
        else:
            # A refused transaction cannot be pruned. Encode its own witness
            # and run it with the accepted control's pruned splice program.
            r = seqc(self.req(prog, tx, 2, values, prune=False))
            assert not r["executed"]
            self.set_sim_wit(tx, 2, prog, self.stack(control, 2)[1], bytes.fromhex(r["witness_hex"]))
        return self.done(tx)

    def refuse(self, label, control, *args, other_state=False, **kwargs):
        tx = self.splice(*args, control=control, **kwargs)
        self.reject(tx, label, J, control=control, index=2, other_state=other_state)

    def run_test(self):
        self.boot(("X", "Y", "Z", "OTHER"))
        self.whitelist(self.Z)
        self.terms()
        self.change = self.wallet_spk()
        self.sponsor, second_fee = self.coins(2, self.Z, 200000)
        vault, = self.coins(1, self.Y, 2)
        single, clock = self.coins(2, self.Y, 1)
        other, = self.coins(1, self.OTHER, 2)
        start, next_state = State(), State(epoch=8)
        coin = self.fund(self.receipt(start).spk, 1, self.X)
        step = (8, 0, 0)
        rebind = self.splice(coin, start, vault, step)
        for role in ("trader", "clearing"):
            self.refuse("wrong_" + role, rebind, coin, start, vault, step, wrong=role)
        self.refuse("one_atom", rebind, coin, start, single, step)
        self.refuse("split_atoms", rebind, coin, start, single, step, clock=clock)
        self.refuse("wrong_asset", rebind, coin, start, other, step)
        self.refuse("epoch_regression", rebind, coin, start, vault, (6, 0, 0))
        for label, state, flags in [("clear_credit", State(7, 1, 0), (8, 0, 0)),
                                    ("clear_seize", State(7, 1, 1), (8, 1, 0))]:
            late = self.fund(self.receipt(state).spk, 1, self.X)
            keep = self.splice(late, state, vault, (8, state.credit, state.seize))
            self.refuse(label, keep, late, state, vault, flags)
        for status, label in [(1, "released"), (2, "certified")]:
            ended = State(status=status, expected=sha256(b"outputs") if status == 2 else bytes(32))
            final = self.fund(self.receipt(ended).spk, 1, self.X)
            self.refuse(label, rebind, final, ended, vault, step, other_state=True)

        txid = self.ok(rebind, "rebind")
        vault, coin = self.utxo_at(txid, 1), self.utxo_at(txid, 2)
        assert coin.amount == 1 and coin.spk == self.receipt(next_state).spk
        self.sponsor = second_fee
        release = self.splice(coin, next_state, vault)
        self.refuse("certify", release, coin, next_state, vault, target=State(8, status=2))
        txid = self.ok(release, "release")
        final = self.utxo_at(txid, 2)
        assert final.amount == 1 and final.spk == self.receipt(State(8, status=1)).spk


if __name__ == "__main__":
    X9().main()
