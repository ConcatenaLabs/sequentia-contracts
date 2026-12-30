"""X7. Exercise both LMR contracts against real coins on elementsregtest."""
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from simplicity import *  # noqa: E402,F401,F403

ZERO = bytes(32)
FEE = 50_000
DEFAULTS = (100_000_000 * COIN, 1_000_000, 60_000_000, 12_000_000, 6_000_000)


def tree(leaves, index):
    """Sparse tree with all empty positions set to the spent marker."""
    def node(a, b):
        return sha256(b"\x01" + a + b)

    level, empty, proof = list(leaves), ZERO, []
    for _ in range(16):
        if len(level) % 2:
            level.append(empty)
        proof.append("(0x%s, %s)" % (level[index ^ 1].hex(), "true" if index & 1 else "false"))
        level = [node(a, b) for a, b in zip(level[::2], level[1::2])]
        index >>= 1
        empty = node(empty, empty)
    return level[0], vraw("[" + ", ".join(proof) + "]", "[(u256, bool); 16]")


class X7(SimBase, BitcoinTestFramework):
    NAME = "x7"

    def set_test_params(self):
        self.chain_params()

    def program(self, name):
        mirror, desc, _, sources = load_template("seqdex_lmr_" + name)
        source, body = sources[name]
        program = SimProg(source, data=ZERO)
        assert program.cmr.hex() == body["cmr"]
        self.fills[name] = dict(fills=1, cmr=body["cmr"], template_hash=desc["template_hash"], paths={})
        self.descriptors[name] = mirror, desc
        return program

    def instance(self, name, data, params, slots):
        mirror, desc = self.descriptors[name]
        expected = mirror.derive(desc, params, slots)
        prog = getattr(self, name).with_data(data)
        assert prog.spk.hex() == expected["script_pubkey"]
        assert prog.cb.hex() == expected["leaves"][name]["control_block"]
        return prog

    def spend(self, coin, prog, wit, outs, height, path=None, invalid=None, signer=None, seq=0xfffffffe):
        tx = self.mktx([(coin, seq), self.sponsor], outs + [self.fee(FEE, self.POL_OUT)], height)
        sig = sign_schnorr(signer or self.secret, self.sim_sighash(prog, tx, 0))
        values = dict(wit, SIG=vsig(sig))
        if invalid is None:
            result = self.sim_satisfy(prog, tx, 0, values)
            if path:
                name = "vault" if prog.cmr == self.vault.cmr else "vest"
                self.fills[name]["paths"][path] = dict(program=result["program_hex"],
                                                        program_bytes=result["program_bytes"], signature=True)
        else:
            # All witness fields occur before branching. Encode the invalid
            # values, then use the accepted path's pruned program on chain.
            result = seqc(self.req(prog, tx, 0, values, prune=False))
            assert not result["executed"]
            pb = invalid.wit.vtxinwit[0].scriptWitness.stack[1]
            self.set_sim_wit(tx, 0, prog, pb, bytes.fromhex(result["witness_hex"]))
        return self.wallet_sign(tx)

    def refuse(self, label, tx, control):
        self.reject(tx, label, "Assertion failed inside jet", control=control)

    def claims(self, schedule, amounts, baseline=False):
        total, cliff, first_end, duration, staking = schedule
        config, epoch = sha256(b"x7 allocation"), 7
        prefix = self.X_ID + struct.pack(">QIIII", *schedule) + config + struct.pack(">Q", epoch)
        start = cliff
        heights = (start, start + duration, start + staking)
        leaves, tranches = [], []
        for amount in amounts:
            fields = self.key + struct.pack(">QIII", amount, *heights)
            params = dict(ASSET=self.X_ID.hex(), MAKER_PUBKEY=self.key.hex(), TOTAL_CLAIM=f"{amount:016x}",
                          START_HEIGHT=f"{start:08x}", STAGE2_END=f"{heights[1]:08x}",
                          STAKING_LOCK_END=f"{heights[2]:08x}")
            vest = self.instance("vest", self.X_ID + fields, params, {})
            tranches.append(vest)
            digest = sha256(b"LMR1" + config + struct.pack(">Q", epoch) + fields + sha256(vest.spk))
            leaves.append(sha256(b"\x00" + digest))

        def vault(root):
            state = sha256(prefix + root)
            return self.instance("vault", state, {}, {"STATE": state.hex()})

        root = tree(leaves, 0)[0]
        coin = self.fund(vault(root).spk, sum(amounts), self.X)
        for i, amount in enumerate(amounts):
            self.sponsor = self.wallet_utxo(FEE)
            prog = vault(root)
            assert coin.spk == prog.spk
            old, proof = tree(leaves, i)
            assert old == root
            leaves[i] = ZERO
            root = tree(leaves, 0)[0]
            assert old != root
            witness = dict(ASSET=v256(self.X_ID), TOTAL_ALLOCATION=vu(total), CLIFF_HEIGHT=vu(cliff, 32),
                           STAGE1_END=vu(first_end, 32), STAGE2_BLOCKS=vu(duration, 32),
                           STAKING_LOCK_BLOCKS=vu(staking, 32), CONFIG_DIGEST=v256(config),
                           EPOCH_ID=vu(epoch), MERKLE_ROOT=v256(old), MAKER_PUBKEY=vpub(self.key),
                           CLAIM_AMOUNT=vu(amount), CLAIM_START=vu(start, 32), PROOF=proof)
            outs = [self.out(amount, tranches[i].spk, self.X_OUT)]
            rest = coin.amount - amount
            if rest:
                outs.append(self.out(rest, vault(root).spk, self.X_OUT))
            if baseline:
                # The pinned evaluator checks this actual UTXO at the default
                # cliff. The node still enforces absolute finality at its tip.
                future = self.spend(coin, prog, witness, outs, cliff)
                self.reject(future, "default_cliff", "bad-txns-nonfinal", mempool="non-final")
                # Exercise a product wider than 64 bits at the default
                # lock boundary using a separately funded vest coin.
                assert amount * staking > 2**64
                vested = self.fund(tranches[i].spk, amount, self.X)
                terms = dict(ASSET=v256(self.X_ID), MAKER_PUBKEY=vpub(self.key), TOTAL_CLAIM=vu(amount),
                             START_HEIGHT=vu(start, 32), STAGE2_END=vu(heights[1], 32),
                             STAKING_LOCK_END=vu(heights[2], 32))
                unlocked = amount * staking // duration
                payments = [self.out(unlocked, self.wallet_spk(), self.X_OUT),
                            self.out(amount - unlocked, tranches[i].spk, self.X_OUT)]
                partial = self.spend(vested, tranches[i], terms, payments, heights[2])
                self.reject(partial, "default_lock", "bad-txns-nonfinal", mempool="non-final")
                return

            self.mine_to(cliff)
            valid = self.spend(coin, prog, witness, outs, cliff, f"claim_{i}" if rest else f"drain_{i}")
            if i == 0:
                def bad(label, height=cliff, outputs=outs, fields=None, **kw):
                    tx = self.spend(coin, prog, dict(witness, **(fields or {})), outputs, height,
                                    invalid=valid, **kw)
                    self.refuse(label, tx, valid)

                bad("before_cliff", height=cliff - 1)
                bad("final_sequence", seq=0xffffffff)
                bad("time_instead_of_height", height=500_000_000)
                bad("wrong_key", signer=generate_privkey())
                bad("wrong_amount", fields=dict(CLAIM_AMOUNT=vu(amount + 1)))
                bad("short_payout", outputs=[self.out(amount - 1, tranches[i].spk, self.X_OUT),
                                             self.out(rest + 1, vault(root).spk, self.X_OUT)])
                bad("wrong_epoch", fields=dict(EPOCH_ID=vu(epoch + 1)))
                bad("wrong_config", fields=dict(CONFIG_DIGEST=v256(ZERO)))
                bad("wrong_vest", outputs=[self.out(amount, tranches[1].spk, self.X_OUT), outs[1]])
                bad("stale_root", outputs=[outs[0], self.out(rest, prog.spk, self.X_OUT)])
                first, first_witness = valid, witness
            if i == 1:
                replay = dict(first_witness, MERKLE_ROOT=v256(old))
                again = [self.out(amounts[0], tranches[0].spk, self.X_OUT),
                         self.out(coin.amount - amounts[0], prog.spk, self.X_OUT)]
                self.refuse("spent_leaf", self.spend(coin, prog, replay, again, cliff, invalid=first), valid)
            txid = self.send(valid, f"claim_{i}", extra=dict(old=old.hex(), new=root.hex()))
            if i == 0:
                locked = self.utxo_at(txid, 0)
            if rest:
                coin = self.utxo_at(txid, 1)
        return locked, tranches[0], heights

    def releases(self, coin, prog, heights):
        start, end, lock = heights
        total = coin.amount
        wit = dict(ASSET=v256(self.X_ID), MAKER_PUBKEY=vpub(self.key), TOTAL_CLAIM=vu(total),
                   START_HEIGHT=vu(start, 32), STAGE2_END=vu(end, 32), STAKING_LOCK_END=vu(lock, 32))
        payout = self.wallet_spk()
        for i, height in enumerate([lock, lock + 3]):
            self.sponsor = self.wallet_utxo(FEE)
            self.mine_to(height)
            unlocked = total * (height - start) // (end - start)
            pay = unlocked - (total - coin.amount)

            def partial(n, h, invalid=None):
                outs = [self.out(n, payout, self.X_OUT), self.out(coin.amount - n, prog.spk, self.X_OUT)]
                return self.spend(coin, prog, wit, outs, h, "partial", invalid)

            valid = partial(pay, height)
            if i == 0:
                self.refuse("staking_lock", partial(1, lock - 1, valid), valid)
                diverted = [self.out(pay, payout, self.X_OUT), self.out(coin.amount - pay, payout, self.X_OUT)]
                self.refuse("diverted_rest", self.spend(coin, prog, wit, diverted, height, invalid=valid), valid)
            self.reject(partial(pay + 1, height, valid), f"over_by_one_{i}", "Assertion failed", control=valid)
            coin = self.utxo_at(self.send(valid, f"release_{i}"), 1)
            assert coin.amount == total - unlocked and coin.spk == prog.spk

        self.sponsor = self.wallet_utxo(FEE)
        self.mine_to(end)
        outs = [self.out(coin.amount, payout, self.X_OUT)]
        full = self.spend(coin, prog, wit, outs, end, "full")
        wrong = self.spend(coin, prog, wit, outs, end, invalid=full, signer=generate_privkey())
        self.refuse("wrong_release_key", wrong, full)
        self.send(full, "maturity")

    def run_test(self):
        self.boot()
        self.whitelist(self.X)
        self.fills, self.descriptors = {}, {}
        self.vest, self.vault = self.program("vest"), self.program("vault")
        self.secret = generate_privkey()
        self.key = compute_xonly_pubkey(self.secret)[0]
        self.claims(DEFAULTS, [100_000 * COIN + 1], baseline=True)
        amounts = [1_000_003, 2_000_000, 3_000_000]
        cliff = self.node.getblockcount() + 5
        self.releases(*self.claims((sum(amounts), cliff, cliff + 40, 17, 6), amounts))
        for name, fills in self.fills.items():
            path = Path(REPO_ROOT) / "templates" / ("seqdex_lmr_" + name) / "fills.json"
            if os.environ.get("UPDATE_LMR_FILLS") == "1":
                path.write_text(json.dumps(fills, sort_keys=True, indent=2) + "\n")
            assert json.loads(path.read_text()) == fills


if __name__ == "__main__":
    X7().main()
