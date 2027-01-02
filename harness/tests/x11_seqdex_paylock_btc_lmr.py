"""X11 spends paylocks, a Bitcoin credit minter and LMR grants on X4's chain.

The parent supplies anchor heights, not Bitcoin payment proofs. Exercise the
maker's exits and the vault's pairing check, then both minter rotations. Follow
an LMR award from the emitter through two claims to a seven-output stake split.
Every negative goes to the mempool and a forced block beside a valid control.
"""
import json
import struct
from copy import deepcopy
from decimal import Decimal
from pathlib import Path

from x4_seqdex_pool_round import X4, FEE, J, internal
from simplicity import (COIN, CScript, NUMS, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY,
                        OP_CHECKSIG, OP_DROP, REPO_ROOT, SimProg, bit_replace, compute_xonly_pubkey,
                        control_block, generate_privkey, load_template, sha256, sign_schnorr,
                        taproot_construct, vraw)

ZERO = bytes(32)
DEPTH = 16
START = 1440  # epoch 1, genesis height and cliff both zero


def word(value):
    return "0x" + value.hex()


def pub(sk):
    return compute_xonly_pubkey(sk)[0]


def tagged(tag, data):
    h = sha256(tag)
    return sha256(h + h + data)


def emission_digest(sighash, amount, root):
    return tagged(b"SeqDEX/lmr-emitter", b"\x01" + sighash + struct.pack(">IBQ", 1, DEPTH, amount) + root)


def proof(leaves, index):
    """Two adjacent awards. All other leaves are spent markers."""
    def node(a, b):
        return sha256(b"\x01" + a + b)

    siblings = [leaves[index ^ 1]]
    root, empty = node(*leaves), node(ZERO, ZERO)
    for _ in range(1, DEPTH):
        siblings.append(empty)
        root, empty = node(root, empty), node(empty, empty)
    return root, siblings + [ZERO] * (48 - DEPTH)


class Template:
    def __init__(self, t, name, leaf):
        self.mirror, self.desc, _, sources = load_template(name)
        source, body = sources[leaf]
        self.leaf = leaf
        self.program = SimProg(source)
        self.cmr = self.program.cmr
        assert self.cmr.hex() == body["cmr"], name
        self.types = {w["name"]: w["type"] for w in body["witness"]}
        t.rec(name, {"cmr": body["cmr"], "commit_program_bytes": self.program.commit_bytes})

    def encode(self, fields):
        return {k: v.to_bytes(int(self.types[k][1:]) // 8, "big") if isinstance(v, int) else v
                for k, v in fields.items()}

    def bind(self, **fields):
        raw = self.encode(fields)
        data = b"".join(raw.values())
        template = self.desc["template"]
        # The emitter and epoch vault commit a single hash of the opening.
        if [s["name"] for s in template["slots"]] == ["STATE"]:
            data = sha256(data)
            raw = {"STATE": data}
        params = {p["name"]: raw[p["name"]].hex() for p in template["params"]}
        slots = {s["name"]: raw[s["name"]].hex() for s in template["slots"]}
        instance = self.mirror.derive(self.desc, params, slots)
        prog = self.program.with_data(data)
        assert prog.spk.hex() == instance["script_pubkey"]
        assert prog.cb.hex() == instance["leaves"][self.leaf]["control_block"]
        prog.fields, prog.types = fields, self.types
        return prog


class X11(X4):
    NAME = "x11"
    # As in the node's stake vesting test, let the mempool check the
    # covenant even though the bare stake outputs are nonstandard.
    EXTRA = X4.EXTRA + ["-acceptnonstdtxn=1"]

    def set_test_params(self):
        super().set_test_params()

    def spend(self, inputs, outputs, height=0):
        tx = self.mktx(inputs + [next(self.sponsors)], outputs + [self.fee(FEE, self.Z_OUT)], height)
        tx.r = {}
        return tx

    def satisfy(self, tx, i, prog, **extra):
        assert tx.prev[i].spk == prog.spk
        values = dict(prog.fields, **extra)
        assert values.keys() == prog.types.keys()
        witness = {k: vraw(word(v) if isinstance(v, bytes) else str(v), prog.types[k])
                   for k, v in values.items()}
        tx.r[i] = self.sim_satisfy(prog, tx, i, witness)

    def replace(self, control, label, old, new, i=0):
        # A failed spend cannot be pruned. Keep the accepted program and
        # change just the field under test, even at a non-byte boundary.
        tx = deepcopy(control)
        stack = self.stack(tx, i)
        stack[0] = bit_replace(stack[0], old, new)
        self.setwit(tx, i, stack)
        self.reject(tx, label, J, control=control, index=i)

    def paylock(self, credit):
        order = Template(self, "seqdex_paylock_covenant", "order")
        vault = Template(self, "seqdex_paylock_credit_vault", "vault")
        maker, odd = compute_xonly_pubkey(self.maker)
        payout = self.wallet_spk()
        terms = dict(ASSET_A=self.X_OUT[1:], PRICE_SAT_NUM=3, PRICE_SAT_DEN=2, MIN_LOT=1000,
                     BOND_ASSET=self.Z_OUT[1:], B_MIN_RES=1000, MAKER_SPK_HASH=sha256(payout),
                     P_SELLER_PARITY=2 + odd, P_SELLER_X=maker, MAKER_KEY=maker, FEE_MODE=0,
                     B_MIN=5, FEE_SCRIPT_HASH=sha256(self.wallet_spk()), CREDIT_ASSET=internal(credit),
                     BTC_GENESIS_HEIGHT=0, PAIR_SALT=sha256(b"pair"), EXPECTED_N_TOTAL=100_000)
        # Bind the vault to the first 306 bytes, then append its script hash.
        prefix = b"".join(order.encode(terms).values())
        assert len(prefix) == 306
        safe = vault.bind(MAKER_KEY=maker, MAKER_SPK_HASH=sha256(payout),
                          TERMS_STATE_HASH=sha256(prefix), COVENANT_CMR=order.cmr)
        sale = order.bind(**terms, CREDIT_COV_HASH=sha256(safe.spk))
        cash = self.fund(sale.spk, 100_000, self.X)
        funds = self.fund(safe.spk, 150_000, credit)
        outputs = [self.out(cash.amount, payout, self.X_OUT),
                   self.out(funds.amount, payout, self.asset_out(credit))]
        tx = self.spend([cash, funds], outputs)
        sig = sign_schnorr(self.maker, self.sim_sighash(sale, tx, 0))
        self.satisfy(tx, 0, sale, PATH="Right(())", MAKER_SIG=sig, FILL=0, P_SAT=0, F_RES=0,
                     U_BTC_TXID=ZERO, U_BTC_VOUT=0, X_BTC=maker, P_BUYER=maker,
                     BUYER_BOND_SPK_HASH=ZERO, BTC_OWNER_SIG=bytes(64))
        # The order authorizes withdrawal. Input 1 checks its pairing with
        # input 0 independently, without a second maker signature.
        self.satisfy(tx, 1, safe, PATH="Left(())", MAKER_SIG=bytes(64), **terms)
        control = self.done(tx)
        self.replace(control, "order/wrong_maker", sig, sign_schnorr(generate_privkey(),
                                                                    self.sim_sighash(sale, tx, 0)))
        self.replace(control, "order/wrong_vault", sha256(safe.spk), ZERO)
        self.replace(control, "credit/wrong_salt", terms["PAIR_SALT"], ZERO, i=1)
        other, = self.coins(1, self.X, cash.amount)
        bad = self.mktx([other, funds, tx.prev[2]], tx.vout)
        self.setwit(bad, 1, self.stack(control, 1))
        self.reject(self.done(bad), "credit/no_order", J, control=control, index=1)
        self.ok(control, "order/withdraw_with_coupled_vault")

        # The maker can also recover a standalone vault at input 0.
        coin = self.fund(safe.spk, funds.amount, credit)
        tx = self.spend([coin], outputs[1:])
        sig = sign_schnorr(self.maker, self.sim_sighash(safe, tx, 0))
        self.satisfy(tx, 0, safe, PATH="Right(())", MAKER_SIG=sig, **terms)
        control = self.done(tx)
        self.replace(control, "credit/wrong_maker", sig, sign_schnorr(generate_privkey(),
                                                                     self.sim_sighash(safe, tx, 0)))
        self.ok(control, "credit/withdraw")

    def rotations(self, token):
        minter = Template(self, "seqdex_btc_credit_minter", "minter")
        asset, genesis = internal(token), internal(self.node.getblockhash(0))
        keys = [generate_privkey() for _ in range(3)]
        # Start from the first insertion in the daemon's nullifier vectors.
        path = Path(REPO_ROOT) / "templates/seqdex_btc_credit_minter/nullifier.json"
        tree = json.loads(path.read_text())
        root = bytes.fromhex(tree["steps"][0]["new_root"])
        empty = bytes.fromhex(tree["null_root_init"])
        params = dict(BTC_CREDIT_TOKEN=asset, B_MIN=5, D_CREDIT_BURY=2, GENESIS=genesis)

        def state(key, epoch=0, floor=1, null_root=root, slot=2):
            return minter.bind(**params, COMMITTEE_EPOCH_KEY=pub(key), TREE_EPOCH=epoch,
                               MIN_BTC_HEIGHT=floor, MAX_SEEN_BTC_HEIGHT=floor,
                               NULL_ROOT=null_root, NEXT_SLOT=slot)

        # The unused mint branch is pruned from both rotations.
        zeros = "[" + ", ".join([word(ZERO)] * 24) + "]"
        unused = dict(TXID=ZERO, BTC_HEIGHT=0, PAID_SAT=0, M_PAY=0, RECIPIENT_SPK_HASH=ZERO,
                      SLOT=0, LO=ZERO, HI=ZERO, SLOT_PATH=zeros, NEXT_PATH=zeros)
        first, second = state(keys[0]), state(keys[1])
        coin = self.fund(first.spk, 1, token)
        token_out = self.asset_out(token)
        tx = self.spend([coin], [self.out(1, second.spk, token_out)])
        message = genesis + struct.pack(">I", 0) + pub(keys[1])
        digest = tagged(b"SeqDEX/btc-minter-rotate-key", message)
        sig = sign_schnorr(keys[0], digest)
        self.satisfy(tx, 0, first, PATH="Right(Left(()))", NEW_KEY=pub(keys[1]),
                     NEW_MIN_BTC_HEIGHT=0, SIG=sig, **unused)
        control = self.done(tx)
        self.replace(control, "minter/wrong_committee", sig, sign_schnorr(keys[1], digest))
        # The key-only digest is independent of the transaction. It cannot
        # authorize a reset of the tree or a transfer of the token.
        reset = state(keys[1], null_root=empty, slot=1)
        for label, spk in [("reset_tree", reset.spk), ("divert_token", self.wallet_spk())]:
            bad = self.mktx(tx.prev, [self.out(1, spk, token_out), tx.vout[-1]])
            self.reject(self.reuse(control, bad), "minter/" + label, J, control=control)
        coin = self.utxo_at(self.ok(control, "minter/rotate_key"), 0)

        # ROTATE requires a tapscript verifier at input 1. Its floor is the
        # new minimum plus burial depth minus one, met by X4's parent tip.
        minimum = 2
        floor = struct.pack("<I", minimum + params["D_CREDIT_BURY"] - 1)
        script = bytes.fromhex("00c8518820") + asset + bytes.fromhex("8804") + floor + bytes.fromhex("e2e1e77551")
        tap = taproot_construct(NUMS, [("bury", script, 0xc4)])
        verifier = self.fund(tap.scriptPubKey, 1, self.X)
        after = state(keys[2], 1, minimum, empty, 1)
        tx = self.spend([coin, verifier], [self.out(1, after.spk, token_out),
                                          self.out(1, self.wallet_spk(), self.X_OUT)])
        message = genesis + struct.pack(">I", 0) + pub(keys[2]) + struct.pack(">I", minimum)
        digest = tagged(b"SeqDEX/btc-minter-rotate", message)
        sig = sign_schnorr(keys[1], digest)
        self.satisfy(tx, 0, second, PATH="Right(Right(()))", NEW_KEY=pub(keys[2]),
                     NEW_MIN_BTC_HEIGHT=minimum, SIG=sig, **unused)
        self.setwit(tx, 1, [script, control_block(tap, "bury")])
        tx.wit.vtxinwit[1].peginWitness.stack = [b"\x02" + floor]
        control = self.done(tx)
        self.replace(control, "minter/old_committee", sig, sign_schnorr(keys[0], digest))
        other, = self.coins(1, self.X, 1)
        bad = self.mktx([coin, other, tx.prev[2]], tx.vout)
        self.reject(self.reuse(control, bad), "minter/no_verifier", J, control=control)
        coin = self.utxo_at(self.ok(control, "minter/rotate_epoch"), 0)
        assert coin.spk == after.spk and coin.amount == 1

    def resign(self, control, label, prog, key, sig, outputs=None, height=None, award=None):
        """Sign a changed LMR transaction so the signature itself still holds."""
        tx = self.mktx(control.prev, outputs if outputs is not None else control.vout,
                       height if height is not None else control.nLockTime)
        digest = self.sim_sighash(prog, tx, 0)
        stack = self.stack(control, 0)
        if award is not None:
            old, new, root = award
            digest = emission_digest(digest, new, root)
            if new != old:
                stack[0] = bit_replace(stack[0], struct.pack(">Q", old), struct.pack(">Q", new))
        stack[0] = bit_replace(stack[0], sig, sign_schnorr(key, digest))
        self.setwit(tx, 0, stack)
        self.reject(self.done(tx), label, J, control=control)

    def emission(self, vault, root, amount):
        emitter = Template(self, "seqdex_lmr_emitter", "emitter")
        # Epoch 1 releases exactly floor(R_TOTAL / 1800).
        total = 1800 * amount + 1799
        old, current = generate_privkey(), generate_privkey()

        def reserve(key, released=0):
            return emitter.bind(ASSET=self.X_OUT[1:], H_GENESIS=0, CLIFF_BLOCKS=0, R_TOTAL=total,
                                EPOCH_NEXT=2 if released else 1, CUM_RELEASED=released,
                                REMAINING_RESERVE=total - released, COMMITTEE_EPOCH_KEY=pub(key))

        first, rotated = reserve(old), reserve(current)
        coin = self.fund(first.spk, total, self.X)
        tx = self.spend([coin], [self.out(total, rotated.spk, self.X_OUT)], height=1)
        message = b"\x02" + self.sim_sighash(first, tx, 0) + struct.pack(">I", 1) + pub(current)
        digest = tagged(b"SeqDEX/lmr-emitter", message)
        sig = sign_schnorr(old, digest)
        self.satisfy(tx, 0, first, IS_ROTATE_KEY="true", NEW_KEY=pub(current), DEPTH=0,
                     MERKLE_ROOT=ZERO, EPOCH_AWARD=0, SIG=sig)
        control = self.done(tx)
        self.replace(control, "emitter/wrong_committee", sig, sign_schnorr(current, digest))
        coin = self.utxo_at(self.ok(control, "emitter/rotate_key"), 0)

        self.mine_to(START)

        def outputs(n):
            return [self.out(n, vault.spk, self.X_OUT), self.out(total - n, reserve(current, n).spk, self.X_OUT)]

        tx = self.spend([coin], outputs(amount), START)
        digest = emission_digest(self.sim_sighash(rotated, tx, 0), amount, root)
        sig = sign_schnorr(current, digest)
        self.satisfy(tx, 0, rotated, IS_ROTATE_KEY="false", NEW_KEY=ZERO, DEPTH=DEPTH,
                     MERKLE_ROOT=root, EPOCH_AWARD=amount, SIG=sig)
        control = self.done(tx)
        self.replace(control, "emitter/old_committee", sig, sign_schnorr(old, digest))
        self.resign(control, "emitter/early", rotated, current, sig, height=START - 1,
                    award=(amount, amount, root))
        self.resign(control, "emitter/over_cap", rotated, current, sig,
                    outputs(amount + 1) + tx.vout[-1:], award=(amount, amount + 1, root))
        bad = [self.out(amount, self.wallet_spk(), self.X_OUT)] + tx.vout[1:]
        self.resign(control, "emitter/divert_vault", rotated, current, sig, bad, award=(amount, amount, root))
        txid = self.ok(control, "emitter/emit_at_cap")
        assert self.utxo_at(txid, 1).amount == total - amount
        return self.utxo_at(txid, 0)

    def claims(self):
        vault = Template(self, "seqdex_lmr_vault_2", "vault")
        vest = Template(self, "seqdex_lmr_vest_2", "vest")
        amounts = [1_000_003, 2_000_000]
        makers = [self.maker, generate_privkey()]
        leaves = [sha256(b"LMR" + struct.pack(">I", 1) + pub(key) + struct.pack(">Q", n))
                  for key, n in zip(makers, amounts)]

        def instance(root):
            return vault.bind(ASSET=self.X_OUT[1:], H_GENESIS=0, CLIFF_BLOCKS=0, EPOCH_ID=1,
                              DEPTH=DEPTH, MERKLE_ROOT=root)

        root, _ = proof(leaves, 0)
        coin = self.emission(instance(root), root, sum(amounts))
        for i, (key, amount) in enumerate(zip(makers, amounts)):
            root, siblings = proof(leaves, i)
            before = instance(root)
            grant = vest.bind(ASSET=self.X_OUT[1:], MAKER_PUBKEY=pub(key), TOTAL_GRANT=amount,
                              CLAIM_START=START, STAGE2_END=START + 518400, STAKING_LOCK_END=START + 259200)
            leaves[i] = ZERO
            after, _ = proof(leaves, i)
            rest = coin.amount - amount
            outputs = [self.out(amount, grant.spk, self.X_OUT)]
            if rest:
                outputs.insert(0, self.out(rest, instance(after).spk, self.X_OUT))
            tx = self.spend([coin], outputs, START)
            digest = self.sim_sighash(before, tx, 0)
            sig = sign_schnorr(key, digest)
            self.satisfy(tx, 0, before, LEAF_INDEX=i, MAKER_PUBKEY=pub(key), CLAIM_AMOUNT=amount,
                         SIBLINGS="[" + ", ".join(map(word, siblings)) + "]", SIG=sig)
            control = self.done(tx)
            if rest:
                self.replace(control, "vault/wrong_sibling", siblings[0], ZERO)
                self.resign(control, "vault/early", before, key, sig, height=START - 1)
                bad = [self.out(rest, before.spk, self.X_OUT)] + tx.vout[1:]
                self.resign(control, "vault/stale_root", before, key, sig, bad)
                txid = self.ok(control, "vault/claim")
                coin = self.utxo_at(txid, 0)
                locked, tranche = self.utxo_at(txid, 1), grant
            else:
                self.replace(control, "vault/wrong_maker", sig, sign_schnorr(self.maker, digest))
                bad = [self.out(amount, self.wallet_spk(), self.X_OUT), tx.vout[-1]]
                self.resign(control, "vault/divert_drain", before, key, sig, bad)
                txid = self.ok(control, "vault/drain")
                assert self.utxo_at(txid, 0).spk == grant.spk
        self.split(locked, tranche)

    def split(self, coin, grant):
        maker, odd = compute_xonly_pubkey(self.maker)
        key = bytes([2 + odd]) + maker
        amounts = [coin.amount // 2] + [coin.amount // 12] * 5
        amounts.append(coin.amount - sum(amounts))

        def stake(i, amount, delta=0):
            height = START + 259200 + 43200 * i + delta
            script = CScript([0x004009e4, OP_CHECKSEQUENCEVERIFY, OP_DROP, height,
                              OP_CHECKLOCKTIMEVERIFY, OP_DROP, key, OP_CHECKSIG])
            return self.out(amount, script, self.X_OUT)

        tx = self.spend([coin], [stake(i, n) for i, n in enumerate(amounts)])
        digest = self.sim_sighash(grant, tx, 0)
        sig = sign_schnorr(self.maker, digest)
        self.satisfy(tx, 0, grant, IS_STAKE_SPLIT="true", PARITY_ODD=str(odd).lower(),
                     RELEASE_AMOUNT=0, SIG=sig)
        control = self.done(tx)
        self.replace(control, "vest/wrong_maker", sig, sign_schnorr(generate_privkey(), digest))
        bad = list(tx.vout)
        bad[6] = stake(6, amounts[6], -1)
        self.resign(control, "vest/early_last_tranche", grant, self.maker, sig, bad)
        bad = list(tx.vout)
        bad[0], bad[6] = stake(0, amounts[0] + 1), stake(6, amounts[6] - 1)
        self.resign(control, "vest/one_atom_early", grant, self.maker, sig, bad)
        txid = self.ok(control, "vest/stake_split", extra={"amounts": amounts, "acceptnonstdtxn": True})
        for i, n in enumerate(amounts):
            stake_coin = self.utxo_at(txid, i)
            assert stake_coin.amount == n and stake_coin.spk == bytes(tx.vout[i].scriptPubKey)

    def run_test(self):
        self.boot(("X", "Z"))
        self.whitelist(self.Z)
        issued = self.node.issueasset(assetamount=1, tokenamount=Decimal(1) / COIN,
                                      blind=False, fee_asset=self.POL)
        self.generate(self.node, 1)
        self.maker = generate_privkey()
        self.sponsors = iter(self.coins(9, self.Z, FEE))
        self.paylock(issued["asset"])
        self.rotations(issued["token"])
        self.claims()


if __name__ == "__main__":
    X11().main()
