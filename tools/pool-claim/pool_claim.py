#!/usr/bin/env python3
"""pool-claim: claim a staking pool's payouts held by the pool split covenant.

A pool that sets its payout script to the covenant's address
(`announcepayout direct ... payout_script=<script>`, or the address) has every
block's reward paid there, in whatever asset the block's fees were paid. Anyone
can claim those coins into the pool's fixed shares, exact to the atom. This tool
does it from the pool's record:

    pool_claim.py address --record pool.json
    pool_claim.py status  --record pool.json --cli "sequentia-cli -datadir=..."
    pool_claim.py claim   --record pool.json --cli "..." [--asset A] [--coin TXID:N ...]
                          [--fee-rate R] [--keep N --claimer ADDRESS] [--fee-coin TXID:N]
                          [--dry-run]
    pool_claim.py verify  --record pool.json --cli "..." --tx HEX

`address` needs no node. The others reach the node through `sequentia-cli`
(`--cli` is the command line to run it, with whatever -datadir, -chain or
-rpcwallet it needs). `claim` refuses, before the chain does, a coin that is not
yet mature, a withheld amount over the cap, and any output that differs from
the share the rule gives; `verify` checks a claim someone else built the same
way.

By default the fee is paid in the claimed asset, from what the claim withholds.
A reward in an asset no node accepts for fees is claimed with `--fee-coin`: a
coin of the claimer's wallet (the -rpcwallet in `--cli`), explicit, in any asset
the node accepts, spent as the claim's last input. The fee is then paid in that
coin's asset, its change goes back to `--claimer` (or, without it, to the fee
coin's own script) unless it would be dust, and the claim withholds only what
the claimer keeps.

The record is JSON:

    {"pool_record": 1,
     "template": "sequentia/pool-split",          (or "sequentia/pool-split-tap3")
     "denom": 10000,
     "withhold_cap_bp": 100,
     "rows": [{"label": "pool", "script": "<scriptPubKey hex>", "numerator": 500},
              {"label": "alice", "address": "<address>", "numerator": 6000}, ...]}

Row 0 is the pool's own row: it is paid its share and every rounding remainder.
Each row names a `script` or an `address` (resolved through the node). The
numerators are positive and sum to `denom`, which is below 2^31.

The tool needs Python 3 alone, and `seqc` from this repository for a Simplicity
claim (`--seqc`, default `target/release/seqc`).
"""
import argparse
import hashlib
import io
import json
import os
import shlex
import struct
import subprocess
import sys
from decimal import Decimal, InvalidOperation, ROUND_CEILING
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "mirrors", "python"))
import sequentia_address as sa  # noqa: E402

TEMPLATES = {
    ("sequentia/pool-split", 1): "pool_split",
    ("sequentia/pool-split", 2): "pool_split_2",
    ("sequentia/pool-split-tap3", 1): "pool_split_tap3",
}
TEMPLATE_NAMES = {name for name, _ in TEMPLATES}
MAX_INPUTS = {"sequentia/pool-split": 255, "sequentia/pool-split-tap3": 8}
# Coinbase maturity on the chains that pin it; a custom chain takes --maturity.
CHAIN_MATURITY = {"test": 1000, "sequentia": 1000}
BUDGET_PER_BYTE, BUDGET_OFFSET, BUDGET_MAX = 4, 50, 4000050
COIN = 100_000_000
# The node's default -dustrelayfee, in reference atoms per kvB.
DUST_RELAY_FEE = 100
MAX_SCRIPT_SIZE = 10000


class Refused(Exception):
    """A claim the covenant, or the chain, would refuse."""


class BudgetExceeded(Refused):
    """A version 2 Simplicity claim whose cost exceeds input 0's witness budget."""


def sha256(b):
    return hashlib.sha256(b).digest()


def sha256d(b):
    return sha256(sha256(b))


# ---------------------------------------------------------------------------
# Elements transactions, explicit values only
# ---------------------------------------------------------------------------

def compact(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def varbytes(b):
    return compact(len(b)) + bytes(b)


def read_compact(f):
    c = f.read(1)[0]
    if c < 0xfd:
        return c
    return struct.unpack({0xfd: "<H", 0xfe: "<I", 0xff: "<Q"}[c], f.read({0xfd: 2, 0xfe: 4, 0xff: 8}[c]))[0]


def read_var(f):
    n = read_compact(f)
    b = f.read(n)
    if len(b) != n:
        raise ValueError("truncated")
    return b


def read_commitment(f, sizes):
    p = f.read(1)
    if not p:
        raise ValueError("truncated")
    n = sizes.get(p[0])
    if n is None:
        raise ValueError("bad commitment prefix %02x" % p[0])
    return p + f.read(n)


class TxOut:
    """An output. `asset` is the 32-byte id in internal order and `value` an
    int when explicit; `asset_c`, `value_c`, `nonce` are the raw commitments."""

    def __init__(self, asset_c, value_c, nonce, script):
        self.asset_c, self.value_c, self.nonce, self.script = asset_c, value_c, nonce, bytes(script)

    @classmethod
    def explicit(cls, asset, value, script):
        return cls(b"\x01" + asset, b"\x01" + value.to_bytes(8, "big"), b"\x00", script)

    @property
    def asset(self):
        return self.asset_c[1:] if self.asset_c[:1] == b"\x01" else None

    @property
    def value(self):
        return int.from_bytes(self.value_c[1:], "big") if self.value_c[:1] == b"\x01" else None

    def serialize(self):
        return self.asset_c + self.value_c + self.nonce + varbytes(self.script)

    @classmethod
    def read(cls, f):
        a = read_commitment(f, {0: 0, 1: 32, 0x0a: 32, 0x0b: 32})
        v = read_commitment(f, {0: 0, 1: 8, 0x08: 32, 0x09: 32})
        n = read_commitment(f, {0: 0, 1: 32, 2: 32, 3: 32})
        return cls(a, v, n, read_var(f))


class Tx:
    def __init__(self):
        self.version, self.locktime = 2, 0
        self.vin = []        # [txid display hex, vout, sequence]
        self.vout = []       # [TxOut]
        self.wit = []        # per input: list of stack items
        self.annex = {}

    def serialize(self, witness=True):
        has_wit = witness and any(self.wit)
        r = struct.pack("<i", self.version) + bytes([1 if has_wit else 0])
        r += compact(len(self.vin))
        for txid, n, seq in self.vin:
            r += bytes.fromhex(txid)[::-1] + struct.pack("<I", n) + varbytes(b"") + struct.pack("<I", seq)
        r += compact(len(self.vout))
        for o in self.vout:
            r += o.serialize()
        r += struct.pack("<I", self.locktime)
        if has_wit:
            for i in range(len(self.vin)):
                st = self.wit[i] if i < len(self.wit) else []
                r += varbytes(b"") + varbytes(b"") + compact(len(st)) + b"".join(varbytes(x) for x in st) + compact(0)
            for _ in self.vout:
                r += varbytes(b"") + varbytes(b"")
        return r

    def txid(self):
        return sha256d(self.serialize(False))[::-1].hex()

    def hex(self):
        return self.serialize().hex()

    @classmethod
    def parse(cls, raw):
        f = io.BytesIO(bytes.fromhex(raw) if isinstance(raw, str) else raw)
        t = cls()
        t.version = struct.unpack("<i", f.read(4))[0]
        flags = f.read(1)[0]
        for _ in range(read_compact(f)):
            h = f.read(32)[::-1].hex()
            n = struct.unpack("<I", f.read(4))[0]
            if n != 0xffffffff and n & 0xc0000000:
                raise Refused("an input carries an issuance or a peg-in, which no claim has")
            read_var(f)
            seq = struct.unpack("<I", f.read(4))[0]
            t.vin.append([h, n, seq])
        for _ in range(read_compact(f)):
            t.vout.append(TxOut.read(f))
        t.locktime = struct.unpack("<I", f.read(4))[0]
        t.wit = [[] for _ in t.vin]
        if flags & 1:
            for i in range(len(t.vin)):
                read_var(f)
                read_var(f)
                t.wit[i] = [read_var(f) for _ in range(read_compact(f))]
                for _ in range(read_compact(f)):
                    read_var(f)
            for _ in t.vout:
                read_var(f)
                read_var(f)
        if f.read(1):
            raise ValueError("trailing bytes")
        return t


def wit_bytes(stack):
    return len(compact(len(stack))) + sum(len(varbytes(x)) for x in stack)


def has_annex(stack):
    """Whether a Taproot witness stack carries an annex (BIP341: at least two
    items, and the last begins with 0x50)."""
    return len(stack) >= 2 and stack[-1][:1] == b"\x50"


def strip_annex(stack):
    """A Taproot witness stack without its trailing annex, if any."""
    return stack[:-1] if has_annex(stack) else list(stack)


def le8(n):
    return int(n).to_bytes(8, "little")


def is_witness_program(script):
    """Whether `script` is a segwit output: a version opcode (OP_0, OP_1 to
    OP_16), then one push of the whole 2- to 40-byte program."""
    return (4 <= len(script) <= 42 and (script[0] == 0 or 0x51 <= script[0] <= 0x60)
            and script[1] == len(script) - 2)


def dust_threshold(script, rate=COIN, relay_fee=DUST_RELAY_FEE):
    """The least explicit amount the node relays in an output to `script` in
    the transaction's fee asset: what spending that output would cost at
    `relay_fee` reference atoms per kvB, rounded up, converted at the asset's
    exchange rate `rate` (reference atoms per COIN of the asset) and rounded
    up again, as the node computes it. An unspendable script has none."""
    script = bytes(script)
    if script[:1] == b"\x6a" or len(script) > MAX_SCRIPT_SIZE:
        return 0
    size = len(TxOut.explicit(bytes(32), 0, script).serialize())
    size += (32 + 4 + 1 + 107 // 4 + 4) if is_witness_program(script) else (32 + 4 + 1 + 107 + 4)
    if relay_fee <= 0:
        return 0
    ref = max(1, -(-relay_fee * size // 1000))
    rate = Decimal(str(rate))
    if rate <= 0:
        raise Refused("an exchange rate of %s values nothing" % rate)
    return int((Decimal(ref) * COIN / rate).to_integral_value(ROUND_CEILING))


# ---------------------------------------------------------------------------
# The pool record and its instance
# ---------------------------------------------------------------------------

class Pool:
    """A pool record, checked, with its instance derived from the template."""

    def __init__(self, record, resolve=None):
        if record.get("pool_record") != 1:
            raise ValueError("not a pool record (pool_record: 1)")
        self.template_name = record["template"]
        if self.template_name not in TEMPLATE_NAMES:
            raise ValueError("unknown template %s" % self.template_name)
        raw_ver = record.get("version", 1)
        if isinstance(raw_ver, bool) or not isinstance(raw_ver, int):
            raise ValueError("version must be an integer")
        self.version = raw_ver
        self.template_dir = TEMPLATES.get((self.template_name, self.version))
        if self.template_dir is None:
            raise ValueError("unknown version %d for template %s" % (self.version, self.template_name))
        tdir = os.path.join(ROOT, "templates", self.template_dir)
        with open(os.path.join(tdir, "descriptor.json")) as f:
            self.descriptor = sa.loads(f.read())
        self.model = sa.model(self.descriptor)
        self.denom = int(record["denom"])
        self.cap_bp = int(record["withhold_cap_bp"])
        self.rows = []
        for i, r in enumerate(record["rows"]):
            script = r.get("script")
            if script is None:
                if "address" not in r or resolve is None:
                    raise ValueError("row %d names no script (or an address with no node to read it)" % i)
                script = resolve(r["address"])
            self.rows.append((bytes.fromhex(script), int(r["numerator"]), r.get("label", "row %d" % i)))
        self._check()
        self.params = self._params()
        self.tree = sa.derive_tree(self.model, self.params, {})
        self.script_pubkey = bytes.fromhex(self.tree["script_pubkey"])

    def _check(self):
        n = len(self.rows)
        if self.template_name == "sequentia/pool-split-tap3":
            if n != 3:
                raise ValueError("the tapscript template takes exactly 3 rows; this record has %d" % n)
        elif not 1 <= n <= sa.POOL_SPLIT_MAX_ROWS:
            raise ValueError("a table has 1 to %d rows; this record has %d" % (sa.POOL_SPLIT_MAX_ROWS, n))
        if not 1 <= self.denom < 1 << 31:
            raise ValueError("the denominator is from 1 to 2^31 - 1")
        if not 0 <= self.cap_bp <= 10000:
            raise ValueError("the withhold cap is 0 to 10,000 basis points")
        for script, num, label in self.rows:
            if num <= 0:
                raise ValueError("%s: every numerator is positive; a row owed nothing would be paid a zero output" % label)
            if not 1 <= len(script) <= 10000:
                raise ValueError("%s: a script of %d bytes" % (label, len(script)))
            if len(script) >= 2 and 0x52 <= script[0] <= 0x60 and script[1] == len(script) - 2:
                raise ValueError("%s: a witness version 2 or higher, which the tapscript twin cannot rebuild" % label)
        if sum(num for _, num, _ in self.rows) != self.denom:
            raise ValueError("the numerators sum to %d, not the denominator %d"
                             % (sum(num for _, num, _ in self.rows), self.denom))

    def _params(self):
        if self.template_name == "sequentia/pool-split":
            table = sa.pool_split_table([(s, n) for s, n, _ in self.rows])
            return {"TABLE": table.hex(), "DENOM": "%08x" % self.denom, "WITHHOLD_CAP_BP": "%04x" % self.cap_bp}
        (s0, _, _), (s1, n1, _), (s2, n2, _) = self.rows
        return {"ROW0_SCRIPT": sha256(s0).hex(), "ROW1_SCRIPT": sha256(s1).hex(), "ROW1_NUM": "%08x" % n1,
                "ROW2_SCRIPT": sha256(s2).hex(), "ROW2_NUM": "%08x" % n2,
                "DENOM": "%08x" % self.denom, "WITHHOLD_CAP_BP": "%04x" % self.cap_bp}

    def address(self, chain_name):
        for c in self.descriptor["chains"]:
            if c["name"] == chain_name:
                return sa.segwit_v1_address(c["bech32_hrp"], self.script_pubkey[2:])
        raise ValueError("the template names no chain %s" % chain_name)

    def leaf(self, name):
        lv = self.tree["leaves"][name]
        return bytes.fromhex(lv.get("script", "")), bytes.fromhex(lv["control_block"])

    def payouts(self, collected, withheld):
        try:
            return sa.pool_split_payouts([n for _, n, _ in self.rows], self.denom, self.cap_bp, collected, withheld)
        except ValueError as e:
            raise Refused(str(e))

    def cap(self, collected):
        """The most a claim on `collected` may withhold."""
        return collected * self.cap_bp // 10000

    def instance(self, genesis=None):
        return {"instance": 2, "template_hash": self.descriptor["template_hash"],
                "params": self.params, "slots": {}, "genesis": genesis}


# ---------------------------------------------------------------------------
# The node
# ---------------------------------------------------------------------------

def cli_rpc(cli):
    """An RPC call through sequentia-cli: rpc(method, *args), each argument a
    string (passed as it is) or a JSON value."""
    base = shlex.split(cli)

    def rpc(method, *args):
        cmd = base + [method] + [a if isinstance(a, str) else json.dumps(a) for a in args]
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError("%s: %s" % (method, (p.stderr or p.stdout).strip()))
        out = p.stdout.strip()
        try:
            return json.loads(out, parse_float=Decimal)
        except json.JSONDecodeError:
            return out
    return rpc


def atoms(v):
    return int((Decimal(str(v)) * COIN).to_integral_value())


def display_asset(asset):
    return asset[::-1].hex()


class Coin:
    def __init__(self, txid, vout, txout, height, coinbase, confirmations):
        self.txid, self.vout, self.txout = txid, vout, txout
        self.height, self.coinbase, self.confirmations = height, coinbase, confirmations

    def outpoint(self):
        return "%s:%d" % (self.txid, self.vout)


def fetch_coin(rpc, txid, vout):
    """An unspent coin as the chain holds it, or None."""
    u = rpc("gettxout", txid, vout, True)
    if not u:
        return None
    spk = bytes.fromhex(u["scriptPubKey"]["hex"])
    if "asset" in u and "value" in u:
        out = TxOut.explicit(bytes.fromhex(u["asset"])[::-1], atoms(u["value"]), spk)
    else:
        raw = rpc("getrawtransaction", txid)
        out = Tx.parse(raw).vout[vout]
    return Coin(txid, vout, out, None, bool(u.get("coinbase")), int(u.get("confirmations", 0)))


def chain_maturity(rpc, override):
    if override is not None:
        return override
    chain = rpc("getblockchaininfo")["chain"]
    if chain in CHAIN_MATURITY:
        return CHAIN_MATURITY[chain]
    raise Refused("chain %s does not pin its coinbase maturity; pass --maturity (a custom chain's "
                  "-con_coinbase_maturity, 100 when unset)" % chain)


def mature(coin, maturity):
    """A coinbase coin can be spent once it has `maturity` confirmations,
    counting the block the claim would confirm in."""
    return not coin.coinbase or coin.confirmations >= maturity


def pool_coins(rpc, pool):
    r = rpc("scantxoutset", "start", ["raw(%s)" % pool.script_pubkey.hex()])
    coins = []
    for u in r.get("unspents", []):
        c = fetch_coin(rpc, u["txid"], u["vout"])
        if c is not None:
            c.height = u.get("height")
            coins.append(c)
    return coins


def fee_exchange_rate(rpc, asset):
    """The node's exchange rate for `asset`: reference atoms per COIN of it."""
    rates = rpc("getfeeexchangerates")
    hexid = display_asset(asset)
    rate = rates.get(hexid)
    if rate is None:
        labels = rpc("dumpassetlabels")
        for label, a in labels.items():
            if a == hexid and label in rates:
                rate = rates[label]
    if not rate or Decimal(str(rate)) <= 0:
        raise Refused("this node does not accept %s for fees: the covenant lets a claim pay its fee in another "
                      "asset, from a coin the claimer brings (--fee-coin TXID:N, in an asset the node accepts)"
                      % hexid)
    return Decimal(str(rate))


def fee_rate(rpc, asset):
    """The node's floor for `asset`, in its atoms per vbyte: the mempool's
    minimum (reference units per kvB) converted at the node's exchange rate
    as an exact rational (no intermediate Decimal rounding)."""
    rate = fee_exchange_rate(rpc, asset)
    min_fee = Decimal(str(rpc("getmempoolinfo")["mempoolminfee"]))
    if not min_fee.is_finite() or min_fee <= 0 or not rate.is_finite() or rate <= 0:
        raise Refused("the fee rate must be finite and positive")
    floor_rfa_per_vb = Fraction(*min_fee.as_integer_ratio()) * COIN / 1000
    return floor_rfa_per_vb * COIN / Fraction(*rate.as_integer_ratio())


def wallet_signer(rpc):
    """A signer through the node's wallet (the -rpcwallet in --cli):
    sign(tx, index) gives input `index`'s witness, and takes nothing else from
    what the wallet returns. The wallet signs over every input and output, so
    the claim cannot be changed under the signature; the other inputs'
    witnesses are not signed over, so the claim's own stay as they were built."""
    def sign(tx, index):
        txid, vout, _ = tx.vin[index]
        r = rpc("signrawtransactionwithwallet", tx.hex())
        signed = Tx.parse(r["hex"])
        if signed.txid() != tx.txid():
            raise Refused("the wallet returned another transaction than the claim it was asked to sign")
        for e in r.get("errors") or []:
            if e.get("txid") == txid and e.get("vout") == vout:
                raise Refused("the wallet cannot sign the fee coin %s:%d: %s" % (txid, vout, e.get("error")))
        wit = signed.wit[index] if index < len(signed.wit) else []
        if not wit:
            raise Refused("the wallet left the fee coin %s:%d unsigned: is it a coin of the wallet --cli names?"
                          % (txid, vout))
        return wit
    return sign


# ---------------------------------------------------------------------------
# Building a claim
# ---------------------------------------------------------------------------

def seqc_run(seqc, req):
    p = subprocess.run([seqc, "run"], input=json.dumps(req).encode(), capture_output=True)
    if p.returncode != 0:
        raise RuntimeError("seqc: " + p.stderr.decode()[-2000:])
    r = json.loads(p.stdout.decode())
    if "error" in r:
        raise RuntimeError("seqc: " + r["error"])
    return r


class Claim:
    """A claim of `coins` (one asset, all at the pool's script) under `pool`.

    The fee is paid in the coins' asset, from what the claim withholds, unless
    `fee_coin` is given: a coin the claimer brings, explicit, in any asset the
    network accepts for fees, and not of the pool's script. It is spent as the
    last input, after every coin of the pool, so input 0 stays the claim leaf's
    and the covenant, which sums only inputs of its own script, never counts
    it. The fee is then paid in the fee coin's asset; what the coin holds
    beyond the fee goes back to the claimer's script (to the fee coin's own
    when there is none), unless it is below `dust_limit`, when it is added to
    the fee; and the claim withholds only what the claimer keeps."""

    def __init__(self, pool, coins, genesis, withheld_extra=0, claimer_script=None, seqc=None,
                 shrink_to_budget=False, fee_coin=None, dust_limit=None):
        if not coins:
            raise Refused("no coin to claim")
        assets = {c.txout.asset for c in coins}
        if None in assets:
            raise Refused("a confidential coin cannot be claimed: the covenant reads explicit amounts only")
        if len(assets) != 1:
            raise Refused("a claim spends coins of one asset")
        for c in coins:
            if c.txout.script != pool.script_pubkey:
                raise Refused("%s is not at the pool's script" % c.outpoint())
            if c.txout.value is None:
                raise Refused("%s has a confidential amount" % c.outpoint())
        if len(coins) > MAX_INPUTS[pool.template_name]:
            raise Refused("a claim under %s spends at most %d coins" % (pool.template_name, MAX_INPUTS[pool.template_name]))
        if fee_coin is not None:
            if fee_coin.txout.asset is None or fee_coin.txout.value is None:
                raise Refused("the fee coin %s is confidential: a claim's outputs are explicit, so its fee comes "
                              "from an explicit coin (one paid to an unconfidential address)" % fee_coin.outpoint())
            if fee_coin.txout.script == pool.script_pubkey:
                raise Refused("the fee coin %s is a coin of the pool's script, which the covenant counts as "
                              "collected: claim it instead" % fee_coin.outpoint())
            if fee_coin.txout.value <= 0:
                raise Refused("the fee coin %s holds nothing" % fee_coin.outpoint())
            if len(coins) + 1 > MAX_INPUTS[pool.template_name]:
                raise Refused("a claim under %s has at most %d inputs, so it spends at most %d coins beside its "
                              "fee coin" % (pool.template_name, MAX_INPUTS[pool.template_name],
                                            MAX_INPUTS[pool.template_name] - 1))
        if dust_limit is not None and int(dust_limit) < 0:
            raise Refused("a dust limit is not negative")
        self.pool, self.coins, self.genesis = pool, list(coins), genesis
        self.asset = coins[0].txout.asset
        self.collected = sum(c.txout.value for c in coins)
        # "max": the claimer keeps whatever the cap leaves beyond the fee.
        self.keep_max = withheld_extra == "max"
        self.keep_fixed = 0 if self.keep_max else int(withheld_extra)
        self.keep = pool.cap(self.collected) if self.keep_max else self.keep_fixed
        self.claimer_script = claimer_script
        if (self.keep_max or self.keep_fixed) and claimer_script is None:
            raise Refused("an amount kept for the claimer needs the claimer's script")
        self.seqc = seqc or os.path.join(ROOT, "target", "release", "seqc")
        self.shrink_to_budget = bool(shrink_to_budget)
        self.cost = None
        self.fee_coin = fee_coin
        self.fee_asset = fee_coin.txout.asset if fee_coin is not None else self.asset
        self.change_script = None
        if fee_coin is not None:
            self.change_script = claimer_script if claimer_script is not None else fee_coin.txout.script
        self.dust_limit = None if dust_limit is None else int(dust_limit)
        self.fee = None
        self.change = 0
        self.fee_index = None

    def _dust(self):
        """The least change the claim returns; less is added to the fee. Valued
        at the reference rate until make() reads the node's."""
        if self.dust_limit is not None:
            return self.dust_limit
        return dust_threshold(self.change_script)

    def _check_fee_coin_value(self, fee):
        value = self.fee_coin.txout.value
        if fee > value:
            raise Refused("the fee coin %s holds %d of %s, short of the fee of %d"
                          % (self.fee_coin.outpoint(), value, display_asset(self.fee_asset), fee))

    def _fee_coin_split(self, fee):
        """(fee, change) from the fee coin for a fee of at least `fee`."""
        self._check_fee_coin_value(fee)
        value = self.fee_coin.txout.value
        change = value - fee
        if 0 < change < self._dust():
            fee, change = value, 0
        return fee, change

    def _build_for_coins(self, coins, fee, annex_pad, collected=None):
        if collected is None:
            collected = sum(c.txout.value for c in coins)
        change = 0
        if self.fee_coin is None:
            from_claim = fee
        else:
            from_claim = 0
            fee, change = self._fee_coin_split(fee)
        if self.keep_max:
            keep = self.pool.cap(collected) - from_claim
            if keep < 0:
                raise Refused("withheld over the cap: the fee alone is %d and the cap allows %d"
                              % (from_claim, self.pool.cap(collected)))
        else:
            keep = self.keep_fixed
        withheld = from_claim + keep
        cap = self.pool.cap(collected)
        if withheld > cap:
            raise Refused("withheld over the cap: the fee %d and the claimer's %d come to %d of %s, and the cap "
                          "allows %d of the %d collected (%d bp)" % (from_claim, keep, withheld,
                                                                    display_asset(self.asset), cap,
                                                                    collected, self.pool.cap_bp))
        pay = self.pool.payouts(collected, withheld)
        for (script, _, label), amount in zip(self.pool.rows, pay):
            if amount == 0:
                raise Refused("%s's share of %d is zero: wait for more coins" % (label, collected - withheld))
        t = Tx()
        for c in coins:
            t.vin.append([c.txid, c.vout, 0xffffffff])
        if self.fee_coin is not None:
            t.vin.append([self.fee_coin.txid, self.fee_coin.vout, 0xffffffff])
        for (script, _, _), amount in zip(self.pool.rows, pay):
            t.vout.append(TxOut.explicit(self.asset, amount, script))
        if keep:
            t.vout.append(TxOut.explicit(self.asset, keep, self.claimer_script))
        if change:
            t.vout.append(TxOut.explicit(self.fee_asset, change, self.change_script))
        if fee:
            t.vout.append(TxOut.explicit(self.fee_asset, fee, b""))
        t.wit = [[] for _ in t.vin]
        fscript, fcb = self.pool.leaf("follow")
        for i in range(1, len(coins)):
            t.wit[i] = [fscript, fcb]
        cost, budget, pad = self._witness_leader_for(t, coins, withheld, annex_pad)
        self.coins = list(coins)
        self.collected = collected
        self.keep = keep
        self.withheld = withheld
        self.payout = pay
        self.cost = cost
        self.budget = budget
        self.annex_pad = pad
        self.fee = fee
        self.change = change
        self.fee_index = len(coins) if self.fee_coin is not None else None
        return t

    def build(self, fee, annex_pad=None):
        """The claim with `fee` paid in the fee asset (the coins', or the fee
        coin's), its witnesses set but for the fee coin's."""
        try:
            return self._build_for_coins(self.coins, fee, annex_pad, collected=self.collected)
        except BudgetExceeded:
            if not (self.shrink_to_budget and self.pool.version >= 2 and annex_pad is None and len(self.coins) > 1):
                raise
        orig = list(self.coins)
        drop_order = sorted(range(len(orig)), key=lambda i: (orig[i].txout.value, -i))

        def subset(k):
            dropped = set(drop_order[:len(orig) - k])
            return [c for i, c in enumerate(orig) if i not in dropped]

        lo, hi = 1, len(orig) - 1
        best_k = None
        while lo <= hi:
            mid = (lo + hi) // 2
            try:
                self._build_for_coins(subset(mid), fee, None)
                best_k = mid
                lo = mid + 1
            except BudgetExceeded:
                hi = mid - 1
            except Refused:
                lo = mid + 1
        if best_k is None:
            return self._build_for_coins(subset(max(1, hi)), fee, None)
        return self._build_for_coins(subset(best_k), fee, None)

    def _witness_leader_for(self, t, coins, withheld, annex_pad):
        if self.pool.template_name == "sequentia/pool-split-tap3":
            script, cb = self.pool.leaf("claim")
            t.wit[0] = [le8(withheld), script, cb]
            return None, None, None
        cb = bytes.fromhex(self.pool.tree["leaves"]["claim"]["control_block"])
        cmr = bytes.fromhex(self.pool.model_leaf_cmr())
        rows = ", ".join("(0x%s, %d)" % (sha256(s).hex(), n) for s, n, _ in self.pool.rows)
        # The program reads every input's coin, in input order: the pool's, then the fee coin.
        spent = list(coins) + ([self.fee_coin] if self.fee_coin is not None else [])
        req = {"source": self.pool.claim_source(),
               "witness": {"DENOM": {"value": str(self.pool.denom), "type": "u32"},
                           "WITHHOLD_CAP_BP": {"value": str(self.pool.cap_bp), "type": "u16"},
                           "WITHHELD": {"value": str(withheld), "type": "u64"},
                           "ROWS": {"value": "list![%s]" % rows, "type": "List<(u256, u32), 64>"}},
               "tx": t.hex(), "utxos": [c.txout.serialize().hex() for c in spent],
               "index": 0, "control_block": cb.hex(), "genesis": self.genesis, "prune": True}
        r = seqc_run(self.seqc, req)
        if not r.get("executed"):
            raise Refused("the claim program refuses this transaction: %s" % r.get("exec_error"))
        stack = [bytes.fromhex(r["witness_hex"]), bytes.fromhex(r["program_hex"]), cmr, cb]
        cost = (r["cost_milli"] + 999) // 1000
        budget = lambda st: min(BUDGET_PER_BYTE * wit_bytes(st) + BUDGET_OFFSET, BUDGET_MAX)
        if self.pool.version >= 2:
            if annex_pad is not None:
                raise Refused("%s version %d refuses an annex" % (self.pool.template_name, self.pool.version))
            if budget(stack) < cost:
                raise BudgetExceeded("the claim's cost (%d WU) exceeds the budget its witness earns (%d WU), and %s "
                                     "version %d refuses an annex: claim fewer coins at once"
                                     % (cost, budget(stack), self.pool.template_name, self.pool.version))
        elif annex_pad is None and budget(stack) < cost:
            annex_pad = 0
            while budget(stack + [b"\x50" + bytes(annex_pad)]) < cost:
                annex_pad += 1
        if annex_pad is not None:
            stack.append(b"\x50" + bytes(annex_pad))
        t.wit[0] = stack
        return cost, budget(stack), annex_pad

    def make(self, rpc, rate=None, rounds=4, signer=None):
        """Build with the fee the transaction's size needs at `rate` (atoms of
        the fee asset per vbyte; the node's floor when None). With a fee coin,
        `signer(tx, index)` gives the fee coin's witness (default: the node's
        wallet), and each round measures the signed transaction, so the fee
        covers the signature too."""
        if rate is None:
            rate = fee_rate(rpc, self.fee_asset)
        rate = _to_fee_rate(rate)
        _fee_ceiling(0, rate)
        if self.fee_coin is not None:
            if signer is None:
                signer = wallet_signer(rpc)
            if self.dust_limit is None:
                exchange = fee_exchange_rate(rpc, self.fee_asset)
                dust = rpc("getmempoolinfo").get("dustrelayfee")
                relay_fee = DUST_RELAY_FEE if dust is None else atoms(dust)
                self.dust_limit = dust_threshold(self.change_script, exchange, relay_fee)
        fee = 0
        for _ in range(rounds):
            t = self._signed(fee, signer)
            vsize = rpc("decoderawtransaction", t.hex())["vsize"]
            need = _fee_ceiling(vsize, rate)
            if self.fee >= need:
                return t
            fee = need
            if self.fee_coin is not None:
                # Only a signed claim without change can establish a shortfall.
                if self.change == 0:
                    self._check_fee_coin_value(need)
                fee = min(need, self.fee_coin.txout.value)
        raise Refused("fee sizing did not converge in %d rounds" % rounds)

    def _signed(self, fee, signer):
        """build(fee), with the fee coin's witness from `signer`."""
        t = self.build(fee)
        if self.fee_coin is not None:
            wit = [bytes(x) for x in signer(t, self.fee_index)]
            if not wit:
                raise Refused("the fee coin %s was left unsigned" % self.fee_coin.outpoint())
            t.wit[self.fee_index] = wit
        return t


def _parse_fee_rate(text):
    try:
        rate = Decimal(text)
    except InvalidOperation as e:
        raise argparse.ArgumentTypeError("invalid fee rate %r" % (text,)) from e
    if not rate.is_finite() or rate <= 0:
        raise argparse.ArgumentTypeError("the fee rate must be finite and positive")
    return rate


def _to_fee_rate(rate):
    if isinstance(rate, Fraction):
        if rate <= 0:
            raise Refused("the fee rate must be finite and positive")
        return rate
    dec = Decimal(str(rate))
    if not dec.is_finite() or dec <= 0:
        raise Refused("the fee rate must be finite and positive")
    exp = dec.as_tuple().exponent
    if dec.adjusted() > 18 or (isinstance(exp, int) and exp < -36):
        raise Refused("the fee rate %s is out of supported precision/range" % dec)
    return Fraction(*dec.as_integer_ratio())


def _fee_ceiling(vsize, rate):
    frac = _to_fee_rate(rate)
    return (vsize * frac.numerator + frac.denominator - 1) // frac.denominator


def _model_leaf_cmr(self):
    for (kind, name, body), _ in sa._leaves(self.model["tree"]):
        if kind == "simplicity" and name == "claim":
            return body["cmr"]
    raise ValueError("no Simplicity claim leaf")


def _claim_source(self):
    for (kind, name, body), _ in sa._leaves(self.model["tree"]):
        if kind == "simplicity" and name == "claim":
            path = os.path.join(ROOT, "templates", self.template_dir, body["source"])
            seqc = os.environ.get("SEQC", os.path.join(ROOT, "target", "release", "seqc"))
            text = subprocess.run([seqc, "expand", path], capture_output=True, check=True).stdout.decode()
            if sha256(text.encode()).hex() != body["source_sha256"]:
                raise ValueError("the source does not hash to the descriptor's source_sha256")
            return text
    raise ValueError("no Simplicity claim leaf")


Pool.model_leaf_cmr = _model_leaf_cmr
Pool.claim_source = _claim_source


# ---------------------------------------------------------------------------
# Checking a claim
# ---------------------------------------------------------------------------

def verify(pool, tx, rpc, maturity):
    """Check a claim transaction against the rule and the chain. Returns a
    summary; raises Refused naming the first thing the covenant or the chain
    would refuse."""
    coins = []
    for i, (txid, n, _) in enumerate(tx.vin):
        c = fetch_coin(rpc, txid, n)
        if c is None:
            raise Refused("input %d (%s:%d) is not an unspent coin" % (i, txid, n))
        coins.append(c)
    mine = [i for i, c in enumerate(coins) if c.txout.script == pool.script_pubkey]
    if not mine:
        raise Refused("the transaction spends no coin of this pool")
    if mine[0] != 0:
        raise Refused("input 0 must be a coin of the pool's script, which the claim leaf spends")
    if len(tx.vin) > MAX_INPUTS[pool.template_name]:
        raise Refused("a claim under %s has at most %d inputs" % (pool.template_name, MAX_INPUTS[pool.template_name]))
    asset = coins[0].txout.asset
    if asset is None:
        raise Refused("input 0 is confidential")
    collected = 0
    for i in mine:
        c = coins[i]
        if c.txout.asset != asset or c.txout.value is None:
            raise Refused("input %d is a coin of the pool in another asset, or confidential" % i)
        if not mature(c, maturity):
            raise Refused("input %d (%s) is an immature coinbase coin: %d confirmations, and a claim in the next "
                          "block needs %d" % (i, c.outpoint(), c.confirmations, maturity))
        collected += c.txout.value
    if len(tx.vout) < len(pool.rows):
        raise Refused("the claim has %d outputs for %d rows" % (len(tx.vout), len(pool.rows)))
    paid = []
    for i, (script, _, label) in enumerate(pool.rows):
        o = tx.vout[i]
        if o.asset != asset or o.value is None or o.nonce != b"\x00":
            raise Refused("output %d (%s) is not explicit in the claimed asset with no nonce" % (i, label))
        if o.script != script:
            raise Refused("output %d pays another script than %s's" % (i, label))
        paid.append(o.value)
    withheld = collected - sum(paid)
    if withheld < 0:
        raise Refused("the rows are paid %d, more than the %d collected" % (sum(paid), collected))
    if withheld > pool.cap(collected):
        raise Refused("withheld over the cap: %d of %d collected, and the cap allows %d (%d bp)"
                      % (withheld, collected, pool.cap(collected), pool.cap_bp))
    want = pool.payouts(collected, withheld)
    for i, (got, w) in enumerate(zip(paid, want)):
        if got != w:
            raise Refused("wrong share: output %d (%s) pays %d, and the rule gives %d"
                          % (i, pool.rows[i][2], got, w))
    if pool.template_name == "sequentia/pool-split-tap3":
        core = strip_annex(tx.wit[0])
        script, cb = pool.leaf("claim")
        if not core or core[0] != le8(withheld):
            raise Refused("the witness states another withheld amount than the outputs leave")
        if len(core) != 3 or core[1] != script or core[2] != cb:
            raise Refused("input 0's witness does not spend the claim leaf")
    else:
        if pool.version >= 2 and has_annex(tx.wit[0]):
            raise Refused("input 0 carries an annex, which %s version %d refuses"
                          % (pool.template_name, pool.version))
        core = strip_annex(tx.wit[0])
        _, cb = pool.leaf("claim")
        cmr = bytes.fromhex(pool.model_leaf_cmr())
        if len(core) != 4 or core[2] != cmr or core[3] != cb:
            raise Refused("input 0's witness does not spend the claim leaf")
    fscript, fcb = pool.leaf("follow")
    for i in mine[1:]:
        w = tx.wit[i] if i < len(tx.wit) else []
        if pool.template_name == "sequentia/pool-split" and pool.version >= 2 and has_annex(w):
            raise Refused("input %d carries an annex, which %s version %d refuses"
                          % (i, pool.template_name, pool.version))
        fcore = strip_annex(w)
        if len(fcore) != 2 or fcore[0] != fscript or fcore[1] != fcb:
            raise Refused("input %d's witness does not spend the follow leaf" % i)
    summary = {"asset": display_asset(asset), "coins": len(mine), "collected": collected, "withheld": withheld,
               "cap": pool.cap(collected),
               "payouts": [{"row": pool.rows[i][2], "amount": a} for i, a in enumerate(paid)]}
    others = [i for i in range(len(coins)) if coins[i].txout.script != pool.script_pubkey]
    if others:
        # Coins the claimer brought (a fee coin): the covenant does not count
        # them, and the chain checks their own scripts.
        summary["other_inputs"] = [{"input": i, "coin": coins[i].outpoint(),
                                    "asset": display_asset(coins[i].txout.asset) if coins[i].txout.asset else None,
                                    "amount": coins[i].txout.value} for i in others]
    return summary


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def load_pool(path, rpc=None):
    with open(path) as f:
        record = json.load(f)
    resolve = None
    if rpc is not None:
        resolve = lambda a: rpc("validateaddress", a)["scriptPubKey"]
    return Pool(record, resolve)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, node=True):
        p.add_argument("--record", required=True, help="the pool's record (JSON)")
        if node:
            p.add_argument("--cli", required=True, help="the sequentia-cli command line, with its options")
            p.add_argument("--maturity", type=int, help="coinbase maturity on a custom chain")

    p = sub.add_parser("address", help="the covenant's address and instance")
    common(p, node=False)
    p.add_argument("--chain-name", default="sequentia-testnet")
    p = sub.add_parser("status", help="the pool's coins, mature and not")
    common(p)
    p = sub.add_parser("claim", help="build, check and broadcast a claim")
    common(p)
    p.add_argument("--asset", help="the asset to claim (display hex); default: the one with the most mature value")
    p.add_argument("--coin", action="append", default=[], help="TXID:N, a coin to claim (repeatable); default: every mature coin of the asset")
    p.add_argument("--fee-rate", type=_parse_fee_rate, help="atoms of the fee asset per vbyte (default: the node's floor)")
    p.add_argument("--keep", default="0", help="atoms the claimer keeps, within the cap; \"max\" keeps all the cap leaves beyond the fee")
    p.add_argument("--claimer", help="the claimer's address, with --keep (and for --fee-coin's change)")
    p.add_argument("--fee-coin", help="TXID:N, an explicit coin of the wallet --cli names, in any asset the node "
                                      "accepts for fees, to pay the fee from instead of the claimed coins; its "
                                      "change goes to --claimer, or back to the coin's own script")
    p.add_argument("--seqc", help="the seqc binary (default: this repository's target/release/seqc)")
    p.add_argument("--dry-run", action="store_true", help="build and check, broadcast nothing")
    p = sub.add_parser("verify", help="check a claim transaction")
    common(p)
    p.add_argument("--tx", required=True, help="the claim, raw hex")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "address":
            pool = load_pool(a.record)
            print(json.dumps({"address": pool.address(a.chain_name), "script_pubkey": pool.script_pubkey.hex(),
                              "template": pool.template_name, "instance": pool.instance()}, indent=1))
            return 0
        rpc = cli_rpc(a.cli)
        pool = load_pool(a.record, rpc)
        maturity = chain_maturity(rpc, a.maturity)
        if a.cmd == "status":
            coins = pool_coins(rpc, pool)
            out = {}
            for c in coins:
                k = display_asset(c.txout.asset) if c.txout.asset else "confidential"
                e = out.setdefault(k, {"mature": 0, "immature": 0, "coins": 0})
                e["coins"] += 1
                e["mature" if mature(c, maturity) else "immature"] += c.txout.value or 0
            print(json.dumps({"address_script": pool.script_pubkey.hex(), "maturity": maturity, "assets": out}, indent=1))
            return 0
        if a.cmd == "verify":
            print(json.dumps(verify(pool, Tx.parse(a.tx), rpc, maturity), indent=1))
            return 0
        # claim
        fee_coin = None
        if a.fee_coin is not None:
            try:
                txid, n = a.fee_coin.split(":")
                n = int(n)
            except ValueError:
                raise Refused("--fee-coin expects TXID:N")
            fee_coin = fetch_coin(rpc, txid, n)
            if fee_coin is None:
                raise Refused("the fee coin %s is not an unspent coin" % a.fee_coin)
            if not mature(fee_coin, maturity):
                raise Refused("the fee coin %s is an immature coinbase coin: %d confirmations, and a claim in the "
                              "next block needs %d" % (a.fee_coin, fee_coin.confirmations, maturity))
        if a.coin:
            coins = []
            for spec in a.coin:
                txid, n = spec.split(":")
                c = fetch_coin(rpc, txid, int(n))
                if c is None:
                    raise Refused("%s is not an unspent coin" % spec)
                if not mature(c, maturity):
                    raise Refused("%s is an immature coinbase coin: %d confirmations, and a claim in the next "
                                  "block needs %d" % (spec, c.confirmations, maturity))
                coins.append(c)
        else:
            every = [c for c in pool_coins(rpc, pool) if c.txout.asset and c.txout.value is not None]
            ready = [c for c in every if mature(c, maturity)]
            if a.asset:
                ready = [c for c in ready if display_asset(c.txout.asset) == a.asset]
            elif ready:
                by = {}
                for c in ready:
                    by[c.txout.asset] = by.get(c.txout.asset, 0) + c.txout.value
                best = max(by, key=by.get)
                ready = [c for c in ready if c.txout.asset == best]
            if not ready:
                raise Refused("no mature coin to claim (%d coins at the address, maturity %d)" % (len(every), maturity))
            ready.sort(key=lambda c: (-c.txout.value, c.txid, c.vout))
            coins = ready[:MAX_INPUTS[pool.template_name] - (1 if fee_coin is not None else 0)]
        claimer = bytes.fromhex(rpc("validateaddress", a.claimer)["scriptPubKey"]) if a.claimer else None
        keep = a.keep if a.keep == "max" else int(a.keep)
        claim = Claim(pool, coins, rpc("getblockhash", 0), keep, claimer, a.seqc,
                      shrink_to_budget=not bool(a.coin), fee_coin=fee_coin)
        tx = claim.make(rpc, a.fee_rate)
        summary = verify(pool, tx, rpc, maturity)
        test = rpc("testmempoolaccept", [tx.hex()])[0]
        summary.update({"txid": tx.txid(), "vsize": rpc("decoderawtransaction", tx.hex())["vsize"],
                        "fee": claim.fee, "kept": claim.keep,
                        "accepted": bool(test.get("allowed")), "reject-reason": test.get("reject-reason")})
        if fee_coin is not None:
            summary.update({"fee_asset": display_asset(claim.fee_asset), "fee_coin": fee_coin.outpoint(),
                            "change": claim.change})
        if claim.cost is not None:
            summary.update({"cost_wu": claim.cost, "budget_wu": claim.budget, "annex_pad": claim.annex_pad})
        if not test.get("allowed"):
            print(json.dumps(summary, indent=1))
            raise Refused("the node refuses the claim: %s" % test.get("reject-reason"))
        if not a.dry_run:
            summary["broadcast"] = rpc("sendrawtransaction", tx.hex())
        else:
            summary["hex"] = tx.hex()
        print(json.dumps(summary, indent=1))
        return 0
    except Refused as e:
        print("refused: %s" % e, file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
