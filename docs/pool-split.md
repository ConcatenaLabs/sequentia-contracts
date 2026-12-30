# The pool split covenant

A staking pool on Sequentia commits on-chain to how the blocks its signer
produces pay out (`announcepayout`). Its `direct` mode makes every block's
coinbase pay one script the pool names. The pool split covenant is such a
script: every reward paid to it can be claimed by anyone, into a fixed table of
shares the pool chose, exact to the atom and in whatever asset the reward was
paid. Nobody signs a claim, so no payout waits on the operator.

The shares are fixed by the table, not by stake. A pool whose members agreed
how to divide its rewards (an operator and its partners, a pool of named
members) uses this covenant; a pool that pays each delegator in proportion to
the stake it lent uses the node's own `split` mode instead
(`doc/sequentia/split-payouts-design.md` in the node repository).

Two template families carry the same rule:

| Template | Leaves | Rows | Coins per claim |
|---|---|---|---|
| `templates/pool_split_2` (`sequentia/pool-split` version 2) | a Simplicity claim beside its data leaf, and a tapscript follow leaf | 1 to 63 | up to 63 on 3 rows (batched within input 0's own witness budget; no annex on any pool input) |
| `templates/pool_split` (`sequentia/pool-split` version 1) | the same tree without the no-annex rule on its pool inputs | 1 to 63 | up to 255 (annex-padded from 64 coins on 3 rows) |
| `templates/pool_split_tap3` (`sequentia/pool-split-tap3`) | a tapscript claim and the same follow leaf | exactly 3 | up to 8 |

## Versions

| Family | Version | Template | Root | Template hash |
|---|---|---|---|---|
| `sequentia/pool-split` | 2 | `templates/pool_split_2` | `a1f59a426cf0d4a180a4b334147e040853f428dbab2afd62bbd4eb00a9671243` | `df4d7d2be315d3c5542b9007562641a8e3a01b1f2ef2bc6df60e8ed76b78931a` |
| `sequentia/pool-split` | 1 | `templates/pool_split` | `8c96dacbfde0955116e8c46cd96c70bffc6df018d570491c1986b2487c4503e0` | `8808db749829226dfb58e1fd1e36637bde53cab668769b3954367ec6af9f085f` |
| `sequentia/pool-split-tap3` | 1 | `templates/pool_split_tap3` | tapscript (`0xc4`) | `7c58bcc6c8f89ab83a453075554b2e3bf7dcc05493ed468cf96466cf6d8d489a` |

Version 2 of `sequentia/pool-split` requires both `jet::current_annex_hash()` on
input 0 and `unwrap(jet::input_annex_hash(idx))` on every pool input `idx` it
scans to be `None`, so a block producer cannot pad either input 0 or any
follower pool input with an annex. On a three-row table (P2WPKH, P2TR, P2PKH),
input 0's own witness stack covers up to **63 coins** per claim (5,511 WU of a
9,638 WU budget; 64 coins opens the next `for_while` subtree at 10,226 WU
against 9,586 WU, while larger tables earn a higher witness budget). When more
mature coins are waiting, `pool_claim.py claim` automatically shrinks its
default batch by dropping the smallest coins until input 0's witness budget
covers the cost. Version 1 remains for pools already announced under it.
Tapscript (`0xc4`) has no opcode that reads the annex, so standalone
`pool_split_tap3` claims cannot forbid one in script; `tools/pool-claim/pool_claim.py`
strips any BIP341 annex before reading or counting tapscript witness items.

```text
pool-split:      P2TR(NUMS, {{claim (Simplicity), params (TABLE, DENOM, WITHHOLD_CAP_BP)}, follow})
pool-split-tap3: P2TR(NUMS, {claim (tapscript, the rows in place), follow})
```

Both use the NUMS internal key, so there is no key path.

## The rule

A pool's table has rows `(script, numerator)` over a denominator `DENOM`. Row 0
is the pool's own row. A claim:

1. spends coins of the pool's script, all in one asset and explicit: input 0 by
   the claim leaf, any others by the follow leaf. The follow leaf requires that it
   is not input 0 and that input 0 is a coin of the same script in the same
   asset; the claim scans every input and sums each one of its own script into
   `collected`. So every coin of the pool in a claim is counted, and no coin can
   be spent beside anything but a claim of its own pool.
2. withholds at most `WITHHOLD_CAP_BP / 10,000` of `collected`, for the network
   fee and for whoever claims: `withheld × 10,000 ≤ collected × WITHHOLD_CAP_BP`.
   The claimer names `withheld` in the witness.
3. pays each row `i` from 1, at output `i`, exactly
   `floor(net × numerator_i / DENOM)` of the asset, where
   `net = collected − withheld`, explicitly and with no nonce;
4. pays row 0, at output 0, what is left of `net`: its own share and every
   rounding remainder.

Outputs after the rows are free. They can only carry value the claimer brought:
the rows and `withheld` account for all that the pool's coins hold, so a claim
that takes anything from them is refused. Whatever `withheld` does not spend on
the fee may go to the claimer, so up to the cap of every claim goes to whoever
claims first, a block producer included: the cap is what the members agree to
give up for a claim to happen without them. A claim that keeps nothing back pays its fee from
a coin the claimer brings, in any asset the network accepts; the covenant
allows it, and the claim tool builds it with `--fee-coin`.

`floor(net × n / DENOM)` is computed without overflow as
`q × n + floor(r × n / DENOM)` with `(q, r) = divmod(net, DENOM)`; the twin's
64-bit opcodes are signed, which is why its denominator and numerators are below
2^31 and its amounts below 2^63.

The table's numerators are positive and sum to `DENOM`, which is from 1 to
2^31 − 1, and `WITHHOLD_CAP_BP` is at most 10,000. The claim tool refuses a
record that breaks any of these; the covenant itself only refuses a claim whose
rows from 1 would be owed more than `net`, so a table summing above `DENOM`
could never be claimed.

### The table

`TABLE` is SHA256 over the rows in order, each the SHA256 of its scriptPubKey
followed by its numerator as 4 big-endian bytes. The Simplicity claim takes the
rows in its witness, hashes them and checks the hash, with `DENOM` and
`WITHHOLD_CAP_BP`, against the data leaf. Any script can be a row: a witness
program of version 0 or 1, or any other script, which the twin compares by its
hash. The twin holds its three rows in the script itself: `ROW0_SCRIPT`,
`ROW1_SCRIPT`, `ROW1_NUM`, `ROW2_SCRIPT`, `ROW2_NUM`, with row 0's numerator
being what rows 1 and 2 leave of `DENOM`.

`templates/pool_split/tables.json` holds golden vectors for the table hash and
for the payouts a claim must make, including the claims the rule refuses. The
Rust crate (`sequentia_contracts::pool`) and the three mirrors
(`pool_split_table` and `pool_split_payouts` in Python, `poolSplitTable` and
`poolSplitPayouts` in JavaScript, `PoolSplitTable` and `PoolSplitPayouts` in Go)
reproduce every one of them.

### What a claim cannot do

- Pay some rows and not others: every claim pays every row. A claim of one row at
  a time would need each coin to remember which rows it has paid.
- Claim a confidential coin. The covenant reads explicit amounts only; a coin
  sent to the address with a blinded amount or asset stays there.
- Spend a coinbase reward before it matures. That is the chain's rule, not the
  covenant's: on the real chains a coinbase output waits 1,000 blocks.

## Using it as a pool

Write the pool's record, a JSON file (`"version": 2` selects
`templates/pool_split_2`; omitting `"version"` or setting `"version": 1` keeps
`templates/pool_split` version 1 for existing records):

```json
{"pool_record": 1,
 "template": "sequentia/pool-split",
 "version": 2,
 "denom": 10000,
 "withhold_cap_bp": 100,
 "rows": [{"label": "pool", "address": "tb1q...", "numerator": 500},
          {"label": "alice", "address": "tb1q...", "numerator": 6000},
          {"label": "bob", "script": "5120...", "numerator": 3500}]}
```

Then derive the covenant's address and commit the pool to it:

```sh
tools/pool-claim/pool_claim.py address --record pool.json
sequentia-cli -named announcepayout mode=direct payout_script=<script_pubkey from above>
```

`announcepayout` binds only after the chain's notice period, and from then on
every block the pool's signer produces pays its reward to the covenant, one
coinbase output per fee asset. The record is what anyone needs to claim, so the
pool publishes it beside its announcement.

## Claiming

```sh
T=tools/pool-claim/pool_claim.py
CLI="sequentia-cli -datadir=/path/to/node"
$T status --record pool.json --cli "$CLI"                  # mature and immature value, by asset
$T claim  --record pool.json --cli "$CLI" --dry-run        # build and check, broadcast nothing
$T claim  --record pool.json --cli "$CLI"                  # every mature coin of the richest asset
$T claim  --record pool.json --cli "$CLI" --asset <id> --coin <txid>:<n> --keep max --claimer <address>
$T claim  --record pool.json --cli "$CLI -rpcwallet=w" --asset <id> --fee-coin <txid>:<n> --claimer <address>
$T verify --record pool.json --cli "$CLI" --tx <hex>       # check a claim someone else built
```

`claim` reads the pool's coins from the node, keeps the mature ones (1,000
confirmations on the testnet and mainnet; `--maturity` on a custom chain, whose
default is 100), and claims one asset's coins in one transaction. It pays the fee
in that asset at the node's floor (`--fee-rate` sets atoms per vbyte), from what
it withholds; `--keep` adds an amount for the claimer, and `--keep max` keeps
whatever the cap leaves beyond the fee. On version 1 it pads a Simplicity claim
with an annex when the program costs more than its witness earns; on version 2
an annex is forbidden on every pool input by the program and refused by `build`
and `verify`, and `claim` automatically drops the smallest coins when a default
selection would exceed input 0's witness budget.
Before broadcasting it checks its own claim as `verify` does, then asks the
node with `testmempoolaccept`.

A reward paid in an asset the node does not accept for fees is claimed with
`--fee-coin <txid>:<n>`: an explicit coin of the wallet `--cli` names, in any
asset the node accepts. It is spent as the claim's last input, after every coin
of the pool, so input 0 stays the claim leaf's and the covenant, which sums only
inputs of its own script, never counts it. The fee is paid in that coin's asset
at the node's floor unless you set `--fee-rate` to a finite, positive number
of fee-asset atoms per vbyte. The tool measures each signed candidate. If the
coin appears short with change, it tries spending the whole coin as the fee
and measures the signed claim again without change. The claim withholds only
what `--keep` names, so `--keep max` keeps the whole cap.

Use a native witness fee coin the wallet can sign, such as P2WPKH or P2TR.
The tool copies only the fee input's witness from the wallet. Legacy and
P2SH-wrapped witness inputs require changes to `scriptSig` and are unsupported.
The tool refuses a confidential fee coin, a coin of the pool's script, a coin
short of the fee, or one input too many (the twin takes 7 pool coins beside it).

Change goes to `--claimer` or to the fee coin's own script. Change below the
dust threshold goes into the fee. The tool uses `dustrelayfee` from
`getmempoolinfo` when available, assuming the same reference units per kvB as
`mempoolminfee`. Otherwise it assumes 100 reference atoms per kvB. It converts
the threshold to the fee asset at the node's exchange rate. A node with an
unreported custom dust policy may reject the change at `testmempoolaccept`.

It refuses, before the chain would, a coin that is not yet mature, a withheld
amount over the cap, a row whose share would be zero, and, without a fee coin,
an asset the node does
not accept for fees. `verify` refuses a claim with any row paid other than its
share, to another script, in another asset or with a nonce, a claim over the
cap, a coin of the pool in another asset, and an immature coin. The tool exits 3
with the reason on standard error.

It needs Python 3 and, for a Simplicity claim, `seqc` built from this repository
(`cargo build --release --bin seqc`).

A claim is worth making once what it collects outgrows its fee by the cap's
inverse: with a 1% cap, a claim must collect about a hundred times its fee. A
pool whose blocks pay small rewards lets them accumulate and claims many coins
at once; each coin beyond the first adds about 57 vbytes to a Simplicity claim
and 63 to the twin's.

## Measured

On regtest against the node, each claim confirmed (`harness/records/p1.json`):

| Claim | Simplicity | Tapscript twin |
|---|---:|---:|
| one coin, three rows | 931 vB; program 2,216 B, cost 957 WU of a 9,950 WU budget | 490 vB; claim script 633 B |
| two coins, three rows | 988 vB | 553 vB |
| eight coins, three rows | | 931 vB |
| one coin, 10 / 20 / 63 rows | 1,564 / 2,442 / 6,217 vB | |
| 70 coins, three rows | 5,255 vB, with a 49-byte annex: cost and budget both 9,590 WU | |

The rows were a P2WPKH, a P2TR and a P2PKH script. The descriptors' `measured`
fields carry the same figures.

## Tests

`harness/tests/p1_pool_split.py` claims with each template from coins the wallet
paid in, and refuses, in the mempool and in a block forced with `generateblock`,
each against the claim it was changed from: one atom moved between two rows;
two rows' scripts swapped; a row's output with a nonce; a witness naming another
withheld amount; a withheld amount one atom over the cap; a follower's value left
out of the rows and taken; a coin of the pool in another asset beside the claim;
the follow leaf at input 0, and beside a foreign input 0; nine inputs to the
twin; and a 70-coin claim padded one byte short.

`harness/tests/p2_pool_split_pos.py` runs the covenant as a pool's payout script
on a proof-of-stake chain with the real chains' coinbase maturity of 1,000. The
pool announces a direct payout to the Simplicity covenant's script, then to the
twin's address; every block's reward, in the policy asset and in an issued
asset, is paid to the covenant in force. A claim at 17 and at 999 confirmations
is refused by the tool, by the mempool and in a block
(`bad-txns-premature-spend-of-coinbase`); at 1,000 the tool claims every reward
of each asset through each covenant, and each row's output is its exact share. A
wrong share and a withheld amount over the cap are refused in a block against an
accepted control. `generateblock` cannot build a block on a proof-of-stake chain
(`bad-posvrf-missing`), so the test forces a transaction into a block the staker
produced, through the same `TestBlockValidity` check (`testproposedblock`).
