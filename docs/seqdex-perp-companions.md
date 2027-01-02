# SeqDEX perpetuals companions

Three small covenants that stand beside a SeqDEX perpetuals vault's principal,
the coin that holds the collateral (`seqdex/perp-vault`, `seqdex/perp-contest` or
`seqdex/perp-liq-contest`):

- `seqdex/solvent-release-escrow` (`templates/seqdex_solvent_release_escrow`)
  holds the release bond of a Bitcoin pledge after a solvent settlement. The
  clearing maker takes it by revealing the preimage that frees the trader's
  Bitcoin. If it does not, the trader takes the bond.
- `seqdex/principal-anchor` (`templates/seqdex_perp_principal_anchor`) holds the
  vault's token: both atoms while the vault is idle, and one in a contest. It is
  made and spent beside the principal, which shows that the principal is the
  vault's own.
- `seqdex/contest-clock` (`templates/seqdex_perp_contest_clock`) holds the other
  atom in a contest, and with it the earliest time an oracle message may state to
  settle the vault. It is a coin of its own, so that raising the time does not
  restart the principal's relative lock.

All three are version 1, are Simplicity programs alone, and have no key path.

| | Escrow | Anchor | Clock |
| --- | --- | --- | --- |
| Root (CMR) | `a42318be9f7224681887495857e48e818b08f1a18d72a2e376d356d1ca4e1a83` | `f416e96297125dc81095fe01ec013358b5af1650da94d68de8799a00346f272c` | `21439477aafe0d6204054b04967ed12cf636c0cd4eb020812dde7dde924011b9` |
| Source SHA256 | `3cfb9be1f3548f77a0c28ff3013250adbfeffc62bc9f8bcfe5e9b4d3c4cb62ea` | `d9c6e0c75ad4d9f4f9897302caa373e156f89d9e4dbf90ee7223bcdca9d47f12` | `0aa1b3ef723a405aec5bd7ad94887c2e55c31316e195f15032af57a102a18134` |
| Template hash | `b548298dedf68488a8894d3afb68475ab7ae5c12fb27d9e202b8aa477167e881` | `454d2f791a9ead07e9f4beb8f5300bd1fead7422b99fe5caab17830281c10fab` | `e5c926597121868979f99c054f55e361e42ffaf2efa63789a6b988fcbb2072cd` |
| Committed program, without witness | 847 bytes | 1,651 bytes | 2,255 bytes |
| Cost bound, every branch kept | 160 WU | 900 WU | 2,073 WU |
| `TapData` preimage | 128 bytes | 104 bytes | 428 bytes |

Each output is

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(values)))
```

with the values concatenated in the order of its table below, integers
big-endian and asset ids in internal byte order.

Every input and output a program reads is explicit in asset and amount. The
inputs have no annex, and the outputs no nonce. The inputs have no issuance and no
reissuance, with one exception: the vault's principal at input 0 may issue one
atom with no reissuance token (see [An issuance at input 0](#an-issuance-at-input-0)).
Inputs and outputs a program does not read, such as a fee sponsor's, are free.

## The release escrow

| Value | Bytes | What |
| --- | ---: | --- |
| `SETTLE_ASSET` | 32 | The asset of the bond |
| `H_REL` | 32 | SHA256 of the 32-byte preimage `t_rel` |
| `CLEARING_SPK_HASH` | 32 | SHA256 of the clearing maker's script |
| `TRADER_SPK_HASH` | 32 | SHA256 of the trader's script |

| Path | Who | What it requires |
| --- | --- | --- |
| `reveal` | anyone with `t_rel` | `SHA256(t_rel) = H_REL`. Output `2k` pays `CLEARING_SPK_HASH` |
| `timeout` | anyone | The coin has waited 72 blocks by its own sequence, in a transaction of version 2 or later. Output `2k` pays `TRADER_SPK_HASH` |

The coin at input `k` owns output `2k`, which holds at least the whole coin in
`SETTLE_ASSET`. The fee therefore comes from another input. Several escrows, at
one address or at many, are swept in one transaction, each paid in full at its
own output.

Neither path takes a signature, because each can pay only one script. The preimage
stays valid after 72 blocks, so a late clearing maker races the trader. A
sequence that counts time in units of 512 seconds does not serve, and neither does
another input's age. A coin of any other asset paid to the address is lost.

## The vault's two atoms

`VAULT_TOKEN_ASSET` is issued once, as exactly two explicit atoms with no
reissuance token. The programs rely on that and cannot check it, so a client
checks the issuing transaction before it signs the vault's first state.

While the vault is idle, the anchor holds both atoms in one coin. When a contest
or a liquidation opens, one atom splits off into a clock. When the contest ends
and the vault goes on, the clock's atom goes back into the anchor. When the vault
ends, both are burned.

| Move | Anchor spent | Clock spent | Output 1, the anchor | Output 3 |
| --- | ---: | ---: | ---: | --- |
| idle to idle | 2 | none | 2 | free |
| contest or liquidation opens | 2 | none | 1 | the other atom |
| contest goes on, or becomes a liquidation | 1 | 1 | 1 | the other atom |
| back to idle | 1 | 1 | 2 | free |
| vault ends, idle | 2 | none | burned | free |
| vault ends, contested | 1 | 1 | burned | free |

Consensus conserves the two atoms, so no other move is possible: an anchor of one
atom becomes one of two, or is burned, only in a transaction that spends the
clock's atom too. The anchor requires the last column itself. Whenever it keeps
one atom, output 3 holds the other, so neither coin is ever left behind.

A move is laid out as follows. Every output a companion needs is at an odd index or
at 0, and the oracle's beacons keep the even ones:

| Index | Input | Output |
| ---: | --- | --- |
| 0 | the principal | the next principal |
| 1 | a beacon, when there are any | the anchor |
| 2 | a beacon | the beacon of input 1 |
| 3 | a beacon | the clock, when it is apart |
| 4 | a beacon | the beacon of input 2 |
| 5 | a beacon | free |
| 6, 8, 10 | free | the beacons of inputs 3, 4 and 5 |

The anchor is spent from any input but 0, and the clock from any other. Beside
five beacons they are at inputs 6 and 7, or later; with none, the anchor can be
input 1.

A burn is one output of exactly 2 atoms of `VAULT_TOKEN_ASSET` to the one-byte
script `OP_RETURN` (`6a`), at an index the spender chooses. Each program requires
the burn of both, so neither atom is burned while the other goes on.

### The anchor

| Value | Bytes | What |
| --- | ---: | --- |
| `VAULT_TOKEN_ASSET` | 32 | The vault's token |
| `VAULT_ID` | 32 | The vault |
| `FUNDING_EPOCH` | 8 | The vault's funding epoch. The one slot |
| `PRINCIPAL_CMR_SET_HASH` | 32 | `SHA256(vault_cmr \|\| contest_cmr \|\| liq_contest_cmr)`, the roots of the three principal programs |

On every spend:

- the anchor is at any input but 0, and holds one or two atoms;
- input 0 is output 0 of the transaction whose output 1 is the anchor;
- input 0's script runs one of the three programs. The witness gives the three
  roots, which hash to `PRINCIPAL_CMR_SET_HASH`, the one that input 0 runs, and the
  hash of the data leaf beside it;
- input 0 issues nothing, or one atom with no reissuance token.

| Path | Who | What it requires |
| --- | --- | --- |
| `co_spend_recreate` | anyone, with the principal | Output 0 is a coin of one of the three programs, of at least one atom of any asset. Output 1 is the anchor with one or two atoms, its `FUNDING_EPOCH` no lower. When it has one, output 3 holds the other, whatever its script |
| `terminal_burn` | anyone, with the principal | The burn of both atoms |

The roots are values of an instance and not constants of the program, so neither
the anchor nor a principal needs the other's root to compile.

#### An issuance at input 0

Registering a Bitcoin pledge (`COOPERATIVE_REGISTER_BTC`) issues the pledge's token
from the vault's own principal, as exactly one explicit atom with no reissuance
token. The anchor lets input 0 do that and nothing more:

| Read at input 0 | Accepted |
| --- | --- |
| `issuance(0)` | no issuance, or a new one. A reissuance is refused |
| `issuance_asset_amount(0)` | none without an issuance, or explicitly 1 |
| `issuance_token_amount(0)` | none without an issuance, or explicitly 0 |

The jet reports a token amount of 0, and not the absence of one, for a new issuance
that makes no reissuance token, and also for a reissuance. So the program checks
for 0, and refuses a reissuance by its kind. The anchor does not check the contract
hash or where the atom goes: the principal does.

### The clock

| Value | Bytes | What |
| --- | ---: | --- |
| `VAULT_TOKEN_ASSET` | 32 | The vault's token |
| `VAULT_ID` | 32 | The vault |
| `FUNDING_EPOCH` | 8 | The vault's funding epoch. A slot |
| `ANCHOR_CMR` | 32 | The root of the anchor's program |
| `PRINCIPAL_CMR_SET_HASH` | 32 | The anchor's own |
| `LIQ_INIT_CLOCK_CMR` | 32 | The root of the liquidation clock's program, `seqdex/liq-init-clock` |
| `X_T`, `X_L` | 64 | The trader's and the clearing maker's keys |
| `WT_T_1` to `WT_T_3` | 96 | The trader's watchtowers |
| `WT_L_1` to `WT_L_3` | 96 | The clearing maker's watchtowers |
| `T_FLOOR` | 4 | The floor, in seconds of Unix time. A slot |

| Path | Who | What it requires |
| --- | --- | --- |
| `bump_time_floor` | `X_T`, `X_L`, or two watchtowers of one side | The clock is input 0. Output 0 is the clock with `T_FLOOR` at `T_now` |
| `co_spend_with_anchor` | anyone, with the anchor and the principal | The vault's anchor, with one atom at the clock's own epoch, is at the input the spender names (`anchor_input_idx`), which is neither 0 nor the clock's own. One of the four outcomes below |

| Outcome | Output 1, the anchor | The clock's atom |
| --- | --- | --- |
| kept | 1 atom, at an epoch no lower | Output 3 is the clock at that same epoch, its `T_FLOOR` no lower |
| handed off | 1 atom, at this same epoch | Output 3 is the atom at `P2TR(NUMS, TapBranch(TapLeaf_0xbe(LIQ_INIT_CLOCK_CMR), next_data_hash))`, with `next_data_hash` from the witness |
| merged | 2 atoms, at an epoch no lower | In the anchor |
| burned | none | One output burns both atoms |

`next_data_hash` is the tagged hash (`TapData`) of the liquidation clock's own data
leaf. The clock does not open it.

The program does not check that the three keys of a side differ, and a key named
twice signs twice. A client checks them when the vault is made. A side without
watchtowers names its own key three times.

**The bump.** `T_now` is at least 500,000,000, so it is a time and not a height,
and at least `T_FLOOR + 600`, a sum that is refused if it does not fit in 32 bits.
The transaction's lock time is at least `T_now`, and consensus accepts it only
once the chain's median time has passed that, so no one can raise the floor into
the future. Each key signs, with BIP340:

```text
digest = SHA256(TAG || TAG || 0x01 || genesis || txid || vout || T_now)
TAG    = SHA256("SeqDEX/perp/clock")
       = 0d64e220784fb02a9e6f925179cc856d501e3f4a4a94b96a1443f910035b6cf4
```

`txid:vout` is the clock coin being spent, with `vout` as 4 bytes big-endian, as in
the SeqDEX oracle bond's digests. `T_now` is 4 bytes little-endian, as in the
oracle's messages. The signature names one coin on one chain and one time, and
leaves the fee to whoever sends it.

A bump has its clock at input 0 and output 0, so it needs no filler outputs. The
anchor moves only behind a principal at input 0, so it cannot be in the same
transaction, and the principal's and the anchor's ages go on. A bumped
clock rests at output 0 of its bump, and a later move spends it from there. An
unconfirmed move that spends the clock must be rebuilt after a bump.

**Beside the anchor.** The clock checks the anchor's script, asset and amount,
and leaves the principal to the anchor, whose program runs in the same
transaction.

### One epoch for both

The clock moves only beside an anchor of its own epoch, and epochs never fall. If
the two ever parted, the clock could never move with the vault again, and the
vault could never burn two atoms to end. So the clock requires the anchor at
output 1 to hold the epoch it takes itself, and the anchor requires the other atom
at output 3 whenever it does not hold it. The split is the one move where no clock
runs: there the principal alone fixes the epoch in the new clock.

## What a principal must check

The companions' paths other than the bump are open to anyone, and the next
values are in the witness. The principal programs are not in this repository yet.
Whatever one of them allows, it must fix itself:

- **The next principal.** The whole script of output 0, its asset and its amount.
  The anchor checks that output 0 runs one of the three programs and does not open
  the hash beside it, which could stand for any state or another leaf.
- **The anchor.** That the vault's anchor is spent beside it, and at output 1 both
  its epoch, which could otherwise be raised to any value, and its atoms. A
  contest that goes on requires one there, and an idle vault two. Otherwise anyone
  could merge the clock away, and its floor with it.
- **The atom at output 3.** Its whole script whenever the anchor keeps one atom.
  The anchor does not read it. On a split no clock runs either, so the principal
  fixes the program, the vault's terms, the epoch and the floor of a new
  clock, or the program and the data leaf of a new liquidation clock. An atom sent
  to any other script leaves the vault unable to end.
- **The clock.** That it is spent wherever its floor is read, the floor it goes on
  with, which could otherwise be raised past any oracle message, and which of the
  clock's outcomes the move takes.
- **The handoff.** The whole data leaf behind `next_data_hash`: the vault, the
  epoch, `min_t0` and `matured = 0`. The hash could otherwise stand for another
  state, or for a leaf that takes the atom.
- **The issuance at input 0.** That there is none on any path but the registration
  of a pledge. There, that its contract hash is 32 zero bytes, and that the atom
  goes to the pledge's receipt.
- **The collateral.** Where it goes when both atoms are burned.

`seqdex/liq-init-clock` is not in this repository yet either. It holds itself to
the same rules as the clock: the anchor of its own epoch beside it, and one epoch
for both when it moves on.

## Programs and weights

| Spend | Program bytes | Witness bytes | Stack bytes | Cost, WU |
| --- | ---: | ---: | ---: | ---: |
| escrow `reveal` | 653 | 161 | 918 | 160 |
| escrow `timeout` | 697 | 129 | 930 | 153 |
| anchor `co_spend_recreate`, one atom kept | 1,426 | 337 | 1,869 | 881 |
| anchor `co_spend_recreate`, both atoms kept | 1,362 | 337 | 1,805 | 849 |
| anchor `co_spend_recreate`, both atoms kept beside an issuance | 1,468 | 337 | 1,911 | 868 |
| anchor `terminal_burn` | 1,248 | 269 | 1,623 | 411 |
| clock `bump_time_floor`, a party | 1,493 | 497 | 2,096 | 1,571 |
| clock `bump_time_floor`, two watchtowers | 1,607 | 561 | 2,274 | 1,756 |
| clock `bump_time_floor`, three watchtowers | 1,637 | 625 | 2,368 | 1,756 |
| clock `co_spend_with_anchor`, kept | 1,478 | 445 | 2,029 | 2,065 |
| clock `co_spend_with_anchor`, handed off | 1,448 | 465 | 2,019 | 1,583 |
| clock `co_spend_with_anchor`, merged | 1,406 | 441 | 1,953 | 1,362 |
| clock `co_spend_with_anchor`, burned | 1,419 | 437 | 1,962 | 1,068 |

Witness is the satisfied Simplicity witness. Stack is the input's serialized witness
stack (witness, program, root, control block). The cost is the bound a node charges
for the pruned program. Every spend's is below the `4 x stack + 50` its stack buys,
so none needs an annex, which the programs would refuse.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_solvent_release_escrow/*.simf templates/seqdex_perp_*/*.simf
cargo run --bin seqc -- descriptor check templates/seqdex_solvent_release_escrow \
  templates/seqdex_perp_principal_anchor templates/seqdex_perp_contest_clock
cargo test --test seqdex_perp_companions
harness/run.py x10 --node-repo /path/to/Sequentia
```

The tests run the programs on the Bit Machine, the anchor and the clock over one
transaction. The principal and the liquidation clock in them are scripts whose
programs are not run.

The anchored regtest `x10` raises the contest clock's floor by 600 seconds,
merges the clock into the anchor on a cooperative roll and burns the anchor
on close. It pays one release bond by reveal and another by timeout.
It does not run initiation, challenge or price settlement.
