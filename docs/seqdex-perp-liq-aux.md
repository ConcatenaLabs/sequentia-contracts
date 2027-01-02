# SeqDEX perpetuals liquidation clock and auxiliary escrow

Two small covenants that stand beside a SeqDEX perpetuals vault's principal, the
coin that holds the settlement collateral (`seqdex/perp-vault`,
`seqdex/perp-contest` or `seqdex/perp-liq-contest`):

- `seqdex/liq-init-clock` (`templates/seqdex_perp_liq_init_clock`) holds one of the
  two atoms of the vault's token while a liquidation is contested. It states the
  earliest time the liquidation's oracle messages state, and whether the time to
  call the liquidation stale is over.
- `seqdex/perp-aux-escrow` (`templates/seqdex_perp_aux_escrow`) holds one auxiliary
  collateral asset of the vault.

Both are version 1, are Simplicity programs alone, and have no key path. They lean
on `seqdex/principal-anchor`, which holds the vault's other atom (or both, while
the vault is idle), is spent only with the principal at input 0, and is made
only beside the principal. Neither program reads the principal. What a principal
must check in their place is [below](#what-a-principal-must-check).

| | Clock | Escrow |
| --- | --- | --- |
| Root (CMR) | `02b6fc2d81db3a4ba910e24d01ed07d948bf1184fc205546f8dac50cb7777d04` | `a5b951e8b1f8ca6cbac8104cd80a1028558a78f5b70c74cb57f6ccf2cc865156` |
| Source SHA256 | `8ec0d5278312916f2b303ed07fe04406ca44e4c0f1619873d0d1b6002cc7a013` | `d5c9cf0ff420556706ac2fa4de4bc51f54398c513b7315d27d0194d412676ca8` |
| Template hash | `3bca869b2b2f19c71945f7e6dbc5c4116e767eca2a67f11c0c035118b828e599` | `75dd4bb9660d0a4762a588b6531428390076570fea1a537542ce1546d85806b9` |
| Committed program, without witness | 2,481 bytes | 1,105 bytes |
| Cost bound, every branch kept | 1,763 WU | 499 WU |
| Data leaf | 301 bytes | 232 bytes |

Each output is

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(values)))
```

with the values concatenated in the order of its table below, integers
big-endian and asset ids in internal byte order.

Every input and output a program reads is explicit in asset and amount. The
inputs have no annex, no issuance and no reissuance, and the outputs no nonce.
Inputs and outputs a program does not read, such as a fee sponsor's, are free.

## Beside the anchor

Both programs have a path that runs only beside the vault's anchor. The spender
names the anchor's input, which is never input 0, the principal's, and never the
program's own. The coin there must hold `VAULT_TOKEN_ASSET` under the script

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(ANCHOR_CMR),
     H_TapData(VAULT_TOKEN_ASSET || VAULT_ID || FUNDING_EPOCH || PRINCIPAL_CMR_SET_HASH)))
```

with the values of the program's own data leaf, so it is this vault's anchor at
this epoch. The clock takes an anchor of exactly one atom, since the clock is the
other. The escrow takes one of one atom or of two.

The anchor's own program then runs in the same transaction and holds input 0 to be
the principal that was made with it. Two atoms of the token exist, so no one can
make a second anchor. `ANCHOR_CMR`, `CONTEST_CLOCK_CMR` and the principals' roots
are values of an instance, so no program needs another's root to compile.

## The liquidation clock

| Value | Bytes | What |
| --- | ---: | --- |
| `VAULT_TOKEN_ASSET` | 32 | The vault's token |
| `VAULT_ID` | 32 | The vault |
| `FUNDING_EPOCH` | 8 | The vault's funding epoch. A slot |
| `ANCHOR_CMR` | 32 | The root of the anchor's program |
| `PRINCIPAL_CMR_SET_HASH` | 32 | The anchor's own: `SHA256(vault_cmr \|\| contest_cmr \|\| liq_contest_cmr)` |
| `CONTEST_CLOCK_CMR` | 32 | The root of the contest clock's program |
| `X_T` | 32 | The trader's key |
| `WT_T_1` to `WT_T_3` | 96 | The trader's watchtowers |
| `MIN_T0` | 4 | The earliest of the times the liquidation's oracle messages state. A slot |
| `MATURED` | 1 | `0` while the liquidation can be aborted as stale, `1` after. A slot |

The coin holds exactly one atom of `VAULT_TOKEN_ASSET` on every path.

| Path | Who | What it requires |
| --- | --- | --- |
| `mature_liq_clock` | anyone | `MATURED` is 0, and the coin has waited 30 blocks. The clock is input 0, and output 0 is the clock with `MATURED` at 1 |
| `abort_stale_liq` | `X_T`, or two of its three watchtowers | `MATURED` is 0, and `T_now` is more than `MIN_T0 + 7,200`. Beside the anchor, to a contest clock |
| `co_spend_with_anchor`, to a contest clock | anyone, with the anchor and the principal | Nothing more, whatever `MATURED` is |
| `co_spend_with_anchor`, burned | anyone, with the anchor and the principal | `MATURED` is 1, or the coin has waited 30 blocks. An output of the spender's choice holds exactly 2 atoms of `VAULT_TOKEN_ASSET` under the one-byte script `OP_RETURN` (`6a`) |
| `co_spend_with_anchor`, made again (`recreate_liq_clock`) | anyone, with the anchor and the principal | `MATURED <= next_matured <= 1`, where the spender names `next_matured`. Output 1 is the anchor at the same epoch and output 3 is this clock with `MATURED` at `next_matured`, one atom each |

"To a contest clock" means that output 1 is the anchor at the same epoch and
output 3 is a coin of the program `CONTEST_CLOCK_CMR`, one atom each. The spender
gives the hash of the data leaf beside that program.

**The wait.** The 30 blocks are counted by the clock's own sequence, in a
transaction of version 2 or later. A sequence that counts time in units of 512
seconds does not serve, and neither does another input's age. Maturing makes a new
coin, whose age starts again and is not read. Making the clock again beside the
anchor also starts its age again, and while `MATURED` stays 0 that age is read: the
30 blocks to mature or to burn count from the new coin.

**Maturing.** The clock moves alone from input 0 to output 0. The principal and the
anchor cannot be in the transaction, because the principal is spent only at input
0, so their ages go on. A matured clock rests at output 0 of that transaction, and
a later move spends it from there. An unconfirmed move that spends the clock must
be rebuilt after it matures.

**Made again.** `CHALLENGE_HIGHER_STATE` in `seqdex/perp-liq-contest` replaces the
current state and leaves the liquidation open, so it spends the clock and makes it
again beside the anchor. Output 3 is this same program beside the same data leaf,
with every parameter, `FUNDING_EPOCH` and `MIN_T0` as they were. Only `MATURED` may
differ, and it never goes back:

| `MATURED` | `next_matured` 0 | `next_matured` 1 | `next_matured` above 1 |
| --- | --- | --- | --- |
| 0 | allowed | allowed | refused |
| 1 | refused | allowed | refused |

The clock checks no age for the step from 0 to 1 on this path, and no signature.
Whether that step may be taken is the principal's to say.

**The abort.** `T_now` is at least 500,000,000, so it is a time and not a height.
It is more than `MIN_T0 + 7,200`, a sum that is refused if it does not fit in 32
bits. The transaction's lock time is at least `T_now`, and consensus accepts it only
once the chain's median time has passed that. Each key signs, with BIP340:

```text
digest = SHA256(TAG || TAG || 0x01 || genesis || txid || vout || T_now)
TAG    = SHA256("SeqDEX/perp/liq-clock")
       = a297ef6d385178d4ff7e378d5028caf583ab95ef1bac787c3b918991db648771
```

`txid:vout` is the clock coin being spent, with `vout` as 4 bytes big-endian.
`T_now` is 4 bytes little-endian. The signature names one coin on one chain and one
time. It does not commit to the outputs or to the hash beside the contest clock.

Age does not end the abort. It ends when someone matures the clock, so whoever
defends the liquidation matures it at block 30.

The program does not check that the three watchtower keys differ, and a key named
twice signs twice. A client checks them when the vault is made. A trader without
watchtowers names its own key three times.

## The auxiliary escrow

| Value | Bytes | What |
| --- | ---: | --- |
| `VAULT_TOKEN_ASSET` | 32 | The vault's token |
| `VAULT_ID` | 32 | The vault |
| `FUNDING_EPOCH` | 8 | The vault's funding epoch. The one slot |
| `ANCHOR_CMR` | 32 | The root of the anchor's program |
| `PRINCIPAL_CMR_SET_HASH` | 32 | The anchor's own |
| `AUX_ASSET` | 32 | The collateral |
| `X_T`, `X_L` | 64 | The trader's and the clearing maker's keys |

The coin holds at least one atom of `AUX_ASSET` on both paths. A coin of any other
asset paid to the address is lost.

| Path | Who | What it requires |
| --- | --- | --- |
| `co_spend_with_anchor` | anyone, with the anchor and the principal | The anchor beside it, of one atom or two. No output is read |
| `cooperative_close_or_roll` | `X_T` and `X_L` | Both sign the whole transaction (`sig_all_hash`), with BIP340. No anchor is needed |

## What a principal must check

The principal programs are not in this repository yet. Every path here but the
abort and the cooperative close is open to anyone, and the clock and the escrow say
nothing of who moves the vault or where to. A principal must fix each of these
itself:

- **The abort's own conditions.** The co-spend to a contest clock makes the same
  outputs as the abort, with no signature, no wait and no `MATURED`. A principal
  cannot tell which of the two the clock ran. The path of `perp-liq-contest` that
  takes an abort must therefore check the trader's or two watchtowers' signature,
  that `T_now` is at least 500,000,000, that the lock time has reached it, that it
  is more than `MIN_T0 + 7,200`, and that the clock it spends has `MATURED` at 0.
  Nothing the clock checks stands in for these. `abort_stale_liq` (Leaf 2) is
  defense in depth: it holds the same conditions a second time, on the clock's own
  path, and the principal's checks are what enforces them.
- **The whole script of output 3.** The hash beside the contest clock's program is
  the spender's and is in no signature. It could stand for any floor, another vault,
  or another leaf that takes the atom. The principal builds the contest clock's data
  leaf and requires that exact script: its floor is `T_now` after an abort, and the
  later of the winning state's time and `MIN_T0` after a resolution or a timeout.
- **The clock it spends.** The principal reads the clock's script at its input,
  built from `MIN_T0` and `MATURED`, wherever it depends on either. It must take
  the real clock and not another coin at some input.
- **The clock it makes.** `INITIATE_LIQUIDATION` and `LIQUIDATE_DURING_CONTEST` fix
  the whole script of the new clock at output 3: its epoch, the true earliest
  oracle time in `MIN_T0`, `MATURED` at 0, and the contest clock's root.
- **Which move it is.** The clock goes to a contest clock on any path of the
  principal. `LIQ_WITHHOLD_TIMEOUT` and Branch A of `RESOLVE_LIQUIDATION_CONTEST`
  use that outcome. A path that leaves the vault in `perp-liq-contest`, such as
  `CHALLENGE_HIGHER_STATE`, must refuse it and require this clock again at output
  3, since the liquidation is resolved only beside this clock.
- **`MATURED` when the clock is made again.** Anyone can name 1 for a clock at 0, at
  any age, which ends the abort early. Anyone can also leave it at 0, which starts
  the 30 blocks again. The principal requires the exact script of output 3, with
  the `MATURED` it allows, and takes the step from 0 to 1 only on its own proof
  that the wait is over.
- **The collateral.** Each path that spends an escrow fixes its output: the same
  script and amount at output `5 + 2c`, or the payouts of the settlement. It checks
  the escrow's script and that it holds the amount `aux_bal[c]` of the vault's
  terms. Anyone can pay a smaller coin to the same address, and that coin must not
  stand in for the collateral.
- **No escrow on any other path.** A path that does neither must refuse every input
  at an escrow's script. Otherwise whoever submits it takes the collateral. This
  holds for every path anyone can run, such as a challenge with a higher state.
- **Every escrow at the end and in a new epoch.** When both atoms are burned or the
  epoch rises, an escrow left behind is never beside an anchor of its epoch again.
  Only `X_T` and `X_L` together can then move it.
- **Where the settlement collateral goes**, and the whole script of output 0.

## What this version leaves out

- **Going back into the anchor.** A vault that resumes from a liquidation first
  moves to a contest clock. Before the clock matures or is 30 blocks old, it cannot
  close in one transaction.

## Programs and weights

| Spend | Program bytes | Witness bytes | Stack bytes | Cost, WU |
| --- | ---: | ---: | ---: | ---: |
| clock `mature_liq_clock` | 1,109 | 302 | 1,517 | 1,066 |
| clock `abort_stale_liq`, the trader | 1,813 | 406 | 2,325 | 1,548 |
| clock `abort_stale_liq`, two watchtowers | 1,926 | 470 | 2,502 | 1,732 |
| clock `abort_stale_liq`, three watchtowers | 1,955 | 534 | 2,595 | 1,732 |
| clock `co_spend_with_anchor`, to a contest clock | 1,434 | 338 | 1,878 | 1,348 |
| clock `co_spend_with_anchor`, burned by age | 1,587 | 310 | 2,003 | 887 |
| clock `co_spend_with_anchor`, burned once matured | 1,513 | 310 | 1,929 | 880 |
| clock `co_spend_with_anchor`, made again | 1,531 | 307 | 1,944 | 1,738 |
| escrow `co_spend_with_anchor` | 1,013 | 237 | 1,354 | 497 |
| escrow `cooperative_close_or_roll` | 602 | 361 | 1,069 | 358 |

Witness is the satisfied Simplicity witness. Stack is the input's serialized witness
stack (witness, program, root, control block). The cost is the bound a node charges
for the pruned program. Every spend's is below the `4 x stack + 50` its stack buys,
so none needs an annex, which the programs would refuse.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_perp_liq_init_clock/*.simf templates/seqdex_perp_aux_escrow/*.simf
cargo run --bin seqc -- descriptor check templates/seqdex_perp_liq_init_clock templates/seqdex_perp_aux_escrow
cargo test --test seqdex_perp_liq_aux
harness/run.py x10 --node-repo /path/to/Sequentia
```

The tests run both programs on the Bit Machine. The principal, the anchor and the
contest clock in them are scripts whose programs are not run.

The anchored regtest `x10` matures the liquidation clock after 30 blocks
and replaces it with a contest clock on timeout. It carries the auxiliary
escrow through the timeout and the cooperative roll, then spends it on
close. It does not run initiation, challenge or price settlement.
