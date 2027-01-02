# SeqDEX perpetuals contest

`seqdex/perp-contest` (`templates/seqdex_perp_contest`) holds the settlement coins of
a SeqDEX perpetuals vault between a trader, `X_T`, and a clearing maker, `X_L`, once
one of them has taken the vault to exit. It holds the state they exit with, and lets
anyone replace that state with a higher one both signed. After a wait it pays the
vault out by five oracle signers' prices.

It is version 1, a Simplicity program alone, and has no key path.
[`seqdex/perp-vault`](seqdex-perp-vault.md) makes it, with `INITIATE_EXIT`. It stands
beside the companions of [seqdex-perp-companions.md](seqdex-perp-companions.md) and
[seqdex-perp-liq-aux.md](seqdex-perp-liq-aux.md), and meets their lists of what a
principal must check ([below](#what-the-companions-leave-to-it)).

| | |
| --- | --- |
| Root (CMR) | `e22751359fcdb3a99adaead987b195073f3664d94efb10c4461eb44246d7d83f` |
| Source SHA256 | `c95d783ccbe1d04712156cb0656189e33bf896982c004da1e7556f1f3dbf9eec` |
| Template hash | `0f672259a0af001ed57d050a63113cf40356689bcb299f137e11bacfcdc6dd5e` |
| Committed program, without witness | 19,096 bytes |
| Cost bound, every branch kept | 176,300 WU |
| `TapData` preimage | 403 bytes |

What it shares with the liquidation contest to come, the waterfall included, is in
`helpers/perp_contest.simf`. The rest is the vault's own `perp_*` helpers, unchanged.

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(values)))
```

with the values below. Integers are little-endian, asset ids are in internal byte
order, and `H_TapData` is the tagged hash `TapData`.

## The data: 403 bytes

| Offset | Bytes | Value | What |
| ---: | ---: | --- | --- |
| 0 | 327 | the vault's data | [As the vault has it](seqdex-perp-vault.md#the-data-327-bytes), unchanged |
| 327 | 32 | `STATE_DIGEST` | The digest of the state that stands |
| 359 | 4 | `HOP_LE` | How many higher states have replaced the first |
| 363 | 8 | `CHALLENGER_BOND_LE` | The last challenger's bond, in atoms of `SETTLE_ASSET` |
| 371 | 32 | `CHALLENGER_SPK_HASH` | SHA256 of the script it goes back to, or 32 zero bytes |

The coin holds `SETTLE_TOTAL` and the challenger's bond. `SETTLE_TOTAL_LE` stays the
vault's own total.

The program reads its own root with `jet::script_cmr` and takes the vault's and the
liquidation contest's from the witness. `SHA256(vault_cmr || its own || liq_contest_cmr)`
must be `CMR_SET_HASH`, so it runs only as the second of the three.

The state, the terms and the byte order of each companion's data are
[the vault's](seqdex-perp-vault.md#the-signed-state). Every path requires that the
four balances of the state it opens sum to `SETTLE_TOTAL`, that its staker fees reach
`COMMITTED_FEE_FLOOR`, and that it has the vault's pledge exactly when the vault has
one. Every path but the cooperative one also takes the epoch's 887 bytes of terms and
checks every rule of theirs.

## Paths

On every path the contest is input 0 and output 0 of its own transaction, with no
annex, and its amount and asset are explicit and the ones in its data. The vault's
anchor is output 1 of the same transaction and holds one atom. The clock holds the
other. Every input and output the program reads is explicit, each input without an
annex, an issuance or a reissuance, and each output without a nonce.

| Path | Who | Wait | Inputs | Outputs |
| --- | --- | --- | --- | --- |
| `COOPERATIVE_CLOSE_OR_ROLL`, the end | `X_T` and `X_L` | none | 0 contest, 1 anchor, 3 receipt if pledged, the clock | 1 both atoms burned, 2 receipt RELEASED if pledged, then the drip and the bond |
| the same, going on | `X_T` and `X_L` | none | the same | 0 `perp-vault`, 1 anchor with both atoms, 2 receipt if pledged, then the drip and the bond |
| `CHALLENGE_HIGHER_STATE` | anyone | none | 0 contest, 1 anchor, 2 clock | 0 contest, 1 anchor, 2 the drip if a bond was held, 3 clock |
| `LIQUIDATE_DURING_CONTEST` | `X_L`'s side | none | 0 contest, 1 to 5 beacons, 6 anchor, 7 clock, the receipt and the escrows anywhere | 0 `perp-liq-contest`, 1 anchor, 2, 4, 6, 8 and 10 beacons, 3 `liq-init-clock`, 5 and 7 escrows, 9 receipt if pledged |
| `FINALIZE_EXIT` | anyone | 120, 60 or 30 blocks | the same | 0 both atoms burned, 2, 4, 6, 8 and 10 beacons, [the payments](#the-payments) from 1 on |
| `ORACLE_HALT_RECOVER` | anyone | 7,200 blocks | 0 contest, 1 anchor, the clock, the receipt and the escrows anywhere | 0 both atoms burned, the payments from 1 on |

"`X_L`'s side" is the clearing maker or two of its three watchtowers, and a signature
given for a third must be good. Signers sign `sig_all_hash`, the whole transaction.
Outputs not named are free, and so are a sponsor's inputs.

A wait is the contest's own input's. The program requires a transaction version of at
least 2 and reads `jet::current_sequence` with `jet::parse_sequence`: a count of
blocks, with the disable bit clear. An old coin at another input does not help.

On the four paths that one side or anyone can run, the program reads every input, at
most 16 of them. No input is at an escrow script of this vault and epoch, whatever its
asset, and none holds the pledge's token, but those the path moves. Each of those is
spent once and whole.

### `COOPERATIVE_CLOSE_OR_ROLL`

The same as [the vault's](seqdex-perp-vault.md#cooperative_close_or_roll), with any state
both signed for this epoch. It need not be the contest's, nor higher than it, since the
two parties sign both.

- At the end the state's fees `F` go to the staker drip, however small.
- Going on, output 0 is `seqdex/perp-vault` at epoch `e + 1`, with the vault's rules
  for it. `F` below 1,441 atoms is the next `COMMITTED_FEE_FLOOR`. From 1,441 on it is
  paid in full, and the next floor is 0.
- A challenger's bond goes back in full, at the output after the drip's, or in its
  place when no drip is due.
- Both atoms leave together, so the clock has to be an input. The program does not name
  its place.

### `CHALLENGE_HIGHER_STATE`

Anyone replaces the contest's state with one that both signed for this epoch and whose
`seq` is higher. There is no last hop: a higher state is taken at any.

- The witness shows the state that stands, too, which must hash to `STATE_DIGEST`.
- The new state keeps every rule of the terms, its collateral and its pledge, so it
  never stands where nothing could settle it.
- Output 0 is this program with the new digest at the next hop. It holds `SETTLE_TOTAL`
  and exactly the bond of that hop. A hop of `2^32 - 1` is its own next.
- The last challenger's bond goes to the staker drip at output 2, all of it.
- Output 3 is the clock, its `T_FLOOR` the later of the old one and the new state's time.
- The new coin is new, so the wait starts again.

| The next hop | Bond | Wait of the contest it makes |
| ---: | ---: | ---: |
| 1 | none | 60 blocks |
| 2 | $10 | 30 blocks |
| 3 | $20 | 30 blocks |
| 4 to 15 | twice the last | 30 blocks |
| 16 and later | $163,840 | 30 blocks |

A bond is `10 * 2^(min(hop, 16) - 2) * 10^8 / settle_scale` atoms. The challenger gives an
x-only output key, and the program hashes the script `OP_1 <key>` itself. At hop 1 the
bond and the script's hash are zero.

### `LIQUIDATE_DURING_CONTEST`

`X_L`'s side takes the contest to `seqdex/perp-liq-contest`, adds `LIQ_BOND_ATOMS`, and
proves that the contest's state is below maintenance margin. The five signers, the
margin and the outputs are [the vault's `INITIATE_LIQUIDATION`](seqdex-perp-vault.md#initiate_liquidation),
but for these:

- Each signer's time is at least the latest of the clock's `T_FLOOR`, the state's time
  and the transaction's lock time. The lock time is at least 500,000,000 and passed.
- The digest, the hop, the challenger's bond and its script go on unchanged in the 589
  bytes of data. Output 0 holds `SETTLE_TOTAL`, that bond and `LIQ_BOND_ATOMS`.
- The clock's atom goes on in `seqdex/liq-init-clock`, its `MIN_T0` the earliest of the
  five times and `MATURED` 0.

### `FINALIZE_EXIT`

Anyone ends the vault once the contest has waited 120 blocks at hop 0, 60 at hop 1 or 30
at a later one. The contest's state is settled by [the waterfall](#the-waterfall).

- **Five signers**, as in a liquidation, but the lock time has no part in it.
- **Open or halted.** For every position, three of the five signers say that its market's
  session is open (bit 0 of the flags), or three say that its feed is halted (bit 1).
  Two of one and two of the other are neither. Markets of collateral alone are not asked.
- **The penalty** is charged only when the state is below maintenance margin both at the
  marks and at the 60-second averages. A pledge's credit counts in that while
  `CREDIT_EXPIRED` is 0.
- **Bitcoin's market** is opened while `SEIZE_EXPIRED` is 0, and only then.

### `ORACLE_HALT_RECOVER`

Anyone ends the vault once the contest has waited 7,200 blocks, with no oracle. The
state is settled by its realized PnL alone, as if every position were closed at no gain
and no loss, at no penalty. Auxiliary assets are at the last prices in the state. The
pledge is released, whatever is still owed.

## The waterfall

All of these are section 5.3.2 of the specification, with no liquidation bond to give
back. Dollar amounts are in units of `10^-8` dollar, and `S` is `settle_scale`.

```text
PnL     = realized + sum over positions  floor(q * ((P - P_entry) * 2^32 - (I - I_entry)) / (10^d * 2^32))
penalty = sum over positions  ceil(ceil(|q| * P / 10^d) * liq_pen / 10,000), or 0
```

with `P` and `I` the medians of the mark and the funding.

**A gain** is paid from the clearing maker's reserve: `min(L_0, floor(PnL / S))` atoms go
to the trader's balance. What the reserve cannot pay is not owed by anyone.

**A loss, then the penalty**, are taken from each kind of collateral in turn: the
trader's settlement balance, the first auxiliary asset, the second, and the pledged
bitcoin. For a balance of `b` atoms with `U = 10^d` at price `P`, and for the settlement
asset with `U = 1` and `P = S`:

1. The loss takes `min(b, ceil(loss * U / P))` atoms, all for the clearing maker. What the
   last atom is worth beyond the loss, each worth rounded down, counts toward the penalty.
2. The penalty takes `min(what is left, ceil(penalty * U / P))` atoms. A fifth of them,
   rounded down, is the stakers', and the rest the clearing maker's.
3. What is left is the trader's.

**The pledged bitcoin** is last. What is left of the loss and the penalty takes
`raw = min(sats, ceil(rest * 10^8 / P_btc))` satoshis, or none once `SEIZE_EXPIRED` is 1.

| | `raw` below 330 | `raw` from 330 on |
| --- | --- | --- |
| The receipt | RELEASED | CERTIFIED for one Bitcoin transaction |
| `B_rel` | To `seqdex/solvent-release-escrow`, in full | To the clearing maker, in full |
| The Bitcoin outputs | None | `raw` to the clearing script, and the rest to the trader after 144 blocks |

If fewer than 330 satoshis would be left for the trader, the clearing maker's output takes
them as well, and is the only one. The trader's is `P2TR(NUMS, <144>
OP_CHECKSEQUENCEVERIFY OP_DROP <P_trader> OP_CHECKSIG)` with Bitcoin's tags. A CERTIFIED
receipt's `EXPECTED_SHA_OUTPUTS` is SHA256 of those outputs as Bitcoin serializes them,
which `L_liquidate` of the pledge's vault requires of its spend.

The program does not divide by a price. The spender says how many atoms each step takes,
and the program checks each: it is the least number worth the debt, or the whole balance.
No other number is accepted, so the spender has no choice.

### The payments

Output 0 burns exactly two atoms of the vault's token under `OP_RETURN` (`6a`). These
follow, in this order, each at the next free output, and one of no atoms is left out:

1. the pledge's receipt, RELEASED or CERTIFIED, at epoch `e` with its two flags unchanged,
2. `SETTLE_ASSET` to the trader, to the clearing maker, and to the staker drip,
3. `B_rel` to `seqdex/solvent-release-escrow`, when the pledge is released,
4. the challenger's bond, in full,
5. the first auxiliary asset to the trader, to the clearing maker, and to the drip,
6. the second, in the same way.

The clearing maker's `SETTLE_ASSET` is its reserve, what the steps took, and `B_rel` when
Bitcoin is seized, in one output. The drip's is the state's fees and its fifth, in one.

On a recovery the payments are outputs 1, 2, 3 and so on. On a finalization they pass over
the five beacons' outputs: 1, 3, 5, 7, 9, 11, 12, 13 and so on.

The settlement asset's payments sum to what the coin held, and each auxiliary asset's to
its escrow. Anyone may add inputs of their own for the network fee.

## What the companions leave to it

| Left to the principal | Here |
| --- | --- |
| The next principal: script, asset and amount of output 0 | Exact on every path that has one |
| The anchor beside it, its epoch and its atoms | Spent at input 1, or 6 beside the beacons. Made with one atom at `e`, or two at `e + 1` |
| The atom at output 3 | The whole script of the clock: keys, epoch, floor or `MIN_T0`, `MATURED` 0 |
| The clock's own floor | Read from the clock that is spent, whose whole script is checked, on the three paths that use it |
| The collateral when both atoms are burned | Every atom, by the waterfall, or in the hands of the two parties, who both sign |
| Each escrow at output `5 + 2c`, whole, from the real escrow | On a liquidation. On the two paths that end the vault alone, each is spent whole and paid out |
| No escrow at any other input | Every path but the cooperative one, for every asset |
| What a CERTIFIED receipt expects | Hashed by the program from the pledge and the split |
| Escrows at the end and in a new epoch, when both sign | Left to the two signers, as in the vault |

## Choices and limits

Where sources differ or leave something open, this is what the program does.

- **A challenger's script is P2TR.** The specification has a `challenger_spk_hash` and does
  not say what it may be. A hash that stands for no script would leave a bond that
  cannot be paid, and then nothing could ever finalize the contest. So the challenger gives
  an output key and the program makes the hash. A key that no one can spend loses only
  the challenger's own bond.
- **A bond is exact.** More than the schedule is refused, as less is.
- **A release of the pledge's bitcoin.** A pledge the seizure leaves alone is released by
  the clearing maker's preimage, which `seqdex/solvent-release-escrow` pays for with
  `B_rel`. This program does not see Bitcoin and does not check that it moves.
- **A pledge is not registered here.** A vault goes on from a contest with the pledge it
  has or without it. To register a new one it goes on first, and registers as a vault.
- **A halted market** settles at the price its signers still publish. A closed one that is
  not halted waits for its session, and the clock of 7,200 blocks runs meanwhile.
- **A recovery forgets unrealized PnL.** The side with an open gain should finalize within
  7,200 blocks of the last challenge, and can whenever five signers publish.
- **The recovery does not name the clock's input.** It burns two atoms, and only the clock
  holds the second. It reads no floor, having no oracle to compare with.
- **Payout scripts** are hashes in the terms, and the program cannot tell one that stands
  for no script. Such a hash stops every payment to it, and with it both paths that end
  the vault alone. A client checks the terms before it signs them, as for the vault.
- **Small payments** are not left out. An atom that is due is paid, and a transaction with
  many of them pays its fee from a sponsor's input.
- **Sixteen inputs** are the most any path but the cooperative one may have. A finalization
  with a pledge and two escrows uses eleven, and leaves five for the fee.
- **A large witness.** A liquidation or a finalization with sixteen positions and every
  collateral has a witness above 32 KiB, as in the vault. A node accepts it, and this
  descriptor is version 2.
- **Not here yet.** `seqdex/perp-liq-contest` is a separate program to come. Until it
  exists, a coin sent to it cannot be spent, and the clearing maker alone can send one. So
  neither this contest nor the vault must hold real value yet.

## Programs and weights

| Spend | Program bytes | Witness bytes | Stack bytes | Cost, WU | Budget, WU | Memory, bits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| close, 1 position | 3,921 | 824 | 4,851 | 2,336 | 19,454 | 63,566 |
| close, a pledge, a challenger, 16 positions | 5,590 | 1,691 | 7,387 | 6,915 | 29,598 | 98,822 |
| roll, fees carried | 4,354 | 910 | 5,370 | 3,278 | 21,530 | 91,550 |
| roll, a pledge carried, a challenger | 6,132 | 1,235 | 7,473 | 5,243 | 29,942 | 136,339 |
| roll, a pledge released, fees paid, a challenger, 16 positions | 6,189 | 1,777 | 8,072 | 8,014 | 32,338 | 142,908 |
| challenge to hop 1 | 6,806 | 1,579 | 8,491 | 19,248 | 34,014 | 175,807 |
| challenge to hop 2 | 6,876 | 1,611 | 8,593 | 19,295 | 34,422 | 177,599 |
| challenge to hop 3 | 7,001 | 1,611 | 8,718 | 19,345 | 34,922 | 177,599 |
| challenge to hop 3, a pledge, 2 escrows, 16 positions | 8,579 | 3,370 | 12,055 | 29,397 | 48,270 | 334,410 |
| liquidation, no position | 8,882 | 2,083 | 11,071 | 25,349 | 44,334 | 363,593 |
| liquidation, 1 position | 12,020 | 3,892 | 16,018 | 32,971 | 64,122 | 375,222 |
| liquidation, 8 positions | 12,015 | 16,555 | 28,676 | 87,116 | 114,754 | 542,780 |
| liquidation, 16 positions | 12,040 | 31,027 | 43,173 | 149,106 | 172,742 | 890,108 |
| liquidation, a pledge, 2 escrows, a challenger, 16 positions | 14,271 | 36,802 | 51,179 | 171,714 | 204,766 | 919,500 |
| liquidation, the same by three watchtowers | 14,359 | 36,931 | 51,396 | 172,010 | 205,634 | 929,770 |
| finalization, no position | 10,417 | 2,075 | 12,598 | 27,421 | 50,442 | 362,683 |
| finalization, 1 position | 13,013 | 3,828 | 16,947 | 34,449 | 67,838 | 370,092 |
| finalization, 8 positions | 13,009 | 16,491 | 29,606 | 88,593 | 118,474 | 537,650 |
| finalization, 16 positions | 13,034 | 30,963 | 44,103 | 150,584 | 176,462 | 884,978 |
| finalization, a pledge released, 2 escrows, a challenger, 16 positions | 15,712 | 36,738 | 52,556 | 173,915 | 210,274 | 914,370 |
| finalization, a pledge seized, 2 escrows, a challenger, no position | 14,611 | 7,850 | 22,567 | 50,936 | 90,318 | 594,967 |
| finalization, a pledge seized, 2 escrows, a challenger, 1 position | 15,961 | 9,659 | 25,726 | 58,558 | 102,954 | 594,967 |
| finalization, a pledge seized, 2 escrows, a challenger, 8 positions | 15,655 | 22,266 | 38,027 | 111,925 | 152,158 | 590,487 |
| finalization, a pledge seized, 2 escrows, a challenger, 16 positions | 15,680 | 36,738 | 52,524 | 173,915 | 210,146 | 914,370 |
| recovery, no position | 8,131 | 1,369 | 9,606 | 19,917 | 38,474 | 136,430 |
| recovery, 1 position | 8,507 | 1,403 | 10,016 | 20,101 | 40,114 | 137,518 |
| recovery, a pledge, 2 escrows, a challenger, 16 positions | 10,690 | 2,364 | 13,160 | 27,055 | 52,690 | 252,947 |

Witness is the satisfied Simplicity witness. Stack is the input's serialized witness
stack (witness, program, root, control block). The cost is the bound a node charges
for the pruned program, and the budget is the `4 x stack + 50` the stack buys. No
spend can add an annex, so each must pay for itself. Every one does, and is far below
the 4,000,050 WU a node allows at most. Memory is the node's own bound, of at most
5,242,880 bits.

The tightest spends are again those with many positions. Among 108 shapes of liquidations
and finalizations, with 1, 15 and 16 positions, with and without a pledge, auxiliary
assets, a challenger and watchtowers, the tightest is a liquidation of sixteen positions and one
escrow, signed by the clearing maker. Its budget is 11.5 percent above its cost. The
dearest is a finalization with every collateral, at 173,915 WU.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_perp_contest/*.simf
cargo run --bin seqc -- descriptor check templates/seqdex_perp_contest
cargo test --release --test seqdex_perp_contest
harness/run.py x10 --node-repo /path/to/Sequentia
```

The tests run the program on the Bit Machine for every path. `seqdex/perp-vault`'s own
program makes the contest in them, and the anchor, the contest clock, the auxiliary
escrow and the pledge's receipt run over the same transactions. The liquidation contest is
a script only. Every payment is compared with the specification's formulas, in signed
arithmetic, to the last atom: at each boundary, at the extremes of every range, in 48
random vaults, and in one case whose amounts the wallet kit gives.

The anchored regtest `x10` funds a liquidation contest directly. After the
timeout it resumes as an ordinary contest at hop 1. The trader raises the
clock floor and both parties roll the contest into a vault. The test does
not run initiation, challenge or price settlement.
