# The staker fee on SeqDEX fills

Three templates commit a staker fee rate and destination for every fill.

| Template | Version | Root | Template hash |
|---|---|---|---|
| `templates/seqdex_order_4` | `seqdex/order` 4 | `1bf47c88e48638d779cd99cfc6b4f269c983830e24ae6b964ed7ff7a3e02c28e` | `2dcfaa14368dd11d685fa6bcfd21a3d19828a8714c606b6027942a776c53fc67` |
| `templates/seqdex_pool_3` | `seqdex/pool` 3 | `a77b101a3b0be6b9acfa9c954a21462ba09b76f67326b19066b4afd688893ace` | `cc8fb0cdf5cee41e10886c99d20bd2c3c021bd65b148ac885cf8a2c4de97c779` |
| `templates/seqdex_round_order_2` | `seqdex/round-order` 2 | `e3658075e537d10ae63e82bb00fb5f5160818e4da3795afc40c75dd2f5d8694e` | `93541f33d595e17cbe575af174e63c3375c22a7cda05d963cd721266443f0848` |

These versions use four outputs per covenant input. Start with the terms of
the preceding [order](seqdex-order.md), [pool or round order](seqdex-pool-and-round.md).
Append `FEE_BPS` (8 bytes, big-endian) and `FEE_SCRIPT` (32 bytes) in that
order. Every path repeats these bytes in the witness and checks the full data
leaf. Each template has one CMR across all fee settings.

The new terms change the addresses even at the defaults. Identify the
template by its hash and use the original spending data for existing coins.
The shared split check lives in `helpers/staker_fee.simf`. The Rust builders
live in `crates/sequentia-contracts/src/staker_fee.rs`.

## The split

A fill's gross payment is what the taker pays at the covenant's price, rounded up:

```
gross = ceil(amount * num / den)
fee   = floor(gross * FEE_BPS / 10,000)
maker = gross - fee
```

`FEE_BPS` ranges from 0 to 9,999, with a default of 5. The program computes
`gross * FEE_BPS - fee * 10,000` with 128-bit products and checked subtraction.
The difference must be nonnegative and below 10,000. This proves
`fee * 10,000 <= gross * FEE_BPS < (fee + 1) * 10,000` even at the largest
`u64` gross. For a gross of 19,999 atoms, rates of 3, 5 and 8 basis points
give fees of 5, 9 and 15 atoms respectively.

| Fill | `amount` | `num / den` | Payment asset |
|---|---|---|---|
| Order | the fill, in `ASSET_A` | `RATE_NUM / RATE_DEN` | `ASSET_B` |
| Pool, selling `BASE` | the `BASE` paid out | `ASK_NUM / ASK_DEN` | `QUOTE` |
| Pool, buying `BASE` | the `QUOTE` paid out | `BID_DEN / BID_NUM` | `BASE` |
| Round order | the fill, in `ASSET_A` | the round's rate | `ASSET_B` |

The fee comes out of the maker's side: the taker pays the quoted price and no
more, and a maker's rate, quotes and limit are all stated before the fee.

Each amount is exact. For one `amount` there is one `gross`, one `fee` and one
credit, and the program refuses any other. An order of version 3 takes a credit
over the price; version 4 does not, because an atom more could move the fee.

## The outputs

Covenant input `k` owns outputs `4k` to `4k+3`:

| Output | Order, round order | Pool, its `BASE` coin at input `k` |
|---|---|---|
| `4k` | the taker's (the round's); never read | the taker's; never read |
| `4k+1` | `MAKER`'s credit, `gross - fee` | the pool's coin of the payment asset, larger by `gross - fee` |
| `4k+2` | a partial fill's remainder; free in a whole fill | the pool's coin of the asset it pays out |
| `4k+3` | the fee; free when none is due | the fee; free when none is due |

So a pool's two coins are `QUOTE` then `BASE` after it sells, and `BASE` then
`QUOTE` after it buys. The next fill takes them as inputs in the usual order,
`BASE` at `j` and `QUOTE` at `j+1`. The pool's `QUOTE` input owns `4j+4` to
`4j+7` and reads none of them.

The credit, the remainder and the fee are explicit and carry no nonce. The fee
output must match `FEE_SCRIPT`, the SHA256 of the raw 34-byte
[`seqdex/fee-drip` scriptPubKey](seqdex-fee-drip.md). Derive that script
for the intended denominator and check the hash before funding. The fill
program enforces the committed hash and cannot identify the destination
covenant from the hash alone. For the default denominator 1,440,
`FEE_SCRIPT` is `9b23a404d91a40c8938349b6d02052118530a43b9f571de93e1b58f6757f56c9`.
The corresponding script is

```
5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c
```

No two stride-4 inputs own one output, so no output pays two stride-4 covenants:
two orders filled in one transaction make two credits and two fees, and a maker
whose `MAKER` is the fee covenant's own script still needs both outputs (`4k+1`
and `4k+3`).

**Cross-layout `MAKER` rule.** `MAKER` in `seqdex/order` version 4 and
`seqdex/round-order` version 2 **must** be a plain key/wallet payout script —
never a covenant sharing the opposite output parity, and in particular never a
legacy 2-output SeqDEX covenant (`seqdex/order` versions 1–3,
`seqdex/guarded-order` versions 1–2, `seqdex/round-order` version 1, or
`seqdex/pool` versions 1–2). When `MAKER` is a wallet script, a stride-4 credit
(`4k+1`, odd) never shares a credit with a 2-output covenant (`2m`, even) and
never matches any covenant remainder (`2m+1` or `4j+2`), so the two layouts can
safely meet in one transaction. Conversely, if a stride-4 order at input
`k >= 1` set `MAKER` to a 2-output covenant's script, spending a coin of that
2-output covenant at input `m = 2k` would put its remainder at output
`2m + 1 = 4k + 1`, simultaneously satisfying the stride-4 order's `MAKER`
credit out of the maker's own resting coin and letting the taker steal the
fill. (Likewise, a legacy 2-output order at input `2j+1` must never set `MAKER`
to a stride-4 covenant's script, whose remainder sits at even output `4j+2`;
two stride-4 covenants own disjoint windows `[4k..4k+3]`, and `4k+3` pays the
committed fee destination when due.)

## When no fee is due

When `FEE_BPS = 0` or the fee rounds down to zero, the fill makes no fee output. The
spender says which case it is in `PATH`, by `FEE`, and the program holds `FEE` to
the amounts:

- `FEE` true: output `4k+3` pays at least one atom, and exactly `floor(gross * FEE_BPS / 10,000)`,
  where the gross is the credit and the fee together;
- `FEE` false: the gross is the credit alone, and `floor(gross * FEE_BPS / 10,000)` is zero.

Both cases also require the gross to be exactly the price. At 5 basis points a gross of 1,999
is paid only as a credit of 1,999 with `FEE` false, and a gross of 2,000 only as a
credit of 1,999 and a fee of 1 with `FEE` true. The credits are equal; the price
tells the two apart. With `FEE` false the program does not read output `4k+3`,
which is then the taker's, whatever it holds.

A zero-atom fee output is never asked for. It could not be: consensus refuses a
zero-atom output at a spendable script (`bad-txns-in-ne-out`), so such a fill
could not be mined.

**Relay and small fees.** The node's dust rule reads the outputs in the asset the
transaction pays its network fee in. A staker fee of a few atoms is dust, and not
relayed, when the network fee is in the payment asset; it relays when the network
fee is in any other asset. This is relay policy: a block may hold either.

**Splitting a fill.** At 5 basis points a fill cut into pieces of under 2,000 atoms of payment each
owes no fee. One order fills once in a transaction, so each piece needs a
transaction of its own, and pays its network fee. `MIN_LOT` bounds how small a
piece can be.

## Refunds and withdrawals

An order's and a round order's refund, and a pool's withdrawal, owe no fee. The
key signs the whole transaction and takes the whole coin. A maker who withdraws a
pool to change its quotes pays nothing either.

## Choosing terms

A pool pays the fee on both sides. Ignoring rounding, it avoids a loss on a
round trip when

```
BID <= ASK * (1 - FEE_BPS / 10,000)^2
```

This requires a spread of about 10 basis points at the default rate.
`BASE` and `QUOTE` must differ.
`seqdex/pool` version 3 enforces `BASE != QUOTE` directly in-program on every
fill and pair (leaving `withdraw` open so `MAKER_KEY` can always rescue coins
from a misconfigured address) and in `staker_fee::PoolParams`.
A pool's `MIN_LOT` is of `BASE` moved, the fee included when `BASE` is what the taker
pays. A bid of zero (`BID_NUM` of 0) buys nothing.

An order or round order that must net at least some price sets its rate or limit
at that price divided by `1 - FEE_BPS / 10,000`. Its `MAKER` must be a plain key/wallet payout
script (validated with `staker_fee::validate_maker_script`), never a covenant
script of the 2-output layout.

## Building a spend with no compiler

The witness stack is `[witness, program, cmr, control block]`, with no annex. The
witness is the data leaf's bytes, then `PATH`'s bits, then the signature where
there is one, padded with zero bits to a whole byte. The program is the path's
constant in `fills.json`:

| Template | Path | `PATH`'s bits | Program | Witness | Cost bound | Budget |
|---|---|---|---|---|---|---|
| `seqdex/order` v4 | `fill` | `011` | 1,623 B | 197 B | 570 WU | 7,746 WU |
|  | `fill_no_fee` | `010` | 1,546 B | 197 B | 533 WU | 7,438 WU |
|  | `fill_whole` | `001` | 1,513 B | 197 B | 526 WU | 7,306 WU |
|  | `fill_whole_no_fee` | `000` | 1,436 B | 197 B | 489 WU | 6,998 WU |
|  | `refund_height` | `1`, signature | 664 B | 261 B | 360 WU | 4,174 WU |
|  | `refund_time` | `1`, signature | 664 B | 261 B | 360 WU | 4,174 WU |
| `seqdex/pool` v3 | `sell` | `011` | 1,933 B | 193 B | 734 WU | 8,970 WU |
|  | `sell_no_fee` | `010` | 1,855 B | 193 B | 698 WU | 8,658 WU |
|  | `buy` | `001` | 1,944 B | 193 B | 742 WU | 9,014 WU |
|  | `buy_no_fee` | `000` | 1,867 B | 193 B | 705 WU | 8,706 WU |
|  | `pair` | `10` | 967 B | 193 B | 438 WU | 5,106 WU |
|  | `withdraw` | `11`, signature | 722 B | 257 B | 431 WU | 4,390 WU |
| `seqdex/round-order` v2 | `fill` | `0110`, `N`, `D`, signature | 2,195 B | 309 B | 897 WU | 10,490 WU |
|  | `fill_flip` | `0111`, `N`, `D`, signature | 2,200 B | 309 B | 897 WU | 10,510 WU |
|  | `fill_no_fee` | `0100`, `N`, `D`, signature | 2,115 B | 309 B | 861 WU | 10,170 WU |
|  | `fill_flip_no_fee` | `0101`, `N`, `D`, signature | 2,120 B | 309 B | 861 WU | 10,190 WU |
|  | `fill_whole` | `0010`, `N`, `D`, signature | 2,078 B | 309 B | 850 WU | 10,022 WU |
|  | `fill_whole_flip` | `0011`, `N`, `D`, signature | 2,082 B | 309 B | 850 WU | 10,038 WU |
|  | `fill_whole_no_fee` | `0000`, `N`, `D`, signature | 2,001 B | 309 B | 814 WU | 9,714 WU |
|  | `fill_whole_flip_no_fee` | `0001`, `N`, `D`, signature | 2,005 B | 309 B | 814 WU | 9,730 WU |
|  | `refund_height` | `1`, signature | 710 B | 293 B | 408 WU | 4,486 WU |
|  | `refund_time` | `1`, signature | 709 B | 293 B | 408 WU | 4,482 WU |

The bits are `0PF` for an order, `0SF` for a pool and `0PF` then `FLIP` for a round order.

`P` is whether the fill is partial, `S` whether the pool sells, and `F` is `FEE`;
`FLIP`, `N` and `D` are the round's, as in version 1. The cost bound is the
node's static bound for the pruned program, and the budget is what the stack
buys, 4 weight units a byte and 50 more. No path uses more than a tenth of its
budget, and none needs an annex.

The digest a round's clearer signs is unchanged (`sequentia_contracts::round`).
Use `staker_fee::set_fee_terms(&mut params, bps, denom)` on a builder's
`to_param_map()` before `Template::derive` to select a custom rate and get
the matching output script. Use `staker_fee::required` and `staker_fee::split_at`
for amounts and `staker_fee::slots` for output positions. The default helper
`split` uses 5 basis points and `Split::fee_output` uses the 1,440 collector.
For a custom collector, pay the script returned by `set_fee_terms` when
`split.has_fee()` is true. Read the path program with `Template::pruned_program`.

## Measured

`harness/tests/x6_seqdex_staker_fee.py`, recorded in `harness/records/x6.json`,
on Sequentia Core 25.3.2. Every network fee is in an issued asset.

| Spend | vsize | Covenant inputs: path, cost bound, budget |
|---|---|---|
| Partial fill of an order: the order, a payment coin, a fee coin; seven outputs | 1,139 vB | `fill`, 570 WU, 7,746 WU |
| Two orders filled whole, at inputs 0 and 1; nine outputs | 1,739 vB | `fill_whole`, 526 WU, 7,306 WU; `fill_whole`, 526 WU, 7,306 WU |
| A gross of 2,000 atoms: a credit of 1,999, a fee of 1 | 1,033 vB | `fill_whole`, 526 WU, 7,306 WU |
| A gross of 1,999 atoms: no fee output | 935 vB | `fill_whole_no_fee`, 489 WU, 6,998 WU |
| An order refunded by height | 557 vB | `refund_height`, 360 WU, 4,174 WU |
| A pool sells: its two coins, a payment coin, a fee coin; seven outputs | 1,585 vB | `sell`, 734 WU, 8,970 WU; `pair`, 438 WU, 5,106 WU |
| A pool buys, the same layout | 1,588 vB | `buy`, 742 WU, 9,014 WU; `pair`, 438 WU, 5,106 WU |
| Both pool coins withdrawn | 950 vB | `withdraw`, 431 WU, 4,390 WU; `withdraw`, 431 WU, 4,390 WU |
| A round of an ask filled whole and a bid filled in part, two gap coins, a fee coin; ten outputs | 2,317 vB | `fill_whole`, 850 WU, 10,022 WU; `fill_flip`, 897 WU, 10,510 WU |
| A round order refunded by height | 576 vB | `refund_height`, 408 WU, 4,486 WU |
| The fee covenant's program spends two of these fees | 1,142 vB |  |
