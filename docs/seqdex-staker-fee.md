# The staker fee on SeqDEX fills

Three templates pay 5 basis points of every fill to stakers:

| Template | Version | Root | Template hash |
|---|---|---|---|
| `templates/seqdex_order_4` | `seqdex/order` 4 | `bf90de7c8d50087b8b560c6ae205d3fe97130b434c8e54f442818d48e47da38d` | `927a2fc402275f03dcffbb87c82c005f99d1a9eadadd25cd2413d77ea96eaf17` |
| `templates/seqdex_pool_3` | `seqdex/pool` 3 | `5ad59354d7000b292bb86f8b7dc3f30261303355ab5b4377e49bb7602df7c238` | `010f91d4d05c10a1ee9d71b136b91f794b743291ecb1f61bf0db25f919ecc6ec` |
| `templates/seqdex_round_order_2` | `seqdex/round-order` 2 | `b2d9c61153cff652ab33e18beecbf21755cb3c67637525b53c656792abcd34ac` | `87bb1065e79cefb728f03444151c2ca13fa73295d2f1a9396804f9c2e1b3e137` |

Each is the version before it ([`seqdex-order.md`](seqdex-order.md),
[`seqdex-pool-and-round.md`](seqdex-pool-and-round.md)) with the fee, and with
four outputs to a covenant input in place of two. The terms and the data leaf are
unchanged. The earlier versions are untouched, and coins resting under them are
spent as before. `helpers/staker_fee.simf` holds the rule the three share, and
`crates/sequentia-contracts/src/staker_fee.rs` computes the amounts.

## The split

A fill's gross payment is what the taker pays at the covenant's price, rounded up:

```
gross = ceil(amount * num / den)
fee   = floor(gross * 5 / 10,000) = floor(gross / 2,000)
maker = gross - fee
```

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
goes to the keyless `seqdex/fee-drip` version 1 covenant
([`seqdex-fee-drip.md`](seqdex-fee-drip.md)), whose script is a constant of each
program:

```
51209d2823db10dc3773a010bcde61857bfd10c657714d6614c4070aafd9759f4659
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
keyless `seqdex/fee-drip` version 1 script alone.)

## When no fee is due

A gross under 2,000 atoms owes nothing, and the fill makes no fee output. The
spender says which case it is in `PATH`, by `FEE`, and the program holds `FEE` to
the amounts:

- `FEE` true: output `4k+3` pays at least one atom, and exactly `floor(gross / 2,000)`,
  where the gross is the credit and the fee together;
- `FEE` false: the gross is the credit alone, and `floor(gross / 2,000)` is zero.

Both cases also require the gross to be exactly the price. So a gross of 1,999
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

**Splitting a fill.** A fill cut into pieces of under 2,000 atoms of payment each
owes no fee. One order fills once in a transaction, so each piece needs a
transaction of its own, and pays its network fee. `MIN_LOT` bounds how small a
piece can be.

## Refunds and withdrawals

An order's and a round order's refund, and a pool's withdrawal, owe no fee. The
key signs the whole transaction and takes the whole coin. A maker who withdraws a
pool to change its quotes pays nothing either.

## Choosing terms

A pool pays the fee on both sides, so a pool whose `BID` equals its `ASK` loses 5
basis points each way to anyone who buys from it and sells back at its own
quotes. It breaks even when

```
BID <= ASK * (1 - 0.0005)^2
```

which is a spread of about 10 basis points. `BASE` and `QUOTE` must differ:
`seqdex/pool` version 3 enforces `BASE != QUOTE` directly in-program on every
fill and pair (leaving `withdraw` open so `MAKER_KEY` can always rescue coins
from a misconfigured address) and in `staker_fee::PoolParams`.
A pool's `MIN_LOT` is of `BASE` moved, the fee included when `BASE` is what the taker
pays. A bid of
zero (`BID_NUM` of 0) buys nothing.

An order or round order that must net at least some price sets its rate or limit
at that price divided by 0.9995. Its `MAKER` must be a plain key/wallet payout
script (validated with `staker_fee::validate_maker_script`), never a covenant
script of the 2-output layout.

## Building a spend with no compiler

The witness stack is `[witness, program, cmr, control block]`, with no annex. The
witness is the data leaf's bytes, then `PATH`'s bits, then the signature where
there is one, padded with zero bits to a whole byte. The program is the path's
constant in `fills.json`:

| Template | Path | `PATH`'s bits | Program | Witness | Cost bound | Budget |
|---|---|---|---|---|---|---|
| `seqdex/order` v4 | `fill` | `011` | 1,463 B | 157 B | 428 WU | 6,946 WU |
|  | `fill_no_fee` | `010` | 1,357 B | 157 B | 394 WU | 6,522 WU |
|  | `fill_whole` | `001` | 1,352 B | 157 B | 385 WU | 6,502 WU |
|  | `fill_whole_no_fee` | `000` | 1,250 B | 157 B | 350 WU | 6,094 WU |
|  | `refund_height` | `1`, signature | 547 B | 221 B | 260 WU | 3,538 WU |
|  | `refund_time` | `1`, signature | 546 B | 221 B | 260 WU | 3,534 WU |
| `seqdex/pool` v3 | `sell` | `011` | 1,758 B | 153 B | 575 WU | 8,110 WU |
|  | `sell_no_fee` | `010` | 1,653 B | 153 B | 541 WU | 7,690 WU |
|  | `buy` | `001` | 1,769 B | 153 B | 582 WU | 8,154 WU |
|  | `buy_no_fee` | `000` | 1,663 B | 153 B | 548 WU | 7,730 WU |
|  | `pair` | `10` | 840 B | 153 B | 324 WU | 4,438 WU |
|  | `withdraw` | `11`, signature | 598 B | 217 B | 317 WU | 3,726 WU |
| `seqdex/round-order` v2 | `fill` | `0110`, `N`, `D`, signature | 2,028 B | 269 B | 743 WU | 9,662 WU |
|  | `fill_flip` | `0111`, `N`, `D`, signature | 2,032 B | 269 B | 743 WU | 9,678 WU |
|  | `fill_no_fee` | `0100`, `N`, `D`, signature | 1,919 B | 269 B | 709 WU | 9,226 WU |
|  | `fill_flip_no_fee` | `0101`, `N`, `D`, signature | 1,924 B | 269 B | 709 WU | 9,246 WU |
|  | `fill_whole` | `0010`, `N`, `D`, signature | 1,909 B | 269 B | 697 WU | 9,186 WU |
|  | `fill_whole_flip` | `0011`, `N`, `D`, signature | 1,913 B | 269 B | 697 WU | 9,202 WU |
|  | `fill_whole_no_fee` | `0000`, `N`, `D`, signature | 1,804 B | 269 B | 662 WU | 8,766 WU |
|  | `fill_whole_flip_no_fee` | `0001`, `N`, `D`, signature | 1,808 B | 269 B | 662 WU | 8,782 WU |
|  | `refund_height` | `1`, signature | 592 B | 253 B | 298 WU | 3,854 WU |
|  | `refund_time` | `1`, signature | 592 B | 253 B | 298 WU | 3,854 WU |

The bits are `0PF` for an order, `0SF` for a pool and `0PF` then `FLIP` for a round order.

`P` is whether the fill is partial, `S` whether the pool sells, and `F` is `FEE`;
`FLIP`, `N` and `D` are the round's, as in version 1. The cost bound is the
node's static bound for the pruned program, and the budget is what the stack
buys, 4 weight units a byte and 50 more. No path uses more than a tenth of its
budget, and none needs an annex.

The digest a round's clearer signs is unchanged (`sequentia_contracts::round`).
`staker_fee::required` and `staker_fee::split` give the amounts,
`staker_fee::slots` the outputs, `staker_fee::validate_maker_script` and
`OrderParams` / `PoolParams` / `RoundOrderParams` the instance guards, and
`Template::pruned_program` the programs.

## Measured

`harness/tests/x6_seqdex_staker_fee.py`, recorded in `harness/records/x6.json`,
on Sequentia Core 25.3.2. Every network fee is in an issued asset.

| Spend | vsize | Covenant inputs: path, cost bound, budget |
|---|---|---|
| Partial fill of an order: the order, a payment coin, a fee coin; seven outputs | 1,089 vB | `fill`, 428 WU, 6,946 WU |
| Two orders filled whole, at inputs 0 and 1; nine outputs | 1,639 vB | `fill_whole`, 385 WU, 6,502 WU; `fill_whole`, 385 WU, 6,502 WU |
| A gross of 2,000 atoms: a credit of 1,999, a fee of 1 | 982 vB | `fill_whole`, 385 WU, 6,502 WU |
| A gross of 1,999 atoms: no fee output | 878 vB | `fill_whole_no_fee`, 350 WU, 6,094 WU |
| An order refunded by height | 517 vB | `refund_height`, 260 WU, 3,538 WU |
| A pool sells: its two coins, a payment coin, a fee coin; seven outputs | 1,489 vB | `sell`, 575 WU, 8,110 WU; `pair`, 324 WU, 4,438 WU |
| A pool buys, the same layout | 1,492 vB | `buy`, 582 WU, 8,154 WU; `pair`, 324 WU, 4,438 WU |
| Both pool coins withdrawn | 867 vB | `withdraw`, 317 WU, 3,726 WU; `withdraw`, 317 WU, 3,726 WU |
| A round of an ask filled whole and a bid filled in part, two gap coins, a fee coin; ten outputs | 2,213 vB | `fill_whole`, 697 WU, 9,186 WU; `fill_flip`, 743 WU, 9,678 WU |
| A round order refunded by height | 537 vB | `refund_height`, 298 WU, 3,854 WU |
| The fee covenant's program spends two of these fees | 1,074 vB | |
