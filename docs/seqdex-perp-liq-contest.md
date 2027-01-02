# SeqDEX perpetuals liquidation contest

`seqdex/perp-liq-contest` holds the settlement coins during a disputed liquidation.
A higher signed state can replace the one under review. The five market roots,
their times and the Bitcoin credit decision stay fixed at initiation. Anyone can
finalize after the waits. A stale snapshot or a solvent state sends the full
liquidation bond to the trader and starts an ordinary contest. A breach settles
the vault. Cooperative close and roll belong to the [vault](seqdex-perp-vault.md).

## Sealed program

| Field | Value |
| --- | --- |
| Template version | 1 |
| Descriptor version | 2 |
| Compiler | `simplicityhl 0.7.2` |
| Internal key (NUMS) | `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0` |
| Root (CMR) | `10fa6cf17bf91575bf26581a43a74f7eaa204b561ea8caa26daebd4ccf678766` |
| Source SHA256 | `1068b831598806c0223516d5e999a61801a01979d478ab92ae11de45f7f2504a` |
| Template hash | `4fb3f017c1989edd3abc50d013fb06264deb1d8e4db95d067cda10a3102a2ade` |
| Committed program, without witness | 18,003 bytes |
| Cost bound, every branch kept | 206,737 WU |
| TapData preimage | 589 bytes |

The two leaves are `liquidation` and `terms`. The output is
`P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(values)))`. The
[address vectors](../templates/seqdex_perp_liq_contest/vectors.json) cover both
hash orders with both output key parities. The control block contains the
32-byte tagged data hash as its only sibling.

## TapData layout

Offsets start at zero. Integers in this leaf are little-endian. Asset IDs use
internal byte order. Bytes 0 through 326 are exactly the funding epoch's
[vault data](seqdex-perp-vault.md#the-data-327-bytes). The ordinary contest
shares the first 403 bytes.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 32 | `VAULT_ID` |
| 32 | 8 | `FUNDING_EPOCH_LE` |
| 40 | 32 | `EPOCH_DATA_HASH`, SHA256 of the 887-byte terms |
| 72 | 32 | `TRADER_KEY` |
| 104 | 32 | `CLEARING_KEY` |
| 136 | 32 | `OPERATOR_KEY` |
| 168 | 32 | `CMR_SET_HASH` |
| 200 | 4 | `EXPIRY_HEIGHT_LE` |
| 204 | 2 | `EXIT_DELTA_LE` |
| 206 | 32 | `SETTLE_ASSET` |
| 238 | 8 | `SETTLE_TOTAL_LE`, excluding both contest bonds |
| 246 | 8 | `EXIT_FEE_LE` |
| 254 | 32 | `VAULT_TOKEN_ASSET` |
| 286 | 1 | `PLEDGE_PRESENT` |
| 287 | 32 | `PLEDGE_TOKEN_ASSET`, zero when absent |
| 319 | 8 | `COMMITTED_FEE_FLOOR_LE` |
| 327 | 32 | `STATE_DIGEST` |
| 359 | 4 | `HOP_LE` |
| 363 | 8 | `CHALLENGER_BOND_BAL_LE` |
| 371 | 32 | `CHALLENGER_SPK_HASH`, zero exactly when the balance is zero |
| 403 | 37 | `INDEX_1`, `TIME_1_LE`, `ROOT_1` |
| 440 | 37 | `INDEX_2`, `TIME_2_LE`, `ROOT_2` |
| 477 | 37 | `INDEX_3`, `TIME_3_LE`, `ROOT_3` |
| 514 | 37 | `INDEX_4`, `TIME_4_LE`, `ROOT_4` |
| 551 | 37 | `INDEX_5`, `TIME_5_LE`, `ROOT_5` |
| 588 | 1 | `BTC_CREDIT_ACTIVE_T0`, at most `PLEDGE_PRESENT` |

Each root record is a 1-byte signer index, a 4-byte timestamp and a 32-byte
root. Indices increase strictly from the set 1 through 7. Times are at least
500,000,000 and span at most 120 seconds. `MIN_T0` is the minimum of all five.
Initiation authenticates the messages. This program checks the committed bytes
and uses the roots directly without soliciting another round of signatures.

`CMR_SET_HASH` is SHA256 of the concatenation of the vault CMR
`de373bcf6547ef01954533d51abaa50f5d0ac9067ab5bff283fc799b8f0366d3`,
the witnessed ordinary `CONTEST_CMR` and this program's own CMR, in that order.
The [signed state](seqdex-perp-vault.md#the-signed-state) commits to the chain,
vault, epoch, balances, pledge and ordered positions. Each path checks the
winning state's four buckets sum to the epoch total, its fees meet the floor,
and its collateral matches the epoch terms.

## Inputs and bonds

Input 0 spends output 0 of the previous transaction. Its settlement amount is
`SETTLE_TOTAL + LIQ_BOND_ATOMS + CHALLENGER_BOND_BAL`. Input 1 spends the
same transaction's output 1, the one-atom principal anchor. Input 2 spends the
one-atom [liquidation clock](seqdex-perp-liq-aux.md#the-liquidation-clock)
bound to this epoch, the trader, the trader's watchtowers, `MIN_T0` and
`MATURED`. The clock may have matured independently.

There are at most 16 inputs. All have explicit amounts and assets, without
annexes or issuances. Each required output has an explicit amount and asset,
the prescribed script hash and no nonce. On every path except challenge, each
positive auxiliary balance must come in whole from its own epoch escrow
exactly once. Other escrows of this epoch cannot join the spend.

`LIQ_BOND_ATOMS` is the maker's liquidation bond, worth at least $100 and
bounded by 10^15 atoms. The separate supersession bond is zero at hops 0 and
1. For hop `h >= 2` it is

```text
(1,000,000,000 / settle_scale) * 2^(min(h, 16) - 2) atoms
```

One settlement atom is 1 or 100 units of 10^-8 dollar. The bond starts at $10
and stops increasing at $163,840. A replacement pays the previous positive
bond to the fee drip at output 2. Every other path refunds it in full at
output 2 to the committed challenger. With zero balance there is no refund.

## Spending paths

### CHALLENGE_HIGHER_STATE

Anyone can open the current state and supply a strictly higher sequence with
both parties' BIP340 signatures over the replacement digest. Output 0 retains
the epoch, liquidation bond and entire snapshot, with the new digest, hop,
bond and refund script hash. The hop saturates at 4,294,967,295. Output 1
recreates the anchor. Output 3 recreates the liquidation clock. Maturity can
stay unchanged or advance from 0 to 1 after the clock's own 30 blocks. No
receipt or auxiliary escrow is spent. The new principal begins its own wait.

### LIQ_WITHHOLD_TIMEOUT

Anyone can open the committed state without oracle openings or signatures once
input 0 has a block distance of at least 180. The transaction version must be
at least 2, with sequence disable and time-unit flags clear. Another input's
age cannot satisfy this wait. Resume the ordinary contest with clock floor
`max(state.time, MIN_T0)`. Leave the receipt unspent.

### ABORT_STALE_LIQ

While `MATURED = 0`, the trader or at least two of the three trader watchtowers
may abort with `now > MIN_T0 + 7,200` seconds. Overflow is refused. The
transaction must satisfy `check_lock_time(now)`. The BIP340 message is

```text
tagged("SeqDEX/perp/liq-clock", 01 || genesis || clock_txid || clock_vout_be32 || now_le32)
```

The principal checks the authorization itself. It resumes the ordinary contest
with floor `now`, leaving the receipt unspent. No price openings are required.

### FINALIZE_LIQUIDATION

Input 0 must wait 60 blocks at hops 0 and 1, or 30 thereafter. The clock must
be mature or input 2 must independently wait 30 blocks. All relative waits
use block sequences with version at least 2. With a pledge, spend exactly one
ACTIVE [receipt](seqdex-btc-pledge-receipt.md) for this pledge, binding and
epoch. Its present flags satisfy `SEIZE_EXPIRED <= CREDIT_EXPIRED <= 1`.

**Branch A, stale or solvent.** If the state time exceeds `MIN_T0`, opening
its positions proves staleness without market data. Otherwise open each
position, each positive auxiliary balance and any registered Bitcoin pledge
against the catalog and all five original roots. A Bitcoin mark is required
even after credit expires. Compute the [two margin tests](seqdex-perp-vault.md#the-margin)
using the frozen credit bit and 95% Bitcoin weight when active. Equity at or
above maintenance at either the median mark or the 60-second average is solvent.

Branch A, timeout and abort all use the following outputs. The ordinary
contest loses the snapshot and retains the winning digest.

| Index | Required output |
| ---: | --- |
| 0 | Full `SETTLE_TOTAL` to `seqdex/perp-contest` at hop 1, bond 0 and zero challenger hash |
| 1 | Same one-atom anchor |
| 2 | Winning challenger refund when positive |
| 3 | One-atom ordinary contest clock at the path's floor, `max(state.time, MIN_T0)` for Branch A |
| 4 | Unchanged ACTIVE receipt for Branch A with a pledge |
| 5, 7 | First and second positive auxiliary balances in their original escrows |
| 9 | 100% of `LIQ_BOND_ATOMS` to `TRADER_SPK_HASH` |

**Branch B, below maintenance at both prices.** The four buckets are trader
cash `T`, maker reserve `L`, accrued staker fees `F_fee` and the Bitcoin
release bond `B_rel`. Fees and the release bond remain separate from PnL and
penalties. The program checks the following waterfall in order.

1. Net realized PnL with each position's mark PnL, including funding and
   rounding each signed result down. Transfer losses from T to L, rounding
   up to atoms and capped by T. Transfer gains from L to T, rounding down
   and capped by L. Unpaid loss is senior debt.
2. Sum each position's penalty, rounding up mark notional and then its
   penalty in basis points. Credit excess paid on senior loss against this
   junior claim. Take the remaining penalty from T, rounding up and capped
   by T. The drip receives one fifth of the penalty atoms rounded down,
   and L receives the rest.
3. Sweep auxiliary balances in terms order. For each, take senior debt
   first, then junior debt, at the unweighted mark. The exact take is
   `min(balance, ceil(debt * 10^decimals / mark))`. Credit senior overpayment
   against junior debt. Send the maker the senior atoms and junior atoms
   less the drip's floored fifth of junior atoms. Return unused atoms to
   the trader.
4. For a pledge, compute the same capped ceiling for the sum of residual
   debts in satoshis at the Bitcoin mark. Below 330 satoshis or with seizure
   expired, emit a RELEASED receipt and lock all of `B_rel` in
   `SolventReleaseEscrow` (`seqdex/solvent-release-escrow`). Its data is
   `SETTLE_ASSET || H_REL || CLEARING_SPK_HASH || TRADER_SPK_HASH`.
   Otherwise emit a CERTIFIED receipt and return `B_rel` to the maker.

Certification binds SHA256 of the serialized Bitcoin outputs without the
output count. The first pays the clearing script. A surplus of at least 330
satoshis goes to a NUMS Taproot output with the single Bitcoin leaf
`<144> CSV DROP <trader Bitcoin key> CHECKSIG`. A smaller surplus joins the
first payment. The receipt retains its epoch and expiry flags.

Output 0 pays the final L plus the liquidation bond and any returned release
bond to `CLEARING_SPK_HASH`. Output 1 burns both vault token atoms at
`OP_RETURN`. After any refund at 2, positive payments are consecutive in
this order. Pay the trader's remaining cash, then accrued fees plus the
settlement drip, then maker, drip and trader for each auxiliary asset, then
the receipt and any release escrow. Omit zero payments.

## Measurements and limits

| Spend | Program bytes | Witness bytes | Stack bytes | Cost, WU | Budget, WU | Memory, bits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Challenge | 9,441 | 3,522 | 13,069 | 29,877 | 52,326 | 252,270 |
| Withholding timeout | 9,347 | 2,429 | 11,882 | 25,327 | 47,578 | 248,561 |
| Stale abort | 9,730 | 2,625 | 12,461 | 26,140 | 49,894 | 344,597 |
| A, stale | 10,107 | 2,463 | 12,676 | 26,394 | 50,754 | 302,835 |
| A, solvent | 14,243 | 36,188 | 50,537 | 200,719 | 202,198 | 2,006,602 |
| B, released | 15,565 | 36,228 | 51,899 | 202,335 | 207,646 | 2,013,322 |
| B, certified | 16,098 | 36,228 | 52,432 | 202,686 | 209,778 | 2,013,322 |

Each row uses 16 positions, two funded auxiliary assets, a registered
2,000,000 satoshi pledge, an initially unmatured clock and 16 inputs.
The portfolio has $60,423 of mark notional. Challenge advances maturity,
abort uses three watchtowers, and Branch B uses a $1,101 loss and a $604.23
penalty. The current receipt has expired credit on both Branch B rows.
Seizure has expired only on the released row. Credit counted at initiation.

Cost is the pruned bound rounded up to whole WU. Stack includes the count,
lengths, satisfied witness, program, 32-byte CMR and 65-byte control block.
Each spend must satisfy both `cost <= 4 * stack + 50` and
`cost <= 4,000,050 WU`. The node's Bit Machine memory bound is 5,242,880
bits. The smallest measured budget margin is 1,479 WU on solvent Branch A.
The table measures these witnesses. Pruning and rounding paths can change
with the positions and payments.

The tests execute the principal on the Bit Machine and check ACTIVE,
RELEASED and CERTIFIED transitions with the receipt program. They use a
fixture CMR for the ordinary contest and check the successor script. They
do not spend that successor, broadcast a transaction or execute the Bitcoin
seizure. The covenant commits the Bitcoin outputs for subsequent enforcement.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_perp_liq_contest/seqdex_perp_liq_contest.simf
cargo run --bin seqc -- descriptor check templates/seqdex_perp_liq_contest/descriptor.json
cargo test --test descriptor vectors_cover_every_order_of_every_branch_with_both_parities
cargo test --test seqdex_perp_liq_contest --test foreign_gate --test descriptor
```

The anchored regtest `x10` funds a liquidation contest directly and lets it
time out into an ordinary contest without running initiation, challenge or
price settlement.
