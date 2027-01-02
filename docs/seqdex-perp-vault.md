# SeqDEX perpetuals vault

`seqdex/perp-vault` (`templates/seqdex_perp_vault`) holds the settlement coins of a
SeqDEX perpetuals vault between a trader, `X_T`, and a clearing maker, `X_L`, while
no exit and no liquidation is under way. The vault normally lives inside an Arca
tree. This is the coin it lands in on Sequentia, and the one it is spent from to
end, to go on, to register a Bitcoin pledge, or to open a contest.

It is version 1, a Simplicity program alone, and has no key path. It stands beside
the companions of [seqdex-perp-companions.md](seqdex-perp-companions.md) and
[seqdex-perp-liq-aux.md](seqdex-perp-liq-aux.md), and meets their lists of what a
principal must check ([below](#what-the-companions-leave-to-it)).

| | |
| --- | --- |
| Root (CMR) | `de373bcf6547ef01954533d51abaa50f5d0ac9067ab5bff283fc799b8f0366d3` |
| Source SHA256 | `4f8253d05b11d12c2abe31c9b9da47fd6e2e7fef4407624a64481b90b917dcb7` |
| Template hash | `5a8f96d0e7fa16569d1554bbde3527a5d67594e0d9c700fb7b6942252336f307` |
| Committed program, without witness | 16,631 bytes |
| Cost bound, every branch kept | 170,293 WU |
| `TapData` preimage | 327 bytes |

The program runs behind `perp_*` helpers of its own: `perp_math`, `perp_state`,
`perp_scripts`, `perp_terms`, `perp_risk`, `perp_quorum` and `perp_btc`.

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(values)))
```

with the values below. In every table here integers are little-endian, asset ids
are in internal byte order, and `H_TapData` is the tagged hash `TapData`.

## The data: 327 bytes

These are the bytes of `PerpVaultEpoch::data_bytes` in Arca's covenant crate.

| Offset | Bytes | Value | What |
| ---: | ---: | --- | --- |
| 0 | 32 | `VAULT_ID` | The vault, for its whole life |
| 32 | 8 | `FUNDING_EPOCH_LE` | The funding epoch `e` |
| 40 | 32 | `EPOCH_DATA_HASH` | SHA256 of the epoch's [terms](#the-terms-887-bytes) |
| 72 | 32 | `TRADER_KEY` | `X_T` |
| 104 | 32 | `CLEARING_KEY` | `X_L` |
| 136 | 32 | `OPERATOR_KEY` | The Arca operator's key. No path checks a signature by it |
| 168 | 32 | `CMR_SET_HASH` | `SHA256(vault_cmr \|\| contest_cmr \|\| liq_contest_cmr)` |
| 200 | 4 | `EXPIRY_HEIGHT_LE` | Arca's |
| 204 | 2 | `EXIT_DELTA_LE` | Arca's |
| 206 | 32 | `SETTLE_ASSET` | The asset the coin holds |
| 238 | 8 | `SETTLE_TOTAL_LE` | Its atoms |
| 246 | 8 | `EXIT_FEE_LE` | Arca's |
| 254 | 32 | `VAULT_TOKEN_ASSET` | The vault's token, two atoms with no reissuance token |
| 286 | 1 | `PLEDGE_PRESENT` | 1 while a Bitcoin pledge is registered, or 0 |
| 287 | 32 | `PLEDGE_TOKEN_ASSET` | The pledge's token, or 32 zero bytes |
| 319 | 8 | `COMMITTED_FEE_FLOOR_LE` | The least staker fees a state of this epoch may hold |

The program reads its own root with `jet::script_cmr` and takes the two contests'
roots from the witness, where the three must hash to `CMR_SET_HASH`. It holds the
companions' roots as constants. None of them contains a principal's root, so nothing
refers to itself.

The companions' data mix byte orders, and the program writes each in its own:

| Data | Bytes | Byte order of its numbers |
| --- | ---: | --- |
| `seqdex/principal-anchor` | 104 | big-endian `FUNDING_EPOCH` |
| `seqdex/contest-clock` | 428 | big-endian `FUNDING_EPOCH`, `T_FLOOR` |
| `seqdex/liq-init-clock` | 301 | big-endian `FUNDING_EPOCH`, `MIN_T0` |
| `seqdex/perp-aux-escrow` | 232 | big-endian `FUNDING_EPOCH` |
| `seqdex/btc-pledge-receipt` | 107 | little-endian `BOUND_FUNDING_EPOCH_LE` |
| `seqdex/fee-drip` | 8 | big-endian `DRIP_DENOM`, 1,440 |

A receipt's `VAULT_BINDING_HASH` is `SHA256(VAULT_TOKEN_ASSET || anchor_cmr ||
CMR_SET_HASH || oracle_bond_v2_cmr)`.

## The signed state

Every path opens one state `S_{e,k}` that `X_T` and `X_L` both signed, with BIP340,
over

```text
digest = tagged("SeqDEX/perp-state", genesis || VAULT_ID || e:8 || state)
```

| Bytes | Field | Rule |
| ---: | --- | --- |
| 8 | `seq` | |
| 4 | `time` | At least 500,000,000 |
| 4 | `min_seq_height` | Below 500,000,000. It is signed and not enforced ([limits](#choices-and-limits)) |
| 8 | `T_0`, the trader's settlement balance | The four balances sum to `SETTLE_TOTAL` |
| 8 | `L_0`, the clearing maker's reserve | |
| 8 | `F_fee`, staker fees not yet paid | At least `COMMITTED_FEE_FLOOR` |
| 8 | `B_rel`, the pledge's release bond | At least the pledge's own minimum, and 0 with no pledge |
| 16 | realized PnL, two's complement | From `-10^18` to `10^18` |
| 1 | `n`, the auxiliary assets | 0 to 2 |
| 8 each | the `n` last agreed prices | 1 to `10^16` |
| 8 each | the `n` balances | |
| 258 and the script | the pledge | Below |
| 1 | `m`, the positions | 0 to 16, and as many as follow |
| 34 each | the positions | Below |

The pledge is `registered:1 || token:32 || registration outpoint:36 || sats:8 ||
Bitcoin outpoint:36 || P_trader:32 || P_clearing:32 || length:1 || clearing script
(at most 34 bytes) || H_rel:32 || h_fund:4 || h_btc_longstop:4 || b_rel_min:8 ||
Q_vault:32`. Without one, all 258 bytes are zero. With one it holds at least 50,000
satoshis and at most 21 million bitcoin, its minimum bond is not zero, and its
longstop is a height 4,320 to 4,608 blocks after its funding. Its token is
`PLEDGE_TOKEN_ASSET`.

A position is `market_id:2 || q:8 || entry price:8 || entry funding:16`, `q` and the
funding in two's complement. Ids rise strictly and are at most 255. `|q|` is from 1 to
`10^16`, the price from 1 to `10^16`, and the funding at most `10^20 * 2^32` either
way.

SeqDEX's `perpmath` package writes the same bytes. The tests reproduce its digest.

## The terms: 887 bytes

`EPOCH_DATA_HASH` is SHA256 of exactly these bytes. Each path that reads a term takes
all of them from the witness and requires the hash.

| Offset | Bytes | Term | Rule |
| ---: | ---: | --- | --- |
| 0 | 1 | version | `01` |
| 1 | 96 | `WT_T_1` to `WT_T_3`, the trader's watchtowers | |
| 97 | 96 | `WT_L_1` to `WT_L_3`, the clearing maker's | |
| 193 | 32 | `TRADER_SPK_HASH` | |
| 225 | 32 | `CLEARING_SPK_HASH` | |
| 257 | 1 | `settle_scale`, units of `10^-8` dollar an atom | 1 or 100 |
| 258 | 8 | `LIQ_BOND_ATOMS` | Worth at least $100, at most `10^15` |
| 266 | 2 | `FEE_BPS` | |
| 268 | 1 | auxiliary assets | 0 to 2 |
| 269 | 47 | the first, or zero bytes | Below |
| 316 | 47 | the second, or zero bytes | |
| 363 | 32 | `MARKET_CATALOG_ROOT` | |
| 395 | 448 | seven signers, `key:32 \|\| beacon asset:32` each | Seven different keys |
| 843 | 32 | `PLEDGE_STATIC_HASH`, or zero bytes | The state's pledge |
| 875 | 12 | six timelocks of 2 bytes | 120, 60, 30, 16, 60, 7,200 |

An auxiliary asset is `asset:32 || market_id:2 || decimals:1 || init_weight:2 ||
maint_weight:2 || aux_bal:8`. The weights are in basis points, the first at most the
second and that at most 10,000. The asset is none of the vault's others, and its
balance is the state's.

The timelocks are `CHALLENGE_HOP0`, `CHALLENGE_HOP1`, `CHALLENGE_DEBOUNCE`,
`ESC_CAP`, `LIQ_CHALLENGE` and `ORACLE_HALT_BLOCKS`, as the contests use them. They
are constants of the protocol, and the program writes these twelve bytes itself.

The settlement total, the bond, both auxiliary balances, two supersession bonds of
$163,840 and `10^12` more come to at most `4 * 10^16` atoms, so that no transaction of
a later contest states more than a transaction may.

`PLEDGE_STATIC_HASH` is `SHA256(pledge || VAULT_ID || K_1 || .. || K_7)`, the pledge as
the state holds it. Its receipt and `seqdex/oracle-bond-v2` hash the same bytes.

An exit and a liquidation check every rule of this table. A close or a roll reads no
term, and a registration only those it needs, so a client checks the terms of a next
epoch before it signs.

## Paths

On every path the vault is input 0 and output 0 of its own transaction, with no
annex, and its amount and asset are explicit and the ones in its data. The vault's
anchor is output 1 of the same transaction and holds both atoms. Every input and
output the program reads is explicit, each input without an annex, an issuance or a
reissuance, and each output without a nonce.

| Path | Who | Inputs | Outputs |
| --- | --- | --- | --- |
| `COOPERATIVE_CLOSE_OR_ROLL`, the end | `X_T` and `X_L` | 0 vault, 1 anchor, 2 receipt if pledged | 1 both atoms burned, 2 receipt RELEASED if pledged, then the drip |
| the same, going on | `X_T` and `X_L` | the same | 0 vault, 1 anchor with both atoms, 2 receipt if pledged, then the drip |
| `COOPERATIVE_REGISTER_BTC` | `X_T` and `X_L` | 0 vault, which issues, 1 anchor, 2 Bitcoin proof | 0 vault, 1 anchor with both atoms, 2 receipt, 3 statement, 4 the drip |
| `INITIATE_EXIT` | one side | 0 vault, 1 anchor, the escrows anywhere | 0 `perp-contest`, 1 anchor, 3 `contest-clock`, 5 and 7 escrows |
| `INITIATE_LIQUIDATION` | `X_L`'s side | 0 vault, 1 to 5 beacons, 6 anchor, the receipt and the escrows anywhere | 0 `perp-liq-contest`, 1 anchor, 2, 4, 6, 8 and 10 beacons, 3 `liq-init-clock`, 5 and 7 escrows, 9 receipt if pledged |

"Then the drip" is output 3 with a pledge and 2 without. "One side" is the party
itself or two of its three watchtowers, and a signature given for a third must be
good. All of them sign `sig_all_hash`, the whole transaction. Outputs not named are
free, and on the last two paths a sponsor's inputs are too.

### `COOPERATIVE_CLOSE_OR_ROLL`

The vault issues nothing. `F` is the state's `F_fee`.

**The end.** Output 1 is exactly two atoms of the token under the one-byte script
`OP_RETURN` (`6a`). If `F` is not zero, exactly `F` goes to the staker drip, however
small. The parties sign where the rest goes.

**Going on.** Output 0 is this program at epoch `e + 1`, with the same vault, keys,
roots, settlement asset and token. The witness gives the terms' hash, the
operator's key, the expiry height, the exit delay, the coins and the exit fee. As in
Arca, the operator's key is neither party's, the expiry is a height above 0, and the
delay, the fee and the coins are not zero. Below 1,441 atoms, `F` is the next
`COMMITTED_FEE_FLOOR`. From 1,441 on, exactly `F` goes to the drip and the next floor
is 0. The coins are at least the floor.

**A pledge's receipt** is at input 2, ACTIVE at epoch `e`. Output 2 is that receipt
with its two flags unchanged: RELEASED at epoch `e` when the vault ends or lets the
pledge go, or ACTIVE at `e + 1` when the next vault keeps it. A vault with a pledge
cannot leave it unmentioned.

### `COOPERATIVE_REGISTER_BTC`

A vault with no pledge goes on, as above, with one:

- Input 0 issues exactly one explicit atom and no reissuance token. It is a new
  issuance whose contract hash is 32 zero bytes, and its asset is the pledge's token
  and the next vault's `PLEDGE_TOKEN_ASSET`.
- The registration outpoint is this vault's coin.
- `Q_vault` is the output key of `{L_reclaim, {L_liquidate, L_longstop}}` under NUMS
  with Bitcoin's tags. The program hashes the three leaves from the pledge, the
  `VAULT_ID` and the seven signers, and tweaks the key. They are the scripts of
  `seqdex/oracle-bond-v2` and of the wallet kit's `L1BtcMarginVault`.
- The pledge's minimum release bond is worth at least $100.
- The next vault's terms are this one's with `PLEDGE_STATIC_HASH` put in.
- Output 2 is the token in `seqdex/btc-pledge-receipt`, ACTIVE at epoch `e + 1`, with
  both flags 0 and `EXPECTED_SHA_OUTPUTS` zero.
- Output 3 holds 0 atoms of the settlement asset under `OP_RETURN` (`6a24`), `SQP1`
  and `PLEDGE_STATIC_HASH`.
- Input 2 is a coin whose only leaf is the tapscript below.

```text
OP_1 OP_INSPECTINPUTASSET OP_1 OP_EQUALVERIFY <VAULT_TOKEN_ASSET> OP_EQUALVERIFY
<h_fund + 5> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_CHECKANCHORHEIGHTVERIFY OP_DROP
OP_INSPECTBTCPAYMENT OP_DROP <h_fund> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_EQUALVERIFY
OP_2 OP_INSPECTBTCTX <txid> OP_EQUALVERIFY
<vout> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_0 OP_INSPECTBTCTX
    OP_1 OP_EQUALVERIFY <Q_vault> OP_EQUALVERIFY <sats, 8 bytes little-endian> OP_EQUALVERIFY
OP_1
```

It is 149 bytes, in a leaf of version `0xc4`, with each number a push of 4 bytes
little-endian. It opens only with a proof that Bitcoin block `h_fund` holds the
payment of exactly `sats` to `Q_vault` at that outpoint, once the chain is anchored at
`h_fund + 5`, which is six confirmations, and only beside this vault's token at input 1.
Consensus reads the anchor of the block 60 below the one that spends it, so a
registration confirms no sooner than 60 blocks after the chain reaches that height.
The input's witness holds the proof record and then the anchor floor record. Anyone
can fund the coin, and its value goes where the two parties sign.

### `INITIATE_EXIT`

Either side takes the vault to `seqdex/perp-contest` with a state both signed.

- `T_init` is the transaction's own lock time. It is at least 500,000,000, and the
  program requires it with `check_lock_time`, so at least one input's sequence is not
  final and the chain's median time has passed it.
- Output 0 is all of the settlement coins under [the contest's data](#seqdexperp-contest-403-bytes).
- Output 1 is the anchor at epoch `e` with one atom.
- Output 3 is `seqdex/contest-clock` at epoch `e` with the other, its `T_FLOOR` the
  later of `T_init` and the state's time.
- Output `5 + 2c` is auxiliary asset `c` whole, in the same escrow, if its balance is
  not zero.

The program reads every input, at most 16 of them. Each auxiliary balance above zero
is spent once, whole, from the vault's escrow of this epoch. No other input is at an
escrow script of this vault and epoch, whatever its asset, and none holds the pledge's
token: the receipt stays where it is, still ACTIVE, and the contest settles it.

### `INITIATE_LIQUIDATION`

`X_L`'s side takes the vault to `seqdex/perp-liq-contest`, adds the bond, and proves
that the state is below maintenance margin. Beyond the rules of an exit:

- **Five signers.** Exactly five of the seven signed a markets root in
  sequentia-oracle's format 3, tagged `Sequentia/oracle/perp-root`. Each time is at
  least the later of `T_init` and the state's time, and no two are more than 120
  seconds apart. Signer `i` of the five, in ascending order, names the beacon at input
  `i`: one atom of that signer's beacon asset, which goes on unchanged at output `2i`.
- **The margin**, [below](#the-margin).
- **Output 0** holds `SETTLE_TOTAL + LIQ_BOND_ATOMS` under
  [its data](#seqdexperp-liq-contest-589-bytes).
- **Output 3** is `seqdex/liq-init-clock` at epoch `e`, its `MIN_T0` the earliest of the
  five times and `MATURED` 0.
- **The receipt.** With a pledge, its receipt is spent from some input, ACTIVE at epoch
  `e` and for the same pledge, and goes on unchanged at output 9. The credit counts
  exactly while `CREDIT_EXPIRED` is 0. A pledged vault cannot be liquidated without
  showing its receipt.

## The margin

A market is opened against `MARKET_CATALOG_ROOT` and against each of the five roots,
always at the place its id names in a tree of 256. Interior nodes are
`SHA256(01 || left || right)`.

```text
catalog leaf = SHA256(00 || id:2 || base:32 || quote:32 || decimals:1 || imr:2
                      || mmr:2 || liq_pen:2 || beta:2 || regime:1)
oracle leaf  = SHA256(00 || id:2 || base:32 || quote:32 || mark:8 || twap60:8
                      || funding:16 || decimals:1 || flags:1)
```

Both give the same feed and decimals. The decimals are at most 12, and 8 for market
0, Bitcoin. The rates satisfy `0 < liq_pen < mmr < imr <= 5,000`. Mark, average and
funding are each the median of the five.

In units of `10^-8` dollar, at a price `P`:

```text
equity = T_0 * settle_scale + realized PnL
       + sum over auxiliary assets  floor(aux_bal * P * maint_weight / (10^d * 10,000))
       + sats * P_btc * 9,500 / (10^8 * 10,000), floored, while the credit counts
       + sum over positions  floor(q * ((P - P_entry) * 2^32 - (I - I_entry)) / (10^d * 2^32))
margin = sum over positions  ceil(ceil(|q| * P / 10^d) * mmr / 10,000)
```

The vault can be liquidated when `equity < margin` both at the marks and at the
60-second averages. Equity equal to margin is solvent. All of the state's positions
are valued, and an auxiliary balance or a pledge whose credit counts cannot be left
out, so a spender cannot make a vault look worse than it is.

The program adds gains and losses on two sides and compares the sums, all unsigned
and within 128 bits. An addition, product or subtraction that does not fit is refused.
The tests compare it with the formulas above, in signed arithmetic, to the last unit.

## The contests' data

`seqdex/perp-contest` and `seqdex/perp-liq-contest` are not in this repository yet.
This program makes their coins, so it fixes their data leaves. Their programs and
Arca must read exactly these bytes.

### `seqdex/perp-contest`: 403 bytes

| Offset | Bytes | Value | At initiation |
| ---: | ---: | --- | --- |
| 0 | 327 | the vault's data, as [above](#the-data-327-bytes) | Unchanged |
| 327 | 32 | the state's digest | The opened state's |
| 359 | 4 | `hop` | 0 |
| 363 | 8 | `challenger_bond_bal` | 0 |
| 371 | 32 | `challenger_spk_hash` | 32 zero bytes |

### `seqdex/perp-liq-contest`: 589 bytes

| Offset | Bytes | Value | At initiation |
| ---: | ---: | --- | --- |
| 0 | 403 | the same as `seqdex/perp-contest` | The same |
| 403 | 185 | `Roots_t0`: five times `index:1 \|\| time:4 \|\| root:32` | The five signers in ascending order, `index` from 1 to 7 |
| 588 | 1 | `btc_credit_active_t0` | 1 while the pledge's credit counted, or 0 |

`SETTLE_TOTAL_LE` stays the vault's own total in both. The liquidation contest's coin
holds `LIQ_BOND_ATOMS` more.

## What the companions leave to it

| Left to the principal | Here |
| --- | --- |
| The next principal: script, asset and amount of output 0 | Exact on every path that has one |
| The anchor beside it, its epoch and its atoms | Spent at input 1, or 6 beside the beacons. Made with two atoms at `e + 1`, or one at `e` |
| The atom at output 3 | The whole script of the clock: keys, epoch, floor or `MIN_T0`, `MATURED` 0 |
| The issuance at input 0 | None but the registration's, with its contract hash and destination |
| The collateral when both atoms are burned | In the hands of the two parties, who both sign, but for the staker fees |
| Each escrow at output `5 + 2c`, whole, from the real escrow | On both paths one side can run |
| No escrow at any other input | The same two paths, for every asset |
| Escrows at the end and in a new epoch | Left to the two signers. The escrow's own cooperative path moves it with the same two keys |

## Choices and limits

Where sources differ or leave something open, this is what the program does.

- **The epoch of a new receipt.** A registration is a new funding epoch, so the next
  vault, its anchor and its receipt are all at `e + 1`. Section 5.4 of the
  specification writes the receipt's `bound_funding_epoch` as `e`. Arca puts all three
  at the next epoch, section 4.1 makes every splice a new epoch, and the receipt's own
  program moves only beside an anchor of its epoch. So `e` in section 5.4 is read as
  the epoch of the vault it stands beside.
- **The least height a state names is not enforced.** No jet reads the chain's height,
  and the transaction's lock time already holds `T_init`, a time. `min_seq_height` is
  hashed into the digest and range-checked, and a client must watch it.
- **A new epoch's realized PnL** is not compared with the last one's. The next state
  does not exist when the vault goes on, so the two parties check it when they sign it.
- **The size of the release bond.** The program requires $100. The specification's other
  minimum, a tenth of the pledge's value, needs a price, and a registration has no
  oracle. The two parties check it. The same holds for the liquidation bond's share of
  the trader's collateral.
- **New signers with a pledge.** `PLEDGE_STATIC_HASH` holds the seven keys, and the
  Bitcoin key commits them. An epoch with other signers must release the pledge first.
  The program does not stop a roll that forgets this, and such a vault can no longer
  exit or be liquidated on its own, only move with both signatures.
- **Terms after a roll** are in general not checked by the roll. A vault whose next
  terms break a rule of the table above is in the same position.
- **Listed markets.** An exit does not prove that a position's market is in the catalog.
  A liquidation does.
- **No watchtowers.** A side without them names three keys that no one can sign for.
  32 zero bytes are one: 0 is no point's coordinate. The program does not check that a
  side's three keys differ.
- **Sixteen inputs** are the most an exit or a liquidation may have. A liquidation with a
  pledge and two escrows uses ten, and leaves six for the bond and the fee.
- **A large witness.** A liquidation with sixteen positions and every collateral has a
  witness above 32 KiB, the most this repository's version 3 descriptor reader takes. A
  node accepts it, and this descriptor is version 2.
- **Not here yet.** `seqdex/perp-contest` and `seqdex/perp-liq-contest` are separate
  programs to come. Until they exist, a coin sent to them cannot be spent, so this vault
  must not be used.

## Programs and weights

| Spend | Program bytes | Witness bytes | Stack bytes | Cost, WU | Budget, WU | Memory, bits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| close, 1 position | 3,777 | 748 | 4,631 | 2,159 | 18,574 | 64,014 |
| close, no position and no fees | 3,307 | 714 | 4,127 | 1,918 | 16,558 | 64,014 |
| close, a pledge released | 5,360 | 1,073 | 6,539 | 3,954 | 26,206 | 96,326 |
| close, a pledge released, 16 positions | 5,418 | 1,583 | 7,107 | 6,641 | 28,478 | 112,646 |
| roll, fees carried | 4,237 | 834 | 5,177 | 3,163 | 20,758 | 82,205 |
| roll, fees paid | 4,338 | 834 | 5,278 | 3,232 | 21,162 | 82,205 |
| roll, a pledge carried | 5,902 | 1,159 | 7,167 | 5,047 | 28,718 | 132,070 |
| roll, a pledge released, fees paid | 5,999 | 1,159 | 7,264 | 5,096 | 29,106 | 129,455 |
| register | 8,619 | 1,872 | 10,597 | 8,974 | 42,438 | 255,915 |
| register, fees paid, 16 positions | 8,779 | 2,382 | 11,267 | 11,746 | 45,118 | 272,235 |
| exit, a party | 6,514 | 1,463 | 8,083 | 17,566 | 32,382 | 158,134 |
| exit, a party, no position | 6,142 | 1,429 | 7,677 | 17,391 | 30,758 | 157,318 |
| exit, two watchtowers | 6,604 | 1,528 | 8,238 | 17,765 | 33,002 | 163,269 |
| exit, three watchtowers, a pledge, 2 escrows, 16 positions | 8,176 | 2,518 | 10,800 | 23,735 | 43,250 | 236,155 |
| liquidation, no position | 7,904 | 2,130 | 10,140 | 23,931 | 40,610 | 244,243 |
| liquidation, 1 position | 10,557 | 3,939 | 14,602 | 31,387 | 58,458 | 454,479 |
| liquidation, 2 positions | 10,498 | 5,748 | 16,352 | 38,965 | 65,458 | 518,171 |
| liquidation, 8 positions | 10,553 | 16,602 | 27,261 | 84,762 | 109,094 | 961,039 |
| liquidation, 16 positions | 10,578 | 31,074 | 41,758 | 145,872 | 167,082 | 1,630,716 |
| liquidation, 1 escrow, 16 positions | 10,914 | 32,912 | 43,932 | 160,247 | 175,778 | 1,816,972 |
| liquidation, a pledge, 2 escrows, no position | 11,852 | 7,906 | 19,864 | 47,395 | 79,506 | 602,749 |
| liquidation, a pledge, 2 escrows, 1 position | 12,645 | 9,715 | 22,466 | 54,851 | 89,914 | 662,859 |
| liquidation, a pledge, 2 escrows, 8 positions | 12,670 | 22,378 | 35,154 | 108,225 | 140,666 | 1,237,060 |
| liquidation, a pledge, 2 escrows, 16 positions | 12,695 | 36,850 | 49,651 | 169,335 | 198,654 | 1,931,716 |
| liquidation, the same by three watchtowers | 12,783 | 36,979 | 49,868 | 169,577 | 199,522 | 1,937,878 |

Witness is the satisfied Simplicity witness. Stack is the input's serialized witness
stack (witness, program, root, control block). The cost is the bound a node charges
for the pruned program, and the budget is the `4 x stack + 50` the stack buys. No
spend can add an annex, so each must pay for itself. Every one does, and is far below
the 4,000,050 WU a node allows at most. Memory is the node's own bound, of at most
5,242,880 bits.

The tightest spends are liquidations with many positions. Each further position costs
about 7,600 WU and brings about 7,200 of budget, so the margin is smallest at sixteen.
Among 216 shapes, with every number of positions and with and without a pledge,
auxiliary assets and watchtowers, the tightest is sixteen positions and one escrow,
signed by the clearing maker. Its budget is 9.7 percent above its cost.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_perp_vault/*.simf
cargo run --bin seqc -- descriptor check templates/seqdex_perp_vault
cargo test --release --test seqdex_perp_vault
harness/run.py x10 --node-repo /path/to/Sequentia
```

The tests run the program on the Bit Machine for every path, and the anchor, the
auxiliary escrow and the pledge's receipt over the same transactions. The contests,
the clocks that are made and the Bitcoin proof are scripts there, and no program of
theirs runs. Bytes shared with Arca, the wallet kit, SeqDEX and the oracle are compared
with values those repositories give.

The anchored regtest `x10` rolls an ordinary contest into a vault. The trader
and clearing maker then close the vault together, burn the anchor and spend
the auxiliary escrow. The test does not run initiation, challenge or price
settlement.

The tapscript of the Bitcoin proof was spent once by hand on a regtest node
that follows a Bitcoin regtest chain. It opened at six confirmations, and not
earlier, nor with another amount, key, output, transaction, height, token or
floor. That run is not part of this repository.
