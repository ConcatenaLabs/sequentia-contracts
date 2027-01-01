# Passive Bitcoin order

`templates/seqdex_paylock_covenant` (`seqdex/paylock-covenant` version 1,
`PayLockCovenantTerms` in the whitepaper) is an order that sells an asset for
bitcoin while its maker is offline. Whoever holds a Bitcoin coin reserves part or
all of it in one Sequentia transaction, with a bond. That makes a payment lock:
the buyer takes the asset once Bitcoin shows the coin was spent to the maker at
the price, and otherwise anyone puts the lock back to rest, and the bond goes to
the maker. The maker signs nothing until it withdraws.

`templates/seqdex_paylock_credit_vault` (`seqdex/paylock-credit-vault` version 1,
`PayLockCreditVault`) holds the `BtcFeeCredit` of one such order, when the order
pays its staker fee from credit bought in advance.

They implement section 4.3, item 3, and appendix A.3 of the SeqDEX whitepaper.

| | Order | Credit vault |
|---|---|---|
| Template | `seqdex/paylock-covenant` version 1 | `seqdex/paylock-credit-vault` version 1 |
| Commitment root (`CMR`) | `1abd6fa350968a4ec7e85396433072f167611df5af5385047457cd1a435ac70b` | `b675aabb85af973c4825838cf5e6f236595c4c2da3102c9c3374916a0f10a4fc` |
| Template hash | `0e9881c3c9799c155142381bf4baf39779dcff3aa054ce3f26a4cf075bc63218` | `24808a251ab46d37fb14ca4adbf3c4d215b26eee2e79b8ad189bc30830eb3934` |
| Source SHA256 | `0a00021bc37356e5e393a7338ebb97b6f1ac4c3b8b99f32c4b7a37e1538e596d` | `f41643a9e1ca7bf741589137826db6739aae1e4b2d7775954b8718a558220712` |
| Program | 7,974 bytes | 1,641 bytes |
| Static cost bound | 7,828 WU | 1,757 WU |

## The outputs

Each is

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(data)))
```

and has no key path. Integers in the data are unsigned and big-endian, asset ids
are in internal byte order (the reverse of what the node prints), and nothing
stands between the fields.

### The order, 338 bytes

| Offset | Bytes | Field | Meaning |
|---:|---:|---|---|
| | | *`terms_base`* | *Fixed for the order's life* |
| 0 | 32 | `ASSET_A` | What the order sells |
| 32 | 8 | `PRICE_SAT_NUM` | The price: this many satoshis ... |
| 40 | 8 | `PRICE_SAT_DEN` | ... for this many atoms of `ASSET_A` |
| 48 | 8 | `MIN_LOT` | The least a reservation takes, and the least it leaves |
| 56 | 32 | `BOND_ASSET` | What the bond is in |
| 88 | 8 | `B_MIN_RES` | The least bond |
| 96 | 32 | `MAKER_SPK_HASH` | SHA256 of the maker's payout scriptPubKey |
| 128 | 33 | `P_SELLER_33B` | The maker's Bitcoin point, compressed: `P_SELLER_PARITY` (1 byte) and `P_SELLER_X` (32) |
| 161 | 32 | `MAKER_KEY` | The x-only key that withdraws, equal to `P_SELLER_X` |
| 193 | 1 | `FEE_MODE` | 0 is `PREPAID_CREDIT`, 1 is `SEQ_DRIP` |
| 194 | 4 | `B_MIN` | The commission in basis points |
| 198 | 32 | `FEE_SCRIPT_HASH` | SHA256 of the fee drip's scriptPubKey |
| 230 | 32 | `CREDIT_ASSET` | `BtcFeeCredit` |
| 262 | 4 | `BTC_GENESIS_HEIGHT` | The Bitcoin height the chain's genesis block is anchored at |
| | | *State* | *Rewritten by a reservation* |
| 266 | 32 | `PAIR_SALT` | Ties an order to its vault; zero under `SEQ_DRIP` |
| 298 | 8 | `EXPECTED_N_TOTAL` | What the coin holds, to the atom |
| 306 | 32 | `CREDIT_COV_HASH` | SHA256 of the vault's scriptPubKey; zero under `SEQ_DRIP` |

`CREDIT_ASSET` and `BTC_GENESIS_HEIGHT` are not in the whitepaper's list. Without
the first, an order could not tell credit from a worthless asset paid to the
vault's script, and a buyer would lock worthless coins in the place of the fee.
The second is a constant of the chain that the verifier below needs.

`TERMS_STATE_HASH` is the SHA256 of the first 306 bytes: everything but
`CREDIT_COV_HASH`.

### The vault, 128 bytes

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 32 | `MAKER_KEY` |
| 32 | 32 | `MAKER_SPK_HASH` |
| 64 | 32 | `TERMS_STATE_HASH` |
| 96 | 32 | `COVENANT_CMR`, the order program's root |

The order's program holds the vault's root as a constant and builds vaults. The
vault's program must recognize an order, and cannot hold that root in turn, so
the vault's data leaf does. Since `TERMS_STATE_HASH` leaves out the vault's own
hash, one computes, in order, `TERMS_STATE_HASH`, the vault's script,
`CREDIT_COV_HASH`, and the order's script.

## WITHDRAW

`PATH` is `Right(())` in either program. `MAKER_KEY` signs `jet::sig_all_hash()`,
which commits to the chain, every input and every output. The coin may be at any
input, hold anything, and be spent with or without its pair. An order whose terms
break a rule below cannot be reserved, but is still withdrawn.

## RESERVE

`PATH` is `Left(())` in both programs. Anyone may make one.

| Position | `PREPAID_CREDIT` | `SEQ_DRIP` |
|---|---|---|
| input 0 | the order, holding $N$ | the order, holding $N$ |
| input 1 | its credit vault, holding $C$ | the coin verifier |
| input 2 | the coin verifier | funding |
| output 0 | the lock: $f$ of `ASSET_A` | the lock: $f + F$ of `ASSET_A` |
| output 1 | the credit escrow: $P$ of `CREDIT_ASSET` | the bond escrow |
| output 2 | the bond escrow | what rests, when anything does |
| output 3 | what rests, or the credit left over | |
| output 4 | the credit of what rests | |

$f$ is `FILL`, $P$ is `P_SAT` and $F$ the fee. Every output in the table is
explicit, with no nonce. Outputs after them are the buyer's. There are at most 16
inputs, none with an annex, an issuance or a reissuance, and the inputs in the
table are explicit.

### The terms

A reservation needs all of these, whatever the maker wrote:

- `P_SELLER_33B` is `0x02` or `0x03` and then `MAKER_KEY`, which is a point's x.
- `MIN_LOT` $\ge 2$, `B_MIN_RES` $\ge 1$, `B_MIN` $< 10{,}000$.
- $\lceil \texttt{MIN\_LOT} \cdot \texttt{PRICE\_SAT\_NUM} / \texttt{PRICE\_SAT\_DEN} \rceil \ge 546$,
  so no fill and no rest costs less than Bitcoin relays.
- The coin holds exactly `EXPECTED_N_TOTAL` of `ASSET_A`. An atom that anyone pays
  to the order's script therefore opens nothing.
- Under `PREPAID_CREDIT`, `CREDIT_COV_HASH` is the script of this order's own vault.
  Under `SEQ_DRIP`, it and `PAIR_SALT` are zero.

### The price

$\texttt{MIN\_LOT} \le f \le N$, and $P$ is exactly
$\lceil f \cdot \texttt{PRICE\_SAT\_NUM} / \texttt{PRICE\_SAT\_DEN} \rceil$, compared on
128-bit products, with $546 \le P \le 2.1 \cdot 10^{15}$. The ceiling is every
satoshi there can be. It matters because a tapscript compares amounts as signed
numbers: from $2^{63}$ on, any payment would be enough.

### The identity of a lock

Both outpoints are 36 bytes as a transaction serializes them, the index low byte
first. `U_BTC` is the buyer's Bitcoin coin, and the other is input 0's own.

```text
lock_id = SHA256("SeqDEX/paylock" || U_BTC || outpoint of input 0)
t       = H_"SeqDEX/paylock-tweak"(lock_id) mod n
Q       = P_SELLER + t * G
W       = SHA256(<Q, 33 bytes> OP_CHECKSIGVERIFY OP_1 OP_CHECKSEQUENCEVERIFY)
```

$H_{tag}(x) = \text{SHA256}(\text{SHA256}(tag) \,\|\, \text{SHA256}(tag) \,\|\, x)$.
The program computes $Q$ itself. An outpoint is spent once, so two reservations
never ask for one `W`, even of one Bitcoin coin, and one payment opens at most
one lock. The maker's secret for `Q` is its own plus $t$, and everything in $t$ is
on the chain.

### The buyer

`X_BTC`, the key of `U_BTC`, signs `jet::sig_all_hash()` inside the program. So
nobody reserves with another's coin, and nobody changes a reservation in flight.
It signs the verifier too.

`R_LONG` is `F_RES + 300`, below 500,000,000. `F_RES` is a Bitcoin height that the
verifier proves is an anchor buried under 60 Sequentia blocks. A buyer who picks a
low one shortens its own time.

The bond is at least `B_MIN_RES` of `BOND_ASSET`. What the output holds is what the
lock then names.

### Conservation under PREPAID_CREDIT

Input 1 holds $C \ge P$ of `CREDIT_ASSET` at `CREDIT_COV_HASH`.

- $f = N$: nothing rests. Credit left over, $C - P$, goes to `MAKER_SPK_HASH` at
  output 3, and there is no such output when it is zero.
- $f < N$: output 3 holds the rest, $r = N - f \ge \texttt{MIN\_LOT}$, and output 4
  holds $C - P$ in the vault of that rest. $C - P$ must pay for all of $r$:
  $(C - P) \cdot \texttt{PRICE\_SAT\_DEN} \ge r \cdot \texttt{PRICE\_SAT\_NUM}$.

Splitting an order can round up once more than filling it whole, so a maker puts
a satoshi of extra credit in the vault for each split it expects.

The rest's `PAIR_SALT` is `SHA256("SeqDEX/rem" || lock_id)` and a refunded lock's is
`SHA256("SeqDEX/child" || lock_id)`, so no two orders share a vault.

### Conservation under SEQ_DRIP

With $fee(x) = \lfloor x \cdot \texttt{B\_MIN} / 10{,}000 \rfloor$ and
$g(x) = x + fee(x)$, and $fee(\texttt{MIN\_LOT}) \ge 1$ unless `B_MIN` is zero, let
$\tilde r = N - g(f) \ge 0$:

- $\tilde r \ge g(\texttt{MIN\_LOT})$: the lock holds $g(f)$, $F = fee(f)$, and
  $\tilde r$ rests at output 2.
- Otherwise $N < g(f + 1)$ is required: no greater fill fits. Then $\tilde r$ is 0
  or 1. The lock holds all of $N$, $F = fee(f) + \tilde r$, and nothing rests.

A fill between the two would leave a rest too small to fill, and is refused. The
program decides which case holds; the buyer does not say.

## The lock

`P2TR(NUMS, {claim, {refund, emergency}})`, three tapscript leaves of version
`0xc4`. All of them need the lock at input 0 and, from the same transaction, the
escrows at inputs 1 and 2 (`PREPAID_CREDIT`) or the bond escrow at input 1
(`SEQ_DRIP`).

| Leaf | Who | Opens when | Pays |
|---|---|---|---|
| `claim` | the buyer's key `P_BUYER` | the proven Bitcoin transaction spends `U_BTC` and its output 0 pays `W` at least $P$ | output 0 as the buyer signs; under `PREPAID_CREDIT` exactly $P$ of credit to `OP_RETURN` at output 1, under `SEQ_DRIP` at least $F$ to `FEE_SCRIPT_HASH` at output 1; the bond to the buyer's script at output 2, or at output 1 when $F$ is 0 |
| `refund` | anyone | the proven Bitcoin transaction spends `U_BTC` and its output 0 does not pay `W` at least $P$ | the order again at output 0, its vault with $P$ at output 1 (`PREPAID_CREDIT`), and the bond to `MAKER_SPK_HASH` next |
| `emergency` | anyone | `R_LONG` is an anchor buried under 60 blocks | the same |

The first two conditions are each other's negation, on one transaction. `U_BTC`
is spent once, so at most one of them ever opens on a given Bitcoin chain.

The witness, bottom first, is the buyer's signature and the index of the Bitcoin
input (`claim`), the index (`refund`), or nothing (`emergency`). The buyer signs with
`SIGHASH_SINGLE|ANYONECANPAY`, so that anyone may complete the claim with a proof
and a fee.

Amounts in a script are 8 bytes low byte first, and heights 4 bytes low byte
first, turned into script numbers by `OP_LE32TOLE64 OP_LE64TOSCRIPTNUM`, so a
script's length depends on no value. The pieces, with the bytes each takes, are
above the functions of the program that hash them. A destination given by its
hash can be any script: the leaf puts a witness program back together before it
hashes it.

The credit escrow is one script for every lock, and the bond escrow names its
`lock_id` and both of the bond's destinations. Either moves only at its own index,
beside the lock that was made with it, and the lock's leaf says where it goes.

## The coin verifier

Simplicity has no jet that reads a Bitcoin payment, so a tapscript coin does, 213
bytes of version `0xc4` alone under `NUMS`:

```text
<F_RES> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_CHECKANCHORHEIGHTVERIFY OP_DROP
OP_INSPECTBTCPAYMENT OP_DROP OP_DUP
<max(0, BTC_GENESIS_HEIGHT - 2016)> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_GREATERTHANOREQUAL OP_VERIFY
<F_RES> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_LESSTHANOREQUAL OP_VERIFY
OP_2 OP_INSPECTBTCTX <vout> OP_CAT <U_BTC> OP_EQUALVERIFY
<vout> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_0 OP_INSPECTBTCTX
OP_IF
  <X_BTC> OP_EQUALVERIFY
OP_ELSE
  OP_2 OP_ROLL OP_DUP OP_2 OP_EQUAL OP_OVER OP_3 OP_EQUAL OP_BOOLOR OP_VERIFY
  <X_BTC> OP_CAT OP_HASH160 OP_EQUALVERIFY
OP_ENDIF
<P_SAT> OP_GREATERTHANOREQUAL64 OP_VERIFY
<X_BTC> OP_CHECKSIG
```

It proves that `U_BTC` was made in a Bitcoin block no later than `F_RES`, holds at
least $P$, and is `X_BTC`'s: P2TR with that output key, or P2WPKH of that key. Its
witness is a signature, with the key's parity byte above it for P2WPKH. Its
`pegin_witness` carries the payment record (type `0x01`) and the floor (type `0x02`),
which no signature covers. The buyer funds the coin in a transaction before the
reservation and gets its value back as change.

## What it does not do

- **It does not check that `U_BTC` is unspent.** A buyer who already spent it loses
  the bond: the refund opens at once.
- **It does not free the order early.** A buyer who reserves and does nothing holds
  the asset until `R_LONG`, about two days, and pays for that with the bond. Size
  `B_MIN_RES` for it.
- **It does not protect a late payer.** A payment that Bitcoin takes near `R_LONG`
  races the emergency refund. The buyer's wallet cancels well before.
- **It does not stop credit from being shaved.** Under `PREPAID_CREDIT` a buyer picks
  fills that round up and uses the spare satoshis sooner than the maker planned.
  Then only fills that round well, or the whole, go through until the maker adds
  a fresh pair.
- **It does not guard a chain without the Bitcoin opcodes.** Before
  `SCRIPT_VERIFY_BTCPAYMENT` is active, `OP_INSPECTBTCPAYMENT` and its siblings make
  a leaf anyone's to spend. Do not rest an order on such a chain.
- **It does not read `FEE_SCRIPT_HASH` under `PREPAID_CREDIT`, or `CREDIT_ASSET` under
  `SEQ_DRIP`.** They are committed all the same.

It is stricter than the whitepaper in three ways: $P$ has a ceiling, every input's
annex is refused and not the order's alone, and at most 16 inputs are allowed.

## Sizes and costs

No program depends on an amount, a height or a key, only on the shape of the
spend. Sizes are in bytes and costs in weight units.

| Path | Pruned program | Witness | Stack size | Static cost bound |
|---|---:|---:|---:|---:|
| coupled reserve | 1,526 | 371 | 2,003 | 1,756 |
| prepaid partial | 6,650 | 555 | 7,311 | 7,828 |
| prepaid whole | 6,425 | 555 | 7,086 | 7,244 |
| prepaid whole, credit left | 6,447 | 555 | 7,108 | 7,289 |
| drip partial | 6,438 | 555 | 7,099 | 6,498 |
| drip terminal | 6,452 | 555 | 7,113 | 6,369 |
| free partial | 6,264 | 555 | 6,925 | 6,257 |
| free terminal | 6,278 | 555 | 6,939 | 6,129 |
| withdraw | 1,091 | 403 | 1,600 | 1,159 |
| vault withdraw | 339 | 193 | 636 | 127 |

A `free` row is `SEQ_DRIP` with no commission, and `coupled reserve` is the vault's
side of a reservation. The stack alone buys every spend more budget than it
needs, so none needs the annex the programs refuse.

## An example

An order of 100,000 atoms under `PREPAID_CREDIT` at 7 satoshis for 3 atoms, in lots
of 1,000, and a reservation of 40,000 of them for 93,334 satoshis. The values are
those of `prepaid()` and `ask0()` in
`crates/sequentia-contracts/tests/seqdex_paylock_covenant.rs`.

```text
order's data leaf      c2b9e1b8e86b42590ed47200cdd915aac4df5c348ae7db7b1be694ea686081b30000000000000007000000000000000300000000000003e8f21dea74d898cfeaf836ecc99ad0331bade09711ff927365e91ada2ff4cb5caf00000000000000321eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2c0207c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b6907c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b690000000005b546842bf2a2465d5aefc814c7ae2989e1f3810bd6305f92d45dd558e6d026b4f3eb8cb0aad55c1a62d4b262e1ee0322caa38aa08ee8e37ae7e960d5414dad1a000cd14063479ad69a090b258277ec8fba6f99419a2ffb248981510657c944ccd1148e9700000000000186a0ffe0d54657f1553f80cf90d55a85a79aa7798b04e8d84904b4255d6d847070de
order's script         512048b90a64d7b687195006bea7384da926cf2e5ca985e5cfae2800a1b5ae7c1b9d
vault's data leaf      07c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b691eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2ce7e43ea372a3083814ffb47bbf8b6a14ea1ae61a00deaf57c326bf8af65d17721abd6fa350968a4ec7e85396433072f167611df5af5385047457cd1a435ac70b
vault's script         5120734aafdc4444cfc7b8844d8d4d71b99977f244135a0432a0b36465baa2a75d31
lock_id                1787323108959d75c770e9a86ee3b82b79f1b97934f4639f6be5fb8c7c1d6995
Q                      02b5c78d140e56f72872710bf62707a088b346a185c1e37dd5902be75a7db526a9
W                      869e0e64e56911c513b6f1af0a39310f9a36808356b26142c6e463489489110a
verifier               04a0bb0d00e2e1e775e575760460c90c00e2e1a26904a0bb0d00e2e1a16952e604030000007e24e3b5e86da669eb536ae914846882f25b6a9f47ec67b1ed51a80a2f6d98cf839e03000000880403000000e2e100e6632016388657d43eabef31d757020a81ed069234593f931ff349b7c7fcbb86ef284c8867527a7652877853879b692016388657d43eabef31d757020a81ed069234593f931ff349b7c7fcbb86ef284c7ea9886808966c010000000000df692016388657d43eabef31d757020a81ed069234593f931ff349b7c7fcbb86ef284cac
verifier's script      512034b0676ceb103c1693be28f3274ed94c1dabe03a74415815d091ef0c3851b4bd
claim                  cd008800cc0088e56d51e67e24e3b5e86da669eb536ae914846882f25b6a9f47ec67b1ed51a80a2f6d98cf839e03000000880000e6008820869e0e64e56911c513b6f1af0a39310f9a36808356b26142c6e463489489110a8808966c010000000000df6900c77504000000008851c77504010000008852c77504020000008878888851ce518820f3eb8cb0aad55c1a62d4b262e1ee0322caa38aa08ee8e37ae7e960d5414dad1a8851cf518808966c0100000000008851d0008851d14f8820189f40034be7a199f1fa9891668ee3ab6049f82d38c68be70f596eab2e1857b78852ce518820f21dea74d898cfeaf836ecc99ad0331bade09711ff927365e91ada2ff4cb5caf8852cf51880832000000000000008852d0008852d1764f8763756776926301509367750100687c827c7e7ea86820ba36237f4b5f6f26b48c80544ef8713b65356ac58e25424fe4d1c81cec6a0c9688208ade320fbd992708c682e28021a50f9722002fdd6ee72f21fde45652b3769a0dac
refund                 cd008800cc0088e56d51e67e24e3b5e86da669eb536ae914846882f25b6a9f47ec67b1ed51a80a2f6d98cf839e03000000880000e600877c20869e0e64e56911c513b6f1af0a39310f9a36808356b26142c6e463489489110a879a7c08966c010000000000df9a916900c77504000000008851c77504010000008852c77504020000008878888800ce518820c2b9e1b8e86b42590ed47200cdd915aac4df5c348ae7db7b1be694ea686081b38800cf518808409c0000000000008800d0008800d151882018b96f97a2ef7e55ac715bdf10391df93ec2820e23e05c73ecef2ed82978282b8851ce518820f3eb8cb0aad55c1a62d4b262e1ee0322caa38aa08ee8e37ae7e960d5414dad1a8851cf518808966c0100000000008851d0008851d1518820f17189d5ef49ce0fafed55eaac0d1a4dc6a30de321d215739644411c847722758852ce518820f21dea74d898cfeaf836ecc99ad0331bade09711ff927365e91ada2ff4cb5caf8852cf51880832000000000000008852d0008852d1764f8763756776926301509367750100687c827c7e7ea868201eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2c8851
emergency              cd008800cc008804ccbc0d00e2e1e77500c77504000000008851c77504010000008852c77504020000008878888800ce518820c2b9e1b8e86b42590ed47200cdd915aac4df5c348ae7db7b1be694ea686081b38800cf518808409c0000000000008800d0008800d151882018b96f97a2ef7e55ac715bdf10391df93ec2820e23e05c73ecef2ed82978282b8851ce518820f3eb8cb0aad55c1a62d4b262e1ee0322caa38aa08ee8e37ae7e960d5414dad1a8851cf518808966c0100000000008851d0008851d1518820f17189d5ef49ce0fafed55eaac0d1a4dc6a30de321d215739644411c847722758852ce518820f21dea74d898cfeaf836ecc99ad0331bade09711ff927365e91ada2ff4cb5caf8852cf51880832000000000000008852d0008852d1764f8763756776926301509367750100687c827c7e7ea868201eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2c8851
lock's script          5120c34506302937a48329c3fb3a8ddbb1d89fe6b9b7b1236dd3d76081a1b683b45a
credit escrow's script 51206b655d527cb8e9ad0db6407722e2744bb18acb060d8620471c144a64600a4fc0
bond escrow            201787323108959d75c770e9a86ee3b82b79f1b97934f4639f6be5fb8c7c1d69957520ba36237f4b5f6f26b48c80544ef8713b65356ac58e25424fe4d1c81cec6a0c96201eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2c6dcd528852cc008800c77504000000008852c77504020000008887
bond escrow's script   51208c5d3964b40c25b39c9de1b7b536dca77a346b002b35d0ed6566219d24d0f932
rest's script          51207c35c87ddc18964dbc519f36d8a40c2b0edead273226727ea537d8c3caf27816
rest's vault's script  51209cce66db9cbca4d4103f9916ef8a90880755c40184f0d1dd60ab49d52ee3f459
```

## Reproduction

`seqc descriptor seal`, `vectors` and `check` on each template's directory rewrite
and check the descriptor and the address vectors. Seal the vault first: the
order's source holds its root. The unit tests are
`cargo test --locked -p sequentia-contracts --test seqdex_paylock_covenant`. They
run both programs of each reservation on the Bit Machine, and the lock, the
escrows and the verifier on a model of the node's script opcodes, not on a node.
