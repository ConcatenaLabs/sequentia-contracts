# SeqDEX Bitcoin pledge receipt

`seqdex/btc-pledge-receipt` version 1 (`templates/seqdex_btc_pledge_receipt`) holds
the one atom of a Bitcoin pledge's token, and with it what Sequentia knows of that
pledge to a SeqDEX perpetuals vault:

- whether the Bitcoin still counts as collateral,
- whether it can still be seized,
- whether the vault released it, or certified one Bitcoin transaction that seizes
  it.

The Bitcoin stays on Bitcoin. The oracle committee signs a seizure only once this
coin certifies it, and [`seqdex/oracle-bond-v2`](seqdex-oracle-bond-v2.md) burns the
bond of a signer who signs any other.

| | |
| --- | --- |
| Root (CMR) | `bff929f0fa17d2b14baa4fb4230e202f2380073d88d15c80c1f72a661a0d8c40` |
| Source SHA256 | `078f38b410c9c30c593f878f9c5cbb056695b39b235778a6844f391f74d69cc3` |
| Template hash | `dd4dab408131152753c2c7ff684a2f418a5401a63166909f377c91d64d9e3f47` |
| Committed program, without witness | 3,721 bytes |
| Cost bound, every branch kept | 2,346 WU |

It is a Simplicity program alone, and has no key path.

## The output

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(values)))
```

The values are 107 bytes:

| Value | Bytes | What |
| --- | ---: | --- |
| `pledge_static_hash` | 32 | SHA256 of the pledge, with the layout in [`seqdex-oracle-bond-v2.md`](seqdex-oracle-bond-v2.md#the-receipt). It holds the token, `VAULT_ID`, `h_btc_longstop` and the committee's seven keys |
| `vault_binding_hash` | 32 | `SHA256(VAULT_TOKEN_ASSET \|\| ANCHOR_CMR \|\| PRINCIPAL_CMR_SET_HASH \|\| ORACLE_BOND_2_CMR)` |
| `bound_funding_epoch` | 8 | The vault's funding epoch, **little-endian** |
| `credit_expired` | 1 | 1 once the pledge no longer counts as collateral |
| `seize_expired` | 1 | 1 once the pledge can no longer be certified |
| `status` | 1 | 0 `ACTIVE`, 1 `RELEASED`, 2 `CERTIFIED` |
| `expected_sha_outputs` | 32 | The `sha_outputs` of the one certified Bitcoin transaction, and zero in any other status |

The two hashes are the instance's parameters and the rest its slots. A descriptor's
numbers are big-endian, so the epoch's slot, `BOUND_FUNDING_EPOCH_LE`, is the eight
bytes as they stand in the leaf: epoch 1 is `0100000000000000`.

The anchor and the bond are named by their roots, as values of an instance, so no
program needs another's root to compile.

| Field of `vault_binding_hash` | What |
| --- | --- |
| `VAULT_TOKEN_ASSET` | The vault's token, internal byte order |
| `ANCHOR_CMR` | The root of `seqdex/principal-anchor`, `f416e96297125dc81095fe01ec013358b5af1650da94d68de8799a00346f272c` |
| `PRINCIPAL_CMR_SET_HASH` | The anchor's own parameter |
| `ORACLE_BOND_2_CMR` | The root of `seqdex/oracle-bond-v2`, `a784e8cde1b0f480c5109eb7d7800127a3f0515110a7d6390146851b91c719a8` |

**Why the binding is in the coin.** Both vault paths open the same four fields
and check their hash against `vault_binding_hash`. This fixes which token can
authorize a splice and which anchor program can authorize a seizure.

On every spend:

- the coin is exactly one explicit atom of the pledge's token;
- the witness gives the whole pledge, which hashes to `pledge_static_hash`;
- the state is one a receipt may hold: each flag is 0 or 1, `seize_expired` is 1 only
  with `credit_expired`, the status is at most 2, and `expected_sha_outputs` is zero
  unless the status is 2;
- the atom goes to exactly one output of this program with the same two hashes;
- every input and output read is explicit in asset and amount. The inputs have no
  annex, no issuance and no reissuance, and the outputs no nonce.

Only the cooperative splice takes signatures. No path ends the coin.

## The paths

| Path | Who | In | Beside | Out |
| --- | --- | --- | --- | --- |
| `slash_passthrough` | anyone, with the bond | any status | a bond of one of the pledge's oracles | output `2k`, unchanged |
| `expire_btc_credit` | anyone | `ACTIVE`, no flag set | the gate of `h_btc_longstop - 1008` at input 1 | output 0, `credit_expired` 1 |
| `expire_btc_seize` | anyone | `ACTIVE`, `seize_expired` 0 | the gate of `h_btc_longstop - 288` at input 1 | output 0, both flags 1 |
| `co_spend_with_anchor` | the vault | `ACTIVE` | the vault's anchor | an output the spender names |
| `co_spend_vtxo_splice` | trader and clearing maker | `ACTIVE` | both vault atoms in one input | an output the signers approve |

`RELEASED` and `CERTIFIED` are final. Only `slash_passthrough` spends such a coin,
and it changes nothing.

### Beside a slash

A bond's `slash_tapsighash` reads the receipt at input `r` and requires it again at
output `2r`. The receipt at input `k` requires the same of output `2k`, so one
transaction satisfies both, and up to five bonds are slashed beside one receipt.

The receipt requires one of those inputs to be a bond: a coin of the program
`ORACLE_BOND_2_CMR` whose data leaf, rebuilt from the witness, holds

- as `ORACLE`, one of the pledge's `K_1` to `K_7`,
- as `RECEIPT_CMR`, the root of the program that is running, which a jet reports.

A bond moves only for its oracle's signature or for a fault. So a stranger cannot
respend the receipt at will to invalidate the transactions that spend it. A bond of
the stranger's own key does not serve, and neither does an atom they pay to an
oracle's bond address, which they cannot spend. One of the seven oracles still can,
beside the notice or the withdrawal of a bond of its own. That changes nothing in the
receipt, and a transaction that spends it is built again on the new coin.

### The expiries

No jet reads the Bitcoin height a block is anchored to. Tapscript does, so an expiry
takes the receipt at input 0 and, at input 1, a coin of this 48-byte tapscript:

```text
OP_0 OP_INSPECTINPUTASSET OP_1 OP_EQUALVERIFY <PLEDGE_TOKEN_ASSET> OP_EQUALVERIFY
<floor> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_CHECKANCHORHEIGHTVERIFY OP_DROP OP_1
```

```text
00 c8 51 88 20 <32 bytes> 88 04 <4 bytes, little-endian> e2 e1 e7 75 51
```

It is the one leaf, at version `0xc4`, of an output with the NUMS key:

```text
P2TR(NUMS, tagged("TapLeaf/elements", c4 || 30 || script))
```

`OP_INSPECTINPUTASSET` pushes the asset's 32 bytes in internal byte order and then its
prefix, which is 1 for an explicit asset. The program builds the whole script from
the pledge and compares the hash of input 1's script, so nothing in it is the
spender's choice.

The input carries an anchor floor record of exactly `floor`. The node accepts it once
the block 60 below the spending one is anchored at that Bitcoin height or above, so an
expiry opens about an hour after the chain first reaches its height.

Anyone may pay an explicit coin of any asset and amount to the gate beforehand, and
whoever expires the pledge keeps it. Beside any other input 0 the gate does not open.
The gate holds only where the anchor opcodes are active: before a chain activates
them, `OP_CHECKANCHORHEIGHTVERIFY` is an `OP_SUCCESS`, and the gate opens at once.

`h_btc_longstop` must be at least 1,008 for the credit and 288 for the seizure, and
the height at most 2,147,483,647, the most a 4-byte script number holds. A pledge
outside that could not expire, so a client checks it at registration. A pledge may
go straight to `expire_btc_seize`.

Expiry is not automatic. Until someone sends it, the flag stays 0 and the pledge
still counts.

### Beside the anchor

The spender names two places: the anchor's input, which is neither 0 nor the
receipt's own, and the receipt's output. The anchor there holds one or two atoms of
`VAULT_TOKEN_ASSET` at the script

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(ANCHOR_CMR),
     H_TapData(VAULT_TOKEN_ASSET || VAULT_ID || epoch || PRINCIPAL_CMR_SET_HASH)))
```

`VAULT_ID` is the pledge's. `epoch` is the receipt's own `bound_funding_epoch`, and it
is **big-endian here**, as `seqdex/principal-anchor` encodes it.

| Step | `bound_funding_epoch` | Flags | `status` | `expected_sha_outputs` |
| --- | --- | --- | --- | --- |
| `rebind_epoch` | no lower | no lower | 0 | zero |
| `release` | same | same | 1 | zero |
| `certify` | same | same, with `seize_expired` 0 | 2 | the one named |

The anchor's own program holds the principal to input 0 and runs in the same
transaction. The receipt reads neither.

### Cooperative VTXO splice

`CO_SPEND_VTXO_SPLICE` lets the trader and clearing maker move an `ACTIVE`
receipt together. Input `i` must differ from the receipt's input `k` and hold
exactly two explicit atoms of `VAULT_TOKEN_ASSET`. In an Arca splice the two
funding outputs are typically spent at inputs 0 and 1, with the token at 1.
The receipt imposes no fixed position or script on the token input. During an
ongoing L1 contest the anchor and clock each hold one atom, so spending both
inputs together cannot satisfy the two-atom check on a single input. In the
transaction that opens a contest the anchor input still holds both atoms, so
this check is a structural guard rather than the authorization: the two
signatures below authorize the splice.

The trader and clearing maker each give a BIP340 signature over the receipt
input's `sig_all_hash`. Their keys are `p_trader_btc_32B` and
`p_clearing_btc_32B` in the pledge committed by `pledge_static_hash`.
Both signers must check the proposed funding transaction and receipt output.

The vault paths use `Right((terms, i, out, path))` in `PATH`. The anchor
uses `Left(move)` for `path`. The splice uses
`Right((next, sig_t, sig_l))` with the trader's signature first.

| Step | `next` | Receipt at `out` |
| --- | --- | --- |
| `REBIND` | `Some((epoch, credit_expired, seize_expired))` | Stays `ACTIVE`. The epoch and both flags may stay equal or rise. Seizure expiry still requires credit expiry. |
| `RELEASE` | `None` | Becomes `RELEASED` with the same epoch and flags. |

Both steps keep `expected_sha_outputs` zero. Only `co_spend_with_anchor`
can set `CERTIFIED`. Bonds that read this receipt must use the CMR above as
`RECEIPT_CMR` (the pre-splice root
`d69a1d48eaf02b8a71fb453a9926ab473135b617c79af4137b02a65619a3bd0e` was never
instantiated in any live vault or oracle bond).

## What a principal must check

`co_spend_with_anchor` is open to anyone who spends the anchor, and the step, the
next values and the output are in the witness. The principal programs are not in
this repository yet. Whatever one of them allows, it must fix itself:

- **Every output of the receipt.** The whole script of the next receipt, and so its
  status, epoch, flags and `expected_sha_outputs`.
- **That no receipt moves when none should.** A path that does not mean to touch the
  pledge must leave no room for the receipt among the inputs, or require it again,
  unchanged. Otherwise a third party adds the receipt to the vault's move and
  releases it, which is final.
- **The next epoch.** The receipt does not read the anchor's next epoch. If they
  differ, the two cannot move together. An epoch never falls, so one raised too
  far cannot be put back.
- **The flags.** A rebinding may raise them.
- **The last chance.** Once the vault burns both token atoms, neither vault path
  can move the receipt. A vault that ends releases or certifies first.

At registration the client checks that issuance created exactly one pledge
atom and two vault atoms, both without reissuance tokens. It also checks that
the pledge and the four bound values are the vault's, that `p_trader_btc_32B`
and `p_clearing_btc_32B` are distinct keys, that `h_btc_longstop`
fits, and that the receipt starts `ACTIVE` with no flag set.

## An example

The pledge of `tests/seqdex_btc_pledge_receipt.rs`, which is also the one of the
bond's tests, with `h_btc_longstop` 954,400, `ACTIVE` at epoch 72,623,859,790,382,856
(`0x0102030405060708`):

| | |
| --- | --- |
| `pledge_static_hash` | `1850116f2b960a6e6f05cf2c8a5dfa81e61c3a5626595d023af1e2a5ed3b22b2` |
| `vault_binding_hash` | `76826c5098f20ebcd52ed702dcae0918ef4ee31213befa2f7b242ffa38eb90e9` |
| Receipt script | `51208e12d13649db3e3b041805cba2b2bd5338e3f0361b1d95b1915987cb8604e04a` |
| Anchor script | `51203047aef981ef1e78a9b848bffba639cf447ba38ee40dc70990a310fa49984534` |
| Credit gate, height 953,392 | `00c8518820475811fec09f199923d2b7b83a7aa6bc01f97f6edae2482bbb84c6c06ac853318804308c0e00e2e1e77551` |
| Its output's script | `512051d1b59f51db3e405a03a5245118f006b97940baf57a811639b06145646fe417` |
| Seizure gate, height 954,112 | `00c8518820475811fec09f199923d2b7b83a7aa6bc01f97f6edae2482bbb84c6c06ac853318804008f0e00e2e1e77551` |
| Its output's script | `512074467a0c4e2a9dabb829a3c1b3c877964fa58cea20c47483a3ab6088bd54529e` |

## Programs and weights

| Spend | Program bytes | Witness bytes | Stack bytes | Cost, WU |
| --- | ---: | ---: | ---: | ---: |
| `slash_passthrough` | 2,879 | 855 | 3,840 | 2,053 |
| `expire_btc_credit` | 2,882 | 655 | 3,643 | 1,848 |
| `expire_btc_seize` | 2,853 | 655 | 3,614 | 1,845 |
| `co_spend_with_anchor`, `rebind_epoch` | 2,981 | 801 | 3,888 | 1,956 |
| `co_spend_with_anchor`, `release` | 2,966 | 791 | 3,863 | 1,940 |
| `co_spend_with_anchor`, `certify` | 2,984 | 823 | 3,913 | 1,952 |
| `co_spend_vtxo_splice`, `rebind` | 2,888 | 929 | 3,923 | 1,938 |
| `co_spend_vtxo_splice`, `release` | 2,872 | 919 | 3,897 | 1,920 |

Witness is the satisfied Simplicity witness. Stack is the input's serialized witness
stack (witness, program, root, control block). The cost is the bound a node charges
for the pruned program. Every spend's is below the `4 x stack + 50` its stack buys,
so none needs an annex, which the program would refuse.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_btc_pledge_receipt/seqdex_btc_pledge_receipt.simf
cargo run --bin seqc -- descriptor check templates/seqdex_btc_pledge_receipt
cargo test --test seqdex_btc_pledge_receipt
harness/run.py x9 --node-repo /path/to/Sequentia
```

The tests run the program on the Bit Machine, and `seqdex/oracle-bond-v2`'s beside it
over one transaction. They remove each of the program's checks in turn and show the
spend it alone refuses. The anchor in them is a script, equal to golden vectors of
`seqdex/principal-anchor`, whose program is not run. The anchored regtest
`x9` uses wallet coins for the funding inputs. It mines a splice rebinding
the receipt and then a splice releasing it. It checks each refusal in the
mempool and in a forced block against a valid control transaction.
