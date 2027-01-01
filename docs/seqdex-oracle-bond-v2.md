# SeqDEX perpetuals oracle bond

`seqdex/oracle-bond-v2` version 1 (`templates/seqdex_oracle_bond_2`) holds coins
that one signer of the perpetuals oracle committee puts behind what it signs.
Its key can take them back only after giving notice and waiting it out. Anyone
who shows one of three faults slashes them at once, burning at least 95%:

- two format-3 markets roots for one observation,
- two `QuorumStepCert` votes for one step,
- a signature that seizes a Bitcoin pledge in a transaction the pledge's receipt
  did not certify.

It is a separate program from `sequentia/oracle-bond`
([`docs/oracle-bond.md`](oracle-bond.md)), whose bonds stand behind format-2
prices and burn half. It changes nothing for them.

| | |
| --- | --- |
| Root (CMR) | `a784e8cde1b0f480c5109eb7d7800127a3f0515110a7d6390146851b91c719a8` |
| Source SHA256 | `df14fa5d58be6a836e47ce14d11e57bc05a8cd924566f10dfad6b4f2c4667dc8` |
| Template hash | `5aa0802f593ce4ae10fd74319d8c4f27519c4809d3797b8bf0345f156ad9c7e8` |
| Committed program, without witness | 5,803 bytes |
| Cost bound, every branch kept | 5,566 WU |

## The output

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR),
     H_TapData(ORACLE || BOND_ASSET || NOTICE || RECEIPT_CMR || STATE)))
```

The data is 101 bytes. There is no key path.

| Value | Bytes | What |
| --- | ---: | --- |
| `ORACLE` | 32 | The signer's x-only key |
| `BOND_ASSET` | 32 | The asset the bond is held in, in internal byte order |
| `NOTICE` | 4 | A BIP68 relative lock in units of 512 seconds, as its `nSequence` value, big-endian. It must be a time. A count of blocks leaves the withdrawal unusable |
| `RECEIPT_CMR` | 32 | The root of the `seqdex/btc-pledge-receipt` program whose coins the seizure slash reads |
| `STATE` | 1 | `0` while bonded, `1` once notice is given |

`RECEIPT_CMR` is a parameter, so neither program needs the other's root to
compile. A bond slashes seizures only of pledges whose receipt runs the program
it pins. A reader that counts a bond toward a vault must check that the two
agree.

Every coin at the address is a bond on its own. The coin at input `k` owns output
`2k`.

## The paths

| Path | Who | What it requires |
| --- | --- | --- |
| `notice` | the oracle key | `STATE` is 0. Output `2k` is this bond with `STATE` 1 and at least the whole coin. The key signs `0x01 \|\| genesis \|\| txid \|\| vout` |
| `withdraw` | the oracle key | `STATE` is 1, and the coin has waited `NOTICE` by its own sequence, in a transaction of version 2 or later. Output `2k` pays the script whose SHA256 is `DEST` at least the whole coin. The key signs `0x02 \|\| genesis \|\| txid \|\| vout \|\| DEST` |
| `slash_f3_root` | anyone | Two format-3 messages by `ORACLE`, at one time or one sequence number, over two markets roots |
| `slash_qc` | anyone | Two votes by `ORACLE` for one chain, committee and step, over two checkpoints |
| `slash_tapsighash` | anyone | A signature by `ORACLE` that spends a pledge through `L_liquidate`, beside a receipt that did not certify exactly that transaction |

Each slash works in either state, so a signer stays liable until the coin is
withdrawn. The digests of `notice` and `withdraw` are tagged
`Sequentia/oracle/bond` and are those of `sequentia/oracle-bond`, with `vout`
big-endian. Each names one coin, so neither program can replay the other's.

On every path, the bond coin and each output read are explicit in asset and
amount, the outputs have no nonce, and the bond coin's input has no annex, no
issuance and no reissuance. The same holds for the receipt. No path signs over
the rest of the transaction.

### The burn

A slash of a coin of `c` pays at least `floor(9,500 * c / 10,000)` atoms of
`BOND_ASSET` to the one-byte script `OP_RETURN` (`6a`) at output `2k`. The rest
is the presenter's. The program computes the same number as `floor(19 * c / 20)`:
with `c = 20q + r` it is `19q + floor(19r / 20)`, which never overflows.

| `c` | Least burned |
| ---: | ---: |
| 1 | 0 |
| 19 | 18 |
| 20 | 19 |
| 21 | 19 |
| 100 | 95 |
| 18,446,744,073,709,551,615 | 17,524,406,870,024,074,034 |

The floor is per coin, so a coin of one atom burns nothing. A reader that sums a
signer's bond should count `floor(19c / 20)` of each coin, not `c`.

## Two roots

A format-3 message is the 110 bytes `sequentia-oracle` defines in
`doc/format.md`, under the tag `Sequentia/oracle/perp-root`. The program writes
the version `03`, the depth `08` and `ORACLE` into each message itself, requires
a time of at least 500,000,000 and a beacon that is not zero, and checks both
signatures. The pair is a fault when the times or the sequence numbers are equal
and the markets roots are not. One root signed again under another beacon is no
fault.

## Two votes

A checkpoint is encoded as `perp_quorum.py` encodes it, under the tag
`Sequentia/oracle/perp-qc`:

```text
chain_id:32 || committee_hash:32 || epoch:u64 || step:u32 || count:u16 || count * row:50
```

The integers are little-endian. The witness gives the chain, the committee and the
step once for both votes, and an epoch, a count and 25 optional rows for each. Row
`i` must be present exactly when `i < count`, and the count is 1 to 25. The rows
are hashed as bytes, so a signer is liable for two votes whatever their rows hold.
Votes that differ only in the epoch are a fault too, because a signer votes once a
step.

## An uncertified seizure

### The receipt

The spend has the pledge's receipt at an input `r` of the presenter's choice, not
the bond's own, and holds it again, unchanged, at output `2r`. The receipt's script
is `P2TR(NUMS, TapBranch(TapLeaf_0xbe(RECEIPT_CMR), H_TapData(...)))` over these 107
bytes:

| Field | Bytes |
| --- | ---: |
| `pledge_static_hash` | 32 |
| `vault_binding_hash` | 32 |
| `bound_funding_epoch`, little-endian | 8 |
| `credit_expired` | 1 |
| `seize_expired` | 1 |
| `status`: 0 `ACTIVE`, 1 `RELEASED`, 2 `CERTIFIED` | 1 |
| `expected_sha_outputs` | 32 |

`vault_binding_hash` is `SHA256(VAULT_TOKEN_ASSET || ANCHOR_CMR ||
PRINCIPAL_CMR_SET_HASH || ORACLE_BOND_2_CMR)`. It names the vault's anchor to the
receipt, so that no other coin can move the receipt's status, and this program to
it. The presenter gives the hash and this program does not open it: the one atom of
the pledge's token stands at one script, and the hash is part of that script.

`pledge_static_hash` is the plain SHA256 of the pledge, integers little-endian:

| Field | Bytes |
| --- | ---: |
| `registered`, always `01` | 1 |
| `pledge_token_asset` | 32 |
| `reg_outpoint`: txid, then vout | 36 |
| `v_btc_sat` | 8 |
| `btc_txid`, then `btc_vout` | 36 |
| `p_trader_btc` | 32 |
| `p_clearing_btc` | 32 |
| `clearing_btc_spk`, after its length in one byte | 1 + n |
| `h_rel` | 32 |
| `h_fund` | 4 |
| `h_btc_longstop` | 4 |
| `b_rel_min_atoms` | 8 |
| `q_vault_btc` | 32 |
| `VAULT_ID` | 32 |
| `K_1` to `K_7` | 224 |

The fields to `q_vault_btc` are the specification's `btc_pledge` tuple, encoded as
the SeqDEX daemon's `perpmath` package encodes it. That tuple has neither the vault
nor the committee's keys, which `L_liquidate` needs, so the receipt's hash ends with
them. [`seqdex/btc-pledge-receipt`](seqdex-btc-pledge-receipt.md) commits exactly
these two layouts. Its `slash_passthrough` path is this spend, which changes nothing
in it, and it takes only a bond whose `RECEIPT_CMR` is its own root and whose
`ORACLE` is one of `K_1` to `K_7`.

The receipt must be exactly one explicit atom of `pledge_token_asset`. Anyone can
pay a coin to a script with any state they like. The one atom of that asset is what
makes this state the pledge's own.

### The digest

The program rebuilds BIP341's `TapSighash` of a tapscript spend:

- `hash_type` is `00`, `01`, `02`, `03`, `81`, `82` or `83`. No other is a Bitcoin
  signature.
- With `ANYONECANPAY` off, the witness gives the hashes of the prevouts, amounts,
  scripts and sequences, and the input's index. With it on, it gives the input's
  own outpoint, amount, output key and sequence.
- The hash of the outputs, or of the single output, is there unless the type is
  `NONE`.
- `spend_type` is `02`, or `03` with an annex's hash.
- The key version is `00` and the code separator position `ffffffff`.

**The leaf is never taken from the witness.** The program builds `L_liquidate`, all
414 bytes of it, from the receipt's own pledge and hashes it as a Bitcoin leaf of
version `c0`. A signature the oracle gave for any other script, vault, pledge,
clearing maker or committee gives another digest, so it does not verify. Since the
script holds `pledge_token_asset`, no receipt of another token can be set against an
honest signature.

### What is a fault

The signature is a fault unless all of these hold:

| Field | Certified value |
| --- | --- |
| receipt `status` | 2, `CERTIFIED` |
| `hash_type` | `00` |
| `nVersion` | 3 |
| `nLockTime` | at most `h_btc_longstop - 288` |
| `sha_prevouts` | SHA256 of `btc_txid \|\| btc_vout` |
| `sha_amounts` | SHA256 of `v_btc_sat` |
| `sha_scriptpubkeys` | SHA256 of `225120 \|\| q_vault_btc` |
| `sha_sequences` | SHA256 of `fdffffff` |
| `spend_type` | `02`, no annex |
| `input_index` | 0 |
| `sha_outputs` | the receipt's `expected_sha_outputs` |

An honest signer is safe if it signs only once the receipt is certified and final,
checks each row against the receipt's own pledge, and has checked that the token was
issued as one atom with no reissuance token. A token with more atoms could have a
second receipt in another state.

### Several signers at once

A seizure carries at least five oracle signatures over one digest. One transaction
can slash all five bonds beside one receipt: each bond at its own input burns at its
own even output, and all of them read the same receipt at input `r` and output `2r`.
The odd outputs are free for the presenter and the fee.

## An example

The pledge and the receipt of `tests/seqdex_oracle_bond_2.rs`, `CERTIFIED`:

| | |
| --- | --- |
| `pledge_static_hash` | `1850116f2b960a6e6f05cf2c8a5dfa81e61c3a5626595d023af1e2a5ed3b22b2` |
| `vault_binding_hash` | `76826c5098f20ebcd52ed702dcae0918ef4ee31213befa2f7b242ffa38eb90e9` |
| Receipt script | `512063e54a3362df908c4adfba6c3ddc4211a52eaa962424e8aa47f624f7b4239436` |
| `TapLeaf(c0, L_liquidate)` | `831c5b9e0b347ad8205c5413e8fee2039c7a3e2a3ba9e1d6df296d642700560c` |

## Programs and weights

| Spend | Program bytes | Witness bytes | Stack bytes | Cost, WU |
| --- | ---: | ---: | ---: | ---: |
| `notice` | 1,017 | 166 | 1,287 | 462 |
| `withdraw` | 1,004 | 198 | 1,306 | 292 |
| `slash_f3_root` | 1,353 | 382 | 1,841 | 651 |
| `slash_qc`, 1 row a vote | 1,523 | 424 | 2,053 | 5,566 |
| `slash_qc`, 25 rows a vote | 1,538 | 2,824 | 4,468 | 5,566 |
| `slash_tapsighash`, `0x00` | 4,729 | 965 | 5,800 | 3,741 |
| `slash_tapsighash`, `0x82` | 4,085 | 881 | 5,072 | 2,911 |
| `slash_tapsighash`, `0x83` and an annex | 4,126 | 945 | 5,177 | 3,022 |

Witness is the satisfied Simplicity witness. Stack is the input's serialized witness
stack (witness, program, root, control block). The cost is the bound a node charges
for the pruned program. Every spend's is below the `4 x stack + 50` its stack buys,
so none needs an annex, which the program would refuse. The closest is the vote slash
with one row a vote, whose loops cost the same at any count: 5,566 WU of 8,262.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_oracle_bond_2/seqdex_oracle_bond_2.simf
cargo run --bin seqc -- descriptor check templates/seqdex_oracle_bond_2
cargo test --test seqdex_oracle_bond_2
```

The tests run the program on the Bit Machine. They take the format-3 root and the
checkpoint from `vectors/perp-format3.json`, a pinned copy of the oracle
repository's, and check each Bitcoin digest and `L_liquidate` against
`rust-bitcoin`. `cargo test --test seqdex_btc_pledge_receipt` runs the slash and the
receipt's own program over one transaction. The harness does not yet spend this
template on a regtest node.
