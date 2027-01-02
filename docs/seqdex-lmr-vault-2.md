# LMR claim vault, version 2

`seqdex/lmr-vault` version 2 (`templates/seqdex_lmr_vault_2`) holds the awards
of one LMR epoch under a Merkle tree of 16 to 48 levels. Each maker claims its
own leaf, once, from the epoch's start height on. The award goes into a
`seqdex/lmr-vest` version 2 coin and the rest stays in the vault with that leaf
spent. There is no admin, no recovery, no expiry and no way to replace the
root.

Version 1 (`templates/seqdex_lmr_vault`, [`docs/seqdex-lmr-vault.md`](seqdex-lmr-vault.md))
is unchanged and keeps paying into version 1's vest. Version 2 commits the
tree's depth, derives the schedule from the epoch instead of reading one from
each leaf, and puts the vault at output 0 and the vest at output 1.

| | |
| --- | --- |
| Root (CMR) | `08e5f39bb26269ee8d205b285442029868cbe31df073bb5cbfe53104018729b9` |
| Source SHA256 | `62a0ff38065ef1668b8c31c6b45af8ff0e4533dbbc43eb5a9439af3f042d4373` |
| Template hash | `0f581a24ec444d08ffcabcf15bc3b4ed52504ce9e4cbea6d8e92f8ce8baccff7` |
| Vest root it pays into | `4449e239c915fbd0afa2bbe33204404986bc37ec251a015fbd299e9b2fc47953` |
| Committed program, without witness | 2,353 bytes |
| Cost bound, every branch kept | 6,225 WU |

## Address and state

The output is `P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(STATE)))`.
NUMS is the internal key in the descriptor, so there is no key path. STATE, the
descriptor's one slot, is SHA256 of these 77 bytes, concatenated with no lengths
or padding, numbers unsigned and big-endian:

| Field | Bytes | Rule |
| --- | ---: | --- |
| ASSET | 32 | The asset id in internal byte order, the reverse of the RPC hex |
| H_GENESIS | 4 | |
| CLIFF_BLOCKS | 4 | |
| EPOCH_ID | 4 | At least 1 |
| DEPTH | 1 | 16 to 48 |
| MERKLE_ROOT | 32 | The only field a claim changes |

The program derives three heights, and refuses any step that does not fit in 32
bits:

```text
CLAIM_START      = H_GENESIS + CLIFF_BLOCKS + 1,440 * EPOCH_ID
STAKING_LOCK_END = CLAIM_START + 259,200
STAGE2_END       = CLAIM_START + 518,400      below 500,000,000
```

CLAIM_START can be at most 499,481,599. The program refuses a coin whose state
breaks a rule, so such a coin can never be spent. Check the state, and that the
tree's awards sum to the amount, before paying into the script.

Version 1's CONFIG_DIGEST and TOTAL_ALLOCATION are not in the state, which is
exactly the tuple of the whitepaper's section 8.1. A digest would add no safety:

- The maker signs `sig_all_hash()`, which commits the chain's genesis hash and
  the coin's outpoint, so a claim cannot be replayed on another chain or coin.
- The state already separates deployments that differ in asset, genesis height,
  cliff, epoch, depth or any award. Two vaults equal in all of these have one
  address and the same entitlements. Each funded coin is claimed on its own.

With no total in the state the program puts no upper limit on the balance. Atoms
above the sum of the awards can never leave the vault.

## The tree

A tree of depth `D` has `2^D` positions. The award of `R_i` atoms to
MAKER_PUBKEY at position LEAF_INDEX is:

```text
leaf  = SHA256(4c4d52 || EPOCH_ID:4 || MAKER_PUBKEY:32 || R_i:8)   47 bytes
node  = SHA256(01 || left:32 || right:32)                          65 bytes
spent = 32 zero bytes, which also fill every position with no award
```

`4c4d52` is ASCII `LMR`. This matches section 8.2 of the whitepaper verbatim. A
leaf hashes 47 bytes beginning with `4c` and a node hashes 65 bytes beginning
with `01`, so a leaf cannot pass for a node, nor either for the zero marker. The
internal node is `merkle_node` of `helpers/merkle.simf`.

Level 0 is the leaves. At level `l` the bit `l` of LEAF_INDEX, lowest first,
says which side the running node is on: 0 is left, 1 is right. SIBLINGS has 48
entries, level 0 first. The program hashes the first DEPTH of them, and passes
the running nodes through the others unread: fill those with zeros. LEAF_INDEX
must be below `2^DEPTH`.

The same siblings fold the leaf to the old root, which must equal MERKLE_ROOT,
and the zero marker to the new one, which must differ. Every claim changes the
siblings of the others, so build a proof from the vault's latest state.

## Claiming

- The vault is input 0, with a non-final sequence. One more input may sponsor
  the fee, and no others.
- No input has an annex, a peg-in, an issuance or a reissuance.
- The state is the only other leaf of the tree the coin's key commits.
- The lock time `H` is a height, `CLAIM_START <= H < 500,000,000`.
- The coin holds `V` explicit atoms of ASSET, `V >= R_i >= 1`.
- MAKER_PUBKEY signs `sig_all_hash()` with BIP340.

| | Output 0 | Output 1 | Other outputs |
| --- | --- | --- | --- |
| `V > R_i` | The vault with the new root, `V - R_i` | The vest, `R_i` | The maker's choice |
| `V = R_i` | The vest, `R_i` | Nothing, or a fee output | None |

Both amounts are explicit, in ASSET, with no nonce. Neither can pay the
transaction's fee. Emptying the vault leaves no room for change, so its sponsor
must be a coin of exactly the fee.

The vest's script is
`P2TR(NUMS, TapBranch(TapLeaf_0xbe(vest root), H_TapData(terms)))` with these 84
bytes of terms, as `lmr_terms` in `helpers/lmr.simf` hashes them:

```text
ASSET || MAKER_PUBKEY || R_i:8 || CLAIM_START:4 || STAGE2_END:4 || STAKING_LOCK_END:4
```

The witness values are ASSET, H_GENESIS, CLIFF_BLOCKS, EPOCH_ID, DEPTH and
MERKLE_ROOT for the coin's own state, then LEAF_INDEX, MAKER_PUBKEY,
CLAIM_AMOUNT (`R_i`), SIBLINGS and SIG.

## An example

One award of 5,000 atoms at position 5 of an otherwise empty tree of depth 16,
with H_GENESIS 100, CLIFF_BLOCKS 43,200 and EPOCH_ID 3, so CLAIM_START is
47,620, STAKING_LOCK_END 306,820 and STAGE2_END 566,020.

| | |
| --- | --- |
| ASSET | `aeb1aa8cd986a4851e0273cc7ad5886c1e8a410ad4e3d42bbab252ebb5ab1d31` |
| MAKER_PUBKEY | `79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798` |
| Leaf | `bf69bb3e1a9a23587d5886dd06764a75e121bd9d7a60074429b68d61f47d8e22` |
| MERKLE_ROOT | `0cac11398873eab0b99b61741d090041438ac7ecee90b8f06a7f4c6d6d3962cb` |
| STATE | `62aee043b286ce906cd92ac88c40b9f366874d24ecca99803e9b4f169051856b` |
| Vault script | `512089b0e529b8895c74c9b2e2557b5afaff35dbcf945d59c918c6d12e4d486b5896` |
| Vest script | `5120c7d9b9232441dbb1a28ad448cb827b71409698c2af2109d442cb3cddd5fa6132` |
| Root once claimed | `bbc84bb1eca9b98b546708cadcf829983dd03da168f65aeae21724003072c21a` |

## Programs and weights

`fills.json` holds all 24 pruned programs. A spend's program follows from four
things, which its name gives, and from nothing else:

- `claim` leaves a vault, `drain` empties it.
- `_first` is for LEAF_INDEX 0 and `_last` for `2^DEPTH - 1`. Every other
  position has neither.
- `_48` is for DEPTH 48. Depths 16 to 47 share one program.
- `_sponsored` is for two inputs and, in a `drain`, a fee output. The others are
  for one input and, in a `drain`, one output.

| Program | Depth | Program bytes | Witness bytes | Stack bytes | Cost, WU |
| --- | --- | ---: | ---: | ---: | ---: |
| `claim` | 16 to 47 | 2,245 | 1,725 | 4,076 | 6,191 |
| `claim_sponsored` | 16 to 47 | 2,275 | 1,725 | 4,106 | 6,205 |
| `drain` | 16 to 47 | 2,184 | 1,725 | 4,015 | 6,019 |
| `drain_sponsored` | 16 to 47 | 2,225 | 1,725 | 4,056 | 6,037 |
| `claim_48` | 48 | 2,271 | 1,725 | 4,102 | 6,191 |
| `claim_48_sponsored` | 48 | 2,301 | 1,725 | 4,132 | 6,205 |
| `drain_48` | 48 | 2,210 | 1,725 | 4,041 | 6,019 |
| `drain_48_sponsored` | 48 | 2,251 | 1,725 | 4,082 | 6,037 |

The `_first` and `_last` programs are 20 to 22 bytes longer and cost the same.

Witness is the satisfied Simplicity witness. Stack is the input's serialized
witness stack (witness, program, root, control block), and each of its bytes
weighs one unit. The cost is the bound a node charges for the program. It is the
same at every depth, because the 48 levels are one shared step whose bound takes
the dearer branch, and all 48 siblings are in the witness at every depth. Every
spend's cost is below the `4 x stack + 50` its stack buys, so none needs an
annex, which the program would refuse.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_lmr_vault_2/seqdex_lmr_vault_2.simf
cargo run --bin seqc -- descriptor check templates/seqdex_lmr_vault_2
cargo test --test seqdex_lmr_vault_2
```

`UPDATE_LMR_VAULT_2_FILLS=1` with the last command rewrites `fills.json`. The
tests run the program on the Bit Machine.

The anchored regtest [`x11`](../harness/tests/x11_seqdex_paylock_btc_lmr.py)
runs two claims against a 16-level tree. The first updates the root and the
second drains the vault. The test does not run claims on deeper trees.
