# LMR genesis emitter

`seqdex/lmr-emitter` (`templates/seqdex_lmr_emitter`) holds the LMR reserve
from genesis and releases it one epoch at a time. Each release funds that
epoch's `seqdex/lmr-vault` version 2 ([`docs/seqdex-lmr-vault-2.md`](seqdex-lmr-vault-2.md)),
from which each maker claims into a `seqdex/lmr-vest` version 2. The committee's
key signs every release, but the program caps what one signature can release:
never more than twice the epoch's baseline, never past the cumulative cap, and
never before the epoch's start height. The key can also hand itself over to a
new key. There is no other path, no recovery and no clawback.

| | |
| --- | --- |
| Root (CMR) | `1926f8705a3c360ef7fa0b40bd3f224318961ad62b1b7ce7a529490655771140` |
| Source SHA256 | `4b554774e8e913dfe06a7cf064741a9e8abaac586db9c9efaa0e9e872f49318d` |
| Template hash | `b892af5b43b325914b3b1e3ff1efac202c2c0a1fe5e83a352ddacdd13260123b` |
| Vault root it pays into | `08e5f39bb26269ee8d205b285442029868cbe31df073bb5cbfe53104018729b9` |
| Vest root that vault pays into | `4449e239c915fbd0afa2bbe33204404986bc37ec251a015fbd299e9b2fc47953` |
| Committed program, without witness | 2,615 bytes |
| Cost bound, every branch kept | 1,213 WU |

## Address and state

The output is `P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(STATE)))`.
NUMS is the internal key in the descriptor, so there is no key path. STATE, the
descriptor's one slot, is SHA256 of these 100 bytes, concatenated with no
lengths or padding, numbers unsigned and big-endian:

| Field | Bytes | Rule |
| --- | ---: | --- |
| ASSET | 32 | The asset id in internal byte order, the reverse of the RPC hex |
| H_GENESIS | 4 | Never changes |
| CLIFF_BLOCKS | 4 | Never changes |
| R_TOTAL | 8 | The whole reserve. Never changes |
| EPOCH_NEXT | 4 | `e`, the next epoch to emit. 1 at genesis |
| CUM_RELEASED | 8 | `C`, every atom released so far. 0 at genesis |
| REMAINING_RESERVE | 8 | R_TOTAL at genesis, and always `R_TOTAL - C` |
| COMMITTEE_EPOCH_KEY | 32 | The BIP340 key that signs. `K_0` at genesis |

The genesis state is `(ASSET, H_GENESIS, CLIFF_BLOCKS, R_TOTAL, 1, 0, R_TOTAL, K_0)`.
Every spend checks `CUM_RELEASED + REMAINING_RESERVE = R_TOTAL`, without
wrapping, and that the coin holds exactly REMAINING_RESERVE explicit atoms of
ASSET, at least one. A coin whose state or amount breaks either rule can never
be spent, so check both before paying into the script. A second coin paid to the
same address is a separate coin and cannot join the first.

## The schedule

With 1,800 Stage-1 epochs (`30 * T_1`), the program computes, exactly and in
whole atoms:

```text
S(x)   = floor(x * R_TOTAL / 1,800)                0 <= x <= 1,800
E_e    = S(e) - S(e - 1)                           the epoch's baseline
Cap(e) = S(e)                                      e <= 1,800
       = min(R_TOTAL, C + E_1800)                  e > 1,800
```

`S(x)` is `x * q + floor(x * r / 1,800)` with `R_TOTAL = 1,800 * q + r`, so no
product exceeds 64 bits and no step rounds. Past epoch 1,800 the whitepaper's
`E_e` repeats with period 1,800, because `S(e + 1,800) = S(e) + R_TOTAL`, and
the program takes it from `(e - 1) mod 1,800 + 1`. Past epoch 1,800 the
conservation rule makes `Cap(e) - C = min(REMAINING_RESERVE, E_1800)`, which is
the form the program evaluates, so `C + E_1800` is never formed.

An EMIT at epoch `e` releases `A_e` atoms with

```text
0 <= A_e <= min(REMAINING_RESERVE, Cap(e) - C, 2 * E_e)
```

Unused cap carries forward, and drains at most twice the baseline per epoch.
A stolen key therefore releases at most `2 * E_e` per signature, into a vault
whose awards it chose. In stage 1 the rest exceeds `Cap(e) - C` before epoch
1,800, so only epoch 1,800 or a later one can empty the emitter. A state with
`C > Cap(e)`, which no chain of spends from genesis reaches, refuses every EMIT.

## Heights

```text
CLAIM_START(e) = H_GENESIS + CLIFF_BLOCKS + 1,440 * e
STAGE2_END(e)  = CLAIM_START(e) + 518,400      below 500,000,000
E_max          = floor((499,999,999 - H_GENESIS - CLIFF_BLOCKS - 518,400) / 1,440)
```

Every step is checked in 32 bits. `STAGE2_END(e) < 500,000,000` holds exactly
when `e <= E_max`, so the program checks the first and never forms the second.
At H_GENESIS 0 or 100 with CLIFF_BLOCKS 43,200, E_max is 346,832. The vault the
emitter funds derives the same heights from the same terms, so every vault it
funds can be claimed. The emitter at `E_max` still emits. The one it leaves, at
`E_max + 1`, can never emit again, and its reserve stays where it is.

## Spending

Both paths:

- The emitter is input 0, with a non-final sequence. One more input may sponsor
  the fee, and no others.
- No input has an annex, a peg-in, an issuance or a reissuance.
- The state is the only other leaf of the tree the coin's key commits.
- The lock time is a height, below 500,000,000.
- COMMITTEE_EPOCH_KEY signs, with BIP340, the digest below.

EMIT also needs `1 <= e`, `e <= E_max`, `CLAIM_START(e) <= lock time`,
`16 <= DEPTH <= 48` and the cap above. With `V = REMAINING_RESERVE`:

| | Output 0 | Output 1 | Other outputs |
| --- | --- | --- | --- |
| `A_e = 0`, skip | The emitter at `(e + 1, C, V, key)`, `V` | The committee's choice | The committee's choice |
| `0 < A_e < V`, emit | Epoch `e`'s vault, `A_e` | The emitter at `(e + 1, C + A_e, V - A_e, key)`, `V - A_e` | The committee's choice |
| `A_e = V`, exhaust | Epoch `e`'s vault, `A_e` | Nothing, or a fee output | None |
| ROTATE_KEY | The emitter at `(e, C, V, NEW_KEY)`, `V` | The committee's choice | The committee's choice |

Every pinned amount is explicit, in ASSET, with no nonce, and none can pay the
fee. The digest covers every output, so no one else can add or change one.
ROTATE_KEY works at any height, past `E_max` too, and refuses a NEW_KEY that is
not the x coordinate of a curve point below the field's prime, so a rotation
cannot leave the reserve without a key that can sign.

Epoch `e`'s vault is `seqdex/lmr-vault` version 2 under its pinned root, with
`STATE = SHA256(ASSET || H_GENESIS || CLIFF_BLOCKS || e || DEPTH || MERKLE_ROOT)`,
77 bytes, the heights and the epoch in 4 bytes and the depth in 1, big-endian,
as that program hashes it.

## What the key signs

```text
TAG    = SHA256("SeqDEX/lmr-emitter")
EMIT   = SHA256(TAG || TAG || 01 || sig_all_hash || e:4 || DEPTH:1 || A_e:8 || MERKLE_ROOT:32)
ROTATE = SHA256(TAG || TAG || 02 || sig_all_hash || e:4 || NEW_KEY:32)
```

TAG is `324051ea1b58e0dd853e71846e668a0809ed1b618e6dc92758926a5efcaf755b`.
`sig_all_hash` commits the chain's genesis hash, every input's outpoint, every
output, the lock time, this program's root and the coin's state, so a signature
moves one coin, on one chain, in one transaction, and cannot be replayed on the
emitter it leaves behind. The tag keeps these digests apart from anything else
the committee key signs, the kind byte keeps an EMIT from passing as a rotation,
and the explicit fields give `(e, D_lmr,e, A_e, merkle_root_e)` as the
whitepaper's section 8.1 states them. Sign once the transaction, sponsor
included, is final.

The witness values are ASSET, H_GENESIS, CLIFF_BLOCKS, R_TOTAL, EPOCH_NEXT,
CUM_RELEASED, REMAINING_RESERVE and COMMITTEE_EPOCH_KEY for the coin's own
state, then IS_ROTATE_KEY, NEW_KEY, DEPTH, MERKLE_ROOT, EPOCH_AWARD (`A_e`) and
SIG. Each path reads only its own fields. Give the others any value.

## An example

R_TOTAL of 100,000,000 SEQ in atoms of 10^-8 (`10,000,000,000,000,000`),
H_GENESIS 100, CLIFF_BLOCKS 43,200, and the generator's x as K_0. E_1 is
5,555,555,555,555 atoms, E_1800 5,555,555,555,556, and E_max 346,832. Epoch 1's
CLAIM_START is 44,740 and its STAGE2_END 563,140. The committee releases all of
E_1 to one maker at position 5 of a tree of depth 16.

| | |
| --- | --- |
| ASSET | `aeb1aa8cd986a4851e0273cc7ad5886c1e8a410ad4e3d42bbab252ebb5ab1d31` |
| COMMITTEE_EPOCH_KEY | `79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798` |
| Genesis STATE | `76bf1a109685a0883ba4ba6aef79c89972daae791f60519afab7e8d4785b827d` |
| Genesis emitter script | `5120a0c1d14c7531b9aa2e0ef0ef1517a5ccb6eb1487ccaba91d45b89f73589e01c6` |
| Leaf, the same key as maker | `6060e7bc265d99fcb3ee9a0de15b07b8a44eb446af49cf4e75d9719283534ba0` |
| MERKLE_ROOT | `9247211cf8fc88cd5354322f51ad570de19040be862deb2037e0fcfb4015ddee` |
| Vault STATE | `35b5c0e1abfafd4546ab36432b2755cadf0aa7ed011c0802f265f7ba335f01e8` |
| Vault script, output 0 | `51202a471a109bc488fba70927ee4b5e045c86bb1f7e0fb9bcb1d6501d0bd36d0382` |
| Next STATE | `023b1f42f55a42e82adea70ad339a124588a8c8ab2912fd6444854eec9f7f07d` |
| Next emitter script, output 1 | `5120ede236b606e35ac34cf7fda27b9b84438c4822bbd1a018787b20ef86e85dfc3c` |

## Programs and weights

`fills.json` holds all 14 pruned programs. A spend's program follows from three
things, which its name gives, and from nothing else:

- `skip`, `emit` and `exhaust` are the three rows of EMIT, `rotate_key` the
  rotation.
- `_late` is for an EMIT past epoch 1,800. A rotation has no `_late`.
- `_sponsored` is for two inputs and, in an `exhaust`, a fee output. The others
  are for one input and, in an `exhaust`, one output.

| Program | Program bytes | Witness bytes | Stack bytes | Cost, WU |
| --- | ---: | ---: | ---: | ---: |
| `skip` | 2,045 | 206 | 2,355 | 810 |
| `skip_sponsored` | 2,071 | 206 | 2,381 | 825 |
| `emit` | 2,425 | 206 | 2,735 | 1,199 |
| `emit_sponsored` | 2,452 | 206 | 2,762 | 1,213 |
| `exhaust` | 2,308 | 206 | 2,618 | 956 |
| `exhaust_sponsored` | 2,346 | 206 | 2,656 | 974 |
| `skip_late` | 2,048 | 206 | 2,358 | 810 |
| `skip_late_sponsored` | 2,075 | 206 | 2,385 | 825 |
| `emit_late` | 2,429 | 206 | 2,739 | 1,198 |
| `emit_late_sponsored` | 2,456 | 206 | 2,766 | 1,213 |
| `exhaust_late` | 2,312 | 206 | 2,622 | 955 |
| `exhaust_late_sponsored` | 2,350 | 206 | 2,660 | 974 |
| `rotate_key` | 1,427 | 197 | 1,728 | 597 |
| `rotate_key_sponsored` | 1,454 | 197 | 1,755 | 611 |

Witness is the satisfied Simplicity witness. Stack is the input's serialized
witness stack (witness, program, root, control block), and each of its bytes
weighs one unit. The cost is the bound a node charges for the program. Every
spend's cost is far below the `4 x stack + 50` its stack buys, so none needs an
annex, which the program would refuse.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_lmr_emitter/seqdex_lmr_emitter.simf
cargo run --bin seqc -- descriptor check templates/seqdex_lmr_emitter
cargo test --test seqdex_lmr_emitter
```

`UPDATE_LMR_EMITTER_FILLS=1` with the last command rewrites `fills.json`. The
tests run the program on the Bit Machine.

The anchored regtest [`x11`](../harness/tests/x11_seqdex_paylock_btc_lmr.py)
rotates the committee key and releases the full epoch 1 cap into the vault.
It does not skip an epoch, exhaust the reserve or run a late emission.
