# LMR vesting, version 2

`seqdex/lmr-vest` version 2 (`templates/seqdex_lmr_vest_2`) holds one maker's
LMR grant. The maker either releases it linearly after a transfer lock, or
once, while the grant is intact, splits all of it into seven Sequentia Core
staking outputs. A staking output carries weight from the block that confirms
it and cannot be spent before its tranche would have vested.

Version 1 (`templates/seqdex_lmr_vest`, [`docs/seqdex-lmr-vault.md`](seqdex-lmr-vault.md))
is unchanged, and `seqdex/lmr-vault` version 1 keeps paying into it. A vault
that pays into version 2 must pin version 2's root.

| | |
| --- | --- |
| Root (CMR) | `4449e239c915fbd0afa2bbe33204404986bc37ec251a015fbd299e9b2fc47953` |
| Source SHA256 | `2e4e903bcefd2f1a4d911e612e5ad4b7b2179f4f7767e032a0627944035b3f02` |
| Template hash | `07defda1f9a9cda38b5d80ddeee5dd3d853f1f65ff059df36c8f15401b89dbd3` |
| Committed program, without witness | 2,264 bytes |
| Cost bound, every branch kept | 1,578 WU |

## Address and terms

The output is `P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(terms)))`.
NUMS is the internal key in the descriptor, so there is no key path. The terms
are 84 bytes, concatenated with no lengths or padding, numbers unsigned and
big-endian. They are laid out as version 1's and hashed by the same helper,
`lmr_terms` in `helpers/lmr.simf`.

| Field | Bytes | Rule |
| --- | ---: | --- |
| ASSET | 32 | The asset id in internal byte order |
| MAKER_PUBKEY | 32 | The maker's x-only key |
| TOTAL_GRANT | 8 | At least 1 atom |
| CLAIM_START | 4 | The height linear accrual starts from |
| STAGE2_END | 4 | Exactly CLAIM_START + 518,400, below 500,000,000 |
| STAKING_LOCK_END | 4 | Exactly CLAIM_START + 259,200 |

The program refuses a coin whose terms break a rule on both paths, so such a
coin can never be spent. Check the terms before paying into the script.
CLAIM_START can be at most 499,481,599.

## Rules of both paths

- The coin is input 0. One more input may sponsor the fee, and no others.
- No input has an annex, a peg-in, an issuance or a reissuance.
- The terms are the only other leaf of the tree.
- The coin holds `B` explicit atoms of ASSET, `1 <= B <= TOTAL_GRANT`.
- MAKER_PUBKEY signs `sig_all_hash()` with BIP340.

Three witness values belong to the spender: IS_STAKE_SPLIT selects the path,
RELEASE_AMOUNT is read by `RELEASE` and PARITY_ODD by `STAKE_SPLIT`.

## RELEASE

IS_STAKE_SPLIT is false and RELEASE_AMOUNT is `R`, `1 <= R <= B`. Input 0 has a
non-final sequence, and the lock time `H` is a height with
`STAKING_LOCK_END <= H < 500,000,000`. With `T` the grant, `D = 518,400` and
`E = min(D, H - CLAIM_START)`:

```text
(T - (B - R)) * D <= T * E
```

Both products keep 128 bits. The left side counts everything released so far,
so repeated releases never restart accrual.

- `R < B`: output 0 holds exactly `B - R` explicit atoms of ASSET, with no
  nonce, at the coin's own script. Version 1 keeps the remainder at output 1.
- `R = B`: no output is checked. The inequality becomes `T * D <= T * E`, which
  holds only from STAGE2_END.

Every other output is the maker's choice, under the maker's signature.

## STAKE_SPLIT

IS_STAKE_SPLIT is true. The coin is intact, `B = TOTAL_GRANT`, and the grant is
at least 12,000 atoms. The program reads neither the lock time nor a sequence:
the outputs carry the locks. With `q = floor(T / 12)`:

| Output | Amount | Spendable from height |
| ---: | --- | --- |
| 0 | `floor(T / 2)` | STAKING_LOCK_END + 1 |
| 1 to 5 | `q` each | STAKING_LOCK_END + 43,200 i + 1, for output i |
| 6 | `T - floor(T / 2) - 5q` | STAGE2_END + 1 |

Each tranche also waits 1,296,384 seconds of median time past after the split
confirms, by the staking script's relative lock below.

Each amount is at least 1,000 atoms and they sum to `T`. At no height do the
unlocked tranches exceed what `RELEASE` would allow. Every tranche is explicit,
in ASSET, with no nonce. Outputs from 7 on are free, for the sponsor's change
and the fee.

The transaction's fee cannot come out of the grant, because the seven outputs
hold all of it. It needs the sponsor input.

### The staking script

Output `i` pays the bare script that Sequentia Core builds with
`BuildStakeScript(key, 0x004009e4, {}, {}, t)` (`src/pos.cpp`), where `t` is the
last height at which the tranche is still locked:

```text
03 e40940        push 0x004009e4
b2 75            OP_CHECKSEQUENCEVERIFY OP_DROP
03 b0b1b2        push t, when t <= 0x7fffff
04 b0b1b2b3      push t, when t >= 0x800000
b1 75            OP_CHECKLOCKTIMEVERIFY OP_DROP
21 02|03 <x>     push the 33-byte staking key
ac               OP_CHECKSIG
```

`0x004009e4` is the BIP68 time flag with 2,532 units of 512 seconds, 1,296,384
seconds. Both numbers are minimal script numbers, low byte first. Every `t` is
at least 259,200, so it never takes fewer than three bytes, and below
500,000,000, so its fourth byte is at most `0x1d` and no sign byte follows. The
script is 47 or 48 bytes. The program compares the SHA256 of the whole script
with the output's.

For example, the key `02 79be...1798` at `t = 0x800000` gives:

```text
03e40940b2750400008000b175210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac
```

`crates/sequentia-contracts/tests/seqdex_lmr_vest_2.rs` holds these bytes for
both parities at 259,200, `0x7fffff`, `0x800000`, `0xffffff`, `0x1000000` and
499,999,999. They were printed by the text of `BuildStakeScript` at Sequentia
commit `c33191bcdc88`, compiled against that tree's `src/script/script.h`.

### The staking key

The staking key is `02` or `03`, as PARITY_ODD says, before MAKER_PUBKEY's 32
bytes. Core credits a stake only to a valid point. `jet::decompress` refuses an
x that is on no point. It reduces an x above the field prime, which
`jet::bip_0340_verify` refuses. Together they accept exactly the keys Core
parses. Both parities are valid for such an x: the maker's secret key signs for
one and its negation for the other, so a wallet chooses the parity of the key
it will sign the stake's spend with.

## Programs and weights

`fills.json` holds the pruned program of each path. A program depends on the
path alone, and not on the amounts, the heights within a row, the key or its
parity. Names ending in `_sponsored` are for two inputs, the others for one.
The `stake_split` programs differ by the encoding of the seven heights: all
three bytes, all four bytes, or some of each.

| Program | Program bytes | Witness bytes | Stack bytes | Cost, WU |
| --- | ---: | ---: | ---: | ---: |
| `release_partial` | 1,371 | 157 | 1,632 | 316 |
| `release_partial_sponsored` | 1,366 | 157 | 1,627 | 330 |
| `release_full` | 1,174 | 157 | 1,435 | 279 |
| `release_full_sponsored` | 1,201 | 157 | 1,462 | 293 |
| `stake_split_3_byte` | 1,846 | 149 | 2,099 | 1,555 |
| `stake_split_3_byte_sponsored` | 1,869 | 149 | 2,122 | 1,569 |
| `stake_split_4_byte` | 1,857 | 149 | 2,110 | 1,563 |
| `stake_split_4_byte_sponsored` | 1,880 | 149 | 2,133 | 1,578 |
| `stake_split_mixed` | 1,846 | 149 | 2,099 | 1,563 |
| `stake_split_mixed_sponsored` | 1,869 | 149 | 2,122 | 1,578 |

Witness is the satisfied Simplicity witness. Stack is the input's serialized
witness stack (witness, program, root, control block), and each of its bytes
weighs one unit. Every spend's cost is below the `4 x stack + 50` its stack
buys, so none needs an annex, which the program would refuse.

## Reproduction

```sh
cargo run --bin seqc -- lint templates/seqdex_lmr_vest_2/seqdex_lmr_vest_2.simf
cargo run --bin seqc -- descriptor check templates/seqdex_lmr_vest_2
cargo test --test seqdex_lmr_vest_2
```

`UPDATE_LMR_VEST_2_FILLS=1` with the last command rewrites `fills.json`. The
tests run the program on the Bit Machine.

The anchored regtest [`x11`](../harness/tests/x11_seqdex_paylock_btc_lmr.py)
splits the first grant into seven staking outputs with nonstandard relay
enabled. It does not run linear release.
