# LMR claims and vesting, version 1

A maker claims a Merkle allocation from `seqdex/lmr-vault` into a
`seqdex/lmr-vest` coin. The vault computes the vest script from the maker,
amount and schedule, using the vest program's pinned CMR. There is no admin,
recovery, root replacement or early staking spend. The staking lock blocks
all transfers until it expires. Linear accrual starts at the claim's start
height and continues during that lock.

## Address and transaction conventions

Both outputs use
`P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(data)))`.
NUMS is the internal key in each descriptor. The program checks that key
and the single sibling. H_TapData is the tagged hash with tag `TapData`.
The script hash is SHA256 of the entire scriptPubKey, including `5120`.

Each transaction spends the covenant at input 0 and may include one fee
sponsor at input 1. This fixes ownership of the payout and rollover outputs.
Every input must be free of annex, peg-in, issuance and reissuance.
Input 0 must have a non-final sequence, for example `0xfffffffe`.
The raw nLockTime must be below 500,000,000. The programs use the enabled
transaction lock height H. A transaction with H equal to the current tip
height can first confirm in the next block. Both paths require the maker's
BIP340 signature over `sig_all_hash()`.

All numbers below are unsigned, fixed-width and big-endian. Amounts count
atoms. Asset IDs are 32 bytes in internal order (reverse the RPC hex).
Keys are 32-byte x-only public keys. Hashes are raw 32-byte digests.
Concatenation adds no lengths or padding.

## Vault state and proof

The descriptor's single 32-byte slot STATE is SHA256 of the following
concatenation. Its value is the data passed to H_TapData.

| Field | Bytes | Meaning |
| --- | ---: | --- |
| ASSET | 32 | Explicit allocation asset |
| TOTAL_ALLOCATION | 8 | Upper bound on the vault balance |
| CLIFF_HEIGHT | 4 | Earliest claim lock height |
| STAGE1_END | 4 | Committed stage-one boundary, at or after the cliff |
| STAGE2_BLOCKS | 4 | Positive vest duration |
| STAKING_LOCK_BLOCKS | 4 | Transfer lock duration, at most the vest duration |
| CONFIG_DIGEST | 32 | Digest identifying the allocation configuration |
| EPOCH_ID | 8 | Allocation epoch |
| MERKLE_ROOT | 32 | Current root |

For example, the baseline commits 100,000,000 SEQ at 100,000,000 atoms
per SEQ, cliff 1,000,000, stage-one end 60,000,000, vest duration 12,000,000
and lock duration 6,000,000. None of these values changes either program.
Stage one identifies the allocation schedule. It does not expire unpaid
claims. The allocator must fund the intended balance once, publish the
state preimage and tree, and verify unique entitlements and their sum.
Replay protection applies to a position along one vault lineage. Duplicate
entries or separately funded copies create separate entitlements.

H and CLAIM_START must each be at least CLIFF_HEIGHT. CLAIM_START is an
allocation field, independent of the block that mines the claim. Derive
STAGE2_END and STAKE_LOCK_END by adding the corresponding durations to
CLAIM_START with checked 32-bit addition. All absolute heights are below
500,000,000. Derive VEST_SCRIPT_HASH from the vest terms below.

```text
payload = ASCII("LMR1") || CONFIG_DIGEST || EPOCH_ID || MAKER_PUBKEY
          || CLAIM_AMOUNT:u64 || CLAIM_START:u32 || STAGE2_END:u32
          || STAKE_LOCK_END:u32 || VEST_SCRIPT_HASH
leaf    = SHA256(0x00 || SHA256(payload))
node    = SHA256(0x01 || left || right)
spent   = 32 zero bytes
```

PROOF contains 16 pairs of sibling hash and sibling-is-left bit, bottom
first. Level zero uses the low bit of the index. The same proof folds the
claim leaf and the spent marker. The first root must equal MERKLE_ROOT
and the second must differ. Update the proof for every subsequent claim.

The explicit input balance must be positive and at most TOTAL_ALLOCATION.
Output 0 pays the positive claim amount, bounded by that balance, to the
derived vest script. Output 1 returns any remainder to the vault with only
MERKLE_ROOT changed. At exact drain the only permitted additional output is
a fee at index 1. Use an exact fee coin for that spend. All required
payouts and rollovers are explicit in ASSET and have no nonce.

## Vest terms and releases

Here the data is the direct concatenation of the descriptor parameters.

```text
ASSET || MAKER_PUBKEY || TOTAL_CLAIM:u64 || START_HEIGHT:u32
      || STAGE2_END:u32 || STAKING_LOCK_END:u32
```

TOTAL_CLAIM equals CLAIM_AMOUNT, START_HEIGHT equals CLAIM_START and
STAKING_LOCK_END equals STAKE_LOCK_END. The end must exceed the start.
The lock end must lie within that interval, inclusive.

At or after STAGE2_END the maker may sign any destination. From the lock
end until maturity, output 0 pays a positive amount chosen by the maker and
output 1 preserves the remaining balance at exactly the input script.
For balance B, release R, total T, elapsed E and duration D, the check is

```text
(T - (B - R)) * D <= T * E
```

Both products are 128 bits. Since D is positive and amounts are integral,
this enforces R at most floor(T × E / D) minus the already released T − B.
Repeated partial withdrawals never restart accrual.

## Reproduction

Seal the vest descriptor first. Copy its Simplicity CMR into `vest_script`
before sealing the vault. For each directory run `seqc descriptor seal`,
`seqc descriptor vectors` and `seqc descriptor check` with that directory
as the argument. Address vectors cover both branch orders and key parities.

Run `python3 harness/run.py x7 --node-repo /path/to/Sequentia` for the
regtest. Set `UPDATE_LMR_FILLS=1` to regenerate the pruned program examples.
The vault examples use leaf indices 0, 1 and 2. Pruning can depend on proof
directions and input layout. Use the compiler for other paths.
The default schedule is evaluated on a funded test coin at its future cliff
and refused by the node as non-final. The short schedule runs through
confirmation, two partial releases and maturity.
