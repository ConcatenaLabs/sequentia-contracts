# Staker fee drip

`templates/seqdex_fee_drip` (`seqdex/fee-drip` version 1) is a keyless reserve
that smooths protocol fees in any explicit Sequentia asset into block-by-block
Elements fee outputs for stakers. For each denominator, all assets share one deterministic
Taproot `ScriptPubKey`, with no admin, pause, upgrade or withdrawal key.

## The output

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(DRIP_DENOM)))
```

The internal key is BIP341's NUMS point. The data leaf contains a single
big-endian `u64`, `DRIP_DENOM` ($D$), in the range 1 through 65,535.
Every input repeats the eight bytes in its witness. The program checks the
data hash against `jet::tappath(0)` and requires `jet::tappath(1)` to be absent.
Changing $D$ changes the address and control block while preserving the CMR
and pruned programs. The vectors cover 1,440, 720 and both bounds. The table uses the
default 1,440 (`00000000000005a0`).

| Field | Value |
|---|---|
| Template | `seqdex/fee-drip` version 1 |
| Template hash | `59f3d06fddc6e9cb28d5b276ec0e5f0dd8da073e1c2d2c8e84246badf49e2340` |
| Commitment root (`CMR`) | `1a176032f6cc58f8f1f99e6ff39f817d5b02599588c02fd9fb9520d2c20f5010` |
| Internal key (`NUMS`) | `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0` |
| Merkle root | `e6964ea1599be91e364ccaf051ac14e8d0516ceb2c5301a0257abb625eeafdd6` |
| Tweaked output key | `583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c` (parity `1`) |
| `ScriptPubKey` | `5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c` |
| Control block | `bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0ecfec3a4024910953b0874c99dad2061a30b1dd1cf5393ad92815dd4ec989668` |
| `sequentia-testnet` address | `tb1ptq7r53hn98jnlywzt6qgq2eutf4xw4zensjw22apexys88yu33xqc7ashq` |
| `elementsregtest` address | `ert1ptq7r53hn98jnlywzt6qgq2eutf4xw4zensjw22apexys88yu33xqy5lgt7` |

## Spending rules

A spend aggregates $m$ inputs ($1 \le m \le 16$, `MAX_INPUTS = 16`), where
**every** input of the transaction must:

1. spend this exact `ScriptPubKey` (`input_script_hash(i) == current_script_hash()`),
   with the committed denominator and `internal_key() == NUMS`;
2. hold the same explicit asset $A$ with an explicit amount (`Left(blinded)`
   refused), summing across all $m$ inputs without 64-bit overflow to $S \ge 1$;
3. carry an active BIP68 relative height lock of $d_i \ge 1$ block
   (`version() >= 2` and `parse_sequence(input_sequence(i)) == Some(Left(d_i))`
   with $d_i \ge 1$), tracked across all $m$ inputs as
   $\text{min\_seq} = \min_{0 \le i < m} d_i$, so a fee coin created in block
   $H$ cannot be spent until block $H + 1$, and a rolled remainder created in
   block $H + 1$ cannot be spent again until block $H + 2$;
4. carry no annex (`current_annex_hash()` and `input_annex_hash(i)` are `None`),
   no peg-in (`input_pegin(i)` is `None`), and no asset issuance or reissuance
   (`issuance(i)` is `None`).

With $S$ the total input amount in asset $A$, $\text{min\_seq}$ the minimum
BIP68 block distance across the $m$ inputs, and
$\text{max\_drip} = \lceil S / D \rceil = \lfloor S / D \rfloor + [S \bmod D \ne 0]$
(computed via `div_mod_64(S, D)` and `full_increment_64(some_64(r), q)` so no
64-bit input overflows):

- **Normal drip (`num_outputs == 2`, $\text{min\_seq} \ge 1$):**
  - **Output `0` (remainder):** explicit asset $A$, null nonce, identical
    `StakerFeeDrip` `ScriptPubKey`, explicit value $V_0 \ge 1$.
  - **Output `1` (fee):** explicit asset $A$, null nonce, explicit Elements fee
    output (`output_is_fee(1) == true`, empty `scriptPubKey`), explicit value
    $V_1$ satisfying $1 \le V_1 \le \lceil S / D \rceil$ and $V_0 + V_1 = S$.
- **Dust sweep (`num_outputs == 1`, allowed only when $1 \le S \le D$ and
  $S \le \text{min\_seq}$):**
  - **Output `0` (fee):** explicit asset $A$, null nonce, explicit Elements fee
    output (`output_is_fee(0) == true`, empty `scriptPubKey`), explicit value
    $V_0 = S$. Requiring $\text{min\_seq} \ge S$ ensures every coin in a dust
    sweep has waited at least $S$ blocks ($\le 1$ atom per block for each
    spending transaction, matching the $1 / D$ rate at $S = D$; see
    [below](#the-rate-bound-is-per-spending-transaction) for split coins),
    while any aggregated pot $S \ge D + 1$ consolidates immediately
    after $1$ block via the 2-output `drip` path.

Any other output count, asset mismatch, non-fee destination, over-drip, short
dust-sweep sequence, or foreign input is refused.

### The rate bound is per spending transaction

A program sees only the transaction that spends it, so both bounds hold **per
spending transaction**, not per block or per asset:

- a sweep releases at most $1$ atom per block of waiting, but $N$ separate
  $1$-atom coins can each be swept by its own transaction after $1$ block, all
  $N$ in the same block;
- a drip releases at most $\lceil S / D \rceil$ of the coins **it** spends, so
  coins spent apart each round up on their own: $N$ coins of $v$ atoms release up
  to $N \lceil v / D \rceil$ in one block, against $\lceil N v / D \rceil$ for
  one coin of $N v$ atoms.

The faster release still pays only the explicit fee output, never a third
party. Covenants and wallets that deposit here should aggregate fees into larger
coins where possible, rather than paying many dust-sized ones: the rounding is at
most $1$ atom per coin, and a coin of $D + 1$ atoms or more cannot be swept at all
on its own.

## Building a spend with no compiler

The quotient and remainder calculation and `min_16` take no branch on their
values. The fixed input scan covers indices 0 through 17, so both arms of
`check_input` execute for every valid input count. All 272 combinations of
path, input count and index use the two programs in
`templates/seqdex_fee_drip/fills.json`. Its `witness_hex` shows the default
denominator. Replace it with the chosen eight bytes on **every** input.

| Path | Outputs | Pruned program | Witness | Stack size | Static cost bound | Witness budget |
|---|---|---|---|---|---|---|
| `drip` | 2 | 1,736 B | 8 B | 1,848 B | 3,218 WU (3,217,018 mWU) | 7,442 WU |
| `sweep` | 1 | 1,554 B | 8 B | 1,666 B | 3,170 WU (3,169,286 mWU) | 6,714 WU |

The stack is `[DRIP_DENOM, program, cmr, control_block]`. The control block
contains the leaf version and parity byte, NUMS and the data leaf hash. Each path fits
the `4 * stack_bytes + 50` budget without an annex. For $D = 1$ a drip
still leaves at least one atom. Only a balance of one atom can sweep.

In `sequentia_contracts::fee_drip`, use `derive_output_for(D)` to derive a
collector and `plan_spend_for`, `build_drip_transaction_for` and
`verify_drip_transaction_for` with that same denominator. The functions
without the `_for` suffix use 1,440.
