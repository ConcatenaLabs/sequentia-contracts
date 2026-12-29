# Staker fee drip

`templates/seqdex_fee_drip` (`seqdex/fee-drip` version 1) is a keyless reserve
that smooths protocol fees in any explicit Sequentia asset into block-by-block
Elements fee outputs for stakers. Every explicit asset shares one deterministic
Taproot `ScriptPubKey`, with no admin, pause, upgrade or withdrawal key.

## The output

```text
P2TR(NUMS, TapLeaf_0xbe(CMR))
```

The internal key is BIP341's NUMS point, and the tree is a single Simplicity
leaf with no data leaf and no sibling script (`jet::tappath(0)` is `None`).

| Field | Value |
|---|---|
| Template | `seqdex/fee-drip` version 1 |
| Template hash | `612b7108bf638aa558ab895f430297c85d782be8b33dc09eeee1167b7cf2c7c4` |
| Commitment root (`CMR`) | `2bf03ecf941c34189d816e8f1b3869834e7b0b8bd2bfc401854809efb7c49c45` |
| Internal key (`NUMS`) | `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0` |
| Tapleaf / Merkle root | `9f88f4537e3846d804f551fbc3eaa430389700c46084d4f7bc98db062b4bdd55` |
| Tweaked output key | `9d2823db10dc3773a010bcde61857bfd10c657714d6614c4070aafd9759f4659` (parity `0`) |
| `ScriptPubKey` | `51209d2823db10dc3773a010bcde61857bfd10c657714d6614c4070aafd9759f4659` |
| Control block | `be50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0` |
| `sequentia-testnet` address | `tb1pn55z8kcsmsmh8gqshn0xrptml5gvv4m3f4npf3q8p2hajavlgevsnl8qfl` |
| `elementsregtest` address | `ert1pn55z8kcsmsmh8gqshn0xrptml5gvv4m3f4npf3q8p2hajavlgevs049c4p` |

## Spending rules

A spend aggregates $m$ inputs ($1 \le m \le 16$, `MAX_INPUTS = 16`), where
**every** input of the transaction must:

1. spend this exact `ScriptPubKey` (`input_script_hash(i) == current_script_hash()`),
   with `tappath(0) == None` and `internal_key() == NUMS`;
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
$\text{max\_drip} = \lceil S / 1440 \rceil = \lfloor S / 1440 \rfloor + [S \bmod 1440 \ne 0]$
(computed via `div_mod_64(S, 1440)` and `full_increment_64(some_64(r), q)` so no
64-bit input overflows):

- **Normal drip (`num_outputs == 2`, $\text{min\_seq} \ge 1$):**
  - **Output `0` (remainder):** explicit asset $A$, null nonce, identical
    `StakerFeeDrip` `ScriptPubKey`, explicit value $V_0 \ge 1$.
  - **Output `1` (fee):** explicit asset $A$, null nonce, explicit Elements fee
    output (`output_is_fee(1) == true`, empty `scriptPubKey`), explicit value
    $V_1$ satisfying $1 \le V_1 \le \lceil S / 1440 \rceil$ and $V_0 + V_1 = S$.
- **Dust sweep (`num_outputs == 1`, allowed only when $1 \le S \le 1440$ and
  $S \le \text{min\_seq}$):**
  - **Output `0` (fee):** explicit asset $A$, null nonce, explicit Elements fee
    output (`output_is_fee(0) == true`, empty `scriptPubKey`), explicit value
    $V_0 = S$. Requiring $\text{min\_seq} \ge S$ ensures every coin in a dust
    sweep has waited at least $S$ blocks ($\le 1$ atom per block for each
    spending transaction, matching the $1 / 1440$ rate at $S = 1440$; see
    [below](#the-rate-bound-is-per-spending-transaction) for split coins),
    while any aggregated pot $S \ge 1441$ consolidates immediately
    after $1$ block via the 2-output `drip` path.

Any other output count, asset mismatch, non-fee destination, over-drip, short
dust-sweep sequence, or foreign input is refused.

### The rate bound is per spending transaction

A program sees only the transaction that spends it, so both bounds hold **per
spending transaction**, not per block or per asset:

- a sweep releases at most $1$ atom per block of waiting, but $N$ separate
  $1$-atom coins can each be swept by its own transaction after $1$ block, all
  $N$ in the same block;
- a drip releases at most $\lceil S / 1440 \rceil$ of the coins **it** spends, so
  coins spent apart each round up on their own: $N$ coins of $v$ atoms release up
  to $N \lceil v / 1440 \rceil$ in one block, against $\lceil N v / 1440 \rceil$ for
  one coin of $N v$ atoms.

The faster release still pays only the explicit fee output, never a third
party. Covenants and wallets that deposit here should aggregate fees into larger
coins where possible, rather than paying many dust-sized ones: the rounding is at
most $1$ atom per coin, and a coin of $1441$ atoms or more cannot be swept at all
on its own.

## Building a spend with no compiler

The program declares no witness value (`witness: []`), `ceil(S / 1440)` and
`min_16` take no branch on the values, and the input scan steps through fixed
pairs `0..17` (past `MAX_INPUTS = 16`) so both arms of `check_input` execute for
every valid $1 \le m \le 16$. Every valid spend across all $136 + 136 = 272$
`(m, k)` pairs therefore prunes to one of two constant programs in
`templates/seqdex_fee_drip/fills.json`, with an empty witness item:

| Path | Outputs | Pruned program | Witness | Stack size | Static cost bound | Witness budget |
|---|---|---|---|---|---|---|
| `drip` | 2 | 1,641 B | 0 B | 1,713 B | 3,186 WU (`3,185,980` mWU) | 6,902 WU |
| `sweep` | 1 ($S \le 1440$, $\text{min\_seq} \ge S$) | 1,458 B | 0 B | 1,530 B | 3,140 WU (`3,139,260` mWU) | 6,170 WU |

Each path's witness stack `[b"", program, cmr, control_block]` earns roughly
twice its static cost bound under Sequentia's `4 * stack_bytes + 50` budget
rule, so no spend ever requires an annex. `sequentia_contracts::fee_drip`
provides `script_pubkey`, `address`, `max_drip`, `plan_spend`,
`build_drip_transaction`, `attach_witnesses` and `verify_drip_transaction`.
