# Fee credit minter

`templates/seqdex_fee_credit_minter` (`seqdex/fee-credit-minter` version 1) is a
keyless covenant that holds the sole reissuance token of a fee credit asset.
Anyone mints the credit by paying the fees it stands for, in full and in the
same transaction, to the staker fee drip ([`seqdex-fee-drip.md`](seqdex-fee-drip.md)).
The credit leaves the mint in confidential outputs, which a maker later burns
inside confidential swaps without publishing what each swap was worth.

There is one minter for each quote asset. It has no admin, no pause and no path
that takes the token out.

## The output

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(params)))
```

The data leaf holds 120 bytes, each field as the program reads it (asset ids in
internal byte order, integers big-endian):

| Field | Bytes | Meaning |
|---|---:|---|
| `ASSET` | 32 | The quote asset $A$ the fees are paid in |
| `CREDIT_ASSET` | 32 | The credit the token reissues, $FC_A$ |
| `TOKEN` | 32 | Its reissuance token, held explicitly |
| `FEE_BPS` | 8 | The commission $b$ in basis points, 1 to 9,999 |
| `DRIP_DENOM` | 8 | The denominator of the fee drip that is paid, 1 to 65,535 (default 1,440) |
| `BASE_LOT` | 8 | The smallest lot $B_0$, above `DRIP_DENOM` (default 2,048) |

The coin holds one atom of `TOKEN`. It carries no state, so each mint puts the
atom back at the same script. The program computes the drip's script from
`DRIP_DENOM` and the root of the drip's own program, so a minter cannot name
another destination.

| Field | Value |
|---|---|
| Template | `seqdex/fee-credit-minter` version 1 |
| Commitment root (`CMR`) | `94ad5841b31fcedc68ccdfd1e1e67b1a04b0d4480bb2aa8e7feddec9b3afd984` |
| Template hash | `2240ffdac549645d4aa7c8e9b2f2f658bfad2009eec774a57a74060cfa7b0a05` |

## Genesis

One transaction makes an instance. Its input 0 carries a new issuance of no
credit and one atom of the token, both explicit, and its output 0 pays that atom
to the covenant. The ids of both assets follow from the outpoint that input
spends and from the contract hash, and not from any output, so the covenant's
address is known before the transaction is made. Naming the two ids in the data
leaf therefore binds the instance to its genesis.

The program cannot look back at that transaction. Whoever pins an instance
checks once that it issued exactly one atom of the token and that the atom went
to the covenant, and that `ASSET` is not supervised: consensus refuses
confidential outputs in a transaction that touches a supervised asset, so such
an instance could never mint.

## A mint

With $B$ the lot and $K$ the number of shards:

| Position | Contents |
|---|---|
| input 0 | The minter's coin, with no annex, reissuing explicitly $M = \lfloor 10{,}000 B / b \rfloor$ of `CREDIT_ASSET`; the blinding nonce is the number 1, which is how the node marks a reissuance from an explicit token |
| inputs 1 to 15 | Funding: explicit asset and amount, no issuance, never `CREDIT_ASSET` |
| output 0 | One atom of `TOKEN` to the same script, explicit, no nonce |
| output 1 | $B$ of `ASSET` to the fee drip, explicit, no nonce |
| outputs 2 to $K + 1$ | $2 \le K \le 16$ shards, asset and amount both confidential, each to a P2WPKH, P2WSH or P2TR script |
| outputs from $K + 2$ | 1 to 15 outputs, explicit, never `CREDIT_ASSET`: the change and exactly one fee output |

The lot is $B_0$ times a power of two, so lots come in few sizes and one says
little about who made it. It satisfies

$$B \le \left\lfloor \frac{(\texttt{MAX\_MONEY} - 10^{12}) \cdot b}{10{,}000} \right\rfloor, \qquad \texttt{MAX\_MONEY} = 4 \cdot 10^{16},$$

so $M \le \texttt{MAX\_MONEY} - 10^{12}$. Products are kept at 128 bits. A lot is
above `DRIP_DENOM`, so the drip it joins cannot sweep it in one output.

Every explicit input from 1 on, and every explicit output from 1 on, is in
`ASSET` or in one other asset, which the spender names in the witness as
`FEE_ASSET`. In each of the two the inputs' total equals the outputs' total. When
the fee is paid in `ASSET`, `FEE_ASSET` is `ASSET` too.

## Why the shards hold exactly M

The program reads commitments and cannot open them. What it checks is enough
for consensus to settle the rest:

1. Consensus balances every asset over the transaction. The one atom of `TOKEN`
   goes from input 0 to output 0, and the explicit funding equals the explicit
   outputs in each asset. What is left is the reissuance of $M$ on one side and
   the shards on the other.
2. So the shards sum to $M$ of `CREDIT_ASSET` and to zero of anything else.
3. A range proof may commit to zero only for a provably unspendable script. No
   shard has one, so each holds at least one atom, and a shard of another asset
   would need that asset's total to be above zero.

Every shard is therefore of `CREDIT_ASSET`, and together they hold $M$.

The third step is why a shard names its script in the witness. Consensus calls
any script that starts with `OP_RETURN` unspendable, but `jet::output_null_datum`
reports only those whose remaining bytes are pushes. The program instead accepts
the three standard witness programs and nothing else.

## What it does not do

- **It does not check proofs.** Range and surjection proofs are consensus's.
- **It does not enforce the burn.** That a confidential swap burns the credit it
  owes is checked by the two wallets making the swap.
- **It does not order mints.** There is one coin, so mints in one asset form a
  chain, and two mints made at once from the same coin conflict.
- **It does not hide the mint.** $B$, $M$ and $K$ are public. Only the division of
  $M$ over the shards, and what the shards later do, is not.

## Building a spend with no compiler

No branch depends on an amount, an asset or a shard's script type, and the loops
over the inputs, the slots and the last outputs each run at least one step past
the largest count. Every mint therefore prunes to the one program in
`templates/seqdex_fee_credit_minter/fills.json`.

The witness is the six fields of the data leaf, `FEE_ASSET`, and `SHARDS`, 17 slots
in the order of the shards they name. An empty slot is a 0 bit. A named one is a
1 bit, the script's first two bytes and 32 bytes of program. A P2WPKH program's
20 bytes come first and the other 12 are zero. Zeros fill the last byte. At most 16
slots may be named, and empty ones may stand anywhere. Blind the outputs before
writing the witness, and sign the funding inputs last.

| Shards | Pruned program | Witness | Stack size | Static cost bound | Witness budget |
|---:|---:|---:|---:|---:|---:|
| 2 | 2,883 B | 223 B | 3,210 B | 7,017 WU | 12,890 WU |
| 16 | 2,883 B | 699 B | 3,688 B | 7,017 WU | 14,802 WU |

The budget covers the cost with no annex, which the program refuses. The descriptor's unpruned `max_cost_wu` is 7,021 WU (4 WU above the pruned 7,017 WU bound).

## Reproduction

`seqc descriptor seal`, `vectors` and `check` on the template's directory rewrite
and check the descriptor and the address vectors. The unit tests are
`cargo test --locked -p sequentia-contracts --test seqdex_fee_credit_minter`, and
with `UPDATE_FEE_CREDIT_MINTER_FILLS=1` they rewrite `fills.json`.
`harness/run.py x8` runs the covenant on a node with real range and surjection
proofs.
