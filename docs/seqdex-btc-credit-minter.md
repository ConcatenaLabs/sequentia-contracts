# Bitcoin fee credit minter

`templates/seqdex_btc_credit_minter` (`seqdex/btc-credit-minter` version 1) is a
covenant that holds the sole reissuance token of `BtcFeeCredit`. A batch on
Bitcoin pays the stakers; the minter then reissues, once for that batch, the
credit the payment stands for, to the script the batch itself names. The chain
checks that the batch exists, is buried and is new. That it paid the right
stakers, and how much, is the word of the committee's threshold key.

There is one minter. It has no admin and no path that takes the token out.

## The output

```text
P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(params || state)))
```

The program is the only spendable leaf. `H_TapData` is the tagged hash
`SHA256(SHA256("TapData") || SHA256("TapData") || leaf)` of a leaf of 152 bytes.
Integers are unsigned and big-endian at the width shown, and nothing stands
between the fields:

| Offset | Bytes | Field | Meaning |
|---:|---:|---|---|
| | | *Parameters* | *Fixed for the coin's life* |
| 0 | 32 | `BTC_CREDIT_TOKEN` | The reissuance token, in internal byte order (the reverse of what the node prints) |
| 32 | 4 | `B_MIN` | The commission $b$ in basis points, 1 to 9,999 (default 5) |
| 36 | 4 | `D_CREDIT_BURY` | The burial depth $d$, at least 1 (default 6) |
| 40 | 32 | `GENESIS` | The chain's genesis block hash, in internal byte order |
| | | *State* | *Rewritten by a spend* |
| 72 | 32 | `COMMITTEE_EPOCH_KEY` | The x-only BIP340 key of the quorum |
| 104 | 4 | `TREE_EPOCH` | How many times the tree was emptied |
| 108 | 4 | `MIN_BTC_HEIGHT` | The least Bitcoin height a batch may have |
| 112 | 4 | `MAX_SEEN_BTC_HEIGHT` | The greatest height minted, or the floor before any |
| 116 | 32 | `NULL_ROOT` | The root of the nullifier tree |
| 148 | 4 | `NEXT_SLOT` | The slots in use, 1 to $2^{24}$ |

The coin holds one atom of `BTC_CREDIT_TOKEN`, explicitly. The program asserts
that `GENESIS` is the genesis hash of the chain it runs on.

| Field | Value |
|---|---|
| Template | `seqdex/btc-credit-minter` version 1 |
| Commitment root (`CMR`) | `44d433fa1876f617c4bc26bb46d985f352db083b9ed61b435ab98e36440cc365` |
| Template hash | `37f3b56d9c67052beee24025a5b0918b3bdd3de1620a40955e6ef1025347c033` |
| Source SHA256 | `547a450c06a163b9ea11a39e3c2ae30a55dfdaedb0aad1c644ade51dc6c5315a` |
| Program | 4,746 bytes |
| Static cost bound | 7,953 WU |

The credit's own id is not in the leaf. Consensus derives an asset and its token
from one entropy, so an input that reissues under `BTC_CREDIT_TOKEN` can only
reissue that token's asset, and the program reads the id from there.

## Genesis

One transaction issues no credit and one atom of the token, both explicit, and
pays the atom to the covenant. Its state is `TREE_EPOCH` 0, both heights the
Bitcoin height the scheme starts at, `NEXT_SLOT` 1, and the root of the empty
tree:

```text
34b5e0a9d364040ec371e48e58e615ee5fa403818dcc9646bdcf99a6faec6a7f
```

The program cannot look back at that transaction. Whoever pins the minter checks
once that it issued one atom of the token and no credit, and that the state is
the one above.

## The nullifier tree

A batch's txid may enter once. The tree that remembers it is the indexed
interval Merkle tree of SeqDEX's `daemon/pkg/btcwaterfall/nullifier_tree.go`,
hash for hash: depth 24, so $2^{24}$ slots, and

```text
leaf(s) = SHA256(0x00 || s:4 big-endian || lo:32 || hi:32)
node    = SHA256(0x01 || left:32 || right:32)
```

Bit $l$ of $s$, the lowest first, says whether the running node is the right
child at level $l$. A slot holds an open interval $(lo, hi)$ of 256-bit
big-endian numbers. Txids are read in internal byte order, as Bitcoin
serialises them. Slot 0 starts as $(0, 2^{256} - 1)$, and every other slot as
$(2^{256} - 1, 2^{256} - 1)$, which holds nothing.

A mint names a slot $s < \texttt{NEXT\_SLOT}$ with $lo < txid < hi$, strictly, and makes
two updates, each folding the old and the new leaf along one path:

| Update | From | To | Roots |
|---|---|---|---|
| Slot $s$ | $(lo, hi)$ | $(lo, txid)$ | `NULL_ROOT` to the middle root |
| Slot `NEXT_SLOT` | $(2^{256} - 1, 2^{256} - 1)$ | $(txid, hi)$ | the middle root to the next `NULL_ROOT` |

The second path is taken in the tree after the first update. From then on the
txid is an end of two open intervals and inside none, so it cannot enter again.

## The spends

The minter's coin is always input 0 and its successor output 0: the same
parameters, the next state, one explicit atom of the token, no nonce. On every
path there are at most 16 inputs, none with an annex, and none but input 0 with
an issuance.

### MINT

Needs `NEXT_SLOT` of at most $2^{24} - 1$.

| Position | Contents |
|---|---|
| input 0 | The minter, reissuing explicitly $M = \lfloor 10{,}000 P / b \rfloor$ of the credit, with blinding nonce 1, which is how the node marks a reissuance from an explicit token |
| input 1 | The payment verifier's coin, explicit |
| inputs 2 to 15 | Funding |
| output 0 | The next minter |
| outputs 1 to $K$ | $K \ge 1$ shards of the credit, explicit, no nonce, each to the recipient's script, $M$ in total |
| outputs from $K + 1$ | Explicit, no nonce, never the credit: the change and the fee. At most 32 outputs in all |

$P$ is `PAID_SAT`, with $5{,}000 \le P \le 10^{11}$. The ceiling
$\min(10^{11}, \lfloor (4 \cdot 10^{16} - 10^{12}) \cdot b / 10{,}000 \rfloor)$ is
always its first term: at $b = 1$ the second is already 3,999,900,000,000. So
$M \le 10^{15}$, and the program checks the one constant.

The key signs, with BIP340 and the tagged hash
$H_{tag}(x) = \text{SHA256}(\text{SHA256}(tag) \,\|\, \text{SHA256}(tag) \,\|\, x)$:

```text
H_"SeqDEX/btc-waterfall"(GENESIS || TREE_EPOCH:4 || txid || h:4 || PAID_SAT:8 || m_pay:4 || recipient)
```

Integers are big-endian. `recipient` is the SHA256 of the recipient's
scriptPubKey. The height obeys $\texttt{MIN\_BTC\_HEIGHT} \le h$ and
$h + d - 1 \le 2^{31} - 1$. Next, `MAX_SEEN_BTC_HEIGHT` is the greater of itself and
$h$, and `NEXT_SLOT` is one more. The signature names no transaction, so anyone
may relay a mint and choose the shards, but not where they go.

### ROTATE_KEY

Input 0 has no issuance. The key signs

```text
H_"SeqDEX/btc-minter-rotate-key"(GENESIS || TREE_EPOCH:4 || NEW_KEY)
```

and only `COMMITTEE_EPOCH_KEY` changes. It works on a full tree too.

### ROTATE

Input 0 has no issuance, and input 1 is the burial verifier's coin. The key signs

```text
H_"SeqDEX/btc-minter-rotate"(GENESIS || TREE_EPOCH:4 || NEW_KEY || NEW_MIN:4)
```

with `MAX_SEEN_BTC_HEIGHT` < `NEW_MIN` and `NEW_MIN` $+ d - 1 \le 2^{31} - 1$. Next:
the new key, `TREE_EPOCH` one more, both heights `NEW_MIN`, the empty tree and
`NEXT_SLOT` 1. Every batch minted so far is below the new floor, so emptying the
tree forgets nothing that could be minted again. A batch below the floor that was
not minted yet no longer can be.

On both rotations the program refuses a `NEW_KEY` that is not the x coordinate
of a curve point below the field's prime: no signature could ever satisfy it.

| Tag | SHA256 |
|---|---|
| `SeqDEX/btc-waterfall` | `cc2a8fc48e7a5699e6e8130e56063fcee7690430324a793e0f62dbff4530dad2` |
| `SeqDEX/btc-minter-rotate-key` | `13d12eb7b79cb1310e59f28cf4ecb35b46b92366d59d65a2dfa53b405bd2f451` |
| `SeqDEX/btc-minter-rotate` | `632574feb3c934f862c5f49f19367996f5d8f6a9e59af03e4ba2718b6533b8a5` |

## The verifiers

Simplicity has no jet that reads a Bitcoin payment, so a tapscript coin beside
the minter does. Each verifier is `P2TR(NUMS, leaf)` with one leaf of version
`0xc4`, whose script the minter rebuilds byte for byte and compares with input
1's. Integers in a script are 4 bytes little-endian, turned into script numbers
by `OP_LE32TOLE64 OP_LE64TOSCRIPTNUM`, so a script's length depends on no value.

The payment verifier, 143 bytes:

```text
OP_0 OP_INSPECTINPUTASSET OP_1 OP_EQUALVERIFY <BTC_CREDIT_TOKEN> OP_EQUALVERIFY
OP_INSPECTBTCPAYMENT OP_DROP <h> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_EQUALVERIFY
<h + d - 1> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_CHECKANCHORHEIGHTVERIFY OP_DROP
OP_2 OP_INSPECTBTCTX <txid> OP_EQUALVERIFY
<m_pay> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_0 OP_INSPECTBTCTX
OP_1NEGATE OP_EQUALVERIFY <0x6a20 || recipient> OP_SHA256 OP_EQUALVERIFY OP_DROP
OP_1
```

The burial verifier, 48 bytes:

```text
OP_0 OP_INSPECTINPUTASSET OP_1 OP_EQUALVERIFY <BTC_CREDIT_TOKEN> OP_EQUALVERIFY
<NEW_MIN + d - 1> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM OP_CHECKANCHORHEIGHTVERIFY OP_DROP
OP_1
```

- The batch is a transaction in Bitcoin block $h$, and its output `m_pay` is
  `OP_RETURN` and a push of `recipient`. For a script that is no witness program
  the node gives the SHA256 of the script and the version -1.
- The floor $h + d - 1$ must be the anchor of a Sequentia block with 60 more on
  top, which is the depth the node itself demands.
- `MIN_BTC_HEIGHT` is not in the script. The program compares it with $h$, and the
  script fixes $h$.
- The proofs are records in input 1's `pegin_witness`, which no signature
  covers: the payment proof, type `0x01`, then the floor, type `0x02`. A mint
  needs both and a ROTATE only the second. A relayer can therefore refresh them
  after a Bitcoin reorganisation.
- A verifier's coin moves only beside a coin of `BTC_CREDIT_TOKEN` at input 0.
  If its batch never gets minted, what it holds is stuck, so make it small.

## What it does not do

- **It does not check the payout.** That outputs of the batch paid the stakers
  their shares, and that they sum to `PAID_SAT`, is what the key's signature
  says. Two thirds of the stake holding the key can sign for a batch that paid
  nobody, and can rotate the key. Each mint still needs a buried transaction of
  its own that names the recipient, and is at most $10^{15}$ atoms.
- **It does not tie a key rotation to one coin.** ROTATE_KEY's digest names the
  chain, the tree epoch and the new key, and no outpoint. Once a key has signed
  one, the signature works again whenever that key is current in the same tree
  epoch. Never return to a retired key before a ROTATE, or anyone can replay the
  rotation away from it.
- **It does not expire a signed ROTATE.** Until the tree epoch or the key
  changes, or a batch at `NEW_MIN` or above is minted, anyone may complete it.
- **It does not order mints.** There is one coin, so mints form a chain, and two
  made from the same coin conflict. Each changes the root, so the loser takes
  new paths; its signature still holds.
- **It does not hide the mint.** Every amount is explicit. Whoever wants
  confidential credit blinds it in a later transaction.

It is stricter than the whitepaper in one way: outputs after the shards must
all be explicit, where the whitepaper only bars explicit ones from holding the
credit. A confidential output could otherwise hide credit from that check.

## Building a spend with no compiler

`templates/seqdex_btc_credit_minter/fills.json` holds the pruned program of every
spend. No program depends on an amount, a height, a slot or a key. A mint takes
`mint` when an output follows its shards, which a fee output does, and
`mint_shards_only` when none does.

| Path | Pruned program | Witness | Stack size | Static cost bound |
|---|---:|---:|---:|---:|
| `mint` | 3,905 | 1,901 | 5,912 | 7,953 |
| `rotate_key` | 1,741 | 249 | 2,094 | 987 |
| `rotate` | 2,183 | 253 | 2,542 | 1,268 |

Sizes are in bytes and costs in weight units. The stack alone buys 23,698,
8,426 and 10,218 WU, so no spend needs the annex the program refuses.

## An example

Everything here follows from `B_MIN` 5, `D_CREDIT_BURY` 6, a first Bitcoin height
of 900,000 and these values, with secret key 1:

```text
BTC_CREDIT_TOKEN  330057ac4133d634642adc13fc2a4672d9d305bbc370ea0cd46dc14f303aab16
the credit's id   2840c4bbbf330f8961cd4eeae025ad8951dd7482fec0e1de2ef8d8d28b0d145b
GENESIS           9414886b1ebf025db067a4cbd13a0903fbd9733a5372bba1b58bd72c1699b798
COMMITTEE_...KEY  79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
```

The data leaf at genesis, and the coin's script:

```text
330057ac4133d634642adc13fc2a4672d9d305bbc370ea0cd46dc14f303aab1600000005000000069414886b1ebf025db067a4cbd13a0903fbd9733a5372bba1b58bd72c1699b79879be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179800000000000dbba0000dbba034b5e0a9d364040ec371e48e58e615ee5fa403818dcc9646bdcf99a6faec6a7f00000001
5120c12e5b2eb424d6e6395512aa45394bc008c53afc0b649593299ed73b9d5de799
```

A batch in block 900,020 paid 50,000 sat and names the recipient in output 3, so
100,000,000 atoms, one whole credit, are due:

```text
txid (internal)   8000000000000000000000000000000000000000000000000000000000000000
recipient script  0014878c240fd717f39d8cec9f7a5cf936873ffcc075
recipient         1eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2c
signed digest     e1e0fd3db9b8fb590ba3e5c500939d40597a68fd04577ea84c48e8157f24cef8
middle root       0c08a86ebd963403000990e26ac0b134068cadd6a537e242e0ea951405ee7a21
next NULL_ROOT    927fbb5cf3a4cf6a6b43aa6e9403cc4167276937acbb1939ee8cdcf21e42853f
next script       51201d4a419c839c2e41d06358ebcf23e04dedfcbae3a3fc01b6942891d9c470d4d6
```

Its payment verifier, with the floor at 900,025, and that coin's script:

```text
00c8518820330057ac4133d634642adc13fc2a4672d9d305bbc370ea0cd46dc14f303aab1688e57504b4bb0d00e2e18804b9bb0d00e2e1e77552e6208000000000000000000000000000000000000000000000000000000000000000880403000000e2e100e64f88226a201eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2ca8887551
5120b859dd881828ca33d6d965d00a65acd5a21d9d96fdfb16c1f7bb6f076c928973
```

A ROTATE after that mint, to the same key and `NEW_MIN` 900,100: the burial
verifier, its coin's script, the signed digest, and the minter's next script:

```text
00c8518820330057ac4133d634642adc13fc2a4672d9d305bbc370ea0cd46dc14f303aab16880409bc0d00e2e1e77551
5120f3ae09825783b614c9371cd3fe4e6060274fccb939d64365361644a88828c019
455909f2bb0656475999939f7841a6e7960e92d68ffd08436dad8f6411d84785
5120fe3b81e19826ff4c92480b630abb6a2feadc35e192413e39a66db6a35fce755e
```

## Reproduction

`seqc descriptor seal`, `vectors` and `check` on the template's directory rewrite
and check the descriptor and the address vectors. The unit tests are
`cargo test --locked -p sequentia-contracts --test seqdex_btc_credit_minter`, and
with `UPDATE_BTC_CREDIT_MINTER_FILLS=1` they rewrite `fills.json`. They run the
verifiers on a model of the node's script opcodes, not on a node.

`nullifier.json` holds what `nullifier_tree.go` computes at the commit it names:
the hashes, a mint's digest, the empty root, five insertions and the last one a
tree takes. The tests reproduce each, derive the empty root again from all
$2^{24}$ leaves, and mint the five insertions in turn from genesis.
