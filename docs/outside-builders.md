# Writing a contract that Sequentia wallets sign

This page is for a builder outside the Sequentia project who writes a contract
in Simplicity or tapscript and wants the wallets to fund it and sign its spends
from a site. Everything a wallet needs comes from one file, the contract's
version 3 descriptor ([`descriptor.md`](descriptor.md)); nothing of ours has to
be compiled, released or changed for a new contract. The file, its vectors
([`descriptor-vectors/`](descriptor-vectors/README.md)) and the reader in the
Rust crate (reached from other languages through `seqc descriptor call` or its
wasm module) are the whole format.

## What a wallet does with a contract

A wallet reads the descriptor and checks it against the format: it decodes each
program, checks its root, its witness nodes' names and types, and its cost
bound, and refuses a file that breaks any rule. For each spend it recomputes the
script of every contract coin from the template and the instance's values, runs
the program against the final transaction, and signs only its input's own
signature hash, with the key its record names for the contract. It shows what it
can read of the transaction as its own finding, and the template's words (its
name, the paths' `who` and `effect`, the labels) as the site's. A program that
passes every check can still let others spend; the wallet says nothing about what
a program means.

## The output

An output is a taproot output over a tree of Simplicity leaves, tapscript leaves
and hidden data leaves. Its internal key is BIP341's NUMS point unless the
template declares a key path. An instance is the template with its parameter
values, fixed for the contract's life, and its slot values, which change from
coin to coin; the output's script is derived from them, and a wallet recognises a
contract coin by deriving that script and comparing.

## The data-leaf pattern

A program takes no compile-time parameter, so its root is one constant and any
reader can check it. The values sit in a data leaf beside it, a hidden node
`tagged("TapData", bytes)` whose bytes are the values, big-endian at their widths,
in the order the leaf lists them. The spender supplies the same values as
witnesses, and the program checks them against the data leaf with
`jet::tappath(0)`, the hash of its leaf's sibling, which consensus binds to the
output key through the control block:

```rust
fn main() {
    let pk: Pubkey = witness::PK;
    let ctx: Ctx8 = jet::sha_256_ctx_8_add_32(jet::tapdata_init(), pk);
    assert!(jet::eq_256(jet::sha_256_ctx_8_finalize(ctx), unwrap(jet::tappath(0))));
    jet::bip_0340_verify((pk, jet::sig_all_hash()), witness::SIG);
}
```

A value appears in a data leaf only if the program checks it there; a witness the
program does not check against the data leaf is the spender's choice, not a
parameter. `templates/one_key` is this program.

## Writing the program

Write the program in SimplicityHL with any compiler, or in any language that
produces a Simplicity program for the Elements jets: a wallet reads the compiled
program, not its source. Two families of jets are wrong on this chain, and
`seqc lint` refuses both: the relative-lock jets (a relative lock is
`OP_CHECKSEQUENCEVERIFY` in a tapscript leaf, or the pattern in
`lints/fixtures/accept/safe_distance.simf`) and the jet that names one asset as
the chain's own.

- **Signatures.** A signature a wallet makes is BIP340 over `jet::sig_all_hash()`,
  which covers the whole transaction, the chain, and the spent leaf and its
  path, so it is valid nowhere else. A wallet signs no other message: a
  commitment to part of a transaction, such as a resting offer, is a path that
  takes no signature and checks the transaction itself.
- **Several ways to spend one leaf.** Give the leaf one spender witness that
  selects the way, and match on it. Its arms may carry data. A spend prunes the
  arms it does not take, and the data of a pruned arm is unit in that spend: a
  follower reads the selector's constructors, and reads that data as absent. A
  value a follower must read, such as the one a `continues` declaration takes,
  belongs in a part the spend's own arm reads.
- **Witness types.** A witness's type in the program is what the program does
  with it: a part it never reads has type `()`. Declare the type the program
  uses.
- **A value the program computes for the next state** (`COUNT + 1`) is taken as a
  witness and checked, so that the next state can be declared from it.
- **Positions held together.** Two coins of one template with the same parameters
  cannot be spent in one request if either continues, because a continuation's
  slots would give the same script under either. If a person may hold several
  positions at once and spend them together, give the template a per-position
  parameter in its data leaf: by convention `POSITION`, of type `u64`, role
  `number`, labelled "Position", with a new value at each funding. A contract
  input continues into at most one output, and no output continues two inputs; to
  merge two positions, spend both and open a new contract.
- **Tapscript leaves.** A tapscript leaf's stack holds signatures by a `Pubkey`
  parameter and spender items of at most 80 bytes each, the node's standard
  limit. Push the key right before the signature opcode that checks it.

## Sealing

Sealing writes, for each Simplicity leaf, what a reader checks. A builder can use
`seqc descriptor seal`, or compute it in order:

1. Compile each program with no parameters and without debug symbols, and encode
   it without witness data. `program` is that encoding in standard, padded base64.
   A reader refuses a committed hidden node unless it is the arm an `unwrap`
   never takes (the root of a `fail` of zero entropy); a debug symbol is a hidden
   node of another root.
2. `cmr` is the program's commitment root, hex.
3. `witness_nodes` names each witness node in the order the encoding lists the
   nodes, every node after its children. A name may appear more than once, when
   the program reads one witness in two places.
4. Each declared witness has a `type` of the format's grammar whose structure is
   the type the decoder infers for its nodes (`()` for any part the program never
   reads), a `source` (`param:P`, `slot:P`,
   `spender`, `signature:sig_all_hash:P` or
   `signature:sig_all_hash:spender:K`), and optionally a `role` and a `label`.
   A written type has at most 512 leaves, counted through arrays and tuples
   (a one-element tuple counting one more than its element), and at most 64
   levels; the written types of all the witness nodes a leaf names have at most
   512 leaves in all; a witness node's type is at most 2^18 bits wide, no type
   of the program is more than 512 levels deep, its nodes are at most 1,024
   deep, and it is at most 32 KiB (`docs/descriptor.md`, Limits). The program
   refers once to each witness node and to each node above one, which is how
   the compiler writes it.
5. `max_cost_wu` is the cost bound of the cost program, in milli weight units,
   divided by 1,000 and rounded up: mark each node that cannot succeed (a `fail`,
   an `unwrap`'s hidden arm, a `case` both of whose arms cannot, any other
   combinator with a child that cannot), replace each `case` arm that cannot
   succeed beside one that can by a hidden node of its root, infer the types
   again, and take the library's bound. A program whose root cannot succeed is
   refused. The figure is checked, not used: a spend's budget and annex come from
   the spend's own pruned program.
6. Each path gets its `leaf`, and as the leaf needs, a `select`, a `signer` and a
   `continues`.
7. `template_hash` is SHA-256 of the canonical JSON of the `template` member:
   keys sorted bytewise at every level, no whitespace, printable ASCII only.

Then read the file with the reader (the Rust crate, `seqc descriptor call`, or
its wasm module): it refuses what a wallet refuses, for the same reason.
`docs/descriptor-vectors/` and the re-sealed templates under `templates/` are
worked examples.

## Paths, signers and following

- `select` names the spender witness and the constructors, from the outside in,
  that take the path. The paths of one leaf cover every value of that witness,
  each exactly once.
- `signer` names the witness that is the wallet's signature. A path without one
  takes no signature from the wallet. When the key is one the spender names
  (`signature:sig_all_hash:spender:K`), the wallet still signs only with the key
  it holds for the contract.
- `continues` declares where the path's next state is: `same` keeps a slot,
  `witness:W` takes it from the leaf's witness `W`. It is a statement, not a
  proof: a follower shows that an output carries the script the declaration
  yields, never that the program forced it, and no wallet calls a followed state
  proven. A path without `continues` is still signable.

## The annex

A Simplicity spend pays for its program's cost with its witness bytes: the stack
earns `min(4 × size + 50, 4,000,050)` weight units. When the witness values,
pruned program, root and control block do not cover the pruned program's cost,
the spend carries an annex, `0x50` and zeros, of the smallest length that does;
a node relays no larger annex, and none above 100,000 bytes. The wallet fixes the
annex before it signs, since `sig_all_hash` covers it. `stacks.json` in the
vectors works three cases.

## Testing

Test on a custom chain, never on the testnet. A node started with
`-chain=elementsregtest -evbparams=simplicity:-1::: -par=1` has Simplicity from
genesis and names a script failure in its block errors. A negative case proves
nothing until it is refused in a block: build it with `generateblock` and a raw
transaction, and check the error is the one you meant, beside a control
transaction, differing only in the property, that the node accepts.
`harness/` runs this repository's contracts that way.

## Publishing and use

The descriptor file is the template's entry wherever it is stored or sent, and
anyone checks it by its hash. Publish it where sites and wallets fetch it; the
template registry ([`sequentia-registry`](https://github.com/ConcatenaLabs/sequentia-registry))
indexes templates and their instances. A site asks a wallet to fund a contract or
to sign a spend through the wallet's provider; the methods and their fields are
in the extension's provider protocol, [`doc/PROVIDER.md`](https://github.com/ConcatenaLabs/sequentia-extension/blob/master/doc/PROVIDER.md).

## What no wallet signs

- a message other than its input's own signature hash: no custom message, no
  partial commitment;
- a path several keys sign;
- confidential contract coins: a contract holds explicit coins, and the holder's
  choice of confidentiality applies to transfers into and out of it;
- `List` and enum witness types, and a tapscript item over 80 bytes.
