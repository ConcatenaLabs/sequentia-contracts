# Descriptor version 3 vectors

Every reader of version 3 descriptors (`docs/descriptor.md`) reproduces these
files from their inputs alone. They are written by `seqc descriptor vectors3
docs/descriptor-vectors`, never by hand, and `cargo test` fails when a file
differs from what the generator gives.

| File | What a reader reproduces |
|---|---|
| `types.json` | Each witness type of the grammar: its structure (`1` unit, `wN` the N-bit word, `(A+B)` a sum, `(A*B)` a product), its bit width, and each JSON value's bits in Simplicity's compact encoding; and the types and values it refuses |
| `programs.json` | Programs as version 3 carries them: each one's commitment root, the structure of each witness node's type in encoding order, and its cost bound. Two of them are one program with its same-typed witnesses' names swapped in the source: the names in `witness_nodes` move, nothing else does. One reads only part of a witness, whose other parts are inferred as unit |
| `stacks.json` | Three spends' witness stacks: the stack's size and budget, the pruned program's cost, and the annex each needs (none, the tag alone, and one longer than 252 bytes) |
| `continues.json` | A fixture contract and spends of one instance: the output that carries the next state, or that it is unknown (none, two, a witness the spend pruned away) |
| `walk.json` | Two fixture contracts and spends: each reached witness's value, or that the walk fails. One fixture selects by a `bool` and reads both its cases; the other selects by `Either<(),Signature>`, whose spend of the left case infers the selector as `Either<(),()>` and fails |

The carried templates' re-seals are vectors too: `templates/*/descriptor.v3.json`
with their `vectors.v3.json`, whose scripts and addresses are those of the
version 2 files beside them. The files every reader refuses, and the form every
reader reads each leaf in, are `mirrors/fixtures/refusals.json`.

The fixtures' signatures are made with the test key whose secret is 32 bytes of
`0x01`, over a made-up chain whose genesis hash is the vectors' `GENESIS`
(`crates/sequentia-contracts/src/vectors3.rs`).
