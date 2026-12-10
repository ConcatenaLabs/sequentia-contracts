# Descriptor version 3 vectors

Every reader of version 3 descriptors (`docs/descriptor.md`) reproduces these
files from their inputs alone. They are written by `seqc descriptor vectors3
docs/descriptor-vectors`, never by hand, and `cargo test` fails when a file
differs from what the generator gives.

| File | What a reader reproduces |
|---|---|
| `types.json` | Each witness type of the grammar: its leaf count, its structure (`1` unit, `wN` the N-bit word up to 2^25 bits, `(A+B)` a sum, `(A*B)` a product), its bit width, and each JSON value's bits in Simplicity's compact encoding; the types and values it refuses; and the types over the limit of 65,536 leaves, refused at once. Three types sit at the limit, counted through arrays, `Either` and `Option`; three sit one past it (65,537), and three far past it: `[[u8;256];257]` (65,792) and two nestings of 1,024-element arrays |
| `programs.json` | Programs as version 3 carries them: each one's commitment root, the structure of each witness node's type in encoding order, and the bound of its cost program (with the bound of the committed program with each `fail` at nothing, which is never smaller and is not `max_cost_wu`). Two of them are one program with its same-typed witnesses' names swapped in the source: the names in `witness_nodes` move, nothing else does. One reads only part of a witness, whose other parts are inferred as unit. Programs built node by node show the cost program: a `fail` under each combinator, a `case` both of whose arms cannot succeed, a never-running arm that costs more than its sibling, the compiler's `unwrap` in both orientations and shared by two cases, and a hidden arm whose visible sibling cannot succeed under an outer `case`. A program whose failing arm alone gives a witness its type costs 702 milli once its types are inferred again, and 1,583 with the committed types and a `fail` at nothing. A program of 33 nodes whose type doubles 30 times saturates the bound at 4,294,967,295; one of about 90 nodes gives a witness a structure of 2^30 units, which a reader writes by its type root (`the type of root <hex>`), as it writes any structure whose text passes 256 characters or holds a word wider than 2^25 bits. Some are refused, with the reason: a root that cannot succeed, a hidden node whose root is not a `fail`'s, and a program compiled with debug symbols |
| `stacks.json` | Three spends' witness stacks: the stack's size and budget, the pruned program's cost, and the annex each needs (none, the tag alone, and one longer than 252 bytes) |
| `continues.json` | Fixture contracts and the carried vault, and spends of one instance each: the output that carries the next state, or that it is unknown (none, two, a witness the spend pruned away, a witness that is unit in the spend) |
| `walk.json` | Fixture contracts and the carried vault, and spends: each reached witness's value, read under the spend's own type, or that the walk fails. Both cases of a `bool` selector and of an `Either<(),Signature>` selector read; the vault's real `top_up` reads with its liquidation data absent; a spend that merges two nodes of one root, widening a part the program never reads, reads; one name carrying two values fails |
| `selectors.json` | A descriptor whose one leaf reads two `bool` spender witnesses and whose paths both select by the first. The refusal corpus moves one path's select to the second: a leaf's paths select by one witness |
| `hostile.json` | Inputs built to make a reader's work outgrow what it was given, each with the answer every reader gives, within the file's time and memory limits: types at and past 64 levels and 65,536 leaves (one-element tuples among them); programs whose witness is a word of 2^25 bits (read) and of 2^26 to 2^36 bits (refused), whose witness has a shared type that is no word, or whose types double past 2^32 bits; the 2^36-bit witness inside a contract; one-element tuples nested 61 deep under 65,536 leaves, with an 8 KB spend and with a spend of no bits (refused); readings at the leaf limit, by the SHA-256 of the values read; a spend of 2^30 units with no bits; and how a word wider than 2^25 bits is written (by its root) |

The carried templates' re-seals are vectors too: `templates/*/descriptor.v3.json`
with their `vectors.v3.json`, whose scripts and addresses are those of the
version 2 files beside them. The files every reader refuses, and the form every
reader reads each leaf in, are `mirrors/fixtures/refusals.json`.

The fixtures' signatures are made with the test key whose secret is 32 bytes of
`0x01`, over a made-up chain whose genesis hash is the vectors' `GENESIS`
(`crates/sequentia-contracts/src/vectors3.rs`).
