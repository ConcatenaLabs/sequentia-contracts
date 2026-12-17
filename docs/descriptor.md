# Contract descriptors

A wallet, an operator, the explorer and the registry each need to answer two
questions about an output: what is it, and what does spending it do. They answer
them without parsing a program. A **descriptor** names a contract template; an
**instance** is that template with its parameter values; an output is recognised
by recomputing its script from the instance and comparing, never by parsing.

This page is the specification. The reference implementation is
`crates/sequentia-contracts/src/descriptor.rs` for versions 1 and 2 and
`src/descriptor3.rs` for version 3. The Rust reader is the one reader of
version 3, the descriptor and its spends: natively, as the command-line reader
`seqc`, and as a wasm module (see
[Reading version 3 from other languages](#reading-version-3-from-other-languages)).
The mirrors in `mirrors/` (Python, JavaScript and Go) read versions 1 and 2 with
no compiler and derive an instance's address; asked to read a version 3 file,
each refuses it in one sentence that names the Rust reader. All four readers
apply one lexical rule to a file's text ([The file's text](#the-files-text)) and
are checked against the same version 1 and 2 golden vectors and refusals
(`mirrors/fixtures/refusals.json`).

There are three versions. **Version 2** describes any taproot tree: Simplicity
leaves, tapscript leaves and hidden data leaves, each named, with parameters that
are fixed for an instance and storage slots that change from coin to coin.
**Version 1** has one layout, a program beside the data leaf that holds its
parameters; it is the version 2 tree `branch(program, params)`, and every reader
reads it as that tree. **Version 3** is version 2's tree carrying each Simplicity
program compiled, with what a wallet needs to sign for the contract from the
file alone; its outputs are derived exactly as version 2's. It is specified in
[Version 3](#version-3).

## The output

An output is a taproot output over a tree:

```text
output = P2TR(internal_key, root(tree))
```

A tree is a leaf, or a branch of two trees. A leaf is one of:

| Leaf | Leaf hash |
|---|---|
| Simplicity | `tagged("TapLeaf/elements", 0xbe ‖ 0x20 ‖ cmr)`: the program's commitment root at leaf version `0xbe` |
| Tapscript | `tagged("TapLeaf/elements", 0xc4 ‖ compact_size(len) ‖ script)`: a script, its parameters in place |
| Data | `tagged("TapData", bytes)`: a hidden node committing to parameter and slot values, which a program reads back with `jet::tappath` |

with `tagged(tag, m) = SHA256(SHA256(tag) ‖ SHA256(tag) ‖ m)`. A branch's hash is
`tagged("TapBranch/elements", min(a, b) ‖ max(a, b))` over its two children's
hashes, ordered bytewise, and the root is the top node's hash. The data leaf's tag
is the plain `TapData`, which is what `jet::tapdata_init` starts from; the other
three carry Elements' `/elements` suffix.

From the root:

1. `tweak = tagged("TapTweak/elements", internal_key ‖ root)`
2. `Q = lift_x(internal_key) + int(tweak)·G`; `output_key` is Q's x coordinate and
   `output_key_parity` the parity of its y coordinate
3. `script_pubkey = 0x51 0x20 ‖ output_key`
4. The address on a chain is the bech32m (BIP350) encoding of witness version 1
   and `output_key` under the chain's prefix
5. A Simplicity or tapscript leaf is spent with the control block
   `(leaf_version | output_key_parity) ‖ internal_key ‖ path`, where `path` is the
   hash of each sibling from the leaf up to the root

The script does not depend on the chain; only the address prefix does.

| Chain name | Prefix | Genesis |
|---|---|---|
| `sequentia-testnet` | `tb` | `ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e` |
| `elementsregtest` | `ert` | Depends on how the chain was started |

### Parameters in a data leaf

A program takes no compile-time parameter (no `param::`), so its commitment root
is one constant per template, and its parameters sit in a data leaf beside it.
The spender supplies them in the witness, and the program checks them against
the data leaf with `jet::tappath(0)`, the hash of the program leaf's sibling,
which consensus has already bound to the output key through the control block:

```rust
fn main() {
    let pk: Pubkey = witness::PK;
    let ctx: Ctx8 = jet::sha_256_ctx_8_add_32(jet::tapdata_init(), pk);
    assert!(jet::eq_256(jet::sha_256_ctx_8_finalize(ctx), unwrap(jet::tappath(0))));
    // ... the template's rules, using pk ...
}
```

So the commitment root can be checked against a constant in any language, and an
address takes one hash per leaf and one curve tweak. A program reads its own data
leaf as `jet::tappath(0)` when the two share a branch, wherever else that branch
sits in the tree. The check costs a few jets and the parameters' bytes in every
witness. `templates/one_key` is the smallest example: a one-key spend at 239 vB,
cost bound 72 weight units.

A parameter may appear in a data leaf only if the program checks it there. A
value the program reads from the witness without checking it against the data
leaf is the spender's choice, not a parameter.

### Values

A parameter's or slot's value is big-endian at its type's width:

| Type | Bytes | Jet that adds it to a hash |
|---|---|---|
| `u8` | 1 | `sha_256_ctx_8_add_1` |
| `u16` | 2 | `sha_256_ctx_8_add_2` |
| `u32` | 4 | `sha_256_ctx_8_add_4` |
| `u64` | 8 | `sha_256_ctx_8_add_8` |
| `u128` | 16 | `sha_256_ctx_8_add_16` |
| `u256`, `Pubkey` | 32 | `sha_256_ctx_8_add_32` |

A data leaf's bytes are its values in the order it lists them, with nothing
between. These are the bytes the program hashes, which is what makes them
canonical. In JSON a value is lowercase hex of exactly its width. An asset id is
given as the program sees it: internal byte order, the reverse of the hex an RPC
prints.

A tapscript leaf's script is its items in order:

| Item | Bytes |
|---|---|
| `"<hex>"` | Those bytes: opcodes, and pushes of constants |
| `{"push": "P"}` | A push of P's bytes: one length byte, then the value. P is at least 2 bytes wide |
| `{"num": "P"}` | A minimal push of P's value as a script number: `OP_0` for 0, `OP_1` to `OP_16` for 1 to 16, else the shortest little-endian bytes, with a `0x00` added when the top bit of the last is set. P is at most 8 bytes wide |

So `[{"num": "DELAY"}, "b275", {"push": "KEY"}, "ac"]` is
`<DELAY> OP_CHECKSEQUENCEVERIFY OP_DROP <KEY> OP_CHECKSIG`.

A value's role rules out some values, and every reader refuses them when it
derives an instance:

- a `pubkey` that is not the x coordinate of a curve point, which no signature can
  ever satisfy;
- a `sequence`, a BIP68 relative lock given as its `nSequence` value, that sets
  any bit but the type flag (bit 22, which counts units of 512 seconds instead of
  blocks) and the 16-bit lock. Its disable flag, bit 31, would make
  `OP_CHECKSEQUENCEVERIFY` pass at once.

## The descriptor file

A template directory under `templates/` holds `descriptor.json`, the program
sources it names, and `vectors.json`. A template that is also written as version
3 holds `descriptor.v3.json` and its vectors, `vectors.v3.json`, beside them.

```json
{
  "descriptor": 2,
  "template": { ... },
  "template_hash": "<hex>",
  "chains": [{"name": "sequentia-testnet", "genesis": "<hex>", "bech32_hrp": "tb"}],
  "measured": { ... }
}
```

| Field | Meaning |
|---|---|
| `descriptor` | `2`, `1` for the layout below, or `3` ([Version 3](#version-3)) |
| `template` | The template. Immutable: any change is a new template |
| `template_hash` | SHA-256 of the template's canonical JSON, hex. The template's identity |
| `chains` | The chains an instance is addressed on: each a `name`, a `genesis` and a `bech32_hrp`, and no other field (below) |
| `measured` | Sizes and costs measured by the regtest harness, with the record they came from. Optional and free-form |

`chains` and `measured` are outside the hash: adding a chain or a measurement
does not change what the template is.

Every reader, in every language, refuses a file whose `chains` break these rules:

- `genesis` is required: `null` for a local chain whose genesis depends on how it
  was started, or else the genesis block hash as 64 characters of lowercase hex.
- `bech32_hrp` is 1 to 83 characters, each US-ASCII 33 to 126 and none an
  upper-case letter: BIP173's prefix characters, in the lower case BIP173 writes.
  The address it spells, the prefix and the 60 characters a version 1 address of
  a 32-byte key adds, is at most BIP173's 90, so a prefix is at most 30
  characters.

A field the specification marks optional is either absent or of its type: an
explicit `null` is refused, by every reader, in place of `key_path`, a path's
`leaf`, and in a vector file a leaf's `control_block`, `script` or `data`.
`genesis` is the one field a `null` fills, and `measured` holds any value.

**Canonical JSON** is the value with every object's keys sorted bytewise and no
whitespace, as `json.dumps(v, sort_keys=True, separators=(",", ":"))` writes it.
Every string and field name in a template is printable ASCII (`0x20` to `0x7e`),
so every language's encoder writes the same bytes.

### The template

| Field | Meaning |
|---|---|
| `name` | `namespace/name`, such as `sequentia/one-key-exit` |
| `version` | An integer; a changed template is a new version |
| `summary` | One sentence a wallet can show |
| `internal_key` | The x-only internal key, hex. `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, BIP341's point with no known discrete logarithm, gives no key path |
| `key_path` | Present exactly when `internal_key` is any other key: the name of the path that describes spending by that key. Absent with the NUMS key |
| `params` | `name`, `type` (from the table above), `role` and `label` of each parameter: a value fixed for the instance's life |
| `slots` | The same, for each storage slot: a value that changes from coin to coin as the contract moves, so that one instance has an address per state. Empty when the contract keeps no state |
| `budget` | The execution budget rule the Simplicity leaves are costed under: `{"per_witness_byte": 4, "offset": 50, "max": 4000050}`, which is a Sequentia node's: a spend may cost `min(4 × w + 50, 4000050)` weight units, `w` the serialized size of its input's witness stack |
| `tree` | The tree, below |
| `paths` | Each way to spend: `name`, `who` can take it, its `effect` in words, and the `leaf` it spends. The key path names no leaf |

A node of `tree` is one of:

```json
{"branch": [<node>, <node>]}
{"leaf": "<name>", "simplicity": {"source": "...", "source_sha256": "...", "compiler": {...}, "cmr": "...", "witness": [...], "max_cost_wu": 72}}
{"leaf": "<name>", "tapscript": [<item>, ...]}
{"leaf": "<name>", "data": ["<parameter or slot>", ...]}
```

| Simplicity leaf field | Meaning |
|---|---|
| `source` | The source file, a name of the form `<name>.simf` in the descriptor's directory |
| `source_sha256` | SHA-256 of the source with its helper includes resolved, exactly the text compiled (`seqc expand` prints it), so a verifier needs that text alone |
| `compiler` | `{"name": "simplicityhl", "version": "<the pinned version>"}` |
| `cmr` | The commitment root the source compiles to, hex |
| `witness` | Each witness value the program declares: `name`, `type`, and `source`, which is `param:<NAME>`, `slot:<NAME>`, `signature:sig_all_hash:<NAME>` (a BIP340 signature by that `Pubkey` parameter over `jet::sig_all_hash()`), or `spender` |
| `max_cost_wu` | The static cost bound of the program as committed, every branch kept, in weight units rounded up. A checked figure: a spend's budget and annex come from that spend's own pruned program |

A parameter's `role` says how to show its value: `pubkey`, `asset`, `amount`,
`script_hash`, `height`, `time`, `hash`, `feed`, `number` or `sequence`. A
`pubkey` is of type `Pubkey` and a `sequence` of type `u32`. A wallet renders an
`asset` with the registry's ticker, an `amount` in that asset's precision, and a
`sequence` as the delay it sets.

Any internal key but the NUMS key gives the output a key path: whoever holds
that key spends the output with one signature, and no leaf runs. A template
therefore uses the NUMS key, or declares the key path in `key_path` and
describes it in `paths`, so that a wallet shows it like any other way to spend.
A template that does neither is refused. For the same reason every Simplicity
and tapscript leaf is named by a path: a leaf no path describes is a way to spend
that a wallet would not show.

### Version 1

A version 1 template has `layout` (`"fixed-root"`) and `program` (a Simplicity
leaf's fields without `max_cost_wu`) in place of `tree`, `slots` and `budget`,
and its paths name no leaf. It is the version 2 template whose tree is

```json
{"branch": [{"leaf": "program", "simplicity": <program>}, {"leaf": "params", "data": [<every parameter, in order>]}]}
```

with no slots, Sequentia's budget, and every path but the key path spending
`program`. Every reader reads it as that tree, so the two derive the same output:
`mirrors/fixtures/one_key_as_v2` is `templates/one_key` written as version 2, and
its vectors hold the same addresses. `seqc descriptor as-v2 <dir>` prints that
form.

### Reading a descriptor

Every reader refuses, rather than ignores, anything outside this specification,
so that two readers never take one file for two different templates:

- text outside the lexical rule of [The file's text](#the-files-text): among
  others, JSON that names one field twice in an object, nests arrays and objects
  more than 300 levels deep, or holds a number that is not digits below 2^53;
- a field this page does not list, at any level, matched with its exact case
  (`measured` alone is free-form, and outside the hash), and a missing one
  (`key_path`, a path's `leaf` and `measured` are the optional fields);
- hex that is not lowercase or not exactly its width, trailing characters
  included;
- a string or field name in the template that is not printable ASCII;
- a branch of other than two nodes, a leaf of other than one kind, and a leaf
  deeper than 128 levels in versions 1 and 2, or 32 in version 3;
- two leaves, two parameters or slots, two witness values or two paths of one
  name; a type or role this page does not list, or a role of the wrong type;
- a parameter or slot in no leaf, which would not change the output; a data leaf
  naming a value the template does not have, or none; a slot in a tapscript, a
  `push` of a one-byte value, a `num` of a value wider than 8 bytes;
- a witness value whose source names no parameter or slot, has another type than
  the value it names, or is not one of the four forms;
- a source that is not a `<name>.simf` file beside the descriptor;
- a key path that is not declared (above), a path naming no leaf or one that is
  not Simplicity or tapscript, a Simplicity or tapscript leaf no path describes,
  and a template hash that does not match;
- a version 2 `budget` other than Sequentia's;
- `chains` that break their rules, and an explicit `null` in an optional field
  ([The descriptor file](#the-descriptor-file));
- when an instance is derived: values that are not exactly the template's
  parameters and slots, a value its role rules out (above), and two leaves that
  are one script at one leaf version, which no control block tells apart.

`mirrors/fixtures/refusals.json` lists a case for each, and every reader's tests
require each case refused for its reason. The Rust crate (`Descriptor::load`,
`parse`, `check`, `model`; `seqc descriptor parse` makes the same checks), the Python mirror (`loads`, `derive`), the
JavaScript mirror (`parseDescriptor`, `derive`) and the Go mirror
(`ParseDescriptor`, `DeriveTree`, `Derive`) apply these rules.

### The file's text

A descriptor file of any version is read under one lexical rule, which every
reader checks on the file's bytes before any JSON library reads them, so that no
library's leniency decides what a file means:

```
file      = ws value ws                  ; nothing after the value but whitespace
value     = object / array / string / number / "true" / "false" / "null"
object    = "{" ws [ member *( ws "," ws member ) ws ] "}"
member    = string ws ":" ws value       ; an object names a field once
array     = "[" ws [ value *( ws "," ws value ) ws ] "]"
number    = "0" / %x31-39 *%x30-39        ; below 2^53
string    = %x22 *( unescaped / escape ) %x22
unescaped = any character but %x22, %x5C and %x00-1F
escape    = %x5C ( %x22 / %x5C / "/" / "b" / "f" / "n" / "r" / "t" / "u" 4HEXDIG )
ws        = *( %x20 / %x09 / %x0A / %x0D )
```

and with these:

- the bytes are UTF-8: no overlong form, no encoded surrogate, nothing past
  U+10FFFF, and no byte order mark;
- a `\u` escape of D800 to DBFF is followed at once by a `\u` escape of DC00 to
  DFFF, and one of DC00 to DFFF comes only so: a surrogate escape is only ever a
  pair;
- two names are one when they spell one string, escaped or not;
- arrays and objects nest at most 300 levels;
- the file is at most 512 KiB (a version 3 file, 144 KiB: [Limits](#limits)).

So there is no sign, fraction, exponent or leading zero in a number (JavaScript
reads 9007199254740993 as 9007199254740992 and `1.0` as `1`, so such a number
would hash differently in different languages), no comment, no trailing comma, no
`NaN` or `Infinity`, and no whitespace but the four. A refusal says which rule
the text breaks and never copies the text whole. `mirrors/fixtures/lexical.json`
holds the rule as cases, each token class at its edges, with the value every
reader reads or the refusal every reader makes; `mirrors/fixtures/lexical.py`
writes it.

The Rust crate's `validate` makes those checks, then compiles each Simplicity
leaf's source with the pinned compiler, and refuses a compiler other than the
pinned one, and a source hash, root, witness list or cost bound that the source
does not give, or a source that fails the lints. A reader without the compiler
takes `compiler` as given. A source file is read through one loader
(`descriptor::read_source`), at most 64 KiB, three times the largest source the
repository carries; a larger one is refused. `validate_sources` makes the same checks with no file
system: it takes each leaf's source text with its includes already resolved
(what `seqc expand` prints, and what `source_sha256` hashes), which is how a
wallet in a browser checks a template it was handed.

## Version 3

A version 3 template is version 2's tree, leaves, data leaf, parameter values and
derivation, with each Simplicity program carried compiled. A reader checks a
template with no compiler: it decodes each program, checks that it commits to its
leaf's root, that its witness nodes carry the names and types the template gives,
and that its cost bound is the one the template gives. The template also says
which value selects each way to spend, which witness is the wallet's signature,
what each tapscript leaf's stack holds, and, if its author chooses, where a next
state is found on the chain. Every rule below binds any reader of version 3.

### The file and its hash

```json
{"descriptor": 3, "template": {...}, "template_hash": "<hex>", "chains": [...], "measured": {...}}
```

The file is read under the rules of [Reading a descriptor](#reading-a-descriptor):
no field named twice and no field this page does not list, integers in [0, 2^53)
with no sign, fraction or exponent, lowercase hex of exact width, printable ASCII,
and nesting at most 300 levels. The template hash is SHA-256 of the canonical JSON
of the `template` member alone; `chains` and `measured` are outside it. The
descriptor file is the template's entry wherever it is stored or sent, and anyone
checks it by recomputing the hash.

The template has version 2's fields (`name`, `version`, `summary`,
`internal_key`, `key_path` when there is one, `params`, `slots`, `budget`,
`tree`, `paths`), with the leaves and paths below. `budget` is Sequentia's.

### Names

A reader refuses a template that breaks any of these:

- parameters, slots, paths and leaves have names unique across all four sets;
- within a leaf, witness names are unique;
- a witness with source `param:P` or `slot:P` is named `P`;
- any other witness name is none of the template's names;
- a witness name used in two leaves has the same type and source in both;
- a name is 1 to 64 characters of `A-Z a-z 0-9 _ -`.

### A Simplicity leaf

```json
{"leaf": "<name>", "simplicity": {
  "program": "<base64>", "cmr": "<hex>", "max_cost_wu": 0,
  "witness": [{"name": "...", "type": "...", "source": "...", "role": "...", "label": "..."}],
  "witness_nodes": ["<name>", ...],
  "source": "<name>.simf", "source_sha256": "<hex>", "compiler": {"name": "...", "version": "..."}}}
```

`role` and `label` of a witness are optional; `source`, `source_sha256` and
`compiler` are optional metadata, inside the hash, neither compiled nor checked.
A reader:

1. decodes `program`, standard padded base64 in the one spelling its bytes give,
   as a Simplicity program without witness data, with the Elements jets. It
   refuses a program that does not decode, that has a disconnect node, that is
   not in canonical order, or whose sharing is not maximal (two nodes that are one
   expression of one type, a witness node and the nodes above it excepted, since
   a committed witness carries no value). It refuses a hidden node (an `assertl`
   or `assertr`) unless its hash is the commitment root of a `fail` node of zero
   entropy: that is the arm the compiler writes for an `unwrap` and never takes,
   and revealing it gives a `fail`, which no spend can run. Any other hidden arm is
   a path a spender could reveal and run that the reader cannot see, and is
   refused. A program compiled with debug symbols holds such nodes (each debug
   symbol is a hidden arm): seal one compiled without them. One hidden node shared
   by several cases is the compiler's usual shape. A `fail` node is accepted: the
   compiler writes one in each arm no spend may take (its `panic!` is
   `comp unit fail`). It refuses a program with a witness node whose type is
   wider than 2^18 bits, before it compares any type or computes any cost, and
   a program that refers twice to a witness node or to a node above one;
2. checks that its commitment root equals `cmr`;
3. takes the witness nodes in the order the program's encoding lists them, every
   node after its children. `witness_nodes` has one entry per witness node, in
   that order; each entry names a declared witness, and each declared witness
   whose source is neither `param:` nor `slot:` is named at least once;
4. checks that each witness node's inferred type is the structure of its name's
   declared type (below);
5. checks `max_cost_wu`.

**`max_cost_wu`** is the static cost bound of the leaf's **cost program**, as the
node's Simplicity library computes it (`simplicity_analyseBounds`, in the version
the node carries in `src/simplicity`), in milli weight units, divided by 1,000 and
rounded up.

A node **cannot succeed** when it is a `fail`; when it is a hidden node (the root
of a `fail`, above); when it is a `case` both of whose arms cannot succeed; or when
it is any other combinator with a child that cannot succeed, since `comp`, `pair`,
`injl`, `injr`, `take` and `drop` run every child. `iden`, `unit`, `witness`,
`word` and a jet can succeed. The marks are decided in one pass over the encoding,
children before parents.

The **cost program** is the committed program in which every `case` with exactly
one arm that cannot succeed has that arm replaced by a hidden node carrying the
arm's commitment root. It keeps the committed program's sharing, is listed in
canonical order, and has its types inferred again before it is costed. It holds no
`fail`, so the node's own decoder reads it. A program whose root cannot succeed has
no cost program, and is refused: no spend of it can succeed. Costing the committed
program with each `fail` at nothing gives a number never smaller, and is not
`max_cost_wu`.

The figure bounds every spend that shares no more than the committed program does,
which is every spend a wallet builds and every pruning of one: a spend hides at
least the arms that cannot succeed, and hiding more only removes cost. A spend may
also merge two nodes of one commitment root that the committed program keeps apart,
which can widen their types and so cost more; such a spend pays for itself from
its own budget. `max_cost_wu` is a checked figure only: a reader refuses a file
whose figure differs, and a spend's budget and annex come from that spend's own
pruned program ([The witness stack and the annex](#the-witness-stack-and-the-annex)),
never from `max_cost_wu`. `parity/check_costs.py` builds the cost program of every
program this repository carries and requires the node's library to give the same
root and bound.

A witness node's type is what the program does with it: a part of a witness the
program never reads is inferred as unit. So a witness's declared type is the type
the program uses, with `()` for a part it never reads, not necessarily the type
its source declares.

The type and the bound depend on the library's jets: the reader takes them from
simplicity-lang, whose jet table `parity/parity_gate.py` compares with the
node's sources.

### Witness types and values

```text
type := "u1" | "u2" | "u4" | "u8" | "u16" | "u32" | "u64" | "u128" | "u256"
      | "bool" | "Pubkey" | "Signature"
      | "()" | "(" type ",)" | "(" type ("," type)+ ")"
      | "Either<" type "," type ">" | "Option<" type ">"
      | "[" type ";" n "]"          n a decimal integer from 1 to 256, no leading zero
```

No whitespace is allowed inside a type. SimplicityHL's `List` and named enums are
not types of this grammar.

A type's **structure**, compared with the type a decoder infers:

- `u1` and `bool` are `1 + 1`; `u2N` is `uN × uN`, up to `u256`;
- `Pubkey` is `u256`; `Signature` is the 512-bit word;
- `()` is unit; `Either<A,B>` is `A + B`; `Option<T>` is `1 + T`;
- a tuple of k elements, or an array of k copies of one element, is the fold of
  the k structures: one item folds to itself; n ≥ 2 items split at
  `h = n − P/2`, `P` the smallest power of two ≥ n, as `fold(first h) × fold(rest)`.
  So 3 items give `a × (b × c)`, 5 give `a × ((b × c) × (d × e))`, and 16 a
  balanced tree;
- `(T,)` is `T`.

A **value** in a request or a vector:

| Type | JSON | Simplicity value |
|---|---|---|
| `u1`, `u2`, `u4` | an integer from 0 to 2^N − 1 | the N-bit word, most significant bit first |
| `u8` to `u256` | lowercase hex, exactly N/4 digits, big-endian | the word, most significant bit first |
| `Pubkey` | 64 hex digits (an x-only key) | as `u256` |
| `Signature` | 128 hex digits | as the 512-bit word, byte 0 first |
| `bool` | `false` / `true` | left `()` / right `()` |
| `()` | `null` | unit |
| `Either<A,B>` | `{"left": a}` / `{"right": b}` | the left or right injection |
| `Option<T>` | `{"none": null}` / `{"some": t}` | left `()` / right `t` |
| tuple, array | an array, in element order | products as folded above |

### Paths

```json
{"name": "repay", "leaf": "vault", "who": "...", "effect": "...",
 "select": {"witness": "PATH", "branch": ["left", "left"]},
 "signer": "SIG",
 "continues": {"slots": {"COUNT": "witness:NEW_COUNT", "OWNER": "same"}}}
```

**`select`** says which value of a spender witness takes this path. `witness`
names a witness of the leaf with source `spender`; `branch` lists constructors from
the outside in: `left` and `right` for `Either`, `none` and `some` for `Option`,
`false` and `true` for `bool`, each applying to the type it meets. A path whose
leaf another path shares must have a `select`, all by one witness, and a path
whose leaf has one path has none. The paths of one leaf partition the type: every
value matches exactly one path's branch. A request's value for that witness must
match its path's branch. This is a check of form; it says nothing about what else
can spend.

**`signer`** names the one witness that is the wallet's signature. Without one,
the path takes no signature from the wallet. In a Simplicity leaf it is a witness
of type `Signature` with source `signature:sig_all_hash:<PARAM>` (a `Pubkey`
parameter) or `signature:sig_all_hash:spender:<NAME>` (a spender witness of type
`Pubkey` in the same leaf). A key the spender names excludes no one, since anyone
can name their own key; a wallet signs only with the key its record names for the
contract. In a tapscript leaf, `signer` names an item of the leaf's `witness` list
with source `signature:bip341_default:<PARAM>`. The key path has no `select`,
`signer` or `continues`.

**`continues`** says where the path's next state is, and is optional: see
[Following a spent state](#following-a-spent-state).

A contract key signs nothing but its input's own signature hash, `sig_all_hash`
for a Simplicity leaf and the BIP341 default hash for a tapscript leaf or the key
path, so a signature never commits to anything less than this transaction, input,
leaf and chain. A partial commitment, such as a resting offer, is made with paths
that take no signature.

### A tapscript leaf

```json
{"leaf": "exit", "tapscript": [{"num": "EXIT_DELAY"}, "b275", {"push": "EXIT_KEY"}, "ac"],
 "witness": [{"name": "EXIT_SIG", "source": "signature:bip341_default:EXIT_KEY"}]}
```

`witness` lists the leaf's stack items, bottom first, each `{"name", "source",
"type"?, "role"?, "label"?}`. An item is a signature, 64 bytes, BIP340 over the
BIP341 default hash, with source `signature:bip341_default:<PARAM>` (a `Pubkey`
parameter) and no type; or a spender item of type `bytes<n>`, n from 1 to 80, the
node's standard limit for a tapscript stack item, whose value is n bytes of
lowercase hex put on the stack as those bytes. A reader checks that each
signature's parameter is pushed right before a signature opcode (`OP_CHECKSIG`,
`OP_CHECKSIGVERIFY` or `OP_CHECKSIGADD`). The script and the control block follow
the items.

### The forms a template declares

`readable_form` reads a leaf of a template, with no instance or with its values,
in one of these four forms, with `K` a `Pubkey` parameter of role `pubkey`, and
nothing before or after. These forms are the template's: a lock's role says what
the author means it to be. What a wallet is told is established about a leaf is
its `kind` ([Reading version 3 from other languages](#reading-version-3-from-other-languages)),
a closed list read from the script and the instance's values alone, which adds a
key without a lock, a data leaf and an unknown leaf to these:

| Form | The leaf |
|---|---|
| `key-alone-tapscript` | items `[{"push": "K"}, "ac"]` |
| `key-alone-simplicity` | a Simplicity leaf whose root is `c1a71ea2b1ccb88c315419a16ab142eab3864976863ee3c23ccb6bcaeee546fa`, the program of `templates/one_key`, which checks its data leaf and a BIP340 signature by `K` over `sig_all_hash` and nothing else, in a branch with a data leaf whose only value is `K` |
| `lock-time-then-key` | items `[{"num": "T"}, "b175", {"push": "K"}, "ac"]`, `T` a `u32` of role `height` (below 500,000,000) or `time` (at or above), not 0 |
| `relative-lock-then-key` | items `[{"num": "S"}, "b275", {"push": "K"}, "ac"]`, `S` a `u32` of role `sequence` |

Every other leaf is unreadable: a look-alike such as `[{"push": "K"}, "ac7551"]`,
which a block accepts with no signature, `[{"push": "K"}, "ad"]`,
`[{"push": "K"}, "ac", "51"]`, a form with a constant key, a form followed by
`"75", "51"`, or a Simplicity leaf of any other root. `mirrors/fixtures/refusals.json`
lists each in its `forms`, with the form it is read in.

### The witness stack and the annex

This is the node's rule, as an algorithm:

1. The witness of a Simplicity input is, in order: the satisfied witness values,
   the pruned program, the commitment root, the control block, and only if
   needed, the annex.
2. The budget of a stack is `min(4 × size + 50, 4,000,050)` weight units, `size`
   the stack as consensus serializes it: the item count, then each item's length
   and bytes, the annex included.
3. The cost is the cost bound of the pruned program, from its types alone, in
   weight units rounded up. It is not `max_cost_wu`.
4. No annex when the budget of the four items covers the cost.
5. Otherwise the annex is `0x50` followed by zero bytes, of the smallest length L
   for which the budget of the five items covers the cost. A node relays it only if
   an annex of length L − 1 (or none, for L = 1) would not cover the cost; any
   other annex is refused with "Simplicity annex is larger than the program's cost
   needs".
6. L is at most 100,000 bytes, so a pruned cost above about 400,000 weight units
   cannot be relayed.
7. Every signature on the input is made after the annex is fixed, because
   `sig_all_hash` commits to it.

### Following a spent state

A path that continues the contract may declare where its next state is found:

```json
"continues": {"slots": {"COUNT": "witness:NEW_COUNT", "OWNER": "same"}}
```

The declaration lists every slot of the template: `same` keeps the spent state's
value, and `witness:W` takes the value of the leaf's witness `W`, whose type is the
slot's. A program that computes a slot (`COUNT + 1`) takes the new value as a
witness and checks it. A path without `continues` is still signable; its next
state is found only from a record, a file, or a published opening.

**Reading a spent state's witness values.** A follower, given a spent state and
the transaction that spent it:

1. checks the leaf: the spend's control block and root are those of a Simplicity
   leaf of the instance's tree;
2. decodes the pruned program without its witness data, with the Elements jets,
   refusing it under the same limits as a committed program, and checks that its
   commitment root is the leaf's `cmr`;
3. walks the template's program and the pruned program together, from the root.
   At each position the pruned node is either the template's node, the same
   combinator, jet or word, with the same children to walk; or a hidden node whose
   hash is the commitment root of the template's subtree at that position, which
   the walk does not enter;
4. takes the template's witness nodes the walk reaches: `witness_nodes` gives their
   names, and the pruned program's nodes at those positions their values. A
   witness no reached node carries was pruned away, and has no value;
5. checks that each reached node's type in the spend **narrows** the structure of
   its name's declared type. A type `s` narrows `t` when `s` equals `t`; or `s` is
   unit, whatever `t` is; or `t` is unit, whatever `s` is; or both are sums, or both
   products, and each part of `s` narrows the matching part of `t`;
6. only then reads the witness data: each witness node's value in the order the
   encoding lists the nodes, a part of no width never visited and a product with a
   side of no width read as its other side, as the node's library reads it, and
   checks the program's sharing with those values.

Values are read under the spend's own type. A part that is unit in the spend where
the declared type is not carries no value, and reads as `{"absent": null}`. A part
that is unit in the declared type is a part the program never reads: its bits are
skipped under the spend's own type, and it reads as `null`, whatever its type in
the spend. A word that is not whole in the spend reads as absent too.

The walk fails, and reads nothing, when the leaf is not one of the instance's or
its root is not `cmr`; when the pruned program does not decode or its root
differs; when at some position the pruned node is neither of the two above; when a
reached witness's type does not narrow its declared type, or its value is not of
the spend's type's width; or when one name labels several reached nodes that
disagree on a part both carry. A failed walk is never partial. A reading that needs
a value from a part that is absent fails too. When it is a slot a `continues`
declaration takes, a follow establishes nothing and gives the declaration only as
the author's claim, that it names a witness the spend did not reach; when it is a
selector's constructor that decides the path, the follow is refused, since which
path the spend took is not known. An absent part says only that this spend did not need
it: never that the value was zero, `none`, a left case or anything else.

Why a spend's type can be narrower or wider: pruning hides a case's unused arm, and
a type only that arm uses is inferred as unit in the spend; the vault's `top_up`
hides the liquidation arm, so its `PATH`'s data in that arm is unit there and reads
as absent, while the selector's constructors read. A spend may also merge two nodes
of one root that the committed program keeps apart, which can give a part the
program never reads any type; that part reads as `null`. `walk.json` shows each.

**Following.** The follower picks the path whose `select` matches the value read
for the selecting witness (a leaf with one path needs none), builds the next slots
from the declaration and the same parameters, derives the next script, and looks
at the transaction's outputs. The next state is that output only when exactly one
output carries the derived script and every witness the declaration names was
reached. No output, or more than one, is the one reason established; a witness
not reached leaves the next state only claimed; a path that cannot be told is
refused ([Reading version 3 from other languages](#reading-version-3-from-other-languages)). Following shows that the output carries the
script the author's declaration yields from the spend. It does not show that the
program forces every spender to make that output: the declaration is the author's
word, and nothing checks it against the program.

### Limits

The reader applies these limits, each checked before the work it bounds. A
limit is set at eight to sixteen times the largest value the carried templates
and the vectors reach, unless consensus fixes it or the factor is stated. The
mirrors apply the limits of the file's text and of versions 1 and 2.

| Limit | Value | Largest real | Factor |
|---|---|---|---|
| A version 3 descriptor file | 144 KiB (147,456 bytes) | 17,875 bytes | 8.2x |
| A file of any version, before its version is read | 512 KiB | | |
| JSON nesting | 300 levels of arrays and objects | 10 | |
| Numbers | integers in [0, 2^53) | | |
| Names of parameters, slots, paths, leaves and witnesses | 1 to 64 of `A-Z a-z 0-9 _ -` | 14 | |
| A version 3 taproot tree | 32 levels | 2 | 16x |
| Its leaves | 256 | 4 | 64x |
| One program's encoding | 32 KiB | 3,948 bytes | 8.3x |
| A descriptor's programs together | 64 KiB | 3,948 bytes | 16.6x |
| Type variables the reader's own inference makes in a reading | 32,768 (2^15) | 3,725 | 8.8x |
| A program's node depth | 1,024 | 100 | 10.2x |
| Any type of a program's node | 512 levels deep | 44 | 11.6x |
| A witness node's type in a program | 2^18 bits wide | 4,112 bits | 64x |
| Declared witnesses per leaf | 256 | 21 | 12.2x |
| Arrays | 256 elements | 16 | 16x |
| A written type | 512 leaves, 64 levels | 32 leaves, 7 levels | 16x, 9.1x |
| A leaf's witness nodes together | 512 leaves of their written types | 44 | 11.6x |
| A tapscript `bytes<n>` item | n at most 80 | | |
| A Simplicity spend's stack | 4 items, or 5 when the fifth is an annex | 4 | |
| Its witness data | 32 KiB (2^18 bits) | 226 bytes | |
| Its pruned program | 32 KiB | 952 bytes | |
| Its root | exactly 32 bytes | | |
| Its control block | 33 + 32m bytes, at most 1,057 (32 levels) | 65 | 16x |
| Its annex | 100,000 bytes | | |
| Its pruned cost | what its stack and an annex of 100,000 bytes buy | | |
| The bits a walk reads | 2^18 in all, a node's bits once for every name that reads it | | |
| The outputs a follow reads | 10,000 | | |
| A request to the reader (`api::call`) | 2 MiB | | |
| A reading's steps | 139,685,152, the allowance (`budget::ALLOWANCE`) | | |

The witness width and the walk's bits are the widest a written type can
describe within the other limits, 2^18 bits (512 leaves of 512 bits).

#### How a reading is kept short

A hostile file or request must not hang or crash a program that reads it. The
reader holds to that in four ways, each enforced in the code:

- **Every way bytes enter from a file or a stream is capped before anything
  parses them.** A descriptor or vector file is read through one loader
  (`descriptor::read_file`), which reads at most 512 KiB and one byte more and
  refuses a larger file; `Descriptor::load`, the vector loaders, sealing
  (`seal3::seal_file`) and the `seqc descriptor` commands read through it;
  `seqc descriptor vectors3 --check`, whose `hostile.json` is larger than a
  descriptor file may be, reads each vector file only up to the length of the
  text it compares the file with, and one byte more. A Simplicity source, a leaf's or a helper's, is
  read through `descriptor::read_source`, at most 64 KiB, by `validate`,
  sealing, `seqc expand`, `lint` and `check`. A request to `api::call` is at
  most 2 MiB, and the wasm module gives no memory for a longer one; `seqc
  descriptor call` and `seqc run` read at most that from standard input,
  `seqc descriptor parse` at most 512 KiB, and `seqc descriptor costs` at most
  that per line. Text handed to a function in memory (`parse_json`) is read
  under the allowance, which charges each byte, and `Descriptor::parse` and
  `Descriptor3::parse` refuse text past their file's limit first. The limits
  above bound every part of what is read.
- **A reading stops at its allowance.** A reading is one call that reads
  input: a descriptor parsed, a program read, a spend walked or followed, or
  one request to `api::call`, from its first byte to the last byte of its
  answer or refusal. It counts steps, a step being one counted event (a trip
  of a loop, a byte read, copied or compared), not a unit of time, and is
  refused once its steps pass the allowance, a constant
  (`budget::ALLOWANCE`, 139,685,152 steps). Every loop and recursion whose
  count the input controls is charged before its work, and every public
  function that works on input runs as a reading (`leaf_kind` and
  `readable_form` among them: called on their own, each is a reading of its
  own); a charge, or a level of recursion, outside any reading is a bug, which
  a debug build stops at. A refusal is built inside the reading, and the
  refusal `api::call` returns, and every refusal of `Descriptor::load`,
  `Descriptor::parse`, `Descriptor3::parse`, `Descriptor::check` and `validate`,
  longer than 512 characters (`descriptor::MAX_REFUSAL_CHARS`) keeps its first 254 and
  last 253, joined by ` ... `, so every refusal stays within 512 characters and none quotes the input whole.
- **No pass grows faster than the input without being charged for it.**
  The parameters of a template are looked up through an index built once
  per reading, as are a walk's declared witnesses, a follow's slots and the
  witness sources a version 1 or 2 template checks; each value an instance is
  derived with is decoded once; and every set or map keyed by what the input
  chooses (a spend's bits, a type's root, a pair of roots) is ordered rather
  than hashed, so that chosen keys cannot collide.
- **The passes that are not charged are at most linear in a capped size:**
  copying or dropping a value the reading has already charged for reading;
  writing the answer, which is then charged by its length; hashing a
  template, a script or a leaf; sizing a spend's stack or spelling an
  address, each linear in a template or a stack the limits cap; and each lookup in an
  ordered map, at most the logarithm of a capped count of comparisons, each
  over a key of capped length. Compiling a template's sources
  (`Descriptor::validate`) is the compiler's work, outside the allowance.

The vectors in `docs/descriptor-vectors/hostile.json` hold an input at each
limit, one past it, and inputs built to make each pass largest at the limits.
On them the most steps any reading takes is 3,020,710 (a spend of a 32 KiB
program read with the widest written value), and the longest reading takes 60 ms
natively and 132 ms in the wasm module under node. `tests/hostile.rs` runs every
case in a process of its own and pins its steps, as `tests/descriptor3.rs` pins
the steps of every other version 3 vector. Every program pass of a reading (its
bounded scan, canonical-order check, type inference, Merkle roots, bit-widths,
sharing check and cost-program bound) runs inside the reader and is charged to
the allowance; `gate_foreign_program` exposes the same bounded pre-decode gate
for foreign Simplicity programs.

A spend may merge witness nodes that its template keeps apart: every witness node
has one commitment root, so the merged program keeps the template's root, and
consensus accepts it. Each name the template gives those nodes then reads the
one merged node, so a walk counts a node's bits once for every name that reads
it, and reads at most 2^18 bits in all. It counts them from the types' widths,
after comparing the types and before reading any value. An honest spend reads
each node under its own name.

A committed program refers once to a witness node and to every node above one:
without witness data those nodes have no sharing identity, so the library's
maximal sharing counts each reference as its own node, and the reader refuses
a program that refers to one twice. A walk therefore pairs each node of the
template above a witness with one node of the spend, and goes down only where the
template has a witness node below; there is nothing to read anywhere else, and
equal roots already make the two programs alike.

The reader returns every refusal as an error and never needs a second thread.
Its JSON reader and its scan, canonical-order check, type inference, type
resolution, sharing check and cost bound of a program use no recursion, and
resolved types live in flat tables so dropping one never recurses. Its passes
over the tree (reading it, building the model, finding a leaf's sibling) recurse
at most 32 levels, the tree's depth, which is checked as the tree is read; its
passes over a written type or a value (counting a type's leaves, writing a
structure, merging values) and over a program's types recurse under a depth
gauge of 64 and 512 levels. A release build
reads every hostile vector with 144 KiB of stack natively and with 256 KiB in
the `wasm32-unknown-unknown` module; a debug build needs 512 KiB natively, and
more than 256 KiB in wasm. CI runs every case in a release build on 256 KiB,
natively and in the wasm module.

A leaf may name one declared witness at many witness nodes, and each is read
under its written type: the written types of all the witness nodes a leaf names
count 512 leaves at most in all.

A type's leaves are counted through arrays and tuples: a word (`u1` to `u256`),
`bool`, `Pubkey`, `Signature` and `()` count one; a tuple of two or more counts
the sum of its elements; the one-element tuple `(T,)` counts one more than `T`;
`[T;n]` counts `n` times `T`; `Either<A,B>` counts `A` and `B`; `Option<T>`
counts one more than `T`. Every wrapper costs a leaf, so nesting cannot multiply
a reading's work without multiplying the count. `[[u8;2];256]` is at the limit;
`([[u8;2];256],())`, `([[u8;2];256],)` and `[[u8;4];256]` are over it. A type
with no brackets is level 1, and any other one more than its deepest part: 63
one-element tuples around `u8` are 64 levels, 64 of them are over. A reader
refuses a type over either limit wherever a descriptor writes one, before it
compares anything with it or reads anything under it, and stops counting once a
count passes its limit.

A witness node of a type wider than 2^18 bits is refused before its type is
compared or its cost computed, as is a program any of whose types is more than
512 levels deep (unit is level 1, a sum or a product one more than its deeper
part) or whose nodes are more than 1,024 deep (a node with no children is depth
1, any other one more than its deepest child). A program's own types are handled
by their roots and widths and are never written out in full: a structure is
written as text (`1`, `wN` for the N-bit word up to 2^21 bits, `(A+B)`, `(A*B)`)
when that text is at most 256 characters and holds no wider word, and otherwise
as `the type of root <hex>`, the type's Merkle root.

Version 3 contracts hold explicit coins. The holder's choice of confidentiality
applies to transfers into and out of them.

### The carried templates

The nine templates the wallets carry (`one_key`, `one_key_exit`, `faucet_drip`,
`pignus_vault`, `pignus_offer`, `pignus_vault_threshold`, `pignus_offer_threshold`,
`capped_sale`, `subscription_escrow`) are written as version 3 in
`templates/<t>/descriptor.v3.json`: the same tree, programs and data leaf, so the
same scripts and addresses as their version 2 files, with version 3's fields. In
`one_key_exit`, `faucet_drip`, `capped_sale` and `subscription_escrow` a leaf
shared its name with a path; the leaf takes the suffix `_leaf` (the path `exit`
spends the leaf `exit_leaf`). Leaf names are in no script, so the addresses stay;
the template hashes are the version 3 files' own. A re-seal changes one other thing
where it makes a leaf readable: a parameter a `lock-time-then-key` leaf uses as its
lock may take the role `height` or `time`, which is in no script. `capped_sale`'s
`CLOSE` has the role `time`, so its reclaim leaf reads for every instance whose
close is a time; `subscription_escrow`'s leaves are in no readable form, and its
roles stay. `vectors.v3.json` holds the same
instances as `vectors.json`, and `cargo test` requires their scripts and
addresses to be the version 2 ones.

### Vectors and refusals

[`docs/descriptor-vectors/`](descriptor-vectors/README.md) holds version 3's
vectors, which the reader reproduces from their inputs alone: types and values,
programs, witness stacks and annexes, `continues`, and the walk.
`mirrors/fixtures/refusals.json` holds every file a reader refuses, with the
reason, and the form of every leaf in its `forms`.

The reader is `descriptor3::Descriptor3::parse` in the Rust crate, with the
forms (`readable_form`), the annex (`annex_for`), the walk (`walk_stack`) and
following (`follow_stack`).

### Reading version 3 from other languages

The Rust reader serves one call, JSON in and JSON out (`sequentia_contracts::api`).
A request names an `op` and holds the descriptor's text, and as the op needs, the
instance's `params` and `slots` (names to hex), `hrp` (the bech32 prefix of the
caller's network), a spend's `stack` (its items, hex) and a transaction's
`outputs` (scripts, hex). A request is at most 2 MiB, and the whole call, from
its first byte to the last byte of its answer or refusal, is one reading under
one allowance ([How a reading is kept short](#how-a-reading-is-kept-short)).

Every answer is two typed parts. `established` holds only values the reader
derived from the committed bytes (the template's scripts and programs, the
instance's values, the spend) or checked against them; each is of a type whose
constructors take what derived or checked it (`api::established`), and no text
read from the file has a constructor into it. `claimed` holds the author's
words, which nothing a person signs checks, and a wallet shows them as the
author's. A refusal is `{"refused": "<why>"}`.

| `op` | Field | Where it comes from |
|---|---|---|
| `read` | `established.template_hash` | the template's hash, checked against the template as the file is read |
| `read`, `derive` | `established.key_path` | `"none"` when the internal key is the NUMS point, which no one holds; otherwise `{"internal_key": "<hex>"}`: whoever holds that key can spend the output without any leaf |
| `read` | `established.leaves[]` | each leaf by its place in the tree (`position`, left to right from 0), its `kind` (below), and for a Simplicity leaf its `program_root`, checked by decoding the program |
| `derive` | `established.script_pubkey`, `output_key` | the taproot tree, derived with the instance's values |
| `derive` | `established.address` | the output key in the prefix the request's `hrp` names, never one the file gives; a file that lists chains, none of that prefix, is refused; no `hrp`, no address |
| `derive` | `established.leaves[]` | each leaf's `position`, its derived `leaf_hash`, and its `kind` with the instance's values |
| `walk` | `established.leaf` | the spent leaf's `position` and `leaf_hash`, the leaf whose root and control block the spend reveals |
| `walk` | `established.values[]` | each reached witness's `value`, read from the spend's bits under its type, by the witness's index among the leaf's declared witnesses (`witness`) |
| `follow` | `established.instance_at` | the `output` whose script is this template's derived with the `slots` given, each by its index among the template's slots: checked, by deriving that script |
| `follow` | `established.unknown` | `"no-output"` when no output carries the derived script, `"many-outputs"` when more than one does |
| all | `claimed.name`, `version`, `summary`, `params`, `slots`, `paths`, `chains` | the template and chains as written: names, labels, the roles of values (a pubkey's and a sequence's value are checked against their role when an instance is derived), who takes each path and what it does |
| all | `claimed.leaf_labels` | each leaf's name, by its place: a label |
| `walk` | `claimed.witness_labels` | the spent leaf's declared witnesses' names, by index: labels |
| `follow` | `claimed.next_state` | what the path's `continues` declares: that the found output carries the spent coin's next state, which the reader does not check against the program; or that the path declares none, or names a witness the spend did not reach |

A follow whose spend does not walk, whose path cannot be told (a selector's
constructor the spend did not reach), or whose next state does not derive, is
refused. `outputs` are lowercase hex, as the script the reader derives is, and a
request field the op does not read is refused. A refusal longer than 512
characters (`descriptor::MAX_REFUSAL_CHARS`) keeps its first 254 and last 253, joined by
` ... `, so every refusal stays within 512 characters while both the place and the rule stay. A leaf's `kind` is one of a closed list, what its script or program,
and an instance's values, show it to be: `K` is a `Pubkey` parameter of role
`pubkey`, and a lock is read from its value whatever role the template gives it.
A kind is made only by `descriptor3::leaf_kind`: every variant of `LeafKind`,
`LockTime` and `RelativeLock` is non-exhaustive, so no code outside the crate
constructs one. Given values that lack a lock's value, or hold one that is not
eight characters of lowercase hex, the leaf is `unknown`:

| `kind` | The leaf |
|---|---|
| `key-alone-tapscript` | `<K> OP_CHECKSIG`: a signature by the key |
| `key-alone-simplicity` | the one-key program beside a data leaf whose only value is its key |
| `lock-time-then-key` | `<T> OP_CHECKLOCKTIMEVERIFY OP_DROP <K> OP_CHECKSIG`; with an instance, `lock` is `{"height": T}` below 500,000,000 and `{"time": T}` at or above (BIP65) |
| `relative-lock-then-key` | `<S> OP_CHECKSEQUENCEVERIFY OP_DROP <K> OP_CHECKSIG`; with an instance, `lock` is `{"blocks": n}` or, with the type flag (bit 22) set, `{"seconds": 512 n}`, `n` the low 16 bits (BIP68, BIP112) |
| `key-without-lock` | one of the two lock forms whose value enforces no lock: a lock time of 0, or a sequence with the disable flag (bit 31) set or a delay of 0. The key alone spends it, at any time |
| `data` | a data leaf: it commits to values and no one can spend it |
| `unknown` | a script or program of no form the reader knows: it cannot say who may spend it, which may be anyone |

A program in another language reaches the reader in one of two ways:

- **The command-line reader**: `seqc descriptor call` reads one request on
  standard input and writes its answer on standard output. `examples/reader.py`
  and `examples/reader.go` call it from Python and Go:
  `python3 examples/reader.py target/release/seqc`,
  `go run examples/reader.go target/release/seqc`.
- **The wasm module**: `cargo build --release -p sequentia-contracts --example
  reader_wasm --target wasm32-unknown-unknown` builds the reader as a module
  that exports `alloc`, `call` and `release`; `alloc` gives no memory for a
  request over the limit. `examples/reader.mjs` loads it in JavaScript:
  `node examples/reader.mjs
  target/wasm32-unknown-unknown/release/examples/reader_wasm.wasm`.

Each example reads `templates/one_key/descriptor.v3.json`, derives its first
vector's address, and walks the first spend of
`docs/descriptor-vectors/walk.json`, and says whether each answer is the
vectors'.

## Instances

An instance is the template hash, the parameter and slot values and the chain:

```json
{"instance": 2, "template_hash": "<hex>", "params": {"PK": "<hex>"}, "slots": {}, "genesis": "<hex>"}
```

The genesis hash does not change the script. It names the chain whose
`sig_all_hash` the instance's signatures commit to, so an instance on one chain is
never mistaken for one on another. A version 1 instance has `"instance": 1` and
no `slots`.

## Golden vectors

`vectors.json` pins every value derivation produces, for a set of named
instances. A version 2 descriptor's vectors:

```json
{
  "vectors": 2,
  "template_hash": "<hex>",
  "addresses": [
    {
      "name": "secret keys 1 and 2, exit after 1,024 seconds",
      "params": {"PK": "<hex>", "EXIT_KEY": "<hex>", "EXIT_DELAY": "00400002"},
      "slots": {},
      "leaves": {
        "spend": {"hash": "<hex>", "control_block": "<hex>"},
        "params": {"hash": "<hex>", "data": "<hex>"},
        "exit": {"hash": "<hex>", "script": "<hex>", "control_block": "<hex>"}
      },
      "merkle_root": "<hex>",
      "tweak": "<hex>",
      "output_key": "<hex>",
      "output_key_parity": 1,
      "script_pubkey": "<hex>",
      "address": {"elementsregtest": "ert1p…", "sequentia-testnet": "tb1p…"}
    }
  ]
}
```

A Simplicity leaf has its hash and control block, a tapscript leaf also its
script, and a data leaf its hash and bytes. A version 1 descriptor's vectors have
`"vectors": 1`, the program's `cmr`, and for each instance `param_bytes`,
`data_leaf` and `program_leaf` in place of `slots` and `leaves`.

Each implementation reads `name`, `params` and `slots` and must reproduce every
other field exactly, and the template hash. A template's vectors cover every
combination of the order of each branch's two hashes and the parity of the output
key, so that an implementation that does not sort a branch, or that drops the
parity from a control block, fails them.

## Tools

```sh
cargo run --bin seqc -- descriptor seal templates/<t>      # fill in source hashes, roots, cost bounds, template hash
cargo run --bin seqc -- descriptor vectors templates/<t>   # rewrite the vectors' derived fields
cargo run --bin seqc -- descriptor check templates/<t>     # validate; the vectors must match
cargo run --bin seqc -- descriptor as-v2 templates/<t>     # a version 1 template, written as version 2
```

`check` compiles every source with the pinned compiler, so a descriptor whose
source, compiler, root, witness or cost bound disagree fails, as does one whose
source fails the lints.

A version 3 file is named by its path:

```sh
cargo run --bin seqc -- descriptor seal templates/<t>/descriptor.v3.json     # fill in programs, roots, witness nodes, cost bounds, template hash
cargo run --bin seqc -- descriptor vectors templates/<t>/descriptor.v3.json  # rewrite vectors.v3.json's derived fields
cargo run --bin seqc -- descriptor check templates/<t>/descriptor.v3.json    # read it; its sources compile to its programs; the vectors match
cargo run --bin seqc -- descriptor vectors3 docs/descriptor-vectors [--check] # write, or compare, version 3's vectors
python3 parity/check_costs.py --node <Sequentia>/src/simplicity --seqc target/debug/seqc  # every cost, by the node's own library
```

`seal` names each witness node from the compiler's own record of its names, and
takes each declared type from the compiled program: the type the file writes,
with `()` for every part the program never reads (see
[A Simplicity leaf](#a-simplicity-leaf)). It refuses a witness whose type no type
of the grammar has (a word read in part), and a program compiled with debug
symbols.

`cargo test` runs `check` over every template and fixture, and runs the
refusals, the lexical cases and version 3's vectors; the mirrors run their own
checks, of versions 1 and 2 and of the lexical cases:

```sh
python3 mirrors/python/test_sequentia_address.py
node --test mirrors/js/sequentia-address.test.mjs
(cd mirrors/go && go test ./...)
```

## Signing for a contract

A wallet signs for a contract only when all of these hold:

1. the template hash is on its list of known templates;
2. it recomputed the output script from the template and the instance's
   parameters and slots, and it equals the coin being spent;
3. it ran the program against the final transaction itself;
4. the approval shows the template's name, the path, the parameters by role, and
   the wallet's own balance changes;
5. the signing key is one reserved for contracts.

A signature binds only what its hash covers. `sig_all_hash` covers the whole
transaction, the chain's genesis, and the spent leaf and its path, so a program's
signature is never valid on another leaf of the same output, even under the same
key; a tapscript signature covers its own leaf through the BIP341 hash.
`harness/tests/d2_tree_descriptor.py` offers each leaf's signature on the other,
under one key, and both are refused.
