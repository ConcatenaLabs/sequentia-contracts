//! The vectors of descriptor version 3 (`docs/descriptor-vectors/`), which
//! every reader must reproduce: types and values, programs, witness stacks and
//! annexes, readable forms, `continues`, and the walk of a spent state.
//!
//! [`generate`] builds them with the pinned compiler and the reference
//! reader; `seqc descriptor vectors3 docs/descriptor-vectors` writes them, and
//! `--check` fails when the files differ. The readers, this crate's included,
//! check every derived field from the inputs alone (`tests/descriptor3.rs`,
//! and each mirror's tests).

use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::sync::Arc;

use serde_json::{json, Value};

use secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use simplicityhl::elements::encode::serialize;
use simplicityhl::elements::hashes::Hash;
use simplicityhl::elements::taproot::ControlBlock;
use simplicityhl::elements::{
    confidential, AssetId, AssetIssuance, BlockHash, LockTime, OutPoint, Script, Sequence,
    Transaction, TxIn, TxInWitness, TxOut, TxOutWitness,
};
use simplicityhl::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use simplicityhl::simplicity::dag::DagLike;
use simplicityhl::simplicity::types::Final;
use simplicityhl::simplicity::{BitMachine, Cmr, CommitNode, RedeemNode, Value as SValue};
use simplicityhl::{Arguments, WitnessValues};

use crate::descriptor3::{
    annex_for, base64_encode, bits_value, follow_stack, parse_type, read_program,
    read_pruned_cost,
    stack_budget, stack_size, structure, structure_brief, structure_text, value_bits, walk_stack,
    Descriptor3, Next,
};
use crate::hex;
use crate::seal3::{compile3, pretty, seal_value};

/// The chain the vectors' signatures commit to: a made-up genesis.
pub const GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

fn bits_text(b: &[bool]) -> String {
    b.iter().map(|x| if *x { '1' } else { '0' }).collect()
}

// ---------------------------------------------------------------------------
// Types and values

fn types() -> Result<Value, String> {
    let cases: Vec<(&str, Vec<Value>)> = vec![
        ("u1", vec![json!(0), json!(1)]),
        ("u2", vec![json!(0), json!(2), json!(3)]),
        ("u4", vec![json!(9), json!(15)]),
        ("u8", vec![json!("00"), json!("a5")]),
        ("u16", vec![json!("0102")]),
        ("u32", vec![json!("deadbeef")]),
        ("u64", vec![json!("0000000000000064")]),
        ("u128", vec![json!("000102030405060708090a0b0c0d0e0f")]),
        ("u256", vec![json!("ff".repeat(32))]),
        ("bool", vec![json!(false), json!(true)]),
        ("Pubkey", vec![json!("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")]),
        ("Signature", vec![json!("01".repeat(64))]),
        ("()", vec![Value::Null]),
        ("(u8,)", vec![json!(["7f"])]),
        ("(u1,u2,u4)", vec![json!([1, 2, 12])]),
        ("(u8,u16,u32,u64,u128)", vec![json!(["01", "0203", "04050607", "08090a0b0c0d0e0f", "101112131415161718191a1b1c1d1e1f"])]),
        ("[u8;3]", vec![json!(["0a", "0b", "0c"])]),
        ("[u8;1]", vec![json!(["ff"])]),
        ("[(u256,bool);16]", vec![json!((0..16).map(|i| json!([format!("{i:064x}"), i % 3 == 0])).collect::<Vec<_>>())]),
        ("Option<Either<u64,()>>", vec![json!({"none": null}), json!({"some": {"left": "0000000000000001"}}), json!({"some": {"right": null}})]),
        ("Either<Either<(),()>,Either<(u64,u32,u256,Signature,u32,bool),()>>", vec![
            json!({"left": {"left": null}}),
            json!({"left": {"right": null}}),
            json!({"right": {"left": ["00000000000003e8", "0000000a", "22".repeat(32), "33".repeat(64), "6553f100", true]}}),
            json!({"right": {"right": null}}),
        ]),
        ("Option<(Signature,u256,u32)>", vec![json!({"none": null})]),
        ("[Option<(Signature,u256,u32)>;3]", vec![json!([{"none": null}, {"none": null}, {"none": null}])]),
        ("[bool;256]", vec![json!((0..256).map(|i| i % 2 == 0).collect::<Vec<_>>())]),
        // At the limit of 512 leaves: through arrays, Either and Option.
        ("[[u8;16];32]", vec![]),
        ("[[u8;2];256]", vec![]),
        ("Either<[[u8;16];31],[u8;16]>", vec![]),
        ("Option<([[u8;16];31],[u8;15])>", vec![]),
    ];
    let mut out = Vec::new();
    for (t, values) in cases {
        let ty = parse_type(t)?;
        if ty.to_string() != t {
            return Err(format!("type {t} prints as {ty}"));
        }
        let s = structure(&ty)?;
        let mut vs = Vec::new();
        for v in values {
            let bits = value_bits(&ty, &v)?;
            let mut at = 0;
            let back = bits_value(&ty, &bits, &mut at)?;
            if back != v || at != bits.len() {
                return Err(format!("{t}: {v} does not read back"));
            }
            vs.push(json!({"json": v, "bits": bits_text(&bits)}));
        }
        out.push(json!({
            "type": t,
            "leaves": crate::descriptor3::leaf_count(&ty)?,
            "structure": structure_text(&s)?,
            "bit_width": s.bit_width(),
            "values": vs,
        }));
    }
    let refused_types = [
        "u3", "u512", "U8", " u8", "u8 ", "(u8)", "(u8, u16)", "(u8,u16,)", "[u8;0]", "[u8;257]",
        "[u8;01]", "[u8; 3]", "[u8;3", "Either<u8>", "Either<u8,u16,u32>", "Option<>", "List<u8>",
        "bytes<32>", "MyEnum", "(())x", "",
    ];
    for t in refused_types {
        if parse_type(t).is_ok() {
            return Err(format!("type {t:?} was read"));
        }
    }
    // One past the limit, and far past it: refused before anything is built.
    let over_limit = [
        "([[u8;16];32],())",
        "[[u8;16];33]",
        "Either<[[u8;16];31],[u8;17]>",
        "Option<[[u8;16];32]>",
        "[[[();256];256];256]",
        "[[[[[[();256];256];256];256];256];256]",
    ];
    for t in over_limit {
        match parse_type(t) {
            Err(e) if e.contains("over the limit of 512") => {}
            other => return Err(format!("type {t:?}: {other:?}")),
        }
    }
    let refused_values: Vec<(&str, Value)> = vec![
        ("u1", json!(2)),
        ("u4", json!(16)),
        ("u4", json!(-1)),
        ("u4", json!("0f")),
        ("u8", json!("A5")),
        ("u8", json!("a")),
        ("u8", json!("a5a5")),
        ("u8", json!(165)),
        ("bool", json!(0)),
        ("()", json!([])),
        ("(u8,)", json!("7f")),
        ("[u8;3]", json!(["0a", "0b"])),
        ("Either<u8,()>", json!({"left": "00", "right": null})),
        ("Either<u8,()>", json!({"some": "00"})),
        ("Option<u8>", json!({"none": 0})),
        ("Option<u8>", json!(null)),
        ("Pubkey", json!("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817")),
    ];
    let mut rv = Vec::new();
    for (t, v) in refused_values {
        if value_bits(&parse_type(t)?, &v).is_ok() {
            return Err(format!("{t}: {v} was read"));
        }
        rv.push(json!({"type": t, "json": v}));
    }
    Ok(json!({
        "vectors": "types",
        "about": "Version 3's witness types (docs/descriptor.md). For each type: its structure \
                  (1 unit, wN the N-bit word, (A+B) a sum, (A*B) a product), its bit width, and \
                  for each JSON value the value's bits in Simplicity's compact encoding (a sum: \
                  0 for left or 1 for right, then the arm; a product: its first element, then \
                  its second; unit: nothing). Every reader reads each type and value to these \
                  results, and refuses every type in refused_types and every value in \
                  refused_values. leaves is the type's leaf count; a type of more than 512 \
                  leaves is refused, every type in over_limit for that reason, at once.",
        "types": out,
        "refused_types": refused_types,
        "over_limit": over_limit,
        "refused_values": rv,
    }))
}

// ---------------------------------------------------------------------------
// Programs

const NESTED: &str = "fn main() {
    let ab: (Pubkey, Pubkey) = (witness::A, witness::B);
    let xy: (u64, u64) = (witness::X, witness::Y);
    let (a, b): (Pubkey, Pubkey) = ab;
    let (x, y): (u64, u64) = xy;
    assert!(jet::eq_256(a, b));
    assert!(jet::eq_64(x, y));
}
";

const NESTED_SWAPPED: &str = "fn main() {
    let ab: (Pubkey, Pubkey) = (witness::B, witness::A);
    let xy: (u64, u64) = (witness::Y, witness::X);
    let (a, b): (Pubkey, Pubkey) = ab;
    let (x, y): (u64, u64) = xy;
    assert!(jet::eq_256(a, b));
    assert!(jet::eq_64(x, y));
}
";

const TUPLE: &str = "fn main() {
    let t: ((u8, u16), (bool, (u32, u64))) = witness::T;
    let (p, q): ((u8, u16), (bool, (u32, u64))) = t;
    let (e, f): (u8, u16) = p;
    let (b, r): (bool, (u32, u64)) = q;
    let (c, d): (u32, u64) = r;
    assert!(b);
    assert!(jet::eq_8(e, 1));
    assert!(jet::eq_16(f, 2));
    assert!(jet::eq_32(c, 3));
    assert!(jet::eq_64(d, 4));
}
";

const TUPLE_PARTIAL: &str = "fn main() {
    let t: ((u8, u16), (bool, (u32, u64))) = witness::T;
    let (p, q): ((u8, u16), (bool, (u32, u64))) = t;
    let (b, r): (bool, (u32, u64)) = q;
    let (c, d): (u32, u64) = r;
    assert!(b);
    assert!(jet::eq_32(c, 7));
}
";

fn program_vector(name: &str, source: &str, witness: &[(&str, &str)]) -> Result<Value, String> {
    let c = compile3(source)?;
    let facts = read_program(&c.program)?;
    let types: BTreeMap<&str, &str> = witness.iter().copied().collect();
    let mut nodes = Vec::new();
    for (n, t) in c.witness_nodes.iter().zip(&facts.witness_types) {
        let want = structure(&parse_type(types[n.as_str()])?)?;
        if want.tmr() != t.tmr() {
            return Err(format!("{name}: witness {n} is not of type {}", types[n.as_str()]));
        }
        nodes.push(json!({"name": n, "structure": structure_text(t)?}));
    }
    Ok(json!({
        "name": name,
        "source": source,
        "witness": witness.iter().map(|(n, t)| json!({"name": n, "type": t})).collect::<Vec<_>>(),
        "program": base64_encode(&c.program),
        "cmr": c.cmr,
        "witness_nodes": nodes,
        "cost_milli": facts.cost_milli,
        "max_cost_wu": c.max_cost_wu,
    }))
}

type CNode<'b> = Arc<simplicityhl::simplicity::node::ConstructNode<'b>>;

/// The programs that show the cost program and the hidden nodes a committed
/// program may hold, built node by node. `W` (and `W2`) select the arm.
fn shape<'b>(kind: &str, ctx: &simplicityhl::simplicity::types::Context<'b>) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::node::{CoreConstructible, JetConstructible, WitnessConstructible};
    use simplicityhl::simplicity::FailEntropy;
    let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
    let w = || CNode::witness(ctx, None);
    let unit = || CNode::unit(ctx);
    let iden = || CNode::iden(ctx);
    let fail = |n: u8| CNode::fail(ctx, FailEntropy::from_byte_array([n; 64]));
    let fail_root = crate::descriptor3::fail_root();
    // comp(pair(W, unit), case(x, z)): W chooses the arm.
    let sel = |sel: CNode<'b>, x: CNode<'b>, z: CNode<'b>| -> Result<CNode<'b>, String> {
        CNode::comp(&CNode::pair(&sel, &unit()).map_err(e)?, &CNode::case(&x, &z).map_err(e)?).map_err(e)
    };
    let then_unit = |x: CNode<'b>| CNode::comp(&x, &unit()).map_err(e);
    let unwrap_r = |sel: CNode<'b>| -> Result<CNode<'b>, String> {
        let a = CNode::assertr(fail_root, &CNode::take(&iden())).map_err(e)?;
        CNode::comp(&CNode::pair(&sel, &unit()).map_err(e)?, &a).map_err(e)
    };
    Ok(match kind {
        "comp-left" => sel(w(), then_unit(fail(1))?, unit())?,
        "comp-right" => sel(w(), CNode::comp(&unit(), &fail(1)).map_err(e)?, unit())?,
        "pair-left" => sel(w(), then_unit(CNode::pair(&fail(1), &iden()).map_err(e)?)?, unit())?,
        "pair-right" => sel(w(), then_unit(CNode::pair(&iden(), &fail(1)).map_err(e)?)?, unit())?,
        "injl" => sel(w(), then_unit(CNode::injl(&fail(1)))?, unit())?,
        "injr" => sel(w(), then_unit(CNode::injr(&fail(1)))?, unit())?,
        "take" => sel(w(), then_unit(CNode::take(&fail(1)))?, unit())?,
        "drop" => sel(w(), then_unit(CNode::drop_(&fail(1)))?, unit())?,
        "outward" => {
            let inner = sel(w(), then_unit(fail(1))?, CNode::comp(&unit(), &fail(2)).map_err(e)?)?;
            // `inner` has input 1 and output 1; as an arm it takes (A x 1).
            sel(w(), CNode::comp(&unit(), &inner).map_err(e)?, unit())?
        }
        "costlier" => {
            let verify = CNode::jet(ctx, &simplicityhl::simplicity::jet::Elements::Bip0340Verify);
            sel(w(), CNode::comp(&fail(1), &verify).map_err(e)?, unit())?
        }
        "root" => sel(w(), then_unit(fail(1))?, CNode::comp(&unit(), &fail(2)).map_err(e)?)?,
        "unwrap-right" => unwrap_r(w())?,
        "unwrap-left" => {
            let a = CNode::assertl(&CNode::take(&iden()), fail_root).map_err(e)?;
            CNode::comp(&CNode::pair(&w(), &unit()).map_err(e)?, &a).map_err(e)?
        }
        "shared" => CNode::comp(&unwrap_r(w())?, &unwrap_r(w())?).map_err(e)?,
        "other-hash" => {
            let a = CNode::assertl(&unit(), simplicityhl::simplicity::Cmr::unit()).map_err(e)?;
            CNode::comp(&CNode::pair(&w(), &unit()).map_err(e)?, &a).map_err(e)?
        }
        "half-right" => {
            let a = CNode::assertr(fail_root, &then_unit(fail(1))?).map_err(e)?;
            let x = CNode::comp(&CNode::pair(&w(), &unit()).map_err(e)?, &a).map_err(e)?;
            sel(w(), CNode::comp(&unit(), &x).map_err(e)?, unit())?
        }
        "half-left" => {
            let a = CNode::assertl(&then_unit(fail(1))?, fail_root).map_err(e)?;
            let x = CNode::comp(&CNode::pair(&w(), &unit()).map_err(e)?, &a).map_err(e)?;
            sel(w(), CNode::comp(&unit(), &x).map_err(e)?, unit())?
        }
        // comp(pair(pair(... pair(x, x) ...)), unit) with x a 256-bit word:
        // 33 nodes whose type doubles 30 times, past 2^32 bits.
        "doubling" => {
            let mut bytes = [0u8; 32];
            bytes[31] = 7;
            let mut x = CNode::const_word(ctx, simplicityhl::simplicity::Word::u256(bytes));
            for _ in 0..30 {
                x = CNode::pair(&x, &x).map_err(e)?;
            }
            then_unit(x)?
        }
        // A witness of 2^30 units: d(0) = comp(version, unit) takes unit, and
        // d(k) = pair(take d(k-1), drop d(k-1)) takes two of what d(k-1) takes.
        "units" => {
            let version = CNode::jet(ctx, &simplicityhl::simplicity::jet::Elements::Version);
            let mut d = then_unit(version)?;
            for _ in 0..30 {
                d = CNode::pair(&CNode::take(&d), &CNode::drop_(&d)).map_err(e)?;
            }
            then_unit(CNode::comp(&w(), &d).map_err(e)?)?
        }
        // The failing arm alone fixes the type W chooses with to carry a field
        // element: the cost program hides that arm and infers the type again.
        "narrowing" => {
            let zero = CNode::jet(ctx, &simplicityhl::simplicity::jet::Elements::FeIsZero);
            let failing = CNode::comp(&CNode::take(&zero), &CNode::fail(ctx, FailEntropy::ZERO)).map_err(e)?;
            sel(w(), CNode::take(&unit()), failing)?
        }
        // Two bool witnesses, each read by a case of its own.
        "two-bools" => {
            let q = CNode::case(&unit(), &unit()).map_err(e)?;
            let dq = CNode::drop_(&q);
            CNode::comp(
                &CNode::pair(&w(), &CNode::pair(&w(), &unit()).map_err(e)?).map_err(e)?,
                &CNode::case(&dq, &dq).map_err(e)?,
            )
            .map_err(e)?
        }
        _ => return Err(format!("no shape {kind}")),
    })
}

fn built_program(kind: &str) -> Result<Vec<u8>, String> {
    simplicityhl::simplicity::types::Context::with_context(|ctx| {
        let root = shape(kind, &ctx)?;
        let commit = root.finalize_types().map_err(|e| format!("{kind}: {e}"))?;
        Ok(commit.to_vec_without_witness())
    })
}

/// A program vector from bytes: what a reader reproduces, or the reason it
/// refuses the program.
fn bytes_vector(name: &str, program: &[u8], names: &[&str], refused: Option<&str>) -> Result<Value, String> {
    if let Some(why) = refused {
        let err = match read_program(program) {
            Ok(_) => return Err(format!("{name}: read")),
            Err(e) => e,
        };
        if !err.contains(why) {
            return Err(format!("{name}: refused for {err}"));
        }
        return Ok(json!({"name": name, "program": base64_encode(program), "refused": why}));
    }
    let facts = read_program(program)?;
    if facts.witness_types.len() != names.len() {
        return Err(format!("{name}: {} witness nodes", facts.witness_types.len()));
    }
    let nodes: Vec<Value> = names
        .iter()
        .zip(&facts.witness_types)
        .map(|(n, t)| Ok(json!({"name": n, "structure": structure_brief(t)?})))
        .collect::<Result<_, String>>()?;
    Ok(json!({
        "name": name,
        "program": base64_encode(program),
        "cmr": facts.cmr,
        "witness_nodes": nodes,
        "cost_milli": facts.cost_milli,
        "max_cost_wu": facts.cost_milli.div_ceil(1000),
        "fail_at_zero_milli": facts.fail_at_zero_milli,
    }))
}

const DEBUG: &str = "fn main() {
    let x: u32 = witness::X;
    assert!(jet::eq_32(x, 1));
}
";

fn cost_and_hidden_vectors() -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for (kind, name) in [
        ("comp-left", "a fail as comp's left child: its arm is hidden in the cost program"),
        ("comp-right", "a fail as comp's right child"),
        ("pair-left", "a fail as pair's left child"),
        ("pair-right", "a fail as pair's right child"),
        ("injl", "a fail under injl"),
        ("injr", "a fail under injr"),
        ("take", "a fail under take"),
        ("drop", "a fail under drop"),
    ] {
        out.push(bytes_vector(name, &built_program(kind)?, &["W"], None)?);
    }
    out.push(bytes_vector(
        "a case both of whose arms cannot succeed: the hiding moves out to the arm that holds it",
        &built_program("outward")?,
        &["W", "W2"],
        None,
    )?);
    let costlier = bytes_vector(
        "a never-running arm that costs more than its sibling: a fail costed at 0 gives a larger number",
        &built_program("costlier")?,
        &["W"],
        None,
    )?;
    if costlier["fail_at_zero_milli"].as_u64() <= costlier["cost_milli"].as_u64() {
        return Err("the costlier arm does not cost more at 0".into());
    }
    out.push(costlier);
    let narrowing = bytes_vector(
        "the failing arm alone gives W's left arm a field element: the cost program, its types \
         inferred again, costs 702; with the committed types and a fail at 0 it costs 1,583",
        &built_program("narrowing")?,
        &["W"],
        None,
    )?;
    if narrowing["cost_milli"] != 702 || narrowing["fail_at_zero_milli"] != 1583 {
        return Err(format!("the narrowing program costs {narrowing}"));
    }
    out.push(narrowing);
    out.push(bytes_vector(
        "33 nodes whose type doubles 30 times: the cost saturates at 4,294,967,295",
        &built_program("doubling")?,
        &[],
        None,
    )?);
    out.push(bytes_vector(
        "a witness of 2^30 units from about 90 nodes: its structure is written by its root",
        &built_program("units")?,
        &["T"],
        None,
    )?);
    out.push(bytes_vector(
        "a root that cannot succeed: there is no cost program, and the program is refused",
        &built_program("root")?,
        &[],
        Some("cannot succeed"),
    )?);
    out.push(bytes_vector(
        "the compiler's unwrap: assertr with the root of a fail of zero entropy, read",
        &built_program("unwrap-right")?,
        &["W"],
        None,
    )?);
    out.push(bytes_vector(
        "the compiler's unwrap_left: assertl with the root of a fail of zero entropy, read",
        &built_program("unwrap-left")?,
        &["W"],
        None,
    )?);
    out.push(bytes_vector(
        "two unwraps: one hidden node shared by two cases, read",
        &built_program("shared")?,
        &["W", "W"],
        None,
    )?);
    out.push(bytes_vector(
        "a hidden node whose root is not a fail's: refused",
        &built_program("other-hash")?,
        &[],
        Some("is not a fail's"),
    )?);
    out.push(bytes_vector(
        "an assertr whose visible arm cannot succeed, under an outer case: the outer arm is hidden",
        &built_program("half-right")?,
        &["W", "W"],
        None,
    )?);
    out.push(bytes_vector(
        "an assertl whose visible arm cannot succeed, under an outer case: the outer arm is hidden",
        &built_program("half-left")?,
        &["W", "W"],
        None,
    )?);
    let debug = crate::template(DEBUG)?
        .instantiate(Arguments::default(), true)?
        .commit()
        .to_vec_without_witness();
    let mut v = bytes_vector(
        "a program compiled with debug symbols: its hidden nodes are debug symbols, refused",
        &debug,
        &[],
        Some("is not a fail's"),
    )?;
    v["source"] = DEBUG.into();
    out.push(v);
    Ok(out)
}

fn programs() -> Result<Value, String> {
    let w4 = [("A", "Pubkey"), ("B", "Pubkey"), ("X", "u64"), ("Y", "u64")];
    let a = program_vector("two Pubkey and two u64 witnesses in a nested expression", NESTED, &w4)?;
    let b = program_vector(
        "the same with A and B, and X and Y, swapped in the source",
        NESTED_SWAPPED,
        &w4,
    )?;
    if a["program"] != b["program"] || a["cmr"] != b["cmr"] || a["witness_nodes"] == b["witness_nodes"] {
        return Err("swapping same-typed names should move the names alone".into());
    }
    let t = program_vector(
        "a witness of nested tuple type",
        TUPLE,
        &[("T", "((u8,u16),(bool,(u32,u64)))")],
    )?;
    let partial = program_vector(
        "a witness part the program never reads: its type is inferred as unit",
        TUPLE_PARTIAL,
        &[("T", "((),(bool,(u32,())))")],
    )?;
    let mut all = vec![a, b, t, partial];
    all.extend(cost_and_hidden_vectors()?);
    Ok(json!({
        "vectors": "programs",
        "about": "Simplicity programs, as version 3 carries them. A reader decodes each program \
                  (standard base64, then the program without witness data, with the Elements \
                  jets), and reproduces its commitment root (cmr), the structure of each witness \
                  node's type in the order the encoding lists the nodes, its cost bound in milli \
                  weight units, and max_cost_wu (that bound divided by 1,000, rounded up). The \
                  names come from the compiler, and a reader takes them as given: the first two \
                  programs are one program, whose witness_nodes name its nodes differently. \
                  source is the SimplicityHL each was compiled from, for reference. The carried \
                  templates' programs are the vectors of templates/*/descriptor.v3.json. A witness \
                  node's type is what the program does with it, so a part the program never \
                  reads is unit, and the declared type says so. cost_milli is the bound of \
                  the cost program: every case with exactly one arm that cannot succeed has \
                  that arm hidden, the types inferred again; fail_at_zero_milli is the bound \
                  of the committed program with each fail at 0, never smaller and not \
                  max_cost_wu. A program with refused is refused, for a reason containing it. \
                  The programs after the SimplicityHL ones are built node by node, W and W2 \
                  being the witnesses that choose an arm.",
        "programs": all,
    }))
}

// ---------------------------------------------------------------------------
// Fixture contracts for the stack, following and the walk

/// A counter's program. `variant`: `bool` selects by a `bool`; `either` by an
/// `Either<(),Signature>` whose `withdraw` arm carries the owner's signature;
/// `late` reads `NEW_COUNT` before the match, so a `withdraw` spend reaches it
/// with no reader.
fn counter_source(variant: &str) -> String {
    let (top, take) = match variant {
        "either" => ("Left(u: ())", "Right(sig: Signature)"),
        _ => ("false", "true"),
    };
    let verify = if variant == "either" {
        "jet::bip_0340_verify((owner, jet::sig_all_hash()), sig);"
    } else {
        "jet::bip_0340_verify((owner, jet::sig_all_hash()), witness::SIG);"
    };
    let (early, inner) = if variant == "late" {
        ("    let next: u32 = witness::NEW_COUNT;\n", "")
    } else {
        ("", "            let next: u32 = witness::NEW_COUNT;\n")
    };
    let junk = "";
    format!(
        "fn main() {{
    let owner: Pubkey = witness::OWNER;
    let count: u32 = witness::COUNT;
{junk}{early}    let ctx: Ctx8 = jet::sha_256_ctx_8_add_32(jet::tapdata_init(), owner);
    let ctx: Ctx8 = jet::sha_256_ctx_8_add_4(ctx, count);
    assert!(jet::eq_256(jet::sha_256_ctx_8_finalize(ctx), unwrap(jet::tappath(0))));
    match witness::PATH {{
        {top} => {{
{inner}            let (carry, sum): (bool, u32) = jet::add_32(count, 1);
            assert!(jet::eq_32(sum, next));
        }},
        {take} => {{
            {verify}
        }},
    }}
}}
"
    )
}

/// Seals a fixture descriptor whose leaf `main` compiles from `source`; the
/// source stays in the vector file, not beside the descriptor.
fn seal_fixture(mut d: Value, source: &str) -> Result<Value, String> {
    seal_value(&mut d, &mut |_| Ok(source.to_string()))?;
    fn strip(n: &mut Value) {
        if let Some(c) = n.get_mut("branch").and_then(Value::as_array_mut) {
            c.iter_mut().for_each(strip);
        } else if let Some(s) = n.get_mut("simplicity").and_then(Value::as_object_mut) {
            s.remove("source");
        }
    }
    strip(&mut d["template"]["tree"]);
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    Descriptor3::from_value(&d)?;
    Ok(d)
}

/// The counter's descriptor: anyone moves it on by one (`top_up`), its owner
/// closes it (`withdraw`).
fn counter(variant: &str) -> Result<(Value, String), String> {
    let source = counter_source(variant);
    let (path_ty, top, take) = match variant {
        "either" => ("Either<(),Signature>", "left", "right"),
        _ => ("bool", "false", "true"),
    };
    let mut witness = vec![
        json!({"name": "OWNER", "type": "Pubkey", "source": "param:OWNER"}),
        json!({"name": "COUNT", "type": "u32", "source": "slot:COUNT"}),
        json!({"name": "PATH", "type": path_ty, "source": "spender"}),
        json!({"name": "NEW_COUNT", "type": "u32", "source": "spender", "label": "The next count"}),
    ];
    let mut withdraw = json!({
        "name": "withdraw", "leaf": "main", "who": "the owner",
        "effect": "Closes the counter.",
        "select": {"witness": "PATH", "branch": [take]},
        "continues": {"slots": {"COUNT": "witness:NEW_COUNT"}},
    });
    if variant != "either" {
        witness.push(json!({"name": "SIG", "type": "Signature", "source": "signature:sig_all_hash:OWNER"}));
        withdraw["signer"] = "SIG".into();
    }
    let d = json!({
        "descriptor": 3,
        "template": {
            "name": format!("vectors/counter-{variant}"),
            "version": 1,
            "summary": "A counter: anyone moves it on by one; its owner closes it.",
            "internal_key": crate::descriptor::NUMS_KEY,
            "params": [{"name": "OWNER", "type": "Pubkey", "role": "pubkey", "label": "Owner"}],
            "slots": [{"name": "COUNT", "type": "u32", "role": "number", "label": "Count"}],
            "budget": {"per_witness_byte": 4, "offset": 50, "max": 4000050},
            "tree": {"branch": [
                {"leaf": "main", "simplicity": {
                    "program": "", "cmr": "", "max_cost_wu": 0, "witness": witness,
                    "witness_nodes": [], "source": "counter.simf"}},
                {"leaf": "state", "data": ["OWNER", "COUNT"]},
            ]},
            "paths": [
                {"name": "top_up", "leaf": "main", "who": "anyone",
                 "effect": "Moves the counter on by one.",
                 "select": {"witness": "PATH", "branch": [top]},
                 "continues": {"slots": {"COUNT": "witness:NEW_COUNT"}}},
                withdraw,
            ],
        },
        "template_hash": "",
        "chains": [{"name": "elementsregtest", "genesis": null, "bech32_hrp": "ert"}],
    });
    Ok((seal_fixture(d, &source)?, source))
}

/// `comp(pair(J, N), comp(comp(pair(drop iden, comp(unit, word 42)), eq_32),
/// verify))`: N must be 42, and J is never read.
fn merge_program<'b>(ctx: &simplicityhl::simplicity::types::Context<'b>, values: Option<(SValue, SValue)>) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::jet::Elements;
    use simplicityhl::simplicity::node::{CoreConstructible, JetConstructible, WitnessConstructible};
    let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
    let (jv, nv) = match values {
        Some((a, b)) => (Some(a), Some(b)),
        None => (None, None),
    };
    let j = CNode::witness(ctx, jv);
    let n = CNode::witness(ctx, nv);
    let word = CNode::const_word(ctx, simplicityhl::simplicity::Word::u32(42));
    let forty_two = CNode::comp(&CNode::unit(ctx), &word).map_err(e)?;
    let both = CNode::pair(&CNode::drop_(&CNode::iden(ctx)), &forty_two).map_err(e)?;
    let eq = CNode::comp(&both, &CNode::jet(ctx, &Elements::Eq32)).map_err(e)?;
    let body = CNode::comp(&eq, &CNode::jet(ctx, &Elements::Verify)).map_err(e)?;
    CNode::comp(&CNode::pair(&j, &n).map_err(e)?, &body).map_err(e)
}

/// A keyless template whose one path continues its slot from `N`.
fn merge_fixture() -> Result<Value, String> {
    let program = simplicityhl::simplicity::types::Context::with_context(|ctx| -> Result<Vec<u8>, String> {
        let root = merge_program(&ctx, None)?;
        Ok(root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
    })?;
    let facts = read_program(&program)?;
    let mut d = json!({
        "descriptor": 3,
        "template": {
            "name": "vectors/merge",
            "version": 1,
            "summary": "A count anyone moves to 42; it never reads J.",
            "internal_key": crate::descriptor::NUMS_KEY,
            "params": [],
            "slots": [{"name": "COUNT", "type": "u32", "role": "number", "label": "Count"}],
            "budget": {"per_witness_byte": 4, "offset": 50, "max": 4000050},
            "tree": {"branch": [
                {"leaf": "main", "simplicity": {
                    "program": base64_encode(&program), "cmr": facts.cmr,
                    "max_cost_wu": facts.cost_milli.div_ceil(1000),
                    "witness": [
                        {"name": "J", "type": "()", "source": "spender"},
                        {"name": "N", "type": "u32", "source": "spender"},
                    ],
                    "witness_nodes": ["J", "N"]}},
                {"leaf": "state", "data": ["COUNT"]},
            ]},
            "paths": [{"name": "move", "leaf": "main", "who": "anyone", "effect": "Moves the count to N.",
                       "continues": {"slots": {"COUNT": "witness:N"}}}],
        },
        "template_hash": "",
        "chains": [{"name": "elementsregtest", "genesis": null, "bech32_hrp": "ert"}],
    });
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    Descriptor3::from_value(&d)?;
    Ok(d)
}

/// The honest spend of the merge fixture: J unit, N 42.
fn merge_spend() -> Result<Arc<RedeemNode>, String> {
    simplicityhl::simplicity::types::Context::with_context(|ctx| {
        let root = merge_program(&ctx, Some((SValue::unit(), SValue::u32(42))))?;
        root.finalize_unpruned().map_err(|e| e.to_string())
    })
}

/// `comp(pair(X, X'), comp(le_32, verify))`: two witness nodes, both named X.
fn twice_program<'b>(ctx: &simplicityhl::simplicity::types::Context<'b>, values: Option<(SValue, SValue)>) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::jet::Elements;
    use simplicityhl::simplicity::node::{CoreConstructible, JetConstructible, WitnessConstructible};
    let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
    let (a, b) = match values {
        Some((a, b)) => (Some(a), Some(b)),
        None => (None, None),
    };
    let le = CNode::comp(&CNode::jet(ctx, &Elements::Le32), &CNode::jet(ctx, &Elements::Verify)).map_err(e)?;
    let x = CNode::pair(&CNode::witness(ctx, a), &CNode::witness(ctx, b)).map_err(e)?;
    CNode::comp(&x, &le).map_err(e)
}

/// A template whose program reads one witness name in two places.
fn twice() -> Result<Value, String> {
    let program = simplicityhl::simplicity::types::Context::with_context(|ctx| -> Result<Vec<u8>, String> {
        Ok(twice_program(&ctx, None)?.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
    })?;
    let facts = read_program(&program)?;
    let mut d = json!({
        "descriptor": 3,
        "template": {
            "name": "vectors/twice",
            "version": 1,
            "summary": "Reads one witness name in two places.",
            "internal_key": crate::descriptor::NUMS_KEY,
            "params": [], "slots": [],
            "budget": {"per_witness_byte": 4, "offset": 50, "max": 4000050},
            "tree": {"leaf": "main", "simplicity": {
                "program": base64_encode(&program), "cmr": facts.cmr,
                "max_cost_wu": facts.cost_milli.div_ceil(1000),
                "witness": [{"name": "X", "type": "u32", "source": "spender"}],
                "witness_nodes": ["X", "X"]}},
            "paths": [{"name": "spend", "leaf": "main", "who": "anyone", "effect": "Spends it."}],
        },
        "template_hash": "",
        "chains": [{"name": "elementsregtest", "genesis": null, "bech32_hrp": "ert"}],
    });
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    Descriptor3::from_value(&d)?;
    Ok(d)
}

fn twice_spend(a: u32, b: u32) -> Result<Arc<RedeemNode>, String> {
    simplicityhl::simplicity::types::Context::with_context(|ctx| {
        twice_program(&ctx, Some((SValue::u32(a), SValue::u32(b))))?
            .finalize_unpruned()
            .map_err(|e| e.to_string())
    })
}

/// The fixture owner's key: the test key whose secret is 32 bytes of 0x01,
/// published here so that anyone can reproduce the vectors' signatures.
fn owner_key() -> Keypair {
    let sk = SecretKey::from_slice(&[1u8; 32]).expect("a key");
    Keypair::from_secret_key(&Secp256k1::new(), &sk)
}

fn owner_hex() -> String {
    hex(&owner_key().x_only_public_key().0.serialize())
}

type Strings = BTreeMap<String, String>;

/// A spend's transaction: the instance's coin at input 0, of `asset` and
/// `amount`, and outputs of (script, asset, amount).
struct Tx<'a> {
    asset: [u8; 32],
    amount: u64,
    outputs: &'a [(String, [u8; 32], u64)],
}

/// The environment of a spend of leaf `leaf` of an instance, its control block
/// and the leaf's root.
fn spend_env(
    d: &Value,
    leaf: &str,
    params: &Strings,
    slots: &Strings,
    tx: &Tx,
) -> Result<(ElementsEnv<Arc<Transaction>>, Vec<u8>, String), String> {
    let d3 = Descriptor3::from_value(d)?;
    let x = d3.model()?.derive(params, slots)?;
    let cb_hex = x.leaves[leaf].control_block.clone().ok_or("no control block")?;
    let cb_bytes = crate::descriptor::unhex_exact(&cb_hex, cb_hex.len() / 2)?;
    let cb = ControlBlock::from_slice(&cb_bytes).map_err(|e| e.to_string())?;
    let cmr_hex = d3
        .template
        .tree
        .leaves()
        .iter()
        .find_map(|(n, _)| match n {
            crate::descriptor3::Node3::Simplicity { name, leaf: l } if name == leaf => Some(l.cmr.clone()),
            _ => None,
        })
        .ok_or("no such Simplicity leaf")?;
    let cmr = Cmr::from_str(&cmr_hex).map_err(|e| e.to_string())?;
    let transaction = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::default(),
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::MAX,
            asset_issuance: AssetIssuance::default(),
            witness: TxInWitness::default(),
        }],
        output: tx
            .outputs
            .iter()
            .map(|(s, a, v)| TxOut {
                asset: confidential::Asset::Explicit(AssetId::from_slice(a).expect("an id")),
                value: confidential::Value::Explicit(*v),
                nonce: confidential::Nonce::Null,
                script_pubkey: Script::from(crate::descriptor::unhex_exact(s, s.len() / 2).expect("hex")),
                witness: TxOutWitness::default(),
            })
            .collect(),
    };
    let utxo = ElementsUtxo {
        script_pubkey: Script::from(crate::descriptor::unhex_exact(&x.script_pubkey, 34)?),
        asset: confidential::Asset::Explicit(AssetId::from_slice(&tx.asset).expect("an id")),
        value: confidential::Value::Explicit(tx.amount),
    };
    let genesis = BlockHash::from_str(GENESIS).map_err(|e| e.to_string())?;
    let env = ElementsEnv::new(Arc::new(transaction), vec![utxo], 0, cmr, cb, None, genesis);
    Ok((env, cb_bytes, cmr_hex))
}

/// Satisfies `source` with `values` (SimplicityHL value text by witness name;
/// `{SIG}` stands for the owner's signature over this spend), pruned for `env`.
fn satisfy(
    source: &str,
    values: &[(&str, String)],
    env: &ElementsEnv<Arc<Transaction>>,
) -> Result<Arc<RedeemNode>, String> {
    let sighash = env.c_tx_env().sighash_all().to_byte_array();
    let sig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(sighash), &owner_key())
        .serialize();
    let sig_text = format!("0x{}", hex(&sig));
    let compiled = crate::compile_expanded(source, Arguments::default())?;
    let types = compiled.witness_types();
    let mut map = std::collections::HashMap::new();
    for (name, text) in values {
        let wname = simplicityhl::str::WitnessName::from_str_unchecked(name);
        let ty = types.get(&wname).ok_or_else(|| format!("no witness {name}"))?.clone();
        let text = text.replace("{SIG}", &sig_text);
        let v = simplicityhl::Value::parse_from_str(&text, &ty).map_err(|e| format!("{name}: {e}"))?;
        map.insert(wname, v);
    }
    let satisfied = compiled.satisfy_with_env(WitnessValues::from(map), Some(env))?;
    Ok(Arc::clone(satisfied.redeem()))
}

fn stack_of(node: &RedeemNode, cmr_hex: &str, cb: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let (program, witness) = node.to_vec_with_witness();
    Ok(vec![witness, program, crate::descriptor::unhex_exact(cmr_hex, 32)?, cb.to_vec()])
}

/// The program of `root` built again: each witness occurrence's value from
/// `value_of` (by its place in post-order), and the witness nodes `merge`
/// names made one node, which carries the second's value.
fn rebuild(
    root: &RedeemNode,
    value_of: &dyn Fn(usize, &SValue) -> SValue,
    merge: Option<(*const RedeemNode, *const RedeemNode)>,
) -> Result<Arc<RedeemNode>, String> {
    use simplicityhl::simplicity::dag::{DagLike, InternalSharing};
    use simplicityhl::simplicity::node::{
        ConstructNode, CoreConstructible, Inner, JetConstructible, WitnessConstructible,
    };
    use simplicityhl::simplicity::types::Context;
    let mut values: HashMap<*const RedeemNode, SValue> = HashMap::new();
    let mut k = 0;
    for item in root.post_order_iter::<InternalSharing>() {
        if let Inner::Witness(v) = item.node.inner() {
            values.insert(item.node as *const RedeemNode, value_of(k, v));
            k += 1;
        }
    }
    Context::with_context(|ctx| {
        let mut built: HashMap<*const RedeemNode, Arc<ConstructNode>> = HashMap::new();
        let mut last = None;
        for item in root.post_order_iter::<InternalSharing>() {
            let n = item.node;
            let key = n as *const RedeemNode;
            let b = |c: &Arc<RedeemNode>| Arc::clone(&built[&(c.as_ref() as *const RedeemNode)]);
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let new: Arc<ConstructNode> = match n.inner() {
                Inner::Iden => Arc::<ConstructNode>::iden(&ctx),
                Inner::Unit => Arc::<ConstructNode>::unit(&ctx),
                Inner::InjL(c) => Arc::<ConstructNode>::injl(&b(c)),
                Inner::InjR(c) => Arc::<ConstructNode>::injr(&b(c)),
                Inner::Take(c) => Arc::<ConstructNode>::take(&b(c)),
                Inner::Drop(c) => Arc::<ConstructNode>::drop_(&b(c)),
                Inner::Comp(x, y) => Arc::<ConstructNode>::comp(&b(x), &b(y)).map_err(e)?,
                Inner::Pair(x, y) => Arc::<ConstructNode>::pair(&b(x), &b(y)).map_err(e)?,
                Inner::Case(x, y) => Arc::<ConstructNode>::case(&b(x), &b(y)).map_err(e)?,
                Inner::AssertL(x, h) => Arc::<ConstructNode>::assertl(&b(x), *h).map_err(e)?,
                Inner::AssertR(h, y) => Arc::<ConstructNode>::assertr(*h, &b(y)).map_err(e)?,
                Inner::Jet(j) => Arc::<ConstructNode>::jet(&ctx, j.as_ref()),
                Inner::Word(w) => Arc::<ConstructNode>::const_word(&ctx, w.shallow_clone()),
                Inner::Fail(f) => Arc::<ConstructNode>::fail(&ctx, *f),
                Inner::Witness(_) => match merge {
                    Some((from, to)) if key == from || key == to => {
                        let other = if key == from { to } else { from };
                        match built.get(&other) {
                            Some(shared) => Arc::clone(shared),
                            None => Arc::<ConstructNode>::witness(&ctx, Some(values[&to].shallow_clone())),
                        }
                    }
                    _ => Arc::<ConstructNode>::witness(&ctx, Some(values[&key].shallow_clone())),
                },
                Inner::Disconnect(..) => return Err("disconnect".to_string()),
            };
            built.insert(key, Arc::clone(&new));
            last = Some(new);
        }
        last.ok_or("an empty program")?
            .finalize_unpruned()
            .map_err(|e| format!("the rebuilt program does not finalize: {e}"))
    })
}

/// Runs a program on its spend's environment: the spend is valid.
fn runs(node: &RedeemNode, env: &ElementsEnv<Arc<Transaction>>) -> Result<(), String> {
    let mut mac = BitMachine::for_program(node).map_err(|e| format!("bit machine: {e}"))?;
    mac.exec(node, env).map(|_| ()).map_err(|e| format!("the spend does not run: {e}"))
}

fn counter_instance(count: u32) -> (Strings, Strings) {
    (
        BTreeMap::from([("OWNER".to_string(), owner_hex())]),
        BTreeMap::from([("COUNT".to_string(), format!("{count:08x}"))]),
    )
}

const ASSET: [u8; 32] = [7u8; 32];

/// A spend of a counter at 41, its `PATH` value text, and its stack.
fn counter_spend(
    d: &Value,
    source: &str,
    variant: &str,
    path: &str,
    outputs: &[String],
) -> Result<(Vec<Vec<u8>>, Arc<RedeemNode>, ElementsEnv<Arc<Transaction>>), String> {
    let (params, slots) = counter_instance(41);
    let outs: Vec<(String, [u8; 32], u64)> = outputs.iter().map(|s| (s.clone(), ASSET, 1000)).collect();
    let tx = Tx { asset: ASSET, amount: 1000 * outputs.len().max(1) as u64, outputs: &outs };
    let (env, cb, cmr) = spend_env(d, "main", &params, &slots, &tx)?;
    let mut values = vec![
        ("OWNER", format!("0x{}", owner_hex())),
        ("COUNT", "41".to_string()),
        ("NEW_COUNT", "42".to_string()),
        ("PATH", path.to_string()),
    ];
    if variant != "either" {
        values.push(("SIG", "{SIG}".to_string()));
    }
    let node = satisfy(source, &values, &env)?;
    Ok((stack_of(&node, &cmr, &cb)?, node, env))
}

fn hexes(stack: &[Vec<u8>]) -> Vec<String> {
    stack.iter().map(|i| hex(i)).collect()
}

fn next_json(n: &Next) -> Value {
    match n {
        Next::Found { output, slots } => json!({"output": output, "slots": slots}),
        Next::Unknown(why) => json!({"unknown": why}),
    }
}

/// The carried vault (`templates/pignus_vault`) and a `top_up` of its first
/// vector's instance: its collateral at input 0, and output 0 at its own
/// script holding one atom more.
fn vault_top_up() -> Result<(Value, Strings, Strings, Vec<Vec<u8>>, Vec<String>), String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/pignus_vault");
    let read = |f: &str| crate::descriptor::read_file_text(&root.join(f));
    let d = crate::descriptor::parse_json(&read("descriptor.v3.json")?)?;
    let v = crate::descriptor::parse_json(&read("vectors.v3.json")?)?;
    let inst = &v["addresses"][0];
    let to_map = |m: &Value| -> Strings {
        m.as_object().expect("an object").iter().map(|(k, x)| (k.clone(), x.as_str().expect("hex").to_string())).collect()
    };
    let (params, slots) = (to_map(&inst["params"]), to_map(&inst["slots"]));
    let spk = inst["script_pubkey"].as_str().expect("a script").to_string();
    let coll: [u8; 32] = crate::descriptor::unhex_exact(&params["COLL"], 32)?.try_into().expect("32");
    let outs = vec![(spk.clone(), coll, 1_000_001u64)];
    let tx = Tx { asset: coll, amount: 1_000_000, outputs: &outs };
    let (env, cb, cmr) = spend_env(&d, "vault", &params, &slots, &tx)?;
    let source = crate::expand(&read("pignus_vault.simf")?)?;
    let leaf = &d["template"]["tree"]["branch"][0]["simplicity"];
    let mut values = Vec::new();
    for w in leaf["witness"].as_array().expect("a list") {
        let name = w["name"].as_str().expect("a name");
        let src = w["source"].as_str().expect("a source");
        let hexv = params.get(name).or_else(|| slots.get(name));
        let text = match (src, hexv) {
            (_, Some(h)) if h.len() == 64 => format!("0x{h}"),
            (_, Some(h)) => u64::from_str_radix(h, 16).map_err(|e| e.to_string())?.to_string(),
            _ => "Left(Right(()))".to_string(),
        };
        values.push((name, text));
    }
    let node = satisfy(&source, &values, &env)?;
    runs(&node, &env)?;
    Ok((d, params, slots, stack_of(&node, &cmr, &cb)?, vec![spk]))
}

fn continues_and_walk() -> Result<(Value, Value), String> {
    let mut walk_ds = Vec::new();
    let mut cont_ds = Vec::new();
    let mut walks = Vec::new();
    let mut follows = Vec::new();
    let (params, slots) = counter_instance(41);
    let other = "0014".to_string() + &"ab".repeat(20);

    let mut walk_case = |name: &str, d: &Value, params: &Strings, slots: &Strings, stack: &[Vec<u8>]| -> Result<(), String> {
        let d3 = Descriptor3::from_value(d)?;
        let got = match walk_stack(&d3, params, slots, stack) {
            Ok((leaf, r)) => json!({"leaf": leaf, "values": r}),
            Err(e) => json!({"fails": e}),
        };
        walks.push(json!({
            "name": name, "descriptor": d["template"]["name"], "params": params, "slots": slots,
            "stack": hexes(stack), "reads": got,
        }));
        Ok(())
    };
    let mut follow_case = |name: &str, d: &Value, params: &Strings, slots: &Strings, stack: &[Vec<u8>], outputs: Vec<String>| -> Result<(), String> {
        let d3 = Descriptor3::from_value(d)?;
        let got = follow_stack(&d3, params, slots, stack, &outputs);
        follows.push(json!({
            "name": name, "descriptor": d["template"]["name"], "params": params, "slots": slots,
            "stack": hexes(stack), "outputs": outputs, "next": next_json(&got),
        }));
        Ok(())
    };

    // A bool selector: both cases read; following finds one output, none, two.
    let (dbool, sbool) = counter("bool")?;
    let next_spk = Descriptor3::from_value(&dbool)?.model()?.derive(&params, &counter_instance(42).1)?.script_pubkey;
    let (top_up, _, _) = counter_spend(&dbool, &sbool, "bool", "false", &[next_spk.clone()])?;
    let (withdraw, _, _) = counter_spend(&dbool, &sbool, "bool", "true", &[other.clone()])?;
    walk_case("bool selector, the false case (top_up)", &dbool, &params, &slots, &top_up)?;
    walk_case("bool selector, the true case (withdraw)", &dbool, &params, &slots, &withdraw)?;
    follow_case("top_up, one output carries the next state", &dbool, &params, &slots, &top_up, vec![other.clone(), next_spk.clone()])?;
    follow_case("top_up, no output carries it", &dbool, &params, &slots, &top_up, vec![other.clone()])?;
    follow_case("top_up, two outputs carry it", &dbool, &params, &slots, &top_up, vec![next_spk.clone(), other.clone(), next_spk.clone()])?;
    follow_case("withdraw, whose declaration names a witness its spend pruned away", &dbool, &params, &slots, &withdraw, vec![next_spk.clone(), other.clone()])?;

    // A selector that carries data in one arm: both cases read.
    let (deither, seither) = counter("either")?;
    let (either_top, _, _) = counter_spend(&deither, &seither, "either", "Left(())", &[other.clone()])?;
    let (either_take, _, _) = counter_spend(&deither, &seither, "either", "Right({SIG})", &[other.clone()])?;
    walk_case("Either<(),Signature> selector, the left case (top_up): the pruned arm's Signature is unit in the spend", &deither, &params, &slots, &either_top)?;
    walk_case("Either<(),Signature> selector, the right case (withdraw)", &deither, &params, &slots, &either_take)?;

    // The carried case: the vault's top_up prunes the liquidation arm's data.
    let (dvault, vparams, vslots, vstack, voutputs) = vault_top_up()?;
    walk_case("pignus/vault top_up: PATH's liquidation data is unit in the spend", &dvault, &vparams, &vslots, &vstack)?;
    follow_case("pignus/vault top_up: output 0 carries the same state", &dvault, &vparams, &vslots, &vstack, voutputs)?;

    // A reading that needs a value from a part that is unit in the spend.
    let (dlate, slate) = counter("late")?;
    let next_late = Descriptor3::from_value(&dlate)?.model()?.derive(&params, &counter_instance(42).1)?.script_pubkey;
    let (late_take, _, _) = counter_spend(&dlate, &slate, "late", "true", &[next_late.clone()])?;
    walk_case("withdraw reaches NEW_COUNT, whose only reader it prunes: NEW_COUNT reads as absent", &dlate, &params, &slots, &late_take)?;
    follow_case("withdraw takes its next COUNT from NEW_COUNT, unit in the spend: unknown", &dlate, &params, &slots, &late_take, vec![next_late.clone()])?;

    // A spend that merges two nodes of one root: J, never read, widens.
    let dmerge = merge_fixture()?;
    let mparams = Strings::new();
    let mslots = BTreeMap::from([("COUNT".to_string(), format!("{:08x}", 41))]);
    let next_merge = Descriptor3::from_value(&dmerge)?
        .model()?
        .derive(&mparams, &BTreeMap::from([("COUNT".to_string(), format!("{:08x}", 42))]))?
        .script_pubkey;
    let (menv, mcb, mcmr) = spend_env(&dmerge, "main", &mparams, &mslots, &Tx { asset: ASSET, amount: 1000, outputs: &[(next_merge.clone(), ASSET, 1000)] })?;
    let honest_node = merge_spend()?;
    runs(&honest_node, &menv)?;
    let honest = stack_of(&honest_node, &mcmr, &mcb)?;
    let mut j_node = None;
    let mut n_node = None;
    for item in honest_node.as_ref().post_order_iter::<simplicityhl::simplicity::dag::InternalSharing>() {
        if let simplicityhl::simplicity::node::Inner::Witness(_) = item.node.inner() {
            if item.node.arrow().target.is_unit() {
                j_node = Some(item.node as *const RedeemNode);
            } else {
                n_node = Some(item.node as *const RedeemNode);
            }
        }
    }
    let merged = rebuild(&honest_node, &|_, v| v.shallow_clone(), Some((j_node.ok_or("no J node")?, n_node.ok_or("no N node")?)))?;
    runs(&merged, &menv)?;
    let mstack = stack_of(&merged, &mcmr, &mcb)?;
    if mstack == honest {
        return Err("the merged spend is the honest one".into());
    }
    walk_case("a keyless continuing spend, honest", &dmerge, &mparams, &mslots, &honest)?;
    walk_case("the same spend with J's node merged into N's: J, declared (), is u32 in the spend and reads as no value", &dmerge, &mparams, &mslots, &mstack)?;
    follow_case("the merged spend still follows", &dmerge, &mparams, &mslots, &mstack, vec![next_merge.clone()])?;

    // One witness name with two values in one spend.
    let dtwice = twice()?;
    let empty = Strings::new();
    let (tenv, tcb, tcmr) = spend_env(&dtwice, "main", &empty, &empty, &Tx { asset: ASSET, amount: 1000, outputs: &[(other.clone(), ASSET, 1000)] })?;
    let tnode = twice_spend(1, 1)?;
    runs(&tnode, &tenv)?;
    walk_case("X read twice with one value", &dtwice, &empty, &empty, &stack_of(&tnode, &tcmr, &tcb)?)?;
    let two = twice_spend(1, 2)?;
    runs(&two, &tenv)?;
    walk_case("X carrying 1 at one node and 2 at the other", &dtwice, &empty, &empty, &stack_of(&two, &tcmr, &tcb)?)?;

    // Failures of the walk.
    let mut s = top_up.clone();
    let n = s[1].len() - 1;
    s[1].truncate(n);
    walk_case("a pruned program cut one byte short", &dbool, &params, &slots, &s)?;
    let mut s = top_up.clone();
    s[1] = either_top[1].clone();
    s[0] = either_top[0].clone();
    walk_case("the pruned program of another program", &dbool, &params, &slots, &s)?;
    let mut s = top_up.clone();
    s[2] = either_top[2].clone();
    walk_case("a root that is not the leaf's", &dbool, &params, &slots, &s)?;
    let mut s = top_up.clone();
    let last = s[3].len() - 1;
    s[3][last] ^= 1;
    walk_case("a control block that reveals no leaf of the instance", &dbool, &params, &slots, &s)?;
    let mut s = top_up.clone();
    s[0].push(0);
    walk_case("witness data with a byte left over", &dbool, &params, &slots, &s)?;

    for (d, src) in [(&dbool, &sbool), (&deither, &seither), (&dlate, &slate)] {
        let entry = json!({"descriptor": d, "source": src});
        walk_ds.push(entry.clone());
        cont_ds.push(entry);
    }
    let entry = json!({"descriptor": dmerge, "built": "comp(pair(J, N), comp(comp(pair(drop iden, comp(unit, word 42)), eq_32), verify))"});
    walk_ds.push(entry.clone());
    cont_ds.push(entry);
    walk_ds.push(json!({"descriptor": dtwice, "built": "comp(pair(X, X), comp(le_32, verify))"}));
    walk_ds.push(json!({"descriptor": dvault, "file": "templates/pignus_vault/descriptor.v3.json"}));
    cont_ds.push(json!({"descriptor": dvault, "file": "templates/pignus_vault/descriptor.v3.json"}));

    let continues = json!({
        "vectors": "continues",
        "about": "Following a spent state (docs/descriptor.md, continues). descriptors holds \
                  fixture contracts (with the source each was compiled from) and the carried \
                  vault; each case names one, its instance (params and slots), its input's \
                  witness stack (witness values, pruned program, root, control block) and the \
                  output scripts of its transaction. A follower reads the witness values, picks \
                  the path, builds the next slots, derives the next script, and reports the one \
                  output that carries it, or that the next state is unknown (the reason is for \
                  people; a reader matches output and slots, or unknown).",
        "descriptors": cont_ds,
        "cases": follows,
    });
    let walk = json!({
        "vectors": "walk",
        "about": "Reading a spent state's witness values (docs/descriptor.md). descriptors holds \
                  fixture contracts and the carried vault; each case names one and its instance. \
                  A reader checks the spend's leaf, decodes the pruned program with its witness \
                  data, walks it beside the template's program from the root, checks that each \
                  reached witness's type narrows its declared type, and reports each reached \
                  name's value, read under the spend's own type, or that the walk fails (the \
                  reason is for people; a reader matches the values, or a failure). A part that \
                  is unit in the spend where the declared type is not reads as {\"absent\": null}; \
                  a part unit in the declared type reads as null whatever its type in the spend.",
        "descriptors": walk_ds,
        "cases": walks,
    });
    Ok((continues, walk))
}

// ---------------------------------------------------------------------------
// Stacks and annexes

/// A program that hashes its witness through shared functions: `f(i)` calls
/// `f(i - 1)` twice, so each level doubles the cost while the program grows
/// by a few bytes. `levels` are the functions applied in turn.
fn shared_source(levels: &[usize]) -> String {
    let mut s = String::from(
        "fn f0(h: u256) -> u256 {\n    jet::sha_256_ctx_8_finalize(jet::sha_256_ctx_8_add_32(jet::sha_256_ctx_8_init(), h))\n}\n",
    );
    for i in 1..12 {
        s.push_str(&format!("fn f{i}(h: u256) -> u256 {{\n    f{}(f{}(h))\n}}\n", i - 1, i - 1));
    }
    s.push_str("fn main() {\n    let pad: u256 = witness::PAD;\n    let h: u256 = pad;\n");
    for l in levels {
        s.push_str(&format!("    let h: u256 = f{l}(h);\n"));
    }
    s.push_str("    assert!(jet::eq_256(h, h));\n}\n");
    s
}

fn stack_case(name: &str, source: &str) -> Result<Value, String> {
    let compiled = crate::compile_expanded(source, Arguments::default())?;
    let mut map = std::collections::HashMap::new();
    let wname = simplicityhl::str::WitnessName::from_str_unchecked("PAD");
    let ty = compiled.witness_types().get(&wname).ok_or("no PAD")?.clone();
    map.insert(
        wname,
        simplicityhl::Value::parse_from_str(&format!("0x{}", "5a".repeat(32)), &ty).map_err(|e| e.to_string())?,
    );
    let satisfied = compiled.satisfy(WitnessValues::from(map))?;
    let (program, witness) = satisfied.redeem().to_vec_with_witness();
    let cmr = crate::cmr_hex(&compiled);
    let mut cb = vec![0xbe];
    cb.extend(crate::descriptor::unhex_exact(crate::descriptor::NUMS_KEY, 32)?);
    let items = vec![witness, program.clone(), crate::descriptor::unhex_exact(&cmr, 32)?, cb];
    let cost_milli = crate::descriptor3::read_pruned_cost(&items[0], &items[1])?;
    let cost_wu = cost_milli.div_ceil(1000);
    let annex = annex_for(&items, cost_wu)?;
    let mut full = items.clone();
    if let Some(a) = &annex {
        full.push(a.clone());
    }
    Ok(json!({
        "name": name,
        "stack": hexes(&items),
        "size": stack_size(&items),
        "budget": stack_budget(&items),
        "cost_milli": cost_milli,
        "cost_wu": cost_wu,
        "annex": annex.as_ref().map(|a| hex(a)),
        "annex_length": annex.as_ref().map_or(0, Vec::len),
        "final_size": stack_size(&full),
        "final_budget": stack_budget(&full),
    }))
}

fn stacks() -> Result<Value, String> {
    let mut cases = Vec::new();
    for (name, levels, want) in [
        ("no annex: the witness covers the cost", &[][..], 0usize..=0),
        ("an annex of one byte, the tag alone", &[0, 1, 2, 7][..], 1..=1),
        ("an annex longer than 252 bytes, whose length prefix is three bytes", &[9][..], 253..=100_000),
    ] {
        let src = shared_source(levels);
        let mut v = stack_case(name, &src)?;
        let len = v["annex_length"].as_u64().expect("a length") as usize;
        if !want.contains(&len) {
            return Err(format!("{name}: the annex is {len} bytes"));
        }
        v["source"] = src.into();
        cases.push(v);
    }
    Ok(json!({
        "vectors": "stacks",
        "about": "A Simplicity spend's witness stack and annex (docs/descriptor.md). stack is \
                  the four items: witness values, pruned program, root, control block. A reader \
                  reproduces the stack's serialized size and budget, the pruned program's cost \
                  bound (milli weight units, and weight units rounded up), the annex (null when \
                  none is needed), and the size and budget of the stack with the annex.",
        "cases": cases,
    }))
}

/// Every vector file, by name.
///
/// # Errors
/// When a vector cannot be built.
pub fn generate() -> Result<BTreeMap<&'static str, Value>, String> {
    let (continues, walk) = continues_and_walk()?;
    let mut out = BTreeMap::new();
    out.insert("types.json", types()?);
    out.insert("programs.json", programs()?);
    out.insert("stacks.json", stacks()?);
    out.insert("continues.json", continues);
    out.insert("walk.json", walk);
    out.insert("selectors.json", selectors()?);
    out.insert("hostile.json", hostile()?);
    Ok(out)
}

/// A descriptor whose one leaf reads two `bool` spender witnesses, A and B,
/// and whose two paths both select by A. The refusal corpus moves one path's
/// select to B: a leaf's paths select by one witness.
fn selectors() -> Result<Value, String> {
    let program = built_program("two-bools")?;
    let facts = read_program(&program)?;
    let mut d = json!({
        "descriptor": 3,
        "template": {
            "name": "vectors/selectors",
            "version": 1,
            "summary": "Two bool witnesses; the paths select by A.",
            "internal_key": crate::descriptor::NUMS_KEY,
            "params": [], "slots": [],
            "budget": {"per_witness_byte": 4, "offset": 50, "max": 4000050},
            "tree": {"leaf": "main", "simplicity": {
                "program": base64_encode(&program), "cmr": facts.cmr,
                "max_cost_wu": facts.cost_milli.div_ceil(1000),
                "witness": [
                    {"name": "A", "type": "bool", "source": "spender"},
                    {"name": "B", "type": "bool", "source": "spender"},
                ],
                "witness_nodes": ["A", "B"]}},
            "paths": [
                {"name": "first", "leaf": "main", "who": "anyone", "effect": "Spends it.",
                 "select": {"witness": "A", "branch": ["false"]}},
                {"name": "second", "leaf": "main", "who": "anyone", "effect": "Spends it.",
                 "select": {"witness": "A", "branch": ["true"]}},
            ],
        },
        "template_hash": "",
        "chains": [{"name": "elementsregtest", "genesis": null, "bech32_hrp": "ert"}],
    });
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    Descriptor3::from_value(&d)?;
    let mut two = d.clone();
    two["template"]["paths"][1]["select"]["witness"] = "B".into();
    two["template_hash"] = crate::descriptor::template_hash(&two["template"]).into();
    match Descriptor3::from_value(&two) {
        Err(e) if e.contains("select by more than one witness") => Ok(d),
        other => Err(format!("two selecting witnesses: {other:?}")),
    }
}

/// Writes every vector file into `dir`, or with `check` compares them.
///
/// # Errors
/// When a file differs (with `check`) or cannot be written.
/// At most `n` bytes of a file and one more; `None` when it cannot be read.
fn read_at_most(path: &std::path::Path, n: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path).ok()?.take((n as u64).saturating_add(1)).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

pub fn write(dir: &std::path::Path, check: bool) -> Result<String, String> {
    let all = generate()?;
    let mut differ = Vec::new();
    for (name, v) in &all {
        let path = dir.join(name);
        let text = pretty(v);
        if check {
            // At most the generated text's length and one byte more is read:
            // a longer file is one that differs, and is never read whole.
            // (`hostile.json` is larger than a descriptor file may be, so the
            // limit is the text compared, not `read_file`'s.)
            if read_at_most(&path, text.len()).as_deref() != Some(text.as_bytes()) {
                differ.push(name.to_string());
            }
        } else {
            std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    if !differ.is_empty() {
        return Err(format!("these vector files differ from what the generator gives: {differ:?}"));
    }
    Ok(format!("{} vector files {}", all.len(), if check { "match" } else { "written" }))
}

/// The serialization of a transaction, for vectors that carry one.
#[must_use]
pub fn tx_hex(tx: &Transaction) -> String {
    hex(&serialize(tx))
}

// ---------------------------------------------------------------------------
// Hostile inputs: each built to make a reader's work outgrow its input

fn hostile_word<'b>(ctx: &simplicityhl::simplicity::types::Context<'b>, k: u32) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
    let iden = || CNode::iden(ctx);
    let mut z = CNode::comp(
        &CNode::pair(&iden(), &iden()).map_err(e)?,
        &CNode::case(&CNode::drop_(&iden()), &CNode::drop_(&iden())).map_err(e)?,
    )
    .map_err(e)?;
    for _ in 0..k {
        z = CNode::pair(&CNode::take(&z), &CNode::drop_(&z)).map_err(e)?;
    }
    Ok(z)
}

/// Input a product of 2^k units, which holds no bits.
fn hostile_units<'b>(ctx: &simplicityhl::simplicity::types::Context<'b>, k: u32) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
    let mut z = CNode::iden(ctx);
    for _ in 0..k {
        z = CNode::pair(&CNode::take(&z), &CNode::drop_(&z)).map_err(e)?;
    }
    Ok(z)
}

/// `comp(comp(witness, z), unit)`: a witness whose type is z's input.
fn hostile_built<'b>(
    ctx: &simplicityhl::simplicity::types::Context<'b>,
    kind: &str,
    k: u32,
    value: Option<SValue>,
) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
    let z = match kind {
        "word" => hostile_word(ctx, k)?,
        "units" => hostile_units(ctx, k)?,
        _ => return Err(format!("no hostile shape {kind}")),
    };
    let w = CNode::comp(&CNode::witness(ctx, value), &z).map_err(e)?;
    CNode::comp(&w, &CNode::unit(ctx)).map_err(e)
}

fn hostile_program(kind: &str, k: u32) -> Result<Vec<u8>, String> {
    simplicityhl::simplicity::types::Context::with_context(|ctx| {
        Ok(hostile_built(&ctx, kind, k, None)?
            .finalize_types()
            .map_err(|e| format!("{kind}{k}: {e}"))?
            .to_vec_without_witness())
    })
}

/// A spend of `hostile_program(kind, k)`: its pruned program and witness
/// data, every bit of the word 1.
fn hostile_spend(kind: &str, k: u32) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut v = if kind == "word" { SValue::u1(1) } else { SValue::unit() };
    for _ in 0..k {
        v = SValue::product(v.shallow_clone(), v);
    }
    simplicityhl::simplicity::types::Context::with_context(|ctx| {
        Ok(hostile_built(&ctx, kind, k, Some(v))?
            .finalize_unpruned()
            .map_err(|e| format!("{kind}{k}: {e}"))?
            .to_vec_with_witness())
    })
}

/// Runs the generator's own work on a thread with a large stack: building a
/// program the readers refuse for its depth needs the library's recursion.
/// The readers never do this; only the vectors' generator does.
fn generator_stack<T: Send>(f: impl FnOnce() -> T + Send) -> Result<T, String> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(scope, f)
            .map_err(|e| e.to_string())?
            .join()
            .map_err(|_| "the generator's thread failed".to_string())
    })
}

/// The root of a program, from the library on the generator's stack, whether
/// or not a reader takes the program.
fn root_of(program: &[u8]) -> Result<String, String> {
    let p = program.to_vec();
    generator_stack(move || {
        CommitNode::decode::<_, simplicityhl::simplicity::jet::Elements>(simplicityhl::simplicity::BitIter::from(&p[..]))
            .map(|n| hex(n.cmr().as_ref()))
            .map_err(|e| e.to_string())
    })?
}

/// A Simplicity leaf's JSON: `program`, whose witnesses are `witness` (name,
/// type) and whose witness nodes are named `nodes`.
fn leaf_json(leaf: &str, program: &[u8], witness: &[(&str, &str)], nodes: &[&str]) -> Result<Value, String> {
    let cmr = root_of(program)?;
    let cost = read_program(program).map(|f| f.cost_milli.div_ceil(1000)).unwrap_or(0);
    Ok(json!({"leaf": leaf, "simplicity": {
        "program": base64_encode(program), "cmr": cmr,
        "max_cost_wu": cost,
        "witness": witness.iter().map(|(n, t)| json!({"name": n, "type": t, "source": "spender"})).collect::<Vec<_>>(),
        "witness_nodes": nodes}}))
}

/// A contract of `tree`, its paths one per Simplicity leaf.
fn contract(name: &str, tree: Value, leaves: &[&str], params: Value) -> Value {
    let mut d = json!({
        "descriptor": 3,
        "template": {
            "name": name, "version": 1, "summary": "Built to test a reader's limits.",
            "internal_key": crate::descriptor::NUMS_KEY,
            "params": params, "slots": [],
            "budget": {"per_witness_byte": 4, "offset": 50, "max": 4000050},
            "tree": tree,
            "paths": leaves.iter().map(|l| json!({"name": format!("spend_{l}"), "leaf": l, "who": "anyone", "effect": "Spends it."})).collect::<Vec<_>>(),
        },
        "template_hash": "",
        "chains": [{"name": "elementsregtest", "genesis": null, "bech32_hrp": "ert"}],
    });
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    d
}

/// A one-leaf contract: `program`, whose one witness T is written `ty`.
fn hostile_descriptor(name: &str, program: &[u8], ty: &str) -> Result<Value, String> {
    Ok(contract(name, leaf_json("main", program, &[("T", ty)], &["T"])?, &["main"], json!([])))
}

/// What a reader answers for a descriptor: `{"read": true}` or the refusal.
fn descriptor_answer(d: &Value) -> Value {
    match Descriptor3::from_value(d) {
        Ok(_) => json!({"read": true}),
        Err(e) => json!({"refused": reason(&e)}),
    }
}

/// What a reader answers for a descriptor's text.
fn text_answer(t: &str) -> Value {
    match Descriptor3::parse(t) {
        Ok(_) => json!({"read": true}),
        Err(e) => json!({"refused": reason(&e)}),
    }
}

/// The SHA-256 of a reading's values written as compact JSON, keys sorted.
fn values_digest(v: &Value) -> String {
    use simplicityhl::elements::hashes::sha256;
    hex(&sha256::Hash::hash(v.to_string().as_bytes()).to_byte_array())
}

/// `comp(comp(witness, z), unit)`, as committed.
fn witnessed<'b>(
    ctx: &simplicityhl::simplicity::types::Context<'b>,
    z: &CNode<'b>,
    value: Option<SValue>,
) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
    let w = CNode::comp(&CNode::witness(ctx, value), z).map_err(e)?;
    CNode::comp(&w, &CNode::unit(ctx)).map_err(e)
}

/// `comp(comp(witness, take^d(unit)), unit)`: its types `d + 1` levels deep,
/// its nodes `d + 3`.
pub(crate) fn deep_chain(d: usize) -> Result<Vec<u8>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let mut z = CNode::unit(&ctx);
            for _ in 0..d {
                z = CNode::take(&z);
            }
            Ok(witnessed(&ctx, &z, None)?.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
        })
    })?
}

/// `comp(p, p)` chained `n` times over `iden`: nodes `n + 1` deep, every type
/// `1 -> 1`.
fn comp_chain(n: usize) -> Result<Vec<u8>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let mut c = CNode::iden(&ctx);
            for _ in 0..n {
                c = CNode::comp(&c, &c).map_err(e)?;
            }
            Ok(c.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
        })
    })?
}

/// A balanced composition of `m` distinct projections, each `take`/`drop`
/// `len` times (the binary digits of its number): nodes about
/// `len + log2 m` deep, types about `m × len` deep. A program whose types
/// are far deeper than its nodes.
fn projections(m: usize, len: usize) -> Result<Vec<u8>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let mut parts: Vec<CNode> = Vec::with_capacity(m);
            for i in 0..m {
                let mut p = CNode::iden(&ctx);
                for b in 0..len {
                    p = if (i >> b) & 1 == 1 { CNode::drop_(&p) } else { CNode::take(&p) };
                }
                parts.push(p);
            }
            while parts.len() > 1 {
                let mut next = Vec::with_capacity(parts.len().div_ceil(2));
                for two in parts.chunks(2) {
                    next.push(match two {
                        [a, b] => CNode::comp(a, b).map_err(e)?,
                        [a] => a.clone(),
                        _ => return Err("no part".to_string()),
                    });
                }
                parts = next;
            }
            let z = parts.pop().ok_or("no part")?;
            Ok(witnessed(&ctx, &z, None)?.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
        })
    })?
}

/// A program at both type-depth limits: a witness of 8 bits, written 64
/// levels deep, beside a part whose type is exactly 512 levels deep
/// (`injl^511(unit)`). With `value`, its spend.
fn limits_program(value: Option<u8>) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let mut deep = CNode::unit(&ctx);
            for _ in 0..511 {
                deep = CNode::injl(&deep);
            }
            let deep = CNode::comp(&deep, &CNode::unit(&ctx)).map_err(e)?;
            let w = CNode::comp(&CNode::witness(&ctx, value.map(SValue::u8)), &hostile_word(&ctx, 3)?).map_err(e)?;
            let root = CNode::comp(&CNode::pair(&w, &deep).map_err(e)?, &CNode::unit(&ctx)).map_err(e)?;
            match value {
                None => Ok((root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness(), Vec::new())),
                Some(_) => Ok(root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness()),
            }
        })
    })?
}

/// The most nodes `max_bytes` hold within the node-depth limit: a witness of
/// 2^k bits read beside chains of `comp(p, p)` at most 900 long over
/// distinct bases (`iden`, then `comp(base, iden)`) on unit, composed at the
/// top. With `value`, its spend, the witness all ones.
fn widest_program(max_bytes: usize, k: u32, value: bool) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    const CHAIN: usize = 900;
    let build = move |n: usize| {
        generator_stack(move || {
            simplicityhl::simplicity::types::Context::with_context(|ctx| {
                let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
                let iden = CNode::iden(&ctx);
                let mut base = iden.clone();
                let mut tops: Vec<CNode> = Vec::new();
                let mut left = n;
                while left > 0 {
                    let len = left.min(CHAIN);
                    let mut c = base.clone();
                    for _ in 0..len {
                        c = CNode::comp(&c, &c).map_err(e)?;
                    }
                    tops.push(c);
                    left -= len;
                    base = CNode::comp(&base, &iden).map_err(e)?;
                }
                let z = hostile_word(&ctx, k)?;
                let mut all = iden.clone();
                for t in tops {
                    all = CNode::comp(&all, &t).map_err(e)?;
                }
                let v = value.then(|| {
                    let mut v = SValue::u1(1);
                    for _ in 0..k {
                        v = SValue::product(v.shallow_clone(), v);
                    }
                    v
                });
                // The witness read by the word's consumer, beside every chain on
                // unit, so the chains cost their overhead alone.
                let w = CNode::comp(&CNode::witness(&ctx, v), &z).map_err(e)?;
                let root = CNode::comp(&CNode::pair(&w, &all).map_err(e)?, &CNode::unit(&ctx)).map_err(e)?;
                if value {
                    Ok(root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness())
                } else {
                    Ok((root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness(), Vec::new()))
                }
            })
        })?
    };
    // The most chain nodes that fit: a search over the count.
    let (mut lo, mut hi) = (0usize, max_bytes * 8);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if build(mid)?.0.len() <= max_bytes {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    build(lo)
}

/// `comp(pair(J_1, pair(J_2, ... pair(J_m, comp(N, z)))), unit)`, `z`
/// fixing N to the 2^k-bit word: as committed, m + 1 witness nodes, the J
/// unconstrained and so unit. With `value`, its spend, in which every J is
/// N's one node (every witness node has one commitment root, so the root is
/// the template's): one value of 2^k bits, read once for each name.
fn merged_names(m: usize, k: u32, value: bool) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let v = value.then(|| {
                let mut v = SValue::u1(1);
                for _ in 0..k {
                    v = SValue::product(v.shallow_clone(), v);
                }
                v
            });
            let n = CNode::witness(&ctx, v);
            let mut x = CNode::comp(&n, &hostile_word(&ctx, k)?).map_err(e)?;
            for _ in 0..m {
                let j = if value { n.clone() } else { CNode::witness(&ctx, None) };
                x = CNode::pair(&j, &x).map_err(e)?;
            }
            let root = CNode::comp(&x, &CNode::unit(&ctx)).map_err(e)?;
            if value {
                Ok(root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness())
            } else {
                Ok((root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness(), Vec::new()))
            }
        })
    })?
}

/// `comp(pair(C, C), unit)`, `C = comp(W, z)` with `z` fixing W to a bit: as
/// committed, one `C` at both positions. With `split`, its spend that gives
/// the template's one `C` two nodes of its own, W 0 at one and 1 at the other
/// (the root is the template's).
fn split_program(split: bool) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let z = hostile_word(&ctx, 0)?;
            let root = if split {
                let a = CNode::comp(&CNode::witness(&ctx, Some(SValue::u1(0))), &z).map_err(e)?;
                let b = CNode::comp(&CNode::witness(&ctx, Some(SValue::u1(1))), &z).map_err(e)?;
                CNode::comp(&CNode::pair(&a, &b).map_err(e)?, &CNode::unit(&ctx)).map_err(e)?
            } else {
                return Ok((shared_template(), Vec::new()));
            };
            Ok(root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness())
        })
    })?
}

/// The template of [`split_program`], encoded by hand: the library's encoder
/// never shares a node above a witness node, and a reader takes one that
/// does. Nodes: W, iden, pair(iden, iden), drop iden, case(drop iden, drop
/// iden), z = comp(pair, case), C = comp(W, z), pair(C, C), unit, the root.
fn shared_template() -> Vec<u8> {
    let mut bits = Vec::new();
    let node = |bits: &mut Vec<bool>, tag: &[u8], kids: &[u64]| {
        bits.extend(tag.iter().map(|b| *b == 1));
        for k in kids {
            put_natural(bits, *k);
        }
    };
    put_natural(&mut bits, 10);
    node(&mut bits, &[0, 1, 1, 1], &[]); // 0 witness
    node(&mut bits, &[0, 1, 0, 0, 0], &[]); // 1 iden
    node(&mut bits, &[0, 0, 0, 1, 0], &[1, 1]); // 2 pair(1, 1)
    node(&mut bits, &[0, 0, 1, 1, 1], &[2]); // 3 drop(1)
    node(&mut bits, &[0, 0, 0, 0, 1], &[1, 1]); // 4 case(3, 3)
    node(&mut bits, &[0, 0, 0, 0, 0], &[3, 1]); // 5 comp(2, 4)
    node(&mut bits, &[0, 0, 0, 0, 0], &[6, 1]); // 6 comp(0, 5)
    node(&mut bits, &[0, 0, 0, 1, 0], &[1, 1]); // 7 pair(6, 6)
    node(&mut bits, &[0, 1, 0, 0, 1], &[]); // 8 unit
    node(&mut bits, &[0, 0, 0, 0, 0], &[2, 1]); // 9 comp(7, 8)
    pack(&bits)
}

/// A Simplicity leaf named `name` whose program writes the 16-bit word `i`:
/// each such leaf a distinct program of a few bytes.
fn word_leaf(name: &str, i: usize) -> Result<Value, String> {
    let prog = simplicityhl::simplicity::types::Context::with_context(|ctx| {
        use simplicityhl::simplicity::node::CoreConstructible;
        let word = simplicityhl::simplicity::Word::u16(u16::try_from(i).unwrap_or(0));
        let c = CNode::comp(&CNode::const_word(&ctx, word), &CNode::unit(&ctx)).map_err(|e| e.to_string())?;
        Ok::<_, String>(c.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
    })?;
    leaf_json(name, &prog, &[], &[])
}

/// A balanced tree of `leaves`.
fn balanced(mut level: Vec<Value>) -> Result<Value, String> {
    while level.len() > 1 {
        let mut next = Vec::new();
        for two in level.chunks(2) {
            next.push(match two {
                [a, b] => json!({"branch": [a, b]}),
                [a] => a.clone(),
                _ => return Err("no leaf".into()),
            });
        }
        level = next;
    }
    level.pop().ok_or_else(|| "no leaf".to_string())
}

/// A tree whose `target` leaf is `depth` levels deep: each level's other side
/// one filler leaf, but the top's, a balanced tree of the rest (no leaf
/// deeper than the target while the rest number at most 2^(depth - 1)).
fn deep_tree(target: Value, depth: usize, mut fillers: Vec<Value>) -> Result<Value, String> {
    if depth == 0 || fillers.len() < depth {
        return Err("too few fillers for the depth".into());
    }
    let singles = fillers.split_off(fillers.len() - (depth - 1));
    let mut node = target;
    for leaf in singles {
        node = json!({"branch": [leaf, node]});
    }
    Ok(json!({"branch": [balanced(fillers)?, node]}))
}

/// A contract of `program` whose witness nodes are J1..Jm, each written `()`,
/// then N, written `ty`.
fn merged_named(name: &str, program: &[u8], m: usize, ty: &str) -> Result<Value, String> {
    let names: Vec<String> = (1..=m).map(|i| format!("J{i}")).collect();
    let mut witness: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "()")).collect();
    witness.push(("N", ty));
    let mut nodes: Vec<&str> = names.iter().map(String::as_str).collect();
    nodes.push("N");
    Ok(contract(name, leaf_json("main", program, &witness, &nodes)?, &["main"], json!([])))
}

/// A small endomorphism not yet in `pool`: `comp(a, b)` of two members, the
/// pairs taken along the diagonals of their indices.
fn fresh_endo<'b>(pool: &mut Vec<CNode<'b>>, at: &mut (usize, usize)) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    loop {
        let (diag, x) = *at;
        let y = diag - x;
        *at = if x == diag { (diag + 1, 0) } else { (diag, x + 1) };
        if let (Some(a), Some(b)) = (pool.get(x).cloned(), pool.get(y).cloned()) {
            let n = CNode::comp(&a, &b).map_err(|e| e.to_string())?;
            pool.push(n.clone());
            return Ok(n);
        }
    }
}

/// The most nodes `max_bytes` hold in a program a spend can pay for: its
/// cost grows with its nodes, not with their sharing. A witness of 2^k bits
/// read beside chains, at most 600 long, of `comp(c, e)`, `e` a distinct
/// small endomorphism renewed every 64 nodes so each reference is short
/// (`comp(a, b)` of two earlier ones, pairs taken along the diagonals); the
/// chains joined by `pair`s on unit. With `value`, its spend.
fn widest_spendable(max_bytes: usize, k: u32, value: bool) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    const CHAIN: usize = 600;
    let build = move |n: usize| {
        generator_stack(move || {
            simplicityhl::simplicity::types::Context::with_context(|ctx| {
                let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
                let iden = CNode::iden(&ctx);
                let mut pool: Vec<CNode> = vec![iden.clone()];
                let mut at = (0usize, 0usize);
                let mut chains: Vec<CNode> = Vec::new();
                let mut made = 0usize;
                while made < n {
                    let len = (n - made).min(CHAIN);
                    let mut ladder = fresh_endo(&mut pool, &mut at)?;
                    let mut c = ladder.clone();
                    for i in 0..len {
                        if i % 64 == 63 {
                            ladder = fresh_endo(&mut pool, &mut at)?;
                        }
                        c = CNode::comp(&c, &ladder).map_err(e)?;
                    }
                    chains.push(c);
                    made += len;
                }
                while chains.len() > 1 {
                    let mut next = Vec::new();
                    for two in chains.chunks(2) {
                        next.push(match two {
                            [a, b] => CNode::pair(a, b).map_err(e)?,
                            [a] => a.clone(),
                            _ => return Err("no chain".to_string()),
                        });
                    }
                    chains = next;
                }
                let all = chains.pop().unwrap_or(iden);
                let z = hostile_word(&ctx, k)?;
                let v = value.then(|| {
                    let mut v = SValue::u1(1);
                    for _ in 0..k {
                        v = SValue::product(v.shallow_clone(), v);
                    }
                    v
                });
                let w = CNode::comp(&CNode::witness(&ctx, v), &z).map_err(e)?;
                let root = CNode::comp(&CNode::pair(&w, &all).map_err(e)?, &CNode::unit(&ctx)).map_err(e)?;
                if value {
                    Ok(root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness())
                } else {
                    Ok((root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness(), Vec::new()))
                }
            })
        })?
    };
    let (mut lo, mut hi) = (0usize, max_bytes * 8);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if build(mid)?.0.len() <= max_bytes {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    build(lo)
}

/// `n` witness nodes, each typed as 2^k units, side by side. With
/// `values`, its spend (no bits).
fn many_witnesses(n: usize, k: u32, values: bool) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let units = hostile_units(&ctx, k)?;
            let value = || {
                let mut v = SValue::unit();
                for _ in 0..k {
                    v = SValue::product(v.shallow_clone(), v);
                }
                v
            };
            let mut parts: Vec<CNode> = (0..n)
                .map(|_| CNode::comp(&CNode::witness(&ctx, values.then(value)), &units).map_err(e))
                .collect::<Result<_, _>>()?;
            while parts.len() > 1 {
                let mut next = Vec::new();
                for two in parts.chunks(2) {
                    next.push(match two {
                        [a, b] => CNode::pair(a, b).map_err(e)?,
                        [a] => a.clone(),
                        _ => return Err("no part".to_string()),
                    });
                }
                parts = next;
            }
            let root = CNode::comp(&parts.pop().ok_or("no part")?, &CNode::unit(&ctx)).map_err(e)?;
            if values {
                Ok(root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness())
            } else {
                Ok((root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness(), Vec::new()))
            }
        })
    })?
}

/// A contract of `program` whose `n` witness nodes are all named T, written `ty`.
fn many_named(name: &str, program: &[u8], ty: &str, n: usize) -> Result<Value, String> {
    let nodes = vec!["T"; n];
    Ok(contract(name, leaf_json("main", program, &[("T", ty)], &nodes)?, &["main"], json!([])))
}

/// `comp(w, unit)` over a witness that a chain of cases reads as
/// `Either<(),Either<(),...>>`, `k` deep: Z(0) = unit, Z(j) =
/// `comp(pair(iden, unit), case(unit, take(Z(j-1))))`.
fn either_chain_program(k: usize) -> Result<Vec<u8>, String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let mut z = CNode::unit(&ctx);
            for _ in 0..k {
                let p = CNode::pair(&CNode::iden(&ctx), &CNode::unit(&ctx)).map_err(e)?;
                let c = CNode::case(&CNode::unit(&ctx), &CNode::take(&z)).map_err(e)?;
                z = CNode::comp(&p, &c).map_err(e)?;
            }
            let w = CNode::comp(&CNode::witness(&ctx, None), &z).map_err(e)?;
            Ok(w.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
        })
    })?
}

/// A word of `2^log` bits, `comp(word, unit)`, its bits all ones.
fn word_program(log: u32) -> Result<Vec<u8>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    generator_stack(move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let bytes = vec![0xffu8; (1usize << log) / 8];
            let mut bits = simplicityhl::simplicity::BitIter::from(&bytes[..]);
            let w = simplicityhl::simplicity::Word::from_bits(&mut bits, log).map_err(|e| e.to_string())?;
            let root = CNode::comp(&CNode::const_word(&ctx, w), &CNode::unit(&ctx)).map_err(e)?;
            Ok(root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
        })
    })?
}

/// Writes a natural number as the encoding reads it.
fn put_natural(out: &mut Vec<bool>, n: u64) {
    let mut chain = vec![n];
    while let Some(&x) = chain.last() {
        if x <= 1 {
            break;
        }
        chain.push(u64::from(63 - x.leading_zeros()));
    }
    for _ in 1..chain.len() {
        out.push(true);
    }
    out.push(false);
    for x in chain.iter().rev().skip(1) {
        let len = 63 - x.leading_zeros();
        for i in (0..len).rev() {
            out.push((x >> i) & 1 == 1);
        }
    }
}

fn pack(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|c| c.iter().enumerate().fold(0u8, |acc, (i, b)| acc | (u8::from(*b) << (7 - i))))
        .collect()
}

/// A program of two nodes whose first is a word claiming `2^(n-1)` bits,
/// followed by `bytes` bytes of ones: the bits end long before the word.
fn claimed_word(n: u64, bytes: usize) -> Vec<u8> {
    let mut bits = Vec::new();
    put_natural(&mut bits, 2);
    bits.extend([true, false]);
    put_natural(&mut bits, n);
    bits.extend(std::iter::repeat(true).take(bytes * 8));
    pack(&bits)
}

/// The control block of a contract's leaf, from the version 2 model of its
/// tree, with no reader's check: a spend of a contract the limits refuse
/// still has its stack.
fn control_block_of(d: &Value, leaf: &str) -> Result<Vec<u8>, String> {
    fn conv(v: &Value) -> Result<crate::descriptor::Node, String> {
        use crate::descriptor::{Compiler, Node, SimplicityLeaf};
        if let Some(b) = v.get("branch").and_then(Value::as_array) {
            let (Some(l), Some(r)) = (b.first(), b.get(1)) else { return Err("a branch of two".into()) };
            return Ok(Node::Branch(Box::new(conv(l)?), Box::new(conv(r)?)));
        }
        let name = v["leaf"].as_str().ok_or("a leaf name")?.to_string();
        if let Some(s) = v.get("simplicity") {
            return Ok(Node::Simplicity {
                name,
                program: SimplicityLeaf {
                    source: "program.simf".into(),
                    source_sha256: "00".repeat(32),
                    compiler: Compiler { name: String::new(), version: String::new() },
                    cmr: s["cmr"].as_str().ok_or("a cmr")?.to_string(),
                    witness: Vec::new(),
                    max_cost_wu: 0,
                },
            });
        }
        if let Some(data) = v.get("data").and_then(Value::as_array) {
            return Ok(Node::Data {
                name,
                values: data.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            });
        }
        crate::descriptor::parse_node(&json!({"leaf": name, "tapscript": v["tapscript"]}), 0, "tree")
    }
    let t = &d["template"];
    let params: Vec<crate::descriptor::Param> = serde_json::from_value(t["params"].clone()).map_err(|e| e.to_string())?;
    let model = crate::descriptor::Model {
        internal_key: crate::descriptor::NUMS_KEY.to_string(),
        key_path: None,
        params: params.clone(),
        slots: Vec::new(),
        budget: crate::descriptor::SEQUENTIA_BUDGET,
        tree: conv(&t["tree"])?,
        paths: Vec::new(),
    };
    let values: Strings = params.iter().map(|p| (p.name.clone(), "00".repeat(crate::descriptor::type_width(&p.ty).unwrap_or(1)))).collect();
    let x = model.derive(&values, &Strings::new())?;
    let cb = x.leaves.get(leaf).and_then(|l| l.control_block.clone()).ok_or("no control block")?;
    crate::descriptor::unhex_exact(&cb, cb.len() / 2)
}

fn reason(msg: &str) -> String {
    for phrase in [
        "levels deep, over the limit of 512",
        "deep, over the limit of 1024",
        "levels, over the limit of 64",
        "levels, over the limit of 512",
        "leaves in all, over the limit of 512",
        "leaves, over the limit of 512",
        "wider than 262144 bits, over the limit of 262144",
        "steps, over the limit of",
        "for every name that reads it, more than the limit of 262144",
        "sharing is not maximal",
        "type variables, over the limit of 32768",
        "more than the limit of 147456",
        "more than the limit of 32768",
        "more than the limit of 65536",
        "more than the limit of 262144",
        "more than the limit of 100000",
        "over the limit of 32768",
        "nests deeper than 300 levels",
        "holds more than a file of 147456 bytes can",
        "witnesses, more than 256",
        "not the leaf's cmr",
        "not a Simplicity spend's",
        "the spend's control block is",
        "the spend's root is",
        "pruned cost",
        "the bits end early",
        "bytes left over",
        "not a Simplicity leaf of the instance",
        "types are infinite",
        "is not in the grammar",
    ] {
        if msg.contains(phrase) {
            return phrase.to_string();
        }
    }
    match msg.find("is of type ") {
        Some(i) => msg[i..].to_string(),
        None => msg.to_string(),
    }
}

/// A descriptor's text padded, in its summary, to exactly `bytes` bytes.
fn padded_text(d: &Value, bytes: usize) -> Result<String, String> {
    let mut d = d.clone();
    let base = serde_json::to_string(&d).map_err(|e| e.to_string())?.len();
    let pad = bytes.checked_sub(base).ok_or("the descriptor is already longer")?;
    let summary = format!("{}{}", d["template"]["summary"].as_str().unwrap_or(""), "x".repeat(pad));
    d["template"]["summary"] = summary.into();
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    let text = serde_json::to_string(&d).map_err(|e| e.to_string())?;
    if text.len() != bytes {
        return Err(format!("padded to {} bytes, not {bytes}", text.len()));
    }
    Ok(text)
}

#[allow(clippy::too_many_lines)]
fn hostile() -> Result<Value, String> {
    let chain = |inner: &str, n: usize| format!("{}{inner}{}", "(".repeat(n), ",)".repeat(n));
    let max_file = crate::descriptor3::MAX_FILE_BYTES;
    let max_program = crate::descriptor3::MAX_PROGRAM_BYTES;

    // Types: each limit, one past it, far past it.
    let mut types = Vec::new();
    for (name, t) in [
        ("64 levels: 63 one-element tuples around u8", chain("u8", 63)),
        ("65 levels: 64 one-element tuples around u8", chain("u8", 64)),
        ("64 levels of Option", format!("{}u8{}", "Option<".repeat(63), ">".repeat(63))),
        ("65 levels of Option", format!("{}u8{}", "Option<".repeat(64), ">".repeat(64))),
        ("300 levels of arrays", format!("{}u8{}", "[".repeat(300), ";256]".repeat(300))),
        ("512 leaves: [[u8;2];256]", "[[u8;2];256]".to_string()),
        ("a one-element tuple at the leaf limit: 1 + 511", "(([[u8;16];31],[u8;15]),)".to_string()),
        ("a one-element tuple one past the leaf limit: 1 + 512", "([[u8;2];256],)".to_string()),
        ("513 leaves: ([[u8;2];256],())", "([[u8;2];256],())".to_string()),
        ("2^32 leaves: [[[[u1;256];256];256];256]", "[[[[u1;256];256];256];256]".to_string()),
        ("an array of 256", "[u8;256]".to_string()),
        ("an array of 257", "[u8;257]".to_string()),
    ] {
        let entry = match parse_type(&t) {
            Ok(ty) => json!({"name": name, "type": t, "leaves": crate::descriptor3::leaf_count(&ty)?}),
            Err(e) => json!({"name": name, "type": t, "refused": reason(&e)}),
        };
        types.push(entry);
    }

    // Programs, read alone.
    let mut programs = Vec::new();
    let mut program_case = |name: &str, bytes: &[u8]| -> Result<(), String> {
        let answer = match read_program(bytes) {
            Ok(f) => json!({
                "cmr": f.cmr, "cost_milli": f.cost_milli,
                "witness_nodes": f.witness_types.iter().map(|t| structure_brief(t)).collect::<Result<Vec<_>, _>>()?,
            }),
            Err(e) => json!({"refused": reason(&e)}),
        };
        programs.push(json!({"name": name, "program": base64_encode(bytes), "answer": answer}));
        Ok(())
    };
    for k in [18u32, 19, 31] {
        program_case(&format!("a witness typed as the 2^{k}-bit word"), &hostile_program("word", k)?)?;
    }
    program_case("a witness of 2^16 units", &hostile_program("units", 16)?)?;
    program_case("33 nodes whose type doubles 30 times", &built_program("doubling")?)?;
    program_case("a type exactly 512 levels deep: take^511(unit) under a witness", &deep_chain(511)?)?;
    program_case("a type 513 levels deep: take^512(unit)", &deep_chain(512)?)?;
    program_case(
        "types 10,241 levels deep from nodes 22 deep: 1,024 projections of 10, composed",
        &projections(1024, 10)?,
    )?;
    program_case(
        "type variables past the limit: 1,700 projections of 10, composed, refused as its own inference makes them",
        &projections(1700, 10)?,
    )?;
    program_case("nodes exactly 1,024 deep: comp(p, p) 1,023 times", &comp_chain(1023)?)?;
    program_case("nodes 1,025 deep: comp(p, p) 1,024 times", &comp_chain(1024)?)?;
    program_case("nodes 37,000 deep in 32 KiB: comp(p, p) 37,000 times", &comp_chain(37_000)?)?;
    let (widest, _) = widest_program(max_program, 3, false)?;
    program_case("the most nodes 32 KiB holds within the node-depth limit: read", &widest)?;
    let mut over = widest.clone();
    over.push(0);
    program_case("one byte past 32 KiB", &over)?;
    program_case("a constant word of 2^17 bits, 16 KiB: read", &word_program(17)?)?;
    program_case("a word claiming 2^31 bits, followed by 32 KiB of ones", &claimed_word(32, max_program - 16))?;

    // Contracts, read as values.
    let mut descriptors = Vec::new();
    let mut descriptor_case = |name: &str, d: Value| {
        let answer = descriptor_answer(&d);
        descriptors.push(json!({"name": name, "descriptor": d, "answer": answer}));
    };
    descriptor_case(
        "a contract whose program is the most nodes 32 KiB holds: read",
        hostile_descriptor("hostile/widest", &widest, "u8")?,
    );
    descriptor_case(
        "a witness typed 512 levels deep, written as u8: the message names its root",
        hostile_descriptor("hostile/deep", &deep_chain(511)?, "u8")?,
    );
    descriptor_case(
        "512 written leaves: [[u8;2];256] over the 4,096-bit word: read",
        hostile_descriptor("hostile/word12", &hostile_program("word", 12)?, "[[u8;2];256]")?,
    );
    for (name, n, k, ty) in [
        ("8 witness nodes of [();64]: 512 leaves in all, at the limit", 8usize, 6u32, "[();64]"),
        ("9 witness nodes of [();64]: 576 leaves in all", 9, 6, "[();64]"),
        ("1,024 witness nodes of [();256]", 1024, 8, "[();256]"),
    ] {
        let (program, _) = many_witnesses(n, k, false)?;
        descriptor_case(name, many_named(&format!("hostile/nodes{n}x{k}"), &program, ty, n)?);
    }
    // Two programs of 32 KiB: the programs' limit together, and past it with a third.
    let (wide_b, _) = widest_program(max_program, 4, false)?;
    let two = json!({"branch": [
        leaf_json("a", &widest, &[("T", "u8")], &["T"])?,
        leaf_json("b", &wide_b, &[("U", "u16")], &["U"])?,
    ]});
    let at_together = contract("hostile/together", two.clone(), &["a", "b"], json!([]));
    descriptor_case("two programs of 32 KiB, 64 KiB together: read", at_together.clone());
    let small = hostile_program("word", 3)?;
    let three = json!({"branch": [two, leaf_json("c", &small, &[("V", "u8")], &["V"])?]});
    descriptor_case(
        "three programs, more than 64 KiB together",
        contract("hostile/three", three, &["a", "b", "c"], json!([])),
    );
    // 256 declared witnesses, from parameters; then 257.
    for n in [255usize, 256] {
        let params: Vec<Value> = (0..n).map(|i| json!({"name": format!("P{i}"), "type": "u8", "role": "amount", "label": "p"})).collect();
        let names: Vec<String> = (0..n).map(|i| format!("P{i}")).collect();
        let prog = hostile_program("word", 3)?;
        let mut main = leaf_json("main", &prog, &[("T", "u8")], &["T"])?;
        if let Some(w) = main["simplicity"]["witness"].as_array_mut() {
            w.extend(names.iter().map(|p| json!({"name": p, "type": "u8", "source": format!("param:{p}")})));
        }
        let tree = json!({"branch": [main, {"leaf": "values", "data": names}]});
        descriptor_case(
            &format!("a leaf declaring {} witnesses", n + 1),
            contract(&format!("hostile/names{n}"), tree, &["main"], json!(params)),
        );
    }
    // Paths selecting by one witness 63 Eithers deep: the type read once.
    {
        let k = 63;
        let ty = format!("{}(){}", "Either<(),".repeat(k), ">".repeat(k));
        let prog = either_chain_program(k)?;
        let mut leaf = leaf_json("main", &prog, &[("S", ty.as_str())], &["S"])?;
        leaf["simplicity"]["witness_nodes"] = json!(["S"]);
        let mut d = contract("hostile/selects", leaf, &[], json!([]));
        let mut paths = Vec::new();
        for i in 0..=k {
            let mut branch: Vec<&str> = vec!["right"; i];
            if i < k {
                branch.push("left");
            }
            paths.push(json!({"name": format!("p{i}"), "leaf": "main", "who": "anyone", "effect": "Spends it.",
                              "select": {"witness": "S", "branch": branch}}));
        }
        d["template"]["paths"] = json!(paths);
        d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
        descriptor_case("64 paths selecting by one witness 63 Eithers deep: read", d);
    }

    // Descriptors given as text.
    // The tree: 32 levels deep (read) and 33 (refused); 256 leaves (read
    // elsewhere) and 257 (refused).
    for depth in [crate::descriptor3::MAX_TREE_DEPTH, crate::descriptor3::MAX_TREE_DEPTH + 1] {
        let fillers: Vec<Value> = (0..depth).map(|i| word_leaf(&format!("f{i}"), i)).collect::<Result<_, _>>()?;
        let tree = deep_tree(word_leaf("deep", 60_000)?, depth, fillers)?;
        let mut names: Vec<String> = (0..depth).map(|i| format!("f{i}")).collect();
        names.push("deep".into());
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        descriptor_case(
            &format!("a tree {depth} levels deep{}", if depth > crate::descriptor3::MAX_TREE_DEPTH { "" } else { ": read" }),
            contract(&format!("hostile/depth{depth}"), tree, &refs, json!([])),
        );
    }
    {
        let n = crate::descriptor3::MAX_LEAVES + 1;
        let leaves: Vec<Value> = (0..n).map(|i| word_leaf(&format!("l{i}"), i)).collect::<Result<_, _>>()?;
        let names: Vec<String> = (0..n).map(|i| format!("l{i}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        descriptor_case(&format!("{n} leaves"), contract("hostile/leaves", balanced(leaves)?, &refs, json!([])));
    }

    let mut files = Vec::new();
    let mut file_case = |name: &str, text: String| {
        let answer = text_answer(&text);
        files.push(json!({"name": name, "text": text, "answer": answer}));
    };
    file_case("two programs of 32 KiB in a file of 144 KiB: read", padded_text(&at_together, max_file)?);
    file_case("one byte past 144 KiB", padded_text(&at_together, max_file + 1)?);
    {
        let base = hostile_descriptor("hostile/measured", &small, "u8")?;
        let mut d = base.clone();
        // As many small values as the file holds, in a field no rule reads.
        let fixed = serde_json::to_string(&d).map_err(|e| e.to_string())?.len() + 20;
        let n = (max_file - fixed) / 2;
        d["measured"] = json!(vec![0; n]);
        let text = serde_json::to_string(&d).map_err(|e| e.to_string())?;
        file_case("about 70,000 values in a file of 144 KiB: read", text);
        let mut deep = json!(0);
        for _ in 0..299 {
            deep = json!([deep]);
        }
        let mut d300 = base.clone();
        d300["measured"] = deep.clone();
        file_case("300 levels of JSON: read", serde_json::to_string(&d300).map_err(|e| e.to_string())?);
        let mut d301 = base;
        d301["measured"] = json!([deep]);
        file_case("301 levels of JSON", serde_json::to_string(&d301).map_err(|e| e.to_string())?);
    }

    // Spends.
    let mut spends = Vec::new();
    let empty = Strings::new();
    let mut spend_case = |name: &str, d: Value, stack: Vec<Vec<u8>>| -> Result<(), String> {
        let answer = match Descriptor3::from_value(&d) {
            Err(e) => json!({"refused": reason(&e)}),
            Ok(d3) => match walk_stack(&d3, &empty, &empty, &stack) {
                Ok((leaf, r)) => {
                    let v = serde_json::to_value(&r).map_err(|e| e.to_string())?;
                    json!({"leaf": leaf, "values_sha256": values_digest(&v)})
                }
                Err(e) => json!({"fails": reason(&e)}),
            },
        };
        spends.push(json!({"name": name, "descriptor": d, "stack": hexes(&stack), "answer": answer}));
        Ok(())
    };
    let stack_of_spend = |d: &Value, leaf: &str, pruned: Vec<u8>, witness: Vec<u8>| -> Result<Vec<Vec<u8>>, String> {
        let cb = control_block_of(d, leaf)?;
        let tree = &d["template"]["tree"];
        let find = |v: &Value| -> Option<String> {
            fn go(v: &Value, leaf: &str) -> Option<String> {
                if let Some(b) = v.get("branch").and_then(Value::as_array) {
                    return b.iter().find_map(|x| go(x, leaf));
                }
                (v["leaf"] == leaf).then(|| v["simplicity"]["cmr"].as_str().map(str::to_string)).flatten()
            }
            go(v, leaf)
        };
        let cmr = find(tree).ok_or("no such leaf")?;
        Ok(vec![witness, pruned, crate::descriptor::unhex_exact(&cmr, 32)?, cb])
    };
    // The widest written value: [[Signature;2];256] from a 32 KiB spend.
    let d18 = hostile_descriptor("hostile/word18", &hostile_program("word", 18)?, "[[Signature;2];256]")?;
    let (p18, w18) = hostile_spend("word", 18)?;
    let honest18 = stack_of_spend(&d18, "main", p18.clone(), w18.clone())?;
    spend_case("the widest written value: [[Signature;2];256] from a 32 KiB spend: read", d18.clone(), honest18.clone())?;
    // The costliest walk within the limits: a 32 KiB template and pruned
    // program, a witness of the widest written value.
    {
        let (wp, _) = widest_spendable(max_program, 18, false)?;
        let d = hostile_descriptor("hostile/widest18", &wp, "[[Signature;2];256]")?;
        let (pp, pw) = widest_spendable(max_program, 18, true)?;
        let st = stack_of_spend(&d, "main", pp.clone(), pw.clone())?;
        spend_case("a 32 KiB program a spend can pay for, read with the widest written value: read", d.clone(), st.clone())?;
        // The same, and an annex of the most bytes: the most a walk reads.
        let mut annex = vec![0u8; crate::descriptor3::MAX_ANNEX];
        annex[0] = 0x50;
        let mut full = st;
        full.push(annex);
        spend_case("the same with an annex of 100,000 bytes: read", d, full)?;
    }
    {
        let (program, _) = limits_program(None)?;
        let d = hostile_descriptor("hostile/limits", &program, &chain("u8", 63))?;
        let (pruned, witness) = limits_program(Some(0x5a))?;
        let st = stack_of_spend(&d, "main", pruned, witness)?;
        spend_case(
            "at both depth limits: a type 512 levels deep beside a witness written 64 levels deep, read",
            d,
            st,
        )?;
    }
    for (name, n, k, ty) in [
        ("8 witness nodes of [();64] with a spend of no bits: read at the limit", 8usize, 6u32, "[();64]"),
        ("9 witness nodes of [();64] with a spend of no bits", 9, 6, "[();64]"),
    ] {
        let (program, _) = many_witnesses(n, k, false)?;
        let d = many_named(&format!("hostile/nodes{n}x{k}"), &program, ty, n)?;
        let (pruned, witness) = many_witnesses(n, k, true)?;
        let st = stack_of_spend(&d, "main", pruned, witness)?;
        spend_case(name, d, st)?;
    }
    // One node of the spend read under many names: the template's witness
    // nodes kept apart, the spend's merged into one.
    for (name, m) in [
        ("15 names written () and N, one node of 2^14 bits in the spend: 2^18 bits read, at the limit", 15usize),
        ("16 names written () and N, one node of 2^14 bits in the spend: one node past the limit", 16),
        ("255 names written () and N, one node of 2^14 bits in the spend", 255),
    ] {
        let (program, _) = merged_names(m, 14, false)?;
        let d = merged_named(&format!("hostile/merged{m}"), &program, m, "[Signature;32]")?;
        let (pruned, witness) = merged_names(m, 14, true)?;
        let st = stack_of_spend(&d, "main", pruned, witness)?;
        spend_case(name, d, st)?;
    }
    // One node of the template given two of the spend's.
    {
        let (program, _) = split_program(false)?;
        let (pruned, witness) = split_program(true)?;
        // The library refuses the template, so its root is the spend's.
        let cmr = {
            let (p, w) = (pruned.clone(), witness.clone());
            generator_stack(move || {
                RedeemNode::decode::<_, _, simplicityhl::simplicity::jet::Elements>(
                    simplicityhl::simplicity::BitIter::from(&p[..]),
                    simplicityhl::simplicity::BitIter::from(&w[..]),
                )
                .map(|n| hex(n.cmr().as_ref()))
                .map_err(|e| e.to_string())
            })??
        };
        let d = contract(
            "hostile/split",
            json!({"leaf": "main", "simplicity": {
                "program": base64_encode(&program), "cmr": cmr, "max_cost_wu": 1,
                "witness": [{"name": "T", "type": "u1", "source": "spender"}],
                "witness_nodes": ["T"]}}),
            &["main"],
            json!([]),
        );
        let st = stack_of_spend(&d, "main", pruned, witness)?;
        spend_case("a template that refers twice to a node above its witness, and a spend that splits it", d, st)?;
    }
    // A spend whose type is deeper than its nodes, under an honest root:
    // refused before the library sees it.
    {
        let st = stack_of_spend(&d18, "main", projections(1024, 10)?, Vec::new())?;
        spend_case("a pruned program 10,241 types deep from nodes 22 deep, under an honest root", d18.clone(), st)?;
    }
    // The stack's items, at their limits and one past.
    let with = |i: usize, item: Vec<u8>| -> Vec<Vec<u8>> {
        let mut s = honest18.clone();
        if i < s.len() {
            s[i] = item;
        } else {
            s.push(item);
        }
        s
    };
    let mut wide_witness = w18.clone();
    wide_witness.resize(crate::descriptor3::MAX_WITNESS_DATA, 0);
    spend_case("witness data of 32 KiB, the program needing 32 KiB", d18.clone(), with(0, wide_witness.clone()))?;
    wide_witness.push(0);
    spend_case("witness data one byte past 32 KiB", d18.clone(), with(0, wide_witness))?;
    let mut big_program = p18.clone();
    big_program.resize(max_program + 1, 0);
    spend_case("a pruned program one byte past 32 KiB", d18.clone(), with(1, big_program))?;
    spend_case("a root of 31 bytes", d18.clone(), with(2, vec![7; 31]))?;
    let mut cb = honest18[3].clone();
    cb.resize(crate::descriptor3::MAX_CONTROL_BLOCK, 0);
    spend_case("a control block of 1,057 bytes, matching no leaf", d18.clone(), with(3, cb.clone()))?;
    cb.push(0);
    spend_case("a control block of 1,058 bytes", d18.clone(), with(3, cb.clone()))?;
    cb.resize(crate::descriptor3::MAX_CONTROL_BLOCK + 32, 0);
    spend_case("a control block of 1,089 bytes: 33 levels, one past the limit", d18.clone(), with(3, cb.clone()))?;
    cb.resize(64 * 1024, 0);
    spend_case("a control block of 64 KiB", d18.clone(), with(3, cb))?;
    let mut annex = vec![0u8; crate::descriptor3::MAX_ANNEX];
    annex[0] = 0x50;
    spend_case("an annex of 100,000 bytes: read", d18.clone(), with(4, annex.clone()))?;
    annex.push(0);
    spend_case("an annex of 100,001 bytes", d18.clone(), with(4, annex))?;
    let mut six = honest18.clone();
    six.push(vec![0x50]);
    six.push(vec![1]);
    spend_case("six items", d18.clone(), six)?;
    // Many leaves, and a control block of the right length that matches none.
    {
        let mut leaves: Vec<Value> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut i = 0usize;
        loop {
            let prog = simplicityhl::simplicity::types::Context::with_context(|ctx| {
                use simplicityhl::simplicity::node::CoreConstructible;
                let word = simplicityhl::simplicity::Word::u16(u16::try_from(i).unwrap_or(0));
                let c = CNode::comp(&CNode::const_word(&ctx, word), &CNode::unit(&ctx)).map_err(|e| e.to_string())?;
                Ok::<_, String>(c.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness())
            })?;
            let leaf = leaf_json(&format!("l{i}"), &prog, &[], &[])?;
            leaves.push(leaf);
            names.push(format!("l{i}"));
            let size: usize = leaves.iter().map(|l| l.to_string().len() + 120).sum();
            if size > max_file * 3 / 4 || leaves.len() >= crate::descriptor3::MAX_LEAVES {
                break;
            }
            i += 1;
        }
        // A balanced tree of the leaves.
        let mut level = leaves;
        while level.len() > 1 {
            let mut next = Vec::new();
            for two in level.chunks(2) {
                next.push(match two {
                    [a, b] => json!({"branch": [a, b]}),
                    [a] => a.clone(),
                    _ => return Err("no leaf".into()),
                });
            }
            level = next;
        }
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let d = contract("hostile/many", level.pop().ok_or("no leaf")?, &refs, json!([]));
        let first = control_block_of(&d, "l0")?;
        let st = stack_of_spend(&d, "l0", p18.clone(), w18.clone())?;
        let mut cb = first;
        cb.resize(crate::descriptor3::MAX_CONTROL_BLOCK, 0xee);
        let mut st2 = st.clone();
        st2[3] = cb;
        spend_case(
            &format!("{} leaves, a control block of 1,057 bytes matching none", names.len()),
            d.clone(),
            st2,
        )?;
        let mut st3 = st;
        st3[3] = vec![0; 64 * 1024];
        spend_case(&format!("{} leaves, a control block of 64 KiB", names.len()), d, st3)?;
    }
    // The widest walk from a leaf 32 levels deep among 256 leaves: the most
    // leaves derived and compared, the longest control block, beside the
    // widest read.
    {
        let depth = crate::descriptor3::MAX_TREE_DEPTH;
        let n = crate::descriptor3::MAX_LEAVES - 1;
        let fillers: Vec<Value> = (0..n).map(|i| word_leaf(&format!("l{i}"), i)).collect::<Result<_, _>>()?;
        let main = leaf_json("main", &hostile_program("word", 18)?, &[("T", "[[Signature;2];256]")], &["T"])?;
        let tree = deep_tree(main, depth, fillers)?;
        let mut names: Vec<String> = (0..n).map(|i| format!("l{i}")).collect();
        names.push("main".into());
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let d = contract("hostile/deepwide", tree, &refs, json!([]));
        let st = stack_of_spend(&d, "main", p18.clone(), w18.clone())?;
        spend_case("the widest walk from a leaf 32 levels deep among 256 leaves: read", d.clone(), st.clone())?;
        let mut annex = vec![0u8; crate::descriptor3::MAX_ANNEX];
        annex[0] = 0x50;
        let mut full = st;
        full.push(annex);
        spend_case("the same with an annex of 100,000 bytes: read", d, full)?;
    }
    // A spend whose pruned cost no annex of 100,000 bytes covers.
    {
        let prog = generator_stack(|| {
            simplicityhl::simplicity::types::Context::with_context(|ctx| {
                use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
                let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
                let mut bytes = [0u8; 32];
                bytes[31] = 7;
                let mut x = CNode::const_word(&ctx, simplicityhl::simplicity::Word::u256(bytes));
                for _ in 0..30 {
                    x = CNode::pair(&x, &x).map_err(e)?;
                }
                let w = CNode::comp(&CNode::witness(&ctx, Some(SValue::u8(1))), &hostile_word(&ctx, 3)?).map_err(e)?;
                let root = CNode::comp(&CNode::pair(&w, &x).map_err(e)?, &CNode::unit(&ctx)).map_err(e)?;
                let committed = root.clone().finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness();
                let (pruned, witness) = root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness();
                Ok::<_, String>((committed, pruned, witness))
            })
        })??;
        let d = hostile_descriptor("hostile/costly", &prog.0, "u8")?;
        let st = stack_of_spend(&d, "main", prog.1, prog.2)?;
        spend_case("a spend whose pruned cost no annex of 100,000 bytes covers", d, st)?;
    }

    // A follower: the most outputs a transaction may have, the next state's
    // last; and one more.
    let mut follows = Vec::new();
    {
        let (d, source) = counter("bool")?;
        let (params, slots) = counter_instance(41);
        let next_spk = Descriptor3::from_value(&d)?.model()?.derive(&params, &counter_instance(42).1)?.script_pubkey;
        let (stack, _, _) = counter_spend(&d, &source, "bool", "false", &[next_spk.clone()])?;
        let d3 = Descriptor3::from_value(&d)?;
        for n in [crate::descriptor3::MAX_OUTPUTS, crate::descriptor3::MAX_OUTPUTS + 1] {
            let mut outputs: Vec<String> = (1..n).map(|i| format!("5120{i:064x}")).collect();
            outputs.push(next_spk.clone());
            let got = follow_stack(&d3, &params, &slots, &stack, &outputs);
            follows.push(json!({
                "name": format!("{n} outputs, the next state's last{}", if n > crate::descriptor3::MAX_OUTPUTS { "" } else { ": followed" }),
                "descriptor": d, "params": params, "slots": slots,
                "stack": hexes(&stack), "outputs": outputs, "answer": next_json(&got),
            }));
        }
    }

    // Spends' costs, read alone.
    let mut pruned = Vec::new();
    for (name, kind, k) in [
        ("a spend of a witness of 2^18 bits, the widest: read", "word", 18u32),
        ("a spend of a witness of 2^40 units with no bits", "units", 40),
        ("a spend whose witness is a 2^19-bit word", "word", 19),
    ] {
        let (program, witness) = if kind == "word" && k > 18 {
            (hostile_program(kind, k)?, vec![0u8; 16])
        } else {
            hostile_spend(kind, k)?
        };
        let answer = match read_pruned_cost(&witness, &program) {
            Ok(c) => json!({"cost_milli": c}),
            Err(e) => json!({"refused": reason(&e)}),
        };
        pruned.push(json!({"name": name, "program": base64_encode(&program), "witness": hex(&witness), "answer": answer}));
    }

    let mut words = Vec::new();
    let mut w = Final::sum(Final::unit(), Final::unit());
    for log in 1..=40u32 {
        w = Final::product(Arc::clone(&w), Arc::clone(&w));
        if [21, 22, 31, 33, 40].contains(&log) {
            words.push(json!({"log": log, "brief": structure_brief(&w)?}));
        }
    }

    // Each case's answer marks it over a stated limit or within them all.
    for list in [&mut types, &mut programs, &mut descriptors, &mut files, &mut spends, &mut pruned, &mut follows] {
        for c in list.iter_mut() {
            let want = if c.get("refused").is_some() { json!({"refused": c["refused"].clone()}) } else { c["answer"].clone() };
            c["within"] = (!over_a_limit(&want)).into();
        }
    }
    Ok(json!({
        "vectors": "hostile",
        "about": "Inputs at each stated limit, one past it, and far past it, the inputs that cost a \\
                  reader most within the limits, and inputs built to make a reader's work outgrow \\
                  what it was given. Each reader answers every case as given here, each in a process \\
                  of its own, within the seconds and the memory of limits, and counts its steps: \\
                  none within the limits passes half its allowance. types: a type string's leaf \\
                  count, or its refusal. programs: a program without witness data, read: its root, \\
                  cost bound and witness types, or its refusal. descriptors: a contract given as a \\
                  value, read or refused. files: a contract given as text, read or refused. spends: \\
                  a contract and a spend's witness stack: the refusal of the contract, or the leaf \\
                  the walk reads and the SHA-256 of the values it reads, written as compact JSON \\
                  with sorted keys, or that the walk fails. pruned: a spend's pruned program and \\
                  witness data: its cost bound, or its refusal. follows: a contract, an instance, a \\
                  spend and a transaction's outputs: the output that carries the next state, or \\
                  why it is unknown. words: how a reader writes the word of 2^log bits. A refusal gives the part every reader's message holds.",
        "limits": {"seconds": 20, "memory_mb": 2048},
        "types": types,
        "programs": programs,
        "descriptors": descriptors,
        "files": files,
        "spends": spends,
        "pruned": pruned,
        "follows": follows,
        "words": words,
    }))
}

/// Whether a case's answer is a refusal by a stated limit: such a case is
/// over the limits, every other one within them.
fn over_a_limit(answer: &Value) -> bool {
    let msg = format!(
        "{}{}{}",
        answer["refused"].as_str().unwrap_or(""),
        answer["fails"].as_str().unwrap_or(""),
        answer["unknown"].as_str().unwrap_or("")
    );
    [
        "over the limit",
        "more than the limit",
        "witnesses, more than",
        "nests deeper than",
        "holds more than a file",
        "control block is",
        "root is",
        "not a Simplicity spend's",
        "pruned cost",
    ]
    .iter()
    .any(|p| msg.contains(p))
}

fn hexes_to_bytes(v: &Value) -> Result<Vec<Vec<u8>>, String> {
    v.as_array()
        .ok_or("the stack is not an array")?
        .iter()
        .map(|h| crate::descriptor::unhex_any(h.as_str().ok_or("an item is not text")?))
        .collect()
}

/// This reader's answer to one hostile case (`docs/descriptor-vectors/hostile.json`),
/// with the steps its reading took and the deepest its gauges stood: what
/// the tests, the abort build and the wasm build all run.
#[doc(hidden)]
#[must_use]
pub fn hostile_answer(kind: &str, c: &Value) -> (Value, u64, u64, u64) {
    use std::sync::atomic::Ordering;
    crate::budget::reset_figures();
    let none = Strings::new();
    let answer = (|| -> Result<Value, String> {
        Ok(match kind {
            "types" => match parse_type(c["type"].as_str().ok_or("no type")?) {
                Ok(t) => json!({"leaves": crate::descriptor3::leaf_count(&t)?}),
                Err(e) => json!({"refused": e}),
            },
            "programs" => match read_program(&crate::descriptor3::base64_decode(c["program"].as_str().ok_or("no program")?)?) {
                Ok(f) => json!({
                    "cmr": f.cmr, "cost_milli": f.cost_milli,
                    "witness_nodes": f.witness_types.iter().map(|t| structure_brief(t)).collect::<Result<Vec<_>, _>>()?,
                }),
                Err(e) => json!({"refused": e}),
            },
            "descriptors" => match Descriptor3::from_value(&c["descriptor"]) {
                Ok(_) => json!({"read": true}),
                Err(e) => json!({"refused": e}),
            },
            "files" => match Descriptor3::parse(c["text"].as_str().ok_or("no text")?) {
                Ok(_) => json!({"read": true}),
                Err(e) => json!({"refused": e}),
            },
            "spends" => match Descriptor3::from_value(&c["descriptor"]) {
                Err(e) => json!({"refused": e}),
                Ok(d) => match walk_stack(&d, &none, &none, &hexes_to_bytes(&c["stack"])?) {
                    Ok((leaf, r)) => {
                        let v = serde_json::to_value(&r).map_err(|e| e.to_string())?;
                        json!({"leaf": leaf, "values_sha256": values_digest(&v)})
                    }
                    Err(e) => json!({"fails": e}),
                },
            },
            "pruned" => {
                let program = crate::descriptor3::base64_decode(c["program"].as_str().ok_or("no program")?)?;
                let witness = crate::descriptor::unhex_any(c["witness"].as_str().ok_or("no witness")?)?;
                match read_pruned_cost(&witness, &program) {
                    Ok(cost) => json!({"cost_milli": cost}),
                    Err(e) => json!({"refused": e}),
                }
            }
            "follows" => {
                let d = Descriptor3::from_value(&c["descriptor"])?;
                let strings = |v: &Value| -> Strings {
                    v.as_object().into_iter().flatten().filter_map(|(k, x)| Some((k.clone(), x.as_str()?.to_string()))).collect()
                };
                let outputs: Vec<String> =
                    c["outputs"].as_array().into_iter().flatten().filter_map(|o| o.as_str().map(str::to_string)).collect();
                next_json(&follow_stack(&d, &strings(&c["params"]), &strings(&c["slots"]), &hexes_to_bytes(&c["stack"])?, &outputs))
            }
            "words" => {
                let mut w = Final::sum(Final::unit(), Final::unit());
                for _ in 0..c["log"].as_u64().ok_or("no log")? {
                    w = Final::product(Arc::clone(&w), Arc::clone(&w));
                }
                json!({"brief": structure_brief(&w)?})
            }
            _ => return Err(format!("no kind {kind}")),
        })
    })()
    .unwrap_or_else(|e| json!({"error": e}));
    (
        answer,
        crate::budget::MOST_STEPS.load(Ordering::Relaxed),
        crate::budget::DEEPEST_WRITTEN.load(Ordering::Relaxed),
        crate::budget::DEEPEST_PROGRAM.load(Ordering::Relaxed),
    )
}

/// Whether an answer is the one a vector gives: a refusal holds the
/// vector's phrase, anything else is equal field by field.
#[doc(hidden)]
#[must_use]
pub fn hostile_agrees(got: &Value, want: &Value) -> bool {
    for k in ["refused", "fails"] {
        if let Some(phrase) = want.get(k).and_then(Value::as_str) {
            return got.get(k).and_then(Value::as_str).is_some_and(|m| m.contains(phrase));
        }
    }
    want.as_object().is_some_and(|o| o.iter().all(|(k, v)| got.get(k) == Some(v)))
}
