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
        ("[bool;1024]", vec![json!((0..1024).map(|i| i % 2 == 0).collect::<Vec<_>>())]),
        // At the limit of 65,536 leaves: through arrays, Either and Option.
        ("[[u8;256];256]", vec![]),
        ("Either<[[u8;256];255],[u8;256]>", vec![]),
        ("Option<([[u8;256];255],[u8;255])>", vec![]),
    ];
    let mut out = Vec::new();
    for (t, values) in cases {
        let ty = parse_type(t)?;
        if ty.to_string() != t {
            return Err(format!("type {t} prints as {ty}"));
        }
        let s = structure(&ty);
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
            "leaves": crate::descriptor3::leaf_count(&ty),
            "structure": structure_text(&s),
            "bit_width": s.bit_width(),
            "values": vs,
        }));
    }
    let refused_types = [
        "u3", "u512", "U8", " u8", "u8 ", "(u8)", "(u8, u16)", "(u8,u16,)", "[u8;0]", "[u8;1025]",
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
        "([[u8;256];256],())",
        "[[u8;256];257]",
        "Either<[[u8;256];255],[u8;257]>",
        "Option<[[u8;256];256]>",
        "[[[();1024];1024];1024]",
        "[[[[[[();1024];1024];1024];1024];1024];1024]",
    ];
    for t in over_limit {
        match parse_type(t) {
            Err(e) if e.contains("over the limit of 65536") => {}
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
                  refused_values. leaves is the type's leaf count; a type of more than 65,536 \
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
        let want = structure(&parse_type(types[n.as_str()])?);
        if want.tmr() != t.tmr() {
            return Err(format!("{name}: witness {n} is not of type {}", types[n.as_str()]));
        }
        nodes.push(json!({"name": n, "structure": structure_text(t)}));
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
        .map(|(n, t)| json!({"name": n, "structure": structure_brief(t)}))
        .collect();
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
    let x = d3.model().derive(params, slots)?;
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
    let read = |f: &str| std::fs::read_to_string(root.join(f)).map_err(|e| e.to_string());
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
    let next_spk = Descriptor3::from_value(&dbool)?.model().derive(&params, &counter_instance(42).1)?.script_pubkey;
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
    let next_late = Descriptor3::from_value(&dlate)?.model().derive(&params, &counter_instance(42).1)?.script_pubkey;
    let (late_take, _, _) = counter_spend(&dlate, &slate, "late", "true", &[next_late.clone()])?;
    walk_case("withdraw reaches NEW_COUNT, whose only reader it prunes: NEW_COUNT reads as absent", &dlate, &params, &slots, &late_take)?;
    follow_case("withdraw takes its next COUNT from NEW_COUNT, unit in the spend: unknown", &dlate, &params, &slots, &late_take, vec![next_late.clone()])?;

    // A spend that merges two nodes of one root: J, never read, widens.
    let dmerge = merge_fixture()?;
    let mparams = Strings::new();
    let mslots = BTreeMap::from([("COUNT".to_string(), format!("{:08x}", 41))]);
    let next_merge = Descriptor3::from_value(&dmerge)?
        .model()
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
pub fn write(dir: &std::path::Path, check: bool) -> Result<String, String> {
    let all = generate()?;
    let mut differ = Vec::new();
    for (name, v) in &all {
        let path = dir.join(name);
        let text = pretty(v);
        if check {
            if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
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

/// `z(k)`: input the 2^k-bit word, output the same type.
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

/// Input X(k), where X(k) = X(k-1) x Y(k-1) and Y(k) = Y(k-1) x X(k-1): a
/// shared type that is no word, whose text doubles with k.
fn hostile_mixed<'b>(ctx: &simplicityhl::simplicity::types::Context<'b>, k: u32) -> Result<CNode<'b>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
    let (mut f, mut g) = (hostile_word(ctx, 0)?, hostile_word(ctx, 1)?);
    for _ in 0..k {
        let nf = CNode::pair(&CNode::take(&f), &CNode::drop_(&g)).map_err(e)?;
        let ng = CNode::pair(&CNode::take(&g), &CNode::drop_(&f)).map_err(e)?;
        f = nf;
        g = ng;
    }
    Ok(f)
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
        "mixed" => hostile_mixed(ctx, k)?,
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

/// A one-leaf contract: `program`, whose one witness T is written `ty`.
fn hostile_descriptor(name: &str, program: &[u8], ty: &str) -> Result<Value, String> {
    // The root, from the library on a stack made for the program, whether or
    // not a reader takes the program.
    let cmr = crate::budget::on_stack(program.len(), || {
        CommitNode::decode::<_, simplicityhl::simplicity::jet::Elements>(simplicityhl::simplicity::BitIter::from(program))
            .map(|n| hex(n.cmr().as_ref()))
            .map_err(|e| e.to_string())
    })?;
    let cost = read_program(program).map(|f| f.cost_milli.div_ceil(1000)).unwrap_or(0);
    let mut d = json!({
        "descriptor": 3,
        "template": {
            "name": name, "version": 1, "summary": "One witness, T.",
            "internal_key": crate::descriptor::NUMS_KEY,
            "params": [], "slots": [],
            "budget": {"per_witness_byte": 4, "offset": 50, "max": 4000050},
            "tree": {"leaf": "main", "simplicity": {
                "program": base64_encode(program), "cmr": cmr,
                "max_cost_wu": cost,
                "witness": [{"name": "T", "type": ty, "source": "spender"}],
                "witness_nodes": ["T"]}},
            "paths": [{"name": "spend", "leaf": "main", "who": "anyone", "effect": "Spends it."}],
        },
        "template_hash": "",
        "chains": [{"name": "elementsregtest", "genesis": null, "bech32_hrp": "ert"}],
    });
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    Ok(d)
}

/// What a reader answers for a descriptor: `{"read": true}` or the refusal.
fn descriptor_answer(d: &Value) -> Value {
    match Descriptor3::from_value(d) {
        Ok(_) => json!({"read": true}),
        Err(e) => json!({"refused": reason(&e)}),
    }
}

/// The SHA-256 of a reading's values written as compact JSON, keys sorted.
fn values_digest(v: &Value) -> String {
    use simplicityhl::elements::hashes::sha256;
    hex(&sha256::Hash::hash(serde_json::to_string(v).expect("json").as_bytes()).to_byte_array())
}

/// Builds a program on a thread sized for the library's recursion on its
/// types (`depth`, about one level a node).
fn built_deep(depth: usize, f: impl FnOnce() -> Result<(Vec<u8>, Vec<u8>), String> + Send) -> Result<(Vec<u8>, Vec<u8>), String> {
    crate::budget::on_stack(depth, f)
}

/// `comp(comp(witness, z), unit)`, as committed or with a witness value.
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

/// `take^d(unit)` under a witness: a type `d + 1` levels deep, of no width.
pub(crate) fn deep_chain(d: usize) -> Result<Vec<u8>, String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    built_deep(d, move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let mut z = CNode::unit(&ctx);
            for _ in 0..d {
                z = CNode::take(&z);
            }
            let p = witnessed(&ctx, &z, None)?.finalize_types().map_err(|e| e.to_string())?;
            Ok((p.to_vec_without_witness(), Vec::new()))
        })
    })
    .map(|(p, _)| p)
}

/// `take^d` of `case(unit, case(unit, unit))`, whose input is a sum with a
/// padded arm, doubled `j` times, under a witness; with witness data of
/// 2^j zero bits (the left, padded arm everywhere).
fn padded_chain(d: usize, j: u32) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::CoreConstructible;
    built_deep(d + j as usize, move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let unit = || CNode::unit(&ctx);
            let mut z = CNode::case(&unit(), &CNode::case(&unit(), &unit()).map_err(e)?).map_err(e)?;
            for _ in 0..d {
                z = CNode::take(&z);
            }
            for _ in 0..j {
                z = CNode::pair(&CNode::take(&z), &CNode::drop_(&z)).map_err(e)?;
            }
            let p = witnessed(&ctx, &z, None)?.finalize_types().map_err(|e| e.to_string())?;
            Ok((p.to_vec_without_witness(), vec![0u8; (1usize << j) / 8]))
        })
    })
}

/// A program at both depth limits: a witness of 8 bits, written 64 levels
/// deep, beside a part whose type is exactly 1,024 levels deep
/// (`injl^1023(unit)`). With `value`, its spend.
fn limits_program(value: Option<u8>) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    built_deep(1024, move || {
        simplicityhl::simplicity::types::Context::with_context(|ctx| {
            let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
            let mut deep = CNode::unit(&ctx);
            for _ in 0..1023 {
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
    })
}

/// The most nodes one program's 256 KiB holds, within every limit: a witness
/// of 8 bits, then `comp(p, p)` chained over `iden` until the encoding is
/// full. With `value`, its spend. Every honest reading of a program is at
/// most this one's work, node for node.
fn widest_program(value: Option<u8>) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    let build = move |n: usize| {
        built_deep(n, move || {
            simplicityhl::simplicity::types::Context::with_context(|ctx| {
                let e = |e: simplicityhl::simplicity::types::Error| e.to_string();
                let mut chain = CNode::iden(&ctx);
                for _ in 0..n {
                    chain = CNode::comp(&chain, &chain).map_err(e)?;
                }
                let w = CNode::comp(&CNode::witness(&ctx, value.map(SValue::u8)), &hostile_word(&ctx, 3)?).map_err(e)?;
                let root = CNode::comp(&CNode::comp(&w, &chain).map_err(e)?, &CNode::unit(&ctx)).map_err(e)?;
                match value {
                    None => Ok((root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness(), Vec::new())),
                    Some(_) => Ok(root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness()),
                }
            })
        })
    };
    let mut n = 299_600;
    loop {
        let (p, w) = build(n)?;
        if p.len() <= crate::descriptor3::MAX_PROGRAM_BYTES {
            return Ok((p, w));
        }
        n -= (p.len() - crate::descriptor3::MAX_PROGRAM_BYTES) * 8 / 7 + 1;
    }
}

/// `n` witness nodes, each typed as 2^k units, side by side. With
/// `values`, its spend (no bits).
fn many_witnesses(n: usize, k: u32, values: bool) -> Result<(Vec<u8>, Vec<u8>), String> {
    use simplicityhl::simplicity::node::{CoreConstructible, WitnessConstructible};
    built_deep(n + k as usize, move || {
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
                    next.push(if two.len() == 2 { CNode::pair(&two[0], &two[1]).map_err(e)? } else { two[0].clone() });
                }
                parts = next;
            }
            let root = CNode::comp(&parts[0], &CNode::unit(&ctx)).map_err(e)?;
            if values {
                Ok(root.finalize_unpruned().map_err(|e| e.to_string())?.to_vec_with_witness())
            } else {
                Ok((root.finalize_types().map_err(|e| e.to_string())?.to_vec_without_witness(), Vec::new()))
            }
        })
    })
}

/// A contract of `program` whose `n` witness nodes are all named T, written `ty`.
fn many_named(name: &str, program: &[u8], ty: &str, n: usize) -> Result<Value, String> {
    let mut d = hostile_descriptor(name, program, ty)?;
    d["template"]["tree"]["simplicity"]["witness_nodes"] = json!(vec!["T"; n]);
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    Ok(d)
}

/// The control block of a contract's one leaf, read with every stated limit
/// off, so that a spend of a contract the limits refuse still has its stack.
fn control_block_of(d: &Value) -> Result<Vec<u8>, String> {
    let names = ["leaves", "levels", "width", "depth", "nodes"];
    for n in names {
        crate::budget::test_only_limit_off(n, true);
    }
    let r = Descriptor3::from_value(d).and_then(|d3| d3.model().derive(&Strings::new(), &Strings::new()));
    for n in names {
        crate::budget::test_only_limit_off(n, false);
    }
    let x = r?;
    let cb = x.leaves["main"].control_block.clone().ok_or("no control block")?;
    crate::descriptor::unhex_exact(&cb, cb.len() / 2)
}

/// The part of a refusal every reader's message holds: the limit it is over,
/// or, for a type that is not the structure written, how the type is named.
fn reason(msg: &str) -> String {
    for phrase in [
        "levels deep, over the limit of 1024",
        "levels, over the limit of 64",
        "levels, over the limit of 1024",
        "leaves in all, over the limit of 65536",
        "leaves, over the limit of 65536",
        "wider than 33554432 bits, over the limit of 33554432",
        "steps, over the limit of",
        "not the leaf's cmr",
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

fn hostile() -> Result<Value, String> {
    let chain = |inner: &str, n: usize| format!("{}{inner}{}", "(".repeat(n), ",)".repeat(n));
    let mut types = Vec::new();
    for (name, t) in [
        ("64 levels: 63 one-element tuples around u8", chain("u8", 63)),
        ("65 levels: 64 one-element tuples around u8", chain("u8", 64)),
        ("64 levels of Option", format!("{}u8{}", "Option<".repeat(63), ">".repeat(63))),
        ("65 levels of Option", format!("{}u8{}", "Option<".repeat(64), ">".repeat(64))),
        ("300 levels of arrays", format!("{}u8{}", "[".repeat(300), ";1024]".repeat(300))),
        ("a one-element tuple at the leaf limit: 1 + 65,535", "(([[u8;256];255],[u8;255]),)".to_string()),
        ("a one-element tuple one past the leaf limit: 1 + 65,536", "([[u8;256];256],)".to_string()),
        ("197 characters: 61 one-element tuples around u1, 65,536 times", format!("[[{};256];256]", chain("u1", 61))),
        ("the same around ()", format!("[[{};256];256]", chain("()", 61))),
        ("one-element tuples at the leaf limit: [[(u1,);256];128]", "[[(u1,);256];128]".to_string()),
        ("2^40 leaves", "[[[[u1;1024];1024];1024];1024]".to_string()),
    ] {
        let entry = match parse_type(&t) {
            Ok(ty) => json!({"name": name, "type": t, "leaves": crate::descriptor3::leaf_count(&ty)}),
            Err(e) => json!({"name": name, "type": t, "refused": reason(&e)}),
        };
        types.push(entry);
    }

    let mut programs = Vec::new();
    let mut program_case = |name: &str, bytes: &[u8]| {
        let answer = match read_program(bytes) {
            Ok(f) => json!({
                "cmr": f.cmr, "cost_milli": f.cost_milli,
                "witness_nodes": f.witness_types.iter().map(|t| structure_brief(t)).collect::<Vec<_>>(),
            }),
            Err(e) => json!({"refused": reason(&e)}),
        };
        programs.push(json!({"name": name, "program": base64_encode(bytes), "answer": answer}));
    };
    for k in [25u32, 26, 31, 32, 33, 36] {
        program_case(&format!("a witness typed as the 2^{k}-bit word"), &hostile_program("word", k)?);
    }
    program_case("a witness of 2^16 units", &hostile_program("units", 16)?);
    program_case(
        "a witness of a shared type that is no word, 3 x 2^23 bits: written by its root",
        &hostile_program("mixed", 24)?,
    );
    program_case("the same, 3 x 2^39 bits: too wide", &hostile_program("mixed", 40)?);
    program_case("33 nodes whose type doubles 30 times", &built_program("doubling")?);
    program_case("a witness of 2^30 units from about 90 nodes", &built_program("units")?);
    program_case("a type exactly 1,024 levels deep: take^1023(unit) under a witness", &deep_chain(1023)?);
    program_case("a type 1,025 levels deep: take^1024(unit)", &deep_chain(1024)?);
    program_case("a type 100,001 levels deep: take^100000(unit), 75 KB", &deep_chain(100_000)?);
    let (widest, _) = widest_program(None)?;
    program_case("the most nodes 256 KiB holds, within every limit: read", &widest);

    let mut descriptors = Vec::new();
    let mut descriptor_case = |name: &str, d: Value| {
        let answer = descriptor_answer(&d);
        descriptors.push(json!({"name": name, "descriptor": d, "answer": answer}));
    };
    descriptor_case(
        "the 2^36-bit witness inside a contract, written as u8",
        hostile_descriptor("hostile/wide", &hostile_program("word", 36)?, "u8")?,
    );
    descriptor_case(
        "the shared type that is no word, written as (): the message names its root",
        hostile_descriptor("hostile/mixed", &hostile_program("mixed", 24)?, "()")?,
    );
    descriptor_case(
        "the 2^30-unit witness, written as [[[();1024];1024];1024]",
        hostile_descriptor("hostile/units", &built_program("units")?, "[[[();1024];1024];1024]")?,
    );
    descriptor_case(
        "a contract whose program is the most nodes 256 KiB holds: read",
        hostile_descriptor("hostile/widest", &widest, "u8")?,
    );
    descriptor_case(
        "a witness typed 1,024 levels deep, written as u8: the message names its root",
        hostile_descriptor("hostile/deep", &deep_chain(1023)?, "u8")?,
    );
    for (name, n, k, ty) in [
        ("1,024 witness nodes of [();64]: 65,536 leaves in all, at the limit", 1024usize, 6u32, "[();64]"),
        ("1,025 witness nodes of [();64]: 65,600 leaves in all", 1025, 6, "[();64]"),
        ("4,096 witness nodes of [();64]", 4096, 6, "[();64]"),
        ("1,024 witness nodes of [[();256];256]", 1024, 16, "[[();256];256]"),
    ] {
        let (program, _) = many_witnesses(n, k, false)?;
        descriptor_case(name, many_named(&format!("hostile/nodes{n}x{k}"), &program, ty, n)?);
    }

    let mut spends = Vec::new();
    let empty = Strings::new();
    // Each spend carries its real stack, read with the stated limits off when
    // its contract is over one; `limit` names the limit the case is over.
    let mut spend_case = |name: &str, d: Value, pruned: Vec<u8>, witness: Vec<u8>, limit: Option<&str>| -> Result<(), String> {
        let cb = control_block_of(&d)?;
        let cmr = d["template"]["tree"]["simplicity"]["cmr"].as_str().expect("a root").to_string();
        let stack = vec![witness, pruned, crate::descriptor::unhex_exact(&cmr, 32)?, cb];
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
        let mut case = json!({"name": name, "descriptor": d, "stack": hexes(&stack), "answer": answer});
        if let Some(l) = limit {
            case["limit"] = l.into();
        }
        spends.push(case);
        Ok(())
    };
    for (name, kind, k, ty, limit) in [
        ("61 one-element tuples around u1, 65,536 times, with an 8 KB spend", "word", 16, format!("[[{};256];256]", chain("u1", 61)), Some("leaves,nodes")),
        ("the same around (), with a spend of no bits", "units", 16, format!("[[{};256];256]", chain("()", 61)), Some("leaves,nodes")),
        ("at the leaf limit: [[(u1,);256];128] with a 4 KB spend", "word", 15, "[[(u1,);256];128]".to_string(), None),
        ("at the leaf limit: [[((),);256];128] with a spend of no bits", "units", 15, "[[((),);256];128]".to_string(), None),
    ] {
        let program = hostile_program(kind, k)?;
        let d = hostile_descriptor(&format!("hostile/{kind}{k}"), &program, &ty)?;
        let (pruned, witness) = hostile_spend(kind, k)?;
        spend_case(name, d, pruned, witness, limit)?;
    }
    {
        let (program, _) = limits_program(None)?;
        let d = hostile_descriptor("hostile/limits", &program, &chain("u8", 63))?;
        let (pruned, witness) = limits_program(Some(0x5a))?;
        spend_case(
            "at both depth limits: a type 1,024 levels deep beside a witness written 64 levels deep, read",
            d,
            pruned,
            witness,
            None,
        )?;
    }
    {
        let honest = hostile_descriptor("hostile/word15", &hostile_program("word", 15)?, "[[(u1,);256];128]")?;
        for (name, d, j) in [
            ("a padded chain of 4,096 under the honest leaf's root and control block (3.7 KB)", 4096usize, 12u32),
            ("a padded chain of 8,192 under the honest leaf's root and control block (7.3 KB)", 8192, 13),
        ] {
            let (pruned, witness) = padded_chain(d, j)?;
            spend_case(name, honest.clone(), pruned, witness, Some("depth"))?;
        }
    }
    {
        let program = hostile_program("units", 30)?;
        let d = hostile_descriptor("hostile/units30", &program, "[[[();1024];1024];1024]")?;
        let (pruned, witness) = hostile_spend("units", 30)?;
        spend_case(
            "the 2^30-unit witness written as [[[();1024];1024];1024], with a spend of no bits",
            d,
            pruned,
            witness,
            Some("leaves,nodes"),
        )?;
    }
    for (name, n, k, ty, limit) in [
        ("1,024 witness nodes of [();64] with a spend of no bits: read at the limit", 1024usize, 6u32, "[();64]", None),
        ("1,024 witness nodes of [[();256];256] with a spend of no bits", 1024, 16, "[[();256];256]", Some("nodes")),
    ] {
        let (program, _) = many_witnesses(n, k, false)?;
        let d = many_named(&format!("hostile/nodes{n}x{k}"), &program, ty, n)?;
        let (pruned, witness) = many_witnesses(n, k, true)?;
        spend_case(name, d, pruned, witness, limit)?;
    }

    {
        let d = hostile_descriptor("hostile/widest", &widest, "u8")?;
        let (pruned, witness) = widest_program(Some(0x2a))?;
        spend_case("a spend of the program of the most nodes 256 KiB holds: read", d, pruned, witness, None)?;
        let d = hostile_descriptor("hostile/word19", &hostile_program("word", 19)?, "[[u8;256];256]")?;
        let (pruned, witness) = hostile_spend("word", 19)?;
        spend_case("the largest written value: [[u8;256];256] with a 64 KiB spend, read", d, pruned, witness, None)?;
    }

    let mut pruned = Vec::new();
    for (name, kind, k) in [("a spend of a witness of 2^40 units with no bits", "units", 40), ("a spend whose witness is a 2^36-bit word", "word", 36)] {
        let program = hostile_program(kind, k)?;
        let witness = if kind == "units" { Vec::new() } else { vec![0u8; 16] };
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
        if [25, 26, 31, 33, 40].contains(&log) {
            words.push(json!({"log": log, "brief": structure_brief(&w)}));
        }
    }

    // The limit a case is over, for the tests that switch it off.
    let tag = |list: &mut Vec<Value>, name: &str, limit: &str| {
        for c in list.iter_mut() {
            if c["name"] == name {
                c["limit"] = limit.into();
            }
        }
    };
    tag(&mut types, "300 levels of arrays", "levels");
    tag(&mut programs, "a type 100,001 levels deep: take^100000(unit), 75 KB", "depth");
    tag(&mut programs, "a witness typed as the 2^36-bit word", "width");
    // The largest honest readings: within every limit, and the counts each
    // reader's step budget is set from. A reader whose code is not optimized
    // (pure Python, an unoptimized build) reads them in more than the file's
    // seconds, and is given these.
    let slow = |list: &mut Vec<Value>, name: &str| {
        for c in list.iter_mut() {
            if c["name"] == name {
                c["seconds_unoptimized"] = 300.into();
            }
        }
    };
    slow(&mut programs, "the most nodes 256 KiB holds, within every limit: read");
    slow(&mut descriptors, "a contract whose program is the most nodes 256 KiB holds: read");
    slow(&mut spends, "a spend of the program of the most nodes 256 KiB holds: read");
    Ok(json!({
        "vectors": "hostile",
        "about": "Inputs built to make a reader's work outgrow what it was given: a reader's work on a \
                  descriptor and on a spend is at most in proportion to the descriptor's bytes plus the \
                  spend's witness bits. Each reader answers every case as given here, within the seconds and \
                  the memory of limits, each case in a process of its own; a reader whose code is not \
                  optimized (pure Python, an unoptimized build) is given seconds_unoptimized where a \
                  case names it, for the largest honest readings. types: a type string's leaf count, or its refusal. programs: a program \
                  without witness data, read: its root, cost bound and witness types, or its refusal. \
                  descriptors: a contract, read or refused. spends: a contract and a spend's witness stack: \
                  the refusal of the contract, or the leaf the walk reads and the SHA-256 of the values it \
                  reads, written as compact JSON with sorted keys, or that the walk fails. pruned: a spend's \
                  pruned program and witness data: its cost bound, or its refusal. words: how a reader \
                  writes the word of 2^log bits. A refusal gives the part every reader's message \
                  holds. A case over a stated limit names it (limit): with that limit switched off, \
                  a reader's step budget or depth gauge still stops it, or it is read in bounded time.",
        "limits": {"seconds": 20, "memory_mb": 2048},
        "types": types,
        "programs": programs,
        "descriptors": descriptors,
        "spends": spends,
        "pruned": pruned,
        "words": words,
    }))
}

