//! The vectors of descriptor version 3 (`docs/descriptor-vectors/`), which
//! every reader must reproduce: types and values, programs, witness stacks and
//! annexes, readable forms, `continues`, and the walk of a spent state.
//!
//! [`generate`] builds them with the pinned compiler and the reference
//! reader; `seqc descriptor vectors3 docs/descriptor-vectors` writes them, and
//! `--check` fails when the files differ. The readers, this crate's included,
//! check every derived field from the inputs alone (`tests/descriptor3.rs`,
//! and each mirror's tests).

use std::collections::BTreeMap;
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
use simplicityhl::simplicity::Cmr;
use simplicityhl::{Arguments, WitnessValues};

use crate::descriptor3::{
    annex_for, base64_encode, bits_value, follow_stack, parse_type, read_program,
    stack_budget, stack_size, structure, structure_text, value_bits, walk_stack,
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
// Types and values (§3.3)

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
                  refused_values.",
        "types": out,
        "refused_types": refused_types,
        "refused_values": rv,
    }))
}

// ---------------------------------------------------------------------------
// Programs (§3.2)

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
                  reads is unit, and the declared type says so (the last program).",
        "programs": [a, b, t, partial],
    }))
}

// ---------------------------------------------------------------------------
// A fixture contract for §3.7, §3.11 and §3.12

fn counter_source(selector: &str) -> String {
    let (top, take) = match selector {
        "bool" => ("false", "true"),
        _ => ("Left(u: ())", "Right(sig: Signature)"),
    };
    let verify = if selector == "bool" {
        "jet::bip_0340_verify((owner, jet::sig_all_hash()), witness::SIG);"
    } else {
        "jet::bip_0340_verify((owner, jet::sig_all_hash()), sig);"
    };
    format!(
        "fn main() {{
    let owner: Pubkey = witness::OWNER;
    let count: u32 = witness::COUNT;
    let ctx: Ctx8 = jet::sha_256_ctx_8_add_32(jet::tapdata_init(), owner);
    let ctx: Ctx8 = jet::sha_256_ctx_8_add_4(ctx, count);
    assert!(jet::eq_256(jet::sha_256_ctx_8_finalize(ctx), unwrap(jet::tappath(0))));
    match witness::PATH {{
        {top} => {{
            let next: u32 = witness::NEW_COUNT;
            let (carry, sum): (bool, u32) = jet::add_32(count, 1);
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

/// The fixture's descriptor: a counter that anyone moves on by one
/// (`top_up`) and its owner closes (`withdraw`). `selector` is `bool`, whose
/// arms carry nothing, or `either`, whose `withdraw` arm carries the owner's
/// signature.
fn counter(selector: &str) -> Result<(Value, String), String> {
    let source = counter_source(selector);
    let (path_ty, top, take) = match selector {
        "bool" => ("bool", "false", "true"),
        _ => ("Either<(),Signature>", "left", "right"),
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
    if selector == "bool" {
        witness.push(json!({"name": "SIG", "type": "Signature", "source": "signature:sig_all_hash:OWNER"}));
        withdraw["signer"] = "SIG".into();
    }
    let mut d = json!({
        "descriptor": 3,
        "template": {
            "name": format!("vectors/counter-{selector}"),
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
    seal_value(&mut d, &mut |_| Ok(source.clone()))?;
    // The fixture's source is in the vector file, not beside it.
    d["template"]["tree"]["branch"][0]["simplicity"]
        .as_object_mut()
        .expect("a leaf")
        .remove("source");
    d["template_hash"] = crate::descriptor::template_hash(&d["template"]).into();
    Descriptor3::from_value(&d)?;
    Ok((d, source))
}

/// The fixture owner's key: the test key whose secret is 32 bytes of 0x01,
/// published here so that anyone can reproduce the vectors' signatures.
fn owner_key() -> Keypair {
    let sk = SecretKey::from_slice(&[1u8; 32]).expect("a key");
    Keypair::from_secret_key(&Secp256k1::new(), &sk)
}

/// A spend of the fixture's `main` leaf at the instance (OWNER, `count`):
/// its stack (witness values, pruned program, root, control block) and the
/// transaction's output scripts.
fn spend(
    d: &Value,
    source: &str,
    count: u32,
    path: Value,
    new_count: Option<u32>,
    outputs: &[String],
) -> Result<Vec<Vec<u8>>, String> {
    let d3 = Descriptor3::from_value(d)?;
    let owner = hex(&owner_key().x_only_public_key().0.serialize());
    let params = BTreeMap::from([("OWNER".to_string(), owner.clone())]);
    let slots = BTreeMap::from([("COUNT".to_string(), format!("{count:08x}"))]);
    let x = d3.model().derive(&params, &slots)?;
    let leaf = &x.leaves["main"];
    let cb_hex = leaf.control_block.as_deref().expect("a control block");
    let cb_bytes = crate::descriptor::unhex_exact(cb_hex, cb_hex.len() / 2)?;
    let cb = ControlBlock::from_slice(&cb_bytes).map_err(|e| e.to_string())?;
    let cmr_hex = d["template"]["tree"]["branch"][0]["simplicity"]["cmr"]
        .as_str()
        .expect("sealed")
        .to_string();
    let cmr = Cmr::from_str(&cmr_hex).map_err(|e| e.to_string())?;
    let tx = Transaction {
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
        output: outputs
            .iter()
            .map(|s| TxOut {
                asset: confidential::Asset::Explicit(AssetId::from_slice(&[7u8; 32]).expect("an id")),
                value: confidential::Value::Explicit(1000),
                nonce: confidential::Nonce::Null,
                script_pubkey: Script::from(crate::descriptor::unhex_exact(s, s.len() / 2).expect("hex")),
                witness: TxOutWitness::default(),
            })
            .collect(),
    };
    let spk = Script::from(crate::descriptor::unhex_exact(&x.script_pubkey, 34)?);
    let utxo = ElementsUtxo {
        script_pubkey: spk,
        asset: confidential::Asset::Explicit(AssetId::from_slice(&[7u8; 32]).expect("an id")),
        value: confidential::Value::Explicit(1000 * outputs.len().max(1) as u64),
    };
    let genesis = BlockHash::from_str(GENESIS).map_err(|e| e.to_string())?;
    let env = ElementsEnv::new(Arc::new(tx), vec![utxo], 0, cmr, cb, None, genesis);
    let sighash = env.c_tx_env().sighash_all().to_byte_array();
    let sig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(sighash), &owner_key())
        .serialize();
    let compiled = crate::compile_expanded(source, Arguments::default())?;
    let mut map = std::collections::HashMap::new();
    let types = compiled.witness_types();
    let mut put = |name: &str, text: String| -> Result<(), String> {
        let wname = simplicityhl::str::WitnessName::from_str_unchecked(name);
        let ty = types
            .get(&wname)
            .ok_or_else(|| format!("no witness {name}"))?
            .clone();
        let v = simplicityhl::Value::parse_from_str(&text, &ty).map_err(|e| e.to_string())?;
        map.insert(wname, v);
        Ok(())
    };
    put("OWNER", format!("0x{owner}"))?;
    put("COUNT", count.to_string())?;
    put("NEW_COUNT", new_count.unwrap_or(0).to_string())?;
    let sig_hex = format!("0x{}", hex(&sig));
    let path_text = match &path {
        Value::Bool(b) => b.to_string(),
        Value::Object(m) if m.contains_key("left") => "Left(())".to_string(),
        _ => format!("Right({sig_hex})"),
    };
    put("PATH", path_text)?;
    if types.get(&simplicityhl::str::WitnessName::from_str_unchecked("SIG")).is_some() {
        put("SIG", sig_hex)?;
    }
    let satisfied = compiled.satisfy_with_env(WitnessValues::from(map), Some(&env))?;
    let (program, witness) = satisfied.redeem().to_vec_with_witness();
    Ok(vec![witness, program, crate::descriptor::unhex_exact(&cmr_hex, 32)?, cb_bytes])
}

fn instance(count: u32) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let owner = hex(&owner_key().x_only_public_key().0.serialize());
    (
        BTreeMap::from([("OWNER".to_string(), owner)]),
        BTreeMap::from([("COUNT".to_string(), format!("{count:08x}"))]),
    )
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

fn continues_and_walk() -> Result<(Value, Value), String> {
    let (dbool, sbool) = counter("bool")?;
    let (deither, seither) = counter("either")?;
    let d3 = Descriptor3::from_value(&dbool)?;
    let (params, slots) = instance(41);
    let next_spk = d3
        .model()
        .derive(&params, &instance(42).1)?
        .script_pubkey;
    let other = "0014".to_string() + &"ab".repeat(20);
    let top_up = spend(&dbool, &sbool, 41, json!(false), Some(42), &[next_spk.clone()])?;
    let withdraw = spend(&dbool, &sbool, 41, json!(true), None, &[other.clone()])?;
    let mut cases = Vec::new();
    for (name, stack, outputs) in [
        ("top_up, one output carries the next state", &top_up, vec![other.clone(), next_spk.clone()]),
        ("top_up, no output carries it", &top_up, vec![other.clone()]),
        ("top_up, two outputs carry it", &top_up, vec![next_spk.clone(), other.clone(), next_spk.clone()]),
        ("withdraw, whose declaration names a witness its spend pruned away", &withdraw, vec![next_spk.clone(), other.clone()]),
    ] {
        let got = follow_stack(&d3, &params, &slots, stack, &outputs);
        cases.push(json!({
            "name": name,
            "stack": hexes(stack),
            "outputs": outputs,
            "next": next_json(&got),
        }));
    }
    let continues = json!({
        "vectors": "continues",
        "about": "Following a spent state (docs/descriptor.md, continues). The descriptor is a \
                  fixture contract; the instance is params and slots. For each spend: its \
                  input's witness stack (witness values, pruned program, root, control block) \
                  and the output scripts of its transaction. A follower reads the witness \
                  values, picks the path, builds the next slots, derives the next script, and \
                  reports the one output that carries it, or that the next state is unknown \
                  (the reason is for people; a reader matches output and slots, or unknown).",
        "descriptor": dbool,
        "source": sbool,
        "params": params,
        "slots": slots,
        "cases": cases,
    });

    // §3.12: both cases of each fixture, and the failures.
    let d_either = Descriptor3::from_value(&deither)?;
    let either_top = spend(&deither, &seither, 41, json!({"left": null}), Some(42), &[other.clone()])?;
    let either_take = spend(&deither, &seither, 41, json!({"right": null}), None, &[other.clone()])?;
    let mut walks = Vec::new();
    let mut add = |name: &str, d: &Descriptor3, dv: &Value, stack: Vec<Vec<u8>>| {
        let got = match walk_stack(d, &params, &slots, &stack) {
            Ok((leaf, r)) => json!({"leaf": leaf, "values": r}),
            Err(e) => json!({"fails": e}),
        };
        walks.push(json!({
            "name": name,
            "descriptor": dv["template"]["name"],
            "stack": hexes(&stack),
            "reads": got,
        }));
    };
    add("bool selector, the false case (top_up)", &d3, &dbool, top_up.clone());
    add("bool selector, the true case (withdraw)", &d3, &dbool, withdraw.clone());
    add("Either<(),Signature> selector, the left case (top_up)", &d_either, &deither, either_top.clone());
    add("Either<(),Signature> selector, the right case (withdraw)", &d_either, &deither, either_take.clone());
    let mut s = top_up.clone();
    let n = s[1].len() - 1;
    s[1].truncate(n);
    add("a pruned program cut one byte short", &d3, &dbool, s);
    let mut s = top_up.clone();
    s[1] = either_top[1].clone();
    s[0] = either_top[0].clone();
    add("the pruned program of another program", &d3, &dbool, s);
    let mut s = top_up.clone();
    s[2] = either_top[2].clone();
    add("a root that is not the leaf's", &d3, &dbool, s);
    let mut s = top_up.clone();
    let last = s[3].len() - 1;
    s[3][last] ^= 1;
    add("a control block that reveals no leaf of the instance", &d3, &dbool, s);
    let mut s = top_up.clone();
    s[0].push(0);
    add("witness data with a byte left over", &d3, &dbool, s);
    let walk = json!({
        "vectors": "walk",
        "about": "Reading a spent state's witness values (docs/descriptor.md). descriptors are \
                  the fixture contracts; each case names one, and spends its instance params and \
                  slots. A reader checks the spend's leaf, decodes the pruned program with its \
                  witness data, walks it beside the template's program from the root, and \
                  reports each reached witness's value, or that the walk fails (the reason is \
                  for people; a reader matches the values, or a failure).",
        "descriptors": [dbool, deither],
        "params": params,
        "slots": slots,
        "cases": walks,
    });
    Ok((continues, walk))
}

// ---------------------------------------------------------------------------
// Stacks and annexes (§3.7)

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
    Ok(out)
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
