//! Descriptor version 3: the re-sealed templates, the vectors of
//! `docs/descriptor-vectors`, and the readable forms of
//! `mirrors/fixtures/refusals.json`. Every derived field is checked with the
//! reader alone, from each vector's inputs; the generator is checked to write
//! the files as they are. The Python, JavaScript and Go mirrors read versions 1
//! and 2 only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sequentia_contracts::descriptor::{parse_json, template_hash, VectorsV2};
use sequentia_contracts::descriptor3::{
    annex_for, base64_decode, bits_value, follow_stack, leaf_count, parse_type, read_program,
    read_pruned_cost, readable_form, stack_budget, stack_size, structure, structure_brief, structure_text,
    value_bits, walk_stack, Descriptor3, Next,
};
use serde_json::Value;

/// Runs `f` on a thread of its own and fails when it gives no answer within
/// `secs` seconds, so that a reader that hangs fails its test rather than
/// stalling the run.
fn within<T: Send + 'static>(secs: u64, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    sequentia_contracts::budget::record_readings(true);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = f();
        // The readings it finished go back with the answer, so that the
        // steps the test pins count them.
        let _ = tx.send((out, sequentia_contracts::budget::take_finished()));
    });
    let (out, readings) = rx
        .recv_timeout(std::time::Duration::from_secs(secs))
        .unwrap_or_else(|_| panic!("{what}: no answer within {secs} s"));
    sequentia_contracts::budget::extend_finished(readings);
    out
}

fn root() -> PathBuf {
    sequentia_contracts::budget::record_readings(true);
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A vector or fixture file: JSON that holds, as test inputs, numbers and
/// nesting a descriptor file may not, so it is read with no such rule.
fn load(rel: &str) -> Value {
    use serde::Deserialize;
    let text = std::fs::read_to_string(root().join(rel)).unwrap();
    let mut de = serde_json::Deserializer::from_str(&text);
    de.disable_recursion_limit();
    Value::deserialize(&mut de).unwrap()
}

/// Pins the steps this test's readings took, all together
/// (`tests/descriptor3_steps.json`; `STEPS_RECORD=1` writes them after a
/// change meant to move them), so that a charge taken out of any loop these
/// vectors reach fails a test.
fn pin_steps(test: &str) {
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    let steps: u64 = sequentia_contracts::budget::take_finished()
        .iter()
        .map(|(terms, _)| terms.iter().sum::<u64>())
        .sum();
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = root().join("crates/sequentia-contracts/tests/descriptor3_steps.json");
    let mut pins: serde_json::Map<String, Value> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    if std::env::var_os("STEPS_RECORD").is_some() {
        pins.insert(test.to_string(), steps.into());
        std::fs::write(&path, serde_json::to_string_pretty(&pins).unwrap() + "\n").unwrap();
    } else {
        let pinned = pins.get(test).and_then(Value::as_u64);
        assert_eq!(pinned, Some(steps), "{test}: its readings took {steps} steps; rerun with STEPS_RECORD=1 if that is meant");
    }
}

fn strings(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect()
}

fn stack(v: &Value) -> Vec<Vec<u8>> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| {
            let s = x.as_str().unwrap();
            sequentia_contracts::descriptor::unhex_exact(s, s.len() / 2).unwrap()
        })
        .collect()
}

const CARRIED: [&str; 13] = [
    "one_key",
    "one_key_exit",
    "faucet_drip",
    "pignus_vault",
    "pignus_vault_3",
    "pignus_offer",
    "pignus_offer_3",
    "pignus_vault_threshold",
    "pignus_vault_threshold_2",
    "pignus_offer_threshold",
    "pignus_offer_threshold_2",
    "capped_sale",
    "subscription_escrow",
];

#[test]
fn every_re_seal_is_read_and_keeps_its_version_2_outputs() {
    for t in CARRIED {
        let dir = root().join("templates").join(t);
        let text = std::fs::read_to_string(dir.join("descriptor.v3.json")).unwrap();
        let d = Descriptor3::parse(&text).unwrap_or_else(|e| panic!("{t}: {e}"));
        sequentia_contracts::seal3::check_sources(&parse_json(&text).unwrap(), &dir)
            .unwrap_or_else(|e| panic!("{t}: {e}"));
        let v3 = VectorsV2::load(&dir.join("vectors.v3.json")).unwrap();
        let old = load(&format!("templates/{t}/vectors.json"));
        assert_eq!(v3.template_hash, d.template_hash, "{t}");
        let model = d.model().unwrap();
        for (case, before) in v3.addresses.iter().zip(old["addresses"].as_array().unwrap()) {
            let x = model.derive(&case.params, &case.slots).unwrap();
            assert_eq!(x.leaves, case.leaves, "{t}");
            assert_eq!(x.script_pubkey, case.script_pubkey, "{t}");
            assert_eq!(x.script_pubkey, before["script_pubkey"].as_str().unwrap(), "{t}");
            assert_eq!(x.output_key, before["output_key"].as_str().unwrap(), "{t}");
            for (chain, a) in &case.address {
                assert_eq!(a, before["address"][chain].as_str().unwrap(), "{t}");
            }
        }
    }
    pin_steps("every_re_seal_is_read_and_keeps_its_version_2_outputs");
}

#[test]
fn the_renamed_leaves_are_section_3_8s() {
    // A leaf that shared its name with a path takes the suffix _leaf.
    let renamed = [
        ("one_key_exit", vec!["spend_leaf", "exit_leaf"]),
        ("faucet_drip", vec!["drip_leaf", "recover_leaf"]),
        ("capped_sale", vec!["reclaim_leaf"]),
        ("subscription_escrow", vec!["release_leaf", "cancel_leaf", "refund_leaf"]),
    ];
    for (t, leaves) in renamed {
        let text = std::fs::read_to_string(root().join(format!("templates/{t}/descriptor.v3.json"))).unwrap();
        let d = Descriptor3::parse(&text).unwrap();
        let names: Vec<String> = d
            .template
            .tree
            .leaves()
            .iter()
            .filter_map(|(l, _)| l.name().map(str::to_string))
            .collect();
        for l in leaves {
            assert!(names.iter().any(|n| n == l), "{t}: {l}");
            let path = l.trim_end_matches("_leaf");
            assert!(d.template.paths.iter().any(|p| p.name == path && p.leaf.as_deref() == Some(l)));
        }
    }
    pin_steps("the_renamed_leaves_are_section_3_8s");
}

#[test]
fn types_and_values() {
    let v = load("docs/descriptor-vectors/types.json");
    for c in v["types"].as_array().unwrap() {
        let t = c["type"].as_str().unwrap();
        let owned = t.to_string();
        let ty = within(5, t, move || parse_type(&owned)).unwrap();
        assert_eq!(leaf_count(&ty).unwrap(), c["leaves"].as_u64().unwrap(), "{t}");
        assert_eq!(ty.to_string(), t);
        let s = structure(&ty).unwrap();
        assert_eq!(structure_text(&s).unwrap(), c["structure"].as_str().unwrap(), "{t}");
        assert_eq!(s.bit_width() as u64, c["bit_width"].as_u64().unwrap(), "{t}");
        for x in c["values"].as_array().unwrap() {
            let bits = value_bits(&ty, &x["json"]).unwrap();
            let text: String = bits.iter().map(|b| if *b { '1' } else { '0' }).collect();
            assert_eq!(text, x["bits"].as_str().unwrap(), "{t}");
            let mut at = 0;
            assert_eq!(bits_value(&ty, &bits, &mut at).unwrap(), x["json"]);
            assert_eq!(at, bits.len());
        }
    }
    for t in v["refused_types"].as_array().unwrap() {
        assert!(parse_type(t.as_str().unwrap()).is_err(), "{t}");
    }
    for t in v["over_limit"].as_array().unwrap() {
        let owned = t.as_str().unwrap().to_string();
        let err = within(5, t.as_str().unwrap(), move || parse_type(&owned)).expect_err("read");
        assert!(err.contains("over the limit of 512"), "{t}: {err}");
    }
    for c in v["refused_values"].as_array().unwrap() {
        let ty = parse_type(c["type"].as_str().unwrap()).unwrap();
        assert!(value_bits(&ty, &c["json"]).is_err(), "{c}");
    }
    pin_steps("types_and_values");
}

#[test]
fn programs() {
    let v = load("docs/descriptor-vectors/programs.json");
    let ps = v["programs"].as_array().unwrap();
    for p in ps {
        let bytes = base64_decode(p["program"].as_str().unwrap()).unwrap();
        let name = p["name"].as_str().unwrap();
        let read = within(5, name, move || {
            read_program(&bytes).map(|f| {
                let types: Vec<String> = f.witness_types.iter().map(|t| structure_brief(t).unwrap()).collect();
                (f, types)
            })
        });
        if let Some(why) = p["refused"].as_str() {
            let err = read.map(|_| ()).expect_err(name);
            assert!(err.contains(why), "{name}: {err}");
            continue;
        }
        let (facts, got) = read.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(facts.cmr, p["cmr"].as_str().unwrap());
        let want: Vec<&str> = p["witness_nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["structure"].as_str().unwrap())
            .collect();
        assert_eq!(got, want, "{}", p["name"]);
        assert_eq!(facts.cost_milli, p["cost_milli"].as_u64().unwrap(), "{}", p["name"]);
        assert_eq!(facts.cost_milli.div_ceil(1000), p["max_cost_wu"].as_u64().unwrap());
        if let Some(z) = p["fail_at_zero_milli"].as_u64() {
            assert_eq!(facts.fail_at_zero_milli, z, "{}", p["name"]);
        }
    }
    // Swapping two same-typed names moves the names, not the program.
    assert_eq!(ps[0]["program"], ps[1]["program"]);
    assert_eq!(ps[0]["cmr"], ps[1]["cmr"]);
    assert_ne!(ps[0]["witness_nodes"], ps[1]["witness_nodes"]);
    pin_steps("programs");
}

/// A fixture contract: the descriptors named in a vector file, by name.
fn fixtures(v: &Value) -> BTreeMap<String, Descriptor3> {
    v["descriptors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let d = &e["descriptor"];
            (
                d["template"]["name"].as_str().unwrap().to_string(),
                Descriptor3::from_value(d).unwrap_or_else(|err| panic!("{}: {err}", d["template"]["name"])),
            )
        })
        .collect()
}

#[test]
fn stacks_and_annexes() {
    let v = load("docs/descriptor-vectors/stacks.json");
    let mut lengths = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        let items = stack(&c["stack"]);
        let cost = read_pruned_cost(&items[0], &items[1]).unwrap();
        let wu = cost.div_ceil(1000);
        let annex = annex_for(&items, wu).unwrap();
        let mut full = items.clone();
        if let Some(a) = &annex {
            full.push(a.clone());
        }
        assert_eq!(stack_size(&items) as u64, c["size"].as_u64().unwrap());
        assert_eq!(stack_budget(&items), c["budget"].as_u64().unwrap());
        assert_eq!(cost, c["cost_milli"].as_u64().unwrap());
        assert_eq!(wu, c["cost_wu"].as_u64().unwrap());
        assert_eq!(annex.as_ref().map(|a| sequentia_contracts::hex(a)), c["annex"].as_str().map(str::to_string));
        assert_eq!(stack_size(&full) as u64, c["final_size"].as_u64().unwrap());
        assert_eq!(stack_budget(&full), c["final_budget"].as_u64().unwrap());
        lengths.push(annex.map_or(0, |a| a.len()));
    }
    assert_eq!(lengths[0], 0);
    assert_eq!(lengths[1], 1);
    assert!(lengths[2] > 252);
    pin_steps("stacks_and_annexes");
}

#[test]
fn the_walk() {
    let v = load("docs/descriptor-vectors/walk.json");
    let ds = fixtures(&v);
    for c in v["cases"].as_array().unwrap() {
        let d = &ds[c["descriptor"].as_str().unwrap()];
        let got = walk_stack(d, &strings(&c["params"]), &strings(&c["slots"]), &stack(&c["stack"]));
        match c["reads"].get("values") {
            Some(values) => {
                let (leaf, r) = got.unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
                assert_eq!(leaf, c["reads"]["leaf"].as_str().unwrap());
                assert_eq!(serde_json::to_value(r).unwrap(), *values, "{}", c["name"]);
            }
            None => assert!(got.is_err(), "{}", c["name"]),
        }
    }
    pin_steps("the_walk");
}

#[test]
fn continues() {
    let v = load("docs/descriptor-vectors/continues.json");
    let ds = fixtures(&v);
    for c in v["cases"].as_array().unwrap() {
        let d = &ds[c["descriptor"].as_str().unwrap()];
        let outputs: Vec<String> = c["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap().to_string())
            .collect();
        let got = follow_stack(d, &strings(&c["params"]), &strings(&c["slots"]), &stack(&c["stack"]), &outputs);
        match (&got, c["next"].get("output")) {
            (Next::Found { output, slots }, Some(o)) => {
                assert_eq!(*output as u64, o.as_u64().unwrap());
                assert_eq!(*slots, strings(&c["next"]["slots"]));
            }
            (Next::Unknown(why), None) => {
                let unit = "the reading needs a value from a part that is unit in the spend";
                if c["next"]["unknown"].as_str().unwrap().contains(unit) {
                    assert!(why.contains(unit), "{}: {why}", c["name"]);
                }
            }
            _ => panic!("{}: {got:?}", c["name"]),
        }
    }
    pin_steps("continues");
}

fn edit(doc: &mut Value, op: &Value) {
    let o = op.as_object().unwrap();
    let path = o["at"].as_array().unwrap();
    let (last, init) = path.split_last().unwrap();
    let mut target = doc;
    for k in init {
        target = match k {
            Value::String(s) => &mut target[s.as_str()],
            _ => &mut target[k.as_u64().unwrap() as usize],
        };
    }
    let slot = |t: &mut Value, v: Value| match last {
        Value::String(k) => t[k.as_str()] = v,
        _ => t[last.as_u64().unwrap() as usize] = v,
    };
    if let Some(v) = o.get("set") {
        slot(target, v.clone());
    } else if o.contains_key("delete") {
        match last {
            Value::String(k) => {
                target.as_object_mut().unwrap().remove(k);
            }
            _ => {
                target.as_array_mut().unwrap().remove(last.as_u64().unwrap() as usize);
            }
        }
    } else if let Some(v) = o.get("append") {
        let t = match last {
            Value::String(k) => &mut target[k.as_str()],
            _ => &mut target[last.as_u64().unwrap() as usize],
        };
        t.as_array_mut().unwrap().push(v.clone());
    } else {
        panic!("unknown edit {op}");
    }
}

#[test]
fn every_form() {
    let corpus = load("mirrors/fixtures/refusals.json");
    let forms = corpus["forms"].as_array().unwrap();
    assert!(forms.len() > 20);
    for case in forms {
        let mut doc = load(case["base"].as_str().unwrap());
        for op in case["edit"].as_array().unwrap() {
            edit(&mut doc, op);
        }
        doc["template_hash"] = template_hash(&doc["template"]).into();
        let d = Descriptor3::from_value(&doc).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
        let values = case.get("values").map(strings);
        let got = readable_form(&d.template, case["leaf"].as_str().unwrap(), values.as_ref()).unwrap();
        assert_eq!(got, case["expect"].as_str(), "{}", case["name"]);
    }
    pin_steps("every_form");
}

#[test]
fn the_generator_writes_the_vectors_as_they_are() {
    sequentia_contracts::vectors3::write(&root().join("docs/descriptor-vectors"), true).unwrap();
    pin_steps("the_generator_writes_the_vectors_as_they_are");
}

/// Sealing takes each declared type from the compiled program: the type the
/// file writes, with `()` for every part the program never reads.
#[test]
fn sealing_writes_unit_for_every_part_the_program_never_reads() {
    sequentia_contracts::budget::record_readings(true);
    let source = "fn main() {
    let t: ((u8, u16), (bool, (u32, u64))) = witness::T;
    let (p, q): ((u8, u16), (bool, (u32, u64))) = t;
    let (b, r): (bool, (u32, u64)) = q;
    let (c, d): (u32, u64) = r;
    assert!(b);
    assert!(jet::eq_32(c, 7));
}
";
    let mut d = serde_json::json!({
        "descriptor": 3,
        "template": {
            "name": "tests/partial", "version": 1, "summary": "Reads part of T.",
            "internal_key": sequentia_contracts::descriptor::NUMS_KEY,
            "params": [], "slots": [],
            "budget": {"per_witness_byte": 4, "offset": 50, "max": 4000050},
            "tree": {"leaf": "main", "simplicity": {"source": "partial.simf",
                "witness": [{"name": "T", "type": "((u8,u16),(bool,(u32,u64)))", "source": "spender"}]}},
            "paths": [{"name": "spend", "leaf": "main", "who": "anyone", "effect": "Spends it."}],
        },
        "template_hash": "",
        "chains": [{"name": "elementsregtest", "genesis": null, "bech32_hrp": "ert"}],
    });
    sequentia_contracts::seal3::seal_value(&mut d, &mut |_| Ok(source.to_string())).unwrap();
    assert_eq!(
        d["template"]["tree"]["simplicity"]["witness"][0]["type"],
        "((),(bool,(u32,())))"
    );
    pin_steps("sealing_writes_unit_for_every_part_the_program_never_reads");
}

/// A type shared at every level is never walked as a tree: comparing two
/// such types visits each pair of parts once, and a part of no width is
/// skipped without descending. Here, 2^40 units against the 2^40-bit word.
#[test]
fn a_shared_type_is_compared_and_skipped_in_time() {
    use sequentia_contracts::descriptor3::{narrows, read_under, Structure};
    let doubled = |mut f: Structure| {
        for _ in 0..40 {
            f = Structure::product(&f, &f);
        }
        f
    };
    let units = doubled(Structure::unit());
    let word = doubled(Structure::sum(&Structure::unit(), &Structure::unit()));
    let u = units.clone();
    assert!(within(5, "narrows", move || narrows(&u, &word).unwrap()));
    let read = within(5, "read_under", move || {
        let mut at = 0;
        read_under(&parse_type("()").unwrap(), &units, &[], &mut at).map(|v| (v, at))
    });
    assert_eq!(read.unwrap(), (Value::Null, 0));
    pin_steps("a_shared_type_is_compared_and_skipped_in_time");
}

/// The jets' types, made into type variables once each per program, number at
/// most `budget::k::JET_VARS`: their distinct parts over every Elements jet.
#[test]
fn the_jets_types_fit_the_bound() {
    use sequentia_contracts::simplicity::jet::{Elements, Jet};
    use sequentia_contracts::simplicity::types::Final;
    use std::collections::HashSet;
    use std::sync::Arc;
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut stack: Vec<Arc<Final>> = Vec::new();
    for j in Elements::ALL {
        stack.push(j.source_ty().to_final());
        stack.push(j.target_ty().to_final());
    }
    while let Some(t) = stack.pop() {
        if !seen.insert(t.tmr().to_byte_array()) {
            continue;
        }
        if let Some((a, b)) = t.as_sum().or_else(|| t.as_product()) {
            stack.push(Arc::clone(a));
            stack.push(Arc::clone(b));
        }
    }
    println!("the jets' types have {} distinct parts", seen.len());
    assert!(seen.len() as u64 <= sequentia_contracts::budget::k::JET_VARS);
    pin_steps("the_jets_types_fit_the_bound");
}

/// The limit on type variables is at least eight times what a reading of any
/// carried template makes.
#[test]
fn the_type_variable_limit_is_eight_times_the_carried_templates() {
    use sequentia_contracts::budget::take_finished;
    use sequentia_contracts::scan3::MAX_TYPE_VARS;
    let mut most = (0, String::new());
    for entry in std::fs::read_dir(root().join("templates")).unwrap() {
        let path = entry.unwrap().path().join("descriptor.v3.json");
        if !path.exists() {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = take_finished();
        Descriptor3::parse(&text).unwrap();
        for (_, m) in take_finished() {
            if m.type_vars > most.0 {
                most = (m.type_vars, path.display().to_string());
            }
        }
    }
    println!("the carried templates' readings make at most {} type variables ({})", most.0, most.1);
    assert!(most.0 > 0 && most.0 * 8 <= MAX_TYPE_VARS);
}

/// `leaf_kind` and `readable_form` are public and work on input: called on
/// their own they are readings of their own, so a debug build's check that
/// no step is taken outside a reading holds. Given values that lack a lock's
/// value, a lock leaf is `unknown`, never a key's at any time.
#[test]
fn a_leaf_kind_called_on_its_own_is_a_reading_and_a_missing_lock_is_unknown() {
    use sequentia_contracts::descriptor3::{leaf_kind, LeafKind};
    let text = std::fs::read_to_string(root().join("templates/one_key_exit/descriptor.v3.json")).unwrap();
    let d = Descriptor3::parse(&text).unwrap();
    let _ = sequentia_contracts::budget::take_finished();
    let index: BTreeMap<&str, _> = d.template.params.iter().map(|p| (p.name.as_str(), p)).collect();
    let leaves = d.template.tree.leaves();
    let kinds: Vec<LeafKind> = leaves.iter().map(|(n, _)| leaf_kind(&d.template, &index, n, None).unwrap()).collect();
    assert!(kinds.iter().any(|k| matches!(k, LeafKind::RelativeLockThenKey { .. })), "{kinds:?}");
    // Each call was a reading of its own.
    assert_eq!(sequentia_contracts::budget::take_finished().len(), leaves.len());
    let lock = leaves.iter().find(|(n, _)| matches!(leaf_kind(&d.template, &index, n, None), Ok(LeafKind::RelativeLockThenKey { .. }))).unwrap().0;
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    values.insert("PK".into(), "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into());
    assert!(matches!(leaf_kind(&d.template, &index, lock, Some(&values)).unwrap(), LeafKind::Unknown { .. }));
    for bad in ["5", "+0000005", "0000000G", "00000005ff"] {
        values.insert("EXIT_DELAY".into(), bad.into());
        assert!(matches!(leaf_kind(&d.template, &index, lock, Some(&values)).unwrap(), LeafKind::Unknown { .. }), "{bad}");
    }
    values.insert("EXIT_DELAY".into(), "00000005".into());
    assert!(matches!(leaf_kind(&d.template, &index, lock, Some(&values)).unwrap(), LeafKind::RelativeLockThenKey { .. }));
    // readable_form too.
    let name = lock.name().unwrap();
    let _ = sequentia_contracts::budget::take_finished();
    assert_eq!(readable_form(&d.template, name, None).unwrap(), Some("relative-lock-then-key"));
    assert_eq!(sequentia_contracts::budget::take_finished().len(), 1);
}

/// No set or map of the reader is keyed by a hash of what the input chooses:
/// wasm's hasher is not keyed, so such a key could be made to collide. Each
/// is ordered; a `HashMap` here is keyed by a node's address only.
#[test]
fn no_set_or_map_of_the_reader_hashes_what_the_input_chooses() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for file in ["api.rs", "budget.rs", "descriptor.rs", "descriptor3.rs", "scan3.rs"] {
        let text = std::fs::read_to_string(src.join(file)).unwrap();
        assert!(!text.contains("HashSet"), "{file} holds a HashSet");
        for (i, _) in text.match_indices("HashMap<") {
            let after = &text[i + "HashMap<".len()..];
            assert!(after.starts_with("*const") || after.starts_with("WitnessName"), "{file}: a HashMap keyed by {}", &after[..after.find(',').unwrap_or(20).min(40)]);
        }
    }
}

/// Every optional field in a version 3 descriptor refuses an explicit `null`;
/// `chains[i].genesis` and `measured` alone accept `null`.
#[test]
fn every_optional_v3_field_refuses_explicit_null() {
    let base: Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("templates/one_key_exit/descriptor.v3.json")).unwrap(),
    )
    .unwrap();
    let mut ok = base.clone();
    ok["measured"] = Value::Null;
    ok["chains"][0]["genesis"] = Value::Null;
    Descriptor3::from_value(&ok).unwrap();

    let paths: &[(&str, &[&str])] = &[
        ("key_path", &["key_path"]),
        ("path.leaf", &["paths", "0", "leaf"]),
        ("path.select", &["paths", "0", "select"]),
        ("path.signer", &["paths", "0", "signer"]),
        ("path.continues", &["paths", "0", "continues"]),
        ("simplicity.source", &["tree", "branch", "0", "branch", "0", "simplicity", "source"]),
        ("simplicity.source_sha256", &["tree", "branch", "0", "branch", "0", "simplicity", "source_sha256"]),
        ("simplicity.compiler", &["tree", "branch", "0", "branch", "0", "simplicity", "compiler"]),
        ("simplicity.witness.role", &["tree", "branch", "0", "branch", "0", "simplicity", "witness", "0", "role"]),
        ("simplicity.witness.label", &["tree", "branch", "0", "branch", "0", "simplicity", "witness", "0", "label"]),
        ("tapscript.witness.type", &["tree", "branch", "1", "witness", "0", "type"]),
        ("tapscript.witness.role", &["tree", "branch", "1", "witness", "0", "role"]),
        ("tapscript.witness.label", &["tree", "branch", "1", "witness", "0", "label"]),
    ];
    for (label, segs) in paths {
        let mut d = base.clone();
        let mut cur = &mut d["template"];
        for seg in &segs[..segs.len() - 1] {
            cur = if let Ok(i) = seg.parse::<usize>() { &mut cur[i] } else { &mut cur[*seg] };
        }
        let last = segs[segs.len() - 1];
        cur[last] = Value::Null;
        d["template_hash"] = template_hash(&d["template"]).into();
        let err = Descriptor3::from_value(&d).unwrap_err();
        assert!(!err.is_empty(), "{label} was accepted as null");
    }
}
