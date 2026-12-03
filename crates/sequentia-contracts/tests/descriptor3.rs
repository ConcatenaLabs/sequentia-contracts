//! Descriptor version 3: the re-sealed templates, the vectors of
//! `docs/descriptor-vectors`, and the readable forms of
//! `mirrors/fixtures/refusals.json`. Every derived field is checked with the
//! reader alone, from each vector's inputs; the generator is checked to write
//! the files as they are. The Python, JavaScript and Go mirrors check the same
//! files with readers of their own.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sequentia_contracts::descriptor::{parse_json, template_hash, VectorsV2};
use sequentia_contracts::descriptor3::{
    annex_for, base64_decode, bits_value, follow_stack, parse_type, read_program,
    read_pruned_cost, readable_form, stack_budget, stack_size, structure, structure_text,
    value_bits, walk_stack, Descriptor3, Next,
};
use serde_json::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load(rel: &str) -> Value {
    let text = std::fs::read_to_string(root().join(rel)).unwrap();
    parse_json(&text).unwrap()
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

const CARRIED: [&str; 9] = [
    "one_key",
    "one_key_exit",
    "faucet_drip",
    "pignus_vault",
    "pignus_offer",
    "pignus_vault_threshold",
    "pignus_offer_threshold",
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
        let model = d.model();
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
}

#[test]
fn types_and_values() {
    let v = load("docs/descriptor-vectors/types.json");
    for c in v["types"].as_array().unwrap() {
        let t = c["type"].as_str().unwrap();
        let ty = parse_type(t).unwrap();
        assert_eq!(ty.to_string(), t);
        let s = structure(&ty);
        assert_eq!(structure_text(&s), c["structure"].as_str().unwrap(), "{t}");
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
    for c in v["refused_values"].as_array().unwrap() {
        let ty = parse_type(c["type"].as_str().unwrap()).unwrap();
        assert!(value_bits(&ty, &c["json"]).is_err(), "{c}");
    }
}

#[test]
fn programs() {
    let v = load("docs/descriptor-vectors/programs.json");
    let ps = v["programs"].as_array().unwrap();
    for p in ps {
        let bytes = base64_decode(p["program"].as_str().unwrap()).unwrap();
        let facts = read_program(&bytes).unwrap();
        assert_eq!(facts.cmr, p["cmr"].as_str().unwrap());
        let got: Vec<String> = facts.witness_types.iter().map(|t| structure_text(t)).collect();
        let want: Vec<&str> = p["witness_nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["structure"].as_str().unwrap())
            .collect();
        assert_eq!(got, want, "{}", p["name"]);
        assert_eq!(facts.cost_milli, p["cost_milli"].as_u64().unwrap());
        assert_eq!(facts.cost_milli.div_ceil(1000), p["max_cost_wu"].as_u64().unwrap());
    }
    // Swapping two same-typed names moves the names, not the program.
    assert_eq!(ps[0]["program"], ps[1]["program"]);
    assert_eq!(ps[0]["cmr"], ps[1]["cmr"]);
    assert_ne!(ps[0]["witness_nodes"], ps[1]["witness_nodes"]);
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
}

#[test]
fn the_walk() {
    let v = load("docs/descriptor-vectors/walk.json");
    let ds: BTreeMap<String, Descriptor3> = v["descriptors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["template"]["name"].as_str().unwrap().to_string(),
                Descriptor3::from_value(d).unwrap(),
            )
        })
        .collect();
    let (params, slots) = (strings(&v["params"]), strings(&v["slots"]));
    for c in v["cases"].as_array().unwrap() {
        let d = &ds[c["descriptor"].as_str().unwrap()];
        let got = walk_stack(d, &params, &slots, &stack(&c["stack"]));
        match c["reads"].get("values") {
            Some(values) => {
                let (leaf, r) = got.unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
                assert_eq!(leaf, c["reads"]["leaf"].as_str().unwrap());
                assert_eq!(serde_json::to_value(r).unwrap(), *values, "{}", c["name"]);
            }
            None => assert!(got.is_err(), "{}", c["name"]),
        }
    }
}

#[test]
fn continues() {
    let v = load("docs/descriptor-vectors/continues.json");
    let d = Descriptor3::from_value(&v["descriptor"]).unwrap();
    let (params, slots) = (strings(&v["params"]), strings(&v["slots"]));
    for c in v["cases"].as_array().unwrap() {
        let outputs: Vec<String> = c["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap().to_string())
            .collect();
        let got = follow_stack(&d, &params, &slots, &stack(&c["stack"]), &outputs);
        match (&got, c["next"].get("output")) {
            (Next::Found { output, slots }, Some(o)) => {
                assert_eq!(*output as u64, o.as_u64().unwrap());
                assert_eq!(*slots, strings(&c["next"]["slots"]));
            }
            (Next::Unknown(_), None) => {}
            _ => panic!("{}: {got:?}", c["name"]),
        }
    }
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
        let got = readable_form(&d.template, case["leaf"].as_str().unwrap(), values.as_ref());
        assert_eq!(got, case["expect"].as_str(), "{}", case["name"]);
    }
}

#[test]
fn the_generator_writes_the_vectors_as_they_are() {
    sequentia_contracts::vectors3::write(&root().join("docs/descriptor-vectors"), true).unwrap();
}
