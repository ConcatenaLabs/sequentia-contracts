//! Every template's descriptor validates (each source compiles to its recorded
//! root and cost bound under the pinned compiler), and its golden vectors are
//! exactly what the descriptor derives. Every refusal in
//! `mirrors/fixtures/refusals.json` is made, for its reason. The Python,
//! JavaScript and Go mirrors check the same vectors and the same refusals, so
//! all four implementations agree.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sequentia_contracts::descriptor::{
    template_hash, Descriptor, Node, TreeVector, Vectors, VectorsV2,
};
use serde_json::{json, Value};

/// A fixture file, read as plain JSON: it is not a descriptor file, nests
/// deeper than serde_json's default limit, and holds numbers the descriptor
/// rule refuses.
fn read_fixture(text: &str) -> Value {
    use serde::Deserialize;
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    Value::deserialize(&mut de).unwrap()
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every template, and every fixture that is a descriptor.
fn descriptor_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for base in ["templates", "mirrors/fixtures"] {
        for e in std::fs::read_dir(root().join(base)).unwrap() {
            let p = e.unwrap().path();
            if p.join("descriptor.json").is_file() {
                dirs.push(p);
            }
        }
    }
    dirs.sort();
    assert!(dirs.iter().any(|d| d.ends_with("one_key_exit")));
    dirs
}

#[test]
fn every_template_validates_and_matches_its_vectors() {
    for dir in descriptor_dirs() {
        let d = Descriptor::load(&dir.join("descriptor.json")).unwrap();
        d.validate(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        if d.descriptor == 1 {
            let v = Vectors::load(&dir.join("vectors.json")).unwrap();
            assert!(!v.addresses.is_empty(), "{}", dir.display());
            assert_eq!(v.regenerate(&d).unwrap(), v, "{}", dir.display());
        } else {
            let v = VectorsV2::load(&dir.join("vectors.json")).unwrap();
            assert!(!v.addresses.is_empty(), "{}", dir.display());
            assert_eq!(v.regenerate(&d).unwrap(), v, "{}", dir.display());
        }
    }
}

fn load(dir: &str) -> (PathBuf, Descriptor) {
    let dir = root().join(dir);
    let d = Descriptor::load(&dir.join("descriptor.json")).unwrap();
    (dir, d)
}

#[test]
fn a_version_1_template_is_the_version_2_fixture() {
    // The fixture is one_key written out as a version 2 tree. The reader's
    // own reading of version 1 gives exactly its template, and the two sets
    // of vectors give the same addresses.
    let (dir, d) = load("templates/one_key");
    let (fdir, f) = load("mirrors/fixtures/one_key_as_v2");
    assert_eq!(d.as_v2(&dir).unwrap(), f.template);
    assert_eq!(
        std::fs::read(dir.join("one_key.simf")).unwrap(),
        std::fs::read(fdir.join("one_key.simf")).unwrap()
    );
    let a = Vectors::load(&dir.join("vectors.json")).unwrap();
    let b = VectorsV2::load(&fdir.join("vectors.json")).unwrap();
    assert_eq!(a.addresses.len(), b.addresses.len());
    for (x, y) in a.addresses.iter().zip(&b.addresses) {
        assert_eq!(x.params, y.params);
        assert_eq!(x.address, y.address);
        assert_eq!(x.data_leaf, y.leaves["params"].hash);
        assert_eq!(x.program_leaf, y.leaves["program"].hash);
        assert_eq!(Some(&x.param_bytes), y.leaves["params"].data.as_ref());
    }
}

fn edit(doc: &mut Value, op: &Value) {
    let at = op["at"].as_array().unwrap();
    let mut target = doc;
    for k in &at[..at.len() - 1] {
        target = match k {
            Value::String(s) => target.get_mut(s.as_str()).unwrap(),
            Value::Number(n) => target.get_mut(n.as_u64().unwrap() as usize).unwrap(),
            _ => panic!("bad path"),
        };
    }
    let last = &at[at.len() - 1];
    let o = op.as_object().unwrap();
    if let Some(v) = o.get("set") {
        match last {
            Value::String(s) => {
                target[s.as_str()] = v.clone();
            }
            Value::Number(n) => target[n.as_u64().unwrap() as usize] = v.clone(),
            _ => panic!("bad path"),
        }
    } else if o.contains_key("delete") {
        match last {
            Value::String(s) => {
                target.as_object_mut().unwrap().remove(s.as_str());
            }
            Value::Number(n) => {
                target
                    .as_array_mut()
                    .unwrap()
                    .remove(n.as_u64().unwrap() as usize);
            }
            _ => panic!("bad path"),
        }
    } else if let Some(v) = o.get("append") {
        target[last.as_str().unwrap()]
            .as_array_mut()
            .unwrap()
            .push(v.clone());
    } else if let Some(v) = o.get("suffix") {
        let k = last.as_str().unwrap();
        let s = format!("{}{}", target[k].as_str().unwrap(), v.as_str().unwrap());
        target[k] = s.into();
    } else if let Some(v) = o.get("repeat") {
        let s = v.as_str().unwrap().repeat(o["times"].as_u64().unwrap() as usize);
        match last {
            Value::String(k) => target[k.as_str()] = s.into(),
            _ => target[last.as_u64().unwrap() as usize] = s.into(),
        }
    } else {
        panic!("unknown edit {op}");
    }
}

/// A case's base: a template directory's `descriptor.json`, or the file named.
fn base_path(case: &Value) -> PathBuf {
    let base = root().join(case["base"].as_str().unwrap());
    if base.extension().is_some_and(|e| e == "json") {
        base
    } else {
        base.join("descriptor.json")
    }
}

fn refusal_text(case: &Value) -> String {
    let mut text = std::fs::read_to_string(base_path(case)).unwrap();
    if let Some(replacements) = case.get("text") {
        for r in replacements.as_array().unwrap() {
            let (from, to) = (r[0].as_str().unwrap(), r[1].as_str().unwrap());
            assert!(text.contains(from), "{}: {from}", case["name"]);
            text = text.replacen(from, to, 1);
        }
        return text;
    }
    let mut doc = sequentia_contracts::descriptor::parse_json(&text).unwrap();
    for op in case["edit"].as_array().unwrap() {
        edit(&mut doc, op);
    }
    if case.get("reseal").and_then(Value::as_bool) != Some(false) {
        doc["template_hash"] = template_hash(&doc["template"]).into();
    }
    serde_json::to_string_pretty(&doc).unwrap()
}

fn strings(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect()
}

/// Runs `f` on a thread of its own and fails when it gives no answer within
/// `secs` seconds, so that a reader that hangs fails its test rather than
/// stalling the run.
fn within<T: Send + 'static>(secs: u64, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(secs))
        .unwrap_or_else(|_| panic!("{what}: no answer within {secs} s"))
}

#[test]
fn a_version_3_file_is_refused_with_the_versions_this_reader_reads() {
    let text = std::fs::read_to_string(root().join("templates/one_key/descriptor.v3.json")).unwrap();
    let err = Descriptor::parse(&text).map(|_| ()).expect_err("read");
    assert!(err.contains("descriptor version 3 is not 1 or 2"), "{err}");
}

#[test]
fn every_refusal_is_made_for_its_reason() {
    let text = std::fs::read_to_string(root().join("mirrors/fixtures/refusals.json")).unwrap();
    let doc = read_fixture(&text);
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 50);
    let mut wrong = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let base = base_path(case).parent().unwrap().to_path_buf();
        let text = refusal_text(case);
        // A version 3 file is read by its own reader; any other by this one.
        let read = if sequentia_contracts::descriptor::parse_json(&text)
            .ok()
            .and_then(|v| v["descriptor"].as_u64())
            == Some(3)
        {
            let owned = text.clone();
            within(10, name, move || {
                sequentia_contracts::descriptor3::Descriptor3::parse(&owned).and_then(|d| d.model())
            })
        } else {
            Descriptor::parse(&text)
                .and_then(|d| d.validate(&base).map(|()| d))
                .and_then(|d| d.model())
        };
        if case.get("accept").and_then(Value::as_bool) == Some(true) {
            if let Err(e) = read {
                wrong.push(format!("{name}: refused: {e}"));
            }
            continue;
        }
        let err = match (read, case.get("derive")) {
            (Ok(m), Some(v)) => m
                .derive(&strings(&v["params"]), &strings(&v["slots"]))
                .map(|_| ())
                .expect_err(name),
            (Ok(_), None) => {
                wrong.push(format!("{name}: ACCEPTED"));
                continue;
            }
            (Err(e), Some(_)) => {
                wrong.push(format!("{name}: the descriptor is refused: {e}"));
                continue;
            }
            (Err(e), None) => e,
        };
        let expect = case["expect"].as_str().unwrap();
        if !err.contains(expect) {
            wrong.push(format!("{name}: refused, but not for {expect:?}: {err}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_edit_to_a_leaf_source_or_its_root_fails_validation() {
    let (dir, mut d) = load("templates/one_key_exit");
    fn leaf(d: &mut Descriptor) -> &mut Value {
        &mut d.template["tree"]["branch"][0]["branch"][0]["simplicity"]
    }
    leaf(&mut d)["cmr"] = "00".repeat(32).into();
    d.template_hash = template_hash(&d.template);
    assert!(d.validate(&dir).unwrap_err().contains("compiles to"));

    let (_, mut d) = load("templates/one_key_exit");
    leaf(&mut d)["max_cost_wu"] = 71.into();
    d.template_hash = template_hash(&d.template);
    assert!(d.validate(&dir).unwrap_err().contains("cost bound is 72"));

    let (_, mut d) = load("templates/one_key_exit");
    leaf(&mut d)["witness"][1]["name"] = "SIGNATURE".into();
    d.template_hash = template_hash(&d.template);
    assert!(d
        .validate(&dir)
        .unwrap_err()
        .contains("the program declares"));

    let (_, mut d) = load("templates/one_key_exit");
    leaf(&mut d)["compiler"]["version"] = "0.4.1".into();
    d.template_hash = template_hash(&d.template);
    assert!(d.validate(&dir).unwrap_err().contains("pins simplicityhl"));

    let (_, mut d) = load("templates/one_key_exit");
    d.template["budget"]["per_witness_byte"] = 1.into();
    d.template_hash = template_hash(&d.template);
    assert!(d
        .validate(&dir)
        .unwrap_err()
        .contains("rule a Sequentia node applies"));
}

#[test]
fn version_1_parameters_must_be_complete_and_of_their_width() {
    let (_, d) = load("templates/one_key");
    let short: BTreeMap<String, String> = [("PK".to_string(), "00".repeat(31))].into();
    assert!(d.param_bytes(&short).unwrap_err().contains("is 31 bytes"));
    assert!(d.param_bytes(&BTreeMap::new()).is_err());
    let upper: BTreeMap<String, String> = [("PK".to_string(), "AB".repeat(32))].into();
    assert!(d.param_bytes(&upper).unwrap_err().contains("lowercase hex"));
}

/// Whether the vector puts each branch's first child's hash below its
/// second's, branch by branch, depth first.
fn orders(node: &Node, v: &TreeVector, out: &mut Vec<bool>) -> String {
    match node {
        Node::Branch(a, b) => {
            let (ha, hb) = (orders(a, v, out), orders(b, v, out));
            out.push(ha < hb);
            use sequentia_contracts::simplicityhl::elements::hashes::{sha256, Hash, HashEngine};
            let tag = sha256::Hash::hash(b"TapBranch/elements");
            let mut e = sha256::Hash::engine();
            e.input(tag.as_ref());
            e.input(tag.as_ref());
            let (lo, hi) = if ha < hb { (&ha, &hb) } else { (&hb, &ha) };
            e.input(&hex_bytes(lo));
            e.input(&hex_bytes(hi));
            sequentia_contracts::hex(sha256::Hash::from_engine(e).as_ref())
        }
        leaf => v.leaves[leaf.name().unwrap()].hash.clone(),
    }
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn vectors_cover_every_order_of_every_branch_with_both_parities() {
    for dir in descriptor_dirs() {
        let d = Descriptor::load(&dir.join("descriptor.json")).unwrap();
        let model = d.model().unwrap();
        let branches = model.tree.branches();
        assert!(
            branches <= 3,
            "{}: list the combinations to cover",
            dir.display()
        );
        let mut seen = std::collections::BTreeSet::new();
        if d.descriptor == 1 {
            let v = Vectors::load(&dir.join("vectors.json")).unwrap();
            for a in &v.addresses {
                seen.insert((vec![a.program_leaf < a.data_leaf], a.output_key_parity));
            }
        } else {
            let v = VectorsV2::load(&dir.join("vectors.json")).unwrap();
            for a in &v.addresses {
                let mut o = Vec::new();
                let root = orders(&model.tree, a, &mut o);
                assert_eq!(root, a.merkle_root, "{}", dir.display());
                seen.insert((o, a.output_key_parity));
            }
        }
        let want = if model.params.is_empty() && model.slots.is_empty() {
            1usize
        } else {
            1usize << (branches + 1)
        };
        assert_eq!(
            seen.len(),
            want,
            "{}: the vectors cover {} of the {want} combinations of branch order and parity",
            dir.display(),
            seen.len()
        );
    }
}

/// Each Simplicity leaf's source, with its includes resolved, by source name:
/// what a wallet is handed alongside a descriptor.
fn expanded_sources(dir: &Path, d: &Descriptor) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (leaf, _) in d.model().unwrap().tree.leaves() {
        if let Node::Simplicity { program, .. } = leaf {
            let raw = std::fs::read_to_string(dir.join(&program.source)).unwrap();
            out.insert(
                program.source.clone(),
                sequentia_contracts::expand(&raw).unwrap(),
            );
        }
    }
    out
}

#[test]
fn every_template_validates_from_its_sources_as_text() {
    let mut with_programs = 0;
    for dir in descriptor_dirs() {
        let d = Descriptor::load(&dir.join("descriptor.json")).unwrap();
        let sources = expanded_sources(&dir, &d);
        // A tree of tapscript leaves alone (pool_split_tap3) has no source.
        with_programs += usize::from(!sources.is_empty());
        d.validate_sources(&sources)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    }
    assert!(with_programs > 0);
}

#[test]
fn validating_from_text_refuses_what_validating_from_files_refuses() {
    let (dir, d) = load("templates/faucet_drip");
    let good = expanded_sources(&dir, &d);
    let name = "faucet_drip.simf".to_string();

    let e = d.validate_sources(&BTreeMap::new()).unwrap_err();
    assert!(
        e.contains("no text given for the source faucet_drip.simf"),
        "{e}"
    );

    // The source as stored, its includes not resolved: not the text the hash names.
    let raw = std::fs::read_to_string(dir.join(&name)).unwrap();
    let e = d
        .validate_sources(&BTreeMap::from([(name.clone(), raw)]))
        .unwrap_err();
    assert!(
        e.contains("the source with its includes resolved hashes to"),
        "{e}"
    );

    // One changed byte.
    let edited = good[&name].replacen("assert!(jet::eq_32(jet::current_index(), 0));", "", 1);
    assert_ne!(edited, good[&name]);
    let e = d
        .validate_sources(&BTreeMap::from([(name.clone(), edited)]))
        .unwrap_err();
    assert!(e.contains("source_sha256 is f6b1bc9c"), "{e}");

    // A descriptor whose root is not what the text compiles to, resealed.
    let mut text = std::fs::read_to_string(dir.join("descriptor.json")).unwrap();
    text = text.replace(
        "5251ec00d9799dbcdb31da4534f25ef9960321f195e2e24ef7125c46f24b972a",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );
    let mut doc = sequentia_contracts::descriptor::parse_json(&text).unwrap();
    doc["template_hash"] = template_hash(&doc["template"]).into();
    let forged = Descriptor::parse(&doc.to_string()).unwrap();
    let e = forged.validate_sources(&good).unwrap_err();
    assert!(e.contains("the source compiles to 5251ec00"), "{e}");
}

#[test]
fn a_resolved_source_compiles_without_a_file_system() {
    let e = sequentia_contracts::compile_expanded(
        "// include output_reader\nfn main() {}\n",
        simplicityhl::Arguments::default(),
    )
    .unwrap_err();
    assert!(
        e.contains("the source still includes a helper (// include output_reader)"),
        "{e}"
    );
    let p =
        sequentia_contracts::compile_expanded("fn main() {}\n", simplicityhl::Arguments::default())
            .unwrap();
    assert_eq!(
        sequentia_contracts::cmr_hex(&p),
        sequentia_contracts::cmr_hex(
            &sequentia_contracts::compile("fn main() {}\n", simplicityhl::Arguments::default())
                .unwrap()
        )
    );
}

#[test]
fn a_resolved_source_lints_as_its_unresolved_source_does() {
    for dir in descriptor_dirs() {
        let d = Descriptor::load(&dir.join("descriptor.json")).unwrap();
        for (name, text) in expanded_sources(&dir, &d) {
            let raw = std::fs::read_to_string(dir.join(&name)).unwrap();
            let (a, b) = (
                sequentia_contracts::lint::lint_source(&raw),
                sequentia_contracts::lint::lint_expanded(&text),
            );
            assert!(b.is_clean(), "{name}: {:?}", b.findings);
            assert_eq!(
                (a.compiled, a.cmr, a.findings),
                (b.compiled, b.cmr, b.findings),
                "{name}"
            );
        }
    }
    // A text that still names a helper is not taken for the program it would include.
    let r = sequentia_contracts::lint::lint_expanded("// include output_reader\nfn main() {}\n");
    assert!(!r.compiled);
    assert!(r.compile_error.unwrap().contains("still includes a helper"));
    // A banned jet is found in a resolved text as in any other.
    let r = sequentia_contracts::lint::lint_expanded(
        "fn main() { let a: u256 = jet::lbtc_asset(); assert!(jet::eq_256(a, a)); }\n",
    );
    assert!(!r.is_clean());
}

/// A lexical case's bytes: its hex, or its recipe (prefix, fill to total bytes, suffix).
fn lexical_bytes(c: &Value) -> Vec<u8> {
    if let Some(h) = c["hex"].as_str() {
        return (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect();
    }
    let r = &c["recipe"];
    let (p, f, s) = (r["prefix"].as_str().unwrap(), r["fill"].as_str().unwrap(), r["suffix"].as_str().unwrap());
    let total = usize::try_from(r["total"].as_u64().unwrap()).unwrap();
    format!("{p}{}{s}", f.repeat(total - p.len() - s.len())).into_bytes()
}

/// `mirrors/fixtures/lexical.json`: the lexical rule for a descriptor file, on
/// its bytes, as every reader answers it.
#[test]
fn every_lexical_case_is_answered_as_the_rule_says() {
    use sequentia_contracts::descriptor::parse_descriptor_json;
    let text = std::fs::read_to_string(root().join("mirrors/fixtures/lexical.json")).unwrap();
    let doc = read_fixture(&text);
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 70);
    let mut wrong = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let got = parse_descriptor_json(&lexical_bytes(c));
        let ok = match (&got, c.get("refused").and_then(Value::as_str)) {
            (Err(e), Some(phrase)) => e.contains(phrase) && e.len() < 200,
            (Ok(v), None) => match c.get("value_sha256").and_then(Value::as_str) {
                Some(sum) => {
                    use sequentia_contracts::elements::hashes::{sha256, Hash};
                    sequentia_contracts::hex(&sha256::Hash::hash(v.to_string().as_bytes()).to_byte_array()) == sum
                }
                None => *v == c["value"],
            },
            _ => false,
        };
        if !ok {
            wrong.push(format!("{name}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Every way in takes one size rule: a file read from disk one byte past
/// 512 KiB is refused as `Descriptor::parse` and every mirror refuse it.
#[test]
fn loading_a_file_takes_the_same_size_rule_as_parsing_it() {
    let text = std::fs::read_to_string(root().join("mirrors/fixtures/one_key_as_v2/descriptor.json")).unwrap();
    let mut v: Value = serde_json::from_str(&text).unwrap();
    let base = serde_json::to_string(&v).unwrap().len();
    let limit = sequentia_contracts::descriptor::MAX_FILE_BYTES_ANY;
    v["measured"] = json!({"pad": "a".repeat(limit + 1 - base - "\"measured\":{\"pad\":\"\"},".len())});
    let big = serde_json::to_string(&v).unwrap();
    assert!(big.len() > limit);
    let dir = std::env::temp_dir().join(format!("descriptor-load-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("descriptor.json");
    std::fs::write(&path, &big).unwrap();
    let loaded = Descriptor::load(&path).map(|_| ());
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    let parsed = Descriptor::parse(&big).map(|_| ());
    for r in [loaded, parsed] {
        assert!(r.as_ref().unwrap_err().contains("more than the limit of 524288"), "{r:?}");
    }
}

/// Every way a file enters goes through one capped loader: an endless file
/// is refused after the limit's bytes, by `Descriptor::load`, by sealing and
/// by the loader itself, rather than read to its end.
#[test]
fn an_endless_file_is_refused_at_the_limit_by_every_loader() {
    let zero = Path::new("/dev/zero");
    if !zero.exists() {
        return;
    }
    let limit = "more than the limit of 524288";
    assert!(Descriptor::load(zero).map(|_| ()).unwrap_err().contains(limit));
    assert!(sequentia_contracts::seal3::seal_file(zero).unwrap_err().contains(limit));
    assert!(sequentia_contracts::descriptor::read_file(zero).unwrap_err().contains(limit));
}

/// Sealing reads a descriptor file under the same size rule as reading it.
#[test]
fn sealing_a_file_past_the_limit_is_refused() {
    let dir = std::env::temp_dir().join(format!("seal-limit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("descriptor.v3.json");
    std::fs::write(&path, format!("{{\"pad\":\"{}\"}}", "a".repeat(600 * 1024))).unwrap();
    let r = sequentia_contracts::seal3::seal_file(&path);
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    assert!(r.unwrap_err().contains("more than the limit of 524288"));
}

/// A model's script and data, asked for outside any reading, run as
/// readings of their own (a debug build stops at a charge outside one).
#[test]
fn a_models_script_and_data_are_readings_of_their_own() {
    let d = Descriptor::load(&root().join("templates/one_key_exit/descriptor.json")).unwrap();
    let m = d.model().unwrap();
    let v = read_fixture(&std::fs::read_to_string(root().join("templates/one_key_exit/vectors.json")).unwrap());
    let a = &v["addresses"][0];
    let values: BTreeMap<String, String> = a["params"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    let mut found = (false, false);
    fn visit(n: &Node, out: &mut Vec<Node>) {
        if let Node::Branch(a, b) = n {
            visit(a, out);
            visit(b, out);
        } else {
            out.push(n.clone());
        }
    }
    let mut leaves = Vec::new();
    visit(&m.tree, &mut leaves);
    for n in &leaves {
        match n {
            Node::Tapscript { items, .. } => {
                assert!(!m.script(items, &values).unwrap().is_empty());
                found.0 = true;
            }
            Node::Data { values: names, .. } => {
                assert!(!m.data(names, &values).unwrap().is_empty());
                found.1 = true;
            }
            _ => {}
        }
    }
    assert!(found.0 || found.1, "the template has a script or a data leaf");
}

/// A Simplicity source, a leaf's or a helper's, enters through one loader
/// capped at `MAX_SOURCE_BYTES`; and the commands that read a stream or a
/// directory of vectors read each under its limit: `seqc expand`, `lint`,
/// `run`, `descriptor costs` and `descriptor vectors3 --check`.
#[test]
fn every_source_and_stream_is_read_under_its_limit() {
    use sequentia_contracts::descriptor::{read_source, MAX_SOURCE_BYTES};
    use std::io::Write;
    use std::process::{Command, Stdio};
    let zero = Path::new("/dev/zero");
    if !zero.exists() {
        return;
    }
    let limit = format!("more than the limit of {MAX_SOURCE_BYTES}");
    assert!(read_source(zero).unwrap_err().contains(&limit));
    let seqc = env!("CARGO_BIN_EXE_seqc");
    for args in [&["expand", "/dev/zero"][..], &["lint", "/dev/zero"][..]] {
        let out = Command::new(seqc).args(args).output().unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!out.status.success() && text.contains(&limit), "{args:?}: {text}");
    }
    // A stream past a request's limit, on one line.
    let long = vec![b'a'; sequentia_contracts::api::MAX_REQUEST_BYTES + 2];
    for args in [&["run"][..], &["descriptor", "costs"][..]] {
        let mut child = Command::new(seqc).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let bytes = long.clone();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        });
        let out = child.wait_with_output().unwrap();
        let _ = writer.join();
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!out.status.success() && text.contains("more than the limit of"), "{args:?}: {}", &text[..text.len().min(300)]);
    }
    // A vector file past the limit is one that differs, not one read whole.
    let dir = std::env::temp_dir().join(format!("vectors3-limit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("hostile.json");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(zero, &link).unwrap();
    let out = Command::new(seqc).args(["descriptor", "vectors3"]).arg(&dir).arg("--check").output().unwrap();
    std::fs::remove_file(&link).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success() && text.contains("hostile.json"), "{text}");
}

/// `seqc descriptor parse` reads a version 1 or 2 file with exactly the
/// checks the mirrors make (`Descriptor::check`): a budget other than
/// Sequentia's is refused by every reader; the compiler's name and version,
/// which only `validate` holds to the pinned compiler, are read as given.
#[test]
fn the_parse_command_checks_what_the_mirrors_check() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let parse = |text: String| -> Value {
        let mut child = Command::new(env!("CARGO_BIN_EXE_seqc"))
            .args(["descriptor", "parse"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        serde_json::from_slice(&child.wait_with_output().unwrap().stdout).unwrap()
    };
    let base: Value = serde_json::from_str(&std::fs::read_to_string(root().join("templates/one_key_exit/descriptor.json")).unwrap()).unwrap();
    let resealed = |edit: &dyn Fn(&mut Value)| -> String {
        let mut d = base.clone();
        edit(&mut d["template"]);
        d["template_hash"] = json!(sequentia_contracts::descriptor::template_hash(&d["template"]));
        d.to_string()
    };
    assert_eq!(parse(base.to_string()), json!({"read": true}));
    let compiler = resealed(&|t| {
        for x in ["/tree/branch/0/simplicity/compiler/version", "/tree/branch/0/branch/0/simplicity/compiler/version"] {
            if let Some(v) = t.pointer_mut(x) {
                *v = json!("0.0.1");
            }
        }
    });
    assert!(compiler.contains("0.0.1"));
    assert_eq!(parse(compiler.clone()), json!({"read": true}));
    let d = Descriptor::parse(&compiler).unwrap();
    assert!(d.check().is_ok());
    assert!(d.validate(&root().join("templates/one_key_exit")).unwrap_err().contains("this repository pins"));
    let budget = resealed(&|t| t["budget"]["offset"] = json!(51));
    assert!(parse(budget)["refused"].as_str().unwrap().contains("is not the rule a Sequentia node applies"));
}

/// Optional fields in vector leaves refuse an explicit `null`, `address`
/// enforces the prefix rule directly, and an oversized multi-byte UTF-8
/// request on `seqc descriptor call` reports the size limit rather than
/// invalid UTF-8.
#[test]
fn optional_nulls_address_hrp_and_oversized_utf8_call_are_refused() {
    use sequentia_contracts::descriptor::{address, LeafVector};
    use std::io::Write;
    use std::process::{Command, Stdio};
    for field in ["control_block", "script", "data"] {
        let mut v = json!({"hash": "00".repeat(32)});
        v[field] = Value::Null;
        let err = serde_json::from_value::<LeafVector>(v).unwrap_err().to_string();
        assert!(err.contains("is not a string"), "{field}: {err}");
    }
    let key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    assert!(address(key, "TB").is_none());
    assert!(address(key, &"a".repeat(31)).is_none());
    assert_eq!(address(key, &"a".repeat(30)).map(|s| s.len()), Some(90));
    // Multi-byte UTF-8 ("é", 2 bytes) straddling MAX_REQUEST_BYTES + 1.
    let limit = sequentia_contracts::api::MAX_REQUEST_BYTES;
    let mut bytes = vec![b' '; limit - 1];
    bytes.extend_from_slice("é".as_bytes());
    bytes.extend_from_slice("é".as_bytes());
    let mut child = Command::new(env!("CARGO_BIN_EXE_seqc"))
        .args(["descriptor", "call"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&bytes);
    });
    let out = child.wait_with_output().unwrap();
    let _ = writer.join();
    let ans: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(ans["refused"].as_str().unwrap().contains("more than the limit of"), "{ans}");
}

#[test]
fn proto_chain_and_leaf_agree_with_derived_maps() {
    let base: Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("templates/one_key_exit/descriptor.json")).unwrap(),
    )
    .unwrap();
    let v0: Value = serde_json::from_str::<Value>(
        &std::fs::read_to_string(root().join("templates/one_key_exit/vectors.json")).unwrap(),
    )
    .unwrap()["addresses"][0]
        .clone();
    let params = strings(&v0["params"]);
    let slots = strings(&v0["slots"]);
    let derive_with = |mut d: Value| {
        d["template_hash"] = template_hash(&d["template"]).into();
        let parsed = Descriptor::parse(&d.to_string()).unwrap();
        let tree = parsed.model().unwrap().derive(&params, &slots).unwrap();
        let addrs = parsed.addresses(&tree.output_key).unwrap();
        (tree, addrs)
    };

    // Chain + Simplicity leaf named __proto__.
    let mut d = base.clone();
    d["chains"][0]["name"] = json!("__proto__");
    d["template"]["tree"]["branch"][0]["branch"][0]["leaf"] = json!("__proto__");
    d["template"]["paths"][0]["leaf"] = json!("__proto__");
    let (tree, addrs) = derive_with(d);
    assert_eq!(addrs.get("__proto__").map(String::as_str), v0["address"]["sequentia-testnet"].as_str());
    let want_spend: sequentia_contracts::descriptor::LeafVector =
        serde_json::from_value(v0["leaves"]["spend"].clone()).unwrap();
    assert_eq!(tree.leaves.get("__proto__"), Some(&want_spend));

    // Tapscript leaf named __proto__.
    let mut d = base.clone();
    d["template"]["tree"]["branch"][1]["leaf"] = json!("__proto__");
    d["template"]["paths"][1]["leaf"] = json!("__proto__");
    let (tree, _) = derive_with(d);
    let want_exit: sequentia_contracts::descriptor::LeafVector =
        serde_json::from_value(v0["leaves"]["exit"].clone()).unwrap();
    assert_eq!(tree.leaves.get("__proto__"), Some(&want_exit));

    // Data leaf named __proto__.
    let mut d = base;
    d["template"]["tree"]["branch"][0]["branch"][1]["leaf"] = json!("__proto__");
    let (tree, _) = derive_with(d);
    let want_params: sequentia_contracts::descriptor::LeafVector =
        serde_json::from_value(v0["leaves"]["params"].clone()).unwrap();
    assert_eq!(tree.leaves.get("__proto__"), Some(&want_params));
}

#[test]
fn load_and_parse_enforce_check_and_cut_all_refusals() {
    use sequentia_contracts::descriptor::MAX_REFUSAL_CHARS;

    // Descriptor::load cuts even read_descriptor_file errors (e.g. a 1,000+ char nonexistent path).
    let long_path = PathBuf::from(format!("/nonexistent/{}descriptor.json", "a/".repeat(400)));
    let err = Descriptor::load(&long_path).map(|_| ()).unwrap_err();
    assert!(
        err.chars().count() <= MAX_REFUSAL_CHARS,
        "uncut load refusal: {} chars",
        err.chars().count()
    );
    assert!(err.contains(" ... "), "{err}");

    let base: Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("templates/one_key_exit/descriptor.json")).unwrap(),
    )
    .unwrap();
    let reseal = |edit: &dyn Fn(&mut Value)| -> String {
        let mut d = base.clone();
        edit(&mut d["template"]);
        d["template_hash"] = template_hash(&d["template"]).into();
        d.to_string()
    };

    // Non-Sequentia v2 budget is refused directly by Descriptor::parse and Descriptor::load.
    let bad_budget = reseal(&|t| t["budget"]["offset"] = json!(51));
    let err = Descriptor::parse(&bad_budget).map(|_| ()).unwrap_err();
    assert!(err.contains("is not the rule a Sequentia node applies"), "{err}");

    let tmp_dir = std::env::temp_dir().join(format!("seq_load_check_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let tmp_file = tmp_dir.join("bad_budget.json");
    std::fs::write(&tmp_file, &bad_budget).unwrap();
    let err = Descriptor::load(&tmp_file).map(|_| ()).unwrap_err();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(err.contains("is not the rule a Sequentia node applies"), "{err}");

    // Explicit null on optional fields (key_path, path.leaf) is refused directly by Descriptor::parse.
    let null_kp = reseal(&|t| t["key_path"] = Value::Null);
    let err = Descriptor::parse(&null_kp).map(|_| ()).unwrap_err();
    assert!(err.contains("is not a string"), "{err}");

    let null_leaf = reseal(&|t| t["paths"][0]["leaf"] = Value::Null);
    let err = Descriptor::parse(&null_leaf).map(|_| ()).unwrap_err();
    assert!(err.contains("is not a string"), "{err}");
}

#[test]
fn seqc_run_refuses_deeply_nested_json() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let nested = format!("{}{}", "[".repeat(500), "]".repeat(500));
    let mut child = Command::new(env!("CARGO_BIN_EXE_seqc"))
        .arg("run")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(nested.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "status={} stderr={}", out.status, String::from_utf8_lossy(&out.stderr));
    let ans: Value = serde_json::from_slice(&out.stdout).unwrap();
    let err = ans["error"].as_str().unwrap_or("");
    assert!(err.contains("deeper than 300 levels"), "{ans}");
}
