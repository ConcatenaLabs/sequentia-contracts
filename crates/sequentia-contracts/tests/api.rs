//! The reader's one call (`sequentia_contracts::api`): the exact fields each
//! answer establishes and their kinds, the key path, the address in the
//! caller's prefix, each leaf's kind at the bounds of its lock, every way a
//! follow ends, the call as one reading under the allowance, and every
//! reading of these calls within the bound of its own measures.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Value};

use sequentia_contracts::api::{call, MAX_REQUEST_BYTES};
use sequentia_contracts::budget::{bound_terms, set_test_allowance, take_finished};
use sequentia_contracts::descriptor::{template_hash, MAX_REFUSAL_CHARS};
use sequentia_contracts::descriptor3::Descriptor3;

fn root() -> PathBuf {
    sequentia_contracts::budget::record_readings(true);
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap()
}

fn load(rel: &str) -> Value {
    let text = read(rel);
    let mut de = serde_json::Deserializer::from_str(&text);
    de.disable_recursion_limit();
    Value::deserialize(&mut de).unwrap()
}

fn ask(request: &Value) -> Value {
    serde_json::from_str(&call(&request.to_string())).unwrap()
}

/// Every reading these calls made stays within the bound its own measures give.
fn within_bounds() {
    for (per_term, m) in take_finished() {
        let bound = bound_terms(&m);
        for (t, (s, b)) in per_term.iter().zip(bound.iter()).enumerate() {
            assert!(s <= b, "term {t}: {s} steps, bound {b}, measures {m:?}");
        }
    }
}

/// A descriptor with its template edited and its hash recomputed.
fn resealed(mut d: Value, edit: impl FnOnce(&mut Value)) -> String {
    edit(&mut d["template"]);
    d["template_hash"] = Value::String(template_hash(&d["template"]));
    d.to_string()
}

fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object().unwrap_or_else(|| panic!("not an object: {v}")).keys().map(String::as_str).collect()
}

fn set(names: &[&'static str]) -> BTreeSet<&'static str> {
    names.iter().copied().collect()
}

fn is_hex(v: &Value, bytes: usize) -> bool {
    v.as_str().is_some_and(|s| s.len() == 2 * bytes && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

const KINDS: [&str; 7] = [
    "key-alone-tapscript",
    "key-alone-simplicity",
    "lock-time-then-key",
    "relative-lock-then-key",
    "key-without-lock",
    "data",
    "unknown",
];

/// The claimed part every answer carries.
const CLAIMED: [&str; 8] = ["name", "version", "summary", "params", "slots", "paths", "chains", "leaf_labels"];

fn check_claimed(c: &Value, extra: &[&'static str]) {
    let mut want = set(&CLAIMED);
    want.extend(extra.iter().copied());
    assert_eq!(keys(c), want, "{c}");
}

fn check_leaf(l: &Value, extra: &[&'static str]) {
    let mut want = set(&["position", "kind"]);
    want.extend(extra.iter().copied());
    let lock = matches!(l["kind"].as_str(), Some("lock-time-then-key" | "relative-lock-then-key"));
    if lock {
        want.insert("lock");
    }
    if l.get("program_root").is_some() {
        want.insert("program_root");
        assert!(is_hex(&l["program_root"], 32));
    }
    assert_eq!(keys(l), want, "{l}");
    assert!(l["position"].is_u64());
    assert!(KINDS.contains(&l["kind"].as_str().unwrap()), "{l}");
}

#[test]
fn read_establishes_exactly_its_schema() {
    let text = read("templates/one_key_exit/descriptor.v3.json");
    let r = ask(&json!({"op": "read", "descriptor": text}));
    assert_eq!(keys(&r), set(&["established", "claimed"]));
    let e = &r["established"];
    assert_eq!(keys(e), set(&["template_hash", "key_path", "leaves"]));
    assert!(is_hex(&e["template_hash"], 32));
    assert_eq!(e["key_path"], "none");
    for l in e["leaves"].as_array().unwrap() {
        check_leaf(l, &[]);
    }
    check_claimed(&r["claimed"], &[]);
    within_bounds();
}

#[test]
fn derive_establishes_exactly_its_schema_and_the_vectors_address() {
    let text = read("templates/one_key_exit/descriptor.v3.json");
    let v = &load("templates/one_key_exit/vectors.v3.json")["addresses"][0];
    let d = ask(&json!({"op": "derive", "descriptor": text, "params": v["params"], "slots": v["slots"], "hrp": "tb"}));
    let e = &d["established"];
    assert_eq!(keys(e), set(&["script_pubkey", "output_key", "key_path", "address", "leaves"]));
    assert_eq!(e["script_pubkey"], v["script_pubkey"]);
    assert_eq!(e["output_key"], v["output_key"]);
    assert!(is_hex(&e["output_key"], 32));
    // The address is the vectors' own, letter for letter.
    let want = v["address"]["sequentia-testnet"].clone();
    assert_eq!(e["address"], want, "{d}");
    for l in e["leaves"].as_array().unwrap() {
        check_leaf(l, &["leaf_hash"]);
        assert!(is_hex(&l["leaf_hash"], 32));
    }
    check_claimed(&d["claimed"], &[]);
    // Without a prefix there is no address.
    let d = ask(&json!({"op": "derive", "descriptor": text, "params": v["params"], "slots": v["slots"]}));
    assert_eq!(keys(&d["established"]), set(&["script_pubkey", "output_key", "key_path", "leaves"]));
    within_bounds();
}

#[test]
fn walk_establishes_exactly_its_schema_and_the_vectors_values() {
    let walks = load("docs/descriptor-vectors/walk.json");
    for c in walks["cases"].as_array().unwrap() {
        if c["reads"].get("error").is_some() || !c["reads"].is_object() {
            continue;
        }
        let desc = walks["descriptors"].as_array().unwrap().iter().find(|x| x["descriptor"]["template"]["name"] == c["descriptor"]).unwrap();
        let w = ask(&json!({"op": "walk", "descriptor": desc["descriptor"].to_string(), "params": c["params"], "slots": c["slots"], "stack": c["stack"]}));
        if w.get("refused").is_some() {
            continue;
        }
        let e = &w["established"];
        assert_eq!(keys(e), set(&["leaf", "values"]));
        assert_eq!(keys(&e["leaf"]), set(&["position", "leaf_hash"]));
        assert!(is_hex(&e["leaf"]["leaf_hash"], 32));
        check_claimed(&w["claimed"], &["witness_labels"]);
        // Each value by its witness's index; the names are the claimed labels.
        let labels = w["claimed"]["witness_labels"].as_array().unwrap();
        let mut by_name = serde_json::Map::new();
        for r in e["values"].as_array().unwrap() {
            assert_eq!(keys(r), set(&["witness", "value"]));
            let name = labels[r["witness"].as_u64().unwrap() as usize].as_str().unwrap();
            by_name.insert(name.to_string(), r["value"].clone());
        }
        assert_eq!(Value::Object(by_name), c["reads"]["values"], "{}", c["name"]);
    }
    within_bounds();
}

#[test]
fn the_key_path_is_established_from_the_internal_key() {
    let mut d: Value = serde_json::from_str(&read("templates/one_key/descriptor.v3.json")).unwrap();
    assert_eq!(ask(&json!({"op": "read", "descriptor": d.to_string()}))["established"]["key_path"], "none");
    let key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let text = resealed(d.take(), |t| {
        t["internal_key"] = json!(key);
        t["key_path"] = json!("key_spend");
        t["paths"].as_array_mut().unwrap().push(json!({"name": "key_spend", "who": "the internal key's holder", "effect": "Spends without any leaf."}));
    });
    let r = ask(&json!({"op": "read", "descriptor": text}));
    assert_eq!(r["established"]["key_path"], json!({"internal_key": key}), "{r}");
    within_bounds();
}

#[test]
fn the_address_takes_the_callers_prefix_never_the_files() {
    let text = read("templates/one_key/descriptor.v3.json");
    let v = &load("templates/one_key/vectors.v3.json")["addresses"][0];
    let derive = |hrp: &str, text: &str| ask(&json!({"op": "derive", "descriptor": text, "params": v["params"], "slots": v["slots"], "hrp": hrp}));
    // A network the file does not list is refused.
    let foreign = derive("bc", &text);
    assert!(foreign["refused"].as_str().unwrap().contains("lists no chain whose prefix is bc"), "{foreign}");
    // A file whose first chain claims a foreign prefix still gives the
    // address in the prefix the caller names.
    let mut d: Value = serde_json::from_str(&text).unwrap();
    d["chains"][0]["bech32_hrp"] = json!("bc");
    let moved = derive("ert", &d.to_string());
    assert!(moved["established"]["address"].as_str().unwrap().starts_with("ert1p"), "{moved}");
    // A file that lists no chain takes any prefix the caller names.
    d["chains"] = json!([]);
    let any = derive("tb", &d.to_string());
    assert!(any["established"]["address"].as_str().unwrap().starts_with("tb1p"), "{any}");
    within_bounds();
}

#[test]
fn each_leaf_has_its_kind_at_the_bounds_of_its_lock() {
    // An absolute lock: capped_sale's CLOSE.
    let text = read("templates/capped_sale/descriptor.v3.json");
    let v = &load("templates/capped_sale/vectors.v3.json")["addresses"][0];
    let lock_leaf = |text: &str, close: &str| -> Value {
        let mut params = v["params"].clone();
        params["CLOSE"] = json!(close);
        let d = ask(&json!({"op": "derive", "descriptor": text, "params": params, "slots": v["slots"]}));
        let leaves = d["established"]["leaves"].as_array().unwrap_or_else(|| panic!("{d}"));
        leaves
            .iter()
            .find(|l| matches!(l["kind"].as_str(), Some("lock-time-then-key" | "key-without-lock")))
            .cloned()
            .unwrap_or_else(|| panic!("no lock leaf: {d}"))
    };
    let kind = |l: &Value| (l["kind"].clone(), l.get("lock").cloned().unwrap_or(Value::Null));
    assert_eq!(kind(&lock_leaf(&text, "00000000")), (json!("key-without-lock"), Value::Null));
    assert_eq!(kind(&lock_leaf(&text, "00000001")), (json!("lock-time-then-key"), json!({"height": 1})));
    assert_eq!(kind(&lock_leaf(&text, "1dcd64ff")), (json!("lock-time-then-key"), json!({"height": 499_999_999})));
    assert_eq!(kind(&lock_leaf(&text, "1dcd6500")), (json!("lock-time-then-key"), json!({"time": 500_000_000})));
    assert_eq!(kind(&lock_leaf(&text, "ffffffff")), (json!("lock-time-then-key"), json!({"time": 4_294_967_295u64})));
    // Read, with no instance: the lock form, its lock unknown.
    let r = ask(&json!({"op": "read", "descriptor": text}));
    assert!(r["established"]["leaves"].as_array().unwrap().iter().any(|l| l["kind"] == "lock-time-then-key" && l["lock"].is_null()), "{r}");
    // A relative lock: one_key_exit's EXIT_DELAY (BIP68: bit 22 counts
    // units of 512 seconds; a delay of 0 locks nothing).
    let text = read("templates/one_key_exit/descriptor.v3.json");
    let v = &load("templates/one_key_exit/vectors.v3.json")["addresses"][0];
    let rel_leaf = |delay: &str| -> Value {
        let mut params = v["params"].clone();
        params["EXIT_DELAY"] = json!(delay);
        let d = ask(&json!({"op": "derive", "descriptor": text, "params": params, "slots": v["slots"]}));
        let leaves = d["established"]["leaves"].as_array().unwrap_or_else(|| panic!("{d}"));
        leaves
            .iter()
            .find(|l| matches!(l["kind"].as_str(), Some("relative-lock-then-key" | "key-without-lock")))
            .cloned()
            .unwrap_or_else(|| panic!("no lock leaf: {d}"))
    };
    assert_eq!(kind(&rel_leaf("00000005")), (json!("relative-lock-then-key"), json!({"blocks": 5})));
    assert_eq!(kind(&rel_leaf("00400002")), (json!("relative-lock-then-key"), json!({"seconds": 1024})));
    assert_eq!(kind(&rel_leaf("00000000")), (json!("key-without-lock"), Value::Null));
    assert_eq!(kind(&rel_leaf("00400000")), (json!("key-without-lock"), Value::Null));
    // A data leaf and the one-key program.
    let r = ask(&json!({"op": "read", "descriptor": read("templates/one_key/descriptor.v3.json")}));
    let kinds: BTreeSet<&str> = r["established"]["leaves"].as_array().unwrap().iter().map(|l| l["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, set(&["key-alone-simplicity", "data"]), "{r}");
    within_bounds();
}

/// The counter of the continues vectors, its path's continues edited.
fn counter_with(edit: impl FnOnce(&mut Value)) -> (Value, String) {
    let file = load("docs/descriptor-vectors/continues.json");
    let c = file["cases"].as_array().unwrap().iter().find(|c| c["next"]["output"].is_u64()).unwrap().clone();
    let desc = file["descriptors"].as_array().unwrap().iter().find(|x| x["descriptor"]["template"]["name"] == c["descriptor"]).unwrap()["descriptor"].clone();
    (c, resealed(desc, edit))
}

fn follow(c: &Value, text: &str, outputs: Value) -> Value {
    ask(&json!({"op": "follow", "descriptor": text, "params": c["params"], "slots": c["slots"], "stack": c["stack"], "outputs": outputs}))
}

#[test]
fn every_way_a_follow_ends_keeps_the_declaration_out_of_established() {
    let (c, text) = counter_with(|_| {});
    // Found: the output that holds the template, and the next state claimed.
    let f = follow(&c, &text, c["outputs"].clone());
    assert_eq!(keys(&f["established"]), set(&["instance_at"]));
    assert_eq!(keys(&f["established"]["instance_at"]), set(&["output", "slots"]));
    assert_eq!(f["established"]["instance_at"]["output"], c["next"]["output"]);
    for s in f["established"]["instance_at"]["slots"].as_array().unwrap() {
        assert_eq!(keys(s), set(&["slot", "value"]));
    }
    check_claimed(&f["claimed"], &["next_state"]);
    assert!(f["claimed"]["next_state"].as_str().unwrap().contains("does not check that the program requires it"));
    // No output carries it, or two do: the one closed reason each.
    let other = json!(["0014abababababababababababababababababababab"]);
    let f = follow(&c, &text, other);
    assert_eq!(f["established"], json!({"unknown": "no-output"}), "{f}");
    let script = c["outputs"][c["next"]["output"].as_u64().unwrap() as usize].clone();
    let f = follow(&c, &text, json!([script, script]));
    assert_eq!(f["established"], json!({"unknown": "many-outputs"}), "{f}");
    // A path that declares no continues: the author's claim, nothing established.
    let (c, text) = counter_with(|t| {
        for p in t["paths"].as_array_mut().unwrap() {
            p.as_object_mut().unwrap().remove("continues");
        }
    });
    let f = follow(&c, &text, c["outputs"].clone());
    assert_eq!(f["established"], json!({}), "{f}");
    assert!(f["claimed"]["next_state"].as_str().unwrap().contains("declares no continues"), "{f}");
    // A spend that does not walk: refused.
    let f = follow(&c, &text, c["outputs"].clone());
    let mut bad = c.clone();
    bad["stack"] = json!(["00"]);
    let r = follow(&bad, &text, c["outputs"].clone());
    assert!(r.get("refused").is_some() && f.get("refused").is_none(), "{r}");
    within_bounds();
}

/// A path's `continues` names a state the program does not require: the
/// counter's `top_up` declared to keep its count, where its program takes the
/// next count from the spend. An output that happens to hold that state is
/// reported as an instance found, and the next state only as the author's word.
#[test]
fn a_continues_the_program_does_not_require_is_only_claimed() {
    let (c, edited) = counter_with(|t| {
        for p in t["paths"].as_array_mut().unwrap() {
            if let Some(slots) = p.pointer_mut("/continues/slots").and_then(Value::as_object_mut) {
                for v in slots.values_mut() {
                    *v = json!("same");
                }
            }
        }
    });
    let same = ask(&json!({"op": "derive", "descriptor": edited, "params": c["params"], "slots": c["slots"]}));
    let script = same["established"]["script_pubkey"].clone();
    let f = follow(&c, &edited, json!([script]));
    assert_eq!(f["established"]["instance_at"]["output"], 0, "{f}");
    assert!(f["established"].get("next_state").is_none());
    assert!(f["claimed"]["next_state"].as_str().unwrap().contains("does not check that the program requires it"));
    within_bounds();
}

#[test]
fn the_whole_call_is_one_reading_under_the_allowance() {
    let text = read("templates/one_key/descriptor.v3.json");
    let _ = take_finished();
    let answer = call(&json!({"op": "read", "descriptor": text}).to_string());
    let readings = take_finished();
    assert_eq!(readings.len(), 1, "one reading for the whole call");
    let (per_term, m) = &readings[0];
    assert!(m.request > 0 && m.text > 0);
    // The answer's own bytes are charged inside it.
    assert!(per_term.iter().sum::<u64>() > answer.len() as u64);
    // A refusal too is built and charged inside the one reading.
    let refused = call(&json!({"op": "derive", "descriptor": text, "params": {"NOT_A_PARAM": "00"}}).to_string());
    assert!(refused.contains("refused"), "{refused}");
    let readings = take_finished();
    assert_eq!(readings.len(), 1, "one reading for a refused call");
    assert!(readings[0].0.iter().sum::<u64>() > refused.len() as u64);
    // Past a smaller allowance the call is refused, from inside the reading.
    set_test_allowance(Some(1_000));
    let r = ask(&json!({"op": "read", "descriptor": text}));
    set_test_allowance(None);
    assert!(r["refused"].as_str().unwrap().contains("steps, over the limit of"), "{r}");
}

#[test]
fn a_refusal_holds_the_requests_text_only_cut_short() {
    let text = read("templates/one_key/descriptor.v3.json");
    let long = "A".repeat(100_000);
    let r = call(&json!({"op": "derive", "descriptor": text, "params": {long.clone(): "00"}}).to_string());
    assert!(r.contains("refused") && r.len() < 1_000, "{} bytes", r.len());
}

#[test]
fn a_request_at_the_limit_is_read_and_one_past_it_refused() {
    let text = read("templates/one_key/descriptor.v3.json");
    // Filled to the limit with whitespace after the object, which the
    // lexical rule allows and no op reads.
    let base = json!({"op": "read", "descriptor": text}).to_string();
    let fill = MAX_REQUEST_BYTES - base.len();
    let at = format!("{base}{}", " ".repeat(fill));
    assert_eq!(at.len(), MAX_REQUEST_BYTES);
    let started = std::time::Instant::now();
    let r: Value = serde_json::from_str(&call(&at)).unwrap();
    println!("a request of {} bytes answered in {:?}", at.len(), started.elapsed());
    assert!(r.get("established").is_some(), "{r}");
    let past = format!("{base}{}", " ".repeat(fill + 1));
    let r: Value = serde_json::from_str(&call(&past)).unwrap();
    assert!(r["refused"].as_str().unwrap().contains("more than the limit of"), "{r}");
    within_bounds();
}

/// Every refusal the call returns, and every refusal of the version 3
/// reader, is cut to `MAX_REFUSAL_CHARS`, however much of the file a check
/// quotes: here a field name of 100,000 characters.
#[test]
fn a_refusal_quotes_the_file_only_cut_short() {
    let d = load("templates/one_key/descriptor.v3.json");
    let long = "M".repeat(100_000);
    let text = resealed(d.clone(), |t| {
        t[long.as_str()] = json!(1);
    });
    let r = call(&json!({"op": "read", "descriptor": text}).to_string());
    let r_val: Value = serde_json::from_str(&r).unwrap();
    let r_msg = r_val["refused"].as_str().unwrap();
    assert!(
        r_msg.contains("unknown field") && r_msg.chars().count() <= MAX_REFUSAL_CHARS,
        "{} characters",
        r_msg.chars().count()
    );
    // Cut in the middle: the place and the rule both stay.
    assert!(r_msg.contains("template: unknown field MMM") && r_msg.contains(" ... "), "{r_msg}");
    let e = Descriptor3::parse(&text).map(|_| ()).unwrap_err();
    assert!(e.chars().count() <= MAX_REFUSAL_CHARS, "{} characters", e.chars().count());
    // The version 1 and 2 reader too.
    let v2 = resealed(load("templates/one_key_exit/descriptor.json"), |t| {
        t[long.as_str()] = json!(1);
    });
    let e = sequentia_contracts::descriptor::Descriptor::parse(&v2).map(|_| ()).unwrap_err();
    assert!(e.contains("unknown field") && e.chars().count() <= MAX_REFUSAL_CHARS, "{} characters", e.chars().count());
    // Multi-byte UTF-8 input is also strictly capped at MAX_REFUSAL_CHARS characters.
    let utf8_cut = sequentia_contracts::descriptor::cut_refusal(&"é".repeat(600));
    assert_eq!(utf8_cut.chars().count(), MAX_REFUSAL_CHARS);
    within_bounds();
}

/// The caller's prefix is held to the rule a file's is (BIP173 in lower case,
/// the address at most 90 characters), even when the file lists no chain.
#[test]
fn the_callers_prefix_is_held_to_the_files_rule() {
    let mut d: Value = load("templates/one_key/descriptor.v3.json");
    d["chains"] = json!([]);
    let text = d.to_string();
    let v = &load("templates/one_key/vectors.v3.json")["addresses"][0];
    let derive = |hrp: &str| ask(&json!({"op": "derive", "descriptor": text, "params": v["params"], "slots": v["slots"], "hrp": hrp}));
    for bad in ["TB", "tB", "", "t b", &"a".repeat(84)] {
        let r = derive(bad);
        assert!(r["refused"].as_str().is_some_and(|w| w.contains("in lower case (BIP173)")), "{bad:?}: {r}");
    }
    let r = derive(&"a".repeat(31));
    assert!(r["refused"].as_str().is_some_and(|w| w.contains("past BIP173's 90")), "{r}");
    let r = derive(&"a".repeat(30));
    assert_eq!(r["established"]["address"].as_str().map(str::len), Some(90), "{r}");
    within_bounds();
}

/// `follow` takes each output as lowercase hex, as the script it derives is,
/// so a copy in another case is refused rather than set beside it; and every
/// op refuses a field it does not read.
#[test]
fn a_follow_reads_its_outputs_as_lowercase_hex_and_every_op_only_its_fields() {
    let (c, text) = counter_with(|_| {});
    let script = c["outputs"][c["next"]["output"].as_u64().unwrap() as usize].as_str().unwrap().to_string();
    let f = follow(&c, &text, json!([script, script.to_uppercase()]));
    assert!(f["refused"].as_str().is_some_and(|w| w.contains("outputs[1]") && w.contains("not lowercase hex")), "{f}");
    let f = follow(&c, &text, json!(["MKR"]));
    assert!(f["refused"].as_str().is_some_and(|w| w.contains("outputs[0]")), "{f}");
    let one = read("templates/one_key/descriptor.v3.json");
    for (op, extra) in [("read", "params"), ("read", "MKR"), ("derive", "stack"), ("walk", "outputs"), ("follow", "hrp")] {
        let mut r = json!({"op": op, "descriptor": one});
        r[extra] = json!([]);
        let a = ask(&r);
        assert!(a["refused"].as_str().is_some_and(|w| w.contains("has a field it does not read")), "{op} {extra}: {a}");
    }
    within_bounds();
}

/// A key is a parameter of type `Pubkey` whose role is `pubkey`: the same
/// bytes under another role make the leaf `unknown`, never a key's.
#[test]
fn a_key_of_another_role_is_no_key() {
    let d = load("templates/one_key_exit/descriptor.v3.json");
    let kinds = |text: &str| -> Vec<String> {
        let r = ask(&json!({"op": "read", "descriptor": text}));
        r["established"]["leaves"].as_array().unwrap_or_else(|| panic!("{r}")).iter().map(|l| l["kind"].as_str().unwrap().to_string()).collect()
    };
    let before = kinds(&d.to_string());
    assert!(before.iter().any(|k| k == "relative-lock-then-key"), "{before:?}");
    let text = resealed(d, |t| {
        for p in t["params"].as_array_mut().unwrap() {
            if p["name"] == "EXIT_KEY" {
                p["role"] = json!("hash");
            }
        }
    });
    let after = kinds(&text);
    assert!(!after.iter().any(|k| k == "relative-lock-then-key") && after.iter().any(|k| k == "unknown"), "{after:?}");
    within_bounds();
}
