//! The reader's one call (`sequentia_contracts::api`): what each answer holds
//! as established and what as claimed, the address prefix the caller names,
//! the lock-time form at its bounds, a `continues` the program does not
//! require, the allowance over the whole call, and every reading of these
//! calls within the bound of its own measures.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Value};

use sequentia_contracts::api::{call, MAX_REQUEST_BYTES};
use sequentia_contracts::budget::{bound_terms, set_test_allowance, take_finished};
use sequentia_contracts::descriptor::template_hash;

fn root() -> PathBuf {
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

#[test]
fn every_answer_keeps_what_the_bytes_establish_apart_from_the_authors_words() {
    let text = read("templates/one_key/descriptor.v3.json");
    let v = &load("templates/one_key/vectors.v3.json")["addresses"][0];
    let r = ask(&json!({"op": "read", "descriptor": text}));
    assert_eq!(r["established"]["leaves"]["program"]["form"], "key-alone-simplicity");
    assert!(r["established"].get("name").is_none() && r["claimed"]["name"] == "sequentia/one-key");
    assert!(r["claimed"]["paths"].is_array() && r["claimed"]["chains"].is_array());
    let d = ask(&json!({"op": "derive", "descriptor": text, "params": v["params"], "slots": v["slots"], "hrp": "tb"}));
    assert_eq!(d["established"]["script_pubkey"], v["script_pubkey"]);
    assert!(d["established"]["address"].as_str().unwrap().starts_with("tb1p"));
    let walks = load("docs/descriptor-vectors/walk.json");
    let c = &walks["cases"][0];
    let desc = walks["descriptors"].as_array().unwrap().iter().find(|x| x["descriptor"]["template"]["name"] == c["descriptor"]).unwrap();
    let w = ask(&json!({"op": "walk", "descriptor": desc["descriptor"].to_string(), "params": c["params"], "slots": c["slots"], "stack": c["stack"]}));
    assert_eq!(w["established"], c["reads"]);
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
    // A file that names a foreign prefix for a chain does not move the address
    // the caller's network spells.
    let mut d: Value = serde_json::from_str(&text).unwrap();
    d["chains"][0]["bech32_hrp"] = json!("bc");
    let moved = derive("ert", &d.to_string());
    assert!(moved["established"]["address"].as_str().unwrap().starts_with("ert1p"), "{moved}");
    within_bounds();
}

#[test]
fn a_lock_time_leaf_has_its_form_only_for_a_lock_in_its_roles_range() {
    let text = read("templates/capped_sale/descriptor.v3.json");
    let v = &load("templates/capped_sale/vectors.v3.json")["addresses"][0];
    let leaf = |text: &str, close: &str| -> Value {
        let mut params = v["params"].clone();
        params["CLOSE"] = json!(close);
        let d = ask(&json!({"op": "derive", "descriptor": text, "params": params, "slots": v["slots"]}));
        let leaves = d["established"]["leaves"].as_object().unwrap_or_else(|| panic!("{d}"));
        leaves.values().map(|l| l["form"].clone()).find(|f| f == "lock-time-then-key").unwrap_or(Value::Null)
    };
    // CLOSE has the role `time`: at and past 500,000,000 the leaf reads.
    assert_eq!(leaf(&text, "1dcd6500"), "lock-time-then-key");
    assert_eq!(leaf(&text, "ffffffff"), "lock-time-then-key");
    assert_eq!(leaf(&text, "1dcd64ff"), Value::Null);
    assert_eq!(leaf(&text, "00000000"), Value::Null);
    // With the role `height`: from 1 to 499,999,999.
    let d: Value = serde_json::from_str(&text).unwrap();
    let height = resealed(d, |t| {
        for p in t["params"].as_array_mut().unwrap() {
            if p["name"] == "CLOSE" {
                p["role"] = json!("height");
            }
        }
    });
    assert_eq!(leaf(&height, "00000001"), "lock-time-then-key");
    assert_eq!(leaf(&height, "1dcd64ff"), "lock-time-then-key");
    assert_eq!(leaf(&height, "1dcd6500"), Value::Null);
    assert_eq!(leaf(&height, "00000000"), Value::Null);
    within_bounds();
}

/// A path's `continues` names a state the program does not require: the
/// counter's `top_up` declared to keep its count, where its program takes the
/// next count from the spend. An output that happens to hold that state is
/// reported as an instance found, and the next state only as the author's word.
#[test]
fn a_continues_the_program_does_not_require_is_only_claimed() {
    let file = load("docs/descriptor-vectors/continues.json");
    let c = file["cases"].as_array().unwrap().iter().find(|c| c["next"]["output"].is_u64()).unwrap();
    let desc = file["descriptors"].as_array().unwrap().iter().find(|x| x["descriptor"]["template"]["name"] == c["descriptor"]).unwrap()["descriptor"].clone();
    let edited = resealed(desc, |t| {
        for p in t["paths"].as_array_mut().unwrap() {
            if let Some(slots) = p.pointer_mut("/continues/slots").and_then(Value::as_object_mut) {
                for v in slots.values_mut() {
                    *v = json!("same");
                }
            }
        }
    });
    // An output holding the instance with the spent coin's own slots.
    let same = ask(&json!({"op": "derive", "descriptor": edited, "params": c["params"], "slots": c["slots"]}));
    let script = same["established"]["script_pubkey"].clone();
    let f = ask(&json!({"op": "follow", "descriptor": edited, "params": c["params"], "slots": c["slots"], "stack": c["stack"], "outputs": [script]}));
    assert_eq!(f["established"]["instance_at"]["output"], 0, "{f}");
    assert_eq!(f["established"]["instance_at"]["slots"], c["slots"]);
    assert!(f["established"].get("next_state").is_none());
    assert!(f["claimed"]["next_state"].as_str().unwrap().contains("does not check that the program requires it"));
    within_bounds();
}

#[test]
fn the_whole_call_is_one_reading_under_the_allowance() {
    let text = read("templates/one_key/descriptor.v3.json");
    let _ = take_finished();
    let r = ask(&json!({"op": "read", "descriptor": text}));
    assert!(r.get("established").is_some());
    let readings = take_finished();
    assert_eq!(readings.len(), 1, "one reading for the whole call");
    let (per_term, m) = &readings[0];
    assert!(m.request > 0 && m.text > 0);
    assert!(per_term.iter().sum::<u64>() > 0);
    // Past a smaller allowance the call is refused, from inside the reading.
    set_test_allowance(Some(1_000));
    let r = ask(&json!({"op": "read", "descriptor": text}));
    set_test_allowance(None);
    assert!(r["refused"].as_str().unwrap().contains("steps, over the limit of"), "{r}");
}

#[test]
fn a_request_at_the_limit_is_read_and_one_past_it_refused() {
    let text = read("templates/one_key/descriptor.v3.json");
    let base = json!({"op": "read", "descriptor": text, "pad": ""}).to_string();
    let fill = MAX_REQUEST_BYTES - base.len();
    let at = base.replace("\"pad\":\"\"", &format!("\"pad\":\"{}\"", "a".repeat(fill)));
    assert_eq!(at.len(), MAX_REQUEST_BYTES);
    let started = std::time::Instant::now();
    let r: Value = serde_json::from_str(&call(&at)).unwrap();
    println!("a request of {} bytes answered in {:?}", at.len(), started.elapsed());
    assert!(r.get("established").is_some(), "{r}");
    let past = base.replace("\"pad\":\"\"", &format!("\"pad\":\"{}\"", "a".repeat(fill + 1)));
    let r: Value = serde_json::from_str(&call(&past)).unwrap();
    assert!(r["refused"].as_str().unwrap().contains("more than the limit of"), "{r}");
    within_bounds();
}
