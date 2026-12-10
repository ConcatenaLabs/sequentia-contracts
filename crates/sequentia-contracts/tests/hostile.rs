//! The hostile vectors (`docs/descriptor-vectors/hostile.json`): inputs built
//! to make a reader's work outgrow what it was given. Each case runs in a
//! child process of this test binary, under the file's memory limit (the
//! shell's `ulimit -v`) and its time limit, so that a blow-up is a failed test
//! and not a stuck or killed run.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sequentia_contracts::descriptor3::{
    base64_decode, leaf_count, parse_type, read_program, read_pruned_cost, structure_brief, walk_stack,
    Descriptor3,
};
use sequentia_contracts::simplicity::types::Final;
use serde_json::{json, Value};

fn vectors() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/descriptor-vectors/hostile.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn digest(v: &Value) -> String {
    use sequentia_contracts::elements::hashes::{sha256, Hash};
    sha256::Hash::hash(serde_json::to_string(v).unwrap().as_bytes())
        .to_byte_array()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// This reader's answer to one case.
fn answer(kind: &str, c: &Value) -> Value {
    let refused = |e: String| json!({"refused": e});
    match kind {
        "types" => match parse_type(c["type"].as_str().unwrap()) {
            Ok(t) => json!({"leaves": leaf_count(&t)}),
            Err(e) => refused(e),
        },
        "programs" => match read_program(&base64_decode(c["program"].as_str().unwrap()).unwrap()) {
            Ok(f) => json!({
                "cmr": f.cmr, "cost_milli": f.cost_milli,
                "witness_nodes": f.witness_types.iter().map(|t| structure_brief(t)).collect::<Vec<_>>(),
            }),
            Err(e) => refused(e),
        },
        "descriptors" => match Descriptor3::from_value(&c["descriptor"]) {
            Ok(_) => json!({"read": true}),
            Err(e) => refused(e),
        },
        "spends" => match Descriptor3::from_value(&c["descriptor"]) {
            Err(e) => refused(e),
            Ok(d) => {
                let stack: Vec<Vec<u8>> = c["stack"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| {
                        let h = h.as_str().unwrap();
                        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
                    })
                    .collect();
                let none = Default::default();
                match walk_stack(&d, &none, &none, &stack) {
                    Ok((leaf, r)) => json!({"leaf": leaf, "values_sha256": digest(&serde_json::to_value(&r).unwrap())}),
                    Err(e) => json!({"fails": e}),
                }
            }
        },
        "pruned" => {
            let program = base64_decode(c["program"].as_str().unwrap()).unwrap();
            let w = c["witness"].as_str().unwrap();
            let witness: Vec<u8> = (0..w.len()).step_by(2).map(|i| u8::from_str_radix(&w[i..i + 2], 16).unwrap()).collect();
            match read_pruned_cost(&witness, &program) {
                Ok(cost) => json!({"cost_milli": cost}),
                Err(e) => refused(e),
            }
        }
        "words" => {
            let mut w = Final::sum(Final::unit(), Final::unit());
            for _ in 0..c["log"].as_u64().unwrap() {
                w = Final::product(Arc::clone(&w), Arc::clone(&w));
            }
            json!({"brief": structure_brief(&w)})
        }
        _ => panic!("no kind {kind}"),
    }
}

/// Whether an answer is the one the vector gives: a refusal holds the
/// vector's phrase, anything else is equal field by field.
fn agrees(got: &Value, want: &Value) -> bool {
    for k in ["refused", "fails"] {
        if let Some(phrase) = want.get(k) {
            return got.get(k).and_then(Value::as_str).is_some_and(|m| m.contains(phrase.as_str().unwrap()));
        }
    }
    want.as_object().unwrap().iter().all(|(k, v)| got.get(k) == Some(v))
}

/// Run by the parent in a child process: answers the case named by
/// `HOSTILE_CASE` (`kind index`) on one line.
#[test]
fn hostile_case() {
    let Ok(which) = std::env::var("HOSTILE_CASE") else { return };
    let (kind, i) = which.split_once(' ').unwrap();
    let v = vectors();
    let c = &v[kind][i.parse::<usize>().unwrap()];
    println!("HOSTILE-ANSWER {}", answer(kind, c));
}

#[test]
fn every_hostile_vector_is_answered_within_its_limits() {
    let v = vectors();
    let secs = v["limits"]["seconds"].as_u64().unwrap();
    let kib = v["limits"]["memory_mb"].as_u64().unwrap() * 1024;
    let exe = std::env::current_exe().unwrap();
    let mut wrong = Vec::new();
    for kind in ["types", "programs", "descriptors", "spends", "pruned", "words"] {
        for (i, c) in v[kind].as_array().unwrap().iter().enumerate() {
            let name = c["name"].as_str().map_or_else(|| format!("log {}", c["log"]), str::to_string);
            let want = if kind == "types" {
                c.get("refused").map_or_else(|| json!({"leaves": c["leaves"]}), |r| json!({"refused": r}))
            } else if kind == "words" {
                json!({"brief": c["brief"]})
            } else {
                c["answer"].clone()
            };
            let mut child = Command::new("sh")
                .arg("-c")
                .arg(format!("ulimit -v {kib} && exec \"$0\" --exact hostile_case --nocapture --test-threads=1"))
                .arg(&exe)
                .env("HOSTILE_CASE", format!("{kind} {i}"))
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let start = Instant::now();
            let status = loop {
                if let Some(s) = child.try_wait().unwrap() {
                    break Some(s);
                }
                if start.elapsed() > Duration::from_secs(secs) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let mut out = String::new();
            child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
            let got = out
                .lines()
                .find_map(|l| l.find("HOSTILE-ANSWER ").map(|i| &l[i + "HOSTILE-ANSWER ".len()..]))
                .map(|l| serde_json::from_str::<Value>(l).unwrap());
            match (status, got) {
                (None, _) => wrong.push(format!("{kind} {name}: no answer within {secs} s")),
                (Some(s), None) => wrong.push(format!("{kind} {name}: no answer ({s}): over {} MB?", kib / 1024)),
                (Some(_), Some(g)) if !agrees(&g, &want) => wrong.push(format!("{kind} {name}: {g}, not {want}")),
                _ => {}
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
