//! The hostile vectors (`docs/descriptor-vectors/hostile.json`): inputs at
//! each stated limit, one past it and far past it, and the inputs that cost a
//! reader most within the limits. Each case runs in a child process of this
//! test binary, under the file's memory limit (the shell's `ulimit -v`) and
//! its time limit, so that a blow-up is a failed test and not a stuck or
//! killed run.
//!
//! Each case's step count and the deepest its gauges stood are pinned in
//! `hostile_counts.json` beside this file: a charge or a gauge entry taken
//! out of the reader changes a count, and fails this test. Rewrite the file
//! with `HOSTILE_RECORD=1` after a change that is meant to move them.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sequentia_contracts::budget::ALLOWANCE;
use sequentia_contracts::vectors3::{hostile_agrees, hostile_answer};
use serde_json::{json, Value};

const KINDS: [&str; 8] = ["types", "programs", "descriptors", "files", "spends", "pruned", "follows", "words"];

fn vectors() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/descriptor-vectors/hostile.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn counts_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/hostile_counts.json")
}

/// The answer a case's vector gives.
fn expected(kind: &str, c: &Value) -> Value {
    match kind {
        "types" => c
            .get("refused")
            .map_or_else(|| json!({"leaves": c["leaves"]}), |r| json!({"refused": r})),
        "words" => json!({"brief": c["brief"]}),
        _ => c["answer"].clone(),
    }
}

/// Run by the parent in a child process: answers the case named by
/// `HOSTILE_CASE` (`kind index`) on one line, and its counts on another.
#[test]
fn hostile_case() {
    let Ok(which) = std::env::var("HOSTILE_CASE") else { return };
    let (kind, i) = which.split_once(' ').unwrap();
    let v = vectors();
    let c = &v[kind][i.parse::<usize>().unwrap()];
    let (got, steps, written, program) = hostile_answer(kind, c);
    // Every reading's steps, term by term, within the bound its own measures give.
    for (per_term, m) in sequentia_contracts::budget::take_finished() {
        let bound = sequentia_contracts::budget::bound_terms(&m);
        for (t, (s, b)) in per_term.iter().zip(bound.iter()).enumerate() {
            if s > b {
                println!("HOSTILE-OVER term {t}: {s} steps, bound {b}, measures {m:?}");
            }
        }
        // The library's inferences run only on programs ours has read under
        // the cap, and make at most as many variables as ours, each pass.
        let library = sequentia_contracts::budget::k::LIBRARY_VARS.saturating_mul(m.type_vars);
        if m.library_vars > library {
            println!("HOSTILE-OVER library: {} type variables, ours {}, measures {m:?}", m.library_vars, m.type_vars);
        }
    }
    println!("HOSTILE-ANSWER {got}");
    println!("HOSTILE-COUNTS {steps} {written} {program}");
}

/// A case answered in a child process of this test binary, under the file's
/// limits: the answer and its counts, or why there is none.
fn run_case(v: &Value, kind: &str, i: usize) -> Result<(Value, [u64; 3]), String> {
    let secs = v["limits"]["seconds"].as_u64().unwrap();
    let kib = v["limits"]["memory_mb"].as_u64().unwrap() * 1024;
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -v {kib} && exec \"$0\" --exact hostile_case --nocapture --test-threads=1"))
        .arg(std::env::current_exe().unwrap())
        .env("HOSTILE_CASE", format!("{kind} {i}"))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let mut pipe = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = pipe.read_to_string(&mut s);
        s
    });
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(secs) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("no answer within {secs} s"));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let out = reader.join().unwrap();
    let field = |tag: &str| out.lines().find_map(|l| l.find(tag).map(|i| l[i + tag.len()..].trim().to_string()));
    let got = field("HOSTILE-ANSWER ").ok_or(format!("no answer ({status}): over {} MB?", kib / 1024))?;
    let counts = field("HOSTILE-COUNTS ").ok_or("no counts")?;
    let n: Vec<u64> = counts.split(' ').map(|x| x.parse().unwrap()).collect();
    if let Some(over) = field("HOSTILE-OVER ") {
        return Err(format!("over the work bound: {over}"));
    }
    Ok((serde_json::from_str(&got).unwrap(), [n[0], n[1], n[2]]))
}

#[test]
fn every_hostile_vector_is_answered_within_its_limits() {
    let v = vectors();
    let mut wrong = Vec::new();
    let mut counts: BTreeMap<String, [u64; 3]> = BTreeMap::new();
    let mut most = (0u64, String::new());
    for kind in KINDS {
        for (i, c) in v[kind].as_array().unwrap().iter().enumerate() {
            let name = c["name"].as_str().map_or_else(|| format!("log {}", c["log"]), str::to_string);
            let key = format!("{kind}: {name}");
            match run_case(&v, kind, i) {
                Err(e) => wrong.push(format!("{key}: {e}")),
                Ok((got, n)) => {
                    if !hostile_agrees(&got, &expected(kind, c)) {
                        wrong.push(format!("{key}: {got}, not {}", expected(kind, c)));
                    }
                    if got.to_string().contains("steps, over the limit of") {
                        wrong.push(format!("{key}: refused by the allowance, which only a stated limit should do"));
                    }
                    if n[0] > most.0 {
                        most = (n[0], key.clone());
                    }
                    counts.insert(key, n);
                }
            }
        }
    }
    println!("most steps of any case: {} ({}); allowance {ALLOWANCE}", most.0, most.1);
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(2 * most.0 <= ALLOWANCE, "a case takes more than half the allowance");
    let recorded: Value = json!(counts);
    if std::env::var("HOSTILE_RECORD").is_ok() {
        std::fs::write(counts_path(), serde_json::to_string_pretty(&recorded).unwrap() + "\n").unwrap();
        return;
    }
    let pinned: Value = serde_json::from_str(&std::fs::read_to_string(counts_path()).unwrap()).unwrap();
    let mut moved = Vec::new();
    for (k, n) in &counts {
        if pinned.get(k) != Some(&json!(n)) {
            moved.push(format!("{k}: {n:?}, pinned {}", pinned.get(k).unwrap_or(&Value::Null)));
        }
    }
    assert!(moved.is_empty(), "counts moved:\n{}", moved.join("\n"));
}
