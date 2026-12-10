//! Answers every case of the hostile vectors (`docs/descriptor-vectors/hostile.json`)
//! in one process, one line per case: its kind and index, whether the answer
//! is the vector's, its steps and the deepest its gauges stood.
//!
//! Built with `panic = "abort"`, or for `wasm32-wasip1`, it shows that no
//! input at or past the stated limits makes the reader panic: a panic would
//! end the process before its last line. Usage:
//! `hostile_answer [hostile.json [kind [index]]]`.

use sequentia_contracts::vectors3::{hostile_agrees, hostile_answer};
use serde_json::{json, Value};

const KINDS: [&str; 7] = ["types", "programs", "descriptors", "files", "spends", "pruned", "words"];

fn expected(kind: &str, c: &Value) -> Value {
    match kind {
        "types" => c.get("refused").map_or_else(|| json!({"leaves": c["leaves"]}), |r| json!({"refused": r})),
        "words" => json!({"brief": c["brief"]}),
        _ => c["answer"].clone(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).map_or("docs/descriptor-vectors/hostile.json", String::as_str);
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(2);
        }
    };
    let v: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(2);
        }
    };
    let only_kind = args.get(2);
    let only_index = args.get(3).and_then(|i| i.parse::<usize>().ok());
    let (mut cases, mut wrong, mut most) = (0, 0, 0);
    for kind in KINDS {
        if only_kind.is_some_and(|k| k != kind) {
            continue;
        }
        for (i, c) in v[kind].as_array().into_iter().flatten().enumerate() {
            if only_index.is_some_and(|n| n != i) {
                continue;
            }
            let (got, steps, written, program) = hostile_answer(kind, c);
            let agrees = hostile_agrees(&got, &expected(kind, c));
            cases += 1;
            most = most.max(steps);
            if !agrees {
                wrong += 1;
            }
            println!("{kind} {i} {} {steps} {written} {program}", if agrees { "agrees" } else { "DIFFERS" });
        }
    }
    println!("{cases} cases, {wrong} differ; most steps {most}");
    if wrong > 0 {
        std::process::exit(1);
    }
}
