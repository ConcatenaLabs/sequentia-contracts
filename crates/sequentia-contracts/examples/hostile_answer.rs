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

const KINDS: [&str; 8] = ["types", "programs", "descriptors", "files", "spends", "pruned", "follows", "words"];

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
    if std::env::var_os("TERMS").is_some() {
        use sequentia_contracts::budget::{bound_terms, limits, ALLOWANCE};
        println!("bound at the limits, by term: {:?}; allowance {ALLOWANCE}", bound_terms(&limits()));
    }
    // The reader's clock: the time its library passes take is counted apart.
    fn nanos() -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        u64::try_from(START.get_or_init(std::time::Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
    sequentia_contracts::budget::set_clock(nanos);
    sequentia_contracts::budget::record_readings(true);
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
            let before = sequentia_contracts::budget::peek_finished().len();
            let started = std::time::Instant::now();
            let (got, steps, written, program) = hostile_answer(kind, c);
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            let library: u64 =
                sequentia_contracts::budget::peek_finished().iter().skip(before).map(|(_, m)| m.library_nanos).sum();
            let own = ms - library as f64 / 1e6;
            let agrees = hostile_agrees(&got, &expected(kind, c));
            cases += 1;
            most = most.max(steps);
            if !agrees {
                wrong += 1;
            }
            println!("{kind} {i} {} {steps} {written} {program} {ms:.1} ms, own {own:.1} ms", if agrees { "agrees" } else { "DIFFERS" });
            if std::env::var_os("TERMS").is_some() {
                for (per_term, m) in sequentia_contracts::budget::take_finished() {
                    let b = sequentia_contracts::budget::bound_terms(&m);
                    let cells: Vec<String> = per_term.iter().zip(b.iter()).map(|(s, b)| format!("{s}/{b}")).collect();
                    println!("  terms {} | {m:?}", cells.join(" "));
                }
            }
        }
    }
    println!("{cases} cases, {wrong} differ; most steps {most}");
    if wrong > 0 {
        std::process::exit(1);
    }
}
