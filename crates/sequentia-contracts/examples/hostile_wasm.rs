//! The hostile vectors (`docs/descriptor-vectors/hostile.json`) answered in a
//! `wasm32-unknown-unknown` module: no threads, no unwinding, no file system.
//! The host writes the vectors' text into memory it gets from `alloc`, calls
//! `run`, and reads the report `run` returns: four bytes of length, little
//! endian, then one line per case as `hostile_answer` prints them. Built with
//! `panic = "abort"`, a panic traps the module before it returns. Run by
//! `examples/hostile_wasm.mjs`.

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

fn report(text: &str) -> String {
    let v: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => return format!("the vectors do not read: {e}\n"),
    };
    let (mut out, mut cases, mut wrong, mut most) = (String::new(), 0, 0, 0);
    for kind in KINDS {
        for (i, c) in v[kind].as_array().into_iter().flatten().enumerate() {
            let (got, steps, written, program) = hostile_answer(kind, c);
            let agrees = hostile_agrees(&got, &expected(kind, c));
            cases += 1;
            most = most.max(steps);
            wrong += usize::from(!agrees);
            out.push_str(&format!("{kind} {i} {} {steps} {written} {program}\n", if agrees { "agrees" } else { "DIFFERS" }));
        }
    }
    out.push_str(&format!("{cases} cases, {wrong} differ; most steps {most}\n"));
    out
}

/// Memory for `len` bytes, which the host fills and passes to `run`.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Answers every case of the vectors at `ptr` (`len` bytes, from `alloc`).
///
/// # Safety
/// `ptr` and `len` are what `alloc(len)` gave, filled with UTF-8.
#[no_mangle]
pub unsafe extern "C" fn run(ptr: *mut u8, len: usize) -> *const u8 {
    let bytes = unsafe { Vec::from_raw_parts(ptr, len, len) };
    let text = String::from_utf8_lossy(&bytes);
    let r = report(&text);
    let mut out = (r.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(r.as_bytes());
    let p = out.as_ptr();
    std::mem::forget(out);
    p
}
