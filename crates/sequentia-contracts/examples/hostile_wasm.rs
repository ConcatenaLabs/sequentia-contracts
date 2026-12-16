//! The hostile vectors (`docs/descriptor-vectors/hostile.json`) answered in a
//! `wasm32-unknown-unknown` module: no threads, no unwinding, no file system.
//! The host writes the vectors' text into memory it gets from `alloc`, calls
//! `run`, and reads the report `run` returns: four bytes of length, little
//! endian, then one line per case as `hostile_answer` prints them. Built with
//! `panic = "abort"`, a panic traps the module before it returns. Run by
//! `examples/hostile_wasm.mjs`.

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

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "host")]
extern "C" {
    /// The host's clock, in milliseconds (`performance.now()`).
    fn now_ms() -> f64;
}

/// Milliseconds by the host's clock (0 where there is no host).
fn now() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        // SAFETY: the host gives this import, a function of no arguments.
        unsafe { now_ms() }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0.0
    }
}

/// The host's clock in nanoseconds, for the reader.
fn nanos() -> u64 {
    (now() * 1e6) as u64
}

fn report(text: &str) -> String {
    sequentia_contracts::budget::set_clock(nanos);
    sequentia_contracts::budget::record_readings(true);
    let v: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => return format!("the vectors do not read: {e}\n"),
    };
    let (mut out, mut cases, mut wrong, mut most) = (String::new(), 0, 0, 0);
    for kind in KINDS {
        for (i, c) in v[kind].as_array().into_iter().flatten().enumerate() {
            let started = now();
            let (got, steps, written, program) = hostile_answer(kind, c);
            let ms = now() - started;
            let library: u64 = sequentia_contracts::budget::take_finished().iter().map(|(_, m)| m.library_nanos).sum();
            let own = ms - library as f64 / 1e6;
            let agrees = hostile_agrees(&got, &expected(kind, c));
            cases += 1;
            most = most.max(steps);
            wrong += usize::from(!agrees);
            out.push_str(&format!("{kind} {i} {} {steps} {written} {program} {ms:.1} ms, own {own:.1} ms\n", if agrees { "agrees" } else { "DIFFERS" }));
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
