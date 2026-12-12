//! One call of the version 3 reader, JSON text in and JSON text out: what the
//! command-line reader (`seqc descriptor call`) and the wasm module
//! (`examples/reader_wasm.rs`) serve, so that a program in any language
//! reaches the one reader of version 3 descriptors and their spends.
//!
//! A request is a JSON object: `op`, one of `read`, `derive`, `walk` and
//! `follow`; `descriptor`, the file's text; and as the op needs, `params` and
//! `slots` (each a name to lowercase hex), `hrp` (the bech32 prefix of the
//! caller's network, for an address), `stack` (a spend's witness stack, each
//! item hex) and `outputs` (each of a transaction's output scripts, hex).
//!
//! Every answer keeps apart what the committed bytes establish and what the
//! descriptor's author states. `established` holds only values derived from
//! the template's scripts and programs, the instance's values and the spend,
//! or checked against them; `claimed` holds the author's words, which nothing
//! signed checks: the template's name, version and summary, its parameters'
//! and slots' labels, its paths (who may take each, what it does, how it is
//! selected, who signs, and what it continues into). `docs/descriptor.md`
//! (Reading version 3 from other languages) lists every field. A refusal is
//! `{"refused": why}`.
//!
//! The whole call, from the request's first byte to the answer's last, is one
//! reading under one allowance ([`crate::budget`]).

// A refusal is a value on every path: nothing here may panic on an input.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unreachable, clippy::todo, clippy::unimplemented, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::budget::{self, charge_len};
use crate::descriptor3::{follow_stack, readable_form, walk_stack, Descriptor3, Next};

/// The most bytes a request may hold: a file of the most bytes, a spend's
/// stack of the most bytes and a transaction's outputs, each written as hex.
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// Answers one request; see the module's documentation.
#[must_use]
pub fn call(request: &str) -> String {
    let answer = budget::reading(|| {
        let _term = budget::term(budget::Term::Text);
        let v = answer(request)?;
        let text = v.to_string();
        charge_len(text.len())?;
        Ok(text)
    });
    answer.unwrap_or_else(|e| json!({ "refused": e }).to_string())
}

/// The author's words in a template: what `claimed` holds.
fn claims(d: &Descriptor3) -> Result<Value, String> {
    charge_len(usize::try_from(d.size).unwrap_or(usize::MAX))?;
    let t = &d.template_value;
    let mut out = Map::new();
    for k in ["name", "version", "summary", "params", "slots", "paths"] {
        if let Some(v) = t.get(k) {
            out.insert(k.to_string(), v.clone());
        }
    }
    let chains: Vec<Value> = d
        .chains
        .iter()
        .map(|c| json!({"name": c.name, "genesis": c.genesis, "bech32_hrp": c.bech32_hrp}))
        .collect();
    out.insert("chains".to_string(), Value::Array(chains));
    Ok(Value::Object(out))
}

/// A request field's text values, copied out and charged by their bytes.
fn strings(r: &Value, k: &str) -> Result<BTreeMap<String, String>, String> {
    match r.get(k) {
        None => Ok(BTreeMap::new()),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(n, v)| {
                let s = v.as_str().ok_or_else(|| format!("{k}.{} is not text", crate::descriptor::brief(n, 64)))?;
                charge_len(n.len().saturating_add(s.len()))?;
                Ok((n.clone(), s.to_string()))
            })
            .collect(),
        Some(_) => Err(format!("{k} is not an object")),
    }
}

/// A request field's list of text, copied out and charged by its bytes.
fn list(r: &Value, k: &str) -> Result<Vec<String>, String> {
    match r.get(k) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                let s = v.as_str().ok_or_else(|| format!("{k} holds a value that is not text"))?;
                charge_len(s.len())?;
                Ok(s.to_string())
            })
            .collect(),
        Some(_) => Err(format!("{k} is not an array")),
    }
}

fn answer(request: &str) -> Result<Value, String> {
    if request.len() > MAX_REQUEST_BYTES {
        return Err(format!(
            "the request is {} bytes, more than the limit of {MAX_REQUEST_BYTES}",
            request.len()
        ));
    }
    let r = crate::descriptor::parse_request_json(request.as_bytes())?;
    let op = r.get("op").and_then(Value::as_str).ok_or("the request names no op")?;
    let text = r.get("descriptor").and_then(Value::as_str).ok_or("the request holds no descriptor text")?;
    let d = Descriptor3::parse(text)?;
    let (params, slots) = (strings(&r, "params")?, strings(&r, "slots")?);
    let stack = || -> Result<Vec<Vec<u8>>, String> {
        list(&r, "stack")?.iter().map(|h| crate::descriptor::unhex_any(h)).collect()
    };
    let leaves = |values: Option<&BTreeMap<String, String>>| -> Result<Value, String> {
        let mut out = Map::new();
        for (n, _) in d.template.tree.leaves() {
            budget::charge(1)?;
            if let Some(name) = n.name() {
                out.insert(name.to_string(), json!({ "form": readable_form(&d.template, name, values) }));
            }
        }
        Ok(Value::Object(out))
    };
    match op {
        "read" => Ok(json!({
            "established": {"template_hash": d.template_hash, "leaves": leaves(None)?},
            "claimed": claims(&d)?,
        })),
        "derive" => {
            let x = d.model()?.derive(&params, &slots)?;
            let mut established = json!({
                "script_pubkey": x.script_pubkey,
                "output_key": x.output_key,
                "leaves": leaves(Some(&{
                    let mut all = params.clone();
                    all.extend(slots.clone());
                    all
                }))?,
            });
            // The address is spelled with the prefix of the network the
            // caller names, never with one the file gives; a file that lists
            // chains and none of that prefix is refused.
            if let Some(hrp) = r.get("hrp") {
                let hrp = hrp.as_str().ok_or("hrp is not text")?;
                if !d.chains.is_empty() && !d.chains.iter().any(|c| c.bech32_hrp == hrp) {
                    return Err(format!(
                        "the descriptor lists no chain whose prefix is {}",
                        crate::descriptor::brief(hrp, 32)
                    ));
                }
                let address = crate::descriptor::address(&x.output_key, hrp)
                    .ok_or_else(|| format!("{} is not a bech32 prefix", crate::descriptor::brief(hrp, 32)))?;
                if let Some(e) = established.as_object_mut() {
                    e.insert("address".to_string(), Value::String(address));
                }
            }
            Ok(json!({"established": established, "claimed": claims(&d)?}))
        }
        "walk" => {
            let (leaf, values) = walk_stack(&d, &params, &slots, &stack()?)?;
            Ok(json!({"established": {"leaf": leaf, "values": values}, "claimed": claims(&d)?}))
        }
        "follow" => {
            let found = follow_stack(&d, &params, &slots, &stack()?, &list(&r, "outputs")?);
            Ok(match found {
                // The output's script is this template's, derived with these
                // slots: checked. That the program makes it the spent coin's
                // next state is the path's `continues`: the author's word.
                Next::Found { output, slots } => json!({
                    "established": {"instance_at": {"output": output, "slots": slots}},
                    "claimed": {
                        "next_state": "the path's continues says this output carries the spent coin's next state; the reader does not check that the program requires it",
                        "template": claims(&d)?,
                    },
                }),
                Next::Unknown(why) => json!({"established": {"unknown": why}, "claimed": claims(&d)?}),
            })
        }
        other => Err(format!("op {} is not read, derive, walk or follow", crate::descriptor::brief(other, 32))),
    }
}
