//! One call of the version 3 reader, JSON text in and JSON text out: what the
//! command-line reader (`seqc descriptor call`) and the wasm module
//! (`examples/reader_wasm.rs`) serve, so that a program in any language
//! reaches the one reader of version 3 descriptors and their spends.
//!
//! A request is a JSON object: `op`, one of `read`, `derive`, `walk` and
//! `follow`; `descriptor`, the file's text; and as the op needs, `params` and
//! `slots` (each a name to lowercase hex), `stack` (a spend's witness stack,
//! each item hex) and `outputs` (each of a transaction's output scripts, hex).
//! The answer is a JSON object:
//!
//! - `read`: the template's `name` and `template_hash`, and each leaf's `form`
//!   (one of the readable forms, or `null`);
//! - `derive`: the instance's `script_pubkey`, `output_key`, and its
//!   `addresses` by chain;
//! - `walk`: the spent `leaf` and the `values` of the witnesses it reached;
//! - `follow`: the `output` that carries the next state and its `slots`, or
//!   why the next state is `unknown`;
//!
//! and `{"refused": why}` for a request or a descriptor the reader refuses.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::descriptor3::{follow_stack, readable_form, walk_stack, Descriptor3, Next};

/// The most bytes a request may hold: a file of the most bytes, a spend's
/// stack of the most bytes and the most outputs, each written as hex.
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// Answers one request; see the module's documentation.
#[must_use]
pub fn call(request: &str) -> String {
    match answer(request) {
        Ok(v) => v.to_string(),
        Err(e) => json!({ "refused": e }).to_string(),
    }
}

fn answer(request: &str) -> Result<Value, String> {
    if request.len() > MAX_REQUEST_BYTES {
        return Err(format!(
            "the request is {} bytes, more than the limit of {MAX_REQUEST_BYTES}",
            request.len()
        ));
    }
    let r = crate::descriptor::parse_json(request)?;
    let op = r["op"].as_str().ok_or("the request names no op")?;
    let text = r["descriptor"].as_str().ok_or("the request holds no descriptor text")?;
    let d = Descriptor3::parse(text)?;
    let strings = |k: &str| -> Result<BTreeMap<String, String>, String> {
        match r.get(k) {
            None => Ok(BTreeMap::new()),
            Some(Value::Object(m)) => m
                .iter()
                .map(|(n, v)| v.as_str().map(|s| (n.clone(), s.to_string())).ok_or_else(|| format!("{k}.{n} is not text")))
                .collect(),
            Some(_) => Err(format!("{k} is not an object")),
        }
    };
    let list = |k: &str| -> Result<Vec<String>, String> {
        match r.get(k) {
            None => Ok(Vec::new()),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| v.as_str().map(str::to_string).ok_or_else(|| format!("{k} holds a value that is not text")))
                .collect(),
            Some(_) => Err(format!("{k} is not an array")),
        }
    };
    let (params, slots) = (strings("params")?, strings("slots")?);
    let stack = || -> Result<Vec<Vec<u8>>, String> {
        list("stack")?.iter().map(|h| crate::descriptor::unhex_any(h)).collect()
    };
    match op {
        "read" => {
            let forms: BTreeMap<&str, Option<&str>> = d
                .template
                .tree
                .leaves()
                .into_iter()
                .filter_map(|(n, _)| n.name())
                .map(|name| (name, readable_form(&d.template, name, None)))
                .collect();
            Ok(json!({"name": d.template.name, "template_hash": d.template_hash, "forms": forms}))
        }
        "derive" => {
            let x = d.model()?.derive(&params, &slots)?;
            let addresses: BTreeMap<&str, Option<String>> = d
                .chains
                .iter()
                .map(|c| (c.name.as_str(), crate::descriptor::address(&x.output_key, &c.bech32_hrp)))
                .collect();
            Ok(json!({"script_pubkey": x.script_pubkey, "output_key": x.output_key, "addresses": addresses}))
        }
        "walk" => {
            let (leaf, values) = walk_stack(&d, &params, &slots, &stack()?)?;
            Ok(json!({"leaf": leaf, "values": values}))
        }
        "follow" => Ok(match follow_stack(&d, &params, &slots, &stack()?, &list("outputs")?) {
            Next::Found { output, slots } => json!({"output": output, "slots": slots}),
            Next::Unknown(why) => json!({"unknown": why}),
        }),
        other => Err(format!("op {} is not read, derive, walk or follow", crate::descriptor::brief(other, 32))),
    }
}
