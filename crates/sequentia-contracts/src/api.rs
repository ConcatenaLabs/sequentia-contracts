//! One call of the version 3 reader, JSON text in and JSON text out: what the
//! command-line reader (`seqc descriptor call`) and the wasm module
//! (`examples/reader_wasm.rs`) serve, so that a program in any language
//! reaches the one reader of version 3 descriptors and their spends.
//!
//! A request is a JSON object: `op`, one of `read`, `derive`, `walk` and
//! `follow`; `descriptor`, the file's text; and as the op needs, `params` and
//! `slots` (each a name to lowercase hex), `hrp` (the bech32 prefix of the
//! caller's network, for an address), `stack` (a spend's witness stack, each
//! item hex) and `outputs` (each of a transaction's output scripts, lowercase
//! hex). A field the op does not read is refused.
//!
//! Every answer is a pair of typed parts. `established` holds only values of
//! the types in [`established`], each built by a constructor here from what
//! derived or checked it: a hash, a script, a key, an address in the
//! caller's prefix, a leaf's kind, an output's index, a value read from the
//! spend, a reason from a closed list. No text read from the file has a
//! constructor into it. `claimed` holds the author's words: the template's
//! name, version and summary, its parameters', slots', leaves' and
//! witnesses' names and labels, its paths, its chains, and what its
//! `continues` declares. `docs/descriptor.md` (Reading version 3 from other
//! languages) lists every field. A refusal is `{"refused": why}`.
//!
//! The whole call, from the request's first byte to the answer's or the
//! refusal's last, is one reading under one allowance ([`crate::budget`]).

// A refusal is a value on every path: nothing here may panic on an input.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unreachable, clippy::todo, clippy::unimplemented, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::budget::{self, charge_len};
use crate::descriptor::{brief, cut_refusal, Param};
use crate::descriptor3::{follow_stack_typed, leaf_kind, walk_stack, Descriptor3, Follow, LeafKind, Node3};

/// The most bytes a request may hold: a file of the most bytes, a spend's
/// stack of the most bytes and a transaction's outputs, each written as hex.
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// The values an answer's `established` part may hold. Each type's field is
/// private, and its constructors take what derived or checked the value: a
/// derivation, a parsed and checked template, a walk of the spend, a match
/// of an output. Text read from the file reaches none of them.
pub mod established {
    use serde::Serialize;
    use serde_json::Value;

    use crate::descriptor::{LeafVector, TreeDerived, NUMS_KEY};
    use crate::descriptor3::{Descriptor3, SimplicityLeaf3};

    /// Lowercase hex of bytes the reader derived or checked.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    #[serde(transparent)]
    pub struct Hex(String);

    impl Hex {
        /// The template's hash: checked against the template when the file
        /// was parsed (`Descriptor3::parse`), which refuses a mismatch.
        pub(super) fn template_hash(d: &Descriptor3) -> Self {
            Self(d.template_hash.clone())
        }
        /// A Simplicity leaf's commitment root: checked when the file was
        /// parsed, by decoding its program.
        pub(super) fn program_root(l: &SimplicityLeaf3) -> Self {
            Self(l.cmr.clone())
        }
        /// The derived output script.
        pub(super) fn script_pubkey(x: &TreeDerived) -> Self {
            Self(x.script_pubkey.clone())
        }
        /// The derived output key.
        pub(super) fn output_key(x: &TreeDerived) -> Self {
            Self(x.output_key.clone())
        }
        /// A derived leaf's hash.
        pub(super) fn leaf_hash(v: &LeafVector) -> Self {
            Self(v.hash.clone())
        }
        /// A slot's value in an output found to hold the template: checked,
        /// by deriving that output's script with it.
        pub(super) fn matched_slot(v: &str) -> Self {
            Self(v.to_string())
        }
    }

    /// An address: the derived output key in the prefix of the network the
    /// caller names.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    #[serde(transparent)]
    pub struct Address(String);

    impl Address {
        pub(super) fn encode(x: &TreeDerived, caller_hrp: &str) -> Option<Self> {
            crate::descriptor::address(&x.output_key, caller_hrp).map(Self)
        }
    }

    /// Whether the output can be spent by its key alone, past every leaf:
    /// none when the internal key is the NUMS point, which no one holds;
    /// otherwise the internal key, whose holder can spend without any leaf.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum KeyPath {
        None,
        InternalKey(Hex),
    }

    impl KeyPath {
        /// From the internal key the output is derived with.
        pub(super) fn of(d: &Descriptor3) -> Self {
            let k = &d.template.internal_key;
            if k == NUMS_KEY {
                Self::None
            } else {
                Self::InternalKey(Hex(k.clone()))
            }
        }
    }

    /// A witness value read from the spend's bits under the type its
    /// program gives the witness node.
    #[derive(Debug, Clone, PartialEq, Serialize)]
    #[serde(transparent)]
    pub struct SpendValue(Value);

    impl SpendValue {
        /// Built only from values returned by [`crate::descriptor3::walk_stack`],
        /// read from the spend's bits under the program's declared type.
        pub(super) fn read(v: &Value) -> Self {
            Self(v.clone())
        }
    }

    /// Why following a spend found no next state, from the outputs alone.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum NoNextState {
        /// No output carries the derived script.
        NoOutput,
        /// More than one output carries it.
        ManyOutputs,
    }
}

use established::{Address, Hex, KeyPath, NoNextState, SpendValue};

/// A leaf by its place in the tree (left to right, from 0), what it is, and
/// for a Simplicity leaf its program's root.
#[derive(Debug, Serialize)]
pub struct LeafRead {
    pub position: usize,
    #[serde(flatten)]
    pub kind: LeafKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_root: Option<Hex>,
}

/// A leaf of a derived instance: its place, its hash, and what it is with
/// the instance's values.
#[derive(Debug, Serialize)]
pub struct LeafDerived {
    pub position: usize,
    pub leaf_hash: Hex,
    #[serde(flatten)]
    pub kind: LeafKind,
}

/// The author's words: what nothing a person signs checks.
#[derive(Debug, Serialize)]
pub struct Claimed {
    pub name: Value,
    pub version: Value,
    pub summary: Value,
    pub params: Value,
    pub slots: Value,
    pub paths: Value,
    pub chains: Value,
    /// Each leaf's name, by its place in the tree: a label.
    pub leaf_labels: Vec<Option<String>>,
    /// For a walk: the spent leaf's declared witnesses' names, by index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness_labels: Option<Vec<String>>,
    /// For a follow: what the path's `continues` declares about the next
    /// state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_state: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ReadEstablished {
    pub template_hash: Hex,
    pub key_path: KeyPath,
    pub leaves: Vec<LeafRead>,
}

#[derive(Debug, Serialize)]
pub struct DeriveEstablished {
    pub script_pubkey: Hex,
    pub output_key: Hex,
    pub key_path: KeyPath,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Address>,
    pub leaves: Vec<LeafDerived>,
}

/// The spent leaf: its place and hash.
#[derive(Debug, Serialize)]
pub struct SpentLeaf {
    pub position: usize,
    pub leaf_hash: Hex,
}

/// A reached witness's value, by the witness's index among the leaf's
/// declared witnesses.
#[derive(Debug, Serialize)]
pub struct WitnessRead {
    pub witness: usize,
    pub value: SpendValue,
}

#[derive(Debug, Serialize)]
pub struct WalkEstablished {
    pub leaf: SpentLeaf,
    pub values: Vec<WitnessRead>,
}

/// A slot's value, by the slot's index among the template's slots.
#[derive(Debug, Serialize)]
pub struct SlotValue {
    pub slot: usize,
    pub value: Hex,
}

/// An output found to hold this template with these slots.
#[derive(Debug, Serialize)]
pub struct InstanceAt {
    pub output: usize,
    pub slots: Vec<SlotValue>,
}

#[derive(Debug, Serialize)]
pub struct FollowEstablished {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_at: Option<InstanceAt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown: Option<NoNextState>,
}

/// One answer: its two parts.
#[derive(Debug, Serialize)]
pub struct Answer<E> {
    pub established: E,
    pub claimed: Claimed,
}

#[derive(Serialize)]
struct Refused<'a> {
    refused: &'a str,
}

/// Answers one request; see the module's documentation.
#[must_use]
pub fn call(request: &str) -> String {
    let answered = budget::reading(|| {
        let _term = budget::term(budget::Term::Text);
        // The request is measured by its bytes before anything reads it.
        budget::measure(|m| m.request = m.request.saturating_add(request.len() as u64));
        let text = match answer(request) {
            Ok(text) => text,
            // The refusal is built here, inside the reading, and cut to
            // MAX_REFUSAL_CHARS (`cut_refusal`): it never quotes the request or
            // the file whole.
            Err(why) => {
                charge_len(why.len())?;
                serde_json::to_string(&Refused { refused: &cut_refusal(&why) })
                    .map_err(|e| e.to_string())?
            }
        };
        charge_len(text.len())?;
        Ok(text)
    });
    // Only the allowance's own refusal, or a failure to write JSON, ends here.
    answered.unwrap_or_else(|why| {
        serde_json::to_string(&Refused { refused: &cut_refusal(&why) })
            .unwrap_or_else(|_| String::from(r#"{"refused":"the answer could not be written"}"#))
    })
}

/// A request field's text values, copied out and charged by their bytes.
fn strings(r: &Value, k: &str) -> Result<BTreeMap<String, String>, String> {
    match r.get(k) {
        None => Ok(BTreeMap::new()),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(n, v)| {
                let s = v.as_str().ok_or_else(|| format!("{k}.{} is not text", brief(n, 64)))?;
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

/// The author's words, copied out of the template and charged by its size.
fn claims(d: &Descriptor3, witness_labels: Option<Vec<String>>, next_state: Option<String>) -> Result<Claimed, String> {
    charge_len(usize::try_from(d.size).unwrap_or(usize::MAX))?;
    let t = &d.template_value;
    let field = |k: &str| t.get(k).cloned().unwrap_or(Value::Null);
    let chains: Vec<Value> = d
        .chains
        .iter()
        .map(|c| {
            let mut m = Map::new();
            m.insert("name".into(), Value::String(c.name.clone()));
            m.insert("genesis".into(), c.genesis.clone().map_or(Value::Null, Value::String));
            m.insert("bech32_hrp".into(), Value::String(c.bech32_hrp.clone()));
            Value::Object(m)
        })
        .collect();
    Ok(Claimed {
        name: field("name"),
        version: field("version"),
        summary: field("summary"),
        params: field("params"),
        slots: field("slots"),
        paths: field("paths"),
        chains: Value::Array(chains),
        leaf_labels: d.template.tree.leaves().iter().map(|(n, _)| n.name().map(str::to_string)).collect(),
        witness_labels,
        next_state,
    })
}

/// The template's parameters by name, built once for all its leaves.
fn param_index(d: &Descriptor3) -> Result<BTreeMap<&str, &Param>, String> {
    charge_len(d.template.params.len())?;
    Ok(d.template.params.iter().map(|p| (p.name.as_str(), p)).collect())
}

fn json<T: Serialize>(answer: &T) -> Result<String, String> {
    serde_json::to_string(answer).map_err(|e| e.to_string())
}

fn answer(request: &str) -> Result<String, String> {
    if request.len() > MAX_REQUEST_BYTES {
        return Err(format!(
            "the request is {} bytes, more than the limit of {MAX_REQUEST_BYTES}",
            request.len()
        ));
    }
    let r = crate::descriptor::parse_request_json(request.as_bytes())?;
    let op = r.get("op").and_then(Value::as_str).ok_or("the request names no op")?;
    // Each op reads its own fields; a field it does not read is refused, not
    // passed over.
    let fields: &[&str] = match op {
        "read" => &["op", "descriptor"],
        "derive" => &["op", "descriptor", "params", "slots", "hrp"],
        "walk" => &["op", "descriptor", "params", "slots", "stack"],
        "follow" => &["op", "descriptor", "params", "slots", "stack", "outputs"],
        other => return Err(format!("op {} is not read, derive, walk or follow", brief(other, 32))),
    };
    let object = r.as_object().ok_or("the request is not an object")?;
    charge_len(object.len())?;
    if let Some(k) = object.keys().find(|k| !fields.contains(&k.as_str())) {
        return Err(format!("the {op} request has a field it does not read: {}", brief(k, 32)));
    }
    let text = r.get("descriptor").and_then(Value::as_str).ok_or("the request holds no descriptor text")?;
    let d = Descriptor3::parse(text)?;
    let (params, slots) = (strings(&r, "params")?, strings(&r, "slots")?);
    let stack = || -> Result<Vec<Vec<u8>>, String> {
        list(&r, "stack")?.iter().map(|h| crate::descriptor::unhex_any(h)).collect()
    };
    let index = param_index(&d)?;
    let leaves = d.template.tree.leaves();
    let position = |name: &str| leaves.iter().position(|(n, _)| n.name() == Some(name));
    match op {
        "read" => {
            let mut out = Vec::with_capacity(leaves.len());
            for (i, (n, _)) in leaves.iter().enumerate() {
                let program_root = match n {
                    Node3::Simplicity { leaf, .. } => Some(Hex::program_root(leaf)),
                    _ => None,
                };
                out.push(LeafRead { position: i, kind: leaf_kind(&d.template, &index, n, None)?, program_root });
            }
            json(&Answer {
                established: ReadEstablished { template_hash: Hex::template_hash(&d), key_path: KeyPath::of(&d), leaves: out },
                claimed: claims(&d, None, None)?,
            })
        }
        "derive" => {
            let x = d.model()?.derive(&params, &slots)?;
            let mut values = params.clone();
            values.extend(slots.clone());
            charge_len(values.len())?;
            let mut out = Vec::with_capacity(leaves.len());
            for (i, (n, _)) in leaves.iter().enumerate() {
                let hash = n.name().and_then(|name| x.leaves.get(name)).ok_or("a leaf the derivation did not give")?;
                out.push(LeafDerived {
                    position: i,
                    leaf_hash: Hex::leaf_hash(hash),
                    kind: leaf_kind(&d.template, &index, n, Some(&values))?,
                });
            }
            // The address is spelled with the prefix of the network the
            // caller names, never with one the file gives; a file that lists
            // chains and none of that prefix is refused.
            let address = match r.get("hrp") {
                None => None,
                Some(hrp) => {
                    let hrp = hrp.as_str().ok_or("hrp is not text")?;
                    // The caller's prefix is held to the rule a file's is.
                    crate::descriptor::check_hrp(hrp)?;
                    if !d.chains.is_empty() && !d.chains.iter().any(|c| c.bech32_hrp == hrp) {
                        return Err(format!("the descriptor lists no chain whose prefix is {}", brief(hrp, 32)));
                    }
                    Some(Address::encode(&x, hrp).ok_or_else(|| format!("{} is not a bech32 prefix", brief(hrp, 32)))?)
                }
            };
            json(&Answer {
                established: DeriveEstablished {
                    script_pubkey: Hex::script_pubkey(&x),
                    output_key: Hex::output_key(&x),
                    key_path: KeyPath::of(&d),
                    address,
                    leaves: out,
                },
                claimed: claims(&d, None, None)?,
            })
        }
        "walk" => {
            let (leaf, reading) = walk_stack(&d, &params, &slots, &stack()?)?;
            let x = d.model()?.derive(&params, &slots)?;
            let place = position(&leaf).ok_or("the walk named a leaf the tree does not hold")?;
            let hash = x.leaves.get(&leaf).ok_or("the walk named a leaf the derivation did not give")?;
            let declared: Vec<String> = match leaves.get(place).map(|(n, _)| *n) {
                Some(Node3::Simplicity { leaf: l, .. }) => l.witness.iter().map(|w| w.name.clone()).collect(),
                Some(Node3::Tapscript { witness, .. }) => witness.iter().map(|w| w.name.clone()).collect(),
                _ => Vec::new(),
            };
            // Each declared witness's place, looked up once per value read.
            charge_len(declared.len())?;
            let place_of: BTreeMap<&str, usize> = declared.iter().enumerate().map(|(i, w)| (w.as_str(), i)).collect();
            let mut values = Vec::with_capacity(reading.len());
            for (name, v) in &reading {
                budget::charge(1)?;
                let witness = *place_of.get(name.as_str()).ok_or("the walk read a witness the leaf does not declare")?;
                values.push(WitnessRead { witness, value: SpendValue::read(v) });
            }
            json(&Answer {
                established: WalkEstablished { leaf: SpentLeaf { position: place, leaf_hash: Hex::leaf_hash(hash) }, values },
                claimed: claims(&d, Some(declared), None)?,
            })
        }
        "follow" => {
            // Each output is a scriptPubKey in lowercase hex, as the one the
            // reader derives is: a copy in another case is no match, and is
            // refused rather than set beside it.
            let outputs = list(&r, "outputs")?;
            for (i, o) in outputs.iter().enumerate() {
                budget::charge(1)?;
                crate::descriptor::check_hex(o).map_err(|e| format!("outputs[{i}]: {e}"))?;
            }
            let found = follow_stack_typed(&d, &params, &slots, &stack()?, &outputs)?;
            let (established, next_state) = match found {
                Follow::Found { output, slots: next } => {
                    // Each slot's place, looked up once per slot matched.
                    charge_len(d.template.slots.len())?;
                    let place_of: BTreeMap<&str, usize> =
                        d.template.slots.iter().enumerate().map(|(i, p)| (p.name.as_str(), i)).collect();
                    let mut out = Vec::with_capacity(next.len());
                    for (name, v) in &next {
                        budget::charge(1)?;
                        let slot = *place_of.get(name.as_str()).ok_or("a slot the template does not have")?;
                        out.push(SlotValue { slot, value: Hex::matched_slot(v) });
                    }
                    (
                        FollowEstablished { instance_at: Some(InstanceAt { output, slots: out }), unknown: None },
                        "the path's continues says this output carries the spent coin's next state; the reader does not check that the program requires it".to_string(),
                    )
                }
                Follow::NoOutput => (
                    FollowEstablished { instance_at: None, unknown: Some(NoNextState::NoOutput) },
                    "the path's continues gives a next state, which no output carries".to_string(),
                ),
                Follow::ManyOutputs => (
                    FollowEstablished { instance_at: None, unknown: Some(NoNextState::ManyOutputs) },
                    "the path's continues gives a next state, which more than one output carries".to_string(),
                ),
                Follow::Declared(why) => (FollowEstablished { instance_at: None, unknown: None }, brief(&why, 256)),
            };
            json(&Answer { established, claimed: claims(&d, None, Some(next_state))? })
        }
        other => Err(format!("op {} is not read, derive, walk or follow", brief(other, 32))),
    }
}

#[cfg(test)]
// A test may unwrap: a panic is its failure.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::{answer, call};
    use crate::budget;

    fn steps() -> u64 {
        budget::take_finished().iter().map(|(t, _)| t.iter().sum::<u64>()).sum()
    }

    /// The answer's text, or the refusal's, is charged inside the call's
    /// one reading: the call takes the steps of the work before it and as
    /// many more as the text has bytes (a refusal's reason too, before it is
    /// cut).
    #[test]
    fn the_answer_and_the_refusal_are_charged_inside_the_reading() {
        budget::record_readings(true);
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/one_key/descriptor.v3.json");
        let text = std::fs::read_to_string(path).unwrap();
        for request in [
            serde_json::json!({"op": "read", "descriptor": text}),
            serde_json::json!({"op": "derive", "descriptor": text, "params": {"NOT_A_PARAM": "00"}}),
        ] {
            let request = request.to_string();
            let _ = budget::take_finished();
            let answered = budget::reading(|| Ok(answer(&request))).unwrap();
            let work = steps();
            // A refusal is charged by its length before it is cut.
            let why = answered.err().map_or(0, |w| w.len() as u64);
            let out = call(&request);
            assert_eq!(steps(), work + why + out.len() as u64, "{out}");
        }
    }
}
