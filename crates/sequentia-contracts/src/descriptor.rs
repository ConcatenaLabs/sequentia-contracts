//! Contract descriptors, versions 1 and 2, and the golden vectors that pin them.
//!
//! A descriptor names a contract template: its taproot tree (Simplicity
//! programs, tapscripts and data leaves), its parameters and storage slots with
//! their types and roles, and its spending paths. `docs/descriptor.md` is the
//! specification; this module is its reference implementation.
//!
//! Version 2 describes any tree. Version 1 has one layout, the fixed root: one
//! program beside a hidden data leaf that holds the parameters,
//!
//! ```text
//! P2TR(internal_key, TapBranch(TapLeaf_0xbe(CMR), H_TapData(param_bytes)))
//! ```
//!
//! which is the version 2 tree `branch(program, data(params))`. Both versions are
//! read into one [`Model`], and every output is derived from it: an instance's
//! script is its parameters and slots put in place in the tree, then one curve
//! tweak. This module computes it with the `elements` crate's own taproot
//! builder; the mirrors in `mirrors/` compute it from first principles, and every
//! implementation is checked against the same golden vectors.

// The version 3 reader calls the model, its checks and derivation, and the
// JSON and hex helpers here: nothing here may panic on an input. The items
// version 1 and 2 alone use are allowed it, by name, below.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use simplicityhl::elements::bitcoin::key::XOnlyPublicKey;
use simplicityhl::elements::hashes::{sha256, Hash, HashEngine};
use simplicityhl::elements::secp256k1_zkp::{Parity, Secp256k1};
use simplicityhl::elements::taproot::{LeafVersion, TapLeafHash, TaprootBuilder};
use simplicityhl::elements::Script;

use crate::{cmr_hex, compile, hex, COMPILER_VERSION};

/// The descriptor format versions this module reads.
pub const DESCRIPTOR_VERSIONS: &[u64] = &[1, 2];
/// The golden-vector format of a version 1 descriptor.
pub const VECTORS_V1: u64 = 1;
/// The golden-vector format of a version 2 descriptor.
pub const VECTORS_V2: u64 = 2;
/// The only layout of version 1.
pub const LAYOUT_FIXED_ROOT: &str = "fixed-root";
/// The taproot leaf version of a Simplicity program.
pub const LEAF_VERSION_SIMPLICITY: u8 = 0xbe;
/// The taproot leaf version of a tapscript.
pub const LEAF_VERSION_TAPSCRIPT: u8 = 0xc4;
/// BIP341's nothing-up-my-sleeve point: no known discrete logarithm, so no key path.
pub const NUMS_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
/// The deepest a leaf may sit: a control block holds at most 128 hashes.
pub const MAX_TREE_DEPTH: usize = 128;
/// The name a version 1 template's program takes as a version 2 leaf.
pub const V1_PROGRAM_LEAF: &str = "program";
/// The name a version 1 template's data leaf takes as a version 2 leaf.
pub const V1_DATA_LEAF: &str = "params";

/// The execution budget rule a Sequentia node applies to a Simplicity spend:
/// `min(per_witness_byte * witness_bytes + offset, max)` weight units, where
/// `witness_bytes` is the serialized size of the input's witness stack.
pub const SEQUENTIA_BUDGET: Budget = Budget {
    per_witness_byte: 4,
    offset: 50,
    max: 4_000_050,
};

/// A descriptor file: the template, its hash, the chains it is addressed on,
/// and what was measured of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    /// 1 or 2.
    pub descriptor: u64,
    /// The template. Its canonical JSON is what [`template_hash`] hashes.
    pub template: Value,
    /// SHA-256 of the template's canonical JSON, hex.
    pub template_hash: String,
    /// The chains on which an address is given, with their address prefixes.
    pub chains: Vec<Chain>,
    /// Measured sizes and costs, from the regtest harness. Not part of the hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured: Option<Value>,
}

/// A chain an instance can be addressed on.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    /// The name used in vectors and instances, such as `sequentia-testnet`.
    pub name: String,
    /// The chain's genesis block hash, display hex; `null` for a local chain
    /// whose genesis depends on how it was started. The field is required:
    /// absent, the file is refused, as every reader refuses it.
    #[serde(deserialize_with = "genesis_field")]
    pub genesis: Option<String>,
    /// The bech32 prefix of an unblinded segwit address: see [`check_hrp`].
    pub bech32_hrp: String,
}

/// The most characters BIP173 allows a prefix.
pub const MAX_HRP_CHARS: usize = 83;
/// The most characters BIP173 allows a whole bech32 string.
pub const MAX_ADDRESS_CHARS: usize = 90;
/// What follows the prefix in a segwit version 1 address of a 32-byte program:
/// the separator `1`, the version, 52 characters of program and 6 of checksum.
pub const V1_ADDRESS_REST: usize = 60;

/// A chain's prefix, as every reader takes it from BIP173: 1 to
/// [`MAX_HRP_CHARS`] characters, each US-ASCII 33 to 126 and none of them an
/// upper-case letter (BIP173 refuses mixed case and writes lower case), and
/// the version 1 address it spells at most [`MAX_ADDRESS_CHARS`] characters,
/// so at most 30.
///
/// # Errors
/// When the prefix is not one.
pub fn check_hrp(hrp: &str) -> Result<(), String> {
    let n = hrp.chars().count();
    if n == 0
        || n > MAX_HRP_CHARS
        || !hrp.chars().all(|c| ('!'..='~').contains(&c) && !c.is_ascii_uppercase())
    {
        return Err(format!(
            "bech32_hrp {:?} is not 1 to {MAX_HRP_CHARS} characters of US-ASCII 33 to 126 in lower case (BIP173)",
            brief(hrp, 32)
        ));
    }
    let spelled = n.saturating_add(V1_ADDRESS_REST);
    if spelled > MAX_ADDRESS_CHARS {
        return Err(format!(
            "bech32_hrp {:?} spells an address of {spelled} characters, past BIP173's {MAX_ADDRESS_CHARS}",
            brief(hrp, 32)
        ));
    }
    Ok(())
}

/// A chain entry's rules beyond its shape: a genesis of 32 bytes of lowercase
/// hex when not null, and a prefix [`check_hrp`] takes.
///
/// # Errors
/// The first rule the entry breaks.
pub fn check_chain(c: &Chain) -> Result<(), String> {
    let name = brief(&c.name, 32);
    if let Some(g) = &c.genesis {
        unhex_exact(g, 32).map_err(|e| format!("chain {name}: genesis: {e}"))?;
    }
    check_hrp(&c.bech32_hrp).map_err(|e| format!("chain {name}: {e}"))
}

/// `genesis`: required, a string or null.
fn genesis_field<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

/// An optional field the specification gives as a string: absent is `None`;
/// present, it is a string, and an explicit null is refused, as every reader
/// refuses it.
fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    match Option::<String>::deserialize(d)? {
        Some(s) => Ok(Some(s)),
        None => Err(serde::de::Error::custom("an optional field given as null is not a string")),
    }
}

/// The typed view of a version 1 template.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    pub name: String,
    pub version: u64,
    pub summary: String,
    pub layout: String,
    pub internal_key: String,
    /// The name of the path in `paths` that the internal key spends by. Present
    /// exactly when `internal_key` is not [`NUMS_KEY`].
    #[serde(default, deserialize_with = "present_string", skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    pub program: Program,
    pub params: Vec<Param>,
    pub paths: Vec<SpendPath>,
}

/// A version 1 template's Simplicity program.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    /// Path of the source, relative to the descriptor file.
    pub source: String,
    /// SHA-256 of the source with its helper includes resolved (`seqc expand`), hex.
    pub source_sha256: String,
    pub compiler: Compiler,
    /// The commitment Merkle root, hex.
    pub cmr: String,
    /// The program's witness values and where each comes from.
    pub witness: Vec<WitnessValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Compiler {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WitnessValue {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    /// `param:<NAME>`, `slot:<NAME>` (version 2), `signature:sig_all_hash:<NAME>`,
    /// or `spender`.
    pub source: String,
}

/// A template parameter, or a version 2 storage slot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Param {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    /// What the value means: one of [`ROLES`].
    pub role: String,
    pub label: String,
}

/// A version 1 spending path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpendPath {
    pub name: String,
    pub who: String,
    pub effect: String,
}

/// The typed view of a version 2 template. Its tree is read by [`parse_node`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateV2 {
    pub name: String,
    pub version: u64,
    pub summary: String,
    pub internal_key: String,
    #[serde(default, deserialize_with = "present_string", skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    pub params: Vec<Param>,
    pub slots: Vec<Param>,
    pub budget: Budget,
    pub tree: Value,
    pub paths: Vec<Path2>,
}

/// The execution budget rule a template's Simplicity leaves are costed under.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub per_witness_byte: u64,
    pub offset: u64,
    pub max: u64,
}

impl Budget {
    /// The budget, in weight units, a witness stack of `stack_bytes` serialized
    /// bytes earns.
    #[must_use]
    pub fn earned(&self, stack_bytes: u64) -> u64 {
        stack_bytes
            .saturating_mul(self.per_witness_byte)
            .saturating_add(self.offset)
            .min(self.max)
    }
}

/// A version 2 spending path: by a leaf, or, for the key path, by the internal key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Path2 {
    pub name: String,
    pub who: String,
    pub effect: String,
    /// The Simplicity or tapscript leaf this path spends; absent for the key path.
    #[serde(default, deserialize_with = "present_string", skip_serializing_if = "Option::is_none")]
    pub leaf: Option<String>,
}

/// A version 2 Simplicity leaf.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimplicityLeaf {
    pub source: String,
    pub source_sha256: String,
    pub compiler: Compiler,
    pub cmr: String,
    pub witness: Vec<WitnessValue>,
    /// The static cost bound of the program with every branch kept, in weight
    /// units rounded up: no spend of the leaf costs more.
    pub max_cost_wu: u64,
}

/// One item of a tapscript leaf's script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptItem {
    /// Bytes copied as they are: opcodes, and pushes of constants.
    Bytes(Vec<u8>),
    /// A push of a parameter's bytes.
    Push(String),
    /// A push of a parameter's value as a minimal script number.
    Num(String),
}

/// A node of a version 2 tree.
#[derive(Debug, Clone)]
pub enum Node {
    Branch(Box<Node>, Box<Node>),
    Simplicity {
        name: String,
        program: SimplicityLeaf,
    },
    Tapscript {
        name: String,
        items: Vec<ScriptItem>,
    },
    Data {
        name: String,
        values: Vec<String>,
    },
}

impl Node {
    fn visit<'a>(&'a self, depth: usize, f: &mut dyn FnMut(&'a Node, usize)) {
        match self {
            Node::Branch(a, b) => {
                a.visit(depth.saturating_add(1), f);
                b.visit(depth.saturating_add(1), f);
            }
            leaf => f(leaf, depth),
        }
    }

    /// The leaves, depth-first, left before right, with their depths.
    #[must_use]
    pub fn leaves(&self) -> Vec<(&Node, usize)> {
        let mut out = Vec::new();
        self.visit(0, &mut |n, d| out.push((n, d)));
        out
    }

    /// The leaf's name; `None` for a branch.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match self {
            Node::Branch(..) => None,
            Node::Simplicity { name, .. }
            | Node::Tapscript { name, .. }
            | Node::Data { name, .. } => Some(name),
        }
    }

    /// The number of branches.
    #[must_use]
    pub fn branches(&self) -> usize {
        match self {
            Node::Branch(a, b) => a.branches().saturating_add(b.branches()).saturating_add(1),
            _ => 0,
        }
    }
}

/// The largest integer a descriptor or vector file may hold, plus one. Every
/// number in these files is a non-negative integer below 2^53, the range in
/// which every JSON reader, JavaScript's included, reads the same value.
pub const INTEGER_LIMIT: u64 = 1 << 53;

/// Refuses any number that is not a non-negative integer below 2^53.
///
/// # Errors
/// Names the first such number and where it is.
pub fn check_integers(value: &Value, at: &str) -> Result<(), String> {
    crate::budget::utility(|| {
        // A walk without recursion; the path is written only for the refusal.
        let mut stack: Vec<(&Value, Option<usize>, usize)> = vec![(value, None, 0)];
        let mut trail: Vec<PathPart> = Vec::new();
        while let Some((v, part, depth)) = stack.pop() {
            crate::budget::charge(1)?;
            trail.truncate(depth);
            if let Some(p) = part {
                trail.push(PathPart(p));
            }
            match v {
                Value::Number(n) => match n.as_u64() {
                    Some(x) if x < INTEGER_LIMIT => {}
                    _ => {
                        let path = path_text(value, at, &trail);
                        return Err(format!(
                            "{path}: {n} is not an integer in [0, 2^53); descriptors hold no other number"
                        ));
                    }
                },
                Value::Array(items) => {
                    for (i, x) in items.iter().enumerate().rev() {
                        stack.push((x, Some(i), trail.len()));
                    }
                }
                Value::Object(map) => {
                    for (i, x) in map.values().enumerate().collect::<Vec<_>>().into_iter().rev() {
                        stack.push((x, Some(i), trail.len()));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })
}

/// One step of a path into a JSON value: the index of an array element or of
/// an object's entry.
#[derive(Clone, Copy)]
struct PathPart(usize);

/// A path's text, written only for a refusal: `at`, then `[i]` or `.key` per
/// step, charged by its steps.
fn path_text(root: &Value, at: &str, trail: &[PathPart]) -> String {
    let _ = crate::budget::charge_len(trail.len());
    let mut s = at.to_string();
    let mut cur = root;
    for PathPart(i) in trail {
        match cur {
            Value::Array(items) => {
                s.push_str(&format!("[{i}]"));
                match items.get(*i) {
                    Some(x) => cur = x,
                    None => break,
                }
            }
            Value::Object(map) => match map.iter().nth(*i) {
                Some((k, x)) => {
                    s.push('.');
                    s.push_str(k);
                    cur = x;
                }
                None => break,
            },
            _ => break,
        }
    }
    s
}

/// The most bytes a descriptor file may hold, of any version.
pub const MAX_FILE_BYTES_ANY: usize = 512 * 1024;

/// The most levels of arrays and objects a descriptor or vector file nests.
pub const MAX_JSON_DEPTH: usize = 300;

/// At most eight names, each cut to 32 characters, and how many more, for a
/// message.
#[must_use]
pub fn names_brief<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    let mut all = names.into_iter();
    let shown: Vec<String> = all.by_ref().take(8).map(|n| brief(n, 32)).collect();
    let more = all.count();
    if more == 0 {
        format!("{shown:?}")
    } else {
        format!("{shown:?} and {more} more")
    }
}

/// The most characters of a refusal any reader entry returns, including the
/// ` ... ` where it is cut ([`cut_refusal`]), so no refusal quotes a file or
/// request whole.
pub const MAX_REFUSAL_CHARS: usize = 512;

/// A refusal of at most [`MAX_REFUSAL_CHARS`] characters: a longer one keeps
/// its start and end (254 and 253 characters), joined by ` ... `, so that both
/// where the fault is (a refusal starts with the place) and why (it ends with
/// the rule) stay within the limit.
#[must_use]
pub fn cut_refusal(s: &str) -> String {
    const SEP: &str = " ... ";
    const KEEP: usize = MAX_REFUSAL_CHARS - SEP.len();
    const TAIL_LEN: usize = KEEP / 2;
    const HEAD_LEN: usize = KEEP - TAIL_LEN;
    let n = s.chars().count();
    if n <= MAX_REFUSAL_CHARS {
        return s.to_string();
    }
    let head: String = s.chars().take(HEAD_LEN).collect();
    let tail: String = s.chars().skip(n.saturating_sub(TAIL_LEN)).collect();
    format!("{head}{SEP}{tail}")
}

/// At most `n` characters of `s`, for a message.
#[must_use]
pub fn brief(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        Some((at, _)) => format!("{}...", s.get(..at).unwrap_or("")),
        None => s.to_string(),
    }
}

/// Reads a descriptor file's bytes under the lexical rule (`docs/descriptor.md`,
/// The file's text): at most [`MAX_FILE_BYTES_ANY`] bytes, then [`parse_json_bytes`].
///
/// # Errors
/// The first rule the bytes break.
pub fn parse_descriptor_json(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_FILE_BYTES_ANY {
        return Err(format!(
            "the file is {} bytes, more than the limit of {MAX_FILE_BYTES_ANY}",
            bytes.len()
        ));
    }
    parse_json_bytes(bytes)
}

/// Reads JSON text under the lexical rule; see [`parse_json_bytes`].
///
/// # Errors
/// The first rule the text breaks.
pub fn parse_json(text: &str) -> Result<Value, String> {
    parse_json_bytes(text.as_bytes())
}

/// An open container of the JSON being read.
enum Open {
    Array(Vec<Value>),
    /// An object, its fields so far, and the name of the field being read.
    Object(Map<String, Value>, String),
}

/// Reads JSON bytes under the lexical rule, checked on the bytes themselves
/// and read here, with no other JSON library and no recursion: UTF-8 with no
/// byte order mark; numbers of digits only, no leading zero, below 2^53;
/// string escapes valid, a surrogate escape only as a pair; no raw control
/// character in a string; spaces, tabs, line feeds and carriage returns only
/// between tokens; an object names a field once; at most [`MAX_JSON_DEPTH`]
/// levels of arrays and objects; nothing after the value. Charged by its bytes.
///
/// # Errors
/// The first rule the bytes break.
pub fn parse_json_bytes(data: &[u8]) -> Result<Value, String> {
    crate::budget::reading(|| {
        crate::budget::measure(|m| m.text = m.text.saturating_add(data.len() as u64));
        json_bytes(data)
    })
}

/// A request to the reader ([`crate::api`]) read as JSON under the same
/// rule, its bytes measured as a request's, not as a descriptor's text.
///
/// # Errors
/// The first rule the bytes break.
pub(crate) fn parse_request_json(data: &[u8]) -> Result<Value, String> {
    // Measured by the caller, `api::call`, as the reading begins.
    json_bytes(data)
}

fn json_bytes(data: &[u8]) -> Result<Value, String> {
    crate::budget::charge_len(data.len())?;
    if std::str::from_utf8(data).is_err() {
        return Err("the file is not UTF-8".into());
    }
    if data.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err("the file starts with a byte order mark".into());
    }
    let mut r = JsonReader { data, i: 0 };
    let mut stack: Vec<Open> = Vec::new();
    r.ws();
    loop {
        // A value at i, or the start of a container.
        let value = match r.peek() {
            Some(c @ (b'{' | b'[')) => {
                if stack.len() >= MAX_JSON_DEPTH {
                    return Err(format!("the JSON nests deeper than {MAX_JSON_DEPTH} levels"));
                }
                r.i = r.i.saturating_add(1);
                r.ws();
                if c == b'{' {
                    if r.peek() == Some(b'}') {
                        r.i = r.i.saturating_add(1);
                        Value::Object(Map::new())
                    } else {
                        let map = Map::new();
                        let name = r.field(&map)?;
                        stack.push(Open::Object(map, name));
                        continue;
                    }
                } else if r.peek() == Some(b']') {
                    r.i = r.i.saturating_add(1);
                    Value::Array(Vec::new())
                } else {
                    stack.push(Open::Array(Vec::new()));
                    continue;
                }
            }
            Some(b'"') => Value::String(r.string()?),
            Some(b'0'..=b'9' | b'+' | b'-' | b'.') => r.number()?,
            _ if r.rest().starts_with(b"true") => {
                r.i = r.i.saturating_add(4);
                Value::Bool(true)
            }
            _ if r.rest().starts_with(b"false") => {
                r.i = r.i.saturating_add(5);
                Value::Bool(false)
            }
            _ if r.rest().starts_with(b"null") => {
                r.i = r.i.saturating_add(4);
                Value::Null
            }
            _ => return Err(r.malformed()),
        };
        // After a value: put it in its container, close containers, or go on.
        let mut value = Some(value);
        while let Some(v) = value.take() {
            match stack.last_mut() {
                None => {
                    r.ws();
                    if r.i != data.len() {
                        return Err("the JSON has text after its value".into());
                    }
                    return Ok(v);
                }
                Some(Open::Array(items)) => items.push(v),
                Some(Open::Object(map, name)) => {
                    map.insert(std::mem::take(name), v);
                }
            }
            r.ws();
            match (r.peek(), stack.last_mut()) {
                (Some(b','), Some(Open::Array(_))) => {
                    r.i = r.i.saturating_add(1);
                    r.ws();
                }
                (Some(b','), Some(Open::Object(map, name))) => {
                    r.i = r.i.saturating_add(1);
                    r.ws();
                    *name = r.field(map)?;
                }
                (Some(b']'), Some(Open::Array(_))) | (Some(b'}'), Some(Open::Object(..))) => {
                    r.i = r.i.saturating_add(1);
                    value = match stack.pop() {
                        Some(Open::Array(items)) => Some(Value::Array(items)),
                        Some(Open::Object(map, _)) => Some(Value::Object(map)),
                        None => None,
                    };
                }
                _ => return Err(r.malformed()),
            }
        }
    }
}

struct JsonReader<'a> {
    data: &'a [u8],
    i: usize,
}

impl JsonReader<'_> {
    fn peek(&self) -> Option<u8> {
        self.data.get(self.i).copied()
    }

    fn rest(&self) -> &[u8] {
        self.data.get(self.i..).unwrap_or(&[])
    }

    fn malformed(&self) -> String {
        format!("the JSON is malformed at byte {}", self.i)
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i = self.i.saturating_add(1);
        }
    }

    /// A field's name and the colon after it, refusing a name the object has.
    fn field(&mut self, map: &Map<String, Value>) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(self.malformed());
        }
        let name = self.string()?;
        if map.contains_key(&name) {
            return Err(format!("field {} appears twice", brief(&name, 64)));
        }
        self.ws();
        if self.peek() != Some(b':') {
            return Err(self.malformed());
        }
        self.i = self.i.saturating_add(1);
        self.ws();
        Ok(name)
    }

    fn hex4(&self, at: usize) -> Result<u32, String> {
        let invalid = || "a string holds an invalid escape".to_string();
        let digits = self.data.get(at..at.saturating_add(4)).ok_or_else(invalid)?;
        let mut v = 0u32;
        for c in digits {
            let d = char::from(*c).to_digit(16).ok_or_else(invalid)?;
            v = v.wrapping_mul(16).wrapping_add(d);
        }
        Ok(v)
    }

    /// The string at i, decoded; i after its closing quote.
    fn string(&mut self) -> Result<String, String> {
        let unpaired = || "a string holds an unpaired surrogate escape".to_string();
        let mut out = String::new();
        self.i = self.i.saturating_add(1);
        loop {
            let Some(c) = self.peek() else { return Err(self.malformed()) };
            match c {
                b'"' => {
                    self.i = self.i.saturating_add(1);
                    return Ok(out);
                }
                0..=0x1f => return Err("a string holds a raw control character".into()),
                b'\\' => {
                    let e = self.data.get(self.i.saturating_add(1)).copied();
                    let simple = match e {
                        Some(b'"') => Some('"'),
                        Some(b'\\') => Some('\\'),
                        Some(b'/') => Some('/'),
                        Some(b'b') => Some('\u{8}'),
                        Some(b'f') => Some('\u{c}'),
                        Some(b'n') => Some('\n'),
                        Some(b'r') => Some('\r'),
                        Some(b't') => Some('\t'),
                        Some(b'u') => None,
                        _ => return Err("a string holds an invalid escape".into()),
                    };
                    if let Some(ch) = simple {
                        out.push(ch);
                        self.i = self.i.saturating_add(2);
                        continue;
                    }
                    let u = self.hex4(self.i.saturating_add(2))?;
                    let code = match u {
                        0xdc00..=0xdfff => return Err(unpaired()),
                        0xd800..=0xdbff => {
                            let at = self.i.saturating_add(6);
                            if self.data.get(at..at.saturating_add(2)) != Some(b"\\u".as_slice()) {
                                return Err(unpaired());
                            }
                            let w = self.hex4(at.saturating_add(2))?;
                            if !(0xdc00..=0xdfff).contains(&w) {
                                return Err(unpaired());
                            }
                            self.i = self.i.saturating_add(12);
                            0x10000u32
                                .saturating_add(u.saturating_sub(0xd800).wrapping_shl(10))
                                .saturating_add(w.saturating_sub(0xdc00))
                        }
                        _ => {
                            self.i = self.i.saturating_add(6);
                            u
                        }
                    };
                    out.push(char::from_u32(code).ok_or_else(unpaired)?);
                }
                _ => {
                    // One character of the (valid) UTF-8, copied whole.
                    let len = match c {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    let end = self.i.saturating_add(len);
                    let ch = self
                        .data
                        .get(self.i..end)
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .ok_or("the file is not UTF-8")?;
                    out.push_str(ch);
                    self.i = end;
                }
            }
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E')) {
            self.i = self.i.saturating_add(1);
        }
        let token = self
            .data
            .get(start..self.i)
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("");
        let digits = !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit());
        let value = (digits && token.len() <= 16 && !(token.len() > 1 && token.starts_with('0')))
            .then(|| token.parse::<u64>().ok())
            .flatten()
            .filter(|v| *v < 1 << 53);
        match value {
            Some(v) => Ok(Value::Number(v.into())),
            None => Err(format!("{} is not an integer in [0, 2^53)", brief(token, 32))),
        }
    }
}

/// Reads a descriptor or vector file from disk: the one way such a file
/// enters the reader. At most [`MAX_FILE_BYTES_ANY`] bytes and one more are
/// read, and a file past the limit is refused before anything parses it.
///
/// # Errors
/// When the file cannot be read, or holds more than the limit.
pub fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    read_capped(path, MAX_FILE_BYTES_ANY)
}

/// The most bytes a Simplicity source file (`.simf`), a leaf's or a helper's,
/// may hold: three times the largest the repository carries (21,097 bytes).
pub const MAX_SOURCE_BYTES: usize = 64 * 1024;

/// Reads a Simplicity source file, a leaf's or a helper's: the one way such a
/// file enters. At most [`MAX_SOURCE_BYTES`] bytes and one more are read, and
/// a file past the limit, or not UTF-8, is refused before anything parses it.
///
/// # Errors
/// When the file cannot be read, holds more than the limit, or is not UTF-8.
pub fn read_source(path: &Path) -> Result<String, String> {
    String::from_utf8(read_capped(path, MAX_SOURCE_BYTES)?)
        .map_err(|_| format!("{}: the file is not UTF-8", path.display()))
}

/// At most `limit` bytes of a file and one more, refused when it holds more.
fn read_capped(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take((limit as u64).saturating_add(1)).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("{}: the file holds more than the limit of {limit} bytes", path.display()));
    }
    Ok(bytes)
}

/// [`read_file`], as text.
///
/// # Errors
/// [`read_file`]'s, or when the file is not UTF-8.
pub fn read_file_text(path: &Path) -> Result<String, String> {
    String::from_utf8(read_file(path)?).map_err(|_| format!("{}: the file is not UTF-8", path.display()))
}

/// A descriptor file read from disk ([`read_file`]) under the lexical rule.
fn read_descriptor_file(path: &Path) -> Result<Value, String> {
    let bytes = read_file(path)?;
    let value = parse_descriptor_json(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    check_integers(&value, &path.display().to_string())?;
    Ok(value)
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = read_file_text(path)?;
    let value = parse_json(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    check_integers(&value, &path.display().to_string())?;
    Ok(value)
}

/// The roles a parameter or slot may take. `sequence` is a BIP68 relative
/// lock as its `nSequence` value: bit 22 set counts units of 512 seconds,
/// clear counts blocks.
pub const ROLES: &[&str] = &[
    "pubkey",
    "asset",
    "amount",
    "script_hash",
    "height",
    "time",
    "hash",
    "feed",
    "number",
    "sequence",
];

/// The byte width of a parameter type, or `None` for a type a descriptor does not allow.
#[must_use]
pub fn type_width(ty: &str) -> Option<usize> {
    match ty {
        "u8" => Some(1),
        "u16" => Some(2),
        "u32" => Some(4),
        "u64" => Some(8),
        "u128" => Some(16),
        "u256" | "Pubkey" => Some(32),
        _ => None,
    }
}

/// The canonical JSON of a value: object keys sorted bytewise, no whitespace.
/// Descriptors are printable ASCII, so this matches every mirror's encoder.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    // serde_json's map is ordered by key unless `preserve_order` is enabled,
    // which this crate does not enable.
    value.to_string()
}

/// SHA-256 of the template's canonical JSON, hex.
#[must_use]
pub fn template_hash(template: &Value) -> String {
    hex(sha256::Hash::hash(canonical_json(template).as_bytes()).as_ref())
}

/// The plain-tag `TapData` hash of a hidden data leaf: what `jet::tapdata_init`
/// starts and the program finishes.
#[must_use]
pub fn tapdata_hash(data: &[u8]) -> sha256::Hash {
    let tag = sha256::Hash::hash(b"TapData");
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_ref());
    engine.input(tag.as_ref());
    engine.input(data);
    sha256::Hash::from_engine(engine)
}

/// A minimal push of `v` as a script number: `OP_0`, `OP_1` to `OP_16`, or
/// the shortest little-endian form with a clear sign bit.
#[must_use]
pub fn script_num(v: u64) -> Vec<u8> {
    match v {
        0 => vec![0x00],
        1..=16 => vec![0x50u8.saturating_add(u8::try_from(v).unwrap_or(0))],
        _ => {
            let mut bytes = v.to_le_bytes().to_vec();
            while bytes.last() == Some(&0) {
                bytes.pop();
            }
            if bytes.last().is_some_and(|b| b & 0x80 != 0) {
                bytes.push(0);
            }
            let mut out = vec![u8::try_from(bytes.len()).unwrap_or(9)];
            out.extend(bytes);
            out
        }
    }
}

/// Everything a version 1 instance's output is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    pub param_bytes: Vec<u8>,
    pub data_leaf: String,
    pub program_leaf: String,
    pub merkle_root: String,
    pub tweak: String,
    pub output_key: String,
    pub output_key_parity: u8,
    pub script_pubkey: String,
}

/// A model's parameters and slots by name.
type Index<'a> = BTreeMap<&'a str, &'a Param>;

/// Each given value of a parameter or slot, decoded and checked once.
type Decoded = BTreeMap<String, Vec<u8>>;

/// What a descriptor of either version says about its output: the version 2
/// model, into which a version 1 template is read as `branch(program, params)`.
#[derive(Debug, Clone)]
pub struct Model {
    pub internal_key: String,
    pub key_path: Option<String>,
    pub params: Vec<Param>,
    pub slots: Vec<Param>,
    pub budget: Budget,
    pub tree: Node,
    pub paths: Vec<Path2>,
}

/// One leaf of a derived output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LeafVector {
    /// The leaf hash: a tapleaf hash, or a data leaf's `TapData` hash.
    pub hash: String,
    /// For a Simplicity or tapscript leaf: the control block that reveals it.
    #[serde(default, deserialize_with = "present_string", skip_serializing_if = "Option::is_none")]
    pub control_block: Option<String>,
    /// For a tapscript leaf: the script, its parameters in place.
    #[serde(default, deserialize_with = "present_string", skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// For a data leaf: the bytes it commits to.
    #[serde(default, deserialize_with = "present_string", skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// Everything an instance's output is made of, for a tree of any shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeDerived {
    pub leaves: BTreeMap<String, LeafVector>,
    pub merkle_root: String,
    pub tweak: String,
    pub output_key: String,
    pub output_key_parity: u8,
    pub script_pubkey: String,
}

/// The bits of a BIP68 sequence a `sequence` value may set: the type flag
/// and the 16-bit lock. The disable flag, bit 31, would turn the lock off.
pub const SEQUENCE_BITS: u32 = (1 << 22) | 0xffff;

/// Refuses a value its role rules out: a `pubkey` that is no x-only point,
/// which no signature can ever satisfy, and a `sequence` with a bit outside
/// [`SEQUENCE_BITS`], whose disable flag would make a relative lock pass at once.
///
/// # Errors
/// Says which.
pub fn check_role_value(role: &str, bytes: &[u8]) -> Result<(), String> {
    match role {
        "pubkey" => XOnlyPublicKey::from_slice(bytes)
            .map(|_| ())
            .map_err(|_| "not a point".to_string()),
        "sequence" => {
            let v = u32::from_be_bytes(bytes.try_into().map_err(|_| "a sequence is 4 bytes")?);
            if v & !SEQUENCE_BITS != 0 {
                return Err(format!(
                    "sequence {v:#010x} sets a bit outside the type flag and the 16-bit lock"
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// A program's source is a file in the descriptor's own directory, so that a
/// verifier reading it never leaves that directory: letters, digits, `_` and
/// `-`, then `.simf`.
#[must_use]
pub fn source_name_ok(s: &str) -> bool {
    s.strip_suffix(".simf").is_some_and(|stem| {
        !stem.is_empty()
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn printable(s: &str) -> bool {
    s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Refuses a value holding a string or field name that is not printable ASCII.
///
/// # Errors
/// Names where.
pub fn printable_value(v: &Value, at: &str) -> Result<(), String> {
    crate::budget::utility(|| {
        // A walk without recursion, charged per value and per byte of text; the
        // path is written only for the refusal.
        let mut stack: Vec<(&Value, Option<usize>, usize)> = vec![(v, None, 0)];
        let mut trail: Vec<PathPart> = Vec::new();
        while let Some((x, part, depth)) = stack.pop() {
            crate::budget::charge(1)?;
            trail.truncate(depth);
            if let Some(p) = part {
                trail.push(PathPart(p));
            }
            match x {
                Value::String(s) => {
                    crate::budget::charge_len(s.len())?;
                    if !printable(s) {
                        let path = path_text(v, at, &trail);
                        return Err(format!("{path}: a template is printable ASCII"));
                    }
                }
                Value::Array(items) => {
                    for (i, y) in items.iter().enumerate().rev() {
                        stack.push((y, Some(i), trail.len()));
                    }
                }
                Value::Object(map) => {
                    for (k, _) in map {
                        crate::budget::charge_len(k.len())?;
                        if !printable(k) {
                            let path = path_text(v, at, &trail);
                            return Err(format!("{path}: a template is printable ASCII"));
                        }
                    }
                    for (i, y) in map.values().enumerate().collect::<Vec<_>>().into_iter().rev() {
                        stack.push((y, Some(i), trail.len()));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })
}

fn bad_name(s: &str) -> bool {
    s.is_empty() || !printable(s)
}

impl Model {
    /// Every parameter and slot by name, built once per call that looks them
    /// up, and charged by their number.
    fn field_map(&self) -> Result<BTreeMap<&str, (&Param, bool)>, String> {
        crate::budget::charge_len(self.params.len().saturating_add(self.slots.len()))?;
        Ok(self
            .params
            .iter()
            .map(|p| (p.name.as_str(), (p, false)))
            .chain(self.slots.iter().map(|p| (p.name.as_str(), (p, true))))
            .collect())
    }

    /// Checks everything a reader checks without a compiler.
    ///
    /// # Errors
    /// The first rule the model breaks.
    #[allow(clippy::too_many_lines)]
    pub fn check(&self) -> Result<(), String> {
        crate::budget::utility(|| {
            let fields = self.field_map()?;
            let key = unhex_exact(&self.internal_key, 32).map_err(|e| format!("internal_key: {e}"))?;
            XOnlyPublicKey::from_slice(&key).map_err(|_| "internal_key: not a point".to_string())?;
            let nums = self.internal_key == NUMS_KEY;
            match (&self.key_path, nums) {
                (None, true) => {}
                (Some(_), true) => return Err(
                    "key_path is declared, but the internal key is the NUMS key, which has no key path"
                        .into(),
                ),
                (None, false) => {
                    return Err(format!(
                        "internal_key {} is not the NUMS key, so the output has a key path, and the \
                         template does not declare it (key_path, and a path of that name in paths)",
                        self.internal_key
                    ))
                }
                (Some(name), false) => {
                    crate::budget::charge_len(self.paths.len())?;
                    if !self.paths.iter().any(|p| &p.name == name) {
                        return Err(format!(
                            "key_path {name} is not one of the template's paths"
                        ));
                    }
                }
            }

            let mut names = BTreeSet::new();
            for (p, kind) in self
                .params
                .iter()
                .map(|p| (p, "parameter"))
                .chain(self.slots.iter().map(|p| (p, "slot")))
            {
                crate::budget::charge_len(p.name.len().saturating_add(1))?;
                if bad_name(&p.name) {
                    return Err(format!(
                        "{kind} name {:?} is empty or not printable",
                        p.name
                    ));
                }
                if !names.insert(p.name.as_str()) {
                    return Err(format!("{kind} {} is named twice", p.name));
                }
                if type_width(&p.ty).is_none() {
                    return Err(format!("{kind} {}: type {} is not allowed", p.name, p.ty));
                }
                if !ROLES.contains(&p.role.as_str()) {
                    return Err(format!("{kind} {}: role {} is not allowed", p.name, p.role));
                }
                if p.role == "pubkey" && p.ty != "Pubkey" {
                    return Err(format!("{kind} {}: a pubkey is of type Pubkey", p.name));
                }
                if p.role == "sequence" && p.ty != "u32" {
                    return Err(format!("{kind} {}: a sequence is of type u32", p.name));
                }
            }

            let mut leaf_names = BTreeSet::new();
            let mut used = BTreeSet::new();
            let mut spendable = BTreeSet::new();
            for (leaf, depth) in self.tree.leaves() {
                crate::budget::charge(1)?;
                let name = leaf.name().unwrap_or("");
                if depth > MAX_TREE_DEPTH {
                    return Err(format!(
                        "leaf {name} is at depth {depth}, deeper than {MAX_TREE_DEPTH}"
                    ));
                }
                if bad_name(name) {
                    return Err(format!("leaf name {name:?} is empty or not printable"));
                }
                if !leaf_names.insert(name) {
                    return Err(format!("leaf {name} is named twice"));
                }
                match leaf {
                    Node::Data { values, .. } => {
                        if values.is_empty() {
                            return Err(format!("data leaf {name} commits to nothing"));
                        }
                        for v in values {
                            crate::budget::charge(1)?;
                            if !fields.contains_key(v.as_str()) {
                                return Err(format!("data leaf {name}: {v} is no parameter or slot"));
                            }
                            used.insert(v.as_str());
                        }
                    }
                    Node::Tapscript { items, .. } => {
                        spendable.insert(name);
                        if items.is_empty() {
                            return Err(format!("tapscript leaf {name} is empty"));
                        }
                        for item in items {
                            crate::budget::charge(1)?;
                            let (ScriptItem::Push(p) | ScriptItem::Num(p)) = item else {
                                continue;
                            };
                            let Some((param, is_slot)) = fields.get(p.as_str()).copied() else {
                                return Err(format!("tapscript leaf {name}: {p} is no parameter"));
                            };
                            if is_slot {
                                return Err(format!(
                                    "tapscript leaf {name}: {p} is a slot; a script holds parameters only"
                                ));
                            }
                            let width = type_width(&param.ty)
                                .ok_or_else(|| format!("tapscript leaf {name}: {p}: type {} is not allowed", param.ty))?;
                            if matches!(item, ScriptItem::Push(_)) && width < 2 {
                                return Err(format!(
                                    "tapscript leaf {name}: push {p} is one byte; use num"
                                ));
                            }
                            if matches!(item, ScriptItem::Num(_)) && width > 8 {
                                return Err(format!(
                                    "tapscript leaf {name}: num {p} is wider than 8 bytes"
                                ));
                            }
                            used.insert(p.as_str());
                        }
                    }
                    Node::Simplicity { program, .. } => {
                        spendable.insert(name);
                        let mut witness_names = BTreeSet::new();
                        for w in &program.witness {
                            crate::budget::charge(1)?;
                            if bad_name(&w.name) || !witness_names.insert(w.name.as_str()) {
                                return Err(format!(
                                    "leaf {name}: witness {:?} is empty, not printable or named twice",
                                    w.name
                                ));
                            }
                            Self::check_witness_source(&fields, name, w)?;
                        }
                        if !source_name_ok(&program.source) {
                            return Err(format!(
                                "leaf {name}: source {:?} is not a file name of the form <name>.simf beside the descriptor",
                                program.source
                            ));
                        }
                        unhex_exact(&program.cmr, 32).map_err(|e| format!("leaf {name}: cmr: {e}"))?;
                        unhex_exact(&program.source_sha256, 32)
                            .map_err(|e| format!("leaf {name}: source_sha256: {e}"))?;
                    }
                    Node::Branch(..) => return Err("a branch is not a leaf".into()),
                }
            }
            for p in self.params.iter().chain(&self.slots) {
                crate::budget::charge(1)?;
                if !used.contains(p.name.as_str()) {
                    return Err(format!(
                        "{} is in no leaf, so it does not change the output",
                        p.name
                    ));
                }
            }

            if self.paths.is_empty() {
                return Err("the template has no path".into());
            }
            let mut path_names = BTreeSet::new();
            let mut covered = BTreeSet::new();
            for p in &self.paths {
                crate::budget::charge(1)?;
                if bad_name(&p.name) || !path_names.insert(p.name.as_str()) {
                    return Err(format!(
                        "path name {:?} is empty, not printable or used twice",
                        p.name
                    ));
                }
                let is_key = self.key_path.as_deref() == Some(p.name.as_str());
                match (&p.leaf, is_key) {
                    (Some(_), true) => {
                        return Err(format!("path {}: the key path spends no leaf", p.name))
                    }
                    (None, false) => return Err(format!("path {} names no leaf", p.name)),
                    (Some(l), false) => {
                        if !spendable.contains(l.as_str()) {
                            return Err(format!(
                                "path {}: {l} is not a Simplicity or tapscript leaf",
                                p.name
                            ));
                        }
                        covered.insert(l.as_str());
                    }
                    (None, true) => {}
                }
            }
            if let Some(l) = spendable.iter().find(|l| !covered.contains(*l)) {
                return Err(format!("leaf {l} is spendable and no path describes it"));
            }
            Ok(())
        })
    }


    /// A Simplicity leaf's witness, checked against its source: the parameter
    /// or slot it names looked up in `fields`, the template's parameters and
    /// slots by name (`true` for a slot), built once for all leaves.
    fn check_witness_source(fields: &BTreeMap<&str, (&Param, bool)>, leaf: &str, w: &WitnessValue) -> Result<(), String> {
        let param = |n: &str| fields.get(n).filter(|(_, slot)| !*slot).map(|(p, _)| *p);
        let slot = |n: &str| fields.get(n).filter(|(_, slot)| *slot).map(|(p, _)| *p);
        let bad = |why: &str| Err(format!("leaf {leaf}: witness {}: {why}", w.name));
        if w.source == "spender" {
            return Ok(());
        }
        if let Some(name) = w.source.strip_prefix("param:") {
            return match param(name) {
                Some(p) if p.ty == w.ty => Ok(()),
                Some(p) => bad(&format!("type {} is not the parameter's {}", w.ty, p.ty)),
                None => bad(&format!("{name} is no parameter")),
            };
        }
        if let Some(name) = w.source.strip_prefix("slot:") {
            return match slot(name) {
                Some(p) if p.ty == w.ty => Ok(()),
                Some(p) => bad(&format!("type {} is not the slot's {}", w.ty, p.ty)),
                None => bad(&format!("{name} is no slot")),
            };
        }
        if let Some(name) = w.source.strip_prefix("signature:sig_all_hash:") {
            return match param(name) {
                Some(p) if p.ty == "Pubkey" && w.ty == "Signature" => Ok(()),
                Some(_) => bad("a signature is of type Signature, by a Pubkey parameter"),
                None => bad(&format!("{name} is no parameter")),
            };
        }
        bad(&format!(
            "source {} is not one the specification lists",
            w.source
        ))
    }

    /// Each parameter and slot by name, built once for a derivation so that
    /// every value's lookup is one step.
    fn index(&self) -> Result<Index<'_>, String> {
        crate::budget::charge_len(self.params.len().saturating_add(self.slots.len()))?;
        let mut index = BTreeMap::new();
        for p in &self.params {
            index.entry(p.name.as_str()).or_insert(p);
        }
        for p in &self.slots {
            index.entry(p.name.as_str()).or_insert(p);
        }
        Ok(index)
    }

    /// Each given value of a parameter or slot, decoded once and checked
    /// against its width and role: a reference to it is then a lookup.
    fn decode(&self, index: &Index<'_>, values: &BTreeMap<String, String>) -> Result<Decoded, String> {
        let mut out = BTreeMap::new();
        for (name, value) in values {
            crate::budget::charge(1)?;
            let Some(p) = index.get(name.as_str()).copied() else { continue };
            let width = type_width(&p.ty).ok_or_else(|| format!("type {}", brief(&p.ty, 32)))?;
            let bytes = unhex_exact(value, width).map_err(|e| format!("{}: {e}", brief(name, 64)))?;
            check_role_value(&p.role, &bytes).map_err(|e| format!("{}: {e}", brief(name, 64)))?;
            out.insert(name.clone(), bytes);
        }
        Ok(out)
    }

    fn bytes_of(&self, index: &Index<'_>, decoded: &Decoded, name: &str) -> Result<Vec<u8>, String> {
        crate::budget::charge(1)?;
        match decoded.get(name) {
            Some(b) => {
                crate::budget::charge_len(b.len())?;
                Ok(b.clone())
            }
            None if index.contains_key(name) => Err(format!("{} is missing", brief(name, 64))),
            None => Err(format!("{} is unknown", brief(name, 64))),
        }
    }

    /// The script of a tapscript leaf with its parameters in place.
    ///
    /// # Errors
    /// When a parameter is missing or not of its width.
    pub fn script(
        &self,
        items: &[ScriptItem],
        values: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, String> {
        crate::budget::utility(|| {
            let index = self.index()?;
            let decoded = self.decode(&index, values)?;
            self.script_in(&index, &decoded, items)
        })
    }

    fn script_in(&self, index: &Index<'_>, decoded: &Decoded, items: &[ScriptItem]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for item in items {
            crate::budget::charge(1)?;
            match item {
                ScriptItem::Bytes(b) => {
                    crate::budget::charge_len(b.len())?;
                    out.extend_from_slice(b);
                }
                ScriptItem::Push(p) => {
                    let b = self.bytes_of(index, decoded, p)?;
                    out.push(u8::try_from(b.len()).map_err(|e| e.to_string())?);
                    out.extend(b);
                }
                ScriptItem::Num(p) => {
                    let b = self.bytes_of(index, decoded, p)?;
                    let v = b.iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x));
                    out.extend(script_num(v));
                }
            }
        }
        Ok(out)
    }

    /// The bytes a data leaf commits to.
    ///
    /// # Errors
    /// When a value is missing or not of its width.
    pub fn data(
        &self,
        names: &[String],
        values: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, String> {
        crate::budget::utility(|| {
            let index = self.index()?;
            let decoded = self.decode(&index, values)?;
            self.data_in(&index, &decoded, names)
        })
    }

    fn data_in(&self, index: &Index<'_>, decoded: &Decoded, names: &[String]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for n in names {
            out.extend(self.bytes_of(index, decoded, n)?);
        }
        Ok(out)
    }

    /// The output of an instance: `params` and `slots` give each value by name,
    /// lowercase hex of exactly its type's width. Computed with `elements`'
    /// taproot builder.
    ///
    /// # Errors
    /// When a value is missing, extra or of the wrong width, a key is invalid,
    /// or two spendable leaves have one script.
    pub fn derive(
        &self,
        params: &BTreeMap<String, String>,
        slots: &BTreeMap<String, String>,
    ) -> Result<TreeDerived, String> {
        crate::budget::reading(|| {
            let _term = crate::budget::term(crate::budget::Term::Leaves);
            // The values given are compared with the template's names before any
            // is read, and measured by their bytes.
            if params.len() != self.params.len() {
                return Err(format!("parameters given: {}, the template has {}", params.len(), self.params.len()));
            }
            if slots.len() != self.slots.len() {
                return Err(format!("slots given: {}, the template has {}", slots.len(), self.slots.len()));
            }
            let given: usize = params.iter().chain(slots.iter()).map(|(k, v)| k.len().saturating_add(v.len())).fold(0, usize::saturating_add);
            crate::budget::measure(|m| m.control_bytes = m.control_bytes.saturating_add(given as u64));
            crate::budget::charge_len(self.params.len().saturating_add(self.slots.len()).saturating_add(params.len()).saturating_add(slots.len()))?;
            let want: BTreeSet<&str> = self.params.iter().map(|p| p.name.as_str()).collect();
            let got: BTreeSet<&str> = params.keys().map(String::as_str).collect();
            if want != got {
                return Err(format!(
                    "parameters given {}, the template has {}",
                    names_brief(got.iter().copied()),
                    names_brief(want.iter().copied())
                ));
            }
            let want: BTreeSet<&str> = self.slots.iter().map(|p| p.name.as_str()).collect();
            let got: BTreeSet<&str> = slots.keys().map(String::as_str).collect();
            if want != got {
                return Err(format!(
                    "slots given {}, the template has {}",
                    names_brief(got.iter().copied()),
                    names_brief(want.iter().copied())
                ));
            }
            // The values are copied once: charged by their bytes.
            crate::budget::charge_len(given)?;
            let mut values = params.clone();
            values.extend(slots.iter().map(|(k, v)| (k.clone(), v.clone())));
            let index = self.index()?;
            let decoded = self.decode(&index, &values)?;

            let internal = XOnlyPublicKey::from_slice(&unhex_exact(&self.internal_key, 32)?)
                .map_err(|e| format!("internal_key: {e}"))?;
            let mut builder = TaprootBuilder::new();
            let mut scripts: Vec<(String, Script, LeafVersion)> = Vec::new();
            let mut leaves = BTreeMap::new();
            for (leaf, depth) in self.tree.leaves() {
                // The builder merges a leaf up the tree: as many steps as its depth.
                crate::budget::charge_len(depth.saturating_add(1))?;
                crate::budget::measure(|m| m.leaves = m.leaves.saturating_add(1));
                match leaf {
                    Node::Data {
                        name,
                        values: names,
                    } => {
                        let bytes = self.data_in(&index, &decoded, names)?;
                        crate::budget::charge_len(bytes.len().saturating_mul(2))?;
                        crate::budget::measure(|m| m.control_bytes = m.control_bytes.saturating_add(bytes.len() as u64));
                        let h = tapdata_hash(&bytes);
                        builder = builder.add_hidden(depth, h).map_err(|e| e.to_string())?;
                        leaves.insert(
                            name.clone(),
                            LeafVector {
                                hash: hex(h.as_ref()),
                                control_block: None,
                                script: None,
                                data: Some(hex(&bytes)),
                            },
                        );
                    }
                    Node::Simplicity { name, program } => {
                        let version =
                            LeafVersion::from_u8(LEAF_VERSION_SIMPLICITY).map_err(|e| e.to_string())?;
                        let script = Script::from(unhex_exact(&program.cmr, 32)?);
                        builder = builder
                            .add_leaf_with_ver(depth, script.clone(), version)
                            .map_err(|e| e.to_string())?;
                        scripts.push((name.clone(), script, version));
                    }
                    Node::Tapscript { name, items } => {
                        let version =
                            LeafVersion::from_u8(LEAF_VERSION_TAPSCRIPT).map_err(|e| e.to_string())?;
                        let script = Script::from(self.script_in(&index, &decoded, items)?);
                        crate::budget::charge_len(script.len())?;
                        builder = builder
                            .add_leaf_with_ver(depth, script.clone(), version)
                            .map_err(|e| e.to_string())?;
                        scripts.push((name.clone(), script, version));
                    }
                    Node::Branch(..) => return Err("a branch is not a leaf".into()),
                }
            }
            // Two leaves of one script at one version: found with a map, once per leaf.
            let mut first: BTreeMap<(&[u8], u8), &str> = BTreeMap::new();
            for (a, sa, va) in &scripts {
                crate::budget::charge_len(sa.len().saturating_add(1))?;
                if let Some(b) = first.insert((sa.as_bytes(), va.as_u8()), a.as_str()) {
                    return Err(format!(
                        "leaves {b} and {a} are one script at one leaf version, so no control block \
                         tells them apart"
                    ));
                }
            }
            let secp = Secp256k1::verification_only();
            let info = builder
                .finalize(&secp, internal)
                .map_err(|e| format!("the tree is incomplete: {e}"))?;
            for (name, script, version) in scripts {
                let cb = info
                    .control_block(&(script.clone(), version))
                    .ok_or("a leaf is missing from its tree")?;
                // The leaf's path, as the library builds it, and its control
                // block and script written out.
                let cb_len = cb.serialize().len();
                crate::budget::charge_len(script.len().saturating_add(cb_len.saturating_mul(2)))?;
                crate::budget::measure(|m| {
                    m.control_bytes = m.control_bytes.saturating_add((script.len().saturating_add(cb_len)) as u64);
                });
                let is_tapscript = version.as_u8() == LEAF_VERSION_TAPSCRIPT;
                leaves.insert(
                    name,
                    LeafVector {
                        hash: hex(TapLeafHash::from_script(&script, version).as_ref()),
                        control_block: Some(hex(&cb.serialize())),
                        script: is_tapscript.then(|| hex(script.as_bytes())),
                        data: None,
                    },
                );
            }
            let output_key = info.output_key();
            let script_pubkey = Script::new_v1_p2tr_tweaked(output_key);
            Ok(TreeDerived {
                leaves,
                merkle_root: hex(info.merkle_root().ok_or("no merkle root")?.as_ref()),
                tweak: hex(info.tap_tweak().as_ref()),
                output_key: hex(&output_key.into_inner().serialize()),
                output_key_parity: u8::from(info.output_key_parity() == Parity::Odd),
                script_pubkey: hex(script_pubkey.as_bytes()),
            })
        })
    }
}

/// Reads a version 2 tree node.
///
/// # Errors
/// When the node is not a branch of exactly two nodes or a leaf of exactly one kind.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::unwrap_used)] // versions 1 and 2 only
pub fn parse_node(v: &Value, depth: usize, at: &str) -> Result<Node, String> {
    crate::budget::utility(|| {
        const KINDS: [&str; 3] = ["simplicity", "tapscript", "data"];
        if depth > MAX_TREE_DEPTH {
            return Err(format!("{at}: the tree is deeper than {MAX_TREE_DEPTH}"));
        }
        let obj = v
            .as_object()
            .ok_or_else(|| format!("{at} is not an object"))?;
        if let Some(children) = obj.get("branch") {
            if let Some(k) = obj.keys().find(|k| *k != "branch") {
                return Err(format!("{at}: unknown field {k}"));
            }
            let children = children
                .as_array()
                .filter(|a| a.len() == 2)
                .ok_or_else(|| format!("{at}.branch is not an array of two nodes"))?;
            return Ok(Node::Branch(
                Box::new(parse_node(
                    &children[0],
                    depth + 1,
                    &format!("{at}.branch[0]"),
                )?),
                Box::new(parse_node(
                    &children[1],
                    depth + 1,
                    &format!("{at}.branch[1]"),
                )?),
            ));
        }
        if let Some(k) = obj
            .keys()
            .find(|k| *k != "leaf" && !KINDS.contains(&k.as_str()))
        {
            return Err(format!("{at}: unknown field {k}"));
        }
        let name = obj
            .get("leaf")
            .ok_or_else(|| format!("{at}: missing field leaf"))?
            .as_str()
            .ok_or_else(|| format!("{at}.leaf is not a string"))?
            .to_string();
        let kinds: Vec<&str> = KINDS.into_iter().filter(|k| obj.contains_key(*k)).collect();
        if kinds.len() != 1 {
            return Err(format!(
                "{at}: a leaf has exactly one of simplicity, tapscript and data"
            ));
        }
        match kinds[0] {
            "simplicity" => {
                let program: SimplicityLeaf = serde_json::from_value(obj["simplicity"].clone())
                    .map_err(|e| format!("{at}.simplicity: {e}"))?;
                Ok(Node::Simplicity { name, program })
            }
            "tapscript" => {
                let items = obj["tapscript"]
                    .as_array()
                    .ok_or_else(|| format!("{at}.tapscript is not an array"))?;
                let mut out = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    let iat = format!("{at}.tapscript[{i}]");
                    out.push(match item {
                        Value::String(s) => {
                            let b = unhex(s).map_err(|e| format!("{iat}: {e}"))?;
                            if b.is_empty() {
                                return Err(format!("{iat}: empty"));
                            }
                            ScriptItem::Bytes(b)
                        }
                        Value::Object(m) if m.len() == 1 => {
                            let (k, v) = m.iter().next().expect("one entry");
                            let p = v
                                .as_str()
                                .ok_or_else(|| format!("{iat}.{k} is not a string"))?
                                .to_string();
                            match k.as_str() {
                                "push" => ScriptItem::Push(p),
                                "num" => ScriptItem::Num(p),
                                _ => return Err(format!("{iat}: unknown field {k}")),
                            }
                        }
                        _ => {
                            return Err(format!(
                                "{iat}: an item is hex, {{\"push\": P}} or {{\"num\": P}}"
                            ))
                        }
                    });
                }
                Ok(Node::Tapscript { name, items: out })
            }
            _ => {
                let values = obj["data"]
                    .as_array()
                    .ok_or_else(|| format!("{at}.data is not an array"))?
                    .iter()
                    .map(|v| v.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| format!("{at}.data holds a value that is not a name"))?;
                Ok(Node::Data { name, values })
            }
        }
    })
}

impl Descriptor {
    /// Reads and checks a descriptor file.
    ///
    /// # Errors
    /// When the file cannot be read or is not a valid version 1 or 2 descriptor.
    pub fn load(path: &Path) -> Result<Self, String> {
        let read = || {
            let value = read_descriptor_file(path)?;
            Self::from_value(value).map_err(|e| format!("{}: {e}", path.display()))
        };
        read().map_err(|e| cut_refusal(&e))
    }

    /// Reads and checks a descriptor from JSON text.
    ///
    /// # Errors
    /// When the text is not a valid version 1 or 2 descriptor.
    pub fn parse(text: &str) -> Result<Self, String> {
        let read = || {
            let value = parse_descriptor_json(text.as_bytes())?;
            check_integers(&value, "descriptor")?;
            Self::from_value(value)
        };
        read().map_err(|e| cut_refusal(&e))
    }

    fn from_value(value: Value) -> Result<Self, String> {
        let d: Self = serde_json::from_value(value).map_err(|e| e.to_string())?;
        d.check_()?;
        Ok(d)
    }

    /// The typed version 1 template.
    ///
    /// # Errors
    /// When the descriptor is not version 1 or the template does not have its shape.
    pub fn typed(&self) -> Result<Template, String> {
        if self.descriptor != 1 {
            return Err(format!("descriptor version {} is not 1", self.descriptor));
        }
        serde_json::from_value(self.template.clone()).map_err(|e| format!("template: {e}"))
    }

    /// The typed version 2 template.
    ///
    /// # Errors
    /// When the descriptor is not version 2 or the template does not have its shape.
    pub fn typed_v2(&self) -> Result<TemplateV2, String> {
        if self.descriptor != 2 {
            return Err(format!("descriptor version {} is not 2", self.descriptor));
        }
        serde_json::from_value(self.template.clone()).map_err(|e| format!("template: {e}"))
    }

    /// The output the template describes. A version 1 template is the tree
    /// `branch(program, params)`: its program the leaf [`V1_PROGRAM_LEAF`],
    /// its parameters, in order, the data leaf [`V1_DATA_LEAF`], and every path
    /// but the key path a spend of the program.
    ///
    /// # Errors
    /// When the template does not have its version's shape.
    pub fn model(&self) -> Result<Model, String> {
        crate::budget::utility(|| {
            if self.descriptor == 1 {
                let t = self.typed()?;
                if t.layout != LAYOUT_FIXED_ROOT {
                    return Err(format!("layout {} is not {LAYOUT_FIXED_ROOT}", t.layout));
                }
                let program = SimplicityLeaf {
                    source: t.program.source,
                    source_sha256: t.program.source_sha256,
                    compiler: t.program.compiler,
                    cmr: t.program.cmr,
                    witness: t.program.witness,
                    max_cost_wu: 0,
                };
                let names = t.params.iter().map(|p| p.name.clone()).collect();
                let key_path = t.key_path.clone();
                return Ok(Model {
                    internal_key: t.internal_key,
                    paths: t
                        .paths
                        .into_iter()
                        .map(|p| Path2 {
                            leaf: (key_path.as_deref() != Some(p.name.as_str()))
                                .then(|| V1_PROGRAM_LEAF.to_string()),
                            name: p.name,
                            who: p.who,
                            effect: p.effect,
                        })
                        .collect(),
                    key_path: t.key_path,
                    params: t.params,
                    slots: Vec::new(),
                    budget: SEQUENTIA_BUDGET,
                    tree: Node::Branch(
                        Box::new(Node::Simplicity {
                            name: V1_PROGRAM_LEAF.into(),
                            program,
                        }),
                        Box::new(Node::Data {
                            name: V1_DATA_LEAF.into(),
                            values: names,
                        }),
                    ),
                });
            }
            let t = self.typed_v2()?;
            Ok(Model {
                internal_key: t.internal_key,
                key_path: t.key_path,
                params: t.params,
                slots: t.slots,
                budget: t.budget,
                tree: parse_node(&t.tree, 0, "template.tree")?,
                paths: t.paths,
            })
        })
    }

    /// The version 2 template a version 1 template is: the same tree written
    /// out, so the same addresses. `dir` is the descriptor's directory; the
    /// program is compiled for its cost bound.
    ///
    /// # Errors
    /// When the descriptor is not version 1, or its program does not compile.
    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::unwrap_used)] // versions 1 and 2 only
    pub fn as_v2(&self, dir: &Path) -> Result<Value, String> {
        let t = self.typed()?;
        let program = compile_leaf_source(dir, &t.program.source)?;
        let mut leaf = serde_json::to_value(&t.program).map_err(|e| e.to_string())?;
        leaf["max_cost_wu"] = max_cost_wu(&program)?.into();
        let names: Vec<String> = t.params.iter().map(|p| p.name.clone()).collect();
        let mut v = serde_json::json!({
            "name": t.name,
            "version": t.version,
            "summary": t.summary,
            "internal_key": t.internal_key,
            "params": t.params,
            "slots": [],
            "budget": SEQUENTIA_BUDGET,
            "tree": {"branch": [
                {"leaf": V1_PROGRAM_LEAF, "simplicity": leaf},
                {"leaf": V1_DATA_LEAF, "data": names},
            ]},
            "paths": self.model()?.paths,
        });
        if let Some(k) = t.key_path {
            v["key_path"] = k.into();
        }
        Ok(v)
    }

    /// Checks everything that can be checked without a chain: the version, the
    /// template hash, printable-ASCII text, the tree, the parameter and slot
    /// types and roles, the paths, and, by compiling each source with the pinned
    /// compiler, each program's source hash, compiler, commitment root, lints,
    /// and in version 2 its witness and cost bound.
    ///
    /// `dir` is the directory the descriptor sits in.
    ///
    /// # Errors
    /// The first check that fails.
    pub fn validate(&self, dir: &Path) -> Result<(), String> {
        self.validate_with(&mut |source| {
            let path = dir.join(source);
            let raw = read_source(&path)?;
            crate::expand(&raw)
        })
    }

    /// [`Descriptor::validate`] with no file system: `sources` maps each
    /// Simplicity leaf's `source` name to its text with the helper includes
    /// already resolved, exactly what `seqc expand` prints and what
    /// `source_sha256` hashes. This is how a wallet or a browser, which has no
    /// directory and no helpers, checks a template it was handed: the same
    /// checks, the same compiler, the same refusals.
    ///
    /// # Errors
    /// The first check that fails; a source missing from `sources` is one.
    pub fn validate_sources(&self, sources: &BTreeMap<String, String>) -> Result<(), String> {
        self.validate_with(&mut |source| {
            sources
                .get(source)
                .cloned()
                .ok_or_else(|| format!("no text given for the source {source}"))
        })
    }

    fn validate_with(
        &self,
        read: &mut dyn FnMut(&str) -> Result<String, String>,
    ) -> Result<(), String> {
        let model = self.check()?;
        for (leaf, _) in model.tree.leaves() {
            if let Node::Simplicity { name, program } = leaf {
                check_simplicity_leaf(read, program, self.descriptor == 2)
                    .map_err(|e| cut_refusal(&format!("leaf {name}: {e}")))?;
            }
        }
        Ok(())
    }

    /// Every check a reader makes without a compiler, the ones the Python,
    /// JavaScript and Go mirrors make: the version, the numbers, the
    /// template's text, its hash, the chains, the tree and its paths, and a
    /// version 2 budget that is Sequentia's. [`Descriptor::validate`] makes
    /// these and then compiles each source.
    ///
    /// # Errors
    /// The first check that fails.
    pub fn check(&self) -> Result<Model, String> {
        self.check_().map_err(|e| cut_refusal(&e))
    }

    fn check_(&self) -> Result<Model, String> {
        if !DESCRIPTOR_VERSIONS.contains(&self.descriptor) {
            return Err(format!(
                "descriptor version {} is not 1 or 2 (version 3 is read by descriptor3)",
                self.descriptor
            ));
        }
        check_integers(&self.template, "template")?;
        // Every string and field name as read. The canonical text alone would
        // pass a tab, which it writes as the two printable characters `\t`,
        // and encoders differ on how they write some control characters.
        printable_value(&self.template, "template")?;
        let hash = template_hash(&self.template);
        if hash != self.template_hash {
            return Err(format!(
                "template_hash is {}, the template hashes to {hash}",
                self.template_hash
            ));
        }
        for c in &self.chains {
            check_chain(c)?;
        }
        let model = self.model()?;
        model.check()?;
        if self.descriptor == 2 && model.budget != SEQUENTIA_BUDGET {
            return Err(format!(
                "budget {:?} is not the rule a Sequentia node applies, {SEQUENTIA_BUDGET:?}",
                model.budget
            ));
        }
        Ok(model)
    }

    /// The data leaf's bytes for these parameter values, for a version 1
    /// template: each parameter's value, big-endian at its type's width, in
    /// the template's order.
    ///
    /// # Errors
    /// When a parameter is missing or extra, or a value is not hex of its width.
    pub fn param_bytes(&self, params: &BTreeMap<String, String>) -> Result<Vec<u8>, String> {
        crate::budget::utility(|| {
            let t = self.typed()?;
            if params.len() != t.params.len() {
                return Err(format!(
                    "{} parameters given, the template has {}",
                    params.len(),
                    t.params.len()
                ));
            }
            let mut out = Vec::new();
            for p in &t.params {
                let value = params
                    .get(&p.name)
                    .ok_or_else(|| format!("parameter {} is missing", p.name))?;
                let width = type_width(&p.ty).ok_or_else(|| format!("type {}", p.ty))?;
                let bytes = unhex(value)?;
                if bytes.len() != width {
                    return Err(format!(
                        "parameter {} is {} bytes, its type {} is {width}",
                        p.name,
                        bytes.len(),
                        p.ty
                    ));
                }
                out.extend_from_slice(&bytes);
            }
            Ok(out)
        })
    }

    /// The output of a version 1 instance.
    ///
    /// # Errors
    /// When the parameters are wrong or a key is invalid.
    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::unwrap_used)] // versions 1 and 2 only
    pub fn derive(&self, params: &BTreeMap<String, String>) -> Result<Derived, String> {
        let param_bytes = self.param_bytes(params)?;
        let x = self.model()?.derive(params, &BTreeMap::new())?;
        Ok(Derived {
            param_bytes,
            data_leaf: x.leaves[V1_DATA_LEAF].hash.clone(),
            program_leaf: x.leaves[V1_PROGRAM_LEAF].hash.clone(),
            merkle_root: x.merkle_root,
            tweak: x.tweak,
            output_key: x.output_key,
            output_key_parity: x.output_key_parity,
            script_pubkey: x.script_pubkey,
        })
    }

    /// The address of an output key on each of the descriptor's chains.
    ///
    /// # Errors
    /// When a chain's prefix is not a bech32 prefix.
    pub fn addresses(&self, output_key: &str) -> Result<BTreeMap<String, String>, String> {
        let mut out = BTreeMap::new();
        for c in &self.chains {
            let a = address(output_key, &c.bech32_hrp)
                .ok_or_else(|| format!("chain {}: bad prefix {}", c.name, c.bech32_hrp))?;
            out.insert(c.name.clone(), a);
        }
        Ok(out)
    }
}

/// Compiles a leaf's source, with its helper includes resolved, with no arguments.
///
/// # Errors
/// When the source cannot be read or does not compile.
pub fn compile_leaf_source(
    dir: &Path,
    source: &str,
) -> Result<simplicityhl::CompiledProgram, String> {
    let path = dir.join(source);
    let raw = read_source(&path)?;
    let text = crate::expand(&raw)?;
    compile(&text, simplicityhl::Arguments::default())
        .map_err(|e| format!("the source does not compile without parameters: {e}"))
}

/// The static cost bound, in weight units rounded up, of a program with every
/// branch kept: an upper bound on every pruned spend of it. Witness values do
/// not change the bound, so each is given its all-zero value.
///
/// # Errors
/// When the program cannot be given witness values of its declared types.
pub fn max_cost_wu(program: &simplicityhl::CompiledProgram) -> Result<u64, String> {
    use simplicityhl::types::StructuralType;
    use simplicityhl::value::StructuralValue;
    use simplicityhl::Value as HlValue;

    let mut map = std::collections::HashMap::new();
    for (name, ty) in program.witness_types().iter() {
        let structural = StructuralType::from(ty);
        let zero = simplicityhl::simplicity::Value::zero(structural.as_ref());
        let value = HlValue::reconstruct(&StructuralValue::from(zero), ty).ok_or_else(|| {
            format!(
                "witness {}: no all-zero value of its type",
                name.as_ref() as &str
            )
        })?;
        map.insert(name.shallow_clone(), value);
    }
    let satisfied = program.satisfy(simplicityhl::WitnessValues::from(map))?;
    let cost = format!("{:?}", satisfied.redeem().bounds().cost);
    let milli: u64 = cost
        .trim_start_matches("Cost(")
        .trim_end_matches(')')
        .parse()
        .map_err(|e| format!("cost {cost}: {e}"))?;
    Ok(milli.div_ceil(1000))
}

#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::unwrap_used)] // versions 1 and 2 only
fn check_simplicity_leaf(
    read: &mut dyn FnMut(&str) -> Result<String, String>,
    p: &SimplicityLeaf,
    v2: bool,
) -> Result<(), String> {
    use simplicityhl::parse::ParseFromStr;
    use simplicityhl::types::ResolvedType;

    if p.compiler
        != (Compiler {
            name: "simplicityhl".into(),
            version: COMPILER_VERSION.into(),
        })
    {
        return Err(format!(
            "compiled with {} {}; this repository pins simplicityhl {COMPILER_VERSION}",
            p.compiler.name, p.compiler.version
        ));
    }
    let text = read(&p.source)?;
    let source_hash = hex(sha256::Hash::hash(text.as_bytes()).as_ref());
    if source_hash != p.source_sha256 {
        return Err(format!(
            "source_sha256 is {}, the source with its includes resolved hashes to {source_hash}",
            p.source_sha256
        ));
    }
    // The text is already resolved: compiling it reads no helper file.
    let program = crate::compile_expanded(&text, simplicityhl::Arguments::default())
        .map_err(|e| format!("the source does not compile without parameters: {e}"))?;
    let cmr = cmr_hex(&program);
    if cmr != p.cmr {
        return Err(format!("cmr is {}, the source compiles to {cmr}", p.cmr));
    }
    let report = crate::lint::lint_expanded(&text);
    if !report.is_clean() {
        return Err(format!("the source fails the lints: {:?}", report.findings));
    }
    if !v2 {
        return Ok(());
    }
    // The witness the descriptor lists is the one the program declares.
    let declared: BTreeMap<String, &ResolvedType> = program
        .witness_types()
        .iter()
        .map(|(n, t)| ((n.as_ref() as &str).to_string(), t))
        .collect();
    let listed: BTreeSet<&str> = p.witness.iter().map(|w| w.name.as_str()).collect();
    let names: BTreeSet<&str> = declared.keys().map(String::as_str).collect();
    if listed != names {
        return Err(format!(
            "witness lists {listed:?}; the program declares {names:?}"
        ));
    }
    for w in &p.witness {
        let ty = ResolvedType::parse_from_str(&w.ty)
            .map_err(|e| format!("witness {}: type {}: {e}", w.name, w.ty))?;
        let have = declared[&w.name];
        if &ty != have {
            return Err(format!(
                "witness {}: type {} is not the program's {have}",
                w.name, w.ty
            ));
        }
    }
    let bound = max_cost_wu(&program)?;
    if bound != p.max_cost_wu {
        return Err(format!(
            "max_cost_wu is {}, the program's cost bound is {bound}",
            p.max_cost_wu
        ));
    }
    Ok(())
}

/// The unblinded address of an output key on a chain with this bech32 prefix.
#[must_use]
pub fn address(output_key_hex: &str, hrp: &str) -> Option<String> {
    use simplicityhl::elements::bitcoin::bech32;
    check_hrp(hrp).ok()?;
    let key = XOnlyPublicKey::from_str(output_key_hex).ok()?;
    let hrp = bech32::Hrp::parse(hrp).ok()?;
    // An unblinded taproot address: witness version 1, the output key as its
    // program, in bech32m.
    bech32::segwit::encode_v1(hrp, &key.serialize()).ok()
}

/// A version 1 golden-vector file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Vectors {
    /// Always [`VECTORS_V1`].
    pub vectors: u64,
    pub template_hash: String,
    pub cmr: String,
    pub addresses: Vec<AddressVector>,
}

/// One version 1 instance and everything its output is made of.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AddressVector {
    pub name: String,
    pub params: BTreeMap<String, String>,
    pub param_bytes: String,
    pub data_leaf: String,
    pub program_leaf: String,
    pub merkle_root: String,
    pub tweak: String,
    pub output_key: String,
    pub output_key_parity: u8,
    pub script_pubkey: String,
    /// The address on each of the descriptor's chains, by chain name.
    pub address: BTreeMap<String, String>,
}

impl Vectors {
    /// Reads a version 1 golden-vector file.
    ///
    /// # Errors
    /// When the file cannot be read or is not a version 1 vector file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let v: Self = serde_json::from_value(read_json(path)?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if v.vectors != VECTORS_V1 {
            return Err(format!(
                "{}: vectors version {} is not 1",
                path.display(),
                v.vectors
            ));
        }
        Ok(v)
    }

    /// Recomputes every derived field from each vector's name and parameters.
    ///
    /// # Errors
    /// When a vector's parameters do not fit the template.
    pub fn regenerate(&self, d: &Descriptor) -> Result<Self, String> {
        let t = d.typed()?;
        let mut addresses = Vec::new();
        for v in &self.addresses {
            let x = d.derive(&v.params)?;
            addresses.push(AddressVector {
                name: v.name.clone(),
                params: v.params.clone(),
                param_bytes: hex(&x.param_bytes),
                address: d.addresses(&x.output_key)?,
                data_leaf: x.data_leaf,
                program_leaf: x.program_leaf,
                merkle_root: x.merkle_root,
                tweak: x.tweak,
                output_key: x.output_key,
                output_key_parity: x.output_key_parity,
                script_pubkey: x.script_pubkey,
            });
        }
        Ok(Vectors {
            vectors: VECTORS_V1,
            template_hash: d.template_hash.clone(),
            cmr: t.program.cmr,
            addresses,
        })
    }
}

/// A version 2 golden-vector file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VectorsV2 {
    /// Always [`VECTORS_V2`].
    pub vectors: u64,
    pub template_hash: String,
    pub addresses: Vec<TreeVector>,
}

/// One version 2 instance and everything its output is made of.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TreeVector {
    pub name: String,
    pub params: BTreeMap<String, String>,
    pub slots: BTreeMap<String, String>,
    /// Every leaf, by name.
    pub leaves: BTreeMap<String, LeafVector>,
    pub merkle_root: String,
    pub tweak: String,
    pub output_key: String,
    pub output_key_parity: u8,
    pub script_pubkey: String,
    pub address: BTreeMap<String, String>,
}

impl VectorsV2 {
    /// Reads a version 2 golden-vector file.
    ///
    /// # Errors
    /// When the file cannot be read or is not a version 2 vector file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let v: Self = serde_json::from_value(read_json(path)?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if v.vectors != VECTORS_V2 {
            return Err(format!(
                "{}: vectors version {} is not 2",
                path.display(),
                v.vectors
            ));
        }
        Ok(v)
    }

    /// Recomputes every derived field from each vector's name, parameters and slots.
    ///
    /// # Errors
    /// When a vector's values do not fit the template.
    pub fn regenerate(&self, d: &Descriptor) -> Result<Self, String> {
        let model = d.model()?;
        let mut addresses = Vec::new();
        for v in &self.addresses {
            let x = model.derive(&v.params, &v.slots)?;
            addresses.push(TreeVector {
                name: v.name.clone(),
                params: v.params.clone(),
                slots: v.slots.clone(),
                address: d.addresses(&x.output_key)?,
                leaves: x.leaves,
                merkle_root: x.merkle_root,
                tweak: x.tweak,
                output_key: x.output_key,
                output_key_parity: x.output_key_parity,
                script_pubkey: x.script_pubkey,
            });
        }
        Ok(VectorsV2 {
            vectors: VECTORS_V2,
            template_hash: d.template_hash.clone(),
            addresses,
        })
    }
}

/// Lowercase hex of exactly `width` bytes.
///
/// # Errors
/// When the text is not lowercase hex, or not of that width.
pub fn unhex_exact(s: &str, width: usize) -> Result<Vec<u8>, String> {
    crate::budget::utility(|| {
        // The text is checked as hex, then its width, and only then decoded.
        check_hex(s)?;
        if s.len() / 2 != width {
            return Err(format!("{} bytes where {width} are needed", s.len() / 2));
        }
        unhex(s)
    })
}

/// Lowercase hex of any width, charged by its length.
///
/// # Errors
/// When the text is not lowercase hex.
pub fn unhex_any(s: &str) -> Result<Vec<u8>, String> {
    crate::budget::utility(|| {
        check_hex(s)?;
        unhex(s)
    })
}

pub(crate) fn check_hex(s: &str) -> Result<(), String> {
    crate::budget::charge_len(s.len())?;
    if !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("not lowercase hex".to_string());
    }
    Ok(())
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    check_hex(s)?;
    let digit = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c.wrapping_sub(b'0')),
            b'a'..=b'f' => Ok(c.wrapping_sub(b'a').wrapping_add(10)),
            _ => Err("not lowercase hex".to_string()),
        }
    };
    s.as_bytes()
        .chunks(2)
        .map(|pair| match pair {
            [h, l] => Ok((digit(*h)? << 4) | digit(*l)?),
            _ => Err("not lowercase hex".to_string()),
        })
        .collect()
}

#[cfg(test)]
// A test may unwrap: a panic is its failure.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn script_numbers_are_minimal() {
        assert_eq!(script_num(0), vec![0x00]);
        assert_eq!(script_num(1), vec![0x51]);
        assert_eq!(script_num(16), vec![0x60]);
        assert_eq!(script_num(17), vec![0x01, 0x11]);
        assert_eq!(script_num(0x7f), vec![0x01, 0x7f]);
        assert_eq!(script_num(0x80), vec![0x02, 0x80, 0x00]);
        assert_eq!(script_num(0x0040_0000 | 7), vec![0x03, 0x07, 0x00, 0x40]);
        assert_eq!(
            script_num(0xffff_ffff),
            vec![0x05, 0xff, 0xff, 0xff, 0xff, 0x00]
        );
        assert_eq!(
            script_num(u64::MAX),
            vec![0x09, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]
        );
    }

    #[test]
    fn a_repeated_field_is_refused() {
        assert!(parse_json(r#"{"a": 1, "a": 1}"#)
            .unwrap_err()
            .contains("twice"));
        assert!(parse_json(r#"{"a": {"b": 1, "b": 2}}"#)
            .unwrap_err()
            .contains("twice"));
        assert!(parse_json(r#"[{"b": 1}, {"b": 2}]"#).is_ok());
        assert!(parse_json(r#"{"a": 1} x"#).is_err());
    }
}
