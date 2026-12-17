//! Descriptor version 3: a template that carries each Simplicity program
//! compiled, so that a reader checks it with no compiler.
//!
//! `docs/descriptor.md` is the specification. Version 3 keeps version 2's
//! tree, leaves, data leaf, parameter values and derivation, and adds:
//!
//! - each Simplicity leaf's program (base64), the order and names of its
//!   witness nodes, and witness types in the format's own grammar ([`Ty`]);
//! - per path, the value that selects it (`select`), the witness that is the
//!   wallet's signature (`signer`), and where its next state is (`continues`);
//! - each tapscript leaf's witness stack;
//! - the readable forms ([`readable_form`]), the annex a spend needs
//!   ([`annex_for`]), and the reading of a spent state's witness values
//!   ([`walk`]).
//!
//! This module reads programs with its own bounded scan, type inference,
//! roots, bit-widths and sharing checks (`scan3`). It is the one reader of
//! version 3: the Python, JavaScript and Go mirrors refuse a version 3 file,
//! naming it. It is checked against the vectors (`docs/descriptor-vectors/`)
//! and the refusals (`mirrors/fixtures/refusals.json`).

// A refusal is a value on every path: nothing here may panic on an input.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unreachable, clippy::todo, clippy::unimplemented, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::budget::{self, charge, charge_len, Deeper};
use crate::scan3;
pub use crate::scan3::Structure;

use crate::descriptor::{
    check_integers, parse_json, printable_value, script_num, template_hash,
    type_width, unhex_exact, Budget, Chain, Model, Node, Param, Path2, ScriptItem, SimplicityLeaf,
    WitnessValue, NUMS_KEY, ROLES, SEQUENTIA_BUDGET,
};
use crate::hex;

/// The descriptor version this module reads.
pub const DESCRIPTOR_V3: u64 = 3;
/// The largest descriptor file, programs included: eight times the largest
/// carried file, 17,875 bytes.
pub const MAX_FILE_BYTES: usize = 144 * 1024;
pub use crate::scan3::{MAX_NODE_DEPTH, MAX_PROGRAM_BYTES, MAX_TYPE_DEPTH, MAX_WITNESS_BITS};
/// The largest encodings of one descriptor's programs together.
pub const MAX_PROGRAMS_BYTES: usize = 64 * 1024;
/// The most witnesses one leaf declares.
pub const MAX_WITNESSES: usize = 256;
/// The largest witness-data item of a spend: one witness node of the widest
/// type, [`MAX_WITNESS_BITS`].
pub const MAX_WITNESS_DATA: usize = (MAX_WITNESS_BITS / 8) as usize;
/// The largest control block of a version 3 template's leaf: 33 bytes and 32
/// per level of a tree [`MAX_TREE_DEPTH`] deep.
pub const MAX_CONTROL_BLOCK: usize = 33 + 32 * MAX_TREE_DEPTH;
/// The deepest a version 3 template's tree may be: a leaf at most 32 levels
/// below the root (the carried templates reach 2).
pub const MAX_TREE_DEPTH: usize = 32;
/// The most leaves a version 3 template's tree may have (the carried
/// templates have 4 at most).
pub const MAX_LEAVES: usize = 256;
/// The most outputs a follower compares: a transaction with more has an
/// unknown next state.
pub const MAX_OUTPUTS: usize = 10_000;
/// The most bits a walk reads in all, each reached node's bits counted once
/// for every name that reads it. A spend may merge witness nodes the template
/// keeps apart (every witness node has one commitment root, and consensus
/// accepts it); honest reads total at most 2^18 bits.
pub const MAX_WALK_BITS: u64 = 1 << 18;
/// The largest tapscript stack item a node relays.
pub const MAX_TAPSCRIPT_ITEM: usize = 80;
/// The largest annex a node relays on a Simplicity spend, its tag included.
pub const MAX_ANNEX: usize = 100_000;
/// The root of the carried one-key program (`templates/one_key`).
pub const ONE_KEY_ROOT: &str = "c1a71ea2b1ccb88c315419a16ab142eab3864976863ee3c23ccb6bcaeee546fa";
/// The libsimplicity commit whose cost bound `max_cost_wu` is checked under:
/// the version the node carries in `src/simplicity`.
pub const COST_LIBRARY: &str = "libsimplicity 49b96499a6";

// ---------------------------------------------------------------------------
// Names

/// A name is 1 to 64 characters of `A-Z a-z 0-9 _ -`.
#[must_use]
pub fn name_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn check_name(s: &str, what: &str) -> Result<(), String> {
    charge_len(s.len().min(65))?;
    if name_ok(s) {
        Ok(())
    } else {
        charge_len(s.len())?;
        Err(format!(
            "{what} name {s:?} is not 1 to 64 of A-Z a-z 0-9 _ -"
        ))
    }
}

// ---------------------------------------------------------------------------
// Types

/// A witness type in the format's grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ty {
    /// `u1` to `u256`: the number of bits.
    Word(u32),
    Bool,
    Pubkey,
    Signature,
    /// `()`, `(T,)` and `(A, B, ...)`: the elements.
    Tuple(Vec<Ty>),
    Either(Box<Ty>, Box<Ty>),
    Option(Box<Ty>),
    Array(Box<Ty>, usize),
}

impl std::fmt::Display for Ty {
    /// A written type's text. Only for a type the grammar read, which is no
    /// longer than its text in the descriptor.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Ty::Word(n) => write!(f, "u{n}"),
            Ty::Bool => f.write_str("bool"),
            Ty::Pubkey => f.write_str("Pubkey"),
            Ty::Signature => f.write_str("Signature"),
            Ty::Tuple(items) => match items.as_slice() {
                [] => f.write_str("()"),
                [one] => write!(f, "({one},)"),
                _ => {
                    f.write_str("(")?;
                    for (i, t) in items.iter().enumerate() {
                        if i > 0 {
                            f.write_str(",")?;
                        }
                        write!(f, "{t}")?;
                    }
                    f.write_str(")")
                }
            },
            Ty::Either(a, b) => write!(f, "Either<{a},{b}>"),
            Ty::Option(t) => write!(f, "Option<{t}>"),
            Ty::Array(t, n) => write!(f, "[{t};{n}]"),
        }
    }
}

/// The most leaves a written type may have, and the most the written types
/// of one leaf's witness nodes may have in all.
pub const MAX_TYPE_LEAVES: u64 = 512;

/// The most levels a written type may have: a type with no brackets is
/// level 1, any other one more than its deepest part.
pub const MAX_TYPE_LEVELS: usize = 64;

/// A type's leaf count: 1 for a word, `bool`, `Pubkey`, `Signature` and `()`;
/// the sum of its elements' for a tuple of two or more; one more than its
/// element's for the one-element tuple `(T,)`; `n` times its element's for
/// `[T; n]`; both arms' for `Either`; one more than its arm's for `Option`.
/// Every wrapper costs a leaf, so nesting cannot multiply a reading's work
/// without multiplying the count. The count stops, and the walk with it, at
/// one past [`MAX_TYPE_LEAVES`].
///
/// # Errors
/// A refusal by the allowance or the gauge.
pub fn leaf_count(t: &Ty) -> Result<u64, String> {
    // A type given alone measures by the parts it is counted through.
    budget::reading_of(|_| (), || {
        let n = leaf_count_(t)?;
        if budget::measures().text == 0 {
            let steps = budget::steps_taken();
            budget::measure(|m| m.text = steps);
        }
        Ok(n)
    })
}

fn leaf_count_(t: &Ty) -> Result<u64, String> {
    const OVER: u64 = MAX_TYPE_LEAVES + 1;
    charge(1)?;
    let _level = Deeper::written()?;
    Ok(match t {
        Ty::Word(_) | Ty::Bool | Ty::Pubkey | Ty::Signature => 1,
        Ty::Tuple(items) => match items.as_slice() {
            [] => 1,
            [one] => leaf_count_(one)?.saturating_add(1).min(OVER),
            _ => {
                let mut n = 0u64;
                for x in items {
                    n = n.saturating_add(leaf_count_(x)?).min(OVER);
                    if n >= OVER {
                        break;
                    }
                }
                n
            }
        },
        Ty::Either(a, b) => {
            let n = leaf_count_(a)?;
            if n >= OVER {
                OVER
            } else {
                n.saturating_add(leaf_count_(b)?).min(OVER)
            }
        }
        Ty::Option(a) => leaf_count_(a)?.saturating_add(1).min(OVER),
        Ty::Array(a, n) => leaf_count_(a)?.saturating_mul(*n as u64).min(OVER),
    })
}

/// Reads a type string. No whitespace is allowed anywhere in it.
///
/// # Errors
/// When the string is not a type of the grammar, or has more than
/// [`MAX_TYPE_LEVELS`] levels or [`MAX_TYPE_LEAVES`] leaves.
pub fn parse_type(s: &str) -> Result<Ty, String> {
    budget::reading_of(|m| m.text = s.len() as u64, || parse_type_(s))
}

fn parse_type_(s: &str) -> Result<Ty, String> {
    let mut p = TyParser { s: s.as_bytes(), i: 0, depth: 0 };
    let t = p.ty()?;
    if p.i != p.s.len() {
        return Err(p.bad());
    }
    if leaf_count_(&t)? > MAX_TYPE_LEAVES {
        charge_len(s.len())?;
        return Err(format!(
            "type {:?} has more than {MAX_TYPE_LEAVES} leaves, over the limit of {MAX_TYPE_LEAVES}",
            crate::descriptor::brief(s, 64)
        ));
    }
    Ok(t)
}

/// The most elements of an array type.
pub const MAX_ARRAY: usize = 256;

struct TyParser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl TyParser<'_> {
    /// The refusal, naming the whole string: built once, charged by its length.
    fn bad(&self) -> String {
        if charge_len(self.s.len()).is_err() {
            return "a type is not in the grammar".into();
        }
        format!(
            "type {:?} is not in the grammar",
            crate::descriptor::brief(&String::from_utf8_lossy(self.s), 64)
        )
    }
    fn eat(&mut self, lit: &str) -> bool {
        if self.s.get(self.i..).is_some_and(|r| r.starts_with(lit.as_bytes())) {
            self.i = self.i.saturating_add(lit.len());
            true
        } else {
            false
        }
    }
    fn expect(&mut self, lit: &str) -> Result<(), String> {
        if self.eat(lit) {
            Ok(())
        } else {
            Err(self.bad())
        }
    }
    fn ty(&mut self) -> Result<Ty, String> {
        charge(1)?;
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_TYPE_LEVELS {
            charge_len(self.s.len())?;
            return Err(format!(
                "type {:?} has more than {MAX_TYPE_LEVELS} levels, over the limit of {MAX_TYPE_LEVELS}",
                crate::descriptor::brief(&String::from_utf8_lossy(self.s), 64)
            ));
        }
        let level = Deeper::written()?;
        let t = self.ty_inner();
        drop(level);
        self.depth = self.depth.saturating_sub(1);
        t
    }
    fn ty_inner(&mut self) -> Result<Ty, String> {
        for (lit, n) in [
            ("u256", 256),
            ("u128", 128),
            ("u64", 64),
            ("u32", 32),
            ("u16", 16),
            ("u8", 8),
            ("u4", 4),
            ("u2", 2),
            ("u1", 1),
        ] {
            if self.eat(lit) {
                return Ok(Ty::Word(n));
            }
        }
        if self.eat("bool") {
            return Ok(Ty::Bool);
        }
        if self.eat("Pubkey") {
            return Ok(Ty::Pubkey);
        }
        if self.eat("Signature") {
            return Ok(Ty::Signature);
        }
        if self.eat("Either<") {
            let a = self.ty()?;
            self.expect(",")?;
            let b = self.ty()?;
            self.expect(">")?;
            return Ok(Ty::Either(Box::new(a), Box::new(b)));
        }
        if self.eat("Option<") {
            let a = self.ty()?;
            self.expect(">")?;
            return Ok(Ty::Option(Box::new(a)));
        }
        if self.eat("[") {
            let a = self.ty()?;
            self.expect(";")?;
            let start = self.i;
            while self.s.get(self.i).is_some_and(u8::is_ascii_digit) && self.i.saturating_sub(start) < 5 {
                self.i = self.i.saturating_add(1);
            }
            let digits = self
                .s
                .get(start..self.i)
                .and_then(|d| std::str::from_utf8(d).ok())
                .ok_or_else(|| self.bad())?;
            if digits.is_empty() || digits.starts_with('0') || digits.len() > 4 {
                return Err(self.bad());
            }
            let n: usize = digits.parse().map_err(|_| self.bad())?;
            if !(1..=MAX_ARRAY).contains(&n) {
                return Err(self.bad());
            }
            self.expect("]")?;
            return Ok(Ty::Array(Box::new(a), n));
        }
        if self.eat("(") {
            if self.eat(")") {
                return Ok(Ty::Tuple(Vec::new()));
            }
            let first = self.ty()?;
            if self.eat(",)") {
                return Ok(Ty::Tuple(vec![first]));
            }
            let mut items = vec![first];
            while self.eat(",") {
                items.push(self.ty()?);
            }
            if items.len() < 2 {
                return Err(self.bad());
            }
            self.expect(")")?;
            return Ok(Ty::Tuple(items));
        }
        Err(self.bad())
    }
}

/// Whether a written type holds parts (a tuple of one or more, an array, an
/// `Either`, an `Option`): a level of a walk over it.
fn is_container(t: &Ty) -> bool {
    match t {
        Ty::Tuple(items) => !items.is_empty(),
        Ty::Either(..) | Ty::Option(_) | Ty::Array(..) => true,
        _ => false,
    }
}

/// How a run of `n` elements folds: the first `n - p/2` of them, `p` the
/// power of two at or above `n`, then the rest.
fn fold_split(n: usize) -> usize {
    n.saturating_sub(n.next_power_of_two() / 2)
}

/// The `fold` of a tuple's element structures, without recursion deeper than
/// log2 of their number: each product built charges one step.
fn fold_structures_into(items: &[usize], b: &mut scan3::TypeBuilder) -> Result<usize, String> {
    match items {
        [] => Ok(b.unit()),
        [one] => Ok(*one),
        _ => {
            let (left, right) = items.split_at(fold_split(items.len()));
            let l = fold_structures_into(left, b)?;
            let r = fold_structures_into(right, b)?;
            charge(1)?;
            Ok(b.prod(l, r))
        }
    }
}

/// The `fold` of `n` copies of one structure: runs of equal length fold
/// alike, so each length is built once.
fn fold_same_into(
    one: usize,
    n: usize,
    memo: &mut BTreeMap<usize, usize>,
    b: &mut scan3::TypeBuilder,
) -> Result<usize, String> {
    if n <= 1 {
        return Ok(one);
    }
    if let Some(&f) = memo.get(&n) {
        return Ok(f);
    }
    let h = fold_split(n);
    let l = fold_same_into(one, h, memo, b)?;
    let r = fold_same_into(one, n.saturating_sub(h), memo, b)?;
    charge(1)?;
    let f = b.prod(l, r);
    memo.insert(n, f);
    Ok(f)
}

/// The word of `n` bits (a power of two) as a structure, built bottom up.
fn word_structure_into(n: u32, b: &mut scan3::TypeBuilder) -> Result<usize, String> {
    charge(1)?;
    let u = b.unit();
    let mut w = b.sum(u, u);
    let mut bits = 1;
    while bits < n {
        charge(1)?;
        w = b.prod(w, w);
        bits = bits.saturating_mul(2);
    }
    Ok(w)
}

/// The Simplicity type structure of a written type, so that it compares with
/// the type a decoder infers.
///
/// # Errors
/// A refusal by the allowance or the gauge.
pub fn structure(t: &Ty) -> Result<Structure, String> {
    budget::reading(|| structure_(t))
}

struct StructureCtx<'a> {
    builder: scan3::TypeBuilder,
    existing: Option<&'a HashMap<*const Ty, Structure>>,
    record: Option<Vec<(*const Ty, usize)>>,
}

fn structure_(t: &Ty) -> Result<Structure, String> {
    let mut ctx = StructureCtx {
        builder: scan3::TypeBuilder::default(),
        existing: None,
        record: None,
    };
    let root = structure_into(t, &mut ctx)?;
    Ok(ctx.builder.finish(root))
}

fn structure_into(t: &Ty, ctx: &mut StructureCtx<'_>) -> Result<usize, String> {
    let k = t as *const Ty;
    if let Some(prev) = ctx.existing.and_then(|m| m.get(&k)) {
        return ctx.builder.import_metered(prev, charge);
    }
    charge(1)?;
    let _level = if is_container(t) { Some(Deeper::written()?) } else { None };
    let idx = match t {
        Ty::Word(n) => word_structure_into(*n, &mut ctx.builder)?,
        Ty::Bool => {
            charge(1)?;
            let u = ctx.builder.unit();
            ctx.builder.sum(u, u)
        }
        Ty::Pubkey => word_structure_into(256, &mut ctx.builder)?,
        Ty::Signature => word_structure_into(512, &mut ctx.builder)?,
        Ty::Tuple(items) => {
            let mut parts = Vec::new();
            for x in items {
                parts.push(structure_into(x, ctx)?);
            }
            fold_structures_into(&parts, &mut ctx.builder)?
        }
        Ty::Either(a, c) => {
            let la = structure_into(a, ctx)?;
            let rc = structure_into(c, ctx)?;
            charge(1)?;
            ctx.builder.sum(la, rc)
        }
        Ty::Option(a) => {
            let u = ctx.builder.unit();
            let ra = structure_into(a, ctx)?;
            charge(1)?;
            ctx.builder.sum(u, ra)
        }
        Ty::Array(a, n) => {
            if !(1..=MAX_ARRAY).contains(n) {
                return Err(format!("array length {n} is outside 1..={MAX_ARRAY}"));
            }
            let one = structure_into(a, ctx)?;
            fold_same_into(one, *n, &mut BTreeMap::new(), &mut ctx.builder)?
        }
    };
    if let Some(out) = ctx.record.as_mut() {
        out.push((k, idx));
    }
    Ok(idx)
}

/// The type a program gives a witness, written from its declared type `t`
/// and the structure `s` the program infers: `t` where they agree, `()` for a
/// part the program never reads. `None` when no type of the grammar has that
/// structure (a word read in part).
///
/// # Errors
/// A refusal by the allowance or the gauge.
pub fn narrow_type(t: &Ty, s: &Structure) -> Result<Option<Ty>, String> {
    budget::reading(|| narrow_type_(t, s))
}

fn narrow_type_(t: &Ty, s: &Structure) -> Result<Option<Ty>, String> {
    charge(1)?;
    let _level = Deeper::written()?;
    if structure_(t)?.tmr() == s.tmr() {
        return Ok(Some(t.clone()));
    }
    if s.is_unit() {
        return Ok(Some(Ty::Tuple(Vec::new())));
    }
    match t {
        Ty::Either(a, b) => {
            let Some((sa, sb)) = s.as_sum() else { return Ok(None) };
            match (narrow_type_(a, &sa)?, narrow_type_(b, &sb)?) {
                (Some(x), Some(y)) => Ok(Some(Ty::Either(Box::new(x), Box::new(y)))),
                _ => Ok(None),
            }
        }
        Ty::Option(a) => {
            let Some((sa, sb)) = s.as_sum() else { return Ok(None) };
            if !sa.is_unit() {
                return Ok(None);
            }
            Ok(narrow_type_(a, &sb)?.map(|x| Ty::Option(Box::new(x))))
        }
        Ty::Tuple(items) if !items.is_empty() => {
            let refs: Vec<&Ty> = items.iter().collect();
            Ok(narrow_fold(&refs, s)?.map(Ty::Tuple))
        }
        Ty::Array(one, n) => {
            charge_len(*n)?;
            let refs: Vec<&Ty> = vec![&**one; *n];
            Ok(narrow_fold(&refs, s)?.map(Ty::Tuple))
        }
        _ => Ok(None),
    }
}

fn narrow_fold(items: &[&Ty], s: &Structure) -> Result<Option<Vec<Ty>>, String> {
    charge(1)?;
    if let [one] = items {
        return Ok(narrow_type_(one, s)?.map(|x| vec![x]));
    }
    if s.is_unit() {
        charge_len(items.len())?;
        return Ok(Some(vec![Ty::Tuple(Vec::new()); items.len()]));
    }
    let (a, b) = items.split_at(fold_split(items.len()));
    let Some((sa, sb)) = s.as_product() else { return Ok(None) };
    let (Some(mut out), Some(rest)) = (narrow_fold(a, &sa)?, narrow_fold(b, &sb)?) else {
        return Ok(None);
    };
    out.extend(rest);
    Ok(Some(out))
}

/// The widest word a reader writes as `wN`: 2^21 bits, wider than any witness
/// node may be ([`crate::scan3::MAX_WITNESS_BITS`]), so that a program's
/// wider words are still written. A wider word is written by its type root.
pub const MAX_WORD_LOG: u32 = 21;

/// log2 of the word a type is, of any width (the type `1 + 1` doubled), or
/// `None`. Memoised by table entry, so a shared type is never walked as a tree.
fn word_log(
    nodes: &[scan3::TypeEntry],
    idx: usize,
    memo: &mut [Option<Option<u32>>],
    count: &mut usize,
) -> Result<Option<u32>, String> {
    if let Some(Some(n)) = memo.get(idx) {
        return Ok(*n);
    }
    // Recursive over the type, under the gauge: a program's types are at most
    // 512 levels deep (refused before decoding), and each level is one frame.
    charge(1)?;
    let _level = Deeper::program()?;
    let kind = nodes.get(idx).map_or(scan3::TypeKind::Unit, |e| e.kind);
    let is_unit = |i: usize| matches!(nodes.get(i).map(|e| e.kind), Some(scan3::TypeKind::Unit));
    let n = match kind {
        scan3::TypeKind::Sum(a, b) => (is_unit(a) && is_unit(b)).then_some(0),
        scan3::TypeKind::Prod(a, b) if a == b => {
            word_log(nodes, a, memo, count)?.map(|n| n.saturating_add(1))
        }
        _ => None,
    };
    if let Some(slot) = memo.get_mut(idx) {
        if slot.is_none() {
            *count = count.saturating_add(1);
        }
        *slot = Some(n);
    }
    Ok(n)
}

/// A structure written out: `1` for unit, `wN` for the word of N bits (up to
/// 2^21), `(A+B)` for a sum and `(A*B)` for a product. Only for a structure
/// whose text is known to be short: a written type's, or one
/// [`structure_brief`] writes out.
///
/// # Errors
/// A refusal by the allowance or the gauge.
pub fn structure_text(f: &Structure) -> Result<String, String> {
    fn go(
        nodes: &[scan3::TypeEntry],
        idx: usize,
        memo: &mut [Option<String>],
        words: &mut [Option<Option<u32>>],
        words_len: &mut usize,
    ) -> Result<String, String> {
        if let Some(Some(s)) = memo.get(idx) {
            let out = s.clone();
            charge_len(out.len())?;
            return Ok(out);
        }
        // The word walk first, so the two walks do not both count this level.
        let wl = word_log(nodes, idx, words, words_len)?;
        charge(1)?;
        let _level = Deeper::program()?;
        let kind = nodes.get(idx).map_or(scan3::TypeKind::Unit, |e| e.kind);
        let s = if matches!(kind, scan3::TypeKind::Unit) {
            "1".to_string()
        } else if let Some(n) = wl.filter(|n| *n <= MAX_WORD_LOG) {
            format!("w{}", 1u64 << n)
        } else {
            match kind {
                scan3::TypeKind::Sum(a, b) => {
                    let x = go(nodes, a, memo, words, words_len)?;
                    let y = go(nodes, b, memo, words, words_len)?;
                    charge_len(x.len().saturating_add(y.len()))?;
                    format!("({x}+{y})")
                }
                scan3::TypeKind::Prod(a, b) => {
                    let x = go(nodes, a, memo, words, words_len)?;
                    let y = go(nodes, b, memo, words, words_len)?;
                    charge_len(x.len().saturating_add(y.len()))?;
                    format!("({x}*{y})")
                }
                scan3::TypeKind::Unit => "1".to_string(),
            }
        };
        if let Some(slot) = memo.get_mut(idx) {
            *slot = Some(s.clone());
        }
        Ok(s)
    }
    budget::reading(|| {
        let n = f.nodes.len();
        let mut memo = vec![None; n];
        let mut words = vec![None; n];
        let mut words_len = 0usize;
        go(&f.nodes, f.root, &mut memo, &mut words, &mut words_len)
    })
}

/// A structure for a message or a vector: its text when that is at most 256
/// characters and holds no word wider than 2^21 bits, else its type root. A
/// type is never expanded to find out. Every reader writes it alike.
///
/// # Errors
/// A refusal by the allowance or the gauge.
pub fn structure_brief(f: &Structure) -> Result<String, String> {
    const LONG: u64 = 1 << 40;
    fn len(
        nodes: &[scan3::TypeEntry],
        idx: usize,
        memo: &mut [Option<u64>],
        memo_len: &mut usize,
        words: &mut [Option<Option<u32>>],
        words_len: &mut usize,
    ) -> Result<u64, String> {
        if let Some(Some(n)) = memo.get(idx) {
            return Ok(*n);
        }
        // The word walk first, so the two walks do not both count this level.
        let wl = word_log(nodes, idx, words, words_len)?;
        charge(1)?;
        let _level = Deeper::program()?;
        let kind = nodes.get(idx).map_or(scan3::TypeKind::Unit, |e| e.kind);
        let n = if matches!(kind, scan3::TypeKind::Unit) {
            1
        } else if let Some(n) = wl {
            if n <= MAX_WORD_LOG {
                1u64.checked_shl(n).map_or(LONG, |w| (w.to_string().len() as u64).saturating_add(1))
            } else {
                LONG
            }
        } else {
            match kind {
                scan3::TypeKind::Sum(a, b) | scan3::TypeKind::Prod(a, b) => 3u64
                    .saturating_add(len(nodes, a, memo, memo_len, words, words_len)?)
                    .saturating_add(len(nodes, b, memo, memo_len, words, words_len)?)
                    .min(LONG),
                scan3::TypeKind::Unit => 1,
            }
        };
        if let Some(slot) = memo.get_mut(idx) {
            if slot.is_none() {
                *memo_len = memo_len.saturating_add(1);
            }
            *slot = Some(n);
        }
        Ok(n)
    }
    budget::reading(|| {
        let cap = f.nodes.len();
        let mut memo = vec![None; cap];
        let mut words = vec![None; cap];
        let (mut memo_len, mut words_len) = (0usize, 0usize);
        let n = len(&f.nodes, f.root, &mut memo, &mut memo_len, &mut words, &mut words_len)?;
        // A type given alone measures by its distinct parts.
        budget::measure(|m| m.text = m.text.saturating_add(memo_len.saturating_add(words_len) as u64));
        if n <= 256 {
            structure_text(f)
        } else {
            Ok(format!("the type of root {}", hex(&f.tmr())))
        }
    })
}

// ---------------------------------------------------------------------------
// Values

/// Reads a JSON value of a type into its bits, in Simplicity's compact
/// encoding: a sum is one bit (0 left, 1 right) then its arm, a product is its
/// first element then its second, unit is nothing.
///
/// # Errors
/// When the JSON is not a value of the type.
pub fn value_bits(t: &Ty, v: &Value) -> Result<Vec<bool>, String> {
    budget::reading(|| {
        let mut out = Vec::new();
        put_value(t, v, &mut out)?;
        Ok(out)
    })
}

fn put_value(t: &Ty, v: &Value, out: &mut Vec<bool>) -> Result<(), String> {
    charge(1)?;
    let _level = Deeper::written()?;
    let bad = || format!("a value is not of type {t}");
    match t {
        Ty::Word(n) if *n <= 4 => {
            let x = v.as_u64().filter(|x| *x < (1 << n)).ok_or_else(bad)?;
            for i in (0..*n).rev() {
                out.push((x >> i) & 1 == 1);
            }
        }
        Ty::Word(n) => put_hex(v, (*n / 8) as usize, out).map_err(|_| bad())?,
        Ty::Pubkey => put_hex(v, 32, out).map_err(|_| bad())?,
        Ty::Signature => put_hex(v, 64, out).map_err(|_| bad())?,
        Ty::Bool => out.push(v.as_bool().ok_or_else(bad)?),
        Ty::Tuple(items) if items.is_empty() => {
            if !v.is_null() {
                return Err(bad());
            }
        }
        Ty::Tuple(items) => {
            let arr = v.as_array().filter(|a| a.len() == items.len()).ok_or_else(bad)?;
            for (t, x) in items.iter().zip(arr) {
                put_value(t, x, out)?;
            }
        }
        Ty::Array(t1, n) => {
            let arr = v.as_array().filter(|a| a.len() == *n).ok_or_else(bad)?;
            for x in arr {
                put_value(t1, x, out)?;
            }
        }
        Ty::Either(a, b) => {
            let (k, x) = single_entry(v).ok_or_else(bad)?;
            match k {
                "left" => {
                    out.push(false);
                    put_value(a, x, out)?;
                }
                "right" => {
                    out.push(true);
                    put_value(b, x, out)?;
                }
                _ => return Err(bad()),
            }
        }
        Ty::Option(a) => {
            let (k, x) = single_entry(v).ok_or_else(bad)?;
            match k {
                "none" if x.is_null() => out.push(false),
                "some" => {
                    out.push(true);
                    put_value(a, x, out)?;
                }
                _ => return Err(bad()),
            }
        }
    }
    Ok(())
}

fn single_entry(v: &Value) -> Option<(&str, &Value)> {
    let m = v.as_object()?;
    if m.len() != 1 {
        return None;
    }
    m.iter().next().map(|(k, x)| (k.as_str(), x))
}

fn put_hex(v: &Value, width: usize, out: &mut Vec<bool>) -> Result<(), String> {
    let s = v.as_str().ok_or("not a string")?;
    charge_len(s.len().min(width.saturating_mul(2).saturating_add(2)))?;
    let bytes = unhex_exact(s, width)?;
    charge_len(bytes.len().saturating_mul(8))?;
    for b in bytes {
        for i in (0..8).rev() {
            out.push((b >> i) & 1 == 1);
        }
    }
    Ok(())
}

/// Bits, eight to a byte, as lowercase hex: charged by their number.
fn bits_hex(b: &[bool]) -> Result<String, String> {
    charge_len(b.len())?;
    Ok(hex(&b
        .chunks(8)
        .map(|c| c.iter().fold(0u8, |acc, x| (acc << 1) | u8::from(*x)))
        .collect::<Vec<_>>()))
}

/// Reads bits back into the JSON value of a type: the inverse of [`value_bits`].
///
/// # Errors
/// When the bits run out.
pub fn bits_value(t: &Ty, bits: &[bool], at: &mut usize) -> Result<Value, String> {
    budget::reading(|| bits_value_(t, bits, at))
}

fn take_bits<'b>(bits: &'b [bool], at: &mut usize, n: usize) -> Result<&'b [bool], String> {
    let end = at.checked_add(n).ok_or("the bits run out")?;
    let v = bits.get(*at..end).ok_or("the bits run out")?;
    *at = end;
    Ok(v)
}

fn bits_value_(t: &Ty, bits: &[bool], at: &mut usize) -> Result<Value, String> {
    charge(1)?;
    let _level = Deeper::written()?;
    let one = |at: &mut usize| -> Result<bool, String> {
        take_bits(bits, at, 1)?.first().copied().ok_or_else(|| "the bits run out".to_string())
    };
    Ok(match t {
        Ty::Word(n) if *n <= 4 => {
            let b = take_bits(bits, at, *n as usize)?;
            Value::from(b.iter().fold(0u64, |acc, x| (acc << 1) | u64::from(*x)))
        }
        Ty::Word(n) => Value::from(bits_hex(take_bits(bits, at, *n as usize)?)?),
        Ty::Pubkey => Value::from(bits_hex(take_bits(bits, at, 256)?)?),
        Ty::Signature => Value::from(bits_hex(take_bits(bits, at, 512)?)?),
        Ty::Bool => Value::from(one(at)?),
        Ty::Tuple(items) if items.is_empty() => Value::Null,
        Ty::Tuple(items) => {
            let mut out = Vec::with_capacity(items.len());
            for x in items {
                out.push(bits_value_(x, bits, at)?);
            }
            Value::Array(out)
        }
        Ty::Array(t1, n) => {
            let mut out = Vec::with_capacity(*n);
            for _ in 0..*n {
                out.push(bits_value_(t1, bits, at)?);
            }
            Value::Array(out)
        }
        Ty::Either(a, b) => {
            if one(at)? {
                serde_json::json!({"right": bits_value_(b, bits, at)?})
            } else {
                serde_json::json!({"left": bits_value_(a, bits, at)?})
            }
        }
        Ty::Option(a) => {
            if one(at)? {
                serde_json::json!({"some": bits_value_(a, bits, at)?})
            } else {
                serde_json::json!({"none": null})
            }
        }
    })
}

// ---------------------------------------------------------------------------
// The file

/// A version 3 Simplicity leaf.
#[derive(Debug, Clone)]
pub struct SimplicityLeaf3 {
    pub program: Vec<u8>,
    pub program_b64: String,
    pub cmr: String,
    pub max_cost_wu: u64,
    pub witness: Vec<Witness3>,
    pub witness_nodes: Vec<String>,
}

/// A declared witness of a Simplicity leaf, or a stack item of a tapscript leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness3 {
    pub name: String,
    /// The type string; for a tapscript signature item, `None`.
    pub ty: Option<String>,
    pub source: String,
    pub role: Option<String>,
}

/// A node of a version 3 tree.
#[derive(Debug, Clone)]
pub enum Node3 {
    Branch(Box<Node3>, Box<Node3>),
    Simplicity { name: String, leaf: SimplicityLeaf3 },
    Tapscript { name: String, items: Vec<ScriptItem>, witness: Vec<Witness3> },
    Data { name: String, values: Vec<String> },
}

impl Node3 {
    fn leaves_into<'a>(&'a self, depth: usize, out: &mut Vec<(&'a Node3, usize)>) {
        match self {
            Node3::Branch(a, b) => {
                a.leaves_into(depth.saturating_add(1), out);
                b.leaves_into(depth.saturating_add(1), out);
            }
            leaf => out.push((leaf, depth)),
        }
    }
    /// The leaves, left before right, with their depths. A tree is at most
    /// [`crate::descriptor::MAX_TREE_DEPTH`] deep, so this recursion is too.
    #[must_use]
    pub fn leaves(&self) -> Vec<(&Node3, usize)> {
        let mut out = Vec::new();
        self.leaves_into(0, &mut out);
        out
    }
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match self {
            Node3::Branch(..) => None,
            Node3::Simplicity { name, .. }
            | Node3::Tapscript { name, .. }
            | Node3::Data { name, .. } => Some(name),
        }
    }
}

/// How a path is selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Select {
    pub witness: String,
    pub branch: Vec<String>,
}

/// A path of a version 3 template.
#[derive(Debug, Clone)]
pub struct Path3 {
    pub name: String,
    pub who: String,
    pub effect: String,
    pub leaf: Option<String>,
    pub select: Option<Select>,
    pub signer: Option<String>,
    /// Slot name to `same` or `witness:W`.
    pub continues: Option<BTreeMap<String, String>>,
}

/// A version 3 template, read and checked.
#[derive(Debug, Clone)]
pub struct Template3 {
    pub name: String,
    pub version: u64,
    pub summary: String,
    pub internal_key: String,
    pub key_path: Option<String>,
    pub params: Vec<Param>,
    pub slots: Vec<Param>,
    pub budget: Budget,
    pub tree: Node3,
    pub paths: Vec<Path3>,
}

/// A version 3 descriptor file.
#[derive(Debug, Clone)]
pub struct Descriptor3 {
    pub template: Template3,
    pub template_value: Value,
    pub template_hash: String,
    pub chains: Vec<Chain>,
    /// The descriptor's values and bytes, what a reading of it again (a
    /// walk's) measures it by.
    pub size: u64,
}

type Obj = Map<String, Value>;

/// Where in the file a value is, written out only when a refusal names it.
#[derive(Clone, Copy)]
enum Seg<'a> {
    Root(&'a str),
    Key(&'a str),
    Index(usize),
}

#[derive(Clone, Copy)]
struct At<'a> {
    up: Option<&'a At<'a>>,
    seg: Seg<'a>,
}

impl<'a> At<'a> {
    const fn root(name: &'a str) -> Self {
        At { up: None, seg: Seg::Root(name) }
    }
    fn key(&'a self, k: &'a str) -> At<'a> {
        At { up: Some(self), seg: Seg::Key(k) }
    }
    fn index(&'a self, i: usize) -> At<'a> {
        At { up: Some(self), seg: Seg::Index(i) }
    }
    /// The path's text, charged by its number of parts (a file nests at most
    /// 300 levels).
    fn text(&self) -> String {
        let mut parts = Vec::new();
        let mut cur = Some(self);
        while let Some(a) = cur {
            parts.push(a.seg);
            cur = a.up;
        }
        let _ = charge_len(parts.len());
        let mut s = String::new();
        for p in parts.iter().rev() {
            match p {
                Seg::Root(r) => s.push_str(r),
                Seg::Key(k) => {
                    s.push('.');
                    s.push_str(k);
                }
                Seg::Index(i) => s.push_str(&format!("[{i}]")),
            }
        }
        s
    }
}

impl std::fmt::Display for At<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

fn fields<'v>(v: &'v Value, at: &At, required: &[&str], optional: &[&str]) -> Result<&'v Obj, String> {
    let obj = v.as_object().ok_or_else(|| format!("{at} is not an object"))?;
    charge_len(obj.len().saturating_add(required.len()))?;
    for k in obj.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(format!("{at}: unknown field {k}"));
        }
    }
    for k in required {
        if !obj.contains_key(*k) {
            return Err(format!("{at}: missing field {k}"));
        }
    }
    Ok(obj)
}

fn get<'v>(o: &'v Obj, k: &str, at: &At) -> Result<&'v Value, String> {
    o.get(k).ok_or_else(|| format!("{at}: missing field {k}"))
}

fn string(o: &Obj, k: &str, at: &At) -> Result<String, String> {
    let s = o
        .get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{at}.{k} is not a string"))?;
    charge_len(s.len())?;
    Ok(s.to_string())
}

fn opt_string(o: &Obj, k: &str, at: &At) -> Result<Option<String>, String> {
    match o.get(k) {
        None => Ok(None),
        Some(_) => string(o, k, at).map(Some),
    }
}

fn integer(o: &Obj, k: &str, at: &At) -> Result<u64, String> {
    o.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{at}.{k} is not an integer"))
}

fn array<'a>(o: &'a Obj, k: &str, at: &At) -> Result<&'a Vec<Value>, String> {
    o.get(k)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{at}.{k} is not an array"))
}

/// An array of strings, each one charged by its length.
fn strings(v: &Value, at: &At, what: &str) -> Result<Vec<String>, String> {
    let items = v.as_array().ok_or_else(|| format!("{at} is not an array"))?;
    let mut out = Vec::with_capacity(items.len());
    for x in items {
        charge(1)?;
        let s = x.as_str().ok_or_else(|| format!("{at} holds a value that is not {what}"))?;
        charge_len(s.len())?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn read_param(v: &Value, at: &At) -> Result<Param, String> {
    let o = fields(v, at, &["name", "type", "role", "label"], &[])?;
    Ok(Param {
        name: string(o, "name", at)?,
        ty: string(o, "type", at)?,
        role: string(o, "role", at)?,
        label: string(o, "label", at)?,
    })
}

fn read_witness(v: &Value, at: &At, tapscript: bool) -> Result<Witness3, String> {
    let o = if tapscript {
        fields(v, at, &["name", "source"], &["type", "role", "label"])?
    } else {
        fields(v, at, &["name", "type", "source"], &["role", "label"])?
    };
    if o.contains_key("label") {
        string(o, "label", at)?;
    }
    Ok(Witness3 {
        name: string(o, "name", at)?,
        ty: opt_string(o, "type", at)?,
        source: string(o, "source", at)?,
        role: opt_string(o, "role", at)?,
    })
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c.wrapping_sub(b'A'))),
        b'a'..=b'z' => Some(u32::from(c.wrapping_sub(b'a')).wrapping_add(26)),
        b'0'..=b'9' => Some(u32::from(c.wrapping_sub(b'0')).wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes standard, padded base64, refusing any text that is not exactly
/// what encoding its bytes gives (so one program has one spelling). Charged by
/// its length, twice (the decoding and the re-encoding it is compared with).
///
/// # Errors
/// When it is not.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    crate::budget::utility(|| {
        let bad = || "program is not canonical base64".to_string();
        if (s.len() & 3) != 0 {
            return Err(bad());
        }
        charge_len(s.len())?;
        let b = s.as_bytes();
        let chunks = b.len() / 4;
        let mut out = Vec::with_capacity(chunks.saturating_mul(3));
        for (ci, chunk) in b.chunks(4).enumerate() {
            let last = ci.saturating_add(1) == chunks;
            let mut vals = [0u32; 4];
            let mut pad = 0usize;
            for (i, c) in chunk.iter().enumerate() {
                if *c == b'=' {
                    if !last || i < 2 {
                        return Err(bad());
                    }
                    pad = pad.saturating_add(1);
                    continue;
                }
                if pad > 0 {
                    return Err(bad());
                }
                if let Some(slot) = vals.get_mut(i) {
                    *slot = base64_value(*c).ok_or_else(bad)?;
                }
            }
            let [v0, v1, v2, v3] = vals;
            let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
            out.extend_from_slice(bytes.get(..3usize.saturating_sub(pad)).ok_or_else(bad)?);
        }
        if base64_encode(&out) != s {
            return Err(bad());
        }
        Ok(out)
    })
}

/// Standard, padded base64, charged by its length.
#[must_use]
pub fn base64_encode(b: &[u8]) -> String {
    // Charged to the reading it runs in, or to one of its own; the charge can
    // only refuse past the allowance, which an encoding does not stop at.
    let _ = budget::utility(|| charge_len(b.len()));
    let mut out = String::with_capacity(b.len().div_ceil(3).saturating_mul(4));
    for chunk in b.chunks(3) {
        let at = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = (at(0) << 16) | (at(1) << 8) | at(2);
        for i in 0u32..4 {
            if (i as usize) <= chunk.len() {
                let shift = 18u32.saturating_sub(6u32.saturating_mul(i));
                let c = BASE64.get(((n >> shift) & 63) as usize).copied().unwrap_or(b'=');
                out.push(c as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The items of a tapscript leaf's script.
fn read_items(v: &Value, at: &At) -> Result<Vec<ScriptItem>, String> {
    let items = v.as_array().ok_or_else(|| format!("{at} is not an array"))?;
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        charge(1)?;
        let iat = at.index(i);
        out.push(match item {
            Value::String(s) => {
                let b = crate::descriptor::unhex_any(s).map_err(|e| format!("{iat}: {e}"))?;
                if b.is_empty() {
                    return Err(format!("{iat}: empty"));
                }
                ScriptItem::Bytes(b)
            }
            Value::Object(m) if m.len() == 1 => {
                let Some((k, x)) = m.iter().next() else {
                    return Err(format!("{iat}: an item is hex, {{\"push\": P}} or {{\"num\": P}}"));
                };
                let p = x.as_str().ok_or_else(|| format!("{iat}.{k} is not a string"))?;
                charge_len(p.len())?;
                match k.as_str() {
                    "push" => ScriptItem::Push(p.to_string()),
                    "num" => ScriptItem::Num(p.to_string()),
                    _ => return Err(format!("{iat}: unknown field {k}")),
                }
            }
            _ => return Err(format!("{iat}: an item is hex, {{\"push\": P}} or {{\"num\": P}}")),
        });
    }
    Ok(out)
}

fn read_node(v: &Value, depth: usize, at: &At) -> Result<Node3, String> {
    charge(1)?;
    if depth > MAX_TREE_DEPTH {
        return Err(format!("{at}: the tree is deeper than {MAX_TREE_DEPTH}, over the limit of {MAX_TREE_DEPTH}"));
    }
    let obj = v.as_object().ok_or_else(|| format!("{at} is not an object"))?;
    if obj.contains_key("branch") {
        let o = fields(v, at, &["branch"], &[])?;
        let bat = at.key("branch");
        let c = get(o, "branch", at)?
            .as_array()
            .filter(|a| a.len() == 2)
            .ok_or_else(|| format!("{bat} is not an array of two nodes"))?;
        let (Some(l), Some(r)) = (c.first(), c.get(1)) else {
            return Err(format!("{bat} is not an array of two nodes"));
        };
        return Ok(Node3::Branch(
            Box::new(read_node(l, depth.saturating_add(1), &bat.index(0))?),
            Box::new(read_node(r, depth.saturating_add(1), &bat.index(1))?),
        ));
    }
    charge_len(obj.len())?;
    if let Some(k) = obj
        .keys()
        .find(|k| !["leaf", "simplicity", "tapscript", "data", "witness"].contains(&k.as_str()))
    {
        return Err(format!("{at}: unknown field {k}"));
    }
    if !obj.contains_key("leaf") {
        return Err(format!("{at}: missing field leaf"));
    }
    let kinds: Vec<&str> = ["simplicity", "tapscript", "data"]
        .into_iter()
        .filter(|k| obj.contains_key(*k))
        .collect();
    let [kind] = kinds.as_slice() else {
        return Err(format!(
            "{at}: a leaf has exactly one of simplicity, tapscript and data"
        ));
    };
    let name = string(obj, "leaf", at).map_err(|_| format!("{at}.leaf is not a string"))?;
    match *kind {
        "simplicity" => {
            fields(v, at, &["leaf", "simplicity"], &[])?;
            let sat = at.key("simplicity");
            let o = fields(
                get(obj, "simplicity", at)?,
                &sat,
                &["program", "cmr", "max_cost_wu", "witness", "witness_nodes"],
                &["source", "source_sha256", "compiler"],
            )?;
            if let Some(s) = o.get("source") {
                let s = s.as_str().ok_or_else(|| format!("{sat}.source is not a string"))?;
                charge_len(s.len())?;
                if !crate::descriptor::source_name_ok(s) {
                    return Err(format!(
                        "{sat}: source {s:?} is not a file name of the form <name>.simf beside the descriptor"
                    ));
                }
            }
            if o.contains_key("source_sha256") {
                unhex_exact(&string(o, "source_sha256", &sat)?, 32)
                    .map_err(|e| format!("{sat}.source_sha256: {e}"))?;
            }
            if let Some(c) = o.get("compiler") {
                let cat = sat.key("compiler");
                let co = fields(c, &cat, &["name", "version"], &[])?;
                string(co, "name", &sat)?;
                string(co, "version", &sat)?;
            }
            let program_b64 = string(o, "program", &sat)?;
            // A program's text is checked against the limit before it is decoded.
            if program_b64.len() > MAX_PROGRAM_BYTES.div_ceil(3).saturating_mul(4) {
                return Err(format!(
                    "{sat}: the program is more than {MAX_PROGRAM_BYTES} bytes, over the limit of {MAX_PROGRAM_BYTES}"
                ));
            }
            let cmr = string(o, "cmr", &sat)?;
            unhex_exact(&cmr, 32).map_err(|e| format!("{sat}.cmr: {e}"))?;
            let program = base64_decode(&program_b64).map_err(|e| format!("{sat}: {e}"))?;
            let wat = sat.key("witness");
            let wits = array(o, "witness", &sat)?;
            if wits.len() > MAX_WITNESSES {
                return Err(format!(
                    "leaf {name} declares {} witnesses, more than {MAX_WITNESSES}",
                    wits.len()
                ));
            }
            let mut witness = Vec::with_capacity(wits.len());
            for (i, w) in wits.iter().enumerate() {
                witness.push(read_witness(w, &wat.index(i), false)?);
            }
            let nat = sat.key("witness_nodes");
            let witness_nodes = strings(get(o, "witness_nodes", &sat)?, &nat, "a name")?;
            Ok(Node3::Simplicity {
                name,
                leaf: SimplicityLeaf3 {
                    program,
                    program_b64,
                    cmr,
                    max_cost_wu: integer(o, "max_cost_wu", &sat)?,
                    witness,
                    witness_nodes,
                },
            })
        }
        "tapscript" => {
            let o = fields(v, at, &["leaf", "tapscript", "witness"], &[])?;
            let items = read_items(get(o, "tapscript", at)?, &at.key("tapscript"))?;
            let wat = at.key("witness");
            let wits = array(o, "witness", at)?;
            if wits.len() > MAX_WITNESSES {
                return Err(format!(
                    "leaf {name} declares {} witnesses, more than {MAX_WITNESSES}",
                    wits.len()
                ));
            }
            let mut witness = Vec::with_capacity(wits.len());
            for (i, w) in wits.iter().enumerate() {
                witness.push(read_witness(w, &wat.index(i), true)?);
            }
            Ok(Node3::Tapscript { name, items, witness })
        }
        _ => {
            let o = fields(v, at, &["leaf", "data"], &[])?;
            let values = strings(get(o, "data", at)?, &at.key("data"), "a name")?;
            Ok(Node3::Data { name, values })
        }
    }
}

fn read_path(v: &Value, at: &At) -> Result<Path3, String> {
    let o = fields(
        v,
        at,
        &["name", "who", "effect"],
        &["leaf", "select", "signer", "continues"],
    )?;
    let select = match o.get("select") {
        None => None,
        Some(s) => {
            let sat = at.key("select");
            let so = fields(s, &sat, &["witness", "branch"], &[])?;
            let branch = strings(get(so, "branch", &sat)?, &sat.key("branch"), "a constructor")?;
            Some(Select { witness: string(so, "witness", &sat)?, branch })
        }
    };
    let continues = match o.get("continues") {
        None => None,
        Some(c) => {
            let cat = at.key("continues");
            let co = fields(c, &cat, &["slots"], &[])?;
            let slots = get(co, "slots", &cat)?
                .as_object()
                .ok_or_else(|| format!("{cat}.slots is not an object"))?;
            let mut m = BTreeMap::new();
            for (k, x) in slots {
                charge(1)?;
                let s = x
                    .as_str()
                    .ok_or_else(|| format!("{cat}.slots.{k} is not a string"))?;
                charge_len(k.len().saturating_add(s.len()))?;
                m.insert(k.clone(), s.to_string());
            }
            Some(m)
        }
    };
    Ok(Path3 {
        name: string(o, "name", at)?,
        who: string(o, "who", at)?,
        effect: string(o, "effect", at)?,
        leaf: opt_string(o, "leaf", at)?,
        select,
        signer: opt_string(o, "signer", at)?,
        continues,
    })
}

/// A descriptor given as a JSON value rather than as text is held to what a
/// file within the limits can hold: at most [`crate::descriptor::MAX_JSON_DEPTH`]
/// levels, and at most [`MAX_FILE_BYTES`] values and bytes of strings and
/// keys. Walked without recursion, and stopped as soon as it is over.
/// Returns the values and the bytes, which bound every later pass.
fn value_bounds(v: &Value) -> Result<(usize, usize), String> {
    // An array or object nests one level deeper than the one holding it, as
    // the text's brackets do; a scalar adds no level.
    let mut stack = vec![(v, 1usize)];
    let (mut values, mut bytes) = (0usize, 0usize);
    while let Some((x, depth)) = stack.pop() {
        charge(1)?;
        values = values.saturating_add(1);
        if (x.is_array() || x.is_object()) && depth > crate::descriptor::MAX_JSON_DEPTH {
            return Err(format!(
                "the JSON nests deeper than {} levels",
                crate::descriptor::MAX_JSON_DEPTH
            ));
        }
        match x {
            Value::String(s) => bytes = bytes.saturating_add(s.len()),
            Value::Array(a) => stack.extend(a.iter().map(|y| (y, depth.saturating_add(1)))),
            Value::Object(m) => {
                for (k, y) in m {
                    bytes = bytes.saturating_add(k.len());
                    stack.push((y, depth.saturating_add(1)));
                }
            }
            _ => {}
        }
        if values > MAX_FILE_BYTES || bytes > MAX_FILE_BYTES {
            return Err(format!(
                "the descriptor holds more than a file of {MAX_FILE_BYTES} bytes can, over the limit of {MAX_FILE_BYTES}"
            ));
        }
    }
    budget::measure(|m| m.text = m.text.saturating_add(values.saturating_add(bytes) as u64));
    Ok((values, bytes))
}

impl Descriptor3 {
    /// Reads and checks a version 3 descriptor from its JSON text: the file
    /// rules, the template hash, the names, the tree, the paths, and every
    /// Simplicity program (decoded, rooted, typed and costed).
    ///
    /// # Errors
    /// The first rule the file breaks.
    pub fn parse(text: &str) -> Result<Self, String> {
        budget::reading(|| {
            if text.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "the file is {} bytes, more than the limit of {MAX_FILE_BYTES}",
                    text.len()
                ));
            }
            let value = parse_json(text)?;
            Self::from_value_(&value)
        })
        .map_err(|e| crate::descriptor::cut_refusal(&e))
    }

    /// [`Descriptor3::parse`] of a value already read as JSON, held to the
    /// same limits.
    ///
    /// # Errors
    /// The first rule the file breaks.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        budget::reading(|| Self::from_value_(value))
            .map_err(|e| crate::descriptor::cut_refusal(&e))
    }

    fn from_value_(value: &Value) -> Result<Self, String> {
        let (values, bytes) = value_bounds(value)?;
        check_integers(value, "descriptor")?;
        let root = At::root("descriptor");
        let top = fields(
            value,
            &root,
            &["descriptor", "template", "template_hash", "chains"],
            &["measured"],
        )?;
        let version = integer(top, "descriptor", &root)?;
        if version != DESCRIPTOR_V3 {
            return Err(format!("descriptor version {version} is not 3"));
        }
        let tv = get(top, "template", &root)?;
        printable_value(tv, "template")?;
        let hash = string(top, "template_hash", &root)?;
        let chains_value = get(top, "chains", &root)?;
        let (cv, cb) = value_bounds(chains_value)?;
        charge_len(cv.saturating_add(cb))?;
        let chains: Vec<Chain> =
            serde_json::from_value(chains_value.clone()).map_err(|e| format!("chains: {e}"))?;
        for c in &chains {
            charge(1)?;
            crate::descriptor::check_chain(c)?;
        }
        let tat = At::root("template");
        let t = fields(
            tv,
            &tat,
            &["name", "version", "summary", "internal_key", "params", "slots", "budget", "tree", "paths"],
            &["key_path"],
        )?;
        let bat = tat.key("budget");
        let budget_obj = fields(get(t, "budget", &tat)?, &bat, &["per_witness_byte", "offset", "max"], &[])?;
        let budget = Budget {
            per_witness_byte: integer(budget_obj, "per_witness_byte", &bat)?,
            offset: integer(budget_obj, "offset", &bat)?,
            max: integer(budget_obj, "max", &bat)?,
        };
        let mut params = Vec::new();
        let pat = tat.key("params");
        for (i, p) in array(t, "params", &tat)?.iter().enumerate() {
            params.push(read_param(p, &pat.index(i))?);
        }
        let mut slots = Vec::new();
        let sat = tat.key("slots");
        for (i, p) in array(t, "slots", &tat)?.iter().enumerate() {
            slots.push(read_param(p, &sat.index(i))?);
        }
        let mut paths = Vec::new();
        let qat = tat.key("paths");
        for (i, p) in array(t, "paths", &tat)?.iter().enumerate() {
            paths.push(read_path(p, &qat.index(i))?);
        }
        let template = Template3 {
            name: string(t, "name", &tat)?,
            version: integer(t, "version", &tat)?,
            summary: string(t, "summary", &tat)?,
            internal_key: string(t, "internal_key", &tat)?,
            key_path: opt_string(t, "key_path", &tat)?,
            params,
            slots,
            budget,
            tree: read_node(get(t, "tree", &tat)?, 0, &tat.key("tree"))?,
            paths,
        };
        // The template's canonical text, hashed, and its copy kept: each
        // charged by the values and bytes it holds.
        charge_len(values.saturating_add(bytes))?;
        let computed = template_hash(tv);
        if computed != hash {
            return Err(format!(
                "template_hash is {hash}, the template hashes to {computed}"
            ));
        }
        charge_len(values.saturating_add(bytes))?;
        let size = values.saturating_add(bytes) as u64;
        let d = Descriptor3 { template, template_value: tv.clone(), template_hash: hash, chains, size };
        d.check()?;
        Ok(d)
    }

    /// The version 2 model of the same tree: what an instance's output is
    /// derived from.
    ///
    /// # Errors
    /// A refusal by the allowance.
    pub fn model(&self) -> Result<Model, String> {
        budget::utility(|| {
            // The template is copied into the model: charged by its size.
            charge_len(usize::try_from(self.size).unwrap_or(usize::MAX))?;
            fn conv(n: &Node3) -> Result<Node, String> {
                charge(1)?;
                Ok(match n {
                    Node3::Branch(a, b) => Node::Branch(Box::new(conv(a)?), Box::new(conv(b)?)),
                    Node3::Simplicity { name, leaf } => Node::Simplicity {
                        name: name.clone(),
                        // Version 2's model checks a source name and hash that
                        // version 3 does not require; these stand in for them.
                        program: SimplicityLeaf {
                            source: "program.simf".into(),
                            source_sha256: "00".repeat(32),
                            compiler: crate::descriptor::Compiler {
                                name: String::new(),
                                version: String::new(),
                            },
                            cmr: leaf.cmr.clone(),
                            witness: Vec::new(),
                            max_cost_wu: leaf.max_cost_wu,
                        },
                    },
                    Node3::Tapscript { name, items, .. } => {
                        charge_len(items.len())?;
                        Node::Tapscript { name: name.clone(), items: items.clone() }
                    }
                    Node3::Data { name, values } => {
                        charge_len(values.len())?;
                        Node::Data { name: name.clone(), values: values.clone() }
                    }
                })
            }
            let t = &self.template;
            charge_len(t.params.len().saturating_add(t.slots.len()).saturating_add(t.paths.len()))?;
            Ok(Model {
                internal_key: t.internal_key.clone(),
                key_path: t.key_path.clone(),
                params: t.params.clone(),
                slots: t.slots.clone(),
                budget: t.budget,
                tree: conv(&t.tree)?,
                paths: t
                    .paths
                    .iter()
                    .map(|p| Path2 {
                        name: p.name.clone(),
                        who: p.who.clone(),
                        effect: p.effect.clone(),
                        leaf: p.leaf.clone(),
                    })
                    .collect(),
            })
        })
    }

    #[allow(clippy::too_many_lines)]
    fn check(&self) -> Result<(), String> {
        let t = &self.template;
        let count = t.tree.leaves().len();
        if count > MAX_LEAVES {
            return Err(format!("the tree has {count} leaves, more than the limit of {MAX_LEAVES}"));
        }
        // Version 2's rules on the tree, parameters, slots, roles and paths.
        // Its witness rules are version 2's and are replaced below, so the
        // model is checked with every witness list empty.
        self.model()?.check()?;
        if t.budget != SEQUENTIA_BUDGET {
            return Err(format!(
                "budget {:?} is not the rule a Sequentia node applies, {SEQUENTIA_BUDGET:?}",
                t.budget
            ));
        }
        let leaves = t.tree.leaves();
        charge_len(leaves.len())?;

        // The programs together, before any is decoded.
        let mut together = 0usize;
        for (leaf, _) in &leaves {
            if let Node3::Simplicity { leaf, .. } = leaf {
                together = together.saturating_add(leaf.program.len());
            }
        }
        if together > MAX_PROGRAMS_BYTES {
            return Err(format!(
                "the programs are {together} bytes together, more than the limit of {MAX_PROGRAMS_BYTES}"
            ));
        }

        // Names.
        let mut all = BTreeSet::new();
        let mut named: Vec<(&str, &str)> = Vec::new();
        named.extend(t.params.iter().map(|p| (p.name.as_str(), "parameter")));
        named.extend(t.slots.iter().map(|p| (p.name.as_str(), "slot")));
        named.extend(t.paths.iter().map(|p| (p.name.as_str(), "path")));
        for (l, _) in &leaves {
            named.push((l.name().unwrap_or(""), "leaf"));
        }
        for (n, what) in &named {
            check_name(n, what)?;
            if !all.insert(*n) {
                return Err(format!(
                    "{n} names two of the template's parameters, slots, paths and leaves"
                ));
            }
        }
        let fields_by_name: BTreeMap<&str, (&Param, bool)> = t
            .params
            .iter()
            .map(|p| (p.name.as_str(), (p, false)))
            .chain(t.slots.iter().map(|p| (p.name.as_str(), (p, true))))
            .collect();

        // Every witness, in every leaf.
        let mut seen: BTreeMap<&str, (Option<&str>, &str)> = BTreeMap::new();
        for (leaf, _) in &leaves {
            let (lname, wits, tapscript) = match leaf {
                Node3::Simplicity { name, leaf } => (name.as_str(), &leaf.witness, false),
                Node3::Tapscript { name, witness, .. } => (name.as_str(), witness, true),
                _ => continue,
            };
            if wits.len() > MAX_WITNESSES {
                return Err(format!(
                    "leaf {lname} declares {} witnesses, more than {MAX_WITNESSES}",
                    wits.len()
                ));
            }
            let by_name: BTreeMap<&str, &Witness3> = wits.iter().map(|w| (w.name.as_str(), w)).collect();
            let mut here = BTreeSet::new();
            for w in wits {
                charge(1)?;
                check_name(&w.name, "witness")?;
                if !here.insert(w.name.as_str()) {
                    return Err(format!("leaf {lname}: witness {} is named twice", w.name));
                }
                if let Some(r) = &w.role {
                    if !ROLES.contains(&r.as_str()) {
                        return Err(format!("leaf {lname}: witness {}: role {r} is not allowed", w.name));
                    }
                }
                check_witness_source(&fields_by_name, lname, w, &by_name, tapscript)?;
                let from_instance = w.source.starts_with("param:") || w.source.starts_with("slot:");
                if !from_instance && all.contains(w.name.as_str()) {
                    return Err(format!(
                        "leaf {lname}: witness {} is a name of the template",
                        w.name
                    ));
                }
                match seen.get(w.name.as_str()) {
                    Some((ty, src)) if (*ty, *src) != (w.ty.as_deref(), w.source.as_str()) => {
                        return Err(format!(
                            "witness {} differs between leaves in type or source",
                            w.name
                        ))
                    }
                    _ => {
                        seen.insert(&w.name, (w.ty.as_deref(), &w.source));
                    }
                }
            }
            if let Node3::Tapscript { items, .. } = leaf {
                check_signature_pushes(lname, items, wits)?;
            }
        }

        // Every Simplicity program.
        for (leaf, _) in &leaves {
            if let Node3::Simplicity { name, leaf } = leaf {
                check_program(leaf).map_err(|e| format!("leaf {name}: {e}"))?;
            }
        }

        // The paths.
        let leaf_by_name: BTreeMap<&str, &Node3> =
            leaves.iter().filter_map(|(l, _)| l.name().map(|n| (n, *l))).collect();
        let mut by_leaf: BTreeMap<&str, Vec<&Path3>> = BTreeMap::new();
        for p in &t.paths {
            charge(1)?;
            if let Some(l) = &p.leaf {
                by_leaf.entry(l.as_str()).or_default().push(p);
            } else if p.select.is_some() || p.signer.is_some() || p.continues.is_some() {
                return Err(format!(
                    "path {}: the key path has no select, signer or continues",
                    p.name
                ));
            }
        }
        for (lname, paths) in &by_leaf {
            let leaf = leaf_by_name
                .get(lname)
                .copied()
                .ok_or_else(|| format!("path names leaf {lname}, which the tree does not hold"))?;
            let wits: &[Witness3] = match leaf {
                Node3::Simplicity { leaf, .. } => &leaf.witness,
                Node3::Tapscript { witness, .. } => witness,
                _ => return Err(format!("leaf {lname} is not a Simplicity or tapscript leaf")),
            };
            let by_name: BTreeMap<&str, &Witness3> = wits.iter().map(|w| (w.name.as_str(), w)).collect();
            check_selects(lname, paths, &by_name)?;
            for p in paths {
                charge(1)?;
                if let Some(s) = &p.signer {
                    check_signer(p, s, leaf, &by_name)?;
                }
                if let Some(c) = &p.continues {
                    check_continues(t, p, c, &by_name)?;
                }
            }
        }
        Ok(())
    }
}

fn check_witness_source(
    fields_by_name: &BTreeMap<&str, (&Param, bool)>,
    lname: &str,
    w: &Witness3,
    wits: &BTreeMap<&str, &Witness3>,
    tapscript: bool,
) -> Result<(), String> {
    let field = |n: &str| fields_by_name.get(n).copied();
    let param = |n: &str| field(n).filter(|(_, slot)| !slot).map(|(p, _)| p);
    let bad = |why: String| Err(format!("leaf {lname}: witness {}: {why}", w.name));
    if tapscript {
        if let Some(k) = w.source.strip_prefix("signature:bip341_default:") {
            if w.ty.is_some() {
                return bad("a signature item has no type".into());
            }
            return match param(k) {
                Some(p) if p.ty == "Pubkey" => Ok(()),
                _ => bad(format!("{k} is no Pubkey parameter")),
            };
        }
        if w.source == "spender" {
            let ty = w.ty.as_deref().unwrap_or("");
            let n = ty
                .strip_prefix("bytes<")
                .and_then(|r| r.strip_suffix('>'))
                .filter(|d| !d.is_empty() && d.len() <= 4 && !d.starts_with('0') && d.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|d| d.parse::<usize>().ok());
            return match n {
                Some(n) if (1..=MAX_TAPSCRIPT_ITEM).contains(&n) => Ok(()),
                Some(n) => bad(format!("bytes<{n}> is over the limit of 80 bytes")),
                None => bad(format!("type {ty:?} is not bytes<n>")),
            };
        }
        return bad(format!(
            "source {} is not one the specification lists",
            w.source
        ));
    }
    let ty_s = w.ty.as_deref().ok_or_else(|| format!("leaf {lname}: witness {}: a Simplicity witness has a type", w.name))?;
    let ty = parse_type_(ty_s).map_err(|e| format!("leaf {lname}: witness {}: {e}", w.name))?;
    if let Some(r) = &w.role {
        if r == "pubkey" && ty != Ty::Pubkey {
            return bad("a pubkey is of type Pubkey".into());
        }
        if r == "sequence" && ty != Ty::Word(32) {
            return bad("a sequence is of type u32".into());
        }
    }
    for (prefix, is_slot) in [("param:", false), ("slot:", true)] {
        if let Some(n) = w.source.strip_prefix(prefix) {
            let kind = if is_slot { "slot" } else { "parameter" };
            return match field(n) {
                Some((p, s)) if s == is_slot => {
                    if w.name != n {
                        bad(format!("it takes {prefix}{n} and so is named {n}"))
                    } else if p.ty != ty_s {
                        bad(format!("type {ty_s} is not the {kind}'s {}", p.ty))
                    } else {
                        Ok(())
                    }
                }
                _ => bad(format!("{n} is no {kind}")),
            };
        }
    }
    if w.source == "spender" {
        return Ok(());
    }
    if let Some(rest) = w.source.strip_prefix("signature:sig_all_hash:") {
        if ty != Ty::Signature {
            return bad("a signature is of type Signature, by a Pubkey parameter".into());
        }
        if let Some(key) = rest.strip_prefix("spender:") {
            return if wits
                .get(key)
                .is_some_and(|k| k.source == "spender" && k.ty.as_deref() == Some("Pubkey"))
            {
                Ok(())
            } else {
                bad(format!("{key} is no spender witness of type Pubkey"))
            };
        }
        return match param(rest) {
            Some(p) if p.ty == "Pubkey" => Ok(()),
            Some(_) => bad("a signature is of type Signature, by a Pubkey parameter".into()),
            None => bad(format!("{rest} is no parameter")),
        };
    }
    bad(format!(
        "source {} is not one the specification lists",
        w.source
    ))
}

fn check_signature_pushes(lname: &str, items: &[ScriptItem], wits: &[Witness3]) -> Result<(), String> {
    // The parameters pushed right before a signature opcode, once.
    let mut pushed: BTreeSet<&str> = BTreeSet::new();
    for pair in items.windows(2) {
        charge(1)?;
        if let [ScriptItem::Push(p), ScriptItem::Bytes(b)] = pair {
            if matches!(b.first(), Some(0xac | 0xad | 0xba)) {
                pushed.insert(p.as_str());
            }
        }
    }
    for w in wits {
        charge(1)?;
        let Some(k) = w.source.strip_prefix("signature:bip341_default:") else {
            continue;
        };
        if !pushed.contains(k) {
            return Err(format!(
                "leaf {lname}: witness {}: {k} is not pushed right before a signature opcode",
                w.name
            ));
        }
    }
    Ok(())
}

/// The constructors a step may take on a type, and the type it moves to.
fn select_step<'a>(t: &'a Ty, c: &str) -> Option<&'a Ty> {
    match (t, c) {
        (Ty::Either(a, _), "left") | (Ty::Option(a), "some") => Some(a),
        (Ty::Either(_, b), "right") => Some(b),
        (Ty::Option(_), "none") | (Ty::Bool, "false" | "true") => Some(&UNIT_TY),
        _ => None,
    }
}

fn constructors(t: &Ty) -> Option<[&'static str; 2]> {
    match t {
        Ty::Either(..) => Some(["left", "right"]),
        Ty::Option(..) => Some(["none", "some"]),
        Ty::Bool => Some(["false", "true"]),
        _ => None,
    }
}

/// True when the branch prefixes cover every value of `t` exactly once.
/// Each call visits the prefixes it is given; the recursion follows a
/// written type, at most 64 levels.
fn partitions(t: &Ty, prefixes: &[&[String]]) -> Result<bool, String> {
    charge_len(prefixes.len().max(1))?;
    let _level = Deeper::written()?;
    if prefixes.iter().any(|p| p.is_empty()) {
        return Ok(prefixes.len() == 1);
    }
    let Some(cs) = constructors(t) else { return Ok(false) };
    for c in cs {
        let tails: Vec<&[String]> = prefixes
            .iter()
            .filter_map(|p| p.split_first())
            .filter(|(h, _)| h.as_str() == c)
            .map(|(_, rest)| rest)
            .collect();
        let Some(next) = select_step(t, c) else { return Ok(false) };
        if tails.is_empty() || !partitions(next, &tails)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn check_selects(lname: &str, paths: &[&Path3], wits: &BTreeMap<&str, &Witness3>) -> Result<(), String> {
    if let [one] = paths {
        if one.select.is_some() {
            return Err(format!(
                "path {}: select is refused on a path whose leaf has one path",
                one.name
            ));
        }
        return Ok(());
    }
    // The selecting witness's type is read once, whatever the number of paths.
    let mut chosen: Option<(&str, Ty)> = None;
    let mut prefixes: Vec<&[String]> = Vec::with_capacity(paths.len());
    for p in paths {
        charge(1)?;
        let s = p.select.as_ref().ok_or_else(|| {
            format!(
                "path {}: select is required, since leaf {lname} has more than one path",
                p.name
            )
        })?;
        let w = wits
            .get(s.witness.as_str())
            .filter(|w| w.source == "spender" && w.ty.is_some())
            .ok_or_else(|| {
                format!(
                    "path {}: select names {}, which is no spender witness of leaf {lname}",
                    p.name, s.witness
                )
            })?;
        if chosen.is_none() {
            chosen = Some((w.name.as_str(), parse_type_(w.ty.as_deref().unwrap_or(""))?));
        }
        let Some((name, wt)) = &chosen else { continue };
        if *name != w.name {
            return Err(format!(
                "leaf {lname}: its paths select by more than one witness ({name}, {})",
                w.name
            ));
        }
        let mut cur = wt;
        for c in &s.branch {
            charge(1)?;
            cur = select_step(cur, c).ok_or_else(|| {
                format!(
                    "path {}: select step {c} does not apply to type {cur}",
                    p.name
                )
            })?;
        }
        prefixes.push(s.branch.as_slice());
    }
    let Some((witness, ty)) = &chosen else { return Ok(()) };
    if !partitions(ty, &prefixes)? {
        return Err(format!(
            "leaf {lname}: the paths' selects do not partition the type of {witness}: some value matches none or two"
        ));
    }
    Ok(())
}

fn check_signer(p: &Path3, s: &str, leaf: &Node3, wits: &BTreeMap<&str, &Witness3>) -> Result<(), String> {
    let w = wits.get(s).ok_or_else(|| {
        format!("path {}: signer {s} names no witness of its leaf", p.name)
    })?;
    match leaf {
        Node3::Simplicity { .. } => {
            if let Some(rest) = w.source.strip_prefix("signature:sig_all_hash:") {
                if let Some(key) = rest.strip_prefix("spender:") {
                    let ok = wits
                        .get(key)
                        .is_some_and(|k| k.source == "spender" && k.ty.as_deref() == Some("Pubkey"));
                    if !ok {
                        return Err(format!(
                            "path {}: signer {s}: {key} is no spender witness of type Pubkey",
                            p.name
                        ));
                    }
                }
                Ok(())
            } else {
                Err(format!(
                    "path {}: signer {s} is not a signature witness (signature:sig_all_hash:...)",
                    p.name
                ))
            }
        }
        Node3::Tapscript { .. } => {
            if w.source.starts_with("signature:bip341_default:") {
                Ok(())
            } else {
                Err(format!(
                    "path {}: signer {s} is not a signature item (signature:bip341_default:...)",
                    p.name
                ))
            }
        }
        _ => Err(format!("path {}: a path spends a Simplicity or tapscript leaf", p.name)),
    }
}

fn check_continues(
    t: &Template3,
    p: &Path3,
    c: &BTreeMap<String, String>,
    wits: &BTreeMap<&str, &Witness3>,
) -> Result<(), String> {
    charge_len(t.slots.len().saturating_add(c.len()))?;
    let want: BTreeMap<&str, &str> = t.slots.iter().map(|s| (s.name.as_str(), s.ty.as_str())).collect();
    let got: BTreeSet<&str> = c.keys().map(String::as_str).collect();
    if !want.keys().copied().eq(got.iter().copied()) {
        return Err(format!(
            "path {}: continues lists {}; it lists every slot of the template, {}",
            crate::descriptor::brief(&p.name, 64),
            crate::descriptor::names_brief(got.iter().copied()),
            crate::descriptor::names_brief(want.keys().copied())
        ));
    }
    for (slot, how) in c {
        charge(1)?;
        if how == "same" {
            continue;
        }
        let Some(w) = how.strip_prefix("witness:") else {
            return Err(format!(
                "path {}: continues {slot}: {how} is not same or witness:W",
                p.name
            ));
        };
        let decl = wits.get(w).ok_or_else(|| {
            format!("path {}: continues {slot}: {w} is no witness of its leaf", p.name)
        })?;
        let slot_ty = want.get(slot.as_str()).copied().unwrap_or("");
        let wty = decl.ty.as_deref().unwrap_or("");
        // A type the grammar refuses is not the slot's; a refusal by the
        // allowance or the gauge is the reading's, and stops it.
        let parsed = |t: &str| match parse_type_(t) {
            Ok(x) => Ok(Some(x)),
            Err(e) if is_budget_refusal(&e) => Err(e),
            Err(_) => Ok(None),
        };
        let same = wty == slot_ty || (decl.ty.is_some() && {
            let a = parsed(wty)?;
            a.is_some() && a == parsed(slot_ty)?
        });
        if !same {
            return Err(format!(
                "path {}: continues {slot}: witness {w} is of type {wty}, not the slot's {slot_ty}",
                p.name
            ));
        }
    }
    Ok(())
}

/// Whether a refusal is the allowance's or the gauge's: the reading's own,
/// which no caller may read as anything else.
fn is_budget_refusal(e: &str) -> bool {
    e.contains("steps, over the limit of") || e.contains("the reading nests more than")
}

// ---------------------------------------------------------------------------
// Programs

/// The one hidden node a committed program may hold: the commitment root of a
/// `fail` node with zero entropy, as the compiler writes the arm an `unwrap`
/// never takes. Revealing it gives a `fail`, which no spend can run.
#[must_use]
pub fn fail_root() -> simplicityhl::simplicity::Cmr {
    simplicityhl::simplicity::Cmr::fail(simplicityhl::simplicity::FailEntropy::ZERO)
}

/// What decoding a program gives.
#[derive(Debug, Clone)]
pub struct ProgramFacts {
    pub cmr: String,
    /// Each witness node's type, in the order the encoding lists them.
    pub witness_types: Vec<Structure>,
    /// The cost bound of the cost program, in milli weight units: what
    /// `max_cost_wu` is (rounded up to weight units).
    pub cost_milli: u64,
    /// The bound of the committed program itself with each `fail` costing
    /// nothing, as simplicity-lang computes it: never smaller, and not
    /// `max_cost_wu`. Kept for the vectors that show the difference.
    pub fail_at_zero_milli: u64,
}

/// A program's root (hex), its cost bound, and for a committed program its
/// cost program encoded with the hidden nodes it holds.
pub type CostFacts = (String, u64, Option<(Vec<u8>, usize)>);

/// A program's facts for the parity check against the node's own library
/// (`parity/check_costs.py`): its root and cost bound, and, for a committed
/// program, its cost program encoded and the hidden nodes it holds. With
/// witness data, the program is a spend's pruned program, its cost its own.
///
/// # Errors
/// The reader's refusal.
#[doc(hidden)]
pub fn cost_facts(program: &[u8], witness: Option<&[u8]>) -> Result<CostFacts, String> {
    budget::reading(|| {
        let _term = budget::term(budget::Term::Program);
        match witness {
            Some(w) => {
                let undecodable = |e: String| format!("the pruned program does not decode: {e}");
                if w.len() > MAX_WITNESS_DATA {
                    return Err(format!(
                        "the spend's witness data is {} bytes, more than the limit of {MAX_WITNESS_DATA}",
                        w.len()
                    ));
                }
                let pruned = decode_any(program, true).map_err(undecodable)?;
                let cost = scan3::bound_of(&pruned)?;
                read_spend_witness(&pruned, w).map_err(undecodable)?;
                charge(32)?;
                Ok((hex(pruned.root_cmr().as_ref()), cost, None))
            }
            None => {
                let decoded = decode_any(program, false)?;
                let (cost, cp, hidden) = scan3::cost_program_encoded(&decoded)?;
                charge(32)?;
                Ok((hex(decoded.root_cmr().as_ref()), cost, Some((cp, hidden))))
            }
        }
    })
}

/// Decodes a committed program, or a spend's pruned program (`spend`), without
/// witness data, using the reader's own bounded scan, canonical-order check,
/// type inference, Merkle roots, witness bit-width checks and sharing check.
fn decode_any(bytes: &[u8], spend: bool) -> Result<scan3::DecodedProgram, String> {
    scan3::decode_with_bounds(
        bytes,
        !spend,
        !spend,
        spend,
        &scan3::ForeignProgramBounds::DEFAULT,
    )
    .map_err(|e| e.to_string())
}

/// Reads each witness node's value of a spend's pruned program from its
/// witness data, in the order the encoding lists the nodes, without building
/// a value (typeSkip), and checks the program's sharing with those values.
/// Returns each witness node's bits, indexed by node position.
fn read_spend_witness(
    pruned: &scan3::DecodedProgram,
    witness: &[u8],
) -> Result<Vec<Option<Vec<bool>>>, String> {
    scan3::read_witness_and_check_sharing(pruned, witness, budget::ALLOWANCE)
        .map(|(values, _)| values)
        .map_err(|e| e.to_string())
}

/// Decodes a program and reads its root, its witness nodes' types and its
/// costs.
///
/// # Errors
/// Says why.
pub fn read_program(bytes: &[u8]) -> Result<ProgramFacts, String> {
    budget::reading(|| {
        let _term = budget::term(budget::Term::Program);
        let decoded = decode_any(bytes, false)?;
        let cost_milli = scan3::cost_program_milli(&decoded)?;
        let fail_at_zero_milli = scan3::bound_of(&decoded)?;
        let witness_types = decoded.witness_types();
        charge(32)?;
        Ok(ProgramFacts {
            cmr: hex(decoded.root_cmr().as_ref()),
            witness_types,
            cost_milli,
            fail_at_zero_milli,
        })
    })
}

/// `max_cost_wu`: the cost bound in weight units, rounded up.
#[must_use]
pub fn milli_to_wu(milli: u64) -> u64 {
    milli.div_ceil(1000)
}

fn check_program(leaf: &SimplicityLeaf3) -> Result<(), String> {
    // Decode (refusing a node chain or a type too deep or a witness node too
    // wide), count the written leaves of the witness nodes in all, compare
    // the types, and only then cost the program.
    let _term = budget::term(budget::Term::Program);
    let decoded = decode_any(&leaf.program, false)?;
    let witness_types = decoded.witness_types();
    charge(32)?;
    let cmr = hex(decoded.root_cmr().as_ref());
    if cmr != leaf.cmr {
        return Err(format!(
            "cmr is {}, the program's commitment root is {cmr}",
            leaf.cmr
        ));
    }
    if witness_types.len() != leaf.witness_nodes.len() {
        return Err(format!(
            "witness_nodes lists {} names, the program has {} witness nodes",
            leaf.witness_nodes.len(),
            witness_types.len()
        ));
    }
    let declared: BTreeMap<&str, &Witness3> =
        leaf.witness.iter().map(|w| (w.name.as_str(), w)).collect();
    // Each name's written type read once, and the leaves of every node's
    // written type counted in all, before any is compared.
    let mut written: BTreeMap<&str, (Ty, u64)> = BTreeMap::new();
    let mut total = 0u64;
    for (i, n) in leaf.witness_nodes.iter().enumerate() {
        charge(1)?;
        let w = declared.get(n.as_str()).ok_or_else(|| {
            format!("witness_nodes[{i}] names {n}, which is no declared witness")
        })?;
        if !written.contains_key(n.as_str()) {
            let t = parse_type_(w.ty.as_deref().unwrap_or(""))?;
            let c = leaf_count_(&t)?;
            written.insert(n.as_str(), (t, c));
        }
        total = total.saturating_add(written.get(n.as_str()).map_or(0, |x| x.1));
        if total > MAX_TYPE_LEAVES {
            return Err(format!(
                "the leaf's witness nodes have more than {MAX_TYPE_LEAVES} leaves in all, over the limit of {MAX_TYPE_LEAVES}"
            ));
        }
    }
    let mut structures: BTreeMap<&str, Structure> = BTreeMap::new();
    for (i, (n, ty)) in leaf.witness_nodes.iter().zip(&witness_types).enumerate() {
        charge(1)?;
        let want = match structures.get(n.as_str()) {
            Some(s) => s.clone(),
            None => {
                let t = written.get(n.as_str()).map(|x| &x.0).ok_or("a name's type was not read")?;
                let s = structure_(t)?;
                structures.insert(n.as_str(), s.clone());
                s
            }
        };
        if want.tmr() != ty.tmr() {
            let brief = structure_brief(ty)?;
            let declared_ty = declared.get(n.as_str()).and_then(|w| w.ty.as_deref()).unwrap_or("");
            return Err(format!(
                "witness node {i} ({n}) is of type {brief}, not the structure of {declared_ty}"
            ));
        }
    }
    let named: BTreeSet<&str> = leaf.witness_nodes.iter().map(String::as_str).collect();
    for w in &leaf.witness {
        charge(1)?;
        let from_instance = w.source.starts_with("param:") || w.source.starts_with("slot:");
        if !from_instance && !named.contains(w.name.as_str()) {
            return Err(format!(
                "witness {} is declared and names no witness node",
                w.name
            ));
        }
    }
    let cost_milli = scan3::cost_program_milli(&decoded)?;
    let wu = milli_to_wu(cost_milli);
    if wu != leaf.max_cost_wu {
        return Err(format!(
            "max_cost_wu is {}, the program's cost bound is {wu}",
            leaf.max_cost_wu
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The forms a wallet reads

/// The four readable forms, by name.
pub const FORMS: [&str; 4] = [
    "key-alone-tapscript",
    "key-alone-simplicity",
    "lock-time-then-key",
    "relative-lock-then-key",
];

/// The form a leaf is read in, or `None` when it is unreadable. `values`
/// are the instance's parameter values, when known: a lock time's form
/// depends on its value (a `height` below 500,000,000, a `time` at or above,
/// never 0). Called on its own, it is a reading of its own, charged by the
/// leaves and parameters it looks through.
///
/// # Errors
/// A refusal by the allowance.
pub fn readable_form(
    t: &Template3,
    leaf_name: &str,
    values: Option<&BTreeMap<String, String>>,
) -> Result<Option<&'static str>, String> {
    budget::utility(|| {
        let leaves = t.tree.leaves();
        // Each leaf looked at, and each parameter once per key or number it
        // looks up (at most three), the tree once more for a sibling.
        charge_len(leaves.len().saturating_mul(2).saturating_add(t.params.len().saturating_mul(3)))?;
        Ok(readable_form_(t, &leaves, leaf_name, values))
    })
}

fn readable_form_(
    t: &Template3,
    leaves: &[(&Node3, usize)],
    leaf_name: &str,
    values: Option<&BTreeMap<String, String>>,
) -> Option<&'static str> {
    let [form_tap, form_simplicity, form_time, form_sequence] = FORMS;
    let is_key = |k: &str| {
        t.params
            .iter()
            .any(|p| p.name == k && p.ty == "Pubkey" && p.role == "pubkey")
    };
    let param = |k: &str| t.params.iter().find(|p| p.name == k);
    let leaf = leaves.iter().map(|(l, _)| *l).find(|l| l.name() == Some(leaf_name))?;
    match leaf {
        Node3::Tapscript { items, .. } => {
            use ScriptItem::{Bytes, Num, Push};
            match items.as_slice() {
                [Push(k), Bytes(b)] if b == &[0xac] && is_key(k) => Some(form_tap),
                [Num(n), Bytes(op), Push(k), Bytes(b)] if b == &[0xac] && is_key(k) => {
                    let p = param(n).filter(|p| p.ty == "u32")?;
                    if op == &[0xb1, 0x75] && (p.role == "height" || p.role == "time") {
                        if let Some(v) = values.and_then(|m| m.get(n)) {
                            let x = u32::from_str_radix(v, 16).ok()?;
                            let ok = x != 0
                                && ((p.role == "height" && x < 500_000_000)
                                    || (p.role == "time" && x >= 500_000_000));
                            if !ok {
                                return None;
                            }
                        }
                        Some(form_time)
                    } else if op == &[0xb2, 0x75] && p.role == "sequence" {
                        Some(form_sequence)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        Node3::Simplicity { leaf: l, .. } => {
            if l.cmr != ONE_KEY_ROOT {
                return None;
            }
            // In a branch with a data leaf whose only value is a key. The
            // tree is at most 32 deep, so this recursion is too.
            fn sibling<'a>(n: &'a Node3, name: &str) -> Option<&'a Node3> {
                if let Node3::Branch(a, b) = n {
                    if a.name() == Some(name) {
                        return Some(b);
                    }
                    if b.name() == Some(name) {
                        return Some(a);
                    }
                    return sibling(a, name).or_else(|| sibling(b, name));
                }
                None
            }
            match sibling(&t.tree, leaf_name) {
                Some(Node3::Data { values: v, .. }) => match v.as_slice() {
                    [one] if is_key(one) => Some(form_simplicity),
                    _ => None,
                },
                _ => None,
            }
        }
        _ => None,
    }
}

/// What a leaf is, as its script or program, and an instance's values, show
/// it: one of a closed list, never a bare "unknown". A lock is what the
/// script enforces with the value given (BIP65 for `OP_CHECKLOCKTIMEVERIFY`,
/// BIP68 and BIP112 for `OP_CHECKSEQUENCEVERIFY`), whatever role the
/// template gives the value; a key is a `Pubkey` parameter of role `pubkey`.
///
/// Every variant is non-exhaustive, so code outside this crate matches a
/// kind (`LeafKind::Unknown { .. }`) but cannot make one: a kind is made only
/// by [`leaf_kind`].
///
/// ```compile_fail
/// let _ = sequentia_contracts::descriptor3::LeafKind::KeyAloneTapscript {};
/// ```
///
/// ```compile_fail
/// let _ = sequentia_contracts::descriptor3::LockTime::Height(1);
/// ```
///
/// ```
/// use sequentia_contracts::descriptor3::LeafKind;
/// fn is_unknown(k: &LeafKind) -> bool {
///     matches!(k, LeafKind::Unknown { .. })
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LeafKind {
    /// `<K> OP_CHECKSIG`: a signature by the key `K`.
    #[non_exhaustive]
    KeyAloneTapscript {},
    /// The one-key Simplicity program, beside a data leaf whose only value
    /// is its key: a signature by that key.
    #[non_exhaustive]
    KeyAloneSimplicity {},
    /// `<T> OP_CHECKLOCKTIMEVERIFY OP_DROP <K> OP_CHECKSIG`: a signature by
    /// `K` once the lock has passed; the lock with an instance's value.
    #[non_exhaustive]
    LockTimeThenKey { lock: Option<LockTime> },
    /// `<S> OP_CHECKSEQUENCEVERIFY OP_DROP <K> OP_CHECKSIG`: a signature by
    /// `K` once the coin is old enough; the lock with an instance's value.
    #[non_exhaustive]
    RelativeLockThenKey { lock: Option<RelativeLock> },
    /// One of the two lock forms whose value enforces no lock (a lock time
    /// of 0; a sequence with the disable flag set or a delay of 0): a
    /// signature by the key, at any time.
    #[non_exhaustive]
    KeyWithoutLock {},
    /// A data leaf: it commits to values and no one can spend it.
    #[non_exhaustive]
    Data {},
    /// A script or program of no form the reader knows: it cannot say who
    /// may spend it, which may be anyone.
    #[non_exhaustive]
    Unknown {},
}

/// The absolute lock a lock-time leaf enforces: below 500,000,000 a block
/// height, else a time in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LockTime {
    #[non_exhaustive]
    Height(u32),
    #[non_exhaustive]
    Time(u32),
}

/// The relative lock a relative-lock leaf enforces: blocks, or seconds in
/// units of 512 when the type flag (bit 22) is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelativeLock {
    #[non_exhaustive]
    Blocks(u32),
    #[non_exhaustive]
    Seconds(u32),
}

/// The kind of a leaf of `t` ([`LeafKind`]), with an instance's `values`
/// when there are some. `params` is `t`'s parameters by name, built once for
/// all its leaves. A key is a parameter of type `Pubkey` and role `pubkey`;
/// given values that lack a lock's value, or hold one that is not a 32-bit
/// number, the leaf is [`LeafKind::Unknown`]. Called on its own, it is a
/// reading of its own; within one, a part of it.
///
/// # Errors
/// A refusal by the allowance.
pub fn leaf_kind(
    t: &Template3,
    params: &BTreeMap<&str, &Param>,
    leaf: &Node3,
    values: Option<&BTreeMap<String, String>>,
) -> Result<LeafKind, String> {
    budget::utility(|| leaf_kind_(t, params, leaf, values))
}

fn leaf_kind_(
    t: &Template3,
    params: &BTreeMap<&str, &Param>,
    leaf: &Node3,
    values: Option<&BTreeMap<String, String>>,
) -> Result<LeafKind, String> {
    use ScriptItem::{Bytes, Num, Push};
    charge(1)?;
    let is_key = |k: &str| params.get(k).is_some_and(|p| p.ty == "Pubkey" && p.role == "pubkey");
    let value_u32 = |n: &str| -> Option<u32> {
        values
            .and_then(|m| m.get(n))
            .filter(|v| v.len() == 8 && v.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
            .and_then(|v| u32::from_str_radix(v, 16).ok())
    };
    Ok(match leaf {
        Node3::Data { .. } => LeafKind::Data {},
        Node3::Branch(..) => LeafKind::Unknown {},
        Node3::Tapscript { items, .. } => match items.as_slice() {
            [Push(k), Bytes(b)] if b == &[0xac] && is_key(k) => LeafKind::KeyAloneTapscript {},
            [Num(n), Bytes(op), Push(k), Bytes(b)]
                if b == &[0xac] && is_key(k) && params.get(n.as_str()).is_some_and(|p| p.ty == "u32") =>
            {
                let given = values.is_some();
                match op.as_slice() {
                    [0xb1, 0x75] => match value_u32(n) {
                        None if !given => LeafKind::LockTimeThenKey { lock: None },
                        None => LeafKind::Unknown {},
                        Some(0) => LeafKind::KeyWithoutLock {},
                        Some(x) if x < 500_000_000 => LeafKind::LockTimeThenKey { lock: Some(LockTime::Height(x)) },
                        Some(x) => LeafKind::LockTimeThenKey { lock: Some(LockTime::Time(x)) },
                    },
                    [0xb2, 0x75] => match value_u32(n) {
                        None if !given => LeafKind::RelativeLockThenKey { lock: None },
                        None => LeafKind::Unknown {},
                        Some(x) if x & (1 << 31) != 0 || x & 0xffff == 0 => LeafKind::KeyWithoutLock {},
                        Some(x) if x & (1 << 22) != 0 => LeafKind::RelativeLockThenKey {
                            lock: Some(RelativeLock::Seconds((x & 0xffff).saturating_mul(512))),
                        },
                        Some(x) => LeafKind::RelativeLockThenKey { lock: Some(RelativeLock::Blocks(x & 0xffff)) },
                    },
                    _ => LeafKind::Unknown {},
                }
            }
            _ => LeafKind::Unknown {},
        },
        Node3::Simplicity { name, leaf: l } => {
            if l.cmr != ONE_KEY_ROOT {
                return Ok(LeafKind::Unknown {});
            }
            // In a branch with a data leaf whose only value is a key. The
            // tree is at most 32 deep, so this recursion is too; each call
            // is charged.
            fn sibling<'a>(n: &'a Node3, name: &str) -> Result<Option<&'a Node3>, String> {
                charge(1)?;
                if let Node3::Branch(a, b) = n {
                    if a.name() == Some(name) {
                        return Ok(Some(b));
                    }
                    if b.name() == Some(name) {
                        return Ok(Some(a));
                    }
                    return Ok(match sibling(a, name)? {
                        Some(x) => Some(x),
                        None => sibling(b, name)?,
                    });
                }
                Ok(None)
            }
            match sibling(&t.tree, name)? {
                Some(Node3::Data { values: v, .. }) => match v.as_slice() {
                    [one] if is_key(one) => LeafKind::KeyAloneSimplicity {},
                    _ => LeafKind::Unknown {},
                },
                _ => LeafKind::Unknown {},
            }
        }
    })
}

// ---------------------------------------------------------------------------
// The witness stack and the annex

fn compact_size(n: usize) -> usize {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The size of a witness stack as consensus serializes it.
#[must_use]
pub fn stack_size(items: &[Vec<u8>]) -> usize {
    compact_size(items.len())
        .saturating_add(items
            .iter()
            .map(|i| compact_size(i.len()).saturating_add(i.len()))
            .fold(0usize, usize::saturating_add))
}

/// The budget a stack earns: `min(4 × size + 50, 4,000,050)` weight units.
#[must_use]
pub fn stack_budget(items: &[Vec<u8>]) -> u64 {
    SEQUENTIA_BUDGET.earned(stack_size(items) as u64)
}

/// The annex a Simplicity spend needs: `None` when the four items cover the
/// cost (in weight units, rounded up), else `0x50` and zeros of the smallest
/// length that does.
///
/// # Errors
/// When no annex of at most [`MAX_ANNEX`] bytes covers the cost.
pub fn annex_for(items: &[Vec<u8>], cost_wu: u64) -> Result<Option<Vec<u8>>, String> {
    crate::budget::utility(|| {
        let sizes: Vec<usize> = items.iter().map(Vec::len).collect();
        let Some(len) = annex_len(&sizes, cost_wu)? else { return Ok(None) };
        // The annex is made here, and charged by its bytes.
        charge_len(len)?;
        let mut annex = vec![0u8; len];
        if let Some(tag) = annex.first_mut() {
            *tag = 0x50;
        }
        Ok(Some(annex))
    })
}

/// The length of the annex a stack of items of these sizes needs, worked out
/// from the sizes alone: `None` when it needs none.
fn annex_len(sizes: &[usize], cost_wu: u64) -> Result<Option<usize>, String> {
    charge_len(sizes.len())?;
    let base = (compact_size(sizes.len()) as u64).saturating_add(sizes
            .iter()
            .map(|n| (compact_size(*n) as u64).saturating_add(*n as u64))
            .fold(0u64, u64::saturating_add));
    if SEQUENTIA_BUDGET.earned(base) >= cost_wu {
        return Ok(None);
    }
    // With an annex of `len` bytes the stack holds one item more (its count
    // prefix may grow) and the annex with its own length prefix.
    let growth = (compact_size(sizes.len().saturating_add(1)) as u64).saturating_sub(compact_size(sizes.len()) as u64);
    let covers = |len: usize| {
        SEQUENTIA_BUDGET.earned(base.saturating_add(growth).saturating_add(compact_size(len) as u64).saturating_add(len as u64)) >= cost_wu
    };
    if !covers(MAX_ANNEX) {
        return Err(format!(
            "a cost of {cost_wu} weight units needs an annex longer than {MAX_ANNEX} bytes"
        ));
    }
    // From the least length that could do: a length prefix is at most nine
    // bytes, so a few steps down and up at most.
    let need = cost_wu.saturating_sub(SEQUENTIA_BUDGET.offset).div_ceil(4);
    let mut len = usize::try_from(need.saturating_sub(base).saturating_sub(growth.saturating_add(9)).max(1))
        .unwrap_or(MAX_ANNEX)
        .min(MAX_ANNEX);
    while len > 1 && covers(len.saturating_sub(1)) {
        charge(1)?;
        len = len.saturating_sub(1);
    }
    while !covers(len) && len < MAX_ANNEX {
        charge(1)?;
        len = len.saturating_add(1);
    }
    Ok(Some(len))
}

/// The sizes of a Simplicity spend's stack items, checked before anything
/// loops over them: exactly four items (witness data, pruned program, root,
/// control block), or five when the fifth is an annex (`0x50` first).
fn check_stack(stack: &[Vec<u8>]) -> Result<[&[u8]; 4], String> {
    let items = match stack {
        [a, b, c, e] => [a.as_slice(), b.as_slice(), c.as_slice(), e.as_slice()],
        [a, b, c, e, x] if x.first() == Some(&0x50) => {
            if x.len() > MAX_ANNEX {
                return Err(format!(
                    "the spend's annex is {} bytes, more than the limit of {MAX_ANNEX}",
                    x.len()
                ));
            }
            [a.as_slice(), b.as_slice(), c.as_slice(), e.as_slice()]
        }
        _ => return Err("the spend's stack is not a Simplicity spend's".into()),
    };
    let [witness, program, root, control] = items;
    if witness.len() > MAX_WITNESS_DATA {
        return Err(format!(
            "the spend's witness data is {} bytes, more than the limit of {MAX_WITNESS_DATA}",
            witness.len()
        ));
    }
    if program.len() > MAX_PROGRAM_BYTES {
        return Err(format!(
            "the program is {} bytes, more than the limit of {MAX_PROGRAM_BYTES}",
            program.len()
        ));
    }
    if root.len() != 32 {
        return Err(format!("the spend's root is {} bytes, not 32", root.len()));
    }
    if control.len() > MAX_CONTROL_BLOCK || control.len() < 33 || control.len().saturating_sub(33) % 32 != 0 {
        return Err(format!(
            "the spend's control block is {} bytes, not 33 and 32 per level up to {MAX_CONTROL_BLOCK}",
            control.len()
        ));
    }
    Ok(items)
}

// ---------------------------------------------------------------------------
// Reading a spent state's witness values

/// What a follower reads from a spend: each reached witness name's value.
pub type Reading = BTreeMap<String, Value>;

/// Walks a template's program and a spend's pruned program together, and
/// reads the values of the witness nodes the spend reached.
///
/// `program` and `witness` are the spend's first two witness stack items:
/// the satisfied witness values and the pruned program, in the node's order
/// (witness values first).
///
/// # Errors
/// When the walk fails; it then reads nothing.
pub fn walk(leaf: &SimplicityLeaf3, witness: &[u8], program: &[u8]) -> Result<Reading, String> {
    budget::reading(|| {
        if witness.len() > MAX_WITNESS_DATA {
            return Err(format!(
                "the spend's witness data is {} bytes, more than the limit of {MAX_WITNESS_DATA}",
                witness.len()
            ));
        }
        walk_(leaf, witness, program, None)
    })
}

enum CaseArms {
    Both(usize, usize),
    AssertL(usize, simplicityhl::simplicity::Cmr),
    AssertR(simplicityhl::simplicity::Cmr, usize),
}

fn case_arms(p: &scan3::DecodedProgram, l: usize, r: usize) -> CaseArms {
    match (p.nodes.get(l), p.nodes.get(r)) {
        (Some(scan3::Scanned::Hidden(h)), _) => CaseArms::AssertR(*h, r),
        (_, Some(scan3::Scanned::Hidden(h))) => CaseArms::AssertL(l, *h),
        _ => CaseArms::Both(l, r),
    }
}

/// Cheap checks first: the pruned program is decoded without its witness
/// data, its root compared with the leaf's, its positions walked against the
/// template's, each reached witness node's type checked against the written
/// one, and (given the stack's sizes) its cost checked against what the
/// largest annex buys, all before a single value is read.
#[allow(clippy::too_many_lines)]
fn walk_(
    leaf: &SimplicityLeaf3,
    witness: &[u8],
    program: &[u8],
    stack: Option<[&[u8]; 4]>,
) -> Result<Reading, String> {
    use scan3::Scanned;
    use simplicityhl::simplicity::Cmr;

    let program_term = budget::term(budget::Term::Program);
    let template = decode_any(&leaf.program, false)
        .map_err(|e| format!("the template's program does not decode: {e}"))?;
    let pruned = decode_any(program, true)
        .map_err(|e| format!("the pruned program does not decode: {e}"))?;
    charge(64)?;
    if hex(pruned.root_cmr().as_ref()) != leaf.cmr {
        return Err(format!(
            "the pruned program's root is {}, not the leaf's cmr {}",
            hex(pruned.root_cmr().as_ref()),
            leaf.cmr
        ));
    }
    // The template's witness nodes, by node index, in encoding order.
    let mut witness_ordinal: Vec<Option<usize>> = vec![None; template.nodes.len()];
    for (k, &idx) in template.witness_indices.iter().enumerate() {
        charge(1)?;
        if let Some(slot) = witness_ordinal.get_mut(idx) {
            *slot = Some(k);
        }
    }
    let (Some(t_root), Some(p_root)) = (
        template.nodes.len().checked_sub(1),
        pruned.nodes.len().checked_sub(1),
    ) else {
        return Err("an empty program".into());
    };
    let mut reached: Vec<(usize, usize)> = Vec::new();
    let mut done: BTreeSet<(usize, usize)> = BTreeSet::new();
    // The walk goes down only where the template has a witness node below: a
    // committed program refers once to each such node, so each has one
    // position and one node of the spend, and the pairs are at most the
    // template's nodes. Below no witness there is nothing to read, and the
    // equal roots already make the two alike.
    let mut stack_pairs: Vec<(usize, usize)> = vec![(t_root, p_root)];
    while let Some((ti, pi)) = stack_pairs.pop() {
        charge(1)?;
        if !template.above_witness.get(ti).copied().unwrap_or(false) || !done.insert((ti, pi)) {
            continue;
        }
        let (Some(t), Some(p)) = (template.nodes.get(ti), pruned.nodes.get(pi)) else {
            return Err("a node index is out of range".into());
        };
        let mismatch = || {
            format!(
                "the pruned program differs from the template's at a position ({} where the template has {})",
                p.name(),
                t.name()
            )
        };
        match (t, p) {
            (Scanned::Iden, Scanned::Iden) | (Scanned::Unit, Scanned::Unit) => {}
            (Scanned::Fail(a), Scanned::Fail(b)) if a == b => {}
            (Scanned::Jet(a), Scanned::Jet(b)) if Cmr::jet(a) == Cmr::jet(b) => {}
            (Scanned::Word(a), Scanned::Word(b)) => {
                // Two words compare bit by bit: charged by their width.
                charge_len(a.len_bits())?;
                if a != b {
                    return Err(mismatch());
                }
            }
            (Scanned::InjL(a), Scanned::InjL(b))
            | (Scanned::InjR(a), Scanned::InjR(b))
            | (Scanned::Take(a), Scanned::Take(b))
            | (Scanned::Drop(a), Scanned::Drop(b)) => stack_pairs.push((*a, *b)),
            (Scanned::Comp(a, b), Scanned::Comp(c, d))
            | (Scanned::Pair(a, b), Scanned::Pair(c, d)) => {
                stack_pairs.push((*a, *c));
                stack_pairs.push((*b, *d));
            }
            (Scanned::Case(tl, tr), Scanned::Case(pl, pr)) => {
                match (case_arms(&template, *tl, *tr), case_arms(&pruned, *pl, *pr)) {
                    (CaseArms::Both(a, b), CaseArms::Both(c, d)) => {
                        stack_pairs.push((a, c));
                        stack_pairs.push((b, d));
                    }
                    (CaseArms::Both(a, b), CaseArms::AssertL(c, h)) => {
                        let b_cmr = template
                            .cmrs
                            .get(b)
                            .copied()
                            .ok_or("a node's child was not seen before it")?;
                        if b_cmr != h {
                            return Err(format!(
                                "{} (hidden {h} where the template's branch is {b_cmr})",
                                mismatch()
                            ));
                        }
                        stack_pairs.push((a, c));
                    }
                    (CaseArms::Both(a, b), CaseArms::AssertR(h, d)) => {
                        let a_cmr = template
                            .cmrs
                            .get(a)
                            .copied()
                            .ok_or("a node's child was not seen before it")?;
                        if a_cmr != h {
                            return Err(format!(
                                "{} (hidden {h} where the template's branch is {a_cmr})",
                                mismatch()
                            ));
                        }
                        stack_pairs.push((b, d));
                    }
                    (CaseArms::AssertL(a, h), CaseArms::AssertL(c, g)) if h == g => {
                        stack_pairs.push((a, c));
                    }
                    (CaseArms::AssertR(h, b), CaseArms::AssertR(g, d)) if h == g => {
                        stack_pairs.push((b, d));
                    }
                    _ => return Err(mismatch()),
                }
            }
            (Scanned::Witness, Scanned::Witness) => {
                let k = witness_ordinal
                    .get(ti)
                    .copied()
                    .flatten()
                    .ok_or("a witness node of the template was not indexed")?;
                reached.push((k, pi));
            }
            _ => return Err(mismatch()),
        }
    }
    charge_len(reached.len())?;
    reached.sort_by_key(|(k, pi)| (*k, *pi));
    // The types, before any value: the walk's own reading.
    drop(program_term);
    let _term = budget::term(budget::Term::Walk);
    let declared: BTreeMap<&str, &Witness3> =
        leaf.witness.iter().map(|w| (w.name.as_str(), w)).collect();
    let mut written: BTreeMap<&str, Ty> = BTreeMap::new();
    for (k, _) in &reached {
        charge(1)?;
        let name = leaf.witness_nodes.get(*k).map(String::as_str).ok_or("a witness node has no name")?;
        if !written.contains_key(name) {
            let w = declared.get(name).ok_or("a witness node names no declared witness")?;
            // The written type's text is the descriptor's, read again.
            let _text = budget::term(budget::Term::Text);
            let text = w.ty.as_deref().unwrap_or("");
            budget::measure(|m| m.text = m.text.saturating_add(text.len() as u64));
            written.insert(name, parse_type_(text)?);
        }
    }
    // One reader for the walk: its structures are by written type, its
    // skipped parts by type root, each made once.
    let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
    for (k, pi) in &reached {
        let name = leaf.witness_nodes.get(*k).map(String::as_str).ok_or("a witness node has no name")?;
        let ty = written.get(name).ok_or("a witness's type was not read")?;
        let leaves = leaf_count(ty)?;
        budget::measure(|m| m.walk_items = m.walk_items.saturating_add(leaves.saturating_add(1)));
        let declared_structure = reader.structure(ty)?;
        let spend = pruned.target_structure(*pi);
        if !narrows(&spend, &declared_structure)? {
            let brief = structure_brief(&spend)?;
            let wty = declared.get(name).and_then(|w| w.ty.as_deref()).unwrap_or("");
            return Err(format!(
                "witness {name} is of type {brief} in the spend, which does not narrow the structure of {wty}"
            ));
        }
    }
    // A spend may merge witness nodes the template keeps apart, and every
    // name reads its node: the bits read, from the types' widths, before any
    // value is.
    let mut read_bits: u64 = 0;
    for (_, pi) in &reached {
        charge(1)?;
        read_bits = read_bits.saturating_add(pruned.target_structure(*pi).bit_width());
    }
    budget::measure(|m| m.walk_bits = m.walk_bits.saturating_add(read_bits));
    if read_bits > MAX_WALK_BITS {
        return Err(format!(
            "the walk reads {read_bits} bits, each node once for every name that reads it, more than the limit of {MAX_WALK_BITS}"
        ));
    }
    if let Some(items) = stack {
        let cost = {
            let _term = budget::term(budget::Term::Program);
            scan3::bound_of(&pruned)?
        };
        let sizes = items.map(<[u8]>::len);
        annex_len(&sizes, milli_to_wu(cost)).map_err(|_| {
            format!(
                "the spend's pruned cost, {} weight units, is more than its stack and an annex of {MAX_ANNEX} bytes buy, over the limit",
                milli_to_wu(cost)
            )
        })?;
    }
    let values = read_spend_witness(&pruned, witness)
        .map_err(|e| format!("the pruned program does not decode: {e}"))?;
    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    for (k, pi) in &reached {
        charge(1)?;
        let name = leaf.witness_nodes.get(*k).map(String::as_str).ok_or("a witness node has no name")?;
        let bits = values
            .get(*pi)
            .and_then(Option::as_ref)
            .ok_or("a reached witness node has no value")?;
        let ty = written.get(name).ok_or("a witness's type was not read")?;
        let spend = pruned.target_structure(*pi);
        let mut at = 0;
        let value = reader.read(ty, &spend, bits, &mut at)?;
        if at != bits.len() {
            return Err(format!("witness {name}'s value is not of its type's width"));
        }
        let merged = match out.get(name) {
            None => value,
            Some(prev) => merge(prev, &value)?
                .ok_or_else(|| format!("witness {name} carries two values in one spend"))?,
        };
        out.insert(name.to_string(), merged);
    }
    Ok(out)
}

/// The path a spend took: the one of the leaf's paths whose `select` matches
/// the value the spend carries for the selecting witness; a leaf with one
/// path needs no selector.
///
/// # Errors
/// When the selecting witness was not reached, or no path matches.
pub fn spent_path<'a>(t: &'a Template3, leaf: &str, reading: &Reading) -> Result<&'a Path3, String> {
    budget::utility(|| {
        let paths: Vec<&Path3> = t.paths.iter().filter(|p| p.leaf.as_deref() == Some(leaf)).collect();
        if let [one] = paths.as_slice() {
            return Ok(*one);
        }
        for p in &paths {
            charge(1)?;
            let s = p.select.as_ref().ok_or_else(|| format!("path {} has no select", p.name))?;
            let v = reading
                .get(&s.witness)
                .ok_or_else(|| format!("the selecting witness {} was not reached", s.witness))?;
            if matches_branch(v, &s.branch)? {
                return Ok(p);
            }
        }
        Err("no path's select matches the spend".into())
    })
}

/// Whether a value matches a select's branch. A step into a part that is unit
/// in the spend needs a value that part does not carry, and fails the reading.
fn matches_branch(v: &Value, branch: &[String]) -> Result<bool, String> {
    let mut cur = v;
    for c in branch {
        charge(1)?;
        if is_absent(cur) {
            return Err(UNIT_PART.into());
        }
        cur = match (c.as_str(), cur) {
            ("false", Value::Bool(false)) | ("true", Value::Bool(true)) => &Value::Null,
            (k, Value::Object(m)) if m.len() == 1 => match m.get(k) {
                Some(x) => x,
                None => return Ok(false),
            },
            _ => return Ok(false),
        };
    }
    Ok(true)
}

const UNIT_PART: &str = "the reading needs a value from a part that is unit in the spend";

/// The marker of a part that is unit in the spend where the declared type is
/// not: it carries no value, and any reading that needs it fails.
#[must_use]
pub fn absent() -> Value {
    serde_json::json!({"absent": null})
}

fn is_absent(v: &Value) -> bool {
    v.as_object().is_some_and(|m| m.len() == 1 && m.get("absent") == Some(&Value::Null))
}

/// Whether a value read under a written type holds a part that is unit in
/// the spend: a walk over the value, which has its written type's shape (at
/// most 64 levels).
fn holds_absent(v: &Value) -> Result<bool, String> {
    charge(1)?;
    let _level = Deeper::written()?;
    if is_absent(v) {
        return Ok(true);
    }
    match v {
        Value::Array(a) => {
            for x in a {
                if holds_absent(x)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Object(m) => {
            for x in m.values() {
                if holds_absent(x)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

/// Two readings of one name, joined: a part one of them does not carry is
/// taken from the other; `None` when they disagree on a part both carry. A
/// walk over two values of one written type's shape.
fn merge(a: &Value, b: &Value) -> Result<Option<Value>, String> {
    charge(1)?;
    let _level = Deeper::written()?;
    if is_absent(a) {
        charge_value(b)?;
        return Ok(Some(b.clone()));
    }
    if is_absent(b) {
        charge_value(a)?;
        return Ok(Some(a.clone()));
    }
    match (a, b) {
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            let mut out = Vec::with_capacity(x.len());
            for (p, q) in x.iter().zip(y) {
                match merge(p, q)? {
                    Some(v) => out.push(v),
                    None => return Ok(None),
                }
            }
            Ok(Some(Value::Array(out)))
        }
        (Value::Object(x), Value::Object(y)) if x.len() == 1 && x.keys().eq(y.keys()) => {
            let (Some((k, p)), Some(q)) = (x.iter().next(), y.values().next()) else { return Ok(None) };
            Ok(merge(p, q)?.map(|v| serde_json::json!({ k.clone(): v })))
        }
        _ => {
            // Compared, and copied when equal: charged by both values' size.
            charge_value(a)?;
            charge_value(b)?;
            Ok((a == b).then(|| a.clone()))
        }
    }
}

/// Charges a value by its size, before it is copied or compared whole: a
/// step for each of its nodes and each byte of its strings, without
/// recursion.
fn charge_value(v: &Value) -> Result<(), String> {
    let mut stack = vec![v];
    while let Some(x) = stack.pop() {
        charge(1)?;
        match x {
            Value::String(s) => charge_len(s.len())?,
            Value::Array(a) => stack.extend(a.iter()),
            Value::Object(o) => {
                for (k, v) in o {
                    charge_len(k.len())?;
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether a spend's type `s` narrows a declared structure `t`: equal; unit in
/// the spend; unit in the declaration, whatever the spend's; or both sums, or
/// both products, part by part.
///
/// # Errors
/// A refusal by the allowance.
pub fn narrows(s: &Structure, t: &Structure) -> Result<bool, String> {
    crate::budget::utility(|| {
        // Each pair of parts is looked at once: the types are shared, and walking
        // them as trees could take time exponential in their size.
        // Ordered, as every set keyed by a type's root is: an unkeyed hash
        // could be made to collide.
        let mut seen = BTreeSet::new();
        let mut stack = vec![(s.clone(), t.clone())];
        while let Some((a, b)) = stack.pop() {
            charge(1)?;
            if a.tmr() == b.tmr() || a.is_unit() || b.is_unit() || !seen.insert((a.tmr(), b.tmr())) {
                continue;
            }
            let ((aa, ab), (ba, bb)) = match (a.as_sum(), b.as_sum(), a.as_product(), b.as_product()) {
                (Some(x), Some(y), _, _) | (_, _, Some(x), Some(y)) => (x, y),
                _ => return Ok(false),
            };
            stack.push((ab, bb));
            stack.push((aa, ba));
        }
        Ok(true)
    })
}

/// Skips a value of the spend's type `s`, as the decoder reads one: a part
/// of no width is never visited, and a product with a side of no width is
/// passed as its other side, so every node visited reads a bit or splits into
/// two parts that both hold bits.
fn skip(
    s: &Structure,
    bits: &[bool],
    at: &mut usize,
    memo: &mut BTreeMap<[u8; 32], Option<Structure>>,
) -> Result<(), String> {
    let mut stack = vec![s.clone()];
    while let Some(x) = stack.pop() {
        charge(1)?;
        let Some(x) = scan3::type_skip(&x, memo)? else { continue };
        if let Some((a, b)) = x.as_sum() {
            let bit = *bits.get(*at).ok_or("the bits run out")?;
            *at = at.saturating_add(1);
            stack.push(if bit { b } else { a });
        } else if let Some((a, b)) = x.as_product() {
            stack.push(b);
            stack.push(a);
        }
    }
    Ok(())
}

/// Reads a witness value of declared type `t` from bits of the spend's type
/// `s`, which narrows `t`. A part unit in the declaration is skipped and reads
/// as `null`; a part unit in the spend only reads as [`absent`]; a word that
/// is not whole in the spend reads as [`absent`].
///
/// # Errors
/// When the bits run out, or `s` does not have the shape `t` asks.
pub fn read_under(t: &Ty, s: &Structure, bits: &[bool], at: &mut usize) -> Result<Value, String> {
    budget::reading(|| {
        let mut i = *at;
        let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
        reader.structure(t)?;
        let v = reader.read(t, s, bits, &mut i)?;
        Ok((v, i))
    })
    .map(|(v, i)| {
        *at = i;
        v
    })
}

/// The written type `()`, at one address for the life of the process.
static UNIT_TY: Ty = Ty::Tuple(Vec::new());

/// A reading under one written type. Each written node's structure is
/// computed once: the memo is keyed by the node's address, and every node it
/// is given lives in the written type (an array's elements are its one
/// element node) or is [`UNIT_TY`].
struct Reader {
    memo: HashMap<*const Ty, Structure>,
    /// The parts values are read as (typeSkip), shared by every skip of the walk.
    skips: BTreeMap<[u8; 32], Option<Structure>>,
}

impl Reader {
    fn structure(&mut self, t: &Ty) -> Result<Structure, String> {
        let k = t as *const Ty;
        if let Some(f) = self.memo.get(&k) {
            return Ok(f.clone());
        }
        let mut ctx = StructureCtx {
            builder: scan3::TypeBuilder::default(),
            existing: Some(&self.memo),
            record: Some(Vec::new()),
        };
        let root = structure_into(t, &mut ctx)?;
        let nodes = ctx.builder.into_arc();
        for (ptr, idx) in ctx.record.unwrap_or_default() {
            charge(1)?;
            self.memo.insert(ptr, Structure { nodes: Arc::clone(&nodes), root: idx });
        }
        Ok(Structure { nodes, root })
    }

    fn read(&mut self, t: &Ty, s: &Structure, bits: &[bool], at: &mut usize) -> Result<Value, String> {
        // The structure first (a memo hit once the reading's first call has
        // built it), so the two walks do not both count this level.
        let ts = self.structure(t)?;
        charge(1)?;
        // A container is a level; a leaf's level is the walk that reads its value.
        let _level = if is_container(t) { Some(Deeper::written()?) } else { None };
        if ts.is_unit() {
            skip(s, bits, at, &mut self.skips)?;
            return Ok(Value::Null);
        }
        if s.is_unit() {
            return Ok(absent());
        }
        match t {
            Ty::Word(_) | Ty::Pubkey | Ty::Signature => {
                if s.tmr() == ts.tmr() {
                    let width = usize::try_from(s.bit_width()).map_err(|_| "the bits run out".to_string())?;
                    let part = take_bits(bits, at, width)?;
                    let mut i = 0;
                    bits_value_(t, part, &mut i)
                } else {
                    skip(s, bits, at, &mut self.skips)?;
                    Ok(absent())
                }
            }
            Ty::Bool => self.sum(&UNIT_TY, &UNIT_TY, s, bits, at).map(|(bit, _)| Value::Bool(bit)),
            Ty::Either(a, b) => {
                let (bit, v) = self.sum(a, b, s, bits, at)?;
                Ok(if bit { serde_json::json!({"right": v}) } else { serde_json::json!({"left": v}) })
            }
            Ty::Option(a) => {
                let (bit, v) = self.sum(&UNIT_TY, a, s, bits, at)?;
                Ok(if bit { serde_json::json!({"some": v}) } else { serde_json::json!({"none": null}) })
            }
            Ty::Tuple(items) => {
                let refs: Vec<&Ty> = items.iter().collect();
                Ok(Value::Array(self.fold(&refs, s, bits, at)?))
            }
            Ty::Array(one, n) => {
                charge_len(*n)?;
                let refs: Vec<&Ty> = vec![&**one; *n];
                Ok(Value::Array(self.fold(&refs, s, bits, at)?))
            }
        }
    }

    fn sum(
        &mut self,
        a: &Ty,
        b: &Ty,
        s: &Structure,
        bits: &[bool],
        at: &mut usize,
    ) -> Result<(bool, Value), String> {
        let (sa, sb) = s
            .as_sum()
            .ok_or("the spend's type does not have the shape of the declared sum")?;
        let bit = *bits.get(*at).ok_or("the bits run out")?;
        *at = at.saturating_add(1);
        let v = if bit { self.read(b, &sb, bits, at)? } else { self.read(a, &sa, bits, at)? };
        Ok((bit, v))
    }

    fn fold(&mut self, items: &[&Ty], s: &Structure, bits: &[bool], at: &mut usize) -> Result<Vec<Value>, String> {
        charge(1)?;
        if let [one] = items {
            return Ok(vec![self.read(one, s, bits, at)?]);
        }
        if s.is_unit() {
            let mut out = Vec::with_capacity(items.len());
            for t in items {
                out.push(self.read(t, s, bits, at)?);
            }
            return Ok(out);
        }
        let (a, b) = items.split_at(fold_split(items.len()));
        let (sa, sb) = s
            .as_product()
            .ok_or("the spend's type does not have the shape of the declared tuple")?;
        let mut out = self.fold(a, &sa, bits, at)?;
        out.extend(self.fold(b, &sb, bits, at)?);
        Ok(out)
    }
}

/// What a follower finds as the next state of a spent state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// The output at this index carries the next state, with these slots.
    Found { output: usize, slots: BTreeMap<String, String> },
    /// The next state is unknown, and why.
    Unknown(String),
}

/// The cost bound of a spend's pruned program, decoded with its witness
/// data, in milli weight units.
///
/// # Errors
/// When the program does not decode.
pub fn read_pruned_cost(witness: &[u8], program: &[u8]) -> Result<u64, String> {
    budget::reading(|| {
        let undecodable = |e: String| format!("the pruned program does not decode: {e}");
        if witness.len() > MAX_WITNESS_DATA {
            return Err(format!(
                "the spend's witness data is {} bytes, more than the limit of {MAX_WITNESS_DATA}",
                witness.len()
            ));
        }
        let pruned = decode_any(program, true).map_err(undecodable)?;
        let cost = {
            let _term = budget::term(budget::Term::Program);
            scan3::bound_of(&pruned)?
        };
        read_spend_witness(&pruned, witness).map_err(undecodable)?;
        Ok(cost)
    })
}

/// Reads a spend of an instance: `stack` is the input's witness stack,
/// witness values, pruned program, root and control block, then an annex if
/// any. Finds the Simplicity leaf of the instance the spend reveals, and walks
/// it. Returns the leaf's name and the values read.
///
/// # Errors
/// When the spend reveals no Simplicity leaf of the instance, or the walk fails.
pub fn walk_stack(
    d: &Descriptor3,
    params: &BTreeMap<String, String>,
    slots: &BTreeMap<String, String>,
    stack: &[Vec<u8>],
) -> Result<(String, Reading), String> {
    budget::reading(|| walk_stack_(d, params, slots, stack))
}

fn walk_stack_(
    d: &Descriptor3,
    params: &BTreeMap<String, String>,
    slots: &BTreeMap<String, String>,
    stack: &[Vec<u8>],
) -> Result<(String, Reading), String> {
    let items = check_stack(stack)?;
    budget::measure(|m| m.text = m.text.saturating_add(d.size));
    let [witness, program, root, control] = items;
    let derived = d.model()?.derive(params, slots)?;
    // The leaf whose root is the spend's: one at most, since two Simplicity
    // leaves of one root would be one script, which the tree refuses. Its
    // control block is then compared with the spend's once, as bytes.
    let _term = budget::term(budget::Term::Leaves);
    charge_len(root.len())?;
    let root_hex = hex(root);
    let mut found = None;
    for (leaf, _) in d.template.tree.leaves() {
        charge(1)?;
        budget::measure(|m| m.leaves = m.leaves.saturating_add(1));
        if let Node3::Simplicity { name, leaf } = leaf {
            charge_len(root_hex.len())?;
            if root_hex == leaf.cmr {
                found = Some((name, leaf));
                break;
            }
        }
    }
    let not_ours = || "the spend's leaf is not a Simplicity leaf of the instance".to_string();
    let (name, leaf) = found.ok_or_else(not_ours)?;
    let derived_cb = derived.leaves.get(name).and_then(|lv| lv.control_block.as_deref()).ok_or_else(not_ours)?;
    charge_len(derived_cb.len())?;
    if crate::descriptor::unhex_any(derived_cb)? != control {
        return Err(not_ours());
    }
    drop(_term);
    walk_(leaf, witness, program, Some(items)).map(|r| (name.clone(), r))
}

/// Follows a spend of an instance: reads the witness values, picks
/// the path, builds the next slots from the same parameters, derives the next
/// script and looks for it among `outputs` (each output's script, hex). Any
/// refusal on the way, the allowance's among them, is the next state's
/// being unknown, and says why.
#[must_use]
pub fn follow_stack(
    d: &Descriptor3,
    params: &BTreeMap<String, String>,
    slots: &BTreeMap<String, String>,
    stack: &[Vec<u8>],
    outputs: &[String],
) -> Next {
    match budget::reading(|| follow_stack_(d, params, slots, stack, outputs)) {
        Ok(Follow::Found { output, slots }) => Next::Found { output, slots },
        Ok(Follow::NoOutput) => Next::Unknown("no output carries the derived script".into()),
        Ok(Follow::ManyOutputs) => Next::Unknown("more than one output carries the derived script".into()),
        Ok(Follow::Declared(why)) => Next::Unknown(why),
        Err(e) => Next::Unknown(e),
    }
}

/// What following a spend finds, kept apart by where it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Follow {
    /// The output at this index carries this template derived with these
    /// slots: checked, by deriving its script.
    Found { output: usize, slots: BTreeMap<String, String> },
    /// No output carries the derived script.
    NoOutput,
    /// More than one output carries it.
    ManyOutputs,
    /// The spent path's declaration gives no next state: it declares none,
    /// or names a witness the spend did not reach or reached as unit. Why,
    /// in words that may quote the declaration.
    Declared(String),
}

/// Follows a spend as [`follow_stack`] does, with what it finds typed, and
/// a failure of the walk or of the next state's derivation as a refusal.
///
/// # Errors
/// The walk's refusal, the derivation's, or the allowance's.
pub fn follow_stack_typed(
    d: &Descriptor3,
    params: &BTreeMap<String, String>,
    slots: &BTreeMap<String, String>,
    stack: &[Vec<u8>],
    outputs: &[String],
) -> Result<Follow, String> {
    budget::reading(|| follow_stack_(d, params, slots, stack, outputs))
}

fn follow_stack_(
    d: &Descriptor3,
    params: &BTreeMap<String, String>,
    slots: &BTreeMap<String, String>,
    stack: &[Vec<u8>],
    outputs: &[String],
) -> Result<Follow, String> {
    let t = &d.template;
    if outputs.len() > MAX_OUTPUTS {
        return Err(format!(
            "the transaction has {} outputs, more than the limit of {MAX_OUTPUTS}",
            outputs.len()
        ));
    }
    let (leaf_name, reading) = walk_stack_(d, params, slots, stack).map_err(|e| format!("the walk failed: {e}"))?;
    let path = spent_path(t, &leaf_name, &reading)?;
    let Some(c) = &path.continues else {
        return Ok(Follow::Declared(format!("path {} declares no continues", path.name)));
    };
    let mut next = BTreeMap::new();
    for (slot, how) in c {
        charge(1)?;
        let v = if how == "same" {
            slots.get(slot).cloned().unwrap_or_default()
        } else {
            let w = how.trim_start_matches("witness:");
            match reading.get(w) {
                None => {
                    return Ok(Follow::Declared(format!(
                        "witness {w}, which continues names, was not reached by the spend"
                    )))
                }
                Some(v) if holds_absent(v)? => {
                    return Ok(Follow::Declared(format!("witness {w}: {UNIT_PART}")))
                }
                Some(Value::String(s)) => s.clone(),
                Some(_) => {
                    return Ok(Follow::Declared(format!(
                        "witness {w}'s value is not a slot value"
                    )))
                }
            }
        };
        next.insert(slot.clone(), v);
    }
    let derived = d
        .model()?
        .derive(params, &next)
        .map_err(|e| format!("the next state does not derive: {e}"))?;
    let _term = budget::term(budget::Term::Outputs);
    let mut hits = Vec::new();
    for (i, s) in outputs.iter().enumerate() {
        let compared = s.len().min(derived.script_pubkey.len()).max(1);
        budget::measure(|m| m.outputs = m.outputs.saturating_add((compared as u64).saturating_add(1)));
        charge_len(compared)?;
        if *s == derived.script_pubkey {
            hits.push(i);
        }
    }
    Ok(match hits.as_slice() {
        [i] => Follow::Found { output: *i, slots: next },
        [] => Follow::NoOutput,
        _ => Follow::ManyOutputs,
    })
}

/// The value of a script number item, for tests and vectors.
#[must_use]
pub fn num_item(v: u64) -> Vec<u8> {
    script_num(v)
}

/// The byte width of a parameter type.
#[must_use]
pub fn param_width(ty: &str) -> Option<usize> {
    type_width(ty)
}

/// The NUMS key, for builders of templates in tests.
#[must_use]
pub fn nums() -> &'static str {
    NUMS_KEY
}

/// A witness declaration as version 2 writes it, for comparisons in tests.
#[must_use]
pub fn as_v2_witness(w: &Witness3) -> WitnessValue {
    WitnessValue {
        name: w.name.clone(),
        ty: w.ty.clone().unwrap_or_default(),
        source: w.source.clone(),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use super::{structure, structure_, Reader, Structure, Ty};
    use crate::budget;

    struct AllowanceReset;
    impl Drop for AllowanceReset {
        fn drop(&mut self) {
            budget::set_test_allowance(None);
        }
    }

    fn ref_word(bits: u32) -> Structure {
        let mut w = Structure::sum(&Structure::unit(), &Structure::unit());
        let mut cur = 1u32;
        while cur < bits {
            w = Structure::product(&w, &w);
            cur *= 2;
        }
        w
    }

    #[test]
    fn structure_charges_every_sum_and_product_and_matches_reference() {
        let w8 = ref_word(8);
        let w16 = ref_word(16);
        let w32 = ref_word(32);
        let w256 = ref_word(256);
        let w512 = ref_word(512);

        let cases: Vec<(&str, Ty, Structure, u64)> = vec![
            ("unit", Ty::Tuple(Vec::new()), Structure::unit(), 1),
            ("bool", Ty::Bool, ref_word(1), 2),
            ("w1", Ty::Word(1), ref_word(1), 2),
            ("w8", Ty::Word(8), w8.clone(), 5),
            ("w256", Ty::Word(256), w256.clone(), 10),
            ("pubkey", Ty::Pubkey, w256.clone(), 10),
            ("signature", Ty::Signature, w512, 11),
            (
                "either",
                Ty::Either(Box::new(Ty::Word(8)), Box::new(Ty::Word(16))),
                Structure::sum(&w8, &w16),
                13,
            ),
            (
                "option",
                Ty::Option(Box::new(Ty::Word(32))),
                Structure::sum(&Structure::unit(), &w32),
                9,
            ),
            (
                "tuple",
                Ty::Tuple(vec![Ty::Word(8), Ty::Word(16), Ty::Word(32)]),
                Structure::product(&w8, &Structure::product(&w16, &w32)),
                21,
            ),
            (
                "array4",
                Ty::Array(Box::new(Ty::Word(8)), 4),
                Structure::product(&Structure::product(&w8, &w8), &Structure::product(&w8, &w8)),
                8,
            ),
        ];

        for (name, ty, expected_struct, expected_steps) in cases {
            let (got, steps) = budget::reading(|| {
                let before = budget::steps_taken();
                let s = structure_(&ty)?;
                let took = budget::steps_taken().saturating_sub(before);
                Ok((s, took))
            })
            .unwrap();
            assert_eq!(got.tmr(), expected_struct.tmr(), "{name}: tmr mismatch");
            assert_eq!(got.bit_width(), expected_struct.bit_width(), "{name}: bit_width mismatch");
            assert_eq!(got.depth(), expected_struct.depth(), "{name}: depth mismatch");
            assert_eq!(steps, expected_steps, "{name}: step count mismatch");

            let exact = budget::with_step_limit(expected_steps, || structure_(&ty));
            assert!(exact.is_ok(), "{name}: expected Ok at exact limit {expected_steps}, got {exact:?}");

            let tight = budget::with_step_limit(expected_steps - 1, || structure_(&ty));
            assert!(
                tight.as_ref().is_err_and(|e| e.contains("over the limit")),
                "{name}: expected refusal at limit {}, got {tight:?}",
                expected_steps - 1
            );
        }
    }

    #[test]
    fn reader_structure_meters_builds_and_cached_child_imports() {
        let types = vec![
            Ty::Word(256),
            Ty::Option(Box::new(Ty::Word(256))),
            Ty::Either(Box::new(Ty::Word(256)), Box::new(Ty::Word(512))),
            Ty::Tuple(vec![Ty::Word(8), Ty::Word(16), Ty::Word(32)]),
            Ty::Array(Box::new(Ty::Word(8)), 4),
        ];

        for ty in &types {
            let (s_direct, s_reader, steps) = budget::reading(|| {
                let s_direct = structure_(ty)?;
                let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
                let before = budget::steps_taken();
                let s_reader = reader.structure(ty)?;
                let took = budget::steps_taken().saturating_sub(before);
                Ok((s_direct, s_reader, took))
            })
            .unwrap();
            assert_eq!(s_reader.tmr(), s_direct.tmr(), "{ty}: tmr mismatch");
            assert_eq!(s_reader.bit_width(), s_direct.bit_width(), "{ty}: bit_width mismatch");
            assert_eq!(s_reader.depth(), s_direct.depth(), "{ty}: depth mismatch");

            let tight = budget::with_step_limit(steps - 1, || {
                let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
                reader.structure(ty)
            });
            assert!(
                tight.as_ref().is_err_and(|e| e.contains("over the limit")),
                "{ty}: expected refusal at limit {}, got {tight:?}",
                steps - 1
            );
        }

        // Pre-cache child nodes, then build enclosing containers so any import
        // from the memo must be charged against the active reading allowance.
        let either = Ty::Either(Box::new(Ty::Word(256)), Box::new(Ty::Word(512)));
        let Ty::Either(ref e_l, ref e_r) = either else { panic!("expected Either") };
        let res = budget::reading(|| {
            let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
            reader.structure(e_l)?;
            reader.structure(e_r)?;
            let tight = budget::with_step_limit(10, || reader.structure(&either));
            assert!(
                tight.as_ref().is_err_and(|e| e.contains("over the limit")),
                "Either with pre-cached children must refuse under tight limit, got {tight:?}"
            );
            let before = budget::steps_taken();
            let built = reader.structure(&either)?;
            let took = budget::steps_taken().saturating_sub(before);
            assert!(took >= 21, "Either importing w256(10) + w512(11) must charge >= 21 steps, took {took}");
            assert_eq!(built.tmr(), structure_(&either)?.tmr());
            Ok(())
        });
        assert!(res.is_ok(), "{res:?}");

        let opt = Ty::Option(Box::new(Ty::Word(256)));
        let Ty::Option(ref o_a) = opt else { panic!("expected Option") };
        let res = budget::reading(|| {
            let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
            reader.structure(o_a)?;
            let tight = budget::with_step_limit(5, || reader.structure(&opt));
            assert!(
                tight.as_ref().is_err_and(|e| e.contains("over the limit")),
                "Option with pre-cached child must refuse under tight limit, got {tight:?}"
            );
            let built = reader.structure(&opt)?;
            assert_eq!(built.tmr(), structure_(&opt)?.tmr());
            Ok(())
        });
        assert!(res.is_ok(), "{res:?}");

        let tup = Ty::Tuple(vec![Ty::Word(256), Ty::Word(512)]);
        let Ty::Tuple(ref t_items) = tup else { panic!("expected Tuple") };
        let res = budget::reading(|| {
            let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
            reader.structure(&t_items[0])?;
            reader.structure(&t_items[1])?;
            let tight = budget::with_step_limit(10, || reader.structure(&tup));
            assert!(
                tight.as_ref().is_err_and(|e| e.contains("over the limit")),
                "Tuple with pre-cached children must refuse under tight limit, got {tight:?}"
            );
            let built = reader.structure(&tup)?;
            assert_eq!(built.tmr(), structure_(&tup)?.tmr());
            Ok(())
        });
        assert!(res.is_ok(), "{res:?}");

        let arr = Ty::Array(Box::new(Ty::Word(256)), 4);
        let Ty::Array(ref a_elem, _) = arr else { panic!("expected Array") };
        let res = budget::reading(|| {
            let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
            reader.structure(a_elem)?;
            let tight = budget::with_step_limit(5, || reader.structure(&arr));
            assert!(
                tight.as_ref().is_err_and(|e| e.contains("over the limit")),
                "Array with pre-cached element must refuse under tight limit, got {tight:?}"
            );
            let built = reader.structure(&arr)?;
            assert_eq!(built.tmr(), structure_(&arr)?.tmr());
            Ok(())
        });
        assert!(res.is_ok(), "{res:?}");

        // Active reading allowance refuses public `structure` cleanly when exhausted.
        let _reset = AllowanceReset;
        budget::set_test_allowance(Some(12));
        let err = structure(&Ty::Either(Box::new(Ty::Word(8)), Box::new(Ty::Word(16)))).unwrap_err();
        assert!(err.contains("over the limit"), "{err}");
    }

    #[test]
    fn structure_refuses_out_of_range_programmatic_array_lengths_and_reader_reuses_descendants() {
        for bad_len in [0usize, super::MAX_ARRAY + 1, usize::MAX] {
            let err = structure(&Ty::Array(Box::new(Ty::Word(8)), bad_len)).unwrap_err();
            assert!(err.contains("array length"), "len={bad_len}: {err}");
        }

        // Building a nested type through Reader::structure caches every descendant,
        // so subsequent descendant queries hit the memo directly with zero extra steps.
        let nested = Ty::Either(
            Box::new(Ty::Tuple(vec![Ty::Word(8), Ty::Word(16)])),
            Box::new(Ty::Array(Box::new(Ty::Word(32)), 4)),
        );
        let Ty::Either(ref left, ref right) = nested else { panic!("expected Either") };
        let Ty::Tuple(ref tuple_items) = **left else { panic!("expected Tuple") };
        let Ty::Array(ref arr_elem, _) = **right else { panic!("expected Array") };

        let res = budget::reading(|| {
            let mut reader = Reader { memo: HashMap::new(), skips: BTreeMap::new() };
            let root_s = reader.structure(&nested)?;
            let before = budget::steps_taken();
            let l_s = reader.structure(left)?;
            let r_s = reader.structure(right)?;
            let t0_s = reader.structure(&tuple_items[0])?;
            let t1_s = reader.structure(&tuple_items[1])?;
            let ae_s = reader.structure(arr_elem)?;
            let took = budget::steps_taken().saturating_sub(before);
            assert_eq!(took, 0, "descendant queries must hit memo without re-importing prefixes");
            assert_eq!(root_s.tmr(), structure_(&nested)?.tmr());
            assert_eq!(l_s.tmr(), structure_(left)?.tmr());
            assert_eq!(r_s.tmr(), structure_(right)?.tmr());
            assert_eq!(t0_s.tmr(), structure_(&tuple_items[0])?.tmr());
            assert_eq!(t1_s.tmr(), structure_(&tuple_items[1])?.tmr());
            assert_eq!(ae_s.tmr(), structure_(arr_elem)?.tmr());
            Ok(())
        });
        assert!(res.is_ok(), "{res:?}");
    }
}
