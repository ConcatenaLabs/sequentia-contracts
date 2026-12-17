//! Bounded program scanning, type inference, Merkle roots, sharing checks,
//! cost bounds, and the pre-decode gate for foreign Simplicity programs.
//!
//! Every pass here runs without recursion over a program's node chain or its
//! types, and charges every loop trip, bit read, type unification and Merkle
//! step to the active [`crate::budget`] reading. Resolved types live in a flat
//! deduplicated table (`Arc<[TypeEntry]>`), so cloning or dropping a
//! [`Structure`] never recurses over the type's levels.

// A refusal is a value on every path: nothing here may panic on an input.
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
use std::fmt;
use std::sync::{Arc, OnceLock};

use simplicityhl::elements::hashes::{sha256, Hash as _, HashEngine as _};
use simplicityhl::simplicity::encode::encode_natural;
use simplicityhl::simplicity::jet::{Elements, Jet};
use simplicityhl::simplicity::{BitIter, BitWriter, Cmr, Cost, FailEntropy, Ihr};

use crate::budget::{self, charge, charge_len};

/// The largest encoding of one program.
pub const MAX_PROGRAM_BYTES: usize = 32 * 1024;
/// The longest chain of child links in a program's DAG, a node with no child
/// counting one.
pub const MAX_NODE_DEPTH: usize = 1024;
/// The deepest a type of a program's node may be: unit is 1, a sum or a
/// product one more than its deeper part.
pub const MAX_TYPE_DEPTH: usize = 512;
/// The widest a witness node's type may be.
pub const MAX_WITNESS_BITS: u64 = 1 << 18;
/// The largest witness-data item of a spend: one witness node of
/// [`MAX_WITNESS_BITS`].
pub const MAX_WITNESS_BYTES: usize = (MAX_WITNESS_BITS / 8) as usize;
/// The most type variables a reading's inference makes, over all its
/// programs: checked as each is made, so the inference stops at the limit.
pub const MAX_TYPE_VARS: u64 = 1 << 15;

const COST_CAP: u64 = 0xffff_ffff;
const OVERHEAD_MILLI: u64 = 100;
const ZERO32: [u8; 32] = [0u8; 32];

// ---------------------------------------------------------------------------
// Tagged SHA-256 midstates and Merkle roots (TMR, word CMR, IMR, IHR)

/// SHA-256 midstate of `Simplicity\x1fType\x1funit` (the unit type's TMR).
#[rustfmt::skip]
pub(crate) const UNIT_TMR: [u8; 32] = [
    0x50, 0xb3, 0x8c, 0xd7, 0x64, 0x75, 0xff, 0x89,
    0x29, 0x28, 0x8b, 0xfc, 0xd0, 0xd9, 0xdf, 0x0e,
    0x4a, 0x24, 0x1c, 0x0a, 0x57, 0x08, 0x57, 0x2a,
    0xd2, 0x64, 0x19, 0x2a, 0x4f, 0xe6, 0x7b, 0xee,
];

/// SHA-256 midstate of `Simplicity\x1fType\x1fsum`.
#[rustfmt::skip]
const SUM_TMR_IV: [u8; 32] = [
    0x92, 0x0c, 0xfd, 0x83, 0xcf, 0x96, 0xbb, 0x32,
    0x73, 0x17, 0x36, 0x0f, 0x6d, 0x3a, 0xd7, 0x60,
    0x1e, 0xef, 0x0a, 0x16, 0xdd, 0x53, 0x14, 0x6c,
    0x2e, 0x5d, 0xe3, 0x5f, 0x51, 0xef, 0x8d, 0xa4,
];

/// SHA-256 midstate of `Simplicity\x1fType\x1fprod`.
#[rustfmt::skip]
const PROD_TMR_IV: [u8; 32] = [
    0xae, 0x99, 0x2a, 0x3e, 0xe0, 0x71, 0x3b, 0xf6,
    0x19, 0x5d, 0x3b, 0xac, 0x1a, 0xf5, 0x05, 0xa7,
    0x29, 0xc1, 0x4d, 0x47, 0x95, 0x58, 0xf0, 0xd6,
    0x29, 0x96, 0x30, 0xf7, 0xfa, 0x97, 0x2e, 0xf8,
];

/// SHA-256 midstate of `Simplicity\x1fIdentity`.
#[rustfmt::skip]
const IDENTITY_IV: [u8; 32] = [
    0x0c, 0x5b, 0xc1, 0xce, 0xc8, 0xf1, 0x41, 0x85,
    0x0e, 0x33, 0x3e, 0x28, 0xea, 0x01, 0xc0, 0x5a,
    0xc6, 0x42, 0xeb, 0x30, 0xb4, 0x9e, 0x69, 0x2c,
    0x56, 0xb1, 0x22, 0xbb, 0x69, 0x49, 0xc5, 0xcd,
];

/// SHA-256 midstate of `Simplicity\x1fIdentity\x1fwitness`.
#[rustfmt::skip]
const WITNESS_IMR_IV: [u8; 32] = [
    0xcb, 0x37, 0xff, 0x70, 0x01, 0xc6, 0x2d, 0x94,
    0x42, 0x4f, 0x98, 0x7f, 0x30, 0x23, 0xb3, 0x5e,
    0x30, 0xd2, 0x17, 0x23, 0x96, 0x27, 0x6f, 0x89,
    0xd0, 0x9f, 0x07, 0xaa, 0x67, 0xb6, 0x21, 0x96,
];

fn bip340_iv(tag: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag);
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_ref());
    engine.input(tag_hash.as_ref());
    engine.midstate().to_byte_array()
}

fn jet_iv() -> [u8; 32] {
    static IV: OnceLock<[u8; 32]> = OnceLock::new();
    *IV.get_or_init(|| bip340_iv(b"Simplicity\x1fJet"))
}

/// Runs one 512-bit SHA-256 compression block `(left || right)` from `iv`.
pub(crate) fn compress(iv: [u8; 32], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut engine = sha256::HashEngine::from_midstate(sha256::Midstate::from_byte_array(iv), 0);
    engine.input(left);
    engine.input(right);
    engine.midstate().to_byte_array()
}

pub(crate) fn tmr_sum(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    compress(SUM_TMR_IV, a, b)
}

pub(crate) fn tmr_prod(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    compress(PROD_TMR_IV, a, b)
}

pub(crate) fn compute_ihr(imr: &[u8; 32], source_tmr: &[u8; 32], target_tmr: &[u8; 32]) -> [u8; 32] {
    let pass1 = compress(IDENTITY_IV, &ZERO32, imr);
    compress(pass1, source_tmr, target_tmr)
}

/// Bitwise SHA-256 of a compact witness value bitstring, matching
/// `simplicity_sha256_bitstring`.
fn sha256_bitstring(bits: &[bool]) -> Result<[u8; 32], String> {
    let bit_length = bits.len();
    charge_len(bit_length.div_ceil(8).max(1))?;
    let mut bytes: Vec<u8> = bits
        .chunks(8)
        .map(|c| {
            let mut b = 0u8;
            for (i, &x) in c.iter().enumerate() {
                if x {
                    b |= 1u8 << 7usize.saturating_sub(i);
                }
            }
            b
        })
        .collect();
    let rem8 = bit_length % 8;
    if rem8 == 0 {
        bytes.push(0x80);
    } else if let Some(last) = bytes.last_mut() {
        *last |= 1u8 << 7usize.saturating_sub(rem8);
    }
    let rem64 = bytes.len() % 64;
    let pad = if rem64 > 56 {
        56usize.saturating_add(64usize.saturating_sub(rem64))
    } else {
        56usize.saturating_sub(rem64)
    };
    bytes.resize(bytes.len().saturating_add(pad), 0x00);
    bytes.extend_from_slice(&(bit_length as u64).to_be_bytes());
    charge_len(bytes.len() / 64)?;
    let mut engine = sha256::HashEngine::default();
    engine.input(&bytes);
    Ok(engine.midstate().to_byte_array())
}

fn witness_imr(bits: &[bool], target_tmr: &[u8; 32]) -> Result<[u8; 32], String> {
    let val_hash = sha256_bitstring(bits)?;
    Ok(compress(WITNESS_IMR_IV, &val_hash, target_tmr))
}

// ---------------------------------------------------------------------------
// Flat resolved types (`Structure`) with non-recursive Drop

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TypeKind {
    Unit,
    Sum(usize, usize),
    Prod(usize, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TypeEntry {
    pub kind: TypeKind,
    pub tmr: [u8; 32],
    pub bit_width: u64,
    pub depth: usize,
}

/// A resolved Simplicity type (`1`, `A + B`, or `A * B`), backed by a flat
/// deduplicated table with cached type Merkle root, bit-width and depth.
///
/// Cloning or dropping a `Structure` does not recurse over the type's levels.
#[derive(Debug, Clone)]
pub struct Structure {
    pub(crate) nodes: Arc<[TypeEntry]>,
    pub(crate) root: usize,
}

impl PartialEq for Structure {
    fn eq(&self, other: &Self) -> bool {
        self.tmr() == other.tmr()
    }
}

impl Eq for Structure {}

impl Structure {
    /// The unit type `1`.
    #[must_use]
    pub fn unit() -> Self {
        static UNIT: OnceLock<Arc<[TypeEntry]>> = OnceLock::new();
        let nodes = Arc::clone(UNIT.get_or_init(|| {
            Arc::from([TypeEntry {
                kind: TypeKind::Unit,
                tmr: UNIT_TMR,
                bit_width: 0,
                depth: 1,
            }])
        }));
        Self { nodes, root: 0 }
    }

    /// The sum type `left + right`.
    #[must_use]
    pub fn sum(left: &Self, right: &Self) -> Self {
        let mut b = TypeBuilder::default();
        let l = b.import(left);
        let r = b.import(right);
        let root = b.sum(l, r);
        b.finish(root)
    }

    /// The product type `left * right`.
    #[must_use]
    pub fn product(left: &Self, right: &Self) -> Self {
        let mut b = TypeBuilder::default();
        let l = b.import(left);
        let r = b.import(right);
        let root = b.prod(l, r);
        b.finish(root)
    }

    fn entry(&self) -> TypeEntry {
        self.nodes.get(self.root).copied().unwrap_or(TypeEntry {
            kind: TypeKind::Unit,
            tmr: UNIT_TMR,
            bit_width: 0,
            depth: 1,
        })
    }

    /// The type Merkle root of this type.
    #[must_use]
    pub fn tmr(&self) -> [u8; 32] {
        self.entry().tmr
    }

    /// The Bit Machine bit-width of this type (saturating at `u64::MAX`).
    #[must_use]
    pub fn bit_width(&self) -> u64 {
        self.entry().bit_width
    }

    /// The depth of this type (`1` for unit, `1 + max(left, right)` otherwise).
    #[must_use]
    pub fn depth(&self) -> usize {
        self.entry().depth
    }

    /// Whether this type is unit (`1`).
    #[must_use]
    pub fn is_unit(&self) -> bool {
        matches!(self.entry().kind, TypeKind::Unit)
    }

    /// The two arms `(A, B)` when this type is `A + B`.
    #[must_use]
    pub fn as_sum(&self) -> Option<(Self, Self)> {
        match self.entry().kind {
            TypeKind::Sum(a, b) => Some((
                Self { nodes: Arc::clone(&self.nodes), root: a },
                Self { nodes: Arc::clone(&self.nodes), root: b },
            )),
            _ => None,
        }
    }

    /// The two elements `(A, B)` when this type is `A * B`.
    #[must_use]
    pub fn as_product(&self) -> Option<(Self, Self)> {
        match self.entry().kind {
            TypeKind::Prod(a, b) => Some((
                Self { nodes: Arc::clone(&self.nodes), root: a },
                Self { nodes: Arc::clone(&self.nodes), root: b },
            )),
            _ => None,
        }
    }
}

/// Builds one or more [`Structure`]s into a single flat deduplicated table.
#[derive(Default)]
pub(crate) struct TypeBuilder {
    entries: Vec<TypeEntry>,
    by_tmr: BTreeMap<[u8; 32], usize>,
}

impl TypeBuilder {
    pub(crate) fn unit(&mut self) -> usize {
        if let Some(&idx) = self.by_tmr.get(&UNIT_TMR) {
            return idx;
        }
        let idx = self.entries.len();
        self.entries.push(TypeEntry {
            kind: TypeKind::Unit,
            tmr: UNIT_TMR,
            bit_width: 0,
            depth: 1,
        });
        self.by_tmr.insert(UNIT_TMR, idx);
        idx
    }

    fn entry(&self, i: usize) -> TypeEntry {
        self.entries.get(i).copied().unwrap_or(TypeEntry {
            kind: TypeKind::Unit,
            tmr: UNIT_TMR,
            bit_width: 0,
            depth: 1,
        })
    }

    pub(crate) fn sum(&mut self, a: usize, b: usize) -> usize {
        let (ea, eb) = (self.entry(a), self.entry(b));
        let tmr = tmr_sum(&ea.tmr, &eb.tmr);
        if let Some(&idx) = self.by_tmr.get(&tmr) {
            return idx;
        }
        let idx = self.entries.len();
        self.entries.push(TypeEntry {
            kind: TypeKind::Sum(a, b),
            tmr,
            bit_width: 1u64.saturating_add(ea.bit_width.max(eb.bit_width)),
            depth: ea.depth.max(eb.depth).saturating_add(1),
        });
        self.by_tmr.insert(tmr, idx);
        idx
    }

    pub(crate) fn prod(&mut self, a: usize, b: usize) -> usize {
        let (ea, eb) = (self.entry(a), self.entry(b));
        let tmr = tmr_prod(&ea.tmr, &eb.tmr);
        if let Some(&idx) = self.by_tmr.get(&tmr) {
            return idx;
        }
        let idx = self.entries.len();
        self.entries.push(TypeEntry {
            kind: TypeKind::Prod(a, b),
            tmr,
            // Saturates at u64::MAX; cost analysis clamps to COST_CAP (0xffff_ffff),
            // matching C `simplicity_computeTypeAnalyses` (`bounded_add` on `ubounded`).
            bit_width: ea.bit_width.saturating_add(eb.bit_width),
            depth: ea.depth.max(eb.depth).saturating_add(1),
        });
        self.by_tmr.insert(tmr, idx);
        idx
    }

    /// Imports `s` into this builder, charging its imported entry count via
    /// `charge_step` before allocating or hashing any entry.
    pub(crate) fn import_metered<E>(
        &mut self,
        s: &Structure,
        mut charge_step: impl FnMut(u64) -> Result<(), E>,
    ) -> Result<usize, E> {
        let invalid_root = s.root >= s.nodes.len();
        let end = s.root.saturating_add(1).min(s.nodes.len());
        let cost = u64::try_from(end)
            .unwrap_or(u64::MAX)
            .saturating_add(u64::from(invalid_root));
        charge_step(cost)?;
        let mut map = Vec::with_capacity(end);
        for i in 0..end {
            let mapped = match s.nodes.get(i).map(|e| e.kind) {
                Some(TypeKind::Sum(a, b)) => {
                    let la = map.get(a).copied().unwrap_or(0);
                    let rb = map.get(b).copied().unwrap_or(0);
                    self.sum(la, rb)
                }
                Some(TypeKind::Prod(a, b)) => {
                    let la = map.get(a).copied().unwrap_or(0);
                    let rb = map.get(b).copied().unwrap_or(0);
                    self.prod(la, rb)
                }
                _ => self.unit(),
            };
            map.push(mapped);
        }
        Ok(map.get(s.root).copied().unwrap_or_else(|| self.unit()))
    }

    pub(crate) fn import(&mut self, s: &Structure) -> usize {
        match self.import_metered(s, |_| Ok::<(), std::convert::Infallible>(())) {
            Ok(idx) => idx,
            Err(never) => match never {},
        }
    }

    pub(crate) fn finish(self, root: usize) -> Structure {
        Structure { nodes: self.entries.into(), root }
    }

    pub(crate) fn into_arc(self) -> Arc<[TypeEntry]> {
        self.entries.into()
    }
}

// ---------------------------------------------------------------------------
// Scanned DAG nodes and scanning

/// A constant word of `2^log` bits (`0 <= log < 32`), packed MSB-first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WordBits {
    pub log: u32,
    pub bytes: Vec<u8>,
}

impl WordBits {
    pub(crate) fn len_bits(&self) -> usize {
        1usize.checked_shl(self.log).unwrap_or(0)
    }

    pub(crate) fn bit(&self, idx: usize) -> bool {
        let byte = self.bytes.get(idx / 8).copied().unwrap_or(0);
        (byte >> 7usize.saturating_sub(idx & 7)) & 1 == 1
    }
}

/// Computes the CMR of a constant word node using the library's `Cmr`
/// constructors (`unit`, `injl`, `injr`, `pair`, `from_byte_array`).
fn word_cmr(w: &WordBits) -> Result<Cmr, String> {
    let len = w.len_bits();
    charge_len(len.max(1))?;
    let bit0 = Cmr::injl(Cmr::unit());
    let bit1 = Cmr::injr(Cmr::unit());
    let mut stack: Vec<Cmr> = Vec::with_capacity(33);
    for idx in 0..len {
        stack.push(if w.bit(idx) { bit1 } else { bit0 });
        let mut j = idx;
        while j & 1 == 1 {
            let (Some(r), Some(l)) = (stack.pop(), stack.pop()) else {
                return Err("word cmr stack underflow".into());
            };
            stack.push(Cmr::pair(l, r));
            j >>= 1;
        }
    }
    let Some(scribe) = stack.pop() else {
        return Err("empty word cmr".into());
    };
    let mut tmr = tmr_sum(&UNIT_TMR, &UNIT_TMR);
    for _ in 0..w.log {
        charge(1)?;
        tmr = tmr_prod(&tmr, &tmr);
    }
    let pass1 = compress(IDENTITY_IV, &ZERO32, &scribe.to_byte_array());
    let pass2 = compress(pass1, &UNIT_TMR, &tmr);
    let mut weight_blk = [0u8; 32];
    if let Some(tail) = weight_blk.get_mut(24..) {
        tail.copy_from_slice(&(len as u64).to_be_bytes());
    }
    Ok(Cmr::from_byte_array(compress(jet_iv(), &weight_blk, &pass2)))
}

/// A node as the encoding gives it; children are absolute indices.
#[derive(Debug, Clone)]
pub(crate) enum Scanned {
    Iden,
    Unit,
    InjL(usize),
    InjR(usize),
    Take(usize),
    Drop(usize),
    Comp(usize, usize),
    Case(usize, usize),
    Pair(usize, usize),
    Witness,
    Fail(FailEntropy),
    Hidden(Cmr),
    Jet(Elements),
    Word(WordBits),
}

impl Scanned {
    pub(crate) fn children(&self) -> (Option<usize>, Option<usize>) {
        match *self {
            Scanned::InjL(a) | Scanned::InjR(a) | Scanned::Take(a) | Scanned::Drop(a) => (Some(a), None),
            Scanned::Comp(a, b) | Scanned::Case(a, b) | Scanned::Pair(a, b) => (Some(a), Some(b)),
            _ => (None, None),
        }
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Scanned::Iden => "iden",
            Scanned::Unit => "unit",
            Scanned::InjL(_) => "injl",
            Scanned::InjR(_) => "injr",
            Scanned::Take(_) => "take",
            Scanned::Drop(_) => "drop",
            Scanned::Comp(..) => "comp",
            Scanned::Case(..) => "case",
            Scanned::Pair(..) => "pair",
            Scanned::Witness => "witness",
            Scanned::Fail(_) => "fail",
            Scanned::Hidden(_) => "hidden",
            Scanned::Jet(_) => "jet",
            Scanned::Word(_) => "word",
        }
    }
}

/// Explicit resource bounds enforced by [`gate_foreign_program`] before any
/// foreign Simplicity program is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForeignProgramBounds {
    /// Maximum encoded program size in bytes (clamped to [`MAX_PROGRAM_BYTES`]).
    pub max_program_bytes: usize,
    /// Maximum witness data size in bytes when witness data is supplied
    /// (clamped to [`MAX_WITNESS_BYTES`]).
    pub max_witness_bytes: usize,
    /// Maximum number of encoded DAG nodes.
    pub max_nodes: usize,
    /// Maximum DAG child-chain depth (clamped to [`MAX_NODE_DEPTH`]).
    pub max_node_depth: usize,
    /// Maximum resolved type depth (clamped to [`MAX_TYPE_DEPTH`]).
    pub max_type_depth: usize,
    /// Maximum type variables allocated during inference (clamped to [`MAX_TYPE_VARS`]).
    pub max_type_vars: u64,
    /// Maximum bit-width of any witness node's inferred type (clamped to [`MAX_WITNESS_BITS`]).
    pub max_witness_bits: u64,
    /// Maximum budget steps this gate call may take (clamped to [`budget::ALLOWANCE`]).
    pub max_steps: u64,
    /// Optional cap on the static execution cost in milli weight units.
    pub max_cost_milli: Option<u64>,
}

impl ForeignProgramBounds {
    /// The reader's standard ceiling bounds, with no extra cost cap.
    pub const DEFAULT: Self = Self {
        max_program_bytes: MAX_PROGRAM_BYTES,
        max_witness_bytes: MAX_WITNESS_BYTES,
        max_nodes: MAX_PROGRAM_BYTES * 2,
        max_node_depth: MAX_NODE_DEPTH,
        max_type_depth: MAX_TYPE_DEPTH,
        max_type_vars: MAX_TYPE_VARS,
        max_witness_bits: MAX_WITNESS_BITS,
        max_steps: budget::ALLOWANCE,
        max_cost_milli: None,
    };

    /// Standard bounds with `max_cost_milli` capped at `earned_wu * 1,000`.
    #[must_use]
    pub const fn for_budget_wu(earned_wu: u64) -> Self {
        let mut b = Self::DEFAULT;
        b.max_cost_milli = Some(earned_wu.saturating_mul(1000));
        b
    }

    fn clamped(&self) -> Self {
        Self {
            max_program_bytes: self.max_program_bytes.min(MAX_PROGRAM_BYTES),
            max_witness_bytes: self.max_witness_bytes.min(MAX_WITNESS_BYTES),
            max_nodes: self.max_nodes.min(MAX_PROGRAM_BYTES.saturating_mul(2).saturating_add(1)),
            max_node_depth: self.max_node_depth.min(MAX_NODE_DEPTH),
            max_type_depth: self.max_type_depth.min(MAX_TYPE_DEPTH),
            max_type_vars: self.max_type_vars.min(MAX_TYPE_VARS),
            max_witness_bits: self.max_witness_bits.min(MAX_WITNESS_BITS),
            max_steps: self.max_steps.min(budget::ALLOWANCE),
            max_cost_milli: self.max_cost_milli,
        }
    }
}

impl Default for ForeignProgramBounds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Verified properties of a foreign Simplicity program accepted by
/// [`gate_foreign_program`].
///
/// This summary covers program decoding, canonical post-order, type inference,
/// maximal sharing, witness bit-width, and the static milli-weight cost bound.
/// It does not compute the Bit Machine `cellsBound` (`CELLS_MAX`), which
/// consensus checks separately during execution.
///
/// When witness data is supplied to [`gate_foreign_program`], `fail` nodes are
/// refused (matching consensus spend decoding). `fail` nodes are permitted
/// only when validating an unpruned committed program (`witness` is `None`)
/// whose failing arms have not yet been pruned to `Hidden`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignProgramSummary {
    /// Commitment Merkle root of the program.
    pub cmr: Cmr,
    /// Identity hash root of the program's root node: `Some` when the program
    /// has no witness nodes or when witness data was supplied, `None` for an
    /// unsatisfied program containing witness nodes.
    pub ih_root: Option<Ihr>,
    /// Number of encoded DAG nodes (hidden nodes included).
    pub node_count: usize,
    /// Maximum child-chain depth of the DAG.
    pub node_depth: usize,
    /// Maximum depth of any resolved type in the program.
    pub max_type_depth: usize,
    /// Inferred target type of each witness node, in encoding order.
    pub witness_types: Vec<Structure>,
    /// Static execution cost bound in milli weight units.
    pub estimated_cost: u64,
    /// Budget steps charged during this gate call.
    pub steps: u64,
}

/// Structured refusal returned by [`gate_foreign_program`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForeignProgramError {
    /// Program byte length exceeds `max`.
    ProgramBytesExceeded { len: usize, max: usize },
    /// Witness byte length exceeds `max`.
    WitnessBytesExceeded { len: usize, max: usize },
    /// Encoded node count exceeds `max`.
    NodeCountExceeded { count: usize, max: usize },
    /// Node chain depth exceeds `max`.
    NodeDepthExceeded { depth: usize, max: usize },
    /// Type variable count exceeds `max`.
    TypeVarsExceeded { max: u64 },
    /// Resolved type depth exceeds `max`.
    TypeDepthExceeded { depth: usize, max: usize },
    /// A witness node's inferred bit-width exceeds `max`.
    WitnessWidthExceeded { index: usize, width: u64, max: u64 },
    /// Static execution cost exceeds `max_cost_milli`.
    CostExceeded { cost_milli: u64, max_cost_milli: u64 },
    /// Budget steps exceed `max_steps`.
    StepLimitExceeded { max_steps: u64 },
    /// Malformed bitstream, combinator, canonical order, or witness data.
    Malformed(String),
    /// Type unification or occurs-check failure.
    TypeMismatch(String),
    /// Non-maximal sharing.
    NonMaximalSharing(String),
}

impl fmt::Display for ForeignProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProgramBytesExceeded { len, max } => {
                write!(f, "the program is {len} bytes, more than the limit of {max}")
            }
            Self::WitnessBytesExceeded { len, max } => {
                write!(f, "the spend's witness data is {len} bytes, more than the limit of {max}")
            }
            Self::NodeCountExceeded { count, max } => {
                write!(f, "the program has {count} nodes, more than the limit of {max}")
            }
            Self::NodeDepthExceeded { max, .. } => {
                write!(f, "the program's nodes are more than {max} deep, over the limit of {max}")
            }
            Self::TypeVarsExceeded { max } => {
                write!(f, "the programs need more than {max} type variables, over the limit of {max}")
            }
            Self::TypeDepthExceeded { max, .. } => {
                write!(f, "a type of the program is more than {max} levels deep, over the limit of {max}")
            }
            Self::WitnessWidthExceeded { index, max, .. } => {
                write!(f, "witness node {index} is wider than {max} bits, over the limit of {max}")
            }
            Self::CostExceeded { cost_milli, max_cost_milli } => {
                write!(
                    f,
                    "the program's cost bound is {cost_milli} milli weight units, over the limit of {max_cost_milli}"
                )
            }
            Self::StepLimitExceeded { max_steps } => {
                write!(f, "the reading takes more than {max_steps} steps, over the limit of {max_steps}")
            }
            Self::Malformed(m) | Self::TypeMismatch(m) | Self::NonMaximalSharing(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ForeignProgramError {}

fn map_charge_err(e: String, max_steps: u64) -> ForeignProgramError {
    if e.contains("steps, over the limit of") {
        ForeignProgramError::StepLimitExceeded { max_steps }
    } else {
        ForeignProgramError::Malformed(e)
    }
}

fn bits_left(len_bytes: usize, read: usize) -> usize {
    len_bytes.saturating_mul(8).saturating_sub(read)
}

fn early<E>(_: E) -> ForeignProgramError {
    ForeignProgramError::Malformed("the program does not decode: the bits end early".to_string())
}

/// Resolves a node's child back-offset `back` at `index`, requiring
/// `1 <= back <= index` so the child index is strictly less than `index`.
fn resolve_back_offset(index: usize, back: usize) -> Result<usize, ForeignProgramError> {
    if back == 0 {
        return Err(ForeignProgramError::Malformed(
            "the program does not decode: a node refers to itself".to_string(),
        ));
    }
    index.checked_sub(back).ok_or_else(|| {
        ForeignProgramError::Malformed(
            "the program does not decode: a node refers past the start".to_string(),
        )
    })
}

/// Converts a word length natural `n` (`1..=32`) into its base-2 log (`0..=31`).
fn word_log_from_natural(n: u32) -> Result<u32, ForeignProgramError> {
    let log = n.checked_sub(1).ok_or_else(|| {
        ForeignProgramError::Malformed(
            "the program does not decode: a word length cannot be zero".to_string(),
        )
    })?;
    if log >= 32 {
        return Err(ForeignProgramError::Malformed(
            "the program does not decode: a word is too wide".to_string(),
        ));
    }
    Ok(log)
}

/// Verifies canonical left-to-right post-order without recursion, matching
/// `simplicity_verifyCanonicalOrder`.
fn verify_canonical_order(nodes: &[Scanned], max_steps: u64) -> Result<(), ForeignProgramError> {
    let len = nodes.len();
    let Some(mut top) = len.checked_sub(1) else {
        return Err(ForeignProgramError::Malformed("the program does not decode: it has no node".into()));
    };
    let mut bottom = 0usize;
    let mut aux = vec![0usize; len];
    if let Some(slot) = aux.get_mut(top) {
        *slot = len;
    }
    while top < len {
        charge(1).map_err(|e| map_charge_err(e, max_steps))?;
        let (a, b) = nodes.get(top).map_or((None, None), Scanned::children);
        if let Some(child) = a {
            if child >= top {
                return Err(ForeignProgramError::Malformed(
                    "the program does not decode: program not in canonical order".into(),
                ));
            }
            if bottom < child {
                if let Some(slot) = aux.get_mut(child) {
                    *slot = top;
                }
                top = child;
                continue;
            }
            if bottom == child {
                bottom = bottom.saturating_add(1);
            }
        }
        if let Some(child) = b {
            if child >= top {
                return Err(ForeignProgramError::Malformed(
                    "the program does not decode: program not in canonical order".into(),
                ));
            }
            if bottom < child {
                if let Some(slot) = aux.get_mut(child) {
                    *slot = top;
                }
                top = child;
                continue;
            }
            if bottom == child {
                bottom = bottom.saturating_add(1);
            }
        }
        if bottom < top {
            return Err(ForeignProgramError::Malformed(
                "the program does not decode: program not in canonical order".into(),
            ));
        }
        if bottom == top {
            bottom = bottom.saturating_add(1);
        }
        top = aux.get(top).copied().unwrap_or(len);
    }
    if bottom != len {
        return Err(ForeignProgramError::Malformed(
            "the program does not decode: program not in canonical order".into(),
        ));
    }
    Ok(())
}

pub(crate) struct ScannedDag {
    pub nodes: Vec<Scanned>,
    pub above_witness: Vec<bool>,
    pub max_depth: usize,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn scan_with_bounds(
    bytes: &[u8],
    committed_fail_only: bool,
    refer_once_witness: bool,
    forbid_fail: bool,
    bounds: &ForeignProgramBounds,
) -> Result<ScannedDag, ForeignProgramError> {
    let chg = |n: u64| charge(n).map_err(|e| map_charge_err(e, bounds.max_steps));
    let chg_len = |n: usize| charge_len(n).map_err(|e| map_charge_err(e, bounds.max_steps));

    if bytes.len() > bounds.max_program_bytes {
        return Err(ForeignProgramError::ProgramBytesExceeded {
            len: bytes.len(),
            max: bounds.max_program_bytes,
        });
    }
    budget::measure(|m| {
        m.program_bytes = m.program_bytes.saturating_add(bytes.len() as u64);
        m.programs = m.programs.saturating_add(1);
    });
    let mut bits = BitIter::from(bytes);
    let mut word_bits = 0usize;
    let len = bits
        .read_natural::<usize>(None)
        .map_err(|e| ForeignProgramError::Malformed(format!("the program does not decode: {e}")))?;
    if len > (bits_left(bytes.len(), bits.n_total_read()) / 4).saturating_add(1) {
        return Err(ForeignProgramError::Malformed(
            "the program does not decode: the bits end early".into(),
        ));
    }
    if len > bounds.max_nodes {
        return Err(ForeignProgramError::NodeCountExceeded {
            count: len,
            max: bounds.max_nodes,
        });
    }
    let mut nodes: Vec<Scanned> = Vec::with_capacity(len);
    for index in 0..len {
        chg(1)?;
        let child = |bits: &mut BitIter<_>| -> Result<usize, ForeignProgramError> {
            let back: usize = bits.read_natural(Some(index)).map_err(|_| {
                ForeignProgramError::Malformed(
                    "the program does not decode: a node refers past the start".to_string(),
                )
            })?;
            resolve_back_offset(index, back)
        };
        let node = if bits.read_bit().map_err(early)? {
            if bits.read_bit().map_err(early)? {
                Scanned::Jet(Elements::decode(&mut bits).map_err(|_| {
                    ForeignProgramError::Malformed("the program does not decode: an unknown jet".to_string())
                })?)
            } else {
                let n: u32 = bits.read_natural(Some(32u32)).map_err(|_| {
                    ForeignProgramError::Malformed("the program does not decode: a word is too wide".to_string())
                })?;
                let log = word_log_from_natural(n)?;
                let width = 1usize.checked_shl(log).unwrap_or(usize::MAX);
                if width > bits_left(bytes.len(), bits.n_total_read()) {
                    return Err(ForeignProgramError::Malformed(
                        "the program does not decode: the bits end early".into(),
                    ));
                }
                chg_len(width)?;
                word_bits = word_bits.saturating_add(width);
                let mut packed = vec![0u8; width.div_ceil(8).max(1)];
                for bi in 0..width {
                    let b = bits.read_bit().map_err(early)?;
                    if b {
                        if let Some(slot) = packed.get_mut(bi / 8) {
                            *slot |= 1u8 << 7usize.saturating_sub(bi & 7);
                        }
                    }
                }
                Scanned::Word(WordBits { log, bytes: packed })
            }
        } else {
            match (bits.read_bit().map_err(early)?, bits.read_bit().map_err(early)?) {
                (false, false) => {
                    let sub = (bits.read_bit().map_err(early)?, bits.read_bit().map_err(early)?);
                    let i = child(&mut bits)?;
                    let j = child(&mut bits)?;
                    match sub {
                        (false, false) => Scanned::Comp(i, j),
                        (false, true) => Scanned::Case(i, j),
                        (true, false) => Scanned::Pair(i, j),
                        (true, true) => {
                            return Err(ForeignProgramError::Malformed(
                                "the program has a disconnect node".into(),
                            ))
                        }
                    }
                }
                (false, true) => {
                    let sub = (bits.read_bit().map_err(early)?, bits.read_bit().map_err(early)?);
                    let i = child(&mut bits)?;
                    match sub {
                        (false, false) => Scanned::InjL(i),
                        (false, true) => Scanned::InjR(i),
                        (true, false) => Scanned::Take(i),
                        (true, true) => Scanned::Drop(i),
                    }
                }
                (true, false) => match (bits.read_bit().map_err(early)?, bits.read_bit().map_err(early)?) {
                    (false, false) => Scanned::Iden,
                    (false, true) => Scanned::Unit,
                    (true, false) => {
                        if forbid_fail {
                            return Err(ForeignProgramError::Malformed(
                                "the program contains a fail node".into(),
                            ));
                        }
                        Scanned::Fail(bits.read_fail_entropy().map_err(early)?)
                    }
                    (true, true) => {
                        return Err(ForeignProgramError::Malformed(
                            "the program does not decode: a reserved code".into(),
                        ))
                    }
                },
                (true, true) => {
                    if bits.read_bit().map_err(early)? {
                        Scanned::Witness
                    } else {
                        let cmr = bits.read_cmr().map_err(early)?;
                        let h: [u8; 32] = cmr.to_byte_array();
                        if committed_fail_only && h != crate::descriptor3::fail_root().to_byte_array() {
                            return Err(ForeignProgramError::Malformed(format!(
                                "the program does not decode: the program has a hidden node whose root {cmr} is not a fail's; \
                                 a program compiled with debug symbols holds such nodes: seal one compiled without them"
                            )));
                        }
                        Scanned::Hidden(cmr)
                    }
                }
            }
        };
        nodes.push(node);
    }
    chg_len(bits.n_total_read().saturating_sub(word_bits))?;
    bits.close()
        .map_err(|e| ForeignProgramError::Malformed(format!("the program does not decode: {e}")))?;
    if nodes.is_empty() {
        return Err(ForeignProgramError::Malformed("the program does not decode: it has no node".into()));
    }

    // Hidden nodes: unique roots, only as one arm of a case, never the root.
    let is_hidden = |i: usize, ns: &[Scanned]| matches!(ns.get(i), Some(Scanned::Hidden(_)));
    let mut hidden_cmrs: BTreeSet<[u8; 32]> = BTreeSet::new();
    for n in &nodes {
        chg(1)?;
        if let Scanned::Hidden(cmr) = n {
            if !hidden_cmrs.insert(cmr.to_byte_array()) {
                return Err(ForeignProgramError::NonMaximalSharing(
                    "the program does not decode: its sharing is not maximal".into(),
                ));
            }
        }
        let (a, b) = n.children();
        let bad = match n {
            Scanned::Case(x, y) => is_hidden(*x, &nodes) && is_hidden(*y, &nodes),
            _ => a.is_some_and(|x| is_hidden(x, &nodes)) || b.is_some_and(|y| is_hidden(y, &nodes)),
        };
        if bad {
            return Err(ForeignProgramError::Malformed(
                "the program does not decode: a hidden node outside a case, or both of a case's children hidden"
                    .into(),
            ));
        }
    }
    if matches!(nodes.last(), Some(Scanned::Hidden(_))) {
        return Err(ForeignProgramError::Malformed("the program does not decode: the root is hidden".into()));
    }

    // Canonical post-order check (every node reachable, left before right).
    verify_canonical_order(&nodes, bounds.max_steps)?;

    // Node depth, children before parents.
    let mut depth: Vec<usize> = Vec::with_capacity(nodes.len());
    let mut max_depth = 0usize;
    for n in &nodes {
        chg(1)?;
        let (a, b) = n.children();
        let d = a
            .and_then(|x| depth.get(x).copied())
            .unwrap_or(0)
            .max(b.and_then(|y| depth.get(y).copied()).unwrap_or(0))
            .saturating_add(1);
        if d > bounds.max_node_depth {
            return Err(ForeignProgramError::NodeDepthExceeded {
                depth: d,
                max: bounds.max_node_depth,
            });
        }
        max_depth = max_depth.max(d);
        depth.push(d);
    }

    // Track witness ancestors, and when required (committed programs without
    // witness data), enforce refer-once on witness nodes and nodes above them.
    let mut above_witness: Vec<bool> = Vec::with_capacity(nodes.len());
    let mut refs: Vec<u8> = if refer_once_witness { vec![0; nodes.len()] } else { Vec::new() };
    for n in &nodes {
        chg(1)?;
        let (a, b) = n.children();
        let mut aw = matches!(n, Scanned::Witness);
        for c in [a, b].into_iter().flatten() {
            let child_aw = above_witness.get(c).copied().unwrap_or(false);
            aw |= child_aw;
            if refer_once_witness {
                if let Some(r) = refs.get_mut(c) {
                    *r = r.saturating_add(1);
                    if *r > 1 && child_aw {
                        return Err(ForeignProgramError::NonMaximalSharing(
                            "the program's sharing is not maximal: it refers twice to a witness node or a node above one"
                                .into(),
                        ));
                    }
                }
            }
        }
        above_witness.push(aw);
    }

    Ok(ScannedDag { nodes, above_witness, max_depth })
}

// ---------------------------------------------------------------------------
// Type inference and flat type-DAG resolution

#[derive(Clone, Copy)]
enum Bound {
    Free,
    Unit,
    Sum(usize, usize),
    Prod(usize, usize),
}

/// Type variables and their classes, by weighted quick-find.
struct Types {
    rep: Vec<usize>,
    members: Vec<Vec<usize>>,
    bound: Vec<Bound>,
    max_vars: u64,
    max_steps: u64,
    count_in_measures: bool,
}

impl Types {
    fn new(max_vars: u64, max_steps: u64, count_in_measures: bool) -> Self {
        Self {
            rep: Vec::new(),
            members: Vec::new(),
            bound: Vec::new(),
            max_vars,
            max_steps,
            count_in_measures,
        }
    }

    fn new_var(&mut self, b: Bound) -> Result<usize, ForeignProgramError> {
        charge(1).map_err(|e| map_charge_err(e, self.max_steps))?;
        if (self.rep.len() as u64) >= self.max_vars {
            return Err(ForeignProgramError::TypeVarsExceeded { max: self.max_vars });
        }
        if self.count_in_measures && budget::measures().type_vars >= MAX_TYPE_VARS {
            return Err(ForeignProgramError::TypeVarsExceeded { max: MAX_TYPE_VARS });
        }
        let i = self.rep.len();
        self.rep.push(i);
        self.members.push(vec![i]);
        self.bound.push(b);
        if self.count_in_measures {
            budget::measure_type_var();
        }
        Ok(i)
    }

    fn find(&mut self, x: usize) -> Result<usize, ForeignProgramError> {
        charge(1).map_err(|e| map_charge_err(e, self.max_steps))?;
        self.rep
            .get(x)
            .copied()
            .ok_or_else(|| ForeignProgramError::TypeMismatch("a type variable out of range".to_string()))
    }

    fn get(&self, x: usize) -> Bound {
        self.bound.get(x).copied().unwrap_or(Bound::Free)
    }

    fn unify(&mut self, a: usize, b: usize) -> Result<(), ForeignProgramError> {
        let mut work = vec![(a, b)];
        while let Some((x, y)) = work.pop() {
            charge(1).map_err(|e| map_charge_err(e, self.max_steps))?;
            let x = self.find(x)?;
            let y = self.find(y)?;
            if x == y {
                continue;
            }
            let (bx, by) = (self.get(x), self.get(y));
            let kept = match (bx, by) {
                (Bound::Free, b) | (b, Bound::Free) => b,
                (Bound::Unit, Bound::Unit) => Bound::Unit,
                (Bound::Sum(a1, a2), Bound::Sum(b1, b2)) | (Bound::Prod(a1, a2), Bound::Prod(b1, b2)) => {
                    work.push((a2, b2));
                    work.push((a1, b1));
                    bx
                }
                _ => return Err(ForeignProgramError::TypeMismatch("the program does not type".into())),
            };
            self.merge(x, y, kept)?;
        }
        Ok(())
    }

    fn merge(&mut self, x: usize, y: usize, kept: Bound) -> Result<(), ForeignProgramError> {
        let size = |t: &Self, r: usize| t.members.get(r).map_or(0, Vec::len);
        let (big, small) = if size(self, x) >= size(self, y) { (x, y) } else { (y, x) };
        let moved = self.members.get_mut(small).map(std::mem::take).unwrap_or_default();
        charge_len(moved.len()).map_err(|e| map_charge_err(e, self.max_steps))?;
        for v in &moved {
            if let Some(slot) = self.rep.get_mut(*v) {
                *slot = big;
            }
        }
        if let Some(list) = self.members.get_mut(big) {
            list.extend(moved);
        }
        if let Some(slot) = self.bound.get_mut(big) {
            *slot = kept;
        }
        Ok(())
    }

    fn unit(&mut self) -> Result<usize, ForeignProgramError> {
        self.new_var(Bound::Unit)
    }

    fn sum(&mut self, a: usize, b: usize) -> Result<usize, ForeignProgramError> {
        self.new_var(Bound::Sum(a, b))
    }

    fn prod(&mut self, a: usize, b: usize) -> Result<usize, ForeignProgramError> {
        self.new_var(Bound::Prod(a, b))
    }

    fn free(&mut self) -> Result<usize, ForeignProgramError> {
        self.new_var(Bound::Free)
    }

    fn memo_unit(&mut self, memo: &mut BTreeMap<[u8; 32], usize>) -> Result<(usize, [u8; 32]), ForeignProgramError> {
        if let Some(&v) = memo.get(&UNIT_TMR) {
            return Ok((v, UNIT_TMR));
        }
        let v = self.unit()?;
        memo.insert(UNIT_TMR, v);
        Ok((v, UNIT_TMR))
    }

    fn memo_word(
        &mut self,
        log: u32,
        memo: &mut BTreeMap<[u8; 32], usize>,
    ) -> Result<(usize, [u8; 32]), ForeignProgramError> {
        let (u, ut) = self.memo_unit(memo)?;
        let mut tmr = tmr_sum(&ut, &ut);
        let mut v = match memo.get(&tmr).copied() {
            Some(existing) => existing,
            None => {
                let nv = self.sum(u, u)?;
                memo.insert(tmr, nv);
                nv
            }
        };
        for _ in 0..log {
            charge(1).map_err(|e| map_charge_err(e, self.max_steps))?;
            tmr = tmr_prod(&tmr, &tmr);
            v = match memo.get(&tmr).copied() {
                Some(existing) => existing,
                None => {
                    let nv = self.prod(v, v)?;
                    memo.insert(tmr, nv);
                    nv
                }
            };
        }
        Ok((v, tmr))
    }

    /// Parses a jet's static Polish-notation type specification (`TypeName.0`)
    /// directly into type variables, deduplicating each distinct sub-type once
    /// by its TMR, without constructing any library `Final` type.
    fn of_type_name(
        &mut self,
        spec: &[u8],
        memo: &mut BTreeMap<[u8; 32], usize>,
    ) -> Result<usize, ForeignProgramError> {
        let mut stack: Vec<(usize, [u8; 32])> = Vec::with_capacity(16);
        for &c in spec.iter().rev() {
            charge(1).map_err(|e| map_charge_err(e, self.max_steps))?;
            let item = match c {
                b'1' => self.memo_unit(memo)?,
                b'2' => self.memo_word(0, memo)?,
                b'c' => self.memo_word(3, memo)?,
                b's' => self.memo_word(4, memo)?,
                b'i' => self.memo_word(5, memo)?,
                b'l' => self.memo_word(6, memo)?,
                b'h' => self.memo_word(8, memo)?,
                b'+' | b'*' => {
                    let (Some((la, ta)), Some((rb, tb))) = (stack.pop(), stack.pop()) else {
                        return Err(ForeignProgramError::Malformed("a jet's type does not resolve".into()));
                    };
                    let tmr = if c == b'+' { tmr_sum(&ta, &tb) } else { tmr_prod(&ta, &tb) };
                    let v = match memo.get(&tmr).copied() {
                        Some(existing) => existing,
                        None => {
                            let nv = if c == b'+' { self.sum(la, rb)? } else { self.prod(la, rb)? };
                            memo.insert(tmr, nv);
                            nv
                        }
                    };
                    (v, tmr)
                }
                _ => return Err(ForeignProgramError::Malformed("a jet's type does not resolve".into())),
            };
            stack.push(item);
        }
        match stack.as_slice() {
            [(v, _)] => Ok(*v),
            _ => Err(ForeignProgramError::Malformed("a jet's type does not resolve".into())),
        }
    }
}

pub(crate) struct InferredDag {
    pub type_dag: Arc<[TypeEntry]>,
    pub arrows: Vec<(usize, usize)>,
    pub witness_indices: Vec<usize>,
    pub max_type_depth: usize,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn infer_with_bounds(
    nodes: &[Scanned],
    bounds: &ForeignProgramBounds,
    count_in_measures: bool,
) -> Result<InferredDag, ForeignProgramError> {
    let chg = |n: u64| charge(n).map_err(|e| map_charge_err(e, bounds.max_steps));

    let mut ty = Types::new(bounds.max_type_vars, bounds.max_steps, count_in_measures);
    let mut raw_arrows: Vec<(usize, usize)> = Vec::with_capacity(nodes.len());
    let mut jets: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let at = |arrows: &[(usize, usize)], i: usize| -> Result<(usize, usize), ForeignProgramError> {
        arrows.get(i).copied().ok_or_else(|| {
            ForeignProgramError::Malformed("the program does not decode: a node refers past the start".to_string())
        })
    };

    for n in nodes {
        chg(1)?;
        let (s, t) = match n {
            Scanned::Iden => {
                let a = ty.free()?;
                (a, a)
            }
            Scanned::Unit => (ty.free()?, ty.unit()?),
            Scanned::InjL(c) => {
                let (a, b) = at(&raw_arrows, *c)?;
                let r = ty.free()?;
                (a, ty.sum(b, r)?)
            }
            Scanned::InjR(c) => {
                let (a, b) = at(&raw_arrows, *c)?;
                let l = ty.free()?;
                (a, ty.sum(l, b)?)
            }
            Scanned::Take(c) => {
                let (a, b) = at(&raw_arrows, *c)?;
                let r = ty.free()?;
                (ty.prod(a, r)?, b)
            }
            Scanned::Drop(c) => {
                let (a, b) = at(&raw_arrows, *c)?;
                let l = ty.free()?;
                (ty.prod(l, a)?, b)
            }
            Scanned::Comp(x, y) => {
                let (a, b) = at(&raw_arrows, *x)?;
                let (c, d) = at(&raw_arrows, *y)?;
                ty.unify(b, c)?;
                (a, d)
            }
            Scanned::Pair(x, y) => {
                let (a, b) = at(&raw_arrows, *x)?;
                let (c, d) = at(&raw_arrows, *y)?;
                ty.unify(a, c)?;
                (a, ty.prod(b, d)?)
            }
            Scanned::Case(x, y) => {
                let (a, b, c, d) = (ty.free()?, ty.free()?, ty.free()?, ty.free()?);
                for (arm, part) in [(*x, a), (*y, b)] {
                    if matches!(nodes.get(arm), Some(Scanned::Hidden(_))) {
                        continue;
                    }
                    let (s, t) = at(&raw_arrows, arm)?;
                    let want = ty.prod(part, c)?;
                    ty.unify(s, want)?;
                    ty.unify(t, d)?;
                }
                let sum = ty.sum(a, b)?;
                (ty.prod(sum, c)?, d)
            }
            Scanned::Witness | Scanned::Fail(_) | Scanned::Hidden(_) => (ty.free()?, ty.free()?),
            Scanned::Jet(j) => {
                let s = ty.of_type_name(j.source_ty().0, &mut jets)?;
                let t = ty.of_type_name(j.target_ty().0, &mut jets)?;
                (s, t)
            }
            Scanned::Word(word) => {
                let mut w = {
                    let (u1, u2) = (ty.unit()?, ty.unit()?);
                    ty.sum(u1, u2)?
                };
                for _ in 0..word.log {
                    w = ty.prod(w, w)?;
                }
                (ty.unit()?, w)
            }
        };
        raw_arrows.push((s, t));
    }

    let (rs, rt) = raw_arrows
        .last()
        .copied()
        .ok_or_else(|| ForeignProgramError::Malformed("the program does not decode: it has no node".into()))?;
    let u = ty.unit()?;
    ty.unify(rs, u)?;
    ty.unify(rt, u)?;

    // Resolve every variable's finalized type entry (TMR, bit-width, depth)
    // without recursion; a cycle is an infinite type.
    let n = ty.bound.len();
    let mut state: Vec<u8> = vec![0; n]; // 0 new, 1 open, 2 done
    let mut entry_of: Vec<usize> = vec![0; n];
    let mut builder = TypeBuilder::default();
    let unit_entry = builder.unit();
    let mut max_type_depth = 1usize;

    let resolve = |root: usize,
                   ty: &mut Types,
                   state: &mut Vec<u8>,
                   entry_of: &mut Vec<usize>,
                   builder: &mut TypeBuilder,
                   max_type_depth: &mut usize|
     -> Result<(usize, usize, u64), ForeignProgramError> {
        let r = ty.find(root)?;
        let mut stack = vec![(r, false)];
        while let Some((x, ready)) = stack.pop() {
            charge(1).map_err(|e| map_charge_err(e, ty.max_steps))?;
            let st = state.get(x).copied().unwrap_or(2);
            if st == 2 {
                continue;
            }
            let b = ty.get(x);
            let kids = match b {
                Bound::Sum(a, c) | Bound::Prod(a, c) => Some((ty.find(a)?, ty.find(c)?)),
                _ => None,
            };
            if ready {
                let eidx = match (b, kids) {
                    (Bound::Sum(..), Some((a, c))) => {
                        let ea = entry_of.get(a).copied().unwrap_or(unit_entry);
                        let ec = entry_of.get(c).copied().unwrap_or(unit_entry);
                        builder.sum(ea, ec)
                    }
                    (Bound::Prod(..), Some((a, c))) => {
                        let ea = entry_of.get(a).copied().unwrap_or(unit_entry);
                        let ec = entry_of.get(c).copied().unwrap_or(unit_entry);
                        builder.prod(ea, ec)
                    }
                    _ => unit_entry,
                };
                let entry = builder.entry(eidx);
                if entry.depth > bounds.max_type_depth {
                    return Err(ForeignProgramError::TypeDepthExceeded {
                        depth: entry.depth,
                        max: bounds.max_type_depth,
                    });
                }
                *max_type_depth = (*max_type_depth).max(entry.depth);
                if let (Some(es), Some(ss)) = (entry_of.get_mut(x), state.get_mut(x)) {
                    *es = eidx;
                    *ss = 2;
                }
                continue;
            }
            if st == 1 {
                return Err(ForeignProgramError::TypeMismatch(
                    "the program's types are infinite".into(),
                ));
            }
            if let Some(ss) = state.get_mut(x) {
                *ss = 1;
            }
            stack.push((x, true));
            if let Some((a, c)) = kids {
                for k in [c, a] {
                    match state.get(k).copied().unwrap_or(2) {
                        1 => {
                            return Err(ForeignProgramError::TypeMismatch(
                                "the program's types are infinite".into(),
                            ))
                        }
                        0 => stack.push((k, false)),
                        _ => {}
                    }
                }
            }
        }
        let eidx = entry_of.get(r).copied().unwrap_or(unit_entry);
        let entry = builder.entry(eidx);
        Ok((eidx, entry.depth, entry.bit_width))
    };

    let mut arrows: Vec<(usize, usize)> = Vec::with_capacity(nodes.len());
    let mut witness_indices: Vec<usize> = Vec::new();
    for (idx, (node, (s, t))) in nodes.iter().zip(raw_arrows.iter().copied()).enumerate() {
        chg(1)?;
        let (se, _, _) = resolve(s, &mut ty, &mut state, &mut entry_of, &mut builder, &mut max_type_depth)?;
        let (te, _, w) = resolve(t, &mut ty, &mut state, &mut entry_of, &mut builder, &mut max_type_depth)?;
        if matches!(node, Scanned::Witness) {
            let witness_ord = witness_indices.len();
            if w > bounds.max_witness_bits {
                return Err(ForeignProgramError::WitnessWidthExceeded {
                    index: witness_ord,
                    width: w,
                    max: bounds.max_witness_bits,
                });
            }
            witness_indices.push(idx);
        }
        arrows.push((se, te));
    }

    Ok(InferredDag {
        type_dag: builder.into_arc(),
        arrows,
        witness_indices,
        max_type_depth,
    })
}

/// Infers a scanned program's types under the standard limits.
#[cfg(test)]
fn infer(nodes: &[Scanned]) -> Result<InferredDag, String> {
    infer_with_bounds(nodes, &ForeignProgramBounds::DEFAULT, true).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Decoded program, CMR/IHR computation, sharing, witness reading, and costs

/// A fully scanned, typed and sharing-checked program.
#[derive(Debug, Clone)]
pub(crate) struct DecodedProgram {
    pub nodes: Vec<Scanned>,
    pub cmrs: Vec<Cmr>,
    pub above_witness: Vec<bool>,
    pub ihrs: Vec<Option<[u8; 32]>>,
    pub node_depth: usize,
    pub max_type_depth: usize,
    pub type_dag: Arc<[TypeEntry]>,
    pub arrows: Vec<(usize, usize)>,
    pub witness_indices: Vec<usize>,
}

impl DecodedProgram {
    pub(crate) fn root_cmr(&self) -> Cmr {
        self.cmrs.last().copied().unwrap_or_else(Cmr::unit)
    }

    pub(crate) fn root_ihr(&self) -> Option<[u8; 32]> {
        self.ihrs.last().copied().flatten()
    }

    pub(crate) fn target_structure(&self, idx: usize) -> Structure {
        let root = self.arrows.get(idx).map_or(0, |(_, t)| *t);
        Structure { nodes: Arc::clone(&self.type_dag), root }
    }

    pub(crate) fn witness_types(&self) -> Vec<Structure> {
        self.witness_indices.iter().map(|&i| self.target_structure(i)).collect()
    }
}

/// Computes CMRs for all nodes in post-order using the library's `Cmr`
/// constructors.
fn compute_cmrs(nodes: &[Scanned], max_steps: u64) -> Result<Vec<Cmr>, ForeignProgramError> {
    let mut cmrs: Vec<Cmr> = Vec::with_capacity(nodes.len());
    let at = |cmrs: &[Cmr], i: usize| -> Result<Cmr, ForeignProgramError> {
        cmrs.get(i)
            .copied()
            .ok_or_else(|| ForeignProgramError::Malformed("a node's child was not seen before it".into()))
    };
    for n in nodes {
        charge(1).map_err(|e| map_charge_err(e, max_steps))?;
        let c = match n {
            Scanned::Iden => Cmr::iden(),
            Scanned::Unit => Cmr::unit(),
            Scanned::InjL(a) => Cmr::injl(at(&cmrs, *a)?),
            Scanned::InjR(a) => Cmr::injr(at(&cmrs, *a)?),
            Scanned::Take(a) => Cmr::take(at(&cmrs, *a)?),
            Scanned::Drop(a) => Cmr::drop(at(&cmrs, *a)?),
            Scanned::Comp(a, b) => Cmr::comp(at(&cmrs, *a)?, at(&cmrs, *b)?),
            Scanned::Case(a, b) => Cmr::case(at(&cmrs, *a)?, at(&cmrs, *b)?),
            Scanned::Pair(a, b) => Cmr::pair(at(&cmrs, *a)?, at(&cmrs, *b)?),
            Scanned::Witness => Cmr::witness(),
            Scanned::Fail(entropy) => Cmr::fail(*entropy),
            Scanned::Hidden(cmr) => *cmr,
            Scanned::Jet(j) => Cmr::jet(j),
            Scanned::Word(w) => word_cmr(w).map_err(|e| map_charge_err(e, max_steps))?,
        };
        cmrs.push(c);
    }
    Ok(cmrs)
}

/// Computes non-witness IHRs and verifies maximal sharing among all
/// non-witness nodes.
fn compute_non_witness_ihrs_and_check_sharing(
    nodes: &[Scanned],
    cmrs: &[Cmr],
    above_witness: &[bool],
    type_dag: &[TypeEntry],
    arrows: &[(usize, usize)],
    committed_message: bool,
    max_steps: u64,
) -> Result<Vec<Option<[u8; 32]>>, ForeignProgramError> {
    let mut ihrs: Vec<Option<[u8; 32]>> = Vec::with_capacity(nodes.len());
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let tmr_at = |i: usize| type_dag.get(i).map_or(UNIT_TMR, |e| e.tmr);

    for (i, n) in nodes.iter().enumerate() {
        charge(1).map_err(|e| map_charge_err(e, max_steps))?;
        if matches!(n, Scanned::Hidden(_)) || above_witness.get(i).copied().unwrap_or(true) {
            ihrs.push(None);
            continue;
        }
        let imr = cmrs.get(i).copied().unwrap_or_else(Cmr::unit).to_byte_array();
        let (s, t) = arrows.get(i).copied().unwrap_or((0, 0));
        let ihr = compute_ihr(&imr, &tmr_at(s), &tmr_at(t));
        if !seen.insert(ihr) {
            let msg = if committed_message {
                "the program does not decode: its sharing is not maximal"
            } else {
                "the program's sharing is not maximal"
            };
            return Err(ForeignProgramError::NonMaximalSharing(msg.into()));
        }
        ihrs.push(Some(ihr));
    }
    Ok(ihrs)
}

/// Decodes, infers, roots and checks sharing of a program without witness
/// data.
pub(crate) fn decode_with_bounds(
    bytes: &[u8],
    committed_fail_only: bool,
    refer_once_witness: bool,
    forbid_fail: bool,
    bounds: &ForeignProgramBounds,
) -> Result<DecodedProgram, ForeignProgramError> {
    let _term = budget::term(budget::Term::Program);
    let dag = scan_with_bounds(bytes, committed_fail_only, refer_once_witness, forbid_fail, bounds)?;
    let inf = infer_with_bounds(&dag.nodes, bounds, true)?;
    let cmrs = compute_cmrs(&dag.nodes, bounds.max_steps)?;
    let ihrs = compute_non_witness_ihrs_and_check_sharing(
        &dag.nodes,
        &cmrs,
        &dag.above_witness,
        &inf.type_dag,
        &inf.arrows,
        committed_fail_only,
        bounds.max_steps,
    )?;
    Ok(DecodedProgram {
        nodes: dag.nodes,
        cmrs,
        above_witness: dag.above_witness,
        ihrs,
        node_depth: dag.max_depth,
        max_type_depth: inf.max_type_depth,
        type_dag: inf.type_dag,
        arrows: inf.arrows,
        witness_indices: inf.witness_indices,
    })
}

/// Computes `typeSkip` on a [`Structure`] without recursion, memoised by TMR.
pub(crate) fn type_skip(
    f: &Structure,
    memo: &mut BTreeMap<[u8; 32], Option<Structure>>,
) -> Result<Option<Structure>, String> {
    let mut stack: Vec<(Structure, bool)> = vec![(f.clone(), false)];
    while let Some((x, ready)) = stack.pop() {
        charge(1)?;
        let kx = x.tmr();
        if memo.contains_key(&kx) {
            continue;
        }
        let out = if x.bit_width() == 0 {
            Some(None)
        } else if let Some((a, b)) = x.as_product() {
            if a.bit_width() == 0 || b.bit_width() == 0 {
                let other = if a.bit_width() == 0 { b } else { a };
                match memo.get(&other.tmr()) {
                    Some(v) => Some(v.clone()),
                    None if ready => return Err("a type's part was not skipped before it".into()),
                    None => {
                        stack.push((x, true));
                        stack.push((other, false));
                        None
                    }
                }
            } else {
                Some(Some(x.clone()))
            }
        } else {
            Some(Some(x.clone()))
        };
        if let Some(v) = out {
            memo.insert(kx, v);
        }
    }
    memo.get(&f.tmr())
        .cloned()
        .ok_or_else(|| "a type was not skipped".to_string())
}

/// Reads one witness value's compact bits according to `typeSkip`, without
/// recursion.
pub(crate) fn read_value_bits(
    t: &Structure,
    bits: &mut impl Iterator<Item = bool>,
    memo: &mut BTreeMap<[u8; 32], Option<Structure>>,
) -> Result<Vec<bool>, String> {
    let mut out = Vec::new();
    let mut stack = vec![t.clone()];
    while let Some(x) = stack.pop() {
        charge(1)?;
        let Some(x) = type_skip(&x, memo)? else { continue };
        if let Some((a, b)) = x.as_sum() {
            let bit = bits.next().ok_or("the bits end early")?;
            out.push(bit);
            stack.push(if bit { b } else { a });
        } else if let Some((a, b)) = x.as_product() {
            stack.push(b);
            stack.push(a);
        }
    }
    Ok(out)
}

pub(crate) type WitnessBits = Vec<Option<Vec<bool>>>;

/// Reads every witness node's compact bits from `witness`, verifies zero
/// byte-padding, computes full redeem IHRs for all nodes, checks maximal
/// sharing, and returns `(witness_values_by_node_index, root_ihr)`.
pub(crate) fn read_witness_and_check_sharing(
    pruned: &DecodedProgram,
    witness: &[u8],
    max_steps: u64,
) -> Result<(WitnessBits, [u8; 32]), ForeignProgramError> {
    let _term = budget::term(budget::Term::Witness);
    budget::measure(|m| {
        m.witness_bits = m.witness_bits.saturating_add((witness.len() as u64).saturating_mul(8));
    });
    let mut bits = BitIter::from(witness);
    let mut memo = BTreeMap::new();
    let mut values: Vec<Option<Vec<bool>>> = vec![None; pruned.nodes.len()];
    for (idx, n) in pruned.nodes.iter().enumerate() {
        if matches!(n, Scanned::Hidden(_)) {
            continue;
        }
        charge(1).map_err(|e| map_charge_err(e, max_steps))?;
        budget::measure(|m| m.witness_items = m.witness_items.saturating_add(1));
        if matches!(n, Scanned::Witness) {
            let target = pruned.target_structure(idx);
            let v = read_value_bits(&target, &mut bits, &mut memo).map_err(|e| {
                if e.contains("steps, over the limit of") {
                    ForeignProgramError::StepLimitExceeded { max_steps }
                } else {
                    ForeignProgramError::Malformed(e)
                }
            })?;
            if let Some(slot) = values.get_mut(idx) {
                *slot = Some(v);
            }
        }
    }
    let rest: Vec<bool> = bits.take(8).collect();
    if rest.len() >= 8 {
        return Err(ForeignProgramError::Malformed(
            "the witness data has bytes left over".into(),
        ));
    }
    if rest.iter().any(|b| *b) {
        return Err(ForeignProgramError::Malformed(
            "the witness data ends in padding that is not zero".into(),
        ));
    }

    // Full redeem IMR + IHR computation and maximal-sharing check.
    let mut imrs: Vec<[u8; 32]> = Vec::with_capacity(pruned.nodes.len());
    let mut seen_ihrs: BTreeSet<[u8; 32]> = BTreeSet::new();
    let tmr_at = |i: usize| pruned.type_dag.get(i).map_or(UNIT_TMR, |e| e.tmr);
    let imr_at = |imrs: &[[u8; 32]], i: usize| -> Result<Cmr, ForeignProgramError> {
        imrs.get(i)
            .copied()
            .map(Cmr::from_byte_array)
            .ok_or_else(|| ForeignProgramError::Malformed("a node's child was not seen before it".into()))
    };
    let mut root_ihr = ZERO32;
    for (idx, n) in pruned.nodes.iter().enumerate() {
        charge(1).map_err(|e| map_charge_err(e, max_steps))?;
        if let Scanned::Hidden(h) = n {
            imrs.push(h.to_byte_array());
            continue;
        }
        let (s, t) = pruned.arrows.get(idx).copied().unwrap_or((0, 0));
        if let Some(cached) = pruned.ihrs.get(idx).copied().flatten() {
            let cmr_bytes = pruned.cmrs.get(idx).copied().unwrap_or_else(Cmr::unit).to_byte_array();
            imrs.push(cmr_bytes);
            if !seen_ihrs.insert(cached) {
                return Err(ForeignProgramError::NonMaximalSharing(
                    "the program's sharing is not maximal".into(),
                ));
            }
            root_ihr = cached;
            continue;
        }
        let imr_bytes = match n {
            Scanned::Witness => {
                let v = values
                    .get(idx)
                    .and_then(Option::as_ref)
                    .ok_or_else(|| ForeignProgramError::Malformed("a witness node has no value".into()))?;
                witness_imr(v, &tmr_at(t)).map_err(|e| map_charge_err(e, max_steps))?
            }
            Scanned::InjL(a) => Cmr::injl(imr_at(&imrs, *a)?).to_byte_array(),
            Scanned::InjR(a) => Cmr::injr(imr_at(&imrs, *a)?).to_byte_array(),
            Scanned::Take(a) => Cmr::take(imr_at(&imrs, *a)?).to_byte_array(),
            Scanned::Drop(a) => Cmr::drop(imr_at(&imrs, *a)?).to_byte_array(),
            Scanned::Comp(a, b) => Cmr::comp(imr_at(&imrs, *a)?, imr_at(&imrs, *b)?).to_byte_array(),
            Scanned::Case(a, b) => Cmr::case(imr_at(&imrs, *a)?, imr_at(&imrs, *b)?).to_byte_array(),
            Scanned::Pair(a, b) => Cmr::pair(imr_at(&imrs, *a)?, imr_at(&imrs, *b)?).to_byte_array(),
            _ => pruned.cmrs.get(idx).copied().unwrap_or_else(Cmr::unit).to_byte_array(),
        };
        imrs.push(imr_bytes);
        let ihr = compute_ihr(&imr_bytes, &tmr_at(s), &tmr_at(t));
        if !seen_ihrs.insert(ihr) {
            return Err(ForeignProgramError::NonMaximalSharing(
                "the program's sharing is not maximal".into(),
            ));
        }
        root_ihr = ihr;
    }

    Ok((values, root_ihr))
}

fn width_capped(type_dag: &[TypeEntry], idx: usize) -> u64 {
    type_dag.get(idx).map_or(0, |e| e.bit_width.min(COST_CAP))
}

fn jet_cost(j: &Elements) -> Result<u64, String> {
    let c = j.cost();
    let raw: u32 = format!("{c}")
        .parse()
        .map_err(|_| "a jet's cost does not read".to_string())?;
    if Cost::from_milliweight(raw) != c {
        return Err("a jet's cost does not match".to_string());
    }
    Ok(u64::from(raw))
}

/// Static execution cost bound in milli weight units, matching
/// `simplicity_analyseBounds` (with `fail` and `hidden` nodes at 0).
pub(crate) fn bound_of_nodes(
    nodes: &[Scanned],
    type_dag: &[TypeEntry],
    arrows: &[(usize, usize)],
) -> Result<u64, String> {
    let mut cost: Vec<u64> = Vec::with_capacity(nodes.len());
    let got = |cost: &[u64], i: usize| -> Result<u64, String> {
        cost.get(i).copied().ok_or_else(|| "a node's child was not seen before it".to_string())
    };
    let mut last = 0u64;
    for (i, n) in nodes.iter().enumerate() {
        charge(1)?;
        let (s, t) = arrows.get(i).copied().unwrap_or((0, 0));
        let c = match n {
            Scanned::Fail(_) | Scanned::Hidden(_) => 0,
            Scanned::Iden => OVERHEAD_MILLI.saturating_add(width_capped(type_dag, s)),
            Scanned::Unit => OVERHEAD_MILLI,
            Scanned::Witness | Scanned::Word(_) => OVERHEAD_MILLI.saturating_add(width_capped(type_dag, t)),
            Scanned::Jet(j) => OVERHEAD_MILLI.saturating_add(jet_cost(j)?),
            Scanned::InjL(a) | Scanned::InjR(a) | Scanned::Take(a) | Scanned::Drop(a) => {
                OVERHEAD_MILLI.saturating_add(got(&cost, *a)?)
            }
            Scanned::Case(a, b) => OVERHEAD_MILLI.saturating_add(got(&cost, *a)?.max(got(&cost, *b)?)),
            Scanned::Pair(a, b) => OVERHEAD_MILLI
                .saturating_add(got(&cost, *a)?)
                .saturating_add(got(&cost, *b)?),
            Scanned::Comp(a, b) => {
                let a_target = arrows.get(*a).map_or(0, |(_, at)| *at);
                OVERHEAD_MILLI
                    .saturating_add(width_capped(type_dag, a_target))
                    .saturating_add(got(&cost, *a)?)
                    .saturating_add(got(&cost, *b)?)
            }
        };
        last = c.min(COST_CAP);
        cost.push(last);
    }
    Ok(last)
}

pub(crate) fn bound_of(p: &DecodedProgram) -> Result<u64, String> {
    bound_of_nodes(&p.nodes, &p.type_dag, &p.arrows)
}

/// Marks each node that cannot succeed (`fail`, `hidden`, `case` with both
/// arms marked, or any other combinator with a marked child).
pub(crate) fn cannot_succeed(nodes: &[Scanned]) -> Result<Vec<bool>, String> {
    let mut marks: Vec<bool> = Vec::with_capacity(nodes.len());
    let got = |marks: &[bool], i: usize| -> Result<bool, String> {
        marks.get(i).copied().ok_or_else(|| "a node's child was not seen before it".to_string())
    };
    for n in nodes {
        charge(1)?;
        let cannot = match n {
            Scanned::Fail(_) | Scanned::Hidden(_) => true,
            Scanned::Case(a, b) => got(&marks, *a)? && got(&marks, *b)?,
            Scanned::InjL(c) | Scanned::InjR(c) | Scanned::Take(c) | Scanned::Drop(c) => got(&marks, *c)?,
            Scanned::Comp(a, b) | Scanned::Pair(a, b) => got(&marks, *a)? || got(&marks, *b)?,
            _ => false,
        };
        marks.push(cannot);
    }
    Ok(marks)
}

/// Builds the kept nodes of the cost program in canonical post-order when at
/// least one kept `case` hides an arm not already hidden; returns `None` when
/// no kept node changes (so the program is already its own cost program).
fn build_cost_nodes(p: &DecodedProgram, cannot: &[bool]) -> Result<Option<Vec<Scanned>>, String> {
    let Some(root) = p.nodes.len().checked_sub(1) else {
        return Err("an empty program".into());
    };
    // First check whether any kept node hides a non-Hidden child or drops a
    // Fail node reachable from a kept Case.
    let mut changed = false;
    for (i, n) in p.nodes.iter().enumerate() {
        if cannot.get(i).copied().unwrap_or(true) {
            continue;
        }
        if let Scanned::Case(a, b) = n {
            let ca = cannot.get(*a).copied().unwrap_or(true);
            let cb = cannot.get(*b).copied().unwrap_or(true);
            let ha = matches!(p.nodes.get(*a), Some(Scanned::Hidden(_)));
            let hb = matches!(p.nodes.get(*b), Some(Scanned::Hidden(_)));
            if (ca && !ha) || (cb && !hb) {
                changed = true;
                break;
            }
        }
    }
    if !changed {
        return Ok(None);
    }

    let mut out: Vec<Scanned> = Vec::new();
    let mut mapped: Vec<Option<usize>> = vec![None; p.nodes.len()];
    let mut hidden_by_cmr: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut stack: Vec<(usize, bool)> = vec![(root, false)];

    let emit_hidden = |orig_arm: usize,
                       cmrs: &[Cmr],
                       out: &mut Vec<Scanned>,
                       hidden_by_cmr: &mut BTreeMap<[u8; 32], usize>|
     -> Result<usize, String> {
        let cmr = cmrs
            .get(orig_arm)
            .copied()
            .ok_or_else(|| "a node's child was not seen before it".to_string())?;
        let key = cmr.to_byte_array();
        if let Some(&idx) = hidden_by_cmr.get(&key) {
            return Ok(idx);
        }
        let idx = out.len();
        out.push(Scanned::Hidden(cmr));
        hidden_by_cmr.insert(key, idx);
        Ok(idx)
    };

    while let Some((u, ready)) = stack.pop() {
        charge(1)?;
        if mapped.get(u).copied().flatten().is_some() {
            continue;
        }
        let Some(node) = p.nodes.get(u) else {
            return Err("a node index is out of range".into());
        };
        if !ready {
            stack.push((u, true));
            match *node {
                Scanned::Case(a, b) => {
                    let ca = cannot.get(a).copied().unwrap_or(true);
                    let cb = cannot.get(b).copied().unwrap_or(true);
                    match (ca, cb) {
                        (false, false) => {
                            stack.push((b, false));
                            stack.push((a, false));
                        }
                        (true, false) => {
                            emit_hidden(a, &p.cmrs, &mut out, &mut hidden_by_cmr)?;
                            stack.push((b, false));
                        }
                        (false, true) => {
                            stack.push((a, false));
                        }
                        (true, true) => return Err("a case of two arms that cannot succeed cannot".into()),
                    }
                }
                _ => {
                    let (a, b) = node.children();
                    if let Some(r) = b {
                        stack.push((r, false));
                    }
                    if let Some(l) = a {
                        stack.push((l, false));
                    }
                }
            }
            continue;
        }

        let m = |mapped: &[Option<usize>], i: usize| -> Result<usize, String> {
            mapped
                .get(i)
                .copied()
                .flatten()
                .ok_or_else(|| "a node's child was not built before it".to_string())
        };
        let built = match *node {
            Scanned::Iden => Scanned::Iden,
            Scanned::Unit => Scanned::Unit,
            Scanned::Witness => Scanned::Witness,
            Scanned::Jet(j) => Scanned::Jet(j),
            Scanned::Word(ref w) => Scanned::Word(w.clone()),
            Scanned::InjL(a) => Scanned::InjL(m(&mapped, a)?),
            Scanned::InjR(a) => Scanned::InjR(m(&mapped, a)?),
            Scanned::Take(a) => Scanned::Take(m(&mapped, a)?),
            Scanned::Drop(a) => Scanned::Drop(m(&mapped, a)?),
            Scanned::Comp(a, b) => Scanned::Comp(m(&mapped, a)?, m(&mapped, b)?),
            Scanned::Pair(a, b) => Scanned::Pair(m(&mapped, a)?, m(&mapped, b)?),
            Scanned::Case(a, b) => {
                let ca = cannot.get(a).copied().unwrap_or(true);
                let cb = cannot.get(b).copied().unwrap_or(true);
                let la = if ca {
                    emit_hidden(a, &p.cmrs, &mut out, &mut hidden_by_cmr)?
                } else {
                    m(&mapped, a)?
                };
                let rb = if cb {
                    emit_hidden(b, &p.cmrs, &mut out, &mut hidden_by_cmr)?
                } else {
                    m(&mapped, b)?
                };
                Scanned::Case(la, rb)
            }
            Scanned::Fail(_) | Scanned::Hidden(_) => {
                return Err("the program has a node the cost program cannot hold".into())
            }
        };
        let idx = out.len();
        out.push(built);
        if let Some(slot) = mapped.get_mut(u) {
            *slot = Some(idx);
        }
    }
    Ok(Some(out))
}

/// Computes the cost bound of a committed program's cost program, in milli
/// weight units.
pub(crate) fn cost_program_milli(p: &DecodedProgram) -> Result<u64, String> {
    cost_program_milli_with_bounds(p, &ForeignProgramBounds::DEFAULT)
}

fn cost_program_milli_with_bounds(
    p: &DecodedProgram,
    bounds: &ForeignProgramBounds,
) -> Result<u64, String> {
    let cannot = cannot_succeed(&p.nodes)?;
    if cannot.last().copied().unwrap_or(true) {
        return Err(
            "the program cannot succeed: its root cannot succeed, so it has no cost program".into(),
        );
    }
    let Some(cp_nodes) = build_cost_nodes(p, &cannot)? else {
        return bound_of(p);
    };
    // `count_in_measures` is false so re-inferring the pruned cost program does
    // not double-count a program already counted on decode against the reading's
    // `MAX_TYPE_VARS` cap; this call remains strictly bounded by
    // `bounds.max_type_vars` (clamped to `MAX_TYPE_VARS`) and the active
    // reading's step allowance.
    let inf = infer_with_bounds(&cp_nodes, bounds, false)
        .map_err(|e| format!("the cost program does not type: {e}"))?;
    bound_of_nodes(&cp_nodes, &inf.type_dag, &inf.arrows)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EncodeKey {
    Node([u8; 32]),
    Hidden([u8; 32]),
}

/// Encodes a program without witness data, deduplicating by `EncodeSharing`
/// (IHR for non-witness nodes, CMR for hidden nodes), and returns
/// `(encoded_bytes, hidden_case_count)`.
fn encode_without_witness(
    nodes: &[Scanned],
    cmrs: &[Cmr],
    above_witness: &[bool],
    type_dag: &[TypeEntry],
    arrows: &[(usize, usize)],
) -> Result<(Vec<u8>, usize), String> {
    let Some(root) = nodes.len().checked_sub(1) else {
        return Err("an empty program".into());
    };
    let tmr_at = |i: usize| type_dag.get(i).map_or(UNIT_TMR, |e| e.tmr);
    let mut keys: Vec<Option<EncodeKey>> = Vec::with_capacity(nodes.len());
    for (i, n) in nodes.iter().enumerate() {
        charge(1)?;
        let k = match n {
            Scanned::Hidden(cmr) => Some(EncodeKey::Hidden(cmr.to_byte_array())),
            _ if above_witness.get(i).copied().unwrap_or(true) => None,
            _ => {
                let imr = cmrs.get(i).copied().unwrap_or_else(Cmr::unit).to_byte_array();
                let (s, t) = arrows.get(i).copied().unwrap_or((0, 0));
                Some(EncodeKey::Node(compute_ihr(&imr, &tmr_at(s), &tmr_at(t))))
            }
        };
        keys.push(k);
    }

    let mut emitted: Vec<(usize, Option<usize>, Option<usize>)> = Vec::new();
    let mut seen_keys: BTreeMap<EncodeKey, usize> = BTreeMap::new();
    let mut seen_orig: Vec<Option<usize>> = vec![None; nodes.len()];
    let mut stack: Vec<(usize, bool)> = vec![(root, false)];

    while let Some((u, ready)) = stack.pop() {
        charge(1)?;
        if seen_orig.get(u).copied().flatten().is_some() {
            continue;
        }
        let key = keys.get(u).copied().flatten();
        if let Some(k) = key {
            if let Some(&existing) = seen_keys.get(&k) {
                if let Some(slot) = seen_orig.get_mut(u) {
                    *slot = Some(existing);
                }
                continue;
            }
        }
        let Some(node) = nodes.get(u) else {
            return Err("a node index is out of range".into());
        };
        let (a, b) = node.children();
        if !ready {
            stack.push((u, true));
            if let Some(r) = b {
                stack.push((r, false));
            }
            if let Some(l) = a {
                stack.push((l, false));
            }
            continue;
        }
        let map_child = |c: Option<usize>, seen_orig: &[Option<usize>]| -> Result<Option<usize>, String> {
            match c {
                None => Ok(None),
                Some(x) => seen_orig
                    .get(x)
                    .copied()
                    .flatten()
                    .map(Some)
                    .ok_or_else(|| "a node's child was not emitted before it".to_string()),
            }
        };
        let la = map_child(a, &seen_orig)?;
        let rb = map_child(b, &seen_orig)?;
        let idx = emitted.len();
        emitted.push((u, la, rb));
        if let Some(slot) = seen_orig.get_mut(u) {
            *slot = Some(idx);
        }
        if let Some(k) = key {
            seen_keys.insert(k, idx);
        }
    }

    let mut hidden_cases = 0usize;
    for &(u, la, rb) in &emitted {
        if matches!(nodes.get(u), Some(Scanned::Case(..))) {
            let lh = la
                .and_then(|i| emitted.get(i))
                .is_some_and(|&(orig, ..)| matches!(nodes.get(orig), Some(Scanned::Hidden(_))));
            let rh = rb
                .and_then(|i| emitted.get(i))
                .is_some_and(|&(orig, ..)| matches!(nodes.get(orig), Some(Scanned::Hidden(_))));
            if lh || rh {
                hidden_cases = hidden_cases.saturating_add(1);
            }
        }
    }

    let mut out = Vec::new();
    {
        let sink: &mut dyn std::io::Write = &mut out;
        let mut w = BitWriter::new(sink);
        let io_err = |e: std::io::Error| e.to_string();
        encode_natural(emitted.len(), &mut w).map_err(io_err)?;
        for (idx, &(u, la, rb)) in emitted.iter().enumerate() {
            charge(1)?;
            let Some(node) = nodes.get(u) else {
                return Err("a node index is out of range".into());
            };
            match node {
                Scanned::Hidden(cmr) => {
                    w.write_bits_be(0b0110, 4).map_err(io_err)?;
                    for &byte in cmr.as_ref() {
                        w.write_bits_be(u64::from(byte), 8).map_err(io_err)?;
                    }
                }
                Scanned::Comp(..) | Scanned::Case(..) | Scanned::Pair(..) => {
                    let (Some(l), Some(r)) = (la, rb) else {
                        return Err("a binary node lacks a child".into());
                    };
                    let (Some(dl), Some(dr)) = (idx.checked_sub(l), idx.checked_sub(r)) else {
                        return Err("a child index is not before its parent".into());
                    };
                    let code = match node {
                        Scanned::Comp(..) => 0b00000,
                        Scanned::Case(..) => 0b00001,
                        _ => 0b00010,
                    };
                    w.write_bits_be(code, 5).map_err(io_err)?;
                    encode_natural(dl, &mut w).map_err(io_err)?;
                    encode_natural(dr, &mut w).map_err(io_err)?;
                }
                Scanned::InjL(..) | Scanned::InjR(..) | Scanned::Take(..) | Scanned::Drop(..) => {
                    let Some(l) = la else {
                        return Err("a unary node lacks a child".into());
                    };
                    let Some(dl) = idx.checked_sub(l) else {
                        return Err("a child index is not before its parent".into());
                    };
                    let code = match node {
                        Scanned::InjL(..) => 0b00100,
                        Scanned::InjR(..) => 0b00101,
                        Scanned::Take(..) => 0b00110,
                        _ => 0b00111,
                    };
                    w.write_bits_be(code, 5).map_err(io_err)?;
                    encode_natural(dl, &mut w).map_err(io_err)?;
                }
                Scanned::Iden => {
                    w.write_bits_be(0b01000, 5).map_err(io_err)?;
                }
                Scanned::Unit => {
                    w.write_bits_be(0b01001, 5).map_err(io_err)?;
                }
                Scanned::Fail(entropy) => {
                    w.write_bits_be(0b01010, 5).map_err(io_err)?;
                    for &byte in entropy.as_ref() {
                        w.write_bits_be(u64::from(byte), 8).map_err(io_err)?;
                    }
                }
                Scanned::Witness => {
                    w.write_bits_be(0b0111, 4).map_err(io_err)?;
                }
                Scanned::Jet(jet) => {
                    w.write_bit(true).map_err(io_err)?;
                    w.write_bit(true).map_err(io_err)?;
                    jet.encode(&mut w).map_err(io_err)?;
                }
                Scanned::Word(word) => {
                    w.write_bit(true).map_err(io_err)?;
                    w.write_bit(false).map_err(io_err)?;
                    let n = usize::try_from(word.log).unwrap_or(0).saturating_add(1);
                    encode_natural(n, &mut w).map_err(io_err)?;
                    let len = word.len_bits();
                    charge_len(len.max(1))?;
                    for bi in 0..len {
                        w.write_bit(word.bit(bi)).map_err(io_err)?;
                    }
                }
            }
        }
        w.flush_all().map_err(io_err)?;
    }
    Ok((out, hidden_cases))
}

/// Computes `(cost_milli, encoded_cost_program, hidden_case_count)` for
/// `descriptor3::cost_facts` (`parity/check_costs.py`).
pub(crate) fn cost_program_encoded(p: &DecodedProgram) -> Result<(u64, Vec<u8>, usize), String> {
    let cannot = cannot_succeed(&p.nodes)?;
    if cannot.last().copied().unwrap_or(true) {
        return Err(
            "the program cannot succeed: its root cannot succeed, so it has no cost program".into(),
        );
    }
    let Some(cp_nodes) = build_cost_nodes(p, &cannot)? else {
        let cost = bound_of(p)?;
        let (bytes, hidden) =
            encode_without_witness(&p.nodes, &p.cmrs, &p.above_witness, &p.type_dag, &p.arrows)?;
        return Ok((cost, bytes, hidden));
    };
    // `count_in_measures` is false so re-inferring the pruned cost program does
    // not double-count a program already counted on decode against the reading's
    // `MAX_TYPE_VARS` cap; this call remains strictly bounded by
    // `ForeignProgramBounds::DEFAULT.max_type_vars` (`MAX_TYPE_VARS`) and the
    // active reading's step allowance.
    let inf = infer_with_bounds(&cp_nodes, &ForeignProgramBounds::DEFAULT, false)
        .map_err(|e| format!("the cost program does not type: {e}"))?;
    let cost = bound_of_nodes(&cp_nodes, &inf.type_dag, &inf.arrows)?;
    let cmrs = compute_cmrs(&cp_nodes, budget::ALLOWANCE).map_err(|e| e.to_string())?;
    let mut above: Vec<bool> = Vec::with_capacity(cp_nodes.len());
    for n in &cp_nodes {
        charge(1)?;
        let (a, b) = n.children();
        let aw = matches!(n, Scanned::Witness)
            || [a, b]
                .into_iter()
                .flatten()
                .any(|c| above.get(c).copied().unwrap_or(false));
        above.push(aw);
    }
    let (bytes, hidden) = encode_without_witness(&cp_nodes, &cmrs, &above, &inf.type_dag, &inf.arrows)?;
    Ok((cost, bytes, hidden))
}

// ---------------------------------------------------------------------------
// Public bounded pre-decode gate for foreign Simplicity programs

/// Validates a foreign Simplicity program (and optional witness bytes) under
/// explicit resource bounds, without invoking any upstream library decoder or
/// type-inference pass.
///
/// This gate validates program decoding, canonical post-order, type inference,
/// maximal sharing, witness bit-width, and the static milli-weight cost bound.
/// It does not compute the Bit Machine `cellsBound` (`CELLS_MAX`), which
/// consensus checks separately during execution.
///
/// When `witness` is `Some`, `fail` nodes are refused to match consensus spend
/// decoding. `fail` nodes are permitted only when `witness` is `None` (unpruned
/// committed programs where failing arms have not yet been pruned to `Hidden`).
///
/// Every allocation, bitstream read, canonical-order check, type unification,
/// type resolution, Merkle root, sharing check and cost computation is charged
/// to the active [`crate::budget`] reading (or to a reading of its own when
/// called outside one) and stops immediately if `bounds.max_steps` or any
/// structural bound is exceeded.
///
/// # Errors
/// Returns a structured [`ForeignProgramError`] when any bound is exceeded or
/// the program or witness data is malformed, ill-typed, or not maximally
/// shared.
pub fn gate_foreign_program(
    program: &[u8],
    witness: Option<&[u8]>,
    bounds: &ForeignProgramBounds,
) -> Result<ForeignProgramSummary, ForeignProgramError> {
    let b = bounds.clamped();
    let mut result: Result<ForeignProgramSummary, ForeignProgramError> =
        Err(ForeignProgramError::StepLimitExceeded { max_steps: b.max_steps });
    let step_res = budget::with_step_limit(b.max_steps, || {
        let start = budget::steps_taken();
        result = gate_inner(program, witness, &b, start);
        Ok(())
    });
    if let Err(e) = step_res {
        return Err(map_charge_err(e, b.max_steps));
    }
    result
}

fn gate_inner(
    program: &[u8],
    witness: Option<&[u8]>,
    b: &ForeignProgramBounds,
    start_steps: u64,
) -> Result<ForeignProgramSummary, ForeignProgramError> {
    if let Some(w) = witness {
        if w.len() > b.max_witness_bytes {
            return Err(ForeignProgramError::WitnessBytesExceeded {
                len: w.len(),
                max: b.max_witness_bytes,
            });
        }
    }
    let decoded = decode_with_bounds(program, false, witness.is_none(), witness.is_some(), b)?;
    let ih_root = match witness {
        Some(w) => {
            let (_, ihr) = read_witness_and_check_sharing(&decoded, w, b.max_steps)?;
            Some(Ihr::from_byte_array(ihr))
        }
        None => decoded.root_ihr().map(Ihr::from_byte_array),
    };
    let estimated_cost = {
        let _term = budget::term(budget::Term::Program);
        let cost_res = if witness.is_some() {
            bound_of(&decoded)
        } else {
            let cannot = cannot_succeed(&decoded.nodes).map_err(|e| map_charge_err(e, b.max_steps))?;
            if cannot.last().copied().unwrap_or(true) {
                bound_of(&decoded)
            } else {
                cost_program_milli_with_bounds(&decoded, b)
            }
        };
        cost_res.map_err(|e| map_charge_err(e, b.max_steps))?
    };
    if let Some(max_cost_milli) = b.max_cost_milli {
        if estimated_cost > max_cost_milli {
            return Err(ForeignProgramError::CostExceeded {
                cost_milli: estimated_cost,
                max_cost_milli,
            });
        }
    }
    let steps = budget::steps_taken().saturating_sub(start_steps);
    Ok(ForeignProgramSummary {
        cmr: decoded.root_cmr(),
        ih_root,
        node_count: decoded.nodes.len(),
        node_depth: decoded.node_depth,
        max_type_depth: decoded.max_type_depth,
        witness_types: decoded.witness_types(),
        estimated_cost,
        steps,
    })
}

#[cfg(test)]
// A test may unwrap: a panic is its failure.
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use std::str::FromStr;

    use super::{
        bip340_iv, infer, jet_cost, resolve_back_offset, verify_canonical_order, word_cmr,
        word_log_from_natural, ForeignProgramBounds, ForeignProgramError, Scanned, Structure,
        TypeBuilder, WordBits, IDENTITY_IV, MAX_TYPE_VARS, PROD_TMR_IV, SUM_TMR_IV, UNIT_TMR,
        WITNESS_IMR_IV,
    };
    use simplicityhl::simplicity::jet::{Elements, Jet};
    use simplicityhl::simplicity::{Cmr, Cost};

    fn vars(nodes: &[Scanned]) -> Result<u64, String> {
        crate::budget::reading(|| {
            infer(nodes)?;
            Ok(crate::budget::measures().type_vars)
        })
    }

    fn nodes(idens: usize, units: usize) -> Vec<Scanned> {
        let mut n = vec![Scanned::Iden; idens];
        n.extend(std::iter::repeat_n(Scanned::Unit, units));
        n
    }

    #[test]
    fn tagged_ivs_match_bip340_tags() {
        assert_eq!(UNIT_TMR, bip340_iv(b"Simplicity\x1fType\x1funit"));
        assert_eq!(SUM_TMR_IV, bip340_iv(b"Simplicity\x1fType\x1fsum"));
        assert_eq!(PROD_TMR_IV, bip340_iv(b"Simplicity\x1fType\x1fprod"));
        assert_eq!(IDENTITY_IV, bip340_iv(b"Simplicity\x1fIdentity"));
        assert_eq!(WITNESS_IMR_IV, bip340_iv(b"Simplicity\x1fIdentity\x1fwitness"));
    }

    #[test]
    fn fixed_word_cmr_matches_reference() {
        let cmr = crate::budget::reading(|| word_cmr(&WordBits { log: 0, bytes: vec![0x00] })).unwrap();
        assert_eq!(
            cmr,
            Cmr::from_str("a51cfd799d0bc368f48208032fc3881953f35aa7fd2b985cb237cbad143e30d2").unwrap()
        );
    }

    #[test]
    fn the_inference_stops_at_the_type_variable_limit() {
        let units = usize::try_from((MAX_TYPE_VARS - 2) / 2).unwrap();
        assert_eq!(vars(&nodes(1, units)), Ok(MAX_TYPE_VARS));
        let past = vars(&nodes(2, units)).unwrap_err();
        assert!(past.contains(&format!("type variables, over the limit of {MAX_TYPE_VARS}")), "{past}");
        let mut far = nodes(2, units);
        far.extend(nodes(0, 1_000_000));
        let steps = crate::budget::reading(|| {
            let r = infer(&far).map(|_| ());
            Ok((r, crate::budget::steps_taken()))
        })
        .unwrap();
        assert!(steps.0.is_err() && steps.1 < 4 * MAX_TYPE_VARS, "{steps:?}");
    }

    #[test]
    fn the_type_variable_limit_counts_every_program_of_a_reading() {
        let half = usize::try_from(MAX_TYPE_VARS / 2).unwrap();
        let one = nodes(1, half / 2 + 1);
        let r = crate::budget::reading(|| {
            infer(&one)?;
            infer(&one).map(|_| ())
        });
        assert!(r.unwrap_err().contains("type variables, over the limit"));
        assert!(vars(&one).is_ok(), "each program alone is under the limit");
    }

    #[test]
    fn resolve_back_offset_rejects_zero_and_past_start() {
        assert!(matches!(
            resolve_back_offset(0, 0),
            Err(ForeignProgramError::Malformed(_))
        ));
        assert!(matches!(
            resolve_back_offset(1, 0),
            Err(ForeignProgramError::Malformed(_))
        ));
        assert!(matches!(
            resolve_back_offset(5, 0),
            Err(ForeignProgramError::Malformed(_))
        ));
        assert!(matches!(
            resolve_back_offset(0, 1),
            Err(ForeignProgramError::Malformed(_))
        ));
        assert!(matches!(
            resolve_back_offset(1, 2),
            Err(ForeignProgramError::Malformed(_))
        ));
        assert_eq!(resolve_back_offset(1, 1), Ok(0));
        assert_eq!(resolve_back_offset(5, 1), Ok(4));
        assert_eq!(resolve_back_offset(5, 5), Ok(0));
    }

    #[test]
    fn verify_canonical_order_rejects_self_edges_immediately() {
        let cases: &[(&str, &[Scanned])] = &[
            ("injl_self_0", &[Scanned::InjL(0)]),
            ("unit_injl_self_1", &[Scanned::Unit, Scanned::InjL(1)]),
            ("comp_self_0_0", &[Scanned::Comp(0, 0)]),
            ("unit_comp_self_1_0", &[Scanned::Unit, Scanned::Comp(1, 0)]),
            ("unit_comp_self_0_1", &[Scanned::Unit, Scanned::Comp(0, 1)]),
            ("unit_injl_oob_2", &[Scanned::Unit, Scanned::InjL(2)]),
            ("forward_edge", &[Scanned::InjL(1), Scanned::Unit]),
        ];
        for (name, dag) in cases {
            let (res, steps) = crate::budget::reading(|| {
                let before = crate::budget::steps_taken();
                let res = verify_canonical_order(dag, ForeignProgramBounds::DEFAULT.max_steps);
                let took = crate::budget::steps_taken().saturating_sub(before);
                Ok((res, took))
            })
            .unwrap();
            assert!(
                matches!(res, Err(ForeignProgramError::Malformed(_))),
                "{name}: expected Malformed, got {res:?}"
            );
            assert!(
                steps <= 4,
                "{name}: expected negligible steps, took {steps}"
            );
        }
    }

    #[test]
    fn word_log_from_natural_rejects_zero_and_overwide() {
        assert!(matches!(
            word_log_from_natural(0),
            Err(ForeignProgramError::Malformed(_))
        ));
        assert_eq!(word_log_from_natural(1), Ok(0));
        assert_eq!(word_log_from_natural(32), Ok(31));
        assert!(matches!(
            word_log_from_natural(33),
            Err(ForeignProgramError::Malformed(_))
        ));
        assert!(matches!(
            word_log_from_natural(u32::MAX),
            Err(ForeignProgramError::Malformed(_))
        ));
    }

    #[test]
    fn every_elements_jet_cost_roundtrips() {
        for j in Elements::ALL {
            let milli = jet_cost(&j).unwrap_or_else(|e| panic!("jet {j:?}: {e}"));
            let raw = u32::try_from(milli).unwrap_or_else(|_| panic!("jet {j:?}: cost overflow"));
            assert_eq!(
                Cost::from_milliweight(raw),
                j.cost(),
                "jet {j:?}: parsed cost does not match j.cost()"
            );
        }
    }

    struct AllowanceReset;
    impl Drop for AllowanceReset {
        fn drop(&mut self) {
            crate::budget::set_test_allowance(None);
        }
    }

    fn word_structure(bits: u32) -> Structure {
        let mut w = Structure::sum(&Structure::unit(), &Structure::unit());
        let mut cur = 1u32;
        while cur < bits {
            w = Structure::product(&w, &w);
            cur *= 2;
        }
        w
    }

    #[test]
    fn type_builder_import_metered_charges_entry_count_and_preserves_structure() {
        let w8 = word_structure(8);
        let w16 = word_structure(16);
        let sum = Structure::sum(&w8, &w16);
        let (sub_left, sub_right) = sum.as_sum().unwrap();
        assert!(sub_left.root + 1 < sub_left.nodes.len());
        assert!(sub_right.root > sub_left.root);

        // Late-index small child inside a larger shared table with unrelated preceding entries.
        let nested = Structure::product(&Structure::sum(&word_structure(64), &word_structure(32)), &w8);
        let (_, late_small) = nested.as_product().unwrap();
        assert!(late_small.root < late_small.nodes.len());
        assert!(late_small.nodes.len() > 8);

        let cases = [
            ("unit", Structure::unit()),
            ("w8", w8),
            ("sum_w8_w16", sum),
            ("sub_left", sub_left),
            ("sub_right", sub_right),
            ("late_small", late_small),
        ];

        for (name, s) in cases {
            let expected_entries = (s.root + 1).min(s.nodes.len()) as u64;
            let (rebuilt, took) = crate::budget::reading(|| {
                let mut b = TypeBuilder::default();
                let before = crate::budget::steps_taken();
                let root = b.import_metered(&s, crate::budget::charge)?;
                let took = crate::budget::steps_taken().saturating_sub(before);
                Ok((b.finish(root), took))
            })
            .unwrap();
            assert_eq!(took, expected_entries, "{name}: charged step count mismatch");
            assert_eq!(rebuilt.tmr(), s.tmr(), "{name}: tmr mismatch");
            assert_eq!(rebuilt.bit_width(), s.bit_width(), "{name}: bit_width mismatch");
            assert_eq!(rebuilt.depth(), s.depth(), "{name}: depth mismatch");
        }
    }

    #[test]
    fn type_builder_import_metered_refuses_when_allowance_exhausted() {
        let w256 = word_structure(256);
        let entries = (w256.root + 1).min(w256.nodes.len()) as u64;
        assert_eq!(entries, 10);

        // Scoped step limit: one short refuses before mutating builder; exact succeeds.
        let mut b_short = TypeBuilder::default();
        let err = crate::budget::with_step_limit(entries - 1, || {
            b_short.import_metered(&w256, crate::budget::charge)
        })
        .unwrap_err();
        assert!(err.contains("over the limit"), "{err}");
        assert!(b_short.entries.is_empty(), "refused import must not mutate builder");

        let ok = crate::budget::with_step_limit(entries, || {
            let mut b = TypeBuilder::default();
            let root = b.import_metered(&w256, crate::budget::charge)?;
            Ok(b.finish(root))
        })
        .unwrap();
        assert_eq!(ok.tmr(), w256.tmr());

        // Active reading allowance: refuses cleanly once exhausted.
        let _reset = AllowanceReset;
        crate::budget::set_test_allowance(Some(entries - 1));
        let mut b_allow = TypeBuilder::default();
        let err = crate::budget::reading(|| {
            b_allow.import_metered(&w256, crate::budget::charge)
        })
        .unwrap_err();
        assert!(err.contains("over the limit"), "{err}");
        assert!(b_allow.entries.is_empty(), "refused import must not mutate builder");
    }

    #[test]
    fn type_builder_import_metered_charges_malformed_empty_and_out_of_range_roots() {
        let empty = Structure { nodes: std::sync::Arc::from([]), root: 0 };
        let mut b_empty = TypeBuilder::default();
        let err = crate::budget::with_step_limit(0, || {
            b_empty.import_metered(&empty, crate::budget::charge)
        })
        .unwrap_err();
        assert!(err.contains("over the limit"), "{err}");
        assert!(b_empty.entries.is_empty(), "refused empty import must not mutate builder");

        let (rebuilt_empty, took_empty) = crate::budget::reading(|| {
            let mut b = TypeBuilder::default();
            let before = crate::budget::steps_taken();
            let root = b.import_metered(&empty, crate::budget::charge)?;
            let took = crate::budget::steps_taken().saturating_sub(before);
            Ok((b.finish(root), took))
        })
        .unwrap();
        assert_eq!(took_empty, 1);
        assert_eq!(rebuilt_empty.tmr(), Structure::unit().tmr());

        let w8 = word_structure(8);
        let oob = Structure { nodes: std::sync::Arc::clone(&w8.nodes), root: w8.nodes.len() };
        let expected_oob = (w8.nodes.len() as u64) + 1;
        let mut b_oob = TypeBuilder::default();
        let err = crate::budget::with_step_limit(expected_oob - 1, || {
            b_oob.import_metered(&oob, crate::budget::charge)
        })
        .unwrap_err();
        assert!(err.contains("over the limit"), "{err}");
        assert!(b_oob.entries.is_empty(), "refused out-of-range import must not mutate builder");

        let (rebuilt_oob, took_oob) = crate::budget::reading(|| {
            let mut b = TypeBuilder::default();
            let before = crate::budget::steps_taken();
            let root = b.import_metered(&oob, crate::budget::charge)?;
            let took = crate::budget::steps_taken().saturating_sub(before);
            Ok((b.finish(root), took))
        })
        .unwrap();
        assert_eq!(took_oob, expected_oob);
        assert_eq!(rebuilt_oob.tmr(), Structure::unit().tmr());
    }
}
