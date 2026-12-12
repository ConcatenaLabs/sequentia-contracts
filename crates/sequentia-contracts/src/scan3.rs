//! A program's own scan and type inference, done before the Simplicity
//! library sees it.
//!
//! The library recurses once per level of a node chain (dropping a node) and
//! once per level of a type (unifying, binding and dropping types). So a
//! program reaches the library only once this module has read its encoding
//! without recursion and found its node depth within [`MAX_NODE_DEPTH`], and
//! inferred its types without recursion and found them within
//! [`MAX_TYPE_DEPTH`] levels and every witness node within
//! [`MAX_WITNESS_BITS`]. The library then recurses at most that deep.
//!
//! The rules are the library's and the node's: the same bits are read, and
//! the same types inferred (the tests compare both with the library on every
//! vector).

// A refusal is a value on every path: nothing here may panic on an input.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unreachable, clippy::todo, clippy::unimplemented, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::Arc;

use simplicityhl::simplicity::jet::{Elements, Jet};
use simplicityhl::simplicity::types::Final;
use simplicityhl::simplicity::BitIter;

use crate::budget::{charge, charge_len};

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
/// The most type variables a reading's own inference makes, over all its
/// programs: checked as each is made, so the inference stops at the limit.
pub const MAX_TYPE_VARS: u64 = 1 << 15;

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
    Fail,
    Hidden,
    Jet(Elements),
    /// A word of 2^n bits.
    Word(u32),
}

impl Scanned {
    fn children(&self) -> (Option<usize>, Option<usize>) {
        match *self {
            Scanned::InjL(a) | Scanned::InjR(a) | Scanned::Take(a) | Scanned::Drop(a) => (Some(a), None),
            Scanned::Comp(a, b) | Scanned::Case(a, b) | Scanned::Pair(a, b) => (Some(a), Some(b)),
            _ => (None, None),
        }
    }
}

/// A byte iterator that counts what it yields, so a word's bits are checked
/// against what is left before they are read.
fn bits_left(len_bytes: usize, read: usize) -> usize {
    len_bytes.saturating_mul(8).saturating_sub(read)
}

fn early<E>(_: E) -> String {
    "the program does not decode: the bits end early".to_string()
}

/// Reads a program's nodes from its encoding, as the library reads them,
/// without building anything the library builds, and refuses one that is not
/// a program of the format: a node past the start, a disconnect node, a
/// hidden node anywhere but beside a visible arm of a case (or, in a
/// committed program, of any root but a zero-entropy fail's), a word longer
/// than the bits left, trailing bytes or padding that is not zero, a node
/// chain deeper than [`MAX_NODE_DEPTH`].
///
/// # Errors
/// Says why.
pub(crate) fn scan(bytes: &[u8], committed: bool) -> Result<Vec<Scanned>, String> {
    if bytes.len() > MAX_PROGRAM_BYTES {
        return Err(format!(
            "the program is {} bytes, more than the limit of {MAX_PROGRAM_BYTES}",
            bytes.len()
        ));
    }
    crate::budget::measure(|m| {
        m.program_bytes = m.program_bytes.saturating_add(bytes.len() as u64);
        m.programs = m.programs.saturating_add(1);
    });
    let mut bits = BitIter::from(bytes);
    let mut word_bits = 0usize;
    let len = bits
        .read_natural::<usize>(None)
        .map_err(|e| format!("the program does not decode: {e}"))?;
    // A node takes at least four bits, so a count past what the bytes hold is
    // refused before anything is kept for it.
    if len > (bits_left(bytes.len(), bits.n_total_read()) / 4).saturating_add(1) {
        return Err("the program does not decode: the bits end early".into());
    }
    let mut nodes: Vec<Scanned> = Vec::with_capacity(len);
    for index in 0..len {
        charge(1)?;
        let child = |bits: &mut BitIter<_>| -> Result<usize, String> {
            let back: usize = bits
                .read_natural(Some(index))
                .map_err(|_| "the program does not decode: a node refers past the start".to_string())?;
            index
                .checked_sub(back)
                .ok_or_else(|| "the program does not decode: a node refers past the start".to_string())
        };
        let node = if bits.read_bit().map_err(early)? {
            if bits.read_bit().map_err(early)? {
                Scanned::Jet(
                    Elements::decode(&mut bits).map_err(|_| "the program does not decode: an unknown jet".to_string())?,
                )
            } else {
                let n: u32 = bits
                    .read_natural(Some(32u32))
                    .map_err(|_| "the program does not decode: a word is too wide".to_string())?;
                let log = n.saturating_sub(1);
                let width = 1usize.checked_shl(log).unwrap_or(usize::MAX);
                if width > bits_left(bytes.len(), bits.n_total_read()) {
                    return Err("the program does not decode: the bits end early".into());
                }
                // A word's bits are charged before they are read; the charge
                // of every other bit read comes after the loop.
                charge_len(width)?;
                word_bits = word_bits.saturating_add(width);
                for _ in 0..width {
                    bits.read_bit().map_err(early)?;
                }
                Scanned::Word(log)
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
                        (true, true) => return Err("the program has a disconnect node".into()),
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
                        bits.read_fail_entropy().map_err(early)?;
                        Scanned::Fail
                    }
                    (true, true) => return Err("the program has a disconnect node".into()),
                },
                (true, true) => {
                    if bits.read_bit().map_err(early)? {
                        Scanned::Witness
                    } else {
                        let cmr = bits.read_cmr().map_err(early)?;
                        let h: [u8; 32] = cmr.to_byte_array();
                        if committed && h != crate::descriptor3::fail_root().to_byte_array() {
                            return Err(format!(
                                "the program does not decode: the program has a hidden node whose root {cmr} is not a fail's; \
                                 a program compiled with debug symbols holds such nodes: seal one compiled without them"
                            ));
                        }
                        Scanned::Hidden
                    }
                }
            }
        };
        nodes.push(node);
    }
    // Every other bit the nodes read (naturals, jets' codes, hidden roots,
    // fails' entropy), charged once: at most the program's bits.
    charge_len(bits.n_total_read().saturating_sub(word_bits))?;
    bits.close().map_err(|e| format!("the program does not decode: {e}"))?;
    // Hidden nodes: only as one arm of a case, never the root.
    let hidden = |i: usize, nodes: &[Scanned]| matches!(nodes.get(i), Some(Scanned::Hidden));
    for n in &nodes {
        charge(1)?;
        let (a, b) = n.children();
        let bad = match n {
            Scanned::Case(x, y) => hidden(*x, &nodes) && hidden(*y, &nodes),
            _ => a.is_some_and(|x| hidden(x, &nodes)) || b.is_some_and(|y| hidden(y, &nodes)),
        };
        if bad {
            return Err("the program does not decode: a hidden node outside a case, or both of a case's children hidden".into());
        }
    }
    if matches!(nodes.last(), Some(Scanned::Hidden)) {
        return Err("the program does not decode: the root is hidden".into());
    }
    // The node depth, children before parents.
    let mut depth: Vec<usize> = Vec::with_capacity(nodes.len());
    for n in &nodes {
        charge(1)?;
        let (a, b) = n.children();
        let d = a
            .and_then(|x| depth.get(x).copied())
            .unwrap_or(0)
            .max(b.and_then(|y| depth.get(y).copied()).unwrap_or(0))
            .saturating_add(1);
        if d > MAX_NODE_DEPTH {
            return Err(format!(
                "the program's nodes are more than {MAX_NODE_DEPTH} deep, over the limit of {MAX_NODE_DEPTH}"
            ));
        }
        depth.push(d);
    }
    // A committed program refers once to a witness node and to every node
    // above one: they have no sharing identity without witness data, so the
    // library's maximal sharing counts each reference as its own node.
    if committed {
        let mut above: Vec<bool> = Vec::with_capacity(nodes.len());
        let mut refs: Vec<u8> = vec![0; nodes.len()];
        for n in &nodes {
            charge(1)?;
            let (a, b) = n.children();
            let mut aw = matches!(n, Scanned::Witness);
            for c in [a, b].into_iter().flatten() {
                let child_aw = above.get(c).copied().unwrap_or(false);
                aw |= child_aw;
                if let Some(r) = refs.get_mut(c) {
                    *r = r.saturating_add(1);
                    if *r > 1 && child_aw {
                        return Err("the program's sharing is not maximal: it refers twice to a witness node or a node above one".into());
                    }
                }
            }
            above.push(aw);
        }
    }
    if nodes.is_empty() {
        return Err("the program does not decode: it has no node".into());
    }
    Ok(nodes)
}

/// A type variable of the inference: free, or bound to unit, a sum or a
/// product of other variables.
#[derive(Clone, Copy)]
enum Bound {
    Free,
    Unit,
    Sum(usize, usize),
    Prod(usize, usize),
}

/// Type variables and their classes, by weighted quick-find: each variable
/// holds its class's representative, so a find is one step; a union moves
/// the smaller class into the larger, a step per variable moved. A variable
/// moves only into a class at least twice its old one's size, so it moves at
/// most log2 of the variables times: the inference's work is at most its
/// unifications and finds plus `V log2 V` for `V` variables.
struct Types {
    rep: Vec<usize>,
    members: Vec<Vec<usize>>,
    bound: Vec<Bound>,
}

impl Types {
    fn new_var(&mut self, b: Bound) -> Result<usize, String> {
        charge(1)?;
        if crate::budget::measures().type_vars >= MAX_TYPE_VARS {
            return Err(format!(
                "the programs need more than {MAX_TYPE_VARS} type variables, over the limit of {MAX_TYPE_VARS}"
            ));
        }
        let i = self.rep.len();
        self.rep.push(i);
        self.members.push(vec![i]);
        self.bound.push(b);
        crate::budget::measure_type_var();
        Ok(i)
    }
    fn find(&mut self, x: usize) -> Result<usize, String> {
        charge(1)?;
        self.rep.get(x).copied().ok_or_else(|| "a type variable out of range".to_string())
    }
    fn get(&self, x: usize) -> Bound {
        self.bound.get(x).copied().unwrap_or(Bound::Free)
    }
    /// Unifies two variables without recursion.
    fn unify(&mut self, a: usize, b: usize) -> Result<(), String> {
        let mut work = vec![(a, b)];
        while let Some((x, y)) = work.pop() {
            charge(1)?;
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
                _ => return Err("the program does not type".into()),
            };
            self.merge(x, y, kept)?;
        }
        Ok(())
    }
    /// Moves the smaller of two classes into the larger, a step per variable
    /// moved; the class keeps `kept` as its bound.
    fn merge(&mut self, x: usize, y: usize, kept: Bound) -> Result<(), String> {
        let size = |t: &Self, r: usize| t.members.get(r).map_or(0, Vec::len);
        let (big, small) = if size(self, x) >= size(self, y) { (x, y) } else { (y, x) };
        let moved = self.members.get_mut(small).map(std::mem::take).unwrap_or_default();
        crate::budget::charge_len(moved.len())?;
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
    fn unit(&mut self) -> Result<usize, String> {
        self.new_var(Bound::Unit)
    }
    fn sum(&mut self, a: usize, b: usize) -> Result<usize, String> {
        self.new_var(Bound::Sum(a, b))
    }
    fn prod(&mut self, a: usize, b: usize) -> Result<usize, String> {
        self.new_var(Bound::Prod(a, b))
    }
    fn free(&mut self) -> Result<usize, String> {
        self.new_var(Bound::Free)
    }
    /// A final type (a jet's), as variables, each distinct part once.
    fn of_final(&mut self, f: &Arc<Final>, memo: &mut BTreeMap<[u8; 32], usize>) -> Result<usize, String> {
        let key = |x: &Final| -> [u8; 32] { x.tmr().to_byte_array() };
        let mut stack: Vec<(Arc<Final>, bool)> = vec![(Arc::clone(f), false)];
        while let Some((x, ready)) = stack.pop() {
            charge(1)?;
            if memo.contains_key(&key(&x)) {
                continue;
            }
            let parts = x.as_sum().map(|p| (true, p)).or_else(|| x.as_product().map(|p| (false, p)));
            let Some((is_sum, (a, b))) = parts else {
                let v = self.unit()?;
                memo.insert(key(&x), v);
                continue;
            };
            let (a, b) = (Arc::clone(a), Arc::clone(b));
            match (memo.get(&key(&a)).copied(), memo.get(&key(&b)).copied()) {
                (Some(va), Some(vb)) => {
                    let v = if is_sum { self.sum(va, vb)? } else { self.prod(va, vb)? };
                    memo.insert(key(&x), v);
                }
                _ if ready => return Err("a jet's type does not resolve".into()),
                _ => {
                    stack.push((x, true));
                    stack.push((b, false));
                    stack.push((a, false));
                }
            }
        }
        memo.get(&key(f)).copied().ok_or_else(|| "a jet's type does not resolve".to_string())
    }
}

/// What the inference finds: for each node its source and target depth, and
/// each witness node's width, in encoding order.
pub(crate) struct Inferred {
    /// The steps the inference took. The reading is charged as much again
    /// for each of the library's passes over the program; their own work is
    /// outside the bound.
    pub steps: u64,
}

/// Infers a scanned program's types as the library does (the root `1 -> 1`)
/// and refuses one that does not type, whose types are infinite, deeper than
/// [`MAX_TYPE_DEPTH`], or with a witness node wider than
/// [`MAX_WITNESS_BITS`].
///
/// # Errors
/// Says why.
#[allow(clippy::too_many_lines)]
pub(crate) fn infer(nodes: &[Scanned]) -> Result<Inferred, String> {
    let before = crate::budget::steps_taken();
    let mut ty = Types { rep: Vec::new(), members: Vec::new(), bound: Vec::new() };
    let mut arrows: Vec<(usize, usize)> = Vec::with_capacity(nodes.len());
    let mut jets: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let at = |arrows: &Vec<(usize, usize)>, i: usize| -> Result<(usize, usize), String> {
        arrows.get(i).copied().ok_or_else(|| "the program does not decode: a node refers past the start".to_string())
    };
    for n in nodes {
        charge(1)?;
        let (s, t) = match n {
            Scanned::Iden => {
                let a = ty.free()?;
                (a, a)
            }
            Scanned::Unit => (ty.free()?, ty.unit()?),
            Scanned::InjL(c) => {
                let (a, b) = at(&arrows, *c)?;
                let r = ty.free()?;
                (a, ty.sum(b, r)?)
            }
            Scanned::InjR(c) => {
                let (a, b) = at(&arrows, *c)?;
                let l = ty.free()?;
                (a, ty.sum(l, b)?)
            }
            Scanned::Take(c) => {
                let (a, b) = at(&arrows, *c)?;
                let r = ty.free()?;
                (ty.prod(a, r)?, b)
            }
            Scanned::Drop(c) => {
                let (a, b) = at(&arrows, *c)?;
                let l = ty.free()?;
                (ty.prod(l, a)?, b)
            }
            Scanned::Comp(x, y) => {
                let (a, b) = at(&arrows, *x)?;
                let (c, d) = at(&arrows, *y)?;
                ty.unify(b, c)?;
                (a, d)
            }
            Scanned::Pair(x, y) => {
                let (a, b) = at(&arrows, *x)?;
                let (c, d) = at(&arrows, *y)?;
                ty.unify(a, c)?;
                (a, ty.prod(b, d)?)
            }
            Scanned::Case(x, y) => {
                // (A + B) x C -> D, from A x C -> D and B x C -> D; a hidden
                // arm adds nothing.
                let (a, b, c, d) = (ty.free()?, ty.free()?, ty.free()?, ty.free()?);
                for (arm, part) in [(*x, a), (*y, b)] {
                    if matches!(nodes.get(arm), Some(Scanned::Hidden)) {
                        continue;
                    }
                    let (s, t) = at(&arrows, arm)?;
                    let want = ty.prod(part, c)?;
                    ty.unify(s, want)?;
                    ty.unify(t, d)?;
                }
                let sum = ty.sum(a, b)?;
                (ty.prod(sum, c)?, d)
            }
            Scanned::Witness | Scanned::Fail | Scanned::Hidden => (ty.free()?, ty.free()?),
            Scanned::Jet(j) => {
                let s = ty.of_final(&j.source_ty().to_final(), &mut jets)?;
                let t = ty.of_final(&j.target_ty().to_final(), &mut jets)?;
                (s, t)
            }
            Scanned::Word(log) => {
                let mut w = {
                    let (u1, u2) = (ty.unit()?, ty.unit()?);
                    ty.sum(u1, u2)?
                };
                for _ in 0..*log {
                    w = ty.prod(w, w)?;
                }
                (ty.unit()?, w)
            }
        };
        arrows.push((s, t));
    }
    let (rs, rt) = arrows.last().copied().ok_or("the program does not decode: it has no node")?;
    let u = ty.unit()?;
    ty.unify(rs, u)?;
    ty.unify(rt, u)?;

    // Depth and width of every variable's resolved type, without recursion;
    // a cycle is an infinite type.
    let n = ty.bound.len();
    let mut depth: Vec<usize> = vec![0; n];
    let mut width: Vec<u64> = vec![0; n];
    let mut state: Vec<u8> = vec![0; n]; // 0 new, 1 open, 2 done
    let resolve = |root: usize, ty: &mut Types, depth: &mut Vec<usize>, width: &mut Vec<u64>, state: &mut Vec<u8>| -> Result<(usize, u64), String> {
        let r = ty.find(root)?;
        let mut stack = vec![(r, false)];
        while let Some((x, ready)) = stack.pop() {
            charge(1)?;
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
                let (d, w) = match (b, kids) {
                    (Bound::Sum(..), Some((a, c))) => (
                        depth.get(a).copied().unwrap_or(0).max(depth.get(c).copied().unwrap_or(0)).saturating_add(1),
                        1u64.saturating_add(width.get(a).copied().unwrap_or(0).max(width.get(c).copied().unwrap_or(0))),
                    ),
                    (Bound::Prod(..), Some((a, c))) => (
                        depth.get(a).copied().unwrap_or(0).max(depth.get(c).copied().unwrap_or(0)).saturating_add(1),
                        width.get(a).copied().unwrap_or(0).saturating_add(width.get(c).copied().unwrap_or(0)),
                    ),
                    _ => (1, 0),
                };
                if d > MAX_TYPE_DEPTH {
                    return Err(format!(
                        "a type of the program is more than {MAX_TYPE_DEPTH} levels deep, over the limit of {MAX_TYPE_DEPTH}"
                    ));
                }
                if let (Some(ds), Some(ws), Some(ss)) = (depth.get_mut(x), width.get_mut(x), state.get_mut(x)) {
                    *ds = d;
                    *ws = w;
                    *ss = 2;
                }
                continue;
            }
            if st == 1 {
                return Err("the program's types are infinite".into());
            }
            if let Some(ss) = state.get_mut(x) {
                *ss = 1;
            }
            stack.push((x, true));
            if let Some((a, c)) = kids {
                for k in [c, a] {
                    match state.get(k).copied().unwrap_or(2) {
                        1 => return Err("the program's types are infinite".into()),
                        0 => stack.push((k, false)),
                        _ => {}
                    }
                }
            }
        }
        Ok((depth.get(r).copied().unwrap_or(0), width.get(r).copied().unwrap_or(0)))
    };
    let mut witness_index = 0usize;
    for (n, (s, t)) in nodes.iter().zip(arrows.iter().copied()) {
        charge(1)?;
        resolve(s, &mut ty, &mut depth, &mut width, &mut state)?;
        let (_, w) = resolve(t, &mut ty, &mut depth, &mut width, &mut state)?;
        if let Scanned::Witness = n {
            if w > MAX_WITNESS_BITS {
                return Err(format!(
                    "witness node {witness_index} is wider than {MAX_WITNESS_BITS} bits, over the limit of {MAX_WITNESS_BITS}"
                ));
            }
            witness_index = witness_index.saturating_add(1);
        }
    }
    Ok(Inferred { steps: crate::budget::steps_taken().saturating_sub(before) })
}

#[cfg(test)]
// A test may unwrap: a panic is its failure.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::{infer, Scanned, MAX_TYPE_VARS};

    /// The type variables a list of nodes makes, in a reading of its own.
    fn vars(nodes: &[Scanned]) -> Result<u64, String> {
        crate::budget::reading(|| {
            infer(nodes)?;
            Ok(crate::budget::measures().type_vars)
        })
    }

    /// `iden` makes one variable, `unit` two, and the root's unit type one:
    /// `idens` idens then `units` units make `idens + 2 units + 1`.
    fn nodes(idens: usize, units: usize) -> Vec<Scanned> {
        let mut n = vec![Scanned::Iden; idens];
        n.extend(std::iter::repeat_n(Scanned::Unit, units));
        n
    }

    #[test]
    fn the_inference_stops_at_the_type_variable_limit() {
        let units = usize::try_from((MAX_TYPE_VARS - 2) / 2).unwrap();
        assert_eq!(vars(&nodes(1, units)), Ok(MAX_TYPE_VARS));
        let past = vars(&nodes(2, units)).unwrap_err();
        assert!(past.contains(&format!("type variables, over the limit of {MAX_TYPE_VARS}")), "{past}");
        // Refused at the variable past the limit, not after the pass: the
        // last unit is never reached.
        let mut far = nodes(2, units);
        far.extend(nodes(0, 1_000_000));
        let steps = crate::budget::reading(|| {
            let r = infer(&far).map(|_| ());
            Ok((r, crate::budget::steps_taken()))
        })
        .unwrap();
        assert!(steps.0.is_err() && steps.1 < 4 * MAX_TYPE_VARS, "{steps:?}");
    }

    /// The limit is the reading's, over all its programs: two programs each
    /// under it, together over it, are refused at the second.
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
}
