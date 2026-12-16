//! A reading's allowance: the guard on the reader's own work.
//!
//! Every call that reads input (a descriptor parsed, a program read, a spend
//! walked or followed) is one reading with one allowance of [`ALLOWANCE`]
//! steps. Every loop of the reader's own passes charges it by its trip count,
//! to a [`Term`], in what the loop's work scales with: a program node decoded,
//! a bit read, a byte hexed, hashed, copied or compared, a type node visited,
//! a value node read or skipped, a JSON element checked. A charge that passes
//! the allowance is a refusal, returned as a value like every other refusal.
//! [`bound_terms`] is an estimate of a reading's own steps, by term, for its
//! measures, which chose the allowance: twice the estimate at the stated
//! limits (`docs/descriptor.md`, Limits). The library's passes on a program
//! (its decoding and inference, its sharing check, and its inference of the
//! cost program) run in [`library`] and are outside the allowance.
//!
//! A depth gauge rides with it: each recursive call of a walk over a written
//! type or a program's type enters it, and a walk nested deeper than the
//! stated limit (64 levels of a written type, 512 of a program's type) is
//! refused from inside.
//!
//! Nothing here unwinds and nothing starts a thread: a reader built with
//! `panic = "abort"`, or for `wasm32`, refuses exactly as any other build.
//! The state is per thread, and a reading started inside another shares the
//! outer one's allowance.

// A refusal is a value on every path: nothing here may panic on an input.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unreachable, clippy::todo, clippy::unimplemented, clippy::arithmetic_side_effects)]

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

/// A class of the reader's work, each with one measure of its input. Every
/// charge goes to the term of the function that makes it, so the tests check
/// each term against its own share of [`bound`], not only the total.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Term {
    /// The descriptor's text or value: its bytes and values.
    Text = 0,
    /// Programs decoded: their bytes, their nodes and their types.
    Program = 1,
    /// A spend's witness data: its bits.
    Witness = 2,
    /// A walk's reading of the reached witness nodes: the bits it reads.
    Walk = 3,
    /// The leaves derived and compared: their control blocks.
    Leaves = 4,
    /// The outputs a follower compares.
    Outputs = 5,
}

/// The number of [`Term`]s.
pub const TERMS: usize = 6;

/// What a reading's input measures, recorded where the input enters.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Measures {
    /// Bytes of the descriptor's text, or values and bytes of a value.
    pub text: u64,
    /// Bytes of a request to the reader ([`crate::api`]).
    pub request: u64,
    /// Bytes of the programs decoded.
    pub program_bytes: u64,
    /// Programs decoded.
    pub programs: u64,
    /// Type variables the inference made (bounded by the programs' bytes).
    pub type_vars: u64,
    /// Type variables the library's inferences made (its decoding and the
    /// cost program's): measured, and outside the work bound.
    pub library_vars: u64,
    /// Nanoseconds spent in the library's passes, when the host gave a clock
    /// ([`set_clock`]): measured, and outside the work bound.
    pub library_nanos: u64,
    /// Bits of witness data read.
    pub witness_bits: u64,
    /// Nodes of the pruned programs whose witness data is read.
    pub witness_items: u64,
    /// Bits the walk reads, a node's once for every name that reads it.
    pub walk_bits: u64,
    /// Witness nodes the walk reaches, and the leaves of their written types.
    pub walk_items: u64,
    /// Leaves derived or compared.
    pub leaves: u64,
    /// Bytes of control block derived.
    pub control_bytes: u64,
    /// Outputs compared: for each, one, plus the bytes compared of it.
    pub outputs: u64,
}

impl Measures {
    /// No input at all.
    pub const ZERO: Self = Self {
        text: 0,
        request: 0,
        program_bytes: 0,
        programs: 0,
        type_vars: 0,
        library_vars: 0,
        library_nanos: 0,
        witness_bits: 0,
        witness_items: 0,
        walk_bits: 0,
        walk_items: 0,
        leaves: 0,
        control_bytes: 0,
        outputs: 0,
    };
}

/// The constants of [`bound`], each the sum, over the charge sites of its
/// term, of what a site charges per unit of the term's measure
/// (`docs/descriptor.md`, The work bound, lists the sites by function).
pub mod k {
    /// Steps per unit of text (a byte of the file, or a value or a byte of a
    /// value): every pass over the text and its values.
    pub const TEXT: u64 = 48;
    /// Steps per byte of a request: scanned, its values copied out, and its
    /// hex checked and decoded, once each.
    pub const REQUEST: u64 = 4;
    /// Steps per byte of program: the scan (4 per node, a node in 4 bits at
    /// least, and every bit read), the inference's per-node work three times
    /// (its own, the library's repeat, the cost program's), the sharing, the
    /// cost and the walk's pairing.
    pub const PROGRAM: u64 = 170;
    /// Steps per program apart from its bytes: the written types' structures
    /// (512 leaves in all on a leaf) and the fixed work.
    pub const PER_PROGRAM: u64 = 12_800;
    /// Type variables per byte of program, at most: a `case` makes 8 in 7 bits,
    /// so 64/7; rounded up per program.
    pub const VARS_NUM: u64 = 64;
    /// The divisor of [`VARS_NUM`].
    pub const VARS_DEN: u64 = 7;
    /// Distinct parts of the jets' types, at most: made into type variables
    /// once per program (the tests count them over every jet).
    pub const JET_VARS: u64 = 160;
    /// The library's inferences of a reading's programs (its decoding, and
    /// the cost program's) have made at most this many times the type
    /// variables the reading's own inference made, in every reading of the
    /// vectors (`tests/hostile.rs` checks it). A count, not a bound: the
    /// library's passes are outside the work bound.
    pub const LIBRARY_VARS: u64 = 2;
    /// Steps per type variable, three times over: made (1), unified (6), resolved (9).
    pub const PER_VAR: u64 = 48;
    /// Times the moves of the union are charged: the inference, the
    /// library's repeat and the cost program's.
    pub const MOVES: u64 = 3;
    /// Steps per witness bit: read, as typeSkip reads it, and its sharing.
    pub const WITNESS: u64 = 8;
    /// Steps per node of a pruned program whose witness data is read: its
    /// loop, its sharing, and the parts its types are read as.
    pub const WITNESS_ITEM: u64 = 24;
    /// Steps per walk bit: read or skipped, and its value written.
    pub const WALK: u64 = 16;
    /// Steps per witness node the walk reaches or leaf of its written type:
    /// narrowing (at most 1,024 parts a leaf), reading and merging.
    pub const WALK_ITEM: u64 = 1_100;
    /// Steps per leaf: derived and compared.
    pub const LEAF: u64 = 512;
    /// Steps per byte of control block, script, data or value derived.
    pub const CONTROL: u64 = 8;
    /// Steps per unit of the outputs' measure.
    pub const OUTPUT: u64 = 2;
}

/// log2 of `x`, rounded up (0 for 0 and 1).
#[must_use]
pub const fn log2_up(x: u64) -> u64 {
    if x <= 1 {
        0
    } else {
        64u64.saturating_sub(x.saturating_sub(1).leading_zeros() as u64)
    }
}

/// The type variables `m`'s programs can make, at most: as many as their
/// bytes and jets allow, and never more than the limit.
#[must_use]
pub const fn vars_bound(m: &Measures) -> u64 {
    let v = m
        .program_bytes
        .saturating_mul(k::VARS_NUM)
        .div_ceil(k::VARS_DEN)
        .saturating_add(m.programs.saturating_mul(k::JET_VARS.saturating_add(1)));
    if v < crate::scan3::MAX_TYPE_VARS {
        v
    } else {
        crate::scan3::MAX_TYPE_VARS
    }
}

/// The most type variables one program makes, whose log2 bounds the moves
/// of each of its variables: as many as a program of the stated limit allows,
/// and never more than the limit of a reading.
#[must_use]
pub const fn vars_per_program() -> u64 {
    let v = (crate::scan3::MAX_PROGRAM_BYTES as u64)
        .saturating_mul(k::VARS_NUM)
        .div_ceil(k::VARS_DEN)
        .saturating_add(k::JET_VARS.saturating_add(1));
    if v < crate::scan3::MAX_TYPE_VARS {
        v
    } else {
        crate::scan3::MAX_TYPE_VARS
    }
}

/// An estimate of a reading's steps, by term, for the given measures: what
/// chose the allowance's size. It is not a claim the specification makes;
/// the tests check it on every vector. A union moves a variable only into a class at least twice
/// its old one's size, so at most log2 of a program's variables times.
#[must_use]
pub const fn bound_terms(m: &Measures) -> [u64; TERMS] {
    let vars = vars_bound(m);
    let moves = vars.saturating_mul(log2_up(vars_per_program())).saturating_mul(k::MOVES);
    let program = m
        .program_bytes
        .saturating_mul(k::PROGRAM)
        .saturating_add(m.programs.saturating_mul(k::PER_PROGRAM))
        .saturating_add(vars.saturating_mul(k::PER_VAR))
        .saturating_add(moves);
    // The parts a pruned program's types are read as, each once per reading:
    // at most its type variables, the jets' among them.
    let skips = if m.witness_items > 0 { 3 * k::JET_VARS } else { 0 };
    [
        m.text.saturating_mul(k::TEXT).saturating_add(m.request.saturating_mul(k::REQUEST)),
        program,
        m.witness_bits
            .saturating_mul(k::WITNESS)
            .saturating_add(m.witness_items.saturating_mul(k::WITNESS_ITEM))
            .saturating_add(skips),
        m.walk_bits
            .saturating_mul(k::WALK)
            .saturating_add(m.walk_items.saturating_mul(k::WALK_ITEM))
            .saturating_add(m.witness_items.saturating_mul(k::WITNESS_ITEM))
            .saturating_add(skips),
        m.leaves.saturating_mul(k::LEAF).saturating_add(m.control_bytes.saturating_mul(k::CONTROL)),
        m.outputs.saturating_mul(k::OUTPUT),
    ]
}

/// The work bound of a reading: the sum of its terms.
#[must_use]
pub const fn bound(m: &Measures) -> u64 {
    let [a, b, c, d, e, f] = bound_terms(m);
    a.saturating_add(b).saturating_add(c).saturating_add(d).saturating_add(e).saturating_add(f)
}

/// The measures of the largest reading the stated limits allow: a version 3
/// file of the most bytes with its programs of the most bytes together, and
/// a spend of the most witness data, walk bits, leaves and outputs, with its
/// template and pruned program decoded beside them.
#[must_use]
pub const fn limits() -> Measures {
    use crate::descriptor3 as d;
    let file = d::MAX_FILE_BYTES as u64;
    let program = d::MAX_PROGRAM_BYTES as u64;
    let leaves = d::MAX_LEAVES as u64;
    // A follower derives the instance and its next state: two derivations,
    // each of every leaf's control block and script, the data and the values.
    let derived = leaves.saturating_mul((d::MAX_CONTROL_BLOCK as u64).saturating_add(32)).saturating_add(file);
    Measures {
        // The file's bytes, its values and their bytes, and the written types
        // a walk reads again.
        text: file.saturating_mul(3),
        // A request to the reader, read once.
        request: crate::api::MAX_REQUEST_BYTES as u64,
        // The descriptor's programs; in a walk, the template's and the pruned.
        program_bytes: (d::MAX_PROGRAMS_BYTES as u64).saturating_add(program.saturating_mul(2)),
        programs: leaves.saturating_add(2),
        type_vars: 0,
        library_vars: 0,
        library_nanos: 0,
        witness_bits: (d::MAX_WITNESS_DATA as u64).saturating_mul(8),
        // A node takes four bits at least.
        witness_items: program.saturating_mul(2).saturating_add(1),
        walk_bits: d::MAX_WALK_BITS,
        // The reached witness nodes and their written leaves, 512 in all each.
        walk_items: d::MAX_TYPE_LEAVES.saturating_mul(2),
        // Derived twice and compared once.
        leaves: leaves.saturating_mul(3),
        control_bytes: derived.saturating_mul(2),
        // Each output: one, and at most the 68 characters of a script compared.
        outputs: (d::MAX_OUTPUTS as u64).saturating_mul(69),
    }
}

/// The steps one reading may take: twice the estimate at the stated limits.
pub const ALLOWANCE: u64 = bound(&limits()).saturating_mul(2);

/// The most levels of a recursive walk over a written type.
pub const WRITTEN_LEVELS: usize = 64;
/// The most levels of a recursive walk over a program's type: the stated
/// limit on a program's type depth.
pub const PROGRAM_LEVELS: usize = 512;

/// The most steps any reading in this process has taken, for the tests.
pub static MOST_STEPS: AtomicU64 = AtomicU64::new(0);
/// The deepest the written-type gauge has stood in any reading, for the tests.
pub static DEEPEST_WRITTEN: AtomicU64 = AtomicU64::new(0);
/// The deepest the program-type gauge has stood in any reading, for the tests.
pub static DEEPEST_PROGRAM: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct State {
    steps: u64,
    per_term: [u64; TERMS],
    current: Option<Term>,
    measures: Measures,
    written: usize,
    program: usize,
    deepest_written: usize,
    deepest_program: usize,
}

thread_local! {
    static READING: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// Ends the reading it started, however its function returns.
struct Started;

/// A finished reading: its steps by term and its measures.
pub type Finished = ([u64; TERMS], Measures);

/// Whether finished readings are logged for the tests ([`take_finished`]):
/// on in a debug build, off in a release build unless [`record_readings`]
/// turns it on, so a long-running caller keeps nothing between calls.
static RECORD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(cfg!(debug_assertions));

/// Turns the log of finished readings on or off, for the tests and examples
/// that read it.
#[doc(hidden)]
pub fn record_readings(on: bool) {
    RECORD.store(on, Ordering::Relaxed);
}

thread_local! {
    /// A smaller allowance for this thread's readings, for the tests of the
    /// allowance's own refusal.
    static TEST_ALLOWANCE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Makes this thread's readings refuse past `n` steps instead of the
/// allowance (never more than it), or restores the allowance with `None`.
#[doc(hidden)]
pub fn set_test_allowance(n: Option<u64>) {
    TEST_ALLOWANCE.with(|c| c.set(n));
}

thread_local! {
    static FINISHED: RefCell<Vec<Finished>> = const { RefCell::new(Vec::new()) };
}

/// Adds readings finished on another thread to this thread's log, for a
/// test that runs a reading on a thread of its own.
#[doc(hidden)]
pub fn extend_finished(readings: Vec<Finished>) {
    FINISHED.with(|l| l.borrow_mut().extend(readings));
}

/// The readings this thread has finished since the log was last emptied,
/// without emptying it, for the tests.
#[doc(hidden)]
#[must_use]
pub fn peek_finished() -> Vec<Finished> {
    FINISHED.with(|l| l.borrow().clone())
}

/// The readings this thread has finished since the last call, for the tests;
/// the log is emptied.
#[doc(hidden)]
#[must_use]
pub fn take_finished() -> Vec<Finished> {
    FINISHED.with(|l| std::mem::take(&mut *l.borrow_mut()))
}

impl Drop for Started {
    fn drop(&mut self) {
        let s = READING.with(|r| r.borrow_mut().take()).unwrap_or_default();
        if RECORD.load(Ordering::Relaxed) {
            FINISHED.with(|l| l.borrow_mut().push((s.per_term, s.measures)));
        }
        MOST_STEPS.fetch_max(s.steps, Ordering::Relaxed);
        DEEPEST_WRITTEN.fetch_max(s.deepest_written as u64, Ordering::Relaxed);
        DEEPEST_PROGRAM.fetch_max(s.deepest_program as u64, Ordering::Relaxed);
    }
}

/// Runs `f` as a reading whose input measures as `start` records, when it is
/// the outermost reading; inside another, `f` shares that one's.
///
/// # Errors
/// `f`'s, a refusal by the allowance or the gauge among them.
pub(crate) fn reading_of<T>(start: impl FnOnce(&mut Measures), f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if READING.with(|r| r.borrow().is_some()) {
        return f();
    }
    let mut s = State::default();
    start(&mut s.measures);
    READING.with(|r| *r.borrow_mut() = Some(s));
    let _started = Started;
    f()
}

/// Runs `f` as a reading: the outermost call makes the allowance; a reading
/// inside it shares it.
///
/// # Errors
/// `f`'s, a refusal by the allowance or the gauge among them.
pub(crate) fn reading<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if READING.with(|r| r.borrow().is_some()) {
        return f();
    }
    READING.with(|r| *r.borrow_mut() = Some(State::default()));
    let _started = Started;
    f()
}

/// Runs a utility (a hex or base64 codec, a check of a value) as part of the
/// reading it is called in, or, called on its own, as a reading of its own
/// whose text measure is the work it did: a step per unit of what it read.
///
/// # Errors
/// `f`'s, or a refusal by the allowance.
pub(crate) fn utility<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if READING.with(|r| r.borrow().is_some()) {
        return f();
    }
    READING.with(|r| *r.borrow_mut() = Some(State::default()));
    let _started = Started;
    let out = f();
    let steps = steps_taken();
    measure(|m| m.text = m.text.saturating_add(steps));
    out
}

/// Charges `n` steps to the current reading (none outside one).
///
/// # Errors
/// When the reading passes its allowance.
pub(crate) fn charge(n: u64) -> Result<(), String> {
    let over = READING.with(|r| match r.borrow_mut().as_mut() {
        Some(s) => {
            s.steps = s.steps.saturating_add(n);
            let t = s.current.unwrap_or(Term::Text) as usize;
            if let Some(c) = s.per_term.get_mut(t) {
                *c = c.saturating_add(n);
            }
            s.steps > TEST_ALLOWANCE.with(std::cell::Cell::get).unwrap_or(ALLOWANCE).min(ALLOWANCE)
        }
        None => {
            // Every charge belongs to a reading: one outside any is work the
            // allowance would not see.
            debug_assert!(false, "a charge of {n} steps outside a reading");
            false
        }
    });
    if over {
        Err(format!(
            "the reading takes more than {ALLOWANCE} steps, over the limit of {ALLOWANCE}"
        ))
    } else {
        Ok(())
    }
}

/// Charges a length (of bytes, bits or elements), saturating.
///
/// # Errors
/// When the reading passes its allowance.
pub(crate) fn charge_len(n: usize) -> Result<(), String> {
    charge(u64::try_from(n).unwrap_or(u64::MAX))
}

/// The work of a function, charged to its term until the guard drops.
pub(crate) struct InTerm(Option<Term>);

/// Charges what follows to `t`, until the guard returned drops.
pub(crate) fn term(t: Term) -> InTerm {
    InTerm(READING.with(|r| r.borrow_mut().as_mut().and_then(|s| s.current.replace(t))))
}

impl Drop for InTerm {
    fn drop(&mut self) {
        READING.with(|r| {
            if let Some(s) = r.borrow_mut().as_mut() {
                s.current = self.0;
            }
        });
    }
}

/// Adds to the reading's measures.
pub(crate) fn measure(f: impl FnOnce(&mut Measures)) {
    READING.with(|r| {
        if let Some(s) = r.borrow_mut().as_mut() {
            f(&mut s.measures);
        }
    });
}

/// The current reading's measures so far.
pub(crate) fn measures() -> Measures {
    READING.with(|r| r.borrow().as_ref().map_or(Measures::ZERO, |s| s.measures))
}

/// Counts a type variable made.
pub(crate) fn measure_type_var() {
    measure(|m| m.type_vars = m.type_vars.saturating_add(1));
}

/// The steps the current reading has taken (0 outside one).
#[must_use]
pub fn steps_taken() -> u64 {
    READING.with(|r| r.borrow().as_ref().map_or(0, |s| s.steps))
}

/// One level of a recursive walk over a written type or a program's type,
/// left when dropped.
pub(crate) struct Deeper(bool);

impl Deeper {
    /// A level of a walk over a written type.
    ///
    /// # Errors
    /// Past [`WRITTEN_LEVELS`].
    pub(crate) fn written() -> Result<Self, String> {
        Self::enter(true)
    }
    /// A level of a walk over a program's type.
    ///
    /// # Errors
    /// Past [`PROGRAM_LEVELS`].
    pub(crate) fn program() -> Result<Self, String> {
        Self::enter(false)
    }
    fn enter(written: bool) -> Result<Self, String> {
        let past = READING.with(|r| match r.borrow_mut().as_mut() {
            Some(s) => {
                let limit = if written { WRITTEN_LEVELS } else { PROGRAM_LEVELS };
                let c = if written { &mut s.written } else { &mut s.program };
                if *c >= limit {
                    Some(limit)
                } else {
                    *c = c.saturating_add(1);
                    let now = *c;
                    if written {
                        s.deepest_written = s.deepest_written.max(now);
                    } else {
                        s.deepest_program = s.deepest_program.max(now);
                    }
                    None
                }
            }
            None => {
                // A level outside any reading is recursion the gauge would
                // not see.
                debug_assert!(false, "a level entered outside a reading");
                None
            }
        });
        match past {
            Some(limit) => Err(format!(
                "the reading nests more than {limit} levels, over the limit of {limit}"
            )),
            None => Ok(Deeper(written)),
        }
    }
}

impl Drop for Deeper {
    fn drop(&mut self) {
        READING.with(|r| {
            if let Some(s) = r.borrow_mut().as_mut() {
                if self.0 {
                    s.written = s.written.saturating_sub(1);
                } else {
                    s.program = s.program.saturating_sub(1);
                }
            }
        });
    }
}

/// Resets the figures the tests read, for a process that answers one case.
#[doc(hidden)]
pub fn reset_figures() {
    FINISHED.with(|l| l.borrow_mut().clear());
    MOST_STEPS.store(0, Ordering::Relaxed);
    DEEPEST_WRITTEN.store(0, Ordering::Relaxed);
    DEEPEST_PROGRAM.store(0, Ordering::Relaxed);
}

/// A clock in nanoseconds, which a host may give so that a reading measures
/// the time its library passes take apart from its own ([`library`]).
static CLOCK: std::sync::OnceLock<fn() -> u64> = std::sync::OnceLock::new();

/// Gives the reader a clock (once; a later call changes nothing).
pub fn set_clock(clock: fn() -> u64) {
    let _ = CLOCK.set(clock);
}

/// Runs one of the library's passes: the decoding and inference of a
/// program, or of its cost program. Its work is outside the work bound; with
/// a clock, its time is added to the reading's `library_nanos`.
pub(crate) fn library<T>(f: impl FnOnce() -> T) -> T {
    let Some(clock) = CLOCK.get() else { return f() };
    let started = clock();
    let out = f();
    let took = clock().saturating_sub(started);
    measure(|m| m.library_nanos = m.library_nanos.saturating_add(took));
    out
}

#[cfg(test)]
// A test may unwrap: a panic is its failure.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::{bound, charge, limits, reading, Deeper, ALLOWANCE};

    #[test]
    #[should_panic(expected = "outside a reading")]
    fn a_charge_outside_a_reading_stops_a_debug_build() {
        let _ = charge(1);
    }

    #[test]
    #[should_panic(expected = "outside a reading")]
    fn a_level_outside_a_reading_stops_a_debug_build() {
        let _ = Deeper::written();
    }

    #[test]
    fn the_allowance_is_twice_the_bound_at_the_limits() {
        assert_eq!(ALLOWANCE, bound(&limits()) * 2);
        // And a reading refuses past it.
        let r = reading(|| {
            charge(ALLOWANCE)?;
            charge(1)
        });
        assert!(r.unwrap_err().contains("over the limit of"));
    }
}
