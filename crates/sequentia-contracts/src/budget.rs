//! A reading's allowance: the guard that keeps a reader's work bounded.
//!
//! Every call that reads input (a descriptor parsed, a program read, a spend
//! walked or followed) is one reading with one allowance of [`ALLOWANCE`]
//! steps. Every loop of the reader charges it by its trip count, in what the
//! loop's work scales with: a program node decoded, a bit read, a byte
//! hexed, hashed, copied or compared, a type node visited, a value node read
//! or skipped, a JSON element checked. A charge that passes the allowance is
//! a refusal, returned as a value like every other refusal. The stated limits
//! (`docs/descriptor.md`, Limits) bound every input; the allowance is at
//! least twice the most any input within them takes in this reader, so it
//! never refuses one, and only stops work a limit failed to bound.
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

/// The steps one reading may take: at least twice the most that any input
/// within the stated limits takes in this reader (the tests print that most
/// and check the margin).
pub const ALLOWANCE: u64 = 40_000_000;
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

impl Drop for Started {
    fn drop(&mut self) {
        let s = READING.with(|r| r.borrow_mut().take()).unwrap_or_default();
        MOST_STEPS.fetch_max(s.steps, Ordering::Relaxed);
        DEEPEST_WRITTEN.fetch_max(s.deepest_written as u64, Ordering::Relaxed);
        DEEPEST_PROGRAM.fetch_max(s.deepest_program as u64, Ordering::Relaxed);
    }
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

/// Charges `n` steps to the current reading (none outside one).
///
/// # Errors
/// When the reading passes its allowance.
pub(crate) fn charge(n: u64) -> Result<(), String> {
    let over = READING.with(|r| match r.borrow_mut().as_mut() {
        Some(s) => {
            s.steps = s.steps.saturating_add(n);
            s.steps > ALLOWANCE
        }
        None => false,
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
            None => None,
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
    MOST_STEPS.store(0, Ordering::Relaxed);
    DEEPEST_WRITTEN.store(0, Ordering::Relaxed);
    DEEPEST_PROGRAM.store(0, Ordering::Relaxed);
}
