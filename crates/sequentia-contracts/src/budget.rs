//! A reading's budget: the guard that keeps a reader's work in proportion to
//! its input.
//!
//! Every reading (a descriptor, a program, a spend) counts one step for each
//! program node decoded, each type node visited by a walk, each value node
//! read or skipped and each written type node parsed, and is refused once the
//! count passes [`STEP_BUDGET`]. A depth gauge rides with it: each recursive
//! call of a walk enters it, and a walk nested deeper than its stated limit
//! (64 levels for a written type, 1,024 for a program's type) is refused from
//! inside, whatever checks ran before it.
//!
//! The Simplicity library recurses once per level of a program's types (its
//! decoder and type finalizer) and once per level of its nodes (the drop of a
//! node, of a type), and a 256 KiB program can nest either about 350,000
//! levels deep (a `take` or a `comp` is six or seven bits). So every reading
//! that holds the library's nodes runs, from its decoding to the drop of the
//! last node, on a thread whose stack is [`STACK_FLOOR`] and [`STACK_PER_BYTE`]
//! more for each byte of the programs it reads ([`sized`]); a program deeper
//! than the type-depth limit is refused there, before any walk of this reader
//! sees its types. The figure per byte is measured: see the tests that read
//! the deepest and the most nodes 256 KiB holds.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};

/// At least four times the most steps the largest honest reading takes in
/// this reader: 3,277,800, the spend of the largest written value,
/// `[[u8;256];256]` (`docs/descriptor-vectors/hostile.json`; the tests print
/// it).
pub const STEP_BUDGET: u64 = 14_000_000;
/// The most levels of a recursive walk over a written type.
pub const WRITTEN_LEVELS: usize = 64;
/// The most levels of a recursive walk over a program's type.
pub const PROGRAM_LEVELS: usize = 1024;
/// The stack of a thread that runs the library on a program: this much, and
/// [`STACK_PER_BYTE`] more for each byte of the program.
pub const STACK_FLOOR: usize = 16 << 20;
/// See [`STACK_FLOOR`].
pub const STACK_PER_BYTE: usize = 2 << 10;

/// The most steps any reading in this process has taken.
pub static MOST_STEPS: AtomicU64 = AtomicU64::new(0);

struct State {
    steps: u64,
    written: usize,
    program: usize,
    off: BTreeSet<&'static str>,
}

thread_local! {
    static READING: RefCell<Option<State>> = const { RefCell::new(None) };
    static LIMITS_OFF: RefCell<BTreeSet<&'static str>> = const { RefCell::new(BTreeSet::new()) };
    /// The program bytes this thread's stack was made for (0: not by [`sized`]).
    static SIZED_FOR: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A refusal by the budget or the gauge, unwinding to its reading.
struct Limit(String);

fn refuse(msg: String) -> ! {
    resume_unwind(Box::new(Limit(msg)))
}

/// Test only: switches a stated limit off ("leaves", "levels", "width",
/// "nodes") for the readings this thread starts, to show the budget and the
/// gauge hold without it. The program-depth limit stays on: it guards the
/// library's own recursion, which no gauge reaches.
#[doc(hidden)]
pub fn test_only_limit_off(name: &'static str, off: bool) {
    LIMITS_OFF.with(|l| {
        if off {
            l.borrow_mut().insert(name);
        } else {
            l.borrow_mut().remove(name);
        }
    });
}

/// Whether a stated limit applies (always, outside the tests that switch one off).
pub(crate) fn limit_on(name: &str) -> bool {
    READING.with(|r| r.borrow().as_ref().map_or(true, |s| !s.off.contains(name)))
}

/// Counts `n` steps of the current reading.
pub(crate) fn step(n: u64) {
    let over = READING.with(|r| match r.borrow_mut().as_mut() {
        Some(s) => {
            s.steps += n;
            s.steps > STEP_BUDGET
        }
        None => false,
    });
    if over {
        refuse(format!(
            "the reading takes more than {STEP_BUDGET} steps, over the limit of {STEP_BUDGET}"
        ));
    }
}

/// One level of a recursive walk over a written type or a program's type,
/// left when dropped.
pub(crate) struct Deeper(bool);

impl Deeper {
    pub(crate) fn written() -> Self {
        Self::enter(true)
    }
    pub(crate) fn program() -> Self {
        Self::enter(false)
    }
    fn enter(written: bool) -> Self {
        let past = READING.with(|r| match r.borrow_mut().as_mut() {
            Some(s) => {
                let (c, limit) = if written {
                    (&mut s.written, WRITTEN_LEVELS)
                } else {
                    (&mut s.program, PROGRAM_LEVELS)
                };
                if *c >= limit {
                    Some(limit)
                } else {
                    *c += 1;
                    None
                }
            }
            None => None,
        });
        if let Some(limit) = past {
            refuse(format!(
                "the reading nests more than {limit} levels, over the limit of {limit}"
            ));
        }
        Deeper(written)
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

/// Runs `f` as a reading: the outermost makes the budget; a reading inside
/// it shares it. A refusal by the budget or the gauge becomes `f`'s error.
///
/// # Errors
/// `f`'s, or the budget's or the gauge's refusal.
pub(crate) fn reading<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if READING.with(|r| r.borrow().is_some()) {
        return f();
    }
    let off = LIMITS_OFF.with(|l| l.borrow().clone());
    READING.with(|r| *r.borrow_mut() = Some(State { steps: 0, written: 0, program: 0, off }));
    let out = catch_unwind(AssertUnwindSafe(f));
    let steps = READING.with(|r| r.borrow_mut().take().map_or(0, |s| s.steps));
    MOST_STEPS.fetch_max(steps, Ordering::Relaxed);
    match out {
        Ok(r) => r,
        Err(p) => match p.downcast::<Limit>() {
            Ok(l) => Err(l.0),
            Err(p) => resume_unwind(p),
        },
    }
}

/// Runs `f`, which holds the library's nodes of programs of `bytes` bytes in
/// all, on a stack made for them (see the module's note): this thread's, if
/// it was made for as many, or a new thread's. The current reading goes with
/// it, and a refusal inside comes back as one.
pub(crate) fn sized<T: Send>(bytes: usize, f: impl FnOnce() -> T + Send) -> T {
    if SIZED_FOR.with(std::cell::Cell::get) >= bytes.max(1) {
        return f();
    }
    on_stack(bytes, f)
}

/// Runs `f` on a new thread whose stack is made for `bytes` bytes of
/// programs, carrying the current reading there and back.
pub(crate) fn on_stack<T: Send>(bytes: usize, f: impl FnOnce() -> T + Send) -> T {
    let state = READING.with(|r| r.borrow_mut().take());
    let off = LIMITS_OFF.with(|l| l.borrow().clone());
    let (out, state) = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(STACK_FLOOR + STACK_PER_BYTE * bytes)
            .spawn_scoped(scope, move || {
                SIZED_FOR.with(|s| s.set(bytes.max(1)));
                LIMITS_OFF.with(|l| *l.borrow_mut() = off);
                READING.with(|r| *r.borrow_mut() = state);
                let out = catch_unwind(AssertUnwindSafe(f));
                (out, READING.with(|r| r.borrow_mut().take()))
            })
            .expect("a thread for the library starts")
            .join()
            .unwrap_or_else(|p| resume_unwind(p))
    });
    READING.with(|r| *r.borrow_mut() = state);
    out.unwrap_or_else(|p| resume_unwind(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplicityhl::simplicity::types::Final;
    use std::sync::Arc;

    /// The gauge stops this reader's own walks over a program's type from
    /// inside: a type 100,000 levels deep is refused at 1,024, not walked to
    /// the end of the stack (built and dropped on a thread sized for it).
    #[test]
    fn the_gauge_stops_a_walk_over_a_type_too_deep() {
        let got = on_stack(200_000, || {
            let mut t = Final::unit();
            for _ in 0..100_000 {
                t = Final::product(Arc::clone(&t), Final::unit());
            }
            let r = reading(|| Ok(crate::descriptor3::structure_brief(&t)));
            drop(t);
            r
        });
        let err = got.expect_err("refused");
        assert!(err.contains("levels, over the limit of 1024"), "{err}");
    }

    /// The deepest program 256 KiB holds, `take` 349,000 times, is refused by
    /// the type-depth limit, not aborted: the library decodes it on a stack
    /// made for its bytes, and this reader's scan of its types (iterative)
    /// refuses it there, before any walk of this reader sees a type.
    #[test]
    fn the_deepest_program_256_kib_holds_is_refused_without_an_abort() {
        let program = crate::vectors3::deep_chain(349_000).expect("built");
        assert!(program.len() <= crate::descriptor3::MAX_PROGRAM_BYTES, "{}", program.len());
        let err = crate::descriptor3::read_program(&program).expect_err("refused");
        assert!(err.contains("levels deep, over the limit of 1024"), "{err}");
    }
}

/// The steps the current reading has taken (0 outside one).
#[doc(hidden)]
pub fn steps_taken() -> u64 {
    READING.with(|r| r.borrow().as_ref().map_or(0, |s| s.steps))
}
