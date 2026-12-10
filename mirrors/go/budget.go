package sequentiaaddress

// A reading's budget: the guard that keeps a reader's work in proportion to
// its input. Every reading (a descriptor, a program, a spend) counts one step
// for each program node decoded, each type node made or visited by a walk,
// each value node read or skipped and each written type node parsed, and is
// refused once the count passes stepBudget. A depth gauge rides with it: each
// recursive call of a walk enters it, and a walk nested deeper than its
// stated limit (64 levels for a written type, 1,024 for a program's type) is
// refused from inside, whatever checks ran before it.
//
// A budget is passed down explicitly, one per reading. A refusal by the
// budget or the gauge unwinds as a limitPanic, which every function that
// starts a reading turns back into its error (guard).

import (
	"fmt"
	"sync/atomic"
)

// stepBudget is at least four times the most steps the largest honest
// reading takes in this reader: 5,092,975, the walk of the program of the most
// nodes 256 KiB holds (docs/descriptor-vectors/hostile.json; the tests print
// it).
const stepBudget = 21_000_000

const (
	writtenLevels = 64
	programLevels = 1024
)

// limitsOff holds, in tests only, the names of stated limits switched off,
// to show the budget and the gauge hold without them ("leaves", "levels",
// "width", "depth", "nodes").
var limitsOff = map[string]bool{}

func limitOn(name string) bool { return !limitsOff[name] }

// mostSteps is the most steps any reading in this process has taken.
var mostSteps atomic.Int64

type budget struct {
	steps   int
	written int
	program int
}

type limitPanic struct{ err error }

func (b *budget) step(n int) {
	if b == nil {
		return
	}
	b.steps += n
	if b.steps > stepBudget {
		panic(limitPanic{decodeErr(fmt.Sprintf("the reading takes more than %d steps, over the limit of %d", stepBudget, stepBudget))})
	}
}

// enter is one level deeper in a recursive walk over a written type
// ("written") or a program's type ("program"); leave undoes it.
func (b *budget) enter(kind string) {
	if b == nil {
		return
	}
	counter, limit := &b.written, writtenLevels
	if kind == "program" {
		counter, limit = &b.program, programLevels
	}
	if *counter >= limit {
		panic(limitPanic{decodeErr(fmt.Sprintf("the reading nests more than %d levels, over the limit of %d", limit, limit))})
	}
	*counter++
}

func (b *budget) leave(kind string) {
	if b == nil {
		return
	}
	if kind == "program" {
		b.program--
	} else {
		b.written--
	}
}

// finish records the reading's steps.
func (b *budget) finish() {
	for {
		m := mostSteps.Load()
		if int64(b.steps) <= m || mostSteps.CompareAndSwap(m, int64(b.steps)) {
			return
		}
	}
}

// guard turns a refusal by the budget or the gauge into the error of the
// function that deferred it.
func guard(err *error) {
	if r := recover(); r != nil {
		lp, ok := r.(limitPanic)
		if !ok {
			panic(r)
		}
		*err = lp.err
	}
}
