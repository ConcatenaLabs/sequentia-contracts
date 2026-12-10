package sequentiaaddress

// A reading's allowance: the guard that keeps a reader's work in proportion
// to its input. Every call that reads input (a descriptor parsed, a program
// read, a spend walked or followed) is one reading with one allowance, passed
// down explicitly. Every loop charges it by its trip count, in what the loop's
// work scales with: a node decoded, a bit read, a compression, a type made or
// visited, a value node read or skipped, a JSON token checked. A charge past
// the allowance is a refusal. The stated limits bound every input, and the
// allowance is at least twice the most any input within them takes in this
// reader (the tests print that most), so it never refuses one.
//
// A depth gauge rides with it: each recursive call of a walk over a written
// type enters it, refused past 64 levels. Everything a reading caches (its
// type table, its jets' types) lives in the reading and is freed with it.
//
// A refusal by the allowance or the gauge unwinds as a limitPanic, which every
// function that starts a reading turns back into its error (guard).

import (
	"fmt"
	"sync/atomic"
)

// allowance is the steps one reading may take: the same in every reader.
const allowance = 40_000_000

const writtenLevels = 64

// mostSteps, deepestWritten: the most steps any reading in this process has
// taken, and the deepest its gauge has stood.
var mostSteps, deepestWritten atomic.Int64

type typeKey struct {
	k    byte
	a, b *sType
}

type budget struct {
	steps, written, deepest int
	types                   map[typeKey]*sType
	jetTypes                map[string]*sType
}

func newReading() *budget {
	return &budget{types: map[typeKey]*sType{}, jetTypes: map[string]*sType{}}
}

type limitPanic struct{ err error }

func (b *budget) step(n int) {
	b.steps += n
	if b.steps > allowance || n < 0 {
		panic(limitPanic{decodeErr(fmt.Sprintf("the reading takes more than %d steps, over the limit of %d", allowance, allowance))})
	}
}

// enter is one level deeper in a recursive walk over a written type; leave
// undoes it.
func (b *budget) enter() {
	if b.written >= writtenLevels {
		panic(limitPanic{decodeErr(fmt.Sprintf("the reading nests more than %d levels, over the limit of %d", writtenLevels, writtenLevels))})
	}
	b.written++
	b.deepest = max(b.deepest, b.written)
}

func (b *budget) leave() { b.written-- }

// finish records the reading's steps and depth.
func (b *budget) finish() {
	record(&mostSteps, int64(b.steps))
	record(&deepestWritten, int64(b.deepest))
}

func record(a *atomic.Int64, v int64) {
	for {
		m := a.Load()
		if v <= m || a.CompareAndSwap(m, v) {
			return
		}
	}
}

// guard turns a refusal by the allowance or the gauge into the error of the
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
