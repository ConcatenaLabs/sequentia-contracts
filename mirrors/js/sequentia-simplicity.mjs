// Simplicity programs, read with no Simplicity library.
//
// What a descriptor reader needs of a program (docs/descriptor.md, version 3):
// decoding a program from its bits, with or without witness data; its
// commitment root; the type of every node, by inference; its static cost
// bound; and the values of its witness nodes. Written from the node's C
// library (libsimplicity, in the node's src/simplicity). The jets are read from
// mirrors/fixtures/elements-jets.json, which parity/jet_table.py extracts from
// the same library. Only Node's standard library is used.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const JETS_FILE = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'elements-jets.json');

// ---------------------------------------------------------------------------
// SHA-256's compression function.

const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const rot = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

const words = (b) => Array.from({ length: b.length / 4 }, (_, i) =>
  ((b[4 * i] << 24) | (b[4 * i + 1] << 16) | (b[4 * i + 2] << 8) | b[4 * i + 3]) >>> 0);
const fromWords = (w) => {
  const out = new Uint8Array(4 * w.length);
  w.forEach((x, i) => { out[4 * i] = x >>> 24; out[4 * i + 1] = (x >>> 16) & 255; out[4 * i + 2] = (x >>> 8) & 255; out[4 * i + 3] = x & 255; });
  return out;
};

// SHA-256's compression of one 64-byte block into a 32-byte state.
export function compress(state, block) {
  const h = words(state);
  const w = words(block);
  for (let i = 16; i < 64; i++) {
    const s0 = rot(w[i - 15], 7) ^ rot(w[i - 15], 18) ^ (w[i - 15] >>> 3);
    const s1 = rot(w[i - 2], 17) ^ rot(w[i - 2], 19) ^ (w[i - 2] >>> 10);
    w.push((w[i - 16] + s0 + w[i - 7] + s1) >>> 0);
  }
  let [a, b, c, d, e, f, g, hh] = h;
  for (let i = 0; i < 64; i++) {
    const t1 = (hh + (rot(e, 6) ^ rot(e, 11) ^ rot(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
    const t2 = ((rot(a, 2) ^ rot(a, 13) ^ rot(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
    hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
  }
  return fromWords(h.map((x, i) => (x + [a, b, c, d, e, f, g, hh][i]) >>> 0));
}

const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const hexOf = (b) => Buffer.from(b).toString('hex');
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// The initial state of a Simplicity tag: the compression of the tag's hash
// written twice.
export function tagIv(tag) {
  const t = new Uint8Array(createHash('sha256').update(tag).digest());
  return compress(fromWords(IV), cat(t, t));
}

const ZERO = new Uint8Array(32);
const CMR_IV = Object.fromEntries(['iden', 'unit', 'injl', 'injr', 'take', 'drop', 'comp', 'case', 'pair',
  'disconnect', 'witness', 'fail'].map((n) => [n, tagIv(`Simplicity\x1fCommitment\x1f${n}`)]));
const IDENTITY_IV = tagIv('Simplicity\x1fIdentity');
const JET_IV = tagIv('Simplicity\x1fJet');
const TYPE_IV = Object.fromEntries(['unit', 'sum', 'prod'].map((n) => [n, tagIv(`Simplicity\x1fType\x1f${n}`)]));

// ---------------------------------------------------------------------------
// A reading's budget: the guard that keeps a reader's work in proportion to
// its input. Every reading (a descriptor, a program, a spend) counts one step
// for each program node decoded, each type node made or visited by a walk,
// each value node read or skipped and each written type node parsed, and is
// refused once the count passes STEP_BUDGET. A depth gauge rides with it:
// each recursive call of a walk enters it, and a walk nested deeper than its
// stated limit (64 levels for a written type, 1,024 for a program's type) is
// refused from inside, whatever checks ran before it.

// At least four times the most steps the largest honest reading takes in
// this reader: 6,291,264, the walk of the program of the most nodes 256 KiB
// holds (docs/descriptor-vectors/hostile.json; the tests print it).
export const STEP_BUDGET = 26_000_000;
export const WRITTEN_LEVELS = 64;
export const PROGRAM_LEVELS = 1024;
// Test-only: the names of stated limits switched off, to show the budget and
// the gauge hold without them ('leaves', 'levels', 'width', 'depth', 'nodes').
export const LIMITS_OFF = new Set();
export const limitOn = (name) => !LIMITS_OFF.has(name);
export const MOST_STEPS = { steps: 0 };
let current = null;

// Runs f inside a reading: the outermost makes the budget, any reading
// inside it uses the same one. Returns f's result.
export function reading(f) {
  if (current) return f(current);
  current = { steps: 0, written: 0, program: 0 };
  const r = current;
  try {
    return f(r);
  } finally {
    MOST_STEPS.steps = Math.max(MOST_STEPS.steps, r.steps);
    current = null;
  }
}

export function step(n = 1) {
  if (current) {
    current.steps += n;
    if (current.steps > STEP_BUDGET) {
      throw new DecodeError(`the reading takes more than ${STEP_BUDGET} steps, over the limit of ${STEP_BUDGET}`);
    }
  }
}

// One level of a recursive walk over a written type ('written') or a
// program's type ('program'), refused past its limit.
export function deeper(kind, f) {
  if (!current) return f();
  const limit = kind === 'written' ? WRITTEN_LEVELS : PROGRAM_LEVELS;
  if (current[kind] >= limit) {
    throw new DecodeError(`the reading nests more than ${limit} levels, over the limit of ${limit}`);
  }
  current[kind] += 1;
  try {
    return f();
  } finally {
    current[kind] -= 1;
  }
}

// ---------------------------------------------------------------------------
// Types: one object per type, {k: '1' | '+' | '*', a, b, id}, so that equal
// types are the same object. A type's width, word size, depth and skip
// target are computed when it is made, from its parts', so no walk over a
// type recurses; its root and text are computed on demand, without
// recursion.

// The widest word a reader recognises: 2^25 bits, the widest a written type
// can be. A wider word is written by its type root.
export const MAX_WORD_LOG = 25;
// The widest a witness node's type may be: 65,536 leaves of 512 bits.
export const MAX_WITNESS_BITS = 2 ** 25;
// The deepest a type of a program's node may be.
export const MAX_TYPE_DEPTH = 1024;

const types = new Map();
let nextId = 0;
export function ty(k, a = null, b = null) {
  const key = k === '1' ? '1' : `${k}:${a.id}:${b.id}`;
  let t = types.get(key);
  if (!t) {
    step();
    t = { k, a, b, id: nextId++ };
    if (k === '1') Object.assign(t, { width: 0, wlog: null, depth: 1, skip: null });
    else {
      t.width = k === '+' ? Math.min(1 + Math.max(a.width, b.width), 0xffffffff) : Math.min(a.width + b.width, 0xffffffff);
      t.depth = 1 + Math.max(a.depth, b.depth);
      if (k === '+') {
        t.wlog = a.k === '1' && b.k === '1' ? 0 : null;
        t.skip = t;
      } else {
        t.wlog = a === b && a.wlog !== null ? a.wlog + 1 : null;
        // The library's typeSkip: a product with a side of no width is read
        // as its other side.
        t.skip = t.width === 0 ? null : a.width === 0 ? b.skip : b.width === 0 ? a.skip : t;
      }
    }
    types.set(key, t);
  }
  return t;
}
export const UNIT = ty('1');

export const bitWidth = (t) => t.width;
export const typeDepth = (t) => t.depth;

const wordMemo = new Map();
// The word of `bits` bits, a power of two.
export function wordType(bits) {
  if (!wordMemo.has(bits)) {
    let t = ty('+', UNIT, UNIT);
    for (let n = 1; n < bits; n *= 2) t = ty('*', t, t);
    wordMemo.set(bits, t);
  }
  return wordMemo.get(bits);
}

// N when the type is the N-bit word and N is at most 2^25, else null.
function wordBits(t) {
  return t.wlog !== null && t.wlog <= MAX_WORD_LOG ? 2 ** t.wlog : null;
}

// The parts of t not yet in `memo`, children before parents, without recursion.
function postOrder(t, memo) {
  const out = [];
  const stack = [[t, false]];
  while (stack.length) {
    const [x, ready] = stack.pop();
    if (memo.has(x)) continue;
    if (ready || x.k === '1') {
      memo.set(x, undefined);
      out.push(x);
      continue;
    }
    stack.push([x, true], [x.b, false], [x.a, false]);
  }
  for (const x of out) memo.delete(x);
  return out;
}

const textMemo = new Map();
// A type written out: 1, wN for the N-bit word, (A+B), (A*B). Only for a type
// whose text is short: a written type's, or one structureBrief writes.
export function structureText(t) {
  if (!textMemo.has(t)) {
    for (const x of postOrder(t, textMemo)) {
      step();
      textMemo.set(x, x === UNIT ? '1' : wordBits(x) ? `w${wordBits(x)}`
        : `(${textMemo.get(x.a)}${x.k}${textMemo.get(x.b)})`);
    }
  }
  return textMemo.get(t);
}

const tmrMemo = new Map();
export function typeRoot(t) {
  if (!tmrMemo.has(t)) {
    for (const x of postOrder(t, tmrMemo)) {
      step();
      tmrMemo.set(x, x.k === '1' ? TYPE_IV.unit
        : compress(TYPE_IV[x.k === '+' ? 'sum' : 'prod'], cat(tmrMemo.get(x.a), tmrMemo.get(x.b))));
    }
  }
  return tmrMemo.get(t);
}

const textLenMemo = new Map();
function textLen(t) {
  if (!textLenMemo.has(t)) {
    for (const x of postOrder(t, textLenMemo)) {
      step();
      let n;
      if (x === UNIT) n = 1;
      else if (x.wlog !== null) n = wordBits(x) ? 1 + String(wordBits(x)).length : 2 ** 40;
      else n = Math.min(3 + textLenMemo.get(x.a) + textLenMemo.get(x.b), 2 ** 40);
      textLenMemo.set(x, n);
    }
  }
  return textLenMemo.get(t);
}

// A type for a message or a vector: its structure text when that is at most
// 256 characters and holds no word wider than 2^25 bits, else its root. A type
// is never expanded to find out.
export function structureBrief(t) {
  return textLen(t) <= 256 ? structureText(t) : `the type of root ${hexOf(typeRoot(t))}`;
}

// ---------------------------------------------------------------------------
// The jets.

let JETS = null;
function jets() {
  if (JETS) return JETS;
  const data = JSON.parse(readFileSync(JETS_FILE, 'utf8'));
  const named = new Map();
  const resolve = (name) => {
    if (!named.has(name)) {
      const d = data.types[name];
      named.set(name, d[0] === '1' ? UNIT : ty(d[0], resolve(d[1]), resolve(d[2])));
    }
    return named.get(name);
  };
  const trie = new Map();
  for (const j of data.jets) {
    let node = trie;
    for (const c of j.code.slice(0, -1)) {
      if (!node.has(c)) node.set(c, new Map());
      node = node.get(c);
    }
    node.set(j.code[j.code.length - 1], {
      name: j.name, cmr: Uint8Array.from(Buffer.from(j.cmr, 'hex')), source: resolve(j.source),
      target: resolve(j.target), cost: j.cost,
    });
  }
  JETS = trie;
  return JETS;
}

// ---------------------------------------------------------------------------
// Bits.

export class DecodeError extends Error {}

class Bits {
  constructor(data) { this.data = data; this.pos = 0; }

  bit() {
    if (this.pos >= 8 * this.data.length) throw new DecodeError('the bits end early');
    const b = (this.data[this.pos >> 3] >> (7 - (this.pos & 7))) & 1;
    this.pos++;
    return b;
  }

  bits(n) {
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 1n) | BigInt(this.bit());
    return v;
  }

  small(n) { return Number(this.bits(n)); }

  // A positive integer, as the library's decodeUptoMaxInt reads it.
  natural() {
    if (this.bit() === 0) return 1;
    const n = this.upto65535();
    if (n > 30) throw new DecodeError('a number is out of range');
    return (2 ** n) + this.small(n);
  }

  prefixed(inner) {
    if (this.bit() === 0) return [0, 0];
    const n = inner();
    return [n, this.small(n)];
  }

  upto3() {
    if (this.bit() === 0) return 1;
    if (this.bit() !== 0) throw new DecodeError('a number is out of range');
    return 2 + this.bit();
  }

  upto15() { const [n, r] = this.prefixed(() => this.upto3()); return r + 2 ** n; }

  upto65535() { const [n, r] = this.prefixed(() => this.upto15()); return r + 2 ** n; }

  close() {
    const left = 8 * this.data.length - this.pos;
    if (left >= 8) throw new DecodeError('the bits have bytes left over');
    if (left && this.small(left) !== 0) throw new DecodeError('the bits end in padding that is not zero');
  }
}

// ---------------------------------------------------------------------------
// Decoding.

function decodeJet(bits) {
  let node = jets().get(bits.bit());
  for (;;) {
    if (!node) throw new DecodeError('an unknown jet');
    if (!(node instanceof Map)) return node;
    node = node.get(bits.natural());
  }
}

const bytesOf = (bits, n) => Uint8Array.from({ length: n }, () => bits.small(8));

function decodeNode(bits, i) {
  if (bits.bit()) {
    if (bits.bit()) return { tag: 'jet', children: [], jet: decodeJet(bits) };
    const depth = bits.natural();
    if (depth > 32) throw new DecodeError('a word is too wide');
    const size = 2 ** (depth - 1);
    return { tag: 'word', children: [], word: { size, value: bits.bits(size) } };
  }
  const code = bits.small(2);
  if (code === 3) {
    if (bits.bit()) return { tag: 'witness', children: [] };
    return { tag: 'hidden', children: [], hidden: bytesOf(bits, 32) };
  }
  const sub = bits.small(2);
  if (code === 2) {
    if (sub === 0) return { tag: 'iden', children: [] };
    if (sub === 1) return { tag: 'unit', children: [] };
    if (sub === 2) return { tag: 'fail', children: [], entropy: bytesOf(bits, 64) };
    throw new DecodeError('the program has a disconnect node');
  }
  const kids = [];
  for (let j = 0; j < 2 - code; j++) {
    const k = bits.natural();
    if (k > i) throw new DecodeError('a node refers past the start');
    kids.push(i - k);
  }
  const tag = [['comp', 'case', 'pair', 'disconnect'], ['injl', 'injr', 'take', 'drop']][code][sub];
  if (tag === 'disconnect') throw new DecodeError('the program has a disconnect node');
  return { tag, children: kids };
}

function canonical(nodes) {
  const order = [];
  const seen = new Set();
  const stack = [[nodes.length - 1, false]];
  while (stack.length) {
    step();
    const [i, expanded] = stack.pop();
    if (seen.has(i)) continue;
    if (expanded || nodes[i].children.length === 0) {
      seen.add(i);
      order.push(i);
      continue;
    }
    stack.push([i, true]);
    for (const c of [...nodes[i].children].reverse()) if (!seen.has(c)) stack.push([c, false]);
  }
  if (order.length !== nodes.length || order.some((x, i) => x !== i)) {
    throw new DecodeError('the program is not in canonical order');
  }
}

// Decodes a program. Without witness data, as committed: witness nodes carry no
// value. With witness data (bytes), as a spend's pruned program. Returns the
// nodes, root last, each with its root, source and target types, and, given
// witness data, each witness node's value as an array of bits.
// Decodes a program. Without witness data, as committed. With witness data,
// as a spend's pruned program, its values read after everything else is
// checked. spend (default: whether witness data is given) reads the program
// by a spend's rules.
export function decode(program, witness = null, spend = witness !== null) {
  return reading(() => {
    const nodes = decodeProgram(program, spend);
    if (witness !== null) readWitness(nodes, witness);
    return nodes;
  });
}

function decodeProgram(program, spend) {
  const bits = new Bits(program);
  const count = bits.natural();
  step(count);
  const nodes = [];
  for (let i = 0; i < count; i++) nodes.push(decodeNode(bits, i));
  bits.close();
  if (nodes[nodes.length - 1].tag === 'hidden') throw new DecodeError('the root is hidden');
  for (const n of nodes) {
    const hidden = n.children.map((c) => nodes[c].tag === 'hidden');
    if (hidden.some(Boolean) && (n.tag !== 'case' || hidden.every(Boolean))) {
      throw new DecodeError("a hidden node outside a case, or both of a case's children hidden");
    }
  }
  canonical(nodes);
  if (!spend) {
    for (const n of nodes) {
      if (n.tag === 'hidden' && !same(n.hidden, failRoot())) {
        throw new DecodeError(`the program has a hidden node whose root ${hexOf(n.hidden)} is not a fail's; a program `
          + 'compiled with debug symbols holds such nodes: seal one compiled without them');
      }
    }
  }
  const seenHidden = new Set();
  for (const n of nodes) {
    if (n.tag === 'hidden') {
      const h = hexOf(n.hidden);
      if (seenHidden.has(h)) throw new DecodeError("the program's sharing is not maximal");
      seenHidden.add(h);
    }
  }
  for (const n of nodes) n.cmr = cmrOf(n, nodes);
  infer(nodes);
  if (limitOn('depth')) {
    for (const n of nodes) {
      if (Math.max(n.source.depth, n.target.depth) > MAX_TYPE_DEPTH) {
        throw new DecodeError(`a type of the program is more than ${MAX_TYPE_DEPTH} levels deep, over the limit of ${MAX_TYPE_DEPTH}`);
      }
    }
  }
  if (limitOn('width')) {
    nodes.filter((n) => n.tag === 'witness').forEach((n, i) => {
      if (n.target.width > MAX_WITNESS_BITS) {
        throw new DecodeError(`witness node ${i} is wider than ${MAX_WITNESS_BITS} bits, over the limit of ${MAX_WITNESS_BITS}`);
      }
    });
  }
  sharing(nodes, false);
  return nodes;
}

// Reads each witness node's value from a spend's witness data, in the order
// the encoding lists the nodes, and checks the sharing with values.
export function readWitness(nodes, witness) {
  return reading(() => {
    const wbits = new Bits(witness);
    for (const n of nodes) if (n.tag === 'witness') n.value = readValue(n.target, wbits);
    wbits.close();
    sharing(nodes, true);
    return nodes;
  });
}

// A value's bits, as the library reads them: a part of no width is never
// visited, and a product with a side of no width is read as its other side
// (typeSkip), so every node visited reads a bit or splits into two parts that
// both hold bits.
function readValue(t, bits) {
  const out = [];
  const stack = [t];
  while (stack.length) {
    step();
    const x = stack.pop().skip;
    if (x === null) continue;
    if (x.k === '+') {
      const b = bits.bit();
      out.push(b);
      stack.push(b ? x.b : x.a);
    } else {
      stack.push(x.b, x.a);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Commitment roots.

function wordCmr(size, value) {
  const bitExpr = (b) => compress(CMR_IV[b ? 'injr' : 'injl'], cat(ZERO, CMR_IV.unit));
  const expr = (sz, v) => {
    if (sz === 1) return bitExpr(Number(v));
    const half = sz / 2;
    return compress(CMR_IV.pair, cat(expr(half, v >> BigInt(half)), expr(half, v & ((1n << BigInt(half)) - 1n))));
  };
  let ih = compress(IDENTITY_IV, cat(ZERO, expr(size, value)));
  ih = compress(ih, cat(typeRoot(UNIT), typeRoot(wordType(size))));
  const weight = new Uint8Array(8);
  new DataView(weight.buffer).setBigUint64(0, BigInt(size));
  return compress(JET_IV, cat(new Uint8Array(24), weight, ih));
}

function cmrOf(n, nodes) {
  if (n.tag === 'jet') return n.jet.cmr;
  if (n.tag === 'word') return wordCmr(n.word.size, n.word.value);
  if (n.tag === 'hidden') return n.hidden;
  if (n.tag === 'fail') return compress(CMR_IV.fail, n.entropy);
  if (['iden', 'unit', 'witness'].includes(n.tag)) return CMR_IV[n.tag];
  const kids = n.children.map((c) => nodes[c].cmr);
  return compress(CMR_IV[n.tag], kids.length === 1 ? cat(ZERO, kids[0]) : cat(kids[0], kids[1]));
}

// ---------------------------------------------------------------------------
// Type inference: unification of type variables.

const v = (kind = null, args = []) => ({ parent: null, kind, args, frozen: null });

function find(x) {
  while (x.parent) {
    if (x.parent.parent) x.parent = x.parent.parent;
    x = x.parent;
  }
  return x;
}

function unify(a, b) {
  const stack = [[a, b]];
  while (stack.length) {
    step();
    let [x, y] = stack.pop();
    x = find(x);
    y = find(y);
    if (x === y) continue;
    if (x.kind === null) { x.parent = y; continue; }
    if (y.kind === null) { y.parent = x; continue; }
    if (x.kind !== y.kind) throw new DecodeError('the program does not type');
    y.parent = x;
    for (let i = 0; i < x.args.length; i++) stack.push([x.args[i], y.args[i]]);
  }
}

// A known type (a jet's, or a word's) as variables. Recursive over the type,
// whose depth the jet table and the word sizes fix (at most 13).
function varOf(t, memo) {
  if (!memo.has(t)) {
    step();
    memo.set(t, t.k === '1' ? v('1') : deeper('program', () => v(t.k, [varOf(t.a, memo), varOf(t.b, memo)])));
  }
  return memo.get(t);
}

// The type of a variable, built children first without recursion. A variable
// met again while its parts are open is an infinite type.
function freeze(x, visiting) {
  x = find(x);
  if (x.frozen) return x.frozen;
  const stack = [[x, false]];
  while (stack.length) {
    let [y, ready] = stack.pop();
    y = find(y);
    step();
    if (y.frozen) continue;
    if (y.kind === null || y.kind === '1') { y.frozen = UNIT; continue; }
    if (ready) {
      visiting.delete(y);
      y.frozen = ty(y.kind, find(y.args[0]).frozen, find(y.args[1]).frozen);
      continue;
    }
    if (visiting.has(y)) throw new DecodeError("the program's types are infinite");
    visiting.add(y);
    stack.push([y, true]);
    for (const a0 of y.args) {
      const a = find(a0);
      if (!a.frozen) {
        if (visiting.has(a)) throw new DecodeError("the program's types are infinite");
        stack.push([a, false]);
      }
    }
  }
  return x.frozen;
}

function infer(nodes) {
  const memo = new Map();
  const arrows = [];
  step(nodes.length);
  for (const n of nodes) {
    const k = n.children.map((c) => arrows[c]);
    const s = v();
    const t = v();
    if (n.tag === 'iden') unify(s, t);
    else if (n.tag === 'unit') unify(t, v('1'));
    else if (n.tag === 'injl' || n.tag === 'injr') {
      const other = v();
      unify(k[0][0], s);
      unify(t, v('+', n.tag === 'injl' ? [k[0][1], other] : [other, k[0][1]]));
    } else if (n.tag === 'take' || n.tag === 'drop') {
      const other = v();
      unify(s, v('*', n.tag === 'take' ? [k[0][0], other] : [other, k[0][0]]));
      unify(k[0][1], t);
    } else if (n.tag === 'comp') {
      unify(k[0][0], s);
      unify(k[1][1], t);
      unify(k[0][1], k[1][0]);
    } else if (n.tag === 'pair') {
      unify(k[0][0], s);
      unify(k[1][0], s);
      unify(t, v('*', [k[0][1], k[1][1]]));
    } else if (n.tag === 'case') {
      const a = v();
      const b = v();
      const c = v();
      unify(s, v('*', [v('+', [a, b]), c]));
      [a, b].forEach((x, side) => {
        if (nodes[n.children[side]].tag !== 'hidden') {
          unify(k[side][0], v('*', [x, c]));
          unify(k[side][1], t);
        }
      });
    } else if (n.tag === 'jet') {
      unify(s, varOf(n.jet.source, memo));
      unify(t, varOf(n.jet.target, memo));
    } else if (n.tag === 'word') {
      unify(s, v('1'));
      unify(t, varOf(wordType(n.word.size), memo));
    }
    arrows.push([s, t]);
  }
  const root = arrows[arrows.length - 1];
  unify(root[0], v('1'));
  unify(root[1], v('1'));
  const visiting = new Set();
  nodes.forEach((n, i) => {
    n.source = freeze(arrows[i][0], visiting);
    n.target = freeze(arrows[i][1], visiting);
  });
}

// ---------------------------------------------------------------------------
// Sharing: no two nodes may be the same expression.

function sharing(nodes, withValues) {
  step(nodes.length);
  const classes = new Map();
  const ids = [];
  const aboveWitness = [];
  for (const n of nodes) {
    const aw = n.tag === 'witness' || n.children.some((c) => aboveWitness[c]);
    aboveWitness.push(aw);
    let key;
    if (n.tag === 'hidden') key = `hidden:${hexOf(n.hidden)}`;
    else {
      let payload = '';
      if (n.tag === 'jet') payload = hexOf(n.jet.cmr);
      else if (n.tag === 'word') payload = `${n.word.size}:${n.word.value}`;
      else if (n.tag === 'fail') payload = hexOf(n.entropy);
      else if (n.tag === 'witness') payload = withValues ? n.value.join('') : '';
      key = `${n.tag}|${n.children.map((c) => ids[c]).join(',')}|${payload}|${n.source.id}|${n.target.id}`;
    }
    if (aw && !withValues) {
      ids.push(-1 - ids.length);
      continue;
    }
    if (classes.has(key)) throw new DecodeError("the program's sharing is not maximal");
    classes.set(key, classes.size);
    ids.push(classes.get(key));
  }
}

// ---------------------------------------------------------------------------
// Cost: the library's bound analysis.

// The one hidden node a committed program may hold: the commitment root of a
// fail node of zero entropy, the arm the compiler's unwrap never takes.
export const failRoot = () => compress(CMR_IV.fail, new Uint8Array(64));

// For each node of a committed program, whether it cannot succeed: a fail, or a
// hidden node (a fail's root); a case both of whose arms cannot; any other
// combinator with a child that cannot.
export function cannotSucceed(nodes) {
  const marks = [];
  for (const n of nodes) {
    const k = n.children.map((c) => marks[c]);
    let m;
    if (n.tag === 'fail' || n.tag === 'hidden') m = true;
    else if (n.tag === 'case') m = k[0] && k[1];
    else m = k.some(Boolean);
    marks.push(m);
  }
  return marks;
}

// The cost program: every case with exactly one arm that cannot succeed has that
// arm replaced by a hidden node of its root. It keeps the committed program's
// sharing, is listed in canonical order, and has its types inferred again.
export function costProgram(nodes) {
  step(nodes.length);
  const marks = cannotSucceed(nodes);
  if (marks[marks.length - 1]) throw new DecodeError('the program cannot succeed: its root cannot succeed, so it has no cost program');
  const out = [];
  const index = new Map();
  const hiddenOf = (root) => {
    const key = `h:${hexOf(root)}`;
    if (!index.has(key)) {
      out.push({ tag: 'hidden', children: [], hidden: root, cmr: root });
      index.set(key, out.length - 1);
    }
    return index.get(key);
  };
  // Post-order, children before parents, without recursion.
  const stack = [[nodes.length - 1, false]];
  while (stack.length) {
    step();
    const [i, ready] = stack.pop();
    if (index.has(i)) continue;
    const n = nodes[i];
    if (n.tag === 'hidden') { index.set(i, hiddenOf(n.hidden)); continue; }
    const visible = n.children.filter((c) => !(n.tag === 'case' && marks[c]));
    if (!ready) {
      stack.push([i, true]);
      for (const c of [...visible].reverse()) if (!index.has(c)) stack.push([c, false]);
      continue;
    }
    const kids = n.children.map((c) => (n.tag === 'case' && marks[c] ? hiddenOf(nodes[c].cmr) : index.get(c)));
    out.push({ ...n, children: kids, source: undefined, target: undefined });
    index.set(i, out.length - 1);
  }
  infer(out);
  return out;
}

const OVERHEAD = 100;

// The static cost bound of a decoded program, in milli weight units, as the
// library's analyseBounds computes it. On a committed program holding a fail,
// which the library never decodes, the fail costs nothing: that number is not
// max_cost_wu, which is the bound of costProgram(nodes).
export function costMilli(nodes) {
  step(nodes.length);
  const cost = [];
  for (const n of nodes) {
    const k = n.children.map((c) => cost[c]);
    let c;
    if (n.tag === 'hidden' || n.tag === 'fail') c = 0;
    else if (n.tag === 'iden') c = OVERHEAD + bitWidth(n.source);
    else if (n.tag === 'witness' || n.tag === 'word') c = OVERHEAD + bitWidth(n.target);
    else if (n.tag === 'jet') c = OVERHEAD + n.jet.cost;
    else if (n.tag === 'unit') c = OVERHEAD;
    else if (n.tag === 'case') c = OVERHEAD + Math.max(...k);
    else if (n.tag === 'comp') c = OVERHEAD + bitWidth(nodes[n.children[0]].target) + k[0] + k[1];
    else if (n.tag === 'pair') c = OVERHEAD + k[0] + k[1];
    else c = OVERHEAD + k[0];
    cost.push(Math.min(c, 0xffffffff));
  }
  return cost[cost.length - 1];
}

export const witnessNodes = (nodes) => nodes.filter((n) => n.tag === 'witness');
export const root = (nodes) => hexOf(nodes[nodes.length - 1].cmr);

// ---------------------------------------------------------------------------
// Walking a template's program and a spend's pruned program together.

// Pairs each template node with the pruned node at the same position, from the
// root. Returns a Map from each template witness index to the pruned witness
// nodes at its positions.
export function walk(template, pruned) {
  const tIndex = new Map();
  template.forEach((n, i) => { if (n.tag === 'witness') tIndex.set(i, tIndex.size); });
  const reached = new Map();
  const done = new Set();
  const differ = () => new DecodeError("the pruned program differs from the template's at a position");
  const stack = [[template.length - 1, pruned.length - 1]];
  while (stack.length) {
    step();
    const [ti, pi] = stack.pop();
    const key = `${ti}:${pi}`;
    if (done.has(key)) continue;
    done.add(key);
    const t = template[ti];
    const p = pruned[pi];
    if (t.tag !== p.tag) throw differ();
    if ((t.tag === 'jet' && !same(t.jet.cmr, p.jet.cmr))
        || (t.tag === 'word' && (t.word.size !== p.word.size || t.word.value !== p.word.value))
        || (t.tag === 'fail' && !same(t.entropy, p.entropy))) throw differ();
    if (t.tag === 'witness') {
      const k = tIndex.get(ti);
      if (!reached.has(k)) reached.set(k, []);
      reached.get(k).push(p);
      continue;
    }
    t.children.forEach((tc, j) => {
      const pc = p.children[j];
      if (pruned[pc].tag === 'hidden') {
        if (!same(template[tc].cmr, pruned[pc].hidden)) throw differ();
        return;
      }
      if (template[tc].tag === 'hidden') throw differ();
      stack.push([tc, pc]);
    });
  }
  return reached;
}
