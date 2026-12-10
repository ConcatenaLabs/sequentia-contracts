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
// The stated limits (docs/descriptor.md, Limits): the same in every reader.

export const MAX_PROGRAM_BYTES = 32 * 1024;
export const MAX_NODE_DEPTH = 1024;
export const MAX_TYPE_DEPTH = 512;
export const MAX_WITNESS_BITS = 2 ** 21;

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
// A reading's allowance. Every call that reads input (a descriptor parsed, a
// program read, a spend walked or followed) is one reading with one
// allowance. Every loop charges it by its trip count, in what the loop's work
// scales with: a node decoded, a bit read, a compression, a type made or
// visited, a value node read or skipped, a JSON element checked. A charge past
// the allowance is a refusal. The stated limits bound every input, and the
// allowance is at least twice the most any input within them takes in this
// reader (the tests print that most), so it never refuses one.
//
// A depth gauge rides with it: each recursive call of a walk over a written
// type or a program's type enters it, refused past 64 written or 512 program
// levels. Everything a reading caches (its type table, its jets' types) lives
// in the reading and is freed at its end.

export const ALLOWANCE = 40_000_000;
export const WRITTEN_LEVELS = 64;
export const PROGRAM_LEVELS = MAX_TYPE_DEPTH;
export const MOST = { steps: 0, written: 0, program: 0 };
let current = null;

// Runs f inside a reading: the outermost makes the allowance and the
// reading's caches, any reading inside it uses the same. Returns f's result.
export function reading(f) {
  if (current) return f(current);
  current = { steps: 0, written: 0, program: 0, deepWritten: 0, deepProgram: 0, types: new Map(), jets: new Map() };
  const r = current;
  try {
    return f(r);
  } finally {
    MOST.steps = Math.max(MOST.steps, r.steps);
    MOST.written = Math.max(MOST.written, r.deepWritten);
    MOST.program = Math.max(MOST.program, r.deepProgram);
    current = null;
  }
}

// Charges n steps to the current reading (none outside one).
export function step(n = 1) {
  if (current) {
    current.steps += n;
    if (current.steps > ALLOWANCE) {
      throw new DecodeError(`the reading takes more than ${ALLOWANCE} steps, over the limit of ${ALLOWANCE}`);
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
  if (kind === 'written') current.deepWritten = Math.max(current.deepWritten, current[kind]);
  else current.deepProgram = Math.max(current.deepProgram, current[kind]);
  try {
    return f();
  } finally {
    current[kind] -= 1;
  }
}

// ---------------------------------------------------------------------------
// Types: one object per type within a reading, {k: '1' | '+' | '*', a, b, id},
// so that equal types are the same object. A type's width, word size, depth
// and skip target are computed when it is made, from its parts', so no walk
// over a type recurses; its root and texts are kept on it when first asked.
// The table goes with the reading; a type kept after it still answers for
// itself.

// The widest word a reader writes as wN: 2^21 bits, the widest a witness node
// may be. A wider word is written by its type root.
export const MAX_WORD_LOG = 21;

const loose = new Map(); // the table outside any reading: for builders and tests
let nextId = 1;
export const UNIT = { k: '1', a: null, b: null, id: 0, width: 0, wlog: null, depth: 1, skip: null };

export function ty(k, a = null, b = null) {
  if (k === '1') return UNIT;
  const table = current ? current.types : loose;
  const key = `${k}:${a.id}:${b.id}`;
  let t = table.get(key);
  if (!t) {
    step();
    const depth = 1 + Math.max(a.depth, b.depth);
    if (depth > MAX_TYPE_DEPTH) {
      throw new DecodeError(`a type of the program is more than ${MAX_TYPE_DEPTH} levels deep, over the limit of ${MAX_TYPE_DEPTH}`);
    }
    t = { k, a, b, id: nextId++, depth };
    t.width = k === '+' ? Math.min(1 + Math.max(a.width, b.width), 0xffffffff) : Math.min(a.width + b.width, 0xffffffff);
    if (k === '+') {
      t.wlog = a.k === '1' && b.k === '1' ? 0 : null;
      t.skip = t;
    } else {
      t.wlog = a === b && a.wlog !== null ? a.wlog + 1 : null;
      // The library's typeSkip: a product with a side of no width is read
      // as its other side.
      t.skip = t.width === 0 ? null : a.width === 0 ? b.skip : b.width === 0 ? a.skip : t;
    }
    table.set(key, t);
  }
  return t;
}

export const bitWidth = (t) => t.width;
export const typeDepth = (t) => t.depth;

// The word of `bits` bits, a power of two.
export function wordType(bits) {
  let t = ty('+', UNIT, UNIT);
  for (let n = 1; n < bits; n *= 2) t = ty('*', t, t);
  return t;
}

// N when the type is the N-bit word and N is at most 2^21, else null.
function wordBits(t) {
  return t.wlog !== null && t.wlog <= MAX_WORD_LOG ? 2 ** t.wlog : null;
}

// The parts of t whose `slot` is not yet filled, children before parents,
// without recursion.
function postOrder(t, slot) {
  const out = [];
  const seen = new Set();
  const stack = [[t, false]];
  while (stack.length) {
    step();
    const [x, ready] = stack.pop();
    if (x[slot] !== undefined || seen.has(x)) continue;
    if (ready || x.k === '1') {
      seen.add(x);
      out.push(x);
      continue;
    }
    stack.push([x, true], [x.b, false], [x.a, false]);
  }
  return out;
}

// A type written out: 1, wN for the N-bit word, (A+B), (A*B). Only for a type
// whose text is short: a written type's, or one structureBrief writes.
export function structureText(t) {
  for (const x of postOrder(t, 'text')) {
    if (x.k === '1') x.text = '1';
    else if (wordBits(x)) x.text = `w${wordBits(x)}`;
    else {
      step(x.a.text.length + x.b.text.length);
      x.text = `(${x.a.text}${x.k}${x.b.text})`;
    }
  }
  return t.text;
}

// A type's Merkle root: one compression per part, each charged.
export function typeRoot(t) {
  for (const x of postOrder(t, 'tmr')) {
    x.tmr = x.k === '1' ? TYPE_IV.unit : compress(TYPE_IV[x.k === '+' ? 'sum' : 'prod'], cat(x.a.tmr, x.b.tmr));
  }
  return t.tmr;
}

function textLen(t) {
  for (const x of postOrder(t, 'textLen')) {
    if (x.k === '1') x.textLen = 1;
    else if (x.wlog !== null) x.textLen = wordBits(x) ? 1 + String(wordBits(x)).length : 2 ** 40;
    else x.textLen = Math.min(3 + x.a.textLen + x.b.textLen, 2 ** 40);
  }
  return t.textLen;
}

// A type for a message or a vector: its structure text when that is at most
// 256 characters and holds no word wider than 2^21 bits, else its root. A type
// is never expanded to find out.
export function structureBrief(t) {
  return textLen(t) <= 256 ? structureText(t) : `the type of root ${hexOf(typeRoot(t))}`;
}

// ---------------------------------------------------------------------------
// The jets: their codes, roots and costs read once, their types as
// descriptions, made into types within each reading.

let JETS = null;
let JET_TYPES = null;
function jets() {
  if (JETS) return JETS;
  const data = JSON.parse(readFileSync(JETS_FILE, 'utf8'));
  JET_TYPES = data.types;
  const trie = new Map();
  for (const j of data.jets) {
    let node = trie;
    for (const c of j.code.slice(0, -1)) {
      if (!node.has(c)) node.set(c, new Map());
      node = node.get(c);
    }
    node.set(j.code[j.code.length - 1], {
      name: j.name, cmr: Uint8Array.from(Buffer.from(j.cmr, 'hex')), source: j.source, target: j.target, cost: j.cost,
    });
  }
  JETS = trie;
  return JETS;
}

// A jet's type, by its name in the jet table, made within the reading without
// recursion (each part once).
export function jetType(name) {
  jets();
  const memo = current ? current.jets : new Map();
  if (memo.has(name)) return memo.get(name);
  const stack = [[name, false]];
  while (stack.length) {
    step();
    const [x, ready] = stack.pop();
    if (memo.has(x)) continue;
    const d = JET_TYPES[x];
    if (d[0] === '1') memo.set(x, UNIT);
    else if (ready) memo.set(x, ty(d[0], memo.get(d[1]), memo.get(d[2])));
    else stack.push([x, true], [d[2], false], [d[1], false]);
  }
  return memo.get(name);
}

// ---------------------------------------------------------------------------
// Bits.

export class DecodeError extends Error {}

class Bits {
  constructor(data) { this.data = data; this.pos = 0; }

  left() { return 8 * this.data.length - this.pos; }

  bit() {
    if (this.pos >= 8 * this.data.length) throw new DecodeError('the bits end early');
    const b = (this.data[this.pos >> 3] >> (7 - (this.pos & 7))) & 1;
    this.pos++;
    return b;
  }

  // n bits, n at most 52, as a number.
  small(n) {
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 2 + this.bit();
    return v;
  }

  // n bits, one to a byte.
  many(n) {
    if (n > this.left()) throw new DecodeError('the bits end early');
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = this.bit();
    return out;
  }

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
    const left = this.left();
    if (left >= 8) throw new DecodeError('the bits have bytes left over');
    if (left && this.small(left) !== 0) throw new DecodeError('the bits end in padding that is not zero');
  }
}

// ---------------------------------------------------------------------------
// Decoding.

function decodeJet(bits) {
  let node = jets().get(bits.bit());
  for (;;) {
    step();
    if (!node) throw new DecodeError('an unknown jet');
    if (!(node instanceof Map)) return node;
    node = node.get(bits.natural());
  }
}

const bytesOf = (bits, n) => Uint8Array.from({ length: n }, () => bits.small(8));

function decodeNode(bits, i, committed) {
  if (bits.bit()) {
    if (bits.bit()) return { tag: 'jet', children: [], jet: decodeJet(bits) };
    const depth = bits.natural();
    if (depth > 32) throw new DecodeError('a word is too wide');
    const size = 2 ** (depth - 1);
    if (size > bits.left()) throw new DecodeError('the bits end early');
    step(size);
    return { tag: 'word', children: [], word: { size, bits: bits.many(size) } };
  }
  const code = bits.small(2);
  if (code === 3) {
    if (bits.bit()) return { tag: 'witness', children: [] };
    const hidden = bytesOf(bits, 32);
    if (committed && !same(hidden, failRoot())) {
      throw new DecodeError(`the program has a hidden node whose root ${hexOf(hidden)} is not a fail's; a program `
        + 'compiled with debug symbols holds such nodes: seal one compiled without them');
    }
    return { tag: 'hidden', children: [], hidden };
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

// Decodes a program. Without witness data, as committed: witness nodes carry
// no value. With witness data (bytes), as a spend's pruned program, its values
// read after everything else is checked. spend (default: whether witness data
// is given) reads the program by a spend's rules.
export function decode(program, witness = null, spend = witness !== null) {
  return reading(() => {
    const nodes = decodeProgram(program, spend);
    if (witness !== null) readWitness(nodes, witness);
    return nodes;
  });
}

// The checks in the order every reader makes them: the size; the encoding,
// node by node; the padding; hidden nodes beside a case's visible arm only;
// the node depth; the types (that they type, are finite, at most 512 levels
// deep, and each witness node at most 2^21 bits wide); then canonical order
// and sharing, and the roots.
function decodeProgram(program, spend) {
  if (program.length > MAX_PROGRAM_BYTES) {
    throw new DecodeError(`the program is ${program.length} bytes, more than the limit of ${MAX_PROGRAM_BYTES}`);
  }
  const bits = new Bits(program);
  const count = bits.natural();
  if (count > Math.floor(bits.left() / 4) + 1) throw new DecodeError('the bits end early');
  const nodes = [];
  for (let i = 0; i < count; i++) {
    step();
    nodes.push(decodeNode(bits, i, !spend));
  }
  bits.close();
  for (const n of nodes) {
    step();
    const hidden = n.children.map((c) => nodes[c].tag === 'hidden');
    if (hidden.some(Boolean) && (n.tag !== 'case' || hidden.every(Boolean))) {
      throw new DecodeError("a hidden node outside a case, or both of a case's children hidden");
    }
  }
  if (nodes[nodes.length - 1].tag === 'hidden') throw new DecodeError('the root is hidden');
  const depth = [];
  for (const n of nodes) {
    step();
    const d = 1 + Math.max(0, ...n.children.map((c) => depth[c]));
    if (d > MAX_NODE_DEPTH) {
      throw new DecodeError(`the program's nodes are more than ${MAX_NODE_DEPTH} deep, over the limit of ${MAX_NODE_DEPTH}`);
    }
    depth.push(d);
  }
  if (!spend) refersOnce(nodes);
  infer(nodes, true);
  canonical(nodes);
  const seenHidden = new Set();
  for (const n of nodes) {
    step();
    if (n.tag === 'hidden') {
      const h = hexOf(n.hidden);
      if (seenHidden.has(h)) throw new DecodeError("the program's sharing is not maximal");
      seenHidden.add(h);
    }
  }
  for (const n of nodes) {
    step();
    n.cmr = cmrOf(n, nodes);
  }
  sharing(nodes, false);
  return nodes;
}

// Reads each witness node's value from a spend's witness data, in the order
// the encoding lists the nodes, and checks the sharing with values.
// A committed program refers once to a witness node and to every node above
// one: they have no sharing identity without witness data, so the library's
// maximal sharing counts each reference as its own node.
function refersOnce(nodes) {
  const above = [];
  const refs = new Array(nodes.length).fill(0);
  for (const n of nodes) {
    step();
    let aw = n.tag === 'witness';
    for (const c of n.children) {
      aw = aw || above[c];
      refs[c] += 1;
      if (refs[c] > 1 && above[c]) {
        throw new DecodeError("the program's sharing is not maximal: it refers twice to a witness node or a node above one");
      }
    }
    above.push(aw);
  }
}

export function readWitness(nodes, witness) {
  return reading(() => {
    const wbits = new Bits(witness);
    for (const n of nodes) {
      step();
      if (n.tag === 'witness') n.value = readValue(n.target, wbits);
    }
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

// The root of a constant word, as the library's computeWordCMR builds it: the
// root of the expression that writes the value (a pair of halves, down to injl
// or injr of unit per bit), built level by level from the bits up, each pair
// one compression (charged), equal pairs once per level; then its identity
// root with the word's type, then the jet root with its width as weight.
function wordCmr(size, bits) {
  const leaf = [compress(CMR_IV.injl, cat(ZERO, CMR_IV.unit)), compress(CMR_IV.injr, cat(ZERO, CMR_IV.unit))];
  let level = Array.from(bits, (b) => leaf[b]);
  step(size);
  while (level.length > 1) {
    const memo = new Map();
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      step();
      const pair = cat(level[i], level[i + 1]);
      const key = hexOf(pair);
      let h = memo.get(key);
      if (!h) {
        h = compress(CMR_IV.pair, pair);
        memo.set(key, h);
      }
      next.push(h);
    }
    level = next;
  }
  let ih = compress(IDENTITY_IV, cat(ZERO, level[0]));
  ih = compress(ih, cat(typeRoot(UNIT), typeRoot(wordType(size))));
  const weight = new Uint8Array(8);
  new DataView(weight.buffer).setBigUint64(0, BigInt(size));
  return compress(JET_IV, cat(new Uint8Array(24), weight, ih));
}

function cmrOf(n, nodes) {
  if (n.tag === 'jet') return n.jet.cmr;
  if (n.tag === 'word') return wordCmr(n.word.size, n.word.bits);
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
    step();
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

// A known type (a jet's, or a word's) as variables, each part once, without
// recursion.
function varOf(t, memo) {
  const stack = [[t, false]];
  while (stack.length) {
    step();
    const [x, ready] = stack.pop();
    if (memo.has(x)) continue;
    if (x.k === '1') memo.set(x, v('1'));
    else if (ready) memo.set(x, v(x.k, [memo.get(x.a), memo.get(x.b)]));
    else stack.push([x, true], [x.b, false], [x.a, false]);
  }
  return memo.get(t);
}

// The type of a variable, built children first without recursion. A variable
// met again while its parts are open is an infinite type; a type deeper than
// 512 levels is refused as it is made.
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
    for (const a0 of [...y.args].reverse()) {
      const a = find(a0);
      if (!a.frozen) {
        if (visiting.has(a)) throw new DecodeError("the program's types are infinite");
        stack.push([a, false]);
      }
    }
  }
  return x.frozen;
}

function infer(nodes, checkWidths = false) {
  const memo = new Map();
  const arrows = [];
  for (const n of nodes) {
    step();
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
      unify(s, varOf(jetType(n.jet.source), memo));
      unify(t, varOf(jetType(n.jet.target), memo));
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
  let index = 0;
  nodes.forEach((n, i) => {
    step();
    n.source = freeze(arrows[i][0], visiting);
    n.target = freeze(arrows[i][1], visiting);
    if (checkWidths && n.tag === 'witness') {
      if (n.target.width > MAX_WITNESS_BITS) {
        throw new DecodeError(`witness node ${index} is wider than ${MAX_WITNESS_BITS} bits, over the limit of ${MAX_WITNESS_BITS}`);
      }
      index++;
    }
  });
}

// ---------------------------------------------------------------------------
// Sharing: no two nodes may be the same expression.

// Refuses two nodes that are one expression: the same combinator, jet or word
// (by its root), the same children and the same types. Without witness
// values, a witness node and the nodes above it are never alike; with values,
// a witness node is alike another of the same value and type (each value
// charged by its bits).
function sharing(nodes, withValues) {
  const classes = new Map();
  const ids = [];
  const aboveWitness = [];
  for (const n of nodes) {
    step();
    const aw = n.tag === 'witness' || n.children.some((c) => aboveWitness[c]);
    aboveWitness.push(aw);
    let key;
    if (n.tag === 'hidden') key = `hidden:${hexOf(n.hidden)}`;
    else {
      let payload = '';
      if (n.tag === 'jet') payload = hexOf(n.jet.cmr);
      else if (n.tag === 'word') payload = hexOf(n.cmr);
      else if (n.tag === 'fail') payload = hexOf(n.entropy);
      else if (n.tag === 'witness' && withValues) {
        step(n.value.length);
        payload = n.value.join('');
      }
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
const FAIL_ROOT = compress(CMR_IV.fail, new Uint8Array(64));
export const failRoot = () => FAIL_ROOT;

// For each node of a committed program, whether it cannot succeed: a fail, or a
// hidden node (a fail's root); a case both of whose arms cannot; any other
// combinator with a child that cannot.
export function cannotSucceed(nodes) {
  const marks = [];
  for (const n of nodes) {
    step();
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
  // Left-first post-order from the root, without recursion: a node is emitted
  // once its children are, and a case's arm that cannot succeed is emitted as
  // a hidden node in its place among them, so that the order is canonical.
  const hid = new Map();
  const stack = [['node', nodes.length - 1, false]];
  while (stack.length) {
    step();
    const [what, i, ready] = stack.pop();
    if (what === 'hide') { hid.set(i, hiddenOf(nodes[i].cmr)); continue; }
    if (index.has(i)) continue;
    const n = nodes[i];
    if (n.tag === 'hidden') { index.set(i, hiddenOf(n.hidden)); continue; }
    if (!ready) {
      stack.push(['node', i, true]);
      for (const c of [...n.children].reverse()) {
        if (n.tag === 'case' && marks[c]) stack.push(['hide', c, false]);
        else if (!index.has(c)) stack.push(['node', c, false]);
      }
      continue;
    }
    const kids = n.children.map((c) => (n.tag === 'case' && marks[c] ? hid.get(c) : index.get(c)));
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
  const cost = [];
  for (const n of nodes) {
    step();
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
  // The walk goes down only where the template has a witness node below: a
  // committed program refers once to each such node, so each has one
  // position and one node of the spend. Below no witness there is nothing to
  // read, and the equal roots already make the two alike.
  const above = [];
  template.forEach((n, i) => {
    step();
    if (n.tag === 'witness') tIndex.set(i, tIndex.size);
    above.push(n.tag === 'witness' || n.children.some((c) => above[c]));
  });
  const reached = new Map();
  const done = new Set();
  const differ = () => new DecodeError("the pruned program differs from the template's at a position");
  const stack = [[template.length - 1, pruned.length - 1]];
  while (stack.length) {
    step();
    const [ti, pi] = stack.pop();
    const key = `${ti}:${pi}`;
    if (!above[ti] || done.has(key)) continue;
    done.add(key);
    const t = template[ti];
    const p = pruned[pi];
    if (t.tag !== p.tag) throw differ();
    if ((t.tag === 'jet' || t.tag === 'word' || t.tag === 'fail') && !same(t.cmr, p.cmr)) throw differ();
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
