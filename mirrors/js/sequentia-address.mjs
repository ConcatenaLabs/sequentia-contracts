// Contract descriptors read with no compiler: address derivation, and the
// checks of version 3.
//
// A version 2 descriptor describes a taproot tree of Simplicity leaves (version
// 0xbe), tapscript leaves (0xc4) and hidden data leaves; an instance's output is
// its parameters and slots put in place in that tree, then one curve tweak. A
// version 1 descriptor is the tree
//
//     P2TR(internal_key, TapBranch(TapLeaf_0xbe(CMR), H_TapData(param_bytes)))
//
// and is read as that version 2 tree. A version 3 descriptor is a version 2
// tree that carries its Simplicity programs compiled; this module checks them
// with sequentia-simplicity.mjs, beside it. This module needs only Node's
// built-in modules. docs/descriptor.md is the specification.
import { createHash } from 'node:crypto';
import * as S from './sequentia-simplicity.mjs';

const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
];
const LEAF_VERSION_SIMPLICITY = 0xbe;
const LEAF_VERSION_TAPSCRIPT = 0xc4;
const WIDTHS = { u8: 1, u16: 2, u32: 4, u64: 8, u128: 16, u256: 32, Pubkey: 32 };
const ROLES = ['pubkey', 'asset', 'amount', 'script_hash', 'height', 'time', 'hash', 'feed', 'number', 'sequence'];
const NUMS_KEY = '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';
const MAX_TREE_DEPTH = 128;
const MAX_JSON_DEPTH = 300;
const SEQUENCE_BITS = (1 << 22) | 0xffff;
const V1_PROGRAM_LEAF = 'program';
const V1_DATA_LEAF = 'params';
const SEQUENTIA_BUDGET = { per_witness_byte: 4, offset: 50, max: 4000050 };

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const hex = (b) => Buffer.from(b).toString('hex');

// Charges the current reading (none outside one).
const charge = (n = 1) => S.step(n);

// Where in a file a value is: made in constant time, written out only when a
// refusal names it (charged then by its parts).
class At {
  constructor(up, seg) { this.up = up; this.seg = seg; }

  toString() {
    const parts = [];
    let cur = this;
    while (cur instanceof At) { parts.push(cur.seg); cur = cur.up; }
    parts.push(String(cur));
    charge(parts.length);
    return parts.reverse().join('');
  }
}
const at_ = (up, seg) => new At(up, seg);

// Lowercase hex, of exactly `width` bytes when given: its characters checked,
// then its width, and only then decoded, charged by its length.
// Buffer.from(s, 'hex') stops at the first character that is not hex and
// drops it silently, so it is not used to read input.
export function unhex(s, width) {
  if (typeof s !== 'string') throw new Error('not lowercase hex');
  charge(s.length);
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) throw new Error('not lowercase hex');
  if (width !== undefined && s.length / 2 !== width) throw new Error(`${s.length / 2} bytes where ${width} are needed`);
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// The shape of each version: every field, its type, and which are optional
// (a '?' suffix). An object with any other field is refused. A version 2
// tree is checked by readNode, not by shape.
const STR = 'str';
const INT = 'int';
const PARAM = { name: STR, type: STR, role: STR, label: STR };
const WITNESS = { name: STR, type: STR, source: STR };
const COMPILER = { name: STR, version: STR };
const TEMPLATE_V1 = {
  name: STR, version: INT, summary: STR, layout: STR, internal_key: STR, 'key_path?': STR,
  program: { source: STR, source_sha256: STR, cmr: STR, compiler: COMPILER, witness: [WITNESS] },
  params: [PARAM],
  paths: [{ name: STR, who: STR, effect: STR }],
};
const TEMPLATE_V2 = {
  name: STR, version: INT, summary: STR, internal_key: STR, 'key_path?': STR,
  params: [PARAM], slots: [PARAM],
  budget: { per_witness_byte: INT, offset: INT, max: INT },
  tree: 'tree',
  paths: [{ name: STR, who: STR, effect: STR, 'leaf?': STR }],
};
const SIMPLICITY_LEAF = {
  source: STR, source_sha256: STR, cmr: STR, compiler: COMPILER, witness: [WITNESS], max_cost_wu: INT,
};
const descriptorShape = (template) => ({
  descriptor: INT, template, template_hash: STR,
  chains: [{ name: STR, genesis: 'str|null', bech32_hrp: STR }],
  'measured?': 'any',
});

const isInt = (v) => Number.isSafeInteger(v) && v >= 0;
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function checkShape(value, shape, at) {
  charge();
  if (shape === 'any' || shape === 'tree') return;
  if (Array.isArray(shape)) {
    if (!Array.isArray(value)) throw new Error(`${at} is not an array`);
    value.forEach((item, i) => checkShape(item, shape[0], at_(at, `[${i}]`)));
  } else if (typeof shape === 'object') {
    if (!isObject(value)) throw new Error(`${at} is not an object`);
    const fields = new Map(Object.keys(shape).map((k) => [k.replace(/\?$/, ''), k]));
    charge(Object.keys(value).length);
    for (const k of Object.keys(value)) {
      if (!fields.has(k)) throw new Error(`${at}: unknown field ${k}`);
    }
    for (const [k, key] of fields) {
      if (own(value, k)) checkShape(value[k], shape[key], at_(at, `.${k}`));
      else if (!key.endsWith('?')) throw new Error(`${at}: missing field ${k}`);
    }
  } else if (shape === INT) {
    if (!isInt(value)) throw new Error(`${at}: ${value} is not an integer in [0, 2^53)`);
  } else if (shape === STR) {
    if (typeof value !== 'string') throw new Error(`${at} is not a string`);
  } else if (shape === 'str|null') {
    if (value !== null && typeof value !== 'string') throw new Error(`${at} is not a string or null`);
  }
}

// Every number anywhere is an integer in [0, 2^53). A walk without recursion,
// charged per value; the path is written only for a refusal.
function checkNumbers(value, at) {
  const stack = [[value, at]];
  while (stack.length) {
    charge();
    const [v, where] = stack.pop();
    if (typeof v === 'number') {
      if (!isInt(v)) throw new Error(`${where}: ${v} is not an integer in [0, 2^53)`);
    } else if (Array.isArray(v)) {
      for (let i = v.length - 1; i >= 0; i--) stack.push([v[i], at_(where, `[${i}]`)]);
    } else if (isObject(v)) {
      const entries = Object.entries(v);
      for (let i = entries.length - 1; i >= 0; i--) stack.push([entries[i][1], at_(where, `.${entries[i][0]}`)]);
    }
  }
}

const printable = (s) => /^[\x20-\x7e]*$/.test(s);

// Every string and field name of a template is printable ASCII. A walk
// without recursion, charged per value and per character; the path is written
// only for a refusal.
function checkAscii(value, at) {
  const stack = [[value, at]];
  while (stack.length) {
    charge();
    const [v, where] = stack.pop();
    if (typeof v === 'string') {
      charge(v.length);
      if (!printable(v)) throw new Error(`${where}: a template is printable ASCII`);
    } else if (Array.isArray(v)) {
      for (let i = v.length - 1; i >= 0; i--) stack.push([v[i], at_(where, `[${i}]`)]);
    } else if (isObject(v)) {
      const entries = Object.entries(v);
      for (const [k] of entries) {
        charge(k.length);
        if (!printable(k)) throw new Error(`${where}: a template is printable ASCII`);
      }
      for (let i = entries.length - 1; i >= 0; i--) stack.push([entries[i][1], at_(where, `.${entries[i][0]}`)]);
    }
  }
}

function readNode(v, depth, at) {
  if (depth > MAX_TREE_DEPTH) throw new Error(`${at}: the tree is deeper than ${MAX_TREE_DEPTH}`);
  if (!isObject(v)) throw new Error(`${at} is not an object`);
  if (own(v, 'branch')) {
    for (const k of Object.keys(v)) if (k !== 'branch') throw new Error(`${at}: unknown field ${k}`);
    const kids = v.branch;
    if (!Array.isArray(kids) || kids.length !== 2) throw new Error(`${at}.branch is not an array of two nodes`);
    return { kind: 'branch', a: readNode(kids[0], depth + 1, `${at}.branch[0]`), b: readNode(kids[1], depth + 1, `${at}.branch[1]`) };
  }
  const kinds = ['simplicity', 'tapscript', 'data'];
  for (const k of Object.keys(v)) {
    if (k !== 'leaf' && !kinds.includes(k)) throw new Error(`${at}: unknown field ${k}`);
  }
  if (!own(v, 'leaf')) throw new Error(`${at}: missing field leaf`);
  if (typeof v.leaf !== 'string') throw new Error(`${at}.leaf is not a string`);
  const present = kinds.filter((k) => own(v, k));
  if (present.length !== 1) throw new Error(`${at}: a leaf has exactly one of simplicity, tapscript and data`);
  const [kind] = present;
  const body = v[kind];
  if (kind === 'simplicity') {
    checkShape(body, SIMPLICITY_LEAF, `${at}.simplicity`);
    return { kind, name: v.leaf, body };
  }
  if (kind === 'tapscript') {
    if (!Array.isArray(body)) throw new Error(`${at}.tapscript is not an array`);
    const items = body.map((item, i) => {
      const iat = `${at}.tapscript[${i}]`;
      if (typeof item === 'string') {
        const b = unhex(item);
        if (b.length === 0) throw new Error(`${iat}: empty`);
        return { k: 'bytes', v: b };
      }
      if (isObject(item) && Object.keys(item).length === 1) {
        const [k] = Object.keys(item);
        if (k !== 'push' && k !== 'num') throw new Error(`${iat}: unknown field ${k}`);
        if (typeof item[k] !== 'string') throw new Error(`${iat}.${k} is not a string`);
        return { k, v: item[k] };
      }
      throw new Error(`${iat}: an item is hex, {"push": P} or {"num": P}`);
    });
    return { kind, name: v.leaf, body: items };
  }
  if (!Array.isArray(body) || !body.every((x) => typeof x === 'string')) {
    throw new Error(`${at}.data is not an array of names`);
  }
  return { kind, name: v.leaf, body: [...body] };
}

// The leaves, left before right, with their depths. A tree is at most 128
// deep, so this recursion is too.
function leavesOf(node, depth = 0) {
  charge();
  if (node.kind === 'branch') return [...leavesOf(node.a, depth + 1), ...leavesOf(node.b, depth + 1)];
  return [[node, depth]];
}

// The tree a descriptor of any version describes. A version 1 template is
// branch(program, params): its program the leaf "program", its parameters in
// order the data leaf "params", and every path but the key path a spend of
// the program.
export function model(d) {
  const t = d.template;
  if (d.descriptor === 3) return model3(t, readNode3(t.tree, 0, 'template.tree'));
  const keyPath = own(t, 'key_path') ? t.key_path : null;
  if (d.descriptor === 1) {
    return {
      internal_key: t.internal_key, key_path: keyPath, params: t.params, slots: [],
      budget: { ...SEQUENTIA_BUDGET },
      tree: {
        kind: 'branch',
        a: { kind: 'simplicity', name: V1_PROGRAM_LEAF, body: { ...t.program, max_cost_wu: 0 } },
        b: { kind: 'data', name: V1_DATA_LEAF, body: t.params.map((p) => p.name) },
      },
      paths: t.paths.map((p) => (p.name === keyPath ? { ...p } : { ...p, leaf: V1_PROGRAM_LEAF })),
    };
  }
  return {
    internal_key: t.internal_key, key_path: keyPath, params: t.params, slots: t.slots, budget: t.budget,
    tree: readNode(t.tree, 0, 'template.tree'), paths: t.paths,
  };
}

function field(m, name) {
  const p = m.params.find((x) => x.name === name);
  if (p) return [p, false];
  const s = m.slots.find((x) => x.name === name);
  if (s) return [s, true];
  return [null, null];
}

const badName = (s) => s.length === 0 || !printable(s);
// A file in the descriptor's own directory: letters, digits, _ and -, then .simf.
const sourceNameOk = (s) => /^[A-Za-z0-9_-]+\.simf$/.test(s);

function checkWitness(m, leaf, w) {
  const src = w.source;
  if (src === 'spender') return;
  for (const [prefix, group, kind] of [['param:', m.params, 'parameter'], ['slot:', m.slots, 'slot']]) {
    if (src.startsWith(prefix)) {
      const name = src.slice(prefix.length);
      const p = group.find((x) => x.name === name);
      if (!p) throw new Error(`leaf ${leaf}: witness ${w.name}: ${name} is no ${kind}`);
      if (p.type !== w.type) throw new Error(`leaf ${leaf}: witness ${w.name}: type ${w.type} is not the ${kind}'s ${p.type}`);
      return;
    }
  }
  if (src.startsWith('signature:sig_all_hash:')) {
    const name = src.slice('signature:sig_all_hash:'.length);
    const p = m.params.find((x) => x.name === name);
    if (!p) throw new Error(`leaf ${leaf}: witness ${w.name}: ${name} is no parameter`);
    if (p.type !== 'Pubkey' || w.type !== 'Signature') {
      throw new Error(`leaf ${leaf}: witness ${w.name}: a signature is of type Signature, by a Pubkey parameter`);
    }
    return;
  }
  throw new Error(`leaf ${leaf}: witness ${w.name}: source ${src} is not one the specification lists`);
}

// Every rule a reader checks without a compiler.
export function checkModel(m) {
  const fields = new Map([...m.params.map((p) => [p.name, [p, false]]), ...m.slots.map((p) => [p.name, [p, true]])]);
  charge(m.params.length + m.slots.length);
  const internal = unhex(m.internal_key, 32);
  liftX(big(internal));
  const nums = m.internal_key === NUMS_KEY;
  if (nums && m.key_path !== null) throw new Error('key_path is declared, but the internal key is the NUMS key');
  if (!nums) {
    if (m.key_path === null) throw new Error('the internal key is not the NUMS key and the template declares no key path');
    charge(m.paths.length);
    if (!m.paths.some((p) => p.name === m.key_path)) throw new Error(`key_path ${m.key_path} is not one of the template's paths`);
  }
  const names = new Set();
  for (const [kind, group] of [['parameter', m.params], ['slot', m.slots]]) {
    for (const p of group) {
      charge(1 + p.name.length);
      if (badName(p.name)) throw new Error(`${kind} name ${JSON.stringify(p.name)} is empty or not printable`);
      if (names.has(p.name)) throw new Error(`${kind} ${p.name} is named twice`);
      names.add(p.name);
      if (!own(WIDTHS, p.type)) throw new Error(`${kind} ${p.name}: type ${p.type} is not allowed`);
      if (!ROLES.includes(p.role)) throw new Error(`${kind} ${p.name}: role ${p.role} is not allowed`);
      if (p.role === 'pubkey' && p.type !== 'Pubkey') throw new Error(`${kind} ${p.name}: a pubkey is of type Pubkey`);
      if (p.role === 'sequence' && p.type !== 'u32') throw new Error(`${kind} ${p.name}: a sequence is of type u32`);
    }
  }
  const leafNames = new Set();
  const used = new Set();
  const spendable = new Set();
  for (const [{ kind, name, body }, depth] of leavesOf(m.tree)) {
    charge();
    if (depth > MAX_TREE_DEPTH) throw new Error(`leaf ${name} is deeper than ${MAX_TREE_DEPTH}`);
    if (badName(name)) throw new Error(`leaf name ${JSON.stringify(name)} is empty or not printable`);
    if (leafNames.has(name)) throw new Error(`leaf ${name} is named twice`);
    leafNames.add(name);
    if (kind === 'data') {
      if (body.length === 0) throw new Error(`data leaf ${name} commits to nothing`);
      for (const v of body) {
        charge();
        if (!fields.has(v)) throw new Error(`data leaf ${name}: ${v} is no parameter or slot`);
        used.add(v);
      }
    } else if (kind === 'tapscript') {
      spendable.add(name);
      if (body.length === 0) throw new Error(`tapscript leaf ${name} is empty`);
      for (const { k, v } of body) {
        charge();
        if (k === 'bytes') continue;
        const [param, isSlot] = fields.get(v) ?? [null, null];
        if (param === null) throw new Error(`tapscript leaf ${name}: ${v} is no parameter`);
        if (isSlot) throw new Error(`tapscript leaf ${name}: ${v} is a slot; a script holds parameters only`);
        if (k === 'push' && WIDTHS[param.type] < 2) throw new Error(`tapscript leaf ${name}: push ${v} is one byte; use num`);
        if (k === 'num' && WIDTHS[param.type] > 8) throw new Error(`tapscript leaf ${name}: num ${v} is wider than 8 bytes`);
        used.add(v);
      }
    } else {
      spendable.add(name);
      const wnames = new Set();
      for (const w of body.witness) {
        charge();
        if (badName(w.name) || wnames.has(w.name)) {
          throw new Error(`leaf ${name}: witness ${JSON.stringify(w.name)} is empty, not printable or named twice`);
        }
        wnames.add(w.name);
        checkWitness(m, name, w);
      }
      if (!sourceNameOk(body.source)) {
        throw new Error(`leaf ${name}: source ${JSON.stringify(body.source)} is not a file name of the form <name>.simf beside the descriptor`);
      }
      unhex(body.cmr, 32);
      unhex(body.source_sha256, 32);
    }
  }
  for (const p of [...m.params, ...m.slots]) {
    charge();
    if (!used.has(p.name)) throw new Error(`${p.name} is in no leaf, so it does not change the output`);
  }
  if (m.paths.length === 0) throw new Error('the template has no path');
  const pnames = new Set();
  const covered = new Set();
  for (const p of m.paths) {
    charge();
    if (badName(p.name) || pnames.has(p.name)) throw new Error(`path name ${JSON.stringify(p.name)} is empty, not printable or used twice`);
    pnames.add(p.name);
    const isKey = m.key_path === p.name;
    const hasLeaf = own(p, 'leaf');
    if (hasLeaf && isKey) throw new Error(`path ${p.name}: the key path spends no leaf`);
    if (!hasLeaf && !isKey) throw new Error(`path ${p.name} names no leaf`);
    if (hasLeaf) {
      if (!spendable.has(p.leaf)) throw new Error(`path ${p.name}: ${p.leaf} is not a Simplicity or tapscript leaf`);
      covered.add(p.leaf);
    }
  }
  for (const l of [...spendable].sort()) {
    if (!covered.has(l)) throw new Error(`leaf ${l} is spendable and no path describes it`);
  }
}

// Refuse a descriptor whose shape is not its version's, that holds a number
// other than an integer in [0, 2^53), text that is not printable ASCII in its
// template, a template hash that does not match, or a tree, parameter, slot or
// path that breaks a rule of the specification.
export function checkDescriptor(d) {
  return S.reading(() => checkDescriptor_(d));
}

function checkDescriptor_(d) {
  const version = isObject(d) ? d.descriptor : undefined;
  if (version === 3) {
    // Version 3 bounds the value it is given before anything walks it.
    checkV3(d);
    return;
  }
  checkNumbers(d, 'descriptor');
  if (version !== 1 && version !== 2) throw new Error(`descriptor version ${version} is not 1, 2 or 3`);
  checkShape(d, descriptorShape(version === 1 ? TEMPLATE_V1 : TEMPLATE_V2), 'descriptor');
  const t = d.template;
  checkAscii(t, 'template');
  if (version === 1 && t.layout !== 'fixed-root') throw new Error(`layout ${t.layout} is not fixed-root`);
  if (templateHash(t) !== d.template_hash) throw new Error('template_hash does not match the template');
  for (const c of d.chains) if (c.genesis !== null) unhex(c.genesis, 32);
  checkModel(model(d));
}

// Checks JSON text before it is parsed. JSON.parse reads 9007199254740993 as
// 9007199254740992 and 1.0 as 1, and keeps the last of two fields of one name,
// so every number token must be an integer in [0, 2^53) and no object may name
// a field twice. Returns nothing; throws on the first fault.
export function checkJsonText(text) {
  charge(text.length);
  const NUMBER = /-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
  let i = 0;
  const fail = (why) => { throw new Error(`${why} at offset ${i}`); };
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++; };
  const str = () => {
    const start = i;
    i++;
    while (i < text.length) {
      if (text[i] === '\\') i += 2;
      else if (text[i] === '"') { i++; return JSON.parse(text.slice(start, i)); }
      else i++;
    }
    return fail('an unterminated string');
  };
  let depth = 0;
  const value = () => {
    ws();
    const c = text[i];
    if (c === '{' || c === '[') {
      depth++;
      if (depth > MAX_JSON_DEPTH) throw new Error(`the JSON nests deeper than ${MAX_JSON_DEPTH} levels`);
    }
    if (c === '{') {
      i++;
      const keys = new Set();
      ws();
      if (text[i] === '}') { i++; depth--; return; }
      for (;;) {
        ws();
        if (text[i] !== '"') fail('a field name expected');
        const k = str();
        if (keys.has(k)) fail(`field ${k} appears twice`);
        keys.add(k);
        ws();
        if (text[i] !== ':') fail('":" expected');
        i++;
        value();
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; depth--; return; }
        fail('"," or "}" expected');
      }
    }
    if (c === '[') {
      i++;
      ws();
      if (text[i] === ']') { i++; depth--; return; }
      for (;;) {
        value();
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; depth--; return; }
        fail('"," or "]" expected');
      }
    }
    if (c === '"') { str(); return; }
    if (c === '-' || (c >= '0' && c <= '9')) {
      // A sticky match at i: the rest of the text is never copied.
      NUMBER.lastIndex = i;
      const m = NUMBER.exec(text);
      const token = m ? m[0] : c;
      if (!/^[0-9]+$/.test(token) || BigInt(token) >= 2n ** 53n) {
        throw new Error(`${token} is not an integer in [0, 2^53)`);
      }
      i += token.length;
      return;
    }
    for (const lit of ['true', 'false', 'null']) {
      if (text.startsWith(lit, i)) { i += lit.length; return; }
    }
    fail('not JSON');
  };
  value();
  ws();
  if (i !== text.length) fail('trailing data');
}

// JSON text, checked as checkJsonText checks it, then parsed.
export function parseJson(text) {
  checkJsonText(text);
  charge(text.length);
  return JSON.parse(text);
}

// Read a descriptor from JSON text, refusing what checkJsonText and
// checkDescriptor refuse.
// A file of any version is at most 512 KiB; one of version 3 at most
// MAX_FILE_BYTES_V3. One reading: the text, its parse and its checks.
export function parseDescriptor(text) {
  return S.reading(() => {
    const size = Buffer.byteLength(text, 'utf8');
    if (size > MAX_FILE_BYTES) throw new Error(`the file is ${size} bytes, more than the limit of ${MAX_FILE_BYTES}`);
    const d = parseJson(text);
    if (isObject(d) && d.descriptor === 3 && size > MAX_FILE_BYTES_V3) {
      throw new Error(`the file is ${size} bytes, more than the limit of ${MAX_FILE_BYTES_V3}`);
    }
    checkDescriptor(d);
    return d;
  });
}

const concat = (...parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));

export function tagged(tag, msg) {
  const t = sha256(Buffer.from(tag, 'utf8'));
  return sha256(concat(t, t, msg));
}

// Object keys sorted, no whitespace. Templates are printable ASCII.
export function canonicalJson(value) {
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (isObject(value)) {
    const keys = Object.keys(value).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
  }
  return JSON.stringify(value);
}

export function templateHash(template) {
  const text = canonicalJson(template);
  charge(text.length);
  return hex(sha256(Buffer.from(text, 'utf8')));
}

function checkRoleValue(role, b) {
  if (role === 'pubkey') liftX(big(b));
  if (role === 'sequence') {
    const v = Buffer.from(b).readUInt32BE(0);
    if ((v & ~SEQUENCE_BITS) >>> 0 !== 0) {
      throw new Error(`sequence 0x${v.toString(16).padStart(8, '0')} sets a bit outside the type flag and the 16-bit lock`);
    }
  }
}

function valueOf(m, values, name) {
  charge(m.params.length + m.slots.length);
  const [p] = field(m, name);
  try {
    const b = unhex(values[name], WIDTHS[p.type]);
    checkRoleValue(p.role, b);
    return b;
  } catch (e) {
    throw new Error(`${name}: ${e.message}`);
  }
}

// The data leaf's bytes of a version 1 template.
export function paramBytes(template, params) {
  if (Object.keys(params).length !== template.params.length) {
    throw new Error('wrong number of parameters');
  }
  return concat(...template.params.map((p) => {
    if (!own(params, p.name)) throw new Error(`parameter ${p.name} is missing`);
    try {
      return unhex(params[p.name], WIDTHS[p.type]);
    } catch (e) {
      throw new Error(`parameter ${p.name}: ${e.message}`);
    }
  }));
}

// A minimal push of v (a BigInt) as a script number.
export function scriptNum(v) {
  if (v === 0n) return Uint8Array.of(0x00);
  if (v <= 16n) return Uint8Array.of(0x50 + Number(v));
  const bytes = [];
  for (let x = v; x > 0n; x >>= 8n) bytes.push(Number(x & 0xffn));
  if (bytes[bytes.length - 1] & 0x80) bytes.push(0);
  return Uint8Array.of(bytes.length, ...bytes);
}

function compactSize(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  const b = Buffer.alloc(5);
  b[0] = 0xfe;
  b.writeUInt32LE(n, 1);
  return new Uint8Array(b);
}

const mod = (a, m = P) => ((a % m) + m) % m;
function inv(a) {
  let [t, newT, r, newR] = [0n, 1n, P, mod(a)];
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  return mod(t);
}
function add(a, b) {
  if (a === null) return b;
  if (b === null) return a;
  if (a[0] === b[0] && mod(a[1] + b[1]) === 0n) return null;
  const lam = a[0] === b[0] && a[1] === b[1]
    ? mod(3n * a[0] * a[0] * inv(2n * a[1]))
    : mod((b[1] - a[1]) * inv(b[0] - a[0]));
  const x = mod(lam * lam - a[0] - b[0]);
  return [x, mod(lam * (a[0] - x) - a[1])];
}
function mul(k, pt) {
  let acc = null;
  while (k > 0n) {
    if (k & 1n) acc = add(acc, pt);
    pt = add(pt, pt);
    k >>= 1n;
  }
  return acc;
}
function pow(b, e) {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return r;
}
function liftX(x) {
  if (x >= P) throw new Error('not a point');
  const c = mod(x ** 3n + 7n);
  const y = pow(c, (P + 1n) / 4n);
  if (mod(y * y) !== c) throw new Error('not a point');
  return [x, y % 2n === 0n ? y : P - y];
}
const big = (b) => BigInt('0x' + (hex(b) || '0'));
const bytes32 = (n) => unhex(n.toString(16).padStart(64, '0'), 32);

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(values) {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ gen[i]) >>> 0;
  }
  return chk;
}

// bech32m (BIP350), witness version 1.
export function segwitV1Address(hrp, program) {
  const data = [1];
  let acc = 0;
  let bits = 0;
  for (const b of program) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      data.push((acc >> bits) & 31);
    }
  }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const hrpExp = [...hrp].map((c) => c.charCodeAt(0) >> 5)
    .concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  const pm = (polymod(hrpExp.concat(data, [0, 0, 0, 0, 0, 0])) ^ 0x2bc830a3) >>> 0;
  const checksum = [0, 1, 2, 3, 4, 5].map((i) => (pm >>> (5 * (5 - i))) & 31);
  return hrp + '1' + data.concat(checksum).map((d) => CHARSET[d]).join('');
}

const sameKeys = (obj, names) => {
  const a = Object.keys(obj).sort();
  const b = [...names].sort();
  return a.length === b.length && a.every((k, i) => k === b[i]);
};

// Every leaf hash, control block, script and data of an instance, its Merkle
// root, tweak, output key and parity, and its scriptPubKey.
export function deriveTree(m, params, slots) {
  if (!sameKeys(params, m.params.map((p) => p.name))) throw new Error('the parameters given are not the template\'s');
  if (!sameKeys(slots, m.slots.map((p) => p.name))) throw new Error('the slots given are not the template\'s');
  charge(m.params.length + m.slots.length + Object.keys(params).length + Object.keys(slots).length);
  const values = { ...params, ...slots };
  const leaves = {};
  const scripts = [];
  const walk = (node) => {
    charge();
    if (node.kind === 'branch') {
      const [a, la] = walk(node.a);
      const [b, lb] = walk(node.b);
      charge(la.length + lb.length);
      const [lo, hi] = Buffer.compare(Buffer.from(a), Buffer.from(b)) < 0 ? [a, b] : [b, a];
      const h = tagged('TapBranch/elements', concat(lo, hi));
      return [h, [...la.map(([n, path]) => [n, [...path, b]]), ...lb.map(([n, path]) => [n, [...path, a]])]];
    }
    const { kind, name, body } = node;
    if (kind === 'data') {
      const data = concat(...body.map((v) => valueOf(m, values, v)));
      charge(2 * data.length);
      const h = tagged('TapData', data);
      leaves[name] = { hash: hex(h), data: hex(data) };
      return [h, []];
    }
    let script;
    let version;
    if (kind === 'simplicity') {
      script = unhex(body.cmr, 32);
      version = LEAF_VERSION_SIMPLICITY;
    } else {
      version = LEAF_VERSION_TAPSCRIPT;
      script = concat(...body.map(({ k, v }) => {
        charge(1 + (k === 'bytes' ? v.length : 0));
        if (k === 'bytes') return v;
        const b = valueOf(m, values, v);
        if (k === 'push') return concat([b.length], b);
        return scriptNum(big(b));
      }));
    }
    const h = tagged('TapLeaf/elements', concat([version], compactSize(script.length), script));
    scripts.push([name, version, hex(script)]);
    leaves[name] = { hash: hex(h) };
    if (kind === 'tapscript') leaves[name].script = hex(script);
    return [h, [[name, []]]];
  };
  const [root, paths] = walk(m.tree);
  const first = new Map();
  for (const [name, version, script] of scripts) {
    charge(1 + script.length);
    const key = `${version}:${script}`;
    if (first.has(key)) throw new Error(`leaves ${first.get(key)} and ${name} are one script at one leaf version`);
    first.set(key, name);
  }
  const internal = unhex(m.internal_key, 32);
  const tweak = tagged('TapTweak/elements', concat(internal, root));
  const q = add(liftX(big(internal)), mul(big(tweak) % N, G));
  const outputKey = bytes32(q[0]);
  const parity = Number(q[1] & 1n);
  const versions = Object.fromEntries(scripts.map(([n, v]) => [n, v]));
  for (const [name, path] of paths) {
    charge(33 + 32 * path.length);
    leaves[name].control_block = hex(concat([versions[name] | parity], internal, ...path));
  }
  return {
    leaves,
    merkle_root: hex(root),
    tweak: hex(tweak),
    output_key: hex(outputKey),
    output_key_parity: parity,
    script_pubkey: '5120' + hex(outputKey),
  };
}

// An instance's output. For a version 1 descriptor, the fields of a version 1
// vector; for version 2, those of a version 2 vector.
export function derive(descriptor, params, slots = {}) {
  checkDescriptor(descriptor);
  const m = model(descriptor);
  const x = deriveTree(m, params, slots);
  const address = {};
  for (const c of descriptor.chains) address[c.name] = segwitV1Address(c.bech32_hrp, unhex(x.output_key, 32));
  if (descriptor.descriptor === 1) {
    return {
      param_bytes: hex(paramBytes(descriptor.template, params)),
      data_leaf: x.leaves[V1_DATA_LEAF].hash,
      program_leaf: x.leaves[V1_PROGRAM_LEAF].hash,
      merkle_root: x.merkle_root,
      tweak: x.tweak,
      output_key: x.output_key,
      output_key_parity: x.output_key_parity,
      script_pubkey: x.script_pubkey,
      address,
    };
  }
  return { ...x, address };
}

// ---- Descriptor version 3 --------------------------------------------------
//
// A version 3 template carries each Simplicity program compiled. The reader
// decodes it with sequentia-simplicity.mjs (written from the node's C library)
// and checks its root, the types of its witness nodes and its cost bound, and
// the rules on names, paths, signers, tapscript stacks and continues. Every
// check runs in the order the other readers run it, and every loop charges the
// reading's allowance by its trip count.

// The stated limits (docs/descriptor.md, Limits): the same in every reader.
export const MAX_FILE_BYTES = 512 * 1024; // a file of any version
export const MAX_FILE_BYTES_V3 = 144 * 1024; // a version 3 file
const MAX_PROGRAM_BYTES = 32 * 1024;
const MAX_PROGRAMS_BYTES = 64 * 1024;
const MAX_WITNESSES = 256;
const MAX_ARRAY = 256;
const MAX_TAPSCRIPT_ITEM = 80;
const MAX_ANNEX = 100000;
const MAX_WITNESS_DATA = 2 ** 21 / 8;
const MAX_CONTROL_BLOCK = 33 + 32 * 128;
// The most bits a walk reads in all, each reached node's bits counted once for
// every name that reads it: a spend may merge witness nodes the template keeps
// apart (every witness node has one commitment root, and consensus accepts
// it); honest reads total at most 2^18 bits.
const MAX_WALK_BITS = 2 ** 21;
export const ONE_KEY_ROOT = 'c1a71ea2b1ccb88c315419a16ab142eab3864976863ee3c23ccb6bcaeee546fa';
export const FORMS = ['key-alone-tapscript', 'key-alone-simplicity', 'lock-time-then-key', 'relative-lock-then-key'];

const WORDS = [['u256', 256], ['u128', 128], ['u64', 64], ['u32', 32], ['u16', 16], ['u8', 8], ['u4', 4], ['u2', 2], ['u1', 1]];

// One step, and one level of a recursive walk over a written type on the
// reading's depth gauge (64 levels at most). A written type is at most 64
// levels (refused at parsing); each level costs a call or two (a walk, and a
// fold over at most log2(256) halves), far within the call stack.
const level = (f) => {
  charge();
  return S.deeper('written', f);
};

// Whether a written type holds parts: a level of a walk over it. A leaf's
// level is the walk that reads or writes its value.
const isContainer = (t) => ['either', 'option', 'array'].includes(t.k) || (t.k === 'tuple' && t.items.length > 0);
const levelOf = (t, f) => {
  if (isContainer(t)) return level(f);
  charge();
  return f();
};

// Whether a refusal is the allowance's or the gauge's: the reading's own,
// which no caller may read as anything else.
const isBudgetRefusal = (e) => /steps, over the limit of|the reading nests more than/.test(e.message);

export const MAX_TYPE_LEAVES = 512;
// The most levels a written type may have: a type with no brackets is level
// 1, any other one more than its deepest part.
export const MAX_TYPE_LEVELS = 64;

// A witness type of the grammar; no whitespace anywhere.
export function parseType(s) {
  return S.reading(() => parseType_(s));
}

function parseType_(s) {
  let pos = 0;
  const bad = () => { charge(s.length); return new Error(`type ${JSON.stringify(s)} is not in the grammar`); };
  const eat = (lit) => { if (s.startsWith(lit, pos)) { pos += lit.length; return true; } return false; };
  const expect = (lit) => { if (!eat(lit)) throw bad(); };
  const type = (depth) => {
    charge();
    if (depth > MAX_TYPE_LEVELS) {
      charge(s.length);
      throw new Error(`type ${JSON.stringify(s)} has more than ${MAX_TYPE_LEVELS} levels, over the limit of ${MAX_TYPE_LEVELS}`);
    }
    return S.deeper('written', () => type_(depth));
  };
  const type_ = (depth) => {
    for (const [lit, n] of WORDS) if (eat(lit)) return { k: 'word', n };
    for (const lit of ['bool', 'Pubkey', 'Signature']) if (eat(lit)) return { k: lit };
    if (eat('Either<')) {
      const a = type(depth + 1); expect(','); const b = type(depth + 1); expect('>');
      return { k: 'either', a, b };
    }
    if (eat('Option<')) { const a = type(depth + 1); expect('>'); return { k: 'option', a }; }
    if (eat('[')) {
      const a = type(depth + 1);
      expect(';');
      const start = pos;
      while (pos < s.length && s[pos] >= '0' && s[pos] <= '9' && pos - start < 5) pos++;
      const digits = s.slice(start, pos);
      if (!digits || digits[0] === '0' || digits.length > 4 || Number(digits) > MAX_ARRAY) throw bad();
      expect(']');
      return { k: 'array', a, n: Number(digits) };
    }
    if (eat('(')) {
      if (eat(')')) return { k: 'tuple', items: [] };
      const first = type(depth + 1);
      if (eat(',)')) return { k: 'tuple', items: [first] };
      const items = [first];
      while (eat(',')) items.push(type(depth + 1));
      if (items.length < 2) throw bad();
      expect(')');
      return { k: 'tuple', items };
    }
    throw bad();
  };
  const t = type(1);
  if (pos !== s.length) throw bad();
  if (leafCount(t) > MAX_TYPE_LEAVES) {
    charge(s.length);
    throw new Error(`type ${JSON.stringify(s)} has more than ${MAX_TYPE_LEAVES} leaves, over the limit of ${MAX_TYPE_LEAVES}`);
  }
  return t;
}

// A type's leaf count: 1 for a word, bool, Pubkey, Signature and (); the sum
// of its elements' for a tuple of two or more; one more than its element's
// for the one-element tuple (T,); n times its element's for [T; n]; both arms'
// for Either; one more than its arm's for Option. Every wrapper costs a leaf,
// so nesting cannot multiply a reading's work without multiplying the count.
// The count stops, and the walk with it, at one past MAX_TYPE_LEAVES.
export function leafCount(t) {
  return S.reading(() => leafCount_(t));
}

function leafCount_(t) {
  const over = MAX_TYPE_LEAVES + 1;
  return level(() => {
    switch (t.k) {
      case 'tuple': {
        if (t.items.length === 0) return 1;
        if (t.items.length === 1) return Math.min(1 + leafCount_(t.items[0]), over);
        let n = 0;
        for (const x of t.items) {
          n = Math.min(n + leafCount_(x), over);
          if (n >= over) break;
        }
        return n;
      }
      case 'either': {
        const n = leafCount_(t.a);
        return n >= over ? over : Math.min(n + leafCount_(t.b), over);
      }
      case 'option': return Math.min(1 + leafCount_(t.a), over);
      case 'array': return Math.min(leafCount_(t.a) * t.n, over);
      default: return 1;
    }
  });
}

export function typeText(t) {
  return level(() => typeText_(t));
}

function typeText_(t) {
  switch (t.k) {
    case 'word': return `u${t.n}`;
    case 'bool': case 'Pubkey': case 'Signature': return t.k;
    case 'tuple':
      if (t.items.length === 0) return '()';
      if (t.items.length === 1) return `(${typeText(t.items[0])},)`;
      return `(${t.items.map(typeText).join(',')})`;
    case 'either': return `Either<${typeText(t.a)},${typeText(t.b)}>`;
    case 'option': return `Option<${typeText(t.a)}>`;
    default: return `[${typeText(t.a)};${t.n}]`;
  }
}

const foldSplit = (n) => {
  let p = 1;
  while (p < n) p *= 2;
  return n - p / 2;
};

// The type's structure, as sequentia-simplicity's types.
// With memo, a Map, each written node's structure is computed once.
export function structure(t, memo = null) {
  if (memo && memo.has(t)) return memo.get(t);
  return levelOf(t, () => structure_(t, memo));
}

function structure_(t, memo) {
  const fold = (items) => {
    charge();
    if (items.length === 1) return items[0];
    const h = foldSplit(items.length);
    return S.ty('*', fold(items.slice(0, h)), fold(items.slice(h)));
  };
  // n copies of one structure: runs of equal length fold alike.
  const foldSame = (one, n, done) => {
    charge();
    if (n === 1) return one;
    if (!done.has(n)) {
      const h = foldSplit(n);
      done.set(n, S.ty('*', foldSame(one, h, done), foldSame(one, n - h, done)));
    }
    return done.get(n);
  };
  let r;
  switch (t.k) {
    case 'word': r = S.wordType(t.n); break;
    case 'bool': r = S.ty('+', S.UNIT, S.UNIT); break;
    case 'Pubkey': r = S.wordType(256); break;
    case 'Signature': r = S.wordType(512); break;
    case 'tuple': r = t.items.length === 0 ? S.UNIT : fold(t.items.map((x) => structure(x, memo))); break;
    case 'either': r = S.ty('+', structure(t.a, memo), structure(t.b, memo)); break;
    case 'option': r = S.ty('+', S.UNIT, structure(t.a, memo)); break;
    default: r = foldSame(structure(t.a, memo), t.n, new Map());
  }
  if (memo) memo.set(t, r);
  return r;
}

// A JSON value of a type, as its bits in Simplicity's compact encoding.
export function valueBits(t, v) {
  return S.reading(() => {
    const out = [];
    const bad = () => new Error(`a value is not of type ${typeText(t)}`);
    const put = (t, x) => level(() => put_(t, x));
    const put_ = (t, x) => {
      if (t.k === 'word' && t.n <= 4) {
        if (!Number.isSafeInteger(x) || x < 0 || x >= 2 ** t.n) throw bad();
        for (let i = t.n - 1; i >= 0; i--) out.push((x >> i) & 1);
      } else if (t.k === 'word' || t.k === 'Pubkey' || t.k === 'Signature') {
        const width = t.k === 'Pubkey' ? 32 : t.k === 'Signature' ? 64 : t.n / 8;
        let b;
        try { b = unhex(x, width); } catch { throw bad(); }
        charge(8 * b.length);
        for (const byte of b) for (let i = 7; i >= 0; i--) out.push((byte >> i) & 1);
      } else if (t.k === 'bool') {
        if (typeof x !== 'boolean') throw bad();
        out.push(x ? 1 : 0);
      } else if (t.k === 'tuple' && t.items.length === 0) {
        if (x !== null) throw bad();
      } else if (t.k === 'tuple' || t.k === 'array') {
        const n = t.k === 'tuple' ? t.items.length : t.n;
        if (!Array.isArray(x) || x.length !== n) throw bad();
        for (let i = 0; i < n; i++) put(t.k === 'tuple' ? t.items[i] : t.a, x[i]);
      } else {
        if (!isObject(x) || Object.keys(x).length !== 1) throw bad();
        const [key] = Object.keys(x);
        if (t.k === 'either' && (key === 'left' || key === 'right')) {
          out.push(key === 'left' ? 0 : 1);
          put(key === 'left' ? t.a : t.b, x[key]);
        } else if (t.k === 'option' && key === 'none' && x.none === null) out.push(0);
        else if (t.k === 'option' && key === 'some') { out.push(1); put(t.a, x.some); }
        else throw bad();
      }
    };
    put(t, v);
    return out;
  });
}

// Bits back into the JSON value of a type: [value, next position].
export function bitsValue(t, bits, at = 0) {
  return S.reading(() => {
    const take = (n) => {
      if (at + n > bits.length) throw new Error('the bits run out');
      const v = bits.slice(at, at + n);
      at += n;
      return v;
    };
    const toHex = (b) => {
      charge(b.length);
      const out = [];
      for (let i = 0; i < b.length; i += 8) out.push(b.slice(i, i + 8).reduce((a, x) => (a << 1) | x, 0));
      return hex(Uint8Array.from(out));
    };
    const get = (t) => level(() => get_(t));
    const get_ = (t) => {
      switch (t.k) {
        case 'word': return t.n <= 4 ? take(t.n).reduce((a, x) => (a << 1) | x, 0) : toHex(take(t.n));
        case 'Pubkey': return toHex(take(256));
        case 'Signature': return toHex(take(512));
        case 'bool': return take(1)[0] === 1;
        case 'tuple': return t.items.length === 0 ? null : t.items.map(get);
        case 'array': return Array.from({ length: t.n }, () => get(t.a));
        case 'either': return take(1)[0] ? { right: get(t.b) } : { left: get(t.a) };
        default: return take(1)[0] ? { some: get(t.a) } : { none: null };
      }
    };
    const v = get(t);
    return [v, at];
  });
}

// Standard, padded base64, refusing any spelling but the one its bytes give;
// charged by its length twice (the decoding and the re-encoding it is
// compared with).
export function b64decodeStrict(s) {
  const bad = () => new Error('program is not canonical base64');
  if (typeof s !== 'string') throw bad();
  charge(2 * s.length);
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw bad();
  const b = Uint8Array.from(Buffer.from(s, 'base64'));
  if (Buffer.from(b).toString('base64') !== s) throw bad();
  return b;
}

function fields(v, at, required, optional = []) {
  if (!isObject(v)) throw new Error(`${at} is not an object`);
  const keys = Object.keys(v);
  charge(keys.length + required.length);
  for (const k of keys) {
    if (!required.includes(k) && !optional.includes(k)) throw new Error(`${at}: unknown field ${k}`);
  }
  for (const k of required) if (!own(v, k)) throw new Error(`${at}: missing field ${k}`);
  return v;
}

const str = (o, k, at) => {
  if (typeof o[k] !== 'string') throw new Error(`${at}.${k} is not a string`);
  charge(o[k].length);
  return o[k];
};
const int = (o, k, at) => {
  if (!isInt(o[k])) throw new Error(`${at}.${k} is not an integer`);
  return o[k];
};
const list = (o, k, at) => {
  if (!Array.isArray(o[k])) throw new Error(`${at}.${k} is not an array`);
  return o[k];
};
const strings = (v, at, what) => {
  if (!Array.isArray(v)) throw new Error(`${at} is not an array`);
  for (const x of v) {
    charge();
    if (typeof x !== 'string') throw new Error(`${at} holds a value that is not ${what}`);
    charge(x.length);
  }
  return [...v];
};

function witness3(w, at, tapscript) {
  if (tapscript) fields(w, at, ['name', 'source'], ['type', 'role', 'label']);
  else fields(w, at, ['name', 'type', 'source'], ['role', 'label']);
  if (own(w, 'label')) str(w, 'label', at);
  for (const k of tapscript ? ['name', 'source'] : ['name', 'type', 'source']) str(w, k, at);
  for (const k of ['type', 'role']) if (own(w, k)) str(w, k, at);
  return w;
}

// A tapscript leaf's items, each charged.
function items3(body, at) {
  if (!Array.isArray(body)) throw new Error(`${at} is not an array`);
  return body.map((item, i) => {
    charge();
    const iat = at_(at, `[${i}]`);
    if (typeof item === 'string') {
      let b;
      try { b = unhex(item); } catch (e) { throw new Error(`${iat}: ${e.message}`); }
      if (b.length === 0) throw new Error(`${iat}: empty`);
      return { k: 'bytes', v: b };
    }
    if (isObject(item) && Object.keys(item).length === 1) {
      const [k] = Object.keys(item);
      if (typeof item[k] !== 'string') throw new Error(`${iat}.${k} is not a string`);
      charge(item[k].length);
      if (k !== 'push' && k !== 'num') throw new Error(`${iat}: unknown field ${k}`);
      return { k, v: item[k] };
    }
    throw new Error(`${iat}: an item is hex, {"push": P} or {"num": P}`);
  });
}

function readNode3(v, depth, at) {
  charge();
  if (depth > MAX_TREE_DEPTH) throw new Error(`${at}: the tree is deeper than ${MAX_TREE_DEPTH}`);
  if (!isObject(v)) throw new Error(`${at} is not an object`);
  if (own(v, 'branch')) {
    fields(v, at, ['branch']);
    const kids = v.branch;
    const bat = at_(at, '.branch');
    if (!Array.isArray(kids) || kids.length !== 2) throw new Error(`${bat} is not an array of two nodes`);
    return { kind: 'branch', a: readNode3(kids[0], depth + 1, at_(bat, '[0]')), b: readNode3(kids[1], depth + 1, at_(bat, '[1]')) };
  }
  charge(Object.keys(v).length);
  for (const k of Object.keys(v)) {
    if (!['leaf', 'simplicity', 'tapscript', 'data', 'witness'].includes(k)) throw new Error(`${at}: unknown field ${k}`);
  }
  if (!own(v, 'leaf')) throw new Error(`${at}: missing field leaf`);
  const kinds = ['simplicity', 'tapscript', 'data'].filter((k) => own(v, k));
  if (kinds.length !== 1) throw new Error(`${at}: a leaf has exactly one of simplicity, tapscript and data`);
  if (typeof v.leaf !== 'string') throw new Error(`${at}.leaf is not a string`);
  const name = v.leaf;
  charge(name.length);
  if (kinds[0] === 'simplicity') {
    fields(v, at, ['leaf', 'simplicity']);
    const sat = at_(at, '.simplicity');
    const s = fields(v.simplicity, sat, ['program', 'cmr', 'max_cost_wu', 'witness', 'witness_nodes'],
      ['source', 'source_sha256', 'compiler']);
    if (own(s, 'source')) {
      if (typeof s.source !== 'string') throw new Error(`${sat}.source is not a string`);
      charge(s.source.length);
      if (!sourceNameOk(s.source)) {
        throw new Error(`${sat}: source ${JSON.stringify(s.source)} is not a file name of the form <name>.simf beside the descriptor`);
      }
    }
    if (own(s, 'source_sha256')) {
      try { unhex(str(s, 'source_sha256', sat), 32); } catch (e) { throw new Error(`${sat}.source_sha256: ${e.message}`); }
    }
    if (own(s, 'compiler')) {
      const c = fields(s.compiler, at_(sat, '.compiler'), ['name', 'version']);
      str(c, 'name', sat);
      str(c, 'version', sat);
    }
    const text = str(s, 'program', sat);
    // A program's text is checked against the limit before it is decoded.
    if (text.length > Math.ceil(MAX_PROGRAM_BYTES / 3) * 4) {
      throw new Error(`${sat}: the program is more than ${MAX_PROGRAM_BYTES} bytes, over the limit of ${MAX_PROGRAM_BYTES}`);
    }
    try { unhex(str(s, 'cmr', sat), 32); } catch (e) { throw new Error(`${sat}.cmr: ${e.message}`); }
    let program;
    try { program = b64decodeStrict(text); } catch (e) { throw new Error(`${sat}: ${e.message}`); }
    const wlist = list(s, 'witness', sat);
    if (wlist.length > MAX_WITNESSES) throw new Error(`leaf ${name} declares ${wlist.length} witnesses, more than ${MAX_WITNESSES}`);
    const wat = at_(sat, '.witness');
    const wits = wlist.map((w, i) => witness3(w, at_(wat, `[${i}]`), false));
    const nodes = strings(s.witness_nodes, at_(sat, '.witness_nodes'), 'a name');
    int(s, 'max_cost_wu', sat);
    return { kind: 'simplicity', name, body: { program, cmr: s.cmr, max_cost_wu: s.max_cost_wu, witness: wits, witness_nodes: nodes } };
  }
  if (kinds[0] === 'tapscript') {
    fields(v, at, ['leaf', 'tapscript', 'witness']);
    const items = items3(v.tapscript, at_(at, '.tapscript'));
    const wlist = list(v, 'witness', at);
    if (wlist.length > MAX_WITNESSES) throw new Error(`leaf ${name} declares ${wlist.length} witnesses, more than ${MAX_WITNESSES}`);
    const wat = at_(at, '.witness');
    const wits = wlist.map((w, i) => witness3(w, at_(wat, `[${i}]`), true));
    return { kind: 'tapscript', name, body: { items, witness: wits } };
  }
  fields(v, at, ['leaf', 'data']);
  return { kind: 'data', name, body: strings(v.data, at_(at, '.data'), 'a name') };
}

function path3(p, at) {
  fields(p, at, ['name', 'who', 'effect'], ['leaf', 'select', 'signer', 'continues']);
  if (own(p, 'select')) {
    const sat = at_(at, '.select');
    const s = fields(p.select, sat, ['witness', 'branch']);
    strings(s.branch, at_(sat, '.branch'), 'a constructor');
    str(s, 'witness', sat);
  }
  if (own(p, 'continues')) {
    const cat = at_(at, '.continues');
    const c = fields(p.continues, cat, ['slots']);
    if (!isObject(c.slots)) throw new Error(`${cat}.slots is not an object`);
    for (const [k, x] of Object.entries(c.slots)) {
      charge();
      if (typeof x !== 'string') throw new Error(`${cat}.slots.${k} is not a string`);
      charge(k.length + x.length);
    }
  }
  for (const k of ['name', 'who', 'effect']) str(p, k, at);
  for (const k of ['leaf', 'signer']) if (own(p, k)) str(p, k, at);
  return p;
}

// A descriptor given as a value rather than as text is held to what a file
// within the limits can hold: at most MAX_JSON_DEPTH levels of arrays and
// objects, and at most MAX_FILE_BYTES_V3 values and bytes of strings and keys.
// Walked without recursion, and stopped as soon as it is over. Returns the
// values and the bytes, which bound every later pass.
function valueBounds(v) {
  const stack = [[v, 1]];
  let values = 0;
  let size = 0;
  while (stack.length) {
    charge();
    const [x, depth] = stack.pop();
    values++;
    if ((Array.isArray(x) || isObject(x)) && depth > MAX_JSON_DEPTH) {
      throw new Error(`the JSON nests deeper than ${MAX_JSON_DEPTH} levels`);
    }
    if (typeof x === 'string') size += Buffer.byteLength(x, 'utf8');
    else if (Array.isArray(x)) for (const y of x) stack.push([y, depth + 1]);
    else if (isObject(x)) {
      for (const [k, y] of Object.entries(x)) {
        size += Buffer.byteLength(k, 'utf8');
        stack.push([y, depth + 1]);
      }
    }
    if (values > MAX_FILE_BYTES_V3 || size > MAX_FILE_BYTES_V3) {
      throw new Error(`the descriptor holds more than a file of ${MAX_FILE_BYTES_V3} bytes can, over the limit of ${MAX_FILE_BYTES_V3}`);
    }
  }
  return [values, size];
}

function read3(d) {
  const [values, size] = valueBounds(d);
  checkNumbers(d, 'descriptor');
  fields(d, 'descriptor', ['descriptor', 'template', 'template_hash', 'chains'], ['measured']);
  checkAscii(d.template, 'template');
  if (typeof d.template_hash !== 'string') throw new Error('descriptor.template_hash is not a string');
  const [cv, cs] = valueBounds(d.chains);
  charge(cv + cs);
  checkShape(d.chains, descriptorShape(TEMPLATE_V2).chains, 'chains');
  for (const c of d.chains) {
    charge();
    if (c.genesis !== null) unhex(c.genesis, 32);
  }
  const t = fields(d.template, 'template',
    ['name', 'version', 'summary', 'internal_key', 'params', 'slots', 'budget', 'tree', 'paths'], ['key_path']);
  const b = fields(t.budget, 'template.budget', ['per_witness_byte', 'offset', 'max']);
  for (const k of ['per_witness_byte', 'offset', 'max']) int(b, k, 'template.budget');
  for (const group of ['params', 'slots']) {
    const gat = at_('template', `.${group}`);
    list(t, group, 'template').forEach((p, i) => checkShape(p, PARAM, at_(gat, `[${i}]`)));
  }
  const pat = at_('template', '.paths');
  const paths = list(t, 'paths', 'template').map((p, i) => path3(p, at_(pat, `[${i}]`)));
  str(t, 'name', 'template');
  int(t, 'version', 'template');
  for (const k of ['summary', 'internal_key']) str(t, k, 'template');
  if (own(t, 'key_path')) str(t, 'key_path', 'template');
  const tree = readNode3(t.tree, 0, at_('template', '.tree'));
  // The template's canonical text, hashed: charged by the values and bytes it
  // holds before it is written out.
  charge(values + size);
  if (templateHash(t) !== d.template_hash) throw new Error('template_hash does not match the template');
  return { t, tree, paths };
}

function model3(t, tree) {
  const v2 = (n) => {
    charge();
    if (n.kind === 'branch') return { kind: 'branch', a: v2(n.a), b: v2(n.b) };
    if (n.kind === 'simplicity') {
      return { kind: 'simplicity', name: n.name, body: { cmr: n.body.cmr, witness: [], source: 'program.simf', source_sha256: '00'.repeat(32) } };
    }
    if (n.kind === 'tapscript') return { kind: 'tapscript', name: n.name, body: n.body.items };
    return n;
  };
  charge(t.params.length + t.slots.length + t.paths.length);
  return {
    internal_key: t.internal_key, key_path: own(t, 'key_path') ? t.key_path : null, params: t.params,
    slots: t.slots, budget: t.budget, tree: v2(tree),
    paths: t.paths.map((p) => Object.fromEntries(['name', 'who', 'effect', 'leaf'].filter((k) => own(p, k)).map((k) => [k, p[k]]))),
  };
}

const nameOk = (s) => typeof s === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(s);
const checkName = (s, what) => {
  charge(typeof s === 'string' ? Math.min(s.length, 65) : 1);
  if (!nameOk(s)) throw new Error(`${what} name ${JSON.stringify(s)} is not 1 to 64 of A-Z a-z 0-9 _ -`);
};

function selectStep(t, c) {
  if (t.k === 'either' && (c === 'left' || c === 'right')) return c === 'left' ? t.a : t.b;
  if ((t.k === 'option' && c === 'none') || (t.k === 'bool' && (c === 'false' || c === 'true'))) return { k: 'tuple', items: [] };
  if (t.k === 'option' && c === 'some') return t.a;
  return null;
}

const CONSTRUCTORS = { either: ['left', 'right'], option: ['none', 'some'], bool: ['false', 'true'] };

function partitions(t, prefixes) {
  charge(Math.max(prefixes.length, 1));
  return S.deeper('written', () => partitions_(t, prefixes));
}

function partitions_(t, prefixes) {
  if (prefixes.some((p) => p.length === 0)) return prefixes.length === 1;
  const cs = CONSTRUCTORS[t.k];
  if (!cs) return false;
  for (const c of cs) {
    const tails = prefixes.filter((p) => p[0] === c).map((p) => p.slice(1));
    const next = selectStep(t, c);
    if (!next || tails.length === 0 || !partitions(next, tails)) return false;
  }
  return true;
}

const fromInstance = (src) => src.startsWith('param:') || src.startsWith('slot:');

// Every rule of version 3, the programs included, in one reading.
export function checkV3(d) {
  return S.reading(() => checkV3_(d));
}

function checkV3_(d) {
  const { t, tree, paths } = read3(d);
  checkModel(model3(t, tree));
  const b = t.budget;
  if (Object.keys(b).length !== 3 || b.per_witness_byte !== 4 || b.offset !== 50 || b.max !== 4000050) {
    throw new Error(`budget ${JSON.stringify(b)} is not the rule a Sequentia node applies`);
  }
  const leaves = leavesOf(tree).map(([n]) => n);
  // The programs together, before any is decoded.
  const together = leaves.filter((n) => n.kind === 'simplicity').reduce((s, n) => s + n.body.program.length, 0);
  if (together > MAX_PROGRAMS_BYTES) {
    throw new Error(`the programs are ${together} bytes together, more than the limit of ${MAX_PROGRAMS_BYTES}`);
  }
  const named = [...t.params.map((p) => [p.name, 'parameter']), ...t.slots.map((p) => [p.name, 'slot']),
    ...paths.map((p) => [p.name, 'path']), ...leaves.map((n) => [n.name, 'leaf'])];
  const names = new Set();
  for (const [n, what] of named) {
    checkName(n, what);
    if (names.has(n)) throw new Error(`${n} names two of the template's parameters, slots, paths and leaves`);
    names.add(n);
  }
  const params = new Map(t.params.map((p) => [p.name, p]));
  const slots = new Map(t.slots.map((p) => [p.name, p]));
  const seen = new Map();
  for (const n of leaves) {
    if (n.kind === 'data') continue;
    const tap = n.kind === 'tapscript';
    const wits = n.body.witness;
    if (wits.length > MAX_WITNESSES) throw new Error(`leaf ${n.name} declares ${wits.length} witnesses, more than ${MAX_WITNESSES}`);
    const byName = new Map(wits.map((w) => [w.name, w]));
    const here = new Set();
    for (const w of wits) {
      charge();
      checkName(w.name, 'witness');
      if (here.has(w.name)) throw new Error(`leaf ${n.name}: witness ${w.name} is named twice`);
      here.add(w.name);
      if (own(w, 'role') && !ROLES.includes(w.role)) throw new Error(`leaf ${n.name}: witness ${w.name}: role ${w.role} is not allowed`);
      checkSource3(params, slots, n.name, w, byName, tap);
      if (!fromInstance(w.source) && names.has(w.name)) throw new Error(`leaf ${n.name}: witness ${w.name} is a name of the template`);
      const key = `${own(w, 'type') ? w.type : '\u0000'}|${w.source}`;
      if (seen.has(w.name) && seen.get(w.name) !== key) throw new Error(`witness ${w.name} differs between leaves in type or source`);
      seen.set(w.name, key);
    }
    if (tap) {
      const items = n.body.items;
      const pushed = new Set();
      for (let i = 0; i + 1 < items.length; i++) {
        charge();
        if (items[i].k === 'push' && items[i + 1].k === 'bytes' && [0xac, 0xad, 0xba].includes(items[i + 1].v[0])) pushed.add(items[i].v);
      }
      for (const w of wits) {
        charge();
        if (!w.source.startsWith('signature:bip341_default:')) continue;
        const k = w.source.slice('signature:bip341_default:'.length);
        if (!pushed.has(k)) throw new Error(`leaf ${n.name}: witness ${w.name}: ${k} is not pushed right before a signature opcode`);
      }
    }
  }
  for (const n of leaves) {
    if (n.kind !== 'simplicity') continue;
    try {
      checkProgram(n.body);
    } catch (e) {
      throw new Error(`leaf ${n.name}: ${e.message}`);
    }
  }
  const byLeaf = new Map();
  for (const p of paths) {
    charge();
    if (own(p, 'leaf')) {
      if (!byLeaf.has(p.leaf)) byLeaf.set(p.leaf, []);
      byLeaf.get(p.leaf).push(p);
    } else if (['select', 'signer', 'continues'].some((k) => own(p, k))) {
      throw new Error(`path ${p.name}: the key path has no select, signer or continues`);
    }
  }
  const leafOf = new Map(leaves.map((n) => [n.name, n]));
  for (const [lname, ps] of byLeaf) {
    const n = leafOf.get(lname);
    const byName = new Map(n.body.witness.map((w) => [w.name, w]));
    checkSelects(lname, ps, byName);
    for (const p of ps) {
      charge();
      if (own(p, 'signer')) checkSigner(p, n.kind, byName);
      if (own(p, 'continues')) checkContinues(t, p, byName);
    }
  }
}

function checkSource3(params, slots, lname, w, wits, tap) {
  const bad = (why) => new Error(`leaf ${lname}: witness ${w.name}: ${why}`);
  const src = w.source;
  if (tap) {
    if (src.startsWith('signature:bip341_default:')) {
      if (own(w, 'type')) throw bad('a signature item has no type');
      const k = src.slice('signature:bip341_default:'.length);
      if (!params.has(k) || params.get(k).type !== 'Pubkey') throw bad(`${k} is no Pubkey parameter`);
      return;
    }
    if (src === 'spender') {
      const ty = own(w, 'type') ? w.type : '';
      const m = /^bytes<([1-9][0-9]{0,3})>$/.exec(ty);
      if (!m) throw bad(`type ${JSON.stringify(ty)} is not bytes<n>`);
      if (Number(m[1]) > MAX_TAPSCRIPT_ITEM) throw bad(`bytes<${m[1]}> is over the limit of 80 bytes`);
      return;
    }
    throw bad(`source ${src} is not one the specification lists`);
  }
  let ty;
  try { ty = parseType(w.type); } catch (e) { throw new Error(`leaf ${lname}: witness ${w.name}: ${e.message}`); }
  if (w.role === 'pubkey' && ty.k !== 'Pubkey') throw bad('a pubkey is of type Pubkey');
  if (w.role === 'sequence' && !(ty.k === 'word' && ty.n === 32)) throw bad('a sequence is of type u32');
  for (const [prefix, group, kind] of [['param:', params, 'parameter'], ['slot:', slots, 'slot']]) {
    if (!src.startsWith(prefix)) continue;
    const n = src.slice(prefix.length);
    if (!group.has(n)) throw bad(`${n} is no ${kind}`);
    if (w.name !== n) throw bad(`it takes ${prefix}${n} and so is named ${n}`);
    if (group.get(n).type !== w.type) throw bad(`type ${w.type} is not the ${kind}'s ${group.get(n).type}`);
    return;
  }
  if (src === 'spender') return;
  if (src.startsWith('signature:sig_all_hash:')) {
    if (ty.k !== 'Signature') throw bad('a signature is of type Signature, by a Pubkey parameter');
    const rest = src.slice('signature:sig_all_hash:'.length);
    if (rest.startsWith('spender:')) {
      const k = rest.slice('spender:'.length);
      const x = wits.get(k);
      if (!x || x.source !== 'spender' || x.type !== 'Pubkey') throw bad(`${k} is no spender witness of type Pubkey`);
      return;
    }
    if (!params.has(rest)) throw bad(`${rest} is no parameter`);
    if (params.get(rest).type !== 'Pubkey') throw bad('a signature is of type Signature, by a Pubkey parameter');
    return;
  }
  throw bad(`source ${src} is not one the specification lists`);
}

function checkProgram(leaf) {
  let nodes;
  try {
    nodes = S.decode(leaf.program);
  } catch (e) {
    if (e instanceof S.DecodeError) {
      if (isBudgetRefusal(e) || /over the limit|more than the limit/.test(e.message)) throw new Error(e.message);
      throw new Error(`the program does not decode: ${e.message}`);
    }
    throw e;
  }
  const cmr = S.root(nodes);
  if (cmr !== leaf.cmr) throw new Error(`cmr is ${leaf.cmr}, the program's commitment root is ${cmr}`);
  const wnodes = S.witnessNodes(nodes);
  if (wnodes.length !== leaf.witness_nodes.length) {
    throw new Error(`witness_nodes lists ${leaf.witness_nodes.length} names, the program has ${wnodes.length} witness nodes`);
  }
  const declared = new Map(leaf.witness.map((w) => [w.name, w]));
  const written = new Map();
  let total = 0;
  leaf.witness_nodes.forEach((n, i) => {
    charge();
    if (!declared.has(n)) throw new Error(`witness_nodes[${i}] names ${n}, which is no declared witness`);
    if (!written.has(n)) {
      const t = parseType(declared.get(n).type);
      written.set(n, [t, leafCount(t)]);
    }
    total += written.get(n)[1];
    if (total > MAX_TYPE_LEAVES) {
      throw new Error(`the leaf's witness nodes have more than ${MAX_TYPE_LEAVES} leaves in all, over the limit of ${MAX_TYPE_LEAVES}`);
    }
  });
  const structures = new Map();
  leaf.witness_nodes.forEach((n, i) => {
    charge();
    if (!structures.has(n)) structures.set(n, structure(written.get(n)[0]));
    if (structures.get(n) !== wnodes[i].target) {
      throw new Error(`witness node ${i} (${n}) is of type ${S.structureBrief(wnodes[i].target)}, not the structure of ${declared.get(n).type}`);
    }
  });
  const named = new Set(leaf.witness_nodes);
  for (const w of leaf.witness) {
    charge();
    if (!fromInstance(w.source) && !named.has(w.name)) {
      throw new Error(`witness ${w.name} is declared and names no witness node`);
    }
  }
  let cost;
  try {
    cost = S.costMilli(S.costProgram(nodes));
  } catch (e) {
    if (e instanceof S.DecodeError) throw new Error(e.message);
    throw e;
  }
  const wu = Math.ceil(cost / 1000);
  if (wu !== leaf.max_cost_wu) throw new Error(`max_cost_wu is ${leaf.max_cost_wu}, the program's cost bound is ${wu}`);
}

function checkSelects(lname, ps, wits) {
  if (ps.length === 1) {
    if (own(ps[0], 'select')) throw new Error(`path ${ps[0].name}: select is refused on a path whose leaf has one path`);
    return;
  }
  // The selecting witness's type is read once, whatever the number of paths.
  let witness = null;
  let wtype = null;
  for (const p of ps) {
    charge();
    if (!own(p, 'select')) throw new Error(`path ${p.name}: select is required, since leaf ${lname} has more than one path`);
    const s = p.select;
    const w = wits.get(s.witness);
    if (!w || w.source !== 'spender' || !own(w, 'type')) {
      throw new Error(`path ${p.name}: select names ${s.witness}, which is no spender witness of leaf ${lname}`);
    }
    if (witness === null) { witness = s.witness; wtype = parseType(w.type); }
    else if (witness !== s.witness) throw new Error(`leaf ${lname}: its paths select by more than one witness (${witness}, ${s.witness})`);
    let cur = wtype;
    for (const c of s.branch) {
      charge();
      const next = selectStep(cur, c);
      if (!next) throw new Error(`path ${p.name}: select step ${c} does not apply to type ${typeText(cur)}`);
      cur = next;
    }
  }
  if (!partitions(wtype, ps.map((p) => p.select.branch))) {
    throw new Error(`leaf ${lname}: the paths' selects do not partition the type of ${witness}: some value matches none or two`);
  }
}

function checkSigner(p, kind, wits) {
  const s = p.signer;
  const w = wits.get(s);
  if (!w) throw new Error(`path ${p.name}: signer ${s} names no witness of its leaf`);
  if (kind === 'simplicity') {
    if (!w.source.startsWith('signature:sig_all_hash:')) throw new Error(`path ${p.name}: signer ${s} is not a signature witness (signature:sig_all_hash:...)`);
    const rest = w.source.slice('signature:sig_all_hash:'.length);
    if (rest.startsWith('spender:')) {
      const key = rest.slice('spender:'.length);
      const k = wits.get(key);
      if (!k || k.source !== 'spender' || k.type !== 'Pubkey') throw new Error(`path ${p.name}: signer ${s}: ${key} is no spender witness of type Pubkey`);
    }
  } else if (!w.source.startsWith('signature:bip341_default:')) {
    throw new Error(`path ${p.name}: signer ${s} is not a signature item (signature:bip341_default:...)`);
  }
}

function checkContinues(t, p, wits) {
  const c = p.continues.slots;
  charge(t.slots.length + Object.keys(c).length);
  const want = t.slots.map((s) => s.name).sort();
  const got = Object.keys(c).sort();
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    throw new Error(`path ${p.name}: continues lists ${JSON.stringify(got)}; it lists every slot of the template, ${JSON.stringify(want)}`);
  }
  const slotTypes = new Map(t.slots.map((s) => [s.name, s.type]));
  // A type the grammar refuses is not the slot's; a refusal by the allowance or
  // the gauge is the reading's, and stops it.
  const parsed = (text) => {
    try { return parseType(text); } catch (e) { if (isBudgetRefusal(e)) throw e; return null; }
  };
  for (const slot of got) {
    charge();
    const how = c[slot];
    if (how === 'same') continue;
    if (!how.startsWith('witness:')) throw new Error(`path ${p.name}: continues ${slot}: ${how} is not same or witness:W`);
    const w = how.slice('witness:'.length);
    const decl = wits.get(w);
    if (!decl) throw new Error(`path ${p.name}: continues ${slot}: ${w} is no witness of its leaf`);
    const sty = slotTypes.get(slot);
    const wty = decl.type ?? '';
    let ok = wty === sty;
    if (!ok && own(decl, 'type')) {
      const a = parsed(wty);
      const b = parsed(sty);
      ok = a !== null && b !== null && typeText(a) === typeText(b);
    }
    if (!ok) throw new Error(`path ${p.name}: continues ${slot}: witness ${w} is of type ${decl.type}, not the slot's ${sty}`);
  }
}

// The form a leaf is read in, or null when it is unreadable. values,
// when given, are the instance's parameter values.
export function readableForm(d, leaf, values = null) {
  return S.reading(() => {
    const t = d.template;
    const tree = readNode3(t.tree, 0, 'template.tree');
    const params = new Map(t.params.map((p) => [p.name, p]));
    const isKey = (k) => params.has(k) && params.get(k).type === 'Pubkey' && params.get(k).role === 'pubkey';
    const found = leavesOf(tree).map(([n]) => n).find((n) => n.name === leaf);
    if (!found) return null;
    const isBytes = (it, b) => it.k === 'bytes' && same(it.v, b);
    if (found.kind === 'tapscript') {
      const items = found.body.items;
      if (items.length === 2 && items[0].k === 'push' && isKey(items[0].v) && isBytes(items[1], [0xac])) return FORMS[0];
      if (items.length === 4 && items[0].k === 'num' && items[2].k === 'push' && isKey(items[2].v) && isBytes(items[3], [0xac])
          && items[1].k === 'bytes') {
        const p = params.get(items[0].v);
        if (!p || p.type !== 'u32') return null;
        if (isBytes(items[1], [0xb1, 0x75]) && (p.role === 'height' || p.role === 'time')) {
          if (values && own(values, p.name)) {
            const x = parseInt(values[p.name], 16);
            const ok = x !== 0 && (p.role === 'height' ? x < 500000000 : x >= 500000000);
            if (!ok) return null;
          }
          return FORMS[2];
        }
        if (isBytes(items[1], [0xb2, 0x75]) && p.role === 'sequence') return FORMS[3];
      }
      return null;
    }
    if (found.kind === 'simplicity') {
      if (found.body.cmr !== ONE_KEY_ROOT) return null;
      const sibling = (n) => {
        if (n.kind !== 'branch') return null;
        if (n.a.kind !== 'branch' && n.a.name === leaf) return n.b;
        if (n.b.kind !== 'branch' && n.b.name === leaf) return n.a;
        return sibling(n.a) || sibling(n.b);
      };
      const s = sibling(tree);
      if (s && s.kind === 'data' && s.body.length === 1 && isKey(s.body[0])) return FORMS[1];
    }
    return null;
  });
}

const same = (a, b) => a.length === b.length && Array.from(a).every((x, i) => x === b[i]);
const compactLen = (n) => (n < 0xfd ? 1 : n <= 0xffff ? 3 : n <= 0xffffffff ? 5 : 9);

export function stackSize(items) {
  return compactLen(items.length) + items.reduce((n, i) => n + compactLen(i.length) + i.length, 0);
}

const earned = (size) => Math.min(4 * size + 50, 4000050);
export const stackBudget = (items) => earned(stackSize(items));

// The length of the annex a stack of items of these sizes needs, worked out
// from the sizes alone: null when it needs none.
function annexLen(sizes, costWu) {
  charge(sizes.length);
  const base = compactLen(sizes.length) + sizes.reduce((n, s) => n + compactLen(s) + s, 0);
  if (earned(base) >= costWu) return null;
  const growth = compactLen(sizes.length + 1) - compactLen(sizes.length);
  const covers = (n) => earned(base + growth + compactLen(n) + n) >= costWu;
  if (!covers(MAX_ANNEX)) throw new Error(`a cost of ${costWu} weight units needs an annex longer than ${MAX_ANNEX} bytes`);
  const need = Math.ceil(Math.max(costWu - 50, 0) / 4);
  let n = Math.min(Math.max(need - base - growth - 9, 1), MAX_ANNEX);
  while (n > 1 && covers(n - 1)) { charge(); n--; }
  while (!covers(n) && n < MAX_ANNEX) { charge(); n++; }
  charge(n);
  return n;
}

// null when the stack covers the cost, else the smallest annex (0x50, then
// zeros) that does, its length worked out from the sizes alone.
export function annexFor(items, costWu) {
  const n = annexLen(items.map((i) => i.length), costWu);
  if (n === null) return null;
  const annex = new Uint8Array(n);
  annex[0] = 0x50;
  return annex;
}

// The sizes of a Simplicity spend's stack items, checked before anything loops
// over them: exactly four (witness data, pruned program, root, control block),
// or five when the fifth is an annex (0x50 first).
function checkStack(stack) {
  if (!(stack.length === 4 || (stack.length === 5 && stack[4][0] === 0x50))) {
    throw new Error("the spend's stack is not a Simplicity spend's");
  }
  if (stack.length === 5 && stack[4].length > MAX_ANNEX) {
    throw new Error(`the spend's annex is ${stack[4].length} bytes, more than the limit of ${MAX_ANNEX}`);
  }
  const [witness, program, root, control] = stack;
  if (witness.length > MAX_WITNESS_DATA) {
    throw new Error(`the spend's witness data is ${witness.length} bytes, more than the limit of ${MAX_WITNESS_DATA}`);
  }
  if (program.length > MAX_PROGRAM_BYTES) {
    throw new Error(`the program is ${program.length} bytes, more than the limit of ${MAX_PROGRAM_BYTES}`);
  }
  if (root.length !== 32) throw new Error(`the spend's root is ${root.length} bytes, not 32`);
  if (control.length > MAX_CONTROL_BLOCK || control.length < 33 || (control.length - 33) % 32 !== 0) {
    throw new Error(`the spend's control block is ${control.length} bytes, not 33 and 32 per level up to ${MAX_CONTROL_BLOCK}`);
  }
  return [witness, program, root, control];
}

// Decodes, a refusal said with prefix; a refusal by the allowance or the gauge
// said as it is.
function decodeOr(prefix, program, witness = null, spend = false) {
  try {
    return S.decode(program, witness, spend);
  } catch (e) {
    if (e instanceof S.DecodeError) {
      if (isBudgetRefusal(e)) throw new Error(e.message);
      throw new Error(`${prefix}${e.message}`);
    }
    throw e;
  }
}

// A spend's pruned program's cost bound, from its types alone; its witness
// data is then read, and must be the program's.
export function prunedCost(witness, program) {
  return S.reading(() => {
    if (witness.length > MAX_WITNESS_DATA) {
      throw new Error(`the spend's witness data is ${witness.length} bytes, more than the limit of ${MAX_WITNESS_DATA}`);
    }
    const nodes = decodeOr('the pruned program does not decode: ', program, null, true);
    const cost = S.costMilli(nodes);
    try {
      S.readWitness(nodes, witness);
    } catch (e) {
      if (e instanceof S.DecodeError && !isBudgetRefusal(e)) throw new Error(`the pruned program does not decode: ${e.message}`);
      throw new Error(e.message);
    }
    return cost;
  });
}

// Reads a spend of an instance. stack: witness values, pruned program,
// root, control block (bytes), then an annex if any. Returns [leaf name,
// values of the witnesses the spend reached].
export function walkStack(d, params, slots, stack) {
  return S.reading(() => walkStack_(d, params, slots, stack));
}

function walkStack_(d, params, slots, stack) {
  const [witness, program, root, control] = checkStack(stack);
  const t = d.template;
  const tree = readNode3(t.tree, 0, 'template.tree');
  const x = deriveTree(model3(t, tree), params, slots);
  // The root and the control block, hexed once each and compared per leaf.
  charge(root.length + control.length);
  const rootHex = hex(root);
  const controlHex = hex(control);
  for (const [n] of leavesOf(tree)) {
    charge();
    if (n.kind !== 'simplicity') continue;
    charge(controlHex.length + rootHex.length);
    if (x.leaves[n.name].control_block === controlHex && rootHex === n.body.cmr) {
      return [n.name, walk3(n.body, witness, program, stack.slice(0, 4))];
    }
  }
  throw new Error("the spend's leaf is not a Simplicity leaf of the instance");
}

// Walks a leaf's program and a spend's pruned program (no stack).
export function walk(leaf, witness, program) {
  return S.reading(() => {
    if (witness.length > MAX_WITNESS_DATA) {
      throw new Error(`the spend's witness data is ${witness.length} bytes, more than the limit of ${MAX_WITNESS_DATA}`);
    }
    return walk3(leaf, witness, program, null);
  });
}

// Cheap checks first: the pruned program is decoded without its witness data,
// its root compared with the leaf's, its positions walked against the
// template's, each reached witness node's type checked against the written
// one, and (given the stack) its cost checked against what the largest annex
// buys, all before a single value is read.
function walk3(leaf, witness, program, stack) {
  const template = decodeOr("the template's program does not decode: ", leaf.program);
  const pruned = decodeOr('the pruned program does not decode: ', program, null, true);
  charge(64);
  if (S.root(pruned) !== leaf.cmr) throw new Error(`the pruned program's root is ${S.root(pruned)}, not the leaf's cmr ${leaf.cmr}`);
  let reached;
  try {
    reached = S.walk(template, pruned);
  } catch (e) {
    throw new Error(e.message);
  }
  const declared = new Map(leaf.witness.map((w) => [w.name, w]));
  const written = new Map();
  const keys = [...reached.keys()].sort((a, b) => a - b);
  for (const k of keys) {
    charge();
    const name = leaf.witness_nodes[k];
    if (!written.has(name)) written.set(name, [parseType(declared.get(name).type), new Map()]);
  }
  for (const k of keys) {
    const name = leaf.witness_nodes[k];
    const [ty, memo] = written.get(name);
    for (const node of reached.get(k)) {
      charge();
      if (!narrows(node.target, structure(ty, memo))) {
        throw new Error(`witness ${name} is of type ${S.structureBrief(node.target)} in the spend, which does not narrow the structure of ${declared.get(name).type}`);
      }
    }
  }
  let readBits = 0;
  for (const k of keys) {
    for (const node of reached.get(k)) {
      charge();
      readBits += S.bitWidth(node.target);
    }
  }
  if (readBits > MAX_WALK_BITS) {
    throw new Error(`the walk reads ${readBits} bits, each node once for every name that reads it, more than the limit of ${MAX_WALK_BITS}`);
  }
  if (stack !== null) {
    const cost = Math.ceil(S.costMilli(pruned) / 1000);
    try {
      annexLen(stack.map((i) => i.length), cost);
    } catch {
      throw new Error(`the spend's pruned cost, ${cost} weight units, is more than its stack and an annex of ${MAX_ANNEX} bytes buy, over the limit`);
    }
  }
  try {
    S.readWitness(pruned, witness);
  } catch (e) {
    if (e instanceof S.DecodeError && !isBudgetRefusal(e)) throw new Error(`the pruned program does not decode: ${e.message}`);
    throw new Error(e.message);
  }
  const out = {};
  for (const k of keys) {
    const name = leaf.witness_nodes[k];
    const [ty, memo] = written.get(name);
    for (const node of reached.get(k)) {
      charge();
      const [v, at] = readUnder(ty, node.target, node.value, 0, memo);
      if (at !== node.value.length) throw new Error(`witness ${name}'s value is not of its type's width`);
      if (own(out, name)) {
        const joined = join(out[name], v);
        if (joined === CONFLICT) throw new Error(`witness ${name} carries two values in one spend`);
        out[name] = joined;
      } else out[name] = v;
    }
  }
  return Object.fromEntries(Object.keys(out).sort().map((k) => [k, out[k]]));
}

const CONFLICT = Symbol('conflict');
const UNIT_PART = 'the reading needs a value from a part that is unit in the spend';
const absent = () => ({ absent: null });
const isAbsent = (v) => isObject(v) && Object.keys(v).length === 1 && own(v, 'absent') && v.absent === null;
// A walk over a value of a written type's shape (at most 64 levels).
const holdsAbsent = (v) => level(() => isAbsent(v)
  || (Array.isArray(v) ? v.some(holdsAbsent) : isObject(v) && Object.values(v).some(holdsAbsent)));

// Two readings of one name joined: a part one does not carry is taken from the
// other; CONFLICT when they disagree on a part both carry. A walk over two
// values of one written type's shape.
function join(a, b) {
  return level(() => {
    if (isAbsent(a)) return b;
    if (isAbsent(b)) return a;
    if (Array.isArray(a) && Array.isArray(b) && a.length === b.length) {
      const parts = [];
      for (let i = 0; i < a.length; i++) {
        const p = join(a[i], b[i]);
        if (p === CONFLICT) return CONFLICT;
        parts.push(p);
      }
      return parts;
    }
    if (isObject(a) && isObject(b) && Object.keys(a).length === 1 && Object.keys(a)[0] === Object.keys(b)[0]) {
      const k = Object.keys(a)[0];
      const p = join(a[k], b[k]);
      return p === CONFLICT ? CONFLICT : { [k]: p };
    }
    return JSON.stringify(a) === JSON.stringify(b) ? a : CONFLICT;
  });
}

// Whether a spend's type s narrows a declared structure t: equal; unit in the
// spend; unit in the declaration, whatever the spend's; or both sums, or both
// products, part by part.
export function narrows(s, t) {
  // Each pair of parts is looked at once: the types are shared, and walking
  // them as trees could take time exponential in their size.
  const seen = new Map();
  const stack = [[s, t]];
  while (stack.length) {
    charge();
    const [a, b] = stack.pop();
    if (a === b || a.k === '1' || b.k === '1') continue;
    if (!seen.has(a)) seen.set(a, new Set());
    if (seen.get(a).has(b)) continue;
    seen.get(a).add(b);
    if (a.k !== b.k) return false;
    stack.push([a.b, b.b], [a.a, b.a]);
  }
  return true;
}

// Skips a value of the spend's type s, as the decoder reads one: a part of no
// width is never visited, and a product with a side of no width is passed as
// its other side, so every node visited reads a bit or splits into two parts
// that both hold bits.
function skip(s, bits, at) {
  const stack = [s];
  while (stack.length) {
    charge();
    const x = stack.pop().skip;
    if (x === null) continue;
    if (x.k === '+') {
      if (at >= bits.length) throw new Error('the bits run out');
      const b = bits[at++];
      stack.push(b ? x.b : x.a);
    } else stack.push(x.b, x.a);
  }
  return at;
}

// Reads a value of declared type t from bits of the spend's type s, which
// narrows t: [value, next position]. A part unit in the declaration is skipped
// and reads as null; a part unit in the spend only reads as {absent: null}; a
// word that is not whole in the spend reads as {absent: null}.
const UNIT_TY = { k: 'tuple', items: [] };

// Each written node's structure is computed once per reading (memo).
export function readUnder(t, s, bits, at, memo = new Map()) {
  return S.reading(() => {
    // The structure first, so the walks below find it and do not count a
    // level twice.
    structure(t, memo);
    return readUnderLevel(t, s, bits, at, memo);
  });
}

function readUnderLevel(t, s, bits, at, memo) {
  return levelOf(t, () => readUnder_(t, s, bits, at, memo));
}

function readUnder_(t, s, bits, at, memo) {
  const ts = structure(t, memo);
  if (ts.k === '1') return [null, skip(s, bits, at)];
  if (s.k === '1') return [absent(), at];
  if (t.k === 'word' || t.k === 'Pubkey' || t.k === 'Signature') {
    if (s === ts) {
      const w = S.bitWidth(s);
      if (at + w > bits.length) throw new Error('the bits run out');
      return [bitsValue(t, bits.slice(at, at + w))[0], at + w];
    }
    return [absent(), skip(s, bits, at)];
  }
  if (t.k === 'bool' || t.k === 'either' || t.k === 'option') {
    if (s.k !== '+') throw new Error(`the spend's type does not have the shape of ${typeText(t)}`);
    if (at >= bits.length) throw new Error('the bits run out');
    const b = bits[at++];
    const unit = UNIT_TY;
    const [left, right] = t.k === 'bool' ? [unit, unit] : t.k === 'either' ? [t.a, t.b] : [unit, t.a];
    const [v, next] = readUnderLevel(b ? right : left, b ? s.b : s.a, bits, at, memo);
    if (t.k === 'bool') return [b === 1, next];
    if (t.k === 'option') return [b ? { some: v } : { none: null }, next];
    return [b ? { right: v } : { left: v }, next];
  }
  if (t.k === 'array') charge(t.n);
  const items = t.k === 'tuple' ? t.items : Array(t.n).fill(t.a);
  return readFold(items, s, bits, at, memo);
}

function readFold(items, s, bits, at, memo) {
  charge();
  if (items.length === 1) {
    const [v, next] = readUnderLevel(items[0], s, bits, at, memo);
    return [[v], next];
  }
  if (s.k === '1') {
    const out = [];
    for (const it of items) {
      const [v, next] = readUnderLevel(it, s, bits, at, memo);
      out.push(v);
      at = next;
    }
    return [out, at];
  }
  if (s.k !== '*') throw new Error("the spend's type does not have the shape of the declared tuple");
  const h = foldSplit(items.length);
  const [a, mid] = readFold(items.slice(0, h), s.a, bits, at, memo);
  const [b, end] = readFold(items.slice(h), s.b, bits, mid, memo);
  return [[...a, ...b], end];
}

function matches(v, branch) {
  for (const c of branch) {
    charge();
    if (isAbsent(v)) throw new Error(UNIT_PART);
    if ((c === 'false' || c === 'true') && v === (c === 'true')) v = null;
    else if (isObject(v) && Object.keys(v).length === 1 && own(v, c)) v = v[c];
    else return false;
  }
  return true;
}

// Follows a spend, in one reading: {output, slots} or {unknown: reason}. Any
// refusal on the way, the allowance's among them, is the next state's being
// unknown, and says why.
export function followStack(d, params, slots, stack, outputs) {
  return S.reading(() => {
    try {
      return followStack_(d, params, slots, stack, outputs);
    } catch (e) {
      return { unknown: e.message };
    }
  });
}

function followStack_(d, params, slots, stack, outputs) {
  let leaf;
  let reading;
  try {
    [leaf, reading] = walkStack_(d, params, slots, stack);
  } catch (e) {
    return { unknown: `the walk failed: ${e.message}` };
  }
  const ps = d.template.paths.filter((p) => p.leaf === leaf);
  let path = ps.length === 1 ? ps[0] : null;
  if (!path) {
    for (const p of ps) {
      charge();
      const w = p.select.witness;
      if (!own(reading, w)) return { unknown: `the selecting witness ${w} was not reached` };
      let hit;
      try {
        hit = matches(reading[w], p.select.branch);
      } catch (e) {
        if (isBudgetRefusal(e)) throw e;
        return { unknown: `the walk failed: ${e.message}` };
      }
      if (hit) { path = p; break; }
    }
  }
  if (!path) return { unknown: "no path's select matches the spend" };
  if (!own(path, 'continues')) return { unknown: `path ${path.name} declares no continues` };
  const next = {};
  for (const [slot, how] of Object.entries(path.continues.slots)) {
    charge();
    if (how === 'same') { next[slot] = slots[slot]; continue; }
    const w = how.slice('witness:'.length);
    if (!own(reading, w)) return { unknown: `witness ${w}, which continues names, was not reached by the spend` };
    if (holdsAbsent(reading[w])) return { unknown: `witness ${w}: ${UNIT_PART}` };
    if (typeof reading[w] !== 'string') return { unknown: `witness ${w}'s value is not a slot value` };
    next[slot] = reading[w];
  }
  let spk;
  try {
    const t = d.template;
    spk = deriveTree(model3(t, readNode3(t.tree, 0, 'template.tree')), params, next).script_pubkey;
  } catch (e) {
    return { unknown: `the next state does not derive: ${e.message}` };
  }
  const hits = [];
  outputs.forEach((o, i) => {
    charge(Math.max(Math.min(o.length, spk.length), 1));
    if (o === spk) hits.push(i);
  });
  if (hits.length === 1) return { output: hits[0], slots: next };
  return { unknown: hits.length ? 'more than one output carries the derived script' : 'no output carries the derived script' };
}


// ---- The pool split covenant (templates/pool_split, pool_split_tap3) -------

export const POOL_SPLIT_MAX_ROWS = 63;

// The TABLE parameter of templates/pool_split: SHA256 over the rows in order,
// each the SHA256 of its scriptPubKey then its numerator as 4 big-endian bytes.
// `rows` is [[scriptPubKey bytes, numerator]].
export function poolSplitTable(rows) {
  const parts = [];
  for (const [script, num] of rows) {
    if (!Number.isInteger(num) || num < 0 || num >= 2 ** 32) throw new Error('a numerator is a 32-bit number');
    const n = Buffer.alloc(4);
    n.writeUInt32BE(num);
    parts.push(createHash('sha256').update(Buffer.from(script)).digest(), n);
  }
  return createHash('sha256').update(Buffer.concat(parts)).digest();
}

// What a claim pays each row, row 0 first, as BigInts: of `collected`, at most
// capBp / 10,000 is withheld; each row from 1 gets floor(net * numerator /
// denom) of net = collected - withheld, and row 0 the rest. Throws for a claim
// the covenant refuses. Amounts are BigInts.
export function poolSplitPayouts(numerators, denom, capBp, collected, withheld) {
  const D = BigInt(denom);
  const cap = BigInt(capBp);
  const S = BigInt(collected);
  const W = BigInt(withheld);
  if (D <= 0n || D >= 1n << 32n || cap < 0n || cap >= 1n << 16n) throw new Error('denominator or cap out of range');
  if (S < 0n || S >= 1n << 64n || W < 0n || W >= 1n << 64n) throw new Error('amount out of range');
  if (W * 10000n > S * cap) throw new Error('withheld over the cap');
  if (W > S) throw new Error('withheld over what is collected');
  const net = S - W;
  const shares = numerators.slice(1).map((n) => (net * BigInt(n)) / D);
  const paid = shares.reduce((a, b) => a + b, 0n);
  if (paid > net) throw new Error('the rows are owed more than the claim holds');
  return [net - paid, ...shares];
}

// ---- The oracle bond (templates/oracle_bond) --------------------------------

export const ORACLE_PRICE_TAG = 'Sequentia/oracle/price';
export const ORACLE_BOND_TAG = 'Sequentia/oracle/bond';
export const ORACLE_BOND_NOTICE = 1;
export const ORACLE_BOND_WITHDRAW = 2;
export const ORACLE_BOND_BURN_SCRIPT = new Uint8Array([0x6a]);
export const ORACLE_BOND_REASONS = ['length', 'version', 'key', 'signature', 'pair', 'precision', 'time', 'price'];

const sameBytes = (a, b) => Buffer.from(a).equals(Buffer.from(b));

// BIP340: whether `sig` (64 bytes) is `key`'s (32-byte x-only) signature over
// the 32-byte `digest`.
export function bip340Verify(key, digest, sig) {
  if (key.length !== 32 || digest.length !== 32 || sig.length !== 64) return false;
  let pt;
  try {
    pt = liftX(big(key));
  } catch {
    return false;
  }
  const r = big(sig.slice(0, 32));
  const s = big(sig.slice(32));
  if (r >= P || s >= N) return false;
  const e = mod(big(tagged('BIP0340/challenge', concat(sig.slice(0, 32), key, digest))), N);
  const R = add(mul(s, G), mul(mod(N - e, N), pt));
  return R !== null && R[1] % 2n === 0n && R[0] === r;
}

// Whether two signed format-2 messages are a conflict the bond of the key
// `bonded` is slashed for: null when they are, else the first reason in
// ORACLE_BOND_REASONS that they are not. Beacons are not compared.
export function oracleBondConflict(bonded, m1, s1, m2, s2) {
  if (m1.length !== 142 || m2.length !== 142) return 'length';
  if (m1[0] !== 2 || m2[0] !== 2) return 'version';
  if (!sameBytes(m1.slice(1, 33), bonded) || !sameBytes(m2.slice(1, 33), bonded)) return 'key';
  if (!bip340Verify(bonded, tagged(ORACLE_PRICE_TAG, m1), s1)
    || !bip340Verify(bonded, tagged(ORACLE_PRICE_TAG, m2), s2)) return 'signature';
  if (!sameBytes(m1.slice(33, 97), m2.slice(33, 97))) return 'pair';
  if (m1[105] !== m2[105]) return 'precision';
  if (!sameBytes(m1.slice(106, 110), m2.slice(106, 110))) return 'time';
  if (sameBytes(m1.slice(97, 105), m2.slice(97, 105))) return 'price';
  return null;
}

// The least a slash burns from a bond coin of `c` atoms: half, rounded up.
export function oracleBondBurnMin(c) {
  const v = pignusAmount(c, 'amount');
  return v - v / 2n;
}

// The digest the oracle key signs to give notice on (kind 1) or to withdraw
// (kind 2, `dest` the SHA256 of the destination script) the coin txid:vout;
// genesis and txid in internal byte order, as 32 bytes or 64 hex characters.
export function oracleBondDigest(kind, genesis, txid, vout, dest = null) {
  const b32 = (x) => (typeof x === 'string' ? unhex(x, 32) : new Uint8Array(x));
  if ((kind !== ORACLE_BOND_NOTICE && kind !== ORACLE_BOND_WITHDRAW) || (dest === null) !== (kind === ORACLE_BOND_NOTICE)) {
    throw new Error('a notice names no destination and a withdrawal one');
  }
  const v = Buffer.alloc(4);
  v.writeUInt32BE(vout, 0);
  const parts = [new Uint8Array([kind]), b32(genesis), b32(txid), v];
  if (dest !== null) parts.push(b32(dest));
  const m = concat(...parts);
  if (m.length !== (dest === null ? 69 : 101)) throw new Error('genesis, txid and destination are 32 bytes each');
  return tagged(ORACLE_BOND_TAG, m);
}

// ---- The Pignus vault, version 2 (templates/pignus_vault) -------------------
// Amounts and prices are BigInts or decimal strings; precisions and ratios are
// numbers. Every comparison is the program's, made exactly.

export const PIGNUS_MAX_PRECISION = 18;
const M64 = (1n << 64n) - 1n;

function pignusUnit(precision) {
  if (!Number.isInteger(precision) || precision < 0 || precision > 255) throw new Error('precision out of range');
  if (precision > PIGNUS_MAX_PRECISION) throw new Error('precision above 18');
  return 10n ** BigInt(precision);
}

function pignusAmount(x, name, bits = 64n) {
  const v = BigInt(x);
  if (v < 0n || v >= 1n << bits) throw new Error(`${name} out of range`);
  return v;
}

// Whether a vault is healthy at `price` (price / 10^precision debt atoms per
// collateral atom): collateral * price * 10,000 >= LIQ_BP * debt * 10^precision.
export function pignusVaultHealthy(collateral, debt, price, precision, liqBp) {
  const u = pignusUnit(precision);
  return pignusAmount(collateral, 'collateral') * pignusAmount(price, 'price') * 10000n
    >= pignusAmount(liqBp, 'liq_bp', 32n) * pignusAmount(debt, 'debt') * u;
}

// The most collateral a liquidation that repays `repaid` may keep, saturated
// to 64 bits: the largest s with s * price * 10,000 <= repaid * BONUS_BP * 10^precision.
export function pignusVaultMaxSeizure(repaid, price, precision, bonusBp) {
  const u = pignusUnit(precision);
  const p = pignusAmount(price, 'price');
  if (p === 0n) throw new Error('price out of range');
  const s = (pignusAmount(repaid, 'repaid') * pignusAmount(bonusBp, 'bonus_bp', 32n) * u) / (p * 10000n);
  return s > M64 ? M64 : s;
}

// The most a liquidation before maturity may repay: the largest r <= debt such
// that repaying r - 1, at the most the liquidator may seize for it, leaves the
// vault below TARGET_BP. 0n when no r is allowed.
export function pignusVaultMaxRepay(collateral, debt, price, precision, targetBp, bonusBp) {
  const u = pignusUnit(precision);
  const d = pignusAmount(debt, 'debt');
  const t = pignusAmount(targetBp, 'target_bp', 32n);
  const b = pignusAmount(bonusBp, 'bonus_bp', 32n);
  const gap = t * d * u - pignusAmount(collateral, 'collateral') * pignusAmount(price, 'price') * 10000n;
  if (d === 0n || gap <= 0n) return 0n;
  if (t <= b) return d;
  const step = u * (t - b);
  const r = (gap + step - 1n) / step;
  return r < d ? r : d;
}

// A liquidation as templates/pignus_vault rules it, checked in the program's
// order. `paid` is what output 2k+1 pays the lender; `kept` is the successor's
// collateral when `paid` is below the debt, else what output 2k returns to the
// borrower. Throws naming the first check that refuses.
export function pignusVaultLiquidation({ collateral, debt, lastTime, time, price, precision, liqBp, targetBp,
  bonusBp, paid, kept, matured }) {
  const c = pignusAmount(collateral, 'collateral');
  const d = pignusAmount(debt, 'debt');
  const pr = pignusAmount(price, 'price');
  const p = pignusAmount(paid, 'paid');
  const k = pignusAmount(kept, 'kept');
  const liq = pignusAmount(liqBp, 'liq_bp', 32n);
  const t = pignusAmount(targetBp, 'target_bp', 32n);
  const b = pignusAmount(bonusBp, 'bonus_bp', 32n);
  if (pignusAmount(time, 'time', 32n) <= pignusAmount(lastTime, 'last_time', 32n)) {
    throw new Error("attestation not newer than the vault's last");
  }
  const u = pignusUnit(precision);
  if (p === 0n) throw new Error('nothing paid to the lender');
  const full = p >= d;
  const r = full ? d : p;
  const value = c * pr * 10000n;
  if (!matured) {
    if (value >= liq * d * u) throw new Error('the vault is healthy at this price');
    if (value + (r - 1n) * t * u >= t * d * u + (r - 1n) * b * u) throw new Error('repays beyond the target');
  }
  if (k > c) throw new Error('keeps more than the collateral');
  const seized = c - k;
  if (seized * pr * 10000n > r * b * u) throw new Error('seizes more than the price allows');
  if (!full && (d - r) * liq * u > k * pr * 10000n) throw new Error('leaves the vault unhealthy');
  return { repaid: r, seized, closes: full, debtAfter: full ? 0n : d - r, lastTimeAfter: Number(time) };
}

// ---------------------------------------------------------------------------
// The capped sale (templates/capped_sale): the allocation tree
// ---------------------------------------------------------------------------

export const CAPPED_SALE_DEPTH = 16;
const U64 = 1n << 64n;
const be8 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(v); return b; };

// A buyer's leaf: SHA256(0x00 || SHA256(key || cap || bought)), the cap and
// the amount bought as 8-byte big-endian atoms of the token.
export function cappedSaleLeaf(key, cap, bought) {
  const k = Buffer.from(key);
  const c = BigInt(cap);
  const b = BigInt(bought);
  if (k.length !== 32) throw new Error("a buyer's key is 32 bytes");
  for (const v of [c, b]) if (v < 0n || v >= U64) throw new Error('a cap or an amount bought is a 64-bit number');
  if (b > c) throw new Error('bought more than the cap');
  const data = createHash('sha256').update(Buffer.concat([k, be8(c), be8(b)])).digest();
  return createHash('sha256').update(Buffer.concat([Buffer.from([0]), data])).digest();
}

const saleNode = (l, r) => createHash('sha256').update(Buffer.concat([Buffer.from([1]), l, r])).digest();

function saleLevels(entries) {
  if (entries.length > 2 ** CAPPED_SALE_DEPTH) throw new Error('an allocation list holds at most 65536 buyers');
  const seen = new Set();
  for (const [k] of entries) {
    const h = Buffer.from(k).toString('hex');
    if (seen.has(h)) throw new Error('a key is on the allocation list twice');
    seen.add(h);
  }
  const empty = [cappedSaleLeaf(Buffer.alloc(32), 0n, 0n)];
  for (let l = 0; l < CAPPED_SALE_DEPTH; l++) empty.push(saleNode(empty[l], empty[l]));
  let level = new Map(entries.map(([k, c, b], i) => [i, cappedSaleLeaf(k, c, b)]));
  const levels = [level];
  for (let l = 0; l < CAPPED_SALE_DEPTH; l++) {
    const next = new Map();
    for (const i of level.keys()) {
      const p = i >> 1;
      if (!next.has(p)) next.set(p, saleNode(level.get(2 * p) ?? empty[l], level.get(2 * p + 1) ?? empty[l]));
    }
    level = next;
    levels.push(level);
  }
  return { levels, empty };
}

// The ALLOCATIONS slot: the root of the 16-level tree whose leaf i is entry i
// [key, cap, bought] of the list, every other leaf the zero key's with a zero cap.
export function cappedSaleRoot(entries) {
  const { levels, empty } = saleLevels(entries);
  return levels[CAPPED_SALE_DEPTH].get(0) ?? empty[CAPPED_SALE_DEPTH];
}

// The proof the purchase program folds for entry `index`: one
// [sibling, siblingIsLeft] pair per level, leaf first.
export function cappedSaleProof(entries, index) {
  const { levels, empty } = saleLevels(entries);
  if (!levels[0].has(index)) throw new Error('no buyer at that position');
  const out = [];
  let i = index;
  for (let l = 0; l < CAPPED_SALE_DEPTH; l++) {
    out.push([levels[l].get(i ^ 1) ?? empty[l], (i & 1) === 1]);
    i >>= 1;
  }
  return out;
}

// The least a purchase of `amount` pays the treasury, ceil(amount * num / den),
// as a BigInt.
export function cappedSalePayment(amount, num, den) {
  const a = BigInt(amount);
  const n = BigInt(num);
  const d = BigInt(den);
  for (const v of [a, n, d]) if (v < 0n || v >= U64) throw new Error('an amount or a price part is a 64-bit number');
  if (d === 0n) throw new Error("the price's denominator is zero");
  return (a * n + d - 1n) / d;
}
