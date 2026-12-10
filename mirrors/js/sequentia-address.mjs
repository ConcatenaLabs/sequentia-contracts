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

// Lowercase hex, of exactly `width` bytes when given. Buffer.from(s, 'hex')
// stops at the first character that is not hex and drops it silently, so it
// is not used to read input.
export function unhex(s, width) {
  if (typeof s !== 'string' || s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) {
    throw new Error(`not lowercase hex: ${JSON.stringify(s)}`);
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  if (width !== undefined && out.length !== width) {
    throw new Error(`${out.length} bytes where ${width} are needed`);
  }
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
  if (shape === 'any' || shape === 'tree') return;
  if (Array.isArray(shape)) {
    if (!Array.isArray(value)) throw new Error(`${at} is not an array`);
    value.forEach((item, i) => checkShape(item, shape[0], `${at}[${i}]`));
  } else if (typeof shape === 'object') {
    if (!isObject(value)) throw new Error(`${at} is not an object`);
    const fields = new Map(Object.keys(shape).map((k) => [k.replace(/\?$/, ''), k]));
    for (const k of Object.keys(value)) {
      if (!fields.has(k)) throw new Error(`${at}: unknown field ${k}`);
    }
    for (const [k, key] of fields) {
      if (own(value, k)) checkShape(value[k], shape[key], `${at}.${k}`);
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

function checkNumbers(value, at) {
  if (typeof value === 'number') {
    if (!isInt(value)) throw new Error(`${at}: ${value} is not an integer in [0, 2^53)`);
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => checkNumbers(v, `${at}[${i}]`));
  } else if (isObject(value)) {
    for (const [k, v] of Object.entries(value)) checkNumbers(v, `${at}.${k}`);
  }
}

const printable = (s) => /^[\x20-\x7e]*$/.test(s);

function checkAscii(value, at) {
  if (typeof value === 'string') {
    if (!printable(value)) throw new Error(`${at}: a template is printable ASCII`);
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => checkAscii(v, `${at}[${i}]`));
  } else if (isObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (!printable(k)) throw new Error(`${at}: a template is printable ASCII`);
      checkAscii(v, `${at}.${k}`);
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

function leavesOf(node, depth = 0) {
  if (node.kind === 'branch') return [...leavesOf(node.a, depth + 1), ...leavesOf(node.b, depth + 1)];
  return [[node, depth]];
}

// The tree a descriptor of any version describes. A version 1 template is
// branch(program, params): its program the leaf "program", its parameters in
// order the data leaf "params", and every path but the key path a spend of
// the program.
export function model(d) {
  const t = d.template;
  if (d.descriptor === 3) return model3(d);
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
  const internal = unhex(m.internal_key, 32);
  liftX(big(internal));
  const nums = m.internal_key === NUMS_KEY;
  if (nums && m.key_path !== null) throw new Error('key_path is declared, but the internal key is the NUMS key');
  if (!nums) {
    if (m.key_path === null) throw new Error('the internal key is not the NUMS key and the template declares no key path');
    if (!m.paths.some((p) => p.name === m.key_path)) throw new Error(`key_path ${m.key_path} is not one of the template's paths`);
  }
  const names = new Set();
  for (const [kind, group] of [['parameter', m.params], ['slot', m.slots]]) {
    for (const p of group) {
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
    if (depth > MAX_TREE_DEPTH) throw new Error(`leaf ${name} is deeper than ${MAX_TREE_DEPTH}`);
    if (badName(name)) throw new Error(`leaf name ${JSON.stringify(name)} is empty or not printable`);
    if (leafNames.has(name)) throw new Error(`leaf ${name} is named twice`);
    leafNames.add(name);
    if (kind === 'data') {
      if (body.length === 0) throw new Error(`data leaf ${name} commits to nothing`);
      for (const v of body) {
        if (field(m, v)[0] === null) throw new Error(`data leaf ${name}: ${v} is no parameter or slot`);
        used.add(v);
      }
    } else if (kind === 'tapscript') {
      spendable.add(name);
      if (body.length === 0) throw new Error(`tapscript leaf ${name} is empty`);
      for (const { k, v } of body) {
        if (k === 'bytes') continue;
        const [param, isSlot] = field(m, v);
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
    if (!used.has(p.name)) throw new Error(`${p.name} is in no leaf, so it does not change the output`);
  }
  if (m.paths.length === 0) throw new Error('the template has no path');
  const pnames = new Set();
  const covered = new Set();
  for (const p of m.paths) {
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
  checkNumbers(d, 'descriptor');
  const version = isObject(d) ? d.descriptor : undefined;
  if (version !== 1 && version !== 2 && version !== 3) throw new Error(`descriptor version ${version} is not 1, 2 or 3`);
  if (version === 3) {
    checkV3(d);
    return;
  }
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
      const m = /^-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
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
  return JSON.parse(text);
}

// Read a descriptor from JSON text, refusing what checkJsonText and
// checkDescriptor refuse.
export function parseDescriptor(text) {
  const size = Buffer.byteLength(text, 'utf8');
  if (size > MAX_FILE_BYTES) throw new Error(`the file is ${size} bytes, more than the limit of ${MAX_FILE_BYTES}`);
  const d = parseJson(text);
  checkDescriptor(d);
  return d;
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
  return hex(sha256(Buffer.from(canonicalJson(template), 'utf8')));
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
  const values = { ...params, ...slots };
  const leaves = {};
  const scripts = [];
  const walk = (node) => {
    if (node.kind === 'branch') {
      const [a, la] = walk(node.a);
      const [b, lb] = walk(node.b);
      const [lo, hi] = Buffer.compare(Buffer.from(a), Buffer.from(b)) < 0 ? [a, b] : [b, a];
      const h = tagged('TapBranch/elements', concat(lo, hi));
      return [h, [...la.map(([n, path]) => [n, [...path, b]]), ...lb.map(([n, path]) => [n, [...path, a]])]];
    }
    const { kind, name, body } = node;
    if (kind === 'data') {
      const data = concat(...body.map((v) => valueOf(m, values, v)));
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
  for (let i = 0; i < scripts.length; i++) {
    for (let j = i + 1; j < scripts.length; j++) {
      if (scripts[i][1] === scripts[j][1] && scripts[i][2] === scripts[j][2]) {
        throw new Error(`leaves ${scripts[i][0]} and ${scripts[j][0]} are one script at one leaf version`);
      }
    }
  }
  const internal = unhex(m.internal_key, 32);
  const tweak = tagged('TapTweak/elements', concat(internal, root));
  const q = add(liftX(big(internal)), mul(big(tweak) % N, G));
  const outputKey = bytes32(q[0]);
  const parity = Number(q[1] & 1n);
  const versions = Object.fromEntries(scripts.map(([n, v]) => [n, v]));
  for (const [name, path] of paths) {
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
// the rules on names, paths, signers, tapscript stacks and continues.

export const MAX_FILE_BYTES = 512 * 1024;
const MAX_PROGRAM_BYTES = 256 * 1024;
const MAX_WITNESSES = 64;
const MAX_ARRAY = 1024;
const MAX_TAPSCRIPT_ITEM = 80;
const MAX_ANNEX = 100000;
export const ONE_KEY_ROOT = 'c1a71ea2b1ccb88c315419a16ab142eab3864976863ee3c23ccb6bcaeee546fa';
export const FORMS = ['key-alone-tapscript', 'key-alone-simplicity', 'lock-time-then-key', 'relative-lock-then-key'];

const WORDS = [['u256', 256], ['u128', 128], ['u64', 64], ['u32', 32], ['u16', 16], ['u8', 8], ['u4', 4], ['u2', 2], ['u1', 1]];

// A witness type of the grammar; no whitespace anywhere.
// One step, and one level of a recursive walk over a written type on the
// reading's depth gauge (64 levels at most). A written type is at most 64
// levels (refused at parsing); each level costs a call or two (a walk, and a
// fold over at most log2(1024) halves), far within the call stack.
const level = (f) => {
  S.step();
  return S.deeper('written', f);
};

// Whether a written type holds parts: a level of a walk over it. A leaf's
// level is the walk that reads or writes its value.
const isContainer = (t) => ['either', 'option', 'array'].includes(t.k) || (t.k === 'tuple' && t.items.length > 0);
const levelOf = (t, f) => {
  if (isContainer(t)) return level(f);
  S.step();
  return f();
};

export function parseType(s) {
  return S.reading(() => parseType_(s));
}

function parseType_(s) {
  let pos = 0;
  const bad = () => new Error(`type ${JSON.stringify(s)} is not in the grammar`);
  const eat = (lit) => { if (s.startsWith(lit, pos)) { pos += lit.length; return true; } return false; };
  const expect = (lit) => { if (!eat(lit)) throw bad(); };
  const type = (depth) => level(() => type_(depth));
  const type_ = (depth) => {
    if (depth > MAX_TYPE_LEVELS && S.limitOn('levels')) {
      throw new Error(`type ${JSON.stringify(s)} has more than ${MAX_TYPE_LEVELS} levels, over the limit of ${MAX_TYPE_LEVELS}`);
    }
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
      const m = /^[0-9]+/.exec(s.slice(pos));
      const digits = m ? m[0] : '';
      pos += digits.length;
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
  if (leafCount(t) > MAX_TYPE_LEAVES && S.limitOn('leaves')) {
    throw new Error(`type ${JSON.stringify(s)} has more than ${MAX_TYPE_LEAVES} leaves, over the limit of ${MAX_TYPE_LEAVES}`);
  }
  return t;
}

export const MAX_TYPE_LEAVES = 65536;
// The most levels a written type may have: a type with no brackets is level
// 1, any other one more than its deepest part.
export const MAX_TYPE_LEVELS = 64;

// A type's leaf count: 1 for a word, bool, Pubkey, Signature and (); the sum
// of its elements' for a tuple of two or more; one more than its element's
// for the one-element tuple (T,); n times its element's for [T; n]; both arms'
// for Either; one more than its arm's for Option. Every wrapper costs a leaf,
// so nesting cannot multiply a reading's work without multiplying the count.
// The count stops at one past MAX_TYPE_LEAVES.
export function leafCount(t) {
  return level(() => leafCount_(t));
}

function leafCount_(t) {
  const over = S.limitOn('leaves') ? MAX_TYPE_LEAVES + 1 : 2 ** 52;
  switch (t.k) {
    case 'tuple': {
      if (t.items.length === 0) return 1;
      if (t.items.length === 1) return Math.min(1 + leafCount(t.items[0]), over);
      let n = 0;
      for (const x of t.items) n = Math.min(n + leafCount(x), over);
      return n;
    }
    case 'either': return Math.min(leafCount(t.a) + leafCount(t.b), over);
    case 'option': return Math.min(1 + leafCount(t.a), over);
    case 'array': return Math.min(leafCount(t.a) * t.n, over);
    default: return 1;
  }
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

// The type's structure, as sequentia-simplicity's types.
// With memo, a Map, each written node's structure is computed once.
export function structure(t, memo = null) {
  if (memo && memo.has(t)) return memo.get(t);
  return levelOf(t, () => structure_(t, memo));
}

function structure_(t, memo) {
  const fold = (items) => {
    if (items.length === 1) return items[0];
    let p = 1;
    while (p < items.length) p *= 2;
    const h = items.length - p / 2;
    return S.ty('*', fold(items.slice(0, h)), fold(items.slice(h)));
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
    default: { const one = structure(t.a, memo); r = fold(Array(t.n).fill(one)); }
  }
  if (memo) memo.set(t, r);
  return r;
}

const sameType = (a, b) => typeText(a) === typeText(b);

// A JSON value of a type, as its bits in Simplicity's compact encoding.
export function valueBits(t, v) {
  const out = [];
  const bad = () => new Error(`${JSON.stringify(v)} is not a value of type ${typeText(t)}`);
  const put = (t, x) => level(() => put_(t, x));
  const put_ = (t, x) => {
    if (t.k === 'word' && t.n <= 4) {
      if (!Number.isSafeInteger(x) || x < 0 || x >= 2 ** t.n) throw bad();
      for (let i = t.n - 1; i >= 0; i--) out.push((x >> i) & 1);
    } else if (t.k === 'word' || t.k === 'Pubkey' || t.k === 'Signature') {
      const width = t.k === 'Pubkey' ? 32 : t.k === 'Signature' ? 64 : t.n / 8;
      let b;
      try { b = unhex(x, width); } catch { throw bad(); }
      for (const byte of b) for (let i = 7; i >= 0; i--) out.push((byte >> i) & 1);
    } else if (t.k === 'bool') {
      if (typeof x !== 'boolean') throw bad();
      out.push(x ? 1 : 0);
    } else if (t.k === 'tuple' && t.items.length === 0) {
      if (x !== null) throw bad();
    } else if (t.k === 'tuple' || t.k === 'array') {
      const items = t.k === 'tuple' ? t.items : Array(t.n).fill(t.a);
      if (!Array.isArray(x) || x.length !== items.length) throw bad();
      items.forEach((it, i) => put(it, x[i]));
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
}

// Bits back into the JSON value of a type: [value, next position].
export function bitsValue(t, bits, at = 0) {
  const take = (n) => {
    if (at + n > bits.length) throw new Error('the bits run out');
    const v = bits.slice(at, at + n);
    at += n;
    return v;
  };
  const toHex = (b) => {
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
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
// Standard, padded base64, refusing any spelling but the one its bytes give.
export function b64decodeStrict(s) {
  const bad = () => new Error('program is not canonical base64');
  if (typeof s !== 'string' || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw bad();
  const b = Uint8Array.from(Buffer.from(s, 'base64'));
  if (Buffer.from(b).toString('base64') !== s) throw bad();
  return b;
}

function fields(v, at, required, optional = []) {
  if (!isObject(v)) throw new Error(`${at} is not an object`);
  for (const k of Object.keys(v)) {
    if (!required.includes(k) && !optional.includes(k)) throw new Error(`${at}: unknown field ${k}`);
  }
  for (const k of required) if (!own(v, k)) throw new Error(`${at}: missing field ${k}`);
  return v;
}

const str = (o, k, at) => {
  if (typeof o[k] !== 'string') throw new Error(`${at}.${k} is not a string`);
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

function witness3(w, at, tapscript) {
  if (tapscript) fields(w, at, ['name', 'source'], ['type', 'role', 'label']);
  else fields(w, at, ['name', 'type', 'source'], ['role', 'label']);
  for (const k of tapscript ? ['name', 'source'] : ['name', 'source', 'type']) str(w, k, at);
  for (const k of ['type', 'role', 'label']) if (own(w, k)) str(w, k, at);
  return w;
}

function readNode3(v, depth, at) {
  if (depth > MAX_TREE_DEPTH) throw new Error(`${at}: the tree is deeper than ${MAX_TREE_DEPTH}`);
  if (!isObject(v)) throw new Error(`${at} is not an object`);
  if (own(v, 'branch')) {
    fields(v, at, ['branch']);
    const kids = v.branch;
    if (!Array.isArray(kids) || kids.length !== 2) throw new Error(`${at}.branch is not an array of two nodes`);
    return { kind: 'branch', a: readNode3(kids[0], depth + 1, `${at}.branch[0]`), b: readNode3(kids[1], depth + 1, `${at}.branch[1]`) };
  }
  const kinds = ['simplicity', 'tapscript', 'data'].filter((k) => own(v, k));
  for (const k of Object.keys(v)) {
    if (!['leaf', 'simplicity', 'tapscript', 'data', 'witness'].includes(k)) throw new Error(`${at}: unknown field ${k}`);
  }
  if (!own(v, 'leaf')) throw new Error(`${at}: missing field leaf`);
  if (kinds.length !== 1) throw new Error(`${at}: a leaf has exactly one of simplicity, tapscript and data`);
  if (typeof v.leaf !== 'string') throw new Error(`${at}.leaf is not a string`);
  const name = v.leaf;
  if (kinds[0] === 'simplicity') {
    fields(v, at, ['leaf', 'simplicity']);
    const sat = `${at}.simplicity`;
    const s = fields(v.simplicity, sat, ['program', 'cmr', 'max_cost_wu', 'witness', 'witness_nodes'],
      ['source', 'source_sha256', 'compiler']);
    if (own(s, 'source') && (typeof s.source !== 'string' || !sourceNameOk(s.source))) {
      throw new Error(`${sat}: source ${JSON.stringify(s.source)} is not a file name of the form <name>.simf beside the descriptor`);
    }
    if (own(s, 'source_sha256')) unhex(str(s, 'source_sha256', sat), 32);
    if (own(s, 'compiler')) {
      const c = fields(s.compiler, `${sat}.compiler`, ['name', 'version']);
      str(c, 'name', sat);
      str(c, 'version', sat);
    }
    str(s, 'program', sat);
    unhex(str(s, 'cmr', sat), 32);
    const program = b64decodeStrict(s.program);
    int(s, 'max_cost_wu', sat);
    const wits = list(s, 'witness', sat).map((w, i) => witness3(w, `${sat}.witness[${i}]`, false));
    const nodes = list(s, 'witness_nodes', sat);
    if (!nodes.every((x) => typeof x === 'string')) throw new Error(`${sat}.witness_nodes holds a value that is not a name`);
    return { kind: 'simplicity', name, body: { program, cmr: s.cmr, max_cost_wu: s.max_cost_wu, witness: wits, witness_nodes: nodes } };
  }
  if (kinds[0] === 'tapscript') {
    fields(v, at, ['leaf', 'tapscript', 'witness']);
    const { body: items } = readNode({ leaf: name, tapscript: v.tapscript }, 0, at);
    const wits = list(v, 'witness', at).map((w, i) => witness3(w, `${at}.witness[${i}]`, true));
    return { kind: 'tapscript', name, body: { items, witness: wits } };
  }
  fields(v, at, ['leaf', 'data']);
  if (!Array.isArray(v.data) || !v.data.every((x) => typeof x === 'string')) {
    throw new Error(`${at}.data holds a value that is not a name`);
  }
  return { kind: 'data', name, body: [...v.data] };
}

function path3(p, at) {
  fields(p, at, ['name', 'who', 'effect'], ['leaf', 'select', 'signer', 'continues']);
  for (const k of ['name', 'who', 'effect']) str(p, k, at);
  for (const k of ['leaf', 'signer']) if (own(p, k)) str(p, k, at);
  if (own(p, 'select')) {
    const sat = `${at}.select`;
    const s = fields(p.select, sat, ['witness', 'branch']);
    str(s, 'witness', sat);
    if (!list(s, 'branch', sat).every((x) => typeof x === 'string')) {
      throw new Error(`${sat}.branch holds a value that is not a constructor`);
    }
  }
  if (own(p, 'continues')) {
    const cat = `${at}.continues`;
    const c = fields(p.continues, cat, ['slots']);
    if (!isObject(c.slots)) throw new Error(`${cat}.slots is not an object`);
    for (const [k, x] of Object.entries(c.slots)) if (typeof x !== 'string') throw new Error(`${cat}.slots.${k} is not a string`);
  }
  return p;
}

function read3(d) {
  fields(d, 'descriptor', ['descriptor', 'template', 'template_hash', 'chains'], ['measured']);
  const t = fields(d.template, 'template',
    ['name', 'version', 'summary', 'internal_key', 'params', 'slots', 'budget', 'tree', 'paths'], ['key_path']);
  checkAscii(t, 'template');
  for (const k of ['name', 'summary', 'internal_key']) str(t, k, 'template');
  if (own(t, 'key_path')) str(t, 'key_path', 'template');
  int(t, 'version', 'template');
  checkShape(d.chains, descriptorShape(TEMPLATE_V2).chains, 'chains');
  for (const c of d.chains) if (c.genesis !== null) unhex(c.genesis, 32);
  const b = fields(t.budget, 'template.budget', ['per_witness_byte', 'offset', 'max']);
  for (const k of ['per_witness_byte', 'offset', 'max']) int(b, k, 'template.budget');
  for (const group of ['params', 'slots']) {
    list(t, group, 'template').forEach((p, i) => checkShape(p, PARAM, `template.${group}[${i}]`));
  }
  const tree = readNode3(t.tree, 0, 'template.tree');
  const paths = list(t, 'paths', 'template').map((p, i) => path3(p, `template.paths[${i}]`));
  if (typeof d.template_hash !== 'string') throw new Error('descriptor.template_hash is not a string');
  if (templateHash(t) !== d.template_hash) throw new Error('template_hash does not match the template');
  return { t, tree, paths };
}

function model3(d) {
  const t = d.template;
  const v2 = (n) => {
    if (n.kind === 'branch') return { kind: 'branch', a: v2(n.a), b: v2(n.b) };
    if (n.kind === 'simplicity') {
      return { kind: 'simplicity', name: n.name, body: { cmr: n.body.cmr, witness: [], source: 'program.simf', source_sha256: '00'.repeat(32) } };
    }
    if (n.kind === 'tapscript') return { kind: 'tapscript', name: n.name, body: n.body.items };
    return n;
  };
  return {
    internal_key: t.internal_key, key_path: own(t, 'key_path') ? t.key_path : null, params: t.params,
    slots: t.slots, budget: t.budget, tree: v2(readNode3(t.tree, 0, 'template.tree')),
    paths: t.paths.map((p) => Object.fromEntries(['name', 'who', 'effect', 'leaf'].filter((k) => own(p, k)).map((k) => [k, p[k]]))),
  };
}

const nameOk = (s) => typeof s === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(s);
const checkName = (s, what) => {
  if (!nameOk(s)) throw new Error(`${what} name ${JSON.stringify(s)} is not 1 to 64 of A-Z a-z 0-9 _ -`);
};

function step(t, c) {
  if (t.k === 'either' && (c === 'left' || c === 'right')) return c === 'left' ? t.a : t.b;
  if ((t.k === 'option' && c === 'none') || (t.k === 'bool' && (c === 'false' || c === 'true'))) return { k: 'tuple', items: [] };
  if (t.k === 'option' && c === 'some') return t.a;
  return null;
}

const CONSTRUCTORS = { either: ['left', 'right'], option: ['none', 'some'], bool: ['false', 'true'] };

function partitions(t, prefixes) {
  return level(() => partitions_(t, prefixes));
}

function partitions_(t, prefixes) {
  if (prefixes.some((p) => p.length === 0)) return prefixes.length === 1;
  const cs = CONSTRUCTORS[t.k];
  if (!cs) return false;
  return cs.every((c) => {
    const tails = prefixes.filter((p) => p[0] === c).map((p) => p.slice(1));
    return tails.length > 0 && partitions(step(t, c), tails);
  });
}

const fromInstance = (src) => src.startsWith('param:') || src.startsWith('slot:');

// Every rule of version 3, the programs included.
export function checkV3(d) {
  const { t, tree, paths } = read3(d);
  checkModel(model3(d));
  const b = t.budget;
  if (Object.keys(b).length !== 3 || b.per_witness_byte !== 4 || b.offset !== 50 || b.max !== 4000050) {
    throw new Error(`budget ${JSON.stringify(b)} is not the rule a Sequentia node applies`);
  }
  const leaves = leavesOf(tree).map(([n]) => n);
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
    const here = new Set();
    for (const w of wits) {
      checkName(w.name, 'witness');
      if (here.has(w.name)) throw new Error(`leaf ${n.name}: witness ${w.name} is named twice`);
      here.add(w.name);
      if (own(w, 'role') && !ROLES.includes(w.role)) throw new Error(`leaf ${n.name}: witness ${w.name}: role ${w.role} is not allowed`);
      checkSource3(params, slots, n.name, w, wits, tap);
      if (!fromInstance(w.source) && names.has(w.name)) throw new Error(`leaf ${n.name}: witness ${w.name} is a name of the template`);
      const key = `${own(w, 'type') ? w.type : '\u0000'}|${w.source}`;
      if (seen.has(w.name) && seen.get(w.name) !== key) throw new Error(`witness ${w.name} differs between leaves in type or source`);
      seen.set(w.name, key);
    }
    if (tap) {
      const items = n.body.items;
      for (const w of wits) {
        if (!w.source.startsWith('signature:bip341_default:')) continue;
        const k = w.source.slice('signature:bip341_default:'.length);
        const ok = items.some((it, i) => it.k === 'push' && it.v === k && i + 1 < items.length
          && items[i + 1].k === 'bytes' && [0xac, 0xad, 0xba].includes(items[i + 1].v[0]));
        if (!ok) throw new Error(`leaf ${n.name}: witness ${w.name}: ${k} is not pushed right before a signature opcode`);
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
    const wits = n.body.witness;
    checkSelects(lname, ps, wits);
    for (const p of ps) {
      if (own(p, 'signer')) checkSigner(p, n.kind, wits);
      if (own(p, 'continues')) checkContinues(t, p, wits);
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
      const m = /^bytes<([1-9][0-9]*)>$/.exec(ty);
      if (!m) throw bad(`type ${JSON.stringify(ty)} is not bytes<n>`);
      if (Number(m[1]) > MAX_TAPSCRIPT_ITEM) throw bad(`bytes<${m[1]}> is over the limit of 80 bytes`);
      return;
    }
    throw bad(`source ${src} is not one the specification lists`);
  }
  const ty = parseType(w.type);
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
      if (!wits.some((x) => x.name === k && x.source === 'spender' && x.type === 'Pubkey')) throw bad(`${k} is no spender witness of type Pubkey`);
      return;
    }
    if (!params.has(rest)) throw bad(`${rest} is no parameter`);
    if (params.get(rest).type !== 'Pubkey') throw bad('a signature is of type Signature, by a Pubkey parameter');
    return;
  }
  throw bad(`source ${src} is not one the specification lists`);
}

function checkProgram(leaf) {
  const program = leaf.program;
  if (program.length > MAX_PROGRAM_BYTES) {
    throw new Error(`the program is ${program.length} bytes, more than the limit of ${MAX_PROGRAM_BYTES}`);
  }
  let nodes;
  try {
    nodes = S.decode(program);
  } catch (e) {
    if (e instanceof S.DecodeError) throw new Error(`the program does not decode: ${e.message}`);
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
    if (!declared.has(n)) throw new Error(`witness_nodes[${i}] names ${n}, which is no declared witness`);
    if (!written.has(n)) {
      const t = parseType(declared.get(n).type);
      written.set(n, [t, leafCount(t)]);
    }
    total += written.get(n)[1];
    if (total > MAX_TYPE_LEAVES && S.limitOn('nodes')) {
      throw new Error(`the leaf's witness nodes have more than ${MAX_TYPE_LEAVES} leaves in all, over the limit of ${MAX_TYPE_LEAVES}`);
    }
  });
  leaf.witness_nodes.forEach((n, i) => {
    const want = structure(written.get(n)[0]);
    if (want !== wnodes[i].target) {
      throw new Error(`witness node ${i} (${n}) is of type ${S.structureBrief(wnodes[i].target)}, not the structure of ${declared.get(n).type}`);
    }
  });
  for (const w of leaf.witness) {
    if (!fromInstance(w.source) && !leaf.witness_nodes.includes(w.name)) {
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
  let witness = null;
  let wtype = null;
  for (const p of ps) {
    if (!own(p, 'select')) throw new Error(`path ${p.name}: select is required, since leaf ${lname} has more than one path`);
    const s = p.select;
    const w = wits.find((x) => x.name === s.witness && x.source === 'spender' && own(x, 'type'));
    if (!w) throw new Error(`path ${p.name}: select names ${s.witness}, which is no spender witness of leaf ${lname}`);
    const t = parseType(w.type);
    let cur = t;
    for (const c of s.branch) {
      const next = step(cur, c);
      if (!next) throw new Error(`path ${p.name}: select step ${c} does not apply to type ${typeText(cur)}`);
      cur = next;
    }
    if (witness === null) { witness = s.witness; wtype = t; }
    else if (witness !== s.witness) throw new Error(`leaf ${lname}: its paths select by more than one witness (${witness}, ${s.witness})`);
  }
  if (!partitions(wtype, ps.map((p) => p.select.branch))) {
    throw new Error(`leaf ${lname}: the paths' selects do not partition the type of ${witness}: some value matches none or two`);
  }
}

function checkSigner(p, kind, wits) {
  const s = p.signer;
  const w = wits.find((x) => x.name === s);
  if (!w) throw new Error(`path ${p.name}: signer ${s} names no witness of its leaf`);
  if (kind === 'simplicity') {
    if (!w.source.startsWith('signature:sig_all_hash:')) throw new Error(`path ${p.name}: signer ${s} is not a signature witness (signature:sig_all_hash:...)`);
  } else if (!w.source.startsWith('signature:bip341_default:')) {
    throw new Error(`path ${p.name}: signer ${s} is not a signature item (signature:bip341_default:...)`);
  }
}

function checkContinues(t, p, wits) {
  const c = p.continues.slots;
  const want = t.slots.map((s) => s.name).sort();
  const got = Object.keys(c).sort();
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    throw new Error(`path ${p.name}: continues lists ${JSON.stringify(got)}; it lists every slot of the template, ${JSON.stringify(want)}`);
  }
  for (const slot of got) {
    const how = c[slot];
    if (how === 'same') continue;
    if (!how.startsWith('witness:')) throw new Error(`path ${p.name}: continues ${slot}: ${how} is not same or witness:W`);
    const w = how.slice('witness:'.length);
    const decl = wits.find((x) => x.name === w);
    if (!decl) throw new Error(`path ${p.name}: continues ${slot}: ${w} is no witness of its leaf`);
    const sty = t.slots.find((s) => s.name === slot).type;
    let ok = false;
    try { ok = sameType(parseType(decl.type ?? ''), parseType(sty)); } catch { ok = false; }
    if (!ok) throw new Error(`path ${p.name}: continues ${slot}: witness ${w} is of type ${decl.type}, not the slot's ${sty}`);
  }
}

// The form a leaf is read in, or null when it is unreadable. values,
// when given, are the instance's parameter values.
export function readableForm(d, leaf, values = null) {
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
}

const same = (a, b) => a.length === b.length && Array.from(a).every((x, i) => x === b[i]);

export function stackSize(items) {
  return compactSize(items.length).length + items.reduce((n, i) => n + compactSize(i.length).length + i.length, 0);
}

export const stackBudget = (items) => Math.min(4 * stackSize(items) + 50, 4000050);

// null when the stack covers the cost, else the smallest annex (0x50, then
// zeros) that does.
export function annexFor(items, costWu) {
  if (stackBudget(items) >= costWu) return null;
  for (let n = 1; n <= MAX_ANNEX; n++) {
    const annex = new Uint8Array(n);
    annex[0] = 0x50;
    if (stackBudget([...items, annex]) >= costWu) return annex;
  }
  throw new Error(`a cost of ${costWu} weight units needs an annex longer than ${MAX_ANNEX} bytes`);
}

// A spend's pruned program's cost bound, from its types alone; its witness
// data is then read, and must be the program's.
export function prunedCost(witness, program) {
  try {
    return S.reading(() => {
      if (program.length > MAX_PROGRAM_BYTES) {
        throw new S.DecodeError(`the program is ${program.length} bytes, more than the limit of ${MAX_PROGRAM_BYTES}`);
      }
      const nodes = S.decode(program, null, true);
      const cost = S.costMilli(nodes);
      S.readWitness(nodes, witness);
      return cost;
    });
  } catch (e) {
    if (e instanceof S.DecodeError) throw new Error(`the pruned program does not decode: ${e.message}`);
    throw e;
  }
}

// Reads a spend of an instance. stack: witness values, pruned program,
// root, control block (bytes), then an annex if any. Returns [leaf name,
// values of the witnesses the spend reached].
export function walkStack(d, params, slots, stack) {
  return S.reading(() => walkStack_(d, params, slots, stack));
}

function walkStack_(d, params, slots, stack) {
  if (!(stack.length === 4 || (stack.length === 5 && stack[4][0] === 0x50))) {
    throw new Error("the spend's stack is not a Simplicity spend's");
  }
  const x = deriveTree(model(d), params, slots);
  const tree = readNode3(d.template.tree, 0, 'template.tree');
  for (const [n] of leavesOf(tree)) {
    if (n.kind !== 'simplicity') continue;
    if (x.leaves[n.name].control_block === hex(stack[3]) && hex(stack[2]) === n.body.cmr) {
      return [n.name, walk3(n.body, stack[0], stack[1])];
    }
  }
  throw new Error("the spend's leaf is not a Simplicity leaf of the instance");
}

// Cheap checks first: the pruned program is decoded without its witness
// data, its root compared with the leaf's, its positions walked against the
// template's and each reached witness node's type checked against the written
// one, all before a single value is read.
function walk3(leaf, witness, program) {
  const undecodable = (e) => {
    if (e instanceof S.DecodeError) return new Error(`the pruned program does not decode: ${e.message}`);
    return e;
  };
  if (program.length > MAX_PROGRAM_BYTES) {
    throw new Error(`the pruned program does not decode: the program is ${program.length} bytes, more than the limit of ${MAX_PROGRAM_BYTES}`);
  }
  const template = S.decode(leaf.program);
  let pruned;
  try {
    pruned = S.decode(program, null, true);
  } catch (e) {
    throw undecodable(e);
  }
  if (S.root(pruned) !== leaf.cmr) throw new Error(`the pruned program's root is ${S.root(pruned)}, not the leaf's cmr ${leaf.cmr}`);
  const reached = S.walk(template, pruned);
  const declared = new Map(leaf.witness.map((w) => [w.name, w]));
  const written = new Map();
  const keys = [...reached.keys()].sort((a, b) => a - b);
  for (const k of keys) {
    const name = leaf.witness_nodes[k];
    if (!written.has(name)) written.set(name, [parseType(declared.get(name).type), new Map()]);
    const [ty, memo] = written.get(name);
    for (const node of reached.get(k)) {
      if (!narrows(node.target, structure(ty, memo))) {
        throw new Error(`witness ${name} is of type ${S.structureBrief(node.target)} in the spend, which does not narrow the structure of ${declared.get(name).type}`);
      }
    }
  }
  try {
    S.readWitness(pruned, witness);
  } catch (e) {
    throw undecodable(e);
  }
  const out = {};
  for (const k of keys) {
    const name = leaf.witness_nodes[k];
    const [ty, memo] = written.get(name);
    for (const node of reached.get(k)) {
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
const holdsAbsent = (v) => isAbsent(v) || (Array.isArray(v) ? v.some(holdsAbsent) : isObject(v) && Object.values(v).some(holdsAbsent));

// Two readings of one name joined: a part one does not carry is taken from the
// other; CONFLICT when they disagree on a part both carry.
function join(a, b) {
  if (isAbsent(a)) return b;
  if (isAbsent(b)) return a;
  if (Array.isArray(a) && Array.isArray(b) && a.length === b.length) {
    const parts = a.map((x, i) => join(x, b[i]));
    return parts.includes(CONFLICT) ? CONFLICT : parts;
  }
  if (isObject(a) && isObject(b) && Object.keys(a).length === 1 && Object.keys(a)[0] === Object.keys(b)[0]) {
    const k = Object.keys(a)[0];
    const p = join(a[k], b[k]);
    return p === CONFLICT ? CONFLICT : { [k]: p };
  }
  return JSON.stringify(a) === JSON.stringify(b) ? a : CONFLICT;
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
    S.step();
    const [a, b] = stack.pop();
    if (a === b || a === S.UNIT || b === S.UNIT) continue;
    if (!seen.has(a)) seen.set(a, new Set());
    if (seen.get(a).has(b)) continue;
    seen.get(a).add(b);
    if (a.k !== b.k || a.k === '1') return false;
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
    S.step();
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
  if (ts === S.UNIT) return [null, skip(s, bits, at)];
  if (s === S.UNIT) return [absent(), at];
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
  const items = t.k === 'tuple' ? t.items : Array(t.n).fill(t.a);
  return readFold(items, s, bits, at, memo);
}

function readFold(items, s, bits, at, memo) {
  if (items.length === 1) {
    const [v, next] = readUnderLevel(items[0], s, bits, at, memo);
    return [[v], next];
  }
  if (s === S.UNIT) {
    const out = [];
    for (const it of items) {
      const [v, next] = readUnderLevel(it, s, bits, at, memo);
      out.push(v);
      at = next;
    }
    return [out, at];
  }
  if (s.k !== '*') throw new Error("the spend's type does not have the shape of the declared tuple");
  let p = 1;
  while (p < items.length) p *= 2;
  const h = items.length - p / 2;
  const [a, mid] = readFold(items.slice(0, h), s.a, bits, at, memo);
  const [b, end] = readFold(items.slice(h), s.b, bits, mid, memo);
  return [[...a, ...b], end];
}

function matches(v, branch) {
  for (const c of branch) {
    if (isAbsent(v)) throw new Error(UNIT_PART);
    if ((c === 'false' || c === 'true') && v === (c === 'true')) v = null;
    else if (isObject(v) && Object.keys(v).length === 1 && own(v, c)) v = v[c];
    else return false;
  }
  return true;
}

// Follows a spend: {output, slots} or {unknown: reason}.
export function followStack(d, params, slots, stack, outputs) {
  return S.reading(() => followStack_(d, params, slots, stack, outputs));
}

function followStack_(d, params, slots, stack, outputs) {
  let leaf;
  let reading;
  try {
    [leaf, reading] = walkStack(d, params, slots, stack);
  } catch (e) {
    return { unknown: `the walk failed: ${e.message}` };
  }
  const ps = d.template.paths.filter((p) => p.leaf === leaf);
  let path = ps.length === 1 ? ps[0] : null;
  if (!path) {
    for (const p of ps) {
      const w = p.select.witness;
      if (!own(reading, w)) return { unknown: `the selecting witness ${w} was not reached` };
      let hit;
      try {
        hit = matches(reading[w], p.select.branch);
      } catch (e) {
        return { unknown: `the walk failed: ${e.message}` };
      }
      if (hit) { path = p; break; }
    }
  }
  if (!path) return { unknown: "no path's select matches the spend" };
  if (!own(path, 'continues')) return { unknown: `path ${path.name} declares no continues` };
  const next = {};
  for (const [slot, how] of Object.entries(path.continues.slots)) {
    if (how === 'same') { next[slot] = slots[slot]; continue; }
    const w = how.slice('witness:'.length);
    if (!own(reading, w)) return { unknown: `witness ${w}, which continues names, was not reached by the spend` };
    if (holdsAbsent(reading[w])) return { unknown: `witness ${w}: ${UNIT_PART}` };
    if (typeof reading[w] !== 'string') return { unknown: `witness ${w}'s value is not a slot value` };
    next[slot] = reading[w];
  }
  let spk;
  try {
    spk = deriveTree(model(d), params, next).script_pubkey;
  } catch (e) {
    return { unknown: `the next state does not derive: ${e.message}` };
  }
  const hits = outputs.map((o, i) => (o === spk ? i : -1)).filter((i) => i >= 0);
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
