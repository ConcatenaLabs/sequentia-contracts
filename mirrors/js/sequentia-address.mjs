// Address derivation for contract descriptors, with no compiler.
//
// A version 2 descriptor describes a taproot tree of Simplicity leaves (version
// 0xbe), tapscript leaves (0xc4) and hidden data leaves; an instance's output is
// its parameters and slots put in place in that tree, then one curve tweak. A
// version 1 descriptor is the tree
//
//     P2TR(internal_key, TapBranch(TapLeaf_0xbe(CMR), H_TapData(param_bytes)))
//
// and is read as that version 2 tree. This module needs only Node's built-in
// crypto. docs/descriptor.md is the specification.
import { createHash } from 'node:crypto';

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
const setOwn = (o, k, value) => Object.defineProperty(o, k, {
  value, enumerable: true, writable: true, configurable: true,
});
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

// The tree a descriptor of either version describes. A version 1 template is
// branch(program, params): its program the leaf "program", its parameters in
// order the data leaf "params", and every path but the key path a spend of
// the program.
export function model(d) {
  versionOf(d);
  const t = d.template;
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
// A descriptor's version, 1 or 2: first, before anything else is read.
function versionOf(d) {
  const version = isObject(d) ? d.descriptor : undefined;
  if (version === 3) throw new Error('descriptor version 3 is read by the Rust reader alone (seqc, or its wasm module), not by this reader');
  if (version !== 1 && version !== 2) throw new Error(`descriptor version ${brief(String(version))} is not 1 or 2`);
  return version;
}

export function checkDescriptor(d) {
  const version = versionOf(d);
  checkNumbers(d, 'descriptor');
  checkShape(d, descriptorShape(version === 1 ? TEMPLATE_V1 : TEMPLATE_V2), 'descriptor');
  const t = d.template;
  checkAscii(t, 'template');
  if (version === 1 && t.layout !== 'fixed-root') throw new Error(`layout ${t.layout} is not fixed-root`);
  if (templateHash(t) !== d.template_hash) throw new Error('template_hash does not match the template');
  for (const c of d.chains) {
    if (c.genesis !== null) unhex(c.genesis, 32);
    try {
      checkHrp(c.bech32_hrp);
    } catch (e) {
      throw new Error(`chain ${brief(c.name, 32)}: ${e.message}`);
    }
  }
  checkModel(model(d));
  const b = t.budget;
  if (version === 2 && (b.per_witness_byte !== SEQUENTIA_BUDGET.per_witness_byte
      || b.offset !== SEQUENTIA_BUDGET.offset || b.max !== SEQUENTIA_BUDGET.max)) {
    throw new Error(`budget ${JSON.stringify(b)} is not the rule a Sequentia node applies, ${JSON.stringify(SEQUENTIA_BUDGET)}`);
  }
}

export const MAX_FILE_BYTES = 512 * 1024;

// At most n characters of s, for a message.
export const brief = (s, n = 64) => {
  const chars = [...s];
  return chars.length <= n ? s : `${chars.slice(0, n).join('')}...`;
};

// The lexical rule for a descriptor file (docs/descriptor.md, The file's
// text), checked on its bytes before JSON.parse reads them: at most 512 KiB of
// UTF-8 with no byte order mark; numbers of digits only, no leading zero,
// below 2^53; string escapes valid, a surrogate escape only as a pair; no raw
// control character in a string; spaces, tabs, line feeds and carriage
// returns only between tokens; an object names a field once; at most 300
// levels of arrays and objects; nothing after the value. Takes the file's
// bytes (or a string, whose lone surrogates no UTF-8 file can hold) and
// returns its text.
export function checkJsonText(input) {
  let data;
  if (typeof input === 'string') {
    const byteLen = Buffer.byteLength(input, 'utf8');
    if (byteLen > MAX_FILE_BYTES) {
      throw new Error(`the file is ${byteLen} bytes, more than the limit of ${MAX_FILE_BYTES}`);
    }
    for (let k = 0; k < input.length; k++) {
      const u = input.charCodeAt(k);
      if (u >= 0xd800 && u <= 0xdbff) {
        const v = input.charCodeAt(k + 1);
        if (!(v >= 0xdc00 && v <= 0xdfff)) throw new Error('the file is not UTF-8');
        k++;
      } else if (u >= 0xdc00 && u <= 0xdfff) throw new Error('the file is not UTF-8');
    }
    data = Buffer.from(input, 'utf8');
  } else {
    data = Buffer.from(input);
  }
  if (data.length > MAX_FILE_BYTES) {
    throw new Error(`the file is ${data.length} bytes, more than the limit of ${MAX_FILE_BYTES}`);
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
  } catch {
    throw new Error('the file is not UTF-8');
  }
  if (data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf) throw new Error('the file starts with a byte order mark');
  const n = data.length;
  let i = 0;
  const malformed = () => { throw new Error(`the JSON is malformed at byte ${i}`); };
  const ws = () => { while (i < n && (data[i] === 0x20 || data[i] === 0x09 || data[i] === 0x0a || data[i] === 0x0d)) i++; };
  const isHex = (c) => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
  const hex4 = (at) => {
    if (at + 4 > n) throw new Error('a string holds an invalid escape');
    for (let k = at; k < at + 4; k++) if (!isHex(data[k])) throw new Error('a string holds an invalid escape');
    return parseInt(data.subarray(at, at + 4).toString('latin1'), 16);
  };
  const ESCAPES = new Set([0x22, 0x5c, 0x2f, 0x62, 0x66, 0x6e, 0x72, 0x74]);
  // The string at i, decoded; i after its closing quote.
  const string = () => {
    const start = i;
    i++;
    for (;;) {
      if (i >= n) malformed();
      const c = data[i];
      if (c === 0x22) {
        i++;
        return JSON.parse(data.subarray(start, i).toString('utf8'));
      }
      if (c < 0x20) throw new Error('a string holds a raw control character');
      if (c === 0x5c) {
        const e = data[i + 1];
        if (e === 0x75) {
          const u = hex4(i + 2);
          if (u >= 0xdc00 && u <= 0xdfff) throw new Error('a string holds an unpaired surrogate escape');
          if (u >= 0xd800 && u <= 0xdbff) {
            if (data[i + 6] !== 0x5c || data[i + 7] !== 0x75) throw new Error('a string holds an unpaired surrogate escape');
            const w = hex4(i + 8);
            if (!(w >= 0xdc00 && w <= 0xdfff)) throw new Error('a string holds an unpaired surrogate escape');
            i += 12;
          } else i += 6;
          continue;
        }
        if (e === undefined || !ESCAPES.has(e)) throw new Error('a string holds an invalid escape');
        i += 2;
        continue;
      }
      i++;
    }
  };
  const isNumberByte = (c) => (c >= 0x30 && c <= 0x39) || c === 0x2b || c === 0x2d || c === 0x2e || c === 0x65 || c === 0x45;
  const number = () => {
    const start = i;
    while (i < n && isNumberByte(data[i])) i++;
    const token = data.subarray(start, i).toString('latin1');
    if (!/^[0-9]+$/.test(token) || (token.length > 1 && token[0] === '0') || token.length > 16 || BigInt(token) >= 2n ** 53n) {
      throw new Error(`${brief(token, 32)} is not an integer in [0, 2^53)`);
    }
  };
  const startsWith = (lit) => data.subarray(i, i + lit.length).toString('latin1') === lit;
  // Iterative: a stack of the open containers, each object with its field names.
  const stack = [];
  const field = (names) => {
    if (i >= n || data[i] !== 0x22) malformed();
    const k = string();
    if (names.has(k)) throw new Error(`field ${brief(k)} appears twice`);
    names.add(k);
    ws();
    if (i >= n || data[i] !== 0x3a) malformed();
    i++;
    ws();
  };
  ws();
  for (;;) {
    // A value at i.
    if (i >= n) malformed();
    const c = data[i];
    let opened = false;
    if (c === 0x7b || c === 0x5b) {
      if (stack.length >= MAX_JSON_DEPTH) throw new Error(`the JSON nests deeper than ${MAX_JSON_DEPTH} levels`);
      i++;
      ws();
      if (c === 0x7b) {
        stack.push(new Set());
        if (i < n && data[i] === 0x7d) { i++; stack.pop(); } else { field(stack[stack.length - 1]); opened = true; }
      } else {
        stack.push(null);
        if (i < n && data[i] === 0x5d) { i++; stack.pop(); } else opened = true;
      }
      if (opened) continue;
    } else if (c === 0x22) string();
    else if ((c >= 0x30 && c <= 0x39) || c === 0x2b || c === 0x2d || c === 0x2e) number();
    else if (startsWith('true')) i += 4;
    else if (startsWith('false')) i += 5;
    else if (startsWith('null')) i += 4;
    else malformed();
    // After a value: close containers or go on to the next element.
    let next = false;
    while (!next) {
      ws();
      if (stack.length === 0) {
        if (i !== n) throw new Error('the JSON has text after its value');
        return text;
      }
      const top = stack[stack.length - 1];
      if (i < n && data[i] === 0x2c) {
        i++;
        ws();
        if (top !== null) field(top);
        next = true;
      } else if (i < n && data[i] === (top === null ? 0x5d : 0x7d)) {
        i++;
        stack.pop();
      } else malformed();
    }
  }
}

// JSON text or bytes, read once checkJsonText has passed it.
export function parseJson(input) {
  return JSON.parse(checkJsonText(input));
}

// Read a descriptor from JSON text or bytes, refusing what checkJsonText and
// checkDescriptor refuse.
export function parseDescriptor(input) {
  const d = parseJson(input);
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
export const MAX_HRP_CHARS = 83;
export const MAX_ADDRESS_CHARS = 90;
export const V1_ADDRESS_REST = 60;

// A chain's prefix, as BIP173 gives it: 1 to 83 characters, each US-ASCII 33
// to 126 and none an upper-case letter, and the version 1 address it spells
// (the prefix and 60 more characters) at most 90 characters.
export function checkHrp(hrp) {
  const chars = [...hrp];
  if (chars.length < 1 || chars.length > MAX_HRP_CHARS
      || chars.some((c) => c.codePointAt(0) < 33 || c.codePointAt(0) > 126 || (c >= 'A' && c <= 'Z'))) {
    throw new Error(`bech32_hrp ${JSON.stringify(brief(hrp, 32))} is not 1 to ${MAX_HRP_CHARS} characters of US-ASCII 33 to 126 in lower case (BIP173)`);
  }
  if (chars.length + V1_ADDRESS_REST > MAX_ADDRESS_CHARS) {
    throw new Error(`bech32_hrp ${JSON.stringify(brief(hrp, 32))} spells an address of ${chars.length + V1_ADDRESS_REST} characters, past BIP173's ${MAX_ADDRESS_CHARS}`);
  }
}

export function segwitV1Address(hrp, program) {
  checkHrp(hrp);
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
      setOwn(leaves, name, { hash: hex(h), data: hex(data) });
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
    const leaf = { hash: hex(h) };
    if (kind === 'tapscript') leaf.script = hex(script);
    setOwn(leaves, name, leaf);
    return [h, [[name, []]]];
  };
  const [root, paths] = walk(m.tree);
  const first = new Map();
  for (const [name, version, script] of scripts) {
    const key = `${version}:${script}`;
    if (first.has(key)) {
      throw new Error(`leaves ${first.get(key)} and ${name} are one script at one leaf version`);
    }
    first.set(key, name);
  }
  const internal = unhex(m.internal_key, 32);
  const tweak = tagged('TapTweak/elements', concat(internal, root));
  const q = add(liftX(big(internal)), mul(big(tweak) % N, G));
  const outputKey = bytes32(q[0]);
  const parity = Number(q[1] & 1n);
  const versions = new Map(scripts.map(([n, v]) => [n, v]));
  for (const [name, path] of paths) {
    leaves[name].control_block = hex(concat([versions.get(name) | parity], internal, ...path));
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
  for (const c of descriptor.chains) {
    setOwn(address, c.name, segwitV1Address(c.bech32_hrp, unhex(x.output_key, 32)));
  }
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
