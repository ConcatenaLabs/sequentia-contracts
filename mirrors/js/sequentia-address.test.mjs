// Checks the JavaScript mirror against every template's golden vectors, and
// against the refusals every reader must make (mirrors/fixtures/refusals.json).
//   node --test mirrors/js/sequentia-address.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  derive, templateHash, segwitV1Address, parseDescriptor, parseJson, tagged, paramBytes, model, scriptNum,
  checkDescriptor,
} from './sequentia-address.mjs';
import { createHash } from 'node:crypto';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const fixtures = join(root, 'mirrors', 'fixtures');
const read = (p) => readFileSync(p, 'utf8');

const descriptorDirs = () => [join(root, 'templates'), fixtures]
  .flatMap((base) => readdirSync(base).map((d) => join(base, d)))
  .filter((d) => existsSync(join(d, 'descriptor.json')))
  .sort();

test('every template and fixture agrees with its golden vectors', () => {
  const dirs = descriptorDirs();
  assert.ok(dirs.some((d) => d.endsWith('one_key_exit')));
  for (const dir of dirs) {
    const d = parseDescriptor(read(join(dir, 'descriptor.json')));
    const v = JSON.parse(read(join(dir, 'vectors.json')));
    assert.equal(templateHash(d.template), d.template_hash, dir);
    assert.equal(v.template_hash, d.template_hash, dir);
    assert.equal(v.vectors, d.descriptor, dir);
    if (d.descriptor === 1) assert.equal(v.cmr, d.template.program.cmr, dir);
    for (const c of v.addresses) {
      const got = derive(d, c.params, c.slots ?? {});
      const want = Object.fromEntries(Object.keys(got).map((k) => [k, c[k]]));
      assert.deepEqual(got, want, `${dir}: ${c.name}`);
      const rest = Object.keys(c).filter((k) => !(k in got)).sort();
      assert.deepEqual(rest, d.descriptor === 1 ? ['name', 'params'] : ['name', 'params', 'slots'], dir);
    }
  }
});

test('the staker fee templates and the script they pay', () => {
  const drip = parseDescriptor(read(join(root, 'templates', 'seqdex_fee_drip', 'descriptor.json')));
  const spk = derive(drip, { DRIP_DENOM: '00000000000005a0' }, {}).script_pubkey;
  assert.equal(spk, '5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c');
  const digest = createHash('sha256').update(Buffer.from(spk, 'hex')).digest('hex');
  for (const [name, version, hash] of [
    ['seqdex_order_4', 4, '2dcfaa14368dd11d685fa6bcfd21a3d19828a8714c606b6027942a776c53fc67'],
    ['seqdex_pool_3', 3, 'cc8fb0cdf5cee41e10886c99d20bd2c3c021bd65b148ac885cf8a2c4de97c779'],
    ['seqdex_round_order_2', 2, '93541f33d595e17cbe575af174e63c3375c22a7cda05d963cd721266443f0848'],
  ]) {
    const d = parseDescriptor(read(join(root, 'templates', name, 'descriptor.json')));
    assert.deepEqual([d.template.version, d.template_hash], [version, hash], name);
    const vectors = JSON.parse(read(join(root, 'templates', name, 'vectors.json')));
    assert.equal(vectors.addresses[0].params.FEE_SCRIPT, digest);
    assert.equal(vectors.addresses[0].params.FEE_BPS, '0000000000000005');
  }
});

test('the perpetuals liquidation clock and auxiliary escrow', () => {
  for (const [name, hash, fields] of [
    ['seqdex_perp_liq_init_clock', '3bca869b2b2f19c71945f7e6dbc5c4116e767eca2a67f11c0c035118b828e599',
      'VAULT_TOKEN_ASSET VAULT_ID FUNDING_EPOCH ANCHOR_CMR PRINCIPAL_CMR_SET_HASH CONTEST_CLOCK_CMR '
      + 'X_T WT_T_1 WT_T_2 WT_T_3 MIN_T0 MATURED'],
    ['seqdex_perp_aux_escrow', '75dd4bb9660d0a4762a588b6531428390076570fea1a537542ce1546d85806b9',
      'VAULT_TOKEN_ASSET VAULT_ID FUNDING_EPOCH ANCHOR_CMR PRINCIPAL_CMR_SET_HASH AUX_ASSET X_T X_L'],
  ]) {
    const d = parseDescriptor(read(join(root, 'templates', name, 'descriptor.json')));
    assert.deepEqual([d.template.version, d.template_hash], [1, hash], name);
    for (const c of JSON.parse(read(join(root, 'templates', name, 'vectors.json'))).addresses) {
      const values = { ...c.params, ...c.slots };
      const data = fields.split(' ').map((f) => values[f]).join('');
      assert.equal(derive(d, c.params, c.slots).leaves.terms.data, data, name);
    }
  }
});

test('bech32m matches BIP350', () => {
  const program = Buffer.from('751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6', 'hex');
  assert.equal(segwitV1Address('bc', program),
    'bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y');
});

test('a version 1 template is its version 2 tree', () => {
  const v1 = JSON.parse(read(join(root, 'templates', 'one_key', 'vectors.json'))).addresses;
  const v2 = JSON.parse(read(join(fixtures, 'one_key_as_v2', 'vectors.json'))).addresses;
  assert.equal(v1.length, v2.length);
  v1.forEach((a, i) => {
    const b = v2[i];
    assert.deepEqual(a.params, b.params);
    assert.deepEqual(a.address, b.address);
    assert.equal(a.data_leaf, b.leaves.params.hash);
    assert.equal(a.program_leaf, b.leaves.program.hash);
    assert.equal(a.param_bytes, b.leaves.params.data);
  });
});

function applyEdit(doc, op) {
  let target = doc;
  for (const k of op.at.slice(0, -1)) target = target[k];
  const last = op.at[op.at.length - 1];
  if ('set' in op) {
    // A plain assignment of "__proto__" would set the prototype; define it.
    Object.defineProperty(target, last, { value: op.set, enumerable: true, writable: true, configurable: true });
  } else if ('delete' in op) {
    if (Array.isArray(target)) target.splice(last, 1);
    else delete target[last];
  } else if ('append' in op) target[last].push(op.append);
  else if ('suffix' in op) target[last] += op.suffix;
  else if ('repeat' in op) target[last] = op.repeat.repeat(op.times);
  else throw new Error(`unknown edit ${JSON.stringify(op)}`);
}

// A case's base: a template directory's descriptor.json, or the file named.
const basePath = (c) => (c.base.endsWith('.json') ? join(root, c.base) : join(root, c.base, 'descriptor.json'));
const isV3 = (c) => c.base.endsWith('.json');
const RUST_READER = 'read by the Rust reader alone';

function refusalText(c) {
  let text = read(basePath(c));
  if (c.text) {
    for (const [from, to] of c.text) {
      assert.ok(text.includes(from), `${c.name}: ${from}`);
      text = text.replace(from, to);
    }
    return text;
  }
  const d = JSON.parse(text);
  for (const op of c.edit) applyEdit(d, op);
  if (c.reseal !== false) d.template_hash = templateHash(d.template);
  return JSON.stringify(d, null, 2);
}

test('every refusal is made, for its reason', () => {
  const { cases } = JSON.parse(read(join(fixtures, 'refusals.json')));
  assert.ok(cases.length > 50);
  for (const c of cases) {
    const text = refusalText(c);
    if (isV3(c)) {
      // Version 3 is the Rust reader's: this reader refuses every such file,
      // at the lexical layer if its text breaks the rule there, else by
      // naming the Rust reader.
      let msg = '';
      try {
        parseDescriptor(text);
      } catch (e) {
        msg = e.message;
      }
      assert.ok(msg.includes(RUST_READER) || (msg && msg.includes(c.expect)), `${c.name}: ${msg || 'ACCEPTED'}`);
      continue;
    }
    if (c.accept) {
      parseDescriptor(text);
      continue;
    }
    let error;
    try {
      const d = parseDescriptor(text);
      if (!c.derive) throw new Error(`${c.name}: ACCEPTED`);
      derive(d, c.derive.params, c.derive.slots);
      throw new Error(`${c.name}: derived`);
    } catch (e) {
      error = e.message;
    }
    assert.ok(error.includes(c.expect), `${c.name}: ${error}`);
  }
});

// mirrors/fixtures/lexical.json: the lexical rule, on the file's bytes.
const lexicalBytes = (c) => {
  if (c.hex !== undefined) return Buffer.from(c.hex, 'hex');
  const r = c.recipe;
  const total = r.total - r.prefix.length - r.suffix.length;
  return Buffer.concat([Buffer.from(r.prefix), Buffer.from(r.fill.repeat(total)), Buffer.from(r.suffix)]);
};

// Compact JSON with sorted keys.
const sorted = (v) => {
  if (Array.isArray(v)) return `[${v.map(sorted).join(',')}]`;
  if (v !== null && typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${sorted(v[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
};

test('every lexical case is answered as the rule says', () => {
  const { cases } = JSON.parse(read(join(fixtures, 'lexical.json')));
  assert.ok(cases.length > 70);
  for (const c of cases) {
    const data = lexicalBytes(c);
    let got;
    try {
      got = { value: parseJson(data) };
    } catch (e) {
      assert.ok(e instanceof Error && !(e instanceof SyntaxError), `${c.name}: ${e}`);
      got = { refused: e.message };
    }
    if (c.refused !== undefined) {
      assert.ok(got.refused !== undefined && got.refused.includes(c.refused), `${c.name}: ${JSON.stringify(got)}`);
      assert.ok(got.refused.length < 200, c.name);
    } else if (c.value_sha256 !== undefined) {
      assert.equal(createHash('sha256').update(sorted(got.value)).digest('hex'), c.value_sha256, c.name);
    } else {
      assert.deepEqual(got.value, c.value, c.name);
    }
  }
});

test('a version 3 file names the Rust reader', () => {
  assert.throws(() => parseDescriptor(read(join(root, 'templates', 'one_key', 'descriptor.v3.json'))), new RegExp(RUST_READER));
});

test('every entry reads the version before anything else', () => {
  // No template at all, and a number no descriptor may hold: the version is
  // what each entry reads first.
  const bare = { descriptor: 3 };
  const odd = { descriptor: 3, template: { n: 1.5 } };
  assert.throws(() => model(bare), new RegExp(RUST_READER));
  assert.throws(() => checkDescriptor(odd), new RegExp(RUST_READER));
  assert.throws(() => derive(bare, {}), new RegExp(RUST_READER));
});

test('model takes versions 1 and 2 only', () => {
  // A version 3 object handed to model() directly, not through parseDescriptor().
  const d = { descriptor: 3, template: { internal_key: '00'.repeat(32), params: [], slots: [], budget: {}, tree: { leaf: 'd', data: [] }, paths: [] } };
  assert.throws(() => model(d), new RegExp(RUST_READER));
});

const X_OF_G = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const oneKey = () => JSON.parse(read(join(root, 'templates', 'one_key', 'descriptor.json')));
const resealed = (edit) => {
  const d = oneKey();
  edit(d.template);
  d.template_hash = templateHash(d.template);
  return d;
};

test('a version 1 key path must be declared', () => {
  const PK = { PK: X_OF_G };
  assert.throws(() => derive(resealed((t) => { t.internal_key = X_OF_G; }), PK), /no key path/);
  derive(resealed((t) => {
    t.internal_key = X_OF_G;
    t.key_path = 'cooperative';
    t.paths.push({ name: 'cooperative', who: 'the holder of the internal key',
      effect: 'Spends the output into any transaction that key signs.' });
  }), PK);
  assert.throws(() => derive(resealed((t) => { t.internal_key = X_OF_G; t.key_path = 'cooperative'; }), PK), /paths/);
});

test('a number inside a string is text, not a number', () => {
  const text = read(join(root, 'templates', 'one_key', 'descriptor.json'));
  parseDescriptor(text.replace('"transaction": "', '"transaction": "9007199254740993 1.5 -2 \\" '));
});

test('hex with trailing junk is refused', () => {
  const d = resealed(() => {});
  for (const bad of [X_OF_G + 'zz', X_OF_G + '0', X_OF_G.toUpperCase(), X_OF_G.slice(0, -2), X_OF_G.slice(0, 62) + 'zz']) {
    assert.throws(() => derive(d, { PK: bad }), /hex|bytes/, bad);
  }
});

const unsortedRoot = (node, leaves) => (node.kind === 'branch'
  ? tagged('TapBranch/elements', Buffer.concat([unsortedRoot(node.a, leaves), unsortedRoot(node.b, leaves)]))
  : Buffer.from(leaves[node.name].hash, 'hex'));

test('the vectors catch an unsorted branch and a dropped parity', () => {
  for (const dir of descriptorDirs()) {
    const d = parseDescriptor(read(join(dir, 'descriptor.json')));
    const v = JSON.parse(read(join(dir, 'vectors.json')));
    if (d.descriptor === 1) {
      let wrong = 0;
      for (const c of v.addresses) {
        const leaf = Buffer.from(tagged('TapData', paramBytes(d.template, c.params))).toString('hex');
        const unsorted = Buffer.from(tagged('TapBranch/elements', Buffer.from(leaf + c.program_leaf, 'hex'))).toString('hex');
        if (unsorted !== c.merkle_root) wrong++;
      }
      assert.ok(wrong >= 2, `${dir}: ${wrong}`);
      continue;
    }
    const tree = model(d).tree;
    if (tree.kind === 'branch') {
      const wrong = v.addresses.filter((c) => Buffer.from(unsortedRoot(tree, c.leaves)).toString('hex') !== c.merkle_root);
      assert.ok(wrong.length >= 2, dir);
    }
    const odd = v.addresses.filter((c) => c.output_key_parity === 1);
    if (d.template.params.length > 0 || d.template.slots.length > 0) {
      assert.ok(odd.length > 0, dir);
    }
    for (const c of odd) {
      for (const leaf of Object.values(c.leaves)) {
        if (leaf.control_block) assert.equal(parseInt(leaf.control_block.slice(0, 2), 16) & 1, 1);
      }
    }
  }
});

test('a script number is minimal', () => {
  assert.equal(Buffer.from(scriptNum(0n)).toString('hex'), '00');
  assert.equal(Buffer.from(scriptNum(16n)).toString('hex'), '60');
  assert.equal(Buffer.from(scriptNum(17n)).toString('hex'), '0111');
  assert.equal(Buffer.from(scriptNum(0x80n)).toString('hex'), '028000');
  assert.equal(Buffer.from(scriptNum(0x400002n)).toString('hex'), '03020040');
});

test('the pool split table hash and payouts agree with their vectors', async () => {
  const { poolSplitTable, poolSplitPayouts } = await import('./sequentia-address.mjs');
  const t = JSON.parse(read(join(root, 'templates', 'pool_split', 'tables.json')));
  assert.ok(t.entries.length > 0 && t.payouts.length > 0);
  for (const e of t.entries) {
    const rows = e.rows.map((r) => [Buffer.from(r.script, 'hex'), r.numerator]);
    assert.equal(poolSplitTable(rows).toString('hex'), e.table, e.name);
  }
  for (const p of t.payouts) {
    const run = () => poolSplitPayouts(p.numerators, p.denom, p.withhold_cap_bp, p.collected, p.withheld);
    if (p.refused) assert.throws(run, new RegExp(p.refused), p.name);
    else assert.deepEqual(run().map(String), p.outputs, p.name);
  }
});

test('the Pignus vault liquidation rule agrees with its vectors', async () => {
  const m = await import('./sequentia-address.mjs');
  const v = JSON.parse(read(join(root, 'templates', 'pignus_vault', 'rules.json')));
  for (const k of ['healthy', 'max_seizure', 'max_repay', 'liquidation']) assert.ok(v[k].length > 0, k);
  for (const e of v.healthy) {
    assert.equal(m.pignusVaultHealthy(e.collateral, e.debt, e.price, e.precision, e.liq_bp), e.healthy, e.name);
  }
  for (const e of v.max_seizure) {
    assert.equal(String(m.pignusVaultMaxSeizure(e.repaid, e.price, e.precision, e.bonus_bp)), e.max_seizure, e.name);
  }
  for (const e of v.max_repay) {
    assert.equal(String(m.pignusVaultMaxRepay(e.collateral, e.debt, e.price, e.precision, e.target_bp, e.bonus_bp)),
      e.max_repay, e.name);
  }
  for (const e of v.liquidation) {
    const run = () => m.pignusVaultLiquidation({ collateral: e.collateral, debt: e.debt, lastTime: e.last_time,
      time: e.time, price: e.price, precision: e.precision, liqBp: e.liq_bp, targetBp: e.target_bp,
      bonusBp: e.bonus_bp, paid: e.paid, kept: e.kept, matured: e.matured });
    if (e.refused) {
      assert.throws(run, (err) => err.message === e.refused, e.name);
    } else {
      const out = run();
      assert.deepEqual({ repaid: String(out.repaid), seized: String(out.seized), closes: out.closes,
        debt_after: String(out.debtAfter), last_time_after: out.lastTimeAfter }, e.result, e.name);
    }
  }
});

test('the oracle bond rules agree with their vectors', async () => {
  const m = await import('./sequentia-address.mjs');
  const v = JSON.parse(read(join(root, 'templates', 'oracle_bond', 'rules.json')));
  assert.deepEqual(v.reasons, m.ORACLE_BOND_REASONS);
  assert.equal(v.burn_script, Buffer.from(m.ORACLE_BOND_BURN_SCRIPT).toString('hex'));
  const h = (x) => new Uint8Array(Buffer.from(x, 'hex'));
  const seen = new Set();
  for (const c of v.conflict) {
    const got = m.oracleBondConflict(h(c.bonded), h(c.m1), h(c.s1), h(c.m2), h(c.s2));
    assert.equal(got, c.reason, c.name);
    assert.equal(got === null, c.conflict, c.name);
    seen.add(got ?? 'conflict');
  }
  assert.deepEqual([...seen].sort(), [...m.ORACLE_BOND_REASONS, 'conflict'].sort());
  for (const d of v.digests) {
    const got = m.oracleBondDigest(d.kind, d.genesis, d.txid, d.vout, d.dest);
    assert.equal(Buffer.from(got).toString('hex'), d.digest, d.name);
    assert.ok(m.bip340Verify(h(d.key), got, h(d.signature)), d.name);
    const flipped = h(d.signature);
    flipped[63] ^= 1;
    assert.ok(!m.bip340Verify(h(d.key), got, flipped), d.name);
  }
  for (const b of v.burn) assert.equal(String(m.oracleBondBurnMin(b.bond)), b.burn_min);
  const a = JSON.parse(read(join(root, 'vectors', 'attestations.json')));
  for (const c of a.v2) assert.ok(m.bip340Verify(h(c.key), h(c.digest), h(c.signature)), c.name);
});

test('the capped sale allocation tree and payment agree with their vectors', async () => {
  const m = await import('./sequentia-address.mjs');
  const v = JSON.parse(read(join(root, 'templates', 'capped_sale', 'allocations.json')));
  assert.equal(v.depth, m.CAPPED_SALE_DEPTH);
  assert.ok(v.trees.length > 0 && v.payments.length > 0 && v.refusals.length > 0);
  const ents = (xs) => xs.map((x) => [Buffer.from(x.key, 'hex'), BigInt(x.cap), BigInt(x.bought)]);
  for (const t of v.trees) {
    const e = ents(t.entries);
    assert.equal(m.cappedSaleRoot(e).toString('hex'), t.root, t.name);
    for (const p of t.proofs) {
      assert.equal(m.cappedSaleLeaf(...e[p.index]).toString('hex'), p.leaf, t.name);
      const got = m.cappedSaleProof(e, p.index).map(([s, l]) => ({ sibling: s.toString('hex'), sibling_is_left: l }));
      assert.deepEqual(got, p.proof, t.name);
    }
  }
  for (const p of v.payments) assert.equal(String(m.cappedSalePayment(p.amount, p.num, p.den)), p.payment);
  for (const r of v.refusals) assert.throws(() => m.cappedSaleRoot(ents(r.entries)), new RegExp(r.reason), r.name);
  for (const r of v.payment_refusals) assert.throws(() => m.cappedSalePayment(r.amount, r.num, r.den), new RegExp(r.reason));
});

test('chain and leaf named __proto__ appear in derived maps', () => {
  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const v = JSON.parse(read(join(root, 'templates', 'one_key_exit', 'vectors.json'))).addresses[0];
  const loadExit = () => JSON.parse(read(join(root, 'templates', 'one_key_exit', 'descriptor.json')));

  // Chain named __proto__ (v1 and v2).
  const v1 = oneKey();
  v1.chains[0].name = '__proto__';
  const d1 = parseDescriptor(JSON.stringify(v1));
  const got1 = derive(d1, { PK: X_OF_G });
  const want1 = JSON.parse(read(join(root, 'templates', 'one_key', 'vectors.json'))).addresses[0].address['sequentia-testnet'];
  assert.ok(hasOwn(got1.address, '__proto__'), 'v1 address missing own __proto__');
  assert.equal(got1.address['__proto__'], want1);

  // Chain + Simplicity leaf named __proto__.
  const dSim = loadExit();
  dSim.chains[0].name = '__proto__';
  dSim.template.tree.branch[0].branch[0].leaf = '__proto__';
  dSim.template.paths[0].leaf = '__proto__';
  dSim.template_hash = templateHash(dSim.template);
  const gotSim = derive(parseDescriptor(JSON.stringify(dSim)), v.params, v.slots);
  assert.ok(hasOwn(gotSim.address, '__proto__'), 'v2 address missing own __proto__');
  assert.equal(gotSim.address['__proto__'], v.address['sequentia-testnet']);
  assert.ok(hasOwn(gotSim.leaves, '__proto__'), 'simplicity leaf missing own __proto__');
  assert.deepEqual(gotSim.leaves['__proto__'], v.leaves.spend);

  // Tapscript leaf named __proto__.
  const dTap = loadExit();
  dTap.template.tree.branch[1].leaf = '__proto__';
  dTap.template.paths[1].leaf = '__proto__';
  dTap.template_hash = templateHash(dTap.template);
  const gotTap = derive(parseDescriptor(JSON.stringify(dTap)), v.params, v.slots);
  assert.ok(hasOwn(gotTap.leaves, '__proto__'), 'tapscript leaf missing own __proto__');
  assert.deepEqual(gotTap.leaves['__proto__'], v.leaves.exit);

  // Data leaf named __proto__.
  const dData = loadExit();
  dData.template.tree.branch[0].branch[1].leaf = '__proto__';
  dData.template_hash = templateHash(dData.template);
  const gotData = derive(parseDescriptor(JSON.stringify(dData)), v.params, v.slots);
  assert.ok(hasOwn(gotData.leaves, '__proto__'), 'data leaf missing own __proto__');
  assert.deepEqual(gotData.leaves['__proto__'], v.leaves.params);
});

test('brief does not split a surrogate pair in duplicate field diagnostics', () => {
  const key = 'a'.repeat(63) + '😀' + 'b';
  assert.throws(
    () => parseJson(`{"${key}":1,"${key}":2}`),
    (err) => err.message.includes('a'.repeat(63) + '😀...') && err.message.includes('appears twice'),
  );
});
