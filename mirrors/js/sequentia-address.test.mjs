// Checks the JavaScript mirror against every template's golden vectors, against
// version 3's vectors (docs/descriptor-vectors), and against the refusals and
// readable forms every reader must give (mirrors/fixtures/refusals.json).
//   node --test mirrors/js/sequentia-address.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  derive, templateHash, segwitV1Address, parseDescriptor, tagged, paramBytes, model, scriptNum,
  checkDescriptor, parseType, typeText, structure, valueBits, bitsValue, readableForm, stackSize,
  stackBudget, annexFor, prunedCost, walkStack, followStack,
} from './sequentia-address.mjs';
import * as S from './sequentia-simplicity.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const fixtures = join(root, 'mirrors', 'fixtures');
const read = (p) => readFileSync(p, 'utf8');

// Runs `code` (a function body over A, the address module, S, the Simplicity
// module, and args) in a child process, and fails when it gives no answer
// within `ms` milliseconds: a reader that hangs fails its test rather than
// stalling the run.
const within = (ms, what, code, args) => {
  const url = (f) => JSON.stringify(pathToFileURL(join(root, 'mirrors', 'js', f)).href);
  const script = `import * as A from ${url('sequentia-address.mjs')};
import * as S from ${url('sequentia-simplicity.mjs')};
import { readFileSync } from 'node:fs';
const args = JSON.parse(readFileSync(0, 'utf8'));
const run = () => { ${code} };
process.stdout.write(JSON.stringify(run()));`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script],
    { input: JSON.stringify(args), timeout: ms, encoding: 'utf8', maxBuffer: 1 << 28 });
  assert.ok(!r.error && r.status === 0, `${what}: no answer within ${ms} ms ${r.error ?? ''} ${r.stderr}`);
  return JSON.parse(r.stdout);
};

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
  const errors = within(60000, 'the refusal corpus', `
    return args.map((c) => {
      if (c.accept) { A.parseDescriptor(c.text); return null; }
      try {
        const d = A.parseDescriptor(c.text);
        if (!c.derive) return c.name + ': ACCEPTED';
        A.derive(d, c.derive.params, c.derive.slots);
        return c.name + ': derived';
      } catch (e) { return e.message; }
    });`, cases.map((c) => ({ ...c, text: refusalText(c) })));
  cases.forEach((c, i) => {
    if (!c.accept) assert.ok(errors[i].includes(c.expect), `${c.name}: ${errors[i]}`);
  });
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
    const wrong = v.addresses.filter((c) => Buffer.from(unsortedRoot(tree, c.leaves)).toString('hex') !== c.merkle_root);
    assert.ok(wrong.length >= 2, dir);
    const odd = v.addresses.filter((c) => c.output_key_parity === 1);
    assert.ok(odd.length > 0, dir);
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

test('every form', () => {
  const { forms } = JSON.parse(read(join(fixtures, 'refusals.json')));
  assert.ok(forms.length > 20);
  for (const c of forms) {
    const d = parseDescriptor(refusalText(c));
    assert.equal(readableForm(d, c.leaf, c.values ?? null), c.expect, c.name);
  }
});

const vectors3 = (name) => JSON.parse(read(join(root, 'docs', 'descriptor-vectors', name)));
const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

test('version 3: the re-seals keep their version 2 outputs', () => {
  const dirs = readdirSync(join(root, 'templates')).map((d) => join(root, 'templates', d))
    .filter((d) => existsSync(join(d, 'descriptor.v3.json')));
  assert.equal(dirs.length, 9);
  for (const dir of dirs) {
    const d = parseDescriptor(read(join(dir, 'descriptor.v3.json')));
    const v = JSON.parse(read(join(dir, 'vectors.v3.json')));
    const old = JSON.parse(read(join(dir, 'vectors.json')));
    assert.equal(v.template_hash, d.template_hash, dir);
    v.addresses.forEach((c, i) => {
      const got = derive(d, c.params, c.slots);
      assert.deepEqual(got, Object.fromEntries(Object.keys(got).map((k) => [k, c[k]])), dir);
      for (const k of ['script_pubkey', 'address', 'output_key', 'merkle_root']) assert.deepEqual(got[k], old.addresses[i][k], dir);
    });
  }
});

test('version 3: types and values', () => {
  const v = vectors3('types.json');
  const got = within(5000, 'the types', `
    return {
      types: args.types.map((c) => { const t = A.parseType(c.type); const st = A.structure(t);
        return [A.leafCount(t), S.structureText(st), S.bitWidth(st)]; }),
      over: args.over_limit.map((t) => { try { A.parseType(t); return 'read'; } catch (e) { return e.message; } }),
    };`, v);
  v.types.forEach((c, i) => assert.deepEqual(got.types[i], [c.leaves, c.structure, c.bit_width], c.type));
  v.over_limit.forEach((t, i) => assert.ok(got.over[i].includes('over the limit of 65536'), `${t}: ${got.over[i]}`));
  for (const c of v.types) {
    const t = parseType(c.type);
    assert.equal(typeText(t), c.type);
    const st = structure(t);
    assert.equal(S.structureText(st), c.structure, c.type);
    assert.equal(S.bitWidth(st), c.bit_width, c.type);
    for (const x of c.values) {
      const b = valueBits(t, x.json);
      assert.equal(b.join(''), x.bits, c.type);
      assert.deepEqual(bitsValue(t, b), [x.json, b.length]);
    }
  }
  for (const bad of v.refused_types) assert.throws(() => parseType(bad), undefined, bad);
  for (const c of v.refused_values) assert.throws(() => valueBits(parseType(c.type), c.json), undefined, JSON.stringify(c));
});

test('version 3: programs', () => {
  const ps = vectors3('programs.json').programs;
  const answers = within(10000, 'the programs', `
    return args.map((p) => {
      try {
        const nodes = S.decode(Uint8Array.from(Buffer.from(p.program, 'base64')));
        return { root: S.root(nodes), cost: S.costMilli(S.costProgram(nodes)),
          types: S.witnessNodes(nodes).map((n) => S.structureBrief(n.target)) };
      } catch (e) { return { refused: e.message }; }
    });`, ps);
  ps.forEach((p, i) => {
    const a = answers[i];
    if (p.refused !== undefined) assert.ok(a.refused?.includes(p.refused), p.name);
    else assert.deepEqual(a, { root: p.cmr, cost: p.cost_milli, types: p.witness_nodes.map((w) => w.structure) }, p.name);
  });
  for (const p of ps) {
    const raw = Uint8Array.from(Buffer.from(p.program, 'base64'));
    if (p.refused !== undefined) {
      assert.throws(() => S.costProgram(S.decode(raw)), (e) => e.message.includes(p.refused), p.name);
      continue;
    }
    const nodes = S.decode(raw);
    assert.equal(S.root(nodes), p.cmr, p.name);
    assert.deepEqual(S.witnessNodes(nodes).map((n) => S.structureBrief(n.target)), p.witness_nodes.map((w) => w.structure));
    assert.equal(S.costMilli(S.costProgram(nodes)), p.cost_milli, p.name);
    assert.equal(Math.ceil(p.cost_milli / 1000), p.max_cost_wu);
    if (p.fail_at_zero_milli !== undefined) assert.equal(S.costMilli(nodes), p.fail_at_zero_milli, p.name);
  }
  assert.equal(ps[0].program, ps[1].program);
  assert.notDeepEqual(ps[0].witness_nodes, ps[1].witness_nodes);
});

const fixtureDescriptors = (v) => Object.fromEntries(v.descriptors.map((e) => [e.descriptor.template.name, e.descriptor]));

test('version 3: stacks and annexes', () => {
  for (const c of vectors3('stacks.json').cases) {
    const st = c.stack.map(bytes);
    const cost = prunedCost(st[0], st[1]);
    const wu = Math.ceil(cost / 1000);
    const annex = annexFor(st, wu);
    const full = annex ? [...st, annex] : st;
    assert.deepEqual(
      [stackSize(st), stackBudget(st), cost, wu, annex ? Buffer.from(annex).toString('hex') : null, stackSize(full), stackBudget(full)],
      [c.size, c.budget, c.cost_milli, c.cost_wu, c.annex, c.final_size, c.final_budget], c.name,
    );
  }
});

test('version 3: the walk', () => {
  const v = vectors3('walk.json');
  const ds = fixtureDescriptors(v);
  for (const d of Object.values(ds)) checkDescriptor(d);
  for (const c of v.cases) {
    const st = c.stack.map(bytes);
    if (c.reads.fails !== undefined) {
      assert.throws(() => walkStack(ds[c.descriptor], c.params, c.slots, st), undefined, c.name);
    } else {
      const [leaf, values] = walkStack(ds[c.descriptor], c.params, c.slots, st);
      assert.deepEqual({ leaf, values }, c.reads, c.name);
    }
  }
});

const UNIT_PART = 'the reading needs a value from a part that is unit in the spend';

test('version 3: continues', () => {
  const v = vectors3('continues.json');
  const ds = fixtureDescriptors(v);
  for (const c of v.cases) {
    const got = followStack(ds[c.descriptor], c.params, c.slots, c.stack.map(bytes), c.outputs);
    if (c.next.unknown !== undefined) {
      assert.ok(got.unknown !== undefined, c.name);
      if (c.next.unknown.includes(UNIT_PART)) assert.ok(got.unknown.includes(UNIT_PART), c.name);
    }
    else assert.deepEqual(got, c.next, c.name);
  }
});

// docs/descriptor-vectors/hostile.json: each case is answered by
// run-hostile.mjs in a child process under the shell's `ulimit -v` (the
// file's memory limit) and killed at its time limit, so that a blow-up is a
// failed test and not a stuck or killed run.
// A case run with a stated limit off is given OFF_SECONDS: the step budget
// stops a runaway only after as many steps as four of the largest honest
// readings take.
const OFF_SECONDS = 120;
const runHostile = (H, v, kind, i, off) => {
  const runner = join(root, 'mirrors', 'js', 'run-hostile.mjs');
  const name = `${kind} ${v[kind][i].name ?? `log ${v[kind][i].log}`}`;
  const secs = off ? OFF_SECONDS : v.limits.seconds;
  const r = spawnSync('sh', ['-c', `ulimit -v ${v.limits.memory_mb * 1024} && exec "$0" "$@"`, process.execPath, runner, kind, String(i), ...(off ? [off] : [])],
    { encoding: 'utf8', timeout: secs * 1000, maxBuffer: 1 << 24 });
  assert.ok(!r.error, `${name}: no answer within ${secs} s`);
  const lines = r.stdout.split('\n');
  const line = lines.find((l) => l.startsWith('HOSTILE-ANSWER '));
  assert.ok(line, `${name}: no answer (exit ${r.status}): over ${v.limits.memory_mb} MB? ${r.stderr.slice(-300)}`);
  const steps = Number(lines.find((l) => l.startsWith('HOSTILE-STEPS ')).split(' ')[1]);
  return [JSON.parse(line.slice('HOSTILE-ANSWER '.length)), steps, name];
};

test('every hostile vector is answered within its limits', async () => {
  const H = await import('./run-hostile.mjs');
  const v = JSON.parse(read(H.VECTORS));
  let most = 0;
  for (const kind of ['types', 'programs', 'descriptors', 'spends', 'pruned', 'words']) {
    v[kind].forEach((c, i) => {
      const [got, steps, name] = runHostile(H, v, kind, i);
      const want = H.expected(kind, c);
      assert.ok(H.agrees(got, want), `${name}: ${JSON.stringify(got)}`);
      if (!H.overALimit(want)) most = Math.max(most, steps);
    });
  }
  console.log(`most steps of a vector within the stated limits: ${most}; budget ${S.STEP_BUDGET}`);
  assert.ok(4 * most <= S.STEP_BUDGET);
});

// What stops each limit's vector in this reader when the limit is off: the
// step budget, the depth gauge, or nothing at all (null: it is read in
// bounded time, nothing growing with what the limit bounds).
// A case whose reading is bounded by its witness bits may also be read whole
// with these limits off; the time and memory of the child process are the
// bound.
const READ_OR_HELD = ['leaves,nodes'];
const HELD = {
  'leaves,nodes': 'steps, over the limit of',
  nodes: 'steps, over the limit of',
  levels: 'levels, over the limit of 64',
  depth: null,
  width: null,
};

test('each limit switched off is held by the budget or the gauge', async () => {
  const H = await import('./run-hostile.mjs');
  const v = JSON.parse(read(H.VECTORS));
  for (const kind of ['types', 'programs', 'spends']) {
    v[kind].forEach((c, i) => {
      if (!c.limit) return;
      const [got, , name] = runHostile(H, v, kind, i, c.limit);
      const held = HELD[c.limit];
      const read = READ_OR_HELD.includes(c.limit) && got.leaf !== undefined;
      if (held) assert.ok(read || `${got.refused ?? ''}${got.fails ?? ''}`.includes(held), `${name} (${c.limit} off): ${JSON.stringify(got)}`);
      console.log(`${c.limit} off, ${name}: ${JSON.stringify(got).slice(0, 160)}`);
    });
  }
});

// A type shared at every level is never walked as a tree: comparing two such
// types visits each pair of parts once, and a part of no width is skipped
// without descending. Here, 2^40 units against the 2^40-bit word.
test('a shared type is compared and skipped in time', () => {
  const got = within(5000, 'narrows and read under', `
    const doubled = (t) => { for (let i = 0; i < 40; i++) t = S.ty('*', t, t); return t; };
    const units = doubled(S.UNIT);
    const word = doubled(S.ty('+', S.UNIT, S.UNIT));
    return [A.narrows(units, word), A.readUnder(A.parseType('()'), units, [], 0)];`, null);
  assert.deepEqual(got, [true, [null, 0]]);
});
