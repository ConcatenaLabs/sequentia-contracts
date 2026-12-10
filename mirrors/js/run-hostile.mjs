// Answers one case of the hostile vectors (docs/descriptor-vectors/hostile.json)
// on one line, as JSON, and the most steps any of its readings took:
// `node run-hostile.mjs <kind> <index> [limit]`, where limit names a stated
// limit to switch off. The tests run it in a child process under the file's
// time and memory limits.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as A from './sequentia-address.mjs';
import * as S from './sequentia-simplicity.mjs';

export const VECTORS = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'docs', 'descriptor-vectors', 'hostile.json');

const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

// Compact JSON with sorted keys.
const canonical = (v) => {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v !== null && typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
};

export function answer(kind, c) {
  try {
    switch (kind) {
      case 'types': return { leaves: A.leafCount(A.parseType(c.type)) };
      case 'programs': {
        const nodes = S.decode(Uint8Array.from(Buffer.from(c.program, 'base64')));
        return { cmr: S.root(nodes), cost_milli: S.costMilli(S.costProgram(nodes)),
          witness_nodes: S.witnessNodes(nodes).map((n) => S.structureBrief(n.target)) };
      }
      case 'descriptors': A.checkDescriptor(c.descriptor); return { read: true };
      case 'spends': {
        A.checkDescriptor(c.descriptor);
        let leaf; let values;
        try {
          [leaf, values] = A.walkStack(c.descriptor, {}, {}, c.stack.map(bytes));
        } catch (e) {
          return { fails: e.message };
        }
        return { leaf, values_sha256: createHash('sha256').update(canonical(values)).digest('hex') };
      }
      case 'pruned': return { cost_milli: A.prunedCost(bytes(c.witness), Uint8Array.from(Buffer.from(c.program, 'base64'))) };
      case 'words': {
        let w = S.ty('+', S.UNIT, S.UNIT);
        for (let i = 0; i < c.log; i++) w = S.ty('*', w, w);
        return { brief: S.structureBrief(w) };
      }
      default: throw new TypeError(`no kind ${kind}`);
    }
  } catch (e) {
    if (e instanceof TypeError) throw e;
    return { refused: e.message };
  }
}

// The answer the vector gives for a case.
export const expected = (kind, c) => {
  if (kind === 'types') return c.refused !== undefined ? { refused: c.refused } : { leaves: c.leaves };
  if (kind === 'words') return { brief: c.brief };
  return c.answer;
};

// A refusal holds the vector's phrase; anything else is equal field by field.
export function agrees(got, want) {
  for (const k of ['refused', 'fails']) {
    if (want[k] !== undefined) return typeof got[k] === 'string' && got[k].includes(want[k]);
  }
  return Object.entries(want).every(([k, v]) => JSON.stringify(got[k]) === JSON.stringify(v));
}

// Whether an answer is a refusal by a stated limit.
export const overALimit = (want) => ['refused', 'fails'].some((k) => (want[k] ?? '').includes('over the limit'));

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [kind, i, off] = process.argv.slice(2);
  if (off) off.split(',').forEach((n) => S.LIMITS_OFF.add(n));
  const c = JSON.parse(readFileSync(VECTORS, 'utf8'))[kind][Number(i)];
  console.log(`HOSTILE-ANSWER ${JSON.stringify(answer(kind, c))}`);
  console.log(`HOSTILE-STEPS ${S.MOST_STEPS.steps}`);
}
