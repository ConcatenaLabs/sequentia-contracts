// Reaches the version 3 reader from JavaScript through its wasm module
// (crates/sequentia-contracts/examples/reader_wasm.rs, built for
// wasm32-unknown-unknown): one JSON request in, its JSON answer out
// (docs/descriptor.md, Reading version 3 from other languages).
//
//   node examples/reader.mjs <reader_wasm.wasm>
//
// Reads templates/one_key/descriptor.v3.json, derives its first vector's
// address, and walks the first spend of docs/descriptor-vectors/walk.json,
// checking each answer against the vectors.
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

const module = new WebAssembly.Module(readFileSync(process.argv[2]));
// The module's imports (wasm-bindgen's, through a dependency's random
// numbers, which the reader never draws) fail the call if one is ever used.
const imports = {};
for (const { module: m, name } of WebAssembly.Module.imports(module)) {
  imports[m] ??= {};
  imports[m][name] = () => { throw new Error(`the reader called its import ${m}.${name}`); };
}
const { memory, alloc, call: answer, release } = new WebAssembly.Instance(module, imports).exports;

function call(request) {
  const text = Buffer.from(JSON.stringify(request));
  const ptr = alloc(text.length);
  if (ptr === 0) throw new Error('the request is longer than the reader takes');
  new Uint8Array(memory.buffer, ptr, text.length).set(text);
  const at = answer(ptr, text.length);
  const len = new DataView(memory.buffer).getUint32(at, true);
  const out = JSON.parse(new TextDecoder().decode(new Uint8Array(memory.buffer, at + 4, len)));
  release(at);
  return out;
}

// A request past the limit gets no memory to be written into.
console.log('alloc past 2 MiB:', alloc(2 * 1024 * 1024 + 1) === 0 ? 'agrees' : 'DIFFERS');
const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const text = read('templates/one_key/descriptor.v3.json');
console.log('read:', JSON.stringify(call({ op: 'read', descriptor: text })));
const v = JSON.parse(read('templates/one_key/vectors.v3.json')).addresses[0];
// The address takes the prefix of the caller's network, here the testnet's.
const derived = call({ op: 'derive', descriptor: text, params: v.params, slots: v.slots, hrp: 'tb' }).established;
console.log('derive:', derived.address, derived.script_pubkey === v.script_pubkey ? 'agrees' : 'DIFFERS');
const walks = JSON.parse(read('docs/descriptor-vectors/walk.json'));
const c = walks.cases[0];
const d = walks.descriptors.find((x) => x.descriptor.template.name === c.descriptor).descriptor;
const got = call({ op: 'walk', descriptor: JSON.stringify(d), params: c.params, slots: c.slots, stack: c.stack });
// What the spend established, put back under the names the template gives
// its leaves and witnesses (labels: the claimed part of the answer).
const named = {
  leaf: got.claimed.leaf_labels[got.established.leaf.position],
  values: Object.fromEntries(got.established.values.map((v) => [got.claimed.witness_labels[v.witness], v.value])),
};
console.log('walk:', JSON.stringify(named), isDeepStrictEqual(named, c.reads) ? 'agrees' : 'DIFFERS');
