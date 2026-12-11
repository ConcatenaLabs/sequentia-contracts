// Runs the hostile vectors in the wasm32-unknown-unknown module built from
// examples/hostile_wasm.rs: `node hostile_wasm.mjs <module.wasm> <hostile.json>`
// (under a memory limit, with `--disable-wasm-trap-handler`, so that V8 does not
// reserve guard pages).
// Prints the module's report and exits non-zero when a case differs or the
// module traps (a panic, with panic = "abort").
import { readFileSync } from 'node:fs';

const [wasmPath, vectorsPath] = process.argv.slice(2);
// The module's imports (wasm-bindgen's, through the secp256k1 crate's random
// numbers, which the reader never draws) are given as functions that fail the
// run if one is ever called.
const module = new WebAssembly.Module(readFileSync(wasmPath));
const imports = {};
for (const { module: m, name } of WebAssembly.Module.imports(module)) {
  imports[m] ??= {};
  imports[m][name] = () => { throw new Error(`the module called its import ${m}.${name}`); };
}
// The one import the module uses: the clock it times each case by.
if (imports.host) imports.host.now_ms = () => performance.now();
const instance = new WebAssembly.Instance(module, imports);
const { memory, alloc, run } = instance.exports;
const text = readFileSync(vectorsPath);
const ptr = alloc(text.length);
new Uint8Array(memory.buffer, ptr, text.length).set(text);
const at = run(ptr, text.length);
const len = new DataView(memory.buffer).getUint32(at, true);
const report = new TextDecoder().decode(new Uint8Array(memory.buffer, at + 4, len));
process.stdout.write(report);
process.exit(/, 0 differ;/.test(report) ? 0 : 1);
