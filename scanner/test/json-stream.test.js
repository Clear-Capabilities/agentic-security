// Review M08: the streamed JSON writer must produce exactly the bytes `JSON.stringify(value, null, indent)` produces, on generated
// values, on the built-in's edge cases, and on a real scan report; the file writer's signature must equal one taken over the whole text.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { jsonChunks, jsonBatches, writeJsonFile } from '../src/report/json-stream.js';
import { runScan } from '../src/runScan.js';
import { toJSON } from '../src/report/index.js';

const joined = (v, i) => [...jsonChunks(v, i)].join('');

function rng(seed) { let s = seed >>> 0; return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296); }
function gen(r, depth) {
  const k = Math.floor(r() * (depth > 4 ? 6 : 9));
  switch (k) {
    case 0: return null;
    case 1: return r() < 0.5;
    case 2: return [0, -0, 1.5, -2e21, NaN, Infinity, 123456789][Math.floor(r() * 7)];
    case 3: return ['', 'a', 'é"\\\n\t <', '\u0000\ud800', 'x'.repeat(50)][Math.floor(r() * 5)];
    case 4: return undefined;
    case 5: return () => 1;
    case 6: { const n = Math.floor(r() * 5); return Array.from({ length: n }, () => gen(r, depth + 1)); }
    default: { const o = {}; const n = Math.floor(r() * 5); for (let i = 0; i < n; i++) o[['a', 'b c', '"q"', '1', 'ü'][i]] = gen(r, depth + 1); return o; }
  }
}

test('the pieces are JSON.stringify, on 2,000 generated values and every indent form', () => {
  const r = rng(7);
  for (let i = 0; i < 2000; i++) {
    const v = gen(r, 0);
    for (const ind of [2, 0, 4, '\t', '--']) assert.equal(joined(v, ind), JSON.stringify(v, null, ind) ?? '', `value ${i} indent ${JSON.stringify(ind)}`);
  }
});

test('the built-in edge cases: toJSON with its key, boxed primitives, Dates, sparse arrays, Maps, a cycle', () => {
  const v = { d: new Date(0), t: { toJSON(k) { return `key:${k}`; } }, arr: [{ toJSON(k) { return k; } }, , undefined, Symbol('s')], n: new Number(3), s: new String('x'), b: new Boolean(false), m: new Map([[1, 2]]), nested: { u: undefined, f() {} } };
  assert.equal(joined(v), JSON.stringify(v, null, 2));
  assert.equal(joined(undefined), '');
  const c = { a: 1 }; c.self = c;
  assert.throws(() => joined(c), TypeError);
  assert.throws(() => joined({ big: 1n }), TypeError);
});

test('a real scan report streams to the same bytes, and the file signature equals one over the whole text', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'json-stream-'));
  try {
    fs.writeFileSync(path.join(dir, 'app.js'), "const { exec } = require('child_process');\nmodule.exports = (req) => exec('ls ' + req.query.d);\n");
    const { scan, meta } = await runScan(dir, { quiet: true });
    const report = toJSON(scan, meta);
    const whole = JSON.stringify(report, null, 2);
    assert.equal(joined(report), whole);
    const out = path.join(dir, 'r.json');
    const h = crypto.createHmac('sha256', 'k');
    const bytes = writeJsonFile(out, report, { hmac: h, suffix: '\n' });
    assert.equal(fs.readFileSync(out, 'utf8'), whole + '\n');
    assert.equal(bytes, Buffer.byteLength(whole + '\n'));
    assert.equal(h.digest('hex'), crypto.createHmac('sha256', 'k').update(whole + '\n').digest('hex'));
    const parts = [...jsonBatches(report, { suffix: '\n' })];
    assert.equal(parts.join(''), whole + '\n');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
