// Review M06: the IR is budgeted while it is built, and files the budget leaves out make the deep analysis incomplete.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildProjectIR, makeIrBudget } from '../src/ir/index.js';
import { runScan } from '../src/runScan.js';

const files = (n) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`src/f${String(i).padStart(2, '0')}.js`, `export function f${i}(a) {\n  const b = a + 1;\n  const c = b * 2;\n  return c;\n}\n`]));

test('the budget follows the heap, can be set, and 0 removes it', () => {
  assert.equal(makeIrBudget({}, {}, 4 * 1024 ** 3).max, Math.floor(4 * 1024 ** 3 * 0.5 / 1100));
  assert.equal(makeIrBudget({}, { AGENTIC_SECURITY_IR_MAX_NODES: '500' }).max, 500);
  assert.equal(makeIrBudget({}, { AGENTIC_SECURITY_IR_MAX_NODES: '0' }).max, Infinity);
});

test('once the budget is reached no further file gets IR, and the skipped files are counted', () => {
  const all = buildProjectIR(files(30), { typeChecker: false, irMaxNodes: 0 });
  assert.equal(Object.keys(all.perFile).length, 30);
  assert.equal(all.irBudget, undefined);
  const perFileNodes = all.perFile['src/f00.js'].functions.reduce((n, fn) => n + Object.keys(fn.cfg.nodes).length, 0);
  const cut = buildProjectIR(files(30), { typeChecker: false, irMaxNodes: perFileNodes * 10 });
  const got = Object.keys(cut.perFile).length;
  assert.ok(got >= 10 && got <= 12, `about ten files fit, got ${got}`);
  assert.equal(got + cut.irBudget.skippedFiles, 30, 'every file is either built or counted');
});

test('a scan whose IR budget bites reports the deep analysis as incomplete', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ir-budget-'));
  const prev = process.env.AGENTIC_SECURITY_IR_MAX_NODES;
  try {
    for (const [f, c] of Object.entries(files(30))) { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), c); }
    process.env.AGENTIC_SECURITY_IR_MAX_NODES = '20';
    const { scan } = await runScan(dir, { deep: true, deepInCi: true });
    const inc = scan.scanHealth.deepAnalysis.incomplete || [];
    const hit = inc.find((x) => x.reason === 'ir-node-budget');
    assert.ok(hit && hit.count > 0, JSON.stringify(inc));
    assert.notEqual(scan.scanHealth.status, 'complete');
  } finally {
    if (prev === undefined) delete process.env.AGENTIC_SECURITY_IR_MAX_NODES; else process.env.AGENTIC_SECURITY_IR_MAX_NODES = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
