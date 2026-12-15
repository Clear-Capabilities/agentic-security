// Review M01: a scan's total input is budgeted before files are read, and --changed-since does not read code it will not scan.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as cp from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { readTree, inputBudget, runScan } from '../src/runScan.js';

function project(n, bytesEach) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'input-budget-'));
  fs.mkdirSync(path.join(dir, 'src'));
  for (let i = 0; i < n; i++) fs.writeFileSync(path.join(dir, 'src', `f${String(i).padStart(3, '0')}.js`), `// ${i}\n` + 'x'.repeat(bytesEach) + '\n');
  return dir;
}

test('the budget follows the heap, can be set, and can be turned off', () => {
  assert.deepEqual(inputBudget({}, 4096 * 1048576), { codeBytes: 512 * 1048576, depBytes: 256 * 1048576, from: 'heap-limit' });
  assert.deepEqual(inputBudget({ AGENTIC_SECURITY_MAX_SOURCE_MB: '10' }, 4096 * 1048576), { codeBytes: 10 * 1048576, depBytes: 5 * 1048576, from: 'AGENTIC_SECURITY_MAX_SOURCE_MB' });
  assert.equal(inputBudget({ AGENTIC_SECURITY_MAX_SOURCE_MB: '0' }), null);
});

test('files past the budget are not read, are counted exactly, and the rest are read whole', async () => {
  const dir = project(40, 50_000); // 40 files of about 50 KB, 2 MB in all
  try {
    const r = await readTree(dir, { budget: { codeBytes: 500_000, depBytes: 500_000, from: 'test' } });
    const read = Object.keys(r.fileContents).length;
    assert.ok(read >= 8 && read <= 10, `about ten files fit in 500 KB, read ${read}`);
    assert.equal(read + r.inputBudget.skippedFiles, 40, 'every file is either read or counted');
    assert.ok(r.inputBudget.readBytes <= 500_000);
    assert.ok(r.inputBudget.sample.length > 0 && r.inputBudget.sample.length <= 20);
    const unbudgeted = await readTree(dir, { budget: null });
    assert.equal(Object.keys(unbudgeted.fileContents).length, 40);
    assert.equal(unbudgeted.inputBudget, null);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a budget that bites makes the scan incomplete and says why', async () => {
  const dir = project(30, 40_000);
  const prev = process.env.AGENTIC_SECURITY_MAX_SOURCE_MB;
  process.env.AGENTIC_SECURITY_MAX_SOURCE_MB = '0.5';
  try {
    const { scan } = await runScan(dir, { deep: false });
    assert.ok(scan.inputBudget.skippedFiles > 0);
    const conds = (scan.scanHealth && scan.scanHealth.conditions) || [];
    assert.ok(conds.some((c) => /not read because the scan's input budget/.test(c)), JSON.stringify(conds));
    assert.notEqual(scan.scanHealth.status, 'complete');
  } finally {
    if (prev === undefined) delete process.env.AGENTIC_SECURITY_MAX_SOURCE_MB; else process.env.AGENTIC_SECURITY_MAX_SOURCE_MB = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('--changed-since with no change opens no code file; a changed file is read and scanned', async () => {
  const dir = project(24, 100);
  try {
    const g = (...a) => cp.execFileSync('git', a, { cwd: dir, stdio: 'ignore' });
    g('init', '-q'); g('add', '.'); g('-c', 'user.email=t@e', '-c', 'user.name=t', 'commit', '-qm', 'x');
    const fsp = await import('node:fs/promises');
    const orig = fsp.default.readFile;
    let opened = [];
    fsp.default.readFile = async (p, ...a) => { opened.push(String(p)); return orig(p, ...a); };
    syncBuiltinESMExports(); // the named binding runScan.js imports follows the default object only after this
    const sourceReads = async (opts) => { opened = []; await runScan(dir, { deep: false, ...opts }); return opened.filter((p) => /\/src\/f\d+\.js$/.test(p)).map((p) => path.basename(p)).sort(); };
    try {
      assert.equal((await sourceReads({})).length, 24, 'the probe sees reads: a full scan reads all 24 sources');
      assert.deepEqual(await sourceReads({ changedSince: 'HEAD' }), [], 'nothing changed: no source body is read');
      fs.appendFileSync(path.join(dir, 'src', 'f003.js'), "\nrequire('child_process').exec(process.argv[2]);\n");
      assert.deepEqual(await sourceReads({ changedSince: 'HEAD' }), ['f003.js'], 'only the changed file is read');
    } finally { fsp.default.readFile = orig; syncBuiltinESMExports(); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('org-scan runs one repository at a time by default (review M10)', () => {
  const a = project(2, 10); const b = project(2, 10);
  try {
    const cli = path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'bin', 'agentic-security.js');
    const r = cp.spawnSync(process.execPath, [cli, 'org-scan', '--repos', `${a},${b}`, '--output', path.join(a, 'org.json')], { encoding: 'utf8', timeout: 240000, env: { ...process.env, AGENTIC_SECURITY_MAX_HEAP_MB: '0', AGENTIC_SECURITY_DEEP: '0', AGENTIC_SECURITY_OFFLINE: '1' } });
    assert.match(r.stdout, /2 repo\(s\), 1 worker\(s\)/, r.stdout + r.stderr);
    const r2 = cp.spawnSync(process.execPath, [cli, 'org-scan', '--repos', `${a},${b}`, '--workers', '99', '--output', path.join(a, 'org.json')], { encoding: 'utf8', timeout: 240000, env: { ...process.env, AGENTIC_SECURITY_MAX_HEAP_MB: '0', AGENTIC_SECURITY_DEEP: '0', AGENTIC_SECURITY_OFFLINE: '1' } });
    assert.match(r2.stdout, /2 repo\(s\), 16 worker\(s\)/, 'capped');
  } finally { fs.rmSync(a, { recursive: true, force: true }); fs.rmSync(b, { recursive: true, force: true }); }
});
