// Review M02: the in-file pattern flow (the analysis a JavaScript file over 150,000 characters takes) kept a full copy of the
// propagation path for every tainted variable, so a chain of n assignments retained about n(n+1)/2 steps. The review's
// reproduction: a 205 KB file of 5,000 assignments aborted a 128 MB heap. Now each variable holds one step and a link to the
// previous one; the path is built only for a reported sink, and a long one is shortened with the omission stated.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUN_SCAN = path.join(HERE, '..', 'src', 'runScan.js');

function chainFile(n) {
  const L = ["const express = require('express');", "const { exec } = require('child_process');", 'const app = express();',
    "app.get('/x', (req, res) => {", '  const v0 = req.query.a;'];
  for (let i = 1; i <= n; i++) L.push(`  const v${i} = v${i - 1} + "-----------";`);
  L.push(`  exec(v${n});`, "  res.send('ok');", '});', '');
  return L.join('\n');
}

function scanInChild(n, heapMb) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'regex-chain-'));
  fs.writeFileSync(path.join(dir, 'app.js'), chainFile(n));
  const prog = `const { runScan } = await import(${JSON.stringify(RUN_SCAN)});
const { scan } = await runScan(${JSON.stringify(dir)}, { deep: false });
const f = scan.findings.filter((x) => x.parser === 'REGEX' && /CWE-78/.test(String(x.cwe)));
process.stdout.write(JSON.stringify(f.map((x) => ({ line: x.line, steps: (x.path || []).length, truncated: (x.path || []).some((s) => s.truncated), omitted: ((x.path || []).find((s) => s.truncated) || {}).omitted || 0 }))));`;
  const r = spawnSync(process.execPath, [`--max-old-space-size=${heapMb}`, '--input-type=module', '-e', prog], {
    encoding: 'utf8', timeout: 240000, env: { ...process.env, AGENTIC_SECURITY_DEEP: '0', AGENTIC_SECURITY_OFFLINE: '1', AGENTIC_SECURITY_NO_GIT_HISTORY: '1' },
  });
  fs.rmSync(dir, { recursive: true, force: true });
  return r;
}

test('a 5,000-assignment chain (205 KB) scans inside a 128 MB heap and keeps its finding, with the witness shortened explicitly', () => {
  assert.ok(chainFile(5000).length > 150000, 'large enough to take the pattern-flow path');
  const r = scanInChild(5000, 128);
  assert.equal(r.status, 0, `the scan must finish: signal ${r.signal}, stderr ${String(r.stderr).slice(-600)}`);
  const f = JSON.parse(r.stdout);
  assert.ok(f.length >= 1, 'the source-to-sink finding is kept');
  const top = f[0];
  assert.ok(top.steps <= 66, `witness bounded, got ${top.steps} steps`);
  assert.equal(top.truncated, true, 'the omission is stated');
  assert.ok(top.omitted > 4900, `the omitted count is exact enough to read, got ${top.omitted}`);
});
