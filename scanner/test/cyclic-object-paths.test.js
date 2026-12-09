// Access paths are bounded, so a cycle of object fields cannot grow the taint state without limit.
//
// A constructor whose nodes point back at their owner (`node.sequence = this; this.nodes[i] = node; node.signal[k] = node`) made
// the engine copy every tracked field of one object under a field of the other on each loop pass: the set of paths doubled per
// pass and the scan never ended. Pinned here in both directions: the scan of that shape ends (run in a child process, because a
// synchronous hang cannot be timed out from inside), a real flow in the same file is still reported, and the same file with a
// constant command is not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { addPath, boundPath, isCoveredBy, MAX_PATH_SEGMENTS } from '../src/dataflow/access-paths.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = path.join(HERE, 'fixtures', 'cyclic-object-paths');
const CHILD = `
  const { runScan } = await import(${JSON.stringify(path.join(HERE, '..', 'src', 'runScan.js'))});
  const { setStateWritesEnabled } = await import(${JSON.stringify(path.join(HERE, '..', 'src', 'posture', 'state-dir.js'))});
  setStateWritesEnabled(false);
  const { scan } = await runScan(process.argv[1]);
  process.stdout.write(JSON.stringify((scan.findings || []).map((f) => ({ cwe: f.cwe, line: f.line, file: f.file }))));
`;
function scanInChild(dir) {
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD, dir], { encoding: 'utf8', timeout: 60000, env: { ...process.env, AGENTIC_SECURITY_DEEP: '1' } });
  assert.equal(r.error, undefined, `the scan did not end within 60 s: ${r.error && r.error.message}`);
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout.slice(r.stdout.lastIndexOf('[{') >= 0 ? r.stdout.lastIndexOf('[{') : r.stdout.lastIndexOf('[')));
}

test('a path within the bound is kept whole; a longer one is cut to the bound, and stays covered', () => {
  const within = Array.from({ length: MAX_PATH_SEGMENTS }, (_, i) => `f${i}`).join('.');
  assert.equal(boundPath(within), within);
  assert.equal(boundPath('a'), 'a');
  const beyond = `${within}.g.h`;
  assert.equal(boundPath(beyond), within);
  const set = addPath(new Set(), beyond);
  assert.deepEqual([...set], [within]);
  assert.equal(isCoveredBy(set, beyond), true, 'the deep location is still tainted through its kept prefix');
  assert.equal(isCoveredBy(set, 'f0.f1.other'), false, 'a sibling above the bound is not tainted by the cut');
});

test('a constructor with a cycle of fields is scanned to the end, and a real flow beside it is still reported', () => {
  const found = scanInChild(path.join(FIX, 'vulnerable'));
  assert.ok(found.some((f) => /CWE-78\b/.test(String(f.cwe))), `expected a command injection finding, got ${JSON.stringify(found)}`);
});

test('the same constructor with a constant command is scanned to the end and reports no command injection', () => {
  const found = scanInChild(path.join(FIX, 'clean'));
  assert.equal(found.some((f) => /CWE-78\b/.test(String(f.cwe))), false, JSON.stringify(found));
});
