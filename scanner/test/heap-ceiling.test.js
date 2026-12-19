// The scanning commands run under a heap ceiling sized to the machine (src/pipeline/heap-ceiling.js).
// Found by a 100,000-file project that aborted with "JavaScript heap out of memory" under Node's default 4 GB limit.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { decideHeapCeiling, heapTargetMb, relaunchWithHeap, outOfMemoryMessage, RELAUNCH_MARKER } from '../src/pipeline/heap-ceiling.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(HERE, '..', 'bin', 'agentic-security.js');
const GB = 1024 ** 3;
const base = { totalMemBytes: 32 * GB, currentLimitBytes: 4 * GB, execArgv: [], nodeOptions: '', env: {} };

test('decideHeapCeiling: a 32 GB machine keeps an 8 GB reserve and gives the scan the rest', () => {
  const d = decideHeapCeiling(base);
  assert.equal(d.relaunch, true);
  assert.equal(d.targetMb, 24576);
});

test('heapTargetMb: half of a small machine, everything but the reserve on a large one, always half inside a container', () => {
  const gb = (n) => heapTargetMb(n * 1024) / 1024;
  assert.deepEqual([4, 8, 16, 24, 32, 64, 128].map(gb), [2, 4, 8, 16, 24, 48, 96]);
  // More memory never gives a lower ceiling, and the reserve is never less than a quarter of the machine or 8 GB.
  let prev = 0;
  for (let mb = 2048; mb <= 512 * 1024; mb += 1024) {
    const t = heapTargetMb(mb);
    assert.ok(t >= prev, `${mb}`); prev = t;
    if (mb > 16 * 1024) assert.ok(mb - t >= Math.max(8192, Math.floor(mb / 4)), `${mb} leaves ${mb - t}`);
  }
  assert.equal(heapTargetMb(128 * 1024, { contained: true }), 64 * 1024);
});

test('decideHeapCeiling: an 8 GB laptop is left on the default, a 128 GB workstation gets 96 GB', () => {
  const small = decideHeapCeiling({ ...base, totalMemBytes: 8 * GB });
  assert.deepEqual([small.relaunch, small.reason], [false, 'default-sufficient']);
  const large = decideHeapCeiling({ ...base, totalMemBytes: 128 * GB });
  assert.deepEqual([large.relaunch, large.reason, large.targetMb], [true, 'machine-memory', 98304]);
});

test('decideHeapCeiling: no relaunch when half the machine is not worth it', () => {
  const d = decideHeapCeiling({ ...base, totalMemBytes: 8 * GB });
  assert.equal(d.relaunch, false);
  assert.equal(d.reason, 'default-sufficient');
});

test('decideHeapCeiling: the user\'s own --max-old-space-size is never overridden', () => {
  assert.equal(decideHeapCeiling({ ...base, execArgv: ['--max-old-space-size=3000'] }).reason, 'user-set-limit');
  assert.equal(decideHeapCeiling({ ...base, nodeOptions: '--foo --max_old_space_size=3000' }).reason, 'user-set-limit');
  assert.equal(decideHeapCeiling({ ...base, nodeOptions: '--max-old-space-size-unrelated' }).relaunch, true);
});

test('decideHeapCeiling: the child never relaunches again', () => {
  assert.equal(decideHeapCeiling({ ...base, env: { [RELAUNCH_MARKER]: '1' } }).reason, 'already-relaunched');
});

test('decideHeapCeiling: AGENTIC_SECURITY_MAX_HEAP_MB sets, disables, and is checked', () => {
  const set = decideHeapCeiling({ ...base, env: { AGENTIC_SECURITY_MAX_HEAP_MB: '6000' } });
  assert.deepEqual([set.relaunch, set.targetMb], [true, 6000]);
  assert.equal(decideHeapCeiling({ ...base, env: { AGENTIC_SECURITY_MAX_HEAP_MB: '0' } }).reason, 'disabled');
  assert.equal(decideHeapCeiling({ ...base, env: { AGENTIC_SECURITY_MAX_HEAP_MB: 'lots' } }).reason, 'invalid-setting');
  // Review M05: an explicit setting below the current limit lowers it (it was ignored); a nonsensical one is refused.
  const lower = decideHeapCeiling({ ...base, env: { AGENTIC_SECURITY_MAX_HEAP_MB: '2000' } });
  assert.deepEqual([lower.relaunch, lower.reason, lower.targetMb], [true, 'setting-lower', 2000]);
  assert.equal(decideHeapCeiling({ ...base, env: { AGENTIC_SECURITY_MAX_HEAP_MB: '100' } }).reason, 'invalid-setting');
  assert.equal(decideHeapCeiling({ ...base, env: { AGENTIC_SECURITY_MAX_HEAP_MB: String(Math.floor(base.currentLimitBytes / 1048576)) } }).reason, 'setting-equals-current');
});

test('decideHeapCeiling: a container\'s memory limit, not the host\'s, sizes the heap (review M05)', () => {
  const GB = 1024 ** 3;
  // 64 GB host, 2 GB container, 1 GB current limit: the old rule chose 32 GB.
  const small = decideHeapCeiling({ totalMemBytes: 64 * GB, constrainedMemBytes: 2 * GB, currentLimitBytes: 1 * GB, env: {} });
  assert.equal(small.capacityMb, 2048);
  assert.equal(small.relaunch, false, 'half of 2 GB is not more than the 1 GB already set');
  // Node's default (about 4 GB) inside the same 2 GB container is lowered, so running short is a reported heap limit, not a kill.
  const lowered = decideHeapCeiling({ totalMemBytes: 64 * GB, constrainedMemBytes: 2 * GB, currentLimitBytes: 4 * GB, env: {} });
  assert.deepEqual([lowered.relaunch, lowered.reason, lowered.targetMb], [true, 'container-memory-lower', 1024]);
  // A 16 GB container on the 64 GB host: 8 GB, labelled as the container's.
  const big = decideHeapCeiling({ totalMemBytes: 64 * GB, constrainedMemBytes: 16 * GB, currentLimitBytes: 4 * GB, env: {} });
  assert.deepEqual([big.relaunch, big.reason, big.targetMb], [true, 'container-memory', 8192]);
  // No limit (0) or a cgroup "max" (a value above the host's memory) is the host.
  for (const c of [0, undefined, 2 ** 62]) assert.equal(decideHeapCeiling({ totalMemBytes: 16 * GB, constrainedMemBytes: c, currentLimitBytes: 4 * GB, env: {} }).targetMb, 8192);
  // Outside a container Node's default is never lowered automatically.
  assert.equal(decideHeapCeiling({ totalMemBytes: 4 * GB, currentLimitBytes: 4 * GB, env: {} }).relaunch, false);
});

function tmpScript(body) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'heap-ceiling-'));
  const f = path.join(dir, 'child.mjs');
  fs.writeFileSync(f, body);
  return f;
}

test('relaunchWithHeap: the child runs with the new limit and its exit code is passed on', async () => {
  const script = tmpScript(`import v8 from 'node:v8';
process.stdout.write(String(Math.round(v8.getHeapStatistics().heap_size_limit / 1048576)) + ' ' + process.env.${RELAUNCH_MARKER} + ' ' + process.argv.slice(2).join(','));
process.exit(7);`);
  const out = path.join(path.dirname(script), 'out.txt');
  const fd = fs.openSync(out, 'w');
  const { spawn } = await import('node:child_process');
  const code = await relaunchWithHeap({
    script, args: ['a', 'b'], heapMb: 5000, execArgv: [], totalMemBytes: 32 * GB,
    spawn: (cmd, argv, opts) => spawn(cmd, argv, { ...opts, stdio: ['ignore', fd, 'inherit'] }),
  });
  fs.closeSync(fd);
  assert.equal(code, 7);
  const [limit, marker, args] = fs.readFileSync(out, 'utf8').split(' ');
  assert.ok(Math.abs(Number(limit) - 5000) < 200, `child heap limit ${limit} MB, expected about 5000`);
  assert.equal(marker, '1');
  assert.equal(args, 'a,b');
});

test('relaunchWithHeap: a child that aborts is reported as out of memory with the way out', async () => {
  const script = tmpScript('process.abort();');
  let err = '';
  const code = await relaunchWithHeap({
    script, args: [], heapMb: 5000, execArgv: [], totalMemBytes: 32 * GB,
    stderr: { write: (s) => { err += s; } },
  });
  assert.equal(code, 134);
  assert.match(err, /ran out of memory \(JavaScript heap limit 5000 MB; this machine has 32768 MB\)/);
  assert.match(err, /AGENTIC_SECURITY_MAX_HEAP_MB=10000/);
  assert.match(err, /--exclude-path/);
});

test('outOfMemoryMessage: no larger figure is offered when the limit is already most of the machine', () => {
  assert.match(outOfMemoryMessage({ heapMb: 12000, totalMemBytes: 16 * GB }), /already most of this machine/);
});

test('CLI: scan runs under the raised ceiling, and stays in one process when told not to', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'heap-ceiling-cli-'));
  fs.writeFileSync(path.join(dir, 'app.js'), 'module.exports = 1;\n');
  const log = path.join(dir, 'limits.txt');
  const preload = path.join(dir, 'record.cjs');
  // Every Node process of the command appends its heap limit and whether it is the relaunched child.
  fs.writeFileSync(preload, `require('fs').appendFileSync(${JSON.stringify(log)}, Math.round(require('v8').getHeapStatistics().heap_size_limit/1048576) + ':' + (process.env.${RELAUNCH_MARKER}||'0') + '\\n');`);
  const current = Math.round(Number(spawnSync(process.execPath, ['-p', 'require("v8").getHeapStatistics().heap_size_limit'], { encoding: 'utf8' }).stdout) / 1048576);
  const target = current + 1024;
  const run = (extra) => spawnSync(process.execPath, [BIN, 'scan', dir, '--format', 'json'], {
    encoding: 'utf8', timeout: 120000,
    env: { ...process.env, NODE_OPTIONS: `--require ${preload}`, AGENTIC_SECURITY_OFFLINE: '1', [RELAUNCH_MARKER]: '', ...extra },
  });

  const r = run({ AGENTIC_SECURITY_MAX_HEAP_MB: String(target) });
  assert.ok(r.status === 0 || r.status === 1 || r.status === 3, `scan exit ${r.status}: ${r.stderr.slice(-500)}`);
  assert.doesNotThrow(() => JSON.parse(r.stdout), 'the child\'s report reaches stdout intact');
  const seen = fs.readFileSync(log, 'utf8').trim().split('\n');
  const child = seen.filter((l) => l.endsWith(':1'));
  assert.equal(child.length, 1, `one relaunched child expected, saw ${seen.join(' ')}`);
  assert.ok(Math.abs(Number(child[0].split(':')[0]) - target) < 200, `child limit ${child[0]}, expected about ${target}`);

  fs.writeFileSync(log, '');
  const r0 = run({ AGENTIC_SECURITY_MAX_HEAP_MB: '0' });
  assert.ok(r0.status === 0 || r0.status === 1 || r0.status === 3, `scan exit ${r0.status}`);
  assert.deepEqual(fs.readFileSync(log, 'utf8').trim().split('\n').map((l) => l.split(':')[1]), ['0'], 'one process, not relaunched');
});
