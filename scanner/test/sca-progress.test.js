// The dependency stage reports its own progress: each network step names itself and counts, so a scan that is waiting on
// advisories or registries does not sit on one unchanging line. The network is a stub and the cache is a temporary home.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sca-progress-'));
process.env.HOME = home; process.env.USERPROFILE = home;
delete process.env.AGENTIC_SECURITY_OFFLINE; delete process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS;
test.after(() => fs.rmSync(home, { recursive: true, force: true }));

let inFlight = 0; let peak = 0; const batchSizes = [];
const reply = (body) => ({ ok: true, json: async () => body });
globalThis.fetch = async (url, opts = {}) => {
  inFlight++; peak = Math.max(peak, inFlight);
  try {
    await new Promise((r) => setTimeout(r, 2));
    const u = String(url);
    if (u.endsWith('/v1/querybatch')) {
      const qs = JSON.parse(opts.body).queries; batchSizes.push(qs.length);
      // Every package whose number is divisible by three has one advisory of its own.
      return reply({ results: qs.map((q) => { const n = Number(q.package.name.slice(3)); return n % 3 === 0 ? { vulns: [{ id: `GHSA-test-${n}` }] } : {}; }) });
    }
    if (u.includes('/v1/vulns/')) return reply({ id: u.split('/').pop(), summary: 'stub', aliases: [], affected: [] });
    return reply({ 'dist-tags': { latest: '9.9.9' }, versions: {}, response: { docs: [{ latestVersion: '9.9.9' }] } });
  } finally { inFlight--; }
};
const { queryOSV, queryRegistries } = await import('../src/engine.js');
const { networkConcurrency, runPool } = await import('../src/pipeline/resource-profile.js');
const npm = (n) => Array.from({ length: n }, (_, i) => ({ ecosystem: 'npm', name: `pkg${i}`, version: '1.2.3', filePath: 'package-lock.json' }));

test('advisory lookup and advisory details each count from zero to their total', async () => {
  const steps = [];
  const out = await queryOSV(npm(600), {}, (p) => steps.push({ ...p }));
  const lookup = steps.filter((s) => s.step === 'Advisory lookup'); const details = steps.filter((s) => s.step === 'Advisory details');
  assert.deepEqual(batchSizes.slice().sort((a, b) => b - a), [250, 250, 100], 'asked in chunks');
  assert.deepEqual([lookup[0].current, lookup.at(-1).current, lookup.at(-1).total], [0, 600, 600]);
  assert.ok(lookup.length >= 4, `lookup updates ${lookup.length}`);
  assert.deepEqual([details[0].current, details.at(-1).current, details.at(-1).total], [0, 200, 200]);
  assert.equal(details.length, 201, 'one update per advisory');
  for (let i = 1; i < details.length; i++) assert.ok(details[i].current >= details[i - 1].current);
  const vulns = out.filter((r) => r.type === 'vulnerable_dep');
  assert.equal(vulns.length, 200);
  // Replies are applied in chunk order whatever order they arrived in.
  assert.deepEqual(vulns.map((v) => v.name), Array.from({ length: 200 }, (_, i) => `pkg${i * 3}`));
});

test('a second run answered from the cache reports no network step', async () => {
  const steps = [];
  const out = await queryOSV(npm(600), {}, (p) => steps.push(p));
  assert.equal(out.filter((r) => r.type === 'vulnerable_dep').length, 200);
  assert.deepEqual(steps, []);
});

test('registry lookups count once per package across every registry, and never run more at once than the limit', async () => {
  const steps = []; peak = 0;
  const comps = [...npm(120), ...Array.from({ length: 30 }, (_, i) => ({ ecosystem: 'maven', group: 'org.example', name: `lib${i}`, version: '1.0.0' })), { ecosystem: 'golang', name: 'not-looked-up', version: '1.0.0' }];
  const map = await queryRegistries(comps, (p) => steps.push({ ...p }));
  assert.equal(map.size, 150);
  assert.equal(steps.length, 150);
  assert.ok(steps.every((s) => s.step === 'Registry metadata' && s.total === 150));
  assert.deepEqual(steps.map((s) => s.current), Array.from({ length: 150 }, (_, i) => i + 1));
  assert.ok(peak <= networkConcurrency(), `peak ${peak} limit ${networkConcurrency()}`);
  assert.ok(peak > 1, 'lookups overlap');
});

test('lookup concurrency follows the heap the scan has, within fixed bounds, unless it is set', () => {
  const GB = 1024 ** 3; const at = (gb) => networkConcurrency({ heapLimitBytes: gb * GB, env: {} });
  assert.deepEqual([0.5, 1, 4, 8, 24, 96].map(at), [8, 8, 16, 32, 48, 48]);
  assert.equal(networkConcurrency({ heapLimitBytes: 4 * GB, env: { AGENTIC_SECURITY_NET_CONCURRENCY: '3' } }), 3);
  assert.equal(networkConcurrency({ heapLimitBytes: 4 * GB, env: { AGENTIC_SECURITY_NET_CONCURRENCY: '500' } }), 64);
  for (const bad of ['0', '-2', 'many', '']) assert.equal(networkConcurrency({ heapLimitBytes: 4 * GB, env: { AGENTIC_SECURITY_NET_CONCURRENCY: bad } }), 16);
});

test('runPool: bounded, completes everything, and a slow item does not hold the rest', async () => {
  let live = 0; let most = 0; const order = [];
  await runPool([50, 1, 1, 1, 1, 1], 2, async (ms) => { live++; most = Math.max(most, live); await new Promise((r) => setTimeout(r, ms)); order.push(ms); live--; });
  assert.equal(most, 2);
  assert.equal(order.length, 6);
  assert.equal(order.at(-1), 50, 'the five fast items finished beside the slow one');
  await runPool([], 4, async () => { throw new Error('never called'); });
});
