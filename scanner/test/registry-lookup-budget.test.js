// The optional registry lookups (latest version, deprecation) share one time budget and stop asking a registry that does not answer.
// Both directions: a registry that answers is read in full; one that hangs or fails cannot hold the scan, and what was skipped is counted.
import { test } from 'node:test';
import assert from 'node:assert/strict';

let mode = 'ok'; let calls = 0;
globalThis.fetch = async (url, opts = {}) => {
  calls++;
  if (mode === 'hang') return new Promise((_, rej) => { opts.signal?.addEventListener('abort', () => rej(new Error('aborted'))); });
  if (mode === 'fail') throw new Error('connection refused');
  return { ok: true, json: async () => ({ response: { docs: [{ latestVersion: '9.9.9' }] }, 'dist-tags': { latest: '9.9.9' }, versions: {} }) };
};
delete process.env.AGENTIC_SECURITY_OFFLINE;
// The failure counts below are written for sixteen lookups in flight; the number a scan really uses follows the machine (pipeline/resource-profile.js).
process.env.AGENTIC_SECURITY_NET_CONCURRENCY = '16';
const { queryRegistries } = await import('../src/engine.js');
const maven = (n) => Array.from({ length: n }, (_, i) => ({ ecosystem: 'maven', group: 'org.example', name: `lib${i}`, version: '1.0.0' }));
const npm = (n) => Array.from({ length: n }, (_, i) => ({ ecosystem: 'npm', name: `pkg${i}`, version: '1.0.0' }));

test('a registry that answers is read in full and reported complete', async () => {
  mode = 'ok'; calls = 0; delete process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS;
  const map = await queryRegistries([...maven(40), ...npm(40)]);
  assert.equal(map.size, 80);
  assert.equal(map.get('maven:org.example/lib7').latestVersion, '9.9.9');
  assert.deepEqual({ asked: map.enrichment.asked, answered: map.enrichment.answered, failed: map.enrichment.failed, skipped: map.enrichment.skipped }, { asked: 80, answered: 80, failed: 0, skipped: 0 });
  assert.deepEqual(map.enrichment.stopped, {});
});

test('a registry that hangs cannot hold the scan past the budget, and the rest is counted as skipped', async () => {
  mode = 'hang'; calls = 0; process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS = '400';
  const t0 = Date.now();
  const map = await queryRegistries(maven(200));
  const ms = Date.now() - t0;
  assert.ok(ms < 3000, `returned in ${ms} ms`);
  assert.equal(map.size, 0);
  assert.ok(map.enrichment.skipped > 150, `skipped ${map.enrichment.skipped}`);
  assert.equal(map.enrichment.asked + map.enrichment.skipped, 200);
  assert.ok(map.enrichment.stopped.maven, 'the stop is named');
  delete process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS;
});

test('a registry that keeps failing is not asked again, and another registry is still read', async () => {
  calls = 0; delete process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS;
  const real = globalThis.fetch;
  globalThis.fetch = async (url, opts) => { if (String(url).includes('search.maven.org')) { calls++; throw new Error('connection refused'); } mode = 'ok'; return real(url, opts); };
  const map = await queryRegistries([...npm(20), ...maven(300)]);
  globalThis.fetch = real;
  assert.equal(map.enrichment.stopped.maven, 'registry-not-answering');
  assert.ok(map.enrichment.failed >= 8 && map.enrichment.failed <= 24, `failed ${map.enrichment.failed}`);
  assert.ok(map.enrichment.skipped >= 276, `skipped ${map.enrichment.skipped}`);
  assert.equal([...map.keys()].filter((k) => k.startsWith('npm:')).length, 20);
});

test('a zero budget asks nothing', async () => {
  mode = 'ok'; calls = 0; process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS = '0';
  const map = await queryRegistries(npm(5));
  assert.equal(calls, 0); assert.equal(map.enrichment.skipped, 5);
  delete process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS;
});

test('a registry that fails four times in ten, never eight in a row, is stopped too; one that fails rarely is not', async () => {
  delete process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS;
  const real = globalThis.fetch; let n = 0;
  globalThis.fetch = async (url, opts) => { n++; if (n % 2 === 0) throw new Error('timeout'); mode = 'ok'; return real(url, opts); };
  let map = await queryRegistries(maven(300));
  assert.equal(map.enrichment.stopped.maven, 'registry-not-answering');
  assert.ok(map.enrichment.asked < 80, `asked ${map.enrichment.asked}`);
  n = 0; globalThis.fetch = async (url, opts) => { n++; if (n % 20 === 0) throw new Error('timeout'); mode = 'ok'; return real(url, opts); };
  map = await queryRegistries(npm(300));
  globalThis.fetch = real;
  assert.deepEqual(map.enrichment.stopped, {});
  assert.equal(map.enrichment.asked, 300); assert.equal(map.enrichment.failed, 15);
});
