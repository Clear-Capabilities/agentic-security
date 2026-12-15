// scripts/calibration-expand.mjs mergeSeed: a re-measure against the OWASP Benchmark REPLACES the previous OWASP contribution. Before
// 0.228.26 it was added on top, so a second run counted the same benchmark twice (sql-injection 300/60 would have become 559/117).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { mergeSeed } from '../../scripts/calibration-expand.mjs';

const seed = () => ({
  families: { 'sql-injection': { tp: 300, fp: 60 }, xss: { tp: 231, fp: 43 }, 'weak-rng': { tp: 14, fp: 1 } },
  _owaspCounts: { 'sql-injection': { tp: 259, fp: 57 }, xss: { tp: 195, fp: 37 } },
});

test('a re-measure replaces the earlier OWASP counts instead of adding to them', () => {
  const m = mergeSeed(seed(), { 'sql-injection': { tp: 259, fp: 57, fn: 13 }, xss: { tp: 186, fp: 37, fn: 60 }, 'weak-rng': { tp: 0, fp: 0, fn: 218 } });
  assert.deepEqual(m.families['sql-injection'], { tp: 300, fp: 60 });
  assert.deepEqual(m.families.xss, { tp: 222, fp: 43 });
  assert.deepEqual(m.families['weak-rng'], { tp: 14, fp: 1 }, 'a family the run reported nothing for keeps its base counts');
  assert.deepEqual(m._owaspCounts, { 'sql-injection': { tp: 259, fp: 57 }, xss: { tp: 186, fp: 37 } });
  const again = mergeSeed(m, { 'sql-injection': { tp: 259, fp: 57 }, xss: { tp: 186, fp: 37 } });
  assert.deepEqual(again.families, m.families, 'running twice on the same engine changes nothing');
});

test('a seed without the record of its OWASP counts, or edited below them, is refused', () => {
  const s = seed(); delete s._owaspCounts;
  assert.throws(() => mergeSeed(s, {}), /count the benchmark twice/);
  const e = seed(); e.families.xss.tp = 10;
  assert.throws(() => mergeSeed(e, {}), /edited by hand/);
});

test('the shipped seed records its OWASP contribution, and every recorded family is within its counts', () => {
  const s = JSON.parse(fs.readFileSync(new URL('../src/posture/calibration-seed.json', import.meta.url), 'utf8'));
  assert.ok(s._owaspCounts && Object.keys(s._owaspCounts).length);
  for (const [f, c] of Object.entries(s._owaspCounts)) assert.ok(s.families[f].tp >= c.tp && s.families[f].fp >= c.fp, f);
});
