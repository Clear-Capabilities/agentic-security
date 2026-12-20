// The scorer for a hand-labelled field scan (bench/field-accuracy/score.mjs). Synthetic rows only: the labelled set it is
// meant for is private and never in this repository.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseCsv, normalizeVerdict, normalizeLabel, score, baseline, gate, findingsOf } from '../../bench/field-accuracy/score.mjs';

const SCRIPT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'bench', 'field-accuracy', 'score.mjs');
const CSV = [
  'stableId,rule,file,line,verdict,error_category,corrected_severity',
  's1,SQL Injection,src/db.js,4,accurate,,high',
  's2,High-Entropy Credential Candidate,src/A.hs,9,false positive,Code identifier mistaken for a secret,',
  's3,"Hardcoded Secret, by name",ci/x.yml,3,overstated,"Dev, test or low-sensitivity value rated as a production secret",info',
  ',Known-Broken Code Marker,src/B.hs,7,false positive,Ordinary TODO flagged as a security marker,',
  's5,Vulnerable dependency,Cargo.lock,1,accurate,,high',
  's6,deep budget,(deep-engine),0,diagnostic,Scanner diagnostic emitted as a finding,',
].join('\n');
const LABELS = parseCsv(CSV).map(normalizeLabel);

test('the CSV reader keeps quoted commas, and verdict spellings from two reviews normalise to the same four', () => {
  assert.equal(LABELS.length, 6);
  assert.equal(LABELS[2].rule, 'Hardcoded Secret, by name');
  assert.equal(LABELS[2].category, 'Dev, test or low-sensitivity value rated as a production secret');
  for (const [v, want] of [['accurate', 'accurate'], ['Version match', 'accurate'], ['TP', 'accurate'], ['False positive', 'false-positive'], ['Refuted', 'false-positive'], ['overstated', 'overstated'], ['scanner diagnostic', 'diagnostic'], ['', 'unknown']]) assert.equal(normalizeVerdict(v), want, v);
  const b = baseline(LABELS);
  assert.deepEqual([b.findings, b.verdicts.accurate, b.verdicts['false-positive'], b.verdicts.overstated, b.verdicts.diagnostic], [6, 2, 2, 1, 1]);
  assert.equal(b.precision, 2 / 6);
});

test('a new scan is scored by stable id, then rule and line, then line alone; an unlabelled finding is never counted as correct', () => {
  const scan = { findings: [
    { stableId: 's1', vuln: 'SQL Injection', file: 'src/db.js', line: 4, severity: 'high' },
    { vuln: 'Security TODO', file: 'src/B.hs', line: 7, severity: 'low' },          // renamed rule, same line: the false positive is still there
    { vuln: 'Brand new rule', file: 'src/new.js', line: 1, severity: 'medium' },   // no label
  ], supplyChain: [{ stableId: 'changed', vuln: 'Vulnerable dependency', file: 'Cargo.lock', line: 1, severity: 'high' }] };
  const r = score(findingsOf(scan), LABELS, { closed: ['Ordinary TODO flagged as a security marker', 'Code identifier mistaken for a secret'] });
  assert.deepEqual(r.matchedBy, { stableId: 1, rule: 1, location: 1 });
  assert.equal(r.unlabelled, 1);
  assert.equal(r.verdicts.accurate, 2); assert.equal(r.verdicts['false-positive'], 1);
  assert.equal(r.precision, 2 / 4, 'the unlabelled finding is in the denominator');
  assert.deepEqual([r.retainedTruePositives, r.labelledTruePositives], [2, 2]);
  assert.deepEqual(r.falsePositivesByCategory, { 'Ordinary TODO flagged as a security marker': 1 });
  assert.deepEqual(r.closedCategoriesStillReported, ['Ordinary TODO flagged as a security marker']);
  assert.deepEqual(gate(r, { minPrecision: 0.4, minRetained: 2 }), ['a closed error category is reported again: Ordinary TODO flagged as a security marker']);
  assert.equal(gate(r, { minPrecision: 0.7, minRetained: 3 }).length, 3);
});

test('the command prints counts only, exits 1 when the gate fails and 0 when it passes, and never echoes a path outside the repository', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'field-accuracy-'));
  try {
    const labels = path.join(dir, 'labels.csv'); fs.writeFileSync(labels, CSV);
    const scan = path.join(dir, 'scan.json'); fs.writeFileSync(scan, JSON.stringify({ findings: [{ stableId: 's1', vuln: 'SQL Injection', file: 'src/db.js', line: 4 }], supplyChain: [{ stableId: 's5', vuln: 'Vulnerable dependency', file: 'Cargo.lock', line: 1 }] }));
    const run = (...a) => spawnSync(process.execPath, [SCRIPT, ...a], { encoding: 'utf8' });
    const ok = run('--scan', scan, '--labels', labels, '--gate', '--min-retained', '2');
    assert.equal(ok.status, 0, ok.stdout + ok.stderr); assert.match(ok.stdout, /precision 100\.0%/); assert.match(ok.stdout, /gate passed/);
    const bad = run('--scan', scan, '--labels', labels, '--gate');
    assert.equal(bad.status, 1); assert.match(bad.stdout, /GATE FAILED: retained true positives 2 are under 440/);
    const base = run('--labels', labels, '--baseline');
    assert.equal(base.status, 0); assert.match(base.stdout, /labelled findings 6: accurate 2, overstated 1, false positive 2, diagnostic 1/);
    for (const r of [ok, bad, base]) assert.ok(!r.stdout.includes(dir), 'no temp or home path in the output');
    assert.equal(run().status, 2);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
