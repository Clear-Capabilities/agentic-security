// The ten effectiveness metrics (src/posture/effectiveness-metrics.js) and the release decision built on them.
// Every gate behaviour is proven in both directions: it passes on the good input and fails on the bad one.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  METRICS, EFFECTIVENESS_SCHEMA, buildMetrics, buildEffectiveness, snapshotMetrics, compareMetrics,
  evaluateEffectivenessGate, parseJustifications, renderEffectivenessSection, withinOneMinor, formatValue,
} from '../src/posture/effectiveness-metrics.js';
import { CHECKS } from '../../scripts/release-check.mjs';

const ENGINE = '3.4.0';

function model(over = {}) {
  return {
    provenance: { engineVersion: ENGINE, generatedAt: '2030-01-01T00:00:00.000Z' },
    corpus: { totalEntries: 200, overall: { detection: { n: 200, d: 200 }, silence: { n: 200, d: 200 } } },
    taintRecall: { measuredThisRun: true, deepTierOnly: { byLanguage: [{ language: 'java', taint: { n: 3, d: 4 } }, { language: 'go', taint: { n: 5, d: 6 } }] } },
    provenanceCoverage: { measuredThisRun: true, n: 30, d: 60 },
    strategicMetrics: {
      source: 'a reference scan', remediationSource: 'recorded attempts',
      metrics: {
        verifiedRemediationRate: { status: 'measured', numerator: 2, denominator: 3 },
        evidenceConversion: { status: 'measured', numerator: 2, denominator: 10 },
      },
    },
    measurement: { independentRun: { runId: 'run1', engineVersion: ENGINE, measuredAt: '2030-01-01', headline: { quotable: true, recall: { n: 30, d: 100 }, precision: { n: 30, d: 40 } } } },
    ...over,
  };
}

function extras(over = {}) {
  return {
    mutation: { correct: 50, total: 50 },
    determinism: { runs: 2, identical: 10, union: 10 },
    haskellPrecision: { aggregates: { fresh: { tp: 32, fp: 6 } } },
    realcodePrecision: { sets: { python: { aggregates: { all: { tp: 2, fp: 21 } } }, typescript: { aggregates: { all: { tp: 0, fp: 29 } } } } },
    fixVerification: { denominators: { patches: 24 }, unsafeAccepted: [], safeRejected: [] },
    fixCorrectness: { engineVersion: ENGINE, synthesisCoverage: { n: 1, d: 11 } },
    ttff: { ms: 9000, recordedAt: '2030-01-01' },
    memory: { peakRssMb: 400, recordedAt: '2030-01-01' },
    ...over,
  };
}

const comp = (metrics, id, key) => metrics.find((m) => m.id === id).components.find((c) => c.key === key);
const build = (mOver, xOver) => buildMetrics({ model: model(mOver), extras: extras(xOver) });
const previousOf = (metrics, version = '3.3.0') => snapshotMetrics(version, metrics);
const scorecardFor = (metrics, previous) => ({ effectiveness: { schema: EFFECTIVENESS_SCHEMA, engineVersion: ENGINE, metrics, previous } });

test('the ten metrics are built in order, each with at least one component', () => {
  const metrics = build();
  assert.equal(metrics.length, 10);
  assert.deepEqual(metrics.map((m) => m.id), METRICS.map((m) => m.id));
  assert.deepEqual(metrics.map((m) => m.n), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  for (const m of metrics) assert.ok(m.components.length >= 1, m.id);
  assert.equal(comp(metrics, 'real-code-recall', 'recall').value, 0.3);
  assert.equal(comp(metrics, 'deep-taint-recall', 'deep-tier').n, 8);
  assert.equal(comp(metrics, 'deep-taint-recall', 'deep-tier').d, 10);
  assert.equal(comp(metrics, 'verdict-flip', 'verdict-flip').status, 'measured');
});

test('a figure from an engine more than one minor behind is stale, and one minor behind is not', () => {
  assert.equal(withinOneMinor('3.4.0', '3.3.9'), true);
  assert.equal(withinOneMinor('3.4.0', '3.2.9'), false);
  assert.equal(withinOneMinor('3.4.0', '2.4.0'), false);
  assert.equal(withinOneMinor('3.4.0', null), false);
  const old = build({ measurement: { independentRun: { runId: 'r', engineVersion: '3.1.0', headline: { quotable: true, recall: { n: 7, d: 279 }, precision: { n: 7, d: 19 } } } } });
  const c = comp(old, 'real-code-recall', 'recall');
  assert.equal(c.status, 'stale');
  assert.match(c.reason, /3\.1\.0/);
  const near = build({ measurement: { independentRun: { runId: 'r', engineVersion: '3.3.2', headline: { quotable: true, recall: { n: 7, d: 279 }, precision: { n: 7, d: 19 } } } } });
  assert.equal(comp(near, 'real-code-recall', 'recall').status, 'committed');
});

test('missing data is unmeasured with a reason, and 0/0 is never a rate', () => {
  const metrics = buildMetrics({ model: { provenance: { engineVersion: ENGINE } }, extras: {} });
  assert.equal(metrics.length, 10);
  for (const m of metrics) for (const c of m.components) {
    assert.equal(c.status, 'unmeasured', `${m.id}/${c.key}`);
    assert.ok(c.reason, `${m.id}/${c.key} states why`);
    assert.equal(c.value, null);
  }
  const zero = build({}, { mutation: { correct: 0, total: 0 } });
  assert.equal(comp(zero, 'verdict-flip', 'verdict-flip').status, 'unmeasured');
  const fr = comp(build(), 'finding-resolution', 'resolved');
  assert.equal(fr.status, 'unmeasured');
  assert.match(fr.reason, /no instrument/);
  assert.equal(comp(build(), 'calibration', 'ece').status, 'unmeasured');
});

test('a baseline a release gate re-verifies is committed; calibration is measured when a held-out result is supplied', () => {
  const metrics = build({}, { calibration: { ece: 0.04, brier: 0.09, samples: 120 } });
  assert.equal(comp(metrics, 'cost-repeatability', 'ttff').status, 'committed');
  assert.equal(comp(metrics, 'cost-repeatability', 'ttff').gate, 'ttff-gate');
  assert.equal(comp(metrics, 'real-code-precision', 'haskell-fresh').d, 38);
  assert.equal(comp(metrics, 'calibration', 'ece').status, 'measured');
  assert.equal(comp(metrics, 'calibration', 'ece').direction, 'lower');
  assert.equal(comp(metrics, 'verified-fix', 'verifier').n, 24);
});

test('comparison: unchanged metrics produce no regression, loss or improvement', () => {
  const metrics = build();
  const r = compareMetrics({ metrics, previous: previousOf(metrics) });
  assert.ok(r.compared > 10);
  assert.deepEqual([r.regressions, r.lost, r.improvements], [[], [], []]);
});

test('comparison: a drop is a regression, a rise is an improvement, and lower-is-better is honoured', () => {
  const before = build();
  const after = build({ corpus: { totalEntries: 201, overall: { detection: { n: 199, d: 201 }, silence: { n: 201, d: 201 } } } }, { ttff: { ms: 12000 } });
  const r = compareMetrics({ metrics: after, previous: previousOf(before) });
  assert.deepEqual(r.regressions.map((x) => `${x.metric}/${x.key}`).sort(), ['cost-repeatability/ttff', 'regression-integrity/detection']);
  assert.deepEqual(r.improvements.map((x) => `${x.metric}/${x.key}`), ['regression-integrity/entries']);
  const faster = compareMetrics({ metrics: build({}, { ttff: { ms: 6000 } }), previous: previousOf(before) });
  assert.deepEqual(faster.improvements.map((x) => x.key), ['ttff']);
  assert.deepEqual(faster.regressions, []);
});

test('comparison: an informational component that moves is reported as moved and never fails the gate', () => {
  const before = build();
  const after = build({ provenanceCoverage: { measuredThisRun: true, n: 20, d: 60 } });
  assert.equal(comp(after, 'evidence-rate', 'provenance').informational, true);
  const r = compareMetrics({ metrics: after, previous: previousOf(before) });
  assert.deepEqual(r.regressions, []);
  assert.deepEqual(r.moved.map((x) => `${x.metric}/${x.key}`), ['evidence-rate/provenance']);
  assert.equal(evaluateEffectivenessGate({ scorecard: scorecardFor(after, previousOf(before)), version: ENGINE, changelogSection: '' }).ok, true);
  // the gated component of the same metric still decides
  const worse = build({ strategicMetrics: { metrics: { verifiedRemediationRate: { status: 'measured', numerator: 2, denominator: 3 }, evidenceConversion: { status: 'measured', numerator: 1, denominator: 10 } } } });
  assert.equal(evaluateEffectivenessGate({ scorecard: scorecardFor(worse, previousOf(before)), version: ENGINE, changelogSection: '' }).ok, false);
});

test('comparison: timing inside its tolerance is neither a regression nor an improvement', () => {
  const before = build();
  for (const ms of [9800, 8200]) {
    const r = compareMetrics({ metrics: build({}, { ttff: { ms } }), previous: previousOf(before) });
    assert.deepEqual([r.regressions, r.improvements], [[], []], `${ms} ms is within 10% of 9000`);
  }
});

test('comparison: a measurement that existed and is gone is lost; a stale figure is never compared', () => {
  const before = build();
  const after = build({ measurement: { independentRun: { runId: 'r', engineVersion: '3.1.0', headline: { quotable: true, recall: { n: 99, d: 100 }, precision: { n: 1, d: 100 } } } } }, { mutation: null });
  const r = compareMetrics({ metrics: after, previous: previousOf(before) });
  assert.deepEqual(r.lost.map((x) => `${x.metric}/${x.key}`).sort(), ['real-code-precision/precision', 'real-code-recall/recall', 'verdict-flip/verdict-flip']);
  assert.deepEqual(r.regressions, [], 'a stale precision of 1% is not compared with the previous 75%');
  assert.deepEqual(r.improvements, []);
  assert.ok(r.stale.some((s) => s.metric === 'real-code-recall'));
});

test('comparison: an improvement whose guard metric has no usable figure is reported as unguarded', () => {
  const stale = { measurement: { independentRun: { runId: 'r', engineVersion: '3.1.0', headline: { quotable: true, recall: { n: 1, d: 100 }, precision: { n: 1, d: 100 } } } } };
  const before = build(stale);
  const after = build(stale, { ttff: { ms: 5000 } });
  const r = compareMetrics({ metrics: after, previous: previousOf(before) });
  assert.deepEqual(r.unguarded.map((u) => u.metric), ['cost-repeatability']);
  assert.deepEqual(r.unguarded[0].guards.map((g) => g.id), ['real-code-recall']);
  const guarded = compareMetrics({ metrics: build({}, { ttff: { ms: 5000 } }), previous: previousOf(build()) });
  assert.deepEqual(guarded.unguarded, []);
});

test('gate: passes when nothing regressed', () => {
  const metrics = build();
  const r = evaluateEffectivenessGate({ scorecard: scorecardFor(metrics, previousOf(metrics)), version: ENGINE, changelogSection: '' });
  assert.deepEqual(r.errors, []);
  assert.equal(r.ok, true);
});

test('gate: fails on an unjustified regression and names the metric, both figures and the remedy', () => {
  const after = build({}, { mutation: { correct: 48, total: 50 } });
  const r = evaluateEffectivenessGate({ scorecard: scorecardFor(after, previousOf(build())), version: ENGINE, changelogSection: '## 3.4.0\n\nnothing about it' });
  assert.equal(r.ok, false);
  assert.equal(r.errors.length, 1);
  assert.match(r.errors[0], /Verdict-flip correctness/);
  assert.match(r.errors[0], /50\/50 \(100\.0%\) \(3\.3\.0\) to 48\/50 \(96\.0%\)/);
  assert.match(r.errors[0], /effectiveness-regression\(verdict-flip\): <reason>/);
});

test('gate: a justification in the changelog section turns the failure into a warning, for that metric only', () => {
  const after = build({}, { mutation: { correct: 48, total: 50 }, ttff: { ms: 20000 } });
  const sc = scorecardFor(after, previousOf(build()));
  const one = evaluateEffectivenessGate({ scorecard: sc, version: ENGINE, changelogSection: '- effectiveness-regression(verdict-flip): two cases re-labelled as known gaps' });
  assert.equal(one.ok, false, 'the timing regression is still unexplained');
  assert.equal(one.errors.length, 1);
  assert.match(one.errors[0], /Time to first finding/);
  assert.ok(one.warnings.some((w) => /re-labelled as known gaps/.test(w)));
  const both = evaluateEffectivenessGate({ scorecard: sc, version: ENGINE, changelogSection: 'effectiveness-regression(verdict-flip): a\neffectiveness-regression(cost-repeatability): new pass costs time' });
  assert.equal(both.ok, true);
});

test('gate: a lost measurement fails; a justification with no reason or an unknown id does not count', () => {
  const sc = scorecardFor(build({}, { mutation: null }), previousOf(build()));
  const lost = evaluateEffectivenessGate({ scorecard: sc, version: ENGINE, changelogSection: '' });
  assert.equal(lost.ok, false);
  assert.match(lost.errors[0], /A measurement that disappears is a regression/);
  const empty = evaluateEffectivenessGate({ scorecard: sc, version: ENGINE, changelogSection: 'effectiveness-regression(verdict-flip):   ' });
  assert.equal(empty.ok, false, 'an empty reason is not a justification');
  const typo = evaluateEffectivenessGate({ scorecard: sc, version: ENGINE, changelogSection: 'effectiveness-regression(verdict-flop): harness removed' });
  assert.equal(typo.ok, false);
  assert.ok(typo.errors.some((e) => /"verdict-flop", which is not one of the ten metric ids/.test(e)));
});

test('gate: the comparison is recomputed, so a stored verdict of "no regressions" is not trusted', () => {
  const sc = scorecardFor(build({}, { mutation: { correct: 40, total: 50 } }), previousOf(build()));
  sc.effectiveness.comparison = { compared: 99, regressions: [], lost: [], improvements: [], moved: [], unguarded: [], stale: [], unmeasured: [] };
  assert.equal(evaluateEffectivenessGate({ scorecard: sc, version: ENGINE, changelogSection: '' }).ok, false);
});

test('gate: a missing, mis-versioned or incomplete section fails; no previous snapshot is a warning', () => {
  const metrics = build();
  assert.equal(evaluateEffectivenessGate({ scorecard: {}, version: ENGINE, changelogSection: '' }).ok, false);
  assert.equal(evaluateEffectivenessGate({ scorecard: null, version: ENGINE, changelogSection: '' }).ok, false);
  const other = evaluateEffectivenessGate({ scorecard: scorecardFor(metrics, previousOf(metrics)), version: '3.5.0', changelogSection: '' });
  assert.equal(other.ok, false);
  assert.match(other.errors[0], /describes engine 3\.4\.0, the release is 3\.5\.0/);
  const nine = evaluateEffectivenessGate({ scorecard: scorecardFor(metrics.slice(0, 9), null), version: ENGINE, changelogSection: '' });
  assert.equal(nine.ok, false);
  const first = evaluateEffectivenessGate({ scorecard: scorecardFor(metrics, null), version: ENGINE, changelogSection: '' });
  assert.equal(first.ok, true);
  assert.ok(first.warnings.some((w) => /records the baseline/.test(w)));
});

test('parseJustifications reads id and reason, one per line', () => {
  const j = parseJustifications('x\n- effectiveness-regression(real-code-recall): population grew by 40 entries\neffectiveness-regression(calibration):\n');
  assert.deepEqual([...j.entries()], [['real-code-recall', 'population grew by 40 entries']]);
});

test('rendering: ten rows, stale figures shown as unmeasured for this engine, and the comparison lists what moved', () => {
  const stale = { measurement: { independentRun: { runId: 'r', engineVersion: '3.1.0', headline: { quotable: true, recall: { n: 7, d: 279 }, precision: { n: 7, d: 19 } } } } };
  const eff = buildEffectiveness({ model: model(stale), extras: extras({ mutation: { correct: 49, total: 50 } }), previous: previousOf(build(stale)) });
  const md = renderEffectivenessSection(eff).join('\n');
  assert.match(md, /^## Effectiveness: the ten metrics/);
  const rows = md.split('### Every component')[0].split('\n').filter((l) => /^\| \d+ \|/.test(l));
  assert.equal(rows.length, 10);
  assert.match(rows[0], /unmeasured for this engine \(last: 7\/279 \(2\.5%\) on 3\.1\.0\)/);
  assert.match(rows[2], /49\/50 \(98\.0%\) \| 50\/50 \(100\.0%\) \| -2\.0 pt/);
  assert.match(rows[8], /unmeasured/);
  assert.match(md, /\*\*Regressions:\*\*\s*\n {2}- Verdict-flip correctness/);
  assert.match(md, /Previous \(3\.3\.0\)/);
  assert.ok(!md.includes('—'), 'no em-dash in the generated prose');
  const none = renderEffectivenessSection(buildEffectiveness({ model: model(), extras: extras(), previous: null, previousNote: 'no earlier release tag' })).join('\n');
  assert.match(none, /Nothing to compare against: no earlier release tag/);
  assert.deepEqual(renderEffectivenessSection(null), []);
});

test('formatValue carries the denominator with every rate', () => {
  assert.equal(formatValue({ unit: 'rate', n: 1, d: 4, value: 0.25 }), '1/4 (25.0%)');
  assert.equal(formatValue({ unit: 'ms', value: 8935.4 }), '8935 ms');
  assert.equal(formatValue({ unit: 'rate', value: null }), 'n/a');
});

test('effectiveness-regression is a registered, fast release check', () => {
  const c = CHECKS.find((x) => x.id === 'effectiveness-regression');
  assert.ok(c, 'registered');
  assert.equal(c.slow, false);
  assert.match(c.remedy, /effectiveness-regression\(<metric-id>\): <reason>/);
});
