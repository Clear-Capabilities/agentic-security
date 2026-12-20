import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildDispositionView, parseExcludeKinds, viewLine, languageOf } from '../src/report/disposition-view.js';
import { toSARIF } from '../src/report/index.js';

const scan = () => ({
  findings: [
    // REP-03: a row counts as confirmed only with confirming evidence, so the fixture carries the executed proof.
    { id: '1', file: 'a/Main.hs', line: 1, vuln: 'x', severity: 'high', disposition: 'confirmed', proofTier: 'execution-proven', confidence: 0.9 },
    { id: '2', file: 'a/B.hs', line: 1, vuln: 'x', severity: 'high', disposition: 'needs-review', confidence: 0.5 },
    { id: '3', file: 'web/c.js', line: 1, vuln: 'x', severity: 'low', disposition: 'hardening' },
    { id: '4', file: 'dist/gen.js', line: 1, vuln: 'x', severity: 'low', disposition: 'unvalidated' },
  ],
  secrets: [{ id: 's', file: 'k.env', line: 1, vuln: 'secret', disposition: 'unvalidated' }],
  supplyChain: [{ id: 'd1', file: 'package.json', name: 'lodash' }, { id: 'd2', file: 'package.json', name: 'minimist' }],
  suppressions: [{ vuln: 'x', file: 'z.hs', disposition: 'refuted' }],
});

test('groups separate by disposition and raw reconciles with shown plus hidden', () => {
  const v = buildDispositionView(scan());
  assert.deepEqual([v.counts.confirmed, v.counts.needsReview, v.counts.hardening, v.counts.history], [1, 1, 1, 1]);
  assert.equal(v.raw, 7); assert.equal(v.reconciles, true);
  assert.equal(v.actionable, 2);
  // REP-01: the two dependency rows carry no disposition. They are unclassified, not unvalidated.
  assert.equal(v.counts.unclassified, 2); assert.equal(v.counts.unvalidated, 2);
  // The listed groups add up to `shown`; refuted history is stated apart and is not part of that sum.
  const c = v.counts;
  assert.equal(c.confirmed + c.needsReview + c.unvalidated + c.hardening + c.refuted + c.unclassified, v.shown);
  assert.match(viewLine(v), /7 shown = 1 confirmed, 1 needs review, 2 unvalidated, 1 hardening advice, 2 unclassified; separately, not in that total: 1 refuted history/);
});

test('a row recorded as confirmed without confirming evidence is not counted as confirmed', () => {
  const s = scan(); delete s.findings[0].proofTier;
  const v = buildDispositionView(s);
  assert.equal(v.counts.confirmed, 0); assert.equal(v.counts.needsReview, 2); assert.equal(v.reconciles, true);
});

test('hiding SCA does not mutate the scan and is reported as hidden, not assessed', () => {
  const s = scan();
  const v = buildDispositionView(s, { excludeKinds: ['sca'] });
  assert.equal(s.supplyChain.length, 2);
  assert.equal(v.hidden.byKind.sca, 2);
  assert.equal(v.reconciles, true);
  assert.match(v.note, /still stored/);
  assert.match(viewLine(v), /hidden from this view \(still stored, not assessed\)/);
});

test('generated files hide only when asked, and filters reconcile', () => {
  assert.equal(buildDispositionView(scan(), { excludeKinds: ['generated'] }).hidden.byKind.generated, 1);
  const v = buildDispositionView(scan(), { filters: { language: 'haskell' } });
  assert.equal(v.counts.confirmed + v.counts.needsReview, 2);
  assert.equal(v.reconciles, true);
  const c = buildDispositionView(scan(), { filters: { minConfidence: 0.8 } });
  assert.equal(c.counts.needsReview, 0); assert.equal(c.reconciles, true);
});

test('unknown kinds are rejected and languages resolve', () => {
  assert.equal(parseExcludeKinds('sca,nope').errors.length, 1);
  assert.deepEqual(parseExcludeKinds('sca,generated').kinds, ['sca', 'generated']);
  assert.equal(languageOf('x/Y.hs'), 'haskell');
});

test('SARIF carries the view', () => {
  const s = scan(); s.reportView = buildDispositionView(s, { excludeKinds: ['sca'] });
  const sarif = toSARIF(s, {});
  assert.equal(sarif.runs[0].invocations[0].properties.reportView.excludeKinds[0], 'sca');
});
