// The real-code precision gate compares a LIVE scan of pinned projects with a stored measurement. Its deep pass has a wall-clock budget, so
// on a busy machine it stops early and reports fewer findings; the gate then read "stored medium, live not reported" as an engine change
// (0.228.23 failed twice that way). A live scan whose deep pass did not finish is not a measurement: it is reported as such, never as a
// per-site difference, and it cannot be recorded as a baseline.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deepCompletion, invalidLiveRuns } from '../../bench/realcode-precision/deep-completion.mjs';

const ok = { enabled: true, failure: null };

test('a deep pass that finished is a measurement; deterministic limits do not make it invalid', () => {
  assert.deepEqual(deepCompletion({ deep: ok }), { valid: true });
  // a function limit or a non-converging pre-pass happens the same way on every run, so the baseline saw it too
  assert.deepEqual(deepCompletion({ deep: { ...ok, incomplete: [{ reason: 'function-limit', count: 1 }, { reason: 'prepass-nonconverged', count: 1 }] } }), { valid: true });
});

test('the wall-clock deadline, a deep failure, a disabled deep pass or a missing record each make the run invalid, with the reason', () => {
  const dl = deepCompletion({ deep: { ...ok, incomplete: [{ reason: 'deadline', count: 3, example: 'main function loop' }] } });
  assert.equal(dl.valid, false); assert.match(dl.why, /deadline/);
  const over = deepCompletion({ deep: { ...ok, overBudgetMs: 312000 } });
  assert.equal(over.valid, false); assert.match(over.why, /budget/);
  const failed = deepCompletion({ deep: { enabled: true, failure: 'boom' } });
  assert.equal(failed.valid, false); assert.match(failed.why, /boom/);
  const off = deepCompletion({ deep: { enabled: false, failure: null } });
  assert.equal(off.valid, false); assert.match(off.why, /did not run/);
  // a result written before the record existed cannot show that its deep pass finished
  const none = deepCompletion({});
  assert.equal(none.valid, false); assert.match(none.why, /no record/);
});

test('invalidLiveRuns lists every project whose live scan is not a measurement', () => {
  const rows = [{ id: 'a', deep: ok }, { id: 'b', deep: { ...ok, incomplete: [{ reason: 'deadline', count: 1 }] } }, { id: 'c', deep: { enabled: true, failure: 'x' } }];
  const bad = invalidLiveRuns(rows);
  assert.deepEqual(bad.map((b) => b.id), ['b', 'c']);
  assert.deepEqual(invalidLiveRuns([{ id: 'a', deep: ok }]), []);
});
