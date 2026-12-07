// resolveMethodRTA answers from an index of live classes by method name. It must give what a walk over every class gives, in the same
// order, and must not answer from a stale index when the hierarchy or the live set has grown.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveMethodRTA } from '../src/ir/class-hierarchy.js';

const cls = (name, ext, methods) => ({ name, extends: ext, methods: new Set(methods) });
function naive(cha, methodName, live, root) {
  const out = [];
  for (const [cn, c] of cha.classes) {
    if (!live.has(cn) || !c.methods.has(methodName)) continue;
    if (root) { let cur = cn; let ok = false; const seen = new Set(); while (cur && !seen.has(cur)) { seen.add(cur); if (cur === root) { ok = true; break; } cur = cha.classes.get(cur)?.extends || null; } if (!ok) continue; }
    out.push({ className: cn, methodName });
  }
  return out;
}
const hierarchy = () => ({ classes: new Map([
  ['Base', cls('Base', null, [])], ['A', cls('A', 'Base', ['run', 'stop'])], ['B', cls('B', 'Base', ['run'])],
  ['C', cls('C', 'A', ['run'])], ['Other', cls('Other', null, ['run'])], ['Dead', cls('Dead', 'Base', ['run'])],
]) });

test('the index gives the same candidates, in the same order, as a walk over every class', () => {
  const cha = hierarchy(); const live = new Set(['A', 'B', 'C', 'Other']);
  for (const m of ['run', 'stop', 'missing']) for (const root of [null, 'Base', 'A', 'Other', 'Nowhere']) {
    assert.deepEqual(resolveMethodRTA(cha, m, live, root), naive(cha, m, live, root), `${m} under ${root}`);
  }
  assert.deepEqual(resolveMethodRTA(cha, 'run', live, 'Base').map((c) => c.className), ['A', 'B', 'C']);   // not Dead (never instantiated), not Other
});

test('a class or a live class added later is seen, and another live set is not answered from the first', () => {
  const cha = hierarchy(); const live = new Set(['A']);
  assert.deepEqual(resolveMethodRTA(cha, 'run', live, 'Base').map((c) => c.className), ['A']);
  live.add('B');
  assert.deepEqual(resolveMethodRTA(cha, 'run', live, 'Base').map((c) => c.className), ['A', 'B']);
  cha.classes.set('D', cls('D', 'B', ['run'])); live.add('D');
  assert.deepEqual(resolveMethodRTA(cha, 'run', live, 'Base').map((c) => c.className), ['A', 'B', 'D']);
  assert.deepEqual(resolveMethodRTA(cha, 'run', new Set(['C']), 'Base').map((c) => c.className), ['C']);
});
