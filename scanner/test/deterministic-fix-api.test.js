// posture/deterministic-fix-api.js: one-edit repairs for the round-24 API-misuse findings. Each test runs the detector on the
// vulnerable fixture, applies the planned patch, and runs the detector again: the repaired file must be silent. A finding whose
// line does not hold the shape is refused, never patched elsewhere.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { planDeterministicFix, synthesizeDeterministicPatch } from '../src/posture/deterministic-fix.js';
import { scanDeadStreamEvent, scanBlockListFamily, scanNulTruncation } from '../src/sast/node-api-pitfalls.js';
import { scanShellOperatorDenylist } from '../src/sast/shell-operator-denylist.js';

const FIX = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'round-24');
const read = (...p) => fs.readFileSync(path.join(FIX, ...p), 'utf8');

const CASES = [
  [scanNulTruncation, 'nul-truncation', 'names.ts', 'nul-truncation-dotall', /\/\\0\.\*\/s/],
  [scanNulTruncation, 'nul-truncation', 'names.py', 'nul-truncation-dotall', /flags=re\.DOTALL\)/],
  [scanDeadStreamEvent, 'dead-stream-event', 'store.ts', 'stream-close-event', /stream\.on\('close'/],
  [scanBlockListFamily, 'blocklist-family', 'guard.ts', 'blocklist-check-family', /denied\.check\(address, isIP\(address\) === 6 \? 'ipv6' : 'ipv4'\)/],
  [scanShellOperatorDenylist, 'shell-operator-denylist', 'policy.py', 'shell-denylist-linebreak', /"\$\(", "\\n", "\\r"\)/],
  [scanShellOperatorDenylist, 'shell-operator-denylist', 'policy.ts', 'shell-denylist-linebreak', /'\$\(', '\\n', '\\r'\]/],
];

for (const [scan, dir, file, ruleId, expect] of CASES) {
  test(`${ruleId}: ${file} is repaired and the detector is silent on the result`, () => {
    const src = read(dir, 'vulnerable', file);
    const found = scan(file, src);
    assert.equal(found.length, 1);
    const plan = planDeterministicFix(found[0], src);
    assert.equal(plan.disposition, 'proposed', JSON.stringify(plan));
    assert.equal(plan.ruleId, ruleId);
    const patched = plan.patch[file];
    assert.match(patched, expect);
    assert.deepEqual(scan(file, patched), []);
    // One line changed, plus at most the import line.
    const a = src.split('\n'); const b = patched.split('\n');
    assert.equal(a.length, b.length);
    assert.ok(a.filter((l, i) => l !== b[i]).length <= 2);
  });
}

test('the block-list repair extends the named import it relies on', () => {
  const src = read('blocklist-family', 'vulnerable', 'guard.ts');
  const patched = synthesizeDeterministicPatch(scanBlockListFamily('guard.ts', src)[0], src).patch['guard.ts'];
  assert.match(patched, /import \{ BlockList, isIP \} from 'node:net';/);
});

test('a block list reached with no visible import of the net module is left for review', () => {
  const src = "const list = new BlockList();\nexport const blocked = (ip) => list.check(ip);\n";
  const f = scanBlockListFamily('x.js', src)[0];
  assert.equal(planDeterministicFix(f, src).disposition, 'needs-review');
  assert.equal(synthesizeDeterministicPatch(f, src), null);
});

test('a finding whose line does not hold the shape is refused, not patched elsewhere', () => {
  const src = read('nul-truncation', 'vulnerable', 'names.ts');
  const f = { ...scanNulTruncation('names.ts', src)[0], line: 1 };
  assert.equal(planDeterministicFix(f, src).disposition, 'not-applicable');
  const multi = "const OPS = [\n  ';', '&&', '||', '|', '`', '$(',\n];\nexport const single = (c) => !OPS.some((o) => c.includes(o));\n";
  const g = scanShellOperatorDenylist('p.js', multi)[0];
  assert.ok(g, 'the multi-line list is reported');
  assert.equal(planDeterministicFix(g, multi).disposition, 'needs-review');
});
