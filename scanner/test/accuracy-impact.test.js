// Field report, P2-6 / REP-03: a cost range built from inputs nobody stated is not an estimate. Every finding of a real scan,
// license notes and TODO comments included, carried a breach-cost range computed from "50 users" and a "generic" industry, with
// a comparable incident beside it. Dollar figures now need a stated organisation profile, and inventory items get none at all.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { enrichWithBlastRadius, readOrgProfile } from '../src/posture/blast-radius.js';

const scanOf = () => ({
  findings: [
    { id: 'a', severity: 'high', file: 'src/db.js', line: 4, vuln: 'SQL injection', cwe: 'CWE-89', family: 'sql-injection', parser: 'JS' },
    { id: 'b', severity: 'low', file: 'src/x.hs', line: 9, vuln: 'Security TODO', cwe: 'CWE-546', family: 'todo-marker', parser: 'JS' },
    { id: 'c', severity: 'info', file: 'src/y.js', line: 2, vuln: 'Note', cwe: 'CWE-710', family: 'misc', parser: 'JS' },
  ],
  supplyChain: [
    { id: 'd', severity: 'medium', file: 'Cargo.lock', line: 1, vuln: 'License-review-needed: left@1.0.0', kind: 'license', family: 'license-graph', parser: 'SCA', name: 'left', version: '1.0.0' },
    { id: 'e', severity: 'high', file: 'package-lock.json', line: 7, osvId: 'OSV-T-1', name: 'pkg', version: '1.2.3', family: 'vulnerable-dependency', parser: 'SCA' },
  ],
});
const withRoot = (fn) => { const root = fs.mkdtempSync(path.join(os.tmpdir(), 'impact-')); try { return fn(root); } finally { fs.rmSync(root, { recursive: true, force: true }); } };

test('without a stated profile no finding carries a dollar figure, a user count or a comparable incident, and it says why', () => withRoot((root) => {
  const scan = scanOf();
  enrichWithBlastRadius(scan, root);
  for (const f of [scan.findings[0], scan.supplyChain[1]]) {
    const br = f.blastRadius;
    assert.ok(br, 'a security finding keeps what the code shows');
    assert.equal(br.estimate, 'omitted');
    assert.match(br.estimateReason, /no organisation profile was supplied/);
    for (const k of ['dollarBest', 'dollarLikely', 'dollarWorst', 'dollarLow', 'dollarHigh', 'components', 'comparable', 'userCount', 'industry', 'dominantDriver']) assert.equal(k in br, false, k);
    assert.doesNotMatch(JSON.stringify(br), /\$\d|settlement|Estimated cost|Comparable|~\d+ users|generic/);
    assert.ok(br.scope && Array.isArray(br.dataAtRisk));
  }
  assert.equal(scan.blastRadiusSignals.profile, 'none');
  assert.equal(scan.blastRadiusSignals.estimatedUsers, null);
}));

test('a license note, a TODO and an informational row get no impact record at all, with or without a profile', () => withRoot((root) => {
  for (const profile of [null, { userCount: 12000, industry: 'financial' }]) {
    if (profile) { fs.mkdirSync(path.join(root, '.agentic-security'), { recursive: true }); fs.writeFileSync(path.join(root, '.agentic-security', 'org-profile.json'), JSON.stringify(profile)); }
    const scan = scanOf();
    // a stale record from an earlier pass must not survive either
    scan.findings[1].blastRadius = { dollarLikely: 1 };
    enrichWithBlastRadius(scan, root);
    assert.equal(scan.findings[1].blastRadius, undefined, 'TODO');
    assert.equal(scan.findings[2].blastRadius, undefined, 'info');
    assert.equal(scan.supplyChain[0].blastRadius, undefined, 'license');
  }
}));

test('with a stated profile the range uses the stated inputs and says so; a malformed profile is not a profile', () => withRoot((root) => {
  const file = path.join(root, 'profile.json');
  fs.writeFileSync(file, JSON.stringify({ userCount: 12000, industry: 'financial' }));
  assert.deepEqual(readOrgProfile(root, file), { userCount: 12000, industry: 'financial' });
  const scan = scanOf();
  enrichWithBlastRadius(scan, root, { profileFile: file });
  const br = scan.findings[0].blastRadius;
  assert.equal(br.estimate, 'from-profile');
  assert.equal(br.userCount, 12000); assert.equal(br.industry, 'financial');
  assert.ok(br.dollarLikely > 0 && br.dollarWorst >= br.dollarLikely && br.dollarBest <= br.dollarLikely);
  assert.equal(scan.blastRadiusSignals.profile, 'supplied');
  for (const bad of ['{"userCount":0}', '{"userCount":"many"}', '{"industry":"financial"}', 'not json', '[]']) {
    fs.writeFileSync(file, bad);
    assert.equal(readOrgProfile(root, file), null, bad);
  }
  fs.writeFileSync(file, JSON.stringify({ userCount: 5, industry: 'made-up' }));
  assert.deepEqual(readOrgProfile(root, file), { userCount: 5, industry: null }, 'an unknown industry is dropped, never trusted');
}));
