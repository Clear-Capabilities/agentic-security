// Field report, P2-1 and P2-2: severity by where the code runs, and high or critical only with evidence.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { codeRoleOf, applyCodeRole, evidenceBasisOf, applyEvidenceCap } from '../src/posture/severity-evidence.js';

test('P2-2: a file is production unless its path says build or CI, tooling, test or fixture, or vendored', () => {
  for (const [file, role] of [
    ['src/Handler/Payments.hs', 'production'], ['app/models/user.rb', 'production'], ['lib/build/index.ts', 'production'],
    ['.github/workflows/rerun-checks.rb', 'build-ci'], ['ci/deploy.py', 'build-ci'],
    ['scripts/generate_form_types.rb', 'tooling'], ['tools/checksum/main.go', 'tooling'], ['experimental/x.py', 'tooling'],
    ['test/FakeData/Model/User.hs', 'test-fixture'], ['src/FakeData/Model/User.hs', 'test-fixture'], ['bench/load.py', 'test-fixture'], ['web/.storybook/emailStories.ts', 'test-fixture'],
    ['src/pay/handler.test.ts', 'test-fixture'], ['src/Pay/HandlerSpec.hs', 'test-fixture'], ['pkg/x_test.go', 'test-fixture'],
    ['vendor/lib/tar.rs', 'vendored'], ['third_party/tests/x.c', 'vendored'],
  ]) assert.equal(codeRoleOf(file).role, role, file);
  assert.equal(codeRoleOf('src/contest/latest.js').role, 'production', 'a word inside a name is not a directory');
});

test('P2-2: severity drops one step for build and CI code and two for tooling, tests and fixtures, and the finding says so; nothing is dropped', () => {
  const fs = [
    { id: 'a', kind: 'sast', severity: 'critical', file: 'test/FakeData/Model/User.hs', vuln: 'Weak hash' },
    { id: 'b', kind: 'sast', severity: 'medium', file: 'tools/checksum/main.go', vuln: 'MD5' },
    { id: 'c', kind: 'sast', severity: 'high', file: '.github/workflows/rerun.rb', vuln: 'Process call' },
    { id: 'd', kind: 'sast', severity: 'high', file: 'src/app.rb', vuln: 'Command injection' },
    { id: 'e', kind: 'sast', severity: 'low', file: 'scripts/x.py', vuln: 'x' },
  ];
  assert.equal(applyCodeRole(fs), 4);
  assert.deepEqual(fs.map((f) => f.severity), ['medium', 'info', 'medium', 'high', 'info']);
  assert.deepEqual(fs.map((f) => f.originalSeverity || null), ['critical', 'medium', 'high', null, 'low']);
  assert.match(fs[0].severityNote, /^lowered from critical: the file is test, fixture or benchmark code \(path test\/\)$/);
  assert.equal(fs.length, 5);
  // idempotent: a second pass lowers nothing further
  assert.equal(applyCodeRole(fs), 0);
  assert.deepEqual(fs.map((f) => f.severity), ['medium', 'info', 'medium', 'high', 'info']);
});

test('P2-2: an advisory, real secret material and a rule about a configuration file keep their severity wherever they are', () => {
  const fs = [
    { kind: 'sca', type: 'vulnerable_dep', osvId: 'OSV-T-1', severity: 'critical', file: 'tools/gen/package-lock.json' },
    { kind: 'secret', credentialRole: 'secret-material', credentialStrength: 'provider', severity: 'critical', file: 'test/fixtures/keys.js' },
    { kind: 'sast', severity: 'critical', file: '.github/workflows/deploy.yml', vuln: 'Pipeline: outsider event field in a run script' },
    { kind: 'secret', credentialRole: 'synthetic', severity: 'medium', file: 'test/fixtures/keys.js' },
  ];
  applyCodeRole(fs);
  assert.deepEqual(fs.map((f) => f.severity), ['critical', 'critical', 'critical', 'info']);
});

test('P2-1: what a finding rests on is read from what it carries', () => {
  assert.equal(evidenceBasisOf({ kind: 'sca', osvId: 'X' }), 'advisory');
  assert.equal(evidenceBasisOf({ kind: 'sast', parser: 'IR-TAINT' }), 'data-flow');
  assert.equal(evidenceBasisOf({ kind: 'sast', parser: 'STRUCTURAL', chain: [{ label: 'req.query.id' }, { label: 'db.query' }] }), 'data-flow');
  assert.equal(evidenceBasisOf({ kind: 'sast', parser: 'JS', proof: { verdict: 'feasible' } }), 'proof');
  assert.equal(evidenceBasisOf({ kind: 'sast', parser: 'JS', cwe: 'CWE-78', proof: { verdict: 'unproven' }, snippet: 'raise "found `#{name}`"' }), 'pattern');
  // a missing control is a statement about the code as written, not a claim that outside input reaches a sink
  assert.equal(evidenceBasisOf({ kind: 'sast', parser: 'JS', cwe: 'CWE-352', vuln: 'Missing CSRF protection' }), 'code-structure');
  assert.equal(evidenceBasisOf({ kind: 'logic', cwe: 'CWE-863', vuln: 'Always-True Authorization Clause' }), 'code-structure');
  assert.equal(evidenceBasisOf({ kind: 'sast', parser: 'JS', snippet: 'exec("ls " + req.query.dir)' }), 'pattern-with-source');
  assert.equal(evidenceBasisOf({ kind: 'logic', vuln: 'Sensitive Route Without Auth: GET /users/:id' }), 'route-declaration');
  assert.equal(evidenceBasisOf({ kind: 'iac', vuln: 'SSH root login enabled' }), 'configuration');
  assert.equal(evidenceBasisOf({ kind: 'secret', credentialRole: 'secret-material', credentialStrength: 'provider' }), 'secret-material');
  assert.equal(evidenceBasisOf({ kind: 'secret', credentialRole: 'name-or-label' }), 'pattern');
});

test('P2-1: a pattern-only match is capped at medium and labelled; evidence keeps high and critical', () => {
  const fs = [
    { id: 'p', kind: 'sast', parser: 'JS', cwe: 'CWE-78', severity: 'critical', vuln: 'Command Injection', snippet: 'raise "found `#{name}`"', proof: { verdict: 'unproven' } },
    { id: 'q', kind: 'sast', parser: 'JS', cwe: 'CWE-22', severity: 'high', vuln: 'Path Traversal', snippet: 'fs.readFileSync(TARGET_ROOT + name)' },
    { id: 'r', kind: 'sast', parser: 'IR-TAINT', severity: 'critical', vuln: 'SQL injection' },
    { id: 's', kind: 'sast', parser: 'JS', severity: 'critical', vuln: 'Command Injection', snippet: 'cp.exec("ls " + req.query.d)' },
    { id: 't', kind: 'sca', osvId: 'OSV-T-2', severity: 'critical' },
    { id: 'u', kind: 'sast', parser: 'JS', cwe: 'CWE-79', severity: 'low', vuln: 'x', snippet: 'y' },
    { id: 'v', kind: 'sast', parser: 'JS', cwe: 'CWE-352', severity: 'high', vuln: 'Missing CSRF protection on state-changing route' },
  ];
  assert.equal(applyEvidenceCap(fs), 2);
  assert.deepEqual(fs.map((f) => f.severity), ['medium', 'medium', 'critical', 'critical', 'critical', 'low', 'high']);
  assert.equal(fs[0].validation, 'pattern match, not validated'); assert.equal(fs[0].originalSeverity, 'critical'); assert.equal(fs[0].severityCap, 'pattern-only');
  assert.equal(fs[5].validation, 'pattern match, not validated', 'a low pattern match is labelled too');
  assert.equal(fs[2].validation, undefined);
  // the acceptance rule: nothing above medium is unproven with no evidence
  for (const f of fs) if (['high', 'critical'].includes(f.severity)) assert.notEqual(f.evidenceBasis, 'pattern');
  assert.equal(applyEvidenceCap(fs), 0, 'idempotent');
});
