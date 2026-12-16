// Review item 9 follow-up: a reject from a model running on this machine is flagged in the report. A local 9B model rejected both real
// vulnerabilities of the sealed run (bench/independent/README.md), so the report says what its rejects did: kept as needs-review, or
// removed when the legacy suppression switch is on. Hosted providers and scans with no reject get no caution.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { localRejectCaution, applyValidatorVerdicts } from '../src/llm-validator/index.js';
import { toShipVerdict } from '../src/report/index.js';

const rejected = () => [{ id: 'a', validator_verdict: 'reject' }, { id: 'b', validator_verdict: 'accept' }];

test('a local preset with a reject gets a caution that says the finding was kept', () => {
  for (const provider of ['mlx', 'ollama', 'local']) {
    const c = localRejectCaution(provider, rejected(), { suppress: false });
    assert.equal(c.rejects, 1);
    assert.equal(c.suppressed, false);
    assert.match(c.text, /kept as needs-review/);
  }
});

test('with the legacy suppression switch the caution says the findings were removed', () => {
  const c = localRejectCaution('mlx', rejected(), { suppress: true });
  assert.equal(c.suppressed, true);
  assert.match(c.text, /REMOVED/);
});

test('a hosted provider, no reject, or no provider gives no caution', () => {
  assert.equal(localRejectCaution('anthropic', rejected(), { suppress: false }), null);
  assert.equal(localRejectCaution('openai', rejected(), { suppress: false }), null);
  assert.equal(localRejectCaution('mlx', [{ validator_verdict: 'accept' }], { suppress: false }), null);
  assert.equal(localRejectCaution(null, rejected(), { suppress: false }), null);
});

test('a reject refused on strong provenance still counts as the model\'s reject', () => {
  const f = [{ id: 'a', validator_verdict: 'reject', parser: 'IR-TAINT', taintProven: true }];
  applyValidatorVerdicts(f, { legacyRejectSuppress: false });
  assert.equal(localRejectCaution('mlx', f, { suppress: false }).rejects, 1);
});

test('the default (ship) report prints the caution under AI Assistance', () => {
  const scan = { findings: [{ id: 'f1', severity: 'high', file: 'a.js', line: 3, vuln: 'Command Injection', cwe: 'CWE-78', description: 'd', remediation: 'r', parser: 'IR-TAINT', family: 'injection', confidence: 0.9, validator_verdict: 'reject' }], secrets: [], supplyChain: [], logicVulns: [], filesScanned: 1, aiAssistance: { scopeRole: 'validate', provider: 'mlx', model: 'm', egress: 'loopback-only', cloudFallback: false, stages: {}, rejectCaution: localRejectCaution('mlx', rejected(), { suppress: false }) } };
  const out = toShipVerdict(scan, { color: false });
  assert.match(out, /rejected by a local model are kept as needs-review/);
});
