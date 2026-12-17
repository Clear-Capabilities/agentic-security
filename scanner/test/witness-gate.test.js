// The witness gate (posture/witness-gate.js): confirmed needs the effect on the attack input and its absence on a harmless one.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { buildWitness, tierFromRuns, gateFinding, withoutWitness, witnessProgram, ORACLES } from '../src/posture/witness-gate.js';
import { sandboxAvailable } from '../src/sandbox/index.js';

const noSbx = !sandboxAvailable() ? 'no confinement backend on this host: the execution tests did not run' : false;
const finding = { id: 'f1', file: 'serve.mjs', line: 4, cwe: 'CWE-22', family: 'path-traversal' };
const VULNERABLE = "import fs from 'node:fs';\nimport path from 'node:path';\nexport function readUnder(root, name) {\n  return fs.readFileSync(path.join(root, name), 'utf8');\n}\n";
const FIXED = "import fs from 'node:fs';\nimport path from 'node:path';\nexport function readUnder(root, name) {\n  const p = path.resolve(root, name);\n  if (p !== root && !p.startsWith(root + path.sep)) throw new Error('outside');\n  return fs.readFileSync(p, 'utf8');\n}\n";
const spec = (over = {}) => ({ oracle: 'path-traversal', target: 'serve.mjs', exportName: 'readUnder', call: '(target, input, env) => target(env.root, input)', attackInput: 'env.outsideRelative', controlInput: 'env.inside', ...over });

describe('building a witness', () => {
  test('a well-formed witness builds two programs that differ only in the input', () => {
    const b = buildWitness(spec());
    assert.equal(b.ok, true);
    const a = b.witness.attack.split('\n'); const c = b.witness.control.split('\n');
    assert.equal(a.length, c.length);
    assert.deepEqual(a.map((l, i) => (l === c[i] ? null : i)).filter((x) => x !== null).length, 1);
    assert.match(b.witness.digest, /^sha256:[0-9a-f]{64}$/);
    assert.equal(b.witness.cwe, 'CWE-22');
  });
  test('a call that could reach the effect without the code under test is refused', () => {
    for (const call of ["(target, input, env) => require('fs').readFileSync(input)", '(target, input, env) => process.exit(0)', '(target, input, env) => globalThis.x = input', '(target, input, env) => import(input)', '(target, input, env) => ({}).constructor(input)']) {
      const b = buildWitness(spec({ call }));
      assert.equal(b.ok, false, call);
      assert.match(b.reason, /could produce the effect without the code under test/);
    }
  });
  test('every other malformed witness is refused with its reason', () => {
    assert.match(buildWitness(spec({ oracle: 'nope' })).reason, /unknown oracle/);
    assert.match(buildWitness(spec({ target: '../x.mjs' })).reason, /inside the project/);
    assert.match(buildWitness(spec({ target: '/etc/x.mjs' })).reason, /inside the project/);
    assert.match(buildWitness(spec({ exportName: 'a b' })).reason, /not an identifier/);
    assert.match(buildWitness(spec({ call: 'function (t) {}' })).reason, /written as/);
    assert.match(buildWitness(spec({ call: '(target, input, env) => target(env.root, env.outsideRelative)' })).reason, /never uses its input/);
    assert.match(buildWitness(spec({ controlInput: 'env.outsideRelative' })).reason, /are the same/);
    assert.match(buildWitness(spec({ attackInput: 'x'.repeat(3000) })).reason, /too long/);
    assert.equal(buildWitness(null).ok, false);
  });
  test('the token is made inside the program and the call never receives it', () => {
    for (const oracle of Object.keys(ORACLES)) {
      const code = witnessProgram({ oracle, target: 'a.mjs', call: '(target, input, env) => target(input)', input: '1' });
      assert.match(code, /const TOKEN = 'w' \+ crypto\.randomBytes/);
      assert.ok(!/call\(target, input, env, TOKEN\)/.test(code));
      assert.ok(!/env = \{[^}]*\btoken:/.test(code), `${oracle} hands the token to the call`);
    }
  });
});

describe('the tier two runs support', () => {
  const ran = (shown) => ({ ran: true, shown });
  test('confirmed needs the effect on the attack and its absence on the control', () => {
    assert.equal(tierFromRuns(ran(true), ran(false)).tier, 'confirmed');
  });
  test('everything else is a lead, with the reason', () => {
    assert.deepEqual([tierFromRuns(ran(true), ran(true)).outcome, tierFromRuns(ran(true), ran(true)).tier], ['witness-rejected', 'lead']);
    assert.equal(tierFromRuns(ran(false), null).outcome, 'no-effect');
    assert.equal(tierFromRuns({ ran: false, reason: 'no sandbox' }, null).outcome, 'not-run');
    assert.equal(tierFromRuns(ran(true), { ran: false, reason: 'timed out' }).outcome, 'control-not-run');
    assert.equal(tierFromRuns(ran(true), null).tier, 'lead');
    assert.equal(tierFromRuns(null, null).tier, 'lead');
  });
  test('a witness that cannot be built leaves a lead and runs nothing', async () => {
    let calls = 0;
    const r = await gateFinding(finding, spec({ oracle: 'nope' }), { prove: async () => { calls++; return {}; } });
    assert.equal(r.witnessTier, 'lead');
    assert.equal(r.witnessEvidence.outcome, 'not-built');
    assert.equal(calls, 0);
  });
  test('the control is not run when the attack showed nothing; a finding with no witness is a lead', async () => {
    let calls = 0;
    const r = await gateFinding(finding, spec(), { prove: async () => { calls++; return { proofTier: 'proof-failed', proofEvidence: { ran: true } }; } });
    assert.equal(calls, 1);
    assert.equal(r.witnessEvidence.outcome, 'no-effect');
    assert.equal(withoutWitness(finding).witnessEvidence.outcome, 'not-attempted');
    assert.equal(withoutWitness(r), r);
  });
  test('a sandbox that could not start leaves a lead, not a failed witness', async () => {
    const r = await gateFinding(finding, spec(), { prove: async () => ({ proofTier: 'unproven', proofEvidence: { ran: false, reason: 'no confinement primitive available' } }) });
    assert.equal(r.witnessTier, 'lead');
    assert.equal(r.witnessEvidence.outcome, 'not-run');
    assert.match(r.witnessEvidence.reason, /no confinement/);
  });
});

describe('executed in the sandbox', () => {
  test('the vulnerable code is confirmed', { skip: noSbx }, async () => {
    const r = await gateFinding(finding, spec(), { files: { 'serve.mjs': VULNERABLE } });
    assert.equal(r.witnessTier, 'confirmed', JSON.stringify(r.witnessEvidence));
    assert.deepEqual(r.witnessEvidence.attack, { ran: true, shown: true });
    assert.deepEqual(r.witnessEvidence.control, { ran: true, shown: false });
  });
  test('the same witness on the fixed code shows nothing', { skip: noSbx }, async () => {
    const r = await gateFinding(finding, spec(), { files: { 'serve.mjs': FIXED } });
    assert.equal(r.witnessTier, 'lead');
    assert.equal(r.witnessEvidence.outcome, 'no-effect');
  });
  test('a witness whose effect does not depend on the input is rejected', { skip: noSbx }, async () => {
    // the control input is ALSO the outside file, written differently: the effect appears in both runs
    const r = await gateFinding(finding, spec({ controlInput: 'env.outsideAbsolute', call: '(target, input, env) => target("/", input.length ? env.outsideAbsolute : input)' }), { files: { 'serve.mjs': VULNERABLE } });
    assert.equal(r.witnessTier, 'lead');
    assert.equal(r.witnessEvidence.outcome, 'witness-rejected');
  });
  test('a target that cannot be loaded is a lead (the run reached no check), never confirmed', { skip: noSbx }, async () => {
    const r = await gateFinding(finding, spec(), { files: { 'serve.mjs': 'import "./missing-dependency.mjs";\nexport const readUnder = 1;\n' } });
    assert.equal(r.witnessTier, 'lead');
    assert.notEqual(r.witnessEvidence.outcome, 'confirmed');
  });
  test('markup, prototype and command oracles confirm a vulnerable function and not a safe one', { skip: noSbx }, async () => {
    const cases = [
      { oracle: 'markup-injection', attackInput: 'env.element', controlInput: '"hello"', call: '(target, input, env) => target(input)', bad: 'export default (s) => `<p>${s}</p>`;\n', good: 'export default (s) => `<p>${String(s).replace(/[&<>"]/g, (c) => "&#" + c.charCodeAt(0) + ";")}</p>`;\n' },
      { oracle: 'prototype-pollution', attackInput: 'env.json', controlInput: '"{\\"a\\":{\\"b\\":1}}"', call: '(target, input, env) => target({}, JSON.parse(input))', bad: 'export default function merge(a, b) { for (const k in b) { if (b[k] && typeof b[k] === "object") { a[k] = merge(a[k] || {}, b[k]); } else a[k] = b[k]; } return a; }\n', good: 'export default function merge(a, b) { for (const k of Object.keys(b)) { if (k === "__proto__") continue; if (b[k] && typeof b[k] === "object") { a[k] = merge(Object.hasOwn(a, k) ? a[k] : {}, b[k]); } else a[k] = b[k]; } return a; }\n' },
      { oracle: 'command-injection', attackInput: '"x; " + env.markerCommand', controlInput: '"x"', call: '(target, input, env) => target(input)', bad: "import { execSync } from 'node:child_process';\nexport default (name) => execSync('echo ' + name).toString();\n", good: "import { execFileSync } from 'node:child_process';\nexport default (name) => execFileSync('echo', [name]).toString();\n" },
    ];
    for (const c of cases) {
      const s = { oracle: c.oracle, target: 'lib.mjs', call: c.call, attackInput: c.attackInput, controlInput: c.controlInput };
      const bad = await gateFinding(finding, s, { files: { 'lib.mjs': c.bad } });
      assert.equal(bad.witnessTier, 'confirmed', `${c.oracle}: ${JSON.stringify(bad.witnessEvidence)}`);
      const good = await gateFinding(finding, s, { files: { 'lib.mjs': c.good } });
      assert.equal(good.witnessEvidence.outcome, 'no-effect', `${c.oracle}: ${JSON.stringify(good.witnessEvidence)}`);
    }
  });
});

describe('in the report', () => {
  test('the tier is copied through only when the gate attached a known one', async () => {
    const { normalizeFindings } = await import('../src/report/index.js');
    const base = { id: 'a', severity: 'high', file: 'a.js', line: 1, vuln: 'v', cwe: 'CWE-22', parser: 'REGEX', family: 'path-traversal' };
    const out = normalizeFindings({ findings: [{ ...base, witnessTier: 'confirmed', witnessEvidence: { outcome: 'confirmed' } }, { ...base, id: 'b', line: 2 }, { ...base, id: 'c', line: 3, witnessTier: 'certain' }] });
    const list = Array.isArray(out) ? out : out.findings || out.all || [];
    const byId = Object.fromEntries(list.map((f) => [f.id, f]));
    assert.equal(byId.a.witnessTier, 'confirmed');
    assert.deepEqual(byId.a.witnessEvidence, { outcome: 'confirmed' });
    assert.equal('witnessTier' in byId.b, false);
    assert.equal('witnessTier' in byId.c, false);
  });

  test('SARIF carries the tier and outcome for a gated finding and nothing for the others', async () => {
    const { toSARIF } = await import('../src/report/index.js');
    const base = { id: 'a', severity: 'high', file: 'a.js', line: 1, vuln: 'v', cwe: 'CWE-22', parser: 'REGEX', family: 'path-traversal', description: 'd', remediation: 'r' };
    const sarif = toSARIF({ findings: [{ ...base, witnessTier: 'lead', witnessEvidence: { outcome: 'no-effect' } }, { ...base, id: 'b', line: 2 }, { ...base, id: 'c', line: 3, witnessTier: 'certain' }] });
    const doc = typeof sarif === 'string' ? JSON.parse(sarif) : sarif;
    const props = doc.runs[0].results.map((r) => r.properties);
    assert.equal(props.length, 3);
    assert.deepEqual(props.filter((p) => 'witnessTier' in p).map((p) => [p.witnessTier, p.witnessOutcome]), [['lead', 'no-effect']]);
  });
});
