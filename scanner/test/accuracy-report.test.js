// REP-01 and REP-03: every report format is built from one decision record per finding.
// Synthetic input only. No model call, no network, no clock.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vm from 'node:vm';
import { normalizeFindings, toJSON, toSARIF, toJUnit, toHTML, toCLI, toProTable, toShipVerdict } from '../src/report/index.js';
import { checkReconciliation, buildReportSummary, evidenceOf, sectionOf, REPORT_DISPOSITIONS } from '../src/report/decision-record.js';

// A scan root under the home directory of whoever runs the suite, so the path test exercises a real home prefix.
const HOME = os.homedir();
const ROOT = path.join(HOME, 'work', 'sample-repo');
const abs = (rel) => path.join(ROOT, rel);
const META = { scanId: 'scan-fixed', startedAt: '2026-01-01T00:00:00.000Z', durationMs: 0, root: ROOT };

// All seven kinds (SAST, secrets, dependencies, license, hardening, pipeline/IaC, logic) plus one kind no template names.
// Dispositions are mixed, and most rows carry none.
function makeScan({ proven = false } = {}) {
  return {
    filesScanned: 12,
    findings: [
      { id: 'sast-1', vuln: 'SQL Injection', severity: 'critical', cwe: 'CWE-89', file: abs('src/db.js'), line: 10, parser: 'IR-TAINT', family: 'sqli',
        snippet: `// loaded from ${abs('src/db.js')}`, chain: [{ file: abs('src/routes.js'), line: 3, label: 'req.query' }, { file: abs('src/db.js'), line: 10, label: 'db.query' }],
        validator_verdict: 'accept', disposition: 'needs-review', dispositionDetail: { reason: 'a model judged it plausible; no independent evidence yet', missingEvidence: ['a reproducible test or an independent reviewer'] },
        exposedInProd: true, reachable: true },
      { id: 'sast-2', vuln: 'Command Injection', severity: 'critical', cwe: 'CWE-78', file: abs('src/run.js'), line: 4, parser: 'IR-TAINT', family: 'cmdi',
        disposition: 'confirmed', dispositionDetail: { reason: 'reproduced by an executed test' }, ...(proven ? { proofTier: 'execution-proven' } : {}) },
      { id: 'sast-3', vuln: 'Path Traversal', severity: 'high', cwe: 'CWE-22', file: abs('src/files.js'), line: 7, parser: 'SAST', family: 'path',
        unvalidated: true, validator_skipped_reason: 'no model endpoint configured', disposition: 'unvalidated', dispositionDetail: { reason: 'no review attempted' } },
      { id: 'sast-4', vuln: 'Weak Hash', severity: 'medium', cwe: 'CWE-328', file: abs('src/hash.js'), line: 2, parser: 'SAST', family: 'crypto', originalSeverity: 'high', unreachable: true },
      { id: 'sast-5', vuln: 'Reflected XSS', severity: 'high', cwe: 'CWE-79', file: abs('src/view.js'), line: 21, parser: 'SAST', family: 'xss', confidence: 0.1 },
      { id: 'iac-1', kind: 'iac', vuln: 'Workflow runs untrusted input', severity: 'high', cwe: 'CWE-94', file: abs('.github/workflows/ci.yml'), line: 14, parser: 'PIPELINE', family: 'workflow',
        disposition: 'needs-review', dispositionDetail: { reason: 'the workflow analysis found a plausible issue with unresolved facts' } },
      { id: 'hard-1', kind: 'hardening', vuln: 'Missing timeout', severity: 'low', file: abs('src/http.js'), line: 5, parser: 'SAST', family: 'timeout',
        disposition: 'hardening', dispositionDetail: { reason: 'improvement without a demonstrated exploitable weakness' } },
      { id: 'odd-1', kind: 'quantum-widget', vuln: 'Unrecognised kind of row', severity: 'medium', file: abs('src/odd.js'), line: 1, parser: 'NEW', family: 'new' },
    ],
    secrets: [
      { id: 'sec-1', vuln: 'Hardcoded API Key', severity: 'critical', file: abs('config/app.env'), line: 3, masked: 'abcd****' },
      { id: 'sec-2', vuln: 'Hardcoded API Key', severity: 'high', file: 'git-history:1234abcd:config/old.env', line: 9, _historical: true, commit: '1234abcd' },
    ],
    logicVulns: [
      { id: 'logic-1', vuln: 'Missing ownership check', severity: 'high', cwe: 'CWE-639', file: abs('src/orders.js'), line: 30 },
      { id: 'lic-1', kind: 'license', vuln: 'License inventory: left-pad MIT', severity: 'info', file: 'package.json', line: 0, package: 'left-pad', version: '1.0.0', license: 'MIT' },
      { id: 'lic-2', kind: 'license', vuln: 'License inventory: widget GPL-3.0', severity: 'high', file: 'package.json', line: 0, package: 'widget', version: '2.0.0', license: 'GPL-3.0' },
      { id: 'lic-3', kind: 'license', vuln: 'License inventory: gadget unknown', severity: 'medium', file: 'package.json', line: 0, package: 'gadget', version: '0.1.0', license: null },
      { id: 'hard-2', kind: 'hardening', vuln: 'Dependency is three majors behind', severity: 'low', file: 'package.json', line: 0 },
      { id: 'hard-3', kind: 'hardening', vuln: 'No lockfile integrity check', severity: 'critical', file: path.join(HOME, 'elsewhere', 'tool.json'), line: 0 },
    ],
    supplyChain: [
      // Same file, line and title: the legacy id is identical for all three, so only the decision key tells them apart.
      { type: 'vulnerable_dep', vuln: 'Vulnerable Dependency', severity: 'high', filePath: abs('package.json'), name: 'left-pad', version: '1.0.0', ecosystem: 'npm', osvId: 'ADV-0001', reachabilityTier: 'function-reachable' },
      { type: 'vulnerable_dep', vuln: 'Vulnerable Dependency', severity: 'high', filePath: abs('package.json'), name: 'widget', version: '2.0.0', ecosystem: 'npm', osvId: 'ADV-0002', reachabilityTier: 'transitive-only' },
      { type: 'vulnerable_dep', vuln: 'Vulnerable Dependency', severity: 'high', filePath: abs('package.json'), name: 'widget', version: '2.0.0', ecosystem: 'npm', osvId: 'ADV-0002' },
    ],
    suppressions: [
      { vuln: 'Old claim', file: 'src/gone.js', line: 1, disposition: 'refuted', reason: 'guard-proven' },
      { vuln: 'Accepted risk', file: 'src/kept.js', line: 2, reason: 'custom-rule:reviewed' },
    ],
  };
}
const TOTAL = 8 + 2 + 6 + 3;
const KINDS = ['sast', 'secret', 'sca', 'license', 'hardening', 'iac', 'logic', 'quantum-widget'];

function htmlParts(html) {
  const grab = (name) => JSON.parse(new RegExp(`^const ${name} = (.*);$`, 'm').exec(html)[1]);
  const logic = /\/\*view-logic:start\*\/([\s\S]*?)\/\*view-logic:end\*\//.exec(html)[1];
  const ctx = {};
  vm.runInNewContext(`${logic}; this.computeView = computeView;`, ctx);
  return { FINDINGS: grab('FINDINGS'), SECTIONS: grab('SECTIONS'), computeView: ctx.computeView };
}

// key -> { disposition, gates[] } as each format states it.
function decisionsFromObjects(decisions) {
  return Object.fromEntries(decisions.map((d) => [d.key, { disposition: d.disposition, gates: d.gateReasons.map((g) => `${g.gate}: ${g.reason}`) }]));
}
function decisionsFromJUnit(xml) {
  const out = {};
  for (const m of xml.matchAll(/<!\[CDATA\[([\s\S]*?)\]\]><\/failure>/g)) {
    const lines = m[1].split('\n');
    const key = lines.find((l) => l.startsWith('key: ')).slice(5);
    out[key] = { disposition: lines.find((l) => l.startsWith('disposition: ')).slice(13), gates: lines.filter((l) => l.startsWith('gate ')).map((l) => l.slice(5)) };
  }
  return out;
}
function decisionsFromCLI(text) {
  const out = {}; let last = null;
  for (const l of text.split('\n').map((x) => x.trim())) {
    const d = /^decision: (\S+)\s+key: (\S+)/.exec(l);
    if (d) { last = d[2]; out[last] = { disposition: d[1], gates: [] }; continue; }
    if (l.startsWith('gates: ') && last) out[last].gates = l.slice(7).split(' | ');
  }
  return out;
}
const sortKeys = (o) => Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]]));

test('visibility: every kind present has a section, an unknown kind gets a fallback, and reset returns the total', () => {
  const html = toHTML(makeScan(), META);
  const { FINDINGS, SECTIONS, computeView } = htmlParts(html);
  assert.equal(FINDINGS.length, TOTAL);
  assert.deepEqual(SECTIONS.map((s) => s.kind).sort(), [...KINDS].sort());
  assert.equal(SECTIONS.reduce((n, s) => n + s.count, 0), TOTAL, 'section counts add up to the total');
  const fallback = SECTIONS.find((s) => s.kind === 'quantum-widget');
  assert.equal(fallback.fallback, true); assert.equal(fallback.count, 1);
  assert.equal(sectionOf('something-new').fallback, true);
  // Every row lands in a section that is drawn; nothing is left outside the sections.
  const all = computeView(FINDINGS, SECTIONS, { q: '', sev: '', kind: '', disp: '' });
  assert.equal(all.shown, TOTAL);
  assert.equal(all.sections.length, KINDS.length);
  for (const s of all.sections) assert.equal(s.after, s.before);
  assert.equal(all.sections.find((s) => s.kind === 'license').before, 3);
  assert.equal(all.sections.find((s) => s.kind === 'hardening').before, 3);
  // A filter changes the count after it and never the count before it.
  const lic = computeView(FINDINGS, SECTIONS, { q: '', sev: '', kind: 'license', disp: '' });
  assert.equal(lic.shown, 3);
  assert.deepEqual(lic.sections.map((s) => [s.kind, s.before]), all.sections.map((s) => [s.kind, s.before]));
  assert.equal(lic.sections.find((s) => s.kind === 'sast').after, 0);
  const unc = computeView(FINDINGS, SECTIONS, { q: '', sev: 'high', kind: '', disp: 'unclassified' });
  assert.ok(unc.shown > 0 && unc.shown < TOTAL);
  // Reset is the empty filter.
  assert.equal(computeView(FINDINGS, SECTIONS, { q: '', sev: '', kind: '', disp: '' }).shown, TOTAL);
  // A row whose section the page was not told about still gets one.
  const stray = computeView([...FINDINGS, { kind: 'later-kind', severity: 'low' }], SECTIONS, { q: '', sev: '', kind: '', disp: '' });
  assert.equal(stray.shown, TOTAL + 1);
  assert.equal(stray.sections.at(-1).kind, 'later-kind');
  // The static page names every section with its count, and has the reset control and the before/after counter.
  for (const s of SECTIONS) assert.ok(html.includes(`href="#sec-${encodeURIComponent(s.kind)}"`), `section link for ${s.kind}`);
  assert.match(html, /id="reset"/);
  assert.match(html, /sec\.after \+ ' of ' \+ sec\.before/);
});

test('visibility: license and hardening rows have their own views and do not inflate security severity counts', () => {
  const s = toJSON(makeScan(), META).reportSummary;
  assert.deepEqual(s.byView, { security: 13, license: 3, maintenance: 3 });
  // Three critical rows are security findings; the fourth critical is a maintenance row and is not counted with them.
  assert.equal(s.bySeverity.critical, 4);
  assert.equal(s.byViewSeverity.security.critical, 3);
  assert.equal(s.byViewSeverity.maintenance.critical, 1);
  assert.equal(s.byViewSeverity.license.high, 1);
  const html = toHTML(makeScan(), META);
  assert.match(html, /Security findings by severity \(13\)/);
  assert.match(html, /13 security &middot; 3 license inventory &middot; 3 hardening \/ maintenance &middot; 0 confirmed/);
});

test('reconciliation: one disposition per row, missing is unclassified, every breakdown sums to the total', () => {
  const scan = makeScan();
  const rows = normalizeFindings(scan, { root: ROOT });
  assert.equal(rows.length, TOTAL);
  for (const f of rows) assert.ok(REPORT_DISPOSITIONS.includes(f.decision.disposition), `${f.id} has one known disposition`);
  assert.equal(new Set(rows.map((f) => f.decision.key)).size, TOTAL, 'keys are unique even where legacy ids repeat');
  assert.ok(new Set(rows.map((f) => f.id)).size < TOTAL, 'the fixture really has repeated legacy ids');
  const s = buildReportSummary(rows, scan);
  const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);
  for (const k of ['bySeverity', 'byKind', 'bySection', 'byView', 'byDisposition']) assert.equal(sum(s[k]), TOTAL, `${k} sums to the total`);
  // Explicit: 2 needs-review, 1 confirmed claim without evidence (reported needs-review), 1 unvalidated, 1 hardening.
  assert.deepEqual(s.byDisposition, { confirmed: 0, 'needs-review': 3, unvalidated: 1, hardening: 1, refuted: 0, unclassified: 14 });
  assert.equal(s.byKind.sast, 5); assert.equal(s.byKind.license, 3); assert.equal(s.byKind['quantum-widget'], 1);
  // Historical, filtered and suppressed items are stated apart and are not in the total.
  assert.equal(s.separate.historical, 1); assert.equal(s.separate.suppressed, 1);
  assert.deepEqual(s.separate.filtered, { possibleTier: 0, advisoryHypotheses: 0, groupedClaims: 0 });
  assert.equal(s.historicalInTotal, 1);
  assert.equal(s.reconciles, true); assert.deepEqual(s.diagnostics, []);
});

test('reconciliation: the check reports a mismatch as a diagnostic, and passes a consistent summary', () => {
  const scan = makeScan();
  const good = buildReportSummary(normalizeFindings(scan, { root: ROOT }), scan);
  assert.equal(checkReconciliation(good).ok, true);
  // The shape of the reviewed defect: disposition counts that add up to more than the rows.
  const bad = structuredClone(good);
  bad.byDisposition.unvalidated += 50;
  const r = checkReconciliation(bad);
  assert.equal(r.ok, false);
  assert.equal(r.diagnostics.length, 1);
  assert.match(r.diagnostics[0], /by disposition sums to total \(expected 19, got 69\)/);
  const dup = structuredClone(good); dup.distinctKeys -= 1;
  assert.match(checkReconciliation(dup).diagnostics[0], /unique key/);
  const odd = structuredClone(good); odd.byDisposition.unclassified -= 1; odd.byDisposition.invented = 1;
  assert.ok(checkReconciliation(odd).diagnostics.some((d) => /outside the report vocabulary/.test(d)));
});

test('export parity: HTML, CLI text, JSON, SARIF and JUnit carry the same keys and decisions', () => {
  const json = toJSON(makeScan(), META);
  const sarif = toSARIF(makeScan(), META);
  const junit = toJUnit(makeScan(), META);
  const html = htmlParts(toHTML(makeScan(), META));
  const cli = toCLI(makeScan(), { color: false, root: ROOT });
  const want = sortKeys(decisionsFromObjects(json.findings.map((f) => f.decision)));
  assert.equal(Object.keys(want).length, TOTAL);
  assert.deepEqual(sortKeys(decisionsFromObjects(sarif.runs[0].results.map((r) => r.properties.decision))), want, 'SARIF');
  assert.deepEqual(sortKeys(decisionsFromObjects(html.FINDINGS.map((f) => f.decision))), want, 'HTML');
  assert.deepEqual(sortKeys(decisionsFromJUnit(junit)), want, 'JUnit');
  assert.deepEqual(sortKeys(decisionsFromCLI(cli)), want, 'CLI text');
  // The summaries agree too.
  assert.deepEqual(sarif.runs[0].invocations[0].properties.reportSummary, json.reportSummary);
  assert.match(junit, new RegExp(`<testsuite name="agentic-security" tests="${TOTAL}" failures="${TOTAL}"`));
  assert.match(junit, /<property name="reportSummary\.byDisposition\.unclassified" value="14"\/>/);
  assert.match(junit, /<property name="reportSummary\.omitted" value="0"\/>/);
  assert.match(cli, /By disposition: 0 confirmed, 3 needs-review, 1 unvalidated, 1 hardening, 0 refuted, 14 unclassified = 19/);
  // Every row of the full formats has a gate reason to inspect.
  for (const d of Object.values(want)) assert.ok(d.gates.length >= 1);
});

test('export parity: a format that restricts scope says how many rows it left out and why', () => {
  const table = toProTable(makeScan(), { color: false });
  assert.match(table, /Omitted from this table: 1 of 19 \(reason: confidence below 0\.3\)/);
  // It still states the whole report's reconciled counts.
  assert.match(table, /By disposition: .* = 19/);
  const none = makeScan(); none.findings[4].confidence = 0.9;
  assert.doesNotMatch(toProTable(none, { color: false }), /Omitted from this table/);
});

test('evidence is independent of severity: changing severity alone leaves every evidence field unchanged', () => {
  const a = normalizeFindings(makeScan({ proven: true }), { root: ROOT });
  const changed = makeScan({ proven: true });
  const flip = { critical: 'info', high: 'low', medium: 'critical', low: 'high', info: 'medium' };
  for (const list of [changed.findings, changed.secrets, changed.logicVulns, changed.supplyChain]) for (const f of list) f.severity = flip[f.severity];
  const b = normalizeFindings(changed, { root: ROOT });
  const evidence = (f) => { const { rawSeverity, severityAdjusted, ...rest } = f.decision; return rest; };
  const byKey = (rows) => Object.fromEntries(rows.map((f) => [f.decision.key, f]));
  const A = byKey(a); const B = byKey(b);
  assert.deepEqual(Object.keys(A).sort(), Object.keys(B).sort(), 'keys do not depend on severity');
  let moved = 0;
  for (const k of Object.keys(A)) {
    assert.deepEqual(evidence(B[k]), evidence(A[k]));
    if (A[k].severity !== B[k].severity) moved++;
  }
  assert.equal(moved, TOTAL, 'every severity really changed');
  // The separate fields exist and are separate: raw severity, validation state, proof, reachability, deployment evidence, gate reasons.
  const sql = a.find((f) => f.id === 'sast-1').decision;
  assert.equal(sql.validationState, 'model-accept');
  assert.equal(sql.proof.state, 'none');
  assert.equal(sql.reachability.state, 'reachable');
  assert.deepEqual(sql.deploymentEvidence, { state: 'present', basis: ['exposedInProd'] });
  assert.ok(sql.gateReasons.some((g) => g.gate === 'confirmation' && /model opinion cannot confirm/.test(g.reason)));
  // A row whose detector severity was adjusted keeps the detector's value, whatever the current label says.
  const weakA = a.find((f) => f.id === 'sast-4').decision; const weakB = b.find((f) => f.id === 'sast-4').decision;
  assert.equal(weakA.rawSeverity, 'high'); assert.equal(weakB.rawSeverity, 'high');
  assert.equal(weakA.severityAdjusted, true);
  assert.equal(weakA.reachability.state, 'unreachable');
  // Dependency reachability is read from its own tier, not from severity.
  const deps = a.filter((f) => f.kind === 'sca').map((f) => f.decision.reachability.state).sort();
  assert.deepEqual(deps, ['reachable', 'unknown', 'unreachable']);
});

test('confirmed: zero when no row carries confirming evidence, whatever the severity or the model said', () => {
  const scan = makeScan();
  // Three critical security rows, one model accept, one row recorded as confirmed with no proof behind it.
  const json = toJSON(scan, META);
  assert.equal(json.reportSummary.confirmed, 0);
  assert.equal(json.findings.filter((f) => f.severity === 'critical' && f.decision.confirmed).length, 0);
  const claimed = json.findings.find((f) => f.id === 'sast-2');
  assert.equal(claimed.disposition, 'confirmed', 'the stored field is preserved');
  assert.equal(claimed.decision.disposition, 'needs-review');
  assert.ok(claimed.decision.gateReasons.some((g) => /without an executed proof or an independent reviewer verdict/.test(g.reason)));
  // A validation that did not run does not promote, and says so.
  const skipped = json.findings.find((f) => f.id === 'sast-3').decision;
  assert.equal(skipped.validationState, 'not-run'); assert.equal(skipped.confirmed, false);
  assert.ok(skipped.gateReasons.some((g) => /did not run \(no model endpoint configured\)/.test(g.reason)));
  assert.equal(evidenceOf({ severity: 'critical', validator_verdict: 'accept' }).confirmed, false);
  assert.equal(evidenceOf({ severity: 'critical', proofTier: 'execution-proven' }).confirmed, false, 'a proof without a confirmed disposition is not counted');
  // Every format states the zero.
  assert.equal(toSARIF(makeScan(), META).runs[0].invocations[0].properties.reportSummary.confirmed, 0);
  assert.match(toJUnit(makeScan(), META), /<property name="reportSummary\.confirmed" value="0"\/>/);
  assert.match(toCLI(makeScan(), { color: false, root: ROOT }), /Confirmed: 0 of 19/);
  assert.match(toHTML(makeScan(), META), /Confirmed: 0\./);
  assert.doesNotMatch(toShipVerdict(makeScan(), { color: false }), /CONFIRMED/);
  // With the executed proof present, the same row is confirmed, once.
  const proven = toJSON(makeScan({ proven: true }), META);
  assert.equal(proven.reportSummary.confirmed, 1);
  assert.equal(proven.findings.find((f) => f.id === 'sast-2').decision.confirmed, true);
  assert.match(toShipVerdict(makeScan({ proven: true }), { color: false }), /1 CONFIRMED/);
});

test('no absolute host path: a scan root under a home directory never appears in any report output', () => {
  const outputs = {
    json: JSON.stringify(toJSON(makeScan(), META)),
    sarif: JSON.stringify(toSARIF(makeScan(), META)),
    junit: toJUnit(makeScan(), META),
    html: toHTML(makeScan(), META),
    cli: toCLI(makeScan(), { color: false, root: ROOT }),
  };
  for (const [name, text] of Object.entries(outputs)) {
    assert.ok(!text.includes(ROOT), `${name} contains the scan root`);
    assert.ok(!text.includes(HOME), `${name} contains the home directory`);
  }
  const rows = normalizeFindings(makeScan(), { root: ROOT });
  const sql = rows.find((f) => f.id === 'sast-1');
  assert.equal(sql.file, 'src/db.js');
  assert.deepEqual(sql.chain.map((h) => h.file), ['src/routes.js', 'src/db.js']);
  assert.equal(sql.snippet, '// loaded from src/db.js');
  assert.equal(rows.find((f) => f.kind === 'sca').file, 'package.json');
  // A path outside the root cannot be made repository-relative; its home prefix is still removed.
  assert.equal(rows.find((f) => f.id === 'hard-3').file, '~/elsewhere/tool.json');
  // Without a known root the home prefix is still never emitted.
  assert.ok(!JSON.stringify(normalizeFindings(makeScan())).includes(HOME));
  // The engine's own objects are not rewritten.
  const scan = makeScan(); normalizeFindings(scan, { root: ROOT });
  assert.equal(scan.findings[0].file, abs('src/db.js'));
  assert.equal(scan.findings[0].chain[0].file, abs('src/routes.js'));
});

test('determinism: every format is byte-identical across two builds of the same scan', () => {
  const build = () => [
    JSON.stringify(toJSON(makeScan(), META)), JSON.stringify(toSARIF(makeScan(), META)), toJUnit(makeScan(), META),
    toHTML(makeScan(), META), toCLI(makeScan(), { color: false, root: ROOT }),
  ];
  assert.deepEqual(build(), build());
  // Normalizing the same scan object again does not grow or reorder anything.
  const scan = makeScan();
  const first = JSON.stringify(normalizeFindings(scan, { root: ROOT }));
  assert.equal(JSON.stringify(normalizeFindings(scan, { root: ROOT })), first);
});
