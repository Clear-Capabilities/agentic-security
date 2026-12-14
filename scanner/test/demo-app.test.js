// node --test  — pins the demo app's promised findings.
//
// examples/demo-app is the deliberately-vulnerable project every tutorial in
// docs/guides/ scans. The quickstart shows a reader specific findings and
// fixes one of them. If a detector change silently stopped one of those
// findings from firing, the tutorial would lie and nobody would notice.
//
// This test is a CONTRACT, not a precision measurement: it asserts each
// promised vulnerability CLASS still fires (by family/vuln substring), not an
// exact count — so ordinary detector tuning that adds or merges findings does
// not break it, but dropping a whole class the docs promise does.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScan } from '../src/runScan.js';
import { normalizeFindings, exitCodeFor } from '../src/report/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEMO = path.resolve(__dirname, '..', '..', 'examples', 'demo-app');

test('demo-app: every vulnerability class the tutorials promise still fires', async () => {
  const { scan } = await runScan(DEMO);
  const findings = normalizeFindings(scan);
  const has = (re, label) =>
    assert.ok(findings.some(f => re.test(`${f.vuln} ${f.description || ''}`)), `missing: ${label}`);

  // server.js
  has(/SQL Injection/i, 'SQL injection (server.js db.query)');
  has(/Code Injection|eval/i, 'code injection (server.js eval)');
  has(/IDOR|Object Level Authorization|Missing (Authentication|auth)/i,
    'missing auth / BOLA on DELETE /orders/:id');

  // auth.js
  has(/MD5|Weak hash|Password Hashing/i, 'weak password hashing (auth.js MD5)');
  has(/Hardcoded credential|secret/i, 'hardcoded API key (auth.js)');

  // ai-assistant.js
  has(/Prompt Injection|Prompt Template/i, 'prompt injection (ai-assistant.js)');

  // report.py
  assert.ok(
    findings.some(f => /report\.py$/.test(f.file) && /SQL Injection/i.test(f.vuln)),
    'missing: Python SQL injection (report.py)');

  // Dockerfile
  has(/Dockerfile/i, 'Dockerfile hygiene finding');

  // package.json — SCA over the vulnerable dependency pins
  assert.ok(
    findings.some(f => /package\.json$/.test(f.file) && /(CVE-|GHSA-)/.test(`${f.vuln} ${f.description || ''}`)),
    'missing: SCA CVE finding on a pinned dependency');
});

test('demo-app: the verdict is "not safe to deploy" (critical present)', async () => {
  const { scan } = await runScan(DEMO);
  // report.py's SQL injection is critical; exit code 3 is the critical verdict.
  assert.equal(exitCodeFor(scan), 3, 'demo app should exit 3 (critical findings present)');
});

// 0.228.23: the multi-sink aggregate has no source line of its own, so its
// provenance is "not applicable"; the sinks it groups keep their own and
// strict mode still checks each of them. Before this the aggregate came back
// "partial" on every committed repository and strict failed on the demo app.
test('demo-app: strict CI passes on a committed copy; the multi-sink aggregate is not-applicable, its sinks are complete', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const { spawnSync } = await import('node:child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'demo-strict-'));
  try {
    fs.cpSync(DEMO, dir, { recursive: true, filter: (p) => !p.includes(`${path.sep}.agentic-security`) });
    const git = (...a) => spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, encoding: 'utf8' });
    assert.equal(git('init', '-q').status, 0);
    assert.equal(git('add', '-A').status, 0);
    assert.equal(git('commit', '-q', '-m', 'demo').status, 0);
    const bin = path.resolve(__dirname, '..', 'bin', 'agentic-security.js');
    const r = spawnSync(process.execPath, [bin, 'ci', dir, '--assurance', 'strict'], { encoding: 'utf8', env: { ...process.env, CI: '' }, timeout: 300000 });
    const out = `${r.stdout}${r.stderr}`;
    assert.match(out, /assurance gate PASSED \(mode=strict\)/, out.slice(-1500));
    const findings = JSON.parse(fs.readFileSync(path.join(dir, '.agentic-security', 'findings.json'), 'utf8'));
    const list = findings.findings || findings;
    const agg = list.filter((f) => String(f.id).startsWith('multi-sink:'));
    assert.ok(agg.length >= 1, 'the demo app produces a multi-sink aggregate');
    for (const f of agg) {
      assert.equal(f.findingProvenance?.status, 'not_available');
      assert.equal(f.findingProvenance?.applicability, 'not-applicable');
      for (const s of list.filter((g) => g.file === f.file && g.line === f.line && g !== f)) {
        assert.equal(s.findingProvenance?.status, 'complete', `constituent ${s.id} keeps its own resolved provenance`);
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
