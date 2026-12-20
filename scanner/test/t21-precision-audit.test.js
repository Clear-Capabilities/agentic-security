// PRD T2.1 — defects found by the systematic top-detector precision audit.
//
// Each test below pins a defect that unit tests did NOT catch, because each
// fixture an author writes by hand is shaped the way the author expects the
// code to look. These were all found by ranking detectors by VOLUME over real
// upstream code and then reading the lines they fired on.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/runScan.js';
import { normalizeFindings } from '../src/report/index.js';
import { setStateWritesEnabled } from '../src/posture/state-dir.js';
import { scanPhp } from '../src/sast/php.js';

async function findings(name, src, extra = {}) {
  setStateWritesEnabled(false);
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 't21-'));
  try {
    fs.writeFileSync(path.join(d, 'package.json'), '{"name":"t","version":"1.0.0"}');
    for (const [f, c] of Object.entries(extra)) fs.writeFileSync(path.join(d, f), c);
    fs.writeFileSync(path.join(d, name), src);
    const { scan } = await runScan(d);
    return normalizeFindings(scan) || [];
  } finally { setStateWritesEnabled(true); fs.rmSync(d, { recursive: true, force: true }); }
}

test('Hardcoded Secret: OAuth/OIDC protocol constants are not secrets', async () => {
  // 2nd-highest-volume rule; every sampled instance was public spec vocabulary
  // declared as a named constant, flagged only because the NAME says "token".
  const f = await findings('consts.go', [
    'package c',
    'const (',
    '\tGrantTypeRefreshToken = "refresh_token"',
    '\tTokenTypeURNAccessToken = "urn:ietf:params:oauth:token-type:access_token"',
    '\tAuthRecipeMethodMobileBasicAuth = "mobile_basic_auth"',
    ')',
  ].join('\n'), { 'go.mod': 'module t\n' });
  const hs = f.filter(x => /Hardcoded Secret/.test(String(x.vuln || '')));
  assert.deepEqual(hs, [], `public protocol vocabulary must not read as a secret: ${JSON.stringify(hs.map(x => x.snippet))}`);
});

test('Hardcoded Secret: a real credential is STILL reported', async () => {
  const f = await findings('real.go', 'package c\nconst apiKey = "sk_live_' + '4eC39HqLyjWDarjtT1zdp7dc"\n',
    { 'go.mod': 'module t\n' });
  assert.ok(f.some(x => /Hardcoded Secret/.test(String(x.vuln || ''))), 'the precision fix must not silence real secrets');
});

// Real customer false positive: `getpass()` collects a credential
// INTERACTIVELY at runtime — the only string literal in the source is the
// human-readable prompt. The rule's captured-value class matched newlines,
// so once the trigger word "token" (inside the prompt text) happened to be
// followed by ": " and then that string's own closing quote, the "value"
// swallowed everything up to the next unrelated quote anywhere below,
// fabricating a fake secret spanning subsequent function definitions.
test('Hardcoded Secret: getpass() prompt text is not a hardcoded credential', async () => {
  const f = await findings('auth.py', [
    'import getpass',
    '',
    'HUGGINGFACE_TOKEN = getpass.getpass("Enter your Hugging Face token: ")',
    '',
    'def main():',
    '    print("done")',
  ].join('\n'));
  const hs = f.filter(x => /Hardcoded Secret/.test(String(x.vuln || '')));
  assert.deepEqual(hs, [], `getpass() prompt text is not a credential: ${JSON.stringify(hs.map(x => x.snippet))}`);
});

test('Hardcoded Secret: a real inline Python credential is STILL reported', async () => {
  const f = await findings('auth2.py', 'API_TOKEN = "sk_live_' + '4eC39HqLyjWDarjtT1zdp7dc"\n');
  assert.ok(f.some(x => /Hardcoded Secret/.test(String(x.vuln || ''))),
    'the getpass() fix must not silence a real inline literal credential');
});

test('Missing Timeout: a function whose NAME merely ends in "fetch" is not an HTTP call', () => {
  // The rule's alternation had no leading word boundary, so `resetPageAndFetch(`
  // matched on its `Fetch(` substring.
  const re = /(?:await\s+)?\b(?:fetch|axios\.(?:get|post|put|patch|delete|request)|http\.(?:get|request)|https\.(?:get|request)|got)\s*\(/gi;
  for (const notACall of ['resetPageAndFetch()', 'prefetch(x)', 'myGot(']) {
    re.lastIndex = 0;
    assert.equal(re.test(notACall), false, `${notACall} is not an outbound HTTP request`);
  }
  for (const isACall of ['await fetch(url)', 'axios.get(u)', 'http.get(u)']) {
    re.lastIndex = 0;
    assert.equal(re.test(isACall), true, `${isACall} is an outbound HTTP request`);
  }
});

// Real customer false positive: a Python method literally named `fetch`
// (`def fetch(self, ...): ...`, then a wrapper declaration, then the call
// site `self.fetcher.fetch(...)`) fired this rule at all three locations —
// none of which perform outbound HTTP in Python — because the rule carried
// no langScope and matched the raw text "fetch(" regardless of language,
// with a hardcoded JS-only remediation to match. The real network sink
// (`self.session.get(..., timeout=(...))`, with an explicit timeout) never
// appeared in any of the three findings.
test('Missing Timeout: a Python method named fetch() is not a JS HTTP call', async () => {
  const f = await findings('fetcher.py', [
    'class PageFetcher(Protocol):',
    '    def fetch(self, candidate_id: str, source: dict) -> RetrievedPage: ...',
    '',
    'class PublicArticleFetcher:',
    '    def fetch(self, candidate_id: str, source: dict) -> RetrievedPage:',
    '        return self.session.get(source["url"], timeout=(5.0, 30.0))',
    '',
    'def process(fetcher, bundle):',
    '    page = fetcher.fetch(bundle.evidence_candidate_id, bundle.source)',
    '    return page',
  ].join('\n'));
  const mt = f.filter(x => /Missing Timeout on Outbound HTTP Request/.test(String(x.vuln || '')));
  assert.deepEqual(mt, [], `a Python method named fetch() is not a JS/Node HTTP call: ${JSON.stringify(mt.map(x => x.snippet))}`);
});

test('Missing Timeout: a real unguarded fetch() in JS is STILL reported', async () => {
  const f = await findings('client.js', 'async function load(url) {\n  return await fetch(url);\n}\n');
  assert.ok(f.some(x => /Missing Timeout on Outbound HTTP Request/.test(String(x.vuln || ''))),
    'the precision fix must not silence a real unguarded fetch() in JS');
});

test('PHP: backticks inside a comment are prose, not shell execution', () => {
  // Highest-volume rule in the whole population (105 findings / 24 entries),
  // and the sampled instance was an English sentence quoting a word.
  const commented = '<?php\n// Abort if `taxonomies` resource is disabled\n$x = 1;\n';
  assert.deepEqual(scanPhp('a.php', commented).filter(f => /backtick/.test(f.vuln)), []);
});

test('PHP: a real backtick shell execution still fires', () => {
  const real = '<?php\n$out = `ls $dir`;\n';
  assert.equal(scanPhp('a.php', real).filter(f => /backtick/.test(f.vuln)).length, 1);
});

test('Java SQLi: Executor.execute(Runnable) is a thread pool, not a database', async () => {
  // Highest-severity defect found by the audit: bare `execute` in the JDBC
  // sink list matched java.util.concurrent.Executor, producing SQL-injection
  // findings on netty's DefaultChannelPipeline / NonStickyEventExecutorGroup /
  // ThreadExecutorMap and Appium's AppiumCommandExecutor.
  const f = await findings('Pool.java', [
    'package t;',
    'import java.util.concurrent.Executor;',
    'public class Pool {',
    '  void run(Executor executor, Runnable command) {',
    '    executor.execute(command);',
    '  }',
    '}',
  ].join('\n'));
  const sqli = f.filter(x => /Java JDBC/.test(String(x.vuln || '')));
  assert.deepEqual(sqli, [], `thread-pool execution is not SQL: ${JSON.stringify(sqli.map(x => x.snippet))}`);
});

test('Java SQLi: a real Statement.execute(sql) is STILL reported', async () => {
  const f = await findings('Dao.java', [
    'package t;',
    'import java.sql.*;',
    'public class Dao {',
    '  void find(Connection conn, String name) throws Exception {',
    '    Statement stmt = conn.createStatement();',
    '    stmt.execute("SELECT * FROM users WHERE name = \'" + name + "\'");',
    '  }',
    '}',
  ].join('\n'));
  assert.ok(f.some(x => /SQL Injection/i.test(String(x.vuln || ''))),
    'the precision fix must not silence real JDBC injection');
});

test('Java weak PRNG: a Random with no security context is not a finding', async () => {
  // 36 findings in a 24-entry sample, on netty's leak-detector sampling,
  // round-robin address selection and a microbenchmark. The JS sibling rule
  // (sast/weak-randomness.js) has always required a security-context keyword;
  // this rule had no such requirement at all.
  const f = await findings('Pool.java', [
    'package t;',
    'import java.util.concurrent.ThreadLocalRandom;',
    'public class Pool {',
    '  int pick(int n) {',
    '    return n == 1 ? 0 : ThreadLocalRandom.current().nextInt(n);',
    '  }',
    '}',
  ].join('\n'));
  const prng = f.filter(x => /Weak PRNG/.test(String(x.vuln || '')));
  assert.deepEqual(prng, [], `round-robin selection is not a security use of randomness: ${JSON.stringify(prng.map(x => x.snippet))}`);
});

test('Java weak PRNG: randomness used for a token IS still reported', async () => {
  const f = await findings('Tok.java', [
    'package t;',
    'import java.util.Random;',
    'public class Tok {',
    '  String sessionToken() {',
    '    return String.valueOf(new Random().nextInt());',
    '  }',
    '}',
  ].join('\n'));
  // One finding per defect (accuracy round, P2-3): the two detectors that see this line are merged, so the rule title is either
  // the finding's own or one it absorbed, listed under corroboration.
  assert.ok(f.some(x => /Weak PRNG/.test(String(x.vuln || '')) || ((x.corroboration && x.corroboration.rules) || []).some(r => /Weak PRNG/.test(r))),
    'a weak PRNG feeding a session token must still fire');
});

// Found by the verified-remediation held-out recipe example (0.199.0): a regular expression literal's `.exec(` over a value built
// from `req.` was reported as critical command injection by the structural rule. It runs no command. Not addressed here: the
// regex-taint path still reports a request value passed DIRECTLY to a regex literal's `.exec(` (`/a/.exec(req.query.q)`).
test('Command Injection: a regex literal .exec(req.url) is not a command', async () => {
  const f = await findings('route.js', "export function h(req, res) {\n  const m = /^\\/avatars\\/(.+)$/.exec(new URL(req.url, 'http://x').pathname);\n  res.end(String(m));\n}\n");
  assert.equal(f.filter((x) => x.cwe === 'CWE-78').length, 0, JSON.stringify(f.map((x) => x.vuln)));
});

test('Command Injection: exec and execSync of a request value are STILL reported', async () => {
  const f = await findings('run.js', "const { exec, execSync } = require('child_process');\nexports.h = (req, res) => {\n  exec(req.query.cmd, () => {});\n  execSync('ls ' + req.body.dir);\n  res.end();\n};\n");
  assert.ok(f.some((x) => x.cwe === 'CWE-78' && x.line === 3), JSON.stringify(f.map((x) => `${x.line} ${x.vuln}`)));
});
