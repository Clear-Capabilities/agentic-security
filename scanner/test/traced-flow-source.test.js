// A traced-flow finding keeps its place in the default results only when it names where its data came from.
// Both directions, on the tier decision alone and end to end through a deep scan of fixtures written for this test.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { reviewTierOf, namesSource } from '../src/posture/review-tier.js';

const base = { parser: 'IR-TAINT', family: 'open-redirect', severity: 'high', file: 'a.py', line: 9 };

test('namesSource: a recorded origin counts; an empty trace and an unfollowed call return do not', () => {
  assert.equal(namesSource({ ...base, source: { label: 'request.GET.get()', line: 3 } }), true);
  assert.equal(namesSource({ ...base, source: null }), false);
  assert.equal(namesSource({ ...base }), false);
  assert.equal(namesSource({ ...base, source: { label: 'interproc-return:helper', line: 3 } }), false);
  // the hop was followed back to a request value: the roots name it
  assert.equal(namesSource({ ...base, source: { label: 'interproc-return:helper' }, sourceRoots: [{ label: 'req.query', provenance: 'url-param' }] }), true);
  // roots that are themselves only hops name nothing
  assert.equal(namesSource({ ...base, source: { label: 'interproc-return:a' }, sourceRoots: [{ label: 'interproc-return:b', provenance: 'interproc' }] }), false);
  // a finding that carries only a chain: its first non-sink step is the origin
  assert.equal(namesSource({ ...base, chain: [{ label: 'req.body', line: 2 }, { label: 'sink: exec', kind: 'sink' }] }), true);
  assert.equal(namesSource({ ...base, chain: [{ label: 'sink: exec', kind: 'sink' }] }), false);
  assert.equal(namesSource(null), false);
});

test('tier: a sourced traced flow is main whatever its rule measured; an unsourced one is judged by its rule', () => {
  // the shipped table measured this rule on Python with no real finding
  assert.equal(reviewTierOf({ ...base, source: { label: 'request.GET.get()' } }), 'main');
  assert.equal(reviewTierOf({ ...base, source: null }), 'possible');
  // a language the rule was never measured on is not judged
  assert.equal(reviewTierOf({ ...base, file: 'a.rb', source: null }), 'main');
  // a rule measured with a real finding keeps its unsourced findings
  const TABLE = { sets: [{ set: 'py', files: '\\.py$' }], rules: { 'IR-TAINT|open-redirect': { py: { sampled: 8, real: 1 } } } };
  assert.equal(reviewTierOf({ ...base, source: null }, TABLE), 'main');
  // proved by running it: main regardless
  assert.equal(reviewTierOf({ ...base, source: null, proofTier: 'execution-proven' }), 'main');
});

async function deepScan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'traced-src-'));
  for (const [rel, body] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), body); }
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, inCi: process.env.AGENTIC_SECURITY_DEEP_IN_CI };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
  try {
    const { runScan } = await import('../src/runScan.js');
    const { scan } = await runScan(dir);
    return scan.findings.filter((f) => f.parser === 'IR-TAINT');
  } finally {
    if (prev.deep === undefined) delete process.env.AGENTIC_SECURITY_DEEP; else process.env.AGENTIC_SECURITY_DEEP = prev.deep;
    if (prev.inCi === undefined) delete process.env.AGENTIC_SECURITY_DEEP_IN_CI; else process.env.AGENTIC_SECURITY_DEEP_IN_CI = prev.inCi;
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('end to end (Python): a redirect of a request value is main; the same sink in a helper nobody calls is possible', async () => {
  const found = await deepScan({
    'app/views.py': [
      'from django.shortcuts import redirect',
      '',
      'def after_login(request):',
      '    target = request.GET.get("next")',
      '    return redirect(target)',
      '',
    ].join('\n'),
    'app/util.py': [
      'from django.shortcuts import redirect',
      '',
      'def send_to(target):',
      '    return redirect(target)',
      '',
    ].join('\n'),
  });
  const sourced = found.find((f) => f.file.endsWith('views.py') && f.family === 'open-redirect');
  assert.ok(sourced, 'the request-driven redirect is reported');
  assert.equal(namesSource(sourced), true);
  assert.equal(reviewTierOf(sourced), 'main');
  // the helper nobody calls: either not reported at all, or reported without a source and so judged by its rule
  for (const bare of found.filter((f) => f.file.endsWith('util.py'))) { assert.equal(namesSource(bare), false); assert.equal(reviewTierOf(bare), 'possible'); }
});

test('end to end (Python): a request value keeps its origin through a helper, whichever way the helper is used', async () => {
  const found = await deepScan({
    'app/views.py': [
      'from django.shortcuts import redirect',
      '',
      'def next_url(request):',
      '    return request.GET.get("next")',
      '',
      'def nested(request):',
      '    return redirect(next_url(request))',
      '',
      'def assigned(request):',
      '    t = next_url(request)',
      '    return redirect(t)',
      '',
      'def send_to(target):',
      '    return redirect(target)',
      '',
      'def passed(request):',
      '    return send_to(request.GET.get("next"))',
      '',
    ].join('\n'),
  });
  const at = (line) => found.find((x) => x.family === 'open-redirect' && x.line === line);
  for (const line of [7, 11, 14]) {
    const f = at(line);
    assert.ok(f, `the redirect at line ${line} is reported`);
    assert.equal(namesSource(f), true, JSON.stringify({ line, source: f.source, roots: f.sourceRoots }));
    assert.equal(reviewTierOf(f), 'main');
  }
  // the origin is the request read, at its own line
  assert.equal(at(7).sourceRoots[0].provenance, 'url-param');
  assert.equal(at(7).sourceRoots[0].line, 4);
  assert.equal(at(14).source.line, 17);
});

test('end to end (TypeScript): the same three shapes name the query value', async () => {
  const found = await deepScan({
    'src/a.ts': [
      "import express from 'express';",
      'const app = express();',
      'function nextUrl(req: any) { return req.query.next; }',
      "app.get('/n', (req, res) => { res.redirect(nextUrl(req)); });",
      "app.get('/a', (req, res) => { const t = nextUrl(req); res.redirect(t); });",
      'function sendTo(res: any, target: string) { res.redirect(target); }',
      "app.get('/c', (req, res) => { sendTo(res, req.query.next as string); });",
      '',
    ].join('\n'),
  });
  for (const line of [4, 5, 6]) {
    const f = found.find((x) => x.family === 'open-redirect' && x.line === line);
    assert.ok(f, `the redirect at line ${line} is reported`);
    assert.equal(namesSource(f), true, JSON.stringify({ line, source: f.source, roots: f.sourceRoots }));
    assert.equal(reviewTierOf(f), 'main');
  }
});

test('identity: attributing an origin read in place does not rename the finding', async () => {
  const { computeStableId: stableId } = await import('../src/posture/stable-id.js');
  const f = { id: 'ir-taint:a.py:7:py-redirect', file: 'app/a.py', line: 7, vuln: 'Open Redirect', cwe: 'CWE-601', parser: 'IR-TAINT', family: 'open-redirect', sink: { label: 'py-redirect', line: 7 } };
  const before = stableId({ ...f, source: null });
  assert.equal(stableId({ ...f, source: { label: 'interproc-return:next_url', line: 7, inPlace: true } }), before);
  // an origin a variable recorded was always part of the identity and still is
  assert.notEqual(stableId({ ...f, source: { label: 'req.query', line: 3 } }), before);
});

test('end to end (TypeScript): an Express redirect of a query value is main; an exported helper with no caller is possible', async () => {
  const found = await deepScan({
    'src/routes.ts': [
      "import express from 'express';",
      'const app = express();',
      "app.get('/go', (req, res) => {",
      '  const target = req.query.next as string;',
      '  res.redirect(target);',
      '});',
      'export default app;',
      '',
    ].join('\n'),
    'src/helper.ts': [
      'export function sendTo(res: any, target: string) {',
      '  res.redirect(target);',
      '}',
      '',
    ].join('\n'),
  });
  const sourced = found.find((f) => f.file.endsWith('routes.ts') && f.family === 'open-redirect');
  assert.ok(sourced, 'the request-driven redirect is reported');
  assert.equal(reviewTierOf(sourced), 'main');
  for (const bare of found.filter((f) => f.file.endsWith('helper.ts'))) { assert.equal(namesSource(bare), false); assert.equal(reviewTierOf(bare), 'possible'); }
});

test('sources: a bound name shadows the browser location global; the global itself is still a source', async () => {
  const found = await deepScan({
    'src/a.tsx': [
      "import { redirect, useLocation } from 'router';",
      'export const Route = make({',
      '  beforeLoad: ({ context, location }) => {',
      "    throw redirect({ to: '/login', search: { redirect: location.href } });",
      '  },',
      '});',
      'export function Page(res: any) {',
      '  const location = useLocation();',
      '  const go = () => { res.redirect(location.pathname); };',
      '  return go;',
      '}',
      'export function real(res: any) {',
      '  res.redirect(location.hash.slice(1));',
      '}',
      '',
    ].join('\n'),
  });
  const lines = found.filter((f) => f.family === 'open-redirect').map((f) => f.line).sort((a, b) => a - b);
  assert.deepEqual(lines, [13], 'only the read of the real global is a flow: the parameter (line 4) and the enclosing local (line 9) are the code\'s own objects');
  assert.match(found.find((f) => f.line === 13).source.label, /^location/);
});

test('sources: the request-reading free function is a source; a method of the same name on an object is not', async () => {
  const found = await deepScan({
    'server/api/a.ts': [
      'function inner(qb: any, db: any) {',
      '  const sub = qb.getQuery();',
      '  return db.query(`select * from t where id in (${sub})`);',
      '}',
      'export default defineEventHandler(async (event) => {',
      '  const q = getQuery(event);',
      '  return db.query(`select * from t where id = ${q.id}`);',
      '});',
      '',
    ].join('\n'),
  });
  const sql = found.filter((f) => f.family === 'sql-injection');
  assert.deepEqual(sql.map((f) => f.line), [7]);
  assert.match(sql[0].source.label, /getQuery\(event\)/);
});

test('seed scripts: sample data written to a development database is not token issuance or a user\'s data', async () => {
  const { isSeedDataScript } = await import('../src/sast/seed-data-script.js');
  const { scanWeakRandomness } = await import('../src/sast/weak-randomness.js');
  const { scanSensitiveDataLogging } = await import('../src/sast/sensitive-data-logging.js');
  const seed = [
    "import { prisma } from '../client';",
    'export async function seed() {',
    '  const token = Math.random().toString(36).slice(2);',
    "  const owner = await prisma.user.create({ data: { email: 'demo@example.test', token } });",
    '  console.log(`created ${owner.email} with password ${owner.password}`);',
    '}',
    '',
  ].join('\n');
  // the same code in the application is judged as before
  assert.ok(scanWeakRandomness('src/auth/invite.ts', seed).length > 0, 'a random token in application code is reported');
  assert.ok(scanSensitiveDataLogging('src/auth/invite.ts', seed).length > 0, 'a logged password in application code is reported');
  for (const p of ['prisma/seed/users.ts', 'packages/db/src/seed.ts', 'packages/prisma/seed/large-team-seed.ts', 'scripts/seeds/demo.ts']) {
    assert.equal(isSeedDataScript(p, seed), true, p);
    assert.deepEqual(scanWeakRandomness(p, seed), [], p);
    assert.deepEqual(scanSensitiveDataLogging(p, seed), [], p);
  }
  // the path alone is not enough: a wallet's seed directory that writes no rows is still judged
  const wallet = 'export function newSeed() {\n  const seedToken = Math.random().toString(16);\n  return seedToken;\n}\n';
  assert.equal(isSeedDataScript('src/wallet/seed/generate.ts', wallet), false);
  assert.ok(scanWeakRandomness('src/wallet/seed/generate.ts', wallet).length > 0);
  // nor is the code alone: row-writing code outside a seed path is the application
  assert.equal(isSeedDataScript('src/users/service.ts', seed), false);
  assert.equal(isSeedDataScript('src/auth/seed-phrase.ts', seed), false);
});

test('tier: where a rule\'s unsourced traced findings were measured on their own, that measurement decides them, both ways', () => {
  const sets = [{ set: 'typescript', files: '\\.(?:[cm]?[jt]sx?)$' }];
  const f = { parser: 'IR-TAINT', family: 'ssrf', file: 'a.ts', severity: 'high', source: null };
  const table = (rec) => ({ sets, rules: { 'IR-TAINT|ssrf': { typescript: rec } } });
  // pooled sample has a real finding, the unsourced group has none: an unsourced finding is possible, a sourced one stays main
  const none = table({ sampled: 8, real: 1, unnamed: { sampled: 21, real: 0 } });
  assert.equal(reviewTierOf(f, none), 'possible');
  assert.equal(reviewTierOf({ ...f, source: { label: 'req.query' } }, none), 'main');
  // the pooled sample alone keeps it main, as before
  assert.equal(reviewTierOf(f, table({ sampled: 8, real: 1 })), 'main');
  // the unsourced group has a real finding: main, even where the pooled sample has none
  assert.equal(reviewTierOf(f, table({ sampled: 8, real: 0, unnamed: { sampled: 21, real: 2 } })), 'main');
  // too few measured to decide: the pooled sample decides
  assert.equal(reviewTierOf(f, table({ sampled: 8, real: 1, unnamed: { sampled: 4, real: 0 } })), 'main');
  assert.equal(reviewTierOf(f, table({ sampled: 8, real: 0, unnamed: { sampled: 4, real: 0 } })), 'possible');
  // a finding of a pattern rule is not a traced finding: the group measurement does not apply to it
  const pat = { parser: 'REGEX', family: 'ssrf', file: 'a.ts', severity: 'high' };
  assert.equal(reviewTierOf(pat, { sets, rules: { 'REGEX|ssrf': { typescript: { sampled: 8, real: 1, unnamed: { sampled: 21, real: 0 } } } } }), 'main');
  // the shipped table: the TypeScript request-forgery group was measured, the Python one was not
  assert.equal(reviewTierOf(f), 'possible');
});
