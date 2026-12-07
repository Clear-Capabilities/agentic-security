// A redirect whose host the code fixed is not an open redirect; one where the request value can still choose the host is.
// Both directions, in Python and TypeScript, on fixtures written for this test.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

async function redirectLines(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'host-fixed-'));
  for (const [rel, body] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), body); }
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, inCi: process.env.AGENTIC_SECURITY_DEEP_IN_CI };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
  try {
    const { runScan } = await import('../src/runScan.js');
    const { scan } = await runScan(dir);
    return scan.findings.filter((f) => f.parser === 'IR-TAINT' && f.cwe === 'CWE-601').map((f) => f.line).sort((a, b) => a - b);
  } finally {
    if (prev.deep === undefined) delete process.env.AGENTIC_SECURITY_DEEP; else process.env.AGENTIC_SECURITY_DEEP = prev.deep;
    if (prev.inCi === undefined) delete process.env.AGENTIC_SECURITY_DEEP_IN_CI; else process.env.AGENTIC_SECURITY_DEEP_IN_CI = prev.inCi;
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const PY = (body) => ['from flask import Flask, request, redirect', 'from flask_login import login_url', 'import settings', 'app = Flask(__name__)', '', '@app.route("/go")', 'def go():', '    nxt = request.args.get("next")', ...body.map((l) => '    ' + l)].join('\n') + '\n';
const SINK_LINE = 9;   // the first body line

test('Python: the request value can choose the host, so the redirect is reported', async () => {
  for (const line of [
    'return redirect(nxt)',
    'return redirect("/" + nxt)',                        // "//evil.example"
    'return redirect("https://app.example" + nxt)',      // ".evil.example"
    'return redirect(f"{nxt}/callback")',
    'return redirect(settings.BASE_URL + nxt)',
  ]) assert.deepEqual(await redirectLines({ 'app.py': PY([line]) }), [SINK_LINE], line);
});

test('Python: the code fixed the host, so the redirect is not reported', async () => {
  for (const line of [
    'return redirect("https://app.example/welcome/" + nxt)',
    'return redirect("/account/" + nxt)',
    'return redirect(f"{settings.BASE_URL}/o/{nxt}/signin")',
    'return redirect(f"{settings.BASE_URL}?next={nxt}")',
    'return redirect(login_url("auth.login", nxt))',
  ]) assert.deepEqual(await redirectLines({ 'app.py': PY([line]) }), [], line);
});

test('Python: a variable bound to a host-fixed URL is not reported; rebinding it to the request value is', async () => {
  assert.deepEqual(await redirectLines({ 'app.py': PY(['target = f"{settings.BASE_URL}/o/{nxt}"', 'return redirect(target)']) }), []);
  assert.deepEqual(await redirectLines({ 'app.py': PY(['target = f"{settings.BASE_URL}/o/{nxt}"', 'target = nxt', 'return redirect(target)']) }), [SINK_LINE + 2]);
});

const TS = (line) => ["import express from 'express';", 'const app = express();', "const BASE = process.env.APP_URL || 'https://app.example';", "app.get('/go', (req, res) => {", '  const nxt = req.query.next as string;', '  ' + line, '});', ''].join('\n');

test('TypeScript: both directions', async () => {
  for (const line of ['res.redirect(nxt);', "res.redirect('/' + nxt);", 'res.redirect(`${BASE}${nxt}`);', "res.redirect('https://app.example' + nxt);"])
    assert.deepEqual(await redirectLines({ 'server.ts': TS(line) }), [6], line);
  for (const line of ['res.redirect(`${BASE}/o/${nxt}/signin`);', "res.redirect('/account/' + nxt);", "res.redirect('https://app.example/cb?next=' + nxt);", 'res.redirect(`${BASE}?next=${nxt}`);'])
    assert.deepEqual(await redirectLines({ 'server.ts': TS(line) }), [], line);
});

test('Python: a project predicate named for redirect safety narrows the value where it holds, and only there', async () => {
  const guard = ['def safe_for_redirect(u):', '    return u.startswith("/") and not u.startswith("//")', 'def is_valid_url(u):', '    return bool(u)', ''].join('\n');
  const app = (body) => guard + PY(body);
  const at = (n) => SINK_LINE + 4 + n;
  assert.deepEqual(await redirectLines({ 'app.py': app(['if nxt and safe_for_redirect(nxt):', '    return redirect(nxt)', 'return "no"']) }), []);
  // the false branch is not covered
  assert.deepEqual(await redirectLines({ 'app.py': app(['if not safe_for_redirect(nxt):', '    return redirect(nxt)', 'return "no"']) }), [at(1)]);
  // a predicate that does not name redirect safety proves nothing
  assert.deepEqual(await redirectLines({ 'app.py': app(['if nxt and is_valid_url(nxt):', '    return redirect(nxt)', 'return "no"']) }), [at(1)]);
});

test('TypeScript: a path built from a host-fixed variable stays host-fixed', async () => {
  assert.deepEqual(await redirectLines({ 'server.ts': TS('const root = `/t/${nxt}/documents`; res.redirect(`${root}/42/edit`);') }), []);
  assert.deepEqual(await redirectLines({ 'server.ts': TS('const root = nxt; res.redirect(`${root}/42/edit`);') }), [6]);
});
