// A project's own helper that returns a URL whose host the code fixed makes a redirect to its result not open; a helper that hands the
// request value back, or fixes the host on only some of its returns, does not. Both directions, Python and TypeScript, fixtures written here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

async function redirectLines(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helper-host-fixed-'));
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

// helper lines, then the handler; the sink is the handler's last line
const PY = (helper, sink) => ['from flask import Flask, request, redirect', 'import settings', 'app = Flask(__name__)', '', ...helper, '', '@app.route("/go")', 'def go():', '    nxt = request.args.get("next")', ...sink.map((l) => '    ' + l), ''].join('\n');
const pyLine = (helper, sink) => 4 + helper.length + 1 + 3 + sink.length;
const TS = (helper, sink) => ["import express from 'express';", 'const app = express();', 'const BASE = process.env.BASE_URL;', '', ...helper, '', "app.get('/go', (req, res) => {", '  const nxt = req.query.next as string;', ...sink.map((l) => '  ' + l), '});', ''].join('\n');
const tsLine = (helper, sink) => 4 + helper.length + 1 + 2 + sink.length;

const PY_SAFE = [
  [['def team_url(slug):', '    return "/t/" + slug'], ['return redirect(team_url(nxt))']],
  [['def login_page(target):', '    return f"/login?next={target}"'], ['return redirect(login_page(nxt))']],
  [['def doc_url(doc):', '    return "https://app.example/docs/" + doc'], ['url = doc_url(nxt)', 'return redirect(url)']],
  [['def team_url(slug):', '    return "/t/" + slug'], ['return redirect(team_url(nxt) + "/settings")']],
  [['def base(slug):', '    return "/t/" + slug', 'def team_settings(slug):', '    return base(slug) + "/settings"'], ['return redirect(team_settings(nxt))']],
  [['def pick(slug, admin):', '    if admin:', '        return "/admin/" + slug', '    return "/t/" + slug'], ['return redirect(pick(nxt, False))']],
];
const PY_OPEN = [
  [['def passthrough(u):', '    return u'], ['return redirect(passthrough(nxt))']],
  [['def slashed(u):', '    return "/" + u'], ['return redirect(slashed(nxt))']],
  [['def pick(u, internal):', '    if internal:', '        return "/t/" + u', '    return u'], ['return redirect(pick(nxt, True))']],
  [['def after(u):', '    return settings.BASE_URL + u'], ['return redirect(after(nxt))']],
  [['def team_url(slug):', '    return "/t/" + slug'], ['return redirect(nxt + team_url("x"))']],
];

test('Python: a helper that returns a host-fixed URL makes the redirect not open', async () => {
  for (const [helper, sink] of PY_SAFE) assert.deepEqual(await redirectLines({ 'app.py': PY(helper, sink) }), [], helper.join(' ; ') + ' => ' + sink.join(' ; '));
});

test('Python: a helper that can hand the request value back keeps the redirect reported', async () => {
  for (const [helper, sink] of PY_OPEN) assert.deepEqual(await redirectLines({ 'app.py': PY(helper, sink) }), [pyLine(helper, sink)], helper.join(' ; ') + ' => ' + sink.join(' ; '));
});

const TS_SAFE = [
  [['function teamUrl(slug: string) {', '  return `/t/${slug}`;', '}'], ['res.redirect(teamUrl(nxt));']],
  [['const docUrl = (doc: string) => "https://app.example/docs/" + doc;'], ['const url = docUrl(nxt);', 'res.redirect(url);']],
  [['function orgLogin(org: string) {', '  return `${BASE}/o/${org}/login`;', '}'], ['res.redirect(orgLogin(nxt));']],
];
const TS_OPEN = [
  [['function passthrough(u: string) {', '  return u;', '}'], ['res.redirect(passthrough(nxt));']],
  [['function joined(u: string) {', '  return `${BASE}${u}`;', '}'], ['res.redirect(joined(nxt));']],
  [['function pick(u: string, internal: boolean) {', '  if (internal) return `/t/${u}`;', '  return u;', '}'], ['res.redirect(pick(nxt, true));']],
];

test('TypeScript: a helper that returns a host-fixed URL makes the redirect not open', async () => {
  for (const [helper, sink] of TS_SAFE) assert.deepEqual(await redirectLines({ 'app.ts': TS(helper, sink) }), [], helper.join(' ') + ' => ' + sink.join(' '));
});

test('TypeScript: a helper that can hand the request value back keeps the redirect reported', async () => {
  for (const [helper, sink] of TS_OPEN) assert.deepEqual(await redirectLines({ 'app.ts': TS(helper, sink) }), [tsLine(helper, sink)], helper.join(' ') + ' => ' + sink.join(' '));
});
