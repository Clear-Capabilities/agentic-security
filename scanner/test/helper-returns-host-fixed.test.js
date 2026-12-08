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
  [['def team_path(slug):', '    return "/t/" + slug'], ['return redirect(settings.BASE_URL + team_path(nxt))']],
  // a helper that returns its argument only where a recognised check holds, the check written either way round
  [['def is_safe_redirect(u):', '    return not u.startswith("//")', 'def checked(u):', '    if is_safe_redirect(u):', '        return u', '    return "/"'], ['return redirect(checked(nxt))']],
  [['def is_safe_redirect(u):', '    return not u.startswith("//")', 'def checked(u):', '    if not u:', '        return ""', '    if not is_safe_redirect(u):', '        return "/"', '    return u'], ['url = checked(nxt)', 'return redirect(url)']],
  // the checked value or a fixed fallback
  [['def is_safe_redirect(u):', '    return not u.startswith("//")', 'def checked(u):', '    if is_safe_redirect(u):', '        return u', '    return ""'], ['url = checked(nxt)', 'return redirect(url or "/home")']],
  [['def team_url(slug):', '    return "/t/" + slug'], ['return redirect(team_url(nxt) or "/home")']],
];
const PY_OPEN = [
  // a fallback that is the request value itself
  [['def team_url(slug):', '    return "/t/" + slug'], ['return redirect(team_url("a") and nxt)']],
  [['def team_url(slug):', '    return "/t/" + slug'], ['other = request.args.get("o")', 'return redirect(team_url(nxt) or other)']],
  // the check is there but the argument comes back where it failed, or the check is of another value
  [['def is_safe_redirect(u):', '    return not u.startswith("//")', 'def checked(u):', '    if is_safe_redirect(u):', '        return "/ok"', '    return u'], ['return redirect(checked(nxt))']],
  [['def is_safe_redirect(u):', '    return not u.startswith("//")', 'def checked(u, other):', '    if is_safe_redirect(other):', '        return u', '    return "/"'], ['return redirect(checked(nxt, nxt))']],
  [['def passthrough(u):', '    return u'], ['return redirect(passthrough(nxt))']],
  [['def slashed(u):', '    return "/" + u'], ['return redirect(slashed(nxt))']],
  [['def pick(u, internal):', '    if internal:', '        return "/t/" + u', '    return u'], ['return redirect(pick(nxt, True))']],
  [['def after(u):', '    return settings.BASE_URL + u'], ['return redirect(after(nxt))']],
  [['def team_url(slug):', '    return "/t/" + slug'], ['return redirect(nxt + team_url("x"))']],
  [['def passthrough(u):', '    return u'], ['return redirect(settings.BASE_URL + passthrough(nxt))']],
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
  // one untainted base in front of a helper that returns a rooted path, in place and through a second helper
  [['const loginPath = (org: string) => `/o/${org}/signin`;'], ['res.redirect(BASE + loginPath(nxt));']],
  [['const loginPath = (org: string) => `/o/${org}/signin`;', 'const loginUrl = (org: string) => BASE + loginPath(org);'], ['res.redirect(loginUrl(nxt));']],
  [['const loginPath = (org: string) => `/o/${org}/signin`;', 'const loginUrl = (org: string) => BASE + loginPath(org);'], ['res.redirect(`${loginUrl(nxt)}?action=verify`);']],
  // the base comes from a helper that reads the environment: set by the operator, not by the request
  [["const appUrl = () => process.env.APP_URL ?? 'http://localhost:3000';", 'const loginPath = (org: string) => `/o/${org}/signin`;', 'const loginUrl = (org: string) => appUrl() + loginPath(org);'], ['res.redirect(loginUrl(nxt));']],
  [["const appUrl = () => process.env.APP_URL ?? 'http://localhost:3000';"], ['res.redirect(`${appUrl()}/o/${nxt}`);']],
  // a URL object wrapped around the helper's result, its query set, its text read back
  [['const loginUrl = (org: string) => `https://app.example/o/${org}/signin`;'], ['const u = new URL(loginUrl(nxt));', "u.searchParams.set('error', 'disabled');", 'res.redirect(u.toString());']],
  [['const loginUrl = (org: string) => `https://app.example/o/${org}/signin`;'], ['const u = new URL(loginUrl(nxt));', "u.hash = 'top';", 'res.redirect(u.href);']],
  // a helper that returns its argument only where a recognised check holds
  [['function isSafeRedirect(u: string) {', "  return u.startsWith('/') && !u.startsWith('//');", '}', 'function checked(u: string) {', '  if (isSafeRedirect(u)) return u;', "  return '/';", '}'], ['res.redirect(checked(nxt));']],
  [['function isSafeRedirect(u: string) {', "  return u.startsWith('/') && !u.startsWith('//');", '}', 'function checked(u: string) {', "  if (!isSafeRedirect(u)) return '/';", '  return u;', '}'], ['const url = checked(nxt);', 'res.redirect(url);']],
  [['const loginUrl = (org: string) => `https://app.example/o/${org}/signin`;'], ['const url = loginUrl(nxt);', "res.redirect(url || '/home');"]],
];
const TS_OPEN = [
  [['const loginUrl = (org: string) => `https://app.example/o/${org}/signin`;'], ['const other = String(req.query.o);', 'res.redirect(loginUrl(nxt) || other);']],
  // the argument comes back where the check failed, or the check is of another value
  [['function isSafeRedirect(u: string) {', "  return u.startsWith('/') && !u.startsWith('//');", '}', 'function checked(u: string) {', "  if (isSafeRedirect(u)) return '/ok';", '  return u;', '}'], ['res.redirect(checked(nxt));']],
  [['function isSafeRedirect(u: string) {', "  return u.startsWith('/') && !u.startsWith('//');", '}', 'function checked(u: string, other: string) {', '  if (isSafeRedirect(other)) return u;', "  return '/';", '}'], ['res.redirect(checked(nxt, nxt));']],
  [['function passthrough(u: string) {', '  return u;', '}'], ['res.redirect(passthrough(nxt));']],
  [['function joined(u: string) {', '  return `${BASE}${u}`;', '}'], ['res.redirect(joined(nxt));']],
  [['function pick(u: string, internal: boolean) {', '  if (internal) return `/t/${u}`;', '  return u;', '}'], ['res.redirect(pick(nxt, true));']],
  [['function passthrough(u: string) {', '  return u;', '}'], ['res.redirect(BASE + passthrough(nxt));']],
  [['function passthrough(u: string) {', '  return u;', '}'], ['const u = new URL(passthrough(nxt));', 'res.redirect(u.toString());']],
  // an operator-set base followed directly by the request value, and a base helper that can return its argument
  [["const appUrl = () => process.env.APP_URL ?? 'http://localhost:3000';"], ['res.redirect(appUrl() + nxt);']],
  [['const appUrl = (fallback: string) => process.env.APP_URL ?? fallback;'], ['res.redirect(`${appUrl(nxt)}/o/home`);']],
  // the request value given as the first of two arguments replaces the base when it is absolute
  [['const loginUrl = (org: string) => `https://app.example/o/${org}/signin`;'], ['const u = new URL(nxt, loginUrl("a"));', 'res.redirect(u.toString());']],
  // the object's host or whole address written after it was built
  [['const loginUrl = (org: string) => `https://app.example/o/${org}/signin`;'], ['const u = new URL(loginUrl(nxt));', 'u.host = nxt;', 'res.redirect(u.toString());']],
  [['const loginUrl = (org: string) => `https://app.example/o/${org}/signin`;'], ['const u = new URL(loginUrl(nxt));', 'u.href = nxt;', 'res.redirect(u.href);']],
];

test('TypeScript: a helper that returns a host-fixed URL makes the redirect not open', async () => {
  for (const [helper, sink] of TS_SAFE) assert.deepEqual(await redirectLines({ 'app.ts': TS(helper, sink) }), [], helper.join(' ') + ' => ' + sink.join(' '));
});

test('TypeScript: a helper that can hand the request value back keeps the redirect reported', async () => {
  for (const [helper, sink] of TS_OPEN) assert.deepEqual(await redirectLines({ 'app.ts': TS(helper, sink) }), [tsLine(helper, sink)], helper.join(' ') + ' => ' + sink.join(' '));
});
