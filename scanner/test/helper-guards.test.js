// Protections one call away from the sink, and a file-system sink that is not one (0.225.0). Each mechanism came from a false positive
// of the real-code development sets' tuning halves and is pinned here on fresh minimal code in both directions: the protected form
// goes quiet, the twin without the protection keeps its finding.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildProjectIRAsync } from '../src/ir/index.js';
import { runDeepAnalysis } from '../src/dataflow/index.js';
import { dropGuardedFindings } from '../src/engine.js';
import { pathConfinedByHelper, templateEnvIsSandboxed, deserialInputAuthenticated, redirectViaPinnedHelper, redirectHelperPinsOrigin, pyDefs } from '../src/sast/helper-guards.js';

async function deep(files) {
  const ir = await buildProjectIRAsync(files);
  const r = runDeepAnalysis(ir.perFile, ir.callGraph, { fileContents: files });
  return Array.isArray(r) ? r : (r.findings || []);
}
const lineOf = (text, needle) => text.split('\n').findIndex((l) => l.includes(needle)) + 1;
const finding = (file, line, cwe, vuln) => ({ id: `t:${file}:${line}`, file, line, cwe, vuln, severity: 'high' });
function survivors(files, findings) {
  const drops = [];
  const kept = dropGuardedFindings(findings, files, (f, why) => drops.push(`${f.line}:${why.kind}`));
  return { kept: kept.map((f) => f.line), drops };
}

test('fs sinks: a file handle and a record-taking method of the same name are not path sinks; a path from the request is', async () => {
  const src = `import express from 'express';\nimport { promises as fsp } from 'node:fs';\nconst app = express();\n`
    + `app.post('/a', async (req, res) => {\n  const handle = await fsp.open('/var/app/fixed.tmp', 'wx');\n  await handle.writeFile(JSON.stringify(req.body), 'utf8');\n  res.end();\n});\n`
    + `app.post('/b', async (req, res) => {\n  await storage.writeFile({ folder: 'deps', resourcePath: req.body.name, sourceFile: 'x' });\n  res.end();\n});\n`
    + `app.post('/c', async (req, res) => {\n  await fsp.writeFile(req.body.name, 'data');\n  res.end();\n});\n`;
  const got = [...new Set((await deep({ 'server.ts': src })).filter((f) => f.cwe === 'CWE-73').map((f) => f.line))];
  assert.deepEqual(got, [lineOf(src, 'fsp.writeFile(req.body.name')]);
});

const PY_HELPERS = `import os\nimport pathlib\n\n\ndef confine(base, name):\n    full = os.path.realpath(os.path.join(base, name))\n    try:\n        pathlib.Path(full).relative_to(os.path.realpath(base))\n    except ValueError:\n        raise PermissionError('denied')\n    return full\n\n\ndef storage_path(name):\n    checked = confine('/srv', name)\n    return checked\n\n\ndef join_only(base, name):\n    return os.path.realpath(os.path.join(base, name))\n`;

test('path: a path returned by a confining helper (directly or through one delegation) is confined; a join that only resolves is not', () => {
  const view = `from helpers import confine, storage_path, join_only\n\n\ndef a(request):\n    p = confine('/srv', request.GET.get('n'))\n    return open(p).read()\n\n\ndef b(request):\n    p = storage_path(request.GET.get('n'))\n    with open(p, 'rb') as f:\n        return f.read()\n\n\ndef c(request):\n    p = join_only('/srv', request.GET.get('n'))\n    return open(p).read()\n\n\ndef d(request):\n    return open(request.GET.get('n')).read()\n`;
  const files = { 'helpers.py': PY_HELPERS, 'views.py': view };
  const lines = view.split('\n');
  assert.equal(pathConfinedByHelper(lines, 6, 'views.py', files).helper, 'confine');
  assert.equal(pathConfinedByHelper(lines, 11, 'views.py', files).helper, 'storage_path');
  assert.equal(pathConfinedByHelper(lines, 16, 'views.py', files), null);
  assert.equal(pathConfinedByHelper(lines, 20, 'views.py', files), null);
  const r = survivors(files, [6, 11, 16, 20].map((l) => finding('views.py', l, 'CWE-22', 'Path Traversal (open)')));
  assert.deepEqual(r.kept, [16, 20]);
  assert.deepEqual(r.drops, ['6:path-confined-by-helper', '11:path-confined-by-helper']);
});

test('path: two functions that share a name never vouch for each other', () => {
  const other = `import os\n\n\ndef confine(base, name):\n    return os.path.join(base, name)\n`;
  const view = `def a(request):\n    p = confine('/srv', request.GET.get('n'))\n    return open(p).read()\n`;
  assert.equal(pathConfinedByHelper(view.split('\n'), 3, 'views.py', { 'helpers.py': PY_HELPERS, 'legacy.py': other, 'views.py': view }), null);
});

test('pyDefs reads a multi-line signature and stops the body at the next definition', () => {
  const d = pyDefs(`def f(a,\n      b):\n    x = 1\n    return x\n\ndef g():\n    return 2\n`);
  assert.deepEqual(d.map((x) => x.name), ['f', 'g']);
  assert.match(d[0].body, /return x/);
  assert.doesNotMatch(d[0].body, /return 2/);
});

test('templates: from_string on a sandboxed environment (local, subclassed, or imported from the module that builds it) is not reported; a plain Environment is', () => {
  const envMod = `from jinja2.sandbox import SandboxedEnvironment\nfrom jinja2 import Environment\n\n\nclass AppEnvironment(SandboxedEnvironment):\n    pass\n\n\n_env = AppEnvironment(trim_blocks=True)\n_raw = Environment()\n`;
  const view = `from app.templating.environment import _env\nfrom app.templating.environment import _raw\nfrom jinja2.sandbox import ImmutableSandboxedEnvironment\n\n\ndef a(request):\n    return _env.from_string(request.POST.get('t')).render()\n\n\ndef b(request):\n    return _raw.from_string(request.POST.get('t')).render()\n\n\ndef c(request):\n    env = ImmutableSandboxedEnvironment()\n    return env.from_string(request.POST.get('t')).render()\n`;
  const files = { 'app/templating/environment.py': envMod, 'app/views.py': view };
  const lines = view.split('\n');
  assert.equal(templateEnvIsSandboxed(lines, 7, 'app/views.py', files).via, 'AppEnvironment');
  assert.equal(templateEnvIsSandboxed(lines, 11, 'app/views.py', files), null);
  assert.equal(templateEnvIsSandboxed(lines, 16, 'app/views.py', files).via, 'ImmutableSandboxedEnvironment');
  const r = survivors(files, [7, 11, 16].map((l) => finding('app/views.py', l, 'CWE-1336', 'Server-Side Template Injection (jinja2.Environment.from_string)')));
  assert.deepEqual(r.kept, [11]);
  // a finding of another class at the same line is never touched by the template rule
  assert.deepEqual(survivors(files, [finding('app/views.py', 7, 'CWE-94', 'Code Injection (eval)')]).kept, [7]);
});

test('deserialization: the plaintext of an authenticated decryption is not attacker bytes; unauthenticated input and a plain cipher are', () => {
  const src = `import pickle\nfrom cryptography.fernet import Fernet\n\n\ndef a(request):\n    plain = Fernet(KEY).decrypt(request.body)\n    return pickle.loads(plain)\n\n\ndef b(request):\n    box = AESGCM(KEY)\n    plain = box.decrypt(nonce, request.body, None)\n    return pickle.loads(plain)\n\n\ndef c(request):\n    plain = request.body\n    return pickle.loads(plain)\n\n\ndef d(request):\n    plain = cipher.decrypt(request.body)\n    return pickle.loads(plain)\n`;
  const lines = src.split('\n');
  assert.ok(deserialInputAuthenticated(lines, 7, 's.py'));
  assert.ok(deserialInputAuthenticated(lines, 13, 's.py'));
  assert.equal(deserialInputAuthenticated(lines, 18, 's.py'), null);
  assert.equal(deserialInputAuthenticated(lines, 23, 's.py'), null, 'a cipher of unknown mode authenticates nothing');
  const r = survivors({ 's.py': src }, [7, 13, 18, 23].map((l) => finding('s.py', l, 'CWE-502', 'Insecure Deserialization (pickle.loads)')));
  assert.deepEqual(r.kept, [18, 23]);
});

test('redirect: a project URL builder whose every return fixes the origin; one that returns its argument, or resolves it, does not', () => {
  const urls = `const WEBAPP_URL = process.env.WEBAPP_URL!;\nconst CONFIRM_PATH = '/auth/confirm';\nexport const getConfirmUrl = (stateId: string): string => {\n  const confirmUrl = new URL(CONFIRM_PATH, WEBAPP_URL);\n  confirmUrl.searchParams.set('state', stateId);\n  return confirmUrl.toString();\n};\nexport const formatTeamPath = (teamUrl: string) => {\n  return \`/t/\${teamUrl}/documents\`;\n};\nexport const shortPath = (id: string) => \`/s/\${id}\`;\nexport const passThrough = (next: string) => {\n  return next;\n};\nexport const fromParam = (next: string) => {\n  const u = new URL(next, WEBAPP_URL);\n  return u.toString();\n};\nexport function moved(next: string) {\n  const u = new URL(CONFIRM_PATH, WEBAPP_URL);\n  u.host = next;\n  return u.toString();\n}\n`;
  const server = `import { getConfirmUrl, formatTeamPath, shortPath, passThrough, fromParam, moved } from './urls';\napp.get('/a', (req, res) => res.redirect(getConfirmUrl(req.query.s)));\napp.get('/b', (req, res) => res.redirect(302, formatTeamPath(req.query.t)));\napp.get('/c', (req, res) => res.redirect(shortPath(req.query.t)));\napp.get('/d', (req, res) => res.redirect(passThrough(req.query.n)));\napp.get('/e', (req, res) => res.redirect(fromParam(req.query.n)));\napp.get('/f', (req, res) => res.redirect(moved(req.query.n)));\napp.get('/g', (req, res) => res.redirect(unknownBuilder(req.query.n)));\n`;
  const files = { 'urls.ts': urls, 'server.ts': server };
  for (const [name, want] of [['getConfirmUrl', true], ['formatTeamPath', true], ['shortPath', true], ['passThrough', false], ['fromParam', false], ['moved', false], ['unknownBuilder', null]]) {
    assert.equal(redirectHelperPinsOrigin(name, files), want, name);
  }
  assert.equal(redirectViaPinnedHelper(server.split('\n'), 3, 'server.ts', files).helper, 'formatTeamPath');
  const r = survivors(files, [2, 3, 4, 5, 6, 7, 8].map((l) => finding('server.ts', l, 'CWE-601', 'Open Redirect')));
  assert.deepEqual(r.kept, [5, 6, 7, 8]);
});

test('redirect: a second definition of the builder that does not fix the origin withdraws the trust', () => {
  const files = { 'a.ts': 'export const toPath = (x: string) => `/p/${x}`;\n', 'b.ts': 'export const toPath = (x: string) => x;\n' };
  assert.equal(redirectHelperPinsOrigin('toPath', files), false);
});
