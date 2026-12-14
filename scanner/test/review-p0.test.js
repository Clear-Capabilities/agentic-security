// Three defects an outside review reproduced on 0.228.19, kept as regression tests through the public paths:
//   A  a guard written after the operation, on the operation's own line, cleared the finding
//   B  the rescan verifier passed an unchanged vulnerable helper when the caller that feeds it was not in the patch
//   C  a linter that could not run was recorded as a passed check; a Python rewrite the compiler rejects passed the syntax check
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { runFullScan } from '../src/engine.js';
import { guardDominatesSink } from '../src/dataflow/guard-dominance.js';
import { verifyPatch } from '../src/posture/fix-verify.js';
import { recordFromVerifyFix } from '../src/fix/verification-adapters.js';
import { compileCheck } from '../src/fix/compile-check.js';

const handler = (body) => `const express = require('express');\nconst app = express();\nconst allowedHosts = new Set(['api.example.com']);\napp.get('/p', async (req, res) => {\n  const url = req.query.url;\n${body}\n  res.send(await result.text());\n});\n`;
const GUARD = 'if (!allowedHosts.has(new URL(url).hostname)) throw new Error("denied");';
const FETCH = 'const result = await fetch(url);';
const ssrf = async (body) => ((await runFullScan({ fileContents: { 'app.js': handler(body) }, scanRoot: null, provenance: false, deep: true, deepInCi: true }, () => {})).findings || []).filter((f) => /918/.test(String(f.cwe))).length;

test('A: a host check after the request does not clear the request, whatever the line breaks', async () => {
  assert.ok(await ssrf(`  ${FETCH}`) >= 1, 'no guard: reported');
  assert.ok(await ssrf(`  ${FETCH} ${GUARD}`) >= 1, 'guard after the request on the same line: still reported');
  assert.ok(await ssrf(`  ${FETCH}\n  ${GUARD}`) >= 1, 'guard after the request on the next line: still reported');
  assert.equal(await ssrf(`  ${GUARD} ${FETCH}`), 0, 'guard first on the same line: cleared');
  assert.equal(await ssrf(`  ${GUARD}\n  ${FETCH}`), 0, 'guard first on the line before: cleared');
});

test('A: statement order on one line decides, with or without columns', () => {
  const dom = (line, extra = {}) => guardDominatesSink({ lines: [line], guardIdx: 0, sinkIdx: 0, file: 'a.js', ...extra });
  const late = `  ${FETCH} ${GUARD}`; const early = `  ${GUARD} ${FETCH}`;
  assert.deepEqual(dom(late, { guardCol: late.indexOf('allowedHosts') }), { dominates: false, reason: 'guard-after-sink-on-line' });
  assert.equal(dom(early, { guardCol: early.indexOf('allowedHosts') }).dominates, true);
  assert.equal(dom(late).dominates, false, 'no column: the last statement is an exit-style check and an earlier one calls with its value');
  assert.equal(dom(early).dominates, true);
  assert.equal(dom('  const r = await fetch(safeUrl(url));', { guardCol: 24 }).dominates, true, 'one statement: the guard is part of the call');
  assert.equal(dom(`  x = clean(x); use(x)`, { guardCol: 6 }).dominates, true);
  assert.equal(dom(`  const s = "a; b"; ${GUARD} ${FETCH}`, { guardCol: `  const s = "a; b"; `.length + 5 }).dominates, true, 'a semicolon inside a string is not a statement break');
  assert.equal(dom(late, { guardCol: late.indexOf('allowedHosts'), sinkCol: late.indexOf('fetch') }).dominates, false);
  assert.equal(dom(early, { guardCol: early.indexOf('allowedHosts'), sinkCol: early.indexOf('fetch') }).dominates, true);
});

const APP = `import express from 'express';\nimport { listDir } from './helper';\nconst app = express();\napp.get('/ls', (req, res) => {\n  listDir(String(req.query.name), (out) => res.send(out));\n});\n`;
const HELPER = `import { exec } from 'child_process';\nexport function listDir(name: string, cb: (s: string) => void) {\n  exec('ls ' + name, (_e, out) => cb(out));\n}\n`;
const FIXED = `import { execFile } from 'child_process';\nexport function listDir(name: string, cb: (s: string) => void) {\n  execFile('ls', ['--', name], (_e, out) => cb(out));\n}\n`;

test('B: a no-op or cosmetic patch to a helper never passes the rescan; a real fix does; an unknown target is inconclusive', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'review-b-'));
  try {
    fs.mkdirSync(path.join(root, 'src')); fs.writeFileSync(path.join(root, 'src/app.ts'), APP); fs.writeFileSync(path.join(root, 'src/helper.ts'), HELPER);
    const scan = await runFullScan({ fileContents: { 'src/app.ts': APP, 'src/helper.ts': HELPER }, scanRoot: root, provenance: false, deep: true, deepInCi: true }, () => {});
    const target = (scan.findings || []).find((f) => /78/.test(String(f.cwe)) && f.file === 'src/helper.ts');
    assert.ok(target, 'the project scan reports the command injection in the helper');
    const run = (text, id = target.stableId) => verifyPatch({ scanRoot: root, originalFindingStableId: id, files: { 'src/helper.ts': text } });
    const same = await run(HELPER);
    assert.equal(same.ok, false); assert.equal(same.reason, 'original-finding-still-present');
    const cosmetic = await run(HELPER.replace('(_e, out)', '(_err, out)'));
    assert.equal(cosmetic.ok, false); assert.equal(cosmetic.reason, 'original-finding-still-present');
    const fixed = await run(FIXED);
    assert.equal(fixed.ok, true); assert.equal(fixed.targetReproduced, true); assert.equal(fixed.context, 'project', 'judged with the caller in view');
    // A detector id that nothing reproduces: the rescan cannot say the weakness is gone. It is inconclusive, and the record
    // built from it marks the security leg as not run and the fix as not fully verified. It is never a pass.
    const unknown = await run(HELPER, 'deadbeefdeadbeef');
    assert.equal(unknown.inconclusive, true); assert.equal(unknown.targetJudged, false); assert.equal(unknown.inconclusiveReason, 'target-not-reproduced');
    assert.match(unknown.detail, /was not reproduced on the unpatched files/);
    // An id the detector never issued (a contract or imported finding) is not the rescan's to judge, and it says so.
    const external = await run(FIXED, 'contract:list-dir');
    assert.equal(external.targetJudged, false); assert.equal(external.inconclusive, undefined);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('C: a linter that did not run is not a passed check, and an inconclusive rescan is not "still present"', () => {
  const ctx = { finding: { id: 'f', stableId: 's' }, files: { 'a.py': 'x' }, route: 'cli', mode: 'preview', preFiles: () => null, tools: {}, requiredLegs: [] };
  const legsOf = (v) => recordFromVerifyFix(v, ctx);
  const base = { rescan: { ok: true, introduced: [] }, tests: { skipped: true, reason: 'no-test-command-detected' } };
  assert.equal(legsOf({ ...base, lint: { ok: true, runner: 'ruff', skipped: true, reason: 'binary-missing' } }).lint.status, 'not_run');
  assert.match(legsOf({ ...base, lint: { ok: true, runner: 'ruff', skipped: true, reason: 'binary-missing' } }).lint.reason, /did not run \(ruff: binary-missing\)/);
  const skipped = legsOf({ ...base, lint: { ok: true, runner: 'ruff', skipped: true, reason: 'binary-missing' } });
  assert.ok(skipped.requiredLegs.includes('lint'), 'a configured linter is a required check');
  assert.ok(skipped.degradedLegs.some((d) => /lint/.test(d)), 'and one that did not run is listed as degraded');
  assert.equal(skipped.verifiedFull, false);
  assert.ok(!legsOf({ ...base, lint: { ok: true, runner: 'none' } }).requiredLegs.includes('lint'), 'no linter configured: nothing is required');
  assert.equal(legsOf({ ...base, lint: { ok: true, runner: 'ruff', exitCode: 0 } }).lint.status, 'passed');
  assert.equal(legsOf({ ...base, lint: { ok: false, runner: 'ruff', exitCode: 1 } }).lint.status, 'failed');
  assert.equal(legsOf({ ...base, lint: { ok: true, runner: 'none' } }).lint.status, 'not_applicable');
  const { requiredLegs: _none, ...defaultCtx } = ctx;   // the route's default required legs, of which the security leg is one
  const inc = recordFromVerifyFix({ ...base, lint: { ok: true, runner: 'none' }, rescan: { ok: true, introduced: [], inconclusive: true, inconclusiveReason: 'target-not-reproduced', detail: 'the finding being fixed was not reproduced' } }, defaultCtx);
  assert.equal(inc.securityAfter.status, 'not_run'); assert.match(inc.securityAfter.reason, /could not judge the patch/);
  assert.ok(inc.degradedLegs.some((d) => /securityAfter/.test(d)), 'a required leg that did not run is listed as degraded');
  assert.equal(inc.verifiedFull, false);
  assert.equal(legsOf({ ...base, lint: { ok: true, runner: 'none' }, rescan: { ok: false, reason: 'original-finding-still-present', inconclusive: true } }).securityAfter.status, 'failed', 'a failed rescan stays failed');
});

test('C: Python source the compiler rejects fails the check even though it parses', async () => {
  const ok = 'def f(x):\n    return x\n';
  const bad = await compileCheck({ file: 'a.py', original: ok, patched: `${ok}return 42\n` });
  assert.equal(bad.status, 'failed'); assert.match(bad.reason, /'return' outside function/);
  assert.equal((await compileCheck({ file: 'a.py', original: ok, patched: 'import os\n' + ok })).status, 'passed');
  const side = path.join(os.tmpdir(), `review-c-${process.pid}.txt`);
  const r = await compileCheck({ file: 'a.py', original: ok, patched: `open(${JSON.stringify(side)}, "w").write("ran")\n${ok}` });
  assert.equal(r.status, 'passed'); assert.equal(fs.existsSync(side), false, 'compiled, never run');
});

test('the path-traversal guidance no longer recommends a prefix check or an assert', async () => {
  const a = fs.readFileSync(new URL('../src/sast/python-structural.js', import.meta.url), 'utf8');
  const b = fs.readFileSync(new URL('../src/sast/python-sinks.js', import.meta.url), 'utf8');
  for (const t of [a, b]) { assert.doesNotMatch(t, /assert os\.path\.realpath|\)\.startswith\(os\.path\.realpath\(base\)\)`/); assert.match(t, /os\.path\.commonpath\(\[base, full\]\) != base/); }
});

// The review's smaller probes: two sources the flow analysis lost to a rename, and two structural false positives.
const scanFiles = async (files) => ((await runFullScan({ fileContents: files, scanRoot: null, provenance: false, deep: true, deepInCi: true }, () => {})).findings || []);
const count = (fs_, re) => fs_.filter((f) => re.test(`${f.cwe} ${f.vuln}`)).length;
const tsApp = (p) => `import express, { Request, Response } from 'express';\nimport { listDir } from './helper';\nconst app = express();\napp.get('/ls', (${p}: Request, res: Response) => {\n  listDir(String(${p}.query.name), (out) => res.send(out));\n});\n`;

test('a handler parameter typed as the request is the request, whatever it is named (cross-file flow kept)', async () => {
  for (const name of ['req', 'inbound', 'r']) {
    const fs_ = await scanFiles({ 'src/app.ts': tsApp(name), 'src/helper.ts': HELPER });
    assert.ok(fs_.some((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe)) && f.file === 'src/helper.ts'), `parameter named ${name}`);
  }
  // Outside a route registration the declared type is the only evidence: a function taking a `Request` is read as a handler,
  // the same function taking some other type is not.
  const plain = (ty) => `import { Request, Response } from 'express';\nimport { listDir } from './helper';\ntype Widget = { query: any };\nexport function serve(inbound: ${ty}, res: Response) {\n  listDir(String(inbound.query.name), (out) => res.send(out));\n}\n`;
  const hit = async (ty) => (await scanFiles({ 'src/app.ts': plain(ty), 'src/helper.ts': HELPER })).some((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe)));
  assert.equal(await hit('Request'), true, 'typed as the request');
  assert.equal(await hit('Widget'), false, 'a parameter of another type is not read as the request');
});

test('an aliased Flask request keeps its flow; an alias the file rebinds is left alone', async () => {
  const py = (imp, obj, extra = '') => `import subprocess\nfrom flask import Flask, ${imp}\napp = Flask(__name__)\n${extra}@app.route('/r')\ndef r():\n    name = ${obj}.args.get('name')\n    return subprocess.check_output('ls ' + name, shell=True)\n`;
  assert.ok((await scanFiles({ 'a.py': py('request as incoming', 'incoming') })).some((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe))));
  const { pythonRequestAliases } = await import('../src/ir/py-module-aliases.js');
  assert.deepEqual([...pythonRequestAliases('from flask import Flask, request as incoming\n')], [['incoming', 'request']]);
  assert.equal(pythonRequestAliases('from flask import request as incoming\nincoming = make()\n').size, 0, 'rebound: not the request any more');
  assert.equal(pythonRequestAliases('from mylib import request as incoming\n').size, 0, 'only the frameworks whose request is the incoming one');
});

test('a URL held in a const bound to a string literal is not a request-controlled destination', async () => {
  const lit = `import axios from 'axios';\nexport async function ping() {\n  const url = 'https://status.example.com/health';\n  const r = await axios.get(url);\n  return r.data;\n}\n`;
  assert.equal(count(await scanFiles({ 'a.ts': lit }), /918|SSRF/i), 0);
  const param = `import axios from 'axios';\nconst url = 'https://status.example.com/health';\nexport async function ping(url: string) {\n  const r = await axios.get(url);\n  return r.data;\n}\n`;
  assert.ok(count(await scanFiles({ 'a.ts': param }), /918|SSRF/i) >= 1, 'a parameter of the same name between the const and the call is not that const');
  const reassigned = `import axios from 'axios';\nexport async function ping(q: any) {\n  let url = 'https://status.example.com/health';\n  url = q.next;\n  return (await axios.get(url)).data;\n}\n`;
  assert.ok(count(await scanFiles({ 'a.ts': reassigned }), /918|SSRF/i) >= 1, 'let, reassigned: still reported');
  const fromReq = `import axios from 'axios';\nimport express from 'express';\nconst app = express();\napp.get('/p', async (req, res) => {\n  const r = await axios.get(String(req.query.u));\n  res.send(r.data);\n});\n`;
  assert.ok(count(await scanFiles({ 'a.ts': fromReq }), /918|SSRF/i) >= 1, 'a request value: still reported');
});

test('execute() on an object this file defines is not a database call by its spelling', async () => {
  const local = `import express from 'express';\nconst app = express();\nconst runner = { execute(value: string) { return value; } };\napp.get('/p', (req, res) => {\n  res.json({ v: runner.execute('x' + req.query.q) });\n});\n`;
  assert.equal(count(await scanFiles({ 'a.ts': local }), /CWE-89/), 0);
  const cls = `class Echo { execute(v: string) { return v; } }\nconst runner = new Echo();\nexport const f = (q: string) => runner.execute('x' + q);\n`;
  assert.equal(count(await scanFiles({ 'a.ts': cls }), /CWE-89/), 0);
  const db = `import mysql from 'mysql2';\nconst conn = mysql.createConnection({});\nexport const f = (q: string) => conn.execute('SELECT * FROM t WHERE a = ' + q);\n`;
  assert.ok(count(await scanFiles({ 'a.ts': db }), /CWE-89/) >= 1, 'a driver connection: still reported');
  const member = `const runner = { execute(v: string) { return v; } };\nexport const f = (db: any, q: string) => db.pool.execute('SELECT ' + q);\n`;
  assert.ok(count(await scanFiles({ 'a.ts': member }), /CWE-89/) >= 1, 'another receiver in the same file: still reported');
});

test('the deep layer reads a file-defined HTML escaper as encoding, and a weak or partial one as nothing', async () => {
  const page = (helper, expr) => `${helper}\nexports.hello = (req, res) => {\n  res.send('<h1>Hello ' + ${expr} + '</h1>');\n};\n`;
  const full = "const esc = (s) => String(s).replace(/[&<>\"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' }[c]));";
  const xss = async (src) => (await scanFiles({ 'app.js': src })).filter((f) => /CWE-79/.test(String(f.cwe))).length;
  assert.ok(await xss(page('', 'req.query.name')) >= 1, 'raw: reported');
  assert.equal(await xss(page(full, 'esc(req.query.name)')), 0, 'through a helper that encodes &, < and >: not reported');
  assert.ok(await xss(page("const esc = (s) => String(s).replace(/&/g, '&amp;');", 'esc(req.query.name)')) >= 1, 'a helper that encodes only &: still reported');
  assert.ok(await xss(page(full, 'esc(req.query.a) + req.query.b')) >= 1, 'one value encoded and one raw: still reported');
});

// An untyped handler: the route registration is the evidence that its first parameter is the request.
const JS_HELPER = `const { exec } = require('child_process');\nexports.listDir = function listDir(name, cb) {\n  exec('ls ' + name, (_e, out) => cb(out));\n};\n`;
const jsApp = (reg) => `const express = require('express');\nconst { listDir } = require('./helper');\nconst app = express();\n${reg}\n`;
const flows = async (reg) => (await scanFiles({ 'src/app.js': jsApp(reg), 'src/helper.js': JS_HELPER })).filter((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe))).length;

test('a registered route handler has a request parameter whatever it is called', async () => {
  assert.ok(await flows(`app.get('/ls', (inbound, res) => {\n  listDir(String(inbound.query.name), (out) => res.send(out));\n});`) >= 1, 'written in the call');
  assert.ok(await flows(`app.get('/ls', (inbound, res) => {\n  setImmediate(() => { listDir(String(inbound.query.name), (out) => res.send(out)); });\n});`) >= 1, 'used inside a closure');
  assert.ok(await flows(`function ls(inbound, out) {\n  listDir(String(inbound.query.name), (o) => out.send(o));\n}\napp.get('/ls', ls);`) >= 1, 'a named function registered by name');
  assert.ok(await flows(`app.get('/ls', (only) => {\n  listDir(String(only.query.name), () => {});\n});`) >= 1, 'one parameter on an established express application');
  assert.ok(await flows(`app.use('/x', (err, r, s, next) => {\n  listDir(String(r.query.name), (o) => s.send(o));\n});`) >= 1, 'an error handler: the request is the second parameter');
});

test('a callback that is not a route registration is not given a request', async () => {
  assert.equal(await flows(`const cache = new Map();\ncache.get('key', (a, b) => {\n  listDir(String(a.query.name), (o) => b.send(o));\n});`), 0, 'the first argument is not a route path');
  assert.equal(await flows(`function ls(inbound, out) {\n  listDir(String(inbound.query.name), (o) => out.send(o));\n}\nmodule.exports = ls;`), 0, 'never registered');
  assert.equal(await flows(`const store = new Map();\nstore.get('/ls', (only) => {\n  listDir(String(only.query.name), () => {});\n});`), 0, 'one parameter on a receiver that is not a web application: not treated as a handler');
  assert.equal(await flows(`function mount(app) {\n  app.get('/ls', (only) => {\n    listDir(String(only.query.name), () => {});\n  });\n}`), 0, 'one parameter on a parameter that shadows the application: not established');
});

// Haskell: a project newtype or synonym over text is text, and an exported function with no signature has its text
// parameters inferred from a join with a string literal. Both are caller-controlled input, the weaker kind of source.
const hsFlows = async (body) => (await scanFiles({ 'src/Lib.hs': `module Lib (run, Name(..), Path, Count(..)) where\nimport System.Process (callCommand)\n${body}\n` })).filter((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe))).length;

test('Haskell: a newtype or type synonym over text carries the caller\'s text', async () => {
  assert.ok(await hsFlows('run :: String -> IO ()\nrun name = callCommand ("ls " ++ name)') >= 1, 'String: the existing case');
  assert.ok(await hsFlows('newtype Name = Name String\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)') >= 1, 'newtype over String');
  assert.ok(await hsFlows('newtype Name = Name { unName :: String }\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)') >= 1, 'record newtype');
  assert.ok(await hsFlows('type Path = FilePath\nrun :: Path -> IO ()\nrun p = callCommand ("ls " ++ p)') >= 1, 'type synonym');
  assert.ok(await hsFlows('type Path = FilePath\nnewtype Name = Name Path\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)') >= 1, 'a wrapper of a wrapper');
  assert.equal(await hsFlows('newtype Count = Count Int\nrun :: Count -> IO ()\nrun (Count n) = callCommand ("ls " ++ show n)'), 0, 'a wrapper of a number is not text');
});

test('Haskell: with no signature, only a parameter joined to a string literal or handed to a text sink is read as text', async () => {
  assert.ok(await hsFlows('run name = callCommand ("ls " ++ name)') >= 1, 'joined to a literal');
  assert.ok(await hsFlows('run name = callCommand name') >= 1, 'handed straight to a command call that takes text there');
  assert.equal(await hsFlows('run name = print name'), 0, 'handed to a call that is not a command, query or path sink: nothing shows it is text');
  const hidden = (await scanFiles({ 'src/Lib.hs': 'module Lib (other) where\nimport System.Process (callCommand)\nother :: IO ()\nother = pure ()\nrun name = callCommand ("ls " ++ name)\n' })).filter((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe))).length;
  assert.equal(hidden, 0, 'not exported: no caller outside the module supplies it');
});

test('the rescan reports what it compared with, and follows the profile of the scan that reported the finding', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'review-profile-'));
  try {
    fs.mkdirSync(path.join(root, 'src')); fs.writeFileSync(path.join(root, 'src/app.ts'), APP); fs.writeFileSync(path.join(root, 'src/helper.ts'), HELPER);
    const scan = await runFullScan({ fileContents: { 'src/app.ts': APP, 'src/helper.ts': HELPER }, scanRoot: root, provenance: false, deep: true, deepInCi: true }, () => {});
    const target = (scan.findings || []).find((f) => /78/.test(String(f.cwe)) && f.file === 'src/helper.ts');
    const wide = await verifyPatch({ scanRoot: root, originalFindingStableId: target.stableId, files: { 'src/helper.ts': FIXED } });
    assert.deepEqual(wide.analysis, { deep: true, scope: 'project' });
    const none = await verifyPatch({ scanRoot: root, files: { 'src/helper.ts': FIXED } });
    assert.deepEqual(none.analysis, { deep: false, scope: 'patched-files' }, 'no target and no recorded scan: the narrow rescan, and it says so');
    fs.mkdirSync(path.join(root, '.agentic-security'));
    fs.writeFileSync(path.join(root, '.agentic-security/last-scan.json'), JSON.stringify({ scanHealth: { deepAnalysis: { enabled: true } } }));
    assert.equal((await verifyPatch({ scanRoot: root, files: { 'src/helper.ts': FIXED } })).analysis.deep, true, 'the last scan was deep, so the rescan is');
    assert.equal((await verifyPatch({ scanRoot: root, files: { 'src/helper.ts': FIXED }, deep: false })).analysis.deep, false, 'an explicit choice wins');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

// tsconfig: an alias declared in a config the package's own config extends, and a different alias map per package.
const ALIAS_APP = `import express from 'express';\nimport { listDir } from '@lib/helper';\nconst app = express();\napp.get('/ls', (req, res) => {\n  listDir(String(req.query.name), (out) => res.send(out));\n});\n`;
const crossFile = (fs_, file) => fs_.some((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe)) && f.file === file);

test('a path alias inherited through tsconfig extends resolves, relative to the config that declares it', async () => {
  const files = {
    'tsconfig.base.json': JSON.stringify({ compilerOptions: { baseUrl: '.', paths: { '@lib/*': ['packages/lib/src/*'] } } }),
    'packages/api/tsconfig.json': '{\n  // the package config adds nothing of its own\n  "extends": "../../tsconfig.base.json",\n}',
    'packages/api/src/app.ts': ALIAS_APP,
    'packages/lib/src/helper.ts': HELPER,
  };
  assert.ok(crossFile(await scanFiles(files), 'packages/lib/src/helper.ts'), 'the alias comes from the extended config');
  const noExtends = { ...files, 'packages/api/tsconfig.json': '{}' };
  delete noExtends['tsconfig.base.json'];
  assert.ok(!crossFile(await scanFiles(noExtends), 'packages/lib/src/helper.ts'), 'with no config declaring the alias the import is not guessed');
});

test('each package uses the config nearest to it', async () => {
  const safe = `export function listDir(name: string, cb: (s: string) => void) { cb(name.length.toString()); }\n`;
  const files = {
    'packages/a/tsconfig.json': JSON.stringify({ compilerOptions: { paths: { '@lib/*': ['./impl/*'] } } }),
    'packages/a/src/app.ts': ALIAS_APP,
    'packages/a/impl/helper.ts': HELPER,
    'packages/b/tsconfig.json': JSON.stringify({ compilerOptions: { paths: { '@lib/*': ['./impl/*'] } } }),
    'packages/b/src/app.ts': ALIAS_APP,
    'packages/b/impl/helper.ts': safe,
  };
  const fs_ = await scanFiles(files);
  assert.ok(crossFile(fs_, 'packages/a/impl/helper.ts'), "package a's alias leads to package a's helper");
  assert.ok(!fs_.some((f) => /78/.test(String(f.cwe)) && f.file === 'packages/b/impl/helper.ts'), "package b's alias leads to its own, safe, helper");
});

test('a scan from disk reads the project configs the module resolver needs', async () => {
  const { readTree, isDepFile } = await import('../src/runScan.js');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'review-tsdisk-'));
  try {
    fs.mkdirSync(path.join(root, 'src')); fs.mkdirSync(path.join(root, 'lib'));
    fs.writeFileSync(path.join(root, 'tsconfig.base.json'), JSON.stringify({ compilerOptions: { baseUrl: '.', paths: { '@lib/*': ['lib/*'] } } }));
    fs.writeFileSync(path.join(root, 'tsconfig.json'), JSON.stringify({ extends: './tsconfig.base.json' }));
    fs.writeFileSync(path.join(root, 'src/app.ts'), ALIAS_APP); fs.writeFileSync(path.join(root, 'lib/helper.ts'), HELPER);
    const tree = await readTree(root);
    assert.ok(typeof tree.depFileContents['tsconfig.json'] === 'string', 'tsconfig.json is read');
    assert.ok(typeof tree.depFileContents['tsconfig.base.json'] === 'string', 'and so is the config it extends');
    const fs_ = (await runFullScan({ fileContents: tree.fileContents, depFileContents: tree.depFileContents, scanRoot: root, provenance: false, deep: true, deepInCi: true }, () => {})).findings || [];
    assert.ok(crossFile(fs_, 'lib/helper.ts'), 'the flow through the aliased import is found on a project read from disk');
    for (const n of ['tsconfig.json', 'jsconfig.json', 'tsconfig.base.json', 'tsconfig.app.json']) assert.equal(isDepFile(n), true, n);
    for (const n of ['tsconfig.json.bak', 'mytsconfig.json', 'config.json']) assert.equal(isDepFile(n), false, n);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
