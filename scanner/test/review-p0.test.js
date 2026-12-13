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
  const untyped = await scanFiles({ 'src/app.ts': tsApp('inbound').replace(': Request', ': Widget'), 'src/helper.ts': HELPER });
  assert.ok(!untyped.some((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe))), 'a parameter of another type is not read as the request');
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
