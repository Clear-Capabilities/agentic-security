// Python import bindings: an aliased from-import of a library member (`from subprocess import run as launch`), written on one
// line or parenthesized across several, is read through to the member it names, so the models keyed on that member apply. A
// binding the file shadows with its own definition, and an alias of an unrelated member, are not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parsePythonImports, pythonFromImportAliases, pythonRequestAliases, pythonProjectModules } from '../src/ir/py-module-aliases.js';
import { extractPyFacts } from '../src/ir/module-resolver.js';

async function taintFindings(files, cwe) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'py-import-bindings-'));
  for (const [rel, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, rel), text);
  const { runScan } = await import('../src/runScan.js');
  const { setStateWritesEnabled } = await import('../src/posture/state-dir.js');
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, ci: process.env.AGENTIC_SECURITY_DEEP_IN_CI };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
  setStateWritesEnabled(false);
  try {
    const { scan } = await runScan(dir);
    return (scan.findings || []).filter((f) => String(f.cwe) === cwe && /taint/i.test(String(f.parser))).map((f) => `${f.file}:${f.line}`).sort();
  } finally {
    setStateWritesEnabled(true);
    for (const [k, v] of [['AGENTIC_SECURITY_DEEP', prev.deep], ['AGENTIC_SECURITY_DEEP_IN_CI', prev.ci]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const APP = "from flask import Flask, request\nfrom helpers import list_dir\napp = Flask(__name__)\n\n@app.route('/ls')\ndef ls():\n    return list_dir(request.args.get('d'))\n";
const helper = (head, call = "launch('ls ' + name, shell=True)") => `${head}\ndef list_dir(name):\n    ${call}\n`;
const lineOfCall = (text) => text.split('\n').findIndex((l) => /^ {4}\w+(?:\.\w+)?\('ls /.test(l)) + 1;

test('a command sink imported under another name is reported across files, on one line or parenthesized', async () => {
  for (const head of ['from subprocess import run as launch\n', 'from subprocess import (\n    check_output,\n    run as launch,\n)\n']) {
    const h = helper(head);
    assert.deepEqual(await taintFindings({ 'app.py': APP, 'helpers.py': h }, 'CWE-78'), [`helpers.py:${lineOfCall(h)}`], head);
  }
});

test('the request object aliased inside a parenthesized multi-line framework import is still the request', async () => {
  const app = "from flask import (\n    Flask,\n    request as inbound,\n)\nfrom helpers import list_dir\napp = Flask(__name__)\n\n@app.route('/ls')\ndef ls():\n    return list_dir(inbound.args.get('d'))\n";
  const h = helper('import subprocess\n', "subprocess.run('ls ' + name, shell=True)");
  assert.deepEqual(await taintFindings({ 'app.py': app, 'helpers.py': h }, 'CWE-78'), [`helpers.py:${lineOfCall(h)}`]);
});

test('an alias of an unrelated member is not the sink its alias spells, and a local definition shadows the import', async () => {
  assert.deepEqual(await taintFindings({ 'app.py': APP, 'helpers.py': helper('from os import path as run\n', "run('ls ' + name, shell=True)") }, 'CWE-78'), []);
  const shadowed = helper('from subprocess import run as launch\n\ndef launch(cmd, shell=False):\n    return cmd\n');
  assert.deepEqual(await taintFindings({ 'app.py': APP, 'helpers.py': shadowed }, 'CWE-78'), []);
  const localOnly = helper('def launch(cmd, shell=False):\n    return cmd\n');
  assert.deepEqual(await taintFindings({ 'app.py': APP, 'helpers.py': localOnly }, 'CWE-78'), []);
});

test('import bindings are read from the text: parenthesized, continued, relative and aliased forms', () => {
  const got = parsePythonImports('from subprocess import (\n    run as launch,  # note\n    call,\n)\nfrom . import svc as s\nfrom os import \\\n    system as sh\nimport os.path as p, sys\n');
  assert.deepEqual(got.map((b) => [b.kind, b.module, b.name, b.asname, b.level, b.line]), [
    ['from', 'subprocess', 'run', 'launch', 0, 1], ['from', 'subprocess', 'call', null, 0, 1], ['from', '', 'svc', 's', 1, 5],
    ['from', 'os', 'system', 'sh', 0, 6], ['module', 'os.path', null, 'p', 0, 8], ['module', 'sys', null, null, 0, 8],
  ]);
});

test('an aliased from-import is read through only for a library member that the file never rebinds', () => {
  const a = (code, ir, project) => Object.fromEntries([...pythonFromImportAliases(code, ir, project)].map(([k, v]) => [k, v.qualified]));
  assert.deepEqual(a('from subprocess import run as launch\n'), { launch: 'subprocess.run' });
  assert.deepEqual(a('from flask import (\n  request as inbound,\n)\n'), { inbound: 'request' });
  assert.deepEqual(a('from mylib import request as inbound\n'), { inbound: 'mylib.request' }, 'another module\'s request stays qualified');
  assert.deepEqual(a('from subprocess import run\n'), {}, 'no alias: the call already carries the member name');
  assert.deepEqual(a('from subprocess import run as launch\nlaunch = 3\n'), {}, 'assigned');
  assert.deepEqual(a('from subprocess import run as launch\ndef launch():\n    pass\n'), {}, 'defined');
  assert.deepEqual(a('from subprocess import run as launch\nfrom os import system as launch\n'), {}, 'two members under one name');
  assert.deepEqual(a('from .helpers import run as launch\n'), {}, 'relative import: a project module');
  assert.deepEqual(a('from helpers import run as launch\n', null, pythonProjectModules(['src/helpers.py'])), {}, 'a project module');
  assert.deepEqual(a('x\n', { imports: [{ kind: 'from', module: 'subprocess', name: 'run', asname: 'launch', level: 0 }], boundNames: ['launch'] }), {}, 'the stdlib parser record of bound names');
  assert.deepEqual([...pythonRequestAliases('from flask import (\n    Flask,\n    request as incoming,\n)\n')], [['incoming', 'request']]);
});

test('the module resolver reads a parenthesized import list across lines', () => {
  const f = extractPyFacts('a.py', 'from helpers import (\n    list_dir as ld,\n    other,\n)\n');
  assert.deepEqual(f.imports.map((i) => [i.local, i.imported]), [['ld', 'list_dir'], ['other', 'other']]);
});

test('the IR reads an aliased library member as its qualified name, under either parser', async () => {
  const { parsePythonFile } = await import('../src/ir/index.js');
  const code = "from mylib import request as incoming\nfrom subprocess import (\n    run as launch,\n)\ndef f(name):\n    v = incoming.args.get('q')\n    launch(name)\n";
  const prev = process.env.AGENTIC_SECURITY_PY_PARSER;
  try {
    for (const parser of ['auto', 'regex']) {
      process.env.AGENTIC_SECURITY_PY_PARSER = parser;
      const fn = parsePythonFile('m.py', code).functions.find((g) => g.name === 'f');
      const callees = [];
      const walk = (n) => { if (!n || typeof n !== 'object') return; if (typeof n.callee === 'string') callees.push(n.callee); for (const [k, v] of Object.entries(n)) if (k !== 'succ' && k !== 'pred') walk(v); };
      walk(Object.values(fn.cfg.nodes));
      assert.ok(callees.includes('subprocess.run'), `${parser}: ${callees}`);
      assert.ok(callees.includes('mylib.request.args.get'), `${parser}: another module's request is not the framework request: ${callees}`);
    }
  } finally { if (prev === undefined) delete process.env.AGENTIC_SECURITY_PY_PARSER; else process.env.AGENTIC_SECURITY_PY_PARSER = prev; }
});
