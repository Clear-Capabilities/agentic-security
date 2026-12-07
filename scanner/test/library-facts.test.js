// Every library fact is accepted only by this generated test, in both directions: a request value passed through the function and
// on to a command sink is NOT reported, and the same code with a name the pack does not know IS reported. A fact that fails either
// direction fails the suite. A function the scanned code defines under a fact's name keeps its own behaviour.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { LIBRARY_FACTS, libraryFactFor } from '../src/dataflow/library-facts.js';

async function commandFindings(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lib-facts-'));
  for (const [rel, body] of Object.entries(files)) fs.writeFileSync(path.join(dir, rel), body);
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, inCi: process.env.AGENTIC_SECURITY_DEEP_IN_CI };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
  try {
    const { runScan } = await import('../src/runScan.js');
    const { scan } = await runScan(dir);
    return scan.findings.filter((f) => f.parser === 'IR-TAINT' && f.cwe === 'CWE-78').map((f) => `${f.file}:${f.line}`).sort();
  } finally {
    if (prev.deep === undefined) delete process.env.AGENTIC_SECURITY_DEEP; else process.env.AGENTIC_SECURITY_DEEP = prev.deep;
    if (prev.inCi === undefined) delete process.env.AGENTIC_SECURITY_DEEP_IN_CI; else process.env.AGENTIC_SECURITY_DEEP_IN_CI = prev.inCi;
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// The call text for a fact, or for the same form under a name no pack knows.
const callText = (f, name) => (f.form === 'method' ? `store.${name}(raw)` : f.form === 'suffix' ? `Thing.${name}(raw)` : `${name}(raw)`);
const unknownName = (f) => (f.form === 'qualified' || f.form === 'suffix' ? `${f.name.slice(0, f.name.lastIndexOf('.'))}.zzUnknownFn` : 'zzUnknownFn');

const pyRoute = (i, call) => [`@app.route("/r${i}")`, `def r${i}():`, '    raw = request.args.get("v")', `    val = ${call}`, '    os.system(f"echo {val}")', '    return "ok"', ''];
const jsRoute = (i, call) => [`app.get('/r${i}', (req, res) => {`, '  const raw = req.query.v;', `  const val = ${call};`, "  exec('echo ' + val);", "  res.send('ok');", '});'];
const PY_HEAD = ['import os, math, time, hmac, secrets', 'from flask import Flask, request', 'app = Flask(__name__)', ''];
const JS_HEAD = ["const express = require('express');", "const { exec } = require('child_process');", "const crypto = require('crypto');", 'const app = express();'];

function build(lang, names) {
  const facts = LIBRARY_FACTS.filter((f) => f.language === lang);
  const head = lang === 'py' ? PY_HEAD : JS_HEAD;
  const per = lang === 'py' ? 7 : 6;
  const sinkOffset = lang === 'py' ? 5 : 4;
  const lines = [...head];
  facts.forEach((f, i) => lines.push(...(lang === 'py' ? pyRoute : jsRoute)(i, callText(f, names(f)))));
  const file = lang === 'py' ? 'app.py' : 'app.js';
  return { facts, file, body: lines.join('\n') + '\n', sinkLine: (i) => head.length + i * per + sinkOffset };
}

for (const lang of ['py', 'js']) {
  test(`${lang}: a value passed through a fact's function is not reported at the sink`, async () => {
    const b = build(lang, (f) => f.name);
    assert.ok(b.facts.length > 10);
    const found = await commandFindings({ [b.file]: b.body });
    const wrong = b.facts.filter((f, i) => found.includes(`${b.file}:${b.sinkLine(i)}`)).map((f) => `${f.form} ${f.name}`);
    assert.deepEqual(wrong, [], 'facts that did not clear the value');
  });
  test(`${lang}: the same code under a name the pack does not know is reported at every sink`, async () => {
    const b = build(lang, unknownName);
    const found = await commandFindings({ [b.file]: b.body });
    const missing = b.facts.filter((f, i) => !found.includes(`${b.file}:${b.sinkLine(i)}`)).map((f) => `${f.form} ${f.name}`);
    assert.deepEqual(missing, [], 'controls that were not reported');
  });
}

test('a function the scanned code defines under a fact name keeps its own behaviour', async () => {
  const py = [...PY_HEAD, 'def count(x):', '    return x', '', '@app.route("/a")', 'def a():', '    raw = request.args.get("v")', '    val = count(raw)', '    os.system(f"echo {val}")', '    return "ok"', ''].join('\n');
  assert.deepEqual(await commandFindings({ 'app.py': py }), ['app.py:12']);
  const js = [...JS_HEAD, 'function isNaN(x) { return x; }', "app.get('/a', (req, res) => {", '  const raw = req.query.v;', '  const val = isNaN(raw);', "  exec('echo ' + val);", "  res.send('ok');", '});', ''].join('\n');
  assert.deepEqual(await commandFindings({ 'app.js': js }), ['app.js:9']);
});

test('lookup: form and language are part of the fact', () => {
  assert.ok(libraryFactFor('len', 'a.py'));
  assert.equal(libraryFactFor('len', 'a.js'), null);                    // not a JavaScript function
  assert.equal(libraryFactFor('qs.all', 'a.py'), null);                 // a query set's .all() returns rows; only the bare built-in is a fact
  assert.ok(libraryFactFor('all', 'a.py'));
  assert.ok(libraryFactFor('Math.floor', 'a.ts'));
  assert.equal(libraryFactFor('floor', 'a.ts'), null);                  // the qualified name is the fact, not its leaf
  assert.ok(libraryFactFor({ kind: 'member', object: { kind: 'ident', name: 'xs' }, prop: 'includes' }, 'a.tsx'));
  assert.equal(libraryFactFor('includes', 'a.ts'), null);               // a method fact needs a receiver
  assert.equal(libraryFactFor('len', 'a.py', true), null);              // defined by the scanned code
  assert.equal(libraryFactFor('len', 'a.rb'), null);
  assert.ok(libraryFactFor('Thing.objects.get', 'a.py'));
  assert.equal(libraryFactFor('objects.get', 'a.py'), null);            // the tail alone is not a manager lookup
  assert.equal(libraryFactFor('request.GET.get', 'a.py'), null);        // a request read is not a lookup
});
