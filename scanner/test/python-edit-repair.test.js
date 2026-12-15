// Python repairs as syntax-tree edits (posture/python-edit.js). Each proposed patch is EXECUTED where it changes behaviour: a benign
// value gives the original output, a hostile one stays a single argument. Refusals name the missing fact. Text outside the edited
// spans is byte-identical, and the patched file parses under the project's own Python version.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { planDeterministicFix } from '../src/posture/deterministic-fix.js';
import { checkPythonPatch, projectPythonTarget, pythonFacts } from '../src/posture/python-edit.js';

const PY = spawnSync('python3', ['--version']).status === 0;
const skip = PY ? false : 'python3 is not available; Python repairs are refused without it (covered below)';
const cmdFinding = (line, file = 'app.py') => ({ file, line, cwe: 'CWE-78', family: 'command-injection' });
const lineOf = (src, needle) => src.split('\n').findIndex((l) => l.includes(needle)) + 1;

function runPy(code, arg) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pyedit-'));
  try {
    fs.writeFileSync(path.join(dir, 'm.py'), code);
    const r = spawnSync('python3', ['-c', 'import sys, m; sys.stdout.write(m.f(sys.argv[1]))', arg], { cwd: dir, encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: dir } });
    return { out: r.stdout, err: r.stderr, pwned: fs.existsSync(path.join(dir, 'pwned')) };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

test('shell string to argument list: same output for a benign value, a hostile value stays one argument', { skip }, () => {
  const src = [
    'import subprocess', '', '',
    'def f(name):',
    '    r = subprocess.run("echo hi " + name, shell=True, capture_output=True, text=True)',
    '    return r.stdout', '',
  ].join('\n');
  const before = runPy(src, 'x; touch pwned');
  assert.equal(before.pwned, true, 'the original is injectable (precondition)');
  const plan = planDeterministicFix(cmdFinding(5), src);
  assert.equal(plan.disposition, 'proposed', JSON.stringify(plan));
  assert.equal(plan.edit, 'syntax-tree');
  const out = plan.patch['app.py'];
  assert.match(out, /subprocess\.run\(\["echo", "hi", name\], capture_output=True, text=True\)/);
  assert.equal(runPy(out, 'x').out, runPy(src, 'x').out);
  const after = runPy(out, 'x; touch pwned');
  assert.equal(after.pwned, false);
  assert.equal(after.out, 'hi x; touch pwned\n');
});

test('an aliased import and an f-string are resolved on the syntax tree', { skip }, () => {
  const src = ['from subprocess import run as launch', '', 'def f(name):', '    launch(f"ls -l {name}", shell=True)', ''].join('\n');
  const plan = planDeterministicFix(cmdFinding(4), src);
  assert.equal(plan.disposition, 'proposed', JSON.stringify(plan));
  assert.equal(plan.patch['app.py'], src.replace('launch(f"ls -l {name}", shell=True)', 'launch(["ls", "-l", str(name)])'));
});

test('os.system as a statement becomes subprocess.call, and the import is added after the existing ones', { skip }, () => {
  const src = ['"""Doc."""', 'import os', '', 'def f(name):', '    os.system("touch " + name)', '    return "done"', ''].join('\n');
  const plan = planDeterministicFix(cmdFinding(5), src);
  assert.equal(plan.disposition, 'proposed', JSON.stringify(plan));
  const out = plan.patch['app.py'];
  assert.equal(out, ['"""Doc."""', 'import os', 'import subprocess', '', 'def f(name):', '    subprocess.call(["touch", name])', '    return "done"', ''].join('\n'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pyedit-'));
  try {
    fs.writeFileSync(path.join(dir, 'm.py'), out);
    spawnSync('python3', ['-c', 'import m; m.f("a b; touch pwned")'], { cwd: dir, env: { PATH: process.env.PATH, PYTHONPATH: dir } });
    assert.equal(fs.existsSync(path.join(dir, 'pwned')), false);
    assert.equal(fs.existsSync(path.join(dir, 'a b; touch pwned')), true, 'the whole value is one file name');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a list passed with shell=True only loses the keyword; a multi-line call keeps its layout', { skip }, () => {
  const src = ['import subprocess', '', 'def f(path):', '    subprocess.check_call(', '        ["rm", "-f", path],', '        shell=True,', '        cwd="/tmp",', '    )', ''].join('\n');
  const plan = planDeterministicFix(cmdFinding(4), src);
  assert.equal(plan.disposition, 'proposed', JSON.stringify(plan));
  assert.equal(plan.patch['app.py'], ['import subprocess', '', 'def f(path):', '    subprocess.check_call(', '        ["rm", "-f", path],', '        cwd="/tmp",', '    )', ''].join('\n'));
});

test('refusals name the missing fact', { skip }, () => {
  const cases = [
    [['import subprocess', 'def f(n):', '    subprocess.run("cat " + n + " | wc -l", shell=True)'], /shell syntax/],
    [['import subprocess', 'def f(prog, n):', '    subprocess.run(prog + " " + n, shell=True)'], /program to run comes from a value/],
    [['import subprocess', 'def f(n):', '    cmd = "ls " + n', '    subprocess.run(cmd, shell=True)'], /assembled before this call/],
    [['import os', 'def f(n):', '    return os.system("ls " + n)'], /return value/],
    [['import subprocess', 'def f(n, sh):', '    subprocess.run("ls " + n, shell=sh)'], /not a literal/],
    [['import subprocess', 'def f(n):', '    subprocess.run("FOO=1 ls " + n, shell=True)'], /environment assignment/],
  ];
  for (const [lines, re] of cases) {
    const src = lines.join('\n') + '\n';
    const plan = planDeterministicFix(cmdFinding(lines.length), src);
    assert.equal(plan.disposition, 'needs-review', `${lines.at(-1)} -> ${JSON.stringify(plan)}`);
    assert.match(plan.missingFacts.join(' '), re, lines.at(-1));
  }
});

test('a local function named like the sink is not the library call', { skip }, () => {
  const src = ['from subprocess import run', '', 'def f(n):', '    def run(c, shell=False):', '        return c', '    run("ls " + n, shell=True)', ''].join('\n');
  const plan = planDeterministicFix(cmdFinding(6), src);
  assert.notEqual(plan.disposition, 'proposed', JSON.stringify(plan));
});

test('the detector is silent on the patched file', { skip }, async () => {
  const { runScan } = await import('../src/runScan.js');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pyedit-scan-'));
  try {
    const src = ['from flask import Flask, request', 'import subprocess', 'app = Flask(__name__)', '', '@app.route("/x")', 'def x():',
      '    subprocess.run("ls " + request.args.get("n"), shell=True)', '    return "ok"', ''].join('\n');
    fs.writeFileSync(path.join(dir, 'app.py'), src);
    const before = (await runScan(dir)).scan.findings.filter((f) => /CWE-78\b/.test(String(f.cwe)) && f.line === 7);
    assert.ok(before.length, 'the original is reported (precondition)');
    const plan = planDeterministicFix({ ...before[0], file: 'app.py' }, src, { root: dir });
    assert.equal(plan.disposition, 'proposed', JSON.stringify(plan));
    fs.writeFileSync(path.join(dir, 'app.py'), plan.patch['app.py']);
    fs.rmSync(path.join(dir, '.agentic-security'), { recursive: true, force: true });
    const after = (await runScan(dir)).scan.findings.filter((f) => /CWE-78\b/.test(String(f.cwe)) && f.line === 7);
    assert.deepEqual(after.map((f) => f.id), []);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('TLS: the keyword argument is turned on; an attribute named verify is not touched', { skip }, () => {
  const src = ['import requests', '', 'class C:', '    def g(self, u):', '        self.verify = False', '        return requests.get(u, verify=False, timeout=5)', ''].join('\n');
  const tls = (line) => planDeterministicFix({ file: 'c.py', line, cwe: 'CWE-295', family: 'tls-no-verify' }, src);
  assert.equal(tls(5).disposition, 'not-applicable');
  const plan = tls(6);
  assert.equal(plan.disposition, 'proposed', JSON.stringify(plan));
  assert.equal(plan.patch['c.py'], src.replace('verify=False, timeout', 'verify=True, timeout'));
});

test('weak hash: an aliased module is followed; a name import with no module binding is needs-review', { skip }, () => {
  const ok = ['import hashlib as h', '', 'def checksum(data):', '    return h.md5(data).hexdigest()', ''].join('\n');
  const f = (line, file) => ({ file, line, cwe: 'CWE-328', family: 'weak-hash' });
  const plan = planDeterministicFix(f(4, 'a.py'), ok);
  assert.equal(plan.disposition, 'proposed', JSON.stringify(plan));
  assert.equal(plan.patch['a.py'], ok.replace('h.md5(', 'h.sha256('));
  const byName = ['from hashlib import md5', '', 'def checksum(data):', '    return md5(data).hexdigest()', ''].join('\n');
  const p2 = planDeterministicFix(f(4, 'b.py'), byName);
  assert.equal(p2.disposition, 'needs-review', JSON.stringify(p2));
  assert.match(p2.missingFacts.join(' '), /imported by name/);
  const withMod = ['import hashlib', 'from hashlib import md5', '', 'def checksum(data):', '    return md5(data).hexdigest()', ''].join('\n');
  const p3 = planDeterministicFix(f(5, 'c.py'), withMod);
  assert.equal(p3.patch['c.py'], withMod.replace('return md5(', 'return hashlib.sha256('));
});

test('the project grammar decides whether a patch parses', { skip }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pyedit-target-'));
  try {
    fs.writeFileSync(path.join(dir, 'pyproject.toml'), '[project]\nname = "x"\nrequires-python = ">=3.7"\n');
    const t = projectPythonTarget(dir);
    assert.deepEqual(t, { version: [3, 7], from: 'pyproject.toml' });
    const before = 'x = 1\n';
    const walrus = 'x = 1\nif (y := x):\n    pass\n';
    const r = checkPythonPatch(before, walrus, { linesBefore: [], linesAfter: [2, 3], target: t });
    assert.equal(r.ok, false, JSON.stringify(r));
    assert.match(r.reason, /3\.7/);
    assert.equal(checkPythonPatch(before, walrus, { linesBefore: [], linesAfter: [2, 3], target: { version: [3, 8], from: 'x' } }).ok, true);
    const changedElsewhere = checkPythonPatch('a = 1\nb = 2\n', 'a = 3\nb = 2\n', { linesBefore: [2], linesAfter: [2], target: null });
    assert.equal(changedElsewhere.ok, false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('UTF-16 offsets: a non-ASCII character before the call does not shift the edit', { skip }, () => {
  const src = ['import subprocess', '', 'def f(n):', '    x = "é𝄞"; subprocess.run("ls " + n, shell=True)', ''].join('\n');
  const plan = planDeterministicFix(cmdFinding(4), src);
  assert.equal(plan.patch['app.py'], src.replace('subprocess.run("ls " + n, shell=True)', 'subprocess.run(["ls", n])'));
  assert.ok(pythonFacts(src, 4).ok);
});

test('without python3 a Python repair is needs-review, never a text rewrite', async () => {
  const saved = process.env.PATH;
  const mod = await import('../src/ir/parser-py-cst.js');
  try {
    process.env.PATH = '/nonexistent';
    mod._resetCapabilityCacheForTests();
    const src = 'import requests\nrequests.get(u, verify=False)\n';
    const plan = planDeterministicFix({ file: 'c.py', line: 2, cwe: 'CWE-295', family: 'tls-no-verify' }, src);
    assert.equal(plan.disposition, 'needs-review', JSON.stringify(plan));
    assert.match(plan.missingFacts.join(' '), /python3 is not available/);
  } finally { process.env.PATH = saved; mod._resetCapabilityCacheForTests(); }
});
