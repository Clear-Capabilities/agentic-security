// A project's own helper whose every return is untainted (a constant, or a value not built from its parameters) gives an untainted
// result, even when it is called with a request value. Before, a call with a tainted argument read as tainted whatever the callee's
// summary said, so `fmt(req.query.a)` with `fmt` returning 'constant' reached a command sink. Both directions: every helper that hands
// back its argument, part of it, a string or record or closure built from it, or that cannot be read, still carries the taint.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

async function cmdLines(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'const-return-'));
  for (const [rel, body] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), body); }
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, inCi: process.env.AGENTIC_SECURITY_DEEP_IN_CI, hist: process.env.AGENTIC_SECURITY_NO_GIT_HISTORY };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1'; process.env.AGENTIC_SECURITY_NO_GIT_HISTORY = '1';
  try {
    const { runScan } = await import('../src/runScan.js');
    const { scan } = await runScan(dir);
    return scan.findings.filter((f) => f.parser === 'IR-TAINT' && f.cwe === 'CWE-78').map((f) => `${path.basename(f.file)}:${f.line}`).sort();
  } finally {
    for (const [k, v] of [['AGENTIC_SECURITY_DEEP', prev.deep], ['AGENTIC_SECURITY_DEEP_IN_CI', prev.inCi], ['AGENTIC_SECURITY_NO_GIT_HISTORY', prev.hist]]) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// helper lines, then a handler whose last line is the sink; returns [source, sink line]
function ts(helper, sink) {
  const head = ["import express from 'express';", "import { exec } from 'child_process';"];
  const lines = [...head, ...helper, 'const app = express();', "app.get('/l', (req, res) => {", '  const a = String(req.query.a);', ...sink.map((l) => '  ' + l), '  res.end();', '});', ''];
  return [lines.join('\n'), head.length + helper.length + 3 + sink.length];
}
function py(helper, sink) {
  const head = ['import os', 'from flask import Flask, request', 'app = Flask(__name__)'];
  const lines = [...head, ...helper, '@app.route("/l")', 'def l():', '    a = request.args.get("a")', ...sink.map((l) => '    ' + l), '    return "ok"', ''];
  return [lines.join('\n'), head.length + helper.length + 3 + sink.length];
}

const TS_CLEAN = {
  'constant, assigned': [['function fmt(x: string): string {', "  return 'constant';", '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'constant, in place': [['function fmt(x: string): string {', "  return 'constant';", '}'], ["exec('run ' + fmt(a));"]],
  'constant through String(..)': [['function fmt(x: string): string {', "  return 'constant';", '}'], ['const v = fmt(String(req.query.b));', "exec('run ' + v);"]],
  'arrow, expression body': [["const fmt = (x: string) => 'constant';"], ['const v = fmt(a);', "exec('run ' + v);"]],
  'two constant returns': [['function fmt(x: string, y: boolean): string {', "  if (y) return 'a';", "  return 'b';", '}'], ['const v = fmt(a, true);', "exec('run ' + v);"]],
  'module and local constants': [['const PREFIX = "p";', 'function fmt(x: string): string {', "  const n = '3';", '  return PREFIX + n;', '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'constant with the argument only checked': [['function fmt(x: string): string {', "  if (x.length > 3) return 'long';", "  return 'short';", '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'async, awaited': [['async function fmt(x: string): Promise<string> {', "  return 'constant';", '}'], ['const v = await fmt(a);', "exec('run ' + v);"]],
};
const TS_TAINTED = {
  'returns its argument': [['function fmt(x: string): string {', '  return x;', '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'returns part of it': [['function fmt(x: string): string {', '  return x.slice(1);', '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'template including it': [['function fmt(x: string): string {', '  return `-n ${x}`;', '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'derived through a local': [['function fmt(x: string): string {', '  const y = x.trim();', "  return y + '!';", '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'param on one branch, constant on the other': [['function fmt(x: string, y: boolean): string {', '  if (y) return x;', "  return 'constant';", '}'], ['const v = fmt(a, true);', "exec('run ' + v);"]],
  'record containing it': [['function fmt(x: string) {', '  return { cmd: x };', '}'], ['const v = fmt(a);', "exec('run ' + v.cmd);"]],
  'closure capturing it': [['function fmt(x: string) {', '  return () => x;', '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'rest parameter': [['function fmt(...xs: string[]): string {', "  return xs.join(' ');", '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'destructured parameter': [['function fmt({ x }: { x: string }): string {', '  return x;', '}'], ['const v = fmt({ x: a });', "exec('run ' + v);"]],
  'arguments object': [['function fmt(): string {', '  return arguments[0];', '}'], ['const v = (fmt as any)(a);', "exec('run ' + v);"]],
  'unresolvable callee': [["const lib = require('some-unmodelled-lib');"], ['const v = lib.fmt(a);', "exec('run ' + v);"]],
  'constant helper, argument sink in place': [['function fmt(x: string): string {', "  return 'constant';", '}'], ["exec('run ' + fmt(a) + a);"]],
  // the generator object is what the sink receives here; `for (const v of fmt(a))` is not followed by the engine at all (a separate,
  // older gap, as is `const v = await fmt(a)` for an async pass-through: neither was reported before this change either)
  'generator that yields it and returns a constant': [['function* fmt(x: string) {', '  yield x;', "  return 'constant';", '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
  'constant bound, then rebound to the argument': [['function fmt(x: string, y: boolean): string {', "  let r = 'c';", '  if (y) { r = x; }', '  return r;', '}'], ['const v = fmt(a, true);', "exec('run ' + v);"]],
  'returns a call on its argument': [['function fmt(x: string): string {', '  return String(x);', '}'], ['const v = fmt(a);', "exec('run ' + v);"]],
};

for (const [name, [helper, sink]] of Object.entries(TS_CLEAN)) {
  test(`TypeScript, not reported: ${name}`, async () => {
    const [src] = ts(helper, sink);
    assert.deepEqual(await cmdLines({ 'package.json': '{"name":"c","dependencies":{"express":"4.21.2"}}', 'src/a.ts': src }), []);
  });
}
for (const [name, [helper, sink]] of Object.entries(TS_TAINTED)) {
  test(`TypeScript, still reported: ${name}`, async () => {
    const [src, line] = ts(helper, sink);
    assert.deepEqual(await cmdLines({ 'package.json': '{"name":"c","dependencies":{"express":"4.21.2"}}', 'src/a.ts': src }), [`a.ts:${line}`]);
  });
}

const ROUTE = (helperModule) => ["import express from 'express';", `import { format } from './${helperModule}';`, "import { exec } from 'child_process';", 'const app = express();', "app.get('/r', (req, res) => {", '  const raw = String(req.query.a);', '  const v = format(raw);', "  exec('run ' + v);", '  res.end();', '});', ''].join('\n');

test('TypeScript, not reported: constant helper in another file', async () => {
  assert.deepEqual(await cmdLines({
    'package.json': '{"name":"c","dependencies":{"express":"4.21.2"}}',
    'src/util.ts': "export function format(x: string): string {\n  return 'constant';\n}\n",
    'src/route.ts': ROUTE('util'),
  }), []);
});
test('TypeScript, still reported: pass-through helper in another file', async () => {
  assert.deepEqual(await cmdLines({
    'package.json': '{"name":"c","dependencies":{"express":"4.21.2"}}',
    'src/util.ts': 'export function format(x: string): string {\n  return x;\n}\n',
    'src/route.ts': ROUTE('util'),
  }), ['route.ts:8']);
});

test('TypeScript, not reported: a class method that returns a constant', async () => {
  const [src] = ts(['class F {', '  fmt(x: string): string {', "    return 'constant';", '  }', '}'], ['const f = new F();', 'const v = f.fmt(a);', "exec('run ' + v);"]);
  assert.deepEqual(await cmdLines({ 'package.json': '{"name":"c","dependencies":{"express":"4.21.2"}}', 'src/a.ts': src }), []);
});
test('TypeScript, still reported: a class method that returns its argument', async () => {
  const [src, line] = ts(['class F {', '  fmt(x: string): string {', '    return x;', '  }', '}'], ['const f = new F();', 'const v = f.fmt(a);', "exec('run ' + v);"]);
  assert.deepEqual(await cmdLines({ 'package.json': '{"name":"c","dependencies":{"express":"4.21.2"}}', 'src/a.ts': src }), [`a.ts:${line}`]);
});

const PY_CLEAN = {
  'constant': [['def fmt(x):', '    return "constant"'], ['v = fmt(a)', 'os.system("run " + v)']],
  'constant, in place': [['def fmt(x):', '    return "constant"'], ['os.system("run " + fmt(a))']],
  'method returning a constant': [['class F:', '    def fmt(self, x):', '        return "constant"'], ['v = F().fmt(a)', 'os.system("run " + v)']],
  'async def returning a constant': [['async def fmt(x):', '    return "constant"'], ['v = await fmt(a)', 'os.system("run " + v)']],
};
const PY_TAINTED = {
  'returns its argument': [['def fmt(x):', '    return x'], ['v = fmt(a)', 'os.system("run " + v)']],
  'f-string including it': [['def fmt(x):', '    return f"-n {x}"'], ['v = fmt(a)', 'os.system("run " + v)']],
  'param on one branch': [['def fmt(x, y):', '    if y:', '        return x', '    return "c"'], ['v = fmt(a, True)', 'os.system("run " + v)']],
  'list comprehension over it': [['def fmt(x):', '    return [y.upper() for y in x]'], ['v = fmt(a)', 'os.system("run " + v[0])']],
  'dict comprehension keyed by it': [['def fmt(x):', '    return {k: 1 for k in x}'], ['v = fmt(a)', 'os.system("run " + str(v))']],
  'lambda over it': [['def fmt(x):', '    return lambda: x'], ['v = fmt(a)', 'os.system("run " + str(v))']],
  'generator that yields it': [['def fmt(x):', '    yield x', '    return "c"'], ['for v in fmt(a):', '    os.system("run " + v)']],
  'method returning its argument': [['class F:', '    def fmt(self, x):', '        return x'], ['v = F().fmt(a)', 'os.system("run " + v)']],
};
for (const [name, [helper, sink]] of Object.entries(PY_CLEAN)) {
  test(`Python, not reported: ${name}`, async () => {
    const [src] = py(helper, sink);
    assert.deepEqual(await cmdLines({ 'app.py': src }), []);
  });
}
for (const [name, [helper, sink]] of Object.entries(PY_TAINTED)) {
  test(`Python, still reported: ${name}`, async () => {
    const [src, line] = py(helper, sink);
    assert.deepEqual(await cmdLines({ 'app.py': src }), [`app.py:${line}`]);
  });
}

// ── The pattern layer at the same site ─────────────────────────────────────────────────────────────────────────────────────────────
// The in-file pattern flow pairs a request read with a shell call by name (parser REGEX, id `<file>:<src>:<sink>:Command_Injection`). Where
// the taint walk matched the same sink and found its argument closed (a constant, or the result of a helper whose every return is one),
// that finding is dropped. A sink whose argument is a parameter or an unattributed read, a line with two shell calls, and a scan in which
// the walk never ran keep it.
async function allCmd(files, { deep = true } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'const-return-all-'));
  for (const [rel, body] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), body); }
  const keys = ['AGENTIC_SECURITY_DEEP', 'AGENTIC_SECURITY_DEEP_IN_CI', 'AGENTIC_SECURITY_NO_GIT_HISTORY'];
  const prev = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  process.env.AGENTIC_SECURITY_DEEP = deep ? '1' : '0'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1'; process.env.AGENTIC_SECURITY_NO_GIT_HISTORY = '1';
  try {
    const { runScan } = await import('../src/runScan.js');
    const { scan } = await runScan(dir);
    return scan.findings.filter((f) => f.cwe === 'CWE-78').map((f) => `${f.parser}@${path.basename(f.file)}:${f.line}`).sort();
  } finally {
    for (const k of keys) { if (prev[k] === undefined) delete process.env[k]; else process.env[k] = prev[k]; }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const PKG = '{"name":"c","dependencies":{"express":"4.21.2"}}';
const CONST_FMT = ['function fmt(x: string): string {', "  return 'constant';", '}'];
const handler = (helper, body) => [...["import express from 'express';", "import { exec, execSync } from 'child_process';"], ...helper, 'const app = express();', "app.get('/l', (req, res) => {", ...body.map((l) => '  ' + l), '  res.end();', '});', ''].join('\n');

test('no finding of any layer: the local repro, assigned and in place', async () => {
  assert.deepEqual(await allCmd({ 'package.json': PKG, 'src/a.ts': handler(CONST_FMT, ['const v = fmt(String(req.query.a));', "exec('run ' + v);"]) }), []);
  assert.deepEqual(await allCmd({ 'package.json': PKG, 'src/a.ts': handler(CONST_FMT, ['const a = String(req.query.a);', "exec('run ' + fmt(a));"]) }), []);
});
test('no finding of any layer: the cross-file repro', async () => {
  assert.deepEqual(await allCmd({ 'package.json': PKG, 'src/util.ts': "export function format(x: string): string {\n  return 'constant';\n}\n", 'src/route.ts': ROUTE('util') }), []);
});
test('a helper that returns its argument is still reported at the sink, locally and across files', async () => {
  const local = await allCmd({ 'package.json': PKG, 'src/a.ts': handler(['function fmt(x: string): string {', '  return x;', '}'], ['const v = fmt(String(req.query.a));', "exec('run ' + v);"]) });
  assert.ok(local.includes('IR-TAINT@a.ts:9'), JSON.stringify(local));
  const cross = await allCmd({ 'package.json': PKG, 'src/util.ts': 'export function format(x: string): string {\n  return x;\n}\n', 'src/route.ts': ROUTE('util') });
  assert.ok(cross.includes('IR-TAINT@route.ts:8'), JSON.stringify(cross));
});
test('the pattern finding stands where the argument is not closed: an unattributed read beside the constant', async () => {
  const r = await allCmd({ 'package.json': PKG, 'src/a.ts': handler(CONST_FMT, ['const v = fmt(String(req.query.a));', "exec('run ' + v + res.locals.x);"]) });
  assert.deepEqual(r, ['REGEX@a.ts:9']);
});
test('the pattern finding stands where the argument is not closed: a parameter beside the constant', async () => {
  const src = ["import { exec } from 'child_process';", ...CONST_FMT, 'export function run(req: any, extra: string) {', '  const v = fmt(String(req.query.a));', "  exec('run ' + v + extra);", '}', ''].join('\n');
  assert.deepEqual(await allCmd({ 'package.json': PKG, 'src/a.ts': src }), ['REGEX@a.ts:7']);
});
test('the pattern finding stands on a line with two shell calls', async () => {
  const r = await allCmd({ 'package.json': PKG, 'src/a.ts': handler(CONST_FMT, ['const v = fmt(String(req.query.a));', "exec('run ' + v); execSync('ls');"]) });
  assert.deepEqual(r, ['REGEX@a.ts:9']);
});
test('the pattern finding stands where the taint walk never ran', async () => {
  const r = await allCmd({ 'package.json': PKG, 'src/a.ts': handler(CONST_FMT, ['const v = fmt(String(req.query.a));', "exec('run ' + v);"]) }, { deep: false });
  assert.deepEqual(r, ['REGEX@a.ts:9']);
});
// Python: the taint and in-file pattern layers are silent. The Python rule that reports `os.system` with any variable argument (PY-SAST,
// no source involved) is a different rule and is not dropped here.
test('Python: no taint or pattern-flow finding for a constant helper', async () => {
  const [src] = py(['def fmt(x):', '    return "constant"'], ['v = fmt(a)', 'os.system("run " + v)']);
  assert.deepEqual((await allCmd({ 'app.py': src })).filter((s) => /^(?:IR-TAINT|REGEX)@/.test(s)), []);
});
