// posture/deterministic-fix-encode.js: repairs for incomplete encoding and prefix checks. Every rule is pinned in both directions: the
// shape it owns is patched at the reported line only, the patched code behaves correctly when it is RUN (benign input unchanged, hostile
// input neutralised), the detector that raised the finding is silent on the patch, and a near shape is refused, not guessed at.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { spawnSync } from 'node:child_process';
import { planDeterministicFix, synthesizeDeterministicPatch } from '../src/posture/deterministic-fix.js';
import { scanJsIncompleteRegexEscape } from '../src/sast/js-incomplete-regex-escape.js';
import { scanLiteralEscaping } from '../src/sast/literal-escaping.js';

const run = (code, expr) => vm.runInNewContext(`${code}\n;(${expr})`, { JSON, RegExp, String, Object });

// ---- regex-escape-complete -------------------------------------------------------------------------------------------------------
test('regex escape: a dot-only escape becomes a full metacharacter escape, and the pattern then matches the literal host only', () => {
  const src = "function hostPattern(host) {\n  let pattern = '^https://';\n  pattern += host.replace(/\\./g, '\\\\.');\n  return new RegExp(pattern + '$');\n}\n";
  const f = { file: 'allow.js', line: 3, cwe: 'CWE-185', family: 'regex-injection', parser: 'JS-REGEX' };
  assert.equal(scanJsIncompleteRegexEscape('allow.js', src).length, 1, 'the fixture is the shape the detector reports');
  const plan = planDeterministicFix(f, src);
  assert.equal(plan.disposition, 'proposed');
  assert.equal(plan.ruleId, 'regex-escape-complete');
  const out = plan.patch['allow.js'];
  assert.deepEqual(scanJsIncompleteRegexEscape('allow.js', out), [], 'the detector is silent on the patch');
  // before: `a.example.com|evil.test` is an alternation, so the attacker's host matches; after: it is a literal
  assert.equal(run(src, "hostPattern('a.example.com|https://evil.test').test('https://evil.test')"), true);
  assert.equal(run(out, "hostPattern('a.example.com|https://evil.test').test('https://evil.test')"), false);
  assert.equal(run(out, "hostPattern('a.example.com').test('https://a.example.com')"), true, 'a plain host still matches itself');
  assert.equal(run(out, "hostPattern('a.example.com').test('https://aXexample.com')"), false);
  assert.equal(out.split('\n').filter((l, i) => l !== src.split('\n')[i]).length, 1, 'one line changed');
});

test('regex escape: written inside a template literal the patch is still valid code (no `${` is introduced)', () => {
  const src = 'const patterns = domains.map((d) => `https?:\\/\\/${d.replaceAll(\'.\', \'\\\\.\')}\\/.*`);\nconst re = new RegExp(patterns[0]);\n';
  const plan = planDeterministicFix({ file: 'img.ts', line: 1, cwe: 'CWE-185', family: 'regex-injection', parser: 'JS-REGEX' }, src);
  assert.equal(plan.disposition, 'proposed');
  const out = plan.patch['img.ts'];
  assert.doesNotMatch(out.split('\n')[0].replace('${d.', ''), /\$\{/);
  assert.equal(run(`const domains = ['a.b(c'];\n${out}`, "re.test('https://a.b(c/x')"), true, 'a host with a metacharacter compiles and matches itself');
});

test('regex escape: refused when the line holds no dot-only escape, two of them, or the file is not JavaScript', () => {
  const f = { cwe: 'CWE-185', family: 'regex-injection', parser: 'JS-REGEX' };
  assert.equal(planDeterministicFix({ ...f, file: 'a.js', line: 1 }, "const re = new RegExp(host.replace(/[.*+?^$(){}|[\\]\\\\]/g, '\\\\$&'));\n").disposition, 'not-applicable');
  assert.equal(planDeterministicFix({ ...f, file: 'a.js', line: 1 }, "const regex = a.replace(/\\./g, '\\\\.') + b.replace(/\\./g, '\\\\.');\n").disposition, 'needs-review');
  assert.equal(planDeterministicFix({ ...f, file: 'a.rb', line: 1 }, "pattern = host.gsub('.', '\\\\.')\n").disposition, 'not-applicable');
  assert.equal(planDeterministicFix({ ...f, file: 'a.js' }, "const regex = a.replace(/\\./g, '\\\\.');\n").disposition, 'needs-review', 'no line: nothing is patched');
  assert.equal(synthesizeDeterministicPatch({ ...f, file: 'a.js' }, "const regex = a.replace(/\\./g, '\\\\.');\n"), null);
});

// ---- literal-escape-backslash-first ----------------------------------------------------------------------------------------------
test('backslash first (JS): a trailing backslash can no longer consume the quote escape; a value without one is unchanged', () => {
  const src = "function lit(v) {\n  return \"'\" + v.replace(/'/g, \"\\\\'\") + \"'\";\n}\nconst code = 'print(' + lit(name) + ')';\n";
  const f = { file: 'gen.js', line: 2, cwe: 'CWE-94', family: 'code-injection', parser: 'LITERAL-ESCAPING' };
  assert.equal(scanLiteralEscaping('gen.js', src).filter((x) => x.line === 2).length, 1);
  const plan = planDeterministicFix(f, src);
  assert.equal(plan.disposition, 'proposed');
  assert.equal(plan.ruleId, 'literal-escape-backslash-first');
  const out = plan.patch['gen.js'];
  assert.deepEqual(scanLiteralEscaping('gen.js', out).filter((x) => x.line === 2), []);
  const body = (code) => code.split('\n').slice(0, 3).join('\n');
  assert.equal(run(body(src), "lit(\"x\\\\' + evil + '\")"), "'x\\\\' + evil + \\''", 'before: the value closes the literal');
  // after: every backslash is doubled, so the literal, read back by a backslash-escape parser, is the original value
  const emitted = run(body(out), "lit(\"x\\\\' + evil + '\")");
  assert.equal(vm.runInNewContext(emitted), "x\\' + evil + '");
  assert.equal(run(body(out), "lit(\"O'Brien\")"), run(body(src), "lit(\"O'Brien\")"), 'no backslash: same output as before');
});

test('backslash first (Python): the patched escape round-trips a hostile value', { skip: spawnSync('python3', ['-c', 'pass']).status !== 0 && 'python3 not available' }, () => {
  const src = "def lit(value):\n    return \"'\" + value.replace(\"'\", \"\\\\'\") + \"'\"\n";
  const plan = planDeterministicFix({ file: 'gen.py', line: 2, cwe: 'CWE-94', family: 'code-injection', parser: 'LITERAL-ESCAPING' }, src);
  assert.equal(plan.disposition, 'proposed');
  const out = plan.patch['gen.py'];
  assert.deepEqual(scanLiteralEscaping('gen.py', out), []);
  const py = (code) => spawnSync('python3', ['-c', `${code}\nimport ast\nv = "x\\\\' + __import__('os').getcwd() + '"\ntry:\n    print(ast.literal_eval(lit(v)) == v)\nexcept Exception:\n    print('BROKE')\n`], { encoding: 'utf8' }).stdout.trim();
  assert.equal(py(src), 'BROKE', 'before: the emitted literal is no longer one literal');
  assert.equal(py(out), 'True', 'after: the literal reads back as the value');
});

test('backslash first: refused for PHP and for a line that already escapes backslashes', () => {
  const f = { cwe: 'CWE-94', family: 'code-injection', parser: 'LITERAL-ESCAPING', line: 1 };
  assert.equal(planDeterministicFix({ ...f, file: 'a.php', subfamily: 'quote-without-backslash' }, "<?php $s = str_replace(\"'\", \"\\\\'\", $v);\n").disposition, 'needs-review');
  assert.equal(planDeterministicFix({ ...f, file: 'a.js' }, 'const s = JSON.stringify(v);\n').disposition, 'not-applicable');
});

// ---- generated-code-encoder ------------------------------------------------------------------------------------------------------
test('generated code: a quoted interpolation is written by the encoder; a benign value produces the same statement as before', () => {
  const src = 'function testFor(opts) {\n  return [`expect(await token.symbol()).to.equal("${opts.symbol}");`];\n}\n';
  const f = { file: 'gen.ts', line: 2, cwe: 'CWE-94', family: 'code-injection', parser: 'LITERAL-ESCAPING' };
  assert.equal(scanLiteralEscaping('gen.ts', src).length, 1);
  const plan = planDeterministicFix(f, src);
  assert.equal(plan.disposition, 'proposed');
  assert.equal(plan.ruleId, 'generated-code-encoder');
  const out = plan.patch['gen.ts'];
  assert.deepEqual(scanLiteralEscaping('gen.ts', out), []);
  assert.equal(run(out, "testFor({ symbol: 'ABC' })[0]"), run(src, "testFor({ symbol: 'ABC' })[0]"), 'benign: identical output');
  assert.equal(run(out, 'testFor({ symbol: 7 })[0]'), run(src, 'testFor({ symbol: 7 })[0]'), 'a non-string stays quoted');
  const hostile = 'A"); process.exit(1); ("';
  assert.match(run(src, `testFor({ symbol: ${JSON.stringify(hostile)} })[0]`), /"A"\); process\.exit\(1\)/, 'before: the value leaves the literal');
  const stmt = run(out, `testFor({ symbol: ${JSON.stringify(hostile)} })[0]`);
  const arg = /to\.equal\((.*)\);$/.exec(stmt)[1];
  assert.equal(JSON.parse(arg), hostile, 'after: the whole value is one string literal');
});

test('generated code: prose, markup, an already-encoded value and a written literal are left alone', () => {
  const f = { file: 'g.ts', line: 1, cwe: 'CWE-94', family: 'code-injection', parser: 'LITERAL-ESCAPING' };
  for (const src of [
    'const msg = `Could not find ("${name}") in the list`;\n',
    'const s = `call(${JSON.stringify(name)});`;\n',
    'const s = `call("${"fixed"}");`;\n',
    'const s = `<a title="${t}">x</a>`;\n',
  ]) assert.equal(planDeterministicFix(f, src).disposition, 'not-applicable', src);
});

// ---- path-prefix-separator -------------------------------------------------------------------------------------------------------
const PREFIX_FINDING = { cwe: 'CWE-22', family: 'weak-path-guard', parser: 'PATH-FILE-HANDLING' };

test('path prefix (JS): a sibling that only extends the root is refused; the root and its children are accepted as before', () => {
  const src = "const path = require('path');\nfunction inside(root, p) {\n  const base = path.resolve(root);\n  const full = path.resolve(base, p);\n  return full.startsWith(base);\n}\n";
  const plan = planDeterministicFix({ ...PREFIX_FINDING, file: 'fs.js', line: 5 }, src);
  assert.equal(plan.disposition, 'proposed');
  assert.equal(plan.ruleId, 'path-prefix-separator');
  const out = plan.patch['fs.js'];
  const ctx = (code) => vm.runInNewContext(`${code.replace("require('path')", 'PATH')}\n;([inside('/srv/data', '../data-private/k'), inside('/srv/data', 'a/b'), inside('/srv/data', '.'), inside('/', 'etc')])`, { PATH: require_path() });
  assert.deepEqual(Array.from(ctx(src)), [true, true, true, true], 'before: the sibling passes');
  assert.deepEqual(Array.from(ctx(out)), [false, true, true, true], 'after: only the sibling changes, and a root of `/` still works');
});

test('path prefix (JS): `sep` is added to a named import when that is how the file reaches the path module', () => {
  const src = "import { resolve, join } from 'node:path';\nexport function ok(root: string, p: string) {\n  const base = resolve(root);\n  const full = resolve(base, p);\n  if (!full.startsWith(base)) return null;\n  return full;\n}\n";
  const plan = planDeterministicFix({ ...PREFIX_FINDING, file: 'fs.ts', line: 5 }, src);
  assert.equal(plan.disposition, 'proposed');
  const out = plan.patch['fs.ts'].split('\n');
  assert.equal(out[0], "import { resolve, join, sep } from 'node:path';");
  assert.equal(out[4], '  if (!(full === base || full.startsWith(base.endsWith(sep) ? base : base + sep))) return null;');
});

test('path prefix: refused when the separator cannot be named, the receiver is a call, or `sep` is already another binding', () => {
  const f = { ...PREFIX_FINDING, file: 'a.js', line: 1 };
  assert.equal(planDeterministicFix(f, 'if (full.startsWith(base)) ok();\n').disposition, 'needs-review');
  assert.equal(planDeterministicFix({ ...f, line: 2 }, "const path = require('path');\nif (get().startsWith(base)) ok();\n").disposition, 'not-applicable');
  assert.equal(planDeterministicFix({ ...f, line: 3 }, "import { resolve } from 'path';\nconst sep = ';';\nif (full.startsWith(base)) ok();\n").disposition, 'needs-review');
  assert.equal(planDeterministicFix({ ...f, file: 'a.go' }, 'if strings.HasPrefix(full, base) {}\n').disposition, 'needs-review');
});

test('path prefix (Python): the same repair with os.sep, only where os is imported', { skip: spawnSync('python3', ['-c', 'pass']).status !== 0 && 'python3 not available' }, () => {
  const src = 'import os\n\ndef inside(root, p):\n    base = os.path.realpath(root)\n    full = os.path.realpath(os.path.join(base, p))\n    return full.startswith(base)\n';
  const plan = planDeterministicFix({ ...PREFIX_FINDING, file: 'fs.py', line: 6 }, src);
  assert.equal(plan.disposition, 'proposed');
  const py = (code) => spawnSync('python3', ['-c', `${code}\nprint(inside('/tmp/pfx-root', '../pfx-root-private/k'), inside('/tmp/pfx-root', 'a'), inside('/tmp/pfx-root', '.'))`], { encoding: 'utf8' }).stdout.trim();
  assert.equal(py(src), 'True True True');
  assert.equal(py(plan.patch['fs.py']), 'False True True');
  assert.equal(planDeterministicFix({ ...PREFIX_FINDING, file: 'fs.py', line: 4 }, 'from os import path\n\ndef inside(base, full):\n    return full.startswith(base)\n').disposition, 'needs-review');
});

// ---- yaml-safe-load --------------------------------------------------------------------------------------------------------------
test('yaml: a one-argument load becomes the data-only loader, in Ruby and Python; a chosen loader is left to a person', () => {
  const f = { cwe: 'CWE-502', family: 'insecure-deserialization', parser: 'RUBY' };
  const rb = planDeterministicFix({ ...f, file: 'cfg.rb', line: 2 }, "require 'yaml'\nsettings = YAML.load(File.read(path))\nother = YAML.load(x)\n");
  assert.equal(rb.disposition, 'proposed');
  assert.equal(rb.patch['cfg.rb'], "require 'yaml'\nsettings = YAML.safe_load(File.read(path))\nother = YAML.load(x)\n", 'only the reported line changes');
  const py = planDeterministicFix({ ...f, file: 'cfg.py', line: 2 }, 'import yaml\ndata = yaml.load(stream)\n');
  assert.equal(py.patch['cfg.py'], 'import yaml\ndata = yaml.safe_load(stream)\n');
  assert.equal(planDeterministicFix({ ...f, file: 'cfg.py', line: 2 }, 'import yaml\ndata = yaml.load(stream, Loader=yaml.FullLoader)\n').disposition, 'needs-review');
  assert.equal(planDeterministicFix({ ...f, file: 'cfg.rb', line: 1 }, 'settings = YAML.load(text, permitted_classes: [Date])\n').disposition, 'needs-review');
  assert.equal(planDeterministicFix({ ...f, file: 'cfg.rb', line: 1 }, 'obj = Marshal.load(blob)\n').disposition, 'not-applicable', 'another deserializer is not this rule');
  assert.equal(planDeterministicFix({ ...f, file: 'cfg.rb', line: 1 }, 'settings = YAML.load_file(path)\n').disposition, 'not-applicable');
});

// ---- prototype-key-guard, wider loop form ----------------------------------------------------------------------------------------
test('prototype key guard: a loop whose variable is declared elsewhere gets the guard, and the merge no longer reaches the prototype', () => {
  const src = 'function extend(target, options) {\n  var name;\n  for (name in options) {\n    if (options[name] && typeof options[name] === "object") target[name] = extend(target[name] || {}, options[name]);\n    else target[name] = options[name];\n  }\n  return target;\n}\n';
  const plan = planDeterministicFix({ file: 'x.js', line: 3, cwe: 'CWE-1321', family: 'prototype-pollution' }, src);
  assert.equal(plan.disposition, 'proposed');
  const probe = "extend({}, JSON.parse('{\"__proto__\":{\"polluted\":1},\"a\":{\"b\":2}}')); [({}).polluted, extend({}, { a: { b: 2 } }).a.b]";
  const ctxRun = (code) => vm.runInNewContext(`${code}\n;${probe}`, { JSON, Object });
  assert.equal(ctxRun(src)[0], 1, 'before: the prototype is reached');
  assert.deepEqual(Array.from(ctxRun(plan.patch['x.js'])), [undefined, 2], 'after: it is not, and an ordinary merge works');
  assert.equal(planDeterministicFix({ file: 'x.js', line: 1, cwe: 'CWE-1321', family: 'prototype-pollution' }, 'keys.forEach((key) => {\n  o[key] = v[key];\n});\n').disposition, 'needs-review');
});

function require_path() { return process.getBuiltinModule('node:path').posix; }
