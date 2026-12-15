// The built bundle must start on a machine that does not have the optional packages installed.
// An external package that is imported statically at the top of the bundle crashes every command
// with ERR_MODULE_NOT_FOUND (this broke the posture, labs and compliance "no prior scan" tests and the
// packed-package test in one run). Optional packages are loaded at first use through createRequire.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BUNDLE = path.join(HERE, '..', 'dist', 'agentic-security.mjs');
const OPTIONAL = ['z3-solver'];

test('bundle-optional-deps: no optional package is imported statically by the bundle', () => {
  const text = fs.readFileSync(BUNDLE, 'utf8');
  for (const pkg of OPTIONAL) {
    const q = pkg.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');
    const staticImport = new RegExp(`(?:^|[;}\\n])\\s*import\\s*(?:[^;'"()]*?\\bfrom\\s*)?["']${q}["']`);
    assert.ok(!staticImport.test(text), `${pkg} is imported statically at the top of the bundle; load it with createRequire at first use`);
  }
});

// The bundle lives in dist/, where no Python helper is copied: it must still find src/ir/parser-py.helper.py, or every published
// Python scan falls back to the regex parser and loses interprocedural taint (the call from the route into run_it below).
test('bundle-optional-deps: the bundle parses Python with the syntax-tree helper', async (t) => {
  const { spawnSync } = await import('node:child_process');
  const os = await import('node:os');
  const py = spawnSync('python3', ['--version'], { encoding: 'utf8' });
  if (py.status !== 0) { t.skip('python3 is not available on this machine; the helper path is not exercised'); return; }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bundle-py-'));
  try {
    fs.writeFileSync(path.join(dir, 'app.py'), [
      'from flask import Flask, request', 'import subprocess', 'app = Flask(__name__)', '',
      'def run_it(name):', '    subprocess.run("ls " + name, shell=True)', '',
      '@app.route("/x")', 'def x():', '    run_it(request.args.get("n"))', '    return "ok"', '',
    ].join('\n'));
    const r = spawnSync(process.execPath, [BUNDLE, 'scan', dir, '--format', 'json'], {
      encoding: 'utf8', timeout: 120000, maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, AGENTIC_SECURITY_PY_PARSER: 'cst', AGENTIC_SECURITY_PY_PARSER_DEBUG: '1', CI: '', GITHUB_ACTIONS: '', AGENTIC_SECURITY_DEEP_IN_CI: '1' },
    });
    assert.ok(!/falling back to regex/.test(r.stderr || ''), `the bundle fell back to the regex parser: ${(r.stderr || '').slice(0, 400)}`);
    const out = JSON.parse(r.stdout.slice(r.stdout.indexOf('{')));
    assert.ok(out.findings.some((f) => f.parser === 'IR-TAINT' && f.line === 6), `no interprocedural finding at app.py:6; got ${JSON.stringify(out.findings.map((f) => [f.parser, f.line]))}`);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('bundle-optional-deps: the bundle starts and answers a command that needs no scan', async () => {
  const { spawnSync } = await import('node:child_process');
  const r = spawnSync(process.execPath, [BUNDLE, 'version'], { encoding: 'utf8', timeout: 30000 });
  assert.equal(r.status, 0, r.stderr);
});
