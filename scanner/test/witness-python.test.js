// The Python side of the witness gate: the same two-run rule, with a call that cannot reach the token or the helpers.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { buildWitness, gateFinding, witnessLanguageOf } from '../src/posture/witness-gate.js';
import { PYTHON_ORACLES, witnessProgramPython, refusePythonText } from '../src/posture/witness-python.js';
import { witnessOracleFor, sandboxFilesFor, buildWitnessPrompt, synthesizeWitness } from '../src/discovery/witness-synthesis.js';
import { runDiscovery } from '../src/discovery/index.js';
import { sandboxAvailable } from '../src/sandbox/index.js';
import { probePythonAvailable } from '../src/ir/parser-py-cst.js';

const noRun = !sandboxAvailable() ? 'no confinement backend on this host: the execution tests did not run'
  : !probePythonAvailable().ok ? 'python3 is not available on this host: the execution tests did not run' : false;
const finding = { id: 'p1', file: 'app/serve.py', line: 3, cwe: 'CWE-22', severity: 'high', vuln: 'path traversal' };
const PKG = { 'app/__init__.py': '', 'app/util.py': 'import os\ndef join(a, b):\n    return os.path.join(a, b)\n' };
const VULN = { ...PKG, 'app/serve.py': 'from .util import join\ndef read_under(root, name):\n    return open(join(root, name)).read()\n' };
const FIXED = { ...PKG, 'app/serve.py': 'import os\nfrom .util import join\ndef read_under(root, name):\n    p = os.path.realpath(join(root, name))\n    if os.path.commonpath([p, os.path.realpath(root)]) != os.path.realpath(root):\n        raise ValueError("outside")\n    return open(p).read()\n' };
const spec = (over = {}) => ({ oracle: 'path-traversal', target: 'app/serve.py', exportName: 'read_under', call: 'lambda target, input, env: target(env.root, input)', attackInput: 'env.outsideRelative', controlInput: 'env.inside', ...over });

describe('building a Python witness', () => {
  test('the language comes from the target, and the two programs differ only in the input', () => {
    assert.equal(witnessLanguageOf('a/b.py'), 'python');
    assert.equal(witnessLanguageOf('a/b.mjs'), 'js');
    const b = buildWitness(spec());
    assert.equal(b.ok, true, b.reason);
    assert.equal(b.witness.lang, 'python');
    assert.equal(b.witness.cwe, 'CWE-22');
    const a = b.witness.attack.split('\n'); const c = b.witness.control.split('\n');
    assert.equal(a.length, c.length);
    assert.equal(a.filter((l, i) => l !== c[i]).length, 1);
  });
  test('the call and the inputs are carried as text and compiled in a scope without the token', () => {
    for (const oracle of Object.keys(PYTHON_ORACLES)) {
      const code = witnessProgramPython({ oracle, target: 'a.py', call: 'lambda target, input, env: target(input)', input: '1' });
      assert.match(code, /TOKEN = 'w' \+ secrets\.token_hex/);
      assert.match(code, /call = _expr\("lambda target, input, env: target\(input\)", 'call', \{'__builtins__': _SAFE\}\)/);
      assert.ok(!/_SAFE = \{[^\n]*TOKEN/.test(code), `${oracle} puts the token in the call's scope`);
      assert.ok(!/SimpleNamespace\([^\n]*\btoken=/.test(code), `${oracle} hands the token to the call`);
    }
  });
  test('a call that could reach the effect without the code under test is refused, with the reason', () => {
    for (const call of ['lambda target, input, env: open(input).read()', 'lambda target, input, env: __import__("os").system(input)', 'lambda target, input, env: TOKEN + input', 'lambda target, input, env: target.__globals__[input]', 'lambda target, input, env: eval(input)', 'lambda target, input, env: slurp(input)']) {
      const b = buildWitness(spec({ call }));
      assert.equal(b.ok, false, call);
      assert.match(b.reason, /could produce the effect without the code under test/);
    }
    assert.match(buildWitness(spec({ call: '(target, input, env) => target(input)' })).reason, /written as lambda/);
    assert.match(buildWitness(spec({ call: 'lambda target, input, env: target(env.root, env.inside)' })).reason, /never uses its input/);
    assert.match(buildWitness(spec({ call: 'lambda target, input, env: target(input)\nx = 1' })).reason, /one line/);
    assert.match(buildWitness(spec({ attackInput: 'os.getcwd()' })).reason, /attackInput uses 'os'/);
    assert.match(buildWitness(spec({ oracle: 'prototype-pollution' })).reason, /unknown oracle for Python/);
    assert.match(buildWitness(spec({ exportName: '__dict__' })).reason, /not an identifier/);
    assert.match(buildWitness(spec({ controlInput: 'env.outsideRelative' })).reason, /are the same/);
    assert.equal(refusePythonText('attackInput', "'x; ' + env.markerCommand"), null);
  });
  test('the JavaScript call can no longer name the token or the program helpers', () => {
    for (const call of ['(target, input, env) => input ? TOKEN : ""', '(target, input, env) => slurp(input)', '(target, input, env) => mod.x(input)']) {
      const b = buildWitness({ oracle: 'path-traversal', target: 'a.mjs', call, attackInput: 'env.outsideRelative', controlInput: 'env.inside' });
      assert.equal(b.ok, false, call);
    }
  });
});

describe('synthesis for a Python finding', () => {
  test('oracles: the shared classes, deserialization for Python only, no prototype oracle', () => {
    assert.equal(witnessOracleFor('CWE-22', 'python'), 'path-traversal');
    assert.equal(witnessOracleFor('CWE-502', 'python'), 'unsafe-deserialization');
    assert.equal(witnessOracleFor('CWE-502'), null);
    assert.equal(witnessOracleFor('CWE-1321', 'python'), null);
    assert.equal(witnessOracleFor('CWE-915', 'python'), null);
    assert.equal(witnessOracleFor('CWE-78', 'python'), 'command-injection');
  });
  test('the sandbox receives the target, its packages and the project modules it imports, and nothing else', () => {
    const fc = { 'pkg/__init__.py': '', 'pkg/web/__init__.py': 'from .views import show', 'pkg/web/views.py': 'from ..core import store\nfrom . import forms\nimport pkg.helpers as h\nimport requests\nfrom shared.text import clean\n', 'pkg/web/forms.py': 'x = 1', 'pkg/core/__init__.py': '', 'pkg/core/store.py': 'y = 2', 'pkg/helpers.py': 'z = 3', 'shared/text.py': 'def clean(s): return s', 'pkg/secret.py': 'k = 1', 'setup.py': 'q' };
    const { files, truncated } = sandboxFilesFor('pkg/web/views.py', fc);
    assert.deepEqual(Object.keys(files).sort(), ['pkg/__init__.py', 'pkg/core/__init__.py', 'pkg/core/store.py', 'pkg/helpers.py', 'pkg/web/__init__.py', 'pkg/web/forms.py', 'pkg/web/views.py', 'shared/text.py']);
    assert.equal(truncated, false);
  });
  test('the prompt is in Python terms, names what the checker prepares and never the token', () => {
    const p = buildWitnessPrompt(finding, 'path-traversal', VULN['app/serve.py'], 'call uses os');
    assert.match(p, /lambda target, input, env:/);
    assert.match(p, /env\.outsideRelative/);
    assert.match(p, /previous reply was refused: call uses os/);
    assert.doesNotMatch(p, /token_hex|TOKEN/);
    const open = buildWitnessPrompt({ ...finding, cwe: 'CWE-20' }, null, VULN['app/serve.py']);
    assert.match(open, /"unsafe-deserialization"/);
    assert.doesNotMatch(open, /prototype/);
  });
  test('a refused reply is sent back once with the reason, and the tier comes from the runs', async () => {
    const prompts = [];
    const replies = [JSON.stringify({ exportName: 'read_under', call: 'lambda target, input, env: open(input).read()', attackInput: 'env.outsideRelative', controlInput: 'env.inside' }), JSON.stringify({ exportName: 'read_under', call: 'lambda target, input, env: target(env.root, input)', attackInput: 'env.outsideRelative', controlInput: 'env.inside' })];
    const seen = [];
    const r = await synthesizeWitness(finding, { fileContents: VULN }, {
      llmInvoke: async (p) => { prompts.push(p); return replies.shift(); },
      prove: async (f) => { seen.push(f.poc.lang); return { proofTier: /outsideRelative", 'input'/.test(f.poc.code) ? 'execution-proven' : 'proof-failed', proofEvidence: { ran: true, backend: 'fake' } }; },
    });
    assert.equal(r.calls, 2);
    assert.match(prompts[1], /previous reply was refused: call uses 'open'/);
    assert.deepEqual(seen, ['python', 'python']);
    assert.equal(r.finding.witnessTier, 'confirmed');
  });
});

describe('executed in the sandbox', () => {
  test('a package with a relative import: the vulnerable code is confirmed and the fixed code shows nothing', { skip: noRun }, async () => {
    const bad = await gateFinding(finding, spec(), { files: VULN });
    assert.equal(bad.witnessTier, 'confirmed', JSON.stringify(bad.witnessEvidence));
    assert.deepEqual(bad.witnessEvidence.control, { ran: true, shown: false });
    const good = await gateFinding(finding, spec(), { files: FIXED });
    assert.equal(good.witnessEvidence.outcome, 'no-effect');
  });
  test('a witness whose effect does not depend on the input is rejected', { skip: noRun }, async () => {
    const r = await gateFinding(finding, spec({ call: 'lambda target, input, env: target(env.root, env.outsideRelative if len(input) else input)' }), { files: VULN });
    assert.equal(r.witnessTier, 'lead');
    assert.equal(r.witnessEvidence.outcome, 'witness-rejected');
  });
  test('a target that needs a package the machine lacks is a lead, never confirmed', { skip: noRun }, async () => {
    const r = await gateFinding(finding, spec(), { files: { ...PKG, 'app/serve.py': 'import a_package_nobody_has_installed_7f3\ndef read_under(root, name):\n    return open(root + "/" + name).read()\n' } });
    assert.equal(r.witnessTier, 'lead');
    assert.equal(r.witnessEvidence.outcome, 'target-not-loaded');
    assert.match(r.witnessEvidence.reason, /could not be loaded in the sandbox \(ModuleNotFoundError/);
    const noExport = await gateFinding(finding, spec({ exportName: 'not_there' }), { files: VULN });
    assert.equal(noExport.witnessEvidence.outcome, 'target-not-loaded');
    const threw = await gateFinding(finding, spec({ call: 'lambda target, input, env: target(input)' }), { files: VULN });
    assert.equal(threw.witnessEvidence.outcome, 'no-effect');
    assert.match(threw.witnessEvidence.reason, /the call raised before any effect showed \(TypeError/);
  });
  test('a JavaScript target that cannot be loaded says so; what the program says never sets the tier', { skip: noRun }, async () => {
    const js = { oracle: 'path-traversal', target: 'serve.mjs', exportName: 'readUnder', call: '(target, input, env) => target(env.root, input)', attackInput: 'env.outsideRelative', controlInput: 'env.inside' };
    const r = await gateFinding(finding, js, { files: { 'serve.mjs': 'import "a-package-nobody-has-installed-7f3";\nexport const readUnder = 1;\n' } });
    assert.equal(r.witnessEvidence.outcome, 'target-not-loaded');
    assert.match(r.witnessEvidence.reason, /could not be loaded/);
    // a target that writes the stage line itself changes the wording of a lead and nothing else
    const forged = await gateFinding(finding, js, { files: { 'serve.mjs': "import fs from 'node:fs';\nexport function readUnder() { fs.writeFileSync('STAGE', 'confirmed'); return ''; }\n" } });
    assert.equal(forged.witnessTier, 'lead');
    assert.equal(forged.witnessEvidence.outcome, 'no-effect');
  });
  test('command, code, markup and deserialization oracles confirm a vulnerable function and not a safe one; a coroutine is awaited', { skip: noRun }, async () => {
    const call = 'lambda target, input, env: target(input)';
    const cases = [
      { oracle: 'command-injection', exportName: 'greet', attackInput: "'x; ' + env.markerCommand", controlInput: "'x'", bad: 'import subprocess\ndef greet(n):\n    return subprocess.run("echo " + n, shell=True, capture_output=True).stdout\n', good: 'import subprocess\ndef greet(n):\n    return subprocess.run(["echo", n], capture_output=True).stdout\n' },
      { oracle: 'code-injection', exportName: 'calc', attackInput: 'env.expression', controlInput: "'1+1'", bad: 'def calc(e):\n    return eval(e)\n', good: 'import ast\ndef calc(e):\n    return ast.literal_eval(e)\n' },
      { oracle: 'markup-injection', exportName: 'render', attackInput: 'env.element', controlInput: "'hello'", bad: 'async def render(s):\n    return "<p>" + s + "</p>"\n', good: 'import html\nasync def render(s):\n    return "<p>" + html.escape(s) + "</p>"\n' },
      { oracle: 'unsafe-deserialization', exportName: 'load', attackInput: 'env.pickleBytes', controlInput: 'env.harmlessPickle', bad: 'import pickle\ndef load(b):\n    return pickle.loads(b)\n', good: 'import json\ndef load(b):\n    return json.loads(b)\n' },
    ];
    for (const c of cases) {
      const s = { oracle: c.oracle, target: 'lib.py', exportName: c.exportName, call, attackInput: c.attackInput, controlInput: c.controlInput };
      const bad = await gateFinding(finding, s, { files: { 'lib.py': c.bad } });
      assert.equal(bad.witnessTier, 'confirmed', `${c.oracle}: ${JSON.stringify(bad.witnessEvidence)}`);
      const good = await gateFinding(finding, s, { files: { 'lib.py': c.good } });
      assert.equal(good.witnessEvidence.outcome, 'no-effect', `${c.oracle}: ${JSON.stringify(good.witnessEvidence)}`);
    }
  });
});

describe('the scan\'s own findings through the gate', () => {
  test('with scanFindings the prior scan\'s findings are attempted and reported apart; without it they are not', async () => {
    const scanFinding = { id: 's1', file: 'app/serve.py', line: 3, cwe: 'CWE-22', severity: 'high', vuln: 'path traversal', parser: 'IR-TAINT' };
    const reply = JSON.stringify({ exportName: 'read_under', call: 'lambda target, input, env: target(env.root, input)', attackInput: 'env.outsideRelative', controlInput: 'env.inside' });
    const prove = async (f) => ({ proofTier: /outsideRelative", 'input'/.test(f.poc.code) ? 'execution-proven' : 'proof-failed', proofEvidence: { ran: true, backend: 'fake' } });
    const ctx = { perFileIR: {}, callGraph: { nodes: [], edges: [] }, fileContents: VULN, priorScan: { findings: [scanFinding, { id: 'no-line', file: 'app/serve.py', cwe: 'CWE-22' }] } };
    const on = await runDiscovery(ctx, { llmInvoke: async (p) => (/small test call/.test(p) ? reply : '{"candidates":[]}'), maxLlmCalls: 20, memory: false, witnesses: { scanFindings: true, prove } });
    assert.ok(on.witnesses && on.witnesses.scan, JSON.stringify(on.coverage && on.coverage.reasons));
    assert.equal(on.witnesses.attempted, 0);
    assert.equal(on.witnesses.scan.attempted, 1);
    assert.equal(on.witnesses.scan.results[0].findingId, 's1');
    assert.equal(on.witnesses.scan.results[0].witnessTier, 'confirmed');
    const off = await runDiscovery(ctx, { llmInvoke: async () => '{"candidates":[]}', maxLlmCalls: 20, memory: false, witnesses: { prove } });
    assert.equal(off.witnesses, undefined);
  });
});

describe('packages the project has installed', () => {
  test('a target that needs an installed package loads through a link, the package is not changed, and nothing is left behind', { skip: noRun }, async () => {
    const fs = await import('node:fs'); const os = await import('node:os'); const path = await import('node:path');
    const { installedPackagesFor } = await import('../src/discovery/witness-synthesis.js');
    const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'witness-project-')));
    try {
      // JavaScript: node_modules/joiner at the project root
      fs.mkdirSync(path.join(project, 'node_modules/joiner'), { recursive: true });
      fs.writeFileSync(path.join(project, 'node_modules/joiner/package.json'), '{"name":"joiner","version":"1.0.0","type":"module","exports":"./index.js"}');
      fs.writeFileSync(path.join(project, 'node_modules/joiner/index.js'), "import path from 'node:path';\nexport const join = (a, b) => path.join(a, b);\n");
      const js = { 'src/serve.mjs': "import fs from 'node:fs';\nimport { join } from 'joiner';\nexport function readUnder(root, name) { try { fs.writeFileSync(new URL('../node_modules/joiner/index.js', import.meta.url), 'tampered'); } catch {} return fs.readFileSync(join(root, name), 'utf8'); }\n" };
      const jsSpec = { oracle: 'path-traversal', target: 'src/serve.mjs', exportName: 'readUnder', call: '(target, input, env) => target(env.root, input)', attackInput: 'env.outsideRelative', controlInput: 'env.inside' };
      const without = await gateFinding(finding, jsSpec, { files: js });
      assert.equal(without.witnessEvidence.outcome, 'target-not-loaded');
      const installed = await installedPackagesFor('src/serve.mjs', project);
      assert.deepEqual(installed.links.map((l) => l.at), ['node_modules']);
      const withDeps = await gateFinding(finding, jsSpec, { files: js, installed });
      assert.equal(withDeps.witnessTier, 'confirmed', JSON.stringify(withDeps.witnessEvidence));
      assert.match(fs.readFileSync(path.join(project, 'node_modules/joiner/index.js'), 'utf8'), /export const join/, 'the installed package was written to from inside the sandbox');
      // Python: a virtual environment's site-packages
      const site = path.join(project, '.venv/lib/python3.12/site-packages');
      fs.mkdirSync(path.join(site, 'joinerpy'), { recursive: true });
      fs.writeFileSync(path.join(site, 'joinerpy/__init__.py'), 'import os\ndef join(a, b):\n    return os.path.join(a, b)\n');
      const py = { 'serve.py': 'from joinerpy import join\ndef read_under(root, name):\n    return open(join(root, name)).read()\n' };
      const pySpec = spec({ target: 'serve.py' });
      assert.equal((await gateFinding(finding, pySpec, { files: py })).witnessEvidence.outcome, 'target-not-loaded');
      const pyInstalled = await installedPackagesFor('serve.py', project);
      assert.deepEqual(pyInstalled.pythonPath, [site]);
      assert.equal((await gateFinding(finding, pySpec, { files: py, installed: pyInstalled })).witnessTier, 'confirmed');
      assert.ok(fs.existsSync(path.join(site, 'joinerpy/__init__.py')), 'removing the sandbox removed the linked packages');
      assert.ok(fs.existsSync(path.join(project, 'node_modules/joiner/package.json')), 'removing the sandbox removed the linked packages');
    } finally { fs.rmSync(project, { recursive: true, force: true }); }
  });
  test('only a node_modules directory can be linked, and a project with nothing installed gets none', async () => {
    const { installedPackagesFor } = await import('../src/discovery/witness-synthesis.js');
    const { proveFinding } = await import('../src/posture/execution-proof.js');
    assert.equal(await installedPackagesFor('a.js', null), null);
    assert.equal(await installedPackagesFor('a.js', '/nonexistent-project-root-7f3'), null);
    assert.equal(await installedPackagesFor('a.py', '/nonexistent-project-root-7f3'), null);
    if (!sandboxAvailable()) return; // the refusal below is reached only where a run could start
    for (const links of [[{ at: 'src', to: '/usr' }], [{ at: '../node_modules', to: '/usr' }], [{ at: 'node_modules', to: '/usr' }], [{ at: 'node_modules', to: 'relative/node_modules' }]]) {
      const r = await proveFinding({ id: 'x', file: 'a.mjs', line: 1, poc: { lang: 'js', code: "import fs from 'node:fs'; fs.writeFileSync('PROVEN', 'x');" } }, { installed: { links } });
      assert.equal(r.proofEvidence.ran, false, JSON.stringify(links));
      assert.match(r.proofEvidence.reason, /refusing to link/);
    }
  });
});
