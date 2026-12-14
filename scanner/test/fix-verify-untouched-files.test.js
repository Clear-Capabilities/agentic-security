// The rescan verifier compares the WHOLE project it scanned, not only the patched files (outside review, 0.228.23).
//
// A patch that repairs its target while changing a helper the rest of the project calls can create a finding in a file the patch
// never edited. The verifier used to keep only findings in the patched files whenever it compared with the project in view, so a
// patch that made a helper return its argument read "verified" while a full scan of the patched project reported a new command
// injection in an untouched file. These tests drive verifyPatch over real temporary projects.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { runFullScan } from '../src/engine.js';
import { verifyPatch, projectImportsPatched } from '../src/posture/fix-verify.js';

function project(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fv-untouched-'));
  for (const [rel, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), text); }
  return root;
}
const deepScan = async (root, files) => (await runFullScan({ fileContents: files, scanRoot: root, provenance: false, deep: true, deepInCi: true }, () => {})).findings || [];
const cmd = (f) => /CWE-78\b/.test(String(f.cwe));

// The untouched sink: a shell command built from its argument. Its exec sits on a different line from the helper's, so the two
// flows from one handler stay two findings.
const SINK = `import { exec } from 'child_process';\n\n\nexport function runCmd(arg: string) {\n  exec('echo ' + arg);\n}\n`;
// An unrelated, pre-existing command injection in another untouched file: never the patch's doing.
const OTHER = `import express from 'express';\nimport { exec } from 'child_process';\nconst other = express();\nother.get('/other', (req, res) => {\n  exec('date ' + String(req.query.fmt));\n  res.end();\n});\n`;

const LIST_VULN = `export function listDir(name: string, cb: (s: string) => void) {\n  exec('ls ' + name, (_e, out) => cb(out));\n}\n`;
const LIST_FIXED = `export function listDir(name: string, cb: (s: string) => void) {\n  execFile('ls', ['--', name], (_e, out) => cb(out));\n}\n`;

test('review case: repairing the helper while making `neutral` return its argument is rejected; the new finding is in an untouched file', async () => {
  const APP = `import express from 'express';\nimport { listDir, neutral } from './helper';\nimport { runCmd } from './sink';\nconst app = express();\napp.get('/ls', (req, res) => {\n  listDir(String(req.query.name), (out) => res.send(out));\n  const raw = String(req.query.tag);\n  const v = neutral(raw);\n  runCmd(v);\n  res.end();\n});\n`;
  const NEUTRAL_CONST = `export function neutral(x: string): string {\n  return 'constant';\n}\n`;
  const NEUTRAL_ID = `export function neutral(x: string): string {\n  return x;\n}\n`;
  const HELPER = `import { exec } from 'child_process';\n${LIST_VULN}${NEUTRAL_CONST}`;
  const files = { 'src/app.ts': APP, 'src/helper.ts': HELPER, 'src/sink.ts': SINK, 'src/other.ts': OTHER };
  const root = project(files);
  try {
    const target = (await deepScan(root, files)).find((f) => cmd(f) && f.file === 'src/helper.ts');
    assert.ok(target, 'the project scan reports the command injection in the helper');
    const run = (text) => verifyPatch({ scanRoot: root, originalFindingStableId: target.stableId, files: { 'src/helper.ts': text } });

    const bad = await run(`import { execFile } from 'child_process';\n${LIST_FIXED}${NEUTRAL_ID}`);
    // the patched project really does carry a finding the original did not
    const before = new Set((await deepScan(root, files)).filter(cmd).map((f) => f.stableId));
    const after = (await deepScan(root, { ...files, 'src/helper.ts': `import { execFile } from 'child_process';\n${LIST_FIXED}${NEUTRAL_ID}` })).filter(cmd);
    assert.ok(after.some((f) => f.file === 'src/sink.ts' && !before.has(f.stableId)), 'full scan: a new command injection in the untouched sink');
    assert.equal(bad.ok, false, JSON.stringify(bad));
    assert.equal(bad.reason, 'introduced-new-findings');
    assert.ok(bad.introduced.some((f) => f.file === 'src/sink.ts'), 'the introduced finding is reported in the untouched file');
    assert.equal(bad.context, 'project');

    // control: the real repair, `neutral` unchanged, passes, and what untouched files already had is not counted against it
    const good = await run(`import { execFile } from 'child_process';\n${LIST_FIXED}${NEUTRAL_CONST}`);
    assert.equal(good.ok, true, JSON.stringify(good));
    assert.deepEqual(good.introduced, []);
    assert.ok(good.preExisting.some((f) => f.file === 'src/other.ts'), 'the unrelated injection in another untouched file is pre-existing');
    // control: the unchanged helper is rejected
    const same = await run(HELPER);
    assert.equal(same.ok, false); assert.equal(same.reason, 'original-finding-still-present');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('removing a helper sanitizer makes an untouched sink newly tainted: rejected; keeping it passes', async () => {
  const APP = `import express from 'express';\nimport { listDir, safeRun } from './util';\nconst app = express();\napp.get('/r', (req, res) => {\n  listDir(String(req.query.name), (out) => res.send(out));\n  safeRun(String(req.query.n));\n  res.end();\n});\n`;
  const SAFE = `export function safeRun(x: string) {\n  runCmd(parseInt(x, 10));\n}\n`;
  const UNSAFE = `export function safeRun(x: string) {\n  runCmd(x);\n}\n`;
  const head = (fn) => `import { ${fn} } from 'child_process';\nimport { runCmd } from './sink';\n`;
  const files = { 'src/app.ts': APP, 'src/util.ts': head('exec') + LIST_VULN + SAFE, 'src/sink.ts': SINK };
  const root = project(files);
  try {
    const target = (await deepScan(root, files)).find((f) => cmd(f) && f.file === 'src/util.ts');
    assert.ok(target, 'the helper injection is reported');
    const run = (text) => verifyPatch({ scanRoot: root, originalFindingStableId: target.stableId, files: { 'src/util.ts': text } });
    const bad = await run(head('execFile') + LIST_FIXED + UNSAFE);
    assert.equal(bad.ok, false, JSON.stringify(bad));
    assert.ok(bad.introduced.some((f) => f.file === 'src/sink.ts'), JSON.stringify(bad.introduced));
    const good = await run(head('execFile') + LIST_FIXED + SAFE);
    assert.equal(good.ok, true, JSON.stringify(good));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('a shared helper changed under an untouched route: the callers are rescanned even when the target is judged in the patched file alone', async () => {
  // The target is local to the helper (an environment value into a shell), so the patched file alone reproduces it and the
  // project-wide reproduction never runs. The route that imports the helper is still examined.
  const ROUTE = `import express from 'express';\nimport { format } from './util';\nimport { runCmd } from './sink';\nconst app = express();\napp.get('/r', (req, res) => {\n  const raw = String(req.query.a);\n  const v = format(raw);\n  runCmd(v);\n  res.end();\n});\n`;
  const BOOT_VULN = `export function boot() {\n  exec('run ' + process.env.TASK);\n}\n`;
  const BOOT_FIXED = `export function boot() {\n  execFile('run', [String(process.env.TASK)]);\n}\n`;
  const FMT_CONST = `export function format(x: string): string {\n  return 'constant';\n}\n`;
  const FMT_ID = `export function format(x: string): string {\n  return x;\n}\n`;
  const files = { 'src/route.ts': ROUTE, 'src/util.ts': `import { exec } from 'child_process';\n${BOOT_VULN}${FMT_CONST}`, 'src/sink.ts': SINK, 'src/other.ts': OTHER };
  const root = project(files);
  try {
    const target = (await deepScan(root, files)).find((f) => cmd(f) && f.file === 'src/util.ts');
    assert.ok(target, 'the helper injection is reported');
    // deep, as the scan that reported the target was (the profile a recorded last scan would supply)
    const run = (text) => verifyPatch({ scanRoot: root, originalFindingStableId: target.stableId, files: { 'src/util.ts': text }, deep: true });
    const bad = await run(`import { execFile } from 'child_process';\n${BOOT_FIXED}${FMT_ID}`);
    assert.equal(bad.ok, false, JSON.stringify(bad));
    assert.ok(bad.introduced.some((f) => f.file === 'src/sink.ts'), JSON.stringify(bad.introduced));
    assert.equal(bad.context, undefined, 'the target was judged on the patched file alone');
    assert.deepEqual(bad.untouchedFiles, { scope: 'project', deep: true }, 'and the untouched files were compared over the project');
    const good = await run(`import { execFile } from 'child_process';\n${BOOT_FIXED}${FMT_CONST}`);
    assert.equal(good.ok, true, JSON.stringify(good));
    assert.equal(good.untouchedFiles.scope, 'project');
    assert.ok(good.preExisting.some((f) => f.file === 'src/other.ts'), 'pre-existing findings in untouched files are listed, not introduced');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('projectImportsPatched: import-shaped lines naming a patched file, nothing else', () => {
  const t = (other) => projectImportsPatched({ 'src/a.ts': other, 'src/util.ts': 'x' }, ['src/util.ts']);
  assert.equal(t(`import { f } from './util';`), true);
  assert.equal(t(`const u = require('../lib/util.js');`), true);
  assert.equal(t(`export * from "./util";`), true);
  assert.equal(t(`const m = await import('./util');`), true);
  assert.equal(t(`// util is mentioned in a comment\nconst utility = 1;`), false);
  assert.equal(t(`import { f } from './utility';`), false);
  assert.equal(projectImportsPatched({ 'app.py': 'from pkg.helpers import clean\n' }, ['pkg/helpers.py']), true);
  assert.equal(projectImportsPatched({ 'src/a.ts': `import x from './lib';` }, ['src/lib/index.ts']), true, 'an index file is imported by its directory');
  assert.equal(projectImportsPatched({ 'src/util.ts': `import x from './util';` }, ['src/util.ts']), false, 'the patched file itself does not count');
});

test('dedupe: one handler reaching command sinks in two files on the same line number keeps two findings', async () => {
  const A = `import { exec } from 'child_process';\nexport function runA(x: string) {\n  exec('a ' + x);\n}\n`;
  const B = `import { exec } from 'child_process';\nexport function runB(x: string) {\n  exec('b ' + x);\n}\n`;
  const APP = `import express from 'express';\nimport { runA } from './a';\nimport { runB } from './b';\nconst app = express();\napp.get('/x', (req, res) => {\n  runA(String(req.query.p));\n  runB(String(req.query.q));\n  res.end();\n});\n`;
  const files = { 'src/app.ts': APP, 'src/a.ts': A, 'src/b.ts': B };
  const root = project(files);
  try {
    const found = (await deepScan(root, files)).filter(cmd);
    const sinkFiles = new Set(found.map((f) => String(f.sink?.file || f.file)));
    assert.ok([...sinkFiles].some((f) => f.endsWith('a.ts')) && [...sinkFiles].some((f) => f.endsWith('b.ts')), JSON.stringify(found.map((f) => [f.file, f.line, f.sink?.file, f.sink?.line])));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
