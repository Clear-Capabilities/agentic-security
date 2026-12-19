// Variant analysis: shapes of a repository's own past security fixes, and the functions that still lack what a fix added.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { buildProjectIR } from '../src/ir/index.js';
import { enumerateUnits } from '../src/discovery/units.js';
import { isSecurityFixSubject, callNames, fixShape, shapesFromHistory, findVariants, variantConcerns } from '../src/discovery/variants.js';
import { runUnitHunt } from '../src/discovery/unit-hunt.js';

test('a subject must name a security concern and an act of fixing; merges, reverts and bumps are not fixes', () => {
  for (const yes of ['fix: path traversal in static handler', 'Prevent XSS in comment rendering', 'security: validate redirect target (CVE-2024-12345)', 'Fix prototype pollution in merge']) assert.equal(isSecurityFixSubject(yes), true, yes);
  for (const no of ['fix typo in readme', 'add security page to docs', 'Merge pull request #4 from x/fix-xss', 'Revert "fix xss"', 'bump lodash to fix vulnerability', 'refactor parser']) assert.equal(isSecurityFixSubject(no), false, no);
});

test('call names keep the last two segments and leave keywords out', () => {
  assert.deepEqual([...callNames('if (ok) return res.end(fs.readFileSync(a.b.c.join(x)))')].sort(), ['c.join', 'fs.readFileSync', 'res.end']);
  assert.deepEqual([...callNames('for (const x of y) { new Thing(x); }')], ['Thing']);
});

const DIFF = [
  'diff --git a/src/files.js b/src/files.js', '--- a/src/files.js', '+++ b/src/files.js', '@@ -1,5 +1,7 @@',
  ' function serve(req, res, root) {',
  '-  const target = path.join(root, req.query.name);',
  '+  const target = path.resolve(root, req.query.name);',
  '+  // must stay inside the root',
  '+  if (!target.startsWith(root + path.sep)) return res.end();',
  '   res.end(fs.readFileSync(target));', ' }',
  'diff --git a/test/files.test.js b/test/files.test.js', '--- a/test/files.test.js', '+++ b/test/files.test.js', '@@ -1,1 +1,2 @@',
  '+  expectBlocked(request("../../etc/passwd"));',
].join('\n');

test('a fix shape holds the calls that were there (sinks) and what the fix introduced (guards); tests and comments are left out', () => {
  const shape = fixShape(DIFF);
  assert.deepEqual(shape.files, ['src/files.js']);
  assert.ok(shape.sinks.includes('fs.readFileSync') && shape.sinks.includes('path.join'), shape.sinks.join());
  assert.deepEqual(shape.guards, ['path.resolve', 'target.startsWith']);
  assert.ok(!shape.guards.some((g) => /expectBlocked/.test(g)) && !shape.sinks.some((g) => /expectBlocked|request/.test(g)));
  assert.equal(fixShape('diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-const a = 1;\n+const a = 2;\n'), null, 'no operation, no guard: no shape');
  assert.equal(fixShape(''), null);
});

const TREE = {
  'src/files.js': 'const path = require("path"); const fs = require("fs");\nfunction serve(req, res, root) {\n  const target = path.resolve(root, req.query.name);\n  if (!target.startsWith(root + path.sep)) return res.end();\n  res.end(fs.readFileSync(target));\n}\nmodule.exports = { serve };\n',
  'src/export.js': 'const fs = require("fs"); const path = require("path");\nfunction download(req, res, dir) {\n  const file = path.join(dir, req.params.file);\n  res.end(fs.readFileSync(file));\n}\nfunction sum(a, b) {\n  return a + b;\n}\nmodule.exports = { download, sum };\n',
};

test('a variant is a function that makes a protected call without what the fix added; the fixed function itself is not one', () => {
  const { callGraph } = buildProjectIR(TREE, { typeChecker: false });
  const units = enumerateUnits(callGraph, TREE);
  const shape = { commit: 'abcdef123456', ...fixShape(DIFF) };
  const leads = findVariants(units, TREE, [shape], { commonShare: 1 });
  const names = [...leads.keys()].map((id) => units.find((u) => u.id === id).name);
  assert.deepEqual(names, ['download']);
  const lines = variantConcerns(leads.get(units.find((u) => u.name === 'download').id));
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^- A past security fix in this repository \(commit abcdef123456\) added a call to path\.resolve, a call to target\.startsWith where (?:fs\.readFileSync|path\.join) is called\./);
  // A shape that matches most of the project describes ordinary code and is dropped whole.
  assert.equal(findVariants(units, TREE, [shape], { commonShare: 1, maxPerShape: 0 }).size, 0);
});

function repo(files, commits) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'variants-')));
  const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', ...a], { stdio: ['ignore', 'pipe', 'ignore'] });
  git('init', '-q');
  for (const c of commits) { for (const [f, t] of Object.entries(c.files)) { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), t); } git('add', '-A'); git('commit', '-q', '-m', c.subject); }
  return dir;
}

test('shapes come from the repository\'s own history, only from commits that read as security fixes, and only at a repository root', async (t) => {
  const before = TREE['src/files.js'].replace('path.resolve(root, req.query.name)', 'path.join(root, req.query.name)').replace('  if (!target.startsWith(root + path.sep)) return res.end();\n', '');
  const dir = repo(TREE, [
    { subject: 'initial import', files: { 'src/files.js': before, 'src/export.js': TREE['src/export.js'] } },
    { subject: 'refactor: rename a variable', files: { 'src/export.js': TREE['src/export.js'] + '// later\n' } },
    { subject: 'fix: path traversal in serve', files: { 'src/files.js': TREE['src/files.js'] } },
  ]);
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const h = shapesFromHistory(dir);
  assert.equal(h.examined, 1);
  assert.equal(h.shapes.length, 1);
  assert.match(h.shapes[0].commit, /^[0-9a-f]{12}$/);
  assert.deepEqual(h.shapes[0].guards, ['path.resolve', 'target.startsWith']);
  // A directory inside the repository has no history of its own; a directory that is no repository has none at all; a hostile revision is refused.
  assert.equal(shapesFromHistory(path.join(dir, 'src')).reason, 'the scanned directory is not the root of a Git repository');
  const plain = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'variants-plain-')));
  t.after(() => fs.rmSync(plain, { recursive: true, force: true }));
  assert.equal(shapesFromHistory(plain).shapes.length, 0);
  assert.equal(shapesFromHistory(dir, { until: '--output=/tmp/x' }).reason, 'refused revision');
  assert.equal(shapesFromHistory(null).reason, 'no scan root');

  // In the hunt: the sibling is read first and asked about the past fix; with variants off it is not.
  const files = Object.fromEntries(['src/files.js', 'src/export.js'].map((f) => [f, fs.readFileSync(path.join(dir, f), 'utf8')]));
  const { callGraph } = buildProjectIR(files, { typeChecker: false });
  const seen = [];
  const hunt = await runUnitHunt({ callGraph, fileContents: files }, { scanRoot: dir, maxUnits: 1, llmInvoke: async (p) => { seen.push(p); return '{"candidates":[]}'; } });
  assert.deepEqual({ shapes: hunt.variants.shapes, units: hunt.variants.units }, { shapes: 1, units: 1 });
  assert.equal(hunt.units[0].name, 'download');
  assert.ok(seen[0].includes('A past security fix in this repository (commit ') && !seen[0].includes('path traversal in serve'), 'the commit subject is never shown to the model');
  assert.ok(hunt.reasons.some((r) => r.startsWith('VARIANTS: 1 past security fix')));
  seen.length = 0;
  const off = await runUnitHunt({ callGraph, fileContents: files }, { scanRoot: dir, maxUnits: 1, variants: false, llmInvoke: async (p) => { seen.push(p); return '{"candidates":[]}'; } });
  assert.equal(off.variants.units, 0);
  assert.ok(!seen[0].includes('A past security fix'));
});
