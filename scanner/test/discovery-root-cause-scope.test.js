// Root-cause grouping (root-cause.js) and the changed-functions scope (change-scope.js, unit-hunt.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as cp from 'node:child_process';
import { buildProjectIR } from '../src/ir/index.js';
import { groupRootCauses, callsNear, weaknessClass } from '../src/discovery/root-cause.js';
import { parseChangedLines, changedLinesSince, scopeUnits, isSafeRef } from '../src/discovery/change-scope.js';
import { enumerateUnits } from '../src/discovery/units.js';
import { runUnitHunt } from '../src/discovery/unit-hunt.js';
import { runDiscovery } from '../src/discovery/index.js';

const GIT = [
  `import { execSync } from 'child_process';`,                                   // 1
  `export function currentBranch(dir) {`,                                        // 2
  '  return execSync(`git -C "${dir}" rev-parse HEAD`).toString();',             // 3
  `}`,                                                                           // 4
  `export function fetchBranch(dir, name) {`,                                    // 5
  '  return execSync(`git -C "${dir}" fetch origin ${name}`).toString();',       // 6
  `}`,                                                                           // 7
  `export function sync(dir, name) {`,                                           // 8
  `  return fetchBranch(dir, name);`,                                            // 9
  `}`,                                                                           // 10
  `export function isHosted(url) {`,                                             // 11
  `  return url.includes('example.org');`,                                       // 12
  `}`,                                                                           // 13
  ``,
].join('\n');
const OTHER = [
  `import { execSync } from 'child_process';`,
  `export function list(dir) {`,
  '  return execSync(`ls "${dir}"`).toString();',
  `}`,
  ``,
].join('\n');
const FILES = { 'src/git.js': GIT, 'src/other.js': OTHER };
const F = (id, file, line, cwe, tier = 'unconfirmed') => ({ id, stableId: id, file, line, cwe, vuln: id, discovery: { confirmation: { tier } } });

test('callsNear reads the calls on the cited lines and skips keywords and comments', () => {
  assert.deepEqual(callsNear('a\n// execSync(x)\nif (ok) run(x)\nobj.method(y)\n', 3).map((c) => c.name), ['run', 'method']);
  assert.equal(callsNear('Kind.from_path(p)', 1)[0].qualifier, 'Kind');
});

test('one operation reported in several functions of a file is one root cause; nothing is removed', () => {
  const { callGraph } = buildProjectIR(FILES);
  const findings = [F('a', 'src/git.js', 3, 'CWE-78'), F('b', 'src/git.js', 6, 'CWE-74', 'sink-adjacent'), F('c', 'src/git.js', 12, 'CWE-20'), F('d', 'src/other.js', 3, 'CWE-78')];
  const g = groupRootCauses(findings, { callGraph, fileContents: FILES });
  assert.equal(g.findings, 4);
  assert.equal(g.distinct, 3, 'the two execSync reports in one file are one; the same call in another file and the host check stay apart');
  const big = g.groups[0];
  assert.equal(big.size, 2);
  assert.deepEqual(big.basis, ['same-operation:execSync']);
  assert.equal(big.primary.key, 'b', 'the report with the stronger confirmation tier leads');
  assert.deepEqual(g.of.a, { group: big.id, size: 2, primary: false });
  assert.equal(Object.keys(g.of).length, 4, 'every finding is accounted for');
});

test('a report in a caller and a report in the helper it calls are one root cause', () => {
  const { callGraph } = buildProjectIR(FILES);
  const g = groupRootCauses([F('caller', 'src/git.js', 9, 'CWE-78'), F('helper', 'src/git.js', 6, 'CWE-78')], { callGraph, fileContents: FILES });
  assert.equal(g.distinct, 1);
  assert.deepEqual(g.groups[0].basis, ['helper:fetchBranch']);
});

test('a shared call does not join two different kinds of weakness, and a common helper joins nothing', () => {
  const { callGraph } = buildProjectIR(FILES);
  const g = groupRootCauses([F('inj', 'src/git.js', 3, 'CWE-78'), F('dos', 'src/git.js', 6, 'CWE-400')], { callGraph, fileContents: FILES });
  assert.equal(g.distinct, 2);
  const text = { 'a.js': 'function f(x) {\n  return x.toString();\n}\nfunction g(y) {\n  return y.toString();\n}\n' };
  const g2 = groupRootCauses([F('p', 'a.js', 2, 'CWE-78'), F('q', 'a.js', 5, 'CWE-78')], { callGraph: buildProjectIR(text).callGraph, fileContents: text });
  assert.equal(g2.distinct, 2);
  assert.equal(weaknessClass('cwe-78'), 'injection');
  assert.equal(weaknessClass('CWE-9999'), 'CWE-9999');
});

test('grouping is deterministic and does not depend on input order', () => {
  const { callGraph } = buildProjectIR(FILES);
  const fs1 = [F('a', 'src/git.js', 3, 'CWE-78'), F('b', 'src/git.js', 6, 'CWE-78'), F('c', 'src/git.js', 12, 'CWE-20')];
  const x = groupRootCauses(fs1, { callGraph, fileContents: FILES });
  const y = groupRootCauses([...fs1].reverse(), { callGraph, fileContents: FILES });
  assert.deepEqual(x.groups, y.groups);
});

test('runDiscovery reports rootCauses and leaves every fresh finding as it was', async () => {
  const { perFile, callGraph } = buildProjectIR(FILES);
  const llm = async (prompt) => {
    if (/Your job is to REFUTE/.test(prompt)) return '{"refuted":false,"reason":"the value is interpolated"}';
    const m = /Function: (\w+) in (\S+), lines (\d+)-/.exec(prompt);
    if (m && /execSync\(/.test(prompt.split('--- SOURCE')[1].split('--- END SOURCE')[0])) {
      const line = Number(m[3]) + 1; const code = FILES[m[2]].split('\n')[line - 1].trim();
      return JSON.stringify({ candidates: [{ title: `command built from a value in ${m[1]}`, file: m[2], line, code, lens: 'injection', cwe: 'CWE-78', rationale: 'r', entryPoint: 'caller', sink: 'execSync' }] });
    }
    return '{"candidates":[]}';
  };
  const r = await runDiscovery({ perFileIR: perFile, callGraph, fileContents: FILES, priorScan: { findings: [] } }, { strategy: 'units', llmInvoke: llm, memory: false });
  assert.equal(r.fresh.length, 3);
  assert.equal(r.rootCauses.findings, 3);
  assert.equal(r.rootCauses.distinct, 2, 'two reports in git.js are one cause, other.js is another');
  assert.ok(r.fresh.every((f) => !('rootCause' in f)), 'a finding is not changed by the grouping: its promotion record hashes it');
  assert.equal(r.rootCauses.groups.reduce((n, g) => n + g.members.length, 0), 3, 'every finding is in exactly one group');
  assert.ok(r.rootCauses.groups.every((g) => r.fresh.some((f) => String(f.id) === g.primary.key)));
});

// ------------------------------------------------------------------ the changed-functions scope
test('parseChangedLines reads new-side ranges; a pure deletion marks the lines around it', () => {
  const d = ['diff --git a/src/a.js b/src/a.js', '--- a/src/a.js', '+++ b/src/a.js', '@@ -3 +3,2 @@ ctx', '+x', '@@ -10,2 +11,0 @@', '-y', '-z', '--- a/gone.js', '+++ /dev/null', '@@ -1,3 +0,0 @@'].join('\n');
  assert.deepEqual(parseChangedLines(d), { 'src/a.js': [[3, 4], [11, 12]] });
});

test('a reference that could be read as an option, or a range, is refused before git runs', () => {
  for (const bad of ['--output=/tmp/x', '-n', 'a..b', '', 'a b', 'x;y']) assert.equal(isSafeRef(bad), false, bad);
  for (const ok of ['main', 'origin/main', 'HEAD~3', 'v1.2.3', 'abc1234']) assert.equal(isSafeRef(ok), true, ok);
  let ran = false;
  const r = changedLinesSince('.', '--upload-pack=x', { exec: () => { ran = true; return ''; } });
  assert.equal(r.ok, false); assert.equal(ran, false);
});

test('scopeUnits keeps an edited function and a function that calls one; the rest is out of scope', () => {
  const { callGraph } = buildProjectIR(FILES);
  const units = enumerateUnits(callGraph, FILES);
  const s = scopeUnits(units, { 'src/git.js': [[6, 6]] });
  const names = (xs) => xs.map((u) => u.name).sort();
  assert.deepEqual(names(s.inScope), ['fetchBranch', 'sync']);
  assert.equal(s.why[units.find((u) => u.name === 'fetchBranch').id], 'changed');
  assert.equal(s.why[units.find((u) => u.name === 'sync').id], 'calls-changed');
  assert.equal(s.outOfScope.length, units.length - 2);
});

test('a scoped hunt calls the model only for functions in scope and says how many it left out', async () => {
  const { callGraph } = buildProjectIR(FILES);
  const seen = [];
  const r = await runUnitHunt({ callGraph, fileContents: FILES }, { llmInvoke: async (p) => { seen.push(/Function: (\w+)/.exec(p)[1]); return '{"candidates":[]}'; }, scope: { ref: 'main', changed: { 'src/other.js': [[3, 3]] } } });
  assert.deepEqual(seen, ['list']);
  assert.equal(r.scope.unitsInScope, 1);
  assert.equal(r.scope.unitsOutOfScope, 4);
  assert.equal(r.ledger.summary().units, 1, 'the ledger covers the scope alone');
  assert.ok(r.reasons.some((x) => /^SCOPE: only the 1 function\(s\) changed since main/.test(x) && /4 other function\(s\) were not looked at/.test(x)));
  const none = await runUnitHunt({ callGraph, fileContents: FILES }, { llmInvoke: async () => { throw new Error('must not be called'); }, scope: { ref: 'main', changed: {} } });
  assert.equal(none.scope.unitsInScope, 0);
  assert.equal(none.runs.length, 0);
});

test('changedLinesSince sees committed, uncommitted and untracked changes in a real repository; an unknown reference is an error', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'as-scope-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const git = (...a) => cp.execFileSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, stdio: ['ignore', 'pipe', 'ignore'] });
  try { git('init', '-q', '-b', 'main'); } catch { t.skip('git not available'); return; }
  fs.mkdirSync(path.join(dir, 'src'));
  fs.writeFileSync(path.join(dir, 'src/git.js'), GIT); fs.writeFileSync(path.join(dir, 'src/other.js'), OTHER);
  git('add', '.'); git('commit', '-q', '-m', 'base');
  git('checkout', '-q', '-b', 'work');
  fs.writeFileSync(path.join(dir, 'src/git.js'), GIT.replace('fetch origin ${name}', 'fetch upstream ${name}'));
  git('commit', '-q', '-am', 'edit');
  fs.writeFileSync(path.join(dir, 'src/other.js'), OTHER.replace('ls "${dir}"', 'ls -la "${dir}"'));
  fs.writeFileSync(path.join(dir, 'src/new.js'), 'export function fresh(x) {\n  return x;\n}\n');
  const r = changedLinesSince(dir, 'main');
  assert.equal(r.ok, true);
  assert.deepEqual(r.files, ['src/git.js', 'src/new.js', 'src/other.js']);
  assert.deepEqual(r.changed['src/git.js'], [[6, 6]]);
  assert.deepEqual(r.changed['src/other.js'], [[3, 3]]);
  assert.equal(r.changed['src/new.js'][0][0], 1);
  const bad = changedLinesSince(dir, 'no-such-branch');
  assert.equal(bad.ok, false);
  assert.match(bad.reason, /common ancestor/);
});

test('Haskell application without parentheses is read: a project function or a qualified name, never a local variable', () => {
  const hs = { 'src/Unpack.hs': ['module Unpack where', 'unpackTo :: FilePath -> Entry -> IO ()', 'unpackTo fp e = do', '  let file = entryPath e', '  writeEntry (fp </> file) e', 'unpackLazy :: FilePath -> Entry -> IO ()', 'unpackLazy fp e = do', '  let file = entryPath e', '  writeEntry (fp </> file) e', 'writeEntry :: FilePath -> Entry -> IO ()', 'writeEntry p e = BS.writeFile p (body e)', ''].join('\n') };
  const names = callsNear(hs['src/Unpack.hs'], 11, { applied: new Set(['writeEntry']) }).map((c) => c.name);
  assert.ok(names.includes('writeFile'), 'a module-qualified name is a call');
  assert.ok(!names.includes('p') && !names.includes('e'), 'a bare local name is not');
  const { callGraph } = buildProjectIR(hs);
  const g = groupRootCauses([F('a', 'src/Unpack.hs', 5, 'CWE-22'), F('b', 'src/Unpack.hs', 9, 'CWE-22'), F('c', 'src/Unpack.hs', 11, 'CWE-22')], { callGraph, fileContents: hs });
  assert.equal(g.distinct, 1, 'two callers of one helper and the helper are one root cause');
});
