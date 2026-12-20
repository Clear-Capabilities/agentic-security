// Scanner accuracy: Haskell analysis coverage and scanner diagnostics (requirements P0-1, P2-4, COV-01, COV-02, COV-03).
//
// What is pinned here:
//   * the crash that stopped every Haskell rule family on a whole project ("not iterable" in the call graph) and the shape that caused it;
//   * one module, route or manifest that cannot be processed is a named hole and the rest is analysed;
//   * a failed rule family is recorded with its whole stack (repository-relative paths), each family's outcome is its own;
//   * an incomplete scan of a major language says "Scan incomplete" first and exits non-zero unless --allow-incomplete is passed,
//     and strict assurance fails on it either way;
//   * scanner diagnostics are never findings, and no report carries an absolute host path;
//   * the deep-analysis record (budget, function limit, cancellation delay, unprocessed functions), driven by an injected clock;
//   * the two CI decisions (severity, completeness) are independent.
//
// Every project below is synthetic and written to a temporary directory.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as cp from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkTestTmp } from './helpers/tmp.js';

import { buildHaskellIR, buildHaskellCallGraph } from '../src/language/haskell-ir.js';
import { analyzeHaskellRules } from '../src/language/haskell-security-rules.js';
import { analyzeHaskellWeb } from '../src/language/haskell-web.js';
import { exposedModuleIndex, testComponentIndex } from '../src/language/haskell-manifests.js';
import { buildHaskellCoverage } from '../src/language/haskell-coverage.js';
import { describeFailure, redactPaths, BoundaryTypeError } from '../src/language/failure-record.js';
import { evaluateScanCompleteness, combineDecisions, INCOMPLETE_EXIT_CODE } from '../src/pipeline/scan-completeness.js';
import { computeScanHealth } from '../src/pipeline/scan-health.js';
import { evaluateAssuranceMode } from '../src/pipeline/assurance-mode.js';
import { buildProjectIR } from '../src/ir/index.js';
import { runDeepAnalysis } from '../src/dataflow/index.js';
import { selectFunctionsByEntryReachability } from '../src/dataflow/engine.js';
import { runScan } from '../src/runScan.js';
import { toJSON, toHTML, toCLI, toMarkdown, toSummary, toShipVerdict, toSARIF, toProTable, scanIncompleteBanner } from '../src/report/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(HERE, '..', 'bin', 'agentic-security.js');
const CLI_TIMEOUT_MS = 180000;

// ── fixtures ────────────────────────────────────────────────────────────────

// The shape that stopped the project IR: a record field holds a small wrapper around a class method, and the field is applied through a
// record that is not a top-level constant. The wrapper is inlined at the application, so the lowered call IS the class-method call.
const WRAPPED_METHOD_IN_RECORD = `module Render where

class Pretty a where
  pretty :: a -> String

data Doc = Doc
data Other = Other

instance Pretty Doc where
  pretty _ = "doc"

instance Pretty Other where
  pretty _ = "other"

render :: Pretty a => a -> String
render x = pretty x

data Ops a = Ops { opShow :: a -> String }

mk :: Pretty a => Int -> Ops a
mk n = Ops { opShow = render }

use :: Ops a -> a -> String
use ops x = opShow ops x
`;

const CLEAN_MODULE = `module Lib (total) where

total :: [Int] -> Int
total xs = sum xs
`;

// A shell command built from a caller-supplied name in an exposed library function: one finding at high or above.
const VIOLATION_MODULE = `module Runner (runNamed) where

import System.Process (callCommand)

runNamed :: String -> IO ()
runNamed name = callCommand ("ls " ++ name)
`;

const cabal = (name, modules, extra = '') => `cabal-version: 3.0
name: ${name}
version: 0.1.0.0
build-type: Simple

library
  hs-source-dirs: src
  exposed-modules: ${modules.join(', ')}
  build-depends: base
  default-language: Haskell2010
${extra}`;

function project(files, { git = false } = {}) {
  const dir = mkTestTmp('accuracy-hs-');
  for (const [rel, text] of Object.entries(files)) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, text);
  }
  if (git) {
    const g = (...a) => cp.execFileSync('git', a, { cwd: dir, stdio: 'ignore', env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_CONFIG_GLOBAL: os.devNull, GIT_CONFIG_SYSTEM: os.devNull } });
    g('init', '-q'); g('add', '-A'); g('commit', '-q', '-m', 'init', '--no-gpg-sign');
  }
  return dir;
}

const CLEAN_PROJECT = { 'lib.cabal': cabal('lib', ['Lib']), 'src/Lib.hs': CLEAN_MODULE };
const VIOLATION_PROJECT = { 'runner.cabal': cabal('runner', ['Runner']), 'src/Runner.hs': VIOLATION_MODULE };

function cli(args, { cwd, env = {} } = {}) {
  const clean = { ...process.env };
  // The scan must behave the same on a developer machine and in hosted CI, and must not read or write the developer's own configuration.
  for (const k of ['CI', 'GITHUB_ACTIONS', 'GITLAB_CI', 'BUILDKITE', 'CIRCLECI', 'JENKINS_URL', 'AGENTIC_SECURITY_FAULT_INJECT', 'AGENTIC_SECURITY_DEEP', 'AGENTIC_SECURITY_DEEP_FN_LIMIT', 'AGENTIC_SECURITY_DEEP_TIMEOUT_MS', 'AGENTIC_SECURITY_LLM_ENDPOINT']) delete clean[k];
  const cfg = mkTestTmp('accuracy-hs-cfg-');
  const r = cp.spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8', timeout: CLI_TIMEOUT_MS, maxBuffer: 64 * 1024 * 1024, env: { ...clean, XDG_CONFIG_HOME: cfg, AGENTIC_SECURITY_OFFLINE: '1', NO_COLOR: '1', ...env } });
  assert.notEqual(r.status, null, `the CLI did not finish within ${CLI_TIMEOUT_MS} ms: ${r.error || ''}`);
  return r;
}

async function scanDir(dir, opts = {}) {
  const { scan } = await runScan(dir, { quiet: true, disableStateWrites: true, provenance: false, ...opts });
  return scan;
}
async function withEnv(vars, fn) {
  const saved = {};
  for (const [k, v] of Object.entries(vars)) { saved[k] = process.env[k]; if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  try { return await fn(); } finally { for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } }
}
const haskellOf = (scan) => scan.scanHealth.languageCoverage.haskell;
const familyOf = (scan, id) => haskellOf(scan).ruleFamilies.find((f) => f.id === id);

// ── P0-1 item 1: the root cause ─────────────────────────────────────────────

test('root cause: a wrapper around a class method held in a record field does not stop the project IR', () => {
  const files = { 'src/Render.hs': WRAPPED_METHOD_IN_RECORD };
  const ctx = { reachability: { manifests: {}, completeScan: true, scanHoles: [] } };
  // Both families used to throw "cands is not iterable" here (the same statement reads "p is not iterable" in the minified bundle).
  assert.doesNotThrow(() => analyzeHaskellRules(files, ctx));
  assert.doesNotThrow(() => analyzeHaskellWeb(files, ctx));
  const ir = buildHaskellIR(files);
  const use = ir.perFile['src/Render.hs'].functions.find((f) => f.name === 'Render.use');
  const call = use.calls.find((c) => c.hs && c.hs.status === 'typeclass');
  assert.ok(call, 'the field application lowers to the class-method call');
  assert.ok(Array.isArray(call.hs.candidates), 'the instance candidates are still a list');
  assert.equal(call.hs.candidates.length, 2, 'both instances are candidates');
  assert.equal(call.hs.fieldCandidates, 1, 'the number of stored functions has its own field');
  const edges = ir.callGraph.edges.filter((e) => e.caller === use.qid && e.status === 'candidate');
  assert.equal(edges.length, 2, 'the call graph has an edge to each instance method');
  assert.deepEqual(ir.diagnostics.filter((d) => d.kind === 'call-graph-failure'), []);
});

test('COV-01: a malformed value at the call-graph boundary is a named hole with expected and received types, never an empty result', () => {
  const ir = buildHaskellIR({ 'src/Render.hs': WRAPPED_METHOD_IN_RECORD, 'src/Lib.hs': CLEAN_MODULE });
  // Re-create the malformed record the defect produced (a number where the list of instance methods belongs) and rebuild the graph.
  const perFile = structuredClone(Object.fromEntries(Object.entries(ir.perFile).map(([f, v]) => [f, { ...v, functions: v.functions.map((fn) => ({ ...fn, cfg: null })) }])));
  const bad = perFile['src/Render.hs'].functions.find((f) => f.name === 'Render.use');
  bad.calls.find((c) => c.hs && c.hs.status === 'typeclass').hs.candidates = 2;
  const proj = { diagnostics: [] };
  const cg = buildHaskellCallGraph(perFile, proj);
  assert.equal(proj.diagnostics.length, 1, 'exactly the one function is a hole');
  const d = proj.diagnostics[0];
  assert.equal(d.kind, 'call-graph-failure');
  assert.equal(d.file, 'src/Render.hs');
  assert.equal(d.function, 'Render.use');
  assert.equal(d.failure.stage, 'haskell-call-graph');
  assert.equal(d.failure.expected, 'an array of instance-method ids');
  assert.equal(d.failure.received, 'number');
  assert.ok(d.failure.stack.length >= 1 && /buildHaskellCallGraph|edgesOf/.test(d.failure.stack.join('\n')), 'the stack names the failing boundary');
  // the function is marked incomplete (so reachability treats its module as holding withheld code) and every other function keeps its edges
  assert.ok(cg.edges.some((e) => e.caller === bad.qid && e.reason === 'incomplete-lowering'));
  assert.ok(cg.functions.has(perFile['src/Lib.hs'].functions[0].qid));
  assert.ok(cg.edges.some((e) => e.caller !== bad.qid), 'the rest of the graph is built');
});

test('a backticked operator named like an inherited object property parses (the fixity table is read by own key only)', () => {
  const ir = buildHaskellIR({ 'A.hs': 'module A where\n\nf :: Int -> Int -> Int\nf a b = a `constructor` b\n\ng :: Int -> Int\ng x = x `toString` 2 `valueOf` 3\n\nconstructor :: Int -> Int -> Int\nconstructor a b = a + b\n' });
  assert.deepEqual(ir.diagnostics, []);
  assert.deepEqual(ir.perFile['A.hs'].functions.map((f) => f.name).filter((n) => !/<module>/.test(n)).sort(), ['A.constructor', 'A.f', 'A.g']);
});

test('two packages that declare the same module name are both analysed (the later file no longer replaces the earlier one)', () => {
  const util = (n) => `module Internal.Util (clamp${n}) where\n\nimport System.Process (callCommand)\n\nclamp${n} :: String -> IO ()\nclamp${n} x = callCommand ("echo " ++ x)\n`;
  const files = { 'packages/a/src/Internal/Util.hs': util(1), 'packages/b/src/Internal/Util.hs': util(2) };
  const ir = buildHaskellIR(files);
  assert.deepEqual(Object.keys(ir.perFile).sort(), Object.keys(files).sort());
  assert.ok(ir.perFile['packages/a/src/Internal/Util.hs'].functions.some((f) => f.name === 'Internal.Util.clamp1'));
  assert.equal(ir.modules.get('Internal.Util').file, 'packages/b/src/Internal/Util.hs', 'a lookup by the bare name still answers with the last file');
});

test('a function held in a record field resolves within its own constructor, and past the cap stays an indirect call', () => {
  // Two packages each declare a record named Ops with a field named run. An application of one package's field must not be lowered as the
  // other package's function: matched by bare name across the project, N packages reusing a name made every application lower N functions
  // (1,370 generated modules of this shape exhausted a 4 GB heap).
  const pkg = (m, fn, body) => `module ${m} (Ops(..), mk, use) where\n\ndata Ops = Ops { run :: String -> IO () }\n\n${fn} :: String -> IO ()\n${fn} s = ${body}\n\nmk :: Int -> Ops\nmk _ = Ops { run = ${fn} }\n\nuse :: Ops -> String -> IO ()\nuse ops s = run ops s\n`;
  const ir = buildHaskellIR({ 'a/src/A/Ops.hs': pkg('A.Ops', 'quiet', 'putStrLn s'), 'b/src/B/Ops.hs': pkg('B.Ops', 'loud', 'putStrLn (s ++ "!")') });
  const calleesOf = (name) => { const fn = [...ir.callGraph.functions.values()].find((f) => f.name === name); return ir.callGraph.edges.filter((e) => e.caller === fn.qid && e.callee).map((e) => ir.callGraph.functions.get(e.callee).name).sort(); };
  assert.deepEqual([...new Set(calleesOf('A.Ops.use'))], ['A.Ops.quiet']);
  assert.deepEqual([...new Set(calleesOf('B.Ops.use'))], ['B.Ops.loud']);
  // more constructions of one field than the cap: the application is left unresolved, with its reason, instead of lowering every candidate
  const many = Array.from({ length: 20 }, (_, i) => `f${i} :: String -> IO ()\nf${i} s = putStrLn (s ++ "${i}")\n\nmk${i} :: Int -> Ops\nmk${i} _ = Ops { run = f${i} }\n`).join('\n');
  const big = buildHaskellIR({ 'src/Many.hs': `module Many where\n\ndata Ops = Ops { run :: String -> IO () }\n\n${many}\nuse :: Ops -> String -> IO ()\nuse ops s = run ops s\n` });
  const use = big.perFile['src/Many.hs'].functions.find((f) => f.name === 'Many.use');
  assert.ok(use.calls.some((c) => c.callee === '<indirect>' && c.hs && c.hs.reason === 'field-applied'), 'unresolved and said so');
  assert.equal(big.callGraph.edges.filter((e) => e.caller === use.qid && e.callee).length, 0);
});

// ── P0-1 item 2: holes ──────────────────────────────────────────────────────

test('a manifest that cannot be read is named and the other manifests are still read', () => {
  const manifests = { 'a/a.cabal': cabal('a', ['A']), 'b/package.yaml': 'name: b\nlibrary: [unclosed\n  : : :\n' };
  const idx = exposedModuleIndex(manifests);
  assert.equal(idx.modules, null, 'the project answer stays unknown, never an empty set');
  assert.equal(idx.packages, 1, 'the readable manifest was read');
  assert.deepEqual(idx.failed.map((f) => [f.manifest, f.reason]), [['b/package.yaml', 'manifest-incomplete']]);
  assert.ok(idx.failed[0].detail && /yaml/i.test(idx.failed[0].detail), 'the parser\'s own diagnostic travels with the hole');
  const t = testComponentIndex(manifests);
  assert.deepEqual(t.failed.map((f) => f.manifest), ['b/package.yaml']);
});

test('P0-1 item 2: a broken manifest is a named hole in the coverage record and the rest of the project is analysed', async () => {
  const dir = project({
    'packages/a/a.cabal': cabal('a', ['Runner']),
    'packages/a/src/Runner.hs': VIOLATION_MODULE,
    'packages/b/package.yaml': 'name: b\nlibrary: [unclosed\n  : : :\n',
    'packages/b/src/B.hs': `module B (runB) where\n\nimport System.Process (callCommand)\n\nrunB :: String -> IO ()\nrunB name = callCommand ("ls " ++ name)\n`,
  });
  const scan = await scanDir(dir);
  const h = haskellOf(scan);
  const hole = h.holes.find((x) => x.kind === 'manifest');
  assert.ok(hole, `expected a manifest hole, got ${JSON.stringify(h.holes)}`);
  assert.equal(hole.file, 'packages/b/package.yaml');
  assert.equal(hole.reason, 'manifest-incomplete');
  assert.ok(scan.scanHealth.conditions.some((c) => /named holes/.test(c) && /packages\/b\/package\.yaml/.test(c)), 'the hole is a scan-health condition');
  assert.ok(scan.scanHealth.diagnostics.some((d) => d.kind === 'analysis-hole' && d.file === 'packages/b/package.yaml'), 'and a diagnostic');
  // every family still ran, and both packages' sources were analysed
  for (const id of ['hs-security-rules', 'hs-web', 'hs-llm', 'ir-taint']) assert.equal(familyOf(scan, id).status, 'executed', id);
  assert.equal(h.counts.files.completed, 2);
  const flagged = new Set(scan.findings.filter((f) => /\.hs$/.test(f.file || '') && f.severity !== 'info').map((f) => f.file));
  assert.ok(flagged.has('packages/a/src/Runner.hs'), 'the package with a good manifest is analysed');
  assert.ok(flagged.has('packages/b/src/B.hs'), 'the package whose manifest is broken is analysed too');
  assert.equal(h.byFile['packages/b/src/B.hs'].flowAnalysis, 'completed');
});

test('a module a rule family cannot finish is a hole; the family reports the other modules', () => {
  // The rules walk each file's IR. A file whose IR record is unreadable must not take the other files' findings with it.
  const files = { 'src/Good.hs': `module Good (digest) where\n\nimport Crypto.Hash.MD5 (hash)\nimport qualified Data.ByteString.Char8 as BC\n\ndigest :: String -> String\ndigest password = BC.unpack (hash (BC.pack password))\n`, 'src/Zed.hs': CLEAN_MODULE.replace('module Lib', 'module Zed') };
  const baseline = analyzeHaskellRules(files);
  assert.deepEqual(baseline.holes, []);
  assert.ok(baseline.findings.length >= 1, 'the weak-hash fixture is reported');
  const ir = buildHaskellIR(files);
  const saved = ir.perFile['src/Zed.hs'].imports;
  ir.perFile['src/Zed.hs'].imports = 7;   // the cached IR is shared: the next analyzer call reads this record
  try {
    const r = analyzeHaskellRules(files);
    assert.equal(r.holes.length, 1);
    assert.equal(r.holes[0].file, 'src/Zed.hs');
    assert.equal(r.holes[0].failure.stage, 'hs-security-rules');
    assert.ok(r.holes[0].failure.stack.length >= 1);
    assert.deepEqual(r.findings.map((f) => f.id).sort(), baseline.findings.map((f) => f.id).sort(), 'the other module\'s findings are unchanged');
  } finally { ir.perFile['src/Zed.hs'].imports = saved; }
});

// ── P0-1 item 3: the failure record ─────────────────────────────────────────

test('a failure record keeps the whole stack and no absolute host path', () => {
  const root = path.join(os.tmpdir(), 'some-project');
  let err;
  try { throw new BoundaryTypeError('stage-x', 'thing', 'an array', 5); } catch (e) { err = e; }
  err.stack += `\n    at scan (${path.join(root, 'src', 'App.hs')}:3:1)\n    at other (file://${path.join(os.homedir(), 'elsewhere', 'tool.js')}:9:9)`;
  err.message += ` while reading ${path.join(root, 'src', 'App.hs')}`;
  const f = describeFailure(err, { root, stage: 'ignored-when-the-error-names-one' });
  assert.equal(f.stage, 'stage-x');
  assert.equal(f.expected, 'an array');
  assert.equal(f.received, 'number');
  assert.ok(f.stack.length >= 3, 'frames are kept, not a truncated message');
  const text = JSON.stringify(f);
  assert.ok(!text.includes(os.homedir()), 'no home directory');
  assert.ok(!text.includes(root), 'no absolute scan root');
  assert.ok(f.message.endsWith('while reading src/App.hs'), f.message);
  assert.ok(f.stack.some((l) => l.includes('(src/App.hs:3:1)')), 'a path under the project is repository-relative');
  assert.ok(f.stack.some((l) => l.includes('<host>/tool.js:9:9')), 'a path elsewhere keeps its file name only');
  assert.ok(f.stack.some((l) => l.includes('<scanner>/')), 'a scanner frame is relative to the scanner');
  assert.equal(redactPaths('a </> b and x / y'), 'a </> b and x / y', 'operators are not paths');
});

// ── P0-1 items 3 and 4, P2-4: through the real command ──────────────────────

test('a forced family failure: banner first, stack in diagnostics, exit 2, and the old exit code with --allow-incomplete', () => {
  const dir = project(CLEAN_PROJECT);
  const ok = cli(['scan', '.', '--no-state', '--format', 'json'], { cwd: dir });
  assert.equal(ok.status, 0, `a clean, complete scan exits 0: ${ok.stderr.slice(-400)}`);
  const okReport = JSON.parse(ok.stdout);
  assert.equal(okReport.scanIncomplete, false);
  assert.equal(okReport.decisions.completeness.ok, true);

  const env = { AGENTIC_SECURITY_FAULT_INJECT: 'hs-web' };
  const r = cli(['scan', '.', '--no-state', '--format', 'json'], { cwd: dir, env });
  assert.equal(r.status, INCOMPLETE_EXIT_CODE, `exit code 2 for an incomplete scan with no findings: ${r.stderr.slice(-400)}`);
  assert.match(r.stderr, /\[scan\] Scan incomplete: Haskell rule family hs-web failed/);
  const report = JSON.parse(r.stdout);
  assert.equal(report.scanIncomplete, true);
  assert.equal(report.completeness.status, 'incomplete');
  assert.equal(report.completeness.reasons[0].kind, 'rule-family-failed');
  assert.deepEqual(report.decisions.severity, { ok: true, exitCode: 0, reason: 'no finding at or above the gating severity' });
  assert.equal(report.decisions.completeness.ok, false);
  assert.equal(report.decisions.completeness.enforced, true);
  assert.equal(report.decisions.exitCode, 2);
  // the stack is in the diagnostics: frames, not a 120-character message, and nothing absolute
  const d = report.scanHealth.diagnostics.find((x) => x.kind === 'rule-family-failure');
  assert.equal(d.family, 'hs-web');
  assert.equal(d.stage, 'hs-web');
  assert.equal(d.expected, 'a completed rule family');
  assert.equal(d.received, 'undefined');
  assert.ok(d.stack.length >= 3, `a full stack, got ${d.stack.length} frame(s)`);
  assert.ok(d.stack.every((l) => /^at /.test(l)));
  assert.ok(d.stack.some((l) => l.includes('<scanner>/src/engine.js')), 'frames are relative to the scanner');
  // COV-01: each family's outcome is independent
  const fam = Object.fromEntries(report.scanHealth.languageCoverage.haskell.ruleFamilies.map((f) => [f.id, f]));
  assert.match(fam['hs-web'].status, /^failed:/);
  assert.ok(fam['hs-web'].failure.stack.length >= 3);
  for (const id of ['hs-security-rules', 'hs-llm', 'ir-taint', 'hs-sca']) assert.equal(fam[id].status, 'executed', id);
  // no absolute path anywhere in the report
  assert.ok(!r.stdout.includes(fs.realpathSync(dir)) && !r.stdout.includes(dir), 'the scan root is not in the report');
  assert.ok(!r.stdout.includes(os.homedir()), 'the home directory is not in the report');

  const allowed = cli(['scan', '.', '--no-state', '--allow-incomplete', '--format', 'json'], { cwd: dir, env });
  assert.equal(allowed.status, 0, 'with --allow-incomplete the exit code is the severity decision alone');
  const allowedReport = JSON.parse(allowed.stdout);
  assert.equal(allowedReport.scanIncomplete, true, 'the flag does not change what is reported');
  assert.equal(allowedReport.decisions.completeness.enforced, false);

  // the first screen of the default human form, through the command
  const ship = cli(['scan', '.', '--no-state', '--format', 'ship'], { cwd: dir, env });
  assert.equal(ship.status, INCOMPLETE_EXIT_CODE, 'ship: exit code');
  assert.ok(ship.stdout.search(/scan incomplete/i) >= 0 && ship.stdout.search(/scan incomplete/i) < ship.stdout.search(/Safe to deploy|Not safe to deploy|cannot confirm/i), 'ship: the banner comes before the verdict');
});

test('every report form with a first screen opens with the banner and the reason', async () => {
  const dir = project(CLEAN_PROJECT);
  const scan = await withEnv({ AGENTIC_SECURITY_FAULT_INJECT: 'hs-web' }, () => scanDir(dir));
  assert.equal(scan.scanHealth.completeness.status, 'incomplete');
  const forms = { ship: toShipVerdict(scan, { color: false }), cli: toCLI(scan, { color: false }), summary: toSummary(scan, { color: false }), markdown: toMarkdown(scan, {}), pro: toProTable(scan, { color: false }) };
  for (const [format, text] of Object.entries(forms)) {
    const at = text.search(/scan incomplete/i);
    assert.ok(at >= 0, `${format}: the banner is printed`);
    assert.match(text.slice(at, at + 2000), /hs-web failed/, `${format}: with the reason`);
    const summary = text.search(/Safe to deploy|Not safe to deploy|cannot confirm|finding\(s\) across|\*\*Files scanned/i);
    assert.ok(summary < 0 || at < summary, `${format}: the banner comes before the summary`);
  }
  const html = toHTML(scan, {});
  assert.ok(html.indexOf('id="scan-incomplete"') > 0 && html.indexOf('id="scan-incomplete"') < html.indexOf('<header>'), 'the HTML banner is above the header');
  assert.match(html, /Scan incomplete<\/div>/);
  assert.match(html, /&lt;scanner&gt;\/src\/engine\.js/, 'the stack is in the HTML diagnostics');
  const sarif = toSARIF(scan, {});
  assert.equal(sarif.runs[0].invocations[0].properties.scanCompleteness.status, 'incomplete');
  const json = toJSON(scan, {});
  assert.equal(json.scanIncomplete, true);
  // a complete scan of the same project prints no banner in any form
  const ok = await scanDir(dir);
  assert.equal(scanIncompleteBanner(ok), null);
  for (const text of [toShipVerdict(ok, { color: false }), toCLI(ok, { color: false }), toSummary(ok, { color: false }), toMarkdown(ok, {}), toHTML(ok, {})]) assert.ok(!/SCAN INCOMPLETE|Scan incomplete\.|id="scan-incomplete"/.test(text));
});

test('two families failing do not hide that the others ran, and a higher severity code is never lowered', () => {
  const dir = project(VIOLATION_PROJECT);
  const plain = cli(['scan', '.', '--no-state', '--format', 'json'], { cwd: dir });
  const sevCode = plain.status;
  assert.ok(sevCode >= 2, `the fixture has a high or critical finding (exit ${sevCode})`);
  const env = { AGENTIC_SECURITY_FAULT_INJECT: 'hs-web,hs-security-rules' };
  const r = cli(['scan', '.', '--no-state', '--format', 'json'], { cwd: dir, env });
  assert.equal(r.status, Math.max(sevCode, INCOMPLETE_EXIT_CODE), 'the exit code is the higher of the two decisions');
  const report = JSON.parse(r.stdout);
  const fam = Object.fromEntries(report.scanHealth.languageCoverage.haskell.ruleFamilies.map((f) => [f.id, f.status]));
  assert.match(fam['hs-web'], /^failed:/);
  assert.match(fam['hs-security-rules'], /^failed:/);
  assert.equal(fam['hs-llm'], 'executed');
  assert.equal(fam['ir-taint'], 'executed');
  assert.equal(report.completeness.reasons.filter((x) => x.kind === 'rule-family-failed').length, 2);
  assert.equal(report.scanHealth.diagnostics.filter((x) => x.kind === 'rule-family-failure').length, 2);
  assert.ok(report.findings.some((f) => /Runner\.hs$/.test(f.file || '')), 'the taint finding from the family that ran is still reported');
  const allowed = cli(['scan', '.', '--no-state', '--allow-incomplete', '--format', 'json'], { cwd: dir, env });
  assert.equal(allowed.status, sevCode, '--allow-incomplete leaves the severity code as it was');
});

test('P2-4: deep-analysis diagnostics are not findings, and no report carries the scan root', async () => {
  const dir = project(VIOLATION_PROJECT);
  const isPseudo = (f) => /^\((?:deep|lineage)-engine\)$/.test(String(f.file || ''));
  // a function limit of one, and a time budget already spent
  const limited = await withEnv({ AGENTIC_SECURITY_DEEP_FN_LIMIT: '1', AGENTIC_SECURITY_DEEP_TIMEOUT_MS: '-1' }, () => scanDir(dir));
  assert.deepEqual(limited.findings.filter(isPseudo), [], 'no finding has the deep-engine pseudo-file');
  const ids = limited.scanHealth.diagnostics.map((d) => d.id);
  assert.ok(ids.includes('ir-taint-timeout'), `the budget notice is a diagnostic: ${ids}`);
  const b = limited.scanHealth.deepAnalysis.budget;
  assert.equal(b.phase, 'deep-analysis');
  assert.equal(b.timeBudgetMs, -1);
  assert.equal(b.functionLimit, 1);
  assert.equal(b.functionLimitSource, 'AGENTIC_SECURITY_DEEP_FN_LIMIT');
  assert.equal(b.status, 'partial');
  assert.equal(b.functionsEligible, b.functionsProcessed + b.functionsUnprocessed);
  assert.ok(b.functionsUnprocessed >= 1);
  for (const k of ['elapsedMs', 'programModelMs', 'cancellationDelayMs', 'cleanupMs', 'coveragePct']) assert.equal(typeof b[k], 'number', k);
  assert.equal(limited.scanHealth.status, 'partial', 'a spent budget is a scan-health condition');
  // the function limit alone
  const capped = await withEnv({ AGENTIC_SECURITY_DEEP_FN_LIMIT: '1', AGENTIC_SECURITY_DEEP_TIMEOUT_MS: undefined }, () => scanDir(dir));
  assert.deepEqual(capped.findings.filter(isPseudo), []);
  const cd = capped.scanHealth.diagnostics.find((d) => d.id === 'ir-taint-fn-limit');
  assert.ok(cd && /of \d+ functions \(\d+(?:\.\d+)?%\), chosen by reachability from entry points/.test(cd.message), cd && cd.message);
  assert.equal(capped.scanHealth.deepAnalysis.budget.stopReason, 'function-limit');
  assert.equal(capped.scanHealth.deepAnalysis.budget.selection, 'entry-point-reachability');
  // every report form, with the scan root and the home directory searched for
  const abs = [dir, fs.realpathSync(dir), os.homedir()];
  for (const [name, text] of [['json', JSON.stringify(toJSON(limited, {}))], ['sarif', JSON.stringify(toSARIF(limited, {}))], ['html', toHTML(limited, {})], ['cli', toCLI(limited, { color: false })], ['markdown', toMarkdown(limited, {})]]) {
    for (const a of abs) assert.ok(!text.includes(a), `${name} report contains an absolute path (${a === os.homedir() ? 'home directory' : 'scan root'})`);
    assert.ok(!text.includes('(deep-engine)'), `${name} report has no deep-engine pseudo-file`);
  }
});

test('P2-4: deep analysis skipped in CI is a diagnostic with the same id, not a finding', async () => {
  const dir = project({ 'app.js': 'const cp = require("child_process");\nmodule.exports = (req, res) => { cp.exec("ls " + req.query.dir); res.end(); };\n', 'package.json': '{"name":"x","version":"1.0.0"}' });
  // ci-parity-exempt: the subject of this case is the skip path, so deep mode is enabled without the in-CI opt-in on purpose.
  const scan = await withEnv({ CI: '1', AGENTIC_SECURITY_DEEP: '1', AGENTIC_SECURITY_DEEP_IN_CI: undefined }, () => scanDir(dir, { deep: true }));
  assert.deepEqual(scan.findings.filter((f) => f.id === 'ir-taint-ci-skipped' || f.file === '(deep-engine)'), []);
  const d = scan.scanHealth.diagnostics.find((x) => x.id === 'ir-taint-ci-skipped');
  assert.ok(d && /AGENTIC_SECURITY_DEEP_IN_CI=1/.test(d.message));
  assert.equal(scan.scanHealth.deepAnalysis.enabled, false);
});

// ── COV-01: counts ──────────────────────────────────────────────────────────

test('COV-01: file and function counts reconcile, and a parse-only file is counted on its own', async () => {
  const dir = project({ ...CLEAN_PROJECT, 'src/Notes.lhs': '> module Notes where\n>\n> note :: Int\n> note = 1\n', 'src/Broken.hs': 'module Broken where\n\nok :: Int\nok = 1\n\nbad :: Int\nbad = (((\n' });
  const scan = await scanDir(dir);
  const c = haskellOf(scan).counts;
  assert.equal(c.files.eligible, 2, 'two eligible .hs files');
  assert.equal(c.files.parseOnly, 1, 'the literate file is parse-only and counted separately');
  assert.equal(c.files.completed + c.files.unresolved + c.files.failed + c.files.timedOut + c.files.notRun, c.files.eligible, 'every eligible file is in exactly one bucket');
  assert.equal(c.files.completed, 1);
  assert.equal(c.files.unresolved, 1, 'the file with a withheld declaration is unresolved, not completed');
  const f = c.functions;
  assert.equal(f.completed + f.unresolved + f.failed + f.timedOut + f.notRun, f.eligible, 'every discovered function is in exactly one bucket');
  assert.equal(f.excluded, null, 'functions of files never read are unknown, not zero');
  const off = await scanDir(dir, { deep: false });
  const oc = haskellOf(off).counts.files;
  assert.equal(oc.notRun, 2);
  assert.equal(oc.completed, 0);
  assert.equal(off.scanHealth.completeness.status, 'incomplete', 'with the data-flow layer off, semantic coverage is 0% of a major language');
  assert.equal(off.scanHealth.completeness.reasons[0].kind, 'semantic-coverage-below-threshold');
});

// ── the completeness decision ───────────────────────────────────────────────

const coverage = ({ eligible = 10, semantic = 1, families = {} } = {}) => ({
  languageCoverage: { haskell: { present: true, totals: { eligible, eligibleHs: eligible }, stages: { semantic: { rate: semantic } },
    ruleFamilies: ['hs-security-rules', 'hs-web', 'hs-llm', 'ir-taint', 'hs-sca'].map((id) => (families[id] ? { id, ran: false, status: `failed:${families[id]}`, failure: { message: families[id], stack: ['at x (<scanner>/a.js:1:1)'] } } : { id, ran: true, status: 'executed' })) } },
});
const filesOf = (n) => Array.from({ length: n }, (_, i) => `f${i}.hs`);

test('the completeness decision: a failed family or semantic coverage under 90% of a major language', () => {
  assert.equal(evaluateScanCompleteness({ scanHealth: coverage(), files: filesOf(10) }).status, 'complete');
  const failed = evaluateScanCompleteness({ scanHealth: coverage({ families: { 'hs-web': 'boom' } }), files: filesOf(10) });
  assert.equal(failed.status, 'incomplete');
  assert.match(failed.headline, /^Scan incomplete: Haskell rule family hs-web failed: boom/);
  const low = evaluateScanCompleteness({ scanHealth: coverage({ semantic: 0.899 }), files: filesOf(10) });
  assert.equal(low.status, 'incomplete');
  assert.equal(low.reasons[0].kind, 'semantic-coverage-below-threshold');
  assert.equal(evaluateScanCompleteness({ scanHealth: coverage({ semantic: 0.9 }), files: filesOf(10) }).status, 'complete', 'exactly 90% meets the threshold');
  // a language at or under 20% of the scanned source does not decide the scan
  const minor = evaluateScanCompleteness({ scanHealth: coverage({ eligible: 2, semantic: 0, families: { 'hs-web': 'boom' } }), files: filesOf(10) });
  assert.equal(minor.status, 'complete');
  assert.equal(minor.languages[0].major, false);
  assert.equal(evaluateScanCompleteness({ scanHealth: coverage({ eligible: 3, semantic: 0 }), files: filesOf(10) }).status, 'incomplete', 'over 20% is major');
  // an unknown share is treated as major, and no coverage record means nothing was judged
  assert.equal(evaluateScanCompleteness({ scanHealth: coverage({ semantic: 0 }) }).status, 'incomplete');
  const none = evaluateScanCompleteness({ scanHealth: { languageCoverage: null }, files: filesOf(3) });
  assert.equal(none.status, 'complete');
  assert.deepEqual(none.evaluated, []);
});

test('combining the decisions: completeness raises to 2, never lowers, and --allow-incomplete restores the severity code', () => {
  const incomplete = { status: 'incomplete', reasons: [{ detail: 'r1' }, { detail: 'r2' }] };
  const complete = { status: 'complete', reasons: [] };
  for (const sev of [0, 1, 2, 3]) {
    assert.equal(combineDecisions({ severityCode: sev, completeness: complete }).exitCode, sev);
    assert.equal(combineDecisions({ severityCode: sev, completeness: incomplete }).exitCode, Math.max(sev, 2));
    assert.equal(combineDecisions({ severityCode: sev, completeness: incomplete, allowIncomplete: true }).exitCode, sev);
  }
  const d = combineDecisions({ severityCode: 3, completeness: incomplete });
  assert.equal(d.severity.ok, false);
  assert.equal(d.completeness.ok, false);
  assert.equal(d.completeness.reason, 'r1; r2');
  assert.equal(combineDecisions({ severityCode: 0, completeness: null }).completeness.status, 'not-reported');
});

test('strict assurance fails on a scan with a failed family; the banner reads the same decision', () => {
  const lc = coverage({ families: { 'hs-web': 'boom' } }).languageCoverage;
  lc.conditions = ['Haskell coverage: rule family hs-web did not run (failed:boom)'];
  let health = computeScanHealth({ languageCoverage: { ...lc, totals: null, byKind: null } });
  health = { ...health, completeness: evaluateScanCompleteness({ scanHealth: health, files: filesOf(10) }) };
  assert.equal(health.status, 'partial');
  assert.equal(evaluateAssuranceMode('strict', health, []).ok, false, 'strict fails with zero findings');
  assert.equal(evaluateAssuranceMode('standard', health, []).ok, true, 'standard reports and does not gate');
  assert.ok(health.diagnostics.some((d) => d.kind === 'rule-family-failure' && d.family === 'hs-web' && d.stack.length === 1));
  const scan = { findings: [], secrets: [], supplyChain: [], logicVulns: [], filesScanned: 10, scanHealth: health };
  const b = scanIncompleteBanner(scan);
  assert.equal(b.title, 'Scan incomplete');
  assert.deepEqual(b.reasons, ['Haskell rule family hs-web failed: boom']);
  assert.equal(b.failures[0].family, 'hs-web');
  assert.equal(scanIncompleteBanner({ scanHealth: { completeness: { status: 'complete', reasons: [] } } }), null, 'a complete scan prints no banner');
});

// ── COV-03: the two CI decisions, through the ci command ────────────────────

const decisionsOf = (stderr) => ({
  severity: (/\[ci\] severity decision: (\w+)/.exec(stderr) || [])[1],
  completeness: (/\[ci\] completeness decision: ([\w ,-]+?)(?: \(|\n|$)/.exec(stderr) || [])[1],
  completenessReason: (/\[ci\] completeness decision: [^\n]*\(Scan incomplete: ([^\n]*)\)/.exec(stderr) || [])[1] || null,
  severityReason: (/\[ci\] severity decision: \w+ \(([^\n]*)\)/.exec(stderr) || [])[1] || null,
});
const FAULT = { AGENTIC_SECURITY_FAULT_INJECT: 'hs-web' };

test('COV-03: complete and clean passes both decisions (Git checkout)', () => {
  const dir = project(CLEAN_PROJECT, { git: true });
  const r = cli(['ci', '.', '--no-state', '--fail-on', 'high'], { cwd: dir });
  const d = decisionsOf(r.stderr);
  assert.equal(r.status, 0, r.stderr.slice(-600));
  assert.equal(d.severity, 'pass');
  assert.equal(d.completeness, 'pass');
  assert.equal(d.completenessReason, null);
});

test('COV-03: partial and clean fails completeness alone (directory with no Git history)', () => {
  const dir = project(CLEAN_PROJECT);
  assert.ok(!fs.existsSync(path.join(dir, '.git')));
  const r = cli(['ci', '.', '--no-state', '--fail-on', 'high'], { cwd: dir, env: FAULT });
  const d = decisionsOf(r.stderr);
  assert.equal(r.status, 2, r.stderr.slice(-600));
  assert.equal(d.severity, 'pass');
  assert.match(d.severityReason, /no finding at or above --fail-on high/);
  assert.equal(d.completeness, 'FAIL');
  assert.match(d.completenessReason, /Haskell rule family hs-web failed/);
  const allowed = cli(['ci', '.', '--no-state', '--fail-on', 'high', '--allow-incomplete'], { cwd: dir, env: FAULT });
  assert.equal(allowed.status, 0, '--allow-incomplete restores the old exit code');
  assert.match(allowed.stderr, /completeness decision: incomplete, allowed by --allow-incomplete/);
  // strict assurance fails on it with or without the flag
  for (const extra of [[], ['--allow-incomplete']]) {
    const strict = cli(['ci', '.', '--no-state', '--fail-on', 'high', '--assurance', 'strict', ...extra], { cwd: dir, env: FAULT });
    assert.equal(strict.status, 1, `strict ${extra.join(' ')}: ${strict.stderr.slice(-300)}`);
    assert.match(strict.stderr, /assurance gate FAILED \(mode=strict\)/);
  }
});

test('COV-03: complete with a policy violation fails severity alone', () => {
  const dir = project(VIOLATION_PROJECT);
  const r = cli(['ci', '.', '--no-state', '--fail-on', 'high'], { cwd: dir });
  const d = decisionsOf(r.stderr);
  assert.equal(r.status, 1, r.stderr.slice(-600));
  assert.equal(d.severity, 'FAIL');
  assert.match(d.severityReason, /findings at or above --fail-on high/);
  assert.equal(d.completeness, 'pass');
  assert.equal(d.completenessReason, null);
});

test('COV-03: partial with a violation records both failures (Git checkout)', () => {
  const dir = project(VIOLATION_PROJECT, { git: true });
  const r = cli(['ci', '.', '--no-state', '--fail-on', 'high'], { cwd: dir, env: FAULT });
  const d = decisionsOf(r.stderr);
  assert.equal(r.status, 2, r.stderr.slice(-600));
  assert.equal(d.severity, 'FAIL');
  assert.match(d.severityReason, /findings at or above --fail-on high/);
  assert.equal(d.completeness, 'FAIL');
  assert.match(d.completenessReason, /Haskell rule family hs-web failed/);
  const allowed = cli(['ci', '.', '--no-state', '--fail-on', 'high', '--allow-incomplete'], { cwd: dir, env: FAULT });
  assert.equal(allowed.status, 1, 'with --allow-incomplete the severity decision still fails the build');
});

test('COV-03: the scan artifact publishes scan health, its conditions, per-language coverage and the deep-analysis record', async () => {
  const scan = await scanDir(project(VIOLATION_PROJECT));
  const j = JSON.parse(JSON.stringify(toJSON(scan, {})));
  assert.ok(['complete', 'partial'].includes(j.scanHealth.status));
  assert.ok(Array.isArray(j.scanHealth.conditions));
  assert.ok(Array.isArray(j.scanHealth.diagnostics));
  assert.ok(j.scanHealth.languageCoverage.haskell.counts.files.eligible >= 1);
  assert.equal(j.scanHealth.deepAnalysis.budget.phase, 'deep-analysis');
  assert.equal(j.scanHealth.deepAnalysis.budget.status, 'complete');
  assert.equal(j.completeness.status, 'complete');
  assert.equal(j.scanIncomplete, false);
});

// ── COV-02: the deep-analysis limits, with a controllable clock ─────────────

function jsProject(n) {
  // n handlers, each with its own command-injection flow, plus one helper nothing calls
  const lines = ['const cp = require("child_process");'];
  for (let i = 0; i < n; i++) lines.push(`function handler${String(i).padStart(2, '0')}(req, res) { cp.exec("ls " + req.query.d${i}); res.end(); }`);
  lines.push(`module.exports = { ${Array.from({ length: n }, (_, i) => `handler${String(i).padStart(2, '0')}`).join(', ')} };`);
  return buildProjectIR({ 'app.js': lines.join('\n') + '\n' });
}

test('COV-02: a control run with enough budget processes every eligible function exactly once', () => {
  const { perFile, callGraph } = jsProject(6);
  const seen = [];
  const findings = runDeepAnalysis(perFile, callGraph, { fnLimit: 5000, deadlineMs: Infinity, onFunction: (q) => seen.push(q) });
  const b = findings.budgetRecord;
  assert.equal(seen.length, callGraph.functions.size, 'every function in the call graph was scheduled');
  assert.equal(new Set(seen).size, seen.length, 'and none twice');
  assert.deepEqual([...seen].sort(), [...callGraph.functions.keys()].sort());
  assert.equal(b.status, 'complete');
  assert.equal(b.stopReason, null);
  assert.equal(b.functionsEligible, callGraph.functions.size);
  assert.equal(b.functionsProcessed, callGraph.functions.size);
  assert.equal(b.functionsUnprocessed, 0);
  assert.equal(b.coveragePct, 100);
  assert.equal(b.cancellationDelayMs, 0);
  assert.deepEqual(findings.analysisIncomplete.filter((x) => ['deadline', 'function-limit'].includes(x.reason)), []);
  assert.ok(b.phases.some((p) => p.phase === 'taint-engine'));
});

test('COV-02: at the deadline no new function is scheduled, completed work is kept and the stop is recorded', () => {
  const { perFile, callGraph } = jsProject(6);
  const full = runDeepAnalysis(perFile, callGraph, { fnLimit: 5000, deadlineMs: Infinity });
  assert.ok(full.length >= 6, 'the control run reports a flow in every handler');
  // A clock the test drives: it stands still until three functions have been scheduled, then jumps 1.5 s past the deadline.
  let t = 1000; const deadline = 5000;
  const seen = [];
  const partial = runDeepAnalysis(perFile, callGraph, { fnLimit: 5000, deadlineMs: deadline, now: () => t, onFunction: (q) => { seen.push(q); if (seen.length === 3) t = deadline + 1500; } });
  const b = partial.budgetRecord;
  assert.equal(seen.length, 3, 'nothing was scheduled after the deadline');
  assert.equal(b.status, 'partial');
  assert.equal(b.stopReason, 'deadline');
  assert.equal(b.deadlineHit, true);
  assert.equal(b.functionsProcessed, 3);
  assert.equal(b.functionsUnprocessed, callGraph.functions.size - 3);
  assert.equal(b.functionsEligible, callGraph.functions.size);
  assert.ok(b.cancellationDelayMs <= 5000, `stopped within the five second grace period (${b.cancellationDelayMs} ms)`);
  assert.equal(b.cancellationDelayMs, 1500, 'the delay is measured from the deadline');
  assert.equal(typeof b.cleanupMs, 'number', 'cleanup is recorded apart from the delay');
  assert.ok(partial.analysisIncomplete.some((x) => x.reason === 'deadline'), 'the result says it is incomplete');
  // completed work is preserved: every flow in a function analysed before the deadline is still reported
  const key = (f) => `${f.file}:${f.line}:${f.cwe}`;
  const done = new Set(seen);
  const expected = full.filter((f) => done.has(f._funcQid)).map(key).sort();
  const got = partial.filter((f) => done.has(f._funcQid)).map(key).sort();
  assert.ok(expected.length >= 1, 'the functions analysed before the stop hold at least one flow');
  assert.deepEqual(got, expected);
});

test('COV-02: a deadline already passed skips the passes around the engine and schedules nothing', () => {
  const { perFile, callGraph } = jsProject(4);
  const seen = [];
  const r = runDeepAnalysis(perFile, callGraph, { fnLimit: 5000, deadlineMs: 10, now: () => 1000, onFunction: (q) => seen.push(q) });
  assert.equal(seen.length, 0);
  assert.equal(r.budgetRecord.status, 'partial');
  assert.equal(r.budgetRecord.stopReason, 'deadline');
  assert.equal(r.budgetRecord.functionsUnprocessed, callGraph.functions.size);
  assert.ok((r.budgetRecord.skippedPhases || []).some((p) => p.phase === 'path-feasibility' && p.reason === 'deadline'));
});

test('COV-02 / P2-4: under the function limit the functions nearest the entry points are analysed, and the share is reported', () => {
  const fn = (qid, extra = {}) => ({ qid, name: qid.split('::')[1], ...extra });
  const fns = [fn('a.js::aaa_unreached_cycle1'), fn('a.js::aab_unreached_cycle2'), fn('a.js::helper'), fn('a.js::deep'), fn('a.js::zz_handler', { paramAnnotations: [{ name: 'req' }] }), fn('a.js::orphan')];
  const edge = (caller, callee) => ({ caller: `a.js::${caller}`, callee: `a.js::${callee}` });
  const cg = { edges: [edge('zz_handler', 'helper'), edge('helper', 'deep'), edge('aaa_unreached_cycle1', 'aab_unreached_cycle2'), edge('aab_unreached_cycle2', 'aaa_unreached_cycle1')] };
  const pick = (n) => selectFunctionsByEntryReachability(fns, cg, n).selected.map((f) => f.name);
  assert.deepEqual(pick(1), ['zz_handler'], 'the entry point first, not the first name in the alphabet');
  assert.deepEqual(pick(2).sort(), ['helper', 'zz_handler']);
  assert.deepEqual(pick(3).sort(), ['deep', 'helper', 'zz_handler']);
  assert.deepEqual(pick(4).sort(), ['deep', 'helper', 'orphan', 'zz_handler'], 'then a function nothing calls');
  assert.deepEqual(pick(5).sort(), ['aaa_unreached_cycle1', 'deep', 'helper', 'orphan', 'zz_handler'], 'a cycle nothing enters fills the remainder in name order');
  assert.equal(selectFunctionsByEntryReachability(fns, cg, 6).strategy, 'all');
  assert.deepEqual(pick(3), pick(3), 'deterministic');
  // through the engine: the record carries the limit, the share and the strategy, and nothing is a finding
  const { perFile, callGraph } = jsProject(6);
  const seen = [];
  const r = runDeepAnalysis(perFile, callGraph, { fnLimit: 2, deadlineMs: Infinity, onFunction: (q) => seen.push(q) });
  const b = r.budgetRecord;
  assert.equal(seen.length, 2);
  assert.equal(b.stopReason, 'function-limit');
  assert.equal(b.status, 'partial');
  assert.equal(b.functionLimit, 2);
  assert.equal(b.selection, 'entry-point-reachability');
  assert.equal(b.functionsUnprocessed, callGraph.functions.size - 2);
  assert.equal(b.coveragePct, Math.round((2 / callGraph.functions.size) * 1000) / 10);
  assert.deepEqual(r.filter((f) => f.file === '(deep-engine)'), []);
  assert.ok(r.analysisIncomplete.some((x) => x.reason === 'function-limit'));
});

test('the coverage record lists a rule family hole and a failed project IR without turning them into an empty result', () => {
  const files = { 'a.cabal': cabal('a', ['A']), 'src/A.hs': CLEAN_MODULE.replace('module Lib', 'module A') };
  const parses = new Map([['src/A.hs', { status: 'parsed', functions: [{}], boundaries: [], errors: [] }]]);
  const failure = describeFailure(new BoundaryTypeError('haskell-call-graph', 'call.hs.candidates', 'an array', 3), { stage: 'haskell-project-ir' });
  const c = buildHaskellCoverage({
    files, parses, ir: null, deepEnabled: true, irFailure: failure,
    ruleRuns: { 'hs-security-rules': { ran: true, findings: 0, holes: [{ kind: 'module', file: 'src/A.hs', failure: { stage: 'hs-security-rules', message: 'x is not a function', stack: ['at y (<scanner>/z.js:1:1)'] } }] }, 'hs-web': { ran: false, failed: 'boom', failure }, 'hs-llm': { ran: true, findings: 0 }, 'ir-taint': { ran: false, failed: failure.message, failure }, 'hs-sca': { ran: true } },
  });
  assert.equal(c.capability.status, 'incomplete');
  assert.deepEqual(c.holes.map((h) => [h.kind, h.family, h.file]).sort(), [['module', 'hs-security-rules', 'src/A.hs'], ['project', 'ir-taint', null]].sort());
  assert.equal(c.ruleFamilies.find((f) => f.id === 'hs-security-rules').holes, 1);
  assert.equal(c.ruleFamilies.find((f) => f.id === 'hs-web').failure.received, 'number');
  assert.equal(c.ruleFamilies.find((f) => f.id === 'hs-llm').status, 'executed');
  assert.equal(c.counts.files.failed, 1, 'a file that is not in the graph is failed, not completed');
  assert.equal(c.counts.files.completed, 0);
  assert.ok(c.capability.reasons.some((r) => /named holes/.test(r)));
});
