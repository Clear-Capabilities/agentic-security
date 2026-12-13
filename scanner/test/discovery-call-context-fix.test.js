// Call context for the refutation panel (call-context.js) and checked fix proposals (fix-proposal.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildProjectIR } from '../src/ir/index.js';
import { makeCallContext, callContextSection } from '../src/discovery/call-context.js';
import { buildRefutePrompt, disproveCandidate } from '../src/discovery/disprove.js';
import { proposeFix, functionAt, functionExtent } from '../src/discovery/fix-proposal.js';
import { enumerateUnits } from '../src/discovery/units.js';

const STORE = [
  `import * as path from 'path';`,                                  // 1
  `import * as fs from 'fs';`,                                      // 2
  `export class Store {`,                                           // 3
  `  constructor(root) { this.root = root; }`,                      // 4
  `  async put(name, data) {`,                                      // 5
  `    checkName(name);`,                                           // 6
  `    await this._write(name, data);`,                             // 7
  `  }`,                                                            // 8
  `  async _write(name, data) {`,                                   // 9
  `    const full = path.join(this.root, name);`,                   // 10
  `    fs.writeFileSync(full, data);`,                              // 11
  `  }`,                                                            // 12
  `  async delete(name) {`,                                         // 13
  `    const full = path.join(this.root, name);`,                   // 14
  `    fs.rmSync(full, { recursive: true });`,                      // 15
  `  }`,                                                            // 16
  `}`,                                                              // 17
  `export function checkName(name) {`,                              // 18
  `  if (name.includes('/') || name.includes('..')) throw new Error('bad name');`, // 19
  `}`,                                                              // 20
  ``,
].join('\n');
const API = [
  `import { Store } from './store.js';`,                            // 1
  `const cache = new Map();`,                                       // 2
  `export async function remove(req) {`,                            // 3
  `  const storage = new Store('/data');`,                          // 4
  `  cache.delete(req.body.name);`,                                 // 5
  `  return storage.delete(req.body.name);`,                        // 6
  `}`,                                                              // 7
  ``,
].join('\n');
const FILES = { 'src/store.js': STORE, 'src/api.js': API, 'test/store.test.js': `import { Store } from '../src/store.js';\nit('x', () => new Store('/t')._write('a', 'b'));\n` };

test('the panel is shown the place that calls the cited function, with the check made before the call', () => {
  const { callGraph } = buildProjectIR(FILES);
  const cc = makeCallContext({ callGraph, fileContents: FILES })({ file: 'src/store.js', line: 10 });
  assert.equal(cc.function, '_write');
  assert.equal(cc.sitesShown, 1, 'the product call site; the test file is left out when product code calls the function');
  const text = cc.sections.join('\n');
  assert.match(text, /CALL SITE[^\n]*src\/store\.js:7, inside put/);
  assert.match(text, /6\|\s+checkName\(name\);/);
  assert.doesNotMatch(text, /store\.test\.js/);
  assert.match(text, /CALLED BY THE CALLER BEFORE THE CALL[^\n]*checkName in src\/store\.js/, 'the body of the check the caller runs is shown, so a voter can read what it covers');
  assert.match(text, /19\|\s+if \(name\.includes\('\/'\)/);
  const prompt = buildRefutePrompt({ title: 't', file: 'src/store.js', line: 10, rationale: 'r' }, 'sanitization', null, { from: 9, to: 12, text: STORE.split('\n').slice(8, 12) }, cc);
  assert.match(prompt, /CALL CONTEXT for _write/);
  assert.match(prompt, /A check at only some call sites refutes nothing/);
  assert.match(prompt, /a library's public function\) is reachable without these callers/);
});

test('a common method name is searched only as a method of its class', () => {
  const { callGraph } = buildProjectIR(FILES);
  const cc = makeCallContext({ callGraph, fileContents: FILES })({ file: 'src/store.js', line: 14 });
  assert.equal(cc.function, 'delete');
  const text = cc.sections.join('\n');
  assert.match(text, /src\/api\.js:6/, '`storage.delete(` is a call of Store.delete');
  assert.doesNotMatch(text, /CALL SITE[^\n]*src\/api\.js:5\b/, '`cache.delete(` is another delete');
});

test('with no caller to show, the prompt says so and tells the voter not to assume one checks', () => {
  const files = { 'a.js': 'export function lonely(x) {\n  return eval(x);\n}\n' };
  const cc = makeCallContext({ callGraph: buildProjectIR(files).callGraph, fileContents: files })({ file: 'a.js', line: 2 });
  assert.equal(cc.sections.length, 0);
  assert.match(callContextSection(cc).join('\n'), /No place that calls lonely could be shown/);
  assert.match(callContextSection(cc).join('\n'), /Do not assume a caller checks the value/);
});

test('disproveCandidate sends the call context and records what was shown; without a provider nothing changes', async () => {
  const { callGraph } = buildProjectIR(FILES);
  const prompts = [];
  const llm = async (p) => { prompts.push(p); return '{"refuted":false,"reason":"x"}'; };
  const cand = { id: 'c', title: 't', file: 'src/store.js', line: 10, rationale: 'r', confirmation: { tier: 'unconfirmed' } };
  const withCc = await disproveCandidate(cand, { llmInvoke: llm, fileContents: FILES, callContext: makeCallContext({ callGraph, fileContents: FILES }) });
  assert.ok(prompts.every((p) => /CALL CONTEXT for _write/.test(p)));
  assert.deepEqual(withCc.refutation.callContext, { sitesFound: 1, sitesShown: 1, up: 0, helpers: 0, checkers: 1, by: 'name-search' });
  prompts.length = 0;
  const without = await disproveCandidate(cand, { llmInvoke: llm, fileContents: FILES });
  assert.ok(prompts.every((p) => !/CALL CONTEXT/.test(p)));
  assert.equal(without.refutation.callContext, undefined);
});

// ------------------------------------------------------------------ fix proposals
test('functionExtent reads a function to its own closing line, past its callbacks and not into what follows', () => {
  const lines = STORE.split('\n');
  assert.equal(functionExtent(lines, 13, lines.length, 'delete'), 16);
  const cb = ['function outer(a) {', '  return a.map((x) => {', '    return x + 1;', '  });', '}', 'const after = 1;'];
  assert.equal(functionExtent(cb, 1, cb.length, 'outer'), 5);
  const hs = ['compress :: Kind -> B -> B', 'compress Gzip = gz', 'compress None = id', 'decompress :: Kind -> B -> B', 'decompress None = id'];
  assert.equal(functionExtent(hs, 1, hs.length, 'compress'), 3, 'clauses of the same function continue it; the next signature does not');
  const py = ['class A:', '    def f(self, p):', '        with open(p) as h:', '            return h.read()', '', '    @staticmethod', '    def g():', '        return 1'];
  assert.equal(functionExtent(py, 2, py.length, 'f'), 4, 'the next method\'s decorator is not part of this one');
});

const FIXED = ['  async delete(name) {', '    checkName(name);', '    const full = path.join(this.root, name);', '    fs.rmSync(full, { recursive: true });', '  }'].join('\n');
const FINDING = { file: 'src/store.js', line: 14, cwe: 'CWE-22', vuln: 'path escape in delete', description: 'name is joined to the root unchecked' };
const model = (answers) => { let i = 0; const seen = []; const f = async (p) => { seen.push(p); const a = answers[Math.min(i++, answers.length - 1)]; return typeof a === 'function' ? a(p) : a; }; f.seen = seen; return f; };
const ctxOf = () => { const { callGraph } = buildProjectIR(FILES); return { callGraph, fileContents: FILES }; };
const optsOf = (llmInvoke) => ({ llmInvoke, buildIR: (fc) => buildProjectIR({ 'src/store.js': fc['src/store.js'] }) });

test('a rewrite that passes every check is returned as passed-checks, never written, with what was not established', async () => {
  const llm = model([JSON.stringify({ fixable: true, replacement: FIXED, imports: [], explanation: 'the name is checked first' }), '{"candidates":[]}', '{"closed":true,"breaks":false,"reason":"none found"}']);
  const r = await proposeFix(FINDING, ctxOf(), optsOf(llm));
  assert.equal(r.status, 'passed-checks');
  assert.deepEqual(r.checks, { 'shown-as-is': true, scope: true, changed: true, parses: true, signature: true, 'no-new-capability': true, 're-examined': true, closure: true });
  assert.equal(r.calls, 3);
  assert.deepEqual([r.function, r.from, r.to], ['delete', 13, 16]);
  const out = r.patched.split('\n');
  assert.equal(out[13], '    checkName(name);');
  assert.equal(out.slice(0, 12).join('\n'), STORE.split('\n').slice(0, 12).join('\n'), 'nothing before the function changed');
  assert.equal(out.slice(17).join('\n'), STORE.split('\n').slice(16).join('\n'), 'nothing after the function changed');
  assert.ok(r.notEstablished.some((x) => /tests were not run/.test(x)));
  assert.equal(FILES['src/store.js'], STORE, 'the project text is untouched');
  assert.match(llm.seen[1], /checkName\(name\);/, 'the re-examination reads the rewritten function');
});

test('the checks fail closed: no code change, a lost function, a changed parameter list, a surviving candidate, a challenger that finds a way through, a silent challenger', async () => {
  const propose = (replacement, extra = {}) => JSON.stringify({ fixable: true, replacement, explanation: 'e', ...extra });
  const same = await proposeFix(FINDING, ctxOf(), optsOf(model([propose(STORE.split('\n').slice(12, 16).join('\n').replace('const full', '// fixed\n    const full'))])));
  assert.deepEqual([same.status, same.failedCheck], ['failed-check', 'changed']);
  const lost = await proposeFix(FINDING, ctxOf(), optsOf(model([propose('  async remove(name) {\n    checkName(name);\n  }')])));
  assert.deepEqual([lost.status, lost.failedCheck], ['failed-check', 'parses']);
  const sig = await proposeFix(FINDING, ctxOf(), optsOf(model([propose(FIXED.replace('delete(name)', 'delete(name, force)'))])));
  assert.deepEqual([sig.status, sig.failedCheck], ['failed-check', 'signature']);
  const still = await proposeFix(FINDING, ctxOf(), optsOf(model([propose(FIXED), (p) => JSON.stringify({ candidates: [{ title: 'still escapes', file: 'src/store.js', line: 15, code: 'const full = path.join(this.root, name);', lens: 'injection', cwe: 'CWE-22', rationale: 'r' }] })])));
  assert.deepEqual([still.status, still.failedCheck], ['failed-check', 're-examined']);
  const open = await proposeFix(FINDING, ctxOf(), optsOf(model([propose(FIXED), '{"candidates":[]}', '{"closed":false,"breaks":false,"reason":"a backslash still passes"}'])));
  assert.deepEqual([open.status, open.failedCheck, open.reason], ['failed-check', 'closure', 'a backslash still passes']);
  const breaks = await proposeFix(FINDING, ctxOf(), optsOf(model([propose(FIXED), '{"candidates":[]}', '{"closed":true,"breaks":true,"reason":"valid names now throw"}'])));
  assert.deepEqual([breaks.status, breaks.failedCheck], ['failed-check', 'closure']);
  const silent = await proposeFix(FINDING, ctxOf(), optsOf(model([propose(FIXED), '{"candidates":[]}', 'I think it is fine'])));
  assert.deepEqual([silent.status, silent.failedCheck], ['failed-check', 'closure']);
  const numbered = await proposeFix(FINDING, ctxOf(), optsOf(model([propose(FIXED.split('\n').map((l, i) => `${13 + i}| ${l}`).join('\n'))])));
  assert.deepEqual([numbered.status, numbered.failedCheck], ['failed-check', 'scope']);
  const badImport = await proposeFix(FINDING, ctxOf(), optsOf(model([propose(FIXED, { imports: ['fs.rmSync("/")'] })])));
  assert.deepEqual([badImport.status, badImport.failedCheck], ['failed-check', 'scope']);
});

test('an added import goes into the import block; a fix that belongs elsewhere is a result with its reason; no model is no attempt', async () => {
  const withImport = FIXED.replace('checkName(name);', 'if (name !== basename(name)) throw new Error("bad name");');
  const r = await proposeFix(FINDING, ctxOf(), optsOf(model([JSON.stringify({ fixable: true, replacement: withImport, imports: [`import { basename } from 'path';`], explanation: 'e' }), '{"candidates":[]}', '{"closed":true,"breaks":false,"reason":"none"}'])));
  assert.equal(r.status, 'passed-checks');
  assert.equal(r.patched.split('\n')[2], `import { basename } from 'path';`);
  assert.deepEqual(r.diffStat.imports, [`import { basename } from 'path';`]);
  const no = await proposeFix(FINDING, ctxOf(), optsOf(model([`{"fixable":false,"reason":"the caller must decide which names are allowed"}`])));
  assert.deepEqual([no.status, no.reason, no.calls], ['not-fixable-here', 'the caller must decide which names are allowed', 1]);
  const none = await proposeFix(FINDING, ctxOf(), {});
  assert.equal(none.status, 'not-attempted');
  const outside = await proposeFix({ ...FINDING, file: 'src/api.js', line: 2 }, ctxOf(), optsOf(model(['{}'])));
  assert.deepEqual([outside.status, outside.calls], ['not-attempted', 0]);
});

test('functionAt gives the named function for a line inside one of its callbacks', () => {
  const files = { 'a.js': 'export function outer(xs) {\n  return xs.map((x) => {\n    return run(x);\n  });\n}\n' };
  const units = enumerateUnits(buildProjectIR(files).callGraph, files);
  const fn = functionAt(units, files, 'a.js', 3);
  assert.deepEqual([fn.unit.name, fn.from, fn.to], ['outer', 1, 5]);
});

test('runDiscovery proposes fixes only when asked, counts their calls against the budget, and never returns the patched file', async () => {
  const { runDiscovery } = await import('../src/discovery/index.js');
  const { perFile, callGraph } = buildProjectIR(FILES);
  const llm = async (p) => {
    if (/^You are repairing ONE security weakness/.test(p)) return JSON.stringify({ fixable: true, replacement: FIXED, explanation: 'checked first' });
    if (/find how the weakness SURVIVES/.test(p)) return '{"closed":true,"breaks":false,"reason":"none"}';
    if (/Your job is to REFUTE/.test(p)) return '{"refuted":false,"reason":"no check on this path"}';
    if (/Function: delete in src\/store\.js/.test(p) && !/checkName\(name\);\n.*const full/s.test(p.split('--- SOURCE')[1].split('--- END SOURCE')[0])) return JSON.stringify({ candidates: [{ title: 'path escape in delete', file: 'src/store.js', line: 14, code: 'const full = path.join(this.root, name);', lens: 'injection', cwe: 'CWE-22', rationale: 'unchecked name', entryPoint: 'caller', sink: 'rmSync' }] });
    return '{"candidates":[]}';
  };
  const ctx = { perFileIR: perFile, callGraph, fileContents: FILES, priorScan: { findings: [] } };
  const plain = await runDiscovery(ctx, { strategy: 'units', llmInvoke: llm, memory: false });
  assert.equal(plain.fresh.length, 1);
  assert.equal(plain.fixProposals, undefined);
  const r = await runDiscovery(ctx, { strategy: 'units', llmInvoke: llm, memory: false, proposeFixes: { max: 5, buildIR: (fc, file) => buildProjectIR({ [file]: fc[file] }) } });
  assert.equal(r.fixProposals.attempted, 1);
  assert.deepEqual(r.fixProposals.byStatus, { 'passed-checks': 1 });
  const p = r.fixProposals.proposals[0];
  assert.equal(p.patched, undefined);
  assert.equal(p.replacement, FIXED);
  assert.equal(r.coverage.llmCalls, plain.coverage.llmCalls + 3, 'the three proposal calls are counted');
  const capped = await runDiscovery(ctx, { strategy: 'units', llmInvoke: llm, memory: false, proposeFixes: { max: 0 } });
  assert.deepEqual([capped.fixProposals.attempted, capped.fixProposals.notAttempted], [0, 1]);
});

test('a handler registered at the top of a file, in no named function, is rewritten as its whole statement', async () => {
  const src = [`import { run } from './ps.js';`, `server.tool(`, `  "get_service",`, `  async ({ name }) => {`, `    const n = name.replace(/'/g, "''");`, `    return run("Get-Service -Name '" + n + "'");`, `  },`, `);`, `const after = 1;`, ``].join('\n');
  const files = { 'src/index.js': src };
  const { callGraph } = buildProjectIR(files);
  const units = enumerateUnits(callGraph, files);
  const fn = functionAt(units, files, 'src/index.js', 5);
  assert.deepEqual([fn.unit.statement, fn.from, fn.to], [true, 2, 8]);
  assert.equal(functionAt(units, files, 'src/index.js', 9), null, 'a plain top-level line is not a statement to rewrite');
  const fixed = src.split('\n').slice(1, 8).join('\n').replace(`/'/g`, `/['\\u2018\\u2019]/g`).replace(`"''"`, `"$&$&"`);
  const llm = model([JSON.stringify({ fixable: true, replacement: fixed, explanation: 'e' }), '{"candidates":[]}', '{"closed":true,"breaks":false,"reason":"none"}']);
  const r = await proposeFix({ file: 'src/index.js', line: 5, cwe: 'CWE-78', vuln: 'quote escape misses other quote characters' }, { callGraph, fileContents: files }, { llmInvoke: llm, buildIR: (fc) => buildProjectIR({ 'src/index.js': fc['src/index.js'] }) });
  assert.equal(r.status, 'passed-checks');
  assert.match(llm.seen[0], /Change only this statement/);
  const renamed = await proposeFix({ file: 'src/index.js', line: 5, cwe: 'CWE-78', vuln: 'v' }, { callGraph, fileContents: files }, { llmInvoke: model([JSON.stringify({ fixable: true, replacement: fixed.replace('server.tool(', 'server.resource('), explanation: 'e' })]), buildIR: (fc) => buildProjectIR({ 'src/index.js': fc['src/index.js'] }) });
  assert.deepEqual([renamed.status, renamed.failedCheck], ['failed-check', 'signature']);
});

test('with a test runner a proposal needs no newly failing test; a suite that cannot run is not a pass', async () => {
  const answers = () => model([JSON.stringify({ fixable: true, replacement: FIXED, explanation: 'e' }), '{"candidates":[]}', '{"closed":true,"breaks":false,"reason":"none"}']);
  let got = null;
  const ok = await proposeFix(FINDING, ctxOf(), { ...optsOf(answers()), runTests: async (files) => { got = files; return { status: 'passed', runner: 'node-test' }; } });
  assert.equal(ok.status, 'passed-checks');
  assert.equal(ok.checks.tests, true);
  assert.deepEqual(Object.keys(got), ['src/store.js']);
  assert.match(got['src/store.js'], /async delete\(name\) \{\n    checkName\(name\);/);
  assert.ok(!ok.notEstablished.some((x) => /tests/.test(x)));
  const red = await proposeFix(FINDING, ctxOf(), { ...optsOf(answers()), runTests: async () => ({ status: 'failed', reason: 'test-delta: 1 newly failing' }) });
  assert.deepEqual([red.status, red.failedCheck, red.reason], ['failed-check', 'tests', 'test-delta: 1 newly failing']);
  const none = await proposeFix(FINDING, ctxOf(), { ...optsOf(answers()), runTests: async () => ({ status: 'skipped', reason: 'no-test-command-detected' }) });
  assert.equal(none.status, 'passed-checks');
  assert.equal(none.checks.tests, undefined);
  assert.match(none.notEstablished[0], /tests could not be run \(no-test-command-detected\)/);
  const threw = await proposeFix(FINDING, ctxOf(), { ...optsOf(answers()), runTests: async () => { throw new Error('spawn failed'); } });
  assert.equal(threw.checks.tests, undefined);
});
