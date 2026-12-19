// Witness synthesis: the model writes the call, the sandbox decides. A model's claim never sets the tier.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { witnessOracleFor, sandboxFilesFor, buildWitnessPrompt, parseWitnessReply, synthesizeWitness, synthesizeWitnesses } from '../src/discovery/witness-synthesis.js';
import { runDiscovery } from '../src/discovery/index.js';
import { buildProjectIR } from '../src/ir/index.js';
import { sandboxAvailable } from '../src/sandbox/index.js';

const VULN = "const fs = require('fs'); const path = require('path');\nexports.read = (root, name) => fs.readFileSync(path.join(root, name), 'utf8');\n";
const FIXED = "const fs = require('fs'); const path = require('path');\nexports.read = (root, name) => fs.readFileSync(path.join(root, path.basename(name)), 'utf8');\n";
const GOOD = JSON.stringify({ exportName: 'read', call: '(target, input, env) => target(env.root, input)', attackInput: 'env.outsideRelative', controlInput: 'env.inside' });
const finding = (over = {}) => ({ id: 'f1', file: 'lib/read.js', line: 2, cwe: 'CWE-22', severity: 'high', vuln: 'path traversal', ...over });
const fakeProve = (shownFor) => async (f) => ({ proofTier: shownFor(f.poc.code) ? 'execution-proven' : 'proof-failed', proofEvidence: { ran: true, backend: 'fake' } });

test('an oracle is chosen from the weakness class, and none for a class nothing observes', () => {
  assert.equal(witnessOracleFor('CWE-22'), 'path-traversal');
  assert.equal(witnessOracleFor('CWE-77'), 'command-injection');
  assert.equal(witnessOracleFor('CWE-1321'), 'prototype-pollution');
  assert.equal(witnessOracleFor('CWE-862'), null);
  assert.equal(witnessOracleFor(null), null);
});

test('the sandbox receives the target, its relative imports and the manifests above it, and nothing else', () => {
  const fc = { 'pkg/a.js': "import { b } from './b.js'; const c = require('../shared/c');", 'pkg/b.js': 'export const b = 1;', 'shared/c.js': 'module.exports = 1;', 'pkg/package.json': '{"type":"module"}', 'package.json': '{}', 'other/secret.js': 'x' };
  const { files, truncated } = sandboxFilesFor('pkg/a.js', fc);
  assert.deepEqual(Object.keys(files).sort(), ['package.json', 'pkg/a.js', 'pkg/b.js', 'pkg/package.json', 'shared/c.js']);
  assert.equal(truncated, false);
  assert.deepEqual(Object.keys(sandboxFilesFor('a.ts', { 'a.ts': "import { x } from './x.js';", 'x.ts': 'export const x = 1;' }).files).sort(), ['a.ts', 'x.ts']);
});

test('the prompt shows the oracle surroundings and never a token value; a retry carries the refusal', () => {
  const p = buildWitnessPrompt(finding(), 'path-traversal', VULN, 'call uses process');
  assert.match(p, /outsideRelative/);
  assert.match(p, /previous reply was refused: call uses process/);
  assert.doesNotMatch(p, /randomBytes/);
});

test('a generic injection class lets the model name the oracle; an unknown name is refused by the gate', async () => {
  const ctx = { fileContents: { 'lib/read.js': VULN } };
  const reply = (oracle) => JSON.stringify({ oracle, ...JSON.parse(GOOD) });
  const prove = fakeProve((code) => code.includes('env.outsideRelative)'));
  const ok = await synthesizeWitness(finding({ cwe: 'CWE-74' }), ctx, { llmInvoke: async () => reply('path-traversal'), prove });
  assert.deepEqual([ok.finding.witnessTier, ok.finding.witnessEvidence.oracle], ['confirmed', 'path-traversal']);
  const bad = await synthesizeWitness(finding({ cwe: 'CWE-74' }), ctx, { llmInvoke: async () => reply('always-true'), prove });
  assert.deepEqual([bad.finding.witnessTier, bad.finding.witnessEvidence.outcome], ['lead', 'not-built']);
  // a specific class is never overridden by the reply
  const fixedClass = await synthesizeWitness(finding(), ctx, { llmInvoke: async () => reply('slow-match'), prove });
  assert.equal(fixedClass.finding.witnessEvidence.oracle, 'path-traversal');
});

test('replies: a witness, a stated inability, and prose', () => {
  assert.equal(parseWitnessReply(GOOD).kind, 'witness');
  assert.deepEqual(parseWitnessReply('{"cannot": "needs a database"}'), { kind: 'cannot', reason: 'needs a database' });
  assert.equal(parseWitnessReply('I think it is exploitable').kind, 'unparseable');
});

test('leads without a model call: unknown class, unsupported language, no source, no model', async () => {
  let calls = 0; const llmInvoke = async () => { calls += 1; return GOOD; };
  // (Python has a harness since 0.228.41, so the unsupported language here is Ruby.)
  const ctx = { fileContents: { 'lib/read.js': VULN, 'app.rb': 'x' } };
  for (const [f, why] of [[finding({ cwe: 'CWE-862' }), /no oracle/], [finding({ file: 'app.rb' }), /language/], [finding({ file: 'gone.js' }), /not available/]]) {
    const r = await synthesizeWitness(f, ctx, { llmInvoke });
    assert.equal(r.finding.witnessTier, 'lead'); assert.match(r.finding.witnessEvidence.reason, why);
  }
  assert.equal(calls, 0);
  assert.match((await synthesizeWitness(finding(), ctx, {})).finding.witnessEvidence.reason, /no model/);
});

test('a refused reply is retried once with the reason; a model that insists stays a lead', async () => {
  const prompts = []; const bad = JSON.stringify({ exportName: 'read', call: "(target, input, env) => require('fs').readFileSync(env.outsideAbsolute)", attackInput: 'env.outsideRelative', controlInput: 'env.inside' });
  const replies = [bad, GOOD];
  const r = await synthesizeWitness(finding(), { fileContents: { 'lib/read.js': VULN } }, { llmInvoke: async (p) => { prompts.push(p); return replies.shift(); }, prove: fakeProve((code) => code.includes('env.outsideRelative)')) });
  assert.equal(r.calls, 2); assert.match(prompts[1], /refused: call uses 'require'/);
  assert.equal(r.finding.witnessTier, 'confirmed');
  const stubborn = await synthesizeWitness(finding(), { fileContents: { 'lib/read.js': VULN } }, { llmInvoke: async () => bad, prove: fakeProve(() => true) });
  assert.equal(stubborn.calls, 2); assert.equal(stubborn.finding.witnessTier, 'lead'); assert.equal(stubborn.finding.witnessEvidence.outcome, 'not-built');
});

test('a model that says "cannot", throws, or writes prose leaves a lead with the reason', async () => {
  const ctx = { fileContents: { 'lib/read.js': VULN } };
  assert.match((await synthesizeWitness(finding(), ctx, { llmInvoke: async () => '{"cannot":"needs express"}' })).finding.witnessEvidence.reason, /needs express/);
  assert.match((await synthesizeWitness(finding(), ctx, { llmInvoke: async () => { throw new Error('down'); } })).finding.witnessEvidence.reason, /model call failed: down/);
  const prose = await synthesizeWitness(finding(), ctx, { llmInvoke: async () => 'exploitable, trust me' });
  assert.equal(prose.calls, 2); assert.equal(prose.finding.witnessTier, 'lead');
});

test('the summary counts tiers and outcomes, respects the cap, and leaves the findings unchanged', async () => {
  const fs_ = [finding({ id: 'a', severity: 'low' }), finding({ id: 'b', severity: 'high' }), finding({ id: 'c', cwe: 'CWE-862', severity: 'critical' })];
  const frozen = JSON.stringify(fs_);
  const s = await synthesizeWitnesses(fs_, { fileContents: { 'lib/read.js': VULN } }, { llmInvoke: async () => GOOD, max: 2, prove: fakeProve((code) => code.includes('env.outsideRelative)')) });
  assert.equal(JSON.stringify(fs_), frozen);
  assert.deepEqual([s.attempted, s.notAttempted], [2, 1]);
  assert.deepEqual(s.results.map((r) => r.findingId), ['c', 'b']);
  assert.deepEqual(s.byTier, { lead: 1, confirmed: 1 });
  assert.deepEqual(s.byOutcome, { 'not-attempted': 1, confirmed: 1 });
});

test('runDiscovery reports witnesses only when asked, and leaves the findings as they were', async () => {
  const FILES = { 'lib/read.js': "const fs = require('fs');\nconst path = require('path');\nfunction read(root, name) {\n  return fs.readFileSync(path.join(root, name), 'utf8');\n}\nexports.read = read;\n" };
  const { perFile, callGraph } = buildProjectIR(FILES);
  const llm = async (p) => {
    // The candidate below is filed under the class its reader named (CWE-22), so the checker is known and the prompt need not ask for one.
    if (/small test call for a security finding/.test(p)) { return JSON.stringify({ oracle: 'path-traversal', ...JSON.parse(GOOD) }); }
    if (/Your job is to REFUTE/.test(p)) return '{"refuted":false,"reason":"no check on this path"}';
    if (/Function: read in lib\/read\.js/.test(p)) return JSON.stringify({ candidates: [{ title: 'path escape in read', file: 'lib/read.js', line: 4, code: "return fs.readFileSync(path.join(root, name), 'utf8');", lens: 'injection', cwe: 'CWE-22', rationale: 'unchecked name', entryPoint: 'caller', sink: 'readFileSync' }] });
    return '{"candidates":[]}';
  };
  const ctx = { perFileIR: perFile, callGraph, fileContents: FILES, priorScan: { findings: [] } };
  const off = await runDiscovery(ctx, { strategy: 'units', llmInvoke: llm, memory: false });
  assert.equal(off.fresh.length, 1);
  assert.equal('witnesses' in off, false);
  const on = await runDiscovery(ctx, { strategy: 'units', llmInvoke: llm, memory: false, witnesses: { max: 5, prove: fakeProve((code) => code.includes('env.outsideRelative)')) } });
  assert.deepEqual([on.witnesses.attempted, on.witnesses.byTier.confirmed], [1, 1], JSON.stringify(on.witnesses.results));
  assert.deepEqual(on.fresh, off.fresh);
  assert.equal(on.fresh[0].witnessTier, undefined);
});

test('in the real sandbox: the vulnerable module is confirmed, the fixed one is a lead', async (t) => {
  if (!sandboxAvailable()) return t.skip('SKIPPED: no confinement backend on this host');
  const v = await synthesizeWitness(finding(), { fileContents: { 'lib/read.js': VULN } }, { llmInvoke: async () => GOOD });
  assert.equal(v.finding.witnessTier, 'confirmed', JSON.stringify(v.finding.witnessEvidence));
  const f = await synthesizeWitness(finding(), { fileContents: { 'lib/read.js': FIXED } }, { llmInvoke: async () => GOOD });
  assert.equal(f.finding.witnessTier, 'lead'); assert.equal(f.finding.witnessEvidence.outcome, 'no-effect');
});
