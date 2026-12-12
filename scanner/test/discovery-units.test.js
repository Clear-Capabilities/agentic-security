// The coverage-driven hunt (discovery/units.js, unit-hunt.js): units, the ledger of verdicts, conditional engine facts, and the
// run through the shared pipeline. Every model reply here is a stub; nothing is sent anywhere.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildProjectIR } from '../src/ir/index.js';
import { enumerateUnits, rankUnits, makeLedger, buildUnitPrompt, factsFromSuppressions, factsInUnit } from '../src/discovery/units.js';
import { runUnitHunt } from '../src/discovery/unit-hunt.js';
import { runDiscovery } from '../src/discovery/index.js';
import { extractJsonWithFlag } from '../src/discovery/hunter.js';
import { rememberRun } from '../src/discovery/memory.js';

const FILES = {
  'a.py': 'import os\ndef helper(x):\n    return x.strip()\n\nclass A:\n    def run(self, req):\n        v = helper(req.args["q"])\n        os.system(v)\n',
  'b.ts': 'export function f(req, res){\n  const q = g(req.query.q);\n  res.send(q);\n}\nconst g = (s: string) => {\n  return s;\n};\n',
  'conf.py': 'DEBUG = True\nNAME = "x"\n',
};
const project = (files = FILES) => { const { perFile, callGraph } = buildProjectIR(files); return { perFileIR: perFile, callGraph, fileContents: files }; };
const SUPPRESSED = [{ file: 'b.ts', line: 3, reason: 'guard-recognized:host-allowlist', cwe: 'CWE-79', vuln: 'XSS' }, { file: 'b.ts', line: 2, reason: 'ignore-pragma', cwe: 'CWE-79' }];

test('units: every function is one unit, a file with no function is one unit, and no line belongs to two', () => {
  const p = project();
  const units = enumerateUnits(p.callGraph, p.fileContents);
  const names = units.map((u) => `${u.file}:${u.name}`).sort();
  assert.deepEqual(names, ['a.py:helper', 'a.py:run', 'b.ts:f', 'b.ts:g', 'conf.py:<file>']);
  for (const file of Object.keys(FILES)) {
    const seen = new Set();
    for (const u of units.filter((x) => x.file === file)) for (let n = u.from; n <= u.to; n++) { assert.ok(!seen.has(n), `${file}:${n} in two units`); seen.add(n); }
  }
  const f = units.find((u) => u.name === 'f');
  assert.deepEqual([f.from, f.to], [1, 4]);
  assert.equal(f.callees.length, 1);
  assert.equal(units.find((u) => u.name === 'g').callers.length, 1);
});

test('units: the id is a digest of the view, so editing the function or a function it calls makes it unexamined again', () => {
  const base = project(); const u0 = enumerateUnits(base.callGraph, base.fileContents);
  const id = (units, name) => units.find((u) => u.name === name).id;
  const again = enumerateUnits(project().callGraph, FILES);
  assert.equal(id(u0, 'f'), id(again, 'f'), 'same code, same id');
  const calleeEdited = { ...FILES, 'b.ts': FILES['b.ts'].replace('return s;', 'return s.trim();') };
  const u1 = enumerateUnits(project(calleeEdited).callGraph, calleeEdited);
  assert.notEqual(id(u0, 'f'), id(u1, 'f'), 'a callee changed: the caller verdict no longer applies');
  assert.equal(id(u0, 'helper'), id(u1, 'helper'), 'an unrelated function keeps its id');
  const ledger = makeLedger(u1, { [id(u0, 'f')]: { state: 'clean' }, [id(u0, 'helper')]: { state: 'clean' } });
  assert.equal(ledger.get(id(u1, 'f')), 'not-examined');
  assert.equal(ledger.get(id(u1, 'helper')), 'clean');
  assert.equal(ledger.summary().carriedFromEarlierRuns, 1);
});

test('facts: an engine-recognised protection is a fact, a human ignore is not; a unit with a fact is examined first', () => {
  const facts = factsFromSuppressions(SUPPRESSED);
  assert.equal(facts.length, 1);
  assert.equal(facts[0].kind, 'guard');
  const p = project(); const units = enumerateUnits(p.callGraph, p.fileContents);
  assert.equal(rankUnits(units, { facts })[0].name, 'f');
  assert.equal(factsInUnit(units.find((u) => u.name === 'g'), facts).length, 0);
  assert.deepEqual(rankUnits(units, { facts }).map((u) => u.id), rankUnits([...units].reverse(), { facts }).map((u) => u.id), 'order does not depend on input order');
});

test('prompt: shows the unit numbered, the callee head as context, the fact as a condition, and maps only the unit lines', () => {
  const p = project(); const units = enumerateUnits(p.callGraph, p.fileContents);
  const f = units.find((u) => u.name === 'f');
  const b = buildUnitPrompt(f, { fileContents: p.fileContents, facts: factsFromSuppressions(SUPPRESSED) });
  assert.match(b.prompt, /3\| {3}res\.send\(q\);/);
  assert.match(b.prompt, /CALLED FUNCTION \(context only/);
  assert.match(b.prompt, /holds only if the guard covers every path/);
  assert.doesNotMatch(b.prompt, /is protected|is safe/);
  assert.deepEqual([b.shown['b.ts'].from, b.shown['b.ts'].to], [1, 4]);
  assert.ok(b.prompt.length < 9000 + 2500);
});

test('prompt: a function longer than one prompt is cut at a line and the ledger says so', async () => {
  const long = { 'big.py': 'def big(a):\n' + Array.from({ length: 400 }, (_, i) => `    x${i} = a + ${i}`).join('\n') + '\n' };
  const p = project(long); const [u] = enumerateUnits(p.callGraph, long);
  const b = buildUnitPrompt(u, { fileContents: long });
  assert.equal(b.truncated, true);
  assert.ok(b.shown['big.py'].to < 401);
  const r = await runUnitHunt({ callGraph: p.callGraph, fileContents: long }, { llmInvoke: async () => '{"candidates":[]}' });
  assert.equal(r.ledger.summary().shownTruncated, 1);
  assert.ok(r.reasons.some((x) => /examined in part/.test(x)));
});

test('hunt: a citation outside the unit shown is refused; a failed or unparseable call leaves a blind spot, never a clean verdict', async () => {
  const p = project();
  const llm = async (prompt) => {
    if (/Function: run /.test(prompt)) return '{"candidates":[{"title":"t","file":"a.py","line":3,"code":"return x.strip()","lens":"injection"}]}';
    if (/Function: helper /.test(prompt)) throw new Error('connection reset');
    if (/Function: g /.test(prompt)) return 'I could not decide.';
    return '{"candidates":[]}}';
  };
  const r = await runUnitHunt(p, { llmInvoke: llm });
  const s = r.ledger.summary();
  assert.equal(r.candidates.length, 0, 'line 3 belongs to helper, not to run');
  assert.equal(s.failed, 2);
  assert.equal(s.blindSpots, 2);
  assert.equal(s.complete, false);
  assert.ok(r.reasons.some((x) => /COVERAGE INCOMPLETE: 2 of 5/.test(x)));
  assert.equal(r.stoppedBy, 'failed-units', 'every unit was tried, so the run is not called complete');
});

test('hunt: the stopping rule is the blind-spot set; a second run continues from it and re-examines nothing unchanged', async () => {
  const p = project(); let calls = 0;
  const llm = async () => { calls += 1; return '{"candidates":[]}'; };
  const first = await runUnitHunt(p, { llmInvoke: llm, maxUnits: 2 });
  assert.equal(first.stoppedBy, 'unit-cap');
  assert.equal(first.ledger.summary().blindSpots, 3);
  const memory = rememberRun({ runs: 0 }, { units: first.ledger.toRecord() });
  calls = 0;
  const second = await runUnitHunt(p, { llmInvoke: llm, priorUnits: memory.units });
  assert.equal(calls, 3, 'only the three units without a verdict were sent');
  assert.equal(second.stoppedBy, 'complete');
  assert.equal(second.ledger.summary().complete, true);
});

test('pipeline: the units strategy reports a ledger, sends a flagged unit through the panel and keeps the area hunt untouched', async () => {
  const p = project(); const prompts = [];
  const llm = async (prompt) => {
    prompts.push(prompt);
    if (/Function: run /.test(prompt)) return '{"candidates":[{"title":"shell","file":"a.py","line":8,"code":"os.system(v)","lens":"injection","cwe":"CWE-78","rationale":"r"}]}';
    if (/^You are reviewing ONE function/.test(prompt)) return '{"candidates":[]}';
    return '{"refuted":false,"reason":"reachable"}';
  };
  const r = await runDiscovery({ ...p, priorScan: { findings: [] }, suppressions: SUPPRESSED }, { strategy: 'units', llmInvoke: llm });
  assert.equal(r.coverage.strategy, 'units');
  assert.equal(r.coverage.unitLedger.complete, true);
  assert.equal(r.coverage.unitLedger.engineFacts, 1);
  assert.equal(r.fresh.length, 1);
  assert.equal(r.fresh[0].cwe, 'CWE-78');
  assert.equal(prompts.filter((x) => /^You are reviewing ONE function/.test(x)).length, 5);
  const area = await runDiscovery({ ...p, priorScan: { findings: [] } }, { llmInvoke: async () => '{"candidates":[]}' });
  assert.equal(area.coverage.unitLedger, undefined);
  assert.equal(area.coverage.strategy, undefined);
});

test('pipeline: with no model every unit is a blind spot and the run says it is incomplete', async () => {
  const p = project();
  const saved = { ...process.env };
  for (const k of Object.keys(process.env)) if (/^AGENTIC_SECURITY_(LLM_|OLLAMA_)/.test(k)) delete process.env[k];
  try {
    const r = await runDiscovery({ ...p, priorScan: { findings: [] } }, { strategy: 'units' });
    assert.equal(r.fresh.length, 0);
    assert.equal(r.coverage.unitLedger.blindSpots, 5);
    assert.equal(r.coverage.unitLedger.complete, false);
  } finally { for (const [k, v] of Object.entries(saved)) process.env[k] = v; }
});

test('reply parsing: one closing brace too many or too few, or a sentence after the object, is still the object', () => {
  assert.deepEqual(extractJsonWithFlag('{"candidates":[]}}').parsed, { candidates: [] });
  assert.deepEqual(extractJsonWithFlag('{"candidates":[{"code":"a } b"}]} Hope this helps {').parsed, { candidates: [{ code: 'a } b' }] });
  assert.equal(extractJsonWithFlag('no object here').found, false);
  assert.deepEqual(extractJsonWithFlag('{"candidates":[]').parsed, { candidates: [] }, 'a dropped last brace is closed');
  assert.deepEqual(extractJsonWithFlag('{"candidates": [').parsed, { candidates: [] });
  assert.equal(extractJsonWithFlag('{"candidates":[{"title":"cut mid str').found, false, 'cut inside a string is not repaired');
  assert.equal(extractJsonWithFlag('{"candidates":[}').found, false);
  // Prose that quotes code before the answer: the first brace of the reply is not the object's.
  const fenced = "A test with the dict `{'bar': None}` and nothing to report.\n\n```json\n{\"candidates\":[]}\n```";
  assert.deepEqual(extractJsonWithFlag(fenced).parsed, { candidates: [] }, 'the fenced block is the answer');
  assert.deepEqual(extractJsonWithFlag("It builds {'a': 1} first. {\"refuted\":true,\"reason\":\"x\"}").parsed, { refuted: true, reason: 'x' }, 'a later whole object is read');
  assert.equal(extractJsonWithFlag("only {'a': 1} and an empty {} here").found, false, 'an empty object quoted in prose is not an answer');
  assert.equal(extractJsonWithFlag("quotes {'a': 1} then {\"candidates\":[").found, false, 'an unfinished later object is not repaired');
});
