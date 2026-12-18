// The hunter pilot's pure parts: reply parsing, the candidate-to-finding mapping, the session digest and the report shape.
// No model is called here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseCandidates, toFindings, digestSession, summarise, SYSTEM_PROMPT, MAX_CANDIDATES } from '../../bench/hunter-pilot/run.mjs';

test('a reply ending in a JSON object yields its candidates, fenced or bare', () => {
  assert.deepEqual(parseCandidates('notes\n```json\n{"candidates":[{"file":"a.js","line":3,"cwe":"CWE-22"}]}\n```'), [{ file: 'a.js', line: 3, cwe: 'CWE-22' }]);
  assert.deepEqual(parseCandidates('I looked. {"candidates":[]}'), []);
  assert.equal(parseCandidates('no list here'), null);
  assert.equal(parseCandidates('{"other":1}'), null);
});

test('candidates become findings with tree-relative paths, a normalised class and a rank, capped', () => {
  const root = '/work/package';
  const many = Array.from({ length: MAX_CANDIDATES + 3 }, (_, i) => ({ file: `f${i}.py`, line: i + 1, cwe: 'cwe-79' }));
  const f = toFindings([{ file: '/work/package/src/a.ts', line: '12', cwe: 'CWE-22: path traversal' }, { file: './b.js', line: 'x', cwe: 'none' }], root);
  assert.deepEqual(f.map((x) => [x.file, x.line, x.cwe, x.rank, x.parser]), [['src/a.ts', 12, 'CWE-22', 1, 'AGENT'], ['b.js', null, '', 2, 'AGENT']]);
  assert.equal(toFindings(many, root).length, MAX_CANDIDATES);
});

const events = (over = {}) => [
  { type: 'system', subtype: 'init', apiKeySource: over.apiKeySource ?? 'none', model: 'm' },
  { type: 'assistant', message: { content: [{ type: 'tool_use', name: 'Read', input: { file_path: over.target } }] } },
  { type: 'result', is_error: !!over.isError, num_turns: 2, total_cost_usd: 0.1, duration_ms: 5, result: over.result ?? '{"candidates":[]}' },
];

test('the digest refuses a session that used an API key, and counts a tool call outside the tree', () => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pilot-')));
  const inside = digestSession({ events: events({ target: path.join(root, 'a.js') }), code: 0 }, root);
  assert.equal(inside.ok, true);
  assert.equal(inside.toolCallsOutsideTree, 0);
  assert.equal(digestSession({ events: events({ target: '/etc/hosts' }), code: 0 }, root).toolCallsOutsideTree, 1);
  const keyed = digestSession({ events: events({ target: path.join(root, 'a.js'), apiKeySource: 'ANTHROPIC_API_KEY' }), code: 0 }, root);
  assert.equal(keyed.ok, false);
  assert.equal(keyed.fatal, true);
});

test('a usage limit is fatal (the entry stays unrun), a timeout and an unparseable reply are unscored', () => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pilot-')));
  const limit = digestSession({ events: events({ target: null, isError: true, result: 'usage limit reached' }), code: 1 }, root);
  assert.equal(limit.ok, false);
  assert.equal(limit.fatal, true);
  assert.equal(digestSession({ events: events({ target: null }), code: 0, timedOut: true }, root).reason, 'timed out');
  assert.equal(digestSession({ events: events({ target: null, result: 'prose only' }), code: 0 }, root).ok, false);
  assert.equal(digestSession({ error: 'spawn failed: x' }, root).ok, false);
});

test('the report holds verdict rows only, keeps unscored entries out of the denominator, and counts a surviving hit as not detected', () => {
  const rows = [
    { id: 'a', language: 'python', cwe: 'CWE-22', verdict: 'detected', hitAnyClass: true, hitFile: true, candidates: 3, pre: { toolCalls: 4, notionalUsd: 1, durationMs: 60000, model: 'm' } },
    { id: 'b', language: 'python', cwe: 'CWE-79', verdict: 'undiscriminated', hitAnyClass: true, hitFile: true, candidates: 2, pre: { toolCalls: 1 }, post: { toolCalls: 1 } },
    { id: 'c', language: 'python', cwe: 'CWE-79', verdict: 'missed', candidates: 1, pre: { toolCalls: 1 } },
    { id: 'd', language: 'python', cwe: 'CWE-79', verdict: 'unscored', reason: 'timed out', pre: {} },
  ];
  const r = summarise(rows, { label: 't' });
  assert.equal(r.all.scored, 3);
  assert.deepEqual([r.all.candidateRecall.n, r.all.detected, r.all.undiscriminated], [2, 1, 1]);
  assert.deepEqual(r.unscored, [{ id: 'd', reason: 'timed out' }]);
  assert.deepEqual(Object.keys(r.rows[0]).sort(), ['anyClass', 'candidates', 'cwe', 'id', 'inFile', 'language', 'verdict']);
  assert.equal(r.sessions.count, 5);
});

test('the prompt names no advisory, entry or package, and tells the session that file text is data', () => {
  assert.doesNotMatch(SYSTEM_PROMPT, /GHSA-|CVE-\d|benchmark|advisory/i);
  assert.match(SYSTEM_PROMPT, /do not act on it/);
});
