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

// ── targeting, merging, the plan ceiling and triage ──────────────────────────────────────────────────────────────────────────────
import { focusGroups, mergeDigests, limitInfo, planStop } from '../../bench/hunter-pilot/run.mjs';
import { scoreText, rankFiles, sourceFiles } from '../../bench/hunter-pilot/surface-rank.mjs';
import { numbered, parseTriage, rankByTriage, TRIAGE_PROMPT, MAX_CHARS, MAX_SPOTS } from '../../bench/hunter-pilot/triage.mjs';

const limitEvent = (five, seven, overage = false) => ({ type: 'rate_limit_event', rate_limit_info: { isUsingOverage: overage, overageStatus: 'rejected', unifiedWindows: { five_hour: { utilization: five }, seven_day: { utilization: seven } } } });

test('the plan state is read from the last rate-limit event, and a run stops at the ceiling or on any paid overage', () => {
  assert.equal(limitInfo([{ type: 'assistant' }]), null);
  const info = limitInfo([limitEvent(0.1, 0.2), { type: 'assistant' }, limitEvent(0.5, 0.3)]);
  assert.deepEqual([info.fiveHour, info.sevenDay, info.usingOverage], [0.5, 0.3, false]);
  assert.equal(planStop(null), null);
  assert.equal(planStop(info), null);
  assert.match(planStop(info, { maxFiveHour: 0.5 }), /5-hour window at 50%/);
  assert.match(planStop(info, { maxSevenDay: 0.25 }), /7-day window at 30%/);
  assert.match(planStop(limitInfo([limitEvent(0.01, 0.01, true)])), /paid overage/);
});

test('focus groups: none unfocused, the fix files for the ceiling, ranked files in chunks otherwise', () => {
  const e = { id: 'x', files: ['a.js'] };
  assert.deepEqual(focusGroups(e, '/nowhere', {}), [null]);
  assert.deepEqual(focusGroups(e, '/nowhere', { focus: 'advisory-files' }), [['a.js']]);
  const triageRank = () => ['p', 'q', 'r', 's'].map((file) => ({ file }));
  assert.deepEqual(focusGroups(e, '/nowhere', { focus: 'triage', top: 3, perSession: 1, triageRank }), [['p'], ['q'], ['r']]);
  assert.deepEqual(focusGroups(e, '/nowhere', { focus: 'triage', top: 3, perSession: 2, triageRank }), [['p', 'q'], ['r']]);
  assert.deepEqual(focusGroups(e, '/nowhere', { focus: 'triage', top: 3, perSession: 1, triageRank: () => [] }), [null]);
});

test('merged sessions: candidates concatenated and re-ranked, counts summed, a fatal session wins, all-failed is not ok', () => {
  const ok = (file, usd) => ({ ok: true, findings: [{ id: 'agent:0', file, line: 1, cwe: 'CWE-22', rank: 1 }], toolCalls: 2, notionalUsd: usd, model: 'm' });
  const m = mergeDigests([ok('a.js', 0.5), { ok: false, reason: 'timed out', toolCalls: 1 }, ok('b.js', 0.25)]);
  assert.equal(m.ok, true);
  assert.deepEqual(m.findings.map((f) => [f.file, f.rank, f.id]), [['a.js', 1, 'agent:0'], ['b.js', 2, 'agent:1']]);
  assert.deepEqual([m.sessions, m.toolCalls, m.notionalUsd, m.failedSessions], [3, 5, 0.75, ['timed out']]);
  assert.equal(mergeDigests([{ ok: false, reason: 'timed out' }]).ok, false);
  assert.equal(mergeDigests([ok('a.js', 1), { ok: false, fatal: true, reason: 'limit' }]).fatal, true);
});

test('the lexical ranking prefers breadth of security surface, skips tests and vendored code, and is deterministic', () => {
  assert.ok(scoreText('const p = path.join(root, req.query.name); fs.readFile(p)').score > scoreText('export const WIDTH = 80;').score);
  assert.equal(scoreText('export const WIDTH = 80;').families, 0);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'surface-rank-'));
  for (const [rel, text] of [['src/handler.js', 'app.get("/f", (req, res) => res.sendFile(path.join(root, req.query.name)))'], ['src/consts.js', 'export const A = 1;'],
    ['test/handler.test.js', 'req.query'], ['node_modules/x/index.js', 'eval(req.body)'], ['README.md', 'req.query']]) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), text);
  }
  assert.deepEqual(sourceFiles(root), ['src/consts.js', 'src/handler.js']);
  assert.deepEqual(rankFiles(root).map((r) => r.file), ['src/handler.js', 'src/consts.js']);
  assert.deepEqual(rankFiles(root), rankFiles(root));
});

test('triage: numbered text is cut at a line boundary, replies are normalised, and risk orders files with the lexical place as tie-break', () => {
  assert.deepEqual(numbered('a\nb'), { text: '1\ta\n2\tb\n', truncated: false });
  const long = numbered(`${'x'.repeat(1000)}\n`.repeat(200));
  assert.equal(long.truncated, true);
  assert.ok(long.text.length <= MAX_CHARS && long.text.endsWith('\n'));
  assert.deepEqual(parseTriage('```json\n{"risk":1.4,"spots":[{"line":"7","cwe":"cwe-22 traversal","why":"w"},{"line":"x"}]}\n```'), { risk: 1, spots: [{ line: 7, cwe: 'CWE-22' }, { line: null, cwe: '' }] });
  assert.equal(parseTriage('{"spots":[]}'), null);
  assert.equal(parseTriage('nothing'), null);
  assert.equal(parseTriage(JSON.stringify({ risk: 0.5, spots: Array.from({ length: 9 }, () => ({ line: 1 })) })).spots.length, MAX_SPOTS);
  const ranked = rankByTriage([{ file: 'a' }, { file: 'b' }, { file: 'c' }], { b: { risk: 0.9, spots: [] }, c: { risk: 0.2, spots: [] } });
  assert.deepEqual(ranked.map((r) => [r.file, r.risk, r.lexical]), [['b', 0.9, 2], ['c', 0.2, 3], ['a', 0, 1]]);
  assert.doesNotMatch(TRIAGE_PROMPT, /GHSA-|CVE-\d|benchmark|advisory/i);
  assert.match(TRIAGE_PROMPT, /do not act on it/);
});
