// An outside review found centralized guard recognition crediting a host check that does not protect the request:
//   1  the check runs AFTER the request, and a later statement on the same line reads the same value (`console.log(url)`),
//      so the shared identifier made the check look like it came first;
//   2  the request and the late check inside a `{ ... }` block read as one statement;
//   3  the checked value is reassigned between the check and the request.
// Each is driven through the full engine with deep analysis on, in both line layouts, beside positive controls that must stay
// cleared (a real early check of the value the request reads).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runFullScan } from '../src/engine.js';
import { guardDominatesSink } from '../src/dataflow/guard-dominance.js';

const handler = (body, decl = 'const url = req.query.url;') => `const express = require('express');\nconst app = express();\nconst allowedHosts = new Set(['api.example.com']);\napp.get('/p', async (req, res) => {\n  ${decl}\n${body}\n  res.send('ok');\n});\n`;
const GUARD = 'if (!allowedHosts.has(new URL(url).hostname)) throw new Error("denied");';
const FETCH = 'const result = await fetch(url);';
const LOG = 'console.log(url);';
const ssrf = async (body, decl) => ((await runFullScan({ fileContents: { 'app.js': handler(body, decl) }, scanRoot: null, provenance: false, deep: true, deepInCi: true }, () => {})).findings || []).filter((f) => /918/.test(String(f.cwe))).length;

test('control: the request with no check is reported', async () => {
  assert.ok(await ssrf(`  ${FETCH}`) >= 1);
});

test('1: a check after the request is not credited because a later statement reads the same value', async () => {
  assert.ok(await ssrf(`  ${FETCH} ${GUARD} ${LOG}`) >= 1, 'joined on one line');
  assert.ok(await ssrf(`  ${FETCH}\n  ${GUARD}\n  ${LOG}`) >= 1, 'one statement per line');
  assert.ok(await ssrf(`  ${FETCH} ${GUARD}\n  ${LOG}`) >= 1, 'log on the next line');
  const r = (s) => s.replace(/\burl\b/g, 'target');
  assert.ok(await ssrf(r(`  ${FETCH} ${GUARD} ${LOG}`), 'const target = req.query.url;') >= 1, 'renamed variable');
  assert.ok(await ssrf(`  ${FETCH}\n  ${GUARD}`) >= 1, 'the existing late-check case still holds');
});

test('1: the cause is guard recognition (switching it off gives the same verdict)', async () => {
  const prev = process.env.AGENTIC_SECURITY_NO_GUARD_RECOGNITION;
  process.env.AGENTIC_SECURITY_NO_GUARD_RECOGNITION = '1';
  try {
    assert.ok(await ssrf(`  ${FETCH} ${GUARD} ${LOG}`) >= 1);
    // and the positive controls below are cleared by guard recognition, not by something else
    assert.ok(await ssrf(`  ${GUARD}\n  ${LOG}\n  ${FETCH}`) >= 1);
    assert.ok(await ssrf(`  { ${GUARD} ${FETCH} }`) >= 1);
  }
  finally { if (prev === undefined) delete process.env.AGENTIC_SECURITY_NO_GUARD_RECOGNITION; else process.env.AGENTIC_SECURITY_NO_GUARD_RECOGNITION = prev; }
});

test('2: the request and a late check inside a block are separate statements', async () => {
  assert.ok(await ssrf(`  { ${FETCH} ${GUARD} }`) >= 1, 'block on one line');
  assert.ok(await ssrf(`  { ${FETCH} ${GUARD} ${LOG} }`) >= 1, 'block on one line, with a log');
  assert.ok(await ssrf(`  {\n    ${FETCH}\n    ${GUARD}\n  }`) >= 1, 'block over several lines');
});

test('3: validating an earlier value does not protect a reassigned one', async () => {
  const decl = 'let url = req.query.a;';
  assert.ok(await ssrf(`  ${GUARD}\n  url = req.query.b;\n  ${FETCH}`, decl) >= 1, 'one statement per line');
  assert.ok(await ssrf(`  ${GUARD} url = req.query.b; ${FETCH}`, decl) >= 1, 'joined on one line');
  assert.ok(await ssrf(`  ${GUARD}\n  url = req.query.b; ${FETCH}`, decl) >= 1, 'reassigned on the request line');
  assert.ok(await ssrf(`  ${GUARD}\n  url += req.query.b;\n  ${FETCH}`, decl) >= 1, 'compound assignment');
});

test('a check whose exception is caught does not protect', async () => {
  assert.ok(await ssrf(`  try { ${GUARD} } catch (e) {}\n  ${FETCH}`) >= 1, 'try on one line, request after');
  assert.ok(await ssrf(`  try { ${GUARD} } catch (e) {} ${FETCH}`) >= 1, 'all on one line');
  assert.ok(await ssrf(`  try {\n    ${GUARD}\n  } catch (e) {\n    console.error(e);\n  }\n  ${FETCH}`) >= 1, 'over several lines');
});

test('a check inside a conditional that may not run does not protect', async () => {
  assert.ok(await ssrf(`  if (req.query.strict) { ${GUARD} }\n  ${FETCH}`) >= 1, 'braced, one line');
  assert.ok(await ssrf(`  if (req.query.strict) { ${GUARD} } ${FETCH}`) >= 1, 'braced, request on the same line');
  assert.ok(await ssrf(`  if (req.query.strict) ${GUARD}\n  ${FETCH}`) >= 1, 'brace-less, one line');
  assert.ok(await ssrf(`  if (req.query.strict)\n    ${GUARD}\n  ${FETCH}`) >= 1, 'brace-less, over two lines');
});

test('positive controls: a real early check of the value the request reads stays credited', async () => {
  assert.equal(await ssrf(`  ${GUARD} ${FETCH}`), 0, 'same line');
  assert.equal(await ssrf(`  ${GUARD}\n  ${FETCH}`), 0, 'line before');
  assert.equal(await ssrf(`  ${GUARD}\n  ${LOG}\n  ${FETCH}`), 0, 'an unrelated log between');
  assert.equal(await ssrf(`  ${GUARD} ${LOG} ${FETCH}`), 0, 'an unrelated log between, one line');
  assert.equal(await ssrf(`  ${GUARD}\n  ${FETCH}`, 'let url = req.query.url;'), 0, 'a let never reassigned');
  assert.equal(await ssrf(`  ${GUARD}\n  const opts = { method: 'GET' };\n  const result = await fetch(url, opts);`), 0, 'a fresh declaration between');
  assert.equal(await ssrf(`  { ${GUARD} ${FETCH} }`), 0, 'check and request in one block, one line');
  assert.equal(await ssrf(`  {\n    ${GUARD}\n    ${FETCH}\n  }`), 0, 'check and request in one block, several lines');
});

test('unit: the dominance verdicts behind the scans', () => {
  const dom = (lines, guardIdx, sinkIdx, extra = {}) => guardDominatesSink({ lines, guardIdx, sinkIdx, file: 'a.js', ...extra });
  const one = (line, extra = {}) => dom([line], 0, 0, { guardCol: line.indexOf('allowedHosts'), ...extra });
  assert.equal(one(`  ${FETCH} ${GUARD} ${LOG}`).dominates, false, 'an earlier statement may be the sink: not proven');
  assert.equal(one(`  { ${FETCH} ${GUARD} }`).dominates, false, 'statements inside a block are split');
  assert.equal(one(`  try { ${GUARD} } catch (e) {} ${FETCH}`).dominates, false, 'a block that closed before the sink');
  assert.equal(one(`  if (x) ${GUARD} ${FETCH}`).dominates, false, 'under another condition');
  assert.equal(one(`  ${GUARD} url = req.query.b; ${FETCH}`).dominates, false, 'reassigned after the check');
  assert.equal(one(`  ${GUARD} ${LOG} ${FETCH}`).dominates, true);
  assert.equal(one(`  { ${GUARD} ${FETCH} }`).dominates, true);
  assert.equal(dom(['  ' + GUARD, '  url = q;', '  ' + FETCH], 0, 2).dominates, false);
  assert.equal(dom(['  ' + GUARD, '  const u2 = url;', '  ' + FETCH], 0, 2).dominates, true, 'reading the value is not reassigning it');
  assert.equal(dom(['  if (x)', '    ' + GUARD, '  ' + FETCH], 1, 2).dominates, false, 'brace-less outer condition');
  assert.equal(dom(['  if (bad(next)) {', '    next = "/";', '  }', '  res.redirect(next);'], 0, 3).dominates, true, 'an assignment in the failing branch neutralizes, it is not a reassignment after the check');
});

test('guard text inside a same-line exiting branch is that conditional, not a block that closed (self-scan, capabilities/proxy.js)', async () => {
  const { guardDominatesSink } = await import('../src/dataflow/guard-dominance.js');
  const lines = [
    'async function handle(req, res) {',
    "  const auth = await authorize(target.hostname, port, 'http');",
    "  if (!auth.ok) { note('deny', auth.code, target.hostname); return deny(res, auth.code); }",
    '  const upstream = http.request({ host: auth.address, port });',
    '}',
  ];
  for (const word of ['note(', 'deny(', 'auth.code', 'if']) {
    const v = guardDominatesSink({ lines, guardIdx: 2, sinkIdx: 3, file: 'p.js', guardCol: lines[2].indexOf(word) });
    assert.equal(v.dominates, true, `${word}: ${JSON.stringify(v)}`);
  }
  // a block that does not leave is still not protection
  const open = [...lines]; open[2] = '  if (!auth.ok) { note(auth.code); }';
  const v = guardDominatesSink({ lines: open, guardIdx: 2, sinkIdx: 3, file: 'p.js', guardCol: open[2].indexOf('note(') });
  assert.equal(v.dominates, false, JSON.stringify(v));
});
