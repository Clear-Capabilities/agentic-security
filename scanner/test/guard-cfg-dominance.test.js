// Guard dominance on a control-flow graph (JavaScript/TypeScript), and rebinding through destructuring.
//
// The statement-order rules of 0.228.24 decide "does this check protect that sink" from text order and brace depth. Each case
// below is one a statement-order rule gets wrong in one direction or the other, asserted in BOTH directions: the fake guard is
// no longer credited (a hidden real defect) and the real guard written in the same shape still is (a false positive avoided).
// The question the graph answers: does every path from function entry to the sink pass through the guard's passing outcome,
// with no binding of the checked value on a path from the guard to the sink.
//
// Markers: «G» is where the guard-shaped text matched (the engine passes that column), «S» is the sink column.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { guardDominatesSink } from '../src/dataflow/guard-dominance.js';
import { runFullScan } from '../src/engine.js';

function place(src) {
  const lines = src.split('\n');
  let g = null; let s = null;
  lines.forEach((l, i) => {
    let at = l.indexOf('«G»');
    if (at >= 0) { g = { idx: i, col: at }; l = l.slice(0, at) + l.slice(at + 3); }
    at = l.indexOf('«S»');
    if (at >= 0) { s = { idx: i, col: at }; l = l.slice(0, at) + l.slice(at + 3); }
    lines[i] = l;
  });
  return { lines, g, s };
}
const verdict = (src, { file = 'a.js', sinkCol = true } = {}) => {
  const { lines, g, s } = place(src);
  return guardDominatesSink({ lines, guardIdx: g.idx, sinkIdx: s.idx, file, guardCol: g.col, sinkCol: sinkCol ? s.col : null });
};
const yes = (src, msg, o) => { const v = verdict(src, o); assert.equal(v.dominates, true, `${msg}: ${JSON.stringify(v)}`); };
const no = (src, msg, o) => { const v = verdict(src, o); assert.equal(v.dominates, false, `${msg}: ${JSON.stringify(v)}`); };
const fn = (body) => `function h(req, res, next) {\n  let url = req.query.u;\n${body}\n}`;
const CHECK = '!«G»ALLOW.has(new URL(url).hostname)';

describe('control flow decides whether the failing branch leaves', () => {
  test('a failing branch that only logs is not protection, even when a word in it looks like an exit', () => {
    no(fn(`  if (${CHECK}) { logger.warn('blocked', { next }); }\n  return «S»fetch(url);`), 'logs only');
    yes(fn(`  if (${CHECK}) { logger.warn('blocked'); return next(new Error('no')); }\n  return «S»fetch(url);`), 'logs then returns');
  });

  test('an HTTP error response without a return lets execution continue to the sink', () => {
    no(fn(`  if (${CHECK}) res.status(403).send('no');\n  return «S»fetch(url);`), 'status().send() without return');
    no(fn(`  if (${CHECK}) {\n    res.status(403).send('no');\n  }\n  return «S»fetch(url);`), 'block, no return');
    no(fn(`  if (${CHECK}) next(new Error('no'));\n  return «S»fetch(url);`), 'next(err) without return');
    yes(fn(`  if (${CHECK}) return res.status(403).send('no');\n  return «S»fetch(url);`), 'return res.status()');
    yes(fn(`  if (${CHECK}) {\n    res.status(403).send('no');\n    return;\n  }\n  return «S»fetch(url);`), 'status then return');
    yes(fn(`  if (${CHECK}) process.exit(1);\n  return «S»fetch(url);`), 'process.exit');
  });
});

describe('structure a statement-order rule misreads', () => {
  test('a guard in one branch of an if/else does not protect a sink after the join', () => {
    no(fn(`  if (req.query.mode) {\n    if (${CHECK}) throw new Error('no');\n  } else {\n    log('skip');\n  }\n  return «S»fetch(url);`), 'multi-line');
    no(fn(`  if (req.query.mode) { if (${CHECK}) throw new Error('no'); } else { log('skip'); }\n  return «S»fetch(url);`), 'one line');
    yes(fn(`  if (req.query.mode) { log('x'); }\n  if (${CHECK}) throw new Error('no');\n  return «S»fetch(url);`), 'control: the check after the join');
  });

  test('an else-if check is skipped when an earlier branch is taken', () => {
    no(fn(`  if (req.query.internal) {\n    log('internal');\n  } else if (${CHECK}) return res.status(403).end();\n  return «S»fetch(url);`), 'multi-line else-if');
    no(fn(`  if (req.query.internal) log('internal'); else if (${CHECK}) return res.status(403).end();\n  return «S»fetch(url);`), 'one-line else-if');
    yes(fn(`  if (req.query.internal) {\n    return res.end();\n  } else if (${CHECK}) return res.status(403).end();\n  return «S»fetch(url);`), 'control: the earlier branch leaves too');
  });

  test('switch fallthrough: a check in one case does not protect the next case', () => {
    no(fn(`  switch (req.query.mode) {\n    case 'strict':\n      if (${CHECK}) throw new Error('no');\n    case 'loose':\n      return «S»fetch(url);\n  }`), 'fallthrough');
    yes(fn(`  switch (req.query.mode) {\n    case 'strict':\n      if (${CHECK}) throw new Error('no');\n      return «S»fetch(url);\n  }`), 'control: same case');
  });

  test('a guard in a loop body protects a sink later in the same body, not one after a loop that may not run', () => {
    no(fn(`  for (const p of req.query.parts) if (${CHECK}) throw new Error('no');\n  return «S»fetch(url);`), 'brace-less loop, same line');
    no(fn(`  for (const p of req.query.parts) {\n    if (${CHECK}) throw new Error('no');\n  }\n  return «S»fetch(url);`), 'braced loop');
    yes(fn(`  for (const p of req.query.parts) {\n    if (${CHECK}) continue;\n    «S»fetch(url);\n  }`), 'control: sink in the body after the check');
    yes(fn(`  do {\n    if (${CHECK}) throw new Error('no');\n  } while (req.query.again);\n  return «S»fetch(url);`), 'a do-while body runs at least once');
  });

  test('try/catch: the catch decides whether an exception before or in the check bypasses it', () => {
    no(fn(`  try {\n    if (${CHECK}) return res.status(403).end();\n  } catch (e) {\n    console.error(e);\n  }\n  return «S»fetch(url);`), 'catch falls through');
    no(fn(`  try {\n    const host = new URL(url).hostname;\n    if (!«G»ALLOW.has(host)) return;\n  } catch (e) {\n    log(e);\n  }\n  return «S»fetch(url);`), 'a parse before the check throws into a catch that falls through');
    yes(fn(`  try {\n    if (${CHECK}) return res.status(403).end();\n  } catch (e) {\n    return res.status(400).end();\n  }\n  return «S»fetch(url);`), 'catch leaves');
    yes(fn(`  try {\n    if (${CHECK}) return;\n  } finally {\n    done();\n  }\n  return «S»fetch(url);`), 'finally runs, then the early return still leaves');
  });

  test('a sink in the else of a check: credited only when the then-branch leaves (polarity is not judged)', () => {
    no(fn(`  if («G»ALLOW.has(new URL(url).hostname)) { log('ok'); } else { «S»fetch(url); }`), 'then continues');
    yes(fn(`  if (${CHECK}) { return; } else { «S»fetch(url); }`), 'then leaves');
  });

  test('a fresh declaration after the check inside the same loop body is not a rebinding', () => {
    yes(fn(`  for (const d of req.query.dirs) {\n    if (!«G»ALLOW.has(d)) continue;\n    const p = join(d);\n    «S»fetch(p);\n  }`), 'loop body');
  });

  test('a check after the sink in a loop runs after it on the first iteration', () => {
    no(fn(`  while (more()) { «S»fetch(url); if (${CHECK}) throw new Error('no'); }`), 'same line, loop');
  });

  test('the self-scan regression: guard text inside a same-line exiting branch is that conditional', () => {
    const src = [
      'async function handle(req, res) {',
      "  const auth = await authorize(target.hostname, port, 'http');",
      "  if (!auth.ok) { note('deny', auth.code, «G»target.hostname); return deny(res, auth.code); }",
      '  const upstream = «S»http.request({ host: auth.address, port });',
      '}',
    ].join('\n');
    yes(src, 'proxy.js shape', { file: 'p.js' });
    yes(src, 'proxy.js shape, sink column unknown', { file: 'p.js', sinkCol: false });
    no(src.replace("note('deny', auth.code, «G»target.hostname); return deny(res, auth.code);", 'note(«G»target.hostname);'), 'block that does not leave', { file: 'p.js' });
  });

  test('TypeScript parses the same way', () => {
    no(`function h(req: Req, res: Res): void {\n  let url: string = req.query.u as string;\n  if (${CHECK}) res.status(403).send('no');\n  «S»fetch(url);\n}`, 'ts, no return', { file: 'a.ts' });
    yes(`function h(req: Req, res: Res): void {\n  let url: string = req.query.u as string;\n  if (${CHECK}) return;\n  «S»fetch(url);\n}`, 'ts, return', { file: 'a.ts' });
  });
});

describe('a binding of the checked name between guard and sink cancels the guard', () => {
  const G = `  if (${CHECK}) return;`;
  test('destructuring assignment, array, nested, default and rest patterns', () => {
    yes(fn(`${G}\n  «S»fetch(url);`), 'control');
    no(fn(`${G}\n  ({ url } = req.body);\n  «S»fetch(url);`), 'object pattern assignment');
    no(fn(`${G}\n  [url] = req.body.parts;\n  «S»fetch(url);`), 'array pattern');
    no(fn(`${G}\n  ({ a: { url } } = req.body);\n  «S»fetch(url);`), 'nested pattern');
    no(fn(`${G}\n  ({ url = '/x' } = req.body);\n  «S»fetch(url);`), 'default value');
    no(fn(`${G}\n  [first, ...url] = req.body.parts;\n  «S»fetch(url);`), 'rest element');
    no(fn(`${G} ({ url } = req.body); «S»fetch(url);`), 'all on one line');
  });
  test('a shadowing declaration, a loop binding and a catch parameter', () => {
    no(fn(`${G}\n  {\n    const { url } = req.body;\n    «S»fetch(url);\n  }`), 'const pattern in an inner block');
    no(fn(`${G}\n  for (const url of req.body.list) «S»fetch(url);`), 'for-of binding');
    no(fn(`${G}\n  for (url in req.body) «S»fetch(url);`), 'for-in binding');
    no(fn(`${G}\n  try { go(); } catch (url) { «S»fetch(url); }`), 'catch parameter');
  });
  test('an inner function parameter of the same name is not a rebinding of the outer variable', () => {
    yes(fn(`${G}\n  req.body.list.forEach((url) => log(url));\n  «S»fetch(url);`), 'arrow parameter');
    yes(fn(`${G}\n  const f = function (url) { url = 'x'; return url; };\n  «S»fetch(url);`), 'function expression rebinding its own parameter');
  });
  test('a property of the checked object: the checked member path or the object itself cancels, another property does not', () => {
    const OG = `  if (!«G»ALLOW.has(new URL(opts.url).hostname)) return;`;
    const f2 = (body) => `function h(req, opts) {\n${OG}\n${body}\n}`;
    yes(f2(`  «S»fetch(opts.url);`), 'control');
    no(f2(`  opts.url = req.query.next;\n  «S»fetch(opts.url);`), 'checked member reassigned');
    no(f2(`  opts = { url: req.query.next };\n  «S»fetch(opts.url);`), 'object replaced');
    no(f2(`  ({ url: opts.url } = req.query);\n  «S»fetch(opts.url);`), 'member as a destructuring target');
    yes(f2(`  opts.timeout = 5;\n  «S»fetch(opts.url);`), 'another property');
  });
  test('the statement-order fallback (a file that does not parse, or a brace language without a graph) also sees destructuring', () => {
    const broken = (body) => fn(body) + '\nconst = ;';
    no(broken(`${G}\n  ({ url } = req.body);\n  «S»fetch(url);`), 'unparseable js: object pattern');
    no(broken(`${G}\n  [url] = parts;\n  «S»fetch(url);`), 'unparseable js: array pattern');
    no(broken(`${G}\n  const { url } = req.body;\n  «S»fetch(url);`), 'unparseable js: const pattern');
    no(broken(`${G}\n  for (const url of list) «S»fetch(url);`), 'unparseable js: for-of');
    no(broken(`  if (!«G»ALLOW.has(new URL(opts.url).hostname)) return;\n  opts.url = req.query.next;\n  «S»fetch(opts.url);`), 'unparseable js: checked member');
    yes(broken(`${G}\n  const { other } = req.body;\n  «S»fetch(url);`), 'unparseable js: control');
    const go = (mid) => `func h(w http.ResponseWriter, r *http.Request) {\n\turl := r.URL.Query().Get("u")\n\tif !«G»allowed[hostOf(url)] {\n\t\treturn\n\t}\n${mid}\n\t«S»http.Get(url)\n}`;
    no(go('\turl, err := pick(r)'), 'go tuple assignment', { file: 'a.go' });
    yes(go('\tresp, err := pick(r)'), 'go control', { file: 'a.go' });
  });
});

describe('end to end through the engine', () => {
  const handler = (body) => `const express = require('express');\nconst app = express();\nconst allowedHosts = new Set(['api.example.com']);\napp.get('/p', async (req, res, next) => {\n  let url = req.query.url;\n${body}\n  res.send('ok');\n});\n`;
  const GUARD = 'if (!allowedHosts.has(new URL(url).hostname))';
  const FETCH = '  const result = await fetch(url);';
  const ssrf = async (body) => ((await runFullScan({ fileContents: { 'app.js': handler(body) }, scanRoot: null, provenance: false, deep: true, deepInCi: true }, () => {})).findings || []).filter((f) => /918/.test(String(f.cwe))).length;

  test('fake guards keep the finding; the real one clears it', async () => {
    assert.equal(await ssrf(`  ${GUARD} return res.status(403).end();\n${FETCH}`), 0, 'control: real guard');
    assert.ok(await ssrf(`  ${GUARD} res.status(403).end();\n${FETCH}`) >= 1, 'no return after the response');
    assert.ok(await ssrf(`  switch (req.query.m) {\n    case 'a':\n      ${GUARD} throw new Error('no');\n    case 'b':\n${FETCH}\n  }`) >= 1, 'switch fallthrough');
    assert.ok(await ssrf(`  ${GUARD} return res.status(403).end();\n  ({ url } = req.body);\n${FETCH}`) >= 1, 'destructuring rebinding');
  });
});

describe('a computed boolean', () => {
  test('protects through a later branch on it, unless what it was computed from is rebound first', () => {
    const f = (mid) => `function h(req) {\n  let url = req.query.u;\n  const ok = «G»ALLOW.has(new URL(url).hostname);\n${mid}  if (!ok) return;\n  «S»fetch(url);\n}`;
    assert.equal(verdict(f('')).dominates, true);
    assert.equal(verdict(f('  url = req.query.v;\n')).dominates, false);
    assert.equal(verdict(f('  ({ url } = req.body);\n')).dominates, false);
    assert.equal(verdict(`function h(req) {\n  let url = req.query.u;\n  const ok = «G»ALLOW.has(new URL(url).hostname);\n  if (!ok) console.log('no');\n  «S»fetch(url);\n}`).dominates, false, 'branch only logs');
  });
});
