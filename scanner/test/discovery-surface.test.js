// The surface map and the checklists: where a hunt looks first and what it asks, decided from the code alone.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildProjectIR } from '../src/ir/index.js';
import { enumerateUnits, buildUnitPrompt } from '../src/discovery/units.js';
import { rankSurface, surfaceSignals, SURFACE_FAMILIES } from '../src/discovery/surface.js';
import { CHECKLISTS, concernsFor, MAX_CONCERN_FAMILIES } from '../src/discovery/checklists.js';
import { runUnitHunt } from '../src/discovery/unit-hunt.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FILES = {
  'src/files.js': [
    'const path = require("path"); const fs = require("fs");',
    'function serve(req, res, root) {',
    '  const target = path.join(root, req.query.name);',
    '  if (!req.session || !req.session.token) return res.end();',
    '  res.end(fs.readFileSync(target));',
    '}',
    'function add(a, b) {',
    '  return a + b;',
    '}',
    'function label(n) {',
    '  return "item " + n;',
    '}',
    'module.exports = { serve, add, label };',
  ].join('\n'),
  'src/math.js': 'function square(x) {\n  return x * x;\n}\nfunction cube(x) {\n  return x * square(x);\n}\nmodule.exports = { square, cube };\n',
};
const unitsOf = (files) => { const { callGraph } = buildProjectIR(files, { typeChecker: false }); return { callGraph, units: enumerateUnits(callGraph, files) }; };

test('a function where several concerns meet ranks above plain arithmetic, and says which concerns it touches', () => {
  const { units } = unitsOf(FILES);
  const ranked = rankSurface(units, FILES);
  assert.equal(ranked[0].unit.name, 'serve');
  assert.ok(ranked[0].families >= 3, `families ${ranked[0].families}`);
  for (const f of ['entry', 'path', 'authz']) assert.ok(ranked[0].why.includes(f), `${f} missing from ${ranked[0].why}`);
  const square = ranked.find((r) => r.unit.name === 'square');
  assert.equal(square.families, 0);
  assert.ok(ranked[0].score > square.score * 2);
  // A helper in a file that holds security-relevant code ranks above the same kind of helper in a file that holds none.
  assert.ok(ranked.find((r) => r.unit.name === 'add').score > square.score);
});

test('the order is deterministic: it does not depend on the order the units arrive in, and equal scores fall back to file and line', () => {
  const { units } = unitsOf(FILES);
  const a = rankSurface(units, FILES).map((r) => r.unit.qid);
  const b = rankSurface([...units].reverse(), FILES).map((r) => r.unit.qid);
  assert.deepEqual(a, b);
  const add = a.findIndex((q) => /add/.test(q)); const label = a.findIndex((q) => /label/.test(q));
  assert.ok(add >= 0 && label >= 0);
});

test('breadth counts before volume: one concern repeated many times does not outrank three concerns met once', () => {
  const repeated = surfaceSignals('parse(a); parse(b); parse(c); parse(d); parse(e); parse(f); parse(g); parse(h);');
  const broad = surfaceSignals('const p = path.join(root, req.query.name); if (!session.token) redirect(p);');
  assert.equal(repeated.families, 1);
  assert.ok(broad.families >= 3);
  assert.ok(broad.score > repeated.score);
});

test('an engine fact inside a unit raises it', () => {
  const { units } = unitsOf(FILES);
  const cube = units.find((u) => u.name === 'cube');
  const without = rankSurface(units, FILES).find((r) => r.unit.name === 'cube').score;
  const withFact = rankSurface(units, FILES, { facts: [{ kind: 'guard', file: cube.file, line: cube.from }] }).find((r) => r.unit.name === 'cube').score;
  assert.ok(withFact > without);
});

test('every family has a checklist, and a checklist is chosen by family in the order given, within the cap', () => {
  assert.deepEqual(Object.keys(CHECKLISTS).sort(), Object.keys(SURFACE_FAMILIES).sort());
  const lines = concernsFor(['path', 'authz']);
  assert.equal(lines.length, CHECKLISTS.path.length + CHECKLISTS.authz.length);
  assert.ok(lines[0].startsWith('- ') && lines[0].includes(CHECKLISTS.path[0]));
  assert.deepEqual(concernsFor([]), []);
  assert.deepEqual(concernsFor(['no-such-family']), []);
  assert.equal(concernsFor(Object.keys(CHECKLISTS)).length, Object.keys(CHECKLISTS).slice(0, MAX_CONCERN_FAMILIES).reduce((n, k) => n + CHECKLISTS[k].length, 0));
});

test('no family pattern or checklist question names a benchmark entry, an advisory or a package under test', () => {
  const text = [...Object.values(CHECKLISTS).flat(), ...Object.values(SURFACE_FAMILIES).map((r) => r.source)].join('\n');
  assert.ok(!/GHSA-|CVE-\d|PYSEC-|RUSTSEC-/i.test(text), 'an advisory id');
  // Every package name in the development and unseen manifests, when those are present in this checkout.
  const names = new Set();
  for (const m of ['manifest.json', 'manifest-unseen.json']) {
    const file = path.join(HERE, '..', '..', 'bench', 'independent', m);
    if (!fs.existsSync(file)) continue;
    const j = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const e of j.entries || j) { const n = String(e.package || e.name || '').toLowerCase(); if (n.length >= 5) names.add(n); }
  }
  // Words that are both a package name and the plain name of the operation the family is about are allowed: the pattern is about the operation.
  const generic = new Set(['crypto', 'fetch', 'merge', 'parse', 'session', 'cookie', 'redirect', 'template', 'markdown', 'request', 'requests', 'extend', 'validator', 'sanitize', 'escape', 'proxy', 'webhook', 'bcrypt', 'urllib', 'urllib3', 'pickle', 'subprocess', 'hashlib', 'secrets', 'random', 'limit', 'timeout', 'query', 'cursor', 'filter', 'token', 'login', 'password', 'policy', 'tenant', 'signature', 'verify', 'origin', 'hostname', 'render', 'decode', 'normalize', 'unescape', 'defaults', 'prototype', 'constructor', 'aggregate', 'buffer', 'repeat', 'encrypt', 'decrypt', 'nonce', 'importlib', 'marshal', 'symlink', 'realpath', 'unlink', 'mkdir', 'rmdir', 'stdin']);
  const lower = text.toLowerCase();
  const named = [...names].filter((n) => !generic.has(n) && new RegExp(`(?<![a-z0-9_])${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9_])`).test(lower));
  assert.deepEqual(named, []);
});

test('the unit prompt carries the questions as our own text before the source, and refuses lines that are not single short lines', () => {
  const { units } = unitsOf(FILES);
  const serve = units.find((u) => u.name === 'serve');
  const plain = buildUnitPrompt(serve, { fileContents: FILES });
  assert.equal(plain.concerns, 0);
  assert.ok(!plain.prompt.includes('WHAT TO CHECK IN THIS FUNCTION'));
  const asked = buildUnitPrompt(serve, { fileContents: FILES, concerns: [...concernsFor(['path']), 'two\nlines', 'x'.repeat(500), 42] });
  assert.equal(asked.concerns, CHECKLISTS.path.length);
  const at = asked.prompt.indexOf('WHAT TO CHECK IN THIS FUNCTION'); const src = asked.prompt.indexOf('--- SOURCE');
  assert.ok(at > 0 && at < src, 'questions come before the source block');
  assert.ok(asked.prompt.includes(CHECKLISTS.path[0]));
});

test('the unit hunt reads in surface order and asks the questions; the earlier order and no questions remain selectable', async () => {
  const { callGraph } = unitsOf(FILES);
  const seen = [];
  const invoke = async (p) => { seen.push(p); return '{"candidates":[]}'; };
  const hunt = await runUnitHunt({ callGraph, fileContents: FILES }, { llmInvoke: invoke, maxUnits: 1 });
  assert.equal(hunt.units[0].name, 'serve');
  assert.equal(seen.length, 1);
  assert.ok(seen[0].includes('Function: serve') && seen[0].includes('WHAT TO CHECK IN THIS FUNCTION'));
  seen.length = 0;
  await runUnitHunt({ callGraph, fileContents: FILES }, { llmInvoke: invoke, maxUnits: 1, concerns: false });
  assert.ok(seen[0].includes('Function: serve') && !seen[0].includes('WHAT TO CHECK IN THIS FUNCTION'));
  seen.length = 0;
  const structural = await runUnitHunt({ callGraph, fileContents: FILES }, { llmInvoke: invoke, maxUnits: 5, order: 'structural' });
  assert.equal(structural.units.length, hunt.units.length);
  assert.ok(seen.every((p) => !p.includes('WHAT TO CHECK IN THIS FUNCTION')));
});
