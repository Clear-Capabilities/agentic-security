// The security TODO detector matches its security vocabulary as whole words (identifiers split on camelCase and underscores), not as
// substrings, and only in the marker comment's own text. Pinned in both directions with sources written for this file.

import test from 'node:test';
import assert from 'node:assert/strict';
import { scanTodosNearSecurity } from '../src/engine.js';

const hits = (src, file = 'x.txt') => scanTodosNearSecurity(file, src).length;

test('todo-marker: a marker next to a word that only CONTAINS a security word is not reported', () => {
  assert.equal(hits('-- TODO: credit the author\nmodule Foo where\n', 'Foo.hs'), 0);
  assert.equal(hits('-- FIXME later\nimport Data.Hashable\n', 'Foo.hs'), 0);
  assert.equal(hits('// TODO tidy\nconst tokenizerStream = 1\n', 'a.js'), 0);
});

test('todo-marker: a marker whose OWN text names a security gap is reported; a security identifier on a neighbouring line is not evidence', () => {
  assert.equal(hits('// TODO validate the JWT signature here\nfoo()\n', 'a.js'), 1);
  assert.equal(hits('// TODO: add authentication before this is exposed\nfoo()\n', 'a.js'), 1);
  // Before the accuracy fix these three were reported because of the identifier on the next line.
  assert.equal(hits('-- TODO tighten\ncheckAuthToken :: Token -> Bool\n', 'Foo.hs'), 0);
  assert.equal(hits('# TODO fix\ndef check_password(p):\n', 'a.py'), 0);
  assert.equal(hits('// HACK skip\nfunction verifySession(req) {}\n', 'a.js'), 0);
});

test('todo-marker: a marker with no security word in its window is not reported', () => {
  assert.equal(hits('// TODO rename\nconst total = 1\n', 'a.js'), 0);
});

test('todo-marker: prose, Roman numerals and strings are not developer notes (PRD FR 07)', () => {
  assert.equal(hits('// see chapter XXX of the token specification\nfoo()\n', 'a.js'), 0);
  assert.equal(hits('const s = "TODO: login";\nfoo()\n', 'a.js'), 0);
  assert.equal(hits('// Henry XXX signed the password policy\n', 'a.js'), 0);
  assert.equal(hits('// XXX: password check is bypassed\n', 'a.js'), 1);
  assert.equal(hits('// FIXME(bob) verify the session\n', 'a.js'), 1);
});

test('todo-marker: a note is hardening advice, not a vulnerability', () => {
  const f = scanTodosNearSecurity('a.js', '// TODO validate the JWT\n')[0];
  assert.equal(f.kind, 'hardening');
  assert.equal(f.severity, 'low');
});
