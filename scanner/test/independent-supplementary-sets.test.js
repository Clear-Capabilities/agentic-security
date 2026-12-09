// Supplementary advisory sets (Haskell, and extra entries of one language): the pure admission decisions.
//
// These sets sit beside the main population and never enter it. What must hold: an advisory is admitted only with a weakness
// class assigned by its database and exactly one fix commit that modified an implementation file of the stated language, and
// every other advisory is left out with a counted reason. Each rule is pinned in both directions.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readAdvisory, singleFixCommit, isHaskellImplementation } from '../../bench/independent/mine-haskell.mjs';
import { bodyAndCursor, admit } from '../../bench/independent/mine-supplement.mjs';

const BENCH = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'bench', 'independent');
const FENCE = '`'.repeat(3);
const advisoryText = ({ cwe = 'cwe = [22]', refs = [['FIX', 'https://github.com/o/r/commit/0123456789abcdef']] } = {}) => [
  `${FENCE}toml`, '[advisory]', 'id = "HSEC-2099-0001"', cwe, 'aliases = ["CVE-2099-1", "GHSA-xxxx"]', '',
  ...refs.flatMap(([type, url]) => ['[[references]]', `type = "${type}"`, `url = "${url}"`, '']),
  FENCE, '', '# Reads a file outside the served directory', '', 'Body.',
].join('\n');

test('a Haskell advisory header yields its id, weakness class, aliases, fix references and title', () => {
  const a = readAdvisory(advisoryText());
  assert.equal(a.id, 'HSEC-2099-0001');
  assert.deepEqual(a.cwes, ['22']);
  assert.deepEqual(a.aliases, ['CVE-2099-1', 'GHSA-xxxx']);
  assert.deepEqual(a.fixes, ['https://github.com/o/r/commit/0123456789abcdef']);
  assert.equal(a.title, 'Reads a file outside the served directory');
  assert.equal(readAdvisory('# no header at all'), null);
});

test('a reference that is not typed as a fix is not a fix reference', () => {
  const a = readAdvisory(advisoryText({ refs: [['REPORT', 'https://github.com/o/r/commit/0123456789abcdef']] }));
  assert.deepEqual(a.fixes, []);
  assert.equal(singleFixCommit(a).reason, 'no fix reference');
});

test('exactly one fix commit is admitted; none, several, a non-commit link and a missing class are each left out with a reason', () => {
  assert.deepEqual(singleFixCommit(readAdvisory(advisoryText())), { owner: 'o', repo: 'r', sha: '0123456789abcdef' });
  const two = advisoryText({ refs: [['FIX', 'https://github.com/o/r/commit/0123456789abcdef'], ['FIX', 'https://github.com/o/r/commit/fedcba9876543210']] });
  assert.equal(singleFixCommit(readAdvisory(two)).reason, 'more than one fix reference');
  const pull = advisoryText({ refs: [['FIX', 'https://github.com/o/r/pull/12']] });
  assert.equal(singleFixCommit(readAdvisory(pull)).reason, 'fix reference is not a commit');
  assert.equal(singleFixCommit(readAdvisory(advisoryText({ cwe: 'cwe = []' }))).reason, 'no weakness class');
});

test('only Haskell implementation files count as the changed code', () => {
  assert.equal(isHaskellImplementation('src/Network/Wai/Static.hs'), true);
  assert.equal(isHaskellImplementation('Data/Text.lhs'), true);
  assert.equal(isHaskellImplementation('test/StaticSpec.hs'), false);
  assert.equal(isHaskellImplementation('src/Network/StaticSpec.hs'), false);
  assert.equal(isHaskellImplementation('bench/Main.hs'), false);
  assert.equal(isHaskellImplementation('cbits/decode.c'), false);
});

test('the committed Haskell set carries only database-labelled entries and never overlaps the main population', () => {
  const h = JSON.parse(fs.readFileSync(path.join(BENCH, 'manifest-haskell.json'), 'utf8'));
  const main = new Set(JSON.parse(fs.readFileSync(path.join(BENCH, 'manifest.json'), 'utf8')).entries.map((e) => e.id));
  assert.ok(h.entries.length > 0);
  for (const e of h.entries) {
    assert.equal(e.language, 'haskell');
    assert.equal(e.labelSource, 'haskell-security-advisory-database');
    assert.match(e.cwe, /^CWE-\d+$/);
    assert.match(e.fixCommit, /^[0-9a-f]{40}$/);
    assert.match(e.parentCommit, /^[0-9a-f]{40}$/);
    assert.ok(e.files.length > 0 && e.files.every(isHaskellImplementation));
    assert.equal(main.has(e.id), false);
  }
});

test('the next-page cursor is read from the link header, and absent when there is no next page', () => {
  const head = 'HTTP/2.0 200 OK\r\nLink: <https://api.example/advisories?per_page=100&after=ABC123&x=1>; rel="next", <https://api.example/advisories?before=ZZZ>; rel="prev"\r\n\r\n';
  assert.deepEqual(bodyAndCursor(head + '[{"ghsa_id":"G-1"}]'), { body: [{ ghsa_id: 'G-1' }], next: 'ABC123' });
  const last = 'HTTP/2.0 200 OK\r\nLink: <https://api.example/advisories?before=ZZZ>; rel="prev"\r\n\r\n[]';
  assert.deepEqual(bodyAndCursor(last), { body: [], next: null });
  assert.equal(bodyAndCursor('HTTP/2.0 200 OK\r\n\r\nnot json'), null);
});

test('a supplementary entry needs a weakness class, a parent commit and a modified implementation file of the stated language', () => {
  const advisory = { cwes: [{ cwe_id: 'CWE-22' }] };
  const commit = { parents: [{ sha: 'p'.repeat(40) }], files: [{ status: 'modified', filename: 'app/views.py' }, { status: 'modified', filename: 'tests/test_views.py' }, { status: 'added', filename: 'app/new.py' }] };
  assert.deepEqual(admit(advisory, commit, 'python'), { files: ['app/views.py'], cwe: 'CWE-22', parent: 'p'.repeat(40) });
  assert.equal(admit({ cwes: [] }, commit, 'python').reason, 'no weakness class');
  assert.equal(admit(advisory, { files: commit.files }, 'python').reason, 'commit or its parent not found');
  assert.equal(admit(advisory, { parents: commit.parents, files: [{ status: 'modified', filename: 'tests/test_views.py' }] }, 'python').reason, 'fix modified no implementation file');
  assert.equal(admit(advisory, { parents: commit.parents, files: [{ status: 'modified', filename: 'web/app.ts' }, { status: 'modified', filename: 'app/views.py' }] }, 'python').reason, 'primary file is another language');
});
