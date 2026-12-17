// The unseen set (bench/unseen): paired scoring, the manifest check, chunk accounting, and the rule that a report never carries the
// content of an entry.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { verdictOf, verdictRow, scorePaired, stagesMet, VERDICT_ROW_KEYS } from '../../bench/unseen/paired.mjs';
import { checkManifest, admitUnseen, isOnOrAfterCutoff, sizeReport, loadProtocol } from '../../bench/unseen/intake.mjs';
import { planChunks, collect, buildReport } from '../../bench/unseen/run.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const protocol = loadProtocol();
const entry = (i, over = {}) => ({ id: `GHSA-test-${String(i).padStart(4, '0')}`, cve: null, cwe: 'CWE-22', repo: `owner${i}/repo${i}`, fixCommit: `f${i}`, parentCommit: `p${i}`, files: ['src/a.ts'], language: 'typescript', publishedAt: '2026-11-02T10:00:00Z', ...over });
const row = (e, over = {}) => ({ id: e.id, cwe: e.cwe, language: e.language, tpLocal: 0, fnLocal: 1, fpLocal: 0, tnLocal: 1, survivedFix: 0, ...over });
const HASH = 'sha256:test';

test('a verdict is detected only when the report is gone from the fixed version', () => {
  assert.equal(verdictOf({ tpLocal: 1, survivedFix: 0 }), 'detected');
  assert.equal(verdictOf({ tpLocal: 1, survivedFix: 1 }), 'undiscriminated');
  assert.equal(verdictOf({ tpLocal: 0, fpLocal: 1 }), 'post-only');
  assert.equal(verdictOf({ tpLocal: 0, fpLocal: 0 }), 'missed');
});

test('an engine that reports on both versions of every entry scores paired recall 0 and precision 0', () => {
  const entries = Array.from({ length: 40 }, (_, i) => entry(i));
  const s = scorePaired({ rows: entries.map((e) => row(e, { tpLocal: 1, fnLocal: 0, survivedFix: 1 })), manifestEntries: entries, protocolHash: HASH });
  assert.equal(s.all.total.status, 'reportable');
  assert.equal(s.all.total.pairedRecall, 0);
  assert.equal(s.all.total.pairedPrecision, 0);
  assert.equal(s.all.total.byVerdict.undiscriminated, 40);
});

test('paired counts: a report that does not discriminate is a false positive and a false negative', () => {
  const entries = Array.from({ length: 40 }, (_, i) => entry(i));
  const rows = entries.map((e, i) => row(e, i < 10 ? { tpLocal: 1, fnLocal: 0 } : i < 14 ? { tpLocal: 1, fnLocal: 0, survivedFix: 1 } : i < 16 ? { fpLocal: 1, tnLocal: 0 } : {}));
  const t = scorePaired({ rows, manifestEntries: entries, protocolHash: HASH }).all.total;
  assert.deepEqual(t.byVerdict, { detected: 10, undiscriminated: 4, 'post-only': 2, missed: 24 });
  assert.equal(t.pairedRecall, 10 / 40);
  assert.equal(t.pairedPrecision, 10 / 16);
  assert.ok(t.recallInterval.low < 0.25 && t.recallInterval.high > 0.25);
});

test('below the minimum a language reports counts and no rate', () => {
  const entries = Array.from({ length: 5 }, (_, i) => entry(i));
  const t = scorePaired({ rows: entries.map((e) => row(e, { tpLocal: 1 })), manifestEntries: entries, protocolHash: HASH }).all.total;
  assert.equal(t.status, 'insufficient_population');
  assert.equal(t.pairedRecall, undefined);
  assert.equal(stagesMet(t, protocol.targets).status, 'unmeasured');
});

test('the tier views keep every entry in the denominator and count only reports of that tier', () => {
  const entries = Array.from({ length: 30 }, (_, i) => entry(i));
  const rows = entries.map((e, i) => row(e, i < 6 ? { tpLocal: 1, detectionTier: 'confirmed' } : i < 12 ? { tpLocal: 1, detectionTier: 'lead' } : i < 15 ? { tpLocal: 1 } : {}));
  const s = scorePaired({ rows, manifestEntries: entries, protocolHash: HASH });
  assert.equal(s.all.total.byVerdict.detected, 15);
  assert.equal(s.byTier.confirmed.total.byVerdict.detected, 6);
  assert.equal(s.byTier.confirmed.total.entries, 30);
  assert.equal(s.byTier.lead.total.byVerdict.detected, 6);
});

test('denominators: an unscored entry is in no denominator, and a missing one is reported', () => {
  const entries = Array.from({ length: 4 }, (_, i) => entry(i));
  const s = scorePaired({ rows: [row(entries[0]), row(entries[0]), row(entry(99))], unscored: [{ id: entries[1].id, reason: 'not fetched' }], manifestEntries: entries, protocolHash: HASH });
  assert.equal(s.denominators.scored, 1);
  assert.equal(s.denominators.unscored, 1);
  assert.equal(s.denominators.unaccounted, 2);
  assert.equal(s.denominators.reconciles, false);
});

test('a report carries no path, line, finding text or source of an entry', () => {
  const entries = Array.from({ length: 3 }, (_, i) => entry(i, { files: ['SECRETPATH/handler.ts'], summary: 'SECRETSUMMARY of the defect' }));
  const rows = entries.map((e) => row(e, { matchedLine: 4242, matchedParser: 'SECRETPARSER', discovery: { pre: { freshList: [{ file: 'SECRETPATH/handler.ts', line: 7, description: 'SECRETFINDING' }] } } }));
  assert.deepEqual(Object.keys(verdictRow(rows[0])), [...VERDICT_ROW_KEYS]);
  const report = buildReport({ label: 'unit', protocol, protocolHash: HASH, manifestSha256: 'sha256:m', entries, rows, unscored: [], incomplete: [], engineVersion: '0.0.0', configuration: 'deep', model: null, startedAt: 'a', finishedAt: 'b' });
  const text = JSON.stringify(report);
  for (const secret of ['SECRETPATH', 'SECRETSUMMARY', 'SECRETPARSER', 'SECRETFINDING', '4242', 'handler.ts']) assert.ok(!text.includes(secret), `the report leaks ${secret}`);
  assert.equal(report.scoring.verdicts.length, 3);
});

test('the manifest check passes a valid set and names every way a set stops being unseen', () => {
  const good = { cutoff: protocol.cutoff, entries: [entry(1), entry(2)] };
  assert.deepEqual(checkManifest({ manifest: good, protocol }), []);
  const early = checkManifest({ manifest: { cutoff: protocol.cutoff, entries: [entry(1, { publishedAt: '2026-09-30T23:59:59Z' })] }, protocol });
  assert.equal(early.length, 1);
  assert.match(early[0], /before the cutoff/);
  assert.match(checkManifest({ manifest: good, protocol, otherIds: new Set([entry(2).id]) })[0], /another manifest/);
  assert.match(checkManifest({ manifest: { cutoff: protocol.cutoff, entries: [entry(1, { publishedAt: undefined })] }, protocol })[0], /no publication time/);
  assert.match(checkManifest({ manifest: { cutoff: protocol.cutoff, entries: [entry(1), entry(1)] }, protocol })[0], /recorded twice/);
  assert.match(checkManifest({ manifest: { cutoff: '2026-01-01', entries: [] }, protocol })[0], /not the protocol cutoff/);
});

test('admission: the cutoff, the weakness class, the fix commit and the language all decide', () => {
  const commit = { sha: 'f', parents: [{ sha: 'p' }], files: [{ status: 'modified', filename: 'src/a.py' }, { status: 'modified', filename: 'tests/test_a.py' }] };
  const adv = { published_at: '2026-10-01T00:00:00Z', cwes: [{ cwe_id: 'CWE-22' }] };
  const o = { cutoff: '2026-10-01', languages: ['python'] };
  assert.deepEqual(admitUnseen(adv, commit, o), { cwe: 'CWE-22', parent: 'p', files: ['src/a.py'], language: 'python' });
  assert.equal(admitUnseen({ ...adv, published_at: '2026-09-30T23:00:00Z' }, commit, o).reason, 'published before the cutoff');
  assert.equal(admitUnseen({ ...adv, cwes: [] }, commit, o).reason, 'no weakness class');
  assert.equal(admitUnseen(adv, { ...commit, files: [commit.files[1]] }, o).reason, 'fix modified no implementation file');
  assert.equal(admitUnseen(adv, commit, { ...o, languages: ['typescript'] }).reason, 'primary file is another language');
  assert.equal(isOnOrAfterCutoff('not a date', '2026-10-01'), false);
  assert.equal(isOnOrAfterCutoff('2026-10-02T00:00:00Z', 'October'), false);
});

test('a chunk that failed leaves its entries unscored with the reason, never missed', () => {
  const entries = Array.from({ length: 5 }, (_, i) => entry(i));
  const chunks = planChunks(entries, 2);
  assert.deepEqual(chunks.map((c) => [c.offset, c.ids.length]), [[0, 2], [2, 2], [4, 1]]);
  const results = new Map([[0, { report: { perEntry: [row(entries[0])], population: { unscored: [{ id: entries[1].id, reason: 'not fetched' }] } } }], [2, { reason: 'runner exit 134' }]]);
  const { rows, unscored, incomplete } = collect(chunks, results);
  assert.equal(rows.length, 1);
  assert.deepEqual(incomplete.map((c) => c.offset), [2, 4]);
  assert.equal(unscored.length, 4);
  assert.match(unscored.find((u) => u.id === entries[2].id).reason, /runner exit 134/);
  const report = buildReport({ label: 'unit', protocol, protocolHash: HASH, manifestSha256: 'sha256:m', entries, rows, unscored, incomplete, engineVersion: '0.0.0', configuration: 'deep', model: null, startedAt: 'a', finishedAt: 'b' });
  assert.equal(report.complete, false);
  assert.equal(report.scoring.denominators.reconciles, true);
  assert.equal(report.scoring.all.total.byVerdict.missed, 1);
});

test('sizes state the shortfall per language', () => {
  const r = sizeReport({ entries: [entry(1), entry(2, { language: 'python' })] }, protocol);
  assert.equal(r.typescript.entries, 1);
  assert.equal(r.typescript.shortfall, protocol.languages.typescript.minimumEntries - 1);
  assert.equal(r.haskell.entries, 0);
});

test('the recorded unseen set obeys the protocol (run.mjs --check exits 0)', () => {
  const r = spawnSync(process.execPath, [path.join(REPO, 'bench', 'unseen', 'run.mjs'), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /unseen set valid/);
});
