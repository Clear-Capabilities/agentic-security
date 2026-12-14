// Pre-publish release gate — unit tests for the pure decision functions.
//
// See scripts/release-check.mjs for the full design rationale. The shape
// mirrors test/scorecard-gate.test.js on purpose: the I/O + child-process
// path is proven by hand (broken and restored, both directions, exit codes
// captured) in the release report; these tests pin the decision logic on
// constructed inputs so a refactor cannot quietly loosen a check.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  CHECKS,
  plannedCheckIds,
  evaluateWorkingTree,
  evaluateVersionConsistency,
  evaluateChangelogs,
  evaluateBundleIntegrity,
  evaluateHeadPushed,
  evaluateRemoteCi,
  readCheckTiers,
  CHECK_TIERS_FILE,
  pathFilterMatches,
  changedPathsOf,
  evaluateGaMilestone,
  parseCheckRunLines,
  evaluateCommandGate,
  evaluateAttestationSelfCheck,
  extractVersionsFromSource,
  scorecardFacts,
  RELEASE_GROUPS,
  resolveGroups,
  groupNames,
  parseSelection,
  main as runReleaseGate,  closureGateScript, HOSTED_CLOSURE_NOTE,
} from '../../scripts/release-check.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// ---------------------------------------------------------------- check 1
test('release-gate — clean working tree passes', () => {
  const r = evaluateWorkingTree({ porcelain: '' });
  assert.equal(r.ok, true);
  assert.deepEqual(r.errors, []);
});

test('release-gate — uncommitted change fails and names the file', () => {
  const r = evaluateWorkingTree({ porcelain: ' M scanner/src/engine.js\n' });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /scanner\/src\/engine\.js/.test(e)));
  assert.ok(r.errors.some(e => /commit or stash/i.test(e)));
});

test('release-gate — untracked file fails too', () => {
  const r = evaluateWorkingTree({ porcelain: '?? scripts/scratch.mjs\n' });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /scripts\/scratch\.mjs/.test(e)));
});

// ---------------------------------------------------------------- check 2
function versionSources(overrides = {}) {
  const base = {
    'scanner/package.json': ['1.2.3'],
    '.claude-plugin/plugin.json': ['1.2.3'],
    '.claude-plugin/marketplace.json': ['1.2.3', '1.2.3'],
    'CLAUDE.md': ['1.2.3'],
    'README.md': ['1.2.3'],
  };
  return Object.entries({ ...base, ...overrides })
    .map(([label, versions]) => ({ label, versions }));
}

test('release-gate — all version strings agree → pass, version reported', () => {
  const r = evaluateVersionConsistency({ sources: versionSources() });
  assert.equal(r.ok, true);
  assert.equal(r.version, '1.2.3');
  assert.deepEqual(r.errors, []);
});

test('release-gate — version mismatch in one file fails and names both values', () => {
  const r = evaluateVersionConsistency({
    sources: versionSources({ 'README.md': ['1.2.2'] }),
  });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /README\.md/.test(e) && /1\.2\.2/.test(e) && /1\.2\.3/.test(e)));
});

test('release-gate — marketplace.json half-bumped fails (both occurrences checked)', () => {
  const r = evaluateVersionConsistency({
    sources: versionSources({ '.claude-plugin/marketplace.json': ['1.2.3', '1.2.2'] }),
  });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /marketplace\.json/.test(e) && /1\.2\.2/.test(e)));
});

test('release-gate — a source with no version string at all fails', () => {
  const r = evaluateVersionConsistency({ sources: versionSources({ 'CLAUDE.md': [] }) });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /CLAUDE\.md/.test(e) && /no version/i.test(e)));
});

test('release-gate — version extraction pulls every occurrence from a source', () => {
  assert.deepEqual(
    extractVersionsFromSource('.claude-plugin/marketplace.json',
      '{"metadata":{"version":"9.9.9"},"plugins":[{"version":"9.9.8"}]}'),
    ['9.9.9', '9.9.8']
  );
  assert.deepEqual(extractVersionsFromSource('CLAUDE.md', '**Version:** 9.9.9  \n'), ['9.9.9']);
  assert.deepEqual(
    extractVersionsFromSource('README.md',
      '[![Version](https://img.shields.io/badge/version-9.9.9-blue)]()'),
    ['9.9.9']
  );
  assert.deepEqual(
    extractVersionsFromSource('scanner/package.json', '{"name":"x","version":"9.9.9"}'),
    ['9.9.9']
  );
  // gemini-extension.json drifted ~60 minor versions behind before it was
  // added to VERSION_FILES (docs-overhaul PRD, P0 item 0.1) — top-level
  // "version" only, same as package.json/plugin.json.
  assert.deepEqual(
    extractVersionsFromSource('gemini-extension.json', '{"name":"x","version":"9.9.9"}'),
    ['9.9.9']
  );
});

// ---------------------------------------------------------------- check 3
test('release-gate — changelog entry present in both files → pass', () => {
  const r = evaluateChangelogs({
    version: '1.2.3',
    changelogs: [
      { label: 'CHANGELOG.md', content: '# Changelog\n\n## 1.2.3 — a title\n\nbody\n' },
      { label: 'scanner/CHANGELOG.md', content: '# Changelog\n\n## 1.2.3 — a title\n' },
    ],
  });
  assert.equal(r.ok, true);
});

test('release-gate — missing changelog entry fails and names the file', () => {
  const r = evaluateChangelogs({
    version: '1.2.3',
    changelogs: [
      { label: 'CHANGELOG.md', content: '## 1.2.3 — a title\n' },
      { label: 'scanner/CHANGELOG.md', content: '## 1.2.2 — older\n' },
    ],
  });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /scanner\/CHANGELOG\.md/.test(e) && /1\.2\.3/.test(e)));
  assert.ok(!r.errors.some(e => /^CHANGELOG\.md/.test(e)));
});

test('release-gate — a generated changelog copy gets its own remedy', () => {
  const r = evaluateChangelogs({
    version: '1.2.3',
    changelogs: [{
      label: 'scanner/CHANGELOG.md',
      content: '## 1.2.2 — older\n',
      remedy: 'this file is generated — run the sync script.',
    }],
  });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /generated/.test(e) && /sync/.test(e)));
});

test('release-gate — unreadable changelog fails, is not treated as satisfied', () => {
  const r = evaluateChangelogs({
    version: '1.2.3',
    changelogs: [{ label: 'CHANGELOG.md', content: null }],
  });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /unreadable|missing/i.test(e)));
});

test('release-gate — a prefix version does not satisfy the entry (1.2.30 !== 1.2.3)', () => {
  const r = evaluateChangelogs({
    version: '1.2.3',
    changelogs: [{ label: 'CHANGELOG.md', content: '## 1.2.30 — later release\n' }],
  });
  assert.equal(r.ok, false);
});

// ---------------------------------------------------------------- check 4
test('release-gate — bundle sha matches sidecar → pass', () => {
  const r = evaluateBundleIntegrity({ bundleSha256: 'a'.repeat(64), sidecarSha256: 'a'.repeat(64) });
  assert.equal(r.ok, true);
});

test('release-gate — bundle sha mismatch fails and prints both hashes', () => {
  const r = evaluateBundleIntegrity({ bundleSha256: 'a'.repeat(64), sidecarSha256: 'b'.repeat(64) });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => e.includes('a'.repeat(64)) && e.includes('b'.repeat(64))));
  assert.ok(r.errors.some(e => /npm run build/.test(e)));
});

test('release-gate — missing bundle fails', () => {
  const r = evaluateBundleIntegrity({ bundleSha256: null, sidecarSha256: 'b'.repeat(64) });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /agentic-security\.mjs/.test(e)));
});

test('release-gate — missing sidecar fails (unverifiable is not satisfied)', () => {
  const r = evaluateBundleIntegrity({ bundleSha256: 'a'.repeat(64), sidecarSha256: null });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /\.sha256/.test(e)));
});

// ---------------------------------------------------------------- check 9
test('release-gate — HEAD contained in origin/main → pass', () => {
  const r = evaluateHeadPushed({
    headSha: 'deadbeef',
    remoteRefsContainingHead: ['origin/main', 'origin/feat/x'],
  });
  assert.equal(r.ok, true);
});

test('release-gate — HEAD not on origin/main fails and names the remedy', () => {
  const r = evaluateHeadPushed({ headSha: 'deadbeef', remoteRefsContainingHead: [] });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /deadbeef/.test(e) && /origin\/main/.test(e)));
  assert.ok(r.errors.some(e => /push/i.test(e)));
});

test('release-gate — HEAD only on a feature branch still fails', () => {
  const r = evaluateHeadPushed({
    headSha: 'deadbeef',
    remoteRefsContainingHead: ['origin/feat/x'],
  });
  assert.equal(r.ok, false);
});

// --------------------------------------------------------------- check 10
test('release-gate — all remote check runs successful → pass', () => {
  const r = evaluateRemoteCi({
    cliAvailable: true,
    authenticated: true,
    checkRuns: [
      { name: 'ci', status: 'completed', conclusion: 'success' },
      { name: 'bench', status: 'completed', conclusion: 'skipped' },
    ],
  });
  assert.equal(r.ok, true);
});

test('release-gate — a failing remote check run fails the gate', () => {
  const r = evaluateRemoteCi({
    cliAvailable: true,
    authenticated: true,
    checkRuns: [
      { name: 'ci', status: 'completed', conclusion: 'success' },
      { name: 'bench', status: 'completed', conclusion: 'failure' },
    ],
  });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /bench/.test(e) && /failure/.test(e)));
});

test('release-gate — an in-progress remote check run fails (not yet green)', () => {
  const r = evaluateRemoteCi({
    cliAvailable: true,
    authenticated: true,
    checkRuns: [{ name: 'ci', status: 'in_progress', conclusion: null }],
  });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /in_progress/.test(e)));
});

test('release-gate — zero remote check runs fails (nothing proved green)', () => {
  const r = evaluateRemoteCi({ cliAvailable: true, authenticated: true, checkRuns: [] });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /no .*check/i.test(e)));
});

test('release-gate — missing forge CLI fails rather than silently passing', () => {
  const r = evaluateRemoteCi({ cliAvailable: false, authenticated: false, checkRuns: null });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /unverifiable|not available|unavailable/i.test(e)));
});

test('release-gate — unauthenticated forge CLI fails rather than silently passing', () => {
  const r = evaluateRemoteCi({ cliAvailable: true, authenticated: false, checkRuns: null });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => /authenticat/i.test(e)));
});

test('release-gate — escape hatch downgrades an unverifiable CI check to a loud warning', () => {
  const r = evaluateRemoteCi({
    cliAvailable: false, authenticated: false, checkRuns: null, allowUnverified: true,
  });
  assert.equal(r.ok, true);
  assert.deepEqual(r.errors, []);
  assert.ok(r.warnings.some(w => /UNVERIFIED/.test(w)));
});

test('release-gate — escape hatch does NOT excuse a check run that actually failed', () => {
  const r = evaluateRemoteCi({
    cliAvailable: true,
    authenticated: true,
    checkRuns: [{ name: 'ci', status: 'completed', conclusion: 'failure' }],
    allowUnverified: true,
  });
  assert.equal(r.ok, false);
});

// ------------------------------------------------------------- checks 6-8
test('release-gate — a gated command exiting 0 passes, non-zero fails', () => {
  assert.equal(evaluateCommandGate({ label: 'npm test', exitCode: 0 }).ok, true);
  const bad = evaluateCommandGate({ label: 'npm test', exitCode: 1 });
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.some(e => /npm test/.test(e) && /exit(ed)? 1/.test(e)));
});

// ------------------------------------------- attestation-self-check (item 8)
test('release-gate — attestation-self-check passes on a real compute/verify round-trip', () => {
  const r = evaluateAttestationSelfCheck();
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

// -------------------------------------------------------- --fast selection
test('release-gate — full run plans all thirty-nine checks in order', () => {
  // M2 (Stage-0 audit, 2026) added mutation-gate + layer-recall-gate — both
  // slow, both were previously unreachable from every gate including this one.
  // A Stage-6 correctness follow-up added attestation-self-check +
  // nist-catalog-freshness — both fast, both give a previously-orphaned
  // verifier/checker (verifyRunAttestation, build-catalog.py --check) a
  // real, automated caller for the first time. The docs-overhaul PRD (P0
  // item 0.8) added doc-links — fast, gates dangling links in the
  // user-facing markdown surface via check-doc-drift.mjs --gate. PRD F7.4
  // added calibration-holdout — fast, and it FAILS by default: an unverified
  // confidence surface is not a calibrated one, so the absence of a held-out
  // set is a failure waivable only by a dated entry that expires.
  // FR-902 (assurance-hardening PRD) added independent-population-gate —
  // fast, compares the committed bench/independent/RESULT.json against a
  // committed floor (bench/independent/gate-baseline.json), same
  // committed-artifact-vs-baseline shape calibration-holdout already uses,
  // waivable only by a dated entry in .independent-population-waiver.json.
  // FR-906 added ttff-gate + memory-gate — both slow. bench/ttff/runner.mjs
  // (PRD F11.2) already existed and was already `--check`-able against a
  // committed baseline but had never been wired into any release gate;
  // bench/memory/runner.mjs is new, built to the exact same shape (peak
  // RSS in place of time-to-first-finding) since no memory-budget
  // measurement of any kind existed anywhere in this repo before.
  // Finding Provenance M2 (final whole-branch review, I3) added
  // provenance-gate — slow, wiring bench/provenance/runner.mjs's already-
  // existing `--check` mode (which measures the real, observed overhead the
  // provenance pipeline adds to a scan) into a release gate for the first
  // time, same "existed but was never wired in" shape as ttff-gate/memory-gate.
  // Data Flow Explorer M2 Sub-project H, increment 1 added
  // protection-verdict-gate — slow, wiring bench/protection-verdict/
  // runner.mjs (Decision 2's false-protected release gate for
  // transit/atRest) into a release gate for the first time.
  // Adversarial premortem P0.2 (2026-09-07, NIST 800-171 PRD) added
  // nist-800-171-labels — fast, wiring bench/nist-800-171-labels/check.mjs
  // (a held-out anchor set for the hand-authored codeTestable ratings, and
  // a structural check for self-referential module: mappings) into a
  // release gate for the first time; the ratings previously shipped through
  // the same single-author, no-second-review process bench/self-scan/
  // exists to guard against for detector findings, with no equivalent gate.
  const ids = plannedCheckIds({ fast: false });
  // E3-08 added fix-verification-gate: slow, wiring bench/fix-verification/ (fake-but-green fixes must stay rejected).
  // GA promotion Phase 0 added sca-replay-gate (slow, the dependency-risk measurement) and contract-conformance (slow, runs the
  // contract test every GA capability names in the registry).
  // Wave 1 added sibling-sweep-gate and blast-radius-gate (fast: deterministic, offline, well under a second).
  // Wave 3 added release-assurance-gate (slow: it scans a project and builds, verifies and tampers with a package).
  // The Haskell real-code precision work added haskell-precision-gate (slow: the live half scans the 14 pinned projects) and haskell-precision-sealed-gate
  // (slow: it requires the recorded result of the once-per-release sealed measurement).
  // The GA programme (0.195.21) added ga-milestone-gate (fast: it evaluates the committed ledger, registry, scorecard and independent
  // record; a warning until the milestone is declared in docs/ga-program/ledger.json, then an error per unmet reason).
  // The GA gap closure added scorecard-identity (fast: the committed scorecard must name the clean tree being released).
  // 0.220.0 added realcode-precision-gate (slow: the Haskell precision gate's sibling over the pinned Python and TypeScript projects).
  // 0.224.0 added effectiveness-regression (fast: the ten effectiveness metrics compared with the previous release's scorecard).
  // 0.228.23 added calibration-seed-runway (fast: the shipped calibration data must have 90 days before scans call it stale).
  assert.equal(ids.length, 41);
  assert.deepEqual(ids, CHECKS.map(c => c.id));
});

test('release-gate — mutation-gate and layer-recall-gate are registered and slow', () => {
  const mutation = CHECKS.find(c => c.id === 'mutation-gate');
  const layerRecall = CHECKS.find(c => c.id === 'layer-recall-gate');
  assert.ok(mutation, 'mutation-gate must be a registered release check');
  assert.equal(mutation.slow, true);
  assert.ok(layerRecall, 'layer-recall-gate must be a registered release check');
  assert.equal(layerRecall.slow, true);
});

test('release-gate — attestation-self-check and nist-catalog-freshness are registered and fast', () => {
  const attSelf = CHECKS.find(c => c.id === 'attestation-self-check');
  const nistFresh = CHECKS.find(c => c.id === 'nist-catalog-freshness');
  assert.ok(attSelf, 'attestation-self-check must be a registered release check');
  assert.equal(attSelf.slow, false);
  assert.ok(nistFresh, 'nist-catalog-freshness must be a registered release check');
  assert.equal(nistFresh.slow, false);
});

test('release-gate — --fast skips only the slow gates, keeping every fast check', () => {
  const ids = plannedCheckIds({ fast: true });
  const slowIds = CHECKS.filter(c => c.slow).map(c => c.id);
  assert.equal(slowIds.length, 20);
  assert.deepEqual(ids, CHECKS.filter(c => !c.slow).map(c => c.id));
  assert.equal(ids.length, 21);
  for (const s of slowIds) assert.ok(!ids.includes(s), `--fast must skip ${s}`);
  // The four cheap correctness gates, the two new fast checks,
  // package-contents, both provenance gates, the doc-link gate, the two
  // gates over committed measurement artifacts (calibration-holdout,
  // independent-population-gate — both compare a committed file against a
  // committed floor, no subprocess, cheap), and nist-800-171-labels (a
  // committed-anchor-set comparison, same shape, no subprocess) must survive
  // --fast: they are what make a fast run still meaningful.
  for (const keep of [
    'working-tree-clean', 'version-consistency', 'changelog-entry',
    'bundle-integrity', 'scorecard-freshness', 'scorecard-identity', 'effectiveness-regression', 'attestation-self-check',
    'nist-catalog-freshness', 'nist-800-171-labels', 'package-contents',
    'head-pushed', 'remote-ci-green', 'doc-links', 'calibration-holdout', 'calibration-seed-runway',
    'independent-population-gate', 'ga-milestone-gate',
  ]) {
    assert.ok(ids.includes(keep), `--fast must still run ${keep}`);
  }
});

test('release-gate — the slow checks are the six command gates, the three measurement gates (FR-906\'s ttff/memory plus the Finding Provenance M2 provenance gate), and the registry gate', () => {
  assert.deepEqual(
    CHECKS.filter(c => c.slow).map(c => c.id),
    ['test-suite', 'corpus-gate', 'self-scan-gate', 'mutation-gate', 'protection-verdict-gate', 'fix-verification-gate', 'layer-recall-gate', 'language-support-gate', 'haskell-precision-gate', 'realcode-precision-gate', 'haskell-precision-sealed-gate', 'ttff-gate', 'memory-gate', 'provenance-gate', 'verification-conformance-gate', 'sca-replay-gate', 'contract-conformance', 'release-assurance-gate', 'release-closure-gate', 'dependency-currency']
  );
});

test('release-gate — ttff-gate and memory-gate are registered and slow', () => {
  const ttff = CHECKS.find(c => c.id === 'ttff-gate');
  const memory = CHECKS.find(c => c.id === 'memory-gate');
  assert.ok(ttff, 'ttff-gate must be a registered release check');
  assert.equal(ttff.slow, true);
  assert.ok(memory, 'memory-gate must be a registered release check');
  assert.equal(memory.slow, true);
});

// Final whole-branch review — I3: bench:provenance:check existed and was
// already gateable but was never wired into a release gate. Mirrors the
// ttff-gate/memory-gate pin above exactly.
test('release-gate — provenance-gate is registered and slow', () => {
  const provenance = CHECKS.find(c => c.id === 'provenance-gate');
  assert.ok(provenance, 'provenance-gate must be a registered release check');
  assert.equal(provenance.slow, true);
});

// The dependency-currency gate is skipped by --fast because it is four
// registry round-trips, but prepublishOnly passes no flags — so a publish can
// never skip it. This pins that: it must be slow, and it must be in the set.
test('release-gate — dependency currency is registered, slow, and in the full run', () => {
  const check = CHECKS.find(c => c.id === 'dependency-currency');
  assert.ok(check, 'dependency-currency must be a registered check');
  assert.equal(check.slow, true);
  assert.ok(plannedCheckIds({ fast: false }).includes('dependency-currency'));
  assert.ok(!plannedCheckIds({ fast: true }).includes('dependency-currency'));
});

// package-contents is cheap and local (no network round-trip), so it is not
// slow and must survive --fast — the only check that examines the actual
// artifact should never be the one --fast quietly drops.
test('release-gate — package-contents is registered, not slow, and in the full run', () => {
  const check = CHECKS.find(c => c.id === 'package-contents');
  assert.ok(check, 'package-contents must be a registered check');
  assert.equal(check.slow, false);
  assert.ok(plannedCheckIds({ fast: false }).includes('package-contents'));
  assert.ok(plannedCheckIds({ fast: true }).includes('package-contents'));
});

test('release-gate — every check declares a remedy', () => {
  for (const c of CHECKS) {
    assert.equal(typeof c.remedy, 'string', `${c.id} needs a remedy`);
    assert.ok(c.remedy.length > 0, `${c.id} remedy must be non-empty`);
  }
});

// ------------------------------------------- R2: blocking vs informational
//
// remote-ci-green required EVERY check on the commit. On 2026-08-09 a publish
// was blocked 15+ minutes by `realworld-bench` while 8 of 9 checks were green.
// That job measures detection rate against public vulnerable apps — a quality
// trend, not a statement about whether this build is publishable. The same
// over-broad requirement is why pushes to main were reporting "Bypassed rule
// violations": protection demanded checks that are not correctness gates, so
// the bypass became routine, and a routinely-bypassed rule is not a control.

const TIERS = { blocking: ['ci', 'corpus'], informational: ['realworld-bench'] };
const ciFacts = (checkRuns, tiers = TIERS) => ({
  cliAvailable: true, authenticated: true, checkRuns, headSha: 'abc1234', tiers,
});
const done = (name, conclusion) => ({ name, status: 'completed', conclusion });
const pending = (name) => ({ name, status: 'in_progress', conclusion: null });

test('release-check — a pending informational check does not block the release', () => {
  // The exact case observed on 2026-08-09.
  const r = evaluateRemoteCi(ciFacts([
    done('ci', 'success'), done('corpus', 'success'),
    { name: 'realworld-bench', status: 'in_progress', conclusion: null },
  ]));
  assert.equal(r.ok, true);
});

test('release-check — a pending BLOCKING check still blocks', () => {
  const r = evaluateRemoteCi(ciFacts([
    { name: 'ci', status: 'in_progress', conclusion: null }, done('corpus', 'success'),
  ]));
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /"ci" is in_progress/);
});

test('release-check — a red blocking check blocks', () => {
  const r = evaluateRemoteCi(ciFacts([done('ci', 'success'), done('corpus', 'failure')]));
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /"corpus" concluded failure/);
});

test('release-check — a FAILING informational check warns loudly but does not block', () => {
  // The tier must not make a trend regression invisible; it must only stop it
  // being a release blocker.
  const r = evaluateRemoteCi(ciFacts([
    done('ci', 'success'), done('corpus', 'success'), done('realworld-bench', 'failure'),
  ]));
  assert.equal(r.ok, true, 'an informational failure must not block');
  assert.match(r.warnings.join('\n'), /INFORMATIONAL/);
  assert.match(r.warnings.join('\n'), /realworld-bench/);
  assert.match(r.warnings.join('\n'), /trend regression/i);
});

test('release-check — an unclassified check is treated as BLOCKING and warned about', () => {
  // A job nobody tiered is a job nobody thought about. Defaulting it to
  // informational would let a new correctness gate silently stop gating.
  const r = evaluateRemoteCi(ciFacts([done('ci', 'success'), done('brand-new-job', 'failure')]));
  assert.equal(r.ok, false);
  assert.match(r.warnings.join('\n'), /brand-new-job/);
  assert.match(r.warnings.join('\n'), /required-checks\.json/);
});

test('release-check — a missing tier file fails closed: everything blocks', () => {
  const r = evaluateRemoteCi(ciFacts([done('realworld-bench', 'failure')], null));
  assert.equal(r.ok, false, 'failing to read the classification must never let a red check through');
});

test('release-check — the committed tier file is well-formed and the lists are disjoint', () => {
  const tiers = readCheckTiers();
  assert.ok(tiers, `${CHECK_TIERS_FILE} must exist and parse`);
  assert.ok(tiers.blocking.length > 0);
  assert.ok(tiers.informational.length > 0);
  const lists = { blocking: tiers.blocking, informational: tiers.informational, self: tiers.self || [] };
  for (const [a, b] of [['blocking', 'informational'], ['blocking', 'self'], ['informational', 'self']]) {
    const overlap = lists[a].filter(n => lists[b].includes(n));
    assert.deepEqual(overlap, [], `a check cannot be both ${a} and ${b}`);
  }
});

test('release-check — the gate does not wait on the job it is running inside', () => {
  // THE DEADLOCK THIS EXISTS TO PREVENT. The release workflow's job is named
  // `publish`, and the gate runs inside it. Looking for hosted CI on HEAD, the
  // gate saw a check named `publish` that was in_progress — itself — and
  // required it to finish. It never could. Both v0.135.0 and v0.136.0 failed
  // this way with all nine real checks green, and the resulting `publish:
  // failure` then blocked local publishes too.
  const tiers = readCheckTiers();
  assert.ok((tiers.self || []).includes('publish'),
    'the release workflow job must be classified self, or the gate deadlocks on itself');

  // Every blocking job reported green: since 0.195.21 a blocking job that did not report is itself an error (see the expected-jobs tests).
  const green = tiers.blocking.map(n => done(n, 'success'));
  // Pending self — the exact deadlock.
  assert.equal(evaluateRemoteCi(ciFacts([...green, pending('publish')], tiers)).ok, true);
  // Failed self — the stale conclusion left behind by the deadlock.
  assert.equal(evaluateRemoteCi(ciFacts([...green, done('publish', 'failure')], tiers)).ok, true,
    'a self check says nothing about the commit, in either direction');
  // And the other direction: a genuinely red BLOCKING check still stops it.
  assert.equal(evaluateRemoteCi(ciFacts([done('test', 'failure'), pending('publish')], tiers)).ok, false,
    'excluding self must not weaken any real gate');
});

test('release-check — the long benchmarks are informational, the correctness gates are not', () => {
  // Pins the actual decision, so flipping a tier is a deliberate, reviewed diff
  // rather than an edit nobody notices.
  const tiers = readCheckTiers();
  for (const n of ['realworld-bench', 'synthetic-bench']) {
    assert.ok(tiers.informational.includes(n), `${n} must be informational`);
  }
  for (const n of ['test', 'corpus', 'sandbox-linux', 'determinism-compare']) {
    assert.ok(tiers.blocking.includes(n), `${n} must be blocking`);
  }
});

test('release-check — the tier file lists check-RUN names, never workflow names', () => {
  // The first draft listed 'ci' and 'codeql', which are workflow names. They
  // never appear as check runs, so they matched nothing — and branch protection
  // configured from that list would have hung every PR on contexts that never
  // report. Names must come from the check-runs API, not from the workflow file.
  const tiers = readCheckTiers();
  for (const bad of ['ci', 'codeql', 'Scanner F1 benchmark']) {
    assert.ok(!tiers.blocking.includes(bad) && !tiers.informational.includes(bad),
      `"${bad}" is a workflow name, not a check-run name`);
  }
});

// M3: scorecardFacts() feeds evaluateScorecardFreshness's corpus-population
// check on the path that actually gates a release (release-check.mjs, wired
// into prepublishOnly and release.yml) — scorecard-check.mjs's own CLI does
// compute actualCorpusEntries, but that CLI is never invoked from the
// release/publish path, so the check was silently inert there: a corpus that
// grew or shrank since the scorecard was last regenerated would not block a
// publish. This pins that scorecardFacts() independently counts the real
// on-disk corpus the same way the runner enumerates it (a directory is an
// entry iff it carries manifest.json).
test('M3: scorecardFacts() counts the real on-disk corpus so the population check is not inert', () => {
  let expected = 0;
  for (const tier of ['regression', 'capability', 'deep']) {
    const dir = path.join(REPO_ROOT, 'bench', 'cve-replay', tier);
    for (const e of fs.readdirSync(dir)) {
      if (fs.existsSync(path.join(dir, e, 'manifest.json'))) expected++;
    }
  }
  assert.ok(expected > 0, 'the real corpus must be non-empty for this test to mean anything');
  const facts = scorecardFacts('0.0.0-test');
  assert.equal(facts.actualCorpusEntries, expected);
});

// A release with open requirements must say so (the 0.154.0 premortem): the percentage is in the repository and the gate reads it.
import { evaluateCompletionDeclared } from '../../scripts/release-check.mjs';
test('release-gate — completion-declared: open requirements must be named in the changelog section and the README', () => {
  const status = { remaining: [{ id: 'NIX-011' }, { id: 'REL-001' }] };
  const readme = 'status: NIX-011 REL-001';
  assert.equal(evaluateCompletionDeclared({ version: '1.2.3', status: null, changelogText: '', readmeText: '' }).ok, true, 'no programme file: nothing to declare');
  assert.equal(evaluateCompletionDeclared({ version: '1.2.3', status: { remaining: [] }, changelogText: '', readmeText: '' }).ok, true, 'nothing open');
  const good = '## 1.2.3 - x\n\nPartial release: NIX-011 and REL-001 are open.\n\n## 1.2.2 - old\n';
  assert.equal(evaluateCompletionDeclared({ version: '1.2.3', status, changelogText: good, readmeText: readme }).ok, true);
  const silent = '## 1.2.3 - x\n\nEverything works.\n\n## 1.2.2 - old\nPartial release NIX-011 REL-001\n';
  const r1 = evaluateCompletionDeclared({ version: '1.2.3', status, changelogText: silent, readmeText: readme });
  assert.equal(r1.ok, false); assert.ok(r1.errors.some((e) => /Partial release/.test(e)), 'another version\'s wording does not count');
  const missing = '## 1.2.3 - x\n\nPartial release: NIX-011 is open.\n';
  assert.ok(evaluateCompletionDeclared({ version: '1.2.3', status, changelogText: missing, readmeText: readme }).errors.some((e) => /REL-001/.test(e)), 'every open id is named');
  assert.equal(evaluateCompletionDeclared({ version: '1.2.3', status, changelogText: good, readmeText: 'nothing here' }).ok, false, 'the README must name them too');
});

// ------------------------------------------------------- groups and partial runs
// The hosted release workflow runs the gate as parallel jobs, one per group (and
// one per test shard). These tests are what make "the union of the groups is the
// full gate" a checked fact rather than a hope.
const passing = () => ({ ok: true, errors: [], warnings: [] });
const failing = () => ({ ok: false, errors: ['forced failure'], warnings: [] });

/** Run the real gate entry point with every selected check stubbed; returns { code, text, ran }. */
function gateRun(argv, overrides = {}) {
  let text = '';
  const ran = [];
  const stubs = {};
  for (const id of plannedCheckIds()) {
    stubs[id] = () => { ran.push(id); return (overrides[id] || passing)(); };
  }
  const code = runReleaseGate([...argv, '--no-cache'], { overrides: stubs, out: { write: (x) => { text += x; } } });
  return { code, text, ran };
}

test('release groups: the named groups plus rest partition plannedCheckIds() exactly', () => {
  const groups = resolveGroups();
  assert.deepEqual(Object.keys(groups), groupNames());
  const all = Object.values(groups).flat();
  assert.equal(new Set(all).size, all.length, 'a check id appears in more than one group');
  assert.deepEqual([...all].sort(), [...plannedCheckIds()].sort(), 'the groups must cover every planned check, nothing more');
});

test('release groups: every named id exists in CHECKS (typo guard) and rest is a pure complement', () => {
  const known = new Set(CHECKS.map((c) => c.id));
  for (const [name, ids] of Object.entries(RELEASE_GROUPS)) {
    assert.ok(ids.length > 0, `group ${name} is empty`);
    for (const id of ids) assert.ok(known.has(id), `group ${name} names unknown check "${id}"`);
  }
  assert.ok(!('rest' in RELEASE_GROUPS), '`rest` is computed, never listed');
  const named = new Set(Object.values(RELEASE_GROUPS).flat());
  assert.deepEqual(resolveGroups().rest, plannedCheckIds().filter((id) => !named.has(id)));
  // A check added to CHECKS and to no group lands in rest, so it still runs.
  const rest = resolveGroups().rest;
  for (const id of plannedCheckIds()) if (!named.has(id)) assert.ok(rest.includes(id));
});

test('release groups: the slow benches are balanced across groups, not stacked in one', () => {
  const slow = ['provenance-gate', 'self-scan-gate', 'corpus-gate', 'layer-recall-gate'];
  const where = slow.map((id) => Object.entries(RELEASE_GROUPS).find(([, ids]) => ids.includes(id))?.[0]);
  assert.ok(where.every(Boolean), 'every slow bench must be in a named group');
  assert.ok(new Set(where).size >= 2, 'the slow benches must not all share one group');
  assert.ok(RELEASE_GROUPS.tests.includes('test-suite'));
});

test('--group runs only its group', () => {
  const { code, ran, text } = gateRun(['--group', 'benches-a']);
  assert.equal(code, 0, text);
  assert.deepEqual(ran.sort(), [...RELEASE_GROUPS['benches-a']].sort());
});

test('--group rest runs exactly the complement', () => {
  const { code, ran } = gateRun(['--group', 'rest']);
  assert.equal(code, 0);
  assert.deepEqual(ran.sort(), [...resolveGroups().rest].sort());
});

test('running every group once runs every planned check exactly once', () => {
  const ran = [];
  for (const g of groupNames()) ran.push(...gateRun(['--group', g]).ran);
  assert.deepEqual(ran.sort(), [...plannedCheckIds()].sort());
});

test('--only runs exactly the named checks', () => {
  const { code, ran } = gateRun(['--only', 'bundle-integrity,package-contents']);
  assert.equal(code, 0);
  assert.deepEqual(ran.sort(), ['bundle-integrity', 'package-contents']);
});

test('a failing check inside a group fails the group (exit 1) and says which', () => {
  const { code, text } = gateRun(['--group', 'benches-b'], { 'layer-recall-gate': failing });
  assert.equal(code, 1);
  assert.match(text, /FAIL {2}/);
  assert.match(text, /forced failure/);
  assert.doesNotMatch(text, /Release gate passed/);
  assert.match(text, /partial run: group benches-b/);
});

test('a partial run never prints the full-gate success line, and says it is partial', () => {
  const g = gateRun(['--group', 'tests', '--shard', '2/4']);
  assert.equal(g.code, 0, g.text);
  assert.match(g.text, /group tests, shard 2\/4: 1 of \d+ checks/);
  assert.match(g.text, /PARTIAL RUN, NOT THE FULL GATE/);
  assert.match(g.text, /Partial run passed/);
  assert.doesNotMatch(g.text, /Release gate passed/);
  for (const argv of [['--only', 'doc-links'], ['--group', 'rest'], ['--group', 'benches-a']]) {
    const r = gateRun(argv);
    assert.doesNotMatch(r.text, /Release gate passed/, argv.join(' '));
  }
});

test('a full run (no selection) still prints the full-gate line with the full count', () => {
  const { code, text } = gateRun([]);
  assert.equal(code, 0);
  assert.match(text, new RegExp(`Release gate passed \\(${CHECKS.length}/${CHECKS.length} checks run\\)`));
  assert.doesNotMatch(text, /PARTIAL/);
});

test('--shard is parsed and validated, and is refused for a selection without the test suite', () => {
  assert.equal(parseSelection(['--group', 'tests', '--shard', '3/4']).shard, '3/4');
  for (const bad of [['--shard', '0/4'], ['--shard', '5/4'], ['--shard', 'x'], ['--shard']]) {
    assert.ok(parseSelection(bad).error, `must reject ${bad.join(' ')}`);
  }
  assert.match(parseSelection(['--group', 'rest', '--shard', '1/4']).error, /only applies to the test-suite/);
  assert.equal(gateRun(['--group', 'rest', '--shard', '1/4']).code, 2);
});

test('bad selections exit 2 and run nothing: unknown group, unknown id, both flags, missing value', () => {
  for (const argv of [['--group', 'nope'], ['--only', 'nope'], ['--group', 'rest', '--only', 'doc-links'], ['--group'], ['--only', '']]) {
    const r = gateRun(argv);
    assert.equal(r.code, 2, argv.join(' '));
    assert.deepEqual(r.ran, []);
  }
});

test('the real CLI exits 2 on an unknown group and 0 on a cheap real group', () => {
  const script = path.join(REPO_ROOT, 'scripts', 'release-check.mjs');
  const bad = spawnSync(process.execPath, [script, '--group', 'nope'], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /unknown group/);
  const ok = spawnSync(process.execPath, [script, '--only', 'attestation-self-check', '--no-cache'], { encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stderr, /Partial run passed/);
  assert.doesNotMatch(ok.stderr, /Release gate passed/);
});

test('[REL-001.AC03] the hosted runner runs only the static closure and says so; any other environment runs the full closure', () => {
  assert.equal(closureGateScript({ GITHUB_ACTIONS: 'true' }), 'release:closure:static');
  assert.equal(closureGateScript({}), 'release:closure:check');
  assert.equal(closureGateScript({ GITHUB_ACTIONS: 'false' }), 'release:closure:check');
  assert.equal(closureGateScript({ CI: 'true' }), 'release:closure:check', 'CI alone is not the hosted runner: only GITHUB_ACTIONS is');
  assert.match(HOSTED_CLOSURE_NOTE, /NOT claimed by this leg/);
  assert.match(HOSTED_CLOSURE_NOTE, /static closure/);
});

// ---- changelogSection (the one changelog-section extractor) and scripts/release-notes.mjs (feeds the GitHub Release page) ----
import * as os from 'node:os';
import { changelogSection } from '../../scripts/release-check.mjs';
import { releaseNotes } from '../../scripts/release-notes.mjs';
const NOTES_SCRIPT = path.join(REPO_ROOT, 'scripts', 'release-notes.mjs');

const NOTES_LOG = [
  '# Changelog', '', 'preamble mentioning ## 1.2.3 inline and nothing else', '',
  '## 1.2.30 - thirty', '', '- thirty body', '',
  '## 1.2.3 - three', '', '- three body', '- more', '',
  '## 1.2.3-rc1 - candidate', '', '- rc body', '',
  '## 1.10.0 - ten', '', '- ten body (last section, no trailing heading)', '',
].join('\n');

test('a version with dots matches literally, not as a wildcard', () => {
  assert.equal(changelogSection('## 1x2x3 - fake\n\n- no\n', '1.2.3'), '');
  assert.match(changelogSection(NOTES_LOG, '1.2.3'), /three body/);
});

test('1.2.30 never satisfies 1.2.3, and 1.2.3 never satisfies 1.2.30', () => {
  const three = changelogSection(NOTES_LOG, '1.2.3');
  assert.ok(three.startsWith('## 1.2.3 - three'));
  assert.ok(!three.includes('thirty'));
  assert.ok(!three.includes('rc body'), 'a section ends at the next ## heading');
  assert.ok(changelogSection(NOTES_LOG, '1.2.30').includes('thirty body'));
  assert.equal(changelogSection('## 1.2.30 - x\n- y\n', '1.2.3'), '');
});

test('a pre-release heading does not satisfy the plain version', () => {
  assert.equal(changelogSection('## 1.2.3-rc1 - x\n- y\n', '1.2.3'), '');
});

test('the last section in the file is returned to the end', () => {
  const last = changelogSection(NOTES_LOG, '1.10.0');
  assert.ok(last.includes('last section'));
  assert.ok(last.startsWith('## 1.10.0'));
});

test('a missing version, empty text and null text give an empty string', () => {
  assert.equal(changelogSection(NOTES_LOG, '9.9.9'), '');
  assert.equal(changelogSection('', '1.0.0'), '');
  assert.equal(changelogSection(null, '1.0.0'), '');
});

test('the preamble is never part of a section', () => {
  for (const v of ['1.2.3', '1.2.30', '1.10.0']) assert.ok(!changelogSection(NOTES_LOG, v).includes('preamble'));
});

test('releaseNotes strips only the heading line and trailing whitespace', () => {
  assert.equal(releaseNotes(NOTES_LOG, '1.2.3'), '- three body\n- more');
  assert.equal(releaseNotes(NOTES_LOG, '9.9.9'), '');
  assert.equal(releaseNotes('## 1.0.0 - empty\n\n## 1.0.1 - next\n- x\n', '1.0.0'), '');
});

test('CLI prints the section and exits 0, exits non-zero for a missing version', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relnotes-'));
  const f = path.join(dir, 'CHANGELOG.md');
  fs.writeFileSync(f, NOTES_LOG);
  const ok = spawnSync(process.execPath, [NOTES_SCRIPT, 'v1.2.3', '--changelog', f], { encoding: 'utf8' });
  assert.equal(ok.status, 0);
  assert.equal(ok.stdout, '- three body\n- more\n');
  const missing = spawnSync(process.execPath, [NOTES_SCRIPT, '9.9.9', '--changelog', f], { encoding: 'utf8' });
  assert.equal(missing.status, 1);
  assert.equal(missing.stdout, '');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('CLI finds a real released version in the root CHANGELOG.md', () => {
  const r = spawnSync(process.execPath, [NOTES_SCRIPT, '0.188.0'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /Who controls the input/);
});

// ------------------------------------------- GA-01.3: every blocking job is EXPECTED
//
// Before 0.195.21 evaluateRemoteCi judged only the check runs that reported for the commit, so a blocking workflow that silently stopped
// triggering could not turn the gate red (a local pure-function probe with one green job and one required-but-absent job returned ok).
// Now a blocking name that did not report is an error unless the tiers file declares it path-filtered and none of the commit's changed
// paths matches; unknown changed paths fail closed; --allow-unverified-ci downgrades it to the UNVERIFIED warning and records the bypass.

const EXPECT = { blocking: ['ci', 'corpus', 'dependency-currency'], informational: ['realworld-bench'], self: [], applicability: { 'dependency-currency': { reason: 'path-filtered', paths: ['scanner/package.json', 'scanner/package-lock.json', '.github/workflows/dependency-currency.yml'] } } };

test('expected jobs — a blocking job that never reported fails the gate by absence', () => {
  const r = evaluateRemoteCi(ciFacts([done('ci', 'success'), done('dependency-currency', 'success')], EXPECT));
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /Expected hosted CI job "corpus" did not report/);
});

test('expected jobs — a path-filtered blocking job that did not report is skipped with a reason when no changed path matches', () => {
  const r = evaluateRemoteCi({ ...ciFacts([done('ci', 'success'), done('corpus', 'success')], EXPECT), changedPaths: ['scanner/src/engine.js', 'docs/README.md'] });
  assert.equal(r.ok, true, r.errors.join('\n'));
  assert.match((r.notes || []).join('\n'), /"dependency-currency" did not report and is path-filtered/);
});

test('expected jobs — a path-filtered blocking job that did not report but was due to run (a changed path matches) fails', () => {
  const r = evaluateRemoteCi({ ...ciFacts([done('ci', 'success'), done('corpus', 'success')], EXPECT), changedPaths: ['scanner/package.json'] });
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /"dependency-currency" did not report .* due to run/);
});

test('expected jobs — unknown changed paths fail closed for a missing path-filtered job', () => {
  const r = evaluateRemoteCi({ ...ciFacts([done('ci', 'success'), done('corpus', 'success')], EXPECT), changedPaths: null });
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /fails closed/);
});

test('expected jobs — every blocking job reported green passes, and nothing is recorded as bypassed', () => {
  const r = evaluateRemoteCi({ ...ciFacts([done('ci', 'success'), done('corpus', 'success'), done('dependency-currency', 'success')], EXPECT), changedPaths: [] });
  assert.equal(r.ok, true);
  assert.equal(r.bypassed, false);
});

test('expected jobs — --allow-unverified-ci downgrades a missing job to the UNVERIFIED warning and records the bypass', () => {
  const r = evaluateRemoteCi({ ...ciFacts([done('ci', 'success')], EXPECT), changedPaths: [], allowUnverified: true });
  assert.equal(r.ok, true);
  assert.equal(r.bypassed, true);
  assert.match(r.warnings.join('\n'), /UNVERIFIED: Expected hosted CI job "corpus"/);
});

test('expected jobs — without a tiers file nothing is expected (the pre-R2 behaviour), only what reported is judged', () => {
  const r = evaluateRemoteCi({ cliAvailable: true, authenticated: true, checkRuns: [done('ci', 'success')], tiers: null });
  assert.equal(r.ok, true);
});

test('expected jobs — the committed applicability paths equal the workflow\'s own path filter', () => {
  const tiers = readCheckTiers();
  const app = tiers.applicability['dependency-currency'];
  assert.ok(app && Array.isArray(app.paths) && app.reason.length > 20, 'dependency-currency is path-filtered and must say so');
  const wf = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'dependency-currency.yml'), 'utf8');
  const pr = /pull_request:\s*\n\s*paths:\s*\n((?:\s*- .*\n)+)/.exec(wf);
  assert.ok(pr, 'the workflow declares pull_request paths');
  const wfPaths = pr[1].split('\n').map(l => l.trim().replace(/^- /, '').replace(/^'|'$/g, '')).filter(Boolean);
  assert.deepEqual([...app.paths].sort(), [...wfPaths].sort());
  // every other blocking job runs on every commit: no applicability entry names a job that is not blocking
  for (const name of Object.keys(tiers.applicability)) assert.ok(tiers.blocking.includes(name), `${name} is path-filtered but not blocking`);
});

test('expected jobs — the path filter matcher: exact, one segment, any depth', () => {
  assert.equal(pathFilterMatches('scanner/package.json', 'scanner/package.json'), true);
  assert.equal(pathFilterMatches('scanner/package.json', 'scanner/package-lock.json'), false);
  assert.equal(pathFilterMatches('ide/*/package.json', 'ide/vscode/package.json'), true);
  assert.equal(pathFilterMatches('ide/*/package.json', 'ide/vscode/src/package.json'), false);
  assert.equal(pathFilterMatches('docs/**', 'docs/guides/haskell.md'), true);
  assert.equal(pathFilterMatches('docs/**', 'scanner/docs/x.md'), false);
});

test('expected jobs — changedPathsOf answers for HEAD of this repository (an array, never a throw)', () => {
  const paths = changedPathsOf('HEAD', REPO_ROOT);
  assert.ok(paths === null || Array.isArray(paths));
  assert.equal(changedPathsOf('0000000000000000000000000000000000000000', REPO_ROOT), null);
});

// ------------------------------------------- GA-01.4 and GA-01.6: the all-GA milestone gate
test('ga-milestone-gate — registered and fast', () => {
  const check = CHECKS.find(c => c.id === 'ga-milestone-gate');
  assert.ok(check); assert.equal(check.slow, false);
  assert.ok(plannedCheckIds({ fast: true }).includes('ga-milestone-gate'));
});

test('ga-milestone-gate — not declared: every unmet reason is one warning, never an error', () => {
  const r = evaluateGaMilestone({ model: { program: { milestoneDeclared: false }, milestone: { met: false, reasons: ['a: owner unassigned', 'b: 1/3 passed'] } } });
  assert.equal(r.ok, true); assert.deepEqual(r.errors, []);
  assert.match(r.warnings.join('\n'), /2 reason\(s\), not declared/);
});

test('ga-milestone-gate — declared: each unmet reason is an error, and a hosted-CI bypass is itself one', () => {
  const r = evaluateGaMilestone({ model: { program: { milestoneDeclared: true }, milestone: { met: false, reasons: ['a: owner unassigned'] } } });
  assert.equal(r.ok, false); assert.equal(r.errors.length, 1);
  const bypass = evaluateGaMilestone({ model: { program: { milestoneDeclared: true }, milestone: { met: true, reasons: [] } }, allowUnverified: true });
  assert.equal(bypass.ok, false); assert.match(bypass.errors[0], /allow-unverified-ci/);
  const met = evaluateGaMilestone({ model: { program: { milestoneDeclared: true }, milestone: { met: true, reasons: [] } } });
  assert.equal(met.ok, true); assert.deepEqual(met.warnings, []);
});

test('ga-milestone-gate — the committed ledger is not met and not declared today, so the gate warns and passes', () => {
  // The real evaluation over the committed tree: the status page says 0 of 36 verified GA and why.
  const r = evaluateGaMilestone({ model: JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'docs', 'ga-program', 'status.json'), 'utf8')) });
  assert.equal(r.ok, true);
  assert.match(r.warnings.join('\n'), /not declared/);
});

// The check-runs query is paginated (30 per page; the 0.195.21 release commit had 38 runs), so the facts come as one object per line.
test('expected jobs — the paginated check-runs output is parsed line by line, and a broken line yields null (unverifiable), never a partial list', () => {
  const lines = ['{"name":"ci","status":"completed","conclusion":"success"}', '', '{"name":"test-shard (5/8)","status":"completed","conclusion":"success"}', '{"name":"pending","status":"in_progress","conclusion":null}'].join('\n');
  assert.deepEqual(parseCheckRunLines(lines), [
    { name: 'ci', status: 'completed', conclusion: 'success' },
    { name: 'test-shard (5/8)', status: 'completed', conclusion: 'success' },
    { name: 'pending', status: 'in_progress', conclusion: null },
  ]);
  assert.deepEqual(parseCheckRunLines(''), []);
  assert.equal(parseCheckRunLines('{"name":"ci"}\nnot json'), null);
  assert.equal(parseCheckRunLines('[{"name":"ci"}]'), null, 'the old whole-array form is not the paginated form');
});

test('expected jobs — every workflow job name seen on a recent release commit is classified (CodeQL is the code-scanning summary, not a job, and stays unlisted)', () => {
  const tiers = readCheckTiers();
  assert.ok(!tiers.blocking.includes('CodeQL') && !tiers.informational.includes('CodeQL'));
  for (const name of ['analyze (javascript-typescript)', 'test-shard (5/8)', 'telemetry-capture', 'language-stress', 'dependency-currency']) {
    assert.ok(tiers.blocking.includes(name) || tiers.informational.includes(name), `${name} is classified`);
  }
});

import { evaluateScorecardIdentityCheck } from '../../scripts/release-check.mjs';

test('scorecard-identity is a fast publish check', () => {
  const c = CHECKS.find((x) => x.id === 'scorecard-identity');
  assert.ok(c, 'scorecard-identity is registered');
  assert.equal(c.slow, false);
  assert.match(c.remedy, /scorecard:finalize/);
});

test('scorecard-identity passes on a finalized scorecard', () => {
  const sc = { provenance: { commit: 'c'.repeat(40), worktreeClean: true, engineVersion: '2.0.0' }, measurement: { cleanMeasurement: true, engineVersion: '2.0.0' } };
  const r = evaluateScorecardIdentityCheck({ scorecard: sc, version: '2.0.0', changedSince: ['docs/scorecard.json', 'docs/ga-program/STATUS.md'] });
  assert.deepEqual(r.errors, []);
});

test('scorecard-identity fails after a source commit on top', () => {
  const sc = { provenance: { commit: 'c'.repeat(40), worktreeClean: true, engineVersion: '2.0.0' }, measurement: { cleanMeasurement: true, engineVersion: '2.0.0' } };
  const r = evaluateScorecardIdentityCheck({ scorecard: sc, version: '2.0.0', changedSince: ['scanner/src/engine.js'] });
  assert.equal(r.errors.length, 1);
  assert.match(r.errors[0], /scanner\/src\/engine\.js/);
});

test('calibration-seed-runway: passes with 90+ days left, fails with fewer, fails on a missing or invalid date', async () => {
  const { evaluateCalibrationRunway } = await import('../../scripts/release-check.mjs');
  const day = 86400000;
  const now = Date.parse('2026-12-13T00:00:00Z');
  const at = (daysAgo) => new Date(now - daysAgo * day).toISOString();
  assert.equal(evaluateCalibrationRunway({ generatedAt: at(28), now }).ok, true, '152 days left');
  assert.equal(evaluateCalibrationRunway({ generatedAt: at(90), now }).ok, true, 'exactly 90 days left');
  const short = evaluateCalibrationRunway({ generatedAt: at(91), now });
  assert.equal(short.ok, false, '89 days left');
  assert.match(short.errors[0], /89 day\(s\) until scans report it stale/);
  assert.equal(evaluateCalibrationRunway({ generatedAt: at(209), now }).ok, false, 'the reported 209-day-old seed');
  assert.equal(evaluateCalibrationRunway({ generatedAt: null, now }).ok, false);
  assert.equal(evaluateCalibrationRunway({ generatedAt: 'not a date', now }).ok, false);
  const c = CHECKS.find((x) => x.id === 'calibration-seed-runway');
  assert.ok(c && c.slow === false, 'registered and fast');
  assert.match(c.remedy, /calibration-expand\.mjs/);
});
