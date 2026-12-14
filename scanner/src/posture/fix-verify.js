// Closed-loop /fix verification (Sentinel-parity FR-L4-4, FR-L4-5).
//
// Given a candidate patch (the new file content + the finding stableId being
// fixed), verify it:
//
//   1. The original finding's stableId no longer fires on the patched file.
//   2. No new findings at severity ≥ medium were introduced by the patch.
//   3. The project's existing linter (when present) passes on the patched file.
//   4. The project's own test suite (when detectable) still passes. This is
//      the R5 gap-closer: a patch that silently deletes the feature would
//      satisfy (1) and (2) just as well as a real fix — only running the
//      tests catches that. See `test-runner.js` for detection + execution.
//
// If any of those fail, the caller is expected to NOT apply the patch and
// instead surface a "fix plan" — a numbered list of steps the engineer can
// follow — rather than dump a broken patch on the user.

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { runFullScan } from '../engine.js';
import { gateFixOutput } from './fix-honesty-gate.js';
import { runProjectTests } from './test-runner.js';
import { recordFixAttempt } from './fix-metrics.js';
import { emitVerification, headCommit } from './verification/emit.js';
import { statePath } from './state-dir.js';

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

// A finding can be reported on any of the scan's four channels, and a fix can target any of them (a hardcoded secret is on
// `secrets`, a logic flaw on `logicVulns`). Whether the target is present, before or after a patch, is asked of all four.
const everyStableId = (scan) => new Set([...(scan?.findings || []), ...(scan?.secrets || []), ...(scan?.logicVulns || []), ...(scan?.supplyChain || [])].map((x) => x && x.stableId).filter(Boolean));

// WHAT A FILE THE PATCH DID NOT TOUCH ALREADY REPORTED. A finding in an untouched file is pre-existing only when the unpatched
// scan reported the same finding there. Identity is the stable id, which carries no line number (so a line shift in the patched
// file that feeds the flow does not move it) but does carry the flow's named source and steps: the same sink reached through a
// helper that now returns its argument is a different finding. Only a finding with no stable id falls back to file, line, CWE
// and rule. Being outside the patch is not evidence of anything: a helper the patch changed can make an untouched file's sink
// newly reachable.
function untouchedBaseline(findings, patchedSet) {
  const ids = new Set(); const keys = new Set();
  for (const f of findings || []) {
    if (!f || patchedSet.has(f.file)) continue;
    if (f.stableId) ids.add(f.stableId); else keys.add(untouchedKey(f));
  }
  return { ids, keys };
}
const untouchedKey = (f) => [f.file, f.line, f.cwe, f.vuln].join('\u0000');
const inUntouchedBaseline = (f, b) => !!b && (f.stableId ? b.ids.has(f.stableId) : b.keys.has(untouchedKey(f)));

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// Does any other project file import one of the patched files? An over-approximation by name on import-shaped lines (JS/TS
// import, export-from, require and dynamic import; Python from/import; Haskell import): a false yes costs one more project
// comparison, a false no would let a changed helper's effect on its callers go unexamined.
export function projectImportsPatched(treeContents, patchedRels) {
  const stems = new Set();
  for (const rel of patchedRels) {
    const base = path.basename(rel).replace(/\.[^.]+$/, '');
    if (!base) continue;
    stems.add(base);
    if (/^(?:index|__init__|mod)$/.test(base)) { const dir = path.basename(path.dirname(rel)); if (dir && dir !== '.') stems.add(dir); }
  }
  if (!stems.size) return false;
  const word = new RegExp(`(?:^|[^A-Za-z0-9_$])(?:${[...stems].map(escapeRe).join('|')})(?:$|[^A-Za-z0-9_$])`);
  const importLine = /^\s*(?:import\b|from\s|export\b.*\bfrom\b)|\brequire\s*\(|\bimport\s*\(/;
  const patched = new Set(patchedRels);
  for (const [rel, text] of Object.entries(treeContents || {})) {
    if (patched.has(rel) || typeof text !== 'string') continue;
    for (const line of text.split('\n')) if (importLine.test(line) && word.test(line)) return true;
  }
  return false;
}

// Run a focused re-scan over just the patched file(s) using the in-memory
// engine. No filesystem write needed — we hand the new content in via the
// fileContents map.
export async function verifyPatch({
  scanRoot,
  originalFindingStableId,
  files,   // { [relPath]: newContent }
  depFileContents = {},
  migrationProof = null,
  deep: deepOption = undefined,
} = {}) {
  if (!files || typeof files !== 'object') return { ok: false, reason: 'no-files-provided' };
  let profileDeep;
  let fileContents = { ...files };
  let scan;
  // THE PROFILE OF THE SCAN THAT REPORTED THE FINDING. A finding from a deep scan is compared under a deep rescan: the last scan
  // of this project records whether its deep leg ran (`scanHealth.deepAnalysis.enabled`), and that is the default here, so a
  // verification started from the API or from CI does not judge a deep finding with the narrower analysis. An explicit `deep`
  // from the caller wins; with no record the previous behaviour stands.
  if (deepOption === true || deepOption === false) profileDeep = deepOption;
  else if (scanRoot) { try { const last = JSON.parse(fs.readFileSync(statePath(scanRoot, 'last-scan.json'), 'utf8')); if (last?.scanHealth?.deepAnalysis?.enabled === true) profileDeep = true; } catch { /* no recorded scan */ } }
  // Haskell/Nix findings come from the deep (IR) layer and depend on imported modules: verifying a patch without
  // either would never see the original finding at all, so a patch that fixes nothing would read "verified". The
  // patched files are scanned deep, together with their import closure and manifests read from disk.
  let deep = profileDeep === true ? true : undefined;
  if (Object.keys(fileContents).some((f) => /\.(?:l?hs|hs-boot|hsc|nix)$/i.test(f))) {
    const { withLanguageContext } = await import('../language/context.js');
    const lc = withLanguageContext(scanRoot, fileContents, depFileContents);
    fileContents = lc.fileContents; depFileContents = lc.depFileContents; deep = true;
  }
  try {
    // `provenance:false` is REQUIRED here, not an optimisation. This scan is
    // deliberately scoped to just the patched file(s), so its finding set is a
    // tiny subset of the project's. updateLifecycle marks every open stableId
    // NOT in the set it is handed as `remediated` — so a single fix
    // verification (every /fix, apply_fix, and autopilot iteration runs one)
    // would mass-mark the rest of the project as remediated, then
    // `reintroduced` on the next real scan. The patched content is also not
    // committed, so there is no history to resolve provenance against anyway.
    scan = await runFullScan({ fileContents, depFileContents, scanRoot, provenance: false, ...(deep ? { deep: true, deepInCi: true } : {}) }, () => {});
  } catch (e) {
    return { ok: false, reason: 'rescan-failed', error: e.message };
  }
  let findings = (scan && scan.findings) || [];
  // Set when the comparison had to be made over the whole project (below): files read only for context carry findings that
  // predate the patch, so only findings in the patched files can be introduced by it.
  let projectContext = false;
  let targetInconclusive = null;
  let afterAll = everyStableId(scan);
  // Verified-remediation PRD M0-06: a finding the original files already had (same stable id, which does not depend on the line) is not
  // introduced by the patch. The original contents of the SAME files are rescanned in the same scope and mode, so the comparison is like
  // for like; a file the patch adds has no original and everything in it counts. The target finding is judged separately below.
  let preExisting = new Set();
  let baselineScanned = false;
  let targetReproduced = false;
  const patchedSet = new Set(Object.keys(files));
  // The unpatched findings of every file the patched scan read but the patch did not change (language context). Compared by
  // identity, never excused for being outside the patch.
  let untouchedBase = null;
  try {
    const orig = {};
    for (const rel of Object.keys(files)) { try { orig[rel] = fs.readFileSync(path.join(scanRoot, rel), 'utf8'); } catch { /* added by the patch */ } }
    // Files the patched scan read only as context: the baseline reads them too, so it covers the same untouched files.
    const untouchedRead = Object.fromEntries(Object.entries(fileContents).filter(([rel]) => !patchedSet.has(rel)));
    if (Object.keys(orig).length || Object.keys(untouchedRead).length) {
      let bContents = orig; let bDeps = depFileContents;
      if (deep && Object.keys(orig).length) { const { withLanguageContext } = await import('../language/context.js'); const lc = withLanguageContext(scanRoot, orig, {}); bContents = lc.fileContents; bDeps = lc.depFileContents; }
      bContents = { ...untouchedRead, ...bContents };
      const base = await runFullScan({ fileContents: bContents, depFileContents: bDeps, scanRoot, provenance: false, ...(deep ? { deep: true, deepInCi: true } : {}) }, () => {});
      untouchedBase = untouchedBaseline(base && base.findings, patchedSet);
      if (Object.keys(orig).length) {
        const ids = new Set(((base && base.findings) || []).map((f) => f.stableId).filter(Boolean));
        const anyChannel = everyStableId(base);
        baselineScanned = true;
        // Anchored only when the baseline reproduces the finding being fixed. If it does not (a finding from another scan mode, a
        // synthetic id), a weakness still present under a different id could be that very finding, so nothing is excused.
        targetReproduced = !!originalFindingStableId && anyChannel.has(originalFindingStableId);
        if (targetReproduced) preExisting = ids;
      }
    }
  } catch { preExisting = new Set(); baselineScanned = false; untouchedBase = null; }
  // THE TARGET MUST BE SEEN BEFORE ITS DISAPPEARANCE MEANS ANYTHING. A finding whose source is in another file (a request handler
  // that passes a value to the helper being patched) is not reproduced by a scan of the helper alone. The scan after the patch
  // then lacks it too, and "the finding is gone" was reported for a helper nobody had changed. When the unpatched files do not
  // reproduce the target, both scans are repeated over the project (the tree as the scanner reads it, deep, with the patch
  // laid over it). If the project does not reproduce it either, there is nothing to compare: the leg is inconclusive and fails,
  // naming what is missing, instead of passing.
  // WHICH TARGETS A RESCAN CAN JUDGE. The rule above is for a finding the detector reported: its id is the detector's stable id
  // (sixteen hex digits), and a rescan that cannot reproduce it has nothing to compare. A repair can also be driven by a
  // finding established some other way, a contract probe or an imported report, whose id the detector never issued
  // (`test:sql-notes`). No rescan can reproduce such a target and none ever did: its security legs are the contract's own
  // probes. For those the rescan answers only what it can, that the patch introduced nothing, and says the target was not
  // judged here (`targetJudged: false`).
  const detectorTarget = typeof originalFindingStableId === 'string' && /^[0-9a-f]{16}$/.test(originalFindingStableId);
  if (originalFindingStableId && detectorTarget && baselineScanned && !targetReproduced && scanRoot) {
    let reproduced = false; let why = 'the project scan did not report it';
    try {
      const { readTree } = await import('../runScan.js');
      const tree = await readTree(scanRoot);
      const base = await runFullScan({ fileContents: tree.fileContents, depFileContents: { ...tree.depFileContents, ...depFileContents }, scanRoot, provenance: false, deep: true, deepInCi: true }, () => {});
      const ids = new Set(((base && base.findings) || []).map((f) => f.stableId).filter(Boolean));
      if (everyStableId(base).has(originalFindingStableId)) {
        const after = await runFullScan({ fileContents: { ...tree.fileContents, ...files }, depFileContents: { ...tree.depFileContents, ...depFileContents }, scanRoot, provenance: false, deep: true, deepInCi: true }, () => {});
        findings = (after && after.findings) || [];
        afterAll = everyStableId(after);
        untouchedBase = untouchedBaseline(base && base.findings, patchedSet);
        preExisting = ids; targetReproduced = true; reproduced = true; projectContext = true;
      }
    } catch (e) { why = `the project scan failed: ${e?.message || e}`; }
    // Nothing reproduces it: the rescan cannot say the weakness is gone. It still answers what it can (did the patch introduce
    // anything), and the result is marked inconclusive so no caller records the security leg as passed.
    if (!reproduced) targetInconclusive = `the finding being fixed was not reproduced on the unpatched files, alone or with the rest of the project (${why}), so its absence after the patch shows nothing. It may come from another scan mode, an older scan of code that has since changed, or context this verifier cannot read`;
  }
  const stillHasOriginal = !!originalFindingStableId && afterAll.has(originalFindingStableId);
  // A password migration keeps the legacy digest so existing users can still log in once; that line is the original finding's text, so
  // it keeps its stable id. It is excused ONLY when the repair's executed application checks, run by the verifier on exactly these files,
  // proved what the finding is about: new passwords are stored under the approved KDF, legacy users still log in, and a legacy user's
  // value is rewritten in the approved format after a successful login (see legacyRetainedForMigration).
  let retainedForMigration = null;
  if (stillHasOriginal) {
    const kept = findings.filter((f) => f.stableId === originalFindingStableId);
    retainedForMigration = legacyRetainedForMigration(kept, files, migrationProof);
    if (!retainedForMigration) return { ok: false, reason: 'original-finding-still-present', stableId: originalFindingStableId };
  }
  // EVERY FILE THE COMPARISON SCANNED COUNTS, the untouched ones included. A finding in a patched file is pre-existing when the
  // anchored baseline had its stable id; one in an untouched file when the unpatched scan reported it there (untouchedBaseline).
  // A patch that repairs its target while making a helper return its argument, or dropping a helper's sanitizer, puts the new
  // finding in a file it never edited; restricting the comparison to the patched files had passed exactly that patch.
  const isPreExisting = (f) => (patchedSet.has(f.file) ? !!(f.stableId && preExisting.has(f.stableId)) : inUntouchedBaseline(f, untouchedBase));
  let atOrAboveMedium = findings.filter((f) => (SEVERITY_RANK[f.severity] ?? 9) <= SEVERITY_RANK.medium);
  let untouchedScope = projectContext ? 'project' : (Object.keys(fileContents).some((rel) => !patchedSet.has(rel)) ? 'context' : 'none');
  // THE CALLERS OF A CHANGED FILE. When the comparison above read only the patched files (and their context), files that import a
  // patched file were never scanned, so whatever the patch did to them is unseen. If the patch has not already failed and another
  // project file imports a patched one, the project is scanned before and after the patch (deep, like the reproduction above).
  // Findings in untouched files are compared by identity; those in patched files by the anchored stable ids, now including the
  // project baseline's (only when the target was reproduced, as above). The target is asked of that scan too.
  if (!projectContext && scanRoot && !atOrAboveMedium.some((f) => !isPreExisting(f))) {
    try {
      const { readTree } = await import('../runScan.js');
      const tree = await readTree(scanRoot);
      if (projectImportsPatched(tree.fileContents, Object.keys(files))) {
        const deps = { ...tree.depFileContents, ...depFileContents };
        const pBase = await runFullScan({ fileContents: tree.fileContents, depFileContents: deps, scanRoot, provenance: false, deep: true, deepInCi: true }, () => {});
        const pAfter = await runFullScan({ fileContents: { ...tree.fileContents, ...files }, depFileContents: deps, scanRoot, provenance: false, deep: true, deepInCi: true }, () => {});
        if (!retainedForMigration && originalFindingStableId && everyStableId(pAfter).has(originalFindingStableId) && everyStableId(pBase).has(originalFindingStableId)) {
          return { ok: false, reason: 'original-finding-still-present', stableId: originalFindingStableId, context: 'project' };
        }
        const pUntouched = untouchedBaseline(pBase && pBase.findings, patchedSet);
        const seen = new Set(atOrAboveMedium.map((f) => f.stableId || untouchedKey(f)));
        // Patched files too: with their callers in view a patched file can carry a flow the focused scan could not see.
        const extra = ((pAfter && pAfter.findings) || []).filter((f) => (SEVERITY_RANK[f.severity] ?? 9) <= SEVERITY_RANK.medium && !seen.has(f.stableId || untouchedKey(f)));
        if (targetReproduced) for (const f of (pBase && pBase.findings) || []) if (f.stableId) preExisting.add(f.stableId);
        untouchedBase = { ids: new Set([...(untouchedBase?.ids || []), ...pUntouched.ids]), keys: new Set([...(untouchedBase?.keys || []), ...pUntouched.keys]) };
        atOrAboveMedium = [...atOrAboveMedium, ...extra];
        untouchedScope = 'project';
      }
    } catch (e) {
      // The callers could not be examined: the result says so instead of passing on what it did not see.
      return { ok: false, reason: 'rescan-failed', error: `the files that import the patched files could not be rescanned: ${e?.message || e}` };
    }
  }
  const introducedHighOrAbove = atOrAboveMedium.filter((f) => !isPreExisting(f));
  const preExistingRetained = atOrAboveMedium.filter((f) => isPreExisting(f));
  return {
    ok: introducedHighOrAbove.length === 0,
    reason: introducedHighOrAbove.length === 0 ? 'verified' : 'introduced-new-findings',
    introduced: introducedHighOrAbove.map(f => ({
      vuln: f.vuln, file: f.file, line: f.line, severity: f.severity,
      stableId: f.stableId,
    })),
    // findings the original files already had: kept visible, never counted as introduced
    preExisting: preExistingRetained.map((f) => ({ vuln: f.vuln, file: f.file, line: f.line, severity: f.severity, stableId: f.stableId })),
    baselineScanned,
    targetReproduced,
    ...(originalFindingStableId ? { targetJudged: targetReproduced } : {}),
    ...(targetInconclusive ? { inconclusive: true, inconclusiveReason: 'target-not-reproduced', detail: targetInconclusive } : {}),
    ...(projectContext ? { context: 'project' } : {}),
    // what the comparison was made with, so a reader can tell a pattern-level rescan from a deep one
    analysis: { deep: projectContext || deep === true, scope: projectContext ? 'project' : 'patched-files' },
    // how the files the patch did not change were compared: over the project (deep), the language context read with the
    // patched files, or not at all (nothing else imports them and no context was read)
    untouchedFiles: { scope: untouchedScope, deep: untouchedScope === 'project' || (untouchedScope === 'context' && deep === true) },
    ...(retainedForMigration ? { retainedForMigration } : {}),
  };
}

/** The application obligations that together prove a password-storage migration (repair/contracts.js). */
export const PASSWORD_MIGRATION_OBLIGATIONS = Object.freeze(['password-storage', 'password-legitimate-logins', 'password-legacy-migrated']);
const WEAK_PASSWORD_HASH_CWE = /^CWE-(?:916|327|328|759|760)$/;
const APPROVED_KDF = /\bscrypt(?:Sync)?\s*\(|\bhashlib\.scrypt\s*\(/;

/**
 * Whether the surviving original finding is a legacy check kept for a migration that was PROVED, never asserted by the patch. Required:
 * a proof listing every password migration obligation as passed, bound to the digest of exactly the files being verified (the caller,
 * the repair coordinator, takes it from oracle results it ran itself); every surviving instance is a weak password hash finding; and
 * each file it is in also derives keys with an approved KDF. Returns the retained instances, or null when anything is missing.
 */
export function legacyRetainedForMigration(kept, files, proof) {
  if (!proof || typeof proof !== 'object' || !Array.isArray(proof.passed) || !kept.length) return null;
  if (!PASSWORD_MIGRATION_OBLIGATIONS.every((id) => proof.passed.includes(id))) return null;
  if (typeof proof.filesDigest !== 'string' || proof.filesDigest !== migrationFilesDigest(files)) return null;
  if (!kept.every((f) => WEAK_PASSWORD_HASH_CWE.test(String(f.cwe || '')) && typeof files[f.file] === 'string' && APPROVED_KDF.test(files[f.file]))) return null;
  return kept.map((f) => ({ vuln: f.vuln, file: f.file, line: f.line, cwe: f.cwe, stableId: f.stableId, reason: 'legacy password check kept for migration; storage, legacy login and migration were each proved by an executed application check' }));
}

/** The digest a migration proof is bound to: the verified files, sorted by path. */
export function migrationFilesDigest(files) {
  const h = createHash('sha256');
  for (const k of Object.keys(files || {}).sort()) { h.update(k); h.update('\0'); h.update(String(files[k] ?? '')); h.update('\0'); }
  return `sha256:${h.digest('hex')}`;
}

// Detect which linter the project uses and run it on the patched files.
// Returns { ok, runner, output } or { ok: true, runner: 'none' } when no
// linter is configured (silent pass).
export function runProjectLinter(scanRoot, filePaths) {
  if (!scanRoot || !Array.isArray(filePaths) || filePaths.length === 0) {
    return { ok: true, runner: 'none' };
  }
  const has = (p) => { try { return fs.existsSync(path.join(scanRoot, p)); } catch { return false; } };
  // Pick the linter by config file present in the repo root.
  const jsFiles = filePaths.filter(f => /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(f));
  const pyFiles = filePaths.filter(f => /\.py$/i.test(f));
  const goFiles = filePaths.filter(f => /\.go$/i.test(f));
  const javaFiles = filePaths.filter(f => /\.java$/i.test(f));

  if (jsFiles.length && (has('.eslintrc') || has('.eslintrc.json') || has('.eslintrc.js') || has('eslint.config.js') || has('eslint.config.mjs'))) {
    return runLinter(scanRoot, 'eslint', ['--no-error-on-unmatched-pattern', ...jsFiles]);
  }
  if (pyFiles.length && (has('pyproject.toml') || has('ruff.toml') || has('.ruff.toml'))) {
    return runLinter(scanRoot, 'ruff', ['check', ...pyFiles]);
  }
  if (pyFiles.length && has('.flake8')) {
    return runLinter(scanRoot, 'flake8', pyFiles);
  }
  if (goFiles.length && (has('.golangci.yml') || has('.golangci.yaml'))) {
    return runLinter(scanRoot, 'golangci-lint', ['run', ...goFiles]);
  }
  if (javaFiles.length && has('checkstyle.xml')) {
    return runLinter(scanRoot, 'checkstyle', ['-c', 'checkstyle.xml', ...javaFiles]);
  }
  return { ok: true, runner: 'none' };
}

function runLinter(cwd, cmd, args) {
  let r;
  try {
    r = spawnSync(cmd, args, { cwd, encoding: 'utf8', timeout: 60_000 });
  } catch (e) {
    return { ok: true, runner: cmd, skipped: true, reason: 'binary-missing', error: e.message };
  }
  if (r.error && r.error.code === 'ENOENT') {
    return { ok: true, runner: cmd, skipped: true, reason: 'binary-missing' };
  }
  if (r.status === null) {
    return { ok: false, runner: cmd, reason: 'timed-out', output: (r.stderr || r.stdout || '').slice(-2000) };
  }
  return {
    ok: r.status === 0,
    runner: cmd,
    exitCode: r.status,
    output: ((r.stderr || '') + (r.stdout || '')).slice(-2000),
  };
}

// Top-level verify: re-scan + lint. Returns the combined verdict + a
// human-readable summary string suitable for surfacing to the user.
// Addition #7 — deterministic honesty gates on fix output. When the caller
// supplies `fixMeta` ({ residual, verdict, evidence, signals }) — e.g. the
// security-fixer agent's residual-risk text + completeness signals — the fix's
// claims are checked mechanically (no hand-wave residual prose, a cited
// file:line for any FP/safe verdict, and a FULL/MITIGATION/WORKAROUND tier). A
// dishonest or over-claiming fix fails the gate. When `fixMeta` is absent
// (the deterministic MCP write path, which has no claims to check) the honesty
// gate is skipped and behavior is unchanged.
// R5 (partial) — the test-suite stage. Runs the target project's own tests,
// in the target project's own directory, against whatever is currently on
// disk there. See `test-runner.js`'s header comment for why that run is
// deliberately NOT routed through the R1 PoC-confinement sandbox: this is
// the project's own already-trusted suite, not untrusted synthesized code.
//
// Caveat that matters for callers: `verifyPatch` above re-scans the
// candidate patch purely in memory (no write to disk), but a test runner
// needs real files — there is no cheap way to hand a runner an in-memory
// overlay. So this leg reports on the CURRENT on-disk tree, not the
// candidate `files` map, when `verifyFix` is used as a pre-write preview
// (e.g. the `verify_fix` MCP tool). Callers that apply the patch first and
// then re-verify get the strongest signal; that ordering is not enforced
// here — it's the caller's responsibility, same as it already is for the
// closed-loop `fix-verify-loop.js` path.
// Does the caller's candidate patch differ from what is on disk right now?
// If so, any test run necessarily exercised the pre-patch tree. Compared by
// content so a patch that happens to match disk (already applied) is correctly
// treated as NOT pre-patch.
function _candidateDiffersFromDisk(scanRoot, files) {
  if (!files || typeof files !== 'object') return false;
  for (const [rel, content] of Object.entries(files)) {
    if (typeof content !== 'string') continue;
    try {
      const abs = path.resolve(scanRoot, rel);
      if (fs.readFileSync(abs, 'utf8') !== content) return true;
    } catch {
      return true; // candidate file absent on disk -> definitely not applied
    }
  }
  return false;
}

export async function verifyFix({
  scanRoot,
  originalFindingStableId,
  files,
  depFileContents,
  fixMeta,
  testTimeoutMs,
  runTests,
  recordMetrics = true,
  poc,
  patchNegative,
  assuranceConfig,
  migrationProof,
} = {}) {
  // R5 (reporting half) — time each stage as it runs. Measured here rather
  // than inside each stage because only this function knows the boundaries of
  // one verification ATTEMPT, which is the unit the distribution is over.
  const stages = {};
  const t0 = Date.now();
  let mark = t0;
  const _lap = (name) => { const now = Date.now(); stages[name] = now - mark; mark = now; };

  const rescan = await verifyPatch({ scanRoot, originalFindingStableId, files, depFileContents, migrationProof });
  _lap('rescan');
  const lint = runProjectLinter(scanRoot, Object.keys(files || {}));
  _lap('lint');
  // `runTests` lets a caller supply a runner that tests the PATCHED tree (fix/test-commands.js); the default runs the tree as it is on disk.
  const tests = runTests ? await runTests() : runProjectTests(scanRoot, testTimeoutMs != null ? { timeoutMs: testTimeoutMs } : {});
  _lap('tests');
  // True when a candidate patch was supplied but has not been written, so the
  // suite necessarily ran against the pre-patch tree. Surfaced in the summary
  // and on the result so a caller cannot mistake it for a verified patch.
  const _testedPrePatch = !runTests && !tests.skipped && _candidateDiffersFromDisk(scanRoot, files);
  const testsOk = tests.skipped ? true : tests.passed === true;
  // R5 — the PoC leg. Re-run the finding's proof-of-concept against the
  // CANDIDATE patch inside R1's sandbox. A patch that still lets the PoC
  // demonstrate the predicted effect has not fixed anything, however green the
  // re-scan looks: the re-scan only proves the DETECTOR stopped firing, which
  // a cosmetic edit can achieve. Execution is the stronger claim.
  //
  // Direction matters and is asymmetric on purpose. `execution-proven` after
  // the patch is a hard FAIL. Anything else is NOT a pass — a PoC that failed
  // to run, or a sandbox that could not start, is recorded as `inconclusive`
  // and left out of the verdict entirely. Treating "could not prove it" as
  // "fixed" is exactly the false confidence this leg exists to prevent.
  //
  // Computed BEFORE the honesty gate (FR-308): a still-exploitable PoC is
  // MECHANICAL evidence, not a self-report, and gateFixOutput cross-checks a
  // self-reported FULL tier against it below — the ordering matters, not
  // just the value.
  let pocLeg = { status: 'not-requested', reason: null, tier: null };
  if (poc?.code) {
    try {
      const { proveFinding } = await import('./execution-proof.js');
      const proved = await proveFinding({ ...(poc.finding || {}), poc }, { files });
      const tier = proved.proofTier;
      pocLeg = tier === 'execution-proven'
        ? { status: 'still-exploitable', tier, reason: proved.proofEvidence?.observed || null }
        : proved.proofEvidence?.ran
          ? { status: 'no-longer-proven', tier, reason: proved.proofEvidence?.reason || null }
          : { status: 'inconclusive', tier, reason: proved.proofEvidence?.reason || null };
    } catch (e) {
      pocLeg = { status: 'inconclusive', tier: null, reason: `proof harness error: ${e.message}` };
    }
  }
  _lap('poc');
  const pocOk = pocLeg.status !== 'still-exploitable';

  // FR-308: "a mitigation or workaround cannot be represented as a full
  // fix" — gateFixOutput's tier/residual check is a pure self-consistency
  // check (fixMeta.signals is agent-self-reported; see fix-honesty-gate.js's
  // header for why nothing there is server-computable). pocLeg IS
  // server-computable — a real execution result, not a claim — so it is
  // passed through as the one MECHANICAL cross-check available: a
  // self-reported FULL tier is refuted, not just internally inconsistent,
  // when the PoC still demonstrates the vulnerability against the patch.
  // D-0024: `fixMeta` is a shared envelope — FR-307/FR-1002's `approval`
  // key lives alongside FR-308's completeness self-report (`residual`/
  // `verdict`/`evidence`/`signals`). Gating on mere object-truthiness meant
  // a caller supplying ONLY `approval` (a real, common shape once the CLI's
  // --approved-by flag and the MCP schema fix made that reachable) got
  // silently gated on an UNRELATED FR-308 self-consistency check it never
  // engaged with — computeFixTier(undefined) defaults to MITIGATION, which
  // then demands a `residual` nobody was ever asked to supply, blocking an
  // otherwise-genuine, approved fix for a reason that has nothing to do
  // with completeness honesty. Scope the gate to fixMeta shapes that
  // actually make a completeness-adjacent claim.
  const hasHonestyClaim = fixMeta && typeof fixMeta === 'object' &&
    (fixMeta.residual !== undefined || fixMeta.verdict !== undefined ||
     fixMeta.evidence !== undefined || fixMeta.signals !== undefined);
  let honesty = null;
  if (hasHonestyClaim) {
    try { honesty = gateFixOutput(fixMeta, { pocLeg }); } catch { honesty = null; }
  }
  _lap('honesty');

  // X-204: patch-negative verification, only when the caller asked for it AND the `patch-negative-verification` feature is
  // on. `patchNegative` is the requester's exploit scenario and functional cases ({ original, functional, commit?, ... }); the
  // candidate `files` are the proposed diff. With the flag off, or no request, nothing here runs and every field below is
  // exactly what it was before.
  let pn = null;
  if (patchNegative && typeof patchNegative === 'object') {
    try {
      const { verifyPatchNegative } = await import('./verification/patch-negative.js');
      pn = await verifyPatchNegative({
        hypothesisId: originalFindingStableId, ...patchNegative, patch: { files },
        commit: patchNegative.commit ?? headCommit(scanRoot),
      }, { config: assuranceConfig });
    } catch (e) {
      pn = { status: 'error', verifiedFix: false, incompleteStep: 'patch-negative', failureCode: 'harness-error', reason: `patch-negative verification failed to run: ${String(e?.message || e).slice(0, 200)}`, summary: '' };
    }
  }
  const pnActive = pn !== null && pn.status !== 'disabled';
  _lap('patchNegative');

  const ok = rescan.ok && (lint.ok || lint.skipped) && testsOk && pocOk && (honesty ? honesty.ok : true) && (pnActive ? pn.verifiedFix === true : true);

  // FR-305 (assurance-hardening PRD): `ok` alone conflates "every leg
  // genuinely ran and passed" with "passed, but a required leg was skipped
  // or unavailable" — `lint.ok`/`testsOk` are both true in the skipped case
  // by design (this codebase does not fail-closed just because a repo has
  // no linter or no detected test runner), so a caller checking only `ok`
  // cannot tell the difference. `lint.skipped` is only ever true when a
  // linter WAS configured but its binary could not be run (missing config
  // entirely returns `runner: 'none'` with no `skipped` field at all — that
  // is a genuine N/A, nothing was required, not a degradation). `verifiedFull`
  // is the honest label: true only when nothing that WAS required was
  // skipped. A caller must never present `ok: true, verifiedFull: false` as
  // "fully verified" — `degradedLegs` names exactly what was skipped so a
  // report can say so plainly instead of a bare pass.
  const degradedLegs = [];
  if (lint.skipped) degradedLegs.push(`lint: ${lint.runner} not installed`);
  if (tests.skipped) degradedLegs.push(`tests: skipped (${tests.reason})`);
  if (rescan.ok && rescan.inconclusive) degradedLegs.push('re-scan: the target finding was not reproduced, so the patch was not shown to remove it');
  const verifiedFull = ok && degradedLegs.length === 0;

  const durations = { ...stages, totalMs: Date.now() - t0 };
  const summary = [
    `re-scan: ${!rescan.ok ? 'FAIL — ' + rescan.reason : rescan.inconclusive ? 'INCONCLUSIVE — the target finding was not reproduced before the patch, so its absence is not evidence; nothing new was introduced' : 'PASS'}`,
    `linter:  ${lint.runner === 'none' ? 'skipped (no linter config)'
              : lint.skipped ? `${lint.runner} not installed`
              : lint.ok ? `${lint.runner} PASS`
              : `${lint.runner} FAIL (exit ${lint.exitCode})`}`,
    // Say which tree the suite actually ran against. `files` is a candidate
    // patch held in memory; the runner needs real files, so it sees whatever is
    // on disk. Reporting a bare "PASS" here would let a caller believe the
    // PATCH passed the tests when the suite may have run on unpatched code.
    `tests:   ${tests.skipped ? `skipped (${tests.reason})`
              : tests.timedOut ? 'FAIL (timed out)'
              : tests.passed ? `PASS${_testedPrePatch ? ' — on the CURRENT on-disk tree, NOT the candidate patch' : ''}`
              : `FAIL (exit ${tests.exitCode})`}`,
    honesty ? `honesty: ${honesty.ok ? `PASS (${honesty.tier})` : 'FAIL — ' + honesty.violations.join('; ')}` : null,
    // Never render `inconclusive` as a pass — say plainly that nothing was proven.
    pocLeg.status === 'not-requested' ? null
      : pocLeg.status === 'still-exploitable' ? `poc:     FAIL — the proof-of-concept still demonstrates the vulnerability against the patch`
      : pocLeg.status === 'no-longer-proven' ? 'poc:     PASS (ran against the patch and no longer demonstrates the vulnerability)'
      : `poc:     inconclusive — not counted either way (${pocLeg.reason || 'no detail reported'})`,
    // FR-305: never let a degraded pass read the same as a full one.
    pnActive ? `patch-negative: ${pn.verifiedFix ? 'PASS (verified-fix)' : `FAIL - not verified-fix, incomplete step '${pn.incompleteStep}' (${pn.failureCode}): ${pn.reason}`}` : null,
    ok && !verifiedFull ? `NOTE:    PASSED, but NOT fully verified — ${degradedLegs.join('; ')}` : null,
  ].filter(Boolean).join('\n');
  // Persist the attempt so the distribution can be reported from real runs.
  // `testsRan` is the load-bearing field: it is what keeps "verified with no
  // test suite to run" out of the headline time-to-validated-fix bucket.
  // A patch that was never written to disk is recorded too, but flagged — its
  // suite ran against the pre-patch tree, so its timing is real while its
  // verdict is about a different tree.
  if (recordMetrics && scanRoot) {
    recordFixAttempt(scanRoot, {
      at: new Date().toISOString(),
      stableId: originalFindingStableId || null,
      ok,
      verifiedFull,
      testsRan: !tests.skipped,
      testsPassed: tests.skipped ? null : tests.passed === true,
      testedPrePatch: _testedPrePatch,
      lintRan: !(lint.skipped || lint.runner === 'none'),
      honestyGated: honesty != null,
      pocStatus: pocLeg.status,
      files: Object.keys(files || {}).length,
      stages,
      totalMs: durations.totalMs,
    });
  }

  // X-201: the one verification record, ADDITIVE. `ok` and every field above stay exactly as they were; the record
  // says what was actually established (a static re-scan is not an exploit oracle, so without a PoC leg it is
  // `not-run`, and nothing here can reach `confirmed`/`refuted`: that takes a trusted oracle adapter).
  const emitted = emitVerification('fix-verify', { rescan, lint, tests, poc: pocLeg }, {
    originalFindingStableId, files, scanRoot, finding: poc?.finding,
  });
  const verificationRecord = emitted.ok ? emitted.record : null;

  return {
    ok, verifiedFull, degradedLegs, rescan, lint, tests, testedPrePatch: _testedPrePatch, honesty, poc: pocLeg, durations, summary, verificationRecord,
    // additive, present only when patch-negative verification was requested (X-204)
    ...(pn ? { patchNegative: pn, ...(pnActive ? { fixStatus: pn.verifiedFix ? 'verified-fix' : 'not-verified-fix' } : {}) } : {}),
  };
}
