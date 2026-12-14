// Dead-module guard test (premortem 3R5.2 / 3R-1).
//
// The recurring failure mode across three premortem rounds was: a remediation
// ships a new module, the commit message claims closure, but no production
// path imports/calls the module. This test fails the build when that
// pattern recurs.
//
// Mechanism: for every JS file under scanner/src/{posture,llm-validator,
// dataflow,lsp,ir,mcp,discovery,sast}/, find each top-level `export function`/`export const`
// /`export class` and assert at least one OTHER source file imports or
// references that symbol. Self-references inside the same file don't count.
//
// What's intentionally NOT covered:
//   - Pure re-exports through an index.js: those count as call sites for the
//     symbol's home file (the home file's exports are used).
//   - `_internal`, `_private` exports prefixed with `_`: those are test-only
//     helpers, allowed to live without external callers (but counted if used).
//   - Standalone bin scripts (scanner/bin/*.js): they are the entry points.
//
// Allowlist (this list MUST be small and reviewed in PR): symbols that are
// shipped as future-public API but not yet called. Each entry justified.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_ROOT = path.resolve(__dirname, '..', 'src');

const SCAN_DIRS = [
  'posture', 'llm-validator', 'dataflow', 'lsp', 'ir', 'mcp', 'discovery', 'sast',
];

// Symbols allowed to be uncalled. Each MUST have a justification.
// This list is intentionally generous on existing modules; the test exists
// to PREVENT THE RECURRENCE of "ship dead code in a remediation commit," not
// to demand 100% call-site coverage for the existing public API. New modules
// added after v0.46.0 should be wired in (or explicitly allowlisted with a
// reason) before merge.
const ALLOWLIST = new Set([
  // Premortem #16: loadLabeledJsonl is the public file-based API operators
  // call from their own scripts (Python notebooks, ad-hoc shell). It's
  // exercised in test via parseLabeledJsonl + fs read; no in-tree caller
  // wraps it, by design. Remove once a CLI subcommand wraps the file path.
  'posture/holdout-eval.js::loadLabeledJsonl',
  // Eval-post recommendation #3: pass^k consistency harness. makeTrialFinding
  // is a public helper for operators who want to build the trials array
  // themselves (e.g. seeding from a SARIF file rather than last-scan.json).
  // Used in test via direct call; no in-tree caller wraps it.
  'llm-validator/consistency.js::makeTrialFinding',
  // ── Validator internal helpers — kept on the `_internal` export ──────────
  // These are tested directly via `_internal` re-export, not imported by name.
  'llm-validator/index.js::sanitizeReasoning',
  'llm-validator/index.js::validateResponse',
  'path-predicates.js::_internalPredicateNames',
  // ── posture/* future-API surface (kept for API symmetry, no caller yet) ──
  'blast-radius.js::collectProjectSignals',
  'deterministic.js::computeRulePackHash',
  'deterministic.js::buildLockfile',
  'deterministic.js::readLockfile',
  'epss.js::fetchEPSS',
  'fix-plan.js::renderFixPlan',
  'fix-plan.js::emitFixPlanFile',
  'fix-plan.js::shouldEmitFixPlan',
  'fix-verify.js::runProjectLinter',
  'learning.js::recordVerdict',
  'learning.js::saveFeedback',
  'material-change.js::parseDiff',
  'material-change.js::classifyHunk',
  'profile.js::PROFILES',
  // 'profile.js::DEFAULTS' was here until it gained a real call site in
  // sast/fastapi-hardening.js. The stale-exception check is what caught it.
  // intent-context.js extractIntentSignals is also surfaced via SessionStart
  // hooks for "show me the current intent" tooling. The engine consumes
  // suppressByIntent; the extractor is the lower-level helper.
  'intent-context.js::extractIntentSignals',
  // llm-redteam.js's report renderer surfaces in /triage --red-team, called
  // from the command shell at invocation time, not via a static engine wire.
  // runActiveRedteam itself is no longer allowlisted here — FR-601's
  // egress-policy-integration.test.js now calls it directly to prove a
  // denied policy produces zero network requests, so it has a real caller.
  'llm-redteam.js::renderRedteamMarkdownReport',
  'rule-overrides.js::loadOverrides',
  'rule-overrides.js::runCustomRules',
  'rule-pack-signing.js::BUNDLED_OFFICIAL_KEYS',
  'ruleset-version.js::readPinned',
  // effectiveVersion is no longer dead — the CLI calls it to stamp the ruleset
  // version into the R4 run attestation. Entry removed (4R-6 decay rule).
  // security-trend.js::computeTrend is no longer dead — commands/posture.md's
  // --trend mode (S7, Stage-0 audit) calls it directly. Entry removed (4R-6
  // decay rule).
  // stable-id.js::computeStableId is no longer dead — discovery/judge.js calls
  // it to derive finding stableIds. Entry removed (4R-6 decay rule).
  // streak.js::loadStreak is no longer dead — commands/posture.md's
  // --report-card mode (S7, Stage-0 audit) calls it directly. Entry removed
  // (4R-6 decay rule).
  'streak.js::markLaunchCheckPassed',
  'streak.js::formatAchievements',
  // suppressions.js::loadSoftAccepted and ::loadProSuppressions are no
  // longer dead — FR-907's posture/production-feedback.js reads both to
  // aggregate user-suppression events. Entries removed (4R-6 decay rule).
  'suppressions.js::saveSoftAccepted',
  // suppressions.js::validateProSuppression is no longer dead — FR-1004's
  // test/suppression-exceptions.test.js calls it directly. Entry removed
  // (4R-6 decay rule).
  'validator-metrics.js::getLatest',
  'validator-metrics.js::checkFloors',
  // Phase-8 — numeric-domain lattice ordering. Standard lattice API; future
  // widening operators will need it. Kept for API symmetry.
  'numeric-domain.js::leq',
  // dead-code: runExternalDeadCodeTool is the extension point for shelling
  // out to a specific language native tool (vulture/deadcode/cargo-udeps).
  // Called internally by scanDeadCode; kept exported so /trim-dead-code can
  // force a specific tool in --language mode.
  'dead-code.js::runExternalDeadCodeTool',
  // ── Scaffolded posture/dataflow/ir helpers, kept exported pending direct callers
  // The runScan engine consumes the high-level entry point of each module
  // (annotateRuntimeCorrelation, runSbomDiff, runApiContractScan, etc.) but
  // not the lower-level helpers below. Allowlisted for now; remove if a
  // production caller wires them, or if the scaffolded module is dropped.
  'posture/api-contract.js::loadContracts',
  'posture/api-contract.js::parseGraphQL',
  'posture/federated-learning.js::federatedCycle',
  'posture/federated-learning.js::pullAggregatedPrior',
  'posture/realtime-cve-monitor.js::deliverAlert',
  'posture/realtime-cve-monitor.js::pollOsv',
  'posture/runtime-correlation.js::loadTrace',
  'posture/sbom-diff.js::loadPreviousSnapshot',
  'posture/triage.js::exportTriageMetrics',
  // Dataflow scaffolded internals (IFDS cache helpers, K2 wrapper, cross-
  // service annotations). PREVIOUS JUSTIFICATION WAS FALSE ("consumed
  // transitively or kept for API symmetry") — checked all 8 symbols below by
  // grep against scanner/src/, zero found any reference outside their own
  // module (2026 Stage-0 audit). This is an entire scaffolded cluster with no
  // production caller: cross-service taint contract inference, the K2
  // (k=2 call-string) context-sensitivity wrapper, IFDS-precise persistence,
  // async-sequencing source detection, and builtin-summaries' own exported
  // constant. Worth a real decision (wire the cluster in, or delete it) —
  // kept allowlisted here because that decision is out of scope for a
  // documentation-truth pass.
  'dataflow/async-sequencing.js::isAsyncSourceFromSummary',
  'dataflow/builtin-summaries.js::BUILTIN_SUMMARIES',
  'dataflow/cross-repo.js::detectIntraProjectServiceEdges',
  'dataflow/cross-service-taint.js::identifyCurrentService',
  'dataflow/cross-service-taint.js::incomingEdges',
  'dataflow/formal-verify.js::dischargeMiri',
  'dataflow/ifds-precise.js::loadPersistedCache',
  'dataflow/ifds-precise.js::persistCache',
  'dataflow/ifds-precise.js::shouldSkipReanalysis',
  'dataflow/k2-summary-cache.js::K2SummaryCache',
  'dataflow/k2-summary-cache.js::wrapAsK2',
  // C/C++ preprocessor helpers. PREVIOUS JUSTIFICATION WAS FALSE ("consumed
  // via the IR builder, not by name" / "for /trim-dead-code's preprocessor
  // mode") — grepped both claims (scanner/src/ir/index.js, parser-cpp.js,
  // scripts/*.mjs, commands/*.md): zero references anywhere outside this
  // file. Genuinely orphaned, found via the Stage-0 capability audit (2026).
  // This is a real capability gap, not just a stale comment: C/C++ files
  // containing #define/#include macros are never preprocessed before
  // parsing, so parser-cpp.js sees raw macro tokens rather than their
  // expansions. Kept allowlisted (rather than deleted) because wiring it in
  // or deleting it is a real decision about C/C++ parse fidelity, not a
  // documentation fix.
  'ir/cpp-preprocessor.js::preprocessFile',
  'ir/cpp-preprocessor.js::resolveSize',
  'ir/cpp-preprocessor.js::resolveTypedef',
  // Read by scripts/release-check.mjs (`calibration-seed-runway`, 0.228.23), outside the directories this test scans, so the
  // release gate measures runway against the same 180-day limit the scan uses instead of a second copy of the number.
  'posture/calibration.js::CALIBRATION_MAX_AGE_MS',
]);

function listJsFiles(dir) {
  const out = [];
  // Skip directories that contain vendored / bundled / cached third-party
  // code — symbol-name matches inside their bundles are false positives for
  // "your dead allowlist entry is now used".
  const SKIP_DIR = /(?:^|\/)(?:\.bench-cache|node_modules|dist|build|\.next|\.git|coverage)(?:$|\/)/;
  function walk(d) {
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (SKIP_DIR.test(p)) continue;
        walk(p);
        continue;
      }
      if (e.isFile() && /\.js$/.test(e.name)) out.push(p);
    }
  }
  walk(dir);
  return out;
}

function extractExports(content) {
  const exports = [];
  // export function NAME(
  for (const m of content.matchAll(/^\s*export\s+(?:async\s+)?function\s+(\w+)\s*\(/gm)) {
    exports.push({ name: m[1], kind: 'fn' });
  }
  // export const NAME =
  for (const m of content.matchAll(/^\s*export\s+const\s+(\w+)\s*=/gm)) {
    exports.push({ name: m[1], kind: 'const' });
  }
  // export class NAME
  for (const m of content.matchAll(/^\s*export\s+class\s+(\w+)/gm)) {
    exports.push({ name: m[1], kind: 'class' });
  }
  // export { a, b as c, ... } — list-style re-exports
  for (const m of content.matchAll(/^\s*export\s*\{\s*([^}]+)\s*\}/gm)) {
    for (const seg of m[1].split(',')) {
      const name = seg.trim().split(/\s+as\s+/).pop();
      if (name && /^\w+$/.test(name)) exports.push({ name, kind: 'reexport' });
    }
  }
  return exports;
}

function loadAllSources() {
  const files = [];
  for (const d of SCAN_DIRS) files.push(...listJsFiles(path.join(SRC_ROOT, d)));
  // Also walk top-level src/ files (engine.js, runScan.js, index.js, report/*).
  for (const e of fs.readdirSync(SRC_ROOT, { withFileTypes: true })) {
    if (e.isFile() && /\.js$/.test(e.name)) files.push(path.join(SRC_ROOT, e.name));
  }
  for (const d of ['report', 'sast', 'sca', 'secrets', 'integrations', 'language', 'repair']) {
    files.push(...listJsFiles(path.join(SRC_ROOT, d)));
  }
  // Also include bin scripts (they're consumers).
  const binDir = path.resolve(SRC_ROOT, '..', 'bin');
  if (fs.existsSync(binDir)) files.push(...listJsFiles(binDir));
  // And test files — tests count as call sites too.
  const testDir = path.resolve(SRC_ROOT, '..', 'test');
  if (fs.existsSync(testDir)) files.push(...listJsFiles(testDir));
  // Slash-command markdown files contain `node -e` blocks that import
  // posture/validator-metrics, etc. — count those as call sites too.
  const cmdDir = path.resolve(SRC_ROOT, '..', '..', 'commands');
  if (fs.existsSync(cmdDir)) {
    for (const e of fs.readdirSync(cmdDir, { withFileTypes: true })) {
      if (e.isFile() && /\.md$/.test(e.name)) files.push(path.join(cmdDir, e.name));
    }
  }
  return files.map(f => ({ path: f, content: fs.readFileSync(f, 'utf8') }));
}

test('every export in posture/llm-validator/dataflow/lsp/ir/mcp has a call site', async () => {
  const all = loadAllSources();
  const violations = [];
  for (const d of SCAN_DIRS) {
    const dir = path.join(SRC_ROOT, d);
    for (const fp of listJsFiles(dir)) {
      const content = fs.readFileSync(fp, 'utf8');
      const exports = extractExports(content);
      const rel = path.basename(path.dirname(fp)) + '/' + path.basename(fp);
      const justFile = path.basename(fp);
      for (const { name } of exports) {
        if (name.startsWith('_') && name !== '_internal') continue;
        const allowKey = `${justFile}::${name}`;
        const allowKey2 = `${rel}::${name}`;
        if (ALLOWLIST.has(allowKey) || ALLOWLIST.has(allowKey2)) continue;
        // Look for at least one reference to `name` in a file other than itself.
        const ref = all.find(s => s.path !== fp && new RegExp(`\\b${name}\\b`).test(s.content));
        if (!ref) {
          violations.push(`${rel}::${name} is exported but has no external call site`);
        }
      }
    }
  }
  assert.equal(violations.length, 0,
    `Dead modules detected (premortem 3R5.2 — recurring "ship dead code" pattern):\n  ` +
    violations.join('\n  ') +
    `\n\nFix: either (a) wire the symbol into a production path, ` +
    `(b) add it to ALLOWLIST in test/no-dead-modules.test.js with justification, ` +
    `or (c) delete the export.`);
});

// Both guards match by bare symbol NAME, so two modules exporting the same
// name are indistinguishable to a regex. When a candidate call site explicitly
// imports that name from a DIFFERENT module, the reference is provably about
// the other symbol and is not evidence that the allowlisted one came alive.
// (Concrete case: `learning.js::recordVerdict` vs
// `verification-separation.js::recordVerdict` — same name, unrelated modules.)
function importsSameNameFromOtherModule(content, name, fileKey) {
  const wantBase = path.basename(fileKey);
  // A file that DECLARES its own symbol of the same name is talking about its
  // own symbol, not the allowlisted one.
  if (extractExports(content).some(e => e.name === name)) return true;
  const re = /import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]/g;
  let m, sawOther = false;
  while ((m = re.exec(content))) {
    const bound = m[1].split(',').map(s => s.trim().split(/\s+as\s+/).pop().trim());
    if (!bound.includes(name)) continue;
    if (path.basename(m[2]) === wantBase) return false; // imported from the allowlisted module itself
    sawOther = true;
  }
  return sawOther;
}

// Premortem 4R-6: an allowlist that never decays is worse than no allowlist —
// it papers over real call sites that get added later and hides the next
// "is this still actually dead?" question. This sister test asserts every
// allowlisted symbol still has NO call site outside its own source file.
// If an allowlisted symbol gets wired up after the fact, the allowlist entry
// is misleading and must be removed.
test('allowlisted symbols are still dead (no stale exceptions)', async () => {
  const all = loadAllSources();
  // Index source files by absolute path so we can correctly resolve the source
  // for an allowlist key like "lsp/server.js::X" (distinct from "mcp/server.js").
  const sourceByRel = new Map();
  for (const d of SCAN_DIRS) {
    const dir = path.join(SRC_ROOT, d);
    if (!fs.existsSync(dir)) continue;
    for (const fp of listJsFiles(dir)) {
      const rel = path.relative(SRC_ROOT, fp);   // e.g. "lsp/server.js"
      const baseRel = path.basename(rel);         // e.g. "server.js"
      sourceByRel.set(rel, fp);
      // Also accept the unqualified-basename form when the allowlist key
      // is unambiguous about which directory it means (only one file matches).
      if (!sourceByRel.has(baseRel)) sourceByRel.set(baseRel, fp);
    }
  }
  const obsolete = [];
  for (const key of ALLOWLIST) {
    const sepIdx = key.indexOf('::');
    if (sepIdx < 0) continue;
    const fileKey = key.slice(0, sepIdx);
    const name = key.slice(sepIdx + 2);
    if (!name) continue;
    // Skip checks against very short identifiers (high false-positive rate
    // against common words like 'fn', 'id') and against ALL_CAPS constants
    // that frequently collide with config names.
    if (name.length < 5) continue;
    const sourcePath = sourceByRel.get(fileKey);
    const re = new RegExp(`\\b${name}\\b`);
    const ref = all.find(s =>
      s.path !== sourcePath &&
      !/no-dead-modules\.test\.js$/.test(s.path) &&
      re.test(s.content) &&
      !importsSameNameFromOtherModule(s.content, name, fileKey)
    );
    if (ref) {
      obsolete.push(`${key} — now referenced from ${path.relative(process.cwd(), ref.path)}; remove from ALLOWLIST.`);
    }
  }
  assert.equal(obsolete.length, 0,
    `ALLOWLIST contains stale exceptions (4R-6):\n  ` + obsolete.join('\n  '));
});
