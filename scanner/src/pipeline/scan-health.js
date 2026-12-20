// Scan health (assurance-hardening PRD, Milestone 0, FR-206).
//
// PRD principle: "Separate 'no findings' from 'analysis complete'." Before
// this module, a scan that hit an annotator exception, timed out on files, or
// silently downgraded deep-analysis mode reported the same shape as a clean
// complete scan — the only signals (`annotatorErrors`, `_scanMeta.filesTimedOut`)
// existed on the result object already, but nothing summarized them into a
// single status a caller could gate on or a human could read as a headline.
//
// This is additive-only (Milestone 0 scope): computeScanHealth() is a pure
// function over signals the engine already collects, and its output is a new
// field on the scan result. No existing gate, exit code, or CLI behavior
// changes when this field is added.
//
// `analyzers` (PRD section 10.3) went from a hardcoded `null` to a real,
// computed summary once FR-201 (every detector call site isolated,
// {file,analyzer,err} captured), FR-202 (real preemptive deadlines, a
// _timeout:true marker per killed file), and FR-203 (pipeline/
// coverage-ledger.js, the actual per-file x per-analyzer status
// computation) all existed for it to be computed FROM — reporting it
// before then would have looked more precise than the underlying analysis
// supported, which is exactly the failure mode this module exists to
// prevent (see this file's own header history in git blame for that
// reasoning, kept as a decision record even though the gap it names is
// now closed).

import { SCANNER_VERSION } from '../posture/version.js';
export const SCAN_HEALTH_SCHEMA_VERSION = 1;

/**
 * @param {object} input
 * @param {object|null} input.scanMeta - engine's `_scanMeta` (filesScanned, filesSkipped,
 *   filesDenseSkipped, filesTimedOut, checkpoint, ...).
 * @param {Array<{phase:string, err:string}>} input.annotatorErrors
 * @param {object} [input.engineErrors] - e.g. { cppDataflowParseErrors }
 * @param {object} [input.deepStatus] - { requested, enabled, inCi, ciOverrideAllowed, reason, failure }
 * @param {object} [input.lineageStatus] - { requested, enabled, reason, failure } — Sub-project E, increment 5's own status, kept separate from deepStatus (IR-taint's own).
 * @param {object} [input.analyzerCoverage] - coverage-ledger.js's
 *   summarizeCoverageForScanHealth() output: {expected, completed, failed,
 *   timedOut, skippedByPolicy}. Omitted (not just empty) is treated the
 *   same as the old `null` — a caller that hasn't wired FR-203's ledger in
 *   yet (e.g. a hand-built scan object in a test) gets `analyzers: null`,
 *   never a fabricated all-zero summary.
 * @returns {object} scanHealth per PRD §10.3, additive fields only.
 */
// The per-file table travels with the record up to this many files; beyond it only the count is kept
// (the aggregate stages, rates and incomplete lists above are always present).
const HASKELL_BYFILE_INLINE_MAX = 2000;
function summarizeHaskellCoverage(h) {
  if (!h) return null;
  const n = h.byFile ? Object.keys(h.byFile).length : 0;
  if (n <= HASKELL_BYFILE_INLINE_MAX) return { ...h, byFileCount: n };
  const { byFile, ...rest } = h;
  return { ...rest, byFileCount: n, byFileOmitted: true };
}

// Scanner diagnostics (P2-4): what the scanner has to say about ITS OWN run, as records in the coverage block and never as findings. The
// engine hands in its own (a budget that ran out, a function limit, a skipped leg); the Haskell coverage record contributes one per failed
// rule family (the stage, the expected and received types when a value was malformed, the whole stack) and one per named hole. Every path
// in them is repository-relative or marked `<scanner>` / `<host>` (language/failure-record.js), never an absolute host path.
function languageDiagnostics(languageCoverage) {
  const out = [];
  const h = languageCoverage && languageCoverage.haskell;
  if (!h) return out;
  for (const f of h.ruleFamilies || []) {
    if (!f || f.ran !== false || !/^failed/.test(String(f.status || ''))) continue;
    const fl = f.failure || {};
    out.push({
      id: `rule-family-failure:${f.id}`, kind: 'rule-family-failure', severity: 'error', language: 'haskell', family: f.id,
      stage: fl.stage || f.id, message: fl.message || String(f.status).replace(/^failed:?/, ''),
      expected: fl.expected || null, received: fl.received || null, location: fl.location || null, stack: Array.isArray(fl.stack) ? fl.stack : [],
    });
  }
  for (const x of h.holes || []) {
    out.push({
      id: `analysis-hole:${x.kind}:${x.file || x.stage}${x.line ? `:${x.line}` : ''}`, kind: 'analysis-hole', severity: 'warning', language: 'haskell', family: x.family,
      holeKind: x.kind, file: x.file || null, ...(x.line ? { line: x.line } : {}), stage: x.stage || null, message: String(x.reason || ''),
      ...(x.detail ? { detail: x.detail } : {}),
      ...(x.failure ? { expected: x.failure.expected || null, received: x.failure.received || null, location: x.failure.location || null, stack: Array.isArray(x.failure.stack) ? x.failure.stack : [] } : {}),
    });
  }
  return out;
}

export function computeScanHealth({ scanMeta = null, annotatorErrors = [], engineErrors = null, deepStatus = null, analyzerCoverage = null, lineageStatus = null, languageCoverage = null, supplyChain = null, diagnostics = null } = {}) {
  const conditions = [];
  const safeAnnotatorErrors = Array.isArray(annotatorErrors) ? annotatorErrors : [];
  const filesTimedOut = Number(scanMeta?.filesTimedOut) || 0;

  if (safeAnnotatorErrors.length > 0) {
    conditions.push(`${safeAnnotatorErrors.length} annotator(s) threw and were skipped: ${
      [...new Set(safeAnnotatorErrors.map(e => e.phase))].join(', ')
    }`);
  }
  if (filesTimedOut > 0) {
    conditions.push(`${filesTimedOut} file(s) exceeded the per-file analysis timeout`);
  }
  // A file the engine does not read at all (over the size limit, or too dense to be source: minified or generated) is a file whose problems nobody looked for.
  // It used to be counted in `files.skipped` and nowhere else, so a scan that read none of a repository's largest files still said `complete`. An empty file is
  // also counted as skipped, but there is nothing in it to miss, so it is not a condition.
  const unanalysed = (Number(scanMeta?.filesOversizeSkipped) || 0) + (Number(scanMeta?.filesDenseSkipped) || 0);
  if (unanalysed > 0) {
    conditions.push(`${unanalysed} file(s) were not analysed because they are over the size limit or too dense to be source (minified or generated)`);
  }
  // Review M01: files the input budget left unread. A resource limit is never a clean result.
  if (Number(scanMeta?.filesOverInputBudget) > 0) {
    conditions.push(`${scanMeta.filesOverInputBudget} file(s) (${Math.round(Number(scanMeta.bytesOverInputBudget) / 1048576)} MB) were not read because the scan's input budget (${Math.round(Number(scanMeta.inputBudgetLimitBytes) / 1048576)} MB of source) was reached; raise AGENTIC_SECURITY_MAX_SOURCE_MB or the heap limit, or scan a subdirectory`);
  }
  if (engineErrors?.cppDataflowParseErrors > 0) {
    conditions.push(`${engineErrors.cppDataflowParseErrors} C/C++ dataflow parse error(s)`);
  }
  if (deepStatus?.failure) {
    conditions.push(`deep analysis (IR-taint) threw and fell back to pattern-only results: ${deepStatus.failure}`);
  }
  if (Array.isArray(deepStatus?.incomplete) && deepStatus.incomplete.length) {
    // E2-05: the deep analysis ran but stopped short somewhere. The result is less complete than it looks, so it is a condition, not a footnote.
    conditions.push(`deep analysis stopped short (analysis_incomplete): ${deepStatus.incomplete.map((x) => `${x.reason} x${x.count}`).join(', ')}`);
  }
  if (deepStatus?.requested && !deepStatus.enabled) {
    conditions.push(`deep analysis was requested but did not run: ${deepStatus.reason || 'unknown reason'}`);
  }
  // Sub-project E, increment 5: lineage graph build status — a SEPARATE
  // condition from deepStatus above, never folded into it. deepStatus is
  // specifically IR-taint's own status; conflating the two would make
  // `scanHealth.deepAnalysis.failure` ambiguous about which subsystem
  // actually failed (the same "distinguish A from B" discipline this
  // module already applies to analyzerCoverage vs. annotatorErrors).
  if (lineageStatus?.failure) {
    conditions.push(`lineage graph build threw and was skipped: ${lineageStatus.failure}`);
  }
  if (Array.isArray(lineageStatus?.incomplete) && lineageStatus.incomplete.length) {
    conditions.push(`lineage field analysis stopped early in ${lineageStatus.incomplete.length} function(s) (iteration budget); a missing flow from those functions is not evidence of safety`);
  }
  if (lineageStatus?.completion && lineageStatus.completion.status !== 'complete') {
    // DAG-07 R07.2: construction limits, cancellation, seeding limits and a
    // zero-flow result from incomplete analysis all land here, in terms of
    // the shared envelope, so none of them can be silent.
    const c = lineageStatus.completion;
    conditions.push(`lineage analysis is ${c.status} (${(c.reasons || []).join(', ') || 'no reason recorded'}); absence of a flow is not evidence that none exists`);
  }
  if (Array.isArray(lineageStatus?.degraded) && lineageStatus.degraded.length) {
    conditions.push(`lineage analysis used a coarser summary for ${lineageStatus.degraded.length} call context(s) (context cap or unconverged recursion)`);
  }
  // FR-203: a detector that threw on at least one file (captured via
  // FR-201's runDetector isolation) is a real analysis gap distinct from
  // an ANNOTATOR error above — annotators run post-detection over the
  // whole finding set; detectors run per-file and produce the findings
  // themselves, so a failed detector can mean a real vulnerability was
  // never even looked for. This condition did not exist before FR-203's
  // ledger made "which analyzer, how many files" computable.
  if (analyzerCoverage && analyzerCoverage.failed > 0) {
    conditions.push(`${analyzerCoverage.failed} analyzer(s) threw on at least one file`);
  }

  // CORE-003: Haskell/Nix coverage outcomes (missing grammar, adapter
  // exception, timeout, unresolved branch) from language/contracts.js.
  // Additive: absent input leaves the output shape and conditions untouched.
  if (languageCoverage && Array.isArray(languageCoverage.conditions)) {
    conditions.push(...languageCoverage.conditions);
  }

  // NIX-005: build-trust findings ride in the ordinary supplyChain bucket. A finding that
  // rests on an unresolved branch or a partial module graph is an analysis gap, so it is
  // surfaced here rather than counted as a settled result.
  const trustFindings = Array.isArray(supplyChain) ? supplyChain.filter((f) => f && f.type === 'nix_build_trust') : [];
  const trustUncertain = trustFindings.filter((f) => Array.isArray(f.uncertainty) && f.uncertainty.length > 0).length;
  if (trustUncertain > 0) {
    conditions.push(`${trustUncertain} Nix build-trust finding(s) rest on an unresolved branch or partial module graph`);
  }

  const status = conditions.length > 0 ? 'partial' : 'complete';

  return {
    schemaVersion: SCAN_HEALTH_SCHEMA_VERSION,
    status,
    ...(trustFindings.length ? { buildTrust: { findings: trustFindings.length, uncertain: trustUncertain } } : {}),
    ...(languageCoverage ? { languageCoverage: { totals: languageCoverage.totals ?? null, byKind: languageCoverage.byKind ?? null, ...(languageCoverage.limitations ? { limitations: languageCoverage.limitations } : {}), ...(languageCoverage.capabilities ? { capabilities: languageCoverage.capabilities } : {}), ...(languageCoverage.optionalModes ? { optionalModes: languageCoverage.optionalModes } : {}), ...(languageCoverage.haskell ? { haskell: summarizeHaskellCoverage(languageCoverage.haskell) } : {}) } } : {}),
    files: {
      expected: scanMeta?.checkpoint?.total ?? null,
      scanned: scanMeta?.filesScanned ?? null,
      skipped: (Number(scanMeta?.filesSkipped) || 0) + (Number(scanMeta?.filesDenseSkipped) || 0),
      // skipped files that had something in them to miss: over the size limit, or too dense to be source. Empty files are in `skipped` and not here.
      unanalysed,
      timedOut: filesTimedOut,
    },
    analyzers: analyzerCoverage || null,
    deepAnalysis: deepStatus
      ? {
          requested: !!deepStatus.requested,
          enabled: !!deepStatus.enabled,
          inCi: !!deepStatus.inCi,
          ciOverrideAllowed: !!deepStatus.ciOverrideAllowed,
          reason: deepStatus.reason ?? null,
          failure: deepStatus.failure ?? null,
          // COV-02: the timed phase, elapsed time, time budget, function limit, cancellation delay and unprocessed functions of the deep pass.
          ...(deepStatus.budget ? { budget: deepStatus.budget } : {}),
          ...(Array.isArray(deepStatus.incomplete) && deepStatus.incomplete.length ? { incomplete: deepStatus.incomplete } : {}),
          // DAG-05 R05.7: present only when the cross-scan cache was requested; says what was reused, what was recomputed, and why a run was cold.
          ...(deepStatus.incremental ? { incremental: deepStatus.incremental } : {}),
          ...(deepStatus.typeChecker ? { typeChecker: deepStatus.typeChecker } : {}),
          ...(deepStatus.haskellCompilerEvidence ? { haskellCompilerEvidence: deepStatus.haskellCompilerEvidence } : {}),
        }
      : null,
    lineageAnalysis: lineageStatus
      ? {
          requested: !!lineageStatus.requested,
          enabled: !!lineageStatus.enabled,
          reason: lineageStatus.reason ?? null,
          failure: lineageStatus.failure ?? null,
          ...(lineageStatus.completion ? { completion: lineageStatus.completion } : {}),
          ...(Array.isArray(lineageStatus.incomplete) && lineageStatus.incomplete.length ? { incomplete: lineageStatus.incomplete } : {}),
          ...(Array.isArray(lineageStatus.degraded) && lineageStatus.degraded.length ? { degraded: lineageStatus.degraded } : {}),
        }
      : null,
    annotatorErrorCount: safeAnnotatorErrors.length,
    freshness: null,
    conditions,
    diagnostics: [...(Array.isArray(diagnostics) ? diagnostics : []), ...languageDiagnostics(languageCoverage)],
  };
}

// FR-207 ("Add freshness checks for vulnerability feeds, calibration data,
// rulesets, and policies — stale dependencies are visible and can fail
// strict policy"). Deliberately NOT folded into computeScanHealth() itself:
// the five freshness signals (KEV, EPSS, calibration, custom rules,
// compliance evidence) are computed in two different places at two
// different times relative to computeScanHealth's own call site —
// engine.js has kev/epss/calibration/compliance available before it builds
// scanHealth, but the custom-rules pattern-DSL only runs in
// bin/agentic-security.js, AFTER scanHealth already exists on the scan
// object. A single merge/condition/status function usable from both call
// sites (once up front, once as a later patch) is simpler and less
// duplicative than threading a partial value through computeScanHealth
// twice. Each leg is additive: a leg not present in `freshnessPartial`
// leaves scanHealth's existing `freshness` object and conditions
// untouched, exactly like every other optional input this module accepts.
// A feed whose freshness is UNKNOWN (`stale: null` because the feed was unavailable, never loaded, or cached with no timestamp) AND
// that the scan consulted for at least one item (`consulted` for the KEV catalog, `cvesChecked` for EPSS) is a condition exactly like
// a stale one (0.195.22, the GA plan's "missing scan health must remain unknown"): the result reasoned without data it needed, so it
// cannot be called complete, and strict mode fails closed on it through the status. Two things are deliberately NOT conditions: a feed
// the scan had nothing to look up in (it changed no result), and `offline-skipped`, which is the operator's own declared configuration
// (AGENTIC_SECURITY_OFFLINE=1), recorded as `stale: null` with its source and left to the scan-health contract's existing offline rule.
// A loaded catalog always carries a boolean, so this never fires on one.
const unknownFeed = (f, what) => {
  if (!f || f.stale !== null || !f.source || ['cache-fresh', 'live', 'cache/live', 'network', 'offline-skipped'].includes(f.source)) return null;
  const consulted = Number(f.consulted ?? f.cvesChecked ?? 0);
  if (!(consulted > 0)) return null;
  return `${what} freshness is unknown (${f.source}): ${consulted} item(s) were checked without it, and the absence of a finding that needs it is not evidence`;
};
const FRESHNESS_CONDITION_BUILDERS = {
  kev: (f) => (f?.stale === true) ? `KEV catalog is stale (${f.ageDays} day(s) old) — recently-added CVEs may not be reflected` : unknownFeed(f, 'KEV catalog'),
  epss: (f) => (f?.stale === true) ? `EPSS exploit-probability data is stale (${Number.isFinite(f.ageDays) ? `${f.ageDays} day(s) old` : `${f.undated || 'some'} cached score(s) of unknown age`}${f.refreshFailed ? `; the refresh from the feed failed for ${f.refreshFailed}` : ''})` : unknownFeed(f, 'EPSS exploit-probability data'),
  calibration: (f) => (f?.stale === true) ? `calibration data is stale (${f.ageDays} day(s) old${f.generatedAt ? `, last generated ${f.generatedAt}` : ''}${SCANNER_VERSION ? ` in scanner ${SCANNER_VERSION}` : ''}); it ships with the scanner, so update to the latest release (an older install in a parent folder's node_modules is what npx runs first)` : null,
  customRules: (f) => (f?.stale === true) ? `${f.staleFiles.length} custom rule file(s) exceed their configured review interval` : null,
  advisories: (f) => (Number(f?.unanswered) > 0) ? `${f.unanswered} of ${f.componentsChecked} dependencies were not checked against advisory data (${f.source}) — the absence of a vulnerable dependency finding is not evidence that the dependency is safe` : null,
  compliance: (f) => (Number(f?.stale) > 0) ? `${f.stale} compliance control(s) have stale evidence` : null,
};

export function applyFreshness(scanHealth, freshnessPartial) {
  if (!scanHealth || !freshnessPartial) return scanHealth;
  const freshness = { ...(scanHealth.freshness || {}), ...freshnessPartial };
  const newConditions = [];
  for (const [key, value] of Object.entries(freshnessPartial)) {
    const build = FRESHNESS_CONDITION_BUILDERS[key];
    const msg = build ? build(value) : null;
    if (msg) newConditions.push(msg);
  }
  if (!newConditions.length) return { ...scanHealth, freshness };
  return {
    ...scanHealth,
    freshness,
    conditions: [...scanHealth.conditions, ...newConditions],
    status: scanHealth.status === 'complete' ? 'partial' : scanHealth.status,
  };
}
