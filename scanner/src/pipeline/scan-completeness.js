// The completeness decision.
//
// A scan answers two separate questions, and a caller that gates on one must not be able to read the other out of it:
//
//   severity      what did the scan find, and does it cross the caller's threshold? (report/index.js `exitCodeFor`)
//   completeness  did the analysis of the code that matters actually run?           (this module)
//
// The completeness decision is `incomplete` when, for a language that makes up more than `majorLanguageShare` of the scanned source files,
// a rule family failed or semantic analysis completed for less than `semanticRate` of that language's eligible files. It is computed from
// the coverage record scan health already carries (`scanHealth.languageCoverage.<language>`), never from the findings: zero findings on a
// language nobody analysed is not a clean result.
//
// Today one language publishes the per-family and per-file record this needs (Haskell, language/haskell-coverage.js). Any other language is
// listed under `notEvaluated`, so the record says what was judged instead of implying everything was.
//
// Pure: inputs in, one record out.

export const COMPLETENESS_SCHEMA = 'scan-completeness/1';
export const COMPLETENESS_THRESHOLDS = Object.freeze({ majorLanguageShare: 0.20, semanticRate: 0.90 });
/** The exit code an incomplete scan gets when the severity decision alone would give a lower one. */
export const INCOMPLETE_EXIT_CODE = 2;

const pct = (r) => `${(r * 100).toFixed(1)}%`;

/**
 * @param {object} input
 * @param {object|null} input.scanHealth        the scan-health record (pipeline/scan-health.js)
 * @param {string[]} [input.files]              paths of the source files the scan read (the denominator of a language's share)
 * @param {{majorLanguageShare?:number, semanticRate?:number}} [input.thresholds]
 * @returns {{schema:string, status:'complete'|'incomplete', complete:boolean, headline:string|null, reasons:object[], languages:object[], thresholds:object}}
 */
export function evaluateScanCompleteness({ scanHealth = null, files = [], thresholds = null } = {}) {
  const th = { ...COMPLETENESS_THRESHOLDS, ...(thresholds || {}) };
  const reasons = [];
  const languages = [];
  const total = Array.isArray(files) ? files.length : 0;
  const lc = scanHealth && scanHealth.languageCoverage;
  const h = lc && lc.haskell;
  if (h && h.present && h.totals && h.totals.eligible > 0) {
    const eligible = h.totals.eligible;
    // With no file list (a hand-built record) the share is unknown, and an unknown share is treated as major: the safe direction.
    const share = total ? Math.min(1, eligible / total) : null;
    const major = share === null || share > th.majorLanguageShare;
    const semanticRate = h.stages && h.stages.semantic ? h.stages.semantic.rate : null;
    const failedFamilies = (h.ruleFamilies || []).filter((f) => f && f.ran === false && /^failed/.test(String(f.status || '')));
    languages.push({ language: 'haskell', files: eligible, share, major, semanticRate, failedFamilies: failedFamilies.map((f) => f.id) });
    if (major) {
      for (const f of failedFamilies) {
        reasons.push({
          language: 'haskell', kind: 'rule-family-failed', family: f.id,
          detail: `Haskell rule family ${f.id} failed: ${(f.failure && f.failure.message) || String(f.status).replace(/^failed:?/, '') || 'no message recorded'}`,
        });
      }
      if (semanticRate !== null && semanticRate < th.semanticRate) {
        reasons.push({
          language: 'haskell', kind: 'semantic-coverage-below-threshold', rate: semanticRate,
          detail: `Haskell semantic analysis completed for ${pct(semanticRate)} of ${h.totals.eligibleHs} eligible .hs file(s), below the ${pct(th.semanticRate)} threshold`,
        });
      }
    }
  }
  const complete = reasons.length === 0;
  return {
    schema: COMPLETENESS_SCHEMA,
    status: complete ? 'complete' : 'incomplete',
    complete,
    // One line for a report's first screen. Null when complete: a complete scan prints no banner.
    headline: complete ? null : `Scan incomplete: ${reasons[0].detail}${reasons.length > 1 ? ` (+${reasons.length - 1} more reason${reasons.length > 2 ? 's' : ''})` : ''}`,
    reasons,
    languages,
    evaluated: languages.map((l) => l.language),
    thresholds: th,
  };
}

/**
 * The two CI decisions, side by side. `severityCode` is what the severity decision alone returns (0 to 3, or the ci command's 0/1 after
 * `--fail-on`); the completeness decision can only RAISE the exit code, to `INCOMPLETE_EXIT_CODE`, and never lowers a higher one.
 * `allowIncomplete` (`--allow-incomplete`) restores the severity code. It does not change the completeness decision that is reported,
 * and it has no effect on strict assurance, which fails on a scan-health status other than complete.
 * @returns {{exitCode:number, severity:{ok:boolean, exitCode:number, reason:string}, completeness:{ok:boolean, status:string, enforced:boolean, reason:string|null}}}
 */
export function combineDecisions({ severityCode = 0, severityReason = null, completeness = null, allowIncomplete = false } = {}) {
  const sevCode = Number.isInteger(severityCode) ? severityCode : 0;
  const incomplete = !!completeness && completeness.status === 'incomplete';
  const unknown = !!completeness && completeness.status === 'unknown';
  const enforced = incomplete && !allowIncomplete;
  const reason = incomplete ? (completeness.reasons || []).map((r) => r.detail).join('; ') : (unknown ? 'completeness could not be computed' : null);
  return {
    exitCode: enforced ? Math.max(sevCode, INCOMPLETE_EXIT_CODE) : sevCode,
    severity: { ok: sevCode === 0, exitCode: sevCode, reason: severityReason || (sevCode === 0 ? 'no finding at or above the gating severity' : `findings at or above the gating severity (severity exit code ${sevCode})`) },
    completeness: { ok: !incomplete, status: completeness ? completeness.status : 'not-reported', enforced, allowIncomplete: !!allowIncomplete, reason },
  };
}
