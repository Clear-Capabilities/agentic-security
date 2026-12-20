// One decision record per finding (REP-01, REP-03).
//
// Every report format reads the same record, so the set of rows, their keys and their decisions cannot differ between the
// HTML page, the terminal text, JSON, SARIF and JUnit. The record keeps six things apart that used to be read off one
// severity label: the raw severity, the validation state, the proof, the reachability, the deployment evidence and the
// reasons for the decision. None of the evidence fields is derived from severity, so changing a severity changes nothing else.
//
// Everything here is display and accounting. It never changes a stored finding, never removes one and makes no model call.

import * as crypto from 'node:crypto';
import * as os from 'node:os';

export const DECISION_SCHEMA = 'decision-record/1';
export const SUMMARY_SCHEMA = 'report-summary/1';

// The one disposition vocabulary of a report row. `unclassified` is a row nobody assigned a disposition to: it is counted as
// that, and never folded into `unvalidated` (which means a review was due and did not happen).
export const REPORT_DISPOSITIONS = Object.freeze(['confirmed', 'needs-review', 'unvalidated', 'hardening', 'refuted', 'unclassified']);
const _DISPOSITION_SET = new Set(REPORT_DISPOSITIONS);
export const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

// Views keep inventory and upkeep rows out of the security severity counts. A kind this table does not name still gets a
// section of its own (`fallback: true`) and is counted in the security view, so a new kind can be over-reported but never hidden.
export const VIEWS = Object.freeze(['security', 'license', 'maintenance']);
const KNOWN_SECTIONS = Object.freeze([
  { kind: 'sast', label: 'SAST', view: 'security', color: '#38bdf8' },
  { kind: 'secret', label: 'Secrets', view: 'security', color: '#f97316' },
  { kind: 'sca', label: 'Dependencies (SCA)', view: 'security', color: '#34d058' },
  { kind: 'iac', label: 'Pipeline / IaC', view: 'security', color: '#ffb800' },
  { kind: 'logic', label: 'Logic', view: 'security', color: '#a78bfa' },
  { kind: 'container', label: 'Container', view: 'security', color: '#22d3ee' },
  { kind: 'config', label: 'Configuration', view: 'security', color: '#f472b6' },
  { kind: 'license', label: 'License inventory', view: 'license', color: '#94a3b8' },
  { kind: 'hardening', label: 'Hardening / maintenance', view: 'maintenance', color: '#cbd5e1' },
]);
const _SECTION_BY_KIND = new Map(KNOWN_SECTIONS.map((s) => [s.kind, s]));
const _KIND_ALIASES = Object.freeze({
  secrets: 'secret', dependency: 'sca', dependencies: 'sca', pipeline: 'iac', workflow: 'iac', licence: 'license', licenses: 'license',
  maintenance: 'hardening',
});
const FALLBACK_COLOR = '#e879f9';

/** The section a kind is shown in. Never null: an unknown or missing kind gets its own fallback section. */
export function sectionOf(kind) {
  const raw = String(kind == null || kind === '' ? 'unknown' : kind);
  const k = _KIND_ALIASES[raw] || raw;
  const known = _SECTION_BY_KIND.get(k);
  if (known) return { ...known, fallback: false };
  return { kind: raw, label: `Other: ${raw}`, view: 'security', color: FALLBACK_COLOR, fallback: true };
}

/** Sections for the kinds present in `findings`: known kinds in table order, then fallback kinds by name. One entry per section. */
export function sectionsFor(findings) {
  const seen = new Map();
  for (const f of findings || []) {
    const s = sectionOf(f && f.kind);
    const e = seen.get(s.kind) || seen.set(s.kind, { ...s, count: 0 }).get(s.kind);
    e.count++;
  }
  const order = new Map(KNOWN_SECTIONS.map((s, i) => [s.kind, i]));
  return [...seen.values()].sort((a, b) => {
    if (a.fallback !== b.fallback) return a.fallback ? 1 : -1;
    if (!a.fallback) return order.get(a.kind) - order.get(b.kind);
    return a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0;
  });
}

const _REACHABLE_TIERS = new Set(['route-reachable-via-function', 'function-reachable', 'import-reachable']);
const _UNREACHABLE_TIERS = new Set(['unreachable', 'build-only', 'manifest-only', 'transitive-only']);

function proofOf(f) {
  const basis = [];
  const executed = f.proofTier === 'execution-proven' || f.executionProven === true;
  if (f.proofTier) basis.push(`proofTier=${f.proofTier}`);
  if (f.executionProven === true) basis.push('executionProven');
  if (f.witnessTier) basis.push(`witnessTier=${f.witnessTier}`);
  if (f.proof && f.proof.verdict) basis.push(`proof.verdict=${f.proof.verdict}`);
  if (f.provablySafe === true) basis.push('provablySafe');
  const reviewers = Array.isArray(f.reviewerVerdicts)
    ? f.reviewerVerdicts.filter((r) => r && r.verdict === 'confirmed' && r.reviewer && Array.isArray(r.evidenceRefs) && r.evidenceRefs.length)
    : [];
  if (reviewers.length) basis.push(`reviewer-confirmed=${reviewers.length}`);
  return { state: f.proofTier || (executed ? 'execution-proven' : 'none'), executed, reviewed: reviewers.length > 0, basis };
}

function validationOf(f) {
  const v = f.validator_verdict;
  if (v === 'accept' || v === 'reject' || v === 'escalate') return `model-${v}`;
  if (v === 'not-applicable') return 'not-applicable';
  return 'not-run';
}

function reachabilityOf(f) {
  const basis = [];
  let state = 'unknown';
  const tier = f.reachabilityTier || (f.reachability && typeof f.reachability === 'object' ? f.reachability.tier : null) || null;
  if (f.unreachable === true) basis.push('unreachable');
  if (f.unreachableInProd === true) basis.push('unreachableInProd');
  if (tier && _UNREACHABLE_TIERS.has(tier)) basis.push(`reachabilityTier=${tier}`);
  if (basis.length) state = 'unreachable';
  else {
    if (f.reachable === true) basis.push('reachable');
    if (f.entrypointReachable === true) basis.push('entrypointReachable');
    if (f.functionReachable === true || (f.functionReachable && f.functionReachable.reachable === true)) basis.push('functionReachable');
    if (tier && _REACHABLE_TIERS.has(tier)) basis.push(`reachabilityTier=${tier}`);
    if (basis.length) state = 'reachable';
    else if (f.reachable === false) { basis.push('reachable=false'); state = 'not-shown-reachable'; }
  }
  return { state, basis };
}

function deploymentOf(f) {
  const basis = [];
  if (f.exposedInProd === true) basis.push('exposedInProd');
  if (f.boundaryContext && typeof f.boundaryContext === 'object') basis.push('boundaryContext');
  if (f.runtimeExplanationSummary && typeof f.runtimeExplanationSummary === 'object') basis.push('runtimeExplanation');
  if (typeof f.prodRequestCount === 'number') basis.push('prodRequestCount');
  if (f.hotPath === true) basis.push('hotPath');
  if (f.coldPath === true) basis.push('coldPath');
  if (f.mitigatedByWaf === true) basis.push('mitigatedByWaf');
  if (f.mitigatedByAuth === true) basis.push('mitigatedByAuth');
  if (f.mitigatedByNetwork === true) basis.push('mitigatedByNetwork');
  if (f.featureFlag) basis.push('featureFlag');
  return { state: basis.length ? 'present' : 'none', basis };
}

/**
 * The evidence half of a decision, read from a raw or a normalized finding. It never reads `severity`.
 * A row is `confirmed` only when it was assigned that disposition AND carries evidence a model did not produce: an executed
 * proof or an independent reviewer verdict with references. A model verdict, a missing proof or a skipped validation never
 * promotes a row; a row that claims `confirmed` without that evidence is reported as `needs-review` and says why.
 */
export function evidenceOf(f) {
  f = f || {};
  const proof = proofOf(f);
  const validationState = validationOf(f);
  const gateReasons = [];
  const claimed = typeof f.disposition === 'string' && f.disposition !== '' ? f.disposition : null;
  let disposition; let dispositionSource;
  if (claimed === null) {
    disposition = 'unclassified'; dispositionSource = 'none';
    gateReasons.push({ gate: 'disposition', reason: 'no disposition was assigned to this row; it is counted as unclassified, not as unvalidated' });
  } else if (!_DISPOSITION_SET.has(claimed) || claimed === 'unclassified') {
    disposition = 'unclassified'; dispositionSource = 'unrecognised';
    gateReasons.push({ gate: 'disposition', reason: `the stored disposition "${claimed}" is not one a report counts; the row is unclassified` });
  } else {
    disposition = claimed; dispositionSource = 'engine';
    const why = f.dispositionDetail && typeof f.dispositionDetail.reason === 'string' && f.dispositionDetail.reason ? f.dispositionDetail.reason : null;
    gateReasons.push({ gate: 'disposition', reason: why || `disposition ${claimed} was recorded without a reason` });
  }
  const backed = proof.executed || proof.reviewed;
  if (disposition === 'confirmed' && !backed) {
    disposition = 'needs-review'; dispositionSource = 'demoted';
    gateReasons.push({ gate: 'confirmation', reason: 'recorded as confirmed without an executed proof or an independent reviewer verdict; reported as needs-review' });
  } else if (disposition === 'confirmed') {
    gateReasons.push({ gate: 'confirmation', reason: proof.executed ? 'an executed proof reproduced it' : 'an independent reviewer confirmed it with references' });
  } else if (validationState === 'model-accept') {
    gateReasons.push({ gate: 'confirmation', reason: 'a model judged it plausible; a model opinion cannot confirm a finding' });
  } else if (validationState === 'not-run') {
    gateReasons.push({ gate: 'confirmation', reason: `model validation did not run${f.validator_skipped_reason ? ` (${f.validator_skipped_reason})` : ''}; a validation that did not run never promotes a candidate` });
  } else if (!backed) {
    gateReasons.push({ gate: 'confirmation', reason: 'no executed proof and no independent reviewer verdict' });
  }
  if (backed && disposition !== 'confirmed') {
    gateReasons.push({ gate: 'confirmation', reason: `confirming evidence is present but the row's disposition is ${disposition}; it is not counted as confirmed` });
  }
  const missing = f.dispositionDetail && Array.isArray(f.dispositionDetail.missingEvidence) ? f.dispositionDetail.missingEvidence : [];
  for (const m of missing) gateReasons.push({ gate: 'missing-evidence', reason: String(m) });
  const reachability = reachabilityOf(f);
  if (reachability.state === 'unreachable') gateReasons.push({ gate: 'reachability', reason: `marked not reachable (${reachability.basis.join(', ')})` });
  return {
    disposition, dispositionSource,
    validationState,
    proof,
    reachability,
    deploymentEvidence: deploymentOf(f),
    confirmed: disposition === 'confirmed',
    gateReasons,
  };
}

/** The disposition a report counts a row under. Exactly one of REPORT_DISPOSITIONS. */
export function reportDispositionOf(f) {
  return evidenceOf(f).disposition;
}

const _sha16 = (s) => crypto.createHash('sha256').update(s).digest('hex').slice(0, 16);

/**
 * Attach `decision` to each normalized finding. `raws[i]` is the engine object `findings[i]` was built from (evidence such
 * as reviewer verdicts and the original severity is read from it, since the normalized shape does not carry all of it).
 * Keys are unique within the report: a content digest, with an ordinal suffix for rows that are identical in every keyed field.
 */
export function attachDecisions(findings, raws = []) {
  const used = new Map();
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    const raw = raws[i] || f;
    const ev = evidenceOf({ ...raw, disposition: f.disposition ?? raw.disposition, dispositionDetail: f.dispositionDetail ?? raw.dispositionDetail });
    const sec = sectionOf(f.kind);
    const base = _sha16([f.kind, f.stableId || '', f.id || '', f.file || '', f.line || 0, f.vuln || '', f.package || '', f.version || '', f.osvId || ''].join('\u0000'));
    const n = (used.get(base) || 0) + 1;
    used.set(base, n);
    const rawSeverity = raw.originalSeverity || raw.rawSeverity || (raw.record && raw.record.originalSeverity) || f.severity;
    f.decision = {
      schema: DECISION_SCHEMA,
      key: n === 1 ? base : `${base}-${n}`,
      kind: f.kind,
      section: sec.kind,
      view: sec.view,
      rawSeverity,
      severityAdjusted: rawSeverity !== f.severity,
      ...ev,
    };
  }
  return findings;
}

/** The comparable projection of one decision: what two formats must agree on for the same row. */
export function decisionTuple(d) {
  return {
    key: d.key, kind: d.kind, section: d.section, view: d.view, disposition: d.disposition, confirmed: d.confirmed,
    validationState: d.validationState, proof: d.proof.state, reachability: d.reachability.state, deploymentEvidence: d.deploymentEvidence.state,
    gateReasons: d.gateReasons.map((g) => `${g.gate}: ${g.reason}`),
  };
}

/**
 * The decision as text, shared by the terminal and JUnit outputs so they cannot word a decision differently. `compact`
 * (the terminal listing) folds it into two lines; every gate reason is present either way.
 */
export function decisionLines(d, { compact = false } = {}) {
  if (!d) return [];
  const evidence = `validation=${d.validationState}; proof=${d.proof.state}; reachability=${d.reachability.state}; deployment=${d.deploymentEvidence.state}; raw-severity=${d.rawSeverity}`;
  if (compact) {
    return [
      `decision: ${d.disposition}  key: ${d.key}  ${evidence}`,
      `gates: ${d.gateReasons.map((g) => `${g.gate}: ${g.reason}`).join(' | ')}`,
    ];
  }
  return [
    `key: ${d.key}`,
    `disposition: ${d.disposition}`,
    `evidence: ${evidence}`,
    ...d.gateReasons.map((g) => `gate ${g.gate}: ${g.reason}`),
  ];
}

const zero = (keys) => Object.fromEntries(keys.map((k) => [k, 0]));
const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);
const sortedCounts = (o) => Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]]));

/**
 * Check a summary against itself: every breakdown must add up to the total it is shown under. Pure, so a caller (or a test)
 * can hand it any summary. Returns `{ ok, checks, diagnostics }`; a diagnostic is one plain sentence per mismatch.
 */
export function checkReconciliation(s) {
  const checks = [];
  const add = (name, expected, actual) => checks.push({ name, expected, actual, ok: expected === actual });
  add('by severity sums to total', s.total, sum(s.bySeverity || {}));
  add('by kind sums to total', s.total, sum(s.byKind || {}));
  add('by section sums to total', s.total, sum(s.bySection || {}));
  add('by view sums to total', s.total, sum(s.byView || {}));
  add('by disposition sums to total', s.total, sum(s.byDisposition || {}));
  for (const v of Object.keys(s.byViewSeverity || {})) add(`${v} view by severity sums to the ${v} view`, (s.byView || {})[v] || 0, sum(s.byViewSeverity[v]));
  add('every row has a unique key', s.total, s.distinctKeys);
  add('confirmed equals the confirmed disposition count', (s.byDisposition || {}).confirmed || 0, s.confirmed);
  const unknown = Object.keys(s.byDisposition || {}).filter((d) => !_DISPOSITION_SET.has(d));
  add('no disposition outside the report vocabulary', 0, unknown.length);
  const diagnostics = checks.filter((c) => !c.ok).map((c) => `Count mismatch: ${c.name} (expected ${c.expected}, got ${c.actual}). The figures in this report do not reconcile and should not be quoted.`);
  return { ok: diagnostics.length === 0, checks, diagnostics };
}

/**
 * Counts for one report, from the decision records, with the reconciliation check already run. Items that are not rows of
 * this report (suppressed, refuted history, the hidden possible tier, advisory hypotheses, grouped duplicate claims) are
 * listed under `separate` and are never part of `total`.
 */
export function buildReportSummary(findings, scan = {}) {
  const bySeverity = zero(SEVERITIES);
  const byDisposition = zero(REPORT_DISPOSITIONS);
  const byView = zero(VIEWS);
  const byViewSeverity = Object.fromEntries(VIEWS.map((v) => [v, zero(SEVERITIES)]));
  const byKind = {}; const bySection = {};
  const keys = new Set();
  let historicalInTotal = 0;
  for (const f of findings) {
    const d = f.decision || {};
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byDisposition[d.disposition] = (byDisposition[d.disposition] || 0) + 1;
    byView[d.view] = (byView[d.view] || 0) + 1;
    (byViewSeverity[d.view] ||= zero(SEVERITIES))[f.severity] = ((byViewSeverity[d.view] || {})[f.severity] || 0) + 1;
    byKind[f.kind] = (byKind[f.kind] || 0) + 1;
    bySection[d.section] = (bySection[d.section] || 0) + 1;
    keys.add(d.key);
    if (f.historical === true) historicalInTotal++;
  }
  const suppressions = Array.isArray(scan.suppressions) ? scan.suppressions : [];
  const refutedHistory = suppressions.filter((s) => s && s.disposition === 'refuted').length;
  const view = scan.reportView && scan.reportView.hidden ? scan.reportView.hidden : null;
  const viewHidden = view ? sum(view.byKind || {}) + (view.byFilter || 0) : 0;
  const summary = {
    schema: SUMMARY_SCHEMA,
    total: findings.length,
    distinctKeys: keys.size,
    confirmed: findings.filter((f) => f.decision && f.decision.confirmed === true).length,
    bySeverity,
    byKind: sortedCounts(byKind),
    bySection: sortedCounts(bySection),
    byView,
    byViewSeverity,
    byDisposition,
    // Rows of this report that come from Git history, not the working tree. They are inside `total`.
    historicalInTotal,
    // Not rows of this report. Nothing here is added to `total` or to any breakdown above.
    separate: {
      suppressed: suppressions.length - refutedHistory,
      historical: refutedHistory,
      filtered: {
        possibleTier: Array.isArray(scan.possibleFindings) ? scan.possibleFindings.length : 0,
        advisoryHypotheses: Array.isArray(scan.advisoryExcluded) ? scan.advisoryExcluded.length : 0,
        groupedClaims: Array.isArray(scan.groupedClaims) ? scan.groupedClaims.length : 0,
      },
      // Rows that ARE in `total` but that the caller's view filter (`--exclude-kind` and friends) asked not to display.
      hiddenByViewFilter: viewHidden,
    },
    sections: sectionsFor(findings).map((s) => ({ kind: s.kind, label: s.label, view: s.view, fallback: s.fallback, count: s.count })),
  };
  const rec = checkReconciliation(summary);
  summary.reconciles = rec.ok;
  summary.diagnostics = rec.diagnostics;
  return summary;
}

/** Summary lines for the text formats. The first line is the confirmed count, stated even when it is zero. */
export function summaryLines(s) {
  const nz = (o) => Object.entries(o).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`).join(', ') || 'none';
  const lines = [
    `Confirmed: ${s.confirmed} of ${s.total} (a finding is confirmed only by an executed proof or an independent reviewer; a model opinion or a severity label never confirms one)`,
    `By disposition: ${REPORT_DISPOSITIONS.map((d) => `${s.byDisposition[d] || 0} ${d}`).join(', ')} = ${s.total}`,
    `By kind: ${nz(s.bySection)} = ${s.total}`,
    `Security findings: ${s.byView.security} (${nz(s.byViewSeverity.security)}); license inventory: ${s.byView.license}; hardening and maintenance: ${s.byView.maintenance}`,
    `Not in the total: ${s.separate.suppressed} suppressed, ${s.separate.historical} refuted history, ${s.separate.filtered.possibleTier} possible tier, ${s.separate.filtered.advisoryHypotheses} advisory, ${s.separate.filtered.groupedClaims} grouped duplicate claims`,
  ];
  for (const d of s.diagnostics || []) lines.push(`DIAGNOSTIC: ${d}`);
  return lines;
}

// ── Path normalization ───────────────────────────────────────────────────────

const _isAbs = (p) => p.startsWith('/') || /^[A-Za-z]:[\\/]/.test(p);

function _prefixes(o) {
  const roots = [];
  for (const r of [o && o.root, ...((o && o.roots) || [])]) {
    if (typeof r === 'string' && r.length > 1 && _isAbs(r)) roots.push(r.replace(/[\\/]+$/, ''));
  }
  let home = null;
  try { home = os.homedir(); } catch { home = null; }
  if (typeof home !== 'string' || home.length < 2 || !_isAbs(home)) home = null;
  return { roots: [...new Set(roots)].sort((a, b) => b.length - a.length), home: home ? home.replace(/[\\/]+$/, '') : null };
}

// Exact prefixes only (the scan root, then this account's home directory). A generic "looks like a home path" pattern is
// deliberately not applied: finding snippets are source text, and rewriting a path a program really contains would alter evidence.
function _scrubString(s, px) {
  if (s.length < 2 || (s.indexOf('/') === -1 && s.indexOf('\\') === -1)) return s;
  let out = s;
  for (const r of px.roots) {
    if (out.indexOf(r) === -1) continue;
    out = out.split(r + '/').join('').split(r + '\\').join('').split(r).join('.');
  }
  if (px.home && out.indexOf(px.home) !== -1) out = out.split(px.home).join('~');
  return out;
}

function _scrub(v, px, depth) {
  if (typeof v === 'string') return _scrubString(v, px);
  if (v === null || typeof v !== 'object' || depth > 12) return v;
  if (Array.isArray(v)) {
    let copy = null;
    for (let i = 0; i < v.length; i++) {
      const n = _scrub(v[i], px, depth + 1);
      if (n !== v[i]) { copy = copy || v.slice(); copy[i] = n; }
    }
    return copy || v;
  }
  const proto = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) return v;
  // Rebuilt with Object.fromEntries, which defines own properties: a key named like a prototype slot stays an ordinary key.
  let changed = false;
  const entries = Object.entries(v).map(([k, val]) => {
    const n = _scrub(val, px, depth + 1);
    if (n !== val) changed = true;
    return [k, n];
  });
  return changed ? Object.fromEntries(entries) : v;
}

/**
 * Make every path in `value` repository-relative: the scan root prefix (`root`, when the caller knows it) is removed, and
 * what is left of this account's home directory (a path outside the root) is written `~`. Returns `value` itself when nothing changed, and never mutates its argument,
 * so the engine's own objects (shared by reference with the normalized findings) are left as they were.
 */
export function relativizePaths(value, { root = null } = {}) {
  return _scrub(value, _prefixes({ root }), 0);
}

/** Replaces, in the array, each normalized finding that held such a path with a rewritten copy (nested values are copied on change). */
export function relativizeFindings(findings, { root = null } = {}) {
  const px = _prefixes({ root });
  for (let i = 0; i < findings.length; i++) findings[i] = _scrub(findings[i], px, 0);
  return findings;
}
