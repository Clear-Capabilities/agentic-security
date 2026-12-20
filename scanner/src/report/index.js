// Report writers — JSON / Markdown / SARIF.
import { reviewTierOf, isPossibleTier } from '../posture/review-tier.js';
import { WITNESS_TIERS } from '../posture/witness-gate.js';
import { viewLine } from './disposition-view.js';
// REP-01 / REP-03: the one decision record every format reads, the count reconciliation and path normalization.
import { attachDecisions, buildReportSummary, summaryLines, decisionLines, relativizeFindings, relativizePaths, sectionsFor, REPORT_DISPOSITIONS } from './decision-record.js';
import * as crypto from 'node:crypto';
import { _isCustomSuppressed } from '../engine.js';
import { alertFace, approveFace } from './mascot.js';
import { SCANNER_VERSION } from '../posture/version.js';
import { proofBlock } from '../posture/proof-artifact.js';
import { portfolioAssuranceEnabled, scanVerdictWording, NOT_A_GUARANTEE } from '../posture/portfolio/wording.js';
import { assuranceDecision } from '../posture/assurance/decision.js';
import { applyLegacyCompat, legacyFieldDeprecationNotice } from '../pipeline/legacy-compat.js';
// Finding Provenance (M0/M1). NOTE the name: `findingProvenance` is the
// git-origin record from posture/provenance/. It is NOT `finding.provenance`
// (posture/ai-code-fingerprint.js's AI-authorship signal, normalized a few
// hundred lines below) and NOT `supplyChainEntry.provenance`
// (sca/sigstore-verify.js's SLSA/Sigstore build attestation). Three unrelated
// things, three distinct keys — do not collapse them.
import { redactFindingProvenance, sanitizeForTerminal } from '../posture/provenance/schema.js';
// X-206: the one projection of the verification record. This report, the MCP tools and the autopilot response all call it.
import { verificationFields, verificationCoverage } from '../posture/verification/projection.js';
import { invariantCoverageFields } from '../posture/invariants/coverage.js';
// X-207: a hunt hypothesis is advisory and is never a finding in any gating output; promotion is the only way across.
import { isAdvisoryHypothesis } from '../posture/verification/advisory-state.js';
// X-307: the one projection of the deployment boundary context. Additive and present only when a finding carries a context.
import { boundaryFields, boundaryCoverage } from '../lineage/deployment/projection.js';
// Re-exported: FR-PROV-026. Lives in provenance/schema.js (shared with
// posture/auditor-walkthrough.js, a second CLI renderer of the same
// untrusted fields — see that module's header for why it lives there
// rather than here); re-exported so `explainProvenance`'s own module keeps
// being the discoverable home for provenance-text callers.
export { sanitizeForTerminal };

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_TO_SARIF = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'none' };

// A short "likely lower risk than its label" note for a high/critical finding the
// reachability / exploitability / confidence pipeline has already marked down.
// Detector severities are hardcoded per rule, so a `critical` can outrun its real
// risk; this surfaces that in the rendered output so the label isn't taken at face
// value. Returns null when the headline severity is fair as-is. (We annotate, not
// mutate — `severity` stays canonical for SARIF/exit codes/baselines.)
function riskNote(f) {
  if (!/^(critical|high)$/.test(String(f.severity || ''))) return null;
  const mv = String(f.mitigationVerdict || '').toLowerCase();
  if (f.unreachable === true || f.unreachableInProd === true || mv.includes('unreachable')) {
    return 'likely lower risk — not reachable in prod';
  }
  if (mv.includes('saniti')) return 'likely lower risk — input appears sanitized';
  const et = String(f.exploitabilityTier || '').toLowerCase();
  if (et === 'minimal' || et === 'low') return `likely lower risk — ${et} exploitability`;
  const ct = String(f.confidenceTier || '').toLowerCase();
  // `f.confidence` is clamped to [0,1] by posture/confidence.js and 0 is a
  // real, reachable value (unset confidence normalizes to `null`, not 0) —
  // the single worst score this note exists to catch. A `> 0` lower bound
  // exempted exactly that value from the downgrade note a 0.05 finding
  // correctly got.
  if (ct === 'low' || (typeof f.confidence === 'number' && f.confidence < 0.5)) {
    return 'lower confidence — verify before prioritising';
  }
  return null;
}

function _firstSentences(text, n) {
  if (!text) return '';
  const t = String(text).replace(/\s+/g, ' ').trim();
  return t.split(/(?<=[.!?])\s+/).slice(0, n).join(' ');
}

// "How it fires" summary from the whyFired provenance already on the finding:
// the source→sink flow (or the sink line), plus rejected sanitizers / observed
// guards / reachability demotion. Returns null when no provenance exists.
function _flowSummary(f) {
  const w = f.whyFired;
  if (!w || !w.evidence) return null;
  const ev = w.evidence;
  const steps = Array.isArray(ev.pathSteps) ? ev.pathSteps.filter(s => s && s.label) : [];
  let flow = null;
  if (steps.length) flow = steps.map(s => s.label).join(' → ');
  else if (ev.sourceSnippet && ev.sinkSnippet && ev.sourceSnippet !== ev.sinkSnippet) flow = `${ev.sourceSnippet.trim()} → ${ev.sinkSnippet.trim()}`;
  else if (ev.sinkSnippet) flow = String(ev.sinkSnippet).trim();
  const tags = [];
  if (Array.isArray(ev.sanitizers) && ev.sanitizers.length) tags.push(`${ev.sanitizers.length} sanitizer(s) rejected`);
  if (Array.isArray(ev.guards) && ev.guards.length) tags.push(`${ev.guards.length} guard(s) seen`);
  if (w.considered && w.considered.reachabilityFilter === 'demoted') tags.push('reachability-demoted');
  return { detector: w.detector || null, parser: w.parser || null, flow, tags };
}

// The inline "explain" depth — assembled entirely from fields already on the
// finding (narration + whyFired + fix), so the default finding view carries the
// same depth as `/triage --explain` without a second command. verbose=false
// trims the narration to 2 sentences and omits the evidence tags + fix code.
function explainParts(f, { verbose = false } = {}) {
  const why = f.narration
    ? (verbose ? String(f.narration).replace(/\s+/g, ' ').trim() : _firstSentences(f.narration, 2))
    : '';
  const fs = _flowSummary(f);
  let how = '';
  if (fs && (fs.flow || fs.detector)) {
    const head = fs.detector ? fs.detector + (fs.parser ? ` (${fs.parser})` : '') : '';
    how = [head, fs.flow].filter(Boolean).join('  ·  ');
    if (verbose && fs.tags.length) how += `  ·  ${fs.tags.join(' · ')}`;
  }
  let fix = '';
  if (f.fix && typeof f.fix === 'object' && typeof f.fix.description === 'string') fix = f.fix.description;
  else if (typeof f.fix === 'string') fix = f.fix;
  else if (typeof f.remediation === 'string') fix = f.remediation;
  const fixCode = verbose && f.fix && typeof f.fix === 'object' && typeof f.fix.code === 'string' ? f.fix.code : '';
  return { why, how, fix: fix.replace(/\s+/g, ' ').trim(), fixCode };
}

// Human-readable rendering of a finding's git-origin provenance (FR-PROV
// output surface). Returns null when the finding carries none — a caller
// prints the block or omits it, and never has to know the schema.
//
// Every one of the six TERMINAL statuses gets a line of its own, and the
// non-`complete` ones say WHY in the status word itself rather than rendering
// an empty origin: that is the whole reason the status enum exists (see
// posture/provenance/coordinator.js's header). `Method` and `Confidence` are
// unconditional — a block that omitted them for a degraded status would read
// as "origin unknown" when the honest statement is "resolved by <method> to
// <confidence>". Nothing here throws on a partially-populated object; every
// field access is optional-chained or defaulted, because a provenance record
// that survived a failure path is exactly the input this has to render.
// Additive Haskell/Nix finding metadata (src/language/contracts.js). Only keys the finding actually carries.
const _LANGUAGE_KEYS = ['language', 'capability', 'analysisKind', 'evidenceKind', 'originalLocation', 'generatedLocation', 'scope', 'uncertainty', 'resolutionStatus', 'modelVersion', 'trustBoundary', 'route', 'modelNote', 'controls', 'guardNote', 'rule', 'exposure', 'destination', 'source', 'origins', 'sink', 'protection', 'attrPath', 'bridge', 'applicationFlow', 'secretValue', 'environmentVariable', 'provider', 'rotation', 'llmRole', 'llmContext', 'owaspLlm', 'end2endProof', 'chainNote', 'declaredCapability', 'exercised', 'service', 'subject', 'option', 'optionEvidence', 'locationKind', 'entry', 'ignorePragmaIgnored'];
// Keys that other detectors already use with a different meaning; passed through only for Haskell/Nix findings.
const _LANGUAGE_ONLY_KEYS = new Set(['rule', 'source', 'sink', 'destination', 'origins', 'protection', 'exposure', 'service']);
function languageFields(f) {
  const out = {};
  const lang = f.language === 'haskell' || f.language === 'nix';
  for (const k of _LANGUAGE_KEYS) {
    if (_LANGUAGE_ONLY_KEYS.has(k) && !lang) continue;
    if (f[k] !== undefined && f[k] !== null) out[k] = f[k];
  }
  return out;
}

export function explainProvenance(f) {
  const fp = f && f.findingProvenance;
  if (!fp) return null;
  const short = (v) => String(v || '').slice(0, 7);
  const day = (v) => String(v || '').slice(0, 10);
  const lines = [];
  const o = fp.findingOrigin;
  if (fp.status === 'complete' && o) {
    lines.push(`Introduced:      ${short(o.commit)}  •  ${day(o.authorDate)}  •  ${sanitizeForTerminal(o.authorName) || 'unknown'}`);
    const bi = fp.branchIntroduction;
    if (bi && bi.commit !== o.commit) {
      // relationship is an internal enum ('merge'/'direct', see
      // branch-entry.js) never sourced from untrusted git text — wrapped
      // anyway for defense in depth and consistency with authorName above.
      lines.push(`Branch entry:    ${short(bi.commit)}  •  ${sanitizeForTerminal(bi.relationship) || 'unknown relationship'}`);
    }
  } else if (fp.status === 'partial') {
    lines.push(`Origin:          EARLIEST OBSERVABLE${o ? '  ' + short(o.commit) : ''}`);
  } else if (fp.status === 'uncommitted') {
    lines.push('Origin:          UNCOMMITTED (working tree only)');
  } else if (fp.status === 'not_available') {
    lines.push('Origin:          NOT AVAILABLE');
  } else if (fp.status === 'error') {
    lines.push('Origin:          ERROR resolving provenance');
  } else if (fp.status === 'budget_exhausted') {
    lines.push('Origin:          BUDGET EXHAUSTED before resolution completed');
  } else {
    // An unrecognised status is reported as itself, not silently dropped — a
    // future status added to the enum must be visible here on the day it
    // ships, even before this renderer learns a nicer wording for it.
    lines.push(`Origin:          ${String(fp.status || 'unknown').toUpperCase()}`);
  }
  if (fp.firstObserved) {
    lines.push(`First observed:  ${fp.firstObserved.scanId || 'unknown scan'}  •  ${day(fp.firstObserved.observedAt)}`);
  }
  lines.push(`Method:          ${fp.method || 'none'}`);
  lines.push(`Confidence:      ${String(fp.confidence?.level || 'unknown').toUpperCase()}`);
  if (Array.isArray(fp.limitations) && fp.limitations.length) {
    lines.push(`Limitations:     ${fp.limitations.join('; ')}`);
  }
  return lines.join('\n');
}

function fingerprint(f){
  const s = `${f.file}:${f.line||f.source?.line||0}:${f.vuln||f.type||''}`;
  return crypto.createHash('sha256').update(s).digest('hex').slice(0, 16);
}

// CMP-3: the findings schema requires `remediation` (root CLAUDE.md), and
// most detectors set it, but normalizeFindings only ever read the older
// `fix` STRING field that a minority of detectors use — so for every
// detector using the documented schema field, the SARIF fixes[]/
// fullDescription, the Markdown Fix column, and the CLI inline "fix:" line
// all rendered empty. `fix` still wins when both are set, matching the
// existing precedence in explainParts() above.
// Exported (Stage 6) so other raw-finding consumers outside this module —
// mcp/tools.js's scan_diff, lsp/server.js — that read scan.findings BEFORE
// normalizeFindings ever touches it can apply the same fix-string-vs-
// remediation-field precedence instead of re-implementing it ad hoc (and
// getting it wrong the way both of those did — reading only `.remediation`,
// which ~127 of engine.js's own detectors never set).
export function _remediationOf(f) {
  if (f && typeof f.fix === 'string') return f.fix;
  if (typeof f?.remediation === 'string') return f.remediation;
  return null;
}

// Redacted passthrough for the git-origin provenance record (FR-PROV output
// surface). Author EMAIL is PII and is withheld by default EVERYWHERE — raw
// JSON included, since `toJSON` derives from this same function and an email
// in a committed report artifact is a leak nobody opted into. Set
// AGENTIC_SECURITY_INCLUDE_AUTHOR_EMAIL=1 to include it (read per call, not
// cached at module load, so a test or a wrapper can set it per invocation).
// `authorName` is deliberately NOT redacted by default: it is already the
// value the existing `introducedBy` field has carried for releases. Set
// AGENTIC_SECURITY_PSEUDONYMIZE_AUTHORS=1 (--pseudonymize-authors) to replace
// it with a stable Contributor-XXXXXXXX id instead — PRD Section 8.
function _normalizedProvenance(f) {
  if (!f || !f.findingProvenance) return null;
  return redactFindingProvenance(f.findingProvenance, {
    includeEmail: process.env.AGENTIC_SECURITY_INCLUDE_AUTHOR_EMAIL === '1',
    pseudonymize: process.env.AGENTIC_SECURITY_PSEUDONYMIZE_AUTHORS === '1',
  });
}

export function normalizeFindings(scan, { root = null } = {}){
  let out = [];
  // The engine object each normalized row was built from, index-aligned with `out` until the decision records are attached.
  const raws = [];
  // Feat-4: filter findings via custom suppressions, recording the suppression
  // in scan.suppressions so it shows up under --include-suppressed.
  const suppress = (vuln, file, line, snippet) => {
    const sup = _isCustomSuppressed(vuln, file || '');
    if (!sup) return false;
    const reason = 'custom-rule:' + (sup.reason || 'rule.yml suppression');
    // Every format normalizes the scan again, so the same suppression used to be appended once per call and the suppressed
    // count grew with the number of formats written. One ledger entry per suppressed row.
    const ledger = (scan.suppressions = scan.suppressions || []);
    if (!ledger.some((e) => e && e.reason === reason && e.vuln === vuln && e.file === file && e.line === line && e.snippet === (snippet || ''))) {
      ledger.push({ vuln, file, line, snippet: snippet || '', reason });
    }
    return true;
  };
  const advisoryExcluded = [];
  for (const f of (scan.findings||[])) {
    // X-207.AC01: an unpromoted hunt hypothesis cannot gate. It is excluded here, the one place every output format and every
    // exit code derives from, and the exclusion is recorded (never silent) as `advisoryExcluded`.
    if (isAdvisoryHypothesis(f)) { advisoryExcluded.push({ id: f.id ?? null, stableId: f.stableId ?? null, reason: 'advisory hunt hypothesis: not a finding until promoted by a verifier receipt and policy' }); continue; }
    if (suppress(f.vuln || f.type, f.file, f.line || f.source?.line || 0, f.snippet)) continue;
    raws.push(f);
    out.push({
      id: f.id || fingerprint(f),
      kind: f.isCrossFile ? 'sast' : (f.kind || 'sast'),
      severity: f.severity || 'medium',
      vuln: f.vuln || f.type,
      cwe: f.cwe || null,
      owaspLlm: f.owaspLlm || null,
      stride: f.stride || null,
      file: f.file,
      line: f.line || f.source?.line || f.sink?.line || 0,
      snippet: f.snippet || f.source?.snippet || f.sink?.snippet || '',
      fix: _remediationOf(f) ? { description: _remediationOf(f), code: f.code || '' } : null,
      remediation: _remediationOf(f),
      reachable: f.reachable ?? null,
      triage: f.triageScore ?? null,
      dataClasses: f.dataClasses || [],
      chain: Array.isArray(f.chain) ? f.chain : null,
      sourceProvenance: f.sourceProvenance || null,
      // Next-gen taint capability #7 (cross-service schema-driven taint):
      // dataflow/cross-service-taint.js SETS crossService/_severityBumpReason
      // on findings whose source crosses a declared services.yml trust
      // boundary, but this allowlist never named either field — the same
      // "silently dropped field" bug class engine.js's own _funcQid/callee/
      // argIndex comments already document twice for the raw finding
      // object, this time at the report layer. Without this, an operator
      // reading a report saw a bumped severity with no visible reason at
      // all: `severity` itself IS in this allowlist (so the bump survived),
      // but its only explanation was silently discarded.
      crossService: f.crossService || null,
      _severityBumpReason: f._severityBumpReason || null,
      confidence: typeof f.confidence === 'number' ? f.confidence : null,
      // R17: corroboration ("one issue, many signals") — count of independent
      // analyses that agreed, and which ones.
      corroborationCount: typeof f.corroborationCount === 'number' ? f.corroborationCount : null,
      corroboration: f.corroboration || null,
      // One finding per defect: what this finding absorbed (every original location and detector), the other rules that fire at
      // the same site without being the same weakness, and the evidence that decided a rating or an origin.
      ...(Array.isArray(f.mergedFrom) && f.mergedFrom.length ? { mergedFrom: f.mergedFrom } : {}),
      // Where the code runs and what the severity rests on (posture/severity-evidence.js).
      // Additive since 0.228.43, present only when set, so a record without them has exactly its earlier shape.
      ...(f.codeRole ? { codeRole: f.codeRole } : {}), ...(f.evidenceBasis ? { evidenceBasis: f.evidenceBasis } : {}), ...(f.validation ? { validation: f.validation } : {}),
      ...(f.originalSeverity ? { originalSeverity: f.originalSeverity } : {}), ...(f.severityNote ? { severityNote: f.severityNote } : {}), ...(Array.isArray(f.severityAdjustments) && f.severityAdjustments.length ? { severityAdjustments: f.severityAdjustments } : {}),
      ...(Array.isArray(f.relatedAtSite) && f.relatedAtSite.length ? { relatedAtSite: f.relatedAtSite } : {}),
      ...(f.decisiveEvidence ? { decisiveEvidence: f.decisiveEvidence } : {}),
      multiSignal: f.multiSignal === true ? true : null,
      // R13: proof verdict — `provablySafe` means a flow proof discharged this
      // finding (parameterizer on every path / sanitizer excludes metachars).
      proof: f.proof || null,
      provablySafe: f.provablySafe === true ? true : null,
      // 0.6.0 Feat-2
      toxicity: f.toxicityScore ?? null,
      toxicityFactors: f.toxicityFactors || null,
      toxicityLabel: f.toxicityLabel || null,
      sources: Array.isArray(f.sources) && f.sources.length ? f.sources : null,
      epssScore: f.epssScore ?? null,
      epssPercentile: f.epssPercentile ?? null,
      epssCve: f.epssCve || null,
      exploitedNow: f.exploitedNow === true,
      tags: Array.isArray(f.tags) && f.tags.length ? f.tags : null,
      blastRadius: f.blastRadius || null,
      // Sentinel-parity (FR-PREC, FR-L3) preserved fields.
      stableId: f.stableId || null,
      // FR 05 / FR 10: the final disposition, why, and the evidence record. Present only when the engine computed them.
      ...(f.disposition ? { disposition: f.disposition, dispositionDetail: f.dispositionDetail || null } : {}),
      ...(Array.isArray(f.claims) && f.claims.length > 1 ? { claims: f.claims } : {}),
      ...(f.record ? { record: f.record } : {}),
      // FR 06: every workflow finding names the workflow, job, step, input origin, sensitive operation and privilege boundary.
      ...(f.workflow ? { workflow: f.workflow, job: f.job ?? null, step: f.step ?? null, inputOrigin: f.inputOrigin ?? null, inputOriginKind: f.inputOriginKind ?? null, sensitiveOperation: f.sensitiveOperation ?? null, privilegeBoundary: f.privilegeBoundary ?? null, guards: f.guards ?? [], missingEvidence: f.missingEvidence ?? (f.dispositionDetail && f.dispositionDetail.missingEvidence) ?? [] } : {}),
      ...(f.oidcTrust ? { oidcTrust: f.oidcTrust } : {}),
      ...(f.validator_reject_retained ? { validator_reject_retained: true } : {}),
      confidenceTier: f.confidenceTier || null,
      exploitability: typeof f.exploitability === 'number' ? f.exploitability : null,
      exploitabilityTier: f.exploitabilityTier || null,
      exploitabilityFactors: Array.isArray(f.exploitabilityFactors) ? f.exploitabilityFactors : null,
      clusterSize: typeof f.clusterSize === 'number' ? f.clusterSize : null,
      unreachable: f.unreachable === true,
      validator_verdict: f.validator_verdict || null,
      llm_confidence: typeof f.llm_confidence === 'number' ? f.llm_confidence : null,
      unvalidated: f.unvalidated === true,
      cross_language: f.cross_language === true,
      family: f.family || null,
      // Haskell/Nix language contract (additive; absent for every other finding, so existing output is unchanged).
      ...languageFields(f),
      // Premortem #8: surface the parser field so downstream consumers
      // (UI, SARIF, calibration) see the value the engine backfilled.
      parser: f.parser || null,
      // Premortem 3R-6 + 4R-10: audit-provenance fields. Collapse the two
      // bool flags into one tri-state `signatureStatus` so consumers don't
      // have to know that passThroughSigning supersedes unsigned. The legacy
      // flags are kept on the normalized finding for one release of grace.
      _unsigned: f._unsigned === true,
      _passThroughSigning: f._passThroughSigning === true,
      signatureStatus: f._passThroughSigning ? 'pass-through' : (f._unsigned ? 'unsigned' : 'verified'),
      // Phase-1 next-gen P1.1 (FR-VER-2): generated PoC, or null if the CWE
      // family has no template in v1. `poc.code` is the runnable script;
      // `poc.runHint` is the suggested invocation (e.g. `node poc.mjs`).
      regression_test: f.regression_test && typeof f.regression_test === 'object' ? {
        lang: f.regression_test.lang || null,
        framework: f.regression_test.framework || null,
        filename: f.regression_test.filename || null,
        runHint: f.regression_test.runHint || null,
        code: typeof f.regression_test.code === 'string' ? f.regression_test.code : null,
      } : null,
      poc: f.poc && typeof f.poc === 'object' ? {
        lang: f.poc.lang || null,
        kind: f.poc.kind || null,
        cwe: f.poc.cwe || null,
        family: f.poc.family || null,
        runHint: f.poc.runHint || null,
        code: typeof f.poc.code === 'string' ? f.poc.code : null,
        // Harness-engineering: surface inference confidence so verifiers and
        // regression-test-gen consumers can refuse to run low-confidence ones.
        paramKey: f.poc.paramKey || null,
        paramKeyConfidence: f.poc.paramKeyConfidence || null,
        paramKeyInferred: typeof f.poc.paramKeyInferred === 'boolean' ? f.poc.paramKeyInferred : null,
      } : null,
      // R2: execution-proof tier — copied through only when the annotator
      // (posture/proof-tier.js) actually attached it. Never synthesised here;
      // a finding with no proof backing simply omits these fields.
      ...(f.proofTier !== undefined ? { proofTier: f.proofTier } : {}),
      // DAG-05 R05.7: whether this finding was replayed from the cross-scan cache or analysed in this scan; present only when the cache was in use.
      ...(f.cacheProvenance !== undefined ? { cacheProvenance: f.cacheProvenance } : {}),
      ...(f.proofEvidence !== undefined ? { proofEvidence: f.proofEvidence } : {}),
      // The witness gate's tier (posture/witness-gate.js): copied through only when the gate attached it, and only a known tier.
      ...(WITNESS_TIERS.includes(f.witnessTier) ? { witnessTier: f.witnessTier, ...(f.witnessEvidence ? { witnessEvidence: f.witnessEvidence } : {}) } : {}),
      // X-206: the version-1 verification record and its shared projection, ADDITIVE and present only when the finding carries
      // a record (a plain scan output is byte-identical). `verificationReplay` is the typed prerequisite list of a replay attempt.
      ...(f.verificationRecord && typeof f.verificationRecord === 'object'
        ? { verificationRecord: f.verificationRecord, ...(f.verificationReplay ? { verificationReplay: f.verificationReplay } : {}), ...verificationFields(f.verificationRecord, { replay: f.verificationReplay }) }
        : {}),
      // X-307: the deployment boundary context and its projection, ADDITIVE and present only when a producer (the
      // `deployment-boundaries` feature) attached one. A plain scan output is byte-identical.
      ...(f.boundaryContext && typeof f.boundaryContext === 'object'
        ? boundaryFields(f.boundaryContext)
        : {}),
      // Phase-1 next-gen P1.3 (FR-UX-1, FR-UX-2): calibrated probability +
      // 95% Wilson CI + sample size. Null when N < MIN_SAMPLES_FOR_CALIBRATION
      // for this family; `calibration_reason` explains why.
      calibrated_confidence: typeof f.calibrated_confidence === 'number' ? f.calibrated_confidence : null,
      calibrated_confidence_ci: Array.isArray(f.calibrated_confidence_ci) ? f.calibrated_confidence_ci : null,
      calibrated_n: typeof f.calibrated_n === 'number' ? f.calibrated_n : 0,
      calibration_reason: f.calibration_reason || null,
      // Phase-1 next-gen P1.2 (FR-VER-6): verifier verdict.
      verifier_verdict: f.verifier_verdict || null,
      verifier_reason: f.verifier_reason || null,
      verifier_runner: f.verifier_runner || null,
      narration: typeof f.narration === 'string' ? f.narration : null,
      // v3 next-gen — Pillars 8 (Adversary Simulation) + 9 (Production-Aware
      // Reasoning) + spec/clone/ai/why-fired property bag.
      mitigationVerdict: f.mitigationVerdict || null,
      mitigationsApplied: Array.isArray(f.mitigationsApplied) ? f.mitigationsApplied : null,
      mitigatedByWaf: f.mitigatedByWaf === true,
      wafRuleId: f.wafRuleId || null,
      mitigatedByAuth: f.mitigatedByAuth === true,
      authMechanism: f.authMechanism || null,
      mitigatedByNetwork: f.mitigatedByNetwork === true,
      networkExposure: f.networkExposure || null,
      featureFlag: f.featureFlag || null,
      featureFlagState: f.featureFlagState || null,
      featureFlagRollout: typeof f.featureFlagRollout === 'number' ? f.featureFlagRollout : null,
      exposedInProd: f.exposedInProd === true,
      unreachableInProd: f.unreachableInProd === true,
      coldPath: f.coldPath === true,
      hotPath: f.hotPath === true,
      prodRequestCount: typeof f.prodRequestCount === 'number' ? f.prodRequestCount : null,
      crownJewelScore: typeof f.crownJewelScore === 'number' ? f.crownJewelScore : null,
      crownJewelTier: f.crownJewelTier || null,
      crownJewelFactors: Array.isArray(f.crownJewelFactors) ? f.crownJewelFactors : null,
      cloneClusterId: f.cloneClusterId || null,
      cloneClusterSize: typeof f.cloneClusterSize === 'number' ? f.cloneClusterSize : null,
      provenance: f.provenance || null,
      provenanceScore: typeof f.provenanceScore === 'number' ? f.provenanceScore : null,
      // posture/provenance/coordinator.js#annotateGitProvenance — WHICH COMMIT
      // introduced this finding. A different question, and a different field,
      // from the two lines above it (see the import comment at the top).
      findingProvenance: _normalizedProvenance(f),
      // E5-07: only present when a caller attached a runtime explanation, so findings without one keep exactly their previous shape
      ...(f.runtimeExplanationSummary && typeof f.runtimeExplanationSummary === 'object' ? { runtimeExplanationSummary: f.runtimeExplanationSummary } : {}),
      typeNarrowed: f.typeNarrowed || null,
      strideCategory: f.strideCategory || null,
      personaScores: f.personaScores || null,
      personaTopTwo: Array.isArray(f.personaTopTwo) ? f.personaTopTwo : null,
      personaMaxName: f.personaMaxName || null,
      personaMaxScore: typeof f.personaMaxScore === 'number' ? f.personaMaxScore : null,
      reverseExposure: f.reverseExposure || null,
      specMined: f.specMined || null,
      whyFired: f.whyFired || null,
      adversaryTranscript: f.adversaryTranscript || null,
      // v3 next-gen — bounty + playbook fields.
      predictedBountyUsd: f.predictedBountyUsd || null,
      bountyConfidence: f.bountyConfidence || null,
      attackPlaybook: f.attackPlaybook || null,
      // posture/git-history.js#annotateGitHistory — git blame + commit
      // context, including AI-authorship detection via the Claude
      // co-author trailer. Wired in engine.js but previously dropped here.
      introducedBy: f.introducedBy || null,
      introducedIn: f.introducedIn || null,
      introducedAt: f.introducedAt || null,
      introducedInMessage: f.introducedInMessage || null,
      originatingPrompt: f.originatingPrompt || null,
      aiAuthored: f.aiAuthored === true,
      // posture/risk-dollars.js#annotateRiskDollars,
      // posture/time-to-fix.js#annotateTimeToFix — same class of gap.
      riskDollars: f.riskDollars || null,
      estimatedFixHours: typeof f.estimatedFixHours === 'number' ? f.estimatedFixHours : null,
      estimatedFixHoursSource: f.estimatedFixHoursSource || null,
      // posture/composite-risk.js#annotateCompositeRisk — the module's own
      // header calls this "the canonical sort key" for agents/UI; toProTable
      // silently fell back to the older `triage` field because this was
      // never in the allowlist.
      compositeRisk: typeof f.compositeRisk === 'number' ? f.compositeRisk : null,
      compositeRiskTier: f.compositeRiskTier || null,
      compositeRiskFactors: Array.isArray(f.compositeRiskFactors) ? f.compositeRiskFactors : null,
      // posture/relevance.js#annotateRelevance — entrypoint-reachability
      // verdict + audit trail. The re-ranked `exploitability` it also sets
      // did survive normalization; the verdict fields explaining WHY did not.
      entrypointReachable: f.entrypointReachable ?? null,
      relevance: typeof f.relevance === 'number' ? f.relevance : null,
      relevanceTier: f.relevanceTier || null,
      relevanceFactors: Array.isArray(f.relevanceFactors) ? f.relevanceFactors : null,
      // posture/attack-taxonomy.js#annotateAttackTaxonomy — default-on;
      // toProTable's `capec`/`mitre` columns read these and rendered `—`
      // for every finding because they were never in this allowlist.
      attck: f.attck || null,
      attckName: f.attckName || null,
      attckTactic: f.attckTactic || null,
      atlas: f.atlas || null,
      atlasName: f.atlasName || null,
      d3fend: f.d3fend || null,
      capec: f.capec || null,
      // posture/falsification.js#annotateFalsification, which records its
      // verdict via posture/verification-separation.js — recall-preserving
      // (never removes a finding, never touches severity), but the verdict
      // itself needs to survive to output or a quarantined finding ships
      // indistinguishable from one nobody contested.
      falsification: f.falsification || null,
      quarantined: f.quarantined === true,
      // The canonical schema (scanner/CLAUDE.md) documents `description` as
      // a required field distinct from `vuln` (headline) and `remediation`
      // (fix instructions) — ~47 SAST detectors set finding-specific "why
      // this fired" prose here. It was never in this allowlist, so it was
      // silently dropped between the detector and every report format.
      description: f.description || null,
      // posture/threat-model-grounding.js#applyThreatModel — crown-jewel /
      // out-of-scope / compliance-regime / attacker-model tags. The severity
      // bump/demotion it also performs mutates `severity` directly (so that
      // half already survived normalization); this object itself did not.
      threatModel: f.threatModel || null,
      verification: f.verification || null,
      // posture/pattern-propagation.js#annotateCrossRepoSignals — default-on.
      crossRepoSignal: f.crossRepoSignal || null,
    });
  }
  for (const s of (scan.secrets||[])) {
    if (suppress(s.vuln || 'Hardcoded Secret', s.file, s.line, s.snippet)) continue;
    raws.push(s);
    out.push({
      id: s.id || fingerprint(s),
      kind: 'secret',
      severity: s.severity || 'high',
      vuln: s.vuln || 'Hardcoded Secret',
      cwe: s.cwe || 'CWE-798',
      stride: s.stride || 'Information Disclosure',
      file: s.file, line: s.line, snippet: s.snippet || '',
      masked: s.masked || null,
      fix: _remediationOf(s) ? { description: _remediationOf(s), code: s.code || '' } : null,
      remediation: _remediationOf(s),
      blastRadius: s.blastRadius || null,
      // Premortem #8: parser/family for downstream confidence + calibration.
      parser: s.parser || 'SECRETS',
      family: s.family || 'hardcoded-secret',
      // secret-history.js sets these on a git-history-sweep finding (the
      // commit it was found in, and a flag distinguishing it from a
      // working-tree finding) — carried through so a consumer doesn't have
      // to parse the commit sha back out of the synthetic `file` value.
      commit: s.commit || null,
      historical: s._historical === true,
      description: s.description || null,
      // Second independent Finding Provenance PRD audit (Task 7, item 4):
      // `stableId` was emitted for the SAST channel only (below), so a
      // consumer of a secrets/logic/SCA finding could not recompute
      // `findingProvenance.evidenceDigest` (it binds `stableId` as its first
      // input — coordinator.js's `computeDigest`) — the exact case this
      // channel needs it for, since `annotateStableIds(aSecrets)` (engine.js)
      // already backfills a real one before provenance resolution runs.
      stableId: s.stableId || null,
      ...(s.disposition ? { disposition: s.disposition, dispositionDetail: s.dispositionDetail || null } : {}),
      findingProvenance: _normalizedProvenance(s),
    });
  }
  for (const lv of (scan.logicVulns||[])) {
    if (suppress(lv.vuln, lv.file, lv.line, lv.snippet)) continue;
    raws.push(lv);
    out.push({
      id: lv.id || fingerprint(lv),
      kind: lv.kind || 'logic',
      severity: lv.severity || 'medium',
      vuln: lv.vuln,
      cwe: lv.cwe || null,
      stride: lv.stride || null,
      file: lv.file, line: lv.line, snippet: lv.snippet || '',
      fix: _remediationOf(lv) ? { description: _remediationOf(lv), code: lv.code || '' } : null,
      remediation: _remediationOf(lv),
      blastRadius: lv.blastRadius || null,
      // Premortem #8.
      parser: lv.parser || 'LOGIC',
      family: lv.family || null,
      // evaluateLicensePolicy (kind:'license') sets these so a consumer can
      // identify WHICH component/license triggered the finding without
      // regex-parsing the prose `vuln` string. Harmless no-op (all null)
      // for every other logicVulns kind that doesn't set them.
      package: lv.package || null,
      version: lv.version || null,
      ecosystem: lv.ecosystem || null,
      license: lv.license || null,
      description: lv.description || null,
      // Second independent Finding Provenance PRD audit (Task 7, item 4) —
      // same reasoning as the secrets channel above. Note: only the
      // `blameableLogic` subset (engine.js) gets a real backfilled stableId
      // via `annotateStableIds`; the three synthetic-line producers
      // (license-policy:/deploy-platform:/stack-playbook:) never go through
      // that backfill and stay `null` here — honest, since they also stay on
      // the permanent not_available provenance path (posture/CLAUDE.md).
      stableId: lv.stableId || null,
      ...(lv.disposition ? { disposition: lv.disposition, dispositionDetail: lv.dispositionDetail || null } : {}),
      findingProvenance: _normalizedProvenance(lv),
      // same three fields as the SAST channel: merges, cross-references at the site, deciding evidence
      ...(typeof lv.corroborationCount === 'number' ? { corroborationCount: lv.corroborationCount } : {}), ...(lv.corroboration ? { corroboration: lv.corroboration } : {}),
      ...(Array.isArray(lv.mergedFrom) && lv.mergedFrom.length ? { mergedFrom: lv.mergedFrom } : {}),
      // Where the code runs and what the severity rests on (posture/severity-evidence.js).
      // Additive since 0.228.43, present only when set, so a record without them has exactly its earlier shape.
      ...(lv.codeRole ? { codeRole: lv.codeRole } : {}), ...(lv.evidenceBasis ? { evidenceBasis: lv.evidenceBasis } : {}), ...(lv.validation ? { validation: lv.validation } : {}),
      ...(lv.originalSeverity ? { originalSeverity: lv.originalSeverity } : {}), ...(lv.severityNote ? { severityNote: lv.severityNote } : {}), ...(Array.isArray(lv.severityAdjustments) && lv.severityAdjustments.length ? { severityAdjustments: lv.severityAdjustments } : {}),
      ...(Array.isArray(lv.relatedAtSite) && lv.relatedAtSite.length ? { relatedAtSite: lv.relatedAtSite } : {}),
      ...(lv.decisiveEvidence ? { decisiveEvidence: lv.decisiveEvidence } : {}),
    });
  }
  for (const sc of (scan.supplyChain||[])) {
    // A maintenance notice (nobody looks after the package) is not a vulnerability and is not titled as one. A finding matched
    // against a manifest requirement, with no lockfile, shows the requirement, not a bare version that may not be installed.
    const _scBase = sc.vuln || sc.advisory || 'Vulnerable Dependency';
    const _scClass = sc.advisoryClass === 'maintenance' ? 'Maintenance note (unmaintained dependency): ' : sc.advisoryClass === 'notice' ? 'Advisory notice: ' : sc.advisoryClass === 'unsound' ? 'Soundness advisory: ' : '';
    const scVuln = _scClass + _scBase + (sc.versionResolution === 'declared-constraint' && sc.declaredVersion ? ` [declared "${sc.declaredVersion}", no lockfile]` : '') + (sc.severityRating === 'unrated' ? ' [severity unrated]' : '')
      // The title is the one field every export format carries, so a missing fix is stated there too.
      + (sc.patchedVersion === null ? ' [no fixed release on this line]' : '');
    // The fix in words, in the one field every export carries. When the release line has no fix the sentence says so.
    const _scFix = sc.patchedVersion === undefined ? null
      : sc.patchedVersion ? `Upgrade ${sc.name} from ${sc.version} to ${sc.patchedVersion}, the fixed release for this version's line.${sc.suggestedUpgrade && sc.suggestedUpgrade !== sc.patchedVersion ? ` ${sc.suggestedUpgrade} is the lowest release outside every affected range of this advisory.` : ''}`
        : (sc.fixExplanation || 'no fixed release on this line.').replace(/^no fixed/, 'No fixed');
    const scFile = sc.filePath || sc.file || 'package.json';
    if (suppress(scVuln, scFile, 0, sc.description || '')) continue;
    raws.push(sc);
    out.push({
      // REP-02: the occurrence id is unique per row; the fingerprint is the same issue on the next scan.
      id: sc.occurrenceId || fingerprint(sc),
      ...(sc.occurrenceId ? { occurrenceId: sc.occurrenceId, issueFingerprint: sc.issueFingerprint || null, workspace: sc.workspace || null, packageOrigin: sc.packageOrigin || null } : {}),
      kind: 'sca',
      // sc.type discriminates vulnerable_dep | unpinned_dep | no_lockfile
      // (src/sca/CLAUDE.md). Every MCP SCA-upgrade tool checks this field
      // on findings looked up from the PERSISTED (toJSON-serialized) scan —
      // dropping it here made synthesize_sca_upgrade/apply_sca_upgrade
      // refuse every real SCA finding unconditionally.
      type: sc.type || 'vulnerable_dep',
      severity: sc.severity || 'high',
      vuln: scVuln,
      cwe: sc.cwe || null,
      stride: null,
      file: scFile,
      line: 0,
      // Premortem #8.
      parser: 'SCA',
      family: 'vulnerable-dep',
      ecosystem: sc.ecosystem,
      package: sc.name,
      version: sc.version,
      cveAliases: sc.cveAliases || [],
      osvId: sc.osvId || null,
      ...(sc.basis ? { basis: sc.basis } : {}),
      ...(sc.advisoryIds ? { advisoryIds: sc.advisoryIds, occurrences: sc.occurrences } : {}),
      advisory: sc.advisory || sc.description || sc.summary || '',
      // Hackage (and any matcher that decides from ranges): WHY the dependency matched. Without these a `possibly-affected` finding
      // (only a declared range is known) reads exactly like an `affected` one (the resolved version is inside the range).
      ...(sc.matchStatus ? { matchStatus: sc.matchStatus, matchReason: sc.matchReason || null, declaredRange: sc.declaredRange || null, resolution: sc.resolution || null, ghcComponent: sc.ghcComponent === true } : {}),
      fixedIn: sc.patchedVersion === null ? null : (sc.range || (Array.isArray(sc.fixedIn) && sc.fixedIn.length ? sc.fixedIn : null)),
      // DEP-02: the patch for the matching line, a suggested upgrade, and the reason when there is no patch. Explicit nulls, so
      // a missing fix is stated rather than absent.
      ...(sc.patchedVersion !== undefined ? { patchedVersion: sc.patchedVersion, suggestedUpgrade: sc.suggestedUpgrade ?? null, fixExplanation: sc.fixExplanation ?? null, remediation: _scFix } : {}),
      // DEP-01 / DEP-03: declared and resolved versions apart, and the relationship with its evidence.
      ...(sc.versionResolution ? { declaredVersion: sc.declaredVersion ?? null, resolvedVersion: sc.resolvedVersion ?? null, versionResolution: sc.versionResolution, resolutionNote: sc.resolutionNote || null, versionConfidence: sc.versionConfidence || null } : {}),
      ...(sc.relationship ? { relationship: sc.relationship, relationshipEvidence: sc.relationshipEvidence || null } : {}),
      ...(sc.advisoryClass ? { advisoryClass: sc.advisoryClass, severityRating: sc.severityRating || null, severityBasis: sc.severityBasis || null } : {}),
      ...(sc.reachabilityEvidence ? { reachabilityEvidence: sc.reachabilityEvidence } : {}),
      ...(Number.isInteger(sc.line) && sc.line > 0 ? { declaringLine: sc.line, declaringFile: sc.file || null } : {}),
      // Feat-9: real-world risk signals
      epssScore: sc.epssScore ?? null,
      epssPercentile: sc.epssPercentile ?? null,
      epssCve: sc.epssCve || null,
      exploitedNow: sc.exploitedNow === true,
      tags: Array.isArray(sc.tags) && sc.tags.length ? sc.tags : null,
      blastRadius: sc.blastRadius || null,
      cvssVector: sc.cvssVector || null,
      functionReachable: sc.functionReachable || null,
      // Hackage: the reason behind an `unknown` (no module mapping for the package is NOT "unreachable"), the modules that
      // matched, and the tier. Dropping them left a bare `unknown` that read like a verdict.
      ...(sc.reachability && typeof sc.reachability === 'object' ? { reachability: sc.reachability, reachabilityTier: sc.reachabilityTier || null } : {}),
      // 0.10.0: CISA KEV — actively abused in the wild
      kev: sc.kev === true,
      kevDateAdded: sc.kevDateAdded || null,
      kevRansomware: sc.kevRansomware === true,
      weaponized: sc.weaponized === true,
      // 0.6.0 Feat-2: toxicity score
      toxicity: sc.toxicityScore ?? null,
      toxicityFactors: sc.toxicityFactors || null,
      toxicityLabel: sc.toxicityLabel || null,
      // Git-origin provenance for the dependency declaration (which commit
      // moved the declared version into the advisory's vulnerable range).
      // Distinct from `sc.provenance`, which sca/sigstore-verify.js uses for
      // the package's Sigstore/SLSA build attestation — that one is NOT
      // carried here today and must not be conflated with this field.
      // Second independent Finding Provenance PRD audit (Task 7, item 4) —
      // same reasoning as the secrets/logic channels above. Only entries
      // routed through annotateGitProvenance (engine.js's `directDeps`/
      // `transitiveDeps`, `isSca`/`isTransitiveSca` in coordinator.js) get a
      // real backfilled `scaStableId`; an entry that was never routed
      // through it (e.g. `unpinned_dep`/`no_lockfile` types) honestly stays
      // `null` here rather than fabricating one.
      // A row that never went through the provenance backfill still has a stable identity: its issue fingerprint.
      stableId: sc.stableId || sc.issueFingerprint || null,
      ...(sc.disposition ? { disposition: sc.disposition, dispositionDetail: sc.dispositionDetail || null } : {}),
      findingProvenance: _normalizedProvenance(sc),
    });
  }
  // FR-108: backfill deprecated field names from their current replacements
  // before this shape reaches ANY consumer (JSON/SARIF/HTML/CSV/JUnit/MCP
  // all derive from this one function) — one place, covers every output
  // format, matches this function's own role as "the canonical shape".
  for (const f of out) applyLegacyCompat(f);
  // No absolute host path leaves the normalizer: the scan root prefix is removed and a home directory is written `~`.
  relativizeFindings(out, { root });
  // REP-01 / REP-03: one decision record per row (unique key, one disposition, evidence kept apart from severity).
  attachDecisions(out, raws);
  if (advisoryExcluded.length) scan.advisoryExcluded = advisoryExcluded; else delete scan.advisoryExcluded;
  // Review tier (posture/review-tier.js). A caller that presents results to a person sets
  // `scan.hidePossible`; the possible tier then leaves the list every output and the exit code derive from, and is kept, in the
  // same shape, as `scan.possibleFindings` so it is recorded and can be shown on request. Never silent, never deleted.
  // Only the possible tier is stamped (absent means main), so a main finding's record is what it was in earlier releases.
  for (const f of out) { if (reviewTierOf(f) === 'possible') f.reviewTier = 'possible'; }
  if (scan.hidePossible) {
    const possible = out.filter(isPossibleTier);
    out = out.filter((f) => !isPossibleTier(f));
    if (possible.length) scan.possibleFindings = possible.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)); else delete scan.possibleFindings;
  } else delete scan.possibleFindings;

  // Sort by severity tier, then within a tier by EPSS percentile (desc) so that
  // CVEs with active in-the-wild abuse float above theoretical CVEs.
  return out.sort((a, b) => {
    const sevDiff = (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    const ae = a.epssPercentile ?? -1;
    const be = b.epssPercentile ?? -1;
    return be - ae;
  });
}

// Feat-5: group findings that share a likely root cause so the fixer subagent
// can patch the helper once instead of N call sites. Heuristic: same vuln type,
// same sink "type" (Database Query, OS Command, etc.), and ≥80% overlap of
// usedVars across the group.
export function bundleFindingsByRootCause(findings){
  const bundles = [];
  const remaining = [];
  // Bucket by (vuln, sinkType)
  const buckets = new Map();
  for (const f of findings) {
    const sinkType = f.sink?.type || f.kind || 'unknown';
    const key = `${f.vuln}::${sinkType}`;
    (buckets.get(key) || buckets.set(key, []).get(key)).push(f);
  }
  for (const [key, group] of buckets) {
    if (group.length < 3) { remaining.push(...group); continue; }
    // Need actual usedVars to compare — only the SAST sink path has these
    const withVars = group.filter(f => Array.isArray(f.sink?.usedVars) && f.sink.usedVars.length);
    if (withVars.length < 3) { remaining.push(...group); continue; }
    // Use the most common var across the group as the bundle key
    const tally = new Map();
    for (const f of withVars) for (const v of f.sink.usedVars) tally.set(v, (tally.get(v) || 0) + 1);
    let bestVar = null, bestCount = 0;
    for (const [v, c] of tally) if (c > bestCount && c >= Math.ceil(withVars.length * 0.8)) { bestVar = v; bestCount = c; }
    if (!bestVar) { remaining.push(...group); continue; }
    const children = withVars.filter(f => f.sink.usedVars.includes(bestVar));
    if (children.length < 3) { remaining.push(...group); continue; }
    const [vuln, sinkType] = key.split('::');
    const bundleId = `bundle:${bestVar}:${vuln.replace(/\s/g, '_')}`;
    for (const c of children) c.bundleId = bundleId;
    bundles.push({
      bundleId, vuln, sinkType,
      sharedHelper: bestVar,
      childCount: children.length,
      childIds: children.map(c => c.id || `${c.file}:${c.line || c.source?.line || 0}`),
      severity: children[0].severity,
      cwe: children[0].cwe,
      summary: `${children.length} ${vuln} findings share \`${bestVar}\`. Refactor at the helper for one patch, ${children.length} resolutions.`,
    });
    // Keep all children in the remaining list too — they still appear individually
    // with bundleId set, but the bundle entry surfaces the root-cause story.
    remaining.push(...group);
  }
  return { bundles, findings: remaining };
}

export function toJSON(scan, meta={}, opts={}){
  const findings = normalizeFindings(scan, { root: meta && meta.root });
  // Feat-5: surface root-cause bundles alongside individual findings.
  // Each child finding now has bundleId set so the fixer subagent can
  // detect "this is one of N findings that share a helper".
  // One index over the raw findings instead of a search per finding (review M08: quadratic on a finding-heavy scan). The first
  // raw finding with an id wins, as the search did.
  const rawById = new Map();
  for (const r of scan.findings || []) { const k = r.id || ''; if (!rawById.has(k)) rawById.set(k, r); }
  const { bundles } = bundleFindingsByRootCause(findings.map(f => {
    // Pull sink.usedVars off the original raw finding (lost during normalize)
    const raw = rawById.get(f.id);
    return raw?.sink ? { ...f, sink: raw.sink } : f;
  }));
  const out = {
    scanId: meta.scanId || crypto.randomUUID(),
    startedAt: meta.startedAt || new Date().toISOString(),
    durationMs: meta.durationMs || 0,
    scanned: { files: scan.filesScanned||0, lines: scan.linesScanned||0 },
    findings,
    bundles,
    routes: scan.routes || [],
    components: (scan.components||[]).map(c=>({
      ecosystem: c.ecosystem, name: c.name, version: c.version,
      reachable: c.reachable, hasVulns: c.hasVulns, isDeprecated: c.isDeprecated,
      latestVersion: c.latestVersion, license: c.license,
    })),
    suppressedCount: (scan.suppressions||[]).length,
    blastRadiusSignals: scan.blastRadiusSignals || null,
    // v3 next-gen — scan-level reports (counterfactual SPOF list, threat model
    // summary, trust-boundary Mermaid, calibration-drift alarms).
    _v3: scan._v3 || null,
    // Harness-engineering (post-derived): annotator-pipeline errors. Empty
    // array means clean; entries here mean one or more posture annotators
    // threw and were skipped. The findings still ship; downstream consumers
    // see the gap.
    annotatorErrors: Array.isArray(scan.annotatorErrors) ? scan.annotatorErrors : [],
    // FR-201 (assurance-hardening PRD, E2): per-file SAST/logic/secrets
    // detector errors, captured by pipeline/detector-runner.js's runDetector()
    // isolation wrapper. Empty array means clean; entries here mean one or
    // more detectors threw on a specific file and were skipped -- other
    // detectors and other files still ran (that isolation is the acceptance
    // criterion itself, not just this field's presence).
    detectorErrors: Array.isArray(scan.detectorErrors) ? scan.detectorErrors : [],
    // R4 — run attestation: a stable, order-independent digest over this
    // finding set bound to the engine/ruleset/bundle that produced it.
    // Attached by the CLI (posture/attestation.js); null when not computed.
    // It carries its own `proves` / `doesNotProve` statement — do not quote
    // the digest as cross-machine reproducibility, which it is not.
    attestation: scan.attestation || null,
    // Coverage reduction, surfaced in the ARTIFACT. `disable:` in rules.yml
    // removes findings from the report, and a removed finding is
    // indistinguishable from clean code unless the removal is stated. Null when
    // nothing was suppressed, so consumers can omit the section rather than
    // render an empty one. An AUTHORISED suppression is reported too — the
    // signature proves who asked for it, not that the results are absent.
    suppressedRules: scan.suppressedRules || null,
    // FR-108: null in the (eventual, intended) steady state where no finding
    // used a deprecated field name; present only when normalizeFindings()
    // actually backfilled a legacy alias, naming exactly which and why.
    legacyFieldNotice: legacyFieldDeprecationNotice(findings),
    _scanMeta: scan._scanMeta || null,
    // S7: engine.js computes these on every scan with components, and their
    // own findings already flow into `findings` above — but the structured
    // summary objects (per-component license map, drift counts, "first
    // scan, no baseline yet") were previously dropped here, so they never
    // reached last-scan.json (written from this function's return value)
    // or any --format output at all.
    licenseGraph: scan.licenseGraph || null,
    sbomDiff: scan.sbomDiff || null,
    entrypointInventory: scan.entrypointInventory || null,
    // S7: same class of gap as the three above — computed on every scan
    // (rootCauseSweep unconditionally; attackTaxonomy/privacyFramework each
    // default-on unless their own AGENTIC_SECURITY_NO_*/opt-in env var says
    // otherwise) but never reached last-scan.json or any --format output.
    rootCauseSweep: scan.rootCauseSweep || null,
    attackTaxonomy: scan.attackTaxonomy || null,
    privacyFramework: scan.privacyFramework || null,
    // FR-405: `false` is a real, meaningful value here (privacy analysis
    // ran but was not IR-backed) — must not collapse to null via `||`,
    // which would make it indistinguishable from "never ran at all".
    privacyIrBacked: scan.privacyIrBacked ?? null,
    // FR-402: which privacy data-classification taxonomy version actually
    // classified this scan (built-in, or built-in+custom when an operator's
    // .agentic-security/privacy-taxonomy.json extended it) — see
    // dataflow/privacy-taxonomy.js. Null means the annotator never ran.
    privacyTaxonomyVersion: scan.privacyTaxonomyVersion ?? null,
    // Assurance-hardening PRD FR-206 (Milestone 0): additive scan-health
    // summary (pipeline/scan-health.js) — separates "no findings" from
    // "analysis complete". Null when the engine did not compute one (e.g. a
    // hand-built `scan` object in a test), same convention as the S7 fields
    // above; a real scan always computes it.
     ...(scan.scanRecord ? { scanRecord: scan.scanRecord } : {}),
     // Threat-model FR-01.1: the scan scope (policy, exact totals, reasons, overrides, coverage conditions, the inventory digest and
     // bounded samples) whenever the scan computed one. Absent for a legacy (non-Git-scoped) scan, which therefore cannot satisfy a
     // strict scope gate.
     ...(scan.scope ? { scope: scan.scope } : {}),
     ...(scan.gitIgnored ? { gitIgnored: scan.gitIgnored } : {}),
     ...(scan.reportView ? { reportView: scan.reportView } : {}),
     ...(scan.dispositionCounts ? { dispositionCounts: scan.dispositionCounts } : {}),
     // PRD FR 05: every candidate stays discoverable. Equivalent claims grouped under a primary are listed here, and the
     // reconciliation shows raw, grouped, refuted and active counts with nothing counted twice.
     ...(scan.candidateReconciliation ? { candidateReconciliation: scan.candidateReconciliation } : {}),
     ...(Array.isArray(scan.groupedClaims) && scan.groupedClaims.length ? { groupedClaims: scan.groupedClaims.map((g) => ({ id: g.id ?? null, stableId: g.stableId ?? null, parser: g.parser ?? null, vuln: g.vuln ?? null, cwe: g.cwe ?? null, severity: g.severity ?? null, file: g.file ?? null, line: g.line ?? null, groupedInto: g.groupedInto ?? null, disposition: g.disposition ?? null })) } : {}),
    scanHealth: scan.scanHealth || null,
    // P0-1 item 4 / COV-03: the completeness decision and, when the command recorded them, the two CI decisions with the exit code.
    ...(scan.scanHealth && scan.scanHealth.completeness ? { scanIncomplete: scan.scanHealth.completeness.status === 'incomplete', completeness: scan.scanHealth.completeness } : {}),
    ...(scan.decisions ? { decisions: scan.decisions } : {}),
    // X-207: advisory hypotheses a caller put in the finding list; excluded from `findings`, listed here so it is never silent.
    ...(Array.isArray(scan.advisoryExcluded) && scan.advisoryExcluded.length ? { advisoryExcluded: scan.advisoryExcluded } : {}),
    // Findings of rules with no measured true positive: out of `findings`, the counts and the exit code; listed here in full.
    ...(Array.isArray(scan.possibleFindings) && scan.possibleFindings.length ? { possibleFindings: scan.possibleFindings } : {}),
    // X-206: trusted-negative accounting over the findings that carry a verification record. Absent when none does, so a plain
    // scan's output is unchanged.
    ...(findings.some(f => f.verificationRecord) ? { verificationCoverage: verificationCoverage(findings.map(f => f.verificationRecord).filter(Boolean)) } : {}),
    // X-307: boundary accounting over the findings that carry a context; absent when none does.
    ...(findings.some(f => f.boundaryContext) ? { boundaryCoverage: boundaryCoverage(findings.map(f => f.boundaryContext).filter(Boolean)) } : {}),
    // X-407: bounded business-logic coverage, when a caller attached one AND the invariant-scenarios feature is on (off by default).
    ...invariantCoverageFields(scan.invariantCoverage),
  };
  if (opts.includeSuppressed) out.suppressed = scan.suppressions||[];
  // REP-01: the counts every other format prints, from the same decision records, with the reconciliation check already run.
  // A mismatch is listed in `reportSummary.diagnostics`; it is never printed as a figure.
  out.reportSummary = buildReportSummary(findings, scan);
  // No absolute host path in the artifact. `findings` went through the normalizer; this covers every other key.
  for (const k of Object.keys(out)) { if (k !== 'findings') out[k] = relativizePaths(out[k], { root: meta && meta.root }); }
  return out;
}

// R2: Always-on CSV writer for pro mode. One row per finding, columns chosen
// for spreadsheet/Excel/BigQuery import.
// STIX 2.1 emit (FR-SDLC-5). One Vulnerability + Indicator SDO pair per
// finding, wrapped in a single Bundle. Lets threat-intel platforms consume
// the scanner output natively. Spec: https://docs.oasis-open.org/cti/stix/v2.1/
import { createHash } from 'node:crypto';

function _stixId(type, finding) {
  // Deterministic UUID: derive from sha256(stableId||vuln||file||line) so
  // re-runs produce stable ids per finding.
  const seed = `${finding.stableId || ''}::${finding.vuln || ''}::${finding.file || ''}::${finding.line || ''}`;
  const h = createHash('sha256').update(seed).digest('hex');
  // Format as UUIDv4-shaped (8-4-4-4-12).
  const u = `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
  return `${type}--${u}`;
}

export function toSTIX(scan, meta = {}) {
  const findings = normalizeFindings(scan);
  const now = (meta.startedAt && new Date(meta.startedAt).toISOString()) || new Date().toISOString();
  const objects = [];
  for (const f of findings) {
    const vulnId = _stixId('vulnerability', f);
    const indId  = _stixId('indicator',     f);
    const cweExt = f.cwe ? [{
      source_name: 'cwe',
      external_id: String(f.cwe),
      url: `https://cwe.mitre.org/data/definitions/${String(f.cwe).replace(/[^0-9]/g, '')}.html`,
    }] : [];
    objects.push({
      type: 'vulnerability',
      spec_version: '2.1',
      id: vulnId,
      created: now,
      modified: now,
      name: `${f.vuln || 'Security finding'} at ${f.file || '?'}:${f.line || '?'}`,
      // Same precedence fix as toSARIF's fullDescription/message: the
      // detector's own description of the finding beats remediation text,
      // which beats degrading to the bare vuln title.
      description: f.description || f.fix?.description || f.vuln || '',
      external_references: cweExt,
      labels: [f.severity || 'unknown'],
      // x_* extension fields — STIX 2.1 allows custom properties prefixed
      // with x_ for tool-specific data.
      x_severity: f.severity || 'unknown',
      x_confidence: typeof f.confidence === 'number' ? f.confidence : null,
      x_calibrated_confidence: typeof f.calibrated_confidence === 'number' ? f.calibrated_confidence : null,
      x_calibrated_ci: Array.isArray(f.calibrated_confidence_ci) ? f.calibrated_confidence_ci : null,
      x_exploitability: typeof f.exploitability === 'number' ? f.exploitability : null,
      x_verifier_verdict: f.verifier_verdict || null,
      x_stable_id: f.stableId || null,
      x_family: f.family || null,
    });
    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indId,
      created: now,
      modified: now,
      indicator_types: ['vulnerable'],
      name: `${f.vuln || 'Security finding'} signature`,
      pattern: `[file:name = '${(f.file || '').replace(/[\\']/g, '\\$&')}']`,
      pattern_type: 'stix',
      pattern_version: '2.1',
      valid_from: now,
      // Link to the vulnerability via a relationship object below.
    });
    objects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: _stixId('relationship', { ...f, vuln: 'relationship:' + (f.vuln || '') }),
      created: now,
      modified: now,
      relationship_type: 'indicates',
      source_ref: indId,
      target_ref: vulnId,
    });
  }
  return {
    type: 'bundle',
    // Derived from the objects it holds, like every object id above: a random id made two runs over the same code differ, so the
    // bundle could not be compared or signed reproducibly (found when `scan --help` started printing the format list).
    id: _stixId('bundle', { stableId: objects.map((o) => o.id).sort().join(','), vuln: `bundle:${now}` }),
    objects,
  };
}

export function toCSV(scan){
  const findings = normalizeFindings(scan);
  const esc = v => {
    if (v == null) return '';
    const s = String(v);
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  // FR-PROV-018: a nested findingProvenance object has no natural CSV
  // representation, so this is a deliberate flattening (status/commit/
  // authorDate/confidence), not full fidelity. Appended after the existing
  // columns so a spreadsheet already keyed on column position is unaffected.
  const header = ['id', 'severity', 'vuln', 'cwe', 'cvss', 'owasp', 'file', 'line', 'confidence', 'reachable', 'kind', 'snippet', 'provenanceStatus', 'provenanceCommit', 'provenanceAuthorDate', 'provenanceConfidence'];
  const rows = [header.join(',')];
  for (const f of findings) {
    const fp = f.findingProvenance;
    rows.push([
      esc(f.id), esc(f.severity), esc(f.vuln), esc(f.cwe), esc(f.cvss || ''),
      esc(f.owasp || ''), esc(f.file), esc(f.line),
      esc(f.confidence == null ? '' : f.confidence.toFixed(3)),
      esc(f.reachable == null ? '' : f.reachable),
      esc(f.kind), esc((f.snippet || '').slice(0, 200)),
      esc(fp?.status || ''), esc(fp?.findingOrigin?.commit || ''),
      esc(fp?.findingOrigin?.authorDate || ''), esc(fp?.confidence?.level || ''),
    ].join(','));
  }
  return rows.join('\n');
}

// JUnit XML output — for CI test-report aggregators (Jenkins, GitLab, CircleCI).
// Each finding becomes one <testcase> with a <failure> child. The whole report
// is one <testsuite> wrapped in <testsuites>.
export function toJUnit(scan, meta={}){
  const findings = normalizeFindings(scan, { root: meta && meta.root });
  const summary = buildReportSummary(findings, scan);
  const esc = v => {
    if (v == null) return '';
    return String(v)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
  };
  const escCdata = v => String(v == null ? '' : v).replace(/]]>/g, ']]]]><![CDATA[>');
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) sev[f.severity] = (sev[f.severity] || 0) + 1;
  const failures = findings.length;
  const ts = meta.startedAt || new Date().toISOString();
  const lines = [];
  lines.push('<?xml version="1.0" encoding="UTF-8"?>');
  lines.push(`<testsuites name="agentic-security" tests="${failures}" failures="${failures}" timestamp="${esc(ts)}">`);
  lines.push(`  <testsuite name="agentic-security" tests="${failures}" failures="${failures}" timestamp="${esc(ts)}">`);
  // REP-01: the same reconciled counts every other format carries. JUnit lists every row of the report as a testcase, so
  // nothing is omitted here; the items that are not rows (suppressed, history, filtered) are named with their counts.
  const prop = (name, value) => lines.push(`      <property name="${esc(name)}" value="${esc(value)}"/>`);
  lines.push('    <properties>');
  prop('reportSummary.total', summary.total);
  prop('reportSummary.confirmed', summary.confirmed);
  prop('reportSummary.reconciles', summary.reconciles);
  for (const [k, v] of Object.entries(summary.bySeverity)) prop(`reportSummary.bySeverity.${k}`, v);
  for (const [k, v] of Object.entries(summary.byKind)) prop(`reportSummary.byKind.${k}`, v);
  for (const [k, v] of Object.entries(summary.byView)) prop(`reportSummary.byView.${k}`, v);
  for (const [k, v] of Object.entries(summary.byDisposition)) prop(`reportSummary.byDisposition.${k}`, v);
  prop('reportSummary.omitted', 0);
  prop('reportSummary.separate.suppressed', summary.separate.suppressed);
  prop('reportSummary.separate.historical', summary.separate.historical);
  prop('reportSummary.separate.filtered.possibleTier', summary.separate.filtered.possibleTier);
  prop('reportSummary.separate.filtered.advisoryHypotheses', summary.separate.filtered.advisoryHypotheses);
  prop('reportSummary.separate.filtered.groupedClaims', summary.separate.filtered.groupedClaims);
  summary.diagnostics.forEach((d, i) => prop(`reportSummary.diagnostic.${i + 1}`, d));
  lines.push('    </properties>');
  for (const f of findings) {
    const classname = esc(f.cwe || f.kind || 'finding');
    const name = esc(`${f.file || '?'}:${f.line || 0} ${f.vuln || ''}`.trim());
    const failType = esc(f.severity || 'medium');
    const failMsg = esc(f.vuln || 'finding');
    const body = [
      `severity: ${f.severity || 'medium'}`,
      f.cwe ? `cwe: ${f.cwe}` : null,
      `file: ${f.file || '?'}:${f.line || 0}`,
      f.snippet ? `snippet: ${f.snippet}` : null,
      // The decision record, in the wording the terminal output uses (key, disposition, evidence, every gate reason).
      ...decisionLines(f.decision),
      f.fix?.description ? `\nremediation: ${f.fix.description}` : null,
      f.fix?.code ? `\nfix:\n${f.fix.code}` : null,
    ].filter(Boolean).join('\n');
    lines.push(`    <testcase classname="${classname}" name="${name}">`);
    lines.push(`      <failure type="${failType}" message="${failMsg}"><![CDATA[${escCdata(body)}]]></failure>`);
    lines.push(`    </testcase>`);
  }
  lines.push('  </testsuite>');
  lines.push('</testsuites>');
  return lines.join('\n');
}

// FR-PROV-026: length of the Markdown code fence needed to safely wrap
// `text` without it being able to break out via an embedded backtick run
// (e.g. from an unsanitized-for-backticks authorName). Minimum 3, per
// CommonMark; longer only when `text` itself contains a run that long.
function _mdFenceLen(text) {
  const runs = String(text == null ? '' : text).match(/`+/g) || [];
  return Math.max(3, ...runs.map(r => r.length + 1));
}

/**
 * X-206: the human-readable verification block for a normalized finding, from the SAME projection the JSON and MCP surfaces
 * carry (`finding.verification.text`). Null when the finding has no verification record. Terminal control characters are stripped.
 */
export function verificationBlock(f) {
  const text = f?.verificationView?.text;
  // sanitizeForTerminal trims, so the line's own indentation is restored after it strips control characters.
  return Array.isArray(text) && text.length ? text.map((l) => String(l).match(/^ */)[0] + sanitizeForTerminal(String(l))) : null;
}

/**
 * X-307: the human-readable boundary block for a normalized finding, from the SAME projection the JSON and MCP surfaces carry.
 * Null when the finding has no boundary context. Terminal control characters are stripped.
 */
export function boundaryBlock(f) {
  const text = f?.boundaryView?.text;
  return Array.isArray(text) && text.length ? text.map((l) => String(l).match(/^ */)[0] + sanitizeForTerminal(String(l))) : null;
}

export function toMarkdown(scan, meta={}){
  const findings = normalizeFindings(scan);
  const lines = ['# Agentic Security — Scan Report', ''];
  { const b = scanIncompleteBanner(scan); if (b) { lines.push(`> **Scan incomplete.** ${b.reasons.join('; ')}`, '>', `> ${b.consequence} ${b.exitNote}`, ''); } }
  lines.push(`**Files scanned:** ${scan.filesScanned||0}    **Findings:** ${findings.length}    **Generated:** ${meta.startedAt||new Date().toISOString()}`);
  lines.push('');
  const bySev = {};
  for (const f of findings) (bySev[f.severity] ||= []).push(f);
  // Premortem 4R-11: include a Validator column when at least one finding
  // carries a verdict, so SCA findings tagged 'not-applicable' aren't
  // invisible to a reader looking only at the report.
  const showValidator = findings.some(f => f.validator_verdict);
  for (const sev of ['critical','high','medium','low','info']) {
    if (!bySev[sev]) continue;
    lines.push(`## ${sev.toUpperCase()} (${bySev[sev].length})`);
    lines.push('');
    if (showValidator) {
      lines.push('| File:Line | Vulnerability | CWE | EPSS | Validator | Fix |');
      lines.push('|---|---|---|---|---|---|');
    } else {
      lines.push('| File:Line | Vulnerability | CWE | EPSS | Fix |');
      lines.push('|---|---|---|---|---|');
    }
    for (const f of bySev[sev]) {
      const fix = f.fix?.description || '';
      const epss = f.epssScore != null ? `${Math.round(f.epssScore*100)}%` : '—';
      if (showValidator) {
        const v = f.validator_verdict || '—';
        lines.push(`| \`${f.file}:${f.line}\` | ${f.vuln} | ${f.cwe||'—'} | ${epss} | ${v} | ${fix.replace(/\|/g,'\\|').slice(0,140)} |`);
      } else {
        lines.push(`| \`${f.file}:${f.line}\` | ${f.vuln} | ${f.cwe||'—'} | ${epss} | ${fix.replace(/\|/g,'\\|').slice(0,140)} |`);
      }
    }
    // X-206: verification blocks come from the shared projection, never a second renderer.
    const withVerification = bySev[sev].filter(f => verificationBlock(f));
    if (withVerification.length) {
      lines.push('');
      lines.push('<details><summary>Verification</summary>');
      lines.push('');
      for (const f of withVerification) {
        const block = verificationBlock(f).join('\n');
        lines.push(`**\`${f.file}:${f.line}\`**: ${f.vuln}`);
        const fence = '`'.repeat(_mdFenceLen(block));
        lines.push(fence);
        lines.push(block);
        lines.push(fence);
        lines.push('');
      }
      lines.push('</details>');
    }
    // X-307: boundary blocks come from the shared projection, never a second renderer.
    const withBoundary = bySev[sev].filter(f => boundaryBlock(f));
    if (withBoundary.length) {
      lines.push('');
      lines.push('<details><summary>Deployment boundaries</summary>');
      lines.push('');
      for (const f of withBoundary) {
        const block = boundaryBlock(f).join('\n');
        lines.push(`**\`${f.file}:${f.line}\`**: ${f.vuln}`);
        const fence = '`'.repeat(_mdFenceLen(block));
        lines.push(fence);
        lines.push(block);
        lines.push(fence);
        lines.push('');
      }
      lines.push('</details>');
    }
    // FR-PROV-018: one provenance block per finding that has one, reusing
    // explainProvenance's content — never a second, divergent renderer.
    const withProvenance = bySev[sev].filter(f => f.findingProvenance);
    if (withProvenance.length) {
      lines.push('');
      lines.push('<details><summary>Provenance</summary>');
      lines.push('');
      for (const f of withProvenance) {
        const block = explainProvenance(f);
        if (!block) continue;
        lines.push(`**\`${f.file}:${f.line}\`** — ${f.vuln}`);
        // FR-PROV-026: sanitizeForTerminal (applied inside explainProvenance)
        // strips control chars but NOT backticks, which are ordinary text —
        // a malicious authorName containing ``` could otherwise break out of
        // a fixed 3-backtick fence and inject raw Markdown/HTML into the
        // report. Use a fence one backtick longer than any run already in
        // the block (CommonMark's own escaping mechanism for fenced code),
        // so normal content (never containing backticks) is unaffected.
        const fence = '`'.repeat(_mdFenceLen(block));
        lines.push(fence);
        lines.push(block);
        lines.push(fence);
        lines.push('');
      }
      lines.push('</details>');
    }
    lines.push('');
  }
  return lines.join('\n');
}

// The load-bearing caveats every machine-readable artifact must carry, in one
// place. A consumer that ingests our output without seeing these will read an
// ordinal priority score as a probability, and will read a benchmark-tuned F1
// as a general-purpose quality claim. Both are wrong, and both are the kind of
// wrong that only shows up in somebody else's risk-acceptance decision.
export const TOOL_CAVEATS = Object.freeze([
  {
    id: 'scores-are-ordinal',
    name: 'ScoresAreOrdinal',
    shortDescription: 'priority/exploitability scores are ordinal, not calibrated probabilities',
    fullDescription: 'The properties.exploitability and properties.confidence fields on each result are ORDINAL priority scores used to rank findings within a scan. They are NOT calibrated probabilities; do not render them as percentages or feed them into pricing / risk-acceptance decisions. Use the tier labels (critical/high/medium/low) for coarse bucketing. See bench/README.md for the open calibration work.',
  },
  {
    id: 'owasp-benchmark-tuning',
    name: 'OwaspBenchmarkTuning',
    shortDescription: 'engine ships OWASP-Benchmark-shape precision lifters; F1 numbers do not generalize',
    fullDescription: 'The engine includes precision lifters (sast/primary-cwe-java.js, sast/java-constant-fold.js) whose heuristics are tuned to OWASP Benchmark v1.2 file shape (servlet-style files <=300 LoC, canonical variable names). F1 numbers cited against OWASP Benchmark do NOT generalize to arbitrary Java code. Expect higher FP rates on real-world codebases until per-customer tuning lands. See bench/README.md.',
  },
]);

// FR 02: one reading of the Haskell coverage record, shared by the CLI, HTML and SARIF outputs so they cannot disagree.
export function haskellCoverageSummary(scan) {
  const h = scan && scan.scanHealth && scan.scanHealth.languageCoverage && scan.scanHealth.languageCoverage.haskell;
  if (!h || !h.present) return null;
  const pct = (r) => (r == null ? 'n/a' : `${(r * 100).toFixed(1)}%`);
  return {
    status: h.capability.status,
    discovered: h.totals.discovered, eligible: h.totals.eligible, eligibleHs: h.totals.eligibleHs,
    parseRate: h.stages.parse.rate, semanticRate: h.stages.semantic.rate,
    parseText: pct(h.stages.parse.rate), semanticText: pct(h.stages.semantic.rate),
    functions: h.functions, unresolvedCalls: h.unresolvedCalls,
    ruleFamilies: h.ruleFamilies.map((f) => ({ id: f.id, status: f.status, findings: f.findings })),
    reasons: h.capability.reasons, limitations: h.capability.limitations,
    incompleteEntries: h.incompleteEntries.length,
  };
}

// P0-1 item 4: one reading of the completeness decision (pipeline/scan-completeness.js) for every report form, so the text, Markdown, HTML,
// JSON and SARIF outputs cannot disagree. Null when the scan is complete: a complete scan prints no banner.
export function scanIncompleteBanner(scan) {
  const k = scan && scan.scanHealth && scan.scanHealth.completeness;
  if (!k || k.status !== 'incomplete') return null;
  const reasons = (k.reasons || []).map((r) => r.detail).filter(Boolean);
  const diags = ((scan.scanHealth.diagnostics) || []).filter((d) => d && d.kind === 'rule-family-failure');
  return {
    title: 'Scan incomplete',
    headline: k.headline || `Scan incomplete: ${reasons[0] || 'a required analysis did not run'}`,
    reasons,
    consequence: 'Findings below cover only the code that was analysed. The absence of a finding in the code named above is not evidence that it is clean.',
    exitNote: 'The command exits non-zero for this unless --allow-incomplete is passed; --assurance strict fails on it either way.',
    failures: diags.map((d) => ({ family: d.family, stage: d.stage, message: d.message, expected: d.expected || null, received: d.received || null, location: d.location || null, stack: d.stack || [] })),
  };
}
function scanIncompleteLines(scan) {
  const b = scanIncompleteBanner(scan);
  if (!b) return [];
  const out = [`SCAN INCOMPLETE`];
  for (const r of b.reasons) out.push(`  - ${r}`);
  for (const f of b.failures) if (f.location) out.push(`    ${f.family} failed at ${f.location}${f.expected ? ` (expected ${f.expected}, received ${f.received})` : ''}; full stack in scanHealth.diagnostics`);
  out.push(`  ${b.consequence}`);
  out.push(`  ${b.exitNote}`);
  return out;
}

function haskellCoverageLine(scan) {
  const h = haskellCoverageSummary(scan);
  if (!h) return null;
  return `Haskell coverage: ${h.status}; ${h.eligibleHs} eligible .hs file(s), parsed ${h.parseText}, semantic analysis completed ${h.semanticText}; ${h.functions.lowered}/${h.functions.discovered} function(s) analysed, ${h.unresolvedCalls == null ? 'n/a' : h.unresolvedCalls} unresolved call(s)`;
}

export function toSARIF(scan, meta={}){
  const findings = normalizeFindings(scan, { root: meta && meta.root });
  const ruleMap = new Map();
  for (const f of findings) if (f.vuln && !ruleMap.has(f.vuln)) ruleMap.set(f.vuln, {
    id: f.vuln.replace(/[^a-zA-Z0-9]/g, '_'),
    name: f.vuln,
    shortDescription: { text: f.vuln },
    // Prefer the detector's own explanation of the finding (`description`)
    // over remediation text — `fix?.description` is fix instructions, not
    // an account of the vulnerability. Falling back to remediation (rather
    // than degrading to the bare rule title, already shown in
    // shortDescription/name) when no description was set is intentional —
    // see CMP-3's test asserting a remediation-only finding still gets a
    // non-degenerate fullDescription.
    fullDescription: { text: f.description || f.fix?.description || f.vuln },
    helpUri: f.cwe ? `https://cwe.mitre.org/data/definitions/${f.cwe.replace(/[^0-9]/g,'')}.html` : undefined,
    properties: { tags: [f.cwe, f.stride].filter(Boolean) },
  });
  // Premortem 2R1.1 / 2R5.3 / 2R-12: surface the load-bearing caveats in the
  // SARIF run itself so machine consumers see them. Without these, a CI that
  // ingests SARIF treats "confidence: 0.9" as a probability and the
  // benchmark-tuned 0.907 number as quality evidence.
  //
  // The texts live in TOOL_CAVEATS (module scope) because SARIF is no longer
  // the only machine format that has to carry them: report/oscal.js emits the
  // same list as back-matter resources. Two copies of a caveat is one copy
  // that goes stale, and the stale one is always the one somebody reads.
  const SARIF_NOTIFICATIONS = TOOL_CAVEATS.map(c => ({
    id: c.id,
    name: c.name,
    shortDescription: { text: c.shortDescription },
    defaultConfiguration: { level: 'note' },
    fullDescription: { text: c.fullDescription },
  }));
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'agentic-security', version: SCANNER_VERSION, informationUri: 'https://github.com/Clear-Capabilities/agentic-security', rules: [...ruleMap.values()], notifications: SARIF_NOTIFICATIONS }},
      invocations: [{
        executionSuccessful: true,
        toolExecutionNotifications: SARIF_NOTIFICATIONS.map(n => ({
          descriptor: { id: n.id }, level: 'note',
          message: { text: n.fullDescription.text.slice(0, 1000) },
        })),
        // Premortem 3R-6: surface the ruleset-version stamp at SARIF level so
        // /security-trend regression analysis can attribute deltas to rule
        // changes vs. code changes.
        properties: {
          ...(haskellCoverageSummary(scan) ? { haskellCoverage: haskellCoverageSummary(scan) } : {}),
          ...(scan && scan.scanHealth && scan.scanHealth.completeness ? { scanCompleteness: { status: scan.scanHealth.completeness.status, reasons: (scan.scanHealth.completeness.reasons || []).map((r) => r.detail) } } : {}),
          ...(scan.reportView ? { reportView: scan.reportView } : {}),
          // REP-01: reconciled counts from the decision records; a mismatch is in `reportSummary.diagnostics`.
          reportSummary: buildReportSummary(findings, scan),
          ...(scan && scan._rulesetVersion ? { rulesetVersion: scan._rulesetVersion } : {}),
          ...(scan && scan._rulesetVersionSource ? { rulesetVersionSource: scan._rulesetVersionSource } : {}),
          ...(scan && scan._rulesetVersionMismatch ? { rulesetVersionMismatch: scan._rulesetVersionMismatch } : {}),
          // FR-PROV-018: run-level provenance summary — how many results
          // resolved which terminal status, so a SARIF consumer can judge
          // history coverage without walking every result's properties.
          ...(findings.some(f => f.findingProvenance) ? {
            provenanceCoverage: findings.reduce((acc, f) => {
              const s = f.findingProvenance?.status || 'none';
              acc[s] = (acc[s] || 0) + 1;
              return acc;
            }, {}),
          } : {}),
        },
      }],
      results: findings.map(f => {
        const chain = Array.isArray(f.chain) ? f.chain : [];
        const codeFlows = chain.length >= 2 ? [{
          threadFlows: [{
            locations: chain.map((hop, idx) => {
              // A hop inside a GENERATED script (a shell script a Nix string builds) has coordinates in the script
              // text, not in the file. It is reported at the nearest ORIGINAL span (the interpolation that feeds it)
              // and carries its generated position and origin in properties, so no reader mistakes script line 1 for
              // line 1 of the Nix file.
              const generated = hop.generated === true;
              const orig = generated && f.originalLocation && Number.isInteger(f.originalLocation.startLine) ? f.originalLocation : null;
              const region = orig
                ? { startLine: Math.max(1, orig.startLine), ...(Number.isInteger(orig.startColumn) ? { startColumn: orig.startColumn + 1 } : {}), ...(Number.isInteger(orig.endLine) ? { endLine: orig.endLine } : {}), ...(Number.isInteger(orig.endColumn) ? { endColumn: orig.endColumn + 1 } : {}) }
                : { startLine: Math.max(1, hop.line || 1), ...(Number.isInteger(hop.column) ? { startColumn: hop.column + 1 } : {}), ...(Number.isInteger(hop.endLine) ? { endLine: hop.endLine } : {}), ...(Number.isInteger(hop.endColumn) ? { endColumn: hop.endColumn + 1 } : {}) };
              return {
                location: {
                  physicalLocation: { artifactLocation: { uri: hop.file || f.file }, region },
                  message: { text: `${hop.label || (idx === 0 ? 'source' : idx === chain.length - 1 ? 'sink' : 'propagation')}${generated ? ' [generated script]' : ''}` },
                },
                ...(generated ? { kinds: ['generated'], properties: { generated: true, generatedLocation: { line: hop.line, ...(Number.isInteger(hop.column) ? { startColumn: hop.column } : {}), ...(Number.isInteger(hop.endLine) ? { endLine: hop.endLine } : {}), ...(Number.isInteger(hop.endColumn) ? { endColumn: hop.endColumn } : {}) }, ...(f.attrPath ? { generatedBy: f.attrPath } : {}) } } : {}),
              };
            }),
          }],
        }] : undefined;
        const fixes = f.remediation ? [{
          description: { text: f.remediation.slice(0, 500) },
        }] : undefined;
        return {
        ruleId: f.vuln ? f.vuln.replace(/[^a-zA-Z0-9]/g, '_') : 'unknown',
        level: SEV_TO_SARIF[f.severity] || 'warning',
        message: { text: f.description || f.fix?.description || f.vuln || 'Security finding' },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: Math.max(1, f.line||1) } } }],
        ...(codeFlows ? { codeFlows } : {}),
        ...(fixes ? { fixes } : {}),
        // Phase-1 (Sentinel-parity) fingerprint: stableId persists across
        // refactors. Keep partialFingerprints intact for tools that key on
        // the line-hash; add a 'stableId' fingerprint for tools that respect
        // the SARIF stable-fingerprint convention.
        partialFingerprints: {
          primaryLocationLineHash: f.id,
          ...(f.stableId ? { stableId: f.stableId } : {}),
        },
        // Sentinel-parity SARIF extensions — namespaced under 'properties'.
        properties: {
          ...(typeof f.confidence === 'number' ? { confidence: f.confidence } : {}),
          ...(f.confidenceTier ? { confidenceTier: f.confidenceTier } : {}),
          // the witness gate's tier and outcome, only when a witness was attempted (posture/witness-gate.js)
          ...(f.witnessTier ? { witnessTier: f.witnessTier, ...(f.witnessEvidence && f.witnessEvidence.outcome ? { witnessOutcome: f.witnessEvidence.outcome } : {}) } : {}),
          ...(typeof f.exploitability === 'number' ? { exploitability: f.exploitability } : {}),
          ...(f.exploitabilityTier ? { exploitabilityTier: f.exploitabilityTier } : {}),
          ...(Array.isArray(f.exploitabilityFactors) ? { exploitabilityFactors: f.exploitabilityFactors } : {}),
          ...(typeof f.clusterSize === 'number' ? { clusterSize: f.clusterSize } : {}),
          ...(f.unreachable ? { unreachable: true } : {}),
          ...(f.validator_verdict ? { validatorVerdict: f.validator_verdict } : {}),
          ...(typeof f.llm_confidence === 'number' ? { llmConfidence: f.llm_confidence } : {}),
          ...(f.unvalidated ? { unvalidated: true } : {}),
          ...(f.cross_language ? { crossLanguage: true } : {}),
          ...(f.family ? { family: f.family } : {}),
          // E5-07: compact static/runtime explanation (digest-tied to the full object); present only when a caller attached one
          ...(f.runtimeExplanationSummary ? { runtimeExplanation: f.runtimeExplanationSummary } : {}),
          // Premortem 3R-6 + 4R-10: emit the single signatureStatus tri-state
          // (verified | unsigned | pass-through). The legacy bool flags are
          // emitted alongside for one release of grace so existing dashboards
          // don't break; new integrations should switch to signatureStatus.
          // PRD Epic 1.4 / 7.4 — the proof block. `proofLevel` is the
          // reader-facing vocabulary (PROVEN / PROBABLE_FP / REACHABLE /
          // PATTERN); `proofArtifactSha256` commits to the evidence that
          // justified it, so a fix PR can reference the artifact it was
          // reviewed against. Omitted entirely when the proof stage did not
          // run — labelling every finding PATTERN would assert each was
          // considered and found unprovable.
          ...(proofBlock(f) || {}),
          signatureStatus: f.signatureStatus || (f._passThroughSigning ? 'pass-through' : (f._unsigned ? 'unsigned' : 'verified')),
          ...(f._unsigned ? { unsigned: true } : {}),
          ...(f._passThroughSigning ? { passThroughSigning: true } : {}),
          // FR-PROV-018: `f` is already normalized (findingProvenance already
          // passed through _normalizedProvenance/redactFindingProvenance by
          // normalizeFindings), so this is a redacted passthrough, never a
          // second redaction pass and never a read of a raw pre-normalization
          // finding.
          ...(f.findingProvenance ? { findingProvenance: f.findingProvenance } : {}),
          // REP-01 / REP-03: the decision record (key, kind, one disposition, evidence fields, gate reasons), as in JSON.
          decision: f.decision,
        },
      };}),
    }],
  };
}

// Feat-8: Interactive HTML report — single self-contained file with no external
// resources (no CDN, no Google Fonts, no remote JS). Filterable by severity / kind
// / CWE; per-finding code snippet panel; STRIDE heatmap; hotspot file ranking.
function _esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// R11 (PRD §5) — OpenVEX export. Turns our reachability verdict (R7/R12) into a
// standard interchange statement per CVE: unreachable tiers → not_affected with
// the `vulnerable_code_not_in_execute_path` justification; reachable tiers →
// affected with an action statement; unknown → under_investigation. Lets
// downstream tools and auditors inherit "this CVE can't fire here" in a format
// they accept, instead of re-triaging our transitive noise.
const _VEX_REACHABLE = new Set(['route-reachable-via-function', 'function-reachable', 'import-reachable']);
const _VEX_NOT_AFFECTED = new Set(['unreachable', 'build-only', 'manifest-only', 'transitive-only']);
export function toVex(scan, meta = {}) {
  const deps = (scan.supplyChain || []).filter(s => s && s.type === 'vulnerable_dep');
  const statements = [];
  for (const s of deps) {
    const cves = (Array.isArray(s.cveAliases) && s.cveAliases.length ? s.cveAliases : [s.osvId]).filter(Boolean);
    if (!cves.length) continue;
    const purl = s.purl || `pkg:${s.ecosystem || 'generic'}/${s.name}@${s.version || '0'}`;
    const stmt = {};
    if (_VEX_NOT_AFFECTED.has(s.reachabilityTier)) {
      stmt.status = 'not_affected';
      stmt.justification = 'vulnerable_code_not_in_execute_path';
      stmt.impact_statement = `agentic-security reachability: ${s.reachabilityTier}`;
    } else if (_VEX_REACHABLE.has(s.reachabilityTier)) {
      stmt.status = 'affected';
      stmt.action_statement = s.scaVerdictReason || s.remediation ||
        (Array.isArray(s.fixedVersions) && s.fixedVersions.length ? `upgrade ${s.name} to ${s.fixedVersions[0]}` : 'review and remediate');
    } else {
      stmt.status = 'under_investigation';
    }
    for (const cve of cves) {
      statements.push({ vulnerability: { name: cve }, products: [{ '@id': purl }], ...stmt });
    }
  }
  return {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': `https://agentic-security/vex/${(meta && meta.scanId) || 'scan'}`,
    author: 'agentic-security',
    timestamp: (meta && meta.startedAt) || new Date().toISOString(),
    version: 1,
    statements,
  };
}

export function toHTML(scan, meta = {}) {
  // Attach the "likely lower risk" note + inline explain depth (computed
  // server-side) so the browser render shows them without a second command.
  const normalized = normalizeFindings(scan, { root: meta && meta.root });
  // REP-01: counts come from the decision records, already reconciled; the sections come from the kinds present in the data.
  const summary = buildReportSummary(normalized, scan);
  const SECTIONS = sectionsFor(normalized).map((s) => ({ kind: s.kind, label: s.label, view: s.view, color: s.color, fallback: s.fallback, count: s.count }));
  const findings = normalized.map(f => {
    const ex = explainParts(f, { verbose: true });
    return { ...f, _riskNote: riskNote(f), _explainWhy: ex.why, _explainHow: ex.how, _explainProvenance: explainProvenance(f) };
  });
  // Security severity counts leave out license inventory and hardening / maintenance rows, which have their own views.
  const counts = summary.byViewSeverity.security;
  const stride = {};
  for (const f of findings) if (f.stride) stride[f.stride] = (stride[f.stride] || 0) + 1;
  const byFile = {};
  for (const f of findings) byFile[f.file] = (byFile[f.file] || 0) + 1;
  const hotspots = Object.entries(byFile).sort((a,b)=>b[1]-a[1]).slice(0, 10);
  const data = JSON.stringify(findings).replace(/</g, '\\u003c');
  // Every other emitter falls back to meta.startedAt (which
  // posture/deterministic.js forces to a fixed value under --deterministic)
  // before minting a fresh timestamp — toHTML never consulted it, so it was
  // the one format that stayed non-deterministic run-to-run even under
  // --deterministic.
  const generatedAt = meta.startedAt || new Date().toISOString();
  const SEV_HEX = { critical: '#ff2d55', high: '#ff6b35', medium: '#ffb800', low: '#34d058', info: '#82aaff' };
  const sevBars = Object.entries(counts).map(([k, v]) =>
    `<div class="sev-row"><span class="sev-tag" style="background:${SEV_HEX[k] || '#888'}22;color:${SEV_HEX[k] || '#888'}">${_esc(k)}</span><span class="sev-bar" style="width:${Math.min(100, v * 4)}%;background:${SEV_HEX[k] || '#888'}"></span><span class="sev-num">${v}</span></div>`
  ).join('');
  const strideRows = ['Spoofing','Tampering','Repudiation','Information Disclosure','Denial of Service','Elevation of Privilege']
    .map(s => `<tr><td>${_esc(s)}</td><td class="num">${stride[s] || 0}</td></tr>`).join('');
  const hotRows = hotspots.map(([f, n]) => `<tr><td><code>${_esc(f)}</code></td><td class="num">${n}</td></tr>`).join('');
  const VIEW_LABEL = { security: 'security', license: 'license inventory', maintenance: 'hardening / maintenance' };
  const sectionRows = SECTIONS.map((s) => `<tr><td><a href="#sec-${_esc(encodeURIComponent(s.kind))}" style="color:${_esc(s.color)}">${_esc(s.label)}</a></td><td>${_esc(VIEW_LABEL[s.view] || s.view)}</td><td class="num">${s.count}</td></tr>`).join('')
    + `<tr><td><b>Total</b></td><td></td><td class="num"><b>${summary.total}</b></td></tr>`;
  const dispRows = REPORT_DISPOSITIONS.map((d) => `<tr><td>${_esc(d)}</td><td class="num">${summary.byDisposition[d] || 0}</td></tr>`).join('')
    + `<tr><td><b>Total</b></td><td class="num"><b>${summary.total}</b></td></tr>`;
  const sep = summary.separate;
  const separateRows = [
    ['Suppressed', sep.suppressed], ['Refuted history', sep.historical], ['Possible tier (not listed)', sep.filtered.possibleTier],
    ['Advisory hypotheses', sep.filtered.advisoryHypotheses], ['Grouped duplicate claims', sep.filtered.groupedClaims],
  ].map(([k, v]) => `<tr><td>${_esc(k)}</td><td class="num">${v}</td></tr>`).join('');
  const diagnostics = summary.diagnostics.map((d) => `<div class="diag">${_esc(d)}</div>`).join('');
  const kindOptions = SECTIONS.map((s) => `<option value="${_esc(s.kind)}">${_esc(s.label)} (${s.count})</option>`).join('');
  const dispOptions = REPORT_DISPOSITIONS.map((d) => `<option value="${_esc(d)}">${_esc(d)} (${summary.byDisposition[d] || 0})</option>`).join('');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>agentic-security — scan report</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;padding:0;font:14px/1.5 -apple-system,system-ui,sans-serif;background:#0b1020;color:#e2e8f4}
  header{padding:24px 32px;border-bottom:1px solid #1e293b;background:#0f172a}
  h1{margin:0 0 4px 0;font-size:22px;font-weight:600}
  .meta{color:#64748b;font-size:13px}
  main{padding:24px 32px}
  .grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:24px;margin-bottom:24px}
  .card{background:#0f172a;border:1px solid #1e293b;border-radius:6px;padding:16px}
  .card h2{font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:0.05em;color:#94a3b8;margin:0 0 12px 0}
  .sev-row{display:flex;align-items:center;gap:12px;margin-bottom:6px;font-size:12px}
  .sev-tag{padding:2px 8px;border-radius:3px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;min-width:64px;text-align:center}
  .sev-bar{height:6px;border-radius:3px;flex:1}
  .sev-num{min-width:32px;text-align:right;color:#94a3b8;font-variant-numeric:tabular-nums}
  table{width:100%;border-collapse:collapse;font-size:12px}
  table td{padding:6px 8px;border-bottom:1px solid #1e293b}
  table .num{text-align:right;color:#94a3b8;font-variant-numeric:tabular-nums}
  table code{font-family:ui-monospace,SFMono-Regular,monospace;font-size:11px;color:#e2e8f4}
  .filters{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap;align-items:center}
  .filters input,.filters select{padding:6px 10px;background:#0f172a;border:1px solid #1e293b;border-radius:4px;color:#e2e8f4;font:13px/1 -apple-system,system-ui,sans-serif}
  .btn{padding:5px 12px;background:#1e293b;border:1px solid #334155;border-radius:4px;color:#94a3b8;font:12px/1 -apple-system,system-ui,sans-serif;cursor:pointer;white-space:nowrap}
  .btn:hover{background:#273549;color:#e2e8f4}
  .section{margin-bottom:28px}
  .section-header{display:flex;align-items:center;gap:10px;margin-bottom:10px;cursor:pointer;user-select:none}
  .section-dot{width:10px;height:10px;border-radius:50%;display:inline-block}
  .section-title{font-size:15px;font-weight:700;letter-spacing:0.02em}
  .section-count{font-size:12px;color:#94a3b8;background:#1e293b;padding:2px 8px;border-radius:10px;font-variant-numeric:tabular-nums}
  .section-view{font-size:11px;color:#64748b}
  .section-toggle{color:#475569;font-size:11px;margin-left:auto}
  .section-body{display:flex;flex-direction:column;gap:8px}
  .section-body.collapsed{display:none}
  .section-empty{color:#475569;font-size:13px;font-style:italic;padding:8px 0}
  .f{background:#0f172a;border:1px solid #1e293b;border-radius:6px;padding:12px 16px;cursor:pointer}
  .f.expanded{border-color:#38bdf8}
  .f-head{display:flex;align-items:center;gap:12px;font-size:13px}
  .f-loc{color:#94a3b8;font-family:ui-monospace,monospace;font-size:11px}
  .f-vuln{font-weight:600;flex:1}
  .f-cwe{color:#64748b;font-size:11px;font-family:ui-monospace,monospace}
  .f-epss{font-size:11px;font-weight:600;color:#f59e0b;background:#f59e0b18;padding:1px 6px;border-radius:3px;white-space:nowrap}
  .f-note{font-size:11px;font-weight:600;color:#a3a3a3;background:#a3a3a318;padding:1px 6px;border-radius:3px;white-space:nowrap}
  .f-disp{font-size:11px;font-weight:600;color:#cbd5e1;background:#33415588;padding:1px 6px;border-radius:3px;white-space:nowrap}
  .f-body{display:none;margin-top:12px;padding-top:12px;border-top:1px solid #1e293b;font-size:12px}
  .f.expanded .f-body{display:block}
  .f-body pre{background:#020617;padding:10px;border-radius:4px;overflow-x:auto;font-size:11px;line-height:1.5}
  .f-why{margin-top:8px;color:#cbd5e1}
  .f-how{margin-top:6px;color:#94a3b8;font-size:13px}
  .f-how code{font-family:ui-monospace,monospace;color:#e2e8f4}
  .f-fix{background:#0d1f3d;border-left:3px solid #38bdf8;padding:8px 12px;margin-top:8px;border-radius:0 4px 4px 0}
  .f-provenance{background:#0f1f14;border-left:3px solid #34d058;padding:8px 12px;margin-top:8px;border-radius:0 4px 4px 0}
  .f-provenance pre{background:transparent;padding:0;margin:4px 0 0 0}
  .f-decision{background:#16162a;border-left:3px solid #a78bfa;padding:8px 12px;margin-top:8px;border-radius:0 4px 4px 0;color:#cbd5e1}
  .f-decision ul{margin:4px 0 0 0;padding-left:18px}
  .f-decision code{font-family:ui-monospace,monospace;font-size:11px}
  .diag{background:#3b0d18;border:1px solid #ff2d55;color:#ffd0d9;border-radius:4px;padding:8px 12px;margin-top:8px;font-size:12px}
  .status{color:#94a3b8;font-size:12px;font-variant-numeric:tabular-nums}
  .hidden{display:none!important}
</style></head>
<body>
${(() => { const b = scanIncompleteBanner(scan); if (!b) return ''; return `<div id="scan-incomplete" role="alert" style="background:#7f1d1d;color:#fff;padding:16px 24px;border-bottom:3px solid #ef4444"><div style="font-size:20px;font-weight:700">Scan incomplete</div><ul style="margin:8px 0 8px 18px">${b.reasons.map((r) => `<li>${_esc(r)}</li>`).join('')}</ul><div>${_esc(b.consequence)}</div><div style="opacity:.85;margin-top:4px">${_esc(b.exitNote)}</div>${b.failures.length ? `<details style="margin-top:8px"><summary>Failure details (${b.failures.length})</summary>${b.failures.map((f) => `<pre style="white-space:pre-wrap;background:#450a0a;padding:8px;border-radius:4px">${_esc(`${f.family} (${f.stage}): ${f.message}${f.expected ? `\nexpected ${f.expected}, received ${f.received}` : ''}\n${(f.stack || []).join('\n')}`)}</pre>`).join('')}</details>` : ''}</div>`; })()}
<header>
  <h1>agentic-security &mdash; scan report</h1>
  <div class="meta">${_esc(summary.total)} findings &middot; ${_esc(scan.filesScanned||0)} files scanned &middot; generated ${_esc(generatedAt)}</div>
  <div class="meta" id="summary-line">${_esc(summary.byView.security)} security &middot; ${_esc(summary.byView.license)} license inventory &middot; ${_esc(summary.byView.maintenance)} hardening / maintenance &middot; ${_esc(summary.confirmed)} confirmed</div>
</header>
<!-- scan-status-banner-slot: the incomplete-scan banner is rendered here by its own change; nothing is drawn by this report section -->
<main>
  <div class="grid">
    <div class="card"><h2>Security findings by severity (${_esc(summary.byView.security)})</h2>${sevBars}<div class="meta">License inventory (${_esc(summary.byView.license)}) and hardening / maintenance (${_esc(summary.byView.maintenance)}) rows are listed in their own sections and are not counted here.</div></div>
    <div class="card"><h2>STRIDE coverage</h2><table><tbody>${strideRows}</tbody></table></div>
    <div class="card"><h2>Top files</h2><table><tbody>${hotRows}</tbody></table></div>
  </div>
  <div class="grid">
    <div class="card" id="card-sections"><h2>Sections by kind (${_esc(summary.total)})</h2><table><tbody>${sectionRows}</tbody></table></div>
    <div class="card" id="card-dispositions"><h2>By disposition (${_esc(summary.total)})</h2><table><tbody>${dispRows}</tbody></table><div class="meta">Confirmed: ${_esc(summary.confirmed)}. A finding is confirmed only by an executed proof or an independent reviewer verdict; a model opinion, a skipped validation or a severity label never confirms one. A row nobody assigned a disposition to is unclassified.</div></div>
    <div class="card" id="card-separate"><h2>Not in the total</h2><table><tbody>${separateRows}</tbody></table><div class="meta">These items are not rows of this report and are not part of any count on this page.</div></div>
  </div>
  ${diagnostics ? `<div class="card" style="margin-bottom:24px" id="card-diagnostics"><h2>Report diagnostics</h2>${diagnostics}</div>` : ''}
  ${(() => { const vl = viewLine(scan.reportView); return vl ? `<div class="card" style="margin-bottom:24px"><h2>Command-line view filter</h2><div class="meta">${_esc(vl)}</div></div>` : ''; })()}
  ${(() => { const h = haskellCoverageSummary(scan); if (!h) return ''; return `<div class="card" style="margin-bottom:24px"><h2>Haskell coverage &mdash; ${_esc(h.status)}</h2><div class="meta">${_esc(haskellCoverageLine(scan))}</div><div class="meta">Rule families: ${h.ruleFamilies.map((f) => `${_esc(f.id)} (${_esc(f.status)})`).join(', ')}</div>${h.reasons.map((r) => `<div class="meta">&bull; ${_esc(r)}</div>`).join('')}${h.limitations.map((r) => `<div class="meta">&bull; ${_esc(r)}</div>`).join('')}</div>`; })()}
  <div class="filters">
    <input id="q" placeholder="Filter by file, vuln, CWE, key&hellip;" />
    <select id="sev"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>
    <select id="kind"><option value="">All kinds (${_esc(summary.total)})</option>${kindOptions}</select>
    <select id="disp"><option value="">All dispositions</option>${dispOptions}</select>
    <button class="btn" id="reset">Reset filters</button>
    <button class="btn" id="toggleAll">Collapse All</button>
    <span class="status" id="status"></span>
  </div>
  <div id="findings"></div>
</main>
<script>
const FINDINGS = ${data};
const SEV_HEX = ${JSON.stringify(SEV_HEX)};
const SECTIONS = ${JSON.stringify(SECTIONS)};
const PAGE = 200;
function esc(s){const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML}

/*view-logic:start*/
// Pure: which rows each section holds before and after the filter. A row whose section is not in SECTIONS gets a section
// made for it here, so no row can be unreachable. With an empty filter, shown equals the total.
function sectionKeyOf(f){ return (f.decision && f.decision.section) || f.kind || 'unknown'; }
function matchesFilter(f, st){
  if (st.sev && f.severity !== st.sev) return false;
  if (st.kind && sectionKeyOf(f) !== st.kind) return false;
  if (st.disp && (!f.decision || f.decision.disposition !== st.disp)) return false;
  if (st.q) {
    var q = st.q;
    var key = (f.decision && f.decision.key) || '';
    if (!((f.file||'').toLowerCase().includes(q) || (f.vuln||'').toLowerCase().includes(q) || (f.cwe||'').toLowerCase().includes(q) || key.includes(q))) return false;
  }
  return true;
}
function computeView(findings, sections, st){
  var out = { total: findings.length, shown: 0, sections: [] };
  var bySec = {};
  for (var i = 0; i < sections.length; i++) {
    var s = sections[i];
    bySec[s.kind] = { kind: s.kind, label: s.label, view: s.view, color: s.color, fallback: s.fallback, before: 0, after: 0, rows: [] };
    out.sections.push(bySec[s.kind]);
  }
  for (var j = 0; j < findings.length; j++) {
    var f = findings[j];
    var k = sectionKeyOf(f);
    var b = bySec[k];
    if (!b) { b = bySec[k] = { kind: k, label: 'Other: ' + k, view: 'security', color: '#e879f9', fallback: true, before: 0, after: 0, rows: [] }; out.sections.push(b); }
    b.before++;
    if (matchesFilter(f, st)) { b.after++; b.rows.push(f); out.shown++; }
  }
  return out;
}
/*view-logic:end*/

let allCollapsed = false;

function decisionHtml(d) {
  if (!d) return '';
  return '<div class="f-decision"><b>Decision:</b> ' + esc(d.disposition) + ' &middot; key <code>' + esc(d.key) + '</code>' +
    '<div>validation: ' + esc(d.validationState) + ' &middot; proof: ' + esc(d.proof.state) + ' &middot; reachability: ' + esc(d.reachability.state) +
    ' &middot; deployment evidence: ' + esc(d.deploymentEvidence.state) + ' &middot; raw severity: ' + esc(d.rawSeverity) + '</div>' +
    '<ul>' + d.gateReasons.map(function (g) { return '<li>' + esc(g.gate) + ': ' + esc(g.reason) + '</li>'; }).join('') + '</ul></div>';
}

function makeCard(f) {
  const hex = SEV_HEX[f.severity] || '#888';
  const div = document.createElement('div');
  div.className = 'f';
  div.dataset.sev = f.severity;
  div.dataset.file = (f.file||'').toLowerCase();
  div.dataset.vuln = (f.vuln||'').toLowerCase();
  div.dataset.cwe = (f.cwe||'').toLowerCase();
  div.dataset.key = (f.decision && f.decision.key) || '';
  const epssHtml = f.epssScore != null
    ? '<span class="f-epss" title="EPSS: probability of abuse in the next 30 days">EPSS ' + Math.round(f.epssScore * 100) + '%</span>'
    : '';
  div.innerHTML =
    '<div class="f-head">' +
      '<span class="sev-tag" style="background:' + hex + '22;color:' + hex + '">' + esc(f.severity) + '</span>' +
      '<span class="f-loc">' + esc(f.file) + ':' + esc(f.line) + '</span>' +
      '<span class="f-vuln">' + esc(f.vuln) + '</span>' +
      '<span class="f-cwe">' + esc(f.cwe||'') + '</span>' +
      (f.decision ? '<span class="f-disp">' + esc(f.decision.disposition) + '</span>' : '') +
      epssHtml +
      (f._riskNote ? '<span class="f-note" title="The reachability / confidence pipeline marked this down from its rule-default severity">↓ ' + esc(f._riskNote) + '</span>' : '') +
    '</div>' +
    '<div class="f-body">' +
      (f._explainWhy ? '<div class="f-why"><b>Why it matters:</b> ' + esc(f._explainWhy) + '</div>' : '') +
      (f._explainHow ? '<div class="f-how"><b>How it fires:</b> <code>' + esc(f._explainHow) + '</code></div>' : '') +
      (f.snippet ? '<pre>' + esc(f.snippet) + '</pre>' : '') +
      (f.masked ? '<pre style="color:#f97316">' + esc(f.masked) + ' (masked)</pre>' : '') +
      (f.fix && f.fix.description ? '<div class="f-fix"><b>Fix:</b> ' + esc(f.fix.description) + (f.fix.code ? '<pre>' + esc(f.fix.code) + '</pre>' : '') + '</div>' : '') +
      decisionHtml(f.decision) +
      (f._explainProvenance ? '<div class="f-provenance"><b>Provenance:</b><pre>' + esc(f._explainProvenance) + '</pre></div>' : '') +
    '</div>';
  div.addEventListener('click', () => div.classList.toggle('expanded'));
  return div;
}

function appendRows(body, rows, from) {
  const end = Math.min(rows.length, from + PAGE);
  for (let i = from; i < end; i++) body.appendChild(makeCard(rows[i]));
  if (end < rows.length) {
    const more = document.createElement('button');
    more.className = 'btn';
    more.textContent = 'Show more (' + (rows.length - end) + ' of ' + rows.length + ' not yet drawn)';
    more.addEventListener('click', () => { more.remove(); appendRows(body, rows, end); });
    body.appendChild(more);
  }
}

function render() {
  const st = {
    q: document.getElementById('q').value.toLowerCase(),
    sev: document.getElementById('sev').value,
    kind: document.getElementById('kind').value,
    disp: document.getElementById('disp').value,
  };
  const root = document.getElementById('findings');
  root.innerHTML = '';
  allCollapsed = false;
  document.getElementById('toggleAll').textContent = 'Collapse All';
  const view = computeView(FINDINGS, SECTIONS, st);
  const filtered = !!(st.q || st.sev || st.kind || st.disp);
  document.getElementById('status').textContent = 'Showing ' + view.shown + ' of ' + view.total + (filtered ? ' (filter active; Reset filters returns ' + view.total + ')' : '');

  for (const sec of view.sections) {
    const section = document.createElement('div');
    section.className = 'section';
    section.id = 'sec-' + encodeURIComponent(sec.kind);

    const hdr = document.createElement('div');
    hdr.className = 'section-header';
    hdr.innerHTML =
      '<span class="section-dot" style="background:' + esc(sec.color) + '"></span>' +
      '<span class="section-title" style="color:' + esc(sec.color) + '">' + esc(sec.label) + '</span>' +
      '<span class="section-count" title="shown after the filter, of the rows in this section before it">' + sec.after + ' of ' + sec.before + '</span>' +
      (sec.view !== 'security' ? '<span class="section-view">not counted in security severity</span>' : '') +
      (sec.fallback ? '<span class="section-view">kind without a dedicated section</span>' : '') +
      '<span class="section-toggle">▾</span>';

    const body = document.createElement('div');
    body.className = 'section-body';

    hdr.addEventListener('click', () => {
      const collapsed = body.classList.toggle('collapsed');
      hdr.querySelector('.section-toggle').textContent = collapsed ? '▸' : '▾';
    });

    if (sec.rows.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'section-empty';
      empty.textContent = sec.before === 0 ? 'No findings.' : 'All ' + sec.before + ' findings in this section are filtered out.';
      body.appendChild(empty);
    } else {
      appendRows(body, sec.rows, 0);
    }

    section.appendChild(hdr);
    section.appendChild(body);
    root.appendChild(section);
  }
}

document.getElementById('toggleAll').addEventListener('click', () => {
  allCollapsed = !allCollapsed;
  document.getElementById('toggleAll').textContent = allCollapsed ? 'Expand All' : 'Collapse All';
  document.querySelectorAll('.section-body').forEach(b => {
    b.classList.toggle('collapsed', allCollapsed);
    const toggle = b.previousElementSibling?.querySelector('.section-toggle');
    if (toggle) toggle.textContent = allCollapsed ? '▸' : '▾';
  });
});

document.getElementById('reset').addEventListener('click', () => {
  document.getElementById('q').value = '';
  document.getElementById('sev').value = '';
  document.getElementById('kind').value = '';
  document.getElementById('disp').value = '';
  render();
});
document.getElementById('q').addEventListener('input', render);
document.getElementById('sev').addEventListener('change', render);
document.getElementById('kind').addEventListener('change', render);
document.getElementById('disp').addEventListener('change', render);
render();
</script>
</body></html>`;
}

const SEV_COLOR = { critical: '\x1b[91m', high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[32m', info: '\x1b[36m' };
const RESET = '\x1b[0m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';

// `provenance` defaults to FALSE on purpose: the block is five-plus extra
// lines per finding, and the default CLI listing is already dense. It prints
// only when the operator asks for it.
export function toCLI(scan, { verbose=false, color=true, provenance=false, root=null }={}){
  const findings = normalizeFindings(scan, { root });
  const lines = [];
  const c = (s, code) => color ? `${code}${s}${RESET}` : s;
  { const il = scanIncompleteLines(scan); if (il.length) { for (const l of il) lines.push(c(l, SEV_COLOR.critical + BOLD)); lines.push(''); } }
  lines.push(c(BOLD+`Agentic Security — ${findings.length} finding(s) across ${scan.filesScanned||0} file(s)`, ''));
  lines.push('');
  for (const f of findings) {
    const sevTag = c(`[${f.severity.toUpperCase()}]`, SEV_COLOR[f.severity]||'');
    const epssTag = f.epssScore != null ? c(`  EPSS:${Math.round(f.epssScore*100)}%`, DIM) : '';
    const kevTag = f.kev ? c('  KEV', '\x1b[1;31m') : '';
    // Premortem 4R-11: surface the validator verdict so SCA findings (which
    // get tagged 'not-applicable' deliberately) don't look like they slipped
    // past validation. The dim tag is only rendered when verdict is set.
    const verdictTag = f.validator_verdict
      ? c(`  V:${f.validator_verdict}`, DIM)
      : '';
    lines.push(`${sevTag} ${c(f.cwe||'    ', DIM)}  ${f.file}:${f.line}  ${BOLD}${f.vuln}${RESET}${epssTag}${kevTag}${verdictTag}`);
    const rn = riskNote(f);
    if (rn) lines.push(`        ${c('↓ ' + rn, '\x1b[2;33m')}`);
    if (f.masked) lines.push(`        ${c('value:', DIM)} ${f.masked}`);
    // Inline explain depth — why it matters / how it fires / the fix (#explain).
    const ex = explainParts(f, { verbose });
    if (ex.why) lines.push(`        ${c('why:', DIM)} ${ex.why}`);
    if (ex.how) lines.push(`        ${c('how:', DIM)} ${ex.how}`);
    if (ex.fix) lines.push(`        ${c('fix:', DIM)} ${ex.fix}`);
    if (ex.fixCode) for (const ln of ex.fixCode.split('\n').slice(0, 6)) lines.push(`           ${c(ln, DIM)}`);
    // REP-01 / REP-03: the decision record, worded by the same function JUnit uses. Every gate reason is listed.
    for (const ln of decisionLines(f.decision, { compact: true })) lines.push(`        ${c(sanitizeForTerminal(ln), DIM)}`);
    const vblock = verificationBlock(f);
    if (vblock) for (const ln of vblock) lines.push(`        ${c(ln, DIM)}`);
    const bblock = boundaryBlock(f);
    if (bblock) for (const ln of bblock) lines.push(`        ${c(ln, DIM)}`);
    if (provenance) {
      // `f` here is already normalized, so its findingProvenance has been
      // through redactFindingProvenance — the email is gone before it can
      // reach a terminal.
      const prov = explainProvenance(f);
      if (prov) for (const ln of prov.split('\n')) lines.push(`        ${c(ln, DIM)}`);
    }
  }
  lines.push('');
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity]||0) + 1;
  if (findings.some(f => f.verificationRecord)) lines.push(verificationCoverage(findings.map(f => f.verificationRecord).filter(Boolean)).lines[0]);
  if (findings.some(f => f.boundaryContext)) lines.push(boundaryCoverage(findings.map(f => f.boundaryContext).filter(Boolean)).lines[0]);
  { const ic = invariantCoverageFields(scan.invariantCoverage); if (ic.invariantCoverage) lines.push(...ic.invariantCoverage.lines); }
  lines.push(`${c('Critical:', SEV_COLOR.critical)} ${counts.critical}    ${c('High:', SEV_COLOR.high)} ${counts.high}    ${c('Medium:', SEV_COLOR.medium)} ${counts.medium}    ${c('Low:', SEV_COLOR.low)} ${counts.low}    ${c('Info:', SEV_COLOR.info)} ${counts.info}`);
  // REP-01: the severity line above counts every row; these lines say how many of them are security findings, how many are
  // license inventory or upkeep, how they split by disposition, and what is not in the total. Same figures as every other format.
  for (const ln of summaryLines(buildReportSummary(findings, scan))) lines.push(c(ln, DIM));
  return lines.join('\n');
}

// ────────────────────────────────────────────────────────────────────────────
// PERSONA-AWARE RENDERERS (R3 + R5)
// ────────────────────────────────────────────────────────────────────────────
//
//   toShipVerdict: vibecoder default — one-screen verdict, hides taxonomy,
//                  shows up to 3 actionable items each with inline fix snippet.
//   toProTable:    pro default — table with CWE/CVSS/OWASP/MITRE columns,
//                  ranked by triage score, full taxonomy visible.
//
// Both filter by `confidenceMin` from the profile.

const CONF_DEFAULT_VIB = 0.9;
const CONF_DEFAULT_PRO = 0.3;

function _withConfidence(findings, min) {
  // confidence defaults to 1.0 when unset — engine doesn't always populate it,
  // so we never silently drop unset findings. Power users can `--firehose`.
  return findings.filter(f => (f.confidence == null ? 1.0 : f.confidence) >= min);
}

function _sevToEmoji(sev) {
  return { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵', info: '⚪' }[sev] || '•';
}

// Per-category 0..100 score (Secrets / Permissions / Hooks / MCP / Agents).
// Each category starts at 100 and loses points by category-weighted severity.
// Used by the ship verdict to show a graded breakdown alongside the verdict.
export function categoryScores(findings) {
  const cats = {
    Secrets:     { score: 100, hits: 0 },
    Permissions: { score: 100, hits: 0 },
    Hooks:       { score: 100, hits: 0 },
    MCP:         { score: 100, hits: 0 },
    Agents:      { score: 100, hits: 0 },
  };
  const weight = { critical: 25, high: 15, medium: 6, low: 2, info: 0 };
  const classify = (f) => {
    const fam = String(f.family || '').toLowerCase();
    const vuln = String(f.vuln || '').toLowerCase();
    if (fam.includes('harness-config-secrets') || fam.includes('hardcoded') || /\bsecret\b|\bcredential\b|\bapi[-_ ]?key\b|\btoken\b/.test(vuln)) return 'Secrets';
    if (fam.includes('harness-config-permissions') || /\ballow.list\b|\bdeny.list\b|\bpermission\b|\bdangerouslySkipPermissions\b/i.test(vuln)) return 'Permissions';
    if (fam.includes('hook-command-injection') || /\bhook\b/i.test(vuln)) return 'Hooks';
    if (fam.includes('mcp') || /\bmcp\b/i.test(vuln)) return 'MCP';
    if (fam.includes('agent') || fam.includes('prompt-injection') || /\bagent\b|\bprompt[-\s]?injection\b/i.test(vuln)) return 'Agents';
    return null;
  };
  for (const f of findings) {
    const cat = classify(f);
    if (!cat) continue;
    const w = weight[(f.severity || 'low').toLowerCase()] ?? 2;
    cats[cat].score = Math.max(0, cats[cat].score - w);
    cats[cat].hits += 1;
  }
  return cats;
}

function _renderCategoryBars(cats, color) {
  const c = (s, code) => color ? `${code}${s}${RESET}` : s;
  const BAR_W = 20;
  const lines = [];
  for (const [name, info] of Object.entries(cats)) {
    if (info.hits === 0 && info.score === 100) continue;          // skip uncontributed categories in compact mode
    const filled = Math.round((info.score / 100) * BAR_W);
    const empty = BAR_W - filled;
    const tier = info.score >= 90 ? SEV_COLOR.low : info.score >= 60 ? '\x1b[33m' : info.score >= 30 ? SEV_COLOR.high : SEV_COLOR.critical;
    const bar = c('█'.repeat(filled), tier) + c('░'.repeat(empty), DIM);
    lines.push(`  ${name.padEnd(14)} ${bar} ${String(info.score).padStart(3)}  ${c(`(${info.hits} finding${info.hits === 1 ? '' : 's'})`, DIM)}`);
  }
  return lines;
}

export function toShipVerdict(scan, options = {}) {
  const profile = options.profile || { confidenceMin: CONF_DEFAULT_VIB, showTaxonomy: false };
  const color = options.color !== false;
  const c = (s, code) => color ? `${code}${s}${RESET}` : s;
  // CMP-4 (Stage-0 audit, 2026): the safety headline (Safe/Not-safe-to-deploy)
  // and the critical/high counts that drive it MUST come from the FULL
  // finding set, matching exitCodeFor — confidence filtering must never be
  // able to make a real critical/high invisible to the verdict. Before this
  // fix, `findings` was confidence-filtered BEFORE the severity split, so a
  // critical at confidence 0.85 (below the 0.9 vibecoder floor) made the
  // verdict print "Safe to deploy" while exitCodeFor — reading the same scan
  // unfiltered — returned 3. Same scan, contradictory answers depending on
  // which one you read.
  //
  // Confidence filtering KEEPS its legitimate purpose for low/medium/info
  // findings — those never gate the safety verdict, so hiding noisy
  // low-signal ones from a non-expert reader is a reasonable UX choice, not a
  // security decision. What changes is that low/medium/info findings hidden
  // this way are now DISCLOSED by count rather than silently vanishing,
  // matching the project's no-silent-truncation convention.
  const allFindings = normalizeFindings(scan);
  const min = profile.confidenceMin ?? CONF_DEFAULT_VIB;
  const criticalOrHighAll = allFindings.filter(f => /critical|high/.test(f.severity));
  const restFiltered = _withConfidence(allFindings.filter(f => !/critical|high/.test(f.severity)), min);
  const findings = [...criticalOrHighAll, ...restFiltered];
  const filteredOutCount = allFindings.length - findings.length;
  const actionable = criticalOrHighAll;
  const advisoryCount = findings.length - actionable.length;
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) sev[f.severity] = (sev[f.severity] || 0) + 1;
  const kevCount = findings.filter(f => f.kev === true).length;
  // REP-03: confirmed is read from the decision record (an executed proof or an independent reviewer verdict). The flags this
  // line used to read (`validated`, `confirmed`) are not fields of a normalized finding, so the count was always zero.
  const confirmedCount = findings.filter(f => f.decision && f.decision.confirmed === true).length;
  const cats = categoryScores(findings);

  // FR-206: "a partial zero-finding scan never says clean." `scanHealth`
  // (computeScanHealth, scan-health.js) was already computed correctly —
  // an annotator error, a file timeout, or a skipped analyzer already
  // demoted `status` to 'partial' — but nothing in this, the actual
  // human-facing one-screen verdict, ever consulted it. Zero actionable
  // findings on a scan that didn't finish cleanly is "we don't know," not
  // "safe."
  const scanIncomplete = scan.scanHealth && scan.scanHealth.status && scan.scanHealth.status !== 'complete';
  // One decision for every surface (posture/assurance/decision.js, 0.195.22): a result with NO scan health is `unknown`, never clean.
  const decision = assuranceDecision({ actionable: actionable.length, scanHealth: scan.scanHealth || null });

  const lines = [];
  const bar = '─────────────────────────────────────────';
  // Patch the mascot reacts to the result — APPROVE if clean, ALERT if findings.
  const clean = decision.decision === 'deployable';
  // The completeness banner is the first thing on the screen: a severity summary above it would read as the answer.
  { const il = scanIncompleteLines(scan); if (il.length) { lines.push(bar); for (const l of il) lines.push(c(`  ${l}`, SEV_COLOR.critical + BOLD)); } }
  lines.push(clean ? approveFace({ color }) : alertFace({ color }));
  lines.push(bar);
  // X-703.AC03: with the `portfolio-assurance` feature on, the headline is the bounded claim followed by scope and gaps. Off
  // (the default) the wording below is unchanged, because existing output and documentation pin it.
  const _bounded = portfolioAssuranceEnabled({ option: options.portfolioAssurance, scanRoot: options.scanRoot });
  if (_bounded) {
    const w = scanVerdictWording({ clean, scanIncomplete: !!scanIncomplete, actionableCount: actionable.length });
    lines.push(c(`  ${w.icon}  ${w.headline}`, w.tier === 'ok' ? SEV_COLOR.low + BOLD : w.tier === 'incomplete' ? SEV_COLOR.high + BOLD : SEV_COLOR.critical + BOLD));
    lines.push(c(`  Scope: completed supported checks only${scanIncomplete ? '; gaps listed below' : '; no gaps recorded by scan health'}. ${NOT_A_GUARANTEE}`, DIM));
  } else {
    const tone = decision.decision === 'deployable' ? SEV_COLOR.low : decision.decision === 'not_deployable' ? SEV_COLOR.critical : SEV_COLOR.high;
    lines.push(c(`  ${decision.icon}  ${decision.headline}`, tone + BOLD));
  }
  lines.push(bar);
  if (decision.decision === 'unknown') lines.push(c(`  ${decision.reason}`, SEV_COLOR.high));
  if (scanIncomplete) {
    const conditions = Array.isArray(scan.scanHealth.conditions) ? scan.scanHealth.conditions : [];
    lines.push(c(`  ${scan.scanHealth.status}: ${conditions[0] || 'analysis did not complete cleanly'}${conditions.length > 1 ? ` (+${conditions.length - 1} more)` : ''}`, SEV_COLOR.high));
  }
  { const hl = haskellCoverageLine(scan); if (hl) lines.push(c(`  ${hl}`, DIM)); }
  { const vl = viewLine(scan.reportView); if (vl) lines.push(c(`  ${vl}`, DIM)); }
  lines.push(`  • ${sev.critical} critical · ${sev.high} high · ${advisoryCount} advisory`);
  // Per-category 0..100 score bars — Secrets / Permissions / Hooks / MCP / Agents.
  // Only render when at least one category has been contributed to (skip the
  // 100/100/100/100/100 baseline on pure application-code scans).
  const hasCategoryFindings = Object.values(cats).some(c => c.hits > 0);
  if (hasCategoryFindings) {
    lines.push('');
    lines.push(c('  Category breakdown', BOLD));
    for (const ln of _renderCategoryBars(cats, color)) lines.push(ln);
  }
  // KEV: surface "being exploited now" — more visceral than $-cost framing alone.
  // Only show when at least one finding is in CISA KEV (known-exploited).
  if (kevCount > 0) {
    lines.push(c(`  🔥 ${kevCount} actively exploited in the wild (CISA KEV)`, SEV_COLOR.critical + BOLD));
  }
  // CONFIRMED: surface validator-confirmed criticals as a trust signal —
  // distinguishes "tool said so" from "tool built a PoC and it ran."
  if (confirmedCount > 0) {
    lines.push(c(`  ✓  ${confirmedCount} CONFIRMED (executed proof or independent reviewer)`, '\x1b[1;32m'));
  }
  lines.push('');

  if (actionable.length) {
    // Cumulative counts so each option shows what the user is actually
    // signing up for (e.g., option 2 fixes both critical AND high).
    const nCrit = sev.critical || 0;
    const nHigh = nCrit + (sev.high || 0);
    const nMed  = nHigh + (sev.medium || 0);
    const nAll  = nMed  + (sev.low || 0);
    const fix = (n) => `${n} ${n === 1 ? 'fix' : 'fixes'}`;

    lines.push(c('  How many do you want to fix?', BOLD));
    lines.push('');
    if (nCrit > 0)        lines.push(`     1. Critical only                (${fix(nCrit)})`);
    if (nHigh > nCrit)    lines.push(`     2. Critical + High              (${fix(nHigh)})`);
    if (nMed  > nHigh)    lines.push(`     3. Critical + High + Medium     (${fix(nMed)})`);
    if (nAll  > nMed)     lines.push(`     4. All                          (${fix(nAll)})`);
    lines.push('');
    lines.push(c('  Reply with 1, 2, 3, or 4.', DIM));
    lines.push('');
    lines.push(c('  Or pick a single one:', DIM));
    lines.push(c('     /security-scan-all --firehose      see every finding', DIM));
    lines.push(c('     /security-fix --finding <id>       fix exactly one', DIM));
  } else if (advisoryCount > 0) {
    lines.push(c(`  ${advisoryCount} advisory item${advisoryCount === 1 ? '' : 's'} — run /security-scan-all --firehose to see them.`, DIM));
  }
  // No-silent-truncation: a low/medium/info finding hidden by the confidence
  // floor must be disclosed by count. Critical/high are never in this count —
  // see filteredOutCount's computation above.
  if (filteredOutCount > 0) {
    lines.push(c(`  ${filteredOutCount} more below your confidence threshold — run /security-scan-all --firehose to see them.`, DIM));
  }
  // Discoverability: the depth (per-finding explanation) and the shareable report
  // exist but aren't obvious from the one-screen verdict — point to them.
  if (findings.length > 0) {
    lines.push('');
    lines.push(c('  Want more detail?', BOLD));
    lines.push(c('     /triage --explain <id>             why it fired, the data-flow trace, and the fix', DIM));
    lines.push(c('     scan . --format html -o report.html   shareable browser report (charts + filters)', DIM));
  }
  // ollama-offline-prd.md §26 — "AI Assistance" summary. Only shown when a
  // model tier actually ran (scan.aiAssistance is null when nothing is
  // configured — see engine.js's own guard) so a deterministic-only scan's
  // output is unchanged. Deliberately says "LLM inference was loopback-only"
  // rather than "this entire scan was fully offline" (§26's own wording
  // requirement) — this line describes the model calls, not deterministic
  // network access elsewhere in the scan (OSV/KEV/EPSS), which is a
  // different claim this block must not blur.
  //
  // Adversarial-review finding (2026-09): the header used to carry no scope
  // qualifier and "Cloud fallback: disabled" was a hardcoded string, not
  // read from `_ai` at all — both fixed here. The header now names the ONE
  // role this block actually measured (`scopeRole`), and a role that
  // resolves to a remote/cloud provider is called out explicitly rather than
  // left for the reader to wrongly generalize the loopback claim onto.
  const _ai = scan.aiAssistance;
  if (_ai) {
    lines.push('');
    lines.push(c(`  AI Assistance (${_ai.scopeRole || 'validate'} role only)`, BOLD));
    lines.push(c(`    Provider: ${_ai.provider || 'unknown'}   Model: ${_ai.model || 'unknown'}`, DIM));
    lines.push(c(`    LLM egress: ${_ai.egress || 'unknown'}   Cloud fallback: ${_ai.cloudFallback ? 'enabled' : 'disabled'}`, DIM));
    for (const [stage, s] of Object.entries(_ai.stages || {})) {
      const parts = [`${s.calls} call${s.calls === 1 ? '' : 's'}`, `success ${s.success}`];
      if (s.refused) parts.push(`refused ${s.refused}`);
      if (s.failed) parts.push(`failed ${s.failed}`);
      lines.push(c(`    ${stage.padEnd(10)} ${parts.join('   ')}`, DIM));
    }
    lines.push(c(`    ${_ai.egress === 'loopback-only' ? `LLM inference for the ${_ai.scopeRole || 'validate'} role was loopback-only.` : `LLM inference for the ${_ai.scopeRole || 'validate'} role used a remote endpoint.`}`, DIM));
    if (_ai.rejectCaution && _ai.rejectCaution.text) lines.push(c(`    ⚠ ${_ai.rejectCaution.text}`, DIM));
    if (Array.isArray(_ai.otherRolesRemote) && _ai.otherRolesRemote.length > 0) {
      const named = _ai.otherRolesRemote.map((r) => `${r.role} (${r.provider})`).join(', ');
      lines.push(c(`    ⚠ other role(s) configured for a remote provider, NOT covered above: ${named}`, DIM));
    }
  }
  // Coverage-honesty line (#5/#6): show the scan's blind spots — which
  // languages got flow analysis vs pattern-only, what was skipped, and how
  // many dangerous-looking calls had no finding. One concise line, not bloat.
  const _covMeta = scan._scanMeta;
  if (_covMeta && _covMeta.analysisTier) {
    const t = _covMeta.analysisTier;
    const pat = Object.keys(t.patternOnly || {});
    const segs = [`${_covMeta.filesScanned ?? '?'} files`];
    const ir = Object.keys(t.irTaint || {});
    if (ir.length) segs.push(`flow=[${ir.join(',')}]`);
    if (pat.length) segs.push(`pattern-only=[${pat.join(',')}]`);
    const skipped = (_covMeta.filesSkipped || 0) + (_covMeta.filesDenseSkipped || 0);
    if (skipped) segs.push(`${skipped} skipped`);
    if (_covMeta.unmodeledSinkCandidates?.count) segs.push(`${_covMeta.unmodeledSinkCandidates.count} unmodeled-sink candidate${_covMeta.unmodeledSinkCandidates.count === 1 ? '' : 's'}`);
    lines.push('');
    lines.push(c('  Coverage: ' + segs.join(' · '), DIM));
  }
  lines.push('');
  lines.push(c('  🛡  agentic-security · created by ClearCapabilities.Com', DIM));
  return lines.join('\n');
}

export function toProTable(scan, options = {}) {
  const profile = options.profile || { confidenceMin: CONF_DEFAULT_PRO, showTaxonomy: true };
  const color = options.color !== false;
  const c = (s, code) => color ? `${code}${s}${RESET}` : s;
  const columns = options.columns || 'standard'; // 'standard' | 'mitre' | 'capec' | 'owasp'
  const allFindings = normalizeFindings(scan);
  const proMin = profile.confidenceMin ?? CONF_DEFAULT_PRO;
  const findings = _withConfidence(allFindings, proMin);
  // REP-01: this table restricts scope on purpose (a confidence floor). The rows it leaves out are counted, with the reason.
  const omittedLowConfidence = allFindings.length - findings.length;

  // Rank by compositeRisk (the canonical priority key, per composite-risk.js's
  // own header) when present, falling back to the older triage score, then
  // severity rank.
  findings.sort((a, b) => {
    const ea = a.compositeRisk ?? (a.triage != null ? a.triage * 100 : (1 - (SEV_RANK[a.severity] || 0) / 4) * 100);
    const eb = b.compositeRisk ?? (b.triage != null ? b.triage * 100 : (1 - (SEV_RANK[b.severity] || 0) / 4) * 100);
    return eb - ea;
  });

  const lines = [];
  { const il = scanIncompleteLines(scan); if (il.length) { for (const l of il) lines.push(c(l, SEV_COLOR.critical + BOLD)); lines.push(''); } }
  lines.push(c(BOLD + `agentic-security — pro mode  ·  ${findings.length} finding(s) across ${scan.filesScanned || 0} file(s)`, ''));
  lines.push(c('created by ClearCapabilities.Com', DIM));
  lines.push('');

  // Header row depends on column profile.
  const hdr = (() => {
    if (columns === 'mitre') return ['Severity', 'File:Line', 'ATT&CK', 'Vuln', 'Conf'];
    if (columns === 'capec') return ['Severity', 'File:Line', 'CAPEC', 'Vuln', 'Conf'];
    if (columns === 'owasp') return ['Severity', 'File:Line', 'CWE', 'OWASP', 'Vuln', 'Conf'];
    return ['Severity', 'File:Line', 'CWE', 'CVSS', 'OWASP', 'Vuln', 'Conf'];
  })();
  lines.push(c(hdr.join('  '), BOLD));
  lines.push(c('─'.repeat(80), DIM));

  for (const f of findings) {
    const sev = c(_sevToEmoji(f.severity) + ' ' + (f.severity || '').toUpperCase().padEnd(8), SEV_COLOR[f.severity] || '');
    const where = `${f.file}:${f.line}`.padEnd(40);
    const cwe = (f.cwe || '—').padEnd(10);
    const cvss = (f.cvss || f.cvssV3?.score || '—').toString().padEnd(5);
    const owasp = (f.owasp || f.owaspCategory || '—').padEnd(10);
    const mitre = (f.attck || '—').padEnd(20);
    const capec = (f.capec || '—').padEnd(10);
    const conf = (f.confidence == null ? '—' : f.confidence.toFixed(2));
    const vuln = (f.vuln || '').slice(0, 60);

    if (columns === 'mitre') lines.push(`${sev}  ${where}  ${mitre}  ${vuln}  ${conf}`);
    else if (columns === 'capec') lines.push(`${sev}  ${where}  ${capec}  ${vuln}  ${conf}`);
    else if (columns === 'owasp') lines.push(`${sev}  ${where}  ${cwe}  ${owasp}  ${vuln}  ${conf}`);
    else lines.push(`${sev}  ${where}  ${cwe}  ${cvss}  ${owasp}  ${vuln}  ${conf}`);
    const rn = riskNote(f);
    if (rn) lines.push(c('     ↓ ' + rn, '\x1b[2;33m'));
    // One compact "why it matters" line keeps the table scannable but not bare.
    const why1 = f.narration ? _firstSentences(f.narration, 1) : '';
    if (why1) lines.push(c('     ↳ ' + why1, DIM));
  }

  // Footer counts.
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  lines.push('');
  lines.push(
    `${c('Critical:', SEV_COLOR.critical)} ${counts.critical}  ` +
    `${c('High:', SEV_COLOR.high)} ${counts.high}  ` +
    `${c('Medium:', SEV_COLOR.medium)} ${counts.medium}  ` +
    `${c('Low:', SEV_COLOR.low)} ${counts.low}  ` +
    `${c('Info:', SEV_COLOR.info)} ${counts.info}`
  );
  if (omittedLowConfidence > 0) lines.push(c(`Omitted from this table: ${omittedLowConfidence} of ${allFindings.length} (reason: confidence below ${proMin}). The counts above cover the ${findings.length} listed; JSON, SARIF, JUnit and HTML carry all ${allFindings.length}.`, DIM));
  // The whole report's reconciled counts (all rows, not only the listed ones), as every other format states them.
  for (const ln of summaryLines(buildReportSummary(allFindings, scan))) lines.push(c(ln, DIM));
  lines.push('');
  lines.push(c('Machine-readable output written to .agentic-security/findings.{sarif,json,csv}', DIM));
  return lines.join('\n');
}

// Persona dispatcher. Picks the renderer based on the profile.
export function toCLIByProfile(scan, options = {}) {
  const profile = options.profile || {};
  if (profile.profile === 'pro') return toProTable(scan, options);
  return toShipVerdict(scan, options);
}

export function toSummary(scan, { color=true }={}){
  const findings = normalizeFindings(scan);
  const lines = [];
  const c = (s, code) => color ? `${code}${s}${RESET}` : s;

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity]||0) + 1;

  { const il = scanIncompleteLines(scan); if (il.length) { for (const l of il) lines.push(c(l, SEV_COLOR.critical + BOLD)); lines.push(''); } }
  lines.push(c(BOLD + `Agentic Security — ${findings.length} finding(s) across ${scan.filesScanned||0} file(s)`, ''));
  lines.push('');
  lines.push(
    `  ${c('Critical', SEV_COLOR.critical)}  ${String(counts.critical).padEnd(4)}` +
    `  ${c('High', SEV_COLOR.high)}  ${String(counts.high).padEnd(4)}` +
    `  ${c('Medium', SEV_COLOR.medium)}  ${String(counts.medium).padEnd(4)}` +
    `  ${c('Low', SEV_COLOR.low)}  ${String(counts.low).padEnd(4)}` +
    `  ${c('Info', SEV_COLOR.info)}  ${counts.info}`
  );
  lines.push('');

  // Group findings by severity then vuln type, show top 3 examples per group
  const SEVERITIES = ['critical', 'high', 'medium', 'low'];
  for (const sev of SEVERITIES) {
    const sevFindings = findings.filter(f => f.severity === sev);
    if (!sevFindings.length) continue;

    const label = sev.charAt(0).toUpperCase() + sev.slice(1);
    lines.push(c(`${label} (${sevFindings.length})`, SEV_COLOR[sev]));

    // Group by vuln type
    const byVuln = new Map();
    for (const f of sevFindings) {
      if (!byVuln.has(f.vuln)) byVuln.set(f.vuln, []);
      byVuln.get(f.vuln).push(f);
    }

    const vulnEntries = [...byVuln.entries()].sort((a, b) => b[1].length - a[1].length);
    const shown = vulnEntries.slice(0, 6);
    const hiddenTypes = vulnEntries.length - shown.length;

    for (let i = 0; i < shown.length; i++) {
      const [vuln, instances] = shown[i];
      const isLast = i === shown.length - 1 && hiddenTypes === 0;
      const prefix = isLast ? '└──' : '├──';
      const examples = instances.slice(0, 2).map(f => `${f.file}:${f.line}`).join(', ');
      const more = instances.length > 2 ? c(` +${instances.length - 2} more`, DIM) : '';
      const epssScores = instances.map(f => f.epssScore).filter(s => s != null);
      const epssTag = epssScores.length ? c(`  EPSS:${Math.round(Math.max(...epssScores)*100)}%`, DIM) : '';
      lines.push(`  ${prefix} ${c(`${vuln} ×${instances.length}`, BOLD)}  ${c(examples, DIM)}${more}${epssTag}`);
    }
    if (hiddenTypes > 0) {
      lines.push(`  └── ${c(`…and ${hiddenTypes} more vulnerability type${hiddenTypes > 1 ? 's' : ''}`, DIM)}`);
    }
    lines.push('');
  }

  // Top files by finding count
  const byFile = new Map();
  for (const f of findings.filter(x => x.severity !== 'info')) {
    byFile.set(f.file, (byFile.get(f.file) || 0) + 1);
  }
  const topFiles = [...byFile.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  if (topFiles.length) {
    lines.push(c('Top files', BOLD));
    for (const [file, count] of topFiles) {
      lines.push(`  ${c(String(count).padStart(3), SEV_COLOR.high)}  ${file}`);
    }
    lines.push('');
  }

  lines.push(c(`Run /security-report to generate a full interactive HTML report.`, DIM));
  return lines.join('\n');
}

export function exitCodeFor(scan){
  const findings = normalizeFindings(scan);
  if (findings.some(f=>f.severity==='critical')) return 3;
  if (findings.some(f=>f.severity==='high')) return 2;
  if (findings.some(f=>f.severity==='medium' || f.severity==='low')) return 1;
  return 0;
}

// One line for the human formats saying how many findings the possible tier holds and how to see them; '' when none are hidden.
export function possibleTierLine(scan) {
  const n = Array.isArray(scan && scan.possibleFindings) ? scan.possibleFindings.length : 0;
  if (!n) return '';
  const rules = new Set(scan.possibleFindings.map((f) => `${f.parser}|${f.family}`)).size;
  return `${n} possible issue${n === 1 ? '' : 's'} not shown, from ${rules} rule${rules === 1 ? '' : 's'} with no confirmed finding in measurement on real projects. Show them: --include-possible`;
}
