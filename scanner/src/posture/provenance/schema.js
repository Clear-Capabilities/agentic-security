import * as crypto from 'node:crypto';

export const FINDING_PROVENANCE_SCHEMA_VERSION = '1.0';

export const PROVENANCE_STATUS = Object.freeze({
  COMPLETE: 'complete',
  PARTIAL: 'partial',
  NOT_AVAILABLE: 'not_available',
  UNCOMMITTED: 'uncommitted',
  BUDGET_EXHAUSTED: 'budget_exhausted',
  ERROR: 'error',
});

export const PROVENANCE_METHOD = Object.freeze({
  SEMANTIC_REPLAY: 'semantic-history-replay',
  DEPENDENCY_GRAPH_DIFF: 'dependency-graph-diff',
  LINE_ATTRIBUTION: 'line-attribution',
  SCAN_HISTORY: 'scan-history',
  // FR-PROV-017: a missing-control-resolver.js regression — "commit removed a
  // previously-present safeguard" — not a code-INTRODUCTION event, so it is
  // kept distinct from SEMANTIC_REPLAY (which always names the commit that
  // introduced a bad pattern). A reader relying on `method` to interpret what
  // `findingOrigin` means must be able to tell the two apart.
  MISSING_CONTROL_REGRESSION: 'missing-control-regression',
  NONE: 'none',
});

export const CONFIDENCE_LEVEL = Object.freeze({ HIGH: 'high', MEDIUM: 'medium', LOW: 'low', UNKNOWN: 'unknown' });

// PRD Section 8 "Compliance evidence boundary" — REQUIRED DISCLAIMER, verbatim.
// Second independent audit (2026-08-29): this exact sentence appeared nowhere
// in shipped code or docs. It is distinct from evidence-grade-wording.js's
// EVIDENCE_GRADE_DISCLAIMER_SHORT (which disclaims the WALKTHROUGH narrative
// as a whole — "this isn't a certification/attestation") — this one disclaims
// what git PROVENANCE data specifically can and cannot support once it is
// used as compliance evidence. Any renderer that surfaces a findingProvenance-
// derived fact (an origin commit, an author, a confidence level) alongside a
// compliance claim must show this next to it. Kept verbatim per the PRD
// rather than paraphrased, so a reader comparing this tool's output against
// the PRD text can confirm the boundary was actually implemented.
export const PROVENANCE_COMPLIANCE_DISCLAIMER =
  'Provenance establishes repository history for technical evidence. It does not prove ' +
  'developer intent, control operation outside code, organizational compliance, or certification.';

// Second independent Finding Provenance PRD audit: this enum is the PRD's
// full role vocabulary, but not every value has a producer. Honest status
// per role, so a reader does not assume "defined here" means "emitted
// somewhere".
//
// LIVE (something in src/ actually constructs one): SOURCE, SINK,
// TRANSFORMATION (evidence-attribution.js's source/sink/pathSteps walk);
// MANIFEST (coordinator.js's SCA evidence node); REMOVED_GUARD via the
// missingControlCandidate hint (rate-limit.js's routes,
// evidence-attribution.js's `opts.removedGuard`); SECRET via the
// `findingType: 'secret'` hint (`opts.secret`).
//
// DECLARED BUT EMITTED BY NOTHING: GUARD ("a control IS present at this
// location"), CONFIG ("a misconfigured setting, not a taint sink"),
// LOCKFILE, and OTHER. Verified by grep, not assumed. Wiring GUARD or
// CONFIG would mean new detector-side work (a "guard present" evidence
// producer, or classifying which SAST findings are config-shaped), out of
// scope for a schema-fidelity fix. LOCKFILE is the subtler one and the
// reason this list is spelled out rather than summarized: the transitive-SCA
// path IS lockfile-diff-derived, so it reads as though it should emit
// LOCKFILE — but coordinator.js labels both the direct and transitive SCA
// evidence nodes MANIFEST, so LOCKFILE has no producer at all. (An earlier
// version of this very comment grouped it with the live roles; a review
// caught it. The failure mode this comment exists to prevent is easy to
// reintroduce inside the comment itself — check `grep -rn
// "EVIDENCE_ROLE.<NAME>" src/` before moving any role between these lists.)
//
// None of these are dead in the sense of unreachable code — the enum values
// and their consumers (`validate.js` callers, PRD-shaped JSON readers) are
// correct — they are simply never produced today.
export const EVIDENCE_ROLE = Object.freeze({
  SOURCE: 'source', SINK: 'sink', GUARD: 'guard', REMOVED_GUARD: 'removed_guard',
  TRANSFORMATION: 'transformation', CONFIG: 'config', SECRET: 'secret',
  MANIFEST: 'manifest', LOCKFILE: 'lockfile', OTHER: 'other',
});

// M3: the AGE_BASIS enum, re-added now that M2 shipped its two consumers
// (mttr.js's ageBasis field, fix-history.js's provenanceAtFix.ageBasis) —
// both previously used bare string literals matching this vocabulary
// without importing a shared source of truth for it.
export const AGE_BASIS = Object.freeze({
  FINDING_ORIGIN: 'finding_origin',
  EARLIEST_OBSERVABLE: 'earliest_observable',
  FIRST_OBSERVED: 'first_observed',
  UNCOMMITTED: 'uncommitted',
});

// The `['complete', 'uncommitted']` "provenance is healthy enough to trust"
// check independently existed in TWO places (bin/agentic-security.js's
// --require-provenance block and pipeline/assurance-mode.js's strict check),
// both re-deriving the same status set locally; unified into this one shared
// predicate, so a future change to what counts as "healthy" is a one-line
// edit, not a grep-and-fix-N-places. mttr.js's/fix-history.js's ageBasis
// tiering is a DIFFERENT thing — it buckets a finding's age basis for
// reporting, not a healthy/unhealthy gate — and was never converted to use
// this predicate; do not conflate the two.
export function isProvenanceHealthy(findingProvenance) {
  return ['complete', 'uncommitted'].includes(findingProvenance?.status);
}

// A finding for which "which commit introduced this" has no answer by construction: an unpinned dependency or a missing
// lockfile is the ABSENCE of a declaration, and a synthetic policy finding describes state, not a line. Such a finding is
// stamped `not_available` with `applicability: 'not-applicable'`. It is not healthy provenance (nothing was resolved) and it
// is not incomplete provenance either (nothing was left to resolve), so a gate that requires complete provenance does not
// count it. Only the engine's two stamping sites set the marker; a resolution that was attempted and failed never carries it.
export const PROVENANCE_NOT_APPLICABLE = 'not-applicable';
export function isProvenanceNotApplicable(findingProvenance) {
  return findingProvenance?.status === PROVENANCE_STATUS.NOT_AVAILABLE && findingProvenance?.applicability === PROVENANCE_NOT_APPLICABLE;
}
/** What a provenance gate asks: resolved, or nothing to resolve. */
export function isProvenanceSatisfied(findingProvenance) {
  return isProvenanceHealthy(findingProvenance) || isProvenanceNotApplicable(findingProvenance);
}

export function emptyProvenance(status, extra = {}) {
  return {
    schemaVersion: FINDING_PROVENANCE_SCHEMA_VERSION,
    status,
    findingOrigin: null,
    branchIntroduction: null,
    // FR-PROV-022: PR/reviewer/CODEOWNERS metadata is a distinct concern from
    // "which commit/branch introduced this" (branchIntroduction) — a sibling
    // top-level field, not nested inside it, matching this schema's existing
    // convention of keeping origin/branch-entry/evidence-attribution as
    // separate top-level objects. Populated only when a provider is
    // configured AND a PR/MR was actually found for the origin commit;
    // otherwise stays at this default (never a half-filled object).
    providerEnrichment: null,
    firstObserved: null,
    evidenceAttribution: [],
    method: PROVENANCE_METHOD.NONE,
    confidence: { level: CONFIDENCE_LEVEL.UNKNOWN, score: 0, reasons: [] },
    historyCoverage: { complete: false, shallow: false, boundaryCommit: null, commitsConsidered: 0, crossRepoLineage: false },
    analysisBasis: { head: null, ruleset: null, detector: null, dirty: false },
    limitations: [],
    evidenceDigest: null,
    ...extra,
  };
}

/**
 * A stable, one-way pseudonym for an author -- PRD Section 8: "support
 * organization policy to pseudonymize names while retaining an internal
 * stable identity reference." Keyed on email when available (more stable
 * across commits than a display name, which can vary in capitalization or
 * formatting across different commits by the same person) with a fallback
 * to name alone. Deterministic: the SAME author always gets the SAME
 * pseudonym within one run (and across runs, since it's a pure function of
 * the input, not randomized) -- this is what "stable identity reference"
 * means: a reader can tell "these five findings share an author" without
 * learning who that author is.
 */
export function pseudonymizeAuthor(authorName, authorEmail) {
  const key = authorEmail || authorName || '';
  if (!key) return 'Contributor-unknown';
  const hash = crypto.createHash('sha256').update(key).digest('hex').slice(0, 8);
  return `Contributor-${hash}`;
}

// Fix-round item 3: `providerEnrichment` (FR-PROV-022) carries reviewer
// logins and raw CODEOWNERS lines -- both routinely name real people
// (GitHub/GitLab usernames as `@handle`s, and CODEOWNERS lines commonly
// embed plain email addresses too) -- but were never touched by
// `redactFindingProvenance`, so `--pseudonymize-authors` redacted
// `findingOrigin.authorName` while `providerEnrichment.reviewers`/
// `codeowners` still carried real identities in plain text through
// `.agentic-security/findings.json` and SARIF. Same two knobs as
// `redactOrigin` below: `includeEmail` gates raw email ADDRESSES embedded in
// a codeowners line (withheld by default, same precedent as
// `origin.authorEmail`); `pseudonymize` replaces any identifier (a reviewer
// login, an `@handle` in a codeowners line, or an embedded email substring)
// with `pseudonymizeAuthor`'s stable per-identifier hash, so re-running
// produces the SAME pseudonym for the SAME person rather than a blanket
// redaction that destroys the "which findings share a reviewer" structure.
// Neither knob touches a bare login/handle when `pseudonymize` is off --
// same precedent as `authorName`, which is NOT redacted by default either.
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
// `.`/`_` included: GitLab usernames legally contain both (`@r.smith`,
// `@jane_doe`) — a narrower class left real surname fragments unredacted
// under `pseudonymize:true` (found in the plan's own re-review of this fix).
const HANDLE_RE = /@[A-Za-z0-9][A-Za-z0-9._-]*/g;

function redactEmailSubstrings(text, { includeEmail, pseudonymize }) {
  if (typeof text !== 'string') return text;
  if (includeEmail && !pseudonymize) return text;
  return text.replace(EMAIL_RE, (email) => (pseudonymize ? pseudonymizeAuthor(null, email) : '[email redacted]'));
}

function redactHandleSubstrings(text, { pseudonymize }) {
  if (typeof text !== 'string' || !pseudonymize) return text;
  // Runs AFTER redactEmailSubstrings, so an email's local-part `@` has
  // already been consumed by the full-email replacement above and cannot be
  // mistaken for a bare handle here.
  return text.replace(HANDLE_RE, (match) => `@${pseudonymizeAuthor(match.slice(1), null)}`);
}

function redactCodeownersLine(line, opts) {
  if (typeof line !== 'string') return line;
  return redactHandleSubstrings(redactEmailSubstrings(line, opts), opts);
}

function redactProviderEnrichment(pe, opts) {
  if (!pe) return null;
  return {
    ...pe,
    reviewers: Array.isArray(pe.reviewers)
      ? pe.reviewers.map((r) => (opts.pseudonymize ? pseudonymizeAuthor(r, null) : r))
      : pe.reviewers,
    codeowners: Array.isArray(pe.codeowners)
      ? pe.codeowners.map((line) => redactCodeownersLine(line, opts))
      : pe.codeowners,
  };
}

export function redactFindingProvenance(fp, { includeEmail = false, pseudonymize = false } = {}) {
  if (!fp) return null;
  const redactOrigin = (origin) => origin
    ? {
        ...origin,
        authorEmail: includeEmail ? origin.authorEmail : null,
        authorName: pseudonymize ? pseudonymizeAuthor(origin.authorName, origin.authorEmail) : origin.authorName,
      }
    : null;
  return {
    ...fp,
    findingOrigin: redactOrigin(fp.findingOrigin),
    providerEnrichment: redactProviderEnrichment(fp.providerEnrichment, { includeEmail, pseudonymize }),
  };
}

// Untrusted commit metadata (author name, commit summary) must never reach
// a terminal or a Markdown/HTML renderer un-sanitized — PRD FR-PROV-026.
// Strips ANSI/control escape sequences (a malicious author name containing
// \x1b[2J or similar could manipulate terminal state) and collapses
// newlines (a multi-line "author name" could forge extra output lines).
// This is layered UNDER the existing HTML-escaping path (which already
// protects the HTML renderer via JSON-escaping before embedding) — this
// helper is specifically for the CLI/terminal text path, which had none.
//
// Lives here (rather than in report/index.js, which re-exports it) because
// it has consumers on opposite sides of the report/posture boundary:
// report/index.js's explainProvenance/toMarkdown, and
// posture/auditor-walkthrough.js's renderWalkthrough — both of which are
// console.log'd verbatim (bin/agentic-security.js), so both need the
// terminal-safety guarantee. Putting it in report/ would make posture/
// depend on report/, backwards from every other dependency in this tree.
//
// A Markdown-specific sibling (backslash-escaping CommonMark punctuation)
// was added and then removed here: it was applied to renderWalkthrough's
// output, but that text's only LIVE consumer is bin/agentic-security.js's
// raw `console.log`, and its file-writing sibling (persistWalkthrough) has
// zero callers anywhere in the CLI/command surface — nothing in this repo
// ever runs this text through an actual Markdown renderer. Backslash-
// escaping is only inert once a real renderer processes it; printed raw or
// read as a plain-text file, `Jean-Luc Picard` becoming `Jean\-Luc Picard`
// and `dependabot[bot]` becoming `dependabot\[bot\]` is a visible
// regression on ordinary, common real-world names, not a security fix. If
// a genuine Markdown-rendering consumer of this text is added later, revisit
// this decision informed by that consumer's actual escaping requirements —
// don't reintroduce blind punctuation-escaping speculatively.
export function sanitizeForTerminal(str) {
  if (typeof str !== 'string') return str;
  // eslint-disable-next-line no-control-regex
  return str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').replace(/[\r\n]+/g, ' ').trim();
}
