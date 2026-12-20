# Output schema reference

`agentic-security scan . --format json` (and `ci`, which builds the same
object) return one JSON document. This page is a map of its real top-level
keys, built directly from `toJSON()` in `scanner/src/report/index.js` — not
every field is documented elsewhere, and this page corrects one thing every
other doc assumes wrong.

---

## There is no top-level `schemaVersion`

The output object itself is not versioned. The **only** `schemaVersion`
field in the whole document lives nested inside `scanHealth`:

```json
{ "scanHealth": { "schemaVersion": 1, "status": "partial", "…": "…" } }
```

If you're looking for "what version of the output shape is this," that's
the field — `scanHealth.schemaVersion`, not `.schemaVersion` at the root.

---

## `privacyInventory` and `policyDecision` do not exist

Neither key appears anywhere in `scanner/src/report/` or the rest of
`scanner/src/`. If you've seen either name in a draft doc or an older
spec, it does not describe real output — omit it. The real privacy-related
top-level keys are `privacyFramework` (NIST Privacy Framework 1.1 gap
findings, see [compliance](../guides/compliance.md)), `privacyIrBacked`
(boolean — whether privacy classification was backed by the IR/taint layer
for this scan, not a string status), and `privacyTaxonomyVersion` (which
data-classification taxonomy version ran). None of the three is an
"inventory" object; there is no top-level policy-decision object either —
the closest real analogue is the egress layer's own per-call decision
object, documented in [egress allow/deny/local-only](glossary.md#egress-allowdenylocal-only),
which is not part of scan output at all.

---

## Real top-level keys

| Key | What it is |
|---|---|
| `scanId`, `startedAt`, `durationMs` | Run identity and timing. |
| `scanned` | `{files, lines}` — how much was scanned. |
| `findings[]` | The SAST/secrets/SCA/logic finding array. See [Finding evidence](../walkthroughs/finding-evidence.md) for a full field-by-field read. |
| `bundles` | Root-cause bundles grouping findings that share a helper/root cause. |
| `routes` | Discovered HTTP routes (used for reachability). |
| `components[]` | SCA dependency inventory: `{ecosystem, name, version, reachable, hasVulns, isDeprecated, latestVersion, license}`. |
| `suppressedCount` | Count of custom-rule suppressions applied. |
| `blastRadiusSignals` | Blast-radius summary, or `null`. |
| `annotatorErrors[]` | Posture annotators that threw and were skipped (empty when clean). |
| `detectorErrors[]` | Per-file SAST/logic/secrets detector errors, `{file, analyzer, err}` (empty when clean). |
| `attestation` | Run attestation digest, or `null` when not computed — see [Signed, portable evidence](../../CLAUDE.md#signed-portable-evidence-prd-d2). |
| `suppressedRules` | `.agentic-security/rules.yml` `disable:` entries in effect, or `null`. |
| `legacyFieldNotice` | Non-null only when a finding used a deprecated field alias. |
| `licenseGraph`, `sbomDiff`, `entrypointInventory` | Per-component license map, SBOM drift, and entry-point inventory. |
| `rootCauseSweep`, `attackTaxonomy`, `privacyFramework` | Scan-level structured summaries (root-cause sweep always runs; the other two are default-on unless their own opt-out env var is set). |
| `privacyIrBacked`, `privacyTaxonomyVersion` | See above. |
| `scanHealth` | Whether the analysis itself completed — see below and [Scan health](../walkthroughs/scan-health.md). |
| `gitIgnored` | Present when the default walk skipped paths Git ignores (since 0.228.28): `directories` and `files` are exact counts of ignored entries (an ignored directory counts once and is never entered), `sample` lists up to 20 of them. Absent when the root is not in a Git work tree, the root itself is ignored, Git ignore filtering is off (`--no-respect-gitignore` or `AGENTIC_SECURITY_RESPECT_GITIGNORE=0`), or the scan used Git-aware scope, which records its own skips in `scope`. Tracked files are never skipped. |
| `scope` | Present when the scan used Git-aware scope (a scope flag, or `AGENTIC_SECURITY_GIT_SCOPE=1`). It holds the policy and rule digest; exact `includedCount`, `skippedCount` and `skippedByReason`; `overrides`; `coverageConditions`; and `inventoryDigest`, a digest of every eligibility decision computed before any cap. `included` is listed only up to 5000 files (`includedOmitted: true` beyond that) and `skipped` only up to 500 (`skippedSampled: true` beyond that); the counts and the digest are always complete. `read` says how many eligible files were actually read and how many were too large to read: eligibility is not analysis. The preview (`--explain-scope`) prints the same digest. A report without `scope` was not Git-scoped, and cannot satisfy a release scope check. |
| `suppressed` | Only present with `--include-suppressed`. |
| `reportSummary` | Counts for this report, built from the decision records (see below) with the reconciliation check already run: `total`, `confirmed`, `bySeverity`, `byKind`, `bySection`, `byView` (`security`, `license`, `maintenance`), `byViewSeverity`, `byDisposition`, `separate`, `sections[]`, `reconciles` and `diagnostics[]`. Every breakdown sums to `total`. `separate` lists what is not a row of the report and is in no count: `suppressed`, `historical` (refuted history kept in the ledger), `filtered` (`possibleTier`, `advisoryHypotheses`, `groupedClaims`), plus `hiddenByViewFilter` for rows that are in `total` but that `--exclude-kind` or a view filter asked not to display. A count that does not add up is written to `diagnostics[]` and `reconciles` is `false`. The same object is in SARIF at `runs[0].invocations[0].properties.reportSummary`, in JUnit as `reportSummary.*` properties of the test suite, and in the HTML and terminal summaries. |

Fields prefixed `_` (`_v3`, `_scanMeta`) are internal/engine-detail and not
part of the documented contract.

---

## `scanHealth` (small real excerpt)

The real captured example from [Scan health](../walkthroughs/scan-health.md)
— a scan where every analyzer completed, but the local EPSS cache was
stale:

```json
{
  "scanHealth": {
    "schemaVersion": 1,
    "status": "partial",
    "analyzers": { "expected": 120, "completed": 120, "failed": 0, "timedOut": 0, "skippedByPolicy": 0 },
    "freshness": {
      "epss": { "source": "cache/live", "ageDays": 20699, "stale": true, "cvesChecked": 8 }
    },
    "conditions": ["EPSS exploit-probability data is stale (20699 day(s) old)"]
  }
}
```

`status` is binary — `complete` or `partial`. See the [glossary](glossary.md#completepartialfailed)
for how this differs from the coverage ledger's own, separate status
vocabulary.

---

## `findings[]` (small real excerpt)

One entry from the real SQLi finding in `report.py`, from
[Finding evidence](../walkthroughs/finding-evidence.md) — trimmed to a few
identity/evidence fields; the full object (confidence, proof, falsification,
verification, exploitability, riskDollars, provenance, poc, …) is documented
there field by field, not repeated here:

```json
{
  "id": "ir-taint:report.py:16:py-cursor-execute",
  "stableId": "d5bd1991a0e5abb8",
  "severity": "high", "vuln": "SQL Injection (cursor.execute)", "cwe": "CWE-89",
  "file": "report.py", "line": 16,
  "chain": [{ "file": "report.py", "line": 13, "label": "request.args/form/values/headers/cookies/json/data.get() (Flask/Django)", "provenance": "url-param" }]
}
```

---

## `findings[].decision` (one decision record per finding)

Additive. Every finding in `findings[]` carries a `decision` object, and every report format (HTML, terminal text, JSON,
SARIF, JUnit) reads it, so the same scope gives the same keys and the same decisions in each. No existing field changed
or moved: `severity`, `disposition`, `dispositionDetail`, `proofTier`, `validator_verdict`, `unreachable` and the rest
are still where they were.

| Field | What it is |
|---|---|
| `schema` | `decision-record/1`. |
| `key` | Unique within the report, including for rows whose `id` repeats (dependency rows often share one). A content digest of kind, ids, file, line, title, package, version and advisory, with an ordinal suffix (`-2`, `-3`) for rows identical in all of them. Not derived from severity. |
| `kind`, `section`, `view` | The finding's `kind`, the report section it is listed in, and the view that section belongs to: `security`, `license` (license inventory) or `maintenance` (hardening and upkeep). Only `security` rows are counted in the security severity figures. A kind with no section of its own gets a fallback section named after it and is counted under `security`. |
| `disposition` | Exactly one of `confirmed`, `needs-review`, `unvalidated`, `hardening`, `refuted`, `unclassified`. A row nobody assigned a disposition to is `unclassified`; it is never counted as `unvalidated`. |
| `dispositionSource` | `engine` (the stored `disposition`), `none` (no stored value), `unrecognised` (a stored value outside the vocabulary) or `demoted` (stored as `confirmed` without confirming evidence, reported as `needs-review`). |
| `rawSeverity`, `severityAdjusted` | The detector's severity before any adjustment (`originalSeverity` when the engine recorded one, else `severity`), and whether it differs from `severity`. |
| `validationState` | `not-run`, `not-applicable`, `model-accept`, `model-reject` or `model-escalate`. A model opinion, not evidence. |
| `proof` | `{state, executed, reviewed, basis[]}`. `state` is the proof tier (`execution-proven`, `proof-failed`, `taint-proven`, `unproven`) or `none`. |
| `reachability` | `{state, basis[]}` with `state` one of `reachable`, `unreachable`, `not-shown-reachable`, `unknown`. |
| `deploymentEvidence` | `{state, basis[]}` with `state` `present` or `none`; `basis` names the deployment facts the finding carries (production exposure, boundary context, runtime explanation, mitigations, feature flag). |
| `confirmed` | `true` only when the disposition is `confirmed` and the row carries an executed proof or an independent reviewer verdict with references. A model verdict, a validation that did not run, a missing proof or a severity label never sets it. `reportSummary.confirmed` counts these rows and is zero when there are none. |
| `gateReasons[]` | `{gate, reason}` entries: why the row has its disposition, why it is or is not confirmed, each piece of missing evidence, and a reachability demotion when there is one. |

None of the evidence fields (`validationState`, `proof`, `reachability`, `deploymentEvidence`, `gateReasons`,
`disposition`, `confirmed`) is derived from `severity`: changing a severity changes `severity`, `severityAdjusted` and
nothing else.

Where each format carries it: JSON `findings[].decision`; SARIF `runs[0].results[].properties.decision`; HTML in the
embedded data and in each finding's expanded panel; JUnit as `key:`, `disposition:`, `evidence:` and `gate ...:` lines in
each failure body; terminal text (`toCLI`) as a `decision:` line and a `gates:` line under each finding. The pro table
restricts scope on purpose (a confidence floor) and prints how many rows it left out and why.

Paths: `file` and every other string on a finding are repository-relative. The scan root prefix is removed in the
normalizer, and the remainder of a home directory (a path outside the root) is written `~`. Other top-level keys of the
JSON report go through the same rewrite.

---

## Haskell and Nix additions

These are **optional** and additive; every legacy required field is unchanged.

- On a finding: `language` (`haskell` | `nix`), `capability` (`sast`, `taint`, `sca`, `secrets`, `privacy`, `config`, ...),
  `evidenceKind`, `scope` (an object naming the `target`, `configuration` and `component` the claim applies to), `uncertainty[]`, and `originalLocation` when the reported line is
  in a preprocessed or generated source. A dependency finding adds `declaringFile` / `declaringLine` (the manifest and line that
  declares it, when known) and `fixedIn` as an array when the advisory names fixed versions.
- On `scanHealth.languageCoverage`: `totals` (`discovered`, `analyzed`, `excluded`, `unresolved`, `failed`, `timedOut`,
  `missingGrammar`), `byKind`, `limitations[]` (each with a `kind` such as `opaque-boundary`, `unmodeled-imports`,
  `supply-gap`, `license-data-unavailable`), `capabilities` (per language, required capabilities and their state) and
  `optionalModes` (`nix-eval`, `cabal-plan`, `hackage-live`, each with `selected`, `status`, `ran`, `reason`). Conditions that
  make a scan `partial` are in `scanHealth.conditions`.
- Support statuses in `docs/language-support.json`: `supported`, `partial`, `failed`, `not-measured`, `blocked`.

## Go deeper

- [Finding evidence](../walkthroughs/finding-evidence.md) — every field on
  a finding, explained.
- [Scan health](../walkthroughs/scan-health.md) — the full `scanHealth`
  shape and what each sub-object means.
- [Glossary](glossary.md) — short definitions of the vocabulary used across
  these fields.
- [Scan health troubleshooting](../troubleshooting/scan-health.md) — what
  to do when `scanHealth.status` isn't `complete`.
