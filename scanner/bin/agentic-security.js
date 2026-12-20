#!/usr/bin/env node
// agentic-security CLI — scan, fix, setup, version.
// Created by ClearCapabilities.Com — https://clearcapabilities.com
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { createRequire } from 'node:module';
const __require = createRequire(import.meta.url);
const PKG_VERSION = __require('../package.json').version;
import { fileURLToPath as _installFileURLToPath } from 'node:url';
import { classifyInstall as _classifyInstall, parentFolderNotice as _parentFolderNotice } from '../src/pipeline/install-origin.js';
// Warn once when this copy runs from a node_modules in a folder above the project (plain npx runs it before checking npm).
function _warnParentFolderInstall(prefix) {
  try {
    const packageDir = path.resolve(path.dirname(_installFileURLToPath(import.meta.url)), '..');
    const note = _parentFolderNotice(_classifyInstall({ packageDir, cwd: process.cwd() }), PKG_VERSION);
    if (note) process.stderr.write(`${prefix} note: ${note}\n`);
  } catch { /* a diagnosis, never a reason to fail the command */ }
}
import { signLastScan as _signLastScan, verifyLastScan as _verifyLastScanShared, lastScanHmac as _lastScanHmac } from '../src/posture/integrity.js';
import { writeJsonFile as _writeJsonFile, jsonBatches as _jsonBatches } from '../src/report/json-stream.js';
import { isProvenanceHealthy, isProvenanceSatisfied, sanitizeForTerminal } from '../src/posture/provenance/schema.js';
import { runScan } from '../src/runScan.js';
import { parseScopeFlags, renderScopePreview } from '../src/scope/flags.js';
import { buildDispositionView, parseExcludeKinds } from '../src/report/disposition-view.js';
import { buildScanInventory } from '../src/scope/inventory.js';
import { persistGraphSnapshot, loadSnapshots, loadSnapshot, mostRecentPriorSnapshot } from '../src/lineage/graph-snapshot.js';

// Every command is dispatched as `process.exit(await cmdX(args))`, and
// process.exit() does NOT flush an asynchronous stdout. stdout is asynchronous
// whenever it is a PIPE — which is every `> file`, `| jq`, and CI capture — so
// anything still buffered when the process exits is discarded at the pipe
// boundary: 64 KiB on macOS and Linux.
//
// That silently truncated `scan --format sarif` mid-token for any project
// large enough to matter, i.e. the primary CI integration path, while still
// exiting with a normal status. The consumer sees a JSON parse error with no
// connection to its cause, or ingests a partial finding set.
//
// fs.writeSync(1, …) hands the bytes to the OS before returning, so a later
// exit cannot lose them. A non-blocking pipe can still short-write or raise
// EAGAIN, hence the loop — a partial write that is not retried is the same
// truncation bug wearing a different hat.
function writeStdout(s) {
  const buf = Buffer.from(String(s), 'utf8');
  let off = 0;
  while (off < buf.length) {
    try {
      off += fs.writeSync(1, buf, off, buf.length - off);
    } catch (e) {
      if (e.code === 'EAGAIN') continue;   // pipe full; the reader will drain it
      if (e.code === 'EPIPE') return;      // reader closed (`| head`) — not our error
      throw e;
    }
  }
}
import { combineDecisions } from '../src/pipeline/scan-completeness.js';
import { toJSON, toMarkdown, toSARIF, toSTIX, toCSV, toJUnit, toCLI, toCLIByProfile, toShipVerdict, toProTable, toHTML, toSummary, toVex, exitCodeFor, normalizeFindings, possibleTierLine } from '../src/report/index.js';
import { toOSCAL } from '../src/report/oscal.js';

// Formats whose output is a machine artifact, not something a human reads in a
// terminal. Three separate copies of this list used to be spelled out inline —
// the MTTR line, the fix-duration line and the streak line — and each new
// format had to be added to all three or it silently got human chatter
// interleaved into its stdout/stderr. One list, one place to update.
const MACHINE_FORMATS = new Set([
  'json', 'sarif', 'oscal', 'cyclonedx', 'sbom', 'spdx', 'vex', 'openvex', 'pbom', 'aibom', 'mlbom',
]);
function isMachineFormat(fmt) { return MACHINE_FORMATS.has(String(fmt)); }
// Every output label `scan` produces (the body of cmdScan has one branch per entry).
const SCAN_FORMATS = new Set(['cli', 'json', 'md', 'markdown', 'sarif', 'oscal', 'stix', 'junit', 'csv', 'html', 'cyclonedx', 'sbom', 'spdx', 'vex', 'openvex', 'pbom', 'aibom', 'aibom-md', 'mlbom', 'ship', 'pro', 'summary']);

// Shared stderr progress reporter for any command that runs a fresh scan —
// the same `\r[phase] current/total file` status line the default `scan`
// command has always printed, extracted so every OTHER scan-driving command
// (`scan --watch`, `ci`, `verify-attestation`, `dataflow watch`) reports
// progress too instead of running silently. Gated on `stderr.isTTY` exactly
// like the original: piping to a file/CI log never gets a `\r`-spammed
// status line. `runFullScan` (engine.js) now reports progress for every
// phase, including the previously-silent deep-analysis/lineage/annotator
// phases — see that file's own `setProgress` call sites.
// Since 0.228.39 the line is drawn by pipeline/progress-line.js: it carries a clock and the memory in use, and redraws
// once a second while the engine waits on the network, so a stage that is waiting no longer looks like one that hung.
let _progressLine = null;
function scanProgressReporter() {
  return (p) => {
    // Not a terminal (a pipe, a build log): nothing is redrawn, and a scan that runs long writes one whole line every thirty
    // seconds with its stage, its clock and its memory, so it does not look hung there either. AGENTIC_SECURITY_PROGRESS=0
    // turns that off.
    if (!process.stderr.isTTY && process.env.AGENTIC_SECURITY_PROGRESS === '0') return;
    (_progressLine ||= createProgressLine({ plain: !process.stderr.isTTY })).update(p);
  };
}
// Wipes the progress line printed by scanProgressReporter() above — call
// once a scan this reporter was attached to has finished.
function clearScanProgressLine() {
  if (_progressLine) { _progressLine.clear(); _progressLine = null; }
}
import { createProgressLine } from '../src/pipeline/progress-line.js';
import { toCycloneDX, toSPDX } from '../src/posture/sbom.js';
import { toPBOM } from '../src/sast/pipeline.js';
import { buildAIBOM, aibomToMarkdown, toCycloneDXMLBOM } from '../src/posture/aibom.js';
import { recordScan, formatStreakLine, formatGradeDelta } from '../src/posture/streak.js';
import { loadProfile, saveProfile, detectProfile, renderAttributionLine, ATTRIBUTION, ATTRIBUTION_URL } from '../src/posture/profile.js';
import { applySuppressions, addSoftAcceptance, expiredSoftAcceptances } from '../src/posture/suppressions.js';
import { applyOverrides, validateOverrides, suppressionReport, renderSuppressionSummary } from '../src/posture/rule-overrides.js';
import { listPacks, loadPack, applyPacks } from '../src/posture/rule-packs.js';
import { writeLockfile, verifyLockfile, makeDeterministic, isDeterministic } from '../src/posture/deterministic.js';
import { enrichWithEPSS } from '../src/posture/epss.js';
import { enrichWithBlastRadius } from '../src/posture/blast-radius.js';
import { applyCustomRules, runRuleTests, loadCustomRules, customRulesFreshness } from '../src/posture/custom-rules.js';
import { undoLast, undoAll, listHistory, preview as previewDiff, compactLog } from '../src/posture/fix-history.js';
import { applyVerifiedFix, confinePath } from '../src/fix/apply-fix-service.js';
import { syncTickets } from '../src/integrations/tickets.js';
import { decide as decideNextAction, explain as explainDecision } from '../src/posture/router.js';
import * as triage from '../src/posture/triage.js';
import { buildSlackDigest, buildDiscordDigest, postWebhook, buildJiraIssue, buildPrComment, buildSiemEvent, loadIntegrationConfig } from '../src/integrations/index.js';

import { stateDir, statePath, withStateWritesDisabled } from '../src/posture/state-dir.js';

// A state file is never written THROUGH a symlink: a hostile tree could place a link at `.agentic-security/last-scan.json` and have a
// scan overwrite whatever it points to. O_NOFOLLOW makes the open itself refuse a link (no check-then-write race); where the flag does
// not exist an lstat check stands in for it.
const _NOFOLLOW_FLAGS = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW || 0);
async function _writeStateNoFollow(file, body) {
  if (!fs.constants.O_NOFOLLOW) { try { if ((await fsp.lstat(file)).isSymbolicLink()) return false; } catch { /* absent */ } }
  try { await fsp.writeFile(file, body, { flag: _NOFOLLOW_FLAGS, mode: 0o644 }); return true; }
  catch (e) { if (e && (e.code === 'ELOOP' || e.code === 'EMLINK')) return false; throw e; }
}
// The same, for a JSON document written as it is serialised (review M08): the text is never one string, so a report past V8's string
// limit is written instead of failing. `hmac` is updated with exactly the bytes written. Returns false when the target is a link.
async function _writeStateJsonNoFollow(file, value, { hmac = null } = {}) {
  if (!fs.constants.O_NOFOLLOW) { try { if ((await fsp.lstat(file)).isSymbolicLink()) return false; } catch { /* absent */ } }
  try { _writeJsonFile(file, value, { flags: _NOFOLLOW_FLAGS, mode: 0o644, hmac }); return true; }
  catch (e) { if (e && (e.code === 'ELOOP' || e.code === 'EMLINK')) return false; throw e; }
}
import { listGeneratedArtifacts } from '../src/posture/artifact-registry.js';
// last-scan.json integrity helpers — implementation in posture/integrity.js
// so the MCP server tools can share verification.
function _verifyLastScan(body, sigFile) {
  const v = _verifyLastScanShared(body, sigFile);
  return v;
}

const USAGE = `agentic-security <command> [options]

  🛡  Created by ClearCapabilities.Com  ·  https://clearcapabilities.com

Commands:
  secure [path] [--launch]     Smart router: tells you the single best next action
  scan [path]                  Full SAST + SCA + Secrets sweep (default: cwd)
  ship                         (internal) Vibecoder verdict — invoked by /scan-all
  ci [path]                    Baseline-aware CI scan: auto-detects PR base ref,
                               writes SARIF + JUnit + JSON, applies --fail-on policy
  fix --finding <id> [--preview|--apply]  Show diff or apply fix for a single finding
  undo [--all|--list|--compact]  Revert the most recent applied fix; --compact archives terminal entries (--retain-days N --prune-backups)
  accept --finding <id>        Soft-suppress a finding for 30 days (vibecoder)
  setup [project-dir]          Install /security-* shortcut commands into a project
  profile set <vibecoder|pro>  Set or change the persona profile
  profile show                 Print current profile
  org-scan --repos <list>      Pro: scan multiple repos and produce roll-up
  triage list|assign|trend     Pro: per-finding state, MTTR, assignment
  rules validate               Pro: lint .agentic-security/rules.yml
  packs list                   List available curated rule packs
  rule list | test <glob>      List/test custom YAML rules in .agentic-security/rules/
  tickets sync --provider <p>  Two-way sync findings ↔ GitHub Issues / Linear / Jira
  digest --slack <webhook>     Vibecoder: send daily digest to Slack
  mcp                          Start the MCP stdio server (scan_diff, query_taint, explain_finding, apply_fix)
  lsp                          Start the Language Server Protocol server on stdio (what the editor plugins run)
  validator-cache stats|gc     Inspect / prune .agentic-security/llm-cache/ (use --older-than <days> --dry-run)
  verify [--finding <id>]      Re-run the verifier loop on last-scan findings (use --live --target <url> to execute PoCs)
  ask "<question>" [target]    Bounded local-model Q&A with read-only tool access (requires AGENTIC_SECURITY_LLM_PRESET=ollama)
  release-view <package.json>  Developer, CISO and auditor views of one signed release package (--view, --format text|json|html, --previous, --public-key)
  metrics [path]               Assurance Coverage, Evidence Conversion and Verified Remediation Rate for the last scan, each with numerator and denominator (--format text|json)
  release-package build|verify Build a signed release package from the last scan (--private-key, --output, --fix-records), or check one offline (--public-key)
                               release-package qualify <packet.json> --public-key <pem>: recompute candidate gates G-01..G-07 from a signed candidate packet (exit 0 only when qualified; --require-case, --require-gate, --require-tier G-05=staging, --output, --format json)
  reset [--yes] [--keep ...]   Right-to-delete: wipe accumulated learned state under .agentic-security/ (preserves operator-authored config)
                               --expired    only remove artifacts past their retention-class TTL
                               Every run writes a deletion-report.json proving what was planned/deleted/preserved/failed.
  export --out <dir>           Copy every present .agentic-security/ artifact to <dir> with a manifest (export-manifest.json,
                               unsigned) proving what was exported and what failed — for migration or legal-preservation purposes.
  legal-hold add --artifact <name> --owner <id> --reason <text> [--expires <date>]
                               Exempt a registered artifact from retention TTL and reset (both --expired and plain)
  legal-hold remove --artifact <name>   Lift a hold
  legal-hold list [--all]      List active holds (--all also shows past holds whose expires_at has passed)
  calibration-feedback record --finding-id <id> --outcome accepted-risk|realized-incident [--note <text>]
                               Opt-in: report a real-world outcome for a past finding, for calibration validation
  calibration-report [--format cli|json]   Aggregated, privacy-preserving calibration report from recorded feedback
  rule-synth [--dry-run]       Auto-synthesise suppression rules from repeated FP verdicts (proposes — does not activate)
  compliance [--privacy]       Assess the last scan against NIST Privacy Framework 1.1
                               --list                 show bundled + BYO frameworks
                               --walkthrough <id>     auditor narrative for any framework
                               --report <id>          synonym for --walkthrough
                               --gap                  only the failing controls
                               --format cli|json|md|oscal   (default cli)
                               --format oscal         NIST OSCAL assessment-results.
                                                      Controls the engine could not
                                                      decide carry NO finding — see
                                                      docs/OSCAL.md.
                               --fail-on gap          exit 1 when a control is failing
                               Reads .agentic-security/last-scan.json — run a scan first.
  version                      Print version
  banner [--full]              Print the Patch-the-frog mascot + brand lockup
  harness [path] [--include-home]   Multi-harness config audit: scans .claude/,
                               .cursor/, .codex/, .gemini/, .kiro/, .opencode/,
                               .trae/, .qwen/, .zed/, .continue/, .aider/ at the
                               project root. --include-home also sweeps ~/.
  scan-baseline --current <f> --previous <f>
                               Finding-level diff between two scan JSON outputs.
                               Reports added / removed / changed findings.
  boundaries --from <dir> [--findings <last-scan.json>] [--environment <name>] [--out <file>] [--json] [--action <iam-action>]
                               Build a deployment boundary graph from local configuration
                               (and optional sanitized traces) and attach a boundary context
                               to each finding of a scan result. Read-only, local files only.
                               Off by default: set AGENTIC_SECURITY_ASSURANCE_DEPLOYMENT_BOUNDARIES=1.
                               Exit: 0 ok, 1 failed, 2 usage, 3 feature off or blocked.
  context <build|inspect|diff|review|status|eval|verify|export|cleanup> [--root <dir>]
                               Deterministic Context Intelligence (opt-in, additive): resolve entry points,
                               write one inspectable, hash-bound context bundle each, and optionally run
                               focused single-call model reviews over them. 'context build' makes no model
                               call and no network call. Run 'agentic-security context' for the full usage.
  contracts <validate|inspect|draft> ...
                               Service security contracts (contract-driven verification, opt-in, additive):
                               'validate <contract.json>' checks the schema and the threat pack; 'inspect'
                               shows approval (re-verified against the ledger), bindings and gaps, and the
                               context build's coverage with --ledger/--root; 'draft --root <dir>' writes a
                               PROPOSED contract from the context build with no model call. Nothing here
                               approves anything. 'hunt --contract <file> [--ledger <file>]' hunts in
                               contract-aware mode. Exit: 0 ok, 1 invalid or failed, 2 usage.
  explore [path] [--port <n>] [--keep-open]
                               Start a local, read-only server over an
                               already-scanned lineage graph (run
                               AGENTIC_SECURITY_LINEAGE_DEEP=1 scan first)
  dataflow export [path] --format png|pdf|svg|json|csv|html|dpia|ropa|briefing|recipients|coverage --output <file>
                               Export the already-scanned lineage graph.
                               --view architecture|privacy|trace|inventory  (default: architecture;
                                                      png/pdf/svg only — no-op + warning for json/csv/html/dpia/ropa/briefing/recipients/coverage)
                               --size standard|2x    AC-23 pinned PNG sizes (default: standard)
                               --width <n> --height <n>   custom PNG size, <= 20000 (mutually exclusive with --size)
                               --no-redact            include unredacted content (json/html only; no-op + warning for csv/dpia/ropa/briefing/recipients/coverage)
                               --filter <path.json>   {nodeIds,edgeIds} to scope the export (no-op + warning for csv/coverage)
                               --audience board|ciso|privacy|compliance|regulator|technical
                                                      (default: technical; briefing only — wording/verbosity, never facts)
  dataflow plan-cuts [path] --candidates <file.json> --output <file> [--query <file.json>] [--format json|markdown]
                               Plan a minimum-cost, hypothetical control placement (graph cut) over the
                               already-scanned lineage graph. Never verifies a remediation.
                               The plan carries a completion contract (never a negative claim).
  dataflow view [path] [--node <id> [--direction in|out|both] [--relations a,b] [--origins a,b]] [--output <file>]
                               Opt-in typed graph view over the already-scanned lineage graph: identity,
                               completion, SCC condensation of the data-flow relation, or one node's neighbours.
  dataflow contracts [path] [--contracts <file>] [--output <file>]
                               Opt-in boundary contracts: bind declared HTTP/queue/storage edges to parsed
                               consumer sites and seed taint there. A declaration is a modeled input only.
  dataflow sink-query [path] (--list | --file <rel> --line <n>) [--mode demand|full|compare] [--arg-index <n>]
                               [--sink-id <id>] [--access-path <p>] [--rule-family <f>] [--max-work <n>]
                               [--max-caller-depth <n>] [--on-limit full|partial] [--output <file>]
                               Opt-in demand-driven reverse taint for one sink site. Verdicts: flow-found,
                               no-flow-in-modeled-scope, unknown. There is no "safe".
  witness build [path] --out <dir> [--sink <id>] | --list-sinks
  witness verify <bundle.json> [--public-key <path>] [--artifacts <dir> --root <project>] [--json]
                               Opt-in signed, replayable path witness bundles (Ed25519, same key as attest).
                               A valid signature proves integrity only, never that the finding is real.
  dataflow scenario apply [path] --operations <file.json> --output <file> [--format json|markdown]
                               Simulate a hypothetical architecture change against the
                               already-scanned lineage graph — never mutates the real scan.
                               --privacy-sink-policy <path-to-json>   re-evaluate each touched
                                                      flow's policyVerdict under this policy file
                               --environment <name>   environment context for --privacy-sink-policy
  dataflow impact assess [path] --target <canonical-id> --output <file> [--format json|markdown]
                               Blast-radius impact assessment over the already-scanned lineage
                               graph — read-only, never mutates anything, never re-runs a scan.
                               --target node:*|edge:*|flow:*|data:*  the compromised entity's id
  governance propose-edit [path] --patch <file.json> [--output <file>] [--yes] [--base-digest <hex>]
                               Propose a validated, reviewable edit to
                               recipient-profiles.json. Without --yes,
                               previews the diff and writes nothing.
  federate declare [path] --local-node <node-id> --remote-graph <file>
                               --remote-node <node-id> [--repository <label>]
                               [--relationship data_flow] [--rationale <text>]
                               [--output <file>] [--yes] [--base-digest <hex>]
                               [--local-target <t>] [--local-config <c>]
                               [--remote-target <t>] [--remote-config <c>]
                               Declare a CrossRepoLink between a node in the
                               current locally-scanned graph and a node in a
                               remote graph export (dataflow export --format
                               json). Without --yes, previews and writes nothing.
  federate list [path] [--output <file>]
                               List every declared cross-repo link, reporting
                               whether each side still resolves.
  invariants export --invariant <file> --fixture <dir> [--ledger <file>] [--commit <sha>] [--seed <n>] [--output <file>]
                               Reproducible bounded business-logic scenario package for
                               one contract (no fixture source, no secrets, not a proof
                               of correctness). Needs the invariant-scenarios feature.
  invariants coverage --invariant <file> | --invariants-dir <dir> [--ledger <file>] [--results <file>] [--json]
                               Bounded business coverage: approved vs proposed contracts,
                               exercised actors/states/transitions, explicit gaps.
  portfolio progress --store <file> [--budgets <file>] [--findings <file>] [--blocking-severity <s>] [--json]
                               Coverage-aware portfolio progress: verified units, blocked/failed/stale
                               units, repository coverage, remaining budget, pending human review and
                               stale workers. A finished controller is never reported as passed.
                               Needs the portfolio-assurance feature.
  portfolio retention plan|apply|verify-log --records <file> --root <dir> [--policy <file>] [--holds <file>] [--store <file>] [--log <file> --actor <name>]
                               Retention by class (replay evidence, metadata, model traces, secrets)
                               with legal holds; a required current receipt is never deleted and
                               every deletion is logged first.
  portfolio backend probe --mode local|shared --dir <dir>
                               Is a storage backend usable? An unavailable shared backend is the
                               typed blocked state; nothing falls back to a local write.
  portfolio export --store <file> --out <file> | portfolio import --from <file> --mode <m> --dir <d>
                               One self-checking, secret-free state file for an air-gapped machine.
  invariants regress <artifact.json>
                               Re-execute a verified-repair regression artifact from the
                               file alone. Exit 0 passed, 1 failed, 3 not run.
  remediation open [path] --assessment <impact-report.json> --owner <id> --due <YYYY-MM-DD>
                               --control <text> --required-evidence <flowId,...>
                               [--id <itemId>] [--snapshot <commit>] [--allow-manual-attestation]
                               [--output <file>] [--yes]
                               Open a new remediation work item against an incident
                               snapshot. Without --yes, previews the folded item and
                               writes nothing to the append-only ledger.
  remediation update [path] --id <itemId> --state <in_progress|awaiting_verification>
                               [--base-event <hash>] [--output <file>] [--yes]
                               Advance a remediation item's state. --state verified is
                               always refused — see remediation verify (AC-31).
  remediation verify [path] --id <itemId> [--against <commit>]
                               [--manual-attestation --approver <id> --reason <text> [--author <id>]]
                               [--base-event <hash>] [--output <file>] [--yes]
                               Verify a remediation item against a fresh lineage scan (or an
                               explicitly-permitted manual attestation). AC-31: marking work
                               complete never sets "verified" — only this command can.
  remediation reopen-check [path] [--drift-policy <file>] [--against <commit>]
                               [--output <file>] [--yes]
                               Reopen verified items whose control regressed (drift-policy match,
                               or an affected flow removed/changed in the latest diff). No
                               --base-event: this can append events across many items at once.
  remediation accept-risk [path] --id <itemId> --approver <id> --reason <text>
                               --scope <text> --expires <YYYY-MM-DD> [--author <id>]
                               [--base-event <hash>] [--output <file>] [--yes]
                               Record an accepted-risk exception, gated on the operator's
                               authorized-approvers registry when one exists.
  remediation list [path] [--format json|markdown] [--output <file>]
                               List every remediation item folded from the ledger.

Options:
  --profile vibecoder|pro      Override profile for this run
  --only sast|sca|secrets      Limit scan to one pillar
  --format <fmt>               cli | json | md | sarif | oscal | stix | junit | csv | html | cyclonedx | spdx | pbom | aibom | aibom-md | mlbom
  --pack <name>                Focus on a curated rule pack (repeatable): owasp-top-10 | cwe-top-25 | llm-security | supply-chain
  --baseline <ref>             Diff against a git ref; only findings new vs. that ref count (ci subcommand)
  --fail-on critical|high|medium|low|none  ci-mode exit policy (default: critical)
  --fail-on-new                (ci) block ONLY on findings this PR introduced vs
                               the baseline ref — never the pre-existing backlog
  --policy <file.rego>         ci-mode policy-as-code gate; deny[] rules fail the build (FR-SDLC-9)
  --allow-incomplete           (scan, ci) do not raise the exit code when the scan is incomplete. A scan is
                               incomplete when a rule family failed, or semantic analysis completed for under
                               90% of the files, of a language that is over 20% of the scanned source. By
                               default such a scan prints "Scan incomplete" first and exits 2 (or the higher
                               severity code). The banner and the recorded decision are unchanged by this flag,
                               and --assurance strict fails on an incomplete scan with or without it.
  --assurance advisory|standard|strict  (ci) incomplete-analysis behavior (default: standard).
                               strict fails the build when any analyzer failed, timed out,
                               or was silently skipped by policy — independent of --fail-on (FR-204)
  --columns standard|mitre|capec|owasp  Pro-mode column set (default: standard)
  --confidence <0..1>          Override per-profile confidence threshold
  --firehose                   Show ALL findings (ignore confidence threshold)
  --honest                     Show only high-confidence (≥0.9) findings
  --exposed-only               Filter to findings the production stack does NOT mitigate
  --mitigated-only             Filter to findings already mitigated by WAF/auth/network/flag
  --unreachable-only           Filter to findings on unreachable code paths
  --persona <name>             Filter to findings whose top-2 personas include <name>
                               (script-kiddie|opportunistic-criminal|apt-nation-state|
                                supply-chain-attacker|malicious-insider)
  --show-personas              Append per-persona top-picks block
  --show-bounty                Append predicted bug-bounty payout block
  --show-playbook              Append attack-playbook block for high+ findings
  --show-spof                  Append single-point-of-failure-controls block
  --show-trust-boundary        Append the auto-generated trust-boundary Mermaid diagram
  --show-threat-model          Append the auto-derived STRIDE threat model summary
  --show-drift                 Append calibration-drift alarms (overconfidence detection)
  --sca-reachable-only         Only SCA findings where the vulnerable function is reachable
  --scorecard                  Enrich components with OSSF Scorecard scores
  --no-network                 Skip OSV/registry queries (offline mode)
  --pr [ref]                   Diff-aware: scan only files changed since ref (auto-detects PR base)
  --deterministic              Reproducible scan: stable sort, no-network, lockfile-checked
  --incremental                Reuse taint summaries from prior scans (speeds up deep mode in CI)
  --explain-scope              Preview included/skipped paths and ignore reasons, then exit (also --include-path, --exclude-path, --include-ignored-path, --ignore-source all|repository, --no-respect-gitignore)
  --no-respect-gitignore       Also scan paths .gitignore lists (skipped by default in a Git work tree; AGENTIC_SECURITY_RESPECT_GITIGNORE=0)
  --exclude-kind <k[,k]>       Hide sca, generated, secrets or logic findings from the report view only (still stored; not marked assessed)
  --view-category/-language/-package/-path/-disposition <v>, --view-min-confidence <n>   Filter the report view
  --set-baseline               Save current findings as baseline (suppresses pre-existing issues)
  --since-baseline             Only show findings NOT in the saved baseline
  --hide-proven-safe           Drop findings discharged by a flow proof (provably safe)
  --include-possible           Also show, count and gate on findings of rules with no confirmed finding in measurement on real projects
  --secret-history             Also sweep recent git history for committed secrets
  --validate-secrets           Label each detected secret live/dead/unknown (opt-in, network, offline-degrading)
                               (removed from HEAD but recoverable from .git)
  --history-depth <n>          Commits to sweep with --secret-history (default 50)
  --no-epss                    Skip EPSS exploit-prediction enrichment (default: enabled)
  --no-blast-radius            Skip blast-radius / cost framing (default: enabled)
  --org-profile <file>         Your user count and industry ({"userCount":12000,"industry":"financial"}); cost ranges are
                               given only with one (or .agentic-security/org-profile.json). Never guessed from the code.
  --verbose                    Include fix bodies + taxonomy in CLI output
                               (with --firehose, also prints each finding's git-origin provenance)
  --output <file>              Write report to file instead of stdout
  --machine-output             Always write .agentic-security/findings.{sarif,json,csv}

Finding provenance (which commit introduced each finding):
  --provenance <standard|deep> Resolution depth (default: standard; deep explores non-linear ancestry — merges, reverts, cherry-picks)
  --no-provenance              Skip git-history provenance entirely (findings report not_available)
  --provenance-since <ref>     Do not walk history earlier than this git ref/commit
  --provenance-timeout <ms>    Whole-scan provenance budget in MILLISECONDS (default 60000)
  --include-author-email       Keep commit author emails in output (redacted by default)
  --pseudonymize-authors       Replace commit author names with a stable Contributor-XXXXXXXX id
  --require-provenance         Report unresolved provenance as a scan-health condition
                               (downgrades scanHealth.status to 'partial'; never changes the exit code)

Exit codes:
  0 = clean   1 = low/medium   2 = high   3 = critical   4 = error`;

// Load profile, allowing CLI flags to override. CLI flag takes precedence.
function loadPersonaProfile(scanRoot, args) {
  const flagProfile = args.flags.profile;
  const base = loadProfile(scanRoot);
  if (flagProfile === 'pro' || flagProfile === 'vibecoder') {
    return { ...base, profile: flagProfile };
  }
  return base;
}

// Compute confidence threshold from profile + flags.
// `agentic-security banner [--full|--compact]` — Patch the frog mascot +
// brand line. `--compact` (default) prints a single coloured frog face beside
// the wordmark. `--full` prints the seven-line lockup mirroring the SVG.
// Colour is suppressed under NO_COLOR or non-TTY stderr.
function printBanner(args) {
  const useColor = !!process.stderr.isTTY && !process.env.NO_COLOR;
  const C = useColor ? {
    FROG:  '\x1b[38;2;255;107;44m',
    DEEP:  '\x1b[38;2;201;52;20m',
    CREAM: '\x1b[38;2;244;239;230m',
    DIM:   '\x1b[2m',
    BOLD:  '\x1b[1m',
    RESET: '\x1b[0m',
  } : { FROG:'', DEEP:'', CREAM:'', DIM:'', BOLD:'', RESET:'' };
  const v = PKG_VERSION;
  const compact = !args.flags.full;
  if (compact) {
    const lines = [
      '',
      `  ${C.FROG}╭─╮╭─╮${C.RESET}  ${C.BOLD}agentic-security${C.RESET}  ${C.DIM}·${C.RESET}  ${C.CREAM}by Clear Capabilities${C.RESET}  ${C.DIM}· v${v}${C.RESET}`,
      `  ${C.FROG}│${C.BOLD}◉${C.RESET}${C.FROG}││${C.BOLD}◉${C.RESET}${C.FROG}│${C.RESET}  ${C.DIM}Tiny.${C.RESET} ${C.FROG}${C.BOLD}Bright.${C.RESET} ${C.DIM}Watching.${C.RESET}`,
      `  ${C.FROG}╰─╯╰─╯${C.RESET}`,
      '',
    ];
    process.stdout.write(lines.join('\n'));
    return;
  }
  // Full lockup — mirrors hooks/mascot.js lockup() for first-run / banner output.
  const lines = [
    '',
    `       ${C.FROG}╭───╮ ╭───╮${C.RESET}`,
    `       ${C.FROG}│ ${C.BOLD}◉${C.RESET}${C.FROG} │ │ ${C.BOLD}◉${C.RESET}${C.FROG} │${C.RESET}        ${C.BOLD}agentic-security${C.RESET}`,
    `       ${C.FROG}╰─┬─╯ ╰─┬─╯${C.RESET}        ${C.DIM}─────────────────${C.RESET}`,
    `      ${C.FROG}╭──┴─────┴──╮${C.RESET}       ${C.CREAM}Tiny. ${C.FROG}${C.BOLD}Bright.${C.RESET}${C.CREAM} Watching.${C.RESET}`,
    `      ${C.FROG}│  ${C.DEEP}·${C.FROG}  ${C.BOLD}⌣${C.RESET}${C.FROG}  ${C.DEEP}·${C.FROG}  │${C.RESET}       ${C.CREAM}by Clear Capabilities Inc.${C.RESET}  ${C.DIM}· v${v}${C.RESET}`,
    `      ${C.FROG}╰───────────╯${C.RESET}       ${C.DIM}https://clearcapabilities.com${C.RESET}`,
    '',
  ];
  process.stdout.write(lines.join('\n'));
}

function effectiveConfidence(profile, args) {
  if (args.flags['firehose']) return 0.0;
  if (args.flags['honest']) return 0.9;
  if (args.flags['confidence'] != null) return parseFloat(args.flags['confidence']);
  return profile.confidenceMin ?? (profile.profile === 'pro' ? 0.3 : 0.9);
}

// v3 next-gen — render supplementary blocks on top of the normal CLI body.
// Each block is opt-in via a flag; renderV3Blocks returns '' when no flags
// are set, so the default output is unchanged.
function renderV3Blocks(scan, flags) {
  const out = [];
  const findings = scan.findings || [];
  if (flags['show-personas']) {
    out.push('\n── Per-attacker-persona top picks ───────────────────────────────');
    const byPersona = new Map();
    for (const f of findings) {
      if (!Array.isArray(f.personaTopTwo)) continue;
      for (const p of f.personaTopTwo) {
        if (!byPersona.has(p)) byPersona.set(p, []);
        byPersona.get(p).push(f);
      }
    }
    if (!byPersona.size) out.push('  (no findings carry persona scores yet — rerun /scan)');
    for (const [persona, items] of byPersona) {
      items.sort((a, b) => (b.personaMaxScore || 0) - (a.personaMaxScore || 0));
      out.push(`\n  ${persona} (${items.length} relevant)`);
      for (const f of items.slice(0, 3)) {
        const sev = (f.severity || '').toUpperCase();
        out.push(`    [${sev}] ${(f.vuln || '').slice(0, 60)} — ${f.file}:${f.line}`);
      }
    }
  }
  if (flags['show-bounty']) {
    out.push('\n── Predicted bug-bounty payouts ─────────────────────────────────');
    const withBounty = findings.filter(f => f.predictedBountyUsd);
    if (!withBounty.length) out.push('  (no findings carry bounty predictions — rerun /scan)');
    const sorted = withBounty.slice().sort((a, b) => (b.predictedBountyUsd.likely || 0) - (a.predictedBountyUsd.likely || 0));
    for (const f of sorted.slice(0, 15)) {
      const b = f.predictedBountyUsd;
      out.push(`  $${b.low}-$${b.high} (likely $${b.likely}, ${b.program}) — ${(f.vuln || '').slice(0, 50)}  ${f.file}:${f.line}`);
    }
  }
  if (flags['show-playbook']) {
    out.push('\n── Attack playbooks (high+ findings only) ───────────────────────');
    const withPb = findings.filter(f => f.attackPlaybook);
    if (!withPb.length) out.push('  (no high+/critical findings to show playbooks for)');
    for (const f of withPb.slice(0, 5)) {
      const pb = f.attackPlaybook;
      out.push(`\n  ${pb.cwe} — ${pb.title}  (${f.file}:${f.line})`);
      out.push('  ────────────────────────────────────');
      out.push(pb.script.split('\n').map(l => '  ' + l).join('\n'));
    }
  }
  if (flags['show-spof']) {
    out.push('\n── Single-point-of-failure controls (counterfactual) ────────────');
    const spof = scan._v3?.counterfactual?.spofControls || [];
    if (!spof.length) out.push('  (no SPOF controls detected — either no controls or no clusters of high+ findings depend on one)');
    for (const c of spof.slice(0, 10)) {
      out.push(`  ${c.control} @ ${c.location} — would expose ${c.wouldExpose} high+ findings if removed`);
    }
  }
  if (flags['show-trust-boundary']) {
    out.push('\n── Trust-boundary diagram (Mermaid) ─────────────────────────────');
    const d = scan._v3?.trustBoundaryDiagram;
    if (!d) out.push('  (no diagram — rerun /scan)');
    else {
      out.push('  ```mermaid');
      out.push(d.mermaid.split('\n').map(l => '  ' + l).join('\n'));
      out.push('  ```');
    }
  }
  if (flags['show-threat-model']) {
    out.push('\n── Auto-generated STRIDE threat model ───────────────────────────');
    const tm = scan._v3?.threatModel;
    if (!tm) out.push('  (no threat model — rerun /scan)');
    else {
      out.push(`  Assets: ${tm.summary.assetCount}   Trust boundaries: ${tm.summary.boundaryCount}`);
      for (const [cat, count] of Object.entries(tm.summary.strideCounts)) {
        out.push(`  ${cat.padEnd(22)} ${count}`);
      }
    }
  }
  if (flags['show-drift']) {
    out.push('\n── Calibration-drift alarms ─────────────────────────────────────');
    const dr = scan._v3?.calibrationDrift;
    const alarms = dr?.alarms || [];
    if (!alarms.length) out.push('  (no drift detected — confidence matches realized accuracy within threshold)');
    for (const a of alarms) {
      out.push(`  ${a.family}: reported ${(a.reportedAccuracy * 100).toFixed(0)}% vs realized ${(a.realizedAccuracy * 100).toFixed(0)}% (N=${a.sampleSize})`);
      out.push(`    ${a.recommendation}`);
    }
  }
  return out.join('\n');
}

// Always-on machine output (R2). Vibecoder gets JSON only; pro gets JSON+SARIF+CSV.
// SHA-256 of the running bundle, read from the sidecar `npm run build` emits
// NEXT TO the bundle. Running from source (bin/ + src/) yields 'unavailable'
// rather than the checkout's dist hash: src and a previously-built dist can
// disagree, and attesting a bundle that did not produce this run would be a
// false claim.
function _bundleSha() {
  const here = path.dirname(new URL(import.meta.url).pathname);
  try {
    const raw = fs.readFileSync(path.join(here, 'agentic-security.mjs.sha256'), 'utf8').trim();
    const m = /^([0-9a-f]{64})\b/.exec(raw);
    if (m) return m[1];
  } catch { /* not running from the bundle */ }
  return 'unavailable';
}

async function writeMachineOutput(targetAbs, scan, meta, profile, args) {
  const stateDirPath = stateDir(targetAbs);
  const { isSafeStateDir: _isSafe, stateWritesEnabled: _writesOn } = await import('../src/posture/state-dir.js');
  // Read-only scan (NON_MUTATING_SCAN_PRD S1). These writes bypass
  // safeWriteState because they are async, so the switch is checked here — the
  // same refusal path the project-root check already uses.
  if (!_writesOn() || !_isSafe(stateDirPath)) {
    if (process.env.AGENTIC_SECURITY_DEBUG === '1') process.stderr.write(`[agentic-security] refusing to write machine output at ${stateDirPath} — no project marker\n`);
    return;
  }
  await fsp.mkdir(stateDirPath, { recursive: true });
  // Always JSON (used by /security-fix and /security-report).
  await _writeStateJsonNoFollow(path.join(stateDirPath, 'findings.json'), toJSON(scan, meta));
  if (profile.profile === 'pro' || profile.machineOutput || (args && args.flags['machine-output'])) {
    await _writeStateJsonNoFollow(path.join(stateDirPath, 'findings.sarif'), toSARIF(scan, meta));
    await _writeStateNoFollow(path.join(stateDirPath, 'findings.csv'), toCSV(scan));
  }
}

const SCOPE_BOOLEAN_FLAGS = new Set(['explain-scope', 'respect-gitignore', 'no-respect-gitignore', 'include-possible', 'allow-incomplete']);
function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=', 2);
      if (v !== undefined) { args.flags[k] = v; continue; }
      const next = argv[i + 1];
      // Scope switches never take a value, so `--explain-scope .` keeps `.` as the target.
      if (SCOPE_BOOLEAN_FLAGS.has(k)) { args.flags[k] = true; continue; }
      if (next && !next.startsWith('--')) { args.flags[k] = next; i++; }
      else args.flags[k] = true;
    } else {
      args._.push(a);
    }
  }
  return args;
}

// The only values `--provenance` accepts. Used both to validate an inline
// `--provenance=<mode>` and to decide whether a following bare token is this
// flag's value at all — see the comment inside the parser.
const PROVENANCE_MODES = new Set(['standard', 'deep']);

// Finding Provenance (M0/M1) — CLI flags that set the env vars engine.js
// (Task 15) and report/index.js (Task 16) already read:
// AGENTIC_SECURITY_NO_PROVENANCE, AGENTIC_SECURITY_PROVENANCE_MODE,
// AGENTIC_SECURITY_PROVENANCE_SINCE, AGENTIC_SECURITY_PROVENANCE_TIMEOUT_MS,
// AGENTIC_SECURITY_INCLUDE_AUTHOR_EMAIL,
// AGENTIC_SECURITY_PSEUDONYMIZE_AUTHORS. `requireProvenance` is consumed
// directly by cmdScan (post-scan scanHealth augmentation), not via an env var.
// Kept as a pure function (argv in, plain object out) so it's unit-testable
// without invoking the CLI dispatch or touching process.env.
export function parseProvenanceFlags(argv) {
  // OPT-IN, not opt-out (0.145.0). Provenance was on by default through M0-M4,
  // and the release gate caught what that costs: time-to-first-finding on a
  // 207-file tree went 4.5s -> 45s, a 7.6x regression on the ONE metric
  // bench/ttff/runner.mjs's own header calls the binding constraint for this
  // product's vibecoder ICP ("how long until the FIRST useful result, not
  // aggregate F1"). Resolving history for every finding is simply not what a
  // first-time user is waiting for. It stays one flag away, and CI/compliance
  // callers that DO want it pass `--provenance` explicitly.
  //
  // `disabled` therefore starts true, and any provenance-shaped flag flips it
  // off — asking for `--provenance-since` or `--require-provenance` is asking
  // for provenance, and making the user also pass a bare `--provenance`
  // alongside it would be a papercut with no upside.
  const result = { mode: 'standard', since: null, timeoutMs: undefined, includeEmail: false, pseudonymize: false, requireProvenance: false, disabled: true, warning: null };
  const warnings = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (typeof a !== 'string' || !a.startsWith('--')) continue;
    // BOTH `--flag value` and `--flag=value`, because parseArgs() above accepts
    // both for every other flag in this CLI and an operator has no way to know
    // this one parser is different. Exact-string matching silently ignored
    // `--provenance=deep` / `--provenance-since=v1.0.0` /
    // `--provenance-timeout=30000` — no warning, defaults quietly used.
    //
    // Split on the FIRST `=` and keep the whole remainder, rather than
    // parseArgs's `split('=', 2)` which drops everything after a second `=`.
    // A git ref (`--provenance-since=refs/tags/v1=rc1`) is a legal value and
    // truncating it would be a worse failure than the one being fixed.
    const eq = a.indexOf('=');
    const key = eq === -1 ? a : a.slice(0, eq);
    const inline = eq === -1 ? undefined : a.slice(eq + 1);
    // `--flag value` consumes the NEXT argv entry only when there is no inline
    // value; a value that itself starts with `--` is another flag, not this
    // one's argument.
    const takeValue = () => {
      if (inline !== undefined) return inline;
      const next = argv[i + 1];
      if (next !== undefined && !String(next).startsWith('--')) { i++; return next; }
      return undefined;
    };

    if (key === '--no-provenance') result.disabled = true;
    else if (key === '--provenance') {
      result.disabled = false;
      // The SPACE form only claims the next token when it actually names a
      // mode. `--provenance` is legal on its own (provenance is on by default;
      // the flag is how you say "standard, explicitly"), and this CLI's target
      // is nearly always a positional — `scan --provenance ./src` must scan
      // `./src`, not report `unrecognised mode './src'`. parseArgs() does its
      // own positional collection over the same argv, so consuming here never
      // steals the path from it, but the warning would still be a lie.
      //
      // The INLINE form has no such ambiguity: `--provenance=x` can only ever
      // be a mode, so an unknown one is a typo worth naming.
      const v = inline !== undefined
        ? inline
        : (PROVENANCE_MODES.has(String(argv[i + 1])) ? argv[++i] : undefined);
      if (v === 'deep' || v === 'standard' || v === undefined) {
        result.mode = v || 'standard';
      } else {
        warnings.push(`unrecognised --provenance mode '${v}' (expected standard|deep), running standard`);
      }
    } else if (key === '--provenance-since') { result.since = takeValue() ?? null; result.disabled = false; }
    else if (key === '--provenance-timeout') {
      // MILLISECONDS, and validated as such. `parseInt` alone turned
      // `--provenance-timeout 30s` into 30 — a 30-MILLISECOND budget that
      // expires before the first `git blame` returns, so every finding came
      // back `budget_exhausted` and nothing said why. A missing value produced
      // NaN, which `if (_provFlags.timeoutMs)` then discarded silently. Both
      // now warn and fall back to the engine default rather than inventing a
      // budget the operator did not ask for. The unit is fixed by the env var
      // this flag feeds, AGENTIC_SECURITY_PROVENANCE_TIMEOUT_MS.
      const raw = takeValue();
      if (raw === undefined) {
        warnings.push('--provenance-timeout requires a value in milliseconds; using the default budget');
      } else if (!/^\d+$/.test(String(raw).trim()) || parseInt(raw, 10) <= 0) {
        warnings.push(`--provenance-timeout expects a positive integer number of MILLISECONDS, got '${raw}'; using the default budget`);
      } else {
        result.timeoutMs = parseInt(raw, 10);
        result.disabled = false;
      }
    }
    else if (key === '--include-author-email') { result.includeEmail = true; result.disabled = false; }
    else if (key === '--pseudonymize-authors') { result.pseudonymize = true; result.disabled = false; }
    else if (key === '--require-provenance') { result.requireProvenance = true; result.disabled = false; }
  }
  // One field, so a caller that prints `warning` cannot drop the second one.
  result.warning = warnings.length ? warnings.join('; ') : null;
  return result;
}

async function cmdScan(args) {
  // `scan --help` prints the usage and scans nothing. It used to fall through and scan the current directory, which in a large
  // checkout (or a home directory) took minutes or ran out of memory before printing anything.
  if (args.flags.help || args.flags.h || args._[1] === '--help') { console.log(USAGE); return 0; }
  _warnParentFolderInstall('[scan]');
  // NON_MUTATING_SCAN_PRD S1 — a scan is an observation; --no-state makes it one.
  if (args.flags['no-state']) {
    const { setStateWritesEnabled } = await import('../src/posture/state-dir.js');
    setStateWritesEnabled(false);
  }
  const target = args._[1] || '.';
  const targetAbs = path.resolve(target);
  // A target that does not exist cannot be scanned: say so and exit with the ERROR code (4), never with the clean one. A scan of a typo'd
  // path used to report "complete, 0 files" and exit 0, which a deploy gate reads as a pass (test/deploy-gate-replay.test.js).
  if (!fs.existsSync(targetAbs)) {
    console.error(`agentic-security scan: "${target}" does not exist (resolved to ${targetAbs}); nothing was scanned.`);
    process.exit(4);
  }
  // FR 01: Git-aware scope flags. Any of them opts this run into the inventory-based scope;
  // --explain-scope previews it and exits before any analysis or file read.
  const scopeFlags = parseScopeFlags(process.argv.slice(2));
  if (scopeFlags.errors.length) { for (const e of scopeFlags.errors) process.stderr.write(`agentic-security scan: ${e}\n`); return 2; }
  // The default walk skips Git-ignored paths; --no-respect-gitignore alone turns that off for every read this scan makes.
  if (scopeFlags.gitignoreOffOnly) process.env.AGENTIC_SECURITY_RESPECT_GITIGNORE = '0';
  if (scopeFlags.explain) {
    process.stdout.write(renderScopePreview(buildScanInventory(targetAbs, scopeFlags.scope)));
    return 0;
  }
  // Load persona profile (R1). Persona-aware defaults flow from here.
  const profile = loadPersonaProfile(targetAbs, args);
  const format = args.flags.format || (profile.profile === 'pro' ? 'cli' : 'ship');
  // An output label this command does not produce is an error, not a quiet fallback to the summary: a CI job that
  // asked for `sarif ` or `junit-xml` and got human text would upload garbage and report success.
  if (!SCAN_FORMATS.has(String(format))) {
    process.stderr.write(`agentic-security scan: unsupported --format ${JSON.stringify(String(format))}. Supported: ${[...SCAN_FORMATS].join(' | ')}.\n`);
    return 2;
  }
  const verbose = !!args.flags.verbose;
  const output = args.flags.output;
  const noNet = !!args.flags['no-network'];
  if (noNet) process.env.AGENTIC_SECURITY_OFFLINE = '1';

  // Deterministic mode: stable output, no-network, lockfile verification.
  if (args.flags['deterministic']) {
    process.env.AGENTIC_SECURITY_DETERMINISTIC = '1';
    process.env.AGENTIC_SECURITY_OFFLINE = '1';
    const v = verifyLockfile(targetAbs);
    if (!v.ok) {
      process.stderr.write(`[deterministic] lockfile mismatch:\n  - ${v.mismatches.join('\n  - ')}\n`);
      process.stderr.write(`[deterministic] run \`agentic-security rules lock\` to refresh.\n`);
      return 4;
    }
  }

  // #21 — --watch : continuous incremental re-scan on file change. Each change
  // re-scans (incrementally) and writes a risk-delta to
  // .agentic-security/watch-status.md that a statusline / /posture poll surfaces
  // inline — so "did my edit add risk?" is answered without a manual re-scan.
  // Blocks until Ctrl-C, like `jest --watch`. Opt-in, so it never affects a
  // normal one-shot scan.
  if (args.flags['watch']) {
    process.env.AGENTIC_SECURITY_INCREMENTAL = '1';
    const { watchProject, computeDelta, persistStatus, renderStatusLine, createScopeFilter } = await import('../src/posture/watch-mode.js');
    process.stderr.write(`[watch] scanning ${targetAbs} on change — Ctrl-C to stop. Status → .agentic-security/watch-status.md\n`);
    // The scope flags apply to the first scan, every rescan and the watcher itself (PRD FR 01): the watcher asks the same
    // inventory, so an ignored file never triggers a rescan and an eligible one always does.
    const _watchScoped = scopeFlags.active || process.env.AGENTIC_SECURITY_GIT_SCOPE === '1';
    const _watchScanOpts = scopeFlags.active ? { gitScope: true, scope: scopeFlags.scope } : {};
    const seed = await runScan(targetAbs, { onProgress: scanProgressReporter(), ..._watchScanOpts });
    clearScanProgressLine();
    let prevFindings = seed.scan.findings || [];
    process.stderr.write(`[watch] first scan done (${prevFindings.length} finding(s)); watching for changes${_watchScoped ? ' in the scan scope' : ''}\n`);
    await watchProject(targetAbs, async () => {
      try {
        const { scan } = await runScan(targetAbs, { onProgress: scanProgressReporter(), ..._watchScanOpts });
        clearScanProgressLine();
        const curr = scan.findings || [];
        const delta = computeDelta(prevFindings, curr);
        persistStatus(targetAbs, delta);
        process.stderr.write('[watch] ' + renderStatusLine(delta) + '\n');
        prevFindings = curr;
      } catch (e) {
        process.stderr.write(`[watch] rescan failed: ${e.message}\n`);
      }
    }, _watchScoped ? { isEligible: createScopeFilter(targetAbs, scopeFlags.active ? scopeFlags.scope : {}) } : {});
    // watchProject does NOT block: it starts its loop and returns. The dispatch is `process.exit(await cmdScan(args))`, so returning here
    // exited right after the first scan and `scan --watch` never watched anything. Stay pending until Ctrl-C or SIGTERM.
    return await new Promise((resolve) => {
      process.once('SIGINT', () => resolve(130));
      process.once('SIGTERM', () => resolve(143));
    });
  }

  // --incremental : reuse taint summaries from prior scans for faster deep mode.
  // #23 — default incremental ON for diff-scoped scans (--pr / --changed-since):
  // that's the cache's designed use (small changed set → its callers), so the
  // PR-native path is fast by default. A full-tree scan stays non-incremental
  // unless explicitly requested (blanket-default flip needs broader validation).
  const _diffScoped = !!(args.flags['pr'] || args.flags['changed-since']);
  if (args.flags['incremental'] || process.env.AGENTIC_SECURITY_INCREMENTAL === '1' || _diffScoped) {
    process.env.AGENTIC_SECURITY_INCREMENTAL = '1';
  }

  // R1 (PRD §5): deep interprocedural taint (IR + field-sensitive, value-context-
  // sensitive dataflow — src/dataflow/) is ON by default for local/interactive CLI
  // scans, bounded by the existing wall-clock budget (AGENTIC_SECURITY_DEEP_TIMEOUT_MS,
  // default 5 min) and function cap (AGENTIC_SECURITY_DEEP_FN_LIMIT, default 5000). It
  // is the engine's strongest analysis and was previously gated off, so the default
  // scan ran pattern/structural-only. Precedence (highest first):
  //   --no-deep / AGENTIC_SECURITY_DEEP=0  → stays off (degrade to structural-only)
  //   --deep    / AGENTIC_SECURITY_DEEP=1  → stays on (even in CI? no — see engine gate)
  //   unset + not in CI                    → default ON here
  //   unset + in CI                        → left unset; the engine keeps deep off in CI
  //                                          unless AGENTIC_SECURITY_DEEP_IN_CI=1
  // The in-process test/bench harnesses call runScan() directly (not this CLI entry),
  // so they are unaffected and remain deterministic regression gates.
  if (args.flags['no-deep']) process.env.AGENTIC_SECURITY_DEEP = '0';
  else if (args.flags['deep']) process.env.AGENTIC_SECURITY_DEEP = '1';
  else if (process.env.AGENTIC_SECURITY_DEEP == null || process.env.AGENTIC_SECURITY_DEEP === '') {
    const inCi = !!(process.env.CI || process.env.GITHUB_ACTIONS || process.env.GITLAB_CI ||
                    process.env.BUILDKITE || process.env.CIRCLECI || process.env.JENKINS_URL);
    if (!inCi) process.env.AGENTIC_SECURITY_DEEP = '1';
  }

  // --pr [ref] : friendlier alias for --changed-since that auto-detects the PR
  // base ref (GitHub/GitLab/Buildkite/Bitbucket env vars) when no value is given.
  let changedSince = args.flags['changed-since'] || null;
  if (args.flags['pr']) {
    const pr = args.flags['pr'];
    changedSince = (typeof pr === 'string' && pr !== 'true') ? pr : (detectBaseline() || 'origin/main');
    process.stderr.write(`[pr-mode] scanning files changed since: ${changedSince}\n`);
  }

  // Finding Provenance (M0/M1) — translate --provenance/--no-provenance/etc.
  // into the env vars engine.js already reads. Must run before runScan()
  // below, same as the --deep/--no-deep wiring above.
  const _provFlags = parseProvenanceFlags(process.argv.slice(2));
  if (_provFlags.warning) console.error(`Warning: ${_provFlags.warning}`);
  if (_provFlags.disabled) process.env.AGENTIC_SECURITY_NO_PROVENANCE = '1';
  process.env.AGENTIC_SECURITY_PROVENANCE_MODE = _provFlags.mode;
  if (_provFlags.since) process.env.AGENTIC_SECURITY_PROVENANCE_SINCE = _provFlags.since;
  if (_provFlags.timeoutMs) process.env.AGENTIC_SECURITY_PROVENANCE_TIMEOUT_MS = String(_provFlags.timeoutMs);
  if (_provFlags.includeEmail) process.env.AGENTIC_SECURITY_INCLUDE_AUTHOR_EMAIL = '1';
  if (_provFlags.pseudonymize) process.env.AGENTIC_SECURITY_PSEUDONYMIZE_AUTHORS = '1';

  const { scan, meta } = await runScan(target, {
    changedSince,
    invocation: process.argv.slice(2),
    onProgress: scanProgressReporter(),
    ...(scopeFlags.active ? { gitScope: true, scope: scopeFlags.scope } : {}),
    ...(args.flags['haskell-source-map'] ? { haskellSourceMap: String(args.flags['haskell-source-map']) } : {}),
  });
  // The scan is over: stop the line's clock before anything below writes to the terminal.
  clearScanProgressLine();
  // Findings of rules with no measured true positive are left out of the default results (posture/review-tier.js).
  scan.hidePossible = !args.flags['include-possible'];
  // --require-provenance: flag (never fail) any finding whose provenance
  // isn't resolved, via scanHealth — deliberately independent of the
  // severity-based exit code computed by exitCodeFor() at the end of this
  // function. 'uncommitted' is a legitimate terminal status (the finding is
  // in a file with no git history yet), not an incomplete one.
  if (_provFlags.requireProvenance) {
    // ALL FOUR channels (scanner/CLAUDE.md: findings / secrets / supplyChain /
    // logicVulns). Checking only `scan.findings` made the flag report a clean
    // bill of provenance health for a scan whose SCA and secrets findings had
    // none — and report/index.js's normalizeFindings ships all four to the
    // user as findings, so "every finding" has to mean all four here too.
    const incomplete = [];
    for (const [channel, bucket] of [
      ['findings', scan.findings], ['secrets', scan.secrets],
      ['supplyChain', scan.supplyChain], ['logicVulns', scan.logicVulns],
    ]) {
      for (const f of (bucket || [])) {
        if (!f || typeof f !== 'object') continue;
        if (isProvenanceSatisfied(f.findingProvenance)) continue;   // resolved, or nothing to resolve (not-applicable)
        incomplete.push(f.id || f.stableId || `${channel}:${f.name || f.file || f.type || 'entry'}`);
      }
    }
    if (incomplete.length > 0) {
      // Written the way EVERY other scan-health signal is written — a sentence
      // in `conditions[]` plus a `complete` -> `partial` status demotion (see
      // pipeline/scan-health.js's applyFreshness, the same "patch it on from
      // bin/ after the engine already built scanHealth" pattern). The previous
      // version set a bespoke `scanHealth.provenanceIncomplete` key that NO
      // consumer reads: pipeline/assurance-mode.js and
      // posture/compliance-policy.js both read `status`/`conditions[]` only, so
      // --require-provenance changed no behaviour anywhere. The array is still
      // carried, for a consumer that wants the ids, but it is no longer the
      // only trace.
      const condition = `--require-provenance: ${incomplete.length} finding(s) have unresolved provenance`;
      scan.scanHealth = {
        ...(scan.scanHealth || {}),
        conditions: [...(Array.isArray(scan.scanHealth?.conditions) ? scan.scanHealth.conditions : []), condition],
        status: (scan.scanHealth?.status ?? 'complete') === 'complete' ? 'partial' : scan.scanHealth.status,
        provenanceIncomplete: incomplete,
      };
    }
  }

  // The BOM/attestation emitters stamp the producing engine's version into
  // their metadata; carry the real package version so it can never drift.
  if (meta && meta.engineVersion == null) meta.engineVersion = PKG_VERSION;
  clearScanProgressLine();

  const only = args.flags.only;
  if (only) {
    // Four channels exist (scanner/CLAUDE.md): findings (SAST), secrets,
    // supplyChain (SCA), logicVulns (business-logic). --only sast keeps
    // logicVulns (business-logic is source analysis, part of the SAST
    // pillar); --only sca/secrets must also clear it — it's neither SCA
    // nor secrets, and normalizeFindings()/exitCodeFor() both fold it in,
    // so leaving it meant a business-logic finding leaked into a
    // single-pillar scan's output AND its exit code.
    if (only === 'sast') { scan.secrets = []; scan.supplyChain = []; }
    if (only === 'sca')  { scan.findings = []; scan.secrets = []; scan.logicVulns = []; }
    if (only === 'secrets') { scan.findings = []; scan.supplyChain = []; scan.logicVulns = []; }
  }

  // --set-baseline: save current findings as baseline for future --since-baseline filtering
  const baselinePath = statePath(target || '.', 'baseline.json');
  if (args.flags['set-baseline']) {
    const { normalizeFindings } = await import('../src/report/index.js');
    const baselineIds = new Set(normalizeFindings(scan).map(f => f.stableId || f.id));
    // A supply-chain, secret or logic finding's normalised id includes its line, so an unrelated edit above it would make it
    // look new. Its own producer id (when it has one) does not, so both are recorded.
    for (const bucket of ['secrets', 'supplyChain', 'logicVulns']) for (const f of scan[bucket] || []) if (f && typeof f.id === 'string' && f.id.includes(':')) baselineIds.add(f.id);
    fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
    fs.writeFileSync(baselinePath, JSON.stringify({ ids: [...baselineIds], createdAt: new Date().toISOString(), count: baselineIds.size }, null, 2));
    process.stderr.write(`[baseline] saved ${baselineIds.size} findings as baseline\n`);
  }
  // --since-baseline: filter out findings that existed in the saved baseline
  if (args.flags['since-baseline'] && fs.existsSync(baselinePath)) {
    try {
      const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
      const baselineSet = new Set(baseline.ids || []);
      const before = scan.findings.length;
      scan.findings = (scan.findings || []).filter(f => !baselineSet.has(f.stableId || f.id));
      // The baseline is built from every bucket (findings, secrets, supply chain, logic), so it must be applied to every bucket:
      // filtering only `findings` left a baselined dependency or secret finding reappearing as "new" on every run.
      // Identity is the one the baseline was written with: the NORMALISED id (raw supply-chain entries carry a different one).
      const { normalizeFindings: _norm } = await import('../src/report/index.js');
      const _empty = { findings: [], secrets: [], supplyChain: [], logicVulns: [], suppressions: [], components: [], routes: [], filesScanned: 0 };
      for (const bucket of ['secrets', 'supplyChain', 'logicVulns']) {
        if (!Array.isArray(scan[bucket])) continue;
        scan[bucket] = scan[bucket].filter((f) => {
          if (!f) return true;
          let id = f.stableId || f.id;
          try { const n = _norm({ ..._empty, [bucket]: [f] })[0]; if (n) id = n.stableId || n.id; } catch { /* keep the raw identity */ }
          return !baselineSet.has(id) && !(typeof f.id === 'string' && f.id.includes(':') && baselineSet.has(f.id));
        });
      }
      process.stderr.write(`[baseline] filtered ${before - scan.findings.length} baseline findings, ${scan.findings.length} new\n`);
    } catch { /* baseline file unreadable, skip */ }
  }

  // R13 (PRD §5): --hide-proven-safe drops findings a flow proof discharged
  // (parameterizer on every path / sanitizer excludes metacharacters) for a
  // clean report. They are kept (demoted) by default so nothing is hidden silently.
  if (args.flags['hide-proven-safe']) {
    const before = (scan.findings || []).length;
    scan.findings = (scan.findings || []).filter(f => !f.provablySafe);
    process.stderr.write(`[proof] hid ${before - (scan.findings || []).length} provably-safe finding(s)\n`);
  }

  // R15 (PRD §5): --secret-history sweeps recent git history for secrets that
  // may have been removed from HEAD but remain recoverable from .git.
  if (args.flags['secret-history']) {
    try {
      const { sweepGitHistory } = await import('../src/posture/secret-history.js');
      const { scanCredentials } = await import('../src/secrets/index.js');
      const depth = parseInt(args.flags['history-depth'] || '50', 10);
      const hist = sweepGitHistory(targetAbs, scanCredentials, { maxCommits: depth });
      if (hist.length) {
        scan.secrets = [...(scan.secrets || []), ...hist];
        process.stderr.write(`[secret-history] ${hist.length} secret(s) found in the last ${depth} commits — rotate even if removed from HEAD\n`);
      } else {
        process.stderr.write(`[secret-history] no secrets found in the last ${depth} commits\n`);
      }
    } catch (e) { if (process.env.AGENTIC_SECURITY_DEBUG === '1') process.stderr.write(`[secret-history] ${e && e.message}\n`); }
  }

  // 0.9.0 Feat-18: --scorecard flag enables OSSF Scorecard enrichment
  if (args.flags['scorecard']) process.env.AGENTIC_SECURITY_SCORECARD = '1';

  // 0.6.0 Feat-1: --sca-reachable-only filters to only SCA findings where the vulnerable
  // function was confirmed reachable from a route handler.
  if (args.flags['sca-reachable-only']) {
    scan.supplyChain = (scan.supplyChain || []).filter(sc =>
      sc.functionReachable === 'reachable' || sc.functionReachable !== 'unreachable'
    );
  }

  // R4: Apply persona-appropriate suppressions BEFORE rendering.
  // R9: Apply rule overrides (severity remap, disable list).
  // R3: Compute effective confidence threshold for renderers.
  const confidenceMin = effectiveConfidence(profile, args);
  const effProfile = { ...profile, confidenceMin };
  // Apply suppressions to each findings bucket (findings/secrets/logicVulns/supplyChain).
  scan.findings    = applySuppressions(scan.findings    || [], targetAbs, profile);
  scan.secrets     = applySuppressions(scan.secrets     || [], targetAbs, profile);
  scan.logicVulns  = applySuppressions(scan.logicVulns  || [], targetAbs, profile);
  scan.supplyChain = applySuppressions(scan.supplyChain || [], targetAbs, profile);
  // Apply rule overrides (severity remaps + disable list).
  scan.findings    = applyOverrides(scan.findings    || [], targetAbs);
  scan.secrets     = applyOverrides(scan.secrets     || [], targetAbs);
  scan.logicVulns  = applyOverrides(scan.logicVulns  || [], targetAbs);
  // Coverage reduction belongs in the ARTIFACT, not only in a log line. A
  // `disable:` that takes effect otherwise produces findings that are simply
  // absent, which is indistinguishable from clean code to whoever reads the
  // report. Recorded whether the suppression was authorised or not — an
  // authorised one still hides results.
  try {
    const _sup = suppressionReport(targetAbs);
    if (_sup) {
      scan.suppressedRules = _sup;
      const _line = renderSuppressionSummary(_sup);
      if (_line) process.stderr.write(`⚠️  agentic-security: ${_line}\n`);
    }
  } catch { /* reporting must never fail a scan */ }
  // PRD FR 09: disposition view. Display only; stored buckets are not touched.
  { const ek = parseExcludeKinds(args.flags['exclude-kind']);
    if (ek.errors.length) { for (const e of ek.errors) process.stderr.write(`agentic-security scan: ${e}\n`); return 2; }
    const flt = {};
    for (const k of ['category', 'language', 'package', 'path', 'disposition']) if (args.flags[`view-${k}`]) flt[k] = String(args.flags[`view-${k}`]);
    if (args.flags['view-min-confidence'] !== undefined) flt.minConfidence = Number(args.flags['view-min-confidence']);
    scan.reportView = buildDispositionView(scan, { excludeKinds: ek.kinds, filters: flt }); }

  // Curated rule packs: --pack <name> (repeatable). Narrows findings to the
  // CWEs covered by the requested pack(s).
  const packArg = args.flags.pack;
  const packNames = packArg ? (Array.isArray(packArg) ? packArg : String(packArg).split(',')) : [];
  if (packNames.length) Object.assign(scan, applyPacks(scan, packNames));

  // Custom pattern-rule DSL — load .agentic-security/rules/*.yml and append findings.
  try {
    const { fileContents } = await import('../src/runScan.js').then(m => m.readTree(targetAbs));
    const customFindings = applyCustomRules(targetAbs, fileContents);
    if (customFindings.length) {
      scan.findings = [...(scan.findings || []), ...customFindings];
      if (process.stderr.isTTY) {
        process.stderr.write(`[custom-rules] +${customFindings.length} finding(s) from ${loadCustomRules(targetAbs).length} rule(s)\n`);
      }
    }
  } catch {}

  // FR-207: custom rule pack freshness. This is the one freshness leg that
  // cannot be computed inside engine.js -- the pattern-rule DSL only runs
  // here, after scan.scanHealth already exists -- so it's patched on via
  // the same applyFreshness() engine.js uses for the other four legs (see
  // that function's header comment in pipeline/scan-health.js).
  if (scan.scanHealth) {
    try {
      const { applyFreshness } = await import('../src/pipeline/scan-health.js');
      scan.scanHealth = applyFreshness(scan.scanHealth, { customRules: customRulesFreshness(targetAbs) });
    } catch {}
  }

  // EPSS exploit-prediction enrichment (skipped under --no-network / --deterministic).
  // Bumps severity on actively-exploited CVEs so they sort to the top.
  if (!args.flags['no-epss'] && !isDeterministic() && !noNet) {
    try { await enrichWithEPSS(scan); } catch {}
  }

  // Re-run risk-dollars now that both signals it needs are actually
  // available: EPSS (just enriched above — engine.js's own call ran before
  // this, so every finding's epssScore was still unset) and relevanceTier
  // (posture/relevance.js runs last inside runScan/engine.js, so it's
  // populated on `scan.findings` by the time we get here, but wasn't yet
  // when engine.js's own annotateRiskDollars call ran mid-pipeline).
  try {
    const { annotateRiskDollars } = await import('../src/posture/risk-dollars.js');
    annotateRiskDollars(targetAbs, scan.findings || []);
  } catch {}

  // Re-run composite risk for the same reason as annotateRiskDollars above:
  // engine.js's mid-pipeline annotateCompositeRisk calls ran before
  // enrichWithEPSS (just above) had a chance to set f.exploitedNow, so
  // every finding's 'exploited-now-floor:75' boost was computed against a
  // field that was always undefined at the time — an actively-exploited
  // CVE (EPSS percentile >= 0.95) never got its compositeRisk score raised.
  // annotateCompositeRisk is pure/idempotent (only sets compositeRisk*
  // fields, reads everything else), so re-running it here is safe.
  try {
    const { annotateCompositeRisk } = await import('../src/posture/composite-risk.js');
    annotateCompositeRisk(scan.findings || []);
    annotateCompositeRisk(scan.supplyChain || []);
  } catch {}

  // Blast-radius narrative — purely local, always safe to run.
  if (!args.flags['no-blast-radius']) {
    // `--org-profile <file>`: the operator's user count and industry. Without a profile no cost range is printed.
    try { enrichWithBlastRadius(scan, targetAbs, { profileFile: typeof args.flags['org-profile'] === 'string' ? path.resolve(args.flags['org-profile']) : null }); } catch {}
  }

  // v3 next-gen filter flags — operate on the production-aware composite
  // verdict. These run after every annotator so the verdict is final.
  if (args.flags['exposed-only']) {
    scan.findings = (scan.findings || []).filter(f => f.mitigationVerdict === 'exposed-in-prod' || !f.mitigationVerdict);
    scan.supplyChain = (scan.supplyChain || []).filter(f => f.mitigationVerdict === 'exposed-in-prod' || !f.mitigationVerdict);
  }
  if (args.flags['mitigated-only']) {
    scan.findings = (scan.findings || []).filter(f => f.mitigationVerdict === 'mitigated-in-prod');
    scan.supplyChain = (scan.supplyChain || []).filter(f => f.mitigationVerdict === 'mitigated-in-prod');
  }
  if (args.flags['unreachable-only']) {
    scan.findings = (scan.findings || []).filter(f => f.mitigationVerdict === 'unreachable-in-prod');
    scan.supplyChain = (scan.supplyChain || []).filter(f => f.mitigationVerdict === 'unreachable-in-prod');
  }
  // --persona <name> filter — keep only findings where the named persona
  // appears in the top-2 ranked personas for the finding.
  if (args.flags['persona']) {
    const want = String(args.flags['persona']);
    scan.findings = (scan.findings || []).filter(f =>
      Array.isArray(f.personaTopTwo) && f.personaTopTwo.includes(want)
    );
  }

  // Deterministic post-process: stable-sort findings + zero out timing.
  if (isDeterministic()) makeDeterministic(scan, meta);

  // R4 — determinism as a contract. Bind the PUBLISHED finding set (the same
  // normalization every report format emits) to the engine version, ruleset
  // version and bundle hash that produced it, via an order-independent digest.
  // Runs after every filter above so it attests what actually ships. Metadata
  // only — a failure here must never fail a scan.
  try {
    const { computeRunAttestation } = await import('../src/posture/attestation.js');
    const { keyProvenance } = await import('../src/posture/integrity.js');
    const { effectiveVersion } = await import('../src/posture/ruleset-version.js');
    scan.attestation = computeRunAttestation({
      findings: normalizeFindings(scan),
      engineVersion: PKG_VERSION,
      rulesetVersion: effectiveVersion(targetAbs).version,
      bundleSha: _bundleSha(),
      root: targetAbs,
      sign: true,
    });
    // P1-3 — a signature is only as meaningful as the key behind it.
    // `env` means whoever set the environment could have signed this;
    // `ephemeral` means the key could not be persisted, so this signature will
    // never verify on any later run. Neither is inferable from the digest.
    if (scan.attestation) scan.attestation.keyProvenance = keyProvenance();
  } catch { /* attestation is metadata; never fail a scan over it */ }

  // R2: Always emit machine-readable artifacts to .agentic-security/.
  await writeMachineOutput(targetAbs, scan, meta, profile, args);

  const includeSuppressed = !!args.flags['include-suppressed'];
  let body;
  // A JSON document (the scan report, SARIF, OSCAL, STIX, the SBOM, VEX, PBOM and AI-BOM formats) is written as it is serialised (review
  // M08), never held as one string; `body` stays null for it.
  let jsonReport = null;
  // COV-03: two independent decisions. The severity decision is the exit code the findings alone give; the completeness decision can only
  // raise it (to 2) and `--allow-incomplete` restores the severity code. Recorded on the scan before any report is rendered, so the JSON
  // artifact, the first screen and the process exit code state the same thing.
  const _decisions = combineDecisions({ severityCode: exitCodeFor(scan), completeness: scan.scanHealth && scan.scanHealth.completeness, allowIncomplete: !!args.flags['allow-incomplete'] });
  scan.decisions = _decisions;
  if (format === 'json') jsonReport = toJSON(scan, meta, { includeSuppressed });
  else if (format === 'md' || format === 'markdown') body = toMarkdown(scan, meta);
  else if (format === 'sarif') jsonReport = toSARIF(scan, meta);
  // OSCAL assessment-results. Observations and risks only, never findings — an
  // OSCAL finding is a statement about a control, and a source scan reviews no
  // control catalog. See src/report/oscal.js.
  else if (format === 'oscal') jsonReport = toOSCAL(scan, meta);
  else if (format === 'stix') jsonReport = toSTIX(scan, meta);
  else if (format === 'junit') body = toJUnit(scan, meta);
  else if (format === 'csv')   body = toCSV(scan);
  else if (format === 'html') body = toHTML(scan, meta);
  else if (format === 'cyclonedx' || format === 'sbom') jsonReport = toCycloneDX(scan, meta);
  else if (format === 'spdx')                            jsonReport = toSPDX(scan, meta);
  else if (format === 'vex' || format === 'openvex')     jsonReport = toVex(scan, meta);
  else if (format === 'pbom')                            jsonReport = toPBOM(scan.fc || {}, meta, { languageBuild: (await import('../src/language/bom.js')).languagePbom({ ...(scan.fc || {}), ...(scan.depFileContents || {}) }) });
  else if (format === 'aibom')                           jsonReport = buildAIBOM(scan, scan.fc || {}, { ...meta, manifests: scan.depFileContents || {} });
  else if (format === 'mlbom')                           jsonReport = toCycloneDXMLBOM(buildAIBOM(scan, scan.fc || {}, { ...meta, manifests: scan.depFileContents || {} }), meta);
  else if (format === 'aibom-md')                        body = aibomToMarkdown(buildAIBOM(scan, scan.fc || {}, { ...meta, manifests: scan.depFileContents || {} }));
  else if (format === 'ship')  body = toShipVerdict(scan, { profile: effProfile });
  else if (format === 'pro')   body = toProTable(scan, { profile: effProfile, columns: args.flags.columns });
  else if (format === 'cli')   body = toCLIByProfile(scan, { profile: effProfile, columns: args.flags.columns, verbose });
  else body = toSummary(scan);
  // The human formats say how many findings the possible tier holds (the machine formats carry them in full).
  if (!format || ['ship', 'pro', 'cli', 'summary', 'md', 'markdown'].includes(format)) { const _pl = possibleTierLine(scan); if (_pl) body += '\n\n  ' + _pl + '\n'; }

  // --firehose: the verdict/summary views don't list findings — append the full
  // per-finding list (with inline why-it-matters / how-it-fires / fix depth) so
  // "Show ALL findings" actually shows them. Add --verbose for full narration + code.
  if (args.flags.firehose && (!format || format === 'ship' || format === 'summary')) {
    // `provenance` reuses --verbose rather than adding a seventh provenance
    // flag: --verbose already means "print the extra per-finding narration"
    // (explainParts's why/how/fix bodies), and the provenance block is exactly
    // that kind of detail. Before this, explainProvenance()/toCLI's
    // `{provenance}` option had NO production caller at all — it was reachable
    // only from its own unit test, so a feature that was built, reviewed and
    // shipped could never be seen by a user.
    //
    // Gated on provenance actually having run, too: with --no-provenance (or
    // AGENTIC_SECURITY_NO_PROVENANCE=1) every finding carries a `not_available`
    // record, and printing five lines of "we did not look" per finding is noise
    // the operator explicitly opted out of.
    const provenanceOn = !_provFlags.disabled && process.env.AGENTIC_SECURITY_NO_PROVENANCE !== '1';
    body += '\n\n' + toCLI(scan, { verbose, provenance: verbose && provenanceOn });
  }

  // v3 next-gen — supplementary blocks for human-readable formats. These
  // are append-only and do not change the verdict / exit code. The blocks
  // are only meaningful when v3 annotators have run (default scan path).
  if (format === 'cli' || format === 'ship' || format === 'pro' || format === 'md' || format === 'markdown') {
    body += renderV3Blocks(scan, args.flags);
  }

  if (jsonReport) {
    if (output) _writeJsonFile(output, jsonReport);
    else for (const b of _jsonBatches(jsonReport, { suffix: '\n' })) writeStdout(b);
    jsonReport = null;
  } else if (output) await fsp.writeFile(output, body);
  else writeStdout(body + '\n');

  // Persist last scan for /security-fix and /security-report
  const { isSafeStateDir: _isSafeStateDir, stateWritesEnabled: _writesOnScan } = await import('../src/posture/state-dir.js');
  const stateDirPath = stateDir(path.resolve(target));
  // S7 (Stage-0 audit): declared here, not with `const` inside the `if`
  // below — it used to be block-scoped there while recordScan() further
  // down referenced it unconditionally, throwing a ReferenceError on every
  // single scan (silently swallowed by that call's empty catch{}). streak.json
  // — grades, streak days, achievements — never actually persisted through
  // the real CLI as a result, reproduced live before this fix.
  let persistedScan = null;
  if (_writesOnScan() && _isSafeStateDir(stateDirPath)) {
    await fsp.mkdir(stateDirPath, { recursive: true });
    persistedScan = toJSON(scan, meta);
    // Sub-project E, increment 5: the lineage graph gets its OWN artifact
    // file (below), never duplicated inside last-scan.json — a
    // DataFlowGraph v1 document is a separate, potentially large artifact,
    // and embedding it a second time here would bloat the file every other
    // consumer of last-scan.json already reads in full.
    delete persistedScan.lineageGraph;
    // #10 — MTTR: stamp firstSeenAt/lastSeenAt/ageDays from the PREVIOUS scan so
    // every finding carries an age, SLA breaches can be surfaced, and the fix
    // loop can report time-to-clean. Best-effort; skipped under --deterministic
    // so deterministic state stays byte-identical run-to-run.
    if (!args.flags.deterministic) {
      try {
        const { stampFindingTimestamps, buildBaselineMap, renderSlaSummary, fingerprintFinding, computeMTTR } = await import('../src/posture/mttr.js');
        let baselineMap = new Map();
        let prevAll = [];
        try {
          const prev = JSON.parse(await fsp.readFile(path.join(stateDirPath, 'last-scan.json'), 'utf8'));
          baselineMap = buildBaselineMap(prev);
          // The previous scan's own findings already carry firstSeenAt/lastSeenAt
          // from ITS baseline lookup — exactly the shape computeMTTR needs for
          // whichever of them are no longer present now (i.e. were fixed).
          prevAll = [
            ...(prev?.findings || []), ...(prev?.secrets || []),
            ...(prev?.supplyChain || []).filter(s => s.type === 'vulnerable_dep'),
          ];
        } catch { /* first run — empty baseline, everything is firstSeen now */ }
        const now = Date.now();
        stampFindingTimestamps(persistedScan.findings || [], baselineMap, now);
        stampFindingTimestamps(persistedScan.secrets || [], baselineMap, now);
        stampFindingTimestamps((persistedScan.supplyChain || []).filter(s => s.type === 'vulnerable_dep'), baselineMap, now);
        // #10 — MTTR: which of the previous scan's findings are no longer
        // present now (fixed), and how long each took. computeMTTR itself was
        // fully built and tested but had never had a real caller — the module's
        // own comment calls it "true MTTR," distinct from the open-backlog
        // median-age proxy renderSlaSummary already surfaces below.
        const currentFps = new Set([
          ...(persistedScan.findings || []), ...(persistedScan.secrets || []),
          ...(persistedScan.supplyChain || []).filter(s => s.type === 'vulnerable_dep'),
        ].map(fingerprintFinding));
        const removed = prevAll.filter(f => !currentFps.has(fingerprintFinding(f)));
        persistedScan.mttr = computeMTTR(removed);
        // Surface the SLA-breach line on human-readable formats (not JSON/CI pipes).
        const isJson = isMachineFormat(format);
        if (!isJson) {
          const sla = renderSlaSummary(persistedScan.findings || []);
          if (sla) process.stderr.write(`⏰ agentic-security: ${sla}\n`);
          if (persistedScan.mttr.count > 0) {
            process.stderr.write(`✅ agentic-security: ${persistedScan.mttr.count} finding(s) fixed since last scan, median ${Math.round(persistedScan.mttr.medianDays)}d to remediate\n`);
          }
        }
      } catch (e) {
        // MTTR is best-effort — never block a scan write. But a silent catch
        // here previously hid a real, deterministic CI-only failure (the
        // mttr field went missing on every hosted-CI run, never locally, and
        // nothing explained why) for long enough that it shipped several
        // releases undiagnosed. Surface it — never fail the scan on it.
        if (process.env.AGENTIC_SECURITY_MTTR_DEBUG === '1' || process.env.CI || process.env.GITHUB_ACTIONS) {
          process.stderr.write(`agentic-security: MTTR computation failed (best-effort, scan unaffected): ${(e && e.stack) || e}\n`);
        }
      }

      // R5 — report the observed time-to-validated-fix distribution from the
      // fix attempts recorded by `verifyFix`. This is measurement, not
      // estimation: it says nothing until fixes have actually been verified in
      // this project, and it prints nothing when there is nothing measured.
      // Skipped under --deterministic for the same reason MTTR is: the
      // durations are wall-clock and would break byte-identical state.
      try {
        const { fixDurationReport, renderFixDurationSummary } = await import('../src/posture/fix-metrics.js');
        const fixMetrics = fixDurationReport(path.resolve(target));
        if (fixMetrics.attempts > 0) {
          persistedScan.fixMetrics = fixMetrics;
          const isJsonFmt = isMachineFormat(format);
          const line = renderFixDurationSummary(fixMetrics);
          if (!isJsonFmt && line) process.stderr.write(`🔧 agentic-security: ${line}\n`);
        }
      } catch { /* fix metrics are best-effort — never block a scan write */ }
    }
    // #22 — live-secret validation (opt-in, offline-degrading). Label each
    // detected secret live | dead | unknown via a read-only provider "whoami".
    // "This key is LIVE and was committed N commits ago" is the P0 that matters.
    if (args.flags['validate-secrets'] || process.env.AGENTIC_SECURITY_VALIDATE_SECRETS === '1') {
      try {
        const { checkSecretLive } = await import('../src/posture/secret-live-check.js');
        let live = 0;
        for (const s of (persistedScan.secrets || [])) {
          const { verdict, provider } = await checkSecretLive(s);
          s.liveVerdict = verdict;
          if (provider) s.liveProvider = provider;
          if (verdict === 'live') live++;
        }
        if (live > 0) process.stderr.write(`🔴 agentic-security: ${live} LIVE secret(s) validated — rotate immediately (even if already removed from HEAD).\n`);
      } catch { /* best-effort, offline-degrading — never block a scan */ }
    }
    // Written as it is serialised and signed over the same bytes (review M08): the signature is the HMAC of the file's text, as before.
    const lastScanMac = _lastScanHmac();
    const lastScanWritten = await _writeStateJsonNoFollow(path.join(stateDirPath, 'last-scan.json'), persistedScan, { hmac: lastScanMac });
    try {
      if (lastScanWritten) await _writeStateNoFollow(path.join(stateDirPath, 'last-scan.json.sig'), lastScanMac.digest('hex'));
    } catch { /* non-fatal — sig file is best-effort */ }
    // X-016: Haskell/Nix analysis metadata and BOM as registered, signed artifacts. Written only when the scan has
    // Haskell or Nix content, so every other project's state directory is unchanged.
    try {
      const { persistLanguageArtifacts } = await import('../src/language/state-artifacts.js');
      persistLanguageArtifacts(path.resolve(target), { ...scan, scanHealth: persistedScan.scanHealth || scan.scanHealth });
    } catch { /* non-fatal: metadata artifacts never block a scan */ }
    // Sub-project E, increment 5: persist the lineage graph as its own
    // artifact, mirroring last-scan.json's own write+sign pattern exactly
    // — signLastScan/verifyLastScan are fully generic (an arbitrary string
    // body + an explicit sig-file path, no filename baked in), confirmed by
    // reading posture/integrity.js directly, so no new signing mechanism
    // is introduced. Written only when a graph actually exists — an
    // ordinary scan (AGENTIC_SECURITY_LINEAGE_DEEP unset) writes nothing
    // new here at all.
    if (scan.lineageGraph) {
      try {
        const lineageBody = JSON.stringify(scan.lineageGraph, null, 2);
        await _writeStateNoFollow(path.join(stateDirPath, 'lineage-graph.json'), lineageBody);
        try {
          await _writeStateNoFollow(path.join(stateDirPath, 'lineage-graph.json.sig'), _signLastScan(lineageBody));
        } catch { /* non-fatal — sig file is best-effort, same precedent as last-scan.json.sig above */ }
      } catch { /* non-fatal — the lineage artifact write is best-effort and must never block a scan */ }
      // M4 deliverable #8 (FR-503 §14, DFG-022, sub-project 8a): ADDITIVELY
      // persist the SAME graph into the commit-keyed snapshot history
      // (.agentic-security/lineage-snapshots/<HEAD>.json), never replacing
      // the single-current-graph artifact written just above. Best-effort,
      // same precedent as the write above — a snapshot-history failure must
      // never block a scan.
      try {
        persistGraphSnapshot(scan.lineageGraph, targetAbs);
      } catch { /* non-fatal — snapshot history is best-effort and must never block a scan */ }
    }
  } else {
    if (process.env.AGENTIC_SECURITY_DEBUG === '1') process.stderr.write(`[agentic-security] refusing to write state at ${stateDirPath} — no project marker in ${path.resolve(target)}\n`);
  }

  // 0.14.0 — update streak / achievements after every full scan. Suppress
  // streak side effects when the user only wants raw JSON output (CI piping).
  // Gated on `persistedScan !== null` (i.e. the same _writesOnScan() &&
  // _isSafeStateDir() condition above) — recordScan()'s own isSafeStateDir
  // check alone does not know about --no-state / AGENTIC_SECURITY_NO_STATE,
  // so without this a "read-only, mutates nothing" scan would still write
  // streak.json. This was accidentally masked before the persistedScan
  // scoping fix (recordScan was never reached at all, for the wrong reason);
  // fixing that reachability bug required adding this guard explicitly.
  try {
    const streak = persistedScan !== null ? recordScan(stateDirPath, persistedScan) : null;
    // Print celebration / streak line to stderr so it doesn't pollute --format json
    if (streak && process.stderr.isTTY && !isMachineFormat(format)) {
      const delta = formatGradeDelta(streak);
      const line = formatStreakLine(streak);
      if (delta) process.stderr.write('\n' + delta + '\n');
      if (line) process.stderr.write('🛡️  ' + line + '\n');
    }
  } catch {}

  if (!_decisions.completeness.ok) {
    process.stderr.write(`[scan] Scan incomplete: ${_decisions.completeness.reason}\n` + (_decisions.completeness.enforced
      ? `[scan] exit code ${_decisions.exitCode} (severity decision alone: ${_decisions.severity.exitCode}). Pass --allow-incomplete to exit with the severity code.\n`
      : `[scan] --allow-incomplete: exit code ${_decisions.exitCode} is the severity decision alone.\n`));
  }
  return _decisions.exitCode;
}

// /scan-all — vibecoder one-screen verdict (internal CLI subcommand: `ship`).
//
// Always returns shell exit 0 for a valid verdict (clean, low, high, or
// critical findings). Only a real engine error (exit 4) propagates. The
// slash-command UX surfaces "Not safe to deploy" as the answer the user
// asked for — it's information, not a process failure. CI consumers
// needing severity-based gating should use the `ci` subcommand which has
// explicit `--fail-on` policy control.
async function cmdShip(args) {
  const target = args._[1] || '.';
  args.flags.format = 'ship';
  const code = await cmdScan(args);
  return code >= 4 ? code : 0;
}

// Detect the PR base ref from common CI environment variables. Returns null
// if no CI baseline ref is in scope. The CLI --baseline flag takes precedence.
function detectBaseline() {
  return process.env.GITHUB_BASE_REF
    || process.env.CI_MERGE_REQUEST_TARGET_BRANCH_NAME    // GitLab
    || process.env.BUILDKITE_PULL_REQUEST_BASE_BRANCH     // Buildkite
    || process.env.BITBUCKET_PR_DESTINATION_BRANCH        // Bitbucket
    || null;
}

// Translate a scan exit code (0..3) and a --fail-on threshold into a CI exit code.
// Returns 0 (pass) or 1 (fail).
function ciExitCode(scanExitCode, failOn) {
  switch (failOn) {
    case 'none':                       return 0;
    case 'critical': default:          return scanExitCode >= 3 ? 1 : 0;
    case 'high':                       return scanExitCode >= 2 ? 1 : 0;
    case 'medium':
    case 'low':                        return scanExitCode >= 1 ? 1 : 0;
  }
}

// `agentic-security ci [path] [--baseline <ref>] [--fail-on <sev>]`
// Single-shot CI command: auto-detects PR base ref, runs a baseline-aware scan,
// writes findings.{sarif,junit.xml,json} to .agentic-security/, and exits per
// the --fail-on policy.
async function cmdCi(args) {
  const target = args._[1] || '.';
  const targetAbs = path.resolve(target);
  const failOn = args.flags['fail-on'] || 'critical';
  const baseline = args.flags.baseline || detectBaseline();

  if (baseline) process.stderr.write(`[ci] baseline: ${baseline}\n`);
  else          process.stderr.write(`[ci] full scan (no baseline ref detected)\n`);
  _warnParentFolderInstall('[ci]');

  // One analysis profile for strict assurance, wherever it runs. Deep (interprocedural) analysis is on by default for a local
  // scan and off by default in CI; under `--assurance strict` it is on in both unless the operator switched it off, in which
  // case the assurance gate below fails and names the missing leg. Other modes keep the CI default.
  if (String(args.flags.assurance || '').toLowerCase() === 'strict' && !args.flags['no-deep'] && process.env.AGENTIC_SECURITY_DEEP !== '0') {
    process.env.AGENTIC_SECURITY_DEEP = '1';
    if (process.env.AGENTIC_SECURITY_DEEP_IN_CI == null || process.env.AGENTIC_SECURITY_DEEP_IN_CI === '') process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
  } else if (args.flags['no-deep']) process.env.AGENTIC_SECURITY_DEEP = '0';
  else if (args.flags.deep) process.env.AGENTIC_SECURITY_DEEP = '1';
  const profile = loadPersonaProfile(targetAbs, args);
  const { scan, meta } = await runScan(target, { changedSince: baseline || null, onProgress: scanProgressReporter() });
  // Findings of rules with no measured true positive are left out of the default results (posture/review-tier.js).
  scan.hidePossible = !args.flags['include-possible'];
  clearScanProgressLine();

  // Apply suppressions + overrides + packs, mirroring cmdScan's pipeline.
  scan.findings    = applySuppressions(scan.findings    || [], targetAbs, profile);
  scan.secrets     = applySuppressions(scan.secrets     || [], targetAbs, profile);
  scan.logicVulns  = applySuppressions(scan.logicVulns  || [], targetAbs, profile);
  scan.supplyChain = applySuppressions(scan.supplyChain || [], targetAbs, profile);
  scan.findings    = applyOverrides(scan.findings    || [], targetAbs);
  scan.secrets     = applyOverrides(scan.secrets     || [], targetAbs);
  scan.logicVulns  = applyOverrides(scan.logicVulns  || [], targetAbs);
  const packArg = args.flags.pack;
  const packNames = packArg ? (Array.isArray(packArg) ? packArg : String(packArg).split(',')) : [];
  if (packNames.length) Object.assign(scan, applyPacks(scan, packNames));

  // R4 — same run attestation cmdScan attaches, computed here too so
  // findings.json (the actual CI evidence artifact) carries the same
  // tamper-evidence digest 'agentic-security scan' does, rather than
  // always shipping attestation: null. Runs after every filter above, so
  // it attests what actually ships. Metadata only — never fails the scan.
  try {
    const { computeRunAttestation } = await import('../src/posture/attestation.js');
    const { keyProvenance } = await import('../src/posture/integrity.js');
    const { effectiveVersion } = await import('../src/posture/ruleset-version.js');
    scan.attestation = computeRunAttestation({
      findings: normalizeFindings(scan),
      engineVersion: PKG_VERSION,
      rulesetVersion: effectiveVersion(targetAbs).version,
      bundleSha: _bundleSha(),
      root: targetAbs,
      sign: true,
    });
    if (scan.attestation) scan.attestation.keyProvenance = keyProvenance();
  } catch { /* attestation is metadata; never fail a scan over it */ }

  // Persist the three CI artifacts — but a refusal to write must NEVER skip
  // the --fail-on evaluation below. S1 (Stage-0 audit, 2026): this used to be
  // a bare `return;` inside the write-guard, so `cmdCi` returned `undefined`
  // and `process.exit(await cmdCi(args))` became `process.exit(undefined)`,
  // which Node treats as exit 0 — a CI pipeline reading only $? would see a
  // passing build whose findings were never evaluated against --fail-on at
  // all. The write and the gate are orthogonal: "we couldn't persist
  // artifacts" is not evidence about "the scan is clean."
  const scanCode = exitCodeFor(scan);
  // COV-03: the severity decision (`--fail-on` over the findings) and the completeness decision are separate. Both are recorded on the
  // scan before the artifacts are written, and both are printed.
  const _ciDecisions = combineDecisions({
    severityCode: ciExitCode(scanCode, failOn),
    severityReason: ciExitCode(scanCode, failOn) ? `findings at or above --fail-on ${failOn} (scan exit ${scanCode})` : `no finding at or above --fail-on ${failOn}`,
    completeness: scan.scanHealth && scan.scanHealth.completeness, allowIncomplete: !!args.flags['allow-incomplete'],
  });
  scan.decisions = _ciDecisions;
  const stateDirPath = stateDir(targetAbs);
  const { isSafeStateDir: _isSafeCi, stateWritesEnabled: _writesOnCi } = await import('../src/posture/state-dir.js');
  const _canWriteCi = _writesOnCi() && _isSafeCi(stateDirPath);
  if (!_canWriteCi) {
    if (process.env.AGENTIC_SECURITY_DEBUG === '1') process.stderr.write(`[agentic-security] refusing to write CI artifacts at ${stateDirPath} — no project marker\n`);
  } else {
    await fsp.mkdir(stateDirPath, { recursive: true });
    await _writeStateJsonNoFollow(path.join(stateDirPath, 'findings.json'), toJSON(scan, meta));
    await _writeStateJsonNoFollow(path.join(stateDirPath, 'findings.sarif'), toSARIF(scan, meta));
    await _writeStateNoFollow(path.join(stateDirPath, 'findings.junit.xml'),
      toJUnit(scan, meta));
  }

  const findings = normalizeFindings(scan);
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) sev[f.severity] = (sev[f.severity] || 0) + 1;
  // FR-206: "reports show both finding count and scan-health status." A
  // 0-finding scan-exit is not the same claim as "the scan actually
  // finished cleanly" — an annotator error, a file timeout, or a skipped
  // analyzer already demotes scan.scanHealth.status to 'partial'
  // (scan-health.js), but until this line nothing in `ci`'s own printed
  // report ever surfaced it, so a broken analyzer could pass CI silently.
  // This is a REPORT fix, not a gate-policy change: whether an incomplete
  // scan should itself FAIL the build regardless of --fail-on is FR-204's
  // job (assurance modes advisory/standard/strict), not yet implemented —
  // deliberately not conflated with this fix.
  const _health = scan.scanHealth;
  const _healthLine = (_health && _health.status && _health.status !== 'complete')
    ? `[ci] ⚠ scan-health=${_health.status} — ${(_health.conditions || [])[0] || 'analysis did not complete cleanly'}${(_health.conditions || []).length > 1 ? ` (+${_health.conditions.length - 1} more)` : ''}\n`
    : `[ci] scan-health=${_health && _health.status ? _health.status : 'unknown'}\n`;
  process.stderr.write(
    `[ci] ${findings.length} findings — ${sev.critical} critical · ${sev.high} high · ${sev.medium} medium · ${sev.low} low · ${sev.info} info\n` +
    (possibleTierLine(scan) ? `[ci] ${possibleTierLine(scan)}\n` : '') +
    _healthLine +
    (_canWriteCi
      ? `[ci] artifacts: .agentic-security/findings.{json,sarif,junit.xml}\n`
      : `[ci] artifacts: NOT written (state writes refused — set AGENTIC_SECURITY_DEBUG=1 for the reason)\n`) +
    `[ci] fail-on=${failOn}  scan-exit=${scanCode}\n` +
    `[ci] severity decision: ${_ciDecisions.severity.ok ? 'pass' : 'FAIL'} (${_ciDecisions.severity.reason})\n` +
    `[ci] completeness decision: ${_ciDecisions.completeness.ok ? 'pass' : (_ciDecisions.completeness.enforced ? 'FAIL' : 'incomplete, allowed by --allow-incomplete')}${_ciDecisions.completeness.reason ? ` (Scan incomplete: ${_ciDecisions.completeness.reason})` : ''}\n`
  );
  // FR-SDLC-9: when --policy <file.rego> is supplied, evaluate against the
  // findings and fail the gate if the policy denies anything. Policy runs
  // ALONGSIDE the --fail-on threshold; either gate can fail the build.
  const policyFile = args.flags.policy;
  if (policyFile) {
    const { evaluatePolicy } = await import('../src/posture/policy-gate.js');
    const r = evaluatePolicy(path.resolve(policyFile), findings);
    if (!r.ok) {
      console.error(`[ci] policy gate error: ${r.reason || 'unknown'}`);
      return 1;
    }
    if (r.denials.length) {
      console.error(`[ci] policy gate FAILED (${r.runner}, ${r.denials.length} denial(s)):`);
      for (const d of r.denials.slice(0, 20)) console.error(`  - ${d}`);
      return 1;
    }
    process.stderr.write(`[ci] policy gate PASSED (${r.runner}, 0 denials)\n`);
  }
  // FR-204: assurance modes. Runs ALONGSIDE --fail-on and --policy, same
  // precedent as FR-SDLC-9's policy gate above — any of the three can fail
  // the build independently. `standard` (the default) never fails here;
  // `strict` fails the build when the scan itself was not fully complete,
  // regardless of how few/no findings resulted from the incomplete run.
  const { evaluateAssuranceMode, ASSURANCE_MODES, DEFAULT_ASSURANCE_MODE } = await import('../src/pipeline/assurance-mode.js');
  const assuranceMode = args.flags.assurance || DEFAULT_ASSURANCE_MODE;
  if (!ASSURANCE_MODES.includes(assuranceMode)) {
    console.error(`[ci] --assurance must be one of: ${ASSURANCE_MODES.join('|')} (got '${assuranceMode}')`);
    return 1;
  }
  const assuranceVerdict = evaluateAssuranceMode(assuranceMode, scan.scanHealth, findings);
  if (!assuranceVerdict.ok) {
    console.error(`[ci] assurance gate FAILED (mode=${assuranceMode}): ${assuranceVerdict.reason}`);
    return 1;
  }
  // Strict assurance fails on an incomplete scan whether or not --allow-incomplete was passed: that flag relaxes the default exit code, not strict.
  if (assuranceMode === 'strict' && !_ciDecisions.completeness.ok) {
    console.error(`[ci] assurance gate FAILED (mode=strict): Scan incomplete: ${_ciDecisions.completeness.reason}`);
    return 1;
  }
  if (assuranceMode === 'strict') process.stderr.write(`[ci] assurance gate PASSED (mode=strict)\n`);
  // R24 (PRD §5): PR-native net-new gate. With --fail-on-new and a baseline
  // ref, block ONLY on findings this PR INTRODUCED (vs the base ref), never on
  // the pre-existing backlog — the posture teams actually leave enabled.
  if (args.flags['fail-on-new']) {
    const baseRef = baseline;
    if (!baseRef) {
      process.stderr.write('[ci] --fail-on-new requires a baseline ref (--baseline <ref> or a CI base-branch env var)\n');
      return 1;
    }
    try {
      const { computePrDelta, netNewGate } = await import('../src/pr-delta.js');
      const delta = await computePrDelta(target, { baseRef });
      const gate = netNewGate(delta, failOn, { includePossible: !!args.flags['include-possible'] });
      process.stderr.write(
        `[ci] net-new vs ${baseRef}: +${delta.introduced.length} introduced · -${delta.resolved.length} resolved · ${delta.persistent.length} pre-existing (not gated)\n` +
        `[ci] net-new gate fail-on=${failOn} → ${gate.fail ? 'FAIL' : 'pass'}${gate.blocked.length ? ' (' + gate.blocked.length + ' blocking)' : ''}\n`);
      for (const f of gate.blocked.slice(0, 20)) process.stderr.write(`  + [${(f.severity || '').toUpperCase()}] ${f.vuln || f.type} ${f.file}:${f.line}\n`);
      return gate.fail ? 1 : (_ciDecisions.completeness.enforced ? _ciDecisions.exitCode : 0);
    } catch (e) {
      process.stderr.write(`[ci] net-new gate error: ${(e && e.message) || e} — falling back to full --fail-on gate\n`);
      // Fall through to the full gate rather than passing silently.
    }
  }
  // The completeness decision raises the exit code to 2 and never lowers a failing severity decision. (The policy, assurance and net-new
  // gates above return on their own failure; a pass from the net-new gate is the one early return that the completeness decision still applies to.)
  return _ciDecisions.exitCode;
}

// /accept --finding <id> --reason "..."  (vibecoder soft 30-day suppression)
async function cmdAccept(args) {
  const target = path.resolve(args._[1] || '.');
  const id = args.flags.finding;
  if (!id) { console.error('--finding <id> required'); return 4; }
  const reason = args.flags.reason || 'vibecoded for now';
  const lastScanPath = statePath(target, 'findings.json');
  if (!fs.existsSync(lastScanPath)) { console.error('No prior scan found. Run `agentic-security scan` first.'); return 4; }
  const last = JSON.parse(await fsp.readFile(lastScanPath, 'utf8'));
  const f = (last.findings || []).find(x => x.id === id) || (last.possibleFindings || []).find(x => x.id === id);
  if (!f) { console.error(`Finding ${id} not found.`); return 4; }
  // Disallow accepting criticals without explicit flag.
  if (f.severity === 'critical' && !args.flags['accept-critical']) {
    console.error('Cannot soft-accept a CRITICAL finding without --accept-critical.');
    return 4;
  }
  const expires = addSoftAcceptance(target, f, reason);
  console.log(`✓ Accepted finding ${id} until ${expires}.`);
  console.log(`  ${ATTRIBUTION}`);
  return 0;
}

// /profile set <name> | /profile show
async function cmdProfile(args) {
  const target = path.resolve(args._[2] || '.');
  const sub = args._[1];
  if (sub === 'show') {
    const p = loadProfile(target);
    console.log(`Profile: ${p.profile}`);
    console.log(`  confidence threshold: ${p.confidenceMin}`);
    console.log(`  taxonomy visible:     ${p.showTaxonomy}`);
    console.log(`  suppression schema:   ${p.suppression}`);
    console.log(`  machine output:       ${p.machineOutput ? 'always' : 'on-request'}`);
    console.log(`  ${ATTRIBUTION}`);
    return 0;
  }
  if (sub === 'set') {
    const name = args._[2];
    if (name !== 'vibecoder' && name !== 'pro') {
      console.error('profile set <vibecoder|pro>'); return 4;
    }
    const next = saveProfile(target, { profile: name });
    console.log(`✓ Profile set to: ${next.profile}`);
    return 0;
  }
  if (sub === 'detect') {
    const detected = detectProfile(target);
    console.log(`Detected profile: ${detected}`);
    return 0;
  }
  console.error('profile show | profile set <vibecoder|pro> | profile detect');
  return 4;
}

// /triage list | assign | transition | trend
async function cmdTriage(args) {
  const target = path.resolve(args._[args._.length - 1] && !args._[args._.length - 1].startsWith('--') ? args._[args._.length - 1] : '.');
  const sub = args._[1];
  // ollama-offline-prd.md §34 — `triage --explain <finding-id>` is read-only
  // narrative generation, not triage's own assign/transition/lock state
  // machine, so it doesn't need the pro-tier gate below (and is checked
  // before it for exactly that reason).
  if (args.flags.explain) {
    const id = String(args.flags.explain);
    const lastScanPath = statePath(target, 'last-scan.json');
    if (!fs.existsSync(lastScanPath)) { console.error('No prior scan found. Run `agentic-security scan` first.'); return 4; }
    const last = JSON.parse(await fsp.readFile(lastScanPath, 'utf8'));
    const f = (last.findings || []).find(x => x.id === id) || (last.possibleFindings || []).find(x => x.id === id) || (last.secrets || []).find(x => x.id === id);
    if (!f) { console.error(`Finding ${id} not found in last scan.`); return 4; }
    console.log('Deterministic evidence');
    console.log('-----------------------');
    console.log(`  ${f.vuln || f.title || 'finding'}  [${f.severity || 'unknown'}]  ${f.cwe || ''}`.trim());
    console.log(`  ${f.file}:${f.line || '?'}`);
    if (f.description) console.log(`  ${f.description}`);
    const { proposeOllamaExplanation, EXPLAIN_ERROR } = await import('../src/llm-validator/explain-proposal.js');
    const proposal = await proposeOllamaExplanation({
      finding: { file: f.file, line: f.line, vuln: f.vuln, cwe: f.cwe, severity: f.severity, confidence: f.confidence ?? f.llm_confidence },
      contextSnippet: f.snippet || '',
      scanRoot: target,
    });
    console.log('');
    if (proposal.ok) {
      console.log(`Model-generated explanation (${proposal.model}) — not deterministic evidence`);
      console.log('-----------------------------------------------------------------------');
      console.log(`  ${proposal.modelExplanation}`);
      if (proposal.confidenceNote) console.log(`  (${proposal.confidenceNote})`);
    } else if (proposal.code === EXPLAIN_ERROR.NOT_CONFIGURED) {
      console.log('(No AI-assisted explanation — configure AGENTIC_SECURITY_LLM_PRESET=ollama for one.)');
    } else {
      console.log(`(AI-assisted explanation unavailable: ${proposal.code} — ${proposal.reason})`);
    }
    return 0;
  }
  // ollama-offline-prd.md §18.1 — `triage --poc <finding-id>` is a headless,
  // Ollama-backed PoC SKETCH (narrative only — never executed, never written
  // to disk) for when Claude Code's own security-poc-generator agent isn't
  // available. Same read-only exemption from the pro-tier gate as --explain.
  if (args.flags.poc) {
    const id = String(args.flags.poc);
    const lastScanPath = statePath(target, 'last-scan.json');
    if (!fs.existsSync(lastScanPath)) { console.error('No prior scan found. Run `agentic-security scan` first.'); return 4; }
    const last = JSON.parse(await fsp.readFile(lastScanPath, 'utf8'));
    const f = (last.findings || []).find(x => x.id === id) || (last.possibleFindings || []).find(x => x.id === id) || (last.secrets || []).find(x => x.id === id);
    if (!f) { console.error(`Finding ${id} not found in last scan.`); return 4; }
    console.log('Deterministic evidence');
    console.log('-----------------------');
    console.log(`  ${f.vuln || f.title || 'finding'}  [${f.severity || 'unknown'}]  ${f.cwe || ''}`.trim());
    console.log(`  ${f.file}:${f.line || '?'}`);
    if (f.description) console.log(`  ${f.description}`);
    const { proposeOllamaPoc, POC_PROPOSAL_ERROR } = await import('../src/llm-validator/poc-proposal.js');
    const proposal = await proposeOllamaPoc({
      finding: { file: f.file, line: f.line, vuln: f.vuln, cwe: f.cwe, severity: f.severity },
      contextSnippet: f.snippet || '',
      scanRoot: target,
    });
    console.log('');
    if (proposal.ok) {
      console.log(`Model-generated PoC sketch (${proposal.model}) — unverified, not executed`);
      console.log('-----------------------------------------------------------------------');
      console.log(`  ${proposal.pocNarrative}`);
      if (proposal.exampleInput) console.log(`  Example input: ${proposal.exampleInput}`);
      if (proposal.expectedResult) console.log(`  Expected result: ${proposal.expectedResult}`);
    } else if (proposal.code === POC_PROPOSAL_ERROR.NOT_CONFIGURED) {
      console.log('(No AI-assisted PoC sketch — configure AGENTIC_SECURITY_LLM_PRESET=ollama for one.)');
    } else {
      console.log(`(AI-assisted PoC sketch unavailable: ${proposal.code} — ${proposal.reason})`);
    }
    return 0;
  }
  if (sub === 'exploit' || (sub === 'validate' && args.flags.execution)) {
    if (sub === 'exploit' && !args.flags.prove) { console.error('triage exploit requires --prove (it executes a reproducer in an isolated environment).'); return 4; }
    const last = args._[args._.length - 1];
    const exploitTarget = path.resolve(args.flags.root || (last && !String(last).startsWith('--') && last !== args._[1] && last !== args._[2] ? last : '.'));
    return (await import('../src/posture/proof-fabric/cli.js')).cmdProve(args, exploitTarget);
  }
  const profile = loadProfile(target);
  if (profile.profile !== 'pro') {
    console.error('Triage is a pro-mode feature. Run `agentic-security profile set pro` to enable.');
    return 4;
  }
  // Sync first so list reflects the latest scan.
  const lastScanPath = statePath(target, 'findings.json');
  if (fs.existsSync(lastScanPath)) {
    const last = JSON.parse(await fsp.readFile(lastScanPath, 'utf8'));
    triage.syncWithScan(target, last.findings || [], { scanHealth: last.scanHealth || null });
  }
  if (sub === 'list') {
    const filter = {};
    if (args.flags.status) filter.state = args.flags.status;
    if (args.flags.severity) filter.severity = args.flags.severity;
    if (args.flags.assignee) filter.assignee = args.flags.assignee;
    if (args.flags.unassigned) filter.unassigned = true;
    const items = triage.list(target, filter);
    // --evidence (PRD 1): an optional, read-only column naming the latest stored exploit-proof evidence state for a
    // finding, when one exists. Decoupled from triage's own open/fixed state machine on purpose — proof evidence and
    // triage workflow state answer different questions and must not be conflated.
    const showEvidence = !!args.flags.evidence;
    const latestProofFn = showEvidence ? (await import('../src/posture/proof-fabric/store.js')).latestProof : null;
    const hdr = ['ID', 'Severity', 'State', 'Assignee', 'File:Line', 'Vuln', ...(showEvidence ? ['Evidence'] : [])].join('  ');
    console.log(hdr);
    console.log('─'.repeat(80));
    for (const t of items.slice(0, 50)) {
      const evidence = showEvidence ? (latestProofFn(target, t.id)?.record?.state ?? 'none') : null;
      console.log([
        t.id.slice(0, 16),
        (t.severity || '').padEnd(8),
        t.state.padEnd(13),
        (t.assignee || '—').padEnd(20),
        `${t.file}:${t.line}`.padEnd(40),
        t.vuln,
        ...(showEvidence ? [evidence] : []),
      ].join('  '));
    }
    return 0;
  }
  if (sub === 'assign') {
    const id = args._[2];
    const assignee = args._[3] || args.flags.assignee;
    if (!id || !assignee) { console.error('triage assign <id> <assignee>'); return 4; }
    const r = triage.assign(target, id, assignee);
    if (!r.ok) { console.error(r.error); return 4; }
    console.log(`✓ Assigned ${id} to ${assignee}`); return 0;
  }
  if (sub === 'transition') {
    const id = args._[2];
    const state = args._[3];
    const r = triage.transition(target, id, state, args.flags.comment);
    if (!r.ok) { console.error(r.error); return 4; }
    console.log(`✓ ${id} → ${state}`); return 0;
  }
  if (sub === 'trend') {
    const days = parseInt(args.flags.since || '30', 10);
    const t = triage.trend(target, days);
    console.log(`Trend over ${t.sinceDays} days:`);
    console.log(`  Opened:  ${t.opened}`);
    console.log(`  Closed:  ${t.closed}`);
    console.log(`  Net:     ${t.net} (${t.net <= 0 ? 'improving' : 'regressing'})`);
    console.log(`  Open:    critical=${t.openBySev.critical} high=${t.openBySev.high} medium=${t.openBySev.medium} low=${t.openBySev.low}`);
    if (t.medianMttrDays != null) console.log(`  MTTR median: ${t.medianMttrDays.toFixed(1)} days`);
    console.log(`  Total open: ${t.totalOpen}`);
    // FR-907: longitudinal production feedback — aggregates 5 already-
    // separate mechanisms (user suppression, accepted risk, invalid
    // finding, fixed finding, verification outcome) into one view, rather
    // than requiring an operator to check 5 different files by hand.
    const { productionFeedbackReport, renderProductionFeedbackSummary } = await import('../src/posture/production-feedback.js');
    const feedback = productionFeedbackReport(target, { sinceDays: days });
    const feedbackSummary = renderProductionFeedbackSummary(feedback);
    if (feedbackSummary) {
      console.log('');
      console.log(feedbackSummary);
    }
    return 0;
  }
  console.error('triage list | assign <id> <assignee> | transition <id> <state> | trend [--since N]');
  return 4;
}

// /org-scan — clone or visit multiple repos, run scan, produce roll-up.
async function cmdOrgScan(args) {
  const reposCsv = args.flags.repos;
  if (!reposCsv) { console.error('--repos <path1,path2,...> required'); return 4; }
  const repos = reposCsv.split(',').map(s => s.trim()).filter(Boolean);
  // One repository at a time by default (review M10): the scans share this process's heap, and four at once multiplied the peak.
  // With --workers N the scans run N at a time and each reads at most 1/N of the input budget, so together they stay within one.
  const workers = Math.max(1, Math.min(16, parseInt(args.flags.workers || '1', 10) || 1));
  const { inputBudget } = await import('../src/runScan.js');
  const v8m = await import('node:v8');
  const _b = inputBudget(process.env, v8m.getHeapStatistics().heap_size_limit);
  const perScanBudget = _b ? { ..._b, codeBytes: Math.floor(_b.codeBytes / workers), depBytes: Math.floor(_b.depBytes / workers) } : null;
  const rollup = { scannedAt: new Date().toISOString(), repos: [] };

  console.log(`🛡  agentic-security org-scan — ${repos.length} repo(s), ${workers} worker(s)`);
  console.log(`   created by ClearCapabilities.Com`);
  console.log('');

  // Simple bounded concurrency.
  const queue = repos.slice();
  const active = [];
  while (queue.length || active.length) {
    while (active.length < workers && queue.length) {
      const repo = queue.shift();
      const p = (async () => {
        const t0 = Date.now();
        try {
          const { scan, meta } = await runScan(repo, { budget: perScanBudget });
          const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
          for (const f of scan.findings || []) counts[f.severity || 'medium']++;
          for (const f of scan.secrets || []) counts[f.severity || 'high']++;
          rollup.repos.push({
            repo,
            scanned: scan.filesScanned || 0,
            critical: counts.critical, high: counts.high, medium: counts.medium, low: counts.low,
            elapsed_ms: Date.now() - t0,
          });
          console.log(`  ✓ ${repo.padEnd(60)} crit=${counts.critical} high=${counts.high} (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
        } catch (e) {
          rollup.repos.push({ repo, error: e.message });
          console.log(`  ✗ ${repo.padEnd(60)} ERROR: ${e.message}`);
        }
      })();
      active.push(p);
      p.finally(() => { const i = active.indexOf(p); if (i >= 0) active.splice(i, 1); });
    }
    if (active.length) await Promise.race(active);
  }

  const total = rollup.repos.reduce((acc, r) => ({
    critical: acc.critical + (r.critical || 0), high: acc.high + (r.high || 0),
    medium: acc.medium + (r.medium || 0), low: acc.low + (r.low || 0),
  }), { critical: 0, high: 0, medium: 0, low: 0 });
  console.log('');
  console.log('Org-wide summary:');
  console.log(`  Critical: ${total.critical}  High: ${total.high}  Medium: ${total.medium}  Low: ${total.low}`);
  const sorted = rollup.repos.filter(r => !r.error).sort((a, b) => (b.critical + b.high) - (a.critical + a.high)).slice(0, 5);
  if (sorted.length) {
    console.log('');
    console.log('Top 5 repos by critical+high:');
    for (const r of sorted) console.log(`  ${r.repo.padEnd(60)} crit=${r.critical} high=${r.high}`);
  }
  // Write rollup JSON.
  const out = args.flags.output || 'org-scan-' + new Date().toISOString().slice(0, 10) + '.json';
  await fsp.writeFile(out, JSON.stringify(rollup, null, 2));
  console.log(`\nFull rollup: ${out}`);
  return 0;
}

// /rules validate | rules lock
async function cmdRules(args) {
  const sub = args._[1];
  // Self-learning finding-to-rule compiler (PRD 3): synthesize/evaluate/promote/status/rollback a DETECTION rule
  // from one confirmed finding — distinct from validate/lock below (rules.yml override linting and pack locking).
  // Dispatches to its own module rather than inlining here, same convention as `triage exploit`/`proof`.
  if (sub === 'synthesize' || sub === 'evaluate' || sub === 'promote' || sub === 'status' || sub === 'rollback' || sub === 'deprecate' || sub === 'cost' || sub === 'regress') {
    return (await import('../src/posture/rule-compiler/cli.js')).cmdRules(args, path.resolve(args.flags.root || '.'));
  }
  const target = path.resolve(args._[2] || '.');
  if (sub === 'validate') {
    const r = validateOverrides(target);
    if (r.ok) { console.log('✓ rules.yml is valid'); return 0; }
    console.error('rules.yml has errors:');
    for (const e of r.errors) console.error('  - ' + e);
    return 4;
  }
  if (sub === 'lock') {
    const { path: fp, lock } = writeLockfile(target);
    console.log(`✓ wrote ${fp}`);
    console.log(`  scanner: ${lock.scannerVersion}  rulePackHash: ${lock.rulePackHash}`);
    return 0;
  }
  console.error('rules validate | rules lock | rules synthesize <finding-id> --spec <file.json> [--auto] | rules evaluate|promote|status|rollback|deprecate|cost <rule-id> | rules regress [rule-id]'); return 4;
}

// `agentic-security secure [--launch]` — smart router. One command picks the
// right next step based on project state.
// `agentic-security harness [path] [--include-home] [--format ...]`
// Multi-harness sweep — discovers .claude/ .cursor/ .codex/ .gemini/ .kiro/
// .opencode/ .trae/ .qwen/ etc. at the project root (and optionally under ~/)
// and runs the harness-config detectors directly on each file. Bypasses
// runScan's shouldScan filter (which excludes .json / .md by default) so
// the harness-config files actually get inspected.
async function cmdHarness(args) {
  const root = path.resolve(args._[1] || '.');
  const includeHome = !!args.flags['include-home'];
  const { discoverHarnessConfigs, summarizeHarnessPresence } = await import('../src/posture/harness-discovery.js');
  const { scanClaudeSettings } = await import('../src/sast/claude-settings.js');
  const { scanClaudeMdPromptInjection } = await import('../src/sast/claude-md-prompt-injection.js');
  const { scanClaudeHookInjection } = await import('../src/sast/claude-hook-injection.js');
  const { scanMCP } = await import('../src/sast/mcp-audit.js');
  const { scanCredentials } = await import('../src/secrets/index.js');

  const fileContents = await discoverHarnessConfigs(root, { includeHome });
  const present = summarizeHarnessPresence(fileContents);
  const fileCount = Object.keys(fileContents).length;
  process.stderr.write(`[harness] discovered harnesses: ${present.length ? present.join(', ') : '(none found)'}\n`);
  process.stderr.write(`[harness] scanning ${fileCount} config file(s)${includeHome ? ' (incl. ~/)' : ''}\n`);
  if (fileCount === 0) {
    process.stdout.write('No harness configuration files found.\n');
    return 0;
  }

  const findings = [];
  const secrets = [];
  for (const [fp, content] of Object.entries(fileContents)) {
    try { findings.push(...scanClaudeSettings(fp, content)); } catch {}
    try { findings.push(...scanClaudeMdPromptInjection(fp, content)); } catch {}
    try { findings.push(...scanClaudeHookInjection(fp, content)); } catch {}
    try { findings.push(...scanMCP(fp, content)); } catch {}
    try { secrets.push(...scanCredentials(fp, content)); } catch {}
  }

  // Annotate each finding with a stable id and confidence default so the
  // ship verdict has something to render.
  for (const f of findings) {
    if (!f.confidence) f.confidence = 0.9;
  }

  const scan = {
    findings,
    secrets,
    logicVulns: [],
    supplyChain: [],
    routes: [],
    components: [],
    suppressions: [],
    filesScanned: fileCount,
    fc: fileContents,
  };
  const meta = { startedAt: new Date().toISOString(), durationMs: 0, mode: 'harness' };

  const format = args.flags.format || 'cli';
  let body;
  // JSON and SARIF are written as they are serialised (review M08), like the scan command's.
  let jsonReport = null;
  if (format === 'json') jsonReport = toJSON(scan, meta);
  else if (format === 'sarif') jsonReport = toSARIF(scan, meta);
  else if (format === 'md' || format === 'markdown') body = toMarkdown(scan, meta);
  else if (format === 'ship') body = toShipVerdict(scan, { profile: { profile: 'vibecoder', confidenceMin: 0 } });
  else body = toCLIByProfile(scan, { profile: { profile: 'pro', confidenceMin: 0 } });
  // Append a one-line harness-presence footer to CLI output.
  if ((format === 'cli' || format === 'ship') && present.length) {
    body += `\n\nHarnesses discovered: ${present.join(', ')}${includeHome ? ' (project + ~/)' : ' (project only)'}\n`;
  }
  if (jsonReport) {
    if (args.flags.output) _writeJsonFile(args.flags.output, jsonReport);
    else for (const b of _jsonBatches(jsonReport, { suffix: '\n' })) writeStdout(b);
  } else if (args.flags.output) await fsp.writeFile(args.flags.output, body);
  else writeStdout(body + '\n');
  return exitCodeFor(scan);
}

// `agentic-security scan-baseline --previous a.json --current b.json [--format cli|json]`
// Finding-level diff between two scan JSON outputs. Independent of scanner
// version (use the dedicated `agentic-security-diff` bin for that).
async function cmdScanBaseline(args) {
  const prevPath = args.flags.previous;
  const currPath = args.flags.current;
  if (!prevPath || !currPath) {
    console.error('Usage: agentic-security scan-baseline --previous <a.json> --current <b.json> [--format cli|json]');
    return 2;
  }
  let prev, curr;
  try { prev = JSON.parse(fs.readFileSync(prevPath, 'utf8')); }
  catch (e) { console.error(`Cannot read previous scan: ${e.message}`); return 2; }
  try { curr = JSON.parse(fs.readFileSync(currPath, 'utf8')); }
  catch (e) { console.error(`Cannot read current scan: ${e.message}`); return 2; }
  const { diffScans, renderDiff } = await import('../src/posture/baseline-compare.js');
  const diff = diffScans(prev, curr);
  if (args.flags.format === 'json') {
    process.stdout.write(JSON.stringify({ summary: { added: diff.added.length, removed: diff.removed.length, changed: diff.changed.length, unchanged: diff.unchanged }, diff }, null, 2));
  } else {
    process.stdout.write(renderDiff(diff));
  }
  // Exit 0 if no delta, 1 if delta — useful for CI gating.
  const hasDelta = diff.added.length || diff.removed.length || diff.changed.length;
  return hasDelta ? 1 : 0;
}

async function cmdSecure(args) {
  const scanRoot = path.resolve(args._[1] || '.');
  const intent = args.flags.launch ? 'launch' : (args.flags.deploy ? 'deploy' : null);
  const decision = decideNextAction({ scanRoot, intent });
  process.stdout.write(explainDecision(decision));
  if (args.flags.json) process.stdout.write(JSON.stringify(decision, null, 2) + '\n');
  if (args.flags.run && /^agentic-security /.test(decision.command)) {
    process.stderr.write(`\n[secure] running: ${decision.command}\n`);
    const sub = decision.command.replace(/^agentic-security /, '').split(' ');
    process.argv = [process.argv[0], process.argv[1], ...sub];
    return main();
  }
  return 0;
}

// `agentic-security tickets sync --provider github|linear|jira [--severity high]`
async function cmdTickets(args) {
  const sub = args._[1];
  const scanRoot = path.resolve(args.flags.root || '.');
  if (sub === 'sync') {
    const provider = args.flags.provider;
    if (!provider) { console.error('--provider github|linear|jira required'); return 4; }
    const r = await syncTickets({
      scanRoot,
      provider,
      severity: args.flags.severity || 'high',
      repo: args.flags.repo,
      teamId: args.flags['team-id'],
      dryRun: !!args.flags['dry-run'],
    });
    if (!r.ok) { console.error(r.error); return 4; }
    console.log(`✓ tickets sync (${provider}${args.flags['dry-run'] ? ', dry-run' : ''})`);
    console.log(`  created: ${r.created.length}  closed: ${r.closed.length}  failed: ${r.failed.length}  tracked: ${r.totalTracked}`);
    for (const c of r.created.slice(0, 10)) console.log(`  + ${c.externalId || '(dry-run)'}  ${c.id}`);
    for (const c of r.closed.slice(0, 10)) console.log(`  ↩ ${c.externalId || '(dry-run)'}  ${c.id}`);
    for (const f of r.failed.slice(0, 10)) console.log(`  ✗ ${f.id}  ${f.error}`);
    return r.failed.length ? 1 : 0;
  }
  if (sub === 'list') {
    const { readState } = await import('../src/integrations/tickets.js');
    const state = readState(scanRoot);
    const entries = Object.entries(state);
    if (!entries.length) { console.log('No tracked tickets.'); return 0; }
    for (const [id, e] of entries) {
      console.log(`  ${e.state.padEnd(7)} ${e.provider.padEnd(7)} ${e.externalUrl || e.externalId}  ${id}`);
    }
    return 0;
  }
  console.error('Usage: agentic-security tickets sync --provider <github|linear|jira> [--repo OWNER/REPO] [--team-id ID] [--severity high|critical] [--dry-run]');
  return 4;
}

// `agentic-security rule test <fixture-glob>` — test custom rules against fixtures.
async function cmdRule(args) {
  const sub = args._[1];
  if (sub === 'test') {
    const glob = args._[2];
    if (!glob) { console.error('Usage: agentic-security rule test <fixture-glob>'); return 4; }
    const target = path.resolve(args.flags.root || '.');
    const r = await runRuleTests(target, glob);
    // GA-07 §3 (0.195.27): a missed vulnerable fixture or a false positive on a clean one is a failed test (exit 1); it used to exit 0 always.
    return r.ok ? 0 : 1;
  }
  if (sub === 'list') {
    const target = path.resolve(args.flags.root || '.');
    const rules = loadCustomRules(target);
    if (!rules.length) {
      console.log(`No custom rules in ${path.join(target, '.agentic-security/rules/')}.`);
      return 0;
    }
    for (const r of rules) console.log(`  ${r.id}  [${r.severity}]  ${r.title}`);
    return 0;
  }
  console.error('Usage: agentic-security rule test <glob>  |  rule list');
  return 4;
}

// packs list — enumerate the curated rule packs available to --pack.
// Premortem 3R-14: validator-cache GC. .agentic-security/llm-cache/ grows
// without bound — every cache miss writes a small JSON. After months of CI
// runs, a project carries hundreds of MB of stale verdicts whose prompt or
// model versions no longer match. This subcommand prunes entries by age and
// by prompt-version mismatch.
async function cmdValidatorCache(args) {
  const sub = args._[1] || 'help';
  const root = path.resolve(args._[2] || '.');
  const cacheDir = statePath(root, 'llm-cache');
  if (!fs.existsSync(cacheDir)) {
    console.log(`No validator cache at ${cacheDir}`);
    return 0;
  }
  if (sub === 'list' || sub === 'stats') {
    const entries = await fsp.readdir(cacheDir);
    let total = 0, bytes = 0;
    for (const f of entries) {
      if (!f.endsWith('.json')) continue;
      try {
        const st = await fsp.stat(path.join(cacheDir, f));
        total++; bytes += st.size;
      } catch {}
    }
    console.log(`validator cache: ${total} entries, ${(bytes / 1024).toFixed(1)} KB at ${cacheDir}`);
    return 0;
  }
  if (sub === 'gc' || sub === 'prune') {
    const olderThanDays = parseInt(args.flags['older-than'] || '30', 10);
    const dryRun = !!args.flags['dry-run'];
    const cutoff = Date.now() - olderThanDays * 24 * 60 * 60 * 1000;
    // Premortem 4R-15: use the public PROMPT_VERSION export rather than
    // reaching through the underscore-prefixed _internal API.
    const { PROMPT_VERSION } = await import('../src/llm-validator/index.js');
    if (!PROMPT_VERSION) {
      console.error('agentic-security: validator module did not export PROMPT_VERSION — refusing to GC (would prune everything).');
      return 4;
    }
    const wantedPromptVersion = PROMPT_VERSION;
    const entries = await fsp.readdir(cacheDir);
    let removed = 0, kept = 0, bytesFreed = 0;
    for (const f of entries) {
      if (!f.endsWith('.json')) continue;
      const fp = path.join(cacheDir, f);
      let st, body;
      try { st = await fsp.stat(fp); } catch { continue; }
      try { body = JSON.parse(await fsp.readFile(fp, 'utf8')); } catch { body = null; }
      const tooOld = st.mtimeMs < cutoff;
      const wrongVersion = body && wantedPromptVersion && body.prompt_version && body.prompt_version !== wantedPromptVersion;
      if (tooOld || wrongVersion) {
        if (!dryRun) { try { await fsp.unlink(fp); } catch {} }
        removed++; bytesFreed += st.size;
      } else { kept++; }
    }
    console.log(`${dryRun ? '[dry-run] would remove' : 'removed'} ${removed} entries (${(bytesFreed / 1024).toFixed(1)} KB), kept ${kept}.`);
    return 0;
  }
  console.error('Usage: agentic-security validator-cache <stats|gc> [path] [--older-than <days>] [--dry-run]');
  return 4;
}

// `agentic-security models list|status|doctor|inspect <model>`
//
// agentic-security-ollama-offline-prd.md §11.2/§31 — the local-AI UX. Every
// subcommand is read-only and never itself triggers a model pull or a chat
// call (models test/benchmark, which DO run inference, are P1/P2 scope not
// implemented here — see the PRD coverage note in docs/guides/ollama.md).
async function cmdModels(args) {
  const sub = args._[1] || 'status';
  const {
    ollamaEndpointConfig, listOllamaModels, DEFAULT_OLLAMA_HOST,
  } = await import('../src/llm-validator/ollama-provider.js');
  const {
    classifyModelFamily, capabilitiesFromFamilyHint, detectSystemMemory,
    detectMemoryTier, recommendAdmission, MEMORY_PROFILES,
  } = await import('../src/llm-validator/model-capabilities.js');
  const { getModelCapabilities } = await import('../src/llm-validator/model-probe.js');
  const { resolveProvider } = await import('../src/llm-validator/providers.js');
  const wantsProbe = !!args.flags.probe;
  const wantsForceProbe = !!args.flags.force;

  const envOverride = {};
  if (args.flags.host) envOverride.AGENTIC_SECURITY_OLLAMA_HOST = String(args.flags.host);
  if (args.flags['allow-remote-ollama']) envOverride.AGENTIC_SECURITY_OLLAMA_ALLOW_REMOTE = '1';
  const env = { ...process.env, ...envOverride };

  if (sub === 'list' || sub === 'status' || sub === 'doctor') {
    const cfg = ollamaEndpointConfig(env);
    if (!cfg.ok) {
      console.log(`✗ ${cfg.reason}`);
      console.log('\nThe deterministic scanner will still run.\nNo cloud provider will be used automatically.');
      return args.flags.json ? (writeStdout(JSON.stringify({ ok: false, code: cfg.code, reason: cfg.reason }, null, 2) + '\n'), 0) : 1;
    }
    const modelsResult = await listOllamaModels({ host: cfg.config.host });
    if (!modelsResult.ok) {
      console.log(`✗ Ollama server is not reachable at ${cfg.config.host}`);
      console.log(`  (${modelsResult.code}: ${modelsResult.reason})`);
      console.log('\nThe deterministic scanner will still run.\nNo cloud provider will be used automatically.');
      if (args.flags.json) writeStdout(JSON.stringify({ ok: false, code: modelsResult.code, reason: modelsResult.reason }, null, 2) + '\n');
      return 1;
    }

    if (sub === 'list') {
      if (args.flags.json) {
        writeStdout(JSON.stringify({ ok: true, host: cfg.config.host, models: modelsResult.models }, null, 2) + '\n');
        return 0;
      }
      console.log(`Installed models (${cfg.config.host}):`);
      if (modelsResult.models.length === 0) console.log('  (none installed)');
      for (const m of modelsResult.models) {
        const family = classifyModelFamily(m.name);
        const caps = capabilitiesFromFamilyHint(m.name);
        const sizeGb = Number.isFinite(m.sizeBytes) ? (m.sizeBytes / (1024 ** 3)).toFixed(1) + 'GB' : '?';
        console.log(`  ${m.name.padEnd(24)} family=${family.padEnd(14)} size=${sizeGb.padEnd(8)} tools=${caps.tools === true ? 'yes' : caps.tools === false ? 'no' : 'not-detected'}`);
      }
      return 0;
    }

    // status / doctor
    const mem = detectSystemMemory();
    const tier = detectMemoryTier(mem.totalBytes);
    const resolved = resolveProvider({ role: 'validate', env });
    const model = resolved.ok ? resolved.config.model : null;
    const totalGb = (mem.totalBytes / (1024 ** 3)).toFixed(1);
    const freeGb = (mem.freeBytes / (1024 ** 3)).toFixed(1);

    const lines = [];
    lines.push(sub === 'doctor' ? 'agentic-security local AI doctor' : 'agentic-security models status');
    lines.push('');
    lines.push('✓ Ollama server reachable');
    lines.push(cfg.config.offline ? '✓ Endpoint is loopback-only' : `↗ Endpoint is REMOTE (${cfg.config.host}) — offline guarantee does not apply`);
    lines.push(`✓ ${modelsResult.models.length} model(s) installed`);
    lines.push('');
    lines.push(`System RAM: ${totalGb} GB (free: ${freeGb} GB)`);
    lines.push(`Memory tier: ${tier}`);
    if (model) {
      const installed = modelsResult.models.some((m) => m.name === model);
      lines.push(`Default model: ${model} ${installed ? '' : '(NOT currently installed)'}`);
      const profileKey = tier === '8gb' ? '8gb' : (classifyModelFamily(model) === 'gemma4' ? '16gb-gemma' : '16gb-qwen');
      const admission = recommendAdmission({ profile: profileKey, freeBytes: mem.freeBytes, requestedModel: model });
      if (admission.admitted) {
        lines.push(`  ✓ memory admission passed — context ${admission.contextTokens} tokens` +
          (admission.fellBackToSmallerModel ? ` (fell back to ${admission.model})` : admission.reducedContext ? ' (context reduced)' : ''));
      } else {
        lines.push(`  ✗ memory admission FAILED — ${admission.reason}`);
      }
      // Adversarial-review fix (2026-09): a memory estimate that has already
      // been proven wrong by a real OOM on this machine no longer gets
      // presented with the same unqualified confidence.
      if (admission.priorOOMWarning) lines.push(`  ⚠ ${admission.priorOOMWarning}`);
      const capsResult = await getModelCapabilities({ host: cfg.config.host, model, probe: wantsProbe, force: wantsForceProbe });
      const caps = capsResult.capabilities;
      const capSourceLabel = caps.source?.runtimeProbe ? (capsResult.cached ? 'runtime-probed, cached' : 'runtime-probed')
        : caps.source?.metadata ? 'Ollama metadata' : 'family hint — not runtime-probed';
      lines.push(`  chat=${caps.chat ? 'yes' : 'no'} structuredJson=${caps.structuredJson} tools=${caps.tools} (${capSourceLabel})`);
      if (wantsProbe) lines.push(capsResult.cached ? '  ✓ capability probe cached (pass --force to re-probe)' : '  ✓ capability probe ran (now cached)');
      else lines.push('  ↗ run with --probe to runtime-verify structured output / tool calling (consumes inference time)');
    } else {
      lines.push('Default model: (none resolved)');
    }
    lines.push('');
    lines.push('Cloud fallback: disabled');
    lines.push('Deterministic scanner: enabled');

    if (args.flags.json) {
      writeStdout(JSON.stringify({
        ok: true, host: cfg.config.host, offline: cfg.config.offline, egress: cfg.config.egress,
        installedModels: modelsResult.models.map((m) => m.name), systemRamGb: Number(totalGb), freeRamGb: Number(freeGb),
        memoryTier: tier, defaultModel: model, cloudFallback: false,
      }, null, 2) + '\n');
    } else {
      console.log(lines.join('\n'));
    }
    return 0;
  }

  if (sub === 'inspect') {
    const name = args._[2];
    if (!name) { console.error('Usage: agentic-security models inspect <model>'); return 4; }
    const cfg = ollamaEndpointConfig(env);
    if (!cfg.ok) { console.log(`✗ ${cfg.reason}`); return 1; }
    const modelsResult = await listOllamaModels({ host: cfg.config.host });
    if (!modelsResult.ok) { console.log(`✗ Ollama server is not reachable at ${cfg.config.host} (${modelsResult.code})`); return 1; }
    const info = modelsResult.models.find((m) => m.name === name);
    const family = classifyModelFamily(name);
    const capsResult = await getModelCapabilities({ host: cfg.config.host, model: name, probe: wantsProbe, force: wantsForceProbe });
    const caps = capsResult.capabilities;
    const out = { name, installed: !!info, family, capabilities: caps, cached: capsResult.cached, metadata: info || null };
    if (args.flags.json) { writeStdout(JSON.stringify(out, null, 2) + '\n'); return 0; }
    const capSourceLabel = caps.source?.runtimeProbe ? (capsResult.cached ? 'runtime-probed, cached' : 'runtime-probed')
      : caps.source?.metadata ? 'Ollama metadata' : 'hint only';
    console.log(`${name}`);
    console.log(`  installed: ${out.installed ? 'yes' : 'no'}`);
    console.log(`  family (hint): ${family}`);
    console.log(`  capabilities (${capSourceLabel}): chat=${caps.chat} structuredJson=${caps.structuredJson} tools=${caps.tools} thinking=${caps.thinking}`);
    if (!wantsProbe) console.log('  (run with --probe to runtime-verify structured output / tool calling)');
    if (info) {
      console.log(`  size: ${info.sizeBytes ? (info.sizeBytes / (1024 ** 3)).toFixed(1) + 'GB' : '?'}`);
      console.log(`  parameters: ${info.parameterSize || '?'}  quantization: ${info.quantization || '?'}`);
    }
    return 0;
  }

  if (sub === 'test') {
    // ollama-offline-prd.md §11.2 — `models test <model>` always runs the
    // real Layer C runtime probes (structured output + tool calling), unlike
    // doctor/inspect where --probe is opt-in: the whole point of `test` is
    // to spend the inference time and get a definitive answer, cached
    // afterward the same as any other probe.
    const name = args._[2];
    if (!name) { console.error('Usage: agentic-security models test <model>'); return 4; }
    const cfg = ollamaEndpointConfig(env);
    if (!cfg.ok) { console.log(`✗ ${cfg.reason}`); return 1; }
    const modelsResult = await listOllamaModels({ host: cfg.config.host });
    if (!modelsResult.ok) { console.log(`✗ Ollama server is not reachable at ${cfg.config.host} (${modelsResult.code})`); return 1; }
    if (!modelsResult.models.some((m) => m.name === name)) {
      console.log(`✗ Model '${name}' is not installed. Run \`ollama pull ${name}\` first.`);
      return 1;
    }
    // ollama-offline-prd.md premortem fix (2026-09): the capability cache has
    // no expiry beyond its version+digest+name key, which doesn't always
    // change on a same-tag re-pull — `--force` is the documented way to get
    // a definitively fresh answer right now, mirroring the existing
    // `validator-cache stats|gc --older-than <days>` convention rather than
    // leaving `test` unable to ever overrule its own past result.
    const capsResult = await getModelCapabilities({ host: cfg.config.host, model: name, probe: true, force: !!args.flags.force });
    const caps = capsResult.capabilities;
    if (args.flags.json) {
      writeStdout(JSON.stringify({ ok: true, name, capabilities: caps, cached: capsResult.cached }, null, 2) + '\n');
      return 0;
    }
    console.log(`agentic-security models test ${name}${args.flags.force ? ' --force' : ''}`);
    console.log('');
    console.log(`  chat:            ${caps.chat ? '✓ yes' : '✗ no'}`);
    console.log(`  structured JSON: ${caps.structuredJson === true ? '✓ yes' : caps.structuredJson === false ? '✗ no' : '? unknown (probe inconclusive)'}`);
    console.log(`  tool calling:    ${caps.tools === true ? '✓ yes' : caps.tools === false ? '✗ no' : '? unknown (probe inconclusive)'}`);
    if (caps.contextTokens) console.log(`  context window:  ${caps.contextTokens} tokens`);
    console.log(`  ${capsResult.cached ? '✓ capability probe cached (already ran before — pass --force to re-probe)' : '✓ capability probe ran (now cached)'}`);
    return 0;
  }

  if (sub === 'pull') {
    // ollama-offline-prd.md §11.2/§24: "models pull must be REFUSED when
    // strict offline mode is active because pulling a model requires network
    // access." This CLI treats loopback-enforced Ollama as the default,
    // always-on safety posture (see ollama-provider.js's header) rather than
    // a separately-toggled "strict mode", so `models pull` refuses
    // unconditionally and points at the real `ollama pull` instead of
    // silently shelling out to it — downloading model weights is
    // deliberately not something this CLI does on a user's behalf.
    const name = args._[2] || '<model>';
    console.log(
      `Model '${name}' is not installed, or you asked to pull it.\n\n` +
      'agentic-security never downloads model weights on your behalf — that keeps ' +
      '"offline mode" honest (no surprise egress the moment you run a scan).\n\n' +
      'Install it yourself, before disconnecting:\n' +
      `  ollama pull ${name === '<model>' ? '<model>' : name}`,
    );
    return 1;
  }

  console.error('Usage: agentic-security models <list|status|doctor|inspect <model>|test <model>|pull <model>> [--host <url>] [--json] [--probe] [--force]');
  console.error(`Default Ollama host: ${DEFAULT_OLLAMA_HOST}`);
  return 4;
}

// `agentic-security ask "<question>" [target] [--max-iterations N]`
//
// ollama-offline-prd.md §18.2 — the one CLI surface for the bounded local
// tool-calling agent loop (src/llm-validator/agent-loop.js). Deliberately a
// separate command from `hunt` (structured candidate discovery, its own
// propose/confirm/refute/judge pipeline) and `triage --explain/--poc`
// (single-finding narrative, no tool access at all) — this is free-form Q&A
// over the scanned project with READ-ONLY tool access, for questions that
// don't map to either of those shapes ("which files touch this env var",
// "does this project have a rate limiter").
async function cmdAsk(args) {
  const goal = args._[1];
  if (!goal) { console.error('Usage: agentic-security ask "<question>" [target] [--max-iterations N] [--timeout-ms N]'); return 4; }
  const target = path.resolve(args._[2] && !args._[2].startsWith('--') ? args._[2] : '.');
  const { runAgentLoop, AGENT_LOOP_ERROR, DEFAULT_MAX_TOOL_ITERATIONS } = await import('../src/llm-validator/agent-loop.js');

  const envOverride = {};
  if (args.flags.host) envOverride.AGENTIC_SECURITY_OLLAMA_HOST = String(args.flags.host);
  if (args.flags['allow-remote-ollama']) envOverride.AGENTIC_SECURITY_OLLAMA_ALLOW_REMOTE = '1';
  // ollama-offline-prd.md premortem fix (2026-09): --timeout-ms sets the
  // LOOP's own wall-clock budget (AGENTIC_SECURITY_LLM_AGENT_TIMEOUT_MS),
  // which used to be a fixed 5 minutes no matter how high
  // AGENTIC_SECURITY_LLM_TIMEOUT_MS (the PER-CALL timeout, still the right
  // knob for "this one model reply is slow") was raised — raising only the
  // per-call setting could not extend the loop, since a single slow call
  // could already exceed the whole fixed budget.
  if (args.flags['timeout-ms']) envOverride.AGENTIC_SECURITY_LLM_AGENT_TIMEOUT_MS = String(args.flags['timeout-ms']);
  const env = { ...process.env, ...envOverride };
  const maxToolIterations = args.flags['max-iterations'] ? parseInt(args.flags['max-iterations'], 10) : DEFAULT_MAX_TOOL_ITERATIONS;

  const r = await runAgentLoop({ goal, scanRoot: target, env, maxToolIterations });
  // Adversarial-review fix (2026-09): surfaced here, not just in `models
  // doctor`, so a user who never runs `doctor` still sees it before/after
  // the exact command that would otherwise repeat a known OOM.
  if (r.priorOOMWarning) console.log(`⚠ ${r.priorOOMWarning}`);

  if (!r.ok) {
    if (r.code === AGENT_LOOP_ERROR.NOT_CONFIGURED) {
      console.log('No local model configured for tool use — set AGENTIC_SECURITY_LLM_PRESET=ollama (see `agentic-security models doctor`).');
    } else if (r.code === AGENT_LOOP_ERROR.TOOLS_UNSUPPORTED) {
      console.log(`✗ ${r.reason}`);
    } else {
      console.log(`✗ ${r.code}: ${r.reason}`);
    }
    return 1;
  }

  if (args.flags.json) {
    writeStdout(JSON.stringify(r, null, 2) + '\n');
    return r.stopReason === 'complete' ? 0 : 1;
  }

  for (const call of r.toolCalls) {
    console.log(`  → ${call.name}(${JSON.stringify(call.args)})  ${call.ok ? 'ok' : `failed: ${call.code}`}`);
  }
  console.log('');
  if (r.stopReason === 'complete') {
    console.log(r.finalText || '(no answer)');
    return 0;
  }
  if (r.stopReason === 'policy-violation') {
    console.log('✗ Stopped: the model requested a tool it was never offered.');
    return 1;
  }
  if (r.stopReason === 'max-iterations') {
    console.log(`✗ Stopped after the ${DEFAULT_MAX_TOOL_ITERATIONS}-iteration bound without a final answer. Try narrowing the question.`);
    return 1;
  }
  console.log('✗ Stopped: wall-clock timeout reached without a final answer. Try --timeout-ms <N> for a slow/cold-loading model (raising AGENTIC_SECURITY_LLM_TIMEOUT_MS alone does not extend this budget).');
  return 1;
}

// `agentic-security verify [--finding <id>] [--target <url>] [--live]`
//
// Re-runs the verifier loop over the most-recent scan. Without --live, it
// validates each finding's PoC (refuses destructive payloads, hardcoded
// metadata IPs, runaway lengths) and assigns a static verdict. With --live
// AND --target, it actually executes each PoC in a Docker sandbox (or
// subprocess fallback) against the supplied URL.
//
// FR-VER-7 fail-closed: any error → cannot-verify, never silent drop.
async function cmdVerify(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const lastScanPath = statePath(scanRoot, 'last-scan.json');
  if (!fs.existsSync(lastScanPath)) {
    console.error(`No prior scan found at ${lastScanPath}. Run \`agentic-security scan\` first.`);
    return 4;
  }
  const last = JSON.parse(await fsp.readFile(lastScanPath, 'utf8'));
  const findings = last.findings || [];
  let targetFlag = args.flags.target || process.env.AGENTIC_SECURITY_VERIFY_TARGET || null;
  const liveFlag = !!args.flags.live || process.env.AGENTIC_SECURITY_VERIFY_LIVE === '1';
  // FR-LIVE-HARNESS: if no --target was supplied, check the
  // .agentic-security/verifier-target.yaml manifest. We don't bring up the
  // target here (that's the operator's call); we surface the URL it declares.
  if (liveFlag && !targetFlag) {
    const { loadTargetManifest, describeTarget, validateTarget } =
      await import('../src/posture/verifier-target.js');
    const m = loadTargetManifest(scanRoot);
    if (m.ok) {
      const v = validateTarget(m.target);
      if (!v.ok) {
        console.error(`Verifier target manifest rejected: ${v.reason}`);
        return 4;
      }
      targetFlag = m.target.url;
      console.error(`Verifier target: ${describeTarget(m.target)}`);
      console.error(`(Read from .agentic-security/verifier-target.yaml; bring it up yourself before re-running --live.)`);
    } else {
      console.error('--live requires --target <url>, AGENTIC_SECURITY_VERIFY_TARGET, or a .agentic-security/verifier-target.yaml manifest.');
      console.error(`  Manifest check: ${m.reason}`);
      return 4;
    }
  }
  if (liveFlag) {
    // Set the env so verifier.js picks it up. We don't permanently mutate
    // process.env beyond this run.
    process.env.AGENTIC_SECURITY_VERIFY_LIVE = '1';
    process.env.AGENTIC_SECURITY_VERIFY_TARGET = targetFlag;
  }
  const { annotateVerifierVerdicts, verifierCoverageSummary, recordVerifierRun, verifierVerificationRecords } = await import('../src/posture/verifier.js');
  const filter = args.flags.finding ? findings.filter(f => f.id === args.flags.finding || f.stableId === args.flags.finding) : findings;
  if (!filter.length) {
    console.error(`No matching findings (use --finding <id>).`);
    return 4;
  }
  // Load file contents so sanitizer-absence proofs can run. Only load the
  // files referenced by the findings being verified, to keep this fast even
  // on large projects.
  const fileContents = {};
  const fileSet = new Set();
  for (const f of filter) {
    const fp = f.file || f.sink?.file;
    if (fp) fileSet.add(fp);
  }
  for (const rel of fileSet) {
    try {
      const abs = path.resolve(scanRoot, rel);
      const st = fs.statSync(abs);
      if (st.size <= 500_000) fileContents[rel] = fs.readFileSync(abs, 'utf8');
    } catch { /* file missing or unreadable; skip */ }
  }
  annotateVerifierVerdicts(filter, { target: targetFlag, fileContents });
  const sum = verifierCoverageSummary(filter);
  console.log(`Verified ${filter.length} finding(s):`);
  for (const [k, v] of Object.entries(sum)) console.log(`  ${k}: ${v}`);
  // Adversarial premortem Q1: a durable record that a security assessment of
  // findings actually happened, so module:verifier has something real to
  // point at (see verifier.js's recordVerifierRun header comment).
  // X-201: one version-1 verification record per verified finding, in the durable run record (never on the findings,
  // which are written back to last-scan.json below).
  const { headCommit } = await import('../src/posture/verification/emit.js');
  recordVerifierRun(scanRoot, {
    findingCount: filter.length, live: liveFlag, target: targetFlag || null, summary: sum,
    verificationRecords: verifierVerificationRecords(filter, { commit: headCommit(scanRoot) }),
  });
  if (args.flags.verbose || args.flags.finding) {
    for (const f of filter) {
      console.log(`  ${f.file}:${f.line}  ${f.vuln}`);
      console.log(`    → ${f.verifier_verdict || 'none'} (${f.verifier_reason || 'no-reason'})${f.verifier_runner ? ' [' + f.verifier_runner + ']' : ''}`);
    }
  }
  // Persist back to last-scan.json so downstream tools see the verdicts.
  last.findings = findings;
  await fsp.writeFile(lastScanPath, JSON.stringify(last, null, 2));
  return 0;
}

// `agentic-security reset [--yes] [--keep <rules|streak|...>]`
//
// FR-LEARN-7 right-to-delete: wipes the learned-state files under
// .agentic-security/ that the engine accumulates across runs:
//
//   - validator-metrics.json     (per-CWE TP/FP scorecard)
//   - triage-feedback.json       (active-learning verdicts)
//   - llm-cache/*                (LLM validator responses)
//   - scan-history.json          (security-trend snapshots)
//   - fix-history/{log,backups}  (auto-fix history)
//   - last-scan.json[.sig]
//   - shadow-findings.json
//   - mcp-audit.log
//   - hook-throttle.json
//   - tickets.json               (two-way ticket sync state)
//
// Preserves by default:
//   - rules.yml                  (operator-authored, not learned)
//   - rules/                     (custom rule files)
//   - license-policy.yml         (operator-authored)
//   - trusted-keys.json          (signing trust root)
//   - ruleset-version.json       (pinning intent)
//
// Use --keep <names> (comma-separated) to preserve specific items;
// --yes to skip the confirmation prompt (for scripted use).
async function cmdReset(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const stateDirPath = stateDir(scanRoot);
  if (!fs.existsSync(stateDirPath)) {
    console.log(`No state to reset at ${stateDirPath}`);
    return 0;
  }
  // FR-703 (assurance-hardening PRD): registry-driven, not enumeration-
  // driven. The registry (src/posture/artifact-registry.js) is built from an
  // audit of every state-writing call site in src/ and bin/, not a
  // hand-maintained list that drifts as new artifacts are added — see that
  // module's header for the classification rules (generated vs
  // operator-config) and the corrections it made to this project's own PRD
  // evidence table along the way.
  const GENERATED = new Set(listGeneratedArtifacts().map(a => a.name));
  const keep = new Set((args.flags.keep || '').split(',').filter(Boolean));
  // FR-702: `--expired` narrows the reset to only artifacts that are past
  // their retention-class TTL (cache/scan/evidence/ticket/backup — see
  // posture/retention-policy.js), rather than every registered generated
  // artifact. Reuses this same command's existing confirm/keep/preserve
  // machinery — a second, parallel deletion pathway would be a second
  // place to get path-safety wrong.
  let targets;
  if (args.flags.expired) {
    const { findExpiredArtifacts } = await import('../src/posture/retention-policy.js');
    targets = findExpiredArtifacts(scanRoot)
      .filter(a => !keep.has(a.name))
      .map(a => ({ name: a.name, dir: a.isDir, ageDays: a.ageDays, ttlDays: a.ttlDays, retentionClass: a.retentionClass }));
  } else {
    targets = [];
    for (const entry of await fsp.readdir(stateDirPath, { withFileTypes: true })) {
      if (keep.has(entry.name)) continue;
      if (GENERATED.has(entry.name)) {
        targets.push({ name: entry.name, dir: entry.isDirectory() });
      }
    }
  }
  // FR-707: an artifact under an active legal hold is pulled OUT of the
  // deletion targets regardless of mode — a hold must protect against a
  // PLAIN `reset --yes` too (which otherwise deletes every registered
  // 'generated' artifact unconditionally), not just `--expired`, which
  // retention-policy.js's own findExpiredArtifacts already excludes on its
  // own as a second, defense-in-depth enforcement of the same guarantee.
  const { loadLegalHolds, isUnderHold } = await import('../src/posture/legal-hold.js');
  const holds = loadLegalHolds(scanRoot);
  const heldDetail = [];
  targets = targets.filter(t => {
    const hold = isUnderHold(t.name, holds);
    if (!hold) return true;
    heldDetail.push({ name: t.name, dir: !!t.dir, reason: `active legal hold (owner: ${hold.owner}, reason: ${hold.reason})` });
    return false;
  });
  if (!targets.length) {
    console.log(args.flags.expired ? `Nothing expired under ${stateDirPath}.` : `Nothing to reset under ${stateDirPath}.`);
    if (heldDetail.length) {
      console.log(`Preserving ${heldDetail.length} artifact(s) under active legal hold: ${heldDetail.map(h => h.name).sort().join(', ')}`);
    }
    return 0;
  }
  console.log(`agentic-security reset${args.flags.expired ? ' --expired' : ''} — will remove from ${stateDirPath}:`);
  for (const t of targets) {
    const ttlNote = args.flags.expired ? `  (${t.retentionClass}, ${t.ageDays.toFixed(1)}d old, ttl ${t.ttlDays}d)` : '';
    console.log(`  ${t.name}${t.dir ? '/' : ''}${ttlNote}`);
  }
  console.log('');
  // FR-703: report what is ACTUALLY present and being left alone, rather
  // than a hardcoded 5-name string that drifted behind the real config
  // surface (risk-config.yml, profile.yml, suppressions.yml, and others were
  // silently omitted from the old message even though they were already
  // correctly never wiped).
  const targetNames = new Set(targets.map(t => t.name));
  const heldNames = new Set(heldDetail.map(h => h.name));
  const preserved = heldDetail.map(h => h.name + (h.dir ? '/' : ''));
  const preservedDetail = heldDetail.map(h => ({ name: h.name, reason: h.reason }));
  for (const entry of await fsp.readdir(stateDirPath, { withFileTypes: true })) {
    if (keep.has(entry.name) || targetNames.has(entry.name) || heldNames.has(entry.name)) continue;
    if (!args.flags.expired && GENERATED.has(entry.name)) continue;
    preserved.push(entry.name + (entry.isDirectory() ? '/' : ''));
    preservedDetail.push({
      name: entry.name,
      reason: args.flags.expired && GENERATED.has(entry.name)
        ? 'generated artifact still within its retention TTL'
        : 'operator-authored configuration',
    });
  }
  if (preserved.length) {
    console.log(args.flags.expired
      ? `Preserving operator-authored config and generated artifacts still within their TTL: ${preserved.sort().join(', ')}`
      : `Preserving operator-authored config: ${preserved.sort().join(', ')}`);
  }
  // FR-706: every reset invocation — dry-run or applied — leaves a durable,
  // structured record of what it planned, deleted, preserved, or failed to
  // delete, not just console output that vanishes once the terminal
  // scrolls past it.
  const { buildDeletionReport, writeDeletionReport } = await import('../src/posture/state-lifecycle-report.js');
  const mode = args.flags.expired ? 'reset --expired' : 'reset';
  if (!args.flags.yes) {
    console.log('');
    console.log('Pass --yes to proceed (or --keep <name,name> to spare specific items).');
    writeDeletionReport(scanRoot, buildDeletionReport({
      mode, dryRun: true, root: scanRoot,
      items: targets.map(t => ({
        name: t.name, dir: !!t.dir, status: 'planned',
        retentionClass: t.retentionClass || null, ageDays: t.ageDays ?? null, ttlDays: t.ttlDays ?? null,
      })),
      preserved: preservedDetail,
    }));
    return 0;
  }
  const outcomes = [];
  for (const t of targets) {
    const p = path.join(stateDirPath, t.name);
    const base = { name: t.name, dir: !!t.dir, retentionClass: t.retentionClass || null, ageDays: t.ageDays ?? null, ttlDays: t.ttlDays ?? null };
    try {
      if (t.dir) await fsp.rm(p, { recursive: true, force: true });
      else await fsp.rm(p, { force: true });
      outcomes.push({ ...base, status: 'deleted' });
    } catch (e) {
      console.error(`reset: failed to remove ${p}: ${e.message}`);
      outcomes.push({ ...base, status: 'failed', error: e.message });
    }
  }
  const failedCount = outcomes.filter(o => o.status === 'failed').length;
  console.log(`Reset ${outcomes.length - failedCount} item(s)${failedCount ? `, ${failedCount} failed` : ''}. Operator-authored config preserved.`);
  const reportPath = writeDeletionReport(scanRoot, buildDeletionReport({
    mode, dryRun: false, root: scanRoot, items: outcomes, preserved: preservedDetail,
  }));
  if (reportPath) console.log(`Deletion report: ${path.relative(scanRoot, reportPath)}`);
  return failedCount ? 1 : 0;
}

// `agentic-security export --out <dir> [--root <path>]`
//
// FR-706 (assurance-hardening PRD): the "exported" half of "operators can
// prove what was exported, deleted, retained, or failed." Copies every
// CURRENTLY-PRESENT registered artifact — generated AND operator-config —
// from .agentic-security/ into an operator-chosen destination, alongside a
// manifest naming exactly what was copied (with a content hash for files)
// and what failed. Unlike `reset`, classification does not gate inclusion:
// an export is a snapshot for the operator's own records, migration, or
// legal-preservation purposes, not a deletion decision.
async function cmdExport(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const stateDirPath = stateDir(scanRoot);
  if (!fs.existsSync(stateDirPath)) {
    console.log(`No state to export at ${stateDirPath}`);
    return 0;
  }
  if (!args.flags.out) {
    console.error('export: --out <dir> is required.');
    return 2;
  }
  const outDir = path.resolve(args.flags.out);
  await fsp.mkdir(outDir, { recursive: true });

  const { ARTIFACT_REGISTRY } = await import('../src/posture/artifact-registry.js');
  const { buildExportReport, writeExportReport } = await import('../src/posture/state-lifecycle-report.js');
  const { createHash } = await import('node:crypto');
  const present = new Set((await fsp.readdir(stateDirPath, { withFileTypes: true })).map(e => e.name));

  const items = [];
  for (const artifact of ARTIFACT_REGISTRY) {
    if (!present.has(artifact.name)) continue;
    const src = path.join(stateDirPath, artifact.name);
    const dest = path.join(outDir, artifact.name);
    try {
      await fsp.mkdir(path.dirname(dest), { recursive: true });
      if (artifact.kind === 'dir') {
        await fsp.cp(src, dest, { recursive: true });
        items.push({ name: artifact.name, classification: artifact.classification, retentionClass: artifact.retentionClass || null, status: 'exported', sha256: null });
      } else {
        await fsp.copyFile(src, dest);
        const sha256 = createHash('sha256').update(fs.readFileSync(src)).digest('hex');
        items.push({ name: artifact.name, classification: artifact.classification, retentionClass: artifact.retentionClass || null, status: 'exported', sha256 });
      }
    } catch (e) {
      items.push({ name: artifact.name, classification: artifact.classification, retentionClass: artifact.retentionClass || null, status: 'failed', error: e.message });
    }
  }

  const report = buildExportReport({ root: scanRoot, outDir, items });
  const manifestPath = path.join(outDir, 'export-manifest.json');
  await fsp.writeFile(manifestPath, JSON.stringify(report, null, 2) + '\n');
  writeExportReport(scanRoot, report); // last-action record kept under .agentic-security/ too, same as deletion-report.json

  const failedCount = items.filter(i => i.status === 'failed').length;
  console.log(`Exported ${items.length - failedCount} artifact(s) to ${outDir}${failedCount ? `, ${failedCount} failed` : ''}.`);
  console.log(`Manifest: ${manifestPath}`);
  return failedCount ? 1 : 0;
}

// `agentic-security legal-hold add --artifact <name> --owner <id> --reason <text> [--expires <date>]`
// `agentic-security legal-hold remove --artifact <name>`
// `agentic-security legal-hold list [--all]`
//
// FR-707 (assurance-hardening PRD): identity-bound (--owner), reasoned
// (--reason), time-bounded where applicable (--expires is optional — an
// indefinite hold has no end date), and auditable (`list` reads back
// exactly what was recorded). See posture/legal-hold.js for the full
// design rationale and how this is enforced inside `cmdReset`.
async function cmdLegalHold(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const sub = args._[1];
  const { addLegalHold, removeLegalHold, listLegalHolds } = await import('../src/posture/legal-hold.js');

  if (sub === 'add') {
    const result = addLegalHold(scanRoot, {
      artifact: args.flags.artifact, owner: args.flags.owner, reason: args.flags.reason, expires_at: args.flags.expires,
    });
    if (!result.ok) { console.error(`legal-hold add: ${result.reason}`); return 2; }
    console.log(`Legal hold placed on "${result.hold.artifact}" (owner: ${result.hold.owner}${result.hold.expires_at ? `, expires ${result.hold.expires_at}` : ', indefinite'}).`);
    return 0;
  }
  if (sub === 'remove') {
    if (!args.flags.artifact) { console.error('legal-hold remove: --artifact <name> is required.'); return 2; }
    const removedCount = removeLegalHold(scanRoot, args.flags.artifact);
    console.log(removedCount ? `Removed ${removedCount} hold(s) on "${args.flags.artifact}".` : `No hold found on "${args.flags.artifact}".`);
    return 0;
  }
  if (sub === 'list' || !sub) {
    const holds = listLegalHolds(scanRoot, { includeExpired: !!args.flags.all });
    if (!holds.length) { console.log(args.flags.all ? 'No legal holds recorded (ever).' : 'No active legal holds.'); return 0; }
    for (const h of holds) {
      console.log(`  ${h.artifact}  owner=${h.owner}  reason="${h.reason}"  expires=${h.expires_at || 'never'}  created=${h.created_at}`);
    }
    return 0;
  }
  console.error(`legal-hold: unknown subcommand "${sub}" (expected add|remove|list).`);
  return 2;
}

// `agentic-security calibration-feedback record --finding-id <id> --outcome accepted-risk|realized-incident [--note <text>]`
// `agentic-security calibration-report`
//
// FR-806 (assurance-hardening PRD): genuinely opt-in — nothing here is ever
// written by a scan. See posture/calibration-feedback.js for the full
// scoping rationale (why "aggregated" means within-installation, why the
// record snapshots only prediction signals and never file/line/vuln text).
async function cmdCalibrationFeedback(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const sub = args._[1];
  const { recordCalibrationFeedback, OUTCOMES } = await import('../src/posture/calibration-feedback.js');

  if (sub === 'record') {
    const result = recordCalibrationFeedback(scanRoot, {
      findingId: args.flags['finding-id'], outcome: args.flags.outcome, note: args.flags.note,
    });
    if (!result.ok) { console.error(`calibration-feedback record: ${result.reason}`); return 2; }
    // The persisted record.findingId is privacy-safe (a hash), not the
    // caller's own input -- echo back what the operator actually typed.
    console.log(`Recorded "${result.record.outcome}" for finding ${args.flags['finding-id']}.`);
    return 0;
  }
  console.error(`calibration-feedback: unknown subcommand "${sub}" (expected record --finding-id <id> --outcome ${OUTCOMES.join('|')} [--note <text>]).`);
  return 2;
}

async function cmdCalibrationReport(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const { buildCalibrationReport, renderCalibrationReportSummary } = await import('../src/posture/calibration-feedback.js');
  const report = buildCalibrationReport(scanRoot);
  if (args.flags.format === 'json') { writeStdout(JSON.stringify(report, null, 2) + '\n'); return 0; }
  const summary = renderCalibrationReportSummary(report);
  console.log(summary || 'No calibration feedback recorded yet — this is opt-in; see `calibration-feedback record --help`.');
  return 0;
}

// `agentic-security rule-synth [--dry-run] [--threshold N]`
//
// FR-LEARN-6: read triage-feedback.json, group repeated FP verdicts by
// (family, dir prefix), and propose a suppression YAML when ≥ threshold
// (default 5) verdicts cluster. Writes to .agentic-security/rules-proposed/.
// Languages the Layer-1 IR parses. Anything else cannot be partitioned into a
// call-graph focus area, so feeding it to a hunter would spend tokens on files
// the confirmation gate can never corroborate.
async function cmdHunt(args) {
  const scanRoot = path.resolve(args.flags.root || args._[1] || '.');
  const { buildProjectIR } = await import('../src/ir/index.js');
  const { runDiscovery, selectHuntFiles } = await import('../src/discovery/index.js');
  const { LENSES } = await import('../src/discovery/lenses.js');

  // File selection (languages, ignored directories, the file cap) lives in discovery/index.js so a measurement of `hunt`
  // selects exactly what the CLI does.
  const { rels, fileContents, overCap, maxFiles } = await selectHuntFiles(scanRoot);
  if (overCap) {
    console.error(`agentic-security: ${rels.length} source files exceeds the ${maxFiles}-file hunt cap.`);
    console.error('Narrow the scope with --root <subdir>. Discovery is token-expensive and');
    console.error('unbounded fan-out on a large repository is the wrong default.');
    return 2;
  }

  // A hunt reads the project, builds the program model and then waits on a model for minutes: the same status line as a scan.
  const huntProgress = scanProgressReporter();
  const { perFile, callGraph } = buildProjectIR(fileContents, { onProgress: (p) => huntProgress({ phase: 'Program model', current: p.current || 0, total: p.total || 0, file: p.step }) });

  // Prior scan and triage verdicts feed the judge so a hunt does not re-report
  // what the rule engine already found or what a human already dismissed.
  let priorScan = null, triageFeedback = null;
  try { priorScan = JSON.parse(fs.readFileSync(statePath(scanRoot, 'last-scan.json'), 'utf8')); } catch {}
  try { triageFeedback = JSON.parse(fs.readFileSync(statePath(scanRoot, 'triage-feedback.json'), 'utf8')); } catch {}

  const lenses = args.flags.lens ? String(args.flags.lens).split(',').map(s => s.trim()).filter(Boolean) : undefined;
  const intFlag = (name) => (args.flags[name] ? parseInt(args.flags[name], 10) : undefined);
  const numFlag = (name) => (args.flags[name] ? Number(args.flags[name]) : undefined);
  // Contract-aware mode (contract-driven verification): `--contract <contract.json>` selects the service contract, `--ledger <file>` its
  // approval ledger. Opting in enables no paid call, no live access and no new execution authority: it adds the verified context
  // bundles of this root (from `context build`) to the hunter and the panel, and the qualification of every candidate. Nothing in the
  // default hunt changes without the flag.
  let contractMode;
  if (args.flags.contract) {
    const { loadContractForHunt } = await import('../src/contracts/cli.js');
    const loaded = await loadContractForHunt({ contractPath: path.resolve(String(args.flags.contract)), ledgerPath: args.flags.ledger ? path.resolve(String(args.flags.ledger)) : null, scanRoot, now: new Date().toISOString().slice(0, 10) });
    if (!loaded.ok) { console.error(`agentic-security: ${loaded.reason}`); for (const e of loaded.errors || []) console.error(`  ${e}`); return 2; }
    contractMode = loaded.contractMode;
    if (loaded.warnings.length) for (const w of loaded.warnings) console.error(`agentic-security: ${w}`);
  }
  // `--changed-since <ref>`: examine only the functions edited since that reference (and the ones calling an edited function).
  // It selects the per-function strategy, since a scope is a set of functions. A reference git cannot resolve stops the run:
  // hunting everything instead would spend a budget nobody asked for, and hunting nothing would read as clean.
  let huntScope = null;
  if (args.flags['changed-since']) {
    const { changedLinesSince } = await import('../src/discovery/change-scope.js');
    const ch = changedLinesSince(scanRoot, String(args.flags['changed-since']));
    if (!ch.ok) { console.error(`agentic-security: --changed-since: ${ch.reason}`); return 2; }
    huntScope = { ref: ch.ref, base: ch.base, changed: ch.changed };
  }
  const unitStrategy = args.flags.strategy === 'units' || !!huntScope;
  // `--strategy files`: one small read per file, the files chosen by the surface map (discovery/file-read.js). A scope is a set of
  // functions, so it cannot be combined with --changed-since; an unknown strategy name is refused rather than run as the default.
  if (args.flags.strategy !== undefined && !['units', 'files', 'areas'].includes(String(args.flags.strategy))) { console.error(`agentic-security: --strategy takes areas (the default), units or files, got ${String(args.flags.strategy).slice(0, 40)}`); return 2; }
  const fileStrategy = args.flags.strategy === 'files';
  if (fileStrategy && huntScope) { console.error('agentic-security: --strategy files reads whole files and cannot be limited by --changed-since; use --strategy units for a changed-code hunt'); return 2; }
  // A dollar ceiling needs something to price a call with. Without it the flag would be accepted and enforce nothing.
  const priced = numFlag('usd-per-mtok-in') !== undefined && numFlag('usd-per-mtok-out') !== undefined;
  if ((numFlag('usd-per-mtok-in') !== undefined) !== (numFlag('usd-per-mtok-out') !== undefined)) { console.error('agentic-security: --usd-per-mtok-in and --usd-per-mtok-out are given together'); return 2; }
  if (numFlag('max-cost-usd') !== undefined && !priced && numFlag('cost-per-call-usd') === undefined) { console.error('agentic-security: --max-cost-usd needs prices to enforce it: --usd-per-mtok-in <n> --usd-per-mtok-out <n> (metered from characters), or --cost-per-call-usd <n>'); return 2; }
  for (const n of ['max-cost-usd', 'usd-per-mtok-in', 'usd-per-mtok-out', 'cost-per-call-usd']) if (args.flags[n] !== undefined && !(Number.isFinite(numFlag(n)) && numFlag(n) >= 0)) { console.error(`agentic-security: --${n} takes a number that is not negative`); return 2; }
  // `--run-tests` executes the project's suite with a rewrite a model wrote from this source. It runs confined (writes only in
  // a throwaway copy, no network, a minimal environment) or not at all; `--run-tests-unconfined` is the stated exception, with
  // an allow-listed environment and nothing else held back.
  let testIsolation = null;
  if (args.flags['run-tests'] || args.flags['run-tests-unconfined']) {
    const { confinementAvailable } = await import('../src/fix/test-commands.js');
    testIsolation = args.flags['run-tests-unconfined'] ? 'scrubbed' : 'confined';
    if (testIsolation === 'confined' && !confinementAvailable()) { console.error('agentic-security: --run-tests needs a working confinement backend on this host and found none. Nothing was run. --run-tests-unconfined runs the suite with a reduced environment and no other restriction: the rewrite and the suite can read files and use the network.'); return 2; }
    if (testIsolation === 'scrubbed') console.error('agentic-security: --run-tests-unconfined: the suite runs with a reduced environment and NO confinement. A rewrite written from untrusted source is executed on this machine.');
  }
  const report = await runDiscovery(
    { perFileIR: perFile, callGraph, fileContents, priorScan, triageFeedback },
    {
      lenses,
      // `--strategy units`: the coverage-driven hunt, one verdict per function, resumed from the functions that have none.
      ...(unitStrategy ? { strategy: 'units', maxUnits: intFlag('max-units'), ...(huntScope ? { scope: huntScope } : {}) } : {}),
      ...(fileStrategy ? { strategy: 'files', maxFiles: intFlag('max-files'), focusChars: intFlag('focus-chars') } : {}),
      maxAreas: intFlag('max-areas'),
      // PRD Phase 0 / C3. Defaults live in discovery/index.js so the library is
      // bounded even when driven by something other than this CLI.
      maxLlmCalls: intFlag('max-llm-calls'),
      maxWallMs: intFlag('max-wall-ms'),
      maxCandidates: intFlag('max-candidates'),
      maxCostUsd: numFlag('max-cost-usd'),
      // `--max-tokens N`: stop when the estimate of tokens sent and received reaches N. `--full-panel`: ask every panel angle even
      // when the votes cast already decide the outcome.
      maxTokens: intFlag('max-tokens'),
      fullPanel: !!args.flags['full-panel'],
      usdPerMTokIn: numFlag('usd-per-mtok-in'),
      usdPerMTokOut: numFlag('usd-per-mtok-out'),
      // PRD C4 — persist and consult cross-run memory. `--no-memory` turns the memory off and keeps the root: the root also names the
      // project whose egress policy and redaction configuration apply (clearing it read another project's policy).
      scanRoot,
      memory: args.flags['no-memory'] ? false : undefined,
      forgetRefuted: !!args.flags['forget-refuted'],
      ...(contractMode ? { contractMode } : {}),
      // `--propose-fixes [--max-fixes N]`: a rewrite of one function per finding, kept only if its checks pass. Printed, never applied.
      ...(args.flags['propose-fixes'] ? { proposeFixes: { max: intFlag('max-fixes'), buildIR: (fc, file) => buildProjectIR({ [file]: fc[file] }),
        // `--run-tests`: the project's own tests run on a throwaway copy with the rewrite applied (this executes project code).
        ...(testIsolation ? { runTests: async (files) => { const { runTestsOnPatchedCopy } = await import('../src/fix/test-commands.js'); return runTestsOnPatchedCopy({ scanRoot, files, timeoutMs: intFlag('test-timeout-ms'), isolation: testIsolation }); } } : {}),
        // A syntax or compile check of the one patched file, with tools that do not execute it (fix/compile-check.js). On unless `--no-compile-check`.
        ...(args.flags['no-compile-check'] ? {} : { compileCheck: async (o) => { const { compileCheck } = await import('../src/fix/compile-check.js'); return compileCheck(o); } }) } } : {}),
      // `--witness [--max-witnesses N]`: a sandboxed attack run and control run per finding; the tier is printed, nothing is changed.
      // `--witness-scan-findings` (implies --witness) also sends the deterministic scan's findings through the same gate.
      ...(args.flags.witness || args.flags['witness-scan-findings'] ? { witnesses: { max: intFlag('max-witnesses'), ...(args.flags['witness-scan-findings'] ? { scanFindings: true } : {}) } } : {}),
      // PRD C2 — a comma-separated endpoint list turns on consensus.
      endpoints: args.flags.endpoints,
      costPerCallUsd: numFlag('cost-per-call-usd'),
      onProgress: huntProgress,
    },
  );
  clearScanProgressLine();

  const c = report.coverage;
  console.log('');
  if (c.unitLedger) {
    const u = c.unitLedger;
    console.log(`Discovery (coverage-driven) — ${rels.length} file(s), ${u.units} function(s): ${u.examinedClean} examined clean, ${u.examinedFlagged} flagged, ${u.examinedInPart ? `${u.examinedInPart} examined in part (too long for one prompt), ` : ''}${u.examinedSuspect ? `${u.examinedSuspect} suspect (text addressed to a reviewer), ` : ''}${u.blindSpots} with no verdict${u.carriedFromEarlierRuns ? ` (${u.carriedFromEarlierRuns} verdict(s) carried from earlier runs on unchanged code)` : ''}`);
    if (u.scope) console.log(`  scope: changed since ${u.scope.ref} (${u.scope.changedDirectly} function(s) edited, ${u.scope.callsChanged} calling an edited function); ${u.scope.unitsOutOfScope} other function(s) NOT examined in this run`);
    console.log(u.complete ? (u.scope ? '  every function in scope has a verdict' : '  every function has a verdict') : `  INCOMPLETE (stopped by ${u.stoppedBy}); run again to continue with: ${u.next.slice(0, 5).map((x) => `${x.file}:${x.line} ${x.name}`).join(', ')}`);
  } else
  console.log(`Discovery — ${rels.length} file(s), ${c.areasPlanned} focus area(s), ${c.lensesPerArea} lens(es) each`);
  if (report.contract) {
    const q = report.contract.qualification || {};
    console.log(`  contract: ${report.contract.ref}   approval: ${report.contract.approval ? report.contract.approval.state + (report.contract.approval.current ? '' : ' (not current authority)') : 'no ledger given'}   context: ${report.contract.context.state}${report.contract.context.reason ? ' (' + report.contract.context.reason + ')' : ''}`);
    console.log(`  qualification: ${q.qualified || 0} qualified, ${q['needs-context'] || 0} need context, ${q['contract-gap'] || 0} contract gap(s), ${q.disqualified || 0} disqualified (evidence-grounded)`);
    const contested = (report.candidatesAll || []).filter((x) => x.refutation?.contested).length;
    if (contested) console.log(`  contested: ${contested} candidate(s) a model majority opposed without a grounded blocker; kept with the objections`);
    if (report.contract.context.state !== 'complete') console.log('  NOTE: the context is not complete; nothing here is a clean pass, and every needs-context candidate is unresolved, not safe.');
  }
  console.log(`  areas hunted: ${c.areasHunted}/${c.areasPlanned} (fully: ${c.areasFullyHunted})   degraded runs: ${c.degradedRuns}/${report.runs.length}`);
  if (c.cost) console.log(`  cost: an estimated ${c.cost.estimatedUsd.toFixed(2)} US dollars${c.cost.maxUsd !== null ? ` of a ${c.cost.maxUsd.toFixed(2)} ceiling` : ''} (${c.cost.basis})`);
  console.log(`  budget: ${c.llmCalls}/${c.maxLlmCalls} LLM calls${c.budgetExhausted ? '  ← EXHAUSTED, run is incomplete' : ''}` +
    `${c.candidatesCapped ? `   ${c.candidatesCapped} candidate(s) capped` : ''}` +
    `${c.callsPerFinding !== null && c.callsPerFinding !== undefined ? `   ${c.callsPerFinding} calls/finding` : ''}`);
  if (c.modelUse) {
    const u = c.modelUse; const sv = u.saved || {}; const kept = [sv.fileReadingsCarried ? `${sv.fileReadingsCarried} file reading(s) reused` : '', sv.panelVerdictsCarried ? `${sv.panelVerdictsCarried} panel verdict(s) reused` : '', sv.votesNotNeeded ? `${sv.votesNotNeeded} vote(s) not needed` : ''].filter(Boolean);
    console.log(`  model use: about ${u.estimatedTokensIn} tokens sent, ${u.estimatedTokensOut} received${u.maxTokens !== null ? ` (ceiling ${u.maxTokens})` : ''}, an estimate from characters${kept.length ? `   not asked: ${kept.join(', ')}` : ''}`);
  }
  if (c.priorRuns !== null && c.priorRuns !== undefined) {
    console.log(`  memory: ${c.priorRuns} prior run(s)` +
      `${c.rememberedRefutals ? `, ${c.rememberedRefutals} candidate(s) skipped as already refuted` : ''}`);
    if (c.nextWave?.summary) console.log(`  next wave: ${c.nextWave.summary}`);
  }
  console.log(`  confirmation: ${JSON.stringify(c.confirmedByTier)}   panels: ${c.panelsRun} (undecided ${c.undecidedPanels})`);
  console.log('');

  if (report.fresh.length === 0) {
    console.log('No new candidates survived confirmation and refutation.');
  } else {
    const rc = report.rootCauses;
    console.log(`${report.fresh.length} new candidate finding(s)${rc && rc.distinct < report.fresh.length ? `, ${rc.distinct} distinct root cause(s)` : ''}:`);
    // One entry per root cause: the primary in full, the other reports of the same operation as locations beneath it.
    const fkey = (f) => String(f?.id || f?.stableId || `${f?.file}:${f?.line}:${f?.cwe}`);
    const byKey = new Map(report.fresh.map((f) => [fkey(f), f]));
    const shown = new Set();
    const printOne = (f) => {
      console.log(`  [${f.severity}] ${f.file}:${f.line}  ${f.vuln}`);
      console.log(`      lens=${f.discovery.lens} confirmation=${f.discovery.confirmation?.tier || 'unknown'}` +
        (f.unvetted ? '  UNVETTED: the refutation panel cast no vote; this survived by default, not on scrutiny' : ''));
    };
    for (const g of rc?.groups || []) {
      const p = byKey.get(g.primary.key); if (!p) continue;
      printOne(p); shown.add(g.primary.key);
      const rest = g.members.filter((m) => m.key !== g.primary.key);
      if (rest.length) {
        console.log(`      same root cause (${g.basis.join(', ')}), ${rest.length} more report(s): ${rest.slice(0, 8).map((m) => `${m.file}:${m.line}`).join(', ')}${rest.length > 8 ? `, +${rest.length - 8} more` : ''}`);
        for (const m of rest) shown.add(m.key);
      }
    }
    for (const f of report.fresh) if (!shown.has(fkey(f))) printOne(f);
  }
  if (report.duplicates.length || report.suppressed.length || report.refutedCandidates.length) {
    console.log('');
    console.log(`  (${report.duplicates.length} already known, ${report.suppressed.length} previously marked false positive, ` +
      `${report.refutedCandidates.length} refuted by the panel)`);
  }

  if (report.fixProposals) {
    const fp = report.fixProposals;
    console.log('');
    console.log(`Fix proposals: ${fp.attempted} attempted${fp.notAttempted ? `, ${fp.notAttempted} finding(s) past --max-fixes not attempted` : ''}: ${Object.entries(fp.byStatus).map(([k, v]) => `${v} ${k}`).join(', ') || 'none'}`);
    console.log('  Nothing was applied. "passed-checks" means the rewrite stays inside one function, still parses, keeps its parameters, and two');
    console.log(`  model checks found no way the weakness survives. ${args.flags['run-tests'] ? 'With --run-tests a proposal also needs no newly failing project test.' : 'The project\'s tests were NOT run (add --run-tests).'} Read a proposal before using it.`);
    for (const p of fp.proposals) {
      console.log('');
      console.log(`  [${p.status}${p.failedCheck ? `: ${p.failedCheck}` : ''}] ${p.finding.file}:${p.finding.line}  ${p.finding.vuln || ''}`);
      if (p.status !== 'passed-checks') { if (p.reason) console.log(`      ${String(p.reason).slice(0, 300)}`); continue; }
      console.log(`      ${p.function}, lines ${p.from}-${p.to}: ${p.explanation}`);
      if (p.compile) console.log(`      compile check: ${p.compile.status}${p.compile.tool ? ` (${p.compile.tool})` : ''}${p.compile.status !== 'passed' && p.compile.reason ? `: ${p.compile.reason}` : ''}`);
      if (p.tests) console.log(`      tests: ${p.tests.status}${p.tests.runner ? ` (${p.tests.runner}${p.tests.isolation ? `, ${p.tests.isolation}` : ''})` : ''}${p.tests.status !== 'passed' && p.tests.reason ? `: ${p.tests.reason}` : ''}`);
      for (const l of p.diffStat.imports) console.log(`      + ${l}   (added to the imports)`);
      const before = String(fileContents[p.file] || '').split('\n').slice(p.from - 1, p.to);
      const after = p.replacement.split('\n');
      for (const l of before) if (!after.includes(l)) console.log(`      - ${l}`);
      for (const l of after) if (!before.includes(l)) console.log(`      + ${l}`);
    }
  }

  if (report.witnesses) {
    const w = report.witnesses;
    console.log('');
    console.log(`Witnesses: ${w.attempted} attempted${w.notAttempted ? `, ${w.notAttempted} finding(s) past --max-witnesses not attempted` : ''}: ${w.byTier.confirmed || 0} confirmed, ${w.byTier.lead || 0} lead`);
    console.log('  "confirmed" means a sandboxed test showed the defect and the same test with a harmless input did not. A lead is not a');
    console.log('  rejection: the test could not be written or run, or ran and showed nothing. No package is installed for a test: a target that');
    console.log('  needs one the machine lacks stays a lead.');
    // Confirmed first, leads under their own heading: the two tiers are never one list.
    const printTiers = (results) => {
      const line = (r) => console.log(`    ${r.file}:${r.line}  ${r.cwe || ''}  ${r.witnessEvidence.oracle || ''}${r.witnessEvidence.reason ? `  (${String(r.witnessEvidence.reason).slice(0, 200)})` : ''}`);
      const confirmed = results.filter((r) => r.witnessTier === 'confirmed'); const leads = results.filter((r) => r.witnessTier !== 'confirmed');
      if (confirmed.length) { console.log('  Confirmed by a witness:'); confirmed.forEach(line); }
      if (leads.length) { console.log('  Leads (not confirmed, not rejected):'); leads.forEach(line); }
    };
    printTiers(w.results);
    if (w.scan) {
      console.log('');
      console.log(`Witnesses for the scan's own findings: ${w.scan.attempted} attempted${w.scan.notAttempted ? `, ${w.scan.notAttempted} past --max-witnesses not attempted` : ''}: ${w.scan.byTier.confirmed || 0} confirmed, ${w.scan.byTier.lead || 0} lead`);
      printTiers(w.scan.results);
    }
  }

  // PRD C5 — variant analysis. A confirmed finding is rarely alone: the same
  // root cause is usually copy-pasted, and the siblings often do not trip a
  // rule. sweepRootCauses already does this with exact accounting for scan
  // findings; discovery findings simply never reached it until now.
  if (report.fresh.length && !args.flags['no-variants']) {
    try {
      const { sweepRootCauses, formatSweepLedger } = await import('../src/posture/root-cause-sweep.js');
      const sweep = sweepRootCauses(report.fresh, fileContents, { confirmedOnly: false });
      const ledger = formatSweepLedger(sweep);
      if (ledger) {
        console.log('');
        console.log('Variant sweep (siblings of the findings above):');
        console.log(`  ${ledger}`);
      }
    } catch { /* the sweep is additive; never let it sink the report */ }
  }

  // Degradation is part of the output. A half-failed hunt must never read as a
  // clean one, so every reason is printed rather than summarised away.
  if (c.reasons.length) {
    console.log('');
    console.log('Coverage gaps:');
    for (const r of c.reasons) console.log(`  · ${r}`);
  }
  if (report.runs.length && c.degradedRuns === report.runs.length) {
    console.log('');
    console.log('EVERY hunter run degraded — this result says nothing about the code.');
    console.log('Set AGENTIC_SECURITY_LLM_ENDPOINT to enable discovery.');
  }

  // Advisory by design: discovery never gates. Exit 0 unless the scope was bad.
  console.log('');
  console.log(`Lenses available: ${LENSES.map(l => l.key).join(', ')}  (--lens a,b to narrow)`);
  return 0;
}

// Data Flow Explorer M4 sub-project 6c's final whole-branch review,
// findings F2/F3/F5-followup: every caller that discards a
// loadFreshLineageGraph result for staleness must also disclose WHY,
// distinguishing "no graph exists at all" from "a graph exists but isn't
// fresh for this scan" (never letting the latter print the former's
// "no lineage graph found" message, which would be actively false — a
// graph DOES exist, it just isn't trusted). Shared by cmdAttest's
// --obligations branch and cmdCompliance's --walkthrough/--report branch
// rather than duplicated a third time, since this predicate's own
// duplication was already flagged once (F3) as unacceptable for a safety
// disclosure.
function _lineageStalenessNoteLines(graphIsFresh, loaded, scan, subject) {
  if (graphIsFresh) return null;
  const capSubject = subject.charAt(0).toUpperCase() + subject.slice(1);
  if (!loaded.ok) {
    if (loaded.reason === 'missing') {
      return [
        'NOTE: no lineage graph found (AGENTIC_SECURITY_LINEAGE_DEEP=1 was not set on',
        `the scan that produced last-scan.json) — ${subject} reads "unknown", by design.`,
      ];
    }
    return [
      `NOTE: lineage graph could not be loaded (${loaded.reason}: ${loaded.message})`,
      `— ${subject} reads "unknown", by design.`,
    ];
  }
  if (scan.scanHealth?.lineageAnalysis?.failure) {
    return [
      'NOTE: a lineage graph exists on disk, but this scan\'s own lineage build',
      `failed (${scan.scanHealth.lineageAnalysis.failure}) — ignoring the stale graph`,
      'rather than asserting a fact about code it may no longer reflect.',
      `${capSubject} reads "unknown", by design.`,
    ];
  }
  return [
    'NOTE: a lineage graph exists on disk from an earlier deep scan, but this scan',
    'did not run one (AGENTIC_SECURITY_LINEAGE_DEEP=1 was not set) — ignoring the',
    'stale graph rather than asserting a fact about code it may no longer reflect.',
    `${capSubject} reads "unknown", by design.`,
  ];
}

// PRD D2 — emit signed, per-finding evidence bundles, and verify them.
//
// `attest` needs our private key. `verify-attestation` needs ONLY a public key,
// which is the entire point: a buyer or auditor checks the artefact without ever
// having had access to anything of ours.
/**
 * `compliance` — framework assessment from the CLI.
 *
 * Reads the LAST SCAN rather than running a new one. A compliance answer is a
 * statement about a scan that happened, and silently re-scanning here would
 * make the number depend on when you asked rather than on what was measured —
 * the same class of confusion as a benchmark that mutates its own corpus. If
 * there is no scan to read, this says so and exits non-zero instead of
 * assessing an empty project, which would report controls as satisfied on the
 * strength of having looked at nothing.
 */
async function cmdCompliance(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const fmt = String(args.flags.format || 'cli');
  const {
    assessPrivacyFramework, PRIVACY_FRAMEWORK_ID, BUCKETS,
  } = await import('../src/posture/privacy-framework.js');
  const { listFrameworks, loadFramework, evaluateFramework, renderWalkthrough } =
    await import('../src/posture/auditor-walkthrough.js');

  if (args.flags.list) {
    const fws = listFrameworks(scanRoot);
    if (fmt === 'json') { writeStdout(JSON.stringify(fws, null, 2) + '\n'); return 0; }
    for (const f of fws) console.log(`  ${f.id.padEnd(20)} ${f.name}  [${f.source}]`);
    return 0;
  }

  let scan;
  try { scan = JSON.parse(fs.readFileSync(statePath(scanRoot, 'last-scan.json'), 'utf8')); }
  catch {
    console.error('No .agentic-security/last-scan.json — run `agentic-security scan .` first.');
    console.error('Refusing to assess an unscanned project: every control would report as');
    console.error('unassessed, which is correct but useless, and one flag away from looking clean.');
    return 2;
  }
  // The engine records this two ways depending on the emit path; take either.
  scan.filesScanned = scan._scanMeta?.filesScanned ?? scan.scanned?.files ?? 0;

  // `--report <fw>` is accepted as a synonym for `--walkthrough <fw>`: the
  // slash-command surface has always spelled it that way, and it previously
  // reached the frameworks only through an inlined node call in commands/
  // rather than through this CLI. One code path, two spellings.
  const wt = args.flags.walkthrough || args.flags.report;
  if (wt && wt !== true) {
    const fw = loadFramework(scanRoot, String(wt));
    if (!fw) {
      console.error(`Unknown framework "${wt}". Try --list.`);
      return 2;
    }
    // Final whole-branch review finding R2 (sub-project 6c), fixed here
    // rather than merely disclosed: `scan.lineageGraph` is NEVER present
    // in last-scan.json (see the identical, already-fixed defect in
    // cmdAttest's --obligations branch above — engine.js only assigns
    // scan.lineageGraph in-process; bin/agentic-security.js strips it
    // before persisting, since the real graph gets its own signed
    // artifact). --walkthrough has read scan.lineageGraph directly since
    // it shipped in sub-project 6b, so every graph: mapping has always
    // read "unknown" through this command regardless of whether
    // AGENTIC_SECURITY_LINEAGE_DEEP=1 was ever set. Same shared, freshness
    // -checked loader --obligations uses (loadFreshLineageGraph's own
    // header has the full staleness reasoning).
    const { loadFreshLineageGraph } = await import('../src/server/graph-loader.js');
    const { graph: wtGraph, fresh: wtGraphIsFresh, loaded: wtLoaded } = loadFreshLineageGraph(scanRoot, scan);
    const evaluation = evaluateFramework(scanRoot, fw, { ...scan, lineageGraph: wtGraph });
    // `--truth`: restate every control in the six-state truth model (assessed_satisfied, assessed_not_satisfied, not_assessed, not_applicable,
    // requires_human_review, insufficient_evidence) with explicit denominators, instead of the evaluator's four statuses.
    if (args.flags.truth === true && (fmt === 'oscal' || fmt === 'json')) {
      const { assessFrameworkTruth } = await import('../src/posture/compliance-truth.js');
      let notApplicable = {};
      try { notApplicable = JSON.parse(fs.readFileSync(statePath(scanRoot, 'compliance-applicability.json'), 'utf8'))?.[fw.id] || {}; } catch { /* none declared */ }
      const truth = assessFrameworkTruth(fw, evaluation, { scanStatus: scan.scanHealth?.status, scanExaminedFiles: scan.filesScanned > 0, notApplicable });
      if (fmt === 'json') { writeStdout(JSON.stringify(truth, null, 2) + '\n'); return 0; }
      const { toOSCALCompliance, complianceRowsFromTruth } = await import('../src/report/oscal.js');
      writeStdout(JSON.stringify(toOSCALCompliance(fw, complianceRowsFromTruth(truth), { startedAt: scan.startedAt || scan._scanMeta?.startedAt }), null, 2) + '\n');
      return 0;
    }
    if (fmt === 'oscal') {
      const { toOSCALCompliance, complianceRowsFromEvaluation } = await import('../src/report/oscal.js');
      writeStdout(JSON.stringify(
        toOSCALCompliance(fw, complianceRowsFromEvaluation(evaluation), { startedAt: scan.startedAt || scan._scanMeta?.startedAt }),
        null, 2) + '\n');
      return 0;
    }
    if (fmt === 'json') { writeStdout(JSON.stringify(evaluation, null, 2) + '\n'); return 0; }
    console.log(renderWalkthrough(fw, evaluation, {}));
    // Scoped re-review finding (non-blocking, fixed): a stale/missing
    // graph used to be discarded here with no disclosure at all — the
    // same F2 gap already fixed for `attest --obligations`, unfixed on
    // this sibling surface. Only the plain narrative gets the NOTE
    // (never --format json/oscal, which must stay machine-parseable).
    const wtNote = _lineageStalenessNoteLines(wtGraphIsFresh, wtLoaded, scan, 'every graph: mapping in this walkthrough');
    if (wtNote) { console.log(''); for (const line of wtNote) console.log(line); }
    return 0;
  }

  // Default mode is --privacy: it is the only framework with a remediation
  // layer, so it is the only one where a CLI exit code means anything.
  const r = assessPrivacyFramework(scanRoot, scan);
  if (!r) { console.error(`Framework ${PRIVACY_FRAMEWORK_ID} could not be loaded.`); return 2; }

  const gapsOnly = !!args.flags.gap;
  if (fmt === 'oscal') {
    // The privacy assessment's own bucket model, not evaluateFramework's — see
    // complianceRowsFromPrivacy for why `engine-gap` must not become a control
    // failure. `--gap` is deliberately NOT applied here: an OSCAL document that
    // silently omitted the satisfied controls would understate what was
    // reviewed, and reviewed-controls would then disagree with the findings.
    const { toOSCALCompliance, complianceRowsFromPrivacy } = await import('../src/report/oscal.js');
    const fwMeta = loadFramework(scanRoot, PRIVACY_FRAMEWORK_ID) || { id: PRIVACY_FRAMEWORK_ID, name: r.frameworkName };
    writeStdout(JSON.stringify(
      toOSCALCompliance(fwMeta, complianceRowsFromPrivacy(r), { startedAt: scan.startedAt || scan._scanMeta?.startedAt }),
      null, 2) + '\n');
    return args.flags['fail-on'] === 'gap' && r.summary.gap > 0 ? 1 : 0;
  }
  if (fmt === 'json') {
    writeStdout(JSON.stringify(gapsOnly ? { ...r, controls: r.controls.filter(c => c.bucket === 'gap') } : r, null, 2) + '\n');
  } else if (fmt === 'md') {
    console.log(fs.readFileSync(statePath(scanRoot, 'privacy-framework.md'), 'utf8'));
  } else {
    console.log(`\n${r.frameworkName}\n`);
    console.log(`  ${r.interpretation}\n`);
    for (const b of BUCKETS) {
      const rows = r.controls.filter(c => c.bucket === b);
      if (!rows.length || (gapsOnly && b !== 'gap')) continue;
      console.log(`  ${b} (${rows.length})`);
      for (const c of rows) {
        console.log(`    ${c.id.padEnd(11)} ${c.summary.slice(0, 84)}`);
        const f = r.findings.find(x => x.id === `privacy-framework:${c.id}`);
        if (f) console.log(`                → ${f.remediation}`);
      }
      console.log('');
    }
    console.log('  A control that is "manual" or "engine-gap" is NOT evidence of compliance.');
    console.log('  This organizes scanner evidence; a licensed assessor owns the attestation.\n');
  }

  // --fail-on gap is opt-in. A compliance opinion becomes a build failure only
  // when someone asks for it; defaulting to non-zero would break every pipeline
  // that adds this command to see the report.
  if (args.flags['fail-on'] === 'gap' && r.summary.gap > 0) return 1;
  return 0;
}

async function cmdAttest(args) {
  const scanRoot = path.resolve(args.flags.root || '.');

  if (args.flags.provenance) {
    const {
      buildProvenanceEvidenceBundle, signProvenanceEvidenceBundle, ensureKeyPair,
    } = await import('../src/posture/provenance-evidence-bundle.js');

    let scan;
    try { scan = JSON.parse(fs.readFileSync(statePath(scanRoot, 'last-scan.json'), 'utf8')); }
    catch { console.error('No .agentic-security/last-scan.json — run a scan first.'); return 2; }

    const findings = scan.findings || [];
    const wanted = args.flags.provenance === true ? undefined : args.flags.provenance;
    // `--provenance` alone (boolean flag) attests every finding WITH
    // findingProvenance present; `--provenance <id>` scopes to one.
    const subset = (wanted ? findings.filter((f) => f.id === wanted || f.stableId === wanted) : findings)
      .filter((f) => f.findingProvenance);
    if (!subset.length) {
      console.error(wanted ? `No finding matching "${wanted}" with findingProvenance.` : 'No findings with findingProvenance to attest.');
      return 2;
    }

    const kp = ensureKeyPair();
    if (kp.created) console.error(`Generated a new signing key at ${kp.privateKey} (public: ${kp.publicKey}).`);

    const outDir = statePath(scanRoot, 'attestations');
    fs.mkdirSync(outDir, { recursive: true });
    // repoIdentity: best-effort, from the same `git remote` lookup other
    // provenance modules avoid (no such lookup exists yet) — keep it simple,
    // pass null when unavailable rather than inventing a git-remote reader
    // here. A future task can enrich this; the field degrades honestly.
    const meta = { engineVersion: scan.engineVersion || null, repoIdentity: null, head: scan.commit || null };

    let n = 0;
    for (const f of subset) {
      const bundle = signProvenanceEvidenceBundle(buildProvenanceEvidenceBundle(f, meta), kp.privateKeyPem);
      const name = `provenance-${(f.stableId || f.id || `finding-${n}`)}.json`.replace(/[^\w.-]/g, '_');
      fs.writeFileSync(path.join(outDir, name), JSON.stringify(bundle, null, 2) + '\n');
      n++;
    }
    console.log(`Signed ${n} provenance evidence bundle(s) → ${path.relative(scanRoot, outDir)}/`);
    console.log(`Public key (share this with whoever verifies): ${kp.publicKey}`);
    console.log('');
    console.log('A bundle proves its contents are unmodified since signing. It does NOT');
    console.log('prove the origin commit is correctly identified — read confidence.level.');
    return 0;
  }

  // Data Flow Explorer M4 sub-project 6c: a signed evidence pack for a
  // Regulatory Obligation Overlay framework evaluation (FR-504). Unlike
  // `--provenance` (a broad "attest everything" toggle with an optional
  // narrowing id), `--obligations` genuinely REQUIRES a framework id — an
  // evidence pack only exists per framework, and no "attest every
  // framework" loop exists anywhere in this codebase.
  if (args.flags.obligations) {
    const frameworkId = args.flags.obligations === true ? null : args.flags.obligations;
    if (!frameworkId) {
      const { listFrameworks } = await import('../src/posture/auditor-walkthrough.js');
      console.error('Usage: agentic-security attest --obligations <framework-id>');
      console.error(`Bundled frameworks: ${listFrameworks(scanRoot).map((f) => f.id).join(', ')}`);
      return 2;
    }
    const { loadFramework, evaluateFramework } = await import('../src/posture/auditor-walkthrough.js');
    const {
      buildObligationEvidencePack, signObligationEvidencePack, ensureKeyPair,
    } = await import('../src/posture/obligation-evidence-pack.js');
    // Task-2 review finding (blocking): scan.lineageGraph is NEVER present
    // in last-scan.json — bin/agentic-security.js's own scan persistence
    // deletes it before writing (`delete persistedScan.lineageGraph`,
    // Sub-project E increment 5's own comment: "the lineage graph gets its
    // OWN artifact file, never duplicated inside last-scan.json"). The real
    // graph lives at .agentic-security/lineage-graph.json, signed
    // separately — cmdExplore already established the correct way to read
    // it. Final-review finding B2/F1 (blocking): a stale copy of that file
    // must never be trusted just because it exists — see
    // loadFreshLineageGraph's own header for the full reasoning
    // (shared with compliance --walkthrough below, which had the
    // identical gap).
    const { loadFreshLineageGraph } = await import('../src/server/graph-loader.js');

    let scan;
    try { scan = JSON.parse(fs.readFileSync(statePath(scanRoot, 'last-scan.json'), 'utf8')); }
    catch { console.error('No .agentic-security/last-scan.json — run a scan first.'); return 2; }

    const fw = loadFramework(scanRoot, frameworkId);
    if (!fw) { console.error(`Unknown framework: ${frameworkId}`); return 2; }

    const { graph, fresh: graphIsFresh, loaded } = loadFreshLineageGraph(scanRoot, scan);

    const evaluation = evaluateFramework(scanRoot, fw, { ...scan, lineageGraph: graph });
    const pack = buildObligationEvidencePack({
      graph,
      framework: fw,
      evaluation,
      scanHealth: scan.scanHealth ?? null,
      // Final whole-branch review finding B1 (blocking): these three
      // fields live under scan.attestation (set by computeRunAttestation
      // at scan time — bin/agentic-security.js's own `scan.attestation =
      // computeRunAttestation({...})` call), never at the top level of
      // last-scan.json — reading scan.engineVersion etc. directly always
      // read undefined, leaving reproducibility permanently null through
      // the real CLI. NOTE: the sibling attest (finding-bundle) and
      // attest --provenance code paths a little above this branch read
      // the SAME wrong top-level fields and carry the identical,
      // pre-existing bug — real, disclosed, but out of this sub-project's
      // scope to fix (they predate this branch's own diff).
      engineVersion: scan.attestation?.engineVersion || null,
      rulesetVersion: scan.attestation?.rulesetVersion || null,
      bundleSha: scan.attestation?.bundleSha || null,
    });

    const kp = ensureKeyPair();
    if (kp.created) console.error(`Generated a new signing key at ${kp.privateKey} (public: ${kp.publicKey}).`);

    const outDir = statePath(scanRoot, 'attestations');
    fs.mkdirSync(outDir, { recursive: true });
    const signed = signObligationEvidencePack(pack, kp.privateKeyPem);
    const name = `evidence-pack-${frameworkId}.json`.replace(/[^\w.-]/g, '_');
    fs.writeFileSync(path.join(outDir, name), JSON.stringify(signed, null, 2) + '\n');

    console.log(`Signed evidence pack for ${frameworkId} → ${path.relative(scanRoot, path.join(outDir, name))}`);
    console.log(`Public key (share this with whoever verifies): ${kp.publicKey}`);
    console.log('');
    // Final whole-branch review finding R1 (recommended, fixed): the
    // summary line named only unknown/manual/acceptedExceptions — an
    // auditor scanning this output for a real, assessed gap_detected fact
    // (the state a graph: predicate actually failing produces) saw "0 0 0"
    // and nothing else, the same "a real gap can hide under an all-clear
    // summary" failure class auditor-walkthrough.js's own ⚠️ prefix
    // already exists to prevent (sub-project 6b's own final review).
    const gapCount = pack.facts.filter((f) => f.state === 'gap_detected').length;
    console.log(`  facts: ${pack.facts.length}  ${gapCount > 0 ? '⚠️ gaps: ' + gapCount + '  ' : ''}unknown: ${pack.unknownItems.length}  manual: ${pack.manualItems.length}  accepted exceptions: ${pack.acceptedExceptions.length}`);
    console.log('');
    console.log('A pack proves its contents are unmodified since signing. It does NOT');
    console.log('certify compliance — read the pack\'s own `disclaimer` field.');
    // Final whole-branch review finding F2 (recommended, fixed): this
    // NOTE previously keyed on `!loaded.ok`, so the B2/F1 staleness guard
    // above could silently discard a real graph with NO disclosure at
    // all — an operator saw "unknown: 1" and nothing explaining why, even
    // though a signed graph genuinely existed on disk. Keyed on
    // `!graphIsFresh` instead (via the shared helper above
    // cmdCompliance), so every path that discards a graph also explains
    // why.
    const obNote = _lineageStalenessNoteLines(graphIsFresh, loaded, scan, 'every graph: fact in this pack');
    if (obNote) { console.log(''); for (const line of obNote) console.log(line); }
    return 0;
  }

  const {
    ensureKeyPair, buildEvidenceBundle, signEvidenceBundle,
  } = await import('../src/posture/evidence-bundle.js');

  let scan;
  try { scan = JSON.parse(fs.readFileSync(statePath(scanRoot, 'last-scan.json'), 'utf8')); }
  catch { console.error('No .agentic-security/last-scan.json — run a scan first.'); return 2; }

  const findings = scan.findings || [];
  const wanted = args.flags.id;
  const subset = wanted ? findings.filter(f => f.id === wanted || f.stableId === wanted) : findings;
  if (!subset.length) {
    console.error(wanted ? `No finding matching "${wanted}".` : 'No findings to attest.');
    return 2;
  }

  const kp = ensureKeyPair();
  if (kp.created) console.error(`Generated a new signing key at ${kp.privateKey} (public: ${kp.publicKey}).`);

  const outDir = statePath(scanRoot, 'attestations');
  fs.mkdirSync(outDir, { recursive: true });
  const meta = {
    engineVersion: scan.engineVersion || null,
    rulesetVersion: scan.rulesetVersion || null,
    bundleSha: scan.bundleSha || null,
    commit: scan.commit || null,
  };

  let n = 0;
  for (const f of subset) {
    const bundle = signEvidenceBundle(buildEvidenceBundle(f, meta), kp.privateKeyPem);
    const name = `${(f.stableId || f.id || `finding-${n}`)}.json`.replace(/[^\w.-]/g, '_');
    fs.writeFileSync(path.join(outDir, name), JSON.stringify(bundle, null, 2) + '\n');
    n++;
  }
  console.log(`Signed ${n} evidence bundle(s) → ${path.relative(scanRoot, outDir)}/`);
  console.log(`Public key (share this with whoever verifies): ${kp.publicKey}`);
  console.log('');
  console.log('A bundle proves its contents are unmodified since signing. It does NOT');
  console.log('prove the finding is real — read evidence.proofTier for that.');
  return 0;
}

// R4/D2 correctness follow-up: attestation.js ships TWO independent
// verifiers — verifyEvidenceBundle (per-finding, Ed25519, self-contained —
// only needs a public key) and verifyRunAttestation (whole-run, per-install
// HMAC, NOT self-contained — needs the caller to also supply the finding
// set to re-derive against). This CLI command only ever called the first;
// the second had zero production callers anywhere in the repo (confirmed by
// grep — only test/attestation.test.js called it). Auto-detect which
// artifact was handed in and dispatch to the matching verifier instead of
// silently misinterpreting a run-attestation as a (structurally different)
// evidence bundle.
function _asRunAttestation(obj) {
  if (obj && typeof obj.digest === 'string' && obj.canonicalisation) return obj;
  if (obj && obj.attestation && typeof obj.attestation.digest === 'string') return obj.attestation;
  return null;
}

// Verifies a run attestation the ONLY way it can be verified: by re-deriving
// the digest from a fresh scan and comparing. Unlike an evidence bundle
// (self-contained, just needs a public key), a run attestation is a claim
// about a FINDING SET, not a standalone signed blob — "does scanning this
// codebase right now reproduce the exact digest an earlier run attested"
// is the actual, meaningful question this command answers.
async function cmdVerifyRunAttestation(attestation, args) {
  const projectPath = path.resolve(args.flags.against || '.');
  if (!fs.existsSync(projectPath)) {
    console.error(`--against path does not exist: ${projectPath}`);
    return 2;
  }
  console.log(`Re-scanning ${projectPath} to check it reproduces the attested digest...`);
  const { runScan } = await import('../src/runScan.js');
  const { normalizeFindings } = await import('../src/report/index.js');
  const { effectiveVersion } = await import('../src/posture/ruleset-version.js');
  const { verifyRunAttestation } = await import('../src/posture/attestation.js');
  const { scan } = await runScan(projectPath, { onProgress: scanProgressReporter() });
  clearScanProgressLine();
  const r = verifyRunAttestation(attestation, {
    findings: normalizeFindings(scan),
    engineVersion: PKG_VERSION,
    rulesetVersion: effectiveVersion(projectPath).version,
    bundleSha: _bundleSha(),
    root: projectPath,
  });
  if (!r.ok) {
    console.error(`✗ INVALID — ${r.reason}`);
    return 1;
  }
  console.log('✓ VALID — a fresh scan of this project reproduces the attested digest exactly.');
  console.log('');
  console.log(`  digest:          ${attestation.digest}`);
  console.log(`  findingCount:    ${attestation.findingCount}`);
  console.log(`  proves:          ${attestation.proves}`);
  console.log(`  does NOT prove:  ${attestation.doesNotProve}`);
  return 0;
}

// `release-view <package.json>`: the developer, CISO and auditor views of one signed release package, built from the same findings (E7-07).
async function cmdReleaseView(args) {
  const file = args._[1];
  if (!file) { console.error('Usage: agentic-security release-view <release-package.json> [--view developer|ciso|auditor|all] [--format text|json|html] [--previous <older-package.json>] [--public-key <path>]'); return 2; }
  let pkg; let previous = null;
  try { pkg = JSON.parse(fs.readFileSync(path.resolve(file), 'utf8')); } catch (e) { console.error(`Could not read the package: ${e.message}`); return 2; }
  if (args.flags.previous) { try { previous = JSON.parse(fs.readFileSync(path.resolve(String(args.flags.previous)), 'utf8')); } catch (e) { console.error(`Could not read the previous package: ${e.message}`); return 2; } }
  let verification = null;
  if (args.flags['public-key']) {
    let key; try { key = fs.readFileSync(path.resolve(String(args.flags['public-key'])), 'utf8'); } catch { console.error(`Could not read public key at ${args.flags['public-key']}.`); return 2; }
    const { verifyReleasePackage } = await import('../src/posture/assurance/release-package-verify.js');
    verification = verifyReleasePackage(pkg, key);
  }
  const { buildViews, renderText, renderHtml } = await import('../src/report/perspectives.js');
  const views = buildViews(pkg, { previous, verification });
  const fmt = String(args.flags.format || 'text'); const view = String(args.flags.view || 'all');
  if (!['text', 'json', 'html'].includes(fmt) || !['developer', 'ciso', 'auditor', 'all'].includes(view)) { console.error('Unknown --format or --view.'); return 2; }
  if (fmt === 'json') writeStdout(JSON.stringify(view === 'all' ? { developer: views.developer, ciso: views.ciso, auditor: views.auditor } : views[view], null, 2) + '\n');
  else if (fmt === 'html') writeStdout(renderHtml(views));
  else writeStdout(renderText(views, view));
  return verification && !verification.ok ? 1 : 0;
}

async function cmdVerifyAttestation(args) {
  const { verifyEvidenceBundle, keyPaths } = await import('../src/posture/evidence-bundle.js');
  // `args._[0]` is the command name itself — the same convention cmdScan uses.
  const file = args.flags.bundle || args._[1];
  if (!file) { console.error('Usage: agentic-security verify-attestation <bundle.json|last-scan.json> [--public-key <path>] [--against <project-path>]'); return 2; }

  let bundle;
  try {
    const raw = fs.readFileSync(path.resolve(file), 'utf8');
    // FR-705: transparently decrypt if this is an encrypted artifact (e.g.
    // an encrypted compliance-evidence.json) — a no-op for any plaintext
    // file, including every artifact from before encryption was ever
    // configured.
    const { maybeDecryptForRead } = await import('../src/posture/encryption-provider.js');
    bundle = JSON.parse(maybeDecryptForRead(raw));
  } catch (e) { console.error(`Could not read bundle: ${e.message}`); return 2; }

  const runAttestation = _asRunAttestation(bundle);
  if (runAttestation) return cmdVerifyRunAttestation(runAttestation, args);

  const keyFile = args.flags['public-key'] || keyPaths().publicKey;
  let publicKeyPem = null;
  try { publicKeyPem = fs.readFileSync(path.resolve(keyFile), 'utf8'); }
  catch { console.error(`Could not read public key at ${keyFile}. Pass --public-key <path>.`); return 2; }

  // FR-505: a compliance evidence manifest (@type: ComplianceEvidence) is a
  // third distinct shape this same command can be handed — auto-detected
  // the same way run-attestation-vs-finding-bundle already is, rather than
  // adding a fourth CLI command for what is, from an operator's point of
  // view, the same question ("is this artifact exactly what was signed").
  if (bundle['@type'] === 'ComplianceEvidence') {
    const { verifyComplianceEvidence } = await import('../src/posture/compliance-evidence-signing.js');
    const cr = verifyComplianceEvidence(bundle, publicKeyPem);
    if (!cr.ok) { console.error(`✗ INVALID — ${cr.reason}`); return 1; }
    console.log('✓ VALID — the compliance evidence manifest is exactly what the signer produced.');
    console.log('');
    console.log(`  framework: ${bundle.framework}  version: ${bundle.version}`);
    console.log(`  generated: ${bundle.generatedAt}`);
    if (bundle.evidenceDigest) console.log(`  evidence digest: ${bundle.evidenceDigest}`);
    console.log(`  compliant: ${bundle.summary?.compliant ?? 'n/a'}  non-compliant: ${bundle.summary?.nonCompliant ?? 'n/a'}  stale: ${bundle.summary?.stale ?? 0}  gap: ${bundle.summary?.gap ?? 0}`);
    return 0;
  }

  // Finding Provenance PRD M4 §4.1: a provenance evidence bundle
  // (schema: agentic-security/provenance-evidence@1) is a fourth distinct
  // shape this same command can be handed — same auto-detection chain as
  // the ComplianceEvidence branch above, dispatched by schema marker
  // rather than a new CLI verb. Must be checked BEFORE the fallback
  // verifyEvidenceBundle() call below, which assumes evidence-bundle.js's
  // own shape (`.evidence`, `.finding` with severity/vuln/file/line) and
  // would misinterpret a provenance bundle.
  const { verifyArtifactEvidenceBundle, ARTIFACT_BUNDLE_SCHEMA } = await import('../src/artifact/artifact-evidence.js');
  if (bundle.schema === ARTIFACT_BUNDLE_SCHEMA) {
    const ar = verifyArtifactEvidenceBundle(bundle, publicKeyPem);
    if (!ar.ok) { console.error(`✗ INVALID — ${ar.reason}`); return 1; }
    console.log('✓ VALID — the image evidence bundle is exactly what the signer produced.');
    console.log(`  image: ${bundle.artifact.digest}  ${bundle.artifact.os}/${bundle.artifact.architecture}`);
    console.log(`  vulnerabilities listed: ${bundle.scan.vulnerabilities.length} of ${bundle.scan.truncated.vulnerabilitiesTotal}; recoverable secrets: ${bundle.scan.truncated.secretsTotal}; image signature: ${bundle.signature.state}`);
    console.log(`  ${bundle.doesNotProve}`);
    return 0;
  }
  const { verifyProvenanceEvidenceBundle, PROVENANCE_BUNDLE_SCHEMA } = await import('../src/posture/provenance-evidence-bundle.js');
  if (bundle.schema === PROVENANCE_BUNDLE_SCHEMA) {
    const pr = verifyProvenanceEvidenceBundle(bundle, publicKeyPem);
    if (!pr.ok) { console.error(`✗ INVALID — ${pr.reason}`); return 1; }
    const p = bundle.provenance || {};
    console.log('✓ VALID — the provenance record is exactly what the signer attested.');
    console.log('');
    console.log(`  finding: ${bundle.finding?.stableId || bundle.finding?.id || '?'}`);
    console.log(`  status: ${p.status || 'n/a'}   method: ${p.method || 'n/a'}`);
    // FR-PROV-026: findingOrigin.authorName is untrusted git commit metadata
    // (this bundle's signature only proves the BUNDLE wasn't tampered with —
    // it says nothing about what the original commit author put in their
    // name — see the "Signed, portable evidence" section of the root
    // CLAUDE.md), printed straight to the terminal by `verify-attestation`.
    if (p.findingOrigin) console.log(`  origin: ${p.findingOrigin.commit || '?'} by ${sanitizeForTerminal(p.findingOrigin.authorName) || '?'} on ${p.findingOrigin.authorDate || '?'}`);
    console.log(`  confidence: ${p.confidence?.level || 'n/a'} (${p.confidence?.score ?? 'n/a'})`);
    if ((p.limitations || []).length) console.log(`  limitations: ${p.limitations.join('; ')}`);
    console.log('');
    console.log(`  proves:        ${bundle.proves}`);
    console.log(`  does NOT prove: ${bundle.doesNotProve}`);
    return 0;
  }

  // Data Flow Explorer M4 sub-project 6c: an obligation evidence pack
  // (schema: agentic-security/obligation-evidence-pack@1) is a fifth
  // distinct shape this same command can be handed — same auto-detection
  // chain as the ComplianceEvidence/provenance branches above, dispatched
  // by schema marker. Must be checked BEFORE the fallback
  // verifyEvidenceBundle() call below, which assumes evidence-bundle.js's
  // own shape and would misinterpret an evidence pack.
  const { verifyObligationEvidencePack, OBLIGATION_EVIDENCE_PACK_SCHEMA } = await import('../src/posture/obligation-evidence-pack.js');
  if (bundle.schema === OBLIGATION_EVIDENCE_PACK_SCHEMA) {
    const or = verifyObligationEvidencePack(bundle, publicKeyPem);
    if (!or.ok) { console.error(`✗ INVALID — ${or.reason}`); return 1; }
    console.log('✓ VALID — the evidence pack is exactly what the signer produced.');
    console.log('');
    console.log(`  framework: ${bundle.framework?.id}  version: ${bundle.framework?.version}`);
    // Final whole-branch review finding R1 (recommended, fixed) — same
    // "a real gap must never hide under an all-clear summary" guard as
    // the signing side above.
    const bundleGapCount = (bundle.facts ?? []).filter((f) => f?.state === 'gap_detected').length;
    console.log(`  facts: ${bundle.facts?.length ?? 0}  ${bundleGapCount > 0 ? '⚠️ gaps: ' + bundleGapCount + '  ' : ''}unknown: ${bundle.unknownItems?.length ?? 0}  manual: ${bundle.manualItems?.length ?? 0}  accepted exceptions: ${bundle.acceptedExceptions?.length ?? 0}`);
    if (bundle.graphDigest) console.log(`  graph digest: ${bundle.graphDigest}`);
    console.log('');
    console.log(`  ${bundle.disclaimer}`);
    return 0;
  }

  // DAG-10: a replayable path witness (schema: agentic-security/path-witness@1). The signature alone proves
  // integrity; `--witness-artifacts <file.json>` ({graph, provenance, sources?, config?}) additionally replays
  // the recorded path offline against the artifacts it names. Building a witness is a module API
  // (posture/witness-bundle.js buildWitnessBundle): the hop stream it needs is not persisted by a scan.
  const { WITNESS_SCHEMA, verifyWitness } = await import('../src/posture/witness-bundle.js');
  if (bundle.schema === WITNESS_SCHEMA) {
    let artifacts = null;
    if (args.flags['witness-artifacts']) {
      try { artifacts = JSON.parse(fs.readFileSync(path.resolve(args.flags['witness-artifacts']), 'utf8')); }
      catch (e) { console.error(`Could not read witness artifacts: ${e.message}`); return 2; }
    }
    const w = verifyWitness(bundle, publicKeyPem, artifacts);
    if (!w.signature.ok) { console.error(`✗ INVALID — ${w.signature.reason}`); return 1; }
    if (w.replay.performed && !w.replay.ok) {
      console.error('✗ INVALID — the signature holds but replay against the supplied artifacts failed:');
      for (const x of w.replay.failures) console.error(`  - ${x.code}: ${x.detail}`);
      return 1;
    }
    console.log(w.replay.performed
      ? '✓ VALID — signature holds and the recorded path replays against the supplied artifacts.'
      : '✓ SIGNATURE VALID (integrity only) — replay was not attempted; pass --witness-artifacts <file.json> to replay.');
    console.log(`  completion: ${bundle.completion?.overall}   evidence: ${Object.entries(bundle.evidence || {}).map(([k, v]) => `${k}=${v.status}`).join('  ')}`);
    console.log(`  proves:        ${w.statement.proves}`);
    console.log(`  does NOT prove: ${w.statement.doesNotProve}`);
    console.log(`  trust basis:   ${w.signature.trustBasis}`);
    return 0;
  }

  const r = verifyEvidenceBundle(bundle, publicKeyPem);
  if (!r.ok) {
    console.error(`✗ INVALID — ${r.reason}`);
    return 1;
  }
  const f = bundle.finding || {};
  console.log('✓ VALID — the bundle is exactly what the signer attested.');
  console.log('');
  console.log(`  ${f.severity ? `[${f.severity}] ` : ''}${f.vuln || '(no title)'}  ${f.file || '?'}:${f.line ?? '?'}`);
  console.log(`  cwe ${f.cwe || 'n/a'}   parser ${f.parser || 'n/a'}   proof tier ${bundle.evidence?.proofTier || 'n/a'}`);
  console.log('');
  console.log(`  proves:        ${bundle.proves}`);
  console.log(`  does NOT prove: ${bundle.doesNotProve}`);
  // CORE-003.AC03: who vouches. Informational only; the exit code is unchanged.
  console.log(`  trust basis:   ${r.trustBasis}${r.issuer ? ` (issuer ${r.issuer.id})` : ''}`);
  console.log(`  ${r.trustNote}`);
  return 0;
}

// FR-1001 (assurance-hardening PRD): "effective policy is explainable."
// Loads whichever organization/repository/environment policy bundles exist
// under .agentic-security/policy-bundles/, verifies each against an
// operator-supplied public key, merges the valid ones (most-specific-wins),
// and prints BOTH the effective policy with per-key provenance AND every
// rejected bundle's scope and reason — a rejection is reported, never
// silently absent, so "tampered or expired policy is rejected" is visible
// through this same real command, not just a library-level guarantee.
async function cmdPolicyExplain(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const { loadPolicyBundles, loadPolicyPublicKey, resolveEffectivePolicy } = await import('../src/posture/policy-bundle.js');
  const entries = loadPolicyBundles(scanRoot);
  if (!entries.length) {
    console.log('No policy bundles found under .agentic-security/policy-bundles/ (organization.json, repository.json, environment.json).');
    return 0;
  }
  let publicKeyPem = null;
  const keyFile = args.flags['public-key'];
  if (keyFile) {
    try { publicKeyPem = fs.readFileSync(path.resolve(keyFile), 'utf8'); }
    catch (e) { console.error(`Could not read public key at ${keyFile}: ${e.message}`); return 2; }
  } else {
    publicKeyPem = loadPolicyPublicKey(scanRoot);
  }
  const { effective, provenance, accepted, rejected } = resolveEffectivePolicy(entries, publicKeyPem);

  console.log(`Accepted (${accepted.length}): ${accepted.join(', ') || 'none'}`);
  if (rejected.length) {
    console.log(`Rejected (${rejected.length}):`);
    for (const r of rejected) console.log(`  ✗ ${r.scope}: ${r.reason}`);
  }
  console.log('');
  console.log('Effective policy:');
  const keys = Object.keys(effective).sort();
  if (!keys.length) {
    console.log('  (empty — no accepted bundle contributed any key)');
  } else {
    for (const k of keys) console.log(`  ${k} = ${JSON.stringify(effective[k])}  [from: ${provenance[k]}]`);
  }
  return 0;
}

// FR-1001: the operator-facing signing side, mirroring cmdAttest's own
// generate-key-if-absent pattern. Genuinely optional — an org can sign
// bundles with any Ed25519 tooling that produces the same canonical bytes
// (canonicalPolicyBytes is exported for exactly that interop reason) — but
// without SOME real caller for ensurePolicyKeyPair, this codebase's own
// dead-module guard is right to flag it: a key-generation function nobody
// calls is exactly the kind of code this project's premortems exist to
// catch, per posture/CLAUDE.md's dead-module convention.
async function cmdPolicySign(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const { ensurePolicyKeyPair, buildPolicyBundle, signPolicyBundle } = await import('../src/posture/policy-bundle.js');
  const scope = args.flags.scope;
  if (!['organization', 'repository', 'environment'].includes(scope)) {
    console.error('Usage: agentic-security policy-sign --scope <organization|repository|environment> --policy <json-file> [--expires <ISO-date>] [--out <path>]');
    return 2;
  }
  const policyFile = args.flags.policy;
  if (!policyFile) { console.error('--policy <json-file> is required (the policy object to sign).'); return 2; }
  let policy;
  try { policy = JSON.parse(fs.readFileSync(path.resolve(policyFile), 'utf8')); }
  catch (e) { console.error(`Could not read --policy file: ${e.message}`); return 2; }

  const kp = ensurePolicyKeyPair();
  if (kp.created) console.error(`Generated a new policy-signing key at ${kp.privateKey} (public: ${kp.publicKey}). Distribute the PUBLIC key to every repository that must trust bundles you sign.`);

  const bundle = buildPolicyBundle(scope, policy, { expiresAt: args.flags.expires || null });
  if (!bundle) { console.error('Could not build a bundle — check --scope and that --policy is a JSON object.'); return 2; }
  const signed = signPolicyBundle(bundle, kp.privateKeyPem);

  const outFile = args.flags.out || `${scope}.json`;
  fs.writeFileSync(path.resolve(outFile), JSON.stringify(signed, null, 2) + '\n');
  console.log(`✓ signed ${scope} policy bundle written to ${outFile}`);
  console.log(`  public key for verification: ${kp.publicKey}`);
  return 0;
}

async function cmdRuleSynth(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  const { synthesizeRules } = await import('../src/posture/rule-synthesis.js');
  const proposals = synthesizeRules(scanRoot, {
    threshold: args.flags.threshold,
    dryRun: !!args.flags['dry-run'],
  });
  if (!proposals.length) {
    console.log('No proposals — either no triage feedback, or no shape clustered above threshold.');
    return 0;
  }
  console.log(`Synthesised ${proposals.length} proposal(s) in .agentic-security/rules-proposed/:`);
  for (const p of proposals) {
    console.log(`  ${p.file}  (${p.count} FPs, family=${p.family || p.rule}, glob=${p.dirGlob})`);
  }
  console.log('');
  console.log('Review each YAML before moving it to .agentic-security/rules/ to make it active.');
  return 0;
}

async function cmdPacks(args) {
  const sub = args._[1] || 'list';
  if (sub !== 'list') { console.error('Usage: agentic-security packs list'); return 4; }
  const rows = listPacks();
  const namePad = Math.max(...rows.map(r => r.name.length));
  console.log('Available rule packs (use --pack <name>):\n');
  for (const r of rows) {
    console.log(`  ${r.name.padEnd(namePad)}  ${r.description}  [${r.cweCount} CWEs]`);
  }
  return 0;
}

// /digest --slack <webhook> | --discord <webhook>
async function cmdDigest(args) {
  const target = path.resolve(args._[1] || '.');
  const profile = loadProfile(target);
  const lastScanPath = statePath(target, 'findings.json');
  if (!fs.existsSync(lastScanPath)) { console.error('No prior scan found.'); return 4; }
  const last = JSON.parse(await fsp.readFile(lastScanPath, 'utf8'));
  const findings = (last.findings || []).filter(f => f.severity === 'critical' || f.severity === 'high');
  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of (last.findings || [])) summary[f.severity || 'medium']++;
  const project = args.flags.project || path.basename(target);
  // The digest states the shared assurance decision, which needs the scan health the last scan recorded; a findings file alone says "cannot confirm".
  let scanHealth = null;
  try { const ls = statePath(target, 'last-scan.json'); if (fs.existsSync(ls)) scanHealth = JSON.parse(await fsp.readFile(ls, 'utf8')).scanHealth || null; } catch { scanHealth = null; }
  if (args.flags.slack) {
    const payload = buildSlackDigest(findings, summary, { project, scanHealth });
    const r = await postWebhook(args.flags.slack, payload);
    console.log(r.ok ? `✓ Slack digest sent` : `✗ Slack failed: ${r.reason || r.status}`);
    return r.ok ? 0 : 4;
  }
  if (args.flags.discord) {
    const payload = buildDiscordDigest(findings, summary, { project, scanHealth });
    const r = await postWebhook(args.flags.discord, payload);
    console.log(r.ok ? `✓ Discord digest sent` : `✗ Discord failed: ${r.reason || r.status}`);
    return r.ok ? 0 : 4;
  }
  console.error('digest --slack <url> OR digest --discord <url>'); return 4;
}

/**
 * --require-proof gate shared by the generic fix path and the Haskell/Nix language fixer: the patch (`files`: path -> patched text) is
 * allowed only if the original exploit is confirmed beforehand and demonstrably blocked afterwards. Returns { ok, code }; nothing is written here.
 */
async function requireProofGate(args, scanRoot, f, last, files) {
  // --require-proof: the patch is applied ONLY if the original exploit is confirmed beforehand and demonstrably blocked
  // afterwards (posture/proof-fabric/fix-proof.js). Missing reproducer, unavailable environment or an incomplete replay all refuse.
  const { resolveReproducer } = await import('../src/posture/proof-fabric/cli.js');
  const { findSiblings } = await import('../src/posture/proof-fabric/siblings.js');
  const { verifyFixWithProof, formatFixProof } = await import('../src/posture/proof-fabric/fix-proof.js');
  const { verifyFix } = await import('../src/posture/fix-verify.js');
  const loaded = resolveReproducer(scanRoot, f, args.flags.reproducer);
  if (!loaded.reproducer) { console.error(`--require-proof: no reproducer for ${f.id}, and none could be generated: ${loaded.reason}. Refusing to apply; nothing was executed. Supply --reproducer <file>.`); return { ok: false, code: 4 }; }
  if (loaded.generated) console.error(`--require-proof: using a reproducer generated from the finding (${loaded.generated.shape}, ${loaded.generated.class}); it counts only if executing it confirms the exploit.`);
  const staticVerification = await verifyFix({ scanRoot, originalFindingStableId: f.stableId || null, files, recordMetrics: false });
  // equivalent sibling exposures: the engine's own other findings of this kind, plus other places with the same code shape
  const sib = findSiblings({ root: scanRoot, finding: f, scanFindings: last.findings || [] });
  const siblings = sib.siblings.map((x) => ({ id: x.id ?? null, file: x.file, line: x.line, source: x.source }));
  if (sib.truncated.length) console.error(`--require-proof: the sibling search stopped early (${sib.truncated.join(', ')}); absence of siblings is not shown.`);
  const fp = await verifyFixWithProof({ finding: f, reproducer: loaded.reproducer, files, scanRoot, staticVerification, siblings, siblingSearchTruncated: sib.truncated });
  console.log(formatFixProof(fp));
  try { (await import('../src/posture/dnr/store.js')).saveRecord(scanRoot, f.stableId || f.id, 'fix', fp); } catch { /* recording is best effort; the refusal below does not depend on it */ }
  if (!fp.verified) { console.error('\nRefusing to apply: the fix is not proof-verified (--require-proof).'); return { ok: false, code: 4 }; }
  return { ok: true, code: 0 };
}

async function cmdFix(args) {
  const id = args.flags.finding;
  const isPreview = !!args.flags.preview;
  const isApply = !!args.flags.apply;
  const scanRoot = path.resolve(args.flags.root || '.');
  if (!id) { console.error('--finding <id> required'); return 4; }
  const lastScanPath = statePath(scanRoot, 'last-scan.json');
  if (!fs.existsSync(lastScanPath)) { console.error('No prior scan found. Run `agentic-security scan` first.'); return 4; }
  const lastScanBody = await fsp.readFile(lastScanPath, 'utf8');
  const sigVerified = _verifyLastScan(lastScanBody, lastScanPath + '.sig');
  if (sigVerified === false) {
    console.error('Warning: last-scan.json integrity check failed — file may have been modified outside the scanner. Re-run `agentic-security scan` to refresh.');
  }
  const last = JSON.parse(lastScanBody);
  const f = (last.findings || []).find(x => x.id === id) || (last.possibleFindings || []).find(x => x.id === id) || (last.secrets || []).find(x => x.id === id);
  if (!f) { console.error(`Finding ${id} not found in last scan.`); return 4; }

  // Default mode: print the canonical template (back-compat — security-fixer subagent applies it).
  if (!isPreview && !isApply) {
    writeStdout(JSON.stringify(f, null, 2) + '\n');
    if (f.fix?.code) { console.log('\n--- suggested patch ---\n'); console.log(f.fix.code); }
    console.log('\nUse --preview to see a diff, or --apply to apply directly.');
    return 0;
  }

  // Haskell and Nix findings have their own verified fixers (tiered, rescanned, reversible by `undo`); the generic path below
  // knows nothing about them and used to answer "no mechanical fix" for every one.
  {
    const { languageOfFinding, languageFixPreview, loadLanguageProject, isLanguageDependencyFinding, languageUpgradePreview } = await import('../src/language/context.js');
    if (isLanguageDependencyFinding(f)) {
      if (isApply && sigVerified !== true) {
        console.error(`Refusing to apply: last-scan.json integrity check ${sigVerified === false ? 'failed (tampered)' : 'could not verify (unsigned)'} — re-run \`agentic-security scan\` to refresh.`);
        return 4;
      }
      const proj = loadLanguageProject(scanRoot);
      const res = await languageUpgradePreview(f, { ...proj.files, ...proj.manifests }, { apply: isApply, root: scanRoot, toRef: args.flags.to || null });
      if (!res.ok) { console.error(`No dependency fix for this finding (${res.status}${res.tier ? `, ${res.tier}` : ''}): ${res.reason || 'unsupported'}`); return 4; }
      console.log(`${res.label} (${res.tier}): ${res.explanation}`);
      console.log(res.diff);
      for (const c of res.consequences || []) console.log(`  note: ${c}`);
      console.log(isApply ? '\nApplied. This is a source edit only: re-resolve or re-lock, then rescan. Revert with `agentic-security undo`.' : '\nRun with --apply to write this change. Use `agentic-security undo` to revert.');
      return 0;
    }
    if (languageOfFinding(f)) {
      if (isApply && sigVerified !== true) {
        console.error(`Refusing to apply: last-scan.json integrity check ${sigVerified === false ? 'failed (tampered)' : 'could not verify (unsigned)'} — re-run \`agentic-security scan\` to refresh.`);
        return 4;
      }
      const proj = loadLanguageProject(scanRoot);
      // --proposal <file>: verify a patch someone else wrote (a person, a model) for this finding's file through the same gates as a
      // deterministic fix (syntax, rescan, compile). It never writes.
      if (args.flags.proposal) {
        if (isApply) { console.error('--proposal only verifies a patch; it never writes. Apply the patch yourself once it verifies.'); return 4; }
        let proposalText;
        try { proposalText = fs.readFileSync(path.resolve(String(args.flags.proposal)), 'utf8'); } catch (e) { console.error(`Cannot read --proposal file: ${e.message}`); return 4; }
        const { languageProposalPreview } = await import('../src/language/context.js');
        const pv = await languageProposalPreview(f, proj.files, { file: f.file, proposal: proposalText });
        console.log(pv.diff);
        console.log(`\nProposal ${pv.ok ? 'verified' : 'NOT verified'} (${pv.status}): ${Object.entries(pv.gates || {}).map(([k, v]) => `${k}=${v && v.ok === false ? 'FAILED' : (v && v.ran === false ? 'not-run' : 'ok')}`).join(' ')}${pv.reason ? `\n  ${pv.reason}` : ''}`);
        return pv.ok ? 0 : 4;
      }
      // --require-proof applies to a Haskell fix exactly as to any other: the verified patch is previewed first, the exploit is
      // confirmed against the original and blocked against the patch, and only then is the same patch written.
      let provenFiles = null;
      if (isApply && args.flags['require-proof']) {
        const prev = await languageFixPreview(f, proj.files, { apply: false, root: scanRoot });
        if (!prev.ok) { console.error(`No verified fix for this finding (${prev.status}${prev.tier ? `, ${prev.tier}` : ''}): ${prev.reason || 'unsupported'}`); return 4; }
        provenFiles = prev.edits ? Object.fromEntries(prev.edits.map((e) => [e.file, e.after])) : { [prev.file]: prev.after };
        const gate = await requireProofGate(args, scanRoot, f, last, provenFiles);
        if (!gate.ok) return gate.code;
      }
      const res = await languageFixPreview(f, proj.files, { apply: isApply, root: scanRoot });
      if (provenFiles && res.ok) {
        const applied = res.edits ? Object.fromEntries(res.edits.map((e) => [e.file, e.after])) : { [res.file]: res.after };
        if (JSON.stringify(Object.entries(applied).sort()) !== JSON.stringify(Object.entries(provenFiles).sort())) { console.error('The patch written differs from the patch that was proof-verified. Run `agentic-security undo` and report this.'); return 1; }
      }
      if (!res.ok) { console.error(`No verified fix for this finding (${res.status}${res.tier ? `, ${res.tier}` : ''}): ${res.reason || 'unsupported'}`); return 4; }
      console.log(`${res.label || 'FIX'}${res.tier ? ` (${res.tier})` : ''}: ${res.explanation || ''}`.trim());
      console.log(res.diff);
      for (const c of res.consequences || []) console.log(`  note: ${c}`);
      if (isApply) { console.log(`\nApplied. Verified: ${Object.entries(res.gates || {}).map(([k, v]) => `${k}=${v && v.ok === false ? 'FAILED' : (v && v.ran === false ? 'not-run' : 'ok')}`).join(' ')}. Revert with \`agentic-security undo\`.`); }
      else {
        const g = res.gates || {};
        const compile = g.compile && g.compile.ran ? (g.compile.ok ? 'passed' : 'FAILED') : 'not-run';
        console.log(`\nVerified (syntax, rescan: the finding is gone and nothing new appears${g.effective && g.effective.ran ? '; effective-change: the intended attribute reads back changed' : ''}; compile: ${compile}). Run with --apply to write this change. Use \`agentic-security undo\` to revert.`);
        if (compile === 'not-run') console.log(`  compile was not run: ${(g.compile && g.compile.detail) || 'not requested'}`);
      }
      return 0;
    }
  }

  // FR-303 (assurance-hardening PRD): confine BEFORE the first read, not just
  // before the write — a traversal or symlink-planted f.file was previously
  // followed unquestioned for both the preview diff and the apply write (no
  // check existed on this path at all, unlike MCP's apply_fix). Applies to
  // preview too since both modes read from the same (until now, unconfined)
  // location.
  let absFile;
  try { absFile = confinePath(scanRoot, f.file, 'finding.file'); }
  catch (e) { console.error(`path-escape refused: ${e.message}`); return 4; }
  if (!fs.existsSync(absFile)) { console.error(`File not found: ${absFile}`); return 4; }
  const originalContent = await fsp.readFile(absFile, 'utf8');
  let newContent = null;
  if (typeof f.fix?.replacement === 'string') newContent = f.fix.replacement;
  else if (typeof f.fix?.replaceLine === 'string' && f.line) {
    const lines = originalContent.split('\n');
    if (lines[f.line - 1] !== undefined) {
      lines[f.line - 1] = f.fix.replaceLine;
      newContent = lines.join('\n');
    }
  }

  let ollamaFixMeta = null;
  if (newContent === null) {
    // ollama-offline-prd.md §33 — when no stored/deterministic patch exists,
    // AND an Ollama provider is configured for the fix role, ask it for a
    // proposal. Whatever comes back goes through the EXACT SAME
    // applyVerifiedFix() rescan/lint/test gate below as a deterministic
    // patch — this branch only ever changes where `newContent` came from,
    // never how it's verified.
    const { proposeOllamaFix, FIX_PROPOSAL_ERROR } = await import('../src/llm-validator/fix-proposal.js');
    const proposal = await proposeOllamaFix({
      finding: { file: f.file, line: f.line, vuln: f.vuln, cwe: f.cwe, severity: f.severity },
      fileContent: originalContent,
      scanRoot,
    });
    if (proposal.ok) {
      newContent = proposal.replacement;
      ollamaFixMeta = { model: proposal.model, rationale: proposal.rationale, expectedSecurityEffect: proposal.expectedSecurityEffect };
    } else if (proposal.code !== FIX_PROPOSAL_ERROR.NOT_CONFIGURED) {
      // A configured Ollama fix attempt that failed is worth surfacing
      // distinctly from "nothing was configured" — the operator asked for
      // AI-assisted fix and it didn't work, which is different from never
      // having asked.
      console.error(`Ollama fix proposal unavailable (${proposal.code}): ${proposal.reason}`);
    }
  }

  if (newContent === null) {
    console.error('No mechanical fix is available for this finding. Use the security-fixer subagent (default `fix` mode), or configure AGENTIC_SECURITY_LLM_PRESET=ollama for an AI-assisted proposal, then apply with `--apply`.');
    return 4;
  }

  if (ollamaFixMeta) {
    console.log(`AI-assisted proposal (model: ${ollamaFixMeta.model}) — not yet mechanically verified:`);
    if (ollamaFixMeta.rationale) console.log(`  rationale: ${ollamaFixMeta.rationale}`);
    if (ollamaFixMeta.expectedSecurityEffect) console.log(`  expected effect: ${ollamaFixMeta.expectedSecurityEffect}`);
    console.log('');
  }

  if (isPreview) {
    console.log(previewDiff(originalContent, newContent, f.file));
    console.log('\nRun with --apply to write this change. Use `agentic-security undo` to revert.');
    return 0;
  }

  // --apply. FR-301/FR-302/FR-304 (assurance-hardening PRD): this used to
  // WARN on failed integrity and apply anyway, and skip verification
  // entirely (no rescan, no lint) — the same write-time safety gate MCP's
  // apply_fix already enforces for its caller-patch branch is now required
  // here too, through the one shared service.
  if (sigVerified !== true) {
    console.error(`Refusing to apply: last-scan.json integrity check ${sigVerified === false ? 'failed (tampered)' : 'could not verify (unsigned)'} — re-run \`agentic-security scan\` to refresh.`);
    return 4;
  }
  // FR-307/D-0024: before this, the CLI had no way to supply approval
  // evidence at all — a high-impact change (auth/authZ/crypto/PII/schema/
  // infra-privilege/public-API) was unconditionally refused via --apply
  // with no path to ever approve it, since fixMeta was never built here.
  // --approved-by/--approval-reason are optional and no-op for a candidate
  // that isn't high-impact — only apply-fix-service.js's own gate decides
  // whether they were needed.
  const approvedBy = args.flags['approved-by'] || null;
  const approvalReason = args.flags['approval-reason'] || null;
  // FR-1003: --author is optional and only has an effect when an operator
  // has opted into separation-of-duties in authorized-approvers.json — see
  // approver-registry.js's checkSeparationOfDuties.
  const patchAuthor = args.flags['author'] || null;
  const fixMeta = (approvedBy || approvalReason || patchAuthor)
    ? { approval: { approvedBy: approvedBy || '', reason: approvalReason || '' }, ...(patchAuthor ? { author: patchAuthor } : {}) }
    : null;
  // --require-proof: the patch is applied ONLY if the original exploit is confirmed beforehand and demonstrably blocked
  // afterwards (posture/proof-fabric/fix-proof.js). Missing reproducer, unavailable environment or an incomplete replay all refuse.
  if (args.flags['require-proof']) {
    const gate = await requireProofGate(args, scanRoot, f, last, { [f.file]: newContent });
    if (!gate.ok) return gate.code;
  }
  let result = await applyVerifiedFix({
    scanRoot,
    finding: { file: f.file, id: f.id, stableId: f.stableId || null, ruleId: f.cwe || f.title, vuln: f.vuln || f.title },
    files: { [f.file]: newContent },
    fixMeta,
  });
  // Adversarial-review fix (2026-09): an Ollama-sourced patch that gets
  // rejected used to just fail outright — at temperature 0, a bare re-run
  // of `fix` would almost certainly ask the identical question and get the
  // identical bad patch back, burning the finite retry budget
  // (applyVerifiedFix's own maxAttempts) with no chance of a better outcome.
  // Orchestration test coverage: test/cli/fix-retry.test.js (real spawned
  // CLI + fake Ollama server; statically skipped in this sandbox's
  // documented child-process-loopback limitation, same as
  // test/cli/models.test.js — flip to `test` where a spawned child can
  // reach the parent's loopback server).
  // ONE bounded retry, feeding the gate's own rejection reason back into the
  // prompt so the model has an actual reason to propose something different
  // — never more than one, matching this codebase's existing "exactly one
  // retry" philosophy for model output elsewhere (callOllamaStructured's
  // schema retry). A deterministic/stored patch (no ollamaFixMeta) is never
  // retried — asking the same static template again cannot produce a
  // different answer.
  if (!result.ok && ollamaFixMeta && !result.budgetExceeded) {
    console.log(`AI-assisted proposal was rejected (${result.reason}) — asking for one revised attempt...`);
    const { proposeOllamaFix } = await import('../src/llm-validator/fix-proposal.js');
    const retryProposal = await proposeOllamaFix({
      finding: { file: f.file, line: f.line, vuln: f.vuln, cwe: f.cwe, severity: f.severity },
      fileContent: originalContent,
      scanRoot,
      rejectionFeedback: result.reason,
    });
    if (retryProposal.ok) {
      const retryResult = await applyVerifiedFix({
        scanRoot,
        finding: { file: f.file, id: f.id, stableId: f.stableId || null, ruleId: f.cwe || f.title, vuln: f.vuln || f.title },
        files: { [f.file]: retryProposal.replacement },
        fixMeta,
      });
      result = retryResult;
      if (retryResult.ok) {
        console.log(`  revised proposal accepted (rationale: ${retryProposal.rationale || 'n/a'})`);
      }
    }
  }
  if (!result.ok) {
    console.error(`Refusing to apply: ${result.reason}`);
    if (result.budgetExceeded) console.error(`  (${result.attempts}/${result.maxAttempts} attempts already made for this finding)`);
    return 4;
  }
  const entry = result.written[0];
  console.log(`✓ applied fix ${entry.historyId}  (file: ${entry.file})`);
  console.log(`  backup: ${entry.backupPath}`);
  // FR-305: this used to unconditionally print "lint" as part of the
  // verified line, even when the linter was skipped (not installed) or no
  // test runner existed — claiming a required leg ran when it did not is
  // exactly the mislabeling FR-305 exists to prevent. Say plainly when the
  // pass was degraded and name what was skipped.
  if (result.verifiedFull) {
    console.log('  verified: yes — fully verified (rescan clean, no new medium+ finding, lint, tests)');
  } else {
    const degraded = (result.verify?.degradedLegs || []).join('; ') || 'a required leg';
    console.log(`  verified: yes, but NOT fully verified — rescan clean, no new medium+ finding; ${degraded}`);
  }
  console.log(`  revert with: agentic-security undo`);
  return 0;
}

// `agentic-security undo` — revert the most recent fix (or --all).
async function cmdUndo(args) {
  const scanRoot = path.resolve(args.flags.root || '.');
  if (args.flags.list) {
    const log = listHistory(scanRoot);
    if (!log.length) { console.log('No fix history.'); return 0; }
    for (const e of log) {
      const status = e.reverted ? '↩ reverted' : '✓ applied ';
      console.log(`  ${status}  ${e.id}  ${e.file}  (${e.vuln || e.findingId})`);
    }
    return 0;
  }
  if (args.flags.compact) {
    // Premortem 3R-17: surface log compaction so operators can keep the
    // fix-history dir bounded on long-lived projects.
    const retainDays = parseInt(args.flags['retain-days'] || '90', 10);
    const r = await compactLog(scanRoot, { retainDays, pruneBackups: !!args.flags['prune-backups'] });
    console.log(`Compacted: archived ${r.archived} entries, retained ${r.kept} in active log.`);
    return 0;
  }
  if (args.flags.all) {
    const reverted = await undoAll(scanRoot);
    if (!reverted.length) { console.log('Nothing to revert.'); return 0; }
    for (const e of reverted) console.log(`↩ reverted ${e.id}  ${e.file}`);
    console.log(`Reverted ${reverted.length} fix(es).`);
    return 0;
  }
  const r = await undoLast(scanRoot);
  if (!r) { console.log('Nothing to revert.'); return 0; }
  if (r.error) { console.error(r.error); return 4; }
  console.log(`↩ reverted ${r.id}  ${r.file}`);
  console.log(`  finding: ${r.vuln || r.findingId}`);
  return 0;
}

// ollama-offline-prd.md §11.1's example transcript is an INTERACTIVE numbered
// menu. This codebase has no interactive-prompt precedent anywhere else —
// every other command here is flag-driven and scriptable, deliberately (CI
// use is the primary case). Rather than introduce the first readline-based
// prompt in the CLI, `setup --llm ollama` follows the PRD's own explicitly-
// supported NONINTERACTIVE shape as the only shape: discover, pick a sane
// memory-tier default when `--model` is omitted (recommend-and-proceed, not
// block-and-ask), confirm the offline guarantee, print exactly what to
// export. `--offline` is accepted for parity with the PRD's example command
// line but is confirmatory only — Ollama's loopback enforcement is already
// always-on by default (ollama-provider.js), not a mode this flag toggles.
async function cmdSetupLlmOllama(args) {
  const {
    ollamaEndpointConfig, listOllamaModels, DEFAULT_OLLAMA_HOST,
  } = await import('../src/llm-validator/ollama-provider.js');
  const { detectSystemMemory, detectMemoryTier, recommendAdmission, classifyModelFamily } = await import('../src/llm-validator/model-capabilities.js');

  const envOverride = {};
  if (args.flags.host) envOverride.AGENTIC_SECURITY_OLLAMA_HOST = String(args.flags.host);
  const env = { ...process.env, ...envOverride };
  const cfg = ollamaEndpointConfig(env);
  console.log('Local LLM provider: Ollama');
  if (!cfg.ok) {
    console.log(`✗ ${cfg.reason}`);
    return 1;
  }
  console.log(`Server: ${cfg.config.host}`);

  const modelsResult = await listOllamaModels({ host: cfg.config.host });
  if (!modelsResult.ok) {
    console.log(`✗ Ollama server is not reachable at ${cfg.config.host} (${modelsResult.code}: ${modelsResult.reason})`);
    console.log('\nInstall Ollama and pull a model first — see docs/guides/ollama.md.');
    console.log('The deterministic scanner will still run. No cloud provider will be used automatically.');
    return 1;
  }
  console.log('Status: reachable');
  console.log('');
  if (modelsResult.models.length === 0) {
    console.log('No models installed. Pull one first, e.g.:');
    console.log('  ollama pull qwen3.5:4b');
    return 1;
  }
  console.log('Installed models:');
  for (const m of modelsResult.models) {
    const sizeGb = Number.isFinite(m.sizeBytes) ? (m.sizeBytes / (1024 ** 3)).toFixed(1) + 'GB' : '?';
    console.log(`  ${m.name.padEnd(24)} ${sizeGb}`);
  }
  console.log('');

  let chosen = args.flags.model ? String(args.flags.model) : null;
  if (chosen && !modelsResult.models.some((m) => m.name === chosen)) {
    console.log(`↗ '${chosen}' is not currently installed — pull it first with \`ollama pull ${chosen}\`. Continuing with this choice anyway.`);
  }
  if (!chosen) {
    // Recommend-and-proceed: pick the memory-tier's preferred model if it's
    // installed, else the first installed model, rather than blocking on an
    // interactive prompt this CLI has no precedent for.
    const mem = detectSystemMemory();
    const tier = detectMemoryTier(mem.totalBytes);
    const installedNames = new Set(modelsResult.models.map((m) => m.name));
    const preferredByTier = tier === '8gb' ? 'qwen3.5:4b'
      : modelsResult.models.some((m) => classifyModelFamily(m.name) === 'gemma4') ? null : 'qwen3.5:9b';
    chosen = (preferredByTier && installedNames.has(preferredByTier)) ? preferredByTier : modelsResult.models[0].name;
    console.log(`Choose default model: ${chosen}  (auto-selected for your ${tier === 'unknown' ? 'detected' : tier} memory tier — pass --model to choose a different installed model)`);
  } else {
    console.log(`Choose default model: ${chosen}`);
  }
  console.log('');

  const mem = detectSystemMemory();
  const tier = detectMemoryTier(mem.totalBytes);
  const profileKey = tier === '8gb' ? '8gb' : (classifyModelFamily(chosen) === 'gemma4' ? '16gb-gemma' : '16gb-qwen');
  const admission = recommendAdmission({ profile: profileKey, freeBytes: mem.freeBytes, requestedModel: chosen });

  console.log('Offline LLM mode:');
  console.log('  ✓ Only loopback model requests are allowed');
  console.log('  ✓ No cloud fallback');
  console.log('  ✓ Missing local model falls back to deterministic-only scanning');
  if (!admission.admitted) {
    console.log(`  ↗ Memory admission check: ${admission.reason}`);
  }
  if (admission.priorOOMWarning) console.log(`  ⚠ ${admission.priorOOMWarning}`);
  console.log('');
  console.log('To use this configuration, export:');
  console.log('  export AGENTIC_SECURITY_LLM_PRESET=ollama');
  console.log(`  export AGENTIC_SECURITY_LLM_MODEL=${chosen}`);
  if (cfg.config.host !== DEFAULT_OLLAMA_HOST) console.log(`  export AGENTIC_SECURITY_OLLAMA_HOST=${cfg.config.host}`);
  console.log('');
  console.log('Then verify with: agentic-security models doctor');
  return 0;
}

async function cmdSetup(args) {
  if (args.flags.llm) {
    const provider = String(args.flags.llm).toLowerCase();
    if (provider === 'ollama') return cmdSetupLlmOllama(args);
    console.error(`agentic-security setup --llm: unsupported provider "${provider}" (only "ollama" runs a discovery/config flow here — other providers (anthropic/openai/gemini/local) configure via their AGENTIC_SECURITY_LLM_* env vars directly, no setup step needed).`);
    return 4;
  }
  const projectDir = path.resolve(args._[1] || '.');
  const commandsDir = path.join(projectDir, '.claude', 'commands');
  await fsp.mkdir(commandsDir, { recursive: true });
  const bundle = path.resolve(process.argv[1]);

  const commands = {
    'security-scan-all.md': `---
description: Run a full security scan (SAST + SCA + Secrets) on this project or a given path.
argument-hint: "[path]"
---
\`\`\`bash
node ${bundle} scan \${1:-.}; ec=$?; [ $ec -le 3 ] && exit 0 || exit $ec
\`\`\`
Output is a grouped summary: severity counts, finding types by frequency, top affected files.
Use \`--format cli\` for the full per-finding list. Findings are always saved to \`.agentic-security/last-scan.json\`.
If you see critical findings, run \`/fix-all --severity critical\` to remediate.
`,
    'security-fix.md': `---
description: Apply a remediation patch for a single finding from the last scan.
argument-hint: "<finding-id>"
---
\`\`\`bash
node ${bundle} fix --finding \${1}
\`\`\`
Hand the finding to the security-fixer subagent: read the file, apply the fix template adapted to the surrounding code, and run the project's test command. Do not declare done until the finding no longer reproduces on re-scan.
`,
    'fix-all.md': `---
description: Remediate every finding at or above a severity threshold (default: critical).
argument-hint: "[--severity critical|high|medium]"
---

Read \`.agentic-security/last-scan.json\`. For every finding at or above \`\${1:-critical}\` severity, dispatch the security-fixer subagent — independent findings in parallel, serializing only findings that share a file. Each fix is inline-verified by apply_fix before it lands (finding gone + no new ≥medium + lint). Do NOT halt on the first failure: record each finding's outcome and continue, then report the full list and the auto-fix acceptance rate. Re-run \`/security-scan-all\` to confirm.
`,
    'security-report.md': `---
description: Generate an HTML security report (or JSON / Markdown / SARIF).
argument-hint: "[--format html|json|md|sarif] [--output <file>]"
---
\`\`\`bash
node ${bundle} scan . --format \${1:-html} --output \${2:-security-report.html}
\`\`\`
Default produces \`security-report.html\` — a self-contained interactive page with severity charts and filterable findings. Open with \`open security-report.html\`.
`,
    'security-sca.md': `---
description: Run a dependency vulnerability scan (SCA only) against this project.
argument-hint: "[path]"
---
\`\`\`bash
node ${bundle} scan \${1:-.} --only sca --format cli
\`\`\`
`,
    'security-secrets.md': `---
description: Scan for leaked credentials and hardcoded secrets.
argument-hint: "[path]"
---
\`\`\`bash
node ${bundle} scan \${1:-.} --only secrets --format cli
\`\`\`
`,
    'security-triage.md': `---
description: Validate scan findings for false positives and suppress confirmed FPs before reporting.
argument-hint: "[--severity critical|high|all]"
---

Read \`.agentic-security/last-scan.json\` and validate each finding at or above \`\${1:-critical}\` severity for false positives.

For each finding:
1. Read the file at the reported path and extract ±20 lines around the flagged line
2. Evaluate whether it is a **true positive** using these criteria:
   - **True positive**: user-controlled input demonstrably reaches the sink without validation — flag it
   - **False positive**: the value is validated against an allowlist / switch / explicit enum before the sink, the sink is a safe API overload (e.g. \`execFile\` with an array, parameterized query), the finding is in a test fixture or mock, or the "source" is an internal constant rather than external input
3. For each confirmed false positive, add a suppression entry to \`.agentic-security/rules.yml\`:

\`\`\`yaml
suppressions:
  - rule: "<vuln name from finding>"
    files: ["<file path>"]
    reason: "<one sentence: why this is a FP>"
\`\`\`

If \`.agentic-security/rules.yml\` does not exist, create it with the suppressions block.

After processing all findings, print a summary table:

| File:Line | Vulnerability | Verdict | Reason |
|---|---|---|---|
| ... | ... | TP / FP | ... |

Then re-run the scan so suppressions take effect:

\`\`\`bash
node ${bundle} scan .; ec=$?; [ $ec -le 3 ] && exit 0 || exit $ec
\`\`\`

Do not suppress anything you are not certain is a false positive. When in doubt, mark it TP and leave remediation to \`/security-fix\`.
`,
  };

  for (const [name, content] of Object.entries(commands)) {
    await fsp.writeFile(path.join(commandsDir, name), content);
  }

  const names = Object.keys(commands).map(f => '/' + f.replace('.md', '')).join(', ');
  console.log(`✓ Installed ${Object.keys(commands).length} command shortcuts in ${commandsDir}`);
  console.log(`  ${names}`);
  console.log('');
  console.log('These work in this project only. Re-run in other projects as needed.');
  return 0;
}

// `agentic-security boundaries --from <dir> [--findings <last-scan.json>] ...` (differentiation PRD, X-308 wiring).
// Builds a deployment boundary graph from LOCAL configuration (and optional sanitized traces) and attaches a boundary context to
// each finding of an existing scan result. Read-only and local: no network, no scan, no execution of configuration; the only
// write is the report file named by --out. Behind the `deployment-boundaries` feature, which is OFF by default.
// Exit codes: 0 report produced; 1 failed (invalid or unreadable input, ingest refused, --out refused); 2 usage error;
// 3 the feature is disabled, blocked or unsupported on this platform (nothing was read).
async function cmdBoundaries(args) {
  const f = args.flags;
  const usage = 'Usage: agentic-security boundaries --from <dir> [--findings <last-scan.json>] [--environment <name>] [--repository <name>] [--revision <sha>] [--root <project>] [--out <file>] [--json] [--now <iso>] [--action <iam-action>]';
  if (typeof f.from !== 'string' || !f.from) { console.error(usage); return 2; }
  for (const k of ['findings', 'environment', 'repository', 'revision', 'out', 'now', 'root', 'action']) {
    if (f[k] !== undefined && (typeof f[k] !== 'string' || !f[k])) { console.error(`agentic-security boundaries: --${k} needs a value\n${usage}`); return 2; }
  }
  const scanRoot = path.resolve(f.root || '.');
  const { resolveAssuranceConfig } = await import('../src/posture/assurance/config.js');
  const { runBoundaries, renderBoundariesText } = await import('../src/lineage/deployment/boundaries-run.js');
  const config = resolveAssuranceConfig({ scanRoot });
  const result = runBoundaries({
    config, from: path.resolve(f.from), environment: f.environment || 'prod', repository: f.repository || null, revision: f.revision || null,
    findingsFile: f.findings ? path.resolve(f.findings) : null, verifySignature: _verifyLastScan, now: f.now,
    // threat-model FR-03.2: an action-specific query (`--action s3:GetObject`) decides each IAM hop for that action only
    action: f.action || null,
  });
  if (result.status === 'disabled' || result.status === 'blocked' || result.status === 'unsupported') {
    console.error(`agentic-security boundaries: not run (${result.status}): ${result.reason}`);
    if (result.status === 'disabled') console.error('The deployment-boundaries feature is off by default. Enable it for one run with AGENTIC_SECURITY_ASSURANCE_DEPLOYMENT_BOUNDARIES=1.');
    return 3;
  }
  if (result.status !== 'ok') { console.error(`agentic-security boundaries: ${result.reason}`); return 1; }
  const report = result.report;
  const body = f.json ? `${JSON.stringify(report, null, 2)}\n` : renderBoundariesText(report);
  if (f.out) {
    const outPath = path.resolve(f.out);
    try {
      let st = null;
      try { st = fs.lstatSync(outPath); } catch { /* absent */ }
      if (st && !st.isFile()) throw new Error('the output path is a symbolic link or not a regular file');
      fs.writeFileSync(outPath, body, { mode: 0o644 });
    } catch (e) { console.error(`agentic-security boundaries: cannot write ${outPath}: ${e.message}`); return 1; }
    console.log(`agentic-security boundaries: wrote ${outPath}`);
  } else writeStdout(body);
  return 0;
}

// `agentic-security explore [path] [--port <n>] [--keep-open]` — Milestone 3,
// sub-project Server, increment 1. Starts a local, read-only, loopback-only
// HTTP server over an already-built, signed lineage graph
// (.agentic-security/lineage-graph.json + .sig, written by a prior scan
// with AGENTIC_SECURITY_LINEAGE_DEEP=1). Never triggers a scan itself
// (Decision 2 of the scoping doc) — genuinely read-only end to end.
//
// Argument parsing mirrors cmdScan's own shape: scan root from args._[1]
// (defaulting to cwd), flags parsed via args.flags. On a failed
// loadSignedGraph, prints ONE of four distinct, clear error messages (see
// graph-loader.js) and returns a non-zero exit code WITHOUT ever starting
// the server. On success, starts the server and prints the URL + session
// token to stdout — the ONLY place the token is ever displayed; it is
// never written to a file and never logged again after this one print.
//
// The returned promise resolves (with exit code 0) only once the server
// itself closes (idle-timeout auto-stop, or an external kill) — matching
// every other cmdX(args) function's "resolves to an exit code" contract
// while keeping the process alive for as long as the server is listening.
// DAG-07 R07.2: show the graph's completion state wherever a graph is
// loaded for display or export. Silent for a complete graph; for anything
// else it says so on stderr, including when zero flows were projected.
async function _printGraphCompletion(graph, who) {
  try {
    const { completionOfGraph, describeCompletion } = await import('../src/lineage/completion.js');
    for (const line of describeCompletion(completionOfGraph(graph))) process.stderr.write(`${who}: ${line}\n`);
  } catch { /* disclosure must never break the command */ }
}

async function cmdExplore(args) {
  // `explore . --runtime`: the runtime views are one static, script-free page, not a route on the hardened local server.
  if (args.flags.runtime) return cmdRuntimeExplorer(args, args._[1] || '.');
  const target = args._[1] || '.';
  const targetAbs = path.resolve(target);

  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const loaded = loadSignedGraph(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security explore: ${loaded.message}\n`);
    return 1;
  }
  await _printGraphCompletion(loaded.graph, 'agentic-security explore');

  let port = 0;
  if (args.flags.port !== undefined) {
    if (typeof args.flags.port !== 'string' || !/^\d+$/.test(args.flags.port)) {
      process.stderr.write(`agentic-security explore: invalid --port value "${args.flags.port}" — must be a non-negative integer.\n`);
      return 1;
    }
    port = Number(args.flags.port);
    if (port > 65535) {
      process.stderr.write(`agentic-security explore: invalid --port value "${args.flags.port}" — must be <= 65535.\n`);
      return 1;
    }
  }
  const keepOpen = !!args.flags['keep-open'];

  const { createExploreServer } = await import('../src/server/http-server.js');
  const { generateSessionToken } = await import('../src/server/security.js');
  const sessionToken = generateSessionToken();

  let started;
  try {
    started = await createExploreServer({ graph: loaded.graph, port, sessionToken, keepOpen });
  } catch (e) {
    process.stderr.write(`agentic-security explore: failed to start server: ${e && e.message ? e.message : e}\n`);
    return 1;
  }
  const { server, port: actualPort } = started;

  // THE ONLY place the session token is ever displayed — never written to
  // a file, never logged by the server itself after this one print. The
  // token travels as a URL FRAGMENT (`#token=...`), never a query string:
  // a fragment is never sent to the server in any HTTP request (so it can
  // never be captured in an access log), yet the page's own JS can read it
  // once via location.hash and attach it as a header on every subsequent
  // /api/v1/* fetch() call (frontend/src/lib/api-client.js).
  process.stdout.write(`agentic-security explore: serving ${targetAbs}\n`);
  process.stdout.write(`  URL: http://127.0.0.1:${actualPort}/#token=${sessionToken}\n`);
  process.stdout.write('  Open this URL in a browser — the page authenticates itself automatically.\n');
  if (keepOpen) {
    process.stdout.write('  --keep-open set: no idle-timeout auto-stop. Ctrl-C to stop.\n');
  } else {
    process.stdout.write('  Server auto-stops after a period of inactivity, or Ctrl-C to stop now.\n');
  }

  return new Promise((resolve) => {
    server.on('close', () => resolve(0));
  });
}

// `agentic-security dataflow export [path] --format <fmt> --output <file>
// [--view <name>] [--size standard|2x] [--width <n>] [--height <n>]
// [--no-redact] [--filter <path>]` — Milestone 4, sub-project 5 (CLI +
// slash commands). Wires the six already-shipped M4 export/report
// functions (scanner/scripts/export-image.mjs's exportPng/exportPdf/
// exportSvg, scanner/src/lineage/export-json.js's exportGraphJSON,
// scanner/src/lineage/export-csv.js's exportFlowsCSV, and
// scanner/scripts/generate-html-report.mjs's generateHtmlReport) into
// one consistent CLI surface.
//
// Argument shape mirrors cmdExplore's own: scan root from args._[2]
// (args._[0]='dataflow', args._[1]='export', so the path — if given —
// is the THIRD positional), defaulting to cwd. Uses the identical
// loadSignedGraph contract and error-message pass-through as cmdExplore
// (scoping doc's own binding decision: never proceed past a graph-load
// failure).
//
// Exit codes: 0 success. 1 graph-load failure (loadSignedGraph's own
// four reasons). 2 export-stage failure — bad/missing flags, an
// unsupported format+view combination (svg + non-architecture view,
// rejected BEFORE any Chrome invocation — Chrome's own dump-failure
// reason for this case is confusing, not a good user-facing error), or
// a caught throw/{ok:false} from the underlying export function.
const DATAFLOW_EXPORT_FORMATS = new Set(['png', 'pdf', 'svg', 'json', 'csv', 'html', 'dpia', 'ropa', 'briefing', 'recipients', 'coverage']);
const DATAFLOW_EXPORT_VIEWS = new Set(['architecture', 'privacy', 'trace', 'inventory']);
const DATAFLOW_EXPORT_SIZES = { standard: { width: 1680, height: 945 }, '2x': { width: 3360, height: 1890 } };

async function cmdDataflowExport(args) {
  const target = args._[2] || '.';
  const targetAbs = path.resolve(target);

  const format = args.flags.format;
  if (!format || !DATAFLOW_EXPORT_FORMATS.has(format)) {
    process.stderr.write(`agentic-security dataflow export: --format must be one of ${[...DATAFLOW_EXPORT_FORMATS].join('|')} (got ${JSON.stringify(format)}).\n`);
    return 2;
  }
  const outputPath = args.flags.output;
  if (!outputPath || typeof outputPath !== 'string') {
    process.stderr.write('agentic-security dataflow export: --output <file> is required.\n');
    return 2;
  }
  const viewExplicit = args.flags.view !== undefined;
  const view = args.flags.view || 'architecture';
  if (!DATAFLOW_EXPORT_VIEWS.has(view)) {
    process.stderr.write(`agentic-security dataflow export: --view must be one of ${[...DATAFLOW_EXPORT_VIEWS].join('|')} (got ${JSON.stringify(view)}).\n`);
    return 2;
  }
  if (format === 'svg' && view !== 'architecture') {
    process.stderr.write('agentic-security dataflow export: --format svg only supports --view architecture — only the Architecture View renders a real <svg> element.\n');
    return 2;
  }
  // json/csv/html are not view-scoped (exportGraphJSON/exportFlowsCSV have
  // no view concept; generateHtmlReport embeds the full interactive report,
  // not one captured view) — found by the final whole-branch review: an
  // explicit --view silently did nothing for these three formats, with no
  // warning, while the docs presented --view as a universal option.
  // dpia/ropa (M4 deliverable #10) join this same non-view-scoped set —
  // emitGraphDpiaArtifact/emitGraphRopaArtifact have no --view concept
  // either, mirroring json/csv's own precedent exactly. briefing (FR-501)
  // joins the same set — emitDecisionStory has no --view concept either.
  // recipients (FR-506) joins the same set — a Markdown table over
  // graph.recipientProfiles[] has no --view concept either.
  // coverage (M5, language coverage-tier disclosure) joins the same set —
  // a Markdown table over graph.coverage.languages[] has no --view concept
  // either.
  if (viewExplicit && (format === 'json' || format === 'csv' || format === 'html' || format === 'dpia' || format === 'ropa' || format === 'briefing' || format === 'recipients' || format === 'coverage')) {
    process.stderr.write(`agentic-security dataflow export: --view has no effect on --format ${format} — ${format} exports are not view-scoped.\n`);
  }

  // --audience (FR-501, briefing only): parsed and enum-validated
  // unconditionally, matching --view's own precedent above — an invalid
  // value is a clear exit-2 error regardless of --format, not silently
  // accepted and then ignored. Defaults to export-briefing.js's own
  // documented default ('technical') when omitted. AUDIENCE_MODES is
  // imported (never hand-copied) so this validation can never drift from
  // emitDecisionStory's own enum — the same single-source-of-truth
  // discipline every other enum in this file follows.
  const { AUDIENCE_MODES } = await import('../src/lineage/export-briefing.js');
  const audienceExplicit = args.flags.audience !== undefined;
  const audienceMode = args.flags.audience || 'technical';
  if (!AUDIENCE_MODES.includes(audienceMode)) {
    process.stderr.write(`agentic-security dataflow export: --audience must be one of ${AUDIENCE_MODES.join('|')} (got ${JSON.stringify(audienceMode)}).\n`);
    return 2;
  }
  // Final whole-branch review finding (NITPICK, fixed): --view/--no-redact/
  // --filter each warn when given for a format that ignores them; --audience
  // silently no-op'd on every non-briefing format with no such warning.
  if (audienceExplicit && format !== 'briefing') {
    process.stderr.write(`agentic-security dataflow export: --audience has no effect on --format ${format} — only --format briefing is audience-aware.\n`);
  }

  // A bare flag (no following value, e.g. "--width --height 500") is
  // parsed as boolean `true` by parseArgs — found by the final
  // whole-branch review: `Number(true) === 1` passed the old
  // Number.isSafeInteger guard unchanged, silently producing a 1-pixel
  // image at exit 0. Require a plain, unsigned, non-hex/non-exponential
  // digit string (rejects "true", "0x10", "1e3", leading zeros) AND cap
  // the value — an absurd-but-safe-integer width/height (e.g.
  // Number.MAX_SAFE_INTEGER) silently made Chrome fall back to its own
  // default size instead of erroring; a sane ceiling turns that into a
  // clean argument error instead of a silently-wrong image.
  const MAX_DATAFLOW_EXPORT_DIMENSION = 20000;
  function _isPlainPositiveIntString(s) {
    return typeof s === 'string' && /^[1-9]\d*$/.test(s);
  }

  const sizeFlag = args.flags.size;
  const hasWidthHeight = args.flags.width !== undefined || args.flags.height !== undefined;
  if (sizeFlag !== undefined && hasWidthHeight) {
    process.stderr.write('agentic-security dataflow export: --size and --width/--height are mutually exclusive — pick one.\n');
    return 2;
  }
  let width, height;
  if (sizeFlag !== undefined) {
    if (!Object.prototype.hasOwnProperty.call(DATAFLOW_EXPORT_SIZES, sizeFlag)) {
      process.stderr.write(`agentic-security dataflow export: --size must be one of ${Object.keys(DATAFLOW_EXPORT_SIZES).join('|')} (got ${JSON.stringify(sizeFlag)}).\n`);
      return 2;
    }
    ({ width, height } = DATAFLOW_EXPORT_SIZES[sizeFlag]);
  } else if (hasWidthHeight) {
    if (!_isPlainPositiveIntString(args.flags.width) || !_isPlainPositiveIntString(args.flags.height)) {
      process.stderr.write('agentic-security dataflow export: --width/--height must both be positive integers.\n');
      return 2;
    }
    width = Number(args.flags.width);
    height = Number(args.flags.height);
    if (width > MAX_DATAFLOW_EXPORT_DIMENSION || height > MAX_DATAFLOW_EXPORT_DIMENSION) {
      process.stderr.write(`agentic-security dataflow export: --width/--height must both be <= ${MAX_DATAFLOW_EXPORT_DIMENSION}.\n`);
      return 2;
    }
  } else {
    ({ width, height } = DATAFLOW_EXPORT_SIZES.standard);
  }

  const redact = args.flags['no-redact'] ? false : true;
  if (!redact && format === 'csv') {
    process.stderr.write('agentic-security dataflow export: --no-redact has no effect on --format csv — CSV export does not support redaction yet.\n');
  }
  // dpia/ropa (M4 deliverable #10): emitGraphDpiaArtifact/emitGraphRopaArtifact
  // never call exportGraphJSON's own redaction path either — same
  // precedent as csv above, same guard. briefing (FR-501) joins the same
  // set — emitDecisionStory never calls exportGraphJSON's redaction path
  // either. recipients (FR-506) joins the same set too — a judgment call,
  // disclosed: as of fix-round-1 (B1), `redact-graph.js`'s `_redactGraph`
  // DOES cover `graph.recipientProfiles[].technicalEndpoint`/`.legalEntity`/
  // `.retentionCommitment`/`.transferMechanism` — but `--no-redact` is
  // still a no-op for `recipients` specifically because
  // `_renderDataflowRecipientsMarkdown` below never calls
  // `exportGraphJSON`'s redaction path at all (it reads `graph` directly,
  // the same way dpia/ropa/briefing's own renderers do) — a fact about
  // THIS renderer's own code path, unrelated to whether `_redactGraph`
  // itself has an opinion about the field.
  // coverage (M5, language coverage-tier disclosure) joins the same set —
  // graph.coverage.languages[] carries only curated static tier data and
  // plain per-repo file counts, never a destination literal or evidence
  // snippet redact-graph.js has any opinion about.
  if (!redact && (format === 'dpia' || format === 'ropa' || format === 'briefing' || format === 'recipients' || format === 'coverage')) {
    process.stderr.write(`agentic-security dataflow export: --no-redact has no effect on --format ${format} — ${format} export does not support redaction yet.\n`);
  }

  let filter;
  if (args.flags.filter !== undefined) {
    // A bare "--filter" (no value) or "--filter=" (empty string) must be
    // rejected up front, not passed to path.resolve() — found by the
    // final whole-branch review: path.resolve(true) throws a raw
    // TypeError that escapes uncaught to exit 4 (the same defect class
    // Task 1's own review found and fixed at the write stage, surviving
    // here on a different flag); an empty string was falsy and silently
    // dropped the whole filter instead of erroring.
    if (typeof args.flags.filter !== 'string' || !args.flags.filter) {
      process.stderr.write('agentic-security dataflow export: --filter requires a file path.\n');
      return 2;
    }
    const filterPath = path.resolve(args.flags.filter);
    try {
      filter = JSON.parse(fs.readFileSync(filterPath, 'utf8'));
    } catch (e) {
      process.stderr.write(`agentic-security dataflow export: could not read/parse --filter file "${args.flags.filter}": ${e.message}\n`);
      return 2;
    }
    // Milestone 5, large-graph pagination: this shape check now lives in
    // export-json.js's validateFilterShape (extracted verbatim from what
    // was previously this file's own inline copy) so the server's new
    // POST /api/v1/query endpoint and the dataflow_get_graph MCP tool
    // share the identical protection rather than a third, drifting copy.
    const { validateFilterShape } = await import('../src/lineage/export-json.js');
    const filterCheck = validateFilterShape(filter);
    if (!filterCheck.valid) {
      process.stderr.write(`agentic-security dataflow export: --filter file "${args.flags.filter}" ${filterCheck.error}.\n`);
      return 2;
    }
    // exportFlowsCSV(graph) takes no opts at all — found by the final
    // whole-branch review: --filter silently did nothing for --format
    // csv (an operator scoping a CSV export to a safe subset silently
    // got everything instead), with no warning, while both this file's
    // own USAGE text and commands/dataflow.md presented --filter as a
    // universal option.
    // coverage (M5, language coverage-tier disclosure) joins the same set —
    // a per-language table has no node/edge-id-scoped meaning to narrow by.
    if (format === 'csv' || format === 'coverage') {
      process.stderr.write(`agentic-security dataflow export: --filter has no effect on --format ${format} — ${format} export does not support scoping yet.\n`);
    }
  }

  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const loaded = loadSignedGraph(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security dataflow export: ${loaded.message}\n`);
    return 1;
  }
  const graph = loaded.graph;
  await _printGraphCompletion(graph, 'agentic-security dataflow export');
  // Task-3 review finding (non-blocking, fixed): emitGraphDpiaArtifact's
  // own opts.generatedAt fallback is `new Date()` — omitting it here made
  // dpia/ropa the only two formats whose content reflects EXPORT-time
  // wall clock rather than the graph's own already-fixed generatedAt (the
  // same field json/html embed unconditionally), so exporting the
  // identical persisted graph twice on two different days produced two
  // different documents.
  const opts = { view, width, height, redact, filter, generatedAt: graph.generatedAt, audienceMode };

  let data;
  try {
    if (format === 'png' || format === 'pdf' || format === 'svg') {
      const { exportPng, exportPdf, exportSvg } = await import('../scripts/export-image.mjs');
      const fn = { png: exportPng, pdf: exportPdf, svg: exportSvg }[format];
      const result = await fn(graph, opts);
      if (!result.ok) {
        process.stderr.write(`agentic-security dataflow export: ${result.reason}\n`);
        return 2;
      }
      data = result.data;
    } else if (format === 'json') {
      const { exportGraphJSON } = await import('../src/lineage/export-json.js');
      data = JSON.stringify(exportGraphJSON(graph, opts), null, 2);
    } else if (format === 'csv') {
      const { exportFlowsCSV } = await import('../src/lineage/export-csv.js');
      data = exportFlowsCSV(graph);
    } else if (format === 'html') {
      const { generateHtmlReport } = await import('../scripts/generate-html-report.mjs');
      data = generateHtmlReport(graph, opts);
    } else if (format === 'dpia') {
      const { emitGraphDpiaArtifact } = await import('../src/lineage/export-privacy.js');
      data = emitGraphDpiaArtifact(graph, opts);
    } else if (format === 'ropa') {
      const { emitGraphRopaArtifact } = await import('../src/lineage/export-privacy.js');
      data = emitGraphRopaArtifact(graph, opts);
    } else if (format === 'briefing') {
      const { emitDecisionStory } = await import('../src/lineage/export-briefing.js');
      data = emitDecisionStory(graph, opts).markdown;
    } else if (format === 'recipients') {
      data = _renderDataflowRecipientsMarkdown(graph, opts);
    } else if (format === 'coverage') {
      data = _renderDataflowCoverageMarkdown(graph, opts);
    }
  } catch (e) {
    // dpia/ropa reach frontend/src/views/privacy-view.js via a relative
    // import that lives OUTSIDE the published scanner/ package directory
    // (`../../../frontend/...`, a repo-root sibling of scanner/) — real
    // for the `agentic-security`/`as` commands (dist/agentic-security.mjs
    // is ncc-bundled, so that content is already inlined and this path
    // never triggers there), but a genuine ERR_MODULE_NOT_FOUND when
    // someone runs THIS raw, unbundled file directly out of an installed
    // package's node_modules, reproduced live via a real `npm pack` +
    // install into a fresh consumer project. Give that one narrow case an
    // actionable message instead of a bare "Cannot find package
    // '@clear-capabilities/frontend'" that names a package the user has
    // never heard of. Scoped re-review finding (fixed): checking only
    // e.code === 'ERR_MODULE_NOT_FOUND' is too broad — it would also
    // catch and mislabel an UNRELATED module-resolution failure (a real
    // future bug, a genuinely broken install) with this same "you ran
    // the raw bin file" message, masking it. Requiring the message to
    // actually name the frontend import keeps this narrow to the one
    // real case it was written for.
    if ((format === 'dpia' || format === 'ropa') && e && e.code === 'ERR_MODULE_NOT_FOUND' && /privacy-view\.js/.test(e.message)) {
      process.stderr.write(`agentic-security dataflow export: export failed: --format ${format} could not load its frontend module (${e.message}). This usually means you ran the raw bin/agentic-security.js file directly out of an installed package instead of using the published \`agentic-security\`/\`as\` command (which is fully self-contained). Use the published command, or run from a full source checkout with frontend/ present alongside scanner/.\n`);
      return 2;
    }
    process.stderr.write(`agentic-security dataflow export: export failed: ${e && e.message ? e.message : e}\n`);
    return 2;
  }

  const outAbs = path.resolve(outputPath);
  try {
    await fsp.mkdir(path.dirname(outAbs), { recursive: true });
    await fsp.writeFile(outAbs, data);
  } catch (e) {
    // Found by Task 1's own review, reproduced live (--output pointing at
    // an existing directory: EISDIR): left unguarded, this escaped to
    // main()'s generic top-level catch, printing a raw stack trace and
    // exiting 4 instead of the documented clean 0/1/2 contract.
    process.stderr.write(`agentic-security dataflow export: could not write --output "${outputPath}": ${e && e.message ? e.message : e}\n`);
    return 2;
  }
  process.stdout.write(`agentic-security dataflow export: wrote ${format} to ${outAbs}\n`);
  return 0;
}

// Local Markdown-escaping helpers for `--format recipients` — byte-identical
// to export-briefing.js's/export-privacy.js's/`_dfDiffMd*`'s own
// _mdInline/_mdCell/_mdCode, reimplemented locally per this codebase's
// established per-module-owns-its-own-escaping-helpers convention (see
// export-briefing.js's own header comment for why these are never imported
// across modules). Applied to every graph-derived or operator-recipient-
// config-derived string (provider/legalEntity/dpaStatus/etc.) interpolated
// into the Markdown report below.
function _dfRecipientsMdInline(value) {
  return String(value).replace(/\r\n|\r|\n/g, ' ');
}
function _dfRecipientsMdCell(value) {
  return _dfRecipientsMdInline(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}
function _dfRecipientsMdCode(value) {
  const s = _dfRecipientsMdInline(value);
  const runs = s.match(/`+/g);
  const maxRun = runs ? Math.max(...runs.map((r) => r.length)) : 0;
  if (maxRun === 0) return `\`${s}\``;
  const fence = '`'.repeat(maxRun + 1);
  return `${fence} ${s} ${fence}`;
}

// `--filter`'s scoping rule for `--format recipients` (a real design
// decision the task brief left open, disclosed here): a RecipientProfile
// has no node/edge of its own — it is a §10.10 extension record keyed by
// `recipientKey`, associated with the graph only via `contributingGraphIds`
// (the sink NODE ids that resolved to it, per `graph-builder.js`'s own
// `opts.buildRecipientProfile` hook). So this format narrows
// `graph.recipientProfiles` by whether ANY of a profile's
// `contributingGraphIds` survive `filter.nodeIds` — mirroring the same
// "narrow by referential soundness against the filtered node set" spirit
// `export-json.js`'s own `_filterGraph` uses for flows, applied to this
// format's own, different entity shape. `filter.edgeIds` has no effect on
// this format (a recipient profile carries no edge reference at all) — a
// filter file supplying only `edgeIds` therefore narrows this format to
// nothing, an honest (not silently-wrong) consequence of the format having
// no edge concept, not a bug.
function _filterRecipientProfiles(recipientProfiles, filter) {
  if (!filter) return recipientProfiles;
  const nodeIds = new Set(filter.nodeIds ?? []);
  return recipientProfiles.filter((p) => (p.contributingGraphIds ?? []).some((id) => nodeIds.has(id)));
}

// The table columns named by the task brief — a deliberate SUBSET of
// `RecipientProfile`'s full `RECIPIENT_FACT_FIELDS` (14 fields; see
// recipient-profile.js), not all of them: technicalEndpoint/servicePurpose/
// subprocessorChain/dataResidencyCommitment/observedRegion/
// transferMechanism/transferImpactReviewStatus/retentionCommitment are
// real fields but not part of the brief's own named column list, so they
// are omitted from the table (a future format revision could add them).
// `processingCountries` is rendered under the "Jurisdiction(s)" header per
// the brief's own wording. `confidence` is record-level metadata (no
// `fieldEvidence` entry of its own — see recipient-profile.js's own header
// comment on why), so it is shown in the table but excluded from the
// per-row evidence-disclosure footer below.
const _DATAFLOW_RECIPIENTS_FACT_COLUMNS = [
  ['provider', 'Provider'],
  ['serviceType', 'Service Type'],
  ['legalEntity', 'Legal Entity'],
  ['processorRole', 'Processor Role'],
  ['processingCountries', 'Jurisdiction(s)'],
  ['dpaStatus', 'DPA Status'],
];

function _dataflowRecipientsCellValue(profile, field) {
  const value = profile[field];
  if (field === 'processingCountries') {
    return Array.isArray(value) && value.length > 0 ? value.join(', ') : '—';
  }
  return value === null || value === undefined || value === '' ? '—' : String(value);
}

// `agentic-security dataflow export --format recipients` (Milestone 4,
// FR-506, Task 3) — one Markdown table row per `graph.recipientProfiles[]`
// entry, plus a footer disclosing which fields are `code_inferred` vs
// `declared` vs absent for each row (never fabricated — a field with no
// `fieldEvidence` entry is disclosed as `absent`, not silently omitted).
function _renderDataflowRecipientsMarkdown(graph, opts = {}) {
  const profiles = _filterRecipientProfiles(graph.recipientProfiles ?? [], opts.filter);
  const lines = [];
  lines.push('# Third-Party and Cross-Border Recipient Intelligence');
  lines.push('');
  lines.push(`**Graph:** ${_dfRecipientsMdCode(graph.graphId ?? '(no graphId)')}`);
  lines.push(`**Generated:** ${_dfRecipientsMdInline(opts.generatedAt ?? graph.generatedAt ?? '')}`);
  if (opts.filter) lines.push('**Scope:** filtered to a subset of the graph (`--filter`).');
  lines.push('');

  if (profiles.length === 0) {
    lines.push(opts.filter
      ? 'No recipients survive the given `--filter` scope.'
      : 'No recipients resolved for this graph — no sink site matched a known technical-provider catalog entry or an operator-declared `recipient-profiles.json` entry.');
    return `${lines.join('\n')}\n`;
  }

  lines.push(`| ${_DATAFLOW_RECIPIENTS_FACT_COLUMNS.map(([, header]) => header).join(' | ')} | Confidence |`);
  lines.push(`|${_DATAFLOW_RECIPIENTS_FACT_COLUMNS.map(() => '---').join('|')}|---|`);
  for (const p of profiles) {
    const cells = _DATAFLOW_RECIPIENTS_FACT_COLUMNS.map(([field]) => _dfRecipientsMdCell(_dataflowRecipientsCellValue(p, field)));
    cells.push(_dfRecipientsMdCell(p.confidence ?? '—'));
    lines.push(`| ${cells.join(' | ')} |`);
  }

  lines.push('');
  lines.push('## Field evidence');
  lines.push('');
  lines.push('For each recipient above, whether each shown fact is code-inferred (from a real call site matching this codebase\'s technical-provider catalog), declared (from operator-supplied `recipient-profiles.json`), or absent (no source at all — never fabricated):');
  lines.push('');
  for (const p of profiles) {
    lines.push(`### ${_dfRecipientsMdInline(p.provider ?? p.recipientKey ?? '(unknown recipient)')}`);
    for (const [field, header] of _DATAFLOW_RECIPIENTS_FACT_COLUMNS) {
      const ev = p.fieldEvidence ? p.fieldEvidence[field] : undefined;
      const status = ev ? ev.factType : 'absent';
      const sourceNote = ev && ev.source ? ` (source: ${_dfRecipientsMdInline(ev.source)})` : '';
      lines.push(`- ${_dfRecipientsMdInline(header)}: ${_dfRecipientsMdInline(status)}${sourceNote}`);
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}

// Local Markdown-escaping helpers for `--format coverage` — byte-identical
// to _dfRecipientsMdInline/_dfRecipientsMdCell/_dfRecipientsMdCode above,
// reimplemented locally per this codebase's established
// per-module-owns-its-own-escaping-helpers convention.
function _dfCoverageMdInline(value) {
  return String(value).replace(/\r\n|\r|\n/g, ' ');
}
function _dfCoverageMdCell(value) {
  return _dfCoverageMdInline(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

// Milestone 5, language coverage-tier disclosure. Renders graph.coverage.
// languages[] (Task 1's own additive fields: tier/irTaintRecallPct/
// measuredAt/source, alongside the pre-existing filesExpected/filesAnalyzed)
// as a Markdown table, with an explicit disclosure paragraph distinguishing
// the two different KINDS of fact in this report: real, per-repo file
// counts (filesAnalyzed/filesExpected, computed fresh on every scan) versus
// a curated, product-level recall estimate (irTaintRecallPct/measuredAt/
// source, unchanged since docs/METRICS.md was last measured) — never
// presented as one number, since conflating them would imply this scan
// itself measured its own recall, which it did not.
function _renderDataflowCoverageMarkdown(graph, opts = {}) {
  const lines = [];
  lines.push('# Language Coverage');
  lines.push('');
  lines.push(`**Graph:** \`${_dfCoverageMdInline(graph.graphId ?? '(no graphId)')}\``);
  lines.push(`**Generated:** ${_dfCoverageMdInline(opts.generatedAt ?? graph.generatedAt ?? '')}`);
  lines.push('');
  lines.push('`Files Analyzed`/`Files Expected` are real counts from THIS scan. `Tier` and `Recall (docs/METRICS.md)` are a curated, product-level estimate — unchanged since the date shown, not measured on this repository. The two are never the same kind of fact.');
  lines.push('');
  const languages = Array.isArray(graph.coverage?.languages) ? graph.coverage.languages : [];
  if (languages.length === 0) {
    lines.push('_No language coverage data available for this scan._');
  } else {
    lines.push('| Language | Files Analyzed | Files Expected | Tier | Recall (docs/METRICS.md) |');
    lines.push('|---|---|---|---|---|');
    for (const l of languages) {
      const recall = typeof l.irTaintRecallPct === 'number'
        ? `${l.irTaintRecallPct}% (as of ${_dfCoverageMdCell(l.measuredAt ?? '?')})`
        : '—';
      lines.push(`| ${_dfCoverageMdCell(l.language)} | ${_dfCoverageMdCell(l.filesAnalyzed)} | ${_dfCoverageMdCell(l.filesExpected)} | ${_dfCoverageMdCell(l.tier)} | ${recall} |`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

// `agentic-security dataflow diff [path] [--against <commit>]
// [--drift-policy <path>] --output <file> [--format json|markdown]
// [--fail-on-drift]` — Milestone 4, FR-503 sub-project 8b, Task 3. Reads
// two persisted GraphSnapshot records (src/lineage/graph-snapshot.js),
// computes a GraphDiff (src/lineage/graph-diff.js's computeGraphDiff, which
// THROWS on an incomparable pair rather than returning an error object —
// caught below and converted to the same clean-message-then-return-2
// discipline cmdDataflowExport's own try/catch already established),
// optionally evaluates operator drift policies against it
// (src/lineage/drift-policy.js), and writes a JSON or Markdown report.
//
// Snapshot resolution — a real design decision the task brief itself left
// open, disclosed here rather than in a comment only cmdDataflowExport's
// own precedent would lead a reader to expect: graph-snapshot.js's own
// git-HEAD resolver (`_gitHead`) is private and unexported, so this
// function cannot independently ask "what is the current commit" the way
// the scan-time persistence call site can. Instead, the CLI's own "AFTER"
// snapshot is always `loadSnapshots(scanRoot)[0]` — the newest persisted
// snapshot by file mtime — which is consistent with how a scan always
// persists a snapshot for its own commit before `dataflow diff` would ever
// run against that scanRoot (see test/cli/lineage-snapshot-persist.test.js
// for the real, already-shipped precedent this assumption rests on).
// `loadSnapshots(scanRoot)` returning `[]` is this function's "no snapshot
// to compare against" exit-2 case. Without an explicit `--against`, the
// "BEFORE" snapshot defaults to `mostRecentPriorSnapshot(scanRoot,
// afterSnapshot.commit)` — also exit-2 if that is `null` (only one
// snapshot exists, nothing to diff against yet). An explicit
// `--against <commit>` resolves via `loadSnapshot(scanRoot, commit)` —
// exit-2 with a clear message if that commit has no persisted snapshot.
//
// --format: the task brief's own invocation-signature line brackets
// `[--format json|markdown]` as optional, but its own exit-code contract
// explicitly lists "missing/invalid --format" as one of the enumerated
// exit-2 cases — a real conflict between the two, resolved here (disclosed,
// not silently picked) in favor of the more precisely-worded exit-code
// contract: --format is REQUIRED, exactly like --output and exactly like
// cmdDataflowExport's own --format above, never defaulted.
//
// --format json emits the raw GraphDiff record plus a `violations` array
// (from evaluateDriftPolicies when --drift-policy was supplied). The task
// brief leaves it as this implementation's own call whether to omit
// `violations` or emit an empty array when no --drift-policy was given —
// this always emits `violations: []` so the JSON shape is uniform across
// both cases (a caller/test can always read `.violations` without an
// `in`/`?.` check), disclosed here per the brief's own request.
//
// Exit codes, matching cmdDataflowExport's own documented contract shape:
// 0 success (no violations, or violations found but --fail-on-drift not
// passed); 2 usage/argument error (missing --output, missing/invalid
// --format, no snapshot to compare against, an incomparable pair, a
// malformed --drift-policy file); 1 if --drift-policy violations were
// found AND --fail-on-drift was passed — the report is still written to
// --output in that case, exactly like a passing run, so a CI caller gets
// both the gate signal AND the artifact in one invocation.
const DATAFLOW_DIFF_FORMATS = new Set(['json', 'markdown']);

/** Resolves a flow id against a real DataFlowGraph v1 document for
 * human-readable Markdown rendering — a GraphDiff's own added/removed/
 * changed entries carry only {id, causeClassification, ...} (see
 * graph-diff.js's own header), never dataElement/sink names directly.
 * Mirrors drift-policy.js's own private _resolveFlowContext in spirit
 * (same id-chasing logic), reimplemented locally here since that helper
 * is not exported and this CLI's own rendering needs are narrower (labels
 * only, no dataClasses/sinkCategory matching). Returns raw, UNESCAPED
 * strings — callers interpolating into Markdown MUST pass every returned
 * value through _mdInline/_mdCell/_mdCode below, never this function's
 * output directly. */
function _dataflowDiffFlowLabel(flowId, graph) {
  const flow = (graph?.flows ?? []).find((f) => f.id === flowId);
  if (!flow) return { dataElementNames: [], sinkLabel: null };
  const dataElementNames = (flow.dataElementIds ?? [])
    .map((id) => (graph.dataElements ?? []).find((d) => d.id === id)?.name)
    .filter((n) => typeof n === 'string' && n.length > 0);
  const sinkNode = (graph.nodes ?? []).find((n) => n.id === flow.sink) ?? null;
  const sinkLabel = sinkNode?.label ?? sinkNode?.subtype ?? sinkNode?.kind ?? flow.sink ?? null;
  return { dataElementNames, sinkLabel };
}

// Local Markdown-escaping helpers — byte-identical to export-briefing.js's/
// export-privacy.js's own _mdInline/_mdCell/_mdCode, reimplemented locally
// per this codebase's established per-module-owns-its-own-escaping-helpers
// convention (see export-briefing.js's own header comment for why these
// are never imported across modules). Applied to every graph-derived or
// operator-drift-policy-derived string (flow ids, data element names, sink
// labels, rule `reason` text) interpolated into the Markdown report below.
function _dfDiffMdInline(value) {
  return String(value).replace(/\r\n|\r|\n/g, ' ');
}
function _dfDiffMdCell(value) {
  return _dfDiffMdInline(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}
function _dfDiffMdCode(value) {
  const s = _dfDiffMdInline(value);
  const runs = s.match(/`+/g);
  const maxRun = runs ? Math.max(...runs.map((r) => r.length)) : 0;
  if (maxRun === 0) return `\`${s}\``;
  const fence = '`'.repeat(maxRun + 1);
  return `${fence} ${s} ${fence}`;
}

function _renderDataflowDiffMarkdown(diff, violations, beforeSnapshot, afterSnapshot, driftPolicyProvided) {
  const graphAfter = afterSnapshot.graph ?? {};
  const graphBefore = beforeSnapshot.graph ?? {};
  const lines = [];

  lines.push('# Data Flow Explorer — Graph Diff');
  lines.push('');
  lines.push(`**Before:** commit ${_dfDiffMdCode(beforeSnapshot.commit)} — captured ${_dfDiffMdInline(beforeSnapshot.capturedAt)}`);
  lines.push(`**After:** commit ${_dfDiffMdCode(afterSnapshot.commit)} — captured ${_dfDiffMdInline(afterSnapshot.capturedAt)}`);
  lines.push(`**Generated:** ${_dfDiffMdInline(diff.generatedAt)}`);
  lines.push('');

  // Drift-policy violations get their own top section — flagged
  // prominently, never buried under the added/removed/changed detail, per
  // the task brief's own explicit instruction.
  lines.push('## Drift Policy Violations');
  lines.push('');
  if (!driftPolicyProvided) {
    lines.push('_No `--drift-policy` supplied — policy evaluation was skipped._');
  } else if (violations.length === 0) {
    lines.push('No drift-policy violations detected.');
  } else {
    lines.push('| Trigger | Flow | Data Elements | Sink | Reason |');
    lines.push('|---|---|---|---|---|');
    for (const v of violations) {
      const cells = [
        v.trigger,
        v.flowId,
        (v.dataElementNames ?? []).join(', ') || '(none)',
        v.sinkCategory ?? v.sinkNodeId ?? 'unknown',
        v.reason,
      ];
      lines.push(`| ${cells.map(_dfDiffMdCell).join(' | ')} |`);
    }
  }
  lines.push('');

  lines.push('## Summary');
  lines.push('');
  lines.push(`- Nodes: +${diff.added.nodes.length} / -${diff.removed.nodes.length}`);
  lines.push(`- Edges: +${diff.added.edges.length} / -${diff.removed.edges.length}`);
  lines.push(`- Data elements: +${diff.added.dataElements.length} / -${diff.removed.dataElements.length}`);
  lines.push(`- Flows: +${diff.added.flows.length} / -${diff.removed.flows.length} / ~${diff.changed.flows.length} changed`);
  lines.push('');

  const _entityList = (entries) => entries.map((e) => `- ${_dfDiffMdCode(e.id)} (${_dfDiffMdInline(e.causeClassification)})`);

  lines.push('## Added');
  lines.push('');
  lines.push('### Flows');
  if (diff.added.flows.length === 0) {
    lines.push('_None._');
  } else {
    for (const e of diff.added.flows) {
      const { dataElementNames, sinkLabel } = _dataflowDiffFlowLabel(e.id, graphAfter);
      const de = dataElementNames.length ? dataElementNames.map(_dfDiffMdCode).join(', ') : 'unclassified data';
      // Reidentification (fix round 1, Important 1 — see graph-diff.js's
      // own judgment call #4): this is the SAME real-world flow as
      // e.reidentifiedFrom, not a genuinely new code-level flow — only
      // engine confidence/shape (evidenceGrade/transformationIds) changed.
      // Must be surfaced here, never hidden, or a Markdown-only reader has
      // no way to see the distinction the JSON report carries.
      const flag = e.causeClassification === 'reidentified'
        ? ` **(reidentified — same flow as ${_dfDiffMdCode(e.reidentifiedFrom)}, not a new code-level flow; only engine confidence/shape changed)**`
        : '';
      lines.push(`- ${_dfDiffMdCode(e.id)} — ${de} → ${_dfDiffMdCode(sinkLabel ?? 'unknown sink')} (first seen ${_dfDiffMdInline(e.firstSeen?.commit ?? '')})${flag}`);
    }
  }
  lines.push('');
  for (const [heading, key] of [['Nodes', 'nodes'], ['Edges', 'edges'], ['Data Elements', 'dataElements']]) {
    lines.push(`### ${heading}`);
    lines.push(diff.added[key].length === 0 ? '_None._' : _entityList(diff.added[key]).join('\n'));
    lines.push('');
  }

  lines.push('## Removed');
  lines.push('');
  lines.push('### Flows');
  if (diff.removed.flows.length === 0) {
    lines.push('_None._');
  } else {
    for (const e of diff.removed.flows) {
      const { dataElementNames, sinkLabel } = _dataflowDiffFlowLabel(e.id, graphBefore);
      const de = dataElementNames.length ? dataElementNames.map(_dfDiffMdCode).join(', ') : 'unclassified data';
      // Minor 1: inline the real reasons — the old text pointed at
      // coverageRegressionReasons without ever rendering it, so a
      // Markdown-only reader had no way to see the field at all.
      // Reidentification flag mirrors the ## Added / ### Flows loop above
      // (fix round 1, Important 1).
      let flag = '';
      if (e.causeClassification === 'possible_coverage_regression') {
        flag = ` **(possible coverage regression: ${_dfDiffMdInline((e.coverageRegressionReasons ?? []).join('; '))})**`;
      } else if (e.causeClassification === 'reidentified') {
        flag = ` **(reidentified — same flow as ${_dfDiffMdCode(e.reidentifiedTo)}, not a real removal; only engine confidence/shape changed)**`;
      }
      lines.push(`- ${_dfDiffMdCode(e.id)} — ${de} → ${_dfDiffMdCode(sinkLabel ?? 'unknown sink')} (last seen ${_dfDiffMdInline(e.lastSeen?.commit ?? '')})${flag}`);
    }
  }
  lines.push('');
  for (const [heading, key] of [['Nodes', 'nodes'], ['Edges', 'edges'], ['Data Elements', 'dataElements']]) {
    lines.push(`### ${heading}`);
    lines.push(diff.removed[key].length === 0 ? '_None._' : _entityList(diff.removed[key]).join('\n'));
    lines.push('');
  }

  lines.push('## Changed');
  lines.push('');
  lines.push('### Flows');
  if (diff.changed.flows.length === 0) {
    lines.push('_None._');
  } else {
    for (const e of diff.changed.flows) {
      const changeText = e.changes.map((c) => `${_dfDiffMdInline(c.field)}: ${_dfDiffMdCode(JSON.stringify(c.before))} -> ${_dfDiffMdCode(JSON.stringify(c.after))}`).join('; ');
      lines.push(`- ${_dfDiffMdCode(e.id)} — ${changeText}`);
    }
  }
  lines.push('');

  return lines.join('\n');
}

// Shared between `dataflow diff` and `dataflow watch` — parse-then-shape-
// check a --drift-policy file BEFORE ever calling loadDriftPolicies.
// loadDriftPolicies (src/lineage/drift-policy.js) never throws — a
// malformed file degrades to {policies: []} with only a console.error
// warning, matching loadPrivacySinkPolicy's own precedent. That is the
// right default for a LOADER with no caller-facing error channel, but both
// CLI commands' own exit-code contracts explicitly promise exit 2 for "a
// malformed --drift-policy file" — so the malformed-JSON case, AND the
// wrong-top-level-shape case (syntactically valid JSON, wrong shape, which
// previously loaded zero rules with zero warning — sub-project 8b's own fix
// round, Important 2), are both detected independently, here, before
// delegating to the real loader for the actual (identically-parsed) policy
// content. `cmdLabel` names the subcommand ("diff"/"watch") in the error
// text. Returns `{ok:true}` or `{ok:false, message}` — never throws.
function _validateDriftPolicyFile(driftPolicyAbs, driftPolicyFlag, cmdLabel) {
  if (!fs.existsSync(driftPolicyAbs)) {
    return { ok: false, message: `agentic-security dataflow ${cmdLabel}: --drift-policy file "${driftPolicyFlag}" does not exist.\n` };
  }
  let parsedDriftPolicy;
  try {
    parsedDriftPolicy = JSON.parse(fs.readFileSync(driftPolicyAbs, 'utf8'));
  } catch (e) {
    return { ok: false, message: `agentic-security dataflow ${cmdLabel}: could not parse --drift-policy file "${driftPolicyFlag}": ${e.message}\n` };
  }
  if (!parsedDriftPolicy || typeof parsedDriftPolicy !== 'object' || Array.isArray(parsedDriftPolicy) || !Array.isArray(parsedDriftPolicy.policies)) {
    return { ok: false, message: `agentic-security dataflow ${cmdLabel}: --drift-policy file "${driftPolicyFlag}" must be a JSON object of the form {"policies":[...]} (got a different shape).\n` };
  }
  return { ok: true };
}

async function cmdDataflowDiff(args) {
  const target = args._[2] || '.';
  const targetAbs = path.resolve(target);

  const outputPath = args.flags.output;
  if (!outputPath || typeof outputPath !== 'string') {
    process.stderr.write('agentic-security dataflow diff: --output <file> is required.\n');
    return 2;
  }

  const format = args.flags.format;
  if (!format || !DATAFLOW_DIFF_FORMATS.has(format)) {
    process.stderr.write(`agentic-security dataflow diff: --format must be one of ${[...DATAFLOW_DIFF_FORMATS].join('|')} (got ${JSON.stringify(format)}).\n`);
    return 2;
  }

  const againstFlag = args.flags.against;
  if (againstFlag !== undefined && (typeof againstFlag !== 'string' || !againstFlag)) {
    process.stderr.write('agentic-security dataflow diff: --against requires a commit value.\n');
    return 2;
  }

  const driftPolicyFlag = args.flags['drift-policy'];
  if (driftPolicyFlag !== undefined && (typeof driftPolicyFlag !== 'string' || !driftPolicyFlag)) {
    process.stderr.write('agentic-security dataflow diff: --drift-policy requires a file path.\n');
    return 2;
  }

  const failOnDrift = !!args.flags['fail-on-drift'];

  // Snapshot resolution — see this function's own header comment above for
  // the full disclosed reasoning (no unexported git-HEAD resolver
  // available to this CLI, so "AFTER" is always the newest persisted
  // snapshot for scanRoot).
  const snapshots = loadSnapshots(targetAbs);
  if (snapshots.length === 0) {
    process.stderr.write(`agentic-security dataflow diff: no persisted GraphSnapshot found for "${targetAbs}" — run a scan with AGENTIC_SECURITY_LINEAGE_DEEP=1 first.\n`);
    return 2;
  }
  const afterSnapshot = snapshots[0];

  let beforeSnapshot;
  if (againstFlag !== undefined) {
    beforeSnapshot = loadSnapshot(targetAbs, againstFlag);
    if (!beforeSnapshot) {
      process.stderr.write(`agentic-security dataflow diff: no persisted GraphSnapshot found for commit "${againstFlag}" — pass a commit that was actually scanned.\n`);
      return 2;
    }
  } else {
    beforeSnapshot = mostRecentPriorSnapshot(targetAbs, afterSnapshot.commit);
    if (!beforeSnapshot) {
      process.stderr.write(`agentic-security dataflow diff: only one persisted GraphSnapshot exists (commit "${afterSnapshot.commit}") — nothing to compare against yet. Scan again after a code change, or pass --against <commit>.\n`);
      return 2;
    }
  }

  // Fix round 1, Minor 2: --against resolving to the SAME commit as the
  // current ("AFTER") snapshot is a plausible CI mistake that would
  // otherwise silently resolve an all-empty diff and pass --fail-on-drift.
  // The default (--against omitted) path can't hit this on its own —
  // mostRecentPriorSnapshot explicitly excludes afterSnapshot.commit — but
  // checking here, after both branches converge, is simpler and correct
  // either way.
  if (beforeSnapshot.commit === afterSnapshot.commit) {
    process.stderr.write(`agentic-security dataflow diff: refusing a self-diff — --against resolved to the same commit as the current snapshot ("${afterSnapshot.commit}"). Pass a different --against, or scan again after a code change.\n`);
    return 2;
  }

  const { computeGraphDiff } = await import('../src/lineage/graph-diff.js');
  let diff;
  try {
    diff = computeGraphDiff(beforeSnapshot, afterSnapshot);
  } catch (e) {
    // computeGraphDiff THROWS (never returns an error object) on an
    // incomparable pair — converted to the same clean-message-then-
    // return-2 discipline cmdDataflowExport's own try/catch establishes.
    process.stderr.write(`agentic-security dataflow diff: ${e && e.message ? e.message : e}\n`);
    return 2;
  }

  let violations = [];
  const driftPolicyProvided = driftPolicyFlag !== undefined;
  if (driftPolicyProvided) {
    const driftPolicyAbs = path.resolve(driftPolicyFlag);
    const check = _validateDriftPolicyFile(driftPolicyAbs, driftPolicyFlag, 'diff');
    if (!check.ok) {
      process.stderr.write(check.message);
      return 2;
    }

    const { loadDriftPolicies, evaluateDriftPolicies } = await import('../src/lineage/drift-policy.js');
    const policies = loadDriftPolicies(driftPolicyAbs);
    violations = evaluateDriftPolicies(diff, policies, afterSnapshot.graph).violations;
  }

  let data;
  if (format === 'json') {
    data = JSON.stringify({ ...diff, violations }, null, 2);
  } else {
    data = _renderDataflowDiffMarkdown(diff, violations, beforeSnapshot, afterSnapshot, driftPolicyProvided);
  }

  const outAbs = path.resolve(outputPath);
  try {
    await fsp.mkdir(path.dirname(outAbs), { recursive: true });
    await fsp.writeFile(outAbs, data);
  } catch (e) {
    process.stderr.write(`agentic-security dataflow diff: could not write --output "${outputPath}": ${e && e.message ? e.message : e}\n`);
    return 2;
  }

  process.stdout.write(`agentic-security dataflow diff: wrote ${format} to ${outAbs} (${violations.length} drift-policy violation(s))\n`);

  if (failOnDrift && violations.length > 0) return 1;
  return 0;
}

// agentic-security dataflow scenario apply [path] --operations <file>
// --output <file> [--format json|markdown] [--privacy-sink-policy <file>]
// [--environment <name>] — M5 deliverable #3a (FR-502). Loads the
// already-scanned, already-signed graph via loadSignedGraph (same
// loader/error-message contract as cmdDataflowExport/cmdDataflowDiff),
// applies the Scenario in --operations via applyScenario, diffs the
// result against the base graph via diffScenarioGraph, writes the
// report to --output. Exit codes: 0 success, 1 graph-load failure
// (loadSignedGraph's own 4 messages), 2 argument/operations-file
// problem.
async function cmdDataflowScenarioApply(args) {
  const target = args._[3] || '.'; // args._ = ['dataflow', 'scenario', 'apply', <path>?]
  const targetAbs = path.resolve(target);

  const operationsFlag = args.flags.operations;
  if (!operationsFlag || typeof operationsFlag !== 'string') {
    process.stderr.write('agentic-security dataflow scenario apply: --operations <file> is required.\n');
    return 2;
  }
  const outputPath = args.flags.output;
  if (!outputPath || typeof outputPath !== 'string') {
    process.stderr.write('agentic-security dataflow scenario apply: --output <file> is required.\n');
    return 2;
  }
  const format = args.flags.format ?? 'json';
  if (format !== 'json' && format !== 'markdown') {
    process.stderr.write(`agentic-security dataflow scenario apply: --format must be one of json|markdown (got ${JSON.stringify(format)}).\n`);
    return 2;
  }

  let opsInput;
  try {
    opsInput = JSON.parse(fs.readFileSync(path.resolve(operationsFlag), 'utf8'));
  } catch (e) {
    process.stderr.write(`agentic-security dataflow scenario apply: could not read/parse --operations file "${operationsFlag}": ${e.message}\n`);
    return 2;
  }

  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const loaded = loadSignedGraph(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security dataflow scenario apply: ${loaded.message}\n`);
    return 1;
  }
  const baseGraph = loaded.graph;

  const { validateScenario } = await import('../src/lineage/scenario.js');
  const { computeGraphDigest } = await import('../src/lineage/export-json.js');
  const { scenarioId } = await import('../src/lineage/ids.js');
  const baseGraphDigest = computeGraphDigest(baseGraph);
  const cliAuthor = opsInput.author ?? 'cli';
  const cliCreatedAt = new Date().toISOString();
  const scenarioDraft = {
    id: scenarioId({ graphId: baseGraph.graphId, graphDigest: baseGraphDigest }, [cliAuthor, cliCreatedAt]),
    version: '1.0.0',
    baseGraphId: baseGraph.graphId, baseGraphDigest,
    operations: opsInput.operations ?? [],
    assumptions: opsInput.assumptions ?? [], author: cliAuthor,
    createdAt: cliCreatedAt, expiration: null,
    simulatedDelta: null, verificationRequirements: opsInput.verificationRequirements ?? [],
  };
  const { valid, errors } = validateScenario(scenarioDraft);
  if (!valid) {
    process.stderr.write(`agentic-security dataflow scenario apply: --operations file failed validation:\n${errors.map((e) => `  ${e.path}: ${e.message}`).join('\n')}\n`);
    return 2;
  }

  let privacySinkPolicy;
  const policyFlag = args.flags['privacy-sink-policy'];
  if (policyFlag !== undefined) {
    try {
      privacySinkPolicy = JSON.parse(fs.readFileSync(path.resolve(policyFlag), 'utf8'));
    } catch (e) {
      process.stderr.write(`agentic-security dataflow scenario apply: could not read/parse --privacy-sink-policy file "${policyFlag}": ${e.message}\n`);
      return 2;
    }
  }

  const { applyScenario } = await import('../src/lineage/scenario-engine.js');
  const { diffScenarioGraph } = await import('../src/lineage/scenario-diff.js');
  const opts = { privacySinkPolicy, environment: args.flags.environment };
  const { graph: scenarioGraph, appliedOperations, skippedOperations } = applyScenario(baseGraph, scenarioDraft, opts);
  const { changedEntities, removedEntityIds } = diffScenarioGraph(baseGraph, scenarioGraph);

  const report = { scenarioId: scenarioDraft.id, appliedOperations, skippedOperations, changedEntities, removedEntityIds, generatedAt: new Date().toISOString() };
  let data;
  if (format === 'json') {
    data = JSON.stringify(report, null, 2);
  } else {
    const lines = [`# Scenario delta`, '', `Applied ${appliedOperations.length} operation(s), skipped ${skippedOperations.length}.`, ''];
    if (skippedOperations.length) {
      lines.push('## Skipped operations', '');
      for (const s of skippedOperations) lines.push(`- \`${s.operation.kind}\`: ${s.reason}`);
      lines.push('');
    }
    lines.push('## Changed entities', '');
    for (const c of changedEntities) {
      lines.push(`- **${c.kind} ${c.id}**${c.label ? ` — **${c.label}**` : ''}`);
      for (const f of c.changedFields) lines.push(`  - \`${f.field}\`: ${JSON.stringify(f.before)} → ${JSON.stringify(f.after)}`);
    }
    if (removedEntityIds.length) {
      lines.push('', '## Removed entities', '');
      for (const id of removedEntityIds) lines.push(`- ${id}`);
    }
    data = lines.join('\n') + '\n';
  }
  try {
    await fsp.mkdir(path.dirname(path.resolve(outputPath)), { recursive: true });
    await fsp.writeFile(path.resolve(outputPath), data);
  } catch (e) {
    process.stderr.write(`agentic-security dataflow scenario apply: could not write --output "${outputPath}": ${e && e.message ? e.message : e}\n`);
    return 2;
  }
  return 0;
}

// agentic-security dataflow plan-cuts [path] --candidates <file.json>
// --output <file> [--query <file.json>] [--format json|markdown] — DAG-09.
// Plans a minimum-cost control placement over the already-scanned,
// already-signed graph. HYPOTHETICAL: never writes remediation state or
// the scan artifact. Exit codes: 0 success, 1 graph-load failure, 2
// argument problem.
async function cmdDataflowPlanCuts(args) {
  const targetAbs = path.resolve(args._[2] || '.');
  const candFlag = args.flags.candidates;
  const outputPath = args.flags.output;
  const format = args.flags.format || 'json';
  if (!candFlag || typeof candFlag !== 'string') { process.stderr.write('agentic-security dataflow plan-cuts: --candidates <file> is required.\n'); return 2; }
  if (!outputPath || typeof outputPath !== 'string') { process.stderr.write('agentic-security dataflow plan-cuts: --output <file> is required.\n'); return 2; }
  if (format !== 'json' && format !== 'markdown') { process.stderr.write('agentic-security dataflow plan-cuts: --format must be one of json|markdown.\n'); return 2; }
  let candidates; let query = {};
  try {
    candidates = JSON.parse(await fsp.readFile(path.resolve(candFlag), 'utf8'));
    if (typeof args.flags.query === 'string') query = JSON.parse(await fsp.readFile(path.resolve(args.flags.query), 'utf8'));
  } catch (e) { process.stderr.write(`agentic-security dataflow plan-cuts: could not read/parse input: ${e.message}\n`); return 2; }
  if (!Array.isArray(candidates)) { process.stderr.write('agentic-security dataflow plan-cuts: --candidates must be a JSON array.\n'); return 2; }
  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const loaded = loadSignedGraph(targetAbs);
  if (!loaded.ok) { process.stderr.write(`agentic-security dataflow plan-cuts: ${loaded.message}\n`); return 1; }
  const { planCuts } = await import('../src/lineage/cut-planner.js');
  const plan = planCuts(loaded.graph, query, candidates);
  // Completion contract: a plan is `complete` only for a finite cut over a graph known complete; never a negative claim.
  plan.contract = (await import('../src/posture/dag-commands.js')).planContract(plan);
  let data;
  if (format === 'json') data = JSON.stringify(plan, null, 2);
  else {
    const lines = ['# Control placement plan (hypothetical)', '', `Status: ${plan.status}. Total coverage: ${plan.completeness.totalCoverage}. Not verified.`, '', '## Proposed controls', ''];
    for (const c of plan.cut.controls) lines.push(`- ${c.location.type} \`${c.location.id}\` (${c.semantics}, owner ${c.owner}, cost ${c.cost})`);
    lines.push('', '## Residual bypass paths', '');
    for (const r of plan.validation?.residualPaths ?? []) lines.push(`- to \`${r.sink}\` via ${r.nodes.map((n) => `\`${n}\``).join(' -> ')}`);
    lines.push('', '## Limitations', '');
    for (const l of plan.limitations) lines.push(`- ${l}`);
    lines.push('', `Completion: ${plan.contract.status}. A negative claim is never allowed for a hypothetical plan.`);
    data = lines.join('\n') + '\n';
  }
  try {
    await fsp.mkdir(path.dirname(path.resolve(outputPath)), { recursive: true });
    await fsp.writeFile(path.resolve(outputPath), data);
  } catch (e) { process.stderr.write(`agentic-security dataflow plan-cuts: could not write --output: ${e.message}\n`); return 2; }
  return 0;
}

// agentic-security dataflow impact assess [path] --target <canonical-id>
// --output <file> [--format json|markdown] — M5 deliverable #4
// (FR-507). Loads the already-scanned, already-signed graph via
// loadSignedGraph (same loader/error-message contract as every other
// dataflow subcommand), computes an ImpactAssessment via
// computeImpactAssessment, writes it to --output. Exit codes: 0
// success; 1 graph-load failure (loadSignedGraph's own 4 messages) OR
// a structurally malformed graph reaching computeImpactAssessment
// (loadSignedGraph performs no schema validation — a graph-CONTENT
// problem, not a CLI argument problem); 2 a genuine CLI argument
// problem (missing --target/--output, or a --target with no
// recognized canonical-id prefix).
async function cmdDataflowImpactAssess(args) {
  const target = args._[3] || '.'; // args._ = ['dataflow', 'impact', 'assess', <path>?]
  const targetAbs = path.resolve(target);

  const targetIdFlag = args.flags.target;
  if (!targetIdFlag || typeof targetIdFlag !== 'string') {
    process.stderr.write('agentic-security dataflow impact assess: --target <canonical-id> is required.\n');
    return 2;
  }
  const outputPath = args.flags.output;
  if (!outputPath || typeof outputPath !== 'string') {
    process.stderr.write('agentic-security dataflow impact assess: --output <file> is required.\n');
    return 2;
  }
  const format = args.flags.format ?? 'json';
  if (format !== 'json' && format !== 'markdown') {
    process.stderr.write(`agentic-security dataflow impact assess: --format must be one of json|markdown (got ${JSON.stringify(format)}).\n`);
    return 2;
  }

  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const loaded = loadSignedGraph(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security dataflow impact assess: ${loaded.message}\n`);
    return 1;
  }

  const { computeImpactAssessment } = await import('../src/lineage/impact-engine.js');
  let record;
  try {
    record = computeImpactAssessment(loaded.graph, targetIdFlag);
  } catch (e) {
    const message = e && e.message ? e.message : String(e);
    process.stderr.write(`agentic-security dataflow impact assess: ${message}\n`);
    // A malformed graph (e.g. a signed-but-structurally-broken document —
    // loadSignedGraph performs no schema validation, only signature +
    // JSON.parse) is a graph-CONTENT problem, not a CLI argument
    // problem — exit 1, matching loadSignedGraph's own failure exit
    // code above, not the exit-2 "bad --target/--output" case below.
    return message.startsWith('computeImpactAssessment: malformed graph') ? 1 : 2;
  }

  let data;
  if (format === 'json') {
    data = JSON.stringify(record, null, 2);
  } else {
    const lines = [
      `# Impact assessment`, '',
      `id: \`${record.id}\``,
      `graphId: \`${record.graphId}\``,
      `graphDigest: \`${record.graphDigest}\``,
      `generatedAt: ${record.generatedAt}`, '',
      `Target: \`${record.targetId}\` (${record.targetKind})`,
      `Scope: ${record.scope} (traceKind: ${record.traceKind})`, '',
      `## Affected nodes (${record.affectedNodeIds.length})`, '',
      ...record.affectedNodeIds.map((id) => `- ${id}`), '',
      `## Affected edges (${record.affectedEdgeIds.length})`, '',
      ...record.affectedEdgeIds.map((id) => `- ${id}`), '',
      `## Affected data classes`, '',
      record.affectedDataClasses.length ? record.affectedDataClasses.map((c) => `- ${c}`).join('\n') : '_none_', '',
      `## Affected recipients`, '',
      record.affectedRecipientProfileIds.length ? record.affectedRecipientProfileIds.map((id) => `- ${id}`).join('\n') : '_none_', '',
    ];
    if (record.coverageLimitations.length) {
      lines.push('## Coverage limitations', '', ...record.coverageLimitations.map((s) => `- ${s}`), '');
    }
    data = lines.join('\n') + '\n';
  }
  try {
    await fsp.mkdir(path.dirname(path.resolve(outputPath)), { recursive: true });
    await fsp.writeFile(path.resolve(outputPath), data);
  } catch (e) {
    process.stderr.write(`agentic-security dataflow impact assess: could not write --output "${outputPath}": ${e && e.message ? e.message : e}\n`);
    return 2;
  }
  return 0;
}

// ── dataflow observations import/list + dataflow twin — M5 deliverable #7
// (Runtime-Corroborated Digital Twin, "7b" — runtime-observed only; FR-505,
// AC-29). This is the AC-29 proof surface: the first place a human operator
// can actually see and act on the whole deliverable.
//
// `observations import` is the one mutating verb in this trio, and it is
// dry-run-by-default exactly like `governance propose-edit`/`remediation
// open`: without --yes it computes and prints exactly what WOULD be
// imported and writes nothing; with --yes it writes through
// `persistObservationImport` (the store's own closed-world validation is
// the authoritative gate — this command's own `validateRuntimeObservation`
// call below is a deliberate PREVIEW, so an operator sees a rejection
// before ever passing --yes) and appends a real `auditCall` entry, never
// on a dry run and never on a rejected import.
//
// Exit-code contract, identical to `dataflow impact assess`'s plus an
// explicit 4: 0 success (preview or real write); 1 a validation failure (a
// rejected record, a malformed adapter input, a graph-load failure via
// `loadSignedGraph`'s own four messages); 2 a usage/argument error or an
// `isSafeStateDir` refusal; 4 an unexpected I/O error during the write
// itself — nothing was written and no audit event was recorded.
//
// Refuse the WHOLE import, never a partial one (AC-29 clause 5): every
// adapter parse error AND every per-record `validateRuntimeObservation`
// failure is collected across the whole file before any exit decision is
// made, so a payload-shaped record caught at the wire layer (an unknown
// top-level key) and a payload-shaped record caught one layer up (an
// unapproved attribute key) are both named in the SAME refusal — silently
// dropping just the ones the adapter caught and importing the rest would
// be exactly the partial-import failure this deliverable exists to
// prevent.
// M5 (final review): --source is a second unconstrained, ≤512-char,
// verbatim-persisted, verbatim-echoed-by-`observations list` value channel
// — smaller than B1's own attribute-value hole but the same shape. Mirrors
// runtime-observation.js's own `_isIdentifierValue` character class
// locally rather than importing it — that module's own constant caps at
// 128 characters (the attribute-value cap), while `source` is validated up
// to 512 characters (`validateRuntimeObservation`'s own `$.source` check),
// so reusing the 128-char-capped version verbatim would reject a
// legitimate long-but-real source name the schema itself still permits.
// A real filename basename (this flag's own default) already satisfies
// this grammar.
const _SOURCE_IDENTIFIER_RE = /^[A-Za-z0-9._:-]{1,512}$/;

async function cmdDataflowObservationsImport(args) {
  const target = args._[3] || '.'; // args._ = ['dataflow', 'observations', 'import', <path>?]
  const targetAbs = path.resolve(target);

  const { adapterFor } = await import('../src/lineage/observation-adapters.js');
  const adapterFlag = args.flags.adapter;
  if (!adapterFlag || typeof adapterFlag !== 'string') {
    process.stderr.write('agentic-security dataflow observations import: --adapter <name> is required (currently only "native-jsonl" is supported).\n');
    return 2;
  }
  const adapterImpl = adapterFor(adapterFlag);
  if (!adapterImpl) {
    process.stderr.write(`agentic-security dataflow observations import: unknown --adapter "${adapterFlag}" — only "native-jsonl" is supported.\n`);
    return 2;
  }

  const inputFlag = args.flags.input;
  if (!inputFlag || typeof inputFlag !== 'string') {
    process.stderr.write('agentic-security dataflow observations import: --input <file> is required.\n');
    return 2;
  }
  const inputPath = path.resolve(inputFlag);
  if (!fs.existsSync(inputPath)) {
    process.stderr.write(`agentic-security dataflow observations import: --input file not found: "${inputFlag}".\n`);
    return 2;
  }

  const _isoOk = (v) => typeof v === 'string' && v.length > 0 && Number.isFinite(Date.parse(v));
  const windowStart = args.flags['window-start'];
  const windowEnd = args.flags['window-end'];
  if (!_isoOk(windowStart) || !_isoOk(windowEnd)) {
    process.stderr.write('agentic-security dataflow observations import: --window-start and --window-end are both required and must be parseable ISO-8601 date-times.\n');
    return 2;
  }
  if (Date.parse(windowStart) > Date.parse(windowEnd)) {
    process.stderr.write('agentic-security dataflow observations import: --window-start must not be after --window-end.\n');
    return 2;
  }

  // M1 (final review): --retain-until is recorded as retention.expiresAt
  // and NOTHING ELSE — it is not currently enforced in either direction.
  // An import past its declared expiresAt is not automatically deleted
  // (grep confirms zero consumers of retention.expiresAt outside this
  // store's own validator and `observations list`'s display column), and
  // `reset --yes` sweeps the WHOLE store regardless of any individual
  // import's own expiresAt. Real enforcement is separate, larger scope
  // (touching `reset`/`retention-policy.js`) — this comment (and
  // `commands/dataflow.md`'s own matching wording) exists so this flag's
  // NAME never implies protection the implementation does not provide.
  const retainUntilFlag = args.flags['retain-until'];
  let retainUntil = null;
  if (retainUntilFlag !== undefined) {
    if (!_isoOk(retainUntilFlag)) {
      process.stderr.write('agentic-security dataflow observations import: --retain-until must be a parseable ISO-8601 date-time. Note: this value is recorded as retention.expiresAt but is NOT currently enforced by anything — an import past its declared expiresAt is not auto-deleted, and `reset --yes` sweeps the whole store regardless.\n');
      return 2;
    }
    retainUntil = retainUntilFlag;
  }

  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const loaded = loadSignedGraph(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security dataflow observations import: ${loaded.message}\n`);
    return 1;
  }

  const adapter = adapterFlag;
  const source = (typeof args.flags.source === 'string' && args.flags.source) || path.basename(inputPath);
  const environment = (typeof args.flags.environment === 'string' && args.flags.environment) || 'unspecified';

  // M5 (final review): refuse a --source value that doesn't look like an
  // identifier/filename-shaped token, BEFORE reading the --input file's
  // own content — the same value-axis smuggling shape B1 closed on
  // attribute values, applied here since --source is persisted verbatim
  // and echoed by `observations list`.
  if (!_SOURCE_IDENTIFIER_RE.test(source)) {
    process.stderr.write(`agentic-security dataflow observations import: --source must look like an identifier/filename (letters, digits, '.', '_', ':', '-', 512 characters max) — a value containing whitespace, quotes, or punctuation is how a payload arrives disguised as metadata (got ${JSON.stringify(source)}).\n`);
    return 2;
  }

  let text;
  try {
    text = fs.readFileSync(inputPath, 'utf8');
  } catch (e) {
    process.stderr.write(`agentic-security dataflow observations import: could not read --input "${inputFlag}": ${e && e.message ? e.message : e}\n`);
    return 2;
  }

  const { RUNTIME_OBSERVATION_VERSION, validateRuntimeObservation } = await import('../src/lineage/runtime-observation.js');
  const importedAt = new Date().toISOString();
  const context = {
    adapter, source, environment, windowStart, windowEnd, importedAt,
    retention: { expiresAt: retainUntil },
    version: RUNTIME_OBSERVATION_VERSION,
  };
  if (args.flags['record-identity-tokens']) {
    // identity is recorded only as a keyed hash under the per-install key, and only when the operator asks for it
    const { makeIdentityTokenizer } = await import('../src/lineage/identity-token.js');
    context.tokenizeIdentity = makeIdentityTokenizer();
  }
  const { drafts, errors: parseErrors } = adapterImpl.parse(text, context);

  const { matchObservationToGraph } = await import('../src/lineage/observation-correlation.js');
  const { observationId, observationImportId } = await import('../src/lineage/ids.js');

  // Never print an attribute VALUE anywhere in this function (AC-29
  // clause 5's own "no captured payload... exists in the observation
  // artifact" extends to this preview, which is not the artifact itself
  // but must not become a second leak channel for the same values).
  const records = [];
  const recordErrors = [];
  let matchedCount = 0;
  let unmatchedCount = 0;
  drafts.forEach((draft, i) => {
    const match = matchObservationToGraph(loaded.graph, draft);
    const fingerprint = Object.entries(draft.attributes ?? {})
      .sort()
      .map(([k, v]) => `${k}=${JSON.stringify(v)}`)
      .join('&');
    const id = observationId(
      { adapter, environment: draft.environment, windowStart: draft.windowStart, windowEnd: draft.windowEnd },
      [fingerprint],
    );
    const record = {
      id, version: draft.version, adapter: draft.adapter, source: draft.source,
      environment: draft.environment, windowStart: draft.windowStart, windowEnd: draft.windowEnd,
      matchedNodeIds: match.matchedNodeIds, matchedEdgeIds: match.matchedEdgeIds, matchedFlowIds: match.matchedFlowIds,
      attributes: draft.attributes, eventCountBand: draft.eventCountBand,
      firstObservedAt: draft.firstObservedAt, lastObservedAt: draft.lastObservedAt,
      matchMethod: match.matchMethod, matchConfidence: match.matchConfidence,
      retention: draft.retention, importedAt: draft.importedAt,
    };
    const { valid, errors } = validateRuntimeObservation(record);
    if (!valid) {
      recordErrors.push({ index: i + 1, errors });
    } else {
      records.push(record);
      if (match.matchMethod === 'unmatched') unmatchedCount++; else matchedCount++;
    }
  });

  // Refuse the WHOLE import — deliberately, so a partial import can never
  // silently drop the offending record (AC-29 clause 5). Both error
  // sources (the adapter's own wire-shape rejections AND this command's
  // preview validateRuntimeObservation rejections) are combined into one
  // report before any exit decision is made.
  if (parseErrors.length > 0 || recordErrors.length > 0) {
    process.stderr.write('agentic-security dataflow observations import: refusing the WHOLE import — a partial import that silently drops an offending record would misrepresent what the operator believes the artifact holds (AC-29 clause 5). Nothing was written. Every offending record:\n');
    for (const e of parseErrors) {
      process.stderr.write(`  line ${e.line}: ${e.message}\n`);
    }
    for (const re of recordErrors) {
      for (const e of re.errors) {
        process.stderr.write(`  record ${re.index}: ${e.path}: ${e.message}\n`);
      }
    }
    return 1;
  }

  const { OBSERVATION_IMPORT_VERSION } = await import('../src/lineage/observation-store.js');
  // B2 (final review): importedAt alone is millisecond-resolution, so two
  // concurrent imports sharing adapter/source/environment/window CAN land
  // in the same millisecond and mint the identical import id — the same
  // file name, one silently clobbering the other while both report
  // success. A fresh random discriminator makes that collision impossible
  // regardless of timing, mirroring this package's own established
  // discriminatorParts convention (pathId/scenarioId/etc., ids.js).
  const importId = observationImportId(
    { adapter, source, environment, windowStart, windowEnd, importedAt },
    [crypto.randomBytes(4).toString('hex')],
  );
  const importRecord = {
    id: importId, version: OBSERVATION_IMPORT_VERSION, adapter, source, environment,
    windowStart, windowEnd, importedAt, retention: { expiresAt: retainUntil },
    observations: records,
  };

  const preview = {
    adapter, source, environment, windowStart, windowEnd,
    recordCount: records.length, matched: matchedCount, unmatched: unmatchedCount,
    retention: { expiresAt: retainUntil }, importId, written: false,
  };

  const yes = !!args.flags.yes;
  if (!yes) {
    process.stdout.write(JSON.stringify(preview, null, 2) + '\n');
    return 0;
  }

  // `isSafeStateDir(statePath(targetAbs, 'runtime-observations'))` —
  // string literal, third registry-guard call site (the other two are
  // `observation-store.js` and `index.js`) — before any mkdirSync/write.
  const dir = statePath(targetAbs, 'runtime-observations');
  const { isSafeStateDir } = await import('../src/posture/state-dir.js');
  if (!isSafeStateDir(dir)) {
    process.stderr.write(`agentic-security dataflow observations import: refusing to write — "${targetAbs}" does not look like a project directory.\n`);
    return 2;
  }

  const { persistObservationImport } = await import('../src/lineage/observation-store.js');
  let result;
  try {
    result = persistObservationImport(targetAbs, importRecord);
  } catch (e) {
    process.stderr.write(`agentic-security dataflow observations import: unexpected error writing the store: ${e && e.message ? e.message : e}\n`);
    return 4;
  }
  if (!result.ok) {
    process.stderr.write(`agentic-security dataflow observations import: ${result.reason}\n`);
    return result.reason && result.reason.startsWith('invalid ObservationImport record') ? 1 : 4;
  }

  const { auditCall } = await import('../src/mcp/audit.js');
  auditCall({
    sessionRoot: targetAbs,
    tool: 'dataflow_observations_import',
    args: { adapter, source, environment, windowStart, windowEnd, observations: records.length, matched: matchedCount, importId },
    outcome: 'ok',
  });

  preview.written = true;
  process.stdout.write(JSON.stringify(preview, null, 2) + '\n');
  return 0;
}

// agentic-security dataflow observations list [path] [--json] — read-only,
// never writes, exit 0 always (an empty store is not an error). Never
// prints an attribute key or value anywhere (CLI/list-2) — every row is
// built from ONLY the import-level metadata fields below; no per-
// observation `.attributes` object is ever touched by this function.
async function cmdDataflowObservationsList(args) {
  const target = args._[3] || '.'; // args._ = ['dataflow', 'observations', 'list', <path>?]
  const targetAbs = path.resolve(target);

  const { loadObservationImports } = await import('../src/lineage/observation-store.js');
  const imports = loadObservationImports(targetAbs);

  const rows = imports.map((imp) => ({
    importId: imp.id,
    adapter: imp.adapter,
    source: imp.source,
    environment: imp.environment,
    windowStart: imp.windowStart,
    windowEnd: imp.windowEnd,
    observations: Array.isArray(imp.observations) ? imp.observations.length : 0,
    importedAt: imp.importedAt,
    expiresAt: imp.retention?.expiresAt ?? 'no expiry declared',
  }));

  if (args.flags.json) {
    process.stdout.write(JSON.stringify(rows, null, 2) + '\n');
    return 0;
  }

  if (rows.length === 0) {
    process.stdout.write('No runtime observation imports found.\n');
    return 0;
  }

  for (const r of rows) {
    process.stdout.write(
      `${r.importId}  adapter=${r.adapter}  source=${r.source}  environment=${r.environment}  `
      + `window=${r.windowStart}..${r.windowEnd}  observations=${r.observations}  `
      + `importedAt=${r.importedAt}  expiresAt=${r.expiresAt}\n`,
    );
  }
  return 0;
}

// Local Markdown-escaping helpers for `dataflow twin --format markdown` —
// byte-identical to _dfCoverageMdInline/_dfCoverageMdCell above,
// reimplemented locally per this codebase's established
// per-module-owns-its-own-escaping-helpers convention.
function _dfTwinMdInline(value) {
  return String(value).replace(/\r\n|\r|\n/g, ' ');
}
function _dfTwinMdCell(value) {
  return _dfTwinMdInline(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

const _TWIN_LAYER_DISPLAY = Object.freeze({
  runtime_observed: 'RUNTIME OBSERVED',
  not_observed_in_window: 'not_observed_in_window',
  not_evaluated: 'not_evaluated',
});

// agentic-security dataflow twin [path] --output <file> [--format
// json|markdown] [--environment <name>] [--window-start <iso>]
// [--window-end <iso>] — the AC-29 Runtime Digital Twin proof surface.
// Read-only: never writes into .agentic-security/ (CLI/twin-7). `null`
// (never `[]`) observations means "no store was consulted" — the
// not_evaluated signal correlateObservations relies on to keep the
// three-valued layer honest (AC-29 clause 2).
async function cmdDataflowTwin(args) {
  const target = args._[2] || '.'; // args._ = ['dataflow', 'twin', <path>?]
  const targetAbs = path.resolve(target);

  const outputPath = args.flags.output;
  if (!outputPath || typeof outputPath !== 'string') {
    process.stderr.write('agentic-security dataflow twin: --output <file> is required.\n');
    return 2;
  }
  const format = args.flags.format ?? 'json';
  if (format !== 'json' && format !== 'markdown') {
    process.stderr.write(`agentic-security dataflow twin: --format must be one of json|markdown (got ${JSON.stringify(format)}).\n`);
    return 2;
  }

  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const loaded = loadSignedGraph(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security dataflow twin: ${loaded.message}\n`);
    return 1;
  }

  const environment = typeof args.flags.environment === 'string' ? args.flags.environment : null;
  const windowStart = typeof args.flags['window-start'] === 'string' ? args.flags['window-start'] : null;
  const windowEnd = typeof args.flags['window-end'] === 'string' ? args.flags['window-end'] : null;

  // Fourth registry-guard call site — string literal, matching
  // observation-store.js/index.js/cmdDataflowObservationsImport above.
  const dir = statePath(targetAbs, 'runtime-observations');
  const observations = fs.existsSync(dir)
    ? (await import('../src/lineage/observation-store.js')).loadObservations(targetAbs)
    : null;

  const { correlateObservations } = await import('../src/lineage/observation-correlation.js');
  const result = correlateObservations(loaded.graph, observations, { environment, windowStart, windowEnd });

  let data;
  if (format === 'json') {
    data = JSON.stringify(result, null, 2);
  } else {
    const { computeGraphDigest } = await import('../src/lineage/export-json.js');
    const nodesById = new Map(loaded.graph.nodes.map((n) => [n.id, n]));
    const flowsById = new Map(loaded.graph.flows.map((f) => [f.id, f]));
    const lines = [];
    lines.push('# Runtime Digital Twin', '');
    lines.push(`**Graph:** \`${_dfTwinMdInline(loaded.graph.graphId ?? '(no graphId)')}\``);
    lines.push(`**Graph digest:** \`${_dfTwinMdInline(computeGraphDigest(loaded.graph))}\``);
    lines.push(`**Environment filter:** ${_dfTwinMdInline(result.environment ?? '(none)')}`);
    lines.push(`**Window:** ${_dfTwinMdInline(result.windowStart ?? '(open)')} .. ${_dfTwinMdInline(result.windowEnd ?? '(open)')}`, '');
    lines.push('## Layers', '');
    lines.push('| Flow | Source | Sink | Layer |');
    lines.push('|---|---|---|---|');
    const flowIds = Object.keys(result.byFlow).sort();
    for (const fid of flowIds) {
      const flow = flowsById.get(fid);
      const srcLabel = flow ? (nodesById.get(flow.source)?.label ?? flow.source) : '(unknown)';
      const snkLabel = flow ? (nodesById.get(flow.sink)?.label ?? flow.sink) : '(unknown)';
      const entry = result.byFlow[fid];
      const layerDisplay = _TWIN_LAYER_DISPLAY[entry.layer] ?? entry.layer;
      lines.push(`| ${_dfTwinMdCell(fid)} | ${_dfTwinMdCell(srcLabel)} | ${_dfTwinMdCell(snkLabel)} | ${_dfTwinMdCell(layerDisplay)} |`);
    }
    lines.push('');

    const observedFlowIdsSorted = flowIds.filter((fid) => result.byFlow[fid].layer === 'runtime_observed');
    if (observedFlowIdsSorted.length > 0) {
      lines.push('## Runtime-observed flow detail', '');
      for (const fid of observedFlowIdsSorted) {
        const entry = result.byFlow[fid];
        lines.push(`### ${_dfTwinMdInline(fid)}`, '');
        lines.push(`- Match method: ${_dfTwinMdInline(entry.matchMethod ?? '(none)')}`);
        lines.push(`- Match confidence: ${_dfTwinMdInline(entry.matchConfidence ?? '(none)')}`);
        lines.push(`- Environment: ${_dfTwinMdInline(entry.environment ?? '(none)')}`);
        lines.push(`- Window: ${_dfTwinMdInline(entry.windowStart ?? '(none)')} .. ${_dfTwinMdInline(entry.windowEnd ?? '(none)')}`);
        lines.push(`- First observed: ${_dfTwinMdInline(entry.firstObservedAt ?? '(none)')}`);
        lines.push(`- Last observed: ${_dfTwinMdInline(entry.lastObservedAt ?? '(none)')}`);
        lines.push(`- Event count band: ${_dfTwinMdInline(entry.eventCountBand ?? '(none)')}`);
        if (Array.isArray(entry.contributingEnvironments) && entry.contributingEnvironments.length > 1) {
          lines.push(`- Contributing environments: ${_dfTwinMdInline(entry.contributingEnvironments.join(', '))} — the fields above describe only the representative (strongest-confidence) environment (I2).`);
        }
        if (entry.siblingFlowCount) {
          lines.push(`- Sibling flow count: ${_dfTwinMdInline(entry.siblingFlowCount)} — this observation corroborates the destination NODE, never which sibling flow produced the traffic, which is why matchConfidence reads 'ambiguous' here.`);
        }
        lines.push('');
      }
    }

    lines.push('## Limitations', '');
    for (const l of result.limitations ?? []) {
      lines.push(`- ${_dfTwinMdInline(l)}`);
    }
    lines.push("- `not_observed_in_window` means the flow was not observed in the selected environment/window — it does NOT mean the flow does not occur (PRD line 2098).");
    lines.push('- Runtime observation increases corroboration confidence but cannot prove field-level identity — observations correlate to node/edge/flow ids only, never a specific data element instance (FR-505).');
    lines.push('- Every statically possible path in this graph is listed above regardless of layer; nothing was filtered out (AC-29 clause 3).');
    lines.push('');
    data = lines.join('\n');
  }

  try {
    await fsp.mkdir(path.dirname(path.resolve(outputPath)), { recursive: true });
    await fsp.writeFile(path.resolve(outputPath), data);
  } catch (e) {
    process.stderr.write(`agentic-security dataflow twin: could not write --output "${outputPath}": ${e && e.message ? e.message : e}\n`);
    return 2;
  }
  return 0;
}

// ─────────────────────────────────────────────────────────────────────
// PRD "Runtime-Corroborated Security Twin" — the `runtime` dispatcher.
//
// `runtime ingest`/`runtime status`/`runtime reconcile`/`runtime query`
// is the literal CLI shape that PRD names. It is NOT a parallel command
// surface: `ingest` is a thin shim over the already-shipped
// `dataflow observations import` (zero duplicated logic — it reshapes
// `args._` and delegates); `status`/`reconcile`/`query` are genuinely new
// (the assurance report and the reconciliation/query reports did not
// exist before this PRD), but all three are built entirely on the
// already-shipped `correlateObservations`/`matchObservationToGraph`/
// `loadObservationImports` — no second correlation engine, no second
// observation store.

async function cmdRuntimeIngest(args) {
  // args._ = ['runtime', 'ingest', <path>?]. cmdDataflowObservationsImport
  // reads args._[3] as its own path slot (its own dispatch assumes
  // ['dataflow', 'observations', 'import', <path>?]) — reshape rather
  // than duplicate its ~150 lines of validation/import logic.
  const target = args._[2] || '.';
  const shimmed = { ...args, _: ['dataflow', 'observations', 'import', target] };
  return cmdDataflowObservationsImport(shimmed);
}

async function _loadRuntimeInputs(targetAbs) {
  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const loaded = loadSignedGraph(targetAbs);
  if (!loaded.ok) return { ok: false, message: loaded.message };

  const dir = statePath(targetAbs, 'runtime-observations');
  let importRecords = null;
  let observations = null;
  if (fs.existsSync(dir)) {
    const store = await import('../src/lineage/observation-store.js');
    importRecords = store.loadObservationImports(targetAbs);
    observations = store.loadObservations(targetAbs);
  }
  return { ok: true, graph: loaded.graph, importRecords, observations };
}

async function cmdRuntimeStatus(args) {
  const target = args._[2] || '.';
  const targetAbs = path.resolve(target);
  const format = args.flags.format ?? 'json';
  if (format !== 'json' && format !== 'markdown') {
    process.stderr.write(`agentic-security runtime status: --format must be one of json|markdown (got ${JSON.stringify(format)}).\n`);
    return 2;
  }

  const loaded = await _loadRuntimeInputs(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security runtime status: ${loaded.message}\n`);
    return 1;
  }

  const environment = typeof args.flags.environment === 'string' ? args.flags.environment : null;
  const windowStart = typeof args.flags['window-start'] === 'string' ? args.flags['window-start'] : null;
  const windowEnd = typeof args.flags['window-end'] === 'string' ? args.flags['window-end'] : null;

  const { correlateObservations } = await import('../src/lineage/observation-correlation.js');
  const correlation = correlateObservations(loaded.graph, loaded.observations, { environment, windowStart, windowEnd });

  const { computeRuntimeAssurance } = await import('../src/lineage/runtime-assurance.js');
  const assurance = computeRuntimeAssurance({ importRecords: loaded.importRecords, correlation });

  if (format === 'json') {
    process.stdout.write(JSON.stringify(assurance, null, 2) + '\n');
    return 0;
  }

  const lines = [];
  lines.push('# Runtime Assurance', '');
  lines.push(`**runtimeStatus:** \`${assurance.runtimeStatus}\``, '');
  lines.push(`- Telemetry window: ${assurance.telemetryWindow.start ?? '(none)'} .. ${assurance.telemetryWindow.end ?? '(none)'}`);
  lines.push(`- Last observed: ${assurance.freshness.lastObservedAt ?? '(none)'}${assurance.freshness.stale ? ' (STALE)' : ''}`);
  lines.push(`- Mapping: ${assurance.mappingPercentage === null ? '(no observations)' : `${assurance.mappingPercentage}%`} (${assurance.unmatchedObservationCount} of ${assurance.totalObservationCount} unmatched)`);
  lines.push(`- Parse failures: ${assurance.parseFailures} — ${assurance.parseFailuresNote}`);
  lines.push('', '## Limitations', '');
  for (const l of assurance.limitations) lines.push(`- ${l}`);
  lines.push('');
  process.stdout.write(lines.join('\n'));
  return 0;
}

async function cmdRuntimeReconcile(args) {
  const target = args._[2] || '.';
  const targetAbs = path.resolve(target);

  const loaded = await _loadRuntimeInputs(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security runtime reconcile: ${loaded.message}\n`);
    return 1;
  }
  if (loaded.observations === null) {
    process.stdout.write(JSON.stringify({ checked: 0, drifted: [], note: 'No runtime observation store exists for this scan — nothing to reconcile.' }, null, 2) + '\n');
    return 0;
  }

  // Deliberately diagnostic-only: `matchObservationToGraph` is re-run here
  // purely to COMPARE against each record's own already-stored match — it
  // never rewrites the stored record. `observation-correlation.js`'s own
  // header explains why `correlateObservations` itself must never re-run
  // the ladder (a stored observation must stay honest about what it was
  // actually checked against at import time); `reconcile` exists
  // precisely to surface drift for an operator to decide on, not to
  // silently apply it.
  const { matchObservationToGraph } = await import('../src/lineage/observation-correlation.js');
  const drifted = [];
  for (const obs of loaded.observations) {
    const fresh = matchObservationToGraph(loaded.graph, obs);
    const same = fresh.matchMethod === obs.matchMethod
      && fresh.matchConfidence === obs.matchConfidence
      && JSON.stringify([...fresh.matchedFlowIds].sort()) === JSON.stringify([...obs.matchedFlowIds].sort());
    if (!same) {
      drifted.push({
        observationId: obs.id,
        stored: { matchMethod: obs.matchMethod, matchConfidence: obs.matchConfidence, matchedFlowIds: obs.matchedFlowIds },
        currentGraph: { matchMethod: fresh.matchMethod, matchConfidence: fresh.matchConfidence, matchedFlowIds: fresh.matchedFlowIds },
      });
    }
  }
  process.stdout.write(JSON.stringify({
    checked: loaded.observations.length,
    drifted,
    note: drifted.length > 0
      ? 'These observations would match differently against the CURRENT graph than what is stored — the graph changed since import. Re-import with `runtime ingest` to update the stored match; nothing was changed automatically.'
      : 'Every stored observation still matches the current graph identically.',
  }, null, 2) + '\n');
  return 0;
}

const _RUNTIME_SENSITIVE_CLASSES = ['PII', 'PHI', 'PCI', 'FIN', 'CREDENTIALS'];

const _RUNTIME_QUERIES = Object.freeze({
  'internet-facing-to-sensitive': {
    description: 'Internet-facing flows observed reaching sensitive data (PRD example: "Show Internet-facing flows observed reaching PCI data").',
    run(graph, correlation) {
      const nodesById = new Map(graph.nodes.map((n) => [n.id, n]));
      const dataElementsById = new Map(graph.dataElements.map((d) => [d.id, d]));
      return graph.flows.filter((f) => {
        if (correlation.byFlow[f.id]?.layer !== 'runtime_observed') return false;
        const sink = nodesById.get(f.sink);
        if (sink?.externality?.value !== 'external') return false;
        return f.dataElementIds.some((id) => (dataElementsById.get(id)?.dataClasses ?? []).some((c) => _RUNTIME_SENSITIVE_CLASSES.includes(c)));
      }).map((f) => f.id);
    },
  },
  'sensitive-crossing-boundary': {
    description: 'Sensitive-data paths observed crossing a trust boundary (PRD example: "Show sensitive-data paths observed crossing trust boundaries").',
    run(graph, correlation) {
      const edgesById = new Map(graph.edges.map((e) => [e.id, e]));
      const dataElementsById = new Map(graph.dataElements.map((d) => [d.id, d]));
      return graph.flows.filter((f) => {
        if (correlation.byFlow[f.id]?.layer !== 'runtime_observed') return false;
        const crosses = f.edgeIds.some((id) => (edgesById.get(id)?.boundaryCrossings ?? []).length > 0);
        if (!crosses) return false;
        return f.dataElementIds.some((id) => (dataElementsById.get(id)?.dataClasses ?? []).some((c) => _RUNTIME_SENSITIVE_CLASSES.includes(c)));
      }).map((f) => f.id);
    },
  },
});

// PRD-named example queries this architecture cannot honestly answer, disclosed rather than omitted. "Vulnerable functions actually
// exercised in production" needs function/symbol-level telemetry and a function matching rung, neither of which exists.
const _RUNTIME_QUERIES_NOT_SUPPORTED = Object.freeze({});

// Queries whose answer is not a list of flows. They run through the edge-state module.
const _RUNTIME_EXTRA_QUERIES = Object.freeze({
  'runtime-flows-absent-from-static': 'Observed destinations the matcher could not place on any static node: CANDIDATES for a path static analysis missed (or a mapping the matcher is too weak to make).',
  'vulnerable-functions-in-production': 'Scan findings whose own function, line or route appears in the runtime trace (.agentic-security/runtime-trace.jsonl). Evaluated against the trace on disk when you ask, using the same matcher the scan uses.',
  'identities-using-risky-paths': 'Identity TOKENS (keyed hashes, never identities) seen on edges in a policy-violation or exploit-correlated state. Needs observations imported with --record-identity-tokens.',
});

async function _loadExploitEvidence(flag) {
  if (typeof flag !== 'string') return { evidence: [], errors: [] };
  const { validateExploitEvidence } = await import('../src/lineage/runtime-edge-states.js');
  let raw;
  try { raw = JSON.parse(fs.readFileSync(path.resolve(flag), 'utf8')); } catch (e) { return { evidence: [], errors: [`could not read --exploit-evidence: ${e.code ?? e.message}`] }; }
  return validateExploitEvidence(raw);
}

async function cmdRuntimeExplorer(args, target) {
  const targetAbs = path.resolve(target);
  const loaded = await _loadRuntimeInputs(targetAbs);
  if (!loaded.ok) { process.stderr.write(`agentic-security explore --runtime: ${loaded.message}\n`); return 1; }
  const environment = typeof args.flags.environment === 'string' ? args.flags.environment : null;
  const { correlateObservations } = await import('../src/lineage/observation-correlation.js');
  const mod = await import('../src/lineage/runtime-edge-states.js');
  const { renderRuntimeExplorer } = await import('../src/lineage/runtime-explorer-view.js');
  const correlation = correlateObservations(loaded.graph, loaded.observations, { environment, windowStart: null, windowEnd: null });
  const ev = await _loadExploitEvidence(args.flags['exploit-evidence']);
  if (ev.errors.length) { process.stderr.write(`agentic-security explore --runtime: ${ev.errors.join('; ')}\n`); return 2; }
  const edgeStates = mod.deriveEdgeStates(loaded.graph, correlation, loaded.observations, { exploitEvidence: ev.evidence });
  const absent = correlation.evaluated ? mod.runtimeFlowsAbsentFromStatic(loaded.observations, correlation) : { candidates: [] };
  const html = renderRuntimeExplorer({ graph: loaded.graph, edgeStates, correlation, observations: loaded.observations ?? [], absent });
  const out = typeof args.flags.out === 'string' ? path.resolve(args.flags.out) : statePath(targetAbs, 'runtime-explorer.html');
  try { fs.mkdirSync(path.dirname(out), { recursive: true }); fs.writeFileSync(out, html); } catch (e) { process.stderr.write(`agentic-security explore --runtime: could not write ${args.flags.out ?? out}: ${e.code ?? e.message}\n`); return 1; }
  process.stdout.write(`runtime explorer written to ${path.relative(process.cwd(), out) || out} (static page, no server; open it in a browser)\n`);
  return 0;
}

async function cmdRuntimeEdges(args) {
  const targetAbs = path.resolve(args._[2] || '.');
  const loaded = await _loadRuntimeInputs(targetAbs);
  if (!loaded.ok) { process.stderr.write(`agentic-security runtime edges: ${loaded.message}\n`); return 1; }
  const environment = typeof args.flags.environment === 'string' ? args.flags.environment : null;
  const { correlateObservations } = await import('../src/lineage/observation-correlation.js');
  const { deriveEdgeStates } = await import('../src/lineage/runtime-edge-states.js');
  const correlation = correlateObservations(loaded.graph, loaded.observations, { environment, windowStart: null, windowEnd: null });
  const ev = await _loadExploitEvidence(args.flags['exploit-evidence']);
  if (ev.errors.length) { process.stderr.write(`agentic-security runtime edges: ${ev.errors.join('; ')}\n`); return 2; }
  const states = deriveEdgeStates(loaded.graph, correlation, loaded.observations, { exploitEvidence: ev.evidence });
  if ((args.flags.format ?? 'json') === 'markdown') {
    const lines = ['# Static vs runtime, per edge', '', '| Edge | State | Observations | Allowed | Denied | Uncertain |', '|---|---|---|---|---|---|'];
    for (const [id, e] of Object.entries(states.byEdge)) lines.push(`| ${id} | ${e.states.join(', ')} | ${e.observations} | ${e.allowed} | ${e.denied} | ${e.uncertainObservations} |`);
    if (Object.keys(states.byNode).length) {
      lines.push('', '## Observed on a node with no modelled flow', '', '| Node | State | Observations | Allowed | Denied |', '|---|---|---|---|---|');
      for (const [id, n] of Object.entries(states.byNode)) lines.push(`| ${id} | ${n.states.join(', ')} | ${n.observations} | ${n.allowed} | ${n.denied} |`);
    }
    lines.push('', ...states.limitations.map((l) => `- ${l}`), '');
    process.stdout.write(lines.join('\n'));
  } else process.stdout.write(JSON.stringify({ evaluated: states.evaluated, counts: states.counts, byEdge: states.byEdge, byNode: states.byNode, limitations: states.limitations }, null, 2) + '\n');
  return 0;
}

async function cmdRuntimeQuery(args) {
  const name = args._[2];
  if (name === 'vulnerable-functions-in-production' && !args.flags.list) {
    const rootAbs = path.resolve(args._[3] || '.');
    const lsPath = statePath(rootAbs, 'last-scan.json');
    let body; try { body = fs.readFileSync(lsPath, 'utf8'); } catch { process.stderr.write('agentic-security runtime query: no .agentic-security/last-scan.json here: run a scan first.\n'); return 1; }
    if (_verifyLastScan(body, lsPath + '.sig') !== true) { process.stderr.write('agentic-security runtime query: last-scan.json failed its integrity check; re-run the scan.\n'); return 1; }
    const { vulnerableFunctionsInProduction } = await import('../src/lineage/runtime-explorer-view.js');
    const { annotateRuntimeCorrelation } = await import('../src/posture/runtime-correlation.js');
    const scan = JSON.parse(body);
    // evaluated NOW against the trace on disk, by the same annotator the scan uses, so a finding added late in a scan is not missed
    // and the answer is never older than the trace
    await annotateRuntimeCorrelation(rootAbs, scan.findings ?? [], {});
    const answer = vulnerableFunctionsInProduction(scan.findings);
    if (answer.evaluated) {
      // RUNTIME_EXPLOIT_CORRELATED at the finding level: observed in the trace AND proven exploitable AND exploit-shaped requests seen in logs
      const { exploitCorrelationOf } = await import('../src/posture/dnr/exploit-correlation.js');
      for (const f of answer.findings) f.exploitCorrelation = exploitCorrelationOf(rootAbs, f.id);
      answer.counts.exploitCorrelated = answer.findings.filter((f) => f.exploitCorrelation.correlated).length;
    }
    process.stdout.write(JSON.stringify({ query: name, supported: true, ...answer }, null, 2) + '\n');
    return 0;
  }
  if (name && Object.prototype.hasOwnProperty.call(_RUNTIME_EXTRA_QUERIES, name) && !args.flags.list) {
    const targetAbs = path.resolve(args._[3] || '.');
    const loaded = await _loadRuntimeInputs(targetAbs);
    if (!loaded.ok) { process.stderr.write(`agentic-security runtime query: ${loaded.message}\n`); return 1; }
    const environment = typeof args.flags.environment === 'string' ? args.flags.environment : null;
    const { correlateObservations } = await import('../src/lineage/observation-correlation.js');
    const mod = await import('../src/lineage/runtime-edge-states.js');
    const correlation = correlateObservations(loaded.graph, loaded.observations, { environment, windowStart: null, windowEnd: null });
    if (!correlation.evaluated) { process.stdout.write(JSON.stringify({ query: name, supported: true, evaluated: false, reason: 'no runtime observations were imported, so nothing can be said (not "no risk")' }, null, 2) + '\n'); return 0; }
    if (name === 'runtime-flows-absent-from-static') {
      process.stdout.write(JSON.stringify({ query: name, supported: true, evaluated: true, ...mod.runtimeFlowsAbsentFromStatic(loaded.observations, correlation) }, null, 2) + '\n');
      return 0;
    }
    const ev = await _loadExploitEvidence(args.flags['exploit-evidence']);
    if (ev.errors.length) { process.stderr.write(`agentic-security runtime query: ${ev.errors.join('; ')}\n`); return 2; }
    const states = mod.deriveEdgeStates(loaded.graph, correlation, loaded.observations, { exploitEvidence: ev.evidence });
    process.stdout.write(JSON.stringify({ query: name, supported: true, evaluated: true, ...mod.identitiesUsingRiskyPaths(states) }, null, 2) + '\n');
    return 0;
  }
  if (!name || args.flags.list) {
    process.stdout.write('Supported queries:\n');
    for (const [k, v] of Object.entries(_RUNTIME_QUERIES)) process.stdout.write(`  ${k} — ${v.description}\n`);
    for (const [k, v] of Object.entries(_RUNTIME_EXTRA_QUERIES)) process.stdout.write(`  ${k} — ${v}\n`);
    process.stdout.write('\nNamed but NOT supported by this architecture (disclosed, not silently omitted):\n');
    for (const [k, v] of Object.entries(_RUNTIME_QUERIES_NOT_SUPPORTED)) process.stdout.write(`  ${k} — ${v}\n`);
    // --list is always a successful, intentional operation (exit 0);
    // calling `runtime query` with neither a name nor --list is the only
    // real misuse here.
    return args.flags.list ? 0 : 2;
  }

  if (Object.prototype.hasOwnProperty.call(_RUNTIME_QUERIES_NOT_SUPPORTED, name)) {
    process.stdout.write(JSON.stringify({ query: name, supported: false, reason: _RUNTIME_QUERIES_NOT_SUPPORTED[name] }, null, 2) + '\n');
    return 0;
  }
  const query = _RUNTIME_QUERIES[name];
  if (!query) {
    process.stderr.write(`agentic-security runtime query: unrecognized query "${name}" — run with --list to see every supported (and disclosed-unsupported) query name.\n`);
    return 2;
  }

  const target = args._[3] || '.';
  const targetAbs = path.resolve(target);
  const loaded = await _loadRuntimeInputs(targetAbs);
  if (!loaded.ok) {
    process.stderr.write(`agentic-security runtime query: ${loaded.message}\n`);
    return 1;
  }

  const environment = typeof args.flags.environment === 'string' ? args.flags.environment : null;
  const { correlateObservations } = await import('../src/lineage/observation-correlation.js');
  const correlation = correlateObservations(loaded.graph, loaded.observations, { environment, windowStart: null, windowEnd: null });

  const flowIds = query.run(loaded.graph, correlation);
  process.stdout.write(JSON.stringify({ query: name, supported: true, flowIds }, null, 2) + '\n');
  return 0;
}

// ─── PRD 5: Source-to-Artifact Security & Provenance ───────────────────────
// `image scan/verify`, `provenance trace`, `supply vex`. See
// docs/implementation-status/source-to-artifact-provenance.md for the full
// scope, naming-collision discipline (why the graph field below is
// `artifactProvenanceGraph`, never a bare `.provenance`), and what is
// deliberately NOT implemented (local-daemon image / remote registry
// reference inputs; keyless Rekor signature lookup).

function _readFileOrError(target) {
  const abs = path.resolve(target);
  if (!fs.existsSync(abs)) return { ok: false, message: `no such file: ${target}` };
  if (!fs.statSync(abs).isFile()) return { ok: false, message: `${target} is not a file` };
  try {
    return { ok: true, buf: fs.readFileSync(abs) };
  } catch (err) {
    return { ok: false, message: `failed to read ${target}: ${err.message}` };
  }
}

function _artifactScanDigestHex(digestOrTarget) {
  const s = String(digestOrTarget || '');
  const hex = s.startsWith('sha256:') ? s.slice(7) : s;
  return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
}

// Parses an archive fresh and runs inventory + vuln correlation — the one
// real analysis path every `image scan`/`provenance trace`/`supply vex`
// invocation that isn't reading a stored result funnels through.
async function _scanArchiveFresh(buf) {
  const { buildImageInventory } = await import('../src/artifact/inventory.js');
  const { ImageArchiveError } = await import('../src/artifact/image-archive.js');
  const { TarSafetyError } = await import('../src/artifact/safe-tar.js');
  const { parseManifests, queryOSV } = await import('../src/sca/index.js');
  const { correlateImageVulnerabilities } = await import('../src/artifact/vuln-correlate.js');
  const { analyzeLayerSecrets } = await import('../src/artifact/layer-secrets.js');
  const { scanCredentials } = await import('../src/secrets/index.js');

  let built;
  try {
    built = buildImageInventory(buf, { manifestParser: parseManifests });
  } catch (err) {
    if (err instanceof ImageArchiveError || err instanceof TarSafetyError) return { ok: false, message: err.message };
    throw err;
  }
  const { vulnerabilities } = await correlateImageVulnerabilities({
    inventory: built.inventory, fileContents: built.mergedFilesystem.fileContents, queryOSVFn: queryOSV,
  });
  const secrets = analyzeLayerSecrets({
    readLayersResult: built.readLayersResult, deletedPaths: built.mergedFilesystem.deletedPaths, detectFn: scanCredentials,
  });
  return {
    ok: true,
    built,
    record: {
      inventory: built.inventory,
      vulnerabilities,
      secrets: { deletedButRecoverable: secrets.deletedButRecoverable, totalFindings: secrets.findings.length },
      scannedAt: new Date().toISOString(),
    },
  };
}

async function _persistArtifactScan(record) {
  const { statePath, safeWriteState } = await import('../src/posture/state-dir.js');
  const root = process.cwd();
  const hex = _artifactScanDigestHex(record.inventory.digest);
  if (!hex) return false; // defensive: digest is always well-formed sha256:<hex> from image-archive.js
  return safeWriteState(statePath(root, 'artifact-scans', `${hex}.json`), JSON.stringify(record, null, 2), { category: 'artifact-scans' });
}

// Resolves `target` to a scan record: a digest/sha256:<hex> that matches a
// PREVIOUSLY `image scan`-ned, persisted record is loaded from state;
// anything else is treated as an archive file path and parsed fresh. This
// is what lets `provenance trace <digest>` and `supply vex <digest>` work
// after an earlier `image scan <path>` without re-reading the archive.
async function _resolveArtifactScan(target) {
  const hex = _artifactScanDigestHex(target);
  if (hex) {
    const { statePath } = await import('../src/posture/state-dir.js');
    const storedPath = statePath(process.cwd(), 'artifact-scans', `${hex}.json`);
    if (fs.existsSync(storedPath)) {
      try {
        return { ok: true, record: JSON.parse(fs.readFileSync(storedPath, 'utf8')) };
      } catch (err) {
        return { ok: false, message: `stored scan at ${storedPath} is corrupt: ${err.message}` };
      }
    }
    return { ok: false, message: `no stored scan for digest ${target} — run "image scan" on the archive first` };
  }
  const read = _readFileOrError(target);
  if (!read.ok) return read;
  const scanned = await _scanArchiveFresh(read.buf);
  if (!scanned.ok) return scanned;
  return { ok: true, record: scanned.record };
}

const SCANNER_VERSION_FOR_ATTEST = () => { try { return JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version; } catch { return null; } };

async function cmdImageScan(args) {
  const target = args._[2];
  const registryRef = typeof args.flags.registry === 'string' ? args.flags.registry : null;
  const engine = typeof args.flags.engine === 'string' ? args.flags.engine : null;
  if (!target && !registryRef) {
    process.stderr.write('agentic-security image scan: provide a path to a docker-archive or oci-archive tar, or --registry <ref> for an explicit remote image, or <name> --engine docker|podman for a local image (see commands/image.md).\n');
    return 2;
  }
  const format = args.flags.format ?? 'json';
  if (format !== 'json' && format !== 'cli') {
    process.stderr.write('agentic-security image scan: --format must be json|cli.\n');
    return 2;
  }
  let buf; let source = { kind: 'archive' };
  if (registryRef) {
    // An explicit remote reference only: nothing is fetched unless the operator named the image. HTTPS only (plain HTTP just for a
    // loopback registry the operator allows); every blob digest-verified; credentials from the environment or the Docker config.
    const { fetchImage, RegistryError } = await import('../src/artifact/registry.js');
    try {
      const got = await fetchImage(registryRef, { platform: typeof args.flags.platform === 'string' ? args.flags.platform : 'linux/amd64', allowLoopbackHttp: !!args.flags['allow-http-loopback'] });
      buf = got.tar; source = got.source;
    } catch (err) {
      if (err instanceof RegistryError) { process.stderr.write(`agentic-security image scan: ${err.message} (${err.code})\n`); return 1; }
      throw err;
    }
  } else if (engine) {
    const { saveFromEngine, EngineError } = await import('../src/artifact/engine-source.js');
    try { const got = await saveFromEngine(target, { runtime: engine }); buf = got.tar; source = got.source; } catch (err) {
      if (err instanceof EngineError) { process.stderr.write(`agentic-security image scan: ${err.message} (${err.code})\n`); return 1; }
      throw err;
    }
  } else {
    const read = _readFileOrError(target);
    if (!read.ok) { process.stderr.write(`agentic-security image scan: ${read.message}\n`); return 1; }
    buf = read.buf;
  }

  const scanned = await _scanArchiveFresh(buf);
  if (!scanned.ok) { process.stderr.write(`agentic-security image scan: ${scanned.message}\n`); return 1; }
  scanned.record.source = source;

  await _persistArtifactScan(scanned.record);

  if (args.flags.attest) {
    const { buildArtifactEvidenceBundle, signArtifactEvidenceBundle, ensureKeyPair } = await import('../src/artifact/artifact-evidence.js');
    const { statePath, safeWriteState, ensureStateDir } = await import('../src/posture/state-dir.js');
    const bundle = buildArtifactEvidenceBundle(scanned.record, { engineVersion: SCANNER_VERSION_FOR_ATTEST(), source });
    const keys = ensureKeyPair();
    const signed = signArtifactEvidenceBundle(bundle, keys.privateKeyPem);
    const hex = _artifactScanDigestHex(scanned.record.inventory.digest);
    if (ensureStateDir(process.cwd()) && hex) {
      const file = statePath(process.cwd(), 'attestations', `artifact-${hex.slice(0, 16)}.json`);
      if (safeWriteState(file, JSON.stringify(signed, null, 2))) process.stderr.write(`agentic-security image scan: signed evidence written to ${path.relative(process.cwd(), file)}\n`);
      else process.stderr.write('agentic-security image scan: --attest could not write the signed bundle (state writes are disabled or this directory has no project marker); nothing was signed to disk.\n');
    } else process.stderr.write('agentic-security image scan: --attest could not write the signed bundle (no usable .agentic-security directory here); nothing was signed to disk.\n');
  }

  if (format === 'json') {
    process.stdout.write(JSON.stringify(scanned.record, null, 2) + '\n');
    return 0;
  }
  const { inventory, vulnerabilities, secrets } = scanned.record;
  const vulnCount = vulnerabilities.filter((v) => v.type === 'vulnerable_dep').length;
  process.stdout.write([
    `Image digest: ${inventory.digest} (${inventory.digestKind})`,
    source.kind === 'registry' ? `Source: ${source.registry}/${source.repository}:${source.reference}${source.platform ? ` (${source.platform})` : ''}, ${source.bytes} bytes fetched${source.authenticated ? ', authenticated' : ''}` : source.kind === 'engine' ? `Source: local ${source.runtime} image ${source.reference}` : '',
    `OS/architecture: ${inventory.os}/${inventory.architecture}`,
    `OS packages: ${inventory.osPackages.length}, application packages: ${inventory.appPackages.length}`,
    `Vulnerabilities (OSV): ${vulnCount}`,
    `Secrets deleted-but-recoverable from an earlier layer: ${secrets.deletedButRecoverable.length}`,
    inventory.materializationTruncated ? 'NOTE: some layer content exceeded the scan size cap and was skipped.' : '',
  ].filter(Boolean).join('\n') + '\n');
  return 0;
}

async function cmdImageVerify(args) {
  const target = args._[2];
  if (!target) {
    process.stderr.write('agentic-security image verify: provide a path to a docker-archive or oci-archive tar, or a previously-scanned digest.\n');
    return 2;
  }
  const resolved = await _resolveArtifactScan(target);
  if (!resolved.ok) { process.stderr.write(`agentic-security image verify: ${resolved.message}\n`); return 1; }
  const { inventory } = resolved.record;

  const { verifyImageSignature, verifyProvenanceAttestation } = await import('../src/artifact/signature.js');

  let signature = null;
  let publicKeyPem = null;
  let attestation = null;
  if (typeof args.flags.signature === 'string') {
    const r = _readFileOrError(args.flags.signature);
    if (!r.ok) { process.stderr.write(`agentic-security image verify: --signature: ${r.message}\n`); return 1; }
    signature = r.buf;
  }
  if (typeof args.flags['public-key'] === 'string') {
    const r = _readFileOrError(args.flags['public-key']);
    if (!r.ok) { process.stderr.write(`agentic-security image verify: --public-key: ${r.message}\n`); return 1; }
    publicKeyPem = r.buf.toString('utf8');
  }
  if (typeof args.flags.attestation === 'string') {
    const r = _readFileOrError(args.flags.attestation);
    if (!r.ok) { process.stderr.write(`agentic-security image verify: --attestation: ${r.message}\n`); return 1; }
    try { attestation = JSON.parse(r.buf.toString('utf8')); } catch (err) {
      process.stderr.write(`agentic-security image verify: --attestation is not valid JSON: ${err.message}\n`);
      return 1;
    }
  }

  let signatureResult = verifyImageSignature({ digest: inventory.digest, signature, publicKeyPem });
  if (args.flags.cosign) {
    // delegated to cosign: bound to this image's digest, and never `verified` unless cosign says so for exactly this digest
    const { verifyWithCosign } = await import('../src/artifact/cosign.js');
    const repo = typeof args.flags.repository === 'string' ? args.flags.repository : (resolved.record.source?.kind === 'registry' ? `${resolved.record.source.registry}/${resolved.record.source.repository}` : null);
    signatureResult = repo
      ? await verifyWithCosign({ repository: repo, digest: inventory.digest, publicKeyPem, ignoreTlog: !!args.flags['ignore-tlog'], certificateIdentity: args.flags['certificate-identity'], certificateOidcIssuer: args.flags['certificate-oidc-issuer'] })
      : { state: 'unavailable', via: 'cosign', reason: 'cosign verifies against a registry: give --repository <registry/repo>, or scan with --registry so the repository is known' };
  }
  const attestationResult = verifyProvenanceAttestation({ digest: inventory.digest, envelope: attestation, publicKeyPem });

  const result = { digest: inventory.digest, signature: signatureResult, attestation: attestationResult };
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  // Exit non-zero only on a definite "invalid" — "missing"/"unavailable" are
  // honest reports of absent material, not a failed check, and must not be
  // conflated with a cryptographic failure a CI gate should actually block on.
  return (signatureResult.state === 'invalid' || attestationResult.state === 'invalid') ? 1 : 0;
}

async function cmdProvenanceTrace(args) {
  const target = args._[2];
  if (!target) {
    process.stderr.write('agentic-security provenance trace: provide a path to an image archive, or a previously-scanned digest.\n');
    return 2;
  }
  const resolved = await _resolveArtifactScan(target);
  if (!resolved.ok) { process.stderr.write(`agentic-security provenance trace: ${resolved.message}\n`); return 1; }
  const { inventory, vulnerabilities } = resolved.record;

  let deployment = null;
  if (typeof args.flags['deployment-id'] === 'string') {
    deployment = {
      id: args.flags['deployment-id'],
      environment: typeof args.flags['deployment-environment'] === 'string' ? args.flags['deployment-environment'] : null,
      digest: typeof args.flags['deployment-digest'] === 'string' ? args.flags['deployment-digest'] : null,
      evidence: 'operator-declared',
    };
  }

  const { buildArtifactProvenanceGraph, traceArtifactProvenanceGraph } = await import('../src/artifact/provenance-graph.js');
  const artifactProvenanceGraph = buildArtifactProvenanceGraph({ inventory, vulnerabilities, deployment });
  const commitNode = artifactProvenanceGraph.nodes.find((n) => n.kind === 'gitCommit');
  const trace = traceArtifactProvenanceGraph(artifactProvenanceGraph, commitNode.id);

  let mismatch = null;
  if (typeof args.flags.source === 'string') {
    const sourceRoot = path.resolve(args.flags.source);
    const lastScanPath = path.join(sourceRoot, '.agentic-security', 'last-scan.json');
    if (!fs.existsSync(lastScanPath)) {
      process.stderr.write(`agentic-security provenance trace: --source "${args.flags.source}" has no .agentic-security/last-scan.json — run "scan" there first.\n`);
      return 1;
    }
    const sourceScan = JSON.parse(fs.readFileSync(lastScanPath, 'utf8'));
    const { detectSourceArtifactMismatch } = await import('../src/artifact/mismatch.js');
    // A full scan keeps its dependency findings in `supplyChain`; a scan limited with `--only sca` keeps them in `findings`. Reading only the first
    // made a source that carried the same advisories look fixed, which is the one reading this comparison must never produce, so both are read
    // and a source scan with no dependency data at all is refused instead of treated as clean.
    const sourceVulns = (sourceScan.supplyChain && sourceScan.supplyChain.length) ? sourceScan.supplyChain : (sourceScan.findings || []).filter((x) => x && x.type === 'vulnerable_dep');
    const sourceHasData = Array.isArray(sourceScan.supplyChain) || sourceVulns.length > 0 || !!(sourceScan.components && sourceScan.components.length);
    if (!sourceHasData) {
      process.stderr.write(`agentic-security provenance trace: --source "${args.flags.source}" carries no dependency data (no components and no dependency findings), so nothing can be compared; run "scan" there with SCA enabled.\n`);
      return 1;
    }
    mismatch = detectSourceArtifactMismatch({
      sourceVulnerabilities: sourceVulns,
      artifactVulnerabilities: vulnerabilities,
      artifactComponents: [...inventory.osPackages, ...inventory.appPackages],
    });
  }

  const format = args.flags.format ?? 'json';
  if (format === 'json') {
    process.stdout.write(JSON.stringify({ artifactProvenanceGraph, trace, mismatch }, null, 2) + '\n');
    return 0;
  }

  const lines = [`Artifact digest: ${inventory.digest}`, `Source commit: ${commitNode.known ? commitNode.sha : '(not declared — no org.opencontainers.image.revision label)'}`];
  if (mismatch) {
    lines.push('');
    if (mismatch.scenarioA.length > 0) {
      lines.push('SOURCE: FIXED');
      lines.push('DEPLOYED ARTIFACT: STILL VULNERABLE');
      lines.push('PRODUCTION EXPOSURE: PRESENT');
      lines.push(`  ${mismatch.scenarioA.length} vulnerabilit${mismatch.scenarioA.length === 1 ? 'y' : 'ies'} present in this artifact, already fixed in current source: ${mismatch.scenarioA.map((v) => v.osvId).join(', ')}`);
    }
    if (mismatch.scenarioB.length > 0) {
      lines.push(`${mismatch.scenarioA.length > 0 ? '' : 'SOURCE: VULNERABLE\n'}BUILT ARTIFACT: AFFECTED COMPONENT ABSENT`);
      lines.push(`  ${mismatch.scenarioB.length} vulnerabilit${mismatch.scenarioB.length === 1 ? 'y' : 'ies'} flagged in current source did not actually ship in this artifact: ${mismatch.scenarioB.map((v) => v.osvId).join(', ')}`);
    }
    if (!mismatch.hasMismatch) lines.push('No mismatch: current source and this deployed artifact agree.');
  }
  process.stdout.write(lines.join('\n') + '\n');
  return 0;
}

async function cmdSupplyVex(args) {
  const target = args._[2];
  if (!target) {
    process.stderr.write('agentic-security supply vex: provide a path to an image archive, or a previously-scanned digest.\n');
    return 2;
  }
  const resolved = await _resolveArtifactScan(target);
  if (!resolved.ok) { process.stderr.write(`agentic-security supply vex: ${resolved.message}\n`); return 1; }
  const { inventory, vulnerabilities } = resolved.record;

  let reachabilityByKey = new Map();
  if (typeof args.flags.source === 'string') {
    const sourceRoot = path.resolve(args.flags.source);
    const lastScanPath = path.join(sourceRoot, '.agentic-security', 'last-scan.json');
    if (fs.existsSync(lastScanPath)) {
      const sourceScan = JSON.parse(fs.readFileSync(lastScanPath, 'utf8'));
      for (const sc of (sourceScan.supplyChain || [])) {
        if (sc.type !== 'vulnerable_dep') continue;
        const key = sc.purl || `${sc.ecosystem}:${sc.name}`;
        const reachable = sc.functionReachable === 'reachable' ? true : sc.functionReachable === 'unreachable' ? false : null;
        if (reachable !== null) reachabilityByKey.set(key, { reachable, reason: sc.reachabilityTier || null });
      }
    }
  }

  const { deriveVexStatus } = await import('../src/artifact/vex.js');
  const artifactComponents = [...inventory.osPackages, ...inventory.appPackages];
  const statements = vulnerabilities.filter((v) => v.type === 'vulnerable_dep').map((v) => {
    const key = v.purl || `${v.ecosystem}:${v.name}`;
    const reachability = reachabilityByKey.get(key) || null;
    const vex = deriveVexStatus({ vulnerability: v, artifactComponents, reachability });
    return { purl: v.purl || null, name: v.name, ecosystem: v.ecosystem, osvId: v.osvId, ...vex };
  });

  const format = args.flags.format ?? 'json';
  if (format === 'json') {
    process.stdout.write(JSON.stringify({ digest: inventory.digest, statements }, null, 2) + '\n');
    return 0;
  }
  const lines = [`VEX for ${inventory.digest}:`];
  for (const s of statements) lines.push(`  ${s.osvId} (${s.name}): ${s.status}${s.justification ? ` [${s.justification}]` : ''}`);
  process.stdout.write(lines.join('\n') + '\n');
  return 0;
}

// Mirrors posture/fix-history.js's own _writeAtomicAndSync (temp file in
// the same directory, fsync, then rename over the target) — a crash
// mid-write must never leave recipient-profiles.json as invalid JSON,
// since loadRecipientConfig silently degrades a malformed file to "no
// recipients" with only a console warning, not a hard failure.
async function _writeConfigAtomic(fp, content) {
  const dir = path.dirname(fp);
  await fsp.mkdir(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(fp)}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
  try {
    const handle = await fsp.open(tmp, 'w');
    try {
      await handle.writeFile(content);
      if (typeof handle.sync === 'function') await handle.sync();
    } finally {
      await handle.close();
    }
    // Preserve the target's existing permissions (if any) — this file
    // may hold sensitive governance data (DPA/jurisdiction/transfer
    // facts) an operator deliberately restricted; a fresh temp file
    // would otherwise silently widen it to the process umask (real bug
    // found live by the final review: chmod 600 -> 0644 after a write).
    try {
      const { mode } = await fsp.stat(fp);
      await fsp.chmod(tmp, mode & 0o777);
    } catch { /* target doesn't exist yet — nothing to preserve */ }
    await fsp.rename(tmp, fp);
  } catch (e) {
    try { await fsp.unlink(tmp); } catch { /* never existed, or already gone — fine either way */ }
    throw e;
  }
}

// agentic-security governance propose-edit [path] --patch <file>
// [--output <file>] [--yes] [--base-digest <hex>] — M5 deliverable #5.
// Proposes a validated, reviewable edit to recipient-profiles.json.
// Without --yes: computes and previews the diff, writes nothing.
// With --yes: re-validates, checks the version guard, backs up the
// current file, writes the new content atomically, and appends a real
// audit event via auditCall. Exit codes: 0 success (preview or real
// write), 1 validation failure, 2 argument/version-guard problem.
//
// NOT a `dataflow` subcommand — this edits operator config
// (recipient-profiles.json), never the scanned graph, so it is its own
// top-level `governance` command (see `case 'governance':` in main()).
async function cmdGovernancePropose(args) {
  const target = args._[2] || '.'; // args._ = ['governance', 'propose-edit', <path>?]
  const targetAbs = path.resolve(target);

  const patchFlag = args.flags.patch;
  if (!patchFlag || typeof patchFlag !== 'string') {
    process.stderr.write('agentic-security governance propose-edit: --patch <file> is required.\n');
    return 2;
  }
  let patch;
  try {
    patch = JSON.parse(fs.readFileSync(path.resolve(patchFlag), 'utf8'));
  } catch (e) {
    process.stderr.write(`agentic-security governance propose-edit: could not read/parse --patch file "${patchFlag}": ${e.message}\n`);
    return 2;
  }

  const { RECIPIENT_CONFIG_FILENAME } = await import('../src/lineage/recipient-registry.js');
  const { statePath } = await import('../src/posture/state-dir.js');
  const configPath = statePath(targetAbs, RECIPIENT_CONFIG_FILENAME);
  const currentRaw = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : '{"recipients":{}}';
  const currentDigest = crypto.createHash('sha256').update(currentRaw).digest('hex');
  // The merge base is the file's REAL bytes, parsed directly — never
  // loadRecipientConfig's sanitized view, which silently drops any
  // entry failing isValidRecipientConfigEntry, any non-string/empty
  // key, and any top-level key other than `recipients`. Merging against
  // that sanitized object and writing it back permanently deletes
  // whatever it dropped (B1, the final review's Blocking finding), with
  // the preview and audit event both falsely reporting nothing removed.
  // This single JSON.parse is now the ONLY read of the current file, so
  // currentDigest and the merge base provably describe the same bytes
  // (also closes M3).
  let currentConfig;
  try {
    currentConfig = JSON.parse(currentRaw);
  } catch (e) {
    process.stderr.write(`agentic-security governance propose-edit: the current config file is not valid JSON: ${e.message}\n`);
    return 2;
  }

  // Version guard runs BEFORE validation and BEFORE any write — a
  // concurrent-edit rejection must never partially validate or
  // partially write first.
  const baseDigestFlag = args.flags['base-digest'];
  if (baseDigestFlag && baseDigestFlag !== currentDigest) {
    process.stderr.write(`agentic-security governance propose-edit: the config file changed since --base-digest was computed (a concurrent edit) — refusing to write. Re-read the current file and recompute your patch.\n`);
    return 2;
  }

  const { proposeGovernanceEdit } = await import('../src/lineage/governance-edit.js');
  const { valid, errors, diff, merged } = proposeGovernanceEdit(currentConfig, patch);
  if (!valid) {
    process.stderr.write(`agentic-security governance propose-edit: --patch file failed validation:\n${errors.map((e) => `  ${e.key}: ${e.message}`).join('\n')}\n`);
    return 1;
  }

  const yes = !!args.flags.yes;
  let written = false;
  let backupPath = null;
  if (yes) {
    // Refuse before touching disk if the target doesn't look like a real
    // project directory — the same guard every other write path in this
    // file uses, applied here before any mkdirSync/backup/write (M5).
    const { isSafeStateDir } = await import('../src/posture/state-dir.js');
    if (!isSafeStateDir(path.dirname(configPath))) {
      process.stderr.write(`agentic-security governance propose-edit: refusing to write — "${targetAbs}" does not look like a project directory.\n`);
      return 2;
    }
    // Backup BEFORE the new content is written — a failed write below
    // this point leaves the backup intact and the original untouched.
    // Only recorded when a backup actually happened (i.e. a prior file
    // existed) — reporting a backup path that was never written would
    // mislead a consumer trusting the report. Backups live in their own
    // dedicated subdirectory (mirroring posture/fix-history.js's own
    // `fix-history/` precedent), never as a sibling `.bak-*` file next
    // to the config — that's what lets artifact-registry.js register the
    // WHOLE DIRECTORY as one entry (I5) so `reset` can sweep it, since
    // the registry only supports exact-name matches, never a per-file
    // timestamped name. The `Date.now()-<random>` naming (mirroring this
    // file's own temp-file naming convention in `_writeConfigAtomic`)
    // closes M6 — two writes in the same millisecond no longer collide.
    const backupDir = statePath(targetAbs, 'recipient-profiles-backups');
    const candidateBackupPath = path.join(backupDir, `${Date.now()}-${crypto.randomBytes(4).toString('hex')}.bak`);
    if (fs.existsSync(configPath)) {
      fs.mkdirSync(backupDir, { recursive: true });
      fs.copyFileSync(configPath, candidateBackupPath);
      backupPath = candidateBackupPath;
    }
    // The write is the MERGE RESULT (`merged`, per proposeGovernanceEdit's
    // merge-patch semantics), never the raw patch — writing the patch
    // verbatim would silently delete every recipient it doesn't name.
    // `merged` is never null here — a null merge base only happens on a
    // container-shape validation failure, which already returned 1 above.
    await _writeConfigAtomic(configPath, JSON.stringify(merged, null, 2));
    written = true;
    // Audited ONLY on the real write path — --yes supplied AND
    // validation passed AND the version guard passed. Never on a
    // dry-run preview, never on a validation failure. Carries the
    // pre-write digest and the backup path so a later auditor can tell
    // which bytes this event produced (M2).
    const { auditCall } = await import('../src/mcp/audit.js');
    auditCall({
      sessionRoot: targetAbs, tool: 'governance_propose_edit',
      args: {
        file: RECIPIENT_CONFIG_FILENAME, added: diff.added, removed: diff.removed,
        changedKeys: diff.changed.map((c) => c.key), beforeDigest: currentDigest, backupPath,
      },
      outcome: 'ok',
    });
  }

  const report = { currentDigest, diff, written, backupPath };
  const outputPath = args.flags.output;
  if (outputPath) {
    fs.writeFileSync(path.resolve(outputPath), JSON.stringify(report, null, 2));
  } else {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  }
  return 0;
}

// agentic-security federate declare [path] --local-node <node-id>
// --remote-graph <file> --remote-node <node-id> [--repository <label>]
// [--relationship data_flow] [--rationale <text>] [--output <file>]
// [--yes] [--base-digest <hex>] — M5 deliverable #8 (FR-304's "declared"
// half). Declares a CrossRepoLink between a node in the CURRENT
// locally-scanned graph and a node in a REMOTE graph export
// (`dataflow export --format json`'s own artifact, loaded via
// federation-loader.js's loadRemoteGraphExport — never loadSignedGraph,
// which authenticates against a per-install HMAC key, the wrong trust
// model for a file that crossed a repo/machine boundary).
//
// Reuses cmdGovernancePropose's exact write contract: (1) version guard
// on cross-repo-links.json BEFORE any read of the remote file or any
// validation; (2) loads+validates the remote export (a digest-mismatch
// is a printed warning, never silently swallowed, and never blocks
// --yes — the operator is explicitly asserting this file); (3) confirms
// --local-node exists in the CURRENT locally-scanned graph and
// --remote-node exists in the loaded remote export's own nodes[];
// (4) on --yes: backup, atomic write (via the already-shipped
// _writeConfigAtomic), a real hash-chained audit event. Exit codes
// mirror cmdGovernancePropose's own scheme: 0 success (incl. preview),
// 1 validation failure, 2 usage/version-guard/node-not-found, 4 an
// unexpected I/O error during the write itself — uncaught, falling
// through to main()'s own outer catch/process.exit(4), the identical,
// deliberate non-pattern cmdGovernancePropose itself relies on (no local
// try/catch here either).
function _federateEndpointScope(node, target, config, graph) {
  // Node-level limitations when present, plus those of every flow that starts or ends at the node: a Nix or Haskell
  // flow states its own limits (static configuration evidence, generated-script locations) and a link must not lose them.
  const lim = new Set(Array.isArray(node && node.limitations) ? node.limitations.filter((x) => typeof x === 'string') : []);
  for (const f of (graph && Array.isArray(graph.flows) ? graph.flows : [])) {
    if (f && (f.source === (node && node.id) || f.sink === (node && node.id)) && Array.isArray(f.limitations)) for (const x of f.limitations) if (typeof x === 'string') lim.add(x);
  }
  return {
    target: typeof target === 'string' ? target : null,
    config: typeof config === 'string' ? config : null,
    analysis: (node && node.analysis && typeof node.analysis === 'object') ? node.analysis : null,
    limitations: [...lim].sort(),
  };
}

async function cmdFederateDeclare(args) {
  const target = args._[2] || '.'; // args._ = ['federate', 'declare', <path>?]
  const targetAbs = path.resolve(target);

  const localNodeFlag = args.flags['local-node'];
  const remoteGraphFlag = args.flags['remote-graph'];
  const remoteNodeFlag = args.flags['remote-node'];
  if (!localNodeFlag || typeof localNodeFlag !== 'string') {
    process.stderr.write('agentic-security federate declare: --local-node <node-id> is required.\n');
    return 2;
  }
  if (!remoteGraphFlag || typeof remoteGraphFlag !== 'string') {
    process.stderr.write('agentic-security federate declare: --remote-graph <file> is required.\n');
    return 2;
  }
  if (!remoteNodeFlag || typeof remoteNodeFlag !== 'string') {
    process.stderr.write('agentic-security federate declare: --remote-node <node-id> is required.\n');
    return 2;
  }

  const { CROSS_REPO_LINK_VERSION, CROSS_REPO_LINKS_FILENAME, CROSS_REPO_LINK_RELATIONSHIP, validateCrossRepoLink } = await import('../src/lineage/cross-repo-link.js');

  const relationshipFlag = args.flags.relationship ?? CROSS_REPO_LINK_RELATIONSHIP;
  if (relationshipFlag !== CROSS_REPO_LINK_RELATIONSHIP) {
    process.stderr.write(`agentic-security federate declare: --relationship must be "${CROSS_REPO_LINK_RELATIONSHIP}" (got "${relationshipFlag}") — no other relationship value is defined.\n`);
    return 2;
  }

  const { statePath, isSafeStateDir } = await import('../src/posture/state-dir.js');
  const { crossRepoLinkId } = await import('../src/lineage/ids.js');
  const { loadRemoteGraphExport } = await import('../src/lineage/federation-loader.js');
  const { loadSignedGraph } = await import('../src/server/graph-loader.js');
  const { computeGraphDigest } = await import('../src/lineage/export-json.js');

  const configPath = statePath(targetAbs, CROSS_REPO_LINKS_FILENAME);
  const currentRaw = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : '{"links":[]}';
  const currentDigest = crypto.createHash('sha256').update(currentRaw).digest('hex');

  // Version guard runs BEFORE any read of the remote file or any
  // validation — mirrors cmdGovernancePropose's own ordering exactly.
  const baseDigestFlag = args.flags['base-digest'];
  if (baseDigestFlag && baseDigestFlag !== currentDigest) {
    process.stderr.write('agentic-security federate declare: the cross-repo-links file changed since --base-digest was computed (a concurrent edit) — refusing to write. Re-read the current file and recompute your declaration.\n');
    return 2;
  }

  let currentDoc;
  try {
    currentDoc = JSON.parse(currentRaw);
  } catch (e) {
    process.stderr.write(`agentic-security federate declare: the current cross-repo-links file is not valid JSON: ${e.message}\n`);
    return 2;
  }
  if (!currentDoc || typeof currentDoc !== 'object' || Array.isArray(currentDoc) || !Array.isArray(currentDoc.links)) {
    process.stderr.write('agentic-security federate declare: the current cross-repo-links file has no "links" array (expected {"links": [...]}).\n');
    return 2;
  }

  // Step 2: load and validate the remote export. A digest-mismatch is a
  // printed WARNING, never a blocking failure — the operator is
  // explicitly asserting this file.
  const remote = loadRemoteGraphExport(path.resolve(remoteGraphFlag));
  if (!remote.ok) {
    process.stderr.write(`agentic-security federate declare: could not load --remote-graph "${remoteGraphFlag}": ${remote.message}\n`);
    return 2;
  }
  if (!remote.digestMatches) {
    process.stderr.write(`agentic-security federate declare: WARNING — ${remote.message}\n`);
  }
  const remoteNode = (remote.graph.nodes ?? []).find((n) => n.id === remoteNodeFlag);
  if (!remoteNode) {
    process.stderr.write(`agentic-security federate declare: --remote-node "${remoteNodeFlag}" was not found in the remote export's own nodes.\n`);
    return 2;
  }

  // Step 3: confirm --local-node exists in the CURRENT locally-scanned
  // graph — loadSignedGraph is the correct mechanism here (the LOCAL
  // side, same install, same machine).
  const local = loadSignedGraph(targetAbs);
  if (!local.ok) {
    process.stderr.write(`agentic-security federate declare: could not load the local scanned graph: ${local.message}\n`);
    return 1;
  }
  const localNode = (local.graph.nodes ?? []).find((n) => n.id === localNodeFlag);
  if (!localNode) {
    process.stderr.write(`agentic-security federate declare: --local-node "${localNodeFlag}" was not found in the current locally-scanned graph.\n`);
    return 2;
  }

  // Strip crossRepoLinks before hashing — final whole-branch review,
  // M5 deliverable #8, B3: computeGraphDigest has no exclusion for this
  // field, so a graph's own digest otherwise depends on what
  // cross-repo links have ALREADY been declared and re-attached by a
  // later scan (graph-builder.js's own opts.crossRepoLinks hook). Left
  // unfixed, every declare-then-rescan cycle changes the digest that
  // the NEXT declaration's own id is derived from, minting a new,
  // unrelated id for the identical real-world fact. Using an object
  // without the key (not a key set to undefined) guarantees this is
  // hash-equivalent to a graph that never had the field at all,
  // regardless of how the hashing internals treat undefined values.
  const { crossRepoLinks: _omitForDigest, ...localGraphForDigest } = local.graph;
  // GA-03.7 (0.195.26): the graph also records the scanned revision
  // (`scope.revision`, with a dirty flag that flips on any untracked
  // file). The commit is already part of the graph id; the dirty flag is
  // not part of what the link names, so the revision record is left out of
  // this digest for the same reason crossRepoLinks is.
  if (localGraphForDigest.scope && localGraphForDigest.scope.revision) {
    const { revision: _omitRevision, ...scopeForDigest } = localGraphForDigest.scope;
    localGraphForDigest.scope = scopeForDigest;
  }
  const localGraphDigest = computeGraphDigest(localGraphForDigest);
  const idInputs = {
    localGraphId: local.graph.graphId, localGraphDigest, localNodeId: localNodeFlag,
    remoteGraphId: remote.graph.graphId, remoteGraphDigest: remote.digest, remoteNodeId: remoteNodeFlag,
    relationship: relationshipFlag,
  };
  const record = {
    id: crossRepoLinkId(idInputs),
    version: CROSS_REPO_LINK_VERSION,
    provenance: 'manual',
    relationship: relationshipFlag,
    local: { graphId: local.graph.graphId, graphDigest: localGraphDigest, nodeId: localNodeFlag },
    remote: {
      // Honest placeholder literal when the operator supplied none — no
      // code-derived signal exists to name "which repo" a bare exported
      // JSON file came from (mirrors recipient-registry.js's own
      // `graphId ?? '(no graph)'` precedent).
      repository: args.flags.repository ?? '(unspecified)',
      sourceFile: path.resolve(remoteGraphFlag),
      graphId: remote.graph.graphId, graphDigest: remote.digest, nodeId: remoteNodeFlag,
    },
    // Scope and limitations of both endpoints, copied from the nodes themselves (a Haskell/Nix configuration node says it
    // is static configuration evidence), plus the operator's own target/config labels. A declared link is an assertion by
    // an operator, never an observed data flow, and the record says so.
    scope: {
      local: _federateEndpointScope(localNode, args.flags['local-target'], args.flags['local-config'], local.graph),
      remote: _federateEndpointScope(remoteNode, args.flags['remote-target'], args.flags['remote-config'], remote.graph),
    },
    evidence: { declared: true, observed: false },
    rationale: args.flags.rationale ?? null,
    declaredBy: process.env.USER || process.env.USERNAME || '(unspecified)',
    declaredAt: new Date().toISOString(),
  };

  const { valid, errors } = validateCrossRepoLink(record);
  if (!valid) {
    process.stderr.write(`agentic-security federate declare: constructed record failed validation:\n${errors.map((e) => `  ${e.path}: ${e.message}`).join('\n')}\n`);
    return 1;
  }

  const yes = !!args.flags.yes;
  let written = false;
  let backupPath = null;
  if (yes) {
    if (!isSafeStateDir(path.dirname(configPath))) {
      process.stderr.write(`agentic-security federate declare: refusing to write — "${targetAbs}" does not look like a project directory.\n`);
      return 2;
    }
    const backupDir = statePath(targetAbs, 'cross-repo-links-backups');
    const candidateBackupPath = path.join(backupDir, `${Date.now()}-${crypto.randomBytes(4).toString('hex')}.bak`);
    if (fs.existsSync(configPath)) {
      fs.mkdirSync(backupDir, { recursive: true });
      fs.copyFileSync(configPath, candidateBackupPath);
      backupPath = candidateBackupPath;
    }
    // Dedupe by id, IN PLACE — final whole-branch review, M5 deliverable
    // #8, B3, refined in round 2 per the re-review's own Minor finding:
    // a redeclare of the identical fact now replaces the existing entry
    // at its ORIGINAL array position, rather than moving it to the end
    // (round 1's filter-then-append did the latter — harmless, but an
    // unnecessary, undocumented ordering change `federate list`'s own
    // output would otherwise silently exhibit on every redeclare).
    const existingIndex = currentDoc.links.findIndex((l) => l && l.id === record.id);
    const newLinks = existingIndex === -1
      ? [...currentDoc.links, record]
      : currentDoc.links.map((l, i) => (i === existingIndex ? record : l));
    const merged = { ...currentDoc, links: newLinks };
    await _writeConfigAtomic(configPath, JSON.stringify(merged, null, 2));
    written = true;
    const { auditCall } = await import('../src/mcp/audit.js');
    auditCall({
      sessionRoot: targetAbs, tool: 'federate_declare',
      args: {
        file: CROSS_REPO_LINKS_FILENAME, id: record.id, localNodeId: localNodeFlag, remoteNodeId: remoteNodeFlag,
        digestMatches: remote.digestMatches, beforeDigest: currentDigest, backupPath,
      },
      outcome: 'ok',
    });
  }

  const report = { currentDigest, record, digestMatches: remote.digestMatches, written, backupPath };
  const outputPath = args.flags.output;
  if (outputPath) {
    fs.writeFileSync(path.resolve(outputPath), JSON.stringify(report, null, 2));
  } else {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  }
  return 0;
}

// agentic-security federate list [path] [--output <file>] — M5
// deliverable #8. Read-only. Reads cross-repo-links.json and, for each
// entry, reports whether local.nodeId still resolves against the
// current loadSignedGraph output and whether remote.sourceFile still
// exists/parses/digest-matches/still names the declared remote node —
// never fabricates "still valid" when it cannot check (mirrors
// `dataflow observations list`'s own precedent). Exit codes: 0 success
// (including an empty list), 2 a malformed cross-repo-links.json.
async function cmdFederateList(args) {
  const target = args._[2] || '.'; // args._ = ['federate', 'list', <path>?]
  const targetAbs = path.resolve(target);

  const { statePath } = await import('../src/posture/state-dir.js');
  const { CROSS_REPO_LINKS_FILENAME } = await import('../src/lineage/cross-repo-link.js');
  const { loadRemoteGraphExport } = await import('../src/lineage/federation-loader.js');
  const { loadSignedGraph } = await import('../src/server/graph-loader.js');

  const configPath = statePath(targetAbs, CROSS_REPO_LINKS_FILENAME);
  let links = [];
  if (fs.existsSync(configPath)) {
    let doc;
    try {
      doc = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    } catch (e) {
      process.stderr.write(`agentic-security federate list: ${configPath} is not valid JSON: ${e.message}\n`);
      return 2;
    }
    links = Array.isArray(doc?.links) ? doc.links : [];
  }

  const local = loadSignedGraph(targetAbs);
  const localNodeIds = local.ok ? new Set((local.graph.nodes ?? []).map((n) => n.id)) : null;

  const results = links.map((record) => {
    // `stillValid` is null — "could not check" — whenever there is no
    // current local graph to check against, never fabricated as true or
    // false.
    const localStillValid = localNodeIds ? localNodeIds.has(record?.local?.nodeId) : null;

    let remoteStatus;
    const sourceFile = record?.remote?.sourceFile;
    if (typeof sourceFile !== 'string' || !sourceFile) {
      remoteStatus = { checked: false, reason: 'no sourceFile recorded on this record' };
    } else {
      const remote = loadRemoteGraphExport(sourceFile);
      if (!remote.ok) {
        remoteStatus = { checked: true, ok: false, reason: remote.reason, message: remote.message };
      } else {
        const nodeStillPresent = (remote.graph.nodes ?? []).some((n) => n.id === record?.remote?.nodeId);
        remoteStatus = { checked: true, ok: true, digestMatches: remote.digestMatches, nodeStillPresent };
      }
    }

    return {
      id: record?.id ?? null,
      local: { nodeId: record?.local?.nodeId ?? null, stillValid: localStillValid },
      remote: { sourceFile: sourceFile ?? null, nodeId: record?.remote?.nodeId ?? null, ...remoteStatus },
      scope: record?.scope ?? null,
      evidence: record?.evidence ?? { declared: true, observed: false },
      rationale: record?.rationale ?? null,
      declaredBy: record?.declaredBy ?? null,
      declaredAt: record?.declaredAt ?? null,
    };
  });

  const report = { links: results, localGraphAvailable: local.ok };
  const outputPath = args.flags.output;
  if (outputPath) {
    fs.writeFileSync(path.resolve(outputPath), JSON.stringify(report, null, 2));
  } else {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  }
  return 0;
}

// ── remediation open/update/accept-risk/list — M5 deliverable #6
// (Blast-Radius: Remediation Command Center, FR-507 + AC-31), Task 3.
// The CLI wiring for the non-GraphDiff-dependent half of the `remediation`
// dispatcher (Task 4 adds `verify`/`reopen-check`). Same shape as
// `cmdGovernancePropose` above: dry-run-by-default, `--yes` to write,
// `isSafeStateDir` guard, `auditCall` on every real write, exit codes
// 0/1/2/4 — but writing through Task 2's `appendLedgerEvent` (an
// append-only JSONL event log) rather than a whole-file rewrite.

function _emitRemediationReport(report, args) {
  const data = JSON.stringify(report, null, 2);
  const outputPath = args.flags.output;
  if (outputPath) {
    fs.writeFileSync(path.resolve(outputPath), data);
  } else {
    process.stdout.write(data + '\n');
  }
}

// Shared write path for every mutating `remediation` verb. Order is the
// same one cmdGovernancePropose established and is load-bearing:
//   1. --base-event optimistic-concurrency guard (BEFORE any validation
//      or write) — the append-only analogue of #5's whole-file
//      --base-digest, keyed to the last EVENT hash per the scoping doc's
//      §3 "reuse this shape, with one genuine adaptation."
//   2. isSafeStateDir refusal (--yes path only).
//   3. Dry run: fold the CURRENT ledger, report what WOULD happen, write
//      nothing, exit 0 (or 1 if the proposed event is itself illegal).
//   4. --yes: appendLedgerEvent (which is the ONLY caller of
//      validateTransition), then auditCall — never the reverse, and
//      never auditCall on a rejected or previewed write.
// `extraReport` (Task 4) is an optional object of additional fields merged
// into the emitted report, in BOTH the dry-run-preview and the real-write
// branches — e.g. cmdRemediationVerify's own beforeSnapshotId/
// afterSnapshotId/beforeSnapshotSource/evidenceOutcome. It is never
// consulted for validity — only validateTransition (inside
// appendLedgerEvent, or this function's own preview call below) decides
// that — so a caller cannot use it to smuggle a write past validation.
// Returns an exit code; the caller returns it verbatim.
async function _remediationWrite(targetAbs, verb, auditTool, eventPayload, args, extraReport = {}) {
  const { ledgerPaths, latestEventHash, readLedgerEvents, appendLedgerEvent } =
    await import('../src/posture/remediation-ledger.js');
  const { foldRemediationLedger, validateTransition } = await import('../src/lineage/remediation.js');

  const { ledgerPath } = ledgerPaths(targetAbs);
  const itemId = eventPayload.itemId ?? eventPayload.id ?? null;

  // 1. --base-event guard — before any validation or write.
  const currentBaseEvent = latestEventHash(targetAbs);
  const baseEventFlag = args.flags['base-event'];
  if (baseEventFlag !== undefined && baseEventFlag !== currentBaseEvent) {
    process.stderr.write(`agentic-security remediation ${verb}: the ledger changed since --base-event was computed (a concurrent write) — refusing to append. Re-read the ledger with \`remediation list\` and retry.\n`);
    return 2;
  }

  const yes = !!args.flags.yes;

  // 2. isSafeStateDir refusal — --yes path only.
  if (yes) {
    const { isSafeStateDir } = await import('../src/posture/state-dir.js');
    if (!isSafeStateDir(path.dirname(ledgerPath))) {
      process.stderr.write(`agentic-security remediation ${verb}: refusing to write — "${targetAbs}" does not look like a project directory.\n`);
      return 2;
    }
  }

  // 3. Dry run — a genuine preview of the resulting state, computed by
  // folding the CURRENT ledger with the proposed event appended in
  // memory. The proposed event's own legality is checked here too (for
  // the preview only — the authoritative call remains the one inside
  // appendLedgerEvent below), so --yes never surprises an operator who
  // previewed first.
  if (!yes) {
    const events = readLedgerEvents(targetAbs);
    const currentItems = foldRemediationLedger(events);
    const currentItem = itemId != null ? (currentItems[itemId] ?? null) : null;
    const wouldBeItems = foldRemediationLedger([...events, eventPayload]);
    const wouldBe = itemId != null ? (wouldBeItems[itemId] ?? null) : null;
    const report = { verb, itemId, proposedEvent: eventPayload, baseEvent: currentBaseEvent, written: false, wouldBe, ...extraReport };
    const { valid, errors } = validateTransition(currentItem, eventPayload);
    if (!valid) {
      report.errors = errors;
      _emitRemediationReport(report, args);
      for (const e of errors) process.stderr.write(`agentic-security remediation ${verb}: ${e.field}: ${e.message}\n`);
      return 1;
    }
    _emitRemediationReport(report, args);
    return 0;
  }

  // 4. --yes: the real write. `expectedBaseHash` (I5) threads the
  // --base-event guard through to the authoritative, inside-the-lock
  // check — the pre-lock check above (#1) remains as a cheap early fail,
  // but this is the one that cannot be raced by a concurrent writer.
  let result;
  try {
    result = await appendLedgerEvent(targetAbs, eventPayload, { expectedBaseHash: baseEventFlag });
  } catch (e) {
    process.stderr.write(`agentic-security remediation ${verb}: unexpected error writing the ledger: ${e && e.message ? e.message : e}\n`);
    return 4;
  }
  if (!result.valid) {
    for (const e of result.errors) process.stderr.write(`agentic-security remediation ${verb}: ${e.field}: ${e.message}\n`);
    // M10: a state-writes-disabled or unsafe-scanRoot refusal is a
    // usage/environment condition, not a rejected state transition —
    // `commands/remediation.md`'s exit-code table reserves 1 for the
    // latter. Both error fields are environment refusals emitted by
    // appendLedgerEvent BEFORE any real validation runs; every other
    // error field is a genuine validation/state-machine rejection.
    if (result.errors.some((e) => e.field === '(state)' || e.field === '(scanRoot)')) return 2;
    return 1;
  }
  const { auditCall } = await import('../src/mcp/audit.js');
  auditCall({
    sessionRoot: targetAbs,
    tool: auditTool,
    args: { itemId, eventType: eventPayload.type, baseEvent: currentBaseEvent, eventHash: result.hash },
    outcome: 'ok',
  });
  const report = { verb, itemId, proposedEvent: eventPayload, baseEvent: currentBaseEvent, written: true, eventHash: result.hash, ...extraReport };
  _emitRemediationReport(report, args);
  return 0;
}

// agentic-security remediation open [path] --assessment <impact-report.json>
//   --owner <id> --due <YYYY-MM-DD> --control <text>
//   --required-evidence <flowId,...> [--id <itemId>] [--snapshot <commit>]
//   [--allow-manual-attestation] [--output <file>] [--yes]
async function cmdRemediationOpen(args) {
  const target = args._[2] || '.'; // args._ = ['remediation', 'open', <path>?]
  const targetAbs = path.resolve(target);

  const assessmentFlag = args.flags.assessment;
  const ownerFlag = args.flags.owner;
  const dueFlag = args.flags.due;
  const controlFlag = args.flags.control;
  const requiredEvidenceFlag = args.flags['required-evidence'];

  for (const [name, val] of [
    ['--assessment', assessmentFlag], ['--owner', ownerFlag], ['--due', dueFlag],
    ['--control', controlFlag], ['--required-evidence', requiredEvidenceFlag],
  ]) {
    if (!val || typeof val !== 'string') {
      process.stderr.write(`agentic-security remediation open: ${name} is required.\n`);
      return 2;
    }
  }

  // This is the RAW `dataflow impact assess --format json --output`
  // report — cmdDataflowImpactAssess writes JSON.stringify(record, null,
  // 2), so the file on disk IS the record. No hand-extraction needed.
  let record;
  try {
    record = JSON.parse(fs.readFileSync(path.resolve(assessmentFlag), 'utf8'));
  } catch (e) {
    process.stderr.write(`agentic-security remediation open: could not read/parse --assessment file "${assessmentFlag}": ${e && e.message ? e.message : e}\n`);
    return 2;
  }
  const { validateImpactAssessment } = await import('../src/lineage/impact-assessment.js');
  const { valid: assessmentValid, errors: assessmentErrors } = validateImpactAssessment(record);
  if (!assessmentValid) {
    process.stderr.write(`agentic-security remediation open: --assessment file failed validation:\n${assessmentErrors.map((e) => `  ${e.path}: ${e.message}`).join('\n')}\n`);
    return 2;
  }

  // Resolve the incident snapshot: --snapshot <commit> pins one specific
  // persisted snapshot; otherwise the newest one is used. Refuses (exit
  // 2) when no snapshot exists at all — an item with no incident
  // snapshot can never be verified, so opening one would be a
  // guaranteed dead end.
  const snapshotFlag = args.flags.snapshot;
  let snapshot;
  if (snapshotFlag !== undefined) {
    snapshot = loadSnapshot(targetAbs, snapshotFlag);
    if (!snapshot) {
      process.stderr.write(`agentic-security remediation open: no persisted GraphSnapshot found for commit "${snapshotFlag}" — pass a commit that was actually scanned.\n`);
      return 2;
    }
  } else {
    const snapshots = loadSnapshots(targetAbs);
    if (snapshots.length === 0) {
      process.stderr.write(`agentic-security remediation open: no persisted GraphSnapshot found for "${targetAbs}" — run a scan with AGENTIC_SECURITY_LINEAGE_DEEP=1 first.\n`);
      return 2;
    }
    snapshot = snapshots[0];
  }

  const requiredEvidence = String(requiredEvidenceFlag).split(',').map((s) => s.trim()).filter(Boolean);
  if (requiredEvidence.length === 0) {
    process.stderr.write('agentic-security remediation open: --required-evidence must name at least one flow id.\n');
    return 2;
  }

  const itemId = args.flags.id || `rem-${crypto.randomBytes(6).toString('hex')}`;
  // affectedFlowIds is DERIVED, not copied — ImpactAssessment carries no
  // affectedFlowIds field of its own (impact-assessment.js). The sorted,
  // deduplicated union of --required-evidence and (the target itself,
  // when it names a flow) is the only real flow-id source available.
  const affectedFlowIds = [...new Set([
    ...requiredEvidence,
    ...(typeof record.targetId === 'string' && record.targetId.startsWith('flow:') ? [record.targetId] : []),
  ])].sort();

  const payload = {
    type: 'opened',
    at: new Date().toISOString(),
    itemId,
    id: itemId,
    owner: ownerFlag,
    dueDate: dueFlag,
    recommendedControl: controlFlag,
    assessment: {
      assessmentId: record.id,
      targetId: record.targetId,
      targetKind: record.targetKind,
      traceKind: record.traceKind,
      scope: record.scope,
      graphId: record.graphId,
      graphDigest: record.graphDigest,
      snapshotId: snapshot.id,
      assessmentPath: path.resolve(assessmentFlag),
    },
    affectedFlowIds,
    affectedNodeIds: record.affectedNodeIds ?? [],
    affectedEdgeIds: record.affectedEdgeIds ?? [],
    requiredEvidence,
    manualAttestationPermitted: !!args.flags['allow-manual-attestation'],
  };

  const { validateOpenPayload } = await import('../src/lineage/remediation.js');
  const { valid, errors } = validateOpenPayload(payload);
  if (!valid) {
    process.stderr.write(`agentic-security remediation open: ${errors.map((e) => `${e.field}: ${e.message}`).join('\n')}\n`);
    return 1;
  }

  return _remediationWrite(targetAbs, 'open', 'remediation_open', payload, args);
}

// agentic-security remediation update [path] --id <itemId>
//   --state <in_progress|awaiting_verification> [--base-event <hash>]
//   [--output <file>] [--yes]
async function cmdRemediationUpdate(args) {
  const target = args._[2] || '.'; // args._ = ['remediation', 'update', <path>?]
  const targetAbs = path.resolve(target);

  const idFlag = args.flags.id;
  if (!idFlag || typeof idFlag !== 'string') {
    process.stderr.write('agentic-security remediation update: --id <itemId> is required.\n');
    return 2;
  }
  const stateFlag = args.flags.state;
  if (!stateFlag || typeof stateFlag !== 'string') {
    process.stderr.write('agentic-security remediation update: --state <in_progress|awaiting_verification> is required.\n');
    return 2;
  }
  // AC-31 at the CLI boundary: `state_changed` can never reach `verified`
  // — this is the friendlier of two independent guards for the one rule
  // that matters most (the ledger's own validateTransition rejection,
  // enforced inside appendLedgerEvent, is the one that cannot be
  // bypassed). Checked BEFORE the recognized-values check below so a
  // caller gets this specific message rather than a generic usage error.
  if (stateFlag === 'verified') {
    process.stderr.write('agentic-security remediation update: state_changed can never reach "verified" — run `agentic-security remediation verify` instead.\n');
    return 1;
  }
  if (stateFlag !== 'in_progress' && stateFlag !== 'awaiting_verification') {
    process.stderr.write(`agentic-security remediation update: --state must be one of in_progress|awaiting_verification (got ${JSON.stringify(stateFlag)}).\n`);
    return 2;
  }

  const payload = { type: 'state_changed', at: new Date().toISOString(), itemId: idFlag, state: stateFlag };
  return _remediationWrite(targetAbs, 'update', 'remediation_update', payload, args);
}

// agentic-security remediation accept-risk [path] --id <itemId>
//   --approver <id> --reason <text> --scope <text> --expires <YYYY-MM-DD>
//   [--author <id>] [--base-event <hash>] [--output <file>] [--yes]
async function cmdRemediationAcceptRisk(args) {
  const target = args._[2] || '.'; // args._ = ['remediation', 'accept-risk', <path>?]
  const targetAbs = path.resolve(target);

  const idFlag = args.flags.id;
  const approverFlag = args.flags.approver;
  const reasonFlag = args.flags.reason;
  const scopeFlag = args.flags.scope;
  const expiresFlag = args.flags.expires;

  for (const [name, val] of [
    ['--id', idFlag], ['--approver', approverFlag], ['--reason', reasonFlag],
    ['--scope', scopeFlag], ['--expires', expiresFlag],
  ]) {
    if (!val || typeof val !== 'string') {
      process.stderr.write(`agentic-security remediation accept-risk: ${name} is required.\n`);
      return 2;
    }
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(expiresFlag)) {
    process.stderr.write(`agentic-security remediation accept-risk: --expires must be a YYYY-MM-DD date (got ${JSON.stringify(expiresFlag)}).\n`);
    return 2;
  }

  const { loadApproverRegistry, verifyApprover, checkSeparationOfDuties } =
    await import('../src/fix/approver-registry.js');
  const registry = loadApproverRegistry(targetAbs);
  const v = verifyApprover(registry, approverFlag, []);
  if (!v.verified) {
    process.stderr.write(`agentic-security remediation accept-risk: ${v.reason}\n`);
    return 1;
  }
  const sod = checkSeparationOfDuties(registry, args.flags.author, approverFlag);
  if (!sod.ok) {
    process.stderr.write(`agentic-security remediation accept-risk: ${sod.reason}\n`);
    return 1;
  }

  const payload = {
    type: 'accepted_risk',
    at: new Date().toISOString(),
    itemId: idFlag,
    approver: approverFlag,
    reason: reasonFlag,
    scope: scopeFlag,
    expiration: expiresFlag,
  };
  return _remediationWrite(targetAbs, 'accept-risk', 'remediation_accept_risk', payload, args);
}

// Byte-identical in behavior to _dfDiffMdInline/_dfDiffMdCell's own bodies
// (bin/agentic-security.js), reimplemented locally per this codebase's
// established per-module-owns-its-own-escaping-helpers convention.
function _remMdInline(value) {
  return String(value).replace(/\r\n|\r|\n/g, ' ');
}
function _remMdCell(value) {
  return _remMdInline(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

function _renderRemediationListMarkdown(items, integrity) {
  const lines = [];
  if (integrity && !integrity.ok) {
    lines.push(`> **WARNING — ledger integrity check failed**: the ledger's real content has ${integrity.totalLines} lines but only ${integrity.verifiedLines} verify; the list below may be missing recent items or reflect a tampered/truncated history. Do not treat it as complete.`);
    lines.push('');
  }
  if (items.length === 0) {
    lines.push('_no remediation items_');
    return lines.join('\n') + '\n';
  }
  lines.push('| id | state | owner | dueDate | recommendedControl |');
  lines.push('| --- | --- | --- | --- | --- |');
  for (const item of items) {
    const control = String(item.recommendedControl ?? '');
    const truncated = control.length > 60 ? control.slice(0, 60) + '…' : control;
    lines.push(`| ${_remMdCell(item.id)} | ${_remMdCell(item.state)} | ${_remMdCell(item.owner)} | ${_remMdCell(item.dueDate)} | ${_remMdCell(truncated)} |`);
  }
  return lines.join('\n') + '\n';
}

// agentic-security remediation list [path] [--format json|markdown] [--output <file>]
async function cmdRemediationList(args) {
  const target = args._[2] || '.'; // args._ = ['remediation', 'list', <path>?]
  const targetAbs = path.resolve(target);

  const format = args.flags.format ?? 'json';
  if (format !== 'json' && format !== 'markdown') {
    process.stderr.write(`agentic-security remediation list: --format must be one of json|markdown (got ${JSON.stringify(format)}).\n`);
    return 2;
  }

  const { readLedgerEvents, ledgerIntegrity } = await import('../src/posture/remediation-ledger.js');
  const { foldRemediationLedger } = await import('../src/lineage/remediation.js');
  const items = Object.values(foldRemediationLedger(readLedgerEvents(targetAbs)))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

  // I7: a tampered/truncated ledger otherwise silently presents a
  // shorter-than-real history with no signal anywhere. `ledgerIntegrity`
  // is a read-only diagnostic — it never changes `items` itself (already
  // computed from the same longest-verifying-prefix `readLedgerEvents`
  // always returned) — it just surfaces the loud warning this command
  // previously had no way to give.
  const integrity = ledgerIntegrity(targetAbs);
  if (!integrity.ok) {
    process.stderr.write(`agentic-security remediation list: WARNING — the ledger's real content has ${integrity.totalLines} lines but only ${integrity.verifiedLines} verify; the list below may be missing recent items or reflect a tampered/truncated history. Do not treat it as complete.\n`);
  }

  const data = format === 'json' ? JSON.stringify({ items, integrity }, null, 2) : _renderRemediationListMarkdown(items, integrity);
  const outputPath = args.flags.output;
  if (outputPath) {
    fs.writeFileSync(path.resolve(outputPath), data);
  } else {
    process.stdout.write(data.endsWith('\n') ? data : data + '\n');
  }
  return 0;
}

// ── remediation verify / reopen-check — M5 deliverable #6, Task 4. The
// AC-31-CRITICAL half: nothing in this sub-project satisfies AC-31 until
// these two verbs land — they are the only callers of computeGraphDiff/
// evaluateVerificationEvidence/drift-policy.js that actually gate the
// remediation ledger's own `verified`/`reopened` transitions.

// agentic-security remediation verify [path] --id <itemId> [--against <commit>]
//   [--manual-attestation --approver <id> --reason <text> [--author <id>]]
//   [--base-event <hash>] [--output <file>] [--yes]
//
// Two branches:
//
//  - `--manual-attestation`: after the same approver/separation-of-duties
//    gating `accept-risk` uses, builds a manual_attestation payload and
//    delegates straight to `_remediationWrite` — NEVER computes a diff.
//    The `manualAttestationPermitted` check is `validateTransition`'s job
//    (enforced inside `appendLedgerEvent`), not duplicated here — V/7
//    proves it fires through the ledger, not through this handler.
//
//  - default (scan-verification): resolves the AFTER snapshot exactly as
//    `cmdDataflowDiff` does (`loadSnapshots(targetAbs)[0]`; `--against
//    <commit>` is a COMMIT KEY resolved via `loadSnapshot`, never a
//    snapshot id — same resolution `cmdDataflowDiff` uses). The BEFORE
//    snapshot is preferentially the item's own incident snapshot
//    (`item.assessment.snapshotId`, resolved by scanning `loadSnapshots`
//    for a record whose `.id` matches) — that is what makes AC-31's
//    "fixed to the incident snapshot" clause true in verification too.
//    When the incident snapshot is no longer on disk, falls back to the
//    `cmdDataflowDiff` resolution (`mostRecentPriorSnapshot`), and says so
//    (`beforeSnapshotSource`) rather than silently substituting a
//    different baseline. An explicit `--against` always wins over both.
//    `computeGraphDiff` is wrapped in a try/catch — it THROWS on an
//    incomparable pair (`graph-diff.js:319`) — converted to an
//    `incomparable_snapshots` unverifiable outcome, never an abort:
//    verification was genuinely attempted and genuinely refused, and the
//    ledger records that.
//
// A `snapshotsComparable`-passed pair means "same schemaVersion" and
// nothing more (`graph-snapshot.js:173`) — two snapshots from genuinely
// different analyzer configurations are reported comparable; this is a
// disclosed limitation, not papered over (see commands/remediation.md).
async function cmdRemediationVerify(args) {
  const target = args._[2] || '.'; // args._ = ['remediation', 'verify', <path>?]
  const targetAbs = path.resolve(target);

  const idFlag = args.flags.id;
  if (!idFlag || typeof idFlag !== 'string') {
    process.stderr.write('agentic-security remediation verify: --id <itemId> is required.\n');
    return 2;
  }

  const { readLedgerEvents } = await import('../src/posture/remediation-ledger.js');
  const { foldRemediationLedger, evaluateVerificationEvidence } = await import('../src/lineage/remediation.js');
  const items = foldRemediationLedger(readLedgerEvents(targetAbs));
  const item = items[idFlag];
  if (!item) {
    process.stderr.write(`agentic-security remediation verify: no remediation item found with id "${idFlag}".\n`);
    return 1;
  }

  // ── Manual-attestation branch. Never computes a diff. ──────────────────
  if (args.flags['manual-attestation']) {
    const approverFlag = args.flags.approver;
    const reasonFlag = args.flags.reason;
    if (!approverFlag || typeof approverFlag !== 'string' || !reasonFlag || typeof reasonFlag !== 'string') {
      process.stderr.write('agentic-security remediation verify: --manual-attestation requires --approver <id> and --reason <text>.\n');
      return 2;
    }
    const { loadApproverRegistry, verifyApprover, checkSeparationOfDuties } =
      await import('../src/fix/approver-registry.js');
    const registry = loadApproverRegistry(targetAbs);
    const v = verifyApprover(registry, approverFlag, []);
    if (!v.verified) {
      process.stderr.write(`agentic-security remediation verify: ${v.reason}\n`);
      return 1;
    }
    const sod = checkSeparationOfDuties(registry, args.flags.author, approverFlag);
    if (!sod.ok) {
      process.stderr.write(`agentic-security remediation verify: ${sod.reason}\n`);
      return 1;
    }
    if (args.flags.against !== undefined) {
      // M15: --against has no effect on this branch — it never computes a
      // diff — but a caller supplying both should be told, not left to
      // wonder why it was silently ignored.
      process.stderr.write('agentic-security remediation verify: --against has no effect with --manual-attestation (no scan comparison is performed for a manual attestation).\n');
    }
    // Resolves the newest available snapshot (if any exist yet — a manual
    // attestation before any lineage scan has ever run is legitimate, so
    // this is never required) and records it as the item's new baseline
    // (final-review fix round 1, Blocking-3) — `foldRemediationItem`'s
    // `manual_attestation` case reads `ev.snapshotId` to set
    // `verificationSnapshotId`, which is what makes the attestation
    // survive the very next `reopen-check` instead of being immediately
    // undone by a stale old anchor.
    const attestationSnapshots = loadSnapshots(targetAbs);
    const payload = {
      type: 'manual_attestation',
      at: new Date().toISOString(),
      itemId: idFlag,
      approver: approverFlag,
      reason: reasonFlag,
      ...(attestationSnapshots.length > 0 ? { snapshotId: attestationSnapshots[0].id } : {}),
    };
    return _remediationWrite(targetAbs, 'verify', 'remediation_verify', payload, args);
  }

  // ── Scan-verification branch (the default). ─────────────────────────────
  const snapshots = loadSnapshots(targetAbs);
  if (snapshots.length === 0) {
    process.stderr.write(`agentic-security remediation verify: no persisted GraphSnapshot found for "${targetAbs}" — run a scan with AGENTIC_SECURITY_LINEAGE_DEEP=1 first.\n`);
    return 2;
  }
  const afterSnapshot = snapshots[0];

  const againstFlag = args.flags.against;
  if (againstFlag !== undefined && (typeof againstFlag !== 'string' || !againstFlag)) {
    process.stderr.write('agentic-security remediation verify: --against requires a commit value.\n');
    return 2;
  }

  let beforeSnapshot;
  let beforeSnapshotSource;
  if (againstFlag !== undefined) {
    beforeSnapshot = loadSnapshot(targetAbs, againstFlag);
    if (!beforeSnapshot) {
      process.stderr.write(`agentic-security remediation verify: no persisted GraphSnapshot found for commit "${againstFlag}" — pass a commit that was actually scanned.\n`);
      return 2;
    }
    beforeSnapshotSource = 'against';
  } else {
    const incidentSnapshotId = item.assessment?.snapshotId;
    const incidentSnapshot = incidentSnapshotId ? snapshots.find((s) => s.id === incidentSnapshotId) : null;
    if (incidentSnapshot) {
      beforeSnapshot = incidentSnapshot;
      beforeSnapshotSource = 'incident';
    } else {
      beforeSnapshot = mostRecentPriorSnapshot(targetAbs, afterSnapshot.commit);
      beforeSnapshotSource = 'most-recent-prior';
    }
  }

  if (!beforeSnapshot || beforeSnapshot.commit === afterSnapshot.commit) {
    process.stderr.write(`agentic-security remediation verify: an item cannot be verified until a second lineage scan exists — only one persisted GraphSnapshot is available (commit "${afterSnapshot.commit}"). Scan again after a code change, or pass --against <commit>.\n`);
    return 2;
  }

  let evidenceOutcome;
  if (afterSnapshot.capturedAt <= beforeSnapshot.capturedAt) {
    // A real, live-reproduced Blocking bug (final review, B1): a `verified`
    // outcome must never be granted by comparing backwards. `loadSnapshots`
    // sorts by file mtime (pre-existing, out of scope to fix here), so
    // `cp -R`/rsync/a CI cache restore/tar/Docker COPY can silently reorder
    // "history" — nothing else in this deliverable's own code checks
    // direction. `capturedAt` is an ISO-8601 string on every real
    // GraphSnapshot record, so plain string comparison is chronologically
    // correct here, no `Date` parsing needed.
    evidenceOutcome = {
      outcome: 'unverifiable',
      reason: 'stale_after_snapshot',
      beforeCapturedAt: beforeSnapshot.capturedAt,
      afterCapturedAt: afterSnapshot.capturedAt,
    };
  } else {
    const { computeGraphDiff } = await import('../src/lineage/graph-diff.js');
    try {
      const diff = computeGraphDiff(beforeSnapshot, afterSnapshot);
      evidenceOutcome = evaluateVerificationEvidence(diff, item.requiredEvidence);
    } catch (e) {
      // computeGraphDiff THROWS on an incomparable pair — this is NOT an
      // exit-2 abort: verification was genuinely attempted and genuinely
      // refused, and the ledger must record why.
      evidenceOutcome = { outcome: 'unverifiable', reason: 'incomparable_snapshots', detail: e && e.message ? e.message : String(e) };
    }
  }

  const at = new Date().toISOString();
  let payload;
  if (evidenceOutcome.outcome === 'verified') {
    payload = { type: 'scan_verification', at, itemId: idFlag, outcome: 'verified', snapshotId: afterSnapshot.id };
  } else {
    // Carry every detail field through verbatim so the ledger records WHY,
    // not just THAT — unsatisfiedFlowIds/coverageRegressionReasons/
    // reidentifiedTo/flowId/detail are all conditionally present depending
    // on which evaluateVerificationEvidence branch fired.
    payload = { type: 'scan_verification', at, itemId: idFlag, outcome: 'unverifiable', reason: evidenceOutcome.reason };
    for (const field of ['unsatisfiedFlowIds', 'coverageRegressionReasons', 'reidentifiedTo', 'flowId', 'detail']) {
      if (evidenceOutcome[field] !== undefined) payload[field] = evidenceOutcome[field];
    }
  }

  const extraReport = {
    beforeSnapshotId: beforeSnapshot.id,
    afterSnapshotId: afterSnapshot.id,
    beforeSnapshotSource,
    evidenceOutcome,
  };
  return _remediationWrite(targetAbs, 'verify', 'remediation_verify', payload, args, extraReport);
}

// agentic-security remediation reopen-check [path] [--drift-policy <file>]
//   [--against <commit>] [--output <file>] [--yes]
//
// AC-31's automatic-reopening half. Resolves the AFTER snapshot exactly
// like `cmdDataflowDiff`/`cmdRemediationVerify`; `--against <commit>`
// pins a DEFAULT/FALLBACK before-commit (never used per-item directly —
// see below). Every item currently in state `verified` is checked
// against TWO independently-evaluated, separately-labelled mechanisms
// (scoping doc §4.5) — never collapsed into one unlabelled "reopened"
// reason:
//
//  - mechanism 'drift-policy' (Mechanism A, regression via operator
//    policy): requires `--drift-policy`; a violation whose own `flowId`
//    names one of the item's own `affectedFlowIds` is a hit.
//  - mechanism 'affected-flow-diff' (Mechanism B, control went away, a
//    direct diff read): any of the item's `affectedFlowIds` (or a flow
//    `reidentifiedFrom` one of them, I6) REAPPEARING in `diff.added.flows`
//    is a hit — final-review fix round 1's own Blocking-2 correction: a
//    scan-verified item's flagged flow was, by construction, ABSENT from
//    its own before-baseline, so a regression can only ever show up in
//    `diff.added.flows`, never `diff.removed.flows`/`diff.changed.flows`
//    (the original code read those two buckets instead, which is dead
//    for the canonical scan-verified case and fires INVERTED — reopening
//    an item because its flow successfully disappeared — for a manually-
//    attested item whose baseline still contained the flow). This exists
//    because `drift-policy.js`'s trigger vocabulary is exactly
//    `['new_flow', 'changed_flow']` — there is no `removed_flow` trigger,
//    so a control that goes away (the flow itself disappears from a
//    later scan) cannot be expressed as a drift policy at ALL.
//
//    Disclosed limitation, not attempted in this round: a manually-
//    attested item whose flagged flow was ALREADY present at attestation
//    time (the typical manual-attestation scenario — a compensating
//    control, not flow removal) can never trigger Mechanism B this way,
//    since the flow never left `diff.added.flows`'s scope (it's already
//    present in both before/after). Such an item can only be reopened via
//    Mechanism A (`--drift-policy`).
//
// Per item, the BEFORE snapshot is preferentially the item's own
// `verificationSnapshotId` (the snapshot its verification was granted
// against — the only defensible "has it regressed since" baseline),
// falling back to the CLI-resolved default BEFORE (`--against` /
// `mostRecentPriorSnapshot`) when that snapshot is no longer on disk.
//
// No `--base-event`: this appends N events across N items, so a single
// whole-ledger token has no coherent meaning (documented in
// commands/remediation.md, not left for a reader to wonder about).
async function cmdRemediationReopenCheck(args) {
  const target = args._[2] || '.'; // args._ = ['remediation', 'reopen-check', <path>?]
  const targetAbs = path.resolve(target);

  const snapshots = loadSnapshots(targetAbs);
  if (snapshots.length === 0) {
    process.stderr.write(`agentic-security remediation reopen-check: no persisted GraphSnapshot found for "${targetAbs}" — run a scan with AGENTIC_SECURITY_LINEAGE_DEEP=1 first.\n`);
    return 2;
  }
  const afterSnapshot = snapshots[0];

  const againstFlag = args.flags.against;
  if (againstFlag !== undefined && (typeof againstFlag !== 'string' || !againstFlag)) {
    process.stderr.write('agentic-security remediation reopen-check: --against requires a commit value.\n');
    return 2;
  }

  let defaultBeforeSnapshot;
  if (againstFlag !== undefined) {
    defaultBeforeSnapshot = loadSnapshot(targetAbs, againstFlag);
    if (!defaultBeforeSnapshot) {
      process.stderr.write(`agentic-security remediation reopen-check: no persisted GraphSnapshot found for commit "${againstFlag}" — pass a commit that was actually scanned.\n`);
      return 2;
    }
  } else {
    defaultBeforeSnapshot = mostRecentPriorSnapshot(targetAbs, afterSnapshot.commit);
    if (!defaultBeforeSnapshot) {
      process.stderr.write(`agentic-security remediation reopen-check: only one persisted GraphSnapshot exists (commit "${afterSnapshot.commit}") — nothing to compare against yet. Scan again after a code change, or pass --against <commit>.\n`);
      return 2;
    }
  }

  const driftPolicyFlag = args.flags['drift-policy'];
  const driftPolicyProvided = driftPolicyFlag !== undefined;
  let policies = { policies: [] };
  if (driftPolicyProvided) {
    if (typeof driftPolicyFlag !== 'string' || !driftPolicyFlag) {
      process.stderr.write('agentic-security remediation reopen-check: --drift-policy requires a file path.\n');
      return 2;
    }
    const driftPolicyAbs = path.resolve(driftPolicyFlag);
    const check = _validateDriftPolicyFile(driftPolicyAbs, driftPolicyFlag, 'reopen-check');
    if (!check.ok) {
      process.stderr.write(check.message);
      return 2;
    }
    const { loadDriftPolicies } = await import('../src/lineage/drift-policy.js');
    policies = loadDriftPolicies(driftPolicyAbs);
  }

  const { readLedgerEvents, appendLedgerEvent } = await import('../src/posture/remediation-ledger.js');
  const { foldRemediationLedger } = await import('../src/lineage/remediation.js');
  const { computeGraphDiff } = await import('../src/lineage/graph-diff.js');
  let evaluateDriftPolicies = null;
  if (driftPolicyProvided) {
    ({ evaluateDriftPolicies } = await import('../src/lineage/drift-policy.js'));
  }

  const verifiedItems = Object.values(foldRemediationLedger(readLedgerEvents(targetAbs)))
    .filter((it) => it.state === 'verified')
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

  const findings = []; // {itemId, mechanism, reason, beforeSnapshotSource}
  const skipped = []; // {itemId, reason}

  for (const item of verifiedItems) {
    let beforeSnapshot;
    let beforeSnapshotSource;
    if (item.verificationSnapshotId) {
      const found = snapshots.find((s) => s.id === item.verificationSnapshotId);
      if (found) { beforeSnapshot = found; beforeSnapshotSource = 'verification'; }
    }
    if (!beforeSnapshot) { beforeSnapshot = defaultBeforeSnapshot; beforeSnapshotSource = 'default'; }

    if (!beforeSnapshot || beforeSnapshot.commit === afterSnapshot.commit) {
      skipped.push({ itemId: item.id, reason: 'no distinct before-snapshot could be resolved for this item' });
      continue;
    }

    let diff;
    try {
      diff = computeGraphDiff(beforeSnapshot, afterSnapshot);
    } catch (e) {
      // Never a crash and never a silent pass — a diff-error item is
      // recorded as skipped, with its real reason.
      skipped.push({ itemId: item.id, reason: `incomparable snapshots: ${e && e.message ? e.message : e}` });
      continue;
    }

    const affectedFlowIds = new Set(item.affectedFlowIds ?? []);
    let hit = null;

    // Mechanism A: drift-policy regression.
    if (driftPolicyProvided) {
      const { violations } = evaluateDriftPolicies(diff, policies, afterSnapshot.graph);
      const violation = violations.find((v) => affectedFlowIds.has(v.flowId));
      if (violation) {
        hit = { mechanism: 'drift-policy', reason: `drift-policy rule (${violation.trigger}) matched flow ${violation.flowId}: ${violation.reason}` };
      }
    }

    // Mechanism B: the control this item established went away — the
    // flagged flow REAPPEARED relative to the item's own baseline. This is
    // the symmetric complement of evaluateVerificationEvidence's own
    // "gone via diff.removed.flows" check: a regression is the flow coming
    // BACK, which shows up in diff.added.flows, never diff.removed/changed
    // (a flow disappearing is a FIX, never a regression — the original
    // code fired on exactly the wrong signal here, a real Blocking bug
    // found by the final review, live-reproduced against a successfully
    // remediated item). Also matches a re-identified reappearance (I6): a
    // flow whose own discriminator moved on the way back still counts, via
    // reidentifiedFrom.
    if (!hit) {
      const addedHit = (diff.added?.flows ?? []).find((e) =>
        affectedFlowIds.has(e.id) ||
        (e.causeClassification === 'reidentified' && affectedFlowIds.has(e.reidentifiedFrom))
      );
      if (addedHit) {
        hit = { mechanism: 'affected-flow-diff', reason: `affected flow reappeared as ${addedHit.id} in diff.added.flows (causeClassification: ${addedHit.causeClassification}${addedHit.reidentifiedFrom ? `, reidentified from ${addedHit.reidentifiedFrom}` : ''})` };
      }
    }

    if (hit) {
      findings.push({ itemId: item.id, mechanism: hit.mechanism, reason: hit.reason, beforeSnapshotSource });
    }
  }

  const yes = !!args.flags.yes;

  if (!yes) {
    const report = {
      verb: 'reopen-check', afterSnapshotId: afterSnapshot.id, driftPolicyProvided,
      written: false, wouldReopen: findings, skipped,
    };
    _emitRemediationReport(report, args);
    return 0;
  }

  if (findings.length > 0) {
    const { isSafeStateDir } = await import('../src/posture/state-dir.js');
    const { ledgerPaths } = await import('../src/posture/remediation-ledger.js');
    const { ledgerPath } = ledgerPaths(targetAbs);
    if (!isSafeStateDir(path.dirname(ledgerPath))) {
      process.stderr.write(`agentic-security remediation reopen-check: refusing to write — "${targetAbs}" does not look like a project directory.\n`);
      return 2;
    }
  }

  const reopened = [];
  const failedToReopen = [];
  try {
    for (const f of findings) {
      const payload = { type: 'reopened', at: new Date().toISOString(), itemId: f.itemId, reason: f.reason };
      // Each event is independently validated by appendLedgerEvent's own
      // (sole-authoritative) validateTransition call — an item that raced
      // into a non-`verified` state between the fold above and this append
      // is correctly rejected here and reported as skipped, never
      // force-written.
      const result = await appendLedgerEvent(targetAbs, payload);
      if (result.valid) {
        reopened.push({ itemId: f.itemId, mechanism: f.mechanism, reason: f.reason, beforeSnapshotSource: f.beforeSnapshotSource, eventHash: result.hash });
      } else {
        failedToReopen.push({ itemId: f.itemId, errors: result.errors });
      }
    }
  } catch (e) {
    process.stderr.write(`agentic-security remediation reopen-check: unexpected error writing the ledger: ${e && e.message ? e.message : e}\n`);
    return 4;
  }

  if (reopened.length > 0) {
    const { auditCall } = await import('../src/mcp/audit.js');
    auditCall({
      sessionRoot: targetAbs,
      tool: 'remediation_reopen_check',
      args: { itemIds: reopened.map((r) => r.itemId) },
      outcome: 'ok',
    });
  }

  const report = {
    verb: 'reopen-check', afterSnapshotId: afterSnapshot.id, driftPolicyProvided,
    written: reopened.length > 0, reopened, failedToReopen, skipped,
  };
  _emitRemediationReport(report, args);
  return 0;
}

// Terse [watch-dataflow] status line — mirrors watch-mode.js's own
// renderStatusLine terse style, adapted to a GraphDiff's own
// added/removed/changed shape (computeGraphDiff's `changed` bucket is
// flows-only, per graph-diff.js's own header).
function _renderDataflowWatchStatusLine(diff) {
  const n = diff.added.nodes.length, N = diff.removed.nodes.length;
  const e = diff.added.edges.length, E = diff.removed.edges.length;
  const d = diff.added.dataElements.length, D = diff.removed.dataElements.length;
  const f = diff.added.flows.length, F = diff.removed.flows.length, C = diff.changed.flows.length;
  if (n + N + e + E + d + D + f + F + C === 0) return 'no data-flow graph changes';
  return `+${f}/-${F} flows (~${C} changed), +${n}/-${N} nodes, +${e}/-${E} edges, +${d}/-${D} data elements`;
}

// A louder, clearly-marked, Markdown-free plain-text block naming each
// drift-policy violation — a model of _renderDataflowDiffMarkdown's own
// violation-table CONTENT (trigger/flow/data-elements/sink/reason), never
// its literal Markdown-table code (this command's whole output is a live
// stderr stream, not a file). --fail-on-drift has no exit-code effect in a
// long-running watch process (there is no single exit code to gate — see
// this command's own startup banner / commands/dataflow.md) — it only
// changes how loud this block reads.
function _renderDataflowWatchViolations(violations, failOnDrift) {
  const marker = failOnDrift
    ? '[watch-dataflow] !!! DRIFT POLICY VIOLATION !!!'
    : '[watch-dataflow] *** drift policy violation ***';
  const lines = [];
  for (const v of violations) {
    lines.push(marker);
    lines.push(`[watch-dataflow]   ${v.trigger}: flow ${v.flowId} — ${(v.dataElementNames ?? []).join(', ') || '(unclassified data)'} -> ${v.sinkCategory ?? v.sinkNodeId ?? 'unknown sink'}`);
    lines.push(`[watch-dataflow]   ${v.reason}`);
  }
  return lines.length ? lines.join('\n') + '\n' : '';
}

// #9 (M4 deliverable #9, watch-mode graph delta updates) — re-runs a deep
// lineage scan on every debounced file-system change and reports the real
// GraphDiff, reusing already-shipped Task 1 (buildGraphSnapshot)/8b
// (computeGraphDiff/drift-policy) primitives. Mirrors cmdScan's own
// `--watch` blocking/Ctrl-C/stderr-status-line UX (bin/agentic-security.js,
// `args.flags['watch']`) — see that block's own header comment for the
// shared "blocks until Ctrl-C" contract.
//
// Two disclosed, deliberate scope boundaries (docs/superpowers/plans/
// 2026-09-02-data-flow-explorer-m4-watch-mode-scoping.md §2/§3), both named
// in this command's own startup banner, not just here:
//   - NEVER calls persistGraphSnapshot — only buildGraphSnapshot (Task 1's
//     own pure, zero-disk-I/O builder). Every rescan before a real `git
//     commit` resolves to the same HEAD, so persisting on every debounced
//     rescan would silently overwrite real, commit-keyed snapshot history
//     with transient, mid-edit graph state. The "before" snapshot lives
//     purely in the closure variable `prevSnapshot` below, exactly like
//     the existing SAST `--watch`'s own `prevFindings` closure variable.
//   - Does NOT refresh .agentic-security/lineage-graph.json on any
//     rescan — an already-running `explore` session has no live-reload
//     (confirmed directly against src/server/*.js) and would not reflect
//     these edits regardless; disclosed rather than implied away.
async function cmdDataflowWatch(args) {
  const target = args._[2] || '.';
  const targetAbs = path.resolve(target);

  const driftPolicyFlag = args.flags['drift-policy'];
  if (driftPolicyFlag !== undefined && (typeof driftPolicyFlag !== 'string' || !driftPolicyFlag)) {
    process.stderr.write('agentic-security dataflow watch: --drift-policy requires a file path.\n');
    return 2;
  }
  const failOnDrift = !!args.flags['fail-on-drift'];
  const driftPolicyProvided = driftPolicyFlag !== undefined;

  let policies = null;
  let evaluateDriftPolicies = null;
  if (driftPolicyProvided) {
    const driftPolicyAbs = path.resolve(driftPolicyFlag);
    const check = _validateDriftPolicyFile(driftPolicyAbs, driftPolicyFlag, 'watch');
    if (!check.ok) {
      process.stderr.write(check.message);
      return 2;
    }
    const driftPolicyModule = await import('../src/lineage/drift-policy.js');
    policies = driftPolicyModule.loadDriftPolicies(driftPolicyAbs);
    evaluateDriftPolicies = driftPolicyModule.evaluateDriftPolicies;
  }

  const { watchProject } = await import('../src/posture/watch-mode.js');
  const { buildGraphSnapshot } = await import('../src/lineage/graph-snapshot.js');
  const { computeGraphDiff } = await import('../src/lineage/graph-diff.js');

  // This is what makes runScan attach scan.lineageGraph at all — without
  // it, every rescan (including the seed) produces no graph and this
  // command has nothing to diff. Mirrors cmdScan's own `--watch` branch
  // setting AGENTIC_SECURITY_INCREMENTAL before its own seed scan.
  process.env.AGENTIC_SECURITY_LINEAGE_DEEP = '1';

  // Deliberately printed BEFORE the (possibly multi-second) seed scan —
  // real-time feedback that the command is alive, not stuck — but this is
  // NOT the "the watcher is live" signal; see the banner printed below,
  // right before `watchProject` is called, for that.
  process.stderr.write(`[watch-dataflow] running seed scan for ${targetAbs}...\n`);

  const _lineageStatusReason = (ls) => (ls && ls.failure) ? `failure: ${ls.failure}` : (ls && ls.reason) ? `reason: ${ls.reason}` : 'unknown reason';

  // withStateWritesDisabled, for the same reason lsp/server.js's on-save scan
  // and mcp/tools.js's scan_diff (FR-704) wrap their own repeated runScan
  // calls. This command reruns a full scan on every debounced file edit for
  // as long as the watch session stays open, against the user's real project
  // root, with state writes fully enabled by default — without the wrapper,
  // every single-edit rescan writes ~11 real files into .agentic-security/
  // (dpia.md, ropa.md, threat-model.*, privacy-framework.*, data-inventory.json,
  // sbom-history/, ...), appends to scan-history.json, and — the genuinely
  // dangerous part — feeds posture/provenance/lifecycle.js's introduce/
  // remediate/reintroduce ledger. A real, transient mid-edit change (e.g. a
  // cut-and-paste during a refactor) would get recorded as a FABRICATED
  // `remediated` event (commit: null, authorDate: null), later undone by a
  // fabricated `reintroduced` event — permanently corrupting the one
  // artifact that backs finding provenance, MTTR reporting, and signed
  // evidence bundles, for a "fix" that never happened. exceptCategories:
  // ['provenance-cache'] mirrors lsp/server.js's own exact precedent: it
  // keeps ONLY the provenance disk cache live across repeated rescans in one
  // watch session (so a slowly-changing project doesn't pay the full
  // uncached provenance-resolution cost on every edit), while every OTHER
  // state write named above stays fully suppressed. Do not "simplify" this
  // back to a bare runScan call.
  const seed = await withStateWritesDisabled(() => runScan(targetAbs, { onProgress: scanProgressReporter() }), { exceptCategories: ['provenance-cache'] });
  clearScanProgressLine();
  if (!seed.scan.lineageGraph) {
    process.stderr.write(`agentic-security dataflow watch: seed scan produced no data-flow graph (${_lineageStatusReason(seed.scan.lineageStatus)}) — nothing to watch/diff against.\n`);
    return 1;
  }
  let prevSnapshot = buildGraphSnapshot(seed.scan.lineageGraph, targetAbs);

  // watchProject itself checks process.env.AGENTIC_SECURITY_NO_WATCH === '1'
  // internally and returns immediately without ever subscribing to fs.watch
  // — so if we printed the "watching..." banner unconditionally below, a
  // caller with the env var set would see "watching..." immediately followed
  // by the process exiting, having watched nothing. Check the exact same
  // condition watchProject checks (do not invent a different one that could
  // drift from it) and print an honest message instead.
  if (process.env.AGENTIC_SECURITY_NO_WATCH === '1') {
    process.stderr.write(`[watch-dataflow] AGENTIC_SECURITY_NO_WATCH=1 — watch mode is disabled; ran the seed scan only, not watching ${targetAbs} for changes.\n`);
    return 0;
  }

  // Printed AFTER the seed scan succeeds, immediately before `watchProject`
  // subscribes — this is the real "the watcher is live" signal a caller
  // (this command's own CLI test included) can poll stderr for, unlike the
  // pre-seed-scan message above.
  process.stderr.write(`[watch-dataflow] watching ${targetAbs} for data-flow graph changes on file change — Ctrl-C to stop.\n`);
  process.stderr.write('[watch-dataflow] does NOT refresh .agentic-security/lineage-graph.json on any rescan — an already-running `agentic-security explore` session will not reflect these edits live.\n');

  // No in-flight-rescan guard: if a debounced batch fires while a previous
  // rescan is still running, two concurrent invocations of this callback
  // can race on `prevSnapshot` (the closure variable below), producing a
  // diff against a stale baseline or clobbering it out of order on a large
  // enough project. Not fixed here — watchProject's own design has no
  // such guard, and the pre-existing `scan --watch` (this file's own
  // args.flags['watch'] branch) has the identical unguarded shape on its
  // own `prevFindings` variable; adding one here alone would diverge from
  // that established UX for no consistent reason. A future increment
  // could add a real mutex/generation-counter to BOTH commands together.
  await watchProject(targetAbs, async (batch, watchErr) => {
    if (watchErr) {
      process.stderr.write(`[watch-dataflow] file watcher error: ${watchErr && watchErr.message ? watchErr.message : watchErr} — no longer watching for changes.\n`);
      return;
    }
    try {
      const { scan } = await withStateWritesDisabled(() => runScan(targetAbs, { onProgress: scanProgressReporter() }), { exceptCategories: ['provenance-cache'] });
      clearScanProgressLine();
      if (!scan.lineageGraph) {
        process.stderr.write(`[watch-dataflow] rescan produced no data-flow graph (${_lineageStatusReason(scan.lineageStatus)}) — skipping this change.\n`);
        return;
      }
      const currSnapshot = buildGraphSnapshot(scan.lineageGraph, targetAbs);

      let diff;
      try {
        diff = computeGraphDiff(prevSnapshot, currSnapshot);
      } catch (e) {
        process.stderr.write(`[watch-dataflow] could not diff: ${e && e.message ? e.message : e}\n`);
        return;
      }

      let violations = [];
      if (driftPolicyProvided) {
        violations = evaluateDriftPolicies(diff, policies, currSnapshot.graph).violations;
      }

      process.stderr.write('[watch-dataflow] ' + _renderDataflowWatchStatusLine(diff) + '\n');
      if (violations.length) {
        process.stderr.write(_renderDataflowWatchViolations(violations, failOnDrift));
      }

      prevSnapshot = currSnapshot;
    } catch (e) {
      process.stderr.write(`[watch-dataflow] rescan failed: ${e && e.message ? e.message : e}\n`);
    }
  });

  return 0; // watchProject itself does not block (see the dispatch site's
  // own comment, case 'dataflow' -> the `watch` branch, for the full
  // explanation) — the process stays alive on the live fs.watch handle
  // watchProject subscribes internally, exiting only via Ctrl-C/SIGTERM.
  // Do NOT "simplify" the dispatch call around this function back to
  // `process.exit(await cmdDataflowWatch(args))` — that is the exact
  // change that makes `scan --watch` exit before it ever watches anything.
}

// A version below the declared `engines.node` floor is still let through by
// npm (EBADENGINE is a warning, not an install failure), so on an old Node
// this file used to either crash deep inside a dependency with a confusing
// stack, or — on the specific versions handled by the guard below — do
// nothing at all. Fail fast, once, with a message that names the actual
// requirement instead.
function checkNodeVersionOrExit() {
  const required = __require('../package.json').engines?.node;
  const requiredMajor = Number(/(\d+)/.exec(required || '')?.[1]);
  const actualMajor = Number(process.versions.node.split('.')[0]);
  if (Number.isFinite(requiredMajor) && actualMajor < requiredMajor) {
    console.error(
      `agentic-security: requires Node.js ${required} — you're running Node ${process.versions.node}.\n` +
      `Upgrade Node (e.g. 'nvm install ${requiredMajor}' or https://nodejs.org/) and try again.`
    );
    process.exit(1);
  }
}

// Commands that hold a whole project in memory. Node's default heap limit (about 4 GB, whatever the machine has) is
// below what a large project needs, so these run under a ceiling sized to the machine. See src/pipeline/heap-ceiling.js.
const HEAP_HUNGRY_COMMANDS = new Set(['scan', 'ci', 'org-scan', 'scan-baseline', 'dataflow', 'explore']);

async function relaunchWithHeapCeilingIfNeeded(cmd) {
  if (!HEAP_HUNGRY_COMMANDS.has(cmd)) return null;
  const { decideHeapCeiling, relaunchWithHeap } = await import('../src/pipeline/heap-ceiling.js');
  const os = await import('node:os');
  const v8 = await import('node:v8');
  const totalMemBytes = os.totalmem();
  // The container's limit (cgroup), when it is below the machine's memory. 0 when there is none.
  const constrainedMemBytes = typeof process.constrainedMemory === 'function' ? process.constrainedMemory() : 0;
  const d = decideHeapCeiling({
    totalMemBytes,
    constrainedMemBytes,
    currentLimitBytes: v8.getHeapStatistics().heap_size_limit,
    execArgv: process.execArgv,
    nodeOptions: process.env.NODE_OPTIONS,
    env: process.env,
  });
  if (!d.relaunch) return null;
  return relaunchWithHeap({ script: process.argv[1], args: process.argv.slice(2), heapMb: d.targetMb, totalMemBytes, constrainedMemBytes });
}

async function main() {
  checkNodeVersionOrExit();
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];
  {
    const relaunched = await relaunchWithHeapCeilingIfNeeded(cmd);
    if (relaunched !== null) process.exit(relaunched);
  }
  // ollama-offline-prd.md §11.3/§10.2 — CLI flags win over every other
  // configuration layer. A generic bridge here (rather than per-command
  // flag parsing in cmdHunt/cmdSecure/etc.) means `--llm`/`--model` work
  // the same way on any command without duplicating the same six lines —
  // commands that don't consult an LLM provider simply never read the env
  // vars this sets, so this is a no-op for them.
  if (args.flags.llm) process.env.AGENTIC_SECURITY_LLM_PRESET = String(args.flags.llm);
  if (args.flags.model) process.env.AGENTIC_SECURITY_LLM_MODEL = String(args.flags.model);
  if (args.flags['allow-remote-ollama']) process.env.AGENTIC_SECURITY_OLLAMA_ALLOW_REMOTE = '1';
  if (args.flags['ollama-host']) process.env.AGENTIC_SECURITY_OLLAMA_HOST = String(args.flags['ollama-host']);
  try {
    switch (cmd) {
      case 'scan':     process.exit(await cmdScan(args));
      case 'ship':     process.exit(await cmdShip(args));
      case 'ci':       process.exit(await cmdCi(args));
      case 'fix':      process.exit(await cmdFix(args));
      case 'undo':     process.exit(await cmdUndo(args));
      case 'accept':   process.exit(await cmdAccept(args));
      case 'profile':  process.exit(await cmdProfile(args));
      case 'proof':    process.exit(await (await import('../src/posture/proof-fabric/cli.js')).cmdProof(args, path.resolve(args.flags.root || '.')));
      case 'repair':   process.exit(await (await import('../src/repair/cli.js')).cmdRepair(args, path.resolve(args.flags.root || '.')));
      case 'labs': {
        // PRD 3 names `labs synthesize-rule FINDING-ID`. It is the rule compiler's synthesis step (`rules synthesize`). The older
        // slash-command mode `/labs --synthesize-rule` (LLM-assisted detector-spec extraction for a CWE) is a different feature
        // and is not reachable from this subcommand.
        if (args._[1] === 'synthesize-rule' && args._[2]) { args._ = ['rules', 'synthesize', args._[2]]; process.exit(await cmdRules(args)); }
        process.stderr.write('agentic-security labs: usage: labs synthesize-rule <finding-id> --spec <file.json> [--auto]\n(the other labs modes are slash-command modes: /labs --claude-audit, --model-rescan, ...)\n');
        process.exit(2);
        break;
      }
      case 'dnr':      process.exit(await (await import('../src/posture/dnr/cli.js')).cmdDnr(args, path.resolve(args.flags.root || '.')));
      case 'triage':   process.exit(await cmdTriage(args));
      case 'org-scan': process.exit(await cmdOrgScan(args));
      case 'rules':    process.exit(await cmdRules(args));
      case 'fleet':    process.exit(await (await import('../src/posture/fleet/cli.js')).cmdFleet(args, path.resolve(args.flags.root || '.')));
      case 'rule':     process.exit(await cmdRule(args));
      case 'tickets':  process.exit(await cmdTickets(args));
      case 'secure':   process.exit(await cmdSecure(args));
      case 'packs':    process.exit(await cmdPacks(args));
      case 'validator-cache': process.exit(await cmdValidatorCache(args));
      case 'models': {
        // `models benchmark` and `models route explain` belong to the Eval Lab and the policy router (PRD 6); the rest stays the local-model UX.
        if (args._[1] === 'benchmark' || args._[1] === 'route') process.exit(await (await import('../src/posture/evaluation/lab/cli.js')).cmdModelsLab(args, path.resolve(args.flags.root || '.')));
        process.exit(await cmdModels(args));
      }
      case 'eval':     process.exit(await (await import('../src/posture/evaluation/lab/cli.js')).cmdEval(args, path.resolve(args.flags.root || '.')));
      case 'ask':      process.exit(await cmdAsk(args));
      case 'verify':   process.exit(await cmdVerify(args));
      case 'reset':    process.exit(await cmdReset(args));
      case 'export':   process.exit(await cmdExport(args));
      case 'legal-hold': process.exit(await cmdLegalHold(args));
      case 'calibration-feedback': process.exit(await cmdCalibrationFeedback(args));
      case 'calibration-report': process.exit(await cmdCalibrationReport(args));
      case 'hunt':     process.exit(await cmdHunt(args));
      case 'context':  process.exit(await (await import('../src/context-intelligence/cli.js')).cmdContext(args));
      case 'contracts': process.exit(await (await import('../src/contracts/cli.js')).cmdContracts(args));
      case 'compliance': process.exit(await cmdCompliance(args));
      case 'attest':   process.exit(await cmdAttest(args));
      case 'verify-attestation': process.exit(await cmdVerifyAttestation(args));
      case 'release-view': process.exit(await cmdReleaseView(args));
      case 'metrics': process.exit(await (await import('../src/posture/strategic-metrics-cli.js')).cmdMetrics(args));
      case 'release-package': {
        const { spawnSync } = await import('node:child_process');
        const git = (root, ...a) => { const r = spawnSync('git', a, { cwd: root, encoding: 'utf8' }); return r.status === 0 ? r.stdout.trim() : null; };
        process.exit(await (await import('../src/posture/assurance/release-package-cli.js')).cmdReleasePackage(args, { git }));
      }
      case 'policy-explain': process.exit(await cmdPolicyExplain(args));
      case 'policy-sign': process.exit(await cmdPolicySign(args));
      case 'rule-synth': process.exit(await cmdRuleSynth(args));
      case 'digest':   process.exit(await cmdDigest(args));
      case 'setup':    process.exit(await cmdSetup(args));
      case 'cache-report': {
        // Prompt-cache economics for the current session: parse the Claude Code
        // transcript usage and report cache-hit %, $ saved, and avoidable leaks.
        // Advisory/read-only — always exits 0.
        const { analyzeTranscript, formatCacheReport } = await import('../src/posture/cache-economics.js');
        const projectDir = path.resolve(args.flags.root || process.env.CLAUDE_PROJECT_DIR || process.cwd());
        const result = analyzeTranscript({ transcriptPath: args.flags.transcript, projectDir });
        if (args.flags.json) writeStdout(JSON.stringify(result, null, 2) + '\n');
        else console.log(formatCacheReport(result));
        process.exit(0);
      }
      case 'cache-statusline': {
        // F6 — one-line cost HUD for a Claude Code statusLine command. Also writes
        // .agentic-security/cache-telemetry.json for other pollers. Always exits 0.
        const { analyzeTranscript, renderCacheStatusLine } = await import('../src/posture/cache-economics.js');
        const projectDir = path.resolve(args.flags.root || process.env.CLAUDE_PROJECT_DIR || process.cwd());
        const result = analyzeTranscript({ transcriptPath: args.flags.transcript, projectDir });
        if (result.ok) {
          try {
            const dir = stateDir(projectDir);
            fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(path.join(dir, 'cache-telemetry.json'),
              JSON.stringify({ updatedAt: new Date().toISOString(), metrics: result.metrics, leaks: result.leaks }, null, 2));
          } catch { /* best-effort */ }
          console.log(renderCacheStatusLine(result.metrics));
        } else {
          console.log('agentic-security: no session cost yet');
        }
        process.exit(0);
      }
      case 'mcp':      {
        const { runStdio } = await import('../src/mcp/stdio.js');
        const root = args.flags.root || process.env.AGENTIC_SECURITY_MCP_ROOT || process.cwd();
        runStdio({ sessionRoot: path.resolve(root) });
        return;
      }
      case 'lsp':      {
        // The same server as bin/agentic-security-lsp.js, reachable from the self-contained bundle: a package that ships only the bundle
        // (the Nix package does) has no node_modules for the src/ entry point to import from.
        const { startLspServer } = await import('../src/lsp/server.js');
        startLspServer();
        return;
      }
      case 'boundaries': process.exit(await cmdBoundaries(args));
      case 'explore':  process.exit(await cmdExplore(args));
      case 'witness':  process.exit(await (await import('../src/posture/dag-commands.js')).cmdWitness(args));
      case 'dataflow': {
        const sub = args._[1];
        if (sub === 'export') { process.exit(await cmdDataflowExport(args)); }
        else if (sub === 'diff') { process.exit(await cmdDataflowDiff(args)); }
        else if (sub === 'watch') {
          // NOT `process.exit(await cmdDataflowWatch(args))` — deliberately.
          // process.exit() terminates immediately, ignoring any pending
          // handles/timers; cmdDataflowWatch's own success path (return 0)
          // resolves almost immediately once watchProject's internal
          // subscription is set up (watchProject itself doesn't block —
          // see that function's own header), so wrapping it in
          // process.exit() here would tear the process down before the
          // live fs.watch async iterator inside watchProject ever gets a
          // chance to fire — confirmed empirically (measured exit in
          // <1s, no rescan ever observed) against the pre-existing SAST
          // `scan --watch` (bin/agentic-security.js's `args.flags['watch']`
          // branch), which has this exact same latent bug via its own
          // identical `process.exit(await cmdScan(args))` dispatch — out
          // of scope to fix here (watch-mode.js/scan --watch are
          // deliberately unmodified by this sub-project), but the fix for
          // THIS new subcommand is to only exit explicitly on a non-zero
          // (validation-failure / no-lineage-graph) return, which happens
          // before watchProject is ever called and has nothing keeping
          // the process alive on its own. On the success path the process
          // is left to Node's default "still has an active handle" event
          // loop keep-alive, exiting only via Ctrl-C (SIGINT)'s own
          // Node-default termination.
          const code = await cmdDataflowWatch(args);
          if (code !== 0) process.exit(code);
          break;
        }
        else if (sub === 'scenario') {
          const scenarioSub = args._[2];
          if (scenarioSub === 'apply') { process.exit(await cmdDataflowScenarioApply(args)); }
          else {
            process.stderr.write(`agentic-security dataflow scenario: unrecognized sub-command "${scenarioSub}" — must be "apply".\n`);
            process.exit(2);
          }
          break;
        }
        else if (sub === 'plan-cuts') { process.exit(await cmdDataflowPlanCuts(args)); }
        else if (sub === 'view') { process.exit(await (await import('../src/posture/dag-commands.js')).cmdDataflowView(args)); }
        else if (sub === 'contracts') { process.exit(await (await import('../src/posture/dag-commands.js')).cmdDataflowContracts(args)); }
        else if (sub === 'sink-query') { process.exit(await (await import('../src/posture/dag-commands.js')).cmdDataflowSinkQuery(args)); }
        else if (sub === 'impact') {
          const impactSub = args._[2];
          if (impactSub === 'assess') { process.exit(await cmdDataflowImpactAssess(args)); }
          else {
            process.stderr.write(`agentic-security dataflow impact: unrecognized sub-command "${impactSub}" — must be "assess".\n`);
            process.exit(2);
          }
          break;
        }
        else if (sub === 'observations') {
          const obsSub = args._[2];
          if (obsSub === 'import') { process.exit(await cmdDataflowObservationsImport(args)); }
          else if (obsSub === 'list') { process.exit(await cmdDataflowObservationsList(args)); }
          else {
            process.stderr.write(`agentic-security dataflow observations: unrecognized sub-command "${obsSub}" — must be "import" or "list".\n`);
            process.exit(2);
          }
          break;
        }
        else if (sub === 'twin') { process.exit(await cmdDataflowTwin(args)); }
        process.stderr.write(`agentic-security dataflow: unknown subcommand "${sub}" — only "export", "diff", "watch", "scenario", "plan-cuts", "view", "contracts", "sink-query", "impact", "observations", and "twin" are supported.\n`);
        process.exit(2);
      }
      case 'governance': {
        // NOT a `dataflow` subcommand — this edits operator config
        // (recipient-profiles.json), never the scanned graph. See
        // cmdGovernancePropose's own header comment for the full
        // exit-code/backup/audit contract.
        const sub = args._[1];
        if (sub === 'propose-edit') { process.exit(await cmdGovernancePropose(args)); }
        else {
          process.stderr.write(`agentic-security governance: unrecognized sub-command "${sub}" — must be "propose-edit".\n`);
          process.exit(2);
        }
        break;
      }
      case 'portfolio': {
        // X-707, X-708: coverage-aware portfolio progress, evidence retention and offline operation. The logic is in
        // src/posture/portfolio/cli.js so tests run it without spawning this file. Off unless `portfolio-assurance` is on.
        const { runPortfolioCommand } = await import('../src/posture/portfolio/cli.js');
        process.exit(await runPortfolioCommand(args));
        break;
      }
      case 'invariants': {
        // X-405 to X-407: scenario export, bounded coverage and regression-artifact replay. The logic is in
        // src/posture/invariants/cli.js so tests run it without spawning this file.
        const { runInvariantsCommand } = await import('../src/posture/invariants/cli.js');
        process.exit(await runInvariantsCommand(args));
        break;
      }
      case 'federate': {
        // NOT a `dataflow` subcommand — this writes operator-declared
        // config (cross-repo-links.json), never the scanned graph. Same
        // distinction that made `governance`/`remediation` their own
        // dispatchers. See cmdFederateDeclare's own header comment for
        // the full exit-code/backup/audit contract.
        const sub = args._[1];
        if (sub === 'declare') { process.exit(await cmdFederateDeclare(args)); }
        else if (sub === 'list') { process.exit(await cmdFederateList(args)); }
        else {
          process.stderr.write(`agentic-security federate: unrecognized sub-command "${sub}" — must be "declare" or "list".\n`);
          process.exit(2);
        }
        break;
      }
      case 'runtime': {
        // NOT a `dataflow` subcommand — PRD "Runtime-Corroborated Security
        // Twin" names this literal CLI shape (`runtime ingest/status/
        // reconcile/query`). `ingest` is a thin shim over the already-
        // shipped `dataflow observations import`; `status`/`reconcile`/
        // `query` are new, built entirely on the already-shipped
        // correlation/match/store functions. See cmdRuntimeStatus's own
        // header comment above.
        const sub = args._[1];
        if (sub === 'ingest') { process.exit(await cmdRuntimeIngest(args)); }
        else if (sub === 'status') { process.exit(await cmdRuntimeStatus(args)); }
        else if (sub === 'reconcile') { process.exit(await cmdRuntimeReconcile(args)); }
        else if (sub === 'query') { process.exit(await cmdRuntimeQuery(args)); }
        else if (sub === 'edges') { process.exit(await cmdRuntimeEdges(args)); }
        else if (sub === 'explore') { process.exit(await cmdRuntimeExplorer(args, args._[2] || '.')); }
        else {
          process.stderr.write(`agentic-security runtime: unrecognized sub-command "${sub}" — must be "ingest", "status", "reconcile", "query", "edges", or "explore".\n`);
          process.exit(2);
        }
        break;
      }
      case 'image': {
        // PRD 5 (Source-to-Artifact Security & Provenance) names this
        // literal CLI shape. `scan` parses + correlates; `verify` checks
        // signature/attestation material only (never re-runs correlation).
        const sub = args._[1];
        if (sub === 'scan') { process.exit(await cmdImageScan(args)); }
        else if (sub === 'verify') { process.exit(await cmdImageVerify(args)); }
        else {
          process.stderr.write(`agentic-security image: unrecognized sub-command "${sub}" — must be "scan" or "verify".\n`);
          process.exit(2);
        }
        break;
      }
      case 'provenance': {
        // NOT `posture/provenance/`'s git-commit finding provenance, NOT
        // `sca/sigstore-verify.js`'s package-build provenance — this is PRD
        // 5's own artifact provenance graph (Git Commit -> Build -> OCI
        // Digest -> SBOM Component -> Finding -> Deployment). See
        // docs/implementation-status/source-to-artifact-provenance.md's
        // naming-discipline section.
        const sub = args._[1];
        if (sub === 'trace') { process.exit(await cmdProvenanceTrace(args)); }
        else {
          process.stderr.write(`agentic-security provenance: unrecognized sub-command "${sub}" — must be "trace".\n`);
          process.exit(2);
        }
        break;
      }
      case 'supply': {
        // The `/supply` SLASH COMMAND (commands/supply.md) is a different
        // layer entirely — Claude Code UI sugar that shells out to `scan
        // --only sca`/`cve-watch`. This is PRD 5's own literal CLI shape,
        // `agentic-security supply vex`, operating on an IMAGE ARTIFACT
        // rather than a source directory.
        const sub = args._[1];
        if (sub === 'vex') { process.exit(await cmdSupplyVex(args)); }
        else {
          process.stderr.write(`agentic-security supply: unrecognized sub-command "${sub}" — must be "vex".\n`);
          process.exit(2);
        }
        break;
      }
      case 'remediation': {
        // NOT a `dataflow` subcommand — this writes operator/incident
        // state (the append-only remediation ledger), never the scanned
        // graph. Same distinction that made `governance` its own
        // dispatcher. See _remediationWrite's own header for the full
        // base-event/isSafeStateDir/audit/exit-code contract.
        const sub = args._[1];
        if (sub === 'open') { process.exit(await cmdRemediationOpen(args)); }
        else if (sub === 'update') { process.exit(await cmdRemediationUpdate(args)); }
        else if (sub === 'verify') { process.exit(await cmdRemediationVerify(args)); }
        else if (sub === 'accept-risk') { process.exit(await cmdRemediationAcceptRisk(args)); }
        else if (sub === 'reopen-check') { process.exit(await cmdRemediationReopenCheck(args)); }
        else if (sub === 'list') { process.exit(await cmdRemediationList(args)); }
        else {
          process.stderr.write(`agentic-security remediation: unrecognized sub-command "${sub}" — must be one of open|update|verify|accept-risk|reopen-check|list.\n`);
          process.exit(2);
        }
        break;
      }
      case 'cve-watch': {
        // Continuous CVE-watch daemon (one-shot). Polls OSV for the project's
        // dependency tree, fires the configured webhook on each new advisory.
        // Designed to be invoked from cron or a GitHub Action; the state file
        // (.agentic-security/cve-alerts-state.json) deduplicates across runs.
        const { runOnce } = await import('../src/posture/cve-alert-daemon.js');
        const root = args.flags.root || process.cwd();
        const r = await runOnce(path.resolve(root), {
          alertUrl:    args.flags['alert-url'],
          alertType:   args.flags['alert-type'],
          minSeverity: args.flags['min-severity'],
          dryRun:      args.flags['dry-run'] === true,
        });
        if (args.flags.json) {
          // Stringify Set/etc. safely.
          writeStdout(JSON.stringify(r, null, 2) + '\n');
        } else if (!r.ok) {
          console.error(`cve-watch: ${r.reason || 'failed'}`);
        }
        process.exit(r.ok ? 0 : 1);
      }
      case 'pr-delta': {
        // Shadowscan: compute the security delta between two git refs.
        // Useful in PR CI to show ONLY what changed, not the absolute
        // finding count. Pairs with `pr-comment` to render the result.
        const { computePrDelta, renderPrDeltaText } = await import('../src/pr-delta.js');
        const root = args.flags.root || process.cwd();
        const baseRef = args.flags.base || args.flags.b;
        const headRef = args.flags.head || args.flags.h || 'HEAD';
        if (!baseRef) { console.error('pr-delta: --base <ref> is required'); process.exit(2); }
        const delta = await computePrDelta(path.resolve(root), { baseRef, headRef });
        if (args.flags.json) writeStdout(JSON.stringify(delta, null, 2) + '\n');
        else console.log(renderPrDeltaText(delta));
        // Exit non-zero if any critical/high introduced (useful as CI gate).
        const i = delta.summary?.introduced || {};
        const blocking = (i.critical || 0) + (i.high || 0);
        process.exit(args.flags['fail-on-introduced'] && blocking > 0 ? 1 : 0);
      }
      case 'pr-comment': {
        // Render the advisor-tone PR comment from a delta (stdin or
        // pr-delta --json output). Reads JSON from --in <path> or stdin.
        const { renderPrComment } = await import('../src/pr-comment.js');
        const { computePrDelta } = await import('../src/pr-delta.js');
        const fs2 = await import('node:fs');
        let delta;
        if (args.flags.base) {
          const root = args.flags.root || process.cwd();
          delta = await computePrDelta(path.resolve(root), {
            baseRef: args.flags.base, headRef: args.flags.head || 'HEAD',
          });
        } else if (args.flags.in) {
          delta = JSON.parse(fs2.readFileSync(args.flags.in, 'utf8'));
        } else {
          const data = await new Promise(r => {
            const chunks = []; process.stdin.on('data', c => chunks.push(c));
            process.stdin.on('end', () => r(Buffer.concat(chunks).toString('utf8')));
          });
          delta = JSON.parse(data);
        }
        const comment = renderPrComment(delta, {
          repoName: args.flags.repo, prNumber: args.flags.pr, prTitle: args.flags.title,
        });
        console.log(comment);
        process.exit(0);
      }
      case 'badge': {
        // Emit a live SVG badge from the most recent scan. Drop the URL
        // (or inline SVG) into README for pull-marketing.
        const { renderBadge } = await import('../src/badge.js');
        const root = args.flags.root || process.cwd();
        const format = args.flags.format || 'svg';
        const style = args.flags.style || 'flat';
        console.log(renderBadge({ format, style, scanRoot: path.resolve(root) }));
        process.exit(0);
      }
      case 'leaderboard-row': {
        // Generate one repo's leaderboard row (JSON). The future public
        // leaderboard at agentic-security.dev/leaderboard aggregates rows.
        const { leaderboardRowFor } = await import('../src/leaderboard.js');
        const root = args.flags.root || process.cwd();
        const repo = args.flags.repo;
        if (!repo) { console.error('leaderboard-row: --repo <owner/name> is required'); process.exit(2); }
        const row = leaderboardRowFor({ scanRoot: path.resolve(root), repo });
        writeStdout(JSON.stringify(row, null, 2) + '\n');
        process.exit(0);
      }
      case 'history': {
        // Time-travel scan. Walk N historical git refs within --since,
        // scan each, emit a per-ref timeline + introduced/resolved deltas
        // between consecutive snapshots.
        const { runHistory } = await import('../src/history-scan.js');
        const root = args.flags.root || process.cwd();
        const r = await runHistory(path.resolve(root), {
          since:    args.flags.since    || '6.months',
          interval: args.flags.interval || '1.month',
        });
        if (args.flags.json) writeStdout(JSON.stringify(r, null, 2) + '\n');
        else if (r.error) console.error(`history: ${r.error}`);
        else {
          console.log(`Scanned ${r.refs.length} refs.`);
          for (const ev of r.timeline) {
            console.log(`  ${ev.fromWhen} → ${ev.toWhen}: +${ev.introducedN} introduced, -${ev.resolvedN} resolved`);
          }
        }
        process.exit(r.error ? 1 : 0);
      }
      case 'what-if': {
        // Counterfactual scan. Apply file overlays + virtual deletes to
        // the working tree, scan, return delta vs. baseline.
        const { runWhatIf } = await import('../src/history-scan.js');
        const root = args.flags.root || process.cwd();
        const overlays = [];
        const overlayArg = args.flags.overlay;
        if (overlayArg) {
          // overlay format:  <relpath>:<source-file>
          for (const spec of Array.isArray(overlayArg) ? overlayArg : [overlayArg]) {
            const idx = spec.indexOf(':');
            if (idx < 0) continue;
            const file = spec.slice(0, idx);
            const src = spec.slice(idx + 1);
            try {
              overlays.push({ file, content: (await import('node:fs')).readFileSync(src, 'utf8') });
            } catch (e) {
              console.error(`what-if: cannot read overlay source ${src}: ${e.message}`);
              process.exit(1);
            }
          }
        }
        const remove = args.flags.remove
          ? (Array.isArray(args.flags.remove) ? args.flags.remove : [args.flags.remove])
          : [];
        const r = await runWhatIf(path.resolve(root), { overlays, remove });
        if (args.flags.json) writeStdout(JSON.stringify(r, null, 2) + '\n');
        else {
          console.log(`baseline: ${r.baselineFindings} findings`);
          console.log(`what-if:  ${r.whatIfFindings} findings (delta ${r.delta >= 0 ? '+' : ''}${r.delta})`);
          if (r.introduced.length) {
            console.log(`Introduced by this counterfactual:`);
            for (const f of r.introduced.slice(0, 20)) {
              console.log(`  + ${f.severity} ${f.vuln} (${f.file}:${f.line})`);
            }
          }
          if (r.removed.length) {
            console.log(`Removed by this counterfactual:`);
            for (const f of r.removed.slice(0, 20)) {
              console.log(`  - ${f.severity} ${f.vuln} (${f.file}:${f.line})`);
            }
          }
        }
        process.exit(0);
      }
      case 'version':  console.log(`agentic-security ${PKG_VERSION}  ·  created by ClearCapabilities.Com`); process.exit(0);
      case 'banner':   { printBanner(args); process.exit(0); }
      case 'harness':  process.exit(await cmdHarness(args));
      case 'scan-baseline': process.exit(await cmdScanBaseline(args));
      case 'help': case '--help': case '-h': case undefined:
        console.log(USAGE); process.exit(cmd ? 0 : 1);
      default:
        console.error(`Unknown command: ${cmd}\n\n${USAGE}`); process.exit(4);
    }
  } catch (e) {
    clearScanProgressLine();
    console.error('agentic-security: error:', e?.stack || e?.message || e);
    process.exit(4);
  }
}

// Guard against running as the CLI entry point vs. being `import`ed (e.g. by
// scanner/test/cli/provenance-flags.test.js, which imports parseProvenanceFlags
// for a unit test). Without this, any import of this module — for a single
// named export — re-runs the entire CLI dispatch and calls process.exit(),
// killing whatever process did the importing.
//
// `import.meta.url === file://${process.argv[1]}` looks equivalent but is
// NOT: when this script is invoked through a symlink (exactly what
// `npm install -g`, `npx`, and `node_modules/.bin/<name>` all do for a
// package's `bin` entries — which is the documented `npx
// @clear-capabilities/agentic-security-scanner` install path), Node
// resolves `import.meta.url` to the symlink's realpath while
// `process.argv[1]` stays the symlink path as invoked, so the two never
// match under a naive comparison. `import.meta.main` is resolved correctly
// through a symlink — verified live through an actual symlink, not just
// read about — see the Task 17 fix report. It was added in Node v24.2.0
// (backported to v22.18.0) and is currently Stability 1.0 (early
// development) per Node's own docs — NOT stable, and NOT available on
// v20.11 as an earlier version of this comment incorrectly claimed.
// Concretely: it is `undefined` on Node 24.0.0/24.1.x, which satisfy this
// repo's declared `engines.node: ">=24.0.0"` floor, so `import.meta.main`
// alone would reproduce this exact bug (main() silently never runs) on
// those two point releases when invoked through the symlinked bin (npx/
// global install) — the common case, not the exception. The fallback
// below resolves `process.argv[1]`'s realpath before comparing, so it
// gives the right answer through a symlink too — verified live against a
// real symlink, same as the `import.meta.main` claim above — instead of
// silently exiting with no output on every Node version where
// `import.meta.main` is undefined (also: <22.18.0, and 23.x).
function isDirectCliInvocation() {
  if (import.meta.main !== undefined) return import.meta.main;
  try {
    return import.meta.url === `file://${fs.realpathSync(process.argv[1])}`;
  } catch {
    return false;
  }
}
if (isDirectCliInvocation()) {
  main();
}
