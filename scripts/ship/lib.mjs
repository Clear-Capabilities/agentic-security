// Release orchestration: the decisions, with every external effect injected so they can be tested without a network or a repository.
//
// WHY THIS EXISTS. A release used to be a sequence of manual steps with idle gaps between them: a gate would pass and the tag wait for hours,
// a watch would expire and nobody notice, a merge commit (a new SHA over an identical tree) would trigger a second CI wait and a second full
// verification of content already verified. Measured on the last releases: the hosted gate is ~25 minutes of which publishing is seconds, and
// the rest was waiting. This module holds the logic that removes the waiting; scripts/ship.mjs drives it.
//
// WHAT IT NEVER DOES. It never skips a gate, never passes --no-verify, never passes --allow-unverified-ci, never force-pushes, and never tags
// a commit that was not verified. The only shortcut is TREE EQUIVALENCE: when the merge commit's tree is byte-identical to the verified PR
// head's tree, the PR head's verdicts (the pre-push gate, the PR's CI) are verdicts about the same content, so the PR head is what gets tagged
// and the second CI wait is not needed. Any difference in tree falls back to waiting for CI on the merge commit.

import { readFileSync, writeFileSync, renameSync, mkdirSync, mkdtempSync, realpathSync, rmSync, lstatSync } from 'node:fs';
import { tmpdir as osTmpdir } from 'node:os';
import { dirname, basename, join } from 'node:path';
import { scorecardIdentity } from '../scorecard-finalize.mjs';

export const PHASES = Object.freeze(['preflight', 'push', 'pr', 'checks', 'merge', 'verify', 'tag', 'release', 'npm', 'done']);

// ── tree equivalence ───────────────────────────────────────────────────────────────────────────────────────

/**
 * Which commit to release. The PR head when the merge commit has the identical tree (its verdicts apply as they are); otherwise the merge
 * commit, which then needs its own CI and verification.
 * @param {{prHead: string, mergeSha: string, git: (args: string[]) => string}} p
 */
export function chooseReleaseSha({ prHead, mergeSha, git }) {
  if (!prHead || !mergeSha) throw new Error('chooseReleaseSha needs both the PR head and the merge commit');
  if (prHead === mergeSha) return { sha: mergeSha, treeEquivalent: true, why: 'the merge was a fast-forward: the PR head is the merge commit' };
  const a = git(['rev-parse', `${prHead}^{tree}`]).trim();
  const b = git(['rev-parse', `${mergeSha}^{tree}`]).trim();
  if (!/^[0-9a-f]{40}$/.test(a) || !/^[0-9a-f]{40}$/.test(b)) throw new Error('could not read the commit trees');
  if (a === b) return { sha: prHead, treeEquivalent: true, why: `the merge commit's tree equals the verified PR head's (${a.slice(0, 10)}): its CI and gate verdicts apply unchanged` };
  return { sha: mergeSha, treeEquivalent: false, why: 'the merge commit differs from the PR head (the base moved), so it needs its own CI and verification' };
}

// ── CI checks ──────────────────────────────────────────────────────────────────────────────────────────────

/** Parse `gh pr checks` output: tab-separated `name state duration url`. */
export function parseChecks(text) {
  return String(text || '').split('\n').filter((l) => l.includes('\t')).map((l) => { const [name, state] = l.split('\t'); return { name: name.trim(), state: (state || '').trim() }; });
}

/**
 * Judge the blocking checks. A blocking check that has not appeared is `missing`: a workflow that did not run on this change is not a pass, and
 * the caller decides (a path-filtered workflow legitimately may not run) by passing `allowMissing`.
 */
export function classifyChecks(rows, blocking, { allowMissing = [] } = {}) {
  const by = new Map(rows.map((r) => [r.name, r.state]));
  const failing = [], pending = [], missing = [];
  for (const name of blocking) {
    const s = by.get(name);
    if (s === undefined) { if (!allowMissing.includes(name)) missing.push(name); continue; }
    if (s === 'fail' || s === 'cancel') failing.push(name);
    else if (s === 'pending' || s === 'queued' || s === 'in_progress') pending.push(name);
    else if (s !== 'pass' && s !== 'skipping') failing.push(name);   // an unknown state is never read as green
  }
  return { green: !failing.length && !pending.length && !missing.length, failing, pending, missing };
}

/**
 * Jobs that have been running far longer than any healthy run: a hung download (a 55-minute Neovim fetch once held a PR for an hour) looks
 * like "pending" forever. A stuck job is cancelled and re-run, bounded by the caller.
 */
// Are the checks the pull request shows the checks of the commit now on the branch? For a moment after a push the pull request still
// reports the previous head and its (possibly failed) checks, and a resume that follows a fix pushed by hand read those failures and
// stopped (0.228.6). Not ready, so the caller waits, only on positive knowledge: the pull request names another head than the branch,
// or runs are listed for the branch and none of them is for its head. Anything unknown is ready, as before.
export function checksHead({ originHead, prHeadOid, runs }) {
  if (!originHead) return { ready: true, head: null };
  if (prHeadOid && prHeadOid !== originHead) return { ready: false, head: originHead, why: `the pull request still reports ${String(prHeadOid).slice(0, 8)}, the branch is at ${originHead.slice(0, 8)}` };
  const known = (runs || []).filter((r) => r && r.headSha);
  if (known.length && !known.some((r) => r.headSha === originHead)) return { ready: false, head: originHead, why: `no hosted run has started for ${originHead.slice(0, 8)} yet` };
  return { ready: true, head: originHead };
}

export function findStuckJobs(jobs, now, { maxMinutes = 40, exempt = [] } = {}) {
  // `exempt`: jobs that do not gate the release (the informational tier). Cancelling and re-running a whole workflow run because a
  // non-blocking job is slow throws away every blocking job's progress in that run (a 40 minute informational job cost a release 40 minutes).
  const skip = new Set(exempt);
  return (jobs || []).filter((j) => j && !skip.has(j.name) && j.status === 'in_progress' && j.startedAt && (now - Date.parse(j.startedAt)) / 60000 > maxMinutes)
    .map((j) => ({ name: j.name, minutes: Math.round((now - Date.parse(j.startedAt)) / 60000) }));
}

// ── release workflow ───────────────────────────────────────────────────────────────────────────────────────

/**
 * Was a failed release run the infrastructure's fault (worth an automatic re-run) or the gate's (a real failure to stop on)? Only an
 * unambiguous infrastructure signature is retried: a cancelled or timed-out job, or a failure before any gate step ran.
 */
export function classifyReleaseFailure(jobs) {
  const failed = (jobs || []).filter((j) => j.conclusion && !['success', 'skipped'].includes(j.conclusion));
  if (!failed.length) return { kind: 'none', reason: 'no failed job' };
  const INFRA_STEPS = /^(Set up job|Run actions\/(checkout|setup-node|download-artifact|upload-artifact)|Post |Complete job|Ensure npm supports|Install scanner dependencies)/;
  const stepsFailed = (j) => (j.steps || []).filter((s) => s.conclusion && !['success', 'skipped'].includes(s.conclusion));
  // A real gate failure wins over everything else. With a fail-fast matrix, one leg failing a gate makes its siblings `cancelled`; reading
  // those cancellations as "infrastructure" would re-run a release over a genuine failure.
  const gate = failed.filter((j) => j.conclusion === 'failure' && !(stepsFailed(j).length && stepsFailed(j).every((s) => INFRA_STEPS.test(s.name))));
  if (gate.length) return { kind: 'gate', reason: gate.map((j) => `${j.name}: ${stepsFailed(j).filter((s) => s.conclusion === 'failure').map((s) => s.name).join(', ') || j.conclusion}`).join('; ') };
  const j = failed[0];
  if (j.conclusion === 'cancelled' || j.conclusion === 'timed_out') return { kind: 'infra', reason: `${j.name} was ${j.conclusion}` };
  return { kind: 'infra', reason: `${j.name} failed in ${(stepsFailed(j)[0] || {}).name || 'setup'}, before any gate ran` };
}

// ── npm ────────────────────────────────────────────────────────────────────────────────────────────────────

/** What the registry says about one version, from its packument. Never claims more than the document shows. */
export function npmFacts(packument, version) {
  const v = packument && packument.versions && packument.versions[version];
  if (!v) return { published: false, latest: packument && packument['dist-tags'] ? packument['dist-tags'].latest : null };
  return {
    published: true, latest: packument['dist-tags'] ? packument['dist-tags'].latest : null, isLatest: packument['dist-tags'] && packument['dist-tags'].latest === version,
    attested: Boolean(v.dist && v.dist.attestations), publishedAt: (packument.time && packument.time[version]) || null,
    descriptionLength: (v.description || '').length, readmeLength: (packument.readme || '').length,
  };
}

// ── preflight ──────────────────────────────────────────────────────────────────────────────────────────────

/** Problems that would fail a release late, found before anything is pushed. Pure: the caller supplies the file texts. */
export function preflightProblems({ version, files, changelog, npmLatest, branch, dirty, releaseOnly = false }) {
  const problems = [];
  if (!/^\d+\.\d+\.\d+$/.test(version || '')) problems.push(`the package version "${version}" is not X.Y.Z`);
  if (branch === 'main' && !releaseOnly) problems.push('run this from a feature branch, not main: a release goes through a pull request (or pass --release-only for a commit already merged and green)');
  if (releaseOnly && branch !== 'main') problems.push('--release-only releases main: check it out first');
  if (dirty) problems.push(`the working tree has ${dirty} uncommitted change(s)`);
  if (npmLatest && version && cmpVersions(version, npmLatest) <= 0) problems.push(`version ${version} is not greater than the published ${npmLatest}`);
  for (const [path, text] of Object.entries(files || {})) if (version && !String(text).includes(version)) problems.push(`${path} does not mention version ${version}`);
  if (version && !new RegExp(`^## ${version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'm').test(changelog || '')) problems.push(`CHANGELOG.md has no "## ${version}" entry`);
  return problems;
}

/**
 * The scorecard identity rule (scripts/scorecard-finalize.mjs) applied BEFORE the push. The same rule is a post-merge publish blocker; found
 * only there, it leaves main merged and unreleasable. Also refuses a branch that main has moved past: the merge commit would then differ from
 * the measured tree by main's changes. A checkout with no scorecard is left to the release check. Pure.
 */
export function scorecardPreflight({ scorecard, version, changedSince, mainIsAncestor, releaseOnly = false }) {
  if (!scorecard) return [];
  const out = [];
  const id = scorecardIdentity({ scorecard, version, changedSince });
  if (!id.ok) out.push(`the scorecard does not identify this commit (${id.reasons.join('; ')}): commit everything, then run npm run scorecard:finalize in scanner/`);
  if (!releaseOnly && mainIsAncestor === false) out.push('origin/main has commits this branch lacks, so the merge would release a tree the scorecard did not measure: merge origin/main, then run npm run scorecard:finalize in scanner/');
  return out;
}

/**
 * Generated files that record the engine version and are compared with it by a test (the hosted language-suites job, the pre-push suite). A
 * version bump that does not regenerate them fails 15 minutes into the push, so the same check runs before anything is pushed.
 * `readFile` throws for a missing file; a missing file is not reported (it may not exist in a given checkout).
 */
export function staleVersionArtifacts({ version, readFile }) {
  const out = [];
  const read = (p) => { try { return JSON.parse(readFile(p)); } catch { return null; } };
  const captured = read('docs/examples/language/captured.json');
  if (captured && captured.engineVersion !== version) out.push(`docs/examples/language/captured.json records ${captured.engineVersion}, not ${version} (run: node scripts/release-prepare.mjs)`);
  const inv = read('docs/engineering-excellence/inventory.json');
  if (inv && inv.facts && inv.facts.version !== version) out.push(`docs/engineering-excellence/inventory.json records ${inv.facts.version}, not ${version} (run: node scripts/release-prepare.mjs)`);
  const sc = read('docs/scorecard.json');
  const scv = sc && sc.provenance && sc.provenance.engineVersion;
  if (sc && scv !== version) out.push(`docs/scorecard.json records ${scv}, not ${version} (commit the bump, then run: npm run scorecard:finalize in scanner/)`);
  return out;
}

// ── what the local release gate need not repeat ─────────────────────────────────────────────────────────────

/**
 * Release-gate checks whose verdict about THIS tree the pre-push gate already produced when it gated the push of the PR head (same
 * checks, same commands, same inputs). The measured cost of repeating them in `verify` was about 25 of the 68 minutes of the last
 * release; the hosted release workflow still runs every one of them again with the cache off, in parallel, and its publish job needs all
 * of them, so the authoritative gate is unchanged. Only the local third repetition is dropped, and only under the conditions in
 * `verifyArgs`.
 */
export const PROVEN_BY_PRE_PUSH = Object.freeze([
  'test-suite', 'corpus-gate', 'self-scan-gate', 'mutation-gate', 'protection-verdict-gate', 'provenance-gate',
  'fix-verification-gate', 'layer-recall-gate', 'language-support-gate', 'haskell-precision-gate', 'realcode-precision-gate', 'verification-conformance-gate',
]);

/**
 * The arguments for the local release gate. The whole gate (`[]`) unless ALL of these hold: the commit being released has the identical
 * tree to the PR head (tree equivalence), and the pre-push gate is recorded as PASSED for exactly that PR head. Then everything the
 * pre-push gate did not already prove is run: the network and state checks that bite at publish (changelog entry, dependency currency,
 * remote CI, version consistency, scorecard), the full release closure, and the time and memory gates the pre-push gate does not run.
 * A recorded pass for a different commit, or none (the push was already on origin, so no gate output was seen), runs the whole gate.
 */
export function verifyArgs({ allIds, treeEquivalent, prePushPassed, prHead }) {
  if (!treeEquivalent || !prHead || prePushPassed !== prHead) return { args: [], reason: 'the whole gate: no recorded pre-push pass for this exact tree' };
  const skip = new Set(PROVEN_BY_PRE_PUSH);
  const ids = (allIds || []).filter((id) => !skip.has(id));
  if (!ids.length || ids.length === (allIds || []).length) return { args: [], reason: 'the whole gate: nothing to omit' };
  return { args: ['--only', ids.join(',')], reason: `the ${ids.length} checks the pre-push gate did not already prove for this tree (omitted: ${[...skip].filter((x) => (allIds || []).includes(x)).join(', ')})` };
}

/** The environment that points a gate run at its private scratch directory (empty when none was made). */
export function scratchEnv(dir) {
  return dir ? { TMPDIR: dir, TMP: dir, TEMP: dir } : {};
}

/**
 * Release-gate checks the hosted pull-request CI runs on a clean runner for the PR head and that BLOCK the merge (the sharded test suite and the
 * corpus job, and the `bench-gates` job: self-scan, mutation, fix verification, layer recall, Haskell precision). Once the blocking checks are
 * green and the merge commit's tree is the PR head's, these have a hosted verdict for exactly this tree, so the local release gate does not
 * repeat them. Keep this list equal to what .github/workflows/ci.yml really runs; scanner/test/ship.test.js pins it against the workflow.
 */
export const CI_COVERED = Object.freeze([
  'test-suite', 'corpus-gate', 'self-scan-gate', 'mutation-gate', 'fix-verification-gate', 'layer-recall-gate', 'haskell-precision-gate', 'realcode-precision-gate', 'contract-conformance',
]);

/** Release-gate checks that can only be judged after the merge: they look at origin/main and at the hosted run for the released commit. */
export const AFTER_MERGE_ONLY = Object.freeze(['head-pushed', 'remote-ci-green']);

/**
 * The early release gate: everything that can already be judged on the PR head, run while the hosted checks are still running, so the two waits
 * overlap instead of adding up (the release closure alone was 18 of the last 22 minutes of `verify`). It omits what the hosted CI covers
 * (`CI_COVERED`), what only exists after the merge (`AFTER_MERGE_ONLY`), and, when the pre-push gate is recorded as passed for this exact head, what
 * that already proved. Nothing is tagged on its word alone: `verify` still requires it to have passed for the commit being released.
 */
export function earlyGateArgs({ allIds, prePushPassed, prHead }) {
  const skip = new Set([...CI_COVERED, ...AFTER_MERGE_ONLY, ...(prHead && prePushPassed === prHead ? PROVEN_BY_PRE_PUSH : [])]);
  const ids = (allIds || []).filter((id) => !skip.has(id));
  if (!ids.length) return { args: null, ids: [], reason: 'nothing left to run early' };
  return { args: ['--only', ids.join(',')], ids, reason: `${ids.length} checks on the PR head while the hosted checks run (omitted: hosted-covered, post-merge and pre-push-proven checks)` };
}

/**
 * What `verify` runs after the merge when the early gate passed for the commit being released: only the checks that need the merge. Any other
 * state (the early gate failed, was for another head, or the merge commit has a different tree) falls back to `verifyArgs`, the previous behavior.
 */
export function lateGateArgs({ allIds, earlyPassedFor, releaseSha, treeEquivalent }) {
  if (!treeEquivalent || !earlyPassedFor || earlyPassedFor !== releaseSha) return null;
  const ids = AFTER_MERGE_ONLY.filter((id) => (allIds || []).includes(id));
  return ids.length ? { args: ['--only', ids.join(',')], reason: `the early gate passed for ${releaseSha.slice(0, 8)}; only the ${ids.length} post-merge checks remain (${ids.join(', ')})` } : null;
}

/**
 * The background gate's verdict for HEAD, from `gate-warm.mjs --wait --json` output, or null when there is none to read (the script is
 * absent, printed something else, or the state is unknown). Null means "no information": the push runs the gate as it always did.
 */
export function parseWarm(text) {
  for (const line of String(text || '').split('\n').reverse()) {
    const t = line.trim();
    if (!t.startsWith('{')) continue;
    try { const d = JSON.parse(t); if (d && ['passed', 'failed', 'running', 'none'].includes(d.state)) return d; } catch { /* not the json line */ }
  }
  return null;
}

export function cmpVersions(a, b) {
  const pa = String(a).split('.').map(Number), pb = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) { if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0); }
  return 0;
}

// ── state: what the dashboard and a resumed run read ─────────────────────────────────────────────────────────

export class ShipState {
  constructor(path, now = () => Date.now()) { this.path = path; this.now = now; this.data = { phases: {}, started: this.now(), events: [] }; }
  static load(path, now) { const s = new ShipState(path, now); try { s.data = JSON.parse(readFileSync(path, 'utf8')); } catch { /* a fresh run */ } return s; }
  save() { mkdirSync(dirname(this.path), { recursive: true }); const tmp = `${this.path}.${process.pid}.tmp`; writeFileSync(tmp, JSON.stringify(this.data, null, 1)); renameSync(tmp, this.path); }
  // Only the facts the flow records, so a stray or hostile key (a `__proto__`, say) can never be merged into the state.
  static KEYS = ['npmPending', 'earlyPassedFor', 'branch', 'version', 'tag', 'pr', 'prUrl', 'releaseSha', 'mergeSha', 'prePushPassed', 'prHead', 'treeEquivalent', 'releaseRun', 'current', 'finished', 'failed', 'tmpdir', 'tmpdirGiven', 'dryRun', 'remoteAttestation'];
  set(patch) {
    for (const k of Object.keys(patch || {})) if (ShipState.KEYS.includes(k)) this.data[k] = patch[k];
    this.data.updated = this.now(); this.save();
  }
  begin(phase, detail = null) { this.data.current = phase; this.data.phases[phase] = { ...(this.data.phases[phase] || {}), state: 'running', startedAt: this.now(), detail }; this.data.updated = this.now(); this.save(); }
  note(phase, detail) { this.data.phases[phase] = { ...(this.data.phases[phase] || {}), detail }; this.data.updated = this.now(); this.save(); }
  finish(phase, ok, detail = null) {
    const p = this.data.phases[phase] || {};
    this.data.phases[phase] = { ...p, state: ok ? 'done' : 'failed', endedAt: this.now(), seconds: Number.isFinite(p.startedAt) ? Math.round((this.now() - p.startedAt) / 1000) : null, detail: detail ?? p.detail ?? null };
    this.data.updated = this.now(); this.save();
  }
  event(text) { this.data.events.push({ at: this.now(), text }); this.data.events = this.data.events.slice(-60); this.data.updated = this.now(); this.save(); }
  /**
   * The failure to report, or null. `failed` is the record of the last stop; it describes the run only while that run is still stopped, so it
   * is ignored once the run has finished or the phase it names has since completed (a resumed run that got past it).
   */
  failure() {
    const f = this.data.failed;
    if (!f || this.data.finished) return null;
    const p = this.data.phases[f.phase];
    if (p && p.state === 'done') return null;
    return f;
  }
  /** One line of per-phase seconds (the last attempt of each phase), for the changelog's measured numbers. */
  timingsLine() {
    const parts = []; let total = 0;
    for (const p of PHASES) { const x = this.data.phases[p]; if (x && Number.isFinite(x.seconds)) { parts.push(`${p}=${x.seconds}s`); total += x.seconds; } }
    // The release clock: from a merged, green main to a successful hosted publish (merge, verify, tag, release). It is the figure the 10 minute
    // requirement is measured on; the npm registry's own listing delay and the pre-merge push/checks work happen outside it.
    const clock = ['merge', 'verify', 'tag', 'release'].map((p) => this.data.phases[p]);
    const clockPart = clock.every((x) => x && x.state === 'done' && Number.isFinite(x.seconds)) ? ` release-clock=${clock.reduce((a, x) => a + x.seconds, 0)}s` : '';
    return `TIMINGS ${parts.length ? parts.join(' ') : '(no phase finished)'} total=${total}s${clockPart}`;
  }
  summary() {
    return PHASES.map((p) => { const x = this.data.phases[p]; return `${p.padEnd(10)} ${x ? `${x.state}${x.seconds != null ? ` ${x.seconds}s` : ''}` : '-'}`; }).join('\n');
  }
}

/** Poll until `probe()` returns a truthy value, with a deadline and a backoff that never exceeds `maxIntervalMs`. The clock and sleep are injected. */
export async function waitFor(probe, { timeoutMs, intervalMs = 10000, maxIntervalMs = 30000, now = () => Date.now(), sleep = (ms) => new Promise((r) => setTimeout(r, ms)), onTick = null }) {
  const end = now() + timeoutMs;
  let wait = intervalMs;
  for (;;) {
    const v = await probe();
    if (v) return { ok: true, value: v };
    if (now() >= end) return { ok: false, value: null };
    if (onTick) onTick();
    await sleep(Math.min(wait, Math.max(0, end - now())));
    wait = Math.min(Math.round(wait * 1.25), maxIntervalMs);
  }
}


// ── what ship.mjs prints ──────────────────────────────────────────────────────────────────────────────────────

const shellWord = (w) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(w) ? w : `'${String(w).replace(/'/g, "'\\''")}'`);

/**
 * The exact command that continues a stopped run. A temp directory is carried only when the operator chose it; otherwise the resumed run
 * makes its own fresh one, which is what a re-run of the gate wants.
 */
export function resumeCommand(data = {}) {
  return ['node', 'scripts/ship.mjs', '--resume', ...(data.dryRun ? ['--dry-run'] : []), ...(data.tmpdirGiven && data.tmpdir ? ['--tmpdir', data.tmpdir] : [])].map(shellWord).join(' ');
}

/** `--status`: the phases, and a FAILED line only for a run that really ended failed (with how to continue it). Reads; never writes. */
export function statusText(state) {
  const f = state.failure();
  return `${state.summary()}\n${f ? `FAILED in ${f.phase}: ${f.message}\nresume with: ${resumeCommand(state.data)}\n` : ''}${state.timingsLine()}\n`;
}

/** The last output of a run: phases, the timings line, and either the elapsed time or where it stopped and how to resume. */
export function outcomeText(state, result, { logDir = '.agentic-security/ship/logs', now = Date.now() } = {}) {
  const total = Math.round((now - state.data.started) / 1000);
  const verdict = result.ok
    ? `shipped in ${Math.floor(total / 60)} min ${total % 60} s${state.data.npmPending ? '\nNOT YET VERIFIED: npm did not show this version within the short wait. Re-check with: node scripts/ship.mjs --resume' : ''}`
    : `STOPPED in ${result.phase}: ${result.message}\nfull logs: ${logDir}/\nresume with: ${resumeCommand(state.data)}`;
  return `\n${state.summary()}\n${state.timingsLine()}\n\n${verdict}\n`;
}

// ── a fresh temp directory for the release gate ─────────────────────────────────────────────────────────────

const TMP_PREFIX = 'ship-tmp-';

/**
 * The directory the release gate gets as TMPDIR. A leftover pile of temp files from earlier runs slows the suite, so unless the operator names
 * one, every run makes a new EMPTY directory inside the OS temp folder. A named directory is created if missing and never emptied.
 */
export function prepareTmpdir(given, { base = osTmpdir() } = {}) {
  if (given) { mkdirSync(given, { recursive: true }); return { dir: given, created: false }; }
  return { dir: mkdtempSync(join(realpathSync(base), TMP_PREFIX)), created: true };
}

/** Remove a directory `prepareTmpdir` made. Refuses anything else: not its prefix, not directly inside the OS temp folder, or not a real directory. */
export function removeFreshTmpdir(dir, { base = osTmpdir() } = {}) {
  const real = realpathSync(base);
  if (!dir || !basename(dir).startsWith(TMP_PREFIX) || dirname(dir) !== real) return false;
  try { if (!lstatSync(dir).isDirectory()) return false; rmSync(dir, { recursive: true, force: true }); return true; } catch { return false; }
}

// The post-commit warm gate runs many short git commands and holds `.git/index.lock` for moments at a time; a git call of ours that loses that
// race fails with "Unable to create '.../index.lock': File exists". Such a failure is retried, bounded; any other failure is thrown at once.
export function isIndexLockError(message) {
  return /index\.lock['"]?: File exists/.test(String(message || ''));
}
export function retryOnIndexLock(fn, { attempts = 60, waitMs = 5000, sleep = sleepMs } = {}) {
  let last = null;
  for (let i = 0; i < attempts; i++) {
    try { return fn(); } catch (err) {
      if (!isIndexLockError(err && err.message)) throw err;
      last = err;
      if (i + 1 < attempts) sleep(waitMs);
    }
  }
  throw last;
}
function sleepMs(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
