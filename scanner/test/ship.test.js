// The release orchestrator (scripts/ship/): its decisions in isolation, and the whole flow against a scripted git and gh.
// No network, no repository, no real clock: every effect is injected.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chooseReleaseSha, parseChecks, classifyChecks, checksHead, findStuckJobs, classifyReleaseFailure, npmFacts, preflightProblems, staleVersionArtifacts, cmpVersions, ShipState, waitFor, resumeCommand, statusText, outcomeText, prepareTmpdir, removeFreshTmpdir } from '../../scripts/ship/lib.mjs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runShip as runShipDefault } from '../../scripts/ship/run.mjs';
// The local early release gate is opt-in since 0.195.4 (`--local-gate`); the flow tests below that exercise it ask for it explicitly. The tests that
// call runShipDefault test the default.
const runShip = (ctx, o = {}) => runShipDefault(ctx, { localGate: true, ...o });
import { parseWarm, verifyArgs, PROVEN_BY_PRE_PUSH } from '../../scripts/ship/lib.mjs';
import { CHECKS, plannedCheckIds } from '../../scripts/release-check.mjs';

const T = (c) => c.repeat(40).slice(0, 40);

// ── decisions ──────────────────────────────────────────────────────────────────────────────────────────────

test('release commit: the verified PR head when the merge commit has the identical tree; the merge commit when it does not', () => {
  const trees = { 'a^{tree}': T('1'), 'b^{tree}': T('1'), 'c^{tree}': T('2') };
  const git = (args) => `${trees[args[1]] || 'zz'}\n`;
  assert.deepEqual(chooseReleaseSha({ prHead: 'a', mergeSha: 'b', git }).sha, 'a');
  assert.equal(chooseReleaseSha({ prHead: 'a', mergeSha: 'b', git }).treeEquivalent, true);
  const moved = chooseReleaseSha({ prHead: 'a', mergeSha: 'c', git });
  assert.equal(moved.sha, 'c');
  assert.equal(moved.treeEquivalent, false, 'a different tree was never verified');
  assert.equal(chooseReleaseSha({ prHead: 'a', mergeSha: 'a', git }).treeEquivalent, true, 'a fast-forward');
  assert.throws(() => chooseReleaseSha({ prHead: 'a', mergeSha: 'q', git }), /could not read the commit trees/, 'an unreadable tree is an error, never "equivalent"');
});

test('checks: only an explicit pass is green; unknown, failing, pending and missing blocking checks are not', () => {
  const rows = parseChecks('test\tpass\t5m\turl\ncorpus\tpass\t1m\turl\nlint\tskipping\t0\turl\n');
  const ok = classifyChecks(rows, ['test', 'corpus', 'lint']);
  assert.equal(ok.green, true);
  assert.equal(classifyChecks(parseChecks('test\tfail\t1m\tu'), ['test']).failing[0], 'test');
  assert.deepEqual(classifyChecks(parseChecks('test\tpending\t0\tu'), ['test']).pending, ['test']);
  assert.equal(classifyChecks(parseChecks('test\tmystery\t0\tu'), ['test']).green, false, 'an unknown state is never read as green');
  const missing = classifyChecks(parseChecks('test\tpass\t1m\tu'), ['test', 'dependency-currency']);
  assert.deepEqual(missing.missing, ['dependency-currency']);
  assert.equal(missing.green, false);
  assert.equal(classifyChecks(parseChecks('test\tpass\t1m\tu'), ['test', 'dependency-currency'], { allowMissing: ['dependency-currency'] }).green, true);
});

test('stuck jobs: only an in-progress job older than the limit', () => {
  const now = Date.parse('2026-10-08T12:00:00Z');
  const jobs = [
    { name: 'nvim', status: 'in_progress', startedAt: '2026-10-08T10:50:00Z' },   // 70 min
    { name: 'test', status: 'in_progress', startedAt: '2026-10-08T11:40:00Z' },   // 20 min
    { name: 'old-done', status: 'completed', startedAt: '2026-10-08T09:00:00Z' },
  ];
  assert.deepEqual(findStuckJobs(jobs, now, { maxMinutes: 40 }).map((j) => j.name), ['nvim']);
  assert.deepEqual(findStuckJobs(jobs, now, { maxMinutes: 90 }), []);
});

test('stuck jobs: an informational job is never a reason to cancel the whole run', () => {
  const now = Date.parse('2026-10-08T12:00:00Z');
  const jobs = [{ name: 'local-model', status: 'in_progress', startedAt: '2026-10-08T10:50:00Z' }, { name: 'nvim-plugin', status: 'in_progress', startedAt: '2026-10-08T10:50:00Z' }];
  assert.deepEqual(findStuckJobs(jobs, now, { maxMinutes: 40, exempt: ['local-model'] }).map((j) => j.name), ['nvim-plugin']);
});

test('release failure: a real gate failure is never retried, even when its siblings were cancelled by fail-fast', () => {
  const infra = classifyReleaseFailure([{ name: 'gate', conclusion: 'failure', steps: [{ name: 'Set up job', conclusion: 'failure' }] }]);
  assert.equal(infra.kind, 'infra');
  assert.equal(classifyReleaseFailure([{ name: 'gate (tests 2/4)', conclusion: 'cancelled', steps: [] }]).kind, 'infra');
  const mixed = classifyReleaseFailure([
    { name: 'gate (tests 1/4)', conclusion: 'cancelled', steps: [] },
    { name: 'gate (benches)', conclusion: 'failure', steps: [{ name: 'Release gate', conclusion: 'failure' }] },
  ]);
  assert.equal(mixed.kind, 'gate', 'the cancellation was a consequence; the gate failure is the cause');
  assert.match(mixed.reason, /Release gate/);
  assert.equal(classifyReleaseFailure([{ name: 'publish', conclusion: 'failure', steps: [{ name: 'Publish with provenance', conclusion: 'failure' }] }]).kind, 'gate', 'a failed publish step is not retried blindly');
  assert.equal(classifyReleaseFailure([{ name: 'gate', conclusion: 'success', steps: [] }]).kind, 'none');
});

test('preflight: each late failure is found before anything is pushed', () => {
  const good = { version: '1.2.3', files: { 'README.md': 'badge 1.2.3', 'CLAUDE.md': 'Version: 1.2.3' }, changelog: '## 1.2.3 - x\n', npmLatest: '1.2.2', branch: 'release/1.2.3', dirty: 0 };
  assert.deepEqual(preflightProblems(good), []);
  assert.match(preflightProblems({ ...good, branch: 'main' }).join(), /not main/);
  assert.match(preflightProblems({ ...good, dirty: 3 }).join(), /3 uncommitted/);
  assert.match(preflightProblems({ ...good, npmLatest: '1.2.3' }).join(), /not greater/);
  assert.match(preflightProblems({ ...good, files: { 'README.md': 'badge 1.2.2' } }).join(), /README\.md does not mention version 1\.2\.3/);
  assert.match(preflightProblems({ ...good, changelog: '## 1.2.2 - old\n' }).join(), /no "## 1\.2\.3" entry/);
  assert.match(preflightProblems({ ...good, version: '1.2' }).join(), /not X\.Y\.Z/);
  assert.ok(cmpVersions('0.10.0', '0.9.9') > 0, 'numeric, not lexical');
});

test('npm facts: published, attested, latest; an absent version is simply not published', () => {
  const pk = { 'dist-tags': { latest: '1.2.3' }, versions: { '1.2.3': { dist: { attestations: { url: 'x' } }, description: 'abc' } }, time: { '1.2.3': '2026-10-08T00:00:00Z' }, readme: 'hello' };
  assert.deepEqual({ ...npmFacts(pk, '1.2.3') }, { published: true, latest: '1.2.3', isLatest: true, attested: true, publishedAt: '2026-10-08T00:00:00Z', descriptionLength: 3, readmeLength: 5 });
  assert.equal(npmFacts(pk, '1.2.4').published, false);
  assert.equal(npmFacts({ 'dist-tags': { latest: '1.2.3' }, versions: { '1.2.3': { dist: {} } } }, '1.2.3').attested, false);
});

test('waitFor: returns on the first truthy probe, times out on the injected clock, and backs off but never past the cap', async () => {
  let t = 0; const sleeps = [];
  const clock = { now: () => t, sleep: async (ms) => { sleeps.push(ms); t += ms; } };
  let n = 0;
  assert.equal((await waitFor(() => (++n === 4 ? 'yes' : null), { timeoutMs: 1e9, intervalMs: 1000, maxIntervalMs: 2000, ...clock })).value, 'yes');
  assert.ok(sleeps.every((s) => s <= 2000));
  assert.ok(sleeps[1] > sleeps[0], 'it backs off');
  t = 0; sleeps.length = 0;
  const r = await waitFor(() => null, { timeoutMs: 5000, intervalMs: 1000, maxIntervalMs: 1000, ...clock });
  assert.equal(r.ok, false);
  assert.ok(t >= 5000 && t <= 6000);
});

test('state: saved atomically, reloaded, and phase timings recorded', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-state-'));
  let t = 1000;
  const s = new ShipState(path.join(dir, 's.json'), () => t);
  s.begin('push'); t += 5000; s.finish('push', true, 'pushed');
  assert.equal(s.data.phases.push.seconds, 5);
  const again = ShipState.load(path.join(dir, 's.json'));
  assert.equal(again.data.phases.push.state, 'done');
  assert.match(again.summary(), /push\s+done 5s/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('state: only the recorded keys can be set; a hostile key is ignored and cannot reach the prototype', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-keys-'));
  const s = new ShipState(path.join(dir, 's.json'));
  s.set(JSON.parse('{"__proto__": {"polluted": true}, "evil": 1, "tag": "v1.2.3", "pr": 7}'));
  assert.equal(s.data.tag, 'v1.2.3');
  assert.equal(s.data.pr, 7);
  assert.equal(s.data.evil, undefined, 'an unknown key is not recorded');
  assert.equal({}.polluted, undefined, 'the prototype is untouched');
  fs.rmSync(dir, { recursive: true, force: true });
});

// ── the whole flow, against a scripted git and gh ──────────────────────────────────────────────────────────────

const HEAD = 'a'.repeat(40), MERGE = 'b'.repeat(40);

function world(overrides = {}) {
  const w = {
    calls: [], now: 0, branch: 'release/1.2.3', head: HEAD, mergeSha: MERGE, trees: { [HEAD]: T('1'), [MERGE]: T('1') },
    pending: 1, checkState: 'pass', releaseRuns: [{ status: 'completed', conclusion: 'success' }], runJobs: [], npmAfter: 2, npmCalls: 0, attested: true,
    releaseCheckCode: 0, ciOnMerge: 'success', mergeState: 'MERGED', created: false, ...overrides,
  };
  w.sh = (cmd, args, opts) => {
    const line = `${cmd} ${args.join(' ')}`;
    w.calls.push(line);
    const ok = (out = '') => ({ code: 0, out, err: '' });
    if (cmd === 'git') {
      if (args[0] === 'branch') return ok(`${w.branch}\n`);
      if (args[0] === 'status') return ok('');
      if (args[0] === 'rev-parse' && args[1] === 'HEAD') return ok(`${w.head}\n`);
      if (args[0] === 'rev-parse' && /\^\{tree\}$/.test(args[1])) return ok(`${w.trees[args[1].replace('^{tree}', '')]}\n`);
      if (args[0] === 'rev-parse' && args[1] === '-q') return { code: 1, out: '', err: '' };
      if (args[0] === 'ls-remote') return ok(w.remoteHead ? `${w.remoteHead}\trefs/heads/x\n` : '');
      if (args.includes('push') && args.includes('-u')) return { code: 0, out: '', err: w.prePushOut || '' };
      if (args[0] === 'log') return ok('release: 1.2.3\n');
      return ok();
    }
    if (cmd === 'node' && args[0] === 'scripts/gate-warm.mjs') return ok(w.warmOut || '');
    if (cmd === 'node' && args[0] === 'scripts/dependency-currency.mjs') { w.depCalls = (w.depCalls || 0) + 1; return w.depCode ? { code: 1, out: '  ✗ ide/vscode: 1 known vulnerability at moderate or above\n', err: '' } : ok('ok'); }
    if (cmd === 'node') w.gateEnv = (opts && opts.env) || {};
    if (cmd === 'node' && /--only/.test(args.join(' ')) && !/head-pushed/.test(args.join(' '))) w.earlyEnv = (opts && opts.env) || {};
    if (cmd === 'node') return { code: w.releaseCheckCode, out: w.releaseCheckCode ? 'FAIL  Full test suite passes\n' : 'Release gate passed\n', err: '' };
    if (cmd === 'gh') {
      if (args[0] === 'auth') return ok();
      if (args[0] === 'pr' && args[1] === 'list') return ok(JSON.stringify(w.created ? [{ number: 7, url: 'u', headRefOid: w.prHeadOid || HEAD }] : []));
      if (args[0] === 'pr' && args[1] === 'create') { w.created = true; return ok('https://x/pull/7'); }
      if (args[0] === 'pr' && args[1] === 'checks') { if (w.pending-- > 0) return ok('test\tpending\t0\tu\ncorpus\tpass\t1m\tu\n'); return ok(`test\t${w.checkState}\t1m\tu\ncorpus\tpass\t1m\tu\n`); }
      if (args[0] === 'pr' && args[1] === 'merge') return ok();
      if (args[0] === 'pr' && args[1] === 'view') return ok(JSON.stringify({ state: w.mergeState, mergeCommit: { oid: MERGE }, headRefOid: HEAD }));
      if (args[0] === 'run' && args[1] === 'list') {
        if (args.includes('--workflow')) return ok(JSON.stringify([{ databaseId: 99, headBranch: 'v1.2.3', status: 'in_progress', conclusion: null }]));
        if (args.includes('--commit')) return ok(JSON.stringify([{ status: 'completed', conclusion: w.ciOnMerge, workflowName: 'ci' }]));
        return ok(JSON.stringify(w.runList || []));
      }
      if (args[0] === 'run' && args[1] === 'view') {
        if (args.includes('jobs')) return ok(JSON.stringify({ jobs: w.runJobs }));
        const r = w.releaseRuns.length > 1 ? w.releaseRuns.shift() : w.releaseRuns[0];
        return ok(JSON.stringify(r));
      }
      if (args[0] === 'run') return ok();
    }
    return ok();
  };
  w.fetchJson = async () => { w.npmCalls++; const pub = w.npmCalls >= w.npmAfter; return { 'dist-tags': { latest: '1.2.2' }, versions: pub ? { '1.2.3': { dist: w.attested ? { attestations: {} } : {}, description: 'd' } } : {}, time: {}, readme: 'r' }; };
  return w;
}

function ctxFor(w) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-run-'));
  const files = {
    'scanner/package.json': JSON.stringify({ version: '1.2.3' }), 'CHANGELOG.md': '## 1.2.3 - x\n', 'CLAUDE.md': '1.2.3', 'README.md': '1.2.3', '.claude-plugin/plugin.json': '1.2.3', '.claude-plugin/marketplace.json': '1.2.3', 'gemini-extension.json': '1.2.3',
    '.github/required-checks.json': JSON.stringify({ blocking: ['test', 'corpus', 'dependency-currency'], informational: ['local-model'] }),
  };
  return { sh: w.sh, fetchJson: w.fetchJson, readFile: (p) => { if (!(p in files)) throw new Error(`no file ${p}`); return files[p]; }, now: () => w.now, sleep: async (ms) => { w.now += ms; }, log: () => {}, state: new ShipState(path.join(dir, 'state.json'), () => w.now), _dir: dir };
}
const ran = (w, re) => w.calls.filter((c) => re.test(c));

test('flow: by default the local early release gate does not run; only the publish blockers do, after the merge, and the release clock is reported', async () => {
  const w = world(); const ctx = ctxFor(w);
  const r = await runShipDefault(ctx, { maxRetries: 2 });
  assert.equal(r.ok, true, JSON.stringify(r));
  const gates = ran(w, /^node scripts\/release-check\.mjs/);
  assert.equal(gates.length, 1, 'one local check run, after the merge: no early gate on the PR head');
  assert.match(gates[0], /--only head-pushed,remote-ci-green,changelog-entry,version-consistency,scorecard-freshness,scorecard-identity,effectiveness-regression,calibration-seed-runway,bundle-integrity,package-contents,dependency-currency$/);
  assert.equal(w.earlyEnv, undefined, 'no early gate (and so no closure run) happened');
  const at = (p, from = 0) => w.calls.findIndex((c, i) => i >= from && c.includes(p));
  assert.ok(at('release-check') > at('pr merge'), 'nothing local runs before the merge');
  assert.ok(at('tag -a') > at('release-check'), 'the publish blockers still pass before the tag');
  assert.match(ctx.state.timingsLine(), / release-clock=\d+s$/, 'the release clock (merge to publish) is in the TIMINGS line');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: a publish blocker failing stops the default run before the tag', async () => {
  const w = world(); const ctx = ctxFor(w);
  const orig = w.sh; ctx.sh = (cmd, args, opts) => (cmd === 'node' && /changelog-entry/.test(args.join(' ')) ? { code: 1, out: 'FAIL  Changelog has an entry\n', err: '' } : orig(cmd, args, opts));
  const r = await runShipDefault(ctx, { maxRetries: 2 });
  assert.equal(r.ok, false);
  assert.equal(ran(w, /tag -a/).length, 0, 'nothing is tagged when a publish blocker fails');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: tree-equivalent merge releases the verified PR head, runs the gate once, tags, watches the release and npm, and never bypasses anything', async () => {
  const w = world(); const ctx = ctxFor(w);
  const r = await runShip(ctx, { maxRetries: 2 });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.deepEqual(ran(w, /^git (-c \S+ )?tag -a/), [`git tag -a v1.2.3 -m 1.2.3 ${HEAD}`], 'the verified PR head is tagged, not the merge commit');
  const gates = ran(w, /^node scripts\/release-check\.mjs/);
  assert.equal(gates.length, 2, 'the early gate on the PR head, then only the post-merge checks');
  assert.match(gates[0], /--only /); assert.doesNotMatch(gates[0], /head-pushed|remote-ci-green|test-suite|self-scan-gate/, 'the early gate omits the hosted-covered and post-merge checks');
  assert.equal(w.earlyEnv && w.earlyEnv.AGENTIC_SECURITY_CLOSURE_JOBS, '3', 'the early gate runs the closure steps side by side');
  assert.match(gates[1], /--only head-pushed,remote-ci-green$/, 'after the merge only the checks that need it');
  assert.equal(ran(w, /--no-verify|--allow-unverified-ci|--force|-f /).length, 0, 'no gate is bypassed and nothing is force-pushed');
  assert.ok(ran(w, /^git -c credential\.helper=!gh auth git-credential push origin v1\.2\.3/).length === 1);
  const at = (p, from = 0) => w.calls.findIndex((c, i) => i >= from && c.includes(p));
  const iMerge = at('pr merge');
  const order = [at('push -u origin'), at('pr create'), at('release-check'), iMerge, at('release-check', iMerge), at('tag -a'), at('push origin v1.2.3')];
  assert.deepEqual([...order].sort((a, b) => a - b), order, 'push, PR, early gate (before the merge), merge, post-merge checks, tag, tag push');
  assert.ok(order.every((i) => i >= 0));
  assert.equal(ctx.state.data.phases.npm.state, 'done');
  assert.equal(ran(w, /--commit/).length, 0, 'no second CI wait for an equivalent tree');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: when the merge commit differs from the verified head, it waits for CI on the merge commit and releases that', async () => {
  const w = world({ trees: { [HEAD]: T('1'), [MERGE]: T('2') } }); const ctx = ctxFor(w);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.deepEqual(ran(w, /tag -a/), [`git tag -a v1.2.3 -m 1.2.3 ${MERGE}`]);
  assert.equal(ran(w, /run list --commit/).length >= 1, true, 'it waited for CI on the unverified tree');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: a different tree whose CI failed is never released', async () => {
  const w = world({ trees: { [HEAD]: T('1'), [MERGE]: T('2') }, ciOnMerge: 'failure' }); const ctx = ctxFor(w);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, false); assert.equal(r.phase, 'verify');
  assert.equal(ran(w, /tag -a/).length, 0);
  assert.equal(ran(w, /release-check/).length, 1, 'only the early gate on the PR head ran; no post-merge gate for a tree whose CI failed');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('checksHead: waits only on positive knowledge that the shown checks are of another commit', () => {
  const A = 'a'.repeat(40), B = 'b'.repeat(40);
  assert.equal(checksHead({ originHead: '', prHeadOid: A, runs: [] }).ready, true, 'branch head unknown: as before');
  assert.equal(checksHead({ originHead: B, prHeadOid: B, runs: [] }).ready, true);
  assert.equal(checksHead({ originHead: B, prHeadOid: undefined, runs: [] }).ready, true);
  assert.equal(checksHead({ originHead: B, prHeadOid: B, runs: [{ headSha: A }, { headSha: B }] }).ready, true);
  const stale = checksHead({ originHead: B, prHeadOid: A, runs: [] });
  assert.equal(stale.ready, false); assert.match(stale.why, /still reports aaaaaaaa/);
  const noRun = checksHead({ originHead: B, prHeadOid: B, runs: [{ headSha: A }] });
  assert.equal(noRun.ready, false); assert.match(noRun.why, /no hosted run has started for bbbbbbbb/);
});

test('flow: failed checks of the head before a push do not stop the run; the same failure on the current head does', async () => {
  const NEW = 'c'.repeat(40);
  // the branch moved to NEW (a fix pushed by hand), the pull request reports the old head for two polls and shows its failed check
  const w = world({ checkState: 'fail', pending: 0, remoteHead: NEW, created: true });
  const inner = w.sh; let views = 0;
  w.sh = (cmd, args, opts) => {
    if (cmd === 'gh' && args[0] === 'pr' && args[1] === 'view' && args[args.length - 1] === 'headRefOid') {
      w.calls.push('gh pr view head');
      if (views++ < 2) return { code: 0, err: '', out: JSON.stringify({ headRefOid: HEAD }) };
      w.checkState = 'pass';
      return { code: 0, err: '', out: JSON.stringify({ headRefOid: NEW }) };
    }
    return inner(cmd, args, opts);
  };
  const ctx = ctxFor(w);
  const r = await runShip(ctx, { allowMissing: ['dependency-currency'] });
  assert.ok(views >= 3, 'it polled again instead of stopping: ' + JSON.stringify(r));
  assert.notEqual(r.phase, 'checks', JSON.stringify(r));
  fs.rmSync(ctx._dir, { recursive: true, force: true });
  // the pull request and the branch agree on the head, and its check failed: stop
  const w2 = world({ checkState: 'fail', pending: 0, remoteHead: HEAD }); const ctx2 = ctxFor(w2);
  const r2 = await runShip(ctx2, { allowMissing: ['dependency-currency'] });
  assert.equal(r2.ok, false); assert.equal(r2.phase, 'checks');
  fs.rmSync(ctx2._dir, { recursive: true, force: true });
});

test('flow: a failing blocking check stops before the merge; nothing is merged, tagged or published', async () => {
  const w = world({ checkState: 'fail', pending: 0 }); const ctx = ctxFor(w);
  const r = await runShip(ctx, { allowMissing: ['dependency-currency'] });
  assert.equal(r.ok, false); assert.equal(r.phase, 'checks');
  assert.match(r.message, /test/);
  assert.equal(ran(w, /pr merge|tag -a|npm/).length, 0);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: a failing blocking check stops at once even while a slow informational job is still running', async () => {
  const w = world({ checkState: 'fail', pending: 0, runList: [{ databaseId: 5, status: 'in_progress', conclusion: null, workflowName: 'ci' }], runJobs: [{ name: 'local-model', status: 'in_progress', startedAt: new Date(0).toISOString() }] });
  const ctx = ctxFor(w);
  const r = await runShip(ctx, { allowMissing: ['dependency-currency'] });
  assert.equal(r.ok, false); assert.equal(r.phase, 'checks');
  assert.ok(w.now < 120000, `it waited ${w.now} ms of virtual time for a job that cannot change the outcome`);
  assert.equal(ran(w, /run (cancel|rerun)/).length, 0);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: a job stuck past the limit is cancelled and re-run, then the flow continues', async () => {
  let listed = 0;
  const w = world({ pending: 3 });
  const base = w.sh;
  w.sh = (cmd, args) => {
    if (cmd === 'gh' && args[0] === 'run' && args[1] === 'list' && args.includes('--branch')) { w.calls.push('gh run list --branch'); return { code: 0, err: '', out: JSON.stringify(listed++ === 0 ? [{ databaseId: 5, status: 'in_progress', conclusion: null, workflowName: 'ci' }] : []) }; }
    if (cmd === 'gh' && args[0] === 'run' && args[1] === 'view' && args.includes('jobs') && args[2] === '5') { w.calls.push('gh run view 5 jobs'); return { code: 0, err: '', out: JSON.stringify({ jobs: [{ name: 'nvim-plugin', status: 'in_progress', startedAt: new Date(w.now - 70 * 60000).toISOString() }] }) }; }
    if (cmd === 'gh' && args[0] === 'run' && args[1] === 'view' && args[2] === '5') { w.calls.push('gh run view 5 status'); return { code: 0, err: '', out: JSON.stringify({ status: 'completed' }) }; }
    return base(cmd, args);
  };
  const ctx = ctxFor(w);
  const r = await runShip(ctx, { allowMissing: ['dependency-currency'] });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(ran(w, /^gh run cancel 5/).length, 1);
  assert.equal(ran(w, /^gh run rerun 5 --failed/).length, 1);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: the release gate failing stops before the tag', async () => {
  const w = world({ releaseCheckCode: 1 }); const ctx = ctxFor(w);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, false); assert.equal(r.phase, 'verify');
  assert.match(r.message, /FAIL/);
  assert.equal(ran(w, /tag -a|push origin v1\.2\.3/).length, 0, 'nothing is tagged or pushed after a failed gate');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: an infrastructure failure of the release workflow is re-run once; a gate failure is not re-run', async () => {
  const infra = world({ releaseRuns: [{ status: 'completed', conclusion: 'failure' }, { status: 'completed', conclusion: 'success' }], runJobs: [{ name: 'gate', conclusion: 'cancelled', steps: [] }] });
  const c1 = ctxFor(infra);
  const r1 = await runShip(c1, {});
  assert.equal(r1.ok, true, JSON.stringify(r1));
  assert.equal(ran(infra, /^gh run rerun 99 --failed/).length, 1);
  const real = world({ releaseRuns: [{ status: 'completed', conclusion: 'failure' }], runJobs: [{ name: 'gate', conclusion: 'failure', steps: [{ name: 'Release gate', conclusion: 'failure' }] }] });
  const c2 = ctxFor(real);
  const r2 = await runShip(c2, {});
  assert.equal(r2.ok, false); assert.equal(r2.phase, 'release');
  assert.equal(ran(real, /^gh run rerun/).length, 0, 'a real gate failure is never retried');
  assert.equal(c2.state.data.phases.npm, undefined, 'npm is not even checked after a failed release');
  fs.rmSync(c1._dir, { recursive: true, force: true }); fs.rmSync(c2._dir, { recursive: true, force: true });
});

test('flow: a version on npm without a provenance attestation fails the run', async () => {
  const w = world({ attested: false }); const ctx = ctxFor(w);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, false); assert.equal(r.phase, 'npm');
  assert.match(r.message, /WITHOUT a provenance attestation/);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: a push the gate refuses names the failed checks, not just the last lines of output', async () => {
  const w = world(); const base = w.sh;
  w.sh = (cmd, args) => (cmd === 'git' && args.includes('push') && !args.includes('v1.2.3') ? { code: 1, out: '', err: 'PASS  Working tree matches\nFAIL  Self-scan precision baseline holds\nSKIP  other\npre-push gate FAILED in 520s\n' } : base(cmd, args));
  const ctx = ctxFor(w);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, false); assert.equal(r.phase, 'push');
  assert.match(r.message, /failed checks: Self-scan precision baseline holds/);
  assert.equal(ran(w, /pr create/).length, 0, 'nothing is opened after a refused push');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: preflight problems stop everything before a single push', async () => {
  const w = world({ branch: 'main' }); const ctx = ctxFor(w);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, false); assert.equal(r.phase, 'preflight');
  assert.equal(ran(w, /push|pr create/).length, 0);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: a dry run stops before the merge', async () => {
  const w = world(); const ctx = ctxFor(w);
  const r = await runShip(ctx, { dryRun: true });
  assert.equal(r.ok, true); assert.equal(r.dryRun, true);
  assert.equal(ran(w, /pr merge|tag -a/).length, 0);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: resuming after the merge never merges or tags the same release twice', async () => {
  const w = world(); const ctx = ctxFor(w);
  ctx.state.data = { phases: {}, branch: 'release/1.2.3', version: '1.2.3', tag: 'v1.2.3', pr: 7, prHead: HEAD, mergeSha: MERGE, releaseSha: HEAD, treeEquivalent: true };
  for (const p of ['preflight', 'push', 'pr', 'checks', 'merge', 'verify', 'tag']) ctx.state.data.phases[p] = { state: 'done' };
  const r = await runShip(ctx, { resume: true });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(ran(w, /pr merge|tag -a|push -u|release-check/).length, 0, 'finished phases are not repeated');
  assert.equal(ctx.state.data.phases.release.state, 'done');
  assert.equal(ctx.state.data.phases.npm.state, 'done');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

// ── a stale FAILED line, the resume command, timings, and the gate's temp directory ─────────────────────────────

const SHIP = fileURLToPath(new URL('../../scripts/ship.mjs', import.meta.url));

test('failed: a resumed run that gets past the failed phase leaves no FAILED line; --status reports it only for a run that ended failed', async () => {
  const w = world({ releaseCheckCode: 1 }); const ctx = ctxFor(w);
  const r1 = await runShip(ctx, {});
  assert.equal(r1.ok, false); assert.equal(r1.phase, 'verify');
  assert.equal(ctx.state.data.failed.phase, 'verify');
  assert.match(statusText(ctx.state), /FAILED in verify: .*\nresume with: node scripts\/ship\.mjs --resume\n/, 'a stopped run reports its failure and how to continue');
  // the gate is fixed and the run is resumed: it passes verify and finishes
  w.releaseCheckCode = 0;
  // while the resumed run is in flight (here, as the gate starts) the old stop is already gone: a run killed mid-way must not look failed
  const base = w.sh; let during = 'unset';
  ctx.sh = w.sh = (cmd, args, opts) => { if (cmd === 'node') during = ctx.state.data.failed; return base(cmd, args, opts); };
  const r2 = await runShip(ctx, { resume: true });
  assert.equal(r2.ok, true, JSON.stringify(r2));
  assert.equal(during, null, 'cleared when the resumed run started');
  assert.equal(ctx.state.data.failed, null, 'the stale failure is gone');
  assert.equal(ctx.state.failure(), null);
  assert.doesNotMatch(statusText(ctx.state), /FAILED/);
  assert.doesNotMatch(outcomeText(ctx.state, r2), /STOPPED|FAILED|resume with/);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('failed: a resumed run clears the old failure when it starts, and a new stop replaces it', async () => {
  const w = world({ releaseCheckCode: 1 }); const ctx = ctxFor(w);
  await runShip(ctx, {});
  assert.equal(ctx.state.data.failed.phase, 'verify');
  // resumed, it fails somewhere else: the record names the NEW stop, not the old one
  const base = w.sh;
  w.releaseCheckCode = 0;
  w.sh = (cmd, args, opts) => (cmd === 'git' && args.includes('push') && args.includes('v1.2.3') ? { code: 1, out: '', err: 'remote refused the tag' } : base(cmd, args, opts));
  ctx.sh = w.sh;
  const r = await runShip(ctx, { resume: true });
  assert.equal(r.ok, false); assert.equal(r.phase, 'tag');
  assert.equal(ctx.state.data.failed.phase, 'tag');
  assert.match(ctx.state.data.failed.message, /pushing the tag failed/);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('failed: failure() ignores a record for a finished run or for a phase that has since completed', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-fail-'));
  const s = new ShipState(path.join(dir, 's.json'));
  s.data = { phases: { verify: { state: 'failed' } }, failed: { phase: 'verify', message: 'x' }, events: [] };
  assert.equal(s.failure().phase, 'verify', 'a run that is stopped on that phase is failed');
  s.data.phases.verify.state = 'done';
  assert.equal(s.failure(), null, 'the phase it names has completed');
  s.data.phases.verify.state = 'failed'; s.data.finished = 1;
  assert.equal(s.failure(), null, 'the run finished');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('--status never resets or rewrites the state (run for real, against a throwaway state directory)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-status-'));
  const file = path.join(dir, 'state.json');
  const failed = { phases: { preflight: { state: 'done', seconds: 3 }, verify: { state: 'failed', seconds: 41 } }, started: 1000, events: [], branch: 'release/9.9.9', failed: { phase: 'verify', message: 'the release gate failed: FAIL  x' }, tmpdir: '/tmp/some dir', tmpdirGiven: true };
  fs.writeFileSync(file, JSON.stringify(failed, null, 1));
  const before = fs.readFileSync(file);
  const run = () => spawnSync(process.execPath, [SHIP, '--status'], { env: { ...process.env, SHIP_STATE_DIR: dir }, encoding: 'utf8', timeout: 60000 });
  const a = run();
  assert.equal(a.status, 0, a.stderr);
  assert.match(a.stdout, /FAILED in verify: the release gate failed/);
  assert.match(a.stdout, /resume with: node scripts\/ship\.mjs --resume --tmpdir '\/tmp\/some dir'/, 'the exact command, with the operator\'s directory quoted');
  assert.match(a.stdout, /TIMINGS preflight=3s verify=41s total=44s/);
  assert.deepEqual(fs.readFileSync(file), before, '--status left the state file byte for byte as it was');
  // a run that has since finished prints no FAILED line, and is still not rewritten
  const finished = { ...failed, finished: 5000, failed: null };
  fs.writeFileSync(file, JSON.stringify(finished, null, 1));
  const before2 = fs.readFileSync(file);
  const b = run();
  assert.equal(b.status, 0, b.stderr);
  assert.doesNotMatch(b.stdout, /FAILED|resume with/);
  assert.deepEqual(fs.readFileSync(file), before2);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('resume command: exact, quoted, and it carries a dry run and an operator-chosen temp directory but not a generated one', () => {
  assert.equal(resumeCommand({}), 'node scripts/ship.mjs --resume');
  assert.equal(resumeCommand({ dryRun: true }), 'node scripts/ship.mjs --resume --dry-run');
  assert.equal(resumeCommand({ tmpdir: '/var/t/gate', tmpdirGiven: true }), 'node scripts/ship.mjs --resume --tmpdir /var/t/gate');
  assert.equal(resumeCommand({ tmpdir: "/tmp/it's here", tmpdirGiven: true }), "node scripts/ship.mjs --resume --tmpdir '/tmp/it'\\''s here'");
  assert.equal(resumeCommand({ tmpdir: '/tmp/ship-tmp-abc123', tmpdirGiven: false }), 'node scripts/ship.mjs --resume', 'a fresh directory is made again on resume');
});

test('stopping prints the exact resume command and the phase timings', async () => {
  const w = world({ releaseCheckCode: 1 }); const ctx = ctxFor(w);
  const base = w.sh;
  ctx.sh = w.sh = (cmd, args, opts) => { if (cmd === 'node') w.now += 7000; return base(cmd, args, opts); };
  const r = await runShip(ctx, { tmpdir: '/var/t/gate' });
  assert.equal(r.ok, false);
  const text = outcomeText(ctx.state, r, { now: w.now });
  assert.match(text, /STOPPED in verify: the early release gate failed before the merge/, 'a failing gate now stops BEFORE the merge');
  assert.match(text, /resume with: node scripts\/ship\.mjs --resume --tmpdir \/var\/t\/gate\n/);
  assert.match(text, /\nTIMINGS preflight=\d+s .*checks=\d+s .*total=\d+s\n/);
  assert.equal(ran(w, /pr merge/).length, 0, 'nothing is merged when the early gate fails');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('timings: one line of per-phase seconds in phase order, summed; a run with no finished phase says so', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-time-'));
  let t = 0;
  const s = new ShipState(path.join(dir, 's.json'), () => t);
  assert.equal(s.timingsLine(), 'TIMINGS (no phase finished) total=0s');
  s.begin('checks'); t += 12000; s.finish('checks', true);       // recorded out of order on purpose
  s.begin('push'); t += 5000; s.finish('push', true);
  s.begin('verify'); t += 30000; s.finish('verify', false, 'gate failed');   // a failed phase still has its seconds
  assert.equal(s.timingsLine(), 'TIMINGS push=5s checks=12s verify=30s total=47s');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('tmpdir: unless one is named, the release gate gets a fresh empty directory from the context, which is removed after a successful release', async () => {
  const w = world(); const ctx = ctxFor(w);
  const made = [], removed = [];
  ctx.makeTmpdir = () => { const d = `/tmp/ship-tmp-fake${made.length}`; made.push(d); return d; };
  ctx.removeTmpdir = (d) => removed.push(d);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.deepEqual(made, ['/tmp/ship-tmp-fake0'], 'one directory, made when the gate runs');
  assert.deepEqual([w.gateEnv.TMPDIR, w.gateEnv.TMP, w.gateEnv.TEMP], ['/tmp/ship-tmp-fake0', '/tmp/ship-tmp-fake0', '/tmp/ship-tmp-fake0']);
  assert.equal(ctx.state.data.tmpdir, '/tmp/ship-tmp-fake0'); assert.equal(ctx.state.data.tmpdirGiven, false);
  assert.deepEqual(removed, ['/tmp/ship-tmp-fake0']);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('tmpdir: a named directory is used as given, nothing is made, and nothing is removed', async () => {
  const w = world(); const ctx = ctxFor(w);
  let made = 0; const removed = [];
  ctx.makeTmpdir = () => { made++; return '/tmp/unused'; };
  ctx.removeTmpdir = (d) => removed.push(d);
  const r = await runShip(ctx, { tmpdir: '/var/t/mine' });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(made, 0); assert.deepEqual(removed, []);
  assert.equal(w.gateEnv.TMPDIR, '/var/t/mine');
  assert.equal(ctx.state.data.tmpdirGiven, true);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('tmpdir: after a stop the generated directory is kept for inspection', async () => {
  const w = world({ releaseCheckCode: 1 }); const ctx = ctxFor(w);
  const removed = [];
  ctx.makeTmpdir = () => '/tmp/ship-tmp-kept'; ctx.removeTmpdir = (d) => removed.push(d);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, false);
  assert.deepEqual(removed, []);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('tmpdir: prepareTmpdir makes a new empty directory inside the OS temp folder each time; removeFreshTmpdir removes only those', () => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ship-base-')));
  const a = prepareTmpdir(undefined, { base }), b = prepareTmpdir(undefined, { base });
  assert.equal(a.created, true); assert.notEqual(a.dir, b.dir);
  assert.equal(path.dirname(a.dir), base); assert.match(path.basename(a.dir), /^ship-tmp-/);
  assert.deepEqual(fs.readdirSync(a.dir), [], 'empty');
  // a named directory: created when missing, existing contents left alone
  const named = path.join(base, 'named', 'deep');
  assert.deepEqual(prepareTmpdir(named, { base }), { dir: named, created: false });
  fs.writeFileSync(path.join(named, 'keep.txt'), 'x');
  prepareTmpdir(named, { base });
  assert.equal(fs.readFileSync(path.join(named, 'keep.txt'), 'utf8'), 'x', 'never emptied');
  // removal
  fs.writeFileSync(path.join(a.dir, 'junk'), 'x');
  assert.equal(removeFreshTmpdir(a.dir, { base }), true); assert.equal(fs.existsSync(a.dir), false);
  assert.equal(removeFreshTmpdir(named, { base }), false, 'not a generated name');
  const plain = path.join(base, 'somebody-elses'); fs.mkdirSync(plain);
  assert.equal(removeFreshTmpdir(plain, { base }), false, 'directly inside the temp folder but not made by prepareTmpdir');
  assert.equal(fs.existsSync(plain), true);
  const elsewhere = path.join(base, 'named', 'ship-tmp-nested'); fs.mkdirSync(elsewhere);
  assert.equal(removeFreshTmpdir(elsewhere, { base }), false, 'not directly inside the temp folder');
  const target = path.join(base, 'target'); fs.mkdirSync(target); fs.writeFileSync(path.join(target, 'precious'), 'x');
  const link = path.join(base, 'ship-tmp-link'); fs.symlinkSync(target, link);
  assert.equal(removeFreshTmpdir(link, { base }), false, 'a symlink is never followed');
  assert.equal(fs.existsSync(path.join(target, 'precious')), true);
  assert.equal(removeFreshTmpdir('', { base }), false);
  assert.equal(fs.existsSync(named), true);
  fs.rmSync(base, { recursive: true, force: true });
});

test('[REL-003.AC03] flow: hosted CI attestation of the remote closure prerequisites is printed as evidence and never fails a published release', async () => {
  const w = world(); const ctx = ctxFor(w); const lines = []; ctx.log = (l) => lines.push(l);
  const r = await runShip(ctx, { maxRetries: 2 });
  assert.equal(r.ok, true, 'a missing attestation does not fail the release');
  const text = lines.join('\n');
  assert.match(text, /hosted CI attestation of the remote closure prerequisites \(informational; it does not gate or undo this release\): NOT all attested/);
  assert.match(text, /NOT attested remote-nixos-host \[job-missing\]/);
  assert.equal(ctx.state.data.remoteAttestation.attested.length, 0);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
  // and when asking for it blows up, the release still succeeds
  const w2 = world(); const inner = w2.sh;
  w2.sh = (cmd, args, o) => { if (cmd === 'gh' && args[0] === 'api') throw new Error('network down'); return inner(cmd, args, o); };
  const ctx2 = ctxFor(w2); const lines2 = []; ctx2.log = (l) => lines2.push(l);
  const r2 = await runShip(ctx2, { maxRetries: 2 });
  assert.equal(r2.ok, true);
  assert.match(lines2.join('\n'), /bad-response|informational only/);
  fs.rmSync(ctx2._dir, { recursive: true, force: true });
});

test('background gate: a recorded failure stops the push at once; a pass or no record lets it proceed', async () => {
  assert.deepEqual(parseWarm('noise\n{"state":"failed","failed":["Full test suite passes"]}\n').failed, ['Full test suite passes']);
  assert.equal(parseWarm('Release gate passed\n'), null, 'unreadable output is no information, not a pass');
  assert.equal(parseWarm('{"state":"mystery"}'), null);

  const w = world({ warmOut: '{"state":"failed","failed":["Self-scan precision baseline holds"]}\n' }); const ctx = ctxFor(w);
  const r = await runShip(ctx, { maxRetries: 2 });
  assert.equal(r.ok, false); assert.equal(r.phase, 'push');
  assert.match(r.message, /background gate already failed.*Self-scan precision/);
  assert.equal(ran(w, /^git .*push -u origin/).length, 0, 'nothing was pushed');
  fs.rmSync(ctx._dir, { recursive: true, force: true });

  for (const warmOut of ['{"state":"passed"}\n', '{"state":"none"}\n', '']) {
    const w2 = world({ warmOut }); const c2 = ctxFor(w2);
    const r2 = await runShip(c2, { maxRetries: 2 });
    assert.equal(r2.ok, true, `${warmOut || '(empty)'}: ${JSON.stringify(r2)}`);
    assert.equal(ran(w2, /^git .*push -u origin/).length, 1);
    fs.rmSync(c2._dir, { recursive: true, force: true });
  }
});

// ── the local release gate does not repeat what the pre-push gate proved for the identical tree ─────────────────

test('verify args: the whole gate unless the tree is equivalent AND the pre-push gate passed for exactly that head', () => {
  const allIds = plannedCheckIds();
  const full = (x) => verifyArgs({ allIds, ...x }).args.length === 0;
  assert.ok(full({ treeEquivalent: false, prePushPassed: 'h', prHead: 'h' }), 'a different tree was never verified');
  assert.ok(full({ treeEquivalent: true, prePushPassed: undefined, prHead: 'h' }), 'no recorded pass: nothing is assumed');
  assert.ok(full({ treeEquivalent: true, prePushPassed: 'other', prHead: 'h' }), 'a pass for another commit says nothing about this one');
  const reduced = verifyArgs({ allIds, treeEquivalent: true, prePushPassed: 'h', prHead: 'h' });
  assert.equal(reduced.args[0], '--only');
  const ids = reduced.args[1].split(',');
  for (const skipped of PROVEN_BY_PRE_PUSH) assert.ok(!ids.includes(skipped), `${skipped} is proven by the pre-push gate and omitted`);
  for (const kept of ['changelog-entry', 'dependency-currency', 'remote-ci-green', 'version-consistency', 'scorecard-freshness', 'release-closure-gate', 'working-tree-clean', 'head-pushed']) assert.ok(ids.includes(kept), `${kept} still runs locally`);
});

test('verify args: every omitted id is a real release check, and nothing the publish needs is omitted', () => {
  const known = new Set(CHECKS.map((c) => c.id));
  for (const id of PROVEN_BY_PRE_PUSH) assert.ok(known.has(id), `${id} is a release-check id`);
  for (const id of ['changelog-entry', 'dependency-currency', 'remote-ci-green', 'release-closure-gate', 'ttff-gate', 'memory-gate']) assert.ok(!PROVEN_BY_PRE_PUSH.includes(id), `${id} must keep running`);
});

test('flow: with a recorded pre-push pass for the released head the local gate runs only the unproven checks; without one it runs the whole gate', async () => {
  const w = world({ prePushOut: 'PASS  Full test suite passes\n\npre-push gate PASSED in 900s (tier fast) — verified: x\n' }); const ctx = ctxFor(w);
  const r = await runShip(ctx, { maxRetries: 2 });
  assert.equal(r.ok, true, JSON.stringify(r));
  const gate = ran(w, /^node scripts\/release-check\.mjs/);
  assert.equal(gate.length, 2, 'the early gate, then the post-merge checks');
  assert.match(gate[0], /--only /);
  assert.doesNotMatch(gate[0], /test-suite|corpus-gate|protection-verdict-gate|head-pushed/);
  assert.match(gate[0], /changelog-entry/);
  assert.match(gate[1], /--only head-pushed,remote-ci-green$/);
  fs.rmSync(ctx._dir, { recursive: true, force: true });

  const w2 = world(); const ctx2 = ctxFor(w2);
  const r2 = await runShip(ctx2, { maxRetries: 2 });
  assert.equal(r2.ok, true, JSON.stringify(r2));
  const gate2 = ran(w2, /^node scripts\/release-check\.mjs/);
  assert.equal(gate2.length, 2);
  assert.match(gate2[0], /protection-verdict-gate/, 'no evidence of a gated push: the checks the pre-push gate would have proven are run too');
  assert.doesNotMatch(gate2[0], /test-suite|corpus-gate|self-scan-gate/, 'the hosted-covered checks are never run twice');
  fs.rmSync(ctx2._dir, { recursive: true, force: true });
});

// ── the early release gate and the dependency preflight ─────────────────────────────────────────────────────────────────────────────

import { earlyGateArgs, lateGateArgs, CI_COVERED, AFTER_MERGE_ONLY } from '../../scripts/ship/lib.mjs';

test('preflight: a dependency advisory stops the run before anything is pushed, with the check named', async () => {
  const w = world({ depCode: 1 }); const ctx = ctxFor(w);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, false); assert.equal(r.phase, 'preflight');
  assert.match(r.message, /dependency currency fails/);
  assert.equal(ran(w, /push -u origin|pr create/).length, 0, 'nothing was pushed');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('earlyGateArgs: omits the hosted-covered and post-merge checks always, and the pre-push-proven ones only with a recorded pass for this head', () => {
  const all = plannedCheckIds();
  const none = earlyGateArgs({ allIds: all, prePushPassed: null, prHead: 'h' });
  for (const id of [...CI_COVERED, ...AFTER_MERGE_ONLY]) assert.ok(!none.ids.includes(id), `${id} is not run early`);
  assert.ok(none.ids.includes('release-closure-gate') && none.ids.includes('changelog-entry'), 'the closure and the publish blockers are the point of the early gate');
  const proven = earlyGateArgs({ allIds: all, prePushPassed: 'h', prHead: 'h' });
  assert.ok(none.ids.length > proven.ids.length && !proven.ids.includes('protection-verdict-gate'));
  const other = earlyGateArgs({ allIds: all, prePushPassed: 'other', prHead: 'h' });
  assert.deepEqual(other.ids, none.ids, 'a pass recorded for another head proves nothing about this one');
  for (const id of CI_COVERED) assert.ok(all.includes(id), `${id} is a release-check id`);
});

test('lateGateArgs: only for the same commit with an equal tree; anything else falls back to the earlier, larger gate', () => {
  const all = plannedCheckIds();
  assert.deepEqual(lateGateArgs({ allIds: all, earlyPassedFor: 'a', releaseSha: 'a', treeEquivalent: true }).args, ['--only', 'head-pushed,remote-ci-green']);
  assert.equal(lateGateArgs({ allIds: all, earlyPassedFor: 'a', releaseSha: 'b', treeEquivalent: true }), null, 'the early pass was for another commit');
  assert.equal(lateGateArgs({ allIds: all, earlyPassedFor: 'a', releaseSha: 'a', treeEquivalent: false }), null, 'a different tree was never verified');
  assert.equal(lateGateArgs({ allIds: all, earlyPassedFor: null, releaseSha: 'a', treeEquivalent: true }), null, 'no early pass recorded');
});

test('CI_COVERED matches what the pull-request workflow really runs: every id has a hosted counterpart', () => {
  const ci = fs.readFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), '..', '..', '.github', 'workflows', 'ci.yml'), 'utf8');
  // the bench gates run in two side-by-side jobs (bench-gates and bench-gates-b): the hosted set is the union of what they name
  const lists = [...ci.slice(ci.indexOf('bench-gates:')).matchAll(/--only ([a-z,-]+)/g)].map((x) => x[1]);
  assert.ok(lists.length >= 2, 'the bench-gates jobs name their checks');
  const hosted = new Set(lists.flatMap((l) => l.split(',')));
  for (const id of CI_COVERED.filter((x) => x !== 'test-suite' && x !== 'corpus-gate')) assert.ok(hosted.has(id), `${id} runs in the hosted bench-gates job`);
  assert.match(ci, /npm run bench:cve-replay:check/, 'the corpus job exists');
  assert.match(ci, /test-shard/, 'the sharded suite exists');
});

test('an early gate that fails stops the run before the merge, and a pass is recorded only for the head it ran on', async () => {
  const w = world({ releaseCheckCode: 1 }); const ctx = ctxFor(w);
  const r = await runShip(ctx, {});
  assert.equal(r.ok, false); assert.equal(r.phase, 'verify');
  assert.equal(ctx.state.data.earlyPassedFor, undefined);
  assert.equal(ran(w, /pr merge/).length, 0);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('flow: the PR head is the commit on origin, not a stale value the API still reports right after the push', async () => {
  const STALE = 'c'.repeat(40);
  const w = world({ remoteHead: null, prHeadOid: STALE }); const ctx = ctxFor(w);
  // after the push the branch on origin is HEAD; the pull request API still says the previous head
  const sh = w.sh; let pushed = false;
  w.sh = (cmd, args, opts) => { if (cmd === 'git' && args.includes('push') && args.includes('-u')) pushed = true; if (cmd === 'git' && args[0] === 'ls-remote' && pushed) return { code: 0, out: `${HEAD}\trefs/heads/x\n`, err: '' }; return sh(cmd, args, opts); };
  ctx.sh = w.sh;
  const r = await runShip(ctx, { maxRetries: 2 });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(ctx.state.data.earlyPassedFor, HEAD, 'the early gate is recorded for the commit it really ran on');
});

test('flow: a registry that is slow to show the version leaves the release shipped with the npm check PENDING, and --resume completes it', async () => {
  const w = world({ npmAfter: 1000 }); const ctx = ctxFor(w);
  const r = await runShip(ctx, { maxRetries: 2, npmSoftSeconds: 30 });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(ctx.state.data.npmPending, true);
  assert.match(ctx.state.data.phases.npm.detail, /^PENDING/);
  assert.match(outcomeText(ctx.state, r), /NOT YET VERIFIED/);
  w.npmAfter = w.npmCalls + 1;
  const again = await runShip(ctx, { maxRetries: 2, resume: true });
  assert.equal(again.ok, true, JSON.stringify(again));
  assert.equal(ctx.state.data.npmPending, false);
  assert.match(ctx.state.data.phases.npm.detail, /is on npm/);
  assert.doesNotMatch(outcomeText(ctx.state, again), /NOT YET VERIFIED/);
});

test('backfill: a created page never takes the Latest badge from the newest release', async () => {
  const { spawnSync } = await import('node:child_process');
  const here = path.dirname(new URL(import.meta.url).pathname);
  const r = spawnSync(process.execPath, [path.join(here, '../../scripts/backfill-github-releases.mjs'), 'v0.192.0'], { encoding: 'utf8' });
  assert.match(r.stdout, /--latest=false/, r.stdout + r.stderr);
});

test('release-only: main is allowed (and a feature branch is not); a generated file that records another version is named before anything is pushed', () => {
  const good = { version: '1.2.4', files: { 'README.md': 'v1.2.4' }, changelog: '## 1.2.4 - x', npmLatest: '1.2.3', branch: 'main', dirty: 0 };
  assert.match(preflightProblems(good).join(), /not main/, 'a normal ship still refuses main');
  assert.deepEqual(preflightProblems({ ...good, releaseOnly: true }), []);
  assert.match(preflightProblems({ ...good, releaseOnly: true, branch: 'feat/x' }).join(), /release-only releases main/);
  const files = { 'docs/examples/language/captured.json': { engineVersion: '1.2.3' }, 'docs/engineering-excellence/inventory.json': { facts: { version: '1.2.4' } }, 'docs/scorecard.json': { provenance: { engineVersion: '1.2.4' } } };
  const readFile = (p) => { if (!(p in files)) throw new Error('missing'); return JSON.stringify(files[p]); };
  const stale = staleVersionArtifacts({ version: '1.2.4', readFile });
  assert.equal(stale.length, 1);
  assert.match(stale[0], /captured\.json records 1\.2\.3, not 1\.2\.4/);
  assert.deepEqual(staleVersionArtifacts({ version: '1.2.4', readFile: () => { throw new Error('missing'); } }), [], 'a file that is not in this checkout is not a problem');
});

// 0.195.6: by default the push does not wait for the background gate. It pushes under the gate's hosted tier (the in-process guards), the
// pull request's blocking checks gate the merge, and a background failure recorded meanwhile stops the run before the merge.
test('flow: by default the push does not await the background gate, pushes under the hosted tier, and a hosted-tier pass is not recorded as a pre-push pass', async () => {
  const w = world({ warmOut: '{"state":"running"}\n' }); const ctx = ctxFor(w);
  w.prePushOut = 'pre-push gate PASSED in 3s (tier hosted) — verified: worktree-matches-push, push-blast-radius, bundle-integrity, package-contents.\n';
  const orig = w.sh; let pushEnv = null;
  ctx.sh = (cmd, args, opts) => { if (cmd === 'git' && args.includes('push') && args.includes('-u')) pushEnv = (opts && opts.env) || {}; return orig(cmd, args, opts); };
  const r = await runShipDefault(ctx, { maxRetries: 2 });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.ok(ran(w, /gate-warm\.mjs --status --json/).length >= 1, 'the warm state is read');
  assert.equal(ran(w, /gate-warm\.mjs --wait/).length, 0, 'and never awaited');
  assert.equal(pushEnv && pushEnv.AGENTIC_SECURITY_PUSH_GATE, 'hosted', 'the push tells the hook to run the hosted tier');
  assert.equal(ctx.state.data.prePushPassed, undefined, 'a hosted-tier pass proves nothing about the suites, so it is not recorded');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('a background gate failure recorded while the hosted checks ran stops the default run before the merge', async () => {
  const w = world({ warmOut: '{"state":"running"}\n' }); const ctx = ctxFor(w);
  const orig = w.sh; let reads = 0;
  ctx.sh = (cmd, args, opts) => {
    if (cmd === 'node' && args[0] === 'scripts/gate-warm.mjs') { reads += 1; return { code: 0, out: reads === 1 ? '{"state":"running"}\n' : '{"state":"failed","failed":["Self-scan precision baseline holds"]}\n', err: '' }; }
    return orig(cmd, args, opts);
  };
  const r = await runShipDefault(ctx, { maxRetries: 2 });
  assert.equal(r.ok, false);
  assert.equal(ran(w, /^git .*push -u origin/).length, 1, 'the push went ahead (the failure was not known yet)');
  assert.equal(ran(w, /pr merge/).length, 0, 'nothing is merged');
  assert.equal(ran(w, /tag -a/).length, 0, 'nothing is tagged');
  assert.match(ctx.state.data.failed && ctx.state.data.failed.phase, /merge/);
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

test('--local-gate keeps the previous push: the background gate is awaited and the hook runs its default tier', async () => {
  const w = world({ warmOut: '{"state":"passed"}\n' }); const ctx = ctxFor(w);
  const orig = w.sh; let pushEnv = null;
  ctx.sh = (cmd, args, opts) => { if (cmd === 'git' && args.includes('push') && args.includes('-u')) pushEnv = (opts && opts.env) || {}; return orig(cmd, args, opts); };
  const r = await runShip(ctx, { maxRetries: 2 });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.ok(ran(w, /gate-warm\.mjs --wait --json/).length >= 1, 'awaited');
  assert.equal(pushEnv && pushEnv.AGENTIC_SECURITY_PUSH_GATE, undefined, 'no tier override');
  fs.rmSync(ctx._dir, { recursive: true, force: true });
});

// GA gap closure review: a scorecard that does not name the released tree used to surface only at verify, after the merge, leaving main
// merged and unreleasable. Preflight now applies the same identity rule before anything is pushed, and refuses a branch main has moved past.
import { scorecardPreflight } from '../../scripts/ship/lib.mjs';
const finalized = { provenance: { commit: 'f'.repeat(40), worktreeClean: true, engineVersion: '1.2.3' }, measurement: { cleanMeasurement: true, engineVersion: '1.2.3' } };

test('preflight: a finalized scorecard on a branch that contains main passes', () => {
  assert.deepEqual(scorecardPreflight({ scorecard: finalized, version: '1.2.3', changedSince: ['docs/scorecard.json'], mainIsAncestor: true }), []);
});

test('preflight: a source commit after finalize is named before the push', () => {
  const p = scorecardPreflight({ scorecard: finalized, version: '1.2.3', changedSince: ['scanner/src/engine.js'], mainIsAncestor: true });
  assert.equal(p.length, 1);
  assert.match(p[0], /scanner\/src\/engine\.js.*scorecard:finalize/);
});

test('preflight: a dirty measurement is refused before the push', () => {
  const dirty = { ...finalized, provenance: { ...finalized.provenance, worktreeClean: false }, measurement: { cleanMeasurement: false, engineVersion: '1.2.3' } };
  assert.match(scorecardPreflight({ scorecard: dirty, version: '1.2.3', changedSince: [], mainIsAncestor: true }).join(), /dirty/);
});

test('preflight: a branch main has moved past is refused, because the merge would release a tree the scorecard did not measure', () => {
  const p = scorecardPreflight({ scorecard: finalized, version: '1.2.3', changedSince: [], mainIsAncestor: false });
  assert.equal(p.length, 1);
  assert.match(p[0], /merge origin\/main/);
});

test('preflight: no scorecard in this checkout is left to the release check', () => {
  assert.deepEqual(scorecardPreflight({ scorecard: null, version: '1.2.3', changedSince: null, mainIsAncestor: true }), []);
});

test('flow: a scorecard measured on a dirty tree stops ship at preflight, before anything is pushed', async () => {
  const w = world(); const ctx = ctxFor(w);
  const read = ctx.readFile;
  const dirty = { provenance: { commit: HEAD, worktreeClean: false, engineVersion: '1.2.3' }, measurement: { cleanMeasurement: false, engineVersion: '1.2.3' } };
  ctx.readFile = (p) => (p === 'docs/scorecard.json' ? JSON.stringify(dirty) : read(p));
  const r = await runShipDefault(ctx, { maxRetries: 2 });
  assert.equal(r.ok, false); assert.equal(r.phase, 'preflight');
  assert.equal(ran(w, /push/).length, 0, 'nothing was pushed');
});

// Round 7: the warm gate that starts after every commit runs many short git commands and holds `.git/index.lock` for moments at a time;
// `verify`'s detached checkout lost that race three times in two days. A git call that fails on the lock is retried, bounded; any other
// failure is thrown at once.
test('retryOnIndexLock: a lock failure is retried until it clears, a different failure is not retried, and the bound is honoured', async () => {
  const { isIndexLockError, retryOnIndexLock } = await import('../../scripts/ship/lib.mjs');
  assert.equal(isIndexLockError("fatal: Unable to create '/r/.git/index.lock': File exists."), true);
  assert.equal(isIndexLockError('error: pathspec did not match'), false);
  let calls = 0; const slept = [];
  const out = retryOnIndexLock(() => { calls++; if (calls < 3) throw new Error("git checkout: fatal: Unable to create '/r/.git/index.lock': File exists."); return 'ok'; }, { attempts: 10, waitMs: 7, sleep: (ms) => slept.push(ms) });
  assert.equal(out, 'ok'); assert.equal(calls, 3); assert.deepEqual(slept, [7, 7]);
  assert.throws(() => retryOnIndexLock(() => { throw new Error('git checkout: error: pathspec x'); }, { attempts: 10, waitMs: 1, sleep: () => {} }), /pathspec/);
  let n = 0;
  assert.throws(() => retryOnIndexLock(() => { n++; throw new Error("fatal: Unable to create '.git/index.lock': File exists."); }, { attempts: 4, waitMs: 1, sleep: () => {} }), /index\.lock/);
  assert.equal(n, 4);
});
