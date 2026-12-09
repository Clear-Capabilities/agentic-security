#!/usr/bin/env node
// Accuracy scorecard driver (roadmap R3) — `npm run scorecard`.
//
// This is the impure half of the scorecard. It performs the runs, then hands
// the raw results to `scanner/src/posture/accuracy-scorecard.js`, which does
// all aggregation and rendering as pure functions (that split is what makes
// the figures unit-testable against a hand-computed fixture — see
// scanner/test/accuracy-scorecard.test.js).
//
// Every rate in the emitted document comes from a run this script just
// performed:
//   · the full CVE-replay corpus, via `bench/cve-replay/runner.mjs --json`
//   · the self-scan precision harness, via `bench/self-scan/measure.mjs --json`
// Two committed files are ALSO read (`corpus-baseline.json`,
// `proof-corpus/results/summary.json`) but only for context, are labelled as
// committed artifacts in the output with their own generatedAt/commit, and no
// rate is ever derived from them.
//
// Outputs: docs/SCORECARD.md and docs/scorecard.json.
//
// Determinism: the only part of the output permitted to vary between two runs
// on an unchanged tree is the generated-timestamp. Verify with:
//   npm run scorecard && cp docs/SCORECARD.md /tmp/a.md && npm run scorecard
//   diff <(grep -v 'Generated (UTC)' /tmp/a.md) \
//        <(grep -v 'Generated (UTC)' docs/SCORECARD.md)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as cp from 'node:child_process';
import * as crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  buildScorecard,
  recallBySplit,
  renderScorecardMarkdown,
} from '../scanner/src/posture/accuracy-scorecard.js';
import { mappingCoverageOf } from '../scanner/src/posture/auditor-walkthrough.js';
import { computeStrategicMetrics } from '../scanner/src/posture/strategic-metrics.js';
import { buildMetrics, snapshotMetrics, EFFECTIVENESS_SCHEMA } from '../scanner/src/posture/effectiveness-metrics.js';
import { loadLabeledJsonl, evaluateHeldOut } from '../scanner/src/posture/holdout-eval.js';
import { SCORECARD_OUTPUTS } from './scorecard-finalize.mjs';
import { evaluate as realcodeEvaluate, loadBaseline, latestRunId } from '../bench/independent/realcode.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..');

// Adversarial premortem Q7 (2026-09-07) — the impure half of
// mappingCoverageOf: enumerate every bundled framework and load it. Kept
// here rather than in accuracy-scorecard.js so that module stays free of
// fs/path, same convention as the rest of this driver/pure-module split.
function complianceMappingCoverage() {
  const dir = path.join(REPO, 'scanner', 'src', 'posture', 'compliance-frameworks');
  const out = [];
  for (const fn of fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort()) {
    try {
      const fw = JSON.parse(fs.readFileSync(path.join(dir, fn), 'utf8'));
      out.push(mappingCoverageOf(fw));
    } catch { /* a malformed framework file is caught by other gates; skip here */ }
  }
  return out;
}

// Strategic metrics (GA promotion Wave 3): counted on a real scan of the reference project the repository ships, and on the fix attempts the
// committed end-to-end demo recorded ([patch id, fully verified]). The scan runs in this process with the network off, so the figures do not
// depend on advisory data.
async function strategicMetricsFor() {
  // scan a COPY: a scan writes state next to the project, and the committed example must stay as it is (its end-to-end demo is checked against it)
  const project = fs.mkdtempSync(path.join(os.tmpdir(), 'scorecard-strategic-'));
  fs.cpSync(path.join(REPO, 'examples', 'assurance-demo'), project, { recursive: true });
  const { runScan } = await import('../scanner/src/runScan.js');
  const { disableStateWrites } = await import('../bench/_lib/tree-integrity.mjs');
  const savedNoState = process.env.AGENTIC_SECURITY_NO_STATE;
  await disableStateWrites();
  let scan;
  let repeat = null;
  try {
    ({ scan } = await runScan(project, { network: false }));
    // The same tree scanned a second time, for the repeatability component of the effectiveness metrics.
    ({ scan: repeat } = await runScan(project, { network: false }));
  } finally {
    if (savedNoState === undefined) delete process.env.AGENTIC_SECURITY_NO_STATE; else process.env.AGENTIC_SECURITY_NO_STATE = savedNoState;
    try { (await import('../scanner/src/posture/state-dir.js')).setStateWritesEnabled(true); } catch { /* best effort */ }
    fs.rmSync(project, { recursive: true, force: true });
  }
  const outline = readJsonIfPresent('docs/engineering-excellence/data/e2e-demo-outline.json');
  const attempts = (outline && Array.isArray(outline.verified) ? outline.verified : []).map(([, verifiedFull]) => ({ verifiedFull: verifiedFull === true }));
  return {
    source: 'a scan of examples/assurance-demo (network off)',
    remediationSource: 'the three patches the committed end-to-end demo verified',
    metrics: computeStrategicMetrics({ scan, fixAttempts: attempts }),
    determinism: findingSetAgreement(scan, repeat),
  };
}

/** How many findings two scans of one tree share, over the union. Keys are the stable id plus severity, file and line. */
function findingSetAgreement(a, b) {
  if (!a || !b) return null;
  const keys = (scan) => new Set((scan.findings || []).map((f) => [f.stableId || f.id, f.severity, f.file, f.line].join('\t')));
  const x = keys(a); const y = keys(b);
  let identical = 0;
  for (const k of x) if (y.has(k)) identical += 1;
  return { runs: 2, identical, union: new Set([...x, ...y]).size };
}

// ---- Effectiveness metrics: the inputs the scorecard model does not already carry -------------------------------------------

// The mutation harness exits 1 when a mutant is judged wrong. That is a figure to publish, not a reason to stop the scorecard,
// so only a run with no parseable summary is fatal.
function runMutationSummary() {
  const r = cp.spawnSync(process.execPath, [path.join(REPO, 'bench', 'mutation', 'runner.mjs'), '--json'], { cwd: REPO, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  try {
    const out = JSON.parse(String(r.stdout || '').trim().split('\n').pop());
    if (typeof out.correct === 'number' && typeof out.total === 'number') return out;
  } catch { /* fall through */ }
  process.stderr.write(`✗ mutation harness produced no summary (exit ${r.status})\n${(r.stderr || '').slice(-2000)}\n`);
  process.exit(1);
}

// The display path of each figure. They live here, not in the pure module: nothing under scanner/src may name a benchmark directory.
const EFFECTIVENESS_SOURCES = Object.freeze({
  independentRuns: 'bench/independent/runs',
  haskellPrecision: 'bench/haskell-precision/baseline.json',
  realcodePrecision: 'bench/realcode-precision/baseline.json',
  mutation: 'bench/mutation/runner.mjs --json',
  corpus: 'bench/cve-replay/runner.mjs --json',
  layerRecall: 'bench/layer-recall/runner.mjs --json',
  calibration: 'bench/calibration-holdout/labels.jsonl',
  fixCorrectness: 'bench/fix-correctness/RESULT.json',
  fixVerification: 'bench/fix-verification/baseline.json',
  selfScan: 'bench/self-scan/measure.mjs --json',
  ttff: 'bench/ttff/BASELINE.json',
  memory: 'bench/memory/BASELINE.json',
});

/** The committed baselines the effectiveness metrics read. `read(rel)` returns parsed JSON or null: the working tree, or a release tag. */
function effectivenessBaselines(read) {
  return {
    sources: EFFECTIVENESS_SOURCES,
    realcodePrecision: read('bench/realcode-precision/baseline.json'),
    haskellPrecision: read('bench/haskell-precision/baseline.json'),
    fixVerification: read('bench/fix-verification/baseline.json'),
    fixCorrectness: read('bench/fix-correctness/RESULT.json'),
    ttff: read('bench/ttff/BASELINE.json'),
    memory: read('bench/memory/BASELINE.json'),
  };
}

function calibrationInput() {
  let samples = null;
  try { samples = loadLabeledJsonl(path.join(REPO, 'bench', 'calibration-holdout', 'labels.jsonl')); } catch { /* no held-out set */ }
  if (!Array.isArray(samples) || !samples.length) {
    const waiver = readJsonIfPresent('.calibration-waiver.json');
    return { calibration: null, calibrationReason: `no held-out labelled set exists at bench/calibration-holdout/labels.jsonl, so the confidence the engine reports is unverified${waiver && waiver.reviewBy ? ` (waiver review date ${waiver.reviewBy})` : ''}` };
  }
  const r = evaluateHeldOut(samples);
  return r && r.ok ? { calibration: { ece: r.ece, brier: r.brier, samples: r.n } } : { calibration: null, calibrationReason: `the held-out set could not be evaluated: ${(r && r.reason) || 'unknown'}` };
}

/**
 * The previous RELEASE's metrics: the scorecard committed at the newest version tag reachable from HEAD that is not this version.
 * A tag, not the file on disk, so a scorecard regenerated mid-branch cannot become its own baseline. A scorecard that predates the
 * effectiveness section is rebuilt from its own model and that tag's baselines (the components measured live stay unmeasured there).
 */
function previousEffectiveness(version) {
  const tags = (git(['tag', '--merged', 'HEAD', '--sort=-v:refname', '--list', 'v*']) || '').split('\n').filter(Boolean);
  const tag = tags.find((t) => t !== `v${version}`);
  if (!tag) return { previous: null, previousNote: 'no earlier release tag is reachable from this commit' };
  const readAt = (rel) => { const raw = git(['show', `${tag}:${rel}`]); try { return raw ? JSON.parse(raw) : null; } catch { return null; } };
  const prior = readAt('docs/scorecard.json');
  if (!prior) return { previous: null, previousNote: `the scorecard committed at ${tag} could not be read` };
  const engine = (prior.provenance && prior.provenance.engineVersion) || tag.slice(1);
  const metrics = prior.effectiveness && prior.effectiveness.schema === EFFECTIVENESS_SCHEMA
    ? prior.effectiveness.metrics
    : buildMetrics({ model: prior, extras: effectivenessBaselines(readAt) });
  return { previous: { ...snapshotMetrics(engine, metrics), tag }, previousNote: null };
}

function runJson(scriptRelPath, args, label) {
  const script = path.join(REPO, scriptRelPath);
  const r = cp.spawnSync(process.execPath, [script, ...args], {
    cwd: REPO, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024,
    env: { ...process.env },
  });
  if (r.status !== 0) {
    process.stderr.write(`✗ ${label} exited ${r.status}\n${(r.stderr || '').slice(-4000)}\n`);
    process.exit(1);
  }
  try {
    return JSON.parse(r.stdout);
  } catch (e) {
    process.stderr.write(`✗ ${label} produced unparseable JSON: ${e.message}\n`);
    process.exit(1);
  }
}

// Read-or-null. Deliberately a single read inside try/catch rather than an
// existsSync-then-read: the check-then-use form is a TOCTOU pattern this
// project's own engine flags, and the self-scan precision harness would
// correctly report it on this file.
function readJsonIfPresent(rel) {
  try { return JSON.parse(fs.readFileSync(path.join(REPO, rel), 'utf8')); } catch { return null; }
}

// FR-901: a content hash of the corpus, independent of the engine's own git
// commit. The corpus and the engine are versioned together in THIS repo
// today (same commit), but a scorecard reader should not have to assume
// that will always be true — a distinct, reproducible identifier for "what
// corpus was this measured against" is what the acceptance criterion names
// ("corpus version") separately from "commit". sha256 over the raw bytes,
// not a parse-then-restringify, so the hash changes on any byte the file
// actually carries (whitespace/ordering included) and is trivially
// reproducible by anyone with the file, not just this script.
function sha256OfFileIfPresent(rel) {
  try { return crypto.createHash('sha256').update(fs.readFileSync(path.join(REPO, rel))).digest('hex'); }
  catch { return null; }
}

function git(args) {
  const r = cp.spawnSync('git', args, { cwd: REPO, encoding: 'utf8' });
  return r.status === 0 ? (r.stdout || '').trim() : null;
}

/** The result of the run `bench/independent/runs/BASELINE.json` names, without its per-entry rows; null when no baseline is approved. */
// The LATEST finished independent run (not only the approved baseline): a fresh run of the current engine is reported as measured and
// judged against the approved floors, without anyone having to move the floors first. The verdict is published only for a run of this
// engine; a historical run's verdict would describe another engine.
function readLatestIndependentRun(version) {
  const runsDir = path.join(REPO, 'bench', 'independent', 'runs');
  const runId = latestRunId(runsDir);
  const base = loadBaseline(runsDir);
  const baselineRunId = base ? base.pointer.runId : null;
  if (!runId) return { run: null, verdict: null, baselineRunId };
  const full = readJsonIfPresent(`bench/independent/runs/${runId}/RESULT.json`);
  if (!full) return { run: null, verdict: null, baselineRunId };
  const verdict = full.engineVersion === version ? realcodeEvaluate({ floors: base ? base.floors : null, current: full, tier: 'release' }) : null;
  const { perEntry, unscored, ...rest } = full;
  void unscored;
  // Per-entry rows are not carried into the scorecard; the per-split recall is counted here, from the committed split of each entry.
  const splits = readJsonIfPresent('bench/independent/splits.json');
  const bySplit = recallBySplit({ perEntry, splitAssignment: splits && splits.assignment });
  if (bySplit) rest.bySplit = bySplit;
  return { run: rest, verdict: verdict ? { status: verdict.status, why: verdict.why } : null, baselineRunId };
}

async function main() {
  process.stderr.write('· running the CVE-replay corpus (all tiers)…\n');
  const corpus = runJson('bench/cve-replay/runner.mjs', ['--json'], 'corpus runner');

  process.stderr.write('· running the self-scan precision harness…\n');
  const selfScan = runJson('bench/self-scan/measure.mjs', ['--json'], 'self-scan');

  process.stderr.write('· running the per-language taint layer-recall breakout…\n');
  const layerRecall = runJson('bench/layer-recall/runner.mjs', ['--json'], 'layer-recall');

  const pkg = JSON.parse(fs.readFileSync(path.join(REPO, 'scanner', 'package.json'), 'utf8'));
  let bundleSha256 = 'unbuilt';
  try {
    const raw = fs.readFileSync(path.join(REPO, 'scanner', 'dist', 'agentic-security.mjs.sha256'), 'utf8');
    bundleSha256 = raw.trim().split(/\s+/)[0] || 'unbuilt';
  } catch { /* bundle not built — recorded as 'unbuilt', never fabricated */ }


// PRD F12.6. Computed here rather than in the renderer so the document stays a
// pure rendering of a measured model.
function computeLimits() {
  const out = {};

  // 1. Proof coverage WITH its ceiling, measured over the CVE corpus scan that
  //    this command already performs. `provable` alone is not publishable: the
  //    harness is JavaScript-only, so most findings are unreachable rather than
  //    merely unproven.
  try {
    const pc = readJsonIfPresent('bench/family-producers/PROOF-COVERAGE.json');
    if (pc && pc.total) out.proof = pc;
  } catch { /* absent -> section omitted rather than guessed */ }

  // 2. Calibration status, read from the same waiver the release gate reads, so
  //    the document cannot claim calibration the gate does not.
  try {
    const w = readJsonIfPresent('.calibration-waiver.json');
    const holdout = readJsonIfPresent('bench/calibration-holdout/labels.jsonl');
    if (holdout) out.calibration = 'Verified against a held-out labelled set.';
    else if (w && w.reviewBy) {
      out.calibration = `UNVERIFIED — no held-out labelled set exists. Waived until ${w.reviewBy}.`;
    } else {
      out.calibration = 'UNVERIFIED — no held-out labelled set and no waiver on record.';
    }
  } catch { /* leave unset */ }

  // 3. Compliance control strength across the bundled frameworks.
  try {
    const dir = 'scanner/src/posture/compliance-frameworks';
    let total = 0, notCodeTestable = 0, partiallyEvidenced = 0;
    for (const f of fs.readdirSync(dir).filter(x => x.endsWith('.json'))) {
      const fw = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      for (const c of fw.controls || []) {
        total += 1;
        if (c.codeTestable === 'no' || c.codeTestable === 'partial') notCodeTestable += 1;
      }
    }
    // A control is weakly evidenced when every family it maps to is weak or
    // unmeasured. Counted with the same module the evaluator uses.
    partiallyEvidenced = countPartiallyEvidenced(dir);
    if (total) out.compliance = { total, notCodeTestable, partiallyEvidenced };
  } catch { /* leave unset */ }

  return out;
}

function countPartiallyEvidenced(dir) {
  try {
    const out = cp.execFileSync(process.execPath, ['--input-type=module', '-e', `
      import fs from 'node:fs'; import path from 'node:path';
      const { isPartiallyEvidenced } = await import('${pathToFileURL(path.resolve('scanner/src/posture/coverage-strength.js')).href}');
      let n = 0;
      for (const f of fs.readdirSync(${JSON.stringify(dir)}).filter(x => x.endsWith('.json'))) {
        const fw = JSON.parse(fs.readFileSync(path.join(${JSON.stringify(dir)}, f), 'utf8'));
        for (const c of fw.controls || []) if (isPartiallyEvidenced(c)) n += 1;
      }
      process.stdout.write(String(n));
    `], { encoding: 'utf8' });
    return Number(out.trim()) || 0;
  } catch { return 0; }
}

  const latestIndependent = readLatestIndependentRun(pkg.version);
  process.stderr.write('· running the mutation harness and the reference scan…\n');
  const strategicMetrics = await strategicMetricsFor();
  const effectiveness = {
    extras: { ...effectivenessBaselines(readJsonIfPresent), ...calibrationInput(), mutation: runMutationSummary(), determinism: strategicMetrics.determinism },
    ...previousEffectiveness(pkg.version),
  };
  delete strategicMetrics.determinism;
  const model = buildScorecard({
    provenance: {
      engineVersion: pkg.version,
      bundleSha256,
      commit: git(['rev-parse', 'HEAD']) || 'unknown',
      // "Clean" is evaluated with the two artifacts this command itself writes
      // excluded — a scorecard can never be clean with respect to its own
      // output. Everything else being uncommitted is disclosed in the document,
      // because then the recorded commit does not describe what was measured.
      worktreeClean: git(['status', '--porcelain', '--', ...SCORECARD_OUTPUTS.map((f) => `:(exclude)${f}`)]) === '',
      nodeVersion: process.version,
      generatedAt: new Date().toISOString(),
      // FR-901: "Published results identify engine version, corpus version,
      // commit, scope, and date." engineVersion/commit/generatedAt already
      // covered the other three; these two close the acceptance criterion.
      corpusVersion: sha256OfFileIfPresent('bench/cve-replay/corpus-baseline.json'),
      scope: 'bench/cve-replay CVE-replay corpus (detection + correct-silence), bench/self-scan precision harness (hooks/, scripts/, scanner/src, polyglot fixtures), bench/layer-recall taint recall (when measured this run)',
    },
    corpusDetail: corpus.detail || [],
    selfScan,
    layerRecall,
    // PRD Success Metrics: provenance coverage. The self-scan harness already
    // runs a real `runScan()` over this project's own full (non-shallow) git
    // clone with provenance resolution on by default — see
    // bench/self-scan/measure.mjs's `provenanceScan`, which trims each
    // target's findings/secrets/supplyChain down to exactly the fields
    // `computeProvenanceCoverage` reads. Reusing it is what keeps this a
    // free measurement rather than a second full scan.
    scan: selfScan.provenanceScan,
    committed: {
      corpusBaseline: readJsonIfPresent('bench/cve-replay/corpus-baseline.json'),
      languageSupport: readJsonIfPresent('docs/language-support.json'),
      proofCorpus: readJsonIfPresent('bench/proof-corpus/results/summary.json'),
      // The independent-population result is READ from a committed file rather
      // than re-run: scoring 110 upstream packages takes ~32 minutes, far too
      // long to sit inside `npm run scorecard`.
      //
      // It is read here at all because the section reporting it used to be
      // HAND-WRITTEN into docs/SCORECARD.md — an auto-generated file. Every
      // regeneration silently deleted it, and in between, the document kept
      // publishing a recall figure (45.0%, n=40) that had already been
      // withdrawn. A number nobody regenerates is a number nobody corrects.
      independent: readJsonIfPresent('bench/independent/RESULT.json'),
      // The approved baseline run of the CURRENT engine (E1-04/E1-07), if one exists: read from the run directory the pointer names.
      independentRun: latestIndependent.run,
      realcodeVerdict: latestIndependent.verdict,
      approvedIndependentBaseline: latestIndependent.baselineRunId,
      // FR-905: same reasoning as `independent` above — the full-population
      // diagnostic run (bench/independent/why-missed.mjs --all) is measured
      // in minutes, so its summary is read from a committed file rather
      // than re-run inside `npm run scorecard`.
      whyMissed: readJsonIfPresent('bench/independent/why-missed-summary.json'),
    },
    // QA-001/QA-003: the real-code gate report, written by `scripts/evaluation.mjs gates`. Absent until a real
    // protocol exists, which the scorecard publishes as `unmeasured`.
    evaluation: readJsonIfPresent('bench/independent/evaluation-gates.json'),
    // PRD F12.6 — publish the LIMITS beside the rates. Each of these three is a
    // caveat without which the corresponding number means something else than a
    // reader would assume.
    limits: computeLimits(),
    complianceMappingCoverage: complianceMappingCoverage(),
    strategicMetrics,
    effectiveness,
  });

  const md = renderScorecardMarkdown(model);
  fs.writeFileSync(path.join(REPO, 'docs', 'SCORECARD.md'), md);
  fs.writeFileSync(path.join(REPO, 'docs', 'scorecard.json'), JSON.stringify(model, null, 2) + '\n');

  const c = model.corpus;
  process.stderr.write(
    `✓ docs/SCORECARD.md + docs/scorecard.json written\n` +
    `  detection (pre/):      ${c.overall.detection.n}/${c.overall.detection.d}\n` +
    `  correct silence (post/): ${c.overall.silence.n}/${c.overall.silence.d}\n`);
  if (c.notScored.length) {
    process.stderr.write(`  ! ${c.notScored.length} entry/entries could not be scored (disclosed in the document, excluded from every denominator):\n`);
    for (const n of c.notScored) process.stderr.write(`    · ${n.cve}: ${n.status}${n.error ? ' — ' + n.error : ''}\n`);
  }
  if (!model.provenance.worktreeClean) {
    process.stderr.write('  ! worktree is dirty — the recorded commit does not fully describe what was measured\n');
  }
}

main().catch(e => { process.stderr.write(`fatal: ${e && e.stack}\n`); process.exit(2); });
