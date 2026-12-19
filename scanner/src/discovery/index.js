//
// Compose the discovery pipeline:
//
//   partition → (area × lens) hunters → confirm → disprove → judge
//
// COVERAGE IS PART OF THE OUTPUT. Every report states how many areas were
// planned versus hunted and how many runs degraded, with reasons. A discovery
// pass that half failed and reports "no findings" is indistinguishable from a
// clean codebase unless it says so.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { listFiles } from '../util/glob.js';
import { partitionCallGraph, partitionNixFiles } from './partition.js';
import { LENSES, lensByKey, invariantProposalFor } from './lenses.js';
import { runHunter } from './hunter.js';
import { runUnitHunt } from './unit-hunt.js';
import { runFileRead } from './file-read.js';
import { groupRootCauses, rootCauseKey } from './root-cause.js';
import { proposeFix } from './fix-proposal.js';
import { synthesizeWitnesses } from './witness-synthesis.js';
import { resolveLlmInvokeWithDecision } from './llm-invoke.js';
import { confirmAll, taintCorroborates } from './confirm.js';
import { disprovePanel } from './disprove.js';
import { makeCallContext } from './call-context.js';
import { refutationBasis } from './disprove.js';
import { makeContextSupplier } from './context-supplier.js';
import { qualifyCandidate, qualificationSummary } from '../contracts/qualification.js';
import { contractRef } from '../contracts/schema.js';
import { judgeCandidates } from './judge.js';
import { loadMemory, saveMemory, rememberRun, previouslyRefuted, nextWavePlan, forgetRefuted } from './memory.js';
import { emitVerification, headCommit } from '../posture/verification/emit.js';
import { promoteHypothesis } from '../posture/verification/hypothesis-promotion.js';
import { featureStatus } from '../posture/assurance/config.js';

// Bridge a candidate to the deterministic layer. A taint finding at or within
// two lines of the candidate corroborates it; a modelled sink on the line
// without a full path is weaker corroboration ("sink-adjacent").
//
// NOTE: `runDeepAnalysis(perFileIR, callGraph, opts)` returns a BARE ARRAY of
// findings (see scanner/src/dataflow/index.js), not an object with a
// `.findings` property. Treat anything else defensively.
export function makeTaintProbe(perFileIR, callGraph) {
  let cache = null;
  return async (candidate) => {
    if (!callGraph || !perFileIR) return null;
    try {
      if (!cache) cache = runDeepAnalysisSafe(perFileIR, callGraph);
      const deep = await cache;
      if (!Array.isArray(deep)) return null;
      const hits = deep.filter(f => f.file === candidate.file);
      const near = hits.filter(f => Math.abs((f.line ?? -1) - candidate.line) <= 2);
      // Confirmation needs the taint finding to be about the SAME kind of weakness (confirm.js `taintCorroborates`): a flow to
      // an unrelated sink on the cited line is proximity, not corroboration, and earns only `sink-adjacent`.
      const exact = near.find(f => taintCorroborates(candidate.cwe, f.cwe));
      if (exact) {
        return { tier: 'taint-confirmed', evidence: { matchedFinding: exact.id ?? null, line: exact.line, vuln: exact.vuln ?? null, cwe: exact.cwe ?? null } };
      }
      if (near.length) return { tier: 'sink-adjacent', evidence: { nearbyUnrelatedFindings: near.length, cwes: [...new Set(near.map(f => f.cwe).filter(Boolean))].sort() } };
      return hits.length ? { tier: 'sink-adjacent', evidence: { sameFileFindings: hits.length } } : null;
    } catch {
      return null;
    }
  };
}

async function runDeepAnalysisSafe(perFileIR, callGraph) {
  try {
    const { runDeepAnalysis } = await import('../dataflow/index.js');
    return runDeepAnalysis(perFileIR, callGraph, {});
  } catch {
    return null;
  }
}

// What `hunt` reads: source files in the languages the IR and the lenses cover, outside dependency, build and state
// directories, up to a file cap. One definition, shared by the CLI and by anything that measures the CLI's behaviour (the
// independent bench), so a measurement can never select differently from the product it claims to measure.
const HUNT_EXTS = /\.(?:js|jsx|mjs|cjs|ts|tsx|py|java|cs|kt|go|php|rb|l?hs|nix)$/i;
const HUNT_IGNORE = ['node_modules/**', '.git/**', 'dist/**', 'build/**', 'vendor/**', '**/.agentic-security/**', 'dist-newstyle/**', '.stack-work/**', '.direnv/**'];
const HUNT_MAX_FILES = 2000;

/**
 * Select and read the files a hunt over `scanRoot` examines. `overCap` true means the tree holds more source files than the
 * cap and nothing was read: the CLI refuses such a scope rather than hunting part of it.
 */
export async function selectHuntFiles(scanRoot, { readFile = (p) => fs.promises.readFile(p, 'utf8') } = {}) {
  const rels = (await listFiles(scanRoot, { ignore: HUNT_IGNORE })).filter(f => HUNT_EXTS.test(f));
  if (rels.length > HUNT_MAX_FILES) return { rels, fileContents: {}, overCap: true, maxFiles: HUNT_MAX_FILES };
  const fileContents = {};
  for (const rel of rels) {
    try { fileContents[rel] = await readFile(path.join(scanRoot, rel)); } catch { /* unreadable: skip */ }
  }
  return { rels, fileContents, overCap: false, maxFiles: HUNT_MAX_FILES };
}

// ctx = { perFileIR, callGraph, fileContents, priorScan, triageFeedback }
// where { perFileIR, callGraph } come from buildProjectIR(fileContents),
// which returns { perFile, callGraph } — callers must pass perFile as
// perFileIR (see scanner/src/ir/index.js).
/**
 * PRD Phase 0 / C3 — the run budget.
 *
 * This pipeline is multiplicative and was, until now, unbounded. Eight focus
 * areas × seven lenses is 56 hunter calls before a single candidate exists, and
 * every surviving candidate then costs three more calls in the refutation
 * panel. Nothing capped any of it, so the cost of a run was a function of how
 * large the repository happened to be — which is not a property you want to
 * discover from an invoice.
 *
 * ENFORCED AT THE ONE SEAM EVERY CALL PASSES THROUGH. Rather than thread checks
 * through the hunter and the panel, the budget wraps `llmInvoke` itself. When
 * it is spent the wrapper throws, and both callers already treat a throwing
 * llmInvoke as ordinary degradation with a stated reason. So exhaustion arrives
 * through the same path as a rate limit or a dead endpoint, and lands in
 * `coverage.reasons` like any other coverage gap. No new failure mode.
 *
 * CALLS AND WALL CLOCK, NOT TOKENS. `llmInvoke` is an injected callback that
 * returns a string; it carries no usage metadata, so counting tokens here would
 * mean inventing a number. Calls are exactly countable and wall clock is
 * exactly observable. A caller who knows their per-call cost can pass
 * `costPerCallUsd` and get a `maxCostUsd` ceiling expressed in calls, which is
 * honest about being an estimate derived from their figure rather than ours.
 */
// Internal, not exported: the dead-module guard treats an export with no
// external call site as shipped dead code, and these are read only by
// makeBudget below. A consumer sets a ceiling by passing opts, not by importing
// a constant.
const DEFAULT_MAX_LLM_CALLS = 200;
const DEFAULT_MAX_WALL_MS = 15 * 60 * 1000;
const DEFAULT_MAX_CANDIDATES = 50;

export function makeBudget(opts = {}, now = Date.now) {
  const startedAt = now();
  let maxCalls = Number.isInteger(opts.maxLlmCalls) && opts.maxLlmCalls >= 0
    ? opts.maxLlmCalls : DEFAULT_MAX_LLM_CALLS;
  // A dollar ceiling is only meaningful with a caller-supplied per-call cost.
  // Converting it to a call count keeps one enforcement mechanism rather than
  // two that can disagree.
  if (Number.isFinite(opts.maxCostUsd) && Number.isFinite(opts.costPerCallUsd) && opts.costPerCallUsd > 0) {
    maxCalls = Math.min(maxCalls, Math.floor(opts.maxCostUsd / opts.costPerCallUsd));
  }
  const maxWallMs = Number.isInteger(opts.maxWallMs) && opts.maxWallMs > 0
    ? opts.maxWallMs : DEFAULT_MAX_WALL_MS;

  let calls = 0;
  let exhaustedReason = null;
  // METERED COST (optional). With the operator's prices per million tokens, every call is priced from the characters it sent
  // and received, at three characters a token, which over-counts ordinary source. It is an estimate and is reported as one:
  // a reply is a string here, so reasoning the model did and did not return is billed by the provider and unseen by this
  // meter. The ceiling stops the run when the estimate reaches it; set it with a margin.
  const inRate = Number.isFinite(opts.usdPerMTokIn) && opts.usdPerMTokIn >= 0 ? opts.usdPerMTokIn : null;
  const outRate = Number.isFinite(opts.usdPerMTokOut) && opts.usdPerMTokOut >= 0 ? opts.usdPerMTokOut : null;
  const metered = inRate !== null && outRate !== null;
  const CHARS_PER_TOKEN = 3;
  let charsIn = 0; let charsOut = 0;
  const estimate = () => (metered ? (charsIn / CHARS_PER_TOKEN / 1e6) * inRate + (charsOut / CHARS_PER_TOKEN / 1e6) * outRate : null);
  const maxCostUsd = Number.isFinite(opts.maxCostUsd) && opts.maxCostUsd >= 0 ? opts.maxCostUsd : null;
  // TOKEN CEILING (optional, `maxTokens`). The same estimate without a price: characters sent and received at three a token.
  const maxTokens = Number.isInteger(opts.maxTokens) && opts.maxTokens >= 0 ? opts.maxTokens : null;
  const tokens = () => Math.ceil(charsIn / CHARS_PER_TOKEN) + Math.ceil(charsOut / CHARS_PER_TOKEN);

  const check = () => {
    if (exhaustedReason) return exhaustedReason;
    if (calls >= maxCalls) return (exhaustedReason = `LLM call budget spent (${calls}/${maxCalls} calls)`);
    if (metered && maxCostUsd !== null && estimate() >= maxCostUsd) return (exhaustedReason = `cost ceiling reached (an estimated ${estimate().toFixed(2)} of ${maxCostUsd.toFixed(2)} US dollars, from characters sent and received; reasoning the model did not return is not counted)`);
    if (maxTokens !== null && tokens() >= maxTokens) return (exhaustedReason = `token ceiling reached (an estimated ${tokens()} of ${maxTokens} tokens, from characters sent and received; reasoning the model did not return is not counted)`);
    if (now() - startedAt >= maxWallMs) {
      return (exhaustedReason = `wall-clock budget spent (${Math.round(maxWallMs / 1000)}s)`);
    }
    return null;
  };

  return {
    get calls() { return calls; },
    get maxCalls() { return maxCalls; },
    get exhaustedReason() { return exhaustedReason; },
    /** The metered estimate, or null when no token prices were given. */
    get cost() { return metered ? { estimatedUsd: Number(estimate().toFixed(4)), maxUsd: maxCostUsd, charsIn, charsOut, basis: `characters / ${CHARS_PER_TOKEN} per token at ${inRate} in and ${outRate} out US dollars per million; reasoning the model did not return is not counted` } : null; },
    /** What the run sent and received, always counted. An estimate: characters at three a token, which over-counts ordinary source. */
    get use() { return { calls, charsIn, charsOut, estimatedTokensIn: Math.ceil(charsIn / CHARS_PER_TOKEN), estimatedTokensOut: Math.ceil(charsOut / CHARS_PER_TOKEN), maxTokens, basis: `characters / ${CHARS_PER_TOKEN} per token; reasoning the model did not return is not counted` }; },
    spent: () => check() !== null,
    /** Wrap an llmInvoke so every call is counted and the ceiling is enforced. */
    wrap(llmInvoke) {
      if (typeof llmInvoke !== 'function') return llmInvoke;
      return async (prompt) => {
        const stop = check();
        if (stop) throw new Error(`discovery budget exhausted: ${stop}`);
        calls += 1;
        charsIn += typeof prompt === 'string' ? prompt.length : 0;
        const reply = await llmInvoke(prompt);
        charsOut += typeof reply === 'string' ? reply.length : 0;
        return reply;
      };
    },
  };
}

/** Stage attrition: how many candidates reached each stage and how each stage decided, from the per-candidate histories. */
function attritionOf(history) {
  const stages = {};
  for (const h of history.values()) for (const e of h) { const s = (stages[e.stage] ||= { entered: 0, decisions: {} }); s.entered += 1; s.decisions[e.decision] = (s.decisions[e.decision] || 0) + 1; }
  return stages;
}

export async function runDiscovery(ctx = {}, opts = {}) {
  // Call-graph areas (every language the IR covers, Haskell included) plus Nix configuration areas, which have no call
  // graph. Together they respect the same ceiling.
  const maxAreas = opts.maxAreas ?? 8;
  let areas = [...partitionCallGraph(ctx.callGraph, { maxAreas }), ...partitionNixFiles(ctx.fileContents, { maxAreas })];
  if (areas.length > maxAreas) {
    const kept = areas.slice(0, maxAreas - 1); const tail = areas.slice(maxAreas - 1);
    const files = [...new Set(tail.flatMap((a) => a.files))].sort();
    kept.push({ id: tail.map((a) => a.id).join('+').slice(0, 64), label: 'misc', files, functions: tail.flatMap((a) => a.functions), size: tail.reduce((n, a) => n + a.size, 0) });
    areas = kept;
  }

  const reasons = [];
  const budget = makeBudget(opts);
  // What the run is doing now, for the caller's status line (`opts.onProgress`, optional). A hunt waits on a model for minutes;
  // without this the terminal shows nothing between the command and the report. A reporter that throws never stops a hunt.
  const say = (file, current = 0, total = 0) => { if (typeof opts.onProgress === 'function') { try { opts.onProgress({ phase: 'Hunt', current, total, file }); } catch { /* display only */ } } };
  // PRD C4 — what previous runs already judged. scanRoot absent => no memory,
  // which is the correct default for a library call with nowhere to persist.
  // `opts.memory === false` turns the cross-run memory off without unsetting `scanRoot`: the root also names the project whose
  // egress policy and redaction configuration apply, and `--no-memory` used to clear it (so a hunt run from another directory read
  // the wrong project's policy).
  let memory = opts.scanRoot && opts.memory !== false ? loadMemory(opts.scanRoot) : null;
  // Contract-aware mode (contract-driven verification, Epics A and B): the contract, its approval state and the verified context
  // supplier are threaded to the hunter, the panel and the qualification of every candidate. Off unless the caller asks.
  const contractMode = opts.contractMode && typeof opts.contractMode === 'object' ? opts.contractMode : null;
  const supplier = contractMode ? (contractMode.supplier || makeContextSupplier({ scanRoot: opts.scanRoot, fileContents: ctx.fileContents || {} })) : null;
  const contractView = contractMode?.contract ? { ref: contractRef(contractMode.contract), summary: contractMode.contract.summary, invariants: (contractMode.contract.invariants || []).map((i) => ({ id: i.id, statement: i.statement, entryPoints: i.attacker?.entryPoints || [] })) } : null;
  const history = new Map(); // candidate id -> [{ stage, decision, reason }] (B-04: where a candidate was lost, replayable)
  const note = (c, stage, decision, reason = null) => { if (!c?.id) return; if (!history.has(c.id)) history.set(c.id, []); history.get(c.id).push({ stage, decision, ...(reason ? { reason } : {}) }); };
  // `--forget-refuted`: a model, a ruleset or the code changed, so what an earlier run refuted is worth examining again.
  if (memory && opts.forgetRefuted) memory = forgetRefuted(memory);
  // Every LLM call in this pipeline is counted against the budget. An injected callback is wrapped here; with none injected, each
  // hunter and panel resolves its own from configuration (role and egress decision per call site) and applies `wrapInvoke` to
  // it. Previously only the injected case was wrapped, so `hunt` driven by configuration ran with no call or wall-clock
  // ceiling at all.
  const injected = typeof opts.llmInvoke === 'function';
  const llmInvoke = injected ? budget.wrap(opts.llmInvoke) : undefined;
  const wrapInvoke = injected ? undefined : budget.wrap;

  // An explicit array (including an empty one) is honoured exactly — a caller
  // narrowing a run to no lenses must get no lenses, not a silent fallback to
  // all seven. Only an absent/non-array value falls back to the full set.
  const lensKeys = Array.isArray(opts.lenses) ? opts.lenses : LENSES.map(l => l.key);

  const lenses = [];
  for (const key of lensKeys) {
    const lens = lensByKey(key);
    // An unknown key must degrade visibly, not vanish via a silent filter.
    if (lens) lenses.push(lens);
    else reasons.push(`unresolved lens key: "${key}"`);
  }
  if (lenses.length === 0) {
    reasons.push('no lenses resolved for this run (empty or fully-unresolved lens selection); nothing was hunted');
  }

  const runs = [];
  let citationsDiscardedTotal = 0;
  let candidates = [];
  // areasHunted: areas where AT LEAST ONE lens run completed without degrading.
  const hunted = new Set();
  // areasFullyHunted: areas where EVERY lens run completed without degrading.
  // Distinct from areasHunted so a partially-degraded area (e.g. 6 of 7 lenses
  // failed) cannot be read as fully covered from a single number.
  const fullyHunted = new Set();

  // The coverage-driven strategy (units.js, unit-hunt.js): one verdict per function, worked from the set that has none. It
  // replaces the area × lens loop for this run; everything after it (cap, confirm, panel, judge) is shared.
  const unitMode = opts.strategy === 'units';
  let unitRun = null;
  if (unitMode) {
    say('Examining functions');
    unitRun = await runUnitHunt({ callGraph: ctx.callGraph, fileContents: ctx.fileContents || {}, suppressions: ctx.suppressions || ctx.priorScan?.suppressions || [] },
      { llmInvoke, wrapInvoke, scanRoot: opts.scanRoot, priorUnits: memory?.units || {}, maxUnits: opts.maxUnits, unitChars: opts.unitChars, scope: opts.scope || null,
        // Leave room for the panel: stop examining new units once the share of the budget set aside for hunting is used.
        budgetSpent: () => budget.spent() || budget.calls >= Math.floor(budget.maxCalls * (opts.huntShare ?? 0.6)) });
    for (const r of unitRun.runs) runs.push({ focusAreaId: r.unit, lens: 'unit', degraded: r.degraded, reason: r.reason, candidateCount: r.candidateCount });
    citationsDiscardedTotal += unitRun.citationsDiscarded;
    for (const c of unitRun.candidates) note(c, 'hunted', 'proposed', `unit ${c.unitId}`);
    for (const r of unitRun.reasons) reasons.push(r);
    candidates = unitRun.candidates;
  }

  // The file read (file-read.js): one small prompt per file, the files chosen by the surface map, the reader's confidence ordering
  // the candidates. Like the unit strategy it replaces the area × lens loop for this run and shares everything after it.
  const fileMode = opts.strategy === 'files';
  let fileRun = null;
  if (fileMode) {
    fileRun = await runFileRead({ fileContents: ctx.fileContents || {}, callGraph: ctx.callGraph || null },
      { llmInvoke, wrapInvoke, scanRoot: opts.scanRoot, maxFiles: opts.maxFiles, fileChars: opts.fileChars, focusChars: opts.focusChars, concerns: opts.concerns, priorFiles: memory?.files || {}, onProgress: (i, n, file) => say(`Reading ${file}`, i, n),
        budgetSpent: () => budget.spent() || budget.calls >= Math.floor(budget.maxCalls * (opts.huntShare ?? 0.6)) });
    for (const r of fileRun.runs) runs.push({ focusAreaId: r.file, lens: 'file', degraded: r.degraded, reason: r.reason, candidateCount: r.candidateCount });
    citationsDiscardedTotal += fileRun.discarded;
    for (const c of fileRun.candidates) note(c, 'hunted', 'proposed', `file ${c.file}`);
    for (const r of fileRun.reasons) reasons.push(r);
    candidates = fileRun.candidates;
  }
  let huntStep = 0;
  for (const area of unitMode || fileMode ? [] : areas) {
    let areaDegradedCount = 0;
    for (const lens of lenses) {
      say(`${area.label}: ${lens.key}`, ++huntStep, areas.length * lenses.length);
      const verifiedContext = supplier ? { ...supplier.forArea(area.files, opts.contextChars || 24_000), contract: contractView } : null;
      const run = await runHunter(area, lens, { fileContents: ctx.fileContents || {}, scanRoot: opts.scanRoot, ...(verifiedContext ? { verifiedContext } : {}) }, { llmInvoke, wrapInvoke, scanRoot: opts.scanRoot });
      // `citationsDiscarded` was summed from these entries below but never copied into them, so the coverage figure was always 0.
      // The run entry keeps its frozen shape (docs/reference/agentic-discovery-contract.md); the discard count is summed on the side.
      runs.push({ focusAreaId: run.focusAreaId, lens: run.lens, degraded: run.degraded, reason: run.reason, candidateCount: run.candidates.length });
      citationsDiscardedTotal += run.citationsDiscarded || 0;
      for (const c of run.candidates) note(c, 'hunted', 'proposed', `${area.label} × ${lens.key}`);
      if (run.degraded && run.reason) reasons.push(`${area.label} × ${lens.key}: ${run.reason}`);
      if (run.discarded > 0) reasons.push(`${area.label} × ${lens.key}: ${run.discarded} proposed candidate(s) had no usable file and line and were discarded`);
      if (run.degraded) areaDegradedCount += 1;
      else hunted.add(area.id);
      candidates = candidates.concat(run.candidates);
    }
    if (lenses.length > 0 && areaDegradedCount === 0) fullyHunted.add(area.id);
  }

  // PRD Phase 0 / C3.2 — the candidate cap.
  //
  // Every candidate that reaches the panel costs three more LLM calls, so an
  // unusually productive hunt multiplies straight into spend. Cap it, and
  // REPORT the cap rather than applying it silently: a run that quietly
  // examined the first N candidates and said nothing would look identical to a
  // run that found only N. Same precedent as prove-findings.js's `capped`.
  // PRD C4 — drop what a previous run already refuted, BEFORE spending the
  // panel's three calls per candidate on it again. Only refutals suppress: a
  // candidate previously judged fresh is re-reported, because it was never
  // fixed, which is the same asymmetry judge.js applies to tp/fp triage.
  // GA-06 §4 (0.195.31): the memory skip is applied AFTER confirmation (below), because memory is keyed by location and a
  // candidate the taint engine confirms at a location an earlier run's model panel refuted must be examined, not skipped.
  let rememberedRefutals = 0;

  const maxCandidates = Number.isInteger(opts.maxCandidates) && opts.maxCandidates >= 0
    ? opts.maxCandidates : DEFAULT_MAX_CANDIDATES;
  let candidatesCapped = 0;
  if (candidates.length > maxCandidates) {
    candidatesCapped = candidates.length - maxCandidates;
    // Deterministic: candidates arrive in a stable (area, lens) order, so the
    // cap keeps the same prefix on every run over the same inputs.
    for (const c of candidates.slice(maxCandidates)) note(c, 'cap', 'not-examined', `candidate cap ${maxCandidates}`);
    candidates = candidates.slice(0, maxCandidates);
    reasons.push(`candidate cap: ${candidatesCapped} candidate(s) were NOT confirmed or refuted ` +
      `(cap ${maxCandidates}); they are neither findings nor cleared — they were not examined`);
  }

  // PRD D3 — the hybrid-loop uplift measurement.
  //
  // `confirm: false` runs the pipeline with the deterministic gate switched OFF,
  // so every candidate reaches the panel as `unconfirmed`. Running a population
  // both ways and diffing the result isolates what the taint engine contributes
  // on top of the model — a number no surveyed competitor can compute, because
  // none of them has a deterministic layer to switch off.
  //
  // It exists ONLY to be measured against. It is not a performance switch, and
  // a run with it disabled is strictly weaker: severity collapses to `low` for
  // everything, since the confirmation tier is what sets it.
  const confirmationEnabled = opts.confirm !== false;
  const taintProbe = confirmationEnabled ? makeTaintProbe(ctx.perFileIR, ctx.callGraph) : null;
  if (!confirmationEnabled) {
    reasons.push('deterministic confirmation was DISABLED for this run (uplift measurement); ' +
      'every candidate is reported unconfirmed and severity is not evidence-derived');
  }
  say('Checking candidates against the data flow');
  let confirmed = await confirmAll(candidates, { taintProbe });
  for (const c of confirmed) note(c, 'confirm', c.confirmation?.tier || 'unconfirmed');
  // B-02: every candidate gets its qualification record in contract mode; `contract-gap` candidates keep every piece of evidence.
  if (contractMode) {
    for (const c of confirmed) {
      c.qualification = qualifyCandidate(c, { contract: contractMode.contract || null, supplier, approval: contractMode.approval || null });
      note(c, 'qualify', c.qualification.decision, c.qualification.reasons.join('; ') || null);
    }
  }
  // PRD C4 — drop what a previous run already refuted, BEFORE spending the panel's three calls per candidate on it again. Only
  // refutals suppress: a candidate previously judged fresh is re-reported, because it was never fixed, which is the same
  // asymmetry judge.js applies to tp/fp triage. A taint-confirmed candidate is never skipped on memory alone (GA-06 §4): the
  // engine's evidence is current, the remembered refutation was a model's opinion about an earlier, uncorroborated candidate.
  if (memory) {
    const before = confirmed.length;
    const skipped = confirmed.filter(c => !(c?.confirmation?.tier === 'taint-confirmed' || !previouslyRefuted(memory, c)));
    for (const c of skipped) note(c, 'memory', 'skipped', 'refuted by an earlier run');
    confirmed = confirmed.filter(c => c?.confirmation?.tier === 'taint-confirmed' || !previouslyRefuted(memory, c));
    rememberedRefutals = before - confirmed.length;
    if (rememberedRefutals > 0) {
      reasons.push(`${rememberedRefutals} candidate(s) were refuted by an earlier run and not re-examined ` +
        '(clear with --forget-refuted if a model, ruleset or the code has changed since)');
    }
  }
  // Panel verdicts carried from an earlier run and kept for the next (disprove.js). `fullPanel` asks every angle even when decided.
  const panelLedger = { prior: memory?.panel || {}, record: {}, carried: 0, votesNotNeeded: 0 };
  const { survivors, refuted } = await disprovePanel(confirmed, { llmInvoke, wrapInvoke, scanRoot: opts.scanRoot, fileContents: ctx.fileContents, ledger: panelLedger, fullPanel: opts.fullPanel === true, onProgress: (i, n, c) => say(`Challenging ${c.file}:${c.line}`, i, n),
    // The panel sees the callers and the called helpers of the cited function unless the run turns it off (`callContext: false`).
    ...(opts.callContext === false || !ctx.callGraph ? {} : { callContext: makeCallContext({ callGraph: ctx.callGraph, fileContents: ctx.fileContents || {}, scanRoot: opts.scanRoot }) }), ...(supplier ? { contextSupplier: supplier } : {}) });
  for (const c of refuted) { note(c, 'panel', 'disqualified', refutationBasis(c)); if (c.qualification) c.qualification = { ...c.qualification, decision: 'disqualified', reasons: [...c.qualification.reasons, `blocker:${refutationBasis(c)}`] }; }
  for (const c of survivors) note(c, 'panel', c.refutation?.contested ? 'contested' : c.refutation?.undecided ? 'unvetted' : 'survived', refutationBasis(c));
  const { fresh, duplicates, suppressed } = judgeCandidates(survivors, ctx.priorScan, ctx.triageFeedback);
  // judge.js reshapes a candidate into a finding whose id is `discovery-<lens>-<candidate id>`; the history stays keyed by the candidate.
  const cid = (f) => ({ id: typeof f?.discovery?.candidateId === 'string' ? f.discovery.candidateId : String(f?.id || '').slice(-12) });
  for (const c of fresh) note(cid(c), 'judge', 'fresh'); for (const c of duplicates) note(cid(c), 'judge', 'duplicate'); for (const c of suppressed) note(cid(c), 'judge', 'suppressed', 'triage');

  // A spent budget is a coverage gap, stated once at the top level rather than
  // left to be inferred from N identical per-run degradation reasons.
  if (budget.exhaustedReason) {
    reasons.push(`RUN INCOMPLETE — ${budget.exhaustedReason}. Work remained when the budget ran ` +
      'out, so absence of a finding below is not evidence of absence. Raise maxLlmCalls / ' +
      'maxWallMs, or narrow the scope with --root or --lens, and re-run.');
  }

  // Coverage must not stop at the hunter stage. `confirm.js` correctly never
  // lowers a candidate below `unconfirmed`, and `disprove.js` correctly lets
  // a candidate survive when no voter votes — each rule is right on its own,
  // but composed, a run where BOTH later stages died silently would still
  // report clean hunter coverage while 100% of raw, uncorroborated model
  // output landed in `fresh`. These counters and reasons make that visible.
  const confirmedByTier = { 'taint-confirmed': 0, 'sink-adjacent': 0, 'unconfirmed': 0 };
  for (const c of confirmed) {
    const tier = c?.confirmation?.tier;
    if (tier && Object.prototype.hasOwnProperty.call(confirmedByTier, tier)) confirmedByTier[tier] += 1;
  }
  if (confirmed.length > 0 && confirmedByTier['taint-confirmed'] === 0 && confirmedByTier['sink-adjacent'] === 0) {
    reasons.push(`confirmation stage corroborated nothing for ${confirmed.length} candidate(s) — all remain "unconfirmed"; the deterministic gate may not have run, and the findings below are uncorroborated, not vetted`);
  }

  const panelled = [...survivors, ...refuted];
  const panelsRun = panelled.length;
  const undecidedPanels = panelled.filter(c => c?.refutation?.undecided === true).length;
  if (panelsRun > 0 && undecidedPanels === panelsRun) {
    reasons.push(`refutation panel returned no votes for any of ${panelsRun} candidate(s) — every finding below survived unrefuted, not because it withstood scrutiny`);
  }

  // PRD C4 — fold this run into the memory so the next one can be additive
  // rather than a repeat. Persistence failure is non-fatal: the report is still
  // valid, it just will not inform the next run.
  if (memory && opts.scanRoot) {
    // B-04: memory learns only from a refutation that evidence grounded. A model-only removal (the legacy panel, or a vote whose
    // blocker no deterministic mechanism supports) is not remembered as refuted, so the next run examines the candidate again.
    const remembered = contractMode ? refuted.filter((c) => c?.refutation?.grounded === true) : refuted;
    saveMemory(opts.scanRoot, rememberRun(memory, {
      fresh, refutedCandidates: remembered, ...(unitRun ? { units: unitRun.ledger.toRecord() } : {}), ...(fileRun ? { files: fileRun.record } : {}), panel: panelLedger.record,
      areas: areas.map(a => ({ id: a.id, label: a.label, files: a.files.length, hunted: hunted.has(a.id) })),
    }));
  }

  // X-201: one version-1 verification record per fresh hypothesis, ADDITIVE and advisory (hunt output never enters
  // last-scan.json). A taint-corroborated candidate is `inconclusive` (a static probe is corroboration, not
  // execution) and an uncorroborated one is `not-run`; a model refutation panel is recorded as inference only.
  const hypothesisCommit = headCommit(opts.scanRoot);
  const verificationRecords = [];
  for (const f of fresh) {
    const e = emitVerification('hunt', f, { finding: f, commit: hypothesisCommit });
    if (e.ok) verificationRecords.push(e.record);
  }

  // X-402: opt-in invariant proposals. A candidate from a state-oriented lens can suggest a contract; the suggestion is advisory,
  // `proposed`, authored by the model and never approved here. Off unless `opts.invariantProposals = { config }` and the
  // `invariant-scenarios` feature is enabled in that config.
  let invariantProposals = null;
  if (opts.invariantProposals && featureStatus(opts.invariantProposals.config, 'invariant-scenarios').status === 'ok') {
    invariantProposals = [];
    for (const f of fresh) {
      const inv = invariantProposalFor({ lens: f.discovery?.lens, title: f.vuln, description: f.description, file: f.file, line: f.line });
      if (inv) invariantProposals.push({ hypothesisId: f.stableId, invariant: inv });
    }
  }

  // X-207: opt-in promotion. A hypothesis crosses into a finding ONLY through `promoteHypothesis` (trusted verifier receipt,
  // explicit policy, audit record). `fresh` is unchanged; promoted findings and every decision's audit record are reported
  // separately, and nothing here writes `last-scan.json`. `opts.promote = { policy, verify(hypothesis) -> runOracle result }`.
  let promotions = null;
  if (opts.promote && typeof opts.promote.verify === 'function') {
    promotions = [];
    for (const f of fresh) {
      let result = null;
      try { result = await opts.promote.verify(f); } catch { result = null; }
      const p = promoteHypothesis({ hypothesis: f, result, policy: opts.promote.policy });
      promotions.push({ hypothesisId: p.audit.sourceHypothesis.id, decision: p.decision, audit: p.audit, finding: p.finding });
    }
  }

  // Root causes (root-cause.js): how many distinct defects the survivors describe. A reading aid: nothing leaves `fresh`.
  let rootCauses = null;
  try {
    const g = groupRootCauses(fresh, { callGraph: ctx.callGraph, fileContents: ctx.fileContents || {} });
    // `fresh` is not touched: a hypothesis is hashed by its promotion audit record, and a reading aid must not change it.
    rootCauses = { distinct: g.distinct, findings: g.findings, groups: g.groups };
  } catch (e) { reasons.push(`root-cause grouping failed and was skipped: ${e?.message || e}`); }

  // Fix proposals (fix-proposal.js), only when asked for: `opts.proposeFixes = { max?, buildIR }`. One function is rewritten per
  // finding, the primary of each root cause first, and every model call counts against this run's budget. Nothing is applied.
  let fixProposals = null;
  if (opts.proposeFixes && fresh.length) {
    const max = Number.isInteger(opts.proposeFixes.max) && opts.proposeFixes.max >= 0 ? opts.proposeFixes.max : 10;
    const { invoke } = resolveLlmInvokeWithDecision({ llmInvoke, scanRoot: opts.scanRoot, role: 'verify', purpose: 'discovery-disprove' });
    const fixInvoke = typeof invoke === 'function' ? (typeof wrapInvoke === 'function' ? wrapInvoke(invoke) : invoke) : null;
    const primaries = new Set((rootCauses?.groups || []).map((g) => g.primary.key));
    const ordered = [...fresh].sort((a, b) => Number(primaries.has(rootCauseKey(b))) - Number(primaries.has(rootCauseKey(a))));
    fixProposals = { attempted: 0, notAttempted: Math.max(0, fresh.length - max), proposals: [] };
    for (const f of ordered.slice(0, max)) {
      let r;
      say(`Proposing a fix for ${f.file}:${f.line}`);
      try { r = await proposeFix(f, { callGraph: ctx.callGraph, fileContents: ctx.fileContents || {} }, { llmInvoke: fixInvoke, scanRoot: opts.scanRoot, buildIR: opts.proposeFixes.buildIR, runTests: opts.proposeFixes.runTests, compileCheck: opts.proposeFixes.compileCheck }); } catch (e) { r = { status: 'no-proposal', reason: `proposal failed: ${e?.message || e}`, checks: {}, calls: 0 }; }
      const { patched, ...rest } = r; void patched;
      fixProposals.attempted += 1;
      fixProposals.proposals.push({ findingId: f.id, ...rest });
    }
    fixProposals.byStatus = fixProposals.proposals.reduce((o, p) => { const k = p.status === 'failed-check' ? `failed-check:${p.failedCheck}` : p.status; o[k] = (o[k] || 0) + 1; return o; }, {});
  }

  // Witnesses (witness-synthesis.js), only when asked for: `opts.witnesses = { max?, prove?, timeoutMs? }`. The model writes the
  // call, the sandbox decides the tier, and every model call counts against this run's budget. The findings are not changed.
  let witnesses = null;
  // `opts.witnesses.scanFindings` sends the deterministic scan's own findings (rules and taint, from `ctx.priorScan`) through the
  // same gate, reported apart as `witnesses.scan`: the confirmed tier is then not a property of where a finding came from.
  const scanFindings = opts.witnesses?.scanFindings && Array.isArray(ctx.priorScan?.findings) ? ctx.priorScan.findings.filter((f) => f && f.file && Number.isInteger(f.line)) : [];
  if (opts.witnesses && (fresh.length || scanFindings.length)) {
    const { invoke } = resolveLlmInvokeWithDecision({ llmInvoke, scanRoot: opts.scanRoot, role: 'verify', purpose: 'discovery-disprove' });
    const witnessInvoke = typeof invoke === 'function' ? (typeof wrapInvoke === 'function' ? wrapInvoke(invoke) : invoke) : null;
    say('Writing and running test calls');
    const run = (list, max) => synthesizeWitnesses(list, { fileContents: ctx.fileContents || {}, scanRoot: opts.scanRoot || null }, { llmInvoke: witnessInvoke, max, prove: opts.witnesses.prove, timeoutMs: opts.witnesses.timeoutMs });
    try {
      witnesses = await run(fresh, opts.witnesses.max);
      if (scanFindings.length) witnesses.scan = await run(scanFindings, opts.witnesses.maxScan ?? opts.witnesses.max);
    } catch (e) { reasons.push(`witness synthesis failed and was skipped: ${e?.message || e}`); }
  }

  return {
    schema: 'agentic-security/discovery@1',
    ...(rootCauses ? { rootCauses } : {}),
    ...(fixProposals ? { fixProposals } : {}),
    ...(witnesses ? { witnesses } : {}),
    focusAreas: areas.map(a => ({ id: a.id, label: a.label, files: a.files.length, size: a.size })),
    runs,
    fresh,
    verificationRecords,
    ...(promotions ? { promotions } : {}),
    ...(invariantProposals ? { invariantProposals } : {}),
    duplicates,
    suppressed,
    // `refutedCandidates` holds RAW candidates straight from `disprovePanel`,
    // NOT findings — no `vuln`, `severity`, `parser`, or `stableId`. It is
    // deliberately not run through `toFindingShape`: a refuted candidate is
    // deliberately not promoted to a finding, and giving it finding shape
    // would misrepresent it as one. Unlike `fresh`/`duplicates`/`suppressed`,
    // do not iterate this array as if it were finding-shaped.
    refutedCandidates: refuted,
    // Contract-aware mode (contract-driven verification): the contract identity every candidate was judged against, every candidate
    // with the stage history that explains where it went (B-04), and the attrition tally. Absent when the mode is off.
    ...(contractMode ? {
      contract: { ref: contractView?.ref ?? null, approval: contractMode.approval ? { state: contractMode.approval.state, current: contractMode.approval.current, transitionId: contractMode.approval.transitionId } : null, context: supplier ? supplier.summary() : { state: 'unavailable', reason: 'no supplier' }, qualification: qualificationSummary([...survivors, ...refuted]) },
      candidatesAll: [...survivors, ...refuted].map((c) => ({ id: c.id, file: c.file, line: c.line, title: c.title, cwe: c.cwe, confirmation: c.confirmation?.tier ?? null, qualification: c.qualification ?? null, refutation: c.refutation ? { refuted: c.refutation.refuted, contested: c.refutation.contested ?? false, grounded: c.refutation.grounded ?? false, undecided: c.refutation.undecided, objections: c.refutation.objections ?? [] } : null, history: history.get(c.id) || [] })),
      attrition: attritionOf(history),
    } : {}),
    coverage: {
      areasPlanned: areas.length,
      // At least one lens run completed for the area. Does NOT mean every
      // lens succeeded there — see areasFullyHunted for that stronger claim.
      areasHunted: hunted.size,
      // Every lens run for the area completed without degrading.
      areasFullyHunted: fullyHunted.size,
      lensesPerArea: lenses.length,
      degradedRuns: runs.filter(r => r.degraded).length,
      // Per-tier count of every candidate that went through confirm.js.
      confirmedByTier,
      // How many candidates went through the refutation panel, and how many
      // of those came back with no votes at all (undecided, not refuted).
      panelsRun,
      undecidedPanels,
      // GA-06 §4 (0.195.31): candidates a model majority voted to refute that the taint engine had confirmed; they survive as
      // contested (refutation.overridden) because mechanical evidence outranks a model opinion. A reader sees the disagreement.
      contestedConfirmed: survivors.filter(c => c?.refutation?.overridden === true).length,
      // Candidates the hunter discarded because their citation did not resolve (a file outside the focus area or the scanned
      // tree, a line beyond the file's end); counted, never silently dropped.
      citationsDiscarded: citationsDiscardedTotal,
      // PRD Phase 0 / C3 — what the run cost and whether the budget stopped it.
      // `budgetExhausted` true means the report is INCOMPLETE by construction:
      // work remained and was not done. Reading it as a clean result is the
      // exact misreading the coverage block exists to prevent.
      // PRD C4 — what history contributed, and what to hunt next. A coverage
      // report says what happened; `nextWave` says what to do about it.
      rememberedRefutals,
      priorRuns: memory ? memory.runs : null,
      nextWave: memory ? nextWavePlan(memory, areas.map(a => ({ id: a.id, label: a.label }))) : null,
      llmCalls: budget.calls,
      maxLlmCalls: budget.maxCalls,
      // PRD N4 — the standing cost metric. C3 bounded the worst case and C4
      // moved the typical case by 4x, so cost is a property that drifts across
      // several workstreams rather than one that a phase finishes. A number
      // that only appears when somebody goes looking regresses silently, so it
      // is reported every run and carries its denominator like every other rate
      // in this engine. `null` when nothing was found — dividing by zero
      // findings would print Infinity and read as a catastrophe rather than as
      // "there is nothing to divide".
      callsPerFinding: fresh.length > 0 ? Number((budget.calls / fresh.length).toFixed(1)) : null,
      budgetExhausted: Boolean(budget.exhaustedReason),
      // Only with the operator's token prices (`usdPerMTokIn`, `usdPerMTokOut`): the metered estimate and its ceiling.
      ...(budget.cost ? { cost: budget.cost } : {}),
      // What the run asked of the model, and what it did not have to ask: readings and panel verdicts replayed from the hunt
      // memory, and votes that could not have changed a decided panel.
      modelUse: { ...budget.use, saved: { fileReadingsCarried: fileRun?.files?.carried || 0, panelVerdictsCarried: panelLedger.carried, votesNotNeeded: panelLedger.votesNotNeeded } },
      // Coverage-driven strategy only: one state per function and the count with no verdict. `complete` is the stopping rule.
      ...(unitRun ? { strategy: 'units', unitLedger: { ...unitRun.ledger.summary(), stoppedBy: unitRun.stoppedBy, engineFacts: unitRun.facts, ...(unitRun.scope ? { scope: unitRun.scope } : {}), next: unitRun.ledger.blindSpots(unitRun.units).slice(0, 10).map((u) => ({ file: u.file, name: u.name, line: u.from })) } } : {}),
      // File-read strategy only: how many source files were ranked, read and left unread, and what stopped the reading.
      ...(fileRun ? { strategy: 'files', fileLedger: fileRun.files } : {}),
      candidatesCapped,
      reasons,
    },
  };
}
