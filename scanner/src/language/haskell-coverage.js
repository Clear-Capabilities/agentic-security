// Haskell coverage accounting (PRD FR 02).
//
// Answers "what actually ran" for Haskell, counted in separate stages so a
// recognised extension, a successful parse and a completed data-flow analysis
// are never conflated:
//
//   read -> parse -> ruleEvaluation -> graphInclusion -> flowAnalysis
//
// Every eligible file is in the denominator whether it parsed or not. A file
// excluded by policy, a size cap or an excluded directory is listed with its
// reason and is not eligible. Nothing here reads a file, runs a tool or
// executes project code: it summarises results the engine already produced.
//
// Pure: inputs in, one record out.

import * as path from 'node:path';
import { parseCabalFile, parseHpackFile, exposedModuleIndex } from './haskell-manifests.js';

export const COVERAGE_SCHEMA = 'haskell-coverage/1';
export const DEFAULT_THRESHOLDS = Object.freeze({ parseRate: 0.95, semanticRate: 0.90 });

const HS_FORM = /\.(lhs-boot|hs-boot|lhs|hs|hsig|hsc)$/i;
const norm = (p) => String(p || '').replace(/\\/g, '/');
export const formOf = (f) => { const m = HS_FORM.exec(norm(f)); return m ? m[1].toLowerCase() : null; };
const isPlainHs = (f) => formOf(f) === 'hs';

/** Rule families the Haskell pipeline can run. `needsDeep` ones only run under the IR layer. */
export const RULE_FAMILIES = Object.freeze([
  { id: 'hs-security-rules', label: 'crypto, randomness, resource, XML and sensitive-logging rules', needsDeep: false },
  { id: 'hs-web', label: 'web routes and authorization', needsDeep: false },
  { id: 'hs-llm', label: 'LLM usage rules', needsDeep: false },
  { id: 'ir-taint', label: 'interprocedural taint (SQL, command, path, SSRF, ...)', needsDeep: true },
  { id: 'hs-sca', label: 'dependency manifests and advisories', needsDeep: false },
]);

function packageIndex(files) {
  const roots = [];
  for (const [p, text] of Object.entries(files)) {
    const np = norm(p);
    const base = np.split('/').pop();
    let r = null;
    try {
      if (/\.cabal$/i.test(base)) r = parseCabalFile(text, { file: np });
      else if (base === 'package.yaml') r = parseHpackFile(text, { file: np });
    } catch { r = null; }
    if (r) roots.push({ dir: path.posix.dirname(np) === '.' ? '' : path.posix.dirname(np), name: (r.package && r.package.name) || path.posix.basename(path.posix.dirname(np)) || '(root)', manifest: np });
  }
  return roots.sort((a, b) => b.dir.length - a.dir.length);
}

function packageOf(file, index, sourceMap) {
  const f = norm(file);
  if (sourceMap && sourceMap.packages) {
    let best = null;
    for (const [name, prefixes] of Object.entries(sourceMap.packages)) {
      for (const pre of [].concat(prefixes)) {
        const p = norm(pre).replace(/\/+$/, '');
        if ((f === p || f.startsWith(p + '/')) && (!best || p.length > best.len)) best = { name, len: p.length };
      }
    }
    if (best) return { name: best.name, source: 'source-map' };
  }
  for (const r of index) if (r.dir === '' || f.startsWith(r.dir + '/')) return { name: r.name, source: 'manifest' };
  return { name: '(unassigned)', source: 'none' };
}

const rate = (n, d) => (d > 0 ? n / d : null);

/**
 * @param {object} i
 * @param {Record<string,string>} i.files       sources and manifests the scan read
 * @param {Map<string,object>|Record<string,object>} [i.parses]  file -> parseHaskell result
 * @param {object|null} [i.ir]                  buildHaskellIR result, or null when no graph was built
 * @param {boolean} i.deepEnabled
 * @param {Record<string,{ran:boolean, failed?:string, findings?:number}>} [i.ruleRuns]
 * @param {{file:string,bytes:number,cap:number}[]} [i.sizeSkipped]
 * @param {string[]} [i.policyExcluded]
 * @param {string[]} [i.excludedPaths]          language-excluded build-output paths seen
 * @param {{packages:Record<string,string|string[]>}|null} [i.sourceMap]
 * @param {{parseRate:number, semanticRate:number}} [i.thresholds]
 */
export function buildHaskellCoverage(i) {
  const files = i.files || {};
  const th = { ...DEFAULT_THRESHOLDS, ...(i.thresholds || {}) };
  const parses = i.parses instanceof Map ? i.parses : new Map(Object.entries(i.parses || {}));
  const ir = i.ir || null;
  const index = packageIndex(files);
  const byFile = {};
  const skipped = [];

  const sizeSkipped = new Map((i.sizeSkipped || []).filter((x) => formOf(x.file)).map((x) => [norm(x.file), x]));
  const policy = new Set((i.policyExcluded || []).map(norm).filter((f) => formOf(f)));
  const excl = new Set((i.excludedPaths || []).map(norm).filter((f) => formOf(f)));
  const present = Object.keys(files).map(norm).filter((f) => formOf(f));

  const add = (file, status) => { byFile[file] = { form: formOf(file), package: packageOf(file, index, i.sourceMap).name, ...status }; };

  for (const f of [...sizeSkipped.keys()]) {
    const s = sizeSkipped.get(f);
    add(f, { eligible: true, read: 'oversize', parse: 'not-attempted', ruleEvaluation: 'not-run', graphInclusion: 'not-in-graph', flowAnalysis: 'not-run', reason: `over the read cap (${s.bytes} > ${s.cap} bytes)` });
  }
  for (const f of policy) if (!byFile[f]) { add(f, { eligible: false, read: 'not-read', reason: 'default-ignored directory' }); skipped.push({ file: f, reason: 'default-ignored directory' }); }
  for (const f of excl) if (!byFile[f]) { add(f, { eligible: false, read: 'not-read', reason: 'build-output directory' }); skipped.push({ file: f, reason: 'build-output directory' }); }

  const familyRan = (id) => !!(i.ruleRuns && i.ruleRuns[id] && i.ruleRuns[id].ran);
  const staticRulesRan = familyRan('hs-security-rules') && familyRan('hs-web');

  for (const f of present.sort()) {
    if (byFile[f]) continue;
    const form = formOf(f);
    const p = parses.get(f);
    const parse = !p ? 'not-attempted' : p.status; // parsed | parsed_with_errors | failed | budget_exceeded | missing_grammar
    const parsedOk = parse === 'parsed' || parse === 'parsed_with_errors';
    // The rule modules and the IR read `.hs` only; every other form is parse-only and is said to be.
    const plain = form === 'hs';
    const ruleEvaluation = !plain ? 'unsupported-form' : !parsedOk ? 'not-run' : (staticRulesRan ? 'evaluated' : 'not-run');
    const irFile = ir && ir.perFile && ir.perFile[f];
    const graphInclusion = !plain ? 'parse-only' : (irFile ? 'included' : 'not-in-graph');
    let flowAnalysis;
    let fnDiscovered = p && Array.isArray(p.functions) ? p.functions.length : 0;
    let fnLowered = 0; let fnIncomplete = 0;
    if (irFile) {
      const fns = irFile.functions.filter((x) => !(x.hs && x.hs.kind === 'module-init'));
      fnLowered = fns.length; fnIncomplete = fns.filter((x) => x.hs && x.hs.incomplete).length;
      fnDiscovered = Math.max(fnDiscovered, fnLowered);
    }
    const capped = ir && (ir.diagnostics || []).some((d) => d.file === f && (d.kind === 'function-cap' || d.kind === 'ir-lowering-failure' || d.kind === 'ir-parse-failure'));
    if (!plain) flowAnalysis = 'unsupported-form';
    else if (!i.deepEnabled) flowAnalysis = 'not-run:deep-analysis-disabled';
    else if (graphInclusion !== 'included') flowAnalysis = 'not-run:not-in-graph';
    else if (capped || fnIncomplete > 0 || parse === 'parsed_with_errors') flowAnalysis = 'partial';
    else flowAnalysis = 'completed';
    const boundaries = p && Array.isArray(p.boundaries) ? [...new Set(p.boundaries.map((b) => b.kind))].sort() : [];
    add(f, {
      eligible: true, read: 'read', parse, ruleEvaluation, graphInclusion, flowAnalysis,
      functions: { discovered: fnDiscovered, lowered: fnLowered, incomplete: fnIncomplete },
      ...(boundaries.length ? { boundaries } : {}),
      ...(p && p.errors && p.errors.length ? { parseErrors: p.errors.length } : {}),
    });
  }

  const rows = Object.entries(byFile);
  const eligible = rows.filter(([, r]) => r.eligible);
  const eligibleHs = eligible.filter(([f]) => isPlainHs(f));

  const byForm = {};
  for (const [f, r] of rows) { const k = r.form; (byForm[k] = byForm[k] || { discovered: 0, eligible: 0, parsed: 0, parsedWithErrors: 0, failed: 0 }); byForm[k].discovered++; if (r.eligible) byForm[k].eligible++; if (r.parse === 'parsed') byForm[k].parsed++; else if (r.parse === 'parsed_with_errors') byForm[k].parsedWithErrors++; else if (r.eligible) byForm[k].failed++; }

  const byPackage = {};
  for (const [, r] of rows) {
    const e = (byPackage[r.package] = byPackage[r.package] || { discovered: 0, eligible: 0, parsed: 0, semanticComplete: 0 });
    e.discovered++; if (r.eligible) e.eligible++; if (r.parse === 'parsed') e.parsed++; if (r.flowAnalysis === 'completed') e.semanticComplete++;
  }

  const parsedHs = eligibleHs.filter(([, r]) => r.parse === 'parsed').length;
  const semanticHs = eligibleHs.filter(([, r]) => r.flowAnalysis === 'completed').length;
  const fn = { discovered: 0, lowered: 0, incomplete: 0 };
  for (const [, r] of eligible) if (r.functions) { fn.discovered += r.functions.discovered; fn.lowered += r.functions.lowered; fn.incomplete += r.functions.incomplete; }
  const unresolvedCalls = ir && ir.callGraph && Array.isArray(ir.callGraph.unresolved) ? ir.callGraph.unresolved.length : (ir ? 0 : null);

  const families = RULE_FAMILIES.map((fam) => {
    const run = (i.ruleRuns && i.ruleRuns[fam.id]) || null;
    const ranDeep = fam.needsDeep ? (i.deepEnabled && !!ir) : true;
    const ran = !!(run && run.ran) && ranDeep;
    // A caller that did not report rule runs (a direct assurance call, not an engine scan) gets 'not-reported': unknown, not a failure.
    if (!i.ruleRuns) return { id: fam.id, label: fam.label, ran: null, status: 'not-reported', findings: null };
    // Each family's outcome is its own: one family failing never changes what another reports. A failure carries the whole record (stage,
    // expected and received types, stack with repository-relative paths), and a family that ran lists the modules it could not process.
    const holesOf = run && Array.isArray(run.holes) ? run.holes : [];
    return {
      id: fam.id, label: fam.label, ran, status: ran ? 'executed' : (fam.needsDeep && !i.deepEnabled ? 'not-run:deep-analysis-disabled' : (run && run.failed ? `failed:${run.failed}` : 'not-run')), findings: run && Number.isInteger(run.findings) ? run.findings : null,
      ...(run && run.failure && !ran ? { failure: run.failure } : {}),
      ...(holesOf.length ? { holes: holesOf.length } : {}),
    };
  });

  // Named holes (P0-1 item 2): every module, route, function or manifest that could not be processed, by path, with the stage and the reason.
  // A hole is never an empty successful result: the family or the graph continued without that one input, and says so here.
  const holes = [];
  for (const fam of RULE_FAMILIES) {
    const run = (i.ruleRuns && i.ruleRuns[fam.id]) || null;
    for (const h of (run && Array.isArray(run.holes) ? run.holes : [])) holes.push({ kind: h.kind || 'module', family: fam.id, file: h.file || null, ...(h.line ? { line: h.line } : {}), stage: (h.failure && h.failure.stage) || fam.id, reason: (h.failure && h.failure.message) || h.detail || 'not processed', ...(h.detail ? { detail: h.detail } : {}), ...(h.failure ? { failure: h.failure } : {}) });
  }
  for (const d of (ir && ir.diagnostics) || []) {
    if (!d || !['ir-parse-failure', 'ir-lowering-failure', 'call-graph-failure'].includes(d.kind)) continue;
    holes.push({ kind: d.kind === 'ir-parse-failure' ? 'module' : 'function', family: 'ir-taint', file: d.file || null, ...(d.line ? { line: d.line } : {}), stage: (d.failure && d.failure.stage) || d.kind, reason: String(d.detail || d.kind), ...(d.function ? { detail: d.function } : {}), ...(d.failure ? { failure: d.failure } : {}) });
  }
  try {
    const manifests = i.manifests && typeof i.manifests === 'object' ? i.manifests : Object.fromEntries(Object.entries(files).filter(([p, t]) => typeof t === 'string' && (/\.cabal$/i.test(p) || /(?:^|\/)package\.yaml$/i.test(p))));
    for (const m of (exposedModuleIndex(manifests).failed || [])) holes.push({ kind: 'manifest', family: 'hs-manifests', file: norm(m.manifest), stage: 'haskell-manifest-parse', reason: m.reason, ...(m.detail ? { detail: m.detail } : {}) });
  } catch (err) { holes.push({ kind: 'manifest', family: 'hs-manifests', file: null, stage: 'haskell-manifest-index', reason: String((err && err.message) || err).slice(0, 200) }); }
  if (i.irFailure) holes.push({ kind: 'project', family: 'ir-taint', file: null, stage: i.irFailure.stage || 'haskell-project-ir', reason: i.irFailure.message, failure: i.irFailure });
  holes.sort((a, b) => (String(a.file || '') + a.kind < String(b.file || '') + b.kind ? -1 : 1));

  const reasons = [];
  const limitations = [];
  // A parse or lowering failure of one declaration is already counted against the semantic rate (the file is `partial`), so it is listed as a
  // hole and is not a second reason. Everything else here is an input the pipeline had no account of before: a module a rule family could not
  // finish, a manifest that could not be read, a function the call graph could not link, a project IR that could not be built.
  const stated = holes.filter((h) => !(h.family === 'ir-taint' && h.kind !== 'project' && h.stage !== 'haskell-call-graph'));
  if (stated.length) {
    const byKind = {};
    for (const h of stated) byKind[h.kind] = (byKind[h.kind] || 0) + 1;
    reasons.push(`${stated.length} input(s) could not be processed and are named holes (${Object.entries(byKind).sort().map(([k, n]) => `${n} ${k}`).join(', ')}); first: ${stated[0].file || stated[0].stage} (${String(stated[0].reason).slice(0, 120)})`);
  }
  if (present.length + sizeSkipped.size > 0) {
    if (!i.deepEnabled) reasons.push('deep analysis is disabled: no Haskell data-flow analysis ran');
    for (const f of families) if (f.ran === false && !(f.id === 'ir-taint' && !i.deepEnabled) && f.id !== 'hs-sca') reasons.push(`rule family ${f.id} did not run (${f.status})`);
    const pr = rate(parsedHs, eligibleHs.length);
    const sr = rate(semanticHs, eligibleHs.length);
    if (pr !== null && pr < th.parseRate) reasons.push(`parse success ${(pr * 100).toFixed(1)}% is below ${(th.parseRate * 100)}% of eligible .hs files`);
    if (sr !== null && sr < th.semanticRate) reasons.push(`semantic analysis completed for ${(sr * 100).toFixed(1)}% of eligible .hs files, below ${(th.semanticRate * 100)}%`);
    const nonHs = eligible.filter(([f]) => !isPlainHs(f)).length;
    if (nonHs) limitations.push(`${nonHs} eligible file(s) in a non-.hs form (.lhs, .hs-boot, .hsig, .hsc) are parse-only: no rules or data-flow analysis`);
  }

  const incompleteEntries = eligibleHs.filter(([, r]) => r.parse !== 'parsed' || r.flowAnalysis !== 'completed')
    .map(([file, r]) => ({ file, parse: r.parse, flowAnalysis: r.flowAnalysis })).slice(0, 500);
  const mains = [];
  if (ir && ir.callGraph && ir.callGraph.functions) {
    for (const f of ir.callGraph.functions.values()) if (/\.main$/.test(f.name || '') && byFile[f.file] && byFile[f.file].flowAnalysis !== 'completed') mains.push({ name: f.name, file: f.file, flowAnalysis: byFile[f.file].flowAnalysis });
  }

  // Work completed and work remaining when a limit stopped the analysis (PRD FR 02). A file is remaining when its parse hit a
  // budget or its flow analysis did not complete. Nothing is sampled: the lists are exhaustive up to the cap, in path order, so a
  // rerun over the same inputs names the same files. `resume` says only what the scanner can do today (assurance.js adds the
  // effective budgets and the comparison with the previous scan's record, language/haskell-budget-state.js).
  const remaining = eligibleHs.filter(([, r]) => r.parse === 'budget_exceeded' || (r.parse === 'parsed' && r.flowAnalysis !== 'completed' && r.flowAnalysis !== 'not-applicable'))
    .map(([file, r]) => ({ file, parse: r.parse, flowAnalysis: r.flowAnalysis })).sort((a, b) => (a.file < b.file ? -1 : 1));
  const budget = {
    exhausted: eligibleHs.some(([, r]) => r.parse === 'budget_exceeded'),
    completedFiles: eligibleHs.length - remaining.length,
    remainingFiles: remaining.length,
    remaining: remaining.slice(0, 500),
    remainingTruncated: remaining.length > 500,
    // The Haskell pass parses every eligible file on every scan: nothing is reused from a previous run, so there is no resume.
    resume: { supported: false, toFinish: 'raise the named parse budget with AGENTIC_SECURITY_HASKELL_PARSE_BUDGETS (name=value,...) and rescan; a file whose flow analysis did not run needs deep analysis on. The remaining files are never skipped silently, and the capability stays incomplete until they are analysed' },
  };
  // The full list (not capped) for the persisted record in haskell-budget-state.js; non-enumerable so the report shape is unchanged.
  Object.defineProperty(budget, 'remainingAll', { value: remaining, enumerable: false });
  const hasHaskell = present.length + sizeSkipped.size + policy.size + excl.size > 0;
  // COV-01: the counts a reader needs to check the rates, for files and for functions separately. Every eligible .hs file is in exactly one
  // of completed / unresolved / failed / timedOut / notRun, so the five add up to `eligible`. A file in a parse-only form (.lhs, .hs-boot,
  // .hsig, .hsc) is counted on its own and is in no rate. `excluded` files were never read (path policy, build output), so they are outside
  // the denominator and their functions are unknown (null), never zero.
  const fileCounts = { eligible: eligibleHs.length, completed: 0, unresolved: 0, failed: 0, timedOut: 0, notRun: 0, excluded: rows.length - eligible.length, parseOnly: eligible.length - eligibleHs.length };
  for (const [, r] of eligibleHs) {
    if (r.flowAnalysis === 'completed') fileCounts.completed++;
    else if (r.parse === 'budget_exceeded' || r.parse === 'timed_out') fileCounts.timedOut++;
    else if (r.flowAnalysis === 'partial') fileCounts.unresolved++;
    else if (r.flowAnalysis === 'not-run:deep-analysis-disabled') fileCounts.notRun++;
    else fileCounts.failed++;   // not read (over the size cap), not parsed, or parsed and absent from the graph
  }
  const fnTimedOut = eligibleHs.filter(([, r]) => r.parse === 'budget_exceeded' || r.parse === 'timed_out').reduce((n, [, r]) => n + ((r.functions && r.functions.discovered) || 0), 0);
  const fnNotRun = eligibleHs.filter(([, r]) => r.flowAnalysis === 'not-run:deep-analysis-disabled').reduce((n, [, r]) => n + ((r.functions && r.functions.discovered) || 0), 0);
  const functionCounts = {
    eligible: fn.discovered, completed: Math.max(0, fn.lowered - fn.incomplete), unresolved: fn.incomplete,
    failed: Math.max(0, fn.discovered - fn.lowered - fnTimedOut - fnNotRun), timedOut: fnTimedOut, notRun: fnNotRun, excluded: null,
  };
  return {
    schema: COVERAGE_SCHEMA,
    present: hasHaskell,
    // `complete` only when every stage that was required ran to completion; never inferred from a zero-finding scan.
    capability: { status: !hasHaskell ? 'not-applicable' : (reasons.length || sizeSkipped.size) ? 'incomplete' : 'complete', reasons, limitations },
    totals: { discovered: rows.length, eligible: eligible.length, eligibleHs: eligibleHs.length, skipped: skipped.length },
    byForm, byPackage,
    stages: {
      parse: { success: parsedHs, partial: eligibleHs.filter(([, r]) => r.parse === 'parsed_with_errors').length, failed: eligibleHs.filter(([, r]) => !['parsed', 'parsed_with_errors'].includes(r.parse)).length, rate: rate(parsedHs, eligibleHs.length) },
      semantic: { completed: semanticHs, rate: rate(semanticHs, eligibleHs.length) },
    },
    functions: fn,
    counts: { files: fileCounts, functions: functionCounts },
    holes: holes.slice(0, 500),
    holesTotal: holes.length,
    unresolvedCalls,
    ruleFamilies: families,
    thresholds: th,
    meetsThresholds: hasHaskell ? ((rate(parsedHs, eligibleHs.length) ?? 1) >= th.parseRate && (rate(semanticHs, eligibleHs.length) ?? 1) >= th.semanticRate) : null,
    incompleteEntries,
    incompleteMains: mains,
    budget,
    skipped: skipped.slice(0, 500),
    byFile,
  };
}
