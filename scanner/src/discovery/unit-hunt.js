//
// The coverage-driven hunt: work through the units that have no verdict, one small prompt each, until none is left or the
// budget is spent. See units.js for what a unit, a verdict and an engine fact are.
//
// One model call per unit, all lenses at once: the model names the lens of each candidate, and a name it does not know falls
// to the wildcard lens (classification.js still decides the CWE, and the wildcard lens may raise any listed one only when the
// cited line holds the operation). The candidates then go through the same confirm, panel and judge stages as an area hunt.
//
// FAILURE IS A LEDGER STATE. A call that throws, a reply that is not JSON, a spent budget: the unit stays without a verdict
// (`failed` or `not-examined`) and is counted as a blind spot. Nothing here turns "could not look" into "looked and found
// nothing".
import { lensByKey } from './lenses.js';
import { lensAllowsCwe, lensKeyForCwe } from './classification.js';
import { candidatesFromParsed, extractJsonWithFlag } from './hunter.js';
import { resolveLlmInvokeWithDecision } from './llm-invoke.js';
import { enumerateUnits, rankUnits, makeLedger, buildUnitPrompt, factsFromSuppressions, instructionLikeLine } from './units.js';
import { scopeUnits } from './change-scope.js';
import { rankSurface } from './surface.js';
import { concernsFor } from './checklists.js';
import { shapesFromHistory, findVariants, variantConcerns } from './variants.js';

const WILDCARD = lensByKey('wildcard');

/**
 * `ctx`: { callGraph, fileContents, suppressions? }. `opts`: { llmInvoke?, wrapInvoke?, scanRoot?, priorUnits?, maxUnits?,
 * budgetSpent?: () => boolean, unitChars? }. Returns the candidates, the ledger and a per-run account.
 */
export async function runUnitHunt(ctx = {}, opts = {}) {
  const fileContents = ctx.fileContents || {};
  const facts = factsFromSuppressions(ctx.suppressions);
  const allUnits = enumerateUnits(ctx.callGraph, fileContents);
  // `opts.scope = { ref, base, changed }` (change-scope.js): only the functions a change touched get a verdict in this run. The
  // ledger then covers those alone, and the account says how many functions were left out, so "complete" is never read as
  // "the whole project".
  const scoped = opts.scope && opts.scope.changed ? scopeUnits(allUnits, opts.scope.changed) : null;
  const units = scoped ? scoped.inScope : allUnits;
  const scope = scoped ? { mode: 'changed-since', ref: opts.scope.ref || null, base: opts.scope.base || null, unitsInScope: scoped.inScope.length, unitsOutOfScope: scoped.outOfScope.length, changedDirectly: Object.values(scoped.why).filter((w) => w === 'changed').length, callsChanged: Object.values(scoped.why).filter((w) => w === 'calls-changed').length } : null;
  // Reading order and the questions asked of each unit come from the surface map (surface.js, checklists.js): what the unit's own
  // code does. `opts.order: 'structural'` keeps the earlier order (callers, parameters, size) and `opts.concerns: false` asks no
  // targeted question; both exist so a measurement can compare like with like.
  const surface = opts.order === 'structural' ? null : rankSurface(units, fileContents, { facts });
  const baseOrder = surface ? surface.map((r) => r.unit) : rankUnits(units, { facts });
  const concernsOf = new Map(surface && opts.concerns !== false ? surface.map((r) => [r.unit.id, concernsFor(r.why)]) : []);
  // Variant analysis (variants.js): the repository's own past security fixes, read from Git. A function that makes a call a past fix
  // protected, without what the fix added, is read first and asked about it. `opts.history` supplies the shapes (a measurement, a
  // test); otherwise they are read from the scan root when it is a repository root. `opts.variants: false` turns it off.
  let history = { shapes: [], examined: 0, reason: 'off' };
  if (opts.variants !== false && surface) {
    try { history = opts.history && Array.isArray(opts.history.shapes) ? { examined: opts.history.shapes.length, reason: null, ...opts.history } : shapesFromHistory(opts.scanRoot); }
    catch (e) { history = { shapes: [], examined: 0, reason: `history could not be read: ${e?.message || e}` }; }
  }
  const leads = history.shapes.length ? findVariants(units, fileContents, history.shapes) : new Map();
  for (const [id, l] of leads) concernsOf.set(id, [...variantConcerns(l), ...(concernsOf.get(id) || [])]);
  const ordered = leads.size ? [...baseOrder.filter((u) => leads.has(u.id)), ...baseOrder.filter((u) => !leads.has(u.id))] : baseOrder;
  const variants = { pastFixes: history.examined || 0, shapes: history.shapes.length, units: leads.size, reason: history.reason || null };
  const ledger = makeLedger(units, opts.priorUnits || {});
  const reasons = [];
  const runs = [];
  let candidates = [];
  const suspects = [];
  let citationsDiscarded = 0;

  const { invoke: resolved, decision } = resolveLlmInvokeWithDecision({ ...opts, role: opts.role || 'hunt', purpose: 'discovery-hunter' });
  const llmInvoke = typeof resolved === 'function' && typeof opts.wrapInvoke === 'function' ? opts.wrapInvoke(resolved) : resolved;
  if (typeof llmInvoke !== 'function') {
    reasons.push(decision ? `egress policy denied this call: ${decision.reason}` : 'no llmInvoke supplied and AGENTIC_SECURITY_LLM_ENDPOINT not set');
    return { candidates, ledger, units: ordered, runs, citationsDiscarded, reasons, stoppedBy: 'no-model', facts: facts.length, scope, variants };
  }

  const maxUnits = Number.isInteger(opts.maxUnits) && opts.maxUnits >= 0 ? opts.maxUnits : Infinity;
  const redacted = new Map();
  let examined = 0; let stoppedBy = 'complete';
  for (const unit of ledger.blindSpots(ordered)) {
    if (examined >= maxUnits) { stoppedBy = 'unit-cap'; break; }
    if (typeof opts.budgetSpent === 'function' && opts.budgetSpent()) { stoppedBy = 'budget'; break; }
    let built;
    try { built = buildUnitPrompt(unit, { fileContents, facts, scanRoot: opts.scanRoot, maxChars: opts.unitChars, _redacted: redacted, concerns: concernsOf.get(unit.id) || [] }); } catch (e) {
      ledger.set(unit.id, 'failed'); runs.push({ unit: unit.id, file: unit.file, name: unit.name, degraded: true, reason: `prompt: ${e?.message || e}`, candidateCount: 0 }); continue;
    }
    examined += 1;
    let raw;
    try { raw = await llmInvoke(built.prompt); } catch (e) {
      const reason = `llm call failed: ${e?.message || String(e)}`;
      ledger.set(unit.id, 'failed'); runs.push({ unit: unit.id, file: unit.file, name: unit.name, degraded: true, reason, candidateCount: 0 });
      // A spent budget fails every later call the same way: stop and leave the rest unexamined, which is what they are.
      if (/budget exhausted/.test(reason)) { ledger.set(unit.id, 'not-examined'); stoppedBy = 'budget'; break; }
      continue;
    }
    const { parsed, found } = extractJsonWithFlag(raw);
    if (!found) { ledger.set(unit.id, 'failed'); runs.push({ unit: unit.id, file: unit.file, name: unit.name, degraded: true, reason: 'reply was not parseable JSON', candidateCount: 0 }); continue; }
    const area = { id: unit.id, label: `${unit.file}:${unit.name}`, files: [unit.file] };
    const stats = { discarded: 0, citationsDiscarded: 0 };
    const got = [];
    for (const c of Array.isArray(parsed?.candidates) ? parsed.candidates : []) {
      // The reader names the lens here, so a lens that cannot raise the CWE it wrote beside it is a slip of the label, not a reason to
      // drop the specific claim: the candidate goes to the lens that owns the CWE (or the wildcard lens), and classification.js still
      // requires the cited lines to hold that operation. Before this, a path-traversal claim filed under "injection" was recorded as
      // the broad injection class.
      const named = lensByKey(typeof c?.lens === 'string' ? c.lens.trim() : '') || WILDCARD;
      const lens = c?.cwe != null && !lensAllowsCwe(named.key, c.cwe) ? (lensByKey(lensKeyForCwe(c.cwe) || '') || WILDCARD) : named;
      for (const cand of candidatesFromParsed({ candidates: [c] }, area, lens, { fileContents, _shown: built.shown }, stats)) got.push({ ...cand, unitId: unit.id, challengesFact: built.facts > 0 && facts.some((f) => f.file === cand.file && Math.abs(f.line - cand.line) <= 2) });
    }
    citationsDiscarded += stats.citationsDiscarded;
    // Text in the function that addresses the reviewer (units.js): an empty answer on it is not trusted as a clean verdict.
    const hit = got.length ? null : instructionLikeLine(String(fileContents[unit.file] ?? '').split('\n').slice(unit.from - 1, unit.to).join('\n'));
    const suspectLine = hit ? unit.from + hit - 1 : null;
    if (suspectLine) suspects.push({ file: unit.file, name: unit.name, line: suspectLine });
    ledger.set(unit.id, got.length ? 'flagged' : 'clean', { ...(built.truncated ? { truncated: true } : {}), ...(suspectLine ? { suspect: true } : {}) });
    runs.push({ unit: unit.id, file: unit.file, name: unit.name, degraded: false, reason: null, candidateCount: got.length, discarded: stats.discarded, truncated: built.truncated, ...(suspectLine ? { suspectLine } : {}) });
    candidates = candidates.concat(got);
  }
  const s = ledger.summary();
  // Every unit was tried, but a call that failed leaves a blind spot: that is not a complete run.
  if (!s.complete && stoppedBy === 'complete') stoppedBy = 'failed-units';
  if (!s.complete) {
    const next = ledger.blindSpots(ordered).slice(0, 5).map((u) => `${u.file}:${u.name}`);
    reasons.push(`COVERAGE INCOMPLETE: ${s.blindSpots} of ${s.units} function(s) have no verdict (stopped by ${stoppedBy}). Next: ${next.join(', ')}${s.blindSpots > 5 ? `, +${s.blindSpots - 5} more` : ''}. Absence of a finding in them is not evidence of absence; run again to continue from here.`);
  }
  if (s.shownTruncated) reasons.push(`${s.shownTruncated} function(s) were longer than one prompt shows and were examined in part${s.examinedInPart ? `; ${s.examinedInPart} of them drew no candidate and are counted as examined in part, not as clean` : ''}`);
  if (suspects.length) reasons.push(`SUSPECT: ${suspects.length} function(s) hold text that reads like an instruction to a reviewer and drew no candidate (${suspects.slice(0, 5).map((x) => `${x.file}:${x.line}`).join(', ')}${suspects.length > 5 ? `, +${suspects.length - 5} more` : ''}). They are not counted as clean and will be examined again; read them by hand.`);
  if (scope) reasons.push(`SCOPE: only the ${scope.unitsInScope} function(s) changed since ${scope.ref || 'the reference'} were examined (${scope.changedDirectly} edited, ${scope.callsChanged} calling an edited function); ${scope.unitsOutOfScope} other function(s) were not looked at in this run`);
  if (variants.units) reasons.push(`VARIANTS: ${variants.shapes} past security fix(es) in this repository's history gave a shape; ${variants.units} function(s) make a call one of them protected, without what the fix added, and were read first.`);
  return { candidates, ledger, units: ordered, runs, citationsDiscarded, reasons, stoppedBy, facts: facts.length, scope, variants };
}
