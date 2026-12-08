// Review tier: which findings the default output shows.
//
// Every rule's findings were sampled on real, maintained projects and labelled (posture/rule-evidence.js, built by
// bench/dag/dev-realcode/rule-evidence.mjs). A rule whose sample contained no real finding has not shown it can be trusted on
// such code, so its findings are tier `possible`: kept in the scan, listed under their own heading on request, and left out of
// the default list, the counts and the exit code. Everything else is tier `main`:
//   - a rule with at least one real finding in its sample;
//   - a rule that was never measured (too few findings on the projects to sample): absence of evidence is not counted against it;
//   - any finding the engine PROVED by running it, and any finding with a traced data flow that names its source, whatever its rule.
//
// The key is the sampler's own: `parser|family`, both read off the finished finding, within the language set the file belongs to. This is a property of the RULE, not of the
// one finding, so it lives beside `disposition` and `confidenceTier` and replaces neither.
import EVIDENCE from './rule-evidence.js';

export const MIN_SAMPLE = 5;
export const TIER_POSSIBLE = 'possible';
const TIER_MAIN = 'main';

const TRACED_PARSERS = new Set(['IR-TAINT', 'MULTI-SINK']);

const ruleKeyOf = (f) => `${(f && f.parser) || 'unknown'}|${(f && f.family) || 'unknown'}`;

// The evidence for `key` on the language set `file` belongs to; null when the rule was not measured for that kind of file.
// Evidence is per set: Python findings are judged by the Python sample, JavaScript and TypeScript findings by theirs, and a
// file of any other language has no evidence at all.
export function ruleEvidence(key, file, table = EVIDENCE) {
  const bySet = table && table.rules ? table.rules[key] : null;
  if (!bySet) return null;
  // A cross-file finding names two files ("write.js -> read.js"); the place it is reported at is the last one.
  const f = String(file || '').split(' -> ').pop();
  for (const s of table.sets || []) {
    if (bySet[s.set] && new RegExp(s.files, 'i').test(f)) return { set: s.set, sampled: bySet[s.set].sampled, real: bySet[s.set].real, ...(bySet[s.set].unnamed ? { unnamed: bySet[s.set].unnamed } : {}) };
  }
  return null;
}

function executionProven(f) {
  return !!f && (f.executionProven === true || f.proofTier === 'execution-proven' || f.proven === true);
}

// Does a traced finding say where its data came from? The origins are `sourceRoots` when the trace passed through a call
// (the hops followed back to what tainted the arguments), otherwise `source`, otherwise the first step of `chain`. An origin
// that is only "the return value of f" (`interproc-return:`) is a hop the engine could not follow back, not an origin.
export function namesSource(f) {
  if (!f) return false;
  const roots = Array.isArray(f.sourceRoots) && f.sourceRoots.length ? f.sourceRoots
    : f.source ? [f.source]
      : Array.isArray(f.chain) ? f.chain.filter((s) => s && s.kind !== 'sink').slice(0, 1) : [];
  return roots.some((r) => r && typeof r.label === 'string' && r.label !== '' && !r.label.startsWith('interproc-return:'));
}

export function reviewTierOf(f, table = EVIDENCE) {
  if (!f || f.severity === 'info') return TIER_MAIN;
  if (executionProven(f)) return TIER_MAIN;
  // A finding with a traced data flow (the taint engine followed a value from a source to the sink) names its own evidence
  // step by step, so a reader can check it; it stays in the main list whatever the rule's sample said. That holds only when
  // the flow really names where the value came from (`namesSource`): the engine also reports a sink reached from a parameter
  // of a function nobody calls, with an empty trace, and that finding has nothing for a reader to check. It is judged by its
  // rule's sample like any other.
  if (TRACED_PARSERS.has(f.parser) && namesSource(f)) return TIER_MAIN;
  const ev = ruleEvidence(ruleKeyOf(f), f.file, table);
  // A traced finding that names no source, of a rule whose such findings were measured on their own: that measurement decides, not the
  // pooled sample, which also holds the rule's findings that do name a source and are never decided here.
  if (ev && ev.unnamed && TRACED_PARSERS.has(f.parser) && ev.unnamed.sampled >= MIN_SAMPLE) return ev.unnamed.real === 0 ? TIER_POSSIBLE : TIER_MAIN;
  if (ev && ev.sampled >= MIN_SAMPLE && ev.real === 0) return TIER_POSSIBLE;
  return TIER_MAIN;
}

// Stamp `reviewTier` (and, for the possible tier, the evidence behind it) on every finding, in place. Returns the possible count.
export function annotateReviewTier(findings, table = EVIDENCE) {
  let possible = 0;
  for (const f of findings || []) {
    if (!f || typeof f !== 'object') continue;
    const tier = reviewTierOf(f, table);
    f.reviewTier = tier;
    if (tier === TIER_POSSIBLE) { possible++; f.reviewTierEvidence = { rule: ruleKeyOf(f), ...ruleEvidence(ruleKeyOf(f), f.file, table) }; }
    else delete f.reviewTierEvidence;
  }
  return possible;
}

export const isPossibleTier = (f) => !!f && f.reviewTier === TIER_POSSIBLE;
