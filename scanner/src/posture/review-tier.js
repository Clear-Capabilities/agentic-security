// Review tier: which findings the default output shows.
//
// Every rule's findings were sampled on real, maintained projects and labelled (posture/rule-evidence.js, built by
// bench/dag/dev-realcode/rule-evidence.mjs). A rule whose sample contained no real finding has not shown it can be trusted on
// such code, so its findings are tier `possible`: kept in the scan, listed under their own heading on request, and left out of
// the default list, the counts and the exit code. Everything else is tier `main`:
//   - a rule with at least one real finding in its sample;
//   - a rule that was never measured (too few findings on the projects to sample): absence of evidence is not counted against it;
//   - any finding the engine PROVED by running it, and any finding with a traced data flow, whatever its rule.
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
    if (bySet[s.set] && new RegExp(s.files, 'i').test(f)) return { set: s.set, sampled: bySet[s.set].sampled, real: bySet[s.set].real };
  }
  return null;
}

function executionProven(f) {
  return !!f && (f.executionProven === true || f.proofTier === 'execution-proven' || f.proven === true);
}

export function reviewTierOf(f, table = EVIDENCE) {
  if (!f || f.severity === 'info') return TIER_MAIN;
  if (executionProven(f)) return TIER_MAIN;
  // A finding with a traced data flow (the taint engine followed a value from a source to the sink) names its own evidence
  // step by step, so a reader can check it; it stays in the main list whatever the rule's sample said.
  if (TRACED_PARSERS.has(f.parser)) return TIER_MAIN;
  const ev = ruleEvidence(ruleKeyOf(f), f.file, table);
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
