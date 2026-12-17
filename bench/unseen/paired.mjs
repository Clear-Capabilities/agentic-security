// Paired scoring for the unseen set: a detection counts only when it tells the vulnerable version from the fixed one.
//
// Pure: no filesystem, no clock, no network, no randomness (the bootstrap is seeded from the protocol hash).
//
// INPUT. The per-entry rows bench/independent/runner.mjs already produces. Three of its fields decide the verdict:
//   tpLocal      1 when a finding of the labelled weakness class landed on the lines the fix changed, in the vulnerable tree
//   survivedFix  1 when such a finding is still on the lines the fix produced, in the fixed tree
//   fpLocal      1 when such a finding is on the fixed tree only
//
// VERDICTS, one per entry:
//   detected       tpLocal and not survivedFix: the engine reported the defect and stopped reporting it once it was fixed
//   undiscriminated tpLocal and survivedFix: the same report on both versions, so it says nothing about the defect
//   post-only      fpLocal: a report on the fixed version alone
//   missed         none of the above
//
// COUNTS. A `detected` entry is a true positive. `undiscriminated` and `post-only` are each one false positive AND one false negative:
// the defect was not told apart, and a report was made that a reader would have to dismiss. `missed` is a false negative. So
//   paired recall    = detected / scored entries
//   paired precision = detected / (detected + undiscriminated + post-only)
//
// WHAT IS NEVER IN THE OUTPUT. A verdict row carries the entry id, its language, its weakness class, its tier and its verdict. No path,
// no line, no finding text and no source: a missed unseen entry stays unread (protocol rule 3). `verdictRow` is the only place a row is
// built, and the test pins its key set.
import { groupedBootstrap, wilsonInterval, f1Of, precisionOf, recallOf } from '../../scanner/src/posture/evaluation/interval.js';
import { groupTargets } from '../../scanner/src/posture/evaluation/grouping.js';

export const VERDICTS = Object.freeze(['detected', 'undiscriminated', 'post-only', 'missed']);
export const TIERS = Object.freeze(['confirmed', 'lead', 'untiered']);
export const VERDICT_ROW_KEYS = Object.freeze(['id', 'language', 'cwe', 'tier', 'verdict']);

export function verdictOf(row) {
  if (row.tpLocal === 1) return row.survivedFix === 1 ? 'undiscriminated' : 'detected';
  if (row.fpLocal === 1) return 'post-only';
  return 'missed';
}

/** The tier of the report an entry's verdict rests on. Until a witness gate exists every report is `untiered`. */
export function tierOf(row) {
  return TIERS.includes(row.detectionTier) ? row.detectionTier : 'untiered';
}

export function verdictRow(row) {
  return { id: String(row.id), language: row.language || null, cwe: row.cwe || null, tier: tierOf(row), verdict: verdictOf(row) };
}

const countsOf = (verdicts) => {
  const c = { tp: 0, fp: 0, fn: 0, tn: 0 };
  for (const v of verdicts) {
    if (v === 'detected') c.tp++;
    else if (v === 'missed') c.fn++;
    else { c.fp++; c.fn++; }
  }
  return c;
};

function metrics(rows, minEntries) {
  const c = countsOf(rows.map((r) => r.verdict));
  const byVerdict = Object.fromEntries(VERDICTS.map((v) => [v, rows.filter((r) => r.verdict === v).length]));
  const base = { entries: rows.length, byVerdict, tp: c.tp, fp: c.fp, fn: c.fn };
  if (rows.length < minEntries) return { ...base, status: 'insufficient_population', note: `${rows.length} scored entries, below ${minEntries}: counts only, no rate` };
  return {
    ...base, status: 'reportable',
    pairedRecall: recallOf(c), pairedPrecision: precisionOf(c), pairedF1: f1Of(c),
    recallInterval: wilsonInterval(c.tp, rows.length),
    precisionInterval: c.tp + c.fp > 0 ? wilsonInterval(c.tp, c.tp + c.fp) : { status: 'unmeasured', reason: 'nothing was reported' },
  };
}

const bucket = (rows, key) => {
  const out = {};
  for (const r of rows) (out[r[key] || '(unknown)'] ||= []).push(r);
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1)));
};

/**
 * @param {object} o
 * @param {object[]} o.rows             runner rows for scored entries
 * @param {object[]} [o.unscored]       [{ id, reason }]: in no denominator
 * @param {object[]} o.manifestEntries  the entries in scope (id, repo, cve, parentCommit, fixCommit)
 * @param {string} o.protocolHash       seeds the bootstrap
 * @param {number} [o.minEntries]
 */
export function scorePaired({ rows, unscored = [], manifestEntries, protocolHash, minEntries = 30 }) {
  const inScope = new Map(manifestEntries.map((e) => [e.id, e]));
  const seen = new Set(); const duplicates = []; const strangers = []; const verdicts = [];
  for (const r of rows) {
    if (seen.has(r.id)) { duplicates.push(r.id); continue; }
    seen.add(r.id);
    if (!inScope.has(r.id)) { strangers.push(r.id); continue; }
    verdicts.push(verdictRow(r));
  }
  const unscoredIds = [...new Set(unscored.map((u) => u.id))].filter((id) => inScope.has(id) && !seen.has(id));
  const unaccounted = manifestEntries.filter((e) => !seen.has(e.id) && !unscoredIds.includes(e.id)).map((e) => e.id);
  const denominators = {
    inScope: manifestEntries.length, scored: verdicts.length, unscored: unscoredIds.length, unaccounted: unaccounted.length,
    duplicateRows: duplicates, rowsNotInScope: strangers,
    reconciles: unaccounted.length === 0 && duplicates.length === 0 && strangers.length === 0,
    rule: 'in scope = scored + unscored + unaccounted; an unscored entry is in no denominator and is never a miss',
  };

  const { groupOf } = groupTargets(manifestEntries.map((e) => ({ id: e.id, upstream: e.repo, advisoryIds: [e.id, e.cve].filter(Boolean), preCommit: e.parentCommit, postCommit: e.fixCommit })));
  const view = (subset, label) => {
    const total = metrics(subset, minEntries);
    const units = subset.map((r) => ({ id: r.id, ...countsOf([r.verdict]) }));
    const interval = (stat, name) => groupedBootstrap({ units, groupOf, statistic: ({ total: t }) => stat(t), name: `paired:${label}:${name}`, protocolHash });
    return {
      total,
      intervals: total.status === 'reportable' ? { f1: interval(f1Of, 'f1'), precision: interval(precisionOf, 'precision'), recall: interval(recallOf, 'recall') } : { note: 'insufficient_population: no interval is computed' },
      byLanguage: Object.fromEntries(Object.entries(bucket(subset, 'language')).map(([k, v]) => [k, metrics(v, minEntries)])),
    };
  };
  // A tier view keeps every scored entry in the denominator: a report of another tier is treated as no report at all.
  const asTier = (tier) => verdicts.map((r) => (r.tier === tier || r.verdict === 'missed' ? r : { ...r, verdict: 'missed' }));
  return {
    schemaVersion: 1, definition: 'paired-localized', minEntriesForRate: minEntries, denominators,
    all: view(verdicts, 'all'),
    byTier: { confirmed: view(asTier('confirmed'), 'confirmed'), lead: view(asTier('lead'), 'lead') },
    verdicts: verdicts.sort((a, b) => (a.id < b.id ? -1 : 1)),
  };
}

/** Which registered stage targets a language's figures meet. `everydayPrecision` is measured elsewhere and is not judged here. */
export function stagesMet(m, targets) {
  if (!m || m.status !== 'reportable') return { status: 'unmeasured', reason: m ? m.note : 'no figures' };
  const out = {};
  for (const [stage, t] of Object.entries(targets)) {
    out[stage] = m.pairedRecall >= t.pairedRecall && m.pairedPrecision !== null && m.pairedPrecision >= t.confirmedPrecision && m.pairedF1 !== null && m.pairedF1 >= t.pairedF1;
  }
  return { status: 'measured', ...out };
}
