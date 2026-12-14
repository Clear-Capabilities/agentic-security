// Whether a live scan of one pinned project is a measurement. The deep pass has a wall-clock budget (AGENTIC_SECURITY_DEEP_TIMEOUT_MS), so
// on a loaded machine it stops early and reports fewer findings; comparing that run with the stored measurement site by site reports the
// machine's load as an engine change. Only the load-dependent stops make a run invalid: the deadline, an overrun of the budget, a deep pass
// that failed or did not run, or a result with no record of the deep pass. Limits that happen the same way on every run (function limit,
// a pre-pass that does not converge) were in the stored measurement too, so they do not.
//
// `row.deep` is written by bench/dag/dev-realcode/scan.mjs: { enabled, failure, incomplete: [{reason, count, example}], overBudgetMs }.

const LOAD_DEPENDENT = new Set(['deadline']);

export function deepCompletion(row) {
  const d = row && row.deep;
  if (!d) return { valid: false, why: 'no record of the deep pass in this result' };
  if (!d.enabled) return { valid: false, why: 'the deep pass did not run' };
  if (d.failure) return { valid: false, why: `the deep pass failed: ${String(d.failure).slice(0, 160)}` };
  if (d.overBudgetMs) return { valid: false, why: `the deep pass overran its budget (${d.overBudgetMs} ms)` };
  const stops = (d.incomplete || []).filter((i) => LOAD_DEPENDENT.has(i.reason));
  if (stops.length) return { valid: false, why: `the deep pass stopped at its deadline (${stops.map((s) => `${s.count}x ${s.example || s.reason}`).join('; ')})` };
  return { valid: true };
}

export function invalidLiveRuns(rows) {
  const out = [];
  for (const r of rows) { const c = deepCompletion(r); if (!c.valid) out.push({ id: r.id, why: c.why }); }
  return out;
}
