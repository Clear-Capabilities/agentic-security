// The ten effectiveness metrics: one table that says whether the tool got better, and a release-over-release comparison that
// refuses a silent trade (a gain on one metric paid for by an unrecorded loss on another).
//
// PURE: no fs, no child processes, no clock. `scripts/scorecard.mjs` gathers the inputs (the scorecard model it already builds,
// a few committed bench baselines, and the previous release tag's scorecard) and this module turns them into the model, the
// comparison and the Markdown. `evaluateEffectivenessGate` is the decision the release check `effectiveness-regression` applies.
//
// Three rules shape everything here:
//   1. A figure belongs to the engine that produced it. A component measured on an engine more than one minor version behind
//      is `stale`: it is printed as "unmeasured for this engine" with the old figure beside it, and it is never compared.
//   2. A metric with no instrument, or no data, is `unmeasured` with its reason. Nothing is estimated, and 0/0 is not a rate.
//      A component marked `informational` (a load-dependent figure) is reported when it moves and never decides a release.
//   3. A regression, or a measurement that existed last release and is gone now, fails the release unless this version's
//      changelog section carries `effectiveness-regression(<metric-id>): <reason>`.

export const EFFECTIVENESS_SCHEMA = 'agentic-security/effectiveness-metrics@1';
const CORPUS_TARGET = 500;
const EPS = 1e-9;

/** The ten, in display order. `guards` are the metrics that must be usable for an improvement on this one to count as guarded. */
export const METRICS = Object.freeze([
  { id: 'real-code-recall', group: 'Accuracy on code the tool has never seen', name: 'Real-code recall', guards: ['real-code-precision', 'verdict-flip'] },
  { id: 'real-code-precision', group: 'Accuracy on code the tool has never seen', name: 'Real-code precision', guards: ['real-code-recall'] },
  { id: 'verdict-flip', group: 'Accuracy on code the tool has never seen', name: 'Verdict-flip correctness', guards: [] },
  { id: 'regression-integrity', group: 'Engine depth and integrity', name: 'Regression integrity and corpus breadth', guards: ['verdict-flip'] },
  { id: 'deep-taint-recall', group: 'Engine depth and integrity', name: 'Deep-tier taint recall', guards: ['cost-repeatability'] },
  { id: 'calibration', group: 'Engine depth and integrity', name: 'Confidence calibration', guards: [] },
  { id: 'verified-fix', group: 'Outcomes for the user', name: 'Verified fix rate', guards: ['real-code-precision'] },
  { id: 'evidence-rate', group: 'Outcomes for the user', name: 'Evidence rate', guards: [] },
  { id: 'finding-resolution', group: 'Outcomes for the user', name: 'Finding resolution rate', guards: [] },
  { id: 'cost-repeatability', group: 'Operational', name: 'Cost and repeatability', guards: ['real-code-recall'] },
].map((m, i) => Object.freeze({ ...m, n: i + 1 })));

const usable = (c) => !!c && (c.status === 'measured' || c.status === 'committed');
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

/** True when `other` is the same major and at most one minor away from `engine` (x.y.z strings). */
export function withinOneMinor(engine, other) {
  const p = (v) => /^(\d+)\.(\d+)\.\d+/.exec(String(v || ''));
  const a = p(engine); const b = p(other);
  if (!a || !b) return false;
  return a[1] === b[1] && Math.abs(Number(a[2]) - Number(b[2])) <= 1;
}

// A figure read from a committed file. A release gate that re-verifies the file on every release makes it current (`committed`);
// otherwise the engine version it records decides, and a file that records neither is stale by default.
function artifactStatus(engine, { engineVersion = null, gate = null }) {
  if (gate) return { status: 'committed' };
  if (engineVersion && withinOneMinor(engine, engineVersion)) return { status: 'committed' };
  if (engineVersion) return { status: 'stale', reason: `measured on engine ${engineVersion}, more than one minor version behind ${engine}` };
  return { status: 'stale', reason: 'the committed file records no engine version and no release gate re-verifies it' };
}

function component(key, label, fields) {
  const c = { key, label, unit: 'rate', direction: 'higher', tolerance: { kind: 'abs', value: 0 }, n: null, d: null, value: null, status: 'unmeasured', reason: null, source: null, measuredOn: null, gate: null, basis: null, informational: false, ...fields };
  if (c.unit === 'rate' && c.status !== 'unmeasured') {
    if (num(c.n) === null || num(c.d) === null || c.d <= 0) return { ...c, status: 'unmeasured', n: null, d: null, value: null, reason: c.reason || 'the denominator is zero or missing, so there is no rate to report' };
    c.value = c.n / c.d;
  }
  if (c.status !== 'unmeasured' && num(c.value) === null) return { ...c, status: 'unmeasured', value: null, reason: c.reason || 'no value recorded' };
  return c;
}
const unmeasured = (key, label, reason, fields = {}) => component(key, label, { ...fields, status: 'unmeasured', reason });

function sumRate(rows) {
  let n = 0; let d = 0;
  for (const r of rows || []) { n += (r.taint && r.taint.n) || 0; d += (r.taint && r.taint.d) || 0; }
  return { n, d };
}

function precisionComponent(engine, key, label, agg, source, gate, extra = {}) {
  if (!agg || num(agg.tp) === null || num(agg.fp) === null) return unmeasured(key, label, `${source || 'the committed baseline'} is absent or has no adjudicated counts`, { source });
  return component(key, label, { n: agg.tp, d: agg.tp + agg.fp, source, gate, ...artifactStatus(engine, { gate }), ...extra });
}

/**
 * Build the ten metrics from a scorecard model plus the committed baselines the scorecard does not already carry.
 * `extras` keys (each optional; an absent one leaves its component unmeasured): mutation {correct,total}, determinism
 * {identical,union,runs}, calibration {ece,brier,samples}, calibrationReason, realcodePrecision, haskellPrecision,
 * fixVerification, fixCorrectness, ttff, memory (the last six are the raw committed JSON files), and sources (a display path per figure).
 */
export function buildMetrics({ model, extras = {} }) {
  const m = model || {};
  const x = extras || {};
  // Where each figure comes from. The DRIVER supplies these paths (`extras.sources`): this module is on the scanner source tree, which
  // must not name a benchmark directory or a label file, and a test enforces that.
  const S = x.sources || {};
  const absent = (src) => `${src || 'the committed file'} is absent`;
  const engine = (m.provenance && m.provenance.engineVersion) || null;
  const here = { status: 'measured', measuredOn: { engineVersion: engine, at: (m.provenance && m.provenance.generatedAt) || null } };
  const out = {};

  // 1 and 2: the independent population, as the scorecard already summarises its latest finished run.
  const run = m.measurement && m.measurement.independentRun;
  const head = run && run.headline;
  const runFields = run ? { source: S.independentRuns ? `${S.independentRuns}/${run.runId}` : null, measuredOn: { engineVersion: run.engineVersion || null, at: run.measuredAt || null }, basis: 'labelled third-party vulnerabilities, development and validation splits', tolerance: { kind: 'abs', value: 0.005 }, ...artifactStatus(engine, { engineVersion: run.engineVersion }) } : null;
  const noRun = 'no finished run of the independent population is recorded';
  const notQuotable = head && head.quotable === false ? `the run's headline is not quotable: ${head.reason || 'no reason recorded'}` : null;
  out['real-code-recall'] = [
    !run ? unmeasured('recall', 'Recall on the independent population', noRun)
      : notQuotable ? unmeasured('recall', 'Recall on the independent population', notQuotable, { source: runFields.source })
        : component('recall', 'Recall on the independent population', { ...runFields, n: head && head.recall && head.recall.n, d: head && head.recall && head.recall.d }),
  ];
  const rp = x.realcodePrecision && x.realcodePrecision.sets;
  out['real-code-precision'] = [
    !run ? unmeasured('precision', 'Precision on the independent population', noRun)
      : notQuotable ? unmeasured('precision', 'Precision on the independent population', notQuotable, { source: runFields.source })
        : component('precision', 'Precision on the independent population', { ...runFields, n: head && head.precision && head.precision.n, d: head && head.precision && head.precision.d }),
    precisionComponent(engine, 'haskell-fresh', 'Haskell real projects, fresh split (flagged findings adjudicated)', x.haskellPrecision && x.haskellPrecision.aggregates && x.haskellPrecision.aggregates.fresh, S.haskellPrecision, 'haskell-precision-gate'),
    precisionComponent(engine, 'python', 'Python real projects (flagged findings adjudicated)', rp && rp.python && rp.python.aggregates && rp.python.aggregates.all, S.realcodePrecision, 'realcode-precision-gate'),
    precisionComponent(engine, 'typescript', 'TypeScript real projects (flagged findings adjudicated)', rp && rp.typescript && rp.typescript.aggregates && rp.typescript.aggregates.all, S.realcodePrecision, 'realcode-precision-gate'),
  ];

  // 3: the anti-overfitting instrument.
  out['verdict-flip'] = [x.mutation
    ? component('verdict-flip', 'Mutants judged correctly (rewrites hold, near-misses flip)', { ...here, n: x.mutation.correct, d: x.mutation.total, source: S.mutation })
    : unmeasured('verdict-flip', 'Mutants judged correctly (rewrites hold, near-misses flip)', 'the mutation harness was not run for this scorecard', { source: S.mutation })];

  // 4: a floor by construction, so the size of the corpus is reported with it.
  const corpus = m.corpus;
  const cs = S.corpus;
  out['regression-integrity'] = corpus && corpus.overall ? [
    component('detection', 'Known-vulnerable fixtures detected', { ...here, n: corpus.overall.detection.n, d: corpus.overall.detection.d, source: cs }),
    component('silence', 'Fixed counterparts correctly silent', { ...here, n: corpus.overall.silence.n, d: corpus.overall.silence.d, source: cs }),
    component('entries', `Corpus entries (target ${CORPUS_TARGET})`, { ...here, unit: 'count', value: num(corpus.totalEntries), source: cs }),
  ] : [unmeasured('detection', 'Known-vulnerable fixtures detected', 'the corpus was not run for this scorecard', { source: cs })];

  // 5
  const deep = m.taintRecall && m.taintRecall.measuredThisRun ? m.taintRecall.deepTierOnly : null;
  out['deep-taint-recall'] = [deep
    ? component('deep-tier', 'Taint-shaped entries the dataflow layer attributes', { ...here, ...sumRate(deep.byLanguage), source: S.layerRecall })
    : unmeasured('deep-tier', 'Taint-shaped entries the dataflow layer attributes', 'layer recall was not measured for this scorecard', { source: S.layerRecall })];

  // 6
  const cal = x.calibration;
  const calSource = S.calibration;
  out.calibration = cal && num(cal.ece) !== null
    ? [
      component('ece', `Expected calibration error on held-out labels (${cal.samples} samples)`, { ...here, unit: 'error', direction: 'lower', value: cal.ece, tolerance: { kind: 'abs', value: 0.01 }, source: calSource }),
      ...(num(cal.brier) !== null ? [component('brier', 'Brier score on held-out labels', { ...here, unit: 'error', direction: 'lower', value: cal.brier, tolerance: { kind: 'abs', value: 0.01 }, source: calSource })] : []),
    ]
    : [unmeasured('ece', 'Expected calibration error on held-out labels', x.calibrationReason || 'no held-out labelled set exists, so the confidence the engine reports is unverified', { unit: 'error', direction: 'lower', source: calSource })];

  // 7
  const sm = m.strategicMetrics && m.strategicMetrics.metrics;
  const vr = sm && sm.verifiedRemediationRate;
  const fv = x.fixVerification && x.fixVerification.denominators;
  const fc = x.fixCorrectness;
  out['verified-fix'] = [
    vr && vr.status === 'measured'
      ? component('verified', 'Fix attempts that passed re-scan, project tests and attack replay', { ...here, n: vr.numerator, d: vr.denominator, source: 'scorecard strategic metrics', basis: m.strategicMetrics.remediationSource || null })
      : unmeasured('verified', 'Fix attempts that passed re-scan, project tests and attack replay', (vr && vr.reason) || 'no fix attempts were recorded for this scorecard'),
    fc && fc.synthesisCoverage
      ? component('real-code-synthesis', 'Real-code true positives the engine could synthesize a fix for', { n: fc.synthesisCoverage.n, d: fc.synthesisCoverage.d, source: S.fixCorrectness, measuredOn: { engineVersion: fc.engineVersion || null, at: fc.generatedAt || null }, ...artifactStatus(engine, { engineVersion: fc.engineVersion }) })
      : unmeasured('real-code-synthesis', 'Real-code true positives the engine could synthesize a fix for', absent(S.fixCorrectness)),
    fv && num(fv.patches) !== null
      ? component('verifier', 'Verifier decisions correct on labelled safe and unsafe patches', { n: fv.patches - (x.fixVerification.unsafeAccepted || []).length - (x.fixVerification.safeRejected || []).length, d: fv.patches, source: S.fixVerification, gate: 'fix-verification-gate', basis: 'synthetic patches authored with the verifier', ...artifactStatus(engine, { gate: 'fix-verification-gate' }) })
      : unmeasured('verifier', 'Verifier decisions correct on labelled safe and unsafe patches', absent(S.fixVerification)),
  ];

  // 8
  const ec = sm && sm.evidenceConversion;
  const pc = m.provenanceCoverage;
  out['evidence-rate'] = [
    ec && ec.status === 'measured'
      ? component('corroborated', 'Findings corroborated or stronger', { ...here, n: ec.numerator, d: ec.denominator, source: 'scorecard strategic metrics', basis: m.strategicMetrics.source || null })
      : unmeasured('corroborated', 'Findings corroborated or stronger', (ec && ec.reason) || 'no scan was recorded for this scorecard'),
    pc && pc.measuredThisRun
      // Reported, not gated: provenance resolution runs under a time budget, so the count moves with machine load (three consecutive
      // releases recorded 343, 334 and 316 over the same 572 or 573 findings). A load-dependent figure must not decide a release.
      ? component('provenance', 'Findings with a resolved introducing commit', { ...here, n: pc.n, d: pc.d, source: S.selfScan, informational: true, basis: 'reported, not gated: resolution runs under a time budget, so the count moves with machine load' })
      : unmeasured('provenance', 'Findings with a resolved introducing commit', 'provenance coverage was not measured for this scorecard'),
  ];

  // 9: the one metric with no instrument. It stays in the table so its absence is visible on every release.
  out['finding-resolution'] = [unmeasured('resolved', 'Findings shown that end up fixed or confirmed, not dismissed', 'no instrument: it needs triage and remediation records from real use, which stay on the user\'s machine; an opt-in pilot export does not exist yet')];

  // 10
  const det = x.determinism;
  out['cost-repeatability'] = [
    x.ttff && num(x.ttff.ms) !== null
      ? component('ttff', 'Time to first finding, cold cache', { unit: 'ms', direction: 'lower', value: x.ttff.ms, tolerance: { kind: 'rel', value: 0.1 }, source: S.ttff, gate: 'ttff-gate', measuredOn: { engineVersion: null, at: x.ttff.recordedAt || null }, ...artifactStatus(engine, { gate: 'ttff-gate' }) })
      : unmeasured('ttff', 'Time to first finding, cold cache', absent(S.ttff), { unit: 'ms', direction: 'lower' }),
    x.memory && num(x.memory.peakRssMb) !== null
      ? component('peak-rss', 'Peak memory while scanning', { unit: 'MB', direction: 'lower', value: x.memory.peakRssMb, tolerance: { kind: 'rel', value: 0.1 }, source: S.memory, gate: 'memory-gate', measuredOn: { engineVersion: null, at: x.memory.recordedAt || null }, ...artifactStatus(engine, { gate: 'memory-gate' }) })
      : unmeasured('peak-rss', 'Peak memory while scanning', absent(S.memory), { unit: 'MB', direction: 'lower' }),
    det && num(det.union) !== null
      ? component('determinism', `Findings identical across ${det.runs} scans of the same tree`, { ...here, n: det.identical, d: det.union, source: 'scorecard reference scan', basis: (m.strategicMetrics && m.strategicMetrics.source) || null })
      : unmeasured('determinism', 'Findings identical across repeated scans of the same tree', 'the repeat scan was not run for this scorecard'),
  ];

  return METRICS.map((def) => ({ id: def.id, n: def.n, group: def.group, name: def.name, guards: def.guards, components: out[def.id] }));
}

/** The compact record of a release's metrics that the NEXT release compares against. */
export function snapshotMetrics(engineVersion, metrics) {
  const components = {};
  for (const m of metrics || []) for (const c of m.components || []) components[`${m.id}/${c.key}`] = { status: c.status, unit: c.unit, n: c.n, d: c.d, value: c.value };
  return { engineVersion: engineVersion || null, components };
}

/**
 * Compare this release's metrics with the previous release's snapshot. Pure. Only a component usable in BOTH releases is compared;
 * a component usable before and not now is `lost`.
 */
export function compareMetrics({ metrics, previous }) {
  const res = { compared: 0, regressions: [], lost: [], improvements: [], moved: [], unguarded: [], stale: [], unmeasured: [] };
  const prevC = (previous && previous.components) || {};
  const byId = new Map((metrics || []).map((m) => [m.id, m]));
  for (const m of metrics || []) {
    for (const c of m.components || []) {
      const row = { metric: m.id, name: m.name, key: c.key, label: c.label };
      if (c.status === 'stale') res.stale.push({ ...row, reason: c.reason });
      if (c.status === 'unmeasured') res.unmeasured.push({ ...row, reason: c.reason });
      const p = prevC[`${m.id}/${c.key}`];
      if (!usable(p)) continue;
      if (!usable(c)) { res.lost.push({ ...row, previous: p, status: c.status, reason: c.reason }); continue; }
      res.compared += 1;
      const signed = (c.direction === 'lower' ? -1 : 1) * (c.value - p.value);
      const tol = c.tolerance && c.tolerance.kind === 'rel' ? Math.abs(p.value) * c.tolerance.value : ((c.tolerance && c.tolerance.value) || 0);
      const change = { ...row, previous: p, current: { status: c.status, unit: c.unit, n: c.n, d: c.d, value: c.value } };
      if (Math.abs(signed) <= tol + EPS) continue;
      if (c.informational) res.moved.push(change);
      else if (signed < 0) res.regressions.push(change);
      else res.improvements.push(change);
    }
  }
  // An improvement counts as guarded only when every guard metric has at least one figure that describes this engine.
  for (const id of new Set(res.improvements.map((i) => i.metric))) {
    const open = (byId.get(id).guards || []).filter((g) => !((byId.get(g) || {}).components || []).some(usable));
    if (open.length) res.unguarded.push({ metric: id, name: byId.get(id).name, guards: open.map((g) => ({ id: g, name: (byId.get(g) || {}).name || g })) });
  }
  return res;
}

/** Build the whole section model: the metrics, the previous release's snapshot and the comparison. */
export function buildEffectiveness({ model, extras = {}, previous = null, previousNote = null }) {
  const metrics = buildMetrics({ model, extras });
  const engineVersion = (model && model.provenance && model.provenance.engineVersion) || null;
  return {
    schema: EFFECTIVENESS_SCHEMA,
    engineVersion,
    metrics,
    previous: previous || null,
    previousNote: previous ? null : (previousNote || 'no previous release scorecard was available to compare against'),
    comparison: compareMetrics({ metrics, previous }),
  };
}

/** `effectiveness-regression(<metric-id>): <reason>` lines of a changelog section, as a Map of id to reason. */
export function parseJustifications(text) {
  const out = new Map();
  for (const hit of String(text || '').matchAll(/effectiveness-regression\(([a-z0-9-]+)\):[ \t]*(\S[^\n]*)/g)) out.set(hit[1], hit[2].trim());
  return out;
}

/**
 * The release decision. Pure: it recomputes the comparison from the committed metrics and snapshot (a stored verdict is never
 * trusted) and reads the justifications from this version's changelog section.
 */
export function evaluateEffectivenessGate({ scorecard, version, changelogSection }) {
  const errors = []; const warnings = [];
  const eff = scorecard && scorecard.effectiveness;
  const regen = 'Run `npm run scorecard:finalize` in scanner/.';
  if (!eff || eff.schema !== EFFECTIVENESS_SCHEMA || !Array.isArray(eff.metrics)) return { ok: false, errors: [`docs/scorecard.json has no effectiveness section. ${regen}`], warnings };
  if (eff.engineVersion !== version) errors.push(`the effectiveness section describes engine ${eff.engineVersion}, the release is ${version}. ${regen}`);
  const ids = eff.metrics.map((m) => m.id);
  const want = METRICS.map((m) => m.id);
  if (ids.length !== want.length || want.some((id, i) => ids[i] !== id)) errors.push(`the effectiveness section does not list the ten metrics in order (found: ${ids.join(', ') || 'none'}). ${regen}`);
  for (const m of eff.metrics) if (!Array.isArray(m.components) || !m.components.length) errors.push(`metric ${m.id} has no components. ${regen}`);
  if (errors.length) return { ok: false, errors, warnings };

  const just = parseJustifications(changelogSection);
  for (const id of just.keys()) if (!want.includes(id)) errors.push(`the ${version} changelog section justifies "${id}", which is not one of the ten metric ids (${want.join(', ')})`);
  const how = (id) => `Fix it, or record why in the ${version} changelog section with a line \`effectiveness-regression(${id}): <reason>\`.`;
  const cmp = compareMetrics({ metrics: eff.metrics, previous: eff.previous });
  const from = (eff.previous && eff.previous.engineVersion) || 'the previous release';
  for (const r of cmp.regressions) {
    const line = `${r.name}: "${r.label}" went from ${formatValue(r.previous)} (${from}) to ${formatValue(r.current)}`;
    if (just.has(r.metric)) warnings.push(`${line}; accepted by the changelog: ${just.get(r.metric)}`);
    else errors.push(`${line}. ${how(r.metric)}`);
  }
  for (const l of cmp.lost) {
    const line = `${l.name}: "${l.label}" was ${formatValue(l.previous)} in ${from} and is ${l.status} now (${l.reason || 'no reason recorded'})`;
    if (just.has(l.metric)) warnings.push(`${line}; accepted by the changelog: ${just.get(l.metric)}`);
    else errors.push(`${line}. A measurement that disappears is a regression. ${how(l.metric)}`);
  }
  if (!eff.previous) warnings.push(`nothing to compare against (${eff.previousNote || 'no previous snapshot'}); this release records the baseline`);
  for (const u of cmp.unguarded) warnings.push(`${u.name} improved, but its guard ${u.guards.map((g) => g.name).join(' and ')} has no figure for this engine, so the gain is unguarded`);
  if (cmp.stale.length) warnings.push(`${cmp.stale.length} component(s) describe an older engine and are reported as unmeasured: ${cmp.stale.map((s) => `${s.metric}/${s.key}`).join(', ')}`);
  return { ok: errors.length === 0, errors, warnings };
}

// ---------------------------------------------------------------------------------------------------------------- rendering

const pct = (v) => `${(v * 100).toFixed(1)}%`;

/** A component's figure as text. Accepts a full component or a snapshot record. */
export function formatValue(c) {
  if (!c || num(c.value) === null) return 'n/a';
  if (c.unit === 'rate') return `${c.n}/${c.d} (${pct(c.value)})`;
  if (c.unit === 'ms') return `${Math.round(c.value)} ms`;
  if (c.unit === 'MB') return `${Math.round(c.value)} MB`;
  if (c.unit === 'count') return String(c.value);
  return c.value.toFixed(3);
}

function formatChange(c, p) {
  if (!usable(c)) return usable(p) ? 'LOST' : 'n/a';
  if (!usable(p)) return 'new';
  const diff = c.value - p.value;
  if (Math.abs(diff) < EPS) return 'same';
  const sign = diff > 0 ? '+' : '-';
  const a = Math.abs(diff);
  if (c.unit === 'rate') return `${sign}${(a * 100).toFixed(1)} pt`;
  if (c.unit === 'ms' || c.unit === 'MB') return `${sign}${Math.round(a)} ${c.unit}`;
  if (c.unit === 'count') return `${sign}${a}`;
  return `${sign}${a.toFixed(3)}`;
}

function figure(c) {
  if (c.status === 'unmeasured') return 'unmeasured';
  if (c.status === 'stale') return `unmeasured for this engine (last: ${formatValue(c)} on ${(c.measuredOn && c.measuredOn.engineVersion) || 'an unrecorded engine'})`;
  return formatValue(c);
}

function basisOf(c) {
  if (c.status === 'measured') return 'measured this run';
  if (c.status === 'committed') return c.gate ? `committed baseline, re-verified by \`${c.gate}\`` : `committed artifact for engine ${(c.measuredOn && c.measuredOn.engineVersion) || 'unknown'}`;
  return c.reason || 'no reason recorded';
}

/** The Markdown lines of the section. */
export function renderEffectivenessSection(eff) {
  if (!eff || !Array.isArray(eff.metrics)) return [];
  const L = [];
  const prev = (eff.previous && eff.previous.components) || {};
  const pv = eff.previous && eff.previous.engineVersion;
  const prevHead = pv ? `Previous (${pv})` : 'Previous';
  L.push('## Effectiveness: the ten metrics');
  L.push('');
  L.push('One row per metric, each with the figure that leads it. A figure that describes an older engine is printed as');
  L.push('unmeasured for this engine, with the old figure beside it, and is not compared. Every component, with its source,');
  L.push('is in the second table.');
  L.push('');
  L.push(`| # | Metric | Leading figure | ${prevHead} | Change | Basis |`);
  L.push('| --- | --- | --- | --- | --- | --- |');
  for (const m of eff.metrics) {
    const c = m.components[0];
    const p = prev[`${m.id}/${c.key}`];
    L.push(`| ${m.n} | ${m.name} | ${figure(c)} | ${usable(p) ? formatValue(p) : 'n/a'} | ${formatChange(c, p)} | ${basisOf(c)} |`);
  }
  L.push('');
  L.push('### Every component');
  L.push('');
  L.push(`| # | Component | Figure | ${prevHead} | Change | Basis | Source |`);
  L.push('| --- | --- | --- | --- | --- | --- | --- |');
  for (const m of eff.metrics) {
    for (const c of m.components) {
      const p = prev[`${m.id}/${c.key}`];
      const basis = c.basis && c.status !== 'unmeasured' && c.status !== 'stale' ? `${basisOf(c)}; ${c.basis}` : basisOf(c);
      L.push(`| ${m.n} | ${c.label} | ${figure(c)} | ${usable(p) ? formatValue(p) : 'n/a'} | ${formatChange(c, p)} | ${basis} | ${c.source ? `\`${c.source}\`` : 'none'} |`);
    }
  }
  L.push('');
  L.push('### Release-over-release comparison');
  L.push('');
  const cmp = eff.comparison || compareMetrics({ metrics: eff.metrics, previous: eff.previous });
  if (!eff.previous) L.push(`Nothing to compare against: ${eff.previousNote || 'no previous snapshot'}. This release records the baseline.`);
  else {
    L.push(`Compared with ${pv || 'the previous release'}: ${cmp.compared} component(s) had a usable figure in both releases.`);
    L.push('');
    const list = (title, rows, fmt) => { L.push(`- **${title}:** ${rows.length ? '' : 'none'}`); for (const r of rows) L.push(`  - ${fmt(r)}`); };
    list('Regressions', cmp.regressions, (r) => `${r.name}, ${r.label}: ${formatValue(r.previous)} to ${formatValue(r.current)}`);
    list('Measurements lost', cmp.lost, (r) => `${r.name}, ${r.label}: was ${formatValue(r.previous)}, now ${r.status} (${r.reason || 'no reason recorded'})`);
    list('Improvements', cmp.improvements, (r) => `${r.name}, ${r.label}: ${formatValue(r.previous)} to ${formatValue(r.current)}`);
    list('Moved, reported but not gated', cmp.moved || [], (r) => `${r.name}, ${r.label}: ${formatValue(r.previous)} to ${formatValue(r.current)}`);
    list('Improvements without a usable guard', cmp.unguarded, (u) => `${u.name}: ${u.guards.map((g) => g.name).join(' and ')} has no figure for this engine`);
  }
  L.push('');
  L.push('The release check `effectiveness-regression` recomputes this comparison from `docs/scorecard.json`. A regression or a');
  L.push('lost measurement fails the release unless the changelog section of the version carries a line');
  L.push('`effectiveness-regression(<metric-id>): <reason>`. Metric ids: ' + METRICS.map((m) => `\`${m.id}\``).join(', ') + '.');
  L.push('');
  return L;
}
