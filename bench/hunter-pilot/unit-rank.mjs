#!/usr/bin/env node
// Does the surface map (scanner/src/discovery/surface.js) put the defect's function near the top? Measured on the development
// split, with no model: for each entry the package's units are ranked from its own code, and the label is used for one thing,
// after the order is fixed: which rank is the first unit that covers a line the fix changed.
//
// Reported: the share of entries whose unit is in the first K, beside the older structural order (units.js rankUnits) and a
// file-first order (the file ranking of surface-rank.mjs, units in file order), and how many lines a reader has read by then.
//
// Usage: node bench/hunter-pilot/unit-rank.mjs [--cache=<dir>] [--split=dev|validation] [--langs=..] [--ids=a,b] [--out=<jsonl>] [--weights=<json>]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { labelUsable, rangesFromTrees } from '../independent/runner.mjs';
import { sourceFiles, rankFiles } from './surface-rank.mjs';
import { buildProjectIR } from '../../scanner/src/ir/index.js';
import { enumerateUnits, rankUnits } from '../../scanner/src/discovery/units.js';
import { rankSurface, SURFACE_WEIGHTS } from '../../scanner/src/discovery/surface.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const INDEPENDENT = path.join(HERE, '..', 'independent');
const arg = (name, dflt = null) => { const hit = process.argv.find((a) => a.startsWith(`--${name}=`)); return hit ? hit.slice(name.length + 3) : dflt; };
const MAX_FILES = Number(arg('max-files', 4000));
const MAX_FILE_BYTES = 400_000;

function loadTree(root) {
  const files = sourceFiles(root); const fc = {};
  if (files.length > MAX_FILES) return { tooLarge: files.length };
  for (const rel of files) {
    try { const st = fs.statSync(path.join(root, rel)); if (st.size <= MAX_FILE_BYTES) fc[rel] = fs.readFileSync(path.join(root, rel), 'utf8'); } catch { /* unreadable */ }
  }
  return { fc };
}

// A sweep over weight sets: the units and the covered set of an entry do not depend on the weights, so they are built once.
export function prepareEntry(e, cacheDir) {
  const dir = path.join(cacheDir, e.id);
  const { fc, tooLarge } = loadTree(path.join(dir, 'pre'));
  if (tooLarge) return null;
  const ranges = rangesFromTrees(dir); const changed = new Map();
  for (const f of e.files || []) { let r = []; try { r = ranges.local(f) || []; } catch { r = []; } if (r.length) changed.set(f, r); }
  if (!changed.size) return null;
  const { callGraph } = buildProjectIR(fc, { typeChecker: false });
  const units = enumerateUnits(callGraph, fc);
  const covered = new Set(units.filter((u) => (changed.get(u.file) || []).some(([a, b]) => a <= u.to && b >= u.from)).map((u) => u.qid));
  return { id: e.id, language: e.language, fc, units, covered };
}

export function measureEntry(e, cacheDir, weights) {
  const dir = path.join(cacheDir, e.id);
  const { fc, tooLarge } = loadTree(path.join(dir, 'pre'));
  if (tooLarge) return { id: e.id, language: e.language, skipped: `tree has ${tooLarge} source files` };
  const ranges = rangesFromTrees(dir);
  const changed = new Map();
  for (const f of e.files || []) { let r = []; try { r = ranges.local(f) || []; } catch { r = []; } if (r.length) changed.set(f, r); }
  if (!changed.size) return { id: e.id, language: e.language, skipped: 'no changed line on the vulnerable side' };
  const { callGraph } = buildProjectIR(fc, { typeChecker: false });
  const units = enumerateUnits(callGraph, fc);
  const covers = (u) => (changed.get(u.file) || []).some(([a, b]) => a <= u.to && b >= u.from);
  const firstHit = (ordered) => { let lines = 0; for (let i = 0; i < ordered.length; i++) { lines += ordered[i].lines; if (covers(ordered[i])) return { rank: i + 1, lines }; } return { rank: null, lines: null }; };
  const fileOrder = new Map(rankFiles(path.join(dir, 'pre')).map((r, i) => [r.file, i]));
  const byFile = [...units].sort((a, b) => (fileOrder.get(a.file) ?? 1e9) - (fileOrder.get(b.file) ?? 1e9) || a.from - b.from);
  return {
    id: e.id, language: e.language, units: units.length, files: Object.keys(fc).length, totalLines: units.reduce((s, u) => s + u.lines, 0),
    reachable: units.some(covers),
    surface: firstHit(rankSurface(units, fc, { weights }).map((r) => r.unit)),
    structural: firstHit(rankUnits(units)),
    fileFirst: firstHit(byFile),
  };
}

function main() {
  const cacheDir = path.resolve(arg('cache', path.join(INDEPENDENT, 'cache')));
  const split = arg('split', 'dev');
  const langs = arg('langs', 'typescript,javascript,python').split(',');
  const ids = arg('ids') ? arg('ids').split(',') : null;
  const weights = arg('weights') ? { ...SURFACE_WEIGHTS, ...JSON.parse(arg('weights')) } : SURFACE_WEIGHTS;
  const manifest = JSON.parse(fs.readFileSync(path.join(INDEPENDENT, 'manifest.json'), 'utf8'));
  const splits = JSON.parse(fs.readFileSync(path.join(INDEPENDENT, 'splits.json'), 'utf8'));
  if (split !== 'dev' && split !== 'validation') throw new Error('--split is dev or validation; the sealed split is never read here');
  const entries = (manifest.entries || manifest).filter((e) => splits.assignment[e.id] === split && langs.includes(e.language) && labelUsable(e)
    && (!ids || ids.includes(e.id)) && (e.files || []).length > 0 && (e.files || []).every((f) => fs.existsSync(path.join(cacheDir, e.id, 'pre', f))));
  if (arg('sweep')) {
    // --sweep=<json file>: { name: weights, ... }. Prints the top-K table of each set on the same prepared entries.
    const sets = JSON.parse(fs.readFileSync(arg('sweep'), 'utf8')); const KS2 = [5, 10, 20, 40, 80];
    const hits = Object.fromEntries(Object.keys(sets).map((k) => [k, { n: 0, top: KS2.map(() => 0), lines: [] }]));
    for (const e of entries) {
      let p = null; try { p = prepareEntry(e, cacheDir); } catch { p = null; }
      if (!p) continue;
      for (const [name, w] of Object.entries(sets)) {
        const ordered = rankSurface(p.units, p.fc, { weights: { ...SURFACE_WEIGHTS, ...w } }); let lines = 0; let rank = null;
        for (let i = 0; i < ordered.length; i++) { lines += ordered[i].unit.lines; if (p.covered.has(ordered[i].unit.qid)) { rank = i + 1; break; } }
        const h = hits[name]; h.n++; KS2.forEach((k, i) => { if (rank !== null && rank <= k) h.top[i]++; }); if (rank !== null) h.lines.push(lines);
      }
    }
    for (const [name, h] of Object.entries(hits)) {
      const s2 = h.lines.sort((a, b) => a - b);
      process.stdout.write(`${name.padEnd(28)} n=${h.n} ${KS2.map((k, i) => `top${k} ${(100 * h.top[i] / h.n).toFixed(0)}%`).join(' | ')} | median lines ${s2[s2.length >> 1]}\n`);
    }
    return 0;
  }
  const out = arg('out'); const done = new Map();
  if (out && fs.existsSync(out)) for (const l of fs.readFileSync(out, 'utf8').split('\n')) if (l.trim()) { const r = JSON.parse(l); done.set(r.id, r); }
  const rows = [];
  for (const e of entries) {
    let r = done.get(e.id);
    if (!r) {
      const t0 = Date.now();
      try { r = measureEntry(e, cacheDir, weights); } catch (err) { r = { id: e.id, language: e.language, skipped: `error: ${String(err && err.message).slice(0, 120)}` }; }
      r.ms = Date.now() - t0;
      if (out) fs.appendFileSync(out, `${JSON.stringify(r)}\n`);
    }
    rows.push(r);
  }
  const KS = [5, 10, 20, 40, 80, 160];
  const scored = rows.filter((r) => !r.skipped);
  const report = (label, rs) => {
    const n = rs.length; if (!n) return;
    const med = (xs) => { const s = xs.filter((x) => x !== null && x !== undefined).sort((a, b) => a - b); return s.length ? s[s.length >> 1] : null; };
    process.stdout.write(`${label}: n=${n}, median units ${med(rs.map((r) => r.units))}, a unit covers the changed lines ${rs.filter((r) => r.reachable).length}/${n}\n`);
    for (const order of ['surface', 'structural', 'fileFirst']) {
      const cells = KS.map((k) => `top${k} ${(100 * rs.filter((r) => r[order].rank !== null && r[order].rank <= k).length / n).toFixed(0)}%`);
      process.stdout.write(`  ${order.padEnd(10)} ${cells.join(' | ')} | median lines read to reach it ${med(rs.map((r) => r[order].lines))}\n`);
    }
  };
  process.stdout.write(`split ${split}: ${rows.length} entries, ${rows.length - scored.length} skipped\n`);
  report('all', scored);
  for (const l of langs) report(l, scored.filter((r) => r.language === l));
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exit(main());
