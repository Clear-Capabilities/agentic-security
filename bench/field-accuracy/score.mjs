#!/usr/bin/env node
// Scores a scan against a hand-labelled set of findings from an earlier scan of the same project.
//
// WHY. A field report labelled every finding of one real scan by hand (accurate, overstated, false positive) and gave each
// wrong one an error category. Precision on that project is then a number that can be measured on every release instead of
// asserted. The labelled set and the project are private: they are never in this repository. This script takes their paths on
// the command line and prints counts only (no source text, no secret values, no absolute paths), so its output can be shared.
//
// WHAT IT REPORTS
//   - how many findings of the new scan match a labelled row, and by which key (stable id, then rule+file+line, then file+line);
//   - of the matched ones: accurate, overstated, false positive; precision as accurate / all findings of the new scan, with
//     unlabelled new findings in the denominator and listed for review, never counted as correct;
//   - retained true positives: labelled-accurate rows that the new scan still reports;
//   - false positives that are still reported, by error category;
//   - with --gate: exit 1 when precision or retained true positives are under the thresholds, or a category named in
//     --closed still has a reported false positive.
//
// Usage:
//   node bench/field-accuracy/score.mjs --scan <scan.json> --labels <labels.csv|labels.jsonl>
//        [--min-precision 0.70] [--min-retained 440] [--closed "category a,category b"] [--gate] [--json]
//   node bench/field-accuracy/score.mjs --labels <labels.csv> --baseline      (the labelled scan's own figures)
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

/** One CSV record per row; quoted fields may hold commas, quotes ("") and line breaks. */
export function parseCsv(text) {
  const rows = []; let row = []; let cell = ''; let quoted = false;
  const s = String(text).replace(/^﻿/, '');
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) { if (c === '"') { if (s[i + 1] === '"') { cell += '"'; i++; } else quoted = false; } else cell += c; continue; }
    if (c === '"') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && s[i + 1] === '\n') i++; row.push(cell); cell = ''; if (row.length > 1 || row[0] !== '') rows.push(row); row = []; }
    else cell += c;
  }
  row.push(cell); if (row.length > 1 || row[0] !== '') rows.push(row);
  if (!rows.length) return [];
  const head = rows[0].map((h) => h.trim());
  return rows.slice(1).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? ''])));
}

const pick = (o, names) => { for (const k of Object.keys(o || {})) if (names.test(k)) { const v = o[k]; if (v !== undefined && v !== null && String(v) !== '') return v; } return null; };
/** accurate | overstated | false-positive | diagnostic | unknown */
export function normalizeVerdict(v) {
  const t = String(v || '').toLowerCase();
  if (/diagnos/.test(t)) return 'diagnostic';
  if (/overstat|partly|partial/.test(t)) return 'overstated';
  if (/false|refut|\bfp\b|incorrect|wrong/.test(t)) return 'false-positive';
  if (/accurate|true|correct|\btp\b|valid|version.?match|retain/.test(t)) return 'accurate';
  return 'unknown';
}
const relFile = (f) => String(f || '').replace(/\\/g, '/').replace(/^\.\//, '');
const locKey = (file, line) => `${relFile(file)}:${Number(line) || 0}`;
const ruleKey = (rule, file, line) => `${String(rule || '').toLowerCase()}|${locKey(file, line)}`;

/** A labelled row in one shape, whatever the file calls its columns. */
export function normalizeLabel(row) {
  return {
    stableId: pick(row, /^(stable[_-]?id|fingerprint)$/i),
    rule: pick(row, /^(rule|rule[_-]?id|vuln|title|check)$/i),
    file: pick(row, /^(file|path|location)$/i),
    line: pick(row, /^(line|start[_-]?line)$/i),
    verdict: normalizeVerdict(pick(row, /^(verdict|label|decision|review[_-]?result)$/i)),
    category: pick(row, /^(error[_-]?category|category|error[_-]?class)$/i) || '(none)',
    severity: pick(row, /^(corrected[_-]?severity|expected[_-]?severity)$/i),
  };
}

export function readLabels(file) {
  const text = fs.readFileSync(file, 'utf8');
  const rows = /\.jsonl?$/i.test(file) ? text.split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l)) : parseCsv(text);
  return rows.map(normalizeLabel);
}

/** Every finding of a scan or report JSON, whichever arrays it uses. */
export function findingsOf(scan) {
  const out = [];
  for (const k of ['findings', 'secrets', 'supplyChain', 'logicVulns', 'pipeline', 'licenses']) for (const f of Array.isArray(scan?.[k]) ? scan[k] : []) out.push({ stableId: f.stableId || null, rule: f.ruleId || f.rule || f.vuln || f.title || f.id || '', file: f.file || f.path || '', line: f.line || 0, severity: f.severity || '' });
  return out;
}

export function score(findings, labels, { closed = [] } = {}) {
  const byStable = new Map(); const byRule = new Map(); const byLoc = new Map();
  for (const l of labels) {
    if (l.stableId) byStable.set(String(l.stableId), l);
    if (l.file) { const rk = ruleKey(l.rule, l.file, l.line); if (!byRule.has(rk)) byRule.set(rk, l); const lk = locKey(l.file, l.line); if (!byLoc.has(lk)) byLoc.set(lk, []); byLoc.get(lk).push(l); }
  }
  const counts = { accurate: 0, overstated: 0, 'false-positive': 0, diagnostic: 0, unknown: 0 };
  const matchedBy = { stableId: 0, rule: 0, location: 0 }; const unlabelled = []; const seen = new Set(); const stillWrong = {};
  for (const f of findings) {
    let l = f.stableId ? byStable.get(String(f.stableId)) : null; let how = 'stableId';
    if (!l) { l = byRule.get(ruleKey(f.rule, f.file, f.line)); how = 'rule'; }
    // A rule that was renamed still sits on the same line: accept the location only when one label is there.
    if (!l) { const at = byLoc.get(locKey(f.file, f.line)) || []; if (at.length === 1) { l = at[0]; how = 'location'; } }
    if (!l) { unlabelled.push({ rule: String(f.rule).slice(0, 80), file: relFile(f.file), line: Number(f.line) || 0, severity: f.severity }); continue; }
    matchedBy[how] += 1; seen.add(l); counts[l.verdict] += 1;
    if (l.verdict === 'false-positive' || l.verdict === 'diagnostic') stillWrong[l.category] = (stillWrong[l.category] || 0) + 1;
  }
  const labelledAccurate = labels.filter((l) => l.verdict === 'accurate');
  const retained = labelledAccurate.filter((l) => seen.has(l)).length;
  const total = findings.length;
  const reappeared = closed.filter((c) => stillWrong[c] > 0);
  return {
    findings: total, matched: total - unlabelled.length, matchedBy, unlabelled: unlabelled.length, unlabelledSample: unlabelled.slice(0, 25),
    verdicts: counts, precision: total ? counts.accurate / total : null,
    retainedTruePositives: retained, labelledTruePositives: labelledAccurate.length,
    falsePositivesByCategory: Object.fromEntries(Object.entries(stillWrong).sort((a, b) => b[1] - a[1])),
    closedCategoriesStillReported: reappeared,
  };
}

/** The labelled scan's own figures, from the labels alone. */
export function baseline(labels) {
  const counts = { accurate: 0, overstated: 0, 'false-positive': 0, diagnostic: 0, unknown: 0 }; const cat = {};
  for (const l of labels) { counts[l.verdict] += 1; if (l.verdict !== 'accurate') cat[l.category] = (cat[l.category] || 0) + 1; }
  return { findings: labels.length, verdicts: counts, precision: labels.length ? counts.accurate / labels.length : null, byCategory: Object.fromEntries(Object.entries(cat).sort((a, b) => b[1] - a[1])) };
}

export function gate(result, { minPrecision = 0.7, minRetained = 440 } = {}) {
  const failures = [];
  if (result.precision === null || result.precision < minPrecision) failures.push(`precision ${result.precision === null ? 'n/a' : (result.precision * 100).toFixed(1) + '%'} is under ${(minPrecision * 100).toFixed(0)}%`);
  if (result.retainedTruePositives < minRetained) failures.push(`retained true positives ${result.retainedTruePositives} are under ${minRetained}`);
  for (const c of result.closedCategoriesStillReported) failures.push(`a closed error category is reported again: ${c}`);
  return failures;
}

function main(argv) {
  const arg = (n) => { const i = argv.indexOf(`--${n}`); return i >= 0 ? argv[i + 1] : null; }; const flag = (n) => argv.includes(`--${n}`);
  const labelsFile = arg('labels');
  if (!labelsFile) { process.stderr.write('usage: score.mjs --scan <scan.json> --labels <labels.csv|jsonl> [--gate] [--json] | --labels <file> --baseline\n'); return 2; }
  const labels = readLabels(path.resolve(labelsFile));
  if (flag('baseline')) { const b = baseline(labels); process.stdout.write(flag('json') ? `${JSON.stringify(b, null, 2)}\n` : `labelled findings ${b.findings}: accurate ${b.verdicts.accurate}, overstated ${b.verdicts.overstated}, false positive ${b.verdicts['false-positive']}, diagnostic ${b.verdicts.diagnostic}, unreadable verdict ${b.verdicts.unknown}; precision ${(b.precision * 100).toFixed(1)}%\n${Object.entries(b.byCategory).map(([k, v]) => `  ${String(v).padStart(5)}  ${k}`).join('\n')}\n`); return 0; }
  const scanFile = arg('scan');
  if (!scanFile) { process.stderr.write('--scan <scan.json> is required unless --baseline is given\n'); return 2; }
  const scan = JSON.parse(fs.readFileSync(path.resolve(scanFile), 'utf8'));
  const closed = (arg('closed') || '').split(',').map((s) => s.trim()).filter(Boolean);
  const r = score(findingsOf(scan), labels, { closed });
  const failures = flag('gate') ? gate(r, { minPrecision: Number(arg('min-precision') || 0.7), minRetained: Number(arg('min-retained') || 440) }) : [];
  if (flag('json')) process.stdout.write(`${JSON.stringify({ ...r, gate: flag('gate') ? { failures } : null }, null, 2)}\n`);
  else {
    process.stdout.write(`findings ${r.findings}: matched to a label ${r.matched} (stable id ${r.matchedBy.stableId}, rule and line ${r.matchedBy.rule}, line only ${r.matchedBy.location}), new and unlabelled ${r.unlabelled}\n`);
    process.stdout.write(`accurate ${r.verdicts.accurate}, overstated ${r.verdicts.overstated}, false positive ${r.verdicts['false-positive']}, diagnostic ${r.verdicts.diagnostic}; precision ${r.precision === null ? 'n/a' : (r.precision * 100).toFixed(1) + '%'} (accurate / all findings; unlabelled ones are not counted as correct)\n`);
    process.stdout.write(`retained true positives ${r.retainedTruePositives} of ${r.labelledTruePositives}\n`);
    if (Object.keys(r.falsePositivesByCategory).length) process.stdout.write(`false positives still reported, by category:\n${Object.entries(r.falsePositivesByCategory).map(([k, v]) => `  ${String(v).padStart(5)}  ${k}`).join('\n')}\n`);
    if (r.unlabelled) process.stdout.write(`unlabelled findings to review (first ${r.unlabelledSample.length}):\n${r.unlabelledSample.map((u) => `  ${u.severity || '?'}  ${u.file}:${u.line}  ${u.rule}`).join('\n')}\n`);
    for (const f of failures) process.stdout.write(`GATE FAILED: ${f}\n`);
    if (flag('gate') && !failures.length) process.stdout.write('gate passed\n');
  }
  return failures.length ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) process.exit(main(process.argv.slice(2)));
