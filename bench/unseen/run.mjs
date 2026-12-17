#!/usr/bin/env node
// Driver for the unseen set.
//
//   node bench/unseen/run.mjs --check                          the manifest obeys the protocol (exit 0 valid, 1 not)
//   node bench/unseen/run.mjs --sizes                          entries per language against the protocol's minimum sizes
//   node bench/unseen/run.mjs --materialise                    fetch the vulnerable and fixed trees of entries not yet present
//   node bench/unseen/run.mjs --score --label=<name> [--deep] [--chunk=10] [--language=python] [--heap-mb=6144] [-- <runner flags>]
//
// --score is a LEDGERED read of the unseen set. It appends a `start` line to ledger.jsonl before the first scan and a `report` line
// when the report is written. It runs bench/independent/runner.mjs one chunk per process, so a wedged or crashed chunk costs that
// chunk only: its entries are recorded as unscored with the reason, never as misses. A chunk whose result file is already present
// is not run again, so an interrupted run resumes where it stopped.
//
// WHERE THINGS GO. The runner's chunk files hold finding text and file paths of the entries, so they are kept OUTSIDE the repository
// (AGENTIC_SECURITY_UNSEEN_RUN_DIR, default ~/.cache/agentic-security/unseen-runs/<label>/). The report written under
// bench/unseen/runs/ holds aggregates and one verdict row per entry (id, language, weakness class, tier, verdict) and nothing else:
// a missed unseen entry stays unread.
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadProtocol, manifestPath, readJson, checkManifest, sizeReport, idsInOtherManifests, INDEPENDENT_DIR, PROTOCOL_FILE } from './intake.mjs';
import { scorePaired, stagesMet } from './paired.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..', '..');
export const LEDGER = path.join(HERE, 'ledger.jsonl');
export const RUNS_DIR = path.join(HERE, 'runs');
const sha256File = (p) => `sha256:${createHash('sha256').update(fs.readFileSync(p)).digest('hex')}`;

const flag = (name) => process.argv.includes(`--${name}`);
const opt = (name, fallback = null) => { const a = process.argv.find((x) => x.startsWith(`--${name}=`)); return a ? a.slice(name.length + 3) : fallback; };

/** The entries of each chunk, in manifest order. Pure. */
export function planChunks(entries, size) {
  const out = [];
  for (let offset = 0; offset < entries.length; offset += size) out.push({ offset, ids: entries.slice(offset, offset + size).map((e) => e.id) });
  return out;
}

/** Rows and unscored entries from chunk results, with the entries of a failed or absent chunk recorded as unscored. Pure. */
export function collect(chunks, results) {
  const rows = []; const unscored = []; const incomplete = [];
  for (const c of chunks) {
    const r = results.get(c.offset);
    if (!r || !r.report) {
      incomplete.push({ offset: c.offset, entries: c.ids.length, reason: r ? r.reason : 'chunk did not run' });
      for (const id of c.ids) unscored.push({ id, reason: `chunk at offset ${c.offset} is incomplete: ${r ? r.reason : 'did not run'}` });
      continue;
    }
    const got = new Set();
    for (const row of r.report.perEntry || []) { rows.push(row); got.add(row.id); }
    for (const u of (r.report.population && r.report.population.unscored) || []) { unscored.push(u); got.add(u.id); }
    for (const id of c.ids) if (!got.has(id)) unscored.push({ id, reason: `chunk at offset ${c.offset} reported nothing for this entry` });
  }
  return { rows, unscored, incomplete };
}

/** The report written into the repository: aggregates and verdict rows only. Pure. */
export function buildReport({ label, protocol, protocolHash, manifestSha256, entries, rows, unscored, incomplete, engineVersion, configuration, model, startedAt, finishedAt }) {
  const score = scorePaired({ rows, unscored, manifestEntries: entries, protocolHash, minEntries: protocol.minimumEntriesForRate });
  const stages = Object.fromEntries(Object.entries(score.all.byLanguage).map(([language, m]) => [language, stagesMet(m, protocol.targets)]));
  const unscoredByReason = {};
  for (const u of unscored) { const k = String(u.reason).replace(/[:(].*$/s, '').trim().slice(0, 60); unscoredByReason[k] = (unscoredByReason[k] || 0) + 1; }
  return {
    schema: 'agentic-security/unseen-report@1', label, engineVersion, configuration, model,
    cutoff: protocol.cutoff, protocolHash, manifestSha256, startedAt, finishedAt,
    complete: incomplete.length === 0, incompleteChunks: incomplete, unscoredByReason,
    scoring: score, stagesMet: stages,
  };
}

function engineVersion() {
  try { return readJson(path.join(REPO, 'scanner', 'package.json')).version; } catch { return null; }
}

function loadChecked() {
  const protocol = loadProtocol();
  const file = manifestPath(protocol);
  if (!fs.existsSync(file)) return { protocol, file, manifest: null, problems: [`no manifest at ${path.relative(REPO, file)}: run bench/unseen/intake.mjs`] };
  const manifest = readJson(file);
  return { protocol, file, manifest, problems: checkManifest({ manifest, protocol, otherIds: idsInOtherManifests(INDEPENDENT_DIR, protocol.manifest) }) };
}

async function materialise(entries) {
  const { materialiseEntry } = await import('../independent/materialise.mjs');
  const { entryComplete } = await import('../independent/fetch.mjs');
  let ok = 0; let failed = 0; let present = 0;
  for (const e of entries) {
    if (entryComplete(e)) { present++; continue; }
    if (materialiseEntry(e)) { ok++; process.stderr.write(`  ok ${e.id}\n`); } else { failed++; process.stderr.write(`  FAILED ${e.id}: it will be unscored\n`); }
  }
  process.stderr.write(`materialised ${ok}, already present ${present}, failed ${failed}, of ${entries.length}\n`);
  return failed;
}

async function main() {
  const { protocol, manifest, problems } = loadChecked();
  if (flag('check')) {
    if (problems.length) { process.stderr.write(`unseen set INVALID (${problems.length}):\n  ${problems.slice(0, 20).join('\n  ')}\n`); return 1; }
    process.stdout.write(`unseen set valid: ${manifest.entries.length} entries, all published on or after ${protocol.cutoff}, none in another manifest\n`);
    return 0;
  }
  if (problems.length) { process.stderr.write(`refusing to continue, the unseen set is invalid:\n  ${problems.slice(0, 20).join('\n  ')}\n`); return 1; }
  if (flag('sizes')) { process.stdout.write(JSON.stringify(sizeReport(manifest, protocol), null, 2) + '\n'); return 0; }

  const language = opt('language');
  const entries = manifest.entries.filter((e) => !language || e.language === language);
  if (flag('materialise')) { await materialise(entries); return 0; }
  if (!flag('score')) { process.stderr.write('one of --check, --sizes, --materialise, --score is required\n'); return 2; }

  const label = opt('label');
  if (!label || !/^[a-z0-9][a-z0-9._-]{2,80}$/.test(label)) { process.stderr.write('--score needs --label=<lowercase name>\n'); return 2; }
  const reportFile = path.join(RUNS_DIR, `${label}.json`);
  if (fs.existsSync(reportFile)) { process.stderr.write(`a report named ${label} already exists: a ledgered run is not overwritten\n`); return 1; }
  const runDir = path.join(process.env.AGENTIC_SECURITY_UNSEEN_RUN_DIR || path.join(os.homedir(), '.cache', 'agentic-security', 'unseen-runs'), label);
  const chunkDir = path.join(runDir, 'chunks');
  fs.mkdirSync(chunkDir, { recursive: true });
  fs.mkdirSync(RUNS_DIR, { recursive: true });

  const deep = flag('deep');
  const dashes = process.argv.indexOf('--');
  const passThrough = dashes >= 0 ? process.argv.slice(dashes + 1) : [];
  const discovery = passThrough.includes('--discovery');
  const configuration = `${deep ? 'deep' : 'pattern-only'}${discovery ? '+discovery' : ''}`;
  const tag = `${deep ? 'deep' : 'pattern'}${discovery ? '-discovery' : ''}`;
  const model = discovery ? (passThrough.find((a) => a.startsWith('--discovery-model=')) || '=unspecified').split('=')[1] : null;
  const size = Math.max(1, parseInt(opt('chunk', '10'), 10));
  const heap = parseInt(opt('heap-mb', '6144'), 10);
  const protocolHash = sha256File(PROTOCOL_FILE);
  const manifestSha256 = sha256File(manifestPath(protocol));
  const selectionFile = path.join(runDir, 'selection.json');
  fs.writeFileSync(selectionFile, JSON.stringify({ ids: entries.map((e) => e.id) }) + '\n');
  const startedAt = new Date().toISOString();
  const base = { label, engineVersion: engineVersion(), configuration, model, cutoff: protocol.cutoff, protocolHash, manifestSha256, entries: entries.length, language: language || 'all', spendUsd: Number(opt('spend-usd', '0')) };
  fs.appendFileSync(LEDGER, JSON.stringify({ event: 'start', at: startedAt, ...base }) + '\n');

  const chunks = planChunks(entries, size);
  const results = new Map();
  for (const c of chunks) {
    const file = path.join(chunkDir, `RESULT-chunk-${tag}-${String(c.offset).padStart(5, '0')}.json`);
    // a chunk at offset 0 with no limit would be an unchunked run; the limit is always passed, so the runner always writes a chunk file
    if (!fs.existsSync(file)) {
      const args = [`--max-old-space-size=${heap}`, path.join(INDEPENDENT_DIR, 'runner.mjs'), `--manifest=${protocol.manifest}`, `--selection=${selectionFile}`, `--offset=${c.offset}`, `--limit=${size}`, `--out-dir=${chunkDir}`, ...(deep ? ['--deep'] : []), ...passThrough];
      const r = spawnSync(process.execPath, args, { cwd: REPO, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, env: process.env });
      fs.writeFileSync(path.join(runDir, `chunk-${c.offset}.stderr`), String(r.stderr || ''));
      process.stderr.write(`chunk ${c.offset}: exit ${r.status}${r.signal ? ` signal ${r.signal}` : ''}\n`);
      if (r.status !== 0 || !fs.existsSync(file)) { results.set(c.offset, { reason: `runner exit ${r.status}${r.signal ? ` signal ${r.signal}` : ''}` }); continue; }
    }
    try { results.set(c.offset, { report: readJson(file) }); } catch (err) { results.set(c.offset, { reason: `unreadable chunk file: ${err.message}` }); }
  }

  const { rows, unscored, incomplete } = collect(chunks, results);
  const finishedAt = new Date().toISOString();
  const report = buildReport({ label, protocol, protocolHash, manifestSha256, entries, rows, unscored, incomplete, engineVersion: base.engineVersion, configuration, model, startedAt, finishedAt });
  fs.writeFileSync(reportFile, JSON.stringify(report, null, 2) + '\n');
  const t = report.scoring.all.total;
  fs.appendFileSync(LEDGER, JSON.stringify({ event: 'report', at: finishedAt, ...base, complete: report.complete, scored: report.scoring.denominators.scored, unscored: report.scoring.denominators.unscored, detected: t.byVerdict.detected, undiscriminated: t.byVerdict.undiscriminated, postOnly: t.byVerdict['post-only'] }) + '\n');

  process.stdout.write(`\nUnseen set, ${configuration}${model ? `, model ${model}` : ''}, engine ${base.engineVersion}\n`);
  process.stdout.write(`  scored ${report.scoring.denominators.scored} of ${entries.length}; unscored ${report.scoring.denominators.unscored}; ${report.complete ? 'complete' : `INCOMPLETE: ${incomplete.length} chunk(s) did not finish`}\n`);
  for (const [lang, m] of Object.entries(report.scoring.all.byLanguage)) {
    const v = m.byVerdict;
    process.stdout.write(`  ${lang.padEnd(11)} n=${String(m.entries).padStart(3)}  detected ${v.detected}, on both versions ${v.undiscriminated}, fixed only ${v['post-only']}, missed ${v.missed}` +
      (m.status === 'reportable' ? `  paired recall ${(m.pairedRecall * 100).toFixed(1)}%  precision ${m.pairedPrecision === null ? 'n/a' : (m.pairedPrecision * 100).toFixed(1) + '%'}  F1 ${m.pairedF1 === null ? 'n/a' : m.pairedF1.toFixed(3)}` : '  (counts only)') + '\n');
  }
  process.stdout.write(`  report: ${path.relative(REPO, reportFile)}\n`);
  return report.complete ? 0 : 3;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then((code) => process.exit(code)).catch((e) => { process.stderr.write(`unseen run failed: ${e.stack || e.message}\n`); process.exit(1); });
}
