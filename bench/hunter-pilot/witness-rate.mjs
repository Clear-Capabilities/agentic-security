#!/usr/bin/env node
// How often can a reported location be CONFIRMED by a witness? A measurement of the witness gate (scanner/src/posture/witness-gate.js)
// on real code, development split of bench/independent only.
//
// For each selected entry: the product's file read gives its candidates on the vulnerable tree (the replies are cached from the
// reader measurements, so this costs nothing new). The first few candidates whose weakness class has an oracle are sent through
// witness synthesis: a small model writes the call, the sandbox runs the attack and the control. A witness that confirms is then run
// UNCHANGED against the fixed tree, where a witness of the labelled defect should stop showing the effect.
//
// Reported: candidates attempted, the outcome of each, how many confirmed, how many of the confirmed sit on the lines the fix
// changed, and how many of those go quiet on the fixed tree. The buildable share (how many targets load and can be driven by a
// direct call with no package installed) is the number this exists to find.
//
// The model gets the finding's file and nothing else: no advisory text, no label, no fix, no tools, no network. It runs on the
// operator's login with the plan ceilings of run.mjs. Nothing here is a detection figure: WHICH candidates are tried is chosen
// with the label (the one on the changed lines first, when the reader produced one), because the question is what the gate does
// with a true candidate and with the others, not whether the reader found it.
//
// Usage: node bench/hunter-pilot/witness-rate.mjs --label=<name> [--n=50] [--per-entry=4] [--model=haiku] [--langs=typescript,javascript,python]
//          [--max-5h=0.6] [--max-7d=0.8] [--cache=<dir of materialised trees>]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { selectEntries } from './run.mjs';
import { loadTree, unitReadOptions, ask } from './unit-read.mjs';
import { rangesFromTrees, isLocalized } from '../independent/runner.mjs';
import { runFileRead } from '../../scanner/src/discovery/file-read.js';
import { synthesizeWitness, witnessOracleFor, sandboxFilesFor } from '../../scanner/src/discovery/witness-synthesis.js';
import { tierFromRuns, witnessLanguageOf } from '../../scanner/src/posture/witness-gate.js';
import { proveFinding } from '../../scanner/src/posture/execution-proof.js';
import { sandboxAvailable } from '../../scanner/src/sandbox/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const INDEPENDENT = path.join(HERE, '..', 'independent');
const arg = (name, dflt) => { const a = process.argv.find((x) => x.startsWith(`--${name}=`)); return a ? a.slice(name.length + 3) : dflt; };
const OPEN_CLASSES = [20, 74, 707, 710];
const cweNo = (c) => Number((/(\d+)/.exec(String(c || '')) || [])[1]);

async function main() {
  const label = arg('label');
  if (!label || !/^[a-z0-9][a-z0-9.-]*$/.test(label)) { process.stderr.write('--label=<name> is required (lower case, digits, dot, dash)\n'); return 2; }
  if (!sandboxAvailable()) { process.stderr.write('no confinement backend on this host: a witness cannot run, nothing was measured\n'); return 2; }
  const out = path.join(HERE, 'runs', `${label}.json`);
  if (fs.existsSync(out)) { process.stderr.write(`runs/${label}.json exists: a label is not reused\n`); return 2; }
  const cacheDir = path.resolve(arg('cache', path.join(INDEPENDENT, 'cache')));
  const langs = arg('langs', 'typescript,javascript,python').split(',');
  const perEntry = Number(arg('per-entry', '4'));
  const manifest = JSON.parse(fs.readFileSync(path.join(INDEPENDENT, 'manifest.json'), 'utf8'));
  const splits = JSON.parse(fs.readFileSync(path.join(INDEPENDENT, 'splits.json'), 'utf8'));
  const selected = selectEntries({ entries: manifest.entries || manifest, assignment: splits.assignment, langs, n: Number(arg('n', '50')), cacheDir });
  const o = unitReadOptions({ model: arg('model', 'haiku'), pool: 40, reader: 'files', plan: { maxFiveHour: Number(arg('max-5h', '0.6')), maxSevenDay: Number(arg('max-7d', '0.8')) } });
  const acct = { calls: 0, usd: 0, stopped: null };
  const rows = [];
  for (const e of selected) {
    if (acct.stopped) break;
    const dir = path.join(cacheDir, e.id);
    const pre = loadTree(path.join(dir, 'pre')).fc; const post = loadTree(path.join(dir, 'post')).fc;
    const read = await runFileRead({ fileContents: pre }, { maxFiles: o.pool, llmInvoke: (p) => ask(p, o, acct) });
    if (acct.stopped) break;
    const ranges = rangesFromTrees(dir);
    const onFix = (c) => { const rel = (e.files || []).find((r) => r.endsWith(c.file) || c.file.endsWith(r)); return !!rel && isLocalized(c.line, ranges.local(rel)); };
    const eligible = read.candidates.filter((c) => witnessOracleFor(c.cwe, witnessLanguageOf(c.file)) || OPEN_CLASSES.includes(cweNo(c.cwe)));
    // the candidate on the changed lines is always tried when there is one, then the reader's most confident others
    const chosen = [...eligible.filter(onFix).slice(0, 1), ...eligible.filter((c) => !onFix(c))].slice(0, perEntry);
    const row = { id: e.id, language: e.language, candidates: read.candidates.length, eligible: eligible.length, witnesses: [] };
    for (const c of chosen) {
      const programs = [];
      const prove = (f, opts) => { programs.push(f.poc); return proveFinding(f, opts); };
      const finding = { id: `w:${rows.length}:${row.witnesses.length}`, file: c.file, line: c.line, cwe: c.cwe, vuln: c.title || 'reported weakness', severity: 'medium' };
      const r = await synthesizeWitness(finding, { fileContents: pre }, { llmInvoke: (p) => ask(p, o, acct), prove });
      if (acct.stopped) break;
      const ev = r.finding.witnessEvidence;
      const w = { language: witnessLanguageOf(c.file), cwe: c.cwe, onChangedLines: onFix(c), tier: r.finding.witnessTier, outcome: ev.outcome, oracle: ev.oracle || null, reason: ev.reason ? String(ev.reason).slice(0, 160) : null, calls: r.calls };
      if (r.finding.witnessTier === 'confirmed' && programs.length >= 2) {
        // the same two programs against the fixed tree
        const files = sandboxFilesFor(c.file, post).files;
        const run = async (poc) => { const p = await proveFinding({ id: finding.id, file: c.file, line: c.line, poc }, { files }); const pe = p.proofEvidence || {}; return { ran: !!pe.ran, shown: p.proofTier === 'execution-proven', reason: pe.reason || null }; };
        const attack = await run(programs[programs.length - 2]);
        const control = attack.ran && attack.shown ? await run(programs[programs.length - 1]) : null;
        w.onFixedTree = tierFromRuns(attack, control).outcome;
      }
      row.witnesses.push(w);
    }
    if (acct.stopped) break;
    rows.push(row);
    process.stderr.write(`${rows.length}/${selected.length} ${e.language}: ${row.witnesses.map((w) => w.outcome).join(', ') || 'no eligible candidate'}\n`);
  }
  const all = rows.flatMap((r) => r.witnesses);
  const count = (list, key) => list.reduce((m, w) => { m[w[key]] = (m[w[key]] || 0) + 1; return m; }, {});
  const confirmed = all.filter((w) => w.tier === 'confirmed');
  const byLanguage = Object.fromEntries([...new Set(all.map((w) => w.language))].map((l) => { const s = all.filter((w) => w.language === l); return [l, { attempted: s.length, confirmed: s.filter((w) => w.tier === 'confirmed').length, byOutcome: count(s, 'outcome') }]; }));
  const report = {
    schema: 'agentic-security/witness-rate@1', label, model: o.model, access: 'subscription login', split: 'dev (bench/independent)',
    selected: selected.length, entriesDone: rows.length, complete: !acct.stopped && rows.length === selected.length, stopped: acct.stopped,
    perEntry, entriesWithEligible: rows.filter((r) => r.eligible > 0).length, attempted: all.length, byOutcome: count(all, 'outcome'), byLanguage,
    confirmed: confirmed.length, confirmedOnChangedLines: confirmed.filter((w) => w.onChangedLines).length,
    confirmedByFixedTree: count(confirmed, 'onFixedTree'),
    changedLineAttempts: all.filter((w) => w.onChangedLines).length,
    modelCalls: acct.calls, notionalUsd: Number(acct.usd.toFixed(4)),
    limits: ['development split: studied for many rounds', 'no package is installed for a witness, so a target that needs one is a lead', 'a confirmed witness away from the changed lines is not scored as right or wrong here', 'candidates come from the file read of a small model'],
    rows: rows.map((r) => ({ language: r.language, candidates: r.candidates, eligible: r.eligible, witnesses: r.witnesses })),
  };
  fs.writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
  const { rows: _rows, ...head } = report;
  process.stdout.write(`${JSON.stringify(head, null, 2)}\n`);
  return report.complete ? 0 : 3;
}

if (import.meta.url === `file://${process.argv[1]}`) main().then((c) => process.exit(c), (e) => { process.stderr.write(`${e?.stack || e}\n`); process.exit(1); });
