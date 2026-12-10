#!/usr/bin/env node
// Mine a supplementary, single-language evaluation set from published security advisories.
//
// The main population (manifest.json) is split into development, validation and sealed parts, and a language with few entries
// leaves too few development entries outside the measured population to support a rate. This mines MORE advisories of one
// language into a separate manifest, under exactly the admission rule of mine.mjs (a weakness class assigned by the advisory
// database, exactly one referenced fix commit, at least one modified implementation file) and with nothing chosen by hand.
//
// Every advisory already in manifest.json or in an earlier supplementary manifest is skipped, so sets never overlap, and
// manifest.json itself is not written: its digest and its split assignment stay exactly as they were. Entries here have never been
// read while designing a detection; once they are studied for that purpose they stop being an unseen estimate and must be reported
// as development data.
//
// Usage:
//   node bench/independent/mine-supplement.mjs --ecosystem pip --language python --limit 60 --pages 30 --out manifest-python.json
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { fixCommitOf, isImplementationFile, languageOf } from './mine.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

function forge(args) {
  const r = spawnSync('gh', args, { encoding: 'utf8', shell: false, maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) return null;
  try { return JSON.parse(r.stdout); } catch { return null; }
}

/** Split the output of a header-including API call into its JSON body and the `after` cursor of the next page. Pure. */
export function bodyAndCursor(out) {
  const text = String(out || '');
  const crlf = text.indexOf('\r\n\r\n');
  const split = crlf >= 0 ? crlf + 4 : text.indexOf('\n\n') + 2;
  let body = null;
  try { body = JSON.parse(text.slice(split)); } catch { return null; }
  const link = text.slice(0, split).split(/\r?\n/).find((l) => /^link:/i.test(l)) || '';
  let next = null;
  for (const part of link.split(',')) {
    if (!part.includes('rel="next"')) continue;
    const at = part.search(/[?&]after=/);
    if (at < 0) continue;
    const rest = part.slice(part.indexOf('=', at) + 1);
    const end = rest.search(/[&>]/);
    next = end < 0 ? rest : rest.slice(0, end);
  }
  return { body, next };
}

/** The manifest entry for one advisory and its resolved fix commit, or the reason it is not admitted. Pure. */
export function admit(advisory, commit, language) {
  const cwe = advisory && advisory.cwes && advisory.cwes[0] && advisory.cwes[0].cwe_id;
  if (!cwe) return { reason: 'no weakness class' };
  const parent = commit && commit.parents && commit.parents[0] && commit.parents[0].sha;
  if (!parent) return { reason: 'commit or its parent not found' };
  const files = (commit.files || []).filter((f) => f.status === 'modified' && isImplementationFile(f.filename || '')).map((f) => f.filename).slice(0, 5);
  if (!files.length) return { reason: 'fix modified no implementation file' };
  if (languageOf(files[0]) !== language) return { reason: 'primary file is another language' };
  return { files, cwe, parent };
}

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

function main() {
  const ecosystem = arg('ecosystem', null); const language = arg('language', null); const outName = arg('out', null);
  const limit = parseInt(arg('limit', '60'), 10); const pages = parseInt(arg('pages', '30'), 10);
  if (!ecosystem || !language || !outName || path.basename(outName) !== outName || outName === 'manifest.json') {
    process.stderr.write('usage: mine-supplement.mjs --ecosystem <name> --language <name> --out <file name beside this script, not manifest.json> [--limit N] [--pages N]\n');
    process.exit(2);
  }
  const OUT = path.join(HERE, outName);
  // Every manifest beside this script is skipped, the population and earlier supplementary sets alike, so sets never overlap.
  const seen = new Set();
  for (const name of fs.readdirSync(HERE).filter((n) => /^manifest(?:-[a-z0-9]+)*\.json$/.test(n) && n !== outName)) {
    for (const e of JSON.parse(fs.readFileSync(path.join(HERE, name), 'utf8')).entries || []) seen.add(e.id);
  }
  const entries = []; const leftOut = {}; let read = 0; let cursor = null;
  const skip = (why) => { leftOut[why] = (leftOut[why] || 0) + 1; };
  for (let page = 1; page <= pages && entries.length < limit; page++) {
    const r = spawnSync('gh', ['api', `/advisories?type=reviewed&ecosystem=${ecosystem}&per_page=100` + (cursor ? `&after=${cursor}` : ''), '-i'], { encoding: 'utf8', shell: false, maxBuffer: 64 * 1024 * 1024 });
    const res = r.status === 0 ? bodyAndCursor(r.stdout) : null;
    if (!res || !Array.isArray(res.body) || !res.body.length) break;
    cursor = res.next;
    for (const a of res.body) {
      if (entries.length >= limit) break;
      read++;
      if (seen.has(a.ghsa_id)) { skip('already in another manifest'); continue; }
      seen.add(a.ghsa_id);
      if (!(a.cwes && a.cwes[0])) { skip('no weakness class'); continue; }
      const refs = (a.references || []).map((x) => (typeof x === 'string' ? x : x && x.url)).filter(Boolean);
      const fix = fixCommitOf({ references: refs });
      if (!fix) { skip('not exactly one fix commit'); continue; }
      const commit = forge(['api', `repos/${fix.owner}/${fix.repo}/commits/${fix.sha}`]);
      const ok = admit(a, commit, language);
      if (ok.reason) { skip(ok.reason); continue; }
      entries.push({
        id: a.ghsa_id, cve: a.cve_id || null, cwe: ok.cwe, labelSource: 'github-security-advisory', severity: a.severity || null,
        summary: (a.summary || '').slice(0, 160), repo: `${fix.owner}/${fix.repo}`, fixCommit: commit.sha, parentCommit: ok.parent,
        files: ok.files, language, minedAt: new Date().toISOString(),
      });
      process.stderr.write(`  + ${a.ghsa_id}  ${ok.cwe}  ${fix.owner}/${fix.repo}  (${ok.files.length} file(s))\n`);
    }
    if (!cursor) break;
  }
  entries.sort((x, y) => (x.id < y.id ? -1 : 1));
  const out = { schema: 'agentic-security/independent-manifest@1', role: `Supplementary ${language} advisory set: separate from the main population and its splits`, ecosystem, advisoriesRead: read, leftOut, entries };
  fs.writeFileSync(OUT, JSON.stringify(out, null, 2) + '\n');
  process.stderr.write(`\n${entries.length} admitted of ${read} advisories read; left out: ${JSON.stringify(leftOut)}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
