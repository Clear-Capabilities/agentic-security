#!/usr/bin/env node
// Mine a Haskell evaluation set from the public Haskell security advisory database.
//
// The main population (mine.mjs) reads the reviewed advisories of six package ecosystems, none of which is Haskell's, so Haskell has no
// real-advisory figure. This reads the Haskell advisory database instead: one Markdown file per advisory with a TOML header that names
// the weakness class (`cwe = [...]`) and typed references (`type = "FIX"`).
//
// Admission is the same rule as the main population, for the same reasons: the advisory must carry a weakness class assigned by the
// database AND exactly one referenced fix commit, in one repository, that modified at least one Haskell implementation file. Nothing is
// chosen by hand and the scanner is never consulted. An advisory that names several fix commits, or none, is left out and counted.
//
// The result is written to its own manifest (manifest-haskell.json), never merged into manifest.json: the main population's digest and
// its split assignment stay exactly as they were. The set is small, so it supports counts only, never a rate.
//
// Usage:
//   git clone --depth 1 https://github.com/haskell/security-advisories <dir>
//   node bench/independent/mine-haskell.mjs --db <dir>
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, 'manifest-haskell.json');
const HASKELL = /\.l?hs$/i;
const NON_IMPLEMENTATION = /(^|\/)(?:tests?|spec|specs|bench|benchmarks?|examples?|fixtures?)\/|(?:Spec|Test|Tests)\.l?hs$/i;
const COMMIT = /^https:\/\/github\.com\/([^/]+)\/([^/]+)\/commit\/([0-9a-f]{7,40})/i;

/** The header fields this miner needs from one advisory file: id, weakness classes, fix references, aliases, title. Pure. */
export function readAdvisory(text) {
  const start = text.indexOf('```toml');
  const end = start < 0 ? -1 : text.indexOf('```', start + 7);
  if (start < 0 || end < 0) return null;
  const head = text.slice(start + 7, end);
  const lines = head.split('\n').map((l) => l.trim());
  const value = (key) => { const l = lines.find((x) => x.startsWith(`${key} `) || x.startsWith(`${key}=`)); return l ? l.slice(l.indexOf('=') + 1).trim() : null; };
  const list = (raw) => (raw && raw.startsWith('[') ? raw.slice(1, raw.lastIndexOf(']')).split(',').map((x) => x.trim().replace(/^"|"$/g, '')).filter(Boolean) : []);
  const id = (value('id') || '').replace(/^"|"$/g, '');
  const fixes = [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i] !== '[[references]]') continue;
    const block = lines.slice(i + 1, i + 4);
    const type = (block.find((l) => l.startsWith('type')) || '').split('=')[1];
    const url = (block.find((l) => l.startsWith('url')) || '').split('=').slice(1).join('=');
    if (type && url && type.trim().replace(/"/g, '') === 'FIX') fixes.push(url.trim().replace(/^"|"$/g, ''));
  }
  const title = (text.slice(end + 3).split('\n').find((l) => l.startsWith('# ')) || '').slice(2).trim();
  return { id, cwes: list(value('cwe')), aliases: list(value('aliases')), fixes, title };
}

/** The single fix commit of an advisory, or the reason it has none. Pure. */
export function singleFixCommit(advisory) {
  if (!advisory.cwes.length) return { reason: 'no weakness class' };
  if (advisory.fixes.length === 0) return { reason: 'no fix reference' };
  if (advisory.fixes.length > 1) return { reason: 'more than one fix reference' };
  const m = COMMIT.exec(advisory.fixes[0]);
  return m ? { owner: m[1], repo: m[2], sha: m[3] } : { reason: 'fix reference is not a commit' };
}

export const isHaskellImplementation = (file) => HASKELL.test(file) && !NON_IMPLEMENTATION.test(file);

function forge(args) {
  const r = spawnSync('gh', args, { encoding: 'utf8', shell: false, maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) return null;
  try { return JSON.parse(r.stdout); } catch { return null; }
}

function advisoryFiles(dir) {
  const out = new Map();
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.name === 'reserved' || e.isSymbolicLink()) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (/^HSEC-\d+-\d+\.md$/.test(e.name) && !out.has(e.name)) out.set(e.name, p);
    }
  };
  walk(dir);
  return [...out.values()].sort();
}

function main() {
  const i = process.argv.indexOf('--db');
  const db = i >= 0 ? process.argv[i + 1] : null;
  if (!db || !fs.existsSync(path.join(db, 'advisories'))) { process.stderr.write('usage: mine-haskell.mjs --db <clone of the Haskell advisory database>\n'); process.exit(2); }
  const entries = []; const leftOut = {};
  const skip = (why) => { leftOut[why] = (leftOut[why] || 0) + 1; };
  const files = advisoryFiles(path.join(db, 'advisories', 'published'));
  for (const f of files) {
    const a = readAdvisory(fs.readFileSync(f, 'utf8'));
    if (!a || !a.id) { skip('unreadable header'); continue; }
    const fix = singleFixCommit(a);
    if (fix.reason) { skip(fix.reason); continue; }
    const commit = forge(['api', `repos/${fix.owner}/${fix.repo}/commits/${fix.sha}`]);
    const parent = commit && commit.parents && commit.parents[0] && commit.parents[0].sha;
    if (!parent) { skip('commit or its parent not found'); continue; }
    const changed = (commit.files || []).filter((x) => x.status === 'modified' && isHaskellImplementation(x.filename || '')).map((x) => x.filename).slice(0, 5);
    if (!changed.length) { skip('fix modified no Haskell implementation file'); continue; }
    entries.push({
      id: a.id, cve: a.aliases.find((x) => x.startsWith('CVE-')) || null, cwe: `CWE-${a.cwes[0]}`,
      labelSource: 'haskell-security-advisory-database', severity: null, summary: a.title.slice(0, 160),
      repo: `${fix.owner}/${fix.repo}`, fixCommit: commit.sha, parentCommit: parent, files: changed, language: 'haskell',
      minedAt: new Date().toISOString(),
    });
    process.stderr.write(`  + ${a.id}  CWE-${a.cwes[0]}  ${fix.owner}/${fix.repo}  (${changed.length} file(s))\n`);
  }
  entries.sort((x, y) => (x.id < y.id ? -1 : 1));
  const out = { schema: 'agentic-security/independent-manifest@1', role: 'Haskell advisory set: counts only, separate from the main population and its splits', advisoriesRead: files.length, leftOut, entries };
  fs.writeFileSync(OUT, JSON.stringify(out, null, 2) + '\n');
  process.stderr.write(`\n${entries.length} admitted of ${files.length} published advisories; left out: ${JSON.stringify(leftOut)}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
