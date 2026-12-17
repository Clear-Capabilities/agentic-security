#!/usr/bin/env node
// Intake for the unseen set: advisories published on or after the protocol's cutoff, admitted under the population's own rule.
//
//   node bench/unseen/intake.mjs                     pull every language of the protocol that names an ecosystem
//   node bench/unseen/intake.mjs --ecosystem pip     one ecosystem
//   node bench/unseen/intake.mjs --pages 40          read deeper (100 advisories a page)
//
// ADMISSION is bench/independent's, unchanged: a weakness class assigned by the advisory database, exactly one referenced fix commit,
// at least one modified implementation file. Nothing is chosen by hand and the scanner is never consulted.
//
// WHAT MAKES AN ENTRY UNSEEN. Two things, both checked by `checkManifest` and again by `run.mjs --check`:
//   1. the advisory's publication time is on or after the cutoff, and that time is recorded on the entry;
//   2. the advisory is in no other manifest of bench/independent. Those sets were mined earlier and some of their entries have been
//      studied, so an advisory that sits in one of them cannot be called unread whatever its date.
//
// The manifest only grows. An entry already recorded is never rewritten or removed by a later intake, so a ledgered run can always be
// tied to the entries it scored.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { fixCommitOf, isImplementationFile, languageOf } from '../independent/mine.mjs';
import { bodyAndCursor } from '../independent/mine-supplement.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const PROTOCOL_FILE = path.join(HERE, 'protocol.json');
export const INDEPENDENT_DIR = path.resolve(HERE, '..', 'independent');
const MANIFEST_NAME = /^manifest(?:-[a-z0-9]+)*\.json$/;

export const readJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));
export const loadProtocol = () => readJson(PROTOCOL_FILE);
export const manifestPath = (protocol) => path.join(INDEPENDENT_DIR, protocol.manifest);

/** Milliseconds of the first instant of the cutoff day (UTC), or NaN for a malformed date. */
export function cutoffMs(cutoff) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(cutoff)) ? Date.parse(`${cutoff}T00:00:00Z`) : NaN;
}

export function isOnOrAfterCutoff(publishedAt, cutoff) {
  const t = Date.parse(String(publishedAt || ''));
  const c = cutoffMs(cutoff);
  return Number.isFinite(t) && Number.isFinite(c) && t >= c;
}

/** Ids of every advisory recorded in another manifest of bench/independent. */
export function idsInOtherManifests(dir, ownName) {
  const ids = new Set();
  for (const name of fs.readdirSync(dir).filter((n) => MANIFEST_NAME.test(n) && n !== ownName)) {
    for (const e of readJson(path.join(dir, name)).entries || []) ids.add(e.id);
  }
  return ids;
}

/** The manifest entry for one advisory and its resolved fix commit, or the reason it is not admitted. Pure. */
export function admitUnseen(advisory, commit, { cutoff, languages }) {
  if (!isOnOrAfterCutoff(advisory && advisory.published_at, cutoff)) return { reason: 'published before the cutoff' };
  const cwe = advisory.cwes && advisory.cwes[0] && advisory.cwes[0].cwe_id;
  if (!cwe) return { reason: 'no weakness class' };
  const parent = commit && commit.parents && commit.parents[0] && commit.parents[0].sha;
  if (!parent) return { reason: 'commit or its parent not found' };
  const files = (commit.files || []).filter((f) => f.status === 'modified' && isImplementationFile(f.filename || '')).map((f) => f.filename).slice(0, 5);
  if (!files.length) return { reason: 'fix modified no implementation file' };
  const language = languageOf(files[0]);
  if (!languages.includes(language)) return { reason: 'primary file is another language' };
  return { cwe, parent, files, language };
}

/**
 * Every reason a manifest is not a valid unseen set under the protocol. Empty means valid. Pure.
 * @param {object} o
 * @param {object} o.manifest   { entries: [...] }
 * @param {object} o.protocol
 * @param {Set<string>} o.otherIds   ids recorded in other manifests
 */
export function checkManifest({ manifest, protocol, otherIds = new Set() }) {
  const problems = [];
  if (!Number.isFinite(cutoffMs(protocol.cutoff))) problems.push(`protocol cutoff is not a date: ${JSON.stringify(protocol.cutoff)}`);
  if (manifest.cutoff !== protocol.cutoff) problems.push(`manifest cutoff ${JSON.stringify(manifest.cutoff)} is not the protocol cutoff ${JSON.stringify(protocol.cutoff)}`);
  const seen = new Set();
  for (const e of manifest.entries || []) {
    const at = `${e && e.id}`;
    if (!e || !e.id) { problems.push('an entry has no id'); continue; }
    if (seen.has(e.id)) problems.push(`${at}: recorded twice`);
    seen.add(e.id);
    if (!e.publishedAt) problems.push(`${at}: no publication time`);
    else if (!isOnOrAfterCutoff(e.publishedAt, protocol.cutoff)) problems.push(`${at}: published ${e.publishedAt}, before the cutoff ${protocol.cutoff}`);
    if (otherIds.has(e.id)) problems.push(`${at}: also in another manifest, so it is not unread`);
    for (const k of ['cwe', 'repo', 'fixCommit', 'parentCommit', 'language']) if (!e[k]) problems.push(`${at}: no ${k}`);
    if (!Array.isArray(e.files) || !e.files.length) problems.push(`${at}: no files`);
  }
  return problems;
}

/** Entries per language against the protocol's minimum sizes: the shortfall is stated, never hidden. Pure. */
export function sizeReport(manifest, protocol) {
  const out = {};
  for (const [language, spec] of Object.entries(protocol.languages)) {
    const n = (manifest.entries || []).filter((e) => e.language === language).length;
    out[language] = { entries: n, minimum: spec.minimumEntries, shortfall: Math.max(0, spec.minimumEntries - n), rate: n >= protocol.minimumEntriesForRate ? 'reportable' : 'counts only' };
  }
  return out;
}

function forge(args) {
  const r = spawnSync('gh', args, { encoding: 'utf8', shell: false, maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) return null;
  try { return JSON.parse(r.stdout); } catch { return null; }
}

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

function main() {
  const protocol = loadProtocol();
  const out = manifestPath(protocol);
  const manifest = fs.existsSync(out) ? readJson(out) : { schema: 'agentic-security/independent-manifest@1', role: 'Unseen set: advisories published on or after the cutoff, in no other manifest', cutoff: protocol.cutoff, intakes: [], entries: [] };
  if (manifest.cutoff !== protocol.cutoff) { process.stderr.write(`the manifest was built for cutoff ${manifest.cutoff}; the protocol says ${protocol.cutoff}. A roll is a separate, ledgered step.\n`); process.exit(1); }
  const otherIds = idsInOtherManifests(INDEPENDENT_DIR, protocol.manifest);
  const have = new Set(manifest.entries.map((e) => e.id));
  const pages = parseInt(arg('pages', '30'), 10);
  const only = arg('ecosystem', null);
  const byEcosystem = {};
  for (const [language, spec] of Object.entries(protocol.languages)) if (spec.ecosystem && (!only || only === spec.ecosystem)) (byEcosystem[spec.ecosystem] ||= []).push(language);

  const added = []; const leftOut = {}; let read = 0;
  const skip = (why) => { leftOut[why] = (leftOut[why] || 0) + 1; };
  for (const [ecosystem, languages] of Object.entries(byEcosystem)) {
    let cursor = null;
    for (let page = 1; page <= pages; page++) {
      const url = `/advisories?type=reviewed&ecosystem=${ecosystem}&per_page=100&sort=published&direction=asc&published=${encodeURIComponent(`>=${protocol.cutoff}`)}` + (cursor ? `&after=${cursor}` : '');
      const r = spawnSync('gh', ['api', url, '-i'], { encoding: 'utf8', shell: false, maxBuffer: 64 * 1024 * 1024 });
      const res = r.status === 0 ? bodyAndCursor(r.stdout) : null;
      if (!res || !Array.isArray(res.body) || !res.body.length) break;
      cursor = res.next;
      for (const a of res.body) {
        read++;
        if (have.has(a.ghsa_id)) { skip('already recorded'); continue; }
        if (otherIds.has(a.ghsa_id)) { skip('in another manifest'); continue; }
        if (!(a.cwes && a.cwes[0])) { skip('no weakness class'); continue; }
        const refs = (a.references || []).map((x) => (typeof x === 'string' ? x : x && x.url)).filter(Boolean);
        const fix = fixCommitOf({ references: refs });
        if (!fix) { skip('not exactly one fix commit'); continue; }
        const commit = forge(['api', `repos/${fix.owner}/${fix.repo}/commits/${fix.sha}`]);
        const ok = admitUnseen(a, commit, { cutoff: protocol.cutoff, languages });
        if (ok.reason) { skip(ok.reason); continue; }
        have.add(a.ghsa_id);
        added.push({
          id: a.ghsa_id, cve: a.cve_id || null, cwe: ok.cwe, labelSource: 'github-security-advisory', severity: a.severity || null,
          summary: (a.summary || '').slice(0, 160), repo: `${fix.owner}/${fix.repo}`, fixCommit: commit.sha, parentCommit: ok.parent,
          files: ok.files, language: ok.language, publishedAt: a.published_at, minedAt: new Date().toISOString(),
        });
        process.stderr.write(`  + ${a.ghsa_id}  ${a.published_at.slice(0, 10)}  ${ok.language}  ${ok.cwe}\n`);
      }
      if (!cursor) break;
    }
  }
  manifest.entries = [...manifest.entries, ...added].sort((x, y) => (x.id < y.id ? -1 : 1));
  manifest.intakes = [...(manifest.intakes || []), { at: new Date().toISOString(), ecosystems: Object.keys(byEcosystem), advisoriesRead: read, added: added.length, leftOut }];
  const problems = checkManifest({ manifest, protocol, otherIds });
  if (problems.length) { process.stderr.write(`intake would write an invalid manifest:\n  ${problems.slice(0, 10).join('\n  ')}\n`); process.exit(1); }
  fs.writeFileSync(out, JSON.stringify(manifest, null, 2) + '\n');
  process.stderr.write(`\n${added.length} added of ${read} advisories read; ${manifest.entries.length} in the unseen set; left out: ${JSON.stringify(leftOut)}\n`);
  process.stderr.write(`sizes: ${JSON.stringify(sizeReport(manifest, protocol))}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
