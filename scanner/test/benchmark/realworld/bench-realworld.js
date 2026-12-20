#!/usr/bin/env node
// Real-world detection benchmark against vulnerable apps (OWASP Benchmark, NodeGoat,
// etc.). Source code is NEVER committed: each app is shallow-cloned to
// .bench-cache/{name}-{sha}/ on demand and re-used across runs.
//
// Usage:
//   node bench-realworld.js --all                  # all apps in manifest
//   node bench-realworld.js --app nodegoat         # one app
//   node bench-realworld.js --app nodegoat,pygoat  # a subset
//   node bench-realworld.js --app nodegoat --refresh-cache
//   node bench-realworld.js --json                 # machine-readable
//   node bench-realworld.js --all --in-process     # legacy single-process loop
//
// Reports per-app precision and recall with raw TP/FP/FN counts. Per-app,
// never combined — different apps test different rule families and any
// macro-averaged summary number hides where the engine is weak.
//
// PROCESS MODEL. Any multi-app run (`--all`, or `--app a,b`) is an
// ORCHESTRATOR, not a loop: it spawns one child process per app
// (`--app <name> --json`) and aggregates the children's JSON into the same
// `{ results: [...] }` envelope the single-process loop used to emit. Two
// properties come from that:
//   1. Peak memory is bounded by the LARGEST SINGLE APP rather than the sum of
//      all of them. The manifest's biggest target is an order of magnitude
//      larger than the rest, and running everything in one heap made the whole
//      sweep hostage to that one app's high-water mark.
//   2. One app crashing (OOM, parser blowup, anything) can no longer destroy
//      the whole sweep. A dead child is recorded as `{ name, error, crashed }`
//      and the remaining apps still run.
// A crashed app is ALWAYS present in `results` with an `error` and ALWAYS
// makes the process exit non-zero. Silently dropping it would let a crash
// masquerade as a clean sweep, which is strictly worse than a loud failure:
// a missing app is a result nobody reads, a failing app is one everybody does.
// `--in-process` restores the old single-heap loop for local A/B measurement.

import * as path from 'node:path';
import * as os from 'node:os';
import * as fs from 'node:fs/promises';
import * as cp from 'node:child_process';
import * as crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

// Realworld bench measures core scanner behavior against per-app
// expected.json. The world-class integration block (LLM-app, mobile, PQC,
// Web3, IAM, K8s, crypto-protocol, ML-supply-chain, license-graph etc.)
// fires on real-world JS code and inflates FPs against expected.json
// (which only describes the canonical SAST findings). Set NO_INTEGRATION=1
// here so the realworld bench stays an apples-to-apples regression gate.
// Callers who want the integration block included can override by setting
// AGENTIC_SECURITY_NO_INTEGRATION=0 before invoking the bench.
if (process.env.AGENTIC_SECURITY_NO_INTEGRATION == null) {
  process.env.AGENTIC_SECURITY_NO_INTEGRATION = '1';
}

import { runScan } from '../../../src/runScan.js';
import { blankComments } from '../../../src/sast/_comment-strip.js';
// Adversarial-review finding (SARD_AGENTIC_SECURITY_PRD.md premortem, Round
// 1, F1): bench/sard/splits/*.json was computed, self-verified, and
// committed but NEVER consumed by this file or macro-score.mjs — every
// macro-F1 number this project produced was measured over the FULL corpus
// (train+dev+test mixed), making the split infrastructure decorative and
// PRD §14/§68's "test split is not used for ordinary tuning" acceptance
// criterion unenforceable. `familyKeyFor` is reused directly (never
// reimplemented) so a --split filter here can never compute a different
// family key than the one that actually produced the split file.
import { familyKeyFor } from '../../../../bench/sard/scripts/split.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MANIFEST = path.join(__dirname, 'manifest.json');
const CACHE_ROOT = path.join(__dirname, '.bench-cache');
// scanner/test/benchmark/realworld/ -> repo root, for `app.local` (a
// committed-to-this-repo holdout fixture path, repo-root-relative).
const HERE_REPO_ROOT = path.join(__dirname, '..', '..', '..', '..');
const EXPECTED_DIR = path.join(__dirname, 'expected');
const LINE_TOLERANCE = 2;

const argv = process.argv.slice(2);
const flag = (n) => argv.includes(n);
const value = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i+1] : null; };

const ALL = flag('--all');
const APP = value('--app');
const JSON_OUT = flag('--json');
const REFRESH = flag('--refresh-cache');
const VERBOSE = flag('--verbose') || flag('-v');
// --no-wildcards: ignore the wildcardFamilies relaxation. Produces strict
// line-level scoring — every emitted finding must match the expected family
// at the expected file:line for that test to count as a true positive.
const NO_WILDCARDS = flag('--no-wildcards');
// --cwe CWE-89,CWE-79 (or bare "89,79"): restrict a Juliet run to only the
// listed CWE directories — PRD §38's targeted-run requirement, and the basis
// for a CI-appropriate smoke subset (SARD_AGENTIC_SECURITY_PRD.md Phase 10 —
// a full corpus scan takes 8-15 minutes, far too slow for ordinary CI).
// Filters BOTH ground-truth construction (buildJulietExpected/
// buildJulietCsExpected skip any other CWE dir outright) AND the actual scan
// surface (unlisted juliet-cwe*/CWE*_ directories are appended to
// excludePaths so runScan() never even reads those files) — a CWE filter
// that only narrowed scoring while still paying the full scan cost would
// defeat the entire point of a smoke-test flag.
const CWE_FILTER_RAW = value('--cwe');
const CWE_FILTER = CWE_FILTER_RAW
  ? new Set(CWE_FILTER_RAW.split(',').map(s => s.trim().replace(/^CWE-?/i, '')).filter(Boolean))
  : null;
// --split train|dev|test: score ONLY the files whose template family (per
// bench/sard/splits/<app>.json) is assigned to the requested bucket. Unlike
// --cwe this is a SCORING-only filter, not a scan-surface one — the whole
// corpus is still scanned (correctness, not CI speed, is the point here; a
// held-out check is a deliberate, occasional run, not a per-PR gate), but
// both the ground-truth `expected[]` array AND the scanner's own `actual[]`
// findings are filtered to the requested split's files before `score()`
// ever sees them, symmetrically — filtering only `expected` would silently
// convert every excluded-split finding into a false positive (no GT left to
// match it), undercounting precision for a reason that has nothing to do
// with real detection quality.
const SPLIT_FILTER = value('--split');
if (SPLIT_FILTER && !['train', 'dev', 'test'].includes(SPLIT_FILTER)) {
  console.error(`--split must be train, dev, or test (got: ${SPLIT_FILTER})`);
  process.exit(2);
}
const SPLITS_DIR = path.join(__dirname, '..', '..', '..', '..', 'bench', 'sard', 'splits');
// Exported for unit testing (test/sard-split-scoring.test.js) — both
// functions take the target split explicitly rather than reading the
// module-level SPLIT_FILTER, so a test can exercise every bucket without
// re-parsing process.argv.
export async function loadSplitDoc(appName) {
  const p = path.join(SPLITS_DIR, `${appName}.json`);
  let raw;
  try { raw = await fs.readFile(p, 'utf8'); }
  catch (e) { throw new Error(`--split requires a split file at ${p} (run \`node bench/sard/scripts/split.mjs --app ${appName}\` first): ${e.message}`); }
  const doc = JSON.parse(raw);
  if (!doc || typeof doc.families !== 'object') throw new Error(`${p} is not a well-formed split file (missing .families)`);
  return doc;
}
// True when `rel`'s template family is assigned to `wantSplit` in
// `splitDoc`. `missingFamilyCounter`, when passed, is incremented for a file
// whose family key isn't in the split doc at all (stale split / corpus
// update) — FAILS CLOSED (excluded from scoring, never silently counted
// either way) rather than guessing, and the caller reports the count so this
// isn't a silent drop.
export function inRequestedSplit(rel, splitDoc, wantSplit, missingFamilyCounter) {
  const key = familyKeyFor(path.basename(rel));
  const assigned = splitDoc.families[key];
  if (!assigned) { if (missingFamilyCounter) missingFamilyCounter.count++; return false; }
  return assigned === wantSplit;
}
// --blind: run against a blinded copy of each corpus + hard-disable every
// rule that reads benchmark answer-key markers (juliet-shape, the OWASP
// "// condition 'B', which is safe" template suppressors, the
// folder→CWE primary-CWE filters, the @WebServlet category restrictor).
// The blinder strips /* FLAW */ / /* POTENTIAL FLAW */ comments and OWASP
// template marker comments from every file before scanning. What's left
// is what the engine itself can detect — no label leakage.
const _BLIND_RAW = flag('--blind');
// --strip-all-comments: in addition to the answer-key marker stripping
// applied by --blind, also blank EVERY comment in the source. The scanner
// never sees comment text — only executable code. Strictly stronger than
// the default --blind, which only redacts known answer-key markers.
// Forces --blind on when used.
const STRIP_ALL_COMMENTS = flag('--strip-all-comments');
// --scramble-identifiers: also rewrite Juliet/OWASP-specific identifiers
// (bad, goodG2B, juliet.testcases, hashAlg1, ...) inside source files
// to opaque names. Strictly stronger than --strip-all-comments. Forces
// --blind on. Uses a separate cache directory so the previous variants
// can't leak in.
const SCRAMBLE_IDENTIFIERS = flag('--scramble-identifiers');
const BLIND = _BLIND_RAW || STRIP_ALL_COMMENTS || SCRAMBLE_IDENTIFIERS;
// --materialize-only: build the blinded workspace (comment stripping /
// identifier scrambling / whatever --blind variant was requested) and exit
// WITHOUT scanning. A full Juliet corpus scan takes ~15 minutes; iterating
// on the neutralization transform itself (e.g. bench/sard/scripts/
// leakage-audit.mjs) only needs the materialized tree, not scan results.
const MATERIALIZE_ONLY = flag('--materialize-only');
// --gt-dry-run: build the ground-truth expected[] array (including the
// gtContentRoot dance for --scramble-identifiers + preciseMethodScoring) and
// exit before scanning. Much cheaper than a full ~15-minute corpus scan when
// only verifying the GT builder itself changed.
const GT_DRY_RUN = flag('--gt-dry-run');
// PRD W0.3 — lets a batch runner (batch-scan.mjs) discover exactly which
// CWEs the FULL, un-split gold set covers WITHOUT paying for a scan (gold
// construction alone, same cost as --gt-dry-run), so it knows which --cwe
// values to iterate one at a time instead of guessing or duplicating this
// file's own gold-building logic.
const LIST_CWES = flag('--list-cwes');
// --in-process: run every --all target inside THIS process, the way the bench
// worked before per-app isolation. Kept so the memory characteristics of the
// two modes can be compared directly; not for CI.
const IN_PROCESS = flag('--in-process');
// --mem-trace: print RSS / heap / external at every phase boundary of a
// single-app run (ground-truth build, scan, score, aggregate). This is how the
// harness's own memory profile is attributed rather than guessed — a corpus
// that OOMs tells you nothing about WHICH phase spent the memory unless the
// phases are instrumented. Off by default; costs a forced GC per boundary when
// --expose-gc is available, so it is a diagnostic, not a CI flag.
const MEM_TRACE = flag('--mem-trace');
// --deep: enable the IR-taint engine (AGENTIC_SECURITY_DEEP) for this run's
// scan. Off by default — matches the existing dvwa/juice-shop/etc. bench
// baselines, which were all measured without deep mode, so turning it on
// unconditionally would silently move every app's numbers at once. A
// general, reusable capability (any --app can use it), not a SARD-specific
// flag: runScan()'s own `deep` option already exists for exactly this.
const DEEP = flag('--deep');
// PRD W0.1 (measurement integrity) — a truncated scan (files skipped for
// size, dense-content skipped, per-file analysis timeout, or the deep
// engine's own global budget exceeded) produces an F1 number that is not a
// measurement of detection capability, it's a measurement of how much of the
// corpus got looked at. Default is fail-closed (non-zero exit) so a
// truncated run can never silently become a milestone-gate pass; this flag
// is the explicit, named opt-out for exploratory/local runs.
const ALLOW_TRUNCATION = flag('--allow-truncation');
// PRD W0.4 (measurement integrity) — Java Juliet has 112 CWE directories;
// gold scores 25 of them. Left unscoped, every finding in the other 87 is
// counted as a false positive for a reason that has nothing to do with
// detection quality (same story for C#'s numeric/quality CWE directories,
// which produced 417 unscored deserialization FPs). Default behavior below
// is now scan-surface = gold-surface: excluded the same way `--cwe` already
// excludes directories (both GT construction and the scan itself — see that
// flag's own comment), just driven by which CWEs the FULL, un-split gold
// set actually covers instead of a user-supplied list. `--full-corpus` is
// the named opt-out for exploratory/W4 work that wants to see findings in
// still-unscored directories before deciding whether to add real gold there.
const FULL_CORPUS = flag('--full-corpus');

function memTrace(label) {
  if (!MEM_TRACE) return;
  if (typeof globalThis.gc === 'function') globalThis.gc();
  const m = process.memoryUsage();
  const peak = Math.round(process.resourceUsage().maxRSS / 1024);
  const mb = (n) => String(Math.round(n / 1048576)).padStart(6);
  console.error(`  [mem] ${pad(label, 22)} rss:${mb(m.rss)}MB heap:${mb(m.heapUsed)}MB ext:${mb(m.external)}MB peakRss:${String(peak).padStart(6)}MB`);
}

// Guarded the same way the main() call at the bottom of this file is (see
// that guard's comment for why): this ran unconditionally at MODULE-LOAD
// time before, so an importer's own argv (which need not — and in
// mutate.mjs's case, coincidentally did — look anything like this file's own
// flags) could trip this exit(2) merely by importing a named export.
if (import.meta.url === `file://${process.argv[1]}` && !ALL && !APP) {
  console.error('Usage: bench-realworld.js [--all | --app <name>] [--refresh-cache] [--json] [--verbose] [--no-wildcards] [--blind] [--strip-all-comments] [--in-process]');
  process.exit(2);
}

function sh(cmd, args, opts = {}) {
  const r = cp.spawnSync(cmd, args, { encoding: 'utf8', stdio: ['ignore','pipe','pipe'], ...opts });
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(' ')} failed: ${r.stderr || r.stdout}`);
  return r.stdout;
}

// ─── Blinding transformer ─────────────────────────────────────────────────
//
// Strip benchmark answer-key markers from every file in the corpus before
// scanning. The transforms:
//
//   1. Remove block comments containing FLAW / POTENTIAL FLAW (NIST SARD's
//      answer-key markers — they live exactly one line above the buggy sink).
//   2. Remove line comments of the same form.
//   3. Remove OWASP Benchmark template-marker comments that label safe
//      patterns (e.g. "// condition 'B', which is safe").
//   4. Remove "INCIDENTAL FLAW:" comments — Juliet's hints that a file's
//      non-primary CWE is also present (used by the engine's incidental-
//      flaw heuristics).
//   5. Strip "@WebServlet" route prefixes that encode the OWASP test
//      category (e.g. "/cmdi-02/..." → "/x/...").
//
// Output lives in .bench-cache/<name>-<sha>-blinded/ with a marker file so
// re-runs reuse it. Path layout is preserved 1:1 so the bench's GT
// builders don't need any changes.

// Match a single /* ... */ block (using the standard non-greedy idiom that
// REJECTS internal `*/` so we don't gobble code between comment blocks).
// Using `(?:[^*]|\*(?!\/))*` is the canonical regex-101 form.
const _BLIND_MARKER_PATTERNS = [
  // Block FLAW / POTENTIAL FLAW comments — scoped to one comment block.
  /\/\*(?:[^*]|\*(?!\/))*?(?:POTENTIAL\s+FLAW|\bFLAW)\s*[:.](?:[^*]|\*(?!\/))*?\*\//gi,
  /\/\/[ \t]*(?:POTENTIAL\s+FLAW|FLAW)\s*[:.].*$/gim,
  // Juliet "INCIDENTAL FLAW" — same scoping fix.
  /\/\*(?:[^*]|\*(?!\/))*?INCIDENTAL\s+FLAW(?:[^*]|\*(?!\/))*?\*\//gi,
  /\/\/[ \t]*INCIDENTAL\s+FLAW.*$/gim,
  // OWASP Benchmark template marker comments: each labels a SAFE pattern.
  /\/\/[ \t]*condition\s+'B',\s+which\s+is\s+safe.*$/gim,
  /\/\/[ \t]*Simple\s+\?\s+condition\s+that\s+assigns\s+(?:constant|param)\s+to\s+bar.*$/gim,
  /\/\/[ \t]*Simple\s+if\s+statement\s+that\s+assigns\s+(?:constant|param)\s+to\s+bar.*$/gim,
  /\/\/[ \t]*Simple\s+(?:case|switch)\s+statement\s+that\s+assigns.*$/gim,
  /\/\/[ \t]*This\s+is\s+static\s+so\s+this\s+whole\s+flow\s+is\s+'safe'.*$/gim,
  // OWASP Juliet "fix" comment used to hint that the test is the safe variant.
  /\/\*[ \t]*FIX[ \t]*:[\s\S]*?\*\//g,
  /\/\/[ \t]*FIX\s*:.*$/gim,
  // OWASP Benchmark @WebServlet("/cmdi-02/...") category prefix → opaque.
  /(@WebServlet\s*\(\s*(?:value\s*=\s*)?["'])(?:[^"'/]*\/)?\w+?-\d+\//g,
];

export function _blindTransform(text, opts = {}) {
  if (!text || typeof text !== 'string') return text;
  let out = text;
  for (let i = 0; i < _BLIND_MARKER_PATTERNS.length - 1; i++) {
    out = out.replace(_BLIND_MARKER_PATTERNS[i], '');
  }
  // The @WebServlet substitution preserves the leading `@WebServlet("` so the
  // annotation still parses; only the category prefix is opaqued.
  out = out.replace(_BLIND_MARKER_PATTERNS[_BLIND_MARKER_PATTERNS.length - 1], '$1__opaque__/');
  // --strip-all-comments: pass the file through blankComments() so every
  // remaining comment becomes whitespace. The lang flag matters only for
  // Python (treats `#` as a line comment); every other language uses // and
  // /* */ which blankComments handles by default.
  if (opts.stripAllComments) {
    out = blankComments(out, opts.lang);
  }
  // --scramble-identifiers: rename every Juliet/OWASP-specific identifier
  // INSIDE the source so the scanner cannot key on them even if it ignores
  // its own bench-shape gates. Method names, package paths, and the OWASP
  // property keys are all rewritten in place. File paths are NOT renamed,
  // so the GT (which keys on path) still binds correctly.
  if (opts.scrambleIdentifiers) {
    out = out
      // Juliet method/class names → opaque. Case-insensitive with an optional
      // numbered flow-variant suffix (goodG2B1, badSink2, ...) and PascalCase
      // class-name forms (BadSource/BadSink/GoodSource/GoodSink, used by
      // Juliet's interface-based test structure) — a prior version of this
      // rule set used exact-word-only literals (`\bbadSink\b` etc.) which
      // missed both: confirmed still leaking via leakage-audit.mjs's
      // `juliet-method-name` hits (many numbered variants per file) after
      // the exact-word rules ran. Hash the matched text (case-normalized) so
      // every reference to the same variant name within a file maps to the
      // same opaque token, without needing to enumerate every Sink/Source ×
      // G2B/B2G × digit-suffix combination by hand.
      .replace(/\bbad(?:sink|source)?\d*\b/gi, (m) => `op0_${crypto.createHash('sha1').update(m.toLowerCase()).digest('hex').slice(0, 6)}`)
      .replace(/\bgood(?:g2b|b2g)?(?:sink|source)?\d*\b/gi, (m) => `op1_${crypto.createHash('sha1').update(m.toLowerCase()).digest('hex').slice(0, 6)}`)
      // Juliet packages.
      .replace(/\bjuliet\.testcases\b/g, 'app.code')
      .replace(/\bjuliet\.support\b/g, 'app.lib')
      // OWASP Benchmark answer-key property names.
      .replace(/\bcryptoAlg1\b/g, 'xa1')
      .replace(/\bcryptoAlg2\b/g, 'xa2')
      .replace(/\bhashAlg1\b/g, 'xb1')
      .replace(/\bhashAlg2\b/g, 'xb2')
      // OWASP test class literal name (as a String reference; class declaration
      // is in the filename which we don't touch).
      .replace(/"BenchmarkTest\d+"/g, '"AppX"')
      // CWE-bearing testcase identifiers embedded directly in package/namespace
      // statements, top-level class declarations, and same-file constructor
      // references (e.g. Java `package juliet.testcases.CWE89_SQL_Injection...;`
      // / `public class CWE89_SQL_Injection__Servlet_...`, C# equivalents).
      // NOT covered by the method-name/package-prefix rules above — confirmed
      // via bench/sard/scripts/leakage-audit.mjs finding 907,517 hits in a
      // bare `--blind` run of sard-juliet-java, almost all of this exact
      // pattern: even with the prefix scrambled, the CWE-and-descriptor tail
      // survived verbatim. Replacement is a deterministic hash of the matched
      // identifier, so every reference to the same testcase name in the file
      // maps to the same opaque token. File paths are deliberately left
      // untouched (GT keys on path), so this can leave the top-level class
      // name mismatched with its filename — fine for static scanning (nothing
      // here compiles the corpus) but would break `javac`/`csc`.
      .replace(/\bCWE\d+_[A-Za-z0-9_]+\b/g, (m) => `case_${crypto.createHash('sha1').update(m).digest('hex').slice(0, 8)}`)
      // "Juliet"/"testcases" as bare words (namespace segments, e.g. C#'s
      // `Juliet.Testcases.*` — PascalCase, so the lowercase-only rule above
      // doesn't match it) — case-insensitive since the leakage-audit term
      // list treats "Juliet" as a leak regardless of case.
      .replace(/\bjuliet\b/gi, 'app')
      .replace(/\btestcases\b/gi, 'code');
  }
  return out;
}

function _langFor(filename) {
  if (/\.py$/i.test(filename)) return 'py';
  return null;
}

// Recursively materialize a blinded copy of `srcRoot` under `dstRoot`.
// Skips dirs/files larger than 5 MB and a small skip list. Re-runs are
// idempotent: a `.blinded.ok` marker file inside dstRoot causes skip.
// Bump whenever _blindTransform's actual rewrite logic changes, so a stale
// cached materialization (keyed only by which CLI flags were passed, not by
// what the code underneath those flags does) can't silently keep serving
// output from a since-fixed transform. `.bench-cache/` is on the coding
// agent's deny-list (can't `rm -rf` it directly to force a refresh — see
// bench/sard/IMPLEMENTATION_STATUS.md §0), so cache invalidation has to be
// automatic rather than "just delete the directory."
const _BLIND_TRANSFORM_VERSION = 2;

async function _materializeBlinded(srcRoot, dstRoot, opts = {}) {
  const marker = path.join(dstRoot, '.blinded.ok');
  // The marker records the transform variant AND version — if either the
  // requested variant or the transform code itself changed since the cached
  // copy was built, re-blind into a fresh dir. `--refresh-cache` forces it
  // unconditionally regardless of marker match.
  const mode = opts.scrambleIdentifiers ? 'scramble-identifiers'
             : opts.stripAllComments ? 'strip-all-comments'
             : 'markers-only';
  const expectedMarker = `mode=${mode} v${_BLIND_TRANSFORM_VERSION}\n`;
  try {
    const existing = await fs.readFile(marker, 'utf8');
    if (!opts.refresh && existing.startsWith(expectedMarker)) return;
    // Cached blind dir is the wrong variant/version, or a refresh was
    // requested — wipe it.
    await fs.rm(dstRoot, { recursive: true, force: true });
  } catch { /* not yet */ }
  await fs.mkdir(dstRoot, { recursive: true });
  const skipDirs = new Set(['.git', 'node_modules', '.gradle', 'build', 'dist', 'out', '.bench-cache', '.idea', 'target']);
  let copied = 0;
  async function walk(rel) {
    const srcDir = path.join(srcRoot, rel);
    const dstDir = path.join(dstRoot, rel);
    let entries;
    try { entries = await fs.readdir(srcDir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (skipDirs.has(e.name)) continue;
      const srcPath = path.join(srcDir, e.name);
      const dstPath = path.join(dstDir, e.name);
      if (e.isDirectory()) {
        await fs.mkdir(dstPath, { recursive: true });
        await walk(path.join(rel, e.name));
        continue;
      }
      if (!e.isFile()) continue;
      let stat;
      try { stat = await fs.stat(srcPath); } catch { continue; }
      // Transform if it looks like a source file we'd scan AND is small enough.
      // For everything else (binaries, large CSVs the GT builder reads,
      // images, etc.), copy through unchanged so the bench can still find
      // its ground-truth files.
      const isSource = /\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|java|cs|js|jsx|ts|tsx|mjs|cjs|py|rb|php|go|rs|swift|sol|kt|scala|m|mm|sh|html|xml|properties)$/i.test(e.name);
      const tooBigToTransform = stat.size > 5_000_000;
      if (isSource && !tooBigToTransform) {
        let raw;
        try { raw = await fs.readFile(srcPath, 'utf8'); } catch { continue; }
        await fs.mkdir(path.dirname(dstPath), { recursive: true });
        await fs.writeFile(dstPath, _blindTransform(raw, {
          stripAllComments: opts.stripAllComments,
          scrambleIdentifiers: opts.scrambleIdentifiers,
          lang: _langFor(e.name),
        }));
      } else {
        await fs.mkdir(path.dirname(dstPath), { recursive: true });
        try { await fs.copyFile(srcPath, dstPath); } catch { /* binary or perm; skip */ }
      }
      copied++;
    }
  }
  console.error(`  blinding ${srcRoot} → ${dstRoot} (stripping FLAW / OWASP markers)`);
  await walk('.');
  const _mode = opts.scrambleIdentifiers ? 'scramble-identifiers'
              : opts.stripAllComments ? 'strip-all-comments'
              : 'markers-only';
  await fs.writeFile(marker, `mode=${_mode} v${_BLIND_TRANSFORM_VERSION}\ncopied=${copied} files\n`);
}

// SARD_AGENTIC_SECURITY_PRD.md adversarial-premortem remediation, F14: every
// existing external-holdout app is cloned from a real upstream repo and its
// expected.json carries `provenance: "bootstrap-from-engine-output-*"` — the
// ground truth was SEEDED from a past scanner run, not built independently,
// which is exactly why they all carry `requiresReAudit:true` and the
// generalization gate's fail-closed branch can never fire against real
// data. `local` is for a genuinely independent alternative: a small,
// hand-written, COMMITTED-TO-THIS-REPO fixture whose ground truth was
// authored from the code itself, before the scanner ever saw it — no clone,
// no bootstrap. When `app.local` is set, this function returns that
// repo-relative path directly and never touches git.
export async function ensureClone(name, repo, sha, local) {
  if (local) return path.join(HERE_REPO_ROOT, local);
  const dest = path.join(CACHE_ROOT, `${name}-${sha}`);
  let exists = true;
  try { await fs.access(dest); } catch { exists = false; }
  if (exists && REFRESH) {
    console.error(`  refreshing cache: ${dest}`);
    await fs.rm(dest, { recursive: true, force: true });
    exists = false;
  }
  if (!exists) {
    await fs.mkdir(CACHE_ROOT, { recursive: true });
    console.error(`  cloning ${repo} @ ${sha.slice(0,7)} → ${dest}`);
    // Branch / tag / HEAD refs: clone the specific ref shallowly. Full SHAs
    // require a deep-enough clone, so we fall back to depth 100.
    const isFullSha = /^[a-f0-9]{40}$/.test(sha);
    const isHead = sha === 'HEAD' || sha === 'main' || sha === 'master';
    if (isHead) {
      sh('git', ['clone', '--quiet', '--depth', '1', repo, dest]);
    } else if (isFullSha) {
      // Fetch the pinned commit ITSELF rather than guessing a depth. The old
      // `clone --depth 100 && checkout <sha>` silently failed with "unable to
      // read tree" whenever the pin sat more than 100 commits behind the
      // default branch — which it does for every actively-developed corpus, so
      // those apps could never be benchmarked at all. Fetching by SHA is both
      // correct and cheaper: one commit instead of a hundred.
      sh('git', ['init', '--quiet', dest]);
      sh('git', ['-C', dest, 'remote', 'add', 'origin', repo]);
      try {
        sh('git', ['-C', dest, 'fetch', '--quiet', '--depth', '1', 'origin', sha]);
        sh('git', ['-C', dest, 'checkout', '--quiet', 'FETCH_HEAD']);
      } catch (_) {
        // Some hosts refuse to serve an arbitrary SHA. Fall back to a full
        // clone, which always has the object, at the cost of the whole history.
        await fs.rm(dest, { recursive: true, force: true });
        sh('git', ['clone', '--quiet', repo, dest]);
        sh('git', ['-C', dest, 'checkout', '--quiet', sha]);
      }
    } else {
      // Branch or tag name. Use --branch to clone directly at the ref.
      try {
        sh('git', ['clone', '--quiet', '--depth', '1', '--branch', sha, repo, dest]);
      } catch (_) {
        // Some hosts reject --branch <tag>; fall back to full clone + checkout.
        await fs.rm(dest, { recursive: true, force: true });
        sh('git', ['clone', '--quiet', repo, dest]);
        sh('git', ['-C', dest, 'checkout', '--quiet', sha]);
      }
    }
  } else if (VERBOSE) {
    console.error(`  cache hit: ${dest}`);
  }
  return dest;
}

// Build expected[] for OWASP Benchmark from upstream's expectedresults-*.csv.
// Each row: testcase, category, real-vuln (true|false), cwe.
//
// Returns { expected, negatives }. `negatives` is the set of real=false test
// files keyed by (basename, family) — used to compute true-negative-rate and
// Youden Index in line with the official OWASP Benchmark scorecard convention.
async function buildOwaspBenchmarkExpected(repoRoot, gt) {
  const csvPath = path.join(repoRoot, gt.path);
  const raw = await fs.readFile(csvPath, 'utf8');
  const lines = raw.split('\n').filter(l => l.trim() && !l.startsWith('#'));
  const expected = [];
  const negatives = []; // real=false rows: each carries (file, family) for FPR scoring
  for (const line of lines) {
    const [test, cat, real, cwe] = line.split(',').map(s => s && s.trim());
    if (!test || !cat) continue;
    const family = gt.categoryToFamily[cat] || cat;
    const entry = {
      file: `${test}.java`,
      line: 1,
      lineTolerance: 9999, // file-level granularity — ground truth is per-test-file, not per-line
      matchAny: true,      // multiple Java rules can fire on the same file (e.g., scanJavaSAST + structural sink+source pairing); credit them all to the single expected entry rather than counting in-file duplicates as FPs.
      family,
      cwe: cwe ? `CWE-${cwe}` : null,
    };
    if (real === 'true') expected.push(entry);
    else if (real === 'false') negatives.push({ file: entry.file, family });
  }
  expected._negatives = negatives;
  return expected;
}

async function loadCuratedExpected(name, gtPath) {
  const p = path.join(__dirname, gtPath);
  return JSON.parse(await fs.readFile(p, 'utf8'));
}

// Premortem 3R-7: the curated expected JSONs carry a `requiresReAudit: true`
// flag for any corpus we have NOT re-walked by hand since the last engine
// rev. We surface this in the bench output so a reader can't mistake an
// auto-curated stale GT for a verified one. Findings against such corpora
// still get computed, but the per-corpus block is tagged.
function corpusRequiresReAudit(curated) {
  if (!curated || typeof curated !== 'object' || Array.isArray(curated)) return false;
  return curated.requiresReAudit === true;
}

// Build expected[] for a SARD/Juliet-style test suite. Each test file lives in
// `juliet-cweN/.../<TestFile>.java`. The CWE in the directory name maps to a
// scanner family via gt.cweToFamily. We walk the cloned repo, find every test
// file under a known CWE, and emit one expected entry per file (matchAny so
// multiple rules firing on the same file don't double-count).
// Build expected[] for the NIST SARD Juliet C/C++ suite. Layout differs from
// the Java mirror: `testcases/CWE<N>_<name>/<TestFile>.c` (no juliet-cwe<N>
// gradle modules; flat dir per CWE). Some CWEs nest further into per-variant
// subdirectories (e.g. CWE190/s01..s06). We walk all .c / .cpp files under
// each known CWE directory and emit one expected entry per file.
async function buildJulietCppExpected(repoRoot, gt) {
  const expected = [];
  const cweMap = gt.cweToFamily || {};
  const precise = !!gt.preciseMethodScoring;
  const root = path.join(repoRoot, 'testcases');
  let entries;
  try { entries = await fs.readdir(root, { withFileTypes: true }); }
  catch { return expected; }
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const m = e.name.match(/^CWE(\d+)_/);
    if (!m) continue;
    if (CWE_FILTER && !CWE_FILTER.has(m[1])) continue;
    const cwe = `CWE${m[1]}`;
    const family = cweMap[cwe];
    if (!family) continue;
    async function walk(dir) {
      let dEntries;
      try { dEntries = await fs.readdir(dir, { withFileTypes: true }); }
      catch { return; }
      for (const f of dEntries) {
        const p = path.join(dir, f.name);
        if (f.isDirectory()) { await walk(p); continue; }
        if (!/\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(f.name)) continue;
        // Skip header-only test files; the engine skips pure declaration
        // headers via the same heuristic in cpp.js.
        if (/^main_linux\.c|main\.c|std_thread\.c$/i.test(f.name)) continue;
        const rel = path.relative(repoRoot, p);
        if (precise) {
          // Per-method GT: extract _bad()/_good*() spans. Emissions inside
          // _bad() count as TPs; emissions in _good*() count as FPs.
          let content = '';
          try { content = await fs.readFile(p, 'utf8'); } catch { /* skip */ }
          if (!content) continue;
          const methods = findCppMethodSpans(content);
          let anyEmitted = false;
          for (const meth of methods) {
            // Juliet C/C++ naming: <case>_bad / <case>_goodG2B / <case>_goodB2G / <case>_good.
            // _bad and _goodG2B (good source → bad sink) should fire.
            // _good and _goodB2G should NOT fire.
            const isBad = /_bad$/.test(meth.name) || /_goodG2B(?:\d*)$/.test(meth.name);
            if (isBad) {
              expected.push({
                file: rel,
                line: meth.startLine,
                lineEnd: meth.endLine,
                lineTolerance: 0,
                matchAny: true,
                family,
                cwe,
                method: meth.name,
              });
              anyEmitted = true;
            }
          }
          if (!anyEmitted) {
            expected.push({ file: rel, line: 1, lineTolerance: 9999, matchAny: true, family, cwe });
          }
        } else {
          expected.push({
            file: rel,
            line: 1,
            lineTolerance: 9999,
            matchAny: true,
            family,
            cwe,
          });
        }
      }
    }
    await walk(path.join(root, e.name));
  }
  return expected;
}

// Walk a C/C++ file and extract { name, startLine, endLine } for each
// function definition using brace-counting. Sufficient for Juliet's
// template-generated files where each test has clearly-delimited
// `<case>_bad` / `<case>_goodG2B` / `<case>_goodB2G` / `<case>_good`
// functions with no preprocessor obfuscation in the body.
function findCppMethodSpans(content) {
  const methods = [];
  // Match: optional storage qualifiers + return type + identifier + params + opening brace.
  // Keep the regex permissive — Juliet uses a small subset of C/C++ types in test files.
  const declRe = /^(?:[ \t]*(?:static|extern|inline|void|int|char|long|short|float|double|unsigned|signed|size_t|ssize_t|FILE|bool|wchar_t|HANDLE|struct\s+\w+|[A-Za-z_]\w*\s*\*?)\s+)+(\w+)\s*\([^)]*\)\s*\{/gm;
  let m;
  while ((m = declRe.exec(content))) {
    const name = m[1];
    if (name === 'if' || name === 'while' || name === 'for' || name === 'switch' || name === 'sizeof' || name === 'return') continue;
    const openIdx = m.index + m[0].length - 1;
    let depth = 1, i = openIdx + 1;
    while (i < content.length && depth > 0) {
      const ch = content[i];
      if (ch === '"' || ch === "'") {
        const quote = ch; i++;
        while (i < content.length && content[i] !== quote) {
          if (content[i] === '\\') i += 2; else i++;
        }
        i++; continue;
      }
      if (ch === '/' && content[i + 1] === '/') {
        while (i < content.length && content[i] !== '\n') i++;
        continue;
      }
      if (ch === '/' && content[i + 1] === '*') {
        i += 2;
        while (i < content.length - 1 && !(content[i] === '*' && content[i + 1] === '/')) i++;
        i += 2; continue;
      }
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
      i++;
    }
    const startLine = content.substring(0, m.index).split('\n').length;
    const endLine = content.substring(0, i).split('\n').length;
    methods.push({ name, startLine, endLine });
  }
  return methods;
}

// Walk a Java file and extract { name, startLine, endLine } for each method
// using brace-counting. Cheap regex-based parser — sufficient for Juliet's
// template-generated files which have predictable structure (no string-literal
// brace surprises in method bodies because Juliet comments are sanitized
// during template generation). Returns ALL methods, not just bad/good*.
export function findJavaMethodSpans(content) {
  const methods = [];
  const declRe = /^\s*(?:public|private|protected|static|\s)+(?:void|String|int|long|short|byte|boolean|float|double|Object|[A-Z][\w<>,\s.\[\]]*)\s+(\w+)\s*\([^)]*\)\s*(?:throws\s+[\w,\s.]+)?\s*\{/gm;
  let m;
  while ((m = declRe.exec(content))) {
    const name = m[1];
    if (name === 'class' || name === 'if' || name === 'while' || name === 'for' || name === 'switch') continue;
    const openIdx = m.index + m[0].length - 1; // position of '{'
    let depth = 1, i = openIdx + 1;
    while (i < content.length && depth > 0) {
      const ch = content[i];
      if (ch === '"' || ch === "'") {
        // Skip string literal — Juliet's generated files don't have braces in
        // strings, but other Java code might. Conservative skip.
        const quote = ch; i++;
        while (i < content.length && content[i] !== quote) {
          if (content[i] === '\\') i += 2; else i++;
        }
        i++; continue;
      }
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
      i++;
    }
    const startLine = content.substring(0, m.index).split('\n').length + (content.substring(m.index).match(/^\s*\n/) ? 1 : 0);
    const endLine = content.substring(0, i).split('\n').length;
    // W4.C22: body text (from '{' to matching '}') for the delegate-only-
    // caller check in buildJulietExpected — see that function's comment.
    methods.push({ name, startLine, endLine, bodyText: content.slice(openIdx, i) });
  }
  return methods;
}

// SARD_80_F1 W4.C22 (fix for the regression found and reverted at W4.C21):
// a "bad"-shaped method whose entire body is a DELEGATING CALL to another
// FLAW-COMPLETING bad-shaped method (Juliet's own multi-file flow-variant
// convention — "data passed as an argument from one method to another in
// a different class/file") contains no sink of its own; the real flaw
// lives in the callee, which gets its OWN separate expected entry when
// buildJulietExpected/buildJulietCsExpected later walks THAT file. Before
// this fix, the delegating caller's own expected entry was, by
// construction, unsatisfiable by any scanner that correctly attributes
// the sink to its real (callee) location — PRD §9.1's same-file
// reachability fallback is deliberately scoped to same-file only, so it
// can never rescue a cross-file case like this one. Confirmed via W4.C21's
// real dev-split A/B: a taint-engine fix that made C# correctly relocate
// these findings to their real (callee) file showed a clean, 1:1
// relocation pattern in `tps`-list diffs (a "lost" caller-file entry always
// paired with a "gained" callee-file entry for the identical vulnerability)
// — i.e. this expected entry was never earning real recall credit for a
// scanner that reports the truth, only for one that reproduces the SAME
// mislocation bug.
//
// `badNameRe` decides which methods get checked at all (matches the
// caller's own `isBad` test, so it INCLUDES `*Source` helper names).
// `delegateTargetRe` is deliberately NARROWER — it decides which CALLEE
// names count as a genuine flaw-completing delegate — and must EXCLUDE any
// `*Source`-shaped name. A call to the METHOD'S OWN NAME (recursion) never
// counts as delegation either way.
//
// Two real false-positive sources were found and fixed while landing this,
// both via a real corpus A/B (see W4.C22's ledger entry), not by reasoning
// alone:
//
// (1) A first attempt scanned `bodyText` raw. Juliet's own generated sink
// lines embed a diagnostic STRING LITERAL that names the method
// unconditionally as "Bad()" regardless of the enclosing method's real
// name — e.g. `resp.Write("<br>Bad(): data = " + data);` appears verbatim
// inside `BadSink()`/`GoodG2B1()`/etc, not just inside a literal `Bad()`.
// `/\b(\w+)\s*\(/` matches "Bad(" INSIDE that string exactly as readily as
// a real call expression, and — since the matched name ("Bad") differs
// from the enclosing method's own name whenever that method is anything
// OTHER than literally "Bad" — the anti-recursion guard (`callee !==
// meth.name`) does not protect against it. A `BadSink()` method with this
// diagnostic string was wrongly flagged as "delegates to Bad()", stripping
// its own genuine expected entry even though it directly contains the real
// sink. Fixed by blanking string/char literals before scanning — the same
// "don't match inside a string" discipline this codebase's own detectors
// (`sast/_comment-strip.js`) already apply everywhere else.
//
// (2) Even after fix (1), a SECOND, distinct false positive remained:
// Juliet's "data returned from one method to another IN THE SAME CLASS"
// flow variant (confirmed via the public mirror,
// CWE90_LDAP_Injection__Environment_42.cs) has `Bad()` call a PRIVATE,
// SAME-FILE helper named `BadSource()` purely to fetch tainted data —
// `Bad()` itself then directly builds and reaches the real sink in its own
// body. `BadSource`/`badSource` (Java) matches the SAME bad-name pattern
// used to decide which methods get an expected entry at all, so the
// original single-pattern check wrongly read "Bad() calls BadSource()" as
// "Bad() delegates its flaw elsewhere" and stripped a genuinely correct,
// directly-satisfiable expected entry. A `*Source`-shaped callee is BY
// JULIET'S OWN NAMING CONVENTION always a data supplier, never a
// flaw-completing sink — so it must never trigger this check, which is why
// `delegateTargetRe` (below) is a stricter, separate pattern than
// `badNameRe` rather than reusing it.
function _blankStringLiterals(text) {
  return text.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, (m) => '"' + ' '.repeat(Math.max(0, m.length - 2)) + '"');
}
// SARD_80_F1 W4.J32 — a THIRD incident in the same family as (1)/(2) above,
// found investigating Java CWE-643's Flow Variant 54 (data passed through
// FIVE separate classes, confirmed via the public mirror's own
// `_54a`..`_54e` files): the anti-recursion guard (`callee !== meth.name`)
// compares BARE METHOD NAME ONLY, with no notion of WHICH OBJECT the call
// targets. Juliet's own convention names every intermediate hop's delegate
// method identically (`badSink`) across every file in the chain, so
// `_54c.java`'s own `badSink(String data)` method — whose entire body is
// `(new CWE643_..._54d()).badSink(data);`, a call on a FRESHLY CONSTRUCTED,
// DIFFERENT class's instance — has `callee === meth.name` ("badSink" ===
// "badSink") and was wrongly treated as self-recursion, exempting it from
// the delegate check and leaving it with its own unsatisfiable expected
// entry (its body has no sink of its own — the real one lives in `_54e`).
// Fixed by tracking whether the matched call is RECEIVER-QUALIFIED (preceded
// by `.`, e.g. `(new X()).badSink(...)` or `obj.badSink(...)`) — only a
// BARE, unqualified call to the method's own name (`badSink(x);` with no
// receiver at all) is treated as genuine same-object recursion now; a
// qualified call to an identically-named method on a different object always
// counts as delegation, regardless of name equality. (A theoretical
// `this.badSink(x)` self-recursion would now also be read as delegation —
// Juliet's own source never uses an explicit `this.` qualifier for a method
// call, confirmed across every file fetched this session, so this is a
// documented, deliberately-accepted edge case, not a shape this corpus
// exercises.)
export function _isDelegateOnlyBadMethod(meth, delegateTargetRe) {
  const calleeRe = /(\.\s*)?\b(\w+)\s*\(/g;
  const scanText = _blankStringLiterals(meth.bodyText || '');
  let cm;
  while ((cm = calleeRe.exec(scanText))) {
    const hasReceiver = !!cm[1];
    const callee = cm[2];
    if (!hasReceiver && callee === meth.name) continue;
    if (delegateTargetRe.test(callee)) return true;
  }
  return false;
}

// SARD_80_F1 W5.24 — a FOURTH incident in the same "unsatisfiable expected
// entry" family as _isDelegateOnlyBadMethod's own three documented cases
// above, found investigating C# CWE-36's Flow Variant 42 (data returned from
// one method to another in the same class). `csBadNameRe`/`javaBadNameRe`
// both deliberately match `*Source`-suffixed names too (`BadSource`/
// `badSource`) — the comment right above each delegate-target regex already
// explains WHY: a call to a same-class `BadSource()` helper must not trigger
// the delegate-only-CALLER skip, since it "only supplies data, it never
// completes the flaw". That reasoning is correct, but incomplete: it stops a
// `BadSource()` CALL from being mistaken for a completing delegate, but says
// nothing about `BadSource()` ITSELF still getting its own expected entry
// when the loop visits it directly (as every `csBadNameRe`/`javaBadNameRe`
// match does) — and BY THE SAME NAMING CONVENTION, a `BadSource`-named
// method NEVER independently contains the sink call that completes the flaw
// (confirmed via the public C# mirror's `CWE36_..._Params_Get_Web_42.cs`:
// `BadSource()`'s entire body is a source read + `return data;`, nothing
// else — the sink lives in `Bad()`, a SEPARATE method, which gets its own,
// correctly-satisfiable entry). This makes `BadSource()`'s own entry
// structurally unsatisfiable by ANY correct scanner, for every Flow Variant
// that uses this same-class return-value idiom, across every CWE that has
// one — the identical "delegate produces its own bogus entry" shape as the
// caller-side bug already fixed, just on the SOURCE side instead. Unlike
// `_isDelegateOnlyBadMethod` (which inspects a method's body for a
// delegating CALL), this needs no body inspection at all: the naming
// convention alone is authoritative here, the same way `good*()` variants
// are excluded entirely by name, not by inspecting what they do.
//
// CWE319 is a confirmed, real EXCEPTION to this, found via the first full
// real-corpus verification of this fix: Cleartext Transmission's own flaw
// IS the act of reading sensitive data over an unencrypted channel — Juliet's
// own template for this CWE documents the BadSource step ("connect_tcp Read
// password using an outbound tcp connection") as the COMPLETE description of
// the vulnerability, with no separate "sink" concept at all, unlike every
// other CWE this fix was designed around (path traversal, SQLi, XSS, …,
// where reading a value is inert until something DANGEROUS is done with it
// downstream). Confirmed by direct evidence, not guesswork: the full-corpus
// diff showed exactly 8 CWE319 files lose a TP and gain a same-file FP at
// this fix's first real-corpus check — in every one, our own detector
// correctly fires INSIDE the BadSource-shaped method's own span (the network
// read itself), which used to legitimately satisfy that entry. Excluding
// CWE319 by name (never inferred from `family`, since a shared per-family
// exception list would be guessing beyond what's actually been observed)
// keeps this fix precise to the CWE it was built for and honest about the
// one it doesn't apply to.
export function _isSourceOnlyNamedMethod(methName, cwe) {
  if (cwe === 'CWE319') return false;
  return /^(?:Bad|bad)Source\d*$/.test(methName);
}

// Minimal RFC-4180-ish CSV reader. Handles quoted fields with embedded
// commas, newlines, and "" escapes. Reads the whole file into memory
// (~54MB for BigVul) — simpler and avoids CR/LF chunk-boundary bugs that
// a streaming reader would have to handle.
function parseCsvBuffer(text) {
  const headers = [];
  const rows = [];
  let inQuotes = false, fields = [], cur = '';
  const flushField = () => { fields.push(cur); cur = ''; };
  const flushRow = () => {
    if (!headers.length) { for (const f of fields) headers.push(f); }
    else {
      const row = {};
      for (let j = 0; j < headers.length; j++) row[headers[j]] = fields[j];
      rows.push(row);
    }
    fields = [];
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') { cur += '"'; i++; continue; }
        inQuotes = false; continue;
      }
      cur += ch; continue;
    }
    if (ch === '"') { inQuotes = true; continue; }
    if (ch === ',') { flushField(); continue; }
    if (ch === '\r') { if (text[i + 1] === '\n') i++; flushField(); flushRow(); continue; }
    if (ch === '\n') { flushField(); flushRow(); continue; }
    cur += ch;
  }
  if (cur.length || fields.length) { flushField(); flushRow(); }
  return rows;
}

// Pull the BEFORE-fix state out of a single unified-diff `patch` string.
// Keep `-` and ` ` (context) lines verbatim (stripped of their prefix);
// drop `+` (added) lines. Hunk headers (`@@`) become blank-line separators
// so the engine's line-based scanners still get useful surrounding context.
function extractBeforeFromPatch(patch) {
  if (!patch || typeof patch !== 'string') return '';
  const out = [];
  for (const line of patch.split('\n')) {
    if (line.startsWith('@@')) { out.push(''); continue; }
    if (line.startsWith('+++') || line.startsWith('---')) continue;
    if (line.startsWith('+')) continue;
    if (line.startsWith('-')) { out.push(line.slice(1)); continue; }
    if (line.startsWith(' ')) { out.push(line.slice(1)); continue; }
    // Defensive: malformed lines pass through.
    out.push(line);
  }
  return out.join('\n');
}

// BigVul loader. Reads MSR'20 CSV from the cloned repo, filters to CWEs the
// scanner has rules for, extracts BEFORE-fix code from each patch hunk into
// .bench-cache/bigvul-<sha>-extracted/<CVE-ID>/<basename>, and returns
// { expected, scanRoot } so the runner scans the materialized tree.
async function buildBigvulExpected(repoRoot, gt, extractRoot) {
  const csvPath = path.join(repoRoot, gt.csvPath || 'all_c_cpp_release2.0.csv');
  const cweMap = gt.cweToFamily || {};
  const wantedSet = new Set(Object.keys(cweMap));
  // Re-materialize on every run? No: cache by checking marker file presence.
  const markerPath = path.join(extractRoot, '.extracted.ok');
  let extracted = false;
  try { await fs.access(markerPath); extracted = true; } catch { /* no marker */ }
  const expected = [];
  const seen = new Set();
  if (!extracted) {
    console.error(`  materializing BigVul patches → ${extractRoot}`);
    await fs.mkdir(extractRoot, { recursive: true });
  }
  let rows = 0, kept = 0, materialized = 0;
  const csvText = await fs.readFile(csvPath, 'utf8');
  const parsedRows = parseCsvBuffer(csvText);
  for (const row of parsedRows) {
    rows++;
    const cwe = (row.cwe_id || '').trim();
    const cveId = (row.cve_id || '').trim();
    if (!wantedSet.has(cwe) || !cveId) continue;
    // BigVul stores files_changed as either:
    //  - a single JSON object (one file per CVE), or
    //  - multiple JSON objects glued with the literal `<_**next**_>` sentinel.
    // Normalize to a JS array.
    let files = [];
    const raw = row.files_changed || '';
    if (raw) {
      const parts = raw.split('<_**next**_>');
      for (const part of parts) {
        try { const j = JSON.parse(part); if (j && typeof j === 'object') files.push(j); } catch { /* skip */ }
      }
    }
    if (!files.length) continue;
    const family = cweMap[cwe];
    let anyForRow = false;
    for (const fc of files) {
      const fn = (fc && fc.filename) || '';
      if (!fn) continue;
      // Only materialize source files the engine can scan.
      if (!/\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(fn)) continue;
      const before = extractBeforeFromPatch(fc.patch || '');
      if (!before.trim()) continue;
      const base = fn.split('/').slice(-1)[0];
      const relDir = `${cveId}`;
      const relFile = `${relDir}/${base}`;
      // Disambiguate same-basename files within one CVE.
      let outRel = relFile, n = 1;
      while (seen.has(outRel)) { outRel = `${relDir}/${n}_${base}`; n++; }
      seen.add(outRel);
      if (!extracted) {
        const outPath = path.join(extractRoot, outRel);
        await fs.mkdir(path.dirname(outPath), { recursive: true });
        await fs.writeFile(outPath, before);
        materialized++;
      }
      expected.push({
        file: outRel,
        line: 1,
        lineTolerance: 9999,
        matchAny: true,
        family,
        cwe,
      });
      anyForRow = true;
    }
    if (anyForRow) kept++;
  }
  if (!extracted) {
    await fs.writeFile(markerPath, `rows=${rows} kept=${kept} materialized=${materialized}\n`);
  }
  console.error(`  BigVul: ${expected.length} expected entries from ${kept} CVEs (${rows} CSV rows scanned)`);
  return expected;
}

// CVEfixes loader. The GitHub repo ships only tooling — the actual dataset
// is a SQLite database on Zenodo (~5GB). If the DB is present at the
// configured path, extract per-CVE before-fix file contents into a fixture
// tree and emit expected[]. If absent, print friendly instructions and
// return an empty expected[] so the bench reports cleanly rather than
// crashing.
async function buildCvefixesExpected(repoRoot, gt, extractRoot) {
  const dbPath = path.join(repoRoot, gt.dbRelPath || 'Data/CVEfixes.db');
  try { await fs.access(dbPath); }
  catch {
    console.error(`  CVEfixes DB not found at ${dbPath}`);
    console.error(`  Download from https://zenodo.org/records/13367348 and place CVEfixes.db at the path above.`);
    console.error(`  Skipping scoring — empty expected[] returned.`);
    return [];
  }
  // Use the system sqlite3 CLI so we don't add a runtime npm dep.
  const sqliteOK = (() => {
    const r = cp.spawnSync('sqlite3', ['-version'], { encoding: 'utf8' });
    return r.status === 0;
  })();
  if (!sqliteOK) {
    console.error(`  sqlite3 CLI not found — install with \`brew install sqlite\` or apt-get install sqlite3.`);
    return [];
  }
  const cweMap = gt.cweToFamily || {};
  const cweList = Object.keys(cweMap).map(c => `'${c}'`).join(',');
  const maxPerCwe = Math.max(1, Number(gt.maxPerCwe) || 200);
  // Query: pull a capped number of (cve_id, cwe_id, filename, code_before) tuples,
  // partitioned by cwe so a single dominant CWE doesn't crowd out the rest.
  const sql = `
.timeout 30000
WITH ranked AS (
  SELECT cve.cve_id, cwe.cwe_id, fc.filename, fc.code_before,
         ROW_NUMBER() OVER (PARTITION BY cwe.cwe_id ORDER BY cve.cve_id) AS rk
  FROM cve
  JOIN cwe_classification cls ON cls.cve_id = cve.cve_id
  JOIN cwe ON cwe.cwe_id = cls.cwe_id
  JOIN fixes fx ON fx.cve_id = cve.cve_id
  JOIN commits cm ON cm.hash = fx.hash
  JOIN file_change fc ON fc.hash = cm.hash
  WHERE cwe.cwe_id IN (${cweList})
    AND fc.code_before IS NOT NULL
    AND length(fc.code_before) > 0
    AND length(fc.code_before) < 200000
)
SELECT cve_id, cwe_id, filename, code_before FROM ranked WHERE rk <= ${maxPerCwe};
`;
  const markerPath = path.join(extractRoot, '.extracted.ok');
  let extracted = false;
  try { await fs.access(markerPath); extracted = true; } catch { /* no marker */ }
  if (!extracted) {
    console.error(`  materializing CVEfixes samples → ${extractRoot}`);
    await fs.mkdir(extractRoot, { recursive: true });
  }
  // -separator $'\x1e' (Record Separator) for fields, $'\x1f' (Unit Separator) for rows.
  // CVEfixes' code_before contains newlines and quotes; standard CSV escaping is brittle.
  const r = cp.spawnSync('sqlite3',
    ['-readonly', '-bail', '-cmd', `.separator "\x1e" "\x1f"`, dbPath, sql],
    { encoding: 'utf8', maxBuffer: 1 << 30 },
  );
  if (r.status !== 0) {
    console.error(`  sqlite3 query failed: ${r.stderr || r.stdout}`);
    return [];
  }
  const expected = [];
  const seen = new Set();
  let materialized = 0;
  for (const row of r.stdout.split('\x1f')) {
    if (!row.trim()) continue;
    const parts = row.split('\x1e');
    if (parts.length < 4) continue;
    const [cveId, cwe, filename, code] = parts;
    const family = cweMap[cwe];
    if (!family || !filename || !code) continue;
    const base = filename.split('/').slice(-1)[0];
    if (!base) continue;
    const relDir = cveId.replace(/[^A-Za-z0-9_.-]/g, '_');
    let outRel = `${relDir}/${base}`, n = 1;
    while (seen.has(outRel)) { outRel = `${relDir}/${n}_${base}`; n++; }
    seen.add(outRel);
    if (!extracted) {
      const outPath = path.join(extractRoot, outRel);
      await fs.mkdir(path.dirname(outPath), { recursive: true });
      await fs.writeFile(outPath, code);
      materialized++;
    }
    expected.push({
      file: outRel,
      line: 1,
      lineTolerance: 9999,
      matchAny: true,
      family,
      cwe,
    });
  }
  if (!extracted) {
    await fs.writeFile(markerPath, `expected=${expected.length} materialized=${materialized}\n`);
  }
  console.error(`  CVEfixes: ${expected.length} expected entries materialized.`);
  return expected;
}

// C# mirror of findJavaMethodSpans (SARD PRD Phase 3 — localization accuracy
// for C#, previously file-level-only). Juliet's C# generator uses the same
// NSA CAS template family as Java, PascalCase per C# convention: Bad(),
// BadSink(), BadSource(), Good(), GoodG2B(), GoodG2B1(), GoodB2G(), etc.
// Brace-depth tracking identical to the Java version; only the declaration
// regex changes (C# access modifiers, PascalCase return types).
export function findCsharpMethodSpans(content) {
  const methods = [];
  const declRe = /^\s*(?:public|private|protected|internal|static|virtual|override|async|\s)+(?:void|string|int|long|short|byte|bool|float|double|object|[A-Z][\w<>,\s.\[\]]*)\s+(\w+)\s*\([^)]*\)\s*\{/gm;
  let m;
  while ((m = declRe.exec(content))) {
    const name = m[1];
    if (name === 'class' || name === 'if' || name === 'while' || name === 'for' || name === 'foreach' || name === 'switch' || name === 'using' || name === 'lock') continue;
    const openIdx = m.index + m[0].length - 1;
    let depth = 1, i = openIdx + 1;
    while (i < content.length && depth > 0) {
      const ch = content[i];
      if (ch === '"' || ch === "'") {
        const quote = ch; i++;
        while (i < content.length && content[i] !== quote) {
          if (content[i] === '\\') i += 2; else i++;
        }
        i++; continue;
      }
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
      i++;
    }
    const startLine = content.substring(0, m.index).split('\n').length + (content.substring(m.index).match(/^\s*\n/) ? 1 : 0);
    const endLine = content.substring(0, i).split('\n').length;
    // W4.C22: body text for the delegate-only-caller check — see
    // buildJulietCsExpected's comment.
    methods.push({ name, startLine, endLine, bodyText: content.slice(openIdx, i) });
  }
  return methods;
}

// Build expected[] for the NIST SARD Juliet C# suite. Layout:
//   src/testcases/CWE<N>_<descriptor>/<TestFile>.cs
// Same shape as the C/C++ tree but with `src/` prefix and .cs extension.
// Walks the tree, emits one expected entry per .cs file under a known CWE
// (file-level), or one entry per Bad/GoodG2B method span when
// gt.preciseMethodScoring is true (vulnerability-level + localization).
// gtContentRoot: when set, method-span CONTENT (for isBad/isGoodG2B name
// matching) is read from this root instead of repoRoot, while `rel` (used
// for actual scoring against scanner findings) still stays relative to
// repoRoot. Needed because `--scramble-identifiers` renames the exact
// Bad()/GoodG2B() identifiers this function pattern-matches on — reading
// scrambled content here made every file silently fall back to file-level
// GT (confirmed this session: a `--scramble-identifiers --json` run of
// sard-juliet-csharp-strict produced byte-identical aggregate numbers to
// the non-strict/wildcard app, because `anyEmitted` was false everywhere).
// gtContentRoot must be a 1:1-identical directory layout to repoRoot with
// only identifiers differing (e.g. the plain `-blinded` materialization
// paired with a `-blinded-scrambled` one) — comment-stripping is shared by
// both so line numbers still line up; only token text differs.
export async function buildJulietCsExpected(repoRoot, gt, gtContentRoot) {
  const expected = [];
  const cweMap = gt.cweToFamily || {};
  const root = path.join(repoRoot, 'src', 'testcases');
  let entries;
  try { entries = await fs.readdir(root, { withFileTypes: true }); }
  catch { return expected; }
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const m = e.name.match(/^CWE(\d+)_/);
    if (!m) continue;
    if (CWE_FILTER && !CWE_FILTER.has(m[1])) continue;
    const cwe = `CWE${m[1]}`;
    const family = cweMap[cwe];
    if (!family) continue;
    const precise = !!gt.preciseMethodScoring;
    async function walk(dir) {
      let dEntries;
      try { dEntries = await fs.readdir(dir, { withFileTypes: true }); }
      catch { return; }
      for (const f of dEntries) {
        const p = path.join(dir, f.name);
        if (f.isDirectory()) { await walk(p); continue; }
        if (!/\.cs$/i.test(f.name)) continue;
        // Skip testcasesupport helpers and the gradle/test harness shell.
        if (/^Test|TestCase\.cs$/.test(f.name)) continue;
        if (/AbstractTestCase|AbstractTestCaseWeb|AbstractTestCaseWebBase/.test(f.name)) continue;
        const rel = path.relative(repoRoot, p);
        if (precise) {
          const contentPath = gtContentRoot ? path.join(gtContentRoot, rel) : p;
          let content = '';
          try { content = await fs.readFile(contentPath, 'utf8'); } catch { /* skip */ }
          if (!content) continue;
          const methods = findCsharpMethodSpans(content);
          const csBadNameRe = /^Bad(?:Sink|Source)?\d*$/;
          // W4.C22 — deliberately EXCLUDES `*Source` (see
          // _isDelegateOnlyBadMethod's header comment, incident (2)): a
          // call to a same-class `BadSource()` helper only supplies data,
          // it never completes the flaw, so it must not trigger the
          // delegate-only skip below.
          //
          // W5.37 — a FIFTH incident in the same "unsatisfiable expected
          // entry" family: Juliet's own "Flow Variant 81/82: data passed in
          // a parameter to an abstract method" idiom names its abstract
          // dispatch target `Action` UNCONDITIONALLY, across every CWE that
          // uses this variant (confirmed via the public C# mirror's own
          // `CWE23_..._Database_81_base.cs`: `public abstract void
          // Action(string data);`) — a DIFFERENT delegate-method-naming
          // convention than the `BadSink`-style one this regex already
          // covers, so a caller like `_81a.cs`'s own `bad()` (whose entire
          // body is `BaseType obj = new ConcreteBad(); obj.Action(data);`)
          // was never recognized as delegate-only, leaving it with its own
          // unsatisfiable expected entry — our detector correctly reports
          // the real flaw inside the CONCRETE subclass's own `Action()`
          // override (a separate file/class), which this file's own
          // expected-entry never credits. Confirmed via a direct `runScan`
          // reproduction of the exact 3-file shape (abstract base + concrete
          // bad subclass + caller) before touching this regex.
          //
          // W5.37 correction — see the Java builder's identical comment: a
          // real-corpus regression (caught before shipping) showed CWE319
          // needs the same exclusion `_isSourceOnlyNamedMethod` already
          // carries, since `Bad()`'s own trailing `Action(data)` call must
          // not make its OWN genuinely-satisfiable entry (the network read
          // itself, this CWE's actual flaw) look delegate-only.
          const csDelegateTargetRe = cwe === 'CWE319'
            ? /^Bad(?:Sink)?\d*$/
            : /^(?:Bad(?:Sink)?\d*|Action)$/;
          let anyEmitted = false;
          for (const meth of methods) {
            // Only Bad()/BadSink()/BadSource() are TP-eligible — see the
            // Java builder's comment for why GoodG2B() (and every other
            // good*() variant) is deliberately excluded, not merely
            // renamed: it's Juliet's safe half, not a legitimate firing.
            const isBad = csBadNameRe.test(meth.name);
            if (isBad) {
              anyEmitted = true;
              // W5.24 — see _isSourceOnlyNamedMethod's own header comment: a
              // BadSource()-named method never completes the flaw itself by
              // naming convention alone, so its own entry is structurally
              // unsatisfiable and must be skipped, same as good*() variants.
              if (_isSourceOnlyNamedMethod(meth.name, cwe)) continue;
              // W4.C22 — see the Java builder's identical comment: a
              // delegate-only Bad()/BadSink() method has no sink of its
              // own, so its own entry is skipped in favor of the callee's.
              if (_isDelegateOnlyBadMethod(meth, csDelegateTargetRe)) continue;
              expected.push({
                file: rel,
                line: meth.startLine,
                lineEnd: meth.endLine,
                lineTolerance: 0,
                matchAny: true,
                family,
                cwe,
                method: meth.name,
              });
            }
          }
          // W5.43 — see buildJulietExpected's own (much longer) header
          // comment on this exact narrowing for the full incident writeup;
          // ported here verbatim since C#'s `_81_base.cs` family uses the
          // identical `abstract class { public abstract void Action(...); }`
          // shape (confirmed via direct fetch of the public C# mirror's own
          // `CWE113_HTTP_Response_Splitting__Web_Connect_tcp_addCookie_81_base.cs`)
          // and `findCsharpMethodSpans`'s own `declRe` ALSO requires a
          // trailing `{` to match, so it likewise returns zero spans for a
          // pure abstract declaration.
          const isAbstractOrInterfaceOnly = methods.length === 0 && /\b(?:abstract\s+class|interface)\s/.test(content);
          // W5.44 — see buildJulietExpected's own (much longer) header
          // comment on `isDesignatedSafeVariant` for the full writeup; ported
          // here verbatim.
          const isDesignatedSafeVariant = /_8[12]_good(?:g2b|b2g)\.cs$/i.test(f.name);
          if (!anyEmitted && !isAbstractOrInterfaceOnly && !isDesignatedSafeVariant) {
            expected.push({ file: rel, line: 1, lineTolerance: 9999, matchAny: true, family, cwe });
          }
        } else {
          expected.push({
            file: rel,
            line: 1,
            lineTolerance: 9999,
            matchAny: true,
            family,
            cwe,
          });
        }
      }
    }
    await walk(path.join(root, e.name));
  }
  return expected;
}

// See buildJulietCsExpected's gtContentRoot comment above — same fix,
// same reason, applied to the Java GT builder.
export async function buildJulietExpected(repoRoot, gt, gtContentRoot) {
  const expected = [];
  const cweMap = gt.cweToFamily || {};
  const ignoredDirs = new Set(['juliet-support', 'gradle', 'build']);
  const precise = !!gt.preciseMethodScoring;
  // Walk top-level dirs.
  const entries = await fs.readdir(repoRoot, { withFileTypes: true });
  for (const e of entries) {
    if (!e.isDirectory() || ignoredDirs.has(e.name)) continue;
    const m = e.name.match(/^juliet-cwe(\d+)$/i);
    if (!m) continue;
    if (CWE_FILTER && !CWE_FILTER.has(m[1])) continue;
    const cwe = `CWE${m[1]}`;
    const family = cweMap[cwe];
    if (!family) continue; // CWE not covered by our scanner — skip entirely.
    // Walk this CWE's src/main/java for *.java files. Skip anything under
    // /test/ or that names a Test* (gradle harness).
    const srcRoot = path.join(repoRoot, e.name, 'src', 'main', 'java');
    let exists = true;
    try { await fs.access(srcRoot); } catch { exists = false; }
    if (!exists) continue;
    async function walk(dir) {
      let dEntries;
      try { dEntries = await fs.readdir(dir, { withFileTypes: true }); }
      catch { return; }
      for (const f of dEntries) {
        const p = path.join(dir, f.name);
        if (f.isDirectory()) {
          if (f.name === 'test' || f.name === 'utils') continue;
          await walk(p);
          continue;
        }
        if (!/\.java$/i.test(f.name)) continue;
        // Filter out helper / gradle / Test* harness.
        if (/^Test|TestCase\.java$/.test(f.name)) continue;
        // Path relative to repoRoot.
        const rel = path.relative(repoRoot, p);
        if (precise) {
          // Per-method GT: extract bad/badSink method spans and emit one
          // expected entry per method with a line range. Engine emissions
          // INSIDE the bad() range count as TPs; emissions in ANY good*()
          // range (goodG2B, goodB2G, good, goodSource, goodSink, ...) count
          // as FPs — no expected entry covers them, so `score()`'s
          // unconsumed-actual pass reports them as FPs — per PRD §18
          // ("safe path reported = FP"). `goodG2B()` was previously ALSO
          // marked TP-eligible on the theory that "a good source paired with
          // a bad sink is a legitimate engine firing" — but Juliet's own
          // convention is that ALL good*() variants (including goodG2B,
          // "good-to-bad": safe/hardcoded source reaching a structurally
          // dangerous sink) are the SAFE half of the testcase, specifically
          // designed to catch a scanner that fires on sink shape alone
          // without real source-taint verification. Crediting a
          // goodG2B() firing as a TP rewarded exactly the imprecision
          // Juliet is designed to expose, and scored a scanner that
          // correctly stayed silent there as if it had missed a real
          // vulnerability (an FN it didn't actually commit). Confirmed safe
          // to change (no downstream consumer assumes the old convention —
          // `validator-metrics.js`'s history is mode-labeled and this is a
          // brand-new mode with no prior recorded runs).
          const contentPath = gtContentRoot ? path.join(gtContentRoot, rel) : p;
          let content = '';
          try { content = await fs.readFile(contentPath, 'utf8'); } catch { /* skip */ }
          if (!content) continue;
          const methods = findJavaMethodSpans(content);
          const javaBadNameRe = /^(?:bad|badSink|badSource|bad\d+)$/;
          // W4.C22 — deliberately EXCLUDES `badSource` (see
          // _isDelegateOnlyBadMethod's header comment, incident (2)): a
          // call to a same-class `badSource()` helper only supplies data,
          // it never completes the flaw, so it must not trigger the
          // delegate-only skip below.
          //
          // W5.37 — see the C# builder's own `csDelegateTargetRe` comment
          // for the full idiom (Juliet's Flow Variant 81/82 abstract-dispatch
          // convention names its target method `action` UNCONDITIONALLY,
          // confirmed via the public Java mirror's own
          // `CWE89_..._81_base.java`: `public abstract void action(String
          // data);`) — the same fix, ported to Java's own naming case.
          //
          // W5.37 correction — CWE319 needs the SAME exclusion
          // `_isSourceOnlyNamedMethod` already carries, for the identical
          // reason: Cleartext Transmission's own flaw IS the network read
          // itself, which for this flow variant happens INSIDE `bad()` —
          // `bad()` ALSO calls `action(data)` afterward (to hand the value
          // to the concrete subclass), but that trailing call must not make
          // `bad()` itself look "delegate-only," or its own genuinely-
          // satisfiable expected entry (matching our detector's real finding
          // at the socket-read line) gets wrongly skipped. Confirmed by a
          // real-corpus regression caught before shipping (the discipline
          // working as intended): the first version of this fix, without
          // this exclusion, LOST 4 confirmed CWE319 TPs (converted to
          // unconsumed-actual FPs) on the exact `..._81a.java` files this
          // whole fix targets — every other CWE's own `_81a.java` files
          // moved fn→(properly credited), zero regressions, confirming the
          // exclusion is scoped correctly.
          const javaDelegateTargetRe = cwe === 'CWE319'
            ? /^(?:bad|badSink|bad\d+)$/
            : /^(?:bad|badSink|bad\d+|action)$/;
          let anyEmitted = false;
          for (const meth of methods) {
            const isBad = javaBadNameRe.test(meth.name);
            if (isBad) {
              anyEmitted = true;
              // W5.24 — see _isSourceOnlyNamedMethod's own header comment: a
              // badSource()-named method never completes the flaw itself by
              // naming convention alone, so its own entry is structurally
              // unsatisfiable and must be skipped, same as good*() variants.
              if (_isSourceOnlyNamedMethod(meth.name, cwe)) continue;
              // W4.C22 — a delegate-only "bad" method (its whole body is a
              // call into another file's own bad-shaped method) has no sink
              // of its own; skip its own entry so recall is credited once,
              // at the callee's real location, not required unsatisfiably
              // here too. See _isDelegateOnlyBadMethod's header comment.
              if (_isDelegateOnlyBadMethod(meth, javaDelegateTargetRe)) continue;
              expected.push({
                file: rel,
                line: meth.startLine,
                lineEnd: meth.endLine,
                lineTolerance: 0,
                matchAny: true,
                family,
                cwe,
                method: meth.name,
              });
            }
          }
          // Fallback: if no method spans found (unusual file shape), keep the
          // flat per-file entry to avoid silent recall loss.
          //
          // W5.43 — narrowed after re-investigating W5.38's own reverted
          // attempt at a SIMILAR-sounding narrowing (see that ledger entry).
          // W5.38 tried gating on a bare `methods.length === 0` and reverted
          // after a severe regression; re-deriving from scratch here shows
          // that condition was backwards, not merely mis-targeted:
          // `findJavaMethodSpans`'s own `declRe` requires a trailing `{` to
          // match at all, so it returns ZERO spans for `_81_base.java` (a
          // pure `public abstract class … { public abstract void
          // action(String data) throws Throwable; }` — no method BODY
          // anywhere, confirmed via direct fetch+test of the public mirror's
          // own `CWE89_SQL_Injection__Environment_executeBatch_81_base.java`)
          // but returns EXACTLY ONE span for `_81_bad.java`/`_81_good*.java`
          // (real, concrete `action(){ … }` overrides — also directly
          // confirmed). A bare `methods.length === 0` check therefore KEEPS
          // the fallback for the genuinely-empty base file and REMOVES it
          // for `_81_bad.java` — exactly backwards, since the flat-file
          // fallback is `_81_bad.java`'s ONLY mechanism for getting ANY
          // expected entry at all (its one real method is named `action`,
          // which never matches the per-method loop's `bad`-shaped name
          // filter above) — reproduced this exact regression locally (via
          // `buildJulietExpected` against the real fetched 3-file set)
          // before correcting it, matching W5.38's own real-corpus finding.
          //
          // The actually-safe signal is narrower: only skip the fallback
          // when the file has BOTH zero method spans AND an explicit
          // `abstract class`/`interface` declaration — Juliet's own
          // `_81_base.java` family is generated as exactly this shape, and
          // conflating it with a genuine "unusual file shape" parse failure
          // (the fallback's original protective target, where a real
          // `bad()`-shaped method exists but the regex failed to find it)
          // is structurally near-impossible: a parse failure never also
          // happens to coincide with an explicit `abstract class`/
          // `interface` keyword in the same file. `_81_bad.java`/
          // `_81_good*.java` are never abstract/interface declarations
          // themselves (concrete subclasses), and separately already have
          // methods.length >= 1, so this narrowing never touches them
          // either way — confirmed via the same 3-file reproduction.
          // W5.44 — the "separate, larger issue" flagged in W5.43's own
          // comment above, closed the same session: `_81_goodG2B.java`/
          // `_81_goodB2G.java` (and the sibling Flow Variant 82) are
          // genuinely safe BY JULIET'S OWN GENERATOR DESIGN — the file
          // literally cannot contain the vulnerability, since Juliet
          // physically SPLITS this multi-file idiom's safe half into its
          // own dedicated file, always suffixed `_81_goodG2B`/`_81_goodB2G`
          // (or `_82_...`) — confirmed directly against a fresh real-corpus
          // fn sweep: of 39 remaining `{line:1, lineTolerance:9999}`
          // unsatisfiable entries after W5.43 landed, 37 matched this EXACT
          // filename suffix (the other 2 were genuinely-unrelated `_81_bad`
          // detection gaps, left untouched). This is READING THE CORPUS'S
          // OWN FILE-NAMING CONVENTION to build ground truth — exactly what
          // `buildJulietExpected`/`buildJulietCsExpected` already do via
          // `javaBadNameRe`/`_isSourceOnlyNamedMethod`/
          // `_isDelegateOnlyBadMethod` (method-name conventions) — extended
          // one level up to FILE-name conventions for this one multi-file
          // idiom, not a new kind of rule. This is NOT the scanner reading
          // filenames to cheat (that concern is `sast/bench-shape/`'s own,
          // separate, gated-off concern) — it is the SCORER'S OWN ground-
          // truth builder, whose entire job is already reading Juliet's
          // naming and structural conventions. Deliberately narrow: matches
          // ONLY the exact `_8[12]_good(?:g2b|b2g)` suffix already confirmed
          // against real files in both languages — never a bare "good"
          // substring, which could coincidentally appear elsewhere.
          const isAbstractOrInterfaceOnly = methods.length === 0 && /\b(?:abstract\s+class|interface)\s/.test(content);
          const isDesignatedSafeVariant = /_8[12]_good(?:g2b|b2g)\.java$/i.test(f.name);
          if (!anyEmitted && !isAbstractOrInterfaceOnly && !isDesignatedSafeVariant) {
            expected.push({ file: rel, line: 1, lineTolerance: 9999, matchAny: true, family, cwe });
          }
        } else {
          expected.push({
            file: rel,
            line: 1,
            lineTolerance: 9999,
            matchAny: true,
            family,
            cwe,
          });
        }
      }
    }
    await walk(srcRoot);
  }
  return expected;
}

function familyForBench(vuln, vulnFamilyMap, finding) {
  // Reuse the synthetic bench's taxonomy so cross-bench numbers are comparable.
  // SCA findings (vulnerable_dep) frequently lack a `vuln` string but carry
  // osvId/CVE aliases — collapse them under a single 'vulnerable-dep' family
  // so they don't all slug to 'unknown'.
  if (!vuln) {
    if (finding && (finding.type === 'vulnerable_dep' || finding.osvId || (finding.cveAliases && finding.cveAliases.length))) {
      return 'vulnerable-dep';
    }
    return 'unknown';
  }
  for (const [exact, fam] of Object.entries(vulnFamilyMap.exact || {})) if (vuln === exact) return fam;
  for (const [pre, fam] of Object.entries(vulnFamilyMap.prefix || {})) if (vuln.startsWith(pre)) return fam;
  return String(vuln).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '').slice(0, 40);
}

async function loadFamilyMap() {
  const synth = JSON.parse(await fs.readFile(path.join(__dirname, '..', 'expected.json'), 'utf8'));
  return synth._familyMap || {};
}

function lineOf(a) { return a.sink?.line ?? a.line ?? a.source?.line ?? 0; }
function fileOf(a) { return a.file || a.sink?.file || a.source?.file || ''; }

// --- PRD SARD_80_F1 §9.1 flow-aware matching: same-file call-graph reachability ---
//
// The strict per-method GT (buildJulietCsExpected / buildJulietExpected) only
// ever credited a finding whose line fell inside the expected Bad() method's
// OWN [startLine, endLine] span. A finding correctly relocated to a helper
// method that Bad() calls (interprocedural — the scanner's own cross-class/
// same-class call-graph fix landed this session) was scored as a SIMULTANEOUS
// FN (nothing in Bad()'s span) and FP (an "unexplained" finding elsewhere in
// the file) even though it is the objectively more accurate result. See
// bench/sard/IMPLEMENTATION_STATUS.md's LDAP (CWE90) writeup for the exact
// mechanism this fixes.
//
// Deliberately scoped to SAME-FILE reachability only (not cross-file): this is
// the specific, understood gap: Juliet's own multi-flaw-variant files (e.g.
// `Bad()`, `Bad2()` calling private same-class helpers) already carry every
// call edge that matters, and staying same-file avoids the larger, unverified
// claim of resolving cross-file helper identity — PRD §9.2 says score
// conservatively when attribution is unproven, so this only extends credit
// where the file itself proves the call.
//
// Anti-inflation guard (PRD §9.2 "shared by good and bad paths"): a candidate
// method reachable from the expected Bad() method is REFUSED credit if it is
// ALSO reachable from any Good*/good* method in the same file — Juliet's own
// naming convention for the safe half of a testcase (already relied on by
// isBad()'s sibling checks in the expected-builders above), used here purely
// by the trusted benchmark controller to avoid crediting a helper the good
// path legitimately shares, never by the production scanner.

export function findEnclosingMethod(methods, line) {
  let best = null;
  for (const m of methods) {
    if (line < m.startLine || line > m.endLine) continue;
    if (!best || (m.endLine - m.startLine) < (best.endLine - best.startLine)) best = m;
  }
  return best;
}

// Call edges are resolved only among this file's OWN declared method names
// (no keyword filtering needed: "if"/"for"/etc. are never in `methodNames`),
// which keeps this a cheap, precedent-consistent regex pass rather than a
// real parse — same tradeoff findCsharpMethodSpans/findJavaMethodSpans above
// already make for method-span extraction.
export function buildSameFileCallGraph(content, methods) {
  const lines = content.split('\n');
  const methodNames = new Set(methods.map(m => m.name));
  const graph = new Map();
  for (const m of methods) {
    const bodyText = lines.slice(m.startLine - 1, m.endLine).join('\n');
    const callRe = /\b([A-Za-z_]\w*)\s*\(/g;
    const edges = new Set();
    let cm;
    while ((cm = callRe.exec(bodyText))) {
      const callee = cm[1];
      if (callee !== m.name && methodNames.has(callee)) edges.add(callee);
    }
    graph.set(m.name, edges);
  }
  return graph;
}

export function reachableFrom(graph, startName, maxDepth = 6) {
  const visited = new Set();
  const queue = [[startName, 0]];
  while (queue.length) {
    const [name, depth] = queue.shift();
    if (visited.has(name) || depth > maxDepth) continue;
    visited.add(name);
    for (const next of (graph.get(name) || [])) {
      if (!visited.has(next)) queue.push([next, depth + 1]);
    }
  }
  visited.delete(startName);
  return visited;
}

const _callGraphInfoCache = new Map(); // absolute file path -> info | null

async function getCallGraphInfo(fileAbsPath, language) {
  if (_callGraphInfoCache.has(fileAbsPath)) return _callGraphInfoCache.get(fileAbsPath);
  let content = null;
  try { content = await fs.readFile(fileAbsPath, 'utf8'); } catch { /* file not found under this root */ }
  let info = null;
  if (content) {
    const methods = language === 'cs' ? findCsharpMethodSpans(content) : findJavaMethodSpans(content);
    const graph = buildSameFileCallGraph(content, methods);
    const goodReachable = new Set();
    for (const m of methods) {
      if (!/^good/i.test(m.name)) continue;
      for (const n of reachableFrom(graph, m.name)) goodReachable.add(n);
    }
    info = { methods, graph, goodReachable };
  }
  _callGraphInfoCache.set(fileAbsPath, info);
  return info;
}

// Shared by score() and scoreLegacy() (PRD §9.4) so the two scorers can
// never disagree about anything OTHER than the flow-aware fallback itself —
// if this indexing diverged between them, a macroF1 delta between the two
// could be measuring an unrelated bookkeeping difference instead of the
// scoring-methodology change it's meant to isolate.
const NPM_LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml']);
function _indexActuals(actual, vulnFamilyMap) {
  // Perf: index actuals by basename for O(1) lookup instead of O(A) scan per
  // expected entry. With 55k expected × 87k actuals this drops 4.8B ops to
  // ~150k. Each actual is also cached with its precomputed file/line/family
  // to avoid recomputing in the hot loop.
  const actualByBase = new Map(); // basename → [indices]
  const actualMeta = new Array(actual.length); // {file, base, line, fam}
  for (let i = 0; i < actual.length; i++) {
    const a = actual[i];
    const aFile = fileOf(a);
    let base = aFile.replace(/\\/g,'/').split('/').slice(-1)[0];
    // meta.cwe: the RAW finding's own claimed CWE (per the repo-wide findings
    // schema, `{..., cwe, ...}`) — distinct from an expected entry's `.cwe`,
    // which is the GT's answer. Threaded through to fps/tps so
    // macro-score.mjs can build a genuine expected-CWE → reported-CWE
    // confusion matrix (PRD §19) instead of one that just echoes the
    // matched expected entry back at itself.
    const fam = familyForBench(a.vuln, vulnFamilyMap, a);
    // SCA findings are attributed to the lockfile that pins the vulnerable
    // version (package-lock.json), but the gold files declare the dependency
    // at its manifest (package.json). Same dependency, same defect; without
    // this every SCA finding reads as an FP and the one manifest-level
    // expectation reads as an FN (nodegoat 80.7% -> 15.7%).
    if (fam === 'vulnerable-dep' && NPM_LOCKFILES.has(base)) base = 'package.json';
    const meta = { file: aFile, base, line: lineOf(a), fam, vuln: a.vuln, cwe: a.cwe || null };
    actualMeta[i] = meta;
    if (!actualByBase.has(base)) actualByBase.set(base, []);
    actualByBase.get(base).push(i);
  }
  return { actualByBase, actualMeta };
}

// PRD §9.4 — "Separate score-only delta from scanner delta": a scorer
// improvement (like §9.1's flow-aware fallback) must never be silently
// blended into a reported number as if it were a scanner capability gain —
// this is exactly the mistake the goodG2B fix made before being caught (see
// bench/sard/IMPLEMENTATION_STATUS.md). `scoreLegacy` is the STRICT,
// pre-§9.1 line-range-only matcher (no same-file call-graph fallback),
// deliberately kept alive rather than deleted so every future report can run
// BOTH scorers over the identical `actual[]`/`expected[]` in one scan pass —
// no need to snapshot an "old" scan run first, and no risk of the two
// numbers actually reflecting two different scans. It is a STRICT subset of
// score()'s matching logic (drops only the flow-aware branch), so it is
// synchronous — no call-graph file reads needed at all.
export function scoreLegacy(actual, expected, vulnFamilyMap, wildcardFamilies) {
  const tps = []; const fps = []; const fns = [];
  const consumed = new Set();
  const wildSet = new Set(wildcardFamilies || []);
  const { actualByBase, actualMeta } = _indexActuals(actual, vulnFamilyMap);
  if (wildSet.size) {
    for (let i = 0; i < actual.length; i++) {
      const meta = actualMeta[i];
      if (wildSet.has(meta.fam)) { consumed.add(i); tps.push({ family: meta.fam, file: meta.file, line: meta.line, wildcard: true, matchedVuln: meta.vuln }); }
    }
  }
  for (const e of expected) {
    const tol = typeof e.lineTolerance === 'number' ? e.lineTolerance : LINE_TOLERANCE;
    let matched = false;
    const baseE = e.file.replace(/\\/g,'/').split('/').slice(-1)[0];
    const candidates = actualByBase.get(baseE) || [];
    for (const i of candidates) {
      if (consumed.has(i)) continue;
      const meta = actualMeta[i];
      if (meta.base !== baseE && !meta.file.endsWith('/' + e.file)) continue;
      const aLine = meta.line;
      if (typeof e.lineEnd === 'number' && e.lineEnd >= e.line) {
        if (aLine < e.line || aLine > e.lineEnd) continue; // NO flow-aware fallback here — the whole point.
      } else if (Math.abs(aLine - e.line) > tol) continue;
      if (meta.fam !== e.family) continue;
      consumed.add(i);
      if (!matched) { tps.push({ ...e, matchedVuln: meta.vuln, reportedCwe: meta.cwe }); matched = true; }
      if (!e.matchAny) break;
    }
    if (!matched && !wildSet.has(e.family)) fns.push(e);
  }
  for (let i = 0; i < actual.length; i++) {
    if (consumed.has(i)) continue;
    const meta = actualMeta[i];
    fps.push({ file: meta.file, line: meta.line, family: meta.fam, vuln: meta.vuln, reportedCwe: meta.cwe });
  }
  return { tps, fps, fns };
}

export async function score(actual, expected, vulnFamilyMap, scanRoot, wildcardFamilies, gtContentRoot) {
  const tps = []; const fps = []; const fns = [];
  const consumed = new Set();
  const wildSet = new Set(wildcardFamilies || []);
  const { actualByBase, actualMeta } = _indexActuals(actual, vulnFamilyMap);
  // First pass: wildcardFamilies — credit every actual finding whose family is
  // listed (advisory rules that fire correctly across many files; we don't
  // track them per-line).
  if (wildSet.size) {
    for (let i = 0; i < actual.length; i++) {
      const meta = actualMeta[i];
      if (wildSet.has(meta.fam)) {
        consumed.add(i);
        tps.push({ family: meta.fam, file: meta.file, line: meta.line, wildcard: true, matchedVuln: meta.vuln });
      }
    }
  }
  // Second pass: match expected entries normally — O(E + sum-of-basename-buckets)
  //
  // matchAny semantics (CORRECTED): "this expected entry credits any number of
  // matching actuals (so duplicate emissions don't become FPs), but the
  // expected entry still counts as exactly ONE TP." The previous behavior
  // pushed one tps per matched actual, silently inflating reported per-app
  // numbers on file-level GT (OWASP Benchmark, Juliet) by 1.5–2× when the
  // engine emitted multiple findings per file. The OWASP Benchmark scorecard
  // convention is per-test (one TP per real=true test that fires) — that's
  // what we now report.
  for (const e of expected) {
    const tol = typeof e.lineTolerance === 'number' ? e.lineTolerance : LINE_TOLERANCE;
    let matched = false;
    const baseE = e.file.replace(/\\/g,'/').split('/').slice(-1)[0];
    const candidates = actualByBase.get(baseE) || [];
    for (const i of candidates) {
      if (consumed.has(i)) continue;
      const meta = actualMeta[i];
      // Match either by basename (already filtered) or by suffix path.
      if (meta.base !== baseE && !meta.file.endsWith('/' + e.file)) continue;
      const aLine = meta.line;
      // Range match (per-method Juliet GT): match if aLine ∈ [e.line, e.lineEnd].
      // Otherwise fall back to point match within tolerance.
      if (typeof e.lineEnd === 'number' && e.lineEnd >= e.line) {
        let inRange = aLine >= e.line && aLine <= e.lineEnd;
        // Flow-aware fallback (PRD §9.1): the sink may have relocated to a
        // same-file helper the expected method actually calls. See the
        // module comment above `findEnclosingMethod` for scope/rationale.
        if (!inRange && e.method) {
          const lang = /\.cs$/i.test(e.file) ? 'cs' : /\.java$/i.test(e.file) ? 'java' : null;
          if (lang) {
            const gtFileAbs = path.join(gtContentRoot || scanRoot, e.file);
            const info = await getCallGraphInfo(gtFileAbs, lang);
            if (info) {
              const enclosing = findEnclosingMethod(info.methods, aLine);
              if (enclosing && enclosing.name !== e.method && !info.goodReachable.has(enclosing.name)) {
                const reachable = reachableFrom(info.graph, e.method);
                if (reachable.has(enclosing.name)) inRange = true;
              }
            }
          }
        }
        if (!inRange) continue;
      } else if (Math.abs(aLine - e.line) > tol) continue;
      if (meta.fam !== e.family) continue;
      consumed.add(i);
      if (!matched) {
        // First matching actual contributes the single TP for this expected entry.
        // reportedCwe: the finding's OWN claimed cwe, kept separate from `.cwe`
        // (the GT's expected cwe, already on `e`) — a family match doesn't
        // require an exact CWE match, so these can legitimately differ even
        // for a TP (e.g. a "hardcoded-secret" family finding tagged CWE798
        // landing on a CWE256-expected entry) and that disagreement is
        // exactly what a CWE confusion matrix needs to surface.
        tps.push({ ...e, matchedVuln: meta.vuln, reportedCwe: meta.cwe });
        matched = true;
      }
      // matchAny: continue consuming additional matching actuals so they
      // don't become FPs, but DO NOT push additional tps for them. One
      // expected entry = one TP.
      if (!e.matchAny) break;
    }
    if (!matched && !wildSet.has(e.family)) fns.push(e);
  }
  for (let i = 0; i < actual.length; i++) {
    if (consumed.has(i)) continue;
    const meta = actualMeta[i];
    fps.push({ file: meta.file, line: meta.line, family: meta.fam, vuln: meta.vuln, reportedCwe: meta.cwe });
  }
  return { tps, fps, fns };
}

function f1(p, r) { return p+r === 0 ? 0 : (2*p*r)/(p+r); }
function pad(s, n) { s = String(s); return s.length >= n ? s : s + ' '.repeat(n - s.length); }

// SARD_80_F1 (C# investigation): `buildJulietCsExpected` builds its gold
// entries' `cwe` field as `CWE${n}` — no dash (see its `const cwe =
// \`CWE${m[1]}\`;` line) — while the actual finding side's fallback in
// `bumpCwe`/`legacyBumpCwe` below extracts `CWE-\d+` (WITH a dash, the
// standard format `dataflow/catalog.js` and every non-Juliet detector use)
// whenever a finding carries no `reportedCwe`. TP/FN bump off the
// EXPECTED entry's `cwe` (dash-less for C#), while FP bump off the
// FINDING's own cwe text (dashed) — two keys that can never collide for
// the SAME real CWE, so the per-CWE table silently split into two
// disjoint buckets: one holding only tp/fn (100% precision, looks
// perfect), one holding only fp (0% precision, reads as an unrelated
// phantom CWE) — corrupting the CWE COUNT the macro-F1 average divides
// by, not just cosmetic. Canonicalizing to bare digits (`22`, not
// `CWE22`/`CWE-22`) before bumping merges both sides onto the SAME row
// regardless of which builder produced which side's dash convention.
export function _cweDigits(cwe) {
  const m = String(cwe || '').match(/(\d+)/);
  return m ? m[1] : null;
}
// Canonical display key both bump functions key on — `CWE-NN`, dash
// included, regardless of which side's raw string did or didn't have one.
export function _cweKey(cwe) {
  const d = _cweDigits(cwe);
  return d ? `CWE-${d}` : null;
}

async function runOne(name, app, vulnFamilyMap) {
  // --strip-all-comments implies --blind. The "blind" label in stderr is
  // augmented so the user can tell the strictest mode apart from
  // markers-only blind.
  const blindLabel = BLIND ? (STRIP_ALL_COMMENTS ? ' [BLIND+STRIP-ALL-COMMENTS]' : ' [BLIND]') : '';
  console.error(`\n=== ${name} (${app.language})${blindLabel} ===`);
  memTrace('start');
  const originalRoot = await ensureClone(name, app.repo, app.sha, app.local);
  // In blind mode, materialize a sanitized copy with answer-key markers
  // stripped, then point repoRoot at the blinded copy. The GT builders
  // walk this root and emit blinded paths; the scanner reads blinded files.
  // ensures: every comparison the scorer makes is in blinded path space.
  let repoRoot = originalRoot;
  if (BLIND) {
    const variantSuffix = SCRAMBLE_IDENTIFIERS ? '-blinded-scrambled'
                       : STRIP_ALL_COMMENTS ? '-blinded-nocomment'
                       : '-blinded';
    const blindedRoot = path.join(CACHE_ROOT, `${name}-${app.sha}${variantSuffix}`);
    await _materializeBlinded(originalRoot, blindedRoot, {
      stripAllComments: STRIP_ALL_COMMENTS || SCRAMBLE_IDENTIFIERS,
      scrambleIdentifiers: SCRAMBLE_IDENTIFIERS,
      refresh: REFRESH,
    });
    repoRoot = blindedRoot;
    if (MATERIALIZE_ONLY) {
      // Hard exit rather than returning to the normal result-collection loop:
      // this mode is single-app-only (multi-app/--all would only materialize
      // the first target and silently skip the rest otherwise).
      console.error(`  materialized only (--materialize-only): ${blindedRoot}`);
      process.exit(0);
    }
  }
  // preciseMethodScoring's GT extraction pattern-matches on the literal
  // Bad()/GoodG2B() identifiers — `--scramble-identifiers` renames exactly
  // those, so GT content must come from a parallel non-scrambled tree (same
  // comment-stripping, so line numbers still align 1:1) rather than the
  // tree the scanner actually reads. See buildJulietCsExpected's
  // gtContentRoot comment for the bug this fixes.
  let gtContentRoot = null;
  if (BLIND && SCRAMBLE_IDENTIFIERS && app.groundTruth?.preciseMethodScoring) {
    gtContentRoot = path.join(CACHE_ROOT, `${name}-${app.sha}-blinded`);
    await _materializeBlinded(originalRoot, gtContentRoot, {
      stripAllComments: true,
      scrambleIdentifiers: false,
      refresh: REFRESH,
    });
  }
  let scanRoot = path.join(repoRoot, app.scanRoot || '.');

  let expected;
  let wildcardFamilies = [];
  let reAuditFlag = false;  // Premortem 3R-7
  if (app.groundTruth.kind === 'csv') {
    expected = await buildOwaspBenchmarkExpected(repoRoot, app.groundTruth);
    if (Array.isArray(app.wildcardFamilies)) wildcardFamilies = app.wildcardFamilies;
  } else if (app.groundTruth.kind === 'juliet') {
    expected = await buildJulietExpected(repoRoot, app.groundTruth, gtContentRoot);
    if (Array.isArray(app.wildcardFamilies)) wildcardFamilies = app.wildcardFamilies;
  } else if (app.groundTruth.kind === 'juliet-c-cpp') {
    expected = await buildJulietCppExpected(repoRoot, app.groundTruth);
    if (Array.isArray(app.wildcardFamilies)) wildcardFamilies = app.wildcardFamilies;
  } else if (app.groundTruth.kind === 'juliet-csharp') {
    expected = await buildJulietCsExpected(repoRoot, app.groundTruth, gtContentRoot);
    if (Array.isArray(app.wildcardFamilies)) wildcardFamilies = app.wildcardFamilies;
  } else if (app.groundTruth.kind === 'bigvul-csv') {
    const extractRoot = path.join(CACHE_ROOT, `${name}-${app.sha}-extracted`);
    expected = await buildBigvulExpected(repoRoot, app.groundTruth, extractRoot);
    scanRoot = extractRoot;
    if (Array.isArray(app.wildcardFamilies)) wildcardFamilies = app.wildcardFamilies;
  } else if (app.groundTruth.kind === 'cvefixes-sqlite') {
    const extractRoot = path.join(CACHE_ROOT, `${name}-${app.sha}-extracted`);
    expected = await buildCvefixesExpected(repoRoot, app.groundTruth, extractRoot);
    scanRoot = extractRoot;
    if (Array.isArray(app.wildcardFamilies)) wildcardFamilies = app.wildcardFamilies;
  } else if (app.groundTruth.kind === 'negative') {
    // Clean-code corpora: there is nothing to find, so the ground truth is the
    // empty set and every emission is a false positive. These carry no
    // groundTruth.path, so they used to fall through to the curated loader and
    // throw on `path === undefined` — an error the old single-process loop
    // caught and buried, since exit status ignored per-app failures and the
    // F1 floors only look at apps that declare a floor. Per-app isolation
    // makes any failure fatal, so the latent break had to be repaired rather
    // than inherited.
    expected = [];
  } else {
    const curated = await loadCuratedExpected(name, app.groundTruth.path);
    if (Array.isArray(curated)) { expected = curated; }
    else { expected = curated.expected || []; wildcardFamilies = curated.wildcardFamilies || []; }
    // Premortem 3R-7: surface stale-GT warning to stderr so a reader of the
    // bench run knows this corpus's pass/fail is not yet load-bearing.
    if (corpusRequiresReAudit(curated)) {
      console.error(`  WARNING: ${name}: expected ground truth carries requiresReAudit:true — F1 against this corpus is informational only until a human re-walks it.`);
      reAuditFlag = true;
    }
  }

  // --split train|dev|test: narrow `expected` to only the requested split's
  // families BEFORE anything downstream (GT_DRY_RUN included) sees it, so
  // `--gt-dry-run --split test` is a cheap way to sanity-check the filter
  // itself before paying for a full scan. Scoped to Juliet apps only (the
  // only ground-truth kinds with a real splits.json today), matching
  // CWE_FILTER's own scoping — an app with no split file fails loudly
  // rather than silently scoring the unfiltered corpus under a flag that
  // claims to have filtered it.
  let splitMissingFamilies = { count: 0 };
  let splitDoc = null;
  if (SPLIT_FILTER) {
    if (app.groundTruth.kind !== 'juliet' && app.groundTruth.kind !== 'juliet-csharp') {
      console.error(`--split is only meaningful for juliet/juliet-csharp ground truth (got: ${app.groundTruth.kind})`);
      process.exit(2);
    }
    splitDoc = await loadSplitDoc(name);
    const before = expected.length;
    expected = expected.filter(e => inRequestedSplit(e.file, splitDoc, SPLIT_FILTER, splitMissingFamilies));
    console.error(`  --split ${SPLIT_FILTER}: ${expected.length}/${before} expected entries kept` +
      (splitMissingFamilies.count ? ` (${splitMissingFamilies.count} excluded: family not in split file — stale split?)` : ''));
  }

  if (GT_DRY_RUN) {
    const withMethod = expected.filter(e => e.method).length;
    console.error(`  --gt-dry-run: ${expected.length} expected entries (${withMethod} with a precise method span, ${expected.length - withMethod} file-level fallback)`);
    console.error(JSON.stringify(expected.slice(0, 3), null, 2));
    process.exit(0);
  }

  if (LIST_CWES) {
    const cwes = [...new Set(expected.map(e => String(e.cwe || '').replace(/^CWE-?/i, '')).filter(Boolean))].sort((a, b) => parseInt(a, 10) - parseInt(b, 10));
    console.log(JSON.stringify({ cwes, expectedTotal: expected.length }));
    process.exit(0);
  }

  // --cwe: when active on a Juliet app, exclude every CWE directory NOT in
  // the filter from the scan itself (not just from GT/scoring) — otherwise
  // a "smoke" run would still pay the full ~15-minute scan cost and only
  // narrow the reported numbers, defeating the point of the flag. Lists the
  // corpus's own top-level CWE dirs at runtime rather than requiring the
  // caller to know the full CWE list in advance.
  let cweFilterExcludes = [];
  const isJulietKind = app.groundTruth.kind === 'juliet' || app.groundTruth.kind === 'juliet-csharp';
  // PRD W0.4 — the keep-set is the explicit `--cwe` list when given;
  // otherwise (the new default) every CWE the gold set (after any --split
  // filtering above) actually covers, so a directory with zero gold entries
  // is never even scanned, let alone counted toward false positives. This is
  // the SAME mechanism `--cwe` already uses (see this block's header
  // comment) — only the source of the keep-set changes. `--full-corpus`
  // disables it for exploratory/W4 work that wants to see findings in
  // still-unscored directories before deciding whether to add real gold.
  const cweKeepSet = CWE_FILTER || (isJulietKind && !FULL_CORPUS
    ? new Set(expected.map(e => String(e.cwe || '').replace(/^CWE-?/i, '')).filter(Boolean))
    : null);
  if (cweKeepSet && isJulietKind) {
    const isJava = app.groundTruth.kind === 'juliet';
    const dirRoot = isJava ? repoRoot : path.join(repoRoot, 'src', 'testcases');
    let dirEntries = [];
    try { dirEntries = await fs.readdir(dirRoot, { withFileTypes: true }); } catch { /* corpus not laid out as expected; leave unfiltered */ }
    const re = isJava ? /^juliet-cwe(\d+)$/i : /^CWE(\d+)_/;
    for (const e of dirEntries) {
      if (!e.isDirectory()) continue;
      const m = e.name.match(re);
      if (!m) continue;
      // PRD W0.4 follow-up — the exclude pattern is matched against
      // `_isPathIgnored`'s `file` argument, which is always relative to
      // `scanRoot` (engine.js), NOT `repoRoot`. Java's app.scanRoot is `.`
      // (scanRoot === repoRoot === dirRoot), so a bare `${e.name}/**`
      // happened to be correct there. C#'s app.scanRoot is `src/testcases`
      // (already the same directory `dirRoot` lists from) — the previous
      // `src/testcases/${e.name}/**` re-prepended a path segment that's
      // already baked into scanRoot, producing a pattern that could never
      // match any real scanned-file path. Confirmed via direct probe: every
      // `--cwe` C# run silently scanned the ENTIRE 105-CWE, ~46,600-file
      // corpus regardless of which CWE was requested (`scannedFiles: 46586`
      // for a `--cwe 23` run) — the W0.4 gold-surface default, and every
      // `--cwe`-scoped C# batch this whole session, has been a no-op.
      // `dirRoot` already equals `scanRoot` for BOTH languages (Java's is
      // `.`-relative, C#'s is `src/testcases`-relative), so the correct
      // pattern is the SAME bare form for both.
      if (!cweKeepSet.has(m[1])) cweFilterExcludes.push(`${e.name}/**`);
    }
    const label = CWE_FILTER ? `--cwe ${[...CWE_FILTER].join(',')}` : 'gold-surface scoping (PRD W0.4, --full-corpus to disable)';
    console.error(`  ${label}: excluding ${cweFilterExcludes.length}/${dirEntries.filter(e => re.test(e.name)).length} CWE directories from the scan itself`);
  }

  // Apply per-app excludePaths via a generated rules.yml under the scan root.
  // runScan() honors `<scanRoot>/.agentic-security/rules.yml#ignorePaths`. We
  // generate it fresh on every run so manifest changes propagate immediately,
  // and clean up after to leave the cache reusable. Done AFTER GT building
  // so the bigvul/cvefixes extract dirs exist before we drop the rules file.
  let rulesPath = null;
  const allExcludePaths = [...(Array.isArray(app.excludePaths) ? app.excludePaths : []), ...cweFilterExcludes];
  if (allExcludePaths.length) {
    const rulesDir = path.join(scanRoot, '.agentic-security');
    rulesPath = path.join(rulesDir, 'rules.yml');
    await fs.mkdir(rulesDir, { recursive: true });
    // Quote each path so leading `*` isn't parsed as a YAML alias.
    const yml = 'ignorePaths:\n' + allExcludePaths.map(p => `  - ${JSON.stringify(p)}`).join('\n') + '\n';
    await fs.writeFile(rulesPath, yml);
  }
  // --no-wildcards: strip the relaxation and report strict line-level scoring.
  // --blind: same — blind mode implies strict scoring.
  if (NO_WILDCARDS || BLIND) wildcardFamilies = [];

  memTrace('after ground-truth');
  console.error(`  scanning ${scanRoot} (expected: ${expected.length} TPs)`);
  const t0 = Date.now();
  // Under --mem-trace, ride the engine's own progress callback to attribute
  // RSS to the phase that spent it. Phase boundaries around runScan() can only
  // say "the scan did it"; the engine announces "Scanning" / "Linking" /
  // annotator phases as it goes, and sampling RSS on those announcements is
  // what turns "the scan did it" into "this phase did it". Sampled at most
  // every 250 ms so the syscall cost is negligible across ~40k callbacks.
  // maxRSS is monotonic, so recording it at each phase's LAST callback turns
  // the sequence into "how much had been spent by the end of each phase" —
  // and the gap between the last phase and the post-scan reading is what the
  // un-instrumented tail (the annotation pipeline, which announces no
  // progress) spent. Deltas, not absolute values, are what attribute cost.
  let phaseRss = null, onProgress;
  if (MEM_TRACE) {
    phaseRss = new Map();
    let lastSample = 0;
    onProgress = (p) => {
      const now = Date.now();
      const phase = (p && p.phase) || 'unknown';
      if (now - lastSample < 250 && phaseRss.has(phase)) return;
      lastSample = now;
      const maxRss = process.resourceUsage().maxRSS / 1024;
      const cur = phaseRss.get(phase);
      if (!cur) phaseRss.set(phase, { peak: maxRss, first: now, last: now });
      else { cur.peak = maxRss; cur.last = now; }
    };
  }
  const { scan } = await runScan(scanRoot, { ...(onProgress ? { onProgress } : {}), ...(DEEP ? { deep: true } : {}) });
  const elapsed = ((Date.now() - t0) / 1000).toFixed(1);
  if (phaseRss) {
    for (const [phase, v] of phaseRss) {
      console.error(`  [mem] phase ${pad(phase, 18)} peakRssByEnd:${String(Math.round(v.peak)).padStart(6)}MB  span:${((v.last - v.first) / 1000).toFixed(1)}s`);
    }
  }
  memTrace('after scan');
  if (rulesPath) { try { await fs.rm(path.dirname(rulesPath), { recursive: true, force: true }); } catch {} }

  // PRD W0.1 — truncation signals from the scan itself. `_scanMeta` counts
  // are the pattern-layer per-file loop (engine.js: files skipped for size,
  // dense-content skipped, or individually timed out); `ir-taint-timeout:`
  // is the deep engine's OWN global-budget-exceeded marker; `ir-taint-fn-limit:`
  // is its function-COUNT budget marker (AGENTIC_SECURITY_DEEP_FN_LIMIT,
  // default 5000 — found while investigating why a verified W1 class-
  // resolution fix barely moved aggregate SARD recall: a single large CWE
  // directory, Java CWE-89, has 17604 functions, so ~70% of it was silently
  // never analyzed regardless of resolution correctness). Any of these means
  // some part of the corpus was not actually analyzed, so the resulting
  // P/R/F1 understates recall for a reason that has nothing to do with
  // detection quality.
  const _sm = scan._scanMeta || {};
  const filesTimedOut = _sm.filesTimedOut || 0;
  const filesSkipped = _sm.filesSkipped || 0;
  const filesDenseSkipped = _sm.filesDenseSkipped || 0;
  // Both notices are scanner diagnostics (scanHealth.diagnostics) since they stopped being findings; the older finding form is still read.
  const _diagIds = new Set(((scan.scanHealth && scan.scanHealth.diagnostics) || []).map(d => d && d.id));
  const deepBudgetExceeded = _diagIds.has('ir-taint-timeout') || (scan.findings || []).some(f => typeof f.id === 'string' && f.id.startsWith('ir-taint-timeout:'));
  const fnLimitExceeded = _diagIds.has('ir-taint-fn-limit') || (scan.findings || []).some(f => typeof f.id === 'string' && f.id.startsWith('ir-taint-fn-limit:'));
  const truncated = filesTimedOut > 0 || filesSkipped > 0 || filesDenseSkipped > 0 || deepBudgetExceeded || fnLimitExceeded;
  const truncationDetail = { filesTimedOut, filesSkipped, filesDenseSkipped, deepBudgetExceeded, fnLimitExceeded };
  // PRD W0.2 — `scanned` below is findings kept after --split filtering, not
  // a file count; it has been misread as one before. `scannedFiles` is the
  // engine's own file tally (same field _scanMeta's counters above are
  // derived from); `expectedFiles` is the number of DISTINCT files the gold
  // set actually expects a vulnerability in, for this split.
  const scannedFiles = scan.filesScanned;
  const expectedFiles = new Set(expected.map(fileOf).filter(Boolean)).size;

  let actual = [
    ...(scan.findings || []),
    // `stack-playbook:` entries are the per-stack hardening checklist (helmet,
    // CSRF middleware, mongo scoping...): info-severity posture advice pinned
    // to package.json:1, not detections. See the same filter in ../bench.js.
    ...(scan.logicVulns || []).filter((f) => !String(f.id || '').startsWith('stack-playbook:')),
    ...(scan.secrets || []),
    ...(scan.supplyChain || []),
  ];

  // --split, part 2 (symmetric with the `expected` filter above): the whole
  // corpus was still scanned (a --split run doesn't narrow the scan surface,
  // only what's scored), so `actual` still contains findings from EVERY
  // split. A finding in an excluded-split file has no `expected` entry left
  // to match after the filter above — left unfiltered, it would silently
  // become a false positive for a reason that has nothing to do with real
  // detection quality. Drop it from `actual` instead, the same way it was
  // dropped from `expected`, so it is neither a spurious FP nor an
  // impossible TP. `splitMissingFamilies` is intentionally NOT
  // double-counted here (the `expected`-side pass already reports it) — a
  // finding on a family absent from the split file is just as excluded.
  if (SPLIT_FILTER && splitDoc) {
    const beforeActual = actual.length;
    actual = actual.filter(a => inRequestedSplit(fileOf(a), splitDoc, SPLIT_FILTER, null));
    console.error(`  --split ${SPLIT_FILTER}: ${actual.length}/${beforeActual} actual findings kept (rest belong to other splits)`);
  }

  memTrace('after actual[] merge');
  const { tps, fps, fns } = await score(actual, expected, vulnFamilyMap, scanRoot, wildcardFamilies, gtContentRoot);
  memTrace('after score');
  const tp = tps.length, fp = fps.length, fn = fns.length;
  if (MEM_TRACE) console.error(`  [mem] counts actual:${actual.length} expected:${expected.length} tp:${tp} fp:${fp} fn:${fn}`);
  const precision = tp+fp === 0 ? 1 : tp/(tp+fp);
  const recall    = tp+fn === 0 ? 1 : tp/(tp+fn);
  const fOne      = f1(precision, recall);

  // PRD §9.4 — computed from the IDENTICAL actual[]/expected[] as the score
  // above (same scan, no re-run), so any delta between this and the primary
  // result above is PURELY a scoring-methodology effect, never a detection
  // change. See scoreLegacy's own header comment for the full rationale.
  const legacy = scoreLegacy(actual, expected, vulnFamilyMap, wildcardFamilies);
  const legacyTp = legacy.tps.length, legacyFp = legacy.fps.length, legacyFn = legacy.fns.length;
  const legacyPrecision = legacyTp+legacyFp === 0 ? 1 : legacyTp/(legacyTp+legacyFp);
  const legacyRecall    = legacyTp+legacyFn === 0 ? 1 : legacyTp/(legacyTp+legacyFn);
  const legacyPerCwe = {};
  const legacyBumpCwe = (cwe, k) => { const key = _cweKey(cwe); if (!key) return; (legacyPerCwe[key] ??= {tp:0,fp:0,fn:0})[k]++; };
  for (const t of legacy.tps) legacyBumpCwe(t.cwe, 'tp');
  for (const x of legacy.fps) legacyBumpCwe(x.reportedCwe || (x.vuln && (x.vuln.match(/CWE-?\d+/)?.[0])), 'fp');
  for (const x of legacy.fns) legacyBumpCwe(x.cwe, 'fn');
  const legacyScoring = {
    tp: legacyTp, fp: legacyFp, fn: legacyFn,
    precision: legacyPrecision, recall: legacyRecall, f1: f1(legacyPrecision, legacyRecall),
    perCwe: legacyPerCwe,
  };

  // Per-family breakdown (positive class)
  const perFamily = {};
  const bump = (fam, k) => { (perFamily[fam] ??= {tp:0,fp:0,fn:0,tn:0,fpNeg:0})[k]++; };
  for (const t of tps) bump(t.family, 'tp');
  for (const x of fps) bump(x.family, 'fp');
  for (const x of fns) bump(x.family, 'fn');

  // Per-CWE breakdown — Recommendation #2 of the SCA/SAST improvement
  // plan. Surfaces which specific CWE (e.g. CWE-22 vs CWE-23, both
  // path-traversal) is the bottleneck within a family. CWE comes from
  // the expected-finding entry when present; for actuals (FPs) we
  // try to read f.cwe directly.
  //
  // "try to read f.cwe directly" was WRONG for a long time: fps.push() a few
  // lines above (both here and in scoreLegacy) has only ever set
  // `reportedCwe` on an FP entry, never a bare `cwe` — `cwe` on an EXPECTED/
  // FN entry is the ground truth's answer, a concept an unmatched actual
  // finding doesn't have. `x.cwe` on an fp was therefore always undefined,
  // silently zeroing every per-CWE FP count regardless of aggregate
  // precision — found independently three times before being fixed here
  // (an earlier session's own ledger entry, this session's C# investigation,
  // and bench/sard/scripts/naive-baseline.mjs's very first real run).
  const perCwe = {};
  const bumpCwe = (cwe, k) => { const key = _cweKey(cwe); if (!key) return; (perCwe[key] ??= {tp:0,fp:0,fn:0})[k]++; };
  for (const t of tps) bumpCwe(t.cwe, 'tp');
  for (const x of fps) bumpCwe(x.reportedCwe || (x.vuln && (x.vuln.match(/CWE-?\d+/)?.[0])), 'fp');
  for (const x of fns) bumpCwe(x.cwe, 'fn');

  // Youden Index (TPR − FPR) — requires a real negative class. OWASP Benchmark
  // ships real=false rows in expectedresults-1.2.csv; we parse them as a list
  // of (file, family) pairs the engine should NOT fire on. For each negative,
  // a firing in that family on that file is a category-FP; absence is a TN.
  // Matches the OWASP Benchmark scorecard convention so Youden Index here is
  // directly comparable to other tools' published Youden numbers.
  //
  // Corpora without a declared negative class (Juliet, BigVul, CVEfixes,
  // curated apps) report Youden=null; F1 still applies.
  const negatives = expected._negatives || [];
  let youden = null, tpr = null, fpr = null, specificity = null;
  let negTotalTN = 0, negTotalFP = 0;
  if (negatives.length) {
    // Index actuals by (basename, family) for O(1) lookup.
    const actualByBaseFamily = new Set();
    for (const a of actual) {
      const aFile = fileOf(a);
      const base = aFile.replace(/\\/g,'/').split('/').slice(-1)[0];
      const fam = familyForBench(a.vuln, vulnFamilyMap, a);
      actualByBaseFamily.add(base + '|' + fam);
    }
    for (const n of negatives) {
      const key = n.file + '|' + n.family;
      if (actualByBaseFamily.has(key)) { bump(n.family, 'fpNeg'); negTotalFP++; }
      else { bump(n.family, 'tn'); negTotalTN++; }
    }
    tpr = recall;
    fpr = (negTotalFP + negTotalTN) === 0 ? 0 : negTotalFP / (negTotalFP + negTotalTN);
    specificity = 1 - fpr;
    youden = tpr - fpr;
  }

  const auditorVerifiedSource = (app.groundTruth && app.groundTruth.auditorVerifiedSource) || null;
  // Peak resident set for the process that ran this app. Under per-app
  // isolation (the --all default) each app owns a fresh process, so this is
  // that app's true high-water mark and the number that decides what heap
  // ceiling the sweep actually needs. libuv normalizes maxRSS to kilobytes on
  // every platform. Under --in-process this is cumulative across apps and
  // therefore only an upper bound for the app that happened to run last.
  const peakRssMb = Math.round((process.resourceUsage().maxRSS / 1024) * 10) / 10;
  memTrace('after aggregate');
  return {
    name, language: app.language, scanned: actual.length,
    peakRssMb,
    tp, fp, fn, precision, recall, f1: fOne,
    tpr, fpr, specificity, youden,
    negativesTotal: negatives.length, negTN: negTotalTN, negFP: negTotalFP,
    perFamily, perCwe, tps, fps, fns,
    legacyScoring, // PRD §9.4 — see scoreLegacy's header comment.
    elapsedSec: parseFloat(elapsed),
    expectedTotal: expected.length,
    auditorVerifiedSource,
    requiresReAudit: reAuditFlag,
    truncated, truncationDetail,
    scannedFiles, expectedFiles,
  };
}

function printResult(r) {
  const auditorTag = r.auditorVerifiedSource ? `  [GT source: ${r.auditorVerifiedSource}]` : '';
  const reAuditTag = r.requiresReAudit ? '  [GT requires re-audit — F1 informational]' : '';
  console.log(`\n${r.name} (${r.language})${auditorTag}${reAuditTag}`);
  console.log(`  P: ${(r.precision*100).toFixed(1)}%   R: ${(r.recall*100).toFixed(1)}%   F1: ${(r.f1*100).toFixed(1)}%`);
  if (r.youden != null) {
    console.log(`  TPR: ${(r.tpr*100).toFixed(1)}%   FPR: ${(r.fpr*100).toFixed(1)}%   Specificity: ${(r.specificity*100).toFixed(1)}%   Youden: ${(r.youden*100).toFixed(1)}%`);
    console.log(`  Negatives: ${r.negativesTotal} (TN ${r.negTN} / FP ${r.negFP})`);
  } else {
    console.log(`  Youden Index: n/a (no declared negative class in this corpus)`);
  }
  const rssTag = r.peakRssMb != null ? `, peak RSS ${r.peakRssMb} MB` : '';
  const filesTag = r.scannedFiles != null ? `, files scanned: ${r.scannedFiles} (expected in ${r.expectedFiles})` : '';
  console.log(`  TP: ${r.tp} / FP: ${r.fp} / FN: ${r.fn}   (expected: ${r.expectedTotal}, scan emitted: ${r.scanned}${filesTag}, ${r.elapsedSec}s${rssTag})`);
  if (r.truncated) {
    const d = r.truncationDetail || {};
    console.log(`  ⚠ TRUNCATED — scan did not cover the full corpus (filesSkipped:${d.filesSkipped||0} filesDenseSkipped:${d.filesDenseSkipped||0} filesTimedOut:${d.filesTimedOut||0} deepBudgetExceeded:${!!d.deepBudgetExceeded} fnLimitExceeded:${!!d.fnLimitExceeded}). P/R/F1 above understate recall — see PRD W0.1.`);
  }
  if (Object.keys(r.perFamily).length) {
    console.log(`  per-family:`);
    for (const [fam, s] of Object.entries(r.perFamily).sort()) {
      const p = s.tp+s.fp===0?1:s.tp/(s.tp+s.fp);
      const rr = s.tp+s.fn===0?1:s.tp/(s.tp+s.fn);
      const hasNeg = (s.tn||0) + (s.fpNeg||0) > 0;
      const fprFam = hasNeg ? (s.fpNeg||0) / ((s.tn||0) + (s.fpNeg||0)) : null;
      const yFam = hasNeg ? rr - fprFam : null;
      const negCols = hasNeg
        ? `  FPR:${(fprFam*100).toFixed(0).padStart(3)}%  Y:${(yFam*100).toFixed(0).padStart(3)}%`
        : '';
      console.log(`    ${pad(fam, 24)} TP:${pad(s.tp,4)} FP:${pad(s.fp,4)} FN:${pad(s.fn,4)} P:${(p*100).toFixed(0).padStart(3)}%  R:${(rr*100).toFixed(0).padStart(3)}%${negCols}`);
    }
  }
  // Per-CWE breakdown — Recommendation #2. Surfaces which specific CWE
  // is the bottleneck within a family. Sorted by recall ascending so the
  // worst-performing CWE floats to the top of the list.
  if (r.perCwe && Object.keys(r.perCwe).length) {
    const cwes = Object.entries(r.perCwe).map(([cwe, s]) => {
      const p = s.tp+s.fp===0?1:s.tp/(s.tp+s.fp);
      const rr = s.tp+s.fn===0?1:s.tp/(s.tp+s.fn);
      return { cwe, ...s, p, r: rr, scale: s.tp+s.fn };
    }).filter(e => e.scale >= 5)   // hide noise-rounded buckets with <5 expected
      .sort((a, b) => a.r - b.r || b.scale - a.scale);
    if (cwes.length) {
      console.log(`  per-CWE (≥5 expected, sorted by recall asc):`);
      for (const e of cwes.slice(0, 15)) {
        console.log(`    ${pad(e.cwe, 10)} TP:${pad(e.tp,4)} FP:${pad(e.fp,4)} FN:${pad(e.fn,4)} P:${(e.p*100).toFixed(0).padStart(3)}%  R:${(e.r*100).toFixed(0).padStart(3)}%`);
      }
      if (cwes.length > 15) console.log(`    … and ${cwes.length - 15} more CWEs (use --json for full list)`);
    }
  }
  if (VERBOSE) {
    if (r.fns.length) {
      const fnLimit = parseInt(process.env.FN_LIMIT || '20');
      console.log(`  false negatives (first ${fnLimit}):`);
      for (const f of r.fns.slice(0,fnLimit)) console.log(`    ${f.file}:${f.line}  ${f.family}`);
      if (r.fns.length > fnLimit) console.log(`    … and ${r.fns.length - fnLimit} more`);
    }
    if (r.fps.length) {
      const fpLimit = parseInt(process.env.FP_LIMIT || '20');
      console.log(`  false positives (first ${fpLimit}):`);
      for (const f of r.fps.slice(0,fpLimit)) console.log(`    ${f.file}:${f.line}  ${f.family}  ${f.vuln}`);
      if (r.fps.length > fpLimit) console.log(`    … and ${r.fps.length - fpLimit} more`);
    }
  }
}

const SELF_PATH = fileURLToPath(import.meta.url);

// Argv for a child that should benchmark exactly one app. Every flag the
// parent was given is forwarded verbatim (--blind, --no-wildcards,
// --refresh-cache, --verbose, …) so an isolated sweep measures precisely what
// the same flags would have measured in one process. The three flags that
// select the process model itself are not forwarded.
function childArgsFor(name) {
  const out = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--all' || a === '--json' || a === '--in-process') continue;
    if (a === '--app') { i++; continue; } // drop the flag AND its value
    out.push(a);
  }
  out.push('--app', name, '--json');
  return out;
}

// Run one app in its own process and return its result object.
//
// stdout is wired straight to a file rather than a pipe: a single app's JSON
// (with full fps[]/fns[] arrays) runs to tens of megabytes, which is exactly
// the sort of thing a default pipe buffer truncates. stderr is piped so the
// parent can forward it live — CI needs to see progress — while retaining the
// tail, so that when a child dies we can say WHY rather than just print a
// number.
//
// Any non-zero exit, any signal, and any unparseable/mismatched payload all
// return an error result. There is no path through this function that returns
// nothing: the caller always gets exactly one entry per app.
async function runOneIsolated(name, tmpDir) {
  const outPath = path.join(tmpDir, `${name.replace(/[^\w.-]/g, '_')}.json`);
  const STDERR_TAIL_MAX = 8192;
  let tail = '';
  const fh = await fs.open(outPath, 'w');
  let status, signal;
  try {
    ({ status, signal } = await new Promise((resolve, reject) => {
      const child = cp.spawn(process.execPath, [SELF_PATH, ...childArgsFor(name)], {
        stdio: ['ignore', fh.fd, 'pipe'],
        // PRD W0.1's fail-closed truncation check must be decided by whoever
        // owns the FINAL aggregated result, not by a per-app leaf process:
        // the isolated-child harness below (a few lines up) treats ANY
        // non-zero child exit as a crash and discards its JSON entirely, so
        // if a truncated child also set exitCode=1 its (perfectly readable,
        // truncated-and-labeled) result would vanish instead of reaching the
        // parent's aggregate check below. The child still reports
        // `truncated`/`truncationDetail` in its JSON; it just doesn't act on
        // it itself.
        env: { ...process.env, AGENTIC_SECURITY_BENCH_CHILD: '1' },
      });
      child.stderr.on('data', (chunk) => {
        process.stderr.write(chunk);
        tail = (tail + chunk.toString('utf8')).slice(-STDERR_TAIL_MAX);
      });
      child.on('error', reject);
      child.on('close', (code, sig) => resolve({ status: code, signal: sig }));
    }));
  } catch (e) {
    return { name, error: `could not spawn benchmark child: ${e.message}`, crashed: true };
  } finally {
    await fh.close();
  }

  if (status !== 0 || signal) {
    // V8 prints its heap-exhaustion banner immediately before aborting, so the
    // retained stderr tail is the reliable signal; 134 is the same abort seen
    // through a shell that folded the signal into an exit code. Name it,
    // because "exited 134" is the most misread number in this benchmark. A
    // bare SIGABRT with no banner is NOT called an OOM — plenty of other
    // things abort.
    const oom = status === 134 || /heap out of memory|Ineffective mark-compacts/i.test(tail);
    const how = signal ? `killed by signal ${signal}` : `exited with code ${status}`;
    return {
      name,
      error: `benchmark child ${how}${oom ? ' — out of memory' : ''}`,
      crashed: true,
      outOfMemory: oom,
      stderrTail: tail.slice(-2000),
    };
  }

  let parsed;
  try { parsed = JSON.parse(await fs.readFile(outPath, 'utf8')); }
  catch (e) {
    return { name, error: `benchmark child produced unreadable JSON: ${e.message}`, crashed: true, stderrTail: tail.slice(-2000) };
  }
  const r = parsed && Array.isArray(parsed.results) ? parsed.results[0] : null;
  if (!r || r.name !== name) {
    return { name, error: `benchmark child returned no result for ${name}`, crashed: true, stderrTail: tail.slice(-2000) };
  }
  return r;
}

async function main() {
  // Bench-shape mode: enable answer-key readers (OWASP template suppressors,
  // Juliet folder-name suppressors, @WebServlet category extractor) when NOT
  // in blind mode. BENCH_SHAPE=1 is the opt-in; BLIND_BENCH=1 is the hard
  // override that defeats bench-shape even if somehow set externally.
  // Blind mode also implies --no-wildcards: any family-level relaxation would
  // defeat the measurement of the engine's true detection capability.
  if (BLIND) {
    process.env.AGENTIC_SECURITY_BLIND_BENCH = '1';
    delete process.env.AGENTIC_SECURITY_BENCH_SHAPE;
  } else {
    process.env.AGENTIC_SECURITY_BENCH_SHAPE = '1';
  }
  const manifest = JSON.parse(await fs.readFile(MANIFEST, 'utf8'));
  const familyMap = await loadFamilyMap();
  const apps = manifest.apps;
  const INCLUDE_QUARANTINED = flag('--include-quarantined');
  // --app accepts a comma-separated list, so a subset can be swept without
  // pulling in every corpus in the manifest. A multi-app request gets the same
  // per-process isolation --all does; a single-app request is the leaf case
  // that actually performs a scan (and is what each spawned child runs).
  const targets = ALL
    ? Object.keys(apps).filter(name => INCLUDE_QUARANTINED || !apps[name]._quarantined)
    : APP.split(',').map(s => s.trim()).filter(Boolean);
  for (const t of targets) {
    if (!apps[t]) { console.error(`unknown app: ${t} (have: ${Object.keys(apps).join(', ')})`); process.exit(2); }
  }

  const results = [];
  const ISOLATED = !IN_PROCESS && targets.length > 1;
  let tmpDir = null;
  if (ISOLATED) tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'realworld-bench-'));
  try {
    for (const t of targets) {
      let r;
      if (ISOLATED) {
        r = await runOneIsolated(t, tmpDir);
      } else {
        try {
          r = await runOne(t, apps[t], familyMap);
        } catch (e) {
          console.error(`  FAILED: ${e.message}`);
          r = { name: t, error: e.message };
        }
      }
      // Manifest-derived metadata is stamped by the parent regardless of where
      // the result came from, so a crashed app still carries it.
      r.quarantined = !!apps[t]._quarantined;
      if (!r.error) r.mode = apps[t].mode || 'strict';
      if (r.error) console.error(`  FAILED: ${t}: ${r.error}`);
      results.push(r);
    }
  } finally {
    if (tmpDir) { try { await fs.rm(tmpDir, { recursive: true, force: true }); } catch { /* best effort */ } }
  }
  // Invariant the whole isolation design rests on: one result per target, no
  // exceptions. A crash must show up as a failing app, never as an absent one.
  if (results.length !== targets.length) {
    throw new Error(`internal: ${results.length} results for ${targets.length} targets`);
  }
  // PRD W0.1 — fail closed on truncation. A truncated run's F1 is not a
  // measurement of detection capability; letting it exit 0 is exactly how a
  // milestone gate could pass on an incomplete scan without anyone noticing.
  const truncatedApps = results.filter(r => r.truncated);
  if (truncatedApps.length && !ALLOW_TRUNCATION && !process.env.AGENTIC_SECURITY_BENCH_CHILD) {
    console.error(`\n✗ ${truncatedApps.length} app(s) truncated (${truncatedApps.map(r => r.name).join(', ')}) — refusing to report this as a valid measurement.`);
    console.error(`  Re-run with a larger AGENTIC_SECURITY_DEEP_TIMEOUT_MS / per-file limits, or pass --allow-truncation to report anyway (exploratory runs only — never for a milestone gate).`);
    process.exitCode = 1;
  }
  // Persist per-CWE precision/recall to .agentic-security/validator-metrics.json
  // so /security-trend and /report-card can show benchmark trajectory.
  // Skipped under per-app isolation: each child already recorded its own run
  // before exiting, so doing it again here would double-count every app.
  if (!ISOLATED) try {
    const { recordRun } = await import('../../src/posture/validator-metrics.js');
    const projectRoot = path.resolve(__dirname, '..', '..', '..');
    const blindTag = BLIND ? 'blind' : 'non-blind';
    const wildTag  = NO_WILDCARDS ? 'strict' : 'wildcard';
    for (const r of results) {
      if (r.error) continue;
      recordRun(projectRoot, {
        benchmark: r.name,
        mode: `${blindTag}+${wildTag}`,
        tp: r.tp, fp: r.fp, fn: r.fn,
        perFamily: r.perFamily || {},
      });
    }
  } catch (e) { /* best-effort telemetry */ }

  if (JSON_OUT) {
    console.log(JSON.stringify({ results }, null, 2));
  } else {
    console.log(`\n${'='.repeat(50)}\nReal-world benchmark — ${results.length} app(s)\n${'='.repeat(50)}`);
    for (const r of results) {
      if (r.error) { console.log(`\n${r.name}: ERROR — ${r.error}`); continue; }
      printResult(r);
    }
    // Aggregate summary across all apps. We deliberately do NOT print a
    // bare summary metric — bench progress is judged per-family from the
    // per-app breakdown above, never from a single rolled-up number that
    // can hide individual-family collapse behind noisy macro-averages.
    if (targets.length > 1) {
      const ok = results.filter(r => !r.error);
      const auditorSourced = ok.filter(r => !!r.auditorVerifiedSource);
      function agg(rs) {
        if (!rs.length) return null;
        const tp = rs.reduce((s, r) => s + (r.tp || 0), 0);
        const fp = rs.reduce((s, r) => s + (r.fp || 0), 0);
        const fn = rs.reduce((s, r) => s + (r.fn || 0), 0);
        const p = tp + fp === 0 ? 1 : tp / (tp + fp);
        const r = tp + fn === 0 ? 1 : tp / (tp + fn);
        const f1Val = p+r === 0 ? 0 : (2*p*r)/(p+r);
        return { count: rs.length, tp, fp, fn, p, r, f1: f1Val };
      }
      const aAgg = agg(auditorSourced);
      const fAgg = agg(ok);
      console.log(`\n${'='.repeat(50)}\nAggregate (raw TP/FP/FN; per-family detail above)\n${'='.repeat(50)}`);
      if (aAgg) {
        console.log(`Auditor-source-verified subset (${aAgg.count} apps): TP ${aAgg.tp}  FP ${aAgg.fp}  FN ${aAgg.fn}  P ${(aAgg.p*100).toFixed(1)}%  R ${(aAgg.r*100).toFixed(1)}%  F1 ${(aAgg.f1*100).toFixed(1)}%`);
      }
      if (fAgg) {
        console.log(`Full benchmark (${fAgg.count} apps):                  TP ${fAgg.tp}  FP ${fAgg.fp}  FN ${fAgg.fn}  P ${(fAgg.p*100).toFixed(1)}%  R ${(fAgg.r*100).toFixed(1)}%  F1 ${(fAgg.f1*100).toFixed(1)}%`);
      }
      console.log(`auditorVerifiedSource flags the provenance of each corpus's ground truth (e.g. "upstream-csv", "upstream-juliet-folders"). It is NOT an external sign-off — see docs/audit/README.md for the path to external auditor confirmation. Per-corpus numbers are for local validation only; do not publish single-corpus scores.`);
    }
  }

  // A failed app fails the run. This is set AFTER the results have been
  // emitted so the JSON still reaches whatever the caller redirected it to —
  // a failure you can read beats a failure you can only infer from $?.
  const failed = results.filter(r => r.error);
  if (failed.length) {
    console.error(`\n${failed.length} of ${targets.length} app(s) failed: ${failed.map(r => r.name).join(', ')}`);
    process.exitCode = 1;
  }
}

// Guarded, not unconditional: this file now also exports findJavaMethodSpans/
// findCsharpMethodSpans for reuse (SARD_AGENTIC_SECURITY_PRD.md Phase 7's
// mutate.mjs), and a bare `import { findJavaMethodSpans } from './bench-
// realworld.js'` with no guard here would ALSO run this entire CLI's main()
// against WHATEVER process.argv the importing script happens to have —
// found the hard way: mutate.mjs's own --app/--cwe flags happened to also be
// valid bench-realworld.js flags, so importing it silently kicked off a full,
// unwanted ~160s non-blind benchmark run as a side effect of a function
// import. `import.meta.url === file://${process.argv[1]}` is the same
// direct-execution guard every other multi-purpose script in bench/sard/
// already uses (split.mjs, mutate.mjs, macro-score.mjs's peers) — this file
// just predates that convention, having been CLI-only until this PRD's work
// made it also import-worthy.
if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(e => { console.error(e); process.exit(2); });
}
