// Filesystem driver: reads a directory, builds the fileContents/depFileContents
// maps the engine expects, and invokes runFullScan.
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import v8 from 'node:v8';
import * as cp from 'node:child_process';
import * as fsSync from 'node:fs';
import { listFiles } from './util/glob.js';
import { buildScanInventory, gitIgnoredPaths } from './scope/inventory.js';
import { hardenGitArgs, hardenGitEnv } from './util/git-hardening.js';
import { runFullScan, shouldScan, isKubernetesManifest, isCloudFormationTemplate, isInstructionFile } from './engine.js';
import { appendScanSnapshot } from './posture/security-trend.js';
import { recover as recoverFixHistory } from './posture/fix-history.js';
import { stampScan } from './posture/ruleset-version.js';
import { annotateFindingRecords, buildScanRecord } from './pipeline/evidence-record.js';
import { SCANNER_VERSION } from './posture/version.js';
import { isLanguageManifest, isLanguageExcludedPath, isLanguageSource, readExplicitExports, WALK_IGNORE_GLOBS, impactedFiles, buildImportGraph, importClosure } from './language/discovery.js';

const DEP_FILE_NAMES = new Set([
  'package.json','package-lock.json','yarn.lock','pnpm-lock.yaml',
  'requirements.txt','pyproject.toml','poetry.lock','Pipfile.lock',
  'composer.json','composer.lock','Gemfile','Gemfile.lock',
  // go.sum, not just go.mod: go.mod lists what this module REQUIRES, go.sum
  // lists what was RESOLVED — the transitive graph that is actually shipped.
  // `_parseGoSum` and its dispatch entry have always existed in engine.js; the
  // file simply never reached them, so Go SCA saw direct requires only.
  // Measured by bench/sca-replay at 15 of 549 labelled vulnerable versions.
  'go.mod','go.sum','Cargo.toml','Cargo.lock',
  'pom.xml','build.gradle','build.gradle.kts',
  'pubspec.yaml','pubspec.lock',
]);

// Python requirements files are `requirements/dev.txt`, `requirements-dev.txt`
// and `requirements/base.txt` at least as often as they are the bare name.
// pallets/flask ships `requirements/dev.txt` and scored 0 of 11 labelled
// vulnerabilities until this matched.
//
// Deliberately narrow. An arbitrary `.txt` reaching the PyPI parser would
// invent components out of prose, which is a worse failure than missing one:
// a false dependency is unfalsifiable noise in a supply-chain report.
const REQUIREMENTS_FILE = /^requirements(?:[._-][\w.-]+)?\.txt$/i;
const REQUIREMENTS_DIR_FILE = /(?:^|\/)requirements\/[\w.-]+\.txt$/i;

const MODULE_CONFIG_FILE = /^(?:tsconfig|jsconfig)(?:\.[\w-]+)?\.json$/i;
export function isDepFile(rel) {
  const base = rel.split('/').pop();
  if (DEP_FILE_NAMES.has(base)) return true;
  if (REQUIREMENTS_FILE.test(base)) return true;
  if (REQUIREMENTS_DIR_FILE.test(rel.split(path.sep).join('/'))) return true;
  // Haskell/Nix project manifests (cabal, stack, flake, lockfiles): a change to
  // any of them moves the global checkpoint key via depFileContents.
  if (isLanguageManifest(rel) && !isLanguageExcludedPath(rel)) return true;
  // TypeScript / JavaScript project configs: the module resolver reads their `paths`, `baseUrl` and `extends` to follow an
  // aliased import (`@lib/x`) to the file it names. They were never read from disk, so an alias resolved only when a caller
  // handed the config in memory, and a real scan lost every flow that crossed an aliased import.
  if (MODULE_CONFIG_FILE.test(base)) return true;
  return false;
}

// Two caps, because the two kinds of file cost completely different amounts to
// process.
//
// A CODE file over the cap is skipped to protect the analysis path: parsing and
// walking an AST of a multi-megabyte generated file is where a scan goes from
// slow to hung.
//
// A MANIFEST is read by JSON.parse or a line loop. Applying the code cap to it
// bought nothing and cost everything: npm/cli's package-lock.json is 666 KB,
// next.js's pnpm-lock.yaml is 910 KB, magento2's composer.lock is 501 KB — so
// on every project large enough for supply-chain risk to matter, the lockfile
// was dropped and SCA silently fell back to the exact versions that happened to
// appear in package.json. That is DIRECT dependencies only, while the headline
// claim of this feature is transitive reachability.
//
// The manifest cap is larger, not absent. Reading an unbounded file into memory
// to parse it is how a scan becomes a denial of service against its own host.
const MAX_CODE_BYTES = 500_000;
const MAX_DEP_BYTES = 10_000_000;

const DEFAULT_IGNORE = [
  '**/node_modules/**','**/.git/**','**/__pycache__/**','**/vendor/**',
  '**/dist/**','**/build/**','**/.next/**','**/venv/**','**/env/**','**/.venv/**',
  '**/target/**','**/bin/**','**/obj/**','**/.cache/**','**/coverage/**',
  '**/bower_components/**','**/tests/**','**/test/**','**/__tests__/**','**/spec/**','**/mocks/**',
  // Haskell/Nix build output and store closures; explicit exports inside them
  // are read by exact path below, never by walking.
  ...WALK_IGNORE_GLOBS,
];

// Directory names a Git-scoped scan still refuses regardless of Git state:
// dependency trees and Git's own metadata. The broader DEFAULT_IGNORE list
// (vendor, test, bin, ...) does NOT apply in Git-scoped mode: tracked code is
// not discarded because of its folder name (PRD FR 01).
const GIT_SCOPE_SAFETY_IGNORE = ['**/node_modules/**', '**/.git/**'];

// Review M01: what a scan may read in total. Every accepted file's text stays in memory for the whole scan and the analysis
// builds several times that from it, so a per-file cap does not bound the scan: many individually allowed files exhausted a
// small heap inside readTree before any detector ran. The budget is a share of the heap the process actually has (an eighth for
// code, a sixteenth for manifests and lock files), checked against each file's size BEFORE it is read. Files past it are not
// read; they are counted exactly (with a sample) and the scan is marked incomplete, never clean.
//   AGENTIC_SECURITY_MAX_SOURCE_MB=<n>  the code budget in MB (manifests get half of it); 0 = no budget
export function inputBudget(env = process.env, heapLimitBytes = v8.getHeapStatistics().heap_size_limit) {
  const raw = env.AGENTIC_SECURITY_MAX_SOURCE_MB;
  if (raw !== undefined && String(raw).trim() !== '') {
    const n = Number(raw);
    if (Number.isFinite(n) && n === 0) return null;
    if (Number.isFinite(n) && n > 0) return { codeBytes: Math.floor(n * 1048576), depBytes: Math.floor(n * 1048576 / 2), from: 'AGENTIC_SECURITY_MAX_SOURCE_MB' };
  }
  return { codeBytes: Math.floor(heapLimitBytes / 8), depBytes: Math.floor(heapLimitBytes / 16), from: 'heap-limit' };
}

export async function readTree(root, { ignore = [], gitScope = process.env.AGENTIC_SECURITY_GIT_SCOPE === '1', scope = {}, respectGitignore = process.env.AGENTIC_SECURITY_RESPECT_GITIGNORE !== '0', budget = inputBudget(), onlyCode = null } = {}) {
  let entries;
  let inventory = null;
  let gitIgnored = null;
  if (gitScope) {
    // One inventory decides eligibility before any content is read.
    inventory = buildScanInventory(root, scope);
    const drop = [...GIT_SCOPE_SAFETY_IGNORE, ...ignore];
    entries = inventory.included.filter((rel) => !drop.some((g) => path.matchesGlob(rel, g)));
  } else {
    // The default walk skips what Git ignores (0.228.28). Gitignored trees are
    // build output, caches, copies and worktrees: on a large project they were
    // most of what the scan read and held in memory. Ignored directories are
    // pruned from the walk, never entered. Tracked files always stay; a root
    // that is itself ignored, or not in a Git work tree, is walked as before.
    // Opt out with --no-respect-gitignore or AGENTIC_SECURITY_RESPECT_GITIGNORE=0.
    const ign = respectGitignore ? gitIgnoredPaths(root) : null;
    entries = await listFiles(root, { ignore: [...DEFAULT_IGNORE, ...ignore], skipDirs: ign ? ign.dirs : null });
    if (ign) {
      if (ign.files.size) entries = entries.filter((rel) => !ign.files.has(rel));
      gitIgnored = { directories: ign.dirs.size, files: ign.files.size, sample: [...ign.dirs].map((d) => d + '/').concat([...ign.files]).sort().slice(0, 20) };
    }
  }
  const fileContents = {};
  const depFileContents = {};
  const oversize = [];
  let codeBytes = 0, depBytes = 0;
  const overBudget = { files: 0, bytes: 0, sample: [] };
  for (const rel of entries) {
    const abs = path.join(root, rel);
    const dep = isDepFile(rel);
    // --changed-since: a code file outside the set the caller needs is never opened (manifests and Haskell/Nix sources are,
    // because what a change affects is decided from them).
    if (onlyCode && !dep && !onlyCode(rel)) continue;
    let stat;
    try { stat = await fs.stat(abs); } catch { continue; }
    if (stat.size > (dep ? MAX_DEP_BYTES : MAX_CODE_BYTES)) {
      // A Haskell/Nix source or manifest over the read cap is not analysed. That is a coverage gap a reader must be told about,
      // not a quiet omission: it is listed (path, size, cap) and reaches scan health as a condition.
      if (isLanguageSource(rel) || isLanguageManifest(rel)) oversize.push({ file: rel, bytes: stat.size, cap: dep ? MAX_DEP_BYTES : MAX_CODE_BYTES });
      continue;
    }
    if (budget && (dep ? depBytes + stat.size > budget.depBytes : codeBytes + stat.size > budget.codeBytes)) {
      overBudget.files++; overBudget.bytes += stat.size;
      if (overBudget.sample.length < 20) overBudget.sample.push(rel);
      continue;
    }
    if (dep) depBytes += stat.size; else codeBytes += stat.size;
    let content;
    try { content = await fs.readFile(abs, 'utf8'); } catch { continue; }
    const base = path.basename(rel);
    if (dep) depFileContents[rel] = content;
    // Cross-language taint module needs to see openapi/swagger specs even
    // though they aren't "code" per se. Stash them in depFileContents so
    // they ride through to runFullScan without polluting the SAST loop.
    if (/(?:openapi|swagger)\.(?:ya?ml|json)$/i.test(base)) depFileContents[rel] = content;
    else if (/\.proto$/i.test(base)) depFileContents[rel] = content;
    else if (/\.(?:graphql|gql)$/i.test(base)) depFileContents[rel] = content;
    else if (/\.tf$/i.test(base)) depFileContents[rel] = content;
    else if (/^(?:BUCK|TARGETS)(?:\.v2)?$/.test(base) && /\bhaskell_|prebuilt_haskell_library/.test(content)) depFileContents[rel] = content;
    // A Kubernetes manifest is admitted on CONTENT, not on living under a
    // directory named k8s/ — see isKubernetesManifest. Without this the
    // k8s-admission detector is wired into the dispatch and never invoked by it.
    // BOTH gates must open, exactly as the k8s fix required: runScan admits a
    // file here, then runFullScan re-filters the same list. Opening only one
    // leaves the detector just as dark.
    // A CloudFormation template is a `.yaml`/`.json` that no path predicate can
    // recognise — same problem as a Kubernetes manifest, same fix, and the same
    // requirement that BOTH gates open: runFullScan re-filters this exact list.
    if (shouldScan(rel, !!gitScope) || isKubernetesManifest(rel, content) || isCloudFormationTemplate(rel, content) || isInstructionFile(rel)) fileContents[rel] = content;
    // Auxiliary files: .properties files are referenced by Java rules
    // (e.g. OWASP Benchmark's benchmark.properties resolves algorithm
    // aliases). They are not scannable for vulns themselves, but the
    // project index parses key=value lines for cross-file lookup.
    else if (/\.properties$/i.test(rel)) fileContents[rel] = content;
  }
  // Explicit Cabal plan / Stack / Nix exports live inside directories the walk
  // prunes. Read them by exact path next to each project manifest.
  try {
    const manifests = Object.keys(depFileContents).concat(Object.keys(fileContents)).filter(isLanguageManifest);
    const { contents } = readExplicitExports(root, manifests);
    for (const [rel, text] of Object.entries(contents)) depFileContents[rel] = text;
  } catch { /* exports are best-effort evidence */ }
  const inputBudgetRecord = budget ? { limitBytes: budget.codeBytes, depLimitBytes: budget.depBytes, from: budget.from, readBytes: codeBytes, depReadBytes: depBytes,
    ...(overBudget.files ? { skippedFiles: overBudget.files, skippedBytes: overBudget.bytes, sample: overBudget.sample } : {}) } : null;
  return { fileContents, depFileContents, oversize, inventory, gitIgnored, inputBudget: inputBudgetRecord };
}

// Feat-10: incremental scan via `--changed-since <git-ref>`. Returns the set of
// repo-relative paths modified since the ref, or null if git is unavailable.
//
// `root` is the scan target's repository, not this project's own trusted
// checkout — hardened per FR-PROV-024 / the second Finding Provenance PRD
// audit (same exposure class as provenance/git-evidence.js: a hostile
// .git/config's `core.fsmonitor` fires on the `git status --porcelain`
// call below just from reading repo state). `--no-ext-diff` is added to the
// `diff --name-only` call too: VERIFIED that shape does not itself invoke an
// external diff driver in current git (no content is rendered), but it costs
// nothing and keeps every `git diff` call site in this codebase uniformly
// hardened against the surface `material-change.js`'s `classifyGitDiff` was
// actually caught on (see that file's comment for the live exploit).
export function changedSince(root, gitRef) {
  if (!gitRef) return null;
  try {
    const out = cp.execFileSync('git', hardenGitArgs(['diff', '--name-only', '--no-ext-diff', `${gitRef}...HEAD`]), {
      cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], env: hardenGitEnv(),
    });
    const set = new Set(out.split('\n').filter(Boolean));
    // Also include uncommitted changes
    try {
      const dirty = cp.execFileSync('git', hardenGitArgs(['status', '--porcelain']), {
        cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], env: hardenGitEnv(),
      });
      for (const line of dirty.split('\n')) {
        const f = line.slice(3).trim();
        if (f) set.add(f);
      }
    } catch {}
    return set;
  } catch {
    return null;
  }
}

const POLICY_ONLY_HEAVY = ['**/node_modules/**', '**/.git/**', '**/venv/**', '**/.venv/**', '**/__pycache__/**', ...WALK_IGNORE_GLOBS];
/** Haskell/Nix sources the default ignore list kept out of the scan (relative paths, sorted, capped). */
export async function languageFilesIgnoredByPolicy(root, fileContents, depFileContents) {
  const all = await listFiles(root, { ignore: POLICY_ONLY_HEAVY });
  const seen = new Set([...Object.keys(fileContents), ...Object.keys(depFileContents)]);
  return all.filter((rel) => (isLanguageSource(rel) || isLanguageManifest(rel)) && !isLanguageExcludedPath(rel) && !seen.has(rel)).sort().slice(0, 500);
}

// FR 02: an explicit package layout for Buck or custom builds, `{ "packages": { "name": ["dir", ...] } }`.
// Read as data only; nothing in the map is executed and the build is not run.
function loadHaskellSourceMap(file, root) {
  if (!file) return null;
  const abs = path.resolve(root, file);
  const doc = JSON.parse(fsSync.readFileSync(abs, 'utf8'));
  if (!doc || typeof doc !== 'object' || !doc.packages || typeof doc.packages !== 'object') throw new Error(`Haskell source map ${file} must be {"packages": {"<name>": ["<dir>", ...]}}`);
  return { packages: doc.packages, file: path.relative(root, abs) };
}

export async function runScan(rootDir, opts = {}) {
  const root = path.resolve(rootDir);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  // Premortem 2R4.1: reconcile any pending entries from a crash mid-apply_fix
  // before we do anything else. Idempotent + best-effort; logs to stderr.
  try {
    const recovered = await recoverFixHistory(root);
    if (Array.isArray(recovered) && recovered.length) {
      for (const r of recovered) {
        process.stderr.write(`agentic-security: recovered fix-history entry ${r.id} → status=${r.status}${r.error ? ' (' + r.error + ')' : ''}\n`);
      }
    }
  } catch (_) { /* best-effort */ }
  // Caller may pre-build fileContents (used by the MCP server's scan_diff to
  // scope a scan to a specific file list without walking the whole tree).
  let fileContents, depFileContents;
  // `completeScan` answers ONE question for the whole pipeline: does the file
  // set below cover all of `root`, or only a subset of it? Anything downstream
  // that reasons about the ABSENCE of a finding — most importantly the
  // provenance lifecycle ledger, whose remediation pass closes every open
  // stableId missing from this scan — is only sound on a complete scan. A
  // subset scan that claims completeness marks the entire rest of the project
  // remediated. It starts true and is only ever narrowed, so a new subsetting
  // path added later must opt OUT explicitly rather than silently inherit a
  // false claim of coverage.
  let completeScan = true;
  let sizeSkipped = [];
  let scopeInventory = null;
  let gitIgnored = null;
  let inputBudgetRecord = null;
  let preChanged;
  if (opts.fileContents) {
    // Caller-supplied file list (MCP `scan_diff`, the LSP's on-save scan): by
    // construction a subset of the tree, not a scan of it.
    fileContents = opts.fileContents;
    depFileContents = opts.depFileContents || {};
    completeScan = false;
  } else {
    // Review M01: the changed set is known before anything is read, so a --changed-since scan does not load the code it will
    // not scan. Language sources (Haskell, Nix) and manifests are still read in full: the import closure decides which of them
    // a change affects.
    preChanged = opts.changedSince ? changedSince(root, opts.changedSince) : null;
    // Contract files readTree keeps beside the manifests (OpenAPI, protobuf, GraphQL, Terraform, Buck) are cross-file context too.
    const isContext = (rel) => { const b = path.basename(rel); return /(?:openapi|swagger)\.(?:ya?ml|json)$/i.test(b) || /\.(?:proto|graphql|gql|tf)$/i.test(b) || /^(?:BUCK|TARGETS)(?:\.v2)?$/.test(b); };
    const onlyCode = preChanged ? ((keepSet) => (rel) => keepSet.has(rel) || isLanguageSource(rel) || isContext(rel))(new Set(preChanged)) : null;
    ({ fileContents, depFileContents, oversize: sizeSkipped, inventory: scopeInventory, gitIgnored, inputBudget: inputBudgetRecord } = await readTree(root, { ...opts, onlyCode }));
    if (inputBudgetRecord && inputBudgetRecord.skippedFiles) completeScan = false;
  }

  // Haskell/Nix sources under a default-ignored directory (tests, specs, mocks, bin, build, dist, vendor) are not
  // scanned, exactly as for every other language. That policy is kept, but it is never silent: the files it kept
  // out are listed and reach scan health as a stated limitation.
  let policyExcluded = [];
  if (!opts.fileContents && Object.keys(fileContents).some(isLanguageSource)) {
    try { policyExcluded = await languageFilesIgnoredByPolicy(root, fileContents, depFileContents); } catch { policyExcluded = []; }
  }

  // Feat-10: incremental mode — restrict the scan to files changed since a git ref
  if (opts.changedSince) {
    const changed = preChanged !== undefined ? preChanged : changedSince(root, opts.changedSince);
    if (changed) {
      const keep = new Set(changed);
      // Haskell and Nix results depend on more than the file that changed: a module that imports a changed module
      // may now be (or stop being) vulnerable, an effective NixOS value is decided by the modules it imports, and a
      // lock file, Cabal flags or an explicit export can change every file's verdict. So the scan set is the changed
      // files, everything that transitively imports one (all language sources for a manifest change), and the import
      // closure of those as context. A deleted language file or manifest widens to every language source, because
      // its importers can no longer be found from the tree on disk.
      const langSources = Object.keys(fileContents).filter(isLanguageSource);
      if (langSources.length) {
        const deletedLang = [...changed].some((c) => (isLanguageSource(c) || isLanguageManifest(c)) && !(c in fileContents) && !(c in depFileContents));
        const impacted = deletedLang ? langSources : impactedFiles(fileContents, depFileContents, [...changed]);
        const { graph } = buildImportGraph(fileContents);
        for (const f of impacted) { keep.add(f); for (const d of importClosure(graph, f).files) keep.add(d); }
      }
      const filtered = {};
      for (const f of Object.keys(fileContents)) {
        if (keep.has(f)) filtered[f] = fileContents[f];
      }
      fileContents = filtered;
      // Only when the filter actually applied. A `changedSince` that resolved
      // to null (not a git repo / bad ref) is warned about below and scans the
      // whole tree, which IS complete.
      completeScan = false;
    } else if (opts.onProgress) {
      opts.onProgress({ phase: 'warning', file: 'changedSince ignored: not a git repo or invalid ref', current: 0, total: 0 });
    }
  }

  // R8: `resume` is opt-in. Left undefined here, runFullScan falls back to the
  // AGENTIC_SECURITY_RESUME=1 env var, which is off by default.
  const scan = await runFullScan({ fileContents, depFileContents, scanRoot: root, resume: opts.resume, deep: opts.deep, deepInCi: opts.deepInCi, completeScan, policyExcluded, sizeSkipped, inputBudget: inputBudgetRecord, haskellSourceMap: loadHaskellSourceMap(opts.haskellSourceMap, root), gitScope: !!scopeInventory }, opts.onProgress || (()=>{}));
  // Premortem 2R4.2: stamp ruleset version + source on the scan result, and
  // notify if the operator pinned a different version than what's installed.
  try { stampScan(root, scan); } catch {}
  // What the default walk left out because Git ignores it: counts are exact, the paths a sample.
  if (gitIgnored) scan.gitIgnored = gitIgnored;
  // What the input budget admitted and, when it bit, what it left unread (review M01).
  if (inputBudgetRecord) scan.inputBudget = inputBudgetRecord;
  // FR 01: additive scope record (never replaces an existing field). Skipped paths are
  // capped; the counts are exact.
  if (scopeInventory) {
    const reasons = {};
    for (const x of scopeInventory.skipped) reasons[x.reason] = (reasons[x.reason] || 0) + 1;
    scan.scope = {
      schema: 1,
      policy: scopeInventory.policy,
      includedCount: scopeInventory.included.length,
      // The included list itself lets a later comparison tell "no longer reported because it was fixed" from "no longer reported
      // because a narrower scan did not look". Kept only when small enough not to bloat the record.
      ...(scopeInventory.included.length <= 5000 ? { included: scopeInventory.included } : { includedOmitted: true }),
      // Threat-model FR-01.1: the digest covers every decision before the caps below; the lists are samples, the counts are exact.
      inventoryDigest: scopeInventory.digest,
      skippedCount: scopeInventory.skipped.length,
      skippedByReason: reasons,
      skippedSampled: scopeInventory.skipped.length > 500,
      skipped: scopeInventory.skipped.slice(0, 500),
      overrides: scopeInventory.overrides,
      coverageConditions: scopeInventory.skipped.filter((x) => x.coverageCondition).slice(0, 100),
      // eligibility is not analysis: how many eligible files were actually read, and how many were too large to read
      read: { files: Object.keys(fileContents || {}).length + Object.keys(depFileContents || {}).length, oversize: Array.isArray(sizeSkipped) ? sizeSkipped.length : 0 },
    };
  }
  // FR 10: additive evidence contract. Finding records carry the source hash and span; the scan record ties the run to a commit,
  // dirty-file digests, the ignore-policy digest and the invocation. Neither replaces an existing field.
  try { annotateFindingRecords(scan.findings, fileContents, { engineVersion: SCANNER_VERSION }); } catch {}
  try { scan.scanRecord = buildScanRecord({ root, scan, meta: { mode: opts.changedSince ? 'incremental' : 'full', durationMs: Date.now() - t0 }, argv: opts.invocation || [], engineVersion: SCANNER_VERSION }); } catch {}
  // Append snapshot to history for /security-trend (non-blocking, never throws)
  try { appendScanSnapshot(scan, root); } catch {}
  return {
    scan,
    meta: { scanId: cryptoUUID(), startedAt, durationMs: Date.now() - t0, root, mode: opts.changedSince ? 'incremental' : 'full' },
  };
}

export const scanPath = runScan;

function cryptoUUID(){
  return globalThis.crypto?.randomUUID?.() || `scan-${Date.now().toString(36)}`;
}
