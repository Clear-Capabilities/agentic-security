// Deterministic mode + rule version lockfile.
//
// `--deterministic` makes scan output byte-stable for the same input:
//   - stable-sorts every findings array by (file, line, vuln, id)
//   - strips timing/scanId variance from meta
//   - sets AGENTIC_SECURITY_DETERMINISTIC=1 so other modules (network calls,
//     KEV cache invalidation, EPSS fetches, blast-radius timestamps) can opt
//     into deterministic behavior
//
// `agentic-security rules lock` writes .agentic-security/rules.lock.json
// pinning the active rule-pack hash + scanner version. Subsequent scans with
// `--deterministic` verify the lock matches before running.

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { PACKS } from './rule-packs.js';

import { stateDir, statePath } from './state-dir.js';
export const SCANNER_VERSION = '0.39.2';
const LOCK_FILE = 'rules.lock.json';

// Hash the union of pack CWE sets — stable across runs as long as PACKS is unchanged.
export function computeRulePackHash() {
  const sorted = Object.entries(PACKS)
    .map(([name, p]) => [name, [...p.cwes].sort()])
    .sort(([a], [b]) => a.localeCompare(b));
  return crypto.createHash('sha256').update(JSON.stringify(sorted)).digest('hex').slice(0, 16);
}

export function buildLockfile() {
  return {
    schema: 1,
    scannerVersion: SCANNER_VERSION,
    rulePackHash: computeRulePackHash(),
    rulePacks: Object.fromEntries(
      Object.entries(PACKS).map(([n, p]) => [n, { cweCount: p.cwes.length }])
    ),
    generatedAt: new Date().toISOString(),
  };
}

export function writeLockfile(scanRoot) {
  const dir = stateDir(scanRoot);
  fs.mkdirSync(dir, { recursive: true });
  const fp = path.join(dir, LOCK_FILE);
  const lock = buildLockfile();
  fs.writeFileSync(fp, JSON.stringify(lock, null, 2));
  return { path: fp, lock };
}

export function readLockfile(scanRoot) {
  const fp = statePath(scanRoot, LOCK_FILE);
  if (!fs.existsSync(fp)) return null;
  try { return JSON.parse(fs.readFileSync(fp, 'utf8')); } catch { return null; }
}

// Verify the current engine matches a previously-written lockfile.
// Returns { ok, mismatches: [...] }.
export function verifyLockfile(scanRoot) {
  const lock = readLockfile(scanRoot);
  if (!lock) return { ok: false, mismatches: ['no lockfile present'] };
  const mismatches = [];
  if (lock.scannerVersion !== SCANNER_VERSION) {
    mismatches.push(`scanner version: lock=${lock.scannerVersion} current=${SCANNER_VERSION}`);
  }
  const currentHash = computeRulePackHash();
  if (lock.rulePackHash !== currentHash) {
    mismatches.push(`rule-pack hash: lock=${lock.rulePackHash} current=${currentHash}`);
  }
  return { ok: mismatches.length === 0, mismatches };
}

// Stable-sort all findings arrays in a scan in place. Stable across runs.
function sortFn(a, b) {
  const af = (a.file || ''), bf = (b.file || '');
  if (af !== bf) return af.localeCompare(bf);
  const al = a.line || 0, bl = b.line || 0;
  if (al !== bl) return al - bl;
  const av = (a.vuln || a.title || ''), bv = (b.vuln || b.title || '');
  if (av !== bv) return av.localeCompare(bv);
  return String(a.id || '').localeCompare(String(b.id || ''));
}

export function makeDeterministic(scan, meta) {
  // Assurance-hardening PRD FR-104: scan.findings is now frozen by
  // engine.js after finalization (no producer may append past that point).
  // Object.prototype.sort() mutates in place and throws a TypeError on a
  // frozen array — replace with a new sorted array and reassign rather than
  // sorting the existing one. `scan` itself (the object holding the
  // reference) is not frozen, only the array was, so this reassignment is
  // legal and produces byte-identical output to the old in-place sort.
  for (const k of ['findings', 'secrets', 'logicVulns', 'supplyChain']) {
    if (Array.isArray(scan[k])) scan[k] = [...scan[k]].sort(sortFn);
  }
  // Measured times are not a property of the code: the deep-analysis record keeps its counts, limits and stop reason, and its
  // elapsed times are set to zero so two runs over the same tree are byte-identical.
  const budget = scan?.scanHealth?.deepAnalysis?.budget;
  if (budget && typeof budget === 'object') {
    for (const k of ['elapsedMs', 'programModelMs', 'cancellationDelayMs', 'cleanupMs']) if (typeof budget[k] === 'number') budget[k] = 0;
    if (Array.isArray(budget.phases)) budget.phases = budget.phases.map((ph) => ({ ...ph, ms: 0 }));
  }
  if (meta) {
    meta.scanId = 'deterministic';
    meta.startedAt = '1970-01-01T00:00:00.000Z';
    meta.durationMs = 0;
    meta.deterministic = true;
  }
  return { scan, meta };
}

export function isDeterministic() {
  return process.env.AGENTIC_SECURITY_DETERMINISTIC === '1';
}
