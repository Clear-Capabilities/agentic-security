// Compiler evidence for the Haskell call graph (review item 6). The static resolver in `haskell-ir.js` leaves some calls `unknown`: a
// name two modules both satisfy behind an undecided CPP conditional (`ambiguous-import`), a name nothing in the analysed files defines,
// a name a splice brought into scope. GHC resolved every one of them when the project was built, and with `-fwrite-ide-info` it wrote
// the answer into `.hie` files. `scripts/hie-export/build.mjs` (an operator step, run on a project that is already built; nothing here
// runs GHC or a build) turns those into `hie-export.json`; this module loads it for one scan and answers "which project function does
// the call to `name` on line `L` of `file` reach".
//
// Rules:
//   - The export is validated by the same importer the context-intelligence graph uses (`loadHieMetadata`): schema, compiler and tool
//     named, every described file's SHA-256 equal to the file being scanned, paths inside the root. Any failure means no evidence,
//     reported with its reason; the analysis is then exactly the static one.
//   - A reference is an answer only when the cited line of the scanned file contains the name, and every reference to that name on that
//     line names the same target. It is used only where the static resolver said `unknown`; a resolved call is never re-decided.
//   - A library answer names the module that DEFINES the function; it is mapped to the module the model registry knows it by
//     (`catalogModuleFor`: the defining module if modelled, else exactly one modelled module of the same package). A class-method call
//     the static dispatch left with several candidate instances is resolved when the compiler's dictionary names exactly one of them.
//   - The evidence belongs to the scan (an AsyncLocalStorage scope set by `engine.js`), so every Haskell pass of one scan sees the same
//     answers, and the IR cache key carries the export's hash.
import { AsyncLocalStorage } from 'node:async_hooks';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { loadHieMetadata } from '../context-intelligence/adapters/haskell-hie.js';
import { statePath } from '../posture/state-dir.js';

const store = new AsyncLocalStorage();

/** Run `fn` in a scope that can hold one scan's evidence (set later with `setScanHaskellEvidence`). */
export function withHaskellEvidenceScope(fn) { return store.run({ evidence: null }, fn); }

export function setScanHaskellEvidence(evidence) { const s = store.getStore(); if (s) s.evidence = evidence; }

/** The current scan's evidence, or null (no scope, no export, or a rejected export). */
export function currentHaskellEvidence() { const s = store.getStore(); return s && s.evidence && s.evidence.status === 'ok' ? s.evidence : null; }

/** The current scan's evidence status for scan health, or null outside a scan. */
export function currentHaskellEvidenceStatus() { const s = store.getStore(); return s && s.evidence ? s.evidence.summary() : null; }

/**
 * Load the export for a scan. `dir` is repository-relative (`AGENTIC_SECURITY_HASKELL_HIE_DIR`, default the state directory's `hie`).
 * Returns an evidence object whose `status` is `ok`, `off` (no Haskell, no export) or `degraded` (an export that failed validation).
 */
export function loadHaskellEvidence(scanRoot, fileContents, { dir = process.env.AGENTIC_SECURITY_HASKELL_HIE_DIR || null } = {}) {
  const hs = Object.keys(fileContents || {}).filter((f) => /\.l?hs$/i.test(f));
  const counters = { resolvedCalls: 0, resolvedLibraryCalls: 0, resolvedInstanceCalls: 0 };
  const make = (status, reason, extra = {}) => ({ status, reason: reason || null, ...extra, counters, summary() { return { status, ...(reason ? { reason } : {}), ...(extra.files ? { files: extra.files, references: extra.references, compiler: extra.compiler } : {}), resolvedCalls: counters.resolvedCalls, resolvedLibraryCalls: counters.resolvedLibraryCalls, resolvedInstanceCalls: counters.resolvedInstanceCalls }; } });
  if (!scanRoot || !hs.length) return make('off', hs.length ? 'no-scan-root' : null);
  if (process.env.AGENTIC_SECURITY_HASKELL_HIE === '0') return make('off', 'turned off (AGENTIC_SECURITY_HASKELL_HIE=0)');
  let rootReal;
  try { rootReal = fs.realpathSync.native(scanRoot); } catch { return make('off', 'no-scan-root'); }
  // The default is the state directory's `hie` (where scripts/hie-export writes), named through the state-dir seam.
  if (!dir) dir = path.relative(rootReal, statePath(rootReal, 'hie')).split(path.sep).join('/');
  const meta = loadHieMetadata(rootReal, dir, { fileContents });
  if (meta.status !== 'ok') return make(meta.reason === 'export-not-found' ? 'off' : 'degraded', meta.reason === 'export-not-found' ? 'no export (build one with scripts/hie-export/build.mjs)' : `${meta.reason}${meta.detail ? `: ${meta.detail}` : ''}`);
  const byLine = new Map();
  for (const r of meta.sites || []) {
    if (typeof fileContents[r.file] !== 'string') continue;
    const key = `${r.file}\0${r.line}`;
    if (!byLine.has(key)) byLine.set(key, []);
    byLine.get(key).push({ to: r.to, toFile: r.toFile, unit: r.unit || null });
  }
  const byInstLine = new Map();
  for (const i of meta.instances || []) {
    if (typeof fileContents[i.file] !== 'string') continue;
    const key = `${i.file}\0${i.line}`;
    if (!byInstLine.has(key)) byInstLine.set(key, []);
    byInstLine.get(key).push(i);
  }
  const lines = new Map();
  const lineOf = (file, n) => {
    if (!lines.has(file)) lines.set(file, String(fileContents[file]).split('\n'));
    return lines.get(file)[n - 1];
  };
  const ev = make('ok', null, { files: meta.declarations.length ? new Set(meta.declarations.map((d) => d.file)).size : 0, references: byLine.size, compiler: meta.compiler });
  /**
   * The one target of every reference to `name` on `line` of `file`, `{ module, name, toFile }`, or null (no reference, several
   * targets, a line that does not contain the name).
   */
  ev.targetAt = (file, line, name) => {
    const hits = (byLine.get(`${file}\0${line}`) || []).filter((h) => h.to.slice(h.to.lastIndexOf('.') + 1) === name);
    if (!hits.length) return null;
    const targets = new Set(hits.map((h) => `${h.to}\0${h.toFile || ''}`));
    if (targets.size !== 1) return null;
    const text = lineOf(file, line);
    if (typeof text !== 'string' || !text.includes(name)) return null;
    const to = hits[0].to;
    return { module: to.slice(0, to.lastIndexOf('.')), name, toFile: hits[0].toFile };
  };
  /**
   * The library function a call of `name` on `line` of `file` reaches, `{ module, name, unit }`, or null: every reference to the name on
   * the line must name one target that is not a project file, and the line must contain the name. `module` is the DEFINING module.
   */
  ev.libraryAt = (file, line, name) => {
    const hits = (byLine.get(`${file}\0${line}`) || []).filter((h) => h.to.slice(h.to.lastIndexOf('.') + 1) === name);
    if (!hits.length || hits.some((h) => h.toFile)) return null;
    const targets = new Set(hits.map((h) => `${h.to}\0${h.unit || ''}`));
    if (targets.size !== 1) return null;
    const text = lineOf(file, line);
    if (typeof text !== 'string' || !text.includes(name)) return null;
    const to = hits[0].to;
    return { module: to.slice(0, to.lastIndexOf('.')), name, unit: hits[0].unit || null };
  };
  /**
   * The instance declarations (`{ file, line }` of each instance head) the compiler built the dictionaries of the uses of class method
   * `method` on `line` of `file` from. Empty when the export records none. The caller decides whether the set is one instance.
   */
  ev.instancesAt = (file, line, method) => {
    const out = new Map();
    for (const i of byInstLine.get(`${file}\0${line}`) || []) {
      if (i.method.slice(i.method.lastIndexOf('.') + 1) !== method) continue;
      out.set(`${i.instFile}\0${i.instLine}`, { file: i.instFile, line: i.instLine });
    }
    return [...out.values()];
  };
  ev.key = `${meta.exportHash}:${meta.sitesHash}`;
  return ev;
}
