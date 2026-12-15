// AST-backed Python parser — drop-in replacement for parser-py.js.
//
// Shells to `scanner/src/ir/parser-py.helper.py` which uses Python's stdlib
// `ast` module (zero external dependencies, ships with Python 3.8+) to
// produce the same IR shape parser-py.js emits, but computed from a real
// parser rather than a regex-balanced indentation walker.
//
// What this fixes (gaps in the regex parser, by its own admission):
//   - Comprehensions, decorators, match statements, async/await, lambda
//     bodies — all dropped by the regex parser; the AST parser preserves
//     the function records even when the body has constructs we don't
//     fully lower yet.
//   - `def f(x=Foo(1, 2))` and `db.execute(sanitize(x))` — nested parens
//     that the regex parser's call regex rejected.
//   - Walrus `:=`, type hints (`def f(x: List[int]) -> Dict`), PEP-695
//     generics — recognized cleanly by the real parser.
//
// Cost / fallback:
//   - One python3 subprocess per `runScan` (batched: ALL .py files sent in
//     one stdin payload). Not one process per file.
//   - When python3 isn't on PATH, or is too old (< 3.8), or the helper
//     fails — caller falls back to the regex parser (parser-py.js).
//   - Capability probe is cached for the process; we don't re-spawn
//     python3 every scan.
//
// Toggle:
//   AGENTIC_SECURITY_PY_PARSER=cst   → force this path (error if unavailable)
//   AGENTIC_SECURITY_PY_PARSER=regex → force the legacy regex parser
//   AGENTIC_SECURITY_PY_PARSER=auto  → try CST, fall back silently (default)

import * as cp from 'node:child_process';
import * as path from 'node:path';
import * as fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { callSitesFromCfg } from './call-sites.js';
import { sourceAssetPath } from '../shared/source-asset.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
// In the built bundle this module's directory is `dist/`, where no `.py` file is copied: every published scan used to miss the
// helper and fall back to the regex parser (the source tree, which the benches run, was unaffected). See shared/source-asset.js.
const HELPER_PATH = sourceAssetPath(HERE, 'ir/parser-py.helper.py');

// Capability probe — cached per-process. Returns:
//   { ok: true, python: '/usr/bin/python3', version: '3.12.2' }   on success
//   { ok: false, reason: '...' }                                   on failure
let _capability = null;

// Degradation record (BLOCKER 1 — corpus-gate flakiness).
//
// A CST→regex fallback is invisible to callers but silently removes Python
// interprocedural analysis for that run (`parser-py.js` emits no `fn.calls`
// — see ./CLAUDE.md). That turned a loaded machine into a phantom detection
// regression in the CVE-replay gate. Callers that care (the corpus runner)
// reset this before a scan and check it after, so a degraded parser is
// reported as an ENVIRONMENT error rather than scored as a false negative.
let _degradation = null;
export function noteParserDegradation(reason) { if (!_degradation) _degradation = reason; }
export function pythonParserDegradation() { return _degradation; }
export function resetPythonParserDegradation() { _degradation = null; }

// Probe timeout. 1500 ms was too tight: on a machine still busy from a prior
// test run, `python3 --version` genuinely took >1.5 s, the probe failed, and
// because the result is cached process-wide EVERY later scan in that process
// silently used the regex parser. Timeouts are also no longer cached (see
// below), so a transient spike can't poison the whole process.
const PROBE_TIMEOUT_MS = Number(process.env.AGENTIC_SECURITY_PY_PROBE_TIMEOUT_MS || 5000);

export function probePythonAvailable() {
  if (_capability) return _capability;
  let sawTimeout = false;
  // Try the canonical names in order. macOS / most Linux have python3;
  // some Linuxes only have python. We don't accept python2 (no f-strings).
  for (const bin of ['python3', 'python']) {
    let r;
    try {
      r = cp.spawnSync(bin, ['--version'], { encoding: 'utf8', timeout: PROBE_TIMEOUT_MS });
    } catch { continue; }
    // spawnSync sets .error (ETIMEDOUT) and a null status when the timeout
    // fires. That is a load symptom, not "python is missing" — don't cache it.
    if (r.error && (r.error.code === 'ETIMEDOUT' || r.signal)) { sawTimeout = true; continue; }
    if (r.status !== 0) continue;
    // Output format: "Python 3.12.2" (or 2.x — reject those).
    const m = /Python\s+(\d+)\.(\d+)\.(\d+)/.exec(r.stdout || r.stderr || '');
    if (!m) continue;
    const major = parseInt(m[1], 10);
    const minor = parseInt(m[2], 10);
    if (major < 3 || (major === 3 && minor < 8)) continue;
    _capability = { ok: true, python: bin, version: `${m[1]}.${m[2]}.${m[3]}` };
    return _capability;
  }
  if (sawTimeout) {
    // Uncached: the next call re-probes once the machine is less busy.
    return { ok: false, reason: 'probe-timeout', transient: true };
  }
  _capability = { ok: false, reason: 'no-python3-on-path' };
  return _capability;
}

// Single-file shim that matches parser-py.js's signature exactly.
//
// Internally we DON'T spawn a subprocess per file — that would be slow.
// Callers should use parsePythonFilesBatch() to amortize the spawn cost.
// This single-file form is kept for the test harness and for any caller
// that passes one file at a time.
export function parsePythonFile(file, raw) {
  if (!file || !raw || typeof raw !== 'string') return null;
  if (!/\.py$/i.test(file)) return null;
  if (raw.length > 1_000_000) return null;
  const cap = probePythonAvailable();
  if (!cap.ok) return null;
  const out = parsePythonFilesBatch([{ file, content: raw }]);
  if (!out || !out.length) return null;
  return out[0];
}

// Batch entry point. Pass [{file, content}, ...]; receive [{file, functions[], topLevel}, ...].
// Returns null on capability / subprocess failure — caller is expected to
// fall back to the regex parser.
export function parsePythonFilesBatch(entries) {
  if (!Array.isArray(entries) || entries.length === 0) return [];
  const cap = probePythonAvailable();
  if (!cap.ok) { noteParserDegradation(`python-unavailable:${cap.reason}`); return null; }
  if (!fs.existsSync(HELPER_PATH)) { noteParserDegradation('helper-script-missing'); return null; }
  const filtered = entries.filter(e =>
    e && typeof e.file === 'string' && /\.py$/i.test(e.file) &&
    typeof e.content === 'string' && e.content.length <= 1_000_000
  );
  if (filtered.length === 0) return [];
  // Review M07: one helper process per byte-bounded batch, not one for the whole project. The helper holds its whole input, every
  // AST it builds and its whole output at once, and the parent holds the payload, the captured output and the parsed result, so
  // a single batch grows with the project. Node ids carry a per-batch prefix (they restart in each process). Any failed batch
  // falls back to the regex parser for the whole project, as one failed batch did before, and is recorded.
  const mb = Number(process.env.AGENTIC_SECURITY_PY_BATCH_MB);
  const batchChars = Math.max(1, Math.floor((Number.isFinite(mb) && mb > 0 ? mb : 16) * 1048576));
  const batches = [];
  let cur = [], curChars = 0;
  for (const e of filtered) {
    if (cur.length && curChars + e.content.length > batchChars) { batches.push(cur); cur = []; curChars = 0; }
    cur.push(e); curChars += e.content.length;
  }
  if (cur.length) batches.push(cur);
  const all = [];
  for (let b = 0; b < batches.length; b++) {
    const one = _parseBatch(cap, batches[b], batches.length === 1 ? '' : `b${b}_`);
    if (!one) return null;
    for (const x of one) all.push(x);
  }
  return _annotateCalls(all);
}

function _parseBatch(cap, filtered, idPrefix) {
  let payload;
  try { payload = JSON.stringify(idPrefix ? { files: filtered, idPrefix } : filtered); }
  catch { noteParserDegradation('payload-serialize-failed'); return null; }
  let r;
  try {
    r = cp.spawnSync(cap.python, [HELPER_PATH], {
      input: payload,
      encoding: 'utf8',
      // 30 s for a whole batch. The helper processes files in a simple
      // linear loop; single-digit seconds is plenty on a 100-file repo, but
      // the budget has to survive a machine that is busy with something else
      // (this was one half of the corpus-gate flakiness — a loaded box blew
      // the old 10 s budget and silently dropped to the regex parser).
      // Tunable for constrained runners.
      timeout: Number(process.env.AGENTIC_SECURITY_PY_BATCH_TIMEOUT_MS || 30_000),
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch (e) {
    if (process.env.AGENTIC_SECURITY_PY_PARSER_DEBUG === '1') {
      process.stderr.write(`parser-py-cst: spawn failed — ${e.message}\n`);
    }
    noteParserDegradation(`helper-spawn-failed:${e.message}`);
    return null;
  }
  if (r.status !== 0 || !r.stdout) {
    if (process.env.AGENTIC_SECURITY_PY_PARSER_DEBUG === '1') {
      process.stderr.write(`parser-py-cst: helper exit=${r.status} stderr=${r.stderr || ''}\n`);
    }
    noteParserDegradation(r.error && (r.error.code === 'ETIMEDOUT' || r.signal)
      ? 'helper-batch-timeout' : `helper-exit-${r.status}`);
    return null;
  }
  let out;
  try { out = JSON.parse(r.stdout); }
  catch (e) {
    if (process.env.AGENTIC_SECURITY_PY_PARSER_DEBUG === '1') {
      process.stderr.write(`parser-py-cst: helper output not JSON — ${e.message}\n`);
    }
    noteParserDegradation('helper-output-not-json');
    return null;
  }
  return out;
}

// Populate `fn.calls` (post-parse, from the CFG) on every function of every
// file entry the helper returned. Done here rather than in the helper
// itself. Uses the shared `callSitesFromCfg` (./call-sites.js) — this used
// to be a second, drifted copy of that walker; folded into the shared module
// (which gained `elements`/`props` traversal to match) once the two were
// verified to produce identical output for Python.
function _annotateCalls(entries) {
  if (!Array.isArray(entries)) return entries;
  for (const entry of entries) {
    if (!entry || !Array.isArray(entry.functions)) continue;
    for (const fn of entry.functions) {
      if (fn && fn.cfg) fn.calls = callSitesFromCfg(fn.cfg);
    }
  }
  return entries;
}

// Reset the cache — for tests.
export function _resetCapabilityCacheForTests() { _capability = null; }
