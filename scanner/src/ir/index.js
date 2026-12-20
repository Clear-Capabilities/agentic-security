// IR entry point.
//
// Build per-file IR for every JS/TS/Python/Java file in a project, then
// build the cross-file call graph on top.

import { buildHaskellIR } from '../language/haskell-ir.js';
import { parseJsFile } from './parser-js.js';
import { parseCSharpFile } from './parser-cs.js';
import { parseKotlinFile } from './parser-kt.js';
import { parsePythonFile as parsePythonFileRegex } from './parser-py.js';
import { canonicalizePythonModuleAliases, canonicalizeRequestTypedParams, canonicalizeCheckerRequestParams, canonicalizeRegisteredHandlers, pythonProjectModules } from './py-module-aliases.js';
import { typeScriptRequestParams } from './ts-checker.js';
import v8 from 'node:v8';
import {
  parsePythonFile as parsePythonFileCst,
  parsePythonFilesBatch as parsePythonFilesBatchCst,
  probePythonAvailable,
  noteParserDegradation,
  pythonParserDegradation,
  resetPythonParserDegradation,
} from './parser-py-cst.js';
import { parseJavaFile } from './parser-java.js';
import { parseGoFile } from './parser-go.js';
import { parsePhpFile } from './parser-php.js';
import { mergePhpIncludes } from './php-include-merge.js';
import { parseRubyFile } from './parser-rb.js';
import { parseRustFile } from './parser-rust.js';
import { parseCppFile, cppExtRe } from './parser-cpp.js';
import { buildCallGraph } from './callgraph.js';
import { buildClassHierarchy } from './class-hierarchy.js';
import { computeSSA, isSSAEnabled } from './ssa.js';

// ── per-file parse-failure observability ────────────────────────────────────
// Both dispatch loops below wrap every language's parser in a bare try/catch
// so one pathological file cannot abort IR construction for the whole project
// (the load-bearing case: a RangeError out of parser-cs.js on real Godot C#
// sources). Bare, that makes a SYSTEMATIC parser failure indistinguishable
// from "this language isn't present in the tree" — coverage just reads 0.
//
// So the failures are counted, and are printed on stderr when
// AGENTIC_SECURITY_IR_PARSE_DEBUG=1, following the precedent set by
// parser-py-cst.js's AGENTIC_SECURITY_PY_PARSER_DEBUG and
// sast/cpp-dataflow.js's `_parseErrorCount`. The counter is cumulative for
// the process and readable via `irParseFailures()`.
const _parseFailures = { count: 0, byLanguage: Object.create(null), firstError: null };

function _langOf(file) {
  const m = /\.([A-Za-z0-9+]+)$/.exec(String(file || ''));
  return m ? m[1].toLowerCase() : 'unknown';
}

// Exported under a `_`-prefixed name for tests: every parser in the tree is
// hardened enough that synthesising a real throw from outside is unreliable,
// so the counter/stderr behaviour is asserted directly against this helper
// (the two catch sites below are its only production callers).
export function _noteParseFailure(file, err) {
  const lang = _langOf(file);
  _parseFailures.count++;
  _parseFailures.byLanguage[lang] = (_parseFailures.byLanguage[lang] || 0) + 1;
  const msg = String((err && (err.message || err)) || 'unknown error');
  if (!_parseFailures.firstError) _parseFailures.firstError = { file, message: msg };
  if (process.env.AGENTIC_SECURITY_IR_PARSE_DEBUG === '1') {
    process.stderr.write(
      `[ir] parse failed (${lang}): ${file}: ${(err && err.name) || 'Error'}: ${msg.split('\n')[0]}\n`,
    );
  }
}

// Cumulative per-process view of files whose parser threw. Exported so a
// caller (bench harness, ir-stats sidecar, a future telemetry surface) can
// tell "no findings because the language is absent" apart from "no findings
// because every file of that language failed to parse".
export function irParseFailures() {
  return {
    count: _parseFailures.count,
    byLanguage: { ..._parseFailures.byLanguage },
    firstError: _parseFailures.firstError ? { ..._parseFailures.firstError } : null,
  };
}

// Test-only reset so a counter assertion doesn't inherit another test's state.
export function _resetIrParseFailures() {
  _parseFailures.count = 0;
  _parseFailures.byLanguage = Object.create(null);
  _parseFailures.firstError = null;
}

// Pick the Python parser based on env + capability probe.
//   AGENTIC_SECURITY_PY_PARSER=cst   — force AST parser; error if unavailable
//   AGENTIC_SECURITY_PY_PARSER=regex — force the legacy regex parser
//   AGENTIC_SECURITY_PY_PARSER=auto (default) — try CST, fall back silently
//
// The default is `auto` for one minor release so we can validate the CST
// path in real-world deployments without regressing customers who don't
// have python3 on PATH. Flip the default to `cst` once the equivalence
// corpus has run clean for two consecutive releases.
function _chooseParser() {
  const choice = (process.env.AGENTIC_SECURITY_PY_PARSER || 'auto').toLowerCase();
  // Explicitly forced regex is still a loss of `fn.calls` (no interprocedural
  // Python taint). Record it so a caller that REQUIRES the CST path — the
  // CVE-replay corpus gate — reports an environment error instead of scoring
  // the resulting miss as a detection regression.
  if (choice === 'regex') { noteParserDegradation('forced-regex-parser'); return { parser: 'regex' }; }
  if (choice === 'cst') {
    const cap = probePythonAvailable();
    if (!cap.ok) {
      throw new Error(`AGENTIC_SECURITY_PY_PARSER=cst but Python is unavailable: ${cap.reason}`);
    }
    return { parser: 'cst' };
  }
  // auto: prefer cst when capability is present. A regex selection here is a
  // DEGRADATION, not a neutral choice — the regex parser emits no `fn.calls`,
  // so Python loses interprocedural taint for this run. Record it so callers
  // that require the CST path (the CVE-replay corpus gate) can distinguish an
  // environment failure from a detection regression.
  const cap = probePythonAvailable();
  if (!cap.ok) { noteParserDegradation(`python-unavailable:${cap.reason}`); return { parser: 'regex' }; }
  return { parser: 'cst' };
}

function _parsePythonFiles(pyEntries) {
  // Module aliases (`import requests as r`) are rewritten to the module name whichever parser produced the IR (py-module-aliases.js).
  // Aliased from-imports of a library are read through to the member they name; the project's own modules are left to the resolver.
  const contentOf = new Map(pyEntries.map((e) => [e.file, e.content]));
  const projectModules = pythonProjectModules(pyEntries.map((e) => e.file));
  return _parsePythonFilesRaw(pyEntries).map((ir) => (ir && contentOf.has(ir.file) ? canonicalizePythonModuleAliases(ir, contentOf.get(ir.file), { projectModules }) : ir));
}

function _parsePythonFilesRaw(pyEntries) {
  // pyEntries: [{ file, content }, ...]
  const choice = _chooseParser();
  if (choice.parser === 'cst') {
    const batch = parsePythonFilesBatchCst(pyEntries);
    if (batch !== null) return batch;
    // Silent fall-through to regex when the CST path failed mid-run (e.g.
    // helper crashed). Operators see this in stderr when debugging is on.
    if (process.env.AGENTIC_SECURITY_PY_PARSER_DEBUG === '1') {
      process.stderr.write('parser-py-cst: batch failed; falling back to regex parser\n');
    }
    noteParserDegradation('batch-fallback-to-regex');
  }
  // Regex per-file parse — matches the old behavior exactly.
  return pyEntries.map(({ file, content }) => parsePythonFileRegex(file, content)).filter(Boolean);
}

// JavaScript / TypeScript parse through the optional cross-scan IR cache (dataflow/ir-cache.js): an unchanged
// file is read back with fresh node ids instead of parsed again, and a new parse is stored. `irCache` is an
// injected object ({load, store}); with none, this is exactly parseJsFile.
function parseJsCached(file, code, irCache) {
  if (!irCache) return parseJsFile(file, code);
  const hit = irCache.load(file, code);
  if (hit) return hit;
  const ir = parseJsFile(file, code);
  if (ir) irCache.store(file, code, ir);
  return ir;
}

// Synchronous default — JS/TS + Python only. Engine.js calls this directly.
// Java IR requires async import of java-parser; callers who want it can use
// buildProjectIRAsync instead.
// Django: the text captures of a urls.py route (`path("a/<name>/", views.v)`, parser-py.helper.py's `urlCaptures`) become the
// `py:django-url-capture` annotation on the matching parameters of the view function. The view is found by name in the module the
// route names (`views` is `views.py` beside the urls file, or any file of that name when there is exactly one), or in the urls file
// itself and its directory for a bare name; two candidates refuse. Methods and numeric parameters are never marked.
export function linkDjangoUrlCaptures(perFile) {
  const dirOf = (f) => (f.includes('/') ? f.slice(0, f.lastIndexOf('/') + 1) : '');
  const baseOf = (f) => f.slice(f.lastIndexOf('/') + 1).replace(/\.py$/i, '');
  for (const [file, ir] of Object.entries(perFile || {})) {
    if (!ir || !Array.isArray(ir.urlCaptures) || !ir.urlCaptures.length) continue;
    const dir = dirOf(file);
    for (const cap of ir.urlCaptures) {
      if (!cap || typeof cap.view !== 'string' || !Array.isArray(cap.params)) continue;
      const near = [], far = [];
      for (const [f2, ir2] of Object.entries(perFile)) {
        if (!/\.py$/i.test(f2) || !ir2 || !Array.isArray(ir2.functions)) continue;
        const inModule = cap.module ? baseOf(f2) === cap.module : (f2 === file || dirOf(f2) === dir);
        if (!inModule) continue;
        for (const fn of ir2.functions) {
          if (fn.name !== cap.view || fn.className || !Array.isArray(fn.params)) continue;
          (dirOf(f2) === dir ? near : far).push(fn);
        }
      }
      const pick = near.length === 1 ? near[0] : (near.length === 0 && far.length === 1 ? far[0] : null);
      if (!pick) continue;
      for (const p of cap.params) {
        const idx = pick.params.indexOf(p);
        if (idx < 0) continue;
        const list = (pick.paramAnnotations ||= []);
        if (!list.some((a) => a && a.name === p && a.decorator === 'py:django-url-capture')) list.push({ index: idx, name: p, decorator: 'py:django-url-capture' });
      }
    }
  }
}

// Review M06: a budget on the IR while it is built. The IR (control-flow nodes, call graph, class information) was built for every
// file before the deep analysis applied any limit, so lowering the function limit did not bound it. Measured on this repository's
// own 16 MB of source: 297,292 nodes and about 1.1 KB of heap per node held. The default budget is half the heap at that rate;
// once a file takes the total past it, no further file gets IR. The files left out are counted and the deep analysis reports
// `ir-node-budget` as incomplete, so the scan is never read as complete. Haskell has its own per-file limits and is not counted.
//   AGENTIC_SECURITY_IR_MAX_NODES=<n>  the budget in nodes; 0 = none
const IR_BYTES_PER_NODE = 1100;
export function makeIrBudget(opts = {}, env = process.env, heapLimitBytes = v8.getHeapStatistics().heap_size_limit) {
  const raw = opts.irMaxNodes !== undefined ? opts.irMaxNodes : env.AGENTIC_SECURITY_IR_MAX_NODES;
  let max = Math.floor((heapLimitBytes * 0.5) / IR_BYTES_PER_NODE);
  if (raw !== undefined && String(raw).trim() !== '') { const n = Number(raw); if (Number.isFinite(n) && n >= 0) max = n === 0 ? Infinity : Math.floor(n); }
  const b = { max, nodes: 0, exhausted: false, skipped: 0, sample: [] };
  b.add = (ir) => { for (const fn of (ir && ir.functions) || []) { const ns = fn.cfg && fn.cfg.nodes; b.nodes += ns ? (typeof ns.size === 'number' ? ns.size : Object.keys(ns).length) : 0; } if (b.nodes >= b.max) b.exhausted = true; };
  b.skip = (file) => { b.skipped++; if (b.sample.length < 20) b.sample.push(file); };
  b.summary = () => ({ maxNodes: b.max, nodes: b.nodes, skippedFiles: b.skipped, sample: b.sample });
  return b;
}

// What the type checker did, for scan health: never the per-file facts.
function typeCheckerSummary(f) {
  if (!f) return { status: 'off' };
  const { byFile, unresolvedByFile, calleesByFile, covered, ...rest } = f;
  return byFile ? { ...rest, requestParams: [...byFile.values()].reduce((n, s) => n + s.size, 0) } : rest;
}

// The type checker's callee answers (ir/ts-checker.js `calleesByFile`) as IR function ids: `file -> "<line>:<name>" -> qid`. A
// declaration is matched to the IR function of its file that starts on one of its lines and carries its name (a class method's IR
// name may be qualified); no match, or more than one, is no answer.
function checkerCalleeQids(perFile, tsFacts) {
  if (!tsFacts || tsFacts.status !== 'ok' || !tsFacts.calleesByFile || !tsFacts.calleesByFile.size) return null;
  const memo = new Map();
  const qidOf = (t) => {
    const key = `${t.file}|${t.lines.join(',')}|${t.name}`;
    if (memo.has(key)) return memo.get(key);
    const fns = ((perFile[t.file] && perFile[t.file].functions) || []).filter((fn) => fn && t.lines.includes(fn.line)
      && (!t.name || fn.name === t.name || String(fn.name || '').endsWith('.' + t.name)));
    const q = fns.length === 1 ? fns[0].qid : null;
    memo.set(key, q);
    return q;
  };
  const out = new Map();
  for (const [file, m] of tsFacts.calleesByFile) {
    const per = new Map();
    for (const [k, t] of m) { if (!t) continue; const q = qidOf(t); if (q) per.set(k, q); }
    if (per.size) out.set(file, per);
  }
  return out.size ? out : null;
}

// Which parameters of a TypeScript file's functions are the framework request: the type checker's answer when it covered the file
// (ir/ts-checker.js), else the type-text rule.
function requestTyped(ir, file, tsFacts) {
  if (tsFacts && tsFacts.status === 'ok' && tsFacts.covered.has(file)) return canonicalizeCheckerRequestParams(ir, tsFacts.byFile.get(file), tsFacts.unresolvedByFile.get(file));
  return canonicalizeRequestTypedParams(ir);
}

export function buildProjectIR(fileContents, opts = {}) {
  const irBudget = makeIrBudget(opts);
  // Progress for the caller's status line (opts.onProgress, optional): building the program model is one long call, and the
  // steps before and after the per-file loop (type facts, the call graph) can each take as long as the loop itself.
  const _progress = opts && typeof opts.onProgress === 'function' ? opts.onProgress : null;
  const _step = (step, current = 0, total = 0) => { if (_progress) { try { _progress({ step, current, total }); } catch { /* a status line never fails the build */ } } };
  const _fileTotal = Object.keys(fileContents || {}).length; let _fileN = 0;
  _step('Reading type information');
  const tsFacts = opts && opts.typeChecker === false ? null : typeScriptRequestParams(fileContents, { root: opts && opts.root ? opts.root : null });
  const irCache = opts && opts.irCache ? opts.irCache : null;
  const perFile = {};
  const pyBatch = [];
  const hsFiles = {};
  for (const [file, code] of Object.entries(fileContents || {})) {
    _step('Parsing files', ++_fileN, _fileTotal);
    if (irBudget.exhausted && !/\.(?:hs|lhs)$/i.test(file)) { irBudget.skip(file); continue; }
    // Each branch is wrapped so one pathological file (e.g. a deeply nested
    // expression tree that blows the regex-parser's recursive descent, seen
    // in practice on real-world C# under Godot's proof-corpus run) can never
    // abort IR construction for the entire project. A single parser failure
    // degrades to "unparsed" for that file, exactly like a parser returning
    // null — it does not zero out every other language's coverage.
    try {
      if (/\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(file)) {
        const ir = parseJsCached(file, code, irCache);
        if (ir) perFile[file] = canonicalizeRegisteredHandlers(/\.tsx?$/i.test(file) ? requestTyped(ir, file, tsFacts) : ir, code);
      } else if (/\.hs$/i.test(file)) {
        hsFiles[file] = code;   // lowered together: Haskell resolution is whole-program (imports, re-exports)
      } else if (/\.py$/i.test(file)) {
        // Defer Python files to a single batched subprocess call.
        pyBatch.push({ file, content: code });
      } else if (/\.cs$/i.test(file)) {
        const ir = parseCSharpFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.kt$/i.test(file)) {
        const ir = parseKotlinFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.go$/i.test(file)) {
        const ir = parseGoFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.(?:php|phtml)$/i.test(file)) {
        const ir = parsePhpFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.rb$/i.test(file)) {
        const ir = parseRubyFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.rs$/i.test(file)) {
        const ir = parseRustFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (cppExtRe().test(file)) {
        const ir = parseCppFile(file, code);
        if (ir) perFile[file] = ir;
      }
    } catch (err) { _noteParseFailure(file, err); /* skip this file; never abort the batch */ }
    if (perFile[file]) irBudget.add(perFile[file]);
  }
  if (pyBatch.length && irBudget.exhausted) { for (const e of pyBatch) irBudget.skip(e.file); pyBatch.length = 0; }
  if (pyBatch.length) {
    _step(`Parsing ${pyBatch.length} Python ${pyBatch.length === 1 ? 'file' : 'files'}`);
    for (const ir of _parsePythonFiles(pyBatch)) {
      if (ir && ir.file) { perFile[ir.file] = ir; irBudget.add(ir); }
    }
  }
  // SARD_80_F1 W5.7 — merge PHP include/require targets' top-level
  // assignments into the includer's own scope before anything else touches
  // the CFGs (SSA numbering included), since PHP's `include` genuinely
  // executes in the caller's variable namespace. See php-include-merge.js's
  // module header for the full rationale and scope.
  _step('Linking modules');
  const hsCg = mergeHaskellIR(perFile, hsFiles, opts && opts.haskell);
  try { mergePhpIncludes(perFile); } catch {}
  try { linkDjangoUrlCaptures(perFile); } catch {}
  if (isSSAEnabled()) {
    for (const ir of Object.values(perFile)) {
      for (const fn of (ir.functions || [])) {
        try { computeSSA(fn.cfg); } catch {}
      }
    }
  }
  // PRD R7 (docs/DETECTION_GAP_REMEDIATION_PRD.md): buildCallGraph's
  // re-export map (aliased `export {x as y} from './z'`, CJS
  // `module.exports = require('./z')`) only populates when fileContents is
  // passed — without it, a call to an aliased re-export can never resolve
  // (no function is literally named the alias anywhere), a dropped edge,
  // not just an imprecise one.
  _step('Building the call graph');
  const cg = withHaskellCallGraph(buildCallGraph(perFile, opts.moduleFiles ? { ...opts.moduleFiles, ...fileContents } : fileContents, { checkerCallees: checkerCalleeQids(perFile, tsFacts) }), hsCg);
  _step('Building the class hierarchy');
  const cha = buildClassHierarchy(perFile);
  return { perFile, callGraph: cg, cha, typeChecker: typeCheckerSummary(tsFacts), ...(irBudget.skipped ? { irBudget: irBudget.summary() } : {}) };
}

// Haskell is lowered as one project (module resolution crosses files), then its
// per-file IR joins the same perFile map every consumer already reads. Its call graph
// keeps its richer edge statuses and is merged into the shared one below.
// Why the last Haskell project IR could not be built (null when it was, or when there was none to build). The scan reads it to record the
// failure of the Haskell data-flow layer with its stack, instead of a scan that only shows zero Haskell functions analysed.
let _haskellIrFailure = null;
export function lastHaskellIrFailure() { return _haskellIrFailure; }
function mergeHaskellIR(perFile, hsFiles, hsContext) {
  _haskellIrFailure = null;
  if (!Object.keys(hsFiles).length) return null;
  try {
    // `hsContext` ({manifests, completeScan, scanHoles}) is what the project-reachability verdict needs besides the sources; without it every verdict is `unknown`.
    const hs = buildHaskellIR(hsFiles, hsContext || {});
    for (const [file, ir] of Object.entries(hs.perFile)) perFile[file] = ir;
    for (const d of hs.diagnostics) _noteParseFailure(d.file, new Error(`haskell ${d.kind}: ${d.detail}`));
    return hs.callGraph;
  } catch (err) {
    _haskellIrFailure = err;
    for (const f of Object.keys(hsFiles)) _noteParseFailure(f, err);
    return null;
  }
}

function withHaskellCallGraph(cg, hsCg) {
  if (!hsCg) return cg;
  const functions = new Map([...cg.functions, ...hsCg.functions]);
  const edges = [...(cg.edges || []), ...hsCg.edges];
  const callersOf = new Map(cg.callersOf || []);
  for (const [k, v] of hsCg.callersOf || []) callersOf.set(k, [...(callersOf.get(k) || []), ...v]);
  const isHs = (f) => typeof f === 'string' && /\.hs$/i.test(f);
  const resolve = (name, callerFile, argCount) => (isHs(callerFile) ? hsCg.resolve(name) : cg.resolve(name, callerFile, argCount));
  const resolveKnownCallee = (name, callerFile, argCount) => (isHs(callerFile) ? hsCg.resolveKnownCallee(name) : cg.resolveKnownCallee(name, callerFile, argCount));
  return { ...cg, functions, edges, callersOf, resolve, resolveKnownCallee, haskell: hsCg, haskellReachability: hsCg.haskellReachability || null };
}

// Async variant — includes Java IR via java-parser.
export async function buildProjectIRAsync(fileContents, opts = {}) {
  const irBudget = makeIrBudget(opts);
  // Progress for the caller's status line (opts.onProgress, optional): building the program model is one long call, and the
  // steps before and after the per-file loop (type facts, the call graph) can each take as long as the loop itself.
  const _progress = opts && typeof opts.onProgress === 'function' ? opts.onProgress : null;
  const _step = (step, current = 0, total = 0) => { if (_progress) { try { _progress({ step, current, total }); } catch { /* a status line never fails the build */ } } };
  const _fileTotal = Object.keys(fileContents || {}).length; let _fileN = 0;
  _step('Reading type information');
  const tsFacts = opts && opts.typeChecker === false ? null : typeScriptRequestParams(fileContents, { root: opts && opts.root ? opts.root : null });
  const irCache = opts && opts.irCache ? opts.irCache : null;
  const perFile = {};
  const pyBatch = [];
  const hsFiles = {};
  for (const [file, code] of Object.entries(fileContents || {})) {
    _step('Parsing files', ++_fileN, _fileTotal);
    if (irBudget.exhausted && !/\.(?:hs|lhs)$/i.test(file)) { irBudget.skip(file); continue; }
    // See buildProjectIR's comment: per-file try/catch so one pathological
    // file can't abort IR construction for the whole project.
    try {
      if (/\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(file)) {
        const ir = parseJsCached(file, code, irCache);
        if (ir) perFile[file] = canonicalizeRegisteredHandlers(/\.tsx?$/i.test(file) ? requestTyped(ir, file, tsFacts) : ir, code);
      } else if (/\.hs$/i.test(file)) {
        hsFiles[file] = code;
      } else if (/\.py$/i.test(file)) {
        pyBatch.push({ file, content: code });
      } else if (/\.cs$/i.test(file)) {
        const ir = parseCSharpFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.kt$/i.test(file)) {
        const ir = parseKotlinFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.java$/i.test(file)) {
        try {
          const ir = await parseJavaFile(file, code);
          if (ir) perFile[file] = ir;
        } catch (err) { _noteParseFailure(file, err); }
      } else if (/\.go$/i.test(file)) {
        const ir = parseGoFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.(?:php|phtml)$/i.test(file)) {
        const ir = parsePhpFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.rb$/i.test(file)) {
        const ir = parseRubyFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (/\.rs$/i.test(file)) {
        const ir = parseRustFile(file, code);
        if (ir) perFile[file] = ir;
      } else if (cppExtRe().test(file)) {
        const ir = parseCppFile(file, code);
        if (ir) perFile[file] = ir;
      }
    } catch (err) { _noteParseFailure(file, err); /* skip this file; never abort the batch */ }
    if (perFile[file]) irBudget.add(perFile[file]);
  }
  if (pyBatch.length && irBudget.exhausted) { for (const e of pyBatch) irBudget.skip(e.file); pyBatch.length = 0; }
  if (pyBatch.length) {
    _step(`Parsing ${pyBatch.length} Python ${pyBatch.length === 1 ? 'file' : 'files'}`);
    for (const ir of _parsePythonFiles(pyBatch)) {
      if (ir && ir.file) { perFile[ir.file] = ir; irBudget.add(ir); }
    }
  }
  // SARD_80_F1 W5.7 — merge PHP include/require targets' top-level
  // assignments into the includer's own scope before anything else touches
  // the CFGs (SSA numbering included), since PHP's `include` genuinely
  // executes in the caller's variable namespace. See php-include-merge.js's
  // module header for the full rationale and scope.
  _step('Linking modules');
  const hsCg = mergeHaskellIR(perFile, hsFiles, opts && opts.haskell);
  try { mergePhpIncludes(perFile); } catch {}
  try { linkDjangoUrlCaptures(perFile); } catch {}
  if (isSSAEnabled()) {
    for (const ir of Object.values(perFile)) {
      for (const fn of (ir.functions || [])) {
        try { computeSSA(fn.cfg); } catch {}
      }
    }
  }
  // PRD R7 (docs/DETECTION_GAP_REMEDIATION_PRD.md): buildCallGraph's
  // re-export map (aliased `export {x as y} from './z'`, CJS
  // `module.exports = require('./z')`) only populates when fileContents is
  // passed — without it, a call to an aliased re-export can never resolve
  // (no function is literally named the alias anywhere), a dropped edge,
  // not just an imprecise one.
  _step('Building the call graph');
  const cg = withHaskellCallGraph(buildCallGraph(perFile, opts.moduleFiles ? { ...opts.moduleFiles, ...fileContents } : fileContents, { checkerCallees: checkerCalleeQids(perFile, tsFacts) }), hsCg);
  _step('Building the class hierarchy');
  const cha = buildClassHierarchy(perFile);
  return { perFile, callGraph: cg, cha, typeChecker: typeCheckerSummary(tsFacts), ...(irBudget.skipped ? { irBudget: irBudget.summary() } : {}) };
}

// `parsePythonFile` is the single-file shim. We re-export the dispatcher
// so existing imports (e.g. tests that import { parsePythonFile } from
// './ir/index.js') keep working. The dispatcher routes to CST or regex
// according to the same rules as the batch path.
export function parsePythonFile(file, code) {
  if (!file || typeof code !== 'string') return null;
  const choice = _chooseParser();
  if (choice.parser === 'cst') {
    const r = parsePythonFileCst(file, code);
    if (r) return canonicalizePythonModuleAliases(r, code);
  }
  return canonicalizePythonModuleAliases(parsePythonFileRegex(file, code), code);
}

export { parseJsFile, parseJavaFile, parseCSharpFile, parseKotlinFile, parseGoFile, parsePhpFile, parseRubyFile, parseRustFile, parseCppFile, buildCallGraph, buildClassHierarchy, computeSSA, isSSAEnabled, probePythonAvailable, pythonParserDegradation, resetPythonParserDegradation };
