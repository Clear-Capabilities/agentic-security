// Interprocedural taint engine — IFDS-lite tabulation over the IR.
//
// Algorithm (simplified):
//
//   For each function F:
//     We compute a SUMMARY of the form
//        (entry: Set<TaintFact>) → { returnTaint: bool, paramMutations: { paramName: bool }, sideEffectFindings: Finding[] }
//     where TaintFact is currently a variable name (string).
//
//   To handle inter-procedural flow:
//     When the engine encounters a call site `f(...args)`:
//       1. Look up the resolved callee qid in the call graph.
//       2. Compute an entry-taint-state for that callee: which of the callee's
//          parameters bind to tainted caller-side expressions?
//       3. If a summary already exists for that callee + entry-state, use it.
//          Otherwise, recursively analyze the callee with that entry state,
//          cache the summary, and use it.
//       4. The callee's `returnTaint` determines whether the call expression's
//          value is tainted on return.
//       5. The callee's `paramMutations` taint specific caller-side variables
//          (param-by-reference, e.g. `Object.assign(target, tainted)`).
//
//   Recursion: We use the standard fixed-point trick — when a function is
//   already on the analysis stack, return a conservative summary (no
//   tainting). The cache then re-iterates.
//
// Sources: anywhere a CFG node reads a catalog-registered source pattern,
// the resulting variable becomes tainted.
//
// Sinks: anywhere a CFG node calls a catalog-registered sink with a tainted
// argument, we emit a finding.
//
// Sanitizers: RECORDED, but they do not kill taint in this walk.
// `_sanitizersForExpr` (below) collects the sanitizer callees applied to the
// value reaching each sink argument — inline, or inherited via
// `_sanitizersByVar` from the variable it reads — and stamps them on the
// finding as `_sanitizersOnPath`. `dataflow/sanitizer-gate.js` then labels the
// finding `sanitized:true` only when the sanitizer's `appliesTo` family
// actually covers the finding's threat class; `engine.js`'s proof gate demotes
// from there. Taint itself still dies only when a variable is re-assigned from
// a clean expression (removePathAndDescendants, below) — a mislabelled
// sanitizer must never silently drop a real vulnerability, so the walk never
// treats a sanitizer call as clearing the tainted path on its own.

import { matchSource, matchSinkOrSanitizer, matchMemberWriteSink, matchAnnotationParams, matchAnnotationParamSources, CATALOG as _CATALOG_ENTRIES } from './catalog.js';
import { libraryMode, createLibraryPolicy, judgeLibraryFinding } from './library-sources.js';
import { writeFileSync as _writeFileSync } from 'node:fs';
import { libraryFactFor } from './library-facts.js';
import { sanitizerCoversFinding } from './sanitizer-gate.js';
// The narrowed library model's per-scan policy (package purpose cache), set at the start of runTaintEngine; null unless the mode is `narrow`.
let _libraryPolicy = null;
import { functionRecord } from '../ir/callgraph.js';
import { accessPathOf, isCoveredBy, hasTaintedDescendant, addPath, removePathAndDescendants, joinSets as joinAccessSets, setsEqual as accessSetsEqual, pathIsCoveredByPrefix } from './access-paths.js';
import { aliasesForVar } from './points-to.js';
import { higherOrderTaintFlow } from './higher-order.js';
import { SummaryCache, entryStateFromCall } from './summaries.js';
import { lookupBuiltinSummary } from './builtin-summaries.js';
import { isImplicitFlowEnabled, buildImplicitContext, implicitAssignTarget, markImplicitTaint, createImplicitFinding } from './implicit-flow.js';
import { isSafeValidationPattern } from './string-domain.js';
// NOTE: receiver-context.js's receiverTypeAtCall is deliberately NOT imported
// here. It was the implementation of _receiverTypeFor's old `this.field`
// branch, whose PascalCase-of-field-name guess is the false-negative bug this
// file's _receiverTypeFor comment describes. Its other exports are still used
// (summaries.js imports hashReceiverType for cache keying); only this call
// site is gone.
import { resolveMethod, resolveMethodRTA, classOfVar } from '../ir/class-hierarchy.js';

// v0.70 #2 — addPath that also taints every alias of the variable.
// When `target` is a dotted path like "a.x" and the root `a` has aliases
// {a, obj}, we taint both `a.x` and `obj.x`. The points-to graph is read
// from callContext._pointsTo (built by runDeepAnalysis when
// AGENTIC_SECURITY_POINTS_TO=1).
function _addPathAliasAware(state, path, callContext) {
  let s = addPath(state, path);
  // T3.3 — a write through an UNKNOWN key taints the whole container.
  //
  // `parser-js.js` lowers a computed write whose key is not a literal
  // (`bag[k] = tainted`) to the access path `bag.*`, and — as that parser's own
  // comment states — `'*'` is a LITERAL property name here, not a
  // match-anything token. `isCoveredBy` only propagates DOWN from a prefix, so
  // `bag.*` covers nothing: a later read of `bag.anything` resolves to a
  // different path entirely and the taint is unreachable from every correctly
  // computed read.
  //
  // Since the key is statically unknown, the write may have landed on ANY
  // property, so the sound abstraction is the container itself. Widening to the
  // base is what makes the value observable again, and it is the same
  // over-approximate direction the lattice already takes at branch joins.
  //
  // Scoped deliberately to a TRAILING `.*`. An interior wildcard
  // (`bag.*.inner`) still describes a definite final property and does not
  // justify tainting the root.
  if (typeof path === 'string' && path.length > 2 && path.endsWith('.*')) {
    s = addPath(s, path.slice(0, -2));
  }
  const pt = callContext && callContext._pointsTo;
  const fnQid = callContext && callContext._currentFnQid;
  if (!pt || !fnQid || typeof path !== 'string') return s;
  // Determine the variable root + remainder of the path.
  const dot = path.indexOf('.');
  const root = dot >= 0 ? path.slice(0, dot) : path;
  const rest = dot >= 0 ? path.slice(dot) : '';
  const aliases = aliasesForVar(pt, fnQid, root);
  for (const a of aliases) {
    if (a === root) continue;
    s = addPath(s, a + rest);
  }
  return s;
}

// The file of the function currently being analyzed. Set at the top of
// analyzeFunction so exprIsSource/exprTaint/step can pass it to matchSource /
// matchSinkOrSanitizer without plumbing it through every call signature.
// It scopes language-specific catalog entries (currently just `cpp`) to
// files of that language — see the header comment in catalog.js.
let _currentFile = null;

// Flatten a callee — which may be a plain dotted STRING (Go/PHP/Ruby/C++/
// Python parsers all emit call targets this way) or an expression object
// (JS/TS's `exprOf`-shaped `{kind:'ident',name}` / `{kind:'member',...}`) —
// into a name `callGraph.resolve()` can look up. Mirrors the normalisation
// catalog.js's matchSinkOrSanitizer/matchSource already apply to callees, so
// the interprocedural resolve path and the catalog match agree on shape.
// The string path is returned unchanged — languages that already flatten to
// a string at parse time must keep working exactly as before.
function _flattenCalleeName(calleeExpr) {
  if (!calleeExpr) return null;
  if (typeof calleeExpr === 'string') return calleeExpr;
  if (calleeExpr.kind === 'ident') return calleeExpr.name || null;
  if (calleeExpr.kind === 'member' && calleeExpr.prop) {
    return (calleeExpr.object && calleeExpr.object.kind === 'ident')
      ? `${calleeExpr.object.name}.${calleeExpr.prop}`
      : calleeExpr.prop;
  }
  return null;
}

// PRD R6/R11 (docs/DETECTION_GAP_REMEDIATION_PRD.md): unlike _flattenCalleeName
// (which only flattens ONE level — `x.method`/`this.method` — because that is
// the 2-segment shape catalog matching and resolveKnownCallee both key on),
// _receiverTypeFor needs the FULL dotted chain, including `this`, to see how
// LONG the chain actually is: a 3+-segment chain (`this.userRepo.save` ->
// ['this','userRepo','save'], `svc.db.query` -> ['svc','db','query']) names a
// receiver that is a property path, and CHA cannot type property paths at all.
// A partial flatten (`_flattenCalleeName` returns just 'save' for
// `this.userRepo.save`, since its object isn't a bare ident) would hide that
// distinction and make a 3-segment chain look like an untyped bare call.
//
// Note: parser-js.js encodes ThisExpression as {kind:'ident', name:'_this_'}
// (a sentinel, not literal 'this'). We convert it to the literal string
// 'this' so the flattened chain reads the way the source does and its segment
// count is honest (`this.db.query` is 3 segments, not 2).
function _fullyFlattenMemberChain(calleeExpr) {
  if (!calleeExpr) return null;
  if (typeof calleeExpr === 'string') return calleeExpr;
  if (calleeExpr.kind === 'ident') {
    const name = calleeExpr.name || null;
    // Convert the parser's _this_ sentinel to the literal 'this' string
    return name === '_this_' ? 'this' : name;
  }
  if (calleeExpr.kind === 'member' && typeof calleeExpr.prop === 'string') {
    const base = _fullyFlattenMemberChain(calleeExpr.object);
    return base ? `${base}.${calleeExpr.prop}` : calleeExpr.prop;
  }
  return null;
}

// Shared by R6 (catalog receiver-type gating) and R11 (member-call
// resolution) so both use the exact same precision bar, per the PRD's own
// sequencing note that R11 must not be more permissive than R6. Returns null
// whenever CHA has nothing useful to say — callers must treat null as
// "unknown", never as a signal to suppress or refuse (see this file's
// "Unknown ≠ clean" global constraint).
function _receiverTypeFor(calleeExpr, callContext) {
  // A bare identifier receiver that every binding in this file initialises to a
  // regex is a RegExp (see _regexNamesForFile). Checked before CHA, which
  // cannot see a module-scope const from inside the handler that uses it.
  if (calleeExpr && calleeExpr.kind === 'member' && calleeExpr.object && calleeExpr.object.kind === 'ident'
      && ((_currentFile && _regexNamesByFile.get(_currentFile)?.has(calleeExpr.object.name))
        || (callContext && callContext._currentFnQid && _regexNamesByFn.get(callContext._currentFnQid)?.has(calleeExpr.object.name)))) return 'RegExp';
  if (!callContext || !callContext._cha) return null;
  const flat = _fullyFlattenMemberChain(calleeExpr);
  if (!flat || !flat.includes('.')) return null;
  const parts = flat.split('.');
  // Only a bare `x.method()` receiver (exactly 2 dot-separated parts) is
  // something CHA can genuinely verify: classOfVar only tracks bare local
  // variable -> class bindings from `let/const x = new Foo()`, never
  // property-path types. This one condition replaces two separate prior
  // bugs found in whole-branch review: the this.field branch (`this.x.y()`
  // is 3 parts, `this` as root) used to PascalCase-guess a type from the
  // field name and could never return null, silently suppressing real
  // findings on any field name outside a fixed vocabulary
  // (this.dbConn.query(), this.readReplica.query(), ...); the non-this
  // branch used to resolve parts[0] (the chain ROOT) for multi-segment
  // chains like svc.db.query(), which answers "what type is svc?" instead
  // of the actual question "what type is svc.db?" -- a question CHA has no
  // way to answer, since it never tracks field types, only local-variable
  // types. Both were name/shape guesses being trusted as confident
  // resolutions. A multi-segment or `this`-rooted chain now honestly
  // returns null (unknown, permissive) rather than guessing.
  //
  // The same doctrine already killed a third instance of this bug class: a
  // receiver assigned via `const c = mysql.createConnection({})` cannot be
  // typed by CHA (member-call factory, not `new X()`), so classOfVar returns
  // null — returning the bare name 'c' as a "type" suppressed a real finding
  // (regression: CVE-2021-22214-node-sqli-shape). There is no name-based
  // fallback anywhere in this function for exactly that reason.
  if (parts.length !== 2) return null;
  return classOfVar(callContext._cha, _currentFile, callContext._currentFnQid, parts[0]);
}

// File -> Set of identifier names that are provably RegExp objects: the name
// is assigned at least once, EVERY assignment to it anywhere in the file (any
// function, any scope, including module scope) is a regex literal or a
// `RegExp(...)` / `new RegExp(...)` construction, and it is never a function
// parameter. Name-based and file-wide on purpose: the IR has no scope
// resolution, so a name that is ever bound to anything else is treated as
// unknown, which keeps the catalog's conservative behaviour. Used so
// `SEMVER.exec(s)` is not read as child_process.exec. Residual gap: a name
// bound by an import or a destructuring that lowers to no assign node, AND
// also assigned a regex in an unrelated scope of the same file.
const _regexNamesByFile = new Map();
// file -> Set of names every assignment in the file binds to a CLOSED expression (`const TABLE = 'audit_log'` at module scope) and
// that no function takes as a parameter; read by `_closedExpr` for the clean-site record. Built beside the regex names.
const _constNamesByFile = new Map();
// The same fact per FUNCTION: a name this function binds only to regexes is a RegExp inside it even when another function of the file
// binds the same name to something else (`const separator = text.indexOf("&")` in one function, `const separator = /[ ,]/g` in another).
const _regexNamesByFn = new Map();
// Per function: the response receivers whose content type the function set to something other than markup or script
// (`res.setHeader('Content-Type', 'application/json')`, `res.type('json')`, Django `response['Content-Type'] = 'text/csv'`).
// Built in `_buildRegexNames`, read by the CWE-79 gate in `_sinkFindingsForCall`.
const _nonHtmlRespondersByFn = new Map();
// A media type that is neither markup nor script. A short alias (`res.type('json')`) is accepted when it is not one of the markup ones.
const _NON_HTML_TYPE_RE = /^(?!.*(?:html|xml|svg|javascript|ecmascript|xhtml)).+\/.+/i;
const _NON_HTML_ALIAS_RE = /^(?:json|text|txt|csv|bin|pdf|png|jpe?g|gif|webp|zip|wasm)$/i;
function _nonHtmlResponderOfCall(n, depth = 0) {
  if (!n || n.kind !== 'call' || depth > 6) return null;
  const c = n.callee;
  let root = null;
  let prop = null;
  if (typeof c === 'string') { const parts = c.split('.'); if (parts.length < 2) return null; root = parts[0]; prop = parts[parts.length - 1]; }
  else if (c && c.kind === 'member' && typeof c.prop === 'string') {
    // `res.set('Content-Type', t).send(x)`: the chain's head sets the type on the same response
    if (c.object && c.object.kind === 'call') { const inner = _nonHtmlResponderOfCall(c.object, depth + 1); if (inner) return inner; }
    if (!c.object || c.object.kind !== 'ident') return null;
    root = c.object.name; prop = c.prop;
  } else return null;
  const a = n.args || [];
  const lit = (x) => (x && x.kind === 'literal' ? String(x.value ?? '') : null);
  if (/^(?:setHeader|set|header|__setitem__)$/.test(prop) && a.length >= 2 && /^content-type$/i.test(lit(a[0]) || '')) {
    const t = lit(a[1]);
    return t !== null && _NON_HTML_TYPE_RE.test(t) ? root : null;
  }
  if (/^(?:type|contentType)$/.test(prop) && a.length >= 1) {
    const t = lit(a[0]);
    return t !== null && (_NON_HTML_TYPE_RE.test(t) || _NON_HTML_ALIAS_RE.test(t)) ? root : null;
  }
  if (prop === 'writeHead' && a[1] && a[1].kind === 'object') {
    const p = (a[1].props || []).find((q) => q && /^content-type$/i.test(String(q.key || '')));
    const t = p ? lit(p.value) : null;
    return t !== null && _NON_HTML_TYPE_RE.test(t) ? root : null;
  }
  return null;
}
// The root receiver name of a callee (`res` for `res.send(x)`, `res.status(200).send(x)` and the string `res.send`), or null.
function _calleeRootName(c, depth = 0) {
  if (!c || depth > 12) return null;
  if (typeof c === 'string') return c.includes('.') ? c.slice(0, c.indexOf('.')) : null;
  if (c.kind === 'ident') return c.name || null;
  if (c.kind === 'member') return c.object && c.object.kind === 'call' ? _calleeRootName(c.object.callee, depth + 1) : _calleeRootName(c.object, depth + 1);
  return null;
}
// A pattern whose metacharacters were escaped before it reached `RegExp`: the `.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')` idiom (the
// pattern literal is one character class holding the regex metacharacters, the replacement re-inserts the match behind a backslash),
// or a call of a well-known escaper; read on the sink argument and through a chained call on the escaped value.
function _regexEscapedExpr(expr, depth = 0) {
  if (!expr || typeof expr !== 'object' || expr.kind !== 'call' || depth > 4) return false;
  const c = expr.callee;
  const leaf = typeof c === 'string' ? c.slice(c.lastIndexOf('.') + 1) : (c && c.kind === 'member' ? c.prop : (c && c.kind === 'ident' ? c.name : null));
  if (/^(?:escapeRegExp|escapeStringRegexp|escapeRegex)$/.test(leaf || '')) return true;
  if ((leaf === 'replace' || leaf === 'replaceAll') && Array.isArray(expr.args) && expr.args.length >= 2) {
    const [pat, rep] = expr.args;
    const src = pat && pat.kind === 'literal' && pat.isRegex && pat.value instanceof RegExp ? pat.value.source : null;
    const r = rep && rep.kind === 'literal' ? String(rep.value) : null;
    if (src && r !== null && /^\[.*\]$/.test(src) && ['*', '+', '?', '(', '\\'].every((ch) => src.includes(ch)) && /^\\\$&$/.test(r)) return true;
  }
  if (c && c.kind === 'member' && c.object && c.object.kind === 'call') return _regexEscapedExpr(c.object, depth + 1);
  return false;
}
// `raw(text, bindings)` with a closed text: the result is bound values, not SQL text built from them (see exprTaint, case 'call').
function _isBoundRawCall(expr, callContext) {
  if (!expr || expr.kind !== 'call' || !Array.isArray(expr.args) || expr.args.length < 2) return false;
  const c = expr.callee;
  const leaf = typeof c === 'string' ? c.slice(c.lastIndexOf('.') + 1) : (c && c.kind === 'member' ? c.prop : (c && c.kind === 'ident' ? c.name : null));
  return leaf === 'raw' && _closedExpr(expr.args[0], callContext);
}
// The literal items of a local mapping built in the function being walked (`opts = {}`, `opts = dict()`, `opts = {'a': 1}`, then
// `opts['shell'] = False`, or `opts.shell = true` for a JavaScript options record), read by the `requireKeyword` gate when the mapping is
// splatted into a call (`Popen(cmd, **opts)`). A mapping rebound to anything else, handed to a call, read through a method, written with a
// non-literal key, or given two different literals for one key is forgotten (`closed: false`), and the gate treats the keywords as not
// enumerable, as before. Flow-insensitive within the function, like `_builderVars`.
function _dictItemsOnAssign(node, callContext) {
  if (!callContext || typeof node.target !== 'string') return;
  const m = (callContext._dictItems ||= new Map());
  const s = node.source;
  if (node.target.includes('.')) {
    const [root, ...rest] = node.target.split('.');
    const d = m.get(root);
    if (d) {
      if (rest.length !== 1 || !s || s.kind !== 'literal') d.closed = false;
      else _dictItemSet(d, rest[0], s);
    }
    if (s) _dictItemsOnUse(s, callContext);
    return;
  }
  const emptyCtor = s && s.kind === 'call' && !s.isNew && (s.callee === 'dict' || (s.callee && s.callee.kind === 'ident' && s.callee.name === 'dict')) && !(s.args || []).length;
  if (s && s.kind === 'object' && (s.props || []).every((p) => p && !p.spread && typeof p.key === 'string')) {
    const d = { closed: true, items: new Map() };
    for (const p of s.props || []) _dictItemSet(d, p.key, p.value);
    m.set(node.target, d);
  } else if (emptyCtor) m.set(node.target, { closed: true, items: new Map() });
  else m.delete(node.target);
  if (s && !emptyCtor) _dictItemsOnUse(s, callContext);
}
function _dictItemSet(d, key, value) {
  const prev = d.items.get(key);
  if (prev && (prev.kind !== 'literal' || !value || value.kind !== 'literal' || String(prev.value) !== String(value.value))) d.closed = false;
  d.items.set(key, value);
}
function _dictItemsOnCall(node, callContext) {
  if (!callContext || !callContext._dictItems || !callContext._dictItems.size) return;
  const m = callContext._dictItems;
  const c = node.callee;
  const flat = typeof c === 'string' ? c : (c && c.kind === 'member' && c.object && c.object.kind === 'ident' && typeof c.prop === 'string' ? `${c.object.name}.${c.prop}` : null);
  if (flat && flat.includes('.')) {
    const parts = flat.split('.');
    const d = m.get(parts[0]);
    if (d) {
      if (parts.length === 2 && parts[1] === '__setitem__') {
        const [k, v] = node.args || [];
        // the Python front end keeps a subscript key's quotes in the literal (`'shell'`); a record literal's key has none
        if (k && k.kind === 'literal' && v) _dictItemSet(d, String(k.value).replace(/^(['"])([\s\S]*)\1$/, '$2'), v); else d.closed = false;
      } else d.closed = false;
    }
  }
  _dictItemsOnCallArgs(node, callContext, 0);
}
// The Python front end records a keyword's value, and the splatted mapping itself, in `args` as well as in `kwargs`; the splat is the
// gate's own consumer, not a use that hides the mapping, so an argument naming the splatted mapping is skipped.
function _dictItemsOnCallArgs(call, callContext, depth) {
  const splat = call.kwargs && call.kwargs['**'] && call.kwargs['**'].splat;
  const splatName = splat && splat.kind === 'ident' ? splat.name : null;
  for (const a of call.args || []) { if (a && a.kind === 'ident' && a.name === splatName) continue; _dictItemsOnUse(a, callContext, depth + 1); }
  if (call.kwargs) for (const [k, v] of Object.entries(call.kwargs)) if (k !== '**' && v) _dictItemsOnUse(v, callContext, depth + 1);
}
function _dictItemsOnUse(expr, callContext, depth = 0) {
  if (!expr || typeof expr !== 'object' || depth > 12 || !callContext || !callContext._dictItems || !callContext._dictItems.size) return;
  if (expr.kind === 'ident') { const d = callContext._dictItems.get(expr.name); if (d) d.closed = false; return; }
  for (const k of ['left', 'right', 'object', 'operand', 'value']) if (expr[k] && typeof expr[k] === 'object') _dictItemsOnUse(expr[k], callContext, depth + 1);
  if (expr.kind === 'call') _dictItemsOnCallArgs(expr, callContext, depth);
  for (const k of ['parts', 'branches', 'elements']) if (Array.isArray(expr[k])) for (const e of expr[k]) _dictItemsOnUse(e, callContext, depth + 1);
  if (Array.isArray(expr.props)) for (const p of expr.props) _dictItemsOnUse(p && p.value, callContext, depth + 1);
  if (expr.kind === 'call' && expr.callee && typeof expr.callee === 'object') _dictItemsOnUse(expr.callee.object, callContext, depth + 1);
}

function _isRegexInit(src) {
  if (!src || typeof src !== 'object') return false;
  if (src.kind === 'literal' && src.isRegex) return true;
  return src.kind === 'call' && !!src.callee && src.callee.kind === 'ident' && src.callee.name === 'RegExp';
}

function _buildRegexNames(fns) {
  _regexNamesByFile.clear();
  _regexNamesByFn.clear();
  _constNamesByFile.clear();
  _nonHtmlRespondersByFn.clear();
  for (const fn of fns) {
    if (!fn || typeof fn.qid !== 'string' || !fn.cfg || !fn.cfg.nodes) continue;
    for (const n of Object.values(fn.cfg.nodes)) {
      const r = n && n.kind === 'call' ? _nonHtmlResponderOfCall(n) : (n && n.kind === 'assign' && n.source && n.source.kind === 'call' ? _nonHtmlResponderOfCall(n.source) : null);
      if (!r) continue;
      let set = _nonHtmlRespondersByFn.get(fn.qid);
      if (!set) { set = new Set(); _nonHtmlRespondersByFn.set(fn.qid, set); }
      set.add(r);
    }
  }
  const constByFile = new Map();   // file -> Map(name -> boolean allClosed)
  const byFile = new Map();   // file -> Map(name -> boolean allRegex)
  for (const fn of fns) {
    if (!fn || !fn.file || !fn.cfg || !fn.cfg.nodes) continue;
    let names = byFile.get(fn.file);
    if (!names) { names = new Map(); byFile.set(fn.file, names); }
    for (const p of fn.params || []) if (typeof p === 'string') names.set(p, false);
    let consts = constByFile.get(fn.file);
    if (!consts) { consts = new Map(); constByFile.set(fn.file, consts); }
    for (const p of fn.params || []) if (typeof p === 'string') consts.set(p, false);
    const own = new Map();
    for (const p of fn.params || []) if (typeof p === 'string') own.set(p, false);
    for (const n of Object.values(fn.cfg.nodes)) {
      if (!n || n.kind !== 'assign' || typeof n.target !== 'string' || n.target.includes('.')) continue;
      const prev = names.get(n.target);
      names.set(n.target, (prev === undefined || prev === true) && _isRegexInit(n.source));
      const prevConst = consts.get(n.target);
      consts.set(n.target, (prevConst === undefined || prevConst === true) && !n.weakUpdate && _closedExpr(n.source, null));
      const prevOwn = own.get(n.target);
      own.set(n.target, (prevOwn === undefined || prevOwn === true) && _isRegexInit(n.source));
    }
    const okOwn = new Set(); for (const [name, allRegex] of own) if (allRegex) okOwn.add(name);
    if (okOwn.size && typeof fn.qid === 'string') _regexNamesByFn.set(fn.qid, okOwn);
  }
  for (const [file, names] of byFile) {
    const ok = new Set();
    for (const [name, allRegex] of names) if (allRegex) ok.add(name);
    if (ok.size) _regexNamesByFile.set(file, ok);
  }
  for (const [file, names] of constByFile) {
    const ok = new Set();
    for (const [name, allClosed] of names) if (allClosed) ok.add(name);
    if (ok.size) _constNamesByFile.set(file, ok);
  }
}

// Narrower than _flattenCalleeName: the name to hand to callGraph.resolve().
// Only a bare identifier call (`helper()`) — or a pre-flattened STRING, which
// is how the Go/PHP/Ruby/Python/C++ parsers already emit call targets —
// genuinely identifies one resolvable function. A JS/TS *member* call
// (`loader.read()`) does not: resolve()'s generic dotted-name fallback
// strips a dotted name to its last segment and matches ANY same-named
// function project-wide, inventing a call edge that may not exist (found in
// engine-reconnect review — `loader.read()` resolved to an unrelated local
// `read()`, producing 8 false positives on this repo's own hooks/scripts).
// A missing edge here is a false negative; a wrong edge invents a data-flow
// path that isn't there — refuse to guess.
function _resolvableCalleeName(calleeExpr) {
  if (!calleeExpr) return null;
  if (typeof calleeExpr === 'string') return calleeExpr;
  if (calleeExpr.kind === 'ident') return calleeExpr.name || null;
  return null;
}

// R11 (docs/DETECTION_GAP_REMEDIATION_PRD.md): unlike R6's _receiverTypeFor
// (used only to narrow an ALREADY-pattern-matched catalog sink — safe to be
// wrong in either direction, since the worst case is over/under-gating an
// existing match), this function creates a NEW interprocedural call-graph
// edge. A wrong resolution here fabricates a data-flow path that does not
// exist, which this codebase's own doctrine treats as strictly worse than
// a missed one (see _resolvableCalleeName's comment above). It therefore
// calls classOfVar DIRECTLY, which only returns non-null when the receiver
// was genuinely assignment-tracked (`let x = new Foo()`), and additionally
// requires the receiver to be a bare, non-`this` identifier expression.
//
// Historically _receiverTypeFor carried NAME-based fallbacks (a
// PascalCase-of-`this.field` guess and a bare-identifier-name fallback) that
// this function was careful never to reuse, because a same-named
// parameter/variable/field (e.g. a duck-typed
// `function process(Model, data) { Model.save(data); }`) would resolve to an
// unrelated real class purely by name coincidence. Whole-branch review found
// those same guesses were also wrong for R6's much softer use, so they are
// gone: _receiverTypeFor now bottoms out in the same classOfVar call this
// function makes. The two are deliberately kept as separate functions
// anyway — they take different inputs (a flattened chain vs. a member
// expression) and R11's extra `resolveMethod` step means it can still refuse
// where R6 does not.
function _resolveMemberCalleeViaCHA(calleeExpr, callContext) {
  if (!callContext || !callContext._cha) return null;
  let receiverName, methodName;
  if (calleeExpr && calleeExpr.kind === 'member' && typeof calleeExpr.prop === 'string') {
    const obj = calleeExpr.object;
    const isThis = (e) => e && e.kind === 'ident' && (e.name === '_this_' || e.name === 'this');
    if (obj && obj.kind === 'member' && typeof obj.prop === 'string' && isThis(obj.object)) {
      // `this.svc.find(...)` (JavaScript/TypeScript lowers `this` to `_this_`): the receiver is a field of the current class,
      // typed by classOfVar from the class record (a constructor parameter property, a typed field, a `new X()` in the constructor).
      receiverName = obj.prop;
      methodName = calleeExpr.prop;
    } else if (obj && isThis(obj)) {
      // `this.helper(...)`: the method of the function's own class or an ancestor.
      const own = /::(\w+)::/.exec(callContext._currentFnQid || '');
      if (!own) return null;
      const viaOwn = resolveMethod(callContext._cha, own[1], calleeExpr.prop);
      return viaOwn ? `${viaOwn.className}.${viaOwn.methodName}` : null;
    } else {
      if (!obj || obj.kind !== 'ident' || obj.name === '_this_') return null;
      receiverName = obj.name;
      methodName = calleeExpr.prop;
    }
  } else if (typeof calleeExpr === 'string') {
    // PRD W2.5 (SARD_80_F1_EXECUTION_PRD.md) — the hand-rolled parsers
    // (Java/C#/Go/PHP/Ruby/Kotlin) emit a FLAT dotted-string callee
    // ("b.action"), never the Babel `{kind:'member'}` shape above. This
    // function previously only ever handled the latter, so this whole
    // CHA-gated path was silently JS-only. Only a simple `receiver.method`
    // (exactly one dot) is handled — a longer chain (`a.b.c`) is a member
    // chain this function has no way to walk without an AST, and guessing
    // would risk exactly the fabricated-edge failure mode this function's
    // own header comment warns about; refuse rather than guess.
    // `self.field.method(...)` / `this.field.method(...)`: the receiver is a field of the current class, which
    // classOfVar types from the class record. A bare `self.method` is the call graph's same-class rule, not a receiver type.
    let name = calleeExpr;
    const headed = /^(?:this|self)\.(\w+\.\w+)$/.exec(name);
    if (headed) name = headed[1];
    const dot = name.indexOf('.');
    if (dot <= 0 || name.indexOf('.', dot + 1) !== -1) return null;
    receiverName = name.slice(0, dot);
    methodName = name.slice(dot + 1);
    if (receiverName === 'self' || receiverName === 'cls') {
      // Python `self.method(...)`: the method of the class this function belongs to (its qid carries the class), or
      // of an ancestor. Class-aware, so two view classes defining `post` in one file never cross.
      const own = /::(\w+)::/.exec(callContext._currentFnQid || '');
      if (!own) return null;
      const viaOwn = resolveMethod(callContext._cha, own[1], methodName);
      return viaOwn ? `${viaOwn.className}.${viaOwn.methodName}` : null;
    }
    if (receiverName === '_this_' || receiverName === 'this') return null;
  } else {
    return null;
  }
  const className = classOfVar(callContext._cha, _currentFile, callContext._currentFnQid, receiverName);
  if (!className) return null;
  const direct = resolveMethod(callContext._cha, className, methodName);
  if (direct) return `${direct.className}.${direct.methodName}`;
  // Direct/inherited resolution failed — this is expected when `className`
  // is an ABSTRACT class or interface with no body of its own (Juliet's
  // dominant idiom: `abstract void action(String d);` is never emitted as a
  // function at all, so it's never added to any class's `methods` set).
  // Fall back to RTA: which LIVE (actually `new`'d somewhere in this scan)
  // subclasses of `className` implement `methodName`. Deliberately
  // single-candidate-only for this landing — refuse rather than guess when
  // more than one live subclass implements the method (e.g. a bad/good
  // variant pair both alive in the same scan), matching this codebase's
  // dominant ambiguity-refusal convention. Known, accepted limitation: this
  // means the fix does nothing when Juliet's own bad+good siblings are
  // scanned together, which is the common case — see the ledger for the
  // measured impact and whether that limitation is worth lifting next.
  const cha = callContext._cha;
  if (!cha.liveClasses) return null;
  const candidates = resolveMethodRTA(cha, methodName, cha.liveClasses, className);
  if (candidates.length !== 1) return null;
  return `${candidates[0].className}.${candidates[0].methodName}`;
}

// Resolve calleeExpr to { qid, fn } via the call graph — the shared
// resolve-and-lookup sequence every summary-consulting call site needs.
// Extracted from what were two independent, drifting copies (assign-RHS and
// plain-call-statement) so a future change (like PRD R11 in this same file)
// only has to land once. See _resolvableCalleeName's own comment for why a
// bare-name/pre-flattened-string callee is the ONLY case handled here for
// now — Task 4 (PRD R11) extends this function's body to add a second,
// CHA-gated resolution path for member-expression callees.
// The parameters a call's arguments map onto. A Python method's first parameter is the receiver (`self`, `cls`),
// supplied by the call's receiver and not by its argument list, so it is skipped: before, `s.update(name)` bound
// `name` to `self` and the real parameter stayed clean.
function _callParams(fn) {
  if (!fn || !Array.isArray(fn.params)) return [];
  const p = fn.params;
  if (p.length && (p[0] === 'self' || p[0] === 'cls') && /\.py$/i.test(fn.file || '') && (fn.className || /::\w+::/.test(fn.qid || ''))) return p.slice(1);
  return p;
}

function _resolveCalleeForSummary(calleeExpr, callContext, argCount) {
  if (!callContext || !callContext._callGraph || !callContext._callGraph.resolveKnownCallee) return null;
  const _callerFile = (callContext._currentFnQid || '').split('::')[0] || undefined;
  // The TypeScript type checker resolved the call on this line to a declaration in the scanned project (ir/ts-checker.js): exact, so it
  // is taken before any name-based rule. Keyed by the callee's last name, which is what every IR form of the callee ends in.
  if (callContext._callGraph.checkerCallee && _callerFile && Number.isInteger(callContext._stepLine)) {
    const nm = calleeExpr && (calleeExpr.kind === 'member' ? calleeExpr.prop : calleeExpr.kind === 'ident' ? calleeExpr.name : typeof calleeExpr === 'string' ? calleeExpr : null);
    const q = typeof nm === 'string' ? callContext._callGraph.checkerCallee(_callerFile, callContext._stepLine, nm) : null;
    if (q) { const fn = functionRecord(callContext._callGraph, q); if (fn) return { qid: q, fn }; }
  }
  // E2-02: a member call through an IMPORTED MODULE (`const svc = require('./service'); svc.run(x)`) is resolved by following the import,
  // not by name. This is exact (the binding names the module), so it does not reopen the guessed-edge problem described above: only a
  // callee whose head identifier is an import binding of this very file is eligible, and the answer is the module's own export.
  if (calleeExpr && calleeExpr.kind === 'member' && typeof calleeExpr.prop === 'string' && calleeExpr.object && calleeExpr.object.kind === 'ident' && callContext._callGraph.moduleIndex && _callerFile) {
    let viaImport = null;
    try { viaImport = callContext._callGraph.moduleIndex.resolveCall(_callerFile, `${calleeExpr.object.name}.${calleeExpr.prop}`); } catch { viaImport = null; }
    if (viaImport && viaImport.status === 'resolved') return { qid: viaImport.qid, fn: functionRecord(callContext._callGraph, viaImport.qid) };
  }
  const _resolvableName = _resolvableCalleeName(calleeExpr);
  if (_resolvableName) {
    const resolved = callContext._callGraph.resolveKnownCallee(_resolvableName, _callerFile, argCount);
    const fn = functionRecord(callContext._callGraph, resolved);
    const qid = resolved && (resolved.qid || resolved);
    if (typeof qid === 'string') return { qid, fn };
  }
  // PRD R11 / W2.5: reached either because `_resolvableCalleeName` refused
  // outright (a Babel member-expression callee), or because it handed back
  // a name (a flat dotted string like "b.action" — the hand-rolled parsers'
  // shape) that `resolveKnownCallee` could NOT resolve by name (`b` isn't a
  // class name, it's a local/parameter). Try the CHA-gated path ONLY as a
  // fallback after ordinary name resolution has already failed, so a callee
  // that resolves correctly by name is never second-guessed by a coarser,
  // over-approximating CHA/RTA lookup.
  const _chaName = _resolveMemberCalleeViaCHA(calleeExpr, callContext);
  if (!_chaName) return null;
  const resolved = callContext._callGraph.resolveKnownCallee(_chaName, _callerFile, argCount);
  const fn = functionRecord(callContext._callGraph, resolved);
  const qid = resolved && (resolved.qid || resolved);
  return typeof qid === 'string' ? { qid, fn } : null;
}

// PRD R10 (docs/DETECTION_GAP_REMEDIATION_PRD.md): the only two places that
// consult a callee's SummaryCache entry are the assign-RHS and plain-call-
// statement paths in step() below — a call nested INSIDE another expression
// (most commonly a sink's own argument list, `sink(getUserInput())`) reaches
// neither, so exprTaint's 'call' case fell back to checking only the nested
// call's OWN arguments, silently losing the callee's return-taint. Mirrors
// the same resolve -> get-or-compute -> merge sequence step()'s two existing
// call sites use, via the Task 3/4 shared _resolveCalleeForSummary.
function _nestedCallReturnTainted(calleeExpr, argExprs, state, callContext, argTaint, out) {
  if (!callContext || !callContext._summaryCache) return false;
  const target = _resolveCalleeForSummary(calleeExpr, callContext, Array.isArray(argExprs) ? argExprs.length : undefined);
  if (!target) return false;
  const { qid, fn } = target;
  const paramNames = _callParams(fn);
  const entry = _withCapturedTaint(paramNames.length
    ? entryStateFromCall(paramNames, argExprs || [], state, argTaint || ((a) => exprTaint(a, state, callContext)), _entryOpts(state, callContext))
    : new Set(), fn, state, callContext);
  let sum = callContext._summaryCache.get(qid, entry);
  if (!sum && fn && fn.cfg) {
    sum = callContext._summaryCache.compute(qid, entry, () => {
      const inner = {
        _findings: [], _taintSources: _paramPlaceholders(fn, entry), _returnTainted: false,
        _stack: new Set(), deadlineMs: callContext.deadlineMs,
        _summaryCache: callContext._summaryCache,
        _callGraph: callContext._callGraph,
        _mutatedParamsOut: new Set(),
        _cha: callContext._cha,
      };
      try { analyzeFunction(fn, _unionAnnotationTaint(fn, entry), inner); } catch {}
      return {
        returnTainted: !!inner._returnTainted, returnHostFixed: inner._retHostFixed === true, returnOperatorOnly: inner._retOpOnly === true, returnOpPrefixIdent: typeof inner._retOpPrefixIdent === 'string' ? inner._retOpPrefixIdent : null, returnChecked: _returnChecked(inner), returnConstant: _returnConstant(inner, fn),
                returnSources: inner._returnSources || [],
                returnFields: inner._returnFields || null,
        mutatedParams: inner._mutatedParamsOut || new Set(),
        mutatedThisFields: inner._mutatedThisFieldsOut || new Set(),
        taintedGlobals: new Set(),
        findings: inner._findings,
      };
    });
  }
  _mergeSummaryFindings(callContext, callContext._currentFnQid, sum, 'interproc', { args: argExprs || [], state });
  // The callee's body was read and every value it returns is a constant: its arguments' taint does not reach the result (exprTaint).
  // A bottom summary (recursion, budget) never carries the bit.
  if (out && sum && sum.returnConstant === true && !sum._recursive && !sum._budgetExceeded && fn && fn.cfg) out.constantReturn = true;
  // Next-gen taint capability #3: a single-field getter's return is tainted
  // whenever THIS call's own receiver already carries that field as
  // tainted, independent of `sum.returnTainted` (which reflects only the
  // EMPTY-args entry state a zero-param getter always computes under).
  return _calleeGetterFieldTainted(calleeExpr, state, callContext) || !!(sum && sum.returnTainted);
}

// Taint-recall PRD (80%): is a call's own RECEIVER tainted? Handles the two
// distinct shapes this codebase's IR frontends use for a call's `callee`:
// parser-js.js (Babel) emits a structured {kind:'member', object, prop}
// node, so the receiver is `callee.object`, checked via a normal exprTaint
// recursion. parser-cs.js/parser-go.js/parser-kt.js/parser-php.js/
// parser-rb.js/parser-java.js/parser-py.js instead emit a flat, dot-joined
// STRING callee ("it.toString", "user.getName") — there is no sub-expression
// to recurse into, so the receiver is recovered by slicing off the string
// after its LAST '.' and checking that prefix directly against the access-
// path lattice via `isCoveredBy` (handles both a bare var and a longer
// chain, e.g. "req.session.user.toString" -> receiver "req.session.user").
function _calleeReceiverTainted(callee, state, callContext, args) {
  if (!callee) return false;
  // E2-03: `m.get('k')` reads ONE key of a keyed collection. It is tainted when the collection as a whole is, or when that key was set
  // tainted (`m.set('k', v)` records `m.$k`); a sibling key's taint (`m.$other`) does not reach it. Non-path receivers, and receivers that
  // are themselves sources, take the generic route below.
  if (typeof callee === 'object' && callee.kind === 'member' && callee.prop === 'get' && Array.isArray(args) && args.length === 1
      && args[0] && args[0].kind === 'literal' && typeof args[0].value === 'string') {
    const recvPath = accessPathOf(callee.object);
    if (recvPath) return exprIsSource(callee.object, callContext) ? true : (isCoveredBy(state, recvPath) || isCoveredBy(state, `${recvPath}.$${args[0].value}`));
  }
  if (typeof callee === 'string') {
    const idx = callee.lastIndexOf('.');
    if (idx <= 0) return false;
    return isCoveredBy(state, callee.slice(0, idx)) || hasTaintedDescendant(state, callee.slice(0, idx));
  }
  if (callee.kind === 'member' && callee.object) {
    // A tainted FIELD below the receiver (`o.cmd`) taints a call on the whole receiver only for methods that read the container's contents
    // (`arr.join()`, `list.map(..)`); on an arbitrary object it does not, because the method need not touch that field (object-instance
    // sensitivity: see the single-field getter handling).
    const recvPath = accessPathOf(callee.object);
    if (recvPath && typeof callee.prop === 'string') {
      if (exprIsSource(callee.object, callContext) || isCoveredBy(state, recvPath)) return true;
      if (_CONTAINER_READ.test(callee.prop)) return hasTaintedDescendant(state, recvPath);
      // `m.get(k)` with a non-literal key reads any key a literal `m.set('x', v)` recorded as `m.$x`
      if (callee.prop === 'get') { const kp = `${recvPath}.$`; for (const st of state) if (typeof st === 'string' && st.startsWith(kp)) return true; }
      return false;
    }
    return exprTaint(callee.object, state, callContext);
  }
  return false;
}
const _CONTAINER_READ = /^(?:join|map|filter|flatMap|flat|slice|concat|reduce|reduceRight|find|findLast|findIndex|some|every|forEach|at|toString|toSorted|toReversed|entries|values|keys|pop|shift|sort|reverse|includes|indexOf|lastIndexOf)$/;

// Next-gen taint capability #3 — object-instance field taint via method
// calls (JS/TS). `classTaintedFields` (below, in the pre-pass) already
// tracks "does ANY method of this class ever taint field F", but that is a
// deliberate, CLASS-WIDE over-approximation used only when no direct call-
// graph link between writer and reader is discoverable. When code instead
// calls a mutator method directly on a LOCAL receiver variable —
// `const bad = new Holder(); bad.setData(tainted); ...` — the engine had no
// mechanism at all to taint `bad`'s own `data` field: `_mutatedParamsOut`
// (v0.66) only ever tracks the callee's DECLARED PARAMETERS, never the
// implicit `this` receiver, so a setter's `this.field = v` mutation was
// invisible to its own caller. Fixed by treating `this` as an implicit
// mutable parameter (see the `_mutatedThisFieldsOut` population in
// `analyzeFunction`, mirroring `_mutatedParamsOut` exactly) and, on the read
// side, recognizing a single-field getter shape (`return this.field;`) so a
// later `bad.getData()` resolves to whatever was tainted on `bad` SPECIFICALLY
// — not on every other instance of `Holder`. Because the caller-side effect
// lands on the RECEIVER'S OWN access path (`bad.data`, not a class-wide
// bucket), two different local variables holding instances of the SAME
// class are naturally kept distinct — real object-instance sensitivity,
// without needing a full allocation-site-keyed heap model.

// Field name a getter-shaped function unconditionally returns, or null.
// Deliberately narrow and structural (no taint-state dependency): only a
// BARE `this.<field>`/`_this_.<field>`/`$this.<field>` return value counts
// (not `this.field.sub`, not `this.field + x`) — accessPathOf already
// rejects anything with further computation. If the function has multiple
// return statements naming DIFFERENT fields, this is ambiguous and bails to
// null rather than guess, since guessing the wrong field here couldn't add
// a false negative (the true field would just stay whatever it already was)
// but a memoized wrong answer would be needlessly confusing to reason about.
const _THIS_FIELD_RETURN_RE = /^(?:_this_|this|\$this)\.([^.]+)$/;
// Same receiver-spelling prefix, WITHOUT the end anchor — matches a deeper
// path too (`_this_.data.sub`), used to recover just the top-level field
// name a function's exit state taints on its receiver (mutator side).
const _THIS_FIELD_PREFIX_RE = /^(?:_this_|this|\$this)\.([^.]+)/;
const _getterFieldCache = new WeakMap();
function _thisFieldGetterName(fn) {
  if (!fn || !fn.cfg || !fn.cfg.nodes) return null;
  if (_getterFieldCache.has(fn)) return _getterFieldCache.get(fn);
  let field = null;
  for (const node of Object.values(fn.cfg.nodes)) {
    if (node.kind !== 'return' || !node.value) continue;
    const path = accessPathOf(node.value);
    if (!path) continue;
    const m = _THIS_FIELD_RETURN_RE.exec(path);
    if (!m) continue;
    if (field === null) field = m[1];
    else if (field !== m[1]) { field = null; break; }
  }
  _getterFieldCache.set(fn, field);
  return field;
}

// The receiver's OWN access path for a receiver-qualified callee, in
// EITHER IR shape this codebase's frontends produce — same dual-shape
// handling as `_calleeReceiverTainted` just above, but returning the path
// itself (to taint/query it) rather than a boolean.
function _receiverAccessPathOf(callee) {
  if (!callee) return null;
  if (typeof callee === 'string') {
    const idx = callee.lastIndexOf('.');
    return idx > 0 ? callee.slice(0, idx) : null;
  }
  if (callee.kind === 'member' && callee.object) return accessPathOf(callee.object);
  return null;
}

// Does calling `calleeExpr` return a receiver-specific field that is
// ALREADY tainted on THIS SPECIFIC receiver (per `_thisFieldGetterName`)?
// Read-side counterpart of the `_mutatedThisFieldsOut` write-side fix.
function _calleeGetterFieldTainted(calleeExpr, state, callContext) {
  if (!callContext || !callContext._summaryCache) return false;
  const target = _resolveCalleeForSummary(calleeExpr, callContext);
  const field = target && _thisFieldGetterName(target.fn);
  if (!field) return false;
  const receiverPath = _receiverAccessPathOf(calleeExpr);
  return !!(receiverPath && isCoveredBy(state, `${receiverPath}.${field}`));
}

// Work counter for the scaling guard in test/dataflow-expr-taint-scaling.test.js (a count, not a clock).
export const _perf = { exprTaintCalls: 0 };

// The per-field taint of a returned record (`return { j: jf, q: req.query.q }`, Haskell `pure VD { j = jf, q = qp }` under a `pure`/`return`
// wrapper, or a local object whose fields were assigned): `{ field: { tainted, sources } }`, or null when the value is not such a record, a field
// is not named, or no field is clean (the one-bit summary then says everything). Decided from the state at the return, never from a name.
const _RETURN_WRAPPER = /(?:^|\.)(?:pure|return|liftIO|Just|Right)$/;
function _returnFieldTaint(value, state, callContext) {
  let v = value;
  for (let i = 0; i < 3 && v && v.kind === 'call' && typeof v.callee === 'string' && _RETURN_WRAPPER.test(v.callee) && (v.args || []).length === 1; i++) v = v.args[0];
  if (!v || typeof v !== 'object') return null;
  const fields = {};
  if (v.kind === 'object' && Array.isArray(v.props) && v.props.length) {
    for (const p of v.props) {
      if (!p || typeof p.key !== 'string' || !p.key || p.spread || p.computed) return null;
      const t = !!exprTaint(p.value, state, callContext);
      fields[p.key] = { tainted: t, sources: t ? _sourcesReachingExpr(p.value, state, callContext._taintSources).slice(0, 4) : [] };
    }
  } else if (v.kind === 'ident' && typeof v.name === 'string') {
    if (isCoveredBy(state, v.name) || !hasTaintedDescendant(state, v.name)) return null;   // whole, or clean
    for (const p of state) {
      if (typeof p !== 'string' || !p.startsWith(`${v.name}.`)) continue;
      const rest = p.slice(v.name.length + 1);
      if (!rest || rest.includes('.') || rest === '*') return null;   // a nested or unknown-key write: not a flat record
      fields[rest] = { tainted: true, sources: _sourcesReachingExpr({ kind: 'member', object: v, prop: rest }, state, callContext._taintSources).slice(0, 4) };
    }
    return Object.keys(fields).length ? fields : null;   // the fields the map does not name were never written tainted
  } else return null;
  const vals = Object.values(fields);
  if (!vals.length || !vals.some((f) => f.tainted) || vals.every((f) => f.tainted)) return null;
  return fields;
}

function exprTaint(expr, state, callContext) {
  _perf.exprTaintCalls += 1;
  if (expr && (expr.kind === 'member' || expr.kind === 'call' || expr.kind === 'ident') && exprIsSource(expr, callContext)) return true;
  if (!expr) return false;
  // P1.1 — field-sensitive access path: if the expression is a pure
  // ident/member chain ("x.y.z"), ask the access-path lattice whether any
  // shorter prefix in the state covers it. This is what makes
  // `user.password` distinguishable from `user.email`.
  const ap = accessPathOf(expr);
  // E2-03: a whole-value read of `o` is tainted when any field below it is (`o.cmd`); a sibling read (`o.safe`) is not.
  if (ap !== null) return isCoveredBy(state, ap) || hasTaintedDescendant(state, ap);
  switch (expr.kind) {
    case 'literal':           return false;
    case 'binary':
    case 'logical':           return exprTaint(expr.left, state, callContext) || exprTaint(expr.right, state, callContext);
    case 'tpl':               return (expr.parts || []).some(p => exprTaint(p, state, callContext));
    case 'union':             return (expr.branches || []).some(b => exprTaint(b, state, callContext));
    case 'object':            return (expr.props || []).some(p => exprTaint(p.value, state, callContext));
    case 'array':             return (expr.elements || []).some(e => exprTaint(e, state, callContext));
    case 'call': {
      // Sound taint-kill for a coercion sanitizer used INLINE (not assigned
      // to a variable first) — `sink("x=" . intval($_GET['id']))`,
      // `if (sink(intval($x)))`. See _isCoercionCall's header comment for why
      // this specific class of sanitizer is the one exception to "never kill
      // taint on a sanitizer call": a genuine type coercion makes the VALUE
      // itself non-injectable, independent of which sink it reaches, so its
      // own return value is clean regardless of whether its argument was
      // tainted. Checked first and returns immediately — a coerced value
      // cannot un-clean itself via its own (nonexistent, since this exits
      // early) receiver/nested-return taint.
      if (_isCoercionCall(expr)) return false;
      // A library fact (library-facts.js): the function returns a number, a boolean or a digest by its public definition, so its
      // result carries no text of the caller's choosing. Not applied to a function the scanned code defines.
      if (libraryFactFor(expr.callee, _currentFile, !!_resolveCalleeForSummary(expr.callee, callContext, Array.isArray(expr.args) ? expr.args.length : undefined))) return false;
      // `raw(text, bindings)` with a CLOSED text (knex's `raw`, Django's `.raw(sql, params)`): the driver binds the values, so the
      // result carries no taint of theirs. A tainted text argument, or a tainted receiver, is tainted as before.
      if (_isBoundRawCall(expr, callContext) && !_calleeReceiverTainted(expr.callee, state, callContext, expr.args)) return false;
      // The call's own arguments OR — PRD R10 — the resolved callee's own
      // return-taint summary. Taint-recall PRD (80%): this used to
      // short-circuit on args-tainted and SKIP _nestedCallReturnTainted
      // entirely — but that call's real job isn't just the boolean it
      // returns, it's the _mergeSummaryFindings side effect that surfaces
      // the CALLEE's own internal sink findings (e.g. `return
      // helper(taintedArg)` where `helper`'s body itself contains
      // `sink(param)`). Short-circuiting on "args are tainted" (the
      // overwhelmingly common interprocedural shape — a tainted value IS
      // usually passed as an argument) silently dropped exactly the
      // findings this mechanism exists to surface. Confirmed via direct
      // fixture debugging (PHP: `$name = get_name(); return
      // find_user($doc, $name);` produced zero findings until this fix,
      // even though find_user's own body has a cataloged sink fed by
      // $name) — not language-specific, this is generic exprTaint logic.
      // Both sides always evaluated now (no short-circuit either
      // direction) so the merge always runs when a call expression is
      // visited; _resolveCalleeForSummary + SummaryCache make repeat
      // resolution/computation for the same (qid, entry-state) cheap.
      // Each argument's taint is computed at most once per visit of this call. The argument loop below and the
      // callee's entry state (built inside _nestedCallReturnTainted) both ask for it, and with the second ask
      // re-walking the whole argument subtree the work doubled at every level of call nesting: a chain of N nested
      // calls cost 2^N exprTaint visits (a deep-mode scan of a large Haskell project did not finish). The value asked
      // for is the same pure function of (argument, state) both times, so reusing it changes no verdict.
      const _argMemo = new Map();
      const _argTaint = (a) => {
        if (_argMemo.has(a)) return _argMemo.get(a);
        const r = exprTaint(a, state, callContext);
        _argMemo.set(a, r);
        return r;
      };
      const _calleeFacts = {};
      const nestedTainted = _nestedCallReturnTainted(expr.callee, expr.args, state, callContext, _argTaint, _calleeFacts);
      // A call's arguments taint its result only when the callee could hand them back. A function of the scanned project whose every
      // return is a constant (`returnConstant`, see _returnConstant) cannot: `fmt(req.query.a)` with `fmt` returning 'constant' is clean.
      // An unresolved callee, one without a body, or one with any return that is not a constant keeps the conservative rule. The callee's
      // own findings were merged above either way, and a tainted receiver (below) still taints the result.
      const argsTainted = !_calleeFacts.constantReturn && (expr.args || []).some((a, i) => !_isSprintfSafeArg(expr, i) && _argTaint(a));
      // Taint-recall PRD (80%): a call's RECEIVER can itself be tainted
      // independent of its arguments — `tainted.toString()`, `tainted.trim()`,
      // `it.getBytes()` — and neither argsTainted (there are no/unrelated
      // args) nor nestedTainted (that resolves a FUNCTION-NAME callee via the
      // call graph; a bare method name like "toString" never resolves) sees
      // it. Confirmed via `req.getBytes()` (Java @RequestBody InputStream) and
      // the general shape this codebase's five hand-rolled parsers all
      // produce for a chained call: `expr.callee` there is a flat DOT-JOINED
      // STRING ("it.toString"), not a structured {kind:'member', object,
      // prop} node like parser-js.js emits — so the two shapes need distinct
      // handling. Deliberately receiver-taint-propagates for ANY call on a
      // tainted receiver (not just no-arg ones): `tainted.replace(a,b)`'s
      // receiver taint matters exactly as much as `tainted.toString()`'s, and
      // this is already OR'd with argsTainted so it only WIDENS recall,
      // matching this engine's recall-preserving precedent everywhere else.
      const receiverTainted = _calleeReceiverTainted(expr.callee, state, callContext, expr.args);
      return argsTainted || nestedTainted || receiverTainted;
    }
    case 'unknown':           return false;
    // Haskell: the element of a collection that is itself a call result (`words s`'s elements, `lines body`'s) is a `member` whose object is a call,
    // which is not an access path. An element of a tainted collection is tainted; reading a field of a tainted value is the same fact.
    // Every language: a field read off a call RESULT (`new URL(request.url).searchParams`,
    // `url.parse(req.url, true).query`) is as tainted as the result. The same value bound to a
    // name first (`const u = new URL(request.url); u.searchParams`) was already tainted through the
    // access path of `u`; without this case the inline form silently dropped it.
    case 'member':
      if (/\.(?:hs|lhs)$/i.test(_currentFile || '')) return exprTaint(expr.object, state, callContext);
      // Off a call RESULT any read is as tainted as the result, an element too (`x.split(",")[0]`, `parts[1]` of a tainted split: the
      // parts of a tainted string are tainted). Off a member that is not an access path, a named field only.
      if (expr.object && expr.object.kind === 'call') return exprTaint(expr.object, state, callContext);
      if (typeof expr.prop !== 'string' || !/^[A-Za-z_$][\w$]*$/.test(expr.prop)) return false;
      return !!(expr.object && expr.object.kind === 'member') && exprTaint(expr.object, state, callContext);
    default:                  return false;
  }
}

// Premortem #10: which recorded sources actually reach this expression?
// Collects the variable / access-path roots referenced by `expr` and returns
// the _taintSources entries whose varName matches one of those roots. This
// replaces "first source we ever saw" with "sources tied to this argument."
// Exported (next-gen taint capability #5, SMT path-feasibility rebuild) so
// backward.js's `annotateBackwardSlices` can reuse the SAME free-variable
// extraction for a COMPOUND tainted-sink-argument expression (`'SELECT...'
// + id`, not a bare identifier) — `accessPathOf` alone returns null for
// anything but a pure ident/member chain, which previously made
// `annotateBackwardSlices` fall back to an unmatchable placeholder string
// for the overwhelmingly common "string-concatenation into a sink" shape,
// silently degrading the backward slice to just the bare sink node.
export function _collectExprVars(expr, out) {
  if (!expr) return;
  if (typeof expr === 'string') { out.add(expr); return; }
  if (expr.kind === 'ident' && expr.name) { out.add(expr.name); return; }
  if (expr.kind === 'member') {
    // Capture the access path (e.g. `user.email`) AND its root (`user`).
    const ap = accessPathOf(expr);
    if (ap) out.add(ap);
    if (expr.object) _collectExprVars(expr.object, out);
    return;
  }
  if (expr.kind === 'binary' || expr.kind === 'logical') {
    _collectExprVars(expr.left, out); _collectExprVars(expr.right, out); return;
  }
  if (expr.kind === 'tpl' && Array.isArray(expr.parts)) {
    for (const p of expr.parts) _collectExprVars(p, out); return;
  }
  if (expr.kind === 'union' && Array.isArray(expr.branches)) {
    for (const b of expr.branches) _collectExprVars(b, out); return;
  }
  if (expr.kind === 'object' && Array.isArray(expr.props)) {
    for (const p of expr.props) _collectExprVars(p.value, out); return;
  }
  if (expr.kind === 'array' && Array.isArray(expr.elements)) {
    for (const e of expr.elements) _collectExprVars(e, out); return;
  }
  if (expr.kind === 'call' && Array.isArray(expr.args)) {
    for (const a of expr.args) _collectExprVars(a, out); return;
  }
}
function _sourcesReachingExpr(expr, _state, taintSources) {
  if (!Array.isArray(taintSources) || taintSources.length === 0) return [];
  const vars = new Set();
  _collectExprVars(expr, vars);
  if (vars.size === 0) return [];
  // Match by exact varName OR by access-path prefix in EITHER direction: a source recorded for
  // `user` covers `user.email`, a source recorded for `user.email` covers the literal expression
  // `user.email`, and a source recorded for `database.adbRoot` covers a read of the whole `database`
  // (the record is handed on whole and the callee reads the field back out). The last case was
  // missing: a Haskell record construction lowers to `database = {}; database.adbRoot = root`, so
  // every origin stored in a field was lost at the call that passed the record, and the finding at
  // the field's sink said "the engine recorded no origin" (fourteen flagged sites on one real
  // project, none attributable). Attribution only: taint itself was already propagating.
  const matched = [];
  for (const s of taintSources) {
    const v = s.varName;
    if (!v) continue;
    if (vars.has(v)) { matched.push(s); continue; }
    for (const candidate of vars) {
      if (typeof candidate === 'string' && (candidate === v || candidate.startsWith(v + '.') || v.startsWith(candidate + '.'))) {
        matched.push(s); break;
      }
    }
  }
  return matched;
}

// Every origin an expression carries: the records `_sourcesReachingExpr` finds for its variables, plus the two kinds no variable
// ever recorded. (1) A source read written in place (`redirect(request.GET.get("next"))`, a helper's `return req.query.next`):
// the value never had a name, so nothing was pushed to `_taintSources`. (2) A call whose callee's summary says its return is
// tainted (`redirect(next_url(request))`): the hop is recorded with `from`, the origins behind it (the callee's own return
// sources, with its parameters replaced by what this call passes). Attribution only: taint itself is decided elsewhere, and a
// summary is read from the cache, never computed here. Without this a real request flow through a helper reached the sink with
// an empty trace, indistinguishable from a sink reached from nothing at all.
function _inlineOrigins(expr, state, callContext, out = [], depth = 0) {
  if (!expr || typeof expr !== 'object' || depth > 12 || out.length >= 5 || !callContext) return out;
  const add = (r) => { if (out.length < 5 && !out.some((k) => k.sourceId === r.sourceId && k.line === r.line)) out.push(r); };
  if (expr.kind === 'member' || expr.kind === 'call' || expr.kind === 'ident') {
    let hit = null;
    try { hit = exprIsSource(expr, callContext); } catch { hit = null; }
    if (hit && hit.id) {
      add({ varName: null, sourceId: hit.id, sourceLabel: hit.label, provenance: hit.provenance || null, line: expr.line || callContext._stepLine || 0, file: _currentFile || null, inPlace: true });
      return out;
    }
  }
  if (expr.kind === 'call' && state && callContext._summaryCache) {
    let sum = null, qid = null;
    try {
      const target = _resolveCalleeForSummary(expr.callee, callContext, Array.isArray(expr.args) ? expr.args.length : undefined);
      if (target) {
        qid = target.qid;
        const paramNames = _callParams(target.fn);
        const entry = _withCapturedTaint(paramNames.length
          ? entryStateFromCall(paramNames, expr.args || [], state, (a) => exprTaint(a, state, callContext), _entryOpts(state, callContext))
          : new Set(), target.fn, state, callContext);
        sum = callContext._summaryCache.get(qid, entry);
      }
    } catch { sum = null; }
    if (sum && sum.returnTainted) {
      const argFrom = [];
      for (const a of expr.args || []) for (const r of _originsOfExpr(a, state, callContext, depth + 1)) argFrom.push(r);
      const from = argFrom.slice();
      if (Array.isArray(sum.returnSources)) for (const r of _resolveParams(sum.returnSources, argFrom.slice())) from.push(r);
      const name = typeof expr.callee === 'string' ? expr.callee : (expr.callee && (expr.callee.name || expr.callee.prop)) || 'call';
      add({ varName: null, sourceId: `interproc:${qid}`, sourceLabel: `interproc-return:${name}`, provenance: 'interproc', line: expr.line || callContext._stepLine || 0, file: _currentFile || null, inPlace: true, ...(from.length ? { from: from.slice(0, 5) } : {}) });
      return out;
    }
  }
  switch (expr.kind) {
    case 'binary': case 'logical': _inlineOrigins(expr.left, state, callContext, out, depth + 1); _inlineOrigins(expr.right, state, callContext, out, depth + 1); break;
    case 'tpl': for (const p of expr.parts || []) _inlineOrigins(p, state, callContext, out, depth + 1); break;
    case 'union': for (const b of expr.branches || []) _inlineOrigins(b, state, callContext, out, depth + 1); break;
    case 'object': for (const p of expr.props || []) _inlineOrigins(p && p.value, state, callContext, out, depth + 1); break;
    case 'array': for (const e of expr.elements || []) _inlineOrigins(e, state, callContext, out, depth + 1); break;
    case 'member': _inlineOrigins(expr.object, state, callContext, out, depth + 1); break;
    case 'call':
      for (const a of expr.args || []) _inlineOrigins(a, state, callContext, out, depth + 1);
      if (expr.callee && typeof expr.callee === 'object' && expr.callee.kind === 'member') _inlineOrigins(expr.callee.object, state, callContext, out, depth + 1);
      break;
    default: break;
  }
  return out;
}
function _originsOfExpr(expr, state, callContext, depth = 0) {
  const recorded = _sourcesReachingExpr(expr, state, callContext && callContext._taintSources);
  const out = recorded.slice();
  for (const r of _inlineOrigins(expr, state, callContext, [], depth)) {
    if (!out.some((k) => k.sourceId === r.sourceId && k.line === r.line)) out.push(r);
  }
  return out;
}

// Heuristic: does this expression read a registered source?
// `callContext` (SARD_80_F1 W4.C39, optional) lets the CALL-shaped branch
// resolve a receiver's CHA-declared type (mirroring `_receiverTypeFor`'s use
// for sinks) and pass it to `matchSource` so a `receiverTypeIn`-bearing
// source entry can confirm a match even when the receiver's own NAME fails
// (`dr.GetString(1)` — Juliet's idiomatic short SqlDataReader variable name,
// no "reader" substring). Every caller that has a callContext in scope now
// passes it through; callers that don't (none currently) simply get the
// prior, name-only behavior — `_receiverTypeFor` itself degrades to null
// when callContext/CHA is absent, so this is purely additive.
// A JavaScript global source (`location`) is the browser's only where the name is not bound by the code itself. A parameter
// (`beforeLoad: ({ location }) => ...`, a router's own location object), a local (`const location = useLocation()`) or a
// module-level constant of that name shadows the global, in the function that binds it and in every function nested in it.
// The IR names a function's enclosing scope in its qid (`file::<scope>::name@line`) and lowers destructured parameters to
// assignments, so "bound" is: a parameter or an assignment target of the current function or of an enclosing one.
const _bindingIndex = new WeakMap();   // callGraph -> { byFile: Map<file, Map<name, fn[]>>, bound: Map<qid, Set<name>> }
function _locallyBound(name, callContext) {
  const cg = callContext && callContext._callGraph;
  if (!name || !cg || !cg.functions || typeof cg.functions.get !== 'function' || !callContext._currentFnQid) return false;
  let ix = _bindingIndex.get(cg);
  if (!ix) {
    ix = { byFile: new Map(), bound: new Map() };
    for (const fn of cg.functions.values()) {
      if (!fn || !fn.file || typeof fn.name !== 'string') continue;
      let m = ix.byFile.get(fn.file); if (!m) { m = new Map(); ix.byFile.set(fn.file, m); }
      const l = m.get(fn.name); if (l) l.push(fn); else m.set(fn.name, [fn]);
    }
    _bindingIndex.set(cg, ix);
  }
  const boundIn = (fn) => {
    let set = ix.bound.get(fn.qid);
    if (!set) {
      set = new Set();
      for (const p of fn.params || []) if (typeof p === 'string') set.add(p); else if (p && typeof p.name === 'string') set.add(p.name);
      const nodes = fn.cfg && fn.cfg.nodes ? (fn.cfg.nodes instanceof Map ? fn.cfg.nodes.values() : Object.values(fn.cfg.nodes)) : [];
      for (const n of nodes) if (n && n.kind === 'assign' && typeof n.target === 'string' && !n.target.includes('.')) set.add(n.target);
      ix.bound.set(fn.qid, set);
    }
    return set.has(name);
  };
  let frontier = [cg.functions.get(callContext._currentFnQid)].filter(Boolean);
  const seen = new Set();
  for (let hop = 0; frontier.length && hop < 8; hop++) {
    const next = [];
    for (const fn of frontier) {
      if (seen.has(fn.qid)) continue;
      seen.add(fn.qid);
      if (boundIn(fn)) return true;
      const parts = String(fn.qid).split('::');
      const scope = parts.length >= 3 ? parts[parts.length - 2] : null;
      if (!scope || scope === 'top') continue;
      for (const parent of (ix.byFile.get(fn.file) || new Map()).get(scope) || []) next.push(parent);
    }
    frontier = next;
  }
  return false;
}
const _shadowedGlobal = (hit, name, callContext) => !!hit && !!hit.match && hit.match.type === 'global' && _isJsFile(_currentFile) && _locallyBound(name, callContext);

function exprIsSource(expr, callContext) {
  if (!expr) return null;
  if (expr.kind === 'member') {
    const hit = matchSource(expr, _currentFile);
    if (hit && !(expr.object && expr.object.kind === 'ident' && _shadowedGlobal(hit, expr.object.name, callContext))) return hit;
  }
  // R3 (PRD §5): call-shaped sources (r.FormValue(), r.URL.Query(), c.Query()).
  // Previously only member reads were recognized, so Go's call-style sources
  // never tainted the assignment target. matchSource now resolves call sources.
  if (expr.kind === 'call') {
    const receiverType = _receiverTypeFor(expr.callee, callContext);
    const hit = matchSource(expr, _currentFile, receiverType);
    if (hit) return hit;
  }
  // Taint-recall PRD (80%): bare-identifier GLOBAL sources — PHP's $_GET/
  // $_POST/$_REQUEST/$_SERVER, Ruby's params/cookies/session/ENV, JS's
  // location — referenced DIRECTLY (not first assigned to a local, not a
  // member-read off them) were completely unreachable here. matchSource
  // itself has always supported a bare-ident branch (GLOBAL_INDEX lookup by
  // the identifier's own name), but neither this function nor exprTaint's
  // early check ever called it for expr.kind === 'ident' — only
  // 'member'/'call'. So `header("X: " . $_GET)` (or any shape where a
  // global is read directly rather than through member/subscript access)
  // never tainted anything, no matter how the value was actually used.
  // Confirmed via a real corpus fixture whose PHP parser also mis-splits
  // `$_GET["trace"]`'s string literal, leaving a bare `$_GET` ident in a
  // template's parts — this fix makes that residue still count, which is
  // the right behavior regardless of that separate mis-split bug.
  if (expr.kind === 'ident') {
    const hit = matchSource(expr, _currentFile);
    if (hit && !_shadowedGlobal(hit, expr.name, callContext)) return hit;
  }
  if (expr.kind === 'member' && expr.object) {
    return exprIsSource(expr.object, callContext);
  }
  return null;
}

const _SQL_KEYWORDS = /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|UNION|WHERE|FROM|JOIN|INTO|VALUES|SET|EXEC|EXECUTE)\b/i;
const _HTML_META = /[<>'"&]|innerHTML|outerHTML|document\.write/;

function _literalPartsOfExpr(expr) {
  if (!expr) return [];
  if (expr.kind === 'literal') return [String(expr.value || '')];
  if (expr.kind === 'tpl') return (expr.parts || []).filter(p => p.kind === 'literal').map(p => String(p.value || ''));
  if (expr.kind === 'binary') return [..._literalPartsOfExpr(expr.left), ..._literalPartsOfExpr(expr.right)];
  return [];
}

function literalSkeletonMatchesFamily(expr, cwe) {
  const literals = _literalPartsOfExpr(expr);
  if (!literals.length) return true;
  const joined = literals.join(' ');
  if (!joined.trim()) return true;
  if (cwe === 'CWE-89' || cwe === 'CWE-943') return _SQL_KEYWORDS.test(joined);
  if (cwe === 'CWE-79') return _HTML_META.test(joined);
  // Taint-recall PRD (80%): CWE-78 (command injection) deliberately does NOT
  // require the STATIC portion of the concat to contain a shell
  // metacharacter. The SQL/HTML checks above make sense because their sinks
  // (a generic `.raw()`/`.query()` call, an `innerHTML` assignment) can
  // legitimately carry non-SQL, non-HTML strings — the skeleton check filters
  // those out. Command-injection's sink catalog has no such ambiguity: every
  // CWE-78 entry (`os.system`, `subprocess.call`, `Runtime.exec`,
  // `child_process.exec`, …) is an unambiguous shell-execution API, so a
  // tainted argument reaching one is inherently suspicious regardless of what
  // the static prefix looks like. Requiring a metacharacter in the STATIC
  // portion gets the vulnerability backwards: the textbook shape is
  // `exec("ping " + host)` — the attacker supplies the metacharacter via the
  // TAINTED value, not the template, so the static prefix is legitimately
  // metacharacter-free in the overwhelmingly common case. Confirmed this was
  // blocking CVE-2016-10033-java-cmdi's exact real-world shape; found while
  // investigating this PRD's Java chained-call fix and left deferred until
  // now, when the corpus's Tier 2/3 audit showed it plausibly gates a large
  // fraction of the whole command-injection family, not just one entry.
  if (cwe === 'CWE-78') return true;
  return true;
}

// Shared sink-matching logic for a call expression, regardless of whether
// that call appears in statement position (`case 'call'`) or on an
// assignment's right-hand side (`case 'assign'`). Split into two parts
// (compute, then emit) so `case 'call'` can compute `cat`/`argTaints` at its
// original position — BEFORE the mutated-param / Object.assign / array-taint
// passes that follow it read and rely on those values, and that themselves
// mutate `state` and `callContext._taintSources` in ways the finding-emission
// step (further below, unchanged position) must observe — while still
// sharing the actual matching + emission code with `case 'assign'`, which has
// no such ordering constraint. Extracted rather than duplicated: this
// repository has twice had a rule implemented at one call site and re-broken
// by the next change.

// calleeExpr / argExprs: the IR nodes for the call's callee and arguments.
// state: the taint-state Set to evaluate argument taint against.
// callContext: context from the engine (contains _cha for CHA lookups).
// Returns { cat, argTaints }.
// E2-02: a member call through an imported PROJECT module (`util.exec(c)` where `util` is `require('./util')`) calls that module's own
// function, whatever it is named. The catalog matches sinks by callee name, so `util.exec` looked like child_process's `exec` and every
// caller of a helper called `exec`/`query`/`send` was reported as a sink. When the import resolves to a function in this project the sink
// match is dropped: the helper's body is analysed through its summary, so a real sink inside it is still found, at the real line.
function _isInternalModuleCall(calleeExpr, callContext) {
  let text = null;
  if (calleeExpr && calleeExpr.kind === 'member' && typeof calleeExpr.prop === 'string' && calleeExpr.object && calleeExpr.object.kind === 'ident') text = `${calleeExpr.object.name}.${calleeExpr.prop}`;
  else if (calleeExpr && calleeExpr.kind === 'ident' && typeof calleeExpr.name === 'string') text = calleeExpr.name; // `const { exec } = require('./util'); exec(c)`
  else if (typeof calleeExpr === 'string') text = calleeExpr; // the Python frontend's dotted callee: a call of the module's own `post(..)` is not a library sink
  if (!text) return false;
  const mi = callContext && callContext._callGraph && callContext._callGraph.moduleIndex;
  if (!mi || !_currentFile) return false;
  try { return mi.resolveCall(_currentFile, text).status === 'resolved'; } catch { return false; }
}

// The field-by-field literal rules use the access paths parser-js.js produces (`o.cmd`, `arr.0`). The other parsers lower subscripts and
// comprehensions to different path shapes (`d.[]`), so the rules apply to JavaScript and TypeScript only; elsewhere the whole-value rule is unchanged.
const _JS_FILE = /\.(?:[cm]?[jt]sx?)$/i;
function _isJsFile(file) { return typeof file === 'string' && _JS_FILE.test(file); }

function _arrayLiteralTaint(expr, prefix, state, callContext, bracket = false) {
  const out = { whole: false, paths: [] };
  (expr.elements || []).forEach((el, i) => {
    if (!el) return;
    // Haskell reads a tuple component as the member `[i]` (haskell-ir.js bindPattern), so its paths are written that way (`bracket`).
    const seg = bracket ? `[${i}]` : String(i);
    const path = prefix ? `${prefix}.${seg}` : seg;
    if (el.kind === 'object') {
      const inner = _objectLiteralTaint(el, path, state, callContext);
      if (inner.whole) out.paths.push(path);
      out.paths.push(...inner.paths);
    } else if (el.kind === 'array' && !(el.spreads && el.spreads.length)) {
      const inner = _arrayLiteralTaint(el, path, state, callContext);
      if (inner.whole) out.paths.push(path);
      out.paths.push(...inner.paths);
    } else if (exprTaint(el, state, callContext)) out.paths.push(path);
  });
  return out;
}

const _isHsFile = (file) => /\.l?hs$/i.test(file || '');

// The options every call-site entry state is built with: Haskell records enter by field (round 10), and in a JavaScript or TypeScript file an
// object literal argument enters by field too (`_objectLiteralTaint` under the parameter's name), so `f({ root, decision: tainted })` taints
// `<obj>.decision` in the callee and not `root`. Found on this repository's own code: six flows from a clean sibling of a tainted field.
// The plain-call site (a call that is a statement) never seeded Haskell records by field; `hsFields` keeps that site as it was measured.
function _entryOpts(state, callContext, hsFields = true) {
  return {
    // JavaScript and TypeScript too: an object passed as a variable enters the callee by its tainted fields (the W2 widening stays for the
    // languages whose benchmark shapes read fields back through getters the access-path lattice cannot see).
    fieldPaths: (hsFields && _isHsFile(_currentFile)) || _isJsFile(_currentFile),
    literalFields: _isJsFile(_currentFile) ? (arg, name) => _objectLiteralTaint(arg, name, state, callContext) : undefined,
  };
}

function _objectLiteralTaint(expr, prefix, state, callContext) {
  const out = { whole: false, paths: [] };
  for (const p of expr.props || []) {
    if (!p || !p.value) continue;
    if (p.spread) {
      // `{ ...a }` copies the fields of `a`: a tainted FIELD of `a` stays that field, a wholly tainted `a` (or a spread of something that is not
      // a plain variable, such as a request object) has unknown keys and taints everything.
      const sp = accessPathOf(p.value);
      if (sp && !isCoveredBy(state, sp) && !exprIsSource(p.value, callContext)) {
        for (const st of state) if (typeof st === 'string' && st.startsWith(`${sp}.`)) out.paths.push(prefix ? `${prefix}.${st.slice(sp.length + 1)}` : st.slice(sp.length + 1));
      } else if (exprTaint(p.value, state, callContext)) out.whole = true;
      continue;
    }
    if (p.key === '*' || typeof p.key !== 'string') { if (exprTaint(p.value, state, callContext)) out.whole = true; continue; }
    const path = prefix ? `${prefix}.${p.key}` : p.key;
    // a later explicit key overrides whatever an earlier spread brought in under that name
    out.paths = out.paths.filter((q) => q !== path && !q.startsWith(`${path}.`));
    if (p.value.kind === 'object') {
      const inner = _objectLiteralTaint(p.value, path, state, callContext);
      if (inner.whole) out.paths.push(path); // unknown keys below: the whole sub-object
      out.paths.push(...inner.paths);
    } else if (exprTaint(p.value, state, callContext)) out.paths.push(path);
  }
  return out;
}

// E2-03: a function defined INSIDE the one being analysed (`const f = () => exec(c)`) reads the caller's variables without receiving them as
// parameters. When such a callee is entered, the caller's tainted paths whose root is not one of the callee's own parameters are carried in as
// its entry state, so `c` is tainted inside `f`. Lexical nesting comes from the qid (`file::<enclosing function>::name@line`); a callee defined
// at module level or elsewhere gets nothing extra. An assignment inside the callee still kills the taint, as it would anywhere.
function _withCapturedTaint(entry, fn, state, callContext) {
  if (!fn || typeof fn.qid !== 'string' || !callContext || !callContext._currentFnQid) return entry;
  const callee = fn.qid.split('::');
  const caller = String(callContext._currentFnQid).split('::');
  if (callee.length < 3 || caller.length < 3 || callee[0] !== caller[0]) return entry;
  const callerName = caller[caller.length - 1].replace(/@\d+$/, '');
  if (callee[1] !== callerName || callee[1] === '<module>') return entry;
  const params = new Set(fn.params || []);
  let out = entry;
  for (const p of state) {
    const root = String(p).split('.')[0];
    if (params.has(root)) continue;
    if (out === entry) out = new Set(entry);
    out.add(p);
  }
  return out;
}

// E2-04: callbacks. A function passed as an argument runs later with values the call site supplies, so its parameters can be tainted. Two
// shapes are recognised, both resolved structurally and never by guessing:
//   1. promise and iterator methods (`p.then(cb)`, `list.map(cb)`): the callback's first parameter receives the RECEIVER's value, so it is
//      tainted when the receiver expression is (a call, an awaited value, a path);
//   2. a project function that CALLS its own parameter (`function later(v, cb) { cb(v); }`): the callback's parameter k is tainted when the
//      argument that function passes at position k derives from one of its own tainted parameters.
// Each tainted parameter becomes a `_higherOrderInvocations` entry, which the engine already consumes by analysing the callback with that
// parameter tainted.
const _RECEIVER_TO_CALLBACK = /^(?:then|catch|finally|map|forEach|filter|flatMap|find|findLast|some|every|reduce|reduceRight|sort)$/;
function _recordCallbackInvocations(node, state, callContext) {
  if (!node || !Array.isArray(node.args) || !node.args.length) return;
  const push = (cb, paramIndex, via) => {
    callContext._higherOrderInvocations = callContext._higherOrderInvocations || [];
    callContext._higherOrderInvocations.push({ callee: cb.kind === 'ident' ? cb.name : null, calleeQid: cb.kind === 'function-value' ? (cb.qid || null) : null, paramIndex, taintedParam: true, line: node.line, via });
  };
  const isCb = (a) => a && (a.kind === 'function-value' || a.kind === 'ident');
  const callee = node.callee;
  if (callee && callee.kind === 'member' && typeof callee.prop === 'string' && _RECEIVER_TO_CALLBACK.test(callee.prop) && isCb(node.args[0]) && callee.prop !== 'catch') {
    if (exprTaint(callee.object, state, callContext)) push(node.args[0], callee.prop === 'reduce' || callee.prop === 'reduceRight' ? 1 : 0, `receiver:${callee.prop}`);
  }
  // 2. project function that invokes its own callback parameter
  const target = _resolveCalleeForSummary(node.callee, callContext, Array.isArray(node.args) ? node.args.length : undefined);
  const fn = target && target.fn;
  if (!fn || !Array.isArray(fn.params) || !Array.isArray(fn.calls)) return;
  node.args.forEach((cb, i) => {
    if (!isCb(cb)) return;
    const cbParam = fn.params[i];
    if (!cbParam) return;
    for (const inv of fn.calls) {
      if (inv.callee !== cbParam) continue;
      (inv.args || []).forEach((innerArg, k) => {
        const root = innerArg && innerArg.kind === 'ident' ? innerArg.name : (accessPathOf(innerArg) || '').split('.')[0];
        const j = root ? fn.params.indexOf(root) : -1;
        if (j >= 0 && j !== i && node.args[j] && exprTaint(node.args[j], state, callContext)) push(cb, k, 'user-callback');
      });
    }
  });
}

function _matchCallCatalog(calleeExpr, argExprs, state, callContext) {
  const receiverType = _receiverTypeFor(calleeExpr, callContext);
  let cat = matchSinkOrSanitizer(calleeExpr, _currentFile, receiverType);
  if (Array.isArray(cat) && _isInternalModuleCall(calleeExpr, callContext)) {
    const kept = cat.filter((e) => e.kind !== 'sink');
    cat = kept.length ? kept : null;
  }
  const argTaints = (argExprs || []).map(a => exprTaint(a, state, callContext));
  return { cat, argTaints };
}

// Sanitizer callees observed on an expression.
//
// The engine deliberately does NOT let a sanitizer kill taint. A blanket
// "any sanitizer clears the flow" rule scores well on benchmarks and silently
// drops a real SQL injection whenever the code applied an HTML escaper — the
// C/C++ catalog work already found strncpy/snprintf tagged effect:'strip' when
// they bound length rather than sanitising content. So the walk RECORDS which
// sanitizers touched the value and hands them to sanitizer-gate.js, which
// labels the finding, and the proof gate demotes it. Recall-preserving, same
// precedent as falsification.js / proof-gate.js: never removed, never
// severity-touched.
// Calls that UNDO an encoding. The catalog has no entry for these — it models
// sanitizers, and a decoder is the opposite — so they would never be recorded
// on the path and `sanitizer-gate.js` could not see them.
//
// Measured by bench/mutation: `he.decode(escapeHtml(req.query.name))` reaching
// an HTML sink was labelled SANITIZED. The decode puts back exactly what the
// escape removed, so that was a missed XSS reported as clean.
//
// Deliberately a NAME list rather than a catalog kind: these are not analysis
// entries with families and effects, they are a short list of well-known
// inverses, and the gate maps them to the family they reverse.
const _UNSANITIZER_CALLEES = new Set([
  'unescape', 'unescapeHtml', 'unescapeHtml3', 'unescapeHtml4',
  'StringEscapeUtils.unescapeHtml3', 'StringEscapeUtils.unescapeHtml4',
  'he.decode', 'entities.decode', 'html.decode', 'decodeHTML',
  'decodeHTMLStrict', 'decodeEntities', 'html.unescape',
  'html_entity_decode', 'htmlspecialchars_decode', '_.unescape', 'lodash.unescape',
  'decodeURI', 'decodeURIComponent', 'unquote', 'unquote_plus',
  'URLDecoder.decode', 'urldecode', 'querystring.unescape',
]);

// `callee` is an IR NODE, not a string: `{kind:'ident',name:'escapeHtml'}` or
// `{kind:'member',object:{kind:'ident',name:'he'},prop:'decode'}`. Flattened to
// the dotted form the name list is written in, plus the bare leaf so a call
// through an alias (`const {decode} = he`) still matches on an unambiguous name.
function _calleeNames(callee) {
  if (!callee || typeof callee !== 'object') return [];
  if (callee.kind === 'ident' && callee.name) return [callee.name];
  if (callee.kind === 'member' && callee.prop) {
    const obj = callee.object;
    const base = obj && obj.kind === 'ident' && obj.name ? obj.name : null;
    return base ? [`${base}.${callee.prop}`, callee.prop] : [callee.prop];
  }
  return [];
}

// SARD_80_F1 W3.2 — guard-predicate narrowing. `_calleeNames` only handles
// an OBJECT-shaped callee (Babel's `{kind:'ident'|'member',...}`); the five
// hand-rolled parsers (C#/Go/Kotlin/PHP/Ruby) plus Java/Python instead emit
// a flat, dot-joined STRING callee (per ir/CLAUDE.md) — `is_numeric` or
// `int.TryParse`, never a structured node. This normalizes both shapes to
// the same {full, bare-leaf} name pair `GUARD_PREDICATES` matches against.
function _bareCalleeNames(callee) {
  if (typeof callee === 'string') {
    const parts = callee.split('.');
    return [callee, parts[parts.length - 1]];
  }
  return _calleeNames(callee);
}

// A hand-picked, deliberately CONSERVATIVE set of validating predicates
// that, when used as an if-statement's CONDITION and observed true, prove
// the checked variable cannot carry injection metacharacters on the TRUE
// branch specifically — never on the false branch (a guard that FAILS says
// nothing about the value's safety, so that edge, and any code after an
// if-with-no-else, keeps the original tainted state unchanged). Each entry
// names the callees that count as this guard and which argument holds the
// checked variable. Deliberately narrow for this first landing: a regex-
// based guard (`preg_match('/^\d+$/', $x)`) needs the PATTERN itself
// validated as a fully-anchored numeric literal to be sound, and an
// allow-list guard (`in_array($x, $allow, true)`) needs `$allow` resolved
// to a literal array — both are real, documented follow-ups, not attempted
// here to keep this landing's soundness easy to verify.
const GUARD_PREDICATES = [
  // PHP: is_numeric/ctype_* — a string that PASSES is provably digits-only
  // (or alnum), which cannot carry SQL/XPath/shell/LDAP metacharacters.
  { names: ['is_numeric', 'ctype_digit', 'ctype_alnum'], argIndex: 0 },
  // Java: Apache Commons / Spring's StringUtils.isNumeric(x).
  { names: ['StringUtils.isNumeric', 'isNumeric'], argIndex: 0 },
  // C#: `if (int.TryParse(x, out n))` and its numeric-type siblings. Each
  // full dotted name is listed explicitly (not a bare 'TryParse' catch-all)
  // to avoid over-matching an unrelated same-named helper method.
  {
    names: [
      'int.TryParse', 'Int32.TryParse', 'long.TryParse', 'Int64.TryParse',
      'double.TryParse', 'decimal.TryParse', 'float.TryParse',
      'uint.TryParse', 'short.TryParse', 'byte.TryParse',
    ],
    argIndex: 0,
  },
  // URL-safety predicates: Django's `url_has_allowed_host_and_scheme(url, allowed_hosts=...)` and `is_safe_url`, ASP.NET's
  // `Url.IsLocalUrl`, and the same-named helpers the scan assembly's text layer accepts (`_REDIRECT_GUARD_RE`). A URL that passes is
  // this host's own. Narrowing is total, as for the numeric predicates: the one weakness class where a same-host URL still matters is
  // open redirect, which is exactly what passing the predicate rules out.
  { names: ['url_has_allowed_host_and_scheme', 'is_safe_url', 'IsLocalUrl', 'Url.IsLocalUrl', 'isLocalUrl', 'is_safe_redirect_url',
    '_is_safe_redirect_url', 'isSafeRedirect', 'is_safe_redirect', 'safe_redirect', 'isSafeRedirectUrl'], argIndex: 0 },
];

// Does `cond` (an if-statement's condition expression) recognizably guard a
// currently-tainted variable per `GUARD_PREDICATES`? Returns that variable's
// access path (to narrow on the true-branch edge only) or null.
function _guardNarrowsVar(cond, state) {
  if (!cond || cond.kind !== 'call') return null;
  const names = _bareCalleeNames(cond.callee);
  for (const g of GUARD_PREDICATES) {
    if (!g.names.some((n) => names.includes(n))) continue;
    const arg = cond.args && cond.args[g.argIndex];
    const path = arg && accessPathOf(arg);
    if (path && isCoveredBy(state, path)) return path;
  }
  // A project's own predicate NAMED for redirect safety (`safe_for_redirect(url)`, `_allow_redirect(url)`, `_is_safe_next_url(url)`,
  // `isRedirectAllowed(url)`), used as the condition, on its first argument. The name has to say both things: a safety word and the
  // redirect target. `is_valid_url` (syntax only) and `should_redirect` (a decision, not a check of the URL) do not qualify.
  if (names.some((n) => _REDIRECT_PREDICATE_NAME.test(String(n).slice(String(n).lastIndexOf('.') + 1)))) {
    const arg = cond.args && cond.args[0];
    const path = arg && accessPathOf(arg);
    if (path && isCoveredBy(state, path)) return path;
  }
  return null;
}
const _REDIRECT_PREDICATE_NAME = new RegExp(
  '^_*(?:is_?)?(?:safe|allow|allowed|allows|valid|validate|trusted|local|internal|permitted|same_?origin)(?:_?(?:for|to))?_?(?:redirect|next|return)(?:_?(?:url|uri|path|target|to))?$'
  + '|^_*(?:is_?)?(?:redirect|next|return)(?:_?(?:url|uri|path|target))?_?(?:is_?)?(?:safe|allowed|valid|trusted|local|internal|permitted)$', 'i');

// Membership in a CLOSED collection: `ALLOWED.includes(v)` / `.has(v)` (JavaScript), `v in ALLOWED` (Python), `in_array($v, $ALLOWED)`
// (PHP), `ALLOWED.contains(v)` (Java, Kotlin), `ALLOWED.include?(v)` (Ruby), where the collection is a literal or a name every binding in
// the file or the function gives a closed value (`_closedExpr`: an array, Set or record of literals). A value that is in it is one of the
// constants. Found on a Vite dev-server plugin that served only the file names of a constant list and was reported as path traversal.
function _allowlistGuardVar(cond, state, callContext) {
  if (!cond) return null;
  let coll = null;
  let val = null;
  if (cond.kind === 'call') {
    const c = cond.callee;
    const leaf = typeof c === 'string' ? c.slice(c.lastIndexOf('.') + 1) : (c && c.kind === 'member' ? c.prop : (c && c.kind === 'ident' ? c.name : null));
    const args = cond.args || [];
    if (/^(?:includes|has|contains|include\?)$/.test(leaf || '') && args.length === 1) {
      val = args[0];
      coll = c && c.kind === 'member' ? c.object : (typeof c === 'string' && c.includes('.') ? { kind: 'ident', name: c.slice(0, c.lastIndexOf('.')) } : null);
    } else if (leaf === 'in_array' && args.length >= 2) { val = args[0]; coll = args[1]; }
  } else if (cond.kind === 'binary' && /^(?:in|In)$/.test(String(cond.op))) { val = cond.left; coll = cond.right; }
  if (!coll || !val || !_closedExpr(coll, callContext)) return null;
  const path = accessPathOf(val);
  return path && isCoveredBy(state, path) ? path : null;
}

// The access paths an if-condition proves safe on its TRUE branch (`then`) and on its FALSE branch (`else`): a recognised predicate, a
// regex test or an allowlist membership narrows the checked variable where it holds; `a && b` narrows where both hold; `!a` swaps the
// branches; `!a || !b` narrows the false branch, where both hold. The false-branch narrowing needs no exit check: the join after an `if`
// without `else` merges the unnarrowed then-state back in, as every other edge is merged, so `if (!ok(x)) { log(); } sink(x)` keeps
// its finding and `if (!ok(x)) return; sink(x)` loses it. Null when the condition proves nothing.
function _guardNarrowing(cond, state, callContext) {
  const whenTrue = (c, depth) => {
    if (!c || depth > 8) return [];
    if (c.kind === 'unary') return whenFalse(c.operand, depth + 1);
    if (c.kind === 'logical' && /^(?:&&|and)$/.test(String(c.op))) return [...whenTrue(c.left, depth + 1), ...whenTrue(c.right, depth + 1)];
    const p = _guardNarrowsVar(c, state) || _regexTestGuardNarrowsVar(c, state) || _allowlistGuardVar(c, state, callContext);
    return p ? [p] : [];
  };
  const whenFalse = (c, depth) => {
    if (!c || depth > 8) return [];
    if (c.kind === 'unary') return whenTrue(c.operand, depth + 1);
    if (c.kind === 'logical' && /^(?:\|\||or)$/.test(String(c.op))) return [...whenFalse(c.left, depth + 1), ...whenFalse(c.right, depth + 1)];
    return [];
  };
  const then = whenTrue(cond, 0);
  const els = whenFalse(cond, 0);
  return then.length || els.length ? { then, else: els } : null;
}

// Next-gen taint capability #2 — regex-validation guard narrowing (JS/TS).
// Recognizes the idiom `if (<regex-literal>.test(x)) { ... }` — `parser-js.js`
// lowers a regex literal's own `.test(...)` call to `{kind:'call',
// callee:{kind:'member', object:{kind:'literal', value:RegExp, isRegex:true},
// prop:'test'}, args:[x]}`. When the literal's pattern is
// `isSafeValidationPattern`-safe, an OBSERVED true return proves `x` cannot
// carry injection metacharacters, same soundness contract and TRUE-branch-
// only narrowing as `GUARD_PREDICATES`/`_guardNarrowsVar` above. Deliberately
// narrow for this landing, same "documented follow-up" precedent as that
// function's own header comment: a regex bound to a variable first
// (`const re = /.../; if (re.test(x))`) is not resolved back to its literal —
// this engine has no constant-propagation map for local variable bindings to
// reuse here, and adding one is a real, separate piece of work.
function _regexTestGuardNarrowsVar(cond, state) {
  if (!cond || cond.kind !== 'call') return null;
  const callee = cond.callee;
  if (!callee || typeof callee !== 'object' || callee.kind !== 'member' || callee.prop !== 'test') return null;
  const obj = callee.object;
  if (!obj || obj.kind !== 'literal' || !obj.isRegex || !(obj.value instanceof RegExp)) return null;
  if (!isSafeValidationPattern(obj.value)) return null;
  const arg = cond.args && cond.args[0];
  const path = arg && accessPathOf(arg);
  if (path && isCoveredBy(state, path)) return path;
  return null;
}

function _unsanitizersInExprTree(expr, out) {
  if (!expr || typeof expr !== 'object') return;
  if (expr.kind === 'call') {
    for (const n of _calleeNames(expr.callee)) {
      // The bare leaf is accepted only when it is unambiguous on its own.
      // `decode` is not — jwt.decode, base64 decode, protobuf decode — and
      // matching it would void correct sanitization claims all over the tree.
      if (n === 'decode') continue;
      if (_UNSANITIZER_CALLEES.has(n)) { out.add(n); break; }
    }
  }
  for (const k of ['left', 'right', 'callee', 'object', 'property', 'value']) {
    if (expr[k] && typeof expr[k] === 'object') _unsanitizersInExprTree(expr[k], out);
  }
  for (const k of ['args', 'parts', 'branches', 'elements']) {
    if (Array.isArray(expr[k])) for (const e of expr[k]) _unsanitizersInExprTree(e, out);
  }
  if (Array.isArray(expr.props)) for (const p of expr.props) _unsanitizersInExprTree(p && p.value, out);
}

// Does an expression carry a VALUE a sanitizer could act on (a variable, a member read, another call), or only literals? `T.length "build "`
// measures a literal: it stands beside the tainted value (`T.drop (T.length "build ") msg`), nothing tainted passes through it, and it
// sanitizes nothing. Recording it labelled a websocket message reaching a shell "sanitized via Data.Text.length" (round 8 of the Haskell work).
function _carriesValue(expr, depth = 0) {
  if (!expr || typeof expr !== 'object' || depth > 40) return false;
  if (expr.kind === 'ident' || expr.kind === 'member' || expr.kind === 'call' || expr.kind === 'this') return true;
  if (expr.kind === 'literal') return false;
  for (const k of ['left', 'right', 'object', 'property', 'value', 'test', 'consequent', 'alternate']) if (expr[k] && typeof expr[k] === 'object' && _carriesValue(expr[k], depth + 1)) return true;
  for (const k of ['args', 'parts', 'branches', 'elements']) if (Array.isArray(expr[k]) && expr[k].some((e) => _carriesValue(e, depth + 1))) return true;
  if (Array.isArray(expr.props) && expr.props.some((p) => p && _carriesValue(p.value, depth + 1))) return true;
  return false;
}

function _sanitizersInExprTree(expr, out) {
  if (!expr || typeof expr !== 'object') return;
  if (expr.kind === 'call' && (expr.args || []).some((a) => _carriesValue(a)) ) {
    const cat = matchSinkOrSanitizer(expr.callee, _currentFile);
    if (cat) {
      for (const e of cat) {
        if (e.kind === 'sanitizer' && e.match && e.match.callee) out.add(e.match.callee);
      }
    }
  }
  for (const k of ['left', 'right', 'callee', 'object', 'property', 'value']) {
    if (expr[k] && typeof expr[k] === 'object') _sanitizersInExprTree(expr[k], out);
  }
  for (const k of ['args', 'parts', 'branches', 'elements']) {
    if (Array.isArray(expr[k])) for (const e of expr[k]) _sanitizersInExprTree(e, out);
  }
  if (Array.isArray(expr.props)) for (const p of expr.props) _sanitizersInExprTree(p && p.value, out);
}

// Sanitizers applied to `expr`: those called inline within it, plus those
// Un-sanitizers applied to `expr`, by the same rule: inline in the expression,
// or inherited from a variable it reads. The inheritance half is what makes it
// work at all — `const escaped = escapeHtml(x); const name = he.decode(escaped);
// sink(name)` puts the decode on an ASSIGNMENT, so an expression-tree walk of
// the sink argument sees only `name` and would never find it.
function _unsanitizersForExpr(expr, callContext) {
  const out = new Set();
  _unsanitizersInExprTree(expr, out);
  const byVar = callContext && callContext._unsanitizersByVar;
  if (byVar && byVar.size) {
    const vars = new Set();
    _collectExprVars(expr, vars);
    for (const v of vars) {
      const s = byVar.get(v);
      if (s) for (const n of s) out.add(n);
    }
  }
  return out;
}

// recorded against any variable it reads (`const safe = escapeHtml(x); sink(safe)`).
function _sanitizersForExpr(expr, callContext) {
  const out = new Set();
  _sanitizersInExprTree(expr, out);
  const byVar = callContext && callContext._sanitizersByVar;
  if (byVar && byVar.size) {
    const vars = new Set();
    _collectExprVars(expr, vars);
    for (const v of vars) {
      const s = byVar.get(v);
      if (s) for (const n of s) out.add(n);
    }
  }
  return out;
}

// Sound taint-kill for TYPE-COERCION sanitizers (SARD_80_F1_SCANNER_PRD.md).
//
// Every OTHER sanitizer in this engine only ever DEMOTES (sanitizer-gate.js /
// proof-gate.js), never kills taint outright — the well-documented reason is
// that a sanitizer's effect is family-specific (`htmlspecialchars` does
// nothing for SQLi), so killing taint on ANY sanitizer call would silently
// drop a real vulnerability whenever an unrelated escaper happened to sit on
// the path. A catalog entry tagged `appliesTo: ['*']` is categorically
// different: it is registered specifically because it changes the VALUE'S
// TYPE (intval, filter_var(..., FILTER_VALIDATE_INT), parseInt, Integer.parseInt,
// strconv.Atoi, ...), not because it neutralizes one syntax. A value that has
// gone through a genuine type coercion cannot carry injection syntax for ANY
// string-based family at once — the same reasoning that forbids a blanket
// kill for family-specific sanitizers affirmatively REQUIRES one here, or
// every one of these 17+ catalog entries does nothing but cost confidence
// point.
//
// Scoped tightly: only fires when `expr` IS ITSELF a direct call whose own
// callee catalog-matches a universal sanitizer — never a guess, never
// something buried deeper in an unrelated expression tree (that's what
// `_sanitizersForExpr` already recall-preservingly handles for the DEMOTE
// path). `data = intval($_GET['x']);` fires this; `data = "x=" . intval($y);`
// (the coercion is only PART of the value) does not, and correctly still
// gets full taint tracking on the concatenation.
// Shared with _sinkFindingsForCall's identical sink-side check (below): a
// `requireLiteralArg` gate applies equally to a SANITIZER entry whose
// effectiveness depends on which literal was passed (`filter_var($x,
// FILTER_VALIDATE_INT)` genuinely coerces; `filter_var($x,
// FILTER_SANITIZE_STRING)` or a bare `filter_var($x)` does not — both are the
// SAME callee, distinguished only by this argument). Fails CLOSED: a missing
// or non-literal arg does not satisfy the requirement, same direction every
// other precision gate in this file takes when evidence is unavailable.
const _SHELL_SCRIPT_FLAG = /^(?:-c|\/c|-Command|-command|\/C)$/;
function _shellScriptElementTainted(arrExpr, state, callContext) {
  if (!arrExpr || arrExpr.kind !== 'array' || arrExpr.spreads) return false;
  const els = arrExpr.elements || [];
  const i = els.findIndex((x) => x && x.kind === 'literal' && _SHELL_SCRIPT_FLAG.test(String(x.value)));
  return i >= 0 && !!els[i + 1] && exprTaint(els[i + 1], state, callContext);
}
// The text of a literal or a dotted constant (`ContentType.Text.Plain`), tested against `pattern`; any other shape is
// not evidence and never matches.
function _argConstantText(a) {
  if (!a) return null;
  if (a.kind === 'literal') return String(a.value ?? '');
  if (a.kind === 'ident') return a.name;
  if (a.kind === 'member' && typeof a.prop === 'string') { const o = _argConstantText(a.object); return o === null ? null : `${o}.${a.prop}`; }
  return null;
}
function _argConstantMatches(a, pattern) {
  const t = _argConstantText(a);
  return t !== null && new RegExp(pattern, 'i').test(t);
}

function _literalArgSatisfied(argExprs, requireLiteralArg) {
  const { index, pattern } = requireLiteralArg;
  const checkArg = (argExprs || [])[index];
  return !!checkArg && checkArg.kind === 'literal' && new RegExp(pattern).test(String(checkArg.value));
}

// QA-006: `match.requireStaticPrefix` -- the leading STATIC text of an argument that is partly tainted.
// `header("Location: " . $next)` is an open redirect while `header("X-Trace: " . $v)` is only header injection;
// both are the same callee, told apart by the literal text the tainted value is appended to. The prefix is
// read from the leftmost literal of a concatenation or template; a leading non-literal means the prefix is
// unknown and the requirement is NOT satisfied (fails closed, like requireLiteralArg).
function _leadingLiteral(expr) {
  if (!expr) return null;
  if (expr.kind === 'literal') return typeof expr.value === 'string' ? expr.value : String(expr.value ?? '');
  if (expr.kind === 'binary') return _leadingLiteral(expr.left);
  if (expr.kind === 'tpl') { const p0 = (expr.parts || [])[0]; return p0 && p0.kind === 'literal' ? String(p0.value ?? '') : null; }
  return null;
}
// The leftmost piece of a concatenation or template (an empty leading literal skipped), or the expression itself.
function _leadingPiece(expr) {
  if (!expr) return null;
  if (expr.kind === 'binary') return _leadingPiece(expr.left);
  if (expr.kind === 'tpl') {
    const parts = (expr.parts || []).filter((p) => !(p && p.kind === 'literal' && (p.value === '' || p.value == null)));
    return parts.length ? _leadingPiece(parts[0]) : null;
  }
  return expr;
}
// A URL whose destination is already fixed by the text in front of the first tainted piece: `https://host/` + x, `/app/` + x,
// `${BASE}/o/${x}`, `${BASE}?next=${x}`. The tainted value lands in the path, query or fragment of a host the code chose, so it
// cannot pick where a redirect goes. NOT fixed, and still reported: the tainted value first (`x + "/cb"`), a bare `/` in front of it
// (`"/" + x` with x = `/evil.example` is `//evil.example`), a host the literal has not closed (`"https://app" + x`, x = `.evil.example`),
// and an untainted value followed directly by the tainted one. Read from concatenations and templates only.
const _CARRIER_LOG = process.env.AGENTIC_SECURITY_CARRIER_LOG || '';
const _carriers = new Map();
let _carrierHooked = false;
// Development diagnostic (off unless AGENTIC_SECURITY_CARRIER_LOG names a file): for every sink the engine reports, the calls the value
// passed through on its way there, counted by weakness class. The ranked list is what a library fact is worth learning for. Names only.
// The calls on the way to an expression's value: those written in it, plus those recorded for the variables it reads.
function _carrierCallsOf(expr, callContext, out = new Set(), depth = 0) {
  if (!expr || typeof expr !== 'object' || depth > 12) return out;
  if (expr.kind === 'call') { const n = typeof expr.callee === 'string' ? expr.callee : _calleeNames(expr.callee)[0]; if (n) out.add(String(n)); }
  for (const k of ['left', 'right', 'callee', 'object', 'value']) if (expr[k] && typeof expr[k] === 'object') _carrierCallsOf(expr[k], callContext, out, depth + 1);
  for (const k of ['args', 'parts', 'branches', 'elements']) if (Array.isArray(expr[k])) for (const e of expr[k]) _carrierCallsOf(e, callContext, out, depth + 1);
  if (depth === 0 && callContext && callContext._carriersByVar) { const vars = new Set(); _collectExprVars(expr, vars); for (const v of vars) for (const n of callContext._carriersByVar.get(v) || []) out.add(n); }
  return out;
}
function _noteCarrier(name) {
  const lang = (/\.([A-Za-z0-9]+)$/.exec(_currentFile || '') || [])[1] || '?';
  const k = `${lang}\t${name}`;
  _carriers.set(k, (_carriers.get(k) || 0) + 1);
  if (_carrierHooked) return;
  _carrierHooked = true;
  process.on('exit', () => { try { _writeFileSync(_CARRIER_LOG, [..._carriers].sort((x, y) => y[1] - x[1]).map(([n, c]) => `${c}\t${n}`).join('\n') + '\n'); } catch { /* diagnostic only */ } });
}
const _CONCAT_OPS = new Set(['+', 'Add', '.', '..', '<>', '++']);
function _flattenConcat(expr, out, depth = 0) {
  if (!expr || depth > 24) { out.push(expr || null); return; }
  if (expr.kind === 'binary' && (expr.op == null || _CONCAT_OPS.has(expr.op))) { _flattenConcat(expr.left, out, depth + 1); _flattenConcat(expr.right, out, depth + 1); return; }
  if (expr.kind === 'tpl') { for (const p of expr.parts || []) _flattenConcat(p, out, depth + 1); return; }
  out.push(expr);
}
// Some frontends keep a string literal's own quotes in its value (Python, PHP); the text is what is between a matching pair.
function _unquoted(v) { return v.length >= 2 && /["'`]/.test(v[0]) && v[v.length - 1] === v[0] ? v.slice(1, -1) : v; }
function _hostFixedIdent(expr, callContext) {
  return !!(expr && expr.kind === 'ident' && callContext && callContext._hostFixedVars && callContext._hostFixedVars.has(expr.name));
}
// A call of a function of the scanned project whose summary, under this call's own arguments, says every tainted value it returns is a
// host-fixed URL (`def login_url(nxt): return "/login?next=" + nxt`). Read from the summary cache only: the taint walk of the same call
// has already computed it, and a summary that is not there proves nothing.
// A helper that returns its argument only where a recognised check holds (`if is_safe_url(u): return u` / `return "/"`): under this call's
// arguments no return carries taint, the function does return a value, and a recognised guard narrowed a value inside it. The call
// itself still reads as tainted (a call with a tainted argument always does), so this is the one place that result is used: the value
// counts as host-fixed for a redirect. Without the guard evidence (a helper that only returns constants) nothing changes.
function _returnChecked(ctx) { return !!ctx && ctx._returnTainted !== true && ctx._retSeen === true && ctx._narrowed === true; }
// Every value the function returns is a CONSTANT (`_closedExpr`: literals, compositions of literals, a local or module-level name bound
// only to one), so its result carries none of its arguments' text whatever they are. Positive evidence, not the absence of a tainted
// return: the walk finished (`_walkOpen`/`_walkCut`), at least one return with a value was seen and none was open, the function is not a
// generator (its yields are values the returns do not show), and the front end is one whose returns are explicit and lowered from a
// real syntax tree (JavaScript/TypeScript through Babel, Python through the stdlib `ast` helper). Read by exprTaint's `case 'call'`.
const _CONST_RETURN_FILE = /\.(?:[cm]?[jt]sx?|py)$/i;
function _returnConstant(ctx, fn) {
  return !!ctx && !!fn && ctx._returnTainted !== true && ctx._retSeen === true && ctx._retOpen !== true
    && ctx._walkCut !== true && !(ctx._walkOpen > 0)
    && fn.generator !== true && fn.approxIr !== true && _CONST_RETURN_FILE.test(fn.file || '');
}
/** The name `x` when `expr` is an operator-set base (or nothing) followed by exactly the identifier `x`; else null. */
function _operatorPrefixThenIdent(expr, state, callContext) {
  if (!expr || (expr.kind !== 'binary' && expr.kind !== 'tpl')) return null;
  const pieces = []; _flattenConcat(expr, pieces);
  if (pieces.length < 2) return null;
  const last = pieces[pieces.length - 1];
  if (!last || last.kind !== 'ident') return null;
  let base = false;
  for (const p of pieces.slice(0, -1)) {
    if (!p) return null;
    if (p.kind === 'literal') { if (String(p.value ?? '') !== '') return null; continue; }
    let t; try { t = exprTaint(p, state, callContext); } catch { return null; }
    if (!t || !_operatorOnlyValue(p, state, callContext)) return null;
    base = true;
  }
  return base ? last.name : null;
}
function _callReturnsHostFixed(expr, state, callContext) {
  if (!expr || expr.kind !== 'call' || !callContext || !callContext._summaryCache) return false;
  const target = _resolveCalleeForSummary(expr.callee, callContext, Array.isArray(expr.args) ? expr.args.length : undefined);
  if (!target) return false;
  const paramNames = _callParams(target.fn);
  let entry;
  try {
    entry = _withCapturedTaint(paramNames.length
      ? entryStateFromCall(paramNames, expr.args || [], state, (a) => exprTaint(a, state, callContext), _entryOpts(state, callContext))
      : new Set(), target.fn, state, callContext);
  } catch { return false; }
  const sum = callContext._summaryCache.get(target.qid, entry);
  if (sum && ((sum.returnTainted && sum.returnHostFixed) || sum.returnChecked === true)) return true;
  // The helper returns an operator-set base followed by one of its parameters: host-fixed exactly when that argument is a rooted,
  // host-fixed path here (`formatPath('/o/' + org + '/signin')`). A bare request value as the argument (`formatPath(next)`) is not.
  if (sum && sum.returnTainted && sum.returnOpPrefixIdent) {
    const i = paramNames.indexOf(sum.returnOpPrefixIdent);
    const arg = i >= 0 && Array.isArray(expr.args) ? expr.args[i] : null;
    if (arg && _hostFixedUrl(arg, state, callContext)) return true;
  }
  return false;
}
// Every tainted part of the value was set by the operator (the environment, configuration), none by a request or a parameter: read in
// place from the origin kinds, or from the summary of a helper that returns nothing else (`const base = () => process.env.APP_URL ?? d`).
function _operatorOnlyValue(expr, state, callContext, depth = 0) {
  if (!expr) return false;
  if (expr.kind === 'ident' && callContext && callContext._opOnlyVars && callContext._opOnlyVars.has(expr.name)) return true;
  // A fallback or a concatenation (`env('APP_URL') ?? 'http://localhost'`, `${base()}${suffix}`): operator-only when every
  // tainted part is, and at least one part is tainted. A helper call inside such an expression is judged by its summary below;
  // read flat, its origin was invisible and a base URL helper written with a default stopped being a base the operator set.
  if ((expr.kind === 'binary' || expr.kind === 'logical' || expr.kind === 'tpl') && depth < 12) {
    const parts = expr.kind === 'tpl' ? (expr.parts || []) : [expr.left, expr.right];
    let any = false;
    for (const p of parts) {
      if (!p || p.kind === 'literal') continue;
      let tainted;
      try { tainted = exprTaint(p, state, callContext); } catch { return false; }
      if (!tainted) continue;
      if (!_operatorOnlyValue(p, state, callContext, depth + 1)) return false;
      any = true;
    }
    return any;
  }
  if (expr.kind === 'call' && callContext && callContext._summaryCache) {
    const target = _resolveCalleeForSummary(expr.callee, callContext, Array.isArray(expr.args) ? expr.args.length : undefined);
    if (target) {
      const paramNames = _callParams(target.fn);
      let entry;
      try {
        entry = _withCapturedTaint(paramNames.length
          ? entryStateFromCall(paramNames, expr.args || [], state, (a) => exprTaint(a, state, callContext), _entryOpts(state, callContext))
          : new Set(), target.fn, state, callContext);
      } catch { return false; }
      const sum = callContext._summaryCache.get(target.qid, entry);
      return !!(sum && sum.returnTainted && sum.returnOperatorOnly);
    }
  }
  // A value derived from an operator-set one by a property read, a method call or a URL constructor
  // (`base.replace(/\/$/, '')`, `new URL(appUrl()).pathname`): still the operator's, provided every tainted input is.
  if (depth < 12 && (expr.kind === 'member' || expr.kind === 'call')) {
    const inputs = [];
    if (expr.kind === 'member') inputs.push(expr.object);
    else {
      if (expr.callee && typeof expr.callee === 'object' && expr.callee.kind === 'member') inputs.push(expr.callee.object);
      else if (!(expr.isNew && expr.callee && expr.callee.kind === 'ident' && expr.callee.name === 'URL')) inputs.length = 0;
      if (expr.callee && typeof expr.callee === 'object' && (expr.callee.kind === 'member' || expr.isNew)) for (const a of expr.args || []) inputs.push(a);
    }
    let any = false; let ok = inputs.length > 0;
    for (const p of inputs) {
      if (!p || p.kind === 'literal') continue;
      let tainted; try { tainted = exprTaint(p, state, callContext); } catch { ok = false; break; }
      if (!tainted) continue;
      if (!_operatorOnlyValue(p, state, callContext, depth + 1)) { ok = false; break; }
      any = true;
    }
    if (ok && any) return true;
  }
  const k = _originKinds(expr, callContext);
  return k.op === true && k.req !== true && k.param !== true;
}
// The value is a host-fixed URL: built in place, a variable bound to one, or the result of a helper that returns one.
function _hostFixedValue(expr, state, callContext) {
  return _hostFixedUrl(expr, state, callContext) || _hostFixedIdent(expr, callContext) || _callReturnsHostFixed(expr, state, callContext) || _hostFixedUrlObject(expr, state, callContext)
    || _hostFixedEither(expr, state, callContext);
}
// One value or a fallback (`nxt or url_for("index")`, `a || b`, `a ?? b`): the result is one of the two, so it is host-fixed when each
// side that carries taint is, and at least one side is.
function _hostFixedEither(expr, state, callContext) {
  if (!expr || expr.kind !== 'logical' || !/^(?:\|\||or|\?\?)$/.test(String(expr.op))) return false;
  let fixed = 0;
  for (const side of [expr.left, expr.right]) {
    if (_hostFixedValue(side, state, callContext)) fixed++;
    else if (exprTaint(side, state, callContext)) return false;
  }
  return fixed > 0;
}
// A URL object wrapped around a host-fixed string, and its text read back: `new URL(loginUrl(org))`, `u.toString()`, `u.href`. With
// two arguments, `new URL(x, base)` lets an absolute `x` replace the base, so `x` must be settled too. A later write to the object's host, scheme or whole address
// clears the variable (see the assignment case); setting its query, fragment or path does not move the host.
function _hostFixedUrlObject(expr, state, callContext) {
  if (!expr) return false;
  if (expr.kind === 'call' && expr.isNew && expr.callee && expr.callee.kind === 'ident' && expr.callee.name === 'URL') {
    if (!Array.isArray(expr.args)) return false;
    if (expr.args.length === 1) return _hostFixedValue(expr.args[0], state, callContext);
    // `new URL(path, base)`: the base fixes the host when the request cannot choose it (untainted, or set by the operator), and
    // the first argument cannot replace it: untainted, operator-set, or a host-fixed path the code built.
    if (expr.args.length === 2) {
      const [rel, base] = expr.args;
      const settled = (e) => { let t; try { t = exprTaint(e, state, callContext); } catch { return false; } return !t || _operatorOnlyValue(e, state, callContext); };
      return settled(base) && (settled(rel) || _hostFixedValue(rel, state, callContext));
    }
    return false;
  }
  if (expr.kind === 'call' && expr.callee && expr.callee.kind === 'member' && expr.callee.prop === 'toString' && !(expr.args || []).length) return _hostFixedIdent(expr.callee.object, callContext);
  if (expr.kind === 'member' && expr.prop === 'href') return _hostFixedIdent(expr.object, callContext);
  return false;
}
const _URL_HOST_KEEPING_PROPS = new Set(['search', 'hash', 'pathname']);
function _hostFixedUrl(expr, state, callContext) {
  if (!expr || (expr.kind !== 'binary' && expr.kind !== 'tpl')) return false;
  const pieces = []; _flattenConcat(expr, pieces);
  let prefix = ''; let sawTainted = false;
  for (const p of pieces) {
    if (!p) return false;
    if (p.kind === 'literal') { prefix += _unquoted(typeof p.value === 'string' ? p.value : String(p.value ?? '')); continue; }
    if (exprTaint(p, state, callContext)) {
      // a value the operator set (configuration, the environment), in place or returned by a helper, is a base the request cannot choose
      if (_operatorOnlyValue(p, state, callContext)) { prefix += '\u0000'; continue; }
      // the first tainted piece is itself a host-fixed URL the function built (`root = "/t/" + team; redirect(root + "/" + id)`)
      // the same after one untainted base: `BASE_URL() + loginPath(org)`. The helper's value begins with a closed host or a begun path
      // segment, so the request value still lands after a `/`, `?` or `#` the code wrote.
      if ((prefix === '' || prefix === '\u0000') && (_hostFixedIdent(p, callContext) || _callReturnsHostFixed(p, state, callContext))) return true;
      sawTainted = true; break;
    }
    prefix += '\u0000';
  }
  if (!sawTainted) return false;
  if (/^[a-z][a-z0-9+.-]{0,15}:\/\/[^/?#\\\u0000@]{1,255}[/?#]/i.test(prefix)) return true;   // an absolute URL whose host the literal closes
  if (/^\/[^/\\\u0000]/.test(prefix)) return true;                                            // a rooted path with its first segment begun
  return /^\u0000(?:[?#]|\/[^/\\\u0000])/.test(prefix);                                       // one untainted base, then a path segment, query or fragment
}
function _staticPrefixSatisfied(argExprs, requireStaticPrefix) {
  const { index, pattern } = requireStaticPrefix;
  const lead = _leadingLiteral((argExprs || [])[index]);
  // Some frontends keep the literal's own quote characters in its value (PHP does); the prefix is the text inside them.
  return lead !== null && new RegExp(pattern, 'i').test(lead.replace(/^\s*["'`]/, ''));
}

// SARD_80_F1 W5.49 — PHP's `sprintf("...%d...", $tainted)` is a PER-ARGUMENT
// coercion sanitizer, distinct from `_isCoercionCall`'s whole-call model
// (intval/floatval/etc, where the ENTIRE call's return value is the coerced
// scalar). `sprintf` returns a TEMPLATE string; only the specific argument(s)
// bound to a purely-numeric conversion (%d/%u/%f/%x/%o/%b/...) are coerced —
// an argument bound to %s passes through raw and is NOT coerced, and %c
// converts an integer to a single arbitrary BYTE (an attacker-controlled
// code point can still be a quote/semicolon/backslash), so it is
// deliberately excluded from the safe set even though it looks numeric-ish.
//
// Confirmed as a REAL, previously-unrecognized PHP SQL-injection false-
// positive source via the public generator source this session already has
// an established exception for (stivalet/PHP-Vuln-test-suite-generator's own
// `bin/XML/construction.xml`): its CWE-89 "safe" construction sample is
// LITERALLY `$query = sprintf("SELECT * FROM student where id=%d",
// $tainted);` (`safety flawType="CWE_89_Injection" ... safe="1"`) — a type-
// coercion mitigation this engine had no mechanism for at all before this
// fix, confirmed via a direct, from-scratch `runScan()` reproduction of this
// exact real-generator shape (not corpus/gold access).
//
// Positional-vs-explicit argnum handling matches PHP's own sprintf spec
// (`%2$d` explicitly names argument 2, 1-based); an unrecognized/malformed
// conversion is conservatively treated as unsafe (not added to the safe
// set) rather than guessed.
const _SPRINTF_SAFE_NUMERIC_SPECS = new Set(['d', 'u', 'f', 'F', 'e', 'E', 'g', 'G', 'x', 'X', 'o', 'b']);
const _SPRINTF_CONVERSION_RE = /%(\d+\$)?[-+ 0']*(\d+)?(\.\d+)?([bcdeEfFgGosuxX%])/g;
function _sprintfSafeArgIndices(fmt) {
  if (typeof fmt !== 'string') return null;
  const safe = new Set();
  let positional = 0;
  const re = new RegExp(_SPRINTF_CONVERSION_RE.source, 'g');
  let m;
  while ((m = re.exec(fmt))) {
    const spec = m[4];
    if (spec === '%') continue; // literal %% consumes no argument
    const idx = m[1] ? (parseInt(m[1], 10) - 1) : positional++;
    if (_SPRINTF_SAFE_NUMERIC_SPECS.has(spec)) safe.add(idx);
  }
  return safe;
}
// Numeric coercion defeats SYNTAX-ESCAPING injection (SQL/XPath/LDAP/
// command/eval all require the attacker to inject a quote/semicolon/
// metacharacter to break out of a string literal — impossible once the
// value is pure digits) but does NOT defeat RESOURCE-SELECTION vulnerabilities
// (file inclusion, path traversal): a purely numeric value can still select
// an unintended resource among many (`pages/5.php` vs `pages/999.php`), so
// coercion alone does not make it safe. Confirmed via the SAME public
// generator source this fix already relies on: `bin/XML/construction.xml`
// marks `$var = include(sprintf("pages/'%d'.php", $tainted));` UNSAFE
// (`safe="0"`) even though the value is %d-coerced — found via a real,
// reproducible regression (CWE-98 tp -1) during this fix's own real-corpus
// verification. `_isCoercionCall`'s existing intval/floatval mechanism has
// the IDENTICAL blind spot already (confirmed via direct reproduction:
// `include("pages/" . intval($_GET['page']) . ".php")` already produces
// zero findings before this change) — this fix does not introduce a new
// risk class, but it's common enough via sprintf specifically to be worth
// closing here: skip the coercion whenever the format string's STATIC
// (non-conversion) text looks like a file-path template, a narrow,
// principled heuristic (a `/` path separator, or a trailing `.ext`-shaped
// suffix) rather than a benchmark-fitted exclusion.
function _sprintfLooksLikeFilePath(fmt) {
  const stripped = fmt.replace(new RegExp(_SPRINTF_CONVERSION_RE.source, 'g'), '');
  if (stripped.includes('/')) return true;
  return /\.[A-Za-z0-9]{1,5}['")\]]*\s*$/.test(stripped);
}
// `argExprIndex` is the index within `expr.args` (0 = the format string
// itself, 1 = the first value argument) — matches how callers already index
// `expr.args` elsewhere in this file (e.g. `_literalArgSatisfied`).
function _isSprintfSafeArg(expr, argExprIndex) {
  if (!expr || expr.kind !== 'call' || argExprIndex < 1) return false;
  const name = typeof expr.callee === 'string' ? expr.callee.split('.').pop() : null;
  if (name !== 'sprintf') return false;
  const fmtArg = (expr.args || [])[0];
  if (!fmtArg || fmtArg.kind !== 'literal' || typeof fmtArg.value !== 'string') return false;
  if (_sprintfLooksLikeFilePath(fmtArg.value)) return false;
  const safe = _sprintfSafeArgIndices(fmtArg.value);
  return !!safe && safe.has(argExprIndex - 1);
}

function _isCoercionCall(expr) {
  if (!expr || expr.kind !== 'call' || !expr.callee) return false;
  const cat = matchSinkOrSanitizer(expr.callee, _currentFile);
  if (!Array.isArray(cat)) return false;
  return cat.some(e => e.kind === 'sanitizer' && Array.isArray(e.appliesTo) && e.appliesTo.includes('*')
    && (!e.match || !e.match.requireLiteralArg || _literalArgSatisfied(expr.args, e.match.requireLiteralArg)));
}

// cat / argTaints: the result of _matchCallCatalog (computed by the caller,
// at whatever point in its case is appropriate for its own state-mutation
// ordering).
// state: used only to attribute reaching sources to the tainted argument
// expression (via callContext._taintSources, not the state Set itself).
// line: source line to attach to any emitted finding.
// Returns { findings }.
function _sinkFindingsForCall(calleeExpr, argExprs, cat, argTaints, state, callContext, line, callKwargs, innerCalls) {
  const findings = [];
  if (cat) {
    for (const e of cat) {
      // `argKey`: the sink is one KEY of an object literal argument (`Model.find({ $where: s })`). The argument counts as tainted
      // only when the literal names that key with a tainted value, so `find({ name: s })` stays the parameterised query it is.
      let keyProp = null;
      let taints = argTaints;
      if (e.kind === 'sink' && e.argKey && typeof e.argIndex === 'number') {
        const a = (argExprs || [])[e.argIndex];
        keyProp = a && a.kind === 'object' && Array.isArray(a.props) ? (a.props.find((q) => q && !q.spread && q.key === e.argKey) || null) : null;
        taints = argTaints.map((t, i) => (i === e.argIndex ? !!(keyProp && exprTaint(keyProp.value, state, callContext)) : false));
      }
      // A site is recorded clean only when the matched argument is CLOSED (`_closedExpr`): a parameter or an unattributed read is not
      // proof of anything, and the structural layer's finding at such a site stands.
      if (e.kind === 'sink' && e.vuln && e.vuln.cwe && typeof line === 'number' && _currentFile
          && !(e.argIndex === 'all' ? taints.some(Boolean) : (typeof e.argIndex === 'number' && taints[e.argIndex]))) {
        const closed = e.argIndex === 'all'
          ? (argExprs || []).length > 0 && (argExprs || []).every((a) => _closedExpr(a, callContext))
          : (typeof e.argIndex === 'number' && _closedExpr(keyProp ? keyProp.value : (argExprs || [])[e.argIndex], callContext));
        if (closed) _cleanSinkSites.add(`${_currentFile}:${line}:${e.vuln.cwe}`);
      }
      // `argIndex: 'receiver'`: the dangerous value is the object the method is called on (`target.write_bytes(data)`: the PATH is
      // `target`; `data` being request input is the ordinary case and proves nothing). Only the receiver's taint counts.
      // Some front ends hand the callee over as a dotted name (`target.write_bytes`): the receiver is then the name before the last dot.
      let recvExpr = null;
      if (e.kind === 'sink' && e.argIndex === 'receiver' && calleeExpr) {
        if (calleeExpr.kind === 'member') recvExpr = calleeExpr.object;
        else if (typeof calleeExpr === 'string' && calleeExpr.includes('.')) recvExpr = calleeExpr.slice(0, calleeExpr.lastIndexOf('.')).split('.').reduce((o, name) => (o ? { kind: 'member', object: o, prop: name } : { kind: 'ident', name }), null);
        // A method chained on a call (`Path(target).write_bytes(data)`) arrives as a bare method name plus the calls it was chained on:
        // the receiver is the last of those that is not one of the method's own arguments.
        else if (typeof calleeExpr === 'string' && Array.isArray(innerCalls) && innerCalls.length) {
          const own = new Set((argExprs || []).map((a) => JSON.stringify(a)));
          const chain = innerCalls.filter((c) => c && c.kind === 'call' && !own.has(JSON.stringify({ kind: 'call', callee: c.callee, args: c.args })) && !own.has(JSON.stringify(c)));
          if (chain.length) recvExpr = chain[chain.length - 1];
        }
      }
      const recvTainted = !!recvExpr && !!exprTaint(recvExpr, state, callContext);
      if (e.kind === 'sink' && (
        e.argIndex === 'all' ? taints.some(Boolean) :
        e.argIndex === 'receiver' ? recvTainted :
        (typeof e.argIndex === 'number' && taints[e.argIndex])
      )) {
        const taintedArgIdx = e.argIndex === 'all'
          ? taints.findIndex(Boolean) : e.argIndex;
        const taintedArgExpr = recvExpr || (keyProp ? keyProp.value : (argExprs || [])[taintedArgIdx]);
        // String content analysis: skip if literal skeleton doesn't match injection family
        // Haskell entries are import-qualified, API-specific sinks (`preEscapedToHtml`, `callCommand`), never a generic
        // `.query()`-style call that may carry an unrelated string, so the literal-skeleton filter does not apply to them.
        // `argNotCallee`: the argument is a call of a statement builder (`select(...)`, `delete(...)`), or a variable the function bound to one
        // (`stmt = delete(T).where(...); session.execute(stmt)`): its values are bound, not spliced.
        // A redirect whose host the code fixed (`_hostFixedUrl`), inline or through a variable bound to such a string.
        if (e.vuln && e.vuln.cwe === 'CWE-601' && taintedArgExpr && _hostFixedValue(taintedArgExpr, state, callContext)) continue;
        if (Array.isArray(e.argNotCallee) && taintedArgExpr && taintedArgExpr.kind === 'ident' && callContext && callContext._builderVars
            && e.argNotCallee.includes(callContext._builderVars.get(taintedArgExpr.name))) continue;
        if (Array.isArray(e.argNotCallee) && taintedArgExpr && taintedArgExpr.kind === 'call') {
          const cn = typeof taintedArgExpr.callee === 'string' ? taintedArgExpr.callee.slice(taintedArgExpr.callee.lastIndexOf('.') + 1) : (taintedArgExpr.callee && taintedArgExpr.callee.kind === 'member' ? taintedArgExpr.callee.prop : (taintedArgExpr.callee && taintedArgExpr.callee.kind === 'ident' ? taintedArgExpr.callee.name : null));
          const inner = (c) => { let x = c; for (let d = 0; x && x.kind === 'call' && d < 8; d++) { const k = typeof x.callee === 'string' ? x.callee.slice(x.callee.lastIndexOf('.') + 1) : (x.callee && x.callee.kind === 'member' ? x.callee.prop : (x.callee && x.callee.kind === 'ident' ? x.callee.name : null)); if (k && e.argNotCallee.includes(k)) return true; x = Array.isArray(x.innerCalls) && x.innerCalls[0] ? x.innerCalls[0] : (x.callee && x.callee.kind === 'member' && x.callee.object && x.callee.object.kind === 'call' ? x.callee.object : null); } return false; };
          if ((cn && e.argNotCallee.includes(cn)) || inner(taintedArgExpr)) continue;
        }
        // SSRF needs the HOST: a URL whose leftmost part is a literal scheme and host (`\`https://api.example/${path}\``) or a
        // same-origin path (`"/api/" + id`, not `"//"`) places the input in the path or query, which is not a request to another host.
        if (e.vuln && e.vuln.cwe === 'CWE-918' && taintedArgExpr) {
          const head = _leftmostLiteral(taintedArgExpr);
          if (typeof head === 'string' && /^(?:https?:\/\/[^\/\s?#'"\`]+|\/(?!\/))/.test(head)) continue;
        }
        // `argNotObject`: a sink dangerous only for a string argument (`where("id = " + x)`); a record argument (`where(id: x)`) is the
        // parameterised form and is not reported.
        if ((e.argNotObject || (e.match && e.match.argNotObject)) && taintedArgExpr && taintedArgExpr.kind === 'object') continue;
        // `match.receiverNotBoundTo`: the receiver is a variable the function bound to the result of one of these calls
        // (`handle = await fs.open(p)`; `handle.writeFile(data)` takes the CONTENT, the path was fixed when the handle was opened).
        if (e.match && Array.isArray(e.match.receiverNotBoundTo) && callContext && callContext._builderVars) {
          const root = typeof calleeExpr === 'string' ? (calleeExpr.includes('.') ? calleeExpr.slice(0, calleeExpr.indexOf('.')) : null)
            : (calleeExpr && calleeExpr.kind === 'member' && calleeExpr.object && calleeExpr.object.kind === 'ident' ? calleeExpr.object.name : null);
          if (root && e.match.receiverNotBoundTo.includes(callContext._builderVars.get(root))) continue;
        }
        // `skipSkeleton`: a sink that takes a FRAGMENT (a TypeORM condition, a `$where` expression) never shows the statement
        // keywords the skeleton check looks for, and the receiver scoping of such an entry is what makes it a sink.
        if (e.vuln && taintedArgExpr && !e.hs && !e.skipSkeleton && !literalSkeletonMatchesFamily(taintedArgExpr, e.vuln.cwe)) continue;
        // A text-output sink that is an XSS sink ONLY when the string being assembled contains markup (`putStrLn`).
        // `match.htmlSkeleton` is the same gate for a catalog entry outside Haskell (Fastify `reply.send`, jQuery
        // `.append`, Flask `make_response`): the tainted argument must itself carry a markup literal, so a value
        // passed whole (an object, a JSON body, a node built with `.text()`) is not read as HTML.
        if (((e.hs && e.hs.htmlSkeleton) || (e.match && e.match.htmlSkeleton)) && !(taintedArgExpr && /<[A-Za-z!\/]/.test(_literalPartsOfExpr(taintedArgExpr).join(' ')))) continue;
        // Taint-recall PRD (80%): `match.requireLiteralArg` — a precision
        // gate for sinks whose danger depends on a SIBLING argument's
        // literal value, not the tainted one. Go's `exec.Command(path,
        // args...)` is only actually shell-interpreted (so a metacharacter
        // in a tainted arg is dangerous) when `path` is "/bin/sh"/"bash"/
        // "sh" and the next arg is "-c" — the array-execve form
        // (`exec.Command("ping", "-c", "1", host)`) never invokes a shell
        // at all, so `host` becomes one opaque argv element regardless of
        // its content and is SAFE even when tainted. `argIndex: 'all'`
        // alone can't express this (it only asks "is ANY arg tainted", not
        // "is the INVOCATION FORM itself dangerous"). Fails CLOSED on
        // precision: if the checked arg isn't a literal at all (a
        // variable — we can't statically know its value), the requirement
        // is NOT satisfied, same direction proof-gate.js and every other
        // precision annotator in this codebase take when evidence is
        // simply unavailable rather than affirmatively clean.
        if (e.match && e.match.requireLiteralArg && !_literalArgSatisfied(argExprs, e.match.requireLiteralArg)) continue;
        if (e.match && e.match.requireStaticPrefix && !_staticPrefixSatisfied(argExprs, e.match.requireStaticPrefix)) continue;
        // `match.requireKeyword` — the KEYWORD-argument analogue of the
        // positional gate above, for languages where the dangerous form is
        // selected by a named argument rather than a positional literal.
        //
        // Python's `subprocess.run(cmd, shell=True)` is command injection;
        // `subprocess.run([cmd], capture_output=True)` is an argv-array
        // execve that cannot be, however tainted `cmd` is. requireLiteralArg
        // cannot express the difference — it matches a POSITIONAL literal,
        // and shell is a keyword. Measured cost of not having this: enabling
        // the argparse CLI source surfaced 15 findings across 9 of this
        // repository's own hand-reviewed scripts, on argv-array calls,
        // labelled "shell=True".
        //
        // Fails CLOSED exactly like requireLiteralArg: a keyword that is
        // absent, or present but not a statically-known literal matching the
        // pattern, does NOT satisfy the requirement.
        if (e.match && e.match.requireKeyword) {
          const { name, pattern } = e.match.requireKeyword;
          // A `**opts` splat means the keyword set is not enumerable: we
          // cannot prove `shell` is absent, so we must not suppress. Failing
          // closed here would be a FALSE NEGATIVE on a genuinely exploitable
          // call — bench/cve-replay/deep/py-interproc-cmdi-shape exists
          // precisely to pin that case (`subprocess.call(cmd, **SHELL_OPTS)`)
          // and caught this the first time the gate was written without it.
          // A splatted LOCAL mapping whose every item this function wrote with a literal key (`kwargs = {}; kwargs['shell'] = False;
          // Popen(cmd, **kwargs)`) is enumerable after all (`_dictItemsOnAssign`/`_dictItemsOnCall`): its item answers for the keyword.
          const splat = callKwargs && callKwargs['**'] && callKwargs['**'].splat;
          const dict = splat && splat.kind === 'ident' && callContext && callContext._dictItems ? callContext._dictItems.get(splat.name) : null;
          const enumerable = !(callKwargs && callKwargs['**']) || !!(dict && dict.closed);
          if (enumerable) {
            const kw = (callKwargs && callKwargs[name]) || (dict && dict.closed ? dict.items.get(name) : undefined);
            if (!kw || kw.kind !== 'literal' || !new RegExp(pattern).test(String(kw.value))) continue;
          }
        }
        // `match.rejectKeyword`: the negative form of requireKeyword: a call
        // that passes the named keyword as a literal matching the pattern is
        // the safe form of the API and is not a sink (Django's
        // `HttpResponse(body, content_type="application/json")` is not an HTML
        // response; `torch.load(f, weights_only=True)` cannot unpickle code).
        // Only a statically known literal rejects: an absent or computed
        // keyword keeps the sink, so this can only remove a finding on
        // evidence.
        if (e.match && e.match.rejectKeyword && callKwargs) {
          const { name, pattern } = e.match.rejectKeyword;
          const kw = callKwargs[name];
          if (kw && kw.kind === 'literal' && new RegExp(pattern, 'i').test(String(kw.value))) continue;
        }
        // `match.rejectOptionKey`: an options-object argument carrying this
        // key selects the confined form of the API (Express
        // `res.sendFile(name, { root: dir })` resolves inside `dir` and refuses
        // `..`). Only an object literal that names the key counts as evidence.
        // `match.requireRequestSource`: report on request evidence; defer on a parameter (judged at the call site that
        // merges this finding); otherwise (operator input, or nothing known) this sink is not reported.
        let _reqGate = null;
        if (e.match && e.match.requireRequestSource) {
          const k = _originKinds(taintedArgExpr, callContext);
          if (k.req) _reqGate = { _reqOrigin: true };
          else if (k.param) _reqGate = { _reqPending: true };
          else continue;
        }
        // `match.operatorOriginNotReported`: the weaker gate. A flow whose EVERY recorded origin is the operator's (command line, environment,
        // a file the program chose, a server's reply) is not reported at this sink (`open(args.path)` in a build script); a flow with request
        // evidence, one still waiting on a parameter, or one with no origin record at all (a container the engine could not attribute) is
        // reported as before. Found on bench/dag/dev-realcode's python set, where every operator-origin path and shell site was tooling.
        if (e.match && e.match.operatorOriginNotReported) {
          const k = _originKinds(taintedArgExpr, callContext);
          if (k.op && !k.req && !k.param) continue;
          // The same conclusion from the value's construction, where the origin record did not survive a helper's return.
          if (!k.req && !k.param && _operatorOnlyValue(taintedArgExpr, state, callContext)) continue;
        }
        // A response whose content type this function set to something other than markup or script (`res.setHeader('Content-Type',
        // 'application/json')`, `res.type('json')`, Django `response['Content-Type'] = 'text/csv'`) is not an HTML document, so a value
        // reflected into it is not cross-site scripting. Judged per function and per receiver name (`_nonHtmlRespondersByFn`).
        if (e.vuln && e.vuln.cwe === 'CWE-79' && callContext && callContext._currentFnQid) {
          const root = _calleeRootName(calleeExpr);
          if (root && _nonHtmlRespondersByFn.get(callContext._currentFnQid)?.has(root)) continue;
        }
        // A pattern whose metacharacters were escaped first (`new RegExp(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))`, or an escaper call)
        // matches the text literally and cannot be made to backtrack.
        if (e.vuln && e.vuln.cwe === 'CWE-1333' && _regexEscapedExpr(taintedArgExpr)) continue;
        if (e.match && e.match.rejectOptionKey
          && (argExprs || []).some((a) => a && a.kind === 'object' && (a.props || []).some((p) => p && p.key === e.match.rejectOptionKey))) continue;
        // `match.rejectArg: {index, pattern}`: the positional form of rejectKeyword. A sibling argument that names a
        // non-HTML content type (Ktor `respondText(s, ContentType.Text.Plain)`) selects the safe form of the API.
        // Only a literal or a dotted constant (`ContentType.Application.Json`) is evidence; anything else keeps the sink.
        if (e.match && e.match.rejectArg && _argConstantMatches((argExprs || [])[e.match.rejectArg.index], e.match.rejectArg.pattern)) continue;
        // `match.shellScriptElement`: with a literal shell as the program, only the element right after the script flag
        // (`-c`, `/c`, `-Command`) is shell code; later elements are positional parameters (`$0`, `$1`) the script may never
        // expand. A non-literal array, or one with no script flag, cannot be placed and is not reported (fails closed).
        if (e.match && e.match.shellScriptElement && !_shellScriptElementTainted(taintedArgExpr, state, callContext)) continue;
        // Premortem #10: attribute the source for THIS sink to the
        // source(s) that taint the actual argument expression — not the
        // first source the worklist happened to record. We walk the
        // expression's free vars / access paths against the recorded
        // _taintSources and keep entries whose root variable still
        // covers something in the expression.
        const reachingSources = _originsOfExpr(taintedArgExpr, state, callContext);
        const traceForThisFinding = reachingSources.length
          ? reachingSources.slice(0, 5)
          // Fallback: better to surface "no precise source" than the wrong source.
          : [];
        // Sanitizers seen on the value reaching THIS argument. Consumed by
        // sanitizer-gate.js, which labels only when the sanitizer's family
        // covers the finding's threat class — an xss escaper on a SQL sink
        // must not read as sanitised.
        const _sanNames = _sanitizersForExpr(taintedArgExpr, callContext);
        const _unsanNames = _unsanitizersForExpr(taintedArgExpr, callContext);
        if (_CARRIER_LOG) for (const n of _carrierCallsOf(taintedArgExpr, callContext)) _noteCarrier(`${(e.vuln && e.vuln.cwe) || '?'}\t${n}`);
        findings.push({
          ...(_reqGate || {}),
          ...(_sanNames.size ? { _sanitizersOnPath: [..._sanNames] } : {}),
          ...(_unsanNames.size ? { _unsanitizersOnPath: [..._unsanNames] } : {}),
          // Haskell: two sinks of the same kind on one line (`if b then f (clean x) else f x`) are distinct
          // sites; without a site key they share an id and one silently replaces the other.
          ...(/\.(?:hs|lhs)$/i.test(_currentFile || '') ? { siteKey: _siteKey(taintedArgExpr) } : {}),
          ...(/\.(?:hs|lhs)$/i.test(_currentFile || '') && taintedArgExpr && taintedArgExpr.kind === 'call' ? { _argCallee: taintedArgExpr.callee } : {}),
          kind: 'taint',
          sinkId: e.id,
          vuln: e.vuln?.name || 'Tainted Sink',
          severity: e.vuln?.severity || 'high',
          cwe: e.vuln?.cwe || null,
          remediation: e.vuln?.remediation || null,
          line,
          argIndex: taintedArgIdx,
          callee: calleeExpr,
          // The shape of the tainted argument, read by the narrowed library model (library-sources.js): is it a concatenation or template
          // (the value embedded in a larger string) and is its leftmost piece tainted (who chooses the start of a URL or a path).
          _argShape: { composite: !!taintedArgExpr && (taintedArgExpr.kind === 'binary' || taintedArgExpr.kind === 'tpl'), leadTainted: (() => { const lp = _leadingPiece(taintedArgExpr); return !!lp && lp.kind !== 'literal' && exprTaint(lp, state, callContext); })() },
          sourceProvenance: (traceForThisFinding[0]?.provenance) || null,
          trace: traceForThisFinding,
        });
      }
    }
  }
  return { findings };
}

// Taint-recall PRD (80%): a sink call NESTED inside another call's own
// argument (`render(File.read(tainted))`, Rails' idiomatic wrap-and-render
// pattern) was invisible to sink-matching entirely. `_sinkFindingsForCall`
// only ever checks the CFG NODE'S OWN callee/args — a node representing
// `render(...)` never independently examines whether one of `render`'s OWN
// arguments is itself a sink-shaped call expression. Confirmed via a real
// corpus fixture: `File.read` is a correctly-cataloged sink and `name` a
// correctly-cataloged source, but nested one level inside `render`'s own
// arg list, neither `case 'call'` nor `case 'assign'` ever checked it — the
// exact "sink nested inside another call's own argument" limitation
// documented in this PRD's Ruby/C#/Go/Kotlin corpus notes, now closed for
// the general case rather than left as a permanent gap. Recall-preserving:
// walks every arg looking for a nested call expression, checks each
// independently against the catalog, and recurses further (an arg's arg
// can itself be a call) — bounded by JS's own call-stack depth on
// pathologically deep expressions, no explicit cap needed at this level of
// real-world nesting. Deliberately does NOT re-check the TOP-LEVEL call
// itself (the caller already did that via its own _matchCallCatalog +
// _sinkFindingsForCall), so this never duplicates a finding.
// Haskell only: a call written on its own line inside a larger expression (`get "/r" $ do ... liftIO (callCommand c)`) carries that line, while the node that
// finally executes it sits on the line the handler starts. The sink is where the call is written. Other IRs lower nested calls differently and keep the node's line.
const _sinkLine = (call, fallback) => (/\.(?:hs|lhs)$/i.test(_currentFile || '') && call && Number.isInteger(call.line) && call.line >= 1 ? call.line : fallback);

// A sink call may sit under a member read of its result or under a further call on it (`return requests.get(u).text`,
// `rows = client.get(u).json()`): the inner call runs when the statement runs, so it is a sink site of its own. Walks the
// `member.object` and `call.callee` chain below the statement's own expression; the top-level call is the caller's business.
// Not for JavaScript, whose frontend already emits a standalone call node for every nested call.
function _receiverChainCalls(expr) {
  const out = [];
  let cur = expr && expr.kind === 'member' ? expr.object
    : (expr && expr.kind === 'call' && expr.callee && typeof expr.callee === 'object' ? expr.callee : null);
  for (let d = 0; cur && typeof cur === 'object' && d < 8; d++) {
    if (cur.kind === 'call') { out.push(cur); cur = cur.callee && typeof cur.callee === 'object' ? cur.callee : null; continue; }
    if (cur.kind === 'member') { cur = cur.object; continue; }
    break;
  }
  return out;
}
function _chainSinkFindings(expr, state, callContext, line) {
  const findings = [];
  if (_isJsFile(_currentFile)) return findings;
  // A frontend that flattens a call chain to one dotted callee (parser-py.helper.py) states the calls the callee is built on in
  // `innerCalls`, each with its own arguments; they are sink sites too (`cur.execute(q).fetchall()`).
  const calls = _receiverChainCalls(expr);
  const walk = (c, d) => { if (!c || d > 6 || !Array.isArray(c.innerCalls)) return; for (const ic of c.innerCalls) { calls.push(ic); walk(ic, d + 1); } };
  walk(expr, 0);
  for (const c of [...calls]) walk(c, 1);
  for (const c of calls) {
    const { cat, argTaints } = _matchCallCatalog(c.callee, c.args, state, callContext);
    findings.push(..._sinkFindingsForCall(c.callee, c.args, cat, argTaints, state, callContext, c.line || line, c.kwargs).findings);
    findings.push(..._nestedSinkFindings(c.args, state, callContext, c.line || line));
  }
  return findings;
}

// The statement-builder names every argNotCallee sink lists, gathered once from the catalog.
let _builderNames = null;
function _isBuilderCall(expr) {
  if (!_builderNames) { _builderNames = new Set(); for (const e of _CATALOG_ENTRIES) { if (e && Array.isArray(e.argNotCallee)) for (const n of e.argNotCallee) _builderNames.add(n); if (e && e.match && Array.isArray(e.match.receiverNotBoundTo)) for (const n of e.match.receiverNotBoundTo) _builderNames.add(n); } }
  if (!_builderNames.size) return null;
  let x = expr;
  for (let d = 0; x && x.kind === 'call' && d < 8; d++) {
    const k = typeof x.callee === 'string' ? x.callee.slice(x.callee.lastIndexOf('.') + 1) : (x.callee && x.callee.kind === 'member' ? x.callee.prop : (x.callee && x.callee.kind === 'ident' ? x.callee.name : null));
    if (k && _builderNames.has(k)) return k;   // the builder's name, so a sink checks it against its OWN argNotCallee list
    x = Array.isArray(x.innerCalls) && x.innerCalls[0] ? x.innerCalls[0] : (x.callee && x.callee.kind === 'member' && x.callee.object && x.callee.object.kind === 'call' ? x.callee.object : null);
  }
  return null;
}

// The literal a string expression begins with (`"/api/" + id`, `\`https://h/${p}\``), or null when it begins with a value.
function _leftmostLiteral(expr, depth = 0) {
  if (!expr || depth > 12) return null;
  if (expr.kind === 'literal') return typeof expr.value === 'string' ? expr.value.replace(/^['"\`]|['"\`]$/g, '') : null;
  if (expr.kind === 'binary' || expr.kind === 'logical') return _leftmostLiteral(expr.left, depth + 1);
  if (expr.kind === 'tpl' && Array.isArray(expr.parts) && expr.parts.length) return _leftmostLiteral(expr.parts[0], depth + 1);
  return null;
}

// A call to a function of the scanned project whose every return is a constant (`returnConstant`, see _returnConstant) is a constant
// whatever its arguments are. The bit does not depend on the entry state, so the empty-entry summary the pre-pass computes for every
// function answers; the cache is only read, never computed, and an unresolved callee or a missing or bottom summary proves nothing.
function _callReturnsConstant(expr, callContext) {
  if (!callContext || !callContext._summaryCache || !callContext._callGraph) return false;
  const target = _resolveCalleeForSummary(expr.callee, callContext, Array.isArray(expr.args) ? expr.args.length : undefined);
  if (!target || !target.fn || !target.fn.cfg) return false;
  const empty = new Set();
  if (!callContext._summaryCache.has(target.qid, empty)) return false;
  const sum = callContext._summaryCache.get(target.qid, empty);
  return !!sum && sum.returnConstant === true && !sum._recursive && !sum._budgetExceeded;
}

// A CLOSED expression carries no value from outside the function's own text: a literal, a template or concatenation of closed parts,
// a union whose every branch is closed (the allowlist ternary the front end lowers), or a variable this function bound to a closed
// expression and never rebound (`callContext._constVars`, kept per walk). A sink site whose matched argument is closed was PROVED clean;
// one whose argument is a parameter or an unattributed read was merely not reached by a source, and the structural layer keeps its say.
function _closedExpr(expr, callContext, depth = 0) {
  if (!expr || typeof expr !== 'object' || depth > 24) return false;
  switch (expr.kind) {
    case 'literal': return true;
    case 'binary': case 'logical': return _closedExpr(expr.left, callContext, depth + 1) && _closedExpr(expr.right, callContext, depth + 1);
    case 'tpl': return (expr.parts || []).every((p) => _closedExpr(p, callContext, depth + 1));
    case 'union': return Array.isArray(expr.branches) && expr.branches.length > 0 && expr.branches.every((b) => _closedExpr(b, callContext, depth + 1));
    case 'ident': return !!((callContext && callContext._constVars && callContext._constVars.has(expr.name))
      || (_currentFile && _constNamesByFile.get(_currentFile)?.has(expr.name)));
    // A collection of closed values is closed (`['name', 'age']`, `{ a: 1 }`, `new Set([...])`, Python `frozenset((...))`): what the
    // allowlist guards (`_allowlistGuardVar`) read as a constant collection.
    case 'array': return Array.isArray(expr.elements) && expr.elements.length > 0 && expr.elements.every((e) => _closedExpr(e, callContext, depth + 1));
    case 'object': return Array.isArray(expr.props) && expr.props.length > 0 && expr.props.every((p) => p && !p.spread && _closedExpr(p.value, callContext, depth + 1));
    case 'unary': return _closedExpr(expr.operand, callContext, depth + 1);
    case 'call': {
      const c = expr.callee;
      const name = typeof c === 'string' ? c : (c && c.kind === 'ident' ? c.name : null);
      if (/^(?:Set|Map|frozenset|set|tuple|list)$/.test(name || '') && Array.isArray(expr.args) && expr.args.length > 0
        && expr.args.every((a) => _closedExpr(a, callContext, depth + 1))) return true;
      return _callReturnsConstant(expr, callContext);
    }
    default: return false;
  }
}

function _nestedSinkFindings(argExprs, state, callContext, line) {
  const findings = [];
  for (const arg of (argExprs || [])) {
    // Haskell: a conditional or `case` handed to a combinator (`get "/p" $ do ... case m of A -> sink x; B -> next`) is a union of the branch
    // ACTIONS, each of which runs when its branch is taken: every branch call is a sink site, as at the top of a return (see the `return` case).
    if (arg && arg.kind === 'union' && /\.(?:hs|lhs)$/i.test(_currentFile || '')) {
      const leaves = [];
      const walk = (v, d) => { if (!v || d > 40) return; if (v.kind === 'union') (v.branches || []).forEach((b) => walk(b, d + 1)); else if (v.kind === 'call') leaves.push(v); };
      walk(arg, 0);
      findings.push(..._nestedSinkFindings(leaves, state, callContext, line));
      continue;
    }
    // Haskell: a tuple or a constructor application is an `array` (`hs.tuple` / `hs.con`); a call built inside it runs when the value is built,
    // so `return (settings, WPRResponse (responseBuilder .. body))` carries the sink in its second component (real code, keter: the reverse
    // proxy's unknown-host page). The elements are walked like arguments; the other IRs never put a sink call inside an array literal this way.
    if (arg && arg.kind === 'array' && arg.hs && (arg.hs.tuple || arg.hs.con) && /\.(?:hs|lhs)$/i.test(_currentFile || '')) {
      findings.push(..._nestedSinkFindings(arg.elements, state, callContext, line));
      continue;
    }
    // Haskell: a sink can also sit under a mapped collection (`map fromOnly <$> query_ conn q` lowers to an `array` of the mapped call, whose
    // argument is a `member` read of the query's result), or under a concatenation (`"n=" <> show (sink x)`). Each of those evaluates the
    // call it holds, so the call is a sink site; the other IRs never nest a sink call this way (round 8 of the Haskell real-code work: a
    // Servant handler written as one expression, `liftIO (map fromOnly <$> query_ conn ..)`, had no site while the `do` form did).
    // Python (and the other hand-rolled frontends): a list or comprehension value holds the calls it was built from (`rows = [cur.execute(q) for q in qs]`
    // lowers to an array of the head call); each ran when the value was built. JavaScript's frontend emits standalone call nodes instead.
    if (arg && arg.kind === 'array' && Array.isArray(arg.elements) && !_isJsFile(_currentFile) && !/\.(?:hs|lhs)$/i.test(_currentFile || '')) {
      findings.push(..._nestedSinkFindings(arg.elements, state, callContext, line));
      continue;
    }
    if (arg && /\.(?:hs|lhs)$/i.test(_currentFile || '')) {
      if (arg.kind === 'array' && Array.isArray(arg.elements)) { findings.push(..._nestedSinkFindings(arg.elements, state, callContext, line)); continue; }
      if (arg.kind === 'member' && arg.object && typeof arg.object === 'object') { findings.push(..._nestedSinkFindings([arg.object], state, callContext, line)); continue; }
      if (arg.kind === 'binary' && arg.hs && arg.hs.concat) { findings.push(..._nestedSinkFindings([arg.left, arg.right], state, callContext, line)); continue; }
    }
    // A record argument's field values ran when the record was built (`render plain: File.read(p)`, Ruby's keyword arguments as records;
    // a Python dict literal). JavaScript's frontend emits standalone call nodes instead.
    if (arg && arg.kind === 'object' && Array.isArray(arg.props) && !_isJsFile(_currentFile)) {
      findings.push(..._nestedSinkFindings(arg.props.map((p) => p && p.value).filter(Boolean), state, callContext, line));
      continue;
    }
    if (!arg || arg.kind !== 'call') continue;
    const { cat, argTaints } = _matchCallCatalog(arg.callee, arg.args, state, callContext);
    const at = _sinkLine(arg, line);
    findings.push(..._sinkFindingsForCall(arg.callee, arg.args, cat, argTaints, state, callContext, at).findings);
    findings.push(..._nestedSinkFindings(arg.args, state, callContext, at));
    // the calls the nested call is built on (`[os.popen(c).read() for c in cmds]`: the inner popen is the sink)
    findings.push(..._chainSinkFindings(arg, state, callContext, at));
  }
  return findings;
}

// PRD R13(a): finding shape for a member-write sink match (el.innerHTML =
// tainted). Distinct from _sinkFindingsForCall because there is no call
// argument list to index into — the "argument" of interest is the whole
// assignment RHS, which the catalog entries already mark via argIndex:'rhs'
// (a sentinel that existed in these 3 entries since they were added, with no
// consumer until now). Mirrors _sinkFindingsForCall's trace/sanitizer
// attribution exactly, so a member-write finding looks like any other
// deep-mode finding downstream.
function _memberWriteSinkFindings(hits, sourceExpr, state, callContext, line, targetPath) {
  const findings = [];
  for (const e of hits) {
    const reachingSources = _sourcesReachingExpr(sourceExpr, state, callContext._taintSources);
    const traceForThisFinding = reachingSources.length ? reachingSources.slice(0, 5) : [];
    const _sanNames = _sanitizersForExpr(sourceExpr, callContext);
    const _unsanNames = _unsanitizersForExpr(sourceExpr, callContext);
    findings.push({
      ...(_sanNames.size ? { _sanitizersOnPath: [..._sanNames] } : {}),
      ...(_unsanNames.size ? { _unsanitizersOnPath: [..._unsanNames] } : {}),
      kind: 'taint',
      sinkId: e.id,
      vuln: e.vuln?.name || 'Tainted Sink',
      severity: e.vuln?.severity || 'high',
      cwe: e.vuln?.cwe || null,
      remediation: e.vuln?.remediation || null,
      line,
      argIndex: 'rhs',
      callee: targetPath,
      sourceProvenance: (traceForThisFinding[0]?.provenance) || null,
      trace: traceForThisFinding,
    });
  }
  return findings;
}

// Surfaces a cached (or freshly computed) summary's `findings` into the
// CURRENT caller's context — the only place a class-field/k=2 pre-pass's
// speculative findings (in runTaintEngine) become reportable, because
// reaching this point means a real call site actually consulted that exact
// qid+entry. Called uniformly on both a cache HIT (`summaryCache.get()`)
// and a cache MISS (`summaryCache.compute()`'s return value), so it doesn't
// matter whether this call site is the first one to ever reach this
// qid+entry or the fifth — findings ride on the summary object itself now,
// not on a one-shot merge inside compute()'s callback. Module-level (not
// nested in runTaintEngine) because step()'s assign/plain-call interproc
// branches call it too, and step() is a top-level function with no access
// to runTaintEngine's locals.
// E2-05: a callee's findings are merged into its caller's every time the call is evaluated, and a call can be evaluated several times (the
// fixed-point passes, and JavaScript emits both a call node and a return node for `return g(x)`). Each level of a call chain then doubled the
// list: a chain of 20 one-line wrappers produced 131072 copies of one finding, and the explosion ended in the whole result being dropped. The
// same sink reached again by the same finding is one finding, so a copy is skipped when this context already holds it.
function _findingKey(f) { return `${f.file ?? ''}|${f.line ?? ''}|${f.cwe ?? ''}|${f.vuln ?? ''}|${typeof f.callee === 'string' ? f.callee : ''}|${f.id ?? ''}`; }
// A variable that is TAINTED BY DERIVATION (`y = f(x)`, `(a : b) <- return x`) has no source of its own: the sources the engine recorded are
// keyed by the variable a source call was assigned to. Without a record for `y` the evidence chain of a sink reached through `y` begins at the
// sink, and nothing downstream can say where the data came from. The sources reaching the expression it was derived from are copied to it.
// Bounded: at most 5 per assignment and 4000 records per analysis; the original record is untouched.
// A callee is analysed once per ENTRY STATE (which parameters carry taint), not per caller, so inside that analysis a tainted parameter has no
// origin of its own. Each tainted parameter gets a placeholder record (`isParam`); a finding or return that rests on it is resolved to the
// sources of the arguments at the call site that merges it (`_resolveParams`), and a placeholder that no call site resolves is dropped.
function _paramPlaceholders(fn, entry) {
  const out = [];
  if (!fn || !Array.isArray(fn.params) || !entry || !entry.size) return out;
  for (const p of fn.params) {
    if (typeof p !== 'string') continue;
    let hit = entry.has(p);
    if (!hit) for (const x of entry) if (typeof x === 'string' && x.startsWith(p + '.')) { hit = true; break; }
    if (hit) out.push({ varName: p, sourceId: `param:${fn.qid}:${p}`, sourceLabel: `parameter ${p}`, provenance: 'param', line: fn.line || 0, isParam: true });
  }
  return out;
}

function _resolveParams(entries, replacement, depth = 0) {
  const out = [];
  const seen = new Set();
  const add = (e) => { const k = `${e.sourceId}|${e.line}`; if (!seen.has(k)) { seen.add(k); out.push(e); } };
  for (const e of entries || []) {
    if (!e) continue;
    if (e.isParam) { for (const r of replacement || []) add(r); continue; }
    if (Array.isArray(e.from) && e.from.length && depth < 8) add({ ...e, from: _resolveParams(e.from, replacement, depth + 1) });
    else add(e);
  }
  return out;
}

function _inheritSources(callContext, target, exprs, state) {
  const list = callContext._taintSources;
  if (!target || !Array.isArray(list) || list.length === 0 || list.length > 4000) return;
  let n = 0;
  for (const ex of exprs) {
    // a record on a FIELD of the expression's path (`y.[2]` for the expression `y`) is inherited onto the same field of the target (`x.[2]`), so the
    // origin stays with its component; a record on the path itself, or on an ancestor, lands on the target
    const exPath = accessPathOf(ex);
    for (const s of _sourcesReachingExpr(ex, state, list)) {
      if (n >= 8) return;
      // the expression is one access path (`t.[1]`): a record on a SIBLING field (`t.[2]`, matched through the bare `t`) is not an origin of it
      if (exPath && typeof s.varName === 'string' && s.varName !== exPath && !s.varName.startsWith(`${exPath}.`) && !exPath.startsWith(`${s.varName}.`)) continue;
      const suffix = exPath && typeof s.varName === 'string' && s.varName.startsWith(`${exPath}.`) ? s.varName.slice(exPath.length) : '';
      const dest = `${target}${suffix}`;
      if (s.varName === dest) continue;
      if (list.some((x) => x.varName === dest && x.sourceId === s.sourceId && x.line === s.line)) continue;
      list.push({ ...s, varName: dest, derivedFrom: s.varName });
      n++;
    }
  }
}

// `match.requireRequestSource` (catalog-framework-models.js): a filesystem or
// program-selection sink that ordinary command-line and library code feeds
// from its own environment, arguments, console and files
// (`fs.readFileSync(path.join(process.env.HOME, ...))`, `spawnSync(gitBinary, ...)`).
// Such a sink is reported only on POSITIVE evidence that its argument comes
// from a remote party. Evidence is read at the sink from the argument
// expression (an inline source, a variable's recorded origins, and the origin
// kinds remembered for each assignment in `callContext._originKinds`); a
// value that rests on a parameter is deferred and judged against the
// arguments at the call site that merges the callee's finding
// (`_judgePendingAtCallSite`); at collection the resolved evidence chain is a
// last source of evidence (`_hasRequestOrigin`). Operator input, or no
// evidence at all, does not report these sinks: the cost is a missed flow the
// engine could not attribute, which is the stated trade for sinks that
// command-line code calls on every line.
// Origins that are not a remote party's request: operator input, and a remote SERVER's reply (`network`), whose
// values a client typically hashes or stores rather than lets a requester choose.
const _OPERATOR_PROVENANCE = new Set(['env', 'cli', 'file-read', 'stdin', 'caller-argument', 'network']);
// Operator-input catalog sources that predate the provenance labels.
const _OPERATOR_SOURCE_IDS = new Set([
  'py-os-getenv', 'py-os-environ', 'py-input', 'java-system-getenv', 'java-system-getProperty', 'java-io-readline',
  'rb-env', 'php-env', 'cs-console-readline', 'cs-console-read',
]);
let _requireRequestSinkIds = null;
function _classifyOriginRecord(r, out, depth = 0) {
  if (!r) return out;
  if (Array.isArray(r.from) && r.from.length && depth < 8) { for (const x of r.from) _classifyOriginRecord(x, out, depth + 1); return out; }
  if (r.isParam || r.provenance === 'param') { out.param = true; return out; }
  if (r.provenance === 'interproc') return out;
  if (_OPERATOR_PROVENANCE.has(r.provenance) || _OPERATOR_SOURCE_IDS.has(r.sourceId)) out.op = true;
  else out.req = true;
  return out;
}
function _lookupOriginKinds(path, callContext, out) {
  const m = callContext && callContext._originKinds;
  if (!m || !path) return;
  for (const k of [path, path.split('.')[0]]) {
    const v = m.get(k);
    if (v) { if (v.req) out.req = true; if (v.op) out.op = true; if (v.param) out.param = true; }
  }
}
// Which kinds of origin (remote `req`, operator `op`) feed an expression. Bounded walk; reads only.
function _originKinds(expr, callContext, out = { req: false, op: false, param: false }, depth = 0) {
  if (!expr || typeof expr !== 'object' || depth > 40) return out;
  if (expr.kind === 'member' || expr.kind === 'call' || expr.kind === 'ident') {
    const hit = exprIsSource(expr, callContext);
    if (hit) {
      if (_OPERATOR_PROVENANCE.has(hit.provenance) || _OPERATOR_SOURCE_IDS.has(hit.id)) out.op = true;
      else out.req = true;
    }
  }
  const ap = accessPathOf(expr);
  if (ap !== null) {
    _lookupOriginKinds(ap, callContext, out);
    for (const r of _sourcesReachingExpr(expr, null, callContext && callContext._taintSources)) _classifyOriginRecord(r, out);
    return out;
  }
  switch (expr.kind) {
    case 'binary': case 'logical':
      _originKinds(expr.left, callContext, out, depth + 1); _originKinds(expr.right, callContext, out, depth + 1); break;
    case 'tpl': for (const p of expr.parts || []) _originKinds(p, callContext, out, depth + 1); break;
    case 'union': for (const b of expr.branches || []) _originKinds(b, callContext, out, depth + 1); break;
    case 'object': for (const p of expr.props || []) _originKinds(p && p.value, callContext, out, depth + 1); break;
    case 'array': for (const e of expr.elements || []) _originKinds(e, callContext, out, depth + 1); break;
    case 'member': _originKinds(expr.object, callContext, out, depth + 1); break;
    case 'call':
      for (const a of expr.args || []) _originKinds(a, callContext, out, depth + 1);
      if (expr.callee && typeof expr.callee === 'object' && expr.callee.kind === 'member') _originKinds(expr.callee.object, callContext, out, depth + 1);
      else if (typeof expr.callee === 'string' && expr.callee.includes('.')) {
        const recv = expr.callee.slice(0, expr.callee.lastIndexOf('.'));
        _lookupOriginKinds(recv, callContext, out);
        for (const r of _sourcesReachingExpr({ kind: 'ident', name: recv.split('.')[0] }, null, callContext && callContext._taintSources)) _classifyOriginRecord(r, out);
      }
      break;
    default: break;
  }
  return out;
}
function _requiresRequestOrigin(sinkId) {
  return _originGateFor(sinkId) === 'require';
}
// 'require' (match.requireRequestSource), 'operator-drop' (match.operatorOriginNotReported) or null.
let _originGateIds = null;
function _originGateFor(sinkId) {
  if (!_originGateIds) {
    _originGateIds = new Map();
    for (const e of _CATALOG_ENTRIES) {
      if (!e || e.kind !== 'sink' || !e.match) continue;
      if (e.match.requireRequestSource) _originGateIds.set(e.id, 'require');
      else if (e.match.operatorOriginNotReported) _originGateIds.set(e.id, 'operator-drop');
    }
  }
  return _originGateIds.get(sinkId) || null;
}
// Collect time: a gated finding is reported when request evidence was seen at the sink or at a call site that
// merged it (`_reqOrigin`), or when its resolved evidence chain names a remote origin. A finding still waiting on
// a parameter (`_reqPending`) that no caller resolved to request input is not reported.
function _hasRequestOrigin(f) {
  if (!f) return true;
  const mode = _originGateFor(f.sinkId);
  if (!mode) return true;
  if (f._reqOrigin) return true;
  const kinds = { req: false, op: false, param: false };
  for (const r of f.trace || []) _classifyOriginRecord(r, kinds);
  if (mode === 'require') return kinds.req;
  // operator-drop, judged on the merged evidence chain (a callee's parameter resolved to the caller's argparse value): every recorded
  // origin the operator's and nothing pending means not reported; no record at all keeps it.
  return !(kinds.op && !kinds.req && !kinds.param);
}
// Merge time: a callee finding waiting on its parameter is judged against the arguments this call site passes.
// Returns null to drop it, or the (possibly updated) finding.
function _judgePendingAtCallSite(f, callSite, callContext) {
  if (!f || !f._reqPending || f._reqOrigin) return f;
  const kinds = { req: false, op: false, param: false };
  for (const a of (callSite && callSite.args) || []) _originKinds(a, callContext, kinds);
  if (kinds.req) { const o = { ...f, _reqOrigin: true }; delete o._reqPending; return o; }
  if (kinds.param) return f;
  return null;
}

function _rootSources(trace, depth = 0, out = [], seen = new Set()) {
  for (const t of trace || []) {
    if (!t) continue;
    if (Array.isArray(t.from) && t.from.length && depth < 8) { _rootSources(t.from, depth + 1, out, seen); continue; }
    const k = `${t.sourceLabel}|${t.line}|${t.provenance}`;
    if (!seen.has(k)) { seen.add(k); out.push({ label: t.sourceLabel, provenance: t.provenance || null, line: t.line, file: t.file || null }); }
  }
  return out;
}

function _mergeSummaryFindings(callContext, callerQid, sum, via, callSite) {
  if (!sum || !Array.isArray(sum.findings) || !sum.findings.length) return;
  if (!callContext._findingKeys) callContext._findingKeys = new Set(callContext._findings.map(_findingKey));
  // A callee's finding was computed under an entry-taint state (which parameters carry taint), not under any
  // particular caller, so the summary cannot name where that taint came from. THIS call site can: the sources the
  // caller's own analysis recorded for the arguments it passes. A finding with no source of its own inherits them
  // (a copy; the shared summary is untouched). Without this an evidence chain begins at the sink with no origin,
  // and nothing downstream can tell a request value from a command-line argument.
  let argSources = null;
  const inherited = () => {
    if (argSources) return argSources;
    argSources = [];
    if (callSite && Array.isArray(callSite.args)) {
      const seen = new Set();
      for (const a of callSite.args) {
        for (const src of _originsOfExpr(a, callSite.state, callContext)) {
          const k = `${src.sourceId}|${src.line}`;
          if (!seen.has(k)) { seen.add(k); argSources.push(src); }
        }
      }
    }
    return argSources;
  };
  for (const f0 of sum.findings) {
    const f = _judgePendingAtCallSite(f0, callSite, callContext);
    if (!f) continue;
    const key = _findingKey(f);
    if (callContext._findingKeys.has(key)) continue;
    callContext._findingKeys.add(key);
    // `_hops`: the functions the finding has been merged through, starting at the one holding the sink. The narrowed library model
    // (library-sources.js `callDistance`) reads it to place the sink relative to the exported function a parameter belongs to.
    let out = { ...f, _funcQid: callerQid || null, _via: via, _hops: [...(Array.isArray(f._hops) && f._hops.length ? f._hops : [f._funcQid || null]), callerQid || null].slice(0, 32) };
    const tr = Array.isArray(f.trace) ? f.trace : [];
    if (tr.some((t) => t && (t.isParam || (t.from && t.from.length)))) {
      const resolved = _resolveParams(tr, callSite ? inherited() : []).slice(0, 5);
      out = { ...out, trace: resolved, sourceProvenance: resolved[0] ? (resolved[0].provenance || null) : null };
    } else if (callSite && tr.length === 0) {
      const inh = inherited();
      if (inh.length) out = { ...out, trace: inh.slice(0, 5), sourceProvenance: inh[0].provenance || null };
    }
    callContext._findings.push(out);
  }
}

// Captured variables an inline per-element callback accumulates its element into.
//
// `items.forEach((it) => { out.push('<li>' + it.name + '</li>'); })` leaves `out` holding element data, but the callback is a separate
// function and its write to the enclosing function's `out` was never carried back, so `res.send(out.join(''))` read clean while the
// same loop written with `for...of` was reported. Decided from the callback's own body, with no guessing:
//   - the call is an element-wise method (`forEach`, `map`, `filter`, ...) on a tainted receiver, given an inline function;
//   - the callback calls a collection mutator (`push`, `unshift`, `add`, `set`, `append`) on a name that is neither one of its
//     parameters nor assigned anywhere in it, with an argument that reads one of its parameters; or
//   - it assigns a name that is not a parameter and whose every assignment in the callback adds to the name (`html += row(it)`,
//     or `html = html + row(it)`), from an expression that reads one of its parameters.
// A callback that only builds its own local value, or that pushes constants, names nothing.
const _ELEMENTWISE = new Set(['forEach', 'map', 'filter', 'flatMap', 'reduce', 'reduceRight', 'some', 'every', 'find', 'findIndex', 'each']);
const _ACCUMULATE = new Set(['push', 'unshift', 'add', 'set', 'append']);
const _accumulatorCache = new WeakMap();
function _exprReadsAny(e, names, depth = 0) {
  if (!e || typeof e !== 'object' || depth > 40) return false;
  if (Array.isArray(e)) return e.some((x) => _exprReadsAny(x, names, depth + 1));
  if (e.kind === 'ident') return names.has(e.name);
  if (e.kind === 'function-value') return false;
  for (const k of Object.keys(e)) { const v = e[k]; if (v && typeof v === 'object' && _exprReadsAny(v, names, depth + 1)) return true; }
  return false;
}
function _callbackAccumulators(fn) {
  if (_accumulatorCache.has(fn)) return _accumulatorCache.get(fn);
  const out = new Set();
  const params = new Set((fn.params || []).filter((x) => typeof x === 'string'));
  const nodes = fn.cfg && fn.cfg.nodes ? (typeof fn.cfg.nodes.values === 'function' ? [...fn.cfg.nodes.values()] : Object.values(fn.cfg.nodes)) : [];
  const rootOf = (t) => (typeof t === 'string' ? t.split('.')[0] : null);
  const assigned = new Map();
  for (const n of nodes) if (n.kind === 'assign' && rootOf(n.target)) { const r = rootOf(n.target); (assigned.get(r) || assigned.set(r, []).get(r)).push(n); }
  if (params.size) {
    for (const n of nodes) {
      if (n.kind !== 'call' || !n.callee || n.callee.kind !== 'member' || !_ACCUMULATE.has(n.callee.prop)) continue;
      const path = accessPathOf(n.callee.object);
      const root = rootOf(path);
      if (!root || root === '_this_' || params.has(root) || assigned.has(root)) continue;
      if ((n.args || []).some((a) => _exprReadsAny(a, params))) out.add(path);
    }
    for (const [root, list] of assigned) {
      if (params.has(root) || root === '_this_') continue;
      const self = new Set([root]);
      if (list.every((n) => n.target === root && (n.compound || _exprReadsAny(n.source, self))) && list.some((n) => _exprReadsAny(n.source, params))) out.add(root);
    }
  }
  _accumulatorCache.set(fn, out);
  return out;
}
function _accumulatorsWrittenByCallback(node, state, callContext) {
  const c = node && node.callee;
  if (!c || c.kind !== 'member' || !_ELEMENTWISE.has(c.prop) || !callContext || !callContext._callGraph) return [];
  const cb = (node.args || []).find((a) => a && a.kind === 'function-value' && a.qid);
  if (!cb || !exprTaint(c.object, state, callContext)) return [];
  const fn = functionRecord(callContext._callGraph, cb.qid);
  return fn && fn.cfg ? [..._callbackAccumulators(fn)] : [];
}

// Apply a CFG node to a taint-state. Returns the new state + any finding emitted.
function step(node, stateIn, callContext) {
  // `let`, not `const` — the 'call' case (built-in-mutation and mutated-param
  // branches below) reassigns this binding. It was `const` until Stage 3 of
  // the correctness audit: a bare-statement call to Object.assign/_.merge/
  // etc. with a tainted source arg, or any plain call whose callee summary
  // reports mutated params, threw "Assignment to constant variable" here.
  // The engine's per-function analyzeFunction() call sites all wrap in a
  // blanket try/catch, so the exception was silent — and it discarded every
  // finding already collected for the ENTIRE containing function, not just
  // the mutation site, since the throw unwound past `findings.push(...)`
  // calls for unrelated sinks earlier in the same function body.
  let state = new Set(stateIn);
  const findings = [];
  // The line being stepped, for an origin read in place that carries no line of its own (`_inlineOrigins`). Per function context,
  // so a callee analysed in the middle of this step cannot overwrite it.
  if (callContext && node && Number.isInteger(node.line)) callContext._stepLine = node.line;

  switch (node.kind) {
    case 'entry':
    case 'exit':
    case 'noop':
    case 'loop-header':
      return { state, findings };

    case 'assign': {
      const src = exprIsSource(node.source, callContext);
      const target = typeof node.target === 'string' ? node.target : null;
      // A Haskell module-level cell written with tainted data: every function reads it tainted from now on (see _cellSeeds).
      if (target && target.startsWith('$cell:') && !_cellSeeds.has(target) && exprTaint(node.source, state, callContext)) _cellSeeds.add(target);
      // Origin kinds of the assigned value, read only by the `requireRequestSource` sink gate (see _originKinds).
      // Computed for a tainted right-hand side only; a clean assignment forgets what the name held.
      if (target && callContext) {
        if (!callContext._originKinds) callContext._originKinds = new Map();
        if (src || exprTaint(node.source, state, callContext)) callContext._originKinds.set(target, _originKinds(node.source, callContext));
        else callContext._originKinds.delete(target);
      }
      // Sink matching is additive to this case's existing source/target/taint
      // handling below: an assignment's RHS can itself be a sink call (e.g.
      // `const rows = db.query(tainted)`), which previously went unreported
      // because this case never consulted the catalog at all. Computed here,
      // against the incoming (pre-mutation) `state`, mirroring how `case
      // 'call'` computes its own cat/argTaints before its mutation passes —
      // and pushed into the shared `findings` array so it survives every
      // return path below, including the early interprocedural returns.
      if (node.source && (node.source.kind === 'call' || node.source.kind === 'member')) findings.push(..._chainSinkFindings(node.source, state, callContext, node.line));
      if (node.source && node.source.kind === 'array' && !_isJsFile(_currentFile) && !_isHsFile(_currentFile)) findings.push(..._nestedSinkFindings([node.source], state, callContext, node.line));
      // a variable bound to a statement builder (`stmt = select(T).where(..)`), for the sinks' argNotCallee check
      if (typeof node.target === 'string' && node.source && node.source.kind === 'call' && callContext) {
        const builder = _isBuilderCall(node.source);
        if (builder) (callContext._builderVars ||= new Map()).set(node.target, builder);
        else if (callContext._builderVars) callContext._builderVars.delete(node.target);
      }
      // a variable bound to a host-fixed URL string, for the redirect sinks; any other binding clears it
      if (typeof node.target === 'string' && node.source && callContext) {
        if (!node.weakUpdate && _hostFixedValue(node.source, state, callContext)) (callContext._hostFixedVars ||= new Set()).add(node.target);
        else if (callContext._hostFixedVars) {
          callContext._hostFixedVars.delete(node.target);
          // a write into a host-fixed URL object (`u.host = x`, `u.href = x`) can move its host; only query, fragment and path writes cannot
          const dot = node.target.indexOf('.');
          if (dot > 0 && !_URL_HOST_KEEPING_PROPS.has(node.target.slice(dot + 1))) callContext._hostFixedVars.delete(node.target.slice(0, dot));
        }
      }
      // a variable bound to a value only the operator set (`const url = new URL(appUrl() + '/api/x')`), for the sinks that do not
      // report operator-origin flows: the origin record does not survive a helper's return, the binding does. Any other tainted
      // binding of the name, or a tainted write into one of its properties that is not the operator's, clears it.
      if (typeof node.target === 'string' && node.source && callContext) {
        let opOnly = false;
        try { opOnly = !node.weakUpdate && !!exprTaint(node.source, state, callContext) && _operatorOnlyValue(node.source, state, callContext); } catch { opOnly = false; }
        if (opOnly && !node.target.includes('.')) (callContext._opOnlyVars ||= new Set()).add(node.target);
        else if (callContext._opOnlyVars && !opOnly) {
          callContext._opOnlyVars.delete(node.target);
          const dot = node.target.indexOf('.');
          let srcTainted = true; try { srcTainted = !!exprTaint(node.source, state, callContext); } catch { srcTainted = true; }
          if (dot > 0 && srcTainted) callContext._opOnlyVars.delete(node.target.slice(0, dot));
        }
      }
      // the literal items of a local mapping (`opts = {}`, `opts['shell'] = False`), read by the requireKeyword gate on a splatted call
      if (callContext) _dictItemsOnAssign(node, callContext);
      // a variable bound to a CLOSED expression (`const id = 7`, `const col = ok ? c : 'id'` lowered to a union of literals), for the
      // clean-site record in `_sinkFindingsForCall`; a later binding to anything else clears it
      if (typeof node.target === 'string' && node.source && callContext && !node.weakUpdate) {
        if (_closedExpr(node.source, callContext)) (callContext._constVars ||= new Set()).add(node.target);
        else if (callContext._constVars) callContext._constVars.delete(node.target);
      }
      if (node.source && node.source.kind === 'call') {
        const { cat: _sinkCat, argTaints: _sinkArgTaints } =
          _matchCallCatalog(node.source.callee, node.source.args, state, callContext);
        findings.push(..._sinkFindingsForCall(
          node.source.callee, node.source.args, _sinkCat, _sinkArgTaints,
          state, callContext, node.line, node.source.kwargs).findings);
        findings.push(..._nestedSinkFindings(node.source.args, state, callContext, node.line));
      } else if (node.source && node.source.kind === 'union' && /\.(?:hs|lhs)$/i.test(_currentFile || '')) {
        // Haskell: a conditional or `case` used as a STATEMENT (not the last one) is bound to a scratch name; every branch action in it runs when its
        // branch is taken, so each is a sink site (the last statement of a block is handled by the `return` case).
        findings.push(..._nestedSinkFindings([node.source], state, callContext, node.line));
      } else if (node.source && node.source.kind === 'binary' && node.source.weakUpdate) {
        // An indexer write lowered as a weak update of its container (`c = c | rhs`, parser-cs.js): the right-hand
        // side is still evaluated, so a sink call there (`ViewData["T"] = Html.Raw(x)`) is a sink site.
        findings.push(..._nestedSinkFindings([node.source.right], state, callContext, node.line));
      }
      // PRD R13(a): the assignment TARGET can itself be a sink shape
      // (el.innerHTML = tainted) — additive to the RHS-call-sink check
      // above, which only ever looked at node.source. `target` is only a
      // dotted member-access path when the LHS was a member expression
      // (lhsPath in parser-js.js); a bare identifier target ("x") has no
      // dot and _matchMemberWriteSink correctly returns null for it.
      if (target && target.includes('.')) {
        // PRD SARD_80_F1 §9/§15.1: a bare, non-dotted receiver segment
        // (`searcher` in `searcher.Filter`) can be CHA-typed exactly like
        // `_receiverTypeFor` types a call receiver — same classOfVar lookup,
        // same "only a plain local var-name assigned `new X()`" scope. This
        // lets a write-sink entry's `receiverTypeIn` fire on the real
        // allocation type when the variable's NAME doesn't match its
        // `receiver` regex (renamed identifiers, or just a different naming
        // convention than the one the regex was written against).
        const _receiverVar = target.slice(0, target.lastIndexOf('.'));
        const _memberReceiverType = (_receiverVar && !_receiverVar.includes('.') && callContext && callContext._cha)
          ? classOfVar(callContext._cha, _currentFile, callContext._currentFnQid, _receiverVar)
          : null;
        const _memberHits = matchMemberWriteSink(target, _currentFile, _memberReceiverType);
        if (_memberHits && exprTaint(node.source, state, callContext)) {
          findings.push(..._memberWriteSinkFindings(
            _memberHits, node.source, state, callContext, node.line, target));
        }
      }
      if (_CARRIER_LOG && target && callContext) {
        const _c = _carrierCallsOf(node.source, callContext);
        const _m = (callContext._carriersByVar ||= new Map());
        if (_c.size) _m.set(target, _c); else _m.delete(target);
      }
      // Record which sanitizers were applied to the value now held by `target`
      // (inline in the RHS, or inherited from the vars the RHS reads). Placed
      // before every early return in this case so the map cannot go stale on
      // the interprocedural paths below. A clean RHS clears the entry, mirroring
      // removePathAndDescendants — a stale sanitizer would label a later,
      // genuinely unsanitized flow.
      if (target) {
        const _san = _sanitizersForExpr(node.source, callContext);
        const _byVar = (callContext._sanitizersByVar ||= new Map());
        if (_san.size) _byVar.set(target, _san);
        else _byVar.delete(target);
        // The same bookkeeping for reversals, and for the same reason: a clean
        // re-assignment must clear it, or a decode recorded once would void
        // every later sanitization claim on that name.
        const _unsan = _unsanitizersForExpr(node.source, callContext);
        const _unByVar = (callContext._unsanitizersByVar ||= new Map());
        if (_unsan.size) _unByVar.set(target, _unsan);
        else _unByVar.delete(target);
      }
      let newState = state;
      // Premortem #7: interprocedural return-taint via SummaryCache. If the
      // RHS is a call to a known callee whose empty-entry-state summary says
      // the return is tainted, taint the assignment target. This makes the
      // simplest cross-function flow (helper reads req.body and returns it)
      // visible to the engine — the case the cache was built for.
      const calleeName = node.source && node.source.kind === 'call'
        ? _flattenCalleeName(node.source.callee) : null;
      if (target && calleeName && callContext._summaryCache && callContext._callGraph) {
        const _resolvedTarget = node.source && node.source.kind === 'call'
          ? _resolveCalleeForSummary(node.source.callee, callContext, Array.isArray(node.source.args) ? node.source.args.length : undefined) : null;
        const fn  = _resolvedTarget && _resolvedTarget.fn;
        const qid = _resolvedTarget && _resolvedTarget.qid;
        if (typeof qid === 'string') {
          // v0.66 — context-sensitive lookup. Build the entry-state from
          // the call args + current taint; look up (and lazily compute) the
          // summary for THAT state, not just empty. This is what closes the
          // "helper is pure when called clean but tainted when called with
          // user input" FN class.
          const callerTainted = newState;
          const callArgs = (node.source.args || []);
          const paramNames = _callParams(fn);
          const entry = _withCapturedTaint(paramNames.length
            ? entryStateFromCall(paramNames, callArgs, callerTainted, (a) => exprTaint(a, callerTainted, callContext), _entryOpts(callerTainted, callContext))
            : new Set(), fn, callerTainted, callContext);
          let sum = callContext._summaryCache.get(qid, entry);
          if (!sum && fn && fn.cfg) {
            // Lazy compute under this entry state. Use a fresh ctx so we
            // don't pollute the outer caller's _taintSources with the
            // callee's internal noise.
            sum = callContext._summaryCache.compute(qid, entry, () => {
              const inner = {
                _findings: [], _taintSources: _paramPlaceholders(fn, entry), _returnTainted: false,
                _stack: new Set(), deadlineMs: callContext.deadlineMs,
                _summaryCache: callContext._summaryCache,
                _callGraph: callContext._callGraph,
                _mutatedParamsOut: new Set(),
                _cha: callContext._cha,
              };
              try { analyzeFunction(fn, _unionAnnotationTaint(fn, entry), inner); } catch {}
              return {
                returnTainted: !!inner._returnTainted, returnHostFixed: inner._retHostFixed === true, returnOperatorOnly: inner._retOpOnly === true, returnOpPrefixIdent: typeof inner._retOpPrefixIdent === 'string' ? inner._retOpPrefixIdent : null, returnChecked: _returnChecked(inner), returnConstant: _returnConstant(inner, fn),
                returnSources: inner._returnSources || [],
                returnFields: inner._returnFields || null,
                mutatedParams: inner._mutatedParamsOut || new Set(),
                mutatedThisFields: inner._mutatedThisFieldsOut || new Set(),
                taintedGlobals: new Set(),
                // Real findings from the callee's own body — e.g.
                // `function makeQuery(id){ db.query(...id) } ... makeQuery(uid)`
                // — ride on the summary itself (was hardcoded `[]`, so
                // nothing ever read inner._findings and the SQLi inside
                // makeQuery was silently dropped). _mergeSummaryFindings
                // below surfaces them into THIS caller now that a real
                // call site has been established, and does the same on a
                // future cache hit from any other real caller.
                findings: inner._findings,
              };
            });
          }
          _mergeSummaryFindings(callContext, callContext._currentFnQid, sum, 'interproc', { args: callArgs, state: callerTainted });
          // Next-gen taint capability #3: `x = bad.getData()` — a single-
          // field getter's return is tainted whenever THIS call's own
          // receiver already carries that field, independent of `sum`
          // (a zero-param getter's entry-state summary can never see it).
          const _getterTainted = _calleeGetterFieldTainted(node.source.callee, newState, callContext);
          // a callee that returns a record with per-field taint (`returnFields`) taints the caller's `target.field` paths, not the whole target
          const _rf = sum && sum.returnTainted && !_getterTainted && sum.returnFields && typeof sum.returnFields === 'object' ? sum.returnFields : null;
          if (_rf) {
            const _argFrom = [];
            for (const a of callArgs) for (const sr of _originsOfExpr(a, callerTainted, callContext)) _argFrom.push(sr);
            for (const [k, info] of Object.entries(_rf)) {
              if (!info || !info.tainted) continue;
              const fpath = `${target}.${k}`;
              newState = _addPathAliasAware(newState, fpath, callContext);
              const _from = _argFrom.slice();
              if (Array.isArray(info.sources)) for (const sr of _resolveParams(info.sources, _from.slice())) _from.push(sr);
              callContext._taintSources.push({ varName: fpath, sourceId: `interproc:${qid}`, sourceLabel: `interproc-return:${calleeName}`, provenance: 'interproc', line: node.line, file: _currentFile || null, ...(_from.length ? { from: _from.slice(0, 5) } : {}) });
            }
          } else if ((sum && sum.returnTainted) || _getterTainted) {
            newState = _addPathAliasAware(newState, target, callContext);
            // `from`: what made the arguments tainted. The return is the callee's, but the taint it carries began wherever the
            // caller's own arguments got theirs, and a reader (or a trust-boundary check) needs that origin, not the hop.
            const _from = [];
            for (const a of callArgs) for (const sr of _originsOfExpr(a, callerTainted, callContext)) _from.push(sr);
            if (sum && Array.isArray(sum.returnSources)) for (const sr of _resolveParams(sum.returnSources, _from.slice())) _from.push(sr);
            callContext._taintSources.push({
              varName: target,
              sourceId: `interproc:${qid}`,
              sourceLabel: `interproc-return:${calleeName}`,
              provenance: 'interproc',
              line: node.line,
              file: _currentFile || null,
              ...(_from.length ? { from: _from.slice(0, 5) } : {}),
            });
          }
          // applyAtCallSite — mutated params (and, next-gen capability #3,
          // the implicit `this` receiver's own mutated fields) propagate to
          // the caller's state.
          if (sum && ((sum.mutatedParams && sum.mutatedParams.size && paramNames.length) || (sum.mutatedThisFields && sum.mutatedThisFields.size))) {
            const receiverPath = _receiverAccessPathOf(node.source.callee);
            const applied = callContext._summaryCache.applyAtCallSite(
              sum, paramNames, callArgs, callerTainted, receiverPath);
            for (const v of applied.mutated) newState = addPath(newState, v);
            for (const p of applied.mutatedThisPaths) newState = addPath(newState, p);
          }
          if (_rf || (sum && sum.returnTainted) || _getterTainted) return { state: newState, findings };
        } else if (target && calleeName) {
          // Fallback: check builtin summaries for unresolved external calls
          const builtin = lookupBuiltinSummary(calleeName);
          if (builtin) {
            const _argTainted = (node.source.args || []).some(a => exprTaint(a, newState, callContext));
            if (builtin.returnTainted && _argTainted) {
              newState = _addPathAliasAware(newState, target, callContext);
              _inheritSources(callContext, target, node.source.args || [], newState);
            } else if (!builtin.returnTainted) {
              // PRD R4b: a builtin summary saying returnTainted:false can mean
              // two very different things — a genuinely non-deriving function
              // (crypto.randomBytes) where clearing taint is correct, or a
              // sanitizer-shaped function (encodeURIComponent, parseInt,
              // DOMPurify.sanitize...) that DOES receive tainted input and
              // whose safety is family-scoped (a URL encoder does nothing for
              // SQLi). `_sanitizersForExpr` above already recorded the latter
              // case into `_sanitizersByVar` when this callee is ALSO a
              // registered catalog sanitizer — defer to sanitizer-gate.js's
              // family-aware demotion there instead of unconditionally
              // killing every family's taint here. Only a genuinely-untainted
              // argument, or a callee with no catalog-sanitizer registration,
              // still clears via removePathAndDescendants.
              const _recordedSan = target && callContext._sanitizersByVar && callContext._sanitizersByVar.get(target);
              if (_argTainted && _recordedSan && _recordedSan.size) {
                newState = _addPathAliasAware(newState, target, callContext);
              } else {
                newState = removePathAndDescendants(newState, target);
              }
              return { state: newState, findings };
            }
            if (builtin.mutatedParams && builtin.mutatedParams.size) {
              for (const idx of builtin.mutatedParams) {
                const argExpr = (node.source.args || [])[parseInt(idx)];
                if (argExpr && argExpr.kind === 'ident' && (node.source.args || []).some(a => exprTaint(a, newState, callContext))) {
                  newState = _addPathAliasAware(newState, argExpr.name, callContext);
                }
              }
            }
          }
        }
      }
      // Haskell: a tuple literal (`hs.tuple`) is assigned component by component the same way, so `(a, _) = (clean, tainted)` leaves `a` clean
      // (a `\cases` or a `case` on `(x, y)` matches through a tuple scratch variable). Other Haskell arrays (lists, constructors) keep the whole rule.
      const hsTuple = node.source && node.source.kind === 'array' && node.source.hs && node.source.hs.tuple && /\.l?hs$/i.test(_currentFile || '');
      if (target && node.source && node.source.kind === 'array' && !src && (_isJsFile(_currentFile) || hsTuple) && !(node.source.spreads && node.source.spreads.length)) {
        // E2-03: an array literal without spread elements is assigned index by index, so `[tainted, 'ls']` leaves `arr[1]` clean. Reading the
        // array as a whole (`arr.join()`, passing `arr`) is still tainted through the descendant rule. A literal with a spread keeps the whole-array rule.
        const lit = _arrayLiteralTaint(node.source, '', newState, callContext, !!hsTuple);
        newState = removePathAndDescendants(newState, target);
        if (lit.whole) newState = _addPathAliasAware(newState, target, callContext);
        for (const p of lit.paths) newState = _addPathAliasAware(newState, `${target}.${p}`, callContext);
        return { state: newState, findings };
      }
      if (target && node.source && node.source.kind === 'object' && !src && _isJsFile(_currentFile)) {
        // E2-03: an object literal is assigned FIELD BY FIELD. `{ cmd: tainted, safe: 'ls' }` taints `o.cmd` and leaves `o.safe` clean; a spread of
        // a tainted value or a computed key (whose property is unknown) taints the whole object. The literal is a fresh value, so whatever `o`
        // held before is replaced, which also makes a later `o.cmd = 'ls'` an effective overwrite.
        const lit = _objectLiteralTaint(node.source, '', newState, callContext);
        newState = removePathAndDescendants(newState, target);
        if (lit.whole) newState = _addPathAliasAware(newState, target, callContext);
        for (const p of lit.paths) newState = _addPathAliasAware(newState, `${target}.${p}`, callContext);
        return { state: newState, findings };
      }
      // Haskell: a tuple (`array` with `hs.tuple`) is assigned COMPONENT BY COMPONENT (`(field, name, path)` taints `t.[0]`, `t.[1]`, `t.[2]` each on
      // its own), and a comprehension whose head is a tuple taints the element's components (`fs'.[].[k]`), so a loop that takes the element
      // apart (`for_ fs' $ \(_, fnam, fpath) -> ..`) reads each component with its own taint and its own origin. Before, the loop's element was one
      // tainted value carrying every component's roots (scotty's upload example: the framework's temp-file path and the client's file name).
      if (target && !src && _isHsFile(_currentFile) && node.source.kind === 'array' && node.source.hs && (node.source.hs.tuple || (node.source.hs.comprehension && node.source.elements && node.source.elements.length === 1 && node.source.elements[0] && node.source.elements[0].kind === 'array' && node.source.elements[0].hs && node.source.elements[0].hs.tuple))) {
        const tupleExpr = node.source.hs.tuple ? node.source : node.source.elements[0];
        const prefix = node.source.hs.tuple ? target : `${target}.[]`;
        newState = removePathAndDescendants(newState, target);
        (tupleExpr.elements || []).forEach((el, k) => {
          if (!el || !exprTaint(el, newState, callContext)) return;
          const path = `${prefix}.[${k}]`;
          newState = _addPathAliasAware(newState, path, callContext);
          _inheritSources(callContext, path, [el], newState);
        });
        return { state: newState, findings };
      }
      if (target && _isCoercionCall(node.source)) {
        // See _isCoercionCall's header comment: a real type coercion kills
        // taint outright, unconditionally of sink family — the one case in
        // this engine where a sanitizer does more than demote.
        newState = removePathAndDescendants(newState, target);
      } else if (src && target) {
        newState = _addPathAliasAware(newState, target, callContext);
        const sourcePath = accessPathOf(node.source);
        if (sourcePath) newState = addPath(newState, sourcePath);
        callContext._taintSources.push({ varName: target, sourceId: src.id, sourceLabel: src.label, provenance: src.provenance || null, line: node.line, file: _currentFile || null });
      } else if (exprTaint(node.source, newState, callContext)) {
        // P1.1: when the source IS a pure access path (e.g., RHS is `obj.foo.bar`),
        // taint the TARGET as well as transitively propagate the source path so
        // later uses of the same source remain tainted. The target path
        // becomes the new tainted location.
        if (target) {
          const sourcePath = accessPathOf(node.source);
          // `x = y` where `y` is clean itself and only FIELDS of it are tainted (`y.q`, `y.[2]`): the fields move to `x` under the same names
          // (`x.q`, `x.[2]`) instead of `x` becoming tainted whole, so a later read of another field of `x` stays clean (round 7's record returns,
          // round 10's tuple components). A source tainted whole, or with no access path, taints the target whole as before.
          const fieldPaths = sourcePath && !isCoveredBy(newState, sourcePath) ? [...newState].filter((st) => typeof st === 'string' && st.startsWith(`${sourcePath}.`)) : [];
          if (fieldPaths.length) {
            newState = removePathAndDescendants(newState, target);
            for (const st of fieldPaths) newState = _addPathAliasAware(newState, `${target}${st.slice(sourcePath.length)}`, callContext);
          } else {
            newState = _addPathAliasAware(newState, target, callContext);
            if (sourcePath && !isCoveredBy(newState, sourcePath)) newState = addPath(newState, sourcePath);
          }
          _inheritSources(callContext, target, [node.source], newState);
        }
      } else {
        // Re-assigning a previously-tainted var to a clean value clears it
        // AND its descendants — P1.1 semantics: assigning `x = clean` kills
        // `x.foo`, `x.foo.bar`, etc. Sanitization at root level.
        if (target) newState = removePathAndDescendants(newState, target);
      }
      return { state: newState, findings };
    }

    case 'call': {
      // 1. Catalog match: sanitizer, sink, or just an external/unresolved call.
      // Computed here (before the mutation passes below) so that argTaints
      // reflects the pre-mutation state, exactly as before this logic was
      // extracted into _matchCallCatalog/_sinkFindingsForCall.
      if (callContext) _dictItemsOnCall(node, callContext);
      const { cat, argTaints } = _matchCallCatalog(node.callee, node.args, state, callContext);
      findings.push(..._chainSinkFindings(node, state, callContext, node.line));
      // v0.66 — apply mutated-param taint at plain (non-assign) call sites.
      // Object.assign(target, tainted) → target becomes tainted in caller.
      const _plainCallCalleeName = _flattenCalleeName(node.callee);
      if (callContext._summaryCache && callContext._callGraph && _plainCallCalleeName) {
        const _resolvedTarget = _resolveCalleeForSummary(node.callee, callContext, Array.isArray(node.args) ? node.args.length : undefined);
        const fn  = _resolvedTarget && _resolvedTarget.fn;
        const qid = _resolvedTarget && _resolvedTarget.qid;
        if (typeof qid === 'string' && fn && Array.isArray(fn.params)) {
          const paramNames = _callParams(fn);
          const entry = _withCapturedTaint(paramNames.length
            ? entryStateFromCall(paramNames, node.args || [], state, (a) => exprTaint(a, state, callContext), _entryOpts(state, callContext, false))
            : new Set(), fn, state, callContext);
          let sum = callContext._summaryCache.get(qid, entry);
          // FR-SEM-2: context-sensitive lazy compute at the plain-call site,
          // mirroring the assign-call site. On a miss for a NON-empty entry,
          // compute the callee's summary UNDER that tainted-arg context so a
          // param mutated only when called with user input is detected here
          // too (not just when the call's result is assigned). Bounded by the
          // SummaryCache context cap.
          if (!sum && entry.size && fn && fn.cfg) {
            sum = callContext._summaryCache.compute(qid, entry, () => {
              const inner = {
                _findings: [], _taintSources: _paramPlaceholders(fn, entry), _returnTainted: false,
                _stack: new Set(), deadlineMs: callContext.deadlineMs,
                _summaryCache: callContext._summaryCache,
                _callGraph: callContext._callGraph,
                _mutatedParamsOut: new Set(),
                _cha: callContext._cha,
              };
              try { analyzeFunction(fn, _unionAnnotationTaint(fn, entry), inner); } catch {}
              return {
                returnTainted: !!inner._returnTainted, returnHostFixed: inner._retHostFixed === true, returnOperatorOnly: inner._retOpOnly === true, returnOpPrefixIdent: typeof inner._retOpPrefixIdent === 'string' ? inner._retOpPrefixIdent : null, returnChecked: _returnChecked(inner), returnConstant: _returnConstant(inner, fn),
                returnSources: inner._returnSources || [],
                returnFields: inner._returnFields || null,
                mutatedParams: inner._mutatedParamsOut || new Set(),
                mutatedThisFields: inner._mutatedThisFieldsOut || new Set(),
                taintedGlobals: new Set(),
                // See the sibling assign-call-site compute() above — same
                // fix, same reason: this callee's own findings were
                // computed correctly and then thrown away (hardcoded `[]`).
                findings: inner._findings,
              };
            });
          }
          _mergeSummaryFindings(callContext, callContext._currentFnQid, sum, 'interproc', { args: node.args || [], state });
          // Next-gen taint capability #3: the plain-statement-position
          // counterpart of the assign-from-call site above — `bad.setData(
          // tainted);` never assigns anything, but the receiver's OWN field
          // still needs tainting so a LATER `bad.getData()`/`bad.data` read
          // sees it.
          if (sum && ((sum.mutatedParams && sum.mutatedParams.size) || (sum.mutatedThisFields && sum.mutatedThisFields.size))) {
            const receiverPath = _receiverAccessPathOf(node.callee);
            const applied = callContext._summaryCache.applyAtCallSite(
              sum, paramNames, node.args || [], state, receiverPath);
            for (const v of applied.mutated) state = addPath(state, v);
            for (const p of applied.mutatedThisPaths) state = addPath(state, p);
          }
        }
      }
      // Built-in mutation functions: Object.assign(target, ...sources),
      // _.merge(target, ...sources), etc. When any source arg is tainted,
      // taint the target in the caller's scope.
      const calleeName = _plainCallCalleeName;
      if (calleeName && /^(?:Object\.assign|_\.merge|_\.extend|_\.defaultsDeep|_\.defaults|Object\.defineProperties?)$/.test(calleeName)) {
        const targetArg = (node.args || [])[0];
        const sourceArgsTainted = argTaints.slice(1).some(Boolean);
        if (targetArg && targetArg.kind === 'ident' && sourceArgsTainted) {
          state = _addPathAliasAware(state, targetArg.name, callContext);
          callContext._taintSources.push({
            varName: targetArg.name,
            sourceId: `builtin-mutation:${calleeName}`,
            sourceLabel: `${calleeName} mutation`,
            provenance: 'mutation',
            line: node.line,
          });
        }
      }
      // R4 (PRD §5) + T3.3: collection-element taint. A mutating collection
      // method called with a tainted argument taints the receiver; an index or
      // key read (`a[0]` → access path "a.0", `m.get(k)` → receiver taint via
      // _calleeReceiverTainted) is then covered by the receiver prefix.
      // Object-property taint already flows via the access-path lattice — this
      // closes the container case.
      //
      // R4 covered JS arrays only, in both of its dimensions, and T3.3 widens
      // each:
      //   - METHODS: keyed collections mutate through `set`/`add`, and the
      //     non-JS containers through `append`/`extend`/`insert`/`update`/
      //     `addAll`/`putAll`/`put`. These are writes exactly as `push` is.
      //   - CALLEE SHAPE: the `callee.kind === 'member'` test only ever matched
      //     `parser-js.js` (Babel), the one frontend emitting a structured
      //     callee. The seven hand-rolled parsers emit a flat dot-joined STRING
      //     ("items.append"), so Python/Ruby/PHP/Go/Java/C#/Kotlin containers
      //     never matched at all — measured: python's `items.append(tainted)`
      //     produced no IR-TAINT finding, and only a PY-SAST pattern rule
      //     caught the sink, which masked the taint-layer miss entirely. Same
      //     frontend duality `_calleeReceiverTainted` documents and handles.
      //
      // `add`/`put` are deliberately NOT extended to bare-name calls: the
      // receiver is what gets tainted, so a call with no receiver has nothing
      // to taint and is skipped by both branches below.
      if (Array.isArray(argTaints) && argTaints.some(Boolean)) {
        // `__setitem__` is not a method anyone writes: `parser-py.js` lowers a
        // subscript assignment (`bag['k'] = v`, `arr[i] = v`) to a CALL node
        // with that flat callee rather than to an assign node with a member
        // target, so it reaches this rule instead of the assign path. The
        // matching read lowers to `bag.[]`, already covered by the tainted
        // receiver prefix.
        // Case-insensitive: C#/Java collection APIs use PascalCase (`List.Add`,
        // `Dictionary.Insert`, `Stack.Push`) while JS/Python/Ruby use lowerCamel
        // (`push`, `append`, `add`) — a case-sensitive regex silently matched
        // only the latter group, so C#'s `list.Add(data)` (Juliet flow variants
        // 71-74, container-element taint) never registered as a mutator at all.
        // Widening to case-insensitive only ADDS matches (recall-preserving);
        // no existing lowercase mutator name collides with an unrelated,
        // dangerous PascalCase method by accident (checked against the C#/Java
        // catalog sink list). `push_str`/`extend_from_slice` are Rust's
        // String/Vec appenders (`push`/`extend`/`insert` already cover the
        // other languages and apply to Rust unchanged).
        // SARD_80_F1 W2.3: `addElement` (java.util.Vector's pre-Collections-
        // Framework method, still idiomatic in older code — Juliet's own age)
        // and `offer`/`offerFirst`/`offerLast` (the Queue/Deque interface's
        // mutator, implemented by ArrayDeque/LinkedList/PriorityQueue) were
        // both missing — found via direct probes showing `Vector.addElement`/
        // `ArrayDeque.offer` silently failed to taint their receiver while
        // every sibling API (`Vector`'s modern `add`, `Stack.push`,
        // `Hashtable.put`, `Properties.setProperty`, `TreeMap.put`) already
        // worked, an inconsistency with no principled reason — all six are
        // the same "write one element into a collection" shape.
        const _MUTATORS = /^(?:push|unshift|splice|fill|copyWithin|set|add|addElement|append|extend|insert|update|addAll|putAll|put|addrange|enqueue|offer|offerFirst|offerLast|__setitem__|push_str|extend_from_slice)$/i;
        // Mutate the state Set IN PLACE (the binding is const; the call case
        // returns this same Set ref). Avoids touching the unrelated
        // mutated-param paths in this case, keeping the blast radius to
        // collection-element taint only.
        let _recv = null;
        if (node.callee && node.callee.kind === 'member' && typeof node.callee.prop === 'string'
            && _MUTATORS.test(node.callee.prop)) {
          _recv = accessPathOf(node.callee.object);
        } else if (typeof _plainCallCalleeName === 'string') {
          // SARD_80_F1 W2.3 follow-up: a REPEATED-method fluent chain
          // (`sb.append(a).append(b).append(c)`, StringBuilder/StringBuffer's
          // own idiomatic multi-line-SQL-building shape) dot-joins to
          // "StringBuilder.append.append.append" via the hand-rolled/CST
          // chain-flattening convention every frontend in this codebase
          // uses (correct for a chain ending in a DIFFERENT terminal method,
          // e.g. `DocumentBuilderFactory.newInstance().newDocumentBuilder()`
          // — wrong here, since `.append()` returning `this` means every
          // segment is really the SAME receiver, not a new one). Naively
          // taking everything before the LAST dot recovers
          // "StringBuilder.append.append" as the "receiver" — an
          // ever-growing, never-matching key that silently drops the
          // mutator's own taint tracking for every chained-append call.
          // Strip ALL trailing segments that repeat the SAME mutator method
          // name first, so `X.append.append.append` and plain `X.append`
          // resolve to the identical, real receiver "X".
          const _segs = _plainCallCalleeName.split('.');
          let _end = _segs.length - 1;
          const _lastSeg = _segs[_end];
          if (_end > 0 && _MUTATORS.test(_lastSeg)) {
            while (_end > 0 && _segs[_end] === _lastSeg) _end--;
            if (_end >= 0) _recv = _segs.slice(0, _end + 1).join('.');
          }
        }
        if (_recv) {
          // E2-03: `m.set('k', v)` with a literal key taints that key only, so a later `m.get('other')` stays clean.
          const keyArg = node.args && node.args[0];
          const onlyValueTainted = argTaints.length >= 2 && !argTaints[0] && argTaints.slice(1).some(Boolean);
          if (node.callee && node.callee.kind === 'member' && node.callee.prop === 'set' && node.args && node.args.length === 2
              && keyArg && keyArg.kind === 'literal' && typeof keyArg.value === 'string' && onlyValueTainted && accessPathOf(node.callee.object) === _recv) {
            state.add(`${_recv}.$${keyArg.value}`);
          } else state.add(_recv);
        }
      }
      findings.push(..._sinkFindingsForCall(node.callee, node.args, cat, argTaints, state, callContext, node.line, node.kwargs, node.innerCalls).findings);
      findings.push(..._nestedSinkFindings(node.args, state, callContext, node.line));
      // 2. P1.3 — higher-order taint flow. When the call is `arr.map(fn)` or
      //    `promise.then(fn)` and the receiver is tainted, propagate taint
      //    into the callback's first parameter. v1: we propagate AT THE
      //    CALLBACK INVOCATION LEVEL by adding the callback's first-arg
      //    name (when resolvable as a plain ident or function-value) into
      //    the taint state.
      const hoFlow = (() => {
        // Heuristic receiver-tainted check: if the callee string is
        // "<recv>.<method>", check whether <recv> is in state.
        const callee = _plainCallCalleeName;
        if (!callee) return null;
        const dot = callee.lastIndexOf('.');
        if (dot <= 0) return null;
        const recv = callee.slice(0, dot);
        const recvTainted = isCoveredBy(state, recv) || hasTaintedDescendant(state, recv);
        // higherOrderTaintFlow requires a flattened STRING callee (its own
        // `typeof callee !== 'string'` guard) — passing the raw `node` here
        // handed it a JS/TS structured callee expr ({kind:'member',...})
        // unconditionally, which never passed that guard, so this feature
        // was entirely dead for JS/TS (the primary catalogued language).
        // `callee` here is `_plainCallCalleeName`, already flattened above.
        return higherOrderTaintFlow({ ...node, callee }, recvTainted);
      })();
      _recordCallbackInvocations(node, state, callContext);
      // An inline callback run once per element of a tainted collection writes the elements into the variables it captures
      // (`items.forEach((it) => { out.push(render(it)); })`): those variables are tainted after the call.
      for (const name of _accumulatorsWrittenByCallback(node, state, callContext)) state = _addPathAliasAware(state, name, callContext);
      if (hoFlow && hoFlow.taintsCallbackParam === 0) {
        // The first arg should be the callback. If it's a plain ident or
        // function-value, the engine's per-callee summary path will pick it
        // up when the callee is independently analyzed. We don't model the
        // callback inline here; instead we record on callContext that the
        // callback was invoked with a tainted first param, so the engine's
        // call-graph pass can re-run the callback with that entry state.
        const cb = (node.args || [])[0];
        if (cb && (cb.kind === 'ident' || cb.kind === 'function-value')) {
          callContext._higherOrderInvocations = callContext._higherOrderInvocations || [];
          callContext._higherOrderInvocations.push({
            // A resolved-by-name callback (`arr.map(processItem)`) and an
            // inline callback (`arr.map(x => ...)`, parser-js.js's
            // exprOf now emits {kind:'function-value', qid}) need different
            // resolution strategies downstream — a bare name looked up via
            // the call graph's byNameInFile index (ambiguous/guessable) vs.
            // an exact qid looked up directly in callGraph.functions. Kept
            // as two fields rather than overloading `callee` with either
            // shape, so the consumer can't accidentally hand a qid to the
            // name-based resolver (or vice versa).
            callee: cb.kind === 'ident' ? cb.name : null,
            calleeQid: cb.kind === 'function-value' ? (cb.qid || null) : null,
            paramIndex: 0,
            taintedParam: true,
            line: node.line,
            via: hoFlow.kind,
          });
        }
      }
      return { state, findings };
    }

    case 'if': {
      // Path-feasibility lite: if the condition is a literal false / unreachable,
      // mark the node so the CFG walker can skip the consequent edge.
      // For now we simply propagate state to both branches — EXCEPT for a
      // recognized guard-predicate condition (SARD_80_F1 W3.2), where the
      // TRUE branch specifically gets a narrowed (un-tainted-on-the-guarded-
      // var) state via `succOverride`; the false branch and any code after
      // an if-with-no-else still see the original, unnarrowed `state`. Per
      // this codebase's established CFG convention (path-feasibility.js),
      // `succ[0]` is the THEN edge and `succ[1+]` are the ELSE/fall-through
      // edge(s).
      const narrowing = _guardNarrowing(node.cond, state, callContext);
      if (narrowing && node.succ && node.succ.length > 0) {
        const narrow = (paths) => paths.reduce((s, p) => removePathAndDescendants(s, p), state);
        const over = new Map();
        if (narrowing.then.length) over.set(node.succ[0], narrow(narrowing.then));
        if (narrowing.else.length) for (const s of node.succ.slice(1)) over.set(s, narrow(narrowing.else));
        // A recognised check narrowed a value in this function: the evidence `returnChecked` asks for (see `_returnChecked`).
        if (over.size) { callContext._narrowed = true; return { state, findings, succOverride: over }; }
      }
      return { state, findings };
    }

    case 'return': {
      // Taint-engine PRD P1: `return sink(x)` was invisible — this only ever
      // asked whether the returned value is TAINTED (for interprocedural
      // callers, below), never whether the call expression itself is a sink.
      // JS is accidentally immune (Babel emits a redundant standalone 'call'
      // node for every CallExpression, including ones nested in a return
      // argument, so case 'call' above already caught it there). Every
      // hand-rolled parser does not do that, so `return
      // File.ReadAllText(path)` — idiomatic ASP.NET Core — was structurally
      // blind. Mirrors case 'call''s sink-check exactly; deliberately does
      // NOT mirror its summary-cache/mutation/higher-order machinery, which
      // is about a callee's OWN internal findings and mutated params — an
      // unrelated concern from whether this return statement's own call
      // expression is directly a sink.
      // Round six: a return the frontend marked `routeReturn` (a Flask `@app.route` view, a Spring `@ResponseBody`
      // String handler) is the response body. It is checked as a call to the synthetic `__route_return__` sink,
      // whose catalog entries carry `htmlSkeleton`, so only returned text that carries markup is read as HTML. A
      // Flask `(body, status)` tuple contributes its body.
      if (node.routeReturn && node.value) {
        const body = node.value.kind === 'array' && Array.isArray(node.value.elements) ? node.value.elements[0] : node.value;
        if (body) {
          const { cat, argTaints } = _matchCallCatalog('__route_return__', [body], state, callContext);
          findings.push(..._sinkFindingsForCall('__route_return__', [body], cat, argTaints, state, callContext, node.line).findings);
        }
      }
      if (node.value && (node.value.kind === 'call' || node.value.kind === 'member')) findings.push(..._chainSinkFindings(node.value, state, callContext, node.line));
      if (node.value && node.value.kind === 'array' && !_isJsFile(_currentFile) && !_isHsFile(_currentFile)) findings.push(..._nestedSinkFindings([node.value], state, callContext, node.line));
      if (node.value && node.value.kind === 'call') {
        const { cat, argTaints } = _matchCallCatalog(node.value.callee, node.value.args, state, callContext);
        const _at = _sinkLine(node.value, node.line);
        findings.push(..._sinkFindingsForCall(
          node.value.callee, node.value.args, cat, argTaints, state, callContext, _at, node.value.kwargs).findings);
        findings.push(..._nestedSinkFindings(node.value.args, state, callContext, _at));
      } else if (node.value && node.value.kind === 'union' && /\.(?:hs|lhs)$/i.test(_currentFile || '')) {
        // Haskell: `if c then A else B` and guards return a union of the branch ACTIONS, each of which
        // runs when its branch is taken, so every branch call is a sink site in its own right. (Scoped
        // to Haskell: other IRs lower conditional expressions differently and are unchanged.)
        const leaves = [];
        const walk = (v, d) => { if (!v || d > 40) return; if (v.kind === 'union') (v.branches || []).forEach((b) => walk(b, d + 1)); else if (v.kind === 'call') leaves.push(v); };
        walk(node.value, 0);
        for (const c of leaves) {
          const { cat, argTaints } = _matchCallCatalog(c.callee, c.args, state, callContext);
          findings.push(..._sinkFindingsForCall(c.callee, c.args, cat, argTaints, state, callContext, c.line || node.line, c.kwargs).findings);
          findings.push(..._nestedSinkFindings(c.args, state, callContext, c.line || node.line));
        }
      }
      if (node.value) {
        callContext._retSeen = true;
        // one return that is not a constant makes `returnConstant` false for good (see _returnConstant)
        if (!_closedExpr(node.value, callContext)) callContext._retOpen = true;
      }
      if (exprTaint(node.value, state, callContext)) {
        callContext._returnTainted = true;
        // Every tainted value this function returns is a URL whose host the code fixed: one return that is not makes it false for good.
        callContext._retHostFixed = callContext._retHostFixed !== false && _hostFixedValue(node.value, state, callContext);
        callContext._retOpOnly = callContext._retOpOnly !== false && _operatorOnlyValue(node.value, state, callContext);
        // `return base() + path`: an operator-set base followed by one name and nothing else. Whether the result is host-fixed is
        // then the caller's argument's question (see _callReturnsHostFixed). Every tainted return must have this shape with the same name.
        if (callContext._retOpPrefixIdent !== false) {
          const nm = _operatorPrefixThenIdent(node.value, state, callContext);
          callContext._retOpPrefixIdent = nm && (callContext._retOpPrefixIdent === undefined || callContext._retOpPrefixIdent === nm) ? nm : false;
        }
        // Where the returned taint began, for the caller that will name this function's return as a source (`from`, below).
        const rs = _originsOfExpr(node.value, state, callContext);
        if (rs.length) {
          const keep = (callContext._returnSources ||= []);
          for (const r of rs) if (keep.length < 8 && !keep.some((k) => k.sourceId === r.sourceId && k.line === r.line)) keep.push(r);
        }
        // Field-sensitive return: a returned RECORD whose fields differ in taint hands each field its own taint to the caller (hledger-web's
        // `getViewData` returns the request's query values beside the operator's journal path; the caller reads `j` and `q` as members). The
        // map is kept only when every field is named and at least one is clean; a whole-tainted return, a spread, or two returns that disagree
        // about the shape fall back to the one bit `returnTainted` has always been.
        const fields = _returnFieldTaint(node.value, state, callContext);
        if (fields && callContext._returnFields !== null) {
          const prev = callContext._returnFields;
          if (!prev) callContext._returnFields = fields;
          else { for (const [k, v] of Object.entries(fields)) { if (!prev[k]) prev[k] = v; else if (v.tainted) { prev[k].tainted = true; prev[k].sources = [...(prev[k].sources || []), ...(v.sources || [])].slice(0, 4); } } }
        } else {
          callContext._returnFields = null;   // a whole-tainted return: the record is one value to its callers
        }
      }
      return { state, findings };
    }

    case 'throw': {
      // Thrown values don't taint subsequent code in the same fn — exit.
      return { state, findings };
    }

    default:
      return { state, findings };
  }
}

// R14(a): annotation-derived taint is a function-invariant fact — identical
// for every call to this qid — so it is unioned into the per-call-site entry
// state, never into the SummaryCache key (that stays exactly what the caller
// supplied). Returns the ORIGINAL Set unchanged when there's nothing to add,
// so callers that never touch annotation-shaped params pay zero extra cost.
// Haskell: a sink whose tainted argument IS a call to another sink of the same CWE on the same line is one flaw reported twice
// (`readCreateProcess (shell cmd)`: `shell` builds the command, `readCreateProcess` runs it). The INNER sink is kept, because it is
// where the tainted text enters the command; the outer one is recorded on it, never dropped silently. Only a nested pair collapses:
// two independent sinks on one line (`if b then f (clean x) else f x`) have different arguments and stay two findings, so a
// discharged sink still cannot absorb its unprotected sibling.
function _collapseNestedHsSinks(all) {
  const base = (c) => String(c && typeof c === 'object' ? (c.name || c.text || '') : (c ?? '')).split('.').pop();
  for (let i = all.length - 1; i >= 0; i--) {
    const f = all[i];
    if (f._argCallee === undefined || !/\.(?:hs|lhs)$/i.test(f.file || '')) continue;
    const want = base(f._argCallee);
    const inner = want && all.find((g) => g !== f && g.file === f.file && g.line === f.line && g.cwe === f.cwe && g.callee !== undefined && base(g.callee) === want);
    if (!inner) continue;
    inner.dedupedVulns = [...new Set([...(inner.dedupedVulns || []), f.vuln])];
    inner.alsoSink = [...new Set([...(inner.alsoSink || []), base(f.callee)])];
    all.splice(i, 1);
  }
  for (const f of all) if (f._argCallee !== undefined) delete f._argCallee;
}

// Short stable fingerprint of an argument expression (ignores line numbers and IR bookkeeping).
function _siteKey(expr) {
  let h = 5381;
  const str = JSON.stringify(expr, (k, v) => (k === 'line' || k === 'hs' ? undefined : v)) || '';
  for (let i = 0; i < str.length; i++) h = ((h << 5) + h + str.charCodeAt(i)) >>> 0;
  return h.toString(16);
}

// E2-04: framework propagation through a shared request object. In Express/Koa/Connect style apps a middleware writes `req.user = ...` and
// a later handler reads `req.user`; the engine analyses each function alone, so the handler never saw the write. Here every function whose first
// parameter is a request (`req`/`request`/`ctx`) and which ASSIGNS to a field of it is analysed once with nothing tainted; the fields that end up
// tainted are remembered per file and seeded into the entry state of the other request-taking functions of the SAME file. Same-file only, and
// only for fields some function assigns, so `req.other` stays clean. Cross-file middleware chains need a router model and are out of scope.
const _REQ_PARAM = /^(?:req|request|ctx)$/;
let _requestFieldSeeds = new Map(); // file -> Set<'field' | 'a.b'>
// Haskell module-level cells (`$cell:<qid>`, haskell-ir.js lowerCellOp): a cell that any function wrote with tainted data is tainted at the
// entry of every Haskell function from then on (flow-insensitive, project-wide, like a global). Filled while the fixed-point pre-pass walks
// the writers; a change re-runs the pass so the readers see it.
let _cellSeeds = new Set();
function _buildRequestFieldSeeds(fnList, callGraph, opts, deadlineMs) {
  _requestFieldSeeds = new Map();
  _cellSeeds = new Set();
  for (const fn of fnList) {
    if (!fn || !Array.isArray(fn.params) || !_REQ_PARAM.test(fn.params[0] || '') || !fn.cfg || !fn.cfg.nodes) continue;
    const p0 = fn.params[0];
    const targets = new Set();
    for (const n of Object.values(fn.cfg.nodes)) if (n && n.kind === 'assign' && typeof n.target === 'string' && n.target.startsWith(`${p0}.`)) targets.add(n.target);
    if (!targets.size) continue;
    const ctx = { _findings: [], _taintSources: [], _returnTainted: false, _stack: new Set(), deadlineMs, _summaryCache: new SummaryCache(), _callGraph: callGraph, _mutatedParamsOut: new Set(), _currentFnQid: fn.qid, _cha: opts && opts._cha, _pointsTo: opts && opts._pointsTo };
    let exit = null;
    try { analyzeFunction(fn, _unionAnnotationTaint(fn, new Set()), ctx); exit = ctx._exitState; } catch { exit = null; }
    if (!exit) continue;
    for (const t of targets) {
      // the target itself (or a prefix of it) tainted seeds the target; otherwise each tainted path below it is seeded, so a literal
      // `req.ctx = { cmd: tainted, safe: 'ls' }` seeds `ctx.cmd` and leaves `ctx.safe` clean
      const paths = isCoveredBy(exit, t) ? [t] : [...exit].filter((q) => typeof q === 'string' && q.startsWith(`${t}.`));
      for (const q of paths) {
        if (!_requestFieldSeeds.has(fn.file)) _requestFieldSeeds.set(fn.file, new Set());
        _requestFieldSeeds.get(fn.file).add(q.slice(p0.length + 1));
      }
    }
  }
}

function _unionAnnotationTaint(fn, entrySet) {
  if (_cellSeeds.size && /\.l?hs$/i.test(fn.file || '')) entrySet = new Set([...entrySet, ..._cellSeeds]);
  const seeds = _requestFieldSeeds.get(fn.file);
  if (seeds && seeds.size && Array.isArray(fn.params) && _REQ_PARAM.test(fn.params[0] || '')) {
    entrySet = new Set([...entrySet, ...[...seeds].map((f) => `${fn.params[0]}.${f}`)]);
  }
  // DAG-08: access paths seeded by a bound boundary contract (lineage/boundary-contract.js). Absent unless a contract bound to this function.
  if (Array.isArray(fn.boundarySeeds) && fn.boundarySeeds.length) entrySet = new Set([...entrySet, ...fn.boundarySeeds]);
  if (!fn.paramAnnotations || !fn.paramAnnotations.length) return entrySet;
  const extra = matchAnnotationParams(fn.paramAnnotations, fn.file);
  if (!extra.size) return entrySet;
  return new Set([...entrySet, ...extra]);
}

// Worklist traversal of one function's CFG with a given entry-taint-state.
// Returns the merged exit state + the union of findings on every path + the
// taint sources observed (for evidence trails).
//
// Premortem 2R4.4 / 2R-9: also honors callContext.deadlineMs by checking
// every 100 iterations. A pathological CFG (large generated file with dense
// control flow) can otherwise hold past the global timeout.
function analyzeFunction(fn, entryState, callContext) {
  const nodes = fn.cfg.nodes;
  // R2 (PRD §5): set the call-string caller context to THIS function while its
  // worklist computes callee summaries (so a callee is keyed by its caller).
  // No-op for the key unless AGENTIC_SECURITY_KCFA_CALLSTRING=1. Restored below.
  const _prevCallerCtx = (callContext && callContext._summaryCache && callContext._summaryCache.setCallerContext)
    ? callContext._summaryCache.setCallerContext(fn.qid) : undefined;
  // SARD_80_F1 W4.C21/C22 — `_currentFile` (module-level, set just below) was
  // never saved/restored around a NESTED analyzeFunction call the way
  // `_prevCallerCtx` already is on the line above. A cross-FILE call site
  // (e.g. Bad() in file A calling a summary-computed callee in file B)
  // recurses into analyzeFunction(calleeFn, ..., inner) to compute the
  // callee's summary — that inner call sets `_currentFile = calleeFn.file`
  // (file B) and, until this fix, never set it back, so every subsequent
  // catalog lookup (`matchSinkOrSanitizer`/`matchSource`/`classOfVar`) in
  // the OUTER function's own remaining CFG nodes ran against the WRONG
  // file's language scoping for the rest of that outer function's walk.
  // Confirmed via a same-file-vs-cross-file A/B reproduction of a real
  // corpus false positive (see W4.C20/C21/C22) that isolated this leak as
  // one of two compounding defects. Saving/restoring here — the exact
  // pattern `_prevCallerCtx` already uses — makes `_currentFile` correctly
  // scoped to this function's own analysis regardless of what any callee's
  // nested summary computation does to it in between.
  const _prevFile = _currentFile;
  const work = [];
  const inStates = new Map();
  const outStates = new Map();
  inStates.set(fn.cfg.entry, new Set(entryState));
  work.push(fn.cfg.entry);
  _currentFile = fn.file || null;
  // The function being walked, for the per-function facts (_regexNamesByFn): a callee analysed for its summary gets a fresh context
  // without it, so it is set here for every walk and restored with the file below.
  const _prevFnQid = callContext ? callContext._currentFnQid : undefined;
  const _prevConstVars = callContext ? callContext._constVars : undefined;
  const _prevDictItems = callContext ? callContext._dictItems : undefined;
  if (callContext) { callContext._constVars = new Set(); callContext._dictItems = new Map(); }
  if (callContext && typeof fn.qid === 'string') callContext._currentFnQid = fn.qid;
  // v0.70 #2 — points-to context for the step() transfer. Setting it here
  // (instead of plumbing through step's signature) keeps the worklist loop
  // unchanged and lets `step` consult `aliasesForVar` when callContext._pointsTo
  // is present.
  if (callContext) callContext._currentFnQid = fn.qid;
  // A parameter the language front end marked as an input source (a request value handed to a handler, a caller-supplied text) has an
  // origin like any other source read: record it, so the evidence chain of a finding that rests on it names where the value came from.
  if (callContext && Array.isArray(callContext._taintSources) && Array.isArray(fn.paramAnnotations) && fn.paramAnnotations.length) {
    for (const r of matchAnnotationParamSources(fn.paramAnnotations, fn.file)) {
      if (!callContext._taintSources.some((x) => x.varName === r.name && x.sourceId === r.id)) callContext._taintSources.push({ varName: r.name, sourceId: r.id, sourceLabel: r.label, provenance: r.provenance, line: fn.line || 0, file: fn.file || null, annotation: true, fnQid: fn.qid, paramName: r.name });
    }
  }
  const deadlineMs = (callContext && typeof callContext.deadlineMs === 'number') ? callContext.deadlineMs : Infinity;
  const visited = 0;
  let iterations = 0;
  const ITER_BUDGET = 5000;
  // A walk that throws never reaches the decrement at the end, and one cut short by a budget or the deadline sets `_walkCut`: either way
  // `returnConstant` (`_returnConstant`) is not claimed for a function whose returns were not all seen.
  if (callContext) callContext._walkOpen = (callContext._walkOpen || 0) + 1;

  while (work.length) {
    if (++iterations > ITER_BUDGET) { if (callContext) callContext._walkCut = true; break; }
    // Check the global deadline every 100 iterations — Date.now() is cheap
    // but not free; this keeps overhead negligible on small functions.
    if ((iterations & 0x7f) === 0 && _now() > deadlineMs) { _noteIncomplete('deadline', `${fn.qid} worklist`); if (callContext) callContext._walkCut = true; break; }
    const nid = work.shift();
    const node = nodes[nid];
    if (!node) continue;
    const incoming = inStates.get(nid) || new Set();
    const { state: out, findings, succOverride } = step(node, incoming, callContext);
    // SARD_80_F1 W4.C21/C22: stamp the file THIS finding actually belongs to
    // (fn's own file) at the moment of discovery — see `_collectFindings`'s
    // header comment for why this matters. `step()`/`_sinkFindingsForCall`
    // never set `file` themselves (only `line`), so every finding reaching
    // this line was, until now, implicitly reattributed later to whichever
    // function `_collectFindings` happened to be called with — correct only
    // when that's the SAME function, which a cross-file interprocedural
    // merge (`_mergeSummaryFindings`) is specifically the case where it is
    // NOT.
    callContext._findings.push(...findings.map(f => ({ ...f, _funcQid: fn.qid, file: f.file || fn.file })));
    const prevOut = outStates.get(nid);
    const merged = mergeStates(prevOut, out);
    if (!prevOut || !stateEq(prevOut, merged)) {
      outStates.set(nid, merged);
      for (const s of (node.succ || [])) {
        // SARD_80_F1 W3.2 — guard-predicate narrowing (case 'if' above): a
        // specific successor edge (the guard's TRUE branch) can carry a
        // NARROWER state than every other edge out of this node. `out` (not
        // `merged`) is what `succOverride` was derived from, and `out` is a
        // pure function of `incoming`, so gating this on `merged`'s own
        // convergence check above is sound — an unchanged `merged` means an
        // unchanged `incoming` means an unchanged override too.
        const edgeState = (succOverride && succOverride.has(s)) ? succOverride.get(s) : merged;
        const succIn = inStates.get(s);
        const newIn = mergeStates(succIn, edgeState);
        if (!succIn || !stateEq(succIn, newIn)) {
          inStates.set(s, newIn);
          work.push(s);
        }
      }
    }
  }

  // R4 (PRD §5) — implicit / control-dependence flow. OPT-IN (default OFF, see
  // isImplicitFlowEnabled). Post-pass over the converged CFG: a sink reached
  // INSIDE a tainted-condition branch can leak information even when its
  // argument is constant or only implicitly tainted (a var assigned in that
  // branch). Findings carry implicit:true + capped confidence.
  if (isImplicitFlowEnabled() && fn.cfg) {
    try {
      const union = new Set();
      for (const s of inStates.values()) for (const p of s) union.add(p);
      const ictx = buildImplicitContext(fn.cfg, (expr) => exprTaint(expr, union, callContext));
      // Mark vars assigned inside a tainted branch as implicit-tainted.
      let implicitState = new Set();
      for (const [nid, ctx] of ictx) {
        const t = implicitAssignTarget(nodes[nid], ctx);
        if (t) implicitState = markImplicitTaint(implicitState, t);
      }
      // Stage 6 correctness audit: these are two genuinely different gates,
      // previously conflated into one loop over `ictx`. `allConst` is a
      // leak from the SINK CALL'S OWN EXECUTION revealing the branch was
      // taken — that requires the call itself to be genuinely inside the
      // tainted branch (now correctly dominance-scoped by
      // buildImplicitContext, see its header). `argRefsImplicit` is a leak
      // from a VARIABLE that was implicit-tainted earlier — once a var is
      // marked, its taint is a normal fact about the var, not about where
      // it's later read; requiring the READ site to also be lexically
      // inside a branch would miss the canonical
      // `if (tainted) { p = x; } eval(p)` pattern the moment `eval(p)` is
      // (correctly) recognized as being outside the branch.
      const reportedNids = new Set();
      const reportImplicit = (nid, node, sink, conditionLabel) => {
        if (reportedNids.has(nid)) return;
        reportedNids.add(nid);
        callContext._findings.push({
          ...createImplicitFinding(node, conditionLabel),
          _funcQid: fn.qid, sinkId: sink.id, file: fn.file,
          cwe: (sink.vuln && sink.vuln.cwe) || 'CWE-200',
        });
      };
      // Pass 1 — constant-arg sink calls genuinely inside a tainted branch.
      for (const [nid, ctx] of ictx) {
        const node = nodes[nid];
        if (!node || node.kind !== 'call') continue;
        const cat = matchSinkOrSanitizer(node.callee, _currentFile, _receiverTypeFor(node.callee, callContext));
        const sink = cat && cat.find((e) => e.kind === 'sink');
        if (!sink) continue;
        const inS = inStates.get(nid) || new Set();
        if ((node.args || []).some((a) => exprTaint(a, inS, callContext))) continue;
        const allConst = (node.args || []).length > 0 && (node.args || []).every((a) => a && a.kind === 'literal');
        if (allConst) reportImplicit(nid, node, sink, ctx.conditionLabel);
      }
      // Pass 2 — any sink call anywhere in the function whose argument
      // reads an implicit-tainted variable, regardless of whether the
      // call site itself is inside a branch.
      if (implicitState.size) {
        for (const [nid, node] of Object.entries(nodes)) {
          if (!node || node.kind !== 'call') continue;
          const cat = matchSinkOrSanitizer(node.callee, _currentFile, _receiverTypeFor(node.callee, callContext));
          const sink = cat && cat.find((e) => e.kind === 'sink');
          if (!sink) continue;
          const inS = inStates.get(nid) || new Set();
          if ((node.args || []).some((a) => exprTaint(a, inS, callContext))) continue;
          const argRefsImplicit = (node.args || []).some((a) => {
            const ap = accessPathOf(a); return ap && isCoveredBy(implicitState, `implicit:${ap}`);
          });
          if (argRefsImplicit) reportImplicit(nid, node, sink, ictx.get(nid)?.conditionLabel || null);
        }
      }
    } catch { /* implicit flow is best-effort + opt-in */ }
  }

  const exit = outStates.get(fn.cfg.exit) || new Set();
  // Real cross-method field taint (SARD_80_F1_SCANNER_PRD.md, Juliet flow
  // variants 45/65-68): the runTaintEngine pre-pass needs the RAW exit state
  // (every tainted access path, not just the ones matching a declared param)
  // to tell whether THIS function's own body genuinely taints a class field —
  // see the pre-pass loop below for why this must be the real exit state, not
  // a guess.
  if (callContext) callContext._exitState = exit;
  // v0.66 — record which params are tainted at function exit so the
  // caller's applyAtCallSite can propagate that mutated taint back. We
  // intersect the exit-state with the function's declared params (only
  // param vars count as "mutated by reference"; locals are caller-invisible).
  if (callContext && Array.isArray(fn.params) && fn.params.length) {
    if (!callContext._mutatedParamsOut) callContext._mutatedParamsOut = new Set();
    for (const p of fn.params) {
      if (isCoveredBy(exit, p)) callContext._mutatedParamsOut.add(p);
    }
  }
  // Next-gen taint capability #3 — treat `this` as an implicit mutable
  // parameter, mirroring the block just above exactly: extract every field
  // name this function's own exit state taints on its receiver (any of the
  // three `this` spellings this codebase's frontends use), so the caller can
  // propagate that mutation onto ITS OWN receiver variable's access path
  // (`bad.data`), not a class-wide bucket. See this file's own header
  // comment above `_thisFieldGetterName` for the full rationale.
  if (callContext) {
    if (!callContext._mutatedThisFieldsOut) callContext._mutatedThisFieldsOut = new Set();
    for (const p of exit) {
      const m = _THIS_FIELD_PREFIX_RE.exec(p);
      if (m) callContext._mutatedThisFieldsOut.add(m[1]);
    }
  }
  // R2: restore the caller context for the enclosing function's analysis.
  if (_prevCallerCtx !== undefined && callContext && callContext._summaryCache && callContext._summaryCache.setCallerContext) {
    callContext._summaryCache.setCallerContext(_prevCallerCtx);
  }
  // W4.C21/C22: restore _currentFile — see the save at this function's start.
  _currentFile = _prevFile; if (callContext) { callContext._currentFnQid = _prevFnQid; callContext._constVars = _prevConstVars; callContext._dictItems = _prevDictItems; callContext._walkOpen -= 1; }
  return exit;
}

function mergeStates(a, b) {
  // P1.1: use access-path-aware union that collapses longer descendants
  // under their shorter-prefix parents.
  return joinAccessSets(a, b);
}
function stateEq(a, b) {
  // P1.1: use access-path-aware set equality (canonicalized).
  return accessSetsEqual(a, b);
}

// ── Top-level entry ─────────────────────────────────────────────────────────
//
// Iterate each function with an EMPTY entry-taint-state. The function's
// internal sources will populate the state as we walk. (Future work: when the
// caller of F passes tainted args, re-analyze F with those params marked.
// The infra for it is in callContext.)
//
// Returns a flat array of findings, each enriched with file/line/etc.
// E2-05: places where the analysis stopped short, reported instead of left silent. Each entry is a reason with a count and one example. A budget
// that runs out used to leave a result that looked complete; now `runTaintEngine`'s return value carries `analysisIncomplete`, and the scan
// reports it as `deepStatus.incomplete`.
let _incomplete = new Map();
// The clock every deadline check reads. `Date.now` in a scan; a test injects `opts.now` so the stop at the deadline can be driven exactly.
let _now = Date.now;
// The functions the main loop analyses when the per-scan function limit applies (COV-02 / P2-4): not "the first N by name", which left the
// choice to the alphabet, but the N closest to the entry points. Seeds are the functions the outside world starts (a framework handler, a
// function with source-annotated parameters, a `main`, a module body), then the functions nothing in the scan calls; the call graph is walked
// breadth first from them, ties broken by qid, so the same input always selects the same set. A function no walk reaches (a cycle nothing
// enters) fills the remainder in qid order. Returns the selected functions in the caller's (qid) order, so the analysis order is unchanged.
export function selectFunctionsByEntryReachability(fnList, callGraph, limit) {
  if (!(limit > 0) || fnList.length <= limit) return { selected: fnList, strategy: 'all' };
  const known = new Set(fnList.map((f) => f.qid));
  const out = new Map(); const hasCaller = new Set();
  for (const e of (callGraph && callGraph.edges) || []) {
    if (!e) continue;
    const callee = typeof e.callee === 'string' ? e.callee : (e.callee && e.callee.qid);
    const caller = typeof e.caller === 'string' ? e.caller : (e.caller && e.caller.qid);
    if (!callee || !caller || !known.has(callee) || !known.has(caller) || callee === caller) continue;
    if (!out.has(caller)) out.set(caller, []);
    out.get(caller).push(callee);
    hasCaller.add(callee);
  }
  const isEntry = (fn) => !!((Array.isArray(fn.paramAnnotations) && fn.paramAnnotations.length) || (fn.hs && fn.hs.entryHandler) || /(?:^|\.)main$|<module>$/.test(String(fn.name || '')));
  const picked = new Set();
  const walk = (seeds) => {
    let frontier = seeds.filter((q) => !picked.has(q)).sort();
    while (frontier.length && picked.size < limit) {
      const next = new Set();
      for (const q of frontier) {
        if (picked.size >= limit) break;
        if (picked.has(q)) continue;
        picked.add(q);
        for (const c of out.get(q) || []) if (!picked.has(c)) next.add(c);
      }
      frontier = [...next].sort();
    }
  };
  walk(fnList.filter(isEntry).map((f) => f.qid));
  walk(fnList.filter((f) => !hasCaller.has(f.qid)).map((f) => f.qid));
  for (const f of fnList) { if (picked.size >= limit) break; picked.add(f.qid); }
  return { selected: fnList.filter((f) => picked.has(f.qid)), strategy: 'entry-point-reachability' };
}
function _noteIncomplete(reason, detail, n = 1) {
  const cur = _incomplete.get(reason);
  if (cur) cur.count += n; else _incomplete.set(reason, { reason, count: n, example: String(detail ?? '').slice(0, 160) });
}
export const INCOMPLETE_REASONS = Object.freeze({
  'summary-budget': 'the interprocedural summary budget ran out; later callees were treated as having no effect',
  'deadline': 'the deep-analysis time budget ran out before every function was analysed',
  'function-limit': 'more functions than the per-scan function limit; the rest were not analysed',
  'higher-order-limit': 'more callback invocations than the per-function limit; the rest were not analysed',
  'analysis-error': 'the analysis of a function threw and its result was discarded',
  // DAG-07 R07.3
  'context-cap-fallback': 'a call under a tainted argument shape was answered with the empty-entry summary because the per-function context cap was reached',
  'recursion-nonconverged': 'a recursive summary was still changing when its refinement rounds ran out',
  'incremental-empty-entry-reuse': 'a summary restored from a previous scan stood in for a tainted call context',
});

// Sink call sites the engine examined and found CLEAN (a catalog sink matched, its argument carried no taint), keyed `file:line:cwe`.
// Read by the scan assembly to drop a pattern-layer finding of the same class at the same site: the deeper layer answered there.
let _cleanSinkSites = new Set();
export function cleanSinkSites() { return _cleanSinkSites; }

export function runTaintEngine(perFileIR, callGraph, opts = {}) {
  _incomplete = new Map();
  _cleanSinkSites = new Set();
  _now = typeof opts.now === 'function' ? opts.now : Date.now;
  const _startedAt = _now();
  _libraryPolicy = libraryMode() === 'narrow' ? createLibraryPolicy({ fileContents: opts.fileContents || null, manifestContents: opts.manifestContents || null }) : null;
  const all = [];
  const seen = new Set();
  const fnLimit = opts.fnLimit || 5000;
  const deadlineMs = typeof opts.deadlineMs === 'number' ? opts.deadlineMs : Infinity;
  let n = 0;
  // Live progress for this engine's dominant per-function loop (below,
  // bounded by fnLimit) — the longest-running phase of a deep scan on any
  // real-sized project. Additive/opt-in: with no `opts.onProgress`, nothing
  // here runs and every existing caller is byte-identical to before this
  // existed. Only the pre-passes above (fixed-point empty-entry pre-pass,
  // class-field cross-taint pass, k=2 pass) are NOT instrumented — they run
  // before `fnList.length` is known to be the final total below, and adding
  // per-iteration reporting to all four loops was judged disproportionate
  // risk to this engine's own worklist for the UX gain; the operator sees
  // the phase-start message the caller prints before this function is ever
  // invoked, then live per-function progress once this loop begins.
  const onProgress = typeof opts.onProgress === 'function' ? opts.onProgress : null;
  // The passes before the main loop, reported through a SEPARATE optional hook (opts.onStage: { step, current, total }) so the
  // contract of onProgress above (one call per function of the main loop, nothing else) stays as it was. On a large project the
  // summary rounds take as long as the main loop, and a status line that says "starting" for all of them reads as a hang.
  const _onStage = typeof opts.onStage === 'function' ? opts.onStage : null;
  const _stage = (step, current = 0, total = 0) => { if (_onStage) { try { _onStage({ step, current, total }); } catch { /* a status line never fails the analysis */ } } };

  // Premortem #7: instantiate the k=1 SummaryCache and seed it with each
  // function's empty-entry-state summary (returnTainted bit). The cache is
  // available to call sites through callContext so the worklist can ask
  // "does callee F return tainted under this entry state?" before
  // conservatively assuming it doesn't. This wires the cache that was
  // exported-but-unused for several releases.
  //
  // v0.69 — opts.summaryCache lets the caller (runDeepAnalysis with
  // incremental mode) hand in a pre-seeded cache from persisted state.
  const summaryCache = opts.summaryCache || new SummaryCache();
  // DAG-05: cross-scan reuse. `_replay` (incremental-replay.js) records what each function
  // contributed and, for a function the dependency plan proved clean, replays it.
  const _replay = opts._replay || null;

  // Deterministic ordering (Sentinel-parity §9.2): sort functions by qid so
  // cache-cold runs produce the same finding sequence run-over-run.
  const fnList = [...callGraph.functions.values()].sort((a, b) =>
    a.qid < b.qid ? -1 : a.qid > b.qid ? 1 : 0
  );
  _buildRegexNames(fnList);
  // Which functions the main loop analyses: all of them, or under the function limit the ones nearest the entry points.
  const _selection = selectFunctionsByEntryReachability(fnList, callGraph, fnLimit);
  const mainList = _selection.selected;
  if (_replay) _replay.setMainLoop(new Set(mainList.map((f) => f.qid))); // DAG-05
  _buildRequestFieldSeeds(fnList, callGraph, opts, deadlineMs);
  // The function limit used to be reported as an info FINDING with a pseudo-file. A scanner diagnostic is not a finding (it has no line, no
  // weakness and nothing to fix in the code), so it is now the `function-limit` entry of `analysisIncomplete` plus the budget record below,
  // which the scan publishes in the coverage block: how many functions were eligible, how many were analysed, and how they were chosen.
  // Pre-pass + fixed-point: compute empty-entry-state summaries for every
  // function, then re-run the pre-pass until the summary cache stabilizes
  // (capped at MAX_FP_ITERS so recursion and chains converge without
  // unbounded blowup). v0.66 — the inner ctx now records mutatedParams
  // via _mutatedParamsOut so cross-function param mutation propagates.
  const MAX_FP_ITERS = 3;
  let _fpConverged = false; // DAG-05: did the pre-pass reach a fixed point within MAX_FP_ITERS
  // qid -> this function's own exit-state (every tainted access path at
  // return, from the LAST pre-pass iteration only — see the class-field
  // cross-taint pass below for why this must be a real, already-observed
  // exit state rather than a re-derived guess).
  const exitStateByQid = new Map();
  for (let it = 0; it < MAX_FP_ITERS; it++) {
    if (_now() > deadlineMs) break;
    // Tracks whether this iteration actually changed any cached summary's
    // VALUE — the correct convergence signal (see below). Reset each
    // iteration; if nothing changed, the fixed point has been reached and
    // further iterations would recompute byte-identical results.
    let changedThisIter = false;
    const cellSeedsBefore = _cellSeeds.size;
    let _fpN = 0;
    for (const fn of fnList) {
      if (_now() > deadlineMs) break;
      _stage(`Function summaries, round ${it + 1}`, ++_fpN, fnList.length);
      // DAG-05 begin: a function proved clean is not re-walked; its recorded exit state and findings stand in.
      if (_replay && _replay.canSkip(fn.qid)) {
        exitStateByQid.set(fn.qid, _replay.exitState(fn.qid));
        if (it === 0) _replayFindings(fn.qid);
        continue;
      }
      // DAG-05 end
      const entry = new Set();
      const key = fn.qid + '::empty';
      const existing = summaryCache.get(fn.qid, entry);
      // On re-iterations, recompute even if cached so refined summaries
      // (from now-known callee summaries) can lift returnTainted/mutated.
      const ctx = {
        _findings: [], _taintSources: [], _returnTainted: false,
        _stack: new Set(), deadlineMs,
        _summaryCache: summaryCache, _callGraph: callGraph,
        _mutatedParamsOut: new Set(),
        _currentFnQid: fn.qid,
        _cha: opts._cha,
        _pointsTo: opts._pointsTo,
      };
      try { analyzeFunction(fn, _unionAnnotationTaint(fn, entry), ctx); } catch {}
      // Report real findings discovered by this probe rather than letting
      // them die with `ctx` — see _collectFindings's header comment. Safe to
      // call every iteration and again from the main loop below: dedup is by
      // (sinkId, file, line), so re-discovering the same empty-entry finding
      // multiple times collapses to one reported finding, never a duplicate.
      _collectFindings(fn, ctx._findings);
      exitStateByQid.set(fn.qid, ctx._exitState || new Set());
      const next = {
        returnTainted: !!ctx._returnTainted, returnHostFixed: ctx._retHostFixed === true, returnOperatorOnly: ctx._retOpOnly === true, returnOpPrefixIdent: typeof ctx._retOpPrefixIdent === 'string' ? ctx._retOpPrefixIdent : null, returnChecked: _returnChecked(ctx), returnConstant: _returnConstant(ctx, fn),
      returnFields: ctx._returnFields || null,
        returnSources: ctx._returnSources || [],
        mutatedParams: ctx._mutatedParamsOut || new Set(),
        mutatedThisFields: ctx._mutatedThisFieldsOut || new Set(),
        taintedGlobals: new Set(),
        findings: [],
      };
      // Membership-aware, not size-only — two summaries with the same
      // mutatedParams CARDINALITY but different MEMBERS (e.g. {'a'} vs
      // {'b'}) were treated as unchanged, so a real refinement across
      // iterations (a callee's mutated-field identity settling once its own
      // callees' summaries became known) was silently never written to the
      // cache. Same bug class as summaries.js's _summaryEq, fixed alongside
      // it. Reuses the same access-path-aware setsEqual already imported
      // for taint-state comparison elsewhere in this file (mutatedParams
      // entries are access paths too, e.g. '_this_.field').
      if (!existing
          || existing.returnTainted !== next.returnTainted
          || !accessSetsEqual(existing.mutatedParams, next.mutatedParams)) {
        summaryCache.set(fn.qid, entry, next);
        changedThisIter = true;
      }
    }
    // NOT `summaryCache.size() === prevCacheSize` (the pre-fix check): every
    // function gets a cache key on iteration 0 (`!existing` is true for all
    // of them), so `.size()` — a KEY COUNT — jumps from 0 to N once and then
    // never changes again, since overwriting an existing Map key never
    // changes `.size`. That made the loop `break` after iteration 1
    // regardless of whether iteration 1 itself found real refinements to
    // write, silently delivering 2 rounds of fixed-point refinement instead
    // of the MAX_FP_ITERS=3 this code and dataflow/CLAUDE.md both promise.
    // `changedThisIter` tracks actual value changes instead.
    if (_cellSeeds.size !== cellSeedsBefore) changedThisIter = true;   // a newly tainted Haskell cell changes every reader's entry state
    if (!changedThisIter) { _fpConverged = true; break; }
  }
  // DAG-05 begin
  if (_replay) { _replay.recordExitStates(exitStateByQid); _replay.noteConverged(_fpConverged); }
  // DAG-05 end
  // The pre-pass summaries are an under-approximation when the rounds ran out while a summary was still changing: say so rather than
  // let the result read as complete (a deadline already records its own reason).
  if (!_fpConverged && _now() <= deadlineMs) _noteIncomplete('prepass-nonconverged', `still changing after ${MAX_FP_ITERS} rounds`);
  // Class-field cross-taint pass (SARD_80_F1_SCANNER_PRD.md — Juliet flow
  // variants 45/65-68: a method writes a tainted value to a static or
  // instance field and a SIBLING method of the same class reads it into a
  // sink). The mechanism this replaced kept only the JS/Babel `_this_.field`
  // mutated-PARAM shape — but `_mutatedParamsOut` (above) only ever
  // intersects a function's own EXIT state against its declared PARAMS, and
  // a field is never a param, so that map was permanently empty for every
  // hand-rolled parser (C#, Java, PHP, Go, Ruby, Kotlin) — confirmed by
  // direct probing, not assumed: none of `sf = data;`, `this.inst = data;`
  // ever populated it, for any language.
  //
  // Real fix: `callContext._exitState` (stamped just above) is EVERY tainted
  // access path at a function's exit, not just the ones matching a param
  // name. Cross-reference it against the class's DECLARED FIELD NAMES (from
  // `ir.classes[].fields`, via `buildClassHierarchy` — only populated by a
  // parser that emits it; classes with no field list simply contribute
  // nothing here, which is a missed opportunity, never a wrong edge) to ask
  // "did this method's own body, taken alone, genuinely taint one of its
  // class's fields?" — a REAL, observed fact from the empty-entry pre-pass
  // above, not a guess. Both the bare form (`sf`) and the `this.`-qualified
  // form (`this.inst`, `_this_.inst`) are checked, since different parsers
  // lower a field write differently.
  const cha = opts._cha;
  const classTaintedFields = new Map(); // className -> Set(bareFieldName)
  // SARD_80_F1 W5.48 — per-WRITER record alongside the per-class union just
  // above: className -> field -> Set(qid of a method whose OWN exit state
  // taints this field). `classTaintedFields` only ever answers "is this
  // field EVER tainted somewhere in the class" (unioned across every
  // method), which is what made the cross-class pass below seed a reader
  // like `goodG2BSink()` as tainted even though its own real caller chain
  // (`goodG2B()`) only ever writes this field a LITERAL — Juliet's Flow
  // Variant 65-68 idiom (`_68a`/`_68b`) has bad()/goodG2B()/goodB2G() each
  // write the SAME static field then immediately call their OWN uniquely-
  // named sink (badSink/goodG2BSink/goodB2GSink), so "ever tainted
  // anywhere in the class" is true (via bad()) but says nothing about
  // which SPECIFIC caller reaches a SPECIFIC reader. This map lets the
  // cross-class pass ask the narrower, call-string-sensitive question
  // instead: "is EVERY discoverable direct caller of this reader a
  // confirmed NON-tainting writer of this field" — see its own use site.
  const fieldWriterQids = new Map();
  _stage('Class fields');
  if (cha && cha.methodOwners && cha.classes) {
    for (const fn of fnList) {
      if (_now() > deadlineMs) break;
      const className = cha.methodOwners.get(fn.qid);
      if (!className) continue;
      const cls = cha.classes.get(className);
      const declaredFields = cls && cls.fields;
      if (!declaredFields || !declaredFields.size) continue;
      const exitState = exitStateByQid.get(fn.qid);
      if (!exitState || !exitState.size) continue;
      for (const field of declaredFields) {
        // SARD_80_F1 W5.10 — PHP's own `$this` reference keeps its `$`
        // sigil in every access path (`$this.field`, never bare `this.` —
        // parser-php.js's own `->`-to-`.` normalization, W5.9), a fourth
        // spelling alongside JS's `_this_.`/C#'s and Java's bare `this.`.
        //
        // SARD_80_F1 W5.17 — `isCoveredBy` deliberately never propagates UP
        // (its own doc: `set={"x.y.z"}` does NOT cover "x.y"), which is
        // correct for ordinary field reads but wrong here: an ARRAY-INDEXED
        // field write (`$this->input[1] = $_GET[...]`) taints the access
        // path `this.input.1`, not the bare `this.input`/`input` this loop
        // queries — so a getter method returning `$this->input[1]` (the
        // PHP-Vuln-test-suite-generator's own "object/Array" input-
        // indirection sample, confirmed via direct reproduction, not corpus
        // access) was invisible to this whole class-field pass, while the
        // scalar-field form one line below (`$this->input = $_GET[...]`)
        // already worked. `pathIsCoveredByPrefix(entry, field)` checks the
        // OPPOSITE direction — does `entry` sit AT OR BELOW `field` — which
        // is exactly "did the constructor taint SOME sub-path of this
        // field", independent of which specific index or nesting depth.
        const hasTaintedSubpath = (prefix) => { for (const p of exitState) { if (pathIsCoveredByPrefix(p, prefix)) return true; } return false; };
        if (isCoveredBy(exitState, field) || isCoveredBy(exitState, `this.${field}`) || isCoveredBy(exitState, `_this_.${field}`) || isCoveredBy(exitState, `$this.${field}`)
            || hasTaintedSubpath(field) || hasTaintedSubpath(`this.${field}`) || hasTaintedSubpath(`_this_.${field}`) || hasTaintedSubpath(`$this.${field}`)) {
          if (!classTaintedFields.has(className)) classTaintedFields.set(className, new Set());
          classTaintedFields.get(className).add(field);
          if (!fieldWriterQids.has(className)) fieldWriterQids.set(className, new Map());
          const fw = fieldWriterQids.get(className);
          if (!fw.has(field)) fw.set(field, new Set());
          fw.get(field).add(fn.qid);
        }
      }
    }
  }
  // SARD_80_F1 W5.50 — same reverse-call-graph lookup the cross-class pass
  // below uses (`callGraph.callersOf`, already built once by `buildCallGraph`
  // — see that pass's own header comment for why this reads the existing
  // index rather than re-deriving one), hoisted up so the SAME-class pass
  // immediately below can ALSO apply call-string precision. This pass had
  // the IDENTICAL over-approximation `classTaintedFields`'s own header
  // comment describes for the cross-class case — a sibling method reached
  // ONLY via a confirmed non-tainting writer was still blanket-seeded as
  // tainted, just scoped to siblings of the SAME class instead of a
  // different one. Genuinely a rarer shape here (per this pass's OWN
  // original comment, most sibling methods have no discoverable caller/
  // callee edge to each other at all — that remains true and still fails
  // closed correctly), but real whenever a sibling reader is directly
  // called from a KNOWN writer method (mirrors the cross-class idiom, just
  // without the class boundary).
  const _callerQidSetCache = new Map(); // fn.qid -> Set(callerQid)|null, memoized
  const callersOfQid = (qid) => {
    if (_callerQidSetCache.has(qid)) return _callerQidSetCache.get(qid);
    const edges = callGraph && callGraph.callersOf && callGraph.callersOf.get(qid);
    const set = edges && edges.length ? new Set(edges.map((e) => e.caller).filter(Boolean)) : null;
    _callerQidSetCache.set(qid, set);
    return set;
  };
  for (const [className, fields] of classTaintedFields) {
    if (_now() > deadlineMs) break;
    for (const fn of fnList) {
      if (cha.methodOwners.get(fn.qid) !== className) continue;

      // Call-string precision (mirrors the cross-class pass below): narrow
      // `fields` to only the ones fn's own discoverable callers can
      // actually supply as tainted. Fails closed (keeps the field seeded)
      // whenever fn has no discoverable caller, a caller outside this
      // class, or any caller not positively confirmed as a non-tainting
      // writer — this can ONLY ever narrow what was already being seeded,
      // never widen it, so it cannot introduce a new false negative beyond
      // what the pre-existing blanket behavior already accepted.
      const callers = callersOfQid(fn.qid);
      let seedFields = fields;
      if (callers && callers.size) {
        const effectiveFields = new Set();
        for (const f of fields) {
          const writers = fieldWriterQids.get(className) && fieldWriterQids.get(className).get(f);
          let keep = false;
          for (const callerQid of callers) {
            if (writers && writers.has(callerQid)) { keep = true; break; }
            if (cha.methodOwners.get(callerQid) !== className) { keep = true; break; }
          }
          if (keep) effectiveFields.add(f);
        }
        seedFields = effectiveFields;
      }
      if (!seedFields.size) continue; // every discoverable caller of fn provably never taints any of these fields

      if (summaryCache.has(fn.qid, seedFields)) continue;
      const ctx = {
        _findings: [], _taintSources: [], _returnTainted: false,
        _stack: new Set(), deadlineMs,
        _summaryCache: summaryCache, _callGraph: callGraph,
        _mutatedParamsOut: new Set(),
        _currentFnQid: fn.qid,
        _cha: opts._cha,
        _pointsTo: opts._pointsTo,
      };
      // Seed every spelling of every tainted field so a reading method sees
      // the taint regardless of which form it uses to reference the field
      // — mirrors the write-side check above, `$this.` (PHP, W5.10) included.
      const seeded = new Set();
      for (const f of seedFields) { seeded.add(f); seeded.add(`this.${f}`); seeded.add(`_this_.${f}`); seeded.add(`$this.${f}`); }
      try { analyzeFunction(fn, _unionAnnotationTaint(fn, seeded), ctx); } catch {}
      // Unlike the k=2 pass below, this is NOT speculative: `seedFields` was
      // derived from a REAL, already-observed write elsewhere in this exact
      // class (the loop above), so a sink this re-analysis finds is a real,
      // reachable flow — report it directly instead of waiting for a call
      // site that will never come (most sibling methods still have no
      // caller/callee relationship for the taint engine to discover; the
      // call-string narrowing just above only ever removes fields when one
      // WAS discoverable).
      _collectFindings(fn, ctx._findings);
      // `findings` still rides on the cached summary too, for the (rarer)
      // case where a real caller ALSO consults this exact qid+entry pair via
      // _mergeSummaryFindings — dedup in _collectFindings makes this safe.
      const fieldSummary = {
        returnTainted: !!ctx._returnTainted, returnHostFixed: ctx._retHostFixed === true, returnOperatorOnly: ctx._retOpOnly === true, returnOpPrefixIdent: typeof ctx._retOpPrefixIdent === 'string' ? ctx._retOpPrefixIdent : null, returnChecked: _returnChecked(ctx), returnConstant: _returnConstant(ctx, fn),
      returnFields: ctx._returnFields || null,
        returnSources: ctx._returnSources || [],
        mutatedParams: ctx._mutatedParamsOut || new Set(),
        mutatedThisFields: ctx._mutatedThisFieldsOut || new Set(),
        taintedGlobals: new Set(),
        findings: ctx._findings,
      };
      summaryCache.set(fn.qid, seedFields, fieldSummary);
      // SARD_80_F1 W3.x — the getter+return interprocedural-composition gap
      // documented at PHP W5.10: an EXTERNAL, no-argument caller of this
      // method (`$tainted = $obj->getInput();`) never consults the
      // `fields`-keyed entry above — it looks up the ORDINARY empty-context
      // summary (`summaryCache.get(fn.qid, new Set())`), which the earlier
      // fixed-point pre-pass computed WITHOUT knowing the field was tainted
      // (that fact is only established by the class-scan just above, which
      // runs once, after the pre-pass). `entryContext = new Set()` means
      // "no CALLER-supplied parameter is tainted" — true here regardless of
      // how many params `fn` declares, since this re-analysis seeded ONLY
      // the class's own already-tainted fields, no parameters — so this
      // result is exactly the correct value for that key, not a guess.
      // Safe to overwrite unconditionally: this model has no un-taint step,
      // so a field-seeded re-analysis can only find a superset of whatever
      // the plain empty-context pre-pass already found. The final per-
      // function reporting pass (the `for (const fn of fnList)` loop that
      // does the REAL, non-speculative analysis of every function,
      // including whatever caller invokes this getter) runs strictly AFTER
      // this whole class-field block, so it is guaranteed to see the
      // corrected summary — no fixed-point re-iteration needed for THIS
      // specific external-caller shape.
      summaryCache.set(fn.qid, new Set(), fieldSummary);
    }
  }

  // Cross-class static-field taint (SARD_80_F1_EXECUTION_PRD.md — Juliet flow
  // variant 68: a driver class writes a tainted value to its OWN static
  // field, then a COMPLETELY DIFFERENT class reads it back via a qualified
  // reference — `String data = OtherClass.field;` — with no parameter
  // passed at all. The same-class pass just above is deliberately scoped to
  // "a sibling method of the SAME class" (see its own header comment); this
  // is the same mechanism widened one hop further, to any function anywhere
  // that references `<taintedClassName>.<taintedField>` by name.
  //
  // Bounded by a cheap TEXT pre-filter rather than re-analyzing every
  // function in the project for every tainted class: only a function whose
  // OWN source text contains the literal `<ClassName>.` substring is a
  // candidate at all (Juliet's own per-test-case files reference at most a
  // couple of sibling classes each, so this stays cheap even across a
  // 17000+ function corpus). `opts.fileContents` is the same map already
  // threaded through for incremental-cache hashing; falls back to
  // no-op when absent (in-process callers that don't pass it), same
  // graceful-degradation convention as this file's other opt-in passes.
  const fileContents = opts.fileContents;
  if (cha && fileContents && classTaintedFields.size) {
    // `callersOfQid` (SARD_80_F1 W5.48) is hoisted above the same-class pass
    // now that pass ALSO consults it (W5.50) — reused here rather than
    // re-derived, same memoized map, zero extra cost.
    for (const [className, fields] of classTaintedFields) {
      if (_now() > deadlineMs) break;
      const needle = `${className}.`;
      for (const fn of fnList) {
        if (_now() > deadlineMs) break;
        if (cha.methodOwners.get(fn.qid) === className) continue; // already covered above
        const src = fileContents[fn.file];
        if (typeof src !== 'string' || !src.includes(needle)) continue;

        // Call-string precision: narrow `fields` to only the ones fn should
        // actually be seeded with. A field drops out only when EVERY direct
        // caller of fn is a same-class method we POSITIVELY confirmed does
        // NOT taint that field (absent from `fieldWriterQids`) — never when
        // a caller is unresolved, ambiguous, or outside this class, since
        // those cases carry no evidence either way. This is deliberately a
        // narrow, local instance of call-string sensitivity (Juliet's own
        // "write-then-immediately-call-a-uniquely-named-sink" idiom, one
        // direct hop) rather than a general k>1 CFA — see this file's own
        // CLAUDE.md "Scope — what we still do NOT model" for why the general
        // form is out of scope. Fails closed (keeps the field seeded) the
        // instant precision can't be established, same direction every
        // other heuristic in this pass already takes.
        const callers = callersOfQid(fn.qid);
        const effectiveFields = new Set();
        for (const f of fields) {
          if (!callers || !callers.size) { effectiveFields.add(f); continue; }
          const writers = fieldWriterQids.get(className) && fieldWriterQids.get(className).get(f);
          let keep = false;
          for (const callerQid of callers) {
            if (writers && writers.has(callerQid)) { keep = true; break; }
            if (cha.methodOwners.get(callerQid) !== className) { keep = true; break; }
          }
          if (keep) effectiveFields.add(f);
        }
        if (!effectiveFields.size) continue; // every caller of fn provably never taints any of these fields

        const qualifiedSeeds = new Set();
        for (const f of effectiveFields) qualifiedSeeds.add(`${className}.${f}`);
        if (summaryCache.has(fn.qid, qualifiedSeeds)) continue;
        const ctx = {
          _findings: [], _taintSources: [], _returnTainted: false,
          _stack: new Set(), deadlineMs,
          _summaryCache: summaryCache, _callGraph: callGraph,
          _mutatedParamsOut: new Set(),
          _currentFnQid: fn.qid,
          _cha: opts._cha,
          _pointsTo: opts._pointsTo,
        };
        try { analyzeFunction(fn, _unionAnnotationTaint(fn, qualifiedSeeds), ctx); } catch {}
        _collectFindings(fn, ctx._findings);
        summaryCache.set(fn.qid, qualifiedSeeds, {
          returnTainted: !!ctx._returnTainted, returnHostFixed: ctx._retHostFixed === true, returnOperatorOnly: ctx._retOpOnly === true, returnOpPrefixIdent: typeof ctx._retOpPrefixIdent === 'string' ? ctx._retOpPrefixIdent : null, returnChecked: _returnChecked(ctx), returnConstant: _returnConstant(ctx, fn),
      returnFields: ctx._returnFields || null,
        returnSources: ctx._returnSources || [],
          mutatedParams: ctx._mutatedParamsOut || new Set(),
          mutatedThisFields: ctx._mutatedThisFieldsOut || new Set(),
          taintedGlobals: new Set(),
          findings: ctx._findings,
        });
      }
    }
  }

  // k=2 pass: compute tainted-entry-state summaries for functions with params
  // AND at least one caller in the call graph. This catches "safe when called
  // clean, dangerous when called with tainted input" wrapper patterns.
  let _k2N = 0;
  for (const fn of fnList) {
    _stage('Caller contexts', ++_k2N, fnList.length);
    if (_now() > deadlineMs) break;
    if (!fn.params || !fn.params.length) continue;
    const taintedEntry = new Set(fn.params);
    if (summaryCache.has(fn.qid, taintedEntry)) continue;
    const ctx = {
      _findings: [], _taintSources: [], _returnTainted: false,
      _stack: new Set(), deadlineMs,
      _summaryCache: summaryCache, _callGraph: callGraph,
      _mutatedParamsOut: new Set(),
      _currentFnQid: fn.qid,
      _cha: opts._cha,
      _pointsTo: opts._pointsTo,
    };
    try { analyzeFunction(fn, _unionAnnotationTaint(fn, taintedEntry), ctx); } catch {}
    // `findings` carries the real findings from this probe (was hardcoded
    // `[]`). This pass assumes EVERY param is simultaneously tainted —
    // there's no check that any real caller ever passes tainted data here
    // at all (the header comment above claims "AND at least one caller in
    // the call graph"; the code has never actually enforced that) — so
    // these findings must not be reported unconditionally, only when a real
    // call site's own entry state happens to match and consults this cached
    // summary via _mergeSummaryFindings. This is the exact scenario that
    // motivated storing them at all: an inline callback
    // (`arr.forEach(x => sink(x))`) has one param, so it gets probed here
    // with taintedEntry={param} BEFORE the higher-order invocation loop
    // below ever runs; without `findings` riding on the cached summary, the
    // real finding computed right here was thrown away and unrecoverable —
    // the higher-order loop's own `summaryCache.get()` would hit this
    // now-cached (finding-less) summary and never call `compute()` (the
    // only place that used to merge findings) at all.
    summaryCache.set(fn.qid, taintedEntry, {
      returnTainted: !!ctx._returnTainted, returnHostFixed: ctx._retHostFixed === true, returnOperatorOnly: ctx._retOpOnly === true, returnOpPrefixIdent: typeof ctx._retOpPrefixIdent === 'string' ? ctx._retOpPrefixIdent : null, returnChecked: _returnChecked(ctx), returnConstant: _returnConstant(ctx, fn),
      returnFields: ctx._returnFields || null,
        returnSources: ctx._returnSources || [],
      mutatedParams: ctx._mutatedParamsOut || new Set(),
      mutatedThisFields: ctx._mutatedThisFieldsOut || new Set(),
      taintedGlobals: new Set(),
      findings: ctx._findings,
    });
  }
  const _progressTotal = mainList.length;
  const _onFunction = typeof opts.onFunction === 'function' ? opts.onFunction : null;
  let _processed = 0; let _stopReason = null; let _stoppedAt = null;
  if (fnList.length > mainList.length) _noteIncomplete('function-limit', `limit ${fnLimit}: ${mainList.length} of ${fnList.length} functions analysed, chosen by reachability from entry points`);
  for (const fn of mainList) {
    // No new function is scheduled once the deadline has passed; what was analysed so far is kept and the result is reported partial.
    if (_now() > deadlineMs) { _noteIncomplete('deadline', 'main function loop'); _stopReason = 'deadline'; _stoppedAt = _now(); break; }  // global timeout
    ++n; _processed++;
    if (_onFunction) { try { _onFunction(fn.qid); } catch { /* an observer never fails the analysis */ } }
    if (onProgress) onProgress({ current: n, total: _progressTotal });
    // DAG-05 begin: replayed in the pre-pass; idempotent here for a pre-pass cut short.
    if (_replay && _replay.canSkip(fn.qid)) { _replayFindings(fn.qid); continue; }
    // DAG-05 end
    // Module-level functions: analyze with an empty entry state. The function
    // discovers its own sources from req.body/process.env/etc. as it walks.
    const callContext = {
      _findings: [],
      _taintSources: [],
      _returnTainted: false,
      _stack: new Set(),
      deadlineMs,   // honored by the worklist inside analyzeFunction
      _summaryCache: summaryCache,
      _callGraph: callGraph,
      _currentFnQid: fn.qid,
      // PRD R12: index.js builds this graph (AGENTIC_SECURITY_POINTS_TO=1)
      // and passes it in opts._pointsTo, but nothing previously copied it
      // onto callContext — _addPathAliasAware reads callContext._pointsTo,
      // which was therefore always undefined, and alias-aware tainting was
      // a no-op even with the flag set.
      _pointsTo: opts._pointsTo,
      // PRD R6/R11: same pattern as _pointsTo above — the CHA opts.js builds
      // must reach callContext or every receiver-type/member-call consumer
      // is permanently a no-op.
      _cha: opts._cha,
    };
    try {
      analyzeFunction(fn, _unionAnnotationTaint(fn, new Set()), callContext);
    } catch (e) { _noteIncomplete('analysis-error', `${fn.qid}: ${e && e.message}`); continue; }
    // Process higher-order invocations: resolve callbacks and analyze with
    // tainted first-param. Feed findings back into the caller's finding set.
    const hoInvocations = callContext._higherOrderInvocations || [];
    const HO_CAP = 50;
    if (hoInvocations.length > HO_CAP) _noteIncomplete('higher-order-limit', `${fn.qid}: ${hoInvocations.length} callbacks`);
    for (let hi = 0; hi < Math.min(hoInvocations.length, HO_CAP); hi++) {
      if (_now() > deadlineMs) { _noteIncomplete('deadline', 'callback analysis'); _stopReason = 'deadline'; break; }
      const inv = hoInvocations[hi];
      if ((!inv.callee && !inv.calleeQid) || !inv.taintedParam) continue;
      // Two resolution strategies, matching the two shapes the push site can
      // record: an inline callback (`arr.map(x => ...)`) carries an exact
      // qid (parser-js.js's exprOf synthesizes it identically to how
      // enterFn will independently name the same node) — look it up directly
      // in callGraph.functions, no name resolution involved. A by-reference
      // callback (`arr.map(processItem)`) carries a bare ident name; resolve
      // it the same way every other call-graph lookup in this file does.
      // resolveKnownCallee (never the bare-tail-guessing resolve()) since a
      // wrong guess here would fabricate a callback relationship that
      // doesn't exist.
      const cbFn = inv.calleeQid
        ? functionRecord(callGraph, inv.calleeQid)
        : functionRecord(callGraph, callGraph.resolveKnownCallee ? callGraph.resolveKnownCallee(inv.callee, fn && fn.file) : null);
      if (!cbFn || !cbFn.params || !cbFn.params.length) continue;
      const cbEntry = new Set([cbFn.params[inv.paramIndex || 0]]);
      let cbSummary = summaryCache.get(cbFn.qid, cbEntry);
      if (!cbSummary) {
        cbSummary = summaryCache.compute(cbFn.qid, cbEntry, () => {
          const inner = {
            _findings: [], _taintSources: [], _returnTainted: false,
            _stack: new Set(), deadlineMs,
            _summaryCache: summaryCache, _callGraph: callGraph,
            _mutatedParamsOut: new Set(),
            _cha: callContext._cha,
          };
          try { analyzeFunction(cbFn, _unionAnnotationTaint(cbFn, cbEntry), inner); } catch {}
          return {
            returnTainted: !!inner._returnTainted, returnHostFixed: inner._retHostFixed === true, returnOperatorOnly: inner._retOpOnly === true, returnOpPrefixIdent: typeof inner._retOpPrefixIdent === 'string' ? inner._retOpPrefixIdent : null, returnChecked: _returnChecked(inner), returnConstant: _returnConstant(inner, cbFn),
                returnSources: inner._returnSources || [],
                returnFields: inner._returnFields || null,
            mutatedParams: inner._mutatedParamsOut || new Set(),
            mutatedThisFields: inner._mutatedThisFieldsOut || new Set(),
            taintedGlobals: new Set(),
            findings: inner._findings,
          };
        });
      }
      // Uniform with the assign/plain-call sites: merge whether this was a
      // fresh compute() (findings from `inner` just above) or a cache HIT —
      // e.g. the k=2 pass already probed this exact qid+entry (a callback
      // with one param has taintedEntry===cbEntry) and stashed its own real
      // findings on the summary rather than reporting them speculatively.
      _mergeSummaryFindings(callContext, fn.qid, cbSummary, 'higher-order');
    }
    _collectFindings(fn, callContext._findings);
  }
  const _mainEndedAt = _now();
  // v0.69 — expose cache to caller (runDeepAnalysis) for incremental persistence.
  // Dead code suppression: demote findings in functions with zero callers
  // (except route handlers which are entry points)
  const calledQids = new Set();
  if (callGraph.edges) for (const e of callGraph.edges) if (e.callee) calledQids.add(typeof e.callee === 'string' ? e.callee : e.callee?.qid);
  if (callGraph.callersOf) for (const [qid, callers] of callGraph.callersOf) { if (Array.isArray(callers) ? callers.length : callers?.size) calledQids.add(qid); }
  for (const f of all) {
    if (!f._funcQid) continue;
    const fn = callGraph.functions?.get(f._funcQid);
    if (!fn) continue;
    if (calledQids.has(f._funcQid)) continue;
    if (fn.name === '<module>' || /handler|route|controller|middleware|endpoint/i.test(fn.name || '')) continue;
    // Haskell: an exported function or `main` is reachable from outside the analysed files.
    if (fn.hs && (fn.hs.exported || /\.main$/.test(fn.name || ''))) continue;
    f._inDeadCode = true;
    const dg = { critical: 'high', high: 'medium', medium: 'low', low: 'info' };
    // The severity the finding would have had is kept (a demotion nobody can see is indistinguishable from a finding that was never that serious).
    if (dg[f.severity]) { f.originalSeverity = f.originalSeverity || f.severity; f.severity = dg[f.severity]; }
  }
  Object.defineProperty(all, '_summaryCache', { value: summaryCache, enumerable: false });
  if (summaryCache._budgetHits) _noteIncomplete('summary-budget', `${summaryCache._budgetHits} summary requests after ${summaryCache._maxIter} computations`);
  if (typeof summaryCache.completionNotes === 'function') for (const n of summaryCache.completionNotes()) _noteIncomplete(n.reason, n.example, n.count);
  Object.defineProperty(all, 'analysisIncomplete', { value: [..._incomplete.values()].sort((a, b) => (a.reason < b.reason ? -1 : 1)), enumerable: false });
  _collapseNestedHsSinks(all);
  // COV-02: what the limits did, as numbers. `eligible` is this engine's own denominator (every function in the call graph); a deadline that
  // fired inside a function's worklist also counts as a deadline stop. `cancellationDelayMs` is how long after the deadline the loop actually
  // stopped (the in-flight function is the only work that can run past it), and `cleanupMs` is the time spent after the stop on the passes
  // that must still run for the completed work to be reported (dead-code demotion, nested-sink collapse).
  {
    const endedAt = _now();
    const hitDeadline = _stopReason === 'deadline' || _incomplete.has('deadline');
    const stoppedAt = _stoppedAt != null ? _stoppedAt : (hitDeadline ? Math.max(deadlineMs, _mainEndedAt) : _mainEndedAt);
    const limited = fnList.length > mainList.length;
    Object.defineProperty(all, 'budgetRecord', { enumerable: false, configurable: true, value: {
      functionLimit: fnLimit,
      functionsEligible: fnList.length,
      functionsSelected: mainList.length,
      functionsProcessed: _processed,
      functionsUnprocessed: fnList.length - _processed,
      coveragePct: fnList.length ? Math.round((_processed / fnList.length) * 1000) / 10 : 100,
      selection: _selection.strategy,
      stopReason: hitDeadline ? 'deadline' : (limited ? 'function-limit' : null),
      status: hitDeadline || limited ? 'partial' : 'complete',
      deadlineHit: hitDeadline,
      cancellationDelayMs: hitDeadline && Number.isFinite(deadlineMs) ? Math.max(0, stoppedAt - deadlineMs) : 0,
      cleanupMs: Math.max(0, endedAt - _mainEndedAt),
      elapsedMs: Math.max(0, endedAt - _startedAt),
    } });
  }
  _now = Date.now;
  return all;

  // Dedup + map a raw findings array (from analyzeFunction's callContext)
  // into the reported IR-TAINT shape, attributed to `fn`. Used directly by
  // the main loop and the empty-entry pre-pass (both analyze under an entry
  // state that is either empty or true-by-construction, so their findings
  // are unconditionally real). The class-field and k=2 pre-passes are
  // speculative (they assume fields/params are tainted without confirming
  // any real caller ever does that) — see _mergeSummaryFindings, which is
  // the gate that gives their findings a chance to be reported only once a
  // genuine caller is established.
  function _collectFindings(attributedFn, srcFindings) {
    for (let f of srcFindings) {
      // SARD_80_F1 W4.C21/C22 — prefer the finding's OWN `file` (now stamped
      // at discovery time inside analyzeFunction, using the function that
      // ACTUALLY produced it) over `attributedFn.file`. `attributedFn` here
      // is whichever function the CALLER of `_collectFindings` happens to
      // be processing — correct for a finding discovered directly in that
      // function's own CFG walk, but WRONG for one merged in from a
      // callee's summary via `_mergeSummaryFindings` (most commonly a
      // cross-file interprocedural call): that finding genuinely belongs to
      // the callee's own file/line, which `f.file` now carries correctly.
      // The `attributedFn.file` fallback stays for defense-in-depth only —
      // every path pushing into `_findings` sets `file` explicitly as of
      // this fix.
      const file = f.file || attributedFn.file;
      if (!_hasRequestOrigin(f)) continue;
      // Narrowed library model: a finding resting only on caller-controlled parameters is reported only when library-sources.js keeps it.
      if (_libraryPolicy) {
        const lib = judgeLibraryFinding(f, file, { mode: 'narrow', policy: _libraryPolicy, sanitizerCovers: sanitizerCoversFinding });
        if (lib.library && !lib.keep) continue;
        if (lib.library) f = { ...f, _librarySource: true, _libraryParam: lib.param || null };
      }
      const key = `${f.sinkId}:${file}:${f.line}${f.siteKey ? ':' + f.siteKey : ''}`;
      // DAG-05: a duplicate is still part of what THIS function contributed (the first
      // collector may be a function that later changes), so it is recorded; it is not re-emitted.
      const _dup = seen.has(key);
      if (_dup && !_replay) continue;
      seen.add(key);
      const fn = attributedFn;
      const _mapped = {
        id: `ir-taint:${file}:${f.line}:${f.sinkId}${f.siteKey ? ':' + f.siteKey : ''}`,
        ...(f.siteKey ? { siteKey: f.siteKey } : {}),
        file,
        line: f.line,
        vuln: f.vuln,
        severity: f.severity,
        cwe: f.cwe,
        remediation: f.remediation,
        parser: 'IR-TAINT',
        // R4 implicit-flow: preserve the implicit flag + its capped confidence
        // (a control-dependence finding, not an explicit data-flow one).
        confidence: (f.implicit && typeof f.confidence === 'number') ? f.confidence : 0.75,
        ...(f.implicit === true ? { implicit: true } : {}),
        // Sanitizer callees observed on the value reaching this sink. This
        // mapping is an explicit allowlist, so a field absent here is silently
        // dropped — which is what previously left sanitizer-gate.js inert.
        ...(Array.isArray(f._sanitizersOnPath) && f._sanitizersOnPath.length
          ? { _sanitizersOnPath: f._sanitizersOnPath } : {}),
        // The reversal half, and it hit the very trap this comment warns about:
        // the walk collected `he.decode` correctly, the gate was wired to
        // consume it, and the field was dropped HERE — so the fix looked inert
        // through three rounds of debugging. An explicit allowlist is the right
        // design and this is its standing cost: every new field must be added
        // in two places, and the omission is silent.
        ...(Array.isArray(f._unsanitizersOnPath) && f._unsanitizersOnPath.length
          ? { _unsanitizersOnPath: f._unsanitizersOnPath } : {}),
        // _funcQid: the enclosing function's qid, set upstream during the walk
        // but silently dropped by this allowlist before backward.js's
        // annotateBackwardSlices ever saw it — the same class of omission
        // _sanitizersOnPath had. Without it, annotateBackwardSlices's very
        // first check (`if (!f._funcQid) skip`) discarded every finding, so
        // backward-slice annotation was permanently a no-op regardless of
        // AGENTIC_SECURITY_BACKWARD_SLICE.
        ...(f._funcQid ? { _funcQid: f._funcQid } : {}),
        // The narrowed library model's mark for a finding it judged and kept (library-sources.js `mergeLibraryDifferential` reads it).
        ...(f._librarySource === true ? { _librarySource: true, _libraryParam: f._libraryParam || null } : {}),
        // argIndex: which sink argument is the tainted one (a number, or the
        // literal 'all'/'rhs') — set upstream at the finding's creation site
        // but, exactly like `_funcQid`/`callee` above, silently dropped by
        // this same allowlist before backward.js's `annotateBackwardSlices`
        // ever saw it. Without it, `annotateBackwardSlices` falls back to
        // the placeholder string `arg[undefined]` for EVERY finding (it can
        // never be a real access path, since no source ever names a
        // variable that literally), so `sliceBackward` always started and
        // ended at the bare sink node with no source/sanitize steps at all
        // — the backward-slice pass was a structural no-op for real findings
        // regardless of AGENTIC_SECURITY_BACKWARD_SLICE, discovered while
        // rebuilding the SMT path-feasibility mechanism (next-gen taint
        // capability #5) to depend on a REAL slice for a sound proof.
        ...(f.argIndex !== undefined ? { argIndex: f.argIndex } : {}),
        ...(f._argCallee !== undefined ? { _argCallee: f._argCallee } : {}),
        // callee: kept as plain `callee` (not underscore-prefixed) to match
        // backward.js's own contract, which reads `f.callee` on both real and
        // fake-fixture findings throughout its module and test suite. It is
        // the SAME object reference as the CFG call node's own `callee` (set
        // at `_sinkFindingsForCall`'s call site as `callee: calleeExpr`,
        // never copied) — backward.js's sink-node lookup matches
        // `n.callee === f.callee` by reference identity, so dropping this
        // field (as the allowlist previously did) meant that match could
        // never succeed regardless of `_funcQid`. It is not read by
        // report/index.js's normalizeFindings, which is itself an explicit
        // allowlist that never names `callee`, so this does not reach SARIF/
        // JSON/HTML report output.
        ...(f.callee !== undefined ? { callee: f.callee } : {}),
        // sourceProvenance/chain[].provenance: catalog.js's per-source label
        // (e.g. 'http-body' for req.body) computed earlier at the finding's
        // creation site — previously dropped by this allowlist, which is
        // what left posture/exploitability-probability.js's
        // 'source-from-network' factor permanently dead (it reads
        // t.provenance off chain/trace entries).
        sourceProvenance: f.sourceProvenance || null,
        // The ORIGINS behind the trace: an `interproc-return` hop is followed back through `from` to the sources that tainted its
        // arguments. Only a finding whose trace has such a hop gets the field, so every other finding is unchanged.
        ...(Array.isArray(f.trace) && f.trace.some((t) => t && t.from) ? { sourceRoots: _rootSources(f.trace) } : {}),
        source: f.trace && f.trace.length ? {
          file: f.trace[0].file || file,
          line: f.trace[0].line,
          label: f.trace[0].sourceLabel,
          // a parameter annotated as a source is not part of a finding's stable identity (posture/stable-id.js): naming it must not rename the finding
          ...(f.trace[0].annotation ? { kind: 'parameter' } : {}),
          // an origin read in place (`_inlineOrigins`) is likewise outside the identity: before it was attributed the finding had no source at all
          ...(f.trace[0].inPlace ? { inPlace: true } : {}),
        } : null,
        sink: {
          file,   // the finding's own file (resolved above): a summary finding merged into its caller is collected under the caller's function
          line: f.line,
          label: f.sinkId,
        },
        // A hop names the file the record was made in (`t.file`, set when the source was read); `fn.file` is the function the finding was
        // COLLECTED under, which for a summary finding merged into its caller is the caller's file. IHP's `SchemaCompiler/Cache.hs:45` had every
        // hop, the sink included, stamped with `SchemaCompiler.hs`, so a read at Cache.hs line 38 was looked for at SchemaCompiler.hs:38 and the
        // fixed-file judgement could not find it.
        chain: (f.trace || []).map(t => ({
          file: t.file || file, line: t.line, label: t.sourceLabel, provenance: t.provenance || null,
        })),
      };
      if (_replay) _replay.record(attributedFn.qid, key, _mapped);
      if (!_dup) all.push(_mapped);
    }
  }

  // DAG-05: emit a replayed function's recorded findings through the same
  // de-duplication the collector applies, so a replayed finding and a recomputed
  // one for the same sink are one finding.
  function _replayFindings(qid) {
    for (const { key, obj } of _replay.findingsFor(qid)) {
      if (seen.has(key)) continue;
      seen.add(key);
      all.push(obj);
      _replay.noteReused(obj.id);
    }
  }

}
