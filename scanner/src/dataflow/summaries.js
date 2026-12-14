// Function-summary cache for context-sensitive interprocedural taint.
//
// PRD §6.2: "k-CFA configurable per analysis." This module is VALUE-context
// sensitive (FR-SEM-2): a function gets a distinct summary PER distinct
// entry-taint-state, cached by hash and computed lazily at the call sites
// that need it (see engine.js). So a helper that is pure when called with
// clean args but vulnerable when called with tainted args is modelled
// correctly at each call site, not collapsed to one empty-entry result.
//
// To bound the blowup that per-context computation invites, the number of
// distinct NON-empty contexts kept per function is capped
// (`_maxContextsPerFn`, env `AGENTIC_SECURITY_KCFA_MAX_CONTEXTS`, default 16;
// 0 = pure monovariant). Over the cap we reuse the empty-entry summary.
// Call-string (k>1) sensitivity is still not modelled — context is the
// value-abstraction (which params are tainted), not the call stack.
//
// A summary captures, given a set of tainted parameter names at function
// entry, what the function does:
//   - which return value(s) are tainted
//   - which call-site arguments get mutated to tainted (by-reference)
//   - which global / module variables get tainted
//   - which findings emit
//
// The taint engine (engine.js) consults the summary cache before re-analyzing
// a callee. Cache key = `${qid}::${sorted-taint-state}`. Cache hits are O(1).
//
// Limitations:
//   - Field sensitivity is at the parameter granularity only (not arbitrary
//     access paths). `f(obj)` with obj.foo tainted is treated the same as
//     obj.bar tainted.
//   - Higher-order tracking IS modelled, in engine.js (not here): a callback
//     passed as an argument is recorded via `_higherOrderInvocations`, then
//     resolved and analyzed with the callback's own tainted parameter, with
//     its findings merged back into the caller (`higher-order.js`). This
//     summary cache is unaware of it; the higher-order path is a separate
//     mechanism layered on top by the caller. (This bullet previously said
//     no such tracking existed at all, which was true only of THIS module.)
//   - Recursion: when we'd recurse into a function already on the analysis
//     stack, we return the bottom summary (no-taint) and rely on fixed-point
//     iteration. With k=1 this converges in ≤2 iterations for typical code.

import * as crypto from 'node:crypto';
import { canonicalize as canonicalizeAccessSet } from './access-paths.js';
import { hashReceiverType } from './receiver-context.js';

function _hashState(taintedParams) {
  if (!taintedParams || taintedParams.size === 0) return 'empty';
  // P1.1: canonicalize the access-path lattice before hashing so equivalent
  // states (e.g. {"x", "x.y"} and {"x"}) produce the same cache key.
  const canon = canonicalizeAccessSet(taintedParams);
  const sorted = [...canon].sort().join('|');
  return crypto.createHash('sha256').update(sorted).digest('hex').slice(0, 12);
}

// DAG-05 R05.3: the canonical entry list a key was derived from, so a persisted
// context can carry its COMPLETE key (qid, entry state, receiver) and be checked
// on reload rather than trusted by hash alone.
function entryListOf(taintedParams) {
  if (!taintedParams || taintedParams.size === 0) return [];
  return [...canonicalizeAccessSet(taintedParams)].sort();
}

export class SummaryCache {
  constructor() {
    this._cache = new Map(); // qid::hash → summary
    this._stack = new Set(); // qids currently being analyzed (recursion guard)
    this._iter = 0;
    // Computation budget for one scan. AGENTIC_SECURITY_SUMMARY_BUDGET raises (or lowers) it; the default is unchanged.
    const envBudget = Number(process.env.AGENTIC_SECURITY_SUMMARY_BUDGET);
    this._maxIter = Number.isFinite(envBudget) && envBudget > 0 ? Math.floor(envBudget) : 5000;
    // FR-SEM-2 (roadmap #2): the engine computes a distinct summary per
    // entry-taint-state (value-context sensitivity), computed lazily at call
    // sites. To stop that from blowing up when a hot helper is reached under
    // many distinct tainted-arg combinations, cap the number of NON-empty
    // entry contexts kept per function. Over the cap we reuse the empty-entry
    // (monovariant) summary — the conservative base the pre-pass computed.
    //   AGENTIC_SECURITY_KCFA_MAX_CONTEXTS=N  (default 16)
    //   ...=0  disables context-sensitivity (pure monovariant).
    this._contextsByQid = new Map(); // qid → Set<stateHash> of computed contexts
    const envCap = Number(process.env.AGENTIC_SECURITY_KCFA_MAX_CONTEXTS);
    this._maxContextsPerFn = Number.isFinite(envCap) && envCap >= 0 ? envCap : 16;
    this._contextCapHits = 0;
    // DAG-07 R07.3: append-only record of every place a result is coarser
    // than a fresh analysis would give: a tainted entry answered with the
    // empty-entry summary (context cap), a recursion refinement that was still
    // changing when its rounds ran out, and the subset of cap fallbacks whose
    // empty-entry summary was restored from a previous scan rather than
    // computed in this one.
    this._notes = [];
    // R2 (PRD §5): bounded k=1 call-string sensitivity. OPT-IN (default OFF).
    // When on, the cache key is extended with the immediate caller's qid, so two
    // call paths reaching a helper with the SAME tainted-arg shape get DISTINCT
    // summaries instead of sharing one (removes the over-merge that the pure
    // value-context cache produces). Off by default → keys are byte-identical to
    // before, so no behavior change for the shipped engine.
    this._callString = process.env.AGENTIC_SECURITY_KCFA_CALLSTRING === '1';
    this._callerCtx = null;
    // DAG-05 R05.3: key -> { qid, entry:[...], stateHash, recv } for every key this
    // cache has produced, so cross-scan persistence can store typed contexts.
    this._meta = new Map();
  }

  // Set the immediate-caller qid for call-string keying; returns the previous
  // value so the engine can save/restore it around nested callee analysis.
  setCallerContext(callerQid) {
    const prev = this._callerCtx;
    this._callerCtx = callerQid || null;
    return prev;
  }

  _key(qid, taintedParams, receiverType) {
    // P1.2: when a receiver type is provided, extend the cache key with
    // its hash. Backward-compatible: no receiverType → same key as before.
    const stateHash = _hashState(taintedParams);
    let base = `${qid}::${stateHash}`;
    // R2: append the caller qid when call-string sensitivity is enabled —
    // but ONLY for a NON-EMPTY entry state. The EMPTY-entry baseline is the
    // one summary `engine.js`'s outer fixed-point pre-pass loop shares and
    // progressively refines across BOTH multiple passes AND every call path
    // that reaches a function with no tainted args — splitting it by caller
    // breaks that sharing outright: a 3-hop empty-entry mutation chain
    // (leaf mutates its own param unconditionally, mid calls leaf, top calls
    // mid) stopped propagating entirely once enabled, confirmed via direct
    // instrumentation, not a hypothetical concern — the pre-pass loop's own
    // `bMid`/`cLeaf` iterations write to a caller-LESS key nothing else ever
    // reads once a NESTED call from a different caller starts writing to a
    // caller-SUFFIXED key instead. A non-empty entry state has no such
    // shared-convergence dependency to begin with — the value-context cache
    // (`AGENTIC_SECURITY_KCFA_MAX_CONTEXTS`) already computes each distinct
    // tainted-arg shape independently, lazily, per call site, so adding a
    // caller dimension there only ever narrows an already-isolated lookup,
    // never disconnects a shared one.
    if (this._callString && this._callerCtx && stateHash !== 'empty') base = `${base}@${this._callerCtx}`;
    const finalKey = receiverType ? `${base}::${hashReceiverType(receiverType)}` : base;
    if (!this._meta.has(finalKey)) {
      this._meta.set(finalKey, {
        qid, entry: entryListOf(taintedParams), stateHash,
        recv: receiverType ? hashReceiverType(receiverType) : null,
      });
    }
    return finalKey;
  }

  /**
   * DAG-05 R05.3: restore a persisted context under its REAL key. Never writes
   * the empty-entry slot on behalf of a tainted context: the key is rebuilt from
   * the persisted entry list and refused unless it reproduces the persisted hash.
   * Returns false (nothing stored) on any mismatch.
   */
  restoreContext(qid, entryList, recv, stateHash, summary) {
    if (!qid || !Array.isArray(entryList) || !summary) return false;
    const entry = new Set(entryList);
    const h = _hashState(entry);
    if (h !== stateHash) return false;
    if (this._callString && h !== 'empty') return false;
    const base = `${qid}::${h}`;
    const key = recv ? `${base}::${recv}` : base;
    this._cache.set(key, summary);
    this._meta.set(key, { qid, entry: entryListOf(entry), stateHash: h, recv: recv || null });
    if (h !== 'empty') {
      let ctxs = this._contextsByQid.get(qid);
      if (!ctxs) { ctxs = new Set(); this._contextsByQid.set(qid, ctxs); }
      ctxs.add(h);
    }
    return true;
  }

  get(qid, taintedParams, receiverType) {
    const r = this._cache.get(this._key(qid, taintedParams, receiverType));
    if (r === undefined) this._misses = (this._misses || 0) + 1; else this._hits = (this._hits || 0) + 1;
    return r;
  }

  /** Lookups that found and did not find a summary (E6-01). */
  stats() { return { hits: this._hits || 0, misses: this._misses || 0, size: this._cache.size }; }

  set(qid, taintedParams, summary, receiverType) {
    const k = this._key(qid, taintedParams, receiverType);
    this._cache.set(k, summary);
  }

  has(qid, taintedParams, receiverType) {
    return this._cache.has(this._key(qid, taintedParams, receiverType));
  }

  // Compute the summary for a function (or return cached). The `analyze`
  // callback is the per-function walker that returns
  //   { returnTainted, mutatedParams: Set, taintedGlobals: Set, findings: [] }
  //
  // Fixed-point iteration: when a recursive call returns a bottom stub,
  // re-analyze up to FP_MAX times until the summary stabilizes.
  compute(qid, taintedParams, analyze) {
    const k = this._key(qid, taintedParams);
    if (this._cache.has(k)) {
      const cached = this._cache.get(k);
      if (!cached._recursive) return cached;
    }
    // Context cap (FR-SEM-2). Empty entry is always allowed — it's the base
    // summary the pre-pass computes for every function. For a NON-empty
    // context that's new and over budget, reuse the empty-entry summary
    // instead of computing a fresh one.
    const stateHash = _hashState(taintedParams);
    if (stateHash !== 'empty') {
      let ctxs = this._contextsByQid.get(qid);
      if (!ctxs) { ctxs = new Set(); this._contextsByQid.set(qid, ctxs); }
      if (!ctxs.has(stateHash) && ctxs.size >= this._maxContextsPerFn) {
        this._contextCapHits++;
        const base = this._cache.get(this._key(qid, new Set()));
        if (base && !base._recursive) {
          this._notes.push({ reason: 'context-cap-fallback', qid });
          if (base._incrementalSeed) this._notes.push({ reason: 'incremental-empty-entry-reuse', qid });
          return base;
        }
        // No base summary yet → fall through and compute this one (we need a
        // result), but don't grow the context set.
      } else {
        ctxs.add(stateHash);
      }
    }
    if (this._stack.has(qid)) {
      this._hitRecursion = true;
      return { returnTainted: false, mutatedParams: new Set(), taintedGlobals: new Set(), findings: [], _recursive: true };
    }
    if (++this._iter > this._maxIter) {
      this._budgetHits = (this._budgetHits || 0) + 1;
      return { returnTainted: false, mutatedParams: new Set(), taintedGlobals: new Set(), findings: [], _budgetExceeded: true };
    }
    this._stack.add(qid);
    this._hitRecursion = false;
    try {
      let summary = analyze(qid, taintedParams);
      this._cache.set(k, summary);
      if (this._hitRecursion) {
        const FP_MAX = 3;
        let converged = false;
        for (let fp = 0; fp < FP_MAX; fp++) {
          if (++this._iter > this._maxIter) break;
          const prev = summary;
          summary = analyze(qid, taintedParams);
          if (_summaryEq(prev, summary)) { converged = true; break; }
          this._cache.set(k, summary);
        }
        if (!converged) this._notes.push({ reason: 'recursion-nonconverged', qid });
      }
      if (summary._recursive) delete summary._recursive;
      return summary;
    } finally {
      this._stack.delete(qid);
    }
  }

  // Helper: apply a summary to a caller's taint state given the call site's
  // argument bindings. Returns { calleeReturnTainted, mutated: Set of caller-side
  // var names that should become tainted because the callee mutated them }.
  // `receiverPath` (optional, next-gen taint capability #3): the caller-side
  // access path of a receiver-qualified call's OWN receiver (`bad` for
  // `bad.setData(x)`). When present and `summary.mutatedThisFields` is
  // non-empty, also returns `mutatedThisPaths` — the receiver's own field
  // paths (`bad.data`) to taint in the caller, mirroring `mutated` above but
  // for the implicit `this` parameter instead of a declared one. Omitting
  // `receiverPath` (every pre-existing call site) leaves `mutatedThisPaths`
  // empty, so this is purely additive for callers that don't pass it.
  applyAtCallSite(summary, paramNames, callArgs, callerTaintedVars, receiverPath) {
    if (!summary) return { returnTainted: false, mutated: new Set(), mutatedThisPaths: new Set() };
    const mutated = new Set();
    if (summary.mutatedParams && summary.mutatedParams.size) {
      // Map each mutated parameter position back to the caller-side argument name.
      for (const paramName of summary.mutatedParams) {
        const idx = paramNames.indexOf(paramName);
        if (idx < 0) continue;
        const arg = callArgs[idx];
        if (arg && arg.kind === 'ident') mutated.add(arg.name);
      }
    }
    const mutatedThisPaths = new Set();
    if (receiverPath && summary.mutatedThisFields && summary.mutatedThisFields.size) {
      for (const field of summary.mutatedThisFields) mutatedThisPaths.add(`${receiverPath}.${field}`);
    }
    return { returnTainted: !!summary.returnTainted, mutated, mutatedThisPaths };
  }

  size() { return this._cache.size; }
  clear() { this._cache.clear(); this._iter = 0; this._contextsByQid.clear(); this._contextCapHits = 0; this._notes = []; }

  /** DAG-07 R07.3: [{reason, count, example}] over everything recorded in `_notes`, sorted by reason. */
  completionNotes() {
    const byReason = new Map();
    for (const n of this._notes) {
      const cur = byReason.get(n.reason);
      if (cur) cur.count += 1; else byReason.set(n.reason, { reason: n.reason, count: 1, example: String(n.qid ?? '').slice(0, 160) });
    }
    return [...byReason.values()].sort((a, b) => (a.reason < b.reason ? -1 : 1));
  }
}

// Stage 3 correctness audit (detection depth): this compared mutatedParams
// by SIZE only, not membership — two summaries with the same cardinality
// but different members (e.g. {'fieldA'} vs {'fieldB'}, plausible across
// fixed-point iterations of a recursive helper whose mutated-target
// identity depends on recursion depth) were treated as equal. compute()'s
// fixed-point loop (above) then `break`s WITHOUT caching the just-computed
// `summary` — but still returns it to its immediate caller. Any OTHER,
// later call site doing a plain cache `.get(qid, sameEntry)` would then
// silently receive the stale `prev` summary the loop declared "equal to"
// the fresher one it never cached.
function _summaryEq(a, b) {
  if (!a || !b) return a === b;
  if (!!a.returnTainted !== !!b.returnTainted) return false;
  if (!!a.returnHostFixed !== !!b.returnHostFixed) return false;   // "every tainted return is a host-fixed URL" is part of the summary
  if (!!a.returnChecked !== !!b.returnChecked) return false;   // no return carries taint and a recognised check narrowed a value in the function
  if (!!a.returnConstant !== !!b.returnConstant) return false;   // every return is a constant, so the result carries none of the arguments' taint
  if (!!a.returnOperatorOnly !== !!b.returnOperatorOnly) return false;   // every tainted return was set by the operator, none by a request or a parameter
  // the per-field return map (round 7 of the Haskell real-code work) is part of the summary: two summaries that agree on the bit but not on which fields carry it are not equal
  const fk = (x) => (x.returnFields && typeof x.returnFields === 'object' ? Object.entries(x.returnFields).map(([k, v]) => `${k}:${v && v.tainted ? 1 : 0}`).sort().join(',') : '');
  if (fk(a) !== fk(b)) return false;
  const am = a.mutatedParams || new Set();
  const bm = b.mutatedParams || new Set();
  if (am.size !== bm.size) return false;
  for (const p of am) if (!bm.has(p)) return false;
  // Next-gen taint capability #3's `mutatedThisFields` is a THIRD summary
  // field alongside `returnTainted`/`mutatedParams` — deliberately compared
  // here too, not left out, per this function's own header comment above:
  // omitting a field from this equality check is exactly how a fresher,
  // more-refined summary can be silently discarded by the fixed-point loop
  // while still being returned to its immediate caller.
  const atf = a.mutatedThisFields || new Set();
  const btf = b.mutatedThisFields || new Set();
  if (atf.size !== btf.size) return false;
  for (const f of atf) if (!btf.has(f)) return false;
  return true;
}

// Build the entry-taint-state for a callee from a call site:
//   given the callee's param names + the caller's tainted-var set + the
//   call args, return a Set of param names that are tainted at entry.
//
// `isArgTaintedExpr` (optional) — Taint-recall PRD (80%): the ident/member
// checks above only recognize an arg that is (or reads off) an ALREADY
// state-tracked local variable. A source used directly INLINE as a call
// argument — `helper(request.getParameter("id"))`, never first assigned to
// a local — has no entry in `callerTaintedVars` at all (that set tracks
// variable PROVENANCE via assignment, not "is this arbitrary expression a
// source when evaluated"), so it was silently invisible here even though
// the engine's own exprTaint/exprIsSource would recognize it immediately.
// Confirmed via a real corpus fixture: `find_user($doc, $_GET['name'])`
// with no intermediate variable produced zero interprocedural findings.
// Callers pass a closure over their own exprTaint (this module has no
// access to matchSource/exprIsSource — engine.js does) rather than this
// module reaching across the layering boundary. Falls back to the
// ident/member-only checks above when not provided, so every other caller
// of this function is unaffected.
export function entryStateFromCall(paramNames, callArgs, callerTaintedVars, isArgTaintedExpr, opts = {}) {
  const out = new Set();
  if (!Array.isArray(paramNames) || !Array.isArray(callArgs)) return out;
  for (let i = 0; i < paramNames.length && i < callArgs.length; i++) {
    const arg = callArgs[i];
    if (!arg) continue;
    // `opts.fieldPaths` (the Haskell frontend, round 10): a record argument that is clean ITSELF and tainted only in some fields enters the
    // callee as those fields (`env.envPathParams`), not as a tainted whole, so the callee's read of another field stays clean. The widening
    // below (PRD W2) stays the behaviour everywhere else; see the Haskell note in dataflow/CLAUDE.md for why records need the precise form.
    if (opts.fieldPaths && arg.kind === 'ident' && !callerTaintedVars.has(arg.name)) {
      const prefix = `${arg.name}.`;
      const fields = [...callerTaintedVars].filter((v) => typeof v === 'string' && v.startsWith(prefix));
      if (fields.length) { for (const v of fields) out.add(`${paramNames[i]}${v.slice(arg.name.length)}`); continue; }
    }
    // `opts.literalFields` (JavaScript and TypeScript): an object LITERAL argument (`f({ root, decision: tainted })`) enters the callee as its
    // tainted fields (`<obj>.decision`), never as a tainted whole, so a destructured sibling (`root`) stays clean. The closure returns
    // `{ whole, paths }` for the literal under the parameter's name; a spread or computed key that cannot be placed sets `whole`, and the
    // widening below then applies as before. A literal with no tainted field is clean, as it always was.
    if (typeof opts.literalFields === 'function' && arg.kind === 'object') {
      const lit = opts.literalFields(arg, paramNames[i]);
      if (lit && !lit.whole) { for (const p of lit.paths || []) out.add(p); continue; }
    }
    // Each check is independent — arg SHAPE (ident vs. member) selecting a
    // branch must not skip the fallback when that branch's own membership
    // check comes back false. An earlier version used if/else-if keyed on
    // shape alone, so `helper($_GET['name'])` (a member arg whose base
    // "$_GET" is never itself in callerTaintedVars — that set tracks
    // ASSIGNED locals, not raw globals) took the member branch, found
    // nothing, and — being an else-if — never reached isArgTaintedExpr at
    // all. Confirmed via a real corpus fixture.
    // PRD W2 (SARD_80_F1_EXECUTION_PRD.md) — an object argument whose FIELD
    // was tainted before the call (`c.field = tainted; step(c);`) is a
    // documented scope gap: entry-state granularity here is param-level,
    // not per-access-path, so `c` itself was never marked tainted even
    // though `c.field` genuinely is in the caller's field-sensitive lattice
    // — the callee then reads `c.field` back out with no provenance at all.
    // Found sampling real Juliet variant 67 false negatives (a tainted
    // value stored into a `Container` object's field, the object passed
    // whole to another function, the field read back out there). Widens
    // the SAME direction this codebase already takes for "unknown-key
    // container writes" and collection taint (dataflow/CLAUDE.md's own
    // documented precedent): if ANY access path prefixed by this
    // identifier is tainted, treat the whole object as tainted when it
    // crosses a call boundary — over-approximating (a clean sibling field
    // read downstream may falsely inherit taint) is the accepted direction
    // for a security scanner, the same tradeoff every other "widen to the
    // container" rule in this codebase already makes.
    let tainted = false;
    if (arg.kind === 'ident' && callerTaintedVars.has(arg.name)) {
      tainted = true;
    } else if (arg.kind === 'ident') {
      const prefix = `${arg.name}.`;
      for (const v of callerTaintedVars) { if (v.startsWith(prefix)) { tainted = true; break; } }
    }
    if (!tainted && arg.kind === 'member' && arg.object?.kind === 'ident') {
      const base = arg.object.name;
      if (callerTaintedVars.has(base) || callerTaintedVars.has(`${base}.${arg.prop}`)) tainted = true;
    }
    if (!tainted && typeof isArgTaintedExpr === 'function' && isArgTaintedExpr(arg)) tainted = true;
    if (tainted) out.add(paramNames[i]);
  }
  return out;
}
