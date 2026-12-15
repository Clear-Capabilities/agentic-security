// Cross-file call graph from the JS/TS IR.
//
// Resolves call sites to callee function IDs. Resolution rules (best-effort):
//   1. Direct function call to a name defined in the same file → resolve to that fn.
//   2. Method call `obj.foo()` where obj is a class instance with a known
//      method `foo` in the same file → resolve to that method.
//   3. Module-imported name: look up in another file's exports.
//   4. Anything else → unresolved; the dataflow engine treats the callee as
//      an opaque sink for taint.

// Resolve whatever a caller has — a qid string or an already-resolved record —
// into the function record.
//
// `resolve()` returns a qid STRING (edges[].callee holds qids, and the C/C++
// qualified-name path depends on that), but several dataflow call sites want the
// record so they can bind parameters and compute a summary on demand. Those
// sites previously tested `resolved && resolved.qid`, which is never true for a
// string, so the record was always null: parameters never bound, summaries were
// never computed, and the callback path never ran. This helper is the bridge.
//
// Tolerant of a record so a future caller that already has one still works.
export function functionRecord(callGraph, resolved) {
  if (!resolved || !callGraph) return null;
  if (typeof resolved === 'object') return resolved.qid ? resolved : null;
  if (typeof resolved !== 'string') return null;
  const fns = callGraph.functions;
  if (!fns || typeof fns.get !== 'function') return null;
  return fns.get(resolved) || null;
}

import { buildModuleIndex } from './module-resolver.js';

export function buildCallGraph(perFileIR, fileContents, opts = {}) {
  // The TypeScript type checker's answer for a call, by file, line and callee name (ir/index.js `checkerCalleeQids`): exact where present.
  const checkerCallees = opts && opts.checkerCallees instanceof Map ? opts.checkerCallees : null;
  const checkerCallee = (file, line, name) => {
    if (!checkerCallees || !file || !name || typeof name !== 'string') return null;
    const per = checkerCallees.get(file);
    if (!per) return null;
    return per.get(`${line}:${name.split('.').pop()}`) || null;
  };
  const functions = new Map();
  const byNameInFile = new Map();
  const classMethods = new Map();
  // Every definition behind a `Class.method` key, so an overloaded method can be chosen by arity instead of
  // by whichever overload was indexed last (`classMethods` keeps that last-wins entry as the fallback).
  const classMethodsAll = new Map();
  const bareTailAllInFile = new Map();
  // Re-export resolution: track `export { x } from './y'` and `module.exports = require('./y')`
  const reexportMap = new Map();
  if (fileContents) {
    for (const [file, code] of Object.entries(fileContents)) {
      if (!code || typeof code !== 'string') continue;
      for (const m of code.matchAll(/export\s*\{\s*([^}]+)\s*\}\s*from\s*['"]([^'"]+)['"]/g)) {
        const names = m[1].split(',').map(n => n.trim().split(/\s+as\s+/));
        for (const [orig, alias] of names) {
          reexportMap.set(`${file}::${alias || orig}`, { sourceFile: m[2], sourceName: orig.trim() });
        }
      }
      const cjsReexport = code.match(/module\.exports\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/);
      if (cjsReexport) reexportMap.set(`${file}::*`, { sourceFile: cjsReexport[1], sourceName: '*' });
    }
  }

  // Taint-engine PRD P1: per-file bare-tail index. Java's fn.name is
  // class-qualified ("App.buildCmd"), so byNameInFile's exact-match lookup
  // above never matches a bare call site's callee ("buildCmd") — the most
  // idiomatic Java call shape (private-helper delegation) was permanently
  // unresolved. Scoped per-file (not project-wide) and refuses to guess on
  // a same-file collision, mirroring the existing `~bare~`-key
  // ambiguity-refusal pattern the C++ qualified-name index already uses —
  // a wrong edge invents a data-flow path that doesn't exist, worse than a
  // missing one.
  const bareTailInFile = new Map(); // file -> Map<bareTail, qid|null>

  // PRD W1 (SARD_80_F1_EXECUTION_PRD.md) — `--scramble-identifiers` renames
  // every class to a lowercase `case_<hash>` token, so the qid's middle
  // `::ClassName::` segment no longer starts with an uppercase letter even
  // though it IS still a real, structurally-declared class. Wherever a
  // file's own parser emits real `ir.classes` facts (Java/C#, today —
  // Python/PHP/Ruby/Go/Kotlin don't yet, tracked as W1.1), trust THAT
  // instead of a capitalization guess: a name is a real class if and only
  // if it was independently parsed as a class declaration, which is exactly
  // as true under scrambled names as under real ones (the class-declaration
  // parser doesn't care about capitalization either). Falls back to the old
  // PascalCase heuristic for files whose language doesn't emit ir.classes
  // yet, so nothing regresses ahead of W1.1 landing per-language.
  const knownClassNamesByFile = new Map();
  for (const file of Object.keys(perFileIR || {})) {
    const ir = perFileIR[file];
    if (ir && Array.isArray(ir.classes) && ir.classes.length) {
      knownClassNamesByFile.set(file, new Set(ir.classes.map(c => c.name)));
    }
  }

  for (const file of Object.keys(perFileIR || {})) {
    const ir = perFileIR[file];
    if (!ir || !ir.functions) continue;
    byNameInFile.set(file, new Map());
    bareTailInFile.set(file, new Map());
    bareTailAllInFile.set(file, new Map());
    const knownClasses = knownClassNamesByFile.get(file);
    for (const fn of ir.functions) {
      functions.set(fn.qid, fn);
      byNameInFile.get(file).set(fn.name, fn.qid);
      const m = fn.qid.match(/::(\w+)::(\w+)@/);
      if (m) {
        const isRealClass = knownClasses ? knownClasses.has(m[1]) : /^[A-Z]/.test(m[1]);
        if (isRealClass) {
          const key = `${m[1]}.${m[2]}`;
          classMethods.set(key, fn.qid);
          if (!classMethodsAll.has(key)) classMethodsAll.set(key, []);
          classMethodsAll.get(key).push(fn.qid);
        }
      }
      if (fn.name && fn.name.includes('.')) {
        const tail = fn.name.split('.').pop();
        const fileMap = bareTailInFile.get(file);
        const allMap = bareTailAllInFile.get(file);
        if (!allMap.has(tail)) allMap.set(tail, []);
        allMap.get(tail).push(fn.qid);
        if (fileMap.has(tail)) {
          const cur = fileMap.get(tail);
          if (cur !== null && cur !== fn.qid) fileMap.set(tail, null); // ambiguous — refuse to guess
        } else {
          fileMap.set(tail, fn.qid);
        }
      }
    }
  }

  // Project-wide qualified-name index. C++ splits declaration from definition
  // (`Foo::bar` declared in a header, defined in a .cpp), so a file-local
  // lookup resolves almost nothing. Definitions take precedence over
  // declarations, which are indexed only as a fallback. Two DISTINCT
  // definitions sharing one qname (unqualified `static`/internal-linkage
  // helpers with the same name in different .cpp files are common in C) must
  // refuse to resolve rather than pick whichever was indexed first — a wrong
  // edge invents a data-flow path that doesn't exist, which is worse than a
  // missing one.
  //
  // Also tracks which files actually emit `qname` (C/C++ today) so resolution
  // below can require the CALLING function to be from a qname-bearing file —
  // otherwise a JS/Python/etc. call site whose bare name happens to collide
  // with a C++ method (`f.read(...)` vs `File::read`) would fabricate a
  // cross-language edge that has no relationship to the real callee.
  const byQname = new Map();
  const qnameFiles = new Set();
  for (const [file, ir] of Object.entries(perFileIR || {})) {
    for (const fn of (ir && ir.functions) || []) {
      if (!fn.qname) continue;
      qnameFiles.add(file);
      const existing = byQname.get(fn.qname);
      if (existing === undefined) {
        byQname.set(fn.qname, fn);
      } else if (existing === null) {
        // Already flagged ambiguous by an earlier collision — stays refused.
      } else if (existing.isDeclaration && !fn.isDeclaration) {
        // Declaration seen first, this is its definition — the normal
        // header/source pairing, not ambiguity.
        byQname.set(fn.qname, fn);
      } else if (!existing.isDeclaration && fn.isDeclaration) {
        // Definition already indexed; a later declaration changes nothing.
      } else if (!existing.isDeclaration && !fn.isDeclaration && existing.qid !== fn.qid) {
        // Two distinct definitions under the same qname — refuse to guess.
        byQname.set(fn.qname, null);
      }
      // (Two declarations with no definition yet: leave the first: neither
      // resolves anyway since `isDeclaration` blocks the direct-key return.)

      // Also index the bare method name so `b->fill(p)` — which carries no
      // class qualification at the call site — can still find `Buffer::fill`,
      // but only when that bare name is unambiguous project-wide.
      const bare = fn.qname.includes('::') ? fn.qname.split('::').pop() : null;
      if (bare) {
        const key = `~bare~${bare}`;
        if (byQname.has(key)) {
          const cur = byQname.get(key);
          if (cur !== null && cur.qname !== fn.qname) {
            byQname.set(key, null); // ambiguous — refuse to guess
          } else if (cur && cur.isDeclaration && !fn.isDeclaration) {
            // Same method, declaration seen first — a later definition must
            // still win, exactly as the direct qname index above.
            byQname.set(key, fn);
          }
        } else {
          byQname.set(key, fn);
        }
      }
    }
  }

  // Qualified-name resolution (C++ header/source pairing). Try the name as
  // written, then its dotted form re-expressed with `::`, then the
  // unambiguous bare name. Returns a qid or null — never a bodiless
  // declaration's qid, and never a guess when a bare name is ambiguous.
  function resolveQname(name) {
    if (!name) return null;
    const direct = byQname.get(name);
    if (direct && !direct.isDeclaration) return direct.qid;
    const colonised = name.replace(/\./g, '::');
    const viaColon = byQname.get(colonised);
    if (viaColon && !viaColon.isDeclaration) return viaColon.qid;
    const bare = name.includes('.') || name.includes('::')
      ? name.split(/[.:]+/).pop()
      : name;
    const viaBare = byQname.get(`~bare~${bare}`);
    if (viaBare && !viaBare.isDeclaration) return viaBare.qid;
    return null;
  }

  // E2-02: import-aware resolution. A call whose head identifier is an import binding is resolved by following the program's own
  // import/export statements (exact, bounded, cycle-safe). It never throws: a failure to build the index leaves the older name-based
  // resolution exactly as it was.
  let moduleIndex = null;
  if (fileContents) { try { moduleIndex = buildModuleIndex(fileContents, perFileIR); } catch { moduleIndex = null; } }
  const viaImport = (callerFile, name) => {
    if (!moduleIndex || !callerFile) return null;
    try { return moduleIndex.resolveCall(callerFile, name); } catch { return null; }
  };

  // Resolve each call site.
  const edges = []; // { caller, site, callee, ambiguous? }
  for (const fn of functions.values()) {
    for (const c of (fn.calls || [])) {
      if (!c.callee) { edges.push({ caller: fn.qid, site: c.site, callee: null, line: c.line }); continue; }
      // -1. The type checker resolved this call to a declaration in the scanned project (TypeScript; review item 5).
      const viaChecker = checkerCallee(fn.file, c.line, c.callee);
      if (viaChecker && functions.has(viaChecker)) { edges.push({ caller: fn.qid, site: c.site, callee: viaChecker, calleeName: c.callee, line: c.line, via: 'type-checker' }); continue; }
      // 0. Import binding (E2-02): explicit evidence beats every name-based rule below. A binding to an external package or builtin resolves
      // to nothing, so a same-named function elsewhere in the project can no longer be taken for it.
      const imp = viaImport(fn.file, c.callee);
      if (imp && imp.status === 'resolved') { edges.push({ caller: fn.qid, site: c.site, callee: imp.qid, calleeName: c.callee, line: c.line, via: 'import', hops: imp.hops }); continue; }
      if (imp && imp.status === 'external') { edges.push({ caller: fn.qid, site: c.site, callee: null, calleeName: c.callee, line: c.line, external: true }); continue; }
      // 1. Direct name in same file
      const sameFileMap = byNameInFile.get(fn.file);
      const resolved = sameFileMap?.get(c.callee) ||
                       classMethods.get(c.callee) ||
                       // 2. ClassName.method form
                       (c.callee.includes('.') ? classMethods.get(c.callee) : null) ||
                       // 2b. Bare-tail fallback, same file only, refuses to
                       // guess on ambiguity (see bareTailInFile above).
                       (!c.callee.includes('.') ? (bareTailInFile.get(fn.file)?.get(c.callee) || null) : null) ||
                       // 2c. `this.method(...)` same-instance call. The
                       // OPPOSITE asymmetry from 2b: there the FUNCTION name
                       // carries a qualifier (Java's class-qualified `fn.name`)
                       // and the call site is bare; here the call site carries
                       // a qualifier (`this.`) and `fn.name` is bare (C#'s
                       // `parser-cs.js`, and any other hand-rolled parser that
                       // lowers `this.foo(...)` to the literal dotted string
                       // "this.foo" rather than stripping the receiver).
                       // Found via the SARD C# benchmark: a same-class helper
                       // call written as `this.badSink(data)` — an extremely
                       // common idiom — never resolved, silently blocking
                       // interprocedural taint into the helper for every sink
                       // inside it, across every CWE. `this.` unambiguously
                       // means "a member of the CURRENT instance", so
                       // resolving it to a same-file method of the same name
                       // is an exact, intentionally-qualified match — not a
                       // guess — and runs unconditionally like 2b, never
                       // gated behind `allowTailGuess`. Falls back to the
                       // SAME bareTailInFile index 2b uses (not just a direct
                       // sameFileMap hit) because `fn.name` may ALSO be
                       // class-qualified (once a parser records the
                       // enclosing class, e.g. C#'s post-class-tracking-fix
                       // `"ClassName.method"`) — without this fallback, a
                       // `this.`-call would stop resolving the moment a
                       // parser started producing class-qualified names.
                       (/^this\.\w+$/.test(c.callee)
                         ? (sameFileMap?.get(c.callee.slice(5)) || bareTailInFile.get(fn.file)?.get(c.callee.slice(5)) || null)
                         : null) ||
                       // 3. Cross-TU qualified-name index (C++ header/source
                       // pairing) — gated on the CALLER carrying a `qname`
                       // (only parser-cpp.js emits one) so a same-named call
                       // in another language's file can never bind here.
                       (fn.qname ? resolveQname(c.callee) : null) ||
                       null;
      edges.push({ caller: fn.qid, site: c.site, callee: resolved, calleeName: c.callee, line: c.line });
    }
  }

  // Reverse index: callee → callers.
  const callersOf = new Map();
  for (const e of edges) {
    if (!e.callee) continue;
    if (!callersOf.has(e.callee)) callersOf.set(e.callee, []);
    callersOf.get(e.callee).push(e);
  }
  // A candidate qid is cross-language-unsafe for a given caller when it
  // carries a `qname` (only parser-cpp.js emits one) and the caller cannot
  // itself be established as a qname-bearing (C/C++) file. Without this, the
  // GENERIC fallbacks below — which predate the qname index and were built
  // for same-language bare-name collisions (Roadmap #3) — would let a
  // same-named call from any other language bind to a C++ definition just
  // because both happen to share a bare identifier (`f.read()` in JS vs.
  // `File::read` in C++): a fabricated cross-language edge, reached through
  // these older, coarser lookups BEFORE the qname-specific gate further down
  // is ever consulted.
  // Name -> candidate qids across all files, in the order the file tables were
  // built. The permissive lookups below used to walk EVERY file's table for each
  // name that was not found locally, which is every call to a library method
  // (`push`, `get`, `map`): thousands of names times hundreds of files. Visiting
  // only the tables that hold the name, in the same order, returns the same
  // first usable candidate.
  const qidsByName = new Map();
  // Every definition per name, overloads included (the per-file tables above keep one qid per name), used only
  // to choose among overloads by arity; the first-match walks below keep reading the per-file tables.
  const allByName = new Map();
  for (const fn of functions.values()) {
    if (!fn || !fn.name) continue;
    if (!allByName.has(fn.name)) allByName.set(fn.name, []);
    allByName.get(fn.name).push(fn.qid);
  }
  for (const m of byNameInFile.values()) {
    for (const [nm, q] of m) {
      let l = qidsByName.get(nm);
      if (!l) { l = []; qidsByName.set(nm, l); }
      l.push(q);
    }
  }
  // Re-export entries that can match a name (the key ends with `::<name>`, or the
  // source name equals it), by index into the insertion order.
  const reexportEntries = [...reexportMap];
  const reexportCandidates = new Map();
  if (reexportEntries.length) {
    const addCand = (nm, i) => { let l = reexportCandidates.get(nm); if (!l) { l = new Set(); reexportCandidates.set(nm, l); } l.add(i); };
    reexportEntries.forEach(([key, v], i) => {
      let at = key.indexOf('::');
      while (at >= 0) { addCand(key.slice(at + 2), i); at = key.indexOf('::', at + 1); }
      addCand(v.sourceName, i);
    });
  }
  function isCrossLanguageUnsafe(qid, callerFile) {
    const cand = qid && functions.get(qid);
    if (!cand || !cand.qname) return false;
    return !(callerFile && qnameFiles.has(callerFile));
  }

  // Premortem #7: expose a name→qid resolver so the taint engine can ask
  // the call graph for the callee's qid at the assign-from-call site.
  // Same precedence as the edge resolution above (same-file ident wins,
  // ClassName.method falls back).
  //
  // `allowTailGuess` gates the ONE step in this precedence chain that is a
  // genuine guess rather than an exact or qualified match: given a dotted
  // name with no other match, strip it to its last segment and match ANY
  // same-named function project-wide (`loader.read()` -> `read`). That
  // invents a call edge with no real relationship to the call site — a
  // false positive, which is worse than the false negative of skipping it.
  // Every OTHER branch here (same-file, ClassName.method, re-export,
  // cross-TU qualified name) is an exact or intentionally-qualified match,
  // never a bare-name guess, so they run regardless of the flag.
  //
  // This one function is the single source of truth for both behaviours —
  // `resolve()` and `resolveKnownCallee()` below are thin wrappers over it —
  // so a caller can never drift from the rule by re-implementing it (this
  // recurred once already: two dataflow call sites reintroduced the guess
  // that `dataflow/engine.js` had already been fixed to avoid, simply
  // because the guard lived only in that one file's helper instead of here).
  // Among several definitions of one name (overloads), the one whose parameter count equals the call's
  // argument count, when exactly one does. Varargs and same-arity overloads leave this undecided (null).
  function byArity(cands, argCount) {
    if (!Array.isArray(cands) || cands.length < 2 || typeof argCount !== 'number') return null;
    // A Python method's `self`/`cls` is supplied by the receiver, not the argument list.
    const arity = (f) => { const p = f.params; const recv = p.length && (p[0] === 'self' || p[0] === 'cls') && /\.py$/i.test(f.file || '') && /::\w+::/.test(f.qid || ''); return p.length - (recv ? 1 : 0); };
    const exact = cands.filter((q) => { const f = functions.get(q); return f && Array.isArray(f.params) && arity(f) === argCount; });
    return exact.length === 1 ? exact[0] : null;
  }
  function _resolveImpl(name, callerFile, allowTailGuess, argCount) {
    if (!name || typeof name !== 'string') return null;
    {
      const imp = viaImport(callerFile, name);
      if (imp && imp.status === 'resolved') return imp.qid;
      if (imp && imp.status === 'external') return null;
    }
    // Roadmap #3: same-file preference. A bare name (`handler`, `save`,
    // `query`) defined in several files would otherwise resolve to whichever
    // file Map is iterated first, mis-targeting interprocedural taint to a
    // same-named function in an unrelated file. When the caller's own file
    // defines the name, that is overwhelmingly the intended callee — prefer
    // it. Backward-compatible: with no callerFile (or no local match) the
    // original resolution order is unchanged, so no edge is ever dropped.
    // (No cross-language guard needed here: a same-file match means the
    // candidate and caller share one file, hence one parser — if the
    // candidate carries a `qname`, callerFile is necessarily a qname file.)
    if (callerFile) {
      const local = byNameInFile.get(callerFile);
      if (local && local.has(name)) return local.get(name);
      // Bare-tail fallback, same file only (see bareTailInFile above) — an
      // exact or intentionally-qualified match, not a guess: it is scoped
      // to the caller's own file and already refuses ambiguity at index-
      // build time, so it runs unconditionally like the other exact-match
      // branches, not gated behind allowTailGuess.
      if (!name.includes('.')) {
        const tail = bareTailInFile.get(callerFile)?.get(name);
        if (tail) return tail;
        // Same-file overloads were refused as ambiguous; the call's arity may settle it.
        if (tail === null) { const pick = byArity(bareTailAllInFile.get(callerFile)?.get(name), argCount); if (pick) return pick; }
      }
      // `this.method(...)` same-instance call — see the identical branch
      // and its full rationale in the `edges` loop above. Exact match, same
      // file only, unconditional (not gated behind allowTailGuess). Also
      // falls back to bareTailInFile for a class-qualified `fn.name` — see
      // the matching comment on the `edges`-loop branch.
      if (/^this\.\w+$/.test(name)) {
        const tail = name.slice(5);
        const viaThis = local?.get(tail) || bareTailInFile.get(callerFile)?.get(tail);
        if (viaThis) return viaThis;
      }
    }
    const named = qidsByName.get(name) || [];
    // Overloads share a name; the call's arity picks among them before the first-indexed one is taken.
    const namedByArity = byArity(allByName.get(name), argCount);
    if (namedByArity && !isCrossLanguageUnsafe(namedByArity, callerFile)) return namedByArity;
    for (const q of named) {
      if (!isCrossLanguageUnsafe(q, callerFile)) return q;
    }
    if (classMethods.has(name) && !isCrossLanguageUnsafe(classMethods.get(name), callerFile)) {
      return byArity(classMethodsAll.get(name), argCount) || classMethods.get(name);
    }
    if (allowTailGuess && name.includes('.')) {
      const tail = name.split('.').slice(-1)[0];
      for (const q of qidsByName.get(tail) || []) {
        if (!isCrossLanguageUnsafe(q, callerFile)) return q;
      }
    }
    // Follow re-exports: if name was re-exported from another file, resolve there
    const reCands = reexportCandidates.get(name);
    if (reCands) {
      for (const i of [...reCands].sort((a, b) => a - b)) {
        const { sourceName } = reexportEntries[i][1];
        for (const q of qidsByName.get(sourceName) || []) {
          if (!isCrossLanguageUnsafe(q, callerFile)) return q;
        }
      }
    }
    // Cross-TU qualified-name index (C++ header/source pairing) — runs after
    // all existing rules and only matches functions carrying a `qname`. Gated
    // on the CALLER's file, not just the candidate: only resolve when
    // `callerFile` is itself a file that emits `qname` (C/C++ today), so a
    // same-named call from a different language can never bind to a C++
    // definition just because the candidate index has an entry.
    if (callerFile && qnameFiles.has(callerFile)) {
      const viaQname = resolveQname(name);
      if (viaQname) return viaQname;
    }
    return null;
  }
  // Permissive: includes the bare-tail guess. Existing callers that already
  // accept that tradeoff (or pre-date this split) keep this name.
  function resolve(name, callerFile, argCount) {
    return _resolveImpl(name, callerFile, true, argCount);
  }
  // Safe-by-default: every match is exact or explicitly qualified; never
  // invents an edge by guessing from a dotted name's last segment. This is
  // the entry point new callers should reach for — anything resolving a
  // callee purely to build/query a reverse call graph (who calls whom) has
  // no use for a guessed edge, since a wrong one fabricates a dataflow path
  // that does not exist.
  function resolveKnownCallee(name, callerFile, argCount) {
    return _resolveImpl(name, callerFile, false, argCount);
  }
  return { functions, edges, callersOf, resolve, resolveKnownCallee, moduleIndex, checkerCallee };
}
