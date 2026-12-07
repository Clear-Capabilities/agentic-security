// Class Hierarchy Analysis (CHA) — JS/TS (P1.2).
//
// Walks the Babel ASTs across the project to build:
//
//   classDefs:    Map<className, { file, line, methods, fields, extends?, implements? }>
//   methodOwners: Map<methodQid, className>
//   typeOfVar:    Map<file::scope::varName, className>  — assignment-time type
//                                                          inference (simple, no
//                                                          flow analysis)
//
// The output is consumed by the dataflow engine's receiver-sensitivity layer
// (`receiver-context.js`) and by `callgraph.js` to refine virtual-call resolution.
//
// Scope of this v1: shallow analysis. We DON'T resolve:
//   - polymorphic types (T<U>),
//   - cross-file class inheritance via dynamic imports,
//   - mixins (Object.assign / class factories),
//   - prototype-based assignments outside `class` declarations.
//
// What we DO catch:
//   - `class Foo {}` declarations + their method signatures.
//   - `class Bar extends Foo {}` extends relationships.
//   - `let x = new Foo()` typed-LHS inference — and ONLY this shape. The
//     assign's RHS must be a call with `isNew: true` and a bare PascalCase
//     (or already-known-class) identifier callee.
//
// What this header used to claim and the code has never done (corrected in
// whole-branch review; do not re-add the claim without the code):
//   - `const x: Foo = ...` TS-annotated-LHS inference — NOT implemented. A
//     TS type annotation never reaches typeOfVar.
//   - `function buildFoo(): Foo { ... }` typed-return inference — NOT
//     implemented. `const x = buildFoo()` is untyped (correctly: it is a
//     plain call, not a `new`), so classOfVar returns null for `x`.
// Both are "unknown", which downstream consumers must treat as permissive.

const _AST_CACHE = new WeakMap();

/**
 * Build the CHA over a perFileIR map (file → parsed IR with raw AST attached
 * under `_ast`). When AST isn't attached, fall back to the IR's own
 * structural hints (class names appearing in qids).
 *
 * `callGraph` (optional, from `../ir/callgraph.js#buildCallGraph`) enables
 * one additional, otherwise-skipped pass: cross-call-site parameter type
 * inference from the argument a caller actually passes (see that pass's own
 * header comment below for the full rationale). Every existing caller that
 * only ever passed `perFileIR` keeps working unchanged — the pass simply
 * doesn't run without it.
 */
export function buildClassHierarchy(perFileIR, callGraph) {
  const classes = new Map();       // className -> { file, line, methods, extends }
  const methodOwners = new Map();  // qid -> className
  const typeOfVar = new Map();     // file::scope::var -> className
  // A variable assigned two DIFFERENT constructed types within one function
  // must never resolve to either — same "refuse to guess on ambiguity"
  // convention `_localVarConstructedTypes` (parser-java.js/parser-cs.js)
  // already enforces at parse time for the callee-string-rewrite path. This
  // map had NO ambiguity tracking of its own (last assign silently won) —
  // latent since day one, but never exercised for hand-rolled-parser
  // languages because `_resolveMemberCalleeViaCHA` (engine.js) only ever
  // consulted `classOfVar` for the Babel `{kind:'member'}` shape (JS-only)
  // until PRD W2.5 extended it to flat dotted-string callees too. Caught by
  // `test/catalog-cs-p1.test.js`'s existing ambiguity-refusal regression
  // test the moment that extension shipped.
  const ambiguousVarKeys = new Set();
  const localNames = new Map();    // fn qid -> the names it binds (parameters, assignment targets)
  const moduleVars = new Map();    // file -> Map(var -> className) for module-level declared or constructed types

  if (!perFileIR || typeof perFileIR !== 'object') {
    return { classes, methodOwners, typeOfVar, localNames, moduleVars };
  }

  for (const [file, ir] of Object.entries(perFileIR)) {
    if (!ir) continue;
    // Language-neutral inheritance input. A parser may attach a `classes`
    // array to its IR record; parser-cpp.js does. Nothing else populates
    // `extends`, for any language, so this is purely additive.
    if (Array.isArray(ir.classes)) {
      for (const c of ir.classes) {
        if (!c || !c.name) continue;
        let cls = classes.get(c.name);
        if (!cls) {
          cls = { name: c.name, file, line: c.line || 0, methods: new Set(), extends: null, bases: [], fields: new Set(), fieldTypes: new Map() };
          classes.set(c.name, cls);
        }
        if (!cls.bases) cls.bases = [];
        if (!cls.fields) cls.fields = new Set();
        // v1 keeps a single base: the CHA walk in resolveMethod follows one
        // chain. Multiple inheritance is flattened to the first base, which is
        // a deliberate over-simplification recorded in PRD §6.8.
        if (!cls.extends && Array.isArray(c.bases) && c.bases.length) {
          cls.extends = c.bases[0];
        }
        // Full base/interface list (SARD_80_F1_SCANNER_PRD.md — abstract/
        // interface-receiver dispatch, Juliet flow variants 81/82): `extends`
        // above follows exactly one chain for resolveMethod's walk, but a
        // receiver typed as an INTERFACE (`IAction b = new BadImpl();`) needs
        // to know every implemented name, not just the first. Purely additive
        // — nothing previously read `cls.bases`.
        if (Array.isArray(c.bases)) {
          for (const b of c.bases) if (b && !cls.bases.includes(b)) cls.bases.push(b);
        }
        // Declared field names (SARD_80_F1_SCANNER_PRD.md — cross-method field
        // taint, Juliet flow variants 45/65-68): lets the taint engine tell a
        // field write (`sf = data;`, `this.inst = data;`) apart from an
        // ordinary local variable with the same name in a DIFFERENT method of
        // the same class, without which a field write in one method could
        // never be told to taint a read in another. Merged across every file
        // that contributes to this class (partial classes, or a parser that
        // emits one `ir.classes` entry per method's enclosing file).
        if (Array.isArray(c.fields)) {
          for (const f of c.fields) if (f) cls.fields.add(f);
        }
        if (!cls.fieldTypes) cls.fieldTypes = new Map();
        if (c.fieldTypes && typeof c.fieldTypes === 'object') {
          for (const [f, t] of Object.entries(c.fieldTypes)) if (f && t && !cls.fieldTypes.has(f)) cls.fieldTypes.set(f, t);
        }
      }
    }
    if (!Array.isArray(ir.functions)) continue;
    // Recover class names from method qids. Two shapes are recognized:
    //   1. "Foo.bar@line#hash" — class and method dot-joined in the qid's
    //      last segment (parser-cpp.js's convention).
    //   2. "<file>::ClassName::method@line#hash" — class and method as
    //      separate `::`-joined qid segments (parser-js.js's and
    //      parser-java.js's ACTUAL convention — this was previously
    //      unrecognized, which silently left `classes` permanently empty
    //      for JS/Java, making resolveMethod() a no-op for those languages;
    //      the only prior test for this coded the dot-joined shape by hand
    //      rather than checking real parser output, which is how the gap
    //      went uncaught. See test/receiver-type-and-nested-calls.test.js's
    //      "registers a real JS class method from actual parser output"
    //      regression test.)
    for (const fn of ir.functions) {
      if (!fn.qid) continue;
      const segs = fn.qid.split('::');
      const tail = segs[segs.length - 1] || '';
      const dotIdx = tail.indexOf('.');
      let className = null;
      let methodName = null;
      if (dotIdx > 0) {
        className = tail.slice(0, dotIdx);
        methodName = tail.slice(dotIdx + 1).replace(/@\d+#[0-9a-f]+$/, '');
      } else if (segs.length >= 3 && (classes.has(segs[segs.length - 2]) || /^[A-Z]/.test(segs[segs.length - 2]))) {
        // PRD W1 (SARD_80_F1_EXECUTION_PRD.md) — `classes` was already
        // populated from this file's real `ir.classes` structural facts
        // above (lines 57-94), so `classes.has(...)` recognizes a scrambled
        // class name (`case_<hash>`, no longer PascalCase) exactly as
        // reliably as a real one. The `/^[A-Z]/` fallback stays for
        // languages that don't emit `ir.classes` yet (JS/Python/PHP/Ruby/Go/
        // Kotlin — W1.1) so an ordinary nested-function scope segment still
        // doesn't misfire there, same as before this change.
        className = segs[segs.length - 2];
        // Two sequential strips, not one `(#[0-9a-f]+)?` optional group: the
        // combined form is flagged by this project's own self-scan gate
        // (engine.js's safe-regex-backed ReDoS heuristic says unsafe; the
        // NFA-based analyzer in sast/redos-nfa.js says safe — no genuine
        // superlinear ambiguity exists here, safe-regex's star-height
        // heuristic is just coarser). Splitting into two definitively-safe
        // regexes (each independently passes both checkers) is behavior-
        // identical — verified against "tail@5#hash" and "tail@5" — and
        // avoids relying on any one detector's judgment call.
        methodName = tail.replace(/#[0-9a-f]+$/, '').replace(/@\d+$/, '');
      }
      if (!className || !methodName) continue;
      methodOwners.set(fn.qid, className);
      let cls = classes.get(className);
      if (!cls) {
        cls = { name: className, file, line: fn.line || 0, methods: new Set(), extends: null, bases: [], fields: new Set() };
        classes.set(className, cls);
      }
      cls.methods.add(methodName);
    }
    // Try to recover `let x = new Foo(...)` typing — we walk the IR's
    // assign nodes for any call whose callee starts with a known class name.
    for (const fn of ir.functions) {
      const cfg = fn.cfg;
      if (!cfg || !cfg.nodes) continue;
      for (const id of Object.keys(cfg.nodes)) {
        const n = cfg.nodes[id];
        if (!n || n.kind !== 'assign') continue;
        const src = n.source;
        if (!src || src.kind !== 'call') continue;
        // `new Foo()` is shaped as { kind: 'call', callee: { kind: 'ident', name: 'Foo' }, isNew: true }
        // `isNew` is REQUIRED, not optional: without it a plain call to a
        // PascalCase-named function (`let x = SomeFactoryFn()`) is
        // indistinguishable from a real constructor call and silently
        // mistypes `x` as class `SomeFactoryFn`. That mistype then flows
        // into the dataflow engine's receiver-type gate, where a wrong
        // "confidently resolved" type can suppress a real finding. Same
        // `n.source.isNew` test collectInstantiatedClasses uses below.
        if (!src.isNew) continue;
        // SARD_80_F1_SCANNER_PRD.md §9/§15.1: the Babel-only `{kind:'ident'}`
        // shape below is what parser-js.js emits for `new Foo()`. Every
        // hand-rolled parser (C#, Go, PHP, Ruby, Kotlin, Java-CST — see
        // ../ir/CLAUDE.md's IR shape contract: `callee: string|expr`) instead
        // emits a flat, possibly dot-joined STRING callee for a `new`
        // expression (e.g. `"DirectorySearcher"`, or a fully-qualified
        // `"System.DirectoryServices.DirectorySearcher"`). Before this fix
        // `classOfVar` was silently a permanent no-op for every one of those
        // languages — not merely incomplete, since the only caller-visible
        // effect of "unknown" and "wrong" is identical (both return null) —
        // discovered while wiring `receiverTypeIn`-based sink matching for a
        // C# write-sink (`cs-directorysearcher-filter`) and finding
        // `callContext._cha` present but every lookup coming back null even
        // for the exact `var x = new DirectorySearcher()` shape this
        // function's own header comment describes as supported.
        const callee = src.callee;
        const className = callee?.kind === 'ident' ? callee.name
          : typeof callee === 'string' ? (callee.includes('.') ? callee.slice(callee.lastIndexOf('.') + 1) : callee)
          : null;
        if (!className) continue;
        if (classes.has(className) || /^[A-Z]/.test(className)) {
          // Convention: PascalCase `new` callees treated as constructors.
          const target = typeof n.target === 'string' ? n.target : null;
          if (target) {
            const key = `${file}::${fn.qid}::${target}`;
            if (ambiguousVarKeys.has(key)) continue;
            if (typeOfVar.has(key) && typeOfVar.get(key) !== className) {
              ambiguousVarKeys.add(key);
              typeOfVar.delete(key);
            } else {
              typeOfVar.set(key, className);
            }
          }
        }
      }
    }
    // PRD W2.5 (SARD_80_F1_EXECUTION_PRD.md) — a PARAMETER's declared type is
    // just as real a type binding as a local `let x = new Foo()`, and it's
    // Juliet's OWN dominant abstract/interface dispatch idiom: the "runTest"
    // driver constructs the concrete (bad/good) instance and passes it as a
    // parameter to a helper that invokes the virtual method — `_localVarConstructedTypes`
    // (parser-java.js/parser-cs.js) only ever sees the CONSTRUCTOR site, not
    // this call site, so `b` in `void helper(BaseType b, ...) { b.action(x); }`
    // was completely untyped. Reuses the EXACT same `typeOfVar` map and key
    // shape `classOfVar` already reads — no new lookup mechanism, so every
    // existing consumer (engine.js's `_resolveMemberCalleeViaCHA` once it
    // learns to read a flat dotted-string callee, `receiver-context.js`)
    // benefits with no changes on their end. Only populated when
    // `fn.paramTypes` exists (currently parser-java.js; parser-cs.js is a
    // candidate follow-up, same shape). Deliberately does NOT overwrite an
    // existing binding for the same key — a parameter name can never collide
    // with a local var name in the same scope in Java, so this is purely
    // additive, but the guard costs nothing and documents the intent.
    for (const fn of ir.functions) {
      if (!fn.paramTypes) continue;
      for (const [paramName, paramType] of Object.entries(fn.paramTypes)) {
        const key = `${file}::${fn.qid}::${paramName}`;
        if (!typeOfVar.has(key) && !ambiguousVarKeys.has(key)) typeOfVar.set(key, paramType);
      }
    }
    // SARD_80_F1 W4: a local's DECLARED type (`PrintWriter out =
    // response.getWriter();`, parser-java.js's `declaredType` on the assign
    // node) is the third source of a type binding, alongside a constructor
    // call above and a parameter's declared type. This is Java's dominant
    // "get an object via a factory/getter method, not `new`" idiom — the
    // constructor pass above can never see it (there is no `new` at all).
    // Deliberately consulted via `receiverTypeIn` only (additive — see
    // `catalog.js`'s `java-writer-*` entries), never via the destructive
    // callee-string rewrite `parser-java.js`'s `_localVarConstructedTypes`
    // does for constructor types: that mechanism was tried for declared
    // types too and reverted after it broke an unrelated, name-scoped
    // catalog entry (see its own comment). Populated by both
    // parser-java.js and parser-cs.js (C#'s `Type x = expr;` decl-typeClause
    // capture, same field name and rationale).
    for (const fn of ir.functions) {
      if (!fn.cfg || !fn.cfg.nodes) continue;
      // Every name the function binds itself (parameters and assignment targets), typed or not: the field
      // fallback in classOfVar must not apply to a name the function shadows.
      const bound = new Set((fn.params || []).map((p) => (typeof p === 'string' ? p : p && p.name)).filter(Boolean));
      for (const node of Object.values(fn.cfg.nodes)) {
        if (node.kind === 'assign' && typeof node.target === 'string' && !node.target.includes('.')) bound.add(node.target);
        if (node.kind !== 'assign' || !node.declaredType || typeof node.target !== 'string' || node.target.includes('.')) continue;
        const key = `${file}::${fn.qid}::${node.target}`;
        if (!typeOfVar.has(key) && !ambiguousVarKeys.has(key)) typeOfVar.set(key, node.declaredType);
        if (fn.name === '<module>') {
          // A module-level `svc = Service()` is read by every function of the file that does not bind the name itself.
          if (!moduleVars.has(file)) moduleVars.set(file, new Map());
          const mv = moduleVars.get(file);
          if (mv.has(node.target) && mv.get(node.target) !== node.declaredType) mv.set(node.target, null); // two types: refuse
          else if (!mv.has(node.target)) mv.set(node.target, node.declaredType);
        }
      }
      if (bound.size) localNames.set(fn.qid, bound);
    }
  }

  // Next-gen taint capability #4b — factory-function RETURN-type inference,
  // the sibling gap this file's OWN header comment names and explicitly
  // marks unimplemented ("`function buildFoo(): Foo { ... }` typed-return
  // inference — NOT implemented. `const x = buildFoo()` is untyped
  // (correctly: it is a plain call, not a `new`)"). Confirmed still real via
  // a direct reproduction: `function makeHelper() { return new Helper(); }
  // const h = makeHelper(); h.getValue(req);` misses the vulnerability
  // entirely, the identical failure shape 4a (above) closes for the
  // parameter case. `_inferredFactoryReturnClass` is deliberately
  // conservative, same "refuse rather than guess" discipline as every other
  // pass in this file: a function qualifies ONLY when every one of its own
  // `return` statements is a `new ClassName(...)` literal of the SAME
  // class — a function with no return, a non-constructor return on any
  // path, or disagreeing classes across returns all correctly infer
  // nothing, rather than picking one arbitrarily.
  function _inferredFactoryReturnClass(fn) {
    if (!fn || !fn.cfg || !fn.cfg.nodes) return null;
    // A declared return type (`def make() -> Service`, parser-py.helper.py's `returnType`) is the author's statement of the class: taken
    // when it names a class of the project, so `s = make(); s.update(x)` resolves the method without reading make's body.
    if (typeof fn.returnType === 'string' && classes.has(fn.returnType)) return fn.returnType;
    let className = null;
    for (const node of Object.values(fn.cfg.nodes)) {
      if (node.kind !== 'return' || !node.value) continue;
      const v = node.value;
      if (v.kind !== 'call' || !v.isNew) return null;
      const callee = v.callee;
      const cn = callee?.kind === 'ident' ? callee.name
        : typeof callee === 'string' ? (callee.includes('.') ? callee.slice(callee.lastIndexOf('.') + 1) : callee)
        : null;
      if (!cn || !(classes.has(cn) || /^[A-Z]/.test(cn))) return null;
      if (className === null) className = cn;
      else if (className !== cn) return null;
    }
    return className;
  }
  if (callGraph && typeof callGraph.resolveKnownCallee === 'function' && callGraph.functions) {
    const factoryReturnCache = new Map(); // qid -> className|null, memoized
    const factoryReturnClassOf = (qid, fn) => {
      if (factoryReturnCache.has(qid)) return factoryReturnCache.get(qid);
      const cn = _inferredFactoryReturnClass(fn);
      factoryReturnCache.set(qid, cn);
      return cn;
    };
    for (const [callerFile, ir] of Object.entries(perFileIR)) {
      if (!ir || !Array.isArray(ir.functions)) continue;
      for (const fn of ir.functions) {
        if (!fn.cfg || !fn.cfg.nodes) continue;
        for (const node of Object.values(fn.cfg.nodes)) {
          if (node.kind !== 'assign' || typeof node.target !== 'string' || node.target.includes('.')) continue;
          const src = node.source;
          // A plain call (isNew must be FALSY — a real `new Foo()` is
          // already handled by the constructor-assignment pass above, and
          // conflating the two would just redundantly re-derive the same
          // answer through a slower path).
          if (!src || src.kind !== 'call' || src.isNew) continue;
          const calleeName = typeof src.callee === 'string' ? src.callee
            : src.callee && src.callee.kind === 'ident' ? src.callee.name : null;
          if (!calleeName) continue;
          const calleeQid = callGraph.resolveKnownCallee(calleeName, callerFile);
          if (!calleeQid) continue;
          const calleeFn = callGraph.functions.get(calleeQid);
          if (!calleeFn) continue;
          const className = factoryReturnClassOf(calleeQid, calleeFn);
          if (!className) continue;
          const key = `${callerFile}::${fn.qid}::${node.target}`;
          if (ambiguousVarKeys.has(key)) continue;
          if (typeOfVar.has(key) && typeOfVar.get(key) !== className) {
            ambiguousVarKeys.add(key);
            typeOfVar.delete(key);
          } else {
            typeOfVar.set(key, className);
          }
        }
      }
    }
  }

  // Next-gen taint capability #4 (a narrow, call-site-scoped slice of
  // "Andersen-style points-to", not the full thing): cross-call-site
  // PARAMETER type inference from the ARGUMENT a caller actually passes, for
  // JS/TS — which has no declared-type mechanism at all (`fn.paramTypes`
  // just above only ever fires for Java/C#). Juliet's own dominant
  // "driver constructs the concrete instance, passes it as a parameter to a
  // helper that invokes the virtual method" idiom (already solved for
  // Java/C# via fn.paramTypes) has no JS/TS equivalent: `function
  // wrapper(h, req) { return h.getValue(req); }`, called only as `const h =
  // new Helper(); wrapper(h, req);`, leaves `h` permanently untyped inside
  // wrapper's own body, so `h.getValue()` can never resolve via CHA —
  // confirmed via a direct reproduction (cold-cache AND warm-incremental-
  // cache both miss it identically, ruling out a caching-specific cause)
  // showing a real cross-file taint-recall false negative for exactly this
  // shape. Requires `callGraph` (optional, backward-compatible — every
  // existing caller that only ever passed `perFileIR` simply skips this
  // pass, matching this file's own established graceful-degradation
  // convention). Deliberately runs as a LAST, separate pass over every file
  // (not merged into the per-file loop above) because it needs BOTH a
  // cross-file callee lookup (`callGraph.resolveKnownCallee`) AND the
  // CALLER's own already-inferred `typeOfVar` entries (an identifier
  // argument's type, established by the constructor-assignment pass above)
  // — neither is available mid-way through that loop for an arbitrary file
  // ordering.
  if (callGraph && typeof callGraph.resolveKnownCallee === 'function' && callGraph.functions) {
    for (const [callerFile, ir] of Object.entries(perFileIR)) {
      if (!ir || !Array.isArray(ir.functions)) continue;
      for (const callerFn of ir.functions) {
        if (!Array.isArray(callerFn.calls)) continue;
        for (const call of callerFn.calls) {
          const calleeName = typeof call.callee === 'string' ? call.callee
            : call.callee && call.callee.kind === 'ident' ? call.callee.name : null;
          if (!calleeName) continue;
          const calleeQid = callGraph.resolveKnownCallee(calleeName, callerFile);
          if (!calleeQid) continue;
          const calleeFn = callGraph.functions.get(calleeQid);
          if (!calleeFn || !Array.isArray(calleeFn.params) || !calleeFn.params.length || !calleeFn.file) continue;
          const args = Array.isArray(call.args) ? call.args : [];
          for (let i = 0; i < args.length && i < calleeFn.params.length; i++) {
            const arg = args[i];
            let className = null;
            if (arg && arg.kind === 'call' && arg.isNew) {
              // A literal `new ClassName(...)` passed directly as the argument.
              const argCallee = arg.callee;
              className = argCallee?.kind === 'ident' ? argCallee.name
                : typeof argCallee === 'string' ? (argCallee.includes('.') ? argCallee.slice(argCallee.lastIndexOf('.') + 1) : argCallee)
                : null;
            } else if (arg && arg.kind === 'ident' && arg.name) {
              // Juliet's own dominant idiom: `const h = new Helper(); f(h,
              // ...)`. `h`'s type was already established by the
              // constructor-assignment pass above (it runs first, in the
              // SAME outer file loop) — reuse it directly rather than
              // re-deriving, so this stays in sync with that pass's own
              // ambiguity handling by construction.
              className = typeOfVar.get(`${callerFile}::${callerFn.qid}::${arg.name}`) || null;
            }
            if (!className || !(classes.has(className) || /^[A-Z]/.test(className))) continue;
            const paramName = calleeFn.params[i];
            if (typeof paramName !== 'string' || !paramName) continue;
            // Same collision-refusal discipline as every other typeOfVar-
            // populating pass in this file: a wrong "confidently resolved"
            // type is worse than staying unknown, so a SECOND call site
            // disagreeing with an already-recorded type for this exact
            // parameter permanently refuses it, never picks a side.
            const key = `${calleeFn.file}::${calleeQid}::${paramName}`;
            if (ambiguousVarKeys.has(key)) continue;
            if (typeOfVar.has(key) && typeOfVar.get(key) !== className) {
              ambiguousVarKeys.add(key);
              typeOfVar.delete(key);
            } else {
              typeOfVar.set(key, className);
            }
          }
        }
      }
    }
  }

  return { classes, methodOwners, typeOfVar, localNames, moduleVars };
}

/**
 * Given a variable reference (file + enclosing fn qid + var name), return
 * the inferred class name if any.
 */
export function classOfVar(cha, file, fnQid, varName) {
  if (!cha || !cha.typeOfVar || !varName) return null;
  const local = cha.typeOfVar.get(`${file}::${fnQid}::${varName}`);
  if (local) return local;
  // A name the function neither declares nor receives is a field of the enclosing class (or an ancestor):
  // use its declared type. A local or parameter of the same name, even an untyped one, shadows the field
  // and refuses this fallback rather than guess a flow through the field's class.
  if (cha.localNames && cha.localNames.get(fnQid)?.has(varName)) return null;
  const m = /::(\w+)::/.exec(fnQid || '');
  if (!m) {
    // Not a method: a module-level binding of the name, typed at module scope, is what the function reads.
    const mv = cha.moduleVars && cha.moduleVars.get(file);
    return (mv && mv.get(varName)) || null;
  }
  if (!cha.classes) return null;
  let cur = m[1];
  const seen = new Set();
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const cls = cha.classes.get(cur);
    if (!cls) break;
    const t = cls.fieldTypes && cls.fieldTypes.get(varName);
    if (t) return t;
    cur = cls.extends || null;
  }
  const mv = cha.moduleVars && cha.moduleVars.get(file);
  return (mv && mv.get(varName)) || null;
}

/**
 * Given a class name + method, return the resolved qid (if we know it).
 * v1: no override resolution — only direct definition.
 */
export function resolveMethod(cha, className, methodName) {
  if (!cha || !cha.classes || !className || !methodName) return null;
  // Walk the class hierarchy upward — extends chain — to find a method.
  let cur = className;
  const seen = new Set();
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const cls = cha.classes.get(cur);
    if (!cls) break;
    if (cls.methods && cls.methods.has(methodName)) {
      // Return a synthetic qid; the call graph may have its own resolution.
      return { className: cur, methodName };
    }
    cur = cls.extends || null;
  }
  return null;
}

// ════════════════════════════════════════════════════════════════════════════
// P4.5 — Rapid Type Analysis (RTA)
// ════════════════════════════════════════════════════════════════════════════
//
// CHA over-approximates virtual dispatch: a call on a receiver of type
// Animal resolves to EVERY method named `speak` on EVERY subclass — even
// subclasses that are never instantiated. RTA narrows this by tracking
// which classes are actually instantiated in the program.

/**
 * Walk the IR for `new ClassName(...)` expressions and return the set of
 * instantiated class names.
 */
export function collectInstantiatedClasses(perFileIR) {
  const live = new Set();
  if (!perFileIR) return live;
  for (const ir of Object.values(perFileIR)) {
    for (const fn of (ir.functions || [])) {
      const cfg = fn.cfg;
      if (!cfg || !cfg.nodes) continue;
      for (const id of Object.keys(cfg.nodes)) {
        const n = cfg.nodes[id];
        if (!n) continue;
        if (n.kind === 'assign' && n.source && n.source.kind === 'call' && n.source.isNew) {
          const callee = n.source.callee;
          if (callee && typeof callee === 'object' && callee.kind === 'ident') live.add(callee.name);
          else if (typeof callee === 'string') live.add(callee);
        }
        if (n.kind === 'call' && n.isNew && typeof n.callee === 'string') live.add(n.callee);
      }
    }
  }
  return live;
}

/**
 * RTA-refined virtual-call resolution. Narrows a virtual-call candidate set
 * to actually-live (instantiated) classes.
 *
 *   cha:           class hierarchy
 *   methodName:    the method being dispatched
 *   liveClasses:   output of collectInstantiatedClasses
 *   rootClass:     the declared/inferred receiver type (or null = any class)
 */
const _rtaIndex = new WeakMap();
const _NO_DECLARERS = Object.freeze([]);
function _liveDeclarers(cha, liveClasses, methodName) {
  let ix = _rtaIndex.get(cha);
  // Rebuilt when the hierarchy or the live set is another object or has grown: both are built once per scan, before any call is resolved.
  if (!ix || ix.live !== liveClasses || ix.classes !== cha.classes || ix.nClasses !== cha.classes.size || ix.nLive !== liveClasses.size) {
    const by = new Map();
    for (const [cn, cls] of cha.classes) {
      if (!liveClasses.has(cn) || !cls.methods) continue;
      for (const m of cls.methods.keys()) { const l = by.get(m); if (l) l.push(cn); else by.set(m, [cn]); }
    }
    ix = { live: liveClasses, classes: cha.classes, nClasses: cha.classes.size, nLive: liveClasses.size, by };
    _rtaIndex.set(cha, ix);
  }
  return ix.by.get(methodName) || _NO_DECLARERS;
}

export function resolveMethodRTA(cha, methodName, liveClasses, rootClass) {
  if (!cha || !methodName || !liveClasses) return [];
  const out = [];
  // The live classes that declare this method, in hierarchy order. Walking every class for every call made this the largest single cost
  // of a deep scan on a big Java project (261 of 614 seconds on one of 25,000 files); the index gives the same candidates in the same order.
  for (const cn of _liveDeclarers(cha, liveClasses, methodName)) {
    if (rootClass) {
      // cn must be rootClass or a transitive subclass.
      let cur = cn;
      let inHierarchy = false;
      const seen = new Set();
      while (cur && !seen.has(cur)) {
        seen.add(cur);
        if (cur === rootClass) { inHierarchy = true; break; }
        cur = cha.classes.get(cur)?.extends || null;
      }
      if (!inHierarchy) continue;
    }
    out.push({ className: cn, methodName });
  }
  return out;
}

/**
 * Annotate an existing CHA with the live-class set so consumers don't have
 * to recompute it.
 */
export function annotateRTA(cha, perFileIR) {
  if (!cha) return cha;
  cha.liveClasses = collectInstantiatedClasses(perFileIR);
  return cha;
}
