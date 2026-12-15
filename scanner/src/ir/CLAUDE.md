# scanner/src/ir/

Layer-1 intermediate representation. Per-file IR + cross-file call graph;
consumed by `scanner/src/dataflow/` for taint analysis.

## Parsers

| Language | Module                | Backend                                          |
|----------|-----------------------|--------------------------------------------------|
| JS / TS  | `parser-js.js`        | `@babel/parser`. **Taint-recall PRD (80%) Tier 3: JSX had ZERO IR modeling** — every `JSXElement` fell through `exprOf`'s switch to `{kind:'unknown'}`, so `return <div dangerouslySetInnerHTML={{__html: html}} />` (React's canonical XSS sink, and a real corpus miss) silently dropped `html`'s taint entirely, even though the plain-JS member-write form (`x.dangerouslySetInnerHTML = {...}`) was already cataloged. Deliberately narrow, not general JSX modeling: `exprOf`'s new `JSXElement` case (via `_findDangerouslySetInnerHTML`) extracts ONLY the `dangerouslySetInnerHTML` attribute's `__html` property value — found on the element itself or, recursively, any descendant (the attribute can sit on a nested element, not just the one directly returned) — and lowers it to a synthetic call (`__jsx_dangerously_set_inner_html__`), targeted by a sink of the same name (`react-jsx-dangerouslySetInnerHTML`) sibling to the existing member-write entry. Ordinary JSX children (`<div>{unsafeText}</div>`) are deliberately NOT modeled — React auto-escapes children by default, so that shape isn't itself a vulnerability the way `dangerouslySetInnerHTML` is. Guarded by `test/catalog-xss-p4.test.js`. |
| Python   | `parser-py-cst.js`    | Python 3.8+ stdlib `ast` via subprocess (default when available) |
| Python   | `parser-py.js`        | Hand-rolled regex parser (fallback when python3 missing) |
| (tool capability probe) | `chrome-probe.mjs` | Chrome/Chromium binary discovery — optional local tool, detects and probes availability via `probeChromeAvailable()`, following `parser-py-cst.js`'s established graceful-degradation pattern. Consumed by Milestone 4's image export functions (`exportPng`/`exportPdf`/`exportSvg` in `scripts/export-image.mjs`) for headless rendering. |
| Java     | `parser-java.js`      | `java-parser` npm package (**async only** — the deep path in `engine.js` therefore awaits `buildProjectIRAsync` when any `.java` file is present, and uses the sync builder otherwise).
⚠ Three defects made Java taint impossible until v0.136.3+: the sync-only call site; a CST walk looking for `blockStatement` on a `block` (java-parser nests `block → blockStatements → blockStatement`), which emptied every method CFG; and `exprFromCst` missing the `primary → primaryPrefix + primarySuffix` form that models **every** method call. Guarded by `test/java-taint-flow.test.js`. Real parameter names (previously always `params: []`, marked "deferred") plus Spring `@RequestParam`/`@PathVariable`/`@RequestBody`/`@RequestHeader` param annotations (`fn.paramAnnotations`) are extracted in one CST walk over `formalParameterList` (PRD R14(a) Task 5). Varargs parameters (`String... args`) live under a distinct `variableArityParameter` node this walk doesn't extract from — they're gracefully dropped, not corrupted or crashed on. **PRD R9 (partial): `fn.calls` is now populated** via the shared `call-sites.js#callSitesFromCfg` (the same language-agnostic helper `parser-py-cst.js` uses) — Java's CFG nodes (`call`, `assign`, `return`, `if`) already matched the documented contract. This creates real cross-file call-graph edges for Java (`callgraph.js`'s `edges`/`callersOf`/`resolveKnownCallee`, previously always empty for Java) — it does NOT change the generic tainted-call-argument fallback in `engine.js`'s `exprTaint`, which reads CFG expression args directly off `expr.args` and already worked for Java independent of `fn.calls`. However, **same-class (intra-class) method calls do not resolve, in both the bare and `this.`-qualified forms**: `parser-java.js` names functions `"App.buildCmd"` (class-qualified), but a bare call extracts `"buildCmd"` (unqualified) and `callgraph.js`'s name-based resolution cannot match them — this is the most idiomatic Java call shape (private helpers, intra-class delegation) and remains a real gap, documented here as a candidate follow-up PRD item (a per-file bare-tail fallback in `callgraph.js`, mirroring the existing `~bare~`-key collision-refusal pattern, would plausibly fix it without touching `parser-java.js`). `this.buildCmd(id)` is not merely unresolved, it's worse: `parser-java.js:76` lowers any `this.`-qualified call whose prefix isn't a plain FQN to the literal callee string `"unknown"`, so it doesn't fail closed, it fails to a fabricated name. Guarded by `test/parser-java-calls.test.js` (the test's honest caveat discloses this; the fixture shows that edges exist but unresolved) (mirrors `test/parser-rb-calls.test.js`, the identical `fn.calls` wiring, though Ruby's unqualified names make bare-call resolution work there). **PRD R8: `walkStmts` now recurses into `for`/`try`/`switch`/`do`/bare-block bodies** (previously only `if`/`while` were walked — every other braced statement kind silently dropped its body from the CFG, including try-with-resources, the single most idiomatic JDBC shape). A fix round closed two further gaps the initial review found: enhanced-for (`for (x : xs)`) now synthesizes an assign binding the loop variable to the iterated expression, so the variable itself carries taint provenance (mirroring `parser-js.js`'s `ForOfStatement` pattern); and Java 14+ arrow-form `switch` (`case 1 -> …`) is now recognized via a second CST-shape branch. Deferred, not fixed: `forInit`/`forUpdate` clauses of a basic 3-clause `for` loop are still not walked (only the loop body is); `synchronized` blocks and labeled statements are still fully dropped. Guarded by `test/parser-java-control-flow.test.js`. **Measured `bench/layer-recall` impact: unchanged, 1/25 before and after** — the fix is real and directly proven by the dedicated unit tests above, but this corpus's existing 25 Java fixtures happen not to place a sink genuinely inside a braced control-flow body (the ones with `if`/`try` syntax use it as a single-line guard clause ahead of a flat-level sink, not a nested one) — see the PRD R8 status entry for the full explanation and the same finding for C#. **Taint-recall PRD (80%) Tier 4: chained-call CST fix.** `exprFromCst`'s `primaryPrefix` handling previously used `.find(Boolean)` to grab the FIRST `methodInvocationSuffix` in a `primary` node's `primarySuffix[]` array and discarded the rest — so any 2+-level fluent chain (`DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(xml)`, `new SpelExpressionParser().parseExpression(expr).getValue()`) resolved to the wrong (inner, usually untainted) call, and the real sink call at the end of the chain was invisible to the taint walker. Rewritten to walk the full `primarySuffix[]` array in source order, dot-joining bare member-access segments (`{Dot, Identifier}` suffixes) into the callee name and accumulating args from every `methodInvocationSuffix` encountered — same outermost-first accumulation convention (`args.concat(soFar)`) as the `_followChain` helper shared by the other five hand-rolled parsers (this PRD's earlier, language-general fix for the identical class of bug: a trailing call/member continuation being silently dropped rather than followed). A companion catalog entry (`java-spel-getvalue`, receiver-scoped to `^parseExpression`, `argIndex: 'all'`) was added because the chain fix shifts the terminal callee segment from `parseExpression` to `getValue` — same "terminal segment shift" pattern documented for Kotlin/Go/Java elsewhere in this PRD. Fixes `CVE-2018-1000632-java-xxe` (DocumentBuilderFactory chain) and `CVE-2018-1273-java-code-injection` (SpelExpressionParser chain). Guarded by two new cases in `test/java-taint-flow.test.js`. **UPDATE (Tier 3 command-injection audit): the `_SHELL_META` gap this note originally flagged is fixed.** `CVE-2016-10033-java-cmdi`'s real-world shape `Runtime.getRuntime().exec("ping " + host)` was blocked by a SEPARATE, language-agnostic core-engine bug (`engine.js`'s `literalSkeletonMatchesFamily`/`_SHELL_META`, requiring a shell metacharacter in the STATIC portion of a CWE-78 concat — backwards for command injection, see `dataflow/CLAUDE.md`), now removed entirely. The corpus fixture also needed a Tier 2 fixture enrichment (`@RequestParam` on the `host` parameter — the committed fixture had no cataloged source at all, a second, independent blocker this note's original git-stash bisection had isolated away from before concluding `_SHELL_META` was the (sole, at the time) remaining issue). Both fixed together; `CVE-2016-10033-java-cmdi` now scores `pre:TP post:TN`. **Taint-recall PRD (80%) Tier 5: a THIRD, independent chain-CST bug — a constructor STARTING a chain.** Found via `CVE-2019-3799-spring-ssrf-shape`'s real-world shape `new URL(url).openStream()`: the chained-call fix above (the `primarySuffix[]` walk) only handles a chain that starts from an FQN/identifier prefix (`prefix?.children?.fqnOrRefType?.[0]`) — a chain whose FIRST segment is itself `new X(args)` takes a completely different CST shape and was never checked, so both the class name and the constructor's own args were silently dropped, leaving only the trailing `.openStream()` call with no receiver. Root-caused via temporary `console.error(Object.keys(prefix?.children))` tracing (the first guess, matching the STANDALONE `new X(args)` handling elsewhere in this file at `unqualifiedClassInstanceCreationExpression` directly off `node`, was wrong — a chain-starting constructor sits one level deeper, under `prefix?.children?.newExpression?.[0]?.children?.unqualifiedClassInstanceCreationExpression?.[0]`). Fixed by extending the same `primaryPrefix` chain-seed logic to also recognize this shape (`ctorPrefix`), extracting the class name and constructor args exactly like the FQN case, so the chain fix now covers both "chain starts on an identifier" and "chain starts on a constructor". Companion catalog fix: `java-url-openstream` was previously keyed to the (now-unreachable-via-chain) bare `callee: 'URL'`; corrected to `callee: 'openStream', receiver: '^URL'` — the same "terminal segment shift" pattern this PRD documents repeatedly elsewhere (Kotlin/Go). Guarded by `test/catalog-path-ssrf-p3.test.js`. |
| Go       | `parser-go.js`        | Hand-rolled. **Taint-recall PRD (80%) Tier 4: inline anonymous closures.** Go's dominant HTTP-handler-registration idiom across every framework this file targets (net/http, gin, echo, fiber, chi) is an inline closure passed as the LAST argument to a registration call — `app.Get(path, func(c *fiber.Ctx) error { ... })`, `http.HandleFunc(path, func(w, r) { ... })`. This parser previously had ZERO support for anonymous functions at all: `FUNC_RE` requires a NAME between `func` and `(`, so an inline closure never matched it, and `_lowerExpr`'s generic call-matching regex mis-parsed `func(params) rtype { body }` as a call to something literally named "func" — `matchBalancedCall` correctly captured only `(params)` as that "call"'s own args, and the return-type token plus the ENTIRE closure body were silently discarded (no `.method(...)` continuation follows a return type, so `_followChain` found nothing to recover). This was very likely this PRD's single most consequential Go gap — it made every framework's route-handler BODY invisible to taint analysis regardless of what it did — found via this PRD's Tier 3 command-injection audit, not the parent PRD's original per-language sweep. Fixed by `_extractTrailingClosureArg` detecting a statement's LAST top-level call argument as an inline closure literal and INLINING its body directly into the enclosing function's CFG right after the registration call — a permissive, recall-preserving approximation (the closure genuinely runs later, but what matters for taint is that its statements become real CFG nodes at all), mirroring the Kotlin trailing-lambda / Ruby trailing-block precedent elsewhere in this PRD. The closure's OWN parameter (`c`, `w`, `r`) needs no synthetic taint binding, unlike Kotlin's `.forEach { x -> ... }`: a framework context object isn't itself a source — `c.Query(...)` is recognized by the EXISTING member/call-source catalog matching regardless of which function scope `c` was declared in. Chained calls before the closure arg (`app.Group("/api").Get(path, func(){...})`) are not specially handled — out of scope, matches this file's "handle the dominant shape" precedent elsewhere. Guarded by `test/parser-go.test.js`. Two catalog/engine precision bugs surfaced in the SAME audit, both fixed alongside: `go-os-exec-command`'s `argIndex: 0` checked the WRONG argument (the real dangerous shape is `exec.Command("/bin/sh", "-c", tainted)`, where arg 0 is always the literal interpreter and the tainted content sits later) — widened to `argIndex: 'all'`, gated by a new `match.requireLiteralArg` precision primitive (`catalog.js`/`engine.js`) requiring arg 0 to literally be a shell interpreter, so the safe array-execve form (`exec.Command("ping", "-c", "1", host)`) does not spuriously fire; and a "terminal segment shift" (same pattern as `kt-xpath-evaluate`/`java-spel-getvalue`/`go-r-uquery-get` elsewhere in this PRD) for `exec.Command(...).Output()`/`.Run()`/`.CombinedOutput()`/`.Start()` — chaining a Cmd-execution method directly onto `exec.Command(...)`, the dominant idiom for actually RUNNING the command, collapses the chain into one dotted string whose last segment is no longer "Command". Guarded by `test/catalog-command-injection-p4.test.js`. **Measured `bench/layer-recall` impact: real movement — command-injection (this corpus's dominant Go family) moved from 5/23 → 18/23 across this fix plus the sibling `literalSkeletonMatchesFamily`/CWE-78 engine fix (`dataflow/CLAUDE.md`).** |
| Ruby     | `parser-rb.js`        | Hand-rolled. **`DEF_RE` must not let `\s*` cross a newline** — it did, and the body slice then started after the method's first statement, silently dropping it from every method (a one-statement body became empty). Guarded by `test/parser-php-rb.test.js`. ⚠ Also emitted no `fn.calls` at all (every OTHER parser does) — `callgraph.js`'s edges/callersOf/resolveKnownCallee are built entirely from `fn.calls`, so this left dead-code demotion and any interprocedural signal that depends on real call-graph resolution (rather than engine.js's generic tainted-call-argument fallback) permanently blind to Ruby. Fixed by deriving `fn.calls` from the CFG via the shared `call-sites.js#callSitesFromCfg` (the same helper `parser-py-cst.js` uses) — Ruby's node shapes already matched its documented contract. Guarded by `test/parser-rb-calls.test.js`. **Taint-recall PRD (80%): full CFG rebuild.** `_buildCfg` previously only recursed into `if`/`unless`/`while`/`until` bodies — `for`, `case`/`when`/`else`, `begin`/`rescue`/`ensure`, and any trailing block attached to a call (`xs.each do |x| … end`, the dominant Rails/ActiveRecord idiom) were silently dropped entirely, with no CFG node at all. `case`/`when` and `begin`/`rescue`/`ensure` use a recall-preserving model (every arm/clause reachable directly from the construct's own entry point, not modeled as mutually exclusive — same tradeoff `parser-kt.js`'s `_buildWhenArms` already established). A `do` block's opener also had to sit at the START of a line to be recognized at all — `_splitStatements`' depth-tracking now scans the WHOLE line (via `_rbLineDepthDelta`) rather than gating on `_RB_OPENERS.test(line)`, so a trailing `do` (mid-line, the common case) is now correctly consolidated instead of splitting its own body into independent nonsense statements. Trailing blocks recurse unconditionally and bind every named block parameter to the call's receiver (permissive by design — Ruby has no equivalent of Kotlin's implicit-this `apply`/`run` that would need to NOT bind). A recursion-depth guard (60) was added, matching every other R8-style rebuild in this codebase. Three further, independent bugs surfaced during the rebuild's own corpus-fixture debugging, all fixed: (1) `::` (Ruby's module-scope call operator, e.g. `Nokogiri::XML(x)`) was entirely invisible to `matchBalancedCall`'s `[\w.]+` callee regex — normalized to `.` on lowering; (2) a subscript-assignment on a member chain (`response.headers[key] = value`) had no assign-target branch at all and was silently dropped — lowered as a synthetic `<receiver>.[]=(key, value)` call, same shape as `parser-py.helper.py`'s `__setitem__` synthesis; (3) `_lowerExpr` checked "does this start with a quote" BEFORE checking for top-level `+` concatenation, so `"/var/data/" + name` was swallowed whole as one opaque literal — reordered, with a new `_splitTopLevelPlus` helper (string/paren/bracket-aware, so `"a+b"` is not mis-split) fixing it the same way `parser-go.js`'s R3 fix did for the identical ordering bug. Also inherits this PRD's shared chained-call fix (`_followChain`, `matchBalancedCall`-based) and keyword-argument fix from earlier in the same PRD. **Known, deliberately deferred gap:** the brace form of a trailing block (`Nokogiri::XML(xml) { |c| … }`) has its TRIGGER call correctly recognized (unlike before, where the trailing `{ }` corrupted or blocked the match), but the block BODY itself is not recursed into — only the `do...end` form got full body recursion, since it is the dominant multi-line Rails idiom and the single corpus fixture needing brace-form support only needed the trigger call's own argument, not its body. **Also known, NOT Ruby-specific:** a sink nested inside ANOTHER call's own argument (e.g. `render plain: URI.open(tainted).read`) is not independently checkable — `engine.js`'s sink-matching operates at CFG-node granularity (the outer `render` call), not on arbitrary nested sub-expressions; the SAME limitation was found via C#/Go/Kotlin corpus work earlier in this PRD, not something this task introduced or fixed. Guarded by `test/parser-rb-control-flow.test.js`. Two genuine ReDoS regexes were caught and fixed by `bench:self-scan:check` during this task — the trailing-block detector's first version had the `(.+?)\s+do` shape (an unbounded lazy prefix, NOT the "optional group between `\s*`" class every other ReDoS fix in this codebase has been; splitting into alternatives alone did not fix it — the leading capturing group itself had to go, replaced with a direct anchored search for `\bdo\b`), and the SAME detector's heuristic still flagged the replacement's residual "optional group between `\s*`" shape even though it measured linear on its own — split into two alternatives to satisfy the detector too. Measured `bench/layer-recall` impact on dataflow-shaped-subset taint recall: real, substantial movement — Ruby's own family entries moved from mostly-0% to 8/10 taint-detected. **Taint-recall PRD (80%) Tier 3: backtick shell-execution operator.** Found in the command-injection audit: `` `finger #{user}` `` (Kernel#`, equivalent to `%x{...}`) is a completely distinct syntax from a double-quoted string, but had NO recognizer at all — it fell through every `_lowerExpr` branch to `{kind:'unknown'}`, silently dropping the shell command (and any interpolated taint inside it) entirely. Lowered to a synthetic call (`__ruby_backtick_exec__`, an identifier real Ruby code can never actually name a dotted method) carrying the interpolated command as its sole argument, so a normal callee-keyed catalog sink (`rb-backtick-exec`) targets it exactly like any other call-shaped sink. A SEPARATE gap surfaced testing this: a bare backtick expression as its OWN statement (not assigned to a variable — the LAST expression of a `do...end` block, which Ruby implicitly returns, is exactly this shape) matched none of `_lowerStmt`'s branches and was dropped even after the `_lowerExpr` fix; `_lowerStmt` now delegates to `_lowerExpr` directly for this shape. Guarded by `test/catalog-command-injection-p4.test.js`. |
| PHP      | `parser-php.js`       | Regex-based, hand-rolled. ⚠ **PRD R8 was this codebase's hardest single task — a genuine 3-fix-round debugging saga, all substantially about line-number precision, not detection shape.** The core fix flushes the statement splitter on a closing `}` (previously only on `;`), and adds `try`/`switch` recognizers plus a recursion guard, so statements inside `if`/`while`/`foreach`/`try`/`switch` bodies are now real CFG nodes instead of being dropped or folded into a bogus call node — this alone also resolved a pre-existing bug where `if`/`while`/`foreach` bodies were already being mis-split even before R8 touched them. Round 1 fixed the naive `}`-flush breaking `if`/`else` and multi-clause `try` (via a continuation-keyword lookahead) and switch/case's first-statement drop (via a `:`-based flush, careful to exclude `::` so PHP 8.1 enum cases and `case Foo::BAR:` class-constant labels aren't false-positived) — but round 1's own line-tracking approach was then found wrong for comment-bearing bodies and multi-line headers, a regression the round itself introduced. Round 2 fixed that (comment-skip handlers were discarding newlines uncounted; use exact `_countNewlines`-based computation everywhere) but its own re-review found the overall "exact line" property still failed, due to a *different*, genuinely pre-existing bug in the function-body's own base-line computation (wrong for Allman-brace style, multi-line signatures, blank-line-preceded functions) plus a genuine new regression from round 1 (a comment between `}` and `else`/`catch`/`finally` dropped that continuation's body entirely). Round 3 fixed both and was confirmed clean by an 8-shape holistic sweep. Also fixed along the way: dead `finally` support (greedy regex capture bug), unrecognized `try{}finally{}` with no `catch`, and the `::` case-label false-positive — via a hand-rolled balanced-brace scanner replacing the fragile regex approach. **Known, deliberately deferred gaps** (full list + grouping in the PRD R8 status entry): the PHP 8 `match` expression is unmodeled (same class as Java's arrow-switch); `if`/`else`'s pre-existing greedy-capture bug still drops the else-body's first statement; a heredoc containing a bare `}` loses its sink entirely (a real regression from R8's original commit, not the fix rounds); `elseif`/`else if` chains are still fully unsupported (pre-existing). Guarded by `test/parser-php-control-flow.test.js`. **Measured `bench/layer-recall` impact: unchanged, 1/23 before and after — the corpus's own `1/23 → 2/23` movement is real but belongs to R14(b) (PHP `<module>` top-level lowering), not this task**, confirmed by commit-swap A/B testing (the pre-R8 parser still reproduces 2/23; the pre-R14(b) parser reproduces only 1/23). None of this corpus's `pre/` PHP fixtures place a sink genuinely inside a braced control-flow body — same explanation as the other three languages' rows.

**Taint-recall PRD (80%) Tier 4: comment-unawareness + `"literal" . $var` concat mis-parse.** Two PREVIOUSLY-DEFERRED gaps from the R8 list above, closed together (found while working the same gap class for Kotlin, below): (1) `_extractBody` (the function-BODY brace-matcher, a SEPARATE code path from `_splitStatements`'s own comment handling) had ZERO comment awareness — an apostrophe inside ANY comment ("don't", "it's") toggled its string-tracking state exactly like a real string literal, corrupting brace-depth for everything after it; depending on what followed, this either made `_extractBody` return `null` (silently dropping the **entire file's** IR — a single failed top-level function match corrupts every span downstream) or extracted the wrong body. Fixed by making `_extractBody` skip all three PHP comment forms (`//`, `#`, `/* */`) — the same fix `_splitStatements` already had for two of the three; `#`-comments (PHP's third form, previously invisible to `_splitStatements` too) are now handled there as well, careful to exclude `#[...]` PHP 8 attribute syntax from being mistaken for a comment. (2) `"literal" . $var` — arguably the single most common real-world PHP SQL-injection shape — was swallowed whole into one opaque `literal` node by TWO stacked bugs in `_lowerExpr`, each the same "unanchored prefix" defect class: the double-quoted-interpolation branch (`/^"/.test(s) && s.includes('$')`) matched on the WHOLE concat expression merely because it started with `"` and contained a `$` *anywhere* (in `$var`, outside the string, after the `.`), slicing off the wrong first/last characters as if the entire expression were one interpolated string; once that was fixed, the plain string-literal fallback (`/^"/.test(s)`) did the identical unanchored check one layer down and caught what the first fix now let through. Both are now anchored (`/^"(?:[^"\\]|\\.)*"$/`, full match required) so a concat correctly falls through to the `.`-splitting branch instead of either misreading the trailing ` . $var` as string content or swallowing the whole expression as an opaque literal. Guarded by 6 new cases in `test/parser-php-control-flow.test.js`, including an end-to-end `runScan` test proving real `$_GET`-to-PDO-sink taint flow through this exact concat shape. **Measured `bench/layer-recall` impact: real movement, PHP taint recall 2/23 (9%) → 7/23 (30%)** — the largest single per-language jump measured in this PRD, consistent with how common the `"literal" . $var` idiom is in real PHP code. **Taint-recall PRD (80%) Tier 3: PHP carried zero XSS sink entries.** `echo`/`print` are PHP LANGUAGE CONSTRUCTS, not function calls (`echo "<div>" . $_GET['q'] . "</div>";` has no `(` immediately after the keyword), so the statement-form call regex never matched them — the entire echoed expression, including any reflected taint, was silently dropped. `_lowerStmt` now recognizes `echo`/`print` directly and lowers to a synthetic call (`__php_echo__`, args split on top-level commas since `echo` accepts multiple comma-separated expressions), targeted by a new `php-echo-xss` sink — same synthetic-callee convention as Ruby's `__ruby_backtick_exec__` below. Guarded by `test/catalog-xss-p4.test.js`. |
| C#       | `parser-cs.js`        | Hand-rolled. ⚠ `_lowerExpr`'s string-concat branch **must** guard on `_splitTopLevelPlus` returning more than one part — when the `+` is nested inside parens the splitter returns the input unchanged and the branch recurses on the identical string (stack overflow, swallowed by `buildProjectIR`'s per-file catch, surfacing only as "no IR"). `new Type(args)` is lowered to a call so taint reaches constructor sinks such as `new SqlCommand`. Guarded by `test/parser-cs-kt.test.js`. **PRD R8: `_buildCfg` was rewritten from a flat linear CFG loop into a recursive builder** (ported from `parser-cpp.js`'s proven pattern) that recurses into `if`/`else`/`while`/`for`/`foreach`/`switch`/`do`/`try`/`catch`/`finally` bodies, with exact character-offset line computation and a `foreach`/`for`-init loop-variable assign (same lesson Java's for-each fix needed). Landed with one fix round: `using (...) { }` and `lock (...) { }` bodies were completely invisible (not in the recognized-keyword regex) — `using` is THE canonical ADO.NET wrapper around exactly the sinks this task targets, so this was a real, significant gap, fixed with a one-word regex addition. The task also deliberately deviated from its own brief in one place: it added a guarded `}`-flush to the statement splitter (the brief said not to; the reviewer confirmed the brief's own illustrative code would have dropped every statement following a control-flow block, and independently verified the deviation safe against collection/object initializers and lambda arguments). Deferred, not fixed: a collection-initializer-then-chained-call shape mis-splits (not a regression); the pre-existing `@"C:\"` verbatim-string escape bug (confirmed unchanged). Guarded by `test/parser-cs-control-flow.test.js`. **Measured `bench/layer-recall` impact: unchanged, 1/21 before and after** — same explanation as Java's row: this corpus's existing C# fixtures with `if`/`try`/`using` syntax use it as a guard clause ahead of a flat-level sink rather than nesting the sink inside the body, so they don't exercise the exact shape this fix targets. |
| Kotlin   | `parser-kt.js`        | Hand-rolled, parallel approach to `parser-cs.js`. **PRD R8: `_buildCfg` was rewritten from a flat linear CFG loop into a new recursive builder mirroring C#'s**, with Kotlin-specific adaptations — a `_consumeChunk` chain-consumer (Kotlin's splitter doesn't flush on `}` the way C#'s does) and dedicated `_buildWhenArms` parsing (`when`'s `else` arm would otherwise collide with `if`/`else` chaining in a generic keyword scan). This was the cleanest of the four R8 tasks — zero fix rounds — in part because the implementer was briefed on the other three tasks' hard-won lessons up front: it self-caught and fixed, before it could become a fix round, the exact same function-body-base-line-anchor bug PHP's hardest round found; it correctly identified and fixed a real gap (trailing-lambda calls like `xs.forEach { x -> ... }` genuinely fell through to `{kind:'unknown'}` before the fix); and it made a deliberate, correctly-scoped decision **not** to special-case `synchronized(lock) { }` — confirmed to be an ordinary Kotlin stdlib `inline fun`, not real keyword grammar, unlike C#'s `lock`. Statement-position control flow (`if`/`while`/`for`/`when`/`do`/`try`/`catch`/`finally`) is now covered; was previously the documented 0% Kotlin taint recall in `bench/layer-recall` (0/20). **Measured `bench/layer-recall` impact: unchanged, 0/20 before and after** — the dedicated unit tests below directly prove the fix works for a sink genuinely nested inside a control-flow body, but none of this corpus's 20 existing Kotlin fixtures happen to place a sink that way (same explanation as Java's and C#'s rows) — a candidate future item is enrolling a Kotlin corpus fixture that actually exercises this shape. **Two important, NOT-a-regression scope boundaries, worth reading before assuming Kotlin's control-flow support is complete:** (1) ~~control flow *inside* any trailing lambda... is still invisible~~ **fixed by taint-engine PRD P1, see below.** (2) expression-position `if` (`val r = if (...) {...} else {...}`, Kotlin's ternary-replacement idiom) still drops both branch bodies. Also deferred: `_extractBody`'s comment-unawareness — the same defect class as PHP's (see the PHP row), an apostrophe inside any `//` comment silently drops the whole function, confirmed possibly larger real-world impact than the CFG gap this task closed. Guarded by `test/parser-kt-control-flow.test.js`. ⚠ **`bench:self-scan:check`, run during this PRD's own Task 5 (full-gate verification), caught a genuine ReDoS this task's new trailing-lambda regex introduced** (`/^([\w.]+)\s*(\([^()]*\))?\s*\{[\s\S]*\}\s*$/` — an optional paren group sandwiched between two `\s*` quantifiers, the identical defect class R14(a)'s C# `attrRegex` ReDoS; confirmed genuinely quadratic by direct timing, not a detector false alarm). Fixed the same way that precedent was: restructured into two mutually-exclusive alternatives (no-parens / with-parens) rather than one optional group, re-verified linear and byte-identical across a 15-shape sweep; no `bench/self-scan/BASELINE.json` bump was needed once fixed. **Separately, and NOT fixed here** (pre-existing since commit `99c2b6a`, 2026-05-20 — predates this PRD entirely, already counted in the pre-R8 self-scan baseline): the variable-declaration regex a few lines above (`decl`, matching `val`/`var … : Type = expr`) has the same adjacent-`\s*`-around-ambiguous-content shape and is also confirmed genuinely quadratic — logged as a candidate future item, matching this PRD's own precedent for pre-existing bugs found incidentally (e.g. the R14(a) C# parenthesized-attribute-argument note).

**Taint-engine PRD P1: trailing-lambda BODY recursion (closing the scope boundary (1) above).** `_consumeChunk` now detects a `recv.method(args)? { … }` trailing-lambda call site via `TRAILING_LAMBDA_TRIGGER_RE`, finds the real matching `}` with `_matchDelim` (not the old `_lowerStmt` fallback's greedy `[\s\S]*\}\s*$`, which mis-captured a chained `xs.filter{}.forEach{}` as one opaque lambda), and recurses `_buildCfg` into the body — so a sink nested inside `.forEach{}`/`.use{}`/`.apply{}`/`.run{}`/etc. is now a real CFG node, not dropped. A fixed `LAMBDA_BINDABLE_METHODS` set (`forEach`/`map`/`filter`/`reduce`/`fold`/`use`/`let`/`also`) gets a synthesized taint-binding assign for the lambda parameter (implicit `it` or a named param, both accumulator+element for `reduce`/`fold`) before the body is recursed into — mirroring the for-loop's existing loop-variable binding. `.apply`/`.run` (implicit-`this`, no parameter) correctly recurse WITHOUT a binding. Chained lambdas (`.filter{}.forEach{}`) are not mis-captured; both bodies are reached. Verified via direct CFG inspection AND an end-to-end `runScan` test proving real taint flow through the binding into a sink. Guarded by `test/parser-kt-control-flow.test.js` (10 new cases) and `bench/cve-replay/deep/kt-trailing-lambda-pathtraversal-shape/` (added because, same as Java's/C#'s R8 rows, none of the *existing* 20 Kotlin corpus fixtures place a sink inside a trailing-lambda body — this new entry does, and is confirmed by direct env-var toggling to fire ONLY with `AGENTIC_SECURITY_DEEP=1`). **Measured `bench/layer-recall` impact: real movement, Kotlin taint recall 0/20 (0%) → 1/21 (5%).**

**Taint-recall PRD (80%) Tier 4: the `?.` safe-call operator gap.** Every regex-based matcher in this file — the callee-matching regexes (`[\w.]+`-style), the plain-dotted-ident check, the trailing-lambda trigger, `_followChain`'s continuation regex — keys off a character class that excludes `?`, so `str?.trim()`, `xs?.forEach { … }`, and even a bare property read `x?.y` all fell through to `{kind:'unknown'}` entirely. Unlike `::` (Ruby) or a chain continuation, this is NOT limited to a later segment of a chain — the safe-call operator can appear on the very FIRST segment of an expression — so patching individual regexes one at a time would have missed call sites this file doesn't enumerate as a list. Fixed with a single global normalization pass (`_stripSafeCallOperator`) at the very top of `parseKotlinFile`, applied to the whole file's source text before any other parsing runs: string-literal-aware (so `"a?.b"` inside a literal is untouched) and strips only a `?` immediately before a `.` (so the elvis operator `?:` and a bare nullable-type marker `String?` are both unaffected — neither is followed by `.`). Dropping the `?` outright (not replacing it with a same-length filler) is safe specifically because `_lineStarts`/`_lineAt`/`_lineForOffset` are purely newline-position-based — removing a non-newline character can shift a later character's column but never its line, and this file never relies on column offsets. Guarded by two new cases in `test/kt-taint-flow.test.js` (one proving `?.`-qualified calls now flow taint into a sink, one proving the elvis operator and nullable-type declarations are unaffected). **Measured `bench/layer-recall` impact: unchanged, 6/21 before and after** — the fix is real and directly proven by the dedicated unit tests, but none of this corpus's 21 existing Kotlin fixtures happen to use the `?.` operator in their vulnerable shape (same "corpus doesn't exercise this exact syntax" explanation as every other R8-class fix in this PRD's Java/C#/PHP rows above).

**Taint-recall PRD (80%) Tier 3: no subscript/bracket-access support at all.** Found via the XSS audit's `CVE-2021-29447-kotlin-xss` (`call.parameters["q"]` inside a string interpolation), but the gap is general, not XSS-specific: Kotlin's `operator fun get(key)` bracket syntax — used pervasively for Maps, arrays, and framework accessors like Ktor's `call.parameters[...]` — had NO recognizer in `_lowerExpr` at all; `map[key]` fell through every branch to `{kind:'unknown'}`, silently dropping the value (and any taint on it). Lowered to the same synthetic `'[]'` prop convention `parser-go.js`'s own Indexing branch already uses: the base expression becomes a real member chain, wrapped in one more member layer with `prop: '[]'`. This is what lets a cataloged MEMBER source on the base (`kt-ktor-parameters` — `call.parameters`) still taint the subscripted read: `exprIsSource` recurses into `expr.object` when the outer member itself doesn't match, landing on the base member it already knows — no new source-matching logic needed. Guarded by 2 new cases in `test/parser-cs-kt.test.js`. Also added this same audit: `kt-ktor-respondtext` (Ktor's `call.respondText(...)` had no XSS sink at all) and `kt-html-utils` (Spring's `HtmlUtils.htmlEscape` sanitizer was scoped `language: 'java'` only — JVM interop means the identical call is equally valid, idiomatic Kotlin, and the java-only entry was silently invisible to a `.kt` file). Guarded by `test/catalog-xss-p4.test.js`.

⚠ **A second, fresh ReDoS, same defect class, this time in this task's OWN new code:** the first-draft `TRAILING_LAMBDA_TRIGGER_RE` (`/^([\w.]+)\s*(\([^()]*\))?\s*\{/`) had the identical optional-group-between-two-`\s*` shape as the R8-era regex documented in the paragraph above — `bench:self-scan:check` caught it immediately (a new self-finding in this very file) and direct timing confirmed genuinely quadratic (40 000 non-matching whitespace chars: ~1 s). Fixed identically: split into two alternatives (no-args / with-args), each with its own capture group, re-verified linear (200 000 chars: 0 ms) and correctness-preserving across 6 shapes. The lesson repeats a third time in this codebase (R14(a) C#, R8 Kotlin `decl`, now this) — the "optional group flanked by two `\s*`" shape should be treated as an automatic red flag whenever writing a new statement-recognizer regex here.

**Two further gaps found while building the corpus entry above, NOT fixed (out of scope for trailing-lambda body recursion, routed around instead — same pattern as Java's chained-call CFG bug):** (a) a call with NO args made on a tainted receiver via a dotted callee string — e.g. `it.toString()`, `tainted.trim()` — does not inherit the receiver's taint. `engine.js`'s `exprTaint` for `case 'call'` checks only `expr.args` and the resolved callee's own return-taint summary (`_nestedCallReturnTainted`); a callee string like `"it.toString"` is never parsed back into a member expression to ask whether its OWN receiver (`it`) is tainted. This is not Kotlin-specific (any language whose IR lowers a method call to a bare dotted-string callee has the same exposure), so a real fix belongs in `engine.js`, not here. (b) `call.parameters` (Ktor's own cataloged `member`-type source) does not propagate taint through a subsequent `.getAll(...)` call made on top of it — `call.parameters.getAll("id")` reads as untainted, because the catalog entry matches a bare property READ, not a call whose receiver is that property. Both gaps were discovered via a fixture that initially used these exact shapes and silently produced zero findings; each was routed around (by using a no-transform binding and a `call`-type source instead) rather than fixed, to keep this task scoped to CFG body recursion. **Taint-recall PRD (80%) Tier 5: `kt-file-readtext`/`kt-url-readtext` catalog cross-collision.** Found via `CVE-2022-22965-kt-ssrf`: both entries were unscoped bare `callee: 'readText'` (path-traversal and SSRF sinks sharing the identical last-segment name), so a single `URL(url).readText()` call fired BOTH — the correct SSRF finding and a spurious Path Traversal finding on the same line. Fixed with receiver scoping (`^File` / `^URL`), the same precision pattern `match.receiver` uses throughout this catalog. Guarded by `test/catalog-path-ssrf-p3.test.js`; required updating `test/phase2-scoping.test.js`'s existing `matchSinkOrSanitizer('readText', 'A.java')` call (a bare string with no receiver context, which the new requirement correctly rejects) to a realistic dotted-string shape (`'File.readText'`). |
| C / C++  | `parser-cpp.js`       | Hand-rolled parser (functions, qualified names, CFG lowering). Dispatched by extension (`c/cc/cpp/cxx/h/hh/hpp/hxx`) in both `buildProjectIR` and `buildProjectIRAsync`. |
| Rust     | `parser-rust.js`      | Hand-rolled, the `parser-go.js`/`parser-cs.js` pattern (preprocess: comments blanked, `::` paths flattened to dots, turbofish/`?`/`.await` stripped; then statement-split + recursive CFG build). **SARD 80% F1 push, first-class from day one — no prior IR existed for Rust at all** (only the opt-in, WASM-based `tree-sitter-loader.js` long-tail path below, which nothing in the taint engine consumes). Models: `fn` items (free/impl/trait, qualifiers, generics, `impl Type` methods named `Type.method`), `let`/destructuring/compound-assign, method chains (args accumulated innermost-first, so `Command::new("sh").arg("-c").arg(x)` has the literal program name at arg 0 regardless of the chain's terminal method), macros (`format!`/`write!`/etc. lower to a template with inline `{ident}` and positional args; `vec!` to an array; every other macro keeps its own `name!` callee so `sqlx::query!` — the compile-checked, parameterized macro — never collides with the `query` sink); `if`/`if let`/`while`/`while let`/`loop`/`for`/`match` (pattern bindings assigned from the scrutinee) including expression-position control flow (`let x = match … {}` yields a `union` of the branch tails); trailing closures inlined with their parameter bound to the receiver; extractor-typed parameters (`Query(q): Query<P>`) and route-attributed handlers (`#[get("/<x>")]`) emit `fn.paramAnnotations`. **`.unwrap()`/`.expect(msg)` are popped from the chain, not just taint-transparent** — leaving them in shifts the terminal segment away from the real sink name (`sqlx::query(&sql).fetch_all(pool).await.unwrap()` would otherwise end in `.unwrap`, never `.fetch_all`, and no catalog entry could ever match it), the same "terminal segment shift" defect class documented for Go/Java/Kotlin above; a macro-only statement whose sole continuation is a popped `.unwrap()` (`write!(w, "…", x).unwrap();`) still counts as a call, tracked via a separate `_baseIsCall` flag so it doesn't fall through to "no call happened here" once the passthrough is gone. Three self-scan-flagged regexes (`(?:#\[[^\]]*\]\s*)+`, the attribute-skip pattern, appearing at three call sites) match the "optional/quantified group flanked by `\s*`" ReDoS heuristic shape but are linear by construction — each iteration is bounded by the mandatory literal `#[`…`]`, no shared character class exists for the engine to backtrack across — confirmed by direct timing (50 000 back-to-back attributes, 200 000 non-matching whitespace chars: both single-digit milliseconds), not merely asserted; see the comment at `_parseParams` in `parser-rust.js`. Guarded by `test/parser-rust.test.js` (CFG shape) and `test/rust-taint-flow.test.js` (end-to-end taint flow + precision cases). **Measured `bench/layer-recall` impact: 0 → 5/5 (100%) whole-corpus, 0 → 3/3 (100%) deep-tier** on first measurement — the corpus is small and every entry is annotation-sourced (axum/actix/rocket extractor parameters route directly into `paramAnnotations`), so 100% reflects the corpus's own composition, not general Rust ecosystem coverage; see `docs/METRICS.md`'s own disclosure. |
| Long-tail (solidity/go/swift/dart) | `tree-sitter-loader.js` | **Optional** `web-tree-sitter` + `tree-sitter-wasms` (ABI-pinned 0.20.8 ↔ 0.1.13), lazy + degrades when absent. Powers `sast/tree-sitter-sinks.js` (opt-in via `AGENTIC_SECURITY_TREE_SITTER=1`). Marked `--external` in the build so the committed bundle never embeds WASM. Rust's own tree-sitter grammar remains loadable here too (unaffected by `parser-rust.js` existing), but the hand-rolled parser above is what feeds the taint engine — this path is now redundant for Rust specifically, kept only because removing a language from `tree-sitter-sinks.js`'s opt-in surface is out of scope for this change. |

## Round-five IR additions (framework models)

Pinned in `test/framework-models-r5.test.js`. `parser-kt.js`: the function regex allows one level of nested parentheses in the parameter list (a function with `@PathVariable("id")` used to vanish entirely), `_parseKtParams` keeps annotated and `val`/`var` parameters and emits `paramAnnotations` (the annotation names, plus `ImplicitSpringMappedParam` for a plain `String` parameter of a method carrying a Spring mapping annotation, read back by `_ktMethodAnnotations` with string contents blanked), and the not-null assertion `x!!` is stripped in the same pass as `?.`. `parser-go.js`: a `[]byte(...)`/`[]rune(...)` conversion spanning the whole expression lowers to its operand (it was `unknown`, which dropped the taint of every `w.Write([]byte(...))`). `parser-rb.js`: the keyword-argument rule no longer reads `Net::HTTP.get(u)` as a keyword `Net:` holding the symbol `:HTTP...`, and a multiple assignment (`out, status = Open3.capture2(cmd)`) is an assignment of the right-hand side to its first target. `parser-py.helper.py` `_route_params`: a function decorated with a route-verb call (`route`, `get`, `post`, ...) whose first argument is a literal path starting with `/` marks its parameters `py:route-param`, except numeric-annotated ones, injected ones (`Depends`, `Security`, injected framework types), ones with a non-string literal default, and ones a numeric Flask converter binds. `parser-js.js`: a parameter of a function exported from a `'use server'` module, or of a function whose body carries the directive, is annotated `js:server-action`.

## Implicit handler parameters and Go line attribution (QA-006)

`implicit-handler-params.js` is the pure decision "is this parameter request-bound without any annotation". `parser-cs.js` emits a
`paramAnnotations` entry with decorator `ImplicitMvcActionParam` for a string-shaped parameter of a public, non-static, non-`[NonAction]` method of a
controller class (derived from Controller/ControllerBase/ApiController, or named `*Controller`) unless it carries `[FromServices]` or an explicit
`[From*]`; `parser-java.js` emits `ImplicitSpringMappedParam` for a plain `String` parameter of a method annotated `@GetMapping`/`@PostMapping`/
`@RequestMapping`/... The catalog turns those two names into sources; the IR states the fact and the catalog decides what is a source. Nothing in the
module reads a path, label or environment variable.

`parser-go.js` line attribution: `FUNC_RE`'s leading `\s*` swallows blank lines, so the function used to be placed at the first newline of the run above
it, and `_splitStatements` dropped blank and comment lines so every later statement was pulled upward by their count. Statement lines are now start-offset
based (`_splitStatements(...).lineOffsets`, `_buildCfg` takes the line the body BEGINS on), a `//` comment no longer swallows the newline that ends its
line, and nested if/for/closure bodies take their base from the real brace position. Tests: `test/evaluation/engine-mechanisms.test.js`.

## Python parser — dual-path with auto fallback

The Python pipeline has two implementations. The dispatcher in `index.js`
picks one at scan time:

```
AGENTIC_SECURITY_PY_PARSER=auto    (default) — try CST, fall back to regex
AGENTIC_SECURITY_PY_PARSER=cst     force CST; error if python3 missing
AGENTIC_SECURITY_PY_PARSER=regex   force regex
```

### Why two

The regex parser (`parser-py.js`) was the original v1. It's a hand-rolled
indentation walker with a balanced-paren expression matcher. It admits in
its own comments to dropping:

- list / dict / set / generator comprehensions
- decorators (parsed but body never lowered)
- `match` statements
- `async` / `await` (modeled as transparent unwrap)
- lambda bodies (collapsed to opaque)

Real-world Python is full of these. The taint engine silently no-ops on
every dropped function.

The CST parser (`parser-py-cst.js`) shells out to a small Python helper
script (`parser-py.helper.py`) that uses the stdlib `ast` module — zero
external dependencies, ships with every Python 3.8+ install. The helper
emits the same core IR shape (`{functions[{qid,name,line,params,cfg,file}],
topLevel}`) as the regex parser, **with one exception below.** The CFG is
built from the real AST, so:

- decorators don't drop the function record
- async def is recognized
- match statements don't drop the function (the body's `case` arms are a
  noop placeholder for now — future work — but the function is captured)
- comprehensions surface their elt expression so taint propagates through
  `[x for x in untrusted]`
- nested function defs become separate entries in `functions[]`
- `def f(x=Foo(1,2))` and `db.execute(sanitize(x))` parse correctly
- **`fn.calls` (CST path only)** — `parser-py-cst.js` derives
  `calls: [{site, callee, args, line}]` from the CFG after parsing (statement-
  position calls, plus calls embedded in an assign's RHS, a return/throw
  value, or an if condition). **The regex parser (`parser-py.js`) does not
  emit `fn.calls` at all.** In practice: a scan that falls back to the regex
  parser (no `python3` on PATH, too old, or the helper failing) still
  produces findings, but Python loses cross-function (interprocedural) taint
  tracking for that run — `tabulation.js`, `dataflow/index.js` and
  `callgraph.js` all read `fn.calls`, and an absent/empty array there means a
  function's call sites are invisible to them, same as if it called nothing.

### Where the helper is found (0.228.26)

`HELPER_PATH` comes from `shared/source-asset.js` `sourceAssetPath`: beside the module in the source tree, else `../src/ir/` from the bundle's `dist/`. The bundler copies no `.py` file, so before 0.228.26 every scan through the published CLI missed the helper and fell back to the regex parser (no interprocedural Python taint); the benches import the source tree and were unaffected. `test/bundle-optional-deps.test.js` scans a two-function Flask file through the BUILT bundle with `AGENTIC_SECURITY_PY_PARSER=cst` and requires the cross-function finding.

### Cost

- One `python3` subprocess **per `runScan`** (NOT per file). All Python
  files in the project go in a single batched stdin payload, parsed in a
  single linear loop on the Python side.
- Capability probe (`python3 --version`) runs ONCE per process and is
  cached.
- When the helper crashes mid-batch, the dispatcher silently falls back
  to the regex parser. Set `AGENTIC_SECURITY_PY_PARSER_DEBUG=1` to see
  the failure on stderr.

### When `auto` falls back to regex

- `python3` / `python` not on PATH
- Python version < 3.8
- helper script's stdin JSON corruption
- helper subprocess timeout (30 s for the whole batch — generous;
  `AGENTIC_SECURITY_PY_BATCH_TIMEOUT_MS`)
- capability probe timeout (5 s; `AGENTIC_SECURITY_PY_PROBE_TIMEOUT_MS`)
- helper output isn't parseable JSON

Each of these is a real failure mode; the regex fallback keeps the scan
producing findings instead of returning empty.

### Fallbacks are recorded, not silent

Every fallback above calls `noteParserDegradation(reason)`. Read it with
`pythonParserDegradation()` and clear it with `resetPythonParserDegradation()`
(both re-exported from `./index.js`).

This exists because a silent fallback is indistinguishable from a detection
regression: no `fn.calls` means no interprocedural Python taint, so a test
that *depends* on interprocedural analysis just stops finding anything. The
CVE-replay corpus gate (`bench/cve-replay/runner.mjs`) resets the record
before each deep Python entry and checks it after, reporting `env-error` and
exiting 3 instead of scoring a phantom `pre:FN`. It had already produced a
real flake: exit 1 `REGRESSED` then exit 0 on the same clean tree, minutes
apart, purely from machine load.

Two hardening changes back this:
- The probe timeout is **not cached**. `spawnSync` reports a timeout via
  `r.error.code === 'ETIMEDOUT'` with a null status — that is a load symptom,
  not "python is missing", so it does not poison `_capability` for the rest
  of the process. Only a genuine `no-python3-on-path` is cached.
- Budgets were raised (1.5 s → 5 s probe, 10 s → 30 s batch) and made
  env-tunable for constrained runners.

If you add a new caller that requires the CST path, check
`pythonParserDegradation()` rather than assuming the parse you got is the
parse you asked for.

### What CST models (and the one remaining limit)

The helper now lowers — and the dataflow engine propagates taint through — all
of the constructs this section once listed as unmodeled. Verified end-to-end in
`test/parser-py-cst.test.js` (`#16` flow tests):

- `match` case bodies — each `case` arm lowers to an `if` (the pattern) plus its
  body block; a capture pattern (`case Foo(x)`) emits an assign for the binding.
  Taint flows source → through a case body → sink.
- walrus `:=` — the named binding is tracked as its own assign, both at statement
  position and inside `if`/`while` tests (`_emit_walrus_assigns`).
- comprehension generators — the loop-var assign from the iter AND the
  generator's own `if` filters are emitted (`for x in iter if cond`).
- destructuring assignment (`a, b = expr`) — one assign per target, sourced from
  the element (`member[]`) of the RHS.

**Taint-recall PRD (80%) Tier 5: `_lower_expr`'s `ast.Call` branch silently discarded an entire inner call in a 2+-level chain.** Found via `CVE-2019-10097-python-path-traversal`'s real-world shape `open(tainted).read()`: the old `_flatten_callee` "mixed shape" fallback (`return parts[-1] if parts else None`) collapsed a chain to its LAST callee name only and threw away every earlier `Call` node's own arguments in the process — not misattribution, genuine absence from the IR, so `tainted` never appeared anywhere in `open(tainted).read()`'s lowered form. Replaced with `_lower_call_chain(node)`, which walks the chain outer-to-inner, reconstructs the dot-joined callee name in source order, and accumulates each level's args outermost-first — the same accumulation convention `_followChain` uses in every hand-rolled JS-family parser in this directory. New sink `py-open-read-chained` (`callee: 'read', receiver: '^open'`, `argIndex: 'all'`) targets the now-visible chain. Guarded by `test/catalog-path-ssrf-p3.test.js`; regression-checked via full `npm run test:dataflow` (no drift). ⚠ The function's own docstring is Python source text inside a triple-quoted string LITERAL, not a `#`-comment — `blankComments()` does not strip it, so an illustrative code EXAMPLE written literally in the docstring (`open('/var/data/' + name).read()`) was matched as real vulnerable code by this project's own self-scan. Reworded to describe the shape in prose (referencing the corpus fixture by path) rather than literal syntax — the general lesson (illustrative code inside a Python docstring is live source text to every detector, unlike a `#` comment) applies to any future docstring in this file or `parser-py.js`.

**Remaining limit (a deep-engine collection-element trait, NOT a dropped CFG
node):** taint carried through the *element* of a destructured tuple or a
comprehension result — `a, b = src1, src2; sink(a)` or `xs = [src…]; sink(xs[0])`
— does not always reach a finding. That's the collection-element-taint limitation
tracked in `../dataflow/CLAUDE.md`; the CFG nodes are present, the element-level
propagation is the open item.

## IR shape contract

Every parser must produce this shape:

```js
{
  file: 'rel/path.py',
  functions: [
    {
      qid: 'file.py::name@line#sha',  // stable cross-file identifier
      name: 'function_name',
      line: 42,
      params: ['arg1', 'arg2', ...],
      paramAnnotations: [{index, name, decorator}],  // R14(a): OPTIONAL — present only
                                                        // when a param carries a recognized
                                                        // framework decorator/attribute.
                                                        // Populated by parser-cs.js,
                                                        // parser-js.js, parser-java.js.
      file: 'file.py',
      cfg: {
        entry: 'nodeId',
        exit:  'nodeId',
        nodes: {
          [nodeId]: {
            kind: 'entry'|'exit'|'noop'|'loop-header'|'assign'|'call'
                  |'if'|'return'|'throw'|'unknown',
            line: number,
            succ: [nodeId, ...],
            pred: [nodeId, ...],
            // kind-specific:
            // assign:  target (string or null), source (expr)
            // call:    callee (string or expr), args ([expr])
            // if:      cond (expr)
            // return:  value (expr or null)
          }
        }
      }
    }
  ],
  topLevel: null,   // qid of the synthetic <module> function wrapping
                    // top-level statements, or null if the file has none
                    // worth lowering. JS, Python (CST + regex), PHP, and
                    // Ruby all populate this (PRD R14(b)); the other IR
                    // languages still leave it null.
}
```

Expression shape (returned by `source`, `cond`, `args[i]`, etc.):

```js
{ kind: 'literal',  value: any }
{ kind: 'ident',    name: 'x' }
{ kind: 'member',   object: expr, prop: 'attr' }
{ kind: 'binary',   op: '+', left: expr, right: expr }
{ kind: 'logical',  op: 'and'|'or', left: expr, right: expr }
{ kind: 'tpl',      parts: [expr, ...] }
{ kind: 'call',     callee: string|expr, args: [expr, ...] }
{ kind: 'array',    elements: [expr, ...] }
{ kind: 'object',   props: [{value: expr}, ...] }
{ kind: 'union',    branches: [expr, expr] }
{ kind: 'unknown' }
```

Any change to this shape must update **all** parsers AND the dataflow
engine — `scanner/src/dataflow/engine.js` is the contract reader.

## Adding a Python construct

1. Add a recognizer + lowerer branch in `parser-py.helper.py`'s
   `_lower_stmt` or `_lower_expr` function.
2. Add a fixture-style test in `scanner/test/parser-py-cst.test.js`.
3. Run `npm run test:dataflow` to confirm no IR-consumer regressions.
4. Optionally: add a corresponding case to `parser-py.js` so the regex
   fallback handles the same shape (but don't block on this — the regex
   parser is a fallback, not a target).

## When to retire the regex parser

The regex parser stays as long as some customers run scans on machines
without Python 3.8+. Realistic CI / dev environments have Python; locked-
down enterprise runners sometimes don't. Targets for retirement:

- Two minor releases with zero `parser-py-cst → regex` fallbacks reported
  via the optional telemetry surface.
- Or, the `AGENTIC_SECURITY_PY_PARSER` env defaults to `cst` (strict
  mode) for one release with no customer complaint tickets filed.
- The `fn.calls` gap above is a concrete, ongoing argument for retirement:
  every fallback to the regex parser is now also a silent loss of Python
  interprocedural analysis, not just the older, vaguer "some constructs get
  dropped" cost.

## Cross-scan IR cache and node ids

`buildProjectIR(files, { irCache })` and `buildProjectIRAsync` accept an optional cache object (`dataflow/ir-cache.js`, opened by `engine.js` only when the cross-scan cache is on): an unchanged JavaScript or TypeScript file is read back instead of parsed, and a new parse is stored. With no cache the behaviour is exactly as before. Node ids (`n123`) come from a process-global counter in `parser-js.js`; a restored file is renumbered from the same counter through `reserveNodeIds(count)` so ids stay unique across the process. The ids sit in `cfg.entry`, `cfg.exit`, the `cfg.nodes` keys and each node's `id`/`succ`/`pred`, `fn.returns`, `fn.calls[].site`, `fn.writes[*][].node` and `fn.reads[*][]`; if a parser change puts an id anywhere else, the store-time check refuses to cache that file (it counts as `skipped` in the cache's `stats()`, and the file is parsed on every scan), so a new id-bearing field costs speed, never correctness. Name resolution in `callgraph.js` is answered from a name-to-candidates index (`qidsByName`, built in the order the per-file tables were built), so a name that no file defines is a lookup, not a scan of every file.

## Semantic graph (`semantic-graph.js`, engineering-excellence E2-01)

An additive, typed, versioned view over this IR: `Symbol`, `CallSite`, `Allocation`, `FieldAccess`, `ValueOrigin`, plus the schema-only lists `ServiceBoundary`, `StorageEdge`, `Sanitizer`, `Guard`. Ids are content-derived and never include a line, so a blank line above a function moves no id. It reads the CFG (the one structure every language's IR shares; `writes` exists for JavaScript only). Nothing on the scan path imports it, so findings and `chain[]` cannot change; a test pins that. Columns are `null` (the IR has lines only) and say `locationPrecision: "line"`. Contract and the measured per-language construct matrix: `docs/engineering-excellence/IR_CONTRACT.md` (regenerate with `node scripts/engineering-excellence/ir-matrix.mjs`). Do not add a `site` field: IR site ids come from a process-global counter and are not stable across builds.

## Java service-layer shapes and the JavaScript size cap (0.219.0)

Found by tracing one development entry of the independent bench whose SQL flow the engine lost three times on the way from the
resource to the sink (none of the changes is keyed on it; it still does not score, because its JAX-RS interface is not in the
cached tree):

- **Field types.** `parser-java.js` `_classRecord` records `fieldTypes` (`protected final AssetService assetService;` gives
  `{ assetService: 'AssetService' }`) beside `fields`. `class-hierarchy.js` keeps them per class, and `classOfVar` falls back to
  the enclosing class's field type (walking `extends`) when the function neither declares nor receives the name: `localNames`
  (parameters and assignment targets per function, typed or not) refuses the fallback for a shadowing local, so an untyped local
  of the same name never resolves through the field. A call on a field whose declared type is a project class now resolves through
  the existing `_resolveMemberCalleeViaCHA` path; a library type resolves to nothing, as before.
- **Overloads by arity.** `callgraph.js` keeps every definition behind a name (`allByName`, `classMethodsAll`, `bareTailAllInFile`)
  and `_resolveImpl` takes an `argCount`: among several same-named definitions the one whose parameter count equals the call's
  argument count wins when exactly one does; otherwise the previous answer stands (last-indexed for `classMethods`, refused for a
  same-file bare collision). `engine.js` passes the call's argument count from every site that has one. Before, a two-overload
  class resolved to whichever overload was indexed last, so the result depended on declaration order.
- **Lambda bodies.** `buildCfgFromBody` lowers a lambda's block or expression body INTO the enclosing method's CFG right after the
  statement that contains it (`walkLambdaBodies`, hooked on expression statements, local declarations and returns). The body reads
  the enclosing scope, so a captured tainted value reaching a sink inside it is a real flow; a lambda's own parameters stay unbound,
  so `xs.forEach(s -> sink(s))` fabricates nothing. Nested class bodies are not entered.
- **JavaScript size cap.** `parser-js.js` refused any file over 500,000 characters and recorded nothing. The cap is now
  `JS_MAX_CHARS` (1,500,000, the module resolver's limit) and a skip is recorded in `jsOversizeSkips()`. Across the 180
  development trees, 25 JavaScript or TypeScript files sat between the two caps (editor and chart bundles, a generated schema);
  Babel parses a 520 KB bundle in about 60 ms.

Tests: `test/java-field-receiver-taint.test.js` (each positive with a refusing twin), `test/parser-js-size-cap.test.js`.

## Python classes and TypeScript casts (0.219.0)

- **Python class awareness (`parser-py.helper.py`).** The helper emits `classes` (name, bases, the attributes a class assigns and their declared
  or constructed types: `self.svc = Service()`, `self.svc = svc` with `svc: Service` in the signature, `svc: Service = ...`, class-level
  `svc = Service()`), a method's qid carries its class (`file::Class::method@line#hash`, the shape `callgraph.js` and `class-hierarchy.js` read
  for Java and C#) while `name` stays bare, `paramTypes` from type hints (`Optional[X]` and `X | None` give `X`), and `declaredType` on a
  local bound to a constructor call or an annotated assignment. A capitalised callee is a constructor by convention; the hierarchy honours only
  a project class, so a library name resolves to nothing. With these, `s.update(name)`, `Service().update(name)`, a module-level instance, a
  field, a typed parameter, `self.helper(name)` (own class or an ancestor, class-aware: two view classes defining `post` never cross) and
  `self.svc.update(name)` all reach the callee. Before, no Python instance-method call resolved at all.
- **The receiver parameter is not an argument slot (`engine.js` `_callParams`, `callgraph.js` arity).** A Python method's `self`/`cls` is
  supplied by the receiver; arguments map onto the parameters after it. Before, `s.update(name)` bound `name` to `self`.
- **Module-level instances (`class-hierarchy.js` `moduleVars`).** A module-level binding with a declared or constructed type is the type of
  that name in every function of the file that does not bind the name itself; two module-level types for one name refuse.
- **TypeScript wrappers (`parser-js.js`).** `x as T`, `x!`, `<T>x`, `x satisfies T`, `f<T>` and a parenthesised expression lower to the
  wrapped expression (they lowered to `unknown`, so `req.query.name as string`, the ordinary typed-handler read, cut every flow). In a `.ts`
  file the React preset is off, because `<T>expr` is a type assertion there and parsed as JSX before; `.js`, `.jsx` and `.tsx` keep JSX.

- **TypeScript classes and types (`parser-js.js`).** Read before the preset strips them: `fn.paramTypes` from parameter annotations
  (`svc: ItemService`, `Svc | null` gives `Svc`), `declaredType` on a local with an annotation or a `new X()` initialiser, and
  `ir.classes` for every class in the file (name, base, fields with types from annotations, constructor parameter properties, and
  constructor assignments `this.x = new Y()` or `this.x = p` with `p` typed). The engine's hierarchy path resolves `this.svc.find(name)`
  through the field's type and `this.helper(name)` to the own class or an ancestor. NestJS-style injected services never resolved before.
- **Destructured parameters bind their names (`parser-js.js`).** `async ({ city, units: u, ...rest }) => ...` emits `city = <obj>.city`,
  `u = <obj>.units`, `rest = <obj>` at function entry, so a source marked on the parameter reaches the fields. Before, the names were unbound.
  The engine side of this is `_entryOpts` in `dataflow/engine.js`: an object literal argument enters the callee by field, so a tainted
  `decision` does not make a destructured sibling `root` tainted (six such flows appeared on this repository's own code the day the
  bindings landed).
- **MCP tool handlers (`parser-js.js`, `catalog.js`).** The function passed last to `server.tool(name, [description,] schema, handler)` or
  `server.registerTool(name, config, handler)` with at least three arguments carries `js:mcp-tool-handler` on its first parameter; the catalog's
  `js-mcp-tool-handler-args` makes it an agent-tool source. The two-argument `tool(name, handler)` has no schema and is not marked; an unrelated
  `.tool(` whose handler reads nothing from its parameter produces nothing.

Tests: `test/python-class-taint.test.js`, `test/parser-js-ts-casts.test.js`, `test/ts-class-mcp-taint.test.js` (each positive with a refusing twin).

## 0.220.0: Python framework shapes, call chains, tRPC

- **A chained call keeps its inner call (`parser-py.helper.py`, `_inner_calls`).** `cur.execute(q).fetchall()` still lowers to the dotted callee
  `cur.execute.fetchall` with the merged argument list (every consumer of that form is unchanged), and now also carries `innerCalls`: the call
  the callee is built on, lowered on its own with its own arguments and line. The engine gives each inner call a sink site
  (`_chainSinkFindings`), which the merged form cannot: `obj.exec.run(x)` (a member chain) and `obj.exec().run(x)` (a call chain) flatten to
  the same string. Both the expression lowering and the statement-level call node carry it.
- **`await f(x)` as a statement is the call f(x).** It lowered to a noop before; `await asyncio.create_subprocess_shell(cmd)` had no node.
- **`with X() as c` types `c` (`declaredType`)** as a plain assignment does, so `receiverTypeIn` can confirm a sink on a short name
  (`c.get(url)` with `c` an httpx Client).
- **FastAPI dependencies.** A parameter whose default is `Depends(fn)` or `Security(fn)` is stated as `name = fn()` at the top of the body
  (the engine resolves `fn` and reads its return taint), and every function referenced that way has its own text parameters marked
  `py:route-param` (`_route_params(..., assume_route=True)`): FastAPI fills them from the request exactly as it fills a route handler's.
  `Depends(get_db)` returning a session states nothing tainted; an `int` parameter is skipped as on a route.
- **Django URL captures (`urlCaptures`, linked by `ir/index.js` `linkDjangoUrlCaptures`).** `path("a/<name>/", views.v)`, `re_path(r"(?P<name>\\w+)", v)`
  and the old `url(...)` are recorded per file with the view's name, its module when written `views.v`, and the text captures (`str`, `slug`,
  `path` or no converter; a named group whose pattern is not digit-only). After all files are parsed the view is found by name in the named
  module beside the urls file (any file of that name when there is exactly one), or in the urls file's directory for a bare name, and the
  matching parameters get `py:django-url-capture`; a class-based `V.as_view()` is not linked. Numeric converters, methods and ambiguity refuse.
- **tRPC (`parser-js.js`).** The resolver passed to `.query`, `.mutation` or `.subscription` on a chain that carries `.input(schema)` gets
  `js:trpc-procedure-handler` on the `input` field of its first parameter (`<obj>.input` when destructured, `opts.input` when named); `ctx`
  is not marked, and a procedure with no `.input` marks nothing.

## 0.220.0, second half: resolution, more sources, Python bodies, allowlists

- **Module resolution (`module-resolver.js`).** `tsconfig.json` (or the jsconfig equivalent) `compilerOptions.paths` and `baseUrl` are read (leniently: comments
  and trailing commas stripped; the file nearest the root wins; `extends` is not followed): `@/lib/db` maps through its pattern, `lib/db`
  under baseUrl. A specifier an alias pattern names but no file answers is `unresolved` (never guessed from a bare name). Python absolute
  imports are tried from the repository root, `src/`, and the importer's package parents (a module three packages deep under `src/`
  importing `app.svc`), and `from . import svc` binds the sibling submodule `svc` so `svc.find()` resolves.
- **Python (`parser-py.helper.py`).** A statement-level comprehension binds its loop variable to an element of the iterable and emits its head
  call as a call node; `f = lambda h: ...` is a function record named `f` (a later `f(x)` resolves to it); a function's return annotation is
  `returnType` (class-hierarchy.js types `s = make()` from `def make() -> Service`); `task.delay(a)`, `task.apply_async(args=[a])`,
  `queue.enqueue(fn, a)` and `executor.submit(fn, a)` emit the call `fn(a)` beside the dispatch (`dispatch` names the form). Class bases decide
  three parameter facts (`_class_param_annotations`): a `*Servicer` method's `request` (`py:grpc-request`), a `resolve_x(self, info, ...)`
  method's arguments after info (`py:graphql-resolver-arg`), and a View-like class's verb-method parameters after (self, request)
  (`py:django-view-kwarg`); inside such a class `self.kwargs` lowers to the synthetic call `django_view.kwargs`, a catalog source.
- **JavaScript (`parser-js.js`).** Route modules: an exported Remix `loader`/`action` under a routes directory, a SvelteKit `load` in a
  +page/+layout(.server) file and the verb exports of a +server file get `js:route-module-handler` on the `params`, `url` and `request`
  fields of their first parameter. An allowlist ternary (`COLS.includes(v) ? v : 'name'`, also `.has`, `indexOf(v) !== -1` and the negated
  form) over a constant collection of literals (a top-level `const` array or Set, or an inline literal array) lowers to the fallback branch
  alone: the value is one of the constants.
- **Ruby (`parser-rb.js`).** A keyword argument lowers to a one-key record (`{ id: <value> }`), so a string-only sink can refuse the
  parameterised form (`where(id: x)`) while the value's taint still reaches the call.
- **Template literals carry their text (`parser-js.js`, 0.220.0).** `\`https://h/${a}/x/${b}\`` lowers to `tpl` parts
  `['https://h/', a, '/x/', b]` (empty chunks left out), so the engine can read what a URL begins with and which keywords a template's
  constant text carries. Before, only the expressions were kept.

## 0.222.0: assignment-side calls are in the call summary

`fn.calls` (the per-function call-site summary that `ir/callgraph.js` and the context-intelligence symbol graph read) left out every
call that was the right-hand side of a declaration or an assignment: the `CallExpression` visitor returned early because the
assignment's own CFG node carries the call. The CFG was right; the summary was not, so `const r = helper(x)` was a call nobody could
follow across functions, and a route handler that delegated to a service module reached no sensitive operation at all. The visitor now
records the call in the summary with the assignment node as its `site` (a `WeakMap` keyed by the AST node, never a property on the
cached function record). `dataflow/demand-query.js` had compensated for the omission with its own index; both indexes now agree.

## Workspace packages (`module-resolver.js`)

A monorepo imports its own packages by name (`@org/lib/utils/x`). The resolver used to call that an external package, so no call into a
sibling package was followed by the import. `readWorkspacePackages` reads every `package.json` of the repository that declares a `name`
(dependency folders excluded); a specifier that begins with one of those names resolves to a file under the package's directory, or under
its `src/`, and the bare name resolves to the manifest's `source`, `types`, `module` or `main`, then `index`, then `src/index`. Two packages
declaring one name refuse both. A declared package whose file is not found is `unresolved`, never guessed. The manifests are not code
files, so `engine.js` passes them (with any tsconfig or jsconfig) to the IR builder as `opts.moduleFiles`, which reach only the module index.
`exports` maps and `extends` in a tsconfig are not read. Tests: `test/workspace-package-imports.test.js` (the positive fails on the
previous resolver; the twin with no declaring manifest stays reported).

## Typed route parameters in Python (0.228.9)

`_route_params` in `parser-py.helper.py` skips two more kinds of parameter: the pydantic UUID variants (`UUID1` to `UUID8`), `timedelta` and
the remaining constrained and strict numeric types, and a parameter annotated with an enum class that the SAME file defines (a base named
`Enum`, `IntEnum`, `StrEnum`, `Flag` or `IntFlag`; `_FILE_ENUMS`, refilled per file in `_process_one`). The framework rejects any value
outside the enum's own constants, so the parameter is not request text. An imported name is not known to be an enum and stays marked, as
does a class with any other base. Test: `test/framework-models-r5.test.js` (fails on the previous helper).

## Round 23 (0.228.11): Python aliases, worker dispatch, call-form decorators

- `py-module-aliases.js` (`pythonModuleAliases`, `canonicalizePythonModuleAliases`, wired in `index.js` around the Python parse):
  `import requests as rq` makes `rq.get` the same callee as `requests.get` in the IR, so catalog entries keyed on the module name
  apply. An alias is left alone when the name is rebound, is a parameter, names two modules, equals the module's own last segment, or
  comes from a from-import.
- `parser-py.helper.py` `_dispatch_call`: a function handed to a thread, process, timer, executor or task runner (`target=` with
  `args=`, `run_in_executor`, `spawn`, `add_task`, `to_thread`, `run_in_threadpool`, `start_soon`, `run_sync`) is lowered to a call of
  that function with those arguments, so taint in the arguments reaches the worker's body.
- `parser-py.helper.py` `_apply_call_form_decorators`: a module-level statement `deco(...)(fn)` attaches the decorator to `fn`, the
  form used to register a route without the `@` syntax.

## Request aliases (0.228.21)

`py-module-aliases.js` also holds two narrow rewrites for the request object, applied where the files are parsed in `index.js`:

- `pythonRequestAliases`: `from flask|quart|bottle import request as X` reads `X` back as `request`, unless the file rebinds `X`.
  The general rule above still leaves every other `from x import y as z` alone.
- `canonicalizeRequestTypedParams` (TypeScript files): a function with exactly one parameter whose declared type is the
  framework's request type (`Request`, `express.Request`, `NextApiRequest`, `IncomingMessage`) has that parameter read as `req`
  inside the function, and records `fn.requestParamAlias`. Nothing is inferred for an untyped parameter: a renamed parameter in
  plain JavaScript is still not a source, and that needs the handler's registration, not its spelling.

Both exist because every request source in the catalog is written against the conventional name. Pinned in `test/review-p0.test.js`.

## TypeScript type-checker facts (`ts-checker.js`, review item 5, 0.228.29)

Which handler parameter is the framework's request used to be decided from the parameter's type TEXT (`canonicalizeRequestTypedParams`)
or a route registration's parameter count. `typeScriptRequestParams(fileContents, { root })` asks the TypeScript compiler instead: one
`Program` per scan over the scanned `.ts`/`.tsx`/`.mts`/`.cts` files (served from memory; declaration files of imported packages read from
disk), the project's `tsconfig.json` for module settings only (never emit options or plugins), and for every function-like node each
identifier parameter's declared OR contextual type. A type is a request when a declaration of its symbol (aliases followed, unions with
only `null`/`undefined` besides, intersections, base interfaces walked to depth 6) has a request name AND lives in that framework's
package: express and express-serve-static-core `Request`, next `NextApiRequest`/`NextRequest`, fastify `FastifyRequest`, koa `Request`,
Node's `IncomingMessage`/`Http2ServerRequest`, and the fetch `Request` from TypeScript's DOM library or undici types. The answer is keyed
`"<line>:<param>"` with both start lines of the function (with and without modifiers), matched against the IR function's `line`, and
`canonicalizeCheckerRequestParams` applies the same rewrite as the text rule (one request parameter per function, read as `req`).

- **When it decides.** Only when it covered the file (`status: 'ok'`); then the text rule does not run for that file, so a project's
  own class named `Request` is no longer a request. Otherwise the text rule decides exactly as before.
- **Where `typescript` comes from.** The scanned project's own install first, then beside the scanner (the `typescript` 6 dev dependency,
  which is what the tests use); it is required at run time through a variable name and never bundled. TypeScript 7 (the native
  compiler) has no in-process program API: the reason says so and the text rule decides. `AGENTIC_SECURITY_TS_CHECKER=0` turns it off;
  `AGENTIC_SECURITY_TS_CHECKER_MAX_FILES` (default 3000) bounds it. It runs only where the IR is built, that is in deep mode.
- **Reported.** `scanHealth.deepAnalysis.typeChecker`: `status` (`ok`, `unavailable`, `skipped`, `error`), `reason`, `files`, `ms`,
  `from`, `version`, `requestParams`. Absent for a scan with no TypeScript file.
- **Callees (0.228.31).** The same compiler run names the function each call reaches: `calleesByFile` maps a file to
  `"<line>:<name>"` keys (the call's line and its statement's line; the name is the last segment of the callee, which is what every
  IR form of it ends in, `makeRepo().find(x)` and `this.repo.find(x)` included) and the declaration's file, lines and name. The
  compiler follows imports, `export *` and renamed re-exports, default exports, namespace imports, the return type of another call
  and a variable's inferred type. Only a function with a body in a scanned file is an answer: an interface or abstract method, an
  overload set with more than one body, a declaration file and a library function are not. Two calls of one name on one line that
  reach different declarations give that key no answer. `ir/index.js` `checkerCalleeQids` matches each declaration to the IR
  function of its file that starts on one of its lines and carries its name (exactly one, or no answer); `buildCallGraph(perFile,
  fileContents, { checkerCallees })` takes it before every name-based rule when it builds the edges and exposes `checkerCallee(file,
  line, name)`, which `dataflow/engine.js` `_resolveCalleeForSummary` asks first with the walk's current line. The other resolvers
  (`resolve`, `resolveKnownCallee`, used by tabulation, IFDS and demand queries) have no line and are unchanged.
  `AGENTIC_SECURITY_TS_CHECKER_CALLEES=0` turns this half off and keeps the request answers. Measured on nest (2,077 TypeScript
  files): the checker's time 1.8 s to 2.7 s and its heap 390 MB to 528 MB, 11,765 calls resolved, one ambiguous key, and the same
  57 traced findings in a deep scan with the answers off and on. Files served
  from memory resolve their imports too (`directoryExists` answers for their directories).
- **Not done.** The receiver type of a member call is still taken from the parser's types in `class-hierarchy.js`, and an interface
  method is not resolved to its implementations.

Tests: `test/ts-type-checker.test.js` (four shapes the text rule missed are traced; a project class named `Request`, a union with a
non-request and an unrelated object are not; the checker-off run is pinned to the old behaviour so the comparison stays meaningful) and
`test/ts-checker-callees.test.js` (five cross-file shapes the name-based resolution missed are traced and are not with the checker off;
a same-named method of another class, an interface method and an ambiguous line are no answer).
