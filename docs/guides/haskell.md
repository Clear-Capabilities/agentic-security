# Haskell

Scanning Haskell works with no GHC, Cabal, Stack, Nix or network: the scanner reads the source itself and never
runs a project's code, `Setup.hs`, Template Haskell or compiler plugins. This guide records what is analysed,
how, and where the limits are. Every statement here is backed by a test in `scanner/test/haskell/` or
`scanner/test/language/`, and every table or output block marked *generated* is produced from the code's own
registries or from a real run (`node scripts/render-language-docs.mjs --check` fails when one is stale).

**Prerequisites:** Node.js >= 24. Nothing else is needed for the default scan. Optional tools are listed under
[What needs a tool](#what-needs-a-tool).

---

## Scan a Haskell project

```bash
npx @clear-capabilities/agentic-security-scanner@latest scan .
```

That is the whole install-and-run path. Haskell is found by file type: `.hs`, `.lhs`, `.hs-boot` and `.hsc` sources,
and by the manifests `*.cabal`, `cabal.project`, `cabal.project.freeze`, `package.yaml`, `stack.yaml` and
`stack.yaml.lock`. Build output (`dist-newstyle/`, `.stack-work/`, `.cabal-sandbox/`) is never walked; the two resolved
dependency exports below are read by exact path only.

To try it on something known, scan the examples in this repository:

```bash
npx @clear-capabilities/agentic-security-scanner@latest scan examples/haskell-app/vulnerable
```

All the usual scan modes work unchanged: `--format` (every report format), `--set-baseline` / `--since-baseline`,
`--changed-since`, `--only sca|sast|secrets`, `ci --assurance advisory|standard|strict`, and the line-scoped suppression
`-- agentic-security-ignore: <rule>` (a `{- ... -}` block form works too). A pragma is recognised only inside a comment, so
the same words in a string or an operator such as `-->` suppress nothing. The exit code is the usual one: `0` clean,
`1` low or medium, `2` high, `3` critical, `4` the scan itself failed.

### What a scan of the vulnerable example reports

<!-- generated:ex-hs-vuln:start -->
Captured from the built bundle on `examples/haskell-app/vulnerable`: exit code **3**, scan health **partial**.

| Severity | Family | CWE | Location |
| --- | --- | --- | --- |
| high | `weak-randomness` | CWE-338 | src/Main.hs:21 |
| high | `sensitive-logging` | CWE-532 | src/Main.hs:24 |
| critical | `multi-sink-taint-chain` | CWE-20 | src/Main.hs:32 |
| critical | `sql-injection` | CWE-89 | src/Main.hs:32 |
| high | `missing-authentication` | CWE-306 | src/Main.hs:34 |
| critical | `command-injection` | CWE-78 | src/Main.hs:36 |
| high | `missing-authentication` | CWE-306 | src/Main.hs:38 |
| high | `broken-object-authorization` | CWE-639 | src/Main.hs:40 |

Scan-health conditions:
- no Hackage advisory snapshot is loaded: Haskell dependency vulnerabilities were not assessed. no advisory snapshot configured (set AGENTIC_SECURITY_HACKAGE_ADVISORIES, or place hackage-advisories.json in the operator configuration directory, agentic-security under XDG_CONFIG_HOME) To fetch advisories from the OSV Hackage feed instead, set AGENTIC_SECURITY_HACKAGE_ADVISORIES_LIVE=1 (network, opt-in).

Disclosed limits: `license-data-unavailable`, `unmodeled-imports`.
<!-- generated:ex-hs-vuln:end -->

The `fixed` counterpart of the same service, with a parameterised query, no shell, a CSPRNG token, no logged secret and
an owner check in the statement, reports one informational finding and is `partial` for a reason worth reading: no advisory
snapshot is configured, so the dependencies were not checked against anything and the scan does not call itself complete.

<!-- generated:ex-hs-fixed:start -->
Captured from the built bundle on `examples/haskell-app/fixed`: exit code **0**, scan health **partial**.

| Severity | Family | CWE | Location |
| --- | --- | --- | --- |
| info | `argument-injection` | CWE-88 | src/Main.hs:46 |

Scan-health conditions:
- no Hackage advisory snapshot is loaded: Haskell dependency vulnerabilities were not assessed. no advisory snapshot configured (set AGENTIC_SECURITY_HACKAGE_ADVISORIES, or place hackage-advisories.json in the operator configuration directory, agentic-security under XDG_CONFIG_HOME) To fetch advisories from the OSV Hackage feed instead, set AGENTIC_SECURITY_HACKAGE_ADVISORIES_LIVE=1 (network, opt-in).

Disclosed limits: `license-data-unavailable`, `unmodeled-imports`.
<!-- generated:ex-hs-fixed:end -->

## Who controls the input: trust boundaries

A flow from a source to a sink is a vulnerability only when the party that controls the source is not the party the
program runs for. Every taint finding in a Haskell file carries a `trustBoundary` verdict and the origins the engine
recorded (`sourceRoots`; a value derived from a source, returned from a function or passed through several calls keeps its
origin):

| Verdict | What supplies the value | What the scan does |
| --- | --- | --- |
| `attacker-reachable` | a request parameter, body, header or cookie, a socket, a remote HTTP response | reported at its normal severity |
| `operator-controlled` | command-line arguments or environment variables; in a command-line program also the files it is pointed at | lowered to `info`, the severity it would have had is kept in `originalSeverity` |
| `api-contract` | a parameter of an exported function nothing calls, handed whole to a process (`exec exe args = callProcess exe args`) | lowered to `info`: a thin wrapper, the caller chose what to run |
| `entry-parameter` | a parameter of such a function used inside a command or path the function builds | reported |
| `data-input` | standard input, or file content in a service or library; when every origin is a read of a file at a literal path in the program text, the finding is lowered to `low` with the reason | reported (`low` for a literal path) |
| `unattributed` | no origin recorded | reported |

A *command-line program* is code reached only from `main` functions whose reachable modules import no server framework
or socket library; a *service* is code reachable from a `main` that does. Code no `main` reaches is a library whose callers
are unknown. This is a fact about the call graph, not about names or paths. A command-line program whose taint carries no
recorded origin at all is treated as operator-controlled and the finding says it was inferred. Standard input stays
reported everywhere: it is data the program processes, and a flow from it to a command is still a finding.

A lowered finding is not deleted. It appears at `info` with the reason, so an auditor still sees it, and it never
counts toward a severity gate. Two things this does **not** do: it does not read comments or names (a test enforces that
comments change nothing), and it does not decide that a library function is safe. A path operation on a caller-named
file (`saveUpload name content = withFile name WriteMode ...`) is still reported, because the scanner cannot see the
callers of an exported function; once something in the analysed code calls the function, its parameters take the values
those callers pass.

Other rules read the function around a call for the same reason. A weak hash (MD5, SHA-1) is a finding where a visible use
depends on it (the digest is compared with another value, a secret is hashed, the result is a credential) and an `info`
note where it only names a file or keys a cache. A generator used for a salt is not reported (a salt must be unique, not
unpredictable). A cookie whose whole value is a constant (a cleared login) is not a credential. An unbounded read is
reported for a socket handle or for an uncalled entry point that slurps standard input, not for a local file or a child
process's pipe. A partial function (`head`) on a parameter is reported for a framework handler or an uncalled function,
not inside a helper the program itself calls.

Two rules read the shape of one expression instead of a call (since round 24, `hs-dotdot-filter-split-path` and
`hs-narrow-product-allocation`, both medium):

- **A parent-directory check on `splitPath` pieces (CWE-22).** `splitPath` keeps the separator on every piece but the
  last (`splitPath "a/../b"` is `["a/", "../", "b"]`), so a piece inside the path is never equal to `".."`. An equality
  or membership test against `".."` on those pieces (`filter`, `any`, `all`, `elem`, `notElem`, `takeWhile`,
  `dropWhile`, `map`, a list comprehension, in the same expression or the same top-level binding with its `where` and
  `let` bindings) is reported. Nothing is reported when the split is `splitDirectories`, the comparison is
  `equalFilePath`, the piece goes through `dropTrailingPathSeparator` first, or the code also tests `"../"`.
- **An allocation sized by a product computed in a narrow type (CWE-190).** `fromIntegral (w * h)` multiplies in the
  type of `w` and `h` and widens afterwards, so with `Int32`, `Word32` or a narrower type the product has already
  wrapped. It is reported where the expression is the size handed to an allocator (a mutable vector's `new`,
  `mallocBytes`, `mallocForeignPtrBytes`, `allocaBytes`, `newArray`, `newByteArray`, a vector or ByteString `replicate`,
  ByteString `create` and `unsafeCreate`) and one factor's type is known in the module: a record field declared with the
  type and bound by a pattern or read with its accessor, or a variable with a type signature. Widening each factor first
  (`fromIntegral w * fromIntegral h`) is not reported; neither are `Int`, `Integer` or untyped factors, or a product that
  is not an allocation size. A type that only inference would give (a value returned by a function in another module) is
  not seen.

## Sources, sinks and sanitizers

The taint engine follows a value from a source to a sink through your functions (including across modules and through
`<-` binds, `$`, `.` and `>>=`) and drops it at a sanitizer that applies to that sink's class. Flows are not claimed
where a recognised guard sits on the path: an allow-list `elem`, an `isPrefixOf` on a fixed directory with `..` excluded,
a host-anchored URL prefix, or an option terminator `--` for argument injection (which lowers that class to informational).

A sink is checked at the argument that carries the dangerous value, which is not always the first: for `Network.Wreq.getWith opts url`
it is `url`, so a tainted URL is reported as SSRF and tainted *options* on a constant URL are not (the `Session` forms take the URL
after the session). When one flaw reaches two nested sinks on a line (`readCreateProcess (shell cmd)`: `shell` builds the command,
`readCreateProcess` runs it) it is reported once, at the inner sink, and the outer one is recorded on the finding (`alsoSink`,
`dedupedVulns`); two independent sinks on one line stay two findings. A request body read whole with no size limit
(`strictRequestBody`) is CWE-770, the same class as the other unbounded-read rules.

Besides direct calls, binds and the usual combinators, the engine follows these shapes (each pinned in both directions in
`scanner/test/haskell/haskell-taint-shapes.test.js`), with the limit of each stated:

- **A project that defines a module the model registry knows.** When the project is the framework (a framework repository
  scanning itself, or a vendored copy), its own definition of `param`, `body` or any other modelled name keeps the registry's
  meaning at every call: the request read is a request read, not an ordinary project function whose body happens to read an
  implicit parameter. The definition is still referenced (it is never an uncalled entry point) and its own body is still
  analysed. Found on a framework's development tools, where a request parameter reached a shell through a helper and nothing
  was reported because the in-tree definition shadowed the model.
- **A mutable cell written and read in one function.** `writeIORef ref v`, `putMVar box v`, `writeTVar cell v` (under
  `atomically` or not) and `modifyIORef ref f` carry what was written to the next `readIORef`, `takeMVar`, `readMVar` or
  `readTVarIO` of the same local cell (also `STRef`). A cell created in one function, written in another and read in a
  third is **not** followed: the write assigns a variable of the function that holds it, and nothing carries it out.
- **A class method applied to a constructor.** `run Shell x` is a call of the `Runner Shell` instance's `run` when `Shell` is
  a constructor (nullary, positional or record) of a type with exactly one visible instance of the class; the instance's type
  is part of the function's name in the call graph. An argument of unknown type keeps every instance as a candidate and
  reports nothing through it (a stated limit: no type inference).
- **A function held in a record field.** `exec ops x`, with `ops = Ops { exec = \x -> ... }` or `exec = pingHost` a top-level
  constant, is the application of that function. When the record is not a constant (a parameter bound by `Ops {..}`, a record built
  at run time), the application is the union of the functions the project stores in that field over every construction of the
  constructor: `Ops { exec = pingHost }`, or `Ops{..}` with `exec <- pure pingHost` or `exec = pingHost` in the building function, a
  `case` or `if` choosing among them, `pure`/`return` peeled, and `const <$> e` / `const e` read as a function that ignores its
  argument. One construction the engine cannot classify (a lambda over captured locals, an arbitrary expression) keeps the field an
  indirect call, as before: a partial answer would hide a sink or invent one. Found on a reverse proxy whose unknown-host page
  builder is chosen from the configuration at start-up (a published advisory).
- **A sink built inside a tuple or a constructor.** `return (settings, WPRResponse (responseBuilder .. body))`: the call inside
  the tuple and the constructor is a sink site, as it would be as a direct argument. The same reverse proxy returns its response
  that way from a callback the proxy library calls.
- **A record pattern written with a space, a guard inside a `case` inside a list, a splice in an expression.** Three parser gaps
  from the same real code: `withClient isSecure MkProxySettings {..}` dropped the clause with every call in it; a `|` guard of a
  `case` alternative inside a list literal read as a comprehension; `pure (x, $(widgetFile "add-form"))` failed the whole expression
  under Template Haskell (now an opaque value, disclosed as the splice boundary). A Hamlet quasi-quote whose last interpolation ended
  its line also dropped its function. Pinned in `scanner/test/haskell/haskell-real-advisory-shapes.test.js`; the advisories are
  listed in `bench/cve-replay/real-haskell-advisories.md`.
- **A string-interpolating quasi-quote is the concatenation of its interpolations.** `[i|SELECT .. '#{name}'|]` (string-interpolate,
  interpolate), `[st|..#{e}..|]` (shakespeare-text), `[text|..$name ${e}..|]` (neat-interpolation) and `[fmt|..{e} {e:spec}..|]` (PyF)
  carry each interpolated expression to the sink the quote is handed to, with a sanitizer inside an interpolation still seen. Only under an
  import of the quoter's own module; any other quoter stays an opaque boundary. The template text is not modelled, so a text sink that
  needs a markup literal (`putStrLn`) does not fire through a quote (a stated limit). A self-written probe of the five forms found none
  followed before this; pinned in `scanner/test/haskell/haskell-quasiquote-interp.test.js`.
- **Record dot and labels.** With `OverloadedRecordDot` on, `order.customer` is a read of that field (a sibling field stays clean) and
  `(.note)` the selector; with `OverloadedLabels`, `get #customer order` and `set #customer v order` carry the record's and the value's
  text (the field itself is not selected: a stated limit). Both are read from the module's LANGUAGE pragma only; a cabal
  `default-extensions` entry is not seen.
- **A module-level cell written in one function and read in another.** `{-# NOINLINE ref #-} ref = unsafePerformIO (newIORef ..)`
  (MVar, TVar, STRef alike) is one variable for the whole project: a write with request text anywhere makes every later read tainted,
  across modules, including a point-free writer (`remember = writeIORef ref`). Flow-insensitive, and the root is not carried across
  the cell (the reader's trust verdict is `unattributed`, never lowered). A cell stored in a data structure or returned from a function
  is still not followed.
- **A function written in lambda form.** `dispatch = \case ..`, `pair = \cases ..`, `run = \x -> ..` at the top level or in a
  `where` are the functions they define, so a call reaches the sink inside them. `mdo` is read as `do` (`rec` blocks are not); a GADT
  `data T where` declares its constructors (record fields included) so a match on them binds the right field; a `pattern` synonym is a
  declaration, not a function.
- **Partial functions: total shapes and more guards.** `head (x : xs)`, `last (xs ++ [x])` and `head [a, b]` are total and not reported;
  a guard written as `when (length xs > 2) ..` or `unless (null xs) ..`, and a size test `case length xs of 3 -> ..` or `length xs == 2`,
  cover the call like an `if`. A weak digest chosen by a type annotation, `hash x :: Digest MD5`, is reported like `hashWith MD5`.
- **Two layout rules from a search engine's request handler.** A `where` that starts a line at the case alternatives' own column
  closes the alternatives and belongs to the function (hoogle's `replyServer` was read as one more alternative and dropped with its
  62 calls), and semicolon-separated statements on one line of a nested `do` stay in that `do` (`s <- act pay; pure s` split the
  enclosing block instead). Found on `bench/dag/discovery-haskell`, six projects the engine had never been run on, every flagged site
  read and labelled; pinned in `scanner/test/haskell/haskell-discovery-shapes.test.js`.
- **Request text handed to a project helper (the rules).** `deleteEnum tableId list`, where the caller's `tableId` was read
  from the request, makes the helper's parameter caller text for the partial-function, allocation and bounding rules, one
  call per round over a bounded number of rounds, decided from the resolved call edges (an inlined helper keeps its edge with
  the arguments). `list !! tableId` with a caller-supplied index is the same flaw as a caller-supplied list; a relational test
  on the index in that function covers it, as an emptiness test covers the list.

<!-- generated:hs-models:start -->
The model registry (`scanner/src/language/haskell-models.js`) holds 224 sources, 299 sinks and 84 sanitizers. Every entry names an import-qualified function, so a function of your own with the same name never matches.

| Sink family | CWE | APIs modelled | Examples |
| --- | --- | --- | --- |
| `cmd` | CWE-78 | 40 | `Shelly.Lifted.bash`, `Shelly.Lifted.bashPipeFail`, `Shelly.Lifted.bash_`, ... |
| `cmd` | CWE-88 | 17 | `Shelly.Lifted.run`, `Shelly.Lifted.runFoldLines`, `Shelly.Lifted.run_`, ... |
| `code` | CWE-94 | 3 | `Language.Haskell.Interpreter.eval`, `Language.Haskell.Interpreter.interpret`, `Language.Haskell.Interpreter.runStmt` |
| `llm-prompt` | CWE-1427 | 5 | `Network.HTTP.Conduit.setRequestBodyJSON`, `Network.HTTP.Conduit.setRequestBodyLBS`, `Network.HTTP.Simple.setRequestBodyJSON`, ... |
| `path` | CWE-22 | 64 | `Data.ByteString.Char8.appendFile`, `Data.ByteString.Char8.readFile`, `Data.ByteString.Char8.writeFile`, ... |
| `redirect` | CWE-601 | 13 | `Happstack.Server.movedPermanently`, `Happstack.Server.seeOther`, `Happstack.Server.tempRedirect`, ... |
| `sql` | CWE-89 | 55 | `Database.Esqueleto.Experimental.rawExecute`, `Database.Esqueleto.Experimental.rawSql`, `Database.Esqueleto.Legacy.rawExecute`, ... |
| `url` | CWE-918 | 61 | `Network.HTTP.Client.Conduit.http`, `Network.HTTP.Client.Conduit.httpLbs`, `Network.HTTP.Client.Conduit.httpNoBody`, ... |
| `xss` | CWE-79 | 39 | `Data.Text.IO.putStr`, `Data.Text.IO.putStrLn`, `Lucid.Base.toHtmlRaw`, ... |

Source provenances: cli (3), cookie (8), env (3), file-read (17), header (19), http-body (53), network (12), stdin (13), upload (3), url-param (93).

Sanitizer effects: * (10), other (1), path (4), xss (69).
<!-- generated:hs-models:end -->

A text-typed parameter of an **exported** function that nothing in the module calls is a source, and the finding says which
kind:

- When the module imports Scotty, Yesod, Servant or WAI **and** the function returns that framework's handler value (a
  Scotty `ActionM`/`ActionT`, a Yesod `Handler` or `Widget`, a Servant `Handler`, a WAI `Application`), the parameter is
  labelled **request input** ("route, query or body value handed to a Scotty action", and so on, provenance `url-param`):
  the framework supplies it from the request. A single-endpoint Servant `server` written as a function takes its values
  from the API type in order of appearance (`Capture`, `QueryParam`, `Header`, `ReqBody`; only the text ones, never the
  principal an `AuthProtect` hands over).
- Every other exported function keeps the weaker label ("text parameter of an exported function (caller-controlled)"),
  because the scanner cannot see who calls your library. A record of your own handed to an exported function is not a taint
  source (the Data Flow Explorer reads it as a customer record, field by field).

The request accessors a handler really uses are sources: the `Maybe`/`Either` forms of the Scotty parameter reads, the
body readers, Scotty cookies, Yesod's JSON-body and cookie readers, and WAI's body parsers and conduit body stream.

## Web frameworks: authentication, authorization and entry points

The route model is versioned (`haskell-web-models/1`) and covers four frameworks. A route is reported with its
method, path, the handler the scanner could resolve, and what it can prove about who may call it. Warp is a
server, not an authorization control; a type annotation is not enforcement; an authentication guard that is
declared but not applied to the handler earns no credit.

<!-- web-framework-table:start -->
| Framework | Package | Tested versions | Routes read from | Authentication evidence |
|---|---|---|---|---|
| Scotty | `scotty` | 0.12, 0.20 | `get`/`post`/`put`/`delete`/`patch` calls and `middleware` | a guard function that reads a credential and rejects, a credential check written inside the handler itself (see below), `basicAuth` middleware |
| WAI/Warp | `wai` | 3.2 | `case (requestMethod req, pathInfo req) of` routers, `run` installing a middleware | a middleware that reads a credential and rejects, installed in the `run` expression |
| Servant | `servant-server` | 0.19, 0.20 | the `type API = ... :> ... :<|> ...` description | `BasicAuth`, `AuthProtect`, `Auth` combinators in the type |
| Yesod | `yesod` | 1.6 | `[parseRoutes| ... |]` text | `isAuthorized` clauses, `requireAuthId`/`requireAuth` in a handler |
<!-- web-framework-table:end -->

An unrecognised framework version is still analysed, but its findings say so (`untested-model`) and carry a lower
confidence. Routes registered at runtime (inside `forM_`, or with a computed path) cannot be listed statically;
they are reported as `unknown` coverage and as a gap, never omitted.

### What the route findings mean

| Finding | CWE | Condition |
|---|---|---|
| State-changing route without authentication | CWE-306 | no guard dominates the first sensitive operation |
| Authentication check runs after a sensitive operation | CWE-306 | the guard exists but runs late |
| Object looked up by a client-supplied id without an ownership check | CWE-639 | authenticated route, id reaches a lookup, no comparison or scoping with the principal |
| Privileged route without a role or permission check | CWE-285 | admin-shaped route, authenticated, no role check |
| State-changing route authenticated by a cookie with no CSRF protection | CWE-352 | cookie/session credential, no CSRF check (header-token APIs are not CSRF-exposed) |

**A guard written inside the handler.** A guard does not have to be a separate function. A handler that reads a credential
(`header "Authorization"`, a cookie, an API-key header) and then rejects before its first sensitive operation is
authenticated, in each of the ways this is usually written: `when (isNothing h) (status status401 >> finish)`, a `when`
with a `do` block, a `case` on the header, or `status` and `finish` as separate statements. Two things keep this from being
a loophole. In Scotty, `status status401` only sets the response code and the handler keeps running, so an inline check
counts only if a stopping call (`finish`, `raise`, ...) follows before the first sensitive operation. And the check must
read a real credential header and run *before* the write: `header "X-Request-Id"` is not authentication, and a check
after the write is reported as too late.

The same holds for a shared guard function: a named `requireAuth` that reads a credential and only calls `status status401` does not
protect the handlers that call it, because the handler keeps running; it needs a stopping call (`finish`, `raise`, `raiseStatus`,
`redirect`) in the same function. `raiseStatus status401 ...` rejects and stops by itself.

The inline shape is recognised for every framework where it is idiomatic, not only Scotty:

| Framework | Credential read | Rejection that ends the handler |
|---|---|---|
| WAI | `lookup "Authorization" (requestHeaders req)` (or `hAuthorization`, `hCookie`) | `respond (responseLBS status401 ...)`, handed back |
| Servant | a handler argument bound to `Header "Authorization"` (or `Cookie`, an API-key header), examined in the body | `throwError err401` (also `err403`, with or without a record update) |
| Yesod | `maybeAuthId`, `maybeAuth`, `lookupHeader "Authorization"`, `lookupBearerAuth`, `lookupBasicAuth` | `notAuthenticated`, `permissionDenied` |

Each keeps the same negatives: a header that is not a credential, a rejection with no credential read, a check that runs after the
first sensitive operation, and a response that is built but never handed back.

For these three frameworks the IR reports a call in tail position (the last statement, a case alternative) at the enclosing line,
so the order of the rejection and the first sensitive operation is not taken from line numbers. It is read from the handler's own
structure: statements of a `do` block in sequence, a scrutinee or condition before its branches, and `when`/`unless`/`if`/`case` as
forks (a branch that always rejects after a credential read guards its sibling branches and everything after the fork). The result
is one of three:

- the rejection comes before every sensitive operation: the route is authenticated;
- the handler reads the credential, performs the operation, and only then rejects: the route is reported as `late` (CWE-306,
  "guard ... runs after the first sensitive operation");
- the order cannot be established: the route is also reported as `late`, with the reason in the evidence, and is never credited as
  authenticated. The cases are a rejection and a sensitive operation inside one opaque expression (`maybe notAuthenticated
  (\_ -> write) m`), and a sensitive call the structural walk cannot find.

Two points of precision. `throwError`, `permissionDenied` and `notAuthenticated` stop the handler wherever they appear, but a WAI
`respond (responseLBS status401 ...)` stops it only in tail position (the value the handler hands back): a `respond` in the middle of
a block is followed by the next statement, so it is not a rejection. And, as before, the condition that guards the rejection is not
required to mention the credential. Both directions, for all three frameworks, are pinned in
`test/haskell/haskell-web-guards.test.js`.

## Dependencies, advisories and the software bill of materials

The declared inventory comes from the manifests: every dependency with its scope (library, executable, test-suite,
benchmark, setup, build-tool), declared range and, where a freeze file or an exact pin states one, its resolved version.
Packages that ship with GHC are labelled as boot packages. Versions are compared with the Haskell Package Versioning
Policy, not SemVer (`1.10` is greater than `1.9`, and `1.9.0.0.5` has five components).

**Resolved graph.** To see the transitive packages the build actually chose, give the scanner a resolved export:

| Tool | File the scanner reads (exact path) | How to produce it |
|---|---|---|
| Cabal | `dist-newstyle/cache/plan.json` | `cabal build --dry-run all` (written by cabal itself) |
| Stack | `.stack-work/dependencies.json` | `stack ls dependencies json > .stack-work/dependencies.json` |

A plan is checked for freshness against the project (compiler, flags, local packages and versions, declared bounds). A
stale plan contributes **no versions at all** and is reported as a scan-health condition; a missing one leaves the declared
inventory and says it is not a closure. A freeze file alone is `lock_only`, never a closure.

**Advisories.** No advisory data ships inside the scanner. A scan reads its advisories from one of two places, and never from the
scanned project:

1. **A hash-pinned snapshot you provide** (the default; fully offline):

   ```bash
   export AGENTIC_SECURITY_HACKAGE_ADVISORIES=/path/to/hackage-advisories.json   # or keep it in ~/.config/agentic-security/ (operator config)
   export AGENTIC_SECURITY_HACKAGE_ADVISORIES_SHA256=<digest>                       # optional pin
   ```

2. **The live feed** (opt in; needs the network). Set `AGENTIC_SECURITY_HACKAGE_ADVISORIES_LIVE=1` and the scan looks up the
   packages it is about to evaluate in the OSV `Hackage` ecosystem (the HSEC advisories and their aliases) before it matches
   anything, and keeps the result in `hackage-advisories.json` in the operator configuration directory (mode 0600):

   ```bash
   export AGENTIC_SECURITY_HACKAGE_ADVISORIES_LIVE=1
   agentic-security scan .
   ```

   What it will and will not do:
   - It is off unless you turn it on, and `AGENTIC_SECURITY_OFFLINE=1` (or `--no-network`) always wins. A snapshot named by
     `AGENTIC_SECURITY_HACKAGE_ADVISORIES` is used as given and never refreshed over.
   - It looks up declared and frozen dependencies, transitive ones when a plan is present, and Haskell packages inside an
     imported [Nix closure](nix-nixos.md). A package already looked up in the last 24 hours is not asked for again.
   - **It records what it covered.** The snapshot lists each package it actually queried and when. A package it could not
     fully look up (a record that failed to download, a package with more advisories than one page) is **not covered**, and the
     scan reports it as `feed-incomplete` (unknown) with an `advisory-feed-incomplete` scan-health condition. It is never
     reported as having no advisories. A package last looked up longer ago than the age limit reads `feed-stale` for the same reason.
   - **If the feed cannot be reached,** the previous snapshot is left in place and used, with its age stated. With no previous
     snapshot the scan is `partial` and says why ("Live feed: failed, ...").
   - Everything from the network is treated as untrusted: package names and advisory ids are validated before they reach a URL,
     a record that is not the one requested is dropped, responses are size-bounded, and a cached file whose records no longer
     match their recorded hashes is discarded and fetched again.
   - It has been tested against a stand-in server that serves the real pinned HSEC records. It has not been measured against
     the live service on real projects.

A snapshot inside the scanned project (`.agentic-security/`) is **ignored and the scan says so**: a project cannot vouch for its own advisories, so a hostile repository could otherwise ship an empty feed and make itself look clean. Only the environment variable or the operator configuration directory counts.

With no snapshot the scan is `partial` and says "Haskell dependency vulnerabilities were not assessed": the absence of a
finding is not a clean result. A stale snapshot is stated too. A matched finding carries the exact version, the advisory
ids and aliases, the affected range and where the version came from, plus an import- or function-level reachability tier
that never claims more than the evidence (`unknown` unless the import is seen).

**Severity comes from the advisory.** A finding's severity is the advisory's own: the CVSS v3.0/v3.1 base score is computed from the
vector the record carries (on the record or on its `affected` entry; the highest score wins) and mapped critical at 9.0 or above,
high at 7.0, medium at 4.0, low above 0. Without a usable vector, a recognised `database_specific.severity` name is used. The
finding records `severityScore` and a `severityBasis` such as "CVSS v3.1 base score 7.5 from the advisory". Nothing is invented:
a CVSS v4 vector (not scored by this tool), a malformed vector, or an unrecognised name keeps the default `medium` and the basis
says why. In a Nix closure the advisory rating applies to a package judged affected or possibly affected; a fixed or
backport-verified package keeps its lower status level and is never raised by the upstream rating.

`--format cyclonedx` and `--format spdx` list the Hackage components as `pkg:hackage/<name>@<version>`, with scopes and
dependency edges when a plan is present. License data is not available for Hackage records, so no license policy is
applied to them and the scan says so (`license-data-unavailable`) instead of inventing a review finding per package.

## Fixes

```bash
agentic-security fix --finding <id> --preview     # a diff, nothing written
agentic-security fix --finding <id> --apply       # written only after every gate passes
agentic-security undo                             # restores the file byte for byte
```

A deterministic fix exists for sixteen shapes (`hs-sql-parameterize`, `hs-process-argv`, `hs-html-escape`,
`hs-html-escape-text`, `hs-hash-sha256`, `hs-log-redact`, `hs-path-takefilename`, `hs-path-contain`, `hs-index-bounds`, `hs-tls-validate`, `hs-cookie-attributes`,
`hs-random-os-entropy`, `hs-request-body-bound`, `hs-scotty-body-limit`, `hs-password-kdf-migrate`, `hs-xml-no-entity-substitution`). Each plan carries a **tier** (`full-source-edit`, or `guidance-only`
for a refusal), a **consequences** list that states what the patch changes for the running program, and a label,
**FULL**, **MITIGATION** or **WORKAROUND**, by what it really changes. Every plan runs the same gates: path inside the
project, syntax, the rescan (the original finding is gone and no new medium-or-higher finding appears), the
**effective-change** check for the attribute fixes (the value is read back from the patched file with a reader that is
independent of the editor; a rescan that goes quiet because a cookie was renamed does not pass it), and a **compile**
check. The preview, the MCP `synthesize_fix` and the LSP request the compile check: GHC type-checks the patched file
against the original, and a host with no GHC, a project whose packages are not installed here, or a patch that imports a
module this host lacks records the gate as **not-run**, never as a pass. A fix outside those shapes, or one a gate
refuses, is reported as such; nothing is invented.

| Class | CWE | Result |
| --- | --- | --- |
| SQL built by concatenation | CWE-89 | parameterized, using the database library the file already imports (`postgresql-simple` or `sqlite-simple`); any other, or two at once, is refused |
| Shell command string | CWE-78 | a direct `callProcess` with an argument list; refused when a leading option could still be read as one. Since 0.195.16 a `Text` command too (`system (cs t)` or `(T.unpack t)` of a `<>` concatenation, on the line or in a one-line `let` of the same function, which is removed), the unpack kept per argument. Refused, naming the decision, when the program itself is a variable: an editor read from an environment variable may be `code --goto`, not one program name |
| Raw markup from a value | CWE-79 | `preEscapedToHtml` becomes `toHtml`, only in a file that imports blaze-html or a package that re-exports it |
| HTML built from text | CWE-79 | scotty's `html $ mconcat ["<h1>", v, "</h1>"]` (or `html` of one expression with no literal in it): every non-literal part passes through an escaper defined in the file for `<`, `>`, `&`, `"` and `'`, which the rescan recognises by the entities it spells out. A mitigation: HTML text and quoted attribute values only, not a script, style, URL or unquoted attribute, and markup the value carried is now text. Only in a file importing `Web.Scotty` and `Data.Text.Lazy`; a nested construction, a renderer in the argument, or a sink of another framework is refused |
| MD5 / SHA-1 | CWE-328 | SHA-256 when the algorithm is named on one line only; refused when a type elsewhere in the file names it |
| Sensitive value in a log | CWE-532 | redacted (a mitigation) |
| Parameter under a fixed directory | CWE-22 | `takeFileName` on a `String` or `FilePath` parameter (a mitigation: a name with subdirectories keeps its last segment; directory operations are not rewritten because `..` survives `takeFileName`) |
| Path parameter reaching a file operation anywhere in its function | CWE-22 | since 0.195.16, `hs-path-contain`, a mitigation: a guard equation is added before the function's first equation, rejecting a `..` segment (`elem` over `splitDirectories`) or an absolute path (`isAbsolute`) with `pure Nothing`, and falling through to the existing equations otherwise, so no body line moves. Only a function with exactly one `String`/`FilePath` parameter and a `Maybe` result (bare, or under one monad) is rewritten: `Nothing` is the only not-found value the fixer can construct. A symbolic link inside the base still escapes. The check is the shape the taint engine's guard recogniser already reads, so the rescan judges the semantics |
| `list !! i` with a caller-supplied index | CWE-248 | since 0.195.37, `hs-index-bounds`, a mitigation: a guard equation is added before the function's first equation, `f i xs \| i < 0 \|\| i >= length xs = xs`, returning the list unchanged when the index is out of range and falling through otherwise, so no body line moves. Only where the result type is the indexed parameter's type and the index is an `Int` parameter: "an unchanged result" is the one failure value that type-checks by construction (the class reason names the other two, an error response and a default, which need a decision). The caller is not told its input was ignored; the check is the relational test the partial-function rule already reads as the bounds test |
| Certificate validation off | CWE-295 | the literal `True` of `settingDisableCertificateValidation` (positional or record form of the `connection` package's `TLSSettingsSimple`) becomes `False`. Consequence: connections to a self-signed, expired or privately issued certificate fail until the authority is in the system trust store. Since 0.195.16 an HsOpenSSL `contextSetVerificationMode ctx VerifyNone` statement of a do block becomes `contextSetDefaultVerifyPaths ctx` followed by `VerifyPeer True True Nothing` (HsOpenSSL 0.11.7.11: a certificate is required, requested once, no callback), a mitigation: the chain is verified against the system store, but the host name is not, because HsOpenSSL checks it only through `enableHostnameValidation` on the connection object, which context-level code never sees |
| Cookie without `Secure` / `HttpOnly` | CWE-1004 | four recognised shapes: a `Set-Cookie` header string literal, a `Web.Cookie` `SetCookie` record update, servant-auth `cookieIsSecure = NotSecure`, scotty `setSimpleCookie` / `makeSimpleCookie` (written out as the record update they are). Consequence: the cookie is no longer sent over plain HTTP and page scripts cannot read it. `SameSite` is not changed. Anything else, or a flag set from an expression, is refused |
| Predictable generator | CWE-338 | a one-line action `name :: IO <fixed-width integer>`, `name = randomIO`, reads `getEntropy` bytes and decodes them big-endian. Since 0.195.16 three more shapes, each from a real true positive: `replicateM n (randomRIO (c1, c2))` (n bytes mapped into the character range), `randomRIO (lo, hi)` over integer literals (8 bytes decoded big-endian, reduced into the range), `(take n . map f . randomRs (lo, hi)) <$> newStdGen` (n bytes reduced and mapped). The reduction is a modulus, and its bias is stated (at most 2% for 26 letters over 256). `System.Entropy` is imported when missing, which makes the patch a mitigation until `entropy` is declared by the component; the names the file no longer uses leave the `System.Random` import. A generator threaded through other code, a non-literal range or a non-integer result is refused: the token's type and size are a decision |
| XML parser substituting DTD entities | CWE-611 | since 0.195.16, `hs-xml-no-entity-substitution`: hxt's `withSubstDTDEntities yes` (or `True`) on the reported line becomes `no` (`False`), FULL; an explicit import list that names `yes` but not `no` gains it. Consequence: a document relying on its own DTD entities yields them unexpanded |
| PBKDF2 with too few iterations | CWE-916 | since 0.195.16 routed to the password-hash migration below: the old count is kept as `nameLegacy` for verification, new hashes use 600000 iterations, so no stored hash stops verifying; the same shape limits apply |
| Request body without a limit (scotty) | CWE-770 | a mitigation: scotty's `body` has no per-read bound, so `setMaxRequestBodySize` (scotty 0.12 and later; a 413 before any handler runs) is added as the first statement of the ScottyM block that contains the read or names the handler, with a declared constant (1024 KB, a **default**, not a measured need). The rule then treats every body read of that block, and of the handlers it names, as bounded; a limit set in another file keeps the finding at low with its reach stated as unverified. Refused when the block is in another file, when a cabal bound excludes every scotty version with the call, or when a name of the patch is taken |
| Request body without a limit (wai) | CWE-770 | a mitigation, only for wai `strictRequestBody <request variable>` in a file importing `Network.Wai` and `Data.ByteString.Lazy`: it becomes `boundedRequestBody`, defined in the same file, which throws past `requestBodyLimitBytes`. The limit (1 MiB) is a **declared default, not a measured need**; larger bodies now raise an `IOException`. Every other resource limit is refused |
| Fast password hash | CWE-916 | a migration, not a swap, for one shape: a pure one-line `hashPassword salt password = ...` of one text type (`String`, `Text` or strict `ByteString`) in a file that already imports cryptonite or crypton, or (since 0.195.20) the `SHA` package with `utf8-string` or `text` for the bytes of a `String`. The old function is kept as `hashPasswordLegacy` for verification only, `hashPassword` becomes PBKDF2-HMAC-SHA256 (600000 iterations, a declared default) with a tag in front of the hex (the library KDF, or, over the SHA package, the RFC 8018 construction written out in the file as `hashPasswordPbkdf2` over that package's HMAC: checked against the RFC 7914 vectors with the real package; pure Haskell, so one hash costs seconds of CPU at that count, which the plan states), `hashPasswordNeedsRehash` reads the tag, `hashPasswordVerify stored salt password` checks either form, and every `stored == hashPassword salt password` in the file calls it; an export list gains the helpers. Consequence: a new password is stored in the KDF form, a stored hash still verifies, and it stays in the old form until the caller re-hashes it after a successful login (the caller's write, named in the plan). The kept weak hash is then reported at `info` because every use of it is an equality beside a password KDF (decided from the IR, never from its name). The kept weak hash is recognised as a legacy verifier beside a library KDF, or beside the written-out construction (an HMAC of a modelled module repeated with `iterate` and folded with `xor`, decided from the calls, never from a name). Refused, naming the decision, when the file imports neither a KDF package nor the SHA package (or no package turns a `String` into bytes), the function takes no salt, another file compares with it (the lockout the migration exists to avoid), or the types differ |
| Server-side request forgery | CWE-918 | refused: the decision is which hosts or address ranges the service may call (checked after name resolution and on every redirect) |
| Argument injection | CWE-88 | refused: `--` helps only programs that honour it; the decision is the permitted values for the argument |
| Missing authentication, hard-coded secrets | CWE-306, CWE-798 | refused: the decision is which credential authenticates the route and what an unauthenticated caller receives; for a secret, where it is read from at run time and rotating the exposed value |
| Partial function on caller input, broken cipher or ECB mode, static IV | CWE-248, CWE-327, CWE-329 | refused, naming the decision (since 0.195.20; before it these three classes got only the generic refusal): the value a total function returns for an out-of-range or unparsable input and where that check belongs; the AEAD, the migration of stored ciphertext and where the nonce and tag are kept; where a per-message IV travels and how the decrypting side tells old messages from new |

Every class-level refusal ends with `The decision needed:` and the question the operator has to answer. A refused class can still be
repaired by a reviewed patch: a patch supplied by a person or a model goes through the same gates with
`agentic-security fix --finding <id> --proposal <file>` (`verifyHaskellProposal`; it only verifies and never writes). For a
command-injection fix, `languageFixPreview(..., { witness: true })` also runs the original and the patched file under GHC's
interpreter in the confinement sandbox and reports whether the payload ran in the original and not in the patch; every
other class has no witness a program GHC runs alone could produce, and says why. Compile verification of the
library-dependent rewrites above was done in this repository against hand-written stubs of the documented API, not against
the real packages.

The SQL shape is offered only where it does not have to guess the database library. The rewrite takes the driver the
file already imports (`postgresql-simple` or `sqlite-simple`), and a patch that would add an import of a database library
the file does not use is still blocked at the preview, because a rescan cannot see a wrong library. The block below was
captured from a bundle built before the rewrite learned to read the file's own import: it shows the earlier refusal for
this `sqlite-simple` example, and is regenerated at the next build.

<!-- generated:fix-hs-sql:start -->
```text
$ agentic-security fix --finding <id> --preview     # exit 0
FULL (full-source-edit): Moved 1 interpolated value(s) out of the SQL text into query parameters.
--- a/src/Main.hs
+++ b/src/Main.hs
@@ -13,1 +13,1 @@
-lookupOrder conn ref = query_ conn (fromString ("SELECT status FROM orders WHERE ref = '" ++ ref ++ "'"))
+lookupOrder conn ref = query conn "SELECT status FROM orders WHERE ref = ?" (Only ref)
  note: Interpolated values are now bound parameters. A splice that is not a value (a table or column name, an operator, a keyword) cannot be a parameter and needs an allow-list instead.

  compile was not run: the original does not type-check on this host either (src/Main.hs:6:1: error: [GHC-87110]), so the patch could not be judged by compiling
```
<!-- generated:fix-hs-sql:end -->

A mitigation says plainly what it costs. Redacting the logged password removes the secret from the log and the log line
loses that detail:

<!-- generated:fix-hs-logging:start -->
```text
$ agentic-security fix --finding <id> --preview     # exit 0
MITIGATION (full-source-edit): Replaced 1 sensitive log argument(s) with "[REDACTED]". The value is no longer logged; the log line loses that detail.
--- a/src/Main.hs
+++ b/src/Main.hs
@@ -24,1 +24,1 @@
-logLogin user password = putStrLn ("login " ++ user ++ " password=" ++ password)
+logLogin user password = putStrLn ("login " ++ user ++ " password=" ++ "[REDACTED]")
  note: The redacted value no longer appears in the log; the line loses that detail.

  compile was not run: the original does not type-check on this host either (src/Main.hs:6:1: error: [GHC-87110]), so the patch could not be judged by compiling
```
<!-- generated:fix-hs-logging:end -->

A fix the gates refuse is a result, not a failure of the tool. The shell-command finding in the same example is refused
because replacing the shell string with an argument list (`callProcess "label-printer" ["--order", name, ...]`) would
introduce a new medium argument-injection finding (CWE-88): a value that starts with `-` can still be read as an option.
The scanner reports that and leaves the file alone; adding a `--` or validating the value is the human step.

<!-- generated:fix-hs-cmd:start -->
```text
$ agentic-security fix --finding <id> --preview     # exit 4
No verified fix for this finding (blocked, blocked): the patch introduces 1 new medium-or-higher finding(s)
```
<!-- generated:fix-hs-cmd:end -->

## What a partial scan looks like

Code the scanner cannot read statically is disclosed, never dropped. A module with Template Haskell splices, CPP
conditionals, a foreign import or a syntax error keeps its findings and carries a stated boundary:

<!-- generated:ex-hs-partial:start -->
Captured from the built bundle on `examples/haskell-app/partial`: exit code **3**, scan health **partial**.

| Severity | Family | CWE | Location |
| --- | --- | --- | --- |
| critical | `command-injection` | CWE-78 | src/Gen.hs:19 |

Scan-health conditions:
- no Hackage advisory snapshot is loaded: Haskell dependency vulnerabilities were not assessed. no advisory snapshot configured (set AGENTIC_SECURITY_HACKAGE_ADVISORIES, or place hackage-advisories.json in the operator configuration directory, agentic-security under XDG_CONFIG_HOME) To fetch advisories from the OSV Hackage feed instead, set AGENTIC_SECURITY_HACKAGE_ADVISORIES_LIVE=1 (network, opt-in).

Disclosed limits: `license-data-unavailable`, `opaque-boundary:cpp`, `opaque-boundary:ffi`, `opaque-boundary:th-splice`, `opaque-boundary:th-top-level-splice`, `unmodeled-imports`.
<!-- generated:ex-hs-partial:end -->

`opaque-boundary:th-splice` means the scanner saw the construct and could not see through it; `unmodeled-imports` lists
imported modules with no security model, whose functions are analysed as ordinary calls. Unresolved constructs make the
file `unresolved` in scan health, and `ci --assurance strict` fails on that.

Four boundaries are disclosed but do **not** make the file `unresolved`, because the scanner either parsed what is behind them
or matched them against a closed pattern and states the assumption:

| Disclosed limit | What the scanner did | What it still does not know |
|---|---|---|
| `opaque-boundary:cpp` | Evaluated each `#if` / `#ifdef` / `#ifndef` / `#elif` it can decide and kept only the live branch (the dead branch is overwritten with spaces, so locations stay exact). A conditional it cannot decide keeps **every** branch, and its calls are marked conditional. | Which branch the undecided conditionals compile to. The limitation reports how many conditionals were decided and how many were not. |
| `opaque-boundary:ffi` | Parsed the foreign declaration's own Haskell signature. | The foreign code. |
| `opaque-boundary:th-safe-splice` | Recognised a declaration-level splice of a known generator applied only to names and literals, and analysed the file. | The declarations the generator produces. It is **assumed** to be the upstream generator. |
| `opaque-boundary:quasiquote-inert` | Read a raw-string or non-interpolating quasi-quote as a string literal. | Nothing about the text, which is treated like any string; the quoter is **assumed** to be the upstream one. |

What decides a CPP conditional, and on what basis (the basis is recorded on each decision):

- **The file itself.** `#define` and `#undef` in the same file, integer literals (`#if 0`, `#if 1`), `defined(X)`, and the usual
  operators with three-valued logic (`defined(X) && 0` is false whatever `X` is; `defined(X) || 1` is true; `defined(X) && 1` is
  undecided). A macro the file never mentions is **undecided**, never zero: a build flag or the compiler may define it. A `#define`
  inside an undecided branch makes the macro undecided afterwards. Function-like macros and expressions the evaluator cannot read
  are undecided.
- **The project's compiler.** `__GLASGOW_HASKELL__`, `MIN_VERSION_GLASGOW_HASKELL` and the boot-package `MIN_VERSION_base` are judged
  only against a compiler the project states: `with-compiler: ghc-X.Y.Z` in `cabal.project` is a pin, and `tested-with: GHC == X.Y.Z`
  lines in a `.cabal` file are used only when every listed version agrees and every item is an exact version (a range is never turned
  into a version). A decision resting on `tested-with` is reported as an assumption in the limitation, because the project merely
  claims it was tested there. Without a stated compiler these stay undecided. `base` is compared at major.minor only, since its patch
  level varies inside one GHC series.
- **The project's dependency bounds.** `MIN_VERSION_pkg(a,b,c)` is judged against the hull of the `build-depends` ranges of every
  component in the project's `.cabal` files (a built version must satisfy its component's range). A package with no bound, or one the
  project does not list, decides nothing.

What a safe declaration splice is, exactly. The generator must be **imported** from the module that defines it (with the import list
exposing it) and must not be defined in the file; every argument must be a name quote (`''T`), a string or integer literal, a
constructor, a documented settings value (`defaultOptions`, `sqlSettings`, `lensRules`, ...), an option-record update restricted to
documented fields with pure helper values (`drop 4`, `map toLower`), or a list of such applications. The generators are
`makeLenses`, `makeClassy`, `makeFields`, `makePrisms`, `makeClassyPrisms`, `makeWrapped`, `makeLensesWith` (lens); `deriveJSON`,
`deriveToJSON`, `deriveFromJSON` (aeson); `deriveSafeCopy`, `deriveSafeCopySimple` (safecopy); `mkPersist`, `mkMigrate`, `mkSave`,
`mkDeleteCascade`, `share` with `persistLowerCase` / `persistUpperCase` (persistent); `makeAcidic` (acid-state). Anything else stays
opaque exactly as before: `$(runIO ...)`, `$(embedFile ...)`, a user-defined splice, `qRunIO`, an argument that is a variable, a call,
a lambda or a nested splice, a generator that is shadowed, hidden or not imported, and one unsafe splice in a file keeps that file
`unresolved` even when its other splices are safe.

Quasi-quotes: `[r|...|]` (raw string) is inert whatever the body says. `[i|...|]`, `[iii|...|]`, `[__i|...|]`, `[iTrim|...|]`,
`[here|...|]` and `[hereLit|...|]` are inert only when the body has no interpolation marker (`#{`, `${`, `$(`, `$name`), because the
interpolated expression is code that can carry taint; with one, the boundary stays. The quoter must be imported from its upstream
module and not shadowed. Every other quasi-quote (a query language, a template, a router) stays opaque.

The semantic IR that drives taint and the security rules reads the same decisions: CPP directives and dead branches, a safe splice
and an inert quasi-quote are neutralised in place before it parses the file, so a flow written next to them is no longer lost to a
syntax error, a finding in a dead branch is not reported, and a finding in an undecided branch **is** (nothing is dropped because a
condition could not be decided).

### When a parse budget is hit

The parser stops a file at a named bound (bytes, tokens, nesting depth, comment nesting, steps, a wall-clock deadline) and reports
it as `budget_exceeded`. That file is not analysed, and the Haskell capability stays incomplete until it is. The `budget` section of
`scanHealth.languageCoverage.haskell` names every file left, the bound it hit, and the budgets in effect.

Raise a bound with `AGENTIC_SECURITY_HASKELL_PARSE_BUDGETS`, for example `deadlineMs=20000,maxTokens=800000`. Only the parser's own
budget names are accepted, as positive integers. A malformed or unknown entry is refused and reported as a scan-health condition,
never applied.

Each scan that has Haskell work left writes `.agentic-security/haskell-budget.json`: the budgets, the completed count, and every
remaining file with a digest of its content. The next scan compares against it and reports `sinceLast`: files now complete, files
still remaining on the same content and budgets (a fixed bound will be hit again, so raise it), files still remaining after a change,
and files that are gone. The scan does not resume. Every eligible file is parsed on every scan, so nothing is skipped because an
earlier run analysed it. `deadlineMs` is wall-clock time, so a file can finish on one machine and exceed the deadline on another.

## What needs a tool

| Capability | Needs | Without it |
|---|---|---|
| Parse, SAST, taint, SCA, BOM, fixes, reports | nothing | n/a |
| The Data Flow Explorer graph (`dataflow export`, `explore`) | `AGENTIC_SECURITY_LINEAGE_DEEP=1` on the scan (checked 2026-11-03: without it no graph is written and `dataflow export` answers "No lineage graph found") | no graph. With it, a program that handles no personal data yields an empty graph, and the coverage ledger reports Haskell as tier `partial` with no recall number (the only measured figure is nine self-authored entries, not a measurement of real code) |
| Compile check of a fix (`compile: true`) | `ghc` on `PATH` | reported as not run |
| The criterion that every route fixture compiles (HS-006.AC01) | `ghc` | the criterion **fails**; the support registry marks `auth` as `blocked` on a host without it |
| Resolved dependency graph | a plan or Stack export in the project | declared inventory only, stated |
| Advisory matching | a snapshot you provide, or the opt-in live feed (network) | `partial`, stated |

The measured status of each capability, with its denominators, is in [Haskell and Nix support](../language-support.md).

## Limits worth knowing

- Static analysis of the source as written: no type checking, no evaluation of laziness, and instance resolution only where
  a constructor argument names the type (see the shapes above); a method applied to a value of unknown type stays unresolved.
- A flow through an imported module with no security model is widened and disclosed on the finding.
- Template Haskell splices and quasi-quotes are boundaries except the closed set described above (known generators over names and literals, raw-string and non-interpolating quoters); those are analysed under a stated assumption that the name is the upstream one. Nothing is ever run, so what a splice generates is not modelled even when it is accepted.
- A CPP conditional is decided only from the file, a stated compiler and the project's dependency bounds; a macro set by a build flag or the environment is undecided and both branches are analysed. A `tested-with` decision is a project claim, not a pin, and is reported as an assumption: a branch dead under it was not analysed.
- Foreign calls are boundaries: the foreign code is not analysed.
- Weak-randomness detection keys on the function and time-source names; a rename of a security-shaped function can lose it.
- The trust verdicts are inferences from the call graph. A program whose `main` the scan cannot reach, or whose calls are
  higher-order enough that the walk stops, is a library as far as the scan can tell, and a library's uncalled functions keep
  their findings. A file-based flow in a service (an upload directory, a shared state file) is reported even when the file is
  the program's own state, because the scan does not follow files from a write to a later read.
- A function that is exported and called nowhere in the analysed code keeps a path finding for a parameter it names directly
  (`withFile name WriteMode`): that shape is indistinguishable from a real vulnerable one without knowing the callers.
  Whether a caller can exist is now judged from the project's entry points (`reachability` on the finding: `entrypoint-reachable`,
  `external-api`, `unreachable-in-project` or `unknown`), and only the last of those, only when the finding rests on nothing but the
  assumption that a caller supplies the parameter, lowers it to `info` (the severity it would have had is kept). The verdict is
  `unreachable-in-project` only when ALL of these hold: the scan covered the whole project (not a changed-file, pull-request,
  subdirectory or caller-supplied scan, and no Haskell source was kept out by the path policy or the size limit); there is at least
  one `main`; a `.cabal` or `package.yaml` says which modules the package exposes and the function's module is not one of them (or
  re-exported by one); the function is not an instance method; the IR has no gap it cannot bound (Template Haskell or a
  quasi-quote it does not accept, a foreign export, a build step that generates modules, an entry-point override, a call to a name
  nothing defines); and nothing reachable from a `main`, a framework handler, an exposed function or an instance method calls or
  references it. Anything less is `unknown` with the reason named (`holeReason`), and the finding is untouched. A library project
  (no `main`, or no manifest) therefore keeps every finding, and a partial scan changes nothing. Code the parser could not read is
  assumed to call anything its own module can see. A project with Template Haskell in any module gets no verdict at all, by design.
  This is an inference over a call graph that typeclass dispatch, re-exports and point-free code can defeat, which is why a finding
  that rests on a real read (an environment, file or request read) is never lowered by it: it may only rank lower. It has not been
  shown to improve precision on real code: on the labelled development and fresh sets it changed no finding's severity (see
  `bench/dag/dev-haskell/results/README.md`).
- Precision on real projects was measured on a development set of eight projects (see `bench/dag/dev-haskell/README.md`)
  and one reader's labels; the numbers there describe those projects, not Haskell code in general.
- The live advisory feed (`AGENTIC_SECURITY_HACKAGE_ADVISORIES_LIVE=1`) has been tested against a stand-in server that serves the real
  pinned HSEC records, not against the live service on real projects. A package it could not cover is reported unknown.
- A credential check written inside a route handler counts as a guard only for the shapes described above (a credential header read,
  then a rejection that stops the handler, before the first sensitive operation); other ways of writing one are still reported.
- The measured numbers come from a synthetic, template-generated corpus; they describe robustness over those shapes, not
  accuracy on arbitrary real projects.

