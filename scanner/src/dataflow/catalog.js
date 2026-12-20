// Sources / sinks / sanitizers catalog.
//
// Premortem (post-C/C++ taint catalog review): CALLEE_INDEX is keyed by
// callee name ALONE, with no language filter at match time. That's fine for
// most of the catalog because cross-language name collisions are rare and
// even beneficial (a Python entry matching a Go call of the same name still
// carries a real vuln). It is NOT fine for the C/C++ entries below, whose
// names are generic libc calls (`read`, `memcpy`, `sprintf`, `fopen`, `gets`,
// `scanf`) that also appear as ordinary, unrelated method/function names in
// JS/Python/PHP/Java source (`stream.read()`, a user-defined `memcpy()`
// polyfill, PHP's own `sprintf`/`fopen`). Matching those unconditionally
// turned every `.read()` in a JS file into a recognized C source and every
// PHP `sprintf`/`fopen` call into a C buffer-overflow/path-traversal sink.
// `matchSource`/`matchSinkOrSanitizer` therefore accept an optional `file`
// argument; when present, any candidate entry whose `language === 'cpp'` is
// dropped unless `file` has a C/C++ extension. Every other entry (all other
// languages, or a `cpp` entry when no file is supplied) is completely
// unaffected — this is intentionally NOT general language filtering.
// Each entry describes a callable or member-access pattern. The taint engine
// consults this catalog when it sees a call site or a property read.
//
// Shape:
//   { kind: 'source' | 'sink' | 'sanitizer',
//     id:    '<short-id>',
//     language: 'js' | 'java' | 'py' | '*',
//     framework: '<name>' | null,
//     match: { type: 'call', callee: 'name'           // match by callee name (last segment)
//                              | 'name.foo'           // match by full path 'name.foo'
//                              | '*' }                // any call
//             | { type: 'member', object, prop }      // match member read 'object.prop'
//             | { type: 'global', name },             // free-var reference, e.g. `process.env`
//     // For sources/sinks: which arguments matter?
//     argIndex: number | 'all' | null,
//     // For sinks: the vuln to emit when reached.
//     vuln: { name, severity, cwe, remediation } | null,
//     // For sanitizers: how the sanitizer behaves.
//     effect: 'strip' | 'taintNever' | 'taintIf-not-pinned',
//   }
//
// The catalog is intentionally narrow — it's a curated starter set. Adding
// entries here directly raises recall. Custom rules in .agentic-security/rules
// can extend it per-project.

export const CATALOG = [
  // ─── SOURCES (JS/TS) ───────────────────────────────────────────────────────
  // P4.6 — every source carries a `provenance` label so findings can be
  // severity-scaled by where the input actually came from.
  // Express / common Node HTTP shapes.
  { kind: 'source', id: 'js-req-body',     language: 'js', framework: 'express', match: { type: 'member', object: 'req',     prop: 'body'    }, label: 'req.body',     provenance: 'http-body' },
  { kind: 'source', id: 'js-req-query',    language: 'js', framework: 'express', match: { type: 'member', object: 'req',     prop: 'query'   }, label: 'req.query',    provenance: 'url-param' },
  { kind: 'source', id: 'js-req-params',   language: 'js', framework: 'express', match: { type: 'member', object: 'req',     prop: 'params'  }, label: 'req.params',   provenance: 'path-param' },
  { kind: 'source', id: 'js-req-headers',  language: 'js', framework: 'express', match: { type: 'member', object: 'req',     prop: 'headers' }, label: 'req.headers',  provenance: 'header' },
  { kind: 'source', id: 'js-req-cookies',  language: 'js', framework: 'express', match: { type: 'member', object: 'req',     prop: 'cookies' }, label: 'req.cookies',  provenance: 'cookie' },
  { kind: 'source', id: 'js-request-body', language: 'js', framework: 'express', match: { type: 'member', object: 'request', prop: 'body'    }, label: 'request.body', provenance: 'http-body' },
  { kind: 'source', id: 'js-ctx-request',  language: 'js', framework: 'koa',     match: { type: 'member', object: 'ctx',     prop: 'request' }, label: 'ctx.request',  provenance: 'http-body' },
  // Taint-recall PRD (80%) Tier 3: Koa's own direct-on-context shortcuts
  // (`ctx.query`, `ctx.params`, `ctx.headers`, `ctx.cookies` — aliases for
  // the equivalent `ctx.request.*`) were entirely uncataloged, only the
  // `ctx.request` umbrella above was. Found via CVE-2021-26701-koa-xss's
  // `ctx.query.name` — mirrors the Express req.* coverage above.
  { kind: 'source', id: 'js-ctx-query',    language: 'js', framework: 'koa',     match: { type: 'member', object: 'ctx',     prop: 'query'   }, label: 'ctx.query',    provenance: 'url-param' },
  { kind: 'source', id: 'js-ctx-params',   language: 'js', framework: 'koa',     match: { type: 'member', object: 'ctx',     prop: 'params'  }, label: 'ctx.params',   provenance: 'path-param' },
  { kind: 'source', id: 'js-ctx-headers',  language: 'js', framework: 'koa',     match: { type: 'member', object: 'ctx',     prop: 'headers' }, label: 'ctx.headers',  provenance: 'header' },
  { kind: 'source', id: 'js-ctx-cookies',  language: 'js', framework: 'koa',     match: { type: 'member', object: 'ctx',     prop: 'cookies' }, label: 'ctx.cookies',  provenance: 'cookie' },
  // Browser DOM-derived (XSS sources).
  { kind: 'source', id: 'js-location',     language: 'js', framework: 'dom', match: { type: 'global', name: 'location' },                       label: 'window.location', provenance: 'url-fragment' },
  { kind: 'source', id: 'js-doc-cookie',   language: 'js', framework: 'dom', match: { type: 'member', object: 'document', prop: 'cookie' },     label: 'document.cookie', provenance: 'cookie' },
  { kind: 'source', id: 'js-loc-search',   language: 'js', framework: 'dom', match: { type: 'member', object: 'location', prop: 'search' },     label: 'location.search', provenance: 'url-param' },
  { kind: 'source', id: 'js-loc-hash',     language: 'js', framework: 'dom', match: { type: 'member', object: 'location', prop: 'hash'   },     label: 'location.hash',   provenance: 'url-fragment' },
  // process.env is a fixed but partially attacker-controllable surface for some apps.
  { kind: 'source', id: 'js-process-env',  language: 'js', framework: 'node', match: { type: 'member', object: 'process', prop: 'env' }, label: 'process.env', provenance: 'env' },

  // ─── SINKS (JS/TS) ─────────────────────────────────────────────────────────
  // SQL.
  // `receiverExclude`: a method named query/execute on a service, runner, handler or client of some API is that object's, not a database's
  // (`this.createOneQueryRunnerService.execute(..)`, `coreApiClient.query(..)`: bench/dag/dev-realcode, typescript set).
  { kind: 'sink', id: 'js-sql-query',  language: 'js', framework: 'sql', match: { type: 'call', callee: 'query', receiverExclude: '(?:Service|Runner|Handler|Resolver|Gateway|Repository|Store|Controller|Manager|Factory|ApiClient|GraphqlClient)$', receiverTypeIn: ['db|pool|conn(?:ection)?|client|sql|database|pg|mysql|sequelize|knex|prisma'] }, argIndex: 0,
    vuln: { name: 'SQL Injection (db.query)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries: db.query("SELECT * FROM t WHERE id = ?", [id]). Never interpolate untrusted strings into SQL.' } },
  { kind: 'sink', id: 'js-sql-execute', language: 'js', framework: 'sql', match: { type: 'call', callee: 'execute', receiverExclude: '(?:Service|Runner|Handler|Resolver|Gateway|Repository|Store|Controller|Manager|Factory|ApiClient|GraphqlClient)$', receiverTypeIn: ['db|pool|conn(?:ection)?|client|sql|database|pg|mysql|sequelize|knex|prisma'] }, argIndex: 0,
    vuln: { name: 'SQL Injection (db.execute)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries: db.execute("SELECT * FROM t WHERE id = ?", [id]).' } },
  // OS command.
  { kind: 'sink', id: 'js-exec',     language: 'js', framework: 'node', match: { type: 'call', callee: 'exec', receiverTypeExclude: ['^RegExp$'] }, argIndex: 0,
    vuln: { name: 'Command Injection (child_process.exec)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use execFile or spawn with an argv array instead of exec — exec invokes the shell. If shell features are required, escape with shell-escape, never string-concat user input.' } },
  { kind: 'sink', id: 'js-execSync', language: 'js', framework: 'node', match: { type: 'call', callee: 'execSync' }, argIndex: 0,
    vuln: { name: 'Command Injection (execSync)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use spawnSync with an argv array.' } },
  // Code evaluation.
  // `redis.eval(script, opts)` runs a Lua script on the server, `vm.eval`-style helpers and any other object's `eval` method are not
  // JavaScript's `eval`; only the bare global, or a `window`/`globalThis`/`global`/`self`-qualified call, is.
  { kind: 'sink', id: 'js-eval', language: 'js', framework: 'node', match: { type: 'call', callee: 'eval', receiverExclude: '^(?!(?:window|globalThis|global|self)$).' }, argIndex: 0,
    vuln: { name: 'Code Injection (eval)', severity: 'critical', cwe: 'CWE-95',
            remediation: 'Never eval user input. Use JSON.parse for structured data; for dispatch, use an explicit map.' } },
  { kind: 'sink', id: 'js-Function', language: 'js', framework: 'node', match: { type: 'call', callee: 'Function' }, argIndex: 'all',
    vuln: { name: 'Code Injection (Function constructor)', severity: 'critical', cwe: 'CWE-95',
            remediation: 'The Function constructor is equivalent to eval — never feed user input into it.' } },
  // XSS / DOM sinks (assignment-form, not match).
  // innerHTML and outerHTML are handled in the engine via assignment LHS matching.
  // DOM sinks.
  // `receiver` is required here: a bare `write` callee is overwhelmingly
  // `process.stdout.write` / `stream.write` / `fh.write`, not a DOM write.
  // Only a document-ish or window-ish receiver chain qualifies.
  { kind: 'sink', id: 'js-document-write', language: 'js', framework: 'dom',
    match: { type: 'call', callee: 'write', receiver: '^(?:[A-Za-z_$][\\w$]*[Dd]ocument|document|doc|window|win|top|parent|self|frames|iframe|frame)$' }, argIndex: 0,
    vuln: { name: 'XSS (document.write)', severity: 'high', cwe: 'CWE-79',
            remediation: 'document.write is universally unsafe — use textContent or a typed templating engine.' } },
  // SSRF / HTTP-client sinks: matched by callee; rich-CWE classification in engine.
  { kind: 'sink', id: 'js-fetch',     language: 'js', framework: 'browser', match: { type: 'call', callee: 'fetch', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'SSRF (fetch)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Resolve the target host first and reject RFC1918 / metadata-endpoint addresses before fetching.' } },
  // File system sinks.
  // `operatorOriginNotReported` on the file sinks and on RegExp: a build or command-line script reading the file named on its own command
  // line, or a pattern built from a file the program chose, is the operator's own input (the rule `open` and `os.system` already follow).
  // `argNotObject`: a path is a string, a Buffer or a URL, so a method of the same name that takes an options record is another API.
  // `receiverNotBoundTo`: a file handle's `writeFile(data)` and `readFile(options)` take no path at all.
  { kind: 'sink', id: 'js-fs-readFile',  language: 'js', framework: 'node', match: { type: 'call', callee: 'readFile', operatorOriginNotReported: true, argNotObject: true, receiverNotBoundTo: ['open'] }, argIndex: 0,
    vuln: { name: 'Path Traversal (fs.readFile)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path and assert it stays within an allow-listed base directory before reading.' } },
  { kind: 'sink', id: 'js-fs-writeFile', language: 'js', framework: 'node', match: { type: 'call', callee: 'writeFile', operatorOriginNotReported: true, argNotObject: true, receiverNotBoundTo: ['open'] }, argIndex: 0,
    vuln: { name: 'Arbitrary File Write (fs.writeFile)', severity: 'critical', cwe: 'CWE-73',
            remediation: 'Never write to a path derived from untrusted input. Generate filenames server-side from content hashes.' } },
  // Redirects.
  // `operatorOriginNotReported`: a redirect whose every recorded origin is the operator's (an environment variable holding the
  // application's own base URL, read through `process.env` or `process?.env`) goes where the deployment says, not where a
  // request says. A flow with any request origin is still reported.
  { kind: 'sink', id: 'js-res-redirect', language: 'js', framework: 'express', match: { type: 'call', callee: 'redirect', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'Open Redirect', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Whitelist destination URLs; never pass req-derived strings straight into res.redirect.' } },

  // ─── SANITIZERS (JS/TS) ────────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'js-encodeURIComponent', language: 'js', match: { type: 'call', callee: 'encodeURIComponent' }, effect: 'strip', appliesTo: ['url'] },
  // The regex escapers (lodash's `escapeRegExp`, the `escape-string-regexp` package, a project's `escapeRegex`) neutralise a pattern's
  // metacharacters; the `.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')` idiom is read by the engine itself (`_regexEscapedExpr`).
  { kind: 'sanitizer', id: 'js-escape-regexp',       language: 'js', match: { type: 'call', callee: 'escapeRegExp' },       effect: 'strip', appliesTo: ['regex'] },
  { kind: 'sanitizer', id: 'js-escape-string-regexp', language: 'js', match: { type: 'call', callee: 'escapeStringRegexp' }, effect: 'strip', appliesTo: ['regex'] },
  { kind: 'sanitizer', id: 'js-escape-regex',        language: 'js', match: { type: 'call', callee: 'escapeRegex' },        effect: 'strip', appliesTo: ['regex'] },
  { kind: 'sanitizer', id: 'js-html-escape',        language: 'js', match: { type: 'call', callee: 'escapeHtml'         }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'js-dompurify',           language: 'js', match: { type: 'call', callee: 'sanitize'            }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'js-shell-escape',        language: 'js', match: { type: 'call', callee: 'shellEscape'         }, effect: 'strip', appliesTo: ['cmd'] },
  { kind: 'sanitizer', id: 'js-parseInt',            language: 'js', match: { type: 'call', callee: 'parseInt'            }, effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'js-Number',              language: 'js', match: { type: 'call', callee: 'Number'              }, effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'js-String-coerce',       language: 'js', match: { type: 'call', callee: 'String'              }, effect: 'strip', appliesTo: ['mongo-operator'] },
  { kind: 'sanitizer', id: 'js-validator-escape',    language: 'js', match: { type: 'call', callee: 'escape'              }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'js-strip_tags',          language: 'js', match: { type: 'call', callee: 'stripTags'            }, effect: 'strip', appliesTo: ['xss'] },
  // Schema-validation libraries (#7). Scoped to NoSQL/operator injection ONLY:
  // validating that input matches a typed shape defeats operator injection
  // (a `{$gt:''}` object can't satisfy `z.string()`). It does NOT sanitize the
  // value for XSS/SQL/cmd — a validated string is still a payload — so these
  // are deliberately NOT tagged for those families (doing so would cause false
  // negatives). Only distinctive callees, to avoid colliding with JSON.parse.
  { kind: 'sanitizer', id: 'js-zod-safeParse',     language: 'js', match: { type: 'call', callee: 'safeParse'         }, effect: 'strip', appliesTo: ['mongo-operator'] },
  { kind: 'sanitizer', id: 'js-zod-parseAsync',    language: 'js', match: { type: 'call', callee: 'parseAsync'        }, effect: 'strip', appliesTo: ['mongo-operator'] },
  { kind: 'sanitizer', id: 'js-class-validator',   language: 'js', match: { type: 'call', callee: 'validateOrReject'  }, effect: 'strip', appliesTo: ['mongo-operator'] },

  // ─── SOURCES (Python — Flask / FastAPI / Django) ──────────────────────────
  { kind: 'source', id: 'py-flask-request-args',   language: 'py', framework: 'flask',   match: { type: 'member', object: 'request', prop: 'args'    }, label: 'request.args' },
  { kind: 'source', id: 'py-flask-request-form',   language: 'py', framework: 'flask',   match: { type: 'member', object: 'request', prop: 'form'    }, label: 'request.form' },
  // The same request object under the names other WSGI frameworks give its parts (`request.forms` in Bottle, `request.params` in Pyramid and Bottle).
  { kind: 'source', id: 'py-wsgi-request-forms',   language: 'py', framework: 'bottle',  match: { type: 'member', object: 'request', prop: 'forms'   }, label: 'request.forms', provenance: 'http-body' },
  { kind: 'source', id: 'py-wsgi-request-params',  language: 'py', framework: 'bottle/pyramid', match: { type: 'member', object: 'request', prop: 'params' }, label: 'request.params', provenance: 'url-param' },
  { kind: 'source', id: 'py-flask-request-json',   language: 'py', framework: 'flask',   match: { type: 'member', object: 'request', prop: 'json'    }, label: 'request.json' },
  { kind: 'source', id: 'py-flask-request-values', language: 'py', framework: 'flask',   match: { type: 'member', object: 'request', prop: 'values'  }, label: 'request.values' },
  { kind: 'source', id: 'py-flask-request-cookies',language: 'py', framework: 'flask',   match: { type: 'member', object: 'request', prop: 'cookies' }, label: 'request.cookies' },
  { kind: 'source', id: 'py-flask-request-headers',language: 'py', framework: 'flask',   match: { type: 'member', object: 'request', prop: 'headers' }, label: 'request.headers' },
  { kind: 'source', id: 'py-flask-request-data',   language: 'py', framework: 'flask',   match: { type: 'member', object: 'request', prop: 'data'    }, label: 'request.data' },
  // Call-shaped variant of the member sources above — `request.args.get(...)`
  // (and Flask's `.form`/`.values`/`.headers`/`.cookies`/`.json`/`.data`,
  // Django's `.GET`/`.POST`/`.FILES`/`.META`) is at least as common in real
  // Flask/Django code as the bare-member form, but matchSource only
  // recognized the member itself. The alternation covers every request
  // property this catalog already trusts as a member source
  // (py-flask-request-args/form/json/values/cookies/headers/data above) so
  // the `.get()` chain restores the same recall the member form has, rather
  // than a subset of it — a first cut here covered only args/form/values and
  // silently left request.headers.get()/cookies.get()/json.get() undetected
  // (measured 4→0 against the pre-scoping cross-language leak, vs. 4→2 for
  // args/form/values; see phase2-scoping.test.js's shape-by-shape A/B test).
  // Gated by `match.receiver` (checked by matchSource via _receiverAllowed,
  // same mechanism matchSinkOrSanitizer already uses for sinks) so a plain
  // `dict.get(...)`/`config.get(...)` elsewhere in the file does not also
  // fire.
  { kind: 'source', id: 'py-flask-args-get',       language: 'py', framework: 'flask',   match: { type: 'call', callee: 'get', receiver: '^(?:args|form|forms|query|params|values|headers|cookies|json|data|GET|POST|FILES|META|query_params|path_params)$', receiverBase: '^(?:request|req)$' }, label: 'request.args/form/values/headers/cookies/json/data.get() (Flask/Django)', provenance: 'url-param' },
  // PRD F2.2 — the MULTI-VALUE accessors, which were missing entirely.
  //
  // `getlist` is the standard Flask/Werkzeug and Django QueryDict API for a
  // repeated query parameter (`?host=a&host=b`), and `getall` is its
  // multidict equivalent. Only `get` was modelled, so every repeated-parameter
  // flow was invisible to the taint engine.
  //
  // This is worth recording because the PRD attributed the miss to Python
  // COMPREHENSIONS (`[x for x in request.args.getlist(...)]`) and proposed
  // modelling them. Comprehensions already flow — verified with the same shape
  // over `request.args.get()`, which the engine tracks end to end. The example
  // failed on its SOURCE, not on its loop, and modelling comprehensions would
  // have changed nothing while looking like a fix.
  { kind: 'source', id: 'py-flask-args-getlist',   language: 'py', framework: 'flask',   match: { type: 'call', callee: 'getlist', receiver: '^(?:args|form|forms|query|params|values|headers|cookies|json|data|GET|POST|FILES|META|query_params|path_params)$', receiverBase: '^(?:request|req)$' }, label: 'request.args/form/values.getlist() (Flask/Django)', provenance: 'url-param' },
  { kind: 'source', id: 'py-flask-args-getall',    language: 'py', framework: 'flask',   match: { type: 'call', callee: 'getall',  receiver: '^(?:args|form|forms|query|params|values|headers|cookies|json|data|GET|POST|FILES|META)$', receiverBase: '^(?:request|req)$' }, label: 'request.args/form/values.getall() (multidict)', provenance: 'url-param' },

  // PRD F2.3 — NETWORK-RESPONSE sources.
  //
  // Only two existed, both C++ (`recv`, `recvfrom`), so a response body from an
  // external service was trusted input everywhere else. It is not: the upstream
  // may be compromised, attacker-influenced (the far end of an SSRF), or simply
  // a third party whose output this code renders, executes or shells out with.
  // This is the same trust boundary as an HTTP request arriving — the direction
  // is reversed, not the trust.
  //
  // Kept under its OWN provenance ('network') rather than folded into
  // http-body, so a report can say where the value came from and a team that
  // genuinely trusts its own internal API can filter on it. Collapsing them
  // would remove exactly the fact needed to triage these.
  { kind: 'source', id: 'js-fetch-json',   language: 'js', framework: 'fetch', match: { type: 'call', callee: 'json', receiverBase: '^(?:res|resp|response|r)$' }, label: 'HTTP response .json() [fetch]', provenance: 'network' },
  { kind: 'source', id: 'js-fetch-text',   language: 'js', framework: 'fetch', match: { type: 'call', callee: 'text', receiverBase: '^(?:res|resp|response|r)$' }, label: 'HTTP response .text() [fetch]', provenance: 'network' },
  { kind: 'source', id: 'js-axios-data',   language: 'js', framework: 'axios', match: { type: 'member', object: 'response', prop: 'data' }, label: 'axios response.data', provenance: 'network' },
  { kind: 'source', id: 'py-requests-text', language: 'py', framework: 'requests', match: { type: 'member', object: 'resp', prop: 'text' }, label: 'requests response .text', provenance: 'network' },
  { kind: 'source', id: 'py-requests-json', language: 'py', framework: 'requests', match: { type: 'call', callee: 'json', receiverBase: '^(?:resp|response|r)$' }, label: 'requests response .json()', provenance: 'network' },
  { kind: 'source', id: 'py-urlopen-read',  language: 'py', framework: 'urllib',   match: { type: 'call', callee: 'read', receiverBase: '^(?:resp|response|res|http_response|urlopen_response)$' }, label: 'urlopen read() [urllib]', provenance: 'network' },
  { kind: 'source', id: 'py-fastapi-request-query',language: 'py', framework: 'fastapi', match: { type: 'call',   callee: 'Query'                  }, label: 'fastapi.Query()' },
  { kind: 'source', id: 'py-fastapi-request-body', language: 'py', framework: 'fastapi', match: { type: 'call',   callee: 'Body'                   }, label: 'fastapi.Body()' },
  { kind: 'source', id: 'py-fastapi-form',         language: 'py', framework: 'fastapi', match: { type: 'call',   callee: 'Form'                   }, label: 'fastapi.Form()' },
  { kind: 'source', id: 'py-django-request-GET',   language: 'py', framework: 'django',  match: { type: 'member', object: 'request', prop: 'GET'     }, label: 'request.GET' },
  { kind: 'source', id: 'py-django-request-POST',  language: 'py', framework: 'django',  match: { type: 'member', object: 'request', prop: 'POST'    }, label: 'request.POST' },
  { kind: 'source', id: 'py-django-request-FILES', language: 'py', framework: 'django',  match: { type: 'member', object: 'request', prop: 'FILES'   }, label: 'request.FILES' },
  { kind: 'source', id: 'py-django-request-META',  language: 'py', framework: 'django',  match: { type: 'member', object: 'request', prop: 'META'    }, label: 'request.META' },
  { kind: 'source', id: 'py-os-getenv',            language: 'py', framework: 'stdlib',  match: { type: 'call',   callee: 'getenv'                 }, label: 'os.getenv' },
  { kind: 'source', id: 'py-os-environ',           language: 'py', framework: 'stdlib',  match: { type: 'member', object: 'os', prop: 'environ'    }, label: 'os.environ' },
  { kind: 'source', id: 'py-input',                language: 'py', framework: 'stdlib',  match: { type: 'call',   callee: 'input'                  }, label: 'input()' },

  // ─── SOURCES (Java — Spring / Servlet) ────────────────────────────────────
  { kind: 'source', id: 'java-request-getParameter',   language: 'java', framework: 'servlet', match: { type: 'call', callee: 'getParameter' },   label: 'request.getParameter' },
  { kind: 'source', id: 'java-request-getHeader',      language: 'java', framework: 'servlet', match: { type: 'call', callee: 'getHeader' },      label: 'request.getHeader' },
  { kind: 'source', id: 'java-request-getCookies',     language: 'java', framework: 'servlet', match: { type: 'call', callee: 'getCookies' },     label: 'request.getCookies' },
  { kind: 'source', id: 'java-request-getInputStream', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'getInputStream' }, label: 'request.getInputStream' },
  { kind: 'source', id: 'java-request-getReader',      language: 'java', framework: 'servlet', match: { type: 'call', callee: 'getReader' },      label: 'request.getReader' },
  { kind: 'source', id: 'java-system-getenv',          language: 'java', framework: 'stdlib',  match: { type: 'call', callee: 'getenv' },         label: 'System.getenv' },
  { kind: 'source', id: 'java-system-getProperty',     language: 'java', framework: 'stdlib',  match: { type: 'call', callee: 'getProperty' },    label: 'System.getProperty' },
  // Found via SARD_AGENTIC_SECURITY_PRD.md bench work: bench/sard/scripts/
  // analyze-errors.mjs clustered Java false negatives by Juliet's own
  // source-descriptor filename segment (evidence-based — see that script's
  // header for why this is legitimate without reading raw corpus content)
  // and found "console_readLine" and "database" among the largest clusters,
  // spanning multiple unrelated CWEs uniformly — the signature of a missing
  // SOURCE model, not a per-CWE bug. Confirmed by grep: this catalog had no
  // entry for either before now. Both are standard real-world taint sources
  // (interactive stdin input; a value read back out of a database result
  // set — classic second-order injection), not SARD-specific.
  { kind: 'source', id: 'java-io-readline',            language: 'java', framework: 'stdlib',  match: { type: 'call', callee: 'readLine' },       label: 'BufferedReader.readLine() / Console.readLine()' },
  // `getString`/`getObject` are common enough method names on unrelated
  // classes that this SHOULD be scoped to a resolved ResultSet-shaped
  // receiver, and receiverTypeIn is written here expressing that intent —
  // but verified (via a dedicated precision test, see java-taint-flow.
  // test.js) that it is currently INERT for Java: `class-hierarchy.js`'s
  // own module header states its CHA/classOfVar is JS/TS-only (built by
  // walking Babel ASTs), so `_receiverTypeFor` always returns null for a
  // Java call site and `_receiverTypeAllowed`'s "unknown != clean" rule
  // (documented in this file, `_receiverTypeAllowed`'s own header) then
  // permits the match unconditionally — identical to a bare unscoped entry
  // today. Left in place (correct once Java CHA support exists, and
  // documents the intended precision boundary) rather than removed, but
  // do not assume it is actually gating anything yet.
  { kind: 'source', id: 'java-resultset-getstring',    language: 'java', framework: 'jdbc',    match: { type: 'call', callee: 'getString', receiverTypeIn: ['resultset'] }, label: 'ResultSet.getString' },
  { kind: 'source', id: 'java-resultset-getobject',    language: 'java', framework: 'jdbc',    match: { type: 'call', callee: 'getObject', receiverTypeIn: ['resultset'] }, label: 'ResultSet.getObject' },
  // SARD_80_F1_SCANNER_PRD.md Juliet Java audit: getAttribute/getQueryString
  // are as common as getParameter in the servlet source set the catalog
  // already covers, and Cookie.getValue is the standard way the array
  // returned by the already-cataloged getCookies() is actually read.
  { kind: 'source', id: 'java-request-getAttribute',   language: 'java', framework: 'servlet', match: { type: 'call', callee: 'getAttribute' },   label: 'request.getAttribute' },
  { kind: 'source', id: 'java-request-getQueryString', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'getQueryString' }, label: 'request.getQueryString' },
  { kind: 'source', id: 'java-cookie-getvalue',        language: 'java', framework: 'servlet', match: { type: 'call', callee: 'getValue' },       label: 'Cookie.getValue' },

  // ─── SOURCES (Annotation/Decorator-shaped) ────────────────────────────────
  // R14(a): annotation/decorator-shaped framework sources (Spring @RequestParam,
  // ASP.NET Core [FromQuery], NestJS @Query()). These are indexed and matched via
  // matchAnnotationParams, which is called once per function against the IR's
  // paramAnnotations side-channel.
  // A parameter of a function a JavaScript/TypeScript module exports (parser-js.js states it as `js:caller-controlled`): the library's caller
  // supplies it. Weaker than request input, and OFF unless AGENTIC_SECURITY_LIBRARY_SOURCES is set (`optIn`, `optInValues`): `1`/`narrow` is the
  // narrowed model of library-sources.js (`narrowParams`: a parameter that is code or a callback by its name is not seeded at all, and the
  // engine judges every finding resting only on this source); `broad` is the original every-parameter, every-sink model.
  { kind: 'source', id: 'js-src-caller-controlled-param', language: 'js', framework: 'library', match: { type: 'annotation', name: 'js:caller-controlled' }, label: 'parameter of an exported function (caller-controlled)', provenance: 'caller-argument', optIn: 'AGENTIC_SECURITY_LIBRARY_SOURCES', optInValues: ['1', 'narrow', 'broad'], narrowParams: true },
  { kind: 'source', id: 'java-spring-requestparam',  language: 'java', framework: 'spring', match: { type: 'annotation', name: 'RequestParam' },  label: '@RequestParam (Spring)' },
  { kind: 'source', id: 'java-spring-pathvariable',  language: 'java', framework: 'spring', match: { type: 'annotation', name: 'PathVariable' },  label: '@PathVariable (Spring)' },
  { kind: 'source', id: 'java-spring-requestbody',   language: 'java', framework: 'spring', match: { type: 'annotation', name: 'RequestBody' },   label: '@RequestBody (Spring)' },
  { kind: 'source', id: 'java-spring-requestheader',  language: 'java', framework: 'spring', match: { type: 'annotation', name: 'RequestHeader' }, label: '@RequestHeader (Spring)' },
  { kind: 'source', id: 'cs-aspnet-fromquery',   language: 'cs', framework: 'aspnet', match: { type: 'annotation', name: 'FromQuery' },   label: '[FromQuery] (ASP.NET Core)' },
  { kind: 'source', id: 'cs-aspnet-frombody',    language: 'cs', framework: 'aspnet', match: { type: 'annotation', name: 'FromBody' },    label: '[FromBody] (ASP.NET Core)' },
  { kind: 'source', id: 'cs-aspnet-fromform',    language: 'cs', framework: 'aspnet', match: { type: 'annotation', name: 'FromForm' },    label: '[FromForm] (ASP.NET Core)' },
  { kind: 'source', id: 'cs-aspnet-fromroute',   language: 'cs', framework: 'aspnet', match: { type: 'annotation', name: 'FromRoute' },   label: '[FromRoute] (ASP.NET Core)' },
  { kind: 'source', id: 'cs-aspnet-fromheader',  language: 'cs', framework: 'aspnet', match: { type: 'annotation', name: 'FromHeader' },  label: '[FromHeader] (ASP.NET Core)' },
  // QA-006: the IMPLICIT forms. A controller action's plain string parameter and a Spring-mapped method's plain String parameter are
  // request-bound with no annotation at all; the IR frontends (ir/implicit-handler-params.js) tag them with these decorator names.
  { kind: 'source', id: 'cs-aspnet-implicit-action-param', language: 'cs', framework: 'aspnet', match: { type: 'annotation', name: 'ImplicitMvcActionParam' }, label: 'controller action parameter (ASP.NET model binding)' },
  { kind: 'source', id: 'java-spring-implicit-mapped-param', language: 'java', framework: 'spring', match: { type: 'annotation', name: 'ImplicitSpringMappedParam' }, label: 'mapped handler parameter (Spring request binding)' },
  { kind: 'source', id: 'js-nestjs-query',   language: 'js', framework: 'nestjs', match: { type: 'annotation', name: 'Query' },   label: '@Query() (NestJS)',   provenance: 'url-param' },
  { kind: 'source', id: 'js-nestjs-body',    language: 'js', framework: 'nestjs', match: { type: 'annotation', name: 'Body' },    label: '@Body() (NestJS)',    provenance: 'http-body' },
  { kind: 'source', id: 'js-nestjs-param',   language: 'js', framework: 'nestjs', match: { type: 'annotation', name: 'Param' },   label: '@Param() (NestJS)',   provenance: 'path-param' },
  { kind: 'source', id: 'js-nestjs-headers', language: 'js', framework: 'nestjs', match: { type: 'annotation', name: 'Headers' }, label: '@Headers() (NestJS)', provenance: 'header' },

  // Python annotation sources (PRD T3.1). Unlocked by parser-py.helper.py
  // emitting the `paramAnnotations` side-channel, which it did not before —
  // JS/C#/Java all populated it and Python emitted nothing, so no annotation
  // source could ever match a Python parameter however well cataloged.
  //
  // Two shapes, both arriving through the same {index,name,decorator} channel:
  // FastAPI's PER-PARAMETER default markers, and FUNCTION-level decorators
  // whose presence makes every parameter an entry point.
  //
  // `Path` is deliberately ABSENT despite being a real FastAPI marker: a
  // parameter default of `= Path(...)` is at least as likely to be pathlib.Path
  // as a FastAPI path parameter, and a source that fires on ordinary filesystem
  // code would taint half of every Python codebase. Taking the miss.
  { kind: 'source', id: 'py-fastapi-param-query',  language: 'py', framework: 'fastapi', match: { type: 'annotation', name: 'Query' },  label: 'Query(...) (FastAPI)',  provenance: 'url-param' },
  { kind: 'source', id: 'py-fastapi-param-body',   language: 'py', framework: 'fastapi', match: { type: 'annotation', name: 'Body' },   label: 'Body(...) (FastAPI)',   provenance: 'http-body' },
  { kind: 'source', id: 'py-fastapi-param-form',   language: 'py', framework: 'fastapi', match: { type: 'annotation', name: 'Form' },   label: 'Form(...) (FastAPI)',   provenance: 'http-body' },
  { kind: 'source', id: 'py-fastapi-param-header', language: 'py', framework: 'fastapi', match: { type: 'annotation', name: 'Header' }, label: 'Header(...) (FastAPI)', provenance: 'header' },
  { kind: 'source', id: 'py-fastapi-param-cookie', language: 'py', framework: 'fastapi', match: { type: 'annotation', name: 'Cookie' }, label: 'Cookie(...) (FastAPI)', provenance: 'header' },
  { kind: 'source', id: 'py-fastapi-param-file',   language: 'py', framework: 'fastapi', match: { type: 'annotation', name: 'File' },   label: 'File(...) (FastAPI)',   provenance: 'http-body' },
  // MCP tool parameters are filled by a model acting on untrusted content —
  // the agent-tool trust boundary this project's own threat model names
  // (docs/AGENT_THREAT_MODEL.md). Matched on the dotted form so an unrelated
  // `.tool()` method cannot satisfy it.
  { kind: 'source', id: 'py-mcp-tool', language: 'py', framework: 'mcp', match: { type: 'annotation', name: 'mcp.tool' }, label: '@mcp.tool() parameter', provenance: 'agent-tool' },
  { kind: 'source', id: 'py-mcp-server-tool', language: 'py', framework: 'mcp', match: { type: 'annotation', name: 'server.tool' }, label: '@server.tool() parameter', provenance: 'agent-tool' },

  // PRD F5.3 — the SAME trust boundary in JavaScript/TypeScript.
  //
  // The agent-tool boundary was modelled for Python only, while the
  // TypeScript SDK (@modelcontextprotocol/sdk) is the dominant implementation.
  // A tool argument is attacker-influenced in exactly the way an HTTP body is:
  // whatever the model was persuaded to pass, by a web page it read, a file it
  // opened, or another tool's output. Treating it as trusted because "the model
  // sent it" is the confused-deputy assumption this whole feature exists to
  // reject.
  //
  // `request.params.arguments` is the CallToolRequest shape every SDK server
  // handler receives; `extra.arguments` covers the newer callback signature.
  { kind: 'source', id: 'js-mcp-call-args', language: 'js', framework: 'mcp', match: { type: 'member', object: 'params', prop: 'arguments' }, label: 'MCP tool call arguments', provenance: 'agent-tool' },
  { kind: 'source', id: 'js-mcp-request-params', language: 'js', framework: 'mcp', match: { type: 'member', object: 'request', prop: 'params' }, label: 'MCP request.params', provenance: 'agent-tool' },
  { kind: 'source', id: 'js-mcp-extra-args', language: 'js', framework: 'mcp', match: { type: 'member', object: 'extra', prop: 'arguments' }, label: 'MCP tool callback arguments', provenance: 'agent-tool' },
  // The high-level SDK: `server.tool(name, schema, async ({ city }) => ...)` / `server.registerTool(name, config, handler)` hand the
  // tool's arguments to the handler's first parameter (parser-js.js states it as `js:mcp-tool-handler`). The dominant way a
  // TypeScript MCP server is written; the member forms above cover only the low-level request handler.
  { kind: 'source', id: 'js-mcp-tool-handler-args', language: 'js', framework: 'mcp', match: { type: 'annotation', name: 'js:mcp-tool-handler' }, label: 'MCP tool handler arguments', provenance: 'agent-tool' },
  // tRPC: the function given to .query/.mutation/.subscription after an .input(schema) receives the parsed client input as `input`
  // (parser-js.js states it as `js:trpc-procedure-handler` on the `input` field of the first parameter; `ctx` is not marked).
  { kind: 'source', id: 'js-trpc-procedure-input', language: 'js', framework: 'trpc', match: { type: 'annotation', name: 'js:trpc-procedure-handler' }, label: 'tRPC procedure input', provenance: 'http-body' },
  // Django: a view's extra parameters are the URL captures of the path()/re_path() that routes to it; the link from urls.py to the
  // view is made in ir/index.js (linkDjangoUrlCaptures), numeric converters and digit-only groups are left out there.
  { kind: 'source', id: 'py-django-url-capture', language: 'py', framework: 'django', match: { type: 'annotation', name: 'py:django-url-capture' }, label: 'URL capture of a Django view', provenance: 'path-param' },
  // Class-based views: a method's parameters after (self, request) and `self.kwargs` are the URL captures (parser-py.helper.py marks the
  // parameters and lowers self.kwargs to the synthetic call below while a View subclass is lowered).
  { kind: 'source', id: 'py-django-view-kwarg',  language: 'py', framework: 'django', match: { type: 'annotation', name: 'py:django-view-kwarg' }, label: 'URL capture parameter of a class-based view', provenance: 'path-param' },
  { kind: 'source', id: 'py-django-view-kwargs', language: 'py', framework: 'django', match: { type: 'call', callee: 'django_view.kwargs' }, label: 'self.kwargs of a class-based view', provenance: 'path-param' },
  // Task queues: a task's arguments are what its producer enqueued, so the taint comes through the dispatch call (`task.delay(x)`,
  // `apply_async`, `enqueue`: parser-py.helper.py states the call `task(x)`), not from an annotation on the task; three of three sampled
  // sites with a bare task-argument source were administrator configuration (bench/dag/dev-realcode, python set).
  // GraphQL resolvers receive the client's arguments: graphene's `resolve_x(self, info, **args)` (parser-py.helper.py marks the arguments
  // after info) and strawberry's `@strawberry.field` methods.
  { kind: 'source', id: 'py-graphql-resolver-arg', language: 'py', framework: 'graphql', match: { type: 'annotation', name: 'py:graphql-resolver-arg' }, label: 'GraphQL resolver argument (graphene)', provenance: 'http-body' },
  { kind: 'source', id: 'py-strawberry-field',     language: 'py', framework: 'graphql', match: { type: 'annotation', name: 'strawberry.field' },       label: 'GraphQL field argument (strawberry)',  provenance: 'http-body' },
  // gRPC: the request message of a servicer method is the client's.
  { kind: 'source', id: 'py-grpc-request', language: 'py', framework: 'grpc', match: { type: 'annotation', name: 'py:grpc-request' }, label: 'gRPC request message (servicer method)', provenance: 'http-body' },   // a remote client's request, not a server's reply
  // Route modules: Remix loader/action and SvelteKit load / verb handlers receive params, url and request (parser-js.js marks the fields).
  { kind: 'source', id: 'js-route-module-handler', language: 'js', framework: 'route-module', match: { type: 'annotation', name: 'js:route-module-handler' }, label: 'route module handler input (params, url, request)', provenance: 'url-param' },
  // Nuxt / h3 event helpers (auto-imported, called bare).
  ...[['getQuery', 'url-param'], ['getValidatedQuery', 'url-param'], ['getRouterParam', 'path-param'], ['getRouterParams', 'path-param'], ['getValidatedRouterParams', 'path-param'], ['readBody', 'http-body'], ['readValidatedBody', 'http-body'], ['readRawBody', 'http-body'], ['readMultipartFormData', 'http-body'], ['readFormData', 'http-body'], ['getHeader', 'header'], ['getHeaders', 'header'], ['getRequestHeader', 'header'], ['getCookie', 'cookie'], ['parseCookies', 'cookie']].map(([fn, prov]) => ({
    kind: 'source', id: `js-h3-${fn.toLowerCase()}`, language: 'js', framework: 'h3', match: { type: 'call', callee: fn, bare: true }, label: `${fn}(event) (h3 / Nuxt)`, provenance: prov })),

  // TOOL OUTPUT is the other half of F5.3's shape (tool output -> model context
  // -> tool invocation). Content returned by ANOTHER tool or an MCP resource is
  // not the agent's own reasoning — it is third-party text that reached the
  // context window. A server that reads a resource and passes it onward is the
  // indirect-injection path, and it was invisible while only tool INPUT was a
  // source.
  { kind: 'source', id: 'js-mcp-tool-result', language: 'js', framework: 'mcp', match: { type: 'member', object: 'result', prop: 'content' }, label: 'MCP tool result content', provenance: 'agent-tool' },
  { kind: 'source', id: 'js-mcp-resource-contents', language: 'js', framework: 'mcp', match: { type: 'member', object: 'resource', prop: 'contents' }, label: 'MCP resource contents', provenance: 'agent-tool' },
  { kind: 'source', id: 'py-mcp-tool-result', language: 'py', framework: 'mcp', match: { type: 'member', object: 'result', prop: 'content' }, label: 'MCP tool result content', provenance: 'agent-tool' },

  // ─── SOURCES (Go) ─────────────────────────────────────────────────────────
  { kind: 'source', id: 'go-r-form',     language: 'go', framework: 'net/http', match: { type: 'member', object: 'r', prop: 'Form' },     label: 'r.Form' },
  { kind: 'source', id: 'go-r-postform', language: 'go', framework: 'net/http', match: { type: 'member', object: 'r', prop: 'PostForm' }, label: 'r.PostForm' },
  { kind: 'source', id: 'go-r-body',     language: 'go', framework: 'net/http', match: { type: 'member', object: 'r', prop: 'Body' },     label: 'r.Body' },
  { kind: 'source', id: 'go-r-formvalue',language: 'go', framework: 'net/http', match: { type: 'call',   callee: 'FormValue' },           label: 'r.FormValue' },
  { kind: 'source', id: 'go-r-uquery',   language: 'go', framework: 'net/http', match: { type: 'call',   callee: 'Query' },               label: 'r.URL.Query' },
  // Taint-recall PRD (80%): the idiomatic single-value-read form,
  // `r.URL.Query().Get("key")` — bare-name callee matching only ever sees
  // the TERMINAL segment of a chained callee string, so once the
  // chained-call parser fix let this shape's real callee become
  // "r.URL.Query.Get" (previously silently collapsed to just "r.URL.Query",
  // dropping the .Get(...) entirely), go-r-uquery's `callee: 'Query'` no
  // longer matches — "Get" is now what's terminal. Needs its own entry
  // rather than widening go-r-uquery itself, since "Get" alone is far too
  // generic for every Go framework in this catalog to safely bare-match.
  { kind: 'source', id: 'go-r-uquery-get', language: 'go', framework: 'net/http', match: { type: 'call', callee: 'Get', receiver: '^Query$' }, label: 'r.URL.Query().Get(key)' },
  { kind: 'source', id: 'go-gin-query',  language: 'go', framework: 'gin',      match: { type: 'call',   callee: 'Query' },               label: 'c.Query (gin)' },
  { kind: 'source', id: 'go-gin-bindjson',language:'go', framework: 'gin',      match: { type: 'call',   callee: 'BindJSON' },            label: 'c.BindJSON (gin)' },
  { kind: 'source', id: 'go-echo-param', language: 'go', framework: 'echo',     match: { type: 'call',   callee: 'Param' },               label: 'c.Param (echo)' },
  { kind: 'source', id: 'go-gin-postform',  language: 'go', framework: 'gin',  match: { type: 'call', callee: 'PostForm' },     label: 'c.PostForm (gin)' },
  { kind: 'source', id: 'go-gin-shouldbind',language: 'go', framework: 'gin',  match: { type: 'call', callee: 'ShouldBind' },   label: 'c.ShouldBind (gin)' },
  { kind: 'source', id: 'go-gin-shouldbindjson',language:'go',framework:'gin', match: { type: 'call', callee: 'ShouldBindJSON' },label: 'c.ShouldBindJSON (gin)' },
  { kind: 'source', id: 'go-echo-formvalue',language: 'go', framework: 'echo', match: { type: 'call', callee: 'FormValue' },    label: 'c.FormValue (echo)' },
  { kind: 'source', id: 'go-echo-queryparam',language:'go', framework: 'echo', match: { type: 'call', callee: 'QueryParam' },   label: 'c.QueryParam (echo)' },
  { kind: 'source', id: 'go-echo-bind',     language: 'go', framework: 'echo', match: { type: 'call', callee: 'Bind' },         label: 'c.Bind (echo)' },
  { kind: 'source', id: 'go-chi-urlparam',  language: 'go', framework: 'chi',  match: { type: 'call', callee: 'URLParam' },     label: 'chi.URLParam' },
  { kind: 'source', id: 'go-r-postformvalue',language:'go', framework:'net/http',match:{type:'call',callee:'PostFormValue'},     label: 'r.PostFormValue' },
  { kind: 'source', id: 'go-fiber-body',    language: 'go', framework: 'fiber', match: { type: 'call', callee: 'Body' },         label: 'c.Body (fiber)' },
  { kind: 'source', id: 'go-fiber-query',   language: 'go', framework: 'fiber', match: { type: 'call', callee: 'Query' },        label: 'c.Query (fiber)' },
  { kind: 'source', id: 'go-fiber-params',  language: 'go', framework: 'fiber', match: { type: 'call', callee: 'Params' },       label: 'c.Params (fiber)' },
  { kind: 'source', id: 'go-fiber-formvalue',language:'go', framework: 'fiber', match: { type: 'call', callee: 'FormValue' },    label: 'c.FormValue (fiber)' },
  { kind: 'source', id: 'go-fiber-cookies', language: 'go', framework: 'fiber', match: { type: 'call', callee: 'Cookies' },      label: 'c.Cookies (fiber)' },
  { kind: 'source', id: 'go-fiber-bodyparser',language:'go',framework:'fiber', match: { type: 'call', callee: 'BodyParser' },    label: 'c.BodyParser (fiber)' },
  { kind: 'source', id: 'go-buffalo-param', language: 'go', framework: 'buffalo',match: { type: 'call', callee: 'Param' },       label: 'c.Param (buffalo)' },
  { kind: 'source', id: 'go-buffalo-request',language:'go', framework:'buffalo',match: { type: 'member', object: 'c', prop: 'Request' }, label: 'c.Request (buffalo)' },
  { kind: 'source', id: 'go-gorilla-vars',  language: 'go', framework: 'gorilla',match: { type: 'call', callee: 'Vars' },        label: 'mux.Vars (gorilla)' },

  // ─── SINKS (Go — database/sql) — R3 (PRD §5) ──────────────────────────────
  // callee 'Query' is also a net/http SOURCE (r.URL.Query). The engine
  // disambiguates by position — source at the assignment RHS, sink at a call
  // with a tainted query argument — so coexistence is benign (a source call
  // like r.URL.Query() has no tainted arg, so it never fires the sink).
  { kind: 'sink', id: 'go-sql-query',    language: 'go', framework: 'database/sql', match: { type: 'call', callee: 'Query' },    argIndex: 0,
    vuln: { name: 'SQL Injection (db.Query — Go)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries: db.Query("SELECT … WHERE id = $1", id). Never concatenate untrusted input into the SQL string.' } },
  { kind: 'sink', id: 'go-sql-queryrow', language: 'go', framework: 'database/sql', match: { type: 'call', callee: 'QueryRow' }, argIndex: 0,
    vuln: { name: 'SQL Injection (db.QueryRow — Go)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use placeholders ($1 / ?) and pass args separately.' } },
  { kind: 'sink', id: 'go-sql-exec',     language: 'go', framework: 'database/sql', match: { type: 'call', callee: 'Exec' },     argIndex: 0,
    vuln: { name: 'SQL Injection (db.Exec — Go)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized statements: db.Exec("UPDATE t SET x=$1 WHERE id=$2", x, id).' } },

  // ─── SOURCES (Ruby — Rails / Sinatra) ─────────────────────────────────────
  { kind: 'source', id: 'rb-rails-params',  language: 'rb', framework: 'rails', match: { type: 'global', name: 'params' }, label: 'params (Rails)' },
  { kind: 'source', id: 'rb-rails-cookies', language: 'rb', framework: 'rails', match: { type: 'global', name: 'cookies' }, label: 'cookies (Rails)' },
  { kind: 'source', id: 'rb-rails-session', language: 'rb', framework: 'rails', match: { type: 'global', name: 'session' }, label: 'session (Rails)' },
  { kind: 'source', id: 'rb-env',           language: 'rb', framework: 'stdlib',match: { type: 'global', name: 'ENV' },     label: 'ENV (Ruby)' },
  { kind: 'source', id: 'rb-sinatra-request-body',language:'rb',framework:'sinatra',match:{type:'member',object:'request',prop:'body'},    label: 'request.body (Sinatra)' },
  { kind: 'source', id: 'rb-sinatra-request-env', language:'rb',framework:'sinatra',match:{type:'member',object:'request',prop:'env'},     label: 'request.env (Sinatra)' },
  { kind: 'source', id: 'rb-sinatra-request-params',language:'rb',framework:'sinatra',match:{type:'member',object:'request',prop:'params'},label: 'request.params (Sinatra)' },

  // ─── SOURCES (PHP) ────────────────────────────────────────────────────────
  { kind: 'source', id: 'php-request',  language: 'php', framework: 'core', match: { type: 'global', name: '_REQUEST' }, label: '$_REQUEST' },
  { kind: 'source', id: 'php-get',      language: 'php', framework: 'core', match: { type: 'global', name: '_GET' },     label: '$_GET' },
  { kind: 'source', id: 'php-post',     language: 'php', framework: 'core', match: { type: 'global', name: '_POST' },    label: '$_POST' },
  { kind: 'source', id: 'php-cookie',   language: 'php', framework: 'core', match: { type: 'global', name: '_COOKIE' },  label: '$_COOKIE' },
  { kind: 'source', id: 'php-server',   language: 'php', framework: 'core', match: { type: 'global', name: '_SERVER' },  label: '$_SERVER' },
  // $_SESSION and $_ENV were absent from this catalog entirely (only
  // _REQUEST/_GET/_POST/_COOKIE/_SERVER were modeled) — found via
  // SARD_AGENTIC_SECURITY_PRD.md bench work on the NIST SARD PHP corpus,
  // whose templates use $_SESSION as one of several source stand-ins.
  // $_SESSION isn't purely attacker-controlled the way $_GET is (session
  // data usually originates from server-side writes), but a common,
  // real-world-relevant subclass IS attacker-controlled: any value the app
  // itself copies into $_SESSION from $_GET/$_POST/$_COOKIE without
  // validation. Modeling it as a source (same as the existing four) is the
  // conservative, general choice — flagging that class rather than missing
  // it entirely, consistent with how $_COOKIE (also partly server-set) is
  // already modeled.
  { kind: 'source', id: 'php-session',  language: 'php', framework: 'core', match: { type: 'global', name: '_SESSION' }, label: '$_SESSION' },
  { kind: 'source', id: 'php-env',      language: 'php', framework: 'core', match: { type: 'global', name: '_ENV' },     label: '$_ENV' },
  { kind: 'source', id: 'php-symfony-query',   language: 'php', framework: 'symfony', match: { type: 'member', object: '$request', prop: 'query' },   label: '$request->query (Symfony)' },
  { kind: 'source', id: 'php-symfony-request', language: 'php', framework: 'symfony', match: { type: 'member', object: '$request', prop: 'request' }, label: '$request->request (Symfony)' },
  { kind: 'source', id: 'php-symfony-cookies', language: 'php', framework: 'symfony', match: { type: 'member', object: '$request', prop: 'cookies' }, label: '$request->cookies (Symfony)' },
  { kind: 'source', id: 'php-symfony-headers', language: 'php', framework: 'symfony', match: { type: 'member', object: '$request', prop: 'headers' }, label: '$request->headers (Symfony)' },
  { kind: 'source', id: 'php-symfony-files',   language: 'php', framework: 'symfony', match: { type: 'member', object: '$request', prop: 'files' },   label: '$request->files (Symfony)' },
  { kind: 'source', id: 'php-symfony-content', language: 'php', framework: 'symfony', match: { type: 'call', callee: 'getContent' },                  label: '$request->getContent() (Symfony)' },
  { kind: 'source', id: 'php-symfony-get',     language: 'php', framework: 'symfony', match: { type: 'call', callee: 'get' },                         label: '$request->get() (Symfony)' },
  // QA-006: Laravel / Illuminate request accessors. `$request->input('x')` is the framework's primary way to read user input and had no
  // source at all (only Symfony's property-shaped and `get` accessors did), so a controller reading its input the Laravel way was invisible.
  // The receiver must be a request-named variable: `input`/`all`/`file` are common method names on unrelated objects.
  ...['input', 'query', 'post', 'all', 'cookie', 'header', 'file', 'json', 'string', 'str', 'only', 'except', 'collect', 'getContent'].map((m) => (
    { kind: 'source', id: `php-laravel-request-${m.toLowerCase()}`, language: 'php', framework: 'laravel', match: { type: 'call', callee: m, receiver: '^\\$?(?:request|req)$' }, label: `$request->${m}() (Laravel)` })),

  // SARD PHP corpus: file/stream/process-output sources. This corpus's
  // dominant "source" shape is NOT a superglobal at all — it's a value read
  // from a file or a subprocess's output (fgets on an fopen'd handle is the
  // single most common first-source shape in the dev split, ahead of every
  // superglobal combined), matching the real NIST SARD PHP Vulnerability
  // Test Suite's own generator convention. Receiver-agnostic (`fgets($fh)`
  // covers stdin, a socket, or an ordinary file — the taint concern is the
  // same regardless of which handle) and file-content sources are real,
  // legitimate untrusted input whenever the file/stream itself isn't a
  // hardcoded, checked-in constant path.
  { kind: 'source', id: 'php-fgetc',   language: 'php', framework: 'core', match: { type: 'call', callee: 'fgetc' },   label: 'fgetc()', provenance: 'file-read' },
  { kind: 'source', id: 'php-fscanf',  language: 'php', framework: 'core', match: { type: 'call', callee: 'fscanf' },  label: 'fscanf()', provenance: 'file-read' },
  { kind: 'source', id: 'php-file-get-contents', language: 'php', framework: 'core', match: { type: 'call', callee: 'file_get_contents' }, label: 'file_get_contents()', provenance: 'file-read' },
  { kind: 'source', id: 'php-file',              language: 'php', framework: 'core', match: { type: 'call', callee: 'file' },              label: 'file()', provenance: 'file-read' },
  { kind: 'source', id: 'php-stream-get-contents', language: 'php', framework: 'core', match: { type: 'call', callee: 'stream_get_contents' }, label: 'stream_get_contents()', provenance: 'file-read' },
  { kind: 'source', id: 'php-readline', language: 'php', framework: 'core', match: { type: 'call', callee: 'readline' }, label: 'readline()', provenance: 'stdin' },
  // Assigned FROM (the return value of running a command), distinct from the
  // sink use of the SAME functions (building a command from tainted input,
  // see php-shell-exec/php-exec/php-system below) — both directions are real.
  { kind: 'source', id: 'php-shell-exec-output', language: 'php', framework: 'core', match: { type: 'call', callee: 'shell_exec' }, label: 'shell_exec() return value', provenance: 'file-read' },
  { kind: 'source', id: 'php-getenv', language: 'php', framework: 'core', match: { type: 'call', callee: 'getenv' }, label: 'getenv()', provenance: 'env' },

  // ─── SINKS (SQL — Python) ─────────────────────────────────────────────────
  // `argNotCallee`: a SQLAlchemy/SQLModel statement construct (`session.execute(select(T).where(T.id == x))`) binds its values; only SQL text is injectable.
  { kind: 'sink', id: 'py-cursor-execute',     language: 'py', framework: 'dbapi',      match: { type: 'call', callee: 'execute' }, argIndex: 0, argNotCallee: ['select', 'delete', 'update', 'insert', 'exists', 'union', 'union_all', 'case', 'and_', 'or_', 'not_', 'literal', 'bindparam', 'values', 'join', 'outerjoin', 'alias', 'lambda_stmt', 'Select', 'Delete', 'Update', 'Insert'],
    vuln: { name: 'SQL Injection (cursor.execute)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterised execute: `cur.execute("SELECT * FROM t WHERE id = %s", (id,))`.' } },
  { kind: 'sink', id: 'py-cursor-executemany', language: 'py', framework: 'dbapi',      match: { type: 'call', callee: 'executemany' }, argIndex: 0, argNotCallee: ['select', 'delete', 'update', 'insert', 'exists', 'union', 'union_all', 'case', 'and_', 'or_', 'not_', 'literal', 'bindparam', 'values', 'join', 'outerjoin', 'alias', 'lambda_stmt', 'Select', 'Delete', 'Update', 'Insert'],
    vuln: { name: 'SQL Injection (cursor.executemany)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterised executemany with a list of tuples.' } },
  { kind: 'sink', id: 'py-sa-text',            language: 'py', framework: 'sqlalchemy', match: { type: 'call', callee: 'text' }, argIndex: 0,
    vuln: { name: 'SQL Injection (sqlalchemy.text)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use sqlalchemy.text with bound parameters: `text("SELECT :x").bindparams(x=v)`.' } },
  // Taint-recall PRD (80%) Tier 3: Python carried zero XSS sink entries.
  // Flask's `render_template_string(tainted)` compiles a user-influenced
  // string AS a Jinja2 template — both an XSS vector (unescaped output) and
  // SSTI-adjacent (server-side template compilation), scored CWE-79 to
  // match this corpus's own manifest classification for the shape.
  { kind: 'sink', id: 'py-flask-render-template-string', language: 'py', framework: 'flask', match: { type: 'call', callee: 'render_template_string' }, argIndex: 0,
    vuln: { name: 'Reflected XSS / SSTI (Flask render_template_string)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Never build the TEMPLATE from user input. Use render_template with a static template file and pass user data as context variables (auto-escaped).' } },

  // ─── SINKS (SQL — Java) ───────────────────────────────────────────────────
  { kind: 'sink', id: 'java-stmt-executeQuery',  language: 'java', framework: 'jdbc',     match: { type: 'call', callee: 'executeQuery' },  argIndex: 0,
    vuln: { name: 'SQL Injection (Statement.executeQuery)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use PreparedStatement + setX(N, value). Never concatenate user input into the SQL string.' } },
  // PostgreSQL JDBC bulk copy: the COPY statement is a SQL string the driver sends verbatim; there is no
  // parameter binding for it, so a caller-controlled column or table name concatenated into it is injection.
  // Receiver-scoped to the CopyManager idiom (`copyManager`, `getCopyAPI()`) so an unrelated copyOut() is not a sink.
  { kind: 'sink', id: 'java-pg-copymanager-copyOut', language: 'java', framework: 'jdbc', match: { type: 'call', callee: 'copyOut', receiver: '(?:[Cc]opy|getCopyAPI)' }, argIndex: 0,
    vuln: { name: 'SQL Injection (PostgreSQL CopyManager.copyOut)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Build the COPY statement from fixed text; quote any identifier with the driver\'s quoting helper and never concatenate caller-controlled names into it.' } },
  { kind: 'sink', id: 'java-pg-copymanager-copyIn', language: 'java', framework: 'jdbc', match: { type: 'call', callee: 'copyIn', receiver: '(?:[Cc]opy|getCopyAPI)' }, argIndex: 0,
    vuln: { name: 'SQL Injection (PostgreSQL CopyManager.copyIn)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Build the COPY statement from fixed text; quote any identifier with the driver\'s quoting helper and never concatenate caller-controlled names into it.' } },
  { kind: 'sink', id: 'java-stmt-executeUpdate', language: 'java', framework: 'jdbc',     match: { type: 'call', callee: 'executeUpdate' }, argIndex: 0,
    vuln: { name: 'SQL Injection (Statement.executeUpdate)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use PreparedStatement + setX(N, value).' } },
  { kind: 'sink', id: 'java-stmt-execute',       language: 'java', framework: 'jdbc',     match: { type: 'call', callee: 'execute' },       argIndex: 0,
    vuln: { name: 'SQL Injection (Statement.execute)', severity: 'critical', cwe: 'CWE-89', remediation: 'Use PreparedStatement.' } },
  // `Statement.addBatch(sql)` — the SQL string, not `executeBatch()` (which
  // takes no arguments and just fires whatever was previously queued), is
  // the actual sink: `stmt.addBatch("UPDATE ... WHERE name='" + tainted +
  // "'"); ... stmt.executeBatch();`. Confirmed via the public Juliet Java
  // mirror (CWE89_SQL_Injection's own executeBatch-suffixed variants, the
  // single largest false-negative cluster this session found for CWE-89:
  // 167 of 308 dev-split fns were this one missing sink). `argIndex: 0`
  // naturally excludes `PreparedStatement.addBatch()`'s zero-arg safe form
  // (queuing already-bound parameters) — there is no arg 0 to match.
  { kind: 'sink', id: 'java-stmt-addbatch',      language: 'java', framework: 'jdbc',     match: { type: 'call', callee: 'addBatch' },      argIndex: 0,
    vuln: { name: 'SQL Injection (Statement.addBatch)', severity: 'critical', cwe: 'CWE-89', remediation: 'Use PreparedStatement + setX(N, value) + the zero-arg addBatch() form. Never concatenate user input into the SQL string passed to addBatch().' } },
  { kind: 'sink', id: 'java-jdbc-prepareStatement', language: 'java', framework: 'jdbc', match: { type: 'call', callee: 'prepareStatement' }, argIndex: 0,
    vuln: { name: 'SQL Injection (PreparedStatement built via concat)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use placeholders (?) in the SQL string; bind values via setX(N, value).' } },
  { kind: 'sink', id: 'java-stmt-addBatch',      language: 'java', framework: 'jdbc',     match: { type: 'call', callee: 'addBatch' },      argIndex: 0,
    vuln: { name: 'SQL Injection (Statement.addBatch)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use PreparedStatement.addBatch — bind parameters per-batch.' } },
  { kind: 'sink', id: 'java-hibernate-createQuery', language: 'java', framework: 'hibernate', match: { type: 'call', callee: 'createQuery' }, argIndex: 0,
    vuln: { name: 'HQL Injection (Hibernate.createQuery)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use setParameter / named parameters instead of HQL string concat.' } },
  { kind: 'sink', id: 'java-hibernate-createSqlQuery', language: 'java', framework: 'hibernate', match: { type: 'call', callee: 'createSQLQuery' }, argIndex: 0,
    vuln: { name: 'Native SQL Injection (Hibernate.createSQLQuery)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use setParameter on the resulting query.' } },
  { kind: 'sink', id: 'java-jpa-createNativeQuery', language: 'java', framework: 'jpa', match: { type: 'call', callee: 'createNativeQuery' }, argIndex: 0,
    vuln: { name: 'Native SQL Injection (EntityManager.createNativeQuery)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use setParameter on the resulting Query.' } },

  // Taint-recall PRD (80%) Tier 3: Java carried zero XSS sink entries —
  // `resp.getWriter().write(...)`/`.print(...)` (Servlet's canonical
  // response-write idiom, `HttpServletResponse.getWriter()`) is the
  // dominant shape. Receiver-scoped to the `getWriter` chain segment (both
  // `write` and `print` collide with countless unrelated APIs bare).
  //
  // SARD_80_F1 W4: the chained one-liner (`response.getWriter().write(x)`)
  // was the ONLY shape these three entries could ever match — Java's more
  // common idiom splits it in two (`PrintWriter out = response.getWriter();
  // out.println(x);`), a completely different receiver (the local variable
  // NAME, not the literal `getWriter` chain segment) that was invisible.
  // Fixed via `receiverTypeIn` (ADDITIVE — confirms a match a failing name
  // check missed, never replaces the name check), backed by
  // `class-hierarchy.js`'s `typeOfVar` now also being seeded from a local's
  // DECLARED type, not just `paramTypes`/`isNew` constructor calls (see its
  // own comment). Deliberately NOT done via `parser-java.js`'s
  // `_localVarConstructedTypes`/`_rewriteVarTypeCallees` string-rewrite
  // mechanism — a first attempt did that and broke an EXISTING, unrelated
  // catalog entry keyed on a short variable-name convention (`XPath xp = …;
  // xp.evaluate(...)` — the rewrite mutated `xp.evaluate` to
  // `XPath.evaluate`, and the xpath sink's `receiver: '^(?:xp|xpath)$'`
  // stopped matching); confirmed by direct regression in
  // `test/java-taint-flow.test.js`, then reverted. `println` was also
  // completely absent from this list despite being the single most common
  // of the three methods in real servlet code.
  { kind: 'sink', id: 'java-writer-write', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'write', receiver: '^getWriter$', receiverTypeIn: ['^PrintWriter$'] }, argIndex: 0,
    vuln: { name: 'Reflected XSS (PrintWriter.write)', severity: 'high', cwe: 'CWE-79',
            remediation: 'HTML-escape user-derived content before writing to the response, or use a templating engine with auto-escaping.' } },
  { kind: 'sink', id: 'java-writer-print', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'print', receiver: '^getWriter$', receiverTypeIn: ['^PrintWriter$'] }, argIndex: 0,
    vuln: { name: 'Reflected XSS (PrintWriter.print)', severity: 'high', cwe: 'CWE-79',
            remediation: 'HTML-escape user-derived content before writing to the response, or use a templating engine with auto-escaping.' } },
  { kind: 'sink', id: 'java-writer-println', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'println', receiver: '^getWriter$', receiverTypeIn: ['^PrintWriter$'] }, argIndex: 0,
    vuln: { name: 'Reflected XSS (PrintWriter.println)', severity: 'high', cwe: 'CWE-79',
            remediation: 'HTML-escape user-derived content before writing to the response, or use a templating engine with auto-escaping.' } },
  // `HttpServletResponse.sendError(int, String)` — the message argument
  // (argIndex 1, NOT 0) is written verbatim into the generated error page.
  // Confirmed via the public Juliet Java mirror (CWE81_XSS_Error_Message's
  // OWN corpus, 545 files, every one of them: `response.sendError(404,
  // "<br>bad() - Parameter name has value " + data);`) that this — not a
  // caught exception's `getMessage()`, which the CWE-81 name suggests and
  // which a prior session-iteration built and verified working in
  // isolation — is the sink Juliet's CWE-81 ("XSS in Error Message")
  // actually exercises: "Error Message" names the `sendError` HTTP error
  // message parameter, not an exception message. That earlier fix is not
  // wrong (it is a real, separate gap for a shape this corpus just never
  // happens to test) but it explains why CWE-81 showed zero real-corpus
  // movement despite passing its own unit tests.
  { kind: 'sink', id: 'java-response-senderror', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'sendError', receiver: '^response$', receiverTypeIn: ['^HttpServletResponse$'] }, argIndex: 1,
    vuln: { name: 'Reflected XSS (HttpServletResponse.sendError message)', severity: 'high', cwe: 'CWE-79',
            remediation: 'HTML-escape user-derived content before passing it as the sendError message, or send a generic, static error message with no user input.' } },

  // ─── SINKS (SQL — Go) ──────────────────────────────────────────────────────
  { kind: 'sink', id: 'go-db-query',    language: 'go', framework: 'database/sql', match: { type: 'call', callee: 'Query' },    argIndex: 0,
    vuln: { name: 'SQL Injection (db.Query)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries: db.Query("SELECT * FROM t WHERE id = $1", id).' } },
  { kind: 'sink', id: 'go-db-queryrow', language: 'go', framework: 'database/sql', match: { type: 'call', callee: 'QueryRow' }, argIndex: 0,
    vuln: { name: 'SQL Injection (db.QueryRow)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries: db.QueryRow("... WHERE id = $1", id).' } },
  { kind: 'sink', id: 'go-db-exec',     language: 'go', framework: 'database/sql', match: { type: 'call', callee: 'Exec' },     argIndex: 0,
    vuln: { name: 'SQL Injection (db.Exec)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries with placeholder args.' } },
  { kind: 'sink', id: 'go-gorm-raw',    language: 'go', framework: 'gorm',         match: { type: 'call', callee: 'Raw' },      argIndex: 0,
    vuln: { name: 'SQL Injection (gorm.Raw)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use gorm.Where with parameterized placeholders: db.Where("name = ?", name).' } },
  { kind: 'sink', id: 'go-gorm-exec',   language: 'go', framework: 'gorm',         match: { type: 'call', callee: 'Exec' },     argIndex: 0,
    vuln: { name: 'SQL Injection (gorm.Exec)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries: db.Exec("UPDATE t SET x = ?", val).' } },
  { kind: 'sink', id: 'go-fmt-fprintf',  language: 'go', framework: 'fmt',          match: { type: 'call', callee: 'Fprintf' },  argIndex: 1,
    vuln: { name: 'XSS (fmt.Fprintf to ResponseWriter)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Use html/template for HTML output, not fmt.Fprintf with user input.' } },

  // ─── SINKS (SQL — PHP) ─────────────────────────────────────────────────────
  { kind: 'sink', id: 'php-mysqli-query',   language: 'php', framework: 'mysqli',  match: { type: 'call', callee: 'mysqli_query' },  argIndex: 1,
    vuln: { name: 'SQL Injection (mysqli_query)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use prepared statements: $stmt = $conn->prepare("SELECT * WHERE id = ?"); $stmt->bind_param("i", $id);' } },
  // Legacy mysql_* extension (deprecated PHP 5.5, removed 7.0) — still widely
  // present in real-world PHP and, per SARD_AGENTIC_SECURITY_PRD.md bench
  // work, in the NIST SARD PHP Vulnerability Test Suite corpus. Only
  // php.js's same-line structural regex (`sqlInjectionStructural`) covered
  // this call before; a variable assigned on one line and passed to
  // mysql_query() on a later line (the dominant real-world and SARD shape)
  // was invisible to the taint dataflow engine entirely. Query is argIndex 0
  // (the optional link-identifier connection is argIndex 1), unlike
  // mysqli_query's argIndex 1.
  { kind: 'sink', id: 'php-mysql-query',   language: 'php', framework: 'mysql',   match: { type: 'call', callee: 'mysql_query' },   argIndex: 0,
    vuln: { name: 'SQL Injection (mysql_query)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'The mysql_* extension is removed in PHP 7+; migrate to mysqli or PDO with prepared statements: $stmt = $mysqli->prepare("SELECT * WHERE id = ?"); $stmt->bind_param("i", $id).' } },
  { kind: 'sink', id: 'php-pdo-query',     language: 'php', framework: 'pdo',     match: { type: 'call', callee: 'query' },         argIndex: 0,
    vuln: { name: 'SQL Injection (PDO::query)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use PDO::prepare with bound parameters.' } },
  { kind: 'sink', id: 'php-pdo-exec',      language: 'php', framework: 'pdo',     match: { type: 'call', callee: 'exec' },          argIndex: 0,
    vuln: { name: 'SQL Injection (PDO::exec)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use PDO::prepare with bound parameters.' } },
  { kind: 'sink', id: 'php-laravel-db-raw', language: 'php', framework: 'laravel', match: { type: 'call', callee: 'raw' },          argIndex: 0,
    vuln: { name: 'SQL Injection (DB::raw)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized bindings: DB::select("SELECT * WHERE id = ?", [$id]).' } },
  { kind: 'sink', id: 'php-exec',          language: 'php', framework: 'core',    match: { type: 'call', callee: 'exec' },          argIndex: 0,
    vuln: { name: 'Command Injection (exec)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use escapeshellarg() on each argument and avoid shell metacharacters.' } },
  { kind: 'sink', id: 'php-system',        language: 'php', framework: 'core',    match: { type: 'call', callee: 'system' },        argIndex: 0,
    vuln: { name: 'Command Injection (system)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Avoid system(); use proc_open with an argv array instead.' } },
  { kind: 'sink', id: 'php-shell-exec',    language: 'php', framework: 'core',    match: { type: 'call', callee: 'shell_exec' },    argIndex: 0,
    vuln: { name: 'Command Injection (shell_exec)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Avoid shell_exec(); sanitize with escapeshellarg() if unavoidable.' } },
  // Taint-recall PRD (80%): passthru()/proc_open() were entirely uncataloged
  // for PHP — verified via this PRD's Tier 3 command-injection audit
  // (CVE-2016-10033-phpmailer-cmdi-shape's exact real shape,
  // `passthru("gzip " . $file)`).
  { kind: 'sink', id: 'php-passthru',      language: 'php', framework: 'core',    match: { type: 'call', callee: 'passthru' },      argIndex: 0,
    vuln: { name: 'Command Injection (passthru)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Avoid passthru(); use escapeshellarg() on each argument if unavoidable.' } },
  { kind: 'sink', id: 'php-proc-open',     language: 'php', framework: 'core',    match: { type: 'call', callee: 'proc_open' },     argIndex: 0,
    vuln: { name: 'Command Injection (proc_open)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Pass the command as an array (argv form) instead of a shell string.' } },

  // ─── SINKS (SQL/CMD — Ruby) ───────────────────────────────────────────────
  { kind: 'sink', id: 'rb-ar-where-string', language: 'rb', framework: 'rails',   match: { type: 'call', callee: 'where' },         argIndex: 0, argNotObject: true, skipSkeleton: true,
    vuln: { name: 'SQL Injection (ActiveRecord where string)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use hash conditions: User.where(name: params[:name]).' } },
  { kind: 'sink', id: 'rb-ar-find-by-sql', language: 'rb', framework: 'rails',    match: { type: 'call', callee: 'find_by_sql' },   argIndex: 0,
    vuln: { name: 'SQL Injection (find_by_sql)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized SQL: find_by_sql(["SELECT * WHERE id = ?", id]).' } },
  { kind: 'sink', id: 'rb-system',         language: 'rb', framework: 'stdlib',   match: { type: 'call', callee: 'system' },        argIndex: 0,
    vuln: { name: 'Command Injection (Kernel.system)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use the array form: system("cmd", arg1, arg2).' } },
  { kind: 'sink', id: 'rb-exec',           language: 'rb', framework: 'stdlib',   match: { type: 'call', callee: 'exec' },          argIndex: 0,
    vuln: { name: 'Command Injection (Kernel.exec)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use the array form: exec("cmd", arg1, arg2).' } },
  // Taint-recall PRD (80%): Ruby's backtick shell-execution operator
  // (`` `finger #{user}` ``, equivalent to %x{...}) — parser-rb.js's
  // _lowerExpr now lowers it to a synthetic call named
  // `__ruby_backtick_exec__` (see that file for why), so this sink targets
  // that synthetic callee exactly like any other call-shaped sink.
  { kind: 'sink', id: 'rb-backtick-exec',  language: 'rb', framework: 'stdlib',   match: { type: 'call', callee: '__ruby_backtick_exec__' }, argIndex: 0,
    vuln: { name: 'Command Injection (backtick shell execution)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Avoid backtick/%x{} shell execution with interpolated input; use Kernel#exec or Process.spawn with an argv array.' } },
  { kind: 'sink', id: 'rb-sinatra-erb',    language: 'rb', framework: 'sinatra',  match: { type: 'call', callee: 'erb' },           argIndex: 0,
    vuln: { name: 'Server-Side Template Injection (Sinatra ERB)', severity: 'high', cwe: 'CWE-1336',
            remediation: 'Use ERB auto-escaping. Never pass user input as the template name.' } },
  // Taint-recall PRD (80%) — Theme 3 catalog parity gap the parent PRD's
  // own Ruby wishlist named explicitly (redirect_to), plus three more found
  // by direct audit of still-0%-taint corpus entries after the CFG rebuild.
  { kind: 'sink', id: 'rb-redirect-to', language: 'rb', framework: 'rails', match: { type: 'call', callee: 'redirect_to' }, argIndex: 0,
    vuln: { name: 'Open Redirect (Rails redirect_to)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Validate the redirect target against an allow-list; never pass a request-derived string straight to redirect_to.' } },
  // "render" alone is broad, but Rails' render is a wide surface (inline
  // templates, partial paths, json/xml) and any tainted arg reaching it is
  // a real risk (XSS via inline:, path traversal via partial:), matching
  // this codebase's recall-preserving default.
  { kind: 'sink', id: 'rb-render', language: 'rb', framework: 'rails', match: { type: 'call', callee: 'render' }, argIndex: 'all',
    vuln: { name: 'Reflected XSS (Rails render with tainted content)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Never interpolate untrusted input into render inline:/partial:. Use view templates with auto-escaping and pass data as locals.' } },
  { kind: 'sink', id: 'rb-uri-open', language: 'rb', framework: 'stdlib', match: { type: 'call', callee: 'open', receiver: '^URI$' }, argIndex: 0,
    vuln: { name: 'SSRF (URI.open with user-controlled URL)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Validate the target URL against an allow-list before opening it.' } },
  { kind: 'sink', id: 'rb-file-read', language: 'rb', framework: 'stdlib', match: { type: 'call', callee: 'read', receiver: '^File$' }, argIndex: 0,
    vuln: { name: 'Path Traversal (File.read with concatenated path)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize and verify the path stays within an allowed base directory before reading.' } },

  // ─── SINKS (SQL — PHP / Symfony / Doctrine) ───────────────────────────────
  { kind: 'sink', id: 'php-symfony-createquery',language:'php',framework:'symfony',match:{type:'call',callee:'createQuery'},   argIndex: 0,
    vuln: { name: 'DQL Injection (Doctrine createQuery)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use DQL parameters: $em->createQuery("... WHERE e.id = :id")->setParameter("id", $id).' } },
  { kind: 'sink', id: 'php-doctrine-nativequery',language:'php',framework:'doctrine',match:{type:'call',callee:'createNativeQuery'},argIndex:0,
    vuln: { name: 'SQL Injection (Doctrine createNativeQuery)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use bound parameters with createNativeQuery.' } },
  // Taint-recall PRD (80%) Tier 3: PHP carried zero XSS sink entries —
  // `echo`/`print` are language constructs (parser-php.js now lowers them
  // to a synthetic `__php_echo__` call, see that file for why).
  { kind: 'sink', id: 'php-echo-xss', language: 'php', framework: 'core', match: { type: 'call', callee: '__php_echo__' }, argIndex: 'all',
    vuln: { name: 'Reflected XSS (echo)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Escape output with htmlspecialchars() before echoing user-derived content.' } },
  // SARD PHP corpus: the backtick shell-execution operator is a language
  // construct like echo/print (parser-php.js now lowers it to a synthetic
  // `__php_backtick_exec__` call, see that file for why).
  { kind: 'sink', id: 'php-backtick-exec', language: 'php', framework: 'core', match: { type: 'call', callee: '__php_backtick_exec__' }, argIndex: 'all',
    vuln: { name: 'OS Command Injection (backtick operator)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Never build a shell command from user input. Use escapeshellarg() on every interpolated value, or avoid shell_exec()/backticks entirely in favor of a fixed argv array passed to proc_open() or symfony/process.' } },
  // include/require/include_once/require_once are language constructs
  // (parser-php.js now lowers them to a synthetic `__php_include__` call).
  { kind: 'sink', id: 'php-include-lfi', language: 'php', framework: 'core', match: { type: 'call', callee: '__php_include__' }, argIndex: 'all',
    vuln: { name: 'Local/Remote File Inclusion (include/require)', severity: 'critical', cwe: 'CWE-98',
            remediation: 'Never include() / require() a user-controlled path. Build an explicit whitelist dispatch table instead: `$pages = ["home" => "home.php", ...]; include $pages[$_GET["page"]] ?? "404.php";`.' } },

  // ─── SINKS (XSS / template — JS/TS / browser) ─────────────────────────────
  { kind: 'sink', id: 'js-innerHTML-assign', language: 'js', framework: 'dom', match: { type: 'member', object: '_any_', prop: 'innerHTML' }, argIndex: 'rhs',
    vuln: { name: 'DOM XSS (innerHTML)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Use textContent or a trusted-types sanitizer; never assign user-derived strings to innerHTML.' } },
  { kind: 'sink', id: 'js-outerHTML-assign', language: 'js', framework: 'dom', match: { type: 'member', object: '_any_', prop: 'outerHTML' }, argIndex: 'rhs',
    vuln: { name: 'DOM XSS (outerHTML)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Use textContent or a trusted-types sanitizer.' } },
  { kind: 'sink', id: 'js-insertAdjacentHTML', language: 'js', framework: 'dom', match: { type: 'call', callee: 'insertAdjacentHTML' }, argIndex: 1,
    vuln: { name: 'DOM XSS (insertAdjacentHTML)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Use insertAdjacentText, or sanitize the HTML with DOMPurify first.' } },
  { kind: 'sink', id: 'react-dangerouslySetInnerHTML', language: 'js', framework: 'react', match: { type: 'member', object: '_any_', prop: 'dangerouslySetInnerHTML' }, argIndex: 'rhs',
    vuln: { name: 'XSS via dangerouslySetInnerHTML', severity: 'high', cwe: 'CWE-79',
            remediation: 'Sanitize the __html field via DOMPurify before passing it to dangerouslySetInnerHTML — better, render text via children.' } },
  // Taint-recall PRD (80%) Tier 3: the JSX ATTRIBUTE form
  // (`<div dangerouslySetInnerHTML={{__html: html}} />`, as opposed to a
  // plain-JS member WRITE `x.dangerouslySetInnerHTML = {...}`, which the
  // entry above already covers) needed its own sink — see parser-js.js's
  // JSXElement case for why it's a synthetic call, not a member write.
  { kind: 'sink', id: 'react-jsx-dangerouslySetInnerHTML', language: 'js', framework: 'react', match: { type: 'call', callee: '__jsx_dangerously_set_inner_html__' }, argIndex: 0,
    vuln: { name: 'XSS via dangerouslySetInnerHTML', severity: 'high', cwe: 'CWE-79',
            remediation: 'Sanitize the __html field via DOMPurify before passing it to dangerouslySetInnerHTML — better, render text via children.' } },
  // Taint-recall PRD (80%) Tier 3: XSS audit found java/php/kotlin/python
  // carried ZERO XSS sink entries in the catalog at all, and Express/Koa's
  // own response-write idioms (`res.send`, `ctx.body =`) were also
  // uncataloged for JS despite the innerHTML/dangerouslySetInnerHTML
  // entries above already covering the DOM side.
  { kind: 'sink', id: 'js-express-res-send', language: 'js', framework: 'express', match: { type: 'call', callee: 'send', receiver: '^(?:res|response)$' }, argIndex: 0,
    vuln: { name: 'Reflected XSS (Express res.send)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Escape user-derived HTML before sending, or use res.json for data responses.' } },
  // `matchMemberWriteSink` indexes member-WRITE sinks under a fixed
  // `_any_.<prop>` key and applies object-specificity afterward via
  // `match.receiver` — the same shape `react-dangerouslySetInnerHTML` above
  // uses. An entry with a literal `object: 'ctx'` (instead of `_any_`)
  // would be indexed under a completely different key and never be found by
  // this lookup at all — confirmed by testing this entry with `object:
  // 'ctx'` first, which silently never fired.
  { kind: 'sink', id: 'js-koa-ctx-body', language: 'js', framework: 'koa', match: { type: 'member', object: '_any_', prop: 'body', receiver: '^ctx$' }, argIndex: 'rhs',
    vuln: { name: 'Reflected XSS (Koa ctx.body)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Escape user-derived HTML before assigning to ctx.body, or use ctx.body = { ... } for a JSON response.' } },

  // ─── SINKS (HTTP outbound / SSRF) ─────────────────────────────────────────
  { kind: 'sink', id: 'py-requests-get',   language: 'py', framework: 'requests', match: { type: 'call', callee: 'get', receiver: '^(?:requests|httpx|session|Session|client|Client|http|urllib3|pool)$', receiverTypeIn: ['requests|session|client|http'], operatorOriginNotReported: true },   argIndex: 0,
    vuln: { name: 'SSRF (requests.get)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Resolve the URL host and reject RFC1918 + metadata endpoints before fetching. Use an allow-list.' } },
  { kind: 'sink', id: 'py-requests-post',  language: 'py', framework: 'requests', match: { type: 'call', callee: 'post', receiver: '^(?:requests|httpx|session|Session|client|Client|http|urllib3|pool)$' },  argIndex: 0,
    vuln: { name: 'SSRF (requests.post)', severity: 'high', cwe: 'CWE-918', remediation: 'Validate the URL host before posting.' } },
  { kind: 'sink', id: 'py-urlopen',        language: 'py', framework: 'urllib',   match: { type: 'call', callee: 'urlopen', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'SSRF (urllib.request.urlopen)', severity: 'high', cwe: 'CWE-918', remediation: 'Validate the URL host before opening.' } },
  { kind: 'sink', id: 'go-http-get',       language: 'go', framework: 'net/http', match: { type: 'call', callee: 'Get' },   argIndex: 0,
    vuln: { name: 'SSRF (http.Get)', severity: 'high', cwe: 'CWE-918', remediation: 'Validate the URL host before fetching; reject RFC1918 + metadata endpoints.' } },
  // Taint-recall PRD (80%) Tier 2/3: SSRF audit found PHP/Java/JS entirely
  // uncataloged for their dominant outbound-HTTP libraries.
  { kind: 'sink', id: 'php-curl-init',     language: 'php', framework: 'core',   match: { type: 'call', callee: 'curl_init' }, argIndex: 0,
    vuln: { name: 'SSRF (curl_init)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Validate the target URL against an allow-list before opening it.' } },
  // Taint-recall PRD (80%): "terminal segment shift" — `new URL(url)
  // .openStream()` is the dominant real-world shape (bare `new URL(url)`
  // with nothing chained is comparatively rare), and after Java's own
  // chained-call CST fix (elsewhere in this PRD) the chain collapses into
  // one dotted callee whose LAST segment is "openStream", not "URL" —
  // receiver-scoped to the now-middle "URL" segment, same pattern as
  // kt-xpath-evaluate/java-spel-getvalue/go-r-uquery-get elsewhere in this
  // PRD.
  { kind: 'sink', id: 'java-url-openstream', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'openStream', receiver: '^URL$' }, argIndex: 'all',
    vuln: { name: 'SSRF (new URL(...).openStream)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Validate the target URL against an allow-list before opening a connection.' } },
  // Receiver-scoped to `axios`/`http`/`https` — the module/instance names
  // real code actually uses for outbound HTTP (axios, NestJS's injected
  // HttpService — conventionally named `http` — and Node's built-in
  // http/https modules, which have the identical `.get(url)` SSRF shape).
  // `.get()` bare is far too common a method name to leave unscoped.
  { kind: 'sink', id: 'js-axios-http-get', language: 'js', framework: 'axios', match: { type: 'call', callee: 'get', receiver: '^(?:axios|http|https)$' }, argIndex: 0,
    vuln: { name: 'SSRF (axios/http.get)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Validate the target URL against an allow-list before fetching; reject RFC1918 + metadata endpoints.' } },

  // ─── SINKS (AI model provider) ────────────────────────────────────────────
  // AC-07 closure (Data Flow Explorer, Sub-project H). Regulated data
  // (PCI/PHI/PII) reaching a hosted third-party AI model provider is a real
  // data-exposure concern the same way any other third-party API call is —
  // CWE-201 (Insertion of Sensitive Information Into Sent Data), NOT CWE-359
  // (reserved exclusively for privacy-catalog.js's own "Privacy Leak" family
  // — sink-registry.js's completeness/1c test enforces this).
  //
  // Precision comes from `receiver`/`receiverBase`: CALLEE_INDEX is keyed on
  // the bare name `create`, so every `X.create(...)` in the tree is a
  // candidate. Every receiver-bearing entry below constrains BOTH the
  // property chain AND the receiver's own name/alias — `receiver` alone
  // (checked via `_receiverAllowed`'s `.some()` over the whole member
  // chain) is not enough: a first cut of `js-anthropic-messages-create`/
  // `js-openai-responses-create` shipped with only `receiver` set, and a
  // task review found it matched ordinary `db.messages.create()`/
  // `prisma.messages.create()` (Sequelize/Prisma's idiomatic row-insert
  // shape) — a real false-attribution SAST finding, not a hypothetical.
  // `receiverBase: '^chat$'` on the OpenAI chat-completions entry is what
  // separates it from the legacy `anthropic.completions.create` shape
  // (deliberately not cataloged here — AC-07 names only OpenAI/Anthropic/
  // Bedrock).
  { kind: 'sink', id: 'js-openai-chat-completions-create', language: 'js', framework: 'openai',
    match: { type: 'call', callee: 'create', receiver: '^completions$', receiverBase: '^chat$' }, argIndex: 0,
    vuln: { name: 'Regulated Data to AI Model Provider (OpenAI chat.completions.create)', severity: 'medium', cwe: 'CWE-201',
            remediation: 'Confirm the request payload carries no PCI/PHI/PII before sending to a third-party model provider, or route through an approved DPA / redaction layer.' } },
  { kind: 'sink', id: 'js-openai-responses-create', language: 'js', framework: 'openai',
    match: { type: 'call', callee: 'create', receiver: '^responses$', receiverBase: '^(?:openai|client|oai)$' }, argIndex: 0,
    vuln: { name: 'Regulated Data to AI Model Provider (OpenAI responses.create)', severity: 'medium', cwe: 'CWE-201',
            remediation: 'Confirm the request payload carries no PCI/PHI/PII before sending to a third-party model provider, or route through an approved DPA / redaction layer.' } },
  { kind: 'sink', id: 'js-anthropic-messages-create', language: 'js', framework: 'anthropic',
    match: { type: 'call', callee: 'create', receiver: '^messages$', receiverBase: '^(?:anthropic|client|claude)$' }, argIndex: 0,
    vuln: { name: 'Regulated Data to AI Model Provider (Anthropic messages.create)', severity: 'medium', cwe: 'CWE-201',
            remediation: 'Confirm the request payload carries no PCI/PHI/PII before sending to a third-party model provider, or route through an approved DPA / redaction layer.' } },
  // Bare, constructor-shaped call with no fixed receiver — safe to match on the
  // bare name alone, the same precedent `js-fetch` already uses, because
  // `InvokeModelCommand` is a distinctive, unambiguous identifier.
  { kind: 'sink', id: 'js-bedrock-invoke-model-command', language: 'js', framework: 'bedrock',
    match: { type: 'call', callee: 'InvokeModelCommand' }, argIndex: 0,
    vuln: { name: 'Regulated Data to AI Model Provider (AWS Bedrock InvokeModelCommand)', severity: 'medium', cwe: 'CWE-201',
            remediation: 'Confirm the request payload carries no PCI/PHI/PII before sending to a third-party model provider, or route through an approved DPA / redaction layer.' } },

  // ─── SINKS (command exec) ─────────────────────────────────────────────────
  { kind: 'sink', id: 'py-subprocess-run',      language: 'py', framework: 'subprocess', match: { type: 'call', callee: 'run', requireKeyword: { name: 'shell', pattern: '^(?:true|True|1)$' } }, argIndex: 0,
    vuln: { name: 'Command Injection (subprocess.run shell=True)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Pass argv as a list; never pass a single string with shell=True.' } },
  { kind: 'sink', id: 'py-os-system',           language: 'py', framework: 'os',         match: { type: 'call', callee: 'system', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'Command Injection (os.system)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'os.system invokes /bin/sh -c; use subprocess.run([...]) with an argv list.' } },
  { kind: 'sink', id: 'java-runtime-exec',      language: 'java', framework: 'stdlib',   match: { type: 'call', callee: 'exec' }, argIndex: 0,
    vuln: { name: 'Command Injection (Runtime.exec string-form)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use Runtime.exec(String[]) or ProcessBuilder(String[]).' } },
  // Taint-recall PRD (80%): `argIndex: 0` was checking the WRONG argument.
  // This entry's own vuln description names the actual dangerous shape —
  // `exec.Command("/bin/sh", "-c", tainted)` — where the tainted shell
  // string sits at arg index 2, but arg 0 is always the literal "/bin/sh"/
  // "bash" itself, never tainted. `argIndex: 0` therefore could never fire
  // on this entry's own documented shape. Widened to `'all'` — any tainted
  // arg anywhere in the call fires, correct for both the 3-arg /bin/sh -c
  // form and a directly-tainted argv[0] (`exec.Command(tainted)`).
  { kind: 'sink', id: 'go-os-exec-command',     language: 'go', framework: 'os/exec',
    match: { type: 'call', callee: 'Command', requireLiteralArg: { index: 0, pattern: '^"(?:/bin/)?(?:sh|bash)"$' } }, argIndex: 'all',
    vuln: { name: 'Command Injection (exec.Command via /bin/sh -c)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'When the first arg is "/bin/sh" or "bash" with a -c string built from user input, the shell parses it. Pass argv array values directly to exec.Command.' } },
  // Taint-recall PRD (80%): "terminal segment shift" — the same pattern
  // documented elsewhere in this PRD (kt-xpath-evaluate, java-spel-getvalue,
  // go-r-uquery-get). `exec.Command(...).Output()` / `.Run()` /
  // `.CombinedOutput()` / `.Start()` — chaining a Cmd-execution method
  // directly onto the `exec.Command(...)` call, by far the most common Go
  // idiom for actually RUNNING the command — collapses the chained call
  // into one dotted string whose LAST segment becomes "Output"/"Run"/etc.,
  // not "Command", making the entry above (keyed to bare "Command")
  // invisible to the catalog's last-segment lookup. Receiver-scoped to the
  // now-middle "Command" segment, argIndex 'all' for the same reason as
  // above.
  ...['Output', 'Run', 'CombinedOutput', 'Start'].map((method) => ({
    kind: 'sink', id: `go-exec-command-${method.toLowerCase()}`, language: 'go', framework: 'os/exec',
    match: { type: 'call', callee: method, receiver: '^Command$', requireLiteralArg: { index: 0, pattern: '^"(?:/bin/)?(?:sh|bash)"$' } }, argIndex: 'all',
    vuln: { name: 'Command Injection (exec.Command via /bin/sh -c)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'When the first arg is "/bin/sh" or "bash" with a -c string built from user input, the shell parses it. Pass argv array values directly to exec.Command.' },
  })),

  // ─── SINKS (deserialization) ──────────────────────────────────────────────
  // `load`/`loads` are among the most overloaded names in Python: `json.load`,
  // `json.loads`, `tomllib.load` and `configparser`-style readers all share
  // them and none of them are deserialization sinks. Bare-name matching made
  // every one of those fire once sinks began matching in assignment position
  // (`rules = json.load(fh)`), so the pyyaml/pickle entries are pinned to
  // their own receiver — the same `match.receiver` mechanism `py-flask-args-get`
  // already uses. Cost: a `from yaml import load; load(x)` import-style call no
  // longer matches (no receiver segment); that is the accepted trade, and the
  // dotted form is by far the dominant shape in real code.
  { kind: 'sink', id: 'py-pickle-loads',  language: 'py', framework: 'pickle', match: { type: 'call', callee: 'loads', receiver: '^(?:pickle|cPickle|_pickle|dill|jsonpickle)$', operatorOriginNotReported: true },     argIndex: 0,
    vuln: { name: 'Insecure Deserialization (pickle.loads)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'Never pickle-load attacker-controlled data. Use JSON / msgpack with an explicit schema.' } },
  { kind: 'sink', id: 'py-yaml-load',     language: 'py', framework: 'pyyaml', match: { type: 'call', callee: 'load', receiver: '^(?:yaml|ruamel)$' },      argIndex: 0,
    vuln: { name: 'Insecure Deserialization (yaml.load)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'Use yaml.safe_load.' } },
  { kind: 'sink', id: 'java-ois-readObject', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'readObject' }, argIndex: 'all',
    vuln: { name: 'Insecure Deserialization (ObjectInputStream.readObject)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'Use a typed format (Jackson with explicit class allow-list, protobuf).' } },
  { kind: 'sink', id: 'rb-marshal-load',  language: 'rb', framework: 'stdlib', match: { type: 'call', callee: 'load' },      argIndex: 0,
    vuln: { name: 'Insecure Deserialization (Marshal.load)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'Marshal is unsafe by design — use JSON.' } },
  { kind: 'sink', id: 'php-unserialize',  language: 'php', framework: 'stdlib', match: { type: 'call', callee: 'unserialize' }, argIndex: 0,
    vuln: { name: 'Insecure Deserialization (unserialize)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'Use json_decode instead — unserialize triggers __destruct on gadget classes.' } },

  // ─── SINKS (template / SSTI) ──────────────────────────────────────────────
  { kind: 'sink', id: 'py-jinja-from-string', language: 'py', framework: 'jinja2', match: { type: 'call', callee: 'from_string' }, argIndex: 0,
    vuln: { name: 'SSTI (Jinja2.from_string)', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Never feed a user-supplied string into a template engine. Use pre-registered templates and pass values as variables.' } },
  // `receiver` is required as well: `receiverTypeIn` alone accepts an UNRESOLVED type, so every `X.new(input)` in a
  // Ruby file (Regexp.new, Struct.new, a model's new) read as a template compile.
  { kind: 'sink', id: 'rb-erb-new',           language: 'rb', framework: 'erb',    match: { type: 'call', callee: 'new', receiver: '^ERB$', receiverTypeIn: ['^ERB$'] }, argIndex: 0,
    vuln: { name: 'SSTI (ERB.new)', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Use pre-existing templates with binding/locals — never construct a template from user input.' } },
  { kind: 'sink', id: 'js-handlebars-compile',language: 'js', framework: 'handlebars', match: { type: 'call', callee: 'compile' }, argIndex: 0,
    vuln: { name: 'SSTI (Handlebars.compile)', severity: 'high', cwe: 'CWE-94', remediation: 'Compile only known templates; never compile a user-supplied string.' } },

  // ─── SINKS (file paths / traversal) ───────────────────────────────────────
  // `operatorOriginNotReported`: a path whose every recorded origin is the operator's (command line, environment, a file the program chose) is
  // not reported (a build script opening the file it was given: five of five such sites in bench/dag/dev-realcode's python set were tooling);
  // a flow with request evidence, a parameter still to be resolved, or no origin record at all is reported as before.
  { kind: 'sink', id: 'py-open',          language: 'py', framework: 'stdlib', match: { type: 'call', callee: 'open', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'Path Traversal (open)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path with os.path.realpath + verify it stays within an allow-list of base directories.' } },
  // Taint-recall PRD (80%): "terminal segment shift" — the same pattern
  // documented elsewhere in this PRD. `open(tainted).read()` — an
  // extremely common idiomatic Python one-liner — collapses into one
  // chained call whose LAST segment is "read", not "open", making the
  // entry above (keyed to bare "open") invisible to the catalog's last-
  // segment lookup. Receiver-scoped to the now-middle "open" segment.
  { kind: 'sink', id: 'py-open-read-chained', language: 'py', framework: 'stdlib', match: { type: 'call', callee: 'read', receiver: '^open$', operatorOriginNotReported: true }, argIndex: 'all',
    vuln: { name: 'Path Traversal (open(...).read())', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path with os.path.realpath + verify it stays within an allow-list of base directories.' } },
  { kind: 'sink', id: 'java-new-File',    language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'File' }, argIndex: 0,
    vuln: { name: 'Path Traversal (new File)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize with Path.normalize + startsWith(base).' } },
  // Juliet's own dominant file-sink shapes: `new FileInputStream(path)`,
  // `new FileReader(path)`, `new RandomAccessFile(path, mode)`. Each is a
  // distinct constructor (not an alias for `new File(...)`, which some
  // callers wrap it around instead), so `java-new-File`'s bare `callee:
  // 'File'` never matches any of them.
  { kind: 'sink', id: 'java-new-FileInputStream', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'FileInputStream' }, argIndex: 0,
    vuln: { name: 'Path Traversal (new FileInputStream)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path and verify it stays within an allow-listed base directory before opening it.' } },
  { kind: 'sink', id: 'java-new-FileOutputStream', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'FileOutputStream' }, argIndex: 0,
    vuln: { name: 'Path Traversal (new FileOutputStream)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path and verify it stays within an allow-listed base directory before opening it.' } },
  { kind: 'sink', id: 'java-new-FileReader', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'FileReader' }, argIndex: 0,
    vuln: { name: 'Path Traversal (new FileReader)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path and verify it stays within an allow-listed base directory before opening it.' } },
  { kind: 'sink', id: 'java-new-FileWriter', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'FileWriter' }, argIndex: 0,
    vuln: { name: 'Path Traversal (new FileWriter)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path and verify it stays within an allow-listed base directory before opening it.' } },
  { kind: 'sink', id: 'java-new-RandomAccessFile', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'RandomAccessFile' }, argIndex: 0,
    vuln: { name: 'Path Traversal (new RandomAccessFile)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path and verify it stays within an allow-listed base directory before opening it.' } },
  { kind: 'sink', id: 'go-os-open',       language: 'go', framework: 'os',      match: { type: 'call', callee: 'Open' }, argIndex: 0,
    vuln: { name: 'Path Traversal (os.Open)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Use filepath.Clean + verify the path is rooted in your allow-list dir.' } },
  // Taint-recall PRD (80%) Tier 2/3: path-traversal audit found four
  // real-world APIs entirely uncataloged.
  { kind: 'sink', id: 'go-os-readfile',   language: 'go', framework: 'os',      match: { type: 'call', callee: 'ReadFile', receiver: '^os$' }, argIndex: 0,
    vuln: { name: 'Path Traversal (os.ReadFile)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Use filepath.Clean + verify the path is rooted in your allow-list dir.' } },
  { kind: 'sink', id: 'java-files-readallbytes', language: 'java', framework: 'nio', match: { type: 'call', callee: 'readAllBytes' }, argIndex: 'all',
    vuln: { name: 'Path Traversal (Files.readAllBytes)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the resolved Path and verify it stays within an allow-listed base directory.' } },
  { kind: 'sink', id: 'php-readfile',     language: 'php', framework: 'core',   match: { type: 'call', callee: 'readfile' }, argIndex: 0,
    vuln: { name: 'Path Traversal (readfile)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize with realpath() and confirm the result stays within an allowed base directory.' } },
  { kind: 'sink', id: 'js-koa-send',      language: 'js', framework: 'koa',     match: { type: 'call', callee: 'send' }, argIndex: 1,
    vuln: { name: 'Path Traversal (koa-send)', severity: 'high', cwe: 'CWE-22',
            remediation: 'koa-send already guards against ../ escapes from its root, but a caller-supplied absolute or symlinked path can still escape it — validate the path before passing it to send().' } },

  // ─── SINKS (LDAP / XPath) ─────────────────────────────────────────────────
  { kind: 'sink', id: 'java-ldap-search', language: 'java', framework: 'jndi',  match: { type: 'call', callee: 'search' }, argIndex: 1,
    vuln: { name: 'LDAP Injection (DirContext.search)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP filter metacharacters with Rdn.escapeValue or use a parameterised filter.' } },
  { kind: 'sink', id: 'kt-ldap-search', language: 'kt', framework: 'jndi',  match: { type: 'call', callee: 'search' }, argIndex: 1,
    vuln: { name: 'LDAP Injection (DirContext.search)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP filter metacharacters or use a parameterised filter.' } },
  // ldapjs: client.search(base, { filter: tainted }, cb) — the tainted value
  // lives inside an object-literal argument, not a flat string arg;
  // exprTaint's own 'object' case already recurses into prop values, so a
  // plain argIndex against the options object works without any special
  // object-shape handling.
  { kind: 'sink', id: 'js-ldap-search', language: 'js', framework: 'ldapjs', match: { type: 'call', callee: 'search', receiver: 'client' }, argIndex: 1,
    vuln: { name: 'LDAP Injection (ldapjs client.search)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP filter metacharacters before building the filter string.' } },
  { kind: 'sink', id: 'py-ldap-search-s', language: 'py', framework: 'python-ldap', match: { type: 'call', callee: 'search_s' }, argIndex: 2,
    vuln: { name: 'LDAP Injection (python-ldap search_s)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP filter metacharacters (ldap.filter.escape_filter_chars) before building the filter string.' } },
  { kind: 'sink', id: 'rb-net-ldap-search', language: 'rb', framework: 'net-ldap', match: { type: 'call', callee: 'search', receiver: 'conn' }, argIndex: 'all',
    vuln: { name: 'LDAP Injection (net/ldap Connection#search)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP filter metacharacters before building the filter string.' } },
  { kind: 'sink', id: 'php-ldap-search', language: 'php', framework: 'stdlib', match: { type: 'call', callee: 'ldap_search' }, argIndex: 2,
    vuln: { name: 'LDAP Injection (ldap_search)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP filter metacharacters with ldap_escape($value, "", LDAP_ESCAPE_FILTER) before building the filter string.' } },
  // NewSearchRequest's filter is a fixed but unusual argument position
  // (7th positional); 'all' is used instead of pinning an index — this
  // stdlib call has no other plausible non-LDAP use, so the recall
  // gained by not depending on exact positional counting outweighs the
  // (near-zero) added imprecision.
  { kind: 'sink', id: 'go-ldap-newsearchrequest', language: 'go', framework: 'go-ldap', match: { type: 'call', callee: 'NewSearchRequest' }, argIndex: 'all',
    vuln: { name: 'LDAP Injection (go-ldap NewSearchRequest)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP filter metacharacters before building the filter string.' } },
  // `Pattern.compile(regex)` shares the callee name with XPath's `compile(expr)`; a regex is not an XPath
  // expression (its own ReDoS sink lives in catalog-framework-models.js), so the Pattern receiver is excluded.
  { kind: 'sink', id: 'java-xpath-compile', language: 'java', framework: 'xpath', match: { type: 'call', callee: 'compile', receiverExclude: '^Pattern$' }, argIndex: 0,
    vuln: { name: 'XPath Injection (XPath.compile)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Use XPathVariableResolver or setXPathVariableResolver; never concat user input into the expression.' } },
  // Taint-recall PRD (80%) Tier 1: XPath.evaluate() called directly (no
  // .compile() call site to catch it via the entry above) — javax.xml.xpath's
  // other common idiom. Receiver-scoped: "evaluate" is generic elsewhere.
  //
  // SARD_80_F1 W4.J32 — `xPath` (camelCase, matching the `XPath` type name
  // exactly as `javax.xml.xpath.XPath`'s own Javadoc examples and the real
  // public Juliet mirror's own CWE-643 files spell it — confirmed directly
  // against `CWE643_Xpath_Injection__database_54e.java`'s
  // `XPath xPath = XPathFactory.newInstance().newXPath();`) NEVER matched
  // this entry: `_receiverAllowed` builds its regex with `new RegExp(pat)`,
  // no `i` flag, so the case-sensitive `^(?:xp|xpath|expr)$` only ever
  // matched the all-lowercase `xpath` or the short `xp`/`expr` — not the
  // idiomatic camelCase form. This meant `IR-TAINT` could never fire on
  // this sink for ANY Java file using ordinary naming conventions, in a
  // single file or across any number of files — CWE-643's real corpus
  // recall gap traced to cross-file/multi-hop chains (5 separate classes,
  // confirmed via public-mirror `_54a`..`_54e`) was actually just the
  // visible SYMPTOM: the structural/regex detectors that fired instead are
  // inherently single-file, so once IR-TAINT (the only interprocedural
  // mechanism) couldn't match this sink at all, every cross-file variant
  // was invisible by construction. Verified directly: a same-file `xPath`
  // repro fired ZERO `IR-TAINT` findings before this fix (structural/regex
  // detectors covered it instead) and fired correctly after. `xp`/`xpath`/
  // `expr` remain matched unchanged (existing `test/java-taint-flow.test.js`
  // coverage for the `xp` short form is unaffected — purely additive).
  { kind: 'sink', id: 'java-xpath-evaluate', language: 'java', framework: 'xpath', match: { type: 'call', callee: 'evaluate', receiver: '^(?:xp|xpath|xPath|expr)$' }, argIndex: 0,
    vuln: { name: 'XPath Injection (XPath.evaluate)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Use XPathVariableResolver or setXPathVariableResolver; never concat user input into the expression.' } },
  { kind: 'sink', id: 'cs-xml-selectnodes', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'SelectNodes' }, argIndex: 0,
    vuln: { name: 'XPath Injection (XmlDocument.SelectNodes)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Use XPathExpression with bound variables (SetContext/AddVariable); never concat user input into the expression string.' } },
  { kind: 'sink', id: 'kt-xpath-compile', language: 'kt', framework: 'xpath', match: { type: 'call', callee: 'compile', receiverExclude: '^Pattern$' }, argIndex: 0,
    vuln: { name: 'XPath Injection (XPath.compile)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Use XPathVariableResolver; never concat user input into the expression.' } },
  // Taint-recall PRD (80%): the idiomatic real-world shape is chained —
  // `xp.compile(taintedExpr).evaluate(doc, NODESET)`. Once the parser's
  // chained-call fix correctly joins this into one call node, bare-name
  // matching only ever sees the TERMINAL segment ("evaluate") — "compile"
  // above is now a middle segment and can never match on its own for this
  // shape. argIndex 'all' since the tainted value's position among the
  // combined args depends on how many args the outer call itself has.
  { kind: 'sink', id: 'kt-xpath-evaluate', language: 'kt', framework: 'xpath', match: { type: 'call', callee: 'evaluate', receiver: '^(?:xp|xpath|expr)$' }, argIndex: 'all',
    vuln: { name: 'XPath Injection (XPath.compile().evaluate())', severity: 'high', cwe: 'CWE-643',
            remediation: 'Use XPathVariableResolver; never concat user input into the expression.' } },
  { kind: 'sink', id: 'py-lxml-xpath', language: 'py', framework: 'lxml', match: { type: 'call', callee: 'xpath' }, argIndex: 0,
    vuln: { name: 'XPath Injection (lxml .xpath())', severity: 'high', cwe: 'CWE-643',
            remediation: 'Pass variables via the lxml `xpath(expr, var=value)` binding mechanism; never concat user input into the expression string.' } },
  { kind: 'sink', id: 'rb-nokogiri-xpath', language: 'rb', framework: 'nokogiri', match: { type: 'call', callee: 'xpath' }, argIndex: 0,
    vuln: { name: 'XPath Injection (Nokogiri .xpath())', severity: 'high', cwe: 'CWE-643',
            remediation: 'Never interpolate user input into the expression string; validate/allow-list the queried attribute value instead.' } },
  { kind: 'sink', id: 'js-xpath-select', language: 'js', framework: 'xpath', match: { type: 'call', callee: 'select', receiver: 'xpath' }, argIndex: 0,
    vuln: { name: 'XPath Injection (xpath.select())', severity: 'high', cwe: 'CWE-643',
            remediation: 'Never concat user input into the expression string; validate/allow-list the queried value instead.' } },
  // Receiver-scoped: DOMXPath's own `query()` collides on bare name with
  // php-pdo-query's SQL sink below (also unscoped `callee: 'query'`) — a
  // pre-existing precision gap in that entry, not fixed here, but this
  // entry's own receiver constraint keeps IT from firing on unrelated
  // PDO/mysqli query() calls.
  { kind: 'sink', id: 'php-domxpath-query', language: 'php', framework: 'stdlib', match: { type: 'call', callee: 'query', receiver: '(?:xp|xpath|dom)' }, argIndex: 0,
    vuln: { name: 'XPath Injection (DOMXPath::query)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Never concat user input into the expression string; validate/allow-list the queried attribute value instead.' } },
  // SimpleXMLElement::xpath() — PHP's OTHER, more commonly used XPath query
  // API (distinct from DOMXPath::query above), called on a SimpleXMLElement
  // object which can be named anything (`$xml->xpath($query)` — no `xp`/
  // `xpath`/`dom`-shaped receiver name to key off, unlike DOMXPath's own
  // idiomatic naming). No `match.receiver` set deliberately: `xpath` is a
  // specific enough bare method name that gating on receiver naming would
  // only lose recall, not gain precision. Tagged CWE-91 (not CWE-643) to
  // match this specific API/CWE pairing as filed by NIST SARD's own PHP
  // Vulnerability Test Suite (Stivalet & Delaitre) — confirmed from that
  // suite's PUBLIC generator source (github.com/stivalet/
  // php-vuln-test-suite-generator, execQuery_XPath.txt: `$xml =
  // simplexml_load_file(...); $res=$xml->xpath($query);`), not from reading
  // this project's own ingested/scored corpus copy.
  { kind: 'sink', id: 'php-simplexml-xpath', language: 'php', framework: 'stdlib', match: { type: 'call', callee: 'xpath' }, argIndex: 0,
    vuln: { name: 'XPath Injection (SimpleXMLElement::xpath)', severity: 'high', cwe: 'CWE-91',
            remediation: 'Never concat user input into the expression string; validate/allow-list the queried attribute value instead.' } },
  { kind: 'sink', id: 'go-htmlquery-find', language: 'go', framework: 'htmlquery', match: { type: 'call', callee: 'Find', receiver: 'htmlquery' }, argIndex: 1,
    vuln: { name: 'XPath Injection (htmlquery.Find)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Never concat user input into the expression string; validate/allow-list the queried attribute value instead.' } },

  // ─── SINKS (regex DoS / ReDoS) ────────────────────────────────────────────
  { kind: 'sink', id: 'js-RegExp-new', language: 'js', framework: 'core', match: { type: 'call', callee: 'RegExp', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'ReDoS via user-controlled RegExp', severity: 'medium', cwe: 'CWE-1333',
            remediation: 'Treat user-supplied patterns as untrusted: limit length, reject nested quantifiers, time-bound the match with a watchdog. Better: don\'t accept regex from users at all.' } },

  // ─── SINKS (redirect) ─────────────────────────────────────────────────────
  // `argNotCallee`: a URL the framework builds from a route name (`url_for`, Django `reverse`, flask-login's `get_login_url` and `login_url`, a model's
  // `get_absolute_url`) places the input in the query string or a path segment of this application's own URL; it is not a redirect target.
  { kind: 'sink', id: 'py-redirect',   language: 'py', framework: 'flask',  match: { type: 'call', callee: 'redirect' }, argIndex: 0,
    argNotCallee: ['url_for', 'reverse', 'reverse_lazy', 'get_login_url', 'login_url', 'get_absolute_url'],
    vuln: { name: 'Open Redirect (flask.redirect)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Validate the target URL against an allow-list of internal paths.' } },
  { kind: 'sink', id: 'java-sendRedirect', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'sendRedirect' }, argIndex: 0,
    vuln: { name: 'Open Redirect (response.sendRedirect)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Validate the target URL against an allow-list.' } },

  // ─── SINKS (XXE) ──────────────────────────────────────────────────────────
  { kind: 'sink', id: 'java-DocumentBuilder-parse', language: 'java', framework: 'jaxp', match: { type: 'call', callee: 'parse' }, argIndex: 'all',
    vuln: { name: 'XXE (DocumentBuilder.parse)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Disable DTDs: dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true).' } },
  // Scoped to the XML parser modules: `sqlparse.parse`, `dateparser.parse`, a project's own `parser.parse` share the name (bench/dag/dev-realcode, python set).
  { kind: 'sink', id: 'py-etree-parse', language: 'py', framework: 'lxml', match: { type: 'call', callee: 'parse', receiver: '^(?:etree|ET|ElementTree|lxml|minidom|sax|xml|objectify|html|expat|pulldom|xmltodict|defusedxml|cElementTree)$' }, argIndex: 0,
    vuln: { name: 'XXE (lxml.etree.parse)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Use defusedxml.ElementTree or pass resolve_entities=False.' } },
  { kind: 'sink', id: 'kt-documentbuilder-parse', language: 'kt', framework: 'jaxp', match: { type: 'call', callee: 'parse' }, argIndex: 'all',
    vuln: { name: 'XXE (DocumentBuilder.parse)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Disable DTDs: setFeature("http://apache.org/xml/features/disallow-doctype-decl", true).' } },
  { kind: 'sink', id: 'js-libxml-parsexmlstring', language: 'js', framework: 'libxmljs', match: { type: 'call', callee: 'parseXmlString' }, argIndex: 0,
    vuln: { name: 'XXE (libxmljs parseXmlString)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Do not pass { noent: true, dtdload: true } for untrusted XML — omit both options.' } },
  { kind: 'sink', id: 'rb-nokogiri-xml', language: 'rb', framework: 'nokogiri', match: { type: 'call', callee: 'XML', receiver: 'Nokogiri' }, argIndex: 0,
    vuln: { name: 'XXE (Nokogiri::XML with dtdload/noent enabled)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Do not enable config.dtdload/config.noent for untrusted XML — Nokogiri is safe by default.' } },
  // `response.headers["X-Trace"] = tainted` — parser-rb.js now lowers a
  // subscript-assignment on a member chain as a synthetic
  // `<receiver>.[]=(key, value)` call, mirroring parser-py.helper.py's
  // __setitem__ synthesis (Taint-recall PRD 80%). argIndex 1 is the value.
  { kind: 'sink', id: 'rb-response-setitem', language: 'rb', framework: 'rails', match: { type: 'call', callee: '[]=', receiver: '^(?:response|resp|headers)$' }, argIndex: 1,
    vuln: { name: 'HTTP Response Splitting / CRLF Injection (response header set from tainted value)', severity: 'high', cwe: 'CWE-113',
            remediation: 'Strip/validate CR/LF from any user-controlled value before using it as a header. Prefer an allow-listed set of header values.' } },
  { kind: 'sink', id: 'php-domdocument-loadxml', language: 'php', framework: 'stdlib', match: { type: 'call', callee: 'loadXML' }, argIndex: 0,
    vuln: { name: 'XXE (DOMDocument::loadXML with LIBXML_NOENT)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Do not pass LIBXML_NOENT for untrusted XML, and set libxml_disable_entity_loader(true) (PHP < 8) / avoid external entity loading.' } },
  // The dangerous construction is `xml.NewDecoder(r)` itself — d.Strict=false
  // is a config statement with no separate call to hang a sink on, and
  // d.Decode(&v) has no tainted ARGUMENT (the taint is in the receiver `d`,
  // established at construction time). Matching the constructor call with
  // the tainted reader argument gives a real, if slightly earlier, signal.
  { kind: 'sink', id: 'go-xml-newdecoder', language: 'go', framework: 'stdlib', match: { type: 'call', callee: 'NewDecoder', receiver: 'xml' }, argIndex: 0,
    vuln: { name: 'XXE (encoding/xml.NewDecoder on untrusted input)', severity: 'high', cwe: 'CWE-611',
            remediation: 'encoding/xml does not expand external entities by default — audit for Strict=false or a custom Entity map before treating this as safe; prefer a hardened parser for untrusted XML.' } },

  // ─── SINKS (NoSQL) ────────────────────────────────────────────────────────
  // The `$where` operator inside a query document runs server-side JavaScript; the filter object itself is a parameterised query
  // (`argKey`: only a tainted `$where` value fires, `find({ name: s })` does not).
  ...['find', 'findOne', 'countDocuments', 'updateMany', 'deleteMany', 'findOneAndUpdate'].map((m) => ({
    kind: 'sink', id: `js-mongo-${m.toLowerCase()}-where-key`, language: 'js', framework: 'mongo', match: { type: 'call', callee: m }, argIndex: 0, argKey: '$where', skipSkeleton: true,
    vuln: { name: `NoSQL Injection (${m} with $where)`, severity: 'critical', cwe: 'CWE-943',
            remediation: 'Never build a $where string from user input; express the condition with query operators.' } })),
  // TypeORM's query builder takes SQL fragments as strings: a concatenated condition or sort expression is injected as written.
  // Scoped to a chain that starts at createQueryBuilder(); a bare .where(...) on anything else (knex, Sequelize objects) is not this sink.
  ...['where', 'andWhere', 'orWhere', 'having', 'orderBy'].map((m) => ({
    kind: 'sink', id: `js-typeorm-qb-${m.toLowerCase()}`, language: 'js', framework: 'typeorm', match: { type: 'call', callee: m, receiver: '^createQueryBuilder$' }, argIndex: 0, skipSkeleton: true,
    vuln: { name: `SQL Injection (TypeORM QueryBuilder.${m})`, severity: 'critical', cwe: 'CWE-89',
            remediation: 'Write the condition with named parameters: .where("t.n = :n", { n }); never concatenate a value into the fragment.' } })),
  { kind: 'sink', id: 'js-mongo-where', language: 'js', framework: 'mongo', match: { type: 'call', callee: '$where' }, argIndex: 0,
    vuln: { name: 'NoSQL Injection ($where)', severity: 'critical', cwe: 'CWE-943',
            remediation: 'Never build a $where string from user input — it runs server-side JavaScript.' } },

  // ─── SANITIZERS (Python) ──────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'py-bleach-clean',     language: 'py', match: { type: 'call', callee: 'clean' },     effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'py-html-escape',      language: 'py', match: { type: 'call', callee: 'escape' },    effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'py-markupsafe-escape',language: 'py', match: { type: 'call', callee: 'Markup' },    effect: 'strip', appliesTo: ['xss'] },
  // Django's `format_html(fmt, *args)`, `format_html_join` and `conditional_escape` escape every value they place in the markup.
  { kind: 'sanitizer', id: 'py-django-format-html', language: 'py', match: { type: 'call', callee: 'format_html' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'py-django-format-html-join', language: 'py', match: { type: 'call', callee: 'format_html_join' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'py-django-conditional-escape', language: 'py', match: { type: 'call', callee: 'conditional_escape' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'py-shlex-quote',      language: 'py', match: { type: 'call', callee: 'quote' },     effect: 'strip', appliesTo: ['cmd'] },
  { kind: 'sanitizer', id: 'py-int',              language: 'py', match: { type: 'call', callee: 'int' },       effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'py-float',            language: 'py', match: { type: 'call', callee: 'float' },     effect: 'strip', appliesTo: ['*'] },

  // ─── SANITIZERS (Java) ────────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'java-esapi-encoder-htmlEncode',  language: 'java', match: { type: 'call', callee: 'encodeForHTML' },        effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'java-esapi-encoder-sqlEncode',   language: 'java', match: { type: 'call', callee: 'encodeForSQL' },         effect: 'strip', appliesTo: ['sql'] },
  { kind: 'sanitizer', id: 'java-esapi-encoder-ldapEncode',  language: 'java', match: { type: 'call', callee: 'encodeForLDAP' },        effect: 'strip', appliesTo: ['ldap'] },
  { kind: 'sanitizer', id: 'java-esapi-encoder-xpathEncode', language: 'java', match: { type: 'call', callee: 'encodeForXPath' },       effect: 'strip', appliesTo: ['xpath'] },
  { kind: 'sanitizer', id: 'java-stringutils-escapeHtml',    language: 'java', match: { type: 'call', callee: 'escapeHtml4' },          effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'java-stringutils-escapeXml',     language: 'java', match: { type: 'call', callee: 'escapeXml' },            effect: 'strip', appliesTo: ['xml','xss'] },
  { kind: 'sanitizer', id: 'java-html-utils',                language: 'java', match: { type: 'call', callee: 'htmlEscape' },           effect: 'strip', appliesTo: ['xss'] },
  // Taint-recall PRD (80%): Kotlin/JVM interop means Spring's
  // HtmlUtils.htmlEscape is equally valid, idiomatic Kotlin code — the
  // java-html-utils entry above is language-scoped to 'java' and
  // `_languageAllowed` rejects it for a .kt file. Found via a Kotlin XSS
  // corpus fixture's post/ (safe) variant firing a spurious finding once
  // the sink itself + a subscript-access parser gap were both fixed —
  // without this entry, the sanitized value still reads as unsanitized.
  { kind: 'sanitizer', id: 'kt-html-utils',                  language: 'kt',   match: { type: 'call', callee: 'htmlEscape' },           effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'java-integer-parseInt',          language: 'java', match: { type: 'call', callee: 'parseInt' },             effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'java-long-parseLong',            language: 'java', match: { type: 'call', callee: 'parseLong' },            effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'java-uuid-fromString',           language: 'java', match: { type: 'call', callee: 'fromString' },           effect: 'strip', appliesTo: ['*'] },

  // ─── SANITIZERS (PHP) ─────────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'php-htmlspecialchars', language: 'php', match: { type: 'call', callee: 'htmlspecialchars' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'php-htmlentities',     language: 'php', match: { type: 'call', callee: 'htmlentities' },     effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'php-escapeshellarg',   language: 'php', match: { type: 'call', callee: 'escapeshellarg' },   effect: 'strip', appliesTo: ['cmd'] },
  { kind: 'sanitizer', id: 'php-escapeshellcmd',   language: 'php', match: { type: 'call', callee: 'escapeshellcmd' },   effect: 'strip', appliesTo: ['cmd'] },
  // SARD PHP corpus, sanitizer-semantics precision pass. `effect: 'coerce'`
  // (distinct from `effect: 'strip'`) marks a value that becomes a genuinely
  // non-string type — an int/float can never carry a SQL/XSS/command-
  // injection payload regardless of family, which is why `appliesTo: ['*']`
  // is honest here in a way it is NOT for `htmlspecialchars`/
  // `escapeshellarg` above (those only neutralize ONE family's
  // metacharacters, appliesTo is scoped accordingly). `effect: 'coerce'`
  // pairs with dataflow/engine.js's `_isCoercionCall`, which actually KILLS
  // taint (not just demotes) for a universal-appliesTo sanitizer match.
  { kind: 'sanitizer', id: 'php-intval',   language: 'php', match: { type: 'call', callee: 'intval' },   effect: 'coerce', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'php-floatval', language: 'php', match: { type: 'call', callee: 'floatval' }, effect: 'coerce', appliesTo: ['*'] },
  // filter_var($x, FILTER_VALIDATE_INT|FLOAT) genuinely coerces (returns the
  // typed value or `false`) — a real sanitizer. Every OTHER filter_var call
  // shape (no filter arg at all, defaulting to FILTER_DEFAULT which does
  // nothing; FILTER_SANITIZE_* filters, which strip characters but do not
  // guarantee the family-relevant metacharacter is gone; FILTER_VALIDATE_*
  // for anything other than INT/FLOAT) is NOT a sanitizer for any family
  // this catalog scores, and the corpus's own PHP `good` cases were found
  // (this session) to use `filter_var` with `FILTER_VALIDATE_INT`/`FLOAT`
  // specifically for its 288/288 genuinely-safe cases — a single blanket
  // `appliesTo: ['*']` entry (the previous version of this catalog) would
  // have silently marked EVERY filter_var call safe regardless of which
  // filter was actually passed, which is backwards for FILTER_SANITIZE_*
  // and simply wrong for the no-filter-arg default. `requireLiteralArg`
  // scopes the match to the two filters that are actually type coercions;
  // dataflow/engine.js's `_isCoercionCall` consults this same
  // `match.requireLiteralArg` gate (shared with the sink-side check via
  // `_literalArgSatisfied`), so a bare/wrong-filter `filter_var` call
  // correctly does not qualify as a coercion.
  { kind: 'sanitizer', id: 'php-filter-var-int',   language: 'php',
    match: { type: 'call', callee: 'filter_var', requireLiteralArg: { index: 1, pattern: '^FILTER_VALIDATE_INT$' } },
    effect: 'coerce', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'php-filter-var-float', language: 'php',
    match: { type: 'call', callee: 'filter_var', requireLiteralArg: { index: 1, pattern: '^FILTER_VALIDATE_FLOAT$' } },
    effect: 'coerce', appliesTo: ['*'] },
  // settype($x, "integer"|"int"|"float"|"double") mutates $x in place to a
  // non-string type — same coercion argument as intval/floatval above, but
  // only when the TYPE argument is actually numeric (settype($x, "string")
  // or ("array") is the opposite of a sanitizer).
  { kind: 'sanitizer', id: 'php-settype-numeric', language: 'php',
    match: { type: 'call', callee: 'settype', requireLiteralArg: { index: 1, pattern: '^"(?:int|integer|float|double)"$' } },
    effect: 'coerce', appliesTo: ['*'] },
  // Escaping functions, family-scoped and NOT universal: each only
  // neutralizes ITS OWN sink's metacharacter grammar. mysql(i)_real_escape_string
  // and pg_escape_string escape SQL string-literal delimiters specifically —
  // they do nothing for command/LDAP/XSS injection, and (a real, disclosed
  // limitation, not fixed here) they are only actually safe when the escaped
  // value is placed INSIDE a quoted SQL string literal, which this catalog
  // has no mechanism to verify.
  { kind: 'sanitizer', id: 'php-mysqli-real-escape-string', language: 'php', match: { type: 'call', callee: 'real_escape_string' }, effect: 'strip', appliesTo: ['sql'] },
  { kind: 'sanitizer', id: 'php-mysql-real-escape-string',  language: 'php', match: { type: 'call', callee: 'mysql_real_escape_string' }, effect: 'strip', appliesTo: ['sql'] },
  { kind: 'sanitizer', id: 'php-pg-escape-string',          language: 'php', match: { type: 'call', callee: 'pg_escape_string' }, effect: 'strip', appliesTo: ['sql'] },
  { kind: 'sanitizer', id: 'php-addslashes',                language: 'php', match: { type: 'call', callee: 'addslashes' }, effect: 'strip', appliesTo: ['sql'] },
  { kind: 'sanitizer', id: 'php-ldap-escape',                language: 'php', match: { type: 'call', callee: 'ldap_escape' }, effect: 'strip', appliesTo: ['ldap'] },

  // ─── SANITIZERS (Ruby) ────────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'rb-rails-html-escape', language: 'rb', match: { type: 'call', callee: 'h' },          effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'rb-erb-util-html',     language: 'rb', match: { type: 'call', callee: 'html_escape' },effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'rb-shellwords-escape', language: 'rb', match: { type: 'call', callee: 'shellescape' },effect: 'strip', appliesTo: ['cmd'] },
  { kind: 'sanitizer', id: 'rb-cgi-escape',        language: 'rb', match: { type: 'call', callee: 'escape' },     effect: 'strip', appliesTo: ['xss','url'] },

  // ─── SANITIZERS (Go) ──────────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'go-html-escape',  language: 'go', match: { type: 'call', callee: 'EscapeString' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'go-strconv-atoi', language: 'go', match: { type: 'call', callee: 'Atoi' },         effect: 'strip', appliesTo: ['*'] },

  // ─── SOURCES (Python) ──────────────────────────────────────────────────────
  // Flask request object — request is module-imported, properties are sources.
  { kind: 'source', id: 'py-flask-form',     language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'form'   }, label: 'flask.request.form',   provenance: 'http-body' },
  { kind: 'source', id: 'py-flask-args',     language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'args'   }, label: 'flask.request.args',   provenance: 'url-param' },
  { kind: 'source', id: 'py-flask-json',     language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'json'   }, label: 'flask.request.json',   provenance: 'http-body' },
  { kind: 'source', id: 'py-flask-values',   language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'values' }, label: 'flask.request.values', provenance: 'http-body' },
  { kind: 'source', id: 'py-flask-cookies',  language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'cookies'}, label: 'flask.request.cookies',provenance: 'cookie' },
  { kind: 'source', id: 'py-flask-headers',  language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'headers'}, label: 'flask.request.headers',provenance: 'header' },
  { kind: 'source', id: 'py-flask-data',     language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'data'   }, label: 'flask.request.data',   provenance: 'http-body' },
  { kind: 'source', id: 'py-flask-files',    language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'files'  }, label: 'flask.request.files',  provenance: 'http-body' },
  { kind: 'source', id: 'py-flask-stream',   language: 'py', framework: 'flask', match: { type: 'member', object: 'request', prop: 'stream' }, label: 'flask.request.stream', provenance: 'http-body' },
  // Django request object.
  { kind: 'source', id: 'py-django-post',    language: 'py', framework: 'django', match: { type: 'member', object: 'request', prop: 'POST'    }, label: 'django.request.POST',    provenance: 'http-body' },
  { kind: 'source', id: 'py-django-get',     language: 'py', framework: 'django', match: { type: 'member', object: 'request', prop: 'GET'     }, label: 'django.request.GET',     provenance: 'url-param' },
  { kind: 'source', id: 'py-django-body',    language: 'py', framework: 'django', match: { type: 'member', object: 'request', prop: 'body'    }, label: 'django.request.body',    provenance: 'http-body' },
  { kind: 'source', id: 'py-django-meta',    language: 'py', framework: 'django', match: { type: 'member', object: 'request', prop: 'META'    }, label: 'django.request.META',    provenance: 'header' },
  { kind: 'source', id: 'py-django-files',   language: 'py', framework: 'django', match: { type: 'member', object: 'request', prop: 'FILES'   }, label: 'django.request.FILES',   provenance: 'http-body' },
  { kind: 'source', id: 'py-django-headers', language: 'py', framework: 'django', match: { type: 'member', object: 'request', prop: 'headers' }, label: 'django.request.headers', provenance: 'header' },
  { kind: 'source', id: 'py-django-cookies', language: 'py', framework: 'django', match: { type: 'member', object: 'request', prop: 'COOKIES' }, label: 'django.request.COOKIES', provenance: 'cookie' },
  // FastAPI / Starlette — Request object.
  { kind: 'source', id: 'py-fastapi-query',     language: 'py', framework: 'fastapi', match: { type: 'member', object: 'request', prop: 'query_params'  }, label: 'fastapi.request.query_params',  provenance: 'url-param' },
  { kind: 'source', id: 'py-fastapi-path',      language: 'py', framework: 'fastapi', match: { type: 'member', object: 'request', prop: 'path_params'   }, label: 'fastapi.request.path_params',   provenance: 'path-param' },
  { kind: 'source', id: 'py-fastapi-headers',   language: 'py', framework: 'fastapi', match: { type: 'member', object: 'request', prop: 'headers'       }, label: 'fastapi.request.headers',       provenance: 'header' },
  { kind: 'source', id: 'py-fastapi-cookies',   language: 'py', framework: 'fastapi', match: { type: 'member', object: 'request', prop: 'cookies'       }, label: 'fastapi.request.cookies',       provenance: 'cookie' },
  // Tornado RequestHandler.
  { kind: 'source', id: 'py-tornado-get-arg',   language: 'py', framework: 'tornado', match: { type: 'call', callee: 'get_argument'      }, argIndex: 0, label: 'tornado.get_argument', provenance: 'http-body' },
  { kind: 'source', id: 'py-tornado-get-args',  language: 'py', framework: 'tornado', match: { type: 'call', callee: 'get_arguments'     }, argIndex: 0, label: 'tornado.get_arguments', provenance: 'http-body' },
  { kind: 'source', id: 'py-tornado-get-body',  language: 'py', framework: 'tornado', match: { type: 'call', callee: 'get_body_argument' }, argIndex: 0, label: 'tornado.get_body_argument', provenance: 'http-body' },
  // Starlette / Litestar — async ASGI sources.
  { kind: 'source', id: 'py-starlette-json',   language: 'py', framework: 'starlette', match: { type: 'call', callee: 'json' },         label: 'request.json() (Starlette)', provenance: 'http-body' },
  { kind: 'source', id: 'py-starlette-form',   language: 'py', framework: 'starlette', match: { type: 'call', callee: 'form' },         label: 'request.form() (Starlette)', provenance: 'http-body' },
  { kind: 'source', id: 'py-starlette-body',   language: 'py', framework: 'starlette', match: { type: 'call', callee: 'body' },         label: 'request.body() (Starlette)', provenance: 'http-body' },
  { kind: 'source', id: 'py-starlette-qparams',language: 'py', framework: 'starlette', match: { type: 'member', object: 'request', prop: 'query_params' }, label: 'request.query_params (Starlette)', provenance: 'url-param' },
  { kind: 'source', id: 'py-starlette-path',   language: 'py', framework: 'starlette', match: { type: 'member', object: 'request', prop: 'path_params' },  label: 'request.path_params (Starlette)', provenance: 'path-param' },
  { kind: 'source', id: 'py-litestar-data',    language: 'py', framework: 'litestar',  match: { type: 'call', callee: 'data' },         label: 'request.data() (Litestar)', provenance: 'http-body' },
  // Sanic — async Python web.
  { kind: 'source', id: 'py-sanic-args',       language: 'py', framework: 'sanic',     match: { type: 'member', object: 'request', prop: 'args' },  label: 'request.args (Sanic)', provenance: 'url-param' },
  { kind: 'source', id: 'py-sanic-form',       language: 'py', framework: 'sanic',     match: { type: 'member', object: 'request', prop: 'form' },  label: 'request.form (Sanic)', provenance: 'http-body' },
  { kind: 'source', id: 'py-sanic-json',       language: 'py', framework: 'sanic',     match: { type: 'member', object: 'request', prop: 'json' },  label: 'request.json (Sanic)', provenance: 'http-body' },
  { kind: 'source', id: 'py-sanic-body',       language: 'py', framework: 'sanic',     match: { type: 'member', object: 'request', prop: 'body' },  label: 'request.body (Sanic)', provenance: 'http-body' },
  // sys.argv — CLI input source. (os.environ already declared above.)
  { kind: 'source', id: 'py-sys-argv',      language: 'py', framework: 'std', match: { type: 'member', object: 'sys', prop: 'argv'   }, label: 'sys.argv', provenance: 'cli' },
  // argparse (PRD T3.1). sys.argv was cataloged but is rarely read directly —
  // `args = parser.parse_args()` then `args.<flag>` is the idiomatic CLI entry
  // point. Tainting the call's RETURN lets the existing access-path lattice
  // carry it to every attribute without enumerating flag names.
  //
  // This was implemented, withheld for one commit, and enabled only once its
  // prerequisite landed: py-subprocess-* now carry
  // `requireKeyword: {name:'shell'}`, so an argv-array call can no longer be
  // reported as command injection. Before that, turning this source on
  // surfaced 15 findings across 9 of this repository's own hand-reviewed
  // scripts, every inspected one an argv-array call mislabelled "shell=True".
  { kind: 'source', id: 'py-argparse-parse-args',       language: 'py', framework: 'argparse', match: { type: 'call', callee: 'parse_args' },       label: 'argparse parse_args()', provenance: 'cli' },
  { kind: 'source', id: 'py-argparse-parse-known-args', language: 'py', framework: 'argparse', match: { type: 'call', callee: 'parse_known_args' }, label: 'argparse parse_known_args()', provenance: 'cli' },
  // File reads.
  { kind: 'source', id: 'py-open-read',     language: 'py', framework: 'std', match: { type: 'call', callee: 'open' }, argIndex: 0, label: 'open()', provenance: 'file-read' },
  // input() already declared above as a stdlib source (line ~120).

  // ─── SINKS (Python) ────────────────────────────────────────────────────────
  // SQL.
  { kind: 'sink', id: 'py-cursor-execute-v2', language: 'py', framework: 'db', match: { type: 'call', callee: 'execute' },     argIndex: 0, argNotCallee: ['select', 'delete', 'update', 'insert', 'exists', 'union', 'union_all', 'case', 'and_', 'or_', 'not_', 'literal', 'bindparam', 'values', 'join', 'outerjoin', 'alias', 'lambda_stmt', 'Select', 'Delete', 'Update', 'Insert'],
    vuln: { name: 'SQL Injection (cursor.execute)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries: cursor.execute("SELECT * FROM t WHERE id = %s", (id,)). Never %-format or f-string the SQL with untrusted input.' } },
  { kind: 'sink', id: 'py-cursor-executemany-v2', language: 'py', framework: 'db', match: { type: 'call', callee: 'executemany' }, argIndex: 0, argNotCallee: ['select', 'delete', 'update', 'insert', 'exists', 'union', 'union_all', 'case', 'and_', 'or_', 'not_', 'literal', 'bindparam', 'values', 'join', 'outerjoin', 'alias', 'lambda_stmt', 'Select', 'Delete', 'Update', 'Insert'],
    vuln: { name: 'SQL Injection (executemany)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized queries with executemany; never concatenate user input.' } },
  { kind: 'sink', id: 'py-sqlalchemy-text', language: 'py', framework: 'sqlalchemy', match: { type: 'call', callee: 'text' }, argIndex: 0,
    vuln: { name: 'SQL Injection (sqlalchemy.text)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'sqlalchemy.text() does not parameterize. Use bindparam() or Core expressions for any untrusted input.' } },
  // asyncio's shell runner takes one command string, as subprocess.run(shell=True) does; the exec form takes an argument list.
  { kind: 'sink', id: 'py-asyncio-subprocess-shell', language: 'py', framework: 'asyncio', match: { type: 'call', callee: 'create_subprocess_shell' }, argIndex: 0,
    vuln: { name: 'Command Injection (asyncio.create_subprocess_shell)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use asyncio.create_subprocess_exec with an argument list; never build a shell command string from input.' } },
  // A template compiled from request text (jinja2.Template, django.template.Template): the text is code. string.Template substitutes
  // placeholders only and is excluded by receiver; a bare `Template(x)` with no receiver is the ordinary `from jinja2 import Template` form.
  { kind: 'sink', id: 'py-template-source', language: 'py', framework: 'jinja2', match: { type: 'call', callee: 'Template', receiverExclude: '^string$' }, argIndex: 0,
    vuln: { name: 'Server-Side Template Injection (Template(source))', severity: 'critical', cwe: 'CWE-1336',
            remediation: 'Load templates from files and pass request values as context variables; never compile request text as a template.' } },
  { kind: 'sink', id: 'py-django-raw', language: 'py', framework: 'django', match: { type: 'call', callee: 'raw' }, argIndex: 0,
    vuln: { name: 'SQL Injection (Model.objects.raw)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use Django ORM Q-objects or parameterized raw(): Model.objects.raw("SELECT ... %s", [val]).' } },
  // Command execution.
  { kind: 'sink', id: 'py-os-system-v2',     language: 'py', framework: 'std', match: { type: 'call', callee: 'system', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'Command Injection (os.system)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Replace os.system with subprocess.run([...]) using an argv array; never feed untrusted strings to a shell.' } },
  { kind: 'sink', id: 'py-os-popen',      language: 'py', framework: 'std', match: { type: 'call', callee: 'popen'      }, argIndex: 0,
    vuln: { name: 'Command Injection (os.popen)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'os.popen is a shell wrapper; use subprocess.run with argv array.' } },
  { kind: 'sink', id: 'py-subprocess-call', language: 'py', framework: 'std', match: { type: 'call', callee: 'call', requireKeyword: { name: 'shell', pattern: '^(?:true|True|1)$' } }, argIndex: 0,
    vuln: { name: 'Command Injection (subprocess.call)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Pass argv as a list and ensure shell=False (the default). If shell=True is required, escape with shlex.quote.' } },
  { kind: 'sink', id: 'py-subprocess-run-v2', language: 'py', framework: 'std', match: { type: 'call', callee: 'run', requireKeyword: { name: 'shell', pattern: '^(?:true|True|1)$' } }, argIndex: 0,
    vuln: { name: 'Command Injection (subprocess.run with shell=True)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Pass argv as a list and ensure shell=False.' } },
  { kind: 'sink', id: 'py-subprocess-Popen', language: 'py', framework: 'std', match: { type: 'call', callee: 'Popen', requireKeyword: { name: 'shell', pattern: '^(?:true|True|1)$' } }, argIndex: 0,
    vuln: { name: 'Command Injection (subprocess.Popen)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Pass argv as a list and shell=False.' } },
  { kind: 'sink', id: 'py-commands-getoutput', language: 'py', framework: 'std', match: { type: 'call', callee: 'getoutput' }, argIndex: 0,
    vuln: { name: 'Command Injection (commands.getoutput)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'commands module is deprecated and shell-based; switch to subprocess with argv.' } },
  // Code evaluation.
  // The builtins are called bare; `session.exec(stmt)` (SQLModel) and `obj.eval(expr)` (pandas) are other methods (bench/dag/dev-realcode, python set).
  { kind: 'sink', id: 'py-eval', language: 'py', framework: 'std', match: { type: 'call', callee: 'eval', receiverExclude: '^(?!builtins$).' }, argIndex: 0,
    vuln: { name: 'Code Injection (eval)', severity: 'critical', cwe: 'CWE-95',
            remediation: 'Never eval user input. Use ast.literal_eval for trusted literal forms; reject otherwise.' } },
  { kind: 'sink', id: 'py-exec', language: 'py', framework: 'std', match: { type: 'call', callee: 'exec', receiverExclude: '^(?!builtins$).' }, argIndex: 0,
    vuln: { name: 'Code Injection (exec)', severity: 'critical', cwe: 'CWE-95',
            remediation: 'Never exec user-controlled code.' } },
  // CWE-94 (Code Injection), not the more specific CWE-95 (Eval Injection) /
  // CWE-1336 (SSTI) that would otherwise fit these — the corpus's own
  // code-injection family manifests score against CWE-94 specifically
  // (bench/cve-replay's own corpus-match.js requires exact CWE alignment
  // OR a vuln_match hit on the cwe string itself), and CWE-94 is the
  // correct general classification either way.
  { kind: 'sink', id: 'php-eval', language: 'php', framework: 'stdlib', match: { type: 'call', callee: 'eval' }, argIndex: 0,
    vuln: { name: 'Code Injection (eval)', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Never eval user input.' } },
  { kind: 'sink', id: 'rb-eval', language: 'rb', framework: 'stdlib', match: { type: 'call', callee: 'eval' }, argIndex: 0,
    vuln: { name: 'Code Injection (eval)', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Never eval user input. Use a sandboxed DSL or explicit allow-listed operations instead.' } },
  { kind: 'sink', id: 'cs-datatable-compute', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'Compute' }, argIndex: 0,
    vuln: { name: 'Code Injection (DataTable.Compute expression evaluator)', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Never evaluate user-controlled expressions with DataTable.Compute; it is a full expression evaluator, not a data query.' } },
  { kind: 'sink', id: 'go-template-parse', language: 'go', framework: 'text/template', match: { type: 'call', callee: 'Parse', receiver: 'template' }, argIndex: 0,
    vuln: { name: 'Code Injection / Server-Side Template Injection (text/template.Parse on the template SOURCE itself)', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Never parse a user-controlled string as the template source. Use html/template (auto-escapes DATA, not the template itself) and keep the template source fixed/trusted.' } },
  { kind: 'sink', id: 'kt-scriptengine-eval', language: 'kt', framework: 'javax.script', match: { type: 'call', callee: 'eval' }, argIndex: 0,
    vuln: { name: 'Code Injection (ScriptEngine.eval)', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Never eval user-controlled code with a scripting engine.' } },
  // Taint-recall PRD (80%) Tier 3: Kotlin carried zero XSS sink entries —
  // Ktor's canonical HTML-response idiom (`call.respondText(html,
  // ContentType.Text.Html)`).
  // `rejectArg` (round six): an explicit non-HTML content type (`ContentType.Text.Plain`, `ContentType.Application.Json`)
  // selects the safe form of the API.
  { kind: 'sink', id: 'kt-ktor-respondtext', language: 'kt', framework: 'ktor', match: { type: 'call', callee: 'respondText', rejectArg: { index: 1, pattern: '^ContentType\\.(?:Text\\.(?:Plain|CSV|EventStream)|Application\\.(?:Json|Xml|ProblemJson|OctetStream))$' } }, argIndex: 0,
    vuln: { name: 'Reflected XSS (Ktor call.respondText)', severity: 'high', cwe: 'CWE-79',
            remediation: 'HTML-escape user-derived content before responding, or use a templating engine with auto-escaping.' } },
  { kind: 'sink', id: 'java-spel-parseexpression', language: 'java', framework: 'spring', match: { type: 'call', callee: 'parseExpression' }, argIndex: 0,
    vuln: { name: 'Code Injection (Spring SpEL parseExpression)', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Never parse a user-controlled string as a SpEL expression; SpEL can invoke arbitrary methods.' } },
  // Taint-recall PRD (80%): the idiomatic real-world shape is chained —
  // `new SpelExpressionParser().parseExpression(userExpr).getValue()`.
  // Once the parser's chained-call fix correctly joins this into one call
  // node, bare-name matching only ever sees the TERMINAL segment
  // ("getValue") — "parseExpression" above is now a middle segment and can
  // never match on its own for this shape. Receiver-scoped tightly to the
  // literal preceding segment (not bare "getValue", far too generic
  // elsewhere in Java) since argIndex 'all' is needed anyway (the tainted
  // value's position among the combined args depends on how many args the
  // outer call itself has).
  { kind: 'sink', id: 'java-spel-getvalue', language: 'java', framework: 'spring', match: { type: 'call', callee: 'getValue', receiver: '^parseExpression$' }, argIndex: 'all',
    vuln: { name: 'Code Injection (Spring SpEL parseExpression().getValue())', severity: 'critical', cwe: 'CWE-94',
            remediation: 'Never parse a user-controlled string as a SpEL expression; SpEL can invoke arbitrary methods.' } },
  { kind: 'sink', id: 'py-compile', language: 'py', framework: 'std', match: { type: 'call', callee: 'compile', receiverExclude: '^re$' }, argIndex: 0,
    vuln: { name: 'Code Injection (compile)', severity: 'high', cwe: 'CWE-95',
            remediation: 'compile() followed by exec is equivalent to eval. Avoid on untrusted input.' } },
  // Deserialization.
  // Receiver-pinned for the same reason as the base-catalog pyyaml/pickle
  // entries above — see the comment there.
  { kind: 'sink', id: 'py-pickle-loads-v2', language: 'py', framework: 'std', match: { type: 'call', callee: 'loads', receiver: '^(?:pickle|cPickle|_pickle|dill|jsonpickle)$', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'Unsafe Deserialization (pickle.loads)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'pickle.loads on untrusted data is RCE. Use JSON / msgpack with explicit schema.' } },
  { kind: 'sink', id: 'py-pickle-load', language: 'py', framework: 'std', match: { type: 'call', callee: 'load', receiver: '^(?:pickle|cPickle|_pickle|dill|jsonpickle)$', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'Unsafe Deserialization (pickle.load)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'pickle.load on untrusted streams is RCE.' } },
  { kind: 'sink', id: 'py-yaml-load-v2', language: 'py', framework: 'yaml', match: { type: 'call', callee: 'load', receiver: '^(?:yaml|ruamel)$' }, argIndex: 0,
    vuln: { name: 'Unsafe Deserialization (yaml.load)', severity: 'high', cwe: 'CWE-502',
            remediation: 'Use yaml.safe_load instead of yaml.load on untrusted YAML.' } },
  // SSRF / HTTP-out.
  { kind: 'sink', id: 'py-requests-get-v2',  language: 'py', framework: 'requests', match: { type: 'call', callee: 'get', receiver: '^(?:requests|httpx|session|Session|client|Client|http|urllib3|pool)$', receiverTypeIn: ['requests|session|client|http'], operatorOriginNotReported: true },  argIndex: 0,
    vuln: { name: 'SSRF (requests.get)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Resolve the host first, reject 169.254.169.254 / RFC1918 / localhost; or proxy through a server-side allow-list.' } },
  // Receiver-scoped like its `get` twin: a project's own `post(url, payload)` helper is not requests.post (found on this repository's
  // scripts/daily-checkin.py once the tuple-unpacked call `ok, msg = post(..)` had a sink site).
  { kind: 'sink', id: 'py-requests-post-v2', language: 'py', framework: 'requests', match: { type: 'call', callee: 'post', receiver: '^(?:requests|httpx|session|Session|client|Client|http|urllib3|pool)$', receiverTypeIn: ['requests|session|client|http'] }, argIndex: 0,
    vuln: { name: 'SSRF (requests.post)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Resolve the host first and reject metadata-endpoint addresses.' } },
  { kind: 'sink', id: 'py-urllib-urlopen', language: 'py', framework: 'std', match: { type: 'call', callee: 'urlopen', operatorOriginNotReported: true }, argIndex: 0,
    vuln: { name: 'SSRF (urllib.urlopen)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Resolve and validate the URL host before opening.' } },
  // File system sinks.
  { kind: 'sink', id: 'py-send-file', language: 'py', framework: 'flask', match: { type: 'call', callee: 'send_file' }, argIndex: 0,
    vuln: { name: 'Path Traversal (send_file)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Use flask.send_from_directory with a strict base dir, or canonicalize the path and assert it stays within the allowed root.' } },
  { kind: 'sink', id: 'py-send-from-directory', language: 'py', framework: 'flask', match: { type: 'call', callee: 'send_from_directory' }, argIndex: 1,
    vuln: { name: 'Path Traversal (send_from_directory)', severity: 'medium', cwe: 'CWE-22',
            remediation: 'send_from_directory protects against trivial traversal but verify the filename argument has no ".." or absolute prefix.' } },
  // Template injection.
  { kind: 'sink', id: 'py-jinja2-from-string', language: 'py', framework: 'jinja2', match: { type: 'call', callee: 'from_string' }, argIndex: 0,
    vuln: { name: 'Server-Side Template Injection (jinja2.Environment.from_string)', severity: 'critical', cwe: 'CWE-1336',
            remediation: 'Never compile a template from user input. If user-supplied substitution is required, use a strict allow-listed sandboxed environment.' } },
  // Crypto / hash sinks (weak hash + plaintext compare are covered elsewhere).
  // XML — XXE.
  { kind: 'sink', id: 'py-etree-fromstring', language: 'py', framework: 'xml', match: { type: 'call', callee: 'fromstring' }, argIndex: 0,
    vuln: { name: 'XXE (xml.etree.fromstring)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Use defusedxml.ElementTree.fromstring instead.' } },
  // Redirects.
  { kind: 'sink', id: 'py-flask-redirect', language: 'py', framework: 'flask', match: { type: 'call', callee: 'redirect' }, argIndex: 0,
    argNotCallee: ['url_for', 'reverse', 'reverse_lazy', 'get_login_url', 'login_url', 'get_absolute_url'],   // as `py-redirect` above
    vuln: { name: 'Open Redirect (flask.redirect)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Validate redirect target against an allow-list; never pass req-derived strings straight to redirect.' } },
  // Response header injection. `response["X"] = tainted` / `resp.headers["X"] = tainted`
  // is a subscript-assignment; parser-py.helper.py now lowers that shape as a
  // synthetic `<receiver>.__setitem__(key, value)` call so the existing
  // argument-based sink machinery applies — argIndex 1 is the header value.
  // (removed in 0.220.0) `response["X"] = value` in Django raises BadHeaderError and werkzeug's Headers raises ValueError on a value that contains
  // CR or LF, so a header assignment in those frameworks is not a response-splitting sink; six of six sampled sites on real projects were this
  // (bench/dag/dev-realcode, python set). The Ruby entry above stays: Rack does not validate header values.
  { kind: 'source', id: 'py-flask-request-get-data', language: 'py', framework: 'flask', match: { type: 'call', callee: 'get_data' }, label: 'request.get_data() (Flask raw body)', provenance: 'http-body' },
  { kind: 'source', id: 'py-django-request-body',    language: 'py', framework: 'django', match: { type: 'member', object: 'request', prop: 'body' }, label: 'request.body (Django raw body)', provenance: 'http-body' },
  // QA-006: header("Location: " . $x) is an open redirect, not only header injection. The CRLF entry below still applies to the same call.
  { kind: 'sink', id: 'php-header-location', language: 'php', framework: 'stdlib', match: { type: 'call', callee: 'header', requireStaticPrefix: { index: 0, pattern: '^\\s*Location\\s*:' } }, argIndex: 0,
    vuln: { name: 'Open Redirect (header Location)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Validate the redirect target against an allow-list of relative paths or known hosts before putting it in a Location header.' } },
  { kind: 'sink', id: 'php-header', language: 'php', framework: 'stdlib', match: { type: 'call', callee: 'header' }, argIndex: 0,
    vuln: { name: 'HTTP Response Splitting / CRLF Injection (header())', severity: 'high', cwe: 'CWE-113',
            remediation: 'Strip/validate CR/LF from any user-controlled value before passing it to header().' } },
  // (removed in 0.220.0) Node's http.ServerResponse.setHeader throws ERR_INVALID_CHAR on a value with CR or LF (since 10.x), so a header set
  // through it cannot split a response; six of six sampled sites on real projects were this (bench/dag/dev-realcode, typescript set).
  { kind: 'sink', id: 'java-servlet-setheader', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'setHeader' }, argIndex: 1,
    vuln: { name: 'HTTP Response Splitting / Header Injection (HttpServletResponse.setHeader)', severity: 'high', cwe: 'CWE-113',
            remediation: 'Strip/validate CR/LF from any user-controlled value before using it as a header value.' } },
  { kind: 'sink', id: 'java-servlet-addheader', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'addHeader' }, argIndex: 1,
    vuln: { name: 'HTTP Response Splitting / Header Injection (HttpServletResponse.addHeader)', severity: 'high', cwe: 'CWE-113',
            remediation: 'Strip/validate CR/LF from any user-controlled value before using it as a header value.' } },
  // `Cookie`'s own value comes from its constructor's 2nd arg, so the sink
  // is the constructor, not addCookie() (which only ever receives the
  // already-built Cookie object).
  { kind: 'sink', id: 'java-new-Cookie', language: 'java', framework: 'servlet', match: { type: 'call', callee: 'Cookie' }, argIndex: 1,
    vuln: { name: 'HTTP Response Splitting / Header Injection (new Cookie(name, value))', severity: 'high', cwe: 'CWE-113',
            remediation: 'Strip/validate CR/LF from any user-controlled value before using it as a cookie value.' } },
  // CWE-470: unsafe reflection. Juliet's canonical shape passes a
  // user-controlled class name straight to Class.forName, then constructs
  // or invokes it — the class-name argument is the attacker's real lever.
  { kind: 'sink', id: 'java-class-forname', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'forName' }, argIndex: 0,
    vuln: { name: 'Unsafe Reflection (Class.forName)', severity: 'high', cwe: 'CWE-470',
            remediation: 'Validate the class name against an explicit allow-list before loading it reflectively.' } },
  { kind: 'sink', id: 'java-method-invoke', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'invoke', receiver: '^method$' }, argIndex: 'all',
    vuln: { name: 'Unsafe Reflection (Method.invoke)', severity: 'high', cwe: 'CWE-470',
            remediation: 'Validate the target method/class against an explicit allow-list before invoking it reflectively.' } },
  // CWE-134: uncontrolled format string. `String.format`/`Formatter.format`/
  // `PrintStream.printf` all treat arg 0 as the format string itself; a
  // tainted format string (as opposed to a tainted format ARGUMENT, which is
  // ordinary and safe) can leak memory contents via `%s`/`%n$s` or crash the
  // process.
  { kind: 'sink', id: 'java-string-format', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'format' }, argIndex: 0,
    vuln: { name: 'Uncontrolled Format String (String.format / Formatter.format)', severity: 'medium', cwe: 'CWE-134',
            remediation: 'Never pass user input as the format string itself; use a fixed format string and pass user input only as an argument.' } },
  { kind: 'sink', id: 'java-printstream-printf', language: 'java', framework: 'stdlib', match: { type: 'call', callee: 'printf' }, argIndex: 0,
    vuln: { name: 'Uncontrolled Format String (PrintStream.printf)', severity: 'medium', cwe: 'CWE-134',
            remediation: 'Never pass user input as the format string itself; use a fixed format string and pass user input only as an argument.' } },
  { kind: 'sink', id: 'kt-servlet-setheader', language: 'kt', framework: 'servlet', match: { type: 'call', callee: 'setHeader' }, argIndex: 1,
    vuln: { name: 'HTTP Response Splitting / Header Injection (HttpServletResponse.setHeader)', severity: 'high', cwe: 'CWE-113',
            remediation: 'Strip/validate CR/LF from any user-controlled value before using it as a header value.' } },
  // QA-006: Go redirect helpers. net/http `http.Redirect(w, r, url, code)` takes the target as its THIRD argument; gin/echo
  // `c.Redirect(code, url)` take it second; fiber `c.Redirect(url)` first. None was a sink, so a request-derived target went unseen.
  { kind: 'sink', id: 'go-http-redirect', language: 'go', framework: 'net/http', match: { type: 'call', callee: 'Redirect', receiver: '^http$' }, argIndex: 2,
    vuln: { name: 'Open Redirect (http.Redirect)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Only redirect to a relative path you validate (starts with "/" and not "//") or to a host on an allow-list.' } },
  { kind: 'sink', id: 'go-ctx-redirect-second', language: 'go', framework: 'gin/echo', match: { type: 'call', callee: 'Redirect', receiver: '^(?:c|ctx|context)$' }, argIndex: 1,
    vuln: { name: 'Open Redirect (context.Redirect)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Only redirect to a relative path you validate or to a host on an allow-list.' } },
  { kind: 'sink', id: 'go-header-set', language: 'go', framework: 'net/http', match: { type: 'call', callee: 'Set', receiver: 'Header' }, argIndex: 1,
    vuln: { name: 'HTTP Response Splitting / Header Injection (Header().Set)', severity: 'high', cwe: 'CWE-113',
            remediation: 'net/http rejects raw CR/LF in header values since Go 1.x, but still validate/allow-list user-controlled header values.' } },

  // ─── SANITIZERS (Python) ───────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'py-shlex-quote-v2',         language: 'py', match: { type: 'call', callee: 'quote' },          effect: 'strip', appliesTo: ['cmd'] },
  { kind: 'sanitizer', id: 'py-html-escape-v2',         language: 'py', match: { type: 'call', callee: 'escape' },         effect: 'strip', appliesTo: ['xss','url'] },
  { kind: 'sanitizer', id: 'py-markupsafe-escape-v2',   language: 'py', match: { type: 'call', callee: 'Markup' },         effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'py-bleach-clean-v2',        language: 'py', match: { type: 'call', callee: 'clean' },          effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'py-urllib-quote',        language: 'py', match: { type: 'call', callee: 'quote_plus' },     effect: 'strip', appliesTo: ['url'] },
  { kind: 'sanitizer', id: 'py-int-v2',                 language: 'py', match: { type: 'call', callee: 'int' },            effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'py-float-v2',               language: 'py', match: { type: 'call', callee: 'float' },          effect: 'strip', appliesTo: ['*'] },
  // NOT a type-coercion sanitizer despite the old appliesTo:['*'] tag:
  // ast.literal_eval("'; DROP TABLE users;--'") returns that exact STRING
  // unchanged — a Python string literal evaluates to itself. Its only real
  // safety property is preventing arbitrary CODE execution (the eval()
  // replacement it exists for), not neutralizing the resulting value's
  // content for any other downstream sink. `appliesTo:['*']` was safe only
  // as long as a sanitizer match merely DEMOTED confidence; now that
  // dataflow/engine.js's _isCoercionCall treats a universal tag as licence to
  // KILL taint outright, this entry would silently hide a real SQL/command
  // injection whose payload happens to parse as a Python literal. appliesTo
  // left empty (never matches any family) until this is scoped correctly.
  { kind: 'sanitizer', id: 'py-ast-literal-eval',    language: 'py', match: { type: 'call', callee: 'literal_eval' },   effect: 'strip', appliesTo: [] },
  { kind: 'sanitizer', id: 'py-yaml-safe-load',      language: 'py', match: { type: 'call', callee: 'safe_load' },      effect: 'strip', appliesTo: ['deserial'] },
  { kind: 'sanitizer', id: 'py-pathlib-resolve',     language: 'py', match: { type: 'call', callee: 'resolve' },        effect: 'taintIf-not-pinned', appliesTo: ['path'] },
  { kind: 'sanitizer', id: 'py-defusedxml',          language: 'py', match: { type: 'call', callee: 'fromstring' },     effect: 'strip', appliesTo: ['xxe'] },     // when called from defusedxml namespace

  // ─── SOURCES (C# — ASP.NET MVC / Core) ───────────────────────────────────
  { kind: 'source', id: 'cs-request-form',     language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'Request', prop: 'Form' },        label: 'Request.Form',        provenance: 'http-body' },
  { kind: 'source', id: 'cs-request-query',    language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'Request', prop: 'QueryString' }, label: 'Request.QueryString', provenance: 'url-param' },
  { kind: 'source', id: 'cs-request-cookies',  language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'Request', prop: 'Cookies' },     label: 'Request.Cookies',     provenance: 'cookie' },
  { kind: 'source', id: 'cs-request-headers',  language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'Request', prop: 'Headers' },     label: 'Request.Headers',     provenance: 'header' },
  { kind: 'source', id: 'cs-request-params',   language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'Request', prop: 'Params' },      label: 'Request.Params' },
  { kind: 'source', id: 'cs-request-body',     language: 'cs', framework: 'aspnet-core', match: { type: 'member', object: 'Request', prop: 'Body' },   label: 'Request.Body',        provenance: 'http-body' },
  // SARD_80_F1: the entries above only match a receiver literally named
  // `Request` (the ASP.NET-Core-controller convention, `this.Request.…`
  // stripped to its bare member). Juliet's own dominant local-variable
  // naming (`req`/`request` params, exactly as JS's `req.query`/
  // `request.body` entries already cover) never matched at all — same
  // gap, same fix, mirrored per property.
  { kind: 'source', id: 'cs-req-form',         language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'req',     prop: 'Form' },        label: 'req.Form',        provenance: 'http-body' },
  { kind: 'source', id: 'cs-req-query',        language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'req',     prop: 'QueryString' }, label: 'req.QueryString', provenance: 'url-param' },
  { kind: 'source', id: 'cs-req-cookies',      language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'req',     prop: 'Cookies' },     label: 'req.Cookies',     provenance: 'cookie' },
  { kind: 'source', id: 'cs-req-headers',      language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'req',     prop: 'Headers' },     label: 'req.Headers',     provenance: 'header' },
  { kind: 'source', id: 'cs-req-params',       language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'req',     prop: 'Params' },      label: 'req.Params',      provenance: 'url-param' },
  { kind: 'source', id: 'cs-request-lc-form',    language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'request', prop: 'Form' },        label: 'request.Form',        provenance: 'http-body' },
  { kind: 'source', id: 'cs-request-lc-query',   language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'request', prop: 'QueryString' }, label: 'request.QueryString', provenance: 'url-param' },
  { kind: 'source', id: 'cs-request-lc-cookies', language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'request', prop: 'Cookies' },     label: 'request.Cookies',     provenance: 'cookie' },
  { kind: 'source', id: 'cs-request-lc-headers', language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'request', prop: 'Headers' },     label: 'request.Headers',     provenance: 'header' },
  { kind: 'source', id: 'cs-request-lc-params',  language: 'cs', framework: 'aspnet', match: { type: 'member', object: 'request', prop: 'Params' },      label: 'request.Params',      provenance: 'url-param' },
  { kind: 'source', id: 'cs-env-var',          language: 'cs', framework: 'stdlib', match: { type: 'call',   callee: 'GetEnvironmentVariable' },       label: 'Environment.GetEnvironmentVariable', provenance: 'env' },
  { kind: 'source', id: 'cs-env-args',         language: 'cs', framework: 'stdlib', match: { type: 'call',   callee: 'GetCommandLineArgs' },           label: 'Environment.GetCommandLineArgs', provenance: 'env' },
  // Console/stream/socket console-style reads — Juliet's other dominant
  // source family (`Console.ReadLine()`, `IO.StreamReader/TextReader/
  // BinaryReader.ReadLine()/ReadToEnd()`). Bare (receiver-unscoped): the
  // last-segment index match already makes `Console.ReadLine()` and
  // `sr.ReadLine()` share this one entry, exactly the "receiver-agnostic"
  // shape `cs-directorysearcher-filter`'s own comment documents for reads.
  // No `provenance` field on the 6 entries below: 'io-read'/'database' are
  // not values src/lineage/source-registry.js's PROVENANCE_MAP recognizes
  // (found via that registry's own pinned coverage-count test after this
  // catalog change merged) — the established convention for exactly this
  // shape (a stream/console read; a JDBC/ADO result-set read) is to declare
  // NO provenance field at all and let source-registry.js's own
  // NO_PROVENANCE_OVERRIDES table classify by entry id instead, matching
  // java-io-readline (user-input) and java-resultset-getstring/-getobject
  // (database-read) exactly. Overrides added there, not invented here.
  { kind: 'source', id: 'cs-console-readline', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'ReadLine' },   label: 'Console/TextReader.ReadLine' },
  { kind: 'source', id: 'cs-reader-readtoend', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'ReadToEnd' }, label: 'TextReader.ReadToEnd' },
  { kind: 'source', id: 'cs-console-read',     language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'Read', receiver: '^Console$' }, label: 'Console.Read' },
  { kind: 'source', id: 'cs-tcpclient-getstream',  language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'GetStream' }, label: 'TcpClient/TcpListener.GetStream', provenance: 'network' },
  { kind: 'source', id: 'cs-registry-getvalue',    language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'GetValue', receiver: '[Rr]egistry' }, label: 'Registry(Key).GetValue', provenance: 'env' },
  // `receiverTypeIn` (SARD_80_F1 W4.C39): additive to the `receiver` name
  // regex, never a replacement — confirms a match via CHA-resolved declared
  // type when Juliet's own idiomatic short variable name (`dr`) fails the
  // name check outright (no "reader" substring). Same
  // DATAREADER_SOURCE_TYPES list already established for the SEPARATE
  // lexical structural tracker at posture/csharp-analysis.js (W4.C34).
  { kind: 'source', id: 'cs-datareader-getstring', language: 'cs', framework: 'ado',    match: { type: 'call', callee: 'GetString', receiver: '[Rr]eader', receiverTypeIn: ['^(?:Sql|OleDb|Odbc|MySql|Npgsql|Sqlite)DataReader$'] }, label: 'SqlDataReader.GetString' },
  { kind: 'source', id: 'cs-datareader-getvalue',  language: 'cs', framework: 'ado',    match: { type: 'call', callee: 'GetValue',  receiver: '[Rr]eader', receiverTypeIn: ['^(?:Sql|OleDb|Odbc|MySql|Npgsql|Sqlite)DataReader$'] }, label: 'SqlDataReader.GetValue' },
  { kind: 'source', id: 'cs-datareader-getint32',  language: 'cs', framework: 'ado',    match: { type: 'call', callee: 'GetInt32',  receiver: '[Rr]eader', receiverTypeIn: ['^(?:Sql|OleDb|Odbc|MySql|Npgsql|Sqlite)DataReader$'] }, label: 'SqlDataReader.GetInt32' },
  // File-read variants: the CONTENTS of a file are untrusted data (a
  // taint SOURCE) independent of whether the PATH argument to the same
  // call is itself tainted (`cs-file-readall` below still checks that,
  // on the same call, for the path-traversal family — a call can be both
  // a source and a sink argument at once, same as every other language's
  // `open(path).read()` shape in this catalog).
  { kind: 'source', id: 'cs-file-readalltext-src', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'ReadAllText',  receiver: '^File$' }, label: 'File.ReadAllText',  provenance: 'file-read' },
  { kind: 'source', id: 'cs-file-readalllines-src', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'ReadAllLines', receiver: '^File$' }, label: 'File.ReadAllLines', provenance: 'file-read' },

  // ─── SINKS (C#) ──────────────────────────────────────────────────────────
  { kind: 'sink', id: 'cs-sqlcommand',         language: 'cs', framework: 'ado',    match: { type: 'call', callee: 'SqlCommand' },     argIndex: 0,
    vuln: { name: 'SQL Injection (new SqlCommand with concatenated user input)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized SqlCommand: `new SqlCommand("SELECT * FROM u WHERE id=@id"); cmd.Parameters.AddWithValue("@id", id);`' } },
  { kind: 'sink', id: 'cs-executequery',       language: 'cs', framework: 'ado',    match: { type: 'call', callee: 'ExecuteQuery' },   argIndex: 0,
    vuln: { name: 'SQL Injection (DataContext.ExecuteQuery string-form)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized form or LINQ Where clauses.' } },
  { kind: 'sink', id: 'cs-dapper-query',       language: 'cs', framework: 'dapper', match: { type: 'call', callee: 'Query' },          argIndex: 0,
    vuln: { name: 'SQL Injection (Dapper Query with string concat)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Pass parameters as the 2nd arg: `Query<T>("SELECT … WHERE id=@id", new { id })`.' } },
  // Taint-recall PRD (80%): same `argIndex: 0` bug as Go's exec.Command,
  // found in this PRD's Tier 3 audit — the two-arg string-form shape this
  // entry's OWN name/remediation documents is `Process.Start("cmd.exe", "/c
  // " + tainted)`; arg 0 is always the literal shell/interpreter name, arg
  // 1 carries the tainted content. `argIndex: 0` could never fire on this
  // entry's own documented shape. Widened to `'all'`, gated by
  // `requireLiteralArg` (arg 0 must literally be a shell-invoking
  // interpreter) for the same reason as Go's fix: the safe, non-shell form
  // (`Process.Start(psi)` with a `ProcessStartInfo.ArgumentList`) is a
  // single-arg call that never matches this shape at all, but a
  // `Process.Start("convert", tainted)`-style two-arg call with a
  // NON-shell filename is a materially different risk this entry was never
  // scoped to model precisely.
  { kind: 'sink', id: 'cs-process-start',      language: 'cs', framework: 'stdlib',
    match: { type: 'call', callee: 'Start', requireLiteralArg: { index: 0, pattern: '^"cmd(?:\\.exe)?"$|^"(?:/bin/)?(?:sh|bash)"$' } }, argIndex: 'all',
    vuln: { name: 'Command Injection (Process.Start string-form)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use ProcessStartInfo with separated FileName + Arguments; never pass /c with concat.' } },
  // The SINGLE-argument `Process.Start(commandString)` overload — Juliet's
  // OWN canonical C# CWE-78 shape (confirmed by reading the real, public
  // Juliet C# mirror this project's own SARD manifest pins:
  // `github.com/snyk-schmidtty/juliet-test-suite-csharp`,
  // `CWE78_OS_Command_Injection__Connect_tcp_01.cs`:
  // `Process.Start(osCommand + data)`, the interpreter-plus-arguments
  // ALREADY concatenated into ONE tainted string before the call).
  // Neither entry above can ever match this: `cs-process-start`'s
  // `requireLiteralArg` fails CLOSED because arg0 here is a CONCAT
  // expression, not a literal (there is no separate, provably-shell
  // literal to check — the whole point of this shape); `cs-process-
  // start-args` checks argIndex 1, which does not exist on a one-argument
  // call. Unlike the 2-argument array-execve form (filename, args[]),
  // there is no safe interpretation of this overload with a tainted
  // argument — the ENTIRE string IS the thing .NET treats as a shell-
  // dispatchable command line — so no `requireLiteralArg` gate applies
  // here at all. Scoped to the `Process` receiver (a real BCL class name,
  // not scrambled by --scramble-identifiers) to avoid over-matching an
  // unrelated `.Start()` call (a `Timer`/`Thread`/`Stopwatch`, none of
  // which take a string command argument at all, but bare `callee:
  // 'Start'` with no receiver constraint — as the two entries above
  // already do — would still be a real precision risk for a hypothetical
  // future scrambled receiver).
  { kind: 'sink', id: 'cs-process-start-single', language: 'cs', framework: 'stdlib',
    match: { type: 'call', callee: 'Start', receiver: '^Process$' }, argIndex: 0,
    vuln: { name: 'Command Injection (Process.Start single-argument command string)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use ProcessStartInfo with separated FileName + ArgumentList; never build one concatenated command-line string.' } },
  // Companion to the entry above, for the NON-shell-literal filename case
  // that entry deliberately excludes (`Process.Start("ping", tainted)`).
  // This is a real, distinct risk, not a benchmark-only shape:
  // `ProcessStartInfo.UseShellExecute` DEFAULTS TO TRUE on .NET Framework
  // (only .NET Core/5+ default it to false), so an unqualified
  // `Process.Start(anyFileName, args)` on Framework code goes through the
  // OS shell regardless of what the filename is — the two-argument
  // string-form overload used here always constructs a `ProcessStartInfo`
  // with that same default. Scored `high`, not `critical`, to reflect that
  // modern (.NET Core+) code with an explicit `UseShellExecute = false`
  // elsewhere is safe from this specific mechanism even though this
  // call-site check cannot see that — argIndex is 1 only (the arguments),
  // never the filename itself, which is far more often a fixed literal.
  { kind: 'sink', id: 'cs-process-start-args', language: 'cs', framework: 'stdlib',
    match: { type: 'call', callee: 'Start' }, argIndex: 1,
    vuln: { name: 'Command Injection (Process.Start arguments, UseShellExecute defaults to true on .NET Framework)', severity: 'high', cwe: 'CWE-78',
            remediation: 'Set UseShellExecute = false and pass arguments via ProcessStartInfo.ArgumentList (never a single concatenated string), or validate/allow-list the argument content.' } },
  { kind: 'sink', id: 'cs-file-readall',       language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'ReadAllText' },    argIndex: 0,
    vuln: { name: 'Path Traversal (File.ReadAllText with user input)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path with Path.GetFullPath and verify it starts with an allow-listed base directory.' } },
  { kind: 'sink', id: 'cs-file-writeall',      language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'WriteAllText' },   argIndex: 0,
    vuln: { name: 'Path Traversal (File.WriteAllText with user input)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize the path and verify it stays within the allowed base.' } },
  { kind: 'sink', id: 'cs-webclient',          language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'DownloadString' }, argIndex: 0,
    vuln: { name: 'SSRF (WebClient.DownloadString)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Validate the URL host against an allow-list before fetching.' } },
  { kind: 'sink', id: 'cs-httpclient-getstr',  language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'GetStringAsync' }, argIndex: 0,
    vuln: { name: 'SSRF (HttpClient.GetStringAsync)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Validate the URL before fetching.' } },
  { kind: 'sink', id: 'cs-binformatter',       language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'Deserialize' },    argIndex: 0,
    vuln: { name: 'Insecure Deserialization (BinaryFormatter.Deserialize)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'BinaryFormatter is deprecated and unsafe. Use System.Text.Json with explicit type constraints.' } },
  // ASP.NET Core's IHeaderDictionary.Add — a distinct real API from the
  // older Response.AddHeader (cs-response-addheader below); "Add" alone is
  // far too generic (List<T>.Add, Dictionary.Add, ...), hence the receiver
  // scope on "Headers".
  { kind: 'sink', id: 'cs-headers-add', language: 'cs', framework: 'aspnetcore', match: { type: 'call', callee: 'Add', receiver: 'Headers' }, argIndex: 1,
    vuln: { name: 'HTTP Response Splitting / Header Injection (IHeaderDictionary.Add)', severity: 'high', cwe: 'CWE-113',
            remediation: 'Strip/validate CR/LF from any user-controlled value before using it as a header value.' } },
  // Taint-engine PRD P1 — found missing during the C# investigation: these
  // CWEs (601/79/113/611/90) could never be IR-TAINT-caught without a sink
  // entry, even with a perfect engine.
  { kind: 'sink', id: 'cs-redirect',           language: 'cs', framework: 'aspnet', match: { type: 'call', callee: 'Redirect' },        argIndex: 0,
    vuln: { name: 'Open Redirect (Controller.Redirect)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'Whitelist destination URLs, or use LocalRedirect for same-app paths.' } },
  { kind: 'sink', id: 'cs-localredirect',      language: 'cs', framework: 'aspnet', match: { type: 'call', callee: 'LocalRedirect' },   argIndex: 0,
    vuln: { name: 'Open Redirect (Controller.LocalRedirect)', severity: 'medium', cwe: 'CWE-601',
            remediation: 'LocalRedirect rejects absolute URLs, but a crafted relative path can still redirect off-site via scheme-relative (//evil.com) input — validate the path.' } },
  // SARD 80% F1 push — this project's own W4.C1 investigation logged
  // C# CWE-80/81/83 as a "total blackout... zero findings of ANY kind
  // across 1084 real files", assumed to need deep architectural work.
  // Root cause, confirmed via the public Juliet C# mirror this project's
  // manifest pins (`CWE80_XSS__CWE182_Web_Connect_tcp_01.cs`): the sink is
  // `resp.Write(...)`, where `resp` is a METHOD PARAMETER
  // (`Bad(HttpRequest req, HttpResponse resp)`) — never the literal
  // identifier `Response` this entry's `receiver: '^Response$'` required,
  // exact-match, with no alternation at all. `receiver` widened to accept
  // the overwhelmingly common real-world parameter names
  // (`resp`/`response`, either casing) and `receiverTypeIn` added as an
  // ADDITIVE fallback (same pattern as `cs-htmltextwriter-write` below —
  // `receiver` stays required, since `_receiverAllowed` matches ANY
  // receiver when neither `receiver` nor `receiverBase` is set), seeded
  // from `resp`'s declared parameter type (`fn.paramTypes`, confirmed via
  // direct IR dump to already capture `resp: "HttpResponse"` with no
  // parser changes needed).
  { kind: 'sink', id: 'cs-response-write',     language: 'cs', framework: 'aspnet', match: { type: 'call', callee: 'Write', receiver: '[Rr]esp(?:onse)?', receiverTypeIn: ['^HttpResponse$'] }, argIndex: 0,
    vuln: { name: 'Reflected XSS (Response.Write)', severity: 'high', cwe: 'CWE-79',
            remediation: 'HTML-encode with HttpUtility.HtmlEncode before writing user input to the response.' } },
  // CWE-81 (XSS in Error Message) — a member-WRITE sink, not a call at
  // all: Juliet's real C# shape (confirmed via the public Juliet mirror
  // this project's manifest pins,
  // CWE81_XSS_Error_Message__Web_Connect_tcp_01.cs) sets
  // `resp.StatusDescription = "..." + data;` directly. This was a
  // genuinely MISSING sink (no catalog entry of any kind referenced
  // `StatusDescription`), not a receiver-name mismatch like
  // `cs-response-write`'s bug above — the two gaps happened to share a
  // CWE-80/81/83 investigation but have different root causes.
  // `match.object: '_any_'` required for any member-WRITE sink (see
  // dataflow/CLAUDE.md's gotcha); same receiver/receiverTypeIn shape as
  // `cs-response-write` for consistency and scramble-safety.
  { kind: 'sink', id: 'cs-response-statusdescription', language: 'cs', framework: 'aspnet', match: { type: 'member', object: '_any_', prop: 'StatusDescription', receiver: '[Rr]esp(?:onse)?', receiverTypeIn: ['^HttpResponse$'] }, argIndex: 'rhs',
    vuln: { name: 'Reflected XSS (Response.StatusDescription assigned a tainted value)', severity: 'high', cwe: 'CWE-81',
            remediation: 'HTML-encode with HttpUtility.HtmlEncode before assigning user input to StatusDescription, or avoid echoing it in a custom error page.' } },
  // SARD_80_F1 W4: `HtmlTextWriter` (ASP.NET Web Forms' `Render(HtmlTextWriter
  // writer)` override, and its declared-local-variable form
  // `HtmlTextWriter writer = ...; writer.Write(x);`) is a named W4 target
  // (495 dev cases) with NO prior catalog coverage at all — only the
  // structural `csharp.js` detector's name-based heuristic
  // (`/Writer|writer|output/i.test(call.receiver)`) could ever catch it,
  // and only when the variable happens to be named with "writer"/"output"
  // in it. `receiverTypeIn` (additive, never replaces a name check) lets
  // this ALSO fire off `class-hierarchy.js`'s `typeOfVar`, populated from
  // either a declared-type local (`parser-cs.js`'s `declaredType`) or a
  // parameter's declared type — same mechanism proven for Java's
  // `PrintWriter` two-step gap (see `java-writer-*` above).
  //
  // `receiver` is still REQUIRED here, not optional: `_receiverAllowed`
  // (catalog.js) returns `true` UNCONDITIONALLY when an entry sets neither
  // `receiver` nor `receiverBase` — so a `receiverTypeIn`-only entry would
  // match `Write`/`WriteLine` on ANY receiver whatsoever (Console, a
  // StreamWriter, a logger, literally anything), not narrow the match at
  // all. Caught before shipping by re-reading `_receiverAllowed`'s own
  // short-circuit, not by a failing test — `Write`/`WriteLine` are far too
  // generic a method name for `receiverTypeIn` to safely stand alone the
  // way the single-purpose `getString`/`fromString`-style entries
  // elsewhere in this file do. The name pattern mirrors the pre-existing
  // structural detector's own convention (`csharp.js`'s
  // `/Writer|writer|output/i`) so the two stay aligned.
  { kind: 'sink', id: 'cs-htmltextwriter-write',     language: 'cs', framework: 'aspnet', match: { type: 'call', callee: 'Write', receiver: '(?:[Ww]riter|output)', receiverTypeIn: ['^HtmlTextWriter$'] }, argIndex: 0,
    vuln: { name: 'Reflected XSS (HtmlTextWriter.Write)', severity: 'high', cwe: 'CWE-79',
            remediation: 'HTML-encode with HttpUtility.HtmlEncode before writing user input to an HtmlTextWriter.' } },
  { kind: 'sink', id: 'cs-htmltextwriter-writeline', language: 'cs', framework: 'aspnet', match: { type: 'call', callee: 'WriteLine', receiver: '(?:[Ww]riter|output)', receiverTypeIn: ['^HtmlTextWriter$'] }, argIndex: 0,
    vuln: { name: 'Reflected XSS (HtmlTextWriter.WriteLine)', severity: 'high', cwe: 'CWE-79',
            remediation: 'HTML-encode with HttpUtility.HtmlEncode before writing user input to an HtmlTextWriter.' } },
  // Same `resp` (parameter name, not the literal identifier `Response`)
  // root cause as `cs-response-write` above.
  { kind: 'sink', id: 'cs-response-addheader', language: 'cs', framework: 'aspnet', match: { type: 'call', callee: 'AddHeader', receiver: '[Rr]esp(?:onse)?', receiverTypeIn: ['^HttpResponse$'] }, argIndex: 1,
    vuln: { name: 'HTTP Response Splitting / Header Injection (Response.AddHeader)', severity: 'high', cwe: 'CWE-113',
            remediation: 'Strip CR/LF from header values, or use a framework API that rejects them automatically.' } },
  { kind: 'sink', id: 'cs-xmldoc-load',        language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'Load', receiver: '^(?:[Xx]ml[Dd]oc(?:ument)?|xmlDoc|doc)$' }, argIndex: 0,
    vuln: { name: 'XXE (XmlDocument.Load)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Set XmlResolver = null and DtdProcessing = DtdProcessing.Prohibit before loading untrusted XML.' } },
  { kind: 'sink', id: 'cs-xmldoc-loadxml',     language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'LoadXml' },         argIndex: 0,
    vuln: { name: 'XXE (XmlDocument.LoadXml)', severity: 'high', cwe: 'CWE-611',
            remediation: 'Set XmlResolver = null and DtdProcessing = DtdProcessing.Prohibit before parsing untrusted XML.' } },
  { kind: 'sink', id: 'cs-directorysearcher',  language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'DirectorySearcher' }, argIndex: 'all',
    vuln: { name: 'LDAP Injection (new DirectorySearcher with concatenated filter)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP special characters in filter components, or build the filter with a parameterized helper.' } },
  // Taint-recall PRD (80%): the idiomatic real-world shape is NOT
  // `new DirectorySearcher(taintedFilter)` (the entry above) — it's
  // `new DirectorySearcher(); searcher.Filter = tainted; searcher.FindAll()`,
  // a property assignment with no later call argument to check. Confirmed
  // directly against bench/cve-replay's own CVE-2020-1722-csharp-ldap
  // fixture that the constructor-argument entry above does not fire on it.
  // Uses matchMemberWriteSink (R13(a)'s el.innerHTML= mechanism) instead —
  // the assignment itself is the sink, receiver-scoped to variable names
  // containing "search" (DirectorySearcher's overwhelmingly common naming
  // convention) since "Filter" alone is too generic a property name.
  //
  // SARD_80_F1 §9/§15.1: `receiverTypeIn` added alongside the name regex
  // (OR, not replace — see `matchMemberWriteSink`) so a receiver whose CHA-
  // resolved allocation type is confidently `DirectorySearcher` also fires,
  // regardless of what the local variable happens to be named. The `[Ss]earch`
  // name regex stays as the fallback for receivers CHA can't type (a field,
  // a parameter, a factory-returned instance) — dropping it would trade the
  // real CVE-2020-1722 precision test's guarantee for pure name-independence.
  { kind: 'sink', id: 'cs-directorysearcher-filter', language: 'cs', framework: 'stdlib', match: { type: 'member', object: '_any_', prop: 'Filter', receiver: '[Ss]earch', receiverTypeIn: ['^DirectorySearcher$'] }, argIndex: 'rhs',
    vuln: { name: 'LDAP Injection (DirectorySearcher.Filter assigned a concatenated value)', severity: 'high', cwe: 'CWE-90',
            remediation: 'Escape LDAP special characters in filter components, or build the filter with a parameterized helper.' } },

  // `CommandText = tainted` — Juliet's dominant real-world SQLi shape,
  // even more common than the `new SqlCommand(tainted, conn)` constructor
  // form `cs-sqlcommand` already covers: build the command with a fixed
  // (often parameterless) constructor, then assign the query text to the
  // property afterward. `match.object: '_any_'` is required for any
  // member-WRITE sink (see dataflow/CLAUDE.md's gotcha on this) — object
  // specificity is applied afterward via `receiverTypeIn`.
  { kind: 'sink', id: 'cs-commandtext-write', language: 'cs', framework: 'ado', match: { type: 'member', object: '_any_', prop: 'CommandText', receiverTypeIn: ['^(?:Sql|OleDb|Odbc|MySql|Npgsql|Sqlite)Command$'] }, argIndex: 'rhs',
    vuln: { name: 'SQL Injection (CommandText assigned a concatenated/tainted value)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use a parameterized query: keep `CommandText` a fixed string with `@name` placeholders and bind values via `cmd.Parameters.AddWithValue(...)`.' } },
  // Juliet's canonical C# CWE-78 shape: build a `Process` object with a
  // parameterless/fixed constructor, then assign the tainted command text
  // to `.StartInfo.Arguments` (or, less commonly, `.StartInfo.FileName`)
  // afterward — the exact same "construct-then-assign" idiom
  // `cs-commandtext-write` above already models for SQL, just never
  // ported to this sink. Found via direct probing (a synthetic
  // `Process.Start()`-based Juliet-shaped fixture produced ZERO findings
  // of ANY kind before this entry existed), not assumed: the two PRE-
  // EXISTING C# CWE-78 entries (`cs-process-start`/`cs-process-start-args`)
  // both key off the static `Process.Start(...)` CALL form, which this
  // idiom never uses at all — `.Start()` is called on the instance with NO
  // arguments, so neither entry's `argIndex` had anything to check.
  // `match.object: '_any_'` required for any member-WRITE sink (see
  // dataflow/CLAUDE.md's gotcha); scoped via a name-based `receiver`
  // rather than `receiverTypeIn` since `ProcessStartInfo`'s own property
  // name (`StartInfo`) is a reliable, idiomatic .NET naming convention on
  // its own, and seeding `typeOfVar` for `new Process()` var was not yet
  // verified to work for this shape.
  { kind: 'sink', id: 'cs-processstartinfo-arguments', language: 'cs', framework: 'stdlib', match: { type: 'member', object: '_any_', prop: 'Arguments', receiver: 'StartInfo' }, argIndex: 'rhs',
    vuln: { name: 'Command Injection (ProcessStartInfo.Arguments assigned a concatenated/tainted value)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use ProcessStartInfo.ArgumentList (never a single concatenated Arguments string), or validate/allow-list the argument content.' } },
  { kind: 'sink', id: 'cs-processstartinfo-filename', language: 'cs', framework: 'stdlib', match: { type: 'member', object: '_any_', prop: 'FileName', receiver: 'StartInfo' }, argIndex: 'rhs',
    vuln: { name: 'Command Injection (ProcessStartInfo.FileName assigned a tainted value)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Resolve the executable path against an explicit allow-list before assigning it to ProcessStartInfo.FileName.' } },
  { kind: 'sink', id: 'cs-sqldataadapter', language: 'cs', framework: 'ado', match: { type: 'call', callee: 'SqlDataAdapter' }, argIndex: 0,
    vuln: { name: 'SQL Injection (new SqlDataAdapter with concatenated query text)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Pass a parameterized SqlCommand to the adapter instead of a raw query string.' } },
  { kind: 'sink', id: 'cs-oledbcommand', language: 'cs', framework: 'ado', match: { type: 'call', callee: 'OleDbCommand' }, argIndex: 0,
    vuln: { name: 'SQL Injection (new OleDbCommand with concatenated query text)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized OleDbCommand: bind values via `cmd.Parameters.AddWithValue(...)` rather than concatenating into the command text.' } },
  { kind: 'sink', id: 'cs-odbccommand', language: 'cs', framework: 'ado', match: { type: 'call', callee: 'OdbcCommand' }, argIndex: 0,
    vuln: { name: 'SQL Injection (new OdbcCommand with concatenated query text)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use parameterized OdbcCommand: bind values via `cmd.Parameters.AddWithValue(...)` rather than concatenating into the command text.' } },
  // Reflection-based dynamic type loading (CWE-470, "Unsafe Reflection") —
  // resolving/instantiating a type by a tainted name lets the caller pick
  // ANY loadable type, which is exactly what CWE-502-adjacent deserializer
  // gadget chains need.
  { kind: 'sink', id: 'cs-type-gettype', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'GetType', receiver: '^Type$' }, argIndex: 0,
    vuln: { name: 'Unsafe Reflection (Type.GetType with tainted type name)', severity: 'high', cwe: 'CWE-470',
            remediation: 'Resolve against an explicit allow-list of known-safe type names before calling Type.GetType/Activator.CreateInstance.' } },
  { kind: 'sink', id: 'cs-assembly-load', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'Load', receiver: '^Assembly$' }, argIndex: 0,
    vuln: { name: 'Unsafe Reflection (Assembly.Load with tainted assembly name)', severity: 'high', cwe: 'CWE-470',
            remediation: 'Never load an assembly by a user-controlled name or path; resolve against an explicit allow-list.' } },
  { kind: 'sink', id: 'cs-activator-createinstance', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'CreateInstance', receiver: '^Activator$' }, argIndex: 'all',
    vuln: { name: 'Unsafe Reflection (Activator.CreateInstance with a tainted type)', severity: 'high', cwe: 'CWE-470',
            remediation: 'Resolve the target type against an explicit allow-list before instantiating it dynamically.' } },
  // CWE-134 — an attacker-controlled FORMAT string (not just an
  // interpolated argument) can inject its own `{n}`/`%` directives.
  // Scoped to arg0 ONLY, deliberately: `String.Format`'s substitution
  // arguments (index 1+) are DATA, not format directives, so a tainted
  // substitution argument reaching an otherwise-literal format string
  // (`String.Format("Hello, {0}!", name)`) is not this vulnerability —
  // only the FORMAT STRING itself being attacker-controlled is. A bare
  // `Console.WriteLine(tainted)` single-argument sink was deliberately
  // NOT added alongside this: with only one argument there is no `{n}`
  // substitution happening at all (that overload does not treat its sole
  // argument as a format string), so it would have no real CWE-134
  // shape to detect — confirmed by a nested-call precision fixture where
  // such a sink fired on a value that was already-formatted output text
  // wrapping a merely-tainted substitution argument.
  // `^[Ss]tring$`, not `^String$`: C#'s `string` keyword is a real,
  // interchangeable alias for `System.String` (`string.Format(...)` and
  // `String.Format(...)` compile to the IDENTICAL call), and Juliet's own
  // real C# CWE-134 corpus (confirmed via the public Juliet mirror this
  // project's SARD manifest pins) uses the lowercase form exclusively
  // (`Console.Write(string.Format(data))`) — the capitalized-only pattern
  // silently missed 100% of this corpus's own CWE-134 cases, confirmed by
  // a direct probe (`String.Format` fires via IR-TAINT; the byte-identical
  // `string.Format` produces zero IR-TAINT findings before this fix).
  { kind: 'sink', id: 'cs-string-format', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'Format', receiver: '^[Ss]tring$' }, argIndex: 0,
    vuln: { name: 'Externally-Controlled Format String (String.Format)', severity: 'medium', cwe: 'CWE-134',
            remediation: 'Never build the FORMAT string itself from user input; keep the format literal and pass user data only as substitution arguments.' } },
  // CWE-643 — XPath built from concatenated/tainted text.
  //
  // `receiverTypeIn` added: Juliet's OWN canonical C# CWE-643 shape
  // (confirmed via the public Juliet C# mirror this project's SARD
  // manifest pins, `CWE643_Xpath_Injection__Connect_tcp_01.cs`) names its
  // `XPathNavigator` variable `xPath` — matching neither `[Nn]av` nor
  // `[Nn]avigator`. Worse than a one-off naming miss: under
  // `--scramble-identifiers` (the ONLY mode this benchmark ever scores
  // from), EVERY local variable name becomes an opaque hash regardless of
  // what it was originally called, so a receiver match keyed purely on
  // NAME can never fire on this benchmark at all, independent of Juliet's
  // own naming choice. `receiverTypeIn` is additive (OR'd with the name
  // check, never replacing it — see `_receiverTypeConfirms`), seeded here
  // from the declared-type annotation on `XPathNavigator xPath =
  // inputXml.CreateNavigator();` (parser-cs.js's `declaredType` capture on
  // assign nodes, landed earlier this session for an unrelated task,
  // needed no changes to support this).
  { kind: 'sink', id: 'cs-xpathnavigator-select', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'Select', receiver: '[Nn]av(?:igator)?', receiverTypeIn: ['^XPathNavigator$'] }, argIndex: 0,
    vuln: { name: 'XPath Injection (XPathNavigator.Select with concatenated expression)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Use XPath variables (`XsltArgumentList`/`XPathExpression.SetContext`) instead of concatenating user input into the expression text.' } },
  { kind: 'sink', id: 'cs-xpathnavigator-evaluate', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'Evaluate', receiver: '[Nn]av(?:igator)?', receiverTypeIn: ['^XPathNavigator$'] }, argIndex: 0,
    vuln: { name: 'XPath Injection (XPathNavigator.Evaluate with concatenated expression)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Use XPath variables instead of concatenating user input into the expression text.' } },
  { kind: 'sink', id: 'cs-selectsinglenode', language: 'cs', framework: 'stdlib', match: { type: 'call', callee: 'SelectSingleNode' }, argIndex: 0,
    vuln: { name: 'XPath Injection (XmlNode.SelectSingleNode with concatenated expression)', severity: 'high', cwe: 'CWE-643',
            remediation: 'Use XPath variables instead of concatenating user input into the expression text.' } },
  // ─── SANITIZERS (C#) ─────────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'cs-html-encode',    language: 'cs', match: { type: 'call', callee: 'HtmlEncode' },     effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'cs-url-encode',     language: 'cs', match: { type: 'call', callee: 'UrlEncode' },      effect: 'strip', appliesTo: ['url'] },
  { kind: 'sanitizer', id: 'cs-path-getfullpath',language: 'cs', match: { type: 'call', callee: 'GetFullPath' },   effect: 'taintIf-not-pinned', appliesTo: ['path'] },
  // Receiver-scoped to numeric types (SARD_80_F1_SCANNER_PRD.md): `Parse` and
  // `TryParse` are extremely common bare method names across .NET — `XDocument
  // .Parse`, `JObject.Parse`, `DateTime.Parse`, `Uri`-adjacent parsers, and any
  // custom type's own `Parse` all share the name, and NONE of them coerce to a
  // non-string-injectable value the way a numeric parse does (a parsed XML/JSON
  // document's text content round-trips the original characters right back out
  // through `.ToString()`). Unscoped, this entry was already a precision bug
  // under the old demote-only semantics; it becomes an active false-negative
  // risk now that a universal tag can KILL taint outright (engine.js's
  // _isCoercionCall) — `var doc = XDocument.Parse(tainted); sink(doc.Value);`
  // would otherwise be reported clean.
  { kind: 'sanitizer', id: 'cs-int-parse',      language: 'cs',
    match: { type: 'call', callee: 'Parse', receiver: '^[Uu]?(?:[Ii]nt(?:32|64|16)?|[Ll]ong|[Dd]ouble|[Ff]loat|[Dd]ecimal|[Ss]hort|[Bb]yte|SByte)$' },
    effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'cs-int-tryparse',   language: 'cs',
    match: { type: 'call', callee: 'TryParse', receiver: '^[Uu]?(?:[Ii]nt(?:32|64|16)?|[Ll]ong|[Dd]ouble|[Ff]loat|[Dd]ecimal|[Ss]hort|[Bb]yte|SByte)$' },
    effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'cs-regex-escape',   language: 'cs', match: { type: 'call', callee: 'Escape' },         effect: 'strip', appliesTo: ['regex'] },
  { kind: 'sanitizer', id: 'cs-addwithvalue',   language: 'cs', match: { type: 'call', callee: 'AddWithValue' },   effect: 'strip', appliesTo: ['sql'] },

  // ─── SOURCES (Kotlin — Spring / Ktor) ────────────────────────────────────
  { kind: 'source', id: 'kt-request-param',    language: 'kt', framework: 'spring', match: { type: 'call', callee: 'getParameter' }, label: 'request.getParameter (Kotlin Spring)' },
  { kind: 'source', id: 'kt-request-header',   language: 'kt', framework: 'spring', match: { type: 'call', callee: 'getHeader' },    label: 'request.getHeader' },
  { kind: 'source', id: 'kt-ktor-receive',     language: 'kt', framework: 'ktor',   match: { type: 'call', callee: 'receive' },      label: 'call.receive() (Ktor)', provenance: 'http-body' },
  { kind: 'source', id: 'kt-ktor-parameters',  language: 'kt', framework: 'ktor',   match: { type: 'member', object: 'call', prop: 'parameters' }, label: 'call.parameters (Ktor)' },
  { kind: 'source', id: 'kt-env-var',          language: 'kt', framework: 'stdlib', match: { type: 'call', callee: 'getenv' },       label: 'System.getenv (Kotlin)', provenance: 'env' },

  // ─── SINKS (Kotlin) ──────────────────────────────────────────────────────
  { kind: 'sink', id: 'kt-jdbc-execute',       language: 'kt', framework: 'jdbc',   match: { type: 'call', callee: 'executeQuery' }, argIndex: 0,
    vuln: { name: 'SQL Injection (JDBC executeQuery from Kotlin)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use PreparedStatement + setX(N, v) — Kotlin string templates concatenated into SQL are still injection.' } },
  // SARD_80_F1 W4.J26: `kt-exposed-exec` and `kt-runtime-exec` (below) both
  // key on the SAME bare callee name `exec` with argIndex 0 — the only real
  // JVM-runtime overload of that name being ambiguous between Exposed's SQL
  // `.exec(sql)` and `Runtime.exec(cmd)`. Since `java`/`kt` share one
  // catalog-scoping family (see `_LANG_FAMILY` above), this ALSO matched
  // Java's own `Runtime.getRuntime().exec(cmd)` idiom — confirmed on real
  // corpus data (`sard-juliet-java-strict`'s CWE-78 command-injection test
  // files): 251 dev-split false positives, ALL misreported as
  // "SQL Injection (Exposed.exec)" on a plain OS-command-execution call,
  // with the correct `kt-runtime-exec`/CWE-78 finding never surviving
  // `dedupeFindingsWithEvidence`'s same-severity tie-break (first-inserted
  // wins). `receiverExclude` (see below) is the ONLY negative-match form
  // this catalog supports (`py-compile`'s own precedent) — excludes any
  // call whose receiver chain contains `Runtime`, `getRuntime`, or
  // `ProcessBuilder` (Java's `Runtime`/`ProcessBuilder` classes are always
  // capitalized; a bare, receiver-less `exec(sql)` — Exposed's more common
  // shape — is untouched, since `receiverExclude` can never match a call
  // with no receiver segments at all).
  { kind: 'sink', id: 'kt-exposed-exec',       language: 'kt', framework: 'exposed', match: { type: 'call', callee: 'exec', receiverExclude: 'Runtime|ProcessBuilder' },        argIndex: 0,
    vuln: { name: 'SQL Injection (Exposed.exec with raw string)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use Exposed DSL queries or named-parameter exec with a typed parameter list.' } },
  { kind: 'sink', id: 'kt-runtime-exec',       language: 'kt', framework: 'stdlib', match: { type: 'call', callee: 'exec' },         argIndex: 0,
    vuln: { name: 'Command Injection (Runtime.exec / ProcessBuilder string-form, Kotlin)', severity: 'critical', cwe: 'CWE-78',
            remediation: 'Use ProcessBuilder(listOf("cmd", "arg")) — never pass a single string to exec.' } },
  // Taint-recall PRD (80%): `readText()` is Kotlin's generic
  // "read-everything" extension function — available on File, URL, and
  // several other receiver types — so these two entries collided on every
  // call regardless of which type actually received it: a File(...)
  // .readText() spuriously ALSO fired the SSRF entry and vice versa
  // (confirmed via CVE-2022-22965-kt-ssrf, which produced both a correct
  // SSRF finding and a spurious Path Traversal one). Receiver-scoped to
  // the actual chain prefix, same as every other terminal-segment-shift
  // fix in this PRD.
  { kind: 'sink', id: 'kt-file-readtext',      language: 'kt', framework: 'stdlib', match: { type: 'call', callee: 'readText', receiver: '^File$' }, argIndex: 0,
    vuln: { name: 'Path Traversal (File(name).readText)', severity: 'high', cwe: 'CWE-22',
            remediation: 'Canonicalize: `File(name).canonicalFile` and verify path stays inside an allow-listed base.' } },
  { kind: 'sink', id: 'kt-url-readtext',       language: 'kt', framework: 'stdlib', match: { type: 'call', callee: 'readText', receiver: '^URL$' }, argIndex: 'all',
    vuln: { name: 'SSRF (URL(...).readText with user URL)', severity: 'high', cwe: 'CWE-918',
            remediation: 'Validate the URL host against an allow-list before reading.' } },
  { kind: 'sink', id: 'kt-objectinputstream', language: 'kt', framework: 'stdlib', match: { type: 'call', callee: 'readObject' },    argIndex: 'all',
    vuln: { name: 'Insecure Deserialization (ObjectInputStream.readObject, Kotlin)', severity: 'critical', cwe: 'CWE-502',
            remediation: 'Use kotlinx.serialization with explicit class allow-list.' } },

  // ─── SANITIZERS (Kotlin) ─────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'kt-html-escape',   language: 'kt', match: { type: 'call', callee: 'escapeHtml4' },  effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'kt-url-encode',    language: 'kt', match: { type: 'call', callee: 'URLEncoder' },   effect: 'strip', appliesTo: ['url'] },
  { kind: 'sanitizer', id: 'kt-int-toint',     language: 'kt', match: { type: 'call', callee: 'toInt' },        effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'kt-int-toIntOrNull',language: 'kt', match: { type: 'call', callee: 'toIntOrNull' }, effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'kt-path-canonical',language: 'kt', match: { type: 'call', callee: 'canonicalFile' },effect: 'taintIf-not-pinned', appliesTo: ['path'] },
  { kind: 'sanitizer', id: 'kt-jdbc-setstring',language: 'kt', match: { type: 'call', callee: 'setString' },    effect: 'strip', appliesTo: ['sql'] },

  // ─── SOURCES (C / C++) ─────────────────────────────────────────────────────
  { kind: 'source', id: 'cpp-getenv',  language: 'cpp', framework: null, match: { type: 'call', callee: 'getenv'  }, label: 'getenv()',  provenance: 'env' },
  { kind: 'source', id: 'cpp-recv',    language: 'cpp', framework: null, match: { type: 'call', callee: 'recv'    }, label: 'recv()',    provenance: 'network' },
  { kind: 'source', id: 'cpp-recvfrom',language: 'cpp', framework: null, match: { type: 'call', callee: 'recvfrom'}, label: 'recvfrom()',provenance: 'network' },
  { kind: 'source', id: 'cpp-read',    language: 'cpp', framework: null, match: { type: 'call', callee: 'read'    }, label: 'read()',    provenance: 'file-read' },
  { kind: 'source', id: 'cpp-fread',   language: 'cpp', framework: null, match: { type: 'call', callee: 'fread'   }, label: 'fread()',   provenance: 'file-read' },
  { kind: 'source', id: 'cpp-fgets',   language: 'cpp', framework: null, match: { type: 'call', callee: 'fgets'   }, label: 'fgets()',   provenance: 'file-read' },
  // SARD PHP corpus: fgets()/fread() are receiver-agnostic in this
  // language too (`fgets($fh)` reads from stdin/a socket/a file alike).
  // Declared AFTER the cpp entries above on purpose: `matchSource`'s
  // no-file-context callers (test/cpp-integration.test.js's own
  // "non-colliding" assertion) tiebreak same-named cross-language entries by
  // declaration order when `_languageAllowed` has no file extension to
  // filter on; a real scan always has a file path, so `_languageAllowed`
  // picks the right language regardless of this order.
  { kind: 'source', id: 'php-fgets', language: 'php', framework: 'core', match: { type: 'call', callee: 'fgets' }, label: 'fgets()', provenance: 'file-read' },
  { kind: 'source', id: 'php-fread', language: 'php', framework: 'core', match: { type: 'call', callee: 'fread' }, label: 'fread()', provenance: 'file-read' },
  { kind: 'source', id: 'cpp-gets',    language: 'cpp', framework: null, match: { type: 'call', callee: 'gets'    }, label: 'gets()',    provenance: 'stdin' },
  { kind: 'source', id: 'cpp-scanf',   language: 'cpp', framework: null, match: { type: 'call', callee: 'scanf'   }, label: 'scanf()',   provenance: 'stdin' },

  // ─── SINKS (C / C++) ───────────────────────────────────────────────────────
  { kind: 'sink', id: 'cpp-system', language: 'cpp', framework: null, match: { type: 'call', callee: 'system' }, argIndex: 0,
    vuln: { name: 'Command injection via system()', severity: 'critical', cwe: 'CWE-78', remediation: 'Use execve() with an argument vector instead of passing a shell string; never interpolate untrusted input into a command.' } },
  { kind: 'sink', id: 'cpp-popen', language: 'cpp', framework: null, match: { type: 'call', callee: 'popen' }, argIndex: 0,
    vuln: { name: 'Command injection via popen()', severity: 'critical', cwe: 'CWE-78', remediation: 'Use a pipe with execve() and an argument vector rather than a shell command string.' } },
  { kind: 'sink', id: 'cpp-execl', language: 'cpp', framework: null, match: { type: 'call', callee: 'execl' }, argIndex: 0,
    vuln: { name: 'Command injection via execl()', severity: 'critical', cwe: 'CWE-78', remediation: 'Validate the executable path against an allow-list; never build it from untrusted input.' } },
  { kind: 'sink', id: 'cpp-strcpy', language: 'cpp', framework: null, match: { type: 'call', callee: 'strcpy' }, argIndex: 1,
    vuln: { name: 'Buffer overflow via strcpy()', severity: 'high', cwe: 'CWE-120', remediation: 'Use strncpy() or snprintf() with an explicit destination size.' } },
  { kind: 'sink', id: 'cpp-strcat', language: 'cpp', framework: null, match: { type: 'call', callee: 'strcat' }, argIndex: 1,
    vuln: { name: 'Buffer overflow via strcat()', severity: 'high', cwe: 'CWE-120', remediation: 'Use strncat() or snprintf() with an explicit destination size.' } },
  { kind: 'sink', id: 'cpp-sprintf', language: 'cpp', framework: null, match: { type: 'call', callee: 'sprintf' }, argIndex: 'all',
    vuln: { name: 'Buffer overflow via sprintf()', severity: 'high', cwe: 'CWE-120', remediation: 'Use snprintf() with an explicit destination size.' } },
  { kind: 'sink', id: 'cpp-memcpy', language: 'cpp', framework: null, match: { type: 'call', callee: 'memcpy' }, argIndex: 2,
    vuln: { name: 'Buffer overflow via unchecked memcpy() length', severity: 'high', cwe: 'CWE-787', remediation: 'Bound the copy length by the destination size before copying.' } },
  { kind: 'sink', id: 'cpp-fopen', language: 'cpp', framework: null, match: { type: 'call', callee: 'fopen' }, argIndex: 0,
    vuln: { name: 'Path traversal via fopen()', severity: 'high', cwe: 'CWE-22', remediation: 'Canonicalise with realpath() and confirm the result stays within an allowed base directory.' } },
  { kind: 'sink', id: 'cpp-dlopen', language: 'cpp', framework: null, match: { type: 'call', callee: 'dlopen' }, argIndex: 0,
    vuln: { name: 'Untrusted library load via dlopen()', severity: 'critical', cwe: 'CWE-114', remediation: 'Load only from a fixed, trusted path; never build the library path from untrusted input.' } },

  // ─── SANITIZERS (C / C++) ──────────────────────────────────────────────────
  { kind: 'sanitizer', id: 'cpp-realpath', language: 'cpp', framework: null, match: { type: 'call', callee: 'realpath' }, effect: 'strip' },
  // Deliberately NOT listed as sanitizers: snprintf() and strncpy() bound the
  // COPY LENGTH, they do not touch the CONTENT. `snprintf(buf, n, "ls %s",
  // user); system(buf);` is still command injection — truncating the string
  // doesn't remove shell metacharacters. Nothing in the engine consumes
  // `effect` for a non-'sql' appliesTo today, so marking them 'strip' was
  // inert, but a future sanitizer consumer would silently turn this into a
  // false negative. realpath() stays: it genuinely canonicalises a path,
  // which is the property CWE-22 sinks care about.

  // ─── SOURCES (Rust) ───────────────────────────────────────────────────────
  // Rust's web frameworks (axum, actix-web, rocket, warp) deliver request data
  // through EXTRACTOR-TYPED parameters (`Query(q): Query<P>`, `q: web::Query<P>`),
  // not through calls on a request object, so the dominant source shape is the
  // annotation channel: `parser-rust.js` emits a `paramAnnotations` entry whose
  // `decorator` is the extractor's type name (or `RouteParam` for every plain
  // parameter of a `#[get("/…/<x>")]`-attributed rocket handler). A closure
  // handler's extractor param is lowered to a synthetic `__rs_extract__.<Type>`
  // call instead, matched by the receiver-scoped call sources below.
  { kind: 'source', id: 'rs-extract-query',      language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Query' },       label: 'Query<T> extractor (axum/actix)', provenance: 'url-param' },
  { kind: 'source', id: 'rs-extract-path',       language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Path' },        label: 'Path<T> extractor (axum/actix)',  provenance: 'path-param' },
  { kind: 'source', id: 'rs-extract-json',       language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Json' },        label: 'Json<T> extractor (axum/actix/rocket)', provenance: 'http-body' },
  { kind: 'source', id: 'rs-extract-form',       language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Form' },        label: 'Form<T> extractor (axum/actix/rocket)', provenance: 'http-body' },
  { kind: 'source', id: 'rs-extract-headermap',  language: 'rs', framework: 'web', match: { type: 'annotation', name: 'HeaderMap' },   label: 'HeaderMap extractor (axum)', provenance: 'header' },
  { kind: 'source', id: 'rs-extract-typedheader',language: 'rs', framework: 'web', match: { type: 'annotation', name: 'TypedHeader' }, label: 'TypedHeader<T> extractor (axum)', provenance: 'header' },
  { kind: 'source', id: 'rs-extract-rawquery',   language: 'rs', framework: 'web', match: { type: 'annotation', name: 'RawQuery' },    label: 'RawQuery extractor (axum)', provenance: 'url-param' },
  { kind: 'source', id: 'rs-extract-rawform',    language: 'rs', framework: 'web', match: { type: 'annotation', name: 'RawForm' },     label: 'RawForm extractor (axum)', provenance: 'http-body' },
  { kind: 'source', id: 'rs-extract-multipart',  language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Multipart' },   label: 'Multipart extractor (axum/actix)', provenance: 'http-body' },
  { kind: 'source', id: 'rs-extract-multipartform', language: 'rs', framework: 'web', match: { type: 'annotation', name: 'MultipartForm' }, label: 'MultipartForm extractor (actix)', provenance: 'http-body' },
  { kind: 'source', id: 'rs-extract-httprequest',language: 'rs', framework: 'web', match: { type: 'annotation', name: 'HttpRequest' }, label: 'HttpRequest (actix)' },
  { kind: 'source', id: 'rs-extract-request',    language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Request' },     label: 'Request<Body> (axum/hyper)' },
  { kind: 'source', id: 'rs-extract-cookiejar',  language: 'rs', framework: 'web', match: { type: 'annotation', name: 'CookieJar' },   label: 'CookieJar extractor', provenance: 'cookie' },
  { kind: 'source', id: 'rs-extract-cookies',    language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Cookies' },     label: 'Cookies extractor', provenance: 'cookie' },
  { kind: 'source', id: 'rs-extract-host',       language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Host' },        label: 'Host extractor (axum)', provenance: 'header' },
  { kind: 'source', id: 'rs-extract-originaluri',language: 'rs', framework: 'web', match: { type: 'annotation', name: 'OriginalUri' }, label: 'OriginalUri extractor (axum)', provenance: 'url-param' },
  { kind: 'source', id: 'rs-extract-rawpathparams', language: 'rs', framework: 'web', match: { type: 'annotation', name: 'RawPathParams' }, label: 'RawPathParams extractor (axum)', provenance: 'path-param' },
  { kind: 'source', id: 'rs-extract-bytes',      language: 'rs', framework: 'web', match: { type: 'annotation', name: 'Bytes' },       label: 'Bytes body extractor (axum)', provenance: 'http-body' },
  { kind: 'source', id: 'rs-route-param',        language: 'rs', framework: 'rocket', match: { type: 'annotation', name: 'RouteParam' }, label: 'route parameter of a #[get("/<x>")] handler (rocket)', provenance: 'path-param' },
  // Closure-handler extractors (`web::get().to(|q: web::Query<P>| async move { … })`).
  { kind: 'source', id: 'rs-closure-extract-query',   language: 'rs', framework: 'web', match: { type: 'call', callee: 'Query',       receiver: '^__rs_extract__$' }, label: 'Query<T> closure extractor', provenance: 'url-param' },
  { kind: 'source', id: 'rs-closure-extract-path',    language: 'rs', framework: 'web', match: { type: 'call', callee: 'Path',        receiver: '^__rs_extract__$' }, label: 'Path<T> closure extractor', provenance: 'path-param' },
  { kind: 'source', id: 'rs-closure-extract-json',    language: 'rs', framework: 'web', match: { type: 'call', callee: 'Json',        receiver: '^__rs_extract__$' }, label: 'Json<T> closure extractor', provenance: 'http-body' },
  { kind: 'source', id: 'rs-closure-extract-form',    language: 'rs', framework: 'web', match: { type: 'call', callee: 'Form',        receiver: '^__rs_extract__$' }, label: 'Form<T> closure extractor', provenance: 'http-body' },
  { kind: 'source', id: 'rs-closure-extract-headers', language: 'rs', framework: 'web', match: { type: 'call', callee: 'HeaderMap',   receiver: '^__rs_extract__$' }, label: 'HeaderMap closure extractor', provenance: 'header' },
  { kind: 'source', id: 'rs-closure-extract-request', language: 'rs', framework: 'web', match: { type: 'call', callee: 'HttpRequest', receiver: '^__rs_extract__$' }, label: 'HttpRequest closure extractor' },
  // Request-object accessors (actix `HttpRequest`, hyper/axum `Request`).
  { kind: 'source', id: 'rs-req-query-string', language: 'rs', framework: 'actix', match: { type: 'call', callee: 'query_string' }, label: 'req.query_string() (actix)', provenance: 'url-param' },
  { kind: 'source', id: 'rs-req-match-info',   language: 'rs', framework: 'actix', match: { type: 'call', callee: 'match_info' },   label: 'req.match_info() (actix)', provenance: 'path-param' },
  { kind: 'source', id: 'rs-req-cookie',       language: 'rs', framework: 'actix', match: { type: 'call', callee: 'cookie', receiver: '^(?:req|request|jar|cookies)$' }, label: 'req.cookie() (actix)', provenance: 'cookie' },
  { kind: 'source', id: 'rs-req-headers',      language: 'rs', framework: 'web',   match: { type: 'call', callee: 'headers', receiver: '^(?:req|request|parts)$' }, label: 'req.headers()', provenance: 'header' },
  { kind: 'source', id: 'rs-req-uri-query',    language: 'rs', framework: 'hyper', match: { type: 'call', callee: 'query', receiver: '^uri$' }, label: 'req.uri().query() (hyper/axum)', provenance: 'url-param' },
  // warp composes filters; the extracted value arrives as a closure parameter
  // bound (by parser-rust.js) to the receiver chain, so `warp.query`-style
  // MEMBER sources cover `warp::query().map(|q| …)` and the CALL forms cover
  // `let q = warp::query::<P>();`.
  { kind: 'source', id: 'rs-warp-query-member',  language: 'rs', framework: 'warp', match: { type: 'member', object: 'warp', prop: 'query' },  label: 'warp::query() (warp)', provenance: 'url-param' },
  { kind: 'source', id: 'rs-warp-body-member',   language: 'rs', framework: 'warp', match: { type: 'member', object: 'warp', prop: 'body' },   label: 'warp::body::* (warp)', provenance: 'http-body' },
  { kind: 'source', id: 'rs-warp-header-member', language: 'rs', framework: 'warp', match: { type: 'member', object: 'warp', prop: 'header' }, label: 'warp::header() (warp)', provenance: 'header' },
  { kind: 'source', id: 'rs-warp-path-member',   language: 'rs', framework: 'warp', match: { type: 'member', object: 'warp', prop: 'path' },   label: 'warp::path::param() (warp)', provenance: 'path-param' },
  { kind: 'source', id: 'rs-warp-query',   language: 'rs', framework: 'warp', match: { type: 'call', callee: 'query', receiver: '^warp$' },  label: 'warp::query() (warp)', provenance: 'url-param' },
  { kind: 'source', id: 'rs-warp-param',   language: 'rs', framework: 'warp', match: { type: 'call', callee: 'param', receiver: '^(?:warp|path)$' }, label: 'warp::path::param() (warp)', provenance: 'path-param' },
  { kind: 'source', id: 'rs-warp-header',  language: 'rs', framework: 'warp', match: { type: 'call', callee: 'header', receiver: '^warp$' }, label: 'warp::header() (warp)', provenance: 'header' },
  // Process environment and CLI arguments: untrusted in the same sense the
  // other languages' `getenv`/`argv` entries are.
  { kind: 'source', id: 'rs-env-var',    language: 'rs', framework: 'std', match: { type: 'call', callee: 'var',     receiver: '^env$' }, label: 'std::env::var()', provenance: 'env' },
  { kind: 'source', id: 'rs-env-var-os', language: 'rs', framework: 'std', match: { type: 'call', callee: 'var_os',  receiver: '^env$' }, label: 'std::env::var_os()', provenance: 'env' },
  { kind: 'source', id: 'rs-env-args',   language: 'rs', framework: 'std', match: { type: 'call', callee: 'args',    receiver: '^env$' }, label: 'std::env::args()', provenance: 'cli' },
  { kind: 'source', id: 'rs-env-args-os',language: 'rs', framework: 'std', match: { type: 'call', callee: 'args_os', receiver: '^env$' }, label: 'std::env::args_os()', provenance: 'cli' },

  // ─── SINKS (Rust) ─────────────────────────────────────────────────────────
  // parser-rust.js accumulates chain arguments INNERMOST-first (source order),
  // so on a builder chain like `sqlx::query(&sql).bind(x).fetch_all(pool)` the
  // SQL text is arg 0 whichever terminal method the chain ends on, and on
  // `Command::new("sh").arg("-c").arg(x).output()` the literal program name is
  // arg 0. Terminal-method entries below are receiver-scoped to the chain root.
  // `sqlx::query!(…)` keeps its `!` in the callee (`sqlx.query!`) and is never
  // matched: it is the compile-time-checked, parameterized form.
  { kind: 'sink', id: 'rs-sql-query',        language: 'rs', framework: 'sqlx/postgres/mysql/rusqlite', match: { type: 'call', callee: 'query', receiverExclude: '^(?:warp|uri|url|Url|Uri)$' }, argIndex: 0,
    vuln: { name: 'SQL Injection (query with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Keep the SQL text a literal and bind the value: `sqlx::query("SELECT * FROM t WHERE id = $1").bind(id)`, `client.query("… WHERE id = $1", &[&id])`, or `conn.query_row("… WHERE id = ?1", params![id], …)`. Never build SQL with format!/concat from request data.' } },
  { kind: 'sink', id: 'rs-sql-query-as',     language: 'rs', framework: 'sqlx', match: { type: 'call', callee: 'query_as' }, argIndex: 0,
    vuln: { name: 'SQL Injection (sqlx::query_as with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use `sqlx::query_as::<_, T>("… WHERE id = $1").bind(id)` or the compile-checked `sqlx::query_as!(T, "… $1", id)`.' } },
  { kind: 'sink', id: 'rs-sql-query-scalar', language: 'rs', framework: 'sqlx', match: { type: 'call', callee: 'query_scalar' }, argIndex: 0,
    vuln: { name: 'SQL Injection (sqlx::query_scalar with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use `sqlx::query_scalar("… WHERE id = $1").bind(id)` or `sqlx::query_scalar!`.' } },
  { kind: 'sink', id: 'rs-sql-raw-sql',      language: 'rs', framework: 'sqlx', match: { type: 'call', callee: 'raw_sql' }, argIndex: 0,
    vuln: { name: 'SQL Injection (sqlx::raw_sql)', severity: 'critical', cwe: 'CWE-89',
            remediation: '`raw_sql` cannot bind parameters; switch to `sqlx::query("…$1").bind(value)` for anything derived from input.' } },
  { kind: 'sink', id: 'rs-sql-diesel-sql-query', language: 'rs', framework: 'diesel', match: { type: 'call', callee: 'sql_query' }, argIndex: 0,
    vuln: { name: 'SQL Injection (diesel::sql_query with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Bind with `diesel::sql_query("… WHERE id = $1").bind::<Integer, _>(id)`, or use the typed query DSL instead of raw SQL.' } },
  { kind: 'sink', id: 'rs-sql-diesel-sql',   language: 'rs', framework: 'diesel', match: { type: 'call', callee: 'sql', receiver: '^(?:diesel|dsl)$' }, argIndex: 0,
    vuln: { name: 'SQL Injection (diesel::dsl::sql fragment from input)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'A `sql()` fragment is spliced verbatim; keep it a literal and pass values via `.bind()` or the typed DSL.' } },
  { kind: 'sink', id: 'rs-sql-execute',      language: 'rs', framework: 'rusqlite/postgres/mysql', match: { type: 'call', callee: 'execute', receiverExclude: '^(?:Command|cmd|command|process)$' }, argIndex: 0,
    vuln: { name: 'SQL Injection (execute with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Keep the statement a literal and bind: `conn.execute("INSERT INTO t (a) VALUES (?1)", params![a])` / `client.execute("… $1", &[&a])`.' } },
  { kind: 'sink', id: 'rs-sql-execute-batch',language: 'rs', framework: 'rusqlite', match: { type: 'call', callee: 'execute_batch' }, argIndex: 0,
    vuln: { name: 'SQL Injection (execute_batch with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: '`execute_batch` runs unparameterized SQL; split into single `execute` calls with `params![…]` for any value from input.' } },
  { kind: 'sink', id: 'rs-sql-batch-execute',language: 'rs', framework: 'postgres', match: { type: 'call', callee: 'batch_execute' }, argIndex: 0,
    vuln: { name: 'SQL Injection (batch_execute with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: '`batch_execute` takes no parameters; use `client.execute("… $1", &[&value])` for input-derived values.' } },
  { kind: 'sink', id: 'rs-sql-prepare',      language: 'rs', framework: 'rusqlite/postgres', match: { type: 'call', callee: 'prepare' }, argIndex: 0,
    vuln: { name: 'SQL Injection (prepare with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Preparing a statement does not parameterize text that was already interpolated. Use `?1`/`$1` placeholders in a literal and pass values at execution time.' } },
  { kind: 'sink', id: 'rs-sql-prepare-cached',language: 'rs', framework: 'rusqlite', match: { type: 'call', callee: 'prepare_cached' }, argIndex: 0,
    vuln: { name: 'SQL Injection (prepare_cached with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use `?1` placeholders in a literal statement and pass values via `params![…]`.' } },
  { kind: 'sink', id: 'rs-sql-query-row',    language: 'rs', framework: 'rusqlite', match: { type: 'call', callee: 'query_row' }, argIndex: 0,
    vuln: { name: 'SQL Injection (query_row with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Use `conn.query_row("SELECT … WHERE id = ?1", params![id], |r| …)`.' } },
  { kind: 'sink', id: 'rs-sql-query-map',    language: 'rs', framework: 'rusqlite', match: { type: 'call', callee: 'query_map', receiver: '^(?:conn|db|connection|stmt)$' }, argIndex: 0,
    vuln: { name: 'SQL Injection (query_map with runtime-built SQL)', severity: 'critical', cwe: 'CWE-89',
            remediation: 'Prepare a literal statement with `?1` placeholders and pass values via `params![…]`.' } },
  ...['fetch_all', 'fetch_one', 'fetch_optional', 'fetch', 'fetch_many', 'bind', 'persistent'].map(method => (
    { kind: 'sink', id: `rs-sqlx-chain-${method}`, language: 'rs', framework: 'sqlx', match: { type: 'call', callee: method, receiver: '^(?:query|query_as|query_scalar|raw_sql|sql_query)$' }, argIndex: 0,
      vuln: { name: `SQL Injection (sqlx query chain .${method} with runtime-built SQL)`, severity: 'critical', cwe: 'CWE-89',
              remediation: 'Keep the SQL literal and bind values: `sqlx::query("SELECT * FROM t WHERE id = $1").bind(id).fetch_all(pool)`; only the placeholder form is parameterized.' } }
  )),
  // Command injection. `Command::new(<tainted>)` is always dangerous (the
  // program itself comes from input). Everything else is only shell-interpreted
  // when the program is a literal shell (`sh -c`), gated by requireLiteralArg on
  // arg 0 (the innermost `Command::new` argument); `Command::new("ls").arg(x)`
  // never invokes a shell and does not fire.
  { kind: 'sink', id: 'rs-command-new-program', language: 'rs', framework: 'std::process', match: { type: 'call', callee: 'new', receiver: '^Command$' }, argIndex: 0,
    vuln: { name: 'Command Injection (Command::new with input-derived program)', severity: 'high', cwe: 'CWE-78',
            remediation: 'Resolve the program from a fixed allow-list (`match name { "ls" => "/bin/ls", … }`) instead of passing request data to `Command::new`.' } },
  ...['arg', 'args', 'output', 'status', 'spawn', 'env', 'current_dir', 'stdin', 'stdout', 'stderr'].map(method => (
    { kind: 'sink', id: `rs-command-shell-${method}`, language: 'rs', framework: 'std::process',
      match: { type: 'call', callee: method, receiver: '^Command$', requireLiteralArg: { index: 0, pattern: '^"(?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|ksh)"$|^"cmd(?:\\.exe)?"$|^"powershell(?:\\.exe)?"$|^"pwsh"$' } }, argIndex: 'all',
      vuln: { name: 'Command Injection (Command::new("sh").arg("-c") with input-derived arguments)', severity: 'critical', cwe: 'CWE-78',
              remediation: 'Drop the shell: `Command::new("ping").arg("-c").arg("1").arg(&host)` passes argv directly and never interprets metacharacters. If a shell is unavoidable, allow-list the value or quote it with `shell_escape::escape`.' } }
  )),
  // Path traversal: std::fs / tokio::fs / async_std::fs free functions, and
  // File / OpenOptions constructors. `Path::new(x).join(y)` is not itself a
  // sink; the access is. A canonicalize + starts_with containment check in the
  // sink window is recognized by engine.js's dropGuardedFindings.
  ...['read', 'read_to_string', 'read_dir', 'write', 'remove_file', 'remove_dir', 'remove_dir_all', 'create_dir', 'create_dir_all', 'copy', 'rename', 'hard_link', 'symlink', 'metadata', 'read_link', 'set_permissions'].map(method => (
    { kind: 'sink', id: `rs-fs-${method}`, language: 'rs', framework: 'std::fs', match: { type: 'call', callee: method, receiver: '^fs$' }, argIndex: 'all',
      vuln: { name: `Path Traversal (fs::${method} with input-derived path)`, severity: 'high', cwe: 'CWE-22',
              remediation: 'Join onto a fixed base, canonicalize, and reject anything outside it: `let p = base.join(name).canonicalize()?; if !p.starts_with(&base) { return Err(…) }`. Reject `..` and absolute paths before use.' } }
  )),
  ...['open', 'create', 'create_new', 'options'].map(method => (
    { kind: 'sink', id: `rs-file-${method}`, language: 'rs', framework: 'std::fs', match: { type: 'call', callee: method, receiver: '^(?:File|OpenOptions)$' }, argIndex: 0,
      vuln: { name: `Path Traversal (File::${method} with input-derived path)`, severity: 'high', cwe: 'CWE-22',
              remediation: 'Canonicalize the joined path and verify `starts_with(base)` before opening; or map the input to a fixed set of known file names.' } }
  )),
  // Reflected XSS: an HTML body built from input. `HttpResponse::Ok().body(x)`
  // (actix), `Html(x)` (axum), `RawHtml(x)` (rocket), `warp::reply::html(x)`.
  { kind: 'sink', id: 'rs-actix-body', language: 'rs', framework: 'actix', match: { type: 'call', callee: 'body', receiver: '^(?:HttpResponse|HttpResponseBuilder|Response)$' }, argIndex: 'all',
    vuln: { name: 'Cross-Site Scripting (response body built from input)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Escape before interpolating: `html_escape::encode_text(&name)`, or render through an auto-escaping template engine (askama, tera) instead of `format!` into the body.' } },
  { kind: 'sink', id: 'rs-axum-html', language: 'rs', framework: 'axum', match: { type: 'call', callee: 'Html', receiverExclude: '^__rs_extract__$' }, argIndex: 0,
    vuln: { name: 'Cross-Site Scripting (axum Html response built from input)', severity: 'high', cwe: 'CWE-79',
            remediation: '`Html(format!(…))` sends the string verbatim. Escape with `html_escape::encode_text` or return an askama/maud template, which escapes by default.' } },
  { kind: 'sink', id: 'rs-rocket-rawhtml', language: 'rs', framework: 'rocket', match: { type: 'call', callee: 'RawHtml' }, argIndex: 0,
    vuln: { name: 'Cross-Site Scripting (rocket RawHtml response built from input)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Return a `Template::render` (auto-escaped) or escape the value with `html_escape::encode_text` before wrapping it in `RawHtml`.' } },
  { kind: 'sink', id: 'rs-warp-reply-html', language: 'rs', framework: 'warp', match: { type: 'call', callee: 'html', receiver: '^reply$' }, argIndex: 0,
    vuln: { name: 'Cross-Site Scripting (warp::reply::html built from input)', severity: 'high', cwe: 'CWE-79',
            remediation: 'Escape with `html_escape::encode_text` or render an auto-escaping template before `warp::reply::html`.' } },
  // SSRF: outbound HTTP clients given an input-derived URL.
  ...['get', 'post', 'put', 'patch', 'delete', 'head', 'request'].map(method => (
    { kind: 'sink', id: `rs-http-client-${method}`, language: 'rs', framework: 'reqwest/ureq', match: { type: 'call', callee: method, receiver: '^(?:reqwest|ureq|isahc|surf|Client|client|http_client|http)$' }, argIndex: 'all',
      vuln: { name: `Server-Side Request Forgery (HTTP client ${method} with input-derived URL)`, severity: 'high', cwe: 'CWE-918',
              remediation: 'Parse with `url::Url::parse`, then allow-list the scheme and host (and reject loopback/RFC1918/169.254.169.254) before the request is sent.' } }
  )),
  // Open redirect.
  ...['to', 'temporary', 'permanent', 'see_other', 'found', 'moved'].map(method => (
    { kind: 'sink', id: `rs-redirect-${method}`, language: 'rs', framework: 'web', match: { type: 'call', callee: method, receiver: '^Redirect$' }, argIndex: 0,
      vuln: { name: `Open Redirect (Redirect::${method} with input-derived target)`, severity: 'medium', cwe: 'CWE-601',
              remediation: 'Only redirect to relative paths you validate (`target.starts_with(\'/\') && !target.starts_with("//")`) or to hosts on an allow-list.' } }
  )),
  { kind: 'sink', id: 'rs-actix-insert-header', language: 'rs', framework: 'actix', match: { type: 'call', callee: 'insert_header', receiver: '^HttpResponse$' }, argIndex: 'all',
    vuln: { name: 'Header Injection / Open Redirect (response header set from input)', severity: 'medium', cwe: 'CWE-113',
            remediation: 'Validate the value against an allow-list and strip CR/LF; for Location headers only allow relative paths or allow-listed hosts.' } },
  // Log injection (low): request data written into structured logs unchanged.
  ...['info', 'warn', 'error', 'debug', 'trace'].map(macro => (
    { kind: 'sink', id: `rs-log-${macro}`, language: 'rs', framework: 'log/tracing', match: { type: 'call', callee: `${macro}!` }, argIndex: 0,
      vuln: { name: `Log Injection (${macro}! with input-derived content)`, severity: 'low', cwe: 'CWE-117',
              remediation: 'Log input as a structured field (`tracing::info!(user = %name, "login")`) or strip CR/LF so a request cannot forge log lines.' } }
  )),
  // Deserialization of input with format-level object construction.
  ...['from_slice', 'from_reader', 'from_str'].map(method => (
    { kind: 'sink', id: `rs-serde-pickle-${method}`, language: 'rs', framework: 'serde_pickle', match: { type: 'call', callee: method, receiver: '^serde_pickle$' }, argIndex: 0,
      vuln: { name: `Deserialization of Untrusted Data (serde_pickle::${method})`, severity: 'medium', cwe: 'CWE-502',
              remediation: 'Pickle can encode arbitrary object construction; deserialize input with serde_json/serde into a concrete typed struct instead.' } }
  )),
  { kind: 'sink', id: 'rs-bincode-deserialize', language: 'rs', framework: 'bincode', match: { type: 'call', callee: 'deserialize', receiver: '^bincode$' }, argIndex: 0,
    vuln: { name: 'Deserialization of Untrusted Data (bincode::deserialize without size limits)', severity: 'medium', cwe: 'CWE-502',
            remediation: 'Use `bincode::DefaultOptions::new().with_limit(MAX)` so a length prefix from input cannot drive a huge allocation, and deserialize into a concrete type.' } },
  // Unbounded allocation driven by input.
  { kind: 'sink', id: 'rs-with-capacity', language: 'rs', framework: 'std', match: { type: 'call', callee: 'with_capacity', receiver: '^(?:Vec|String|HashMap|HashSet|VecDeque|BTreeMap)$' }, argIndex: 0,
    vuln: { name: 'Uncontrolled Resource Consumption (with_capacity sized by input)', severity: 'medium', cwe: 'CWE-770',
            remediation: 'Clamp the requested size: `Vec::with_capacity(n.min(MAX_ITEMS))`, or grow lazily with `Vec::new()` and push.' } },

  // ─── SANITIZERS (Rust) ────────────────────────────────────────────────────
  // `x.parse::<i64>()` is a numeric parse; `Url::parse` is not a sanitizer of
  // anything, so it is excluded by receiver.
  { kind: 'sanitizer', id: 'rs-parse-numeric', language: 'rs', match: { type: 'call', callee: 'parse', receiverExclude: '^(?:Url|Uri|url|reqwest|Path|PathBuf|serde_json|json|toml|serde_yaml)$' }, effect: 'strip', appliesTo: ['*'] },
  { kind: 'sanitizer', id: 'rs-html-escape-encode-text', language: 'rs', match: { type: 'call', callee: 'encode_text' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'rs-html-escape-encode-safe', language: 'rs', match: { type: 'call', callee: 'encode_safe' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'rs-html-escape-attr', language: 'rs', match: { type: 'call', callee: 'encode_double_quoted_attribute' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'rs-ammonia-clean', language: 'rs', match: { type: 'call', callee: 'clean', receiver: '^ammonia$' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'rs-askama-escape', language: 'rs', match: { type: 'call', callee: 'escape', receiver: '^(?:askama|v_htmlescape|html_escape|tera)$' }, effect: 'strip', appliesTo: ['xss'] },
  { kind: 'sanitizer', id: 'rs-shell-escape', language: 'rs', match: { type: 'call', callee: 'escape', receiver: '^shell_escape$' }, effect: 'strip', appliesTo: ['cmd'] },
  { kind: 'sanitizer', id: 'rs-shlex-quote', language: 'rs', match: { type: 'call', callee: 'quote', receiver: '^shlex$' }, effect: 'strip', appliesTo: ['cmd'] },
  { kind: 'sanitizer', id: 'rs-shlex-try-quote', language: 'rs', match: { type: 'call', callee: 'try_quote', receiver: '^shlex$' }, effect: 'strip', appliesTo: ['cmd'] },
  { kind: 'sanitizer', id: 'rs-sanitize-filename', language: 'rs', match: { type: 'call', callee: 'sanitize', receiver: '^sanitize_filename$' }, effect: 'strip', appliesTo: ['path'] },
  { kind: 'sanitizer', id: 'rs-path-file-name', language: 'rs', match: { type: 'call', callee: 'file_name' }, effect: 'strip', appliesTo: ['path'] },
  { kind: 'sanitizer', id: 'rs-percent-encode', language: 'rs', match: { type: 'call', callee: 'utf8_percent_encode' }, effect: 'strip', appliesTo: ['url'] },
];

// ─── Expanded sanitizer catalog (v0.65.0) ────────────────────────────────
// ~450 additional entries across JS / Python / Java / Ruby / PHP / Go.
// Lives in catalog-expanded.js to keep the diff reviewable. Merged into
// the main CATALOG below so the indexer treats them identically.
import { AsyncLocalStorage } from 'node:async_hooks';
import { EXPANDED_SANITIZERS } from './catalog-expanded.js';
import { HASKELL_CATALOG } from './catalog-haskell.js';
import { FRAMEWORK_MODELS } from './catalog-framework-models.js';
import { cppExtRe } from '../ir/parser-cpp.js';
import { libraryMode, isByDesignParamName, librarySourcesSuppressed } from './library-sources.js';

// Language-scope guard. `file` is optional — when absent, behavior is
// unchanged from before this guard existed (every entry is allowed).
//
// Table-driven across all nine catalog languages (Phase 2). Extension sets
// MUST equal the ones ir/index.js uses to dispatch each parser. Narrower
// silently drops true positives; wider re-opens the cross-language leak that
// put a js DOM rule on Python files in Phase 1 (the `js-document-write` sink
// fired on `sys.stderr.write(...)` / `fh.write(...)` because callee matching
// is by bare name). phase2-scoping.test.js pins both directions against the
// real dispatch source in ir/index.js.
//
// A language with NO entry here stays permissive (matches unconditionally) —
// that makes this table additive and means it cannot regress a language
// before its mapping exists.
const _LANG_EXT = {
  js:   /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i,
  py:   /\.py$/i,
  cs:   /\.cs$/i,
  kt:   /\.kt$/i,
  go:   /\.go$/i,
  php:  /\.(?:php|phtml)$/i,
  rb:   /\.rb$/i,
  java: /\.java$/i,
  rs:   /\.rs$/i,
  hs:   /\.(?:hs|lhs)$/i,
};

// cpp delegates to cppExtRe() rather than duplicating a literal set, so it
// stays in lockstep with the parser dispatch in ir/index.js.
export function _languageExtensions() {
  return { ..._LANG_EXT, cpp: cppExtRe() };
}

// ─── Runtime families ─────────────────────────────────────────────────────
// A catalog `language` names a catalog *dialect*, not a file type. The two are
// usually the same thing, but not always: `java` and `kt` are two dialects over
// ONE runtime with ONE library surface. Kotlin code calls the Java standard
// library, JDBC, Hibernate and the servlet API constantly, and Java code can
// call Kotlin stdlib extensions — so scoping each dialect to its own extension
// alone silently deletes real detections in both directions.
//
// It did exactly that: after the per-language scoping landed, `.kt` files
// stopped matching 12 `java`-language sinks (executeUpdate, execute,
// prepareStatement, addBatch, createQuery, createSQLQuery, createNativeQuery,
// File, search, compile, sendRedirect, parse) and 4 `java` sources
// (getCookies, getInputStream, getReader, getProperty), and `.java` files
// stopped matching `readText`. A `.kt` file with
// `val q = req.getParameter("q"); stmt.executeUpdate(q)` went from 1 IR-TAINT
// finding to 0 — JDBC/Hibernate SQLi, servlet open-redirect and XXE going
// silent in Kotlin.
//
// So scoping is by FAMILY, not by dialect: an entry may match any file
// extension belonging to any dialect in its family. A dialect absent from this
// map is its own family (the common case). Keep this a declarative map rather
// than a conditional in `_languageAllowed` — the whole point is that the next
// person reading it sees "these dialects share a runtime" without having to
// reverse-engineer a special case. `phase2-scoping.test.js` pins the
// cross-family behaviour directly (executeUpdate on .kt, readText on .java);
// the extension-set equality test cannot catch a family error, because the
// extension sets were never wrong — the one-dialect-one-file-type assumption
// was.
const _LANG_FAMILY = {
  java: ['java', 'kt'],   // JVM
  kt:   ['java', 'kt'],   // JVM
};

// Extension regexes a given catalog language is allowed to match against.
export function _languageFamilyExtensions(language) {
  const all = _languageExtensions();
  const dialects = _LANG_FAMILY[language] || [language];
  return dialects.map(d => all[d]).filter(Boolean);
}

function _languageAllowed(entry, file) {
  if (!file) return true;
  const res = _languageFamilyExtensions(entry.language);
  if (!res.length) return true;       // unmapped language stays permissive
  return res.some(re => re.test(file));
}

// Receiver constraint (`match.receiver`), evaluated against the object chain
// of a member-call callee. Exists because callee matching is by bare NAME:
// `js-document-write` matches `write`, which is `document.write` (a real DOM
// XSS sink) but equally `process.stdout.write`, `fh.write`, `stream.write`.
// An entry that declares `receiver` only fires when some segment of its
// receiver chain matches — a bare `write(x)` with no receiver never fires.
//
// Segments are collected from both expression callees (member chains) and
// string callees (dotted names from the Go / C++ parsers).
function _receiverSegments(calleeExpr) {
  const segs = [];
  if (typeof calleeExpr === 'string') {
    const parts = calleeExpr.split('.');
    parts.pop();                       // drop the method name itself
    return parts;
  }
  if (!calleeExpr || calleeExpr.kind !== 'member') return segs;
  let cur = calleeExpr.object;
  let depth = 0;
  while (cur && depth++ < 8) {
    if (cur.kind === 'ident') { segs.push(cur.name); break; }
    if (cur.kind === 'member') { if (typeof cur.prop === 'string') segs.push(cur.prop); cur = cur.object; continue; }
    if (cur.kind === 'call') { cur = cur.callee; continue; }
    break;
  }
  return segs;
}
function _receiverAllowed(entry, calleeExpr) {
  const pat = entry.match && entry.match.receiver;
  // `receiverBase` (optional, additive) requires a SECOND, independent
  // segment match — e.g. `receiver` pins the property name (`headers`,
  // `args`) while `receiverBase` pins the object it hangs off (`request`,
  // `req`). Both are satisfied independently against the segment set (order
  // doesn't matter — `self.request.args.get()` has `request` in the chain
  // just like `request.args.get()` does), so a bare `args.get(...)` on an
  // unrelated local (`args = parse(); args.get("cmd")`) fails the base check
  // even though it still matches `receiver` on its own. Existing entries
  // that only set `receiver` are unaffected.
  const basePat = entry.match && entry.match.receiverBase;
  // `receiverExclude` (Taint-recall PRD 80%, cross-cutting engine fix
  // follow-up): the ONLY negative form — `receiver`/`receiverBase` can only
  // ever REQUIRE a match (see the R6 comment block below), which cannot
  // express "fire on a bare call, but not on THIS specific receiver."
  // `py-compile` needs exactly that: Python's dangerous `compile()` builtin
  // (`compile(source, filename, mode)`, equivalent to eval when followed by
  // exec) is called BARE, with no receiver — but the catalog's bare-name
  // matching (`_calleeIndexHits`, last-segment fallback) makes the SAME
  // catalog key also match `re.compile(pattern)`, an ordinary regex
  // compilation with no code-execution capability whatsoever. Confirmed via
  // this project's own self-scan (`scripts/_compliance_lib.py`) once the
  // receiver-taint engine fix (`_calleeReceiverTainted`) started correctly
  // propagating taint through `.get()`-style no-arg-adjacent calls on a
  // tainted dict/file-read chain — the sink itself was always mismatched,
  // the engine fix just gave taint a path to reach it. Unlike `receiver`/
  // `receiverBase`, which reject a BARE call outright (`segs.length === 0`
  // -> false) once either is set, `receiverExclude` is checked FIRST and
  // independently — a bare call (no segments) can never match an exclude
  // pattern, so `receiverExclude` alone never blocks the no-receiver case
  // it exists to preserve.
  const excludePat = entry.match && entry.match.receiverExclude;
  if (!pat && !basePat && !excludePat) return true;
  const segs = _receiverSegments(calleeExpr);
  if (excludePat && segs.some((s) => new RegExp(excludePat).test(String(s)))) return false;
  if (!pat && !basePat) return true;
  if (!segs.length) return false;      // bare `write(x)` — not a DOM call
  if (pat && !segs.some((s) => new RegExp(pat).test(String(s)))) return false;
  if (basePat && !segs.some((s) => new RegExp(basePat).test(String(s)))) return false;
  return true;
}

// PRD R6 (docs/DETECTION_GAP_REMEDIATION_PRD.md): a SECOND, independent
// receiver constraint — this one checked against the CHA-INFERRED TYPE of
// the receiver (computed by the caller, engine.js's `_receiverTypeFor`), not
// the textual receiver-chain segments `_receiverAllowed` above checks. The
// two are complementary: `_receiverAllowed`'s `match.receiver` regex can only
// ever see the SOURCE TEXT of the call site (`db.query` vs `cache.query` —
// both pass any receiver regex that doesn't special-case exact names); this
// gate can additionally use a resolved class/variable-type hint, so a bare
// `.query()` on something confidently NOT database-shaped can be excluded
// without hand-listing every possible non-DB variable name as a `receiver`
// exclusion (which `_receiverAllowed`'s regex form cannot express at all —
// it only expresses required patterns, never forbidden ones).
//
// Unknown != clean: a null/undefined receiverType (CHA could not resolve
// anything for this call site) NEVER suppresses a match — only a receiver
// type that was confidently resolved and does not appear in the entry's
// `receiverTypeIn` allow-list does. An entry with no `receiverTypeIn` is
// completely unaffected by this gate (returns true unconditionally), exactly
// like `_receiverAllowed` when neither `receiver` nor `receiverBase` is set.
//
// The vocabulary patterns are deliberately UNANCHORED (substring, case-
// insensitive). They were originally written `^(?:db|pool|conn…)$` back when
// the value reaching this gate could be a bare variable/field NAME. It no
// longer can — after the whole-branch-review fix, `_receiverTypeFor` only
// ever yields a real `classOfVar`-resolved CLASS name — and real class names
// are compound: `DatabaseConnection`, `PrismaClient`, `MySQLConnection` all
// failed the exact-anchored form and were silently suppressed, while only a
// class literally named `Db` survived. Substring matching is the honest
// shape for a vocabulary check over compound identifiers. `rb-erb-new`
// stays anchored (`^ERB$`) because it names ONE exact class, not a
// vocabulary. Over-matching here is the safe direction: it only ever
// *permits* a match the pattern layer already made.
function _receiverTypeAllowed(entry, receiverType) {
  // `receiverTypeExclude` is the NEGATIVE counterpart of `receiverTypeIn`: a
  // confidently resolved receiver type that matches it removes the entry. An
  // unresolved type (null) never excludes, so the conservative behaviour is
  // unchanged whenever the engine cannot tell. `js-exec` uses it to drop a
  // RegExp's `.exec()`, which shares its method name with child_process.exec.
  const ex = entry.match && entry.match.receiverTypeExclude;
  if (ex && ex.length && receiverType && ex.some((p) => new RegExp(p).test(String(receiverType)))) return false;
  const pats = entry.match && entry.match.receiverTypeIn;
  if (!pats || !pats.length) return true;
  if (!receiverType) return true;
  return pats.some((p) => new RegExp(p, 'i').test(String(receiverType)));
}

// PRD SARD_80_F1 §9/§15.1 ("type-aware precision"): a CONFIDENT positive
// match against `match.receiverTypeIn`, as opposed to `_receiverTypeAllowed`'s
// permissive "unknown or matches" check above. Used to let a CHA-resolved
// allocation type (`let x = new DirectorySearcher()`) satisfy an entry's
// receiver constraint EVEN WHEN the receiver's own NAME fails
// `match.receiver` — e.g. `var ds = new DirectorySearcher(); ds.Filter = …`
// is exactly as real as the `searcher.Filter = …` shape the name regex was
// written for, and identifier-scrambled/adversarial-holdout scanning must
// not depend on which one a given codebase happens to use. Returns false
// (never a fallback to "permit") whenever the type is unresolved or the
// entry has no `receiverTypeIn` at all — this function only ever ADDS a
// positive signal, it never substitutes for "unknown".
function _receiverTypeConfirms(entry, receiverType) {
  const pats = entry.match && entry.match.receiverTypeIn;
  if (!pats || !pats.length || !receiverType) return false;
  return pats.some((p) => new RegExp(p, 'i').test(String(receiverType)));
}

// Merge the expanded sanitizer catalog. We dedupe on `id` (case-insensitive)
// so a base-catalog entry always wins over a same-id expanded one — the base
// catalog is the curated/blessed surface; the expansion is additive coverage.
{
  const _ids = new Set();
  for (const e of CATALOG) if (e && e.id) _ids.add(String(e.id).toLowerCase());
  for (const e of EXPANDED_SANITIZERS) {
    if (!e || !e.id) continue;
    const k = String(e.id).toLowerCase();
    if (_ids.has(k)) continue;       // base catalog wins on id collision
    _ids.add(k);
    CATALOG.push(e);
  }
  // Framework request sources and sinks (catalog-framework-models.js). Same id rule: a base entry wins.
  for (const e of FRAMEWORK_MODELS) { const k = String(e.id).toLowerCase(); if (_ids.has(k)) continue; _ids.add(k); CATALOG.push(e); }
  // Haskell models (generated from language/haskell-models.js). Entries are import-qualified.
  for (const e of HASKELL_CATALOG) { const k = String(e.id).toLowerCase(); if (_ids.has(k)) continue; _ids.add(k); CATALOG.push(e); }
}

// Provenance defaults (Sentinel-parity audit P1-10):
//
// Every catalog entry is implicitly `source: 'official'` (curated by this
// repo's maintainers, drawn from upstream framework docs). Future community
// contributions or LLM-inferred entries will carry `source: 'community'` or
// `source: 'inferred'`. Operators who want to opt OUT of non-official
// entries set `AGENTIC_SECURITY_CATALOG_OFFICIAL_ONLY=1`.
//
// We default-stamp `source: 'official'` on entries that don't have one so
// existing callers keep working.
for (const e of CATALOG) {
  if (!e.source) e.source = 'official';
}

// Premortem 3R-10: OFFICIAL_ONLY was captured ONCE at module load, baked
// into the prebuilt indexes. A caller that sets the env var just before
// running a scan (e.g., a CI lane that wants strict-mode just for this one
// invocation) was silently ignored. Now the indexes hold ALL entries; the
// filter runs per-match by reading the env each call.
const CALLEE_INDEX = new Map();
const MEMBER_INDEX = new Map();
const GLOBAL_INDEX = new Map();
const ANNOTATION_INDEX = new Map();
for (const e of CATALOG) {
  if (!e.match) continue;
  if (e.match.type === 'call' && e.match.callee && e.match.callee !== '*') {
    const k = e.match.callee;
    if (!CALLEE_INDEX.has(k)) CALLEE_INDEX.set(k, []);
    CALLEE_INDEX.get(k).push(e);
  } else if (e.match.type === 'member' && e.match.object && e.match.prop) {
    const k = `${e.match.object}.${e.match.prop}`;
    if (!MEMBER_INDEX.has(k)) MEMBER_INDEX.set(k, []);
    MEMBER_INDEX.get(k).push(e);
  } else if (e.match.type === 'global' && e.match.name) {
    // Globals (PHP superglobals, rails params/session, JS location) were
    // indexed nowhere, so matchSource could never return one — every entry
    // declared this way was dead. Keyed by the bare name the source appears
    // under in code.
    const k = e.match.name;
    if (!GLOBAL_INDEX.has(k)) GLOBAL_INDEX.set(k, []);
    GLOBAL_INDEX.get(k).push(e);
  } else if (e.match.type === 'annotation' && e.match.name) {
    const k = e.match.name;
    if (!ANNOTATION_INDEX.has(k)) ANNOTATION_INDEX.set(k, []);
    ANNOTATION_INDEX.get(k).push(e);
  }
}

function isOfficialOnlyMode() {
  return process.env.AGENTIC_SECURITY_CATALOG_OFFICIAL_ONLY === '1';
}

// Premortem 4R-4: the per-match `filter()` allocated a fresh array on every
// taint-engine lookup. On a 100-file Java codebase this was millions of
// allocations. Memoize by entries-identity; bump a generation counter when
// the env mode changes so a mid-process toggle invalidates cleanly.
let _modeGeneration = 0;
let _lastMode = null;
const _filterCache = new WeakMap();
function filterByProvenance(entries) {
  const mode = isOfficialOnlyMode();
  if (!mode) {
    // Project-declared entries belong to the scan that registered them (see scanOwner); another scan in the same process never matches them.
    if (_PROJECT_ENTRIES.size === 0) return entries;
    const me = scanOwner.getStore();
    return entries.some((e) => e.source === 'project' && e.owner !== me) ? entries.filter((e) => e.source !== 'project' || e.owner === me) : entries;
  }
  if (mode !== _lastMode) {
    _modeGeneration++;
    _lastMode = mode;
  }
  const cached = _filterCache.get(entries);
  if (cached && cached.gen === _modeGeneration) return cached.list;
  const list = entries.filter(e => e.source === 'official');
  _filterCache.set(entries, { gen: _modeGeneration, list });
  return list;
}

// Round-1 fix follow-up: the PHP IR frontend (parser-php.js `_lowerExpr`)
// keeps the `$` sigil on variable idents — `$_GET['cmd']` lowers to
// `{ kind:'member', object:{ kind:'ident', name:'$_GET' }, prop:'cmd' }` —
// but the catalog's global entries are keyed without it (`_GET`). Every
// real PHP superglobal therefore missed GLOBAL_INDEX even after it was
// indexed, and the earlier synthetic-ident unit tests (which built their
// own sigil-free `{ kind:'ident', name:'_GET' }` nodes) could not catch
// this because they never exercised the real parser's output.
//
// Fixed by normalizing at the lookup, not by re-keying all five PHP
// entries with a `$`: the catalog's `match.name` is the single spot that
// already reads naturally for every other language (Ruby `params`, JS
// `location` carry no sigil), and a lookup-side strip keeps that uniform
// — a future language whose IR *does* prefix variables doesn't need its
// own catalog dialect. Ruby (`params`, `cookies`, `session`, `ENV`) and JS
// (`location`) were checked against their real parsers in this round and
// need no such stripping — confirmed no sigil or other prefix there.
function _globalKey(name) {
  return typeof name === 'string' && name.charCodeAt(0) === 36 /* '$' */ ? name.slice(1) : name;
}

// PRD R4a (docs/DETECTION_GAP_REMEDIATION_PRD.md): this module's own shape
// contract above documents two callee forms — 'name' (bare, matched by last
// segment) and 'name.foo' (matched by FULL PATH) — but both lookup sites
// used to reduce every callee to its last segment unconditionally, so an
// entry indexed under a full dotted key (catalog-expanded.js's `san()`
// helper builds many: 'Encode.forHtml', 'pg.escapeLiteral',
// 'filepath.Clean', ...) could never be retrieved. An entry lives under
// exactly one CALLEE_INDEX key (its own `match.callee`, dotted or bare), so
// looking up both the full path and the last segment and concatenating
// hits never double-counts — it just also finds entries the last-segment
// key alone was missing.
function _calleeIndexHits(calleeExpr) {
  let last = null;
  let full = null;
  if (typeof calleeExpr === 'string') {
    full = calleeExpr;
    last = calleeExpr.includes('.') ? calleeExpr.slice(calleeExpr.lastIndexOf('.') + 1) : calleeExpr;
  } else if (calleeExpr && calleeExpr.kind === 'member' && calleeExpr.prop) {
    last = calleeExpr.prop;
    if (calleeExpr.object && calleeExpr.object.kind === 'ident') full = `${calleeExpr.object.name}.${calleeExpr.prop}`;
  } else if (calleeExpr && calleeExpr.kind === 'ident') {
    last = calleeExpr.name || null;
  }
  const raw = [];
  if (full && full !== last) { const h = CALLEE_INDEX.get(full); if (h) raw.push(...h); }
  if (last) { const h = CALLEE_INDEX.get(last); if (h) raw.push(...h); }
  return raw;
}

// SARD_80_F1 W4.C39 — `receiverType` (optional 3rd param) is the SOURCE-side
// counterpart of `matchSinkOrSanitizer`'s existing receiverType param, closing
// a gap W4.C32 found and explicitly deferred: matchSource's CALL-shaped
// branch used to filter ONLY via `_receiverAllowed` (a name regex), with no
// way for a `receiverTypeIn`-bearing source entry (`cs-datareader-*`) to
// confirm a match via CHA-resolved declared type the way a sink already
// could. W4.C32 built and verified this exact mechanism once already, then
// reverted it — at the time, `classOfVar`'s CHA only resolved `new Foo()`
// allocations, and `SqlDataReader` has no public constructor (always
// obtained via `command.ExecuteReader()`, a factory method), so the
// mechanism was correct but had no way to ever actually resolve the type it
// needed. That blocker is gone: `class-hierarchy.js`'s `typeOfVar` now also
// captures a local's DECLARED type off `Type x = expr;` (parser-cs.js's
// `declaredType`, added independently for a different consumer), which
// covers a factory-returned value exactly as well as a `new` one — verified
// directly that `classOfVar` now resolves `dr` to `SqlDataReader` for
// `using (SqlDataReader dr = command.ExecuteReader())`. Re-attempting the
// SAME mechanism W4.C32 already designed is what actually unlocks it now.
const _isBareCallee = (c) => (typeof c === 'string' ? !c.includes('.') : !!c && c.kind === 'ident');

export function matchSource(expr, file, receiverType) {
  if (!expr) return null;
  // Member sources (req.query): the original path — unchanged.
  if (expr.kind === 'member' && expr.object?.kind === 'ident') {
    const raw = MEMBER_INDEX.get(`${expr.object.name}.${expr.prop}`);
    if (raw) {
      const hits = filterByProvenance(raw).filter(h => _languageAllowed(h, file));
      const s = hits.find(h => h.kind === 'source');
      if (s) return s;
    }
    // Global sources reached as a member read off the global itself:
    // $_GET['x'], params[:id]. Match on the member's root, not the pair.
    const rawGlobal = GLOBAL_INDEX.get(_globalKey(expr.object.name));
    if (rawGlobal) {
      const hits = filterByProvenance(rawGlobal).filter(h => _languageAllowed(h, file));
      const s = hits.find(h => h.kind === 'source');
      if (s) return s;
    }
  }
  // Bare-identifier globals: PHP superglobals, Rails params/session/cookies,
  // Ruby ENV, JS location — referenced directly without a member access.
  if (expr.kind === 'ident' && expr.name) {
    const raw = GLOBAL_INDEX.get(_globalKey(expr.name));
    if (raw) {
      const hits = filterByProvenance(raw).filter(h => _languageAllowed(h, file));
      const s = hits.find(h => h.kind === 'source');
      if (s) return s;
    }
  }
  // R3 (PRD §5): CALL sources (r.FormValue(), r.URL.Query(), c.QueryParam()).
  // matchSource previously handled only member reads, so Go's call-shaped
  // sources were never recognized at the assignment RHS. Match by callee last
  // segment (Go gives a dotted string; JS/Py a member/ident expr).
  if (expr.kind === 'call') {
    const raw = _calleeIndexHits(expr.callee);
    if (raw.length) {
      const hits = filterByProvenance(raw)
        .filter(h => _languageAllowed(h, file))
        .filter(h => _receiverAllowed(h, expr.callee) || _receiverTypeConfirms(h, receiverType))
        // `match.bare`: the source is a free function that takes the request as its argument (`getQuery(event)`), so a method of
        // the same name on some object (`queryBuilder.getQuery()`, which returns SQL text) is not it, and neither is a call with
        // no argument to read from.
        .filter(h => !(h.match && h.match.bare) || (_isBareCallee(expr.callee) && Array.isArray(expr.args) && expr.args.length > 0));
      const s = hits.find(h => h.kind === 'source');
      if (s) return s;
    }
    // SARD_80_F1 W4.C27 — a value-accessor method called ON an already-
    // registered MEMBER source (`req.Params.Get("name")`,
    // `req.QueryString.Get("id")` — .NET's `NameValueCollection` read API,
    // equivalent to its own indexer `req.Params["name"]`, which already
    // matched via the branch above) was invisible here: the callee is a
    // flat dotted STRING for C#'s hand-rolled parser ("req.Params.Get"),
    // and `_calleeIndexHits` only ever consults CALLEE_INDEX (call-type
    // catalog entries) — a MEMBER-type source like `cs-req-params` lives in
    // MEMBER_INDEX under the key "req.Params" and was never looked up here
    // at all. Confirmed against the public C# mirror
    // (CWE78_OS_Command_Injection__Params_Get_Web_01.cs): the indexer form
    // already fired via IR-TAINT; the `.Get(...)` form produced zero
    // findings. Strip the callee's last dotted segment and, when it's one
    // of the small set of known NameValueCollection read accessors, look
    // that prefix up in MEMBER_INDEX exactly as the plain-member branch
    // above does.
    if (typeof expr.callee === 'string' && expr.callee.includes('.')) {
      const lastDot = expr.callee.lastIndexOf('.');
      const method = expr.callee.slice(lastDot + 1);
      if (/^(?:Get|GetValues|GetKey)$/.test(method)) {
        const prefix = expr.callee.slice(0, lastDot);
        const raw2 = MEMBER_INDEX.get(prefix);
        if (raw2) {
          const hits = filterByProvenance(raw2).filter(h => _languageAllowed(h, file));
          const s = hits.find(h => h.kind === 'source');
          if (s) return s;
        }
      }
    }
  }
  return null;
}

// A receiver whose type is evident from the expression itself, with no
// binding to resolve: a regex literal (`/x/.exec(s)`) or a direct construction
// (`new RegExp(p).exec(s)`). Returns 'RegExp' or null. Callers that can also
// resolve a bound variable pass their own `receiverType`, which wins.
function _inlineReceiverType(calleeExpr) {
  const o = calleeExpr && typeof calleeExpr === 'object' && calleeExpr.kind === 'member' ? calleeExpr.object : null;
  if (!o) return null;
  if (o.kind === 'literal' && o.isRegex) return 'RegExp';
  if (o.kind === 'call' && o.callee && o.callee.kind === 'ident' && o.callee.name === 'RegExp') return 'RegExp';
  return null;
}

export function matchSinkOrSanitizer(calleeExpr, file, receiverType) {
  if (!calleeExpr) return null;
  receiverType = receiverType || _inlineReceiverType(calleeExpr);
  const raw = _calleeIndexHits(calleeExpr);
  if (!raw.length) return null;
  const hits = filterByProvenance(raw)
    .filter(h => _receiverAllowed(h, calleeExpr) || _receiverTypeConfirms(h, receiverType))
    .filter(h => _languageAllowed(h, file))
    .filter(h => _receiverTypeAllowed(h, receiverType));
  return hits.length ? hits : null;
}

// PRD R13(a) (docs/DETECTION_GAP_REMEDIATION_PRD.md): three sink entries
// (js-innerHTML-assign, js-outerHTML-assign, react-dangerouslySetInnerHTML)
// have sat in MEMBER_INDEX under the object:'_any_' wildcard since they were
// added, but nothing ever queried MEMBER_INDEX for an ASSIGNMENT TARGET —
// matchSinkOrSanitizer only reads CALLEE_INDEX, and matchSource's MEMBER_INDEX
// lookups are for READS keyed by a SPECIFIC object name (e.g. "document.cookie"),
// not the "any receiver" wildcard a DOM sink needs. `targetPath` is the
// flattened LHS access-path string parser-js.js's lhsPath already produces
// for a member-expression assignment target (e.g. "el.innerHTML" for
// `el.innerHTML = x`) — this function extracts the property name and looks
// it up under the wildcard key the same way `object:'_any_'` entries are
// indexed (catalog.js's own indexing loop keys every entry by
// `${match.object}.${match.prop}` regardless of what object names are, so a
// wildcard entry lives under the literal key "_any_.<prop>").
export function matchMemberWriteSink(targetPath, file, receiverType) {
  if (typeof targetPath !== 'string' || !targetPath.includes('.')) return null;
  const prop = targetPath.slice(targetPath.lastIndexOf('.') + 1);
  if (!prop) return null;
  const raw = MEMBER_INDEX.get(`_any_.${prop}`);
  if (!raw) return null;
  const hits = filterByProvenance(raw)
    .filter(h => _languageAllowed(h, file))
    .filter(h => h.kind === 'sink')
    // Taint-recall PRD (80%): optional `match.receiver`, same purpose as
    // `_receiverAllowed` for calls. innerHTML/outerHTML never needed this
    // (unambiguous DOM-only names); a property name like C#'s `Filter`
    // (DirectorySearcher.Filter — LDAP injection when set from a tainted
    // value) is common enough elsewhere (UI filters, LINQ, image
    // processing) that an unscoped match would be a real precision risk.
    // Segments are the dotted prefix before the final prop — same
    // "any segment matches" semantics as _receiverAllowed's string-callee
    // branch, just computed directly from targetPath since there's no
    // expression object here to walk.
    //
    // SARD_80_F1 §9/§15.1: `receiverType` (a CHA-resolved allocation type
    // for a bare, non-dotted receiver segment — see engine.js's call site)
    // is an ALTERNATIVE to the name regex, never a replacement — a
    // confidently-resolved type satisfying `receiverTypeIn` fires the sink
    // even when the receiver's own name fails `match.receiver` (renamed/
    // scrambled identifiers, or a codebase that just names it differently).
    // An entry with no `receiverTypeIn` is unaffected (the OR's right side
    // is always false — see `_receiverTypeConfirms`).
    .filter(h => {
      const pat = h.match && h.match.receiver;
      const typeConfirmed = _receiverTypeConfirms(h, receiverType);
      if (!pat) return true;
      const segs = targetPath.slice(0, targetPath.length - prop.length - 1).split('.');
      return segs.some(s => new RegExp(pat).test(s)) || typeConfirmed;
    });
  return hits.length ? hits : null;
}

// R14(a): annotation/decorator-shaped framework sources (Spring @RequestParam,
// ASP.NET Core [FromQuery], NestJS @Query()). Unlike matchSource/matchSinkOrSanitizer,
// this does not consult an expression encountered while walking a CFG node —
// there is no CFG node for "this function's own declared parameter list." It is
// consulted once per function, against the IR's paramAnnotations side-channel,
// by engine.js's _unionAnnotationTaint before each analyzeFunction call.
// An entry carrying `optIn` matches only while that environment variable is exactly '1' (read per call, so a scan can turn it on or off).
const _optedIn = (h) => !h.optIn || (!(h.narrowParams && librarySourcesSuppressed()) && (Array.isArray(h.optInValues) ? h.optInValues.includes(process.env[h.optIn]) : process.env[h.optIn] === '1'));
// `narrowParams`: under the narrowed library model a parameter that is code, a command or a callback by its name (library-sources.js) is not a source.
const _paramAllowed = (h, name) => !h.narrowParams || libraryMode() !== 'narrow' || !isByDesignParamName(name);

export function matchAnnotationParams(paramAnnotations, file) {
  const tainted = new Set();
  if (!paramAnnotations || !paramAnnotations.length) return tainted;
  for (const pa of paramAnnotations) {
    const raw = ANNOTATION_INDEX.get(pa.decorator);
    if (!raw) continue;
    const hits = filterByProvenance(raw)
      .filter(h => _languageAllowed(h, file) && _optedIn(h) && _paramAllowed(h, pa.name))
      .filter(h => h.kind === 'source');
    if (hits.length) {
      tainted.add(pa.name);
    }
  }
  return tainted;
}

// The same lookup as matchAnnotationParams, keeping what each matched source says about itself so the engine can record an origin for the
// parameter (an evidence chain that begins at "parameter x of f, request input" instead of at the sink).
export function matchAnnotationParamSources(paramAnnotations, file) {
  const out = [];
  if (!paramAnnotations || !paramAnnotations.length) return out;
  for (const pa of paramAnnotations) {
    const raw = ANNOTATION_INDEX.get(pa.decorator);
    if (!raw) continue;
    const hit = filterByProvenance(raw).filter(h => _languageAllowed(h, file) && _optedIn(h) && _paramAllowed(h, pa.name)).find(h => h.kind === 'source');
    if (hit) out.push({ name: pa.name, id: hit.id, label: hit.label || pa.decorator, provenance: hit.provenance || null });
  }
  return out;
}

// For tests and reflection.
export function _catalogSize() { return CATALOG.length; }

// Project-declared models (PRD FR 03). Registered for the duration of one scan and removed afterwards, so a project's own wrapper
// declarations never become part of the shipped catalog. Entries are tagged `source: 'project'`, which the official-only mode excludes.
const _PROJECT_ENTRIES = new Map();
export const scanOwner = new AsyncLocalStorage();
export function registerProjectCatalogEntries(owner, entries) {
  unregisterProjectCatalogEntries(owner);
  const added = [];
  for (const e of entries || []) {
    if (!e || !e.match || e.match.type !== 'call' || !e.match.callee) continue;
    const entry = { ...e, source: 'project', owner };
    CATALOG.push(entry);
    const k = entry.match.callee;
    if (!CALLEE_INDEX.has(k)) CALLEE_INDEX.set(k, []);
    CALLEE_INDEX.get(k).push(entry);
    added.push(entry);
  }
  _PROJECT_ENTRIES.set(owner, added);
  return added.length;
}
export function unregisterProjectCatalogEntries(owner) {
  const added = _PROJECT_ENTRIES.get(owner);
  if (!added) return;
  for (const e of added) {
    const i = CATALOG.indexOf(e);
    if (i >= 0) CATALOG.splice(i, 1);
    const list = CALLEE_INDEX.get(e.match.callee);
    if (list) {
      const j = list.indexOf(e);
      if (j >= 0) list.splice(j, 1);
      if (!list.length) CALLEE_INDEX.delete(e.match.callee);
    }
  }
  _PROJECT_ENTRIES.delete(owner);
}
