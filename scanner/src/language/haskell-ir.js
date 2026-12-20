// Functional semantic IR and call graph for Haskell (HS-002).
//
// Lowers the expression AST from haskell-syntax.js into the EXISTING dataflow IR
// contract (src/ir/CLAUDE.md): `{file, functions[{qid, name, line, params, file,
// cfg, calls}], topLevel}`. No node or expression kind is added, so every IR
// consumer (SSA, path feasibility, the taint engine, buildCallGraph) keeps
// working unchanged. Haskell specifics ride in an optional `hs` side object on
// functions, nodes and call expressions.
//
// Semantics that cannot be faked with mutable assignments:
//   * Immutable, lazy bindings. A `let`/`where` binding that is never referenced
//     produces NO executed node (it is recorded under `fn.hs.deferred`). One that
//     is demanded only conditionally keeps its flow but is marked
//     `demand: 'potential'` with `uncertainty: 'potentially-demanded'`.
//   * Effects. IO actions are executed where they are sequenced (do statements),
//     not where they are bound. `hs.effect` is `io` / `pure` / `unknown`.
//   * Partial application and composition are values, not calls.
//   * `$`, `.`, `&`, `>>=`, `=<<`, `fmap`, `<$>`, `<*>` normalise to ordinary
//     applications; map/traverse/mapM_/forM_/foldr/filter/sequence are bounded
//     summaries over an element placeholder.
//
// Honest boundaries: no type checking and no typeclass resolution beyond the
// instances visible in the analysed files. An unresolved target is recorded as
// `status: 'unknown'` and is NEVER treated as unreachable (see `reachability`).

import { currentHaskellEvidence } from './haskell-compiler-evidence.js';
import { createHash } from 'node:crypto';
import { parseSyntax, groupDecls, patternVars } from './haskell-syntax.js';
import { preprocessForSyntaxInfo } from './haskell-parser.js';
import { exposedModuleIndex } from './haskell-manifests.js';
import { describeFailure, BoundaryTypeError } from './failure-record.js';
import { deriveCppContext } from './haskell-cpp.js';
import { isKnownApi, isSourceApi, qualifyAmbiguous, handlerFrameworkOf, catalogModuleFor, HS_SINKS } from './haskell-models.js';

export const HS_IR_LIMITS = Object.freeze({
  maxExprDepth: 200,
  maxResolveDepth: 16,
  maxFunctionsPerFile: 5000,
  maxSummaryIterations: 64,
});

const PRELUDE = new Set(['map', 'fmap', 'filter', 'foldr', 'foldl', 'mapM', 'mapM_', 'sequence', 'sequence_', 'concatMap', 'return', 'pure', 'lookup', 'putStrLn', 'putStr', 'print', 'getLine', 'getContents', 'readFile', 'writeFile', 'appendFile', 'interact', 'show', 'read', 'id', 'const', 'flip', 'length', 'head', 'tail', 'null', 'not', 'fst', 'snd', 'otherwise', 'div', 'mod', 'elem', 'concat', 'zip', 'unwords', 'words', 'lines', 'unlines', 'reverse', 'take', 'drop', 'error', 'maybe', 'either', 'traverse', 'sequenceA', 'readLn', 'sum', 'product', 'and', 'or', 'any', 'all', 'replicate', 'lookup', 'curry', 'uncurry', 'seq']);

const IO_NAMES = new Set(['putStr', 'putStrLn', 'print', 'getLine', 'getContents', 'readFile', 'writeFile', 'appendFile', 'readLn', 'interact', 'callCommand', 'callProcess', 'system', 'rawSystem', 'readProcess', 'readProcessWithExitCode', 'readCreateProcess', 'createProcess', 'spawnCommand', 'spawnProcess', 'getArgs', 'getEnv', 'lookupEnv', 'hPutStrLn', 'hPutStr', 'hGetLine', 'hGetContents', 'execute', 'execute_', 'query', 'query_', 'httpLBS', 'httpBS', 'unsafePerformIO']);

// name -> positions of the function, the collection and (folds) the seed.
const BODY_SETTER = /^Network\.HTTP\.(?:Simple|Conduit|Client)\.setRequestBody(?:JSON|LBS|BS|URLEncoded|File)$/;
// A mutable cell carries what was written to it: `writeIORef ref v` assigns the cell's variable, `readIORef ref` reads it, `modifyIORef ref f`
// is `ref = f ref`. The same for MVar, TVar and STRef. Only a cell held in a LOCAL variable of the function that reads it is modelled
// (created there, or handed in as a parameter): a cell written in one function and read in another is not followed (see the guide's limits).
const CELL_OPS = Object.freeze({
  'Data.IORef.writeIORef': 'write', 'Data.IORef.readIORef': 'read', 'Data.IORef.modifyIORef': 'modify', "Data.IORef.modifyIORef'": 'modify', 'Data.IORef.atomicWriteIORef': 'write',
  'Control.Concurrent.MVar.putMVar': 'write', 'Control.Concurrent.MVar.takeMVar': 'read', 'Control.Concurrent.MVar.readMVar': 'read', 'Control.Concurrent.MVar.modifyMVar_': 'modify', 'Control.Concurrent.MVar.swapMVar': 'write',
  'Control.Concurrent.putMVar': 'write', 'Control.Concurrent.takeMVar': 'read', 'Control.Concurrent.readMVar': 'read', 'Control.Concurrent.modifyMVar_': 'modify',
  'Control.Concurrent.STM.writeTVar': 'write', 'Control.Concurrent.STM.readTVar': 'read', 'Control.Concurrent.STM.readTVarIO': 'read', 'Control.Concurrent.STM.modifyTVar': 'modify', "Control.Concurrent.STM.modifyTVar'": 'modify',
  'Control.Concurrent.STM.TVar.writeTVar': 'write', 'Control.Concurrent.STM.TVar.readTVar': 'read', 'Control.Concurrent.STM.TVar.readTVarIO': 'read', 'Control.Concurrent.STM.TVar.modifyTVar': 'modify', "Control.Concurrent.STM.TVar.modifyTVar'": 'modify',
  'Data.STRef.writeSTRef': 'write', 'Data.STRef.readSTRef': 'read', 'Data.STRef.modifySTRef': 'modify', "Data.STRef.modifySTRef'": 'modify',
});
// `instance Runner Shell`, `instance Show a => Runner (Box a)`: the type constructor the instance is for (the first constructor after the class name).
function instanceTypeOf(inst) {
  const head = String((inst && inst.headText) || '').replace(/^.*?=>\s*/, '');
  const cls = inst && inst.name ? String(inst.name).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : null;
  if (!cls) return null;
  const after = head.replace(new RegExp(`^\\s*(?:[A-Z][\\w']*\\.)*${cls}(?![\\w'])`), '');
  const m = /^[\s([]*(?:[A-Z][\w']*\.)*([A-Z][\w']*)/.exec(after);
  return m ? m[1] : null;
}
const HOF = {
  map: { fn: 0, coll: 1, kind: 'map' }, fmap: { fn: 0, coll: 1, kind: 'map' }, concatMap: { fn: 0, coll: 1, kind: 'map' },
  traverse: { fn: 0, coll: 1, kind: 'traverse' }, mapM: { fn: 0, coll: 1, kind: 'traverse' },
  forM: { fn: 1, coll: 0, kind: 'traverse' }, for: { fn: 1, coll: 0, kind: 'traverse' },
  traverse_: { fn: 0, coll: 1, kind: 'traverse_' }, mapM_: { fn: 0, coll: 1, kind: 'traverse_' },
  forM_: { fn: 1, coll: 0, kind: 'traverse_' }, for_: { fn: 1, coll: 0, kind: 'traverse_' },
  filter: { fn: 0, coll: 1, kind: 'filter' },
  foldr: { fn: 0, seed: 1, coll: 2, kind: 'fold' }, foldl: { fn: 0, seed: 1, coll: 2, kind: 'fold' }, "foldl'": { fn: 0, seed: 1, coll: 2, kind: 'fold' },
  foldM: { fn: 0, seed: 1, coll: 2, kind: 'fold', monadic: true }, foldM_: { fn: 0, seed: 1, coll: 2, kind: 'fold', monadic: true },
  zipWith: { fn: 0, coll: 1, coll2: 2, kind: 'map' }, zipWithM: { fn: 0, coll: 1, coll2: 2, kind: 'traverse' }, zipWithM_: { fn: 0, coll: 1, coll2: 2, kind: 'traverse_' },
  sequence: { coll: 0, kind: 'sequence' }, sequenceA: { coll: 0, kind: 'sequence' }, sequence_: { coll: 0, kind: 'sequence' },
};

// Predicates that accept only letters and digits (Data.Char): a string filtered by one holds nothing else.
const CHAR_CLASS = new Set(['Data.Char.isAlphaNum', 'Data.Char.isAlpha', 'Data.Char.isDigit', 'Data.Char.isHexDigit', 'Data.Char.isOctDigit', 'Data.Char.isLetter', 'Data.Char.isNumber']);

const ARITH = new Set(['+', '-', '*', '/', '^', '**', '==', '/=', '<', '<=', '>', '>=', '!!', '%']);

const unknownExpr = (hs) => (hs ? { kind: 'unknown', hs } : { kind: 'unknown' });
// Route registrations whose path pieces include a capture and whose handler is a lambda over the captures (see applyVar `routeCapture`).
const ROUTE_CAPTURES = [
  { route: /^Web\.Spock(?:\.Core)?\.(?:get|post|put|patch|delete|hookRoute|hookRouteAll|hookAny|wildcard)$/, capture: 'var', source: 'Web.Spock.var' },
];
// does the (unlowered) argument mention the bare name `v` (a path such as `"a" <//> var <//> "b"`)?
function astMentionsVar(a, v, d = 0) {
  if (!a || typeof a !== 'object' || d > 40) return false;
  if (a.t === 'var' && a.name === v) return true;
  for (const k of Object.keys(a)) { const x = a[k]; if (Array.isArray(x)) { for (const y of x) if (astMentionsVar(y, v, d + 1)) return true; } else if (x && typeof x === 'object' && astMentionsVar(x, v, d + 1)) return true; }
  return false;
}

const mkUnion = (a, b) => (!a ? b : !b ? a : { kind: 'union', branches: [a, b] });

// ── signatures ───────────────────────────────────────────────────────────────
function sigInfo(tokens, sig) {
  let depth = 0;
  let arity = 0;
  let resStart = sig.ta;
  for (let i = sig.ta; i < sig.tb; i++) {
    const t = tokens[i];
    if (t.t === 'sp') {
      if (t.v === '(' || t.v === '[' || t.v === '{') depth++;
      else if (t.v === ')' || t.v === ']' || t.v === '}') depth--;
    } else if (depth === 0 && t.t === 'rop' && t.v === '->') { arity++; resStart = i + 1; }
    else if (depth === 0 && t.t === 'rop' && t.v === '=>') { arity = 0; resStart = i + 1; }
  }
  const first = tokens[resStart];
  // The text of each argument type, in order (the part before the final result): used to decide which parameters carry
  // caller-supplied text.
  const argTypes = [];
  if (arity > 0) {
    let start = sig.ta; depth = 0;
    for (let i = sig.ta; i < resStart; i++) {
      const t = tokens[i];
      if (t.t === 'sp') { if (t.v === '(' || t.v === '[' || t.v === '{') depth++; else if (t.v === ')' || t.v === ']' || t.v === '}') depth--; }
      else if (depth === 0 && t.t === 'rop' && t.v === '=>') start = i + 1;
      else if (depth === 0 && t.t === 'rop' && t.v === '->') { argTypes.push(tokens.slice(start, i).map((x) => x.v).join(' ')); start = i + 1; }
    }
  }
  return { arity, returnsIO: !!first && first.t === 'con' && first.v === 'IO', text: tokens.slice(sig.ta, sig.tb).map((t) => t.v).join(' '), argTypes, resultText: tokens.slice(resStart, sig.tb).map((t) => t.v).join(' ') };
}

// Parameters of an EXPORTED function whose declared type is text-like: the caller supplies that text, and nothing in the
// module proves it trusted. They are modelled as a source of kind "caller-controlled parameter" (a weaker claim than a
// request or stdin read: the finding says so). A function without a signature, a non-exported function and a parameter
// of any other type (a connection, a number, a record) are never sources.
// (an aeson `Value`/`Object` is a JSON document the caller wrote: every string a handler digs out of it is the caller's text)
const TEXT_LIKE = /^\(?\s*(?:Maybe\s+)?(?:String|Text|ByteString|FilePath|URI|Url|URL|Value|Object|\[\s*Char\s*\]|\[\s*(?:String|Text)\s*\])\s*\)?$/;
// Parameters of an exported function whose declared type is a container or text (a list, a map, a set, a sequence, a vector, a string):
// a PARTIAL function (`maximum`, `head`, `Map.!`) applied to one fails on the empty or missing case the caller can supply. Wider than
// TEXT_LIKE on purpose, and used only by the partial-function rule, never as an injection source.
const COLLECTION_LIKE = /^\(?\s*(?:Maybe\s+)?(?:\[.*\]|(?:Map|HashMap|IntMap|Set|HashSet|IntSet|Seq|Vector|Text|String|ByteString)\b.*)\)?$/;
// A type the PROJECT declares as a wrapper of text: `newtype Name = Name String`, `newtype Path = Path { unPath :: FilePath }`,
// a `data` type with one constructor of one field, `type Url = Text`. The caller still supplies the text; the wrapper only names
// it. Without this an exported function taking `Name` had no source at all, while the same function taking `String` did. Read
// from the parsed declarations of every module, so a declaration laid out over several lines is one declaration; a wrapper of a
// wrapper included; a type with more than one constructor or field, or with type parameters, is not a wrapper and is left
// alone. A wrapper is known by the module that declares it: a parameter's type names it only in that module or in a module
// that imports it (and does not hide it), never as a bare name from anywhere in the project.
const tokText = (T, a, b) => T.slice(a, b).filter((t) => !(t.t === 'op' && (t.v === '!' || t.v === '~'))).map((t) => t.v).join(' ').trim();
function wrapperInnerText(T, d) {
  if (!d || d.ta == null || !Array.isArray(d.constructors) || d.constructors.length !== 1 || d.constructors[0].arity !== 1) return null;
  let eq = -1; let derive = d.tb;
  for (let i = d.ta + 1; i < d.tb; i++) {
    const t = T[i];
    if (eq < 0 && t.t === 'rop' && t.v === '=') { eq = i; continue; }
    if (eq >= 0 && t.t === 'kw' && t.v === 'deriving') { derive = i; break; }
  }
  if (eq < 0) return null;
  // `= Con inner` or `= Con { field :: inner }`; a type parameter on the head (`newtype Tagged a = ..`) is not a plain wrapper
  for (let i = d.ta + 2; i < eq; i++) if (T[i].t === 'var') return null;
  let i = eq + 1;
  if (!T[i] || T[i].t !== 'con') return null;
  i++;
  if (T[i] && T[i].t === 'sp' && T[i].v === '{') {
    let colon = -1; let close = -1;
    for (let j = i + 1; j < derive; j++) { if (T[j].t === 'rop' && T[j].v === '::' && colon < 0) colon = j; if (T[j].t === 'sp' && T[j].v === '}') close = j; }
    return colon > 0 && close > colon ? tokText(T, colon + 1, close) : null;
  }
  return tokText(T, i, derive);
}
function textWrappersOf(proj) {
  if (proj._textWrappers) return proj._textWrappers;
  const decls = [];
  for (const m of proj.modules.values()) {
    const P = m.parse; const T = (P && P.tokens) || [];
    for (const d of (P && P.data) || []) { const inner = wrapperInnerText(T, d); if (d.name && inner) decls.push({ name: d.name, inner, mod: m }); }
    for (const td of (P && P.typeDecls) || []) {
      if (!T[td.a + 2] || T[td.a + 2].t !== 'rop' || T[td.a + 2].v !== '=') continue;   // `type F a = ..` takes parameters
      const inner = tokText(T, td.a + 3, td.b);
      if (inner) decls.push({ name: td.name, inner, mod: m });
    }
  }
  const wrappers = new Map();   // type name -> names of the modules that declare it as a wrapper of text
  const bare = (t) => { const x = /^\(?\s*([A-Z][\w']*)\s*\)?$/.exec(t); return x ? x[1] : null; };
  for (let pass = 0; pass < 3; pass++) {
    for (const { name, inner, mod } of decls) {
      if (TEXT_LIKE.test(inner) || wrapperVisible(wrappers, bare(inner), mod)) {
        if (!wrappers.has(name)) wrappers.set(name, new Set());
        wrappers.get(name).add(mod.name);
      }
    }
  }
  return (proj._textWrappers = wrappers);
}
// Is the wrapper `name` in scope in module `mod`: declared there, or declared in a module it imports with the name not left out.
function wrapperVisible(wrappers, name, mod) {
  const owners = name && wrappers.get(name);
  if (!owners) return false;
  if (!mod) return true;
  if (owners.has(mod.name)) return true;
  for (const imp of mod.imports || []) {
    if (!owners.has(imp.module)) continue;
    const listed = Array.isArray(imp.items) && imp.items.includes(name);
    if (imp.hiding ? !listed : (!Array.isArray(imp.items) || listed)) return true;
  }
  return false;
}
const isTextType = (t, wrappers, mod) => TEXT_LIKE.test(t) || (!!wrappers && (() => { const x = /^\(?\s*(?:Maybe\s+)?([A-Z][\w']*)\s*\)?$/.exec(t); return !!x && wrapperVisible(wrappers, x[1], mod); })());

// A library call that takes text for a command, a query or a path at the given argument position: `callCommand n` takes its
// argument as a shell string whatever the caller wrote, so a parameter handed to it is text. Argument-list positions (CWE-88)
// are not counted: a list is not a text value.
const TEXT_SINK_FAMILIES = new Set(['cmd', 'sql', 'path']);
const TEXT_SINK_ARGS = new Map();   // qualified name -> argument positions that take text ('all' for every one)
for (const e of HS_SINKS) {
  if (!TEXT_SINK_FAMILIES.has(e.family) || e.cwe === 'CWE-88') continue;
  const k = `${e.module}.${e.name}`;
  if (!TEXT_SINK_ARGS.has(k)) TEXT_SINK_ARGS.set(k, new Set());
  TEXT_SINK_ARGS.get(k).add(e.argIndex);
}
function textSinkTakesArg(callee, index) {
  const at = typeof callee === 'string' ? TEXT_SINK_ARGS.get(callee) : null;
  return !!at && (at.has('all') || at.has(index));
}

// An exported function with NO signature: its parameters have no declared type to read, so the text ones are inferred from the
// uses that leave no doubt: a parameter joined to a string literal (`"ls " ++ name`), or a parameter handed directly, as the
// argument itself, to a modelled command, query or path call that takes text there. Nothing else is inferred: a parameter
// passed on to another function, compared or pattern-matched says nothing about being text.
function textParamsFromUse(fn) {
  const params = new Set((fn.params || []).filter((p) => typeof p === 'string'));
  const found = new Set();
  const chain = (e, out) => { if (e && e.kind === 'binary' && e.op === '+') { chain(e.left, out); chain(e.right, out); } else out.push(e); return out; };
  const walk = (e, depth) => {
    if (!e || typeof e !== 'object' || depth > 60) return;
    if (Array.isArray(e)) { for (const x of e) walk(x, depth + 1); return; }
    if (e.kind === 'binary' && e.op === '+') {
      const parts = chain(e, []);
      if (parts.some((p) => p && p.kind === 'literal' && typeof p.value === 'string')) for (const p of parts) if (p && p.kind === 'ident' && params.has(p.name)) found.add(p.name);
    }
    if (e.kind === 'call' && Array.isArray(e.args)) e.args.forEach((a, i) => { if (a && a.kind === 'ident' && params.has(a.name) && textSinkTakesArg(e.callee, i)) found.add(a.name); });
    for (const k of Object.keys(e)) { if (k === 'succ' || k === 'pred' || k === 'hs') continue; const v = e[k]; if (v && typeof v === 'object') walk(v, depth + 1); }
  };
  const nodes = fn.cfg && fn.cfg.nodes;
  for (const n of (nodes ? (typeof nodes.values === 'function' ? nodes.values() : Object.values(nodes)) : [])) walk(n, 0);
  return (fn.params || []).map((name, index) => ({ name, index })).filter((p) => found.has(p.name));
}

function inputParams(fn, sig, exported, wrappers, mod) {
  if (!exported || !sig || !Array.isArray(sig.argTypes) || !Array.isArray(fn.params)) return [];
  const out = [];
  sig.argTypes.forEach((t, i) => { const name = fn.params[i]; if (name && (isTextType(t, wrappers, mod) || COLLECTION_LIKE.test(t))) out.push(name); });
  return out;
}
function callerControlledParams(fn, sig, exported, imports, wrappers, mod) {
  // No signature: only what the use of a parameter shows (textParamsFromUse), labelled as the weaker caller-controlled kind.
  if (exported && !sig && Array.isArray(fn.params)) return textParamsFromUse(fn).map((p) => ({ index: p.index, name: p.name, decorator: 'hs:caller-controlled', inferred: true }));
  if (!exported || !sig || !Array.isArray(sig.argTypes) || !Array.isArray(fn.params)) return [];
  const out = [];
  // The result type is the part of the signature after the last top-level arrow; a function returning a framework handler value gets its text
  // parameters labelled as request input, any other exported function keeps the weaker caller-controlled label.
  const handler = handlerFrameworkOf(imports, sig.resultText);
  const bare = String(fn.name || '').replace(/^.*\./, '');
  // WAI: the framework supplies no text parameter (`params: false`); Yesod: only a function the routes DSL dispatches to by name (`handlerName`)
  const decorator = handler && handler.params !== false && (!handler.handlerName || handler.handlerName.test(bare)) ? handler.decorator : 'hs:caller-controlled';
  sig.argTypes.forEach((t, i) => { const name = fn.params[i]; if (name && isTextType(t, wrappers, mod)) out.push({ index: i, name, decorator, ...(TEXT_LIKE.test(t) ? {} : { wrapper: true }) }); });
  return out;
}

// A Servant endpoint written as a function (`server acct rowId = ...` for `type API = AuthProtect "jwt" :> Capture "id" Int :> Get ..`): its parameters are
// the values the API type takes from the request, in order of appearance. Only a single-endpoint API can be paired with one function by position (several
// endpoints are joined with `:<|>` and each handler is its own function, which the handler-result rule already covers). A parameter is a request source
// when its API combinator reads the request (capture, query, header, body) and its declared type is text; an authenticated principal is not.
const SERVANT_READS = new Set(['Capture', "Capture'", 'QueryParam', "QueryParam'", 'QueryParams', 'Header', "Header'", 'ReqBody', "ReqBody'"]);
const SERVANT_PRINCIPAL = new Set(['AuthProtect', 'BasicAuth', 'Auth']);
// `serve (Proxy :: Proxy API) handler` / `serveWithContext (Proxy :: Proxy API) ctx handler`: the handler name each API is served by, read from the
// module's tokens (the application may be partial, `(server conn)`: the first variable after the proxy's closing parenthesis is the handler).
const SERVE_TARGETS = new WeakMap();
function serveTargets(mod) {
  if (SERVE_TARGETS.has(mod)) return SERVE_TARGETS.get(mod);
  const out = new Map();
  const T = mod.parse.tokens || [];
  for (let i = 0; i < T.length; i++) {
    if (T[i].t !== 'var' || !/^serve(?:WithContext)?$/.test(T[i].v)) continue;
    let j = i + 1; let api = null; let sawProxy = false;
    for (; j < Math.min(T.length, i + 16) && !api; j++) { if (T[j].t === 'con' && T[j].v === 'Proxy') sawProxy = true; else if (sawProxy && T[j].t === 'con') api = T[j].v; }
    if (!api) continue;
    // past the proxy's closing parenthesis, then past `serveWithContext`'s context argument (a parenthesised group or one token)
    { let depth = 0; for (; j < T.length; j++) { if (T[j].t === 'sp' && T[j].v === '(') depth++; else if (T[j].t === 'sp' && T[j].v === ')') { if (depth === 0) { j++; break; } depth--; } } }
    if (T[i].v === 'serveWithContext' && j < T.length) { if (T[j].t === 'sp' && T[j].v === '(') { let d = 0; for (; j < T.length; j++) { if (T[j].t === 'sp' && T[j].v === '(') d++; else if (T[j].t === 'sp' && T[j].v === ')') { d--; if (d === 0) { j++; break; } } } } else j++; }
    for (; j < Math.min(T.length, i + 60); j++) { if (T[j].t === 'var' && !/^serve/.test(T[j].v)) { if (!out.has(T[j].v)) out.set(T[j].v, api); break; } }
  }
  SERVE_TARGETS.set(mod, out);
  return out;
}

function servantEndpointParams(mod, fn, sig, exported) {
  // The result type `Server API` says what the parameters are, exported or not (`module Api (app)` keeps its `server` private).
  if (!sig || !sig.resultText || !Array.isArray(fn.params) || !fn.params.length) return [];
  if (!mod.imports.some((i) => /^Servant(?:\.|$)/.test(i.module))) return [];
  const m = /^\s*(?:Server|ServerT)\s+([A-Z][A-Za-z0-9_']*)\b/.exec(sig.resultText);
  // A handler typed by its own result (`testHandler :: TestRequest -> Handler TestResult`) is paired with the API it is handed to:
  // `serve (Proxy :: Proxy API) testHandler` names both.
  const apiName = m ? m[1] : serveTargets(mod).get(String(fn.name).replace(/^.*\./, '')) || null;
  if (!apiName) return [];
  const td = (mod.parse.typeDecls || []).find((d) => d.name === apiName);
  if (!td) return [];
  const T = mod.parse.tokens;
  const slice = T.slice(td.a, td.b);
  const eq = slice.findIndex((t) => t.t === 'rop' && t.v === '=');
  if (eq < 0) return [];
  const split = (tokens, sep) => {
    const parts = [[]]; let depth = 0;
    for (const t of tokens) {
      if (t.t === 'sp' && (t.v === '(' || t.v === '[')) depth++;
      if (t.t === 'sp' && (t.v === ')' || t.v === ']')) depth--;
      if (depth === 0 && t.t === 'op' && t.v === sep) { parts.push([]); continue; }
      parts[parts.length - 1].push(t);
    }
    return parts;
  };
  const body = slice.slice(eq + 1);
  if (split(body, ':<|>').filter((p) => p.length).length !== 1) return [];
  const parts = split(body, ':>').filter((p) => p.length);
  // The endpoint's values are the LAST parameters of the handler: `orderServer conn ref` for `QueryParam "ref" Text` takes `conn` from the
  // closure. Pair from the end (the same rule haskell-web.js applies); a handler with fewer parameters than the API names is not paired.
  const reads = parts.filter((p) => p[0] && p[0].t === 'con' && (SERVANT_PRINCIPAL.has(p[0].v) || SERVANT_READS.has(p[0].v))).length;
  const offset = fn.params.length - reads;
  if (offset < 0) return [];
  const out = [];
  let idx = 0;
  for (const part of parts) {
    const head = part[0];
    if (!head || head.t !== 'con') continue;
    const isPrincipal = SERVANT_PRINCIPAL.has(head.v);
    if (!isPrincipal && !SERVANT_READS.has(head.v)) continue;
    const name = fn.params[offset + idx];
    idx++;
    if (isPrincipal || !name) continue;
    // the carried type is what follows the name string (or the content-type list for a body): its text decides whether it is text
    const lastStr = part.map((t) => t.t).lastIndexOf('str');
    let rest = part.slice(lastStr >= 0 ? lastStr + 1 : 1);
    if (/^ReqBody/.test(head.v)) { const close = rest.findIndex((t) => t.t === 'sp' && t.v === ']'); rest = close >= 0 ? rest.slice(close + 1) : rest; }
    const type = rest.map((t) => t.v).join(' ').trim();
    // A request BODY is request input whatever its type: a project record decoded from the JSON body hands every field it carries to the
    // handler (`searchTerm req` into a query). A text type decides the other reads, as before.
    const isBody = /^ReqBody/.test(head.v);
    if (isBody || (type && TEXT_LIKE.test(type.replace(/^\[\s*(.*)\s*\]$/, '[ $1 ]').replace(/\s+/g, ' ')))) out.push({ index: offset + idx - 1, name, decorator: 'hs:handler-param:servant' });
  }
  return out;
}

// ── module table ─────────────────────────────────────────────────────────────
function buildModuleInfo(file, src, cpp) {
  const pp = preprocessForSyntaxInfo(src, { file, cpp });
  const parse = parseSyntax(pp.text);
  const groups = groupDecls(parse.decls);
  groups.funs = groups.funs.map(lambdaBodied);
  const name = parse.module && parse.module.name ? parse.module.name : 'Main';
  const mod = {
    name, file, parse, groups, text: pp.text, exports: parse.module ? parse.module.exports : null, imports: parse.imports,
    opaque: pp.opaque,   // false: no compile-time-generated code; true / null: a splice or quasi-quote the analysis cannot see through
    defs: new Map(), cons: new Map(), classes: new Map(), sigs: new Map(),
  };
  for (const [n, s] of groups.sigs) mod.sigs.set(n, sigInfo(parse.tokens, s));
  const addDef = (n, def) => { if (!mod.defs.has(n)) mod.defs.set(n, def); };
  for (const f of groups.funs) {
    const arity = Math.max(0, ...f.clauses.map((c) => c.pats.length));
    addDef(f.name, { kind: 'fun', qid: `${file}::${name}.${f.name}@${f.line}`, name: f.name, arity, line: f.line, sig: mod.sigs.get(f.name) || null });
  }
  for (const pb of groups.patbinds) {
    for (const v of patternVars(pb.pat)) addDef(v, { kind: 'fun', qid: `${file}::${name}.${v}@${pb.line}`, name: v, arity: 0, line: pb.line, sig: mod.sigs.get(v) || null, patbind: true });
  }
  for (const d of parse.data) {
    for (const c of d.constructors) {
      mod.cons.set(c.name, { fields: c.fields, arity: c.arity, type: d.name });
      for (const fld of c.fields || []) addDef(fld, { kind: 'field', qid: `${file}::${name}.${fld}@${d.line}`, name: fld, con: c.name, line: d.line });
    }
  }
  for (const bnd of parse.boundaries || []) {
    if (bnd.kind === 'ffi' && bnd.name) addDef(bnd.name, { kind: 'ffi', qid: `${file}::${name}.${bnd.name}@${bnd.line}`, name: bnd.name, line: bnd.line });
  }
  for (const c of parse.classes) {
    const methods = new Set();
    for (const d of c.decls) if (d.t === 'sig') for (const m of d.names) { methods.add(m); addDef(m, { kind: 'method', cls: c.name, qid: `${file}::${name}.${m}@${d.line}`, name: m, arity: 0, line: d.line }); }
    mod.classes.set(c.name, methods);
  }
  return mod;
}

// ── name resolution ──────────────────────────────────────────────────────────
function visibleImports(mod, name, qual) {
  return mod.imports.filter((imp) => {
    if (qual) return imp.as ? imp.as === qual : imp.module === qual;
    if (imp.qualified) return false;
    if (imp.items) return imp.hiding ? !imp.items.includes(name) : (imp.items.includes(name) || (imp.typeAll && imp.typeAll.length > 0));
    return true;
  });
}

function defResult(mod, name) {
  const def = mod.defs.get(name);
  return { kind: 'def', qid: def.qid, mod: mod.name, name, def };
}

function exportedLookup(proj, target, name, depth, seen) {
  const key = `${target.name}.${name}`;
  if (seen.has(key)) return { kind: 'unknown', reason: 'reexport-cycle' };
  if (depth > HS_IR_LIMITS.maxResolveDepth) return { kind: 'unknown', reason: 'resolution-depth-cap' };
  const next = new Set(seen); next.add(key);
  if (!target.exports) return target.defs.has(name) ? defResult(target, name) : null;
  // A wildcard re-export of a module the project does not contain (`module CorePrelude` over `import CorePrelude hiding (..)`) can only say the
  // name MIGHT come from there. It is kept as the fallback while the rest of the export list is searched: a definition the project holds, or a
  // name an import lists, is the answer when one exists. IHP's preludes re-export `CorePrelude` first and `IHP.Controller.Param` later, and
  // returning the possibility first made every `param` an unknown external name instead of the in-tree request read.
  let fallback = null;
  for (const ex of target.exports) {
    if (ex.kind === 'var' && ex.name === name) return resolveGlobal(proj, target, name, ex.qual || null, depth + 1, next);
    if (ex.kind === 'type' && ex.all) {
      const d = target.defs.get(name);
      if (d && d.kind === 'field') return defResult(target, name);
      // `class Runner a where run :: ..` exported as `Runner (..)` exports its methods too.
      if (d && d.kind === 'method' && d.cls === ex.name) return defResult(target, name);
    }
    if (ex.kind === 'module') {
      if (ex.name === target.name) { if (target.defs.has(name)) return defResult(target, name); continue; }
      for (const imp of target.imports) {
        if (imp.qualified || (imp.as !== ex.name && imp.module !== ex.name)) continue;
        if (imp.items && (imp.hiding ? imp.items.includes(name) : !imp.items.includes(name))) continue;
        const t2 = proj.modules.get(imp.module);
        const r = t2 ? exportedLookup(proj, t2, name, depth + 1, next) : { kind: 'external', module: imp.module, name, certain: !!(imp.items && !imp.hiding && imp.items.includes(name)) };
        if (!r) continue;
        if (r.kind === 'external' && !r.certain) { if (!fallback) fallback = r; continue; }
        return r;
      }
    }
  }
  return fallback;
}

// A top-level resolution (depth 0, nothing seen yet) is a pure function of the module table, which is complete before any function
// is lowered, so its answer is kept per module: the same name is resolved again at every use site, and each resolution walks the
// module's imports and the re-export chains of every module it imports (hub modules re-export hundreds of names). Resolutions
// made inside a re-export chain (depth > 0) depend on the path taken, so they are never kept. Callers treat the result as
// read-only.
const RESOLVE_MEMO = new WeakMap();   // module info -> (qualifier, name) -> resolution; a module's memo dies with the module
function resolveGlobal(proj, mod, name, qual, depth = 0, seen = null) {
  if (depth !== 0 || seen) return resolveGlobalUncached(proj, mod, name, qual, depth, seen || new Set());
  let memo = RESOLVE_MEMO.get(mod);
  if (!memo) { memo = new Map(); RESOLVE_MEMO.set(mod, memo); }
  const key = qual ? `${qual}\0${name}` : name;
  let r = memo.get(key);
  if (r === undefined) { r = resolveGlobalUncached(proj, mod, name, qual, 0, new Set()); memo.set(key, r); }
  return r;
}

function resolveGlobalUncached(proj, mod, name, qual, depth, seen) {
  if ((!qual || qual === mod.name) && mod.defs.has(name)) return defResult(mod, name);
  if (depth > HS_IR_LIMITS.maxResolveDepth) return { kind: 'unknown', reason: 'resolution-depth-cap' };
  const hits = [];
  const wildcard = [];
  let unknownReason = null;
  let unknownCandidates = null;
  for (const imp of visibleImports(mod, name, qual)) {
    const target = proj.modules.get(imp.module);
    if (target) {
      const r = exportedLookup(proj, target, name, depth + 1, seen);
      if (!r) continue;
      if (!qual && !imp.hiding && imp.items && !imp.items.includes(name)) {
        // Visible only through `T(..)`: it must really be a field/method of one of those types.
        const owner = r.kind === 'def' ? (r.def.kind === 'field' ? (proj.modules.get(r.mod)?.cons.get(r.def.con)?.type) : r.def.kind === 'method' ? r.def.cls : null) : null;
        if (!owner || !(imp.typeAll || []).includes(owner)) continue;
      }
      if (r.kind === 'unknown') { unknownReason = r.reason; if (r.candidates) unknownCandidates = r.candidates; }
      else if (r.kind === 'external' && !r.certain) wildcard.push(r.module || imp.module);   // a re-export chain's "might come from there" is a possibility, not a hit that makes a definition ambiguous
      else hits.push(r);
    } else if (qual || (imp.items && !imp.hiding && imp.items.includes(name))) hits.push({ kind: 'external', module: imp.module, name, certain: true });
    else wildcard.push(imp.module);   // includes `import M (T(..))` of a module we cannot read: possible, never certain
  }
  const keyOf = (r) => (r.kind === 'def' ? r.qid : `${r.module}.${r.name}`);
  const distinct = [...new Map(hits.map((r) => [keyOf(r), r])).values()];
  if (distinct.length === 1) return distinct[0];
  if (distinct.length > 1) return { kind: 'unknown', reason: 'ambiguous-import', candidates: distinct.map(keyOf) };
  if (unknownReason) return unknownCandidates ? { kind: 'unknown', reason: unknownReason, candidates: unknownCandidates } : { kind: 'unknown', reason: unknownReason };
  if (!qual && PRELUDE.has(name)) return { kind: 'builtin', module: 'Prelude', name };
  if (wildcard.length) return { kind: 'external', module: wildcard.length === 1 ? wildcard[0] : null, candidates: wildcard, name, certain: false };
  return { kind: 'unknown', reason: qual ? 'unknown-qualifier' : 'unbound-name' };
}

// The import-qualified name of a library reference. External: its module (or, when several wildcard
// imports compete, the one module the model registry knows for that name). Builtin: `Prelude.<name>`
// only for names the registry models, so user-visible names of unmodelled Prelude functions are unchanged.
function libraryName(r, name, qual) {
  if (r.kind === 'external') {
    if (r.module) return { name: `${r.module}.${name}` };
    const qa = qualifyAmbiguous(name, r.candidates);
    if (qa) return { name: `${qa.module}.${name}`, viaRegistry: true };
    return { name: qual ? `${qual}.${name}` : name };
  }
  if (r.kind === 'builtin' && isKnownApi('Prelude', name)) return { name: `Prelude.${name}` };
  return { name: qual ? `${qual}.${name}` : name };
}

// An IO action named in an executing position (`x <- getLine`, a statement) runs when sequenced: it is a call.
function asExecutedAction(v, ln) {
  if (v && v.kind === 'ident' && v.hs && (v.hs.resolution === 'builtin' || v.hs.resolution === 'external')) {
    return { kind: 'call', callee: v.name, args: [], line: ln, hs: { status: v.hs.resolution, effect: 'io', action: true, ...(v.hs.viaRegistry ? { viaRegistry: true, certain: false } : {}) } };
  }
  return v;
}

// ── CFG builder ──────────────────────────────────────────────────────────────
class Cfg {
  constructor(line) {
    this.nodes = {};
    this.n = 0;
    this.entry = this.mk('entry', line);
    this.exit = null;
    this.front = [this.entry];
  }

  mk(kind, line, extra) {
    const id = `n${this.n++}`;
    this.nodes[id] = { kind, line: line || 0, succ: [], pred: [], ...(extra || {}) };
    return id;
  }

  link(a, b) {
    if (!this.nodes[a].succ.includes(b)) { this.nodes[a].succ.push(b); this.nodes[b].pred.push(a); }
  }

  add(kind, line, extra) {
    const id = this.mk(kind, line, extra);
    for (const f of this.front) this.link(f, id);
    this.front = [id];
    return id;
  }

  finish(line) {
    this.exit = this.mk('exit', line);
    for (const f of this.front) this.link(f, this.exit);
    this.front = [];
    return { entry: this.entry, exit: this.exit, nodes: this.nodes };
  }
}

// ── AST helpers ──────────────────────────────────────────────────────────────
function countOcc(name, ast) {
  let n = 0;
  const seen = new WeakSet();
  const walk = (x) => {
    if (!x || typeof x !== 'object' || seen.has(x)) return;
    seen.add(x);
    if (Array.isArray(x)) { for (const y of x) walk(y); return; }
    if (x.t === 'var' && !x.qual && x.name === name) n++;
    for (const k of Object.keys(x)) { const v = x[k]; if (v && typeof v === 'object') walk(v); }
  };
  walk(ast);
  return n;
}

const unparen = (e) => { let x = e; while (x && x.t === 'paren') x = x.e; return x; };

function headVar(e) {
  const x = unparen(e);
  if (!x) return null;
  if (x.t === 'var' && !x.qual) return x.name;
  if (x.t === 'app') return headVar(x.f);
  if (x.t === 'op' && ['$', '>>=', '>>', '<$>', '*>', '<*', '<*>', '$!'].includes(x.op)) return headVar(x.l);
  return null;
}

// Names the body demands unconditionally: an executed statement head, or the
// scrutinee/condition of the top-level branch. Anything else is "potential".
function strictNames(items, out = new Set()) {
  for (const it of items) {
    if (!it) continue;
    if (it.t === 'sexpr' || it.t === 'sbind') { const h = headVar(it.e); if (h) out.add(h); continue; }
    if (it.t === 'slet') continue;
    const x = unparen(it);
    if (!x) continue;
    if (x.t === 'do') strictNames(x.stmts, out);
    else if (x.t === 'let') strictNames([x.body], out);
    else if (x.t === 'if') { const h = headVar(x.c); if (h) out.add(h); }
    else if (x.t === 'case') { const h = headVar(x.scrut); if (h) out.add(h); }
    else { const h = headVar(x); if (h) out.add(h); }
  }
  return out;
}

// ── bounded inlining of small pure helpers ───────────────────────────────────
// A call to a user function whose whole body is a small pure expression (a record builder, a wrapper,
// an operator chain) is lowered by substituting the already-lowered arguments into that body. That is
// what keeps record fields apart across a function return (`mkCfg l` builds {cmd: l, label: "fixed"},
// so `label c` stays clean) and what analyses the helper once per call context. The helper is still
// lowered and analysed on its own; the call is kept as a reference edge in the call graph.
const INLINE_MAX_NODES = 60;
const INLINE_MAX_DEPTH = 4;
// The most functions a record field may be resolved to at one application (see applyFieldCandidates).
const FIELD_CANDIDATE_CAP = 16;
const INLINE_KINDS = new Set(['var', 'con', 'lit', 'app', 'op', 'paren', 'tuple', 'list', 'rec', 'neg', 'lowered']);

function inlineScan(node, params, selfName, acc = { size: 0, ok: true }, headPos = false) {
  if (!acc.ok || !node || typeof node !== 'object') return acc;
  if (Array.isArray(node)) { for (const x of node) inlineScan(x, params, selfName, acc, false); return acc; }
  if (typeof node.t === 'string') {
    if (!INLINE_KINDS.has(node.t)) { acc.ok = false; return acc; }
    if (++acc.size > INLINE_MAX_NODES) { acc.ok = false; return acc; }
    if (node.t === 'var' && !node.qual) {
      if (node.name === selfName) { acc.ok = false; return acc; }          // recursion
      if (headPos && params.has(node.name)) { acc.ok = false; return acc; } // a parameter applied as a function
    }
    if (node.t === 'app') { inlineScan(node.f, params, selfName, acc, true); inlineScan(node.args, params, selfName, acc, false); return acc; }
    if (node.t === 'op') { inlineScan(node.l, params, selfName, acc, false); inlineScan(node.r, params, selfName, acc, false); return acc; }
  }
  for (const k of Object.keys(node)) {
    if (k === 't' || k === 'line') continue;
    const v = node[k];
    if (v && typeof v === 'object') inlineScan(v, params, selfName, acc, false);
  }
  return acc;
}

function inlinableBody(fnAst) {
  if (!fnAst || fnAst.clauses.length !== 1) return null;
  const c = fnAst.clauses[0];
  if (!c.pats.every((p) => p && p.t === 'pvar')) return null;
  if (!c.rhs || (c.rhs.guards && c.rhs.guards.length) || (c.rhs.where && c.rhs.where.length) || !c.rhs.body) return null;
  const params = new Set(c.pats.map((p) => p.name));
  const acc = inlineScan(c.rhs.body, params, fnAst.name);
  return acc.ok ? { params: c.pats.map((p) => p.name), body: c.rhs.body } : null;
}

// A point-free alias: `tidy = takeFileName`, `clean = trim . takeFileName`. A zero-argument binding whose whole right-hand side is a
// function name or a composition of function names IS the function it names, so applying it is applying them. Without this the
// application is an unresolved call, and a sanitizer (or a sink) reached through the alias loses its identity.
// Returns the right-hand side AST and the unqualified names it mentions, or null for anything else (guards, where, any other form).
function aliasBodyOf(fnAst) {
  if (!fnAst || fnAst.clauses.length !== 1) return null;
  const c = fnAst.clauses[0];
  if (c.pats.length || !c.rhs || (c.rhs.guards && c.rhs.guards.length) || (c.rhs.where && c.rhs.where.length) || !c.rhs.body) return null;
  const names = [];
  const argNames = [];   // names the alias applies its function to (`remember = writeIORef lastName`): checked for shadowing, not for being library names
  const ok = (e) => {
    const x = unparen(e);
    if (!x) return false;
    if (x.t === 'var') { if (!x.qual) names.push(x.name); return x.name !== fnAst.name; }
    if (x.t === 'op' && x.op === '.' && !x.qual) return ok(x.l) && ok(x.r);
    // A partial application of a library function to names or literals is an alias of that function with those arguments fixed.
    if (x.t === 'app') return ok(x.f) && x.args.every((a) => { const u = unparen(a); if (!u) return false; if (u.t === 'lit') return true; if (u.t === 'var') { if (!u.qual) argNames.push(u.name); return u.name !== fnAst.name; } return false; });
    return false;
  };
  return ok(c.rhs.body) ? { body: c.rhs.body, names, argNames } : null;
}

// `f = \x y -> ..`, `f = \case ..`, `f = \cases ..`: a function written in lambda form is the function `f x y = ..` (a `\case` takes one
// parameter and matches it; a `\cases` takes as many as its widest alternative and matches them as a tuple), so a call `f c` is resolved
// and analysed with the value it is given instead of being the unknown application of a closure value. Applied to top-level, `let` and
// `where` bindings alike (a guard or a `where` on the binding keeps it as written).
function lambdaBodied(f) {
  if (!f || f.clauses.length !== 1) return f;
  const c = f.clauses[0];
  const plain = c.rhs && !(c.rhs.guards && c.rhs.guards.length) && !(c.rhs.where && c.rhs.where.length) ? unparen(c.rhs.body) : null;
  const body = c.pats.length === 0 ? plain : null;
  if (!body) return f;
  if (body.t === 'lam' && body.params.every((p) => p && p.t === 'pvar')) return { ...f, clauses: [{ ...c, pats: body.params, rhs: { ...c.rhs, body: body.body } }] };
  if (body.t === 'lamcase') return { ...f, clauses: [{ ...c, pats: [{ t: 'pvar', name: '$lc' }], rhs: { ...c.rhs, body: { t: 'case', scrut: { t: 'var', name: '$lc', qual: null }, alts: body.alts, line: body.line } } }] };
  if (body.t === 'lamcases') {
    const n = Math.max(1, ...body.alts.map((a) => (a.pats || []).length));
    const pats = Array.from({ length: n }, (_, i) => ({ t: 'pvar', name: `$lc${i}` }));
    const scrut = n === 1 ? { t: 'var', name: '$lc0', qual: null } : { t: 'tuple', items: pats.map((p) => ({ t: 'var', name: p.name, qual: null })) };
    const alts = body.alts.map((a) => ({ pat: n === 1 ? (a.pats[0] || { t: 'pwild' }) : { t: 'ptuple', items: Array.from({ length: n }, (_, i) => a.pats[i] || { t: 'pwild' }) }, rhs: a.rhs, line: a.line }));
    return { ...f, clauses: [{ ...c, pats, rhs: { ...c.rhs, body: { t: 'case', scrut, alts, line: body.line } } }] };
  }
  return f;
}

// `f = g . h` (any chain of `.`, each piece a name or a partial application) is a function of one more argument by construction: `f x = g (h x)`,
// `server conn = liftIO . work conn` is `server conn x = liftIO (work conn x)`. A point-free handler then has the parameter the framework's reads
// pair with. Applied only when a piece of the chain is a PROJECT function (`isProject`): a chain of library names only (`rf = liftIO . BL.readFile`)
// stays the alias `aliasBodyOf` already expands at each call site, which keeps the sink at the caller's line and reports it once per call. The
// `.` here is composition: the parser reads record dot as a selection token.
function composedBodied(f, isProject) {
  if (!f || f.clauses.length !== 1) return f;
  const c = f.clauses[0];
  const plain = c.rhs && !(c.rhs.guards && c.rhs.guards.length) && !(c.rhs.where && c.rhs.where.length) ? unparen(c.rhs.body) : null;
  if (!plain || plain.t !== 'op' || plain.op !== '.' || plain.qual) return f;
  let project = false;
  const scanNames = (e, d) => {
    const u = unparen(e);
    if (!u || d > 20) return;
    if (u.t === 'var') { if (isProject(u.name, u.qual)) project = true; return; }
    if (u.t === 'op' && u.op === '.' && !u.qual) { scanNames(u.l, d + 1); scanNames(u.r, d + 1); return; }
    if (u.t === 'app') scanNames(u.f, d + 1);
  };
  scanNames(plain, 0);
  // A chain of library names with no parameters is the alias `aliasBodyOf` inlines at each call; anything else (a project function in the chain,
  // or a clause with parameters, `jsonResponse st = responseLBS st hdrs . encode`, which the alias path cannot take) becomes the function.
  if (!project && c.pats.length === 0 && aliasBodyOf(f)) return f;
  const apply = (e, arg) => { const u = unparen(e); return u && u.t === 'app' ? { ...u, args: [...u.args, arg] } : { t: 'app', f: e, args: [arg], line: plain.line }; };
  const compose = (e, arg) => { const u = unparen(e); return u && u.t === 'op' && u.op === '.' && !u.qual ? apply(u.l, compose(u.r, arg)) : apply(e, arg); };
  const x = { t: 'var', name: '$pf', qual: null, line: plain.line };
  return { ...f, clauses: [{ ...c, pats: [...c.pats, { t: 'pvar', name: '$pf' }], rhs: { ...c.rhs, body: compose(plain, x) } }] };
}

// A module-level mutable cell: `name = unsafePerformIO (newIORef ..)` (MVar, TVar, STRef alike; the NOINLINE pragma is a comment the parser
// does not see). A write anywhere in the project reaches a read anywhere (see lowerCellOp and the taint engine's cell seeds).
const CELL_NEW = new Set(['newIORef', 'newMVar', 'newEmptyMVar', 'newTVarIO', 'newTVar', 'newSTRef']);
function cellBodyOf(fnAst) {
  if (!fnAst || fnAst.clauses.length !== 1) return false;
  const c = fnAst.clauses[0];
  if (c.pats.length || !c.rhs || !c.rhs.body || (c.rhs.guards && c.rhs.guards.length)) return false;
  const b = unparen(c.rhs.body);
  let inner = null;
  if (b && b.t === 'app' && b.args.length === 1) { const h = unparen(b.f); if (h && h.t === 'var' && h.name === 'unsafePerformIO') inner = unparen(b.args[0]); }
  else if (b && b.t === 'op' && b.op === '$') { const h = unparen(b.l); if (h && h.t === 'var' && h.name === 'unsafePerformIO') inner = unparen(b.r); }
  if (!inner) return false;
  const head = inner.t === 'app' ? unparen(inner.f) : inner;
  return !!(head && head.t === 'var' && CELL_NEW.has(head.name));
}

// ── per-function lowering ────────────────────────────────────────────────────
class FnLowerer {
  constructor(proj, mod, fnInfo, scopes) {
    this.proj = proj;
    this.mod = mod;
    this.info = fnInfo; // {qid, name, line, parentName}
    this.scopes = scopes ? [...scopes] : [];
    this.base = this.scopes.length;
    this.cfg = new Cfg(fnInfo.line);
    this.depth = 0;
    this.tmp = 0;
    this.lam = 0;
    this.refs = [];
    this.deferred = [];
    this.captures = new Set();
    this.diagnostics = [];
    this.params = [];
    this.sawIO = false;
  }

  // scope handling
  push() { const m = new Map(); this.scopes.push(m); return m; }
  pop() { this.scopes.pop(); }
  declare(name, entry) { this.scopes[this.scopes.length - 1].set(name, entry); }
  lookupLocal(name) {
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      if (!this.scopes[i].has(name)) continue;
      const entry = this.scopes[i].get(name);
      // A parameter of an enclosing function is a captured variable here, not
      // one of this function's own positional parameters.
      if (i < this.base && entry.kind === 'param') { this.captures.add(name); return { kind: 'local', captured: true }; }
      return entry;
    }
    return null;
  }

  resolve(name, qual) {
    if (!qual) {
      const l = this.lookupLocal(name);
      if (l) return { kind: l.kind, ...l, name };
    }
    return resolveGlobal(this.proj, this.mod, name, qual || null);
  }

  noteRef(qid, via, line) { if (qid) this.refs.push({ target: qid, via, line }); }

  // ── expression lowering ────────────────────────────────────────────────────
  lowerExpr(e, line) {
    if (++this.depth > HS_IR_LIMITS.maxExprDepth) { this.depth--; this.diagnostics.push({ kind: 'lowering-gap', detail: 'expression-depth' }); return unknownExpr({ capped: 'expression-depth' }); }
    try { return this.lowerInner(e, line || 0); } finally { this.depth--; }
  }

  lowerInner(e, line) {
    if (!e) return unknownExpr();
    // While an inlined body is lowered, every node reports the CALL SITE's line: the callee's own line
    // belongs to a different place (often a different file).
    const ln = this.lineOverride || e.line || line;
    switch (e.t) {
      case 'lowered': return e.expr;
      case 'paren': return this.lowerExpr(e.e, ln);
      case 'lit': return { kind: 'literal', value: e.kind === 'int' || e.kind === 'float' ? Number(String(e.v).replace(/_/g, '')) : e.v };
      case 'con': return { kind: 'literal', value: e.name, hs: { con: e.name } };
      case 'var': return this.lowerVarValue(e, ln);
      case 'app': return this.lowerApp(e.f, e.args, ln);
      case 'op': return this.lowerOp(e, ln);
      case 'neg': return { kind: 'binary', op: '-', left: { kind: 'literal', value: 0 }, right: this.lowerExpr(e.e, ln) };
      // `read s :: Int`: the value is a number, so it is a clean constant for the taint engine. The lowered inner expression rides on `hs.inner`, which the rule and web
      // analyses read (an unsafe coercion in it, the id it names), exactly as they read `hs.selector`. (A sanitizer call would be wrong here: the engine's sanitizer label is per expression, so a
      // number in `"kill " ++ show n ++ name` would mark the tainted `name` sanitized too.)
      case 'typed': {
        if (e.digest) {   // `hash x :: Digest MD5`: the call itself, stamped with the algorithm the annotation selects
          const inner = this.lowerExpr(e.e, ln);
          if (inner && inner.kind === 'call') inner.hs = { ...(inner.hs || {}), digest: e.digest };
          return inner;
        }
        return { kind: 'literal', value: 0, hs: { numeric: e.type, inner: this.lowerExpr(e.e, ln) } };
      }
      case 'tuple': return { kind: 'array', elements: e.items.map((x) => this.lowerExpr(x, ln)), hs: { tuple: true } };
      case 'list': return { kind: 'array', elements: e.items.map((x) => this.lowerExpr(x, ln)) };
      case 'range': return { kind: 'array', elements: e.items.map((x) => this.lowerExpr(x, ln)), hs: { range: true } };
      case 'listcomp': return this.lowerListComp(e, ln);
      case 'rec': return this.lowerRecord(e, ln);
      case 'recupd': {
        const base = this.lowerExpr(e.base, ln);
        // `hs.base` names what is being updated (`def`, a parameter, a call's result), so a rule can tell a record built from a default from a
        // decoration of a record it was handed, whose untouched fields were set elsewhere.
        const baseName = base && base.kind === 'ident' ? base.name : base && base.kind === 'call' && typeof base.callee === 'string' ? base.callee : base ? base.kind : null;
        return mkUnion(base, { kind: 'object', props: e.fields.map((f) => ({ key: f.name, value: this.lowerExpr(f.e, ln) })), hs: { update: true, base: baseName } });
      }
      case 'if': {
        const c = this.lowerExpr(e.c, ln);
        return this.branch(c, ln, () => this.lowerExpr(e.a, ln), () => this.lowerExpr(e.b, ln));
      }
      case 'multiif': return this.lowerGuards(e.guards, ln);
      case 'case': return this.lowerCase(e, ln);
      case 'lamcase': return this.liftClosure({ params: [{ t: 'pvar', name: '$lc' }], body: { t: 'case', scrut: { t: 'var', name: '$lc', qual: null }, alts: e.alts, line: ln }, line: ln }, ln);
      // `\cases`: a lambda of as many parameters as the widest alternative, matched as a tuple.
      case 'lamcases': {
        const n = Math.max(1, ...e.alts.map((a) => (a.pats || []).length));
        const params = Array.from({ length: n }, (_, i) => ({ t: 'pvar', name: `$lc${i}` }));
        const scrut = n === 1 ? { t: 'var', name: '$lc0', qual: null } : { t: 'tuple', items: params.map((p) => ({ t: 'var', name: p.name, qual: null })) };
        const alts = e.alts.map((a) => ({ pat: n === 1 ? (a.pats[0] || { t: 'pwild' }) : { t: 'ptuple', items: Array.from({ length: n }, (_, i) => a.pats[i] || { t: 'pwild' }) }, rhs: a.rhs, line: a.line }));
        return this.liftClosure({ params, body: { t: 'case', scrut, alts, line: ln }, line: ln }, ln);
      }
      case 'lam': return this.liftClosure(e, ln);
      case 'let': {
        this.push();
        try {
          this.processDecls(e.decls, [e.body], ln);
          return this.lowerExpr(e.body, ln);
        } finally { this.pop(); }
      }
      case 'do': return this.lowerDo(e.stmts, ln);
      case 'lsec': case 'rsec': {
        const refs = this.sectionTargets(e);
        for (const r of refs) this.noteRef(r, 'section', ln);
        return { kind: 'array', elements: [this.lowerExpr(e.e, ln)], hs: { section: e.op, partial: { remaining: 1 } } };
      }
      // A Template Haskell splice in expression position: generated code the analysis never sees. The parser has already disclosed the
      // `th-splice` boundary for the module, so this is not a lowering gap of the IR; the value is unknown.
      case 'splice': return unknownExpr({ splice: true });
      // `#name` (OverloadedLabels): a label value, a literal naming the field. An IHP `get #name r` is then a library call with the label and
      // the record as arguments (the record's taint reaches the result; the field is not selected, a stated limit).
      case 'label': return { kind: 'literal', value: e.name, hs: { label: true } };
      default: this.diagnostics.push({ kind: 'lowering-gap', detail: e.t || 'unknown' }); return unknownExpr({ ast: e.t || 'unknown' });
    }
  }

  sectionTargets() { return []; }

  lowerRecord(e, ln) {
    const props = [];
    const cons = this.mod.cons.get(e.con.name) || this.proj.findCon(e.con.name);
    for (const f of e.fields) {
      if (f.wildcard) {
        for (const fld of (cons && cons.fields) || []) if (!e.fields.some((g) => g.name === fld)) props.push({ key: fld, value: { kind: 'ident', name: fld } });
      } else props.push({ key: f.name, value: this.lowerExpr(f.e, ln) });
    }
    return { kind: 'object', props, hs: { con: e.con.name } };
  }

  lowerListComp(e, ln) {
    for (const q of e.quals) {
      // a generator's pattern FILTERS (`[ r | Right r <- xs ]` skips a `Left`), so the element read is marked: a rule must not read it as a crash
      if (q.t === 'qbind') this.bindPattern(q.pat, { kind: 'member', object: this.lowerExpr(q.e, ln), prop: '[]', hs: { generator: true } }, ln);
      else if (q.t === 'qlet') this.processDecls(q.decls, [e.head], ln);
    }
    return { kind: 'array', elements: [this.lowerExpr(e.head, ln)], hs: { comprehension: true } };
  }

  // A function name used as a value (not applied).
  lowerVarValue(e, ln) {
    const r = this.resolve(e.name, e.qual);
    if (r.kind === 'alias') return r.expr;
    if (r.kind === 'def' && r.def.kind === 'field') return { kind: 'ident', name: e.name, hs: { fieldSelector: r.name } };
    if (r.kind === 'def' && r.def.kind === 'fun' && isKnownApi(r.mod, r.name)) {
      // a modelled name the project itself defines (see applyVar): the registry's meaning, the definition still referenced
      this.noteRef(r.qid, 'modelled-definition', ln);
      return { kind: 'ident', name: `${r.mod}.${r.name}`, hs: { resolution: 'external', certain: true, modelledDefinition: r.qid } };
    }
    if (r.kind === 'def' || r.kind === 'localfn') {
      this.noteRef(r.qid, 'reference', ln);
      return { kind: 'ident', name: this.canonical(r), hs: { functionRef: r.qid } };
    }
    if (r.kind === 'param' || r.kind === 'local') return { kind: 'ident', name: e.name };
    if (r.kind === 'unknown' && r.reason === 'ambiguous-import') for (const q of r.candidates || []) this.noteRef(q, 'ambiguous-import', ln);
    const lib = libraryName(r, e.name, e.qual);
    const viaReg = lib.viaRegistry ? { viaRegistry: true, certain: false } : {};
    // A modelled SOURCE action named as a value (`getLine >>= f`, `fmap g getLine`) yields untrusted data
    // wherever it is bound, so it lowers to the call that produces it.
    if ((r.kind === 'external' || r.kind === 'builtin') && isSourceApi(lib.name)) {
      return this.sourceValue({ kind: 'call', callee: lib.name, args: [], line: ln, hs: { status: r.kind, effect: 'io', action: true, ...viaReg } }, ln);
    }
    return { kind: 'ident', name: lib.name, hs: { resolution: r.kind, ...viaReg } };
  }

  // The project function the compiler says a call of `name` on line `ln` reaches, as a resolution record, or null. Not inside an inlined
  // body (its lines belong to another file), and only for a function the project defines in the module the compiler names.
  compilerResolve(name, ln) {
    const ev = this.proj.compilerEvidence;
    if (!ev || this.inlineDepth || !this.mod || !/^[A-Za-z_]/.test(String(name))) return null;
    const t = ev.targetAt(this.mod.file, ln, name);
    if (!t) return null;
    for (const m of this.proj.modules.values()) {
      if (m.name !== t.module || (t.toFile && m.file !== t.toFile)) continue;
      const def = m.defs.get(name);
      if (def && def.kind === 'fun') return { kind: 'def', def, qid: def.qid, mod: m.name, name };
    }
    return null;
  }

  // The library function the compiler says a call of `name` on line `ln` reaches, mapped to the module the registry models it under, or
  // null (no evidence, a project name, an unmodelled function, several modelled modules). Never inside an inlined body.
  compilerLibrary(name, ln) {
    const ev = this.proj.compilerEvidence;
    if (!ev || !ev.libraryAt || this.inlineDepth || !this.mod || !/^[A-Za-z_]/.test(String(name))) return null;
    const t = ev.libraryAt(this.mod.file, ln, name);
    if (!t) return null;
    const module = catalogModuleFor(t.module, name, t.unit);
    return module ? { module, definedIn: t.module } : null;
  }

  // The candidate instance method a class-method call reaches, when the compiler's dictionaries on that line name exactly one of the
  // candidate instances' declarations. Several, or none of the candidates, is null (the candidates stay).
  compilerInstance(method, ln, candidates) {
    const ev = this.proj.compilerEvidence;
    if (!ev || !ev.instancesAt || this.inlineDepth || !this.mod || !candidates || !candidates.length) return null;
    const decls = ev.instancesAt(this.mod.file, ln, method);
    if (!decls.length) return null;
    const hits = candidates.filter((q) => { const m = this.proj.instanceMeta.get(q); return m && decls.some((d) => d.file === m.file && d.line === m.instLine); });
    if (hits.length !== 1) return null;
    const m = this.proj.instanceMeta.get(hits[0]);
    return { qid: hits[0], name: m.name, type: m.type };
  }

  canonical(r) {
    if (r.kind === 'def') return `${r.mod}.${r.name}`;
    if (r.kind === 'localfn') return r.canonical;
    return r.name;
  }

  // ── application ────────────────────────────────────────────────────────────
  lowerApp(fAst, argAsts, ln, via) {
    const f = unparen(fAst);
    if (!f) return unknownExpr();
    if (f.t === 'app') return this.lowerApp(f.f, [...f.args, ...argAsts], ln, via);
    if (!argAsts.length) return this.lowerExpr(f, ln);
    if (f.t === 'op') {
      if (f.op === '.') {
        const [a0, ...rest] = argAsts;
        return this.lowerApp(f.l, [{ t: 'app', f: f.r, args: [a0], line: ln }, ...rest], ln, via);
      }
      if (f.op === '$' || f.op === '$!') return this.lowerApp(f.l, [f.r, ...argAsts], ln, via);
      if (f.op === '&') return this.lowerApp(f.r, [f.l, ...argAsts], ln, via);
    }
    if (f.t === 'rsec') return this.lowerOp({ t: 'op', op: f.op, qual: f.qual, l: argAsts[0], r: f.e, line: ln }, ln);
    if (f.t === 'lsec') return this.lowerOp({ t: 'op', op: f.op, qual: f.qual, l: f.e, r: argAsts[0], line: ln }, ln);
    if (f.t === 'lam') return this.betaReduce(f, argAsts, ln, via);
    // `m >>= \case ...`: a \case applied to its argument is a case on that argument, run here (not a call of an unknown lifted function)
    if (f.t === 'lamcase') return this.betaReduce({ params: [{ t: 'pvar', name: '$lc' }], body: { t: 'case', scrut: { t: 'var', name: '$lc', qual: null }, alts: f.alts, line: ln }, line: ln }, argAsts, ln, via);
    if (f.t === 'var') return this.applyVar(f, argAsts, ln, via);
    if (f.t === 'con') {
      const cons = this.mod.cons.get(f.name) || this.proj.findCon(f.name);
      const elements = argAsts.map((a) => this.lowerExpr(a, ln));
      if (cons && cons.fields) return { kind: 'object', props: cons.fields.map((k, i) => ({ key: k, value: elements[i] || unknownExpr() })), hs: { con: f.name } };
      // A library constructor the models name (hasql's `Statement sql enc dec prepared`, postgresql-simple's `Query bytes`) is applied like
      // the function it is: a call to its qualified name, which the catalog matches as a sink. Every other library constructor stays a
      // positional record (`array`, `hs.con`), and a project constructor is never a library API.
      if (!cons) {
        const r = resolveGlobal(this.proj, this.mod, f.name, f.qual || null);
        if (r && r.kind === 'external') {
          const api = libraryName(r, f.name, f.qual).name;
          const dot = api.lastIndexOf('.');
          if (dot > 0 && isKnownApi(api.slice(0, dot), api.slice(dot + 1))) return { kind: 'call', callee: api, args: elements, line: ln, hs: { status: 'external', certain: true, con: f.name } };
        }
      }
      return { kind: 'array', elements, hs: { con: f.name } };
    }
    // Function-valued conditional/let/case etc.: the target is not statically known.
    const fv = this.lowerExpr(f, ln);
    return { kind: 'call', callee: '<indirect>', args: [fv, ...argAsts.map((a) => this.lowerExpr(a, ln))], hs: { status: 'unknown', reason: 'computed-function', via } };
  }

  betaReduce(lam, argAsts, ln, via) {
    const n = Math.min(lam.params.length, argAsts.length);
    this.push();
    try {
      // `action >>= \x -> k` and `f <$> action` RUN the action and hand its result to the lambda, even when the lambda ignores it (`\_ -> k`):
      // the action is executed where it is sequenced, not only where its result is used.
      const runs = via === 'bind' || via === 'fmap' || via === 'applicative';
      for (let i = 0; i < n; i++) this.bindPattern(lam.params[i], this.lowerExpr(argAsts[i], ln), ln, runs ? { executed: true } : undefined);
      if (lam.params.length > argAsts.length) return { kind: 'array', elements: argAsts.map((a) => this.lowerExpr(a, ln)), hs: { partial: { remaining: lam.params.length - argAsts.length }, closure: true } };
      const body = this.lowerExpr(lam.body, ln);
      if (argAsts.length > n) return { kind: 'call', callee: '<indirect>', args: [body, ...argAsts.slice(n).map((a) => this.lowerExpr(a, ln))], hs: { status: 'unknown', reason: 'result-applied' } };
      return body;
    } finally { this.pop(); }
  }

  applyVar(f, argAsts, ln, via) {
    const r = this.resolve(f.name, f.qual);
    // `iQ`: the parser's stand-in for a string-interpolating quasi-quote (`[i|.. #{a} .. #{b}|]` becomes `(iQ (a) (b))`, haskell-parser.js
    // INTERP_QUOTERS): the value is the concatenation of the interpolated expressions. Only the unbound name is taken; a project `iQ` is itself.
    if (f.name === 'iQ' && !f.qual && r.kind === 'unknown' && argAsts.length) {
      const parts = argAsts.map((a) => this.lowerExpr(a, ln));
      return parts.reduce((acc, p) => ({ kind: 'binary', op: '+', left: acc, right: p, hs: { concat: '<>', quasiquote: true } }));
    }
    // Bounded collection summaries only apply to library names, never a user definition.
    if (HOF[f.name] && (r.kind === 'builtin' || r.kind === 'external')) {
      const out = this.lowerHof(f.name, argAsts, ln);
      if (out) return out;
    }
    // `maybe d f m` and `either f g e` apply a function to the value inside: `f` (and `g`) are called with it, so a sink passed as the function
    // (`maybe (pure ()) callCommand mc`) is reached by the value. The result is whichever branch ran.
    if ((r.kind === 'builtin' || r.kind === 'external') && ((f.name === 'maybe' && argAsts.length >= 3) || (f.name === 'either' && argAsts.length >= 3))) {
      // The scrutinee is examined whichever branch runs, so it is the condition of a two-way branch (an ignored payload, `\\_ -> ..`, still reads it).
      const scrut = this.lowerExpr(argAsts[2], ln);
      const inner = { t: 'lowered', expr: scrut };
      return f.name === 'maybe'
        ? this.branch(scrut, ln, () => this.lowerApp(argAsts[1], [inner], ln, f.name), () => this.lowerExpr(argAsts[0], ln))
        : this.branch(scrut, ln, () => this.lowerApp(argAsts[1], [inner], ln, f.name), () => this.lowerApp(argAsts[0], [inner], ln, f.name));
    }
    // `flip f a b` is `f b a`: the function is applied with its first two arguments exchanged (`slug >>= flip Map.lookup templates` is
    // `Map.lookup slug templates`, whose result comes from the table). Fewer than three arguments is still the partial value it was.
    if ((r.kind === 'builtin' || r.kind === 'external') && !f.qual && f.name === 'flip' && argAsts.length >= 3) return this.lowerApp(argAsts[0], [argAsts[2], argAsts[1], ...argAsts.slice(3)], ln, via);
    // Selectors and combinators over a tuple that is written out: `fst (a, b)` is `a`, `const x y` is `x`, `uncurry f (a, b)` is `f a b`.
    if ((r.kind === 'builtin' || r.kind === 'external') && !f.qual) {
      const tup = (a) => { const u = unparen(a); return u && u.t === 'tuple' && u.items.length === 2 ? u.items : null; };
      if ((f.name === 'fst' || f.name === 'snd') && argAsts.length === 1 && tup(argAsts[0])) return this.lowerExpr(tup(argAsts[0])[f.name === 'fst' ? 0 : 1], ln);
      if (f.name === 'const' && argAsts.length === 2) { this.lowerExpr(argAsts[1], ln); return this.lowerExpr(argAsts[0], ln); }
      if (f.name === 'uncurry' && argAsts.length === 2 && tup(argAsts[1])) return this.lowerApp(argAsts[0], tup(argAsts[1]), ln, via);
    }
    if (r.kind === 'def' && r.def.kind === 'field' && argAsts.length >= 1) {
      // `exec ops x` where `ops` is a top-level constant record whose `exec` field holds a function: the application is of THAT function. The
      // held function is found in the constant's record syntax (`Ops { exec = \x -> .. }` or `Ops { exec = pingHost }`); a positional
      // construction, a field set by an update, or a record built at run time stay an indirect call.
      const held = argAsts.length > 1 ? this.heldFieldFunction(r, argAsts[0], ln) : null;
      if (held) {
        const lowered = argAsts.slice(1).map((a) => ({ t: 'lowered', expr: this.lowerExpr(a, ln) }));
        const savedMod = this.mod; const savedOverride = this.lineOverride;
        this.lineOverride = this.lineOverride || ln; this.inlineDepth = (this.inlineDepth || 0) + 1; this.mod = held.mod;
        try { return this.lowerApp(held.expr, lowered, ln, via); } finally { this.mod = savedMod; this.lineOverride = savedOverride; this.inlineDepth -= 1; }
      }
      const obj = this.lowerExpr(argAsts[0], ln);
      if (argAsts.length > 1) {
        const viaField = this.applyFieldCandidates(r.def.con, r.name, argAsts.slice(1), ln, via, this.proj.modules.get(r.mod) || null);
        if (viaField) return viaField;
      }
      const mem = { kind: 'member', object: obj, prop: r.name };
      return argAsts.length === 1 ? mem : { kind: 'call', callee: '<indirect>', args: [mem, ...argAsts.slice(1).map((a) => this.lowerExpr(a, ln))], hs: { status: 'unknown', reason: 'field-applied' } };
    }
    // `psUnkownHost host` where `psUnkownHost` was bound by a record pattern: the functions the project stores in that field.
    if (r.kind === 'local' && r.field && argAsts.length) {
      const viaField = this.applyFieldCandidates(r.field.con, r.field.name, argAsts, ln, via, this.mod && this.mod.cons.has(r.field.con) ? this.mod : null);
      if (viaField) return viaField;
    }
    const viaAlias = this.applyAlias(r, argAsts, ln, via);
    if (viaAlias) return viaAlias;
    // A SOURCE api that takes a callback hands the data to the callback (`filesOpts opts $ \\_ fs -> ..`, `receiveData conn >>= \\msg -> ..` is
    // the bind form and already a source): every parameter of a lambda argument receives the call's value, so the closure starts with
    // `param = <the call without its callbacks>` and the ordinary source machinery labels it. Only an unbound library name qualifies.
    // (a project that defines a modelled module, a framework scanning itself, resolves the name to its own definition: the registry still says
    // what the call hands its caller, so it is a source api here too, as the modelled-definition branch below lowers it)
    const apiName = (r.kind === 'external' || r.kind === 'builtin') ? libraryName(r, f.name, f.qual).name : (r.kind === 'def' && r.def.kind === 'fun' && isKnownApi(r.mod, r.name)) ? `${r.mod}.${r.name}` : null;
    const sourceApi = !!apiName && isSourceApi(apiName);
    // A ROUTE registration whose path has a capture (`get ("invoices" <//> var <//> "pdf") $ \number -> ..`, Spock): the handler lambda's
    // parameters are the captures, seeded with the capture's own source name (`Web.Spock.var`, a modelled source).
    const routeCapture = !!apiName && ROUTE_CAPTURES.find((rc) => rc.route.test(apiName) && argAsts.some((a) => { const u = unparen(a); return u && u.t !== 'lam' && astMentionsVar(u, rc.capture); }));
    let args;
    if ((sourceApi || routeCapture) && argAsts.some((a) => { const u = unparen(a); return u && u.t === 'lam'; })) {
      const plain = argAsts.map((a) => { const u = unparen(a); return u && u.t === 'lam' ? null : this.lowerExpr(a, ln); });
      const seed = routeCapture && !sourceApi
        ? { kind: 'call', callee: routeCapture.source, args: [], line: ln, hs: { status: 'external', routeCapture: true } }
        : { kind: 'call', callee: apiName, args: plain.filter(Boolean), line: ln, hs: { status: 'external', callbackSource: true } };
      args = argAsts.map((a, i) => plain[i] || this.liftClosure(unparen(a), ln, seed));
    } else args = argAsts.map((a) => this.lowerExpr(a, ln));
    // `lookup key table` returns an element OF the table: the key chooses which, it is not where the value comes from. Only the table
    // flows to the result, so a constant table gives a constant result however tainted the key is.
    let selector = null;
    if (f.name === 'lookup' && args.length === 2 && (r.kind === 'builtin' || r.kind === 'external')) { selector = args[0]; args = [args[1]]; }
    else if (f.name === 'findWithDefault' && args.length === 3 && (r.kind === 'builtin' || r.kind === 'external')) { selector = args[1]; args = [args[0], args[2]]; }
    const hs = { via };
    // The key stays on the call as `hs.selector`: taint ignores it (it only chooses), but a rule asking "does caller text decide whether
    // this fails" (fromJust (lookup key t)) still sees it.
    if (selector) hs.selector = selector;
    let callee = f.qual ? `${f.qual}.${f.name}` : f.name;
    const arity = (r.kind === 'def' && r.def.kind === 'fun') ? r.def.arity : (r.kind === 'localfn' ? r.arity : -1);
    if (r.kind === 'def' && r.def.kind === 'fun' && isKnownApi(r.mod, r.name)) {
      // The project defines a module the model registry models: the project IS the framework (a framework repository scanning itself) or
      // carries a copy of it. The registry says what the name means to its caller (a request read, a sink, a sanitizer), which the
      // definition's body, written in terms the registry does not model (an implicit request parameter, a parser over it), does not show.
      // The call is lowered as the library call; the definition is still referenced, so it is never an uncalled entry point, and its own
      // body is still analysed as a function of the project. Pinned both ways in test/haskell/haskell-taint-shapes.test.js.
      this.noteRef(r.qid, 'modelled-definition', ln);
      callee = `${r.mod}.${r.name}`;
      hs.status = 'external'; hs.certain = true; hs.modelledDefinition = r.qid;
      hs.effect = r.def.sig ? (r.def.sig.returnsIO ? 'io' : 'pure') : (IO_NAMES.has(f.name) ? 'io' : 'unknown');
      if (hs.effect === 'io') this.sawIO = true;
    } else if ((r.kind === 'def' && r.def.kind === 'fun') || r.kind === 'localfn') {
      callee = this.canonical(r);
      hs.status = 'resolved'; hs.target = r.qid;
      if (r.kind === 'def' && arity === args.length && arity > 0 && (this.inlineDepth || 0) < INLINE_MAX_DEPTH) {
        const inl = this.tryInline(r, args, ln, via);
        if (inl) return inl;
      }
      if (arity > args.length) {
        this.noteRef(r.qid, 'partial', ln);
        return { kind: 'array', elements: args, hs: { partial: { target: r.qid, name: callee, remaining: arity - args.length } } };
      }
      const sig = r.kind === 'def' ? r.def.sig : null;
      hs.effect = sig ? (sig.returnsIO ? 'io' : 'pure') : 'unknown';
    } else if (r.kind === 'def' && r.def.kind === 'ffi') {
      // A foreign function: the code behind it is not analysed, so the call is an opaque boundary.
      callee = `${r.mod}.${r.name}`;
      hs.status = 'ffi'; hs.reason = 'foreign-function'; hs.effect = 'io';
    } else if (r.kind === 'def' && r.def.kind === 'method') {
      callee = `${r.mod}.${r.name}`;
      hs.status = 'typeclass'; hs.cls = r.def.cls; hs.method = r.name; hs.target = r.qid;
      hs.candidates = this.proj.instancesOf(r.def.cls, r.name);
      hs.effect = 'unknown';
      // `run Shell x`: an argument that is a constructor of a type with exactly one visible instance of the class names the instance, so the
      // call is a call of that instance's method (a resolved edge, not a set of candidates). An argument of unknown type keeps the candidates.
      const picked = this.dispatchInstance(r.def.cls, r.name, args);
      if (picked) { callee = picked.name; hs.status = 'resolved'; hs.target = picked.qid; hs.dispatchedOn = picked.type; delete hs.candidates; }
      else {
        // The compiler built this call's dictionary from one instance declaration (scripts/hie-export): that instance's method is the call.
        const ci = this.compilerInstance(r.name, ln, hs.candidates);
        if (ci) {
          callee = ci.name; hs.status = 'resolved'; hs.target = ci.qid; hs.resolvedBy = 'compiler'; hs.staticReason = 'several-instances';
          if (ci.type) hs.dispatchedOn = ci.type;
          delete hs.candidates;
          this.proj.compilerCounts.resolvedInstanceCalls++;
        }
      }
    } else if (r.kind === 'param') {
      hs.status = 'param'; hs.paramIndex = r.index; hs.effect = 'unknown';
    } else if (r.kind === 'local') {
      hs.status = 'unknown'; hs.reason = 'local-function-value'; hs.effect = 'unknown';
    } else if (r.kind === 'external') {
      const lib = libraryName(r, f.name, f.qual);
      callee = lib.name;
      hs.status = 'external'; hs.certain = lib.viaRegistry ? false : r.certain; if (lib.viaRegistry) hs.viaRegistry = true; hs.effect = IO_NAMES.has(f.name) ? 'io' : 'unknown';
      // A library name the registry does not know under the module it was imported from (`import GHC.IO.Handle.Text (hGetLine)`, a
      // custom prelude's re-export) may be a modelled function under another module of its package: the compiler names the function.
      // Only an unmodelled name is looked up, so an answer the registry already gives is never changed.
      const dot = callee.lastIndexOf('.');
      const cl = dot > 0 && !isKnownApi(callee.slice(0, dot), f.name) ? this.compilerLibrary(f.name, ln) : null;
      if (cl) {
        callee = `${cl.module}.${f.name}`; hs.certain = true; delete hs.viaRegistry;
        hs.resolvedBy = 'compiler'; hs.staticName = lib.name; hs.definedIn = cl.definedIn;
        this.proj.compilerCounts.resolvedLibraryCalls++;
      }
      if (IO_NAMES.has(f.name)) this.sawIO = true;
    } else if (r.kind === 'builtin') {
      callee = libraryName(r, f.name, f.qual).name;
      hs.status = 'builtin'; hs.effect = IO_NAMES.has(f.name) ? 'io' : 'pure';
      if (IO_NAMES.has(f.name)) this.sawIO = true;
    } else if (this.compilerResolve(f.name, ln)) {
      // The static resolver could not name the function; the compiler did (scripts/hie-export, haskell-compiler-evidence.js). Only here,
      // never for a call the resolver answered. Lowered as a resolved project call, without inlining, and marked with what decided it.
      const cr = this.compilerResolve(f.name, ln);
      callee = this.canonical(cr);
      hs.status = 'resolved'; hs.target = cr.qid; hs.resolvedBy = 'compiler'; hs.staticReason = r.reason || 'unresolved';
      this.proj.compilerCounts.resolvedCalls++;
      if (cr.def.arity > args.length) {
        this.noteRef(cr.qid, 'partial', ln);
        return { kind: 'array', elements: args, hs: { partial: { target: cr.qid, name: callee, remaining: cr.def.arity - args.length } } };
      }
      hs.effect = cr.def.sig ? (cr.def.sig.returnsIO ? 'io' : 'pure') : 'unknown';
    } else if (this.compilerLibrary(f.name, ln)) {
      // The compiler says the name is a library function; the registry knows it under the module this maps to (catalogModuleFor).
      const cl = this.compilerLibrary(f.name, ln);
      callee = `${cl.module}.${f.name}`;
      hs.status = 'external'; hs.certain = true; hs.resolvedBy = 'compiler'; hs.staticReason = r.reason || 'unresolved'; hs.definedIn = cl.definedIn;
      hs.effect = IO_NAMES.has(f.name) ? 'io' : 'unknown';
      if (IO_NAMES.has(f.name)) this.sawIO = true;
      this.proj.compilerCounts.resolvedLibraryCalls++;
    } else {
      hs.status = 'unknown'; hs.reason = r.reason || 'unresolved'; hs.effect = 'unknown';
      // An import that two modules both satisfy (the Posix and Windows variants of one module behind a CPP conditional, two re-exports of
      // one name) is a call to ONE of them, which one is not decided here. Each candidate is referenced, so none of them reads as a
      // function nothing in the project uses.
      if (r.reason === 'ambiguous-import') { for (const q of r.candidates || []) this.noteRef(q, 'ambiguous-import', ln); if (r.candidates && r.candidates.length) hs.candidates = [...r.candidates]; }   // the rules may judge a property every candidate shares
    }
    if (hs.status === 'resolved' || hs.status === 'typeclass') {
      const ctxTargets = args.map((a) => argTargets(a));
      if (ctxTargets.some((t) => t.length)) hs.argTargets = ctxTargets;
    }
    const call = { kind: 'call', callee, args, line: ln, hs };
    if (hs.status === 'external' || hs.status === 'builtin') {
      const cell = this.lowerCellOp(callee, args, argAsts, ln, call);
      if (cell) return cell;
    }
    // `setRequestBodyJSON body req` returns the REQUEST with a body: the body's taint is a property of the body, and
    // must not make the request's URL tainted. The call still gets its own node so a sink on the body argument fires.
    if ((hs.status === 'external' || hs.status === 'builtin') && BODY_SETTER.test(callee) && args.length >= 2) {
      const t = `$body${this.tmp++}`;
      this.cfg.add('assign', ln, { target: t, source: call, hs: { demand: 'executed', bodySetter: true } });
      return args[args.length - 1];
    }
    return (hs.status === 'external' || hs.status === 'builtin') && isSourceApi(callee) ? this.sourceValue(call, ln) : call;
  }

  // The instance a class-method call dispatches to, when an argument is a constructor (nullary, positional or record) of a type that has
  // exactly one visible instance of the class. Several candidate types, or no constructor argument, is null (the candidates stay).
  dispatchInstance(cls, method, args) {
    const cands = this.proj.instancesOf(cls, method);
    if (!cands.length) return null;
    const types = new Set();
    for (const a of args) {
      const con = a && a.hs && a.hs.con;
      if (!con) continue;
      const c = this.mod.cons.get(con) || this.proj.findCon(con);
      if (c && c.type) types.add(c.type);
    }
    if (types.size !== 1) return null;
    const [type] = types;
    const hits = cands.filter((q) => { const m = this.proj.instanceMeta.get(q); return m && m.type === type; });
    if (hits.length !== 1) return null;
    return { qid: hits[0], name: this.proj.instanceMeta.get(hits[0]).name, type };
  }

  // The function a record field of a top-level constant holds: `ops = Ops { exec = \x -> .. }` for `exec ops`. Returns the field's expression
  // and the module it was written in, or null (the constant is not a single record literal, or the field is not set there).
  heldFieldFunction(r, objAst, ln) {
    if ((this.inlineDepth || 0) >= INLINE_MAX_DEPTH) return null;
    const u = unparen(objAst);
    if (!u || u.t !== 'var') return null;
    const r0 = this.resolve(u.name, u.qual);
    if (r0.kind !== 'def' || r0.def.kind !== 'fun' || r0.def.arity !== 0) return null;
    const mod = this.proj.modules.get(r0.mod);
    const fnAst = mod && mod.groups.funs.find((f) => f.name === r0.name);
    if (!fnAst || fnAst.clauses.length !== 1) return null;
    const c = fnAst.clauses[0];
    if (c.pats.length || !c.rhs || (c.rhs.guards && c.rhs.guards.length) || (c.rhs.where && c.rhs.where.length) || !c.rhs.body) return null;
    const body = unparen(c.rhs.body);
    if (!body || body.t !== 'rec' || !body.con || body.con.name !== r.def.con) return null;
    const fld = (body.fields || []).find((f) => !f.wildcard && f.name === r.name && f.e);
    if (!fld) return null;
    this.noteRef(r0.qid, 'reference', ln);
    return { mod, expr: fld.e };
  }

  // A function held in a record field whose record is NOT a top-level constant (a parameter bound by `Con {..}`, a record built at run time):
  // the application is the union of the functions the project stores in that field, found in every construction of the constructor
  // (`Con { f = g }`, or `Con{..}` with `f <- pure g` / `f = g` in the building function; a `case`/`if` chooses among them; `pure`/`return` is
  // peeled; `const <$> e` / `const e` is a function that ignores its argument). Any construction whose value cannot be classified (a lambda
  // with captured locals, an arbitrary expression) leaves the call unresolved as before: a partial answer would hide a sink or invent one.
  applyFieldCandidates(con, field, argAsts, ln, via, owner = null) {
    if (!con || !field || (this.inlineDepth || 0) >= INLINE_MAX_DEPTH) return null;
    const cands = this.proj.fieldFunctionCandidates(con, field, owner);
    // Every candidate is lowered at every application of the field, so the work is (constructions x applications). Past the cap the call
    // stays the indirect call it was before candidates existed: unresolved is a stated answer, a project that runs out of memory is not.
    if (!cands.length || cands.length > FIELD_CANDIDATE_CAP || cands.some((c) => c.kind === 'opaque')) return null;
    const lowered = argAsts.map((a) => ({ t: 'lowered', expr: this.lowerExpr(a, ln) }));
    let out = null;
    for (const c of cands) {
      let v;
      if (c.kind === 'ignores') v = unknownExpr({ fieldFunction: `${con}.${field}`, ignoresArguments: true });
      else {
        const savedMod = this.mod; const savedOverride = this.lineOverride;
        this.lineOverride = this.lineOverride || ln; this.inlineDepth = (this.inlineDepth || 0) + 1; this.mod = c.mod;
        try { v = this.lowerApp(c.expr, lowered, ln, via); } finally { this.mod = savedMod; this.lineOverride = savedOverride; this.inlineDepth -= 1; }
      }
      out = mkUnion(out, v);
    }
    // `fieldCandidates` is how many functions the project stores in the field. It must not be written to `candidates`: when the one stored
    // function is a small wrapper whose inlined body is a class-method call, `out` IS that call, and its `hs.candidates` is the list of
    // instance methods the call graph iterates (a number there stopped the whole project's IR with "not iterable").
    if (out) out.hs = { ...(out.hs || {}), fieldFunction: `${con}.${field}`, fieldCandidates: cands.length };
    return out;
  }

  // A mutable cell held in a local variable (see CELL_OPS): a write is an assignment of the cell's variable, a read is that variable, a modify is
  // the function applied to it. Anything else (a cell that is not a local variable, a missing argument) is the plain call.
  lowerCellOp(callee, args, argAsts, ln, call) {
    const op = CELL_OPS[callee];
    if (!op) return null;
    const ref = args[0];
    let name = null; let global = false;
    if (ref && ref.kind === 'ident' && ref.name && !ref.hs) name = ref.name;
    else {
      // A module-level cell (cellBodyOf): one variable for the whole project, `$cell:<qid>`, which the taint engine seeds across functions.
      const u = unparen(argAsts[0]);
      if (u && u.t === 'var') {
        const r = this.resolve(u.name, u.qual);
        if (r.kind === 'def' && r.def.kind === 'fun' && r.def.arity === 0) {
          const mod = this.proj.modules.get(r.mod);
          if (cellBodyOf(mod && mod.groups.funs.find((f) => f.name === r.name))) { name = `$cell:${r.def.qid}`; global = true; this.noteRef(r.def.qid, 'reference', ln); }
        }
      }
    }
    if (!name) return null;
    this.sawIO = true;
    const cell = global ? { kind: 'ident', name, hs: { globalCell: true } } : { kind: 'ident', name };
    if (op === 'read') return cell;
    if (op === 'write' && args.length >= 2) { this.cfg.add('assign', ln, { target: name, source: args[1], hs: { demand: 'executed', cellWrite: callee, ...(global ? { globalCell: true } : {}) } }); return call; }
    if (op === 'modify' && argAsts.length >= 2) {
      const applied = this.lowerApp(argAsts[1], [{ t: 'lowered', expr: cell }], ln, callee);
      this.cfg.add('assign', ln, { target: name, source: applied, hs: { demand: 'executed', cellWrite: callee, ...(global ? { globalCell: true } : {}) } });
      return call;
    }
    return null;
  }

  // A modelled source read gets its own assignment node, so the evidence chain names the exact line the
  // untrusted data entered, even when the read sits inside a larger expression (`f =<< getLine`).
  sourceValue(call, ln) {
    const t = `$src${this.tmp++}`;
    this.cfg.add('assign', call.line || ln, { target: t, source: call, hs: { demand: 'executed', source: true } });
    return { kind: 'ident', name: t, hs: { sourceTemp: call.callee } };
  }

  // Apply a point-free alias (see aliasBodyOf) as the function(s) it names. The names are looked up where the alias was DEFINED; a
  // local binding of one of them at the use site would capture it, so that case is left to the ordinary (unresolved) call.
  applyAlias(r, argAsts, ln, via) {
    let alias = null; let calleeMod = this.mod;
    if (r.kind === 'local' && r.alias) alias = r.alias;
    else if (r.kind === 'def' && r.def.kind === 'fun' && r.def.arity === 0) {
      calleeMod = this.proj.modules.get(r.mod);
      alias = calleeMod ? aliasBodyOf(calleeMod.groups.funs.find((f) => f.name === r.name)) : null;
    }
    if (!alias || (this.inlineDepth || 0) >= INLINE_MAX_DEPTH) return null;
    if ([...alias.names, ...(alias.argNames || [])].some((n) => this.lookupLocal(n))) return null;
    const savedMod = this.mod;
    // Only an alias of LIBRARY functions is expanded. A project function keeps its own summary and call-graph node, and
    // expanding it here would replace the edge to it with edges to what it calls.
    this.mod = calleeMod;
    const libraryOnly = alias.names.every((n) => { const k = this.resolve(n, null).kind; return k === 'external' || k === 'builtin'; });
    this.mod = savedMod;
    if (!libraryOnly) return null;
    // Arguments belong to the CALLER: lower them here, once, then hand them over as already-lowered expressions.
    const lowered = argAsts.map((a) => ({ t: 'lowered', expr: this.lowerExpr(a, ln) }));
    const savedOverride = this.lineOverride;
    this.lineOverride = this.lineOverride || ln;
    this.inlineDepth = (this.inlineDepth || 0) + 1;
    this.mod = calleeMod;
    // The alias is still CALLED here: keep its call-graph edge, exactly as an inlined function body does.
    if (r.kind === 'def') (this.inlinedCalls ||= []).push({ site: null, callee: this.canonical(r), args: [], line: ln, hs: { status: 'resolved', target: r.qid, effect: 'unknown', inlined: true, ...(via ? { via } : {}) } });
    try { return this.lowerApp(alias.body, lowered, ln); } finally {
      this.mod = savedMod;
      this.lineOverride = savedOverride;
      this.inlineDepth -= 1;
    }
  }

  // Substitute lowered arguments into a small pure callee body. Returns null when the callee is not inlinable.
  tryInline(r, loweredArgs, ln, via) {
    const calleeMod = this.proj.modules.get(r.mod);
    if (!calleeMod) return null;
    const fnAst = calleeMod.groups.funs.find((f) => f.name === r.name);
    const inl = inlinableBody(fnAst);
    if (!inl || inl.params.length !== loweredArgs.length) return null;
    const savedMod = this.mod;
    const savedOverride = this.lineOverride;
    this.lineOverride = this.lineOverride || ln;
    this.inlineDepth = (this.inlineDepth || 0) + 1;
    this.push();
    try {
      inl.params.forEach((name, i) => this.declare(name, { kind: 'alias', expr: loweredArgs[i] }));
      this.mod = calleeMod;
      // the lowered arguments are kept on the edge: a rule asking what a helper's parameters receive reads them (haskell-security-rules.js requestTextParams)
      (this.inlinedCalls ||= []).push({ site: null, callee: this.canonical(r), args: loweredArgs, line: ln, hs: { status: 'resolved', target: r.qid, effect: 'unknown', inlined: true, ...(via ? { via } : {}) } });
      const out = this.lowerExpr(inl.body, ln);
      return out && typeof out === 'object' ? { ...out, hs: { ...(out.hs || {}), inlinedFrom: r.qid } } : out;
    } finally {
      this.mod = savedMod;
      this.lineOverride = savedOverride;
      this.pop();
      this.inlineDepth -= 1;
    }
  }

  // A project-defined zero-argument action executed by a bind or a statement (`u <- requireUser`) is a
  // call to it, not a mere reference: it runs when sequenced.
  executeRef(v, ln) {
    if (!v || v.kind !== 'ident' || !v.hs || !v.hs.functionRef || v.hs.closure) return v;
    const def = this.proj.defByQid(v.hs.functionRef);
    if (!def || def.kind !== 'fun' || def.arity !== 0) return v;
    return { kind: 'call', callee: v.name, args: [], line: ln, hs: { status: 'resolved', target: v.hs.functionRef, effect: 'io', action: true } };
  }

  // Bounded collection/traversal summaries. Returns null to fall back to a plain call.
  lowerHof(name, argAsts, ln) {
    const spec = HOF[name];
    const need = Math.max(spec.fn === undefined ? 0 : spec.fn, spec.coll, spec.coll2 === undefined ? 0 : spec.coll2) + 1;
    if (argAsts.length < need || (spec.seed !== undefined && argAsts.length < 3)) return null;
    const coll = this.lowerExpr(argAsts[spec.coll], ln);
    const elem = { kind: 'member', object: coll, prop: '[]' };
    // a function of two collections (`zipWithM_ f xs ys`): it is applied to an element of each
    const el2 = spec.coll2 !== undefined && argAsts[spec.coll2] ? { t: 'lowered', expr: { kind: 'member', object: this.lowerExpr(argAsts[spec.coll2], ln), prop: '[]' } } : null;
    if (spec.kind === 'sequence') { this.sawIO = true; return coll; }
    const fnAst = argAsts[spec.fn];
    const el = { t: 'lowered', expr: elem };
    if (spec.kind === 'fold') {
      const seed = this.lowerExpr(argAsts[spec.seed], ln);
      const step = this.lowerApp(fnAst, [spec.fn === 0 && (name === 'foldr') ? el : { t: 'lowered', expr: seed }, name === 'foldr' ? { t: 'lowered', expr: seed } : el], ln, name);
      if (spec.monadic) this.sawIO = true;
      return mkUnion(seed, step);
    }
    const res = this.lowerApp(fnAst, el2 ? [el, el2] : [el], ln, name);
    // `filter isAlphaNum s` keeps only letters and digits: no quote, separator, dot or markup character survives, so nothing in the result
    // can change the meaning of a command, a query, a path or a page. A predicate that merely drops some characters (`/= ';'`) is not that.
    if (spec.kind === 'filter') {
      const pf = unparen(fnAst);
      if (pf && pf.t === 'var') {
        const pr = this.resolve(pf.name, pf.qual);
        if ((pr.kind === 'external' || pr.kind === 'builtin') && CHAR_CLASS.has(libraryName(pr, pf.name, pf.qual).name)) return { kind: 'literal', value: '', hs: { charClassFilter: pf.name } };
      }
    }
    if (spec.kind === 'filter') {
      this.cfg.add('if', ln, { cond: res, hs: { via: 'filter' } });
      return coll;
    }
    if (spec.kind === 'traverse_') {
      this.addCallNode(res, ln);
      return { kind: 'literal', value: '()' };
    }
    return { kind: 'array', elements: [res], hs: { via: name, effect: spec.kind === 'traverse' ? 'unknown' : 'pure' } };
  }

  // ── operators ──────────────────────────────────────────────────────────────
  lowerOp(e, ln) {
    const op = e.op;
    switch (op) {
      case '$': case '$!': return this.lowerApp(e.l, [e.r], ln);
      case '&': return this.lowerApp(e.r, [e.l], ln);
      case '<&>': return this.lowerApp(e.r, [e.l], ln, 'fmap');
      case '>>=': return this.lowerApp(e.r, [e.l], ln, 'bind');
      case '=<<': return this.lowerApp(e.l, [e.r], ln, 'bind');
      case '<$>': case '<$!>': return this.lowerApp(e.l, [e.r], ln, 'fmap');
      case '<$': { const v = this.lowerExpr(e.l, ln); this.addCallNode(this.lowerExpr(e.r, ln), ln); return v; }
      case '>>': case '*>': { this.addCallNode(this.lowerExpr(e.l, ln), ln); return this.lowerExpr(e.r, ln); }
      case '<*': { const v = this.lowerExpr(e.l, ln); this.addCallNode(this.lowerExpr(e.r, ln), ln); return v; }
      case '<*>': return this.lowerApplicative(e, ln);
      case '<|>': return mkUnion(this.lowerExpr(e.l, ln), this.lowerExpr(e.r, ln));
      case '.': case '>=>': case '<=<': {
        const l = this.lowerExpr(e.l, ln);
        const r = this.lowerExpr(e.r, ln);
        return { kind: 'array', elements: [l, r], hs: { compose: true, targets: [...argTargets(l), ...argTargets(r)] } };
      }
      case '++': case '<>': return { kind: 'binary', op: '+', left: this.lowerExpr(e.l, ln), right: this.lowerExpr(e.r, ln), hs: { concat: op } };
      case '&&': return { kind: 'logical', op: 'and', left: this.lowerExpr(e.l, ln), right: this.lowerExpr(e.r, ln) };
      case '||': return { kind: 'logical', op: 'or', left: this.lowerExpr(e.l, ln), right: this.lowerExpr(e.r, ln) };
      case ':': return { kind: 'array', elements: [this.lowerExpr(e.l, ln), this.lowerExpr(e.r, ln)], hs: { cons: true } };
      default: break;
    }
    if (ARITH.has(op)) return { kind: 'binary', op, left: this.lowerExpr(e.l, ln), right: this.lowerExpr(e.r, ln) };
    if (op[0] === ':') return { kind: 'array', elements: [this.lowerExpr(e.l, ln), this.lowerExpr(e.r, ln)], hs: { con: op } };
    return this.lowerApp({ t: 'var', name: op, qual: e.qual || null, line: ln }, [e.l, e.r], ln);
  }

  // f <$> a <*> b <*> c  ==> f a b c ; `pure f <*> a` likewise.
  lowerApplicative(e, ln) {
    const rest = [];
    let cur = e;
    while (cur.t === 'op' && cur.op === '<*>') { rest.unshift(cur.r); cur = unparen(cur.l); if (!cur) break; }
    if (cur && cur.t === 'op' && (cur.op === '<$>' || cur.op === '<$!>')) return this.lowerApp(cur.l, [cur.r, ...rest], ln, 'applicative');
    const pure = cur && cur.t === 'app' && unparen(cur.f) && unparen(cur.f).t === 'var' && ['pure', 'return'].includes(unparen(cur.f).name) && cur.args.length === 1;
    if (pure) return this.lowerApp(cur.args[0], rest, ln, 'applicative');
    const base = cur ? this.lowerExpr(cur, ln) : unknownExpr();
    return { kind: 'call', callee: '<ap>', args: [base, ...rest.map((a) => this.lowerExpr(a, ln))], hs: { status: 'unknown', reason: 'applicative-function-unknown', via: 'applicative' } };
  }

  // ── closures ───────────────────────────────────────────────────────────────
  liftClosure(lam, ln, seed = null) {
    this.lam++;
    const name = `${this.info.name}.\\lambda${this.lam}`;
    const qid = `${this.mod.file}::${this.info.parentName || this.info.name}.\\lambda${this.lam}@${ln}`;
    const sub = new FnLowerer(this.proj, this.mod, { qid, name, line: ln, parentName: this.info.parentName || this.info.name }, this.scopes);
    sub.push();
    const params = lam.params.map((p, i) => (p.t === 'pvar' ? p.name : `$arg${i}`));
    params.forEach((p, i) => sub.declare(p, { kind: 'param', index: i }));
    sub.params = params;
    // a callback of a source api (applyVar `sourceApi`): each parameter is the api's value before the body runs
    if (seed) params.forEach((p) => sub.cfg.add('assign', ln, { target: p, source: seed, hs: { demand: 'executed', callbackSource: true } }));
    lam.params.forEach((p, i) => { if (p.t !== 'pvar') sub.bindPattern(p, { kind: 'ident', name: `$arg${i}` }, ln); });
    const body = sub.lowerExpr(lam.body, ln);
    sub.cfg.add('return', (body && body.kind === 'call' && body.line) || ln, { value: body });
    this.proj.addFn(sub.finishFn({ kind: 'closure', arity: params.length, parent: this.info.qid, captures: [...sub.captures] }));
    this.noteRef(qid, 'closure', ln);
    return { kind: 'ident', name: qid, hs: { functionRef: qid, closure: true } };
  }

  // ── statements / control flow ──────────────────────────────────────────────
  addCallNode(expr, ln) {
    if (!expr) return;
    // The call expression carries the line it was written on. The context that finally executes it (the last statement of a `do` handed to `get "/r" $`) is on an
    // earlier line, and reporting that line would place the finding on the start of the whole handler instead of on the sink.
    if (expr.kind === 'call') this.cfg.add('call', Number.isInteger(expr.line) && expr.line >= 1 ? expr.line : ln, { callee: expr.callee, args: expr.args, hs: expr.hs });
    else if (expr.kind !== 'literal' && expr.kind !== 'ident') this.cfg.add('assign', ln, { target: `$e${this.tmp++}`, source: expr, hs: { demand: 'executed' } });
  }

  branch(cond, ln, thenF, elseF) {
    const c = this.cfg;
    const ifId = c.add('if', ln, { cond });
    c.front = [ifId];
    const a = thenF();
    const fa = c.front;
    const thenEdgesAfterThen = [...c.nodes[ifId].succ];
    c.front = [ifId];
    const b = elseF();
    const fb = c.front;
    const join = c.mk('noop', ln);
    // Which successor is which: a branch that adds no node falls straight through to the join, so the
    // order of `succ` is NOT then/else. Record the real entries for guard analysis.
    const thenEdges = thenEdgesAfterThen;
    const elseEdges = c.nodes[ifId].succ.filter((x) => !thenEdges.includes(x));
    c.nodes[ifId].thenEntry = thenEdges[0] || join;
    c.nodes[ifId].elseEntry = elseEdges[0] || join;
    for (const f of [...fa, ...fb]) c.link(f, join);
    c.front = [join];
    const u = mkUnion(a, b);
    // Record which condition selects which branch, so a guard can be judged structurally: branch 0 runs
    // when the condition holds, branch 1 when it does not. (A branch that yields nothing collapses the
    // union and the fact is simply not recorded: fewer guards are recognised, never more.)
    if (u && u.kind === 'union' && u.branches.length === 2 && u.branches[0] === a && u.branches[1] === b) {
      u.hs = { ...(u.hs || {}), branchConds: [{ cond, when: true }, { cond, when: false }] };
    }
    return u;
  }

  // items: [{test():expr|null, body():expr|null}], chained as nested branches.
  alternatives(items, i, ln) {
    if (i >= items.length) return null;
    const it = items[i];
    const test = it.test();
    if (test === null) return it.body();
    return this.branch(test, ln, () => it.body(), () => this.alternatives(items, i + 1, ln));
  }

  lowerGuards(guards, ln) {
    const items = guards.map((g) => ({
      test: () => this.guardCond(g.quals, ln),
      body: () => this.lowerExpr(g.body, ln),
    }));
    return this.alternatives(items, 0, ln);
  }

  guardCond(quals, ln) {
    let cond = null;
    for (const q of quals) {
      let c = null;
      if (q.t === 'qbool') {
        const x = unparen(q.e);
        if (x && x.t === 'var' && (x.name === 'otherwise' || x.name === 'True')) continue;
        c = this.lowerExpr(q.e, ln);
      } else if (q.t === 'qbind') {
        const scrut = this.lowerExpr(q.e, ln);
        this.bindPattern(q.pat, scrut, ln);
        c = { kind: 'call', callee: '<match>', args: [scrut], hs: { status: 'builtin', effect: 'pure', pattern: true } };
      } else if (q.t === 'qlet') this.processDecls(q.decls, [], ln);
      if (c) cond = cond ? { kind: 'logical', op: 'and', left: cond, right: c } : c;
    }
    return cond;
  }

  lowerRhs(rhs, ln) {
    this.push();
    try {
      this.processDecls(rhs.where || [], [rhs.body, ...(rhs.guards || []).flatMap((g) => [g.body, ...g.quals])], ln);
      if (rhs.guards) return this.lowerGuards(rhs.guards, ln);
      return this.lowerExpr(rhs.body, ln);
    } finally { this.pop(); }
  }

  lowerCase(e, ln) {
    const scrut = this.lowerExpr(e.scrut, ln);
    const s = `$s${this.tmp++}`;
    this.cfg.add('assign', ln, { target: s, source: scrut, hs: { demand: 'demanded' } });
    const sv = { kind: 'ident', name: s };
    const items = e.alts.map((alt) => ({
      test: () => (isRefutable(alt.pat) ? { kind: 'call', callee: '<match>', args: [sv], hs: { status: 'builtin', effect: 'pure', pattern: true } } : null),
      body: () => { this.push(); try { this.bindPattern(alt.pat, sv, ln); return this.lowerRhs(alt.rhs, alt.line || ln); } finally { this.pop(); } },
    }));
    return this.alternatives(items, 0, ln);
  }

  lowerDo(stmts, ln) {
    this.push();
    try {
      let last = null;
      for (let i = 0; i < stmts.length; i++) {
        const st = stmts[i];
        const isLast = i === stmts.length - 1;
        const sl = st.line || ln;
        if (st.t === 'sbind') {
          const v = this.executeRef(asExecutedAction(this.lowerExpr(st.e, sl), sl), sl);
          this.bindPattern(st.pat, v, sl, { executed: true });
        } else if (st.t === 'slet') {
          this.processDecls(st.decls, stmts.slice(i + 1), sl);
        } else if (st.t === 'sexpr') {
          const v = this.executeRef(asExecutedAction(this.lowerExpr(st.e, sl), sl), sl);
          if (isLast) last = v; else this.addCallNode(v, sl);
        }
      }
      return last || { kind: 'literal', value: '()' };
    } finally { this.pop(); }
  }

  // ── patterns ───────────────────────────────────────────────────────────────
  bindPattern(p, src, ln, opts) {
    if (p && p.t !== 'pvar' && src && src.kind !== 'ident') {
      // Evaluate the scrutinee once; every component then reads the temporary.
      if (!patternVars(p).length) { if (opts && opts.executed) this.addCallNode(src, ln); return; }
      const t = `$p${this.tmp++}`;
      this.cfg.add('assign', ln, { target: t, source: src, hs: { demand: opts && opts.executed ? 'executed' : 'demanded', pattern: true } });
      src = { kind: 'ident', name: t };
    } else if (p && p.t === 'pwild' && opts && opts.executed) { this.addCallNode(src, ln); return; }
    const emit = (name, source) => {
      this.declare(name, { kind: 'local' });
      // `x <- getLine`: bind the read DIRECTLY to `x` (retarget the temp assignment just emitted) so the
      // evidence chain stays attached to the variable the program actually uses.
      if (source && source.kind === 'ident' && source.hs && source.hs.sourceTemp && this.cfg.front.length === 1) {
        const last = this.cfg.nodes[this.cfg.front[0]];
        if (last && last.kind === 'assign' && last.target === source.name) { last.target = name; last.hs = { ...last.hs, pattern: true }; return; }
      }
      this.addAssign(ln, name, source, { demand: opts && opts.executed ? 'executed' : 'demanded', pattern: true });
    };
    const walk = (pat, s) => {
      if (!pat) return;
      switch (pat.t) {
        case 'pvar': emit(pat.name, s); break;
        case 'pas': emit(pat.name, s); walk(pat.p, s); break;
        case 'ptuple': pat.items.forEach((x, i) => walk(x, { kind: 'member', object: s, prop: `[${i}]` })); break;
        case 'plist': pat.items.forEach((x) => walk(x, { kind: 'member', object: s, prop: '[]' })); break;
        case 'pcon': {
          if (pat.con === ':' && pat.args.length === 2) { walk(pat.args[0], { kind: 'member', object: s, prop: '[0]' }); walk(pat.args[1], { kind: 'member', object: s, prop: '[]' }); break; }
          const info = this.mod.cons.get(pat.con) || this.proj.findCon(pat.con);
          pat.args.forEach((x, i) => walk(x, { kind: 'member', object: s, prop: info && info.fields && info.fields[i] ? info.fields[i] : `${pat.con}.${i}` }));
          for (const f of pat.fields) {
            // A variable bound to a record field (`MkProxySettings {..}`, `Ops { exec = run }`) remembers which field it is, so applying it can be
            // resolved to the functions the project stores in that field (see applyFieldCandidates).
            if (f.wildcard) { for (const fld of (info && info.fields) || []) if (!pat.fields.some((g) => g.name === fld)) { emit(fld, { kind: 'member', object: s, prop: fld }); this.declare(fld, { kind: 'local', field: { con: pat.con, name: fld } }); } }
            else { walk(f.pat, { kind: 'member', object: s, prop: f.name }); if (f.pat && f.pat.t === 'pvar') this.declare(f.pat.name, { kind: 'local', field: { con: pat.con, name: f.name } }); }
          }
          break;
        }
        default: break;
      }
    };
    walk(p, src);
  }

  // ── let / where declarations: lazy, immutable bindings ─────────────────────
  processDecls(decls, bodyAsts, ln) {
    if (!decls.length) return;
    const g = groupDecls(decls);
    // `let run = \x -> ...` is a function of one parameter written in lambda form: treat it as `run x = ...` so a call `run c` is resolved and analysed
    // for the value it is given, instead of being an unknown call of a local value.
    const isProject = (name, qual) => { const r = this.resolve(name, qual); return r.kind === 'def' || r.kind === 'localfn' || r.kind === 'unknown'; };
    g.funs = g.funs.map((f) => composedBodied(lambdaBodied(f), isProject));
    const scope = this.scopes[this.scopes.length - 1];
    const parent = this.info.parentName || this.info.name;
    for (const f of g.funs) {
      const arity = Math.max(0, ...f.clauses.map((c) => c.pats.length));
      if (arity > 0) {
        const canonical = `${this.info.name}.${f.name}`;
        scope.set(f.name, { kind: 'localfn', qid: `${this.mod.file}::${parent}.${f.name}@${f.line}`, arity, canonical });
      } else scope.set(f.name, { kind: 'local' });
    }
    for (const pb of g.patbinds) for (const v of patternVars(pb.pat)) scope.set(v, { kind: 'local' });
    const strict = strictNames(bodyAsts.map((b) => b));
    const siblingAsts = decls.map((d) => (d.t === 'clause' ? d.clause.rhs : d.t === 'patbind' ? d.rhs : null));

    for (const f of g.funs) {
      const arity = Math.max(0, ...f.clauses.map((c) => c.pats.length));
      const entry = scope.get(f.name);
      if (arity > 0) { this.liftLocalFunction(f, entry); continue; }
      const rhsAsts = f.clauses.map((c) => c.rhs);
      const others = siblingAsts.filter((a) => a && !rhsAsts.includes(a));
      this.bindLazy([f.name], () => this.lowerRhs(f.clauses[0].rhs, f.line || ln), bodyAsts, others, strict, f.line || ln);
      // bindLazy declares a plain local; a point-free alias keeps what it names so applying it resolves to that function.
      const alias = aliasBodyOf(f);
      if (alias && !alias.names.some((n) => this.lookupLocal(n))) scope.set(f.name, { kind: 'local', alias });
    }
    for (const pb of g.patbinds) {
      const names = patternVars(pb.pat);
      const others = siblingAsts.filter((a) => a && a !== pb.rhs);
      this.bindLazy(names, () => this.lowerRhs(pb.rhs, pb.line || ln), bodyAsts, others, strict, pb.line || ln, pb.pat);
    }
  }

  // Assign `source` to `target`. A record construction is stored FIELD BY FIELD (`c.cmd = ..`,
  // `c.label = ..`), so the engine's access-path lattice keeps a clean sibling field clean. A record
  // update (`r { f = v }`) is not split: it also carries the base record, which must stay whole.
  addAssign(ln, target, source, hs) {
    const rv = (this.recordVars ||= new Map());
    const emptyRecord = () => this.cfg.add('assign', ln, { target, source: { kind: 'object', props: [], hs: { record: true } }, hs: { ...hs, record: true } });
    // a fresh record: one assignment per field
    if (source && source.kind === 'object' && Array.isArray(source.props) && source.props.length && !(source.hs && source.hs.update)) {
      emptyRecord();
      const keys = [];
      for (const pr of source.props) {
        if (!pr || typeof pr.key !== 'string') continue;
        keys.push(pr.key);
        this.addAssign(ln, `${target}.${pr.key}`, pr.value, { ...hs, recordField: pr.key });
      }
      if (!target.includes('.')) rv.set(target, keys);
      return;
    }
    // a copy of a known record: copy it field by field, so one field's taint does not become the whole record's
    if (source && source.kind === 'ident' && rv.has(source.name) && !target.includes('.')) {
      const keys = rv.get(source.name);
      emptyRecord();
      for (const k of keys) this.addAssign(ln, `${target}.${k}`, { kind: 'member', object: { kind: 'ident', name: source.name }, prop: k }, { ...hs, recordField: k });
      rv.set(target, keys);
      return;
    }
    // an update of a known record: the base's fields, with the updated ones replaced
    if (source && source.kind === 'union' && source.branches.length === 2 && source.branches[1] && source.branches[1].hs && source.branches[1].hs.update
      && source.branches[0] && source.branches[0].kind === 'ident' && rv.has(source.branches[0].name) && !target.includes('.')) {
      const base = source.branches[0].name;
      const upd = new Map((source.branches[1].props || []).filter((p) => p && typeof p.key === 'string').map((p) => [p.key, p.value]));
      const keys = [...new Set([...rv.get(base), ...upd.keys()])];
      emptyRecord();
      for (const k of keys) this.addAssign(ln, `${target}.${k}`, upd.has(k) ? upd.get(k) : { kind: 'member', object: { kind: 'ident', name: base }, prop: k }, { ...hs, recordField: k });
      rv.set(target, keys);
      return;
    }
    if (!target.includes('.')) rv.delete(target);
    this.cfg.add('assign', ln, { target, source, hs });
  }

  bindLazy(names, lowerRhsFn, bodyAsts, otherAsts, strict, ln, pat) {
    const used = names.reduce((n, nm) => n + bodyAsts.reduce((s, b) => s + countOcc(nm, b), 0) + otherAsts.reduce((s, b) => s + countOcc(nm, b), 0), 0);
    if (used === 0) {
      // Never demanded: lower into a scratch graph so it is disclosed but not executed.
      const keep = this.cfg;
      this.cfg = new Cfg(ln);
      let src;
      try { src = lowerRhsFn(); } finally { this.cfg = keep; }
      const callees = [];
      collectCallsInExpr(src, callees);
      this.deferred.push({ names, line: ln, demand: 'unused', reason: 'binding is never referenced; lazy evaluation never demands it', callees: callees.map((c) => c.callee) });
      this.cfg.add('noop', ln, { hs: { deferred: { names, demand: 'unused' } } });
      return;
    }
    const demanded = names.some((n) => strict.has(n));
    const hs = demanded ? { demand: 'demanded', lazy: true } : { demand: 'potential', uncertainty: 'potentially-demanded', lazy: true };
    const src = lowerRhsFn();
    if (pat && pat.t !== 'pvar') this.bindPattern(pat, src, ln);
    else this.addAssign(ln, names[0], src, hs);
    if (!pat || pat.t === 'pvar') for (const n of names) this.declare(n, { kind: 'local' });
  }

  liftLocalFunction(f, entry) {
    const name = entry.canonical;
    const sub = new FnLowerer(this.proj, this.mod, { qid: entry.qid, name, line: f.line, parentName: this.info.parentName || this.info.name }, this.scopes);
    sub.lowerClauses(f.clauses, f.line);
    this.proj.addFn(sub.finishFn({ kind: 'local-function', arity: entry.arity, parent: this.info.qid }));
  }

  // Multi-clause function body: pattern clauses chained as alternatives.
  lowerClauses(clauses, ln) {
    this.push();
    const arity = Math.max(0, ...clauses.map((c) => c.pats.length));
    const params = [];
    for (let i = 0; i < arity; i++) {
      const names = clauses.map((c) => (c.pats[i] && c.pats[i].t === 'pvar' ? c.pats[i].name : null));
      params.push(names[0] && names.every((n) => n === names[0]) ? names[0] : `$arg${i}`);
    }
    this.params = params;
    params.forEach((p, i) => this.declare(p, { kind: 'param', index: i }));
    const items = clauses.map((c) => ({
      test: () => (c.pats.some((p) => isRefutable(p)) ? { kind: 'call', callee: '<match>', args: params.map((p) => ({ kind: 'ident', name: p })), hs: { status: 'builtin', effect: 'pure', pattern: true } } : null),
      body: () => {
        this.push();
        try {
          c.pats.forEach((p, i) => { if (!(p.t === 'pvar' && p.name === params[i])) this.bindPattern(p, { kind: 'ident', name: params[i] }, c.line || ln); });
          return this.lowerRhs(c.rhs, c.line || ln);
        } finally { this.pop(); }
      },
    }));
    const value = this.alternatives(items, 0, ln);
    this.cfg.add('return', (value && value.kind === 'call' && value.line) || ln, { value: value || unknownExpr({ reason: 'non-exhaustive' }) });
    this.pop();
  }

  finishFn(hs) {
    const cfg = this.cfg.finish(this.info.line);
    const fn = {
      qid: this.info.qid, name: this.info.name, line: this.info.line, params: this.params, file: this.mod.file, cfg,
      calls: [],
      hs: { module: this.mod.name, ...hs, refs: this.refs, deferred: this.deferred, diagnostics: this.diagnostics, effect: hs.effect || (this.sawIO ? 'io' : 'unknown') },
    };
    fn.calls = collectCalls(cfg);
    // Inlining substitutes a callee's body at the call site, but the call itself still happened:
    // keep it as a resolved edge so the call graph and reachability see it.
    if (this.inlinedCalls) fn.calls.push(...this.inlinedCalls);
    return fn;
  }
}

function isRefutable(p) {
  if (!p) return false;
  if (p.t === 'pcon' || p.t === 'plit' || p.t === 'plist') return true;
  if (p.t === 'pas') return isRefutable(p.p);
  if (p.t === 'ptuple') return p.items.some(isRefutable);
  return false;
}

// Targets an argument expression may call when applied later.
function argTargets(expr) {
  if (!expr || !expr.hs) return [];
  const out = [];
  if (expr.hs.functionRef) out.push(expr.hs.functionRef);
  if (expr.hs.partial && expr.hs.partial.target) out.push(expr.hs.partial.target);
  if (expr.hs.compose && expr.hs.targets) out.push(...expr.hs.targets);
  return out;
}

function collectCallsInExpr(expr, out) {
  if (!expr || typeof expr !== 'object') return;
  if (expr.kind === 'call') out.push(expr);
  for (const k of ['args', 'parts', 'branches', 'elements']) if (Array.isArray(expr[k])) for (const x of expr[k]) collectCallsInExpr(x, out);
  if (Array.isArray(expr.props)) for (const p of expr.props) collectCallsInExpr(p && p.value, out);
  for (const k of ['left', 'right', 'object']) if (expr[k]) collectCallsInExpr(expr[k], out);
}

// `fn.calls` in the shared contract shape, plus the Haskell resolution facts.
function collectCalls(cfg) {
  const sites = [];
  for (const [id, node] of Object.entries(cfg.nodes)) {
    const found = [];
    if (node.kind === 'call') {
      found.push({ kind: 'call', callee: node.callee, args: node.args, hs: node.hs });
      for (const a of node.args || []) collectCallsInExpr(a, found);
    } else if (node.kind === 'assign') collectCallsInExpr(node.source, found);
    else if (node.kind === 'return') collectCallsInExpr(node.value, found);
    else if (node.kind === 'if') collectCallsInExpr(node.cond, found);
    for (const c of found) {
      if (c.callee === '<match>') continue;
      sites.push({ site: id, callee: c.callee, args: c.args, line: node.line, hs: c.hs || {} });
    }
  }
  return sites;
}

// ── project ──────────────────────────────────────────────────────────────────
class Project {
  constructor() {
    this.modules = new Map();
    this.fns = [];
    this.byFile = new Map();
    this.instanceIndex = new Map(); // `${cls}.${method}` -> qids
    this.instanceMeta = new Map();  // instance-method qid -> { type, name }: the type the instance is for and the function's call-graph name
    this.diagnostics = [];
  }

  addFn(fn) {
    this.fns.push(fn);
    if (!this.byFile.has(fn.file)) this.byFile.set(fn.file, []);
    this.byFile.get(fn.file).push(fn);
  }

  // The three lookups below used to walk every module on every call (a constructor, a record type, a def by qid), which is
  // quadratic in project size. They are built once, lazily, on first use: the module table is complete before any function
  // is lowered, and nothing adds a module, a constructor or a definition afterwards. First-wins / last-wins orders match the
  // original scans exactly.
  findCon(name) {
    if (!this._conIndex) {
      this._conIndex = new Map();
      for (const m of this.modules.values()) for (const [n, c] of m.cons) if (!this._conIndex.has(n)) this._conIndex.set(n, c);
    }
    return this._conIndex.get(name) || null;
  }

  // Record types declared in the project: type name -> field names (a later declaration of the same type name wins).
  recordTypes() {
    if (!this._recTypes) {
      const recTypes = new Map();
      for (const m of this.modules.values()) for (const d of (m.parse && m.parse.data) || []) if (d.constructors && d.constructors.some((c) => c.fields && c.fields.length)) recTypes.set(d.name, d.constructors.flatMap((c) => c.fields || []));
      this._recTypes = recTypes;
    }
    return this._recTypes;
  }

  // The function values the project stores in field `field` of constructor `con`, over every construction in every module (see
  // applyFieldCandidates). Each candidate is `{kind:'name', mod, expr}` (a name resolved where the construction is), `{kind:'ignores'}`
  // (`const <$> e`, `fmap const e`, `const e`: the function ignores its argument) or `{kind:'opaque'}`. Bounded by a node budget per module.
  // `owner` is the module that declares the constructor, when the use site knows it. A module that declares its OWN constructor of the same
  // name is constructing a different type (two packages of a monorepo may each have an `Env` or a `Handle`), so its constructions are not
  // candidates; before this the match was by bare name across the whole project, and N packages reusing a name made every application lower
  // N unrelated functions. A module that does not declare the name may have imported the owner's, so it stays a candidate (over-approximate).
  fieldFunctionCandidates(con, field, owner = null) {
    const key = `${con}.${field}@${owner ? owner.file : ''}`;
    if (!this._fieldCands) this._fieldCands = new Map();
    if (this._fieldCands.has(key)) return this._fieldCands.get(key);
    const out = [];
    const walkAst = (n, visit, budget) => {
      if (!n || typeof n !== 'object' || budget.n-- <= 0) return;
      if (Array.isArray(n)) { for (const x of n) walkAst(x, visit, budget); return; }
      if (typeof n.t === 'string') visit(n);
      for (const k of Object.keys(n)) { const v = n[k]; if (v && typeof v === 'object') walkAst(v, visit, budget); }
    };
    // The expression bound to `name` inside the clause: a do-bind (`name <- e`), a `let`/`where` clause without parameters, or a pattern binding.
    const bindingOf = (clause, name) => {
      let found = null;
      walkAst(clause, (n) => {
        if (found) return;
        if (n.t === 'sbind' && n.pat && n.pat.t === 'pvar' && n.pat.name === name) found = { e: n.e, bind: true };
        else if (n.t === 'clause' && n.name === name && n.clause && !n.clause.pats.length && n.clause.rhs && n.clause.rhs.body && !(n.clause.rhs.guards && n.clause.rhs.guards.length)) found = { e: n.clause.rhs.body };
        else if (n.t === 'patbind' && n.pat && n.pat.t === 'pvar' && n.pat.name === name && n.rhs && n.rhs.body) found = { e: n.rhs.body };
      }, { n: 20000 });
      return found;
    };
    const localsOf = (clause) => {
      const names = new Set();
      for (const p of clause.pats || []) for (const v of patternVars(p)) names.add(v);
      walkAst(clause, (n) => {
        if (n.t === 'sbind' && n.pat) for (const v of patternVars(n.pat)) names.add(v);
        else if (n.t === 'clause' && n.name) names.add(n.name);
        else if (n.t === 'lam') for (const p of n.params || []) for (const v of patternVars(p)) names.add(v);
        else if (n.t === 'patbind' && n.pat) for (const v of patternVars(n.pat)) names.add(v);
      }, { n: 20000 });
      return names;
    };
    const isVar = (e, name) => { const u = unparen(e); return u && u.t === 'var' && !u.qual && u.name === name; };
    const classify = (e, mod, locals, depth) => {
      const u = unparen(e);
      if (!u || depth > 6) { out.push({ kind: 'opaque' }); return; }
      if (u.t === 'var') {
        if (locals.has(u.name) && !u.qual) { out.push({ kind: 'opaque' }); return; }
        const r = resolveGlobal(this, mod, u.name, u.qual || null);
        if ((r.kind === 'def' && r.def.kind === 'fun') || r.kind === 'external' || r.kind === 'builtin') out.push({ kind: 'name', mod, expr: u });
        else out.push({ kind: 'opaque' });
        return;
      }
      if (u.t === 'op' && u.op === '$') { classify({ t: 'app', f: u.l, args: [u.r], line: u.line }, mod, locals, depth + 1); return; }
      if (u.t === 'op' && u.op === '<$>' && isVar(u.l, 'const')) { out.push({ kind: 'ignores' }); return; }
      if (u.t === 'app' && u.args.length === 1 && (isVar(u.f, 'pure') || isVar(u.f, 'return'))) { classify(u.args[0], mod, locals, depth + 1); return; }
      if (u.t === 'app' && isVar(u.f, 'fmap') && u.args.length === 2 && isVar(u.args[0], 'const')) { out.push({ kind: 'ignores' }); return; }
      if (u.t === 'app' && isVar(u.f, 'const') && u.args.length === 1) { out.push({ kind: 'ignores' }); return; }
      if (u.t === 'case') { for (const a of u.alts || []) { if (a.rhs && a.rhs.guards && a.rhs.guards.length) for (const g of a.rhs.guards) classify(g.body, mod, locals, depth + 1); else classify(a.rhs && a.rhs.body, mod, locals, depth + 1); } return; }
      if (u.t === 'if') { classify(u.a, mod, locals, depth + 1); classify(u.b, mod, locals, depth + 1); return; }
      out.push({ kind: 'opaque' });
    };
    // Every record construction in the project, by constructor name, found in ONE walk of the project and kept. The walk used to be repeated
    // for each (constructor, field) pair asked about, which is (fields x whole project) on a large code base.
    if (!this._recIndex) {
      this._recIndex = new Map();
      for (const mod of this.modules.values()) {
        for (const f of (mod.groups && mod.groups.funs) || []) {
          for (const c of f.clauses || []) {
            walkAst(c, (n) => {
              if (n.t !== 'rec' || !n.con || !n.con.name) return;
              if (!this._recIndex.has(n.con.name)) this._recIndex.set(n.con.name, []);
              this._recIndex.get(n.con.name).push({ mod, c, r: n });
            }, { n: 20000 });
          }
        }
      }
    }
    const localsMemo = new Map();
    for (const { mod, c, r } of this._recIndex.get(con) || []) {
      if (owner && mod.file !== owner.file && mod.cons && mod.cons.has(con) && !(r.con && r.con.qual)) continue;   // this module's own constructor of that name
      if (out.length > FIELD_CANDIDATE_CAP) break;                                                                // the caller refuses past the cap; no need to classify the rest
      if (!localsMemo.has(c)) localsMemo.set(c, localsOf(c));
      const locals = localsMemo.get(c);
      const explicit = (r.fields || []).find((x) => !x.wildcard && x.name === field);
      if (explicit) { classify(explicit.e, mod, locals, 0); continue; }
      if (!(r.fields || []).some((x) => x.wildcard)) continue;   // the field is not set here (a partial record): nothing is known about it
      const b = bindingOf(c, field);
      if (b) classify(b.e, mod, locals, 0); else out.push({ kind: 'opaque' });
    }
    this._fieldCands.set(key, out);
    return out;
  }

  // A definition by its qid (the last one in module order wins, as the linear scan it replaces did).
  defByQid(qid) {
    if (!this._defIndex) {
      this._defIndex = new Map();
      for (const m of this.modules.values()) for (const d of m.defs.values()) this._defIndex.set(d.qid, d);
    }
    return this._defIndex.get(qid) || null;
  }

  instancesOf(cls, method) { return [...(this.instanceIndex.get(`${cls}.${method}`) || [])]; }
}

// A function whose declared result is a web framework's handler type (Scotty ActionM, Yesod Handler, Servant Handler / `Server Api`, WAI
// Application), in a module that imports that framework: the framework calls it from a route table, a generated dispatcher or a configuration file
// the analysed files may not contain. Read from the signature and the imports only.
function entryHandlerOf(mod, sig) {
  if (!sig || !sig.resultText) return null;
  const mods = mod.imports.map((i) => i.module);
  const h = handlerFrameworkOf(mods, sig.resultText);
  if (h) return h.framework;
  if (/^\s*(?:Server|ServerT)\s+[A-Z]/.test(sig.resultText) && mods.some((m) => /^Servant(?:\.|$)/.test(m))) return 'servant';
  return null;
}

function lowerTopFunction(proj, mod, fun, def) {
  const info = { qid: def.qid, name: `${mod.name}.${fun.name}`, line: fun.line, parentName: `${mod.name}.${fun.name}` };
  const L = new FnLowerer(proj, mod, info, []);
  const isProject = (name, qual) => { const r = L.resolve(name, qual); return r.kind === 'def' || r.kind === 'localfn' || r.kind === 'unknown'; };
  const expanded = composedBodied(fun, isProject);
  // written back into the module's AST, so an inliner or a later reader of the definition sees the function, not the composition value
  if (expanded !== fun) { fun.clauses = expanded.clauses; def.arity = Math.max(1, ...fun.clauses.map((c) => c.pats.length)); }
  L.lowerClauses(fun.clauses, fun.line);
  const sig = def.sig;
  const kind = def.arity > 0 ? 'function' : (sig && sig.returnsIO) || fun.name === 'main' ? 'io-action' : 'value';
  const exported = !mod.exports || mod.exports.some((x) => x.kind === 'var' && x.name === fun.name || x.kind === 'module' && x.name === mod.name);
  const fn = L.finishFn({ kind, arity: def.arity, effect: sig ? (sig.returnsIO ? 'io' : 'pure') : (L.sawIO ? 'io' : 'unknown'), sig: sig ? sig.text : null, exported, entryHandler: entryHandlerOf(mod, sig) });
  const wrappers = textWrappersOf(proj);
  const ann = callerControlledParams(fn, sig, exported, mod.imports.map((i) => i.module), wrappers, mod);
  for (const a of servantEndpointParams(mod, fn, sig, exported)) if (!ann.some((x) => x.name === a.name)) ann.push(a);
  fn.hs.textParams = ann.map((a) => a.name);
  fn.hs.paramSources = ann.map((a) => ({ name: a.name, decorator: a.decorator }));
  fn.hs.inputParams = inputParams(fn, sig, exported, wrappers, mod);
  if (ann.some((a) => a.inferred)) fn.hs.paramsInferredFromUse = ann.filter((a) => a.inferred).map((a) => a.name);
  // Parameters of an exported function whose type is a record DECLARED IN THE PROJECT: the lineage view treats each such
  // parameter as a source of that record's fields (a customer record handed to an entry point), field by field.
  const recTypes = proj.recordTypes();
  fn.hs.recordParams = [];
  if (exported && sig && Array.isArray(sig.argTypes) && Array.isArray(fn.params)) {
    sig.argTypes.forEach((t, i) => { const m = /^\(?\s*([A-Z][A-Za-z0-9_']*)\s*\)?$/.exec(t); if (m && recTypes.has(m[1]) && fn.params[i]) fn.hs.recordParams.push({ name: fn.params[i], type: m[1], fields: [...new Set(recTypes.get(m[1]))] }); });
  }
  if (ann.length) fn.paramAnnotations = ann;
  return fn;
}

function lowerPatbind(proj, mod, pb) {
  const names = patternVars(pb.pat);
  const first = names[0] || '_';
  const def = mod.defs.get(first);
  const info = { qid: def ? def.qid : `${mod.file}::${mod.name}.${first}@${pb.line}`, name: `${mod.name}.${first}`, line: pb.line, parentName: `${mod.name}.${first}` };
  const L = new FnLowerer(proj, mod, info, []);
  L.push();
  const v = L.lowerRhs(pb.rhs, pb.line);
  L.cfg.add('return', pb.line, { value: v || unknownExpr() });
  L.pop();
  return L.finishFn({ kind: 'value', arity: 0, patbind: names });
}

/**
 * Build the Haskell IR and call graph for a set of files.
 * @param {Record<string,string>} fileContents path -> source (only `.hs` files are read)
 * @returns {{perFile:object, callGraph:object, modules:Map, diagnostics:object[]}}
 */
// One scan asks for the Haskell IR from several passes (rules, web analysis, supply chain, AI inventory, the deep taint engine).
// Building it is the dominant allocation, so identical input returns the SAME build: the last two distinct file sets are kept,
// keyed by path and content hash. A consumer must treat the result as read-only.
const IR_CACHE = [];
function irKey(files) {
  const h = createHash('sha256');
  for (const f of files) { h.update(f); h.update('\0'); h.update(createHash('sha256').update(String(files.__src ? files.__src[f] : '')).digest()); }
  return h.digest('hex');
}

// What the reachability verdict depends on besides the sources: the manifests, whether the file set is the whole project, and the scan's own
// gaps. The BUILD stays keyed by the sources alone (several passes ask for the same IR and must share it); the verdict is recomputed in place,
// cheaply, whenever a caller states a different context, and a caller that states none gets the default one (everything `unknown`).
function reachContext(opts) {
  const o = opts || {};
  return { manifests: o.manifests && typeof o.manifests === 'object' ? o.manifests : null, completeScan: o.completeScan === true, scanHoles: Array.isArray(o.scanHoles) ? [...new Set(o.scanHoles.map(String))].sort() : [] };
}
// Two contexts are the same when this string is: the flag, the holes, and every manifest's path and text (manifests are a few kilobytes each, so the
// text itself is compared rather than a digest of it).
function reachContextKey(ctx) {
  return JSON.stringify([ctx.completeScan, ctx.scanHoles, Object.keys(ctx.manifests || {}).sort().map((k) => [k, String(ctx.manifests[k])])]);
}

/**
 * @param {Record<string,string>} fileContents
 * @param {{manifests?:Record<string,string>, completeScan?:boolean, scanHoles?:string[]}} [opts] `manifests`: cabal / package.yaml text by path (decides
 *   which modules the package exposes); `completeScan`: `fileContents` is the whole project (a changed-file, pull-request, subdirectory or caller-supplied
 *   scan is not); `scanHoles`: gaps the scan itself knows about (`policy-excluded`, `size-skipped`). Without them every reachability verdict is `unknown`.
 */
export function buildHaskellIR(fileContents, opts = {}) {
  const names = Object.keys(fileContents || {}).filter((f) => /\.hs$/i.test(f)).sort();
  const keyed = Object.assign(names.slice(), { __src: fileContents });
  // The compiler evidence of the current scan (haskell-compiler-evidence.js) changes how unresolved calls lower, so it is part of the key.
  const evidence = currentHaskellEvidence();
  const key = `${irKey(keyed)}|hie:${evidence ? evidence.key : ''}`;
  const hit = IR_CACHE.find((e) => e.key === key);
  let ir;
  if (hit) ir = hit.ir;
  else {
    ir = buildHaskellIRUncached(fileContents, evidence);
    IR_CACHE.unshift({ key, ir });
    if (IR_CACHE.length > 2) IR_CACHE.length = 2;
  }
  // What the compiler evidence answered is a property of this IR, so a scan that reuses a cached IR reports the same counts.
  if (evidence && evidence.counters && ir.project && ir.project.compilerCounts) Object.assign(evidence.counters, ir.project.compilerCounts);
  const ctx = reachContext(opts);
  const sig = reachContextKey(ctx);
  if (ir._reachSig !== sig) {
    try { ir.haskellReachability = projectReachability(ir.project, ir.callGraph, ctx); } catch (err) {
      // The verdict is metadata over a graph that WAS built: a failure here leaves every function `unknown` (never unreachable) with the
      // reason named, and the rule families that read the IR still run. Recorded once per context, with the stack.
      const failure = describeFailure(err, { stage: 'haskell-project-reachability' });
      for (const fn of ir.callGraph.functions.values()) if (fn.hs && fn.hs.kind !== 'module-init') fn.hs.reachability = { status: 'unknown', rootKind: null, holeReason: 'reachability-failure' };
      ir.haskellReachability = { roots: [], rootKinds: {}, entrypointCount: 0, graphComplete: false, holes: [{ reason: 'reachability-failure', detail: failure.message }], bounded: [], completeScan: ctx.completeScan === true, exposedModules: null, exposedModulesReason: 'reachability-failure', statusCounts: null, failed: true, failure };
    }
    ir.callGraph.haskellReachability = ir.haskellReachability;
    ir._reachSig = sig;
  }
  return ir;
}

function buildHaskellIRUncached(fileContents, evidence = null) {
  const proj = new Project();
  proj.compilerEvidence = evidence;
  proj.compilerCounts = { resolvedCalls: 0, resolvedLibraryCalls: 0, resolvedInstanceCalls: 0 };
  const files = Object.keys(fileContents || {}).filter((f) => /\.hs$/i.test(f)).sort();
  const cppCtx = deriveCppContext(fileContents || {});
  for (const file of files) {
    try {
      const mod = buildModuleInfo(file, fileContents[file], cppCtx);
      // Two files that declare the same module name (every package of a monorepo may have its own `Internal.Util` or `Types`): the later file
      // used to REPLACE the earlier one in the table, so the earlier file was never lowered, never judged by a rule and never in the graph,
      // without a word in the coverage record. The earlier module now stays under `<name>@<file>` (as a second `Main` always has), so every
      // file is analysed; a lookup by the bare name still answers with the last file, exactly as before.
      const key = mod.name === 'Main' && proj.modules.has('Main') ? `Main@${file}` : mod.name;
      if (key === mod.name && proj.modules.has(key)) { const prev = proj.modules.get(key); if (prev && prev.file !== file) proj.modules.set(`${key}@${prev.file}`, prev); }
      proj.modules.set(key, mod);
      for (const e of mod.parse.errors) proj.diagnostics.push({ file, line: e.line, kind: e.kind, detail: e.detail });
    } catch (err) {
      proj.diagnostics.push({ file, line: 1, kind: 'ir-parse-failure', detail: String(err && err.message), failure: describeFailure(err, { stage: 'haskell-module-parse', file }) });
    }
  }
  const instQids = [];
  for (const mod of proj.modules.values()) {
    for (const inst of mod.parse.instances || []) {
      let g;
      try { g = groupDecls(inst.decls); if (!g || !Array.isArray(g.funs)) throw new BoundaryTypeError('haskell-instance-grouping', 'instance declarations', 'a grouped declaration list', g); } catch (err) {
        proj.diagnostics.push({ file: mod.file, line: inst.line || 1, kind: 'ir-lowering-failure', detail: String(err && err.message), failure: describeFailure(err, { stage: 'haskell-instance-grouping', file: mod.file }) });
        continue;
      }
      for (const f of g.funs) {
        const qid = `${mod.file}::${mod.name}.$inst.${inst.name}.${f.name}@${f.line}`;
        const key = `${inst.name}.${f.name}`;
        if (!proj.instanceIndex.has(key)) proj.instanceIndex.set(key, []);
        proj.instanceIndex.get(key).push(qid);
        // the call-graph name carries the instance's type when it is known, so two instances of one class resolve to different functions by name
        const type = instanceTypeOf(inst);
        const name = `${mod.name}.$inst.${inst.name}${type ? `.${type}` : ''}.${f.name}`;
        proj.instanceMeta.set(qid, { type, name, file: mod.file, instLine: inst.line });
        instQids.push({ mod, inst, f, qid, name });
      }
    }
  }
  for (const mod of proj.modules.values()) {
    let count = 0;
    for (const f of mod.groups.funs) {
      if (++count > HS_IR_LIMITS.maxFunctionsPerFile) { proj.diagnostics.push({ file: mod.file, kind: 'function-cap', detail: 'function cap reached; remaining functions are unknown' }); break; }
      try { proj.addFn(lowerTopFunction(proj, mod, f, mod.defs.get(f.name))); } catch (err) { incomplete(proj, mod, f, err); }
    }
    for (const pb of mod.groups.patbinds) {
      try { proj.addFn(lowerPatbind(proj, mod, pb)); } catch (err) { proj.diagnostics.push({ file: mod.file, line: pb.line, kind: 'ir-lowering-failure', detail: String(err && err.message) }); }
    }
  }
  for (const { mod, inst, f, qid, name } of instQids) {
    const info = { qid, name, line: f.line, parentName: name };
    try {
      const L = new FnLowerer(proj, mod, info, []);
      L.lowerClauses(f.clauses, f.line);
      proj.addFn(L.finishFn({ kind: 'instance-method', cls: inst.name, arity: Math.max(0, ...f.clauses.map((c) => c.pats.length)) }));
    } catch (err) { proj.diagnostics.push({ file: mod.file, line: f.line, kind: 'ir-lowering-failure', detail: String(err && err.message) }); }
  }

  const perFile = {};
  for (const mod of proj.modules.values()) {
    const functions = [...(proj.byFile.get(mod.file) || [])];
    const modQid = `${mod.file}::<module>@1`;
    const cfg = new Cfg(1);
    for (const fn of functions.filter((x) => ['value', 'io-action'].includes(x.hs.kind))) {
      cfg.add('noop', fn.line, { hs: { init: { name: fn.name, kind: fn.hs.kind, demand: 'lazy-once', executedAtLoad: false } } });
    }
    functions.push({ qid: modQid, name: `${mod.name}.<module>`, line: 1, params: [], file: mod.file, cfg: cfg.finish(1), calls: [], hs: { module: mod.name, kind: 'module-init', effect: 'pure' } });
    perFile[mod.file] = {
      file: mod.file, language: 'haskell', functions, topLevel: modQid, classes: [],
      imports: mod.imports.map((i) => ({ kind: 'static', module: i.module, names: i.items || [], isDefault: false, line: i.line })),
      hs: { module: mod.name, exports: mod.exports, errors: mod.parse.errors.length },
    };
  }
  const callGraph = buildHaskellCallGraph(perFile, proj);
  // A function the analysed code itself calls or references takes its parameters from THOSE callers, which the taint engine
  // follows per call context; treating the parameter as caller-controlled as well would flag a helper that is only ever
  // called with constants. Only a function nothing in the project reaches is an entry point whose callers are external.
  const reached = new Set();
  const byCall = new Set();
  const byRef = new Set();
  for (const e of callGraph.edges || []) if (e && e.callee) { reached.add(e.callee); (e.kind === 'reference' ? byRef : byCall).add(e.callee); }
  for (const fn of callGraph.functions.values()) for (const r of (fn.hs && fn.hs.refs) || []) if (r && r.target) { reached.add(r.target); byRef.add(r.target); }
  assignEntryRoles(proj, callGraph);
  for (const fn of callGraph.functions.values()) {
    // `reached`: something in the analysed code calls or references this function, so its parameters take their values from THOSE callers
    // (which the taint engine follows) and not from an unknown outside one. Rules that reason about "caller-supplied" text read it.
    if (fn.hs) {
      fn.hs.reached = reached.has(fn.qid);
      // HOW it was reached, and what its parameters were before the removal below, stay on the record. The removal itself is unchanged: the
      // taint source set (`paramAnnotations`) is byte-identical to what it was, so no recall decision hides in this bookkeeping.
      fn.hs.reachedBy = byCall.has(fn.qid) ? 'call' : (byRef.has(fn.qid) ? 'reference' : null);
      if (fn.paramAnnotations) fn.hs.paramEntry = fn.paramAnnotations.map((a) => ({ name: a.name, decorator: a.decorator, reach: !fn.hs.reached ? 'entry' : (fn.hs.reachedBy === 'call' ? 'called-in-project' : 'referenced-only') }));
    }
    if (reached.has(fn.qid)) {
      if (fn.paramAnnotations) {
        // A function reached only by REFERENCE (`serve api (server conn)`, a handler stored in a table) has its framework-paired parameters
        // supplied by the framework at request time, not by the reference, which passes the closure arguments at most: those stay. A CALL in
        // the project supplies every parameter and removes them all, as before.
        const kept = fn.hs && fn.hs.reachedBy === 'reference' ? fn.paramAnnotations.filter((a) => /^hs:handler-param:/.test(a.decorator)) : [];
        if (kept.length) fn.paramAnnotations = kept; else delete fn.paramAnnotations;
      }
      if (fn.hs && fn.hs.recordParams) fn.hs.recordParams = [];
    }
  }
  return { perFile, callGraph, modules: proj.modules, diagnostics: proj.diagnostics, project: proj, haskellReachability: null, _reachSig: null };
}

function incomplete(proj, mod, f, err) {
  const def = mod.defs.get(f.name);
  const cfg = new Cfg(f.line);
  proj.addFn({
    qid: def.qid, name: `${mod.name}.${f.name}`, line: f.line, params: [], file: mod.file, cfg: cfg.finish(f.line), calls: [],
    hs: { module: mod.name, kind: 'function', incomplete: true, reason: String(err && err.message), refs: [], deferred: [], diagnostics: [] },
  });
  proj.diagnostics.push({ file: mod.file, line: f.line, kind: 'ir-lowering-failure', detail: String(err && err.message), failure: describeFailure(err, { stage: 'haskell-function-lowering', file: mod.file }) });
}

// ── entry roles ──────────────────────────────────────────────────────────────
// Who is on the other end of the program's inputs depends on what kind of program the function belongs to. A function reachable from a
// `main` whose reachable modules import no server framework or socket library belongs to a command-line program: whoever runs it supplies its
// arguments, environment, standard input and the files it is pointed at. One reachable from a `main` that imports a server framework (a WAI,
// Scotty, Servant, Yesod, Snap, Happstack or Spock application, a socket listener) belongs to a service, whose inputs come from its clients.
// A function no `main` reaches is `library`: its callers are unknown. The call graph is incomplete (an unresolved call ends a path), so a
// function the walk does not reach is `library`, never `cli`.
const SERVER_IMPORT = /^(?:Network\.Wai|Web\.Scotty|Servant|Yesod|Snap|Happstack\.Server|Web\.Spock)(?:\.|$)|^Network\.(?:Socket|Simple\.TCP|Run\.TCP|HTTP\.Server)$/;
// Every `Main.main` (and any module's `main`, which also covers `Setup.hs` and test-suite mains: an over-approximation, and therefore the safe
// direction for a reachability verdict). One list, shared by the entry roles below and by the reachability roots.
export function mainFunctions(callGraph) {
  const mains = [];
  for (const fn of callGraph.functions.values()) if (fn.hs && fn.hs.module && fn.name === `${fn.hs.module}.main`) mains.push(fn);
  return mains;
}

export function assignEntryRoles(proj, callGraph) {
  const out = new Map();
  for (const e of callGraph.edges || []) if (e && e.callee && e.caller) { if (!out.has(e.caller)) out.set(e.caller, []); out.get(e.caller).push(e.callee); }
  const mains = mainFunctions(callGraph);
  const cli = new Set(); const service = new Set();
  // The role is decided along the call PATH from `main`: a function is `service` when some path to it passes through a module that imports a
  // server framework or a socket library (the module of `main`, its own module, or any module between), and `cli` when it is reached only through
  // modules that import none. One program can be both (yesod-bin's `add-handler` scaffolding beside `yesod devel`'s proxy): the scaffolding branch
  // reads its standard input from the developer at the keyboard, the serving branch from whoever connects. Before this, one server import anywhere in
  // a main's closure made every function of that closure `service`. A function on both kinds of path is `service` (the serving path exists).
  // The module is found by the function's FILE, not by name: a repository with several `Main` modules (yesod-bin's beside its test suites) keeps
  // only the first under the bare name, and the test suite's imports would otherwise decide the tool's role.
  const moduleByFile = new Map();
  for (const mi of proj.modules.values()) if (mi && mi.file && !moduleByFile.has(mi.file)) moduleByFile.set(mi.file, mi);
  const serverModule = new Map();
  const isServerModule = (q) => {
    const f = callGraph.functions.get(q);
    const mi = f ? (moduleByFile.get(f.file) || (f.hs && proj.modules.get(f.hs.module)) || null) : null;
    if (!mi) return false;
    if (!serverModule.has(mi)) serverModule.set(mi, (mi.imports || []).some((i) => SERVER_IMPORT.test(i.module)));
    return serverModule.get(mi);
  };
  for (const m of mains) {
    // state: (function, whether a server module lies on the path so far, this function's module included)
    const seen = new Set();
    const todo = [[m.qid, isServerModule(m.qid)]];
    while (todo.length) {
      const [q, viaServer] = todo.pop();
      const key = `${q}\u0000${viaServer ? 1 : 0}`;
      if (seen.has(key)) continue;
      seen.add(key);
      (viaServer ? service : cli).add(q);
      for (const c of out.get(q) || []) todo.push([c, viaServer || isServerModule(c)]);
    }
  }
  for (const q of service) cli.delete(q);
  for (const fn of callGraph.functions.values()) {
    if (!fn.hs) continue;
    fn.hs.entryRole = service.has(fn.qid) ? 'service' : (cli.has(fn.qid) ? 'cli' : 'library');
  }
}

// ── project reachability ─────────────────────────────────────────────────────
// "Can anything call this function?" asked of the whole project, from its entry points. A negative answer (`unreachable-in-project`) is a claim
// about a call graph in a language where typeclass dispatch, re-exports, point-free aliasing and Template Haskell routinely defeat call graphs, so it
// is made ONLY when every one of these holds, and degrades to `unknown` (with the reason named) when any fails:
//
//   completeScan && graphComplete && entrypointCount > 0 && exposedModules !== null
//     && the function's module is not exposed && the function is not an instance method && nothing reachable from a root reaches it
//
// `completeScan` is the production safety net: under a changed-file, pull-request or subdirectory scan every exported function looks uncalled. A pure
// library (no `main`, or no manifest) never gets a negative verdict: an unused library function is a real finding for whoever imports it. Nothing here
// reads a comment, a name or a path: the inputs are the call graph, the manifests and the code's structure.
//
// What makes the graph incomplete, and how each gap is bounded (a gap that can be bounded to the code that could have been affected is bounded to it,
// so a single unreadable declaration does not silence a whole project, and one that cannot be bounded is global):
//   * Template Haskell / quasi-quotes the allow-lists did not accept, a foreign export, a build step that generates modules, a source format the IR does
//     not read, the function cap: GLOBAL (`opaque-boundary`, `function-cap`). Generated code can call anything.
//   * a declaration the parser withheld, an expression the lowering could not read, a file that failed to lower (`parse-failure`): the withheld code can
//     call only what its own module can see, so the module's own functions and the exported functions of every module it imports (with the re-export
//     closure) become roots of kind `withheld-caller`. Over-approximate, and sound for the code outside that neighbourhood.
//   * a call through a function VALUE (a parameter, a local binding, a record field, a computed expression, an ambiguous import) is not a gap: the value
//     can only be a function whose name was mentioned in value position somewhere, and every such mention is a recorded reference that the walk follows.
//   * a call to a name nothing resolves (`unbound-name`, `unknown-qualifier`, ...) means a definition the IR did not see. If a project function has that
//     bare name the call is assumed to reach it (over-approximate). Otherwise it is a GLOBAL `unresolved-call` hole, unless the caller's module can see a
//     module with withheld code (that module's neighbourhood is already roots).
//   * a class's default method bodies are not lowered at all, so a module that declares one is treated like a module with withheld code.
const TOP_KINDS = new Set(['function', 'value', 'io-action']);
const ROOT_ORDER = ['main', 'framework-handler', 'foreign-export', 'exposed-api', 'instance-method', 'withheld-caller'];
const HOLE_PRIORITY = ['partial-scan', 'policy-excluded', 'size-skipped', 'no-entrypoint', 'no-manifest', 'parse-failure', 'function-cap', 'opaque-boundary', 'unresolved-call'];
const GRAPH_HOLES = new Set(['function-cap', 'opaque-boundary', 'unresolved-call']);
// An unknown call edge that names a definition the IR could not link. Every other unknown edge is a call through a function VALUE (a parameter, a local
// binding, a record field, a computed expression, an ambiguous import whose candidates are referenced), a method with no visible instance, or a call out
// of the project, and its callee set is bounded by the references the walk follows.
const UNLINKED_UNKNOWN = new Set(['unbound-name', 'unknown-qualifier', 'resolution-depth-cap', 'reexport-cycle']);
const bareName = (n) => String(n || '').replace(/^(?:[A-Z][A-Za-z0-9_']*\.)+(?=.)/, '');

// The modules a module can name things from: those it imports, and any module those re-export (an `import X; module A (module X)`, or an export of a
// name A does not define). Over-approximate: a re-exporting module counts every project module it imports, because naming exactly which names flow
// through is the resolver's job and a miss here is the unsafe direction.
function reexportClosure(proj, start) {
  const out = new Set();
  const todo = [];
  for (const m of start) if (proj.modules.has(m) && !out.has(m)) { out.add(m); todo.push(m); }
  while (todo.length) {
    const mod = proj.modules.get(todo.pop());
    if (!mod || !Array.isArray(mod.exports)) continue;
    const reexports = mod.exports.some((ex) => (ex.kind === 'module' && ex.name !== mod.name) || (ex.kind === 'var' && (ex.qual || !mod.defs.has(ex.name))));
    if (!reexports) continue;
    for (const imp of mod.imports || []) if (proj.modules.has(imp.module) && !out.has(imp.module)) { out.add(imp.module); todo.push(imp.module); }
  }
  return out;
}
const effectiveExposedModules = reexportClosure;

function isExportedTop(modByFile, fn) {
  const hs = fn.hs;
  if (!hs || !TOP_KINDS.has(hs.kind)) return false;
  if (hs.exported === true) return true;
  if (hs.exported === false || !Array.isArray(hs.patbind)) return false;
  const mod = modByFile.get(fn.file);
  return !!mod && (!mod.exports || mod.exports.some((x) => (x.kind === 'var' && hs.patbind.includes(x.name)) || (x.kind === 'module' && x.name === mod.name)));
}

// Modules in which the IR may have lost code: a declaration it could not parse, an expression it could not lower, a file that failed to lower, a
// function past the cap. Keyed by module name.
function withheldCodeModules(proj, callGraph) {
  const out = new Set();
  const byFile = new Map();
  for (const [name, m] of proj.modules) byFile.set(m.file, name);
  for (const [name, m] of proj.modules) if (m.parse && m.parse.errors && m.parse.errors.length) out.add(name);
  // A class's default method bodies are never lowered (only the signatures become definitions), and a body can call any function its module can see.
  for (const [name, m] of proj.modules) if (m.parse && (m.parse.classes || []).some((c) => (c.decls || []).some((d) => d.t === 'clause' || d.t === 'patbind'))) out.add(name);
  for (const d of proj.diagnostics) if (d && d.file && (d.kind === 'ir-parse-failure' || d.kind === 'ir-lowering-failure') && byFile.has(d.file)) out.add(byFile.get(d.file));
  for (const fn of callGraph.functions.values()) {
    const hs = fn.hs;
    if (hs && (hs.incomplete || (hs.diagnostics || []).some((d) => d && d.kind === 'lowering-gap')) && byFile.has(fn.file)) out.add(byFile.get(fn.file));
  }
  return out;
}

/**
 * The functions that start the project's execution from outside: every `main`, every function typed as a web framework handler (a route registered
 * in a file the IR never sees, such as Yesod's `config/routes`, still calls it), every function named by a `foreign export`, every instance method
 * (dispatch is by type, from anywhere that can see the type), every exported function of a module the package exposes (`opts.exposedModules`, from the
 * manifests), and the neighbourhood of any module with withheld code (see above). The exposed-module roots are load-bearing: without them an internal
 * helper reached only through a public function would look uncalled.
 * @returns {{roots: Map<string,string>, entrypointCount: number, exposed: Set<string>|null, withheld: Set<string>}} root qid -> kind
 */
export function haskellEntryRoots(proj, callGraph, opts = {}) {
  const roots = new Map();
  const add = (q, kind) => { if (q && callGraph.functions.has(q) && !roots.has(q)) roots.set(q, kind); };
  const mains = mainFunctions(callGraph);
  for (const m of mains) add(m.qid, 'main');
  const modByFile = new Map();
  for (const m of proj.modules.values()) modByFile.set(m.file, m);
  const exposed = opts.exposedModules ? effectiveExposedModules(proj, opts.exposedModules) : null;
  const withheld = withheldCodeModules(proj, callGraph);
  // modules whose functions withheld code may call: the withheld module itself, and everything it can name
  const neighbourhood = new Set();
  const ownOnly = new Set();
  for (const name of withheld) {
    const mod = proj.modules.get(name);
    if (!mod) continue;
    ownOnly.add(name);
    for (const m of reexportClosure(proj, (mod.imports || []).map((i) => i.module))) neighbourhood.add(m);
  }
  for (const fn of callGraph.functions.values()) {
    const hs = fn.hs;
    if (!hs) continue;
    if (hs.entryHandler && TOP_KINDS.has(hs.kind)) add(fn.qid, 'framework-handler');
    if (hs.kind === 'instance-method') add(fn.qid, 'instance-method');
    if (exposed && exposed.has(hs.module) && isExportedTop(modByFile, fn)) add(fn.qid, 'exposed-api');
    if (TOP_KINDS.has(hs.kind) && (ownOnly.has(hs.module) || (neighbourhood.has(hs.module) && isExportedTop(modByFile, fn)))) add(fn.qid, 'withheld-caller');
  }
  for (const mod of proj.modules.values()) {
    for (const b of (mod.parse && mod.parse.boundaries) || []) {
      if (b && b.kind === 'ffi' && b.direction === 'export' && b.name) { const d = mod.defs.get(b.name); if (d) add(d.qid, 'foreign-export'); }
    }
  }
  return { roots, entrypointCount: mains.length, exposed, withheld };
}

const MANIFEST_HOLE = (reason) => (reason === 'no-manifest' || reason === 'hpack-library-exposes-all-modules' ? 'no-manifest' : (/^manifest-/.test(reason) ? 'parse-failure' : 'opaque-boundary'));

/**
 * Walk the call graph from the roots and stamp `fn.hs.reachability = {status, rootKind, holeReason}` on every function (idempotent: recomputed
 * wholesale for each context). `ctx`: `{manifests, completeScan, scanHoles}`. The returned summary is `ir.haskellReachability`.
 */
export function projectReachability(proj, callGraph, ctx = {}) {
  let idx = ctx.manifests ? exposedModuleIndex(ctx.manifests) : { modules: null, reason: 'no-manifest' };
  // The index is `{ modules: Set|null, .. }`. Anything else is a malformed result at this boundary: it is read as "unknown" and named, never as
  // an empty answer (an empty set would say "nothing is exposed" and license negative verdicts).
  if (!idx || typeof idx !== 'object' || !(idx.modules === null || idx.modules instanceof Set)) idx = { modules: null, reason: 'manifest-index-malformed', failed: [] };
  const { roots, entrypointCount, exposed, withheld } = haskellEntryRoots(proj, callGraph, { exposedModules: idx.modules });
  const fns = callGraph.functions;

  const out = new Map();
  const unknownEdges = [];
  let defsByName = null;   // bare name -> qids of the project's top-level functions of that name (built once, on first use)
  for (const e of callGraph.edges || []) {
    if (!e || !e.caller) continue;
    if (e.callee) { if (!out.has(e.caller)) out.set(e.caller, []); out.get(e.caller).push(e.callee); }
    else if (e.status === 'unknown') {
      // A name the IR could not link: if a project function has that bare name, assume the call reaches it (over-approximate, the safe direction);
      // if none does, nothing in the project can be the callee and the edge is judged below.
      if (UNLINKED_UNKNOWN.has(e.reason)) {
        if (!defsByName) {
          defsByName = new Map();
          for (const m of proj.modules.values()) for (const d of m.defs.values()) if (d.kind === 'fun') { if (!defsByName.has(d.name)) defsByName.set(d.name, []); defsByName.get(d.name).push(d.qid); }
        }
        const hit = defsByName.get(bareName(e.calleeName));
        if (hit) { if (!out.has(e.caller)) out.set(e.caller, []); out.get(e.caller).push(...hit); continue; }
      }
      unknownEdges.push(e);
    }
  }
  // a closure or local function runs when its parent does: the call into it is not always an edge, and what it calls must count as called
  for (const fn of fns.values()) {
    const p = fn.hs && fn.hs.parent;
    if (p && fns.has(p)) { if (!out.has(p)) out.set(p, []); out.get(p).push(fn.qid); }
  }
  const unknownFrom = new Map();
  for (const e of unknownEdges) { if (!unknownFrom.has(e.caller)) unknownFrom.set(e.caller, []); unknownFrom.get(e.caller).push(e); }

  const reachKind = new Map();
  for (const kind of ROOT_ORDER) {
    const queue = [];
    for (const [q, k] of roots) if (k === kind && !reachKind.has(q)) { reachKind.set(q, kind); queue.push(q); }
    while (queue.length) {
      const q = queue.pop();
      for (const t of out.get(q) || []) if (!reachKind.has(t) && fns.has(t)) { reachKind.set(t, kind); queue.push(t); }
    }
  }

  // an unresolved name on a reached path, whose caller's module cannot see a module with withheld code, is a definition the IR never saw
  const modByFile = new Map();
  for (const m of proj.modules.values()) modByFile.set(m.file, m);
  const visibleFrom = new Map();
  const seesWithheld = (modName) => {
    if (!withheld.size) return false;
    if (!visibleFrom.has(modName)) {
      const mod = proj.modules.get(modName);
      const vis = reexportClosure(proj, [modName, ...((mod && mod.imports) || []).map((i) => i.module)]);
      visibleFrom.set(modName, [...vis].some((m) => withheld.has(m)));
    }
    return visibleFrom.get(modName);
  };
  let unresolvedReached = 0;
  for (const [q, edges] of unknownFrom) {
    if (!reachKind.has(q)) continue;
    const f = fns.get(q);
    const modName = f && f.hs && f.hs.module;
    for (const e of edges) {
      if (!UNLINKED_UNKNOWN.has(e.reason)) continue;
      if (modName && seesWithheld(modName)) continue;
      unresolvedReached++;
    }
  }

  const holes = [];
  const hole = (reason, detail, count) => holes.push({ reason, ...(detail ? { detail } : {}), ...(count ? { count } : {}) });
  if (ctx.completeScan !== true) hole('partial-scan', 'the file set is a subset of the project (changed-file, pull-request, subdirectory or caller-supplied scan), so absence of a caller proves nothing');
  for (const h of ctx.scanHoles || []) hole(h, h === 'policy-excluded' ? 'Haskell sources kept out of the scan by the default path policy could hold callers' : (h === 'size-skipped' ? 'Haskell sources too large to read could hold callers' : 'a source format the IR does not read could hold callers'));
  if (!entrypointCount) hole('no-entrypoint', 'no `main` in the analysed files');
  if (idx.modules === null) hole(MANIFEST_HOLE(idx.reason || 'no-manifest'), idx.reason || 'no-manifest');
  const capped = proj.diagnostics.filter((d) => d.kind === 'function-cap').length;
  if (capped) hole('function-cap', 'functions past the per-file cap are not in the graph', capped);
  const opaqueMods = [...proj.modules.values()].filter((m) => m.opaque !== false).length;
  const foreignExports = [...roots.values()].filter((k) => k === 'foreign-export').length;
  if (opaqueMods || foreignExports) hole('opaque-boundary', 'Template Haskell or quasi-quoted code, or a foreign export, can call functions the graph does not show', opaqueMods + foreignExports);
  if (unresolvedReached) hole('unresolved-call', 'a function reachable from an entry point calls a name the IR could not resolve to any definition', unresolvedReached);
  holes.sort((a, b) => HOLE_PRIORITY.indexOf(a.reason) - HOLE_PRIORITY.indexOf(b.reason));
  const graphComplete = !holes.some((h) => GRAPH_HOLES.has(h.reason));
  const blocking = holes.length ? holes[0].reason : null;
  // bounded, not blocking: recorded so the summary says where code was withheld
  const bounded = withheld.size ? [{ reason: 'parse-failure', detail: 'code the parser withheld can call only what its module can see; those functions are roots of kind withheld-caller', modules: withheld.size }] : [];

  const topOf = (fn) => { let f = fn; for (let i = 0; i < 32 && f.hs && f.hs.parent && fns.has(f.hs.parent); i++) f = fns.get(f.hs.parent); return f; };
  const counts = { 'entrypoint-reachable': 0, 'unreachable-in-project': 0, 'external-api': 0, unknown: 0 };
  for (const fn of fns.values()) {
    if (!fn.hs || fn.hs.kind === 'module-init') continue;
    const t = topOf(fn);
    let status; let rootKind = null; let holeReason = null;
    if (exposed && t.hs && exposed.has(t.hs.module) && isExportedTop(modByFile, t)) { status = 'external-api'; rootKind = 'exposed-api'; }
    else if (t.hs && t.hs.kind === 'instance-method') { status = 'unknown'; holeReason = blocking || 'instance-method'; }
    else if (reachKind.has(fn.qid) || reachKind.has(t.qid)) { status = 'entrypoint-reachable'; rootKind = reachKind.get(fn.qid) || reachKind.get(t.qid); }
    else if (blocking) { status = 'unknown'; holeReason = blocking; }
    else { status = 'unreachable-in-project'; }
    fn.hs.reachability = { status, rootKind, holeReason };
    counts[status]++;
  }

  const rootKinds = {};
  for (const k of roots.values()) rootKinds[k] = (rootKinds[k] || 0) + 1;
  return {
    roots: [...roots.keys()].sort(), rootKinds, entrypointCount, graphComplete, holes, bounded, completeScan: ctx.completeScan === true,
    exposedModules: idx.modules ? [...idx.modules].sort() : null, exposedModulesReason: idx.modules ? null : (idx.reason || null), statusCounts: counts,
    // manifests that could not be read, by path: each is a named hole in the coverage record (the verdicts above already degraded to `unknown`)
    manifestHoles: Array.isArray(idx.failed) ? idx.failed : [],
  };
}

// ── call graph ───────────────────────────────────────────────────────────────
// Exported for the boundary test (test/accuracy-haskell.test.js): a malformed call record must become a named hole, not a thrown project.
function buildHaskellCallGraph(perFile, proj) {
  const functions = new Map();
  const byName = new Map();
  for (const ir of Object.values(perFile)) for (const fn of ir.functions) { functions.set(fn.qid, fn); byName.set(fn.name, fn.qid); }

  const edges = [];
  const contexts = new Map(); // callee-with-HO-params qid -> [{caller, site, targets}]
  const push = (e) => edges.push(e);

  // One function whose call records cannot be read is a named hole (a diagnostic with the stage, the expected and received types and the
  // stack, plus an `incomplete-lowering` edge so reachability treats its module as holding withheld code); the graph is still built.
  const edgesOf = (fn) => {
    if (fn.hs && fn.hs.incomplete) push({ caller: fn.qid, site: null, callee: null, calleeName: null, line: fn.line, kind: 'direct', status: 'unknown', reason: 'incomplete-lowering' });
    if (!Array.isArray(fn.calls)) throw new BoundaryTypeError('haskell-call-graph', 'function.calls', 'an array', fn.calls);
    for (const c of fn.calls) {
      const hs = c.hs || {};
      const base = { caller: fn.qid, site: c.site, calleeName: c.callee, line: c.line };
      const kind = hs.via ? 'higher-order' : 'direct';
      switch (hs.status) {
        case 'resolved':
          push({ ...base, callee: hs.target, kind, status: 'resolved', via: hs.via || null });
          if (hs.argTargets) {
            if (!contexts.has(hs.target)) contexts.set(hs.target, []);
            contexts.get(hs.target).push({ caller: fn.qid, site: c.site, argTargets: hs.argTargets });
          }
          break;
        case 'typeclass': {
          if (hs.candidates != null && !Array.isArray(hs.candidates)) throw new BoundaryTypeError('haskell-call-graph', 'call.hs.candidates', 'an array of instance-method ids', hs.candidates);
          const cands = hs.candidates || [];
          if (!cands.length) push({ ...base, callee: null, kind, status: 'unknown', reason: 'no-visible-instance' });
          for (const q of cands) push({ ...base, callee: q, kind, status: 'candidate', ambiguous: true, via: hs.via || null });
          if (hs.argTargets) {
            for (const q of cands) { if (!contexts.has(q)) contexts.set(q, []); contexts.get(q).push({ caller: fn.qid, site: c.site, argTargets: hs.argTargets }); }
          }
          break;
        }
        case 'external': case 'builtin':
          push({ ...base, callee: null, kind, status: hs.status, certain: hs.certain });
          break;
        default:
          push({ ...base, callee: null, kind, status: 'unknown', reason: hs.reason || (hs.status === 'param' ? 'higher-order-parameter' : 'unresolved'), paramIndex: hs.paramIndex });
      }
    }
    const refs = (fn.hs && fn.hs.refs) || [];
    if (!Array.isArray(refs)) throw new BoundaryTypeError('haskell-call-graph', 'function.hs.refs', 'an array', refs);
    for (const r of refs) {
      if (functions.has(r.target)) push({ caller: fn.qid, site: null, callee: r.target, calleeName: functions.get(r.target).name, line: r.line, kind: 'reference', status: 'potential', via: r.via, ambiguous: true });
    }
  };
  for (const fn of functions.values()) {
    const mark = edges.length;
    try { edgesOf(fn); } catch (err) {
      edges.length = mark;   // a half-written edge list for this function would be a wrong answer; the hole below replaces it
      if (fn.hs) { fn.hs.incomplete = true; fn.hs.reason = fn.hs.reason || String(err && err.message); }
      push({ caller: fn.qid, site: null, callee: null, calleeName: null, line: fn.line, kind: 'direct', status: 'unknown', reason: 'incomplete-lowering' });
      if (proj && Array.isArray(proj.diagnostics)) proj.diagnostics.push({ file: fn.file, line: fn.line, kind: 'call-graph-failure', detail: String(err && err.message), function: fn.name, failure: describeFailure(err, { stage: 'haskell-call-graph', file: fn.file }) });
    }
  }

  // Context-specific higher-order edges: a parameter call inside F, bound to the
  // function each caller actually passes.
  for (const e of [...edges]) {
    if (e.status !== 'unknown' || e.paramIndex === undefined) continue;
    for (const ctx of contexts.get(e.caller) || []) {
      for (const t of ctx.argTargets[e.paramIndex] || []) {
        push({ caller: e.caller, site: e.site, callee: t, calleeName: functions.get(t) ? functions.get(t).name : null, line: e.line, kind: 'higher-order', status: 'resolved-in-context', context: `${e.caller}<-${ctx.caller}@${ctx.site}`, ambiguous: true });
      }
    }
  }

  const callersOf = new Map();
  for (const e of edges) {
    if (!e.callee) continue;
    if (!callersOf.has(e.callee)) callersOf.set(e.callee, []);
    callersOf.get(e.callee).push(e);
  }
  const out = new Map();
  for (const e of edges) { if (e.callee) { if (!out.has(e.caller)) out.set(e.caller, new Set()); out.get(e.caller).add(e.callee); } }
  const unknownOf = new Set(edges.filter((e) => e.status === 'unknown').map((e) => e.caller));

  const resolve = (name) => byName.get(name) || null;

  // Reachability that never concludes "unreachable" while an unknown call exists
  // on a reached path (that call could target anything).
  function reachability(roots) {
    const reached = new Set();
    const queue = [...roots].filter((r) => functions.has(r));
    let sawUnknown = false;
    while (queue.length) {
      const q = queue.pop();
      if (reached.has(q)) continue;
      reached.add(q);
      if (unknownOf.has(q)) sawUnknown = true;
      for (const t of out.get(q) || []) if (!reached.has(t)) queue.push(t);
    }
    const status = new Map();
    for (const q of functions.keys()) status.set(q, reached.has(q) ? 'reachable' : sawUnknown ? 'unknown' : 'unreachable');
    return { reached, status, sawUnknown };
  }

  // Transitive-callee summaries to a fixpoint, bounded. A hit on the cap marks
  // every summary unknown rather than returning a partial answer as complete.
  function summarize(opts = {}) {
    const cap = opts.maxIterations || HS_IR_LIMITS.maxSummaryIterations;
    const sum = new Map();
    for (const q of functions.keys()) sum.set(q, { callees: new Set(out.get(q) || []), unknown: unknownOf.has(q) });
    let iterations = 0;
    let converged = false;
    while (iterations < cap) {
      iterations++;
      let changed = false;
      for (const [q, s] of sum) {
        for (const c of [...s.callees]) {
          const cs = sum.get(c);
          if (!cs) continue;
          for (const x of cs.callees) if (!s.callees.has(x)) { s.callees.add(x); changed = true; }
          if (cs.unknown && !s.unknown) { s.unknown = true; changed = true; }
        }
      }
      if (!changed) { converged = true; break; }
    }
    if (!converged) for (const s of sum.values()) s.unknown = true;
    return { summaries: sum, converged, iterations, capped: !converged };
  }

  return { functions, edges, callersOf, resolve, resolveKnownCallee: resolve, contexts, reachability, summarize, unresolved: edges.filter((e) => e.status === 'unknown') };
}

/**
 * Lower an arbitrary handler expression (a route's `do` block or lambda) as its own synthetic function, in
 * the context of `mod`, so it can be analysed per route. Returns the function IR (`cfg`, `calls`, ...).
 */
// `params`: the enclosing clause's variables (a WAI router's `req` and `respond`), declared as the synthetic handler's parameters so a free
// variable of the expression resolves as the parameter it is, not as an unknown name under an open import (`respond` under `import Network.Wai`).
export function lowerHandlerExpr(project, mod, exprAst, label, line = 1, params = []) {
  const qid = `${mod.file}::${mod.name}.$handler.${label}@${line}`;
  const L = new FnLowerer(project, mod, { qid, name: `${mod.name}.$handler.${label}`, line, parentName: `${mod.name}.$handler.${label}` }, []);
  L.push();
  params.filter((n) => typeof n === 'string' && n).forEach((n, i) => L.declare(n, { kind: 'param', index: i }));
  const v = L.lowerExpr(exprAst, line);
  L.cfg.add('return', (v && v.kind === 'call' && v.line) || line, { value: v || unknownExpr() });
  L.pop();
  return L.finishFn({ kind: 'handler', arity: 0 });
}

export { resolveGlobal as resolveName };
export { buildHaskellCallGraph };
export const _internals = { sigInfo, resolveGlobal, argTargets, strictNames };
