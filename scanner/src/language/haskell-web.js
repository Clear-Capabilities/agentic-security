// Haskell web entry points, authentication and authorization (HS-006).
//
// Frameworks modelled (versions recorded in HS_WEB_FRAMEWORKS): Scotty, WAI/Warp, Servant, Yesod. For each
// route the analyser records the method, the path, the handler it could resolve, and what it can PROVE about
// who may call it, from the code, never from a type annotation, a server being present, or a name:
//
//   * Warp is a server, not authorization. A type annotation is not enforcement. An authentication
//     declaration that is not applied to the handler (a middleware defined but never installed, a guard
//     function nobody calls) earns no credit.
//   * An auth guard is a function that READS a credential (Authorization / Cookie header, a JWT decode, a
//     session lookup) AND has a rejection path (a 401/403 response, throwError err40x, finish/raise, notAuthenticated).
//     Guards are summarised on the IR across modules, transitively.
//   * A guard protects a handler only if it DOMINATES the first sensitive operation: a guard that runs after
//     the database call is reported as a late guard, not credited.
//   * Object ownership (BOLA) is judged on a comparison or a scoped query that involves the authenticated
//     principal; role checks (BFLA) on a role comparison or role guard; CSRF only for cookie-authenticated
//     state-changing routes, and Servant/Authorization-header APIs are not CSRF-exposed.
//   * What cannot be resolved (a handler built at runtime, routes registered in a loop, an opaque middleware)
//     is recorded as `unknown` coverage, never as protected and never omitted.

import { buildHaskellIR, lowerHandlerExpr, resolveName } from './haskell-ir.js';
import { codeOfLine } from './haskell-comments.js';
import { describeFailure } from './failure-record.js';
import { qualifyAmbiguous, HS_WEB_FRAMEWORKS, HS_WEB_MODEL_VERSION, modelStatus, handlerFrameworkOf } from './haskell-models.js';

export const HS_WEB_RULES_VERSION = 'haskell-web-rules/1';

export const WEB_RULES = Object.freeze({
  'hs-route-missing-auth': { cwe: 'CWE-306', severity: 'high', family: 'missing-authentication', vuln: 'State-changing route without authentication', remediation: 'Require an authenticated principal before the handler performs any state change.' },
  'hs-route-late-auth': { cwe: 'CWE-306', severity: 'high', family: 'missing-authentication', vuln: 'Authentication check runs after a sensitive operation', remediation: 'Move the authentication guard before the first database, file or process operation.' },
  'hs-route-bola': { cwe: 'CWE-639', severity: 'high', family: 'broken-object-authorization', vuln: 'Object looked up by a client-supplied id without an ownership check', remediation: 'Compare the object owner (or tenant) with the authenticated principal, or scope the query by the principal.' },
  'hs-route-bfla': { cwe: 'CWE-285', severity: 'high', family: 'broken-function-authorization', vuln: 'Privileged route without a role or permission check', remediation: 'Require an admin/role check in addition to authentication.' },
  'hs-route-csrf': { cwe: 'CWE-352', severity: 'medium', family: 'csrf', vuln: 'State-changing route authenticated by a cookie with no CSRF protection', remediation: 'Add a CSRF token check (or SameSite cookies plus an Origin check) for cookie-authenticated state changes.' },
  'hs-yesod-csrf-disabled': { cwe: 'CWE-352', severity: 'medium', family: 'csrf', vuln: 'Yesod middleware overridden without CSRF protection', remediation: 'Keep `defaultCsrfMiddleware` in `yesodMiddleware`.' },
});

const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const SCOTTY_METHODS = { get: 'GET', post: 'POST', put: 'PUT', delete: 'DELETE', patch: 'PATCH', options: 'OPTIONS', matchAny: 'ANY', addroute: 'ANY' };
const SENSITIVE_PREFIX = ['Database.', 'System.Process.', 'System.Directory.', 'Prelude.readFile', 'Prelude.writeFile', 'Prelude.appendFile', 'System.IO.', 'Network.HTTP.Simple.', 'Network.HTTP.Client.'];
const PERSIST_FNS = new Set(['get', 'getBy', 'selectFirst', 'selectList', 'insert', 'insert_', 'update', 'updateWhere', 'delete', 'deleteWhere', 'replace', 'runDB', 'getJust', 'upsert']);
const GUARD_PRIMITIVES = new Set(['Yesod.Core.requireAuthId', 'Yesod.Core.requireAuth', 'Yesod.Auth.requireAuthId', 'Yesod.Auth.requireAuth', 'Yesod.requireAuthId', 'Yesod.requireAuth', 'Network.Wai.Middleware.HttpAuth.basicAuth']);
// a header that carries the caller's credential: the standard two, and the custom names projects give a token or session header
const CREDENTIAL_HEADER = /^(?:authorization|cookie|x-api-key|x-api-token|x-auth-token|x-auth|x-access-token|x-session(?:-(?:id|token|key))?|x-token|x-user-token|x-csrf-token|x-xsrf-token)$/i;
const ADMIN_PATH = /(?:^|\/)(?:admin|internal|manage|superuser)(?:\/|$|:)/i;
// an authentication endpoint (sign-in, registration, password reset, logout, an OAuth callback) is public by construction
const AUTH_ENDPOINT_PATH = /(?:^|\/)(?:login|log-in|sign-?in|sign-?up|signup|register|registration|logout|log-out|sign-?out|password\/(?:reset|forgot)|reset-password|forgot-password|password-reset|oauth|callback|token|auth|authenticate|session)(?:\/|$|:|\.)/i;
const AUTH_ENDPOINT_NAME = /(?:login|signin|signup|register|logout|signout|resetpassword|passwordreset|forgotpassword|authenticate)/i;
const ROLE_CALL = /(?:^|\.)(?:isAdmin|hasRole|requireAdmin|checkRole|hasPermission|requireRole|requirePermission|isSuperuser)$/i;
const OWNER_CALL = /(?:^|\.)(?:checkOwner|ownedBy|belongsTo|isOwner|requireOwner|authorizeOwner)$/i;
const CSRF_CALL = /csrf|xsrf/i;
// Evidence that an object HAS an owner, read from the data the handler touches, never from a route or file name: a column of the statement
// it runs (`owner_id`, `tenant_id`, `created_by`) or a field of a record declared in the project (`invOwner`, `profileUser`). An id lookup that
// selects such an object without consulting the owner (the column is not in the WHERE clause; the field is never read in the handler) is a
// lookup the client steers, whether or not a principal was authenticated.
const OWNER_COL = /\b(?:owner|tenant|account|customer|author|created_by|user)_?id\b|\bowner\b/i;
const OWNER_FIELD = /(?:^|_)(?:owner|tenant|author|created_?by)(?:_?id)?$|(?:^|_)(?:user|account|customer)_?id$/i;
const SQL_VERB = /\b(?:select|update|delete|insert)\b/i;
// A container lookup by key (`M.lookup invoiceId m`, `HM.!? key`): not a sensitive operation (no database, file or process), but the step at which an
// object is selected by a client-supplied id, so it counts for the ownership judgement only.
const LOOKUP_CALL = /(?:^|\.)(?:lookup|!\?|!|find|findWithDefault|elemAt)$/;
// A call that only builds the response or lays values out: a handler whose every call is one of these does nothing a client could abuse,
// so a missing authentication check on it is a question about the route (its method and path), not a visible operation.
const RESPONSE_ONLY = /^(?:Web\.Scotty(?:\.Trans)?\.(?:text|json|html|status|setHeader|addHeader|raw|redirect|finish|raise|raiseStatus|param|params|queryParam|captureParam|header|headers|body|jsonData)|Servant(?:\.Server)?\.(?:throwError|throwAll)|Yesod(?:\.Core)?\.(?:redirect|returnJson|defaultLayout|setTitle|sendResponse|notFound|permissionDenied|invalidArgs|requireJsonBody|lookupGetParam|lookupPostParam|toWidget|hamletToRepHtml)|Prelude\.(?:pure|return|fmap|map|concatMap|unlines|lines|show|length|not|maybe|either|fst|snd|const|id|flip|unwords|words|filter|zip|lookup|elem|notElem)|Control\.Monad\.(?:when|unless|void|forM|forM_|mapM|mapM_|guard)|Control\.Monad\.IO\.Class\.liftIO|Control\.Monad\.Trans\.Class\.lift|Data\.(?:Text|Text\.Lazy|Text\.Encoding|ByteString(?:\.Char8|\.Lazy|\.Lazy\.Char8)?|Aeson|Maybe|List|Map|Map\.Strict|Char|String|Functor|Foldable)\.[^.]+)$/;

// ── AST helpers ──────────────────────────────────────────────────────────────
function unparen(e) { while (e && e.t === 'paren') e = e.e; return e; }

/** Normalise `f a b`, `f a $ b` and `(f a) b` to { head, args }. */
export function spine(e) {
  e = unparen(e);
  if (!e) return null;
  if (e.t === 'op' && e.op === '$') {
    const l = spine(e.l);
    if (l) return { head: l.head, args: [...l.args, e.r] };
    return null;
  }
  if (e.t === 'app') {
    const f = unparen(e.f);
    if (f && (f.t === 'app' || (f.t === 'op' && f.op === '$'))) {
      const inner = spine(f);
      if (inner) return { head: inner.head, args: [...inner.args, ...e.args] };
    }
    return f && f.t === 'var' ? { head: f, args: e.args } : null;
  }
  if (e.t === 'var') return { head: e, args: [] };
  return null;
}

function* walkAst(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 120) return;
  if (Array.isArray(node)) { for (const x of node) yield* walkAst(x, depth + 1); return; }
  if (typeof node.t === 'string') yield node;
  for (const k of Object.keys(node)) {
    if (k === 'line' || k === 't') continue;
    const v = node[k];
    if (v && typeof v === 'object') yield* walkAst(v, depth + 1);
  }
}

const strLit = (e) => { e = unparen(e); return e && e.t === 'lit' && e.kind === 'str' ? e.v : null; };

// ── analysis context ─────────────────────────────────────────────────────────
class Ctx {
  constructor(files, reachability) {
    this.files = files;
    this.ir = buildHaskellIR(files, reachability || {});
    this.project = this.ir.project;
    this.modules = [...this.ir.modules.values()];
    this.fnByQid = new Map();
    for (const f of Object.values(this.ir.perFile)) for (const fn of f.functions) this.fnByQid.set(fn.qid, fn);
    this.guardMemo = new Map();
    this.handlerAst = new Map();   // handler IR fn -> { mod, rhss } for handlers lowered from an expression (named top-level ones are found by name)
    this.gaps = [];
    this.holes = [];   // a framework stage, module or route that threw: named, never an empty answer
    this.limits = [];
  }

  modOf(file) { return this.modules.find((m) => m.file === file); }

  /** Import-qualified name for a head variable, or null when it cannot be attributed. */
  qualify(mod, head) {
    const r = resolveName(this.project, mod, head.name, head.qual || null);
    if (r.kind === 'external') {
      if (r.module) return { name: `${r.module}.${head.name}`, certain: r.certain !== false };
      const qa = qualifyAmbiguous(head.name, r.candidates);
      if (qa) return { name: `${qa.module}.${head.name}`, certain: false };
      return null;
    }
    if (r.kind === 'def') return { name: `${r.mod}.${r.name}`, qid: r.qid, def: r.def, mod: r.mod };
    return null;
  }

  fnFor(qualified) {
    if (!qualified || !qualified.qid) return null;
    return this.fnByQid.get(qualified.qid) || null;
  }
}

// ── guard summaries (on the IR, across modules, transitive) ───────────────────
function callsOf(fn) { return (fn && fn.calls) || []; }

function headerArg(c) { const a = (c.args || [])[0]; return a && a.kind === 'literal' && typeof a.value === 'string' ? a.value : null; }

function credentialKind(c) {
  if (c.callee === 'Web.Scotty.header' || c.callee === 'Web.Scotty.Trans.header') {
    const h = headerArg(c);
    if (h && CREDENTIAL_HEADER.test(h)) return /cookie/i.test(h) ? 'cookie' : 'token';
  }
  if (c.callee === 'Web.Cookie.parseCookies') return 'cookie';
  if (c.callee === 'Network.Wai.requestHeaders') return 'token';
  if (c.callee.startsWith('Web.JWT.')) return 'token';
  // Yesod: the session principal, or a credential header, read by the handler itself (the caller still has to reject on it)
  if (/^Yesod(?:\.Core|\.Auth)?\.(?:maybeAuthId|maybeAuth)$/.test(c.callee)) return 'session';
  if (/^Yesod(?:\.Core)?\.lookupHeader$/.test(c.callee)) { const h = headerArg(c); if (h && CREDENTIAL_HEADER.test(h)) return /cookie/i.test(h) ? 'cookie' : 'token'; }
  if (/^Yesod(?:\.Core)?\.lookupBearerAuth$/.test(c.callee)) return 'token';
  if (/^Yesod(?:\.Core)?\.lookupBasicAuth$/.test(c.callee)) return 'basic';
  if (GUARD_PRIMITIVES.has(c.callee)) return c.callee.includes('HttpAuth') ? 'basic' : 'session';
  return null;
}

/**
 * Credential reads of one function, by call. A WAI `requestHeaders` read is classified by the key it is looked up with: a lookup of a
 * header that is not a credential (`lookup "X-Request-Id" (requestHeaders req)`) is not a credential read. An unrecognised use of
 * `requestHeaders` keeps its old meaning (a token read), so only the provable non-credential lookup is excluded.
 * The IR lowers `lookup k t` to a call on `t` with the key kept as `hs.selector`.
 */
function credentialReadsOf(fn) {
  const nodes = Object.values(fn.cfg.nodes);
  const hdrTargets = new Map();   // temp name -> line of the node that read requestHeaders
  for (const n of nodes) if (n.kind === 'assign' && n.source && n.source.kind === 'call' && n.source.callee === 'Network.Wai.requestHeaders') hdrTargets.set(n.target, n.line);
  const lineKind = new Map();     // line of a requestHeaders read -> 'token' | 'cookie' | null (a header that is not a credential)
  for (const n of nodes) for (const root of exprsOfNode(n)) for (const e of walkIr(root)) {
    if (e.kind !== 'call' || !/(?:^|\.)lookup$/.test(e.callee || '') || !e.hs || !e.hs.selector) continue;
    const sel = e.hs.selector;
    let name = null;
    if (sel.kind === 'literal' && typeof sel.value === 'string') name = sel.value;
    else if (sel.kind === 'ident' && /(?:^|\.)hAuthorization$/.test(sel.name || '')) name = 'Authorization';
    else if (sel.kind === 'ident' && /(?:^|\.)hCookie$/.test(sel.name || '')) name = 'Cookie';
    if (name === null) continue;
    const a0 = (e.args || [])[0];
    const line = a0 && a0.kind === 'ident' && hdrTargets.has(a0.name) ? hdrTargets.get(a0.name) : (a0 && a0.kind === 'call' && a0.callee === 'Network.Wai.requestHeaders' ? n.line : null);
    if (line === null) continue;
    lineKind.set(line, CREDENTIAL_HEADER.test(name) ? (/cookie/i.test(name) ? 'cookie' : 'token') : null);
  }
  const out = new Map();
  for (const c of callsOf(fn)) {
    let k;
    if (c.callee === 'Network.Wai.requestHeaders' && lineKind.has(c.line)) k = lineKind.get(c.line);
    else k = credentialKind(c);
    if (k) out.set(c, k);
  }
  return out;
}

/**
 * `notAuthenticated` takes no argument, so it is an identifier in the IR, not a call (like Scotty's `finish`). It ends the handler by itself,
 * so each occurrence is a rejection, reported as a pseudo-call at its enclosing node's line.
 */
function nullaryRejectionsOf(fn) {
  const out = [];
  for (const n of Object.values(fn.cfg.nodes)) for (const root of exprsOfNode(n)) for (const e of walkIr(root)) {
    if (e.kind === 'ident' && /^Yesod(?:\.Core)?\.notAuthenticated$/.test(e.name || '')) out.push({ kind: 'call', callee: e.name, args: [], line: Number.isFinite(e.line) ? e.line : n.line, hs: { nullary: true } });
  }
  return out;
}

// A WAI rejection is a response VALUE: it ends the handler only when it is handed back (`respond (responseLBS 401 ..)`, `return (..)`).
// Built and dropped, it rejects nothing. Servant's throwError, Yesod's permissionDenied/notAuthenticated and Scotty's raiseStatus end the
// handler by themselves.
function stopsHandler(c, allCalls) {
  if (c.callee !== 'Network.Wai.responseLBS') return true;
  return allCalls.some((p) => p !== c && (p.callee === 'return' || p.callee === 'pure' || (p.hs && p.hs.status === 'param') || p.callee === 'respond')
    && (p.args || []).some((a) => [...walkIr(a)].some((x) => x.kind === 'call' && x.args === c.args)));
}

function isRejection(c) {
  const name = c.callee;
  const argNames = (c.args || []).flatMap((a) => (a && a.kind === 'ident' ? [a.name] : []));
  if ((name === 'Web.Scotty.status' || name === 'Web.Scotty.Trans.status') && argNames.some((n) => /(?:status40[13]|unauthorized401|forbidden403)$/.test(n))) return true;
  if (/^Web\.Scotty(?:\.Trans)?\.raiseStatus$/.test(name) && argNames.some((n) => /(?:status40[13]|unauthorized401|forbidden403)$/.test(n))) return true;   // halts by itself
  if (name === 'Network.Wai.responseLBS' && argNames.some((n) => /(?:status40[13]|unauthorized401|forbidden403)$/.test(n))) return true;
  // `throwError err401 { errBody = .. }` is a record update: the status constructor is inside it
  if (/^(?:Servant|Servant\.Server|Control\.Monad\.Except)\.throwError$/.test(name) && (c.args || []).some((a) => a && [...walkIr(a)].some((x) => (x.kind === 'ident' && /err40[13]$/.test(x.name || '')) || (x.kind === 'call' && /err40[13]$/.test(x.callee || ''))))) return true;
  if (/^Yesod(?:\.Core)?\.(?:permissionDenied|notAuthenticated)$/.test(name)) return true;
  return false;
}

// Scotty's `status` only sets the response code: the handler keeps running unless something halts it.
const SCOTTY_STATUS = /^Web\.Scotty(?:\.Trans)?\.status$/;
const SCOTTY_HALT = /^Web\.Scotty(?:\.Trans)?\.(?:finish|raise|raiseStatus|redirect)$/;
/**
 * Source lines of every Scotty halting point in one function IR. `finish` is usually a bare operand (`status status401 >> finish`,
 * `when bad finish`), which the IR records as an identifier rather than a call, and an identifier has no line of its own: it inherits the
 * enclosing node's line. So both calls and identifiers are collected, by line.
 */
function haltLinesOf(fn) {
  const lines = [];
  for (const n of Object.values(fn.cfg.nodes)) for (const root of exprsOfNode(n)) for (const e of walkIr(root)) {
    const nm = e.kind === 'call' ? e.callee : e.kind === 'ident' ? e.name : null;
    if (nm && SCOTTY_HALT.test(nm)) lines.push(Number.isFinite(e.line) ? e.line : n.line);
  }
  return lines;
}

function guardSummary(ctx, fn, depth = 0, seen = new Set()) {
  if (!fn) return { auth: false, kinds: [], role: false, owner: false, csrf: false };
  if (ctx.guardMemo.has(fn.qid)) return ctx.guardMemo.get(fn.qid);
  if (seen.has(fn.qid) || depth > 3) return { auth: false, kinds: [], role: false, owner: false, csrf: false };
  seen.add(fn.qid);
  const kinds = new Set();
  let reads = false, rejects = false, statusRejects = [], role = false, owner = false, csrf = false, primitive = false;
  const credReads = credentialReadsOf(fn);
  for (const c of callsOf(fn)) {
    const k = credReads.get(c) || null;
    if (k) { kinds.add(k); reads = true; if (GUARD_PRIMITIVES.has(c.callee)) primitive = true; }
    if (isRejection(c)) { if (SCOTTY_STATUS.test(c.callee)) statusRejects.push(c.line); else rejects = true; }
    if (ROLE_CALL.test(c.callee || '')) role = true;
    if (OWNER_CALL.test(c.callee || '')) owner = true;
    if (CSRF_CALL.test(c.callee || '')) csrf = true;
    if (c.hs && c.hs.status === 'resolved' && c.hs.target && !c.hs.inlined) {
      const sub = guardSummary(ctx, ctx.fnByQid.get(c.hs.target), depth + 1, seen);
      if (sub.auth) { reads = true; rejects = true; sub.kinds.forEach((x) => kinds.add(x)); }
      if (sub.role) role = true; if (sub.owner) owner = true; if (sub.csrf) csrf = true;
    }
  }
  if (!rejects && nullaryRejectionsOf(fn).length) rejects = true;
  // A Scotty `status 40x` is a rejection only if the function also halts the handler (finish, raise, raiseStatus, redirect). Position is not
  // judged here: a bare `finish` operand carries its enclosing node's line (often the function head), so a line comparison would reject
  // the ordinary `Nothing -> status status401 >> finish`. The inline-guard path, which can order against the first sensitive call, does.
  if (!rejects && statusRejects.length && haltLinesOf(fn).length) rejects = true;
  // literal comparisons against an admin role count as a role check
  for (const n of Object.values(fn.cfg.nodes)) for (const e of exprsOfNode(n)) for (const x of walkIr(e)) {
    if (x.kind === 'binary' && (x.op === '==' || x.op === '===' || x.op === '!=')) {
      const sides = [x.left, x.right];
      if (sides.some((s) => s && s.kind === 'literal' && typeof s.value === 'string' && /^(?:admin|administrator|superuser|root)$/i.test(s.value))) role = true;
      if (sides.some((s) => s && s.kind === 'literal' && /^(?:Admin|SuperUser|Administrator)$/.test(String(s.value)) && s.hs && s.hs.con)) role = true;
    }
  }
  const out = { auth: primitive || (reads && rejects), kinds: [...kinds], role, owner, csrf };
  ctx.guardMemo.set(fn.qid, out);
  return out;
}

function exprsOfNode(n) { return [n.source, n.value, n.cond, ...(n.kind === 'call' ? [{ kind: 'call', callee: n.callee, args: n.args || [], hs: n.hs }] : [])].filter(Boolean); }
function kidsIr(e) {
  const out = [];
  for (const k of ['left', 'right', 'object', 'value']) if (e[k] && typeof e[k] === 'object') out.push(e[k]);
  for (const k of ['args', 'elements', 'branches', 'parts']) if (Array.isArray(e[k])) out.push(...e[k]);
  if (Array.isArray(e.props)) for (const p of e.props) if (p && p.value) out.push(p.value);
  if (e.hs && e.hs.inner && typeof e.hs.inner === 'object') out.push(e.hs.inner);   // `oid :: Int`: a number to the taint engine, still the id it names here
  return out;
}
function* walkIr(e, depth = 0) { if (!e || typeof e !== 'object' || depth > 80) return; yield e; for (const c of kidsIr(e)) yield* walkIr(c, depth + 1); }
const identsIr = (e) => { const out = new Set(); for (const x of walkIr(e)) { if (x.kind === 'ident' && x.name) out.add(x.name); if (x.kind === 'member' && x.object) { for (const y of walkIr(x.object)) if (y.kind === 'ident') out.add(y.name); } } return out; };

// A write to a mutable cell the function did not create (an `IORef`, `TVar` or `MVar` handed in from the application's closure, `app ref = serve ..
// (settingsHandler ref)`) changes state every later request sees: the service's settings, a cache, a counter. A cell made in the function itself
// (`ref <- newIORef ..`) is request-local and is not.
const CELL_WRITE = /^(?:Data\.IORef\.(?:writeIORef|modifyIORef|modifyIORef'|atomicModifyIORef|atomicModifyIORef'|atomicWriteIORef)|Control\.Concurrent\.STM(?:\.TVar)?\.(?:writeTVar|modifyTVar|modifyTVar'|stateTVar|swapTVar)|Control\.Concurrent\.MVar\.(?:putMVar|modifyMVar_|modifyMVar|swapMVar)|Control\.Concurrent\.(?:putMVar|modifyMVar_|modifyMVar|swapMVar))$/;
const CELL_NEW = /(?:^|\.)(?:newIORef|newTVar|newTVarIO|newMVar|newEmptyMVar)$/;
function writesSharedCell(fn, c) {
  if (!CELL_WRITE.test(c.callee || '')) return false;
  const cell = (c.args || [])[0];
  if (!cell || cell.kind !== 'ident') return true;
  for (const n of Object.values(fn.cfg.nodes)) if (n.kind === 'assign' && n.target === cell.name && n.source && n.source.kind === 'call' && CELL_NEW.test(n.source.callee || '')) return false;
  return true;
}

function isSensitiveCall(ctx, c, fn = null) {
  if (SENSITIVE_PREFIX.some((p) => c.callee.startsWith(p))) return true;
  const bare = c.callee.split('.').pop();
  if (PERSIST_FNS.has(bare) && !/^(?:Prelude|Data|Web)\./.test(c.callee)) return true;
  if (fn && writesSharedCell(fn, c)) return true;
  if (c.hs && c.hs.status === 'resolved' && c.hs.target) {
    const sub = ctx.fnByQid.get(c.hs.target);
    if (sub && callsOf(sub).some((x) => SENSITIVE_PREFIX.some((p) => (x.callee || '').startsWith(p)) || writesSharedCell(sub, x))) return true;
  }
  return false;
}

// ── handler summary ─────────────────────────────────────────────────────────
// Ordered call list (program order) + principal / id / ownership facts for one handler function IR.
function handlerFacts(ctx, fn, opts = {}) {
  const ordered = [];
  const nodes = Object.entries(fn.cfg.nodes).map(([id, n]) => ({ id, ...n })).sort((a, b) => Number(a.id.slice(1)) - Number(b.id.slice(1)));
  const assigns = [];
  const conds = [];
  for (const n of nodes) {
    if (n.kind === 'assign' && n.source) assigns.push(n);
    if (n.kind === 'if' && n.cond) conds.push(n.cond);
    for (const root of exprsOfNode(n)) for (const e of walkIr(root)) {
      if (e.kind === 'call' && typeof e.callee === 'string') ordered.push({ call: e, line: e.line || n.line, node: n });
      // `when (owner /= principal) notFound`, `unless (owner == principal) (permissionDenied ..)`: the condition is the first argument of the call
      if (e.kind === 'call' && /(?:^|\.)(?:when|unless)$/.test(e.callee || '') && e.args && e.args[0]) conds.push(e.args[0]);
      if (e.kind === 'union' && e.hs && e.hs.branchConds) for (const bc of e.hs.branchConds) conds.push(bc.cond);
    }
  }
  // Program order is SOURCE order. A wrapper guard (`guarded $ do ...`) encloses the statements it protects, but the lowering emits
  // those statements as earlier control-flow nodes than the call that contains them, so node order would make the guard look late.
  ordered.sort((a, b) => (Number.isFinite(a.line) && Number.isFinite(b.line) ? a.line - b.line : 0));
  const isGuardCall = (c) => {
    if (GUARD_PRIMITIVES.has(c.callee)) return true;
    if (c.hs && c.hs.status === 'resolved' && c.hs.target) return guardSummary(ctx, ctx.fnByQid.get(c.hs.target)).auth;
    return false;
  };
  const isSensitive = (c) => isSensitiveCall(ctx, c, fn);
  const guardIdx = ordered.findIndex((o) => isGuardCall(o.call));
  const sensIdx = ordered.findIndex((o) => isSensitive(o.call));
  // An INLINE guard: the handler itself reads a credential and, before any sensitive operation, rejects. Scotty's `status` only sets the
  // code and the handler keeps running, so there a halting call (`finish`, `raise`, ...) must follow, still before the sensitive step;
  // a WAI response, a Servant throwError or a Yesod permissionDenied ends the handler by itself.
  // `finish` is usually a bare operand (`status status401 >> finish`, `when bad finish`), which the IR records as an identifier
  // rather than a call, so halting points are collected from both, by source line.
  const haltLines = haltLinesOf(fn);
  const sensLine = sensIdx >= 0 ? ordered[sensIdx].line : Infinity;
  const haltsAfter = (line) => haltLines.some((h) => Number.isFinite(h) && h >= line && h < sensLine);
  // The complete call list (not the node walk, which does not descend into case alternatives), ordered by source line.
  const allCalls = [...callsOf(fn), ...nullaryRejectionsOf(fn)].filter((c) => typeof c.callee === 'string' && Number.isFinite(c.line)).sort((x, y) => x.line - y.line);
  const credReads = credentialReadsOf(fn);
  // Credential reads in source order: calls that read one, and handler parameters bound to a credential header (Servant `Header "Authorization"`),
  // whose "read" is their first use in the body.
  const reads = [];
  for (const c of allCalls) if (credReads.has(c)) reads.push({ line: c.line, kind: credReads.get(c), callee: c.callee, call: c });
  for (const cp of opts.credentialParams || []) {
    let first = null;
    for (const n of nodes) for (const root of exprsOfNode(n)) for (const e of walkIr(root)) if (e.kind === 'ident' && e.name === cp.name && Number.isFinite(n.line) && (first === null || n.line < first)) first = n.line;
    if (first !== null) reads.push({ line: first, kind: cp.kind, callee: `param:${cp.name}`, call: null });
  }
  reads.sort((x, y) => x.line - y.line);
  let inlineIdx = -1, inlineKind = null, inlineLine = null, inlineCallee = null, inlineRejectCallee = null;
  for (let i = 0; i < reads.length && inlineIdx < 0; i++) {
    const rd = reads[i];
    if (!(rd.line <= sensLine)) break;
    // (a) a rejection at or after the read and before the first sensitive operation, by line. Scotty's `status` only sets the code, so there a
    // halting call must follow too.
    for (let j = 0; j < allCalls.length && allCalls[j].line < sensLine; j++) {
      const r = allCalls[j];
      if (r === rd.call || r.line < rd.line || !isRejection(r) || !stopsHandler(r, allCalls)) continue;
      if (SCOTTY_STATUS.test(r.callee) && !haltsAfter(rd.line)) continue;   // an identifier carries its enclosing node's line, so position is judged from the credential read
      inlineIdx = j; inlineKind = rd.kind; inlineLine = r.line; inlineCallee = rd.callee; inlineRejectCallee = r.callee; break;
    }
    if (inlineIdx >= 0) break;
    // (b) a rejection that ends the handler by itself (WAI response handed back, throwError, permissionDenied, raiseStatus). A call in tail position
    // (the last statement, a case alternative) reports the enclosing line, not its own, so its line cannot be ordered against the sensitive
    // operation; the ordering that CAN be trusted is the credential read against the first sensitive operation, tested above.
    const hard = allCalls.findIndex((r) => r !== rd.call && isRejection(r) && !SCOTTY_STATUS.test(r.callee) && stopsHandler(r, allCalls));
    if (hard >= 0) { inlineIdx = hard; inlineKind = rd.kind; inlineLine = allCalls[hard].line; inlineCallee = rd.callee; inlineRejectCallee = allCalls[hard].callee; break; }
  }
  // A credential read and a rejection that ends the handler exist, but the rejection is not before the first sensitive operation BY LINE (a `case`
  // lists the success branch first and the rejecting branch last). Their order is then a question about control flow, answered from the syntax tree.
  const inlineCandidate = reads.length > 0 && allCalls.some((r) => isRejection(r) && stopsHandler(r, allCalls));
  const principals = new Set();
  for (const a of assigns) if (a.source.kind === 'call' && isGuardCall(a.source)) principals.add(a.target);
  // ids read from the request
  const idVars = new Set();
  const SCOTTY_PARAM = /^Web\.Scotty(?:\.Trans)?\.(?:param|captureParam|queryParam|pathParam)$/;
  // `docId <- param "id" :: ActionM Int` lowers to a source temporary (`$src0 <- param "id"`) and a number whose `hs.inner` names that temporary
  const paramReads = new Map();
  for (const a of assigns) if (a.source.kind === 'call' && SCOTTY_PARAM.test(a.source.callee)) paramReads.set(a.target, a.source);
  for (const a of assigns) {
    let s = a.source.kind === 'literal' && a.source.hs && a.source.hs.inner ? a.source.hs.inner : a.source;
    if (s.kind === 'ident' && paramReads.has(s.name)) s = paramReads.get(s.name);
    if (s.kind === 'call' && SCOTTY_PARAM.test(s.callee)) {
      const nm = headerArg(s);
      if (nm && /id$/i.test(nm)) idVars.add(a.target);
    }
  }
  return { ordered, guardIdx, inlineIdx, inlineCandidate, inlineKind, inlineLine, inlineCallee, inlineRejectCallee, sensIdx, principals, idVars, conds, assigns, isGuardCall, isSensitive, fn };
}

function hasOwnership(ctx, facts) {
  const { principals, idVars } = facts;
  const mentionsPrincipal = (e) => { for (const n of identsIr(e)) if (principals.has(n)) return true; return false; };
  // 1. a comparison involving the principal
  for (const c of facts.conds) for (const x of walkIr(c)) {
    if (x.kind === 'binary' && ['==', '===', '!=', '/='].includes(x.op) && (mentionsPrincipal(x.left) || mentionsPrincipal(x.right))) return { kind: 'principal-comparison' };
    if (x.kind === 'call' && /(?:^|\.)(?:elem|notElem)$/.test(x.callee || '') && (x.args || []).some(mentionsPrincipal)) return { kind: 'principal-membership' };
  }
  for (const o of facts.ordered) {
    if (OWNER_CALL.test(o.call.callee || '')) return { kind: 'owner-check-call' };
    // 2. a lookup scoped by BOTH the id and the principal
    if (facts.isSensitive(o.call) && (o.call.args || []).some(mentionsPrincipal) && (o.call.args || []).some((a) => [...identsIr(a)].some((n) => idVars.has(n)))) return { kind: 'principal-scoped-query' };
  }
  // 3. a project function receiving both
  for (const o of facts.ordered) if (o.call.hs && o.call.hs.status === 'resolved' && (o.call.args || []).some(mentionsPrincipal) && (o.call.args || []).some((a) => [...identsIr(a)].some((n) => idVars.has(n)))) return { kind: 'principal-scoped-helper', callee: o.call.callee };
  return null;
}

// Owner evidence for the lookups of one handler (see OWNER_COL / OWNER_FIELD). Returns the first piece found, or null.
function ownerEvidence(ctx, fn, facts, lookups) {
  // 1. a statement literal handed to a lookup names an owner column outside its WHERE clause
  for (const o of lookups) {
    for (const a of o.call.args || []) for (const x of walkIr(a)) {
      if (x.kind !== 'literal' || typeof x.value !== 'string' || !SQL_VERB.test(x.value)) continue;
      const [head, ...tail] = x.value.split(/\bwhere\b/i);
      const col = OWNER_COL.exec(head);
      if (col && !OWNER_COL.test(tail.join(' '))) return { kind: 'owner-column-not-in-where', column: col[0], statement: x.value.slice(0, 120), line: o.line };
    }
  }
  // 2. a record declared in the project has an owner field, and the handler never reads it
  const recTypes = ctx.project && typeof ctx.project.recordTypes === 'function' ? ctx.project.recordTypes() : null;
  if (!recTypes || !recTypes.size) return null;
  const mentioned = new Set();
  for (const n of Object.values(fn.cfg.nodes)) for (const root of exprsOfNode(n)) for (const e of walkIr(root)) {
    if (e.kind === 'ident' && e.name) mentioned.add(e.name.replace(/^.*\./, ''));
    if (e.kind === 'call' && typeof e.callee === 'string') mentioned.add(e.callee.replace(/^.*\./, ''));
    if (e.kind === 'member' && e.prop) mentioned.add(String(e.prop));
  }
  for (const c of facts.conds) for (const e of walkIr(c)) { if (e.kind === 'ident' && e.name) mentioned.add(e.name.replace(/^.*\./, '')); if (e.kind === 'call' && typeof e.callee === 'string') mentioned.add(e.callee.replace(/^.*\./, '')); }
  for (const [type, fields] of recTypes) {
    const list = (Array.isArray(fields) ? fields : [...(fields || [])]).map((f) => (typeof f === 'string' ? f : f && f.name)).filter(Boolean);
    const ownerField = list.find((f) => OWNER_FIELD.test(String(f).replace(/([a-z0-9])([A-Z])/g, '$1_$2')));
    // the record must be the object the handler works with: it reads another of its fields (`invTotal inv`), or builds it. A record declared in the
    // module that the handler never touches says nothing about what the lookup selected (a `Post` type beside a download handler).
    const inPlay = list.some((f) => f !== ownerField && mentioned.has(f)) || mentioned.has(type);
    if (ownerField && inPlay && !mentioned.has(ownerField)) return { kind: 'owner-field-unread', type, field: ownerField, line: lookups[0] ? lookups[0].line : fn.line };
  }
  return null;
}

// The first call of a handler that is neither a sensitive operation nor response plumbing: a project function, a parameter called as a function, a
// console write. Its presence means the handler does something the engine cannot see into.
function effectfulCall(facts) {
  const o = facts.ordered.find((x) => !facts.isSensitive(x.call) && !RESPONSE_ONLY.test(x.call.callee || '') && !/^(?:>>=|>>|<\$>|<\*>|\$|\.|fmap|pure|return)$/.test(x.call.callee || ''));
  if (o) return { callee: o.call.callee, line: o.line };
  // `liftIO reindexAll`: the lifted ACTION is a name from a module the analysis cannot see (not a parameter, not a local binding, not a
  // library name): the handler runs something, and what it is cannot be seen
  const locals = new Set([...(facts.fn && facts.fn.params) || [], ...(facts.assigns || []).map((a) => a.target)]);
  for (const x of facts.ordered) {
    if (!/(?:^|\.)(?:liftIO|lift)$/.test(x.call.callee || '') || !x.call.args || !x.call.args[0] || x.call.args[0].kind !== 'ident') continue;
    const nm = String(x.call.args[0].name || '');
    if (!nm || locals.has(nm) || /^(?:Prelude|Data|Control|System|GHC|Text|Network|Web|Servant|Yesod)\./.test(nm) || (x.call.args[0].hs && x.call.args[0].hs.functionRef)) continue;
    return { callee: nm, line: x.line };
  }
  return null;
}

// ── structural order of an inline guard (WAI, Servant, Yesod) ──────────────────
// For these frameworks the IR reports a call in tail position (the last statement, a case alternative) at the ENCLOSING line, so a line
// number cannot say whether the rejection runs before the first sensitive operation. The handler's own syntax tree can: this walks it in
// evaluation order (statements of a do block in sequence, a scrutinee or condition before its branches, `when`/`unless`/`if`/`case` as forks)
// and proves, per sensitive operation, whether a rejection that follows a credential read has already been passed on every path to it.
//
//   * A branch is REJECTING when every path through it ends in a rejection reached after a credential read. The sibling branches of a rejecting
//     branch, and everything after the conditional, are GUARDED. This is a statement about control flow only: it does not judge that the
//     condition really examines the credential (the same laxity the line-based check had).
//   * `throwError`, `permissionDenied` and `notAuthenticated` stop the handler wherever they appear. A WAI `respond`/`return` of a 401 stops it only in
//     TAIL position (the value the handler hands back); a mid-block `respond` is followed by the next statement, so it is not a rejection.
//   * Anything not understood (a rejection mixed with a sensitive operation inside one opaque expression, a body that is not available as
//     source, a sensitive call the walk did not find) makes the order UNKNOWN, and unknown is reported as late, never as authenticated.
// Leaf expressions are classified by lowering them alone and reusing the classifiers above (credentialReadsOf, isRejection, stopsHandler,
// isSensitiveCall), so this adds ordering and no second definition of what a credential, a rejection or a sensitive call is.
const HARD_REJECT_HEAD = /^(?:throwError|permissionDenied|notAuthenticated|raiseStatus)$/;
const SOFT_REJECT_HEAD = /^(?:respond|return|pure)$/;

function rhsBranches(rhs) {
  if (!rhs) return [];
  if (Array.isArray(rhs.guards) && rhs.guards.length) return rhs.guards.map((g) => ({ quals: g.quals || [], body: g.body }));
  return [{ quals: [], body: rhs.body }];
}

function handlerSource(ctx, fn) {
  const reg = ctx.handlerAst.get(fn);
  if (reg) return reg;
  const mod = ctx.modOf(fn.file);
  const fun = mod && mod.groups.funs.find((f) => `${mod.name}.${f.name}` === fn.name);
  return fun ? { mod, rhss: fun.clauses.map((c) => c.rhs) } : null;
}

function inlineOrder(ctx, fn, facts, opts) {
  const src = handlerSource(ctx, fn);
  if (!src) return { verdict: 'unknown', reason: 'the handler body is not available as source structure' };
  const credNames = new Set((opts.credentialParams || []).map((c) => c.name));
  const irSens = callsOf(fn).filter((c) => typeof c.callee === 'string' && isSensitiveCall(ctx, c, fn)).length;
  const T = { astSens: 0, failed: false, unordered: false };
  const memo = new Map();
  const localSens = new Map();    // a name bound by let/where to an expression that performs a sensitive operation -> how many
  let seq = 0;
  const mentions = (e, names) => { for (const x of walkAst(e)) if (x.t === 'var' && !x.qual && names.has(x.name)) return x.name; return null; };
  const classify = (e) => {
    if (memo.has(e)) return memo.get(e);
    let out = { reads: false, rej: false, sensN: 0, stat: false, halt: false };
    try {
      const f2 = lowerHandlerExpr(ctx.project, src.mod, e, `order${seq++}`, Number.isFinite(e.line) ? e.line : 1);
      const calls = [...callsOf(f2), ...nullaryRejectionsOf(f2)].filter((c) => typeof c.callee === 'string');
      out = {
        // an argument-less credential read (`maybeAuthId`, `lookupBearerAuth`) is an identifier, not a call, when it is lowered on its own
        reads: credentialReadsOf(f2).size > 0 || Object.values(f2.cfg.nodes).some((n) => exprsOfNode(n).some((r) => [...walkIr(r)].some((x) => x.kind === 'ident' && typeof x.name === 'string' && !!credentialKind({ callee: x.name, args: [] })))),
        rej: calls.some((c) => isRejection(c) && !SCOTTY_STATUS.test(c.callee) && stopsHandler(c, calls)),
        sensN: callsOf(f2).filter((c) => typeof c.callee === 'string' && isSensitiveCall(ctx, c, f2)).length,
        // Scotty: `status 40x` only sets the code; a halting call (`finish`, `raise`, `redirect`) ends the handler. Both are tracked so the PAIR counts
        // as a rejection wherever the two sit in sequence (`status status401 >> finish`), in either order of statements within one branch.
        stat: calls.some((c) => SCOTTY_STATUS.test(c.callee) && isRejection(c)),
        halt: haltLinesOf(f2).length > 0,
      };
    } catch { T.failed = true; }
    // A lambda inside the expression is lifted out by the lowering, so the calls in its body are not among the expression's own: classify
    // each lambda body on its own and fold it in (over-counting is the safe direction here).
    memo.set(e, out);
    for (const x of walkAst(e)) {
      const bodies = x.t === 'lam' ? [x.body] : x.t === 'lamcase' ? (x.alts || []).flatMap((a) => rhsBranches(a.rhs).map((b) => b.body)) : [];
      for (const b of bodies) { const sub = classify(b); out = { reads: out.reads || sub.reads, rej: out.rej || sub.rej, sensN: out.sensN + sub.sensN, stat: out.stat || sub.stat, halt: out.halt || sub.halt }; }
    }
    T.astSens += out.sensN;
    memo.set(e, out);
    return out;
  };
  const newAcc = () => ({ sens: [], guards: 0 });
  const localMentions = (e) => { const out = []; for (const x of walkAst(e)) if (x.t === 'var' && !x.qual && localSens.has(x.name)) out.push(x.name); return out; };

  const atom = (e, st, tail, acc) => {
    const c = classify(e);
    let s = st;
    if (c.reads || (credNames.size && mentions(e, credNames))) s = { ...s, read: true, readMay: true };
    let n = c.sensN;
    for (const nm of localMentions(e)) n += localSens.get(nm);
    for (let i = 0; i < n; i++) acc.sens.push({ guarded: s.guarded, readMay: s.readMay });
    const sp = spine(e);
    const hn = sp && sp.head ? sp.head.name : null;
    if (c.stat) s = { ...s, statusRej: true };
    // a Scotty halting call after a rejecting status on this path, once a credential has been read
    if (c.halt && n === 0 && s.statusRej && s.read) { acc.guards++; return { st: s, term: true }; }
    if (c.rej && n === 0 && hn && (HARD_REJECT_HEAD.test(hn) || (tail && SOFT_REJECT_HEAD.test(hn))) && s.read) { acc.guards++; return { st: s, term: true }; }
    if (c.rej && n > 0) T.unordered = true;
    return { st: s, term: false };
  };
  // Run alternative branches. A branch that always rejects (after a read) guards its siblings and everything after the fork.
  const fork = (st, kids, acc) => {
    const rejecting = kids.map((k) => k(st, newAcc()).term);
    const base = rejecting.some(Boolean) ? { ...st, guarded: true } : st;
    const outs = kids.map((k, i) => k(rejecting[i] ? st : base, acc));
    const live = outs.filter((o) => !o.term);
    if (!live.length) return { st, term: true };
    return { st: { read: live.every((o) => o.st.read), readMay: st.readMay || live.some((o) => o.st.readMay), guarded: live.every((o) => o.st.guarded) }, term: false };
  };
  const letDecls = (decls, st) => {
    let s = st;
    for (const d of decls || []) {
      const rhs = d && d.t === 'clause' ? d.clause && d.clause.rhs : d && d.t === 'patbind' ? d.rhs : null;
      if (!rhs) continue;
      for (const b of rhsBranches(rhs)) {
        const c = classify(b.body);
        if (c.reads || (credNames.size && mentions(b.body, credNames))) s = { ...s, read: true, readMay: true };
        if (c.sensN && d.t === 'clause' && d.name) localSens.set(d.name, (localSens.get(d.name) || 0) + c.sensN);
      }
    }
    return s;
  };
  const walkBranch = (b, st, tail, acc) => {
    let s = st;
    for (const q of b.quals || []) {
      if (q.t === 'qlet') { s = letDecls(q.decls, s); continue; }
      const r = walk(q.e, s, false, acc);
      if (r.term) return r;
      s = r.st;
    }
    return walk(b.body, s, tail, acc);
  };
  const altKids = (alts, tail) => (alts || []).flatMap((alt) => rhsBranches(alt.rhs).map((b) => (s, a) => walkBranch(b, s, tail, a)));
  const walkStmts = (stmts, st, tail, acc) => {
    let s = st;
    for (let i = 0; i < stmts.length; i++) {
      const stmt = stmts[i];
      const t = tail && i === stmts.length - 1;
      let r;
      if (stmt.t === 'sexpr') r = walk(stmt.e, s, t, acc);
      else if (stmt.t === 'sbind') r = walk(stmt.e, s, false, acc);
      else if (stmt.t === 'slet') r = { st: letDecls(stmt.decls, s), term: false };
      else { T.unordered = true; r = { st: s, term: false }; }
      if (r.term) return r;
      s = r.st;
    }
    return { st: s, term: false };
  };
  const walk = (e0, st, tail, acc) => {
    const e = unparen(e0);
    if (!e) return { st, term: false };
    switch (e.t) {
      case 'do': return walkStmts(e.stmts || [], st, tail, acc);
      case 'case': { const r = walk(e.scrut, st, false, acc); return r.term ? r : fork(r.st, altKids(e.alts, tail), acc); }
      case 'lamcase': return fork(st, altKids(e.alts, tail), acc);
      case 'if': { const r = walk(e.c, st, false, acc); return r.term ? r : fork(r.st, [(s, a) => walk(e.a, s, tail, a), (s, a) => walk(e.b, s, tail, a)], acc); }
      case 'multiif': return fork(st, (e.guards || []).map((g) => (s, a) => walkBranch({ quals: g.quals || [], body: g.body }, s, tail, a)), acc);
      case 'lam': return walk(e.body, st, tail, acc);
      case 'let': return walk(e.body, letDecls(e.decls, st), tail, acc);
      default: break;
    }
    if (e.t === 'app' || (e.t === 'op' && e.op === '$')) {
      const sp = spine(e);
      if (sp && sp.head && /^(?:when|unless)$/.test(sp.head.name) && sp.args.length >= 2) {
        const r = walk(sp.args[0], st, false, acc);
        return r.term ? r : fork(r.st, [(s, a) => walk(sp.args[1], s, false, a), (s) => ({ st: s, term: false })], acc);
      }
    }
    if (e.t === 'op' && (e.op === '>>' || e.op === '*>' || e.op === '>>=')) {
      const l = walk(e.l, st, false, acc);
      return l.term ? l : walk(e.r, l.st, tail, acc);
    }
    if (e.t === 'op' && e.op === '=<<') {
      const r = walk(e.r, st, false, acc);
      return r.term ? r : walk(e.l, r.st, tail, acc);
    }
    return atom(e, st, tail, acc);
  };

  const acc = newAcc();
  let s0 = { read: false, readMay: false, guarded: false };
  for (const rhs of src.rhss) s0 = letDecls(rhs.where || [], s0);
  fork(s0, src.rhss.flatMap(rhsBranches).map((b) => (s, a) => walkBranch(b, s, true, a)), acc);
  if (T.failed) return { verdict: 'unknown', reason: 'part of the handler could not be analysed' };
  if (T.unordered) return { verdict: 'unknown', reason: 'a rejection and a sensitive operation sit in one expression whose order is not modelled' };
  if (T.astSens < irSens) return { verdict: 'unknown', reason: 'a sensitive operation was not found in the handler source structure' };
  if (acc.sens.length === 0 && irSens === 0) return { verdict: 'before', reason: 'no sensitive operation to order' };
  const unguarded = acc.sens.filter((x) => !x.guarded);
  if (!unguarded.length && acc.guards > 0) return { verdict: 'before' };
  if (unguarded.length && unguarded.every((x) => x.readMay)) return { verdict: 'after', reason: 'a sensitive operation runs after the credential read and before any rejection' };
  return { verdict: 'unknown', reason: 'the order of the rejection and the sensitive operations could not be established' };
}

// ── route record ─────────────────────────────────────────────────────────────
function newRoute(r) { return { auth: { status: 'unknown', kind: null, evidence: [] }, role: { status: 'none', evidence: [] }, params: [], uploads: false, limits: [], ...r }; }

function analyzeRoute(ctx, route, handlerFn, opts) {
  const R = route;
  if (!handlerFn) { R.handler = R.handler || { kind: 'unknown' }; R.auth = { status: 'unknown', kind: null, evidence: [], reason: 'handler not resolved' }; return; }
  const facts = handlerFacts(ctx, handlerFn, opts);
  for (const v of opts.principalVars || []) facts.principals.add(v);
  // a value bound FROM the principal or an id by a pattern or a plain rebinding (`(Authenticated caller)` binds `caller` from the Auth parameter,
  // `iid` from the capture parameter) is that principal or id too; a call's result is not (a row looked up by an id is not the id)
  const rootIdent = (e) => (e && e.kind === 'ident') ? e.name : (e && e.kind === 'member') ? rootIdent(e.object) : null;
  for (let round = 0; round < 4; round++) {
    let grew = false;
    for (const a of facts.assigns || []) {
      if (!a || !a.target || !a.source) continue;
      const root = rootIdent(a.source);
      if (!root) continue;
      if (facts.principals.has(root) && !facts.principals.has(a.target)) { facts.principals.add(a.target); grew = true; }
      if (facts.idVars.has(root) && !facts.idVars.has(a.target)) { facts.idVars.add(a.target); grew = true; }
    }
    if (!grew) break;
  }
  for (const v of opts.idVars || []) facts.idVars.add(v);
  const gs = guardSummary(ctx, handlerFn);
  R.facts = facts;
  R.credentialKinds = new Set(gs.kinds);
  // global (middleware / isAuthorized / type) protection first
  if (opts.globalAuth) { R.auth = { status: 'authenticated', kind: opts.globalAuth.kind, evidence: [{ ...opts.globalAuth, credential: opts.globalAuth.kind, kind: 'global-guard' }] }; R.credentialKinds.add(opts.globalAuth.kind); }
  else if (opts.typeAuth) { R.auth = { status: 'authenticated', kind: opts.typeAuth.kind, evidence: [{ ...opts.typeAuth, credential: opts.typeAuth.kind, kind: 'type-combinator' }] }; R.credentialKinds.add(opts.typeAuth.kind); }
  else if (facts.guardIdx >= 0) {
    if (facts.sensIdx >= 0 && facts.guardIdx > facts.sensIdx) {
      R.auth = { status: 'late', kind: null, evidence: [{ kind: 'late-guard', callee: facts.ordered[facts.guardIdx].call.callee, line: facts.ordered[facts.guardIdx].line }] };
    } else {
      const g = facts.ordered[facts.guardIdx].call;
      const sub = g.hs && g.hs.target ? guardSummary(ctx, ctx.fnByQid.get(g.hs.target)) : { kinds: g.callee.includes('requireAuth') ? ['session'] : [] };
      R.auth = { status: 'authenticated', kind: (sub.kinds && sub.kinds[0]) || null, evidence: [{ kind: 'handler-guard', callee: g.callee, line: facts.ordered[facts.guardIdx].line }] };
      (sub.kinds || []).forEach((k) => R.credentialKinds.add(k));
    }
  } else if (facts.inlineIdx >= 0) {
    // Scotty reports its halting points reliably. For WAI, Servant and Yesod the candidate (a credential read and a rejection that ends the
    // handler) is only credited once the STRUCTURE of the handler proves the rejection precedes every sensitive operation.
    const ord = R.framework === 'scotty' ? { verdict: 'before' } : inlineOrder(ctx, handlerFn, facts, opts);
    if (ord.verdict === 'before') R.auth = { status: 'authenticated', kind: facts.inlineKind, evidence: [{ kind: 'inline-guard', callee: facts.inlineCallee, line: facts.inlineLine }] };
    else R.auth = { status: 'late', kind: null, evidence: [{ kind: 'late-guard', callee: facts.inlineRejectCallee || facts.inlineCallee, line: facts.inlineLine, order: ord.verdict, reason: ord.reason }] };
  } else if (facts.inlineCandidate && inlineOrder(ctx, handlerFn, facts, opts).verdict === 'before') {
    // by line the rejection looked late or absent; the handler's structure proves every sensitive operation sits on the non-rejecting side of it
    R.auth = { status: 'authenticated', kind: facts.inlineKind || 'token', evidence: [{ kind: 'inline-guard', callee: 'structure', line: R.line }] };
  } else R.auth = { status: 'none', kind: null, evidence: [] };
  // role
  const roleCall = facts.ordered.find((o) => ROLE_CALL.test(o.call.callee || ''));
  const anyRole = gs.role || !!roleCall || (opts.globalRole === true) || (opts.typeRole === true);
  if (anyRole) R.role = { status: 'present', evidence: [{ kind: roleCall ? 'role-call' : 'role-guard' }] };
  // uploads
  R.uploads = facts.ordered.some((o) => /\.files$/.test(o.call.callee) || /fileUpload|FileInfo|Multipart/i.test(o.call.callee));
  // csrf evidence
  R.csrf = gs.csrf || facts.ordered.some((o) => CSRF_CALL.test(o.call.callee || ''));
  R.sensitive = facts.sensIdx >= 0;
  // ownership / BOLA inputs
  R.ownership = hasOwnership(ctx, facts);
  // a lookup's key sits in `hs.selector` (`M.lookup invoiceId m` keeps the key beside the container), so it is judged with the arguments
  const operands = (c) => [...(c.args || []), ...(c.hs && c.hs.selector ? [c.hs.selector] : [])];
  const byId = (c) => operands(c).some((a) => [...identsIr(a)].some((n) => facts.idVars.has(n)));
  R.idLookups = facts.ordered.filter((o) => facts.isSensitive(o.call) && byId(o.call));
  R.idSelections = facts.ordered.filter((o) => !facts.isSensitive(o.call) && LOOKUP_CALL.test(o.call.callee || '') && byId(o.call));
  R.ownerEvidence = R.idLookups.length || R.idSelections.length ? ownerEvidence(ctx, handlerFn, facts, [...R.idLookups, ...R.idSelections]) : null;
  R.effectful = facts.sensIdx >= 0 ? null : effectfulCall(facts);
}

// ── Scotty ─────────────────────────────────────────────────────────────────
function scottyRoutes(ctx, add) {
  const globalMw = [];
  for (const mod of ctx.modules) {
    if (!/\.hs$/i.test(mod.file)) continue;
    for (const fun of mod.groups.funs) {
      for (const clause of fun.clauses) {
        const visit = (node, inLoop) => {
          for (const n of walkAst(node)) {
            if (n.t !== 'app' && n.t !== 'op' && n.t !== 'var') continue;
            const sp = spine(n);
            if (!sp || !sp.head) continue;
            const q = ctx.qualify(mod, sp.head);
            if (!q || !/^Web\.Scotty(?:\.Trans)?\./.test(q.name)) continue;
            const fn = q.name.split('.').pop();
            if (fn === 'middleware' && sp.args[0]) { globalMw.push({ mod, expr: sp.args[0], file: mod.file, line: sp.head.line || fun.line }); continue; }
            if (!(fn in SCOTTY_METHODS)) continue;
            if (sp.args.length < 2) continue;
            const path = strLit(sp.args[0]);
            const handlerAst = sp.args[sp.args.length - 1];
            add({ framework: 'scotty', method: SCOTTY_METHODS[fn], path: path ?? '<dynamic>', dynamicPath: path === null, file: mod.file, line: sp.head.line || fun.line, mod, handlerAst, inLoop, owner: `${mod.name}.${fun.name}` });
          }
        };
        visit(clause.rhs.body, false);
        // routes registered inside a traversal are dynamic registration
        for (const n of walkAst(clause.rhs.body)) {
          const sp = n.t === 'app' || n.t === 'op' ? spine(n) : null;
          if (sp && sp.head && /^(?:forM_|mapM_|forM|mapM|traverse_|for_|forever)$/.test(sp.head.name)) {
            for (const arg of sp.args) for (const inner of walkAst(arg)) {
              const isp = inner.t === 'app' || inner.t === 'op' ? spine(inner) : null;
              if (isp && isp.head) { const q = ctx.qualify(mod, isp.head); if (q && /^Web\.Scotty(?:\.Trans)?\.(?:get|post|put|delete|patch)$/.test(q.name)) ctx.gaps.push({ kind: 'dynamic-route-registration', detail: `Scotty ${q.name.split('.').pop()} registered inside ${sp.head.name}: the route set is computed at runtime`, file: mod.file, line: isp.head.line || fun.line }); }
            }
          }
        }
      }
    }
  }
  return globalMw;
}

// A middleware expression is an auth guard if it is `basicAuth ..` or a project function summarised as one.
function middlewareGuard(ctx, mod, expr) {
  const sp = spine(expr);
  if (!sp || !sp.head) return { opaque: true };
  const q = ctx.qualify(mod, sp.head);
  if (q && GUARD_PRIMITIVES.has(q.name)) return { kind: 'basic', via: q.name };
  if (q && q.qid) {
    const fn = ctx.fnFor(q);
    const gs = guardSummary(ctx, fn);
    if (gs.auth) return { kind: gs.kinds[0] || 'token', via: q.name, role: gs.role, csrf: gs.csrf };
    return { notGuard: true, via: q.name };
  }
  return { opaque: true };
}

// ── WAI ────────────────────────────────────────────────────────────────────
// A route written as a guard equation: `app req respond | pathInfo req == ["admin", "flush"] && requestMethod req == "POST" = ..`. The
// conjuncts of a boolean guard are read for an equality of `pathInfo`/`rawPathInfo` with a list of string literals (the path) and of
// `requestMethod` with a string literal (the method); a guard naming neither is not a route.
function guardRoute(quals) {
  let segs = null; let method = null;
  const conj = (e, out) => { const u = unparen(e); if (!u) return out; if (u.t === 'op' && u.op === '&&') { conj(u.l, out); conj(u.r, out); } else out.push(u); return out; };
  const headOf = (e) => { const u = unparen(e); return u && u.t === 'app' && unparen(u.f) && unparen(u.f).t === 'var' ? unparen(u.f).name : null; };
  for (const q of quals || []) {
    if (!q || q.t !== 'qbool') continue;
    for (const c of conj(q.e, [])) {
      if (c.t !== 'op' || c.op !== '==') continue;
      for (const [a, b] of [[c.l, c.r], [c.r, c.l]]) {
        const h = headOf(a); const v = unparen(b);
        if ((h === 'pathInfo' || h === 'rawPathInfo') && v && v.t === 'list' && v.items.every((i) => unparen(i) && unparen(i).t === 'lit')) segs = v.items.map((i) => String(unparen(i).v));
        if (h === 'requestMethod' && v && v.t === 'lit') method = String(v.v).toUpperCase();
      }
    }
  }
  return segs || method ? { segs, method: method || 'ANY' } : null;
}

// the variables a router clause binds (`app req respond`): the synthetic handler of a route in its body takes them as parameters
const clauseVars = (clause) => ((clause && clause.pats) || []).map((x) => (x && x.t === 'pvar' ? x.name : null)).filter(Boolean);

function waiRoutes(ctx, add) {
  for (const mod of ctx.modules) {
    for (const fun of mod.groups.funs) {
      for (const clause of fun.clauses) {
        for (const g of (clause.rhs && clause.rhs.guards) || []) {
          const r = guardRoute(g.quals);
          if (!r || !g.body) continue;
          // a guard route in a function typed `Middleware` (`answerPings lastping app req send | pathInfo req == ["_ping"] = ..`) is an intercept the
          // middleware answers itself, not an endpoint the API declares: judged for authentication like any route, never compared with a contract
          const sigText = ((mod.sigs && mod.sigs.get(fun.name)) || {}).text || '';
          add({ framework: 'wai', method: r.method, path: r.segs ? `/${r.segs.join('/')}` : '<any>', file: mod.file, line: g.body.line || clause.line || fun.line, mod, handlerAst: g.body, owner: `${mod.name}.${fun.name}`, routerFn: `${mod.name}.${fun.name}`, guardRoute: true, routerParams: clauseVars(clause), conventional: /\bMiddleware\b/.test(sigText) || undefined });
        }
        for (const n of walkAst(clause.rhs.body)) {
          if (n.t !== 'case') continue;
          const scrutText = JSON.stringify(n.scrut);
          if (!/pathInfo|rawPathInfo|requestMethod/.test(scrutText)) continue;
          const hasMethod = /requestMethod/.test(scrutText);
          const hasPath = /pathInfo|rawPathInfo/.test(scrutText);
          const isTuple = unparen(n.scrut) && unparen(n.scrut).t === 'tuple';
          for (const alt of n.alts || []) {
            const pat = alt.pat;
            let method = 'ANY', segs = null;
            const patList = isTuple && pat.t === 'ptuple' ? pat.items : [pat];
            const mPat = hasMethod ? patList[0] : null;
            const pPat = hasPath ? (isTuple ? patList[hasMethod ? 1 : 0] : patList[0]) : null;
            if (mPat && mPat.t === 'plit') method = String(mPat.v).toUpperCase();
            else if (mPat && mPat.t === 'pwild') method = 'ANY';
            if (pPat && pPat.t === 'plist') segs = pPat.items.map((p) => (p.t === 'plit' ? String(p.v) : ':param'));
            else if (pPat && pPat.t === 'pwild') segs = null;
            if (!segs && !(mPat && mPat.t === 'plit')) continue;   // a pure fallback alternative is not a route
            add({ framework: 'wai', method, path: segs ? `/${segs.join('/')}` : '<any>', file: mod.file, line: alt.line || fun.line, mod, handlerAst: alt.rhs.body, owner: `${mod.name}.${fun.name}`, routerFn: `${mod.name}.${fun.name}`, routerParams: clauseVars(clause) });
          }
        }
      }
    }
  }
}

// ── Servant ─────────────────────────────────────────────────────────────────
function servantTypeRoutes(ctx) {
  const out = [];
  for (const mod of ctx.modules) {
    const T = mod.parse.tokens;
    for (const td of mod.parse.typeDecls || []) {
      const slice = T.slice(td.a, td.b);
      const hasArrow = slice.some((t) => t.t === 'op' && t.v === ':>');
      const hasVerb = slice.some((t) => t.t === 'con' && /^(?:Get|Post|Put|Delete|Patch)(?:NoContent)?$/.test(t.v));
      if (!hasArrow || !hasVerb) continue;
      const eq = slice.findIndex((t) => t.t === 'rop' && t.v === '=');
      if (eq < 0) continue;
      const body = slice.slice(eq + 1);
      for (const alt of expandServant(body)) out.push({ mod, apiName: td.name, line: td.line, ...alt });
    }
  }
  return out;
}

function splitTop(tokens, sep) {
  const parts = [[]]; let depth = 0;
  for (const t of tokens) {
    if (t.t === 'sp' && (t.v === '(' || t.v === '[')) depth++;
    if (t.t === 'sp' && (t.v === ')' || t.v === ']')) depth--;
    if (depth === 0 && t.t === 'op' && t.v === sep) { parts.push([]); continue; }
    parts[parts.length - 1].push(t);
  }
  return parts;
}

function expandServant(tokens) {
  const alts = splitTop(tokens, ':<|>').filter((p) => p.length);
  const out = [];
  for (const alt of alts) {
    const chain = splitTop(alt, ':>').filter((p) => p.length);
    out.push(...expandChain(chain, { path: [], auth: null, params: [], captures: [], role: false, order: [] }));
  }
  return out;
}

function expandChain(chain, acc) {
  if (!chain.length) return [];
  const [head, ...rest] = chain;
  const a = { path: [...acc.path], auth: acc.auth, params: [...acc.params], captures: [...acc.captures], role: acc.role, order: [...(acc.order || [])] };
  const first = head[0];
  if (head.length === 1 && first.t === 'str') { a.path.push(first.v); return rest.length ? expandChain(rest, a) : [finishServant(a, head)]; }
  // a parenthesised group of alternatives at the tail distributes the prefix over each alternative
  if (head.length >= 2 && head[0].t === 'sp' && head[0].v === '(' && !rest.length) {
    const inner = head.slice(1, -1);
    return splitTop(inner, ':<|>').filter((p) => p.length).flatMap((alt) => expandChain(splitTop(alt, ':>').filter((p) => p.length), a));
  }
  const name = first.t === 'con' ? first.v : null;
  if (name === 'Capture' || name === 'Capture\'') { const nm = head.find((t) => t.t === 'str'); a.path.push(`:${nm ? nm.v : 'param'}`); a.captures.push(nm ? nm.v : 'param'); a.order.push(`capture:${nm ? nm.v : 'param'}`); }
  else if (name === 'QueryParam' || name === 'QueryParam\'' || name === 'QueryParams') { const nm = head.find((t) => t.t === 'str'); a.params.push(nm ? nm.v : '?'); a.order.push(`query:${nm ? nm.v : '?'}`); }
  else if (name === 'Header' || name === 'Header\'') { const nm = head.find((t) => t.t === 'str'); a.order.push(`header:${nm ? nm.v : '?'}`); }
  // the body's TYPE rides along (`ReqBody '[JSON] AddressUpdate` is `body:AddressUpdate`): a record with an id field is an object selector
  else if (name === 'ReqBody') { const ty = [...head].reverse().find((t) => t.t === 'con' && !/^(?:ReqBody|JSON|PlainText|OctetStream|FormUrlEncoded|HTML)$/.test(t.v)); a.order.push(ty ? `body:${ty.v}` : 'body'); }
  else if (name === 'BasicAuth') { a.auth = { kind: 'basic', tag: 'BasicAuth' }; a.order.push('auth'); }
  else if (name === 'AuthProtect') { const nm = head.find((t) => t.t === 'str'); a.auth = { kind: 'token', tag: nm ? nm.v : 'AuthProtect' }; a.order.push('auth'); if (nm && /admin|role|perm/i.test(nm.v)) a.role = true; }
  else if (name === 'Auth') { a.auth = { kind: 'token', tag: 'Auth' }; a.order.push('auth'); if (head.some((t) => t.t === 'con' && t.v !== 'Auth' && /admin|role|perm/i.test(t.v))) a.role = true; }   // `Auth '[JWT] Admin`: the principal type names the role, as an AuthProtect tag does
  else if (name && /^(?:Get|Post|Put|Delete|Patch)(?:NoContent)?$/.test(name)) return [finishServant(a, head)];
  return rest.length ? expandChain(rest, a) : [finishServant(a, head)];
}

function finishServant(a, head) {
  const verb = head.find((t) => t.t === 'con' && /^(?:Get|Post|Put|Delete|Patch)(?:NoContent)?$/.test(t.v));
  return { method: verb ? verb.v.replace(/NoContent$/, '').toUpperCase() : 'ANY', path: `/${a.path.join('/')}`, auth: a.auth, params: a.params, captures: a.captures, role: a.role, order: a.order };
}

// A request body whose record type (`body:AddressUpdate`) declares a field named for an id (`addressId`) selects the object the handler works on,
// the way a `Capture "id"` does: the body parameter counts as an id variable for the object-authorization judgement.
function bodyCarriesId(mod, kind) {
  const m = /^body:([A-Z][\w']*)$/.exec(kind || '');
  if (!m || !mod || !mod.cons) return false;
  for (const c of mod.cons.values()) if (c && c.type === m[1] && (c.fields || []).some((f) => /id$/i.test(String(f)))) return true;
  return false;
}

// From a token just after the served API's name: step past the proxy's closing parenthesis, then past `extra` whole arguments (a parenthesised
// group or one token each; `serveWithContext`'s context), to the first token of the handler argument.
function skipServeArgs(T, j, extra) {
  let depth = 0;
  // to the end of the proxy group
  for (; j < T.length; j++) { if (T[j].t === 'sp' && T[j].v === '(') depth++; else if (T[j].t === 'sp' && T[j].v === ')') { if (depth === 0) { j++; break; } depth--; } }
  for (let k = 0; k < extra && j < T.length; k++) {
    if (T[j].t === 'sp' && T[j].v === '(') { let d = 0; for (; j < T.length; j++) { if (T[j].t === 'sp' && T[j].v === '(') d++; else if (T[j].t === 'sp' && T[j].v === ')') { d--; if (d === 0) { j++; break; } } } }
    else j++;
  }
  return j;
}

function servantHandlers(ctx, mod, apiName) {
  // `server :: Server API` ... `server = h1 :<|> h2` (flattened left to right)
  const sigFor = (name) => (mod.sigs.get(name) || {}).text || '';
  for (const fun of mod.groups.funs) {
    const text = sigFor(fun.name);
    if (!new RegExp(`\\b${apiName}\\b`).test(text) && !/\bServer\b|\bServerT\b/.test(text)) continue;
    const body = fun.clauses[0] && fun.clauses[0].rhs.body;
    const flat = [];
    const go = (e) => { e = unparen(e); if (e && e.t === 'op' && e.op === ':<|>') { go(e.l); go(e.r); } else flat.push(e); };
    if (body) go(body);
    // `server _account rowId = do ...`: a single endpoint written as a function, whose parameters ARE the endpoint's auth, capture and query values
    const clause = fun.clauses[0];
    const params = flat.length === 1 && clause && (clause.pats || []).length ? clause.pats.map((x) => (x && x.t === 'pvar' ? x.name : null)) : null;
    if (flat.length > 0) return { fnName: fun.name, handlers: flat, fun, params };
  }
  // No definition typed `Server API`: the handler is whatever the module hands to `serve (Proxy :: Proxy API) h` or `serveWithContext (Proxy ..) ctx h`
  // (`app ref = serve (Proxy :: Proxy API) (settingsHandler ref)`), typed by its own result. A partial application names the handler function with
  // its closure arguments supplied; the pairing from the end leaves those to the closure.
  // The parser keeps no type annotation, so `(Proxy :: Proxy API)` is a bare `Proxy` in the tree: the API each serve call names is read from the
  // module's tokens (`serve`, `Proxy`, `::`, `Proxy`, the API's name), and the handler is the first variable after the proxy's closing parenthesis.
  const T = mod.parse.tokens || [];
  const servedBy = new Set();
  for (let i = 0; i < T.length; i++) {
    if (T[i].t !== 'var' || !/^serve(?:WithContext)?$/.test(T[i].v)) continue;
    let j = i + 1; let api = null; let sawProxy = false;
    for (; j < Math.min(T.length, i + 16) && !api; j++) { if (T[j].t === 'con' && T[j].v === 'Proxy') sawProxy = true; else if (sawProxy && T[j].t === 'con') api = T[j].v; }
    if (api !== apiName) continue;
    j = skipServeArgs(T, j, T[i].v === 'serveWithContext' ? 1 : 0);
    for (; j < Math.min(T.length, i + 60); j++) { if (T[j].t === 'var' && !/^serve/.test(T[j].v)) { servedBy.add(T[j].v); break; } }
  }
  for (const fun of servedBy.size ? mod.groups.funs : []) {
    for (const clause of fun.clauses) {
      for (const n of walkAst(clause.rhs && clause.rhs.body)) {
        if (!n || n.t !== 'app') continue;
        const h = unparen(n.f);
        if (!h || h.t !== 'var' || !/^serve(?:WithContext)?$/.test(h.name) || (h.qual && !/^Servant/.test(h.qual))) continue;
        const idx = h.name === 'serve' ? 1 : 2;
        if (!n.args || n.args.length <= idx) continue;
        const handler = unparen(n.args[idx]);
        const hs = spine(handler); const hv = hs && hs.head && hs.head.t === 'var' ? hs.head.name : (handler.t === 'var' ? handler.name : null);
        if (!hv || !servedBy.has(hv)) continue;
        const sp = spine(handler);
        const head = sp && sp.head && sp.head.t === 'var' && !sp.head.qual ? sp.head : (handler.t === 'var' && !handler.qual ? handler : null);
        const target = head ? mod.groups.funs.find((f) => f.name === head.name) : null;
        const clause0 = target && target.clauses[0];
        const params = clause0 && (clause0.pats || []).length ? clause0.pats.map((x) => (x && x.t === 'pvar' ? x.name : null)) : null;
        return { fnName: target ? target.name : '<inline>', handlers: [handler], fun: target || fun, params, viaServe: true };
      }
    }
  }
  return null;
}

// ── Yesod ──────────────────────────────────────────────────────────────────
function yesodRoutes(ctx) {
  const out = [];
  for (const mod of ctx.modules) {
    const text = ctx.files[mod.file];
    if (typeof text !== 'string') continue;
    const re = /\[parseRoutes\|([\s\S]*?)\|\]/g;
    let m;
    while ((m = re.exec(text))) {
      const base = text.slice(0, m.index).split('\n').length;
      const lines = m[1].split('\n');
      lines.forEach((raw, i) => {
        const line = raw.trim();
        if (!line || line.startsWith('--')) return;
        const parts = line.split(/\s+/);
        if (!parts[0].startsWith('/') || parts.length < 2) return;
        const res = parts[1];
        const methods = parts.slice(2).filter((x) => /^[A-Z]+$/.test(x));
        out.push({ mod, path: parts[0].replace(/#\w+/g, ':param'), resource: res, methods, line: base + i + 1 });
      });
    }
  }
  return out;
}

function yesodAuthorization(ctx) {
  // isAuthorized clauses by route constructor; a catch-all clause is the default
  const byRoute = new Map(); let fallback = null;
  for (const mod of ctx.modules) for (const inst of mod.parse.instances || []) {
    if (inst.name !== 'Yesod') continue;
    const funs = (inst.decls ? Object.values(groupLike(inst.decls)) : []);
    void funs;
  }
  return { byRoute, fallback };
}
function groupLike(decls) { const m = {}; for (const d of decls) if (d.t === 'clause') (m[d.name] ||= []).push(d); return m; }

// ── main ───────────────────────────────────────────────────────────────────
/**
 * @param {Record<string,string>} files path -> source
 * @param {{packageVersions?: Record<string,string>}} [opts]
 */
export function analyzeHaskellWeb(files, opts = {}) {
  const hs = {};
  for (const [f, t] of Object.entries(files || {})) if (/\.hs$/i.test(f) && typeof t === 'string') hs[f] = t;
  const result = { routes: [], findings: [], middleware: [], frameworks: [], coverage: {}, gaps: [], holes: [], modelVersion: HS_WEB_MODEL_VERSION, rulesetVersion: HS_WEB_RULES_VERSION, versionStatus: {} };
  if (!Object.keys(hs).length) return result;
  const ctx = new Ctx(hs, opts.reachability);
  const pending = [];
  const add = (r) => pending.push(r);
  // A framework stage that throws is a named hole (stage, stack) and the other frameworks' routes are still found and judged. The fallback is
  // only what lets the remaining stages run; the hole is what the coverage record reports, so the stage is never read as "found nothing".
  const stage = (name, run, fallback) => { try { return run(); } catch (err) { ctx.holes.push({ kind: 'stage', file: null, family: 'hs-web', detail: name, failure: describeFailure(err, { stage: name }) }); return fallback; } };

  // frameworks present (by import)
  const fw = new Set();
  for (const mod of ctx.modules) for (const imp of mod.imports) for (const [name, def] of Object.entries(HS_WEB_FRAMEWORKS)) if (def.modules.some((m) => imp.module === m || imp.module.startsWith(`${m}.`))) fw.add(name);
  result.frameworks = [...fw].sort();
  for (const name of fw) {
    const v = opts.packageVersions && opts.packageVersions[HS_WEB_FRAMEWORKS[name].package];
    result.versionStatus[name] = { package: HS_WEB_FRAMEWORKS[name].package, version: v || null, status: v ? (HS_WEB_FRAMEWORKS[name].tested.some((t) => v === t || v.startsWith(`${t}.`)) ? 'tested' : 'untested-version') : 'unknown-version', tested: HS_WEB_FRAMEWORKS[name].tested };
  }

  // 1. Scotty
  const scottyMw = fw.has('scotty') ? stage('hs-web-scotty-routes', () => scottyRoutes(ctx, add), []) : [];
  let scottyGlobal = null;
  for (const mw of scottyMw) {
    const g = middlewareGuard(ctx, mw.mod, mw.expr);
    result.middleware.push({ framework: 'scotty', file: mw.file, line: mw.line, status: g.kind ? 'auth-guard' : (g.opaque ? 'opaque' : 'not-an-auth-guard'), via: g.via || null });
    if (g.kind && !scottyGlobal) scottyGlobal = { kind: g.kind, via: g.via, role: g.role, file: mw.file, line: mw.line };
    if (g.opaque) ctx.gaps.push({ kind: 'opaque-middleware', detail: 'a Scotty middleware could not be resolved to a project function, so it earns no protection credit', file: mw.file, line: mw.line });
  }
  // 2. WAI
  if (fw.has('wai')) stage('hs-web-wai-routes', () => waiRoutes(ctx, add), null);
  // WAI global middleware: `run port (authMw router)` protects exactly the routers named inside that expression
  const waiGlobals = [];
  if (fw.has('wai')) {
    for (const mod of ctx.modules) for (const fun of mod.groups.funs) for (const n of walkAst(fun.clauses[0] && fun.clauses[0].rhs.body)) {
      const sp = n.t === 'app' || n.t === 'op' ? spine(n) : null;
      if (!sp || !sp.head) continue;
      const q = ctx.qualify(mod, sp.head);
      if (!(q && /^Network\.Wai\.Handler\.Warp\.(?:run|runSettings)$/.test(q.name) && sp.args.length)) continue;
      const appArg = sp.args[sp.args.length - 1];
      const asp = spine(appArg);
      const routers = new Set();
      for (const x of walkAst(appArg)) if (x.t === 'var') routers.add(x.name);
      if (asp && asp.head && asp.args.length) {
        const g = middlewareGuard(ctx, mod, { t: 'var', name: asp.head.name, qual: asp.head.qual });
        result.middleware.push({ framework: 'wai', file: mod.file, line: asp.head.line || fun.line, status: g.kind ? 'auth-guard' : (g.opaque ? 'opaque' : 'not-an-auth-guard'), via: g.via || null });
        if (g.kind) waiGlobals.push({ kind: g.kind, via: g.via, role: g.role, file: mod.file, routers });
        else if (g.opaque) ctx.gaps.push({ kind: 'opaque-middleware', detail: `the WAI middleware ${asp.head.name} could not be resolved to a project function, so it earns no protection credit`, file: mod.file, line: asp.head.line || fun.line });
      } else {
        result.middleware.push({ framework: 'wai', file: mod.file, line: sp.head.line || fun.line, status: 'none-installed', via: null });
      }
    }
  }

  // 3. Servant (type-level)
  const servantEndpoints = fw.has('servant') ? stage('hs-web-servant-routes', () => servantTypeRoutes(ctx), []) : [];
  const servantByMod = new Map();
  servantEndpoints.forEach((e, i) => { if (!servantByMod.has(e.mod)) servantByMod.set(e.mod, []); servantByMod.get(e.mod).push({ ...e, idx: i }); });
  for (const [mod, list] of servantByMod) {
    const apiName = list[0].apiName;
    const h = servantHandlers(ctx, mod, apiName);
    list.forEach((e, i) => {
      const hAst = h && h.handlers.length === list.length ? h.handlers[i] : null;
      if (h && h.handlers.length !== list.length) ctx.gaps.push({ kind: 'servant-handler-arity', detail: `${apiName} has ${list.length} endpoints but ${h.fnName} lists ${h.handlers.length} handlers; handlers are not paired`, file: mod.file, line: e.line });
      // one endpoint served by the function ITSELF (its body is the handler, its parameters the endpoint's values, some of them patterns such as
      // `(Authenticated caller)`): the function is the handler, so its own IR, with the pattern bindings, is analysed rather than a relowering of the body
      const selfHandler = h && h.fun && list.length === 1 && h.handlers.length === 1 && hAst && !['var', 'app'].includes(hAst.t) ? h.fnName : undefined;
      add({ framework: 'servant', method: e.method, path: e.path, file: mod.file, line: e.line, mod, handlerAst: hAst, handlerName: selfHandler, handlerParams: h && h.handlers.length === list.length ? h.params : null, servant: e, owner: apiName, whereDecls: h && h.fun && h.fun.clauses[0] && h.fun.clauses[0].rhs.where });
    });
  }

  // 4. Yesod
  const yroutes = fw.has('yesod') ? stage('hs-web-yesod-routes', () => yesodRoutes(ctx), []) : [];
  let yesodAuthz = null;
  if (fw.has('yesod')) yesodAuthz = stage('hs-web-yesod-authorization', () => collectYesodAuthz(ctx), null);
  for (const yr of yroutes) {
    const methods = yr.methods.length ? yr.methods : ['ANY'];
    for (const method of methods) {
      const hname = method === 'ANY' ? `handle${yr.resource}` : `${method.toLowerCase()}${yr.resource}`;
      add({ framework: 'yesod', method, path: yr.path, file: yr.mod.file, line: yr.line, mod: yr.mod, handlerName: hname, resource: yr.resource, owner: yr.resource });
    }
  }

  // Yesod handlers named by the framework's convention (`getInvoiceR`, `postPurgeR`, `handleHomeR`) whose route table is not in an analysed
  // file (it usually lives in `config/routes`, read by a Template Haskell splice): the name and the `Handler` result type identify the entry point.
  // A handler a route table already names is not added twice.
  if (fw.has('yesod')) {
    const named = new Set(pending.filter((p) => p.framework === 'yesod').map((p) => p.handlerName));
    for (const mod of ctx.modules) {
      if (!mod.imports.some((i) => /^Yesod(?:\.|$)/.test(i.module))) continue;
      for (const fun of mod.groups.funs) {
        const m = /^(get|post|put|delete|patch|options|head|handle)([A-Z][A-Za-z0-9_']*R)$/.exec(fun.name);
        const sig = mod.sigs.get(fun.name);
        if (!m || named.has(fun.name) || !sig || !/\bHandler(?:For|T)?\b/.test(sig.text)) continue;
        const method = m[1] === 'handle' ? 'ANY' : m[1].toUpperCase();
        add({ framework: 'yesod', method, path: `/${m[2].replace(/R$/, '').replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase()}`, file: mod.file, line: fun.line, mod, handlerName: fun.name, resource: m[2], owner: m[2], conventional: true });
      }
    }
  }

  // Scotty handlers typed by the framework (`getDocument :: Connection -> ActionM ()`) that no `get`/`post` in an analysed file registers: the route
  // table is elsewhere, so the method and path are unknown. They are analysed for object authorization only (the method decides nothing here):
  // `UNKNOWN` is neither a write nor a privileged path, so no missing-authentication finding can come from one.
  if (fw.has('scotty')) {
    const registered = new Set();
    for (const p of pending) if (p.framework === 'scotty' && p.handlerAst) { const sp = spine(p.handlerAst); const h = sp && sp.head ? sp.head : (p.handlerAst.t === 'var' ? p.handlerAst : null); if (h && h.name) registered.add(h.name); for (const n of walkAst(p.handlerAst)) if (n.t === 'var' && n.name) registered.add(n.name); }
    for (const mod of ctx.modules) {
      const mods = mod.imports.map((i) => i.module);
      if (!mods.some((m) => /^Web\.Scotty(?:\.|$)/.test(m))) continue;
      for (const fun of mod.groups.funs) {
        const sig = mod.sigs.get(fun.name);
        if (!sig || registered.has(fun.name)) continue;
        const resultText = sig.resultText || String(sig.text || '').split('->').pop();
        const h = handlerFrameworkOf(mods, resultText);
        // a handler's result is unit (`ActionM ()`); a guard or helper returns a value (`requireUser :: ActionM User`) and is not a route
        if (!h || h.framework !== 'scotty' || !/\(\s*\)\s*\)?\s*$/.test(resultText)) continue;
        add({ framework: 'scotty', method: 'UNKNOWN', path: `<${fun.name}>`, file: mod.file, line: fun.line, mod, handlerName: fun.name, owner: `${mod.name}.${fun.name}`, conventional: true });
      }
    }
  }

  // ── resolve handlers and analyse ─────────────────────────────────────────
  for (const p of pending) { try {
    const R = newRoute({ framework: p.framework, method: p.method, path: p.path, file: p.file, line: p.line, owner: p.owner });
    if (p.conventional) R.conventional = true;   // the path is a guess from the handler's name, not a route table's
    if (p.dynamicPath) { R.auth = { status: 'unknown', kind: null, evidence: [], reason: 'route path is not a literal' }; ctx.gaps.push({ kind: 'dynamic-route-path', detail: `${p.framework} route path is computed at runtime`, file: p.file, line: p.line }); R.handler = { kind: 'unknown' }; result.routes.push(R); continue; }
    let handlerFn = null; let handlerName = null; let paramNames = [];
    const paramsOf = (clause) => ((clause && clause.pats) || []).map((x) => (x && x.t === 'pvar' ? x.name : null));
    const topFun = (mod, name) => mod.groups.funs.find((f) => f.name === name);
    if (p.handlerName) {
      const def = p.mod.defs.get(p.handlerName) || [...ctx.modules].map((m) => m.defs.get(p.handlerName)).find(Boolean);
      handlerName = p.handlerName;
      if (def) {
        handlerFn = ctx.fnByQid.get(def.qid) || null;
        const f = topFun(p.mod, p.handlerName);
        if (f && f.clauses[0]) paramNames = paramsOf(f.clauses[0]);
      }
    } else if (p.handlerAst) {
      const sp = spine(p.handlerAst);
      // a bare name, or a project function applied to its closure arguments (`settingsHandler ref`): the function is the handler, the supplied
      // arguments are the closure the pairing from the end leaves out
      const headFun = sp && sp.head && sp.head.t === 'var' && !sp.head.qual && sp.args.length > 0 ? p.mod.groups.funs.find((f) => f.name === sp.head.name) : null;
      if (p.handlerAst.t === 'var' || (sp && sp.head && (sp.args.length === 0 || headFun))) {
        const head = sp ? sp.head : p.handlerAst;
        // a handler bound in the enclosing `where` (Servant servers usually are)
        const local = (p.whereDecls || []).find((d) => d.name === head.name && !head.qual);
        if (local && local.clause && local.clause.rhs && local.clause.rhs.body && !(local.clause.rhs.guards && local.clause.rhs.guards.length)) {
          try { handlerFn = lowerHandlerExpr(ctx.project, p.mod, local.clause.rhs.body, `${p.framework}-${head.name}`, local.line || p.line); ctx.handlerAst.set(handlerFn, { mod: p.mod, rhss: [local.clause.rhs] }); handlerName = head.name; paramNames = paramsOf(local.clause); } catch { handlerFn = null; }
        } else {
          const q = ctx.qualify(p.mod, head);
          if (q && q.qid) { handlerFn = ctx.fnFor(q); handlerName = q.name; const f = topFun(p.mod, head.name); if (f && f.clauses[0]) paramNames = paramsOf(f.clauses[0]); }
          else if (q) handlerName = q.name;
        }
      } else {
        try { handlerFn = lowerHandlerExpr(ctx.project, p.mod, p.handlerAst, `${p.framework}-${p.line}`, p.line, p.routerParams || []); ctx.handlerAst.set(handlerFn, { mod: p.mod, rhss: [{ guards: null, body: p.handlerAst, where: [] }] }); handlerName = '<inline>'; if (p.handlerParams) paramNames = p.handlerParams; } catch { handlerFn = null; }
      }
    }
    R.handler = handlerFn ? { kind: handlerName === '<inline>' ? 'inline' : 'named', name: handlerName } : { kind: 'unknown', name: handlerName };
    const o = {};
    // WAI: a middleware protects only the routers named in the `run` expression that installs it
    if (p.framework === 'scotty' && scottyGlobal) { o.globalAuth = scottyGlobal; if (scottyGlobal.role) o.globalRole = true; }
    if (p.framework === 'wai') {
      const g = waiGlobals.find((w) => w.file === p.file && w.routers.has((p.routerFn || '').split('.').pop()));
      if (g) { o.globalAuth = g; if (g.role) o.globalRole = true; }
    }
    // A handler written as a function may take closure arguments BEFORE the endpoint's values (`invoiceById store currentUser invoiceId` for
    // `Capture "invoiceId" Int :> Get ..`): the endpoint's values are the LAST parameters, so they are paired from the end.
    const servantOffset = p.framework === 'servant' ? Math.max(0, paramNames.length - (p.servant.order || []).length) : 0;
    if (p.framework === 'servant' && p.servant.auth) {
      o.typeAuth = p.servant.auth; if (p.servant.role) o.typeRole = true;
      o.principalVars = []; o.idVars = [];
      (p.servant.order || []).forEach((kind, i) => {
        // a parameter written as a pattern (`(Authenticated caller)`) has no name in the clause; the IR's own name for it (`$arg1`) is the
        // one the handler's bindings read from, so the facts follow it to `caller`
        const nm = paramNames[i + servantOffset] || (handlerFn && Array.isArray(handlerFn.params) ? handlerFn.params[i + servantOffset] : null); if (!nm) return;
        if (kind === 'auth') o.principalVars.push(nm);
        else if (/^header:/.test(kind) && CREDENTIAL_HEADER.test(kind.slice(7))) (o.credentialParams ||= []).push({ name: nm, kind: /cookie/i.test(kind) ? 'cookie' : 'token' });
        else if (/^(?:capture|query):.*id$/i.test(kind) || bodyCarriesId(p.mod, kind)) o.idVars.push(nm);
      });
    } else if (p.framework === 'servant') {
      o.idVars = [];
      (p.servant.order || []).forEach((kind, i) => {
        const nm = paramNames[i + servantOffset]; if (!nm) return;
        if (/^(?:capture|query):.*id$/i.test(kind) || bodyCarriesId(p.mod, kind)) o.idVars.push(nm);
        else if (/^header:/.test(kind) && CREDENTIAL_HEADER.test(kind.slice(7))) (o.credentialParams ||= []).push({ name: nm, kind: /cookie/i.test(kind) ? 'cookie' : 'token' });
      });
    }
    if (p.framework === 'yesod') {
      o.idVars = paramNames.filter(Boolean);
      if (yesodAuthz) {
        const z = yesodAuthz.forRoute(p.resource);
        if (z && z.status === 'authenticated') o.globalAuth = { kind: 'session', via: 'isAuthorized', file: z.file, line: z.line };
        if (z && z.role) o.globalRole = true;
      }
    }
    analyzeRoute(ctx, R, handlerFn, o);
    if (p.framework === 'servant') { R.params = [...p.servant.captures, ...p.servant.params]; R.servant = { captures: p.servant.captures }; }
    if (p.framework === 'yesod') { const z = yesodAuthz && yesodAuthz.forRoute(p.resource); R.yesodExplicitPublic = !!(z && z.status === 'public'); if (R.yesodExplicitPublic) R.yesodPublicRule = z; }
    result.routes.push(R);
  } catch (err) { ctx.holes.push({ kind: 'route', file: p.file, line: p.line, family: 'hs-web', detail: `${p.method || ''} ${p.path || ''}`.trim(), failure: describeFailure(err, { stage: 'hs-web-route-analysis', file: p.file }) }); } }

  result.yesod = yesodAuthz ? yesodAuthz.summary : null;
  stage('hs-web-findings', () => emitFindings(ctx, result, yesodAuthz), null);

  // coverage reconciliation: every route is either analysed or unknown
  const analysed = result.routes.filter((r) => r.handler && r.handler.kind !== 'unknown').length;
  result.coverage = { routes: result.routes.length, analysed, unknown: result.routes.length - analysed, gaps: ctx.gaps.length };
  result.gaps = ctx.gaps;
  result.holes = ctx.holes;
  for (const r of result.routes) { delete r.facts; if (r.credentialKinds) r.credentialKinds = [...r.credentialKinds]; }
  return result;
}

function collectYesodAuthz(ctx) {
  const rules = new Map();
  let fallback = null;
  let yesodMiddlewareOverride = null;
  const summary = { isAuthorized: false, defaultStatus: null, middlewareOverride: null };
  for (const mod of ctx.modules) for (const inst of mod.parse.instances || []) {
    if (inst.name !== 'Yesod') continue;
    summary.isAuthorized = true;
    const clauses = (inst.decls || []).filter((d) => d.t === 'clause' && d.name === 'isAuthorized');
    for (const dcl of clauses) {
      const c = dcl.clause || dcl;
      const first = c.pats && c.pats[0];
      const body = c.rhs && c.rhs.body;
      const text = JSON.stringify(body || {});
      let status = 'unknown';
      let role = false;
      const sp = body ? (() => { const bodyIsDo = body.t === 'do'; return bodyIsDo; })() : false;
      void sp;
      const names = [];
      for (const n of walkAst(body)) if (n.t === 'var') names.push(n.name);
      if (names.some((n) => /^(?:requireAuthId|requireAuth|maybeAuthId|maybeAuth)$/.test(n)) || names.some((n) => { const q = ctx.qualify(mod, { name: n, qual: null }); return q && q.qid && guardSummary(ctx, ctx.fnFor(q)).auth; })) status = 'authenticated';
      // A clause that can answer AuthenticationRequired or Unauthorized has a rejection path: it decides from something it read (a session
      // key, a header), so the route is guarded. Only a clause that can ONLY answer Authorized is public.
      else if (/\b(?:AuthenticationRequired|Unauthorized)\b/.test(text)) status = 'authenticated';
      else if (/"Authorized"/.test(text) || names.includes('Authorized')) status = 'public';
      if (names.some((n) => ROLE_CALL.test(n))) role = true;
      // the clause's own line: the parser keeps one line per instance declaration, so the clause is found in the module text (the constructor's
      // clause, `isAuthorized (BadgeRevokeR _) _ = ..`), else the declaration's line
      let clauseLine = dcl.line || c.line;
      if (first && first.t === 'pcon' && ctx.files && typeof ctx.files[mod.file] === 'string') {
        const con = first.con.replace(/^.*\./, '');
        const re = new RegExp(`^\\s*isAuthorized\\s+\\(?${con}\\b`);
        const ls = ctx.files[mod.file].split('\n');
        for (let i = 0; i < ls.length; i++) if (re.test(ls[i])) { clauseLine = i + 1; break; }
      }
      const rec = { status, role, file: mod.file, line: clauseLine };
      if (first && first.t === 'pcon') rules.set(first.con.replace(/^.*\./, ''), rec);
      else fallback = rec;
    }
    for (const d of inst.decls || []) if (d.t === 'clause' && d.name === 'yesodMiddleware') {
      const t = JSON.stringify((d.clause && d.clause.rhs && d.clause.rhs.body) || {});
      yesodMiddlewareOverride = { csrf: /csrf/i.test(t), file: mod.file, line: d.line };
    }
  }
  summary.defaultStatus = fallback ? fallback.status : null;
  summary.middlewareOverride = yesodMiddlewareOverride;
  return { forRoute: (resource) => rules.get(resource) || fallback, summary, middlewareOverride: yesodMiddlewareOverride, rules };
}

function emitFindings(ctx, result, yesodAuthz) {
  const out = result.findings;
  const emit = (rule, R, extra = {}) => {
    const r = WEB_RULES[rule];
    const text = ctx.files[R.file] || '';
    const line = extra.line || R.line;
    // A framework version the model was not written against still gets analysed, but says so.
    const vs = result.versionStatus[R.framework];
    const untested = vs && vs.status !== 'tested';
    if (untested) extra = { ...extra, confidence: (extra.confidence ?? 0.75) * 0.8, uncertainty: [...(extra.uncertainty || []), { kind: 'untested-model', detail: `${vs.package} ${vs.version || '(version unknown)'} is not in the tested set (${vs.tested.join(', ')}); the route model is applied best-effort` }] };
    const snip = codeOfLine(text.split('\n')[line - 1] || '').slice(0, 240);
    out.push({
      id: `hs-web:${rule}:${R.file}:${line}:${R.method}:${R.path}`, severity: extra.severity || r.severity, file: R.file, line, vuln: r.vuln, cwe: r.cwe,
      description: `${r.vuln}: ${R.method} ${R.path} (${R.framework})${extra.detail ? ` - ${extra.detail}` : ''}`,
      remediation: r.remediation, parser: 'HS-WEB', family: r.family, language: 'haskell', capability: 'route-inventory', analysisKind: 'application', evidenceKind: 'source',
      originalLocation: { file: R.file, line, column: 0 }, snippet: snip, confidence: extra.confidence ?? 0.75, rule, ruleVersion: 1, rulesetVersion: HS_WEB_RULES_VERSION, modelVersion: HS_WEB_MODEL_VERSION,
      siteKey: `${R.method} ${R.path}`, route: { framework: R.framework, method: R.method, path: R.path, handler: R.handler }, ...(extra.evidence ? { evidence: extra.evidence } : {}),
      ...(extra.uncertainty ? { uncertainty: extra.uncertainty } : {}),
    });
  };
  for (const R of result.routes) { try {
    // Yesod: a state-changing route whose `isAuthorized` clause can only answer `Authorized` is public by the application's own policy, and the
    // policy is the flaw whether or not the handler is in the analysed code (a foundation module declares both). Reported at the clause.
    if (R.framework === 'yesod' && R.yesodExplicitPublic && (WRITE_METHODS.has(R.method) || R.method === 'ANY') && (!R.handler || R.handler.kind === 'unknown') && !AUTH_ENDPOINT_PATH.test(R.path || '')) {
      R.handler = R.handler && R.handler.kind !== 'unknown' ? R.handler : { kind: 'policy', name: R.resource || null };
      emit('hs-route-missing-auth', R, { severity: 'high', confidence: 0.7, line: R.yesodPublicRule && R.yesodPublicRule.file === R.file ? R.yesodPublicRule.line : undefined, detail: 'state-changing method; isAuthorized answers Authorized for this route unconditionally (the handler is not in the analysed code)', evidence: { policy: 'isAuthorized', status: 'public' } });
      continue;
    }
    if (!R.handler || R.handler.kind === 'unknown') continue;
    const writes = WRITE_METHODS.has(R.method) || R.method === 'ANY';
    const privileged = ADMIN_PATH.test(R.path) || /admin/i.test(R.handler.name || '');
    // An authentication endpoint is public by construction: the request that signs in, registers or starts a password reset carries no
    // session yet. Its own flaws (a weak hash, a predictable code) are other families' findings; a missing-auth finding on it is noise.
    const authEndpoint = AUTH_ENDPOINT_PATH.test(R.path || '') || AUTH_ENDPOINT_NAME.test(R.handler.name || '');
    if (R.auth.status === 'late') emit('hs-route-late-auth', R, { detail: R.auth.evidence[0].order === 'unknown' ? `the rejection ${R.auth.evidence[0].callee} cannot be shown to run before the first sensitive operation (${R.auth.evidence[0].reason})` : `guard ${R.auth.evidence[0].callee} runs after the first sensitive operation`, evidence: R.auth.evidence });
    else if (R.auth.status === 'none' && (writes || privileged) && !authEndpoint && !(R.framework === 'yesod' && R.yesodExplicitPublic && !writes)) {
      const how = R.method === 'ANY' ? 'any method' : writes ? 'state-changing method' : 'privileged path';
      if (R.sensitive !== false) emit('hs-route-missing-auth', R, { severity: writes ? 'high' : 'medium', detail: how });
      // No database, file or process call is visible, but the handler calls something the engine cannot see into (a project function, a
      // parameter): on a PRIVILEGED path (admin, internal, manage) the route is privileged by its path, so the finding stands at a lower severity
      // and says what it could not see. A plain write with no visible operation is NOT reported: on real projects that shape is an echo, an
      // upload demo or a health check (23 such routes on four projects), and only the handler's own text claimed otherwise.
      else if (privileged && R.effectful) emit('hs-route-missing-auth', R, { severity: 'medium', confidence: 0.55, detail: `${how}; no database, file or process operation is visible in the handler (it calls ${R.effectful.callee}), so the impact is judged from the path alone`, evidence: { unseen: R.effectful.callee, line: R.effectful.line } });
    }
    if ((R.auth.status === 'authenticated') && privileged && R.role.status !== 'present') emit('hs-route-bfla', R, { detail: 'authenticated but no role/permission check was found', evidence: { auth: R.auth.evidence } });
    // Object authorization (BOLA). The lookups are the sensitive calls and the container selections the request id reaches.
    const lookups = [...(R.idLookups || []), ...(R.idSelections || [])];
    if (lookups.length && !R.ownership && R.auth.status !== 'late') {
      const first = lookups[0];
      if (R.auth.status === 'authenticated') emit('hs-route-bola', R, { detail: 'the id from the request reaches a lookup with no ownership or tenant check', line: first.line, evidence: { lookup: first.call.callee, ...(R.ownerEvidence ? { owner: R.ownerEvidence } : {}) } });
      // Unauthenticated: a WRITE to an object the client selected is the client's to make only if it owns the object, and nothing checked; for a
      // read, the finding needs evidence that the object has an owner at all (a public article by id is not an authorization matter).
      else if (writes) emit('hs-route-bola', R, { detail: 'the id from the request selects the object that is modified, with no authenticated principal and no ownership check', line: first.line, evidence: { lookup: first.call.callee, ...(R.ownerEvidence ? { owner: R.ownerEvidence } : {}) } });
      else if (R.ownerEvidence) emit('hs-route-bola', R, { detail: R.ownerEvidence.kind === 'owner-column-not-in-where' ? `the statement names an owner column (${R.ownerEvidence.column}) that its WHERE clause does not use: the object is selected by the client's id alone` : `the ${R.ownerEvidence.type} record has an owner field (${R.ownerEvidence.field}) the handler never reads: the object is selected by the client's id alone`, line: first.line, evidence: { lookup: first.call.callee, owner: R.ownerEvidence } });
    }
    const cookie = R.credentialKinds && (R.credentialKinds.has('cookie') || R.credentialKinds.has('session'));
    if (writes && R.auth.status === 'authenticated' && cookie && !R.csrf && R.framework !== 'yesod') emit('hs-route-csrf', R, { detail: 'cookie/session credential with no CSRF token check' });
  } catch (err) { ctx.holes.push({ kind: 'route', file: R.file, line: R.line, family: 'hs-web', detail: `${R.method || ''} ${R.path || ''}`.trim(), failure: describeFailure(err, { stage: 'hs-web-route-rules', file: R.file }) }); } }
  if (yesodAuthz && yesodAuthz.middlewareOverride && !yesodAuthz.middlewareOverride.csrf) {
    const o = yesodAuthz.middlewareOverride;
    out.push({
      id: `hs-web:hs-yesod-csrf-disabled:${o.file}:${o.line}`, severity: 'medium', file: o.file, line: o.line, vuln: WEB_RULES['hs-yesod-csrf-disabled'].vuln, cwe: 'CWE-352',
      description: 'yesodMiddleware is overridden and does not include a CSRF middleware', remediation: WEB_RULES['hs-yesod-csrf-disabled'].remediation, parser: 'HS-WEB', family: 'csrf', language: 'haskell',
      capability: 'route-inventory', analysisKind: 'application', evidenceKind: 'source', originalLocation: { file: o.file, line: o.line, column: 0 }, snippet: '', confidence: 0.7, rule: 'hs-yesod-csrf-disabled', ruleVersion: 1, rulesetVersion: HS_WEB_RULES_VERSION, modelVersion: HS_WEB_MODEL_VERSION,
    });
  }
  void modelStatus;
}

// The scan engine's route record (see scanRoutes) for each analysed Haskell route.
export function toEngineRoutes(web) {
  const FW = { scotty: 'Scotty', wai: 'WAI', servant: 'Servant', yesod: 'Yesod' };
  return web.routes.map((R) => ({
    method: R.method, path: R.path, framework: FW[R.framework] || R.framework, file: R.file, line: R.line,
    hasAuth: R.auth.status === 'authenticated', authStatus: R.auth.status, hasFileUpload: !!R.uploads,
    params: Array.isArray(R.params) ? R.params : [], classifications: [], classifiedFields: {},
    language: 'haskell', handler: R.handler ? { kind: R.handler.kind, name: R.handler.name || null } : null,
    // a path inferred from the handler's name (Yesod's `getFooR` to `/foo`), which the API-contract check does not compare with a contract
    ...(R.conventional ? { conventional: true } : {}),
  }));
}
