import { extractJsFacts } from './module-resolver.js';

// Python module aliases: `import requests as req_lib` makes `req_lib.get(url)` a call of `requests.get`.
//
// Every model of a library call is written against the module's own name (`requests.get`, `subprocess.run`, `os.system`), so a
// module imported under another name was invisible to all of them: a request-built URL passed to `req_lib.get` was not reported,
// the same line with `requests.get` was. This rewrites the alias back to the module name in the file's IR, in one place, for every
// model at once.
//
// What is rewritten: the leading segment of a dotted callee, and an identifier that is the alias. What is deliberately left alone:
// a `from x import y as z` binding (the bound thing is a member, not a module, and a short `z` is often a local too), an alias that
// the file also assigns to, binds as a parameter or loop variable, or imports twice with different modules (then the name does not
// mean one module), and an alias equal to the module's own last segment (`import os.path as path` keeps reading as `path`).
const IMPORT_AS = /^[ \t]*import[ \t]+([A-Za-z_][\w.]*)[ \t]+as[ \t]+([A-Za-z_]\w*)[ \t]*(?:#.*)?$/gm;

/** alias -> module, for the aliases of `code` that name exactly one module and are never rebound. Pure. */
export function pythonModuleAliases(code) {
  const seen = new Map(); const dropped = new Set();
  for (const m of String(code || '').matchAll(IMPORT_AS)) {
    const [, mod, alias] = m;
    if (alias === mod || alias === mod.slice(mod.lastIndexOf('.') + 1)) continue;
    if (seen.has(alias) && seen.get(alias) !== mod) dropped.add(alias);
    seen.set(alias, mod);
  }
  for (const alias of seen.keys()) {
    if (dropped.has(alias)) continue;
    const rebound = new RegExp(`(?:^|[\\s,(])${alias}[ \\t]*(?::[^=\\n]*)?=[^=]|\\bfor[ \\t]+[^\\n]*\\b${alias}\\b[^\\n]*\\bin\\b|\\bdef[ \\t]+\\w+[ \\t]*\\([^)]*\\b${alias}\\b|\\bas[ \\t]+${alias}[ \\t]*:`, 'm');
    if (rebound.test(code)) dropped.add(alias);
  }
  const out = new Map();
  for (const [alias, mod] of seen) if (!dropped.has(alias)) out.set(alias, mod);
  return out;
}

// The request object under another name: `from flask import request as incoming`. A `from x import y as z` binding is left
// alone in general (see above), but the framework's request object is the one member every request source is written against
// (`request.args`, `request.form`), so an alias of it made every one of those sources invisible to the flow analysis. Only this
// import, from the frameworks whose `request` is the incoming request, and only when the alias is never rebound in the file.
// Read through `pythonFromImportAliases` below, so a parenthesized import spanning lines counts too.
export function pythonRequestAliases(code) {
  const out = new Map();
  for (const [alias, b] of pythonFromImportAliases(code, null, null)) if (b.qualified === 'request' && alias !== 'request') out.set(alias, 'request');
  return out;
}

// A handler parameter whose DECLARED TYPE is the framework's request type is the request, whatever it is called:
// `(inbound: Request, res: Response) => ...`. The request sources are written against the conventional names (`req.query`), so a
// handler that named its parameter anything else had no source and a flow through a helper in another file was missed. The
// parameter is read back to the conventional name inside that function only. Nothing is inferred for an untyped parameter.
const REQUEST_TYPES = /^(?:(?:express|Express|e)\.)?Request(?:<.*>)?$|^(?:NextApiRequest|IncomingMessage|http\.IncomingMessage)$/;
const CONVENTIONAL = new Set(['req', 'request', 'ctx']);
const nodesOf = (fn) => { const nodes = fn && fn.cfg && fn.cfg.nodes; return nodes ? (typeof nodes.values === 'function' ? [...nodes.values()] : Object.values(nodes)) : []; };
const scopeOf = (fn) => { const parts = String(fn.qid || '').split('::'); return parts.length >= 3 ? parts[parts.length - 2] : null; };
const paramNames = (fn) => (fn.params || []).map((p) => (typeof p === 'string' ? p : p && p.name)).filter(Boolean);

/**
 * Read parameter `from` of `fn` as `req`: in the function itself and in the closures written inside it that do not rebind the
 * name. A closure is a function whose scope is this function's name and that starts between this function and the next
 * function of this function's own scope (the IR records where a function starts, not where it ends).
 */
function readParamAsRequest(ir, fn, from, why) {
  if (CONVENTIONAL.has(from) || paramNames(fn).includes('req') || fn.requestParamAlias) return false;
  const aliases = new Map([[from, 'req']]);
  const siblings = ir.functions.filter((g) => g !== fn && scopeOf(g) === scopeOf(fn) && g.line > fn.line).map((g) => g.line);
  const end = siblings.length ? Math.min(...siblings) : Infinity;
  for (const g of ir.functions) {
    const inside = g === fn || (scopeOf(g) === fn.name && g.line >= fn.line && g.line < end && !paramNames(g).includes(from));
    if (!inside) continue;
    for (const n of nodesOf(g)) rewrite(n, aliases, 0);
    for (const c of g.calls || []) rewrite(c, aliases, 0);
  }
  fn.requestParamAlias = { from, to: 'req', why };
  return true;
}

// The type checker's answer (ir/ts-checker.js): `keys` holds "<line>:<param>" for every parameter whose declared or contextual type is a
// framework request. A function with exactly one such parameter has it read as `req`, the same rewrite the text rule makes. When the
// checker covered the file this replaces the text rule, so a project class that happens to be named `Request` is not a request.
// A parameter the checker could not resolve (`unresolved`: an import from a package that is not installed) is decided by the text rule.
export function canonicalizeCheckerRequestParams(ir, keys, unresolved = null) {
  if (!ir || !Array.isArray(ir.functions) || ((!keys || !keys.size) && (!unresolved || !unresolved.size))) return ir;
  for (const fn of ir.functions) {
    const params = fn && fn.params;
    if (!Array.isArray(params) || !fn.cfg || !fn.cfg.nodes) continue;
    const types = fn.paramTypes || {};
    const named = params.filter((p) => typeof p === 'string' && ((keys && keys.has(`${fn.line}:${p}`))
      || (unresolved && unresolved.has(`${fn.line}:${p}`) && typeof types[p] === 'string' && REQUEST_TYPES.test(types[p].trim()))));
    if (named.length === 1) readParamAsRequest(ir, fn, named[0], 'type-checker');
  }
  return ir;
}

export function canonicalizeRequestTypedParams(ir) {
  if (!ir || !Array.isArray(ir.functions)) return ir;
  for (const fn of ir.functions) {
    const types = fn && fn.paramTypes; const params = fn && fn.params;
    if (!types || !Array.isArray(params) || !fn.cfg || !fn.cfg.nodes) continue;
    const named = params.filter((p) => typeof p === 'string' && typeof types[p] === 'string' && REQUEST_TYPES.test(types[p].trim()));
    if (named.length === 1) readParamAsRequest(ir, fn, named[0], 'declared-type');
  }
  return ir;
}

// A function REGISTERED as a route handler receives the request as its first parameter, whatever the parameter is called and
// whether or not it is typed: `app.get('/ls', (inbound, res) => ...)`. The registration is the evidence, not the spelling:
//   - the call is `<name>.<verb>(...)` with an HTTP verb (or `use`, `all`),
//   - its first argument is a string literal that starts with "/" (a route path), and
//   - the handler is a function written in the call or a function of this file named there.
// A handler with four parameters is an error handler (`(err, req, res, next)`): its request is the second. A handler with two
// or three parameters is read as one on any receiver. A ONE-parameter handler is read as one only when the receiver is
// established as a web application or router: a name the file binds, and never rebinds, to `express()`, `express.Router()`,
// an imported `Router()`, `fastify()`, `new Koa()` or a koa router, where the factory is imported from that package. A
// one-argument callback after a path on anything else (a cache, a map client) is too common to be read as a request.
const ROUTE_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'all', 'use', 'options', 'head']);
// package -> how its import makes an application or router: called (`express()`), constructed (`new Koa()`), or a member
// called (`express.Router()`). A named import of `Router` from express is a router factory called bare.
const WEB_PACKAGES = new Map([
  ['express', { call: true, members: new Set(['Router']), named: new Set(['Router']) }],
  ['fastify', { call: true, members: new Set(), named: new Set(['fastify']) }],
  ['koa', { construct: true, members: new Set(), named: new Set() }],
  ['koa-router', { construct: true, members: new Set(), named: new Set() }],
  ['@koa/router', { construct: true, members: new Set(), named: new Set() }],
]);

/** Names `code` binds, at any level, only to a web application or router of an imported framework. Pure. */
export function establishedWebReceivers(ir, code) {
  const factories = new Map(); // local -> { pkg, how: 'call'|'construct'|'members'|'named' }
  let imports = [];
  try { imports = extractJsFacts(ir.file || 'a.ts', String(code || '')).imports || []; } catch { imports = []; }
  for (const imp of imports) {
    const pkg = WEB_PACKAGES.get(imp.source);
    if (!pkg) continue;
    if (imp.kind === 'named') { if (pkg.named.has(imp.imported)) factories.set(imp.local, { pkg: imp.source, named: true }); }
    else factories.set(imp.local, { pkg: imp.source, named: false });
  }
  if (!factories.size) return new Set();
  const isFramework = (src) => {
    if (!src || src.kind !== 'call') return false;
    const c = src.callee;
    if (c && c.kind === 'ident' && factories.has(c.name)) {
      const f = factories.get(c.name); const pkg = WEB_PACKAGES.get(f.pkg);
      return f.named || (src.isNew ? !!pkg.construct : !!pkg.call);
    }
    if (c && c.kind === 'member' && c.object && c.object.kind === 'ident' && factories.has(c.object.name) && !factories.get(c.object.name).named) {
      return WEB_PACKAGES.get(factories.get(c.object.name).pkg).members.has(c.prop);
    }
    return false;
  };
  const good = new Set(); const bad = new Set();
  for (const fn of ir.functions) {
    for (const p of paramNames(fn)) bad.add(p);
    for (const n of nodesOf(fn)) {
      if (!n || n.kind !== 'assign' || typeof n.target !== 'string') continue;
      (isFramework(n.source) ? good : bad).add(n.target);
    }
  }
  for (const name of bad) good.delete(name);
  return good;
}

export function canonicalizeRegisteredHandlers(ir, code) {
  if (!ir || !Array.isArray(ir.functions)) return ir;
  const byQid = new Map(ir.functions.map((fn) => [fn.qid, fn]));
  const byName = new Map();
  for (const fn of ir.functions) { if (!byName.has(fn.name)) byName.set(fn.name, []); byName.get(fn.name).push(fn); }
  const handlers = new Map(); // handler fn -> { receiver name, function the registration is written in }
  for (const fn of ir.functions) for (const n of nodesOf(fn)) {
    const call = n && n.kind === 'call' ? n : n && n.source && n.source.kind === 'call' ? n.source : null;
    const c = call && call.callee;
    if (!c || c.kind !== 'member' || !c.object || c.object.kind !== 'ident' || !ROUTE_VERBS.has(c.prop)) continue;
    const args = call.args || [];
    if (!args.length || args[0].kind !== 'literal' || typeof args[0].value !== 'string' || !args[0].value.startsWith('/')) continue;
    for (const arg of args.slice(1)) {
      let h = null;
      if (arg && arg.kind === 'function-value' && byQid.has(arg.qid)) h = byQid.get(arg.qid);
      else if (arg && arg.kind === 'ident' && (byName.get(arg.name) || []).length === 1) h = byName.get(arg.name)[0];
      if (h) handlers.set(h, { receiver: c.object.name, inScope: fn });
    }
  }
  let web = null;
  for (const [fn, reg] of handlers) {
    const params = paramNames(fn);
    if (params.length >= 2 && params.length <= 4) { readParamAsRequest(ir, fn, params.length === 4 ? params[1] : params[0], 'route-registration'); continue; }
    if (params.length !== 1 || paramNames(reg.inScope).includes(reg.receiver)) continue;
    if (web === null) web = code == null ? new Set() : establishedWebReceivers(ir, code);
    if (web.has(reg.receiver)) readParamAsRequest(ir, fn, params[0], 'route-registration');
  }
  return ir;
}

// `aliases`: a name read as another (an identifier, and the head of a dotted callee). `calls` (optional): a name whose CALL is
// read as a qualified API, the bare callee and the head of a dotted one; it wins over `aliases` for callees.
function rewrite(node, aliases, depth, calls) {
  if (!node || typeof node !== 'object' || depth > 200) return;
  if (Array.isArray(node)) { for (const x of node) rewrite(x, aliases, depth + 1, calls); return; }
  if (typeof node.callee === 'string') {
    const dot = node.callee.indexOf('.');
    const head = dot < 0 ? node.callee : node.callee.slice(0, dot);
    const rest = dot < 0 ? '' : node.callee.slice(dot);
    if (calls && calls.has(head)) node.callee = calls.get(head) + rest;
    else if (dot >= 0 && aliases.has(head)) node.callee = aliases.get(head) + rest;
  }
  if (node.kind === 'ident' && typeof node.name === 'string' && aliases.has(node.name)) node.name = aliases.get(node.name);
  for (const k of Object.keys(node)) {
    if (k === 'succ' || k === 'pred') continue;
    const v = node[k];
    if (v && typeof v === 'object') rewrite(v, aliases, depth + 1, calls);
  }
}

/**
 * Rewrite the import aliases of one Python file's IR in place: module aliases (`import requests as r`) and aliased from-imports
 * (`from subprocess import run as launch`). `opts.projectModules` (a Set) names the project's own modules, whose imports are left
 * to the module resolver. Returns the IR.
 */
export function canonicalizePythonModuleAliases(ir, code, opts = {}) {
  if (!ir || !Array.isArray(ir.functions)) return ir;
  const aliases = pythonModuleAliases(code);
  const calls = new Map();
  for (const [alias, b] of pythonFromImportAliases(code, ir, opts.projectModules)) {
    if (aliases.has(alias)) continue;
    aliases.set(alias, b.qualified);
    calls.set(alias, b.qualified);
  }
  if (!aliases.size) return ir;
  for (const fn of ir.functions) {
    const nodes = fn && fn.cfg && fn.cfg.nodes;
    if (!nodes) continue;
    for (const n of (typeof nodes.values === 'function' ? nodes.values() : Object.values(nodes))) rewrite(n, aliases, 0, calls);
    // `fn.calls` is derived from the CFG before this runs; its callee names are rewritten the same way.
    for (const c of fn.calls || []) rewrite(c, aliases, 0, calls);
  }
  return ir;
}

// ---- from-import bindings ---------------------------------------------------------------------------------------------------
//
// `from subprocess import run as launch` binds `launch` to a member of a module. Every model is written against the member's
// own name, so the alias made each of them invisible: a shell command built from request input and run through the alias was
// not reported where the same line written with the module's name was. One mechanism reads every import binding of the file (from the stdlib parser's record
// when there is one, otherwise from the source text, parenthesized and continued imports included) and rewrites an aliased
// member back to what it names: a call of the alias becomes a call of `module.member` (so a model keyed on either the member
// or the module applies), and a read of the alias becomes a read of that qualified name (the framework request object reads
// back as `request`, the name its sources are written against; any other module's `request` stays qualified). Left alone: a
// binding the file also defines, assigns, or takes as a parameter (the local wins), a name two imports bind differently, an import of a project module (the
// module resolver links those), a relative import, and an import without `as` (the call already carries the member's name).

/** Import bindings of `code` read from the text: `[{kind, module, name, asname, level, line}]`. Pure. */
export function parsePythonImports(code) {
  const lines = String(code || '').split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const startLine = i + 1;
    let stmt = lines[i].replace(/#.*$/, '');
    if (!/^[ \t]*(?:from|import)[ \t]/.test(stmt)) continue;
    // A parenthesized name list runs to its closing parenthesis; a trailing backslash continues the statement.
    if (/\(/.test(stmt) && !/\)/.test(stmt)) {
      while (i + 1 < lines.length && !/\)/.test(stmt)) stmt += ' ' + lines[++i].replace(/#.*$/, '');
    }
    while (/\\[ \t]*$/.test(stmt) && i + 1 < lines.length) stmt = stmt.replace(/\\[ \t]*$/, ' ') + lines[++i].replace(/#.*$/, '');
    let m = /^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(.+)$/.exec(stmt);
    if (m) {
      const list = m[3].replace(/[()]/g, ' ').split(',').map((s) => s.trim()).filter(Boolean);
      for (const item of list) {
        const mm = /^([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?$/.exec(item);
        if (mm) out.push({ kind: 'from', module: m[2], name: mm[1], asname: mm[2] || null, level: m[1].length, line: startLine });
      }
      continue;
    }
    m = /^[ \t]*import[ \t]+(.+)$/.exec(stmt);
    if (m) {
      for (const item of m[1].split(',').map((s) => s.trim()).filter(Boolean)) {
        const mm = /^([A-Za-z_][\w.]*)(?:\s+as\s+([A-Za-z_]\w*))?$/.exec(item);
        if (mm) out.push({ kind: 'module', module: mm[1], name: null, asname: mm[2] || null, level: 0, line: startLine });
      }
    }
  }
  return out;
}

const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// The text form of "the file binds this name other than by importing it": an assignment, a loop target, a parameter, a with
// target, a def or a class of that name. Used only when the stdlib parser's record of bound names is absent.
function reboundInText(code, name) {
  const a = escRe(name);
  return new RegExp(`(?:^|[\\s,(])${a}[ \\t]*(?::[^=\\n]*)?=[^=]|\\bfor[ \\t]+[^\\n]*\\b${a}\\b[^\\n]*\\bin\\b|\\bdef[ \\t]+\\w+[ \\t]*\\([^)]*\\b${a}\\b|\\bas[ \\t]+${a}[ \\t]*:|^[ \\t]*(?:async[ \\t]+)?(?:def|class)[ \\t]+${a}\\b`, 'm').test(code);
}

// The frameworks whose `request` is the incoming request: an alias of it reads back as `request`, the name every request
// source is written against. Any other module's `request` stays qualified, so it never becomes the framework's.
const REQUEST_FRAMEWORKS = new Set(['flask', 'quart', 'bottle']);

/**
 * Aliased from-import bindings of one file that a call or read should be read through: alias -> { module, name, qualified }. `ir` supplies the stdlib parser's `imports` and `boundNames` when present; `projectModules` names the top-level
 * modules and packages of the project being scanned. Pure.
 */
export function pythonFromImportAliases(code, ir, projectModules) {
  const text = String(code || '');
  const imports = ir && Array.isArray(ir.imports) ? ir.imports : parsePythonImports(text);
  const bound = ir && Array.isArray(ir.boundNames) ? new Set(ir.boundNames) : null;
  const project = projectModules instanceof Set ? projectModules : new Set();
  const seen = new Map(); const dropped = new Set();
  for (const imp of imports) {
    const local = imp.asname || (imp.kind === 'module' ? imp.module.split('.')[0] : imp.name);
    const key = imp.kind === 'from' ? `${imp.level}:${imp.module}:${imp.name}` : `m:${imp.module}`;
    if (seen.has(local) && seen.get(local).key !== key) dropped.add(local);
    if (!seen.has(local)) seen.set(local, { ...imp, key });
  }
  const out = new Map();
  for (const [local, imp] of seen) {
    if (dropped.has(local) || imp.kind !== 'from' || !imp.asname || imp.asname === imp.name) continue;
    if (imp.level > 0 || !imp.module || project.has(imp.module.split('.')[0])) continue;
    if (bound ? bound.has(local) : reboundInText(text, local)) continue;
    const isRequest = imp.name === 'request' && REQUEST_FRAMEWORKS.has(imp.module.split('.')[0]);
    out.set(local, { module: imp.module, name: imp.name, qualified: isRequest ? 'request' : `${imp.module}.${imp.name}` });
  }
  return out;
}

/** The top-level module and package names a set of project Python files can be imported as. Pure. */
export function pythonProjectModules(files) {
  const out = new Set();
  for (const f of files || []) {
    for (const seg of String(f).replace(/\\/g, '/').split('/')) {
      const stem = seg.replace(/\.py$/i, '');
      if (/^[A-Za-z_]\w*$/.test(stem) && stem !== '__init__') out.add(stem);
    }
  }
  return out;
}
