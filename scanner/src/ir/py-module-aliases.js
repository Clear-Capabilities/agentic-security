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
const REQUEST_FROM = /^[ \t]*from[ \t]+(?:flask|quart|bottle)[ \t]+import[ \t]+\(?([^\n#]*)/gm;
export function pythonRequestAliases(code) {
  const out = new Map(); const text = String(code || '');
  for (const m of text.matchAll(REQUEST_FROM)) {
    for (const part of m[1].split(',')) {
      const a = /^\s*request\s+as\s+([A-Za-z_]\w*)\s*\)?\s*$/.exec(part);
      if (!a || a[1] === 'request') continue;
      const alias = a[1];
      const rebound = new RegExp(`(?:^|[\\s,(])${alias}[ \\t]*(?::[^=\\n]*)?=[^=]|\\bfor[ \\t]+[^\\n]*\\b${alias}\\b[^\\n]*\\bin\\b|\\bdef[ \\t]+\\w+[ \\t]*\\([^)]*\\b${alias}\\b`, 'm');
      if (!rebound.test(text)) out.set(alias, 'request');
    }
  }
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
// A handler with four parameters is an error handler (`(err, req, res, next)`): its request is the second. A function with
// fewer than two parameters is not treated as a handler, since a one-argument callback after a path is too common elsewhere.
const ROUTE_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'all', 'use', 'options', 'head']);
export function canonicalizeRegisteredHandlers(ir) {
  if (!ir || !Array.isArray(ir.functions)) return ir;
  const byQid = new Map(ir.functions.map((fn) => [fn.qid, fn]));
  const byName = new Map();
  for (const fn of ir.functions) { if (!byName.has(fn.name)) byName.set(fn.name, []); byName.get(fn.name).push(fn); }
  const handlers = new Set();
  for (const fn of ir.functions) for (const n of nodesOf(fn)) {
    const call = n && n.kind === 'call' ? n : n && n.source && n.source.kind === 'call' ? n.source : null;
    const c = call && call.callee;
    if (!c || c.kind !== 'member' || !c.object || c.object.kind !== 'ident' || !ROUTE_VERBS.has(c.prop)) continue;
    const args = call.args || [];
    if (!args.length || args[0].kind !== 'literal' || typeof args[0].value !== 'string' || !args[0].value.startsWith('/')) continue;
    for (const arg of args.slice(1)) {
      if (arg && arg.kind === 'function-value' && byQid.has(arg.qid)) handlers.add(byQid.get(arg.qid));
      else if (arg && arg.kind === 'ident' && (byName.get(arg.name) || []).length === 1) handlers.add(byName.get(arg.name)[0]);
    }
  }
  for (const fn of handlers) {
    const params = paramNames(fn);
    if (params.length < 2 || params.length > 4) continue;
    readParamAsRequest(ir, fn, params.length === 4 ? params[1] : params[0], 'route-registration');
  }
  return ir;
}

function rewrite(node, aliases, depth) {
  if (!node || typeof node !== 'object' || depth > 200) return;
  if (Array.isArray(node)) { for (const x of node) rewrite(x, aliases, depth + 1); return; }
  if (typeof node.callee === 'string') {
    const dot = node.callee.indexOf('.');
    const head = dot < 0 ? null : node.callee.slice(0, dot);
    if (head && aliases.has(head)) node.callee = aliases.get(head) + node.callee.slice(dot);
  }
  if (node.kind === 'ident' && typeof node.name === 'string' && aliases.has(node.name)) node.name = aliases.get(node.name);
  for (const k of Object.keys(node)) {
    if (k === 'succ' || k === 'pred') continue;
    const v = node[k];
    if (v && typeof v === 'object') rewrite(v, aliases, depth + 1);
  }
}

/** Rewrite the module aliases of one Python file's IR in place. Returns the IR. */
export function canonicalizePythonModuleAliases(ir, code) {
  if (!ir || !Array.isArray(ir.functions)) return ir;
  const aliases = pythonModuleAliases(code);
  for (const [alias, name] of pythonRequestAliases(code)) if (!aliases.has(alias)) aliases.set(alias, name);
  if (!aliases.size) return ir;
  for (const fn of ir.functions) {
    const nodes = fn && fn.cfg && fn.cfg.nodes;
    if (!nodes) continue;
    for (const n of (typeof nodes.values === 'function' ? nodes.values() : Object.values(nodes))) rewrite(n, aliases, 0);
  }
  return ir;
}
