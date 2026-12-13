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
export function canonicalizeRequestTypedParams(ir) {
  if (!ir || !Array.isArray(ir.functions)) return ir;
  for (const fn of ir.functions) {
    const types = fn && fn.paramTypes; const params = fn && fn.params;
    if (!types || !Array.isArray(params) || !fn.cfg || !fn.cfg.nodes) continue;
    const named = params.filter((p) => typeof p === 'string' && typeof types[p] === 'string' && REQUEST_TYPES.test(types[p].trim()));
    if (named.length !== 1 || CONVENTIONAL.has(named[0]) || params.includes('req')) continue;
    const aliases = new Map([[named[0], 'req']]);
    const nodes = fn.cfg.nodes;
    for (const n of (typeof nodes.values === 'function' ? nodes.values() : Object.values(nodes))) rewrite(n, aliases, 0);
    fn.requestParamAlias = { from: named[0], to: 'req' };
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
