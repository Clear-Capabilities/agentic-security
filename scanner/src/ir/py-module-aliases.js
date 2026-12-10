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
  if (!aliases.size) return ir;
  for (const fn of ir.functions) {
    const nodes = fn && fn.cfg && fn.cfg.nodes;
    if (!nodes) continue;
    for (const n of (typeof nodes.values === 'function' ? nodes.values() : Object.values(nodes))) rewrite(n, aliases, 0);
  }
  return ir;
}
