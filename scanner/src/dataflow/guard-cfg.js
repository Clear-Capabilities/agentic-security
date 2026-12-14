// Guard dominance on a statement-level control-flow graph, for JavaScript and TypeScript.
//
// `guard-dominance.js` decides from text order and brace depth whether a guard-shaped check protects a sink. That misreads
// structure: an `else if` check skipped when an earlier branch runs, a `case` that falls through past a check, a brace-less
// loop body, an HTTP error response with no `return` after it (execution continues), a `catch` that leaves (the check does
// protect what follows the `try`). This module answers the question on a graph built from the parsed function instead:
//
//   every path from the function's entry to the sink passes through the guard's PASSING outcome, and no node on a path from
//   that outcome to the sink binds a name the guard checked (plain, destructuring, loop, catch or declaration binding, or a
//   write to the member path the guard read).
//
// The passing outcome of a conditional is the edge the sink is only reachable through, so polarity is not judged (an
// `if (allowed) { return }` still reads like a guard, as before). A straight-line check passes on its normal completion; its
// exception edge is a failing outcome, which matters inside a `try` whose `catch` falls through.
//
// Scope: one function at a time. The guard and the sink must be in the same innermost function; a guard in a helper or a
// callback, a sink in a callback, a file that does not parse or is too large, and a position the graph cannot place all
// return null, and the caller keeps its statement-order rules for that case (never "guarded"). Exceptions: every node whose
// own expression can throw (a call, `new`, `await`, a member access, a destructuring) has an edge to the innermost handler.
// `finally` is copied once per continuation (normal, return, break, continue, exception), so an early return through a
// `finally` still leaves. Calls that do not return are not modelled except `process.exit(..)`: `res.status(403).send()` and
// `next(err)` continue to the next statement unless a `return` follows. Pure: lines in, verdict out.

import { parse } from '@babel/parser';

export const CFG_FILE = /\.(?:[cm]?jsx?|[cm]?tsx?)$/i;
const MAX_TEXT = 1_000_000;

// ---------------------------------------------------------------------------------------------------------------------------
// Parsing (cached per lines array, and per text for callers that rebuild the array)

const byLines = new WeakMap();
const byText = new Map();
function parseLines(lines, file) {
  if (byLines.has(lines)) return byLines.get(lines);
  const text = lines.join('\n');
  const key = `${/\.[cm]?ts$/i.test(file) ? 'ts' : 'js'}\0${text}`;
  let ast = byText.get(key);
  if (ast === undefined) {
    ast = null;
    if (text.length <= MAX_TEXT) {
      const ts = /\.[cm]?ts$/i.test(file);
      const opts = (plugins) => ({ sourceType: 'unambiguous', errorRecovery: false, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowImportExportEverywhere: true, allowSuperOutsideMethod: true, allowUndeclaredExports: true, plugins });
      const tries = ts ? [['typescript', 'decorators-legacy']] : [['typescript', 'jsx', 'decorators-legacy'], ['jsx', 'decorators-legacy']];
      for (const p of tries) { try { ast = parse(text, opts(p)); break; } catch { ast = null; } }
    }
    byText.set(key, ast);
    if (byText.size > 16) byText.delete(byText.keys().next().value);
  }
  byLines.set(lines, ast);
  return ast;
}

// ---------------------------------------------------------------------------------------------------------------------------
// AST helpers

const isFn = (n) => !!n && /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod|ClassPrivateMethod)$/.test(n.type);
const SKIP_KEYS = new Set(['loc', 'start', 'end', 'extra', 'leadingComments', 'trailingComments', 'innerComments', 'range', 'typeAnnotation', 'returnType', 'typeParameters', 'superTypeParameters', 'typeArguments', 'decorators']);
function children(n) {
  const out = [];
  for (const k of Object.keys(n)) {
    if (SKIP_KEYS.has(k)) continue;
    const v = n[k];
    if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === 'string') out.push(c); }
    else if (v && typeof v.type === 'string') out.push(v);
  }
  return out;
}
const posLE = (a, b) => a.line < b.line || (a.line === b.line && a.column <= b.column);
const contains = (n, p) => !!n && !!n.loc && posLE(n.loc.start, p) && posLE(p, n.loc.end) && !(n.loc.end.line === p.line && n.loc.end.column === p.column);
const size = (n) => (n.end ?? 0) - (n.start ?? 0);

/** Innermost function (or the Program) containing position p, with the chain of AST ancestors from the root to the deepest node containing p. */
function ancestry(ast, p) {
  const chain = [ast.program];
  let cur = ast.program;
  for (;;) {
    const next = children(cur).find((c) => contains(c, p));
    if (!next) break;
    chain.push(next); cur = next;
  }
  return chain;
}
const innermostFn = (chain) => { for (let i = chain.length - 1; i >= 0; i--) if (isFn(chain[i]) || chain[i].type === 'Program') return chain[i]; return chain[0]; };

/** Walk n without entering nested functions or classes; visit(node, parent, key). */
function walkOwn(n, visit, parent = null, key = null) {
  if (!n || typeof n.type !== 'string') return;
  if (parent && (isFn(n) || n.type === 'ClassExpression' || n.type === 'ClassDeclaration' || n.type === 'ClassBody')) { visit(n, parent, key, true); return; }
  if (visit(n, parent, key, false) === false) return;
  for (const k of Object.keys(n)) {
    if (SKIP_KEYS.has(k)) continue;
    const v = n[k];
    if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === 'string') walkOwn(c, visit, n, k); }
    else if (v && typeof v.type === 'string') walkOwn(v, visit, n, k);
  }
}

const unwrap = (e) => { while (e && /^(?:TSAsExpression|TSNonNullExpression|TSTypeAssertion|TSSatisfiesExpression|ParenthesizedExpression|AwaitExpression)$/.test(e.type)) e = e.expression || e.argument; return e; };

/** The dotted path of a non-computed member chain rooted at an identifier (`opts.url`), `root.*` for a computed one, or null. */
function memberPath(e) {
  const parts = [];
  let cur = e;
  while (cur && (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression')) {
    parts.unshift(cur.computed ? '*' : (cur.property.name ?? cur.property.value ?? '*'));
    cur = unwrap(cur.object);
  }
  if (!cur || cur.type !== 'Identifier') return null;
  const star = parts.indexOf('*');
  return [cur.name, ...(star >= 0 ? parts.slice(0, star + 1) : parts)].join('.');
}

/** Names and member paths a binding target (pattern or member) writes. */
function patternTargets(p, out) {
  if (!p) return out;
  switch (p.type) {
    case 'Identifier': out.names.add(p.name); break;
    case 'ObjectPattern': for (const prop of p.properties) patternTargets(prop.type === 'RestElement' ? prop.argument : prop.value, out); break;
    case 'ArrayPattern': for (const el of p.elements) patternTargets(el, out); break;
    case 'AssignmentPattern': patternTargets(p.left, out); break;
    case 'RestElement': patternTargets(p.argument, out); break;
    case 'TSParameterProperty': patternTargets(p.parameter, out); break;
    case 'MemberExpression': case 'OptionalMemberExpression': { const mp = memberPath(p); if (mp) out.paths.add(mp); break; }
    default: { const u = unwrap(p); if (u && u !== p) patternTargets(u, out); }
  }
  return out;
}

/** What a CFG node's own code binds: plain names and member paths. Nested functions are not entered (their parameters are theirs). */
function bindingsOf(own) {
  const out = { names: new Set(), paths: new Set() };
  for (const n of own) {
    walkOwn(n, (x, parent, key, nested) => {
      if (nested) { if ((x.type === 'FunctionDeclaration' || x.type === 'ClassDeclaration') && x.id) out.names.add(x.id.name); return; }
      if (x.type === 'VariableDeclarator') patternTargets(x.id, out);
      else if (x.type === 'AssignmentExpression') patternTargets(x.left, out);
      else if (x.type === 'UpdateExpression') patternTargets(x.argument, out);
      else if (x.type === 'UnaryExpression' && x.operator === 'delete') patternTargets(x.argument, out);
      else if (x.type === 'CatchParam') patternTargets(x.param, out);
      else if (x.type === 'ForHead' && x.left.type !== 'VariableDeclaration') patternTargets(x.left, out);
      return true;
    });
  }
  return out;
}

/** Identifiers READ by some code: bare names and the member paths rooted at them. Property keys and nested-function parameters are not reads. */
function readsOf(own) {
  const names = new Set(); const paths = new Set();
  for (const n of own) {
    const visit = (x, parent, key, local) => {
      if (isFn(x)) {
        const inner = new Set(local);
        for (const prm of x.params || []) for (const nm of patternTargets(prm, { names: new Set(), paths: new Set() }).names) inner.add(nm);
        walk(x.body, x, 'body', inner);
        return;
      }
      if ((x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') && !(parent && (parent.type === 'MemberExpression' || parent.type === 'OptionalMemberExpression') && key === 'object')) {
        const mp = memberPath(x);
        if (mp && !local.has(mp.split('.')[0])) paths.add(mp);
      }
      if (x.type === 'Identifier') {
        if (parent && (parent.type === 'MemberExpression' || parent.type === 'OptionalMemberExpression') && key === 'property' && !parent.computed) return;
        if (parent && (parent.type === 'ObjectProperty' || parent.type === 'ClassProperty' || parent.type === 'ObjectMethod') && key === 'key' && !parent.computed) return;
        if (local.has(x.name)) return;
        names.add(x.name);
        const bare = !(parent && (parent.type === 'MemberExpression' || parent.type === 'OptionalMemberExpression') && key === 'object');
        if (bare) paths.add(x.name);
      }
      for (const k of Object.keys(x)) {
        if (SKIP_KEYS.has(k)) continue;
        const v = x[k];
        if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === 'string') visit(c, x, k, local); }
        else if (v && typeof v.type === 'string') visit(v, x, k, local);
      }
    };
    const walk = (x, parent, key, local) => visit(x, parent, key, local);
    walk(n, null, null, new Set());
  }
  return { names, paths };
}

const THROWS = /^(?:CallExpression|OptionalCallExpression|NewExpression|AwaitExpression|MemberExpression|OptionalMemberExpression|TaggedTemplateExpression|YieldExpression|ObjectPattern|ArrayPattern|ThrowStatement|ImportExpression)$/;
function mayThrow(own) {
  let t = false;
  for (const n of own) walkOwn(n, (x, p, k, nested) => { if (nested) return; if (THROWS.test(x.type)) t = true; return !t; });
  return t;
}
function hasCall(own) {
  let c = false;
  for (const n of own) walkOwn(n, (x, p, k, nested) => { if (nested) return; if (/^(?:CallExpression|OptionalCallExpression|NewExpression|TaggedTemplateExpression)$/.test(x.type)) c = true; return !c; });
  return c;
}
const isExitCall = (stmt) => {
  if (stmt.type !== 'ExpressionStatement') return false;
  const e = unwrap(stmt.expression);
  return !!e && e.type === 'CallExpression' && memberPath(e.callee) === 'process.exit';
};

// ---------------------------------------------------------------------------------------------------------------------------
// The graph

class Graph {
  constructor() { this.nodes = []; this.entry = null; this.exit = null; this.ifs = new Map(); this.byAst = new Map(); }
  add(kind, ast, own, range) {
    const n = { id: this.nodes.length, kind, ast, own, range, succ: [] };
    this.nodes.push(n);
    if (ast) { if (!this.byAst.has(ast)) this.byAst.set(ast, []); this.byAst.get(ast).push(n.id); }
    return n;
  }
  edge(from, to, kind = 'normal') { if (to !== null && to !== undefined) from.succ.push({ to, kind }); }
}

class Unsupported extends Error {}

/**
 * Build the graph of one function body. Continuation style: build(stmt, next, ctx) returns the id of the statement's first node,
 * given the id control goes to when the statement completes normally. `ctx` resolves return, break, continue and the exception
 * handler, each through any `finally` copies in between.
 */
function buildGraph(fnNode) {
  const g = new Graph();
  g.exit = g.add('exit', null, [], null).id;
  const top = {
    ret: () => g.exit,
    brk: (label) => { throw new Unsupported(`break ${label || ''}`); },
    cont: (label) => { throw new Unsupported(`continue ${label || ''}`); },
    exc: () => g.exit,
  };

  const simple = (stmt, own, next, ctx, { normal = true, target = null } = {}) => {
    const n = g.add('stmt', stmt, own, stmt);
    if (normal) g.edge(n, next);
    if (target !== null) g.edge(n, target, 'jump');
    if (mayThrow(own)) g.edge(n, ctx.exc(), 'exc');
    return n.id;
  };
  const list = (stmts, next, ctx) => { for (let i = stmts.length - 1; i >= 0; i--) next = build(stmts[i], next, ctx); return next; };

  const loopCtx = (ctx, brk, cont, labels) => ({
    ...ctx,
    brk: (label) => (!label || labels.includes(label) ? brk : ctx.brk(label)),
    cont: (label) => (!label || labels.includes(label) ? cont : ctx.cont(label)),
  });

  function build(s, next, ctx, labels = []) {
    switch (s.type) {
      case 'BlockStatement': case 'StaticBlock': return list(s.body, next, ctx);
      case 'EmptyStatement': case 'DebuggerStatement': return next;
      case 'ExpressionStatement':
        if (isExitCall(s)) { const n = g.add('stmt', s, [s.expression], s); g.edge(n, g.exit, 'jump'); return n.id; }
        return simple(s, [s.expression], next, ctx);
      case 'VariableDeclaration': return simple(s, [s], next, ctx);
      case 'FunctionDeclaration': case 'ClassDeclaration': case 'TSInterfaceDeclaration': case 'TSTypeAliasDeclaration': case 'TSEnumDeclaration': case 'TSDeclareFunction': case 'TSModuleDeclaration':
      case 'ImportDeclaration': case 'ExportAllDeclaration':
        return simple(s, [], next, ctx);
      case 'ExportNamedDeclaration': case 'ExportDefaultDeclaration':
        if (s.declaration && s.declaration.type === 'VariableDeclaration') return build(s.declaration, next, ctx);
        return simple(s, s.declaration && !/Declaration$/.test(s.declaration.type) ? [s.declaration] : [], next, ctx);
      case 'ReturnStatement': return simple(s, s.argument ? [s.argument] : [], next, ctx, { normal: false, target: ctx.ret() });
      case 'ThrowStatement': { const n = g.add('stmt', s, [s.argument], s); g.edge(n, ctx.exc(), 'exc'); return n.id; }
      case 'BreakStatement': return simple(s, [], next, ctx, { normal: false, target: ctx.brk(s.label && s.label.name) });
      case 'ContinueStatement': return simple(s, [], next, ctx, { normal: false, target: ctx.cont(s.label && s.label.name) });
      case 'LabeledStatement': {
        const ls = [...labels, s.label.name];
        if (/Statement$/.test(s.body.type) && /^(?:For|ForIn|ForOf|While|DoWhile)Statement$/.test(s.body.type)) return build(s.body, next, ctx, ls);
        return build(s.body, next, { ...ctx, brk: (label) => (label === s.label.name ? next : ctx.brk(label)) }, []);
      }
      case 'IfStatement': {
        // A join node of its own, so "a branch completes normally" (reaches the join) is never confused with a return to the exit.
        const join = g.add('join', null, [], null);
        g.edge(join, next);
        const t = g.add('test', s, [s.test], s.test);
        const cons = build(s.consequent, join.id, ctx);
        const alt = s.alternate ? build(s.alternate, join.id, ctx) : join.id;
        g.edge(t, cons, 'true'); g.edge(t, alt, 'false');
        if (mayThrow([s.test])) g.edge(t, ctx.exc(), 'exc');
        g.ifs.set(s, { test: t.id, next: join.id, cons, alt });
        return t.id;
      }
      case 'WhileStatement': {
        const t = g.add('test', s, [s.test], s.test);
        const body = build(s.body, t.id, loopCtx(ctx, next, t.id, labels));
        g.edge(t, body, 'true'); g.edge(t, next, 'false');
        if (mayThrow([s.test])) g.edge(t, ctx.exc(), 'exc');
        return t.id;
      }
      case 'DoWhileStatement': {
        const t = g.add('test', s, [s.test], s.test);
        const body = build(s.body, t.id, loopCtx(ctx, next, t.id, labels));
        g.edge(t, body, 'true'); g.edge(t, next, 'false');
        if (mayThrow([s.test])) g.edge(t, ctx.exc(), 'exc');
        return body;
      }
      case 'ForStatement': {
        const t = g.add('test', s, s.test ? [s.test] : [], s.test || null);
        const upd = s.update ? g.add('stmt', s, [s.update], s.update) : null;
        const contTarget = upd ? upd.id : t.id;
        if (upd) { g.edge(upd, t.id); if (mayThrow([s.update])) g.edge(upd, ctx.exc(), 'exc'); }
        const body = build(s.body, contTarget, loopCtx(ctx, next, contTarget, labels));
        g.edge(t, body, 'true');
        if (s.test) { g.edge(t, next, 'false'); if (mayThrow([s.test])) g.edge(t, ctx.exc(), 'exc'); }
        if (!s.init) return t.id;
        const init = g.add('stmt', s, [s.init], s.init);
        g.edge(init, t.id);
        if (mayThrow([s.init])) g.edge(init, ctx.exc(), 'exc');
        return init.id;
      }
      case 'ForInStatement': case 'ForOfStatement': {
        const right = g.add('stmt', s, [s.right], s.right);
        const head = g.add('test', s, [{ type: 'ForHead', left: s.left }], s.left);
        const body = build(s.body, head.id, loopCtx(ctx, next, head.id, labels));
        g.edge(right, head.id); g.edge(right, ctx.exc(), 'exc');
        g.edge(head, body, 'true'); g.edge(head, next, 'false'); g.edge(head, ctx.exc(), 'exc');
        return right.id;
      }
      case 'SwitchStatement': {
        const d = g.add('stmt', s, [s.discriminant], s.discriminant);
        if (mayThrow([s.discriminant])) g.edge(d, ctx.exc(), 'exc');
        const inner = { ...ctx, brk: (label) => (!label || labels.includes(label) ? next : ctx.brk(label)) };
        const bodies = new Array(s.cases.length + 1); bodies[s.cases.length] = next;
        for (let i = s.cases.length - 1; i >= 0; i--) bodies[i] = list(s.cases[i].consequent, bodies[i + 1], inner);
        const def = s.cases.findIndex((c) => !c.test);
        let miss = def >= 0 ? bodies[def] : next;
        for (let i = s.cases.length - 1; i >= 0; i--) {
          if (!s.cases[i].test) continue;
          const t = g.add('test', s.cases[i], [s.cases[i].test], s.cases[i].test);
          g.edge(t, bodies[i], 'true'); g.edge(t, miss, 'false');
          if (mayThrow([s.cases[i].test])) g.edge(t, ctx.exc(), 'exc');
          miss = t.id;
        }
        g.edge(d, miss);
        return d.id;
      }
      case 'TryStatement': {
        // A `finally` is copied once per continuation that runs through it, so a return through it still leaves.
        const copies = new Map();
        const through = (target) => {
          if (!s.finalizer) return target;
          if (!copies.has(target)) copies.set(target, build(s.finalizer, target, ctx));
          return copies.get(target);
        };
        const wrapped = {
          ret: () => through(ctx.ret()),
          brk: (label) => through(ctx.brk(label)),
          cont: (label) => through(ctx.cont(label)),
          exc: () => through(ctx.exc()),
        };
        const after = through(next);
        let handlerEntry = null;
        if (s.handler) {
          const body = build(s.handler.body, after, wrapped);
          if (s.handler.param) {
            const p = g.add('stmt', s.handler, [{ type: 'CatchParam', param: s.handler.param, loc: s.handler.param.loc }], s.handler.param);
            g.edge(p, body);
            handlerEntry = p.id;
          } else handlerEntry = body;
        }
        const tryCtx = { ...wrapped, exc: () => (handlerEntry !== null ? handlerEntry : wrapped.exc()) };
        return build(s.block, after, tryCtx);
      }
      case 'WithStatement': throw new Unsupported('with');
      default:
        if (/Statement$|Declaration$/.test(s.type)) return simple(s, [], next, ctx);
        throw new Unsupported(s.type);
    }
  }

  const body = fnNode.type === 'Program' ? fnNode.body : (fnNode.body && fnNode.body.type === 'BlockStatement' ? fnNode.body.body : null);
  if (body === null) {
    // `(x) => expr`: one node.
    const n = g.add('stmt', fnNode.body, [fnNode.body], fnNode.body);
    g.edge(n, g.exit); if (mayThrow([fnNode.body])) g.edge(n, g.exit, 'exc');
    g.entry = g.add('entry', null, [], null).id; g.edge(g.nodes[g.entry], n.id);
    return g;
  }
  const first = list(body, g.exit, top);
  const entry = g.add('entry', null, [], null);
  g.edge(entry, first);
  g.entry = entry.id;
  return g;
}

const graphs = new WeakMap();
function graphOf(fnNode) {
  if (graphs.has(fnNode)) return graphs.get(fnNode);
  let g = null;
  try { g = buildGraph(fnNode); } catch (e) { if (!(e instanceof Unsupported)) throw e; g = null; }
  graphs.set(fnNode, g);
  return g;
}

/** Reachable node ids from `from`, never expanding `stop` nodes and skipping `cut` edges ("fromId>toId:index"). */
function reach(g, from, { stop = new Set(), cut = new Set() } = {}) {
  const seen = new Set(); const work = [...from];
  while (work.length) {
    const id = work.pop();
    if (seen.has(id)) continue;
    seen.add(id);
    if (stop.has(id)) continue;
    g.nodes[id].succ.forEach((e, i) => { if (!cut.has(`${id}:${i}`)) work.push(e.to); });
  }
  return seen;
}
function reachBack(g, targets, stop) {
  const pred = g.nodes.map(() => []);
  g.nodes.forEach((n) => n.succ.forEach((e) => pred[e.to].push(n.id)));
  const seen = new Set(); const work = [...targets];
  while (work.length) {
    const id = work.pop();
    if (seen.has(id)) continue;
    seen.add(id);
    if (stop.has(id)) continue;
    for (const p of pred[id]) work.push(p);
  }
  return seen;
}

// ---------------------------------------------------------------------------------------------------------------------------
// Placing the guard and the sink

const ownRangeContains = (n, p) => n.range && contains(n.range, p);
function nodesAt(g, p) {
  const hits = g.nodes.filter((n) => n.kind !== 'entry' && n.kind !== 'exit' && ownRangeContains(n, p));
  if (!hits.length) return [];
  const min = Math.min(...hits.map((n) => size(n.range)));
  return hits.filter((n) => size(n.range) === min);
}
/** Nodes of an AST statement (a statement built more than once inside `finally` copies has several). */
const copiesOf = (g, ast) => g.byAst.get(ast) || [];

/** The guard's nodes in the graph of its function, or null when it cannot be placed. */
function placeGuard(g, chain, p) {
  let nodes = nodesAt(g, p);
  if (!nodes.length) {
    // On a keyword (`if`, `while`, `switch`) or a brace: the statement's own test.
    for (let i = chain.length - 1; i >= 0 && !nodes.length; i--) {
      const a = chain[i];
      if (isFn(a)) break;
      const ids = copiesOf(g, a).filter((id) => g.nodes[id].kind === 'test');
      if (ids.length) nodes = ids.map((id) => g.nodes[id]);
    }
  }
  if (!nodes.length) return null;
  // Guard-shaped text inside a branch that starts on the guard's own line and never completes normally
  // (`if (!auth.ok) { note(..); return deny(..); }`) is that conditional's failing branch: judge the conditional.
  if (nodes[0].kind === 'stmt') {
    for (let i = chain.length - 1; i >= 0; i--) {
      const a = chain[i];
      if (isFn(a)) break;
      if (a.type !== 'IfStatement' || contains(a.test, p)) continue;
      if (a.loc.start.line !== p.line) break;
      const info = g.ifs.get(a);
      if (!info) break;
      const branch = contains(a.consequent, p) ? info.cons : info.alt;
      const r = reach(g, [branch], { stop: new Set([info.next, info.test]) });
      if (!r.has(info.next) && !r.has(info.test)) nodes = copiesOf(g, a).filter((id) => g.nodes[id].kind === 'test').map((id) => g.nodes[id]);
      break;
    }
  }
  return nodes;
}

/** A boolean computed into a name (`const ok = allowed.has(h)`): the guard is a later branch on that name. */
function booleanName(node, p) {
  const s = node.ast;
  if (node.kind !== 'stmt' || !s) return null;
  let id = null; let init = null;
  if (s.type === 'VariableDeclaration' && s.declarations.length === 1 && s.declarations[0].id.type === 'Identifier') { id = s.declarations[0].id.name; init = s.declarations[0].init; }
  else if (s.type === 'ExpressionStatement' && s.expression.type === 'AssignmentExpression' && s.expression.operator === '=' && s.expression.left.type === 'Identifier') { id = s.expression.left.name; init = s.expression.right; }
  if (!id || !init || !contains(init, p)) return null;
  const e = unwrap(init);
  const boolish = (e.type === 'BinaryExpression' && /^(?:===|!==|==|!=|<|>|<=|>=|in|instanceof)$/.test(e.operator))
    || (e.type === 'UnaryExpression' && e.operator === '!') || e.type === 'LogicalExpression'
    || ((e.type === 'CallExpression' || e.type === 'OptionalCallExpression') && /\.(?:has|includes|contains|startsWith|endsWith|test|match|matches|some|every)$/.test(memberPath(e.callee) || ''));
  return boolish ? id : null;
}

// ---------------------------------------------------------------------------------------------------------------------------
// The verdict

const result = (dominates, reason) => ({ dominates, reason: `cfg:${reason}` });

/**
 * @returns {{dominates:boolean, reason:string}|null} null when the graph cannot decide (the caller keeps its text rules).
 */
export function cfgGuardVerdict({ lines, guardIdx, sinkIdx, file, guardCol = null, sinkCol = null }) {
  if (!CFG_FILE.test(file || '')) return null;
  const ast = parseLines(lines, file);
  if (!ast) return null;
  const firstCol = (idx) => { const m = /\S/.exec(lines[idx] || ''); return m ? m.index : 0; };
  const gp = { line: guardIdx + 1, column: Number.isInteger(guardCol) ? guardCol : firstCol(guardIdx) };
  let gChain = ancestry(ast, gp);
  const fnNode = innermostFn(gChain);
  const g = graphOf(fnNode);
  if (!g) return null;
  // With no guard column the guard is placed only when one node starts on its line; otherwise the text rules locate it by shape.
  if (!Number.isInteger(guardCol)) {
    const starts = new Set(g.nodes.filter((n) => n.range && n.range.loc.start.line === guardIdx + 1).map((n) => n.range));
    if (starts.size !== 1) return null;
    gp.column = [...starts][0].loc.start.column;
    gChain = ancestry(ast, gp);
    if (innermostFn(gChain) !== fnNode) return null;
  }

  // The sink: at its column, or (column unknown) the nodes of the guard's function on the sink line that make a call.
  let sinkNodes;
  if (Number.isInteger(sinkCol)) {
    const sp = { line: sinkIdx + 1, column: sinkCol };
    if (innermostFn(ancestry(ast, sp)) !== fnNode) return null;
    sinkNodes = nodesAt(g, sp);
  } else {
    // Every call that starts on the sink line (else the smallest call spanning it) must belong to the guard's function; otherwise the
    // sink may be in a callback, which is out of scope here.
    const L = sinkIdx + 1; const starting = []; const covering = [];
    const visit = (n, fnOf) => {
      if (!n.loc || n.loc.start.line > L || n.loc.end.line < L) return;
      if (/^(?:CallExpression|OptionalCallExpression|NewExpression|TaggedTemplateExpression)$/.test(n.type)) (n.loc.start.line === L ? starting : covering).push({ n, fnOf });
      const f = isFn(n) ? n : fnOf;
      for (const c of children(n)) visit(c, f);
    };
    visit(ast.program, ast.program);
    const picked = starting.length ? starting : covering.sort((a, b) => size(a.n) - size(b.n)).slice(0, 1);
    const fns = new Set(picked.map((x) => x.fnOf));
    if (fns.size > 1 || (fns.size === 1 && !fns.has(fnNode))) return null;
    if (!fns.size && innermostFn(ancestry(ast, { line: L, column: firstCol(sinkIdx) })) !== fnNode) return null;
    const onLine = g.nodes.filter((n) => n.range && n.range.loc.start.line <= sinkIdx + 1 && n.range.loc.end.line >= sinkIdx + 1);
    const leaves = onLine.filter((n) => !onLine.some((m) => m !== n && contains(n.range, m.range.loc.start) && size(m.range) < size(n.range) && m.range.loc.start.line <= sinkIdx + 1));
    const calling = leaves.filter((n) => hasCall(n.own));
    sinkNodes = calling.length ? calling : leaves;
  }
  if (!sinkNodes.length) return null;

  let guardNodes = placeGuard(g, gChain, gp);
  if (!guardNodes) return null;

  // With the sink column unknown and the sink on the guard's line, the guard's own statement and its branches are not the sink.
  if (!Number.isInteger(sinkCol) && sinkIdx === guardIdx && guardNodes[0].kind === 'test') {
    const guardStmt = guardNodes[0].kind === 'test' ? guardNodes[0].ast : null;
    sinkNodes = sinkNodes.filter((n) => !guardNodes.includes(n) && !(guardStmt && guardStmt.type === 'IfStatement' && n.range && (contains(guardStmt.consequent, n.range.loc.start) || (guardStmt.alternate && contains(guardStmt.alternate, n.range.loc.start)))));
    // Only the check and its own branch on the line: the graph cannot say which is the sink, so the statement-order rules decide.
    if (!sinkNodes.length) return null;
  }

  // A straight-line guard on the sink line, column unknown: the other calling statements are the sink candidates, if there are any.
  if (!Number.isInteger(sinkCol) && sinkIdx === guardIdx && guardNodes[0].kind === 'stmt' && sinkNodes.some((n) => !guardNodes.includes(n))) sinkNodes = sinkNodes.filter((n) => !guardNodes.includes(n));
  // The guard is part of the sink's own statement (`fetch(safe(u))`, `if (ok(u) && fetch(u))`).
  // One statement over several lines (an array of rule objects, a long call) is not placed by the graph: the statement-order rules decide.
  if (sinkNodes.every((s) => guardNodes.includes(s))) return guardIdx === sinkIdx ? result(true, 'guard-in-sink-statement') : null;

  // A straight-line statement whose guard text is the test of a `?:` decides nothing by itself.
  const gAst = guardNodes[0].ast;
  if (guardNodes[0].kind === 'stmt') {
    let inTernary = false;
    walkOwn(gAst, (x, parent, key, nested) => { if (nested) return; if (x.type === 'ConditionalExpression' && contains(x.test, gp)) inTernary = true; return !inTernary; });
    if (inTernary) return result(false, 'guard-in-conditional-expression');
    // Guard-shaped text inside an object or array literal is data (a rule table, an options bag), not a check the statement makes:
    // the graph does not credit it, and the statement-order rules decide as before.
    let inLiteral = false;
    walkOwn(gAst, (x, parent, key, nested) => { if (nested) return; if ((x.type === 'ObjectExpression' || x.type === 'ArrayExpression') && contains(x, gp)) inLiteral = true; return !inLiteral; });
    if (inLiteral) return null;
  }

  // A computed boolean protects through a branch on it: judge each later branch that reads the name, keep the first that dominates.
  const boolName = booleanName(guardNodes[0], gp);
  let candidates = [guardNodes];
  let extraOwn = [];
  if (boolName) {
    const afterGuard = reach(g, guardNodes.map((n) => n.id));
    const branches = new Map();
    for (const n of g.nodes) {
      if (n.kind !== 'test' || !afterGuard.has(n.id) || !readsOf(n.own).names.has(boolName)) continue;
      if (!branches.has(n.ast)) branches.set(n.ast, []);
      branches.get(n.ast).push(n);
    }
    if (!branches.size) return result(false, 'result-never-branched-on');
    candidates = [...branches.values()];
    extraOwn = guardNodes[0].own;
  }

  let last = null;
  for (const gn of candidates) {
    if (boolName) {
      // Between computing the boolean and branching on it, nothing may rebind what the boolean was computed from (or the boolean).
      const bIds = new Set(gn.map((n) => n.id)); const sIds0 = new Set(guardNodes.map((n) => n.id));
      const fwd = reach(g, guardNodes.flatMap((n) => n.succ.filter((e) => e.kind !== 'exc').map((e) => e.to)), { stop: new Set([...bIds, ...sIds0]) });
      const back = reachBack(g, [...bIds], sIds0);
      const bReads = readsOf(guardNodes[0].own);
      if ([...fwd].some((id) => back.has(id) && !bIds.has(id) && !sIds0.has(id) && rebinds(bindingsOf(g.nodes[id].own), bReads, new Set()))) { last = result(false, 'guarded-value-rebound'); continue; }
    }
    const v = judge(g, gn, sinkNodes, extraOwn, { fnNode, guardPos: gp });
    if (v.dominates) return v;
    last = v;
  }
  return last;
}

/** Is every path from entry to every sink node forced through the guard's passing outcome, with the checked value never rebound? */
function judge(g, guardNodes, sinkNodes, extraOwn, { fnNode, guardPos }) {
  const gIds = new Set(guardNodes.map((n) => n.id));
  const sIds = sinkNodes.map((n) => n.id);
  const all = reach(g, [g.entry]);
  if (!sIds.some((id) => all.has(id))) return result(false, 'sink-unreachable');

  const reads = readsOf([...guardNodes[0].own, ...extraOwn]);
  const conditional = guardNodes[0].kind === 'test';
  // Outcome choices: a conditional passes on its true edge or its false edge (polarity is not judged); a straight-line check passes on normal completion.
  const choices = conditional ? ['true', 'false'] : ['normal'];
  let failure = 'guard-not-on-every-path';
  for (const passKind of choices) {
    const cut = new Set();
    for (const n of guardNodes) n.succ.forEach((e, i) => { if (e.kind === passKind || (passKind === 'normal' && e.kind === 'jump')) cut.add(`${n.id}:${i}`); });
    // A failing branch that overwrites the checked value with a literal (`if (bad(next)) { next = "/"; }`) neutralizes it.
    const stop = new Set();
    if (conditional && guardNodes[0].ast.type === 'IfStatement') {
      const ifs = guardNodes[0].ast;
      const failBranch = passKind === 'true' ? ifs.alternate : ifs.consequent;
      if (failBranch) for (const n of g.nodes) if (n.kind === 'stmt' && n.range && contains(failBranch, n.range.loc.start) && neutralizes(n, reads.names)) stop.add(n.id);
    }
    const r = reach(g, [g.entry], { cut, stop });
    if (sIds.some((id) => r.has(id))) {
      // Does any path reach the sink without touching the guard at all?
      const bypass = reach(g, [g.entry], { stop: gIds });
      if (sIds.some((id) => bypass.has(id))) {
        // A sink that runs before the guard keeps the statement-order rules' reason (the ledger and evidence readers know it).
        if (sinkNodes.some((sn) => sn.range && posLE(sn.range.loc.end, guardPos))) return { dominates: false, reason: sinkNodes.some((sn) => sn.range.loc.start.line === guardPos.line) ? 'guard-after-sink-on-line' : 'guard-after-sink' };
        failure = 'guard-not-on-every-path';
        break;
      }
      failure = conditional ? 'failing-branch-reaches-sink' : 'failing-outcome-reaches-sink';
      continue;
    }
    // A sink in the `else` of a check whose `then` completes normally runs exactly when the check went the other way
    // (`if (allowed(u)) { log() } else { fetch(u) }`): polarity is not judged, so that reading is not credited. With a `then`
    // that leaves (`if (!ok(u)) { return } else { fetch(u) }`) the sink is after an early exit, as for a sink after the `if`.
    if (passKind === 'false' && guardNodes[0].ast.type === 'IfStatement' && guardNodes[0].ast.alternate && sinkNodes.some((sn) => sn.range && contains(guardNodes[0].ast.alternate, sn.range.loc.start))) {
      const info = g.ifs.get(guardNodes[0].ast);
      const r2 = info ? reach(g, [info.cons], { stop: new Set([info.next, ...gIds]) }) : null;
      if (!info || r2.has(info.next) || [...gIds].some((id) => r2.has(id))) { failure = 'sink-in-else-of-check-that-continues'; continue; }
    }
    // Dominates. Now the value: nothing between the passing outcome and the sink may bind a checked name.
    const passTargets = [];
    for (const n of guardNodes) for (const e of n.succ) if (e.kind === passKind || (passKind === 'normal' && e.kind === 'jump')) passTargets.push(e.to);
    const fwd = reach(g, passTargets, { stop: gIds });
    const back = reachBack(g, sIds, gIds);
    const sinkSet = new Set(sIds);
    // Names the sink reads that were already in use at the guard (a guard on a value derived from them).
    const sinkNames = new Set();
    const before = namesBefore(fnNode, guardPos);
    for (const s of sinkNodes) for (const nm of readsOf(s.own).names) if (before.has(nm)) sinkNames.add(nm);
    for (const id of fwd) {
      if (!back.has(id) || sinkSet.has(id) || gIds.has(id)) continue;
      if (rebinds(bindingsOf(g.nodes[id].own), reads, sinkNames)) return result(false, 'guarded-value-rebound');
    }
    let reason = 'straight-line-before-sink';
    if (conditional) {
      const a = guardNodes[0].ast;
      const branch = a.type === 'IfStatement' ? (passKind === 'true' ? a.consequent : a.alternate) : null;
      reason = branch && sinkNodes.every((s) => s.range && contains(branch, s.range.loc.start)) ? 'sink-inside-guarded-branch' : 'failing-branch-exits';
    }
    return result(true, reason);
  }
  return result(false, failure);
}

/** Every identifier written in the function (parameters included) that ends at or before the guard's position. */
function namesBefore(fnNode, p) {
  const out = new Set();
  const visit = (n, parent = null) => {
    if (!n.loc || !posLE(n.loc.start, p)) return;
    const isKey = parent && !parent.computed && ((/MemberExpression$/.test(parent.type) && parent.property === n) || (/^(?:ObjectProperty|ObjectMethod|ClassProperty|ClassMethod)$/.test(parent.type) && parent.key === n && !parent.shorthand));
    if (n.type === 'Identifier' && posLE(n.loc.end, p) && !isKey) out.add(n.name);
    for (const c of children(n)) visit(c, n);
  };
  for (const prm of fnNode.params || []) visit(prm);
  visit(fnNode.type === 'Program' ? fnNode : fnNode.body);
  return out;
}

function neutralizes(n, names) {
  const s = n.ast;
  if (!s || s.type !== 'ExpressionStatement' || s.expression.type !== 'AssignmentExpression' || s.expression.operator !== '=') return false;
  const v = s.expression.right;
  const literal = /^(?:StringLiteral|NumericLiteral|BooleanLiteral|NullLiteral)$/.test(v.type) || (v.type === 'TemplateLiteral' && !v.expressions.length) || (v.type === 'Identifier' && v.name === 'undefined');
  if (!literal) return false;
  const t = patternTargets(s.expression.left, { names: new Set(), paths: new Set() });
  return [...t.names].some((x) => names.has(x)) || [...t.paths].some((x) => names.has(x.split('.')[0]));
}

/** Does a node's binding set touch what the guard checked? */
function rebinds(b, reads, sinkNames) {
  for (const nm of b.names) if (reads.names.has(nm) || sinkNames.has(nm)) return true;
  for (const p of b.paths) {
    const root = p.split('.')[0];
    if (!reads.names.has(root)) continue;
    const pp = p.endsWith('.*') ? p.slice(0, -2) : p;
    for (const r of reads.paths) {
      if (p.endsWith('.*') && (r === pp || r.startsWith(pp + '.'))) return true;
      if (r === pp || r.startsWith(pp + '.') || pp.startsWith(r + '.')) return true;
    }
  }
  return false;
}
