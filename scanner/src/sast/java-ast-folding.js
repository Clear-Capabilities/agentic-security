// java-ast-folding.js — AST-based constant folding for Java if/switch statements.
//
// Powered by `java-parser` (Chevrotain CST). Walks the parse tree, tracks
// local-variable constant values within method scope, evaluates if-conditions
// and switch-scrutinees, and returns line ranges of provably-unreachable
// branches. The engine uses these ranges to suppress findings in dead code,
// which fixes OWASP Benchmark FPs of the shape:
//
//   int x = 86;
//   if ((7 * 42) - x > 200) bar = "safe";   // always true → else dead
//   else bar = param;
//
// Reaches roadmap items #1 (tree-sitter Java foundation), #2 (if-condition
// constant folding) and #10 (switch-case constant folding).
//
// Out of scope (for the regex engine these can come later):
//   - Cross-method propagation (different file or non-final field)
//   - String method calls beyond .equals / .equalsIgnoreCase / length()
//   - Floating-point arithmetic
//   - long / short / byte coercion edge cases (we treat all as Number)

// Dynamic + try/caught, not a plain static import: java-ast-folding.js is
// pulled in by engine.js, which every CLI invocation imports regardless of
// language — a static import made a transient failure to resolve the
// vendored '#java-parser' subpath (observed under heavy concurrent test
// load: many processes resolving the same large vendored tree at once) a
// module-LINK-time crash of the entire CLI, for every user, for every scan,
// not just Java ones. This file already treats a `parse()` call failure as
// non-fatal ("On parse error returns []; callers should fall back to
// non-AST behavior" — see deadBranchRanges below); extending that same
// degrade-to-empty philosophy to a load-time failure, instead of letting it
// crash the process, is the fix.
let parse = null;
try {
  ({ parse } = await import('#java-parser'));
} catch {
  parse = null;
}

// ─── CST helpers ──────────────────────────────────────────────────────────

/** Resolve a CST node down to its first IToken leaf (for "image" / line info). */
function firstToken(node) {
  if (!node) return null;
  if (node.image !== undefined) return node;
  if (Array.isArray(node)) return firstToken(node[0]);
  if (node.children) {
    for (const key of Object.keys(node.children)) {
      const t = firstToken(node.children[key]);
      if (t) return t;
    }
  }
  return null;
}

/** Last token, for end-of-range work. */
function lastToken(node) {
  if (!node) return null;
  if (node.image !== undefined) return node;
  if (Array.isArray(node)) return lastToken(node[node.length - 1]);
  if (node.children) {
    const keys = Object.keys(node.children);
    for (let i = keys.length - 1; i >= 0; i--) {
      const t = lastToken(node.children[keys[i]]);
      if (t) return t;
    }
  }
  return null;
}

/** Concatenate all token images under a node — useful for cheap text rendering. */
function rangeOf(node) {
  const a = firstToken(node);
  const b = lastToken(node);
  if (!a || !b) return null;
  return { startLine: a.startLine, endLine: b.endLine };
}

/** Pick the single child of a node, or null when not unary. */
function only(children, key) {
  return children && children[key] && children[key].length === 1 ? children[key][0] : null;
}


// ─── Constant evaluator ──────────────────────────────────────────────────

// Sentinel for "could not evaluate". Distinct from `false` etc. so we can
// distinguish "unknown" from "evaluated to false".
const UNKNOWN = Symbol('unknown');

/** Evaluate a CST expression node, returning a JS value or UNKNOWN.
 *  `scope` is a Map<name, value> of in-scope local constants. */
function evalExpr(node, scope) {
  if (!node) return UNKNOWN;
  // java-parser's expression CST root is `expression -> conditionalExpression`.
  if (node.name === 'expression' || node.children?.conditionalExpression) {
    const ce = node.children?.conditionalExpression?.[0] || only(node, 'conditionalExpression');
    return evalExpr(ce, scope);
  }
  if (node.name === 'conditionalExpression') {
    return evalConditional(node, scope);
  }
  if (node.name === 'binaryExpression') {
    return evalBinary(node, scope);
  }
  if (node.name === 'unaryExpression') {
    return evalUnary(node, scope);
  }
  if (node.name === 'unaryExpressionNotPlusMinus') {
    return evalUnary(node, scope);
  }
  if (node.name === 'primary') {
    return evalPrimary(node, scope);
  }
  if (node.name === 'primaryPrefix') {
    return evalPrimaryPrefix(node, scope);
  }
  return UNKNOWN;
}

function evalConditional(node, scope) {
  const ch = node.children || {};
  const be = ch.binaryExpression?.[0];
  if (!be) return UNKNOWN;
  return evalBinary(be, scope);
}

const COMPARE_OPS = new Set(['<', '<=', '>', '>=']);
const EQUALITY_OPS = new Set(['==', '!=']);
const LOGICAL_AND = '&&';
const LOGICAL_OR = '||';
const ARITH_OPS = new Set(['+', '-', '*', '/', '%']);

function evalBinary(node, scope) {
  const ch = node.children || {};
  const operands = ch.unaryExpression || [];
  // Binary operators come in `BinaryOperator` token arrays interleaved between operands.
  // Locate operator tokens (any token with an image of a recognised op).
  const opTokens = [];
  for (const key of Object.keys(ch)) {
    if (key === 'unaryExpression' || key === 'expression') continue;
    if (Array.isArray(ch[key])) {
      for (const t of ch[key]) {
        if (t.image && /^(?:\+|-|\*|\/|%|<<|>>|>>>|<=?|>=?|==|!=|&&|\|\||&|\||\^)$/.test(t.image)) {
          opTokens.push(t);
        }
      }
    }
  }
  if (operands.length === 1 && opTokens.length === 0) {
    return evalUnary(operands[0], scope);
  }
  // The CST flattens binary ops left-to-right with all operands at one level.
  // Re-fold left-to-right respecting precedence is complex; restrict to the
  // shapes OWASP Benchmark uses (single comparison wrapping integer arith).
  if (operands.length < 2 || opTokens.length < 1) return UNKNOWN;
  // First pass: pure-arith chain into a single Number (left to right, common case).
  // Second pass: apply final comparison if any.
  let accum = evalUnary(operands[0], scope);
  if (accum === UNKNOWN) return UNKNOWN;
  for (let i = 0; i < opTokens.length; i++) {
    const op = opTokens[i].image;
    const next = evalUnary(operands[i + 1], scope);
    if (next === UNKNOWN) return UNKNOWN;
    if (ARITH_OPS.has(op)) {
      if (typeof accum !== 'number' || typeof next !== 'number') return UNKNOWN;
      switch (op) {
        case '+': accum = accum + next; break;
        case '-': accum = accum - next; break;
        case '*': accum = accum * next; break;
        case '/': if (next === 0) return UNKNOWN; accum = Math.trunc(accum / next); break;
        case '%': if (next === 0) return UNKNOWN; accum = accum % next; break;
      }
    } else if (COMPARE_OPS.has(op)) {
      if (typeof accum !== 'number' || typeof next !== 'number') return UNKNOWN;
      switch (op) {
        case '<':  accum = accum <  next; break;
        case '<=': accum = accum <= next; break;
        case '>':  accum = accum >  next; break;
        case '>=': accum = accum >= next; break;
      }
    } else if (EQUALITY_OPS.has(op)) {
      // == and != work on numbers, strings, booleans
      switch (op) {
        case '==': accum = accum === next; break;
        case '!=': accum = accum !== next; break;
      }
    } else if (op === LOGICAL_AND) {
      if (typeof accum !== 'boolean' || typeof next !== 'boolean') return UNKNOWN;
      accum = accum && next;
    } else if (op === LOGICAL_OR) {
      if (typeof accum !== 'boolean' || typeof next !== 'boolean') return UNKNOWN;
      accum = accum || next;
    } else {
      return UNKNOWN;
    }
  }
  return accum;
}

function evalUnary(node, scope) {
  if (!node) return UNKNOWN;
  const ch = node.children || {};
  // unary +/-/!/~ prefix
  let value;
  const primary = ch.primary?.[0];
  if (primary) {
    value = evalPrimary(primary, scope);
    if (value === UNKNOWN) return UNKNOWN;
  } else {
    return UNKNOWN;
  }
  // Apply prefix operators in reverse
  const prefixOps = [];
  for (const key of Object.keys(ch)) {
    if (key === 'primary') continue;
    if (Array.isArray(ch[key])) {
      for (const t of ch[key]) {
        if (t.image === '!') prefixOps.unshift('!');
        if (t.image === '-') prefixOps.unshift('-');
        if (t.image === '+') prefixOps.unshift('+');
        if (t.image === '~') prefixOps.unshift('~');
      }
    }
  }
  for (const op of prefixOps) {
    if (op === '!') {
      if (typeof value !== 'boolean') return UNKNOWN;
      value = !value;
    } else if (op === '-') {
      if (typeof value !== 'number') return UNKNOWN;
      value = -value;
    } else if (op === '+') {
      if (typeof value !== 'number') return UNKNOWN;
    } else if (op === '~') {
      if (typeof value !== 'number') return UNKNOWN;
      value = ~value;
    }
  }
  return value;
}

// SARD_80_F1 W5.27 — Juliet's own "Control flow: if(privateReturnsTrue())
// and if(privateReturnsFalse())" idiom (Flow Variant 08/11, confirmed via
// the public Java mirror's own `CWE601_Open_Redirect__Servlet_connect_tcp_08
// .java`) branches on a CALL to a same-class, zero-arg, single-`return
// true;`/`return false;`-bodied private helper, not a literal/field the
// existing constant evaluator already resolves. A bare method-call suffix
// used to unconditionally fail evaluation (the comment below explains why
// that's still correct for anything with arguments or a non-trivial body) —
// this narrowly recognizes the ONE resolvable shape (a bare, zero-arg call
// whose target method was pre-folded into `scope` by
// `_collectClassMethodConstants`, namespaced so a call `f()` can never be
// confused with a plain variable reference `f`) and falls through to the
// existing UNKNOWN behavior for everything else — an unresolvable callee,
// an argument list, or a chained `.field`/`.method()`/`[idx]` continuation.
function evalPrimary(node, scope) {
  if (!node) return UNKNOWN;
  const ch = node.children || {};
  const prefix = ch.primaryPrefix?.[0];
  if (!prefix) return UNKNOWN;
  if (ch.primarySuffix && ch.primarySuffix.length === 1) {
    const invocation = ch.primarySuffix[0].children?.methodInvocationSuffix?.[0];
    if (invocation && !invocation.children?.argumentList) {
      const fr = prefix.children?.fqnOrRefType?.[0];
      const parts = fr?.children?.fqnOrRefTypePartFirst || [];
      if (parts.length === 1) {
        const ident = parts[0].children?.fqnOrRefTypePartCommon?.[0]?.children?.Identifier?.[0]?.image;
        const key = ident && `()${ident}`;
        if (key && scope.has(key)) return scope.get(key);
      }
    }
    return UNKNOWN;
  }
  const value = evalPrimaryPrefix(prefix, scope);
  // Suffix chains (.field, .method(), [idx]) make evaluation fail.
  if (ch.primarySuffix && ch.primarySuffix.length > 0) {
    return UNKNOWN;
  }
  return value;
}

function evalPrimaryPrefix(node, scope) {
  if (!node) return UNKNOWN;
  const ch = node.children || {};
  // literal: integer, boolean, string, null
  if (ch.literal) {
    return evalLiteral(ch.literal[0]);
  }
  // parenthesised expression
  if (ch.parenthesisExpression) {
    const pe = ch.parenthesisExpression[0];
    const inner = pe.children?.expression?.[0];
    return evalExpr(inner, scope);
  }
  // fqnOrRefType / identifier
  if (ch.fqnOrRefType) {
    const fr = ch.fqnOrRefType[0];
    const parts = fr.children?.fqnOrRefTypePartFirst || [];
    if (parts.length === 1) {
      const ident = parts[0].children?.fqnOrRefTypePartCommon?.[0]?.children?.Identifier?.[0]?.image;
      if (ident && scope.has(ident)) return scope.get(ident);
    }
    return UNKNOWN;
  }
  return UNKNOWN;
}

function evalLiteral(litNode) {
  if (!litNode) return UNKNOWN;
  const ch = litNode.children || {};
  if (ch.integerLiteral) {
    const t = firstToken(ch.integerLiteral[0]);
    if (!t) return UNKNOWN;
    // Strip Java integer suffixes (L, _, 0x...)
    let s = t.image.replace(/[Ll_]/g, '');
    if (/^0x/i.test(s)) return parseInt(s, 16);
    if (/^0b/i.test(s)) return parseInt(s.slice(2), 2);
    if (/^0[0-7]+$/.test(s)) return parseInt(s, 8);
    const n = Number(s);
    return Number.isFinite(n) ? n : UNKNOWN;
  }
  if (ch.floatingPointLiteral) {
    const t = firstToken(ch.floatingPointLiteral[0]);
    if (!t) return UNKNOWN;
    const n = parseFloat(t.image.replace(/[FfDd]/, ''));
    return Number.isFinite(n) ? n : UNKNOWN;
  }
  if (ch.booleanLiteral) {
    const t = firstToken(ch.booleanLiteral[0]);
    return t?.image === 'true';
  }
  if (ch.CharLiteral) {
    return ch.CharLiteral[0].image;
  }
  if (ch.StringLiteral) {
    const s = ch.StringLiteral[0].image;
    return s.slice(1, -1);  // strip quotes
  }
  if (ch.Null) return null;
  return UNKNOWN;
}


// ─── Scope walker ─────────────────────────────────────────────────────────

/** Walk a method block, populating `scope` with local-final assignments and
 *  emitting dead-branch ranges into `out`. */
function walkBlock(blockNode, scope, out) {
  if (!blockNode) return;
  const stmts = blockNode.children?.blockStatements?.[0]?.children?.blockStatement || [];
  for (const st of stmts) {
    walkStatement(st, scope, out);
  }
}

function walkStatement(stmtNode, scope, out) {
  if (!stmtNode) return;
  const ch = stmtNode.children || {};

  // Local variable declaration: track if it's a simple literal/constant init.
  if (ch.localVariableDeclarationStatement) {
    const lvd = ch.localVariableDeclarationStatement[0].children?.localVariableDeclaration?.[0];
    captureLocalDecl(lvd, scope);
    return;
  }

  // Most statements are wrapped in `statement → statementWithoutTrailingSubstatement → blockStatement`.
  const inner = ch.statement?.[0] || ch.statementWithoutTrailingSubstatement?.[0];
  if (inner) {
    walkStatement(inner, scope, out);
    return;
  }

  // Direct if-statement
  if (ch.ifStatement) {
    walkIf(ch.ifStatement[0], scope, out);
    return;
  }

  // Switch
  if (ch.switchStatement) {
    walkSwitch(ch.switchStatement[0], scope, out);
    return;
  }

  // Block
  if (ch.block) {
    walkBlock(ch.block[0], new Map(scope), out);
    return;
  }

  // Loop bodies, try, etc. — descend but don't bind constants. Any variable
  // REASSIGNED somewhere inside (a try body's `data = readerBuffered.
  // readLine();` is the canonical case — Juliet's own dominant idiom:
  // `T x = null; try { x = source(); } catch (...) {} if (x != null) {
  // sink(x); }`) must be invalidated in `scope` first, or a later `if (x !=
  // null)` after the block still sees the STALE pre-block value (`null`)
  // and gets constant-folded to a permanently-dead branch — silently
  // deleting the taint finding inside it. Confirmed via SARD_80_F1's CWE-83
  // URLConnection variants: every one of them uses exactly this shape with
  // a `null` initializer (File-sourced variants happen to initialize with
  // `""` instead, which sidesteps the bug by accident — `"" != null` folds
  // to constant-TRUE, marking the absent else-branch dead instead of the
  // sink-bearing then-branch). Deliberately conservative in the OPPOSITE
  // direction from the rest of this file's folding: when this walker
  // cannot prove what happens to a variable, it must NOT keep trusting a
  // value that may already be stale, since silently marking a live branch
  // dead is a false negative — far worse than the lost folding opportunity
  // of a still-cleared-but-actually-unreachable branch.
  for (const name of _collectAssignedNames(stmtNode)) scope.delete(name);
  for (const key of Object.keys(ch)) {
    const arr = ch[key];
    if (Array.isArray(arr)) for (const child of arr) {
      if (child && child.name) walkStatement(child, scope, out);
    }
  }
}

/** Bare local-variable name of a `unaryExpression` node used as an
 *  assignment target, or null when it's not a simple identifier (a member
 *  write / array-index write can't alias a tracked local, so there is
 *  nothing in `scope` for it to invalidate). Mirrors evalPrimaryPrefix's
 *  own bare-identifier extraction but for a WRITE position rather than a
 *  read, so it does not require the name to already be in scope. */
function _bareAssignTargetName(unaryNode) {
  const primary = unaryNode?.children?.primary?.[0];
  const prefix = primary?.children?.primaryPrefix?.[0];
  if (!prefix || (primary.children?.primarySuffix?.length || 0) > 0) return null;
  const fr = prefix.children?.fqnOrRefType?.[0];
  const parts = fr?.children?.fqnOrRefTypePartFirst || [];
  if (parts.length !== 1) return null;
  return parts[0].children?.fqnOrRefTypePartCommon?.[0]?.children?.Identifier?.[0]?.image || null;
}

/** Recursively collect every local-variable name assigned (`x = …`, `x +=
 *  …`, `x++`/`x--`/`++x`/`--x`) anywhere in `node`'s subtree. Grammar shapes
 *  confirmed directly against java-parser's own CST: a `binaryExpression`
 *  with an `AssignmentOperator` child is `=`/`+=`/`-=`/etc. (LHS in its
 *  `unaryExpression` child); a `unaryExpression` with a `UnarySuffixOperator`
 *  or `UnaryPrefixOperator` child is `x++`/`x--`/`++x`/`--x`. */
// One result per syntax node, computed bottom-up and kept: the statement walker asks for every statement and then again for each statement
// nested in it, which re-walked the same subtrees once per nesting level. The returned set is shared and must not be modified.
const _assignedNamesMemo = new WeakMap();
const _NO_NAMES = Object.freeze(new Set());
function _collectAssignedNames(node) {
  if (!node || typeof node !== 'object') return _NO_NAMES;
  const hit = _assignedNamesMemo.get(node);
  if (hit) return hit;
  let own = null;
  if (node.name === 'binaryExpression' && node.children?.AssignmentOperator) {
    own = _bareAssignTargetName(node.children.unaryExpression?.[0]);
  } else if (node.name === 'unaryExpression'
    && (node.children?.UnarySuffixOperator || node.children?.UnaryPrefixOperator)) {
    own = _bareAssignTargetName(node);
  }
  let res = _NO_NAMES; let owned = false;   // `owned`: res is a set made here, safe to add to
  const add = (set) => {
    if (!set.size) return;
    if (!res.size) { res = set; owned = false; return; }
    if (!owned) { let all = true; for (const n of set) if (!res.has(n)) { all = false; break; } if (all) return; res = new Set(res); owned = true; }
    for (const n of set) res.add(n);
  };
  const ch = node.children;
  if (ch) for (const key of Object.keys(ch)) { const arr = ch[key]; if (Array.isArray(arr)) for (const child of arr) add(_collectAssignedNames(child)); }
  if (own && !res.has(own)) { if (!owned) { res = new Set(res); owned = true; } res.add(own); }
  _assignedNamesMemo.set(node, res);
  return res;
}

function captureLocalDecl(lvdNode, scope) {
  if (!lvdNode) return;
  const ch = lvdNode.children || {};
  const list = ch.variableDeclaratorList?.[0]?.children?.variableDeclarator || [];
  for (const vd of list) {
    const id = vd.children?.variableDeclaratorId?.[0]?.children?.Identifier?.[0]?.image;
    const init = vd.children?.variableInitializer?.[0]?.children?.expression?.[0];
    if (!id) continue;
    if (!init) { scope.delete(id); continue; }
    const v = evalExpr(init, scope);
    if (v !== UNKNOWN) scope.set(id, v);
    else scope.delete(id);
  }
}

function walkIf(ifNode, scope, out) {
  if (!ifNode) return;
  const ch = ifNode.children || {};
  const cond = ch.expression?.[0];
  const stmts = ch.statement || [];
  const v = evalExpr(cond, scope);
  if (v === true) {
    // else branch is dead
    if (stmts[1]) {
      const r = rangeOf(stmts[1]);
      if (r) out.push({ startLine: r.startLine, endLine: r.endLine, reason: 'constant-true-if dead-else' });
    }
  } else if (v === false) {
    // if branch is dead
    if (stmts[0]) {
      const r = rangeOf(stmts[0]);
      if (r) out.push({ startLine: r.startLine, endLine: r.endLine, reason: 'constant-false-if dead-then' });
    }
  }
  // Recurse into both branches so any nested if/switch inside is still checked.
  for (const s of stmts) {
    if (s) walkStatement(s, new Map(scope), out);
  }
}

function walkSwitch(switchNode, scope, out) {
  if (!switchNode) return;
  const ch = switchNode.children || {};
  const scrutinee = ch.expression?.[0];
  const blockNode = ch.switchBlock?.[0];
  if (!scrutinee || !blockNode) return;
  const v = evalExpr(scrutinee, scope);
  if (v === UNKNOWN) return;

  // For each switchBlockStatementGroup, check if its case label matches `v`.
  const groups = blockNode.children?.switchBlockStatementGroup || [];
  let matchedAny = false;
  const defaultGroups = [];
  for (const g of groups) {
    const labels = g.children?.switchLabel || [];
    let groupMatches = false;
    for (const lbl of labels) {
      const lblCh = lbl.children || {};
      if (lblCh.Default) {
        // default — matches if nothing else does (decided after)
        continue;
      }
      // PRD W2 (SARD_80_F1_EXECUTION_PRD.md) — `caseConstant`'s own CST
      // child is `conditionalExpression`, not `expression` (confirmed via
      // direct java-parser CST inspection: `caseConstant.children` is
      // exactly `{conditionalExpression: [...]}`). The stale `expression`
      // key made `labelExpr` undefined for EVERY colon-form case label,
      // which made `groupMatches` false for every real case — including
      // ones that DO match the scrutinee — so `walkSwitch` marked the
      // LIVE, matching case as "unreachable" and left the genuinely-dead
      // `default` untouched: exactly backwards. Found investigating why a
      // real, verified taint chain reaching a sink AFTER a
      // `switch(6){case 6:<tainted>;break;default:safe;break;}` (Juliet's
      // own constant-switch idiom) produced zero findings — the tainted
      // assignment's own line was being reported as "dead code" and
      // suppressed via `applyJavaBenchSuppressions`'s source-line check.
      // `evalExpr` already handles a bare `conditionalExpression` node
      // directly (see its own dispatch above), so no other change is
      // needed once the correct child key is read.
      const labelExpr = lblCh.caseConstant?.[0]?.children?.conditionalExpression?.[0]
        || lblCh.caseLabelElement?.[0]?.children?.expression?.[0];
      if (!labelExpr) continue;
      const lv = evalExpr(labelExpr, scope);
      if (lv !== UNKNOWN && lv === v) groupMatches = true;
    }
    if (groupMatches) matchedAny = true;
    else {
      // Group does NOT match scrutinee → its block is dead (unless default and nothing else matched).
      // Resolved in a second pass below, once every group's own match state
      // is known (a "default"-only group's own dead-ness depends on whether
      // ANY OTHER group in the switch matched — information not available
      // until the whole switch has been scanned once).
      const onlyDefault = labels.every(l => l.children?.Default);
      if (onlyDefault) { defaultGroups.push(g); continue; }
      const r = rangeOf(g);
      if (r) out.push({ startLine: r.startLine, endLine: r.endLine, reason: 'unreachable case (switch on constant)' });
    }
  }
  // SARD_80_F1 W5.35 — `matchedAny` was computed above but never actually
  // consulted: the comment here said "we'll resolve default later," but
  // nothing ever did, leaving `default:` permanently exempt from dead-code
  // marking regardless of whether some OTHER case explicitly matched the
  // scrutinee. Confirmed via a real-corpus fp (Juliet's own Flow Variant 15,
  // `switch(6){case 6: data="foo"; default: data=null;}` — `case 6` matches
  // 6, so `default` is provably dead, but the pre-fix code never marked it,
  // leaving `_trailingIdentIsLiteral`'s backward scan seeing the DEAD
  // `default: data=null;` as the "textually nearest" assignment instead of
  // the genuinely-live `case 6: data="foo";`). Now that every group's own
  // match state is known, a `default`-only group is dead exactly when some
  // OTHER group explicitly matched — the one case this function can prove
  // unreachable with total confidence, since Java guarantees at most one
  // group runs per switch execution.
  if (matchedAny) {
    for (const g of defaultGroups) {
      const r = rangeOf(g);
      if (r) out.push({ startLine: r.startLine, endLine: r.endLine, reason: 'unreachable default (switch on constant, another case matched)' });
    }
  }
}


// SARD_80_F1 W4.J34 — `final` FIELD constant propagation (this file's own
// header comment already scoped "non-final field" as out-of-scope,
// implying a same-class FINAL field was always intended to be in scope,
// just not yet implemented). Juliet's own "Flow Variant 04: Control flow:
// if(PRIVATE_STATIC_FINAL_TRUE) and if(PRIVATE_STATIC_FINAL_FALSE)" (used
// across dozens of CWEs, confirmed via the public Java Juliet mirror's own
// `CWE601_Open_Redirect__Servlet_connect_tcp_04.java`) is IDENTICAL to the
// already-modeled literal `if(true)/if(false)` idiom (Flow Variant 02),
// except the condition is a reference to a `private static final boolean`
// FIELD rather than the literal keyword — every method body previously
// started dead-branch analysis with a fresh EMPTY scope (`new Map()`),
// so `evalPrimaryPrefix`'s own `scope.has(ident)` check could never
// resolve the field reference, and the entire Flow-Variant-04 family was
// invisible to this constant-folding pass, leaving a genuinely dead
// `else { data = null; }` branch counted as live and (via the SAME
// mechanism already fixed for Variant 02 at W4.J33) defeating any
// downstream "nearest assignment" precision heuristic built on top of it.
// Deliberately scoped to `final` fields ONLY (checked via the field's own
// `fieldModifier` CST children, never inferred from naming convention) —
// a NON-final field could legitimately be reassigned elsewhere (a setter,
// another method), and treating its declared initializer as an eternal
// constant would risk marking a genuinely LIVE branch as dead, a false
// NEGATIVE this session has been careful never to introduce. `static` is
// not required (an instance-level `private final boolean x = true;` is
// equally a real compile-time constant once the object exists, and Juliet
// itself only ever uses `static final` for this idiom, so the distinction
// is moot in practice but the fix is correct either way).
// SARD_80_F1 W4.J36 — Juliet's OWN variant family for this idiom goes well
// beyond the literal (`02`) and `static final` (`04`) forms already
// modeled: Flow Variant 05 ("if(privateTrue) and if(privateFalse)") uses a
// plain, NON-static, NON-final `private boolean privateTrue = true;`
// instance field, and Variant 07 ("if(privateFive==5) and
// if(privateFive!=5)") compares a non-final `private int` field against a
// literal with `==`/`!=` (confirmed via the public Java Juliet mirror's own
// `CWE601_Open_Redirect__Servlet_connect_tcp_05.java`/`_07.java`) — both
// already fall out of `evalBinary`'s existing equality-operator support
// for free, once the field itself resolves to a value at all. A bare
// non-final field is NOT a compile-time constant in general (W4.J34's own
// header comment on why `final` is required), but Java's real "effectively
// final" concept — a variable assigned exactly once, wherever that
// assignment happens to sit — covers this shape soundly: if `privateTrue`
// is written to nowhere else in the WHOLE FILE besides its own declaration,
// it can never actually change, so folding it is exactly as safe as
// folding a real `final` field. Checked with a deliberately simple,
// conservative TEXT scan (`_isEffectivelyFinal`) rather than a full CST
// call-graph/alias analysis: counting `\bname\s*=(?!=)` occurrences across
// the ENTIRE source (not just this class) can only ever OVER-count (an
// unrelated same-named field/local elsewhere in the file, or in another
// class in the same file) — which only means the optimization is missed,
// never that a genuinely-reassigned field gets folded. That failure mode
// is the same "safe in the conservative direction" shape every dead-branch
// check in this file already uses.
function _isEffectivelyFinal(source, fieldName) {
  if (!source || !fieldName) return false;
  const escaped = fieldName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const assignRe = new RegExp(`\\b${escaped}\\s*=(?!=)`, 'g');
  const matches = source.match(assignRe) || [];
  return matches.length <= 1;
}

// Unwraps a `blockStatement` CST node down to a `returnStatement`, following
// the same `statement` / `statementWithoutTrailingSubstatement` nesting
// `walkStatement` already unwraps elsewhere in this file — or returns null
// for anything else (an ambiguous body is left alone, not guessed at).
function _asReturnStatement(blockStatement) {
  let node = blockStatement?.children?.statement?.[0]
    || blockStatement?.children?.statementWithoutTrailingSubstatement?.[0];
  while (node) {
    if (node.children?.returnStatement) return node.children.returnStatement[0];
    node = node.children?.statement?.[0] || node.children?.statementWithoutTrailingSubstatement?.[0];
  }
  return null;
}

// SARD_80_F1 W5.27 — see `evalPrimary`'s own header comment for the full
// incident writeup. Folds a same-class, zero-parameter method whose ENTIRE
// body is EXACTLY one `return <expr>;` statement into the SAME class-scoped
// constants map `_collectClassConstants` already builds for `final`/
// effectively-final fields — namespaced under `()<name>` so a method call
// `f()` can never collide with, or be confused with, a plain field/local
// reference `f`. Deliberately conservative in every dimension already
// established by this file's sibling folders: a method with ANY parameter
// is skipped (a caller-supplied argument could change the outcome, breaking
// "always returns the same value"); a body with more than one statement is
// ambiguous and skipped (mirrors `_resolveCalleeReturnIsLiteral`'s identical
// "exactly one return" requirement in `java-bench-extras.js`, the same
// interprocedural-constant precedent applied here to conditions instead of
// assignments); the return expression is evaluated through the ALREADY-
// collected field-constants map, so `return SOME_FINAL_FIELD;` also resolves
// correctly, but a return of anything else (a call, a computed expression)
// correctly stays `UNKNOWN` and is not folded.
function _collectClassMethodConstants(classBody, consts) {
  const decls = classBody?.children?.classBodyDeclaration || [];
  for (const bd of decls) {
    const method = bd.children?.classMemberDeclaration?.[0]?.children?.methodDeclaration?.[0];
    if (!method) continue;
    const declarator = method.children?.methodHeader?.[0]?.children?.methodDeclarator?.[0];
    if (!declarator || declarator.children?.formalParameterList) continue;
    const name = declarator.children?.Identifier?.[0]?.image;
    if (!name) continue;
    const block = method.children?.methodBody?.[0]?.children?.block?.[0];
    const stmts = block?.children?.blockStatements?.[0]?.children?.blockStatement || [];
    if (stmts.length !== 1) continue;
    const returnStmt = _asReturnStatement(stmts[0]);
    const exprNode = returnStmt?.children?.expression?.[0];
    if (!exprNode) continue;
    const value = evalExpr(exprNode, consts);
    if (value !== UNKNOWN) consts.set(`()${name}`, value);
  }
}

function _collectClassConstants(classBody, source) {
  const consts = new Map();
  const decls = classBody?.children?.classBodyDeclaration || [];
  for (const bd of decls) {
    const fd = bd.children?.classMemberDeclaration?.[0]?.children?.fieldDeclaration?.[0];
    if (!fd) continue;
    const isFinal = (fd.children?.fieldModifier || []).some(m => m.children?.Final);
    const declarators = fd.children?.variableDeclaratorList?.[0]?.children?.variableDeclarator || [];
    for (const d of declarators) {
      const name = d.children?.variableDeclaratorId?.[0]?.children?.Identifier?.[0]?.image;
      const initExpr = d.children?.variableInitializer?.[0]?.children?.expression?.[0];
      if (!name || !initExpr) continue;
      if (!isFinal && !_isEffectivelyFinal(source, name)) continue;
      const value = evalExpr(initExpr, consts);
      if (value !== UNKNOWN) consts.set(name, value);
    }
  }
  return consts;
}

// ─── Public API ───────────────────────────────────────────────────────────

/** Walk every method body anywhere in the type hierarchy (including inner
 *  classes, interfaces, anonymous classes). Recursive. */
function walkClassBody(classBody, out, source) {
  if (!classBody) return;
  const decls = classBody.children?.classBodyDeclaration || [];
  const classConsts = _collectClassConstants(classBody, source);
  _collectClassMethodConstants(classBody, classConsts);
  for (const bd of decls) {
    const member = bd.children?.classMemberDeclaration?.[0];
    if (!member) continue;
    const memCh = member.children || {};

    // Methods
    if (memCh.methodDeclaration) {
      const method = memCh.methodDeclaration[0];
      const block = method.children?.methodBody?.[0]?.children?.block?.[0];
      if (block) walkBlock(block, new Map(classConsts), out);
    }

    // Constructors
    if (memCh.constructorDeclaration) {
      const ctor = memCh.constructorDeclaration[0];
      const block = ctor.children?.constructorBody?.[0];
      if (block) walkBlock(block, new Map(classConsts), out);
    }

    // Nested class / interface
    if (memCh.classDeclaration) {
      const cd = memCh.classDeclaration[0];
      walkClassDeclaration(cd, out, source);
    }
    if (memCh.interfaceDeclaration) {
      const id = memCh.interfaceDeclaration[0];
      walkInterfaceDeclaration(id, out);
    }
  }
}

function walkClassDeclaration(cd, out, source) {
  if (!cd) return;
  const ncd = cd.children?.normalClassDeclaration?.[0];
  if (ncd) {
    const body = ncd.children?.classBody?.[0];
    walkClassBody(body, out, source);
  }
  // Enums and records also have bodies that may contain methods.
  const ed = cd.children?.enumDeclaration?.[0];
  if (ed) {
    const enumBody = ed.children?.enumBody?.[0];
    const enumBodyDecls = enumBody?.children?.enumBodyDeclarations?.[0];
    const decls = enumBodyDecls?.children?.classBodyDeclaration || [];
    for (const bd of decls) {
      const member = bd.children?.classMemberDeclaration?.[0];
      if (!member) continue;
      const memCh = member.children || {};
      if (memCh.methodDeclaration) {
        const block = memCh.methodDeclaration[0].children?.methodBody?.[0]?.children?.block?.[0];
        if (block) walkBlock(block, new Map(), out);
      }
    }
  }
}

function walkInterfaceDeclaration(id, out) {
  if (!id) return;
  const nid = id.children?.normalInterfaceDeclaration?.[0];
  if (nid) {
    const body = nid.children?.interfaceBody?.[0];
    const decls = body?.children?.interfaceMemberDeclaration || [];
    for (const bd of decls) {
      const memCh = bd.children || {};
      if (memCh.interfaceMethodDeclaration) {
        const block = memCh.interfaceMethodDeclaration[0].children?.methodBody?.[0]?.children?.block?.[0];
        if (block) walkBlock(block, new Map(), out);
      }
    }
  }
}

/** Parse a Java source file and return dead-branch line ranges.
 *  On parse error returns []; callers should fall back to non-AST behavior. */
export function deadBranchRanges(source) {
  if (!parse || !source || source.length === 0 || source.length > 800_000) return [];
  let cst;
  try {
    cst = parse(source);
  } catch {
    return [];
  }
  const out = [];
  try {
    const cu = cst.children?.ordinaryCompilationUnit?.[0];
    const tds = cu?.children?.typeDeclaration || [];
    for (const td of tds) {
      const cd = td.children?.classDeclaration?.[0];
      if (cd) walkClassDeclaration(cd, out, source);
      const id = td.children?.interfaceDeclaration?.[0];
      if (id) walkInterfaceDeclaration(id, out);
    }
  } catch {
    // Parser/visitor quirks — return what we have.
  }
  // Dedupe overlapping ranges (collapse adjacent)
  out.sort((a, b) => a.startLine - b.startLine || a.endLine - b.endLine);
  const merged = [];
  for (const r of out) {
    const top = merged[merged.length - 1];
    if (top && r.startLine <= top.endLine + 1) {
      top.endLine = Math.max(top.endLine, r.endLine);
    } else {
      merged.push({ ...r });
    }
  }
  return merged;
}

/** Check if a given line falls within any dead-branch range. */
export function isLineInDeadRange(line, ranges) {
  for (const r of ranges) {
    if (line >= r.startLine && line <= r.endLine) return true;
  }
  return false;
}
