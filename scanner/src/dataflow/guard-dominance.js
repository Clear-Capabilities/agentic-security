// Does a guard actually DOMINATE the sink it is said to protect? (QA-005.AC02)
//
// `dropGuardedFindings` and the safe-sink-shape check recognise a guard by shape inside a window of source lines
// around the sink, then correlate on a shared identifier. That answers "is there guard-looking text near this sink",
// which is not the question that justifies dropping a finding: "is every path that reaches the sink forced through
// this guard". Text can be near a sink without protecting it:
//   - a guard written AFTER the sink (the window reaches several lines below it);
//   - a guard in a DIFFERENT function that happens to sit above;
//   - a guard inside a block that has already closed (`if (dev) { check(x); }  fetch(x)`);
//   - an `if (allowed(x)) { log() }` whose failing branch does not stop anything, followed by an unconditional sink;
//   - a membership test whose boolean result is computed and never branched on.
// This module decides that, over the same source lines, with no new dependency. It is deliberately conservative toward
// KEEPING a finding: when it cannot establish dominance it says so, and the caller leaves the finding in place. The
// cost of being wrong in that direction is a reviewable false positive; the other direction deletes a real defect.
//
// Pure: lines in, verdict out. It reads no file name beyond an extension, no label and no answer key.
// JavaScript and TypeScript are judged on a control-flow graph of the guard's function (`guard-cfg.js`). Everything else,
// and any JS/TS case the graph cannot place (a file that does not parse, a guard in a helper or a callback, a sink in a
// callback), uses the statement-order rules below: they recognise the structured shapes real handlers use (straight-line
// statements, early-exit checks, a sink nested in the guarded branch) and report `unknown-shape` for anything else they
// cannot place, which counts as "not proven".

import { cfgGuardVerdict, CFG_FILE } from './guard-cfg.js';

const TERMINATOR = /\b(?:return|throw|raise|continue|break|exit|abort|die|panic|halt|fail|next)\b|\b(?:sys\.exit|os\._exit|process\.exit|http\.Error|t\.Fatal|log\.Fatal)\b|\.\s*(?:status|sendStatus|abort|AbortWithStatus|AbortWithStatusJSON|Error)\s*\(/;
const CONDITIONAL_HEAD = /^\s*(?:\}\s*)?(?:else\s+)?(?:if|unless|elif|elsif|while|until|when|guard|switch)\b/;
const MODIFIER_EXIT = /^\s*(?:return|raise|throw|next|break|continue|abort|halt|fail|die)\b[^\n]*\b(?:if|unless)\b|\b(?:or|\|\|)\s+(?:raise|die|throw|return|abort|exit)\b/;
// A function or method DECLARATION line, across the languages this engine reads. A guard above one is in another function.
const NOT_A_DECL_HEAD = /^\s*(?:return|await|new|throw|else|yield|typeof|delete|case|if|for|while|switch|catch|try|do|elif|elsif|unless|until|when|guard|print|echo)\b/;
const MODIFIER = /^(?:public|private|protected|internal|static|final|abstract|override|async|export|default|virtual|sealed|extern|pub|suspend)\s+/;
const ANNOTATION = /^@\w+(?:\([^)]*\))?\s*/;
const DECL_START = /^(?:function\s*\*?\s*\w+\s*\(|def\s+\w+|fn\s+\w+|fun\s+\w+|func\s+(?:\([^)]*\)\s*)?\w+\s*\(|sub\s+\w+)/;
// A typed method header (`public String find(String q) throws E {`) or a bare class-method shorthand (`handle(req, res) {`): the head before the
// parenthesis is a few words, the opening brace ends the line. Written without nested quantifiers and capped in length, because these run per line.
const BRACE_METHOD = /^([^(){};=]{0,120}?)\(([^;)]{0,300})\)\s*(?:throws\s+[\w.,\s]{1,120})?\s*\{\s*$/;
const MAX_DECL_LINE = 400;
function isFunctionBoundary(line) {
  if (line.length > MAX_DECL_LINE || NOT_A_DECL_HEAD.test(line)) return false;
  // peel annotations and modifiers one at a time (a loop, not a repeated group)
  let rest = line.trimStart();
  for (let n = 0; n < 8; n++) { const m = ANNOTATION.exec(rest); if (!m) break; rest = rest.slice(m[0].length); }
  for (let n = 0; n < 8; n++) { const m = MODIFIER.exec(rest); if (!m) break; rest = rest.slice(m[0].length); }
  if (DECL_START.test(rest)) return true;
  const m = BRACE_METHOD.exec(line);
  if (!m) return false;
  const words = m[1].trim().split(/\s+/).filter(Boolean);
  // the last word is the method name; any earlier words are modifiers or a return type
  return words.length >= 1 && words.length <= 6 && /^\w+$/.test(words[words.length - 1]) && !/^(?:if|for|while|switch|catch|else|function|return)$/.test(words[words.length - 1]);
}
// A pure DATA declaration: a name bound to a literal, a collection or a constructor (`const ALLOWED = new Set([...])`, `DENY = ["a"]`,
// `static final Set<String> ALLOW = Set.of(...)`, `var allowed = map[string]bool{...}`). It defines the allow-list; it does not CHECK anything
// against it, so it cannot guard a sink however guard-shaped its name is.
const DATA_DECL = /^\s*(?:(?:export|public|private|protected|internal|static|final|readonly|const|let|var|val|def|pub|mut)\s+)*(?:[\w$.<>\[\],?:&* ]+?\s+)?[A-Za-z_$][\w$]*\s*(?::[^=\n]+)?(?::=|=)\s*(?:new\b|\[|\{|%[wi]|Set\.of|List\.of|Map\.of|Arrays\.asList|listOf|setOf|mapOf|hashSetOf|set\(|frozenset\(|list\(|dict\(|tuple\(|vec!|HashSet|map\[|[A-Z]\w*\{|["'`])(?!.*(?:=>|->|\bfunction\b))/;
// An assignment whose value is a membership/prefix/equality TEST: a boolean, which protects nothing until something branches on it.
const BOOLEAN_ASSIGN = /^\s*(?:(?:const|let|var|val|final|bool|boolean|auto)\s+)?([A-Za-z_$][\w$]*)\s*(?::=|=)\s*(?!.*\b(?:basename|abspath|realpath|resolve|normalize|secure_filename|safe_join|sanitize\w*|escape\w*)\b)[^=\n]*(?:\.\s*(?:has|includes|contains|startsWith|startswith|StartsWith|endsWith|HasPrefix|starts_with|match|test|matches)\s*\(|\bin\s|===|!==|==|!=)/;

/** Source line with string literals and trailing line comments blanked, so brace counting is not fooled by either. */
function code(line) {
  return String(line ?? '')
    .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, '""')
    .replace(/\/\/.*$/, '')
    .replace(/(^|\s)#.*$/, '$1');
}

const indentOf = (line) => { const m = /^[ \t]*/.exec(line)[0]; return m.replace(/\t/g, '    ').length; };
const countBraces = (s) => ({ open: (s.match(/\{/g) || []).length, close: (s.match(/\}/g) || []).length });
const blank = (s) => !/\S/.test(s);

// Block style of the file: indentation (Python, Ruby) or braces. The extension decides when known; otherwise the whole file votes, never just
// the few lines between guard and sink (two brace-free lines of JavaScript are not an indentation language).
function looksIndented(lines, file) {
  if (/\.(?:py|pyi|rb|rake|ru)$/i.test(file || '')) return true;
  if (/\.[A-Za-z0-9]+$/.test(file || '')) return false;
  let brace = 0; let colon = 0;
  for (const l of lines) {
    const c = code(l);
    if (/[{}]\s*$/.test(c)) brace++;
    else if (/^\s*(?:def|if|elif|else|for|while|class|try|except|finally|with)\b.*:\s*$/.test(c)) colon++;
  }
  return colon > brace;
}

function result(dominates, reason) { return { dominates, reason }; }

/**
 * @param {object} o
 * @param {string[]} o.lines     the file's source lines (original text)
 * @param {number} o.guardIdx    0-based index of the line the guard-shaped text matched on
 * @param {number} o.sinkIdx     0-based index of the sink line
 * @param {string} [o.file]      path, used ONLY to pick the block style (indentation vs braces) from its extension
 * @returns {{dominates: boolean, reason: string}}
 */
export function guardDominatesSink({ lines, guardIdx, sinkIdx, file = null, depth = 0, guardCol = null, sinkCol = null }) {
  if (!Array.isArray(lines) || !Number.isInteger(guardIdx) || !Number.isInteger(sinkIdx)) return result(false, 'unknown-shape');
  if (guardIdx < 0 || sinkIdx < 0 || guardIdx >= lines.length || sinkIdx >= lines.length) return result(false, 'unknown-shape');
  if (guardIdx > sinkIdx) return result(false, 'guard-after-sink');

  // JavaScript/TypeScript: the control-flow graph decides whenever it can place both ends. The two checks on what the guard line
  // IS (a data declaration, a boolean never branched on) run first, as for every language.
  if (CFG_FILE.test(file || '')) {
    if (guardIdx !== sinkIdx) {
      const pre = guardLinePrecheck(lines, guardIdx, sinkIdx);
      if (pre) return pre;
    }
    const v = cfgGuardVerdict({ lines, guardIdx, sinkIdx, file, guardCol, sinkCol });
    if (v) return v;
  }

  const indentStyle = looksIndented(lines, file);
  // Which named function holds the guard? A guard in a function that has ENDED before the sink protects the sink only through a call to
  // that function (a validator helper); a guard at module level does not reach into a function declared after it.
  const fn = enclosingFunction(lines, guardIdx, indentStyle);
  if (fn && sinkIdx > fn.endIdx) return calleeGuardDominates({ lines, guardIdx, sinkIdx, fn, file, depth });
  if (!fn) {
    for (let i = guardIdx + 1; i <= sinkIdx; i++) if (isFunctionBoundary(code(lines[i]))) return result(false, 'different-function');
  }
  const gl = code(lines[guardIdx]);

  // Same line: `if (!ok(x)) return; fetch(x)` or `x = safe(x); use(x)`. The guard protects the sink only if it runs first, so
  // the statements on the line are put in order (sameLineOrder below). A line used to be accepted whatever its order, which let
  // `const r = await fetch(url); if (!allowed.has(host)) throw ...` clear the request it follows.
  if (guardIdx === sinkIdx) return sameLineOrder(codeKeepingColumns(lines[guardIdx]), guardCol, sinkCol, !indentStyle);

  const pre = guardLinePrecheck(lines, guardIdx, sinkIdx);
  if (pre) return pre;

  if (!indentStyle) {
    const placed = guardPlacementOnLine(lines, guardIdx, guardCol);
    if (placed) return result(false, placed);
  }
  const verdict = indentStyle ? indentDominates(lines, guardIdx, sinkIdx, gl) : braceDominates(lines, guardIdx, sinkIdx, gl);
  if (!verdict.dominates) return verdict;
  // The guard constrains a value only until the name holding it is bound again: `if (!ok(u)) throw ..; u = other; fetch(u)`.
  if (reassignedBetween(lines, guardIdx, sinkIdx, guardCol, indentStyle, verdict.reason)) return result(false, 'guarded-value-reassigned');
  return verdict;
}

/** What the guard line IS: a line that only defines the allow-list, or a membership result never branched on, is not a check. */
function guardLinePrecheck(lines, guardIdx, sinkIdx) {
  const gl = code(lines[guardIdx]);
  if (DATA_DECL.test(gl) && !/\.\s*(?:has|includes|contains|startsWith|startswith|StartsWith)\s*\(/.test(gl)) return result(false, 'data-declaration-not-a-check');
  const boolAssign = BOOLEAN_ASSIGN.exec(gl);
  if (boolAssign && !CONDITIONAL_HEAD.test(gl)) {
    const v = boolAssign[1].replace(/[$]/g, '\\$');
    const used = new RegExp(`(?:\\b(?:if|unless|while|assert|require|ensure|guard)\\b|&&|\\|\\||\\?|\\bnot\\b|!)[^\\n]*\\b${v}\\b|\\b${v}\\b[^\\n]*(?:&&|\\|\\||\\?)`);
    let branched = false;
    for (let i = guardIdx + 1; i <= sinkIdx && !branched; i++) branched = used.test(code(lines[i]));
    if (!branched) return result(false, 'result-never-branched-on');
  }
  return null;
}

// A brace-less conditional head on its own line (`if (x)`, `else`, `for (..)`): the statement on the next line runs only under it.
const BRACELESS_HEAD = /^\s*(?:\}\s*)?(?:else\s*$|(?:else\s+)?(?:if|while|for|unless)\b.*\)\s*$)/;

/**
 * Where the guard sits on its own line, in a brace-style file. Returns a reason the guard cannot dominate anything after the line,
 * or null: the guard is in the branch of another condition (`if (x) check(u)`, or `if (x)` alone on the line above), or the block
 * holding it closes again on the same line (`try { check(u) } catch (e) {}`, `if (x) { check(u) }`).
 */
function guardPlacementOnLine(lines, guardIdx, guardCol) {
  let prev = guardIdx - 1;
  while (prev >= 0 && blank(lines[prev])) prev--;
  if (prev >= 0 && BRACELESS_HEAD.test(code(lines[prev]))) return 'guard-under-condition';
  if (!Number.isInteger(guardCol)) return null;
  const stmts = statementsOf(codeKeepingColumns(lines[guardIdx]), true);
  const g = stmts.findIndex((s) => guardCol >= s.from && guardCol <= s.to);
  if (g < 0) return null;
  const gs = stmts[g];
  // Guard-shaped text inside the braces of a same-line conditional whose block leaves (`if (!auth.ok) { note(..); return deny(..); }`)
  // is that conditional's failing branch, not a guard of its own: judge the conditional itself. A block that does not leave
  // (`if (x) { check(u) }`) is not re-anchored and is still rejected below.
  if (gs.depth > 0) {
    let h = g - 1;
    while (h >= 0 && stmts[h].depth >= gs.depth) h--;
    if (h >= 0 && stmts[h].depth === gs.depth - 1 && CONDITIONAL_STMT.test(stmts[h].text)) {
      let exits = false;
      for (let i = h + 1; i < stmts.length && stmts[i].depth >= gs.depth; i++) if (stmts[i].depth === gs.depth && /^\s*(?:return|throw|break|continue)\b/.test(stmts[i].text)) exits = true;
      if (exits) return guardPlacementOnLine(lines, guardIdx, stmts[h].from + (stmts[h].text.length - stmts[h].text.trimStart().length));
    }
  }
  const end = conditionEnd(gs.text);
  if (CONDITIONAL_STMT.test(gs.text) && end > 0 && guardCol - gs.from >= end) return 'guard-under-condition';
  for (let i = g + 1; i < stmts.length; i++) if (stmts[i].depth < gs.depth) return 'guard-block-closed-before-sink';
  // A guard opened in a block at the line's start that the line itself closes (`{ check(u) }` with the `{` before the guard).
  let d = 0;
  const c = codeKeepingColumns(lines[guardIdx]);
  for (let i = guardCol; i < c.length; i++) { if (c[i] === '{') d++; else if (c[i] === '}') { d--; if (d < 0) return 'guard-block-closed-before-sink'; } }
  return null;
}

/**
 * Is a name the guard constrains bound again after the guard and before the sink? The names are those the guard's own statement or
 * condition reads, plus those the sink line reads that were already in use at the guard (a guard on a value derived from them). The
 * guard's own failing branch is skipped when the sink is outside it: an assignment there replaces the unchecked value (`next = "/"`).
 * On the sink line, whose sink column is unknown, any statement but the last one counts.
 */
function reassignedBetween(lines, guardIdx, sinkIdx, guardCol, indentStyle, reason) {
  const gLine = codeKeepingColumns(lines[guardIdx]);
  const gStmts = statementsOf(gLine, !indentStyle);
  let gi = Number.isInteger(guardCol) ? gStmts.findIndex((s) => guardCol >= s.from && guardCol <= s.to) : -1;
  if (gi < 0) gi = 0;
  const headEnd = Math.min(sinkIdx, headEndIdx(lines, guardIdx));
  let headText = gStmts.length ? gLine.slice(gStmts[gi].from) : gLine;
  for (let i = guardIdx + 1; i <= headEnd && i < sinkIdx; i++) headText += ' ' + code(lines[i]);
  const names = guardedNames(headText);
  const sinkStmts = statementsOf(code(lines[sinkIdx]), !indentStyle);
  const earlier = lines.slice(Math.max(0, guardIdx - 40), guardIdx + 1).map(code).join('\n');
  for (const s of sinkStmts) for (const n of bindingsRead(s.text)) if (new RegExp(`(?:^|[^\\w$.])${n.replace(/[$]/g, '\\$')}\\b`).test(earlier)) names.add(n);
  if (!names.size) return false;
  const sinkInBranch = reason === 'sink-inside-guarded-branch';
  const skip = new Set();
  if (!sinkInBranch && CONDITIONAL_HEAD.test(code(lines[guardIdx]))) {
    if (indentStyle) {
      const g0 = indentOf(lines[guardIdx]);
      for (let i = headEnd + 1; i < sinkIdx; i++) { if (blank(lines[i])) continue; if (indentOf(lines[i]) <= g0) break; skip.add(i); }
    } else {
      const block = branchRange(lines, guardIdx);
      if (block) for (let i = block.start; i <= block.end; i++) skip.add(i);
    }
  }
  const rebinds = indentStyle
    ? (text) => { const n = assignedName(text); return !!n && names.has(n); }
    : (text) => assignedNames(text).some((n) => names.has(n)) || memberRebound(text, names, headText);
  // the rest of the guard's own line, after the guard's statement (unless that is the guard's branch)
  if (!skip.has(guardIdx)) for (let i = gi + 1; i < gStmts.length; i++) if (rebinds(gStmts[i].text)) return true;
  for (let i = Math.max(guardIdx + 1, headEnd + 1); i < sinkIdx; i++) {
    if (skip.has(i) || blank(lines[i])) continue;
    const c = code(lines[i]);
    if (/,\s*$/.test(c)) continue; // an argument or element line of a call spread over lines (`url=url,`), not a statement
    for (const s of statementsOf(c, !indentStyle)) if (rebinds(s.text)) return true;
  }
  for (let i = 0; i < sinkStmts.length - 1; i++) if (rebinds(sinkStmts[i].text)) return true;
  // A loop or catch head on the sink's own statement binds before the sink runs (`for (const url of list) fetch(url)`).
  const lastSink = sinkStmts.length ? sinkStmts[sinkStmts.length - 1].text : '';
  if (!indentStyle) for (const re of [FOR_BINDING, CATCH_BINDING]) { const m = re.exec(lastSink); if (m && patternNames(m[1]).some((n) => names.has(n))) return true; }
  return false;
}

/** A line with string contents and a trailing comment turned into spaces, every other character left where it was, so a column from the original line still points at the same place. */
function codeKeepingColumns(line) {
  return String(line ?? '')
    .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, (m) => m[0] + ' '.repeat(Math.max(0, m.length - 2)) + (m.length > 1 ? m[0] : ''))
    .replace(/\/\/.*$/, (m) => ' '.repeat(m.length))
    .replace(/(^|\s)#.*$/, (m, p) => p + ' '.repeat(m.length - p.length));
}
/**
 * The statements of one line of code (strings already blanked), nested blocks included. A `;` ends a statement, and so does a
 * `{` or `}` outside parentheses and brackets (a block opens or closes there), so `{ a(); b(); }` is two statements at block
 * depth 1, not one statement. Each statement records the block depth it starts at, relative to the line's start. A brace inside
 * parentheses (an object literal argument, a callback body) stays part of its statement. With `exprBraces` (brace languages), so
 * does the brace of an object literal or a destructuring pattern (`= {`, `const {`, `return {`).
 */
function statementsOf(c, exprBraces = false) {
  const out = []; let paren = 0; let brace = 0; let from = 0; let fromDepth = 0;
  const push = (to) => { if (/\S/.test(c.slice(from, to))) out.push({ from, to, text: c.slice(from, to), depth: fromDepth }); };
  for (let i = 0; i < c.length; i++) {
    const ch = c[i];
    if (ch === '(' || ch === '[') paren++;
    else if (ch === ')' || ch === ']') paren = Math.max(0, paren - 1);
    // A brace that opens an object literal or a destructuring pattern (`= {`, `const {`, `return {`) belongs to its statement.
    else if (ch === '{' && exprBraces && (paren > 0 || /(?:[^=!<>]=|\b(?:const|let|var|return))\s*$/.test(c.slice(Math.max(0, i - 12), i)))) paren++;
    else if (ch === '}' && paren > 0 && exprBraces) paren--;
    else if (paren === 0 && (ch === ';' || ch === '{' || ch === '}')) {
      push(i);
      if (ch === '{') brace++; else if (ch === '}') brace--;
      from = i + 1; fromDepth = brace;
    }
  }
  push(c.length);
  return out;
}
/** What follows the parenthesised condition of an `if (...)`-style statement: the part that runs when the check fails. */
function afterCondition(s) {
  const open = s.indexOf('(');
  if (open < 0) return s.replace(/^\s*(?:if|unless|assert|guard)\b[^:]*:?/, '');
  let d = 0;
  for (let i = open; i < s.length; i++) { if (s[i] === '(') d++; else if (s[i] === ')') { d--; if (d === 0) return s.slice(i + 1); } }
  return '';
}
const SAME_LINE_WORDS = new Set(['if', 'else', 'return', 'throw', 'new', 'await', 'const', 'let', 'var', 'true', 'false', 'null', 'undefined', 'this', 'self', 'not', 'and', 'or', 'raise', 'in', 'is', 'None', 'Error', 'typeof', 'void', 'yield', 'async', 'function']);
// The left-hand side of a statement that binds or rebinds a plain name: `x = ..`, `let x = ..`, `x += ..`, `x := ..`, `x++`.
const ASSIGN_HEAD = /^\s*(?:(?:const|let|var|my|local|val|auto)\s+)?([A-Za-z_$][\w$]*)\s*(?:[-+*/%&|^]|\*\*|\?\?|\|\||&&|<<|>>>?|:)?=(?![=>])/;
const INCDEC = /^\s*(?:(?:\+\+|--)\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*(?:\+\+|--))\s*$/;
/** The name a statement (re)binds, or null. */
function assignedName(text) {
  const m = ASSIGN_HEAD.exec(text);
  if (m) return m[1];
  const n = INCDEC.exec(text);
  return n ? (n[1] || n[2]) : null;
}
// Brace-language binding shapes beyond `x = ..` (the statement-order fallback; indentation languages keep `assignedName` alone):
// a destructuring pattern (`({ url } = b)`, `[url] = p`, `const { a: { url } } = b`, defaults and rest elements), a tuple
// (`url, err := f()`), a loop binding (`for (const url of l)`, `for (String url : l)`, `for _, url := range l`) and a catch parameter.
const PATTERN_HEAD = /^\s*\(?\s*(?:(?:const|let|var|val|my|local|auto|final)\s+)?(?=[[{])/;
const IDENT = /^[A-Za-z_$][\w$]*$/;
/**
 * The left-hand side of a statement's first assignment operator (`=`, `:=`, `+=`, ...; not `==`, `=>`, `<=`, `>=`, `!=`), or null.
 * Found by a scan, not a regex with a repeated group, so a long line costs one pass.
 */
function assignmentLhs(text) {
  const t = String(text);
  for (let i = 0; i < t.length && i < 400; i++) {
    if (t[i] !== '=') continue;
    const prev = t[i - 1]; const next = t[i + 1];
    if (next === '=' || next === '>' || prev === '=' || prev === '!' || prev === '<' || prev === '>') return null;
    let end = i;
    if (prev === ':') end = i - 1;
    else if (prev && '+-*/%&|^?'.includes(prev)) { end = i - 1; while (end > 0 && '*?|&<>'.includes(t[end - 1]) && end > i - 3) end--; }
    return t.slice(0, end);
  }
  return null;
}
/** `a, b := f()` / `for _, url := range l`: the names of a tuple assignment, or []. */
function tupleNames(text) {
  const lhs = assignmentLhs(text);
  if (lhs === null || !lhs.includes(',')) return [];
  const parts = lhs.replace(/^\s*for\s/, '').split(',').map((x) => x.trim());
  return parts.length >= 2 && parts.every((x) => IDENT.test(x)) ? parts : [];
}
const FOR_BINDING = /^\s*for\s*\(\s*(?:(?:const|let|var|final|auto)\s+)?(?:[\w<>\[\],.?]+\s+)?([A-Za-z_$][\w$]*|[[{].*?[\]}])\s*(?:\bof\b|\bin\b|:(?!:))/;
const CATCH_BINDING = /^\s*catch\s*\(\s*(?:[\w.|<> ]+\s+)?([A-Za-z_$][\w$]*|[[{].*?[\]}])\s*\)/;
/** The names a destructuring pattern binds: object keys (before `:`) and names after a `.` are not bindings. */
function patternNames(p) {
  const out = []; const re = /[A-Za-z_$][\w$]*/g; let m;
  while ((m = re.exec(p))) {
    const before = p.slice(0, m.index).replace(/\s+$/, '');
    const after = p.slice(m.index + m[0].length);
    if (before.endsWith('.')) continue;
    if (/^\s*:(?!:)/.test(after)) continue;
    out.push(m[0]);
  }
  return out;
}
/** Every plain name a brace-language statement binds or rebinds. */
function assignedNames(text) {
  const out = [];
  const one = assignedName(text);
  if (one) out.push(one);
  const ph = PATTERN_HEAD.exec(text);
  if (ph) {
    const open = ph[0].length; const close = { '[': ']', '{': '}' }[text[open]];
    let d = 0; let end = -1;
    for (let i = open; i < text.length; i++) { if (text[i] === text[open]) d++; else if (text[i] === close) { d--; if (d === 0) { end = i; break; } } }
    if (end > 0 && /^\s*\)?\s*(?::[^=]+)?=(?![=>])/.test(text.slice(end + 1))) out.push(...patternNames(text.slice(open, end + 1)));
  }
  out.push(...tupleNames(text));
  const fb = FOR_BINDING.exec(text);
  if (fb) out.push(...patternNames(fb[1]));
  const cb = CATCH_BINDING.exec(text);
  if (cb) out.push(...patternNames(cb[1]));
  return out;
}
/** `opts.url = x` / `opts.url += x`: the member path written, as its parts, or null. */
function memberAssignParts(text) {
  const lhs = assignmentLhs(text);
  if (lhs === null) return null;
  const parts = lhs.replace(/^\s*\(/, '').split('.').map((x) => x.trim());
  return parts.length >= 2 && parts.every((x) => IDENT.test(x)) ? parts : null;
}
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/**
 * A write to a member path of a guarded object (`opts.url = x`) rebinds the checked value when the guard read that path, a prefix
 * of it (`opts.url` when `opts.url.host` is written) or an extension of it, or read the object itself bare (`isAllowed(opts)`).
 * A different property (`opts.timeout = 5` after a check of `opts.url`) does not.
 */
function memberRebound(text, names, guardText) {
  const parts = memberAssignParts(text);
  if (!parts) return false;
  if (!names.has(parts[0])) return false;
  const g = String(guardText || '');
  if (new RegExp(`(?:^|[^\\w$.])${reEsc(parts[0])}\\b(?!\\s*\\.)`).test(g)) return true;
  for (let k = 2; k <= parts.length; k++) if (new RegExp(`(?:^|[^\\w$.])${reEsc(parts.slice(0, k).join('.'))}(?![\\w$])`).test(g)) return true;
  return false;
}
/** Plain names a piece of code READS: not a property name after `.`, not the name a leading assignment binds, not a keyword. */
function bindingsRead(text) {
  const t = String(text);
  const target = ASSIGN_HEAD.exec(t);
  const body = target ? t.slice(target[0].length) : t;
  const out = new Set();
  const re = /[A-Za-z_$][\w$]*/g; let m;
  while ((m = re.exec(body))) {
    const before = body.slice(0, m.index).replace(/\s+$/, '');
    if (before.endsWith('.') || before.endsWith('?.')) continue;
    if (!SAME_LINE_WORDS.has(m[0])) out.add(m[0]);
  }
  return out;
}
const hasCallUsing = (s, ids) => /[A-Za-z_$\])]\s*\(/.test(s) && [...bindingsRead(s)].some((w) => ids.has(w));
const CONDITIONAL_STMT = /^\s*(?:else\s+)?(?:if|unless|elif|elsif|while|guard)\b/;
/** End column (exclusive, within the statement) of a conditional statement's parenthesised condition, or -1. */
function conditionEnd(s) {
  const open = s.indexOf('(');
  if (open < 0) return -1;
  let d = 0;
  for (let i = open; i < s.length; i++) { if (s[i] === '(') d++; else if (s[i] === ')') { d--; if (d === 0) return i + 1; } }
  return -1;
}
/**
 * The names a guard constrains: the plain names its condition (a conditional) or its statement (a straight-line check) reads.
 * A rebinding of one of them after the guard means the sink no longer reads the value that was checked.
 */
function guardedNames(stmtText) {
  if (CONDITIONAL_STMT.test(stmtText)) {
    const end = conditionEnd(stmtText);
    if (end > 0) return bindingsRead(stmtText.slice(0, end).replace(/^\s*(?:else\s+)?(?:if|unless|elif|elsif|while|guard)\b/, ''));
  }
  return bindingsRead(stmtText);
}

/**
 * A guard and a sink on one line. The line is split into statements, nested blocks included, each with its block depth. The guard
 * credits the sink only when, in source order: the guard's statement comes first (or the guard is part of the sink's own
 * statement); the guard is not inside the branch of another condition on the line; the guard's block is still open at the sink
 * (a `try { check } catch {}` or `if (x) { check }` that closed before it does not count); a conditional guard's failing branch
 * leaves (or the sink is inside its branch); and no statement between them rebinds a name the guard constrains.
 *
 * With the sink's column unknown, which is what the callers have today, the sink is NOT inferred from a shared identifier when that
 * would grant the guard: any statement before the guard that calls with a value the guard names may be the sink, so the verdict is
 * "not proven"; otherwise every later statement that calls with such a value is a candidate and each must satisfy the rules above.
 */
function sameLineOrder(lineCode, guardCol, sinkCol, braceStyle = false) {
  const stmts = statementsOf(lineCode, braceStyle);
  if (stmts.length <= 1) return result(true, 'same-line');
  const at = (col) => { const i = stmts.findIndex((s) => col >= s.from && col <= s.to); return i < 0 ? null : i; };
  let g = Number.isInteger(guardCol) ? at(guardCol) : null;
  if (g === null) {
    // No column for the guard: it is located by shape, the last statement that is a check whose failing branch exits.
    for (let i = stmts.length - 1; i >= 0 && g === null; i--) {
      const t = stmts[i].text;
      if (CONDITIONAL_STMT.test(t) && TERMINATOR.test(t.slice(Math.max(0, conditionEnd(t))))) g = i;
    }
    if (g === null) return result(false, 'guard-not-located-on-line');
  }
  const gs = stmts[g];
  const gColIn = Number.isInteger(guardCol) ? guardCol - gs.from : null;
  // A guard in the branch of another condition: `if (x) check(u)` with the guard after the condition.
  if (CONDITIONAL_STMT.test(gs.text) && gColIn !== null && gColIn >= conditionEnd(gs.text) && conditionEnd(gs.text) > 0) {
    return result(false, 'guard-under-condition-on-line');
  }
  const conditional = CONDITIONAL_STMT.test(gs.text) && conditionEnd(gs.text) > 0;
  // A conditional whose branch is a block: the statements right after it at a deeper depth.
  let branchEnd = g;
  if (conditional && !/\S/.test(gs.text.slice(conditionEnd(gs.text)))) {
    for (let i = g + 1; i < stmts.length && stmts[i].depth > gs.depth; i++) branchEnd = i;
  }
  const branchExitsHere = () => {
    if (!conditional) return true;
    const tail = gs.text.slice(conditionEnd(gs.text));
    if (/\S/.test(tail)) return TERMINATOR.test(tail);
    const names = guardedNames(gs.text);
    for (let i = g + 1; i <= branchEnd; i++) {
      if (stmts[i].depth !== gs.depth + 1) continue;
      if (TERMINATOR.test(stmts[i].text)) return true;
      const lit = LITERAL_ASSIGN.exec(stmts[i].text.trim());
      if (lit && names.has(lit[1].replace(/^\$/, '').split('.')[0])) return true;
    }
    return false;
  };
  const names = guardedNames(gs.text);
  // Is candidate statement k (> g) protected: still inside the guard's block, failing branch handled, nothing rebinds a guarded name?
  const protects = (k) => {
    const inBranch = k > g && k <= branchEnd;
    for (let i = g + 1; i <= k; i++) if (stmts[i].depth < gs.depth) return 'guard-block-closed-before-sink';
    if (!inBranch && !branchExitsHere()) return 'failing-branch-does-not-exit';
    for (let i = (inBranch ? g + 1 : branchEnd + 1); i < k; i++) {
      if (braceStyle) {
        if (assignedNames(stmts[i].text).some((n) => names.has(n)) || memberRebound(stmts[i].text, names, gs.text)) return 'guarded-value-reassigned';
        continue;
      }
      const n = assignedName(stmts[i].text);
      if (n && names.has(n)) return 'guarded-value-reassigned';
    }
    return null;
  };
  if (Number.isInteger(sinkCol)) {
    const k = at(sinkCol);
    if (k !== null) {
      if (k < g) return result(false, 'guard-after-sink-on-line');
      if (k === g) return result(true, 'same-line');
      const why = protects(k);
      return why ? result(false, why) : result(true, 'same-line');
    }
  }
  // Sink column unknown. A statement before the guard that calls with a guarded value may be the sink: not proven.
  if (stmts.slice(0, g).some((s) => hasCallUsing(s.text, names))) return result(false, 'guard-after-sink-on-line');
  const candidates = [];
  for (let i = g + 1; i < stmts.length; i++) if (hasCallUsing(stmts[i].text, names)) candidates.push(i);
  if (!candidates.length) {
    // The only use is the guard's own statement: a straight-line guard is part of the sink's expression (`fetch(safe(u))`).
    return conditional ? result(false, 'sink-not-located-on-line') : result(true, 'same-line');
  }
  for (const k of candidates) { const why = protects(k); if (why) return result(false, why); }
  return result(true, 'same-line');
}

function declaredName(declLine) {
  const c = code(declLine);
  const kw = /(?:function\s*\*?\s*|def\s+|fn\s+|fun\s+|func\s+(?:\([^)]*\)\s*)?|sub\s+)([A-Za-z_$][\w$]*)/.exec(c);
  if (kw) return kw[1];
  const typed = /([A-Za-z_$][\w$]*)\s*\(/.exec(c);
  return typed ? typed[1] : null;
}

/** The named function that contains line `idx`, as `{ declIdx, endIdx }`, or null at module level. */
function enclosingFunction(lines, idx, indentStyle) {
  if (indentStyle) return enclosingFunctionByIndent(lines, idx, indentOf(lines[idx]));
  let need = 0;
  for (let i = idx - 1; i >= 0; i--) {
    const c = code(lines[i]);
    for (let k = c.length - 1; k >= 0; k--) {
      if (c[k] === '}') need++;
      else if (c[k] === '{') {
        if (need > 0) { need--; continue; }
        const head = isFunctionBoundary(c) ? i : (/^\s*\{\s*$/.test(c) && i > 0 && isFunctionBoundary(code(lines[i - 1])) ? i - 1 : -1);
        if (head >= 0) {
          let depth = 0; let end = lines.length - 1;
          scan: for (let m = i; m < lines.length; m++) {
            const t = code(lines[m]);
            for (const ch of t) { if (ch === '{') depth++; else if (ch === '}') { depth--; if (depth === 0) { end = m; break scan; } } }
          }
          return { declIdx: head, endIdx: end };
        }
      }
    }
  }
  return null;
}

function enclosingFunctionByIndent(lines, idx, ind) {
  for (let i = idx - 1; i >= 0; i--) {
    if (blank(lines[i])) continue;
    const cur = indentOf(lines[i]);
    if (cur >= ind) continue;
    if (isFunctionBoundary(code(lines[i]))) {
      let end = i;
      for (let k = i + 1; k < lines.length; k++) { if (blank(lines[k])) continue; if (indentOf(lines[k]) <= cur) break; end = k; }
      return { declIdx: i, endIdx: end };
    }
    ind = cur;
  }
  return null;
}

/** The guard is in a helper function that ended before the sink. It protects the sink only if the sink's code calls that helper first and the guard cannot be skipped inside it. */
function calleeGuardDominates({ lines, guardIdx, sinkIdx, fn, file, depth }) {
  if (depth >= 3) return result(false, 'call-chain-too-deep');
  const name = declaredName(lines[fn.declIdx]);
  if (!name) return result(false, 'different-function');
  const call = new RegExp(`\\b${name.replace(/[$]/g, '\\$')}\\s*\\(`);
  let callIdx = -1;
  for (let i = fn.endIdx + 1; i <= sinkIdx; i++) { if (call.test(code(lines[i])) && !isFunctionBoundary(code(lines[i]))) { callIdx = i; break; } }
  if (callIdx < 0) return result(false, 'different-function');
  // 1. inside the helper the guard must be on every path to the helper's exit: at the function's own level, and either a straight-line
  //    statement or a check whose failing branch leaves. (The helper's exit is not a "sink", so this is judged on its own.)
  const forced = guardForcedBeforeExit(lines, guardIdx, fn, looksIndented(lines, file));
  if (!forced.ok) return result(false, `callee-guard-not-forced:${forced.reason}`);
  // 2. in the sink's code the call must itself run before the sink
  const outside = guardDominatesSink({ lines, guardIdx: callIdx, sinkIdx, file, depth: depth + 1 });
  if (!outside.dominates) return result(false, `callee-not-forced-before-sink:${outside.reason}`);
  return result(true, 'validator-helper-called-before-sink');
}

/** Is the guard on every path to the end of its own function? */
function guardForcedBeforeExit(lines, guardIdx, fn, indentStyle) {
  const gl = code(lines[guardIdx]);
  if (DATA_DECL.test(gl)) return { ok: false, reason: 'data-declaration-not-a-check' };
  // The guard must sit at the function body's own nesting level, not inside an `if`, loop or `try` of its own.
  if (indentStyle) {
    let bodyIndent = -1;
    for (let i = fn.declIdx + 1; i <= fn.endIdx; i++) if (!blank(lines[i])) { bodyIndent = indentOf(lines[i]); break; }
    if (indentOf(lines[guardIdx]) !== bodyIndent) return { ok: false, reason: 'guard-nested-in-helper' };
  } else {
    let depth = 0; let opened = false;
    for (let i = fn.declIdx; i < guardIdx; i++) {
      for (const ch of code(lines[i])) { if (ch === '{') { depth++; opened = true; } else if (ch === '}') depth--; }
    }
    if (!opened || depth !== 1) return { ok: false, reason: 'guard-nested-in-helper' };
  }
  const conditional = CONDITIONAL_HEAD.test(gl);
  if (!conditional) return { ok: true, reason: 'straight-line-in-helper' };
  if (branchExits(lines, guardIdx, indentStyle)) return { ok: true, reason: 'failing-branch-exits' };
  return { ok: false, reason: 'failing-branch-does-not-exit' };
}

const LITERAL_ASSIGN = /^\s*(?:[\w$.]+\s+)?([A-Za-z_$][\w$]*(?:\.[\w$]+)*)\s*=\s*(?:'[^']*'|"[^"]*"|`[^`]*`|""|null|None|nil|undefined|false|0)\s*;?\s*$/;
const identsOf = (text) => new Set((String(text).match(/[A-Za-z_$][\w$]*/g) || []).map((x) => x.replace(/^\$/, '')));

/**
 * Does the failing branch REPLACE the value the condition checked with a literal (`if (bad($next)) { $next = "/"; }`)? Then no path reaches
 * the sink carrying the unchecked value, which is what a guard is for. The assigned name must be one the condition names.
 */
function branchNeutralizes(lines, guardIdx, indentStyle) {
  const gl = code(lines[guardIdx]);
  const checked = identsOf(gl.replace(/^\s*(?:\}\s*)?(?:else\s+)?(?:if|unless|elif|elsif|while|until|when|guard)\b/, ''));
  const bodyIdx = [];
  if (indentStyle) {
    const gi = indentOf(lines[guardIdx]);
    for (let i = guardIdx + 1; i < lines.length; i++) { if (blank(lines[i])) continue; if (indentOf(lines[i]) <= gi) break; bodyIdx.push(i); }
  } else {
    const block = branchRange(lines, guardIdx);
    if (block) for (let i = block.start; i <= block.end; i++) bodyIdx.push(i);
  }
  for (const i of bodyIdx) {
    const stmt = code(lines[i]).replace(/^[^{]*\{/, '').replace(/\}\s*$/, '');
    for (const part of stmt.split(';')) {
      const m = LITERAL_ASSIGN.exec(part.trim());
      if (m && checked.has(m[1].replace(/^\$/, '').split('.')[0])) return true;
    }
  }
  return false;
}

/** Does the branch a conditional guard opens leave the function (throw, return, exit, abort)? Polarity is not judged. */
function branchExits(lines, guardIdx, indentStyle) {
  if (branchNeutralizes(lines, guardIdx, indentStyle)) return true;
  const gl = code(lines[guardIdx]);
  if (indentStyle) {
    if (MODIFIER_EXIT.test(gl)) return true;
    const gi = indentOf(lines[guardIdx]);
    if (/:\s*\S/.test(gl) && TERMINATOR.test(gl.slice(gl.lastIndexOf(':') + 1))) return true;
    const body = [];
    for (let i = guardIdx + 1; i < lines.length; i++) { if (blank(lines[i])) continue; if (indentOf(lines[i]) <= gi) break; body.push(i); }
    const inner = body.length ? indentOf(lines[body[0]]) : -1;
    return body.some((i) => indentOf(lines[i]) === inner && TERMINATOR.test(code(lines[i])));
  }
  const block = branchRange(lines, guardIdx);
  const afterCond = gl.replace(/^\s*(?:\}\s*)?(?:else\s+)?(?:if|unless|elif|elsif|while|until|when|guard)\b/, '');
  if (!block || block.start === guardIdx) {
    if (TERMINATOR.test(afterCond.replace(/^\s*\([^)]*\)/, '')) || /\breturn\b|\bthrow\b/.test(afterCond)) return true;
  }
  return !!(block && branchTerminates(lines, block));
}

function braceDominates(lines, guardIdx, sinkIdx, gl) {
  // Depth at the START of each line, relative to the guard line's own start.
  const depthStart = new Array(sinkIdx - guardIdx + 2).fill(0);
  let depth = 0;
  for (let i = guardIdx; i <= sinkIdx; i++) {
    depthStart[i - guardIdx] = depth;
    const c = code(lines[i]);
    const { open, close } = countBraces(c);
    depth += open - close;
  }
  // The guard's enclosing block must still be open at the sink: nothing between may dip below the guard's own level.
  for (let i = guardIdx + 1; i <= sinkIdx; i++) {
    if (depthStart[i - guardIdx] < 0) return result(false, 'guard-block-closed-before-sink');
  }

  if (!CONDITIONAL_HEAD.test(gl) && !/\?[^:]*:/.test(gl)) return result(true, 'straight-line-before-sink');
  if (/\?[^:]*:/.test(gl) && !CONDITIONAL_HEAD.test(gl)) return result(false, 'unknown-shape');

  // A conditional guard. Case 1: the sink sits INSIDE the branch the condition opens.
  const block = branchRange(lines, guardIdx);
  if (block && sinkIdx > block.start && sinkIdx <= block.end) return result(true, 'sink-inside-guarded-branch');
  // Case 2: the condition guards an early exit and the sink comes after it.
  const afterCond = gl.replace(/^\s*(?:\}\s*)?(?:else\s+)?(?:if|unless|elif|elsif|while|until|when|guard)\b/, '');
  if (!block || block.start === guardIdx) {
    // Single-line form: `if (!allowed(h)) return;` : an exit on the same line, after the condition.
    if (TERMINATOR.test(afterCond.replace(/^\s*\([^)]*\)/, '')) || /\breturn\b|\bthrow\b/.test(afterCond)) return result(true, 'early-exit-on-guard-line');
  }
  if (block && branchTerminates(lines, block)) return result(true, 'failing-branch-exits');
  if (branchNeutralizes(lines, guardIdx, false)) return result(true, 'failing-branch-neutralizes-value');
  return result(false, 'failing-branch-does-not-exit');
}

/** [start, end] line indices of the `{ ... }` block opened at or after `idx`, or null. */
function branchRange(lines, idx) {
  let depth = 0; let start = -1;
  for (let i = idx; i < Math.min(lines.length, idx + 40); i++) {
    // A statement that ended on the previous line (`if (bad(u)) throw e;`) has no block: a brace on a later line opens something
    // else (`const opts = { .. }`), not this branch.
    if (start < 0 && i > idx && /;\s*$/.test(code(lines[i - 1]))) return null;
    const c = code(lines[i]);
    for (const ch of c) {
      if (ch === '{') { if (start < 0) start = i; depth++; }
      else if (ch === '}') { depth--; if (start >= 0 && depth === 0) return { start, end: i }; }
    }
    // A brace-less single statement ends the search at the next line that is not part of the condition.
    if (start < 0 && i > idx && !/[(&|,]\s*$/.test(code(lines[i - 1]))) return null;
  }
  return null;
}

function branchTerminates(lines, block) {
  let depth = 0;
  for (let i = block.start; i <= block.end; i++) {
    const c = code(lines[i]);
    // Only a statement at the branch's own top level counts: a `return` buried in a nested `if` inside it does not stop the branch.
    const startDepth = depth;
    depth += countBraces(c).open - countBraces(c).close;
    const topLevel = i === block.start ? true : startDepth === 1;
    if (topLevel && TERMINATOR.test(i === block.start ? c.slice(c.indexOf('{') + 1) : c)) return true;
  }
  return false;
}

/**
 * A throwing validator called as a plain statement directly inside a `try:` block, where EVERY `except` handler of that `try`
 * leaves (raise, return, abort), and the sink comes after the whole try statement at the try's own level or deeper:
 *
 *     try:
 *         check_url(u)
 *     except PolicyError as e:
 *         raise ValueError(...)
 *     fetch(u)
 *
 * Either the validator returned normally or the exception it raised ends the function, so the sink runs only after the check
 * passed. A handler that swallows (`pass`, a log line) breaks it, and so does an `else:` clause (code there is skipped by
 * nothing). Indentation style only.
 */
function tryGuardHandlersExit(lines, guardIdx, sinkIdx, gl) {
  if (CONDITIONAL_HEAD.test(gl) || BOOLEAN_ASSIGN.test(gl)) return false;
  const gi = indentOf(lines[guardIdx]);
  // The guard must be a direct statement of the try body.
  let tryIdx = -1;
  for (let i = guardIdx - 1; i >= 0; i--) {
    if (blank(lines[i])) continue;
    const ind = indentOf(lines[i]);
    if (ind >= gi) { if (ind === gi) continue; continue; }
    tryIdx = /^\s*try\s*:\s*$/.test(code(lines[i])) ? i : -1;
    break;
  }
  if (tryIdx < 0) return false;
  const ti = indentOf(lines[tryIdx]);
  let handlers = 0;
  let end = -1;
  for (let i = guardIdx + 1; i <= sinkIdx; i++) {
    if (blank(lines[i])) continue;
    const ind = indentOf(lines[i]);
    if (ind > ti) continue;
    if (ind < ti) return false;
    const c = code(lines[i]);
    if (/^\s*except\b[^:]*:\s*$/.test(c)) {
      handlers++;
      const body = [];
      for (let k = i + 1; k < lines.length; k++) { if (blank(lines[k])) continue; if (indentOf(lines[k]) <= ti) break; body.push(k); }
      const inner = body.length ? indentOf(lines[body[0]]) : -1;
      if (!body.some((k) => indentOf(lines[k]) === inner && TERMINATOR.test(code(lines[k])))) return false;
      continue;
    }
    if (/^\s*finally\s*:\s*$/.test(c)) continue;
    if (/^\s*else\s*:\s*$/.test(c)) return false;
    end = i;
    break;
  }
  if (!handlers || end < 0) return false;
  // From the end of the try statement to the sink, nothing may close the try's own block.
  for (let i = end; i <= sinkIdx; i++) { if (!blank(lines[i]) && indentOf(lines[i]) < ti) return false; }
  return true;
}

/**
 * The last line of an indentation-style conditional head that spans several lines (`if ok and allowed(\n    url,\n):`): the line on
 * which every bracket opened since the guard line is closed again. A single-line head is its own end.
 */
function headEndIdx(lines, guardIdx) {
  let depth = 0;
  for (let i = guardIdx; i < Math.min(lines.length, guardIdx + 30); i++) {
    for (const ch of code(lines[i])) { if (ch === '(' || ch === '[' || ch === '{') depth++; else if (ch === ')' || ch === ']' || ch === '}') depth--; }
    if (depth <= 0) return i;
  }
  return guardIdx;
}

function indentDominates(lines, guardIdx, sinkIdx, gl) {
  const gi = indentOf(lines[guardIdx]);
  // A head that continues over several lines (`if a and f(\n    x,\n):`) is part of the guard, not its body: its continuation lines are
  // skipped below, and the `:` that opens the block is read from the line that closes the head (found on a Django view whose
  // `url_has_allowed_host_and_scheme(` call listed its arguments one per line, so the body was read as empty).
  const headEnd = headEndIdx(lines, guardIdx);
  if (headEnd >= sinkIdx) return result(false, 'sink-inside-guard-head');
  const headTail = code(lines[headEnd]);
  // The guard's block must still enclose the sink: no non-blank line between may be LESS indented than the guard.
  for (let i = headEnd + 1; i <= sinkIdx; i++) {
    if (blank(lines[i])) continue;
    if (indentOf(lines[i]) < gi) {
      return tryGuardHandlersExit(lines, guardIdx, sinkIdx, gl)
        ? result(true, 'try-guard-every-handler-exits')
        : result(false, 'guard-block-closed-before-sink');
    }
  }
  if (MODIFIER_EXIT.test(gl)) return result(true, 'early-exit-on-guard-line');
  const head = CONDITIONAL_HEAD.test(gl) || /\bif\b|\bunless\b/.test(gl) && /:\s*$/.test(headTail);
  if (!head) return result(true, 'straight-line-before-sink');

  // A conditional: collect the indented block that follows the header.
  const bodyLines = [];
  for (let i = headEnd + 1; i < lines.length; i++) {
    if (blank(lines[i])) continue;
    if (indentOf(lines[i]) <= gi) break;
    bodyLines.push(i);
  }
  if (bodyLines.includes(sinkIdx) || (bodyLines.length && sinkIdx > bodyLines[0] && sinkIdx <= bodyLines[bodyLines.length - 1])) {
    return result(true, 'sink-inside-guarded-branch');
  }
  // One-liner `if not ok(x): raise ...`.
  const afterColon = headTail.slice(headTail.lastIndexOf(':') + 1);
  if (/:\s*\S/.test(headTail) && TERMINATOR.test(afterColon)) return result(true, 'early-exit-on-guard-line');
  // Direct statements of the block (one indent level in) that exit.
  const inner = bodyLines.length ? indentOf(lines[bodyLines[0]]) : -1;
  if (bodyLines.some((i) => indentOf(lines[i]) === inner && TERMINATOR.test(code(lines[i])))) return result(true, 'failing-branch-exits');
  if (branchNeutralizes(lines, guardIdx, true)) return result(true, 'failing-branch-neutralizes-value');
  return result(false, 'failing-branch-does-not-exit');
}
