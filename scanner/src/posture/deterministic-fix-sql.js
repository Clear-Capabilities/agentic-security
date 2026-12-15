// SQL built by putting values into the statement text (CWE-89): move each value into a bound parameter.
//
// Designed from what the weakness is, not from particular reports: a statement whose text contains a request value is repaired by
// keeping the text constant and passing the values beside it. That is decidable only when
//   - the driver's placeholder form is known from the file's own imports (`$1` for pg, `?` for the mysql and sqlite drivers, `%s`
//     for the Python DB-API drivers that use it);
//   - the reported call takes the statement as its ONLY argument, as a JavaScript template literal or a Python f-string;
//   - every interpolation is a plain name or member path standing where SQL takes a VALUE: quoted (`'${x}'`), after a comparison,
//     or inside a VALUES(...) / IN(...) list.
// An interpolation in an identifier position (a column, a table, ORDER BY), a LIKE pattern with wildcards in the text, an expression
// more complex than a name, or a second argument already present is not something a placeholder can carry: the plan is
// `needs-review` and says which fact is missing. Nothing is guessed.
import { pythonFacts } from './python-edit.js';
const JS_EXT = /\.(?:[cm]?js|jsx|ts|tsx)$/i;
const PY_EXT = /\.py$/i;
const OBLIGATIONS = ['rescan-original-absent', 'project-tests'];
const RULE = 'sql-bind-parameters';

const review = (...missingFacts) => ({ disposition: 'needs-review', ruleId: RULE, missingFacts });
const na = (reason) => ({ disposition: 'not-applicable', ruleId: RULE, reason });

// Which placeholder the file's driver takes; null when no driver or two kinds are imported.
function jsPlaceholder(content) {
  const has = (names) => new RegExp(`(?:from\\s*|require\\(\\s*)['"\`](?:${names})(?:\\/[\\w./-]*)?['"\`]`).test(content);
  const numbered = has('pg|pg-promise|pg-pool|@neondatabase\\/serverless');
  const question = has('mysql|mysql2|sqlite3|better-sqlite3|sqlite|@libsql\\/client');
  return numbered === question ? null : (numbered ? '$n' : '?');
}
// Python: the driver is read from the syntax tree (python-edit.helper.py), never from the text. First the receiver of the reported
// execute() call is followed back through the enclosing scope (`cur = conn.cursor()`, `conn = lite.connect(...)`, `with pgc(dsn) as
// conn:`, aliases and function-local imports resolved); when that names a driver, its placeholder is the answer even if the file imports
// another driver too. When the chain cannot be followed (a cursor passed in as a parameter, a connection made in another function),
// every module an import statement names, anywhere in the file, decides: exactly one placeholder style or nothing. Text in a docstring
// or a comment is never an import. A connection made by a library this table does not know is needs-review, never a guess.
const PY_DRIVERS = [['?', /^(?:sqlite3|aiosqlite)(?:\.|$)/], ['%s', /^(?:psycopg2|psycopg|pymysql|MySQLdb|mysql\.connector|asyncpg_dbapi)(?:\.|$)/]];
function pyStyleOfModule(q) { for (const [style, re] of PY_DRIVERS) if (re.test(q)) return style; return null; }
export function pyPlaceholder(content, line, factsFn = pythonFacts) {
  const f = factsFn(content, line);
  if (!f || !f.ok) return { refused: f && f.unavailable ? `python3, to read which database driver the file uses (${f.error})` : `a file that parses, to read which database driver it uses (${(f && f.error) || 'no answer'})` };
  const execs = (f.calls || []).filter((c) => c.line <= line && line <= c.endLine && c.attrSpan && /^execute(?:many)?$/.test(content.slice(c.attrSpan[0], c.attrSpan[1])));
  if (execs.length === 1 && execs[0].receiverOrigin) {
    const origin = execs[0].receiverOrigin;
    const style = pyStyleOfModule(origin);
    if (style) return { style, via: `the connection comes from ${origin.replace(/\._$/, '')}` };
    return { refused: `which placeholder the connection made by ${origin.replace(/\._$/, '')} takes; it is not one of the drivers this repair knows` };
  }
  const styles = new Set((f.importedModules || []).map(pyStyleOfModule).filter(Boolean));
  if (styles.size === 1) return { style: [...styles][0], via: 'the only database driver the file imports' };
  return { refused: 'which database driver the file uses (none, or more than one placeholder style, is imported, and the connection could not be followed to one), so the placeholder form is unknown' };
}

// Inside the last VALUES( or IN( of the text so far, with that parenthesis still open.
function inValueList(sql) {
  let at = -1;
  for (const m of sql.matchAll(/\b(?:VALUES|IN)\s*\(/gi)) at = m.index + m[0].length;
  if (at < 0) return false;
  let depth = 1;
  for (const c of sql.slice(at)) { if (c === '(') depth++; else if (c === ')') depth--; if (depth === 0) return false; }
  return true;
}
const AFTER_COMPARISON = /(?:=|<>|!=|<=|>=|<|>|\bLIMIT|\bOFFSET)\s*$/i;
const VALUE_ENDS = /^\s*(?:$|[),;]|(?:AND|OR|ORDER|GROUP|LIMIT|OFFSET|RETURNING|WHERE|HAVING|FOR)\b)/i;

// A plain name or member path (`a`, `req.body.id`, `row[0]`), checked one segment at a time.
const SEGMENT = /^[A-Za-z_$][\w$]*$/;
const INDEX = /^\[\d+\]$/;
function isNamePath(e) {
  const parts = e.split('.');
  return parts.every((p) => {
    const at = p.indexOf('[');
    const name = at < 0 ? p : p.slice(0, at);
    const idx = at < 0 ? [] : p.slice(at).split(/(?=\[)/);
    return SEGMENT.test(name) && idx.every((x) => INDEX.test(x));
  });
}

/**
 * Turn the pieces of an interpolated statement into constant text plus the list of bound expressions.
 * @param {string[]} texts  the literal pieces, one more than `exprs`
 * @param {string[]} exprs  the interpolated expressions
 * @returns {{sql:string, args:string[]} | {refused:string}}
 */
export function bindInterpolations(texts, exprs, style) {
  let sql = ''; const args = [];
  for (let k = 0; k < exprs.length; k++) {
    const e = exprs[k].trim();
    if (!isNamePath(e)) return { refused: `\`${e.slice(0, 40)}\` is more than a name or a member path; bind it through a variable first` };
    let before = sql + texts[k]; let after = texts[k + 1];
    const quoted = /'$/.test(before) && /^'/.test(after);
    if (quoted) { before = before.slice(0, -1); texts[k + 1] = after = after.slice(1); }
    else if (/['%_]$/.test(before) || /^['%_]/.test(after)) return { refused: `\`${e}\` is part of a longer quoted text (a LIKE pattern or a concatenated literal); build that text in a variable and bind the variable` };
    else if (!((AFTER_COMPARISON.test(before) || (/[,(]\s*$/.test(before) && inValueList(before))) && VALUE_ENDS.test(after))) {
      return { refused: `\`${e}\` does not stand where SQL takes a value (a column, a table or a sort key cannot be a bound parameter); check it against a fixed list of names` };
    }
    args.push(e);
    sql = before + (style === '$n' ? `$${args.length}` : style);
  }
  sql += texts[exprs.length];
  return { sql, args };
}

// Read a JavaScript template literal starting at the backtick at `tick`. Null when it nests a string or another template.
function readTemplate(text, tick) {
  const texts = []; const exprs = []; let cur = ''; let i = tick + 1;
  while (i < text.length) {
    const c = text[i];
    if (c === '\\') return null;
    if (c === '`') { texts.push(cur); return { end: i, texts, exprs }; }
    if (c === '$' && text[i + 1] === '{') {
      const close = text.indexOf('}', i + 2);
      if (close < 0) return null;
      const e = text.slice(i + 2, close);
      if (/[`'"{]/.test(e)) return null;
      texts.push(cur); exprs.push(e); cur = ''; i = close + 1; continue;
    }
    cur += c; i++;
  }
  return null;
}

// ── Reading a statement expression ──────────────────────────────────────────────────────────────────────────────────────
// A statement can be written four ways besides a template literal or an f-string passed straight to the call: joined with
// "+", built with Python's "%" or ".format()", or held in a variable that the call then names. Each reader returns the same
// thing, the literal pieces and the expressions between them, or null when the text is not exactly that form. Nothing is
// evaluated, and an escape, a nested quote or an expression more complex than a name is a refusal, as before.
const skipWs = (text, i) => { while (i < text.length && /[ \t]/.test(text[i])) i++; return i; };
const skipWsNl = (text, i) => { while (i < text.length && /\s/.test(text[i])) i++; return i; };

// A plain quoted string at "pos" (' or ", or a Python triple quote when "triple" is allowed). Null on an escape.
function readQuoted(text, pos, triple) {
  const q = text[pos];
  if (q !== '"' && q !== "'") return null;
  const tq = triple && text.startsWith(q.repeat(3), pos) ? q.repeat(3) : q;
  const from = pos + tq.length; const end = text.indexOf(tq, from);
  if (end < 0) return null;
  const value = text.slice(from, end);
  if (value.includes('\\') || (tq.length === 1 && value.includes('\n'))) return null;
  return { value, end: end + tq.length - 1, quote: tq };
}
// A name or member path at "pos": returns where it ends, or -1.
function readName(text, pos) {
  const m = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\d+\])*/.exec(text.slice(pos, pos + 200));
  return m ? pos + m[0].length - 1 : -1;
}
// "<string> + <name> + <string> ..." starting at pos. At least one string and one name, never two names in a row.
function readConcat(text, pos, triple) {
  const texts = ['']; const exprs = []; let i = pos; let lastWas = null; let quote = null; let strings = 0;
  for (;;) {
    const s = readQuoted(text, i, triple);
    if (s) { if (lastWas === 'str') return null; texts[texts.length - 1] += s.value; quote = quote || s.quote; strings++; lastWas = 'str'; i = s.end + 1; }
    else { const e = readName(text, i); if (e < 0 || lastWas === 'name') return null; exprs.push(text.slice(i, e + 1)); texts.push(''); lastWas = 'name'; i = e + 1; }
    const j = skipWsNl(text, i);
    if (text[j] !== '+' || text[j + 1] === '+' || text[j + 1] === '=') { return strings && exprs.length ? { texts, exprs, end: i - 1, quote } : null; }
    i = skipWsNl(text, j + 1);
  }
}
// The top-level, comma-separated names of "(a, b.c)" or a single bare name, starting at pos. Returns { exprs, end }.
function readNameList(text, pos) {
  if (text[pos] !== '(') { const e = readName(text, pos); return e < 0 ? null : { exprs: [text.slice(pos, e + 1)], end: e }; }
  const exprs = []; let i = skipWsNl(text, pos + 1);
  while (text[i] !== ')') {
    const e = readName(text, i); if (e < 0) return null;
    exprs.push(text.slice(i, e + 1)); i = skipWsNl(text, e + 1);
    if (text[i] === ',') i = skipWsNl(text, i + 1); else if (text[i] !== ')') return null;
  }
  return exprs.length ? { exprs, end: i } : null;
}
function splitOn(value, marker) { const texts = value.split(marker); return texts; }

// The statement expression that starts at "pos" in JavaScript: a template literal or a concatenation.
function readJsStatement(text, pos) {
  if (text[pos] === '`') { const tpl = readTemplate(text, pos); return tpl ? { texts: tpl.texts, exprs: tpl.exprs, end: tpl.end, write: (sql) => '`' + sql + '`' } : { refused: 'the statement text nests a string, a template or an escape that cannot be rewritten safely' }; }
  const c = readConcat(text, pos, false);
  if (c) return { texts: c.texts, exprs: c.exprs, end: c.end, write: (sql) => (sql.includes(c.quote) ? '`' + sql + '`' : c.quote + sql + c.quote) };
  return null;
}
// The same in Python: an f-string (one line or triple-quoted), a concatenation, "text" % values, or "text".format(values).
function readPyStatement(text, pos) {
  if ((text[pos] === 'f' || text[pos] === 'F') && (text[pos + 1] === '"' || text[pos + 1] === "'")) {
    const s = readQuoted(text, pos + 1, true);
    if (!s || /\{\{|\}\}/.test(s.value) || (s.quote.length === 1 && s.value.includes(s.quote))) return { refused: 'the f-string holds an escape, a doubled brace or its own quote character and cannot be rewritten safely' };
    const texts = []; const exprs = []; let cur = '';
    for (let i = 0; i < s.value.length; i++) {
      if (s.value[i] === '{') {
        const close = s.value.indexOf('}', i);
        if (close < 0) return { refused: 'an unbalanced brace in the f-string' };
        const e = s.value.slice(i + 1, close);
        if (/[!:{'"]/.test(e)) return { refused: '`' + e.slice(0, 40) + '` carries a conversion, a format or a nested string; bind it through a variable first' };
        texts.push(cur); exprs.push(e); cur = ''; i = close; continue;
      }
      cur += s.value[i];
    }
    texts.push(cur);
    return { texts, exprs, end: s.end, write: (sql) => s.quote + sql + s.quote };
  }
  const s = readQuoted(text, pos, true);
  if (!s) return null;
  const after = skipWs(text, s.end + 1);
  // "text" % name  /  "text" % (a, b)
  if (text[after] === '%' && text[after + 1] !== '=') {
    const list = readNameList(text, skipWs(text, after + 1));
    if (!list || text[list.end + 1] === '(' || text[list.end + 1] === '[') return { refused: 'the values after % are more than names; bind them through variables first' };
    const texts = splitOn(s.value, '%s');
    if (texts.some((x) => x.includes('%'))) return { refused: 'the statement uses a % directive other than %s, which cannot be turned into a placeholder safely' };
    if (texts.length - 1 !== list.exprs.length) return { refused: 'the number of %s directives does not match the number of values' };
    return { texts, exprs: list.exprs, end: list.end, write: (sql) => s.quote + sql + s.quote };
  }
  // "text".format(a, b) with {} or {0} fields only
  if (text.startsWith('.format(', s.end + 1)) {
    const list = readNameList(text, s.end + '.format'.length + 1);
    if (!list) return { refused: 'the arguments of .format() are more than positional names; bind them through variables first' };
    const texts = []; const exprs = []; let cur = ''; let auto = 0; let numbered = false;
    for (let i = 0; i < s.value.length; i++) {
      if (s.value[i] === '{') {
        const close = s.value.indexOf('}', i); if (close < 0) return { refused: 'an unbalanced brace in the format string' };
        const field = s.value.slice(i + 1, close);
        if (field === '' ? numbered : (/^\d+$/.test(field) && auto > 0)) return { refused: 'the format string mixes automatic and numbered fields, which Python itself rejects' };
        if (/^\d+$/.test(field)) numbered = true;
        const idx = field === '' ? auto++ : /^\d+$/.test(field) ? Number(field) : -1;
        if (idx < 0 || idx >= list.exprs.length) return { refused: 'the format string uses a named or out-of-range field; bind the values through variables first' };
        texts.push(cur); exprs.push(list.exprs[idx]); cur = ''; i = close; continue;
      }
      if (s.value[i] === '}') return { refused: 'an unbalanced brace in the format string' };
      cur += s.value[i];
    }
    texts.push(cur);
    return { texts, exprs, end: list.end, write: (sql) => s.quote + sql + s.quote };
  }
  const c = readConcat(text, pos, true);
  if (c) return { texts: c.texts, exprs: c.exprs, end: c.end, write: (sql) => c.quote + sql + c.quote };
  return null;
}

const proposal = (finding, patched, args, style, extraNote) => ({ disposition: 'proposed', ruleId: RULE, purpose: 'sql-parameter-binding', patch: { [finding.file]: patched }, scope: { line: finding.line, otherOccurrencesLeftAlone: 0 }, requiredObligations: OBLIGATIONS,
  notes: [`${args.length} value(s) moved into bound parameters (${style === '$n' ? '$1..' : style} placeholders)`, ...(extraNote ? [extraNote] : [])],
  compatibility: 'a value that was spliced in as SQL text (a list, a fragment) is now sent as one value; check callers that relied on that' });

// A statement held in a variable: "const sql = <statement>; db.query(sql)". Decidable only when the name is assigned once, a
// few lines above the call, and used nowhere else: then the assignment becomes the constant text and the call gets the values.
function variableStatement(content, callArgPos, read, declBefore) {
  const nameEnd = readName(content, callArgPos);
  if (nameEnd < 0) return null;
  const name = content.slice(callArgPos, nameEnd + 1);
  if (!/^[A-Za-z_$][\w$]*$/.test(name) || content[skipWsNl(content, nameEnd + 1)] !== ')') return null;
  const uses = [...content.matchAll(new RegExp('(?<![\\w$.])' + name.replace(/[$]/g, '\\$') + '(?![\\w$])', 'g'))];
  if (uses.length !== 2) return { refused: 'the statement is held in `' + name + '`, which is assigned or used in more than one other place; bind the values where the text is built' };
  const at = uses[0].index;
  const lineStart = content.lastIndexOf('\n', at - 1) + 1;
  const eq = /^[ \t]*=(?!=)[ \t]*/.exec(content.slice(at + name.length, at + name.length + 40));
  if (at >= callArgPos || !declBefore.test(content.slice(lineStart, at)) || !eq) return { refused: 'where `' + name + '` is assigned its statement text' };
  if (content.slice(at, callArgPos).split('\n').length > 25) return { refused: 'the statement text of `' + name + '` is built too far from the call to be sure nothing changes it in between' };
  const exprPos = at + name.length + eq[0].length;
  const st = read(content, exprPos);
  if (!st) return { refused: 'the text assigned to `' + name + '` is not a form that can be rewritten (a template, an f-string, a concatenation or a format call)' };
  if (st.refused) return st;
  return { ...st, exprPos, nameEnd, name, lineStart };
}

// WHEN THE VALUES ARE READ. A template literal or an f-string reads its values where the text is built; a bound parameter list
// written at the call reads them where the statement runs. Between the two a value can be reassigned or the object holding it
// mutated (`name = 'bob'`, `user.name = ...`, any call that might do either), and the repaired statement would then send other
// values than the original did. So the values are snapshotted where the text is built: a new list right after the assignment,
// holding exactly the interpolated expressions in order, and the call passes that list. Nothing runs between the original
// evaluation point and the snapshot. Refused (needs-review) when the list's name is already taken or the assignment is followed
// on its line by anything but a statement end or a comment.
function snapshotPatch(content, st, sql, values, lang) {
  const listName = lang === 'py' ? `${st.name}_params` : `${st.name}Params`;
  if (new RegExp('(?<![\\w$])' + listName.replace(/[$]/g, '\\$') + '(?![\\w$])').test(content)) return { refused: 'a name for the snapshot of the values (`' + listName + '` is already used in the file); bind the values where the text is built by hand' };
  let eol = content.indexOf('\n', st.end + 1); if (eol < 0) eol = content.length;
  const tail = content.slice(st.end + 1, eol);
  const indent = /^[ \t]*/.exec(content.slice(st.lineStart))[0];
  const decl = lang === 'py' ? `${listName} = ${values}` : `const ${listName} = ${values};`;
  let at; let insert;
  if (lang === 'py' ? /^[ \t]*(?:#.*)?$/.test(tail) : /^[ \t]*;?[ \t]*(?:\/\/.*)?$/.test(tail)) { at = eol; insert = `\n${indent}${decl}`; }
  else {
    const semi = /^[ \t]*;/.exec(tail);
    if (!semi) return { refused: 'what follows the statement text of `' + st.name + '` on its line, so the values cannot be snapshotted where the text is built' };
    at = st.end + 1 + semi[0].length; insert = ` ${decl}${lang === 'py' ? ';' : ''}`;
  }
  if (at > st.nameEnd) return { refused: 'where to snapshot the values of `' + st.name + '` before the call' };
  return { patched: content.slice(0, st.exprPos) + st.write(sql) + content.slice(st.end + 1, at) + insert + content.slice(at, st.nameEnd + 1) + ', ' + listName + content.slice(st.nameEnd + 1), listName };
}
const SNAPSHOT_NOTE = (name, list) => 'the statement text assigned to `' + name + '` was made constant; its values are read into `' + list + '` where the text was built, as the original read them, and the call binds that list';

function jsFix(finding, content) {
  const lines = content.split('\n');
  const start = lines.slice(0, finding.line - 1).join('\n').length + (finding.line > 1 ? 1 : 0);
  const lineText = lines[finding.line - 1] || '';
  const calls = [...lineText.matchAll(/\.\s*(?:query|execute|all|get|run|each)\s*\(\s*/g)];
  if (calls.length !== 1) return review(calls.length ? 'which of the statement calls on the line the finding names' : 'the statement is not a template literal passed directly to query/execute/all/get/run/each on the reported line');
  const argPos = start + calls[0].index + calls[0][0].length;
  const style = jsPlaceholder(content);
  let st = readJsStatement(content, argPos); let viaVariable = null;
  if (!st) {
    viaVariable = variableStatement(content, argPos, readJsStatement, /(?:^|[;{}\s])(?:const|let|var)\s+$/);
    if (!viaVariable) return review('the statement is not a template literal passed directly to query/execute/all/get/run/each on the reported line');
    st = viaVariable;
  }
  if (st.refused) return review(st.refused);
  if (!st.exprs.length) return na('the statement has no interpolation');
  if (!style) return review('which database driver the file uses (none, or more than one placeholder style, is imported), so the placeholder form is unknown');
  const b = bindInterpolations(st.texts.slice(), st.exprs, style);
  if (b.refused) return review(b.refused);
  const values = '[' + b.args.join(', ') + ']';
  if (viaVariable) {
    const snap = snapshotPatch(content, st, b.sql, values, 'js');
    if (snap.refused) return review(snap.refused);
    return proposal(finding, snap.patched, b.args, style, SNAPSHOT_NOTE(st.name, snap.listName));
  }
  const rest = content.slice(st.end + 1);
  if (!/^\s*\)/.test(rest)) return review('the call already passes other arguments; merge the values into its existing parameter list by hand');
  return proposal(finding, content.slice(0, argPos) + st.write(b.sql) + ', ' + values + rest, b.args, style);
}

function pyFix(finding, content) {
  const lines = content.split('\n');
  const start = lines.slice(0, finding.line - 1).join('\n').length + (finding.line > 1 ? 1 : 0);
  const lineText = lines[finding.line - 1] || '';
  const calls = [...lineText.matchAll(/\.\s*execute\s*\(\s*/g)];
  if (calls.length !== 1) return review('the statement is not a single-line f-string passed as the only argument of execute() on the reported line');
  const argPos = start + calls[0].index + calls[0][0].length;
  let st = readPyStatement(content, argPos); let viaVariable = null;
  if (!st) {
    viaVariable = variableStatement(content, argPos, readPyStatement, /^[ \t]*$/);
    if (!viaVariable) return review('the statement is not a single-line f-string passed as the only argument of execute() on the reported line');
    st = viaVariable;
  }
  if (st.refused) return review(st.refused);
  if (!st.exprs.length) return na('the statement has no interpolation');
  const driver = pyPlaceholder(content, finding.line);
  if (driver.refused) return review(driver.refused);
  const style = driver.style;
  if (style === '%s' && st.texts.some((x) => x.includes('%'))) return review('the statement text holds a percent sign, which this driver reads as a placeholder; double it and bind the values by hand');
  const b = bindInterpolations(st.texts.slice(), st.exprs, style);
  if (b.refused) return review(b.refused);
  const tuple = b.args.length === 1 ? '(' + b.args[0] + ',)' : '(' + b.args.join(', ') + ')';
  if (viaVariable) {
    const snap = snapshotPatch(content, st, b.sql, tuple, 'py');
    if (snap.refused) return review(snap.refused);
    return proposal(finding, snap.patched, b.args, style, SNAPSHOT_NOTE(st.name, snap.listName));
  }
  const rest = content.slice(st.end + 1);
  if (!/^\s*\)/.test(rest)) return review('the call already passes other arguments; merge the values into its existing parameter list by hand');
  return proposal(finding, content.slice(0, argPos) + st.write(b.sql) + ', ' + tuple + rest, b.args, style);
}

/** The plan for a SQL-injection finding, or null when the finding is not one or the file is not JavaScript, TypeScript or Python. */
export function planSqlFix(finding, content) {
  const cwe = String(finding.cwe || ''), fam = String(finding.family || '');
  if (!/CWE-89\b/.test(cwe) && !/^sql.?injection/i.test(fam)) return null;
  const js = JS_EXT.test(finding.file), py = PY_EXT.test(finding.file);
  if (!js && !py) return null;
  if (!Number.isInteger(finding.line) || finding.line < 1) return review('the line of the statement call');
  return js ? jsFix(finding, content) : pyFix(finding, content);
}
