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
function pyPlaceholder(content) {
  const has = (names) => new RegExp(`^\\s*(?:import|from)\\s+(?:${names})\\b`, 'm').test(content);
  const question = has('sqlite3|aiosqlite');
  const percent = has('psycopg2|psycopg|pymysql|MySQLdb|mysql\\.connector|asyncpg_dbapi');
  return question === percent ? null : (question ? '?' : '%s');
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

function jsFix(finding, content) {
  const lines = content.split('\n');
  const start = lines.slice(0, finding.line - 1).join('\n').length + (finding.line > 1 ? 1 : 0);
  const lineText = lines[finding.line - 1] || '';
  const calls = [...lineText.matchAll(/\.\s*(?:query|execute|all|get|run|each)\s*\(\s*`/g)];
  if (calls.length !== 1) return review(calls.length ? 'which of the statement calls on the line the finding names' : 'the statement is not a template literal passed directly to query/execute/all/get/run/each on the reported line');
  const tick = start + calls[0].index + calls[0][0].length - 1;
  const t = readTemplate(content, tick);
  if (!t) return review('the statement text nests a string, a template or an escape that cannot be rewritten safely');
  if (!t.exprs.length) return na('the statement has no interpolation');
  const rest = content.slice(t.end + 1);
  if (!/^\s*\)/.test(rest)) return review('the call already passes other arguments; merge the values into its existing parameter list by hand');
  const style = jsPlaceholder(content);
  if (!style) return review('which database driver the file uses (none, or more than one placeholder style, is imported), so the placeholder form is unknown');
  const b = bindInterpolations(t.texts.slice(), t.exprs, style);
  if (b.refused) return review(b.refused);
  const patched = content.slice(0, tick) + '`' + b.sql + '`, [' + b.args.join(', ') + ']' + rest;
  return { disposition: 'proposed', ruleId: RULE, purpose: 'sql-parameter-binding', patch: { [finding.file]: patched }, scope: { line: finding.line, otherOccurrencesLeftAlone: 0 }, requiredObligations: OBLIGATIONS,
    notes: [`${b.args.length} value(s) moved into bound parameters (${style === '$n' ? '$1..' : '?'} placeholders)`],
    compatibility: 'a value that was spliced in as SQL text (a list, a fragment) is now sent as one value; check callers that relied on that' };
}

function pyFix(finding, content) {
  const lines = content.split('\n');
  const lineText = lines[finding.line - 1] || '';
  const m = /^(.*\.\s*execute\s*\(\s*)f(["'])(.*)\2(\s*\)\s*(?:#.*)?)$/.exec(lineText);
  if (!m) return review('the statement is not a single-line f-string passed as the only argument of execute() on the reported line');
  const q = m[2]; const body = m[3];
  if (body.includes(q) || body.includes('\\') || /\{\{|\}\}/.test(body)) return review('the f-string holds an escape, a doubled brace or its own quote character and cannot be rewritten safely');
  const texts = []; const exprs = []; let cur = '';
  for (let i = 0; i < body.length; i++) {
    if (body[i] === '{') {
      const close = body.indexOf('}', i);
      if (close < 0) return review('an unbalanced brace in the f-string');
      const e = body.slice(i + 1, close);
      if (/[!:{'"]/.test(e)) return review(`\`${e.slice(0, 40)}\` carries a conversion, a format or a nested string; bind it through a variable first`);
      texts.push(cur); exprs.push(e); cur = ''; i = close; continue;
    }
    cur += body[i];
  }
  texts.push(cur);
  if (!exprs.length) return na('the statement has no interpolation');
  const style = pyPlaceholder(content);
  if (!style) return review('which database driver the file uses (none, or more than one placeholder style, is imported), so the placeholder form is unknown');
  if (style === '%s' && texts.some((t) => t.includes('%'))) return review('the statement text holds a percent sign, which this driver reads as a placeholder; double it and bind the values by hand');
  const b = bindInterpolations(texts, exprs, style);
  if (b.refused) return review(b.refused);
  const tuple = b.args.length === 1 ? `(${b.args[0]},)` : `(${b.args.join(', ')})`;
  lines[finding.line - 1] = `${m[1]}${q}${b.sql}${q}, ${tuple}${m[4]}`;
  return { disposition: 'proposed', ruleId: RULE, purpose: 'sql-parameter-binding', patch: { [finding.file]: lines.join('\n') }, scope: { line: finding.line, otherOccurrencesLeftAlone: 0 }, requiredObligations: OBLIGATIONS,
    notes: [`${b.args.length} value(s) moved into bound parameters (${style} placeholders)`],
    compatibility: 'a value that was spliced in as SQL text (a list, a fragment) is now sent as one value; check callers that relied on that' };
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
