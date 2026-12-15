// SQL text built from values is repaired by binding the values, only where the driver's placeholder form and each value's position are
// decidable. Both directions: the decidable shapes get a patch (executed against a real database for Python, and checked against the
// detector that raised the finding), the undecidable ones are needs-review with the missing fact named, and nothing else is touched.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { planDeterministicFix } from '../src/posture/deterministic-fix.js';
import { bindInterpolations } from '../src/posture/deterministic-fix-sql.js';

const plan = (file, src, line) => planDeterministicFix({ file, line, cwe: 'CWE-89', family: 'sql-injection' }, src);
const lineOf = (r, file, line) => r.patch[file].split('\n')[line - 1];
const PG = "const { Pool } = require('pg');\nconst pool = new Pool();\n";
const MY = "import mysql from 'mysql2/promise';\n";

test('JavaScript: values after a comparison, quoted values and value lists become placeholders in the driver\'s own form', () => {
  let r = plan('a.js', PG + "pool.query(`SELECT * FROM users WHERE id = ${id} AND name = '${req.query.name}'`);", 3);
  assert.equal(r.disposition, 'proposed'); assert.equal(r.ruleId, 'sql-bind-parameters');
  assert.equal(lineOf(r, 'a.js', 3), 'pool.query(`SELECT * FROM users WHERE id = $1 AND name = $2`, [id, req.query.name]);');
  assert.deepEqual(r.requiredObligations, ['rescan-original-absent', 'project-tests']);
  r = plan('a.ts', MY + 'await db.execute(`INSERT INTO t (a, b) VALUES (${a}, ${b})`);', 2);
  assert.equal(lineOf(r, 'a.ts', 2), 'await db.execute(`INSERT INTO t (a, b) VALUES (?, ?)`, [a, b]);');
  r = plan('a.ts', MY + 'await db.query(`SELECT 1 FROM t WHERE id IN (${a}, ${b}) LIMIT ${n}`);', 2);
  assert.equal(lineOf(r, 'a.ts', 2), 'await db.query(`SELECT 1 FROM t WHERE id IN (?, ?) LIMIT ?`, [a, b, n]);');
  // a statement spread over lines is rewritten in place and the rest of the file is untouched
  const multi = PG + 'const rows = await pool.query(`\n  SELECT * FROM users\n  WHERE id = ${id}\n`);\nconsole.log(rows);\n';
  r = plan('a.js', multi, 3);
  assert.equal(r.patch['a.js'], PG + 'const rows = await pool.query(`\n  SELECT * FROM users\n  WHERE id = $1\n`, [id]);\nconsole.log(rows);\n');
});

test('JavaScript: what a placeholder cannot carry, or what is not known, is needs-review with the fact named; nothing is guessed', () => {
  const cases = [
    [PG + 'pool.query(`SELECT * FROM users ORDER BY ${col}`);', 3, /does not stand where SQL takes a value/],
    [PG + 'pool.query(`SELECT * FROM ${table} WHERE id = 1`);', 3, /does not stand where SQL takes a value/],
    [PG + 'pool.query(`INSERT INTO t (a, ${c}) VALUES (1, 2)`);', 3, /does not stand where SQL takes a value/],
    [PG + "pool.query(`SELECT * FROM users WHERE name LIKE '%${q}%'`);", 3, /part of a longer quoted text/],
    [PG + 'pool.query(`SELECT * FROM users WHERE id = ${ids.join(",")}`);', 3, /nests a string/],
    [PG + 'pool.query(`SELECT * FROM users WHERE id = ${a + b}`);', 3, /more than a name or a member path/],
    [PG + 'pool.query(`SELECT * FROM users WHERE id = ${id}`, opts);', 3, /already passes other arguments/],
    ['db.query(`SELECT * FROM users WHERE id = ${id}`);', 1, /which database driver/],
    [PG + MY + 'pool.query(`SELECT * FROM users WHERE id = ${id}`);', 4, /which database driver/],
  ];
  for (const [src, line, why] of cases) {
    const r = plan('a.js', src, line);
    assert.equal(r.disposition, 'needs-review', src); assert.equal(r.patch, undefined);
    assert.match(r.missingFacts.join(' '), why, src);
  }
  assert.equal(plan('a.js', PG + 'pool.query(`SELECT 1`);', 3).disposition, 'not-applicable');
  // not a SQL finding, or not a language this rule owns: the rule says nothing
  assert.equal(planDeterministicFix({ file: 'a.js', line: 3, cwe: 'CWE-79', family: 'xss' }, PG + 'pool.query(`SELECT ${x}`);').ruleId, null);
  assert.equal(planDeterministicFix({ file: 'a.go', line: 1, cwe: 'CWE-89', family: 'sql-injection' }, 'db.Query("x" + id)').ruleId, null);
});

test('Python: an f-string statement is bound with the driver\'s placeholder, and the undecidable forms are needs-review', () => {
  let r = plan('a.py', 'import sqlite3\ncur.execute(f"SELECT * FROM u WHERE id = {uid} AND n = \'{name}\'")', 2);
  assert.equal(lineOf(r, 'a.py', 2), 'cur.execute("SELECT * FROM u WHERE id = ? AND n = ?", (uid, name))');
  r = plan('a.py', 'import psycopg2\ndef f(cur, user):\n    cur.execute(f"DELETE FROM u WHERE id = {user.id}")  # remove', 3);
  assert.equal(lineOf(r, 'a.py', 3), '    cur.execute("DELETE FROM u WHERE id = %s", (user.id,))  # remove');
  for (const [src, why] of [
    ['import psycopg2\ncur.execute(f"SELECT * FROM {table} WHERE id = 1")', /does not stand where SQL takes a value/],
    ['import psycopg2\ncur.execute(f"SELECT * FROM u WHERE n LIKE \'%{q}%\'")', /percent sign/],
    ['import sqlite3\ncur.execute(f"SELECT * FROM u WHERE n LIKE \'%{q}%\'")', /part of a longer quoted text/],
    ['import sqlite3\ncur.execute(f"SELECT * FROM u WHERE id = {uid:d}")', /conversion, a format/],
    ['cur.execute(f"SELECT * FROM u WHERE id = {uid}")', /which database driver/],
  ]) {
    const p = plan('a.py', src, src.split('\n').length);
    assert.equal(p.disposition, 'needs-review', src); assert.match(p.missingFacts.join(' '), why, src);
  }
});

test('bindInterpolations: a comma or parenthesis counts as a value position only inside VALUES(...) or IN(...)', () => {
  assert.deepEqual(bindInterpolations(['SELECT * FROM t WHERE a IN (', ', ', ')'], ['x', 'y'], '?'), { sql: 'SELECT * FROM t WHERE a IN (?, ?)', args: ['x', 'y'] });
  assert.ok(bindInterpolations(['SELECT a, ', ' FROM t'], ['col'], '?').refused);
  assert.ok(bindInterpolations(['SELECT f(', ') FROM t'], ['col'], '?').refused);
  assert.ok(bindInterpolations(['INSERT INTO t VALUES (1) RETURNING (', ')'], ['col'], '?').refused, 'the VALUES list is closed');
});

test('executed (Python, sqlite3): the patched statement returns the same row for a benign value and no row for a hostile one', (t) => {
  if (spawnSync('python3', ['--version']).status !== 0) return t.skip('python3 is not available');
  const body = (stmt) => `import sqlite3, sys, json\ncon = sqlite3.connect(":memory:")\ncur = con.cursor()\ncur.execute("CREATE TABLE u (id INTEGER, n TEXT)")\ncur.execute("INSERT INTO u VALUES (1, 'ann')")\ncur.execute("INSERT INTO u VALUES (2, 'bob')")\nname = sys.argv[1]\n${stmt}\nprint(json.dumps(cur.fetchall()))\n`;
  const vulnerable = body('cur.execute(f"SELECT id FROM u WHERE n = \'{name}\'")');
  const line = vulnerable.split('\n').findIndex((l) => l.includes('f"SELECT')) + 1;
  const r = plan('q.py', vulnerable, line);
  assert.equal(r.disposition, 'proposed');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlfix-'));
  try {
    fs.writeFileSync(path.join(dir, 'before.py'), vulnerable); fs.writeFileSync(path.join(dir, 'after.py'), r.patch['q.py']);
    const run = (f, arg) => spawnSync('python3', ['-I', path.join(dir, f), arg], { encoding: 'utf8' }).stdout.trim();
    const hostile = "x' OR '1'='1";
    assert.equal(run('before.py', 'ann'), '[[1]]'); assert.equal(run('after.py', 'ann'), '[[1]]', 'benign input: unchanged');
    assert.equal(run('before.py', hostile), '[[1], [2]]', 'the original really is injectable');
    assert.equal(run('after.py', hostile), '[]', 'hostile input: bound as a value, matches nothing');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the detector that reports the original is silent on the patch (JavaScript and Python)', async () => {
  const { runScan } = await import('../src/runScan.js');
  const sqli = async (files) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlfix-scan-'));
    const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, inCi: process.env.AGENTIC_SECURITY_DEEP_IN_CI };
    process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
    try {
      for (const [rel, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, rel), text);
      const { scan } = await runScan(dir);
      return scan.findings.filter((f) => f.cwe === 'CWE-89');
    } finally {
      if (prev.deep === undefined) delete process.env.AGENTIC_SECURITY_DEEP; else process.env.AGENTIC_SECURITY_DEEP = prev.deep;
      if (prev.inCi === undefined) delete process.env.AGENTIC_SECURITY_DEEP_IN_CI; else process.env.AGENTIC_SECURITY_DEEP_IN_CI = prev.inCi;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
  const js = "const express = require('express');\nconst { Pool } = require('pg');\nconst pool = new Pool();\nconst app = express();\napp.get('/u', async (req, res) => {\n  const id = req.query.id;\n  const rows = await pool.query(`SELECT * FROM users WHERE id = ${id}`);\n  res.json(rows.rows);\n});\n";
  const py = 'import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route("/u")\ndef u():\n    uid = request.args.get("id")\n    cur = sqlite3.connect("a.db").cursor()\n    cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n    return str(cur.fetchall())\n';
  for (const [file, src] of [['app.js', js], ['app.py', py]]) {
    const before = await sqli({ [file]: src });
    assert.ok(before.length >= 1, `${file}: the original is reported`);
    const r = planDeterministicFix(before[0], src);
    assert.equal(r.disposition, 'proposed', `${file}: ${JSON.stringify(r.missingFacts || r.reason || '')}`);
    assert.deepEqual(await sqli({ [file]: r.patch[file] }), [], `${file}: silent on the patch`);
  }
});

// 0.228.22: the statement forms beyond a template or an f-string passed straight to the call.
test('JavaScript: a concatenated statement and a statement held in a variable are bound; the refusals are the same ones', () => {
  let r = plan('a.js', PG + "pool.query('SELECT * FROM users WHERE id = ' + id);", 3);
  assert.equal(r.disposition, 'proposed'); assert.equal(lineOf(r, 'a.js', 3), "pool.query('SELECT * FROM users WHERE id = $1', [id]);");
  r = plan('a.js', PG + `pool.query("SELECT * FROM users WHERE name = '" + req.query.name + "' AND org = " + org);`, 3);
  assert.equal(lineOf(r, 'a.js', 3), 'pool.query("SELECT * FROM users WHERE name = $1 AND org = $2", [req.query.name, org]);');
  r = plan('a.js', PG + 'const sql = `SELECT * FROM users WHERE id = ${id}`;\nconst rows = await pool.query(sql);', 4);
  assert.equal(r.disposition, 'proposed');
  assert.equal(r.patch['a.js'], PG + 'const sql = `SELECT * FROM users WHERE id = $1`;\nconst sqlParams = [id];\nconst rows = await pool.query(sql, sqlParams);');
  assert.match(r.notes.join(' '), /assigned to `sql` was made constant; its values are read into `sqlParams` where the text was built/);
  for (const [src, line, why] of [
    [PG + "pool.query('SELECT * FROM ' + table + ' WHERE id = 1');", 3, /does not stand where SQL takes a value/],
    [PG + "pool.query('SELECT * FROM users WHERE id = ' + a + b);", 3, /not a template literal/],
    [PG + 'const sql = `SELECT * FROM users WHERE id = ${id}`;\nlog(sql);\nawait pool.query(sql);', 5, /assigned or used in more than one other place/],
    [PG + 'let sql = base;\nawait pool.query(sql);', 4, /not a form that can be rewritten/],
    [PG + "pool.query('SELECT * FROM users WHERE id = ' + id, opts);", 3, /already passes other arguments/],
  ]) { const p = plan('a.js', src, line); assert.equal(p.disposition, 'needs-review', src); assert.match(p.missingFacts.join(' '), why, src); }
});

test('Python: concatenation, % and .format() statements, a triple-quoted f-string and a statement variable are bound', () => {
  const S = 'import sqlite3\n';
  let r = plan('a.py', S + 'cur.execute("SELECT * FROM u WHERE id = %s" % uid)', 2);
  assert.equal(lineOf(r, 'a.py', 2), 'cur.execute("SELECT * FROM u WHERE id = ?", (uid,))');
  r = plan('a.py', S + 'cur.execute("SELECT * FROM u WHERE id = %s AND n = \'%s\'" % (uid, name))', 2);
  assert.equal(lineOf(r, 'a.py', 2), 'cur.execute("SELECT * FROM u WHERE id = ? AND n = ?", (uid, name))');
  r = plan('a.py', S + 'cur.execute("SELECT * FROM u WHERE id = {} AND n = \'{1}\'".format(uid, name))', 2);
  assert.equal(r.disposition, 'needs-review'); assert.match(r.missingFacts.join(' '), /mixes automatic and numbered fields/);
  r = plan('a.py', S + 'cur.execute("SELECT * FROM u WHERE id = {0} AND n = \'{1}\'".format(uid, name))', 2);
  assert.equal(lineOf(r, 'a.py', 2), 'cur.execute("SELECT * FROM u WHERE id = ? AND n = ?", (uid, name))');
  r = plan('a.py', S + 'cur.execute("SELECT * FROM u WHERE id = " + uid)', 2);
  assert.equal(lineOf(r, 'a.py', 2), 'cur.execute("SELECT * FROM u WHERE id = ?", (uid,))');
  r = plan('a.py', S + 'cur.execute(f"""\n    SELECT * FROM u\n    WHERE id = {uid}\n""")', 2);
  assert.equal(r.patch['a.py'], S + 'cur.execute("""\n    SELECT * FROM u\n    WHERE id = ?\n""", (uid,))');
  r = plan('a.py', S + 'def f(cur, uid):\n    sql = f"SELECT * FROM u WHERE id = {uid}"\n    cur.execute(sql)\n', 4);
  assert.equal(r.patch['a.py'], S + 'def f(cur, uid):\n    sql = "SELECT * FROM u WHERE id = ?"\n    sql_params = (uid,)\n    cur.execute(sql, sql_params)\n');
  for (const [src, why] of [
    [S + 'cur.execute("SELECT * FROM %s WHERE id = 1" % table)', /does not stand where SQL takes a value/],
    [S + 'cur.execute("SELECT * FROM u WHERE id = %d" % uid)', /directive other than %s/],
    [S + 'cur.execute("SELECT * FROM u WHERE id = %s" % (uid, extra))', /does not match the number of values/],
    [S + 'cur.execute("SELECT * FROM u WHERE id = {uid}".format(uid=uid))', /more than positional names/],
    [S + 'cur.execute("SELECT * FROM u WHERE id = %s" % get_id())', /more than names/],
  ]) { const p = plan('a.py', src, 2); assert.equal(p.disposition, 'needs-review', src); assert.match(p.missingFacts.join(' '), why, src); }
});

test('executed (Python, sqlite3): each new form returns the row for a benign value and nothing for a hostile one', (t) => {
  if (spawnSync('python3', ['--version']).status !== 0) { t.skip('python3 not available'); return; }
  const forms = [
    'cur.execute("SELECT name FROM u WHERE name = \'%s\'" % name)',
    'cur.execute("SELECT name FROM u WHERE name = \'{}\'".format(name))',
    'cur.execute("SELECT name FROM u WHERE name = \'" + name + "\'")',
    'sql = f"SELECT name FROM u WHERE name = \'{name}\'"\ncur.execute(sql)',
  ];
  for (const form of forms) {
    const src = 'import sqlite3\n' + form + '\n';
    const r = plan('a.py', src, src.trimEnd().split('\n').length);
    assert.equal(r.disposition, 'proposed', form);
    const body = r.patch['a.py'].split('\n').slice(1).join('\n');
    const prog = (value) => `import sqlite3\ncon = sqlite3.connect(":memory:")\ncur = con.cursor()\ncur.execute("CREATE TABLE u (name TEXT)")\ncur.execute("INSERT INTO u VALUES ('alice')")\ncur.execute("INSERT INTO u VALUES ('bob')")\nname = ${JSON.stringify(value)}\n${body}\nprint(len(cur.fetchall()))\n`;
    const run = (value) => spawnSync('python3', ['-I', '-c', prog(value)], { encoding: 'utf8' });
    assert.equal(run('alice').stdout.trim(), '1', form + ' benign: ' + run('alice').stderr);
    assert.equal(run("x' OR '1'='1").stdout.trim(), '0', form + ' hostile');
  }
});


// Outside review (0.228.23): a statement built into a variable read its values where the text was built, and the first version of this
// repair bound them at the call, so a value reassigned or mutated in between was sent instead of the one the original used. The values
// are now snapshotted where the text is built. Each case below runs the original and the candidate and compares what they return.
const pyRun = (prog) => spawnSync('python3', ['-I', '-c', prog], { encoding: 'utf8' });
const SEED = 'import sqlite3\ncon = sqlite3.connect(":memory:")\ncur = con.cursor()\ncur.execute("CREATE TABLE users (id INTEGER, name TEXT)")\ncur.execute("INSERT INTO users VALUES (1, \'alice\')")\ncur.execute("INSERT INTO users VALUES (2, \'bob\')")\n';

test('Python: a value reassigned or a member mutated between building the statement and running it binds the value the original used', (t) => {
  if (spawnSync('python3', ['--version']).status !== 0) { t.skip('python3 not available'); return; }
  const cases = [
    // the review's case: the name is reassigned after the text is built
    ['def q(cur, name):\n    query = f"SELECT id FROM users WHERE name = \'{name}\'"\n    name = \'bob\'\n    return cur.execute(query).fetchall()\nprint(q(cur, \'alice\'))\n', 3],
    // augmented assignment
    ['def q(cur, name):\n    query = f"SELECT id FROM users WHERE name = \'{name}\'"\n    name += \'x\'\n    return cur.execute(query).fetchall()\nprint(q(cur, \'alice\'))\n', 3],
    // a member value, mutated through a call in between
    ['class U:\n    def __init__(self, n): self.name = n\n    def rename(self, n): self.name = n\ndef q(cur, user):\n    query = f"SELECT id FROM users WHERE name = \'{user.name}\'"\n    user.rename(\'bob\')\n    return cur.execute(query).fetchall()\nprint(q(cur, U(\'alice\')))\n', 6],
    // the name deleted in between
    ['def q(cur, name):\n    query = f"SELECT id FROM users WHERE id = {name}"\n    del name\n    return cur.execute(query).fetchall()\nprint(q(cur, 1))\n', 3],
    // control: nothing changes in between, the ordinary case still gets a candidate with the same result
    ['def q(cur, name):\n    query = f"SELECT id FROM users WHERE name = \'{name}\'"\n    return cur.execute(query).fetchall()\nprint(q(cur, \'alice\'))\n', 3],
    // control: the call on the same line as the assignment
    ['name = \'alice\'\nquery = f"SELECT id FROM users WHERE name = \'{name}\'"; name = \'bob\'; print(cur.execute(query).fetchall())\n', 2],
  ];
  for (const [body, assignLine] of cases) {
    const src = SEED + body;
    const execLine = src.split('\n').findIndex((l) => /cur\.execute\(query\)/.test(l)) + 1;
    const r = plan('a.py', src, execLine);
    assert.equal(r.disposition, 'proposed', `${body}\n${JSON.stringify(r.missingFacts)}`);
    const orig = pyRun(src); const cand = pyRun(r.patch['a.py']);
    assert.equal(orig.status, 0, orig.stderr); assert.equal(cand.status, 0, `${r.patch['a.py']}\n${cand.stderr}`);
    assert.equal(cand.stdout, orig.stdout, `same rows as the original:\n${r.patch['a.py']}`);
    assert.match(r.patch['a.py'], /query_params = \(/, 'the values are read where the text is built');
    assert.ok(r.patch['a.py'].split('\n').findIndex((l) => /query_params = \(/.test(l)) + 1 <= SEED.split('\n').length + assignLine, 'the snapshot sits at the assignment, before anything in between');
  }
  // hostile input is still bound as one value in the snapshot form
  const src = SEED + 'def q(cur, name):\n    query = f"SELECT id FROM users WHERE name = \'{name}\'"\n    return cur.execute(query).fetchall()\nimport sys\nprint(q(cur, sys.argv[1] if len(sys.argv) > 1 else "x\' OR \'1\'=\'1"))\n';
  const r = plan('a.py', src, src.split('\n').findIndex((l) => /cur\.execute\(query\)/.test(l)) + 1);
  assert.equal(pyRun(src).stdout.trim(), '[(1,), (2,)]', 'the original is injectable');
  assert.equal(pyRun(r.patch['a.py']).stdout.trim(), '[]', 'the candidate is not');
});

test('JavaScript/TypeScript: a value reassigned or mutated between building the statement and the query binds the value the original used', async () => {
  // The candidate is run with a recording stand-in for the driver, so what the statement would have sent is observable.
  const run = async (src) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlfix-js-'));
    try {
      const prog = src.replace(PG, 'const sent = [];\nconst pool = { query: async (text, params) => { sent.push([text, params ?? null]); return { rows: [] }; } };\n') + '\nexport { sent };\n';
      fs.writeFileSync(path.join(dir, 'm.mjs'), prog);
      const m = await import(path.join(dir, 'm.mjs'));
      await m.main();
      return m.sent;
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  };
  // what the database would see: the text with each $n replaced by its value (a string as a quoted literal), as the original spliced it
  const effective = (sent) => sent.map(([text, params]) => (params ? text.replace(/\$(\d+)/g, (_m, i) => (typeof params[i - 1] === 'string' ? `'${params[i - 1]}'` : String(params[i - 1]))) : text));
  const cases = [
    'export async function main() {\n  let name = \'alice\';\n  const sql = `SELECT id FROM users WHERE name = \'${name}\'`;\n  name = \'bob\';\n  await pool.query(sql);\n}',
    'export async function main() {\n  const user = { name: \'alice\' };\n  const sql = `SELECT id FROM users WHERE name = \'${user.name}\'`;\n  user.name = \'bob\';\n  await pool.query(sql);\n}',
    'export async function main() {\n  let id = 1;\n  const sql = `SELECT id FROM users WHERE id = ${id}`;\n  await Promise.resolve(); id++;\n  await pool.query(sql);\n}',
    // control: nothing changes in between
    'export async function main() {\n  const id = 7;\n  const sql = \'SELECT id FROM users WHERE id = \' + id;\n  await pool.query(sql);\n}',
    // control: assignment and call on one line
    'export async function main() {\n  let n = \'alice\'; const sql = `SELECT 1 FROM t WHERE n = \'${n}\'`; n = \'bob\'; await pool.query(sql);\n}',
  ];
  for (const body of cases) {
    const src = PG + body;
    const line = src.split('\n').findIndex((l) => /pool\.query\(sql\)/.test(l)) + 1;
    for (const file of ['a.js', 'a.ts']) {
      const r = plan(file, src, line);
      assert.equal(r.disposition, 'proposed', `${body}\n${JSON.stringify(r.missingFacts)}`);
      assert.match(r.patch[file], /const sqlParams = \[/);
      if (file === 'a.ts') continue;   // the same text; executed once, as JavaScript
      assert.deepEqual(effective(await run(r.patch[file])), effective(await run(src)), `same statement as the original:\n${r.patch[file]}`);
    }
  }
});

test('the snapshot is refused, not guessed, when its name is taken or the line goes on after the assignment', () => {
  for (const [file, src, line, why] of [
    ['a.js', PG + 'const sqlParams = 1;\nconst sql = `SELECT * FROM users WHERE id = ${id}`;\nawait pool.query(sql);', 5, /already used in the file/],
    ['a.py', 'import sqlite3\nsql_params = 1\nsql = f"SELECT * FROM u WHERE id = {uid}"\ncur.execute(sql)', 4, /already used in the file/],
    ['a.js', PG + 'const sql = `SELECT * FROM users WHERE id = ${id}`, other = 2;\nawait pool.query(sql);', 4, /what follows the statement text/],
    ['a.py', 'import sqlite3\nsql = f"SELECT * FROM u WHERE id = {uid}" \\\n    if True else ""\ncur.execute(sql)', 4, /what follows the statement text/],
  ]) {
    const r = plan(file, src, line);
    assert.equal(r.disposition, 'needs-review', src); assert.match(r.missingFacts.join(' '), why, src);
  }
});

test('the detector that reports a statement built in a variable is silent on the snapshot patch (JavaScript and Python)', async () => {
  const { runScan } = await import('../src/runScan.js');
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, inCi: process.env.AGENTIC_SECURITY_DEEP_IN_CI };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
  const sqli = async (files) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlfix-snap-'));
    try { for (const [rel, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, rel), text); return (await runScan(dir)).scan.findings.filter((f) => f.cwe === 'CWE-89'); }
    finally { fs.rmSync(dir, { recursive: true, force: true }); }
  };
  try {
    const js = "const express = require('express');\nconst { Pool } = require('pg');\nconst pool = new Pool();\nconst app = express();\napp.get('/u', async (req, res) => {\n  const id = req.query.id;\n  const sql = `SELECT * FROM users WHERE id = ${id}`;\n  const rows = await pool.query(sql);\n  res.json(rows.rows);\n});\n";
    const py = 'import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route("/u")\ndef u():\n    uid = request.args.get("id")\n    cur = sqlite3.connect("a.db").cursor()\n    sql = f"SELECT * FROM users WHERE id = {uid}"\n    cur.execute(sql)\n    return str(cur.fetchall())\n';
    for (const [file, src] of [['app.js', js], ['app.py', py]]) {
      const before = await sqli({ [file]: src });
      const atCall = before.find((f) => /\.(?:query|execute)\(sql\)/.test(src.split('\n')[f.line - 1]));
      assert.ok(atCall, `${file}: the call is reported`);
      const r = planDeterministicFix(atCall, src);
      assert.equal(r.disposition, 'proposed', `${file}: ${JSON.stringify(r.missingFacts || '')}`);
      assert.deepEqual(await sqli({ [file]: r.patch[file] }), [], `${file}: silent on the patch`);
    }
  } finally {
    if (prev.deep === undefined) delete process.env.AGENTIC_SECURITY_DEEP; else process.env.AGENTIC_SECURITY_DEEP = prev.deep;
    if (prev.inCi === undefined) delete process.env.AGENTIC_SECURITY_DEEP_IN_CI; else process.env.AGENTIC_SECURITY_DEEP_IN_CI = prev.inCi;
  }
});

// The driver comes from the syntax tree: the connection the cursor was made from, then the file's real import statements.
test('Python: the driver is the one the connection was made with, through aliases, with-blocks and local imports', (t) => {
  if (spawnSync('python3', ['--version']).status !== 0) { t.skip('python3 not available'); return; }
  const cases = [
    // two drivers imported (one in a try/except fallback); the cursor was made from the aliased sqlite3 connection
    ['"""import psycopg2"""\nimport os, sqlite3 as lite\ntry:\n    import psycopg2\nexcept ImportError:\n    psycopg2 = None\n\ndef f(q):\n    conn = lite.connect("x")\n    cur = conn.cursor()\n    cur.execute(f"SELECT * FROM t WHERE id = {q}")\n', '?'],
    // a renamed name import, nested with-blocks
    ['from psycopg2 import connect as pgc\nimport sqlite3\n\ndef f(q):\n    with pgc("dsn") as conn:\n        with conn.cursor() as cur:\n            cur.execute(f"SELECT * FROM t WHERE id = {q}")\n', '%s'],
    // an import inside the function, a chained call
    ['def f(q):\n    import sqlite3\n    sqlite3.connect("x").execute(f"SELECT * FROM t WHERE id = {q}")\n', '?'],
    // one driver, imported in a function body only
    ['def g():\n    import pymysql\n    return pymysql.connect()\n\ndef f(cur, q):\n    cur.execute(f"SELECT * FROM t WHERE id = {q}")\n', '%s'],
  ];
  for (const [src, ph] of cases) {
    const line = src.split('\n').findIndex((l) => l.includes('execute(')) + 1;
    const r = plan('a.py', src, line);
    assert.equal(r.disposition, 'proposed', src);
    assert.ok(lineOf(r, 'a.py', line).includes('id = ' + ph + '"'), lineOf(r, 'a.py', line));
  }
  for (const [src, why] of [
    // a cursor passed in, two drivers imported: no guess
    ['import sqlite3\nimport pymysql\n\ndef f(cur, q):\n    cur.execute(f"SELECT * FROM t WHERE id = {q}")\n', /which database driver/],
    // the connection can be either driver
    ['import sqlite3, pymysql\n\ndef f(q, a):\n    conn = sqlite3.connect("x") if a else pymysql.connect()\n    conn.execute(f"SELECT * FROM t WHERE id = {q}")\n', /which database driver/],
    // the driver named only in a docstring and a comment
    ['"""uses psycopg2"""\n# import sqlite3\ndef f(cur, q):\n    cur.execute(f"SELECT * FROM t WHERE id = {q}")\n', /which database driver/],
    // a connection from a library the table does not know, even though sqlite3 is imported
    ['import sqlite3\nfrom django.db import connection\n\ndef f(q):\n    with connection.cursor() as cur:\n        cur.execute(f"SELECT * FROM t WHERE id = {q}")\n', /django\.db\.connection/],
  ]) {
    const line = src.split('\n').findIndex((l) => l.includes('execute(')) + 1;
    const p = plan('a.py', src, line);
    assert.equal(p.disposition, 'needs-review', src); assert.match(p.missingFacts.join(' '), why, src);
  }
});
