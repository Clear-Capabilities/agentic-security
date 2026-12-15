// Review item 5, second half: the TypeScript type checker names the function a call reaches (ir/ts-checker.js `calleesByFile`), and the
// call graph and the taint engine take that answer before any name-based rule. Each positive is a cross-file shape the name-based
// resolution missed (a barrel re-export of a factory, a method on a returned object, an object-literal service, a default-exported
// instance, a namespace import); the checker-off run of the same project is pinned so the comparison stays meaningful. The refusing
// twins: a same-named method on a different class is not taken for the vulnerable one, an interface method is no answer, and two
// calls of one name on one line that reach different functions give no answer for that line.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadTypeScript, typeScriptRequestParams } from '../src/ir/ts-checker.js';
import { runScan } from '../src/runScan.js';

const TS = loadTypeScript(null);
const skip = TS.ts ? false : `no in-process TypeScript compiler: ${TS.reason}`;

const REPO = [
  "import { Pool } from 'pg';",
  'const pool = new Pool();',
  'export class Repo {',
  '  find(name: string) {',
  "    return pool.query(\"SELECT * FROM t WHERE n='\" + name + \"'\");",
  '  }',
  '}',
  'export class SafeRepo {',
  '  find(name: string) {',
  "    return pool.query('SELECT * FROM t WHERE n = $1', [name]);",
  '  }',
  '}',
  'export function makeRepo(): Repo { return new Repo(); }',
  'export function makeSafe(): SafeRepo { return new SafeRepo(); }',
  'export default new Repo();',
  '',
].join('\n');
const SINK = { file: 'src/db/repo.ts', line: 5 };
const handler = (imports, call) => `import express from 'express';\n${imports}\nconst app = express();\napp.get('/x', (req, res) => {\n  res.json(${call});\n});\n`;

const SHAPES = {
  'barrel re-export of a factory': { 'src/db/index.ts': "export * from './repo';\n", 'src/h.ts': handler("import { makeRepo } from './db';\nconst r = makeRepo();", 'r.find(req.query.n as string)') },
  'method on a returned object': { 'src/h.ts': handler("import { makeRepo } from './db/repo';", 'makeRepo().find(req.query.n as string)') },
  'default-exported instance': { 'src/h.ts': handler("import repo from './db/repo';", 'repo.find(req.query.n as string)') },
  'namespace import': { 'src/h.ts': handler("import * as db from './db/repo';", 'db.makeRepo().find(req.query.n as string)') },
};

function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ts-callees-'));
  const all = { 'src/db/repo.ts': REPO, 'package.json': '{"name":"p","dependencies":{"express":"4","pg":"8"}}', ...files };
  for (const [f, c] of Object.entries(all)) { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), c); }
  return dir;
}

async function traced(dir, sink = SINK) {
  const { scan } = await runScan(dir, { deep: true, deepInCi: true, quiet: true });
  return (scan.findings || []).filter((f) => f.parser === 'IR-TAINT' && f.file === sink.file && f.line === sink.line && /CWE-89/.test(f.cwe));
}

for (const [name, files] of Object.entries(SHAPES)) {
  test(`the checker resolves a ${name} and the flow is traced; with the checker off it is not`, { skip }, async () => {
    const dir = project(files);
    const prev = process.env.AGENTIC_SECURITY_TS_CHECKER;
    try {
      assert.equal((await traced(dir)).length, 1, 'traced through the checker');
      process.env.AGENTIC_SECURITY_TS_CHECKER = '0';
      assert.equal((await traced(dir)).length, 0, 'the name-based resolution alone misses it');
    } finally {
      if (prev === undefined) delete process.env.AGENTIC_SECURITY_TS_CHECKER; else process.env.AGENTIC_SECURITY_TS_CHECKER = prev;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('an object-literal service method is resolved through its import', { skip }, async () => {
  const svc = "import { Pool } from 'pg';\nconst pool = new Pool();\nexport const userService = {\n  find(name: string) {\n    return pool.query(\"SELECT * FROM t WHERE n='\" + name + \"'\");\n  },\n};\n";
  const dir = project({ 'src/svc.ts': svc, 'src/h.ts': handler("import { userService } from './svc';", 'userService.find(req.query.n as string)') });
  try { assert.equal((await traced(dir, { file: 'src/svc.ts', line: 5 })).length, 1); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a same-named method on another class is not taken for the vulnerable one', { skip }, async () => {
  const dir = project({ 'src/h.ts': handler("import { makeSafe } from './db/repo';", 'makeSafe().find(req.query.n as string)') });
  try { assert.equal((await traced(dir)).length, 0); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('an interface method is no answer, and one line reaching two functions by one name is no answer', { skip }, () => {
  const files = {
    'src/db/repo.ts': REPO,
    'src/i.ts': "export interface Finder { find(n: string): unknown }\nexport function use(f: Finder, n: string) { return f.find(n); }\n",
    'src/two.ts': "import { makeRepo, makeSafe } from './db/repo';\nexport function both(n: string) { return [makeRepo().find(n), makeSafe().find(n)]; }\n",
    'src/one.ts': "import { makeSafe } from './db/repo';\nexport function one(n: string) {\n  return makeSafe().find(n);\n}\n",
  };
  const facts = typeScriptRequestParams(files, { root: null });
  assert.equal(facts.status, 'ok', facts.reason);
  assert.equal(facts.calleesByFile.get('src/i.ts')?.get('2:find'), undefined, 'interface method: no answer');
  assert.equal(facts.calleesByFile.get('src/two.ts')?.get('2:find'), null, 'two different functions on one line: no answer');
  assert.deepEqual(facts.calleesByFile.get('src/one.ts')?.get('3:find'), { file: 'src/db/repo.ts', lines: [9], name: 'find' }, 'the safe class method, exactly');
});
