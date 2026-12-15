// Review item 5: the TypeScript type checker decides which handler parameters are the framework's request (ir/ts-checker.js).
// Each positive is a shape the type-text rule missed; each refusing twin is one it got wrong or one no rule should accept.
// The project is a throwaway directory with a minimal `@types/express` declaration (the checker identifies the framework type by the
// package its declaration comes from); the compiler itself is the scanner's development copy of `typescript`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadTypeScript, typeScriptRequestParams } from '../src/ir/ts-checker.js';
import { runScan } from '../src/runScan.js';

const TS = loadTypeScript(null);
const skip = TS.ts ? false : `no in-process TypeScript compiler: ${TS.reason}`;

const EXPRESS_DTS = [
  'declare namespace e {',
  '  interface Request { query: any; body: any; params: any; headers: any; }',
  '  interface Response { send(b: any): Response; }',
  '  type Handler = (req: Request, res: Response) => void;',
  '  interface Router { get(path: string, ...h: Handler[]): Router; post(path: string, ...h: Handler[]): Router; }',
  '}',
  'declare function e(): e.Router;',
  'declare namespace e { function Router(): Router; }',
  'export = e;',
].join('\n');

const CASES = {
  // a callback with no annotation: its type comes from the router's declaration, and the receiver is not a recognised app name
  'src/renamed.ts': "import express from 'express';\nimport { exec } from 'child_process';\nconst api = express.Router();\napi.get('/run', (inbound) => {\n  exec('ls ' + inbound.query.dir);\n});\nexport default api;\n",
  // an aliased import of the request type
  'src/aliased.ts': "import { Request as Inbound } from 'express';\nimport { exec } from 'child_process';\nexport function handle(r: Inbound) {\n  exec('ls ' + r.query.dir);\n}\n",
  // a project interface that extends it
  'src/extended.ts': "import { Request } from 'express';\nimport { exec } from 'child_process';\ninterface AuthedRequest extends Request { user?: string }\nexport function handle(r: AuthedRequest) {\n  exec('ls ' + r.query.dir);\n}\n",
  // a type alias, and `| undefined`
  'src/alias-type.ts': "import type { Request } from 'express';\nimport { exec } from 'child_process';\ntype In = Request | undefined;\nexport function handle(r: In) {\n  exec('ls ' + r!.query.dir);\n}\n",
  // refusing twins: a project class that happens to be named Request, a union with a non-request, and an unrelated object
  'src/ownclass.ts': "import { exec } from 'child_process';\nclass Request { query = { dir: '/tmp' }; }\nexport function handle(r: Request) {\n  exec('ls ' + r.query.dir);\n}\n",
  'src/mixed.ts': "import { Request } from 'express';\nimport { exec } from 'child_process';\nexport function handle(r: Request | { query: { dir: string } }) {\n  exec('ls ' + r.query.dir);\n}\n",
  'src/job.ts': "import { exec } from 'child_process';\ntype Job = { query: { dir: string } };\nexport function handle(r: Job) {\n  exec('ls ' + r.query.dir);\n}\n",
};

function project() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ts-checker-'));
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"p","private":true}\n');
  fs.mkdirSync(path.join(dir, 'node_modules', '@types', 'express'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'node_modules', '@types', 'express', 'index.d.ts'), EXPRESS_DTS);
  fs.writeFileSync(path.join(dir, 'node_modules', '@types', 'express', 'package.json'), '{"name":"@types/express","version":"0.0.0","types":"index.d.ts"}\n');
  fs.writeFileSync(path.join(dir, 'tsconfig.json'), '{"compilerOptions":{"esModuleInterop":true,"strict":false}}\n');
  for (const [rel, text] of Object.entries(CASES)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), text); }
  return dir;
}
const lineOf = (rel, needle) => CASES[rel].split('\n').findIndex((l) => l.includes(needle)) + 1;

test('the checker names the request parameters by type, and only those', { skip }, () => {
  const dir = project();
  try {
    const r = typeScriptRequestParams(CASES, { root: dir });
    assert.equal(r.status, 'ok', r.reason);
    assert.equal(r.covered.size, Object.keys(CASES).length);
    const has = (rel, name) => [...(r.byFile.get(rel) || [])].some((k) => k.endsWith(':' + name));
    assert.ok(has('src/renamed.ts', 'inbound'), 'contextually typed callback parameter');
    assert.ok(has('src/aliased.ts', 'r'), 'aliased import');
    assert.ok(has('src/extended.ts', 'r'), 'interface extending the request');
    assert.ok(has('src/alias-type.ts', 'r'), 'type alias with | undefined');
    for (const rel of ['src/ownclass.ts', 'src/mixed.ts', 'src/job.ts']) assert.equal(r.byFile.has(rel), false, rel);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a scan traces the typed shapes and no longer takes a project class named Request for the framework\'s', { skip }, async () => {
  const dir = project();
  const prev = process.env.AGENTIC_SECURITY_TS_CHECKER;
  try {
    const taint = async () => {
      const { scan } = await runScan(dir, { deep: true, deepInCi: true });
      return { set: new Set(scan.findings.filter((f) => f.parser === 'IR-TAINT' && /CWE-78\b/.test(String(f.cwe))).map((f) => `${f.file}:${f.line}`)), health: scan.scanHealth && scan.scanHealth.deepAnalysis && scan.scanHealth.deepAnalysis.typeChecker };
    };
    delete process.env.AGENTIC_SECURITY_TS_CHECKER;
    const on = await taint();
    assert.equal(on.health.status, 'ok');
    for (const rel of ['src/renamed.ts', 'src/aliased.ts', 'src/extended.ts', 'src/alias-type.ts']) assert.ok(on.set.has(`${rel}:${lineOf(rel, 'exec(')}`), `${rel} traced`);
    for (const rel of ['src/ownclass.ts', 'src/mixed.ts', 'src/job.ts']) assert.ok(![...on.set].some((k) => k.startsWith(rel + ':')), `${rel} not traced`);
    // The type-text rule (checker off) is what the scanner did before: it misses the aliased and extended shapes and takes the
    // project class for a request. Pinned so the comparison above stays meaningful.
    process.env.AGENTIC_SECURITY_TS_CHECKER = '0';
    const off = await taint();
    assert.equal(off.health.status, 'unavailable');
    assert.ok(!off.set.has(`src/aliased.ts:${lineOf('src/aliased.ts', 'exec(')}`));
    assert.ok(!off.set.has(`src/extended.ts:${lineOf('src/extended.ts', 'exec(')}`));
    assert.ok(off.set.has(`src/ownclass.ts:${lineOf('src/ownclass.ts', 'exec(')}`));
  } finally {
    if (prev === undefined) delete process.env.AGENTIC_SECURITY_TS_CHECKER; else process.env.AGENTIC_SECURITY_TS_CHECKER = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('without a usable compiler, over the file limit, or with no TypeScript files, nothing is decided and the reason is given', () => {
  assert.equal(typeScriptRequestParams({ 'a.js': 'x' }).status, 'not-applicable');
  const prev = process.env.AGENTIC_SECURITY_TS_CHECKER;
  process.env.AGENTIC_SECURITY_TS_CHECKER = '0';
  try {
    const r = typeScriptRequestParams({ 'a.ts': 'export {}' });
    assert.equal(r.status, 'unavailable'); assert.match(r.reason, /AGENTIC_SECURITY_TS_CHECKER=0/);
  } finally { if (prev === undefined) delete process.env.AGENTIC_SECURITY_TS_CHECKER; else process.env.AGENTIC_SECURITY_TS_CHECKER = prev; }
  if (TS.ts) {
    const r = typeScriptRequestParams({ 'a.ts': 'export {}', 'b.ts': 'export {}' }, { maxFiles: 1 });
    assert.equal(r.status, 'skipped'); assert.match(r.reason, /over the type checker's limit of 1/);
  }
});

test('a type the checker cannot resolve (the package is not installed) is left to the text rule, never read as "not a request"', { skip }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ts-checker-noinstall-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"p","private":true}\n');
    const files = {
      'src/a.ts': "import { Request } from 'express';\nimport { exec } from 'child_process';\nexport function handle(r: Request) {\n  exec('ls ' + r.query.dir);\n}\n",
      'src/own.ts': "import { exec } from 'child_process';\nclass Request { query = { dir: '/tmp' }; }\nexport function handle(r: Request) {\n  exec('ls ' + r.query.dir);\n}\n",
    };
    for (const [rel, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), text); }
    const r = typeScriptRequestParams(files, { root: dir });
    assert.equal(r.status, 'ok', r.reason);
    assert.ok([...(r.unresolvedByFile.get('src/a.ts') || [])].some((k) => k.endsWith(':r')), 'unresolved, not "not a request"');
    assert.equal(r.unresolvedByFile.has('src/own.ts'), false, 'the project class resolves');
    const { scan } = await runScan(dir, { deep: true, deepInCi: true });
    const traced = new Set(scan.findings.filter((f) => f.parser === 'IR-TAINT' && /CWE-78\b/.test(String(f.cwe))).map((f) => f.file));
    assert.ok(traced.has('src/a.ts'), 'the text rule still reads the unresolved Request as the request');
    assert.ok(!traced.has('src/own.ts'), 'the resolved project class is still not the request');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
