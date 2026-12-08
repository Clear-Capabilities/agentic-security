// An import of a sibling package of the same workspace (`@acme/lib/urls`) is a file of the scanned repository, so the engine follows it like a
// relative import. Both directions: the helper's summary is used when the package is declared, and is not when nothing declares it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { buildModuleIndex } from '../src/ir/module-resolver.js';

async function redirectLines(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'workspace-imports-'));
  for (const [rel, body] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), body); }
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, inCi: process.env.AGENTIC_SECURITY_DEEP_IN_CI, off: process.env.AGENTIC_SECURITY_OFFLINE };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1'; process.env.AGENTIC_SECURITY_OFFLINE = '1';
  try {
    const { runScan } = await import('../src/runScan.js');
    const { scan } = await runScan(dir);
    return scan.findings.filter((f) => f.parser === 'IR-TAINT' && f.cwe === 'CWE-601').map((f) => `${f.file}:${f.line}`).sort();
  } finally {
    for (const [k, v] of [['AGENTIC_SECURITY_DEEP', prev.deep], ['AGENTIC_SECURITY_DEEP_IN_CI', prev.inCi], ['AGENTIC_SECURITY_OFFLINE', prev.off]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const HANDLER = (name) => ["import express from 'express';", `import { ${name} } from '@acme/lib/urls';`, 'const app = express();', "app.get('/go', (req, res) => {", '  const nxt = req.query.next as string;', `  res.redirect(${name}(nxt));`, '});', ''].join('\n');
// the helper adds an operator-set base (read in a third file of the same package) in front of a rooted path
const LIB = ["import { appUrl } from '@acme/lib/app';", 'export const orgSigninPath = (org: string) => { return `/o/${org}/signin`; };', 'export const orgSignin = (org: string) => { return appUrl() + orgSigninPath(org); };', 'export const passthrough = (u: string) => { return appUrl() + u; };', ''].join('\n');
const APP = "export const appUrl = () => process.env.APP_URL ?? 'http://localhost:3000';\n";
const MANIFESTS = { 'package.json': '{"name":"root","private":true,"workspaces":["packages/*"]}', 'packages/lib/package.json': '{"name":"@acme/lib","version":"1.0.0"}', 'packages/web/package.json': '{"name":"@acme/web","version":"1.0.0"}' };

test('a helper imported from a sibling workspace package is followed: host-fixed result not reported, pass-through reported', async () => {
  assert.deepEqual(await redirectLines({ ...MANIFESTS, 'packages/lib/urls.ts': LIB, 'packages/lib/app.ts': APP, 'packages/web/h.ts': HANDLER('orgSignin') }), []);
  assert.deepEqual(await redirectLines({ ...MANIFESTS, 'packages/lib/urls.ts': LIB, 'packages/lib/app.ts': APP, 'packages/web/h.ts': HANDLER('passthrough') }), ['packages/web/h.ts:6']);
});

test('with no package declaring the name the import stays external and the redirect stays reported', async () => {
  const noName = { ...MANIFESTS, 'packages/lib/package.json': '{"version":"1.0.0"}' };
  assert.deepEqual(await redirectLines({ ...noName, 'packages/lib/urls.ts': LIB, 'packages/lib/app.ts': APP, 'packages/web/h.ts': HANDLER('orgSignin') }), ['packages/web/h.ts:6']);
});

test('resolver: package entry, src layout, a missing file, a duplicate name and an undeclared package', () => {
  const fn = (name) => ({ functions: [{ name, qid: `q::${name}` }] });
  const files = {
    'package.json': '{"name":"root"}',
    'packages/lib/package.json': '{"name":"@acme/lib","main":"./main.ts"}',
    'packages/lib/main.ts': 'export function entry() {}',
    'packages/lib/src/deep/x.ts': 'export function deep() {}',
    'packages/a/package.json': '{"name":"dup"}', 'packages/b/package.json': '{"name":"dup"}',
    'packages/a/index.ts': 'export function a() {}',
    'packages/web/h.ts': "import { entry } from '@acme/lib';\nimport { deep } from '@acme/lib/deep/x';\nimport { gone } from '@acme/lib/nope';\nimport { a } from 'dup';\nimport { z } from 'left-pad';\n",
  };
  const perFile = { 'packages/lib/main.ts': fn('entry'), 'packages/lib/src/deep/x.ts': fn('deep'), 'packages/a/index.ts': fn('a'), 'packages/web/h.ts': { functions: [] } };
  const idx = buildModuleIndex(files, perFile);
  assert.equal(idx.resolveCall('packages/web/h.ts', 'entry').qid, 'q::entry');
  assert.equal(idx.resolveCall('packages/web/h.ts', 'deep').qid, 'q::deep');
  assert.notEqual(idx.resolveCall('packages/web/h.ts', 'gone').status, 'resolved');
  assert.notEqual(idx.resolveCall('packages/web/h.ts', 'a').status, 'resolved');
  assert.equal(idx.resolveCall('packages/web/h.ts', 'z').status, 'external');
});
