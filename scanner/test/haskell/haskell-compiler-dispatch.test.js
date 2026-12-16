// Review item 6, second half: GHC's own answers for the two things the static resolver cannot decide, read from an hie-export built by
// GHC 9.4.8 (`fixtures/haskell-compiler-dispatch/hie-out`, produced by scripts/hie-export from the fixture's own `.hie` files):
//   1. which instance a class-method call dispatches to, when its argument is not a constructor (`run (pick ()) cmd`): the compiler built
//      the dictionary from one instance declaration, recorded under `instances`;
//   2. which modelled library function a name imported from an unmodelled module is (`import GHC.IO.Handle.Text (hGetLine)`): the
//      compiler names the defining module and unit, and `catalogModuleFor` maps them to the module the registry knows.
// Each positive has a refusing twin: no export, an instance that is not a candidate, two instances on one line, an unknown package.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScan } from '../../src/runScan.js';
import { buildHaskellIR } from '../../src/language/haskell-ir.js';
import { catalogModuleFor, packageOfUnit, isKnownApi, HS_PACKAGES } from '../../src/language/haskell-models.js';

const FIXTURE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'haskell-compiler-dispatch');
const EXPORT = 'hie-out/hie-export.json';

function copy() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hs-dispatch-'));
  fs.cpSync(FIXTURE, dir, { recursive: true });
  return dir;
}
const editExport = (dir, fn) => {
  const p = path.join(dir, EXPORT);
  const doc = JSON.parse(fs.readFileSync(p, 'utf8'));
  fn(doc);
  fs.writeFileSync(p, JSON.stringify(doc, null, 2));
};

async function scan(dir, hieDir = 'hie-out') {
  const saved = process.env.AGENTIC_SECURITY_HASKELL_HIE_DIR;
  process.env.AGENTIC_SECURITY_HASKELL_HIE_DIR = hieDir;
  try {
    const { scan: s } = await runScan(dir, { deep: true, deepInCi: true, quiet: true, disableStateWrites: true });
    const shell = (s.findings || []).filter((f) => f.parser === 'IR-TAINT' && /CWE-78/.test(f.cwe));
    return {
      viaShellInstance: shell.filter((f) => f.file === 'src/Runner.hs' && f.line === 12),
      viaHandle: shell.filter((f) => f.file === 'src/Lib.hs' && f.line === 13),
      viaReexport: shell.filter((f) => f.file === 'src/Main.hs' && f.line === 20),
      evidence: s.scanHealth?.deepAnalysis?.haskellCompilerEvidence || null,
    };
  } finally {
    if (saved === undefined) delete process.env.AGENTIC_SECURITY_HASKELL_HIE_DIR; else process.env.AGENTIC_SECURITY_HASKELL_HIE_DIR = saved;
  }
}

test('with the export, the call on the Shell instance reaches the shell and the call on the Echo instance does not', async () => {
  const dir = copy();
  try {
    const on = await scan(dir);
    assert.equal(on.evidence.status, 'ok');
    assert.equal(on.evidence.resolvedInstanceCalls, 2, 'both class-method calls resolved to one instance each');
    assert.equal(on.viaShellInstance.length, 1);
    assert.equal(on.viaShellInstance[0].source.line, 15, 'the flow starts at the read on line 15 that `run (pick ()) cmd` passes on, not the Echo call on line 18');
    assert.equal(on.viaReexport.length, 1, 'the re-exported library call is traced either way');
    const off = await scan(dir, 'no-such-dir');
    assert.equal(off.evidence.status, 'off');
    assert.equal(off.viaShellInstance.length, 0, 'two candidate instances and no constructor argument: not traced statically');
    assert.equal(off.viaReexport.length, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('an instance the compiler names that is not a candidate, or two instances on one line, resolve nothing', async () => {
  const dir = copy();
  try {
    editExport(dir, (doc) => { for (const i of doc.instances) i.instLine = 999; });
    const elsewhere = await scan(dir);
    assert.equal(elsewhere.evidence.resolvedInstanceCalls, 0);
    assert.equal(elsewhere.viaShellInstance.length, 0);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  const dir2 = copy();
  try {
    editExport(dir2, (doc) => {
      const shell = doc.instances.find((i) => i.line === 16);
      doc.instances.push({ ...shell, instLine: 14 });   // the Echo instance's head, on the same call line
    });
    const both = await scan(dir2);
    assert.equal(both.evidence.resolvedInstanceCalls, 1, 'only the Echo call, whose line names one instance, is resolved');
    assert.equal(both.viaShellInstance.length, 0);
  } finally { fs.rmSync(dir2, { recursive: true, force: true }); }
});

test('a name imported from an unmodelled module is the modelled function the compiler names; an unknown package is not mapped', async () => {
  const dir = copy();
  try {
    const on = await scan(dir);
    assert.equal(on.evidence.resolvedLibraryCalls, 1);
    assert.equal(on.viaHandle.length, 1, 'hGetLine from GHC.IO.Handle.Text is System.IO.hGetLine, a modelled read');
    const off = await scan(dir, 'no-such-dir');
    assert.equal(off.viaHandle.length, 0, 'statically the name is GHC.IO.Handle.Text.hGetLine, which nothing models');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  const dir2 = copy();
  try {
    editExport(dir2, (doc) => { for (const r of doc.references) if (/hGetLine$/.test(r.to)) r.unit = 'some-other-package-1.0'; });
    const other = await scan(dir2);
    assert.equal(other.evidence.resolvedLibraryCalls, 0);
    assert.equal(other.viaHandle.length, 0);
  } finally { fs.rmSync(dir2, { recursive: true, force: true }); }
});

test('packageOfUnit drops a store hash and a version, and keeps a hyphenated package name', () => {
  assert.equal(packageOfUnit('process-1.6.18.0'), 'process');
  assert.equal(packageOfUnit('base'), 'base');
  assert.equal(packageOfUnit('main'), 'main');
  assert.equal(packageOfUnit('postgresql-simple-0.7.0'), 'postgresql-simple');
  assert.equal(packageOfUnit('text-2.0.2-1a2b3c4d'), 'text');
  assert.equal(packageOfUnit('http-client'), 'http-client');
  assert.equal(packageOfUnit('-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1'.repeat(500)).length > 0, true, 'linear on hostile input');
});

test('catalogModuleFor: the defining module when modelled, else exactly one modelled module of the package', () => {
  assert.equal(catalogModuleFor('System.Process', 'callCommand', 'process-1.6.18.0'), 'System.Process');
  assert.equal(catalogModuleFor('GHC.IO.Handle.Text', 'hGetLine', 'base'), 'System.IO');
  assert.equal(catalogModuleFor('GHC.IO.Handle.Text', 'hGetLine', 'base-4.17.2.1'), 'System.IO');
  assert.equal(catalogModuleFor('GHC.IO.Handle.Text', 'hGetLine', null), null, 'no unit, and the defining module is not modelled');
  assert.equal(catalogModuleFor('GHC.IO.Handle.Text', 'hGetLine', 'unknown-pkg-1.0'), null);
  assert.equal(catalogModuleFor('GHC.IO.Handle.Text', 'noSuchFunction', 'base'), null);
  // a name two modelled modules of one package both model is never guessed
  let twin = null;
  for (const [pkg, def] of Object.entries(HS_PACKAGES)) {
    const names = new Map();
    for (const m of def.modules) for (const n of ['proc', 'readProcess', 'param', 'query', 'execute', 'rawSql', 'httpLbs']) if (isKnownApi(m, n)) names.set(n, (names.get(n) || 0) + 1);
    for (const [n, c] of names) if (c > 1) { twin = { pkg, n }; break; }
    if (twin) break;
  }
  if (twin) assert.equal(catalogModuleFor('Some.Internal', twin.n, `${twin.pkg}-1.0`), null, `${twin.pkg}.${twin.n} is modelled twice`);
});

test('a class exported with (..) exports its methods: the call is a typeclass call with the visible instances as candidates', () => {
  const files = {};
  for (const f of ['src/Main.hs', 'src/Runner.hs', 'src/Lib.hs', 'src/Import.hs']) files[f] = fs.readFileSync(path.join(FIXTURE, f), 'utf8');
  const ir = buildHaskellIR(files, {});
  const calls = [];
  const seen = new Set();
  const walk = (o) => {
    if (!o || typeof o !== 'object' || seen.has(o)) return;
    seen.add(o);
    if (o.kind === 'call' && o.callee === 'Runner.run') calls.push(o);
    for (const v of Object.values(o)) walk(v);
  };
  walk(ir);
  assert.ok(calls.length >= 2);
  for (const c of calls) {
    assert.equal(c.hs.status, 'typeclass');
    assert.equal(c.hs.candidates.length, 2);
  }
});
