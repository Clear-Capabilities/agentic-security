// Review item 6: GHC's own name resolution, read from an hie-export the operator built (scripts/hie-export), answers a Haskell call the
// static resolver left unknown. The fixture's `main` reads a line and calls `runIt`, imported under a CPP conditional from either
// Platform.Posix (which hands it to a shell) or Platform.Windows (which ignores it); statically that import is ambiguous and the flow is
// not traced. The committed export was produced by GHC 9.4.8 on a non-Windows host (`hie-out/hie-export.json`), so it names the Posix
// variant. Each positive has a refusing twin: no export, the evidence turned off, a source changed since the build, a reference on a line
// that does not contain the name, two targets on one line, and a call the static resolver already answered.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScan } from '../../src/runScan.js';

const FIXTURE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'haskell-compiler-evidence');
const EXPORT = 'hie-out/hie-export.json';
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function copy() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hs-hie-'));
  fs.cpSync(FIXTURE, dir, { recursive: true });
  return dir;
}
const readExport = (dir) => JSON.parse(fs.readFileSync(path.join(dir, EXPORT), 'utf8'));
const writeExport = (dir, doc) => fs.writeFileSync(path.join(dir, EXPORT), JSON.stringify(doc, null, 2));

async function scan(dir, env = {}) {
  const saved = {};
  const all = { AGENTIC_SECURITY_HASKELL_HIE_DIR: 'hie-out', ...env };
  for (const [k, v] of Object.entries(all)) { saved[k] = process.env[k]; if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  try {
    const { scan: s } = await runScan(dir, { deep: true, deepInCi: true, quiet: true, disableStateWrites: true });
    const shell = (s.findings || []).filter((f) => f.parser === 'IR-TAINT' && f.file === 'src/Platform/Posix.hs' && f.line === 6 && /CWE-78/.test(f.cwe)
      && f.severity !== 'info' && f.source && /standard input/.test(f.source.label || ''));   // the flow from main's getLine, not the uncalled function's own parameter
    return { shell, evidence: s.scanHealth?.deepAnalysis?.haskellCompilerEvidence || null };
  } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}

test('with the export the call is resolved by the compiler and the flow to the shell is traced; without it, it is not', async () => {
  const dir = copy();
  try {
    const on = await scan(dir);
    assert.equal(on.shell.length, 1, 'traced through the compiler-resolved call');
    assert.equal(on.evidence.status, 'ok');
    assert.equal(on.evidence.resolvedCalls, 1);
    const off = await scan(dir, { AGENTIC_SECURITY_HASKELL_HIE_DIR: 'no-such-dir' });
    assert.equal(off.shell.length, 0, 'the static resolver alone leaves the call ambiguous');
    assert.equal(off.evidence.status, 'off');
    const disabled = await scan(dir, { AGENTIC_SECURITY_HASKELL_HIE: '0' });
    assert.equal(disabled.shell.length, 0);
    assert.match(disabled.evidence.reason, /turned off/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a source changed since the build makes the whole export stale: nothing is resolved, and the reason is reported', async () => {
  const dir = copy();
  try {
    fs.appendFileSync(path.join(dir, 'src/Platform/Windows.hs'), '-- edited after the build\n');
    const r = await scan(dir);
    assert.equal(r.shell.length, 0);
    assert.equal(r.evidence.status, 'degraded');
    assert.match(r.evidence.reason, /source-snapshot-mismatch/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a reference on a line that does not contain the name, or two targets on one line, is no answer', async () => {
  for (const tamper of [
    (doc) => { for (const r of doc.references) if (r.to === 'Platform.Posix.runIt') r.line = 12; },
    (doc) => { doc.references.push({ from: 'main', to: 'Platform.Windows.runIt', line: 13, file: 'src/Main.hs', col: 3, toFile: 'src/Platform/Windows.hs', toLine: 6 }); },
  ]) {
    const dir = copy();
    try {
      const doc = readExport(dir); tamper(doc); writeExport(dir, doc);
      const r = await scan(dir);
      assert.equal(r.shell.length, 0);
      assert.equal(r.evidence.status, 'ok');
      assert.equal(r.evidence.resolvedCalls, 0);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
});

test('a call the static resolver answered is never re-decided by the export', async () => {
  const dir = copy();
  try {
    // Main imports the Windows variant directly: the static resolver names it, and it ignores its input.
    const main = fs.readFileSync(path.join(dir, 'src/Main.hs'), 'utf8').replace(/#if[\s\S]*#endif\n/, 'import Platform.Windows (runIt)\n\n\n\n\n');
    fs.writeFileSync(path.join(dir, 'src/Main.hs'), main);
    const doc = readExport(dir);
    doc.files.find((f) => f.path === 'src/Main.hs').sha256 = sha(main);   // an export that claims the Posix variant for this very source
    writeExport(dir, doc);
    const r = await scan(dir);
    assert.equal(r.evidence.status, 'ok');
    assert.equal(r.evidence.resolvedCalls, 0, 'the resolved call was not touched');
    assert.equal(r.shell.length, 0, 'the static answer stands');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
