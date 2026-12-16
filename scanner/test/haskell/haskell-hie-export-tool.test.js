// Review item 6: the operator tool that turns GHC `.hie` files into an hie-export (scripts/hie-export) reproduces the committed export of
// the compiler-evidence fixture from a real build. Needs the recorded GHC (docs/language-toolchain.json, 9.4.8): the `.hie` format belongs
// to the GHC that wrote it. Without it the test is skipped, loudly, and the committed export is what the unit tests use.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assembleExport, fnv1a64 } from '../../../scripts/hie-export/build.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const GHC = process.env.AGENTIC_SECURITY_GHC || '/opt/homebrew/opt/ghc@9.4/bin/ghc';
let ghcVersion = null;
try { ghcVersion = execFileSync(GHC, ['--numeric-version'], { encoding: 'utf8' }).trim(); } catch { ghcVersion = null; }
const skip = ghcVersion === '9.4.8' ? false : `GHC 9.4.8 not found at ${GHC} (AGENTIC_SECURITY_GHC): the .hie format belongs to the GHC that wrote it`;

test('FNV-1a 64 matches the reader\'s hash, so a changed source is caught', () => {
  assert.equal(fnv1a64(Buffer.from('')), 'cbf29ce484222325');
  assert.equal(fnv1a64(Buffer.from('a')), 'af63dc4c8601ec8c');
});

test('a source whose bytes differ from what the compiler read is left out and listed as stale', () => {
  const lines = [JSON.stringify({ kind: 'file', src: 'A.hs', module: 'A', fnv: fnv1a64(Buffer.from('x = 1\n')), bytes: 6 }), JSON.stringify({ kind: 'decl', src: 'A.hs', name: 'x', start: 1, end: 1 })];
  const doc = assembleExport(lines, { root: '/r', readSource: () => Buffer.from('x = 2\n'), compilerVersion: '9.4.8', toolVersion: '1' });
  assert.deepEqual(doc.files, []);
  assert.deepEqual(doc.declarations, []);
  assert.deepEqual(doc.stale, ['A.hs']);
});

test('a module the build generated (under dist-newstyle and the like) is left out, not reported stale: the scan never reads it', () => {
  const gen = 'dist-newstyle/build/x/autogen/Paths_app.hs';
  const lines = [JSON.stringify({ kind: 'file', src: gen, module: 'Paths_app', fnv: fnv1a64(Buffer.from('m = 1\n')), bytes: 6 }), JSON.stringify({ kind: 'decl', src: gen, name: 'm', start: 1, end: 1 })];
  const doc = assembleExport(lines, { root: '/r', readSource: () => Buffer.from('m = 1\n'), compilerVersion: '9.4.8', toolVersion: '1' });
  assert.deepEqual(doc.files, []);
  assert.deepEqual(doc.declarations, []);
  assert.deepEqual(doc.stale, []);
  assert.deepEqual(doc.excluded, [gen]);
});

// The compiler-evidence fixture (a CPP-ambiguous import) and the dispatch fixture (instance choices, a library name through an
// unmodelled module) are each rebuilt from source and must give the committed export byte for byte.
const BUILDS = [
  { name: 'haskell-compiler-evidence', args: ['src/Main.hs', 'src/Platform/Windows.hs'] },
  { name: 'haskell-compiler-dispatch', args: ['-package', 'process', 'src/Main.hs'] },
];
for (const fx of BUILDS) {
  test(`the tool reproduces the committed export of ${fx.name} from a real GHC build`, { skip }, () => {
    const work = fs.mkdtempSync(path.join(os.tmpdir(), 'hie-tool-'));
    try {
      const root = path.join(work, 'proj');
      fs.cpSync(path.join(HERE, '..', 'fixtures', fx.name), root, { recursive: true });
      fs.rmSync(path.join(root, 'hie-out'), { recursive: true, force: true });
      const b = spawnSync(GHC, ['--make', '-fforce-recomp', '-fwrite-ide-info', '-isrc', '-outputdir', path.join(work, 'o'), '-o', path.join(work, 'app'), ...fx.args], { cwd: root, encoding: 'utf8', env: { ...process.env, GHC_ENVIRONMENT: '-' } });
      assert.equal(b.status, 0, b.stderr);
      const t = spawnSync(process.execPath, [path.join(HERE, '..', '..', '..', 'scripts', 'hie-export', 'build.mjs'), '--root', root, '--hie-dir', path.join(work, 'o'), '--ghc', GHC, '--out', 'hie-out'], { encoding: 'utf8' });
      assert.equal(t.status, 0, t.stderr);
      const made = JSON.parse(fs.readFileSync(path.join(root, 'hie-out', 'hie-export.json'), 'utf8'));
      // Regenerating after a deliberate reader change: AGENTIC_SECURITY_HIE_FIXTURE_WRITE=1 writes the fresh export, then the comparison runs.
      if (process.env.AGENTIC_SECURITY_HIE_FIXTURE_WRITE === '1') fs.writeFileSync(path.join(HERE, '..', 'fixtures', fx.name, 'hie-out', 'hie-export.json'), JSON.stringify(made, null, 2) + '\n');
      const committed = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'fixtures', fx.name, 'hie-out', 'hie-export.json'), 'utf8'));
      assert.deepEqual(made, committed);
    } finally { fs.rmSync(work, { recursive: true, force: true }); }
  });
}
