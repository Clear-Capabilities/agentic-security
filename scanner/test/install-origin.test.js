// node --test: where the running scanner is installed, relative to the project.
// The reported case: ~/node_modules held 0.177.0 (pinned ^0.177.0), so plain
// `npx @clear-capabilities/agentic-security-scanner` run from any project under
// ~ ran that copy and reported calibration data 209 days stale.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { classifyInstall, parentFolderNotice, projectRootOf } from '../src/pipeline/install-origin.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG = '@clear-capabilities/agentic-security-scanner';
const fakeFs = (paths) => (p) => paths.has(p);

test('a copy in the home folder is a parent-folder install for a git project below it', () => {
  const exists = fakeFs(new Set(['/home/u/package.json', '/home/u/code/app/.git']));
  const r = classifyInstall({ packageDir: `/home/u/node_modules/${PKG}`, cwd: '/home/u/code/app', exists });
  assert.deepEqual(r, { kind: 'parent-folder', owner: '/home/u' });
  const note = parentFolderNotice(r, '0.177.0');
  assert.match(note, /0\.177\.0/);
  assert.match(note, /\/home\/u\/node_modules/);
  assert.match(note, /@latest/);
});

test('the same copy is a parent-folder install from a subfolder with no project marker of its own', () => {
  const exists = fakeFs(new Set(['/home/u/code/.git']));
  assert.equal(classifyInstall({ packageDir: `/home/u/node_modules/${PKG}`, cwd: '/home/u/code/app/src', exists }).kind, 'parent-folder');
});

test('the project\'s own devDependency is not flagged, from its root or a subfolder', () => {
  const exists = fakeFs(new Set(['/w/app/package.json', '/w/app/.git']));
  for (const cwd of ['/w/app', '/w/app/src/lib']) {
    const r = classifyInstall({ packageDir: `/w/app/node_modules/${PKG}`, cwd, exists });
    assert.equal(r.kind, 'project', cwd);
    assert.equal(parentFolderNotice(r, '1.0.0'), null);
  }
});

test('a workspace package below the install owner uses the owner\'s copy: still a parent folder, and said so', () => {
  // /w/mono owns the install; /w/mono/packages/a has its own package.json. npm
  // hoisting puts the scanner in /w/mono/node_modules, which is intended. The
  // notice names it; it is advice, never a failure.
  const exists = fakeFs(new Set(['/w/mono/package.json', '/w/mono/packages/a/package.json']));
  assert.equal(classifyInstall({ packageDir: `/w/mono/node_modules/${PKG}`, cwd: '/w/mono/packages/a', exists }).kind, 'parent-folder');
});

test('npx cache, a checkout, a global install and an unrelated tree are never flagged', () => {
  const exists = fakeFs(new Set(['/w/app/.git']));
  const cases = [
    [`/home/u/.npm/_npx/abc123/node_modules/${PKG}`, 'npx-cache'],
    ['/home/u/code/agentic-security/scanner', 'source'],
    [`/usr/local/lib/node_modules/${PKG}`, 'other'],
    [`/opt/tools/node_modules/${PKG}`, 'other'],
  ];
  for (const [packageDir, kind] of cases) {
    const r = classifyInstall({ packageDir, cwd: '/w/app', exists });
    assert.equal(r.kind, kind, packageDir);
    assert.equal(parentFolderNotice(r, '1.0.0'), null);
  }
});

test('a nested node_modules belongs to the top-level install that holds it', () => {
  const exists = fakeFs(new Set(['/w/app/.git']));
  assert.deepEqual(
    classifyInstall({ packageDir: `/w/node_modules/some-tool/node_modules/${PKG}`, cwd: '/w/app', exists }),
    { kind: 'parent-folder', owner: '/w' });
});

test('projectRootOf stops at the first package.json or .git, and returns null at the filesystem root', () => {
  assert.equal(projectRootOf('/a/b/c', fakeFs(new Set(['/a/b/.git', '/a/package.json']))), '/a/b');
  assert.equal(projectRootOf('/a/b/c', fakeFs(new Set())), null);
});

test('end to end: the CLI copied into a parent folder\'s node_modules prints the notice on ci; run from source it does not', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'install-origin-'));
  try {
    const scannerDir = path.resolve(__dirname, '..');
    const pkgDir = path.join(tmp, 'node_modules', '@clear-capabilities', 'agentic-security-scanner');
    fs.mkdirSync(path.dirname(pkgDir), { recursive: true });
    // A symlink to the source tree resolves to the real path (not under node_modules), so the copy must be real for bin/
    // and package.json; src/ and node_modules/ are linked, which is enough for the import graph to load.
    fs.mkdirSync(pkgDir);
    fs.cpSync(path.join(scannerDir, 'bin'), path.join(pkgDir, 'bin'), { recursive: true });
    fs.copyFileSync(path.join(scannerDir, 'package.json'), path.join(pkgDir, 'package.json'));
    fs.symlinkSync(path.join(scannerDir, 'src'), path.join(pkgDir, 'src'));
    fs.symlinkSync(path.join(scannerDir, 'node_modules'), path.join(pkgDir, 'node_modules'));
    const project = path.join(tmp, 'code', 'app');
    fs.mkdirSync(project, { recursive: true });
    fs.writeFileSync(path.join(project, 'index.js'), 'module.exports = 1;\n');
    fs.mkdirSync(path.join(project, '.git'));
    const run = (bin) => spawnSync(process.execPath, [bin, 'ci', '.'], { cwd: project, encoding: 'utf8', env: { ...process.env, CI: '' }, timeout: 240000 });
    const shadowed = run(path.join(pkgDir, 'bin', 'agentic-security.js'));
    assert.match(shadowed.stderr, /\[ci\] note: running agentic-security \S+, installed in .*node_modules, a folder above this project/, shadowed.stderr.slice(-1500));
    const fromSource = run(path.join(scannerDir, 'bin', 'agentic-security.js'));
    assert.doesNotMatch(fromSource.stderr, /a folder above this project/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
