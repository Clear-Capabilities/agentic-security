// shared/source-asset.js finds a non-JavaScript file that ships in src/ from a module running in the source tree or in the
// built bundle (dist/, where the bundler copies no such file). Both layouts, plus the missing case, built in a temp tree.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sourceAssetPath } from '../src/shared/source-asset.js';

function tree() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'src-asset-'));
  fs.mkdirSync(path.join(root, 'src', 'ir'), { recursive: true });
  fs.mkdirSync(path.join(root, 'src', 'sca'), { recursive: true });
  fs.mkdirSync(path.join(root, 'src', 'posture'), { recursive: true });
  fs.mkdirSync(path.join(root, 'dist'));
  fs.writeFileSync(path.join(root, 'src', 'ir', 'h.py'), '');
  fs.writeFileSync(path.join(root, 'src', 'sca', 'p.json'), '{}');
  return root;
}

test('source-asset: beside the module in the source tree', () => {
  const root = tree();
  try {
    assert.equal(sourceAssetPath(path.join(root, 'src', 'ir'), 'ir/h.py'), path.join(root, 'src', 'ir', 'h.py'));
    assert.equal(sourceAssetPath(path.join(root, 'src', 'posture'), 'sca/p.json', '../sca/p.json'), path.join(root, 'src', 'sca', 'p.json'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('source-asset: from the bundle directory it reads the shipped src/ copy', () => {
  const root = tree();
  try {
    assert.equal(sourceAssetPath(path.join(root, 'dist'), 'ir/h.py'), path.join(root, 'src', 'ir', 'h.py'));
    assert.equal(sourceAssetPath(path.join(root, 'dist'), 'sca/p.json', '../sca/p.json'), path.join(root, 'src', 'sca', 'p.json'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('source-asset: nothing found returns the source-tree candidate so the caller reports it missing', () => {
  const root = tree();
  try {
    const got = sourceAssetPath(path.join(root, 'dist'), 'ir/absent.py');
    assert.equal(got, path.join(root, 'dist', 'absent.py'));
    assert.equal(fs.existsSync(got), false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
