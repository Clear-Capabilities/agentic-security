// A path wrapper whose path is built by a project helper: the caller's parameter is the directory the helper roots the path at, so the
// function is a thin wrapper (`api-contract`, lowered to info), exactly as when the join is written in place (`readFile (dir </> name)`).
// Found on hackage-server's blob store (`fetch store blobid = readFile (filepath store blobid)`, `filepath` and `directory` returning
// `storeDir </> ..`): once 0.228.24 read `newtype BlobStorage = BlobStorage FilePath -- ^ ..` as a wrapper of text, the uncalled exported
// `testBlobsExist store blobs` was flagged high. Each positive has a twin that must stay flagged. Sources written for this file.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { runScan } from '../../src/runScan.js';
import { mkTestTmp } from '../helpers/tmp.js';

async function scanAll(files) {
  const dir = mkTestTmp('hs-rooted-');
  writeFileSync(join(dir, 'package.json'), '{}');
  for (const [f, text] of Object.entries(files)) { mkdirSync(dirname(join(dir, f)), { recursive: true }); writeFileSync(join(dir, f), text); }
  const r = await runScan(dir, { deep: true });
  return [...(r.scan.findings || [])];
}
const pathTaint = (fs) => fs.filter((f) => f.parser === 'IR-TAINT' && f.cwe === 'CWE-22' && /Blobs\.hs$/.test(String(f.file)));
const flagged = (fs) => pathTaint(fs).filter((f) => f.severity !== 'info' && !(f.proof && /^proven-/.test(f.proof.verdict)));

const STORE = `module Store where

import System.FilePath

newtype Store = Store FilePath -- ^ where the blobs live

blobDir :: Store -> Int -> FilePath
blobDir (Store dir) n = dir </> take 2 (show n)

blobPath :: Store -> Int -> FilePath
blobPath store n = blobDir store n </> show n
`;

test('a parameter that a project helper roots the path at, two helpers deep, is a thin wrapper (api-contract, info)', async () => {
  const fs = await scanAll({
    'Store.hs': STORE,
    'Blobs.hs': `module Blobs where

import Store

readBlob :: Store -> Int -> IO String
readBlob store n = readFile (blobPath store n)
`,
  });
  const hits = pathTaint(fs);
  assert.ok(hits.length >= 1, `the read is still a finding: ${JSON.stringify(fs.map((f) => [f.file, f.line, f.cwe, f.severity]))}`);
  assert.equal(flagged(fs).length, 0, JSON.stringify(hits.map((f) => [f.line, f.severity, f.trustBoundary && f.trustBoundary.verdict])));
  assert.ok(hits.every((f) => f.trustBoundary && f.trustBoundary.verdict === 'api-contract'));
});

test('twin: a helper that puts the parameter UNDER a fixed directory keeps the finding (the function chose the directory)', async () => {
  const fs = await scanAll({
    'Store.hs': `module Store where

import System.FilePath

blobPath :: String -> FilePath
blobPath name = "/srv/blobs" </> name
`,
    'Blobs.hs': `module Blobs where

import Store

readBlob :: String -> IO String
readBlob name = readFile (blobPath name)
`,
  });
  assert.ok(flagged(fs).length >= 1, JSON.stringify(pathTaint(fs).map((f) => [f.line, f.severity, f.trustBoundary && f.trustBoundary.verdict])));
});

test('twin: a helper rooted at ANOTHER argument (a literal directory) keeps the finding for the parameter handed as the tail', async () => {
  const fs = await scanAll({
    'Store.hs': `module Store where

import System.FilePath

under :: FilePath -> String -> FilePath
under dir name = dir </> name
`,
    'Blobs.hs': `module Blobs where

import Store

readBlob :: String -> IO String
readBlob name = readFile (under "/srv/blobs" name)
`,
  });
  assert.ok(flagged(fs).length >= 1, JSON.stringify(pathTaint(fs).map((f) => [f.line, f.severity, f.trustBoundary && f.trustBoundary.verdict])));
});
