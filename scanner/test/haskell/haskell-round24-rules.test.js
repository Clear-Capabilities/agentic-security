// Round 24: two rules that read the shape of one expression (`haskell-security-rules.js`, the syntax-shape block).
//   hs-dotdot-filter-split-path   a ".." test on the pieces `splitPath` returns, which keep their separators (CWE-22)
//   hs-narrow-product-allocation  an allocation sized by a product computed in a 32-bit or narrower type and widened afterwards (CWE-190)
// Each rule has the forms that fire and a refusing twin for every way the code can be right.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { mkTestTmp } from '../helpers/tmp.js';
import { RULES } from '../../src/language/haskell-security-rules.js';

process.env.AGENTIC_SECURITY_DEEP = '1';
process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
delete process.env.CI;

async function scanOf(prefix, files) {
  const { runScan } = await import('../../src/runScan.js');
  const dir = mkdtempSync(join(mkTestTmp(prefix), 'p-'));
  for (const [k, v] of Object.entries(files)) { mkdirSync(dirname(join(dir, k)), { recursive: true }); writeFileSync(join(dir, k), v); }
  const { scan } = await runScan(dir, { deep: true });
  return scan.findings.filter((f) => /\.hs$/.test(f.file));
}
const DOTDOT = 'hs-dotdot-filter-split-path';
const PRODUCT = 'hs-narrow-product-allocation';
const of = (fs, rule) => fs.filter((f) => f.rule === rule);
const linesOf = (fs, rule) => of(fs, rule).map((f) => f.line).sort((a, b) => a - b);
const show = (fs) => JSON.stringify(fs.map((f) => [f.parser, f.rule || f.cwe, f.line, f.severity, f.vuln && f.vuln.slice(0, 40)]));
const lib = 'cabal-version: 2.4\nname: p\nversion: 0.1\nlibrary\n    hs-source-dirs: src\n    build-depends: base, filepath, vector, bytestring\n';
// the 1-based line of the one line of `src` that contains `marker`
const lineOf = (src, marker) => { const hits = src.split('\n').map((l, i) => [l, i + 1]).filter(([l]) => l.includes(marker)); assert.equal(hits.length, 1, `marker ${marker}`); return hits[0][1]; };

test('the two rules are registered with their weakness and severity', () => {
  assert.equal(RULES[DOTDOT].cwe, 'CWE-22');
  assert.equal(RULES[DOTDOT].severity, 'medium');
  assert.equal(RULES[PRODUCT].cwe, 'CWE-190');
  assert.equal(RULES[PRODUCT].severity, 'medium');
  for (const id of [DOTDOT, PRODUCT]) for (const k of ['vuln', 'remediation']) assert.ok(!/—/.test(RULES[id][k]), `${id}.${k}`);
});

// ── hs-dotdot-filter-split-path ───────────────────────────────────────────────────────────────────────────────────────────────────────

const dotDotVulnerable = `module Depot.Clean
  ( scrub, climbs, hasParent, noParent, kept, allPlain, flags, prefixOf, afterParents ) where

import System.FilePath (joinPath, normalise, splitPath)
import qualified System.FilePath as FP

scrub :: FilePath -> FilePath
scrub = joinPath . filter (\\piece -> piece /= ".." && piece /= ".") . splitPath . normalise -- M-compose

climbs :: FilePath -> Bool
climbs request = any (== "..") (splitPath request) -- M-any

hasParent :: FilePath -> Bool
hasParent request = ".." \`elem\` FP.splitPath request -- M-elem

noParent :: FilePath -> Bool
noParent request = notElem ".." pieces -- M-notElem
  where pieces = splitPath (normalise request)

kept :: FilePath -> FilePath
kept request = joinPath [ piece | piece <- splitPath request, piece /= ".." ] -- M-comprehension

allPlain :: FilePath -> Bool
allPlain request = all plain (splitPath request)
  where plain piece = piece /= ".." && piece /= "." -- M-helper

flags :: FilePath -> [Bool]
flags request = map (\\piece -> piece == "..") pieces -- M-map
  where pieces = splitPath request

prefixOf :: FilePath -> FilePath
prefixOf request = let pieces = splitPath request in joinPath (takeWhile (/= "..") pieces) -- M-takeWhile

afterParents :: FilePath -> FilePath
afterParents = joinPath . dropWhile (".." ==) . splitPath -- M-dropWhile
`;

test('dot-dot over splitPath: every per-piece form of the test is reported on its own line', async () => {
  const fs = await scanOf('hs-r24-dotdot-vuln', { 'p.cabal': lib, 'src/Depot/Clean.hs': dotDotVulnerable });
  const want = ['M-compose', 'M-any', 'M-elem', 'M-notElem', 'M-comprehension', 'M-helper', 'M-map', 'M-takeWhile', 'M-dropWhile'].map((m) => lineOf(dotDotVulnerable, m));
  assert.deepEqual(linesOf(fs, DOTDOT), want, show(fs));
  for (const f of of(fs, DOTDOT)) {
    assert.equal(f.cwe, 'CWE-22');
    assert.equal(f.severity, 'medium');
    assert.equal(f.parser, 'HS-RULES');
    assert.equal(f.family, 'path-traversal');
    assert.ok(!/—/.test(`${f.description} ${f.remediation}`));
  }
});

const dotDotNearMisses = {
  // splitDirectories drops the separators, so ".." is what a parent piece looks like
  'src/Depot/Directories.hs': `module Depot.Directories (scrub, climbs) where

import System.FilePath (joinPath, normalise, splitDirectories)

scrub :: FilePath -> FilePath
scrub = joinPath . filter (\\piece -> piece /= ".." && piece /= ".") . splitDirectories . normalise

climbs :: FilePath -> Bool
climbs request = ".." \`elem\` splitDirectories request
`,
  // the comparison that knows about separators
  'src/Depot/Equal.hs': `module Depot.Equal (scrub) where

import System.FilePath (equalFilePath, joinPath, normalise, splitPath)

scrub :: FilePath -> FilePath
scrub = joinPath . filter (\\piece -> not (equalFilePath piece "..")) . splitPath . normalise
`,
  // the separator is removed before the comparison
  'src/Depot/Dropped.hs': `module Depot.Dropped (climbs, scrub) where

import System.FilePath (dropTrailingPathSeparator, joinPath, splitPath)

climbs :: FilePath -> Bool
climbs request = any (== "..") (map dropTrailingPathSeparator (splitPath request))

scrub :: FilePath -> FilePath
scrub request = joinPath (filter (\\piece -> dropTrailingPathSeparator piece /= "..") (splitPath request))
`,
  // both spellings of a parent piece are tested
  'src/Depot/Both.hs': `module Depot.Both (climbs, scrub) where

import System.FilePath (joinPath, splitPath)

climbs :: FilePath -> Bool
climbs request = any (\\piece -> piece == ".." || piece == "../") (splitPath request)

scrub :: FilePath -> FilePath
scrub = joinPath . filter (\`notElem\` ["..", "../"]) . splitPath
`,
  // a ".." test on something that is not a piece of the split, and a project function that only shares the name
  'src/Depot/Other.hs': `module Depot.Other (isParent, depth, pieces) where

import System.FilePath (splitPath, takeFileName)

isParent :: FilePath -> Bool
isParent request = takeFileName request == ".."

depth :: FilePath -> Int
depth request = length (splitPath request)

pieces :: String -> [String]
pieces text = filter (/= "..") (Depot.Other.split text)

split :: String -> [String]
split = words
`,
  'src/Depot/OwnSplit.hs': `module Depot.OwnSplit (climbs) where

climbs :: String -> Bool
climbs request = any (== "..") (splitPath request)

splitPath :: String -> [String]
splitPath = words . map (\\c -> if c == '/' then ' ' else c)
`,
};

test('dot-dot over splitPath: silent for splitDirectories, equalFilePath, a dropped separator, a "../" test and unrelated code', async () => {
  const fs = await scanOf('hs-r24-dotdot-safe', { 'p.cabal': lib, ...dotDotNearMisses });
  assert.deepEqual(of(fs, DOTDOT), [], show(of(fs, DOTDOT)));
});

// ── hs-narrow-product-allocation ──────────────────────────────────────────────────────────────────────────────────────────────────────

const productVulnerable = `module Raster.Decode
  ( Frame(..), canvas, canvasComposed, scratch, plane, tiles, strip, zeroed ) where

import Control.Monad.ST (ST)
import qualified Data.ByteString as B
import qualified Data.ByteString.Internal as BI
import Data.Int (Int32)
import qualified Data.Vector.Storable as VS
import qualified Data.Vector.Storable.Mutable as M
import Data.Word (Word16, Word32, Word8)
import Foreign.Marshal.Alloc (allocaBytes, mallocBytes)
import Foreign.Ptr (Ptr)

data Frame = Frame
  { cols     :: !Int32
  , rows     :: !Int32
  , channels :: !Word16
  , label    :: String
  }

canvas :: Frame -> ST s (M.MVector s Word8)
canvas (Frame { cols = c, rows = r }) = do
  buf <- M.new (fromIntegral $ c * abs r * 4) -- M-dollar
  pure buf

canvasComposed :: Frame -> ST s (M.MVector s Word8)
canvasComposed Frame { cols = c, rows = r } = M.new . fromIntegral $ c * abs r -- M-composed

scratch :: Frame -> IO (Ptr Word8)
scratch frame = mallocBytes (fromIntegral (cols frame * rows frame)) -- M-accessor

plane :: Word32 -> Word32 -> IO (Ptr Word8)
plane across down = mallocBytes (fromIntegral (across * down) + 16) -- M-signature

tiles :: Frame -> Int -> VS.Vector Word8
tiles frame extra = VS.replicate (fromIntegral (n * 3)) 0 -- M-local
  where
    n :: Word16
    n = fromIntegral extra + channels frame

strip :: Frame -> B.ByteString
strip Frame{..} = BI.unsafeCreate (fromIntegral (cols * rows)) (\\_ -> pure ()) -- M-wildcard

zeroed :: Frame -> (Ptr Word8 -> IO a) -> IO a
zeroed frame act = allocaBytes (fromIntegral (c * 4)) act -- M-let
  where c = cols frame
`;

test('narrow product: a product with an Int32/Word32/Word16 factor widened afterwards is reported at each allocator', async () => {
  const fs = await scanOf('hs-r24-product-vuln', { 'p.cabal': lib, 'src/Raster/Decode.hs': productVulnerable });
  const want = ['M-dollar', 'M-composed', 'M-accessor', 'M-signature', 'M-local', 'M-wildcard', 'M-let'].map((m) => lineOf(productVulnerable, m));
  assert.deepEqual(linesOf(fs, PRODUCT), want, show(fs));
  for (const f of of(fs, PRODUCT)) {
    assert.equal(f.cwe, 'CWE-190');
    assert.equal(f.severity, 'medium');
    assert.equal(f.parser, 'HS-RULES');
    assert.ok(!/—/.test(`${f.description} ${f.remediation}`));
  }
  const first = of(fs, PRODUCT).find((f) => f.line === lineOf(productVulnerable, 'M-dollar'));
  assert.match(first.description, /M\.new/);
  assert.match(first.description, /Int32/);
});

const productNearMisses = {
  // each factor is widened before the multiplication
  'src/Raster/Widened.hs': `module Raster.Widened (Frame(..), canvas, scratch) where

import Control.Monad.ST (ST)
import Data.Int (Int32)
import qualified Data.Vector.Storable.Mutable as M
import Data.Word (Word8)
import Foreign.Marshal.Alloc (mallocBytes)
import Foreign.Ptr (Ptr)

data Frame = Frame { cols :: !Int32, rows :: !Int32 }

canvas :: Frame -> ST s (M.MVector s Word8)
canvas (Frame { cols = c, rows = r }) = M.new (fromIntegral c * abs (fromIntegral r) * 4)

scratch :: Frame -> IO (Ptr Word8)
scratch frame = mallocBytes (wide * high)
  where
    wide = fromIntegral (cols frame)
    high = fromIntegral (rows frame)
`,
  // the factors are Int, Integer or have no known type
  'src/Raster/Plain.hs': `module Raster.Plain (Grid(..), canvas, scratch, loose) where

import Control.Monad.ST (ST)
import qualified Data.Vector.Storable.Mutable as M
import Data.Word (Word8)
import Foreign.Marshal.Alloc (mallocBytes)
import Foreign.Ptr (Ptr)

data Grid = Grid { cols :: !Int, rows :: !Integer }

canvas :: Grid -> ST s (M.MVector s Word8)
canvas (Grid { cols = c }) = M.new (fromIntegral $ c * 4)

scratch :: Int -> Integer -> IO (Ptr Word8)
scratch across down = mallocBytes (fromIntegral (toInteger across * down))

loose across down = mallocBytes (fromIntegral (across * down))
`,
  // the narrow product is not an allocation size
  'src/Raster/NotASize.hs': `module Raster.NotASize (Frame(..), area, describe, checksum) where

import Data.Int (Int32)
import Data.Word (Word8)
import Foreign.Marshal.Alloc (mallocBytes)
import Foreign.Ptr (Ptr)

data Frame = Frame { cols :: !Int32, rows :: !Int32 }

area :: Frame -> Int
area (Frame { cols = c, rows = r }) = fromIntegral (c * r)

describe :: Frame -> String
describe frame = show (fromIntegral (cols frame * rows frame) :: Integer)

checksum :: Frame -> IO (Ptr Word8)
checksum frame = do
  let total = fromIntegral (cols frame * rows frame) :: Int
  print total
  mallocBytes 64
`,
  // \`new\` and \`replicate\` that are not allocators sized by their first argument
  'src/Raster/OtherNew.hs': `module Raster.OtherNew (Frame(..), cell, padding) where

import Data.Int (Int32)
import Data.IORef (IORef, newIORef)
import Foreign.Marshal.Utils (new)
import Foreign.Ptr (Ptr)

data Frame = Frame { cols :: !Int32, rows :: !Int32 }

cell :: Frame -> IO (Ptr Int)
cell frame = new (fromIntegral (cols frame * rows frame))

padding :: Frame -> String
padding frame = replicate (fromIntegral (cols frame * 2)) ' '
`,
};

test('narrow product: silent when the factors are widened first, are Int/Integer/untyped, or the product is not an allocation size', async () => {
  const fs = await scanOf('hs-r24-product-safe', { 'p.cabal': lib, ...productNearMisses });
  assert.deepEqual(of(fs, PRODUCT), [], show(of(fs, PRODUCT)));
});
