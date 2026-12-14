// Haskell text wrappers and unsigned text parameters. A project type that only names text (a newtype, a one-constructor data
// type of one field, or a type synonym) carries the caller's text whatever its layout: a declaration continued on the next
// line is one declaration, read from the parsed module rather than from one line of text. A wrapper is known by the module
// that declares it. An exported function with no signature that hands a parameter, as the argument itself, to a command,
// query or path call reads that parameter as text the caller chose; a non-exported one, or a parameter handed to anything
// else, does not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runFullScan } from '../../src/engine.js';

const scan = async (files) => ((await runFullScan({ fileContents: files, scanRoot: null, provenance: false, deep: true, deepInCi: true }, () => {})).findings || [])
  .filter((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe))).map((f) => `${f.file}:${f.line}`);
const HEAD = 'module Lib (run, Name(..), Path, Count(..)) where\nimport System.Process (callCommand)\n';
const lib = async (body) => scan({ 'src/Lib.hs': `${HEAD}${body}\n` });
const callLine = (body) => `src/Lib.hs:${HEAD.split('\n').length - 1 + body.split('\n').findIndex((l) => /callCommand/.test(l)) + 1}`;

test('a newtype, a one-field data type or a type synonym laid out over several lines is a wrapper of text', async () => {
  const shapes = {
    'newtype, constructor on the next line': 'newtype Name\n  = Name String\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)',
    'newtype, = at the end of the line, deriving below': 'newtype Name =\n  Name String\n  deriving (Show, Eq)\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)',
    'record newtype on one line': 'newtype Name = Name { unName :: String }\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)',
    'record newtype over several lines': 'newtype Name = Name\n  { unName :: String\n  } deriving (Show)\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)',
    'data with one constructor of one field': 'data Name\n  = Name !String\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)',
    'type synonym over two lines': 'type Path\n  = FilePath\nrun :: Path -> IO ()\nrun p = callCommand ("ls " ++ p)',
  };
  for (const [what, body] of Object.entries(shapes)) assert.deepEqual(await lib(body), [callLine(body)], what);
});

test('a wrapper of a number, a type of two constructors and a parameterised type are not text', async () => {
  assert.deepEqual(await lib('newtype Count\n  = Count Int\nrun :: Count -> IO ()\nrun (Count n) = callCommand ("ls " ++ show n)'), [], 'newtype over Int across lines');
  assert.deepEqual(await lib('data Name = Name String | Other String\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)'), [], 'two constructors');
  assert.deepEqual(await lib('newtype Name a\n  = Name String\nrun :: Name () -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)'), [], 'a type parameter');
});

test('a wrapper is known in the module that declares it and in the modules that import it, not by its bare name elsewhere', async () => {
  const types = 'module Types (Name(..)) where\nnewtype Name\n  = Name String\n';
  const user = (imp) => `module Lib (run) where\nimport System.Process (callCommand)\n${imp}data Name = Name Int\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ show n)\n`;
  assert.deepEqual(await scan({ 'src/Types.hs': types, 'src/Lib.hs': user('') }), [], 'a same-named type of another module is not the wrapper');
  const viaImport = 'module Lib (run) where\nimport System.Process (callCommand)\nimport Types (Name(..))\nrun :: Name -> IO ()\nrun (Name n) = callCommand ("ls " ++ n)\n';
  assert.deepEqual(await scan({ 'src/Types.hs': types, 'src/Lib.hs': viaImport }), ['src/Lib.hs:5'], 'imported wrapper');
});

test('an exported function with no signature that hands a parameter straight to a command call reads it as text', async () => {
  assert.deepEqual(await lib('run n = callCommand n'), ['src/Lib.hs:3'], 'direct argument of a command call');
  assert.deepEqual(await lib('run n = callCommand ("ls " ++ n)'), ['src/Lib.hs:3'], 'joined to a literal: unchanged');
  assert.deepEqual(await lib('run n = print n'), [], 'handed to a call that is not a command, query or path sink');
  assert.deepEqual(await scan({ 'src/Lib.hs': 'module Lib (other) where\nimport System.Process (callCommand)\nother :: IO ()\nother = pure ()\nrun n = callCommand n\n' }), [], 'not exported');
});
