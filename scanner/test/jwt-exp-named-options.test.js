// Token expiry: options passed by name. The rule reads the call's own argument text; when the options are a named object, the expiry
// may be set where the object is built. Both directions are pinned: a named object the file gives an expiry is not reported, and a
// named object the file never gives one, a parameter and a missing options argument still are.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanJwtExp } from '../src/sast/jwt-exp.js';

const lines = (src) => scanJwtExp('a.ts', src).filter((f) => f.parser === 'JWT-EXP').map((f) => f.line);

test('options declared with expiresIn, or assigned one later, are not reported', () => {
  assert.deepEqual(lines([
    "import jwt from 'jsonwebtoken';",
    'const signOptions: jwt.SignOptions = {',
    "  expiresIn: options.expiresIn as jwt.SignOptions['expiresIn'],",
    "  algorithm: 'RS256',",
    '};',
    'export const t = jwt.sign(payload as object, key, signOptions);',
  ].join('\n')), []);
  assert.deepEqual(lines([
    "import jwt from 'jsonwebtoken';",
    "const tokenOptions: jwt.SignOptions = { algorithm: 'HS256' };",
    'if (days !== undefined && days > 0) {',
    '  tokenOptions.expiresIn = `${days}d`;',
    '}',
    'const token = jwt.sign(payload, KEY, tokenOptions);',
  ].join('\n')), []);
  assert.deepEqual(lines("import jwt from 'jsonwebtoken';\nconst expiresIn = '1h';\nconst o = { expiresIn };\njwt.sign(p, s, o);\n"), [], 'shorthand property');
});

test('a named object with no expiry, a parameter, a call result and a missing argument stay reported', () => {
  assert.deepEqual(lines("import jwt from 'jsonwebtoken';\nconst o = { algorithm: 'HS256' };\nexport const t = jwt.sign(p, s, o);\n"), [3]);
  assert.deepEqual(lines("import jwt from 'jsonwebtoken';\nexport function mk(p, s, options) {\n  return jwt.sign(p, s, options);\n}\n"), [3], 'the caller decides; not known here');
  assert.deepEqual(lines("import jwt from 'jsonwebtoken';\nconst o = build(x);\nexport const t = jwt.sign(p, s, o);\n"), [3]);
  assert.deepEqual(lines("import jwt from 'jsonwebtoken';\nexport const t = jwt.sign(p, s);\n"), [2]);
  assert.deepEqual(lines("import jwt from 'jsonwebtoken';\nconst other = { expiresIn: '1h' };\nconst o = { algorithm: 'HS256' };\njwt.sign(p, s, o);\n"), [4], 'another object carrying an expiry does not count');
  assert.deepEqual(lines("import jwt from 'jsonwebtoken';\nconst o = { algorithm: 'HS256' };\nif (o.expiresIn === undefined) log();\njwt.sign(p, s, o);\n"), [4], 'a comparison is not an assignment');
});
