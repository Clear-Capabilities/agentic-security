import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateF1 } from './helpers/f1.js';
import { scanWeakRandomness } from '../src/sast/weak-randomness.js';

test('weak-rng: camelCase security carrier (newToken) fires and is classified CWE-338', () => {
  const src = "function newToken() {\n  let s = '';\n  for (let i = 0; i < 32; i++) s += Math.floor(Math.random() * 16).toString(16);\n  return s;\n}\n";
  const out = scanWeakRandomness('tok.js', src);
  assert.ok(out.length >= 1, 'Math.random in newToken() is flagged');
  assert.equal(out[0].cwe, 'CWE-338');
});

test('weak-rng: Math.random with no security context stays silent', () => {
  assert.deepEqual(scanWeakRandomness('a.js', 'const jitter = Math.random() * 100;'), []);
});

test('weak-rng: snake_case carrier (session_token) fires', () => {
  const out = scanWeakRandomness('t.rb', 'def make\n  session_token = rand(1000000).to_s\n  session_token\nend\n');
  assert.ok(out.length >= 1 && out[0].cwe === 'CWE-338');
});

test('weak-rng: JVM / C# Random in a security context fire CWE-338; SecureRandom is clean', () => {
  assert.ok(scanWeakRandomness('T.java', 'class T { String csrfToken(){ return Integer.toString(new Random().nextInt()); } }').some(f => f.cwe === 'CWE-338'));
  assert.ok(scanWeakRandomness('T.kt', 'class T { fun resetToken(): Int { return Random().nextInt() } }').some(f => f.cwe === 'CWE-338'));
  assert.ok(scanWeakRandomness('T.cs', 'class T { string SessionToken(){ return new Random().Next().ToString(); } }').some(f => f.cwe === 'CWE-338'));
  assert.deepEqual(scanWeakRandomness('T.java', 'class T { String csrfToken(){ return Integer.toString(new SecureRandom().nextInt()); } }'), []);
});

test('Weak randomness detector: vulnerable fixtures fire, clean fixtures are silent', async () => {
  await evaluateF1({
    name: 'weak-randomness',
    fixtureDir: 'weak-randomness',
    labels: [
      { file: 'vulnerable/app.js', positive: true, matcher: /Insecure Randomness.*Math\.random/i },
      { file: 'vulnerable/app.py', positive: true, matcher: /Insecure Randomness.*random/i },
      { file: 'vulnerable/app.go', positive: true, matcher: /Insecure Randomness.*rand/i },
      { file: 'clean/app.js',      positive: false, matcher: /Insecure Randomness/i },
      { file: 'clean/app.py',      positive: false, matcher: /Insecure Randomness/i },
    ],
    floors: { precision: 0.85, recall: 0.85, f1: 0.85 },
  });
});

test('context: `key` or `code` naming a property that holds a string literal is not a security context; the literal, and a real name, still are', async () => {
  const { scanWeakRandomness } = await import('../src/sast/weak-randomness.js');
  const n = (src) => scanWeakRandomness('a.ts', src).length;
  // a table of sample-data generators: the field is called `key`, the value generated is a number or a colour
  assert.equal(n('const rows = [\n  {\n    key: "$randomInt",\n    getValue: () => Math.floor(Math.random() * 1000),\n  },\n];'), 0);
  assert.equal(n('const errors = {\n  code: "NOT_FOUND",\n  jitter: Math.random() * 100,\n};'), 0);
  // the literal names a secret: reported
  assert.equal(n('const c = {\n  key: "sessionToken",\n  value: Math.random().toString(36),\n};'), 1);
  // a variable or function really named for a key, and a context word that is not a literal-holding property name: reported
  assert.equal(n('function newKey() {\n  const key = Math.random().toString(36);\n  return key;\n}'), 1);
  assert.equal(n('const o = {\n  code: "x",\n  n: 1,\n};\nfunction otp() {\n  return Math.floor(Math.random() * 1e6);\n}'), 1);
  // on the line of the call itself nothing changed
  assert.equal(n('const item = { key: Math.random().toString(36) };'), 1);
});
