// Round 22: three general detections, each pinned in both directions on fixtures written for the rule (not taken from any measured project).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanClientEnvExposure } from '../src/sast/client-env-exposure.js';
import { scanFailOpenValidator } from '../src/sast/fail-open-validator.js';
import { scanXssReflectedMultilang } from '../src/sast/xss-reflected-multilang.js';

const FIX = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
const read = (...p) => { const f = path.join(FIX, ...p); return [f, fs.readFileSync(f, 'utf8')]; };
const lines = (fs_) => fs_.map((f) => f.line).sort((a, b) => a - b);

test('the whole environment given to a bundler plugin is reported; names, one variable and an allowlisted object are not', () => {
  assert.deepEqual(lines(scanClientEnvExposure(...read('client-env-exposure', 'vulnerable', 'webpack.config.js'))), [6, 8]);
  assert.deepEqual(scanClientEnvExposure(...read('client-env-exposure', 'clean', 'webpack.config.js')), []);
  const f = scanClientEnvExposure('rspack.config.ts', 'export default { plugins: [new rspack.EnvironmentPlugin({ ...process.env })] };\n');
  assert.equal(f.length, 1);
  assert.equal(f[0].cwe, 'CWE-200');
  assert.deepEqual(scanClientEnvExposure('a.js', '// new webpack.EnvironmentPlugin(process.env)\nconst x = process.env.A;\n'), [], 'a comment is not a call');
  assert.deepEqual(scanClientEnvExposure('server.js', "const cfg = { 'process.env': process.env };\n"), [], 'outside a bundler define map nothing is claimed');
});

test('a validity check that answers true when its secret is missing is reported; switches, other functions and a false answer are not', () => {
  const v = scanFailOpenValidator(...read('fail-open-validator', 'vulnerable', 'webhook.ts'));
  assert.deepEqual(lines(v), [4, 10]);
  assert.match(v[0].description, /isWebhookSignatureValid.*config\.encryptKey/);
  assert.deepEqual(scanFailOpenValidator(...read('fail-open-validator', 'clean', 'webhook.ts')), []);
  // the early exit belongs to the function it is written in, not to a validator earlier in the file
  const two = 'function verifySignature(sig, secret) {\n  if (!secret) return false;\n  return sig === secret;\n}\nfunction loadToken(token) {\n  if (!token) return true;\n  return false;\n}\n';
  assert.deepEqual(scanFailOpenValidator('a.js', two), []);
  const method = 'class Guard {\n  private verifyToken(given: string): boolean {\n    if (!this.apiToken) return true;\n    return given === this.apiToken;\n  }\n}\n';
  assert.deepEqual(lines(scanFailOpenValidator('guard.ts', method)), [3]);
});

test('a PHP template echo of a request value is reported unless it is escaped or cast, and an unrelated get() is not a request', () => {
  const scan = scanXssReflectedMultilang;
  assert.deepEqual(lines(scan(...read('php-template-echo', 'vulnerable', 'search.php'))), [2, 3, 4, 5]);
  assert.deepEqual(scan(...read('php-template-echo', 'clean', 'search.php')), []);
});
