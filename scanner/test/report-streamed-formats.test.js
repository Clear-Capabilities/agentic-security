// Review M08, second half: every JSON-document format the CLI writes (SARIF, OSCAL, STIX, CycloneDX, SPDX, VEX, PBOM, AI-BOM, ML-BOM)
// goes through the streamed writer, to a file and to standard output, and produces exactly the text `JSON.stringify(doc, null, 2)` did:
// valid JSON whose own two-space rendering is the file, with no trailing newline in a file and one on standard output.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(HERE, '..', 'bin', 'agentic-security.js');
const FIXTURE = path.join(HERE, 'fixtures', 'vulnerable-js');
const FORMATS = ['sarif', 'oscal', 'stix', 'cyclonedx', 'spdx', 'vex', 'pbom', 'aibom', 'mlbom'];

function cli(args, cwd) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd, encoding: 'utf8', maxBuffer: 1 << 28,
    env: { ...process.env, AGENTIC_SECURITY_NO_STATE: '1', AGENTIC_SECURITY_OFFLINE: '1', AGENTIC_SECURITY_LLM_VALIDATE: '0', NO_COLOR: '1' },
  });
}

test('each JSON-document format is written to a file in the two-space layout, without a trailing newline', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'streamed-formats-'));
  try {
    const proj = path.join(work, 'proj');
    fs.cpSync(FIXTURE, proj, { recursive: true });
    for (const format of FORMATS) {
      const out = path.join(work, `out.${format}.json`);
      const r = cli(['scan', proj, '--format', format, '--output', out, '--quiet'], work);
      assert.ok(fs.existsSync(out), `${format}: no output file (exit ${r.status}): ${(r.stderr || '').slice(-400)}`);
      const text = fs.readFileSync(out, 'utf8');
      const doc = JSON.parse(text);
      assert.equal(text, JSON.stringify(doc, null, 2), `${format}: the file is the two-space rendering of its own document`);
      assert.ok(doc && typeof doc === 'object');
    }
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('to standard output the same document ends with one newline', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'streamed-formats-'));
  try {
    const proj = path.join(work, 'proj');
    fs.cpSync(FIXTURE, proj, { recursive: true });
    for (const format of ['sarif', 'cyclonedx', 'spdx']) {
      const r = cli(['scan', proj, '--format', format, '--quiet'], work);
      const text = r.stdout;
      const start = text.indexOf('{');
      assert.ok(start >= 0, `${format}: no JSON on standard output (exit ${r.status})`);
      const json = text.slice(start);
      assert.ok(json.endsWith('}\n'), `${format}: ends with one newline`);
      const doc = JSON.parse(json);
      assert.equal(json, JSON.stringify(doc, null, 2) + '\n');
      if (format === 'sarif') assert.equal(doc.version, '2.1.0');
      if (format === 'cyclonedx') assert.equal(doc.bomFormat, 'CycloneDX');
      if (format === 'spdx') assert.match(String(doc.spdxVersion), /^SPDX-/);
    }
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

// The discriminating half: a preload makes `JSON.stringify` throw when it is handed one of these whole documents, so the old
// `body = JSON.stringify(toSARIF(..), null, 2)` fails here, and the streamed writer (which only ever stringifies leaf values) does not.
test('no format hands its whole document to JSON.stringify', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'streamed-formats-'));
  try {
    const proj = path.join(work, 'proj');
    fs.cpSync(FIXTURE, proj, { recursive: true });
    const preload = path.join(work, 'no-whole-stringify.mjs');
    fs.writeFileSync(preload, `const orig = JSON.stringify;
JSON.stringify = function (v, ...rest) {
  if (v && typeof v === 'object' && !Array.isArray(v) && (('runs' in v && 'version' in v) || 'bomFormat' in v || 'spdxVersion' in v)) throw new Error('WHOLE-DOCUMENT-STRINGIFY');
  return orig.call(this, v, ...rest);
};
`);
    for (const format of ['sarif', 'cyclonedx', 'spdx']) {
      const out = path.join(work, `guarded.${format}.json`);
      const r = spawnSync(process.execPath, ['--import', preload, BIN, 'scan', proj, '--format', format, '--output', out, '--quiet'], {
        cwd: work, encoding: 'utf8', maxBuffer: 1 << 28,
        env: { ...process.env, AGENTIC_SECURITY_NO_STATE: '1', AGENTIC_SECURITY_OFFLINE: '1', AGENTIC_SECURITY_LLM_VALIDATE: '0', NO_COLOR: '1' },
      });
      assert.doesNotMatch(`${r.stderr}${r.stdout}`, /WHOLE-DOCUMENT-STRINGIFY/, `${format} was stringified whole`);
      assert.ok(fs.existsSync(out), `${format}: no output (exit ${r.status})`);
      JSON.parse(fs.readFileSync(out, 'utf8'));
    }
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});
