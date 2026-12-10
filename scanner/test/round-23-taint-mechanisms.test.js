// Round 23: six gaps in the data-flow engine, each one a missing link between an ordinary source and an ordinary sink that was
// confirmed on a minimal reproduction before it was built. Each is pinned in both directions on a fixture written for the rule:
// the vulnerable form is reported, and the nearest safe form (a fixed path with request data as CONTENT, a constant URL with a
// request value as a query parameter, a worker given constants, a non-registering wrapper, a callback that pushes constants) is not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pythonModuleAliases } from '../src/ir/py-module-aliases.js';

const FIX = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'round-23');

async function findings(name, side, cwe) {
  const { runScan } = await import('../src/runScan.js');
  const { setStateWritesEnabled } = await import('../src/posture/state-dir.js');
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, ci: process.env.AGENTIC_SECURITY_DEEP_IN_CI };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
  setStateWritesEnabled(false);
  try {
    const { scan } = await runScan(path.join(FIX, name, side));
    return (scan.findings || []).filter((f) => new RegExp(`${cwe}\\b`).test(String(f.cwe)) && /taint/i.test(String(f.parser))).map((f) => f.line).sort((a, b) => a - b);
  } finally {
    setStateWritesEnabled(true);
    for (const [k, v] of [['AGENTIC_SECURITY_DEEP', prev.deep], ['AGENTIC_SECURITY_DEEP_IN_CI', prev.ci]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}

const CASES = [
  ['path-object', 'CWE-22', [11, 18], 'a write through a path object built from request input is reported; a fixed path with request data as the content is not'],
  ['module-alias', 'CWE-918', [9], 'a request-built URL fetched through a module imported under another name is reported; a fixed URL with a request value as a parameter is not'],
  ['worker-dispatch', 'CWE-22', [10, 15], 'a request-built path handed to a thread or a spawned task reaches the function that opens it; constants handed the same way do not'],
  ['call-form-decorator', 'CWE-22', [6], 'a function registered as a tool by calling the decorator on it is an entry point; a caching wrapper applied the same way is not'],
  ['wsgi-request-parts', 'CWE-22', [8], 'a form value read from the request under its other framework name is a source; a value only tested, never used in the path, is not'],
  ['two-path-file-ops', 'CWE-22', [9, 10, 11], 'a copy, rename or extended copy to or from a request-built path is reported; fixed paths with request data as content are not'],
  ['callback-accumulator', 'CWE-79', [8, 14], 'request elements pushed or appended into a captured variable by a forEach callback reach the response; a callback that pushes constants does not'],
];

for (const [name, cwe, lines, title] of CASES) {
  test(title, async () => {
    assert.deepEqual(await findings(name, 'vulnerable', cwe), lines);
    assert.deepEqual(await findings(name, 'clean', cwe), []);
  });
}

test('a module alias is honoured only when the name means exactly one module and is never rebound', () => {
  assert.deepEqual([...pythonModuleAliases('import requests as http_lib\nimport numpy as np\n')], [['http_lib', 'requests'], ['np', 'numpy']]);
  assert.deepEqual([...pythonModuleAliases('    import httpx as hx  # lazy\n')], [['hx', 'httpx']]);
  assert.equal(pythonModuleAliases('import requests as r\nr = make_client()\n').size, 0, 'the name is assigned');
  assert.equal(pythonModuleAliases('import requests as r\ndef f(r):\n    return r.get(1)\n').size, 0, 'the name is a parameter');
  assert.equal(pythonModuleAliases('import requests as r\nimport httpx as r\n').size, 0, 'two modules under one name');
  assert.equal(pythonModuleAliases('import os.path as path\nfrom a import b as c\n# import requests as r\n').size, 0, 'own last segment, a from-import and a comment');
});

test('tags removed by a pattern whose dot stops at a line break are reported; a negated class, the flag, an alternative and a non-empty replacement are not', async () => {
  const fs = await import('node:fs');
  const { scanIncompleteTagStrip, tagGapReliesOnDot } = await import('../src/sast/incomplete-tag-strip.js');
  const run = (side, name) => scanIncompleteTagStrip(name, fs.readFileSync(path.join(FIX, 'incomplete-tag-strip', side, name), 'utf8')).map((f) => f.line);
  assert.deepEqual(run('vulnerable', 'text.ts'), [2, 6]);
  assert.deepEqual(run('vulnerable', 'text.py'), [7, 11]);
  assert.deepEqual(run('vulnerable', 'text.rb'), [2]);
  assert.deepEqual(run('vulnerable', 'text.php'), [3]);
  for (const name of ['text.ts', 'text.py', 'text.rb', 'text.php']) assert.deepEqual(run('clean', name), [], name);
  assert.equal(tagGapReliesOnDot('<.*?>'), true);
  assert.equal(tagGapReliesOnDot('<[^>]*>'), false);
  assert.equal(tagGapReliesOnDot('<[.]*>'), false, 'a dot inside a class is a literal dot');
  assert.equal(tagGapReliesOnDot('<\\.*>'), false, 'an escaped dot is a literal dot');
  const f = scanIncompleteTagStrip('a.ts', "const t = s.replace(/<.*?>/g, '');\n")[0];
  assert.equal(f.cwe, 'CWE-79');
  assert.equal(f.parser, 'INCOMPLETE-TAG-STRIP');
});

test('a minified bundle is not judged for tag stripping, by name or by line length', async () => {
  const { scanIncompleteTagStrip } = await import('../src/sast/incomplete-tag-strip.js');
  const call = "a=a.replace(/<.*?>/g,'');";
  assert.equal(scanIncompleteTagStrip('lib.js', call + '\n').length, 1);
  assert.deepEqual(scanIncompleteTagStrip('lib.min.js', call + '\n'), []);
  assert.deepEqual(scanIncompleteTagStrip('lib.js', 'var x=1;'.repeat(200) + call + '\n'), []);
});
