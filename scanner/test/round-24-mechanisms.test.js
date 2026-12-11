// Round 24: rules and engine fixes designed from advisories no earlier round had studied (the second unseen Python and
// TypeScript samples). Each is pinned in both directions on a fixture written for the rule: the vulnerable form is reported at
// the stated line, and the nearest correct form is not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const FIX = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'round-24');
const read = (...p) => fs.readFileSync(path.join(FIX, ...p), 'utf8');
const linesOf = (fs_) => fs_.map((f) => f.line).sort((a, b) => a - b);

async function scanTree(name, side) {
  const { runScan } = await import('../src/runScan.js');
  const { setStateWritesEnabled } = await import('../src/posture/state-dir.js');
  const prev = { deep: process.env.AGENTIC_SECURITY_DEEP, ci: process.env.AGENTIC_SECURITY_DEEP_IN_CI };
  process.env.AGENTIC_SECURITY_DEEP = '1'; process.env.AGENTIC_SECURITY_DEEP_IN_CI = '1';
  setStateWritesEnabled(false);
  try {
    const { scan } = await runScan(path.join(FIX, name, side));
    return [...(scan.findings || []), ...(scan.logicVulns || [])];
  } finally {
    setStateWritesEnabled(true);
    for (const [k, v] of [['AGENTIC_SECURITY_DEEP', prev.deep], ['AGENTIC_SECURITY_DEEP_IN_CI', prev.ci]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}

// [module, export, fixture directory, file, expected lines in vulnerable/]
const UNIT_CASES = [
  ['unbounded-recursion.js', 'scanUnboundedRecursion', 'unbounded-recursion', 'expr.py', [7], 'a parser that calls itself per opening bracket with no depth count is reported; the same parser with a limit, and a walk over the program\'s own tree, are not'],
  ['unbounded-recursion.js', 'scanUnboundedRecursion', 'unbounded-recursion', 'nest.ts', [9], 'a recursive bracket reader in TypeScript is reported; the explicit-stack form is not'],
  ['node-api-pitfalls.js', 'scanDeadStreamEvent', 'dead-stream-event', 'store.ts', [6], 'cleanup on a stream event that is never emitted is reported; the close event, and an emitter that does emit the event, are not'],
  ['node-api-pitfalls.js', 'scanBlockListFamily', 'blocklist-family', 'guard.ts', [8], 'a block list checked without the address family is reported; a check that passes the family is not'],
  ['node-api-pitfalls.js', 'scanNulTruncation', 'nul-truncation', 'names.ts', [2], 'NUL truncation with a dot that stops at a line break is reported; the dot-all flag and a cut by index are not'],
  ['node-api-pitfalls.js', 'scanNulTruncation', 'nul-truncation', 'names.py', [5], 'the same truncation in Python is reported; DOTALL and a split are not'],
  ['mcp-http-exposure.js', 'scanMcpHttpExposure', 'mcp-http-exposure', 'server.ts', [14], 'an MCP HTTP server listening on every interface with no authentication is reported; a loopback bind with a token check is not'],
  ['shell-operator-denylist.js', 'scanShellOperatorDenylist', 'shell-operator-denylist', 'policy.py', [3], 'a searched list of shell operators without a line break is reported; one with it, and an unsearched table, are not'],
  ['shell-operator-denylist.js', 'scanShellOperatorDenylist', 'shell-operator-denylist', 'policy.ts', [1], 'the same list in TypeScript is reported; one with a line break is not'],
  ['django-mark-safe-composed.js', 'scanDjangoMarkSafeComposed', 'mark-safe-composed', 'admin.py', [7, 12], 'mark_safe over markup joined with a value is reported; format_html, an escaped field, a number and a literal are not'],
  ['zip-slip.js', 'scanZipSlip', 'tar-member-extract', 'restore.py', [7], 'tar members extracted one by one with no name check are reported; a containment check or the data filter is not'],
];

for (const [mod, exp, dir, file, lines, title] of UNIT_CASES) {
  test(title, async () => {
    const fn = (await import(`../src/sast/${mod}`))[exp];
    assert.deepEqual(linesOf(fn(file, read(dir, 'vulnerable', file))), lines);
    assert.deepEqual(linesOf(fn(file, read(dir, 'clean', file))), []);
  });
}

test('the path-scoped rules are silent in test and vendored paths', async () => {
  const { scanUnboundedRecursion } = await import('../src/sast/unbounded-recursion.js');
  const src = read('unbounded-recursion', 'vulnerable', 'expr.py');
  assert.equal(scanUnboundedRecursion('pkg/expr.py', src).length, 1);
  for (const p of ['tests/expr.py', 'pkg/test_expr.py', 'vendor/lib/expr.py', 'node_modules/x/expr.py']) assert.equal(scanUnboundedRecursion(p, src).length, 0, p);
});

test('a pattern assembled from named fragments is analysed as the engine receives it (Python f-strings)', async () => {
  const { scanRegexReDoS } = await import('../src/sast/redos-nfa.js');
  const { extractPyAssembledPatterns } = await import('../src/sast/regex-fragments.js');
  const bad = read('regex-fragments', 'vulnerable', 'tokens.py');
  const names = extractPyAssembledPatterns(bad).map((p) => p.name);
  assert.ok(names.includes('NAME') && names.includes('ESCAPE'), `fragments resolved: ${names}`);
  const found = scanRegexReDoS('tokens.py', bad).filter((f) => /assembled/.test(f.description));
  // One finding, at the innermost unsafe constant (NAME, line 6); the pattern that merely contains it is not reported again.
  assert.deepEqual(linesOf(found), [6]);
  assert.equal(found[0].cwe, 'CWE-1333');
  assert.deepEqual(scanRegexReDoS('tokens.py', read('regex-fragments', 'clean', 'tokens.py')).filter((f) => /assembled/.test(f.description)), []);
});

test('a pattern assembled from template-literal fragments is analysed (TypeScript)', async () => {
  const { scanRegexReDoS } = await import('../src/sast/redos-nfa.js');
  assert.deepEqual(linesOf(scanRegexReDoS('pattern.ts', read('regex-fragments', 'vulnerable', 'pattern.ts'), { assembledOnly: true })), [4]);
  assert.deepEqual(scanRegexReDoS('pattern.ts', read('regex-fragments', 'clean', 'pattern.ts'), { assembledOnly: true }), []);
});

test('fragment resolution refuses what it cannot resolve', async () => {
  const { resolvePyStringConstants, resolveJsStringConstants, stripVerbose } = await import('../src/sast/regex-fragments.js');
  const py = resolvePyStringConstants([
    "A = r'a+'",
    "B = fr'(?:{A})+'",
    "C = fr'{UNKNOWN}x'",       // an unresolved field: C is not a constant
    "D = make()",               // a call: not a constant
    "E = 'x'",
    "E = 'y'",                  // assigned twice: dropped
    "F = ('a'\n     'b' + A)",  // implicit concatenation across lines
    "G = f'{{2}}{A}'",          // doubled braces are braces
  ].join('\n'));
  assert.equal(py.get('B').value, '(?:a+)+');
  assert.equal(py.has('C'), false);
  assert.equal(py.has('D'), false);
  assert.equal(py.has('E'), false);
  assert.equal(py.get('F').value, 'aba+');
  assert.equal(py.get('G').value, '{2}a+');
  const js = resolveJsStringConstants("const A = /a+/;\nconst B = 'b';\nconst C = `(?:${A.source}|${B})+`;\nconst D = `${fn()}`;\nlet E = 'e'; E = 'f';\n");
  assert.equal(js.get('C').value, '(?:a+|b)+');
  assert.equal(js.has('D'), false);
  assert.equal(js.has('E'), false);
  assert.equal(stripVerbose('a +  # one or more\n [ #]+ \\ b'), 'a+[ #]+\\ b');
});

test('the block-comment idiom is one way to match, and its unguarded form is not', async () => {
  const { isUnsafeRegex } = await import('../src/sast/redos-nfa.js');
  assert.equal(isUnsafeRegex(String.raw`(?:/\*(?:[^*]|\*(?!/))*\*/|\s)*\)`).unsafe, false);
  assert.equal(isUnsafeRegex(String.raw`(?:/\*(?:[^*]|\*)*\*/|\s)*\)`).unsafe, true);
});

test('a request field read through an optional chain is a source; a dominating redirect validator silences the redirect', async () => {
  const bad = (await scanTree('optional-chain-source', 'vulnerable')).filter((f) => f.cwe === 'CWE-601');
  assert.deepEqual(linesOf(bad), [8]);
  const good = (await scanTree('optional-chain-source', 'clean')).filter((f) => f.cwe === 'CWE-601');
  assert.deepEqual(good, []);
});

test('an attribute called name and a print call in Python are not a browser source and a response', async () => {
  const found = (await scanTree('browser-source-scope', 'clean')).filter((f) => f.cwe === 'CWE-79');
  assert.deepEqual(found, []);
});

test('the new rules are reported by a scan, not only by their modules', async () => {
  const all = await scanTree('mcp-http-exposure', 'vulnerable');
  assert.ok(all.some((f) => String(f.id).startsWith('mcp-http-exposure:') && f.line === 14), 'MCP exposure through runScan');
  const rec = await scanTree('unbounded-recursion', 'vulnerable');
  assert.ok(rec.some((f) => f.cwe === 'CWE-674' && /expr\.py$/.test(f.file)), 'recursion through runScan');
  const frag = await scanTree('regex-fragments', 'vulnerable');
  assert.ok(frag.some((f) => f.cwe === 'CWE-1333' && /tokens\.py$/.test(f.file) && f.line === 6), 'assembled Python pattern through runScan');
  assert.ok(frag.some((f) => f.cwe === 'CWE-1333' && /pattern\.ts$/.test(f.file) && f.line === 4), 'assembled TypeScript pattern through runScan');
});

test('a size is attributed to the decorated function it is in, never to an earlier one, and keywords are not values', async () => {
  const { scanResourceExhaustion } = await import('../src/sast/resource-exhaustion.js');
  assert.deepEqual(linesOf(scanResourceExhaustion('window.py', read('size-from-other-function', 'vulnerable', 'window.py'))), [6]);
  assert.deepEqual(scanResourceExhaustion('window.py', read('size-from-other-function', 'clean', 'window.py')), []);
});

test('a URL built on the operator-set base is not a redirect or a request the caller steers; a request value as the whole path, or written into the host, still is', async () => {
  const good = (await scanTree('operator-base-url', 'clean')).filter((f) => f.cwe === 'CWE-601' || f.cwe === 'CWE-918');
  assert.deepEqual(good.map((f) => `${f.file}:${f.line}`), []);
  const bad = (await scanTree('operator-base-url', 'vulnerable')).filter((f) => f.cwe === 'CWE-601' || f.cwe === 'CWE-918');
  assert.deepEqual(bad.map((f) => `${f.cwe}:${f.line}`).sort(), ['CWE-601:6', 'CWE-601:8', 'CWE-918:13']);
});
