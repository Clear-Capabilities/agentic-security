// Scan-hang bench: does the engine finish on inputs shaped to make a pattern backtrack?
//
// A synchronous hang cannot be interrupted from inside the process: timers do not fire, so a per-file deadline inside the scan
// never trips. One stuck file therefore stalls a whole project scan. This bench generates single-file inputs, each stressing one
// way a pattern can blow up (long runs of comments, quotes, backslashes, whitespace, open brackets, dotted chains ...), in every
// language family the engine reads, scans each in its own process under a wall-clock limit, and fails when one is killed, errors,
// or runs past the slow threshold.
//
// usage: node bench/scan-hang/runner.mjs [--check] [--limit=40] [--slow=15] [--jobs=6] [--size=4000] [--only=<substring>]
//        node bench/scan-hang/runner.mjs --self-test     proves the limit catches a real hang (exit 0 when it does)
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..', '..');
const arg = (n, d) => { const a = process.argv.find((x) => x.startsWith(`--${n}=`)); return a ? a.slice(n.length + 3) : d; };

if (process.argv.includes('--child')) {
  const dir = process.argv[process.argv.indexOf('--child') + 1];
  if (process.env.SCAN_HANG_SELF_TEST === '1') { /^(a+)+$/.test('a'.repeat(40) + '!'); process.exit(0); }
  const { disableStateWrites } = await import(pathToFileURL(path.join(REPO, 'bench', '_lib', 'tree-integrity.mjs')).href);
  await disableStateWrites();
  const { runScan } = await import(pathToFileURL(path.join(REPO, 'scanner', 'src', 'runScan.js')).href);
  await runScan(dir);
  process.exit(0);
}

export function shapes(N) {
  return {
    'many-block-comments': () => '/* a */ x = 1;\n'.repeat(N),
    'many-line-comments': (c) => `${c} note about import from "x"\n`.repeat(N),
    'long-whitespace-run': () => 'x = 1;' + ' '.repeat(N * 20) + '\ny = 2;\n',
    'long-tab-run-then-quote': () => 'a = ' + '\t'.repeat(N * 10) + '"x"\n',
    'unterminated-string': () => 'a = "' + 'ab\\'.repeat(N * 5) + '\n',
    'backslash-run': () => 'a = "' + '\\\\'.repeat(N * 5) + '";\n',
    'quote-run': () => 'a = ' + '"" + '.repeat(N * 3) + '"";\n',
    'open-parens': () => 'f' + '('.repeat(N * 3) + '\n',
    'open-braces': () => 'x = ' + '{'.repeat(N * 3) + '\n',
    'long-identifier-list': () => 'import ' + 'aaaa, '.repeat(N * 5) + '\n',
    'long-dotted-chain': () => 'x = a' + '.b'.repeat(N * 5) + ';\n',
    'long-concat': () => 'q = "select " + ' + 'a + '.repeat(N * 5) + 'b;\n',
    'template-nest': () => 'q = `' + '${a}'.repeat(N * 5) + '`;\n',
    'one-long-line-code': () => 'var a=1;if(a){b(c,d)}else{e("f"+g)};'.repeat(N * 3) + '\n',
    'url-like-run': () => 'u = "http://' + 'a.'.repeat(N * 5) + '";\n',
    'angle-run': () => 'h = "' + '<a '.repeat(N * 4) + '";\n',
    'equals-run': () => 'x ' + '= y '.repeat(N * 5) + '\n',
    'decorator-run': () => '@a\n'.repeat(N * 2) + 'def f(): pass\n',
    'sql-words-run': () => 'q = "' + 'select from where and or '.repeat(N * 2) + '" + x;\n',
    'star-slash-run': () => '/*' + '*/ /*'.repeat(N * 3) + '\n',
    'regex-literal-run': () => 'r = /' + '(a+)+'.repeat(200) + '/;\n' + 'x.match(r);\n'.repeat(200),
    'colon-run': () => 'x: ' + 'a: '.repeat(N * 5) + '\n',
    'hash-run': () => '#'.repeat(N * 10) + '\n',
    'mixed-quotes': () => `a = '"'"'"`.repeat(N * 2) + '\n',
  };
}
export const EXTS = { js: '//', ts: '//', tsx: '//', py: '#', rb: '#', php: '//', go: '//', java: '//', yml: '#', html: '<!--' };

function generate(root, N, only) {
  const cases = [];
  for (const [name, f] of Object.entries(shapes(N))) for (const [ext, c] of Object.entries(EXTS)) {
    const id = `${name}.${ext}`;
    if (only && !id.includes(only)) continue;
    const d = path.join(root, id);
    fs.mkdirSync(d, { recursive: true });
    const body = f(c);
    fs.writeFileSync(path.join(d, `input.${ext}`), ext === 'php' ? '<?php\n' + body : body);
    cases.push(id);
  }
  return cases;
}

const selfTest = process.argv.includes('--self-test');
const limit = Number(arg('limit', selfTest ? '3' : '40'));
const slowAt = Number(arg('slow', '15'));
const jobs = Number(arg('jobs', '6'));
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'scan-hang-'));
const cases = selfTest ? generate(root, 10, 'hash-run.js') : generate(root, Number(arg('size', '4000')), arg('only', null));
const flagged = [];
let next = 0;
const one = (id) => new Promise((resolve) => {
  const t = Date.now();
  const p = spawn(process.execPath, ['--max-old-space-size=4096', fileURLToPath(import.meta.url), '--child', path.join(root, id)],
    { env: { ...process.env, AGENTIC_SECURITY_DEEP: '1', SCAN_HANG_SELF_TEST: selfTest ? '1' : '' }, stdio: 'ignore' });
  const timer = setTimeout(() => p.kill('SIGKILL'), limit * 1000);
  p.on('exit', (code, sig) => {
    clearTimeout(timer);
    const s = (Date.now() - t) / 1000;
    if (sig) flagged.push({ id, kind: 'hang', seconds: s });
    else if (code !== 0) flagged.push({ id, kind: `error exit ${code}`, seconds: s });
    else if (s > slowAt) flagged.push({ id, kind: 'slow', seconds: s });
    resolve();
  });
});
await Promise.all(Array.from({ length: jobs }, async () => { while (next < cases.length) await one(cases[next++]); }));
fs.rmSync(root, { recursive: true, force: true });

if (selfTest) {
  const caught = flagged.length === 1 && flagged[0].kind === 'hang';
  console.log(caught ? 'self-test: a synchronous hang was killed at the limit and reported' : `self-test FAILED: ${JSON.stringify(flagged)}`);
  process.exit(caught ? 0 : 1);
}
console.log(`scan-hang: ${cases.length} cases, ${flagged.length} flagged (limit ${limit}s, slow over ${slowAt}s)`);
for (const f of flagged.sort((a, b) => a.id.localeCompare(b.id))) console.log(`  ${f.kind} ${f.seconds.toFixed(1)}s ${f.id}`);
process.exit(flagged.length ? 1 : 0);
