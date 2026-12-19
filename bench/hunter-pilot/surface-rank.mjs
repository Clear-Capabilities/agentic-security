#!/usr/bin/env node
// Where should a hunter look first? A label-free ranking of a package's source files by how much security-relevant surface each holds,
// and a measurement of that ranking on the development split: how often is a file the fix touched among the first K?
//
// The ranking reads only the package's own code. The label is used for one thing, after the ranking is fixed: to count hits.
// No model is called. This is the cheap test of the targeting step the pilot showed to be the bottleneck.
//
// Usage: node bench/hunter-pilot/surface-rank.mjs [--cache=<dir>] [--langs=typescript,javascript,python] [--ids=a,b]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { labelUsable } from '../independent/runner.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const INDEPENDENT = path.join(HERE, '..', 'independent');
const SOURCE = /\.(?:[cm]?[jt]sx?|py)$/;
const SKIP_DIR = /(^|\/)(?:\.git|node_modules|dist|build|out|coverage|vendor|third_party|__pycache__|\.venv|venv|site-packages|docs?|examples?|samples?|demo|benchmarks?|fixtures?|__tests__|tests?|spec|e2e|cypress|playwright|stories|migrations|locales?|i18n)(\/|$)/i;
const SKIP_FILE = /(?:\.(?:test|spec|stories|d|min|bundle)\.[cm]?[jt]sx?$|(?:^|\/)(?:test_[^/]*|[^/]*_test|conftest|setup)\.py$|\.config\.[cm]?[jt]s$)/i;

// Families of security-relevant code. Each is a general class of operation, named for what the code does, never for a package.
export const SIGNALS = Object.freeze({
  entry: /\b(?:req(?:uest)?\.(?:body|query|params|headers|cookies|url|files?)|ctx\.(?:request|params|query)|@(?:app|router|api|blueprint)\.(?:route|get|post|put|delete|patch)|router\.(?:get|post|put|delete|patch|use)|app\.(?:get|post|put|delete|patch|use)\(|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH|handler|loader|action)\b|addEventListener\(\s*['"]message|onmessage|argv|stdin)\b/g,
  authz: /\b(?:auth(?:enticat|oriz)\w*|permission\w*|is_?admin|has_?(?:role|access|perm)\w*|can_?(?:access|edit|view|delete)\w*|owner(?:_?id)?|session\w*|token\w*|jwt|csrf|cookie\w*|login|password|credential\w*|api_?key|acl|policy|scope[sd]?|tenant\w*|verify\w*|signature)\b/gi,
  path: /\b(?:path\.(?:join|resolve|normalize|relative)|os\.path\.\w+|readFile\w*|writeFile\w*|createReadStream|createWriteStream|open\(|unlink\w*|rmdir|mkdir\w*|sendFile|send_file|send_from_directory|Path\(|extract(?:all)?\(|symlink\w*|realpath\w*|\.\.\/)\b/g,
  url: /\b(?:fetch\(|axios\b|urllib\w*|requests\.(?:get|post|put|request)|http\.(?:get|request)|new URL\(|urlparse|url\.parse|redirect\w*|location\.href|hostname|origin|proxy\w*|callback_?url|webhook\w*)\b/g,
  exec: /\b(?:child_process|exec(?:File|Sync)?\(|spawn(?:Sync)?\(|subprocess\.\w+|os\.system|eval\(|new Function\(|vm\.\w+|importlib|__import__|pickle\.\w+|yaml\.(?:load|unsafe_load)|unserialize|deserializ\w+|marshal\.\w+)\b/g,
  parse: /\b(?:parse\w*|decode\w*|unescape\w*|sanitiz\w*|escape\w*|validat\w*|normaliz\w*|RegExp\(|re\.(?:compile|match|search|sub)|innerHTML|dangerouslySetInnerHTML|render\w*|template\w*|markdown\w*|html\w*)\b/gi,
  merge: /\b(?:Object\.assign|merge\w*|extend\(|deep_?(?:copy|merge|assign)\w*|setattr\(|__proto__|prototype|constructor\b|\[\s*key\s*\]\s*=|defaults\w*\()\b/g,
  crypto: /\b(?:crypto\b|createHash|createHmac|createCipher\w*|randomBytes|Math\.random|random\.(?:random|randint|choice)|hashlib|hmac|secrets\.|timingSafeEqual|compare_digest|md5|sha1|bcrypt|encrypt\w*|decrypt\w*|sign\(|nonce)\b/gi,
  query: /\b(?:SELECT\s|INSERT\s|UPDATE\s|DELETE\s+FROM|\.query\(|\.execute\(|\.raw\(|cursor\.\w+|findOne|findMany|find_by|filter\(|\$where|aggregate\()\b/g,
  limits: /\b(?:Content-Length|max_?(?:size|length|depth|bytes|items)\w*|limit\w*|timeout\w*|rate_?limit\w*|recurs\w*|while\s*\(true\)|Buffer\.(?:alloc|from|concat)|\.repeat\()\b/gi,
});

/** Source files of a tree that a hunter should consider, relative paths, sorted. */
export function sourceFiles(root) {
  const out = [];
  const walk = (dir) => {
    for (const d of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, d.name); const rel = path.relative(root, abs);
      if (d.isSymbolicLink()) continue;
      if (d.isDirectory()) { if (!SKIP_DIR.test(`${rel}/`)) walk(abs); continue; }
      if (SOURCE.test(d.name) && !SKIP_FILE.test(rel)) out.push(rel);
    }
  };
  walk(root);
  return out.sort();
}

/** Score one file's text. Families present count more than repeats of one family: breadth first, then log-damped volume. */
export function scoreText(text) {
  let families = 0; let volume = 0; const per = {};
  for (const [k, re] of Object.entries(SIGNALS)) {
    const n = (text.match(re) || []).length; per[k] = n;
    if (n > 0) { families++; volume += Math.log2(1 + n); }
  }
  return { score: families * 2 + volume, families, per };
}

/** Deterministic ranking: score descending, then path. Files over 400 kB are scored on their first 400 kB. */
export function rankFiles(root) {
  return sourceFiles(root).map((rel) => {
    let text = '';
    try { const fd = fs.openSync(path.join(root, rel), 'r'); const buf = Buffer.alloc(400_000); const n = fs.readSync(fd, buf, 0, buf.length, 0); fs.closeSync(fd); text = buf.toString('utf8', 0, n); } catch { /* unreadable: score 0 */ }
    return { file: rel, ...scoreText(text) };
  }).sort((a, b) => b.score - a.score || (a.file < b.file ? -1 : 1));
}

const arg = (name, dflt = null) => { const hit = process.argv.find((a) => a.startsWith(`--${name}=`)); return hit ? hit.slice(name.length + 3) : dflt; };

function main() {
  const cacheDir = path.resolve(arg('cache', path.join(INDEPENDENT, 'cache')));
  const langs = arg('langs', 'typescript,javascript,python').split(',');
  const ids = arg('ids') ? arg('ids').split(',') : null;
  const manifest = JSON.parse(fs.readFileSync(path.join(INDEPENDENT, 'manifest.json'), 'utf8'));
  const splits = JSON.parse(fs.readFileSync(path.join(INDEPENDENT, 'splits.json'), 'utf8'));
  const entries = (manifest.entries || manifest).filter((e) => splits.assignment[e.id] === 'dev' && langs.includes(e.language) && labelUsable(e)
    && (!ids || ids.includes(e.id)) && (e.files || []).length > 0 && (e.files || []).every((f) => fs.existsSync(path.join(cacheDir, e.id, 'pre', f))));
  const KS = [1, 3, 5, 10, 20, 40];
  const rows = [];
  for (const e of entries) {
    const ranked = rankFiles(path.join(cacheDir, e.id, 'pre'));
    const pos = ranked.findIndex((r) => e.files.includes(r.file));
    rows.push({ id: e.id, language: e.language, files: ranked.length, rank: pos < 0 ? null : pos + 1 });
  }
  const report = (label, rs) => {
    const n = rs.length; if (!n) return;
    const inScope = rs.filter((r) => r.rank !== null).length;
    const cells = KS.map((k) => `top${k} ${(100 * rs.filter((r) => r.rank !== null && r.rank <= k).length / n).toFixed(0)}% (chance ${(100 * rs.reduce((s, r) => s + Math.min(1, k / Math.max(1, r.files)), 0) / n).toFixed(0)}%)`);
    const med = [...rs].map((r) => r.files).sort((a, b) => a - b)[n >> 1];
    process.stdout.write(`${label}: n=${n}, median ranked files ${med}, advisory file ranked at all ${inScope}/${n}\n  ${cells.join(' | ')}\n`);
  };
  report('all', rows);
  for (const l of langs) report(l, rows.filter((r) => r.language === l));
  if (arg('out')) fs.writeFileSync(arg('out'), `${JSON.stringify(rows)}\n`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exit(main());
