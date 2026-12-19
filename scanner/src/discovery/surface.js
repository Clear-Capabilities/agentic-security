//
// Surface map: where a hunt should look first, decided from the code alone.
//
// WHY THIS EXISTS. A hunt that reads a package without being told where to look finds about one labelled defect in ten on the
// development split; pointed at the right file it finds one in three. The reading is not the bottleneck, the choice of what to
// read is. A file is also too large a thing to choose: five files in one session diluted the reader until the gain was gone.
// So the map ranks UNITS (one function with its local view, units.js), and a hunt reads them from the top.
//
// WHAT IT READS. The unit's own text, the text of its file, and the call graph. Nothing else: no finding, no advisory, no commit,
// no path name beyond the file's own. The same tree always gives the same order.
//
// WHAT COUNTS. Ten families of operation where a mistake becomes a security defect (taking outside input, deciding access,
// building a path, building a URL, running or loading code, parsing and escaping, merging objects, cryptography, building a
// query, bounding work). A unit that touches several families ranks above one that repeats a single family many times: defects
// live where concerns meet (a path built from a request, a redirect decided by a session). The file's own score is carried into
// each of its units at a discount, because a small helper in an authorization module matters more than its own two lines show.
// Structure adds a little: a unit that takes parameters and is called from elsewhere is one that values flow into.
//
// The families name what code DOES. No entry names a package under test, an advisory or a benchmark entry, and a test holds
// that line.

/** Families of security-relevant operation. Each pattern is a general class, written to match JavaScript, TypeScript and Python. */
export const SURFACE_FAMILIES = Object.freeze({
  entry: /\b(?:req(?:uest)?\.(?:body|query|params|headers|cookies|url|files?|args|form|json|data|GET|POST)|ctx\.(?:request|params|query)|@(?:app|router|api|blueprint)\.(?:route|get|post|put|delete|patch)|router\.(?:get|post|put|delete|patch|use)|app\.(?:get|post|put|delete|patch|use)\(|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH|handler|loader|action)\b|addEventListener\(\s*['"]message|onmessage|argv|stdin)\b/g,
  authz: /\b(?:auth(?:enticat|oriz)\w*|permission\w*|is_?admin|has_?(?:role|access|perm)\w*|can_?(?:access|edit|view|delete)\w*|owner(?:_?id)?|session\w*|token\w*|jwt|csrf|cookie\w*|login|password|credential\w*|api_?key|acl|policy|scope[sd]?|tenant\w*|verify\w*|signature)\b/gi,
  path: /\b(?:path\.(?:join|resolve|normalize|relative)|os\.path\.\w+|readFile\w*|writeFile\w*|createReadStream|createWriteStream|open\(|unlink\w*|rmdir|mkdir\w*|sendFile|send_file|send_from_directory|Path\(|extract(?:all)?\(|symlink\w*|realpath\w*|\.\.\/)\b/g,
  url: /\b(?:fetch\(|urllib\w*|requests\.(?:get|post|put|request)|http\.(?:get|request)|new URL\(|urlparse|url\.parse|redirect\w*|location\.href|hostname|origin|proxy\w*|callback_?url|webhook\w*)\b/g,
  exec: /\b(?:child_process|exec(?:File|Sync)?\(|spawn(?:Sync)?\(|subprocess\.\w+|os\.system|eval\(|new Function\(|vm\.\w+|importlib|__import__|pickle\.\w+|yaml\.(?:load|unsafe_load)|unserialize|deserializ\w+|marshal\.\w+)\b/g,
  parse: /\b(?:parse\w*|decode\w*|unescape\w*|sanitiz\w*|escape\w*|validat\w*|normaliz\w*|RegExp\(|re\.(?:compile|match|search|sub)|innerHTML|dangerouslySetInnerHTML|render\w*|template\w*|markdown\w*|html\w*)\b/gi,
  merge: /\b(?:Object\.assign|merge\w*|extend\(|deep_?(?:copy|merge|assign)\w*|setattr\(|__proto__|prototype|constructor\b|\[\s*key\s*\]\s*=|defaults\w*\()\b/g,
  crypto: /\b(?:crypto\b|createHash|createHmac|createCipher\w*|randomBytes|Math\.random|random\.(?:random|randint|choice)|hashlib|hmac|secrets\.|timingSafeEqual|compare_digest|md5|sha1|bcrypt|encrypt\w*|decrypt\w*|sign\(|nonce)\b/gi,
  query: /\b(?:SELECT\s|INSERT\s|UPDATE\s|DELETE\s+FROM|\.query\(|\.execute\(|\.raw\(|cursor\.\w+|findOne|findMany|find_by|filter\(|\$where|aggregate\()\b/g,
  limits: /\b(?:Content-Length|max_?(?:size|length|depth|bytes|items)\w*|limit\w*|timeout\w*|rate_?limit\w*|recurs\w*|while\s*\(true\)|Buffer\.(?:alloc|from|concat)|\.repeat\()\b/gi,
});

/** The weights of the ranking. One place, so a measurement can vary them and a reader can see what the order rests on. */
const SURFACE_WEIGHTS = Object.freeze({ family: 2, volume: 1, fileShare: 0.25, params: 0.5, callers: 0.5, fact: 4, name: 0, rarity: 0, external: 0, size: 0, maxScoredChars: 400_000 });

/** Families present and how often, in one text. Breadth counts first, then volume, damped so one repeated word cannot dominate. */
export function surfaceSignals(text, weights = SURFACE_WEIGHTS) {
  const t = String(text || '').slice(0, weights.maxScoredChars);
  let families = 0; let volume = 0; const per = {};
  for (const [k, re] of Object.entries(SURFACE_FAMILIES)) {
    const n = (t.match(re) || []).length;
    if (n > 0) { per[k] = n; families++; volume += Math.log2(1 + n); }
  }
  return { families, volume, per, score: families * weights.family + volume * weights.volume };
}

const unitText = (lines, u) => lines.slice(u.from - 1, u.to).join('\n');

/**
 * Rank units for a hunt. `units` come from enumerateUnits; `facts` are engine facts (units.js factsFromSuppressions), optional.
 * Returns a new array of { unit, score, families, why } in reading order: score descending, then file and line, so equal scores
 * never depend on input order. `why` lists the families found in the unit, strongest first, for the coverage report.
 */
export function rankSurface(units, fileContents = {}, { facts = [], weights: partial = null } = {}) {
  // A caller may vary some weights (a measurement does); the rest keep their defaults.
  const weights = partial ? { ...SURFACE_WEIGHTS, ...partial } : SURFACE_WEIGHTS;
  const fileLines = new Map(); const fileScore = new Map();
  const linesFor = (file) => {
    if (!fileLines.has(file)) {
      const text = typeof fileContents[file] === 'string' ? fileContents[file] : '';
      fileLines.set(file, text.split('\n')); fileScore.set(file, surfaceSignals(text, weights).score);
    }
    return fileLines.get(file);
  };
  const factCount = new Map();
  for (const f of Array.isArray(facts) ? facts : []) {
    for (const u of units) if (u.file === f.file && f.line >= u.from && f.line <= u.to) factCount.set(u.qid, (factCount.get(u.qid) || 0) + 1);
  }
  const list = Array.isArray(units) ? units : [];
  const sigs = new Map(list.map((u) => [u.qid, surfaceSignals(unitText(linesFor(u.file), u), weights)]));
  // How unusual a family is in THIS package: a family nearly every unit touches says little about any one of them (a web framework
  // mentions requests everywhere), one that a handful touch marks where that concern lives.
  const holders = {};
  for (const sig of sigs.values()) for (const k of Object.keys(sig.per)) holders[k] = (holders[k] || 0) + 1;
  const rarityOf = (sig) => Object.keys(sig.per).reduce((s, k) => s + Math.log2((list.length + 1) / (holders[k] + 1)), 0);
  const rows = list.map((u) => {
    const sig = sigs.get(u.qid);
    const structure = Math.min((u.params || []).length, 4) * weights.params + Math.min((u.callers || []).length, 4) * weights.callers
      + Math.min((u.calls || []).filter((c) => typeof c?.callee === 'string').length, 12) * weights.external + Math.min(Math.floor((u.lines || 0) / 10), 8) * weights.size;
    // A unit NAMED for a concern (a checker, a parser, a path builder) is about it, whatever else its body mentions.
    const named = weights.name ? surfaceSignals(String(u.name || '').replace(/([a-z0-9])([A-Z])/g, '$1_$2'), weights).families : 0;
    const score = sig.score + fileScore.get(u.file) * weights.fileShare + structure + Math.min(factCount.get(u.qid) || 0, 3) * weights.fact
      + named * weights.name + rarityOf(sig) * weights.rarity;
    const why = Object.entries(sig.per).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([k]) => k);
    return { unit: u, score: Math.round(score * 1000) / 1000, families: sig.families, why };
  });
  return rows.sort((a, b) => b.score - a.score || (a.unit.file < b.unit.file ? -1 : a.unit.file > b.unit.file ? 1 : a.unit.from - b.unit.from));
}
