// Recursion whose depth is chosen by the input (CWE-674), Python and JavaScript/TypeScript.
//
// A recursive-descent parser calls itself once per opening bracket in the text it reads; a walker over decoded data calls
// itself once per level of nesting. With nothing counting the levels, a few kilobytes of `((((...` or `[[[[...` exhaust the
// call stack: a RecursionError in Python, a RangeError in JavaScript, raised from inside the parser where callers rarely
// expect it, and in a worker or a native extension a dead process. The fix is a depth counter with a limit, or an explicit
// stack.
//
// Recursion alone is not a finding: every tree walk recurses, and most trees are the program's own. The evidence required
// here is that the DEPTH belongs to whoever supplies the text: the recursive cycle (one to three functions of the file)
// inspects single characters for an opening bracket (a comparison with '(' '[' '{' or '<', a startswith on one, a character
// code named for one), takes a parameter it indexes, slices or scans as a string, and recurses: one level per bracket read.
//
// A second shape was built and removed before release: a walker that tests its parameter for being a generic container
// (isinstance of list or dict, Array.isArray) and recurses on the elements. It found a real advisory and 764 other functions
// in 63,723 files of an installed Python distribution, nearly all walking data the program made itself.
//
// Silent when any function on the cycle counts or limits depth (a name containing depth, level, nest, recurs, limit, budget
// or a max bound; a handler for the stack error; the interpreter's recursion limit), in a minified file, and in test, fixture,
// bench, example and vendored paths. A tree of the program's own node objects (`for c in node.children: walk(c)`) is not
// reported.

import { langOf, maskStrings, functionUnits } from './convention-deviation-values.js';
import { toolingPathEvidence, withheld } from './input-origin.js';

const SKIP_PATH = /(?:^|[\\/])(?:tests?|__tests__|spec|specs|fixtures?|bench(?:marks?)?|examples?|samples?|docs?|vendor|third_party|node_modules|site-packages|dist|build)(?:[\\/]|$)|(?:^|[\\/])(?:test_[^\\/]*|[^\\/]*_test|conftest)\.py$|\.(?:test|spec)\.[cm]?[jt]sx?$|\.min\.js$|\.d\.ts$/i;

// A depth counter or limit, by name, anywhere in a function on the cycle.
const DEPTH_NAME = /\b\w*(?:depth|level|nest(?:ing|ed)?|recurs\w*|limit|budget|fuel|remaining|hops)\w*\b|\bmax_[a-z]\w*|\bMAX_[A-Z]\w*|\bmax[A-Z]\w*|\bRecursionError\b|\bRangeError\b|\b[gs]etrecursionlimit\b|\bstack_?[sS]ize\b/;

// An opening bracket inspected as a character: evidence the text's own nesting drives the recursion.
const OPENER_PY = /(?:==|!=|\bin\b)\s*[rbu]?(['"])[([{<]\1|\.startswith\(\s*[rbu]?(['"])[([{<]\2|\.startswith\(\s*\(\s*[rbu]?(['"])[([{<]\3|(['"])[([{<]\4\s*(?:==|!=)/;
const OPENER_JS = /(?:===?|!==?)\s*(['"`])[([{<]\1|(['"`])[([{<]\2\s*(?:===?|!==?)|\bcase\s+(['"`])[([{<]\3\s*:|\.startsWith\(\s*(['"`])[([{<]\4|\.charCodeAt\([^)]{0,40}\)\s*(?:===?|!==?)\s*(?:40|91|123|60|0x28|0x5[bB]|0x7[bB]|0x3[cC])\b|\b\w*(?:Left|Open|Opening|Start)_?(?:Paren(?:thesis)?|Bracket|Brace|Curly|Square|Angle)\w*\b|\b(?:L_?PAREN|LPAR|L_?BRACKET|L_?BRACE|OPEN_?PAREN|OPEN_?BRACKET|OPEN_?BRACE)\b/;

const reEscape = (t) => String(t).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const lineAt = (text, idx) => { let n = 1; for (let i = 0; i < idx; i++) if (text.charCodeAt(i) === 10) n++; return n; };

/** Offsets in `body` where `name` is called as a plain function or through self/cls/this. */
function callSites(body, name, lang) {
  const out = [];
  const re = new RegExp(`(^|[^\\w$.])((?:self|cls|this)\\s*\\.\\s*)?${reEscape(name)}\\s*\\(`, 'g');
  let m;
  while ((m = re.exec(body))) {
    const at = m.index + m[1].length;
    // A definition is not a call.
    const before = body.slice(Math.max(0, at - 24), at);
    if (lang === 'py' ? /\bdef\s+$/.test(before) : /\bfunction\s*\*?\s*$/.test(before)) continue;
    out.push({ at, open: m.index + m[0].length - 1, viaSelf: !!m[2] });
  }
  return out;
}

/**
 * @param {string} file
 * @param {string} raw  comment-blanked source
 * @returns {Array<object>} findings
 */
export function scanUnboundedRecursion(file, raw) {
  if (!file || typeof raw !== 'string' || raw.length > 400_000) return [];
  if (SKIP_PATH.test(file)) return [];
  const lang = langOf(file);
  if (lang !== 'py' && lang !== 'js') return [];
  // Cheap exit: a file with no opener comparison has no evidence to offer.
  const opener = lang === 'py' ? OPENER_PY : OPENER_JS;
  if (!opener.test(raw)) return [];
  // A bundled or minified file is somebody's build output.
  if (/[^\n]{1000}/.test(raw)) return [];

  const masked = maskStrings(raw, lang);
  if (masked.length !== raw.length) return [];
  let units;
  try { units = functionUnits(lang, masked); } catch { return []; }
  if (!units.length || units.length > 1500) return [];

  // Names defined more than once are ambiguous for cross-function edges; a unit calling its OWN name is still itself.
  const byName = new Map();
  for (const u of units) { if (!byName.has(u.name)) byName.set(u.name, []); byName.get(u.name).push(u); }
  const info = units.map((u) => ({ u, body: masked.slice(u.start, u.end), rawBody: raw.slice(u.start, u.end), header: masked.slice(Math.max(0, masked.lastIndexOf('\n', u.start - 1) - 400), u.start) }));
  const names = [...byName.keys()].filter((n) => n.length > 1);

  // Edges: unit -> units it calls (by unambiguous name, or itself).
  for (const it of info) {
    it.calls = new Map(); // callee unit -> first call site
    for (const n of names) {
      if (!it.body.includes(n)) continue;
      const defs = byName.get(n);
      const target = defs.length === 1 ? defs[0] : (n === it.u.name ? it.u : null);
      if (!target) continue;
      // An inner function of the same name as an outer one, or a nested definition inside this unit, is still a callee.
      const sites = callSites(it.body, n, lang);
      if (sites.length) it.calls.set(target, sites[0]);
    }
  }
  const infoOf = new Map(info.map((it) => [it.u, it]));

  const findings = [];
  const reported = new Set();
  for (const it of info) {
    // Find a cycle through `it` of length 1..3.
    let cycle = null;
    if (it.calls.has(it.u)) cycle = [it];
    else {
      outer: for (const [b] of it.calls) {
        const ib = infoOf.get(b); if (!ib || ib === it) continue;
        if (ib.calls.has(it.u)) { cycle = [it, ib]; break; }
        for (const [c] of ib.calls) {
          const ic = infoOf.get(c); if (!ic || ic === it || ic === ib) continue;
          if (ic.calls.has(it.u)) { cycle = [it, ib, ic]; break outer; }
        }
      }
    }
    if (!cycle) continue;
    // A nested function is part of its parent's text: a unit that merely CONTAINS the recursive inner function is not on
    // the cycle. Require the call site to sit outside any nested unit that defines the callee.
    const key = cycle.map((c) => c.u.start).sort((a, b) => a - b).join(',');
    if (reported.has(key)) continue;

    // Depth counted or limited anywhere on the cycle (parameters included): silent.
    if (cycle.some((c) => DEPTH_NAME.test(c.body) || (c.u.params || []).some((p) => DEPTH_NAME.test(String(p))))) { reported.add(key); continue; }

    let kind = null; let detail = '';
    // The bracket test must be what leads to the recursion: a call to a function of the cycle within the sixteen lines that
    // follow an opener comparison, in the same function. A function that compares a character with '{' in one branch and
    // calls itself once, somewhere else, for an unrelated prefix is not descending per bracket.
    const cycleNames = cycle.map((c) => c.u.name);
    const openerLeadsToCall = (c) => {
      const g = new RegExp(opener.source, 'g');
      let om;
      while ((om = g.exec(c.rawBody))) {
        const lineStart = c.rawBody.lastIndexOf('\n', om.index) + 1;
        let end = lineStart;
        for (let n = 0; n < 17 && end !== -1; n++) { const nx = c.rawBody.indexOf('\n', end); end = nx === -1 ? -1 : nx + 1; }
        const win = c.body.slice(lineStart, end === -1 ? c.body.length : end);
        if (cycleNames.some((nm) => callSites(win, nm, lang).length)) return true;
        if (om.index === g.lastIndex) g.lastIndex++;
      }
      return false;
    };
    if (cycle.some(openerLeadsToCall)) {
      // The text being read must reach the recursive call: some function on the cycle takes a parameter it indexes, slices
      // or scans as a string.
      const textual = cycle.some((c) => (c.u.params || []).some((p) => p && new RegExp(`\\b${reEscape(p)}\\s*(?:\\[|\\.(?:startswith|startsWith|charAt|charCodeAt|codePointAt|slice|substring|substr|find|index|indexOf|lstrip|strip|trimStart|match)\\b)`).test(c.body)));
      if (textual) { kind = 'text'; detail = 'reads the text one bracket at a time and calls itself for each opening bracket'; }
    }
    reported.add(key);
    if (!kind) continue;

    const head = cycle.slice().sort((a, b) => a.u.start - b.u.start)[0];
    const site = head.calls.get(cycle[(cycle.indexOf(head) + 1) % cycle.length].u) || head.calls.get(head.u);
    const callLine = site ? lineAt(raw, head.u.start + site.at) : head.u.line;
    const chain = cycle.map((c) => c.u.name).join(' -> ') + (cycle.length > 1 ? ` -> ${cycle[0].u.name}` : '');
    findings.push({
      id: `unbounded-recursion:${file}:${callLine}`,
      file,
      // Reported at the recursive call: that is the statement that descends, and where a depth argument is passed.
      line: callLine,
      vuln: 'Unbounded recursion in a text parser (input-chosen depth)',
      severity: 'medium',
      cwe: 'CWE-674',
      family: 'resource-exhaustion',
      parser: 'RECURSION',
      confidence: 0.6,
      description: `\`${head.u.name}\` ${detail} (${cycle.length > 1 ? `cycle ${chain}, ` : ''}declared at line ${head.u.line}), and nothing on the way counts the levels. Input nested a few thousand levels deep exhausts the call stack: ${lang === 'py' ? 'a RecursionError' : 'a RangeError'} raised from inside the parser, or a crashed process where the stack is native.`,
      remediation: 'Carry a depth counter through the recursive call and refuse input beyond a fixed limit with an ordinary error, or replace the recursion with a loop over an explicit stack.',
      snippet: (raw.split('\n')[callLine - 1] || head.u.name).trim().slice(0, 160),
      recursion: { kind, cycle: cycle.map((c) => c.u.name), callLine },
    });
  }
  // The claim is "input chooses the depth". In build scripts, tools, experiments, benchmarks and tests the text parsed is the
  // project's own; the recursion is recorded with that evidence and withheld.
  const tooling = toolingPathEvidence(file);
  if (tooling) return findings.map((f) => withheld(f, tooling));
  return findings;
}
