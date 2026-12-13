//
// Root-cause grouping: how many distinct defects a hunt's surviving findings describe.
//
// WHY THIS EXISTS. The per-function hunt gives one verdict per function, so one defect is reported once for every function that
// holds it. A hand reading of 79 survivors found about 30 defects: a command line built from an unquoted value was reported for
// each of the 22 functions that built one, and a file-reading filter was reported once for the filter and once for the helper it
// calls. A count of findings then overstates the work by more than half, and the reader does the grouping by hand.
//
// NOTHING IS REMOVED. Grouping is a reading aid: every finding stays in `fresh` with its own location and reason. A group names
// a primary and its other reports, and the report says how many groups there are. Dropping the repeats would hide a location
// that still needs the fix.
//
// TWO RULES, both read from the code, neither from a finding's title or the model's words:
//   same operation  two findings in one file whose cited lines call the same function and whose weakness is of one class
//                   (`execSync(` with an interpolated value in ten functions of one file)
//   helper          a finding whose cited lines call function N, and a finding located inside the function N that call
//                   resolves to (the filter that passes a path on, and the helper that opens it)
// A name that resolves to several functions links only through a call-graph edge or a qualifier written on the cited line.
import * as crypto from 'node:crypto';
import { enumerateUnits } from './units.js';

const sha = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
/** Lines read around a citation: a hunter cites the start of a statement whose call may be a line or two below. */
const BEFORE = 1, AFTER = 2;
const NOT_CALLS = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'typeof', 'await', 'new', 'throw', 'elif', 'with', 'def', 'class', 'lambda', 'not', 'and', 'or', 'in', 'is', 'assert', 'print', 'case', 'of', 'do', 'where', 'let', 'then', 'else', 'super', 'require', 'import', 'async']);
// Names too common to say two findings share an operation: a value test, a string helper, a collection method.
const COMMON = new Set(['String', 'Number', 'Boolean', 'Array', 'Object', 'Error', 'len', 'str', 'int', 'list', 'dict', 'set', 'tuple', 'isinstance', 'getattr', 'push', 'append', 'map', 'filter', 'join', 'split', 'get', 'trim', 'strip', 'format', 'log', 'info', 'debug', 'warn', 'error', 'toString', 'slice', 'replace', 'includes', 'startsWith', 'endsWith', 'keys', 'values', 'items', 'forEach', 'then', 'resolve', 'reject', 'Promise', 'test', 'match', 'concat', 'encode', 'decode', 'lower', 'upper', 'toLowerCase', 'toUpperCase', 'parseInt', 'range', 'next', 'iter', 'bool', 'type', 'repr', 'has', 'add', 'pure', 'fmap', 'show', 'unpack', 'pack', 'go', 'loop', 'step', 'act', 'ignore', 'void', 'liftIO', 'lift', 'when', 'unless', 'either', 'maybe', 'fromIntegral', 'const', 'id', 'not', 'error', 'mapM_', 'forM_', 'traverse']);

// One class per weakness family, wide enough that the two names a model gives one defect (CWE-78 and CWE-74) fall together.
const CLASSES = [
  ['injection', [74, 77, 78, 79, 80, 88, 89, 90, 91, 93, 94, 95, 96, 97, 113, 117, 502, 564, 643, 652, 917, 943, 1236, 1336]],
  ['path', [22, 23, 35, 36, 59, 73, 98, 434, 610]],
  ['request', [918, 601, 441, 346, 352, 1021]],
  ['access', [284, 285, 287, 288, 306, 639, 862, 863, 915, 269, 732]],
  ['crypto', [295, 326, 327, 328, 329, 330, 331, 338, 347, 759, 760, 916, 319, 311, 312, 522, 798]],
  ['resource', [400, 770, 835, 1333, 674, 789, 409, 776]],
  ['exposure', [200, 209, 532, 538, 201, 215]],
];
const CLASS_OF = new Map(CLASSES.flatMap(([c, ns]) => ns.map((n) => [`CWE-${n}`, c])));
/** The grouping class of a CWE. A CWE in no class is its own class, so two findings must name the same one. */
export const weaknessClass = (cwe) => { const k = String(cwe || '').toUpperCase().trim(); return CLASS_OF.get(k) || k || 'none'; };
// Injection and path weaknesses are both "a value reaches an operation unchecked", and a model names one defect either way
// (a path passed to `open` was raised as CWE-74 and as CWE-22). They group together; the other classes stay apart.
const sameFamily = (a, b) => a === b || (new Set(['injection', 'path', 'CWE-799', 'CWE-710', 'CWE-20']).has(a) && new Set(['injection', 'path', 'CWE-799', 'CWE-710', 'CWE-20']).has(b));

const CALL = /(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$']*)\s*(?:<[^<>()]*>)?\s*\(/g;
const DEFINITION = /\b(?:function\s*\*?|def|fn|func|class|sub)\s+[A-Za-z_$][\w$]*\s*(?:<[^<>()]*>)?\s*\(/g;
/**
 * The calls written on the lines around a citation: `[{ name, qualifier }]`. Comment-only lines are skipped, a function's own
 * heading is not a call, and with `within: { from, to }` the lines read never leave the function the citation is in (two short
 * functions side by side would otherwise each read the other's heading and call).
 */
export function callsNear(text, line, { within = null, skip = null, applied = null } = {}) {
  const lines = String(text || '').split('\n');
  const out = new Map();
  const lo = Math.max(1, line - BEFORE, within ? within.from : 1), hi = Math.min(lines.length, line + AFTER, within ? within.to : lines.length);
  for (let n = lo; n <= hi; n++) {
    if (/^\s*(\/\/|#|\*|\/\*|--)/.test(lines[n - 1])) continue;
    const l = lines[n - 1].replace(DEFINITION, ' ');
    CALL.lastIndex = 0;
    // In a language that applies without parentheses, `f x (g y)` would read `x (` as a call: only the reader below runs.
    for (let m; !applied && (m = CALL.exec(l));) {
      const name = m[2];
      if (NOT_CALLS.has(name) || name === skip) continue;
      if (!out.has(name)) out.set(name, { name, qualifier: m[1] || null });
    }
    // Application without parentheses (Haskell: `readEntry a path`). `applied` is the set of names that count: a project
    // function, or any name written with a module qualifier (`BS.packCStringLen`). A bare local name is a variable.
    if (applied) {
      const code = l.replace(/"(?:[^"\\]|\\.)*"/g, '""').replace(/--.*$/, '');
      for (const m of code.matchAll(/(?:\b([A-Z][\w']*(?:\.[A-Z][\w']*)*)\.)?\b([a-z_][\w']*)/g)) {
        const name = m[2];
        if (NOT_CALLS.has(name) || name === skip || out.has(name)) continue;
        if (m[1] || applied.has(name)) out.set(name, { name, qualifier: m[1] || null });
      }
    }
  }
  return [...out.values()];
}

/** A finding's key in a grouping. The candidate id first: two reports of one operation in one file can share a stable id. */
export const rootCauseKey = (f) => String(f?.id || f?.stableId || `${f?.file}:${f?.line}:${f?.cwe}`);
const lastSegment = (name) => String(name || '').split(/[.:#]/).filter(Boolean).pop() || '';
const TIER_RANK = { 'taint-confirmed': 0, 'sink-adjacent': 1, unconfirmed: 2 };

/**
 * Group findings by root cause. `findings` are finding-shaped (`file`, `line`, `cwe`, `stableId` or `id`). Returns
 * `{ distinct, groups, of }`: `groups` lists every group (a finding alone is a group of one), most reports first; `of` maps a
 * finding's key to `{ group, size, primary }`. Deterministic: no clock, no randomness, ids are content digests.
 */
export function groupRootCauses(findings, { callGraph = null, fileContents = {} } = {}) {
  const list = (Array.isArray(findings) ? findings : []).filter((f) => typeof f?.file === 'string' && Number.isInteger(f?.line));
  const keyOf = rootCauseKey;
  const units = enumerateUnits(callGraph, fileContents);
  const byFile = new Map();
  for (const u of units) { if (!byFile.has(u.file)) byFile.set(u.file, []); byFile.get(u.file).push(u); }
  const unitAt = (file, line) => { let best = null; for (const u of byFile.get(file) || []) if (u.from <= line && line <= u.to && (!best || u.from > best.from)) best = u; return best; };
  const byName = new Map();
  for (const u of units) { const n = lastSegment(u.name); if (!byName.has(n)) byName.set(n, []); byName.get(n).push(u); }

  const haskellNames = new Set(units.filter((u) => /\.l?hs$/.test(u.file)).map((u) => lastSegment(u.name)));
  const info = list.map((f) => { const unit = unitAt(f.file, f.line); return { f, key: keyOf(f), unit, calls: callsNear(fileContents[f.file], f.line, { within: unit, skip: unit ? lastSegment(unit.name) : null, applied: /\.l?hs$/.test(f.file) ? haskellNames : null }), cls: weaknessClass(f.cwe) }; })
    .sort((p, q) => (p.key < q.key ? -1 : p.key > q.key ? 1 : 0));
  const parent = info.map((_, i) => i);
  const find = (i) => { while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; } return i; };
  const basis = new Map();
  const union = (i, j, why) => { const a = find(i), b = find(j); const lo = Math.min(a, b), hi = Math.max(a, b); if (a !== b) parent[hi] = lo; const s = new Set([...(basis.get(a) || []), ...(basis.get(b) || []), why]); basis.delete(a); basis.delete(b); basis.set(lo, s); };

  for (let i = 0; i < info.length; i++) {
    for (let j = i + 1; j < info.length; j++) {
      const a = info[i], b = info[j];
      // same operation: one file, one family, a shared call that is not a common helper
      if (a.f.file === b.f.file && sameFamily(a.cls, b.cls)) {
        const shared = a.calls.find((c) => !COMMON.has(c.name) && b.calls.some((d) => d.name === c.name));
        if (shared) { union(i, j, `same-operation:${shared.name}`); continue; }
      }
      // helper: one finding's cited lines call the function the other finding is inside
      for (const [x, y, xi, yi] of [[a, b, i, j], [b, a, j, i]]) {
        if (!y.unit || y.unit.name === '<file>' || (x.unit && x.unit.qid === y.unit.qid)) continue;
        const n = lastSegment(y.unit.name);
        const call = x.calls.find((c) => c.name === n);
        // A chain of helpers holds more than one defect (a missing null check and an unchecked path in the same reader), so the
        // two reports must also be of one kind: the same CWE, or both injection or path.
        const kin = x.f.cwe === y.f.cwe || (['injection', 'path'].includes(x.cls) && ['injection', 'path'].includes(y.cls));
        if (!call || COMMON.has(n) || !kin) continue;
        const edge = x.unit && (x.unit.callees || []).some((c) => c.qid === y.unit.qid);
        const unique = (byName.get(n) || []).length === 1;
        const qualified = call.qualifier && new RegExp(`(^|[^\\w$])${call.qualifier.replace(/[$]/g, '\\$')}([^\\w$]|$)`).test(`${y.unit.qid} ${y.unit.name}`);
        if (edge || unique || qualified) { union(xi, yi, `helper:${n}`); break; }
      }
    }
  }

  const members = new Map();
  info.forEach((x, i) => { const r = find(i); if (!members.has(r)) members.set(r, []); members.get(r).push(x); });
  const order = (p, q) => (TIER_RANK[p.f?.discovery?.confirmation?.tier] ?? 2) - (TIER_RANK[q.f?.discovery?.confirmation?.tier] ?? 2) || (p.f.file < q.f.file ? -1 : p.f.file > q.f.file ? 1 : p.f.line - q.f.line) || (p.key < q.key ? -1 : 1);
  const groups = [...members.entries()].map(([r, xs]) => {
    const sorted = [...xs].sort(order);
    const id = sha(sorted.map((x) => x.key).sort().join('\n')).slice(0, 12);
    return { id, size: sorted.length, basis: [...(basis.get(r) || [])].sort(), primary: { key: sorted[0].key, file: sorted[0].f.file, line: sorted[0].f.line, vuln: sorted[0].f.vuln || null, cwe: sorted[0].f.cwe || null }, members: sorted.map((x) => ({ key: x.key, file: x.f.file, line: x.f.line })) };
  }).sort((p, q) => q.size - p.size || (p.primary.file < q.primary.file ? -1 : p.primary.file > q.primary.file ? 1 : p.primary.line - q.primary.line) || (p.id < q.id ? -1 : 1));
  const of = {};
  for (const g of groups) for (const m of g.members) of[m.key] = { group: g.id, size: g.size, primary: m.key === g.primary.key };
  return { distinct: groups.length, findings: list.length, groups, of };
}
