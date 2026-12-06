// Draws a per-RULE sample of everything the default scan reports on a set, so each rule's precision on real projects can be measured.
// The taint-layer sample (sample.mjs) says nothing about the other rules, which produce most of what a user sees.
// A rule is the pair (parser, family). Rules with at least --min findings are strata of their own, capped at --cap sites, drawn round-robin
// across projects from a seeded shuffle so one project cannot fill a stratum. The remaining rules are pooled into one `long-tail` stratum.
// Each stratum alternates between a tuning half and a verification half BEFORE any site is read. Writes sample-rules-<set>.json.
// usage: node bench/dag/dev-realcode/sample-rules.mjs --set=python|typescript --dir=<results dir> [--seed=N] [--cap=8] [--min=5] [--tail=16]
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const arg = (n) => { const a = process.argv.find((x) => x.startsWith(`--${n}=`)); return a ? a.slice(n.length + 3) : null; };
const set = arg('set') || 'python';
const SEED = Number(arg('seed') || 20261206);
const CAP = Number(arg('cap') || 8);
const MIN = Number(arg('min') || 5);
const TAIL = Number(arg('tail') || 16);
export const ruleOf = (r) => `${r.parser || 'unknown'}|${r.family || 'unknown'}`;
function mulberry32(a) { return () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }

if (import.meta.url === `file://${process.argv[1]}`) {
  const rnd = mulberry32(SEED);
  const shuffle = (arr) => { const a = [...arr]; for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  const dir = path.resolve(arg('dir') || path.join(HERE, 'results', set));
  const all = [];
  for (const f of fs.readdirSync(dir).sort()) {
    if (!f.endsWith('.json')) continue;
    const j = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    for (const r of j.findings) if (r.severity !== 'info') all.push({ project: j.id, ...r });
  }
  all.sort((a, b) => (a.project + a.file + String(a.line) + a.id < b.project + b.file + String(b.line) + b.id ? -1 : 1));
  const byRule = new Map();
  for (const r of all) { const k = ruleOf(r); if (!byRule.has(k)) byRule.set(k, []); byRule.get(k).push(r); }
  const strata = new Map(); const tail = [];
  for (const k of [...byRule.keys()].sort()) { if (byRule.get(k).length >= MIN) strata.set(k, byRule.get(k)); else tail.push(...byRule.get(k)); }
  if (tail.length) strata.set('long-tail', tail);
  // Round-robin across projects, each project's sites in seeded order.
  const draw = (rows, cap) => {
    const per = new Map();
    for (const r of shuffle(rows)) { if (!per.has(r.project)) per.set(r.project, []); per.get(r.project).push(r); }
    const order = shuffle([...per.keys()].sort()); const out = [];
    for (let i = 0; out.length < cap; i++) { let any = false; for (const p of order) { const r = per.get(p)[i]; if (r) { any = true; if (out.length < cap) out.push(r); } } if (!any) break; }
    return out;
  };
  const sample = [];
  for (const k of [...strata.keys()].sort()) {
    draw(strata.get(k), k === 'long-tail' ? TAIL : CAP).forEach((r, i) => sample.push({ index: 0, rule: ruleOf(r), stratum: k, half: i % 2 === 0 ? 'tuning' : 'verification', project: r.project, file: r.file, line: r.line, id: r.id, vuln: r.vuln, cwe: r.cwe, severity: r.severity, parser: r.parser, family: r.family, description: r.description }));
  }
  sample.forEach((s, i) => { s.index = i; });
  const out = { set, seed: SEED, cap: CAP, min: MIN, tail: TAIL, population: all.length, rules: Object.fromEntries([...byRule].map(([k, v]) => [k, { findings: v.length, projects: new Set(v.map((r) => r.project)).size }])), strata: Object.fromEntries([...strata].map(([k, v]) => [k, v.length])), sample };
  fs.writeFileSync(path.join(HERE, `sample-rules-${set}.json`), JSON.stringify(out, null, 1) + '\n');
  console.log(`${set}: seed ${SEED}: population ${all.length}, ${byRule.size} rules, ${strata.size} strata, sample ${sample.length} (tuning ${sample.filter((s) => s.half === 'tuning').length}, verification ${sample.filter((s) => s.half === 'verification').length})`);
}
