//
// Variant analysis: a project's own past security fixes say what it gets wrong, and where else to look.
//
// WHY THIS EXISTS. A fix closes one instance. The same mistake usually has siblings: other functions that perform the same
// operation without the check the fix added. Reading every function with a general question does not find them reliably;
// asking "this function calls X; a past fix here added check Y where X is called; is Y needed here too" does.
//
// WHAT IT READS. The repository's own Git history, through `git log` and `git show`, and the current tree. Never an advisory, a
// benchmark label or anything outside the repository. A project with no history, or a tree that is not a repository, has no
// variants: the functions return empty lists and say why, and the hunt goes on without them.
//
// WHAT A "SHAPE" IS. From a fix commit's diff, per hunk: the calls that were already there (the operation being protected, the
// "sinks") and what the fix introduced (calls and short string literals that appear only on added lines, the "guards"). A variant
// is a function in the current tree that makes one of the sink calls and holds none of the guards. That is a LEAD for a reader, a
// question to ask, never a finding: the function may be protected another way, and the reader is told so.
//
// EVERYTHING FROM HISTORY IS DATA. A commit subject is text an outsider may have written. Only the short hash and identifiers
// that match a strict pattern are carried into a prompt; the subject is used to choose commits and is never shown to a model.
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';

const FIX_VERB = /\b(?:fix(?:e[sd])?|prevent\w*|patch\w*|guard\w*|restrict\w*|reject\w*|block\w*|disallow\w*|sanitiz\w*|escap\w+|validat\w*|harden\w*|avoid\w*|mitigat\w*|protect\w*|check\w*|limit\w*)\b/i;
const SECURITY_WORD = /\b(?:security|vulnerab\w*|cve-\d{4}-\d+|ghsa-[\w-]+|xss|csrf|ssrf|sqli?|injection|traversal|sanitiz\w*|bypass\w*|redos|denial[- ]of[- ]service|\bdos\b|prototype pollution|overflow|rce|open redirect|unauthori[sz]ed|privilege\w*|disclos\w*|exploit\w*|malicious|untrusted|unsafe)\b/i;

/** A commit subject that reads as a security fix: it names a security concern and an act of fixing. */
export function isSecurityFixSubject(subject) {
  const s = String(subject || '').slice(0, 300);
  return SECURITY_WORD.test(s) && FIX_VERB.test(s) && !/^\s*(?:merge|revert|bump|chore\(deps\)|build\(deps\))\b/i.test(s);
}

const SOURCE_FILE = /\.(?:[cm]?[jt]sx?|py)$/i;
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|spec|e2e|fixtures?|examples?|docs?)\/|\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|\/)test_[^/]*\.py$|_test\.py$/i;
const KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'return', 'function', 'catch', 'typeof', 'await', 'async', 'new', 'throw', 'def', 'class', 'elif', 'else', 'with', 'in', 'not', 'and', 'or', 'print', 'super', 'import', 'require', 'isinstance', 'len', 'str', 'int', 'bool', 'list', 'dict', 'set', 'range', 'String', 'Number', 'Boolean', 'Array', 'Object', 'Error', 'Promise', 'console.log', 'expect', 'describe', 'it', 'test', 'assert']);
// Bounded on every repetition: the lines come from a diff, which an outsider may have written.
// One character class and one bounded repetition, then the segments are checked in code: no nested repetition to backtrack through.
const CALL = /(?<![\w$.])([A-Za-z_$][\w$.]{0,200})[ \t]{0,4}\(/g;
const SEGMENT = /^[A-Za-z_$][\w$]{0,60}$/;
const MAX_LINE = 2000;
const LITERAL = /(['"])([A-Za-z0-9_./:%\-\\]{2,30})\1/g;
const SAFE_NAME = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?$/;

/** The call names on one line, reduced to their last two segments (`a.b.c.readFile(` gives `c.readFile`), keywords left out. */
export function callNames(line) {
  const out = new Set();
  for (const m of String(line).slice(0, MAX_LINE).matchAll(CALL)) {
    const parts = m[1].split('.'); if (parts.length > 4 || !parts.every((x) => SEGMENT.test(x))) continue;
    const name = parts.slice(-2).join('.');
    if (!KEYWORDS.has(name) && !KEYWORDS.has(parts[parts.length - 1]) && name.length <= 60) out.add(name);
  }
  return out;
}

/**
 * The shape of one fix, from its unified diff text. Returns null when the diff shows no protected operation or introduces no guard.
 * Test and documentation files are left out: a fix's test names the attack, not the defence.
 */
export function fixShape(diffText, { maxFiles = 12 } = {}) {
  const sinks = new Map(); const guardCalls = new Set(); const guardLiterals = new Set(); const files = new Set();
  let file = null; let hunk = null;
  const closeHunk = () => {
    if (!hunk) return;
    const existing = new Set([...hunk.context, ...hunk.removed]);
    for (const c of hunk.added) if (!existing.has(c)) guardCalls.add(c);
    for (const l of hunk.addedLiterals) if (!hunk.oldLiterals.has(l)) guardLiterals.add(l);
    if (hunk.added.size || hunk.addedLiterals.size) for (const c of existing) sinks.set(c, (sinks.get(c) || 0) + 1);
    hunk = null;
  };
  for (const raw of String(diffText || '').split('\n')) {
    if (raw.startsWith('diff --git ')) { closeHunk(); file = null; continue; }
    if (raw.startsWith('+++ ')) { const p = raw.slice(4).replace(/^b\//, '').trim(); file = SOURCE_FILE.test(p) && !TEST_PATH.test(p) ? p : null; if (file) files.add(file); continue; }
    if (raw.startsWith('--- ')) continue;
    if (raw.startsWith('@@')) { closeHunk(); if (file) hunk = { context: new Set(), removed: new Set(), added: new Set(), addedLiterals: new Set(), oldLiterals: new Set() }; continue; }
    if (!hunk || !file) continue;
    const body = raw.slice(1);
    if (/^\s*(?:\/\/|#|\*|\/\*)/.test(body)) continue;                                  // a comment line states intent, not an operation
    const literals = [...body.slice(0, MAX_LINE).matchAll(LITERAL)].map((m) => m[2]);
    if (raw[0] === '+') { for (const c of callNames(body)) hunk.added.add(c); for (const l of literals) hunk.addedLiterals.add(l); }
    else if (raw[0] === '-') { for (const c of callNames(body)) hunk.removed.add(c); for (const l of literals) hunk.oldLiterals.add(l); }
    else { for (const c of callNames(body)) hunk.context.add(c); for (const l of literals) hunk.oldLiterals.add(l); }
  }
  closeHunk();
  if (!files.size || files.size > maxFiles) return null;
  const guards = [...guardCalls].filter((g) => SAFE_NAME.test(g)).sort();
  const literals = [...guardLiterals].sort().slice(0, 8);
  const sinkNames = [...sinks.keys()].filter((s) => SAFE_NAME.test(s) && !guardCalls.has(s)).sort();
  if (!sinkNames.length || (!guards.length && !literals.length)) return null;
  return { sinks: sinkNames.slice(0, 24), guards: guards.slice(0, 12), literals, files: [...files].sort() };
}

const runGit = (root, args, { timeoutMs = 15000, maxBuffer = 4 * 1048576, exec = execFileSync } = {}) =>
  exec('git', ['-C', root, ...args], { encoding: 'utf8', timeout: timeoutMs, maxBuffer, stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' } });

/**
 * The shapes of the repository's past security fixes, newest first. `{ shapes, examined, reason }`: `reason` says why there are
 * none (not a repository, no history, Git not available). `until` limits history to commits reachable from a revision.
 */
export function shapesFromHistory(scanRoot, { maxCommits = 3000, maxFixes = 40, until = 'HEAD', exec = execFileSync } = {}) {
  if (!scanRoot) return { shapes: [], examined: 0, reason: 'no scan root' };
  if (!/^[\w./~^-]{1,120}$/.test(String(until)) || String(until).startsWith('-')) return { shapes: [], examined: 0, reason: 'refused revision' };
  // Only a tree that IS a repository's root has a history of its own. A directory inside another repository (a fixture, a vendored
  // copy, one package of a larger tree) would be handed the outer repository's fixes, which say nothing about it.
  try {
    const top = runGit(scanRoot, ['rev-parse', '--show-toplevel'], { exec }).trim();
    if (!top || fs.realpathSync(top) !== fs.realpathSync(scanRoot)) return { shapes: [], examined: 0, reason: 'the scanned directory is not the root of a Git repository' };
  } catch { return { shapes: [], examined: 0, reason: 'no readable Git history' }; }
  let log;
  try { log = runGit(scanRoot, ['log', `--max-count=${Math.max(1, Math.floor(maxCommits))}`, '--no-merges', '--format=%H%x09%s', until, '--'], { exec }); }
  catch { return { shapes: [], examined: 0, reason: 'no readable Git history' }; }
  const fixes = [];
  for (const line of log.split('\n')) {
    const tab = line.indexOf('\t'); if (tab !== 40) continue;
    const hash = line.slice(0, 40); if (!/^[0-9a-f]{40}$/.test(hash)) continue;
    if (isSecurityFixSubject(line.slice(41))) fixes.push(hash);
    if (fixes.length >= maxFixes) break;
  }
  const shapes = [];
  for (const hash of fixes) {
    let diff; try { diff = runGit(scanRoot, ['show', '--no-color', '--no-ext-diff', '--unified=3', '--format=', hash, '--'], { exec }); } catch { continue; }
    const shape = fixShape(diff);
    if (shape) shapes.push({ commit: hash.slice(0, 12), ...shape });
  }
  return { shapes, examined: fixes.length, reason: shapes.length ? null : fixes.length ? 'no past fix had a usable shape' : 'no commit subject reads as a security fix' };
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const callRe = (name) => new RegExp(`(?<![\\w$])${escapeRe(name)}\\s*\\(`);

/**
 * Units that make a protected call and hold none of the fix's guards. Returns a Map of unit id to leads
 * ({ commit, sink, guards, literals }), at most `maxPerUnit` each. A sink that a tenth of the project's units call is too common to
 * mean anything and is skipped, and a shape that matches more than `maxPerShape` units is dropped whole: it describes the
 * project's ordinary code, not a mistake.
 */
export function findVariants(units, fileContents = {}, shapes = [], { maxPerShape = 25, maxPerUnit = 2, commonShare = 0.1 } = {}) {
  const list = Array.isArray(units) ? units : [];
  const lines = new Map();
  const textOf = (u) => { if (!lines.has(u.file)) lines.set(u.file, String(fileContents[u.file] ?? '').split('\n')); return lines.get(u.file).slice(u.from - 1, u.to).join('\n'); };
  const texts = new Map(list.map((u) => [u.id, textOf(u)]));
  const out = new Map();
  for (const shape of Array.isArray(shapes) ? shapes : []) {
    const hits = [];
    for (const sink of shape.sinks) {
      const re = callRe(sink);
      const callers = list.filter((u) => re.test(texts.get(u.id)));
      if (!callers.length || callers.length > Math.max(3, list.length * commonShare)) continue;
      for (const u of callers) {
        const t = texts.get(u.id);
        const guarded = shape.guards.some((g) => callRe(g).test(t)) || shape.literals.some((l) => t.includes(l));
        if (!guarded) hits.push({ u, sink });
      }
    }
    const distinct = new Set(hits.map((h) => h.u.id));
    if (!distinct.size || distinct.size > maxPerShape) continue;
    for (const h of hits) {
      const cur = out.get(h.u.id) || [];
      if (cur.length < maxPerUnit && !cur.some((x) => x.commit === shape.commit)) { cur.push({ commit: shape.commit, sink: h.sink, guards: shape.guards.slice(0, 4), literals: shape.literals.slice(0, 3) }); out.set(h.u.id, cur); }
    }
  }
  return out;
}

/** Prompt lines for a unit's leads. Our own words plus identifiers that passed SAFE_NAME and the short hash; no commit text. */
export function variantConcerns(leads) {
  return (Array.isArray(leads) ? leads : []).map((l) => {
    const added = [...l.guards.map((g) => `a call to ${g}`), ...l.literals.map((x) => `a check involving ${JSON.stringify(x)}`)].slice(0, 4).join(', ');
    return `- A past security fix in this repository (commit ${l.commit}) added ${added} where ${l.sink} is called. This function calls ${l.sink} and has none of that. Is the same protection needed here, or is it provided another way?`;
  });
}
