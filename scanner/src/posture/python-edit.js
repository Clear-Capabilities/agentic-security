// Python repairs as syntax-tree edits.
//
// The Python repairs used to be line rewrites: a regular expression found `hashlib.md5(` or `verify=False` and the text was replaced.
// That misses every aliased import (`from subprocess import run as launch`, `import hashlib as h`), cannot tell a keyword argument from
// an attribute assignment (`self.verify = False` read as the TLS setting), and has no way to turn a shell string into an argument list.
//
// Here the standard-library parser (python-edit.helper.py, no third-party package) supplies the facts: the module's import bindings with
// shadowing by the enclosing function, every call covering the finding's line with its resolved qualified name, and exact spans for the
// callee, each argument and each keyword. A repair replaces those spans and nothing else, so the rest of the file keeps its formatting
// byte for byte. Every patch is then checked by the same helper: it must parse under the PROJECT's Python version (requires-python,
// .python-version or python_requires; the scanner's own interpreter only when the project states none, and the plan says which), every
// statement outside the edited lines must be unchanged, and the call on the patched line must have the intended form.
//
// When python3 is not available the repairs here are needs-review with that reason, never a silent fall back to the text rewrite.
import * as cp from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { probePythonAvailable } from '../ir/parser-py-cst.js';
import { sourceAssetPath } from '../shared/source-asset.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const HELPER = sourceAssetPath(HERE, 'posture/python-edit.helper.py');
const TIMEOUT_MS = Number(process.env.AGENTIC_SECURITY_PY_EDIT_TIMEOUT_MS || 20000);

function runHelper(req) {
  const cap = probePythonAvailable();
  if (!cap.ok) return { ok: false, unavailable: true, error: `python3 is not available (${cap.reason})` };
  // planDeterministicFix is a synchronous API (synthesize_fix, the fix benches); the helper call is bounded by TIMEOUT_MS.
  if (!fs.existsSync(HELPER)) return { ok: false, unavailable: true, error: 'the syntax-tree helper is missing from this install' }; // agentic-security-ignore: dos-sync-io
  let r;
  try {
    r = cp.spawnSync(cap.python, ['-I', HELPER], { input: JSON.stringify(req), encoding: 'utf8', timeout: TIMEOUT_MS, maxBuffer: 32 * 1024 * 1024 });
  } catch (e) { return { ok: false, unavailable: true, error: `the syntax-tree helper did not start: ${e.message}` }; }
  if (r.status !== 0 || !r.stdout) return { ok: false, unavailable: true, error: r.error && r.error.code === 'ETIMEDOUT' ? 'the syntax-tree helper timed out' : `the syntax-tree helper failed (exit ${r.status})` };
  try { return JSON.parse(r.stdout); } catch { return { ok: false, unavailable: true, error: 'the syntax-tree helper answered with something that is not JSON' }; }
}

export function pythonFacts(source, line) { return runHelper({ mode: 'facts', source, line }); }

/** The project's Python version from its own files, or null. `[major, minor]` of the LOWEST version it supports. */
export function projectPythonTarget(root) {
  if (!root) return null;
  const read = (rel) => { try { return fs.readFileSync(path.join(root, rel), 'utf8'); } catch { return null; } };
  const lowest = (spec) => {
    if (!spec) return null;
    const m = /(?:>=|~=|==|\^)\s*(\d+)\.(\d+)/.exec(spec) || /^\s*(\d+)\.(\d+)/.exec(spec);
    return m ? [Number(m[1]), Number(m[2])] : null;
  };
  const pyproject = read('pyproject.toml');
  if (pyproject) {
    const m = /^\s*requires-python\s*=\s*["']([^"']+)["']/m.exec(pyproject) || /^\s*python\s*=\s*["']([^"']+)["']/m.exec(pyproject);
    const v = m && lowest(m[1]);
    if (v) return { version: v, from: 'pyproject.toml' };
  }
  const pv = read('.python-version');
  if (pv) { const v = lowest(pv.trim().split('\n')[0]); if (v) return { version: v, from: '.python-version' }; }
  for (const rel of ['setup.cfg', 'setup.py']) {
    const t = read(rel);
    const m = t && /python_requires\s*=\s*["']?([^"'\n,]+)/.exec(t);
    const v = m && lowest(m[1]);
    if (v) return { version: v, from: rel };
  }
  return null;
}

/** Check a patched file: parses under the target grammar, nothing outside the edited lines changed. */
export function checkPythonPatch(before, after, { linesBefore, linesAfter, target }) {
  const r = runHelper({ mode: 'check', before, after, linesBefore, linesAfter, target: target ? target.version : null });
  if (!r.ok) return { ok: false, reason: r.error };
  if (r.missing.length || r.added.length) return { ok: false, reason: `statements outside the edited lines changed (${r.missing.length} removed, ${r.added.length} added)` };
  return { ok: true, grammar: r.grammar, grammarFrom: target && r.grammarFromProject ? target.from : 'the scanner\'s own Python (the project states no version)' };
}

const lineOfOffset = (s, off) => s.slice(0, off).split('\n').length;
const apply = (s, edits) => edits.slice().sort((a, b) => b.at[0] - a.at[0]).reduce((acc, e) => acc.slice(0, e.at[0]) + e.text + acc.slice(e.at[1]), s);

/** Pick the call the finding names: one starting on the line, else the innermost covering it. */
function callAt(facts, line, accept) {
  const all = facts.calls.filter(accept);
  const starting = all.filter((c) => c.line === line);
  const pool = starting.length ? starting : all.slice().sort((a, b) => (a.span[1] - a.span[0]) - (b.span[1] - b.span[0])).slice(0, 1);
  return { picked: pool.length === 1 ? pool[0] : null, count: starting.length || all.length };
}

// ── Shell command to argument list ────────────────────────────────────────────────────────────────────────────────────────────────
// `subprocess.run("ls " + name, shell=True)` becomes `subprocess.run(["ls", name])`; `os.system(f"ls {name}")` as a statement becomes
// `subprocess.call(["ls", str(name)])`. Only when the command is literal text plus values, the literal text uses no shell feature
// (quoting, expansion, redirection, pipes, globbing, an environment assignment), and the program itself is literal: the shell then
// did nothing but split words, and the argument list keeps each value as ONE argument.
const SHELL_SYNTAX = /[|&;<>()$`\\"'*?[\]#~{}!\n\r]/;
const SUBPROCESS_CALLS = new Set(['subprocess.run', 'subprocess.call', 'subprocess.check_call', 'subprocess.check_output', 'subprocess.Popen']);

function words(pieces, src) {
  const out = [];
  let cur = [];
  const flush = () => { if (cur.length) out.push(cur); cur = []; };
  for (const p of pieces) {
    if (p.lit !== undefined) {
      if (SHELL_SYNTAX.test(p.lit)) return { error: `the command text uses shell syntax (${JSON.stringify(p.lit.match(SHELL_SYNTAX)[0])}); the shell does more here than split words` };
      for (const ch of p.lit) {
        if (ch === ' ' || ch === '\t') flush();
        else if (cur.length && typeof cur[cur.length - 1] === 'string') cur[cur.length - 1] += ch;
        else cur.push(ch);
      }
    } else cur.push({ text: src.slice(p.expr[0], p.expr[1]), fmt: p.fmt });
  }
  flush();
  return { words: out };
}

function pyStr(s) { return '"' + s + '"'; } // the text passed SHELL_SYNTAX: no quote, backslash or newline to escape

function wordCode(w) {
  if (w.length === 1 && typeof w[0] === 'string') return { code: pyStr(w[0]) };
  if (w.length === 1) return { code: w[0].fmt ? `str(${w[0].text})` : w[0].text, value: true };
  const exprs = w.filter((p) => typeof p !== 'string').map((p) => p.text);
  const q = exprs.some((t) => t.includes('"')) ? (exprs.some((t) => t.includes("'")) ? null : "'") : '"';
  if (!q) return { error: 'a value glued to literal text uses both quote characters' };
  return { code: 'f' + q + w.map((p) => (typeof p === 'string' ? p.replace(/\{/g, '{{').replace(/\}/g, '}}') : `{${p.text}}`)).join('') + q, value: true };
}

export function planPythonShellFix(finding, content, opts = {}) {
  const id = 'shell-to-argv-python';
  const review = (missing) => ({ disposition: 'needs-review', ruleId: id, edit: 'syntax-tree', missingFacts: [missing] });
  if (!Number.isInteger(finding.line)) return review('the line of the shell call');
  const facts = pythonFacts(content, finding.line);
  if (!facts.ok) return review(facts.unavailable ? `${facts.error}; Python repairs are syntax-tree edits and are not made without the parser` : facts.error);
  const isShellCall = (c) => c.qname === 'os.system' || (SUBPROCESS_CALLS.has(c.qname) && c.keywords.some((k) => k.name === 'shell'));
  const { picked: call, count } = callAt(facts, finding.line, isShellCall);
  if (!call) {
    const unresolved = facts.calls.find((c) => c.unresolved && /(?:^|\.)(?:system|run|call|check_call|check_output|Popen)$/.test(c.dotted || ''));
    if (count > 1) return review(`which of ${count} shell calls on line ${finding.line} the finding names`);
    if (unresolved) return review(`what \`${unresolved.dotted}\` refers to (its name is ${unresolved.unresolved} in this scope)`);
    return { disposition: 'not-applicable', ruleId: id, reason: `no os.system or subprocess call with shell= on line ${finding.line}` };
  }
  const isSystem = call.qname === 'os.system';
  if (!isSystem) {
    const shell = call.keywords.find((k) => k.name === 'shell');
    if (shell.const === false) return { disposition: 'not-applicable', ruleId: id, reason: 'the call already runs without a shell' };
    if (shell.const !== true) return review('whether shell= is true here (it is not a literal)');
    if (call.keywords.some((k) => k.name === 'executable' || k.name === 'args' || k.name === null)) return review('the call names its program or arguments through a keyword (executable=, args= or **kwargs)');
  } else if (call.resultUsed) {
    return review('the code reads os.system\'s return value (a wait status); subprocess.call returns the exit code, so the caller needs a reviewed change');
  }
  if (!call.args.length || call.args[0].starred) return review('the command argument');
  if (call.args.length > 1 && isSystem) return review('os.system with more than one argument');
  const cmd = call.args[0];
  // A list with shell=True runs only its first element as a shell script (POSIX), with the rest as the shell's own arguments:
  // the intended argument list is already written, the keyword is the defect.
  const listOnly = !isSystem && cmd.isList;
  if (!listOnly && !cmd.pieces) return review(cmd.name ? `how the command in \`${cmd.name}\` is built (it is assembled before this call; repair it where it is built)` : 'the command is not literal text plus values');
  let w = null, codes = [], argv = null;
  if (!listOnly) {
    w = words(cmd.pieces, content);
    if (w.error) return review(w.error);
    if (!w.words.length) return { disposition: 'not-applicable', ruleId: id, reason: 'the command is empty' };
    if (w.words[0].some((p) => typeof p !== 'string')) return review('the program to run comes from a value; an argument list would still let that value choose the program');
    if (w.words[0].some((p) => typeof p === 'string' && p.includes('='))) return review('the command starts with an environment assignment, which only a shell understands');
    codes = w.words.map(wordCode);
    const bad = codes.find((c) => c.error);
    if (bad) return review(bad.error);
    argv = '[' + codes.map((c) => c.code).join(', ') + ']';
  }
  const edits = [];
  let importLine = null;
  if (isSystem) {
    const local = Object.entries(facts.bindings).find(([name, q]) => q === 'subprocess' && !facts.shadowed.includes(name));
    let mod = local && local[0];
    if (!mod) {
      if ('subprocess' in facts.bindings || facts.shadowed.includes('subprocess')) return review('`subprocess` is bound to something else in this file');
      mod = 'subprocess';
      const lines = content.split('\n');
      let after = facts.importInsertAfterLine;
      if (after === 0) while (after < lines.length && /^\s*(?:#.*)?$/.test(lines[after])) after++;
      const at = lines.slice(0, after).reduce((n, l) => n + l.length + 1, 0);
      edits.push({ at: [at, at], text: 'import subprocess\n' });
      importLine = after + 1;
    }
    edits.push({ at: call.span, text: `${mod}.call(${argv})` });
  } else {
    if (!listOnly) edits.push({ at: cmd.span, text: argv });
    const shell = call.keywords.find((k) => k.name === 'shell');
    const elems = [...call.args.map((a) => a.span), ...call.keywords.map((k) => k.span)].sort((a, b) => a[0] - b[0]);
    const i = elems.findIndex((s) => s[0] === shell.span[0]);
    // Remove the keyword with the separator before it; when it is the first element, with the separator after it.
    edits.push(i > 0 ? { at: [elems[i - 1][1], shell.span[1]], text: '' } : { at: [shell.span[0], elems[1] ? elems[1][0] : shell.span[1]], text: '' });
  }
  const patched = apply(content, edits);
  const target = projectPythonTarget(opts.root);
  const delta = importLine ? 1 : 0;
  const callLines = []; for (let l = call.line; l <= call.endLine; l++) callLines.push(l);
  const chk = checkPythonPatch(content, patched, { linesBefore: callLines, linesAfter: [...callLines.map((l) => l + delta), ...(importLine ? [importLine] : [])], target });
  if (!chk.ok) return review(`the edited file did not pass the syntax-tree check: ${chk.reason}`);
  const after = pythonFacts(patched, call.line + delta);
  const again = after.ok && after.calls.find((c) => c.line === call.line + delta && (isSystem ? c.qname === 'subprocess.call' : c.qname === call.qname));
  if (!again || again.keywords.some((k) => k.name === 'shell') || !/^[[(]/.test(patched.slice(again.args[0].span[0], again.args[0].span[1]))) return review('the patched call did not come out as an argument list without a shell');
  const valueWords = codes.filter((c) => c.value).length;
  const notes = listOnly
    ? ['the argument list was already written; with shell=True only its first element ran, as a shell script, so the keyword is removed and the list runs as written']
    : [
      'each value is now one argument: a value containing spaces is no longer split into several, and an empty value is passed as an empty argument instead of disappearing',
      `the program is \`${w.words[0].join('')}\`, as before; a value that begins with "-" can still be read as an option by it, so where the program accepts "--", put it before the first value`,
    ];
  if (isSystem) notes.push('os.system ran the command through the shell and returned a wait status; the statement ignores the result, and subprocess.call runs the program directly');
  return {
    disposition: 'proposed', ruleId: id, edit: 'syntax-tree', purpose: 'command-execution', patch: { [finding.file]: patched },
    scope: { line: call.line, otherOccurrencesLeftAlone: 0 }, requiredObligations: ['rescan-original-absent', 'project-tests'],
    grammar: { version: chk.grammar, from: chk.grammarFrom }, notes, values: valueWords,
  };
}

// ── TLS verification on ───────────────────────────────────────────────────────────────────────────────────────────────────────────
// The keyword argument `verify=False` of the call on the finding's line, and only a keyword argument: `self.verify = False` is an
// attribute, not the setting the finding names.
export function planPythonTlsFix(finding, content, opts = {}) {
  const id = 'tls-verify-on';
  const review = (m) => ({ disposition: 'needs-review', ruleId: id, edit: 'syntax-tree', missingFacts: [m] });
  // With no line, every line that could hold the setting is read on the tree, and exactly one real keyword argument must exist.
  const candidates = Number.isInteger(finding.line) ? [finding.line]
    : [...new Set([...content.matchAll(/\bverify\s*=\s*False\b/g)].map((m) => lineOfOffset(content, m.index)))];
  const seen = new Set();
  const hits = [];
  for (const line of candidates) {
    const facts = pythonFacts(content, line);
    if (!facts.ok) return review(facts.unavailable ? `${facts.error}; Python repairs are syntax-tree edits and are not made without the parser` : facts.error);
    for (const c of facts.calls) for (const k of c.keywords) {
      if (k.name === 'verify' && k.isConst && k.const === false && !seen.has(k.valueSpan[0])) { seen.add(k.valueSpan[0]); hits.push({ c, k }); }
    }
  }
  if (!hits.length) return { disposition: 'not-applicable', ruleId: id, reason: 'no call passes verify=False as a keyword argument' };
  if (hits.length > 1) return review(`which of ${hits.length} verify=False arguments ${Number.isInteger(finding.line) ? `on line ${finding.line}` : 'in the file'} the finding names`);
  const { c, k } = hits[0];
  const patched = apply(content, [{ at: k.valueSpan, text: 'True' }]);
  const lines = []; for (let l = c.line; l <= c.endLine; l++) lines.push(l);
  const chk = checkPythonPatch(content, patched, { linesBefore: lines, linesAfter: lines, target: projectPythonTarget(opts.root) });
  if (!chk.ok) return review(`the edited file did not pass the syntax-tree check: ${chk.reason}`);
  const near = content.split('\n').slice(Math.max(0, c.line - 6), c.endLine + 5).join('\n');
  const declaresCa = /\bcafile\b|\bcapath\b|REQUESTS_CA_BUNDLE|SSL_CERT_FILE|\bcert\s*=/.test(near);
  return {
    disposition: 'proposed', ruleId: id, edit: 'syntax-tree', purpose: 'transport-authentication', patch: { [finding.file]: patched },
    scope: { line: lineOfOffset(content, k.valueSpan[0]), otherOccurrencesLeftAlone: 0 }, requiredObligations: ['tls-trusted-endpoint-accepted', 'tls-untrusted-endpoint-rejected', 'rescan-original-absent'],
    grammar: { version: chk.grammar, from: chk.grammarFrom },
    compatibility: declaresCa ? 'the declared CA next to the setting is preserved' : 'no private CA is declared next to the setting: an endpoint that relied on an unverified private certificate needs its CA declared (verify=<bundle>), or the handshake obligation fails',
  };
}

// ── Weak hash to SHA-256 at one call ─────────────────────────────────────────────────────────────────────────────────────────────
// Finds `hashlib.md5(...)`, `h.sha1(...)` with `import hashlib as h`, `md5(...)` with `from hashlib import md5`, and
// `hashlib.new("md5", ...)`. Returns the located call (for the purpose classifier) and, when asked, the patch.
const WEAK = new Set(['hashlib.md5', 'hashlib.sha1']);
export function locatePythonWeakHash(content, line) {
  if (!Number.isInteger(line)) return { error: 'no line to choose a weak hash call' };
  const facts = pythonFacts(content, line);
  if (!facts.ok) return { error: facts.error, unavailable: !!facts.unavailable };
  const isWeak = (c) => WEAK.has(c.qname) || (c.qname === 'hashlib.new' && c.args[0] && /^(?:md5|sha1)$/i.test(String(c.args[0].const || '')));
  const { picked, count } = callAt(facts, line, isWeak);
  if (!picked) return count > 1 ? { error: `${count} weak hash calls on line ${line}`, ambiguous: true } : { error: `no weak hash call on line ${line}`, ambiguous: false };
  return { call: picked, facts };
}

export function pythonSha256Patch(content, loc, opts = {}) {
  const { call, facts } = loc;
  let edit;
  if (call.qname === 'hashlib.new') edit = { at: call.args[0].span, text: '"sha256"' };
  else if (call.attrSpan) edit = { at: call.attrSpan, text: 'sha256' };
  else {
    const mod = Object.entries(facts.bindings).find(([name, q]) => q === 'hashlib' && !facts.shadowed.includes(name));
    if (!mod) return { error: 'the hash is imported by name (from hashlib import ...) and the file has no hashlib module binding to call sha256 through' };
    edit = { at: call.funcSpan, text: `${mod[0]}.sha256` };
  }
  const patched = apply(content, [edit]);
  const lines = []; for (let l = call.line; l <= call.endLine; l++) lines.push(l);
  const chk = checkPythonPatch(content, patched, { linesBefore: lines, linesAfter: lines, target: projectPythonTarget(opts.root) });
  if (!chk.ok) return { error: `the edited file did not pass the syntax-tree check: ${chk.reason}` };
  return { patch: patched, grammar: { version: chk.grammar, from: chk.grammarFrom } };
}
