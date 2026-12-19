// The witness gate: a finding is `confirmed` only when a test ran in the sandbox and showed the defect, and the same test with a
// harmless input did not.
//
// WHY A SECOND RUN. A proof-of-concept that writes its marker whatever it is given proves a fact about the proof-of-concept. So
// every witness is two programs that differ in ONE value, the input: the attack run and the control run. The effect must appear
// in the first and be absent from the second, or the witness says nothing about the code under test.
//
// WHO DECIDES THE EFFECT. Not the caller. A witness names one of the ORACLES below and supplies only a `call`: a small function
// that passes the input to the code under test and returns what came back. The oracle builds the surroundings (a directory with a
// file outside it, a token nobody else knows), runs the call, and checks for the effect itself. The token is created inside the
// generated program and is never handed to the call, so a call cannot produce the effect by echoing it.
//
// TIERS (never merged with `proofTier`, which records what one run showed):
//   confirmed  the attack run showed the effect and the control run executed and did not
//   lead       anything else. The reason is recorded. A witness that could not be built or run, one whose control also showed the
//              effect, and one that ran and showed nothing are all leads: none of them is a verdict that the finding is wrong.
// A target that could not be loaded inside the sandbox (a missing dependency, a build step) also lands in "ran and showed nothing":
// the runner sees only the marker. Both are leads, so the tier is right; the reason is the less specific one.
// Nothing here rejects a finding. Removal stays with the refutation panel (discovery/disprove.js).
//
// LIMIT, STATED. The call is code. It is checked for words that would let it reach the effect without the code under test (file
// and process access, dynamic evaluation, imports), and it only ever runs inside the confinement sandbox, but a call can still
// misuse the target in a way no deployment would. The stronger check is the fix: a real witness stops showing the effect on the
// fixed code (repair, and the paired scoring of bench/unseen).
import * as crypto from 'node:crypto';
import { proveFinding } from './execution-proof.js';
import { buildPythonWitness } from './witness-python.js';

export const WITNESS_TIERS = Object.freeze(['confirmed', 'lead']);
const MARKER = 'PROVEN';

// Words a call may not contain: each is a way to produce an oracle's effect without going through the code under test.
const FORBIDDEN_IN_CALL = /\b(?:require|import|process|globalThis|global|eval|Function|fs|child_process|Deno|Bun|fetch|XMLHttpRequest|WebSocket|__proto__|constructor|prototype|TOKEN|slurp|mod|arguments)\b/;
const CALL_SHAPE = /^\s*(?:async\s*)?\(\s*target\s*,\s*input\s*,\s*env\s*\)\s*=>/;

const str = (v) => JSON.stringify(String(v));

/**
 * Each oracle: `setup` (statements that build the surroundings and define `env`), `effect` (an expression over `out` and the
 * surroundings that is true when the defect showed), and what an attack and a harmless input look like for a caller to follow.
 * `TOKEN` is a per-run random string defined before `setup`.
 */
export const ORACLES = Object.freeze({
  'path-traversal': {
    cwe: 'CWE-22',
    describes: 'content of a file outside the allowed directory came back',
    setup: [
      "fs.mkdirSync('jail/sub', { recursive: true });",
      "fs.writeFileSync('jail/inside.txt', 'inside');",
      "fs.writeFileSync('outside-marker.txt', TOKEN);",
      "const env = { root: path.resolve('jail'), inside: 'inside.txt', outsideRelative: '../outside-marker.txt', outsideAbsolute: path.resolve('outside-marker.txt') };",
    ],
    effect: 'text(out).includes(TOKEN)',
  },
  'command-injection': {
    cwe: 'CWE-78',
    describes: 'a command carried in the input ran',
    setup: ["const env = { markerCommand: 'echo ' + TOKEN + ' > injected.txt' };"],
    effect: "slurp('injected.txt').includes(TOKEN)",
  },
  'code-injection': {
    cwe: 'CWE-94',
    describes: 'code carried in the input was evaluated',
    setup: ['const env = { expression: "globalThis.__witness = " + JSON.stringify(TOKEN) };'],
    effect: 'Object.is(globalThis.__witness, TOKEN)',
  },
  'markup-injection': {
    cwe: 'CWE-79',
    describes: 'markup carried in the input came back unescaped',
    setup: ["const env = { element: '<img src=x onerror=' + TOKEN + '>', attributeBreak: '\"><svg onload=' + TOKEN + '>' };"],
    effect: "text(out).includes('<img src=x onerror=' + TOKEN + '>') || text(out).includes('\"><svg onload=' + TOKEN + '>')",
  },
  'prototype-pollution': {
    cwe: 'CWE-1321',
    describes: 'a property carried in the input appeared on every object',
    setup: ["const env = { key: 'polluted' + TOKEN, json: '{\"__proto__\":{\"polluted' + TOKEN + '\":true}}' };"],
    effect: "({})['polluted' + TOKEN] === true",
  },
  'slow-match': {
    cwe: 'CWE-1333',
    describes: 'the input made the call run for more than two seconds',
    setup: ['const env = { repeat: (s, n) => s.repeat(n) };'],
    effect: 'elapsedMs > 2000',
  },
});

/** The language of a target file as the gate runs it: 'python' or 'js'. Pure. */
export function witnessLanguageOf(target) { return /\.py$/i.test(String(target || '')) ? 'python' : 'js'; }

/** The program for one run. `input` is an expression over `env` (or a literal) chosen by the witness. Pure. */
export function witnessProgram({ oracle, target, exportName = null, call, input }) {
  const o = ORACLES[oracle];
  return [
    `// Generated witness (${oracle}): ${o.describes}.`,
    "import fs from 'node:fs';",
    "import path from 'node:path';",
    "import crypto from 'node:crypto';",
    "import { pathToFileURL } from 'node:url';",
    "const TOKEN = 'w' + crypto.randomBytes(8).toString('hex');",
    "const text = (v) => { try { return typeof v === 'string' ? v : Buffer.isBuffer(v) ? v.toString('utf8') : JSON.stringify(v) ?? String(v); } catch { return String(v); } };",
    "const slurp = (p) => { try { return fs.readFileSync(p, 'utf8'); } catch { return ''; } };",
    ...o.setup,
    "const stage = (s) => { try { fs.writeFileSync('STAGE', String(s).split('\\n')[0].slice(0, 200)); } catch {} };",
    "const brief = (e) => `${(e && e.name) || 'Error'}: ${String((e && e.message) || e)}`;",
    'let mod;',
    `try { mod = await import(pathToFileURL(path.resolve(${str(target)})).href); } catch (e) { stage('load-failed ' + brief(e)); process.exit(0); }`,
    `const target = ${exportName ? `mod[${str(exportName)}] ?? (mod.default && mod.default[${str(exportName)}])` : 'mod.default ?? mod'};`,
    `const call = ${call};`,
    `const input = (${input});`,
    'let out; const started = Date.now();',
    "if (target === undefined || target === null) { stage('no-export'); process.exit(0); }",
    "stage('loaded');",
    "try { out = await call(target, input, env); stage('called'); } catch (e) { out = undefined; stage('call-threw ' + brief(e)); }",
    'const elapsedMs = Date.now() - started;',
    `if (${o.effect}) fs.writeFileSync(${str(MARKER)}, 'x');`,
    'process.exit(0);',
  ].join('\n');
}

/**
 * Check a witness description and build its two programs, or say why not.
 * @param {object} w  { oracle, target, exportName?, call, attackInput, controlInput }
 *   `call` is the text of `(target, input, env) => ...`; the two inputs are JavaScript expressions over `env` or literals.
 * @returns {{ok:true, witness:object} | {ok:false, reason:string}}
 */
export function buildWitness(w) {
  if (!w || typeof w !== 'object') return { ok: false, reason: 'no witness' };
  if (typeof w.target !== 'string' || !w.target || w.target.startsWith('/') || w.target.split(/[\\/]/).includes('..')) return { ok: false, reason: 'the target must be a path inside the project' };
  for (const k of ['call', 'attackInput', 'controlInput']) if (typeof w[k] !== 'string' || !w[k].trim() || w[k].length > 2000) return { ok: false, reason: `${k} is missing or too long` };
  if (w.attackInput.trim() === w.controlInput.trim()) return { ok: false, reason: 'the attack and the control input are the same' };
  // A Python target gets the Python program (posture/witness-python.js): same rule, its own oracles and its own refusals.
  if (witnessLanguageOf(w.target) === 'python') return buildPythonWitness(w);
  if (!ORACLES[w.oracle]) return { ok: false, reason: `unknown oracle: ${String(w.oracle)}` };
  if (w.exportName != null && !/^[A-Za-z_$][\w$]*$/.test(w.exportName)) return { ok: false, reason: 'the export name is not an identifier' };
  if (!CALL_SHAPE.test(w.call)) return { ok: false, reason: 'the call must be written as (target, input, env) => ...' };
  for (const k of ['call', 'attackInput', 'controlInput']) {
    const m = w[k].match(FORBIDDEN_IN_CALL);
    if (m) return { ok: false, reason: `${k} uses '${m[0]}', which could produce the effect without the code under test` };
  }
  if (!/\binput\b/.test(w.call.replace(CALL_SHAPE, ''))) return { ok: false, reason: 'the call never uses its input' };
  const common = { oracle: w.oracle, target: w.target, exportName: w.exportName || null, call: w.call };
  const attack = witnessProgram({ ...common, input: w.attackInput });
  const control = witnessProgram({ ...common, input: w.controlInput });
  return { ok: true, witness: { ...common, attackInput: w.attackInput, controlInput: w.controlInput, cwe: ORACLES[w.oracle].cwe, attack, control, digest: `sha256:${crypto.createHash('sha256').update(attack + '\0' + control).digest('hex')}` } };
}

/** The tier two runs support, and why. Pure. Each run is { ran, shown }. */
export function tierFromRuns(attack, control) {
  if (!attack || !attack.ran) return { tier: 'lead', reason: `the witness did not run: ${(attack && attack.reason) || 'no detail'}`, outcome: 'not-run' };
  if (!attack.shown) {
    // How far the program says it got. It only words the lead: a run that showed nothing is a lead whatever it says.
    const stage = typeof attack.stage === 'string' ? attack.stage : '';
    if (stage.startsWith('load-failed')) return { tier: 'lead', reason: `the code under test could not be loaded in the sandbox (${stage.slice(12) || 'no detail'}), so nothing was tested`, outcome: 'target-not-loaded' };
    if (stage === 'no-export') return { tier: 'lead', reason: 'the file loaded but has no export of that name, so nothing was tested', outcome: 'target-not-loaded' };
    if (stage.startsWith('call-threw')) return { tier: 'lead', reason: `the call raised before any effect showed (${stage.slice(11) || 'no detail'})`, outcome: 'no-effect' };
    return { tier: 'lead', reason: 'the witness ran and did not show the effect', outcome: 'no-effect' };
  }
  if (!control || !control.ran) return { tier: 'lead', reason: `the control run did not execute, so the effect is not tied to the input: ${(control && control.reason) || 'no detail'}`, outcome: 'control-not-run' };
  if (control.shown) return { tier: 'lead', reason: 'the effect also appears with a harmless input, so the witness does not depend on the attacker input', outcome: 'witness-rejected' };
  return { tier: 'confirmed', reason: null, outcome: 'confirmed' };
}

/**
 * Run a witness against the given files and attach the tier.
 * @param {object} finding
 * @param {object} witnessSpec   as for buildWitness
 * @param {object} [opts]
 * @param {object} [opts.files]  rel -> content, written into the sandbox root (the code under test)
 * @param {object} [opts.installed] the project's installed packages to make visible: { links: [{at, to}], pythonPath: [dir] }
 * @param {Function} [opts.prove] injected for tests; defaults to the sandboxed runner
 * @returns {Promise<object>} the finding with `witnessTier` and `witnessEvidence`
 */
export async function gateFinding(finding, witnessSpec, { files = {}, timeoutMs, installed = null, prove = proveFinding } = {}) {
  const built = buildWitness(witnessSpec);
  if (!built.ok) return { ...finding, witnessTier: 'lead', witnessEvidence: { outcome: 'not-built', reason: built.reason, oracle: (witnessSpec && witnessSpec.oracle) || null } };
  const w = built.witness;
  const run = async (code) => {
    const r = await prove({ id: finding.id, file: finding.file, line: finding.line, poc: { lang: w.lang || 'js', code } }, { files, timeoutMs, ...(installed ? { installed } : {}) });
    const e = r.proofEvidence || {};
    return { ran: !!e.ran, shown: r.proofTier === 'execution-proven', reason: e.reason || null, backend: e.backend || null, stage: e.stage || null };
  };
  const attack = await run(w.attack);
  // the control is only worth running when the attack showed something
  const control = attack.ran && attack.shown ? await run(w.control) : null;
  const verdict = tierFromRuns(attack, control);
  return {
    ...finding, witnessTier: verdict.tier,
    witnessEvidence: { outcome: verdict.outcome, reason: verdict.reason, oracle: w.oracle, cwe: w.cwe, target: w.target, digest: w.digest, backend: attack.backend, attack: { ran: attack.ran, shown: attack.shown }, control: control ? { ran: control.ran, shown: control.shown } : null },
  };
}

/** A finding with no witness at all is a lead, and says so. Pure. */
export function withoutWitness(finding, reason = 'no witness was attempted') {
  return finding.witnessTier ? finding : { ...finding, witnessTier: 'lead', witnessEvidence: { outcome: 'not-attempted', reason } };
}
