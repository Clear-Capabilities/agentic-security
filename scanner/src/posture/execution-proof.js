// Promote a finding to execution-proven by running its proof-of-concept inside
// the confined execution sandbox and observing a real effect.
//
// Proof is a file the PoC writes, NOT an exit code: the sandbox cannot reliably
// distinguish "denied" from "ran and exited 0", so exit status is not evidence.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runConfined, sandboxAvailable, detectBackend } from '../sandbox/index.js';
import { attachProofTier, proofTierOf } from './proof-tier.js';
import { emitVerification } from './verification/emit.js';
import { probePythonAvailable } from '../ir/parser-py-cst.js';

const PROOF_MARKER = 'PROVEN';
// A program may leave one line saying how far it got (the witness gate's programs do: loaded, load failed, call threw). It is
// written by code that ran beside the target, so it is a note for a human about a run that proved nothing, never an input to
// the tier: the tier is the marker file alone.
const STAGE_FILE = 'STAGE';
function _stage(root) {
  try { const t = fs.readFileSync(path.join(root, STAGE_FILE), 'utf8'); return t.split('\n')[0].replace(/[^\x20-\x7e]/g, '?').slice(0, 200) || null; } catch { return null; }
}

function _evidence(over = {}) {
  return {
    tier: 'taint-proven', backend: detectBackend(), ran: false, observed: null,
    reason: null, exitCode: null, timedOut: false, at: new Date().toISOString(), ...over,
  };
}

// A run that never got as far as executing the PoC. `ran:false` for these is
// the whole point: 'proof-failed' asserts "the PoC ran and the predicted effect
// did not appear", which is a triage signal about the FINDING. A sandbox that
// could not start says nothing about the finding at all, and must leave it at
// its static tier rather than manufacturing a failed exploit attempt.
const _DID_NOT_EXECUTE = new Set(['disabled', 'error']);

// Materialise caller-supplied files into the sandbox root so a PoC can import
// the code it is supposed to exploit. Paths are confined to the root: an
// absolute path or one that climbs out is refused rather than clamped, because
// silently rewriting a path would put a file somewhere the caller did not ask
// for and the PoC would then exercise the wrong code.
function _materialise(root, files) {
  for (const [rel, content] of Object.entries(files || {})) {
    if (typeof content !== 'string') continue;
    const abs = path.resolve(root, rel);
    if (abs !== root && !abs.startsWith(root + path.sep)) {
      return `refusing to write '${rel}': it resolves outside the sandbox root`;
    }
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  return null;
}

// Packages the project already has installed, made visible to the run without copying or fetching anything: a link named
// `node_modules` inside the sandbox root that points at the project's own directory of that name, and directories put at the
// front of a Python program's import path. Reads are not confined by the sandbox and writes outside the root are refused by it,
// so the run can load these packages and cannot change them. Anything that is not exactly that shape is refused with a reason.
function _linkInstalled(root, installed) {
  const out = { pythonPath: [], linked: 0 };
  if (!installed || typeof installed !== 'object') return out;
  for (const l of Array.isArray(installed.links) ? installed.links.slice(0, 16) : []) {
    const at = String(l?.at || '').replace(/\\/g, '/');
    if (path.posix.basename(at) !== 'node_modules' || at.split('/').includes('..') || path.isAbsolute(at)) return { ...out, bad: `refusing to link '${at}': only a node_modules directory inside the sandbox root can be linked` };
    // The target is not examined first: a link to something that is not there just leaves the package unresolvable.
    if (typeof l.to !== 'string' || !path.isAbsolute(l.to) || path.basename(l.to) !== 'node_modules') return { ...out, bad: `refusing to link '${at}': its target is not a node_modules directory` };
    const abs = path.resolve(root, at);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    // No check-then-create: a name that is already taken (a file the caller supplied) is left as it is.
    try { fs.symlinkSync(l.to, abs, 'dir'); out.linked += 1; } catch (e) { if (e?.code !== 'EEXIST') return { ...out, bad: `could not link '${at}': ${e?.code || 'error'}` }; }
  }
  for (const p of Array.isArray(installed.pythonPath) ? installed.pythonPath.slice(0, 8) : []) if (typeof p === 'string' && path.isAbsolute(p) && path.basename(p) === 'site-packages') out.pythonPath.push(p);
  return out;
}

/**
 * @param {object} finding    carries `poc: {lang, code}`
 * @param {object} [opts]
 * @param {object} [opts.files]  rel→content written into the sandbox root before
 *   the PoC runs. This is what lets the SAME PoC be run against a candidate
 *   patch: pass the patched contents and a still-`execution-proven` verdict
 *   means the fix did not close the hole.
 */
// How long a proof-of-concept gets to write its marker.
//
// WHY THIS IS GENEROUS, AND WHY THAT IS NEARLY FREE. The budget is only ever
// spent when a PoC is stuck: a working one writes its marker and exits in about
// a second, so raising the ceiling costs nothing in the common path. What a
// tight ceiling DOES cost is correctness — the budget covers spawning a
// confined process and starting a Node runtime inside it, and on a loaded
// machine that alone can eat several seconds. At 10s this timed out under
// ordinary parallel test load and reported "re-verification did not execute",
// which the release gate then surfaced as a failure. The measurement has to be
// of the proof-of-concept, not of how busy the machine happened to be.
//
// A timeout is still never evidence about the finding: `proven` is decided by
// the marker file, and a timed-out run falls back to the finding's static tier
// rather than claiming `proof-failed`. This ceiling only decides how long we
// wait before giving up, not what we conclude.
//
// Override on a slow or heavily-loaded runner, matching the convention used by
// AGENTIC_SECURITY_PY_PROBE_TIMEOUT_MS and AGENTIC_SECURITY_DEEP_TIMEOUT_MS.
export const DEFAULT_PROOF_TIMEOUT_MS =
  Number(process.env.AGENTIC_SECURITY_PROOF_TIMEOUT_MS) > 0
    ? Number(process.env.AGENTIC_SECURITY_PROOF_TIMEOUT_MS)
    : 45000;

// X-201: the proof result also carries the one verification record, ADDITIVELY (`proofTier` and `proofEvidence` are
// unchanged). A PoC run under this older sandbox path is not a trusted runner, so the record says `inconclusive` for a
// run that demonstrated the effect and for one that did not; `confirmed` takes a trusted oracle adapter.
export async function proveFinding(finding, opts = {}) {
  const proved = await _proveFinding(finding, opts);
  const emitted = emitVerification('execution-proof', proved, { finding: proved, commit: opts.commit ?? null });
  return emitted.ok ? { ...proved, verificationRecord: emitted.record } : proved;
}

async function _proveFinding(finding, { timeoutMs = DEFAULT_PROOF_TIMEOUT_MS, force, files, installed } = {}) {
  const poc = finding?.poc;
  if (!poc?.code) {
    return attachProofTier(finding, _evidence({ tier: proofTierOf(finding), reason: 'no proof-of-concept attached' }));
  }
  // X-009: language witnesses (generated Nix shell scripts; Haskell programs when a toolchain exists). The proof is the
  // same marker file; the SCOPE is recorded so a configuration/generated-script proof is never read as runtime
  // exploitation of a deployed system.
  if (poc.lang === 'nix-shell' || poc.lang === 'haskell') {
    const W = await import('../language/witness.js');
    const r = poc.lang === 'haskell' ? W.runHaskellWitness(poc.code, { timeoutMs, force }) : W.runNixScriptWitness(poc.witness, { timeoutMs, force });
    const scope = poc.lang === 'nix-shell'
      ? { proofKind: 'generated-script-execution', doesNotProve: 'that a deployed host evaluates this configuration or that the interpolated option is attacker-controlled there' }
      : { proofKind: 'source-witness-execution', doesNotProve: 'that the deployed application receives attacker input on this path' };
    return attachProofTier(finding, _evidence({
      tier: r.status === 'reproduced' ? 'execution-proven' : r.status === 'not-reproduced' ? 'proof-failed' : proofTierOf(finding),
      backend: r.backend || detectBackend(), ran: !!r.ran, observed: r.observed || null, reason: r.reason || null, exitCode: r.exitCode ?? null, timedOut: !!r.timedOut,
      witnessStatus: r.status, ...scope,
    }));
  }
  // A Python proof-of-concept (the witness gate's Python programs). Isolated mode: no user site directory, no environment
  // variables, no script directory on the import path; bytecode files are not written into the sandbox root.
  let python = null;
  if (poc.lang === 'python') {
    const cap = probePythonAvailable();
    if (!cap.ok) return attachProofTier(finding, _evidence({ tier: proofTierOf(finding), reason: `python3 is not available (${cap.reason}), so the proof-of-concept never executed` }));
    python = cap.python;
  }
  if (poc.lang !== 'js' && !python) {
    return attachProofTier(finding, _evidence({ tier: proofTierOf(finding), reason: `unsupported poc language: ${poc.lang}` }));
  }
  if (!sandboxAvailable()) {
    return attachProofTier(finding, _evidence({ tier: proofTierOf(finding), reason: 'no confinement primitive available; refusing to execute' }));
  }

  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'proof-')));
  try {
    const badPath = _materialise(root, files);
    if (badPath) {
      return attachProofTier(finding, _evidence({ tier: proofTierOf(finding), reason: badPath }));
    }
    const deps = _linkInstalled(root, installed);
    if (deps.bad) return attachProofTier(finding, _evidence({ tier: proofTierOf(finding), reason: deps.bad }));
    const pathLine = python && deps.pythonPath.length ? `import sys; sys.path[:0] = ${JSON.stringify(deps.pythonPath)}\n` : '';
    fs.writeFileSync(path.join(root, python ? 'poc.py' : 'poc.mjs'), pathLine + poc.code, 'utf8');
    const r = runConfined(python ? [python, '-I', '-B', 'poc.py'] : [process.execPath, 'poc.mjs'], { root, timeoutMs, force });
    const proven = fs.existsSync(path.join(root, PROOF_MARKER));
    const ran = !r.timedOut && !_DID_NOT_EXECUTE.has(r.status);
    const stage = _stage(root);

    return attachProofTier(finding, _evidence({
      tier: proven ? 'execution-proven' : ran ? 'proof-failed' : proofTierOf(finding),
      backend: r.backend,
      ran,
      observed: proven ? `proof marker '${PROOF_MARKER}' written by the proof-of-concept` : null,
      reason: proven ? null
        : r.status === 'error' ? `the confinement sandbox could not start, so the proof-of-concept never executed (${r.backend} backend): ${String(r.stderr || '').trim() || 'no detail reported'}`
        : r.status === 'disabled' ? 'confined execution is disabled; the proof-of-concept was refused and never executed'
        : r.timedOut ? 'proof-of-concept exceeded its time budget'
        : 'proof-of-concept ran but did not demonstrate the predicted effect',
      exitCode: r.exitCode, timedOut: r.timedOut, ...(stage ? { stage } : {}), ...(deps.linked || deps.pythonPath.length ? { installedPackages: true } : {}),
    }));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}
