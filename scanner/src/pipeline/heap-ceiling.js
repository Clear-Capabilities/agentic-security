// The JavaScript heap ceiling for the commands that scan a whole project.
//
// Node gives V8 a default old-space limit of about 4 GB on a 64-bit machine, whatever the machine has. A scan keeps the
// project's source text, its IR and its findings in memory, and that grows with the project: measured on a public Rails
// application of 23,000 scanned files, the heap peaked at 2.0 GB (1.6 GB of it during analysis, the rest while the report
// was written). A 100,000-file project passed the default limit and Node aborted with "JavaScript heap out of memory",
// after fifteen minutes, with nothing written.
//
// So the scanning commands start a second Node with a ceiling sized to the machine (half of its memory), unless the user
// chose one. The decision is a pure function (decideHeapCeiling) so it can be tested without spawning; relaunchWithHeap
// does the spawning. A child that ends with SIGABRT is reported as running out of memory, with the limit it had and the
// two ways out: a larger limit, or scanning less.
//
//   AGENTIC_SECURITY_MAX_HEAP_MB=<n>   use n MB (relaunches when n is above the current limit)
//   AGENTIC_SECURITY_MAX_HEAP_MB=0     never relaunch (keep Node's own limit)
//   --max-old-space-size in NODE_OPTIONS or the node command line: the user's choice, never overridden
import * as cp from 'node:child_process';

export const RELAUNCH_MARKER = 'AGENTIC_SECURITY_HEAP_RELAUNCHED';
// Raising the limit by less than this is not worth a second process.
const MIN_GAIN_MB = 512;
const FLAG_RE = /--max[-_]old[-_]space[-_]size(?:=|\s|$)/;

export function decideHeapCeiling({ totalMemBytes, currentLimitBytes, execArgv = [], nodeOptions = '', env = {} }) {
  const currentMb = Math.floor(currentLimitBytes / 1048576);
  const totalMb = Math.floor(totalMemBytes / 1048576);
  if (env[RELAUNCH_MARKER] === '1') return { relaunch: false, reason: 'already-relaunched', currentMb };
  if (execArgv.some((a) => FLAG_RE.test(a)) || FLAG_RE.test(String(nodeOptions || ''))) {
    return { relaunch: false, reason: 'user-set-limit', currentMb };
  }
  const raw = env.AGENTIC_SECURITY_MAX_HEAP_MB;
  let targetMb;
  if (raw !== undefined && String(raw).trim() !== '') {
    const n = Number(raw);
    if (!Number.isFinite(n) || n < 0) return { relaunch: false, reason: 'invalid-setting', currentMb };
    if (n === 0) return { relaunch: false, reason: 'disabled', currentMb };
    targetMb = Math.floor(n);
    if (targetMb <= currentMb) return { relaunch: false, reason: 'setting-not-above-current', currentMb, targetMb };
    return { relaunch: true, reason: 'setting', currentMb, targetMb };
  }
  targetMb = Math.floor(totalMb / 2);
  if (targetMb < currentMb + MIN_GAIN_MB) return { relaunch: false, reason: 'default-sufficient', currentMb, targetMb };
  return { relaunch: true, reason: 'machine-memory', currentMb, targetMb };
}

export function outOfMemoryMessage({ heapMb, totalMemBytes }) {
  const totalMb = Math.floor(totalMemBytes / 1048576);
  const larger = Math.min(Math.floor(totalMb * 0.75), heapMb * 2);
  const lines = [
    `agentic-security: the scan ran out of memory (JavaScript heap limit ${heapMb} MB; this machine has ${totalMb} MB).`,
    larger >= heapMb + 1024
      ? `  Raise the limit:  AGENTIC_SECURITY_MAX_HEAP_MB=${larger} <same command>`
      : '  The limit is already most of this machine\'s memory.',
    '  Or scan less:     a subdirectory, --exclude-path <glob>, --respect-gitignore, or --changed-since <ref>.',
  ];
  return lines.join('\n') + '\n';
}

// Runs `script` again under a new Node with --max-old-space-size=heapMb and resolves to the exit code to use.
// stdio is inherited, so output, colour and progress behave exactly as in one process. A terminal Ctrl-C reaches both
// processes (same process group); this one waits for the child instead of exiting first. SIGTERM and SIGHUP are passed on.
export function relaunchWithHeap({ execPath = process.execPath, execArgv = process.execArgv, script, args, heapMb, env = process.env, totalMemBytes, stderr = process.stderr, spawn = cp.spawn }) {
  return new Promise((resolve) => {
    const child = spawn(execPath, [...execArgv, `--max-old-space-size=${heapMb}`, script, ...args], {
      stdio: 'inherit',
      env: { ...env, [RELAUNCH_MARKER]: '1' },
    });
    const forward = (sig) => () => { try { child.kill(sig); } catch { /* already gone */ } };
    const onInt = () => {}; // the terminal already sent it to the child
    const onTerm = forward('SIGTERM');
    const onHup = forward('SIGHUP');
    process.on('SIGINT', onInt); process.on('SIGTERM', onTerm); process.on('SIGHUP', onHup);
    const done = (code) => {
      process.off('SIGINT', onInt); process.off('SIGTERM', onTerm); process.off('SIGHUP', onHup);
      resolve(code);
    };
    child.on('error', (e) => {
      stderr.write(`agentic-security: could not start the scan with a larger memory limit (${e.message}); set AGENTIC_SECURITY_MAX_HEAP_MB=0 to run without it.\n`);
      done(1);
    });
    child.on('exit', (code, signal) => {
      if (signal === 'SIGABRT' || code === 134) {
        // V8 aborts the process when the heap is exhausted; its own "FATAL ERROR ... heap out of memory" is above this.
        stderr.write(outOfMemoryMessage({ heapMb, totalMemBytes }));
        return done(134);
      }
      if (signal) return done(128 + ({ SIGINT: 2, SIGTERM: 15, SIGHUP: 1, SIGKILL: 9 }[signal] || 1));
      done(code ?? 1);
    });
  });
}
