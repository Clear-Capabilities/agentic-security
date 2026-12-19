export const __webpack_esm_id__ = 1369;
export const __webpack_esm_ids__ = [1369];
export const __webpack_esm_modules__ = {

/***/ 71369
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   decideHeapCeiling: () => (/* binding */ decideHeapCeiling),
/* harmony export */   effectiveCapacityBytes: () => (/* binding */ effectiveCapacityBytes),
/* harmony export */   relaunchWithHeap: () => (/* binding */ relaunchWithHeap)
/* harmony export */ });
/* unused harmony exports RELAUNCH_MARKER, MIN_SETTING_MB, HOST_RESERVE_MB, heapTargetMb, outOfMemoryMessage */
/* harmony import */ var node_child_process__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(86564);
// The JavaScript heap ceiling for the commands that scan a whole project.
//
// Node gives V8 a default old-space limit of about 4 GB on a 64-bit machine, whatever the machine has. A scan keeps the
// project's source text, its IR and its findings in memory, and that grows with the project: measured on a public Rails
// application of 23,000 scanned files, the heap peaked at 2.0 GB (1.6 GB of it during analysis, the rest while the report
// was written). A 100,000-file project passed the default limit and Node aborted with "JavaScript heap out of memory",
// after fifteen minutes, with nothing written.
//
// So the scanning commands start a second Node with a ceiling sized to the memory the process may really use, unless the
// user chose one. The decision is a pure function (decideHeapCeiling) so it can be tested without spawning; relaunchWithHeap
// does the spawning. A child that ends with SIGABRT is reported as running out of memory, with the limit it had and the
// two ways out: a larger limit, or scanning less.
//
// Capacity is the machine's memory, or the container's limit when it is lower (process.constrainedMemory(), the cgroup
// limit on Linux): half of a 64 GB host is not affordable inside a 2 GB container. What goes to the heap is decided by
// heapTargetMb: half of a small machine, and on a larger one everything except a reserve (a quarter of the machine, 8 GB at
// least), because holding a 128 GB workstation to the same share as an 8 GB laptop leaves 64 GB unused by a scan that then
// skips files for lack of room. The reserve is for native buffers, Python helpers, worker threads and everything else on
// the host. The ceiling is a limit, not an allocation: a scan that needs 600 MB uses 600 MB under any of them. Inside a container
// whose limit is below Node's own default, the heap is LOWERED, so running short ends as a reported heap limit rather
// than the container killing the process without a word.
//
//   AGENTIC_SECURITY_MAX_HEAP_MB=<n>   use n MB, raising OR lowering the current limit (n >= 256)
//   AGENTIC_SECURITY_MAX_HEAP_MB=0     never relaunch (keep Node's own limit)
//   --max-old-space-size in NODE_OPTIONS or the node command line: the user's choice, never overridden


const RELAUNCH_MARKER = 'AGENTIC_SECURITY_HEAP_RELAUNCHED';
// Raising the limit by less than this is not worth a second process.
const MIN_GAIN_MB = 512;
const FLAG_RE = /--max[-_]old[-_]space[-_]size(?:=|\s|$)/;

// The smallest explicit setting accepted: below it a scan of any real project cannot finish, so it is a typo, not a choice.
const MIN_SETTING_MB = 256;

/** The memory this process may use: the container's limit when one is set below the machine's memory, else the machine's. */
function effectiveCapacityBytes(totalMemBytes, constrainedMemBytes) {
  const c = Number(constrainedMemBytes);
  // constrainedMemory() is 0 (or undefined) without a limit, and a huge number when the cgroup says "max".
  return Number.isFinite(c) && c > 0 && c < totalMemBytes ? c : totalMemBytes;
}

// A machine keeps this much for everything that is not the scan's JavaScript heap, or a quarter of itself when that is more.
const HOST_RESERVE_MB = 8192;

/**
 * The heap ceiling for a capacity, in MB. Half of capacity up to 16 GB (8 GB gives 4 GB, 16 GB gives 8 GB), then capacity
 * less the reserve (32 GB gives 24 GB, 64 GB gives 48 GB, 128 GB gives 96 GB). Inside a container it stays at half: the
 * limit there is enforced by a kill with no message, and nothing else in the container has been counted.
 */
function heapTargetMb(capacityMb, { contained = false } = {}) {
  const half = Math.floor(capacityMb / 2);
  if (contained) return half;
  return Math.max(half, capacityMb - Math.max(HOST_RESERVE_MB, Math.floor(capacityMb / 4)));
}

function decideHeapCeiling({ totalMemBytes, constrainedMemBytes = 0, currentLimitBytes, execArgv = [], nodeOptions = '', env = {} }) {
  const currentMb = Math.floor(currentLimitBytes / 1048576);
  const capacityBytes = effectiveCapacityBytes(totalMemBytes, constrainedMemBytes);
  const capacityMb = Math.floor(capacityBytes / 1048576);
  const contained = capacityBytes < totalMemBytes;
  if (env[RELAUNCH_MARKER] === '1') return { relaunch: false, reason: 'already-relaunched', currentMb, capacityMb };
  if (execArgv.some((a) => FLAG_RE.test(a)) || FLAG_RE.test(String(nodeOptions || ''))) {
    return { relaunch: false, reason: 'user-set-limit', currentMb, capacityMb };
  }
  const raw = env.AGENTIC_SECURITY_MAX_HEAP_MB;
  let targetMb;
  if (raw !== undefined && String(raw).trim() !== '') {
    const n = Number(raw);
    if (!Number.isFinite(n) || n < 0) return { relaunch: false, reason: 'invalid-setting', currentMb, capacityMb };
    if (n === 0) return { relaunch: false, reason: 'disabled', currentMb, capacityMb };
    targetMb = Math.floor(n);
    if (targetMb < MIN_SETTING_MB) return { relaunch: false, reason: 'invalid-setting', currentMb, capacityMb, targetMb };
    if (targetMb === currentMb) return { relaunch: false, reason: 'setting-equals-current', currentMb, capacityMb, targetMb };
    return { relaunch: true, reason: targetMb > currentMb ? 'setting' : 'setting-lower', currentMb, capacityMb, targetMb };
  }
  targetMb = heapTargetMb(capacityMb, { contained });
  // Inside a container, a current limit above three quarters of its memory can only end in the container killing the process;
  // lowering it turns that into a reported heap limit. Outside one, Node's default is never lowered.
  if (contained && currentMb > Math.floor(capacityMb * 0.75)) {
    return { relaunch: true, reason: 'container-memory-lower', currentMb, capacityMb, targetMb: Math.max(MIN_SETTING_MB, targetMb) };
  }
  if (targetMb < currentMb + MIN_GAIN_MB) return { relaunch: false, reason: 'default-sufficient', currentMb, capacityMb, targetMb };
  return { relaunch: true, reason: contained ? 'container-memory' : 'machine-memory', currentMb, capacityMb, targetMb };
}

function outOfMemoryMessage({ heapMb, totalMemBytes, constrainedMemBytes = 0 }) {
  const totalMb = Math.floor(effectiveCapacityBytes(totalMemBytes, constrainedMemBytes) / 1048576);
  const larger = Math.min(Math.floor(totalMb * 0.75), heapMb * 2);
  const lines = [
    `agentic-security: the scan ran out of memory (JavaScript heap limit ${heapMb} MB; ${constrainedMemBytes && totalMb < Math.floor(totalMemBytes / 1048576) ? 'this container may use' : 'this machine has'} ${totalMb} MB).`,
    larger >= heapMb + 1024
      ? `  Raise the limit:  AGENTIC_SECURITY_MAX_HEAP_MB=${larger} <same command>`
      : '  The limit is already most of this machine\'s memory.',
    '  Or scan less:     a subdirectory, --exclude-path <glob>, or --changed-since <ref>.',
  ];
  return lines.join('\n') + '\n';
}

// Runs `script` again under a new Node with --max-old-space-size=heapMb and resolves to the exit code to use.
// stdio is inherited, so output, colour and progress behave exactly as in one process. A terminal Ctrl-C reaches both
// processes (same process group); this one waits for the child instead of exiting first. SIGTERM and SIGHUP are passed on.
function relaunchWithHeap({ execPath = process.execPath, execArgv = process.execArgv, script, args, heapMb, env = process.env, totalMemBytes, constrainedMemBytes = 0, stderr = process.stderr, spawn = node_child_process__WEBPACK_IMPORTED_MODULE_0__.spawn }) {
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
        stderr.write(outOfMemoryMessage({ heapMb, totalMemBytes, constrainedMemBytes }));
        return done(134);
      }
      if (signal === 'SIGKILL' || code === 137) {
        // A kill nobody here sent. Often the operating system or the container ending a process that used too much memory,
        // but a SIGKILL alone does not prove it.
        stderr.write(`agentic-security: the scan was killed (SIGKILL) with a JavaScript heap limit of ${heapMb} MB. That is often the system or container running out of memory; if so, lower the limit (AGENTIC_SECURITY_MAX_HEAP_MB) or scan less.\n`);
        return done(137);
      }
      if (signal) return done(128 + ({ SIGINT: 2, SIGTERM: 15, SIGHUP: 1 }[signal] || 1));
      done(code ?? 1);
    });
  });
}


/***/ }

};
