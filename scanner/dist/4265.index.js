export const __webpack_esm_id__ = 4265;
export const __webpack_esm_ids__ = [4265];
export const __webpack_esm_modules__ = {

/***/ 84265
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   admittedPoolSize: () => (/* binding */ admittedPoolSize),
/* harmony export */   createCascadePool: () => (/* binding */ createCascadePool)
/* harmony export */ });
/* unused harmony exports DEFAULT_GRACE_MS, MAX_POOL_SIZE */
/* harmony import */ var node_worker_threads__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(96620);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(75663);
/* harmony import */ var node_url__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(39061);
// FR-202 phase 3b (D-0050): a pool of long-lived workers, each running engine.js's
// _runFileCascade for many files over its lifetime, instead of the one-shot-per-call
// model runWithDeadline/analyzer-supervisor.js uses (which is correct for FR-202's
// primitive-level proof but would force whole-project setup — _buildProjectIndex,
// _buildGlobalJavaTaintedMethodIndex, _loadCustomRules — to redo per FILE, an O(n^2)
// cost across a scan). Each worker performs that setup ONCE at creation via
// _initCascadeWorkerState, then answers task messages over its lifetime.
//
// A task that exceeds its deadline+grace gets its OWN worker terminated (genuinely
// preemptive, mirroring analyzer-supervisor.js's worker.terminate() precedent) and a
// fresh replacement worker is spawned to keep the pool at full size for later files —
// one hung file costs one worker restart, not the whole scan.




// `new Worker()` needs a REAL file on disk -- once ncc bundles this module's code
// into a dist/ chunk, `import.meta.url` resolves to that chunk's location (dist/),
// not to src/pipeline/, so a naive path.join(HERE, 'cascade-worker.js') would look
// for a file that was never copied there. src/ always ships as a sibling of dist/
// (see package.json's "files"), in both a dev checkout and the published npm
// package, so fall back to the real, unbundled worker script in that case.
function _resolveDefaultWorkerScript() {
  const hereDir = node_path__WEBPACK_IMPORTED_MODULE_1__.dirname((0,node_url__WEBPACK_IMPORTED_MODULE_2__.fileURLToPath)(import.meta.url));
  if (node_path__WEBPACK_IMPORTED_MODULE_1__.basename(hereDir) === 'pipeline') return node_path__WEBPACK_IMPORTED_MODULE_1__.join(hereDir, 'cascade-worker.js');
  return node_path__WEBPACK_IMPORTED_MODULE_1__.join(hereDir, '..', 'src', 'pipeline', 'cascade-worker.js');
}
const DEFAULT_WORKER_SCRIPT = _resolveDefaultWorkerScript();
const DEFAULT_GRACE_MS = 500;

// Review M04: every worker receives the whole corpus (structured clone into its own isolate) and builds its own project indexes,
// so each one costs roughly the corpus several times over (measured: 32 MB of source, one worker 344 MB peak, four 1,105 MB).
// The engine dispatches one file at a time, so more than one worker buys deadline isolation, not throughput.
const MAX_POOL_SIZE = 8;
// Bytes one worker is assumed to hold per byte of source: the cloned strings (two bytes per character) plus its indexes.
const WORKER_BYTES_PER_SOURCE_CHAR = 6;

/**
 * How many workers to start: the request (default 1), never above MAX_POOL_SIZE, and no more than fit in a quarter of the
 * memory the process may use. At least one, so the opt-in mode still runs; the reason says when the request was cut.
 */
function admittedPoolSize({ requested, corpusChars, capacityBytes }) {
  const want = Number.isInteger(requested) && requested > 0 ? requested : 1;
  let size = Math.min(want, MAX_POOL_SIZE);
  let reason = want > MAX_POOL_SIZE ? `requested ${want}, capped at ${MAX_POOL_SIZE}` : null;
  const perWorker = Math.max(1, corpusChars * WORKER_BYTES_PER_SOURCE_CHAR);
  const fit = Math.max(1, Math.floor((capacityBytes * 0.25) / perWorker));
  if (Number.isFinite(capacityBytes) && capacityBytes > 0 && fit < size) {
    reason = `requested ${want}; ${fit} fit in a quarter of ${Math.floor(capacityBytes / 1048576)} MB for a ${Math.ceil(corpusChars / 1048576)} M-character corpus`;
    size = fit;
  }
  return { size, reason };
}

function spawnReadyWorker({ workerScript, modulePath, fileContents, scanRoot }) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const worker = new node_worker_threads__WEBPACK_IMPORTED_MODULE_0__.Worker(workerScript, { workerData: { modulePath, fileContents, scanRoot } });
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      worker.off('message', onMessage);
      worker.off('error', onError);
      fn(value);
    };
    const onMessage = (msg) => {
      if (!msg) return;
      if (msg.type === 'ready') finish(resolve, worker);
      else if (msg.type === 'init-error') { worker.terminate().catch(() => {}); finish(reject, new Error(msg.error)); }
    };
    const onError = (err) => { worker.terminate().catch(() => {}); finish(reject, err); };
    worker.on('message', onMessage);
    worker.on('error', onError);
  });
}

/**
 * @param {object} opts
 * @param {Record<string,string>} opts.fileContents - broadcast once to every worker at creation.
 * @param {string|null} opts.scanRoot
 * @param {number} [opts.poolSize=4]
 * @param {string} opts.modulePath - absolute path to the engine.js each worker imports.
 * @param {string} [opts.workerScript] - defaults to cascade-worker.js next to this file.
 * @param {number} [opts.graceMs]
 */
function createCascadePool(opts = {}) {
  const {
    fileContents = {},
    scanRoot = null,
    poolSize = 1,
    workerScript = DEFAULT_WORKER_SCRIPT,
    modulePath,
    graceMs = DEFAULT_GRACE_MS,
  } = opts;
  if (!modulePath) throw new Error('createCascadePool requires opts.modulePath');
  if (!(Number.isInteger(poolSize) && poolSize > 0)) throw new Error('createCascadePool requires opts.poolSize to be a positive integer');
  if (poolSize > MAX_POOL_SIZE) throw new Error(`createCascadePool: opts.poolSize ${poolSize} is above the maximum of ${MAX_POOL_SIZE}`);

  const idle = [];
  const pendingIdle = [];
  const allWorkers = new Set();
  let nextTaskId = 1;
  let closed = false;
  let spawnFailureCount = 0;
  let lastSpawnError = null;

  function spawnAndRegister() {
    return spawnReadyWorker({ workerScript, modulePath, fileContents, scanRoot }).then((w) => {
      allWorkers.add(w);
      return w;
    });
  }

  // Background respawn after a killed worker (see runFile's timeout branch)
  // is deliberately fire-and-forget -- the timed-out task has already
  // resolved and nothing is waiting on this promise -- but a swallowed
  // failure here would otherwise shrink the pool invisibly (e.g. thread
  // exhaustion making every future respawn fail silently forever). Track
  // it instead of a bare `.catch(() => {})`.
  function respawnInBackground() {
    spawnAndRegister().then(releaseWorker).catch((err) => {
      spawnFailureCount += 1;
      lastSpawnError = err;
    });
  }

  function releaseWorker(w) {
    if (closed) { allWorkers.delete(w); w.terminate().catch(() => {}); return; }
    if (pendingIdle.length) pendingIdle.shift()(w);
    else idle.push(w);
  }

  function acquireWorker() {
    if (idle.length) return Promise.resolve(idle.pop());
    return new Promise((resolve) => pendingIdle.push(resolve));
  }

  const ready = Promise.all(
    Array.from({ length: poolSize }, () => spawnAndRegister().then(releaseWorker))
  );

  /**
   * Run one file's cascade on a pooled worker. Resolves with
   * {ok:true, result} | {ok:false, error} | {ok:false, timedOut:true, timeoutMs, graceMs}.
   * Never rejects.
   */
  async function runFile(p, c, taskScanRoot, detectorErrors, taskOpts = {}) {
    await ready;
    if (closed) return { ok: false, error: 'pool is closed' };
    const timeoutMs = taskOpts.timeoutMs;
    const worker = await acquireWorker();
    const id = nextTaskId++;
    return new Promise((resolve) => {
      let settled = false;
      let killTimer = null;
      const onMessage = (msg) => {
        if (settled || !msg || msg.id !== id) return;
        settled = true;
        if (killTimer) clearTimeout(killTimer);
        worker.off('message', onMessage);
        releaseWorker(worker);
        resolve(msg.ok ? { ok: true, result: msg.result } : { ok: false, error: msg.error });
      };
      worker.on('message', onMessage);
      if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
        killTimer = setTimeout(() => {
          if (settled) return;
          settled = true;
          worker.off('message', onMessage);
          allWorkers.delete(worker);
          worker.terminate().catch(() => {});
          if (!closed) respawnInBackground();
          resolve({ ok: false, timedOut: true, timeoutMs, graceMs });
        }, timeoutMs + graceMs);
        killTimer.unref?.();
      }
      worker.postMessage({ type: 'task', id, p, c, scanRoot: taskScanRoot, detectorErrors });
    });
  }

  async function shutdown() {
    closed = true;
    await ready.catch(() => {});
    for (const w of allWorkers) await w.terminate().catch(() => {});
    allWorkers.clear();
    idle.length = 0;
  }

  return {
    runFile,
    shutdown,
    ready,
    DEFAULT_GRACE_MS: graceMs,
    getSpawnFailureCount: () => spawnFailureCount,
    getLastSpawnError: () => lastSpawnError,
  };
}


/***/ }

};
