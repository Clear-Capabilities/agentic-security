// The one-line scan progress display written to a terminal.
//
// A scan has stages that report thousands of updates a second (one per file) and stages that wait on the network and report
// nothing for seconds. A line that only changes when the engine speaks reads as a hang during the second kind, so this line
// carries a clock (time since the scan started) and the memory the process holds, and redraws itself once a second while
// the engine is waiting.
//
// SYNCHRONOUS WORK. A timer on the main thread cannot fire while the engine is inside one long call (reading type information,
// building the call graph, one very large file), so for those seconds or minutes the line used to stand still: same clock, same
// memory figure, no way to tell a working scan from a hung one. The clock therefore also runs on a second thread
// (`createTicker`). The main thread tells it what the line says each time it draws; when the main thread has been silent for
// longer than a tick, the ticker redraws the line itself with the current time and the process's memory, writing straight to
// the file descriptor. The engine still names each long synchronous step before it starts, so the line says what is running.
//
// TWO MODES. On a terminal the line is redrawn in place. With `plain: true` (the output is a pipe or a log) nothing is redrawn:
// the ticker writes one whole line every `heartbeatMs`, so a long scan in a build log shows that it is alive, what stage it is
// in and what memory it holds, and a short one prints nothing.
import { Worker } from 'node:worker_threads';

/** "0:07", "3:25", "1:02:09". */
export function formatElapsed(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600); const m = Math.floor((s % 3600) / 60); const sec = String(s % 60).padStart(2, '0');
  return h ? `${h}:${String(m).padStart(2, '0')}:${sec}` : `${m}:${sec}`;
}

/** "612 MB", "3.4 GB". */
export function formatMemory(bytes) {
  const mb = bytes / 1048576;
  if (!Number.isFinite(mb) || mb < 0) return '';
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${Math.round(mb)} MB`;
}

/**
 * The text of the line. The step name is what gets shortened when the terminal is narrow; the stage, the count, the clock
 * and the memory figure are kept whole.
 */
/** The fixed start of the line and the step name, which is the part that may be shortened. */
function lineParts(p) {
  const phase = String((p && p.phase) || '');
  // Counts are whole and never negative, whatever a caller passes.
  const whole = (v) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n > 0 ? n : 0; };
  const total = whole(p && p.total);
  const count = total ? ` ${whole(p.current)}/${total}` : '';
  return { head: `[${phase}]${count}`, label: String((p && p.file) || '').replace(/[\r\n\t]+/g, ' ') };
}

export function formatProgressLine(p, { elapsedMs = null, memoryBytes = null, etaMs = null, columns = 0 } = {}) {
  let { head, label } = lineParts(p);
  const tail = [elapsedMs === null ? '' : formatElapsed(elapsedMs), etaMs === null ? '' : `~${formatElapsed(etaMs)} left`, memoryBytes === null ? '' : formatMemory(memoryBytes)].filter(Boolean);
  const suffix = tail.length ? `  ${tail.join('  ')}` : '';
  if (columns > 0) {
    const room = columns - 1 - head.length - suffix.length - 1;
    if (room < 4) label = '';
    else if (label.length > room) label = `${label.slice(0, room - 1)}…`;
  }
  return `${head}${label ? ` ${label}` : ''}${suffix}`;
}

// An estimate needs enough of a count to mean something: a step of a few dozen uneven items (the annotators) would only mislead.
export const ETA_MIN_TOTAL = 100;
const ETA_MIN_ELAPSED_MS = 3000;
const ETA_MIN_REMAINING_MS = 5000;

/**
 * Time left in the counted step being reported, from its own rate so far, or null when there is no honest estimate: a
 * step with no count or a small one, one that has only just started, or one that is nearly done. A "segment" is one run
 * of a count toward one total within one stage; a count that goes back down, a new total or a new stage starts another.
 * The rate is an average, so a step whose items are uneven (a few very large functions) is estimated roughly: the line
 * marks it with "~".
 */
export function createEtaTracker() {
  let seg = null;
  return (p, t) => {
    const total = Math.floor(Number(p && p.total)) || 0; const current = Math.floor(Number(p && p.current)) || 0; const phase = String((p && p.phase) || '');
    if (!seg || seg.phase !== phase || seg.total !== total || current < seg.last) seg = { phase, total, start: current, startedAt: t, last: current };
    seg.last = current;
    if (total < ETA_MIN_TOTAL || current >= total) return null;
    const done = current - seg.start; const elapsed = t - seg.startedAt;
    if (done < 1 || elapsed < ETA_MIN_ELAPSED_MS) return null;
    const left = Math.round(elapsed * (total - current) / done);
    return left >= ETA_MIN_REMAINING_MS ? left : null;
  };
}

// The second thread. Its source is carried as text because the published CLI is one bundled file: a worker module of its own
// would not be in it. It repeats the three small formatting rules above (clock, memory, shortening the step name); the test
// `progress-ticker` compares what it writes with `formatProgressLine` for the same state, so the two cannot drift unnoticed.
const TICKER_SOURCE = `
import { parentPort, workerData } from 'node:worker_threads';
import { writeSync } from 'node:fs';
const { fd, tickMs, quietMs, heartbeatMs, plain } = workerData;
const clock = (ms) => { const s = Math.max(0, Math.floor(ms / 1000)); const h = Math.floor(s / 3600); const m = Math.floor((s % 3600) / 60); const sec = String(s % 60).padStart(2, '0'); return h ? h + ':' + String(m).padStart(2, '0') + ':' + sec : m + ':' + sec; };
const size = (b) => { const mb = b / 1048576; if (!Number.isFinite(mb) || mb < 0) return ''; return mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : Math.round(mb) + ' MB'; };
let state = null; let heardAt = 0; let wroteAt = 0;
const line = (t) => {
  let mem = null; try { mem = process.memoryUsage.rss(); } catch { mem = null; }
  const left = state.eta === null ? null : Math.max(0, state.eta - (t - state.etaAt));
  const tail = [clock(t - state.startedAt), left === null ? '' : '~' + clock(left) + ' left', mem === null ? '' : size(mem)].filter(Boolean);
  const suffix = tail.length ? '  ' + tail.join('  ') : '';
  let label = state.label;
  if (state.columns > 0) { const room = state.columns - 1 - state.head.length - suffix.length - 1; if (room < 4) label = ''; else if (label.length > room) label = label.slice(0, room - 1) + '\\u2026'; }
  return state.head + (label ? ' ' + label : '') + suffix;
};
parentPort.on('message', (m) => { state = m; heardAt = Date.now(); if (m && !wroteAt) wroteAt = m.startedAt; if (!m) wroteAt = 0; });
setInterval(() => {
  if (!state) return;
  const t = Date.now();
  try {
    if (plain) { if (t - wroteAt >= heartbeatMs) { wroteAt = t; writeSync(fd, 'agentic-security: still working  ' + line(t) + '\\n'); } }
    else if (t - heardAt >= quietMs) writeSync(fd, '\\r' + line(t) + '\\x1b[K');
  } catch { /* a closed descriptor: nothing to draw on */ }
}, tickMs);
`;

/**
 * Starts the second thread. Returns `{ post(state), stop() }`, or null when a worker cannot be started here (the line then
 * behaves as it did before: it stands still during synchronous work). `state` is `{ head, label, startedAt, eta, etaAt,
 * columns }` or null for "nothing to show".
 */
function createTicker({ fd = 2, tickMs = 1000, quietMs = 1500, heartbeatMs = 30_000, plain = false } = {}) {
  try {
    const worker = new Worker(new URL(`data:text/javascript,${encodeURIComponent(TICKER_SOURCE)}`), { workerData: { fd, tickMs, quietMs, heartbeatMs, plain }, stdout: false, stderr: false,
      // The thread draws a clock and nothing else: it takes none of the process's preloads or flags (a `--require` in NODE_OPTIONS
      // would otherwise run a second time inside it) and has no use for the environment.
      execArgv: [], env: {} });
    // The clock must never be the thing that keeps a finished command alive, and its failure must never fail a scan.
    worker.unref(); worker.on('error', () => {});
    return { post(state) { try { worker.postMessage(state); } catch { /* the thread is gone */ } }, stop() { try { worker.postMessage(null); worker.terminate(); } catch { /* already stopped */ } } };
  } catch { return null; }
}

export function createProgressLine({
  stream = process.stderr,
  // The second thread is on only for the process's own error stream: a caller that passes another stream draws by itself.
  ticker = stream === process.stderr,
  plain = false,
  heartbeatMs = 30_000,
  now = Date.now,
  memory = () => process.memoryUsage.rss(),
  tickMs = 1000,
  memoryEveryMs = 500,
  minDrawMs = 33,
  setIntervalFn = setInterval,
  clearIntervalFn = clearInterval,
} = {}) {
  let startedAt = null; let last = null; let timer = null; let mem = null; let memAt = -Infinity; let eta = null; let etaAt = 0; let etaOf = createEtaTracker();
  let drawnAt = -Infinity; let drawnKey = null; let tick = null;
  const tell = (t) => { if (tick) tick.post({ ...lineParts(last), startedAt, eta, etaAt, columns: plain ? 0 : (stream.columns || 0) }); drawnAt = t; drawnKey = `${last.phase}\u0000${last.file}`; };
  const draw = () => {
    if (!last) return;
    const t = now();
    tell(t);
    // In a log nothing is redrawn: the second thread writes a whole line now and then, and that is all.
    if (plain) return;
    // Reading the process's memory is a system call; a per-file stage would make it thousands of times a second.
    if (t - memAt >= memoryEveryMs) { try { mem = memory(); } catch { mem = null; } memAt = t; }
    stream.write(`\r${formatProgressLine(last, { elapsedMs: t - startedAt, memoryBytes: mem, etaMs: eta === null ? null : Math.max(0, eta - (t - etaAt)), columns: stream.columns || 0 })}\x1b[K`);
  };
  return {
    update(p) {
      if (startedAt === null) { startedAt = now(); if (ticker && !tick) tick = createTicker({ fd: typeof stream.fd === 'number' ? stream.fd : 2, tickMs: tickMs > 0 ? tickMs : 1000, heartbeatMs, plain }); }
      last = p;
      etaAt = now(); eta = etaOf(p, etaAt);
      // A counter that moves thousands of times a second under one unchanged step name (parsing files, function summaries) is
      // drawn about thirty times a second. Anything that changes the words on the line, and the last count of a step, is drawn
      // at once: the engine may go quiet in synchronous work right after it, and the line must then name what is running.
      const sameWords = drawnKey === `${p.phase}\u0000${p.file}`;
      const finished = Number(p.total) > 0 && Number(p.current) >= Number(p.total);
      if (!sameWords || finished || etaAt - drawnAt >= minDrawMs) draw();
      if (!timer && tickMs > 0) {
        timer = setIntervalFn(draw, tickMs);
        // The clock must never be the thing that keeps a finished command alive.
        if (timer && typeof timer.unref === 'function') timer.unref();
      }
    },
    /** Stops the clock and wipes the line. Safe to call twice, and before any update. */
    clear() {
      if (timer) { clearIntervalFn(timer); timer = null; }
      if (tick) { tick.stop(); tick = null; }
      if (last && !plain) stream.write('\r\x1b[K');
      last = null; startedAt = null; drawnAt = -Infinity; drawnKey = null; eta = null; etaOf = createEtaTracker();
    },
  };
}
