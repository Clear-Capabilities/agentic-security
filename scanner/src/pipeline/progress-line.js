// The one-line scan progress display written to a terminal.
//
// A scan has stages that report thousands of updates a second (one per file) and stages that wait on the network and report
// nothing for seconds. A line that only changes when the engine speaks reads as a hang during the second kind, so this line
// carries a clock (time since the scan started) and the memory the process holds, and redraws itself once a second while
// the engine is waiting. Synchronous work cannot be interrupted by a timer: there the line shows what was last reported,
// which is why the engine names each long synchronous step before it starts.
//
// Only ever attached to a terminal. The caller checks isTTY; nothing here writes to a pipe or a log.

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
export function formatProgressLine(p, { elapsedMs = null, memoryBytes = null, columns = 0 } = {}) {
  const phase = String((p && p.phase) || '');
  // Counts are whole and never negative, whatever a caller passes.
  const whole = (v) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n > 0 ? n : 0; };
  const total = whole(p && p.total);
  const count = total ? ` ${whole(p.current)}/${total}` : '';
  let label = String((p && p.file) || '').replace(/[\r\n\t]+/g, ' ');
  const tail = [elapsedMs === null ? '' : formatElapsed(elapsedMs), memoryBytes === null ? '' : formatMemory(memoryBytes)].filter(Boolean);
  const suffix = tail.length ? `  ${tail.join('  ')}` : '';
  const head = `[${phase}]${count}`;
  if (columns > 0) {
    const room = columns - 1 - head.length - suffix.length - 1;
    if (room < 4) label = '';
    else if (label.length > room) label = `${label.slice(0, room - 1)}…`;
  }
  return `${head}${label ? ` ${label}` : ''}${suffix}`;
}

export function createProgressLine({
  stream = process.stderr,
  now = Date.now,
  memory = () => process.memoryUsage.rss(),
  tickMs = 1000,
  memoryEveryMs = 500,
  setIntervalFn = setInterval,
  clearIntervalFn = clearInterval,
} = {}) {
  let startedAt = null; let last = null; let timer = null; let mem = null; let memAt = -Infinity;
  const draw = () => {
    if (!last) return;
    const t = now();
    // Reading the process's memory is a system call; a per-file stage would make it thousands of times a second.
    if (t - memAt >= memoryEveryMs) { try { mem = memory(); } catch { mem = null; } memAt = t; }
    stream.write(`\r${formatProgressLine(last, { elapsedMs: t - startedAt, memoryBytes: mem, columns: stream.columns || 0 })}\x1b[K`);
  };
  return {
    update(p) {
      if (startedAt === null) startedAt = now();
      last = p;
      draw();
      if (!timer && tickMs > 0) {
        timer = setIntervalFn(draw, tickMs);
        // The clock must never be the thing that keeps a finished command alive.
        if (timer && typeof timer.unref === 'function') timer.unref();
      }
    },
    /** Stops the clock and wipes the line. Safe to call twice, and before any update. */
    clear() {
      if (timer) { clearIntervalFn(timer); timer = null; }
      if (last) stream.write('\r\x1b[K');
      last = null; startedAt = null;
    },
  };
}
