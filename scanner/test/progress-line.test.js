// The scan's terminal progress line: its text, its clock, and that it stops.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatElapsed, formatMemory, formatProgressLine, createProgressLine } from '../src/pipeline/progress-line.js';

test('elapsed time and memory are formatted for a glance', () => {
  assert.equal(formatElapsed(0), '0:00');
  assert.equal(formatElapsed(7400), '0:07');
  assert.equal(formatElapsed(205000), '3:25');
  assert.equal(formatElapsed(3729000), '1:02:09');
  assert.equal(formatMemory(612 * 1048576), '612 MB');
  assert.equal(formatMemory(3.4 * 1024 * 1048576), '3.4 GB');
});

test('the line shows stage, count, step, clock and memory; a stage with no total shows no count', () => {
  assert.equal(formatProgressLine({ phase: 'SCA', current: 120, total: 421, file: 'Advisory details' }, { elapsedMs: 14000, memoryBytes: 612 * 1048576 }),
    '[SCA] 120/421 Advisory details  0:14  612 MB');
  assert.equal(formatProgressLine({ phase: 'SCA', current: 0, total: 0, file: 'Known-exploited catalog (KEV)' }, { elapsedMs: 2000 }),
    '[SCA] Known-exploited catalog (KEV)  0:02');
});

test('a narrow terminal shortens the step name, never the stage, count, clock or memory', () => {
  const line = formatProgressLine({ phase: 'Scanning', current: 10, total: 9000, file: 'a-very-long-file-name-that-does-not-fit-in-the-terminal.component.tsx' }, { elapsedMs: 5000, memoryBytes: 2048 * 1048576, columns: 50 });
  assert.ok(line.length <= 49, `${line.length}: ${line}`);
  assert.ok(line.startsWith('[Scanning] 10/9000 a-very'), line);
  assert.ok(line.endsWith('…  0:05  2.0 GB'), line);
  const tiny = formatProgressLine({ phase: 'Scanning', current: 10, total: 9000, file: 'x.js' }, { elapsedMs: 5000, memoryBytes: 2048 * 1048576, columns: 34 });
  assert.equal(tiny, '[Scanning] 10/9000  0:05  2.0 GB');
});

function harness() {
  const out = []; let t = 1000; let tick = null; let cleared = 0; let unref = 0;
  const line = createProgressLine({
    stream: { write: (s) => out.push(s), columns: 0 }, now: () => t, memory: () => 100 * 1048576,
    setIntervalFn: (fn) => { tick = fn; return { unref: () => { unref++; } }; }, clearIntervalFn: () => { cleared++; tick = null; },
  });
  return { line, out, advance: (ms) => { t += ms; }, fire: () => tick && tick(), state: () => ({ cleared, unref, ticking: !!tick }) };
}

test('while the engine is silent the clock still moves, on a timer that cannot keep the process alive', () => {
  const h = harness();
  h.line.update({ phase: 'SCA', current: 3, total: 9, file: 'Registry metadata' });
  assert.equal(h.out.at(-1), '\r[SCA] 3/9 Registry metadata  0:00  100 MB\x1b[K');
  assert.deepEqual(h.state(), { cleared: 0, unref: 1, ticking: true });
  h.advance(5000); h.fire();
  assert.equal(h.out.at(-1), '\r[SCA] 3/9 Registry metadata  0:05  100 MB\x1b[K');
  h.line.update({ phase: 'SCA', current: 4, total: 9, file: 'Registry metadata' });
  assert.equal(h.state().unref, 1, 'one timer for the whole scan');
});

test('clear stops the clock and wipes the line; nothing is drawn after it, and clearing twice or first is harmless', () => {
  const h = harness();
  h.line.clear();
  assert.equal(h.out.length, 0);
  h.line.update({ phase: 'Scanning', current: 1, total: 2, file: 'a.js' });
  h.line.clear();
  assert.equal(h.out.at(-1), '\r\x1b[K');
  assert.deepEqual(h.state(), { cleared: 1, unref: 1, ticking: false });
  const n = h.out.length;
  h.fire(); h.line.clear();
  assert.equal(h.out.length, n);
});

test('memory is read at most twice a second however often the engine reports', () => {
  let reads = 0; let t = 0;
  const line = createProgressLine({ stream: { write() {} }, now: () => t, memory: () => { reads++; return 1; }, tickMs: 0 });
  for (let i = 0; i < 5000; i++) { t += 1; line.update({ phase: 'Scanning', current: i, total: 5000, file: 'f' }); }
  assert.ok(reads >= 9 && reads <= 11, `reads ${reads}`);
});

test('a time-left estimate appears only for a large counted step that has run a while, and counts down between updates', async () => {
  const { createEtaTracker } = await import('../src/pipeline/progress-line.js');
  const eta = createEtaTracker(); const p = (current, total = 1000, phase = 'Deep analysis') => ({ phase, current, total, file: 'Tracing data flows' });
  assert.equal(eta(p(0), 0), null);
  assert.equal(eta(p(100), 1000), null, 'too early to say');
  assert.equal(eta(p(250), 5000), 15000, '250 in 5 s leaves 750 at the same rate');
  assert.equal(eta(p(990), 19800), null, 'nearly done: no estimate');
  assert.equal(eta(p(1000), 20000), null);
  // A new step of the same size starts its own estimate: the count went back down.
  assert.equal(eta(p(10), 20100), null);
  assert.equal(eta(p(510), 30100), 9800);
  // A small or uncounted step never gets one.
  const small = createEtaTracker();
  small({ phase: 'Annotating', current: 1, total: 52 }, 0);
  assert.equal(small({ phase: 'Annotating', current: 20, total: 52 }, 60000), null);
  assert.equal(small({ phase: 'SCA', current: 0, total: 0 }, 70000), null);

  const h = harness();
  h.line.update(p(0)); h.advance(5000); h.line.update(p(250));
  assert.equal(h.out.at(-1), '\r[Deep analysis] 250/1000 Tracing data flows  0:05  ~0:15 left  100 MB\x1b[K');
  h.advance(4000); h.fire();
  assert.equal(h.out.at(-1), '\r[Deep analysis] 250/1000 Tracing data flows  0:09  ~0:11 left  100 MB\x1b[K');
});

test('a fast counter under one step name is drawn about thirty times a second; new words and the last count are drawn at once', () => {
  const h = harness();
  for (let i = 1; i <= 1000; i++) { h.advance(1); h.line.update({ phase: 'Program model', current: i, total: 1000, file: 'Parsing files' }); }
  assert.ok(h.out.length >= 28 && h.out.length <= 34, `draws ${h.out.length}`);
  assert.ok(h.out.at(-1).startsWith('\r[Program model] 1000/1000 Parsing files'), 'the last count is shown');
  const n = h.out.length;
  h.line.update({ phase: 'Program model', current: 0, total: 0, file: 'Building the call graph' });
  assert.equal(h.out.length, n + 1, 'a new step name is drawn with no delay');
  // A stage that names a different file on every update is drawn every time, as before.
  for (let i = 1; i <= 50; i++) h.line.update({ phase: 'Scanning', current: i, total: 900, file: `f${i}.js` });
  assert.equal(h.out.length, n + 51);
});

// ---- The clock on a second thread: the line keeps moving while the main thread is inside one long call ----
test('progress-ticker: during synchronous work the second thread redraws the line with a moving clock, in the same words formatProgressLine uses', async () => {
  const fs = await import('node:fs'); const os = await import('node:os'); const path = await import('node:path');
  const { spawnSync } = await import('node:child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'progress-ticker-'));
  try {
    const mod = new URL('../src/pipeline/progress-line.js', import.meta.url).href;
    const script = (plain) => `
      import fs from 'node:fs';
      import { createProgressLine } from ${JSON.stringify(mod)};
      const fd = fs.openSync(process.argv[2], 'w');
      const stream = { fd, columns: 60, write: (s) => fs.writeSync(fd, s) };
      const line = createProgressLine({ stream, ticker: true, plain: ${plain}, tickMs: 200, heartbeatMs: 700 });
      line.update({ phase: 'Program model', current: 0, total: 0, file: 'Reading type information for a project with a long name' });
      await new Promise((r) => setTimeout(r, 400));
      const end = Date.now() + 2600; let x = 0; while (Date.now() < end) x += Math.sqrt(x + 1);
      line.clear(); fs.closeSync(fd);`;
    const run = (plain, name) => {
      const file = path.join(dir, `${name}.mjs`); const out = path.join(dir, `${name}.out`);
      fs.writeFileSync(file, script(plain));
      const r = spawnSync(process.execPath, [file, out], { encoding: 'utf8', timeout: 30_000 });
      assert.equal(r.status, 0, r.stderr);
      return fs.readFileSync(out, 'utf8');
    };
    // On a terminal: redrawn in place while the loop runs. The main thread drew once (0:00); every later clock is the thread's.
    const frames = run(false, 'tty').split('\r').map((f) => f.replace(/\x1b\[K/g, '')).filter(Boolean);
    const clocks = frames.map((f) => (f.match(/ {2}(\d+:\d\d) {2}\d+(?:\.\d)? (?:MB|GB)$/) || [])[1]);
    assert.ok(clocks.every(Boolean), `every frame carries a clock and a memory figure: ${JSON.stringify(frames)}`);
    assert.ok(new Set(clocks).size >= 2 && clocks.includes('0:02'), `the clock moved during synchronous work: ${clocks.join(' ')}`);
    for (const f of frames) {
      assert.ok(f.length <= 59, `a frame fits the terminal: ${f.length}`);
      const [, clock, mem] = f.match(/ {2}(\d+:\d\d) {2}(\d+(?:\.\d)? (?:MB|GB))$/);
      const [m, s] = clock.split(':').map(Number);
      const same = formatProgressLine({ phase: 'Program model', file: 'Reading type information for a project with a long name' }, { elapsedMs: (m * 60 + s) * 1000, memoryBytes: mem.endsWith('GB') ? parseFloat(mem) * 1073741824 : parseFloat(mem) * 1048576, columns: 60 });
      assert.equal(f, same, 'the thread writes exactly what the main thread would');
    }
    // In a log: nothing is redrawn, whole lines now and then.
    const plain = run(true, 'plain');
    assert.ok(!plain.includes('\r') && !plain.includes('\x1b'));
    const lines = plain.split('\n').filter(Boolean);
    assert.ok(lines.length >= 2 && lines.length <= 5, `a few heartbeat lines, got ${lines.length}`);
    for (const l of lines) assert.match(l, /^agentic-security: still working {2}\[Program model\] Reading type information for a project with a long name {2}\d+:\d\d {2}\d+ MB$/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('progress-ticker: an injected stream starts no thread, and clearing twice or before any update is safe with one', async () => {
  const writes = [];
  const line = createProgressLine({ stream: { write: (s) => writes.push(s), columns: 0 }, tickMs: 0 });
  line.clear(); line.update({ phase: 'A', file: 'b' }); line.clear(); line.clear();
  assert.equal(writes.length, 2);
  // with the thread: started on the first update, stopped by clear, and never the thing that keeps the process alive
  const fs = await import('node:fs'); const os = await import('node:os'); const path = await import('node:path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'progress-ticker-')); const fd = fs.openSync(path.join(dir, 'out'), 'w');
  try {
    const threaded = createProgressLine({ stream: { fd, write: () => {}, columns: 0 }, ticker: true, tickMs: 50 });
    threaded.clear(); threaded.update({ phase: 'A', file: 'b' }); threaded.clear(); threaded.clear();
    threaded.update({ phase: 'A', file: 'c' }); // left running on purpose: the test process must still exit
  } finally { fs.closeSync(fd); fs.rmSync(dir, { recursive: true, force: true }); }
});
