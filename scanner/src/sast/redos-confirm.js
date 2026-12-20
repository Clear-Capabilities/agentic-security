// Confirms a suspected catastrophic-backtracking pattern by running it.
//
// A static rule sees a repeated group that can match the same text in more than one way and calls it exponential.
// That is true only when something AFTER the group can fail: an ambiguous group in tail position (`^v(\d+\.)*(\d+)*`)
// succeeds on the first attempt whatever the input, and never backtracks. Rather than model "can the suffix fail",
// this module asks the regex engine: it builds short attack inputs from the pattern's own characters, grows the
// repeated part two characters at a time, and reports the pattern only when one match takes visibly long.
//
// Hard time cap: the experiment runs inside a `node:vm` context with a timeout, which interrupts the regex engine
// itself, so one pattern can never hold the scan longer than CAP_MS. The code the context runs is the constant
// below; the pattern and the inputs are passed as data.
import vm from 'node:vm';

const CAP_MS = 400;          // hard wall-clock cap for one pattern (vm timeout)
const SLOW_MS = 25;          // one match slower than this on an input of under 40 repeated characters is a blow-up
const BUDGET_MS = 250;       // soft budget across all candidates

const EXPERIMENT = `
(function () {
  var started = Date.now();
  for (var i = 0; i < candidates.length; i++) {
    var c = candidates[i];
    var last = 0;
    for (var n = 8; n <= 34; n += 2) {
      var input = c.prefix + c.pump.repeat(n) + c.suffix;
      var t0 = Date.now();
      re.lastIndex = 0;
      re.test(input);
      var dt = Date.now() - t0;
      progress.candidate = i; progress.n = n;
      if (dt >= slowMs) return { confirmed: true, candidate: i, n: n, ms: dt };
      if (n >= 20 && dt === 0 && last === 0) break;
      last = dt;
      if (Date.now() - started > budgetMs) return { confirmed: false, reason: 'budget' };
    }
  }
  // polynomial growth of a high degree needs longer input to show; a quadratic pattern stays well under the threshold here
  for (var j = 0; j < candidates.length && j < 12; j++) {
    var d = candidates[j];
    for (var k = 0; k < longRepeats.length; k++) {
      var long = d.prefix + d.pump.repeat(longRepeats[k]) + d.suffix;
      var t1 = Date.now();
      re.lastIndex = 0;
      progress.candidate = j; progress.n = longRepeats[k] - 2;
      re.test(long);
      var dl = Date.now() - t1;
      if (dl >= slowMs * 4) return { confirmed: true, candidate: j, n: longRepeats[k], ms: dl };
      if (Date.now() - started > budgetMs) return { confirmed: false, reason: 'budget' };
    }
  }
  return { confirmed: false, reason: 'no-slow-input' };
})()
`;
let _script = null;

// Characters the pattern itself can match: its literals and one representative per class escape or range.
function representatives(body) {
  const out = new Set();
  const src = String(body);
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') {
      const e = src[++i];
      if (e === 'd') out.add('0'); else if (e === 'w') out.add('a'); else if (e === 's') out.add(' ');
      else if (e === 'D' || e === 'S') out.add('a'); else if (e === 'W') out.add('-');
      else if (e === 'n') out.add('\n'); else if (e === 't') out.add('\t');
      else if (e && /[^A-Za-z0-9]/.test(e)) out.add(e);
      continue;
    }
    if (c === '.') { out.add('a'); continue; }
    if (/[A-Za-z0-9]/.test(c)) { out.add(c); continue; }
    if (/[\s@\-_:,;=&%#!~<>"'/]/.test(c)) out.add(c);
  }
  for (const m of src.matchAll(/\[\^?([^\]]*)\]/g)) {
    if (/a-z/.test(m[1])) out.add('a');
    if (/A-Z/.test(m[1])) out.add('A');
    if (/0-9/.test(m[1])) out.add('0');
  }
  if (!out.size) out.add('a');
  return [...out].slice(0, 7);
}

function candidatesFor(body) {
  const reps = representatives(body);
  const head = /^\^?((?:[A-Za-z0-9 _\-:/@]|\\[.\-/@])+)/.exec(body);
  const prefixes = new Set(['']);
  if (head) prefixes.add(head[1].replace(/\\/g, ''));
  for (const a of reps) for (const b of reps) if (/[^A-Za-z0-9]/.test(b) && prefixes.size < 6) prefixes.add(a + b);
  const pumps = [];
  for (const a of reps) pumps.push(a);
  for (const a of reps) for (const b of reps) if (a !== b && pumps.length < 30) pumps.push(a + b);
  const suffixes = ['\u0000', '!\n!'];
  const out = [];
  for (const prefix of prefixes) for (const pump of pumps) for (const suffix of suffixes) out.push({ prefix, pump, suffix });
  return out;
}

const _cache = new Map();

/**
 * @param {string} body   the pattern source
 * @param {string} [flags]
 * @returns {{ status: 'confirmed'|'not-confirmed'|'not-executable', detail: string, attack?: {prefix:string,pump:string,repeats:number,ms:number} }}
 */
export function confirmBacktracking(body, flags = '') {
  const key = flags + '/' + body;
  if (_cache.has(key)) return _cache.get(key);
  let re;
  try { re = new RegExp(body, String(flags).replace(/[^imsuy]/g, '')); }
  catch (_) {
    const r = { status: 'not-executable', detail: 'the pattern does not compile in this runtime, so it was not timed' };
    _cache.set(key, r);
    return r;
  }
  const candidates = candidatesFor(body);
  const progress = { candidate: -1, n: 0 };
  let result;
  try {
    if (!_script) _script = new vm.Script(EXPERIMENT);
    const ctx = vm.createContext({ re, candidates, progress, slowMs: SLOW_MS, budgetMs: BUDGET_MS, longRepeats: [400, 1600] });
    const got = _script.runInContext(ctx, { timeout: CAP_MS });
    if (got && got.confirmed) {
      const c = candidates[got.candidate];
      result = { status: 'confirmed', detail: `a generated input of ${c.prefix.length + c.pump.length * got.n + c.suffix.length} characters made one match slow`, attack: { prefix: c.prefix, pump: c.pump, repeats: got.n, ms: got.ms } };
    } else {
      result = { status: 'not-confirmed', detail: got && got.reason === 'budget'
        ? `no generated input was slow within ${BUDGET_MS} ms of trials`
        : `none of ${candidates.length} generated inputs (up to 34 repeats) made the pattern backtrack: the repeated group is in tail position or nothing after it can fail` };
    }
  } catch (e) {
    if (e && e.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') {
      // the cap fired inside a single match: that match is the blow-up
      const c = candidates[progress.candidate + (progress.candidate < 0 ? 1 : 0)] || candidates[0];
      result = { status: 'confirmed', detail: `one match was stopped at the ${CAP_MS} ms cap`, attack: { prefix: c.prefix, pump: c.pump, repeats: progress.n + 2, ms: CAP_MS } };
    } else {
      result = { status: 'not-executable', detail: 'the timing experiment could not run in this runtime' };
    }
  }
  _cache.set(key, result);
  return result;
}

export const _limits = { CAP_MS, SLOW_MS, BUDGET_MS };
