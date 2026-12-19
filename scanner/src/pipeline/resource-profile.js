// What a scan may spend, sized to the machine it runs on.
//
// The JavaScript heap ceiling is decided before the scan starts (pipeline/heap-ceiling.js) and follows the machine's memory,
// so the heap limit this process has is the one number that says how much room there is. Everything here is derived from it,
// which keeps one rule: a small machine keeps small numbers, a large one is not held to them.
//
// Only speed and resource use are sized here. Nothing in this file may change what a scan finds: the same project gives the
// same findings on an 8 GB laptop and a 128 GB workstation.
//
//   AGENTIC_SECURITY_NET_CONCURRENCY=<n>   parallel advisory and registry lookups (1 to 64), overriding the derived number
import * as v8 from 'node:v8';

export const MIN_NET_CONCURRENCY = 8;
export const MAX_NET_CONCURRENCY = 48;

/**
 * Parallel network lookups for the dependency stage. A registry reply is parsed in memory and one npm reply can be several
 * megabytes, so the number in flight is tied to the heap: one lookup per 256 MB of heap limit, 8 at least and 48 at most
 * (a default 4 GB heap gives 16, which is what every scan used before this was sized).
 */
export function networkConcurrency({ heapLimitBytes = v8.getHeapStatistics().heap_size_limit, env = process.env } = {}) {
  const raw = env.AGENTIC_SECURITY_NET_CONCURRENCY;
  if (raw !== undefined && String(raw).trim() !== '') {
    const n = Math.floor(Number(raw));
    if (Number.isFinite(n) && n >= 1) return Math.min(64, n);
  }
  const derived = Math.floor(Number(heapLimitBytes) / (256 * 1048576));
  if (!Number.isFinite(derived)) return 16;
  return Math.max(MIN_NET_CONCURRENCY, Math.min(MAX_NET_CONCURRENCY, derived));
}

/** Runs fn over items with at most `limit` in flight. A slow item never holds the others; onDone(count) fires after each one. */
export async function runPool(items, limit, fn, onDone = null) {
  let next = 0; let done = 0;
  const run = async () => {
    while (next < items.length) {
      const it = items[next++];
      try { await fn(it); } finally { done++; if (onDone) { try { onDone(done); } catch { /* a progress callback never fails the work */ } } }
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, run));
}
