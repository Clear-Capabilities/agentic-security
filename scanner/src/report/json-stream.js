// Streamed JSON (review M08). A report was serialised with `JSON.stringify(report, null, 2)` into one string and then written, so the
// whole text sat in memory beside the object, and a report whose text passes V8's string limit (about 512 M characters) failed with
// "Invalid string length" instead of being written. `jsonChunks` yields the same text in pieces: the concatenation of its pieces is
// byte-for-byte `JSON.stringify(value, null, indent)` (toJSON methods, skipped undefined and function members, `null` for them in
// arrays, boxed primitives, and a TypeError on a cycle, as the built-in does). `writeJsonFile` and `jsonBatches` write or hand out those
// pieces in batches, so the largest string held at once is one batch or one leaf value.
import fs from 'node:fs';

const BATCH = 1 << 20; // characters per write

function isSkipped(v) { return v === undefined || typeof v === 'function' || typeof v === 'symbol'; }

function unwrap(holderKey, v) {
  if (v !== null && typeof v === 'object' && typeof v.toJSON === 'function') v = v.toJSON(holderKey);
  else if (typeof v === 'bigint' && typeof BigInt.prototype.toJSON === 'function') v = v.toJSON(holderKey);
  if (v instanceof Number || v instanceof String || v instanceof Boolean) v = v.valueOf();
  return v;
}

/** The pieces of `JSON.stringify(value, null, indent)`, in order. */
export function* jsonChunks(value, indent = 2) {
  const gap = typeof indent === 'number' ? ' '.repeat(Math.max(0, Math.min(10, Math.floor(indent)))) : String(indent ?? '').slice(0, 10);
  const stack = [];
  function* walk(v, depth) {
    if (v === null || typeof v !== 'object') { yield JSON.stringify(v); return; }
    if (stack.includes(v)) throw new TypeError('Converting circular structure to JSON');
    stack.push(v);
    const inner = gap ? '\n' + gap.repeat(depth + 1) : '';
    const close = gap ? '\n' + gap.repeat(depth) : '';
    if (Array.isArray(v)) {
      if (v.length === 0) yield '[]';
      else {
        yield '[';
        for (let i = 0; i < v.length; i++) {
          yield (i ? ',' : '') + inner;
          const e = unwrap(String(i), v[i]);
          if (isSkipped(e)) yield 'null'; else yield* walk(e, depth + 1);
        }
        yield close + ']';
      }
    } else {
      let first = true;
      for (const k of Object.keys(v)) {
        const e = unwrap(k, v[k]);
        if (isSkipped(e)) continue;
        yield (first ? '{' : ',') + inner + JSON.stringify(k) + (gap ? ': ' : ':');
        first = false;
        yield* walk(e, depth + 1);
      }
      yield first ? '{}' : close + '}';
    }
    stack.pop();
  }
  const top = unwrap('', value);
  if (isSkipped(top)) return; // JSON.stringify returns undefined: nothing to write
  yield* walk(top, 0);
}

/** The pieces joined into batches of about a million characters, `suffix` appended to the last. */
export function* jsonBatches(value, { indent = 2, suffix = '' } = {}) {
  let buf = '';
  for (const c of jsonChunks(value, indent)) {
    buf += c;
    if (buf.length >= BATCH) { yield buf; buf = ''; }
  }
  if (suffix) buf += suffix;
  if (buf) yield buf;
}

/**
 * Write `value` as JSON to `file`, a batch at a time. `flags` and `mode` are passed to the open (the state writer passes its
 * no-follow flags), `suffix` is appended (a trailing newline), and `hmac` (a crypto Hmac or Hash) is updated with exactly the bytes
 * written, so a signature over the file needs no second copy of it. Returns the number of bytes written.
 */
export function writeJsonFile(file, value, { indent = 2, flags = 'w', mode = 0o644, suffix = '', hmac = null } = {}) {
  const fd = fs.openSync(file, flags, mode);
  let bytes = 0;
  try {
    for (const s of jsonBatches(value, { indent, suffix })) {
      const b = Buffer.from(s, 'utf8');
      if (hmac) hmac.update(b);
      let off = 0;
      while (off < b.length) off += fs.writeSync(fd, b, off, b.length - off);
      bytes += b.length;
    }
  } finally { fs.closeSync(fd); }
  return bytes;
}
