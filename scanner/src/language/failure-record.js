// One record shape for "an analysis stage could not process its input".
//
// A rule family, a module or a manifest that fails is never replaced by an empty successful result: it becomes a record that names the
// stage, the message, what the stage expected and what it received (when the failure is a malformed value at a boundary) and the full
// stack, so the report's diagnostics say where it failed. The stack is text an operator may paste into an issue, so no frame keeps an
// absolute host path: a path under the scanned project is made relative to it, a path under the scanner's own install is shown as
// `<scanner>/..`, and any other absolute path keeps only its file name.
//
// Pure: no file is read and nothing is written.

import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const MAX_FRAMES = 40;
const MAX_MESSAGE = 2000;

// The directory that holds the running scanner: `scanner/` when run from source (this file is src/language/), the bundle's directory when bundled.
function scannerRoot() {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const m = /^(.*?)[\\/]src[\\/]language$/.exec(here);
    return (m ? m[1] : here).replace(/\\/g, '/');
  } catch { return null; }
}
const SCANNER_ROOT = scannerRoot();

const norm = (p) => String(p || '').replace(/\\/g, '/').replace(/\/+$/, '');

/** Rewrite every absolute path in `text` (plain or `file://`) so no host directory is left in it. */
export function redactPaths(text, root = null) {
  const r = root ? norm(path.resolve(String(root))) : null;
  const s = SCANNER_ROOT ? norm(SCANNER_ROOT) : null;
  const rewrite = (abs) => {
    const p = norm(abs);
    if (r && (p === r || p.startsWith(r + '/'))) return p === r ? '.' : p.slice(r.length + 1);
    if (s && (p === s || p.startsWith(s + '/'))) return p === s ? '<scanner>' : `<scanner>/${p.slice(s.length + 1)}`;
    return `<host>/${p.split('/').filter(Boolean).pop() || ''}`;
  };
  return String(text == null ? '' : text)
    .replace(/file:\/\/(\/[^\s():]+|\/[A-Za-z]:\/[^\s()]+?)(?=[:)\s]|$)/g, (_, p) => rewrite(decodeURIComponent(p)))
    // A POSIX absolute path of at least two segments, or a Windows drive path. One flat character class per alternative (no nested repetition);
    // the callback then requires two segments, so a lone `/` or an operator like `</>` is not a path.
    .replace(/(?<![\w.<>~/-])(\/[\w.@+~/-]+|[A-Za-z]:[\\/][\w.@+~\\/-]+)/g, (m) => (m.split(/[\\/]/).filter(Boolean).length >= 2 ? rewrite(m) : m));
}

const typeName = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : v instanceof Map ? 'map' : v instanceof Set ? 'set' : typeof v);

/**
 * A typed error for a value of the wrong shape at a stage boundary. Thrown (or recorded) where the value is read, so the record
 * says which stage, which field, what was expected and what arrived, never the name of a local variable.
 */
export class BoundaryTypeError extends TypeError {
  constructor(stage, field, expected, received) {
    super(`${stage}: ${field} must be ${expected}, received ${typeName(received)}`);
    this.name = 'BoundaryTypeError';
    this.stage = stage; this.field = field; this.expected = expected; this.received = typeName(received);
  }
}

/**
 * @param {unknown} err
 * @param {{root?: string|null, stage?: string|null, file?: string|null}} [ctx]
 * @returns {{stage: string|null, name: string, message: string, expected: string|null, received: string|null, file: string|null, location: string|null, stack: string[]}}
 */
export function describeFailure(err, ctx = {}) {
  const root = ctx.root || null;
  const e = err && typeof err === 'object' ? err : null;
  const message = redactPaths(String((e && e.message) || err), root).slice(0, MAX_MESSAGE);
  const raw = e && typeof e.stack === 'string' ? e.stack.split('\n') : [];
  const frames = raw.filter((l) => /^\s*at\s/.test(l)).slice(0, MAX_FRAMES).map((l) => redactPaths(l.trim(), root));
  return {
    stage: (e && e.stage) || ctx.stage || null,
    name: (e && e.name) || 'Error',
    message,
    expected: (e && e.expected) || null,
    received: (e && e.received) || null,
    file: ctx.file ? norm(ctx.file) : null,
    // the first frame: where it was thrown, already free of host paths
    location: frames.length ? frames[0].replace(/^at\s+/, '') : null,
    stack: frames,
  };
}

export const _internals = { typeName, scannerRoot };
