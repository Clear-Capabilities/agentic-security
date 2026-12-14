// source-asset.js: find a non-JavaScript file that ships in `src/` (a Python helper, a JSON table) from a module that may be
// running either from the source tree or from the built bundle.
//
// The bundler copies no such file into `dist/`, and inside the bundle `import.meta.url` is the bundle's own directory. A path
// built relative to the source module therefore pointed at nothing once bundled, and the callers' fallbacks hid it: the Python
// parser dropped to its regex fallback (no interprocedural taint in any published Python scan) and the dependency guard read an
// empty popular-package list. The published package ships `src/`, so the bundle reads the file from there.
import * as fs from 'node:fs';
import * as path from 'node:path';

/**
 * @param {string} here  the calling module's directory (`path.dirname(fileURLToPath(import.meta.url))`)
 * @param {string} rel   the file's path under `src/`, e.g. `ir/parser-py.helper.py`
 * @param {string} [besideRel]  the path relative to `here` in the source tree (default: the file's base name, beside the caller)
 * @returns {string} the first candidate that exists; the source-tree candidate when none does, so the caller's own missing-file
 *   handling still reports it
 */
export function sourceAssetPath(here, rel, besideRel = path.basename(rel)) {
  const beside = path.resolve(here, besideRel);
  // Called once per module at load time to fix a constant path, never per request: the sync check is deliberate.
  if (fs.existsSync(beside)) return beside; // agentic-security-ignore: dos-sync-io
  for (const up of [['..', 'src'], ['src']]) {
    const c = path.resolve(here, ...up, rel);
    if (fs.existsSync(c)) return c;
  }
  return beside;
}
