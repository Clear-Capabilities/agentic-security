export const __webpack_esm_id__ = 1794;
export const __webpack_esm_ids__ = [1794];
export const __webpack_esm_modules__ = {

/***/ 11794
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   compileCheck: () => (/* binding */ compileCheck)
/* harmony export */ });
/* unused harmony export checkerFor */
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_os__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(16674);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(75663);
/* harmony import */ var _sandbox_supervise_js__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(74676);
// A compile or syntax check of ONE patched file, beside the original (hunt --propose-fixes).
//
// The patched text and the original text are each written to a throwaway directory and handed to the language's own checker.
// The verdict is the difference: `failed` only on a diagnostic the original did not produce, `passed` only when the patched
// file is accepted outright, and `unavailable` for everything else (no tool, a language with no checker here, or errors the
// original has too, which is what a file whose imports cannot be resolved outside its project looks like). Unavailable is
// never passed.
//
// WHAT RUNS. Only checkers that do not execute the code they read: Python's parser, `node --check`, and GHC with `-fno-code`
// on a file that uses no compile-time evaluation (a Template Haskell splice runs code in the compiler, so such a file is
// refused). TypeScript has no checker here: the project's own compiler is project code, and running it belongs to the test
// run and its isolation. The tool gets an allow-listed environment and a time limit.





const DEFAULT_TIMEOUT_MS = 60_000;
const KEEP = /^(PATH|LANG|LC_[A-Z_]+|TZ)$/;
// `compile` to a code object, never run: parsing alone accepts source the compiler rejects (a `return` at module level, a
// `nonlocal` with no enclosing binding, `await` outside a coroutine). `dont_inherit` keeps this process's own future flags out.
const PY_PARSE = 'import sys\nsrc=open(sys.argv[1],encoding="utf-8",errors="replace").read()\ncompile(src, sys.argv[1], "exec", dont_inherit=True)';
const COMPILE_TIME_CODE = /\{-#\s*LANGUAGE[^#]*\b(?:TemplateHaskell|TemplateHaskellQuotes|QuasiQuotes)\b|\$\(|\$\$\(|\[\w*\|/;

/** @returns {{tool:string,depth:string,cmd:string,args:(file:string)=>string[]}|{unavailable:string}} */
// The file name comes from a finding. Only its last segment is used, normalised, and a name holding a NUL or a separator after
// that is refused, so the extension that picks the tool is the extension of the file that gets written.
const safeName = (file) => { const n = node_path__WEBPACK_IMPORTED_MODULE_2__.basename(node_path__WEBPACK_IMPORTED_MODULE_2__.normalize(String(file ?? '').normalize('NFC'))); return !n || n === '.' || n === '..' || /[\0/\\]/.test(n) ? null : n; };

function checkerFor(file, text = '') {
  const name = safeName(file);
  if (!name) return { unavailable: 'the file name is not usable' };
  const dot = name.lastIndexOf('.');
  const ext = dot > 0 ? name.slice(dot).toLowerCase() : '';
  if (ext === '.py') return { tool: 'python3 (compile, not run)', depth: 'syntax', cmd: 'python3', args: (f) => ['-I', '-c', PY_PARSE, f] };
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') return { tool: 'node --check', depth: 'syntax', cmd: process.execPath, args: (f) => ['--check', f] };
  if (ext === '.hs') {
    if (COMPILE_TIME_CODE.test(String(text))) return { unavailable: 'the file uses compile-time evaluation (Template Haskell or a quasi-quote), which runs code in the compiler' };
    return { tool: 'ghc -fno-code', depth: 'type', cmd: 'ghc', args: (f) => ['-fno-code', '-v0', '-ignore-dot-ghci', f] };
  }
  if (ext === '.ts' || ext === '.tsx' || ext === '.jsx') return { unavailable: `no checker is run for ${ext} files: the project's own compiler is project code (use --run-tests)` };
  return { unavailable: `no checker for ${ext || 'this file type'}` };
}

// One diagnostic per line that names the file, with the path and position removed so the same error at a shifted line compares equal.
const diagnostics = (output, dir) => {
  const seen = new Set();
  for (const raw of String(output).split('\n')) {
    const l = raw.split(dir).join('').replace(/\b\d+(?::\d+)?(?:-\d+(?::\d+)?)?\b/g, 'N').replace(/\s+/g, ' ').trim();
    if (l && /error|Error|SyntaxError|rror:/.test(l)) seen.add(l.slice(0, 300));
  }
  return seen;
};

/**
 * @param {{file:string, original:string, patched:string, timeoutMs?:number, spawn?:Function}} o
 * @returns {Promise<{status:'passed'|'failed'|'unavailable', tool:string|null, depth?:string, reason:string|null, newDiagnostics?:string[]}>}
 */
async function compileCheck({ file, original, patched, timeoutMs = DEFAULT_TIMEOUT_MS, spawn = _sandbox_supervise_js__WEBPACK_IMPORTED_MODULE_3__/* .superviseSpawn */ .u }) {
  const spec = checkerFor(file, `${original}\n${patched}`);
  if (spec.unavailable) return { status: 'unavailable', tool: null, reason: spec.unavailable };
  const work = await node_fs__WEBPACK_IMPORTED_MODULE_0__.promises.mkdtemp(node_path__WEBPACK_IMPORTED_MODULE_2__.join(node_os__WEBPACK_IMPORTED_MODULE_1__.tmpdir(), 'compile-check-'));
  const env = { HOME: work, TMPDIR: work };
  for (const [k, v] of Object.entries(process.env)) if (KEEP.test(k)) env[k] = v;
  try {
    const one = async (label, text) => {
      const dir = node_path__WEBPACK_IMPORTED_MODULE_2__.join(work, label); await node_fs__WEBPACK_IMPORTED_MODULE_0__.promises.mkdir(dir);
      const f = node_path__WEBPACK_IMPORTED_MODULE_2__.join(dir, safeName(file)); await node_fs__WEBPACK_IMPORTED_MODULE_0__.promises.writeFile(f, String(text));
      const r = await spawn(spec.cmd, spec.args(f), { cwd: dir, env, timeoutMs, maxOutputBytes: 4 * 1024 * 1024 });
      return { ...r, dir, out: `${r.stdout || ''}\n${r.stderr || ''}` };
    };
    const after = await one('patched', patched);
    if (after.spawnError) return { status: 'unavailable', tool: spec.tool, reason: /ENOENT/.test(after.spawnError) ? `${spec.cmd === process.execPath ? 'node' : spec.cmd} is not installed` : `the checker could not start: ${after.spawnError}` };
    if (after.timedOut) return { status: 'unavailable', tool: spec.tool, reason: 'the checker hit its time limit' };
    if (after.exitCode === 0) return { status: 'passed', tool: spec.tool, depth: spec.depth, reason: null };
    const before = await one('original', original);
    if (before.spawnError || before.timedOut) return { status: 'unavailable', tool: spec.tool, reason: 'the original file could not be checked for comparison' };
    const was = diagnostics(before.out, before.dir);
    const fresh = [...diagnostics(after.out, after.dir)].filter((d) => !was.has(d));
    if (before.exitCode === 0 || fresh.length) return { status: 'failed', tool: spec.tool, depth: spec.depth, reason: `${spec.tool} rejects the patched file${before.exitCode === 0 ? ' and accepts the original' : ' with an error the original does not have'}: ${(fresh[0] || after.out.trim().split('\n').pop() || '').slice(0, 200)}`, newDiagnostics: fresh };
    return { status: 'unavailable', tool: spec.tool, reason: `${spec.tool} stops on errors the original file has too (its imports do not resolve outside the project), so the rewrite was not checked` };
  } finally { await node_fs__WEBPACK_IMPORTED_MODULE_0__.promises.rm(work, { recursive: true, force: true }); }
}


/***/ }

};
