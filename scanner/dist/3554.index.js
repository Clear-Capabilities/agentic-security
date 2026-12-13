export const __webpack_esm_id__ = 3554;
export const __webpack_esm_ids__ = [3554];
export const __webpack_esm_modules__ = {

/***/ 63554
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   Sz: () => (/* binding */ scopeUnits),
/* harmony export */   changedLinesSince: () => (/* binding */ changedLinesSince)
/* harmony export */ });
/* unused harmony exports isSafeRef, parseChangedLines */
/* harmony import */ var node_child_process__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(86564);
/* harmony import */ var _util_git_hardening_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(78844);
//
// Change scope: the functions a set of edits touched, so a hunt can examine those and nothing else.
//
// WHY THIS EXISTS. The per-function hunt costs one model call per function, which is tens of dollars for a whole repository
// and cents for a pull request. Examined on every change, each function is looked at when it is written or edited, which is
// before anyone else reads it.
//
// WHAT IS IN SCOPE. A function is in scope when one of its own lines changed, or a line of a project function it calls did:
// a verdict is conditional on the function's text and on what it calls (units.js), so both make an earlier verdict stale.
// Everything else is out of scope and is reported as such, never as clean.
//
// A FAILURE TO READ THE CHANGE IS AN ERROR, NOT A WIDER SCOPE. If the reference cannot be resolved the caller stops: falling
// back to the whole repository would spend a budget nobody asked to spend, and falling back to nothing would read as clean.



/** A reference git can resolve and that cannot be read as an option. */
const isSafeRef = (ref) => typeof ref === 'string' && /^[A-Za-z0-9_][A-Za-z0-9_./@^~{}-]{0,199}$/.test(ref) && !ref.includes('..');

/** Parse `git diff --unified=0` output into `{ file: [[from, to], ...] }` over the NEW side's line numbers. */
function parseChangedLines(diffText) {
  const out = {};
  let file = null;
  for (const l of String(diffText || '').split('\n')) {
    if (l.startsWith('+++ ')) { const p = l.slice(4).trim(); file = p === '/dev/null' ? null : p.replace(/^b\//, '').replace(/^"(.*)"$/, '$1'); continue; }
    const m = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(l);
    if (!m || !file) continue;
    const start = Number(m[1]); const count = m[2] === undefined ? 1 : Number(m[2]);
    // A pure deletion has no new lines: the lines on either side of where it was are what changed meaning.
    const range = count === 0 ? [Math.max(1, start), start + 1] : [start, start + count - 1];
    (out[file] ||= []).push(range);
  }
  return out;
}

/**
 * The lines changed in `rootDir` since `ref`: committed since the merge base, staged, unstaged, and files git does not track
 * yet (a new file is changed from its first line to its last). Paths are relative to `rootDir`.
 * Returns `{ ok: true, ref, base, changed, files }` or `{ ok: false, reason }`.
 */
function changedLinesSince(rootDir, ref, { exec = node_child_process__WEBPACK_IMPORTED_MODULE_0__.execFileSync } = {}) {
  if (!isSafeRef(ref)) return { ok: false, reason: `'${String(ref).slice(0, 60)}' is not a usable git reference` };
  const run = (args) => exec('git', (0,_util_git_hardening_js__WEBPACK_IMPORTED_MODULE_1__/* .hardenGitArgs */ .Ax)(args), { cwd: rootDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], env: (0,_util_git_hardening_js__WEBPACK_IMPORTED_MODULE_1__/* .hardenGitEnv */ .Si)(), maxBuffer: 256 * 1024 * 1024 });
  let base;
  try { base = String(run(['merge-base', ref, 'HEAD'])).trim(); } catch (e) { return { ok: false, reason: `git could not find a common ancestor of '${ref}' and HEAD (${String(e?.message || e).split('\n')[0]})` }; }
  if (!/^[0-9a-f]{7,64}$/.test(base)) return { ok: false, reason: `git gave no common ancestor for '${ref}'` };
  let changed; let untracked;
  try {
    changed = parseChangedLines(run(['diff', '--unified=0', '--no-textconv', '--no-ext-diff', '--no-renames', '--relative', base, '--']));
    untracked = String(run(['ls-files', '--others', '--exclude-standard', '-z'])).split('\0').filter(Boolean);
  } catch (e) { return { ok: false, reason: `git diff against ${base.slice(0, 12)} failed (${String(e?.message || e).split('\n')[0]})` }; }
  for (const f of untracked) changed[f] = [[1, Number.MAX_SAFE_INTEGER]];
  return { ok: true, ref, base, changed, files: Object.keys(changed).sort() };
}

const overlaps = (ranges, from, to) => (ranges || []).some(([a, b]) => a <= to && b >= from);

/**
 * Split units by a change. Returns `{ inScope, outOfScope, why }`, where `why[unit.id]` is `'changed'` or `'calls-changed'`.
 * Order is kept.
 */
function scopeUnits(units, changed = {}) {
  const inScope = []; const outOfScope = []; const why = {};
  for (const u of units || []) {
    const own = overlaps(changed[u.file], u.from, u.to);
    const callee = !own && (u.callees || []).some((c) => overlaps(changed[c.file], c.from, c.to));
    if (own || callee) { inScope.push(u); why[u.id] = own ? 'changed' : 'calls-changed'; } else outOfScope.push(u);
  }
  return { inScope, outOfScope, why };
}


/***/ }

};
