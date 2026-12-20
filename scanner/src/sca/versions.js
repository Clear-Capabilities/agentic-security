// Version ordering and fix selection for dependency findings.
//
// An advisory usually covers several release lines, each with its own fixed release:
//
//     introduced 0      fixed 6.0.7
//     introduced 7.0.0  fixed 7.1.0
//
// The fix for an installed 7.0.6 is 7.1.0, the end of the interval that contains it. Taking the first fixed version in the
// advisory answers a question nobody asked ("where does the oldest line end") and, for anyone on a newer line, recommends a
// release older than the one they run. `selectFix` answers the question that was asked, and when the line has no fixed release
// it says so in words rather than borrowing a number from another line.
//
// Pure functions, no I/O.

const PRE_RANK = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, pre: 3, preview: 3, rc: 4, c: 4 };

function tokens(s) {
  const out = [];
  for (const m of String(s).matchAll(/(\d+)|([A-Za-z]+)/g)) out.push(m[1] !== undefined ? Number(m[1]) : m[2].toLowerCase());
  return out;
}

/** Split a version into its release numbers and whatever follows them (a pre-release tag, a Go pseudo-version stamp). */
export function parseVersion(raw) {
  let s = String(raw ?? '').trim().replace(/^[=v\s]+/i, '');
  if (!s) return null;
  s = s.replace(/\+[\w.-]*$/, ''); // build metadata never orders
  // The release is the leading run of digits and dots; whatever follows it is the suffix.
  const lead = /^[\d.]+/.exec(s);
  if (!lead || !/^\d/.test(lead[0])) return null;
  const core = lead[0].replace(/\.+$/, '');
  const release = core.split('.').filter((x) => x !== '').map(Number);
  const rest = s.slice(core.length).replace(/^[-._]/, '');
  // `.post1` and `-r1` style suffixes sort AFTER the release; every other suffix is a pre-release and sorts before it.
  const post = /^(?:post|rev|r|p)\d*$/i.test(rest);
  return { release, pre: rest && !post ? tokens(rest) : null, post: post ? tokens(rest) : null };
}

function cmpTokens(a, b) {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a[i], y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (typeof x === 'number' && typeof y === 'number') { if (x !== y) return x < y ? -1 : 1; continue; }
    if (typeof x === 'number') return -1; // numeric identifiers sort below alphanumeric ones
    if (typeof y === 'number') return 1;
    const rx = PRE_RANK[x], ry = PRE_RANK[y];
    if (rx !== undefined && ry !== undefined) { if (rx !== ry) return rx < ry ? -1 : 1; continue; }
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/** -1, 0 or 1; `null` when either side is not a version this can order. */
export function compareVersions(a, b) {
  const x = parseVersion(a), y = parseVersion(b);
  if (!x || !y) return null;
  const n = Math.max(x.release.length, y.release.length);
  for (let i = 0; i < n; i++) {
    const p = x.release[i] || 0, q = y.release[i] || 0;
    if (p !== q) return p < q ? -1 : 1;
  }
  if (x.pre && !y.pre) return -1;
  if (!x.pre && y.pre) return 1;
  if (x.pre && y.pre) { const c = cmpTokens(x.pre, y.pre); if (c) return c; }
  if (x.post && !y.post) return 1;
  if (!x.post && y.post) return -1;
  if (x.post && y.post) return cmpTokens(x.post, y.post);
  return 0;
}

const gt = (a, b) => compareVersions(a, b) === 1;
const gte = (a, b) => { const c = compareVersions(a, b); return c === 1 || c === 0; };
const lt = (a, b) => compareVersions(a, b) === -1;

/** The half-open intervals of one OSV range: `introduced` opens one, `fixed` or `last_affected` closes it. */
export function intervalsOf(range) {
  const out = [];
  let cur = null;
  for (const ev of (range && range.events) || []) {
    if (ev.introduced !== undefined) { cur = { introduced: String(ev.introduced), fixed: null, lastAffected: null }; out.push(cur); continue; }
    if (!cur) { cur = { introduced: '0', fixed: null, lastAffected: null }; out.push(cur); }
    if (ev.fixed !== undefined) { cur.fixed = String(ev.fixed); cur = null; continue; }
    if (ev.last_affected !== undefined) { cur.lastAffected = String(ev.last_affected); cur = null; }
  }
  return out;
}

function contains(iv, version) {
  if (iv.introduced !== '0' && !gte(version, iv.introduced)) return false;
  if (iv.fixed !== null) return lt(version, iv.fixed);
  if (iv.lastAffected !== null) { const c = compareVersions(version, iv.lastAffected); return c === -1 || c === 0; }
  return true; // open ended: every later release is affected
}

const sameName = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();

/**
 * The ranges of an advisory that speak about THIS package. A range that names another package (an advisory often covers a
 * module and its fork, or two Go module paths) is not evidence about this one, and its fixed release is not a fix for it.
 * A range recorded before package names were kept (`package` absent) is kept: it cannot be shown to belong elsewhere.
 */
export function rangesForPackage(affectedRanges, pkg = {}) {
  const all = Array.isArray(affectedRanges) ? affectedRanges.filter((r) => r && r.type !== 'GIT') : [];
  if (!pkg.name) return { ranges: all, otherPackages: [] };
  const mine = [], other = new Set();
  for (const r of all) {
    if (r.package === undefined || r.package === null) { mine.push(r); continue; }
    if (sameName(r.package, pkg.name) && (!r.ecosystem || !pkg.osvEcosystem || sameName(String(r.ecosystem).split(':')[0], pkg.osvEcosystem))) mine.push(r);
    else other.add(r.package);
  }
  return { ranges: mine, otherPackages: [...other].sort() };
}

/**
 * Choose the fix for one installed version.
 *
 * Returns
 *   patchedVersion    the fixed release of the affected interval that contains the installed version; when no interval
 *                     contains it, the lowest fixed release above it; `null` when the line has none
 *   suggestedUpgrade  the lowest release above the installed one that is outside EVERY affected interval of the advisory,
 *                     or `null`
 *   explanation       why `patchedVersion` is null, or how it was chosen when it was not read off the matching interval
 *   matchedInterval   the interval that contains the installed version, or `null`
 *   basis             'matching-interval' | 'lowest-fixed-above' | 'none'
 *   fixedAbove        every fixed release of this package above the installed version, ascending
 *
 * Never returns a version less than or equal to the installed one.
 */
export function selectFix({ installed, affectedRanges, fixedVersions, pkg } = {}) {
  const { ranges, otherPackages } = rangesForPackage(affectedRanges, pkg);
  const intervals = ranges.flatMap(intervalsOf);
  const version = String(installed ?? '').trim().replace(/^[\^~>=<\s]+/, '');
  const orderable = parseVersion(version) !== null;
  const elsewhere = otherPackages.length ? ` The advisory's other fixed releases belong to ${otherPackages.join(', ')}, a different package.` : '';
  const none = (explanation) => ({ patchedVersion: null, suggestedUpgrade: null, explanation, matchedInterval: null, basis: 'none', fixedAbove: [] });
  if (!orderable) return none(`no fixed release on this line: the installed version "${installed}" could not be ordered against the advisory's ranges.`);

  // Fixed releases that can be offered at all: above the installed version, and (when ranges name packages) on this package.
  const rangeFixed = intervals.map((iv) => iv.fixed).filter(Boolean);
  const pool = ranges.length ? rangeFixed : (Array.isArray(fixedVersions) ? fixedVersions.map(String) : []);
  const above = [...new Set(pool)].filter((f) => gt(f, version)).sort((a, b) => compareVersions(a, b) || 0);

  const matched = intervals.find((iv) => contains(iv, version)) || null;
  let patchedVersion = null, basis = 'none', explanation = null;
  if (matched && matched.fixed && gt(matched.fixed, version)) { patchedVersion = matched.fixed; basis = 'matching-interval'; }
  else if (matched && !matched.fixed) {
    explanation = `no fixed release on this line: the affected range that contains ${version} (introduced ${matched.introduced}) has no fixed version in the advisory.${elsewhere}`;
  } else if (above.length) {
    patchedVersion = above[0]; basis = 'lowest-fixed-above';
    explanation = intervals.length ? `no affected range in the advisory contains ${version}; ${above[0]} is the lowest fixed release above it.` : `the advisory's affected ranges were not recorded; ${above[0]} is the lowest fixed release above ${version}.`;
  } else {
    explanation = `no fixed release on this line: the advisory lists no fixed version above ${version}.${elsewhere}`;
  }

  // A release that only moves to the start of the next affected interval is not an upgrade worth suggesting.
  const clear = (v) => !intervals.some((iv) => contains(iv, v));
  let suggestedUpgrade = null;
  for (const f of above) { if (clear(f)) { suggestedUpgrade = f; break; } }
  if (!suggestedUpgrade && patchedVersion && !intervals.length) suggestedUpgrade = patchedVersion;
  return { patchedVersion, suggestedUpgrade, explanation, matchedInterval: matched, basis, fixedAbove: above };
}

/** Does `version` satisfy a Cargo, npm or Bundler style requirement? `null` when the requirement is not one this reads. */
export function satisfiesConstraint(version, constraint, ecosystem) {
  const raw = String(constraint ?? '').trim();
  if (!raw || raw === '*' || raw === 'latest') return true;
  if (/^(?:workspace|link|file|portal|git|github|http|https|npm):/i.test(raw) || raw.includes('/')) return null;
  const alternatives = raw.split(/\s*\|\|\s*/);
  let readAny = false;
  for (const alt of alternatives) {
    const parts = alt.replace(/([<>=~^!]+)\s+/g, '$1').split(/\s*,\s*|\s+/).map((p) => p.trim()).filter(Boolean);
    let ok = true, read = true;
    for (const p of parts) {
      const m = /^(\^|~>|~|>=|<=|>|<|==|=|!=)?\s*v?(\d[\w.+*-]*)$/.exec(p);
      if (!m) { read = false; break; }
      const op = m[1] || (ecosystem === 'cargo' || ecosystem === 'npm-caret' ? '^' : '=');
      const target = m[2].replace(/\.(?:x|\*)/g, '');
      const wildcard = /\.(?:x|\*)/.test(m[2]);
      const t = parseVersion(target);
      if (!t) { read = false; break; }
      const upper = (keep) => { const r = t.release.slice(0, keep); r[r.length - 1] += 1; return r.join('.'); };
      const caretUpper = () => { const i = t.release.findIndex((n) => n !== 0); return upper(i === -1 ? t.release.length : i + 1); };
      let pass;
      if (wildcard) pass = gte(version, target) && lt(version, upper(t.release.length));
      else if (op === '^') pass = gte(version, target) && lt(version, caretUpper());
      else if (op === '~' || op === '~>') pass = gte(version, target) && lt(version, upper(Math.max(1, op === '~>' ? t.release.length - 1 : Math.min(2, t.release.length))));
      else if (op === '>=') pass = gte(version, target);
      else if (op === '>') pass = gt(version, target);
      else if (op === '<=') pass = !gt(version, target);
      else if (op === '<') pass = lt(version, target);
      else if (op === '!=') pass = compareVersions(version, target) !== 0;
      else pass = compareVersions(version, target) === 0;
      if (!pass) { ok = false; break; }
    }
    if (!read) continue;
    readAny = true;
    if (ok) return true;
  }
  return readAny ? false : null;
}
