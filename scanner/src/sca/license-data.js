// License data for components: reading what a registry record says, and keeping track of where each answer came from.
//
// Three records can state a license for an installed package, and they do not always agree:
//
//   lockfile                  the `license` field a lockfile copies from the installed package (package-lock.json, composer.lock)
//   registry-version-record   the registry's record for the installed version
//   package-record            the registry's record for the package as a whole, which describes its LATEST release
//
// A package can change license between major versions, so the package record is only a fallback: using it first reports the
// license of a release that is not installed. When nothing states a license the answer is "license unknown", which is a gap in
// the data and not a statement about the package.
//
// Pure functions plus one batch lookup that takes its fetch as an argument. No model calls.

const SPACE = /\s+/g;

/** A registry's license field in any of its historical shapes, as one SPDX-style expression ('' when it says nothing). */
export function normalizeLicenseField(value, joiner = ' OR ') {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') { const s = value.trim().replace(SPACE, ' '); return s.length > 120 || /\n/.test(value.trim()) ? '' : s; }
  if (Array.isArray(value)) {
    const parts = [...new Set(value.map((v) => normalizeLicenseField(v, joiner)).filter(Boolean))];
    if (!parts.length) return '';
    return parts.length === 1 ? parts[0] : parts.map((p) => (/\s(?:AND|OR)\s/i.test(p) ? `(${p})` : p)).join(joiner);
  }
  if (typeof value === 'object') return normalizeLicenseField(value.type ?? value.name ?? value.spdx ?? value.id ?? '', joiner);
  return '';
}

/** The license of one npm version manifest: `license` (string or the older object form), then the legacy `licenses` array. */
export function npmLicense(manifest) {
  if (!manifest || typeof manifest !== 'object') return '';
  return normalizeLicenseField(manifest.license) || normalizeLicenseField(manifest.licenses);
}

const CLASSIFIER_SPDX = [
  [/MIT No Attribution/i, 'MIT-0'], [/\bMIT\b/i, 'MIT'],
  [/Apache Software License|Apache License.*2/i, 'Apache-2.0'],
  [/BSD.*2-Clause|Simplified BSD/i, 'BSD-2-Clause'], [/BSD.*3-Clause|New BSD|Modified BSD/i, 'BSD-3-Clause'], [/\bBSD License\b/i, 'BSD-3-Clause'],
  [/ISC License/i, 'ISC'],
  [/Mozilla Public License 2\.0/i, 'MPL-2.0'], [/Mozilla Public License 1\.1/i, 'MPL-1.1'],
  [/Affero General Public License v3 or later/i, 'AGPL-3.0-or-later'], [/Affero General Public License v3/i, 'AGPL-3.0-only'],
  [/Lesser General Public License v3 or later/i, 'LGPL-3.0-or-later'], [/Lesser General Public License v3/i, 'LGPL-3.0-only'],
  [/Lesser General Public License v2 or later/i, 'LGPL-2.1-or-later'], [/Lesser General Public License v2/i, 'LGPL-2.1-only'],
  [/General Public License v3 or later/i, 'GPL-3.0-or-later'], [/General Public License v3/i, 'GPL-3.0-only'],
  [/General Public License v2 or later/i, 'GPL-2.0-or-later'], [/General Public License v2/i, 'GPL-2.0-only'],
  [/Python Software Foundation/i, 'PSF-2.0'], [/The Unlicense/i, 'Unlicense'], [/CC0/i, 'CC0-1.0'],
  [/zlib/i, 'Zlib'], [/Boost Software License/i, 'BSL-1.0'], [/Eclipse Public License 2/i, 'EPL-2.0'], [/Eclipse Public License 1/i, 'EPL-1.0'],
  [/Public Domain/i, 'Unlicense'],
];

/** The license of a PyPI release record: `license_expression`, then the trove classifiers, then a short `license` string. */
export function pypiLicense(info) {
  if (!info || typeof info !== 'object') return '';
  const expr = normalizeLicenseField(info.license_expression);
  if (expr) return expr;
  const ids = [];
  for (const c of Array.isArray(info.classifiers) ? info.classifiers : []) {
    if (!/^License\s*::/i.test(c)) continue;
    const hit = CLASSIFIER_SPDX.find(([re]) => re.test(c));
    if (hit && !ids.includes(hit[1])) ids.push(hit[1]);
  }
  if (ids.length) return ids.join(' OR ');
  // `license` is free text and is sometimes the whole license file: only a short single line is an identifier.
  const s = normalizeLicenseField(info.license);
  return s && s.length <= 60 ? s : '';
}

const canon = (s) => String(s || '').toUpperCase().replace(/[()\s]/g, '');

/**
 * Decide a component's license from the records available and say which record it came from.
 *   component   may carry `lockLicense` (copied by the lockfile parser)
 *   registry    the registry entry for the package: { license, versions: { [version]: { license, licenseSource } } }
 *   context     { offline, lookedUp } so a gap can say why it is a gap
 */
export function resolveComponentLicense(component, registry, context = {}) {
  const c = component || {};
  const ri = registry || {};
  const vd = (ri.versions || {})[c.version] || {};
  const registryVersion = normalizeLicenseField(vd.license);
  const lockfile = normalizeLicenseField(c.lockLicense);
  const packageRecord = normalizeLicenseField(ri.license);
  const sources = { lockfile: lockfile || null, registryVersionRecord: registryVersion || null, packageRecord: packageRecord || null };
  const evidence = { ...sources, source: 'unknown', disagreement: false, note: null };
  if (c.noRegistrySource) {
    evidence.source = 'first-party';
    evidence.note = 'a package of this repository (no registry source): its license is the project\'s own and is not looked up';
    return { license: normalizeLicenseField(c.license) || lockfile, licenseSource: 'first-party', licenseEvidence: evidence };
  }
  let license = '', source = 'unknown';
  if (registryVersion) { license = registryVersion; source = vd.licenseSource || 'registry-version-record'; }
  else if (lockfile) { license = lockfile; source = 'lockfile'; }
  else if (packageRecord) { license = packageRecord; source = 'package-record'; }
  evidence.source = source;
  if (lockfile && registryVersion && canon(lockfile) !== canon(registryVersion)) {
    evidence.disagreement = true;
    evidence.note = `the lockfile records "${lockfile}" for ${c.name}@${c.version} and the registry's record for that version says "${registryVersion}"; the registry's version record is used`;
  } else if (license && packageRecord && source !== 'package-record' && canon(packageRecord) !== canon(license)) {
    evidence.note = `the package's latest release is licensed "${packageRecord}"; the installed version ${c.version} is "${license}"`;
  } else if (source === 'package-record') {
    evidence.note = `no record for version ${c.version} states a license; "${packageRecord}" is the license of the package's latest release and may not be this version's`;
  } else if (!license) {
    evidence.note = context.offline ? 'license unknown: the scan ran offline and no cached record exists'
      : context.lookedUp === false ? 'license unknown: no registry lookup exists for this ecosystem'
        : 'license unknown: no lockfile or registry record states a license for this version, or the lookup did not complete';
  }
  return { license, licenseSource: source, licenseEvidence: evidence };
}

// ── Batch lookup of version licenses ───────────────────────────────────────
// One request carries many (system, name, version) keys, so an ecosystem whose own registry asks for a low request rate, or
// has no per-version license record, costs a handful of requests instead of one per package.

const BATCH_SYSTEM = { cargo: 'CARGO', golang: 'GO', npm: 'NPM', pypi: 'PYPI', rubygems: 'RUBYGEMS', maven: 'MAVEN' };
export const BATCH_ENDPOINT = 'https://api.deps.dev/v3alpha/versionbatch';
export const BATCH_SIZE = 1000;

export function batchKeyOf(c) {
  const system = BATCH_SYSTEM[c.ecosystem];
  if (!system || !c.name || !c.version) return null;
  const name = c.ecosystem === 'maven' ? (String(c.name).includes(':') ? c.name : (c.group ? `${c.group}:${c.name}` : null)) : c.name;
  if (!name) return null;
  const version = c.ecosystem === 'golang' ? (/^v/.test(c.version) ? c.version : 'v' + c.version) : c.version;
  return { system, name, version };
}

/**
 * Look up version licenses in batches. `post(body)` performs one request and resolves to the parsed JSON reply (or throws).
 * Returns Map<`system\0name\0version`, license expression>; a key that is absent was not resolved.
 */
export async function lookupLicensesBatch(components, post, { batchSize = BATCH_SIZE, maxBatches = 20 } = {}) {
  const out = new Map(); const keys = new Map();
  for (const c of components) { const k = batchKeyOf(c); if (k) keys.set(`${k.system}\0${k.name}\0${k.version}`, k); }
  const all = [...keys.values()];
  let notAsked = 0, failedBatches = 0;
  for (let i = 0, b = 0; i < all.length; i += batchSize, b++) {
    const chunk = all.slice(i, i + batchSize);
    if (b >= maxBatches) { notAsked += chunk.length; continue; }
    let reply;
    try { reply = await post({ requests: chunk.map((versionKey) => ({ versionKey })) }); } catch { failedBatches++; notAsked += chunk.length; continue; }
    for (const r of (reply && reply.responses) || []) {
      const vk = (r.request && r.request.versionKey) || (r.version && r.version.versionKey);
      const lic = r.version && Array.isArray(r.version.licenses) ? r.version.licenses.filter((x) => typeof x === 'string' && x && x !== 'non-standard') : [];
      if (!vk || !lic.length) continue;
      // Several entries are several license files found in one release: all of them apply.
      out.set(`${vk.system}\0${vk.name}\0${vk.version}`, normalizeLicenseField(lic, ' AND '));
    }
  }
  return { licenses: out, asked: all.length - notAsked, notAsked, failedBatches };
}
