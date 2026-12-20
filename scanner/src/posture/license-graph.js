// License-graph supply-chain analyzer — Item #5 of the world-class+3 plan.
//
// Extends posture/license-policy.js (per-component allow/deny/review) with:
//
//   1. TRANSITIVE COPYLEFT CONTAMINATION
//      An MIT-licensed direct dep that pulls in a GPL/AGPL transitive
//      dep. Today's per-component check passes because the direct dep is
//      MIT — but the GPL is the actual exposure.
//
//   2. RELICENSING-RISK LICENSES
//      BSL, SSPL, Elastic 2.0, Common Clause, Server Side Public License,
//      Functional Source License, Sustainable Use License, etc.
//      Permissive at first install — later versions or downstream usage
//      may breach the additional terms.
//
//   3. DISTRIBUTION-MODE-AWARE POLICY
//      "SaaS" vs "Binary" vs "Library" have radically different obligations.
//      AGPL is fine for proprietary internal usage but kills SaaS;
//      GPL is fine for a SaaS web app but kills a published library;
//      LGPL static-link concerns only apply to native binary distribution.
//
//   4. DUAL-LICENSE TRAP DETECTION
//      Packages declared as `(MIT OR Apache-2.0)` are usually fine, but
//      `(GPL-2.0 OR Commercial)` are a contractual trap — the open option
//      auto-converts your code to GPL unless you've signed a commercial
//      agreement.
//
//   5. LICENSE-CHANGE DETECTION
//      A package known to have changed license at a version boundary. Each
//      rule names one exact package in one ecosystem and records what the
//      registry says at the boundary version; it fires only at or above it.
//
// A component whose license could not be resolved is never a finding of
// its own: "license unknown" is a gap in the data. The gaps are reported
// as one line per ecosystem and listed in the inventory for review.
//
// Default mode: SaaS. Override via
// .agentic-security/license-policy.yml `distributionMode:`.
//
// Opt-out: AGENTIC_SECURITY_NO_LICENSE_GRAPH=1

import * as fs from 'node:fs';
import * as path from 'node:path';

import { statePath } from './state-dir.js';
import { compareVersions } from '../sca/versions.js';
// ── License taxonomy ───────────────────────────────────────────────────────

const LICENSE_FAMILIES = {
  permissive:      new Set(['MIT', 'APACHE-2.0', 'BSD-2-CLAUSE', 'BSD-3-CLAUSE', 'BSD-4-CLAUSE', 'ISC', '0BSD', 'CC0-1.0', 'UNLICENSE', 'WTFPL', 'ZLIB', 'PSF-2.0', 'PYTHON-2.0', 'POSTGRESQL', 'OPENSSL', 'X11',
    // Permissive identifiers that used to fall through to "unknown" and be sent to review. BSL-1.0 is the Boost license; the
    // Business Source License is BUSL-1.1 (and the older spelling BSL-1.1), which stays source-available below.
    'BLUEOAK-1.0.0', 'MIT-0', 'UNICODE-3.0', 'CC-BY-4.0', 'BSL-1.0', 'CDLA-PERMISSIVE-2.0']),
  weak_copyleft:   new Set(['LGPL-2.0', 'LGPL-2.1', 'LGPL-3.0', 'LGPL-2.0-ONLY', 'LGPL-2.1-ONLY', 'LGPL-3.0-ONLY', 'LGPL-2.0-OR-LATER', 'LGPL-2.1-OR-LATER', 'LGPL-3.0-OR-LATER', 'MPL-1.1', 'MPL-2.0', 'EPL-1.0', 'EPL-2.0', 'CDDL-1.0', 'CDDL-1.1']),
  strong_copyleft: new Set(['GPL-2.0', 'GPL-2.0-ONLY', 'GPL-2.0-OR-LATER', 'GPL-3.0', 'GPL-3.0-ONLY', 'GPL-3.0-OR-LATER']),
  network_copyleft: new Set(['AGPL-1.0', 'AGPL-3.0', 'AGPL-3.0-ONLY', 'AGPL-3.0-OR-LATER']),
  source_available: new Set(['BSL-1.1', 'SSPL-1.0', 'ELASTIC-2.0', 'ELASTIC-1.0', 'COMMONS-CLAUSE', 'FSL-1.0', 'FSL-1.1', 'CONFLUENT-COMMUNITY', 'BUSL-1.1', 'PARITY-7.0.0', 'POLYFORM-NONCOMMERCIAL', 'POLYFORM-PERIMETER', 'POLYFORM-INTERNAL-USE']),
  proprietary:     new Set(['UNLICENSED', 'NOLICENSE', 'PROPRIETARY', 'COMMERCIAL']),
};

// A relicense rule names ONE package in ONE ecosystem, the first version under the new terms, and what the registry's record
// says at that version (`registryLicenseAtBoundary`, read from the registry and pinned by a unit test). A pattern over names
// cannot carry that check: the rule that said every package of one vendor's npm scope had moved to a source-available license was
// wrong about all of them. Rules whose registry record at the boundary does not show the new license were removed for the same
// reason: the registry is the evidence, and a rule the evidence does not support is not kept.
const KNOWN_RELICENSED = [
  { ecosystem: 'maven', package: 'org.elasticsearch:elasticsearch', from: 'Apache-2.0', to: 'SSPL-1.0 OR Elastic-2.0', boundary: '7.11.0', atVersion: '>=7.11.0',
    registryLicenseBeforeBoundary: { version: '7.10.2', license: 'Apache-2.0' },
    registryLicenseAtBoundary: { version: '7.11.0', license: 'SSPL-1.0 OR Elastic-2.0' } },
];
const _relicenseName = (c) => (c.ecosystem === 'maven' && c.group && !String(c.name).includes(':') ? `${c.group}:${c.name}` : String(c.name || ''));
function _matchRelicense(c) {
  for (const r of KNOWN_RELICENSED) {
    if (r.ecosystem !== c.ecosystem || r.package !== _relicenseName(c)) continue;
    if (compareVersions(c.version, r.boundary) === -1 || compareVersions(c.version, r.boundary) === null) continue;
    return r;
  }
  return null;
}

function _normLicense(s) { return String(s || '').toUpperCase().replace(/[()]/g, '').trim(); }

// Spellings registries use for an SPDX identifier.
const LICENSE_ALIASES = {
  'APACHE 2.0': 'APACHE-2.0', 'APACHE-2': 'APACHE-2.0', 'APACHE2': 'APACHE-2.0', 'APACHE LICENSE 2.0': 'APACHE-2.0', 'APACHE LICENSE, VERSION 2.0': 'APACHE-2.0', 'APACHE SOFTWARE LICENSE': 'APACHE-2.0', 'APACHE': 'APACHE-2.0',
  'MIT LICENSE': 'MIT', 'THE MIT LICENSE': 'MIT', 'EXPAT': 'MIT', 'BSD': 'BSD-3-CLAUSE', 'BSD LICENSE': 'BSD-3-CLAUSE', 'NEW BSD': 'BSD-3-CLAUSE', 'SIMPLIFIED BSD': 'BSD-2-CLAUSE', 'ISC LICENSE': 'ISC',
  'PUBLIC DOMAIN': 'UNLICENSE', 'RUBY': 'RUBY', 'GPL-2.0+': 'GPL-2.0-OR-LATER', 'GPL-3.0+': 'GPL-3.0-OR-LATER', 'LGPL-2.1+': 'LGPL-2.1-OR-LATER', 'LGPL-3.0+': 'LGPL-3.0-OR-LATER', 'AGPL-3.0+': 'AGPL-3.0-OR-LATER',
  'GPLV2': 'GPL-2.0', 'GPLV3': 'GPL-3.0', 'LGPLV3': 'LGPL-3.0', 'AGPLV3': 'AGPL-3.0', 'MPL 2.0': 'MPL-2.0', 'UNICODE-DFS-2016': 'UNICODE-3.0',
};
const _atomId = (a) => { const u = String(a || '').toUpperCase().trim().replace(/\s+/g, ' '); return LICENSE_ALIASES[u] || u; };

// ── SPDX expressions ───────────────────────────────────────────────────────
// `A OR B` offers a choice, `A AND B` imposes both, `A WITH exception` relaxes A, parentheses group. AND binds tighter than OR.
// The slash form older Cargo manifests use ("MIT/Apache-2.0") is a choice.
function _tokenize(expr) {
  // Parentheses and the three operators are tokens; any other run of words is one name ("Apache 2.0" stays together).
  const toks = []; let name = [];
  const flush = () => { if (name.length) { toks.push(name.join(' ')); name = []; } };
  for (const w of String(expr).replace(/([()])/g, ' $1 ').split(/\s+/).filter(Boolean)) {
    if (w === '(' || w === ')') { flush(); toks.push(w); }
    else if (/^(?:AND|OR|WITH)$/i.test(w)) { flush(); toks.push(w.toUpperCase()); }
    else name.push(w);
  }
  flush();
  return toks;
}

/** Parse a license expression into a tree: { id } | { op: 'OR'|'AND', args } | { id, exception }. `null` for an empty expression. */
export function parseSpdxExpression(expr) {
  const raw = String(expr || '').trim();
  if (!raw) return null;
  const toks = _tokenize(raw);
  let i = 0;
  const atom = () => {
    const t = toks[i];
    if (t === '(') { i++; const e = or(); if (toks[i] === ')') i++; return e; }
    if (t === undefined || t === ')' || t === 'AND' || t === 'OR' || t === 'WITH') return null;
    i++;
    // "MIT/Apache-2.0": a choice, unless the whole token is a known identifier or alias containing a slash.
    if (t.includes('/') && !LICENSE_ALIASES[t.toUpperCase()]) { const args = t.split('/').map((x) => ({ id: _atomId(x) })).filter((x) => x.id); return args.length === 1 ? args[0] : { op: 'OR', args }; }
    let node = { id: _atomId(t) };
    if (toks[i] === 'WITH') { i++; const ex = toks[i]; if (ex && ex !== '(' && ex !== ')') { i++; node = { id: node.id, exception: String(ex).toUpperCase() }; } }
    return node;
  };
  const and = () => { const args = [atom()]; while (toks[i] === 'AND') { i++; args.push(atom()); } const a = args.filter(Boolean); return a.length === 1 ? a[0] : a.length ? { op: 'AND', args: a } : null; };
  const or = () => { const args = [and()]; while (toks[i] === 'OR') { i++; args.push(and()); } const a = args.filter(Boolean); return a.length === 1 ? a[0] : a.length ? { op: 'OR', args: a } : null; };
  return or();
}

// Least to most restrictive. "unknown" has no place on the scale: it is handled where it meets something that does.
const FAMILY_RANK = ['permissive', 'weak_copyleft', 'strong_copyleft', 'network_copyleft', 'source_available', 'proprietary'];

function _classifyAtom(id) {
  for (const [fam, set] of Object.entries(LICENSE_FAMILIES)) if (set.has(id)) return fam;
  return 'unknown';
}

function _classifyNode(node) {
  if (!node) return 'unknown';
  if (!node.op) return _classifyAtom(node.id); // an exception (WITH) only relaxes the license it is attached to
  const fams = node.args.map(_classifyNode);
  const known = fams.filter((f) => f !== 'unknown').sort((a, b) => FAMILY_RANK.indexOf(a) - FAMILY_RANK.indexOf(b));
  if (node.op === 'OR') {
    // A choice is as permissive as its most permissive branch: the user may take that branch.
    return known.length ? known[0] : 'unknown';
  }
  // Every branch of an AND applies, so the most restrictive decides. An unrecognised branch beside only permissive ones leaves
  // the whole expression unknown: nothing is known about what that branch demands.
  if (!known.length) return 'unknown';
  const worst = known[known.length - 1];
  return fams.includes('unknown') && worst === 'permissive' ? 'unknown' : worst;
}

function _classify(license) {
  if (!license) return 'unknown';
  return _classifyNode(parseSpdxExpression(license));
}

// ── Distribution-mode policy ───────────────────────────────────────────────

const DEFAULT_DIST_MODE = 'saas';

const DIST_MODE_MATRIX = {
  saas: {
    permissive:       { verdict: 'allow', why: 'Compatible with SaaS distribution.' },
    weak_copyleft:    { verdict: 'allow', why: 'Weak-copyleft (LGPL/MPL/CDDL/EPL) — SaaS distribution does not trigger reciprocity for unmodified usage.' },
    strong_copyleft:  { verdict: 'review', why: 'GPL/CGPL is compatible with SaaS (no distribution of binary) but propagates if you ever publish the source or a derived binary. Confirm internal-only.' },
    network_copyleft: { verdict: 'deny', why: 'AGPL "network use as distribution" — SaaS deployment triggers source-disclosure obligations.' },
    source_available: { verdict: 'deny', why: 'Source-available licenses (BSL/SSPL/Elastic/CommonsClause) restrict competitive SaaS offerings.' },
    proprietary:      { verdict: 'deny', why: 'Component declares itself unlicensed or proprietary, so it cannot redistribute.' },
    unknown:          { verdict: 'review', why: 'Unrecognised license identifier: verify it at the upstream repository.' },
  },
  binary: {
    permissive:       { verdict: 'allow', why: 'Compatible with binary distribution.' },
    weak_copyleft:    { verdict: 'review', why: 'LGPL has static-linking obligations; MPL has file-level reciprocity. Confirm linkage model.' },
    strong_copyleft:  { verdict: 'deny', why: 'GPL copyleft propagates to the entire distributed binary.' },
    network_copyleft: { verdict: 'deny', why: 'AGPL is even more restrictive than GPL for distribution.' },
    source_available: { verdict: 'deny', why: 'Source-available licenses (BSL/SSPL/Elastic/CommonsClause) impose use restrictions that often conflict with binary distribution to customers.' },
    proprietary:      { verdict: 'deny', why: 'Component declares itself unlicensed or proprietary, so it cannot bundle.' },
    unknown:          { verdict: 'review', why: 'Unrecognised license identifier: verify it at the upstream repository.' },
  },
  library: {
    permissive:       { verdict: 'allow', why: 'Compatible with library publishing.' },
    weak_copyleft:    { verdict: 'review', why: 'LGPL/MPL transitive deps complicate downstream users of YOUR library.' },
    strong_copyleft:  { verdict: 'deny', why: 'GPL locks all downstream users of your library into GPL.' },
    network_copyleft: { verdict: 'deny', why: 'AGPL forces downstream users into AGPL.' },
    source_available: { verdict: 'deny', why: 'Source-available licenses block downstream commercial use of your library.' },
    proprietary:      { verdict: 'deny', why: 'Component declares itself unlicensed or proprietary, so it cannot redistribute via your library.' },
    unknown:          { verdict: 'review', why: 'Unrecognised license identifier: verify it at the upstream repository.' },
  },
};

// ── Transitive walker ──────────────────────────────────────────────────────

function _depPathLabel(c) {
  return `${c.ecosystem || '?'}:${c.name}@${c.version || '?'}`;
}

/**
 * Build the dep graph + collect transitive contamination paths.
 *
 * components — list of component objects (already produced by the engine).
 *              expects: { ecosystem, name, version, license, transitive (boolean),
 *              importedBy: string[] (optional) }.
 */
export function analyzeLicenseGraph(components, options) {
  const opts = options || {};
  const mode = (opts.distributionMode || DEFAULT_DIST_MODE).toLowerCase();
  const matrix = DIST_MODE_MATRIX[mode] || DIST_MODE_MATRIX[DEFAULT_DIST_MODE];
  if (!Array.isArray(components) || components.length === 0) {
    return { findings: [], summary: { total: 0, deny: 0, review: 0, allow: 0, unknown: 0, firstParty: 0, licenseUnknown: 0 }, distributionMode: mode, unavailable: [], inventory: { licenseUnknown: [], disagreements: [] } };
  }
  const all = components;
  // A package with no registry source (a path or workspace crate, a linked or file dependency) is this repository's own code.
  // It is counted, not judged as a third-party license.
  const firstParty = all.filter((c) => c && c.noRegistrySource);
  const thirdParty = all.filter((c) => c && !c.noRegistrySource);
  // A component with no license data is a gap in the data, not a licensing problem. It is listed for review ("license unknown")
  // and summarised once per ecosystem below; it never becomes a finding of its own and no policy verdict follows from it.
  const hasLicense = (c) => typeof c.license === 'string' && c.license.trim() !== '';
  const unknownLicense = thirdParty.filter((c) => !hasLicense(c));
  components = thirdParty.filter(hasLicense);
  const byKey = new Map();
  for (const c of components) byKey.set(_depPathLabel(c), c);
  const findings = [];
  const summary = { total: all.length, deny: 0, review: 0, allow: 0, unknown: 0, firstParty: firstParty.length, licenseUnknown: unknownLicense.length };
  const unavailable = [];
  const byEco = new Map();
  for (const c of unknownLicense) { const e = c.ecosystem || 'unknown'; if (!byEco.has(e)) byEco.set(e, []); byEco.get(e).push(c); }
  for (const eco of [...byEco.keys()].sort()) {
    const list = byEco.get(eco).slice().sort((x, y) => _depPathLabel(x).localeCompare(_depPathLabel(y)));
    const reasons = [...new Set(list.map((c) => (c.licenseEvidence && c.licenseEvidence.note) || 'license unknown: no record states a license for this version'))].sort();
    unavailable.push({ ecosystem: eco, count: list.length, reasons, packages: list.slice(0, 50).map((c) => `${c.name}@${c.version || '?'}`), truncated: list.length > 50 });
    findings.push({
      id: `license-graph:license-data-unavailable:${eco}`,
      kind: 'license', family: 'license-data-unavailable',
      severity: 'info',
      file: list[0].filePath || 'package.json', line: 0,
      vuln: `License data unavailable for ${list.length} ${eco} package${list.length === 1 ? '' : 's'}`,
      description: `License unknown for ${list.length} ${eco} package${list.length === 1 ? '' : 's'}: ${reasons[0]}${reasons.length > 1 ? ` (and ${reasons.length - 1} other reason${reasons.length === 2 ? '' : 's'})` : ''}. This is missing data, not a licensing decision: no policy verdict is drawn from it. The packages are listed in the license inventory for review.`,
      remediation: 'Run the scan with network access so the registry records can be read, or review the listed packages by hand. A package whose license is still unknown after a completed lookup should be checked at its source repository.',
      ecosystem: eco, count: list.length, packages: list.slice(0, 50).map((c) => `${c.name}@${c.version || '?'}`), packagesTruncated: list.length > 50,
      licenseFamily: 'unknown', distributionMode: mode, disposition: 'needs-review',
    });
  }
  summary.unknown = unknownLicense.length;
  const disagreements = all.filter((c) => c && c.licenseEvidence && c.licenseEvidence.disagreement).map((c) => ({ ecosystem: c.ecosystem, name: c.name, version: c.version, lockfile: c.licenseEvidence.lockfile, registryVersionRecord: c.licenseEvidence.registryVersionRecord, used: c.license, note: c.licenseEvidence.note }));
  const inventory = {
    licenseUnknown: unknownLicense.slice(0, 5000).map((c) => ({ ecosystem: c.ecosystem, name: c.name, version: c.version, file: c.filePath || null, label: 'license unknown', reason: (c.licenseEvidence && c.licenseEvidence.note) || null })),
    licenseUnknownTruncated: unknownLicense.length > 5000,
    disagreements,
  };

  for (const c of components) {
    const family = _classify(c.license);
    const verdict = matrix[family] || matrix.unknown;
    summary[verdict.verdict] = (summary[verdict.verdict] || 0) + 1;
    if (verdict.verdict === 'allow') continue;

    const isTransitive = !!c.transitive;
    let path = [_depPathLabel(c)];
    if (isTransitive && Array.isArray(c.importedBy) && c.importedBy.length) {
      // Walk up the graph (one hop in v1 — sufficient for "direct dep that
      // pulled in this offender").
      path = [c.importedBy[0], _depPathLabel(c)];
    }

    findings.push({
      id: `license-graph:${_depPathLabel(c)}:${family}:${verdict.verdict}`,
      kind: 'license', family: 'license-graph',
      severity: verdict.verdict === 'deny' ? 'high' : 'low',
      file: c.filePath || 'package.json', line: 0,
      vuln: `${verdict.verdict === 'deny' ? 'License-incompatible' : 'License-review-needed'}: ${c.name}@${c.version || '?'} (${c.license}) under ${mode} distribution mode`,
      description: verdict.why + (isTransitive ? ` Transitive dep pulled in via ${path.slice(0, -1).join(' → ')}.` : ''),
      remediation: verdict.verdict === 'deny'
        ? `Replace ${c.name}@${c.version || '?'} with a permissively-licensed alternative, OR switch to a different distribution mode (set distributionMode: in .agentic-security/license-policy.yml), OR negotiate a commercial license with the upstream.`
        : `Have legal review confirm ${c.license} compatibility with ${mode} distribution. Once approved, add ${c.name} to the policy allow-list.`,
      package: c.name,
      version: c.version,
      ecosystem: c.ecosystem,
      license: c.license || null,
      licenseSource: c.licenseSource || null,
      ...(c.licenseEvidence && c.licenseEvidence.disagreement ? { licenseDisagreement: c.licenseEvidence.note } : {}),
      licenseFamily: family,
      distributionMode: mode,
      isTransitive,
      depPath: path,
    });
  }

  // ── Dual-license trap detection ─────────────────────────────────────────
  for (const c of components) {
    if (!c.license) continue;
    const lic = _normLicense(c.license);
    if (!/\bOR\b/i.test(lic)) continue;
    const atoms = lic.split(/\s+OR\s+/i).map(s => _atomId(s));
    const hasCommercial = atoms.some(a => /COMMERCIAL|PROPRIETARY|ENTERPRISE/.test(a));
    const hasStrongCopyleft = atoms.some(a => LICENSE_FAMILIES.strong_copyleft.has(a) || LICENSE_FAMILIES.network_copyleft.has(a));
    if (hasCommercial && hasStrongCopyleft) {
      findings.push({
        id: `license-graph:dual-license-trap:${_depPathLabel(c)}`,
        kind: 'license', family: 'license-dual-trap',
        severity: 'high',
        file: c.filePath || 'package.json', line: 0,
        vuln: `Dual-license trap: ${c.name}@${c.version} offers ${c.license} — the open option is copyleft, the alternative requires a commercial agreement`,
        description: 'Dual GPL-OR-Commercial licensing means: if you have not signed a commercial agreement with the upstream, your usage falls under GPL/AGPL and propagates to your codebase. Common pattern with Qt LGPL/Commercial, MongoDB AGPL/Commercial pre-SSPL, GraalVM.',
        remediation: 'Verify with legal whether a commercial agreement is in place. If not, you are bound by the copyleft option — propagate that to your distribution mode policy.',
        package: c.name, version: c.version, license: c.license,
      });
      summary.deny = (summary.deny || 0) + 1;
    }
  }

  // ── Known relicensed packages ───────────────────────────────────────────
  // Exact package, at or above the boundary version only. When the installed version's own license was resolved and it is still
  // the old one, the registry record wins and nothing is reported.
  for (const c of thirdParty) {
    const r = _matchRelicense(c);
    if (!r) continue;
    if (hasLicense(c) && _classify(c.license) === _classify(r.from) && _classify(r.from) !== _classify(r.to)) continue;
    findings.push({
      id: `license-graph:relicensed:${_depPathLabel(c)}`,
      kind: 'license', family: 'license-relicense',
      severity: 'medium',
      file: c.filePath || 'package.json', line: 0,
      vuln: `${_relicenseName(c)}@${c.version}: upstream relicensed from ${r.from} to ${r.to} at ${r.boundary}`,
      description: `${_relicenseName(c)} changed license at ${r.boundary}: earlier versions are ${r.from}, ${r.boundary} and later are ${r.to} (the registry record for ${r.registryLicenseAtBoundary.version} states ${r.registryLicenseAtBoundary.license}). The installed version ${c.version} is on the new side of that boundary.`,
      remediation: 'Pin to a version before the boundary if the new terms are unacceptable, or move to a fork that kept the earlier license.',
      package: c.name, version: c.version, ecosystem: c.ecosystem, license: c.license || null, relicenseInfo: r,
    });
  }

  return { findings, summary, distributionMode: mode, unavailable, inventory };
}

// ── Policy file loader (extends posture/license-policy.js shape) ───────────

export function loadLicenseGraphPolicy(scanRoot) {
  if (!scanRoot) return { distributionMode: DEFAULT_DIST_MODE };
  const fp = statePath(scanRoot, 'license-policy.yml');
  if (!fs.existsSync(fp)) return { distributionMode: DEFAULT_DIST_MODE };
  try {
    const raw = fs.readFileSync(fp, 'utf8');
    const m = /\bdistributionMode\s*:\s*['"]?(saas|binary|library)['"]?/i.exec(raw);
    return { distributionMode: m ? m[1].toLowerCase() : DEFAULT_DIST_MODE };
  } catch { return { distributionMode: DEFAULT_DIST_MODE }; }
}

export const _internals = {
  LICENSE_FAMILIES, DIST_MODE_MATRIX, KNOWN_RELICENSED,
  _classify, _normLicense, _matchRelicense, parseSpdxExpression,
};
