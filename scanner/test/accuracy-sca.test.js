// Dependency and license accuracy. Reduced fixtures from a field report of one scan, one group of tests per requirement.
//
// Every test has both directions: the false finding is gone, and a real one of the same kind still fires.
// No test touches the network: `fetch` is replaced before the engine loads and answers from the tables below, and the advisory
// cache lives in a private home so a warm developer machine and a cold runner see the same thing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkTestTmp } from './helpers/tmp.js';

process.env.HOME = mkTestTmp('agsec-accuracy-sca-home-');
delete process.env.AGENTIC_SECURITY_OFFLINE;

// ── Stubbed services ───────────────────────────────────────────────────────
const REG = 'registry+https://github.com/rust-lang/crates.io-index';
const range = (pkg, ecosystem, ...pairs) => ({ package: { name: pkg, ecosystem }, ranges: pairs.map(([introduced, fixed]) => ({ type: 'SEMVER', events: [{ introduced }, ...(fixed ? [{ fixed }] : [])] })) });
const HIGH = { severity: 'HIGH' };
// Advisory records in the shape the advisory service returns them.
const ADVISORIES = {
  'GHSA-spawn-0001': { summary: 'ReDoS in cross-spawn', aliases: ['CVE-2024-21538'], database_specific: HIGH, affected: [range('cross-spawn', 'npm', ['0', '6.0.7'], ['7.0.0', '7.1.0'])] },
  'GHSA-next-0001': { summary: 'Cache poisoning in next', aliases: [], database_specific: HIGH, affected: [range('next', 'npm', ['0', '15.5.28'], ['16.0.0', '16.4.1'])] },
  'GHSA-ws-0001': { summary: 'DoS in ws', aliases: [], database_specific: HIGH, affected: [range('ws', 'npm', ['2.1.0', '5.2.4'], ['6.0.0', '6.2.3'], ['7.0.0', '7.5.10'], ['8.0.0', '8.17.1'])] },
  'GHSA-asup-0001': { summary: 'XSS in activesupport', aliases: [], database_specific: HIGH, affected: [range('activesupport', 'RubyGems', ['0', '6.1.7.5'], ['7.0.0', '7.0.7.1'])] },
  'GHSA-glob-0001': { summary: 'Command injection in glob CLI', aliases: [], database_specific: HIGH, affected: [range('glob', 'npm', ['10.2.0', '10.5.0'], ['11.0.0', '11.1.0'])] },
  'RUSTSEC-2099-0001': { summary: 'Link following in tar', aliases: [], severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }], affected: [range('tar', 'crates.io', ['0', '0.4.45'])] },
  // The fixed release belongs to ANOTHER module path: the module in use has an open-ended range.
  'GO-2099-0001': { summary: 'Request smuggling', aliases: [], database_specific: HIGH, affected: [range('github.com/acme/old', 'Go', ['0', null]), range('github.com/acme/new', 'Go', ['0', '1.4.0'])] },
  // Informational records of the Rust advisory database, and a vulnerability nobody rated.
  'RUSTSEC-2099-0002': { summary: 'paste is no longer maintained', aliases: [], affected: [{ ...range('paste', 'crates.io', ['0', null]), database_specific: { informational: 'unmaintained' } }] },
  'RUSTSEC-2099-0003': { summary: 'Unsound transmute in atty', aliases: [], affected: [{ ...range('atty', 'crates.io', ['0', null]), database_specific: { informational: 'unsound' } }] },
  'RUSTSEC-2099-0004': { summary: 'Out of bounds read in idna', aliases: [], affected: [range('idna', 'crates.io', ['0', '1.0.0'])] },
  // Two records that are aliases of each other: one unrated, one rated.
  'GO-2099-0002': { summary: 'Panic in parser', aliases: ['CVE-2099-1111', 'GHSA-alia-0001'], affected: [range('github.com/acme/parse', 'Go', ['0', '2.0.1'])] },
  'GHSA-alia-0001': { summary: 'Panic in parser', aliases: ['CVE-2099-1111', 'GO-2099-0002'], database_specific: HIGH, affected: [range('github.com/acme/parse', 'Go', ['0', '2.0.1'])] },
  'GHSA-post-0001': { summary: 'Parsing error in postcss', aliases: [], database_specific: { severity: 'MODERATE' }, affected: [range('postcss', 'npm', ['0', '8.5.11'])] },
};
// Which installed versions the advisory service reports as affected.
const MATCH = {
  'npm:cross-spawn:7.0.6': ['GHSA-spawn-0001'], 'npm:next:16.3.4': ['GHSA-next-0001'], 'npm:ws:7.5.9': ['GHSA-ws-0001'],
  'RubyGems:activesupport:7.0.4': ['GHSA-asup-0001'], 'npm:glob:11.0.3': ['GHSA-glob-0001'],
  'crates.io:tar:0.4.38': ['RUSTSEC-2099-0001'], 'crates.io:helpers:0.1.0': ['RUSTSEC-2099-0001'],
  'Go:github.com/acme/old:1.2.0': ['GO-2099-0001'], 'Go:github.com/acme/parse:2.0.0': ['GO-2099-0002', 'GHSA-alia-0001'],
  'crates.io:paste:1.0.15': ['RUSTSEC-2099-0002'], 'crates.io:atty:0.2.14': ['RUSTSEC-2099-0003'], 'crates.io:idna:0.5.0': ['RUSTSEC-2099-0004'],
  'npm:postcss:8.5.10': ['GHSA-post-0001'], 'npm:postcss:8.4.0': ['GHSA-post-0001'],
};
// Registry records.
const REGISTRY = {
  'registry.npmjs.org/minimatch': { license: 'BlueOak-1.0.0', 'dist-tags': { latest: '10.0.1' }, versions: { '3.1.2': { license: 'ISC' }, '10.0.1': { license: 'BlueOak-1.0.0' } } },
  'registry.npmjs.org/glob': { license: 'BlueOak-1.0.0', 'dist-tags': { latest: '13.0.0' }, versions: { '8.1.0': { license: 'ISC' }, '13.0.0': { license: 'BlueOak-1.0.0' } } },
  'registry.npmjs.org/lru-cache': { license: 'BlueOak-1.0.0', 'dist-tags': { latest: '11.0.2' }, versions: { '5.1.1': { licenses: [{ type: 'ISC', url: 'https://example.invalid/isc' }] }, '11.0.2': { license: 'BlueOak-1.0.0' } } },
  'registry.npmjs.org/@sentry/node': { license: 'MIT', 'dist-tags': { latest: '10.69.0' }, versions: { '10.69.0': { license: 'MIT' } } },
  'crates.io/api/v1/crates/tar': { crate: { newest_version: '0.4.45' }, versions: [{ num: '0.4.45', license: 'MIT/Apache-2.0', yanked: false }, { num: '0.4.38', license: 'MIT/Apache-2.0', yanked: false }] },
  'crates.io/api/v1/crates/serde': { crate: { newest_version: '1.0.219' }, versions: [{ num: '1.0.219', license: 'MIT OR Apache-2.0', yanked: false }] },
  'rubygems.org/api/v1/versions/rack.json': [{ number: '3.1.8', licenses: ['MIT'] }, { number: '2.2.8', licenses: ['MIT'] }],
  'pypi.org/pypi/requests/json': { info: { version: '2.32.3', license_expression: 'Apache-2.0', classifiers: [] }, releases: {} },
  'pypi.org/pypi/flask/json': { info: { version: '3.1.0', license: '', classifiers: ['License :: OSI Approved :: BSD License'] }, releases: {} },
  'pypi.org/pypi/oldlib/json': { info: { version: '5.0.0', license_expression: 'GPL-3.0-only', classifiers: [] }, releases: {} },
};
// Version license records of the batch service.
const BATCH = { 'GO\0github.com/acme/parse\0v2.0.0': ['BSD-3-Clause'], 'PYPI\0oldlib\x001.0.0': ['MIT'], 'CARGO\0itoa\x001.0.11': ['MIT OR Apache-2.0'] };

const calls = [];
let network = 'up';
const reply = (payload) => ({ ok: true, status: 200, json: async () => payload });
globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
  calls.push({ url: u, body: opts.body ? String(opts.body) : null, at: Date.now() });
  if (network === 'down') throw new Error('network unreachable');
  if (u.includes('api.osv.dev/v1/querybatch')) {
    const { queries } = JSON.parse(opts.body);
    return reply({ results: queries.map((q) => ({ vulns: (MATCH[`${q.package.ecosystem}:${q.package.name}:${q.version}`] || []).map((id) => ({ id })) })) });
  }
  const vm = /api\.osv\.dev\/v1\/vulns\/(.+)$/.exec(u);
  if (vm) return ADVISORIES[vm[1]] ? reply({ id: vm[1], ...ADVISORIES[vm[1]] }) : { ok: false, status: 404, json: async () => ({}) };
  if (u.includes('api.deps.dev/v3alpha/versionbatch')) {
    const { requests } = JSON.parse(opts.body);
    return reply({ responses: requests.map((r) => { const k = r.versionKey; const lic = BATCH[`${k.system}\0${k.name}\0${k.version}`]; return lic ? { request: r, version: { versionKey: k, licenses: lic } } : { request: r }; }) });
  }
  for (const [pattern, payload] of Object.entries(REGISTRY)) if (u.endsWith(pattern)) return reply(payload);
  return { ok: false, status: 404, json: async () => ({}) };
};

const { parseManifests, queryOSV, queryRegistries, _internals } = await import('../src/engine.js');
const { analyzeLicenseGraph, _internals: LG } = await import('../src/posture/license-graph.js');
const { evaluateLicensePolicy } = await import('../src/posture/license-policy.js');
const { resolveComponentLicense, npmLicense, pypiLicense } = await import('../src/sca/license-data.js');
const { selectFix, compareVersions } = await import('../src/sca/versions.js');
const { dedupeAdvisoryAliases, annotateScaBasis } = await import('../src/sca/basis.js');
const { normalizeFindings, toCSV, toMarkdown, toSARIF, toJSON } = await import('../src/report/index.js');

// The same steps the engine takes for a dependency scan, without the rest of a scan.
async function depScan(files) {
  const components = parseManifests(files);
  const raw = await queryOSV(components, files);
  const supplyChain = annotateScaBasis(dedupeAdvisoryAliases(raw));
  return { components, supplyChain, vulns: supplyChain.filter((s) => s.type === 'vulnerable_dep') };
}
async function licensed(components) {
  const map = await queryRegistries(components, () => {}, { cratesIntervalMs: 0 });
  const key = (c) => (c.ecosystem === 'maven' && c.group ? `maven:${c.group}/${c.name}` : `${c.ecosystem}:${c.name}`);
  return { map, components: components.map((c) => ({ ...c, ...resolveComponentLicense(c, map.get(key(c)) || {}) })) };
}
const cargoLock = (...pkgs) => 'version = 3\n\n' + pkgs.map(([name, version, source, deps]) => `[[package]]\nname = "${name}"\nversion = "${version}"\n${source ? `source = "${REG}"\n` : ''}${deps ? `dependencies = [\n${deps.map((d) => ` "${d}",`).join('\n')}\n]\n` : ''}`).join('\n');
const npmLock = (root, pkgs) => JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { '': { name: 'app', version: '1.0.0', ...root }, ...pkgs } });
const comp = (ecosystem, name, version, extra = {}) => ({ ecosystem, name, version, filePath: 'manifest', ...extra });
const text = (findings) => JSON.stringify(findings);

// ═══ P0-3 / DEP-02: the fix comes from the installed version's release line ═══

test('P0-3: the fix is the fixed release of the affected range that contains the installed version (five multi-branch advisories)', () => {
  const cases = [
    ['cross-spawn', '7.0.6', 'GHSA-spawn-0001', '7.1.0'],
    ['next', '16.3.4', 'GHSA-next-0001', '16.4.1'],
    ['ws', '7.5.9', 'GHSA-ws-0001', '7.5.10'],
    ['activesupport', '7.0.4', 'GHSA-asup-0001', '7.0.7.1'],
    ['glob', '11.0.3', 'GHSA-glob-0001', '11.1.0'],
  ];
  for (const [name, installed, id, want] of cases) {
    const adv = ADVISORIES[id];
    const affectedRanges = adv.affected.flatMap((a) => a.ranges.map((r) => ({ ...r, package: a.package.name, ecosystem: a.package.ecosystem })));
    const fixedVersions = affectedRanges.flatMap((r) => r.events.map((e) => e.fixed).filter(Boolean)).sort();
    const fix = selectFix({ installed, affectedRanges, fixedVersions, pkg: { name } });
    assert.equal(fix.patchedVersion, want, `${name}@${installed}`);
    assert.equal(fix.basis, 'matching-interval');
    assert.equal(compareVersions(fix.patchedVersion, installed), 1, 'a fix is never at or below the installed version');
    // The old rule, the first fixed version in the advisory, is the answer for some OTHER line.
    assert.notEqual(fixedVersions[0], want, `${name}: the fixture really has an earlier fixed version on another line`);
  }
});

test('P0-3: end to end, cross-spawn 7.0.6 is told 7.1.0 and next 16.3.4 is told 16.4.1; an older line still gets its own fix', async () => {
  const { vulns } = await depScan({
    'package.json': JSON.stringify({ name: 'app', dependencies: { 'cross-spawn': '^7.0.3', next: '^16.0.0' } }),
    'package-lock.json': npmLock({ dependencies: { 'cross-spawn': '^7.0.3', next: '^16.0.0' } }, { 'node_modules/cross-spawn': { version: '7.0.6' }, 'node_modules/next': { version: '16.3.4' } }),
  });
  const spawn = vulns.find((v) => v.name === 'cross-spawn');
  const next = vulns.find((v) => v.name === 'next');
  assert.ok(spawn && next, 'both real matches are retained');
  assert.equal(spawn.patchedVersion, '7.1.0'); assert.equal(spawn.range, '< 7.1.0'); assert.deepEqual(spawn.fixedVersions, ['7.1.0']);
  assert.equal(next.patchedVersion, '16.4.1'); assert.equal(next.range, '< 16.4.1');
  assert.ok(!text(vulns.map((v) => [v.range, v.fixedVersions, v.patchedVersion])).includes('6.0.7'), 'the other line\'s fix is not offered');
  assert.deepEqual(spawn.advisoryFixedVersions, ['6.0.7', '7.1.0'], 'every fixed version of the advisory is still recorded');
  assert.equal(spawn.affectedRanges.length, 2, 'every affected range is kept');
  // The other direction: someone on the old line is told the old line's fix.
  const old = selectFix({ installed: '6.0.5', affectedRanges: spawn.affectedRanges, fixedVersions: spawn.advisoryFixedVersions, pkg: { name: 'cross-spawn' } });
  assert.equal(old.patchedVersion, '6.0.7');
});

test('P0-3: no range contains the version: the lowest fixed release above it; none above it: "no fixed release on this line"', () => {
  const affectedRanges = [{ type: 'SEMVER', package: 'p', events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }] }, { type: 'SEMVER', package: 'p', events: [{ introduced: '3.0.0' }, { fixed: '3.1.0' }] }];
  const between = selectFix({ installed: '2.0.0', affectedRanges, fixedVersions: ['1.2.0', '3.1.0'], pkg: { name: 'p' } });
  assert.equal(between.patchedVersion, '3.1.0'); assert.equal(between.basis, 'lowest-fixed-above');
  const past = selectFix({ installed: '4.0.0', affectedRanges, fixedVersions: ['1.2.0', '3.1.0'], pkg: { name: 'p' } });
  assert.equal(past.patchedVersion, null);
  assert.match(past.explanation, /^no fixed release on this line/);
  // A record cached before ranges were kept still never yields a fix at or below the installed version.
  const legacy = selectFix({ installed: '7.0.6', affectedRanges: null, fixedVersions: ['6.0.7', '7.1.0'] });
  assert.equal(legacy.patchedVersion, '7.1.0');
  assert.equal(selectFix({ installed: '7.2.0', affectedRanges: null, fixedVersions: ['6.0.7', '7.1.0'] }).patchedVersion, null);
});

test('DEP-02: a fix on another Go module path is not a fix for this one; the null and its explanation survive every export', async () => {
  const files = { 'go.mod': 'module example.invalid/svc\n\ngo 1.22\n\nrequire (\n\tgithub.com/acme/old v1.2.0 // indirect\n)\n' };
  const { supplyChain, vulns } = await depScan(files);
  assert.equal(vulns.length, 1, 'the indirect match is retained');
  const v = vulns[0];
  assert.equal(v.patchedVersion, null); assert.equal(v.suggestedUpgrade, null);
  assert.deepEqual(v.fixedVersions, []);
  assert.match(v.fixExplanation, /no fixed release on this line/);
  assert.match(v.fixExplanation, /github\.com\/acme\/new/, 'the explanation says whose fix it is');
  assert.equal(v.range, 'no fixed release on this line');
  assert.ok(v.advisoryFixedVersions.includes('1.4.0'), 'the advisory\'s own data is not thrown away');
  const scan = { findings: [], secrets: [], logicVulns: [], supplyChain };
  const row = normalizeFindings(scan).find((f) => f.kind === 'sca');
  assert.equal(row.patchedVersion, null); assert.equal(row.fixedIn, null);
  assert.match(row.remediation, /No fixed release on this line/);
  for (const [name, out] of [['json', JSON.stringify(toJSON(scan))], ['csv', toCSV(scan)], ['markdown', toMarkdown(scan)], ['sarif', JSON.stringify(toSARIF(scan))]]) {
    assert.match(String(out), /[Nn]o fixed release on this line/, `${name} carries the explanation`);
  }
});

test('DEP-02: the patch for the matching line and a suggested upgrade are separate fields', () => {
  // The matching line's patch (1.5.2) lands inside a second affected range of the same advisory; the suggestion clears both.
  const affectedRanges = [{ type: 'SEMVER', package: 'p', events: [{ introduced: '1.0.0' }, { fixed: '1.5.2' }] }, { type: 'SEMVER', package: 'p', events: [{ introduced: '1.5.0' }, { fixed: '1.6.0' }] }];
  const fix = selectFix({ installed: '1.4.0', affectedRanges, fixedVersions: ['1.5.2', '1.6.0'], pkg: { name: 'p' } });
  assert.equal(fix.patchedVersion, '1.5.2');
  assert.equal(fix.suggestedUpgrade, '1.6.0');
});

// ═══ P0-4 / DEP-01: the version comes from the lockfile ═══

const TAR_TOML = '[package]\nname = "svc"\nversion = "0.1.0"\n\n[dependencies]\ntar = "0.4.38"\n';

test('P0-4: tar = "0.4.38" in Cargo.toml with 0.4.45 in Cargo.lock is not a finding; the locked version is the only one reported', async () => {
  const files = { 'Cargo.toml': TAR_TOML, 'Cargo.lock': cargoLock(['svc', '0.1.0', false, ['tar']], ['tar', '0.4.45', true]) };
  const { components, vulns } = await depScan(files);
  const tar = components.filter((c) => c.name === 'tar');
  assert.deepEqual(tar.map((c) => [c.version, c.filePath]), [['0.4.45', 'Cargo.lock']], 'no package is reported from both a manifest and its lockfile');
  assert.equal(tar[0].declaredVersion, '0.4.38'); assert.equal(tar[0].resolvedVersion, '0.4.45');
  assert.equal(vulns.filter((v) => v.name === 'tar').length, 0, 'the advisory ends before the locked version');
  assert.deepEqual(components.resolution.suppressed.map((s) => [s.name, s.manifest, s.resolvedVersions]), [['tar', 'Cargo.toml', ['0.4.45']]]);
});

test('P0-4: when the lockfile itself holds the vulnerable version, the finding fires on the locked version with the right fix', async () => {
  const files = { 'Cargo.toml': TAR_TOML, 'Cargo.lock': cargoLock(['svc', '0.1.0', false, ['tar']], ['tar', '0.4.38', true]) };
  const { vulns } = await depScan(files);
  assert.equal(vulns.length, 1);
  const v = vulns[0];
  assert.equal(v.file, 'Cargo.lock'); assert.equal(v.version, '0.4.38');
  assert.equal(v.declaredVersion, '0.4.38'); assert.equal(v.resolvedVersion, '0.4.38'); assert.equal(v.versionResolution, 'locked');
  assert.equal(v.patchedVersion, '0.4.45'); assert.equal(v.basis.versionBasis, 'locked');
  assert.equal(v.severity, 'critical', 'a CVSS 9.8 vector rates the advisory');
});

test('P0-4: with no lockfile the finding is a declared constraint, at reduced confidence, and shows the constraint', async () => {
  const { supplyChain, vulns } = await depScan({ 'Cargo.toml': TAR_TOML });
  assert.equal(vulns.length, 1, 'a requirement with no lockfile is still evaluated');
  const v = vulns[0];
  assert.equal(v.versionResolution, 'declared-constraint'); assert.equal(v.versionConfidence, 'reduced');
  assert.equal(v.declaredVersion, '0.4.38'); assert.equal(v.resolvedVersion, null);
  assert.match(v.resolutionNote, /no lockfile/);
  assert.equal(v.basis.versionBasis, 'declared-constraint');
  const row = normalizeFindings({ findings: [], secrets: [], logicVulns: [], supplyChain }).find((f) => f.kind === 'sca');
  assert.match(row.vuln, /declared "0\.4\.38", no lockfile/, 'the constraint is shown, not a bare version');
  assert.equal(row.resolvedVersion, null);
});

test('P0-4: a root package.json beside a current-format pnpm lockfile reports postcss at the locked 8.5.10', async () => {
  const files = {
    'package.json': JSON.stringify({ name: 'root', dependencies: { postcss: '^8.4.0', '@acme/ui': 'workspace:*' } }, null, 2),
    'pnpm-lock.yaml': "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      postcss:\n        specifier: ^8.4.0\n        version: 8.5.10\n      '@acme/ui':\n        specifier: workspace:*\n        version: link:packages/ui\n\npackages:\n\n  nanoid@3.3.7:\n    resolution: {integrity: sha512-a}\n\n  postcss@8.5.10:\n    resolution: {integrity: sha512-b}\n\nsnapshots:\n\n  nanoid@3.3.7: {}\n\n  postcss@8.5.10:\n    dependencies:\n      nanoid: 3.3.7\n",
  };
  const { components, vulns } = await depScan(files);
  assert.deepEqual(components.filter((c) => c.name === 'postcss').map((c) => [c.version, c.filePath]), [['8.5.10', 'pnpm-lock.yaml']]);
  const v = vulns.filter((x) => x.name === 'postcss');
  assert.equal(v.length, 1, 'the real match at the locked version is retained, once');
  assert.equal(v[0].version, '8.5.10'); assert.equal(v[0].declaredVersion, '^8.4.0'); assert.equal(v[0].patchedVersion, '8.5.11');
  assert.ok(!vulns.some((x) => x.version === '8.4.0'), 'the lower bound of the requirement is not reported');
});

test('DEP-01: Yarn selectors and Bundler resolutions pick the workspace\'s own version; a stale lockfile is unresolved, not clean', () => {
  const yarn = parseManifests({
    'package.json': JSON.stringify({ name: 'app', dependencies: { 'cross-spawn': '^7.0.3' } }),
    'yarn.lock': '# yarn lockfile v1\n\n\ncross-spawn@^6.0.0:\n  version "6.0.5"\n  resolved "https://example.invalid/a.tgz"\n\ncross-spawn@^7.0.3:\n  version "7.0.6"\n  resolved "https://example.invalid/b.tgz"\n  dependencies:\n    which "^2.0.1"\n\nwhich@^2.0.1:\n  version "2.0.2"\n  resolved "https://example.invalid/c.tgz"\n',
  });
  const seven = yarn.find((c) => c.name === 'cross-spawn' && c.version === '7.0.6');
  const six = yarn.find((c) => c.name === 'cross-spawn' && c.version === '6.0.5');
  assert.equal(seven.relationship, 'direct'); assert.equal(seven.declaredVersion, '^7.0.3');
  assert.notEqual(six.relationship, 'direct', 'the other selector\'s version is not the one this manifest asked for');
  assert.equal(yarn.find((c) => c.name === 'which').relationship, 'transitive');

  const gems = parseManifests({
    'Gemfile': "source 'https://rubygems.org'\ngem 'rack'\ngem 'activesupport', '~> 7.0.0'\ngem 'internal_tools', path: '../internal_tools'\n",
    'Gemfile.lock': 'GEM\n  remote: https://rubygems.org/\n  specs:\n    activesupport (7.0.4)\n      i18n (>= 1.6)\n    i18n (1.14.6)\n    rack (2.2.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  activesupport (~> 7.0.0)\n  rack\n',
  });
  // INV-01: an entry with no version is a placeholder; the release in use is what the lockfile resolved.
  assert.deepEqual(gems.filter((c) => c.name === 'rack').map((c) => c.version), ['2.2.8'], 'the 0.0.0 placeholder is replaced by the resolved version');
  assert.ok(!gems.some((c) => c.version === '0.0.0' && !c.noRegistrySource));
  assert.equal(gems.find((c) => c.name === 'activesupport').version, '7.0.4');
  assert.equal(gems.find((c) => c.name === 'i18n').relationship, 'transitive');
  assert.equal(gems.find((c) => c.name === 'internal_tools').noRegistrySource, true);

  const stale = parseManifests({ 'Cargo.toml': '[dependencies]\ntar = "0.5.0"\n', 'Cargo.lock': cargoLock(['svc', '0.1.0', false, ['tar']], ['tar', '0.4.38', true]) });
  assert.deepEqual(stale.filter((c) => c.name === 'tar').map((c) => c.versionResolution), ['unresolved', 'unresolved'], 'both sides of a conflict stay visible');
  assert.equal(stale.resolution.unresolved.length, 1);
  assert.match(stale.resolution.unresolved[0].note, /does not satisfy/);
});

test('DEP-01: a Go checksum file alone does not establish the selected version: reported as unresolved, never dropped', async () => {
  const sum = 'github.com/acme/old v1.2.0 h1:aaaa=\ngithub.com/acme/old v1.2.0/go.mod h1:bbbb=\n';
  const alone = await depScan({ 'svc/go.sum': sum });
  assert.equal(alone.vulns.length, 1, 'the match is not hidden as clean');
  assert.equal(alone.vulns[0].versionResolution, 'unresolved'); assert.equal(alone.vulns[0].resolvedVersion, null);
  assert.equal(alone.vulns[0].relationship, 'unknown');
  assert.match(alone.vulns[0].resolutionNote, /checksums alone do not establish/);
  assert.equal(alone.vulns[0].basis.versionBasis, 'unresolved');
  // With a module file that selects the same version, it is resolved.
  const both = await depScan({ 'svc/go.mod': 'module example.invalid/svc\n\nrequire github.com/acme/old v1.2.0\n', 'svc/go.sum': sum });
  assert.equal(both.vulns.length, 1);
  assert.equal(both.vulns[0].versionResolution, 'locked'); assert.equal(both.vulns[0].relationship, 'direct');
  // A module file that selects ANOTHER version: the checksum entry for the old one stays visible and unresolved.
  const moved = parseManifests({ 'svc/go.mod': 'module example.invalid/svc\n\nrequire github.com/acme/old v1.3.0\n', 'svc/go.sum': sum });
  const old = moved.find((c) => c.version === '1.2.0');
  assert.equal(old.versionResolution, 'unresolved'); assert.match(old.resolutionNote, /selects github\.com\/acme\/old 1\.3\.0/);
});

test('DEP-01: a local path crate never matches a registry package of a similar name', async () => {
  // The advisory service WOULD answer for "helpers 0.1.0" (see MATCH); the local crate must not be asked about.
  const files = { 'Cargo.toml': '[dependencies]\nhelpers = { path = "../helpers", version = "0.1.0" }\n', 'Cargo.lock': cargoLock(['svc', '0.1.0', false, ['helpers']], ['helpers', '0.1.0', false]) };
  calls.length = 0;
  const local = await depScan(files);
  assert.equal(local.vulns.length, 0);
  assert.ok(!calls.some((c) => c.body && c.body.includes('"helpers"')), 'the local crate\'s name is not sent to the advisory service');
  // The registry crate of that name and version, in another project, is still matched.
  const registry = await depScan({ 'Cargo.lock': cargoLock(['other', '0.1.0', false, ['helpers']], ['helpers', '0.1.0', true]) });
  assert.equal(registry.vulns.length, 1);
  assert.equal(registry.vulns[0].packageOrigin, 'registry');
});

// ═══ DEP-03: direct, transitive, unknown, each with its evidence ═══

test('DEP-03: a manifest declaration, a selected indirect dependency and an absent lockfile give three distinct explanations', () => {
  const comps = parseManifests({
    'web/package.json': JSON.stringify({ name: 'web', dependencies: { next: '^16.0.0' } }),
    'web/package-lock.json': npmLock({ dependencies: { next: '^16.0.0' } }, { 'node_modules/next': { version: '16.3.4', dependencies: { postcss: '8.5.10' } }, 'node_modules/postcss': { version: '8.5.10' } }),
    'tool/package.json': JSON.stringify({ name: 'tool', dependencies: { ws: '^7.5.9' } }),
    'orphan/yarn.lock': '# yarn lockfile v1\n\n\nglob@^11.0.0:\n  version "11.0.3"\n  resolved "https://example.invalid/g.tgz"\n',
  });
  const next = comps.find((c) => c.name === 'next'), postcss = comps.find((c) => c.name === 'postcss'), ws = comps.find((c) => c.name === 'ws'), glob = comps.find((c) => c.name === 'glob');
  assert.equal(next.relationship, 'direct'); assert.equal(next.relationshipEvidence.kind, 'manifest-entry'); assert.equal(next.relationshipEvidence.file, 'web/package.json');
  assert.equal(postcss.relationship, 'transitive'); assert.equal(postcss.relationshipEvidence.kind, 'lockfile-graph-edge');
  assert.deepEqual(postcss.relationshipEvidence.parents, ['next']); assert.deepEqual(postcss.depChain, ['next', 'postcss']);
  assert.equal(ws.relationship, 'direct'); assert.match(ws.relationshipEvidence.missingInput, /no lockfile/);
  assert.equal(glob.relationship, 'unknown'); assert.match(glob.relationshipEvidence.missingInput, /no package\.json beside orphan\/yarn\.lock/);
  const explanations = [next, postcss, ws, glob].map((c) => c.relationshipEvidence.explanation);
  assert.equal(new Set(explanations).size, 4, 'each case explains itself differently');
  for (const c of comps) assert.ok(c.relationshipEvidence && (c.relationshipEvidence.kind !== 'none' || c.relationshipEvidence.missingInput), `${c.name}: evidence or the missing input is named`);
});

test('DEP-03: a hoisted lockfile entry is not "direct" because of where it sits; the finding carries the relationship and its chain', async () => {
  const { vulns } = await depScan({
    'package.json': JSON.stringify({ name: 'app', dependencies: { next: '^16.0.0' } }),
    'package-lock.json': npmLock({ dependencies: { next: '^16.0.0' } }, { 'node_modules/next': { version: '16.3.4', dependencies: { postcss: '8.5.10' } }, 'node_modules/postcss': { version: '8.5.10' } }),
  });
  const next = vulns.find((v) => v.name === 'next'), postcss = vulns.find((v) => v.name === 'postcss');
  assert.equal(next.isDirect, true); assert.equal(next.relationship, 'direct');
  assert.equal(postcss.isDirect, false); assert.equal(postcss.relationship, 'transitive');
  assert.deepEqual(postcss.depChain, ['next', 'postcss']);
  assert.equal(postcss.basis.relationshipEvidence.kind, 'lockfile-graph-edge');
});

// ═══ REP-02: identity ═══

test('REP-02: every row has its own id and a stable fingerprint; two workspaces stay distinct; alias records become one issue with both ids', async () => {
  const lock = npmLock({ dependencies: { 'cross-spawn': '^7.0.3' } }, { 'node_modules/cross-spawn': { version: '7.0.6' } });
  const files = {
    'apps/a/package.json': JSON.stringify({ name: 'a', dependencies: { 'cross-spawn': '^7.0.3' } }), 'apps/a/package-lock.json': lock,
    'apps/b/package.json': JSON.stringify({ name: 'b', dependencies: { 'cross-spawn': '^7.0.3' } }), 'apps/b/package-lock.json': lock,
    'svc/go.mod': 'module example.invalid/svc\n\nrequire github.com/acme/parse v2.0.0\n',
  };
  const first = await depScan(files);
  const spawn = first.vulns.filter((v) => v.name === 'cross-spawn');
  assert.equal(spawn.length, 2, 'the same package in two workspaces is two rows');
  assert.deepEqual(spawn.map((v) => v.workspace).sort(), ['apps/a', 'apps/b']);
  assert.notEqual(spawn[0].issueFingerprint, spawn[1].issueFingerprint);
  const ids = first.vulns.map((v) => v.occurrenceId);
  assert.equal(new Set(ids).size, ids.length, 'no two rows share an occurrence id');
  assert.ok(first.vulns.every((v) => /^dep-[0-9a-f]{16}$/.test(v.issueFingerprint)));

  const parse = first.vulns.filter((v) => v.name === 'github.com/acme/parse');
  assert.equal(parse.length, 1, 'two advisory ids that are aliases of one advisory are one issue');
  assert.deepEqual(parse[0].advisoryIds, ['CVE-2099-1111', 'GHSA-alia-0001', 'GO-2099-0002'], 'and it keeps every id');
  assert.equal(parse[0].severity, 'high', 'the rated record of the pair supplies the rating');

  // Stable across scans, and across the order the files are read in.
  const again = await depScan(Object.fromEntries(Object.entries(files).reverse()));
  assert.deepEqual(again.vulns.map((v) => v.issueFingerprint).sort(), first.vulns.map((v) => v.issueFingerprint).sort());
  // The exported rows use those identities.
  const rows = normalizeFindings({ findings: [], secrets: [], logicVulns: [], supplyChain: first.supplyChain }).filter((f) => f.kind === 'sca');
  assert.equal(new Set(rows.map((r) => r.id)).size, rows.length);
  assert.ok(rows.every((r) => r.stableId && r.issueFingerprint === r.stableId));
});

// ═══ P1-6: informational advisories and unrated advisories ═══

test('P1-6: unmaintained is an info maintenance note, unsound is low, an advisory with no score is unrated; a scored one keeps its rating', async () => {
  const files = { 'Cargo.lock': cargoLock(['svc', '0.1.0', false, ['paste', 'atty', 'idna', 'tar']], ['paste', '1.0.15', true], ['atty', '0.2.14', true], ['idna', '0.5.0', true], ['tar', '0.4.38', true]) };
  const { supplyChain, vulns } = await depScan(files);
  const by = Object.fromEntries(vulns.map((v) => [v.name, v]));
  assert.equal(by.paste.severity, 'info'); assert.equal(by.paste.advisoryClass, 'maintenance');
  assert.equal(by.atty.severity, 'low'); assert.equal(by.atty.advisoryClass, 'unsound');
  assert.equal(by.idna.severityRating, 'unrated'); assert.notEqual(by.idna.severity, 'medium'); assert.match(by.idna.severityBasis, /^unrated/);
  assert.equal(by.idna.advisoryClass, 'vulnerability', 'unrated is still a vulnerability record, and it is still reported');
  assert.equal(by.tar.severity, 'critical'); assert.equal(by.tar.severityRating, 'rated'); assert.equal(by.tar.advisoryClass, 'vulnerability');
  assert.ok(!vulns.some((v) => v.severity === 'medium'), 'nothing here is "medium" by default');
  const rows = normalizeFindings({ findings: [], secrets: [], logicVulns: [], supplyChain });
  assert.match(rows.find((r) => r.package === 'paste').vuln, /^Maintenance note/);
  assert.match(rows.find((r) => r.package === 'idna').vuln, /severity unrated/);
  // The classifier itself: a named severity and a CVSS vector are both ratings.
  const c = _internals._classifyAdvisory;
  assert.equal(c({ database_specific: { severity: 'MODERATE' } }, null).severity, 'medium');
  assert.equal(c({}, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N').severity, 'high');
  assert.equal(c({ affected: [{ database_specific: { informational: 'notice' } }] }, null).advisoryClass, 'notice');
});

// ═══ P2-5: reachable needs a named symbol and a call path ═══

test('P2-5: a method name in a file that does not import the package is not a call; an import alone is "imported"; a real call is "reachable" with its path', () => {
  const annotate = _internals._annotateFunctionReachability;
  const sc = (extra) => ({ type: 'vulnerable_dep', ecosystem: 'npm', name: 'tar', version: '6.1.0', ...extra });
  // The package is imported by one script, which never calls an affected function. Another file has an unrelated `.x(` call.
  const fc = {
    'util/publish.ts': "import * as tar from 'tar';\nexport async function pack(dir: string) { return tar.c({ cwd: dir }, ['.']); }\n",
    'web/matrix.ts': "export function scale(m: any) {\n  return m.x(2);\n}\nexport function run(m: any) { return scale(m); }\n",
  };
  const stray = sc({ reachable: true, vulnerableFunctionCallSites: [{ pkg: 'tar', fn: 'x', file: 'web/matrix.ts', line: 2 }], usedVulnerableFunctions: ['x'] });
  const noSites = sc({ reachable: true, vulnerableFunctionCallSites: [] });
  const notImported = sc({ reachable: false, vulnerableFunctionCallSites: [] });
  const callGraph = { 'web/matrix.ts': { scale: { calls: new Set() }, run: { calls: new Set(['scale']) } } };
  annotate([stray, noSites, notImported], [], callGraph, fc);
  assert.equal(stray.functionReachable, 'imported', 'a caller exists for the stray site, and it still is not reachable');
  assert.deepEqual(stray.vulnerableFunctionCallSites, [], 'the unattributed site is not kept as evidence');
  assert.equal(stray.reachabilityEvidence.path, null);
  assert.equal(noSites.functionReachable, 'imported');
  assert.equal(notImported.functionReachable, 'unknown');

  // The other direction: the affected function called inside a route handler of a file that imports the package.
  const app = { 'server/app.js': "const tar = require('tar');\napp.post('/unpack', (req, res) => {\n  tar.x({ file: req.body.file });\n  res.end();\n});\n" };
  const real = sc({ reachable: true, vulnerableFunctionCallSites: [{ pkg: 'tar', fn: 'x', file: 'server/app.js', line: 3 }], usedVulnerableFunctions: ['x'] });
  annotate([real], [{ method: 'POST', path: '/unpack', file: 'server/app.js', line: 2 }], {}, app);
  assert.equal(real.functionReachable, 'reachable'); assert.equal(real.routeReachable, true);
  assert.equal(real.reachabilityEvidence.symbol, 'x');
  assert.deepEqual(real.reachabilityEvidence.callSite, { file: 'server/app.js', line: 3 });
  assert.ok(real.reachabilityEvidence.path.length >= 2 && /POST \/unpack/.test(real.reachabilityEvidence.path[0]));
});

// ═══ P0-2 / INV-01: licenses ═══

test('P0-2.1: Cargo, RubyGems, PyPI and Go record the license of the installed version', async () => {
  const { components } = await licensed([
    comp('cargo', 'tar', '0.4.45'), comp('rubygems', 'rack', '2.2.8'), comp('pypi', 'requests', '2.32.3'), comp('pypi', 'flask', '3.1.0'),
    comp('pypi', 'oldlib', '1.0.0'), comp('golang', 'github.com/acme/parse', '2.0.0'), comp('cargo', 'itoa', '1.0.11'),
  ]);
  const by = Object.fromEntries(components.map((c) => [c.name, c]));
  assert.equal(by.tar.license, 'MIT/Apache-2.0'); assert.equal(by.tar.licenseSource, 'registry-version-record');
  assert.equal(by.rack.license, 'MIT');
  assert.equal(by.requests.license, 'Apache-2.0', 'license_expression');
  assert.equal(by.flask.license, 'BSD-3-Clause', 'trove classifier');
  assert.equal(by.oldlib.license, 'MIT', 'an older release is not given the latest release\'s license');
  assert.equal(by.oldlib.licenseEvidence.packageRecord, 'GPL-3.0-only');
  assert.equal(by['github.com/acme/parse'].license, 'BSD-3-Clause');
  assert.equal(by.itoa.license, 'MIT OR Apache-2.0', 'a crate the registry did not answer for is resolved by the batch lookup');
  assert.equal(analyzeLicenseGraph(components).findings.length, 0, 'none of them is a finding');
});

test('P0-2.2: the installed version\'s license wins over the package-level one: minimatch@3.1.2, glob@8.1.0 and lru-cache@5.1.1 are ISC', async () => {
  const { components } = await licensed([comp('npm', 'minimatch', '3.1.2'), comp('npm', 'glob', '8.1.0'), comp('npm', 'lru-cache', '5.1.1')]);
  for (const c of components) {
    assert.equal(c.license, 'ISC', c.name);
    assert.equal(c.licenseSource, 'registry-version-record');
    assert.equal(c.licenseEvidence.packageRecord, 'BlueOak-1.0.0', 'the newer major\'s license is recorded as the package record, not applied');
  }
  assert.equal(npmLicense({ licenses: [{ type: 'ISC' }] }), 'ISC', 'the legacy licenses array is read');
  assert.equal(npmLicense({ license: { type: 'MIT' } }), 'MIT');
  // The other direction: with no version record, the package record is used and labelled as such.
  const fallback = resolveComponentLicense(comp('npm', 'x', '1.0.0'), { license: 'MIT', versions: {} });
  assert.equal(fallback.license, 'MIT'); assert.equal(fallback.licenseSource, 'package-record');
  assert.match(fallback.licenseEvidence.note, /latest release/);
});

test('P0-2.3: SPDX expressions: OR takes the most permissive branch, AND the most restrictive, WITH keeps the base license', () => {
  const c = LG._classify;
  assert.equal(c('Apache-2.0 OR MIT'), 'permissive');
  assert.equal(c('MIT/Apache-2.0'), 'permissive', 'the older Cargo spelling of a choice');
  assert.equal(c('(MIT OR Apache-2.0) AND Unicode-3.0'), 'permissive');
  assert.equal(c('MIT OR GPL-3.0-only'), 'permissive');
  assert.equal(c('MIT AND GPL-3.0-only'), 'strong_copyleft');
  assert.equal(c('Apache-2.0 WITH LLVM-exception'), 'permissive');
  assert.equal(c('GPL-2.0-only WITH Classpath-exception-2.0'), 'strong_copyleft');
  assert.equal(c('MIT AND (LGPL-3.0-only OR AGPL-3.0-only)'), 'weak_copyleft');
  assert.equal(c('MIT AND Some-Unlisted-License'), 'unknown');
  assert.deepEqual(LG.parseSpdxExpression('A OR B AND C'), { op: 'OR', args: [{ id: 'A' }, { op: 'AND', args: [{ id: 'B' }, { id: 'C' }] }] }, 'AND binds tighter than OR');
  // 971 crates in the field report were "Apache-2.0 OR MIT": not a finding. A real network-copyleft dependency still is.
  const r = analyzeLicenseGraph([comp('cargo', 'serde', '1.0.219', { license: 'Apache-2.0 OR MIT' }), comp('npm', 'agpl-lib', '2.0.0', { license: 'AGPL-3.0-only' }), comp('npm', 'both', '1.0.0', { license: 'MIT AND AGPL-3.0-only' })], { distributionMode: 'saas' });
  assert.deepEqual(r.findings.map((f) => [f.package, f.severity]).sort(), [['agpl-lib', 'high'], ['both', 'high']]);
});

test('P0-2.4: first-party packages are skipped: a Cargo.lock entry with no source, and workspace, link, file and path dependencies', async () => {
  const files = {
    'Cargo.toml': '[dependencies]\nserde = "1"\nhelpers = { path = "../helpers", version = "0.1.0" }\n',
    'Cargo.lock': cargoLock(['svc', '0.1.0', false, ['serde', 'helpers']], ['helpers', '0.1.0', false], ['serde', '1.0.219', true]),
    'package.json': JSON.stringify({ name: 'root', dependencies: { '@acme/ui': 'workspace:*', '@acme/kit': 'link:../kit', '@acme/gen': 'file:./gen', minimatch: '3.1.2' } }),
  };
  const parsed = parseManifests(files);
  const local = parsed.filter((c) => c.noRegistrySource).map((c) => c.name).sort();
  assert.deepEqual(local, ['@acme/gen', '@acme/kit', '@acme/ui', 'helpers', 'svc']);
  calls.length = 0;
  const { components } = await licensed(parsed);
  for (const name of local) assert.ok(!calls.some((c) => c.url.includes(encodeURIComponent(name)) || c.url.endsWith('/' + name) || (c.body && c.body.includes(`"${name}"`))), `${name} is not sent to a registry`);
  const r = analyzeLicenseGraph(components, { distributionMode: 'saas' });
  assert.equal(r.summary.firstParty, 5);
  assert.equal(r.findings.length, 0, `no first-party package appears: ${r.findings.map((f) => f.vuln).join('; ')}`);
  assert.ok(!text(r.findings).includes('helpers'));
  // Under a policy that denies everything it does not list, the first-party packages still draw no verdict.
  assert.equal(evaluateLicensePolicy(components, { allow: ['ISC', 'MIT', 'APACHE-2.0'], deny: [], review: [], unknown: 'deny' }).length, 0);
  // The registry crate next to them was looked up and resolved.
  assert.equal(components.find((c) => c.name === 'serde').license, 'MIT OR Apache-2.0');
});

test('P0-2.5 / INV-01: unresolved licenses give one line per ecosystem, read "license unknown", and are no policy violation', async () => {
  network = 'down';
  let components;
  try { ({ components } = await licensed([...Array.from({ length: 40 }, (_, i) => comp('cargo', `crate-${i}`, '1.0.0')), ...Array.from({ length: 7 }, (_, i) => comp('rubygems', `gem-${i}`, '2.0.0')), comp('npm', 'agpl-lib', '2.0.0')])); } finally { network = 'up'; }
  components.find((c) => c.name === 'agpl-lib').license = 'AGPL-3.0-only'; // one component whose license IS known
  const r = analyzeLicenseGraph(components, { distributionMode: 'saas' });
  const gaps = r.findings.filter((f) => f.family === 'license-data-unavailable');
  assert.deepEqual(gaps.map((f) => f.vuln), ['License data unavailable for 40 cargo packages', 'License data unavailable for 7 rubygems packages']);
  assert.ok(gaps.every((f) => f.severity === 'info'));
  assert.equal(r.findings.length, 3, 'one line per ecosystem plus the one real finding, not one finding per package');
  assert.equal(r.findings.filter((f) => f.severity === 'high')[0].package, 'agpl-lib', 'a known incompatible license still fires');
  assert.ok(!/no license/i.test(text(r)), 'the words "no license" appear nowhere');
  assert.equal(r.summary.deny, 1); assert.equal(r.summary.review, 0); assert.equal(r.summary.licenseUnknown, 47);
  // Reviewable in the inventory, with the wording the requirement asks for.
  assert.equal(r.inventory.licenseUnknown.length, 47);
  assert.ok(r.inventory.licenseUnknown.every((e) => e.label === 'license unknown' && /^license unknown/.test(e.reason)));
  // No policy verdict from missing metadata alone, even under a policy that denies unrecognised licenses.
  const policy = evaluateLicensePolicy(components, { allow: ['MIT'], deny: ['AGPL-3.0-ONLY'], review: [], unknown: 'deny' });
  assert.deepEqual(policy.map((f) => f.package), ['agpl-lib']);
  assert.ok(!/no license|\(none\)/i.test(text(policy)));
});

test('P0-2.5: offline, a license resolved on an earlier scan is read from the cache; the rest is summarised, never per package', async () => {
  await licensed([comp('cargo', 'tar', '0.4.45')]); // resolves and caches
  process.env.AGENTIC_SECURITY_OFFLINE = '1';
  calls.length = 0;
  let components;
  try { ({ components } = await licensed([comp('cargo', 'tar', '0.4.45'), comp('cargo', 'never-seen', '1.0.0')])); } finally { delete process.env.AGENTIC_SECURITY_OFFLINE; }
  assert.equal(calls.length, 0, 'offline makes no request');
  assert.equal(components.find((c) => c.name === 'tar').license, 'MIT/Apache-2.0');
  const r = analyzeLicenseGraph(components);
  assert.deepEqual(r.findings.map((f) => f.vuln), ['License data unavailable for 1 cargo package']);
});

test('P0-2: registries are asked politely: crates.io one request at a time and spaced, licenses in one batch request', async () => {
  calls.length = 0;
  await queryRegistries([comp('cargo', 'polite-a', '1.0.0'), comp('cargo', 'polite-b', '1.0.0'), comp('cargo', 'polite-c', '1.0.0')], () => {}, { cratesIntervalMs: 60 });
  const crates = calls.filter((c) => c.url.includes('crates.io/api/v1/crates/'));
  assert.equal(crates.length, 3);
  assert.ok(crates[1].at - crates[0].at >= 50 && crates[2].at - crates[1].at >= 50, 'requests to the registry are spaced');
  assert.equal(calls.filter((c) => c.url.includes('versionbatch')).length, 1, 'three crates, one batch request');
  // When the time budget ends first, what was not looked up is counted, not silently dropped.
  process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS = '250';
  let map;
  try { map = await queryRegistries(Array.from({ length: 12 }, (_, i) => comp('cargo', `capped-${i}`, '1.0.0')), () => {}, { cratesIntervalMs: 200 }); } finally { delete process.env.AGENTIC_SECURITY_REGISTRY_BUDGET_MS; }
  assert.ok(map.enrichment.skipped >= 8, `skipped ${map.enrichment.skipped}`);
  assert.equal(map.enrichment.asked + map.enrichment.skipped, 12);
  assert.equal(map.enrichment.stopped.cargo, 'time-budget');
  assert.equal(map.licenseLookup.unresolved, 12);
});

test('P0-2.6: the permissive identifiers that used to be sent to review are permissive; a source-available one is still denied', () => {
  for (const id of ['BlueOak-1.0.0', 'MIT-0', 'Unicode-3.0', 'CC-BY-4.0', 'BSL-1.0', 'CDLA-Permissive-2.0']) {
    assert.equal(LG._classify(id), 'permissive', id);
    assert.equal(analyzeLicenseGraph([comp('npm', 'm', '1.0.0', { license: id })]).findings.length, 0, id);
  }
  // BSL-1.0 is the Boost license. The Business Source License is a different thing and stays denied.
  for (const id of ['BUSL-1.1', 'BSL-1.1']) assert.equal(analyzeLicenseGraph([comp('npm', 'm', '1.0.0', { license: id })]).findings[0].severity, 'high', id);
});

test('P0-2.7: the scope-wide relicense rule is gone; every remaining rule names one package and agrees with the registry at its boundary', async () => {
  const { components } = await licensed([comp('npm', '@sentry/node', '10.69.0', { group: '@sentry' })]);
  assert.equal(components[0].license, 'MIT');
  const sentry = analyzeLicenseGraph([...components, comp('npm', '@sentry/browser', '8.0.0', { license: 'MIT' }), comp('npm', 'redis', '4.7.0', { license: 'MIT' }), comp('npm', 'mongodb', '6.9.0', { license: 'Apache-2.0' })], { distributionMode: 'saas' });
  assert.deepEqual(sentry.findings, [], 'a package under a permissive license is not reported as relicensed');

  assert.ok(LG.KNOWN_RELICENSED.length >= 1);
  for (const r of LG.KNOWN_RELICENSED) {
    assert.equal(typeof r.package, 'string', 'an exact package name, not a pattern');
    assert.ok(!(r.pkg instanceof RegExp) && !/[*^$]/.test(r.package));
    assert.ok(r.ecosystem && r.boundary && r.registryLicenseAtBoundary && r.registryLicenseBeforeBoundary);
    assert.equal(r.registryLicenseAtBoundary.version, r.boundary);
    // The registry's license at the boundary is the rule's new license, and differs in kind from the one just before it.
    assert.equal(LG._classify(r.registryLicenseAtBoundary.license), LG._classify(r.to), `${r.package}: the registry at ${r.boundary}`);
    assert.equal(LG._classify(r.registryLicenseBeforeBoundary.license), LG._classify(r.from));
    assert.notEqual(LG._classify(r.from), LG._classify(r.to));
    assert.equal(compareVersions(r.registryLicenseBeforeBoundary.version, r.boundary), -1);
    const [group, name] = r.package.includes(':') ? r.package.split(':') : ['', r.package];
    const at = (version, license) => analyzeLicenseGraph([comp(r.ecosystem, name, version, { group, license })], { distributionMode: 'saas' }).findings.filter((f) => f.family === 'license-relicense');
    assert.equal(at(r.boundary, r.registryLicenseAtBoundary.license).length, 1, 'fires at the boundary');
    assert.equal(at(r.registryLicenseBeforeBoundary.version, r.registryLicenseBeforeBoundary.license).length, 0, 'not below it');
    assert.equal(at(r.boundary, r.from).length, 0, 'the registry record of the installed version wins over the rule');
    assert.equal(analyzeLicenseGraph([comp('npm', name, r.boundary, { license: r.from })]).findings.length, 0, 'a same-named package in another ecosystem is not matched');
  }
});

test('INV-01: each license names its evidence source, and a lockfile that disagrees with the registry version record is flagged', async () => {
  const files = {
    'package.json': JSON.stringify({ name: 'app', dependencies: { minimatch: '^3.1.2', glob: '^8.1.0', quiet: '^1.0.0' } }),
    'package-lock.json': npmLock({ dependencies: { minimatch: '^3.1.2', glob: '^8.1.0', quiet: '^1.0.0' } }, {
      'node_modules/minimatch': { version: '3.1.2', license: 'ISC' }, 'node_modules/glob': { version: '8.1.0', license: 'MIT' }, 'node_modules/quiet': { version: '1.0.0', license: 'ISC' } }),
  };
  const { components } = await licensed(parseManifests(files));
  const by = Object.fromEntries(components.map((c) => [c.name, c]));
  assert.equal(by.minimatch.license, 'ISC'); assert.equal(by.minimatch.licenseEvidence.lockfile, 'ISC'); assert.equal(by.minimatch.licenseEvidence.disagreement, false);
  // The registry has no record for `quiet`: the matching lock entry is the evidence, and says so.
  assert.equal(by.quiet.license, 'ISC'); assert.equal(by.quiet.licenseSource, 'lockfile');
  // glob: the lock entry says MIT, the registry's record for 8.1.0 says ISC.
  assert.equal(by.glob.licenseEvidence.disagreement, true);
  assert.equal(by.glob.license, 'ISC'); assert.match(by.glob.licenseEvidence.note, /lockfile records "MIT".*registry.*"ISC"/);
  const r = analyzeLicenseGraph(components);
  assert.deepEqual(r.inventory.disagreements.map((d) => [d.name, d.lockfile, d.registryVersionRecord]), [['glob', 'MIT', 'ISC']]);
  assert.equal(r.findings.length, 0);
  assert.equal(pypiLicense({ license: 'x'.repeat(400) }), '', 'a whole license text in the free-text field is not an identifier');
});
