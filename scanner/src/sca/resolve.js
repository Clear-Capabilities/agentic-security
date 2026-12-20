// Which version of a dependency is installed, how the project came to depend on it, and how one occurrence is told from another.
//
// A manifest states a requirement (`tar = "0.4.38"` means 0.4.38 or any compatible later release); the lockfile beside it states
// what was selected (0.4.45). Evaluating an advisory against the requirement's lower bound reports a vulnerability in a release
// that is not installed. So a manifest entry is reconciled with the lockfile of its own workspace before anything is matched:
//
//   resolved      the lockfile names one version for the package: that version is reported and the manifest entry is not
//   declared      no lockfile exists: the requirement is reported as a requirement, with the constraint shown
//   pinned        no lockfile exists, but the manifest names one exact release
//   unresolved    the evidence conflicts or is ambiguous (a lockfile entry the requirement does not admit, a checksum file with
//                 no module file): reported as unresolved, never dropped
//
// The relationship (`direct`, `transitive`, `unknown`) is recorded with the evidence it rests on: a manifest entry, a lockfile
// graph edge, or the input that was missing. "Direct" with no evidence is not a classification.
//
// Pure functions over file text. Nothing here reads the disk or the network.

import * as crypto from 'node:crypto';
import { satisfiesConstraint } from './versions.js';

const dirOf = (fp) => { const s = String(fp || '').split('\\').join('/'); const i = s.lastIndexOf('/'); return i === -1 ? '' : s.slice(0, i); };
const baseOf = (fp) => String(fp || '').split('\\').join('/').split('/').pop();
export const workspaceOf = (fp) => dirOf(fp) || '.';

// Manifest basename -> the lockfiles that resolve it. Go is absent on purpose: go.mod is itself the selection.
const MANIFEST_LOCKS = {
  'package.json': ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml'],
  'Cargo.toml': ['Cargo.lock'],
  'Gemfile': ['Gemfile.lock'],
  'pyproject.toml': ['poetry.lock'],
  'composer.json': ['composer.lock'],
  'pubspec.yaml': ['pubspec.lock'],
};
const LOCK_MANIFEST = { 'package-lock.json': 'package.json', 'npm-shrinkwrap.json': 'package.json', 'yarn.lock': 'package.json', 'pnpm-lock.yaml': 'package.json', 'Cargo.lock': 'Cargo.toml', 'Gemfile.lock': 'Gemfile', 'poetry.lock': 'pyproject.toml', 'composer.lock': 'composer.json', 'pubspec.lock': 'pubspec.yaml', 'Pipfile.lock': 'Pipfile' };

const normName = (eco, name) => (eco === 'pypi' ? String(name).toLowerCase().replace(/[-_.]+/g, '-') : eco === 'npm' || eco === 'golang' || eco === 'cargo' ? String(name) : String(name).toLowerCase());

// Is the requirement a range (several releases satisfy it) or an exact pin? A bare Cargo version is a caret range; a bare
// version anywhere else names one release. With no lockfile, a range is only a declared constraint, while a pin states the release.
export function isRangeConstraint(constraint, ecosystem) {
  const c = String(constraint ?? '').trim();
  if (!c) return true;
  if (ecosystem === 'cargo') return !/^=\s*\d/.test(c);
  return /[\^~><*|,\s]|!=|\.x\b/i.test(c.replace(/^==?\s*/, ''));
}
const unlocked = (m, constraint) => (isRangeConstraint(constraint ?? m.declaredVersion ?? (m.isUnpinned ? '' : m.version), m.ecosystem) ? 'declared-constraint' : 'pinned');

// ── Lockfile graphs ────────────────────────────────────────────────────────
// Each reader returns { direct: Map<importer, Map<name, version|null>> | null, edges: Map<child, Set<parent>>, selectors: Map }.
// `direct` is null when the lockfile does not record which entries the project itself asked for.

function addEdge(edges, child, parent) { if (!child || !parent || child === parent) return; if (!edges.has(child)) edges.set(child, new Set()); edges.get(child).add(parent); }

function graphPackageLock(text) {
  const edges = new Map(); let direct = null;
  let d; try { d = JSON.parse(text); } catch { return { direct: null, edges }; }
  if (d.packages && typeof d.packages === 'object') {
    direct = new Map();
    for (const [p, info] of Object.entries(d.packages)) {
      if (!info || typeof info !== 'object') continue;
      const deps = { ...(info.dependencies || {}), ...(info.optionalDependencies || {}) };
      if (!p.includes('node_modules/')) { // the root project or a workspace member: what it lists, it asked for
        const m = new Map();
        for (const k of Object.keys({ ...deps, ...(info.devDependencies || {}) })) m.set(k, null);
        direct.set(p || '.', m);
        continue;
      }
      const parent = info.name || p.split('node_modules/').pop();
      for (const child of Object.keys(deps)) addEdge(edges, child, parent);
    }
  } else if (d.dependencies && typeof d.dependencies === 'object') {
    const walk = (tree) => { for (const [name, info] of Object.entries(tree || {})) { if (!info || typeof info !== 'object') continue; for (const child of Object.keys(info.requires || {})) addEdge(edges, child, name); if (info.dependencies) walk(info.dependencies); } };
    walk(d.dependencies);
  }
  return { direct, edges };
}

function graphCargoLock(text) {
  const edges = new Map(); const direct = new Map(); const pkgs = [];
  for (const block of String(text).split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    if (!name) continue;
    const source = /^source\s*=\s*"([^"]+)"/m.exec(block)?.[1] || null;
    const depsM = /^dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(block);
    const deps = depsM ? [...depsM[1].matchAll(/"([^"\s]+)(?:\s+([^"\s]+))?[^"]*"/g)].map((m) => ({ name: m[1], version: m[2] || null })) : [];
    pkgs.push({ name, version, source, deps });
  }
  for (const p of pkgs) {
    if (!p.source) { const m = new Map(); for (const dep of p.deps) m.set(dep.name, dep.version); direct.set(p.name, m); continue; }
    for (const dep of p.deps) addEdge(edges, dep.name, p.name);
  }
  return { direct: direct.size ? direct : null, edges, locals: new Set(pkgs.filter((p) => !p.source).map((p) => p.name)) };
}

function graphYarnLock(text) {
  const edges = new Map(); const selectors = new Map();
  for (const block of String(text).split(/\n\n+/)) {
    const lines = block.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#'));
    if (!lines.length || lines[0].startsWith(' ')) continue;
    const header = lines[0].replace(/:\s*$/, '');
    const version = /^\s+version:?\s+["']?([^\s"']+)["']?/m.exec(block)?.[1];
    if (!version) continue;
    let name = null;
    for (const raw of header.split(/\s*,\s*/)) {
      const sel = raw.trim().replace(/^["']|["']$/g, '');
      const at = sel.lastIndexOf('@');
      if (at <= 0) continue;
      name = sel.slice(0, at);
      selectors.set(`${name}@${sel.slice(at + 1).replace(/^npm:/, '')}`, version);
    }
    if (!name) continue;
    let inDeps = false;
    for (const l of lines.slice(1)) {
      if (/^ {2}(?:dependencies|optionalDependencies):\s*$/.test(l)) { inDeps = true; continue; }
      if (/^ {2}\S/.test(l)) { inDeps = false; continue; }
      if (!inDeps) continue;
      const m = /^ {4}["']?((?:@[^/"'\s]+\/)?[^@"'\s:]+)["']?:?\s/.exec(l);
      if (m) addEdge(edges, m[1], name);
    }
  }
  return { direct: null, edges, selectors };
}

function graphPnpmLock(text) {
  const edges = new Map(); const direct = new Map();
  const lines = String(text).split('\n');
  let section = '', importer = null, group = null, depName = null, pkg = null, inPkgDeps = false;
  const unq = (s) => s.replace(/^['"]|['"]$/g, '');
  const cleanVer = (v) => { const s = unq(String(v).trim()).replace(/\(.*$/, '').replace(/_.*$/, ''); return /^\d/.test(s) ? s : null; };
  const setDirect = (imp, name, ver) => { if (!direct.has(imp)) direct.set(imp, new Map()); direct.get(imp).set(name, ver); };
  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    const t = line.trim();
    if (indent === 0) {
      section = t.replace(/:\s*$/, ''); importer = null; group = null; depName = null; pkg = null; inPkgDeps = false;
      // A lockfile with no `importers` block (a single-project v5 file) lists the root's dependencies at the top level.
      if (/^(?:dependencies|devDependencies|optionalDependencies)$/.test(section)) { importer = '.'; group = section; }
      continue;
    }
    if (section === 'importers' || (importer === '.' && group && /^(?:dependencies|devDependencies|optionalDependencies)$/.test(section))) {
      const flat = section !== 'importers';
      const base = flat ? 2 : 4;
      if (!flat && indent === 2) { importer = unq(t.replace(/:\s*$/, '')); group = null; depName = null; continue; }
      if (!flat && indent === 4) { group = t.replace(/:\s*$/, ''); depName = null; continue; }
      if (!importer || !group || !/^(?:dependencies|devDependencies|optionalDependencies)$/.test(group)) continue;
      if (indent === base + (flat ? 0 : 2)) {
        const m = /^(['"]?(?:@[^/'"\s]+\/)?[^'":\s]+['"]?):\s*(.*)$/.exec(t);
        if (!m) continue;
        depName = unq(m[1]);
        if (m[2]) { const v = cleanVer(m[2]); setDirect(importer, depName, v); depName = null; } else setDirect(importer, depName, null);
        continue;
      }
      if (depName && indent > base) { const m = /^version:\s*(.+)$/.exec(t); if (m) setDirect(importer, depName, cleanVer(m[1])); }
      continue;
    }
    if (section === 'packages' || section === 'snapshots') {
      if (indent === 2) {
        const m = /^['"]?\/?((?:@[^/@\s'"]+\/)?[^/@\s'"]+)[@/]\d/.exec(t);
        pkg = m ? m[1] : null; inPkgDeps = false; continue;
      }
      if (indent === 4) { inPkgDeps = /^(?:dependencies|optionalDependencies):\s*$/.test(t); continue; }
      if (indent === 6 && inPkgDeps && pkg) { const m = /^(['"]?(?:@[^/'"\s]+\/)?[^'":\s]+['"]?):/.exec(t); if (m) addEdge(edges, unq(m[1]), pkg); }
    }
  }
  return { direct: direct.size ? direct : null, edges };
}

function graphGemfileLock(text) {
  const edges = new Map(); const direct = new Map([['.', new Map()]]);
  let section = '', cur = null, sawDeps = false;
  for (const line of String(text).split('\n')) {
    if (/^\S/.test(line)) { section = line.trim(); cur = null; if (section === 'DEPENDENCIES') sawDeps = true; continue; }
    if (section === 'DEPENDENCIES') { const m = /^ {2}([A-Za-z0-9_.-]+)!?(?:\s+\(([^)]+)\))?/.exec(line); if (m) direct.get('.').set(m[1], null); continue; }
    if (section !== 'GEM' && section !== 'PATH' && section !== 'GIT') continue;
    const spec = /^ {4}([A-Za-z0-9_.-]+)\s+\(/.exec(line);
    if (spec) { cur = spec[1]; continue; }
    const dep = /^ {6}([A-Za-z0-9_.-]+)/.exec(line);
    if (dep && cur) addEdge(edges, dep[1], cur);
  }
  return { direct: sawDeps ? direct : null, edges };
}

function graphPoetryLock(text) {
  const edges = new Map();
  for (const block of String(text).split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const deps = /^\[package\.dependencies\]\s*\n([\s\S]*?)(?=\n\[|$)/m.exec(block);
    if (!name || !deps) continue;
    for (const m of deps[1].matchAll(/^["']?([A-Za-z0-9_.-]+)["']?\s*=/gm)) addEdge(edges, normName('pypi', m[1]), normName('pypi', name));
  }
  return { direct: null, edges };
}

const GRAPH_READERS = { 'package-lock.json': graphPackageLock, 'npm-shrinkwrap.json': graphPackageLock, 'Cargo.lock': graphCargoLock, 'yarn.lock': graphYarnLock, 'pnpm-lock.yaml': graphPnpmLock, 'Gemfile.lock': graphGemfileLock, 'poetry.lock': graphPoetryLock };

/** The dependency graph a lockfile records, or `null` for a lockfile whose graph this does not read. */
export function lockGraph(filePath, text) {
  const reader = GRAPH_READERS[baseOf(filePath)];
  if (!reader) return null;
  try { return reader(text); } catch { return null; }
}

function chainTo(edges, name, isRoot, limit = 8) {
  // Shortest chain of parents from `name` up to something the project asked for. Bounded, breadth-first, deterministic.
  const seen = new Set([name]); let frontier = [[name]];
  for (let depth = 0; depth < limit && frontier.length; depth++) {
    const next = [];
    for (const path of frontier) {
      const parents = [...(edges.get(path[0]) || [])].sort();
      for (const p of parents) {
        if (seen.has(p)) continue; seen.add(p);
        const np = [p, ...path];
        if (isRoot(p)) return np;
        next.push(np);
      }
    }
    frontier = next;
  }
  return null;
}

// ── Reconciliation ─────────────────────────────────────────────────────────

function nearestLocks(manifestPath, lockNames, filesByDir) {
  let dir = dirOf(manifestPath);
  for (;;) {
    const here = filesByDir.get(dir) || [];
    const hits = here.filter((f) => lockNames.includes(baseOf(f.fp)));
    if (hits.length) return hits;
    if (!dir) return [];
    dir = dirOf(dir);
  }
}

const relPath = (fromDir, toDir) => { if (fromDir === toDir) return '.'; return fromDir ? (toDir.startsWith(fromDir + '/') ? toDir.slice(fromDir.length + 1) : toDir) : toDir; };

/**
 * Reconcile parsed manifest entries with the lockfile of their workspace and attach relationship evidence.
 *
 * `perFile` is [{ fp, comps }] in scan order; `texts` maps path -> file text. Returns { perFile, suppressed, unresolved }, where
 * `perFile` holds the surviving components (annotated in place) and `suppressed` lists each manifest entry that a lockfile
 * resolved, with the lockfile and the version it was resolved to.
 */
export function reconcileWithLockfiles(perFile, texts = {}) {
  const filesByDir = new Map();
  for (const f of perFile) { const d = dirOf(f.fp); if (!filesByDir.has(d)) filesByDir.set(d, []); filesByDir.get(d).push(f); }
  const graphs = new Map();
  const graphOf = (fp) => { if (!graphs.has(fp)) graphs.set(fp, typeof texts[fp] === 'string' ? lockGraph(fp, texts[fp]) : null); return graphs.get(fp); };
  const suppressed = [], unresolved = [];
  const declaredBy = new Map(); // lock component -> manifest entry that names it

  for (const f of perFile) {
    const lockNames = MANIFEST_LOCKS[baseOf(f.fp)];
    if (!lockNames) continue;
    const locks = nearestLocks(f.fp, lockNames, filesByDir);
    const keep = [];
    for (const m of f.comps) {
      const constraint = m.declaredVersion ?? null;
      if (m.noRegistrySource) { // a path, workspace or link dependency: first-party code, nothing to resolve
        m.relationship = 'direct';
        m.relationshipEvidence = { kind: 'manifest-entry', file: f.fp, line: m.line ?? null, explanation: `declared in ${f.fp} as a ${m.packageOrigin || 'local'} dependency; it has no registry source` };
        keep.push(m); continue;
      }
      if (!locks.length) {
        m.versionResolution = unlocked(m, constraint);
        m.resolvedVersion = m.versionResolution === 'pinned' ? m.version : null;
        m.relationship = 'direct';
        m.relationshipEvidence = { kind: 'manifest-entry', file: f.fp, line: m.line ?? null, missingInput: `no lockfile (${lockNames.join(', ')}) beside ${f.fp} or above it`, explanation: `declared in ${f.fp}${constraint ? ` as "${constraint}"` : ''}; no lockfile was found, so the installed version and anything it pulls in are not known` };
        keep.push(m); continue;
      }
      const key = normName(m.ecosystem, m.name);
      let candidates = [], lockFile = null, exact = null;
      for (const lf of locks) {
        const hits = lf.comps.filter((c) => c.ecosystem === m.ecosystem && !c.noRegistrySource && normName(c.ecosystem, c.name) === key);
        if (!hits.length) continue;
        const g = graphOf(lf.fp);
        const importer = relPath(dirOf(lf.fp), dirOf(f.fp));
        // A lockfile in a directory ABOVE the manifest resolves it only when the lockfile itself shows the manifest belongs to
        // its workspace: it lists the manifest's directory as a member, holds the exact selector, or (Cargo) records a local
        // package that depends on the name. An unrelated project nested under a repository root is not resolved by the root's lock.
        if (dirOf(lf.fp) !== dirOf(f.fp)) {
          const member = g && g.direct && g.direct.has(importer);
          const selector = g && g.selectors && constraint && g.selectors.has(`${m.name}@${constraint}`);
          const cargoMember = baseOf(lf.fp) === 'Cargo.lock' && g && g.direct && [...g.direct.values()].some((d) => d.has(m.name));
          if (!member && !selector && !cargoMember) continue;
        }
        lockFile = lf; candidates = hits;
        const viaImporter = g && g.direct && g.direct.get(importer) && g.direct.get(importer).get(m.name);
        const viaSelector = g && g.selectors && constraint ? g.selectors.get(`${m.name}@${constraint}`) : null;
        exact = viaImporter || viaSelector || null;
        break;
      }
      if (!lockFile) {
        m.versionResolution = unlocked(m, constraint);
        m.resolvedVersion = m.versionResolution === 'pinned' ? m.version : null;
        m.relationship = 'direct';
        m.relationshipEvidence = { kind: 'manifest-entry', file: f.fp, line: m.line ?? null, missingInput: `${locks.map((l) => l.fp).join(', ')} has no entry for ${m.name}`, explanation: `declared in ${f.fp}${constraint ? ` as "${constraint}"` : ''}; the lockfile does not list it, so the installed version is not known` };
        keep.push(m); continue;
      }
      const versions = [...new Set(candidates.map((c) => c.version))];
      let chosen = null, note = null;
      if (exact && versions.includes(exact)) chosen = [exact];
      else {
        const admitted = versions.filter((v) => satisfiesConstraint(v, constraint, m.ecosystem) === true);
        const readable = versions.some((v) => satisfiesConstraint(v, constraint, m.ecosystem) !== null);
        if (admitted.length === 1) chosen = admitted;
        else if (admitted.length > 1) { chosen = admitted; note = `${lockFile.fp} holds ${admitted.length} versions of ${m.name} that satisfy "${constraint}" (${admitted.join(', ')}); which one this workspace uses could not be told apart`; }
        else if (!readable && versions.length === 1) chosen = versions;
        else if (!readable) { chosen = versions; note = `${lockFile.fp} holds ${versions.length} versions of ${m.name} and the requirement "${constraint}" could not be read to choose between them`; }
        else note = `${f.fp} requires ${m.name} "${constraint}" but ${lockFile.fp} locks ${versions.join(', ')}, which does not satisfy it; the lockfile is out of date or belongs to another project`;
      }
      if (!chosen) { // conflicting evidence: keep both sides visible
        m.versionResolution = 'unresolved'; m.resolvedVersion = null; m.resolutionNote = note;
        m.relationship = 'direct';
        m.relationshipEvidence = { kind: 'manifest-entry', file: f.fp, line: m.line ?? null, explanation: `declared in ${f.fp} as "${constraint}"` };
        for (const c of candidates) { c.versionResolution = 'unresolved'; c.resolutionNote = note; }
        unresolved.push({ ecosystem: m.ecosystem, name: m.name, manifest: f.fp, lockfile: lockFile.fp, declaredVersion: constraint, lockedVersions: versions, note });
        keep.push(m); continue;
      }
      for (const c of candidates) {
        if (!chosen.includes(c.version)) continue;
        declaredBy.set(c, { manifest: f.fp, line: m.line ?? null, constraint });
        c.declaredVersion = constraint;
        c.resolvedVersion = c.version;
        c.versionResolution = note ? 'unresolved' : 'locked';
        if (note) c.resolutionNote = note;
        if (m.scope && chosen.length === 1) c.scope = m.scope;
        if (Number.isInteger(m.line) && !Number.isInteger(c.line)) c.declaredLine = m.line;
        c.relationship = 'direct';
        c.relationshipEvidence = { kind: 'manifest-entry', file: f.fp, line: m.line ?? null, lockfile: lockFile.fp, explanation: `declared in ${f.fp}${constraint ? ` as "${constraint}"` : ''}; ${lockFile.fp} resolves it to ${c.version}` };
      }
      if (note) unresolved.push({ ecosystem: m.ecosystem, name: m.name, manifest: f.fp, lockfile: lockFile.fp, declaredVersion: constraint, lockedVersions: chosen, note });
      suppressed.push({ ecosystem: m.ecosystem, name: m.name, manifest: f.fp, declaredVersion: constraint, loweredBound: m.version, lockfile: lockFile.fp, resolvedVersions: chosen });
    }
    f.comps = keep;
  }

  // Lockfile entries nobody's manifest names: transitive when the lockfile graph shows who pulled them in.
  for (const f of perFile) {
    const base = baseOf(f.fp);
    if (!LOCK_MANIFEST[base]) continue;
    const g = graphOf(f.fp);
    const manifestName = LOCK_MANIFEST[base];
    const hasManifest = (filesByDir.get(dirOf(f.fp)) || []).some((x) => baseOf(x.fp) === manifestName) || typeof texts[(dirOf(f.fp) ? dirOf(f.fp) + '/' : '') + manifestName] === 'string';
    const declaredNames = new Set([...declaredBy.entries()].filter(([c]) => f.comps.includes(c)).map(([c]) => normName(c.ecosystem, c.name)));
    const lockDirect = new Set();
    if (g && g.direct) for (const m of g.direct.values()) for (const k of m.keys()) lockDirect.add(normName(f.comps[0]?.ecosystem, k));
    const isRoot = (n) => declaredNames.has(n) || lockDirect.has(n);
    for (const c of f.comps) {
      if (c.resolvedVersion === undefined) c.resolvedVersion = c.version;
      if (!c.versionResolution) c.versionResolution = 'locked';
      if (c.relationship) continue;
      if (c.noRegistrySource) { c.relationship = 'direct'; c.relationshipEvidence = { kind: 'lockfile-local-package', file: f.fp, explanation: `${f.fp} records ${c.name} with no registry source: it is a package of this repository` }; continue; }
      const key = normName(c.ecosystem, c.name);
      if (lockDirect.has(key)) {
        c.relationship = 'direct';
        c.relationshipEvidence = { kind: 'lockfile-root-entry', file: f.fp, explanation: `${f.fp} lists ${c.name} among the dependencies the project itself asks for` };
        continue;
      }
      const chain = g ? chainTo(g.edges, c.ecosystem === 'pypi' ? key : c.name, (n) => isRoot(normName(c.ecosystem, n))) : null;
      const parents = g ? [...(g.edges.get(c.ecosystem === 'pypi' ? key : c.name) || [])].sort() : [];
      if (parents.length) {
        c.relationship = 'transitive';
        c.relationshipEvidence = { kind: 'lockfile-graph-edge', file: f.fp, parents: parents.slice(0, 10), chain: chain || [parents[0], c.name], explanation: `${f.fp} records that ${parents[0]} depends on ${c.name}${parents.length > 1 ? ` (and ${parents.length - 1} more)` : ''}; no manifest of this project names it` };
        if (!Array.isArray(c.depChain) || c.depChain.length <= 1) c.depChain = chain || [parents[0], c.name];
        continue;
      }
      c.relationship = 'unknown';
      const missing = !g ? `the dependency graph of ${base} is not read` : !hasManifest ? `no ${manifestName} beside ${f.fp}` : `${f.fp} records no package that depends on ${c.name}, and ${manifestName} does not name it`;
      c.relationshipEvidence = { kind: 'none', file: f.fp, missingInput: missing, explanation: `listed in ${f.fp}, but ${missing}; whether the project depends on it directly is not known` };
    }
  }

  reconcileGo(perFile, filesByDir, unresolved);
  for (const f of perFile) for (const c of f.comps) {
    if (c.relationship) continue;
    // Everything else (requirements files, build scripts, system package lists) is a declaration in the file it was read from.
    const constraint = c.declaredVersion ?? null;
    if (!c.versionResolution && !LOCK_MANIFEST[baseOf(f.fp)] && !/(?:\.lock|\.sum|lock\.json|dependency-tree\.txt|gradle-dependencies\.txt)$/.test(baseOf(f.fp)) && c.declaredVersion !== undefined) {
      c.versionResolution = unlocked(c, constraint);
      c.resolvedVersion = c.versionResolution === 'pinned' ? c.version : null;
    }
    c.relationship = c.isTransitive === true ? 'unknown' : 'direct';
    c.relationshipEvidence = c.isTransitive === true
      ? { kind: 'none', file: f.fp, missingInput: `${baseOf(f.fp)} lists resolved packages without saying which the project asked for`, explanation: `listed in ${f.fp}; whether the project depends on it directly is not known` }
      : { kind: 'manifest-entry', file: f.fp, line: c.line ?? null, explanation: `declared in ${f.fp}${constraint ? ` as "${constraint}"` : ''}` };
  }
  return { perFile, suppressed, unresolved };
}

// go.mod is the build list. go.sum holds a checksum for every version that was ever considered while resolving, including ones
// that were not selected, so an entry there does not show that the version is built into anything.
function reconcileGo(perFile, filesByDir, unresolved) {
  for (const f of perFile) {
    const base = baseOf(f.fp);
    if (base === 'go.mod') {
      for (const c of f.comps) {
        c.resolvedVersion = c.version; c.versionResolution = 'locked';
        if (c.relationship) continue;
        const indirect = c.scope === 'optional' || c.goIndirect === true;
        c.relationship = indirect ? 'transitive' : 'direct';
        c.relationshipEvidence = indirect
          ? { kind: 'module-file-indirect', file: f.fp, line: c.line ?? null, explanation: `${f.fp} requires ${c.name} with an "// indirect" marker: another module pulls it in` }
          : { kind: 'manifest-entry', file: f.fp, line: c.line ?? null, explanation: `required in ${f.fp}` };
      }
      continue;
    }
    if (base !== 'go.sum') continue;
    const mod = (filesByDir.get(dirOf(f.fp)) || []).find((x) => baseOf(x.fp) === 'go.mod');
    const selected = new Map(); if (mod) for (const c of mod.comps) selected.set(c.name, c.version);
    for (const c of f.comps) {
      const sel = selected.get(c.name);
      if (sel !== undefined && sel === c.version) { c.resolvedVersion = c.version; c.versionResolution = 'locked'; continue; }
      const note = !mod
        ? `${f.fp} has a checksum for ${c.name} ${c.version}, but there is no go.mod beside it; checksums alone do not establish which module version is selected`
        : sel !== undefined
          ? `${mod.fp} selects ${c.name} ${sel}; ${f.fp} also holds a checksum for ${c.version}, which does not show that ${c.version} is built`
          : `${f.fp} has a checksum for ${c.name} ${c.version}, but ${mod.fp} does not require it; checksums alone do not establish which module version is selected`;
      c.versionResolution = 'unresolved'; c.resolvedVersion = null; c.resolutionNote = note;
      c.relationship = 'unknown';
      c.relationshipEvidence = { kind: 'none', file: f.fp, missingInput: !mod ? `no go.mod beside ${f.fp}` : `no requirement for ${c.name} ${c.version} in ${mod.fp}`, explanation: note };
      unresolved.push({ ecosystem: 'golang', name: c.name, manifest: mod ? mod.fp : null, lockfile: f.fp, declaredVersion: null, lockedVersions: [c.version], note });
    }
  }
}

// ── Identity ───────────────────────────────────────────────────────────────

const h = (s, n = 16) => crypto.createHash('sha256').update(s).digest('hex').slice(0, n);

/** The one identifier an advisory group is known by: its lowest CVE id, else the lexically smallest of all its ids, so alias order cannot move it. */
export function advisoryIdentity(ids) { const all = [...new Set((ids || []).filter(Boolean).map(String))].sort(); return all.find((i) => /^CVE-/.test(i)) || all[0] || 'unknown-advisory'; }

/**
 * Give one dependency finding its identities.
 *   issueFingerprint  stable across scans and across alias order: workspace, package origin, resolved version, advisory identity
 *   occurrenceId      unique per row: the fingerprint plus the file the component was read from
 */
export function dependencyIdentity(sc) {
  const workspace = sc.workspace || workspaceOf(sc.file || sc.filePath);
  const origin = sc.packageOrigin || 'registry';
  const version = sc.resolvedVersion || sc.version || (sc.declaredVersion ? `declared:${sc.declaredVersion}` : '');
  const advisory = advisoryIdentity([sc.osvId, ...(sc.advisoryIds || []), ...(sc.cveAliases || []), ...(sc.allAliases || [])]);
  const issueFingerprint = 'dep-' + h(['dep/1', workspace, sc.ecosystem || '', origin, sc.name || '', version, advisory].join('\0'));
  const occurrenceId = 'depocc-' + h([issueFingerprint, sc.file || sc.filePath || ''].join('\0'));
  return { workspace, issueFingerprint, occurrenceId, advisoryIdentity: advisory };
}
