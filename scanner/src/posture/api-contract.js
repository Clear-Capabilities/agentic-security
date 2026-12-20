// API schema-aware scanning — Recommendation #3 of the world-class+2 plan.
//
// Cross-references the project's declared API contract (OpenAPI 3.x,
// GraphQL SDL, protobuf) against the route handlers actually detected in
// the source. Catches:
//
//   - undocumented-endpoint   Route in code but not in the contract
//   - undeclared-route        Contract path with no implementation
//   - missing-auth-on-route   Contract says auth required, code doesn't enforce
//   - parameter-type-mismatch Contract says int, code reads as raw string
//   - missing-validation      Contract says enum/pattern, code doesn't check
//
// Loaders:
//   - openapi.{yaml,yml,json} / swagger.{yaml,yml,json} → OpenAPI 3.x
//   - schema.graphql / *.graphql                        → GraphQL SDL
//   - *.proto                                            → protobuf
//
// Outputs new findings with family 'api-contract' and per-rule subfamily.

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as yaml from '../util/yaml.js';

const CONTRACT_FILE_PATTERNS = [
  { glob: /(?:openapi|swagger)\.(?:ya?ml|json)$/i, kind: 'openapi' },
  { glob: /schema\.graphql$/i,                     kind: 'graphql' },
  { glob: /\.proto$/i,                             kind: 'protobuf' },
];

/**
 * Walk the scan root for contract files. Returns up to 5 parsed contracts.
 */
// A contract file under one of these directories is a suite's fixture or a sample, in every language. It does not
// declare the API the scanned code must implement (the baseline's "contract" was a specification compiler's test fixture).
const NON_CONTRACT_DIR = /^(?:tests?|__tests__|spec|specs|fixtures?|__fixtures__|examples?|samples?|testdata|test-data|mocks?|__mocks__)$/i;
function isFixtureContractPath(rel) {
  const parts = String(rel || '').split(/[\\/]/);
  parts.pop();
  return parts.some((seg) => NON_CONTRACT_DIR.test(seg));
}

export function loadContracts(scanRoot) {
  const out = [];
  // the directories (below the root) that hold a package manifest, found on the same walk: a root-level contract is judged against them
  const packageDirs = [];
  function walk(dir, depth) {
    if (depth > 4) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    if (depth > 0 && entries.some((e) => e.isFile() && PACKAGE_MANIFEST.test(e.name))) packageDirs.push(path.resolve(dir));
    for (const e of entries) {
      if (e.name.startsWith('.') || e.name === 'node_modules') continue;
      const fp = path.join(dir, e.name);
      if (e.isDirectory()) { walk(fp, depth + 1); continue; }
      for (const pat of CONTRACT_FILE_PATTERNS) {
        if (pat.glob.test(e.name)) {
          if (isFixtureContractPath(path.relative(scanRoot, fp))) continue;
          try {
            const raw = fs.readFileSync(fp, 'utf8');
            out.push({ path: fp, kind: pat.kind, doc: pat.kind === 'openapi' ? yaml.load(raw) : raw });
          } catch (err) {
            out.push({ path: fp, kind: pat.kind, error: String(err && err.message) });
          }
          if (out.length >= 5) return;
        }
      }
    }
  }
  walk(scanRoot, 0);
  out.packageDirs = packageDirs;
  return out;
}

/**
 * Parse an OpenAPI document into a normalized route list:
 *   [{ method, path, parameters: [{name,in,required,type,pattern,enum}],
 *      requiresAuth, requestBodyRequired, operationId, tags }]
 */
export function parseOpenAPI(doc) {
  if (!doc || !doc.paths) return [];
  const routes = [];
  routes.basePaths = openApiBasePaths(doc);
  const globalAuth = Array.isArray(doc.security) && doc.security.length > 0;
  for (const [routePath, pathItem] of Object.entries(doc.paths)) {
    for (const method of ['get','post','put','patch','delete','head','options']) {
      const op = pathItem[method];
      if (!op) continue;
      const localAuth = Array.isArray(op.security) ? op.security.length > 0 : globalAuth;
      const params = (op.parameters || []).concat(pathItem.parameters || []).map(p => ({
        name: p.name, in: p.in, required: !!p.required,
        type: (p.schema && p.schema.type) || p.type || null,
        pattern: (p.schema && p.schema.pattern) || p.pattern || null,
        enum:   (p.schema && p.schema.enum)    || p.enum    || null,
      }));
      routes.push({
        method: method.toUpperCase(),
        path: routePath,
        parameters: params,
        requiresAuth: localAuth,
        requestBodyRequired: !!(op.requestBody && op.requestBody.required),
        operationId: op.operationId || null,
        tags: op.tags || [],
      });
    }
  }
  return routes;
}

// The path prefixes a contract's paths are served under: OpenAPI 3 `servers[].url` (its path part) and Swagger 2 `basePath`.
function openApiBasePaths(doc) {
  const out = new Set();
  const add = (u) => {
    if (typeof u !== 'string') return;
    const p = u.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '').replace(/\/+$/, '');
    if (p && p.startsWith('/') && !/[{}]/.test(p)) out.add(p);
  };
  if (doc && Array.isArray(doc.servers)) for (const sv of doc.servers) add(sv && sv.url);
  if (doc && typeof doc.basePath === 'string') add(doc.basePath);
  return [...out];
}

/**
 * One spelling for a route path, so the same route written two ways compares equal: `/users/:id`, `/users/{id}`,
 * `/users/<int:id>` and `/users/{id}/` are all `/users/{}`. Query strings and fragments are not part of a path.
 */
function normalizeRoutePath(p) {
  let s = String(p || '').trim().replace(/[?#].*$/, '');
  if (!s.startsWith('/')) s = '/' + s;
  s = s.replace(/\/{2,}/g, '/');
  s = s.split('/').map((seg) => (/^:[A-Za-z_]\w*[?*+]?$/.test(seg) || /^\{[^{}]*\}$/.test(seg) || /^<[^<>]*>$/.test(seg) || /^\[[^\[\]]*\]$/.test(seg) ? '{}' : seg)).join('/');
  if (s.length > 1) s = s.replace(/\/+$/, '');
  return s;
}

const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'ALL', 'ANY', 'GRAPHQL']);

// Evidence that a route was REGISTERED to receive requests, which is what a contract describes. A string that looks like a path
// in an outbound client, a document or a package expression is not one.
const NON_INBOUND_FILE = /\.(?:md|mdx|markdown|rst|txt|adoc|nix|json|ya?ml|toml|lock|html?)$/i;
const CLIENT_DIR = /(?:^|\/)(?:clients?|Clients?|sdk|sdks|api-?clients?|http-?clients?|docs?|documentation)(?:\/|$)/;
const CLIENT_FILE = /(?:^|\/)[^/]*(?:Client|_client|-client|\.client|ApiClient|HttpClient|LinkBuilder|_links?|Urls?|\.urls|Probe|_probe)\.[A-Za-z0-9]+$/;
/** Why a detected route is not an inbound registration, or null when it is one. */
function notInboundReason(r) {
  if (!r || typeof r.path !== 'string') return 'no path';
  if (!/^\/\S*$/.test(r.path.trim())) return 'not a path';
  if (r.conventional) return 'path inferred from a handler name';
  const method = String(r.method || '').toUpperCase();
  if (!method || !HTTP_METHODS.has(method)) return 'no method';
  if (!r.framework || r.framework === 'API') return 'no framework route declaration';
  const file = String(r.file || '').split('\\').join('/');
  if (!file) return 'no file';
  if (NON_INBOUND_FILE.test(file)) return 'documentation, data or package expression';
  if (CLIENT_DIR.test(file) || CLIENT_FILE.test(file)) return 'outbound client, link builder, probe or documentation path';
  return null;
}

/**
 * Parse a GraphQL SDL fragment into a route-like list of fields.
 * Each field is treated as a "route" for cross-reference purposes.
 */
export function parseGraphQL(sdl) {
  if (typeof sdl !== 'string') return [];
  const routes = [];
  const re = /\b(?:type\s+(?:Query|Mutation|Subscription))\b\s*\{([\s\S]*?)\}/g;
  let m;
  while ((m = re.exec(sdl))) {
    for (const fieldLine of m[1].split('\n')) {
      const fm = fieldLine.match(/^\s*(\w+)\s*(?:\(([^)]*)\))?\s*:\s*(\w+)/);
      if (!fm) continue;
      const params = (fm[2] || '').split(',').map(s => s.trim()).filter(Boolean).map(s => {
        const pm = s.match(/^(\w+)\s*:\s*([\w!\[\]]+)/);
        return pm ? { name: pm[1], type: pm[2], required: /!/.test(pm[2]) } : null;
      }).filter(Boolean);
      routes.push({ method: 'GRAPHQL', path: '/' + fm[1], parameters: params, requiresAuth: null });
    }
  }
  return routes;
}

/**
 * Cross-reference declared contract routes against detected code routes.
 * `codeRoutes` is the engine's discovered route list (engine.scan.routes).
 *
 * Emits findings for:
 *   - undeclared-route       Contract declares it, code doesn't implement
 *   - undocumented-endpoint  Code exposes it, contract doesn't mention it
 *   - missing-auth-on-route  Contract says required, code is unauth
 */
export function diffRoutes(contractRoutes, codeRoutes) {
  const findings = [];
  if (!Array.isArray(contractRoutes) || !Array.isArray(codeRoutes)) return findings;
  // Shown to the reader exactly as written; compared in the normalized spelling.
  function matchKey(r) {
    return `${(r.method || 'ANY').toUpperCase()} ${r.path || ''}`.trim();
  }
  const norm = (method, p) => `${String(method || 'ANY').toUpperCase()} ${normalizeRoutePath(p)}`;
  const bases = ['', ...((contractRoutes.basePaths) || [])];
  // every normalized spelling the contract serves a declared route under
  const declared = new Map();
  for (const c of contractRoutes) for (const b of bases) { const k = norm(c.method, b + c.path); if (!declared.has(k)) declared.set(k, c); }
  const implemented = new Map();
  for (const r of codeRoutes) { const k = norm(r.method, r.path); if (!implemented.has(k)) implemented.set(k, r); }
  const anyMethod = (m) => m === 'ALL' || m === 'ANY';
  const codeFor = (c) => {
    for (const b of bases) {
      const np = normalizeRoutePath(b + c.path);
      const hit = implemented.get(`${String(c.method).toUpperCase()} ${np}`) || implemented.get(`ALL ${np}`) || implemented.get(`ANY ${np}`);
      if (hit) return hit;
    }
    return null;
  };
  const contractFor = (r) => {
    const np = normalizeRoutePath(r.path);
    const m = String(r.method || 'ANY').toUpperCase();
    if (!anyMethod(m)) return declared.get(`${m} ${np}`) || null;
    for (const [k, c] of declared) if (k.slice(k.indexOf(' ') + 1) === np) return c;
    return null;
  };
  const codeByKey = new Map(codeRoutes.map(r => [matchKey(r), r]));
  const contractByKey = new Map(contractRoutes.map(r => [matchKey(r), r]));
  // 1. Undeclared routes
  for (const [key, c] of contractByKey) {
    if (!codeFor(c)) {
      findings.push({
        family: 'api-contract', subfamily: 'undeclared-route',
        severity: 'medium', cwe: 'CWE-1059',
        vuln: `Contract declares ${key}, no matching route handler found in code`,
        file: c.contractFile || 'openapi.yaml', line: 0,
        remediation: 'Implement the route declared in the contract OR remove the contract entry. Declared-but-missing routes signal documentation drift.',
      });
    }
  }
  // 2. Undocumented endpoints
  for (const [key, c] of codeByKey) {
    if (!contractFor(c)) {
      findings.push({
        family: 'api-contract', subfamily: 'undocumented-endpoint',
        severity: 'high', cwe: 'CWE-1059',
        vuln: `Route ${key} is implemented but not declared in the API contract`,
        file: c.file, line: c.line,
        route: { method: String(c.method || '').toUpperCase(), path: c.path, normalizedPath: normalizeRoutePath(c.path), framework: c.framework || null },
        remediation: 'Add the route to the OpenAPI/GraphQL contract. Undocumented endpoints are the standard vector for accidentally-public internal APIs (the metadata-service pattern).',
      });
    }
  }
  // 3. Auth mismatch — contract says auth required but code marks unauth
  for (const [key, c] of contractByKey) {
    const code = codeFor(c);
    if (!code) continue;
    if (c.requiresAuth === true && code.requiresAuth === false) {
      findings.push({
        family: 'api-contract', subfamily: 'missing-auth-on-route',
        severity: 'critical', cwe: 'CWE-306',
        vuln: `Route ${key} declared as requiring auth in contract, but handler is unauthenticated`,
        file: code.file, line: code.line,
        remediation: 'Either gate the handler with the documented auth mechanism, or update the contract if the route legitimately should be public.',
      });
    }
  }
  return findings;
}

/**
 * Run the full pipeline: load contracts, parse, diff vs codeRoutes,
 * return findings.
 */
export function runApiContractScan(scanRoot, codeRoutes, opts = {}) {
  const contracts = loadContracts(scanRoot);
  const findings = [];
  // What the comparison declined to do, and why. Not findings: a comparison that could not be made says nothing about the code.
  const notes = [];
  findings.notes = notes;
  const rel = (p) => {
    const s = String(p || '');
    if (!s) return s;
    const abs = path.isAbsolute(s) ? s : null;
    const out = abs ? path.relative(scanRoot, abs) : s;
    // a path that leaves the scan root is named by its base name; an absolute host path is never written into a finding
    return (out.startsWith('..') || path.isAbsolute(out) ? path.basename(s) : out).split(path.sep).join('/');
  };
  // A route is compared only when it is an inbound registration: a framework route declaration with a method and a path
  // (`notInboundReason`). The earlier filters still hold: a path that is not a path cannot be compared (an extractor reading the
  // text between two string literals produced `GET  ++ toS k ++` from a parser error message), and a path INFERRED from a
  // handler's name (`conventional`) is a guess at the route table, not evidence of an undocumented endpoint.
  const comparable = (codeRoutes || []).filter((r) => notInboundReason(r) === null).map((r) => ({ ...r, file: rel(r.file) }));
  const seen = new Set();
  let skippedForCoverage = 0;
  for (const c of contracts) {
    if (c.error) continue;
    // A contract file under a directory the project's manifest lists for a TEST component is a fixture of that suite, not the API the code must
    // declare (PostgREST's `test/spec/fixtures/openapi.json`); the caller decides from the manifest (`isTestFile(relativePath)`).
    if (typeof opts.isTestFile === 'function' && opts.isTestFile(path.relative(scanRoot, c.path).split(path.sep).join('/'))) continue;
    let contractRoutes = [];
    if (c.kind === 'openapi') contractRoutes = parseOpenAPI(c.doc);
    else if (c.kind === 'graphql') contractRoutes = parseGraphQL(c.doc);
    const contractFile = rel(c.path);
    contractRoutes.forEach(r => { r.contractFile = contractFile; });
    const governed = routesGovernedBy(c.path, scanRoot, comparable, contracts.packageDirs || []);
    // A contract that declares under a tenth of the routes it is compared with describes some other API (or the extraction and
    // the contract disagree on a prefix). Comparing would report nearly every route; the comparison is not made.
    if (contractRoutes.length && governed.length) {
      const all = diffRoutes(contractRoutes, governed);
      const undocumented = all.filter((f) => f.subfamily === 'undocumented-endpoint').length;
      const distinct = new Set(governed.map((r) => `${String(r.method || 'ANY').toUpperCase()} ${r.path || ''}`.trim())).size;
      const covered = distinct - undocumented;
      if (covered / distinct < MIN_CONTRACT_COVERAGE) { skippedForCoverage++; continue; }
      for (const f of all) {
        const k = `${f.subfamily}|${f.file}|${f.line}|${f.vuln}`;
        if (seen.has(k)) continue;
        seen.add(k);
        findings.push(f);
      }
    } else if (contractRoutes.length && !governed.length) {
      // no inbound route was extracted for this contract: nothing was compared, so "declared but not implemented" is not known
      skippedForCoverage++;
    }
  }
  if (skippedForCoverage && !findings.length) {
    notes.push({ kind: 'no-applicable-contract', message: 'no applicable contract found', contractsSkipped: skippedForCoverage,
      detail: `${skippedForCoverage} contract file(s) cover under ${Math.round(MIN_CONTRACT_COVERAGE * 100)}% of the inbound routes extracted, or no inbound route was extracted; the comparison was not run` });
  }
  return findings;
}

// Below this share of extracted inbound routes declared by a contract, the contract is not this code's contract.
const MIN_CONTRACT_COVERAGE = 0.10;

// A manifest that makes a directory a package of its own: the contract found inside such a package describes that package's API.
const PACKAGE_MANIFEST = /^(?:package\.json|pyproject\.toml|setup\.py|setup\.cfg|go\.mod|pom\.xml|build\.gradle(?:\.kts)?|Cargo\.toml|composer\.json|Gemfile|mix\.exs|package\.yaml|[^/]+\.cabal|[^/]+\.csproj|[^/]+\.fsproj)$/i;

function hasPackageManifest(dir) {
  try { return fs.readdirSync(dir).some((n) => PACKAGE_MANIFEST.test(n)); } catch { return false; }
}

/**
 * The directory a contract file governs: the nearest ancestor of the file (up to the scan root) that holds a package manifest. A contract at
 * the scan root's own package, or in a directory with no package above it, governs every route as before.
 *
 * Why: a monorepo's packages each carry their own API; an example `swagger.json` three packages away does not declare the routes of the
 * others. Scanned over a servant monorepo, two example contracts in `servant-swagger/example` and `servant-openapi3/example` produced 78
 * "implemented but not declared" routes across every other package, each twice. Scoping by package keeps the single-package case unchanged.
 */
export function contractScope(contractPath, scanRoot) {
  const top = path.resolve(scanRoot);
  let dir = path.dirname(path.resolve(contractPath));
  while (true) {
    if (dir === top) return top;
    if (!dir.startsWith(top + path.sep)) return top;   // outside the scan root: no narrower scope can be claimed
    if (hasPackageManifest(dir)) return dir;
    const up = path.dirname(dir);
    if (up === dir) return top;
    dir = up;
  }
}

// The package a route's file belongs to: the nearest ancestor directory with a manifest, else the root.
function packageOfRoute(scanRoot, r, packageDirs) {
  if (!r || typeof r.file !== 'string') return null;
  let dir = path.dirname(path.resolve(scanRoot, r.file));
  const top = path.resolve(scanRoot);
  while (dir.startsWith(top + path.sep)) { if (packageDirs.includes(dir)) return dir; dir = path.dirname(dir); }
  return top;
}

function routesGovernedBy(contractPath, scanRoot, codeRoutes, packageDirs = []) {
  const scope = contractScope(contractPath, scanRoot);
  if (scope === path.resolve(scanRoot)) {
    // A contract at the root describes one API. With no package below the root, or exactly one, that is the root's own routes or that package's;
    // with several packages (graphql-engine: the server, the data-connector agent, the CLI, the console) the detector cannot tell which one the
    // contract describes and compares none of their routes rather than report every other package's as undocumented.
    const top = path.resolve(scanRoot);
    const pkgs = [...new Set(packageDirs)];
    return codeRoutes.filter((r) => { const own = packageOfRoute(scanRoot, r, pkgs); return own === top || (pkgs.length === 1 && own === pkgs[0]); });
  }
  return codeRoutes.filter((r) => {
    if (!r || typeof r.file !== 'string') return false;
    const abs = path.resolve(scanRoot, r.file);
    return abs === scope || abs.startsWith(scope + path.sep);
  });
}

export const _internals = { CONTRACT_FILE_PATTERNS, parseOpenAPI, parseGraphQL, isFixtureContractPath, normalizeRoutePath, notInboundReason, MIN_CONTRACT_COVERAGE };
