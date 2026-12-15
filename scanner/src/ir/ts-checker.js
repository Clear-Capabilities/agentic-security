// TypeScript type-checker facts for the IR (review milestone item 5).
//
// The JavaScript/TypeScript IR is built from Babel, which strips types and never resolves a name across files. Whether a handler
// parameter is the framework's request object was therefore decided from the parameter's TYPE TEXT (`canonicalizeRequestTypedParams`:
// `Request`, `express.Request`, `NextApiRequest`, `IncomingMessage`) or from a route registration's parameter count. Both are guesses:
//   - `import { Request as Req } from 'express'`, `type R = Request`, `interface AuthedRequest extends Request` and a callback whose
//     parameter has no annotation at all (`router.get('/x', (inbound) => ...)`, typed by the router's own declaration) were missed;
//   - a project's own class that happens to be named `Request` was taken for the framework's.
// The TypeScript compiler answers the question exactly: the declared or contextual type of each parameter, aliases and imports
// followed, base interfaces walked, and the declaration's own file names the package it comes from.
//
// Optional, like z3-solver: `typescript` is loaded at first use from the SCANNED project (its own node_modules), else from beside the
// scanner (a development install), never bundled. Without it, or over the file limit, or turned off, nothing here runs and the text
// rule decides exactly as before; the reason is returned for scan health. One Program per scan, over the scanned TypeScript files
// (served from memory) plus whatever they import from disk (declaration files of the packages). No code is emitted or run.
import { createRequire } from 'node:module';
import * as path from 'node:path';

const MODULE_NAME = 'typescript'; // a variable, so a bundler leaves the require to run time
const TS_FILE = /\.(?:ts|tsx|mts|cts)$/i;
const DECL_FILE = /\.d\.(?:ts|mts|cts)$/i;

// Request types of the frameworks, by the package whose declaration file declares them. A name alone is never enough: the declaration
// must come from one of these packages (or, for the fetch API `Request`, from TypeScript's own DOM library or Node's undici types).
const REQUEST_TYPES = [
  { pkg: /(?:^|\/)node_modules\/(?:@types\/)?express(?:-serve-static-core)?\//, names: new Set(['Request']) },
  { pkg: /(?:^|\/)node_modules\/next\//, names: new Set(['NextApiRequest', 'NextRequest']) },
  { pkg: /(?:^|\/)node_modules\/fastify\//, names: new Set(['FastifyRequest']) },
  { pkg: /(?:^|\/)node_modules\/(?:@types\/)?koa\//, names: new Set(['Request']) },
  { pkg: /(?:^|\/)node_modules\/@types\/node\/http\.d\.ts$|(?:^|\/)node_modules\/@types\/node\/http2\.d\.ts$/, names: new Set(['IncomingMessage', 'Http2ServerRequest']) },
  { pkg: /(?:^|\/)node_modules\/typescript\/lib\/lib\.dom\.d\.ts$|(?:^|\/)node_modules\/undici-types\//, names: new Set(['Request']) },
];

const _loaded = new Map();
/** The typescript module for a scan root: the project's own copy first, then the scanner's. `{ ts, from, version }` or `{ ts: null, reason }`. */
export function loadTypeScript(root) {
  if (process.env.AGENTIC_SECURITY_TS_CHECKER === '0') return { ts: null, reason: 'turned off (AGENTIC_SECURITY_TS_CHECKER=0)' };
  const key = root || '';
  if (_loaded.has(key)) return _loaded.get(key);
  let out = { ts: null, reason: 'the typescript package is installed neither in the scanned project nor beside the scanner' };
  const bases = [];
  if (root) bases.push(['project', path.join(root, 'package.json')]);
  bases.push(['scanner', import.meta.url]);
  for (const [from, base] of bases) {
    try {
      const ts = createRequire(base)(MODULE_NAME);
      if (ts && typeof ts.createProgram === 'function') { out = { ts, from, version: ts.version }; break; }
      // TypeScript 7 is the native compiler and offers no in-process program API; say so rather than "not installed".
      if (ts && ts.version) out = { ts: null, reason: `typescript ${ts.version} (${from}) has no in-process compiler API (7.x is the native compiler); the type checker needs typescript 5 or 6` };
    } catch { /* not resolvable from here */ }
  }
  _loaded.set(key, out);
  return out;
}

function isFrameworkRequestType(ts, checker, type, depth = 0, seen = new Set()) {
  if (!type || depth > 6 || seen.has(type)) return false;
  seen.add(type);
  if (type.isUnion && type.isUnion()) {
    // `Request | undefined` is a request; `Request | string` is not known to be one.
    const nullish = (t) => (t.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null)) !== 0;
    const rest = type.types.filter((t) => !nullish(t));
    return rest.length > 0 && rest.every((t) => isFrameworkRequestType(ts, checker, t, depth + 1, new Set(seen)));
  }
  if (type.isIntersection && type.isIntersection()) return type.types.some((t) => isFrameworkRequestType(ts, checker, t, depth + 1, seen));
  for (let sym of [type.aliasSymbol, type.getSymbol && type.getSymbol()]) {
    if (!sym) continue;
    if (sym.flags & ts.SymbolFlags.Alias) { try { sym = checker.getAliasedSymbol(sym); } catch { continue; } }
    for (const d of sym.declarations || []) {
      const file = d.getSourceFile().fileName.split(path.sep).join('/');
      if (REQUEST_TYPES.some((r) => r.names.has(sym.getName()) && r.pkg.test(file))) return true;
    }
  }
  // A project interface or class that extends the framework's request (`interface AuthedRequest extends Request { user: User }`).
  const target = type.target || type;
  if (target.getBaseTypes) {
    let bases = [];
    try { bases = checker.getBaseTypes(target) || []; } catch { bases = []; }
    if (bases.some((b) => isFrameworkRequestType(ts, checker, b, depth + 1, seen))) return true;
  }
  return false;
}

function compilerOptions(ts, root) {
  const base = { noEmit: true, skipLibCheck: true, allowJs: false, jsx: ts.JsxEmit && ts.JsxEmit.Preserve, target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.CommonJS, moduleResolution: ts.ModuleResolutionKind.Node10 ?? ts.ModuleResolutionKind.NodeJs, esModuleInterop: true, strict: false, types: [] };
  if (!root) return base;
  const cfgPath = ts.findConfigFile(root, ts.sys.fileExists, 'tsconfig.json');
  if (!cfgPath || !path.resolve(cfgPath).startsWith(path.resolve(root))) return base;
  try {
    const read = ts.readConfigFile(cfgPath, ts.sys.readFile);
    if (read.error) return base;
    const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, path.dirname(cfgPath));
    // What the project says about modules and paths, never what it says about emitting or plugins.
    return { ...parsed.options, noEmit: true, skipLibCheck: true, allowJs: false, declaration: false, composite: false, incremental: false, plugins: undefined, types: parsed.options.types || [] };
  } catch { return base; }
}

/**
 * The parameters each function of each scanned TypeScript file receives as a framework request, by type. Never throws.
 * @returns {{ status: 'ok'|'not-applicable'|'unavailable'|'skipped'|'error', reason?: string, files?: number, ms?: number, from?: string,
 *   version?: string, byFile?: Map<string, Set<string>>, unresolvedByFile?: Map<string, Set<string>>, covered?: Set<string> }}
 *   `byFile` maps a file to `"<line>:<param>"` keys, `<line>` being a line the function starts on (with or without its modifiers);
 *   `unresolvedByFile` holds the parameters whose type the checker could not resolve (it reads as `any`), left to the text rule.
 */
export function typeScriptRequestParams(fileContents, { root = null, maxFiles = Number(process.env.AGENTIC_SECURITY_TS_CHECKER_MAX_FILES || 3000) } = {}) {
  const t0 = Date.now();
  const files = Object.keys(fileContents || {}).filter((f) => TS_FILE.test(f) && !DECL_FILE.test(f) && typeof fileContents[f] === 'string');
  if (!files.length) return { status: 'not-applicable' };
  const L = loadTypeScript(root);
  if (!L.ts) return { status: 'unavailable', reason: L.reason };
  if (files.length > maxFiles) return { status: 'skipped', reason: `${files.length} TypeScript files is over the type checker's limit of ${maxFiles} (AGENTIC_SECURITY_TS_CHECKER_MAX_FILES)` };
  const ts = L.ts;
  try {
    const base = root ? path.resolve(root) : process.cwd();
    const abs = new Map(files.map((f) => [path.resolve(base, f), f]));
    const options = compilerOptions(ts, root);
    const host = ts.createCompilerHost(options, true);
    const getSourceFile = host.getSourceFile.bind(host);
    host.getSourceFile = (name, lang, onError, create) => {
      const rel = abs.get(path.resolve(name));
      if (rel !== undefined) return ts.createSourceFile(name, fileContents[rel], lang, true);
      return getSourceFile(name, lang, onError, create);
    };
    const fileExists = host.fileExists.bind(host);
    host.fileExists = (name) => abs.has(path.resolve(name)) || fileExists(name);
    const readFile = host.readFile.bind(host);
    host.readFile = (name) => { const rel = abs.get(path.resolve(name)); return rel !== undefined ? fileContents[rel] : readFile(name); };
    host.writeFile = () => {};
    const program = ts.createProgram({ rootNames: [...abs.keys()], options, host });
    const checker = program.getTypeChecker();
    const byFile = new Map();
    const unresolvedByFile = new Map();
    const covered = new Set();
    for (const [absName, rel] of abs) {
      const sf = program.getSourceFile(absName);
      if (!sf) continue;
      covered.add(rel);
      const keys = new Set();
      const unknown = new Set();
      const visit = (node) => {
        if (ts.isFunctionLike(node) && node.parameters) {
          const lines = new Set([sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1]);
          const bare = node.modifiers && node.modifiers.length ? node.modifiers[node.modifiers.length - 1].end : null;
          if (bare !== null) lines.add(sf.getLineAndCharacterOfPosition(ts.skipTrivia(sf.text, bare)).line + 1);
          for (const p of node.parameters) {
            if (!ts.isIdentifier(p.name)) continue;
            let type;
            try { type = checker.getTypeAtLocation(p); } catch { continue; }
            // An unresolved type (an import from a package that is not installed reads as `any`) is no answer: the text rule decides it.
            if (type && (type.flags & ts.TypeFlags.Any)) { for (const l of lines) unknown.add(`${l}:${p.name.text}`); continue; }
            if (!isFrameworkRequestType(ts, checker, type)) continue;
            for (const l of lines) keys.add(`${l}:${p.name.text}`);
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
      if (keys.size) byFile.set(rel, keys);
      if (unknown.size) unresolvedByFile.set(rel, unknown);
    }
    return { status: 'ok', files: covered.size, ms: Date.now() - t0, from: L.from, version: L.version, byFile, unresolvedByFile, covered };
  } catch (e) {
    return { status: 'error', reason: `the type checker failed: ${String(e && e.message || e).slice(0, 200)}`, ms: Date.now() - t0 };
  }
}
