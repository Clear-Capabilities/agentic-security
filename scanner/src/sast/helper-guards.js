// Protections that live one call away from the sink.
//
// The window guards of `dropGuardedFindings` read the lines around a sink. Real applications put the protection in a helper and call
// it: a function that resolves a path and refuses it unless it is inside a root, a template environment built once as a sandbox, a
// URL builder that always returns this application's own path. The sink's window shows only the call. Each decision here follows
// that call to the project's own definition and reads the definition's text. Nothing here reads a file name, a project name or a
// label, and a helper is trusted only when EVERY definition of that name in the scanned tree has the protecting shape, so two
// unrelated functions that share a name can never vouch for each other.
//
//   pathConfinedByHelper     CWE-22   Python: the opened path was returned by a function that resolves it and raises (or aborts)
//                                     unless it is inside a root; one level of delegation is followed
//   templateEnvIsSandboxed   CWE-94 / CWE-1336   Python: `env.from_string(x)` where `env` is a Jinja sandboxed environment (or a
//                                     project subclass of one), in this file or imported from the module that builds it
//   deserialInputAuthenticated   CWE-502   Python: the bytes unpickled are the plaintext of an authenticated decryption
//                                     (Fernet, an AEAD cipher): a forged or altered message does not decrypt
//   redirectHelperPinsOrigin CWE-601  JS/TS: `redirect(helper(x))` where every return of `helper` is a URL whose origin is fixed
import { callArgumentsAt } from './_call-args.js';
import { redirectArgumentPinsOrigin } from './redirect-target.js';

const PY_FILE = /\.py$/i;
const JS_FILE = /\.(?:[cm]?jsx?|tsx?)$/i;
const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|e2e|spec|specs|testing|fixtures)\/|\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|\/)test_[^/]*\.py$|_test\.py$/i;
const MAX_INDEX_BYTES = 2 * 1024 * 1024;

// ── Python definitions ────────────────────────────────────────────────────────────────────────────────────────────────────────

/** Every `def name(` of a Python file with its body text (to the next line at the same or a lower indent). */
export function pyDefs(text) {
  const out = [];
  if (typeof text !== 'string') return out;
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = /^([ \t]*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/.exec(lines[i]);
    if (!m) continue;
    const indent = m[1].length;
    let j = i + 1;
    // the signature may run over several lines; the body starts after the line that ends the header with ':'
    while (j < lines.length) {
      const l = lines[j];
      if (l.trim() === '' || /^[ \t]*#/.test(l)) { j++; continue; }
      const ind = /^[ \t]*/.exec(l)[0].length;
      if (ind <= indent && !/^[ \t]*[)\]]/.test(l)) break;
      j++;
    }
    out.push({ name: m[2], line: i + 1, body: lines.slice(i + 1, j).join('\n') });
  }
  return out;
}

/** The last dotted segment of a callee chain (`pkg.mod.Name ` -> `Name`). */
const lastSegment = (chain) => String(chain).trim().split('.').pop().trim();
/** The callee name of an expression that begins with a call (`a.b.name(...)` -> `name`), else null. */
function calleeName(expr) {
  const m = /^([A-Za-z_][\w. \t]*)\(/.exec(String(expr));
  if (!m) return null;
  const n = lastSegment(m[1]);
  return /^[A-Za-z_]\w*$/.test(n) ? n : null;
}

const PY_COMMENT = /(^|[^'"\w])#[^\n]*/g;
const stripPyComments = (s) => s.replace(/("""|''')[\s\S]*?\1/g, '""').replace(PY_COMMENT, '$1');

// A path relation that can only hold for a path inside the root, on a path that was first made absolute and symlink-free.
const PY_RESOLVE = /\b(?:realpath|abspath)\s*\(|\.resolve\s*\(/;
const PY_RELATION = /\.relative_to\s*\(|\bis_relative_to\s*\(|\bcommonpath\s*\(/;
const PY_REFUSE = /\braise\b|\babort\s*\(/;

function buildPyIndex(fileContents) {
  const byName = new Map();
  for (const [file, text] of Object.entries(fileContents || {})) {
    if (!PY_FILE.test(file) || TEST_FILE.test(file) || typeof text !== 'string' || text.length > MAX_INDEX_BYTES) continue;
    if (!/\bdef\s/.test(text)) continue;
    for (const d of pyDefs(text)) {
      const body = stripPyComments(d.body);
      if (!byName.has(d.name)) byName.set(d.name, []);
      byName.get(d.name).push({ file, body });
    }
  }
  const confining = new Set();
  for (const [name, defs] of byName) {
    if (defs.every((d) => PY_RESOLVE.test(d.body) && PY_RELATION.test(d.body) && PY_REFUSE.test(d.body) && /\breturn\b/.test(d.body))) confining.add(name);
  }
  // One level of delegation: a function that returns what a confining function returned (`checked = confine(root, name)` ...
  // `return checked`, or `return confine(root, name)`).
  const delegating = new Set();
  for (const [name, defs] of byName) {
    if (confining.has(name)) continue;
    const ok = defs.every((d) => {
      for (const c of confining) {
        const call = new RegExp(String.raw`\b${c}[ \t]*\(`);
        if (!call.test(d.body)) continue;
        if (new RegExp(String.raw`\breturn[ \t]+[\w. \t]*\b${c}[ \t]*\(`).test(d.body)) return true;
        const bound = new RegExp(String.raw`^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t\\\n]*[\w. \t]*\b${c}[ \t]*\(`, 'm').exec(d.body);
        if (!bound) continue;
        const v = bound[1];
        // the checked value is what leaves: `return v`, or `x = v` followed by `return x`
        if (new RegExp(String.raw`\breturn\s+${v}\b`).test(d.body)) return true;
        const moved = new RegExp(String.raw`^[ \t]*([A-Za-z_]\w*)\s*=\s*${v}\s*$`, 'm').exec(d.body);
        if (moved && new RegExp(String.raw`\breturn\s+${moved[1]}\b`).test(d.body)) return true;
      }
      return false;
    });
    if (ok) delegating.add(name);
  }
  // Module-level instances and class bases, for the sandboxed-environment question.
  const classBases = new Map();   // class name -> [base names] (every definition)
  const instances = new Map();    // file -> Map(name -> constructor name)
  for (const [file, text] of Object.entries(fileContents || {})) {
    if (!PY_FILE.test(file) || typeof text !== 'string' || text.length > MAX_INDEX_BYTES) continue;
    if (!/Sandbox|from_string/.test(text) && !/\bclass\s/.test(text)) continue;
    let m;
    const cre = /^class\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*:/gm;
    while ((m = cre.exec(text))) {
      const bases = m[2].split(',').map((b) => b.trim().split('.').pop()).filter(Boolean);
      if (!classBases.has(m[1])) classBases.set(m[1], []);
      classBases.get(m[1]).push(bases);
    }
    const ire = /^([A-Za-z_]\w*)[ \t]*(?::[^=\n]+)?=[ \t]*([A-Za-z_][\w. \t]*)\(/gm;
    const map = new Map();
    while ((m = ire.exec(text))) { const ctor = lastSegment(m[2]); if (map.has(m[1])) map.set(m[1], null); else map.set(m[1], ctor); }
    if (map.size) instances.set(file, map);
  }
  return { confining, delegating, classBases, instances };
}

const _indexCache = new WeakMap();
function pyIndex(fileContents) {
  if (!fileContents || typeof fileContents !== 'object') return null;
  let ix = _indexCache.get(fileContents);
  if (!ix) { ix = buildPyIndex(fileContents); _indexCache.set(fileContents, ix); }
  return ix;
}

/** Start line (1-based) of the Python function enclosing `line`, by indentation; 1 when the line is at module level. */
function pyFunctionStart(lines, line) {
  const ind = (l) => /^[ \t]*/.exec(l)[0].length;
  let cur = ind(lines[line - 1] || '');
  for (let i = line - 2; i >= 0; i--) {
    const l = lines[i];
    if (l.trim() === '') continue;
    const k = ind(l);
    if (k < cur) { cur = k; if (/^[ \t]*(?:async\s+)?def\s/.test(l)) return i + 1; if (k === 0) return 1; }
  }
  return 1;
}

/** The identifier passed as the first argument of the call on `line` that `calleeRe` matches, or null when it is not a plain name. */
function firstArgName(lines, line, calleeRe) {
  const args = callArgumentsAt(lines, line, calleeRe);
  if (!args || !args.length) return null;
  const a = args[0].trim();
  return /^[A-Za-z_]\w*$/.test(a) ? a : null;
}

/** The right-hand side of the nearest assignment to `name` above `line`, inside the enclosing function. Joined over continuation lines. */
function nearestAssignment(lines, line, name) {
  const start = pyFunctionStart(lines, line);
  const re = new RegExp(String.raw`^[ \t]*${name}\s*(?::[^=\n]+)?=(?!=)\s*(.*)$`);
  for (let i = line - 2; i >= start - 1; i--) {
    const m = re.exec(lines[i]);
    if (!m) continue;
    let rhs = m[1];
    for (let j = i + 1; j < Math.min(lines.length, i + 6) && (/[\\(,]\s*$/.test(rhs) || rhs.trim() === ''); j++) rhs = rhs.replace(/\\\s*$/, '') + ' ' + lines[j].trim();
    return { rhs: rhs.trim(), line: i + 1 };
  }
  return null;
}

const PY_OPEN_RE = /\b(?:open|os\s*\.\s*open|io\s*\.\s*open|codecs\s*\.\s*open)\s*\(/;

/** CWE-22, Python: the path opened on `line` was returned by a project function that confines it to a root. */
export function pathConfinedByHelper(lines, line, file, fileContents) {
  if (!PY_FILE.test(file || '') || !Array.isArray(lines)) return null;
  const name = firstArgName(lines, line, PY_OPEN_RE);
  if (!name) return null;
  const a = nearestAssignment(lines, line, name);
  if (!a) return null;
  const callee = calleeName(a.rhs);
  if (!callee) return null;
  const ix = pyIndex(fileContents);
  if (!ix) return null;
  return ix.confining.has(callee) || ix.delegating.has(callee) ? { helper: callee, line: a.line } : null;
}

const SANDBOX_CLASSES = new Set(['SandboxedEnvironment', 'ImmutableSandboxedEnvironment', 'NativeSandboxedEnvironment']);
function isSandboxClass(cls, ix, depth = 0) {
  if (!cls || depth > 4) return false;
  if (SANDBOX_CLASSES.has(cls)) return true;
  const defs = ix.classBases.get(cls);
  if (!defs || !defs.length) return false;
  return defs.every((bases) => bases.some((b) => isSandboxClass(b, ix, depth + 1)));
}

/** CWE-94 / CWE-1336, Python: the environment whose `from_string` is called on `line` is a Jinja sandbox. */
export function templateEnvIsSandboxed(lines, line, file, fileContents) {
  if (!PY_FILE.test(file || '') || !Array.isArray(lines)) return null;
  const text = lines.slice(line - 1, line + 1).join(' ');
  const m = /(?:^|[^\w.])([A-Za-z_]\w*)\s*\.\s*from_string\s*\(/.exec(text);
  if (!m) return null;
  const recv = m[1];
  const ix = pyIndex(fileContents);
  if (!ix) return null;
  // bound in this file (module level), or in the enclosing function
  const local = nearestAssignment(lines, line, recv);
  if (local) {
    const c = calleeName(local.rhs);
    return c && isSandboxClass(c, ix) ? { receiver: recv, via: c } : null;
  }
  const own = ix.instances.get(file);
  if (own && own.has(recv)) { const c = own.get(recv); return c && isSandboxClass(c, ix) ? { receiver: recv, via: c } : null; }
  // imported: `from pkg.mod import recv` names the module that builds it
  const body = lines.join('\n');
  const imp = new RegExp(String.raw`^from\s+([\w.]+)\s+import\s+(?:\([^)]*\b${recv}\b[^)]*\)|[^\n]*\b${recv}\b)`, 'm').exec(body);
  if (!imp) return null;
  const tail = imp[1].replace(/^\.+/, '').split('.').filter(Boolean).join('/');
  if (!tail) return null;
  const candidates = [...ix.instances.keys()].filter((f) => f === `${tail}.py` || f.endsWith(`/${tail}.py`) || f.endsWith(`/${tail}/__init__.py`) || f === `${tail}/__init__.py`);
  if (!candidates.length) return null;
  const ctors = candidates.map((f) => ix.instances.get(f).get(recv));
  return ctors.every((c) => c && isSandboxClass(c, ix)) ? { receiver: recv, via: ctors[0] } : null;
}

// An authenticated decryption: the result exists only if the message carries a valid tag made with the key.
const AEAD_NAME = /(?:fernet|aes_?gcm|aes_?siv|aes_?ccm|aes_?ocb3|chacha20_?poly1305|secret_?box|aead)/i;
const PY_UNPICKLE_RE = /\b(?:c?[Pp]ickle|_pickle|dill|marshal)\s*\.\s*loads?\s*\(/;

/** CWE-502, Python: the bytes deserialized on `line` are the plaintext of an authenticated decryption in the same function. */
export function deserialInputAuthenticated(lines, line, file) {
  if (!PY_FILE.test(file || '') || !Array.isArray(lines)) return null;
  const name = firstArgName(lines, line, PY_UNPICKLE_RE);
  if (!name) return null;
  const a = nearestAssignment(lines, line, name);
  if (!a) return null;
  const m = /^(.*?)\.\s*decrypt\s*\(/.exec(a.rhs);
  if (!m) return null;
  const recv = m[1].trim();
  if (AEAD_NAME.test(recv)) return { via: recv.slice(0, 60), line: a.line };
  // the receiver is a variable the function bound to an AEAD object
  if (/^[A-Za-z_]\w*$/.test(recv)) {
    const b = nearestAssignment(lines, a.line, recv);
    if (b && AEAD_NAME.test(b.rhs.split('(')[0])) return { via: b.rhs.slice(0, 60), line: a.line };
  }
  return null;
}

// ── JavaScript / TypeScript URL builders ──────────────────────────────────────────────────────────────────────────────────────

const JS_REDIRECT_RE = /\b(?:redirect|permanentRedirect|redirectTo)\s*\(/;

function jsFunctionBodies(text, name) {
  const out = [];
  const re = new RegExp(String.raw`(?:\bfunction\s+${name}\s*\(|\b(?:const|let|var)\s+${name}\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\s*)?\()`, 'g');
  let m;
  while ((m = re.exec(text))) {
    // parameters: from the '(' that ends the match to its matching ')'
    let i = m.index + m[0].length; let d = 1; const p0 = i;
    while (i < text.length && d > 0) { const c = text[i]; if (c === '(') d++; else if (c === ')') d--; i++; }
    const params = text.slice(p0, i - 1).split(',').map((p) => (/^\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)/.exec(p) || [])[1]).filter(Boolean);
    // skip a return type and the arrow
    let j = i;
    const arrow = /^\s*(?::\s*[^={]+?)?\s*=>\s*/.exec(text.slice(j, j + 200));
    if (arrow) j += arrow[0].length; else { const t = /^\s*(?::\s*[^{]+?)?\s*(?=\{)/.exec(text.slice(j, j + 200)); if (t) j += t[0].length; }
    if (text[j] === '{') {
      let k = j + 1; d = 1;
      while (k < text.length && d > 0) { const c = text[k]; if (c === '{') d++; else if (c === '}') d--; else if (c === '"' || c === "'" || c === '`') { const q = c; k++; while (k < text.length && text[k] !== q) { if (text[k] === '\\') k++; k++; } } k++; }
      out.push({ params, body: text.slice(j + 1, k - 1), expr: null });
    } else {
      // expression-bodied arrow: to the end of the statement
      const end = text.slice(j).search(/;|\n\s*\n|\n(?=\S)/);
      out.push({ params, body: null, expr: text.slice(j, end < 0 ? text.length : j + end).trim() });
    }
  }
  return out;
}

/** The expression of every `return` in a function body: to the `;`, or to the end of the line once every bracket and template is closed. */
function returnsOf(body) {
  const out = [];
  const re = /\breturn\b/g;
  let m;
  while ((m = re.exec(body))) {
    let i = m.index + 6; let depth = 0; let tpl = false;
    for (; i < body.length; i++) {
      const c = body[i];
      if (tpl) { if (c === '\\') i++; else if (c === '`') tpl = false; continue; }
      if (c === '`') { tpl = true; continue; }
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') { if (depth === 0) break; depth--; }
      else if (depth === 0 && (c === ';' || c === '\n')) break;
    }
    out.push(body.slice(m.index + 6, i).trim());
    re.lastIndex = i;
  }
  return out;
}

function exprPinsOrigin(expr, fn) {
  const e = expr.replace(/;\s*$/, '').trim();
  if (!e) return false;
  if (redirectArgumentPinsOrigin(e)) return true;
  // `u.toString()`, `u.href` or `u`, where `u = new URL(path, base)` and neither argument reads a parameter, and no statement
  // reassigns the part of `u` that names the origin.
  const v = /^([A-Za-z_$][\w$]*)(?:\s*\.\s*(?:toString\s*\(\s*\)|href))?$/.exec(e);
  if (!v || fn.body == null) return false;
  const decl = new RegExp(String.raw`\b(?:const|let|var)\s+${v[1].replace(/\$/g, '\\$')}\s*(?::[^=]+)?=\s*new\s+URL\s*\(([^;]*?)\)\s*;?\s*(?:\n|$)`).exec(fn.body);
  if (!decl) return false;
  const args = decl[1];
  if (!/,/.test(args)) return false;                       // a base is required: `new URL(x)` alone takes its origin from x
  for (const p of fn.params) if (new RegExp(String.raw`(?:^|[^\w$.])${p.replace(/\$/g, '\\$')}(?![\w$])`).test(args)) return false;
  if (new RegExp(String.raw`\b${v[1].replace(/\$/g, '\\$')}\s*\.\s*(?:href|host|hostname|origin|protocol|port)\s*=(?!=)`).test(fn.body)) return false;
  return true;
}

const _jsHelperCache = new WeakMap();
/** Does every definition of `name` in the scanned JS/TS files return a URL whose origin is fixed? null when there is no definition. */
export function redirectHelperPinsOrigin(name, fileContents) {
  if (!fileContents || typeof fileContents !== 'object' || !/^[A-Za-z_$][\w$]*$/.test(name || '')) return null;
  let cache = _jsHelperCache.get(fileContents);
  if (!cache) { cache = new Map(); _jsHelperCache.set(fileContents, cache); }
  if (cache.has(name)) return cache.get(name);
  const probe = new RegExp(String.raw`\b${name.replace(/\$/g, '\\$')}\b`);
  const fns = [];
  for (const [file, text] of Object.entries(fileContents)) {
    if (!JS_FILE.test(file) || typeof text !== 'string' || text.length > MAX_INDEX_BYTES || !probe.test(text)) continue;
    fns.push(...jsFunctionBodies(text, name));
  }
  let verdict = null;
  if (fns.length) {
    verdict = fns.every((fn) => {
      if (fn.expr != null) return exprPinsOrigin(fn.expr, fn);
      const rets = returnsOf(fn.body);
      return rets.length > 0 && rets.every((r) => exprPinsOrigin(r, fn));
    });
  }
  cache.set(name, verdict);
  return verdict;
}

/** CWE-601, JS/TS: the redirect on `line` goes to what a project URL builder returned, and that builder fixes the origin. */
export function redirectViaPinnedHelper(lines, line, file, fileContents) {
  if (!JS_FILE.test(file || '') || !Array.isArray(lines)) return null;
  const args = callArgumentsAt(lines, line, JS_REDIRECT_RE);
  if (!args || !args.length) return null;
  const target = (args.length > 1 && /^\s*\d{3}\s*$/.test(args[0]) ? args[1] : args[0]).trim();
  const m = /^([A-Za-z_$][\w$]*)\s*\(/.exec(target);
  if (!m || !/\)$/.test(target)) return null;
  return redirectHelperPinsOrigin(m[1], fileContents) === true ? { helper: m[1] } : null;
}
