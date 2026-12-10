// Regular expressions assembled from named fragments.
//
// The patterns most likely to backtrack badly are the long ones, and long patterns are rarely written as one literal: a
// tokenizer names its pieces (`WS`, `ESCAPE`, `IDENT`) and builds the pattern from them with f-strings, `+`, template
// literals or `.source`. An analyser that reads only single literals never sees the assembled pattern, and the ambiguity is
// usually BETWEEN the pieces (an escape fragment that can consume a digit, repeated next to a class that can consume the same
// digit). This module resolves such constants inside one file to the text the regex engine receives.
//
// What it resolves (anything else makes the constant unknown, and an unknown constant is never analysed):
//   Python      NAME = <expr>, where <expr> is string literals (any of the r/f/b prefixes, single or triple quoted), names
//               of other resolved constants, `+`, parentheses and implicit literal concatenation. In an f-string only
//               `{NAME}` of a resolved constant is accepted; `{{`/`}}` are braces.
//   JavaScript  const NAME = <expr>, where <expr> is string literals, a template literal whose `${...}` holds a resolved
//   TypeScript  constant or `NAME.source`, a regex literal (as its source), names, `.source`, `+`, and `String.raw`.
//
// A constant is a candidate pattern only with evidence that it is one: see `isPatternEvidence` in each language.
// Nothing here decides that a pattern is unsafe; `redos-nfa.js` does.

const MAX_FOLDED_LEN = 4000;
const MAX_CONSTANTS = 400;

const lineOf = (code, index) => { let n = 1; for (let i = 0; i < index; i++) if (code.charCodeAt(i) === 10) n++; return n; };

// ── Python ──────────────────────────────────────────────────────────────────

const PY_SIMPLE_ESC = { n: '\n', t: '\t', r: '\r', f: '\f', v: '\v', a: '\x07', b: '\b', '\\': '\\', "'": "'", '"': '"' };

/** Non-raw Python literal text to the string value, keeping an unknown escape as written (what Python does, with a warning). */
function pyUnescape(text) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c !== '\\' || i + 1 >= text.length) { out += c; continue; }
    const e = text[++i];
    if (e === '\n') continue; // line continuation inside a literal
    if (Object.prototype.hasOwnProperty.call(PY_SIMPLE_ESC, e)) { out += PY_SIMPLE_ESC[e]; continue; }
    if (e === 'x' && /^[0-9a-fA-F]{2}/.test(text.slice(i + 1))) { out += String.fromCharCode(parseInt(text.slice(i + 1, i + 3), 16)); i += 2; continue; }
    out += '\\' + e;
  }
  return out;
}

/**
 * Read one Python string literal at `i` (which points at the first prefix letter or the quote). Returns
 * `{ end, raw, fstring, bytes, text, triple }` or null when `i` is not a literal.
 */
function readPyString(code, i) {
  const m = /^([rRfFbBuU]{0,3})('''|"""|'|")/.exec(code.slice(i, i + 6));
  if (!m) return null;
  const prefix = m[1].toLowerCase();
  if (/(.).*\1/.test(prefix) || (prefix.includes('f') && prefix.includes('b')) || (prefix.includes('u') && prefix.length > 1)) return null;
  const quote = m[2];
  let j = i + m[0].length;
  const start = j;
  for (; j < code.length; j++) {
    const c = code[j];
    if (c === '\\') { j++; continue; }
    if (quote.length === 1 && c === '\n') return null;
    if (code.startsWith(quote, j)) {
      return { end: j + quote.length, raw: prefix.includes('r'), fstring: prefix.includes('f'), bytes: prefix.includes('b'), text: code.slice(start, j), triple: quote.length === 3 };
    }
  }
  return null;
}

/** Substitute the `{NAME}` fields of an f-string body. Returns null when a field is anything but a resolved constant. */
function pyFormat(text, resolve) {
  let out = '';
  const parts = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{') {
      if (text[i + 1] === '{') { out += '{'; i++; continue; }
      const close = text.indexOf('}', i);
      if (close < 0) return null;
      const field = text.slice(i + 1, close).trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(field)) return null;
      const v = resolve(field);
      if (v == null) return null;
      out += v; parts.push(field); i = close; continue;
    }
    if (c === '}') { if (text[i + 1] === '}') { out += '}'; i++; continue; } return null; }
    out += c;
  }
  return { value: out, parts };
}

/**
 * Parse the right-hand side of a Python assignment starting at `i`. Accepts only the grammar in the header. Returns
 * `{ end, terms }` where a term is `{ lit }` or `{ name }`, or null.
 */
function parsePyConstExpr(code, i) {
  const terms = [];
  let depth = 0;
  let expectOperand = true;
  let sawLiteral = false;
  let rawLiteral = false;
  let multiline = false;
  let interpolated = false;
  for (;;) {
    // Skip spaces; a newline ends the expression outside parentheses.
    while (i < code.length) {
      const c = code[i];
      if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }
      if (c === '\\' && code[i + 1] === '\n') { i += 2; continue; }
      if (c === '#') { while (i < code.length && code[i] !== '\n') i++; continue; }
      if (c === '\n' && depth > 0) { i++; continue; }
      break;
    }
    if (i >= code.length || code[i] === '\n') break;
    const c = code[i];
    if (c === '(') { if (!expectOperand) return null; depth++; i++; continue; }
    if (c === ')') { if (depth === 0 || expectOperand) return null; depth--; i++; continue; }
    if (c === '+') { if (expectOperand) return null; expectOperand = true; i++; continue; }
    const lit = readPyString(code, i);
    if (lit) {
      // Implicit concatenation: a literal directly after a literal needs no operator.
      if (!expectOperand && !(terms.length && terms[terms.length - 1].lit !== undefined)) return null;
      if (lit.bytes) return null;
      terms.push({ lit: lit.raw ? lit.text : pyUnescape(lit.text), fstring: lit.fstring });
      sawLiteral = true;
      if (lit.raw) rawLiteral = true;
      if (lit.fstring) interpolated = true;
      if (lit.triple && lit.text.includes('\n')) multiline = true;
      i = lit.end; expectOperand = false; continue;
    }
    const nm = /^[A-Za-z_][A-Za-z0-9_]*/.exec(code.slice(i, i + 80));
    if (nm && expectOperand) {
      if (/^(?:None|True|False|not|and|or|if|else|for|in|lambda|await)$/.test(nm[0])) return null;
      // A call, attribute, subscript or anything else after the name is outside the grammar.
      const after = code.slice(i + nm[0].length).match(/^[ \t]*(.?)/)[1];
      if (after && !/[+)\n#\\\r]/.test(after) && after !== '') return null;
      terms.push({ name: nm[0] });
      interpolated = true;
      i += nm[0].length; expectOperand = false; continue;
    }
    return null;
  }
  if (depth !== 0 || expectOperand || !terms.length) return null;
  return { end: i, terms, sawLiteral, rawLiteral, multiline, interpolated };
}

/** Remove what the verbose flag ignores: unescaped whitespace and `#` comments outside a character set. */
export function stripVerbose(body) {
  let out = '';
  let inClass = false;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '\\') { out += c + (body[i + 1] ?? ''); i++; continue; }
    if (inClass) { if (c === ']') inClass = false; out += c; continue; }
    if (c === '[') { inClass = true; out += c; if (body[i + 1] === '^') { out += '^'; i++; } if (body[i + 1] === ']') { out += ']'; i++; } continue; }
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v') continue;
    if (c === '#') { while (i < body.length && body[i] !== '\n') i++; continue; }
    out += c;
  }
  return out;
}

/**
 * Resolve the module- and class-level string constants of a Python file.
 * Returns a Map name -> { value, line, deps: Set<name>, raw, multiline, interpolated } for every constant assigned exactly
 * once with a resolvable expression. A name assigned twice is dropped: which value a use sees is not decided here.
 */
export function resolvePyStringConstants(code) {
  const defs = new Map();
  const dropped = new Set();
  const re = /^([ \t]*)([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[ \t]*[A-Za-z_][\w.[\], ]*)?=(?!=)/gm;
  let m;
  let count = 0;
  while ((m = re.exec(code)) && count < MAX_CONSTANTS * 4) {
    const name = m[2];
    const parsed = parsePyConstExpr(code, m.index + m[0].length);
    if (!parsed) { if (defs.has(name)) { defs.delete(name); } dropped.add(name); continue; }
    if (defs.has(name) || dropped.has(name)) { defs.delete(name); dropped.add(name); continue; }
    defs.set(name, { ...parsed, index: m.index + m[1].length, indent: m[1].length });
    count++;
    re.lastIndex = Math.max(re.lastIndex, parsed.end);
  }
  const out = new Map();
  const state = new Map(); // name -> 'busy' | 'done' | 'bad'
  const resolve = (name, depsAcc) => {
    if (state.get(name) === 'busy' || state.get(name) === 'bad') return null;
    if (out.has(name)) { if (depsAcc) { depsAcc.add(name); for (const d of out.get(name).deps) depsAcc.add(d); } return out.get(name).value; }
    const def = defs.get(name);
    if (!def) return null;
    state.set(name, 'busy');
    const deps = new Set();
    let value = '';
    for (const t of def.terms) {
      if (t.name !== undefined) {
        const v = resolve(t.name, deps);
        if (v == null) { state.set(name, 'bad'); return null; }
        value += v;
      } else if (t.fstring) {
        const f = pyFormat(t.lit, (n) => resolve(n, deps));
        if (!f) { state.set(name, 'bad'); return null; }
        value += f.value;
      } else value += t.lit;
      if (value.length > MAX_FOLDED_LEN) { state.set(name, 'bad'); return null; }
    }
    state.set(name, 'done');
    out.set(name, { value, line: lineOf(code, def.index), deps, raw: def.rawLiteral, multiline: def.multiline, interpolated: def.interpolated && deps.size > 0 });
    if (depsAcc) { depsAcc.add(name); for (const d of deps) depsAcc.add(d); }
    return value;
  };
  for (const name of defs.keys()) resolve(name, null);
  return out;
}

const reEscape = (t) => String(t).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The assembled patterns of a Python file: resolved constants that are built from other constants (or span lines) and that
 * the file treats as a regular expression. Evidence, any one of: the name is an argument of an `re.`/`regex.` call; the
 * constant is written with a raw-string literal in a file that imports `re` or `regex`; the name is interpolated into
 * another constant that has evidence (a fragment of a pattern is a pattern).
 * Returns [{ name, body, line, deps, verbose }], innermost fragments first.
 */
export function extractPyAssembledPatterns(code) {
  if (!/^[ \t]*(?:import[ \t]+(?:re|regex)\b|from[ \t]+(?:re|regex)[ \t]+import\b)/m.test(code)) return [];
  const consts = resolvePyStringConstants(code);
  if (!consts.size) return [];
  const verboseFile = /\bre(?:gex)?\.(?:X|VERBOSE)\b/.test(code);
  const evidence = new Set();
  // One pass over the file for the names handed to the regex module, not one search per constant.
  const handed = new Set();
  for (const m of code.matchAll(/\bre(?:gex)?\.[a-z]+\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b/g)) handed.add(m[1]);
  for (const [name, c] of consts) if (c.raw || handed.has(name)) evidence.add(name);
  // A fragment of a pattern is a pattern.
  for (const [name, c] of consts) if (evidence.has(name)) for (const d of c.deps) evidence.add(d);
  const out = [];
  for (const [name, c] of consts) {
    if (!evidence.has(name)) continue;
    if (!c.interpolated && !c.multiline) continue; // a single literal is the existing extractor's job
    const verbose = c.multiline ? (verboseFile || /^\s*\(\?[a-z]*x/.test(c.value)) : false;
    if (c.multiline && !verbose) continue; // line breaks in a non-verbose pattern are literal; not claimed
    // A fragment that spans lines is verbose text wherever it is interpolated; strip per constant so a comment in one
    // fragment cannot swallow the next.
    out.push({ name, body: verbose || verboseFile ? stripVerbose(c.value) : c.value, line: c.line, deps: [...c.deps], verbose });
  }
  out.sort((a, b) => a.deps.length - b.deps.length || a.line - b.line);
  return out;
}

// ── JavaScript / TypeScript ─────────────────────────────────────────────────

const JS_ESC = { n: '\n', t: '\t', r: '\r', f: '\f', v: '\v', b: '\b', 0: '\0' };
function jsUnescape(text) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c !== '\\' || i + 1 >= text.length) { out += c; continue; }
    const e = text[++i];
    if (e === '\n') continue;
    if (Object.prototype.hasOwnProperty.call(JS_ESC, e)) { out += JS_ESC[e]; continue; }
    if (e === 'x' && /^[0-9a-fA-F]{2}/.test(text.slice(i + 1))) { out += String.fromCharCode(parseInt(text.slice(i + 1, i + 3), 16)); i += 2; continue; }
    if (e === 'u' && /^[0-9a-fA-F]{4}/.test(text.slice(i + 1))) { out += String.fromCharCode(parseInt(text.slice(i + 1, i + 5), 16)); i += 4; continue; }
    out += e; // `\d` in a non-raw JS string is `d`; the author's bug, and the engine's input
  }
  return out;
}

/** Read a JS regex literal at `i` (pointing at `/`). Returns { end, source } or null. */
function readJsRegexLiteral(code, i) {
  if (code[i] !== '/' || code[i + 1] === '/' || code[i + 1] === '*') return null;
  let inClass = false;
  for (let j = i + 1; j < code.length; j++) {
    const c = code[j];
    if (c === '\n') return null;
    if (c === '\\') { j++; continue; }
    if (inClass) { if (c === ']') inClass = false; continue; }
    if (c === '[') { inClass = true; continue; }
    if (c === '/') {
      let k = j + 1;
      while (k < code.length && /[a-z]/.test(code[k])) k++;
      return { end: k, source: code.slice(i + 1, j) };
    }
  }
  return null;
}

/**
 * Parse a JS constant initialiser at `i`. Terms: { lit }, { name } (a string or regex constant; `.source` allowed and
 * required for a regex constant), { tpl: [ {lit}|{name} ] }. Returns { end, terms, ... } or null.
 */
function parseJsConstExpr(code, i) {
  const terms = [];
  let depth = 0;
  let expectOperand = true;
  let interpolated = false;
  let regexLiteral = false;
  let rawTemplate = false;
  for (;;) {
    for (;;) {
      const ws = /^\s+/.exec(code.slice(i, i + 200));
      if (ws) { i += ws[0].length; continue; }
      if (code.startsWith('//', i)) { while (i < code.length && code[i] !== '\n') i++; continue; }
      if (code.startsWith('/*', i)) { const e = code.indexOf('*/', i + 2); if (e < 0) return null; i = e + 2; continue; }
      break;
    }
    if (i >= code.length) break;
    const c = code[i];
    if (!expectOperand && (c === ';' || c === ',' || (depth === 0 && c === ')'))) break;
    if (c === '(') { if (!expectOperand) break; depth++; i++; continue; }
    if (c === ')') { if (expectOperand) return null; depth--; i++; continue; }
    if (c === '+') { if (expectOperand) return null; expectOperand = true; i++; continue; }
    if (!expectOperand) {
      // The next statement on a new line (no semicolon) ends the expression; anything else is outside the grammar.
      if (depth === 0 && /\n\s*$/.test(code.slice(Math.max(0, i - 200), i))) break;
      return null;
    }
    if (c === "'" || c === '"') {
      let j = i + 1;
      for (; j < code.length && code[j] !== c; j++) { if (code[j] === '\\') j++; else if (code[j] === '\n') return null; }
      if (j >= code.length) return null;
      terms.push({ lit: jsUnescape(code.slice(i + 1, j)) });
      i = j + 1; expectOperand = false; continue;
    }
    let raw = false;
    if (code.startsWith('String.raw`', i)) { raw = true; rawTemplate = true; i += 10; }
    if (code[i] === '`') {
      const parts = [];
      let j = i + 1;
      let buf = '';
      for (; j < code.length && code[j] !== '`'; j++) {
        if (code[j] === '\\') { buf += code[j] + (code[j + 1] ?? ''); j++; continue; }
        if (code[j] === '$' && code[j + 1] === '{') {
          const close = code.indexOf('}', j);
          if (close < 0) return null;
          const field = code.slice(j + 2, close).trim();
          const fm = /^([A-Za-z_$][\w$]*)(\.source)?$/.exec(field);
          if (!fm) return null;
          parts.push({ lit: raw ? buf : jsUnescape(buf) }); buf = '';
          parts.push({ name: fm[1], source: !!fm[2] });
          interpolated = true;
          j = close; continue;
        }
        buf += code[j];
      }
      if (j >= code.length) return null;
      parts.push({ lit: raw ? buf : jsUnescape(buf) });
      terms.push({ tpl: parts });
      i = j + 1; expectOperand = false; continue;
    }
    if (raw) return null;
    if (c === '/') {
      const r = readJsRegexLiteral(code, i);
      if (!r) return null;
      // A regex literal is a term only as `/x/.source`, or alone (the constant IS a regex, usable through `.source`).
      const src = /^\.source\b/.test(code.slice(r.end, r.end + 8));
      terms.push({ lit: r.source, regex: !src });
      regexLiteral = true;
      i = r.end + (src ? 7 : 0); expectOperand = false; continue;
    }
    const nm = /^([A-Za-z_$][\w$]*)(\.source\b)?/.exec(code.slice(i, i + 120));
    if (nm) {
      if (/^(?:new|await|function|async|typeof|void|null|undefined|true|false|this|class|yield)$/.test(nm[1])) return null;
      const rest = code.slice(i + nm[0].length, i + nm[0].length + 2);
      if (/^\s*[.([`?]/.test(rest) || /^\s*=>/.test(rest)) return null;
      terms.push({ name: nm[1], source: !!nm[2] });
      interpolated = true;
      i += nm[0].length; expectOperand = false; continue;
    }
    return null;
  }
  if (expectOperand || !terms.length || depth !== 0) return null;
  // A constant that is one regex literal and nothing else is a regex object, not a string.
  const isRegexObject = terms.length === 1 && terms[0].regex === true;
  if (!isRegexObject && terms.some((t) => t.regex)) return null;
  return { end: i, terms, interpolated, regexLiteral, rawTemplate, isRegexObject };
}

/**
 * Resolve `const NAME = <expr>` string and regex constants of a JS/TS file. Returns Map name ->
 * { value, line, deps, isRegexObject, interpolated }.
 */
export function resolveJsStringConstants(code) {
  const defs = new Map();
  const dropped = new Set();
  const re = /\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*(?:string|RegExp))?[ \t]*=(?!=)/g;
  let m;
  let count = 0;
  while ((m = re.exec(code)) && count < MAX_CONSTANTS * 4) {
    const name = m[1];
    const parsed = parseJsConstExpr(code, m.index + m[0].length);
    if (!parsed || defs.has(name) || dropped.has(name)) { defs.delete(name); dropped.add(name); continue; }
    defs.set(name, { ...parsed, index: m.index });
    count++;
  }
  // A name reassigned anywhere is not a constant.
  for (const name of [...defs.keys()]) {
    if (new RegExp(`(?:^|[^\\w$.])${reEscape(name)}\\s*(?:\\+?=)(?!=)`, 'g').exec(code.replace(new RegExp(`\\b(?:const|let|var)[ \\t]+${reEscape(name)}\\b[^=\\n]*=`), ''))) defs.delete(name);
  }
  const out = new Map();
  const state = new Map();
  const resolve = (name, wantSource, depsAcc) => {
    if (state.get(name) === 'busy' || state.get(name) === 'bad') return null;
    let rec = out.get(name);
    if (!rec) {
      const def = defs.get(name);
      if (!def) return null;
      state.set(name, 'busy');
      const deps = new Set();
      let value = '';
      const add = (t) => {
        if (t.lit !== undefined) { value += t.lit; return true; }
        const v = resolve(t.name, t.source, deps);
        if (v == null) return false;
        value += v; return true;
      };
      for (const t of def.terms) {
        const ok = t.tpl ? t.tpl.every(add) : add(t);
        if (!ok || value.length > MAX_FOLDED_LEN) { state.set(name, 'bad'); return null; }
      }
      state.set(name, 'done');
      rec = { value, line: lineOf(code, def.index), deps, isRegexObject: def.isRegexObject, interpolated: def.interpolated && deps.size > 0, regexLiteral: def.regexLiteral, rawTemplate: def.rawTemplate };
      out.set(name, rec);
    }
    // A regex object contributes only through `.source`; a string only as itself.
    if (wantSource !== undefined && rec.isRegexObject !== !!wantSource) return null;
    if (depsAcc) { depsAcc.add(name); for (const d of rec.deps) depsAcc.add(d); }
    return rec.value;
  };
  for (const name of defs.keys()) resolve(name, undefined, null);
  return out;
}

/**
 * The assembled patterns of a JS/TS file: resolved constants built from other constants that reach `new RegExp(`/`RegExp(`
 * by name, plus `new RegExp(<expr>)` calls whose argument is itself an assembling expression. Returns
 * [{ name, body, line, deps, flags }].
 */
export function extractJsAssembledPatterns(code) {
  if (!/\bRegExp\s*\(/.test(code)) return [];
  const consts = resolveJsStringConstants(code);
  const out = [];
  const seen = new Set();
  // new RegExp(NAME[, 'flags']) and new RegExp(<assembling expression>[, 'flags'])
  for (const m of code.matchAll(/\b(?:new\s+)?RegExp\s*\(/g)) {
    const at = m.index + m[0].length;
    const parsed = parseJsConstExpr(code, at);
    if (!parsed || !parsed.interpolated) continue;
    const deps = new Set();
    let value = '';
    let ok = true;
    const add = (t) => {
      if (t.lit !== undefined) { value += t.lit; return; }
      const rec = consts.get(t.name);
      if (!rec || rec.isRegexObject !== !!t.source) { ok = false; return; }
      value += rec.value; deps.add(t.name); for (const d of rec.deps) deps.add(d);
    };
    for (const t of parsed.terms) { if (t.tpl) t.tpl.forEach(add); else add(t); if (!ok) break; }
    if (!ok || !value || value.length > MAX_FOLDED_LEN) continue;
    // One name and nothing else: report at the constant's own line when it was assembled there.
    const single = parsed.terms.length === 1 && parsed.terms[0].name ? consts.get(parsed.terms[0].name) : null;
    if (single && !single.interpolated) continue; // a plain literal constant: nothing was assembled
    const line = single ? single.line : lineOf(code, m.index);
    const flags = (/^\s*,\s*['"]([a-z]*)['"]/.exec(code.slice(parsed.end, parsed.end + 20)) || [])[1] || '';
    const key = `${line}|${value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name: single ? parsed.terms[0].name : null, body: value, line, deps: [...deps], flags });
  }
  // The assembled constants those calls are built from come first, innermost first, so a defect is reported at the
  // constant that holds it and not again at every pattern that includes it.
  const fragments = [];
  const named = new Set(out.map((o) => o.name).filter(Boolean));
  for (const o of out) {
    for (const d of o.deps) {
      const rec = consts.get(d);
      if (!rec || !rec.interpolated || named.has(d)) continue;
      named.add(d);
      fragments.push({ name: d, body: rec.value, line: rec.line, deps: [...rec.deps], flags: o.flags });
    }
  }
  fragments.sort((a, b) => a.deps.length - b.deps.length || a.line - b.line);
  return [...fragments, ...out];
}
