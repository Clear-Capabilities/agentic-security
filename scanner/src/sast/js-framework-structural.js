// JS/TS framework structural detectors — PRD Tier 1 (JS/Python recall).
//
// The weakest languages (JS/Python) miss framework-handler shapes where user
// input arrives via a framework source (@Query, ctx.query, req.query) and is
// concatenated into a sink. Taint-independent structural rules close them.
// SSRF/path findings (CWE-918/CWE-22) are emitted here too; the centralized
// guard pass (engine.js dropGuardedFindings) handles their hardened forms.

import { blankComments } from './_comment-strip.js';

const JS_RE = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i;
const lineOf = (raw, idx) => raw.substring(0, idx).split('\n').length;

// Skip an XSS finding when the value is HTML-escaped on the same line.
const XSS_ESCAPE = /\b(?:escape|escapeHtml|escape_html|sanitize|sanitizeHtml|DOMPurify\.sanitize|he\.encode|he\.escape|_\.escape|encodeURIComponent|xss)\s*\(/;
// Skip prototype pollution when the file filters forbidden keys.
const PROTO_GUARD = /(?:__proto__|constructor|prototype|FORBIDDEN_KEYS|DANGEROUS_KEYS|blocked?Keys)\b[\s\S]{0,80}?(?:continue|delete|\.has\s*\(|new\s+Set|\.includes\s*\(|skip|filter|reject|block|throw|return)/;

export function scanJsFrameworkStructural(fp, raw) {
  if (!JS_RE.test(fp)) return [];
  if (!raw || raw.length > 500_000) return [];
  const code = blankComments(raw);
  const lines = code.split('\n');
  const findings = [];
  const seen = new Set();
  const emit = (key, line, meta) => {
    const id = `js-fw-${key}:${fp}:${line}`;
    if (seen.has(id)) return;
    seen.add(id);
    findings.push({
      id, file: fp, line, vuln: meta.vuln, severity: meta.severity, cwe: meta.cwe,
      family: meta.family, parser: 'JS-FW', confidence: meta.confidence ?? 0.7,
      snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200), remediation: meta.remediation,
    });
  };

  // True when `idx` falls inside a string literal on its own line — i.e. an odd
  // number of unescaped quotes of some kind precede it. Used to skip a `.query(`
  // that is itself the CONTENT of a string (e.g. a rule-definition's
  // `example: "db.query(\`…\`)"`), which is data, not a call.
  const _insideStringLiteral = (idx) => {
    const lineStart = code.lastIndexOf('\n', idx - 1) + 1;
    const prefix = code.slice(lineStart, idx);
    for (const q of ['"', "'"]) {
      const n = (prefix.match(new RegExp(`(?<!\\\\)${q}`, 'g')) || []).length;
      if (n % 2 === 1) return true;
    }
    return false;
  };

  // SQL Injection: db.query/.execute/.raw with template-literal ${} or concat.
  // (TypeORM Connection.query, mysql connection.query, etc.)
  const SQL_RE = /\.(?:query|execute|raw|prepare)\s*\(\s*(?:`[^`\n]*\$\{|"[^"\n]*"\s*\+|'[^'\n]*'\s*\+|"[^"\n]*\$\{)/g;
  // Names the file binds to a constant string (`const TABLE = 'users'`): a query that interpolates or concatenates only such names and
  // literals carries no value from anywhere (the mutation gate's `fp-js-constant-concat`). Collected once per file.
  const constStrings = new Set();
  for (const cm of code.matchAll(/\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*;?/g)) constStrings.add(cm[1]);
  // A value passed through the driver's identifier or literal escaper is quoted for SQL at that point (`${escapeIdentifier(schema)}`,
  // `${conn.escapeId(col)}`), directly or by a `const` bound to such a call. Table and schema names cannot be bound as parameters,
  // so this is how correct code names a dynamic table.
  const ESCAPER_NAMES = new Set(['escape', 'escapeIdentifier', 'escapeId', 'escapeLiteral', 'escapeString', 'quoteIdent', 'quoteIdentifier', 'quoteName', 'quoteLiteral', 'ident', 'literal']);
  // One whole call expression `a.b.escapeId(...)`: a dotted callee whose last name is an escaper, and the parenthesis it opens
  // closes at the very end. Read with one pass over the text (no pattern that can backtrack on a long argument).
  const ESCAPER_CALL = { test(expr) {
    const open = expr.indexOf('(');
    if (open <= 0 || !expr.endsWith(')')) return false;
    const callee = expr.slice(0, open).trim();
    if (!/^[\w$.\s]+$/.test(callee) || !ESCAPER_NAMES.has(callee.split('.').pop().trim())) return false;
    let depth = 0;
    for (let i = open; i < expr.length; i++) { const ch = expr[i]; if (ch === '(') depth++; else if (ch === ')') { depth--; if (depth === 0) return i === expr.length - 1; } }
    return false;
  } };
  const escapedNames = new Set();
  for (const em of code.matchAll(/\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+?)\s*;?\s*(?:\n|$)/g)) if (ESCAPER_CALL.test(em[2].trim())) escapedNames.add(em[1]);
  const _onlyConstantParts = (from) => {
    const open = code.indexOf('(', from); if (open < 0) return false;
    let depth = 0, end = -1;
    for (let i = open; i < code.length && i < open + 2000; i++) { const ch = code[i]; if (ch === '(') depth++; else if (ch === ')') { depth--; if (depth === 0) { end = i; break; } } else if (ch === '\n' && depth === 1 && false) break; }
    if (end < 0) return false;
    const call = code.slice(open + 1, end);
    const parts = [];
    for (const t of call.matchAll(/\$\{([^}]*)\}/g)) parts.push(t[1]);
    const stripped = call.replace(/`(?:[^`\\]|\\.)*`|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, '""');
    // Only the query text (the first argument) is judged; a values array after it is how parameters are bound.
    for (const seg of stripped.split(',')[0].split('+')) { const s = seg.trim(); if (s && s !== '""') parts.push(s); }
    return parts.length > 0 && parts.every((p) => { const s = p.trim(); return /^[A-Za-z_$][\w$]*$/.test(s) ? (constStrings.has(s) || escapedNames.has(s)) : (/^\d+$/.test(s) || ESCAPER_CALL.test(s)); });
  };
  // The receiver decides what `.execute(` means. When it is a name this file binds to an object literal or to an instance of a
  // class declared here, and that object or class defines the method, the call runs this file's own code and is not a database
  // call by its spelling (`const runner = { execute(v) { return v; } }`). Anything else keeps the rule's reading.
  const _balanced = (open) => { let d = 0; for (let i = open; i < code.length && i < open + 20000; i++) { const ch = code[i]; if (ch === '{') d++; else if (ch === '}') { d--; if (d === 0) return code.slice(open, i + 1); } } return ''; };
  // Does `body` define a method of that name: `name(`, `name: function`, `name: (`, `name: async (`? Read by position, one
  // occurrence at a time, so nothing here can backtrack on a long body.
  const _definesMethod = (body, method) => {
    for (let i = body.indexOf(method); i >= 0; i = body.indexOf(method, i + 1)) {
      const prev = i === 0 ? ' ' : body[i - 1];
      if (/[\w$.]/.test(prev)) continue;                             // part of a longer name, or a member access
      const rest = body.slice(i + method.length, i + method.length + 40).trimStart();
      if (rest.startsWith('(')) return true;
      if (rest.startsWith(':')) { const v = rest.slice(1).trimStart(); if (v.startsWith('function') || v.startsWith('(') || v.startsWith('async')) return true; }
    }
    return false;
  };
  const _localReceiver = (callIdx, method) => {
    const before = /([A-Za-z_$][\w$]*)\s*$/.exec(code.slice(Math.max(0, callIdx - 80), callIdx));
    if (!before) return false;
    const recv = before[1].replace(/[$]/g, '\\$');
    if (new RegExp(`[.\\w$]\\s*$`).test(code.slice(Math.max(0, callIdx - 80), callIdx - before[1].length))) return false; // a.b.execute(: only a bare name is resolved
    const lit = new RegExp(`\\b(?:const|let|var)\\s+${recv}\\s*(?::[^=\\n]+)?=\\s*\\{`).exec(code);
    if (lit && _definesMethod(_balanced(lit.index + lit[0].length - 1), method)) return true;
    const inst = new RegExp(`\\b(?:const|let|var)\\s+${recv}\\s*(?::[^=\\n]+)?=\\s*new\\s+([A-Za-z_$][\\w$]*)\\s*\\(`).exec(code);
    if (inst) { const cls = new RegExp(`\\bclass\\s+${inst[1].replace(/[$]/g, '\\$')}\\b[^{]*\\{`).exec(code); if (cls && _definesMethod(_balanced(cls.index + cls[0].length - 1), method)) return true; }
    return false;
  };
  let m;
  while ((m = SQL_RE.exec(code))) {
    if (_insideStringLiteral(m.index)) continue;
    if (_onlyConstantParts(m.index)) continue;
    if (_localReceiver(m.index, /^\.(\w+)/.exec(m[0])[1])) continue;
    emit('sqli', lineOf(code, m.index), {
      vuln: 'SQL Injection — query built with template literal / concat (JS/TS)',
      severity: 'critical', cwe: 'CWE-89', family: 'sql-injection', confidence: 0.75,
      remediation: 'Use parameterized queries — pass `?`/`$1` placeholders and a values array (e.g. `conn.query("… WHERE name = ?", [name])`). Never interpolate or concatenate values into SQL.',
    });
  }

  // NestJS / axios HttpService SSRF: http(.|Service|Client).get(<non-literal>).
  const SSRF_RE = /\b(?:http|httpService|httpClient|axios)\s*\.\s*(?:get|post|put|patch|delete|request)\s*\(\s*[A-Za-z_$][\w$.]*\s*[),]/g;
  // A URL held in a name whose nearest declaration is a `const` bound to a string literal was chosen by the author, not by a
  // caller: the name is bound once, to a fixed address, and then handed to the client. "Not a literal at the call" is not "from a
  // request". The nearest declaration is the one that counts: a parameter or a later binding of the same name between it and
  // the call makes the name something else.
  const _literalUrlName = (callIdx, matched) => {
    const arg = /\(\s*([A-Za-z_$][\w$]*)\s*[),]$/.exec(matched);
    if (!arg) return false;                                         // a.b.c: a member, not resolved here
    const name = arg[1].replace(/[$]/g, '\\$');
    const upTo = code.slice(0, callIdx);
    let last = null; const decl = new RegExp(`\\b(const|let|var)\\s+${name}\\s*(?::[^=\\n]+)?=\\s*([^;\\n]*)`, 'g'); let d;
    while ((d = decl.exec(upTo))) last = d;
    if (!last || last[1] !== 'const' || !/^(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*$/.test(last[2].trim())) return false;
    const between = upTo.slice(last.index + last[0].length);
    return !new RegExp(`\\bfunction\\b[^(]*\\([^)]*\\b${name}\\b[^)]*\\)|\\(([^()]*\\b${name}\\b[^()]*)\\)\\s*(?::[^=]+)?=>|\\b${name}\\s*=>|\\b${name}\\s*=[^=]`).test(between);
  };
  while ((m = SSRF_RE.exec(code))) if (!_literalUrlName(m.index, m[0])) emit('ssrf', lineOf(code, m.index), {
    vuln: 'SSRF — HTTP client request to a non-literal URL (JS/TS)',
    severity: 'high', cwe: 'CWE-918', family: 'ssrf', confidence: 0.55,
    remediation: 'Validate the URL host against an allow-list and reject RFC1918 / link-local / metadata (169.254.169.254) addresses before requesting.',
  });

  // Koa path traversal: koa-send with a user-controlled path.
  const KOA_PATH_RE = /\bsend\s*\(\s*ctx\s*,\s*ctx\s*\.\s*(?:query|params|request)\b/g;
  while ((m = KOA_PATH_RE.exec(code))) emit('koa-path', lineOf(code, m.index), {
    vuln: 'Path Traversal — koa-send with user-controlled path',
    severity: 'high', cwe: 'CWE-22', family: 'path-traversal', confidence: 0.6,
    remediation: 'Resolve against an allow-listed root and reject paths that escape it; koa-send `root` alone does not stop `..` in all versions. Use `path.basename` or a canonicalize+containment check.',
  });

  // Koa reflected XSS: ctx.body assigned from ctx.query/params (unless escaped).
  const KOA_XSS_RE = /ctx\s*\.\s*body\s*=\s*([^;\n]*\bctx\s*\.\s*(?:query|params|request)\b[^;\n]*)/g;
  while ((m = KOA_XSS_RE.exec(code))) {
    if (XSS_ESCAPE.test(m[1])) continue;
    emit('koa-xss', lineOf(code, m.index), {
      vuln: 'Reflected XSS — ctx.body built from user input without encoding (Koa)',
      severity: 'high', cwe: 'CWE-79', family: 'xss', confidence: 0.65,
      remediation: 'HTML-encode user input before placing it in the response body (e.g. `escape-html`), or render via a template engine with auto-escaping.',
    });
  }

  // XXE: libxmljs parse with entity expansion / DTD loading enabled
  // (`noent: true`, `dtdload: true`, `replaceEntities: true`). These options
  // turn an external-entity reference in attacker XML into file read / SSRF.
  const XXE_RE = /\bparse(?:XmlString|Xml|FromString|XmlAsync)?\s*\([^)]*\b(?:noent|dtdload|dtdvalid|replaceEntities|external|expandEntities)\s*:\s*(?:true|1)\b/g;
  while ((m = XXE_RE.exec(code))) emit('xxe', lineOf(code, m.index), {
    vuln: 'XXE — XML parsed with entity expansion / DTD loading enabled (libxmljs)',
    severity: 'high', cwe: 'CWE-611', family: 'xxe', confidence: 0.7,
    remediation: 'Parse with entity expansion and DTD loading OFF — drop `noent`/`dtdload`/`replaceEntities` (they default to false). Untrusted XML with external entities enabled allows local file read and SSRF.',
  });

  // Prototype pollution: a deep-merge/extend of req/ctx user input, unless the
  // file filters __proto__/constructor/prototype keys.
  const PROTO_RE = /\b(?:deepMerge|deepExtend|mergeDeep|defaultsDeep|mergeWith|_\.merge|merge|extend|assignIn)\s*\([^)\n]*\b(?:req|request|ctx)\s*\.\s*(?:body|query|params)\b/g;
  const fileFiltersProto = PROTO_GUARD.test(code);
  while ((m = PROTO_RE.exec(code))) {
    if (fileFiltersProto) continue;
    emit('proto', lineOf(code, m.index), {
      vuln: 'Prototype Pollution — user input deep-merged without key filtering',
      severity: 'critical', cwe: 'CWE-1321', family: 'prototype-pollution', confidence: 0.6,
      remediation: 'Reject `__proto__`, `constructor`, and `prototype` keys before merging, or use a Map / Object.create(null) / structuredClone. Avoid merging request bodies into existing objects.',
    });
  }

  return findings;
}
