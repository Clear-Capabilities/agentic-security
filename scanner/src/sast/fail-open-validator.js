// A credential check that passes when its secret is missing (CWE-287).
//
// A function whose name says it decides validity (a signature, a token, a webhook) answers `true` on the path where the secret, key
// or token it should compare against is absent. A deployment that never set the secret then accepts every request. The repair is the
// same everywhere: answer `false` (or throw) when the secret is missing.
//
// Reported only when all three hold, so an ordinary early return is left alone:
//   - the enclosing function is named as a validity decision (`isXValid`, `verifyX`, `validateXSignature`, `checkXToken`);
//   - the early exit tests the ABSENCE of one plain name or member path (`!secret`, `!this.config.encryptKey`);
//   - that name ends in secret, key, token, signature or password, and is not itself a switch (`requireToken`, `skipSignature`).
import { blankComments } from './_comment-strip.js';

const JS = /\.(?:[cm]?js|jsx|ts|tsx)$/i;
const DECIDER = /^(?:is\w*(?:Valid|Authentic|Authenticated|Authorized|Authorised|Verified|Trusted)|verify\w*|validate\w*(?:Signature|Token|Webhook|Auth|Secret|Hmac|Credential)\w*|check\w*(?:Signature|Token|Auth|Secret|Hmac|Credential)\w*)$/;
const SECRET_END = /(?:secret|key|token|signature|password|passphrase)$/i;
const SWITCH_START = /^(?:require|enable|enabled|disable|disabled|should|use|skip|has|is|check|verify|validate|allow|with|no|need)/i;
const EARLY_TRUE = /\bif\s*\(\s*!([^()\n]{1,160})\)\s*\{?\s*return\s+true\b/g;
const NAME = /^[A-Za-z_$][\w$]*$/;
const MODIFIERS = new Set(['public', 'private', 'protected', 'static', 'async', 'export', 'default', 'override', 'readonly']);
const NOT_A_FN = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'else', 'do', 'with', 'constructor']);
const FN_DECL = /\bfunction\b\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/g;
const VAR_DECL = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*[:=]/g;

// A plain name or member path (`secret`, `this.config.encryptKey`, `opts?.token`), checked one segment at a time.
function namePath(text) {
  const parts = text.replace(/\?\./g, '.').split('.').map((p) => p.trim());
  return parts.every((p) => NAME.test(p)) ? parts : null;
}

// Every function head in the file with the index where its body opens: declarations, functions bound to a name, and methods.
function functionHeads(code) {
  const heads = [];
  const afterParams = (open) => {
    let depth = 0; let i = open;
    for (; i < code.length; i++) { const c = code[i]; if (c === '(') depth++; else if (c === ')') { depth--; if (depth === 0) break; } }
    return code.indexOf('{', i);
  };
  for (const m of code.matchAll(FN_DECL)) heads.push({ name: m[1], at: m.index, open: afterParams(m.index + m[0].length - 1) });
  for (const m of code.matchAll(VAR_DECL)) {
    const end = m.index + m[0].length;
    const eol = code.indexOf('\n', end);
    const rest = code.slice(end, eol < 0 ? code.length : eol);
    const arrow = rest.indexOf('=>'); const fn = rest.search(/\bfunction\b/);
    if (fn >= 0 && (arrow < 0 || fn < arrow)) { const p = code.indexOf('(', end + fn); if (p >= 0) heads.push({ name: m[1], at: m.index, open: afterParams(p) }); }
    else if (arrow >= 0) { const tail = rest.slice(arrow + 2).trim(); if (tail.startsWith('{')) heads.push({ name: m[1], at: m.index, open: code.indexOf('{', end + arrow) }); }
  }
  let at = 0;
  for (const line of code.split('\n')) {
    const words = line.trim().split(/\s+/);
    while (words.length && MODIFIERS.has(words[0])) words.shift();
    const head = words.join(' ');
    const paren = head.indexOf('(');
    const name = paren > 0 ? head.slice(0, paren).trim() : '';
    if (NAME.test(name) && !NOT_A_FN.has(name) && head.trimEnd().endsWith('{')) heads.push({ name, at, open: at + line.lastIndexOf('{') });
    at += line.length + 1;
  }
  return heads.filter((h) => h.open >= 0).sort((a, b) => a.at - b.at);
}

const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;

// The name of the innermost function whose body holds `idx`: the last function head before it whose braces are still open there.
function enclosingFunctionName(code, heads, idx) {
  for (let k = heads.length - 1; k >= 0; k--) {
    const h = heads[k];
    if (h.at >= idx) continue;
    const open = h.open;
    if (open >= idx) continue;
    let depth = 0;
    for (let i = open; i < idx; i++) { const c = code[i]; if (c === '{') depth++; else if (c === '}') depth--; if (depth === 0) break; }
    if (depth > 0) return h.name;
  }
  return null;
}

export function scanFailOpenValidator(fp, raw) {
  if (!JS.test(fp) || !raw || raw.length > 500_000 || !/return\s+true/.test(raw)) return [];
  const code = blankComments(raw);
  const heads = functionHeads(code);
  if (!heads.some((h) => DECIDER.test(h.name))) return [];
  const out = [];
  for (const m of code.matchAll(EARLY_TRUE)) {
    const parts = namePath(m[1]);
    if (!parts) continue;
    const last = parts[parts.length - 1];
    if (!SECRET_END.test(last) || SWITCH_START.test(last)) continue;
    const fn = enclosingFunctionName(code, heads, m.index);
    if (!fn || !DECIDER.test(fn)) continue;
    const line = lineOf(raw, m.index);
    out.push({
      id: `fail-open-validator:${fp}:${line}`, file: fp, line,
      vuln: 'Credential check passes when its secret is missing',
      severity: 'high', cwe: 'CWE-287', family: 'auth-bypass', parser: 'FAIL-OPEN-VALIDATOR', confidence: 0.8,
      snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
      description: `\`${fn}\` answers true when \`${parts.join('.')}\` is not set, so an installation that never configured it accepts every request as valid.`,
      remediation: 'Answer false (or throw) when the secret, key or token to compare against is missing, and refuse to start the feature without it.',
    });
  }
  return out;
}
