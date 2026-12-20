// Sensitive data logging detector.
//
// Flags PII-named variables sent to logging sinks without sanitization.
// Covers JS (console/winston/pino/bunyan), Python (logging/print),
// Go (log/fmt.Printf).

import { isListenCallbackParam } from './listen-bind-address.js';
import { isSeedDataScript } from './seed-data-script.js';
import { withheld } from './input-origin.js';

const PII_CONTEXT = /\b(email|ssn|password|phone|dob|date_of_birth|credit_card|card_number|social_security|passport|medical_record|ip_address|first_name|last_name|address|zip_code|bank_account)\b/i;

function _line(raw, idx) { return raw.slice(0, idx).split('\n').length; }

// What is logged is the VALUE at the end of a member chain, not every word on the way to it. `email.team` is the team
// an email template belongs to and `address.port` is a socket's port: the word `email` or `address` names the container.
// A word counts when it is the last segment of its chain (`user.email`, `email`), when what follows only transforms the
// same value (`email.trim()`), or when the following field is still that personal datum (`address.street`).
const VALUE_PRESERVING = /^(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase|toString|valueOf|strip|lower|upper|normalize|value|val|raw|text|String|decode|encode|format|slice|substring|substr|replace|padStart|padEnd|join|toJSON)$/;
const STILL_PERSONAL = {
  address: /^(?:street|street1|street2|line1|line2|line_1|line_2|city|state|province|region|zip|zip_?code|postal_?code|postcode|country|full|formatted|home|billing|shipping|residential)$/i,
  email: /^(?:address|addr|value|to|from|cc|bcc|recipient|recipients|sender|primary|personal|work)$/i,
  phone: /^(?:number|mobile|home|work|e164|national|value)$/i,
  passport: /^(?:number|no|id)$/i,
  bank_account: /^(?:number|iban|routing|sort_code)$/i,
};
/** @returns {{pii: string[], notPii: Array<{word:string, field:string}>}} */
function _piiValues(codeText) {
  const pii = [], notPii = [];
  for (const m of codeText.matchAll(new RegExp(PII_CONTEXT.source, 'gi'))) {
    const word = m[1].toLowerCase();
    const after = /^\s*(?:\?\.|\.|->|::)\s*([A-Za-z_$][\w$]*)|^\s*\[\s*['"]([\w$-]+)['"]\s*\]/.exec(codeText.slice(m.index + m[0].length, m.index + m[0].length + 60));
    const field = after ? (after[1] || after[2]) : null;
    if (!field || VALUE_PRESERVING.test(field) || PII_CONTEXT.test(field) || (STILL_PERSONAL[word] && STILL_PERSONAL[word].test(field))) pii.push(word);
    else notPii.push({ word, field });
  }
  return { pii, notPii };
}

// The detector is about a VARIABLE with a PII-ish name being logged, so a PII word
// that only appears as prose inside a string literal is not evidence of anything.
// Keep identifiers and the expressions inside template substitutions and f-string
// fields; drop the text of plain string literals and the literal parts of template
// strings.
function _codeOnly(text) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const fString = (c === '"' || c === "'") && /(?:^|[^\w])[rRbB]?[fF][rR]?$/.test(text.slice(Math.max(0, i - 3), i));
    if ((c === '"' || c === "'") && !fString) {
      const q = c; i++;
      while (i < text.length && text[i] !== q) { if (text[i] === '\\') i++; i++; }
      out += ' ';
    } else if (c === '`' || fString) {
      // template literal (JS) or f-string (Python): the literal text is prose, `${...}` / `{...}` is code
      const q = c; i++;
      while (i < text.length && text[i] !== q) {
        if (text[i] === '\\') { i += 2; continue; }
        if ((q === '`' && text[i] === '$' && text[i + 1] === '{') || (fString && text[i] === '{' && text[i + 1] !== '{')) {
          let d = 1; i += q === '`' ? 2 : 1; out += ' ';
          while (i < text.length && d > 0) { if (text[i] === '{') d++; else if (text[i] === '}') { d--; if (d === 0) break; } out += text[i]; i++; }
          i++;
          continue;
        }
        i++;
      }
      out += ' ';
    } else out += c;
  }
  return out;
}

const LANG_SINKS = {
  js: {
    ext: /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i,
    sinks: [
      /\bconsole\.(?:log|warn|error|info|debug|trace)\s*\(/g,
      /\blogger\.(?:log|info|warn|error|debug|trace|fatal)\s*\(/g,
      /\b(?:winston|pino|bunyan|log4js)(?:\.\w+)*\.(?:info|warn|error|debug|log)\s*\(/g,
    ],
  },
  py: {
    ext: /\.py$/i,
    sinks: [
      /\blogging\.(?:info|warning|error|debug|critical)\s*\(/g,
      /\blogger\.(?:info|warning|error|debug|critical)\s*\(/g,
      /\bprint\s*\(/g,
    ],
  },
  go: {
    ext: /\.go$/i,
    sinks: [
      /\blog\.(?:Printf|Println|Print|Fatalf|Fatal)\s*\(/g,
      /\bfmt\.(?:Printf|Println|Print|Fprintf)\s*\(/g,
    ],
  },
};

export function scanSensitiveDataLogging(fp, raw) {
  if (!fp || !raw || typeof raw !== 'string') return [];
  if (isSeedDataScript(fp, raw)) return [];   // a seed script prints its own sample accounts, not a user's data
  if (raw.length > 500_000) return [];

  const findings = [];
  let lang = null;
  for (const v of Object.values(LANG_SINKS)) {
    if (v.ext.test(fp)) { lang = v; break; }
  }
  if (!lang) return [];

  for (const sinkRe of lang.sinks) {
    sinkRe.lastIndex = 0;
    for (const m of raw.matchAll(sinkRe)) {
      const lineNum = _line(raw, m.index);
      const lineEnd = raw.indexOf('\n', m.index);
      const lineText = raw.slice(m.index, lineEnd > 0 ? lineEnd : m.index + 200);
      const values = _piiValues(_codeOnly(lineText));
      const piiWords = values.pii;
      const bindAddr = piiWords.includes('address') && isListenCallbackParam(raw, m.index, 'address');
      if (!piiWords.some((w) => !(w === 'address' && bindAddr))) {
        // a personal-data word names only the container of what is logged: recorded with the field that decided it, not reported
        if (values.notPii.length && !piiWords.length) findings.push(withheld({ id: `sensitive-log:${fp}:${lineNum}`, file: fp, line: lineNum, vuln: 'Sensitive Data Logged — PII-named variable sent to logger without sanitization', cwe: 'CWE-532', family: 'sensitive-data-logging', parser: 'PII-LOG', snippet: lineText.trim().slice(0, 100) },
          { kind: 'log-field-meaning', detail: values.notPii.map((v) => `${v.word}.${v.field} is the ${v.field} of ${v.word === 'address' ? 'an address object' : 'the ' + v.word + ' object'}, not the ${v.word}`).join('; ').slice(0, 200) }));
        continue;
      }
      // Skip if the line contains redaction/masking
      if (/\b(?:redact|mask|sanitize|censor|scrub|\*{3,}|\.{3}|slice\s*\(\s*0\s*,\s*\d\s*\))\b/i.test(lineText)) continue;
      findings.push({
        id: `sensitive-log:${fp}:${lineNum}`,
        file: fp, line: lineNum,
        vuln: 'Sensitive Data Logged — PII-named variable sent to logger without sanitization',
        severity: 'medium',
        family: 'sensitive-data-logging',
        cwe: 'CWE-532',
        parser: 'PII-LOG',
        confidence: 0.70,
        description: 'A variable with a PII-related name (email, password, ssn, etc.) is logged without redaction. Log aggregators, crash reporters, and stdout can expose this data.',
        remediation: 'Redact sensitive fields before logging: logger.info("Login", { email: email.slice(0, 3) + "***" }). Never log passwords, SSNs, or credit card numbers.',
        snippet: lineText.trim().slice(0, 100),
      });
    }
  }
  return findings;
}
