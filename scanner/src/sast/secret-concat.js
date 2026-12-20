// Split-concatenation secret detector (language-agnostic) — PRD Tier 1.
//
// A hardcoded credential is frequently SPLIT across concatenated string
// literals specifically to slip past secret regexes that anchor on a
// contiguous token:  `AWS_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'`,
// `GITHUB_TOKEN = 'ghp' + '_…'`, `STRIPE_KEY = 'sk' + '_live_…' + '…'`.
//
// We join the literals back together and match the *reassembled* value against
// known provider prefixes (high precision — these markers don't occur by
// accident) or, for a credential-named LHS, a long joined literal. The flow
// engine and the contiguous-token secrets scanner both miss the split shape;
// csharp-structural.js handles it for C# only. This covers JS/TS/Py/Rb/Go/
// Java/PHP via the `+` (and PHP `.`) concat operators.

import { blankComments } from './_comment-strip.js';
import { classifyCredentialRole, providerToken, isKeyShaped, maskSecret, redactLine } from './_credential-role.js';

// Provider markers are judged by the shared classifier (`_credential-role.js`), anchored at the START of the joined value or of one
// of its whitespace-delimited tokens. The earlier unanchored list matched `sk_` in the middle of `helpdesk_object_id`, so a log
// message joined from two literals was reported as a split key.
// Credential-signalling LHS identifier.
const SECRET_NAME = /(?:api[_-]?key|secret|token|passwd|password|pwd|credential|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?token)/i;

// LHS ident, then `=`/`:=`/`:`, then a concat of >=2 string literals joined by
// `+` (most langs) or `.` (PHP). Single or double quoted.
const ASSIGN_CONCAT = /([A-Za-z_$][\w$]*)\s*(?::?=|:)\s*((?:(?:'[^'\n]*'|"[^"\n]*")\s*[+.]\s*)+(?:'[^'\n]*'|"[^"\n]*"))/g;

const lineOf = (raw, idx) => raw.substring(0, idx).split('\n').length;
function joinLiterals(expr) {
  const parts = expr.match(/'[^'\n]*'|"[^"\n]*"/g) || [];
  return parts.map((p) => p.slice(1, -1)).join('');
}

export function scanSecretConcat(fp, raw) {
  if (!/\.(?:js|jsx|ts|tsx|mjs|cjs|py|rb|go|java|kt|php|phtml|cs|scala|groovy)$/i.test(fp)) return [];
  if (!raw || raw.length > 500_000) return [];
  const code = blankComments(raw);
  const findings = [];
  const seen = new Set();

  const re = new RegExp(ASSIGN_CONCAT.source, ASSIGN_CONCAT.flags);
  let m;
  while ((m = re.exec(code))) {
    const ident = m[1];
    const value = joinLiterals(m[2]);
    const line = lineOf(code, m.index);
    const rawLine = raw.split('\n')[line - 1] || '';
    const role = classifyCredentialRole(value, { name: ident, line: rawLine, file: fp });
    if (role.role !== 'secret-material' && role.role !== 'synthetic') continue;
    // A joined value is a split secret when one token of it has a provider format, or when it is one key-shaped token (no spaces)
    // assigned to a credential name. Prose with spaces is a message, whatever letters it contains.
    const byPrefix = !!providerToken(value);
    const byName = SECRET_NAME.test(ident) && value.length >= 24 && isKeyShaped(value);
    if (!byPrefix && !byName) continue;
    const id = `secret-concat:${fp}:${line}`;
    if (seen.has(id)) continue;
    seen.add(id);
    // Stage 4 correctness audit (coverage breadth, secrets): same
    // unredacted-snippet leak found in engine.js's scanEntropySecrets/
    // scanCredentials — `snippet` carried the raw source line, including
    // the full reassembled secret's literal pieces, straight through to
    // every report format this scanner emits. This detector never
    // computed a masked value at all (the other two secret detectors do).
    // Mask the exact matched concat-expression text (m[2], the same
    // substring this detector reassembled `value` from) within the
    // snippet before reporting it.
    const masked = maskSecret(value);
    const rawSnippet = rawLine.trim();
    const synthetic = role.role === 'synthetic' && !/value itself/.test(role.isolation || '');
    findings.push({
      id, file: fp, line,
      vuln: 'Hardcoded credential — secret split across concatenated literals to evade detection',
      severity: synthetic ? 'info' : 'high', cwe: 'CWE-798', family: 'hardcoded-secret', parser: 'SECRET-CONCAT', confidence: 0.78,
      snippet: redactLine(rawSnippet.split(m[2]).join(masked)).slice(0, 200), masked,
      credentialRole: role.role, ...(synthetic ? { roleEvidence: `isolated: ${role.isolation}` } : {}),
      remediation: 'Load the secret from the environment or a secrets manager (process.env / os.environ / Vault / AWS Secrets Manager). Splitting the literal across a concatenation does not protect it.'
        + (byPrefix && !synthetic ? ' The value has a provider key format: rotate it, it must be considered compromised.' : ' Confirm whether the value is a live credential before rotating anything.'),
    });
  }
  return findings;
}
