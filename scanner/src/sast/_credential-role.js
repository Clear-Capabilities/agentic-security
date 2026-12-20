// What ROLE does a credential candidate play in the source?
//
// Every secret rule used to answer this for itself, with a different mix of
// regexes, and each one got a different part wrong: a quoted qualified name
// scored as high entropy, a header label assigned to a variable called
// `apiKey` read as a hardcoded key, a log message joined from two literals
// matched a provider prefix in the middle of a word. This module is the one
// answer the entropy rule, the name-based "Hardcoded Secret" rule, the
// split-literal rules and the Nix secret rule all ask.
//
// Roles:
//   secret-material     the literal IS key material (provider format, or key-shaped entropy, or a weak
//                       literal assigned to a credential name)
//   runtime-reference   the literal names a value supplied at run time (`${{ ... }}`, `$VAR`, `$(...)`, `#{...}`)
//   name-or-label       a header or field name, a qualified identifier, a sentence
//   public-value        public by construction or by the author's annotation (typed resource id, digest,
//                       a line annotated `<word>:allow`, a comment saying the value is public)
//   path                a file, object-store or API path
//   synthetic           key-shaped, but declared as example, fixture, fake, dev or test data. Still a
//                       finding, scoped to where it lives, with the evidence of isolation stated.
//
// Two rules the callers rely on:
//   * Entropy alone never justifies a rotation recommendation: `rotate` is true only for a provider format.
//   * A path name alone never dismisses a candidate: a file path can only move a candidate to `synthetic`,
//     which callers report at info with `isolation` quoted.
//
// Deterministic, no I/O. The value is never returned or logged, only its classification.

import { shannonEntropy } from './_secret-entropy.js';

export const CREDENTIAL_ROLES = Object.freeze(['secret-material', 'runtime-reference', 'name-or-label', 'public-value', 'path', 'synthetic']);

// Anchored provider formats. Each needs its body, so a word that merely starts with the same letters
// (`sk_ip`, `npm_config`) is not one, and none can match in the middle of another word.
const PROVIDER_FORMATS = [
  /^(?:AKIA|ASIA)[A-Z0-9]{12,}/,
  /^gh[pousr]_[A-Za-z0-9]{20,}/,
  /^github_pat_[A-Za-z0-9_]{20,}/,
  /^[srp]k_(?:live|test)_[A-Za-z0-9]{10,}/,
  /^sk-[A-Za-z0-9_-]{16,}/,
  /^sk_[A-Za-z0-9]{16,}/,
  /^xox[abprs]-[A-Za-z0-9-]{10,}/,
  /^AIza[A-Za-z0-9_-]{20,}/,
  /^ya29\.[A-Za-z0-9_-]{10,}/,
  /^glpat-[A-Za-z0-9_-]{10,}/,
  /^shp(?:at|ss|ca|pa)_[A-Za-z0-9]{10,}/,
  /^npm_[A-Za-z0-9]{20,}/,
  /^dop_v1_[A-Za-z0-9]{20,}/,
  /^SG\.[A-Za-z0-9_-]{10,}/,
  /^whsec_[A-Za-z0-9]{10,}/,
  /^hf_[A-Za-z0-9]{20,}/,
  /^gsk_[A-Za-z0-9]{20,}/,
  /^EAA[A-Za-z0-9]{20,}/,
  /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/,
  /^-----BEGIN [A-Z ]*PRIVATE KEY/,
];
/** Does the value START with a known provider credential format? */
export function hasProviderFormat(v) {
  return typeof v === 'string' && PROVIDER_FORMATS.some((re) => re.test(v));
}
/** The first whitespace-delimited token that has a provider format (`Bearer ghp_...`), or null. */
export function providerToken(v) {
  if (typeof v !== 'string') return null;
  if (/^-----BEGIN [A-Z ]*PRIVATE KEY/.test(v.trim())) return v.trim();
  for (const t of v.split(/[\s"'=:,;]+/)) if (t && hasProviderFormat(t)) return t;
  return null;
}

// Prefixes that mark a `prefix_body` token as a credential, so the typed-resource-id recogniser leaves it alone.
const SECRET_ID_PREFIXES = new Set(['sk', 'pk', 'rk', 'ghp', 'gho', 'ghu', 'ghs', 'ghr', 'npm', 'shpat', 'shpss', 'shpca', 'shppa', 'dop', 'pat',
  'key', 'apikey', 'api', 'secret', 'sec', 'token', 'tok', 'auth', 'pwd', 'pass', 'password', 'passwd', 'whsec', 'live', 'test', 'prod', 'priv',
  'private', 'bearer', 'jwt', 'sig', 'hmac', 'salt', 'cred', 'creds', 'access', 'refresh', 'session', 'sess', 'oauth', 'client', 'hf', 'gsk', 're', 'fw']);

const FILE_EXT_RE = /\.(?:json|ya?ml|toml|ini|conf|cfg|txt|md|csv|tsv|xml|html?|css|js|jsx|ts|tsx|mjs|cjs|py|rb|go|rs|java|kt|hs|nix|sh|sql|lock|log|png|jpe?g|gif|svg|webp|ico|pdf|zip|gz|tgz|tar|parquet|avro|proto|tf|tpl|tmpl|erb|env|pem|crt|cer|pub|sock|pid|db|sqlite|wasm|map)$/i;

// Words: an identifier run split where its case changes. A random base64 or base62 string splits into
// many one and two letter pieces; a name or a path does not. Only used on values that ALREADY have the
// structure of a name or path (dots, slashes), never as a general test of randomness: an all-lowercase
// random string is one long "word" by this measure.
function wordTokens(v) { return v.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+/g) || []; }
function isWordy(v) {
  const t = wordTokens(v);
  if (!t.length || !t.some((x) => /[A-Za-z]/.test(x))) return false;
  const singles = t.filter((x) => x.length === 1).length;
  return t.join('').length / t.length >= 3.5 && singles / t.length <= 0.25;
}
// Shapes made of delimited parts are tested part by part: one bounded test per part, nothing for a regex engine to backtrack over.
const partsOf = (s, sep, re, min = 1) => { const p = s.split(sep); return p.length >= min && p.every((x) => re.test(x)); };
function isWordSegment(s) { return (/^[a-z]{2}/.test(s) && partsOf(s, /[-_.]/, /^[a-z0-9]+$/)) || (/^[A-Za-z][A-Za-z0-9_.-]*$/.test(s) && isWordy(s)); }

/** Two or more `/`-separated segments, most of them words; or a file name with a known extension. */
export function isPathLike(v) {
  if (typeof v !== 'string' || /\s/.test(v)) return false;
  if (FILE_EXT_RE.test(v) && !/[+=]/.test(v)) return true;
  if (!v.includes('/')) return false;
  const segs = v.replace(/^(?:~|\.{1,2})?\//, '').replace(/\/$/, '').split('/');
  if (segs.length < 2 || segs.some((s) => !s)) return false;
  const words = segs.filter(isWordSegment).length;
  return words >= 2 && words * 2 >= segs.length;
}
/** `Module.Sub.name`, `.Workflows.Cards.step`, `pkg.module.attr`: segments that each start with a letter. */
export function isDottedIdentifier(v) {
  return typeof v === 'string' && /^\.?[A-Za-z][A-Za-z0-9_']*(?:\.[A-Za-z][A-Za-z0-9_']*)+$/.test(v) && isWordy(v);
}
/** `loan_4kQ9...`: a short lowercase type prefix, an underscore and a base-62 body. */
export function isTypedResourceId(v) {
  const m = typeof v === 'string' ? /^([a-z]{2,10})_[A-Za-z0-9]{8,}$/.exec(v) : null;
  return !!m && !SECRET_ID_PREFIXES.has(m[1]);
}

const REFERENCE_RE = /\$\{\{|\$\{|\$\(|#\{|\{\{[^}]*\}\}|<%=|^\$[A-Za-z_]\w*$|^%[A-Za-z_]\w*%$|^ext:[\w.-]+$|^(?:process\.env|os\.environ|ENV)\b/;
// Vocabulary of header and field NAMES. A value made only of these words names a credential, it is not one.
const LABEL_VOCAB = new Set(['x', 'www', 'http', 'auth', 'authn', 'authz', 'authorization', 'authenticate', 'authentication', 'api', 'key', 'keys',
  'token', 'tokens', 'secret', 'secrets', 'password', 'passwd', 'pwd', 'pass', 'header', 'headers', 'name', 'id', 'bearer', 'basic', 'digest',
  'access', 'refresh', 'client', 'user', 'username', 'session', 'csrf', 'xsrf', 'cookie', 'signature', 'sig', 'type', 'field', 'param', 'value',
  'credential', 'credentials', 'proxy', 'app', 'application', 'service', 'private', 'public', 'env', 'var', 'file', 'path', 'ref', 'arn', 'hmac',
  'jwt', 'oauth', 'oidc', 'sso', 'webhook', 'signing', 'encryption', 'master', 'admin', 'request', 'response', 'input', 'output', 'config']);
const PASSWORD_NAME_RE = /pass(?:word|wd|phrase)?|pwd/i;
const isHeaderLabel = (v) => partsOf(v, '-', /^[A-Z][A-Za-z]{0,20}$/, 2) || (/^x-/i.test(v) && partsOf(v, '-', /^[A-Za-z]+$/, 3));
function labelReason(v, name) {
  if (isDottedIdentifier(v)) return 'dotted-identifier';
  if (isHeaderLabel(v)) return 'header-label';
  // A human-chosen password IS a word or a phrase, so the shape tests below do not apply to one.
  if (PASSWORD_NAME_RE.test(name || '')) return null;
  const words = v.split(/[^A-Za-z0-9]+/).filter(Boolean).flatMap(wordTokens).map((w) => w.toLowerCase());
  if (words.length && words.every((w) => LABEL_VOCAB.has(w))) return 'field-name';
  if (/^[A-Za-z]+$/.test(v)) { const t = wordTokens(v); if (t.length >= 2 && t.every((w) => w.length >= 3)) return 'identifier-word'; }
  if (partsOf(v, '_', /^[a-z]{3,}$/, 2)) return 'identifier-word';
  const sp = v.trim().split(/\s+/);
  if (sp.length >= 3 && sp.filter((w) => /^[A-Za-z][A-Za-z'’.,:;!?-]*$/.test(w)).length >= sp.length - 1) return 'sentence';
  return null;
}

const PUBLIC_SHAPES = [
  [/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i, 'uuid'],
  [/^sha(?:1|256|384|512)-[A-Za-z0-9+/=]+$/, 'integrity-hash'],
  [/^0x[0-9a-f]{40,128}$/i, 'hex-public-key'],
  [/^(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-[\w-]+) /, 'public-key'],
  [/^-----BEGIN (?:[A-Z ]*PUBLIC KEY|CERTIFICATE)/, 'public-key'],
  [/<<\w+::[^>]*>>/, 'public-marker'],
];

// An allow annotation, recognised generically: a comment token `<word>:allow`, or a comment that says
// the value is public or not a secret. No tool is named; any scanner's or reviewer's marker counts.
const COMMENT_RE = /(?:\/\/+|#+|--+|\/\*+|;+|%+|<!--)\s*(.*)$/;
const ALLOW_TOKEN_RE = /\b[A-Za-z][\w-]*:allow\b/;
const PUBLIC_COMMENT_RE = /\b(?:not\s+(?:a\s+)?(?:real\s+)?secrets?|non-?secret|not\s+sensitive|is\s+public|public\s+(?:key|value|id|identifier|token|credential)|publishable|safe\s+to\s+(?:commit|publish|share))\b/i;
/** The annotation text on this line that declares the value allowed or public, or null. */
export function allowAnnotation(line, value) {
  if (typeof line !== 'string') return null;
  const rest = value && line.includes(value) ? line.slice(line.lastIndexOf(value) + value.length) : line;
  const m = COMMENT_RE.exec(rest);
  if (!m) return null;
  const text = m[1].replace(/\*\/\s*$|-->\s*$/, '').trim();
  const tok = ALLOW_TOKEN_RE.exec(text);
  if (tok) return tok[0];
  return PUBLIC_COMMENT_RE.test(text) ? text.slice(0, 120) : null;
}

function nameWords(name) {
  return String(name || '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}
const PUBLIC_NAME_WORDS = new Set(['public', 'pub', 'publishable']);
const SYNTHETIC_NAME_WORDS = new Set(['example', 'examples', 'fixture', 'fixtures', 'fake', 'dev', 'development', 'local', 'localdev', 'test', 'tests',
  'testing', 'sample', 'dummy', 'mock', 'bench', 'benchmark', 'seed', 'demo', 'placeholder']);
const SYNTHETIC_PATH_RE = /(?:^|\/)(tests?|__tests__|spec|specs|fixtures?|__fixtures__|bench(?:marks?)?|examples?|samples?|seeds?|mocks?|__mocks__|testdata|fake[\w-]*|local[-_]?dev|dev)(?:\/|$)|(\.(?:test|spec|fixture|mock|example|sample|bench)\.[^./]+)$/i;
const SYNTHETIC_VALUE_RE = /example|sample|dummy|placeholder|fake|changeme|not[-_]?a[-_]?(?:real[-_]?)?secret|insecure|xxxx/i;

/** Evidence that a candidate is deliberately synthetic, as text a report can quote, or null. */
export function isolationEvidence({ name, file, value } = {}) {
  const w = nameWords(name).find((x) => SYNTHETIC_NAME_WORDS.has(x));
  if (w) return `the name it is assigned to contains "${w}"`;
  const p = SYNTHETIC_PATH_RE.exec(String(file || '').replace(/\\/g, '/'));
  if (p) return p[1] ? `the file path has the directory "${p[1]}/"` : `the file name ends in "${p[2]}"`;
  if (typeof value === 'string' && SYNTHETIC_VALUE_RE.test(value)) return 'the value itself is marked as a placeholder';
  return null;
}

/** Key-shaped: long, no whitespace, mixed character classes, high per-character entropy. */
export function isKeyShaped(v) {
  if (typeof v !== 'string' || v.length < 16 || /\s/.test(v)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(v)).length;
  return classes >= 2 && shannonEntropy(v) >= 3.5;
}

/**
 * Classify one candidate.
 *
 * @param {string} value  the literal (for a split literal, the joined value)
 * @param {{name?: string, line?: string, file?: string}} [ctx]  the name it is assigned to, its source line, its file
 * @returns {{role: string, reason: string, strength: 'provider-format'|'key-shaped'|'weak'|'none', rotate: boolean,
 *            isolation: string|null, annotation: string|null}}
 */
export function classifyCredentialRole(value, ctx = {}) {
  const out = (role, reason, extra = {}) => ({ role, reason, strength: 'none', rotate: false, isolation: null, annotation: null, ...extra });
  if (typeof value !== 'string' || !value.trim()) return out('name-or-label', 'empty');
  const v = value.trim();
  const { name = '', line = '', file = '' } = ctx;

  if (REFERENCE_RE.test(v)) return out('runtime-reference', 'template-or-variable-reference');

  const provider = hasProviderFormat(v) ? v : (/\s/.test(v) ? providerToken(v) : null);
  const strength = provider ? 'provider-format' : (isKeyShaped(v) ? 'key-shaped' : 'weak');

  if (!provider) {
    for (const [re, reason] of PUBLIC_SHAPES) if (re.test(v)) return out('public-value', reason);
    if (isPathLike(v)) return out('path', 'path-like');
    const label = labelReason(v, name);
    if (label) return out('name-or-label', label);
    if (isTypedResourceId(v) && !/secret|passw|private[_-]?key|api[_-]?key|access[_-]?key|auth[_-]?token/i.test(name)) return out('public-value', 'typed-resource-id');
  }

  const annotation = allowAnnotation(line, v);
  if (annotation) return out('public-value', 'annotated-public', { strength, annotation });
  if (nameWords(name).some((w) => PUBLIC_NAME_WORDS.has(w))) return out('public-value', 'public-name', { strength });

  // A placeholder word inside the value is weaker evidence than a provider format: it only counts when there is no such format.
  const isolation = isolationEvidence({ name, file, value: provider ? undefined : v });
  if (isolation) return out('synthetic', 'declared-synthetic', { strength, isolation });

  // Rotation is advice to revoke a live credential. Only a provider format is evidence of one.
  return out('secret-material', strength, { strength, rotate: strength === 'provider-format' });
}

/** The name a literal on this line is assigned or bound to (`name = "v"`, `name: "v"`, `name <- "v"`), or ''. */
export function assignedName(line, value) {
  if (typeof line !== 'string') return '';
  const at = value ? line.indexOf(value) : -1;
  const before = at >= 0 ? line.slice(0, at) : line;
  const m = /([A-Za-z_$][\w$-]*)["']?\s*(?::=|=>|<-|[:=])[^:=]*$/.exec(before);
  return m ? m[1] : '';
}

/**
 * A source line made safe to record: the matched value masked, and with it every other quoted literal on the line that is
 * key-shaped or has a provider format (the second half of a split literal, a neighbouring key in the same object).
 */
export function redactLine(line, value) {
  let out = String(line ?? '');
  if (value) out = out.split(value).join(maskSecret(value));
  return out.replace(/(['"`])([^'"`\n]{12,})\1/g, (all, q, body) => (isKeyShaped(body) || hasProviderFormat(body) ? q + maskSecret(body) + q : all));
}

/** Mask a secret for a report: never more than a third of it, never anything of a short one. */
export function maskSecret(v) {
  const s = String(v ?? '');
  return s.length >= 12 ? `${s.slice(0, 4)}…${s.slice(-4)}` : '••••';
}
