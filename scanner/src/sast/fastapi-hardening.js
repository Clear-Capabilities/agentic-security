// FastAPI framework hardening.
//
// Coverage:
//   1. app.run(host="0.0.0.0", debug=True) or uvicorn run with debug=True
//   2. CORSMiddleware(allow_origins=["*"]) with allow_credentials=True
//   3. @app.<verb>("...") without Depends(security_dep) on mutating endpoints
//   4. JWT decode without signature verification (jwt.decode(token, options={"verify_signature": False}))
//   5. Pydantic Settings with literal API key default
//   6. HTTPBearer used without auto_error checks
//   7. app.add_middleware(TrustedHostMiddleware, allowed_hosts=["*"])

import { routeAuthEvidence, hasAuthInParams } from './_auth-signals.js';
import { isPublicByPurpose } from './py-route-decorators.js';

const _PY_RE = /\.py$/i;

function _line(raw, idx) {
  return raw.slice(0, idx).split('\n').length;
}

function _isFastApi(raw) {
  return /\bfrom\s+fastapi\b/.test(raw) || /\bimport\s+fastapi\b/.test(raw);
}

export function scanFastapiHardening(file, raw) {
  if (!file || !raw || typeof raw !== 'string') return [];
  if (!_PY_RE.test(file)) return [];
  if (!_isFastApi(raw)) return [];
  if (raw.length > 200_000) return [];

  const findings = [];

  // 1. debug=True on app run
  for (const m of raw.matchAll(/\b(?:app\.run|uvicorn\.run)\s*\([^)]*\bdebug\s*=\s*True\b/g)) {
    findings.push({
      id: `fastapi:debug-true:${file}:${_line(raw, m.index)}`,
      file, line: _line(raw, m.index),
      vuln: 'FastAPI / uvicorn run with debug=True',
      severity: 'high',
      family: 'fastapi-debug-enabled',
      cwe: 'CWE-489',
      confidence: 0.95,
      description: 'debug=True enables hot-reload and detailed tracebacks on errors. In a deployed environment this leaks stack traces with line-level file paths and the request body.',
      remediation: 'Remove debug=True from production entry points. Use `uvicorn app:app --reload` only on local dev.',
    });
  }

  // 2. Wildcard CORS with credentials — matches both direct instantiation
  // `CORSMiddleware(...)` and `add_middleware(CORSMiddleware, ...)` shapes.
  for (const m of raw.matchAll(/CORSMiddleware[^)]*\)/g)) {
    const block = m[0];
    const hasWildcard = /allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/.test(block);
    const hasCreds = /allow_credentials\s*=\s*True\b/.test(block);
    if (hasWildcard && hasCreds) {
      findings.push({
        id: `fastapi:cors-wildcard-credentials:${file}:${_line(raw, m.index)}`,
        file, line: _line(raw, m.index),
        vuln: 'FastAPI CORS allow_origins=["*"] combined with allow_credentials=True',
        severity: 'critical',
        family: 'fastapi-cors-wildcard',
        cwe: 'CWE-942',
        confidence: 0.95,
        description: 'Browsers block this combination — but FastAPI still emits Access-Control-Allow-Origin: * which most reverse-proxies and SDKs interpret as "any origin can read credentialed responses." Some browsers no longer enforce; libraries and middleboxes do not.',
        remediation: 'Use an explicit allow-list: allow_origins=["https://app.example.com"]. Never combine wildcard with credentials.',
      });
    } else if (hasWildcard) {
      findings.push({
        id: `fastapi:cors-wildcard:${file}:${_line(raw, m.index)}`,
        file, line: _line(raw, m.index),
        vuln: 'FastAPI CORS allow_origins=["*"]',
        severity: 'medium',
        family: 'fastapi-cors-wildcard',
        cwe: 'CWE-942',
        confidence: 0.85,
        description: 'Wildcard CORS broadens the API\'s exposure to scraping and CSRF-like abuse.',
        remediation: 'Use an explicit allow-list: allow_origins=["https://app.example.com"].',
      });
    }
  }

  // 3. Mutating endpoint without Depends() injecting security
  //
  // PRD T1.2 — this rule previously keyed on a CLOSED list of blessed
  // dependency names (get_current_user|require_auth|verify_jwt|require_admin|
  // oauth2_scheme) and never looked at the handler BODY at all. Measured
  // consequence (independent-population entry GHSA-3cg5-48j3-v4gv): it
  // asserted that a handler declaring `user=Depends(get_verified_user)` and
  // calling `await check_folders_permission(request, user, db=db)` had no auth
  // dependency. Both halves now go through the shared resolver in
  // _auth-signals.js, which recognises the SHAPE rather than an enumeration.
  // The parameter list is captured by BALANCED paren matching, not `[^)]*`.
  //
  // T2.1 audit finding, against this rule's own earlier fix: FastAPI
  // signatures routinely contain nested parens as parameter DEFAULTS —
  // `delete_file: bool = Query(True)` — and `[^)]*` stops at the first `)`,
  // truncating the capture BEFORE the auth dependency that usually follows.
  // Measured: all 8 surviving missing-auth findings across the cached
  // independent population were on handlers that visibly declare
  // `user=Depends(get_verified_user)`, which the truncated capture never saw.
  const mutatingRouteRe = /@\s*(?:app|router)\.(?:post|put|patch|delete)\s*\([^\n]{0,300}\n?[^\n]{0,300}?\)\s*(?:async\s+)?def\s+(\w+)\s*\(/g;
  for (const m of raw.matchAll(mutatingRouteRe)) {
    // Walk from the '(' that opened the signature to its true partner.
    const sigOpen = m.index + m[0].length - 1;
    let depth = 0, sigClose = -1;
    for (let i = sigOpen; i < raw.length && i < sigOpen + 4000; i++) {
      const ch = raw[i];
      if (ch === '(') depth++;
      else if (ch === ')') { depth--; if (depth === 0) { sigClose = i; break; } }
    }
    if (sigClose === -1) continue;
    const params = raw.slice(sigOpen + 1, sigClose);
    // The handler body: from the end of the signature to the next top-level
    // decorator/def, so an authorization call inside THIS handler counts and
    // one in the next handler does not.
    const rest = raw.slice(sigClose + 1);
    const nextHandler = rest.search(/\n@\s{0,8}(?:app|router)\.|\n(?:async\s{1,8})?def\s{1,8}/);
    const body = nextHandler === -1 ? rest : rest.slice(0, nextHandler);

    const evidence = routeAuthEvidence({ params, body });
    if (evidence) continue;
    // The route decorator's own arguments: an auth dependency listed there (`dependencies=[Depends(get_current_user)]`), and a
    // path that is public on purpose (login, password reset, token exchange: the caller cannot be signed in yet).
    const decoArgs = m[0].slice(0, m[0].search(/\)\s*(?:async\s+)?def\s/));
    if (hasAuthInParams(decoArgs)) continue;
    const pathLit = decoArgs.match(/\(\s*['"]([^'"]*)['"]/);
    if (pathLit && isPublicByPurpose(pathLit[1])) continue;

    findings.push({
      id: `fastapi:no-auth-dep:${file}:${_line(raw, m.index)}:${m[1]}`,
      file, line: _line(raw, m.index),
      vuln: `FastAPI mutating endpoint ${m[1]}() has no Security() / Depends() auth dependency`,
      severity: 'high',
      family: 'fastapi-missing-auth',
      cwe: 'CWE-862',
      confidence: 0.7,
      description: 'A POST/PUT/PATCH/DELETE handler is declared without a Security(...) or Depends(get_current_user) parameter, and its body performs no recognisable authorization check. Unless a global middleware enforces auth (rare), this endpoint is callable anonymously.',
      remediation: 'Add: current_user: User = Depends(get_current_user) — or Security(oauth2_scheme, scopes=["admin"]) — as a parameter to the route handler.',
      // T2.2 — an absence-claim must record what it looked for, so a reviewer
      // (or a refutation lens) can falsify it.
      checkedFor: 'Depends()/Security() auth dependency in the signature; authorization call or explicit 401/403 in the body',
    });
  }

  // 4. JWT decode without signature verification
  for (const m of raw.matchAll(/\bjwt\.decode\s*\([^)]*verify_signature\s*['"]?\s*:?\s*False/g)) {
    findings.push({
      id: `fastapi:jwt-no-verify:${file}:${_line(raw, m.index)}`,
      file, line: _line(raw, m.index),
      vuln: 'jwt.decode called with verify_signature=False',
      severity: 'critical',
      family: 'fastapi-jwt-no-verify',
      cwe: 'CWE-347',
      confidence: 0.95,
      description: 'jwt.decode with verify_signature=False reads claims without verifying the token. An attacker can forge any claims (including admin roles) and the token will be accepted.',
      remediation: 'Remove verify_signature=False. Always verify against the public key / shared secret.',
    });
  }

  // 5. Pydantic Settings with literal API-key-shaped default
  for (const m of raw.matchAll(/\b(?:[Aa]pi_?[Kk]ey|secret_key|jwt_secret)\s*:\s*str\s*=\s*['"]([A-Za-z0-9!@#$%^&*_+\-=]{12,})['"]/g)) {
    if (/your[-_]?key|change[-_]?me|placeholder|example|TODO/i.test(m[1])) continue;
    findings.push({
      id: `fastapi:hardcoded-default-secret:${file}:${_line(raw, m.index)}`,
      file, line: _line(raw, m.index),
      vuln: 'Pydantic Settings (or similar) has a hardcoded default secret',
      severity: 'critical',
      family: 'fastapi-hardcoded-credential',
      cwe: 'CWE-798',
      confidence: 0.85,
      description: 'A real secret value is the literal default for a config field. Anyone who reads the source has the key.',
      remediation: 'Set the field with no default (forcing env-var provision) or default to None and raise if missing at startup.',
    });
  }

  // 6. TrustedHostMiddleware with wildcard
  for (const m of raw.matchAll(/TrustedHostMiddleware\s*[^)]*allowed_hosts\s*=\s*\[\s*['"]\*['"]\s*\]/g)) {
    findings.push({
      id: `fastapi:trusted-host-wildcard:${file}:${_line(raw, m.index)}`,
      file, line: _line(raw, m.index),
      vuln: 'TrustedHostMiddleware allowed_hosts=["*"]',
      severity: 'medium',
      family: 'fastapi-trusted-host-wildcard',
      cwe: 'CWE-20',
      confidence: 0.9,
      description: 'Disables Host header validation. Combined with downstream URL generation (password-reset emails, OAuth callbacks), attackers can route victims through their own hostnames.',
      remediation: 'Provide an explicit allow-list of your real hostnames.',
    });
  }

  return findings;
}

// ── Authentication declared once, away from the handler ─────────────────────
// A FastAPI project commonly authenticates a group of routes in one place the handler's own signature never shows:
//   - a class-based view whose class, or a base class in another file, declares `user = Depends(get_current_user)` at class level;
//   - the router the route is registered on, built with `dependencies=[Depends(...)]`, directly or by a router subclass that
//     passes them to `super().__init__`.
// Both are read from the project's source. The dependency must look like an authentication dependency under the same test the
// handler signature gets (`hasAuthInParams`); a class that only injects a database session proves nothing.
const _PY_CLASS_RE = /^([ \t]*)class\s+([A-Za-z_]\w*)\s*(?:\(([^)]*)\))?\s*:/gm;

function _pyClasses(fileContents) {
  const classes = new Map(); // name -> [{ bases, body }]
  for (const [fp, raw] of Object.entries(fileContents || {})) {
    if (typeof raw !== 'string' || !/\.py$/i.test(fp) || raw.length > 500_000 || !/\bclass\s/.test(raw)) continue;
    const marks = [...raw.matchAll(_PY_CLASS_RE)];
    for (let i = 0; i < marks.length; i++) {
      const m = marks[i];
      const indent = m[1].length;
      // The class body runs to the next line indented no deeper than the `class` keyword.
      const after = raw.slice(m.index + m[0].length);
      const endRel = after.search(new RegExp('\\n[ \\t]{0,' + indent + '}[^\\s#]'));
      const body = endRel === -1 ? after : after.slice(0, endRel);
      const bases = (m[3] || '').split(',').map((b) => b.trim().split('.').pop().replace(/\[.*$/, '')).filter((b) => /^[A-Za-z_]\w*$/.test(b));
      if (!classes.has(m[2])) classes.set(m[2], []);
      classes.get(m[2]).push({ bases, body, start: m.index, end: m.index + m[0].length + body.length, file: fp, indent });
    }
  }
  return classes;
}

// Class-level statements only: attribute declarations at the body's first indentation level, not the methods' own code.
function _classLevelText(body) {
  const lines = body.split('\n');
  const first = lines.find((l) => l.trim() && !l.trim().startsWith('#'));
  if (!first) return '';
  const ind = first.match(/^[ \t]*/)[0].length;
  const out = [];
  let inDef = false;
  for (const l of lines) {
    if (!l.trim()) continue;
    const li = l.match(/^[ \t]*/)[0].length;
    if (li === ind) { const t = l.trimStart(); inDef = t.startsWith('def ') || t.startsWith('async def ') || t.startsWith('@'); if (!inDef) out.push(l); }
    else if (li > ind && !inDef) out.push(l);
  }
  return out.join('\n');
}

function _classAuthenticates(name, classes, seen = new Set()) {
  if (seen.has(name) || seen.size > 40) return false;
  seen.add(name);
  for (const c of classes.get(name) || []) {
    if (hasAuthInParams(_classLevelText(c.body))) return true;
    // A router subclass hands its dependencies to the framework's constructor.
    const sup = c.body.match(/super\s*\(\s*\)\s*\.\s*__init__\s*\(([\s\S]{0,600}?)\n/);
    if (sup && /\bdependencies\s*=/.test(sup[1]) && hasAuthInParams(sup[1])) return true;
    for (const b of c.bases) if (_classAuthenticates(b, classes, seen)) return true;
  }
  return false;
}

function fastapiAuthDeclaredElsewhere(finding, fileContents, classes) {
  const raw = fileContents && fileContents[finding.file];
  if (typeof raw !== 'string') return null;
  const lines = raw.split('\n');
  const at = lines.slice(0, finding.line - 1).join('\n').length + (finding.line > 1 ? 1 : 0);
  // The router the route is registered on.
  const rv = (lines[finding.line - 1] || '').match(/@\s*([A-Za-z_]\w*)\s*\./);
  if (rv) {
    const ctor = raw.match(new RegExp('(?:^|\\n)' + rv[1] + '\\s*(?::[^=\\n]+)?=\\s*([A-Za-z_][\\w.]*)\\s*\\(([\\s\\S]{0,800}?)\\)\\s*(?:\\n|$)'));
    if (ctor) {
      if (/\bdependencies\s*=/.test(ctor[2]) && hasAuthInParams(ctor[2])) return 'router-dependencies';
      if (_classAuthenticates(ctor[1].split('.').pop(), classes)) return 'router-class-dependencies';
    }
  }
  // The class the handler is a method of (the innermost class whose body contains the route line).
  let owner = null;
  for (const [name, defs] of classes) for (const c of defs) {
    if (c.file === finding.file && c.start < at && at < c.end && (!owner || c.start > owner.c.start)) owner = { name, c };
  }
  if (owner && _classAuthenticates(owner.name, classes)) return 'class-level-dependency';
  return null;
}

// Remove, in place, the missing-auth findings whose authentication is declared on the class or the router. Returns what was removed.
export function dropFastapiAuthDeclaredElsewhere(findings, fileContents) {
  const removed = [];
  if (!Array.isArray(findings) || !findings.some((f) => f && f.family === 'fastapi-missing-auth')) return removed;
  const classes = _pyClasses(fileContents);
  const keep = [];
  for (const f of findings) {
    const reason = f && f.family === 'fastapi-missing-auth' ? fastapiAuthDeclaredElsewhere(f, fileContents, classes) : null;
    if (reason) removed.push({ finding: f, reason }); else keep.push(f);
  }
  findings.length = 0;
  findings.push(...keep);
  return removed;
}
