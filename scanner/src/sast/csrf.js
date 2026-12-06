import { blankComments } from './_comment-strip.js';
// CSRF on state-changing routes.
//
// Heuristic: POST / PUT / PATCH / DELETE routes that don't show evidence of
// CSRF protection in the file or in the project-wide middleware chain.
//
// Evidence of protection (per-file or per-route):
//   - csurf / csrf middleware in scope
//   - express-csrf-token / lusca.csrf / fastify-csrf
//   - Flask-WTF CSRFProtect / django.middleware.csrf.CsrfViewMiddleware
//   - Spring CsrfFilter / @CsrfProtected
//   - SameSite=Strict|Lax cookie config
//   - Origin / Referer check
//   - Authorization: Bearer (token auth is CSRF-safe by construction)
//   - methodNotAllowed: state-changing route guarded by API-only header

const STATE_CHANGE_RE = {
  express: /\b(?:app|router|express\(\))\s*\.\s*(post|put|patch|delete)\s*\(/gi,
  fastify: /\b(?:fastify|server)\s*\.\s*(post|put|patch|delete)\s*\(/gi,
  flask: /@(?:app|bp|blueprint)\s*\.\s*route\s*\([^)]*methods\s*=\s*\[[^\]]*['"](POST|PUT|PATCH|DELETE)['"]/gi,
  // The decorator in use, never the import line that brings the name in.
  django: /@\s*(?:require_POST\b|require_http_methods\s*\(\s*\[[^\]]*['"](POST|PUT|PATCH|DELETE)['"])/gi,
  fastapi: /@\w+\s*\.\s*(post|put|patch|delete)\s*\(/gi,
  spring: /@(PostMapping|PutMapping|PatchMapping|DeleteMapping)\b/g,
  // Symfony: reading the POST body bag (`$request->request->get(...)`) is the
  // state-change signal, plus the Route annotation method list.
  symfony: /\$\w+\s*->\s*(?:request|getPayload\s*\(\s*\))\s*->\s*(?:get|getInt|getBoolean|getAlnum|getDigits|all|has)\s*\(|[#@]\[?\s*Route\s*\([^)]*methods\s*[:=]\s*[[{][^\]}]*['"](?:POST|PUT|PATCH|DELETE)['"]/gi,
  // Go (gin/echo/fiber/chi/mux): a router POST/PUT/PATCH/DELETE registration,
  // or net/http mux `.Methods("POST")`.
  go: /\b\w+\s*\.\s*(?:POST|PUT|PATCH|DELETE)\s*\(\s*["'`]|\.\s*Methods\s*\(\s*["'](?:POST|PUT|PATCH|DELETE)["']/g,
  // Ruby on Rails: a route declaration `post '/x'` / `patch` / `put` / `delete`
  // (in routes.rb) or `resources :x` (full CRUD incl. state-changing verbs).
  ruby: /^\s*(?:post|put|patch|delete)\s+['":]|\bresources\s+:/gim,
  // C# ASP.NET MVC/Web API: a [HttpPost]/[HttpPut]/[HttpPatch]/[HttpDelete]
  // action attribute.
  csharp: /\[\s*Http(?:Post|Put|Patch|Delete)\b/g,
};

const CSRF_DEFENCE_RE = /\b(?:csurf|csrfProtection|csrf\(\)|express-csrf-token|lusca\.csrf|fastify-csrf|CSRFProtect|csrf_protect|CsrfViewMiddleware|CsrfFilter|@CsrfProtected|isCsrfTokenValid|IsCsrfTokenValid|csrf_token|CsrfToken|ValidateAntiForgeryToken|AutoValidateAntiforgeryToken|IAntiforgery|protect_from_forgery|verify_authenticity_token|form_authenticity_token|gorilla\/csrf|csrf\.Protect|nosurf|sameSite\s*[:=]\s*['"](?:Strict|Lax)['"]|origin\s*===|referer\s*===|Origin\s*===|Referer\s*===)/i;

// Token-auth signals — these auth schemes are CSRF-safe by construction (the
// credential rides in a header the browser never auto-attaches). NOTE: bare
// `[Authorize]` is intentionally NOT here — ASP.NET cookie auth is the default
// and stays CSRF-vulnerable; only an explicit Bearer scheme or [ApiController]
// (which disables antiforgery + implies token auth) exempts.
const TOKEN_AUTH_RE = /\b(?:Authorization\s*:\s*Bearer|\.startsWith\s*\(\s*['"`]Bearer|req\.headers\.authorization|request\.headers\.get\(\s*['"`]authorization|bearer\s+token|x-api-key|verifyJWT|jwt\.verify|jsonwebtoken|lexik_jwt|JWTTokenAuthenticator|headers\s*->\s*get\s*\(\s*['"]Authorization|c\.GetHeader\s*\(\s*["']Authorization|request\.headers\[["']Authorization)|\[\s*ApiController\b|AuthenticationSchemes\s*=\s*["']?Bearer/i;

const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|specs?|test|fixtures)\//i;

function lineOf(raw, idx) { return raw.substring(0, idx).split('\n').length; }

export function scanCSRF(fp, raw) {
  if (!raw || raw.length > 500_000) return [];
  if (TEST_FILE_RE.test(fp)) return [];
  const ext = (fp.match(/\.([a-z]+)$/i) || [])[1] || '';
  let langSel = null;
  if (/^(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(ext)) langSel = ['express', 'fastify'];
  else if (ext === 'py') langSel = ['flask', 'django', 'fastapi'];
  else if (ext === 'java' || ext === 'kt') langSel = ['spring'];
  else if (ext === 'php' || ext === 'phtml') langSel = ['symfony'];
  else if (ext === 'go') langSel = ['go'];
  else if (ext === 'rb') langSel = ['ruby'];
  else if (ext === 'cs') langSel = ['csharp'];
  if (!langSel) return [];

  const code = blankComments(raw, (ext === 'py' || ext === 'rb') ? 'py' : undefined);
  // Per-route defence is checked below (±15-line window around each route).
  // There used to also be a whole-file gate here ("if the file shows CSRF
  // defence ANYWHERE, suppress every route in it") — by regex-substring
  // monotonicity that gate always fires whenever the per-route window would
  // have matched too (the window is a substring of the file), so it made the
  // per-route check provably unreachable: one protected route silently
  // suppressed every OTHER route in the same file, however unprotected.

  const findings = [];
  const seen = new Set();
  for (const sel of langSel) {
    const re = new RegExp(STATE_CHANGE_RE[sel].source, STATE_CHANGE_RE[sel].flags);
    let m;
    while ((m = re.exec(code))) {
      const line = lineOf(raw, m.index);
      const id = `csrf:${fp}:${line}`;
      if (seen.has(id)) continue;
      seen.add(id);
      // Check ±15 lines for inline defence (one-off route-level guard).
      // Use the comment-blanked text — comments like "// no csurf yet" must
      // not satisfy the defence check.
      const windowLines = code.split('\n').slice(Math.max(0, line - 16), line + 15).join(' ');
      if (CSRF_DEFENCE_RE.test(windowLines) || TOKEN_AUTH_RE.test(windowLines)) continue;
      const method = (m[1] || (sel === 'spring' ? m[1] : '')).toUpperCase();
      findings.push({
        id,
        file: fp, line,
        vuln: `Missing CSRF protection on state-changing route (${method || 'POST/PUT/PATCH/DELETE'})`,
        severity: 'high',
        cwe: 'CWE-352',
        stride: 'Tampering',
        snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
        remediation: 'For session-cookie auth: add the framework\'s CSRF middleware (`csurf` for Express, `Flask-WTF CSRFProtect` for Flask, the built-in `CsrfViewMiddleware` for Django, `CsrfFilter` for Spring) and require a token in every state-changing form. For pure token auth (Authorization: Bearer), set `SameSite=Strict` on the session cookie or drop the cookie entirely. For SPAs: use a double-submit cookie or per-request token from the server.',
        parser: 'CSRF',
        confidence: 0.65,
      });
    }
  }
  return findings;
}

// ── Project-level applicability ─────────────────────────────────────────────
// A forged cross-site request only works when the browser attaches the victim's credential by itself and nothing rejects the request.
// Those facts are properties of the PROJECT, not of the file that declares a route, so the per-file scan above cannot see them:
//   - protection installed once for every route (Django's CSRF middleware in the settings, a Flask CSRFProtect bound with init_app,
//     an Express app.use of a CSRF middleware);
//   - session cookies declared SameSite lax or strict everywhere they are declared, and never `none`;
//   - callers authenticated by a request header and no server code that sets a cookie at all.
// Each is read from the project's own source. A project with none of them keeps every finding.
const _NOT_APP_RE = /(?:^|\/)(?:tests?|__tests__|specs?|e2e|fixtures|node_modules|docs?|examples?)\//i;
const _DJANGO_GLOBAL_RE = /['"]django\.middleware\.csrf\.CsrfViewMiddleware['"]/;
const _FLASK_GLOBAL_RE = /\bCSRFProtect\s*\(\s*[A-Za-z_]\w*\s*\)|\b\w*csrf\w*\s*\.\s*init_app\s*\(/i;
const _FLASK_CLASS_RE = /\bCSRFProtect\b/;
const _JS_GLOBAL_RE = /\.\s*(?:use|register)\s*\(\s*(?:csurf|csrf|lusca\s*\.\s*csrf|csrfProtection|doubleCsrfProtection|fastifyCsrf\w*|csrfSynchronisedProtection)\b/;
// The value may be chosen between two literals (`"none" if embedded else "lax"`, `embedded ? 'none' : 'lax'`): lax or strict
// anywhere in the declaration's own expression is the ordinary case, and the `none` arm is judged separately below.
const _SAMESITE_SAFE_RE = /same_?site['"]?\s*[:=][^\n,;{}]{0,80}?['"](?:lax|strict)['"]/i;
const _SAMESITE_NONE_RE = /same_?site['"]?\s*[:=]\s*['"]none['"]/i;
const _SETS_COOKIE_RE = /\bset_cookie\s*\(|\.\s*cookie\s*\(\s*['"`\w]|\bsetCookie\s*\(|['"]Set-Cookie['"]|\b(?:express-session|cookie-session|SessionMiddleware)\b|\bsession\s*\[\s*['"]/;
const _HEADER_AUTH_RE = /\b(?:OAuth2PasswordBearer|HTTPBearer|APIKeyHeader|OAuth2AuthorizationCodeBearer)\s*\(|\bheaders\s*\.\s*authorization\b|\bheaders\s*\[\s*['"]authorization['"]\s*\]|\.\s*(?:get|header)\s*\(\s*['"]authorization['"]/i;

const _OWN_APP_RE = /\b(?:express|fastify|Fastify)\s*\(\s*(?:\{[^)]*\})?\s*\)|\bnew\s+Koa\b|\b(?:FastAPI|Flask)\s*\(/;

export function csrfProjectFacts(fileContents) {
  const facts = { djangoGlobal: false, flaskGlobal: false, jsGlobal: false, sameSiteSafe: false, sameSiteNone: false, setsCookie: false, headerAuth: false };
  let flaskClass = false, flaskBind = false;
  for (const [fp, raw] of Object.entries(fileContents || {})) {
    if (typeof raw !== 'string' || !raw || raw.length > 500_000) continue;
    const norm = fp.replace(/\\/g, '/');
    if (_NOT_APP_RE.test(norm)) continue;
    const ext = (norm.match(/\.([a-z]+)$/i) || [])[1] || '';
    const py = ext === 'py';
    if (!py && !/^(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(ext)) continue;
    const code = blankComments(raw, py ? 'py' : undefined);
    if (py) {
      if (_DJANGO_GLOBAL_RE.test(code)) facts.djangoGlobal = true;
      if (_FLASK_CLASS_RE.test(code)) flaskClass = true;
      if (_FLASK_GLOBAL_RE.test(code)) flaskBind = true;
    } else if (_JS_GLOBAL_RE.test(code)) facts.jsGlobal = true;
    if (_SAMESITE_SAFE_RE.test(code)) facts.sameSiteSafe = true;
    // SameSite=None makes the cookie ambient across sites, unless the same declaration partitions it: a partitioned cookie is
    // keyed to the top-level site it was set under, so another site's page never carries it.
    if (_SAMESITE_NONE_RE.test(code)) {
      const ls = code.split('\n');
      for (let i = 0; i < ls.length; i++) {
        if (!_SAMESITE_NONE_RE.test(ls[i])) continue;
        if (!/\bpartitioned\b['"]?\s*[:=](?!\s*(?:false|0)\b)/i.test(ls.slice(Math.max(0, i - 4), i + 5).join('\n'))) facts.sameSiteNone = true;
      }
    }
    if (_SETS_COOKIE_RE.test(code)) facts.setsCookie = true;
    if (_HEADER_AUTH_RE.test(code)) facts.headerAuth = true;
  }
  facts.flaskGlobal = flaskClass && flaskBind;
  return facts;
}

// Why a CSRF finding does not apply in this project, or null when it stands.
function csrfNotApplicable(finding, facts, raw) {
  const fp = String(finding.file || '');
  const py = /\.py$/i.test(fp);
  const js = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(fp);
  if (!py && !js) return null;
  if (facts.sameSiteSafe && !facts.sameSiteNone) return 'cookies-samesite';
  if (facts.headerAuth && !facts.setsCookie) return 'header-credential-only';
  if (js) return facts.jsGlobal ? 'global-csrf-middleware' : null;
  // A Python route file belongs to the framework it imports; the global protection of another framework says nothing about it.
  const django = /\bfrom\s+django\b|\bimport\s+django\b/.test(raw || '');
  const flask = /\bfrom\s+flask\b|\bimport\s+flask\b/.test(raw || '');
  if (django && facts.djangoGlobal) return 'global-csrf-middleware';
  if (flask && facts.flaskGlobal) return 'global-csrf-middleware';
  return null;
}

// Remove, in place, the CSRF findings the project's own configuration answers. Returns the removed findings with their reason.
export function dropProjectProtectedCsrf(findings, fileContents) {
  const removed = [];
  if (!Array.isArray(findings) || !findings.some((f) => f && f.parser === 'CSRF')) return removed;
  const facts = csrfProjectFacts(fileContents);
  const own = new Map();
  const keep = [];
  for (const f of findings) {
    const raw = f && fileContents ? fileContents[f.file] : null;
    // A file that constructs its own application is its own app: middleware and cookie settings of other files were installed
    // on a different app object and say nothing about its routes. Its facts are read from that file alone.
    let ff = facts;
    if (f && f.parser === 'CSRF' && typeof raw === 'string' && _OWN_APP_RE.test(raw)) {
      if (!own.has(f.file)) own.set(f.file, csrfProjectFacts({ [f.file]: raw }));
      ff = own.get(f.file);
    }
    const reason = f && f.parser === 'CSRF' ? csrfNotApplicable(f, ff, raw) : null;
    if (reason) removed.push({ finding: f, reason }); else keep.push(f);
  }
  findings.length = 0;
  findings.push(...keep);
  return removed;
}
