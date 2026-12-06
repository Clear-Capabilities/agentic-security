// Python route handlers: what the decorator stack says about authentication.
//
// A Flask or FastAPI route is a `def` under a stack of decorators. Projects wrap the framework's login and permission checks in
// their own decorators (`@acme_login_required`, `@permissions_required(...)`, `@roles_required('Administrator')`), so a rule that
// knows only the framework's spelling reports an authenticated route as public. The names follow one convention: a word for the
// thing checked (login, auth, permission, role, token, admin, staff) joined to `required`/`requires`/`require`, or a verb of
// checking (`authenticated`, `authorize`, `protected`). This reads the whole stack the route decorator belongs to, on both sides
// of it, down to the `def`.

const DECORATOR_LINE = /^\s*@/;
const DEF_LINE = /^\s*(?:async\s+)?def\s/;
const NAME = /@\s*([A-Za-z_][\w.]*)/;
const AUTH_NAME = /(?:^|[._])(?:\w*(?:login|logged_in|auth\w*|authn|authz|token|jwt|session|user|identity|signed_in)_?(?:required|requires?|needed|only)|requires?_?(?:login|auth\w*|token|jwt|user|session|identity)\w*|\w*authenticated\w*|authenticate|protected)$/i;
const ROLE_NAME = /(?:^|[._])(?:\w*(?:permissions?|perms?|roles?|admin\w*|staff\w*|superuser|scopes?|privileges?|access)_?(?:required|requires?|needed|only)|requires?_?(?:permissions?|perms?|roles?|admin|staff|superuser|scopes?|privileges?)\w*|has_permissions?|check_permissions?|authorize\w*|user_passes_test|staff_member_required)$/i;

// The decorator names in the stack containing 1-based `line` (a decorator line), in source order.
export function decoratorStack(lines, line) {
  let top = line - 1;
  // Walk up over decorator lines and the continuation lines of a multi-line decorator call.
  while (top > 0) {
    const prev = lines[top - 1] || '';
    if (DECORATOR_LINE.test(prev)) { top--; continue; }
    // A continuation line belongs to a decorator only if a decorator line opens above it before any blank or `def` line.
    let k = top - 1, found = false;
    while (k >= 0 && k > top - 12) { const t = lines[k] || ''; if (DECORATOR_LINE.test(t)) { found = true; break; } if (!t.trim() || DEF_LINE.test(t)) break; k--; }
    if (found && k < top - 1 && prev.trim() && !DEF_LINE.test(prev) && !/^\s*(?:class|return|import|from)\b/.test(prev)) { top = k; continue; }
    break;
  }
  const names = [];
  for (let i = top; i < lines.length && i < top + 60; i++) {
    const t = lines[i] || '';
    if (DEF_LINE.test(t) || /^\s*class\s/.test(t)) break;
    const m = DECORATOR_LINE.test(t) ? t.match(NAME) : null;
    if (m) names.push(m[1]);
  }
  return names;
}

// { auth, role }: whether a decorator in the route's stack checks who the caller is, or what the caller may do.
export function pyRouteDecoratorAuth(lines, line) {
  const names = decoratorStack(lines, line);
  const role = names.some((n) => ROLE_NAME.test(n));
  return { auth: role || names.some((n) => AUTH_NAME.test(n)), role, names };
}

// A route that must be reachable without a session: the ways in (and out) of one, and liveness probes. Judged on the last
// path segment, so `/users/login` qualifies and `/login-history` does not.
const PUBLIC_SEGMENT = /^(?:log[-_]?in|log[-_]?out|sign[-_]?in|sign[-_]?up|sign[-_]?out|register|registration|forgot[-_]?password|reset[-_]?password|password[-_]?reset|callback|authorize|token|refresh|health|healthz|ping|status|ready|live|version)$/i;
export function isPublicByPurpose(routePath) {
  const segs = String(routePath || '').split('/').filter((s) => s && !/^[:<{]/.test(s));
  return segs.length > 0 && PUBLIC_SEGMENT.test(segs[segs.length - 1]);
}
