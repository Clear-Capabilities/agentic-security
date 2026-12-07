// Precision round 0.226: each mechanism pinned in both directions on fixtures written for this file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanCSRF, csrfProjectFacts, dropProjectProtectedCsrf } from '../src/sast/csrf.js';

const csrfOf = (files) => {
  const out = [];
  for (const [fp, raw] of Object.entries(files)) out.push(...scanCSRF(fp, raw));
  const removed = dropProjectProtectedCsrf(out, files);
  return { kept: out, removed };
};

const EXPRESS_ROUTE = "const express = require('express');\nconst router = express.Router();\nrouter.post('/transfer', (req, res) => { move(req.body); res.end(); });\n";

test('csrf: a cookie-session Express app with no protection keeps its finding', () => {
  const { kept } = csrfOf({
    'src/app.js': "const session = require('express-session');\napp.use(session({ secret: s }));\n",
    'src/routes/pay.js': EXPRESS_ROUTE,
  });
  assert.equal(kept.length, 1);
});

test('csrf: the same route is answered by a CSRF middleware installed for the whole app', () => {
  const { kept, removed } = csrfOf({
    'src/app.js': "const session = require('express-session');\nconst csurf = require('csurf');\napp.use(session({ secret: s }));\napp.use(csurf());\n",
    'src/routes/pay.js': EXPRESS_ROUTE,
  });
  assert.equal(kept.length, 0);
  assert.equal(removed[0].reason, 'global-csrf-middleware');
});

test('csrf: SameSite lax cookies answer it, and one SameSite none cookie brings it back', () => {
  const lax = { 'src/auth.js': "res.cookie('sid', v, { httpOnly: true, sameSite: 'lax' });\n", 'src/routes/pay.js': EXPRESS_ROUTE };
  assert.equal(csrfOf(lax).kept.length, 0);
  const none = { ...lax, 'src/embed.js': "res.cookie('sid', v, { secure: true, sameSite: 'none' });\n" };
  assert.equal(csrfOf(none).kept.length, 1);
});

test('csrf: header-only credentials answer it; a server that also sets a cookie does not qualify', () => {
  const route = "from fastapi import APIRouter\nrouter = APIRouter()\n@router.post('/items')\ndef create(item: Item):\n    return save(item)\n";
  const header = { 'app/deps.py': "from fastapi.security import OAuth2PasswordBearer\noauth2 = OAuth2PasswordBearer(tokenUrl='/login')\n", 'app/routes/items.py': route };
  const a = csrfOf(header);
  assert.equal(a.kept.length, 0);
  assert.equal(a.removed[0].reason, 'header-credential-only');
  const cookie = { ...header, 'app/login.py': "def login(response):\n    response.set_cookie('session', token)\n" };
  assert.equal(csrfOf(cookie).kept.length, 1);
});

test('csrf: Django global middleware answers a Django view, not a Flask one in the same project', () => {
  const files = {
    'proj/settings.py': "MIDDLEWARE = [\n    'django.middleware.csrf.CsrfViewMiddleware',\n]\n",
    'proj/views.py': "from django.views.decorators.http import require_POST\n\n@require_POST\ndef pay(request):\n    return move(request.POST)\n",
    'svc/api.py': "from flask import Blueprint\nbp = Blueprint('x', __name__)\n@bp.route('/pay', methods=['POST'])\ndef pay():\n    return move()\n",
  };
  const { kept } = csrfOf(files);
  assert.deepEqual(kept.map((f) => f.file), ['svc/api.py']);
});

test('csrf: the import of require_POST is not a route; the decorator is', () => {
  const src = "from django.views.decorators.http import require_POST\n\n@require_POST\ndef pay(request):\n    return 1\n";
  const f = scanCSRF('a/views.py', src);
  assert.deepEqual(f.map((x) => x.line), [3]);
});

test('csrf: a Flask CSRFProtect bound with init_app answers Flask routes; the class merely imported does not', () => {
  const route = { 'web/x.py': "from flask import Blueprint\nbp = Blueprint('x', __name__)\n@bp.route('/pay', methods=['POST'])\ndef pay():\n    return move()\n" };
  const bound = { ...route, 'web/app.py': "from flask_wtf.csrf import CSRFProtect\ncsrf_guard = CSRFProtect()\ndef create(app):\n    csrf_guard.init_app(app)\n" };
  assert.equal(csrfOf(bound).kept.length, 0);
  const unbound = { ...route, 'web/app.py': "from flask_wtf.csrf import CSRFProtect\n" };
  assert.equal(csrfOf(unbound).kept.length, 1);
  assert.equal(csrfProjectFacts(unbound).flaskGlobal, false);
});

import { scanBusinessLogic } from '../src/posture/business-logic.js';
import { pyRouteDecoratorAuth, isPublicByPurpose, decoratorStack } from '../src/sast/py-route-decorators.js';

const flaskFile = (second) => [
  'from flask import Blueprint',
  "bp = Blueprint('reports', __name__)",
  '',
  "@bp.route('/api/reports/list', methods=['GET'])",
  '@login_required',
  'def list_reports():',
  '    return render()',
  '',
  ...second,
  'def other():',
  '    return render()',
  '',
].join('\n');
const matrixOf = (src) => scanBusinessLogic({ 'web/reports.py': src }).filter((f) => f.family === 'authz-matrix-inconsistency');

test('authz matrix: a sibling route with no check at all is reported', () => {
  const f = matrixOf(flaskFile(["@bp.route('/api/reports/export', methods=['GET'])"]));
  assert.equal(f.length, 1);
  assert.match(f[0].vuln, /GET \/api\/reports\/export/);
});

test('authz matrix: a project wrapper around the login check, above or below the route line, is a check', () => {
  assert.equal(matrixOf(flaskFile(["@bp.route('/api/reports/export', methods=['GET'])", '@acme_login_required'])).length, 0);
  assert.equal(matrixOf(flaskFile(['@permissions_required(Perm.tools_reports)', "@bp.route('/api/reports/export', methods=['GET'])"])).length, 0);
  assert.equal(matrixOf(flaskFile(["@bp.route('/api/reports/export', methods=['GET'])", "@roles_required('Administrator')"])).length, 0);
});

test('authz matrix: a decorator that checks nothing about the caller is not a check', () => {
  assert.equal(matrixOf(flaskFile(["@bp.route('/api/reports/export', methods=['GET'])", '@cache.cached(timeout=50)'])).length, 1);
  assert.equal(matrixOf(flaskFile(["@bp.route('/api/reports/export', methods=['GET'])", '@check_precondition'])).length, 1);
});

test('authz matrix: the login route itself is public on purpose; a route merely named after it is not', () => {
  assert.equal(matrixOf(flaskFile(["@bp.route('/api/reports/login', methods=['GET'])"])).length, 0);
  assert.equal(matrixOf(flaskFile(["@bp.route('/api/reports/login-history', methods=['GET'])"])).length, 1);
  assert.equal(isPublicByPurpose('/auth/<provider>/callback'), true);
  assert.equal(isPublicByPurpose('/users/<int:id>'), false);
});

test('authz matrix: routes are grouped by path, not by HTTP method', () => {
  // Two unrelated resources that share only the method: no finding links them.
  const src = [
    "@bp.route('/api/alpha/list', methods=['GET'])", '@login_required', 'def a():', '    return 1', '',
    "@bp.route('/api/beta/list', methods=['GET'])", 'def b():', '    return 1', '',
  ].join('\n');
  assert.equal(matrixOf(src).length, 0);
});

test('decorator stack: a multi-line route decorator keeps the decorators on both sides', () => {
  const lines = ['@bp.route(', "    '/x',", "    methods=['POST'],", ')', '@acme_login_required', 'def x():', '    pass'];
  assert.deepEqual(decoratorStack(lines, 1), ['bp.route', 'acme_login_required']);
  assert.equal(pyRouteDecoratorAuth(lines, 1).auth, true);
  assert.equal(pyRouteDecoratorAuth(['@bp.route("/x")', '@timed', 'def x():'], 1).auth, false);
});

import { scanFastapiHardening, dropFastapiAuthDeclaredElsewhere } from '../src/sast/fastapi-hardening.js';

const fastapiOf = (files) => {
  const out = [];
  for (const [fp, raw] of Object.entries(files)) out.push(...scanFastapiHardening(fp, raw).filter((f) => f.family === 'fastapi-missing-auth'));
  const removed = dropFastapiAuthDeclaredElsewhere(out, files);
  return { kept: out, removed };
};
const BASES = [
  'from fastapi import Depends',
  'class _Base:',
  '    session: Session = Depends(open_session)',
  '',
  'class SignedInView(_Base):',
  '    user: Account = Depends(get_current_user)',
  '',
  'class OpenView(_Base):',
  '    pass',
  '',
].join('\n');
const view = (base) => [
  'from fastapi import APIRouter',
  'router = APIRouter(prefix="/widgets")',
  '',
  '@controller(router)',
  `class WidgetView(${base}):`,
  '    @router.delete("/{item_id}")',
  '    def delete_one(self, item_id: int):',
  '        return self.repo.delete(item_id)',
  '',
].join('\n');

test('fastapi auth: a handler with no dependency anywhere is reported', () => {
  const { kept } = fastapiOf({ 'app/base.py': BASES, 'app/widgets.py': view('OpenView') });
  assert.equal(kept.length, 1);
});

test('fastapi auth: a base class in another file that injects the signed-in user answers it', () => {
  const { kept, removed } = fastapiOf({ 'app/base.py': BASES, 'app/widgets.py': view('SignedInView') });
  assert.equal(kept.length, 0);
  assert.equal(removed[0].reason, 'class-level-dependency');
});

test('fastapi auth: a base class that injects only a database session does not', () => {
  const { kept } = fastapiOf({ 'app/base.py': BASES, 'app/widgets.py': view('_Base') });
  assert.equal(kept.length, 1);
});

test('fastapi auth: router dependencies answer it, given directly or by a router subclass', () => {
  const handler = '\nfrom fastapi import APIRouter\n@router.post("/widgets")\ndef create(item: Item):\n    return save(item)\n';
  const direct = { 'app/a.py': 'from fastapi import APIRouter, Depends\nrouter = APIRouter(prefix="/x", dependencies=[Depends(get_current_user)])\n' + handler };
  assert.equal(fastapiOf(direct).removed[0].reason, 'router-dependencies');
  const sub = {
    'app/routers.py': 'class SignedInRouter(APIRouter):\n    def __init__(self, **kw):\n        super().__init__(dependencies=[Depends(get_current_user)], **kw)\n',
    'app/a.py': 'router = SignedInRouter(prefix="/x")\n' + handler,
  };
  assert.equal(fastapiOf(sub).removed[0].reason, 'router-class-dependencies');
  const plain = { 'app/a.py': 'router = APIRouter(prefix="/x", dependencies=[Depends(rate_limit)])\n' + handler };
  assert.equal(fastapiOf(plain).kept.length, 1);
});

test('fastapi auth: the password-reset request is public on purpose; an ordinary write is not', () => {
  const mk = (p) => ({ 'app/a.py': `from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post("${p}")\ndef handle(body: Body):\n    return act(body)\n` });
  assert.equal(fastapiOf(mk('/forgot-password')).kept.length, 0);
  assert.equal(fastapiOf(mk('/password-history')).kept.length, 1);
});

test('fastapi auth: an auth dependency listed on the route decorator answers it', () => {
  const mk = (d) => ({ 'app/a.py': `from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post("/things", dependencies=[${d}])\ndef handle(body: Body):\n    return act(body)\n` });
  assert.equal(fastapiOf(mk('Depends(get_current_user)')).kept.length, 0);
  assert.equal(fastapiOf(mk('Depends(rate_limit)')).kept.length, 1);
});

import { scanJsFrameworkStructural } from '../src/sast/js-framework-structural.js';
import { isTestSourcePath } from '../src/engine.js';

const sqliOf = (src) => scanJsFrameworkStructural('src/repo.ts', src).filter((f) => f.family === 'sql-injection');

test('js sql: a request value interpolated into the query is reported', () => {
  assert.equal(sqliOf('export async function f(db, name) {\n  return db.query(`SELECT * FROM t WHERE name = \'${name}\'`);\n}\n').length, 1);
});

test('js sql: an identifier passed through the escaper, inline or by a const, is not', () => {
  assert.equal(sqliOf('export async function f(db, schema) {\n  return db.query(`DELETE FROM ${escapeIdentifier(schema)}.t WHERE id = $1`, [1]);\n}\n').length, 0);
  assert.equal(sqliOf('export async function f(db, schema) {\n  const s = conn.escapeId(schema);\n  return db.query(`DELETE FROM ${s}.t WHERE id = $1`, [1]);\n}\n').length, 0);
});

test('js sql: a query concatenated from constants only is not reported when a callback follows it; a variable part still is', () => {
  assert.equal(sqliOf("const TABLE = 'audit_log';\nfunction f(cb) {\n  db.query('SELECT COUNT(*) FROM ' + TABLE + ' WHERE day = CURRENT_DATE', cb);\n}\n").length, 0);
  assert.equal(sqliOf("function f(name, cb) {\n  db.query('SELECT * FROM t WHERE n = ' + name, cb);\n}\n").length, 1);
});

test('js sql: one escaped part does not excuse an unescaped one beside it', () => {
  assert.equal(sqliOf('export async function f(db, schema, v) {\n  return db.query(`DELETE FROM ${escapeIdentifier(schema)}.t WHERE v = \'${v}\'`);\n}\n').length, 1);
  assert.equal(sqliOf('export async function f(db, schema) {\n  const s = describe(schema);\n  return db.query(`DELETE FROM ${s}.t`);\n}\n').length, 1);
});

test('test sources: end-to-end specs and python test modules are test code; look-alike names are not', () => {
  for (const p of ['pkg/a.e2e-spec.ts', 'pkg/a-spec.ts', 'pkg/a.e2e-test.ts', 'app/test_utils.py', 'app/conftest.py', 'pkg/e2e/run.ts']) assert.equal(isTestSourcePath(p), true, p);
  for (const p of ['app/contest.py', 'app/latest.js', 'src/inspect.ts', 'app/attest.py', 'src/spec.ts', 'src/posture/adversarial-self-test.js', 'src/load_test.js']) assert.equal(isTestSourcePath(p), false, p);
});

test('graphql playground: the key is a finding in a GraphQL server config and not in an unrelated object', async () => {
  const { runFullScan } = await import('../src/engine.js');
  const scan = async (src) => {
    const r = await runFullScan({ fileContents: { 'src/server.ts': src }, depFileContents: {}, deep: false, provenance: false });
    return (r.findings || []).filter((f) => /GraphQL Playground/.test(f.vuln || ''));
  };
  const server = "import { ApolloServer } from '@apollo/server';\nexport const server = new ApolloServer({ typeDefs, resolvers, playground: true });\n";
  const policy = "export const WRITE_POLICY = {\n  sessionKinds: { user: true, playground: true, apiKey: false },\n  permission: 'ROLES',\n};\n";
  assert.equal((await scan(server)).length, 1);
  assert.equal((await scan(policy)).length, 0);
});

test('stored taint: a stored field rendered into markup or run as a command is reported; look-alike lines are not', async () => {
  const { runFullScan } = await import('../src/engine.js');
  const write = "export async function save(req, res) {\n  await Post.create({ summary: req.body.summary, script: req.body.script });\n  res.end();\n}\n";
  const scan = async (reader) => {
    const r = await runFullScan({ fileContents: { 'src/write.js': write, 'src/read.js': reader }, depFileContents: {}, deep: false, provenance: false });
    return (r.findings || []).filter((f) => f.parser === 'STORED_TAINT').map((f) => f.cwe);
  };
  // Real sinks.
  assert.deepEqual(await scan("export function show(res, post) {\n  res.send(`<div>${post.summary}</div>`);\n}\n"), ['CWE-79']);
  assert.deepEqual(await scan("import { exec } from 'node:child_process';\nexport function run(post) {\n  exec(post.script);\n}\n"), ['CWE-78']);
  // A regular-expression match, a column name built from the field, and a sink shown only in a comment.
  assert.deepEqual(await scan("const RE = /a+/;\nexport function parse(post) {\n  return RE.exec(post.script);\n}\n"), []);
  assert.deepEqual(await scan("export function column(post) {\n  return `${post.summary}_total`;\n}\n"), []);
  assert.deepEqual(await scan("/**\n * Example: res.send(`<p>${post.summary}</p>`)\n */\nexport const n = 1;\n"), []);
});

test('csrf: a file that builds its own app is not covered by another app\'s middleware', () => {
  const standalone = "const express = require('express');\nconst app = express();\napp.post('/transfer', (req, res) => { move(req.body); res.end(); });\n";
  const { kept } = csrfOf({
    'svc-a/app.js': "const app = require('express')();\nconst csurf = require('csurf');\napp.use(csurf());\n",
    'svc-b/app.js': standalone,
  });
  assert.deepEqual(kept.map((f) => f.file), ['svc-b/app.js']);
});

import { normalizeFindings, exitCodeFor, toJSON, possibleTierLine } from '../src/report/index.js';
import { reviewTierOf, annotateReviewTier, ruleEvidence, MIN_SAMPLE } from '../src/posture/review-tier.js';
import { netNewGate } from '../src/pr-delta.js';

const TABLE = { sets: [{ set: 'js', files: '\\.js$' }, { set: 'py', files: '\\.py$' }], rules: { 'T|never-real': { js: { sampled: 8, real: 0 }, py: { sampled: 8, real: 1 } }, 'T|sometimes-real': { js: { sampled: 8, real: 2 } }, 'T|thin': { js: { sampled: MIN_SAMPLE - 1, real: 0 } } } };
const fnd = (parser, family, extra = {}) => ({ id: `${parser}:${family}`, severity: 'high', file: 'a.js', line: 1, vuln: 'v', cwe: 'CWE-1', parser, family, ...extra });

test('review tier: only a measured rule with no real finding is possible; unmeasured, thinly measured and proven findings are main', () => {
  assert.equal(reviewTierOf(fnd('T', 'never-real'), TABLE), 'possible');
  assert.equal(reviewTierOf(fnd('T', 'sometimes-real'), TABLE), 'main');
  assert.equal(reviewTierOf(fnd('T', 'thin'), TABLE), 'main');
  assert.equal(reviewTierOf(fnd('T', 'unmeasured'), TABLE), 'main');
  assert.equal(reviewTierOf(fnd('T', 'never-real', { proofTier: 'execution-proven' }), TABLE), 'main');
  // A traced flow stays main even when its rule's sample held nothing real.
  assert.equal(reviewTierOf({ ...fnd('IR-TAINT', 'open-redirect'), file: 'a.ts', source: { file: 'a.ts', line: 3, label: 'req.query' } }), 'main');
  assert.equal(reviewTierOf({ ...fnd('STRUCTURAL', 'open-redirect'), file: 'a.ts' }), 'possible');
  const fs = [fnd('T', 'never-real'), fnd('T', 'sometimes-real')];
  assert.equal(annotateReviewTier(fs, TABLE), 1);
  assert.deepEqual(fs[0].reviewTierEvidence, { rule: 'T|never-real', set: 'js', sampled: 8, real: 0 });
  // The same rule on a language where it was right, and on a language nobody measured, is main.
  assert.equal(reviewTierOf(fnd('T', 'never-real', { file: 'a.py' }), TABLE), 'main');
  assert.equal(reviewTierOf(fnd('T', 'never-real', { file: 'a.hs' }), TABLE), 'main');
});

test('review tier: the shipped table is the generated one and names both kinds of rule', () => {
  assert.deepEqual(ruleEvidence('COMPARISON|timing-attack', 'a.py'), { set: 'python', sampled: 8, real: 3 });
  assert.deepEqual(ruleEvidence('COMPARISON|timing-attack', 'a.ts'), { set: 'typescript', sampled: 8, real: 0 });
  assert.equal(ruleEvidence('CSRF|missing-csrf-protection-on-state-changin', 'a.js').real, 0);
  assert.equal(ruleEvidence('CSRF|missing-csrf-protection-on-state-changin', 'A.java'), null);
});

test('review tier: hidden by default from the list, the exit code and the JSON findings; kept in full and restored on request', () => {
  const mk = () => ({ findings: [fnd('CSRF', 'missing-csrf-protection-on-state-changin'), fnd('COMPARISON', 'timing-attack', { severity: 'medium', file: 'a.py' })], secrets: [], logicVulns: [], supplyChain: [] });
  const all = mk();
  assert.equal(normalizeFindings(all).length, 2);
  assert.equal(exitCodeFor(all), 2);
  assert.equal(possibleTierLine(all), '');
  const hidden = mk();
  hidden.hidePossible = true;
  const shown = normalizeFindings(hidden);
  assert.deepEqual(shown.map((f) => f.parser), ['COMPARISON']);
  assert.equal(shown[0].reviewTier, undefined);
  assert.equal(exitCodeFor(hidden), 1);
  assert.equal(hidden.possibleFindings.length, 1);
  assert.equal(hidden.possibleFindings[0].reviewTier, 'possible');
  assert.match(possibleTierLine(hidden), /^1 possible issue not shown, from 1 rule .*--include-possible$/);
  const json = toJSON(hidden, {});
  assert.equal(json.findings.length, 1);
  assert.equal(json.possibleFindings.length, 1);
});

test('review tier: a new possible-tier finding does not fail the net-new gate unless included', () => {
  const delta = { introduced: [fnd('CSRF', 'missing-csrf-protection-on-state-changin', { severity: 'critical' })] };
  assert.equal(netNewGate(delta, 'critical').fail, false);
  assert.equal(netNewGate(delta, 'critical', { includePossible: true }).fail, true);
  assert.equal(netNewGate({ introduced: [fnd('COMPARISON', 'timing-attack', { severity: 'critical', file: 'a.py' })] }, 'critical').fail, true);
});

test('csrf: a SameSite none cookie that is partitioned is not an ambient cross-site credential; an unpartitioned one is', () => {
  const base = { 'src/auth.js': "res.cookie('sid', v, { httpOnly: true, sameSite: 'lax' });\n", 'src/routes/pay.js': EXPRESS_ROUTE };
  const part = { ...base, 'src/embed.js': "res.cookie('sid', v, {\n  secure: true,\n  sameSite: 'none',\n  partitioned: true,\n});\n" };
  assert.equal(csrfOf(part).kept.length, 0);
  // One declaration that picks between a partitioned none and lax, with no other cookie declaration in the project.
  const cond = { 'app/auth.py': 'def attrs(embedded):\n    return {\n        "samesite": "none" if embedded else "lax",\n        "partitioned": embedded,\n    }\ndef login(response):\n    response.set_cookie("sid", t, **attrs(False))\n', 'app/routes/items.py': "from fastapi import APIRouter\nrouter = APIRouter()\n@router.post('/items')\ndef create(item: Item):\n    return save(item)\n" };
  assert.equal(csrfOf(cond).kept.length, 0);
  const condBare = { ...cond, 'app/auth.py': cond['app/auth.py'].replace('        "partitioned": embedded,\n', '') };
  assert.equal(csrfOf(condBare).kept.length, 1);
  const off = { ...base, 'src/embed.js': "res.cookie('sid', v, {\n  secure: true,\n  sameSite: 'none',\n  partitioned: false,\n});\n" };
  assert.equal(csrfOf(off).kept.length, 1);
});

import { scanClientSide } from '../src/sast/client-side.js';

test('client redirect: a template that fixes the origin is not an open redirect; one that lets the value choose the host is', () => {
  const at = (line) => scanClientSide('src/ui/Nav.tsx', `export function go(navigate, v) {\n  ${line}\n}\n`).filter((f) => /Open Redirect/.test(f.vuln)).length;
  assert.equal(at('navigate(`/teams/${v}/documents`);'), 0);
  assert.equal(at('navigate(`#${v}`);'), 0);
  assert.equal(at('navigate(`?period=${v}`);'), 0);
  assert.equal(at('navigate(`${v}/documents`);'), 1);
  assert.equal(at('navigate(`/${v}`);'), 1);
  assert.equal(at('window.location.href = `https://${v}/login`;'), 1);
});
