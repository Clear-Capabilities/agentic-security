// Accuracy fixes for the secret rules, the security TODO rule and the pattern rules that matched a word instead of a behaviour.
// Every case is a reduced fixture written for this file. Each requirement is pinned in both directions: the false report is gone,
// and a real instance of the same rule still fires.
//
// Credential-shaped values are assembled at run time so this file holds no contiguous key-shaped literal.

import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanEntropySecrets, scanLogicVulns, scanTodosNearSecurity, scanStructuralVulns } from '../src/engine.js';
import { scanBusinessLogic } from '../src/sast/logic.js';
import { scanSecretConcat } from '../src/sast/secret-concat.js';
import { scanLanguageSecretConcat } from '../src/language/secrets.js';
import { plausibleSecret } from '../src/language/nix-secrets.js';
import { classifyCredentialRole, CREDENTIAL_ROLES, redactLine } from '../src/sast/_credential-role.js';
import { runScan } from '../src/runScan.js';
import { setStateWritesEnabled } from '../src/posture/state-dir.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = (name) => path.join(HERE, 'fixtures', name);

// Synthetic, credential-SHAPED controls. None is a live credential.
const RANDOM_KEY = ['q8Zr2LwX9v', 'T4mK7pB1nC', '5dF3hJ6sA0yE'].join('');             // 32 mixed characters, no provider format
const RANDOM_KEY_2 = ['m3Yt7QwE1r', 'U5iO9pA2sD', '4fG6hJ8kL0zX'].join('');
const PROVIDER_KEY = ['gh', 'p_', '1234567890abcdef', 'ABCDEF1234567890abcd'].join('');   // provider token format, synthetic body
const PAYMENT_KEY = ['sk', '_live_', '51HxK0K2eZvKYlo2C0987654321'].join('');

const entropy = (file, src) => { const supp = []; return { findings: scanEntropySecrets(file, src, supp), supp }; };
const logic = (file, src) => { const supp = []; return { findings: scanLogicVulns(file, src, supp), supp }; };
const named = (r, re) => r.findings.filter((f) => re.test(f.vuln));

// ── P0-6: the entropy rule ───────────────────────────────────────────────────
test('entropy: a quoted dotted qualified name is not a credential candidate', () => {
  assert.equal(entropy('Workflow.hs', 'authzStep = ".Workflows.Cards.AuthzContextBackfill.chunkCreditCardLimits"\n').findings.length, 0);
  // A longer name of the same shape scores above the entropy threshold, so it reaches the role gate and is refused THERE.
  const r = entropy('Workflow.hs', 'authzStep = ".Workflows.Payments.AuthzContextBackfill.chunkCreditCardLimitsByMerchantGroup"\n');
  assert.equal(r.findings.length, 0);
  assert.ok(r.supp.some((s) => s.reason === 'entropy-role:name-or-label:dotted-identifier'), `it reached the role gate and was refused there: ${JSON.stringify(r.supp)}`);
});

test('entropy: an object-store key path, a secrets-manager path and a file name are paths, not secrets', () => {
  for (const [file, src] of [
    ['Export.hs', 'apiExportKey = "tenants/acme-prod/exports/ledger-snapshots/2024Q3-daily_v2.parquet"\n'],
    ['Vault.hs', 'signingSecretPath = "kv/data/platform/prod/billing-gateway/webhook_signing-v2/HMAC_256/Zone-EU"\n'],
    ['Cfg.hs', 'certBundle = "tls-chain_prod-2024Q3.gateway-edge.zone_B7.fullchain.pem"\n'],
  ]) {
    const r = entropy(file, src);
    assert.equal(r.findings.length, 0, src);
    assert.ok(r.supp.some((s) => s.reason === 'entropy-role:path:path-like'), `${src} -> ${JSON.stringify(r.supp)}`);
  }
});

test('entropy: a typed resource id is not a secret, unless its prefix is a secret prefix or the name says secret', () => {
  const body = '4kQ9xZr2LwX7vT1mK5pB3nC8dF';
  const r = entropy('Loan.hs', `loanTokenRef = "loan_${body}"\n`);
  assert.equal(r.findings.length, 0);
  assert.ok(r.supp.some((s) => s.reason === 'entropy-role:public-value:typed-resource-id'), JSON.stringify(r.supp));
  // Near misses that change the meaning keep the finding.
  assert.equal(entropy('a.js', `const authToken = "tok_${body}";\n`).findings.length, 1, 'a secret prefix is not a resource type');
  assert.equal(entropy('a.js', `const clientSecret = "loan_${body}";\n`).findings.length, 1, 'a secret-named variable outranks the id shape');
});

test('entropy: an allow annotation or a comment saying the value is public downgrades to info and quotes the annotation', () => {
  for (const [comment, quoted] of [
    ['// scanner:allow', 'scanner:allow'],
    ['# reviewed:allow passkey relying-party key', 'reviewed:allow'],
    ['-- this is a public key, not a secret', 'this is a public key, not a secret'],
  ]) {
    const f = entropy('a.js', `const apiKey = "${RANDOM_KEY}"; ${comment}\n`).findings;
    assert.equal(f.length, 1, comment);
    assert.equal(f[0].severity, 'info', comment);
    assert.ok(f[0].roleEvidence.includes(quoted), `${comment} -> ${f[0].roleEvidence}`);
  }
  // A comment that says nothing of the kind changes nothing.
  assert.equal(entropy('a.js', `const apiKey = "${RANDOM_KEY}"; // rotate quarterly\n`).findings[0].severity, 'high');
});

test('entropy: a value bound to a public, example, fixture, fake or dev name is info', () => {
  for (const name of ['passkeyPublicKey', 'exampleApiKey', 'fixtureToken', 'fakeAuthSecret', 'devApiKey']) {
    const f = entropy('a.js', `const ${name} = "${RANDOM_KEY}";\n`).findings;
    assert.equal(f.length, 1, name);
    assert.equal(f[0].severity, 'info', name);
    assert.ok(f[0].roleEvidence, name);
  }
});

test('entropy: a high-entropy value assigned to a secret-named variable is still reported at high, with no rotation advice from entropy alone', () => {
  const f = entropy('config.js', `const apiSecret = "${RANDOM_KEY}";\n`).findings;
  assert.equal(f.length, 1);
  assert.equal(f[0].severity, 'high');
  assert.equal(f[0].credentialRole, 'secret-material');
  assert.doesNotMatch(f[0].fix, /rotate/i, 'entropy alone never justifies a rotation recommendation');
  assert.ok(!JSON.stringify(f[0]).includes(RANDOM_KEY), 'the value is masked');
});

// ── P1-4: "Hardcoded Secret" by variable name ────────────────────────────────
test('hardcoded secret: references, header names and command substitutions are not secrets', () => {
  for (const [file, src, reason] of [
    ['.github/workflows/ci.yml', '        repo-token: "${{ secrets.GITHUB_TOKEN }}"\n', /runtime-reference/],
    ['Client.hs', 'hApiKey = "Auth-API-Key"\n', /name-or-label:header-label/],
    ['run.sh', 'GITHUB_TOKEN="$(gh auth token)"\n', /runtime-reference/],
    ['deploy.rb', 'api_key = "#{ENV.fetch(\'SERVICE_KEY\')}"\n', /runtime-reference/],
    ['a.js', 'const sessionToken = "x-session-token";\n', /./],
    ['a.js', 'const sourceToken = "<<SignedSource::*O*zOeWoEQle#+L!plEphiEmie@IsG>>";\n', /./],
    ['a.js', 'const secret = "Please sign in again to continue";\n', /./],
  ]) {
    const r = logic(file, src);
    assert.equal(named(r, /^Hardcoded Secret$/).length, 0, src);
    assert.ok(r.supp.some((s) => s.vuln === 'Hardcoded Secret' && reason.test(s.reason)), `${src} -> ${JSON.stringify(r.supp.filter((s) => s.vuln === 'Hardcoded Secret'))}`);
  }
});

test('hardcoded secret: critical needs a provider format or key-shaped entropy; a weak literal is medium', () => {
  const provider = named(logic('config.js', `const api_key = "${PAYMENT_KEY}";\n`), /^Hardcoded Secret$/);
  assert.equal(provider.length, 1);
  assert.equal(provider[0].severity, 'critical');
  assert.equal(provider[0].credentialStrength, 'provider-format');
  const keyShaped = named(logic('config.js', `const apiSecret = "${RANDOM_KEY}";\n`), /^Hardcoded Secret$/);
  assert.equal(keyShaped[0].severity, 'critical');
  const weak = named(logic('config.js', 'const password = "correct horse battery staple";\n'), /^Hardcoded Secret$/);
  assert.equal(weak.length, 1, 'a human-chosen password is still a finding');
  assert.equal(weak[0].severity, 'medium');
});

test('hardcoded secret: a local-dev, bench, test, fixture, seed or example value is info, scoped to where it lives, never dropped for its path alone', () => {
  for (const [file, name] of [['src/config.js', 'devApiKey'], ['src/config.js', 'benchAuthToken'], ['src/config.js', 'seedApiSecret'], ['src/config.js', 'localDevToken'],
    ['test/fixtures/client.js', 'apiKey'], ['bench/load/client.js', 'apiKey'], ['examples/quickstart/client.js', 'apiKey']]) {
    const f = named(logic(file, `const ${name} = "${RANDOM_KEY}";\n`), /^Hardcoded Secret$/);
    assert.equal(f.length, 1, `${file} ${name}: a synthetic credential-shaped control stays visible`);
    assert.equal(f[0].severity, 'info', `${file} ${name}`);
    assert.match(f[0].roleEvidence, /^isolated: /, `${file} ${name}: the evidence of isolation is stated`);
  }
  // The same path with a value that is not key material is not a finding at all: the path was never the reason.
  assert.equal(named(logic('test/fixtures/client.js', 'const apiKey = "Auth-API-Key";\n'), /^Hardcoded Secret$/).length, 0);
});

// ── DET-02: one role classifier for every secret rule ────────────────────────
test('credential role: the six roles are told apart, and only a provider format earns rotation advice', () => {
  const cases = [
    [PROVIDER_KEY, { name: 'token' }, 'secret-material'],
    [RANDOM_KEY, { name: 'apiSecret' }, 'secret-material'],
    ['${{ secrets.DEPLOY_TOKEN }}', { name: 'token' }, 'runtime-reference'],
    ['$DEPLOY_TOKEN', { name: 'token' }, 'runtime-reference'],
    ['Auth-API-Key', { name: 'hApiKey' }, 'name-or-label'],
    ['.Workflows.Cards.AuthzContextBackfill.chunkCreditCardLimits', {}, 'name-or-label'],
    ['loan_4kQ9xZr2LwX7vT1mK5pB3nC8dF', { name: 'loanRef' }, 'public-value'],
    [RANDOM_KEY, { name: 'relyingPartyPublicKey' }, 'public-value'],
    ['tenants/acme-prod/exports/ledger-snapshots/daily.parquet', { name: 'exportKey' }, 'path'],
    [RANDOM_KEY, { name: 'fakeApiKey' }, 'synthetic'],
    [RANDOM_KEY, { name: 'apiKey', file: 'test/fixtures/client.js' }, 'synthetic'],
  ];
  const seen = new Set();
  for (const [value, ctx, role] of cases) {
    const r = classifyCredentialRole(value, ctx);
    assert.equal(r.role, role, `${JSON.stringify(ctx)} ${r.reason}`);
    assert.ok(CREDENTIAL_ROLES.includes(r.role));
    seen.add(r.role);
  }
  assert.equal(seen.size, CREDENTIAL_ROLES.length, 'every role has a case');
  assert.equal(classifyCredentialRole(PROVIDER_KEY, { name: 'token' }).rotate, true);
  assert.equal(classifyCredentialRole(RANDOM_KEY, { name: 'apiSecret' }).rotate, false, 'entropy alone is not evidence of a live credential');
  assert.match(classifyCredentialRole(RANDOM_KEY, { name: 'apiKey', file: 'test/fixtures/client.js' }).isolation, /file path has the directory "test\/"/);
  // A base64 value with slashes is not a path because it has slashes.
  const slashed = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYzQ9KEY'].join('/');
  assert.equal(classifyCredentialRole(slashed, { name: 'secretAccessKey' }).role, 'secret-material');
});

test('credential role: the Nix secret rule asks the same classifier, and a plain password stays plausible', () => {
  assert.equal(plausibleSecret('${config.sops.secrets.token.path}'), false);
  assert.equal(plausibleSecret('kv/data/platform/prod/billing-gateway'), false);
  assert.equal(plausibleSecret('Auth-API-Key'), false);
  assert.equal(plausibleSecret('hunter2-wifi-pass'), true);
  assert.equal(plausibleSecret(RANDOM_KEY), true);
});

// ── P1-6: secret split across literals ───────────────────────────────────────
test('split literal: a message joined from two literals is not a split secret, in the generic rule and the Haskell rule', () => {
  assert.deepEqual(scanSecretConcat('a.js', 'const msg = ", object id " + "helpdesk_object_id";\n'), []);
  assert.deepEqual(scanSecretConcat('a.py', 'token_error = "the token for desk_" + "sk_ip was not accepted"\n'), []);
  assert.deepEqual(scanLanguageSecretConcat('Log.hs', 'msg = ", object id " <> "helpdesk_object_id"\n'), []);
});

test('split literal: a provider key split across literals, and a key-shaped value on a credential name, still fire', () => {
  const head = PROVIDER_KEY.slice(0, 3); const tail = PROVIDER_KEY.slice(3);
  const js = scanSecretConcat('cfg.js', `const githubToken = '${head}' + '${tail}';\n`);
  assert.equal(js.length, 1);
  assert.equal(js[0].severity, 'high');
  assert.ok(!JSON.stringify(js[0]).includes(tail), 'no half of the value is in the record');
  assert.equal(scanSecretConcat('cfg.js', `const authHeader = 'Bearer ' + '${PROVIDER_KEY}';\n`).length, 1, 'a provider token after a scheme word is still found');
  assert.equal(scanSecretConcat('cfg.js', `const apiSecret = '${RANDOM_KEY.slice(0, 12)}' + '${RANDOM_KEY.slice(12)}';\n`).length, 1);
  assert.equal(scanLanguageSecretConcat('Cfg.hs', `token = "${PROVIDER_KEY.slice(0, 4)}" <> "${PROVIDER_KEY.slice(4)}"\n`).length, 1);
});

// ── P1-1 and INV-02: security TODOs ──────────────────────────────────────────
test('security TODO: fires on the comment\'s own content, never on a neighbouring identifier', () => {
  const clean = fs.readFileSync(FIX('security-todo/clean/Handler.hs'), 'utf8');
  assert.deepEqual(scanTodosNearSecurity('Handler.hs', clean), [], 'ordinary TODO and FIXME next to auth identifiers and imports');
  assert.deepEqual(scanTodosNearSecurity('A.hs', '-- TODO: Sam. We should revisit this.\ncheckPassword :: Text -> Bool\n'), []);
  assert.deepEqual(scanTodosNearSecurity('a.js', '// TODO verify this\n'), [], '"verify" is a gap word, not a security subject');
  assert.deepEqual(scanTodosNearSecurity('a.js', '// TODO the auth module is large\n'), [], 'a security subject with no gap is not a security TODO');
});

test('security TODO: a comment with a security term and a gap term is reported as "Security TODO", CWE-546, low', () => {
  const f = scanTodosNearSecurity('a.js', '// TODO: enforce the role check before returning the session\nfoo()\n');
  assert.equal(f.length, 1);
  assert.equal(f[0].vuln, 'Security TODO');
  assert.equal(f[0].cwe, 'CWE-546');
  assert.equal(f[0].severity, 'low');
  assert.equal(f[0].kind, 'hardening');
  assert.deepEqual(f[0].locations, [{ file: 'a.js', line: 1 }]);
  // The note may continue on the next comment line.
  assert.equal(scanTodosNearSecurity('a.py', '# FIXME:\n# authentication is bypassed for the internal caller\n').length, 1);
});

test('security TODO: identical text is ONE finding with a locations list, within a file and across files; ordinary markers are counted, not reported', async () => {
  const text = '-- TODO: add service authentication before any caller outside the platform uses this endpoint\n';
  const one = scanTodosNearSecurity('A.hs', `${text}f = 1\n${text}g = 2\n-- TODO tidy\n`);
  assert.equal(one.length, 1);
  assert.equal(one[0].clusterSize, 2);
  assert.deepEqual(one[0].locations.map((l) => l.line), [1, 3]);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acc-todo-'));
  setStateWritesEnabled(false);
  try {
    fs.cpSync(FIX('security-todo/vulnerable'), path.join(dir, 'src'), { recursive: true });
    fs.copyFileSync(FIX('security-todo/clean/Handler.hs'), path.join(dir, 'src', 'Clean.hs'));
    const { scan } = await runScan(dir, { network: false });
    const todos = (scan.logicVulns || []).filter((f) => f.vuln === 'Security TODO');
    assert.equal(todos.length, 1, JSON.stringify(todos.map((f) => [f.file, f.line])));
    assert.deepEqual(todos[0].locations, [{ file: 'src/Export.hs', line: 3 }, { file: 'src/Handler.hs', line: 3 }]);
    assert.equal(todos[0].file, 'src/Export.hs');
    assert.equal(todos[0].cwe, 'CWE-546');
    assert.ok(!(scan.logicVulns || []).some((f) => f._maintenanceTally), 'the per-file tally never reaches the findings');
    assert.deepEqual(scan.maintenanceMarkers, { markersSeen: 4, securityTodosReported: 2, ordinaryNotReported: 2, securityTodoFindings: 1, byMarker: { TODO: 3, FIXME: 1 } });
  } finally {
    setStateWritesEnabled(true);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ── Redaction: no secret value in what a scan records ────────────────────────
test('redaction: a scan result carries no secret value in findings, suppressions or metadata', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acc-redact-'));
  setStateWritesEnabled(false);
  try {
    fs.mkdirSync(path.join(dir, 'src', 'examples'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'app.js'), [
      `const apiSecret = "${RANDOM_KEY}";`,
      `const paymentSecret = "${PAYMENT_KEY}";`,
      `const labelToken = "${RANDOM_KEY_2}";`,                                           // suppressed by its name: the suppression log must be masked too
      `const githubToken = "${PROVIDER_KEY.slice(0, 3)}" + "${PROVIDER_KEY.slice(3)}";`,
      '',
    ].join('\n'));
    fs.writeFileSync(path.join(dir, 'src', 'examples', 'client.js'), `const apiKey = "${RANDOM_KEY_2}";\n`);
    const { scan } = await runScan(dir, { network: false });
    const reported = [...(scan.secrets || []), ...(scan.logicVulns || []), ...(scan.findings || [])];
    assert.ok(reported.some((f) => f.file === 'src/app.js' && /Secret|Credential/i.test(f.vuln)), 'the control fired');
    assert.ok((scan.suppressions || []).length > 0, 'the control produced suppressions');
    const { fc, pfr, ...recorded } = scan;                                                // file contents are the input, not a record
    const text = JSON.stringify(recorded);
    for (const v of [RANDOM_KEY, RANDOM_KEY_2, PAYMENT_KEY, PROVIDER_KEY, PROVIDER_KEY.slice(3)]) {
      assert.ok(!text.includes(v), `a secret value is in the scan record near: ${text.slice(Math.max(0, text.indexOf(v) - 160), text.indexOf(v))}`);
    }
  } finally {
    setStateWritesEnabled(true);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('redaction: a recorded line masks every key-shaped literal on it, not only the matched one', () => {
  const line = `const a = "${RANDOM_KEY}", b = "${RANDOM_KEY_2}", c = "plain words stay";`;
  const out = redactLine(line, RANDOM_KEY);
  assert.ok(!out.includes(RANDOM_KEY) && !out.includes(RANDOM_KEY_2));
  assert.ok(out.includes('plain words stay'));
});

// ── P1-5 and DET-06: pattern rules ───────────────────────────────────────────
test('unsigned amount: a comparison with zero is a check, not its absence; the unsigned contract is still enforced', () => {
  for (const src of [
    'if (amount < 0) throw new RangeError("amount");\n',                                  // input validation itself
    'const direction = amount >= 0 ? "credit" : "debit";\n',                              // direction logic
    'const rows = await db.query("SELECT * FROM ledger WHERE amount < 0");\n',            // signed ledger query
    'const label = total === 0 ? "free" : format(total);\n',                              // display formatting
    'if (quantity === 0) return [];\n',                                                   // zero guard
  ]) assert.equal(named(logic('src/ledger.js', src), /Unsigned Numeric/).length, 0, src);
  assert.equal(named(logic('db/migrations/001.rb', 'add_check_constraint :ledger, "amount < 0"\n'), /Unsigned Numeric/).length, 0);

  const handler = (guard) => `router.post("/orders", async (req, res) => {\n  const { amount, note } = req.body;\n${guard}  await Ledger.create({ amount, note });\n  res.json({ ok: true });\n});\n`;
  const open = named(logic('src/orders.js', handler('')), /Unsigned Numeric/);
  assert.equal(open.length, 1, 'a request amount written with no comparison is the positive control');
  assert.equal(open[0].cwe, 'CWE-20');
  assert.equal(named(logic('src/orders.js', handler('  if (amount <= 0) return res.status(400).end();\n')), /Unsigned Numeric/).length, 0);
  assert.equal(named(logic('db/migrations/orders.js', handler('')), /Unsigned Numeric/).length, 0, 'never on migrations');
});

test('HTTP deadline: the whole call is read, with multi-line options, a resolved constant and a forwarded signal; prose is not a call', () => {
  const T = /Missing Timeout on Outbound HTTP Request/;
  const multi = 'async function a(url) {\n  return fetch(url, {\n    method: "POST",\n    headers: h,\n    body: b,\n    redirect: "error",\n    cache: "no-store",\n    keepalive: false,\n    mode: "cors",\n    signal: AbortSignal.timeout(5000),\n  });\n}\n';
  assert.equal(named(logic('src/client.js', multi), T).length, 0, 'a deadline nine lines into the options');
  const constant = 'const REQUEST_OPTIONS = {\n  timeout: 5000,\n};\n\n\n\n\n\n\n\nasync function b(u) {\n  return axios.get(u, REQUEST_OPTIONS);\n}\n';
  assert.equal(named(logic('src/client.js', constant), T).length, 0, 'options resolved from a constant');
  const forwarded = 'async function c(url, { signal }) {\n\n\n\n\n\n\n\n  return fetch(url, { signal });\n}\n';
  assert.equal(named(logic('src/client.js', forwarded), T).length, 0, 'a forwarded abort signal');
  assert.equal(named(logic('src/help.js', 'const usage = "we fetch(url) the page and retry";\nconst other = `call http.get(url) first`;\n'), T).length, 0, 'the word in a string');
  assert.equal(named(logic('public/assets/app.bundle.js', 'async function d(u) {\n  return fetch(u);\n}\n'), T).length, 0, 'a browser bundle');

  const bare = named(logic('src/client.js', 'async function e(u) {\n  const r = await fetch(u);\n  return r.json();\n}\n'), T);
  assert.equal(bare.length, 1, 'a call with no deadline anywhere is still reported');
  const unresolved = named(logic('src/client.js', 'async function f(u, opts) {\n  return axios.get(u, opts);\n}\n'), T);
  assert.equal(unresolved.length, 1, 'options that cannot be resolved stay open');
});

test('coupon reuse: reading a discount field is not reuse; a redemption that writes with no earlier-redemption check is', () => {
  const C = /Coupon\/Discount Reuse/;
  assert.equal(named(logic('src/cart.js', 'function line(order) {\n  return order.discount.percent + "% off";\n}\n'), C).length, 0);
  const redeem = (check) => `async function redeemCoupon(req, res) {\n  const coupon = await Coupon.findOne({ code: req.body.code });\n${check}  await coupon.update({ used: true });\n  res.json({ ok: true });\n}\n`;
  assert.ok(named(logic('src/coupons.js', redeem('')), C).length >= 1);
  assert.equal(named(logic('src/coupons.js', redeem('  if (coupon.used) return res.status(400).end();\n')), C).length, 0);
});

test('inline privilege check: only a branch that guards a state-changing call', () => {
  const P = /^Inline Privilege Check$/;
  assert.equal(named(logic('src/view.js', 'if (user.role) {\n  log.debug("has role");\n}\n'), P).length, 0, 'a Boolean read that guards nothing');
  assert.equal(named(logic('src/view.js', 'const badge = user.isAdmin === true ? "Admin" : "Member";\n'), P).length, 0, 'display');
  assert.equal(named(logic('src/admin.js', 'if (user.isAdmin === true) {\n  await Account.destroy({ where: {} });\n}\n'), P).length, 1);
  assert.equal(named(logic('src/admin.js', 'if (session.role) {\n  await store.deleteAll();\n}\n'), P).length, 1);
});

test('timing oracle: a comparison with a literal is configuration; a request value compared with a secret-named variable is the finding', () => {
  const T = /^Timing Oracle/;
  for (const src of [
    'if (process.env.AUTH_MODE === "token") enable();\n',
    'if (process.env.API_KEY === undefined) throw new Error("unset");\n',
    'const on = process.env.SESSION_SECRET !== "";\n',
    'if (process.env.API_KEY === process.env.FALLBACK_API_KEY) warn();\n',
    'if (configuredKey === process.env.API_KEY) ready();\n',
  ]) assert.equal(named(logic('src/boot.js', src), T).length, 0, src);
  assert.equal(named(logic('src/mw.js', 'if (req.headers["x-api-key"] === process.env.API_KEY) next();\n'), T).length, 1);
  assert.equal(named(logic('src/mw.js', 'const provided = req.get("x-api-key");\nif (provided !== process.env.API_KEY) return res.status(401).end();\n'), T).length, 1, 'a local bound from the request');
});

test('weak randomness: retry jitter and sampling are not findings; a security value still is', () => {
  const W = /^Weak Randomness$/;
  for (const src of [
    'const delay = base * 2 ** attempt + Math.random() * 100;\n',
    'if (Math.random() < 0.01) sample(span);\n',
    'const keyed = items.map((i) => ({ ...i, key: Math.random() }));\n',
  ]) assert.equal(named(logic('src/retry.js', src), W).length, 0, src);
  assert.equal(named(logic('src/auth.js', 'const resetToken = Math.random().toString(36).slice(2);\n'), W).length, 1);
  assert.equal(named(logic('src/auth.js', 'function makeSessionId() {\n  return Math.random().toString(16);\n}\n'), W).length, 1);
});

test('permissive CORS: JavaScript middleware only, and only with a wildcard, reflected or default origin', () => {
  const C = (file, src) => scanStructuralVulns(file, src, []).filter((f) => /Permissive CORS/.test(f.vuln));
  assert.equal(C('src/main.rs', 'fn app() -> Router {\n    let layer = cors();\n    Router::new().layer(layer)\n}\n').length, 0, 'not JavaScript');
  assert.equal(C('src/util.js', 'function cors() { return {}; }\nconst headers = cors();\n').length, 0, 'a local function named cors');
  assert.equal(C('src/app.js', 'const cors = require("cors");\napp.use(cors({ origin: ["https://app.example.test"] }));\n').length, 0, 'an explicit allow-list');
  assert.equal(C('src/app.js', 'const cors = require("cors");\napp.use(cors({ origin: "*" }));\n').length, 1);
  assert.equal(C('src/app.js', 'const cors = require("cors");\napp.use(cors({ origin: (o, cb) => cb(null, true), credentials: true }));\n').length, 1, 'a reflected origin');
  assert.equal(C('src/app.js', 'import cors from "cors";\napp.use(cors());\n').length, 1, 'the middleware default is every origin');
});

test('TOCTOU existsSync: not in build and tooling paths, and only across a privilege boundary', () => {
  const T = (file, src) => scanBusinessLogic(file, src).filter((f) => /TOCTOU/.test(f.vuln));
  const local = 'import fs from "node:fs";\nexport function readConfig(p) {\n  if (fs.existsSync(p)) return fs.readFileSync(p, "utf8");\n  return null;\n}\n';
  const shared = 'import fs from "node:fs";\nimport os from "node:os";\nexport function handler(req, res) {\n  const target = path.join(os.tmpdir(), req.query.name);\n  if (fs.existsSync(target)) return res.send(fs.readFileSync(target, "utf8"));\n}\n';
  assert.equal(T('src/config.js', local).length, 0, 'no one on the other side of a boundary');
  assert.equal(T('scripts/build.js', shared).length, 0, 'a build script');
  assert.equal(T('tools/gen/run.js', shared).length, 0, 'tooling');
  const hit = T('src/download.js', shared);
  assert.equal(hit.length, 1);
  assert.equal(hit[0].cwe, 'CWE-367');
  assert.ok(hit[0].boundary, 'the boundary that makes it a race is stated');
});

// ── P2-7: each touched rule's CWE id against the official CWE title ──────────
// Titles as published in the CWE list. Reviewed by a person once; a rule whose id changes must change this table with it.
const CWE_TITLES = {
  'CWE-20': 'Improper Input Validation',
  'CWE-208': 'Observable Timing Discrepancy',
  'CWE-330': 'Use of Insufficiently Random Values',
  'CWE-367': 'Time-of-check Time-of-use (TOCTOU) Race Condition',
  'CWE-400': 'Uncontrolled Resource Consumption',
  'CWE-546': 'Suspicious Comment',
  'CWE-798': 'Use of Hard-coded Credentials',
  'CWE-840': 'Business Logic Errors',
  'CWE-863': 'Incorrect Authorization',
  'CWE-942': 'Permissive Cross-domain Security Policy with Untrusted Domains',
  // Kept so the regression has a name: this id was on every TODO finding.
  'CWE-1077': 'Floating Point Comparison with Incorrect Operator',
};
const first = (list, re) => list.find((f) => re.test(f.vuln));
const CWE_CASES = [
  { rule: 'Security TODO', cwe: 'CWE-546', about: /comment/i, run: () => scanTodosNearSecurity('a.js', '// TODO: add authentication here\n')[0] },
  { rule: 'High-Entropy Credential Candidate', cwe: 'CWE-798', about: /hard-coded credentials/i, run: () => scanEntropySecrets('a.js', `const apiSecret = "${RANDOM_KEY}";\n`, [])[0] },
  { rule: 'Hardcoded Secret', cwe: 'CWE-798', about: /hard-coded credentials/i, run: () => first(scanLogicVulns('a.js', `const apiSecret = "${RANDOM_KEY}";\n`, []), /^Hardcoded Secret$/) },
  { rule: 'Secret split across literals', cwe: 'CWE-798', about: /hard-coded credentials/i, run: () => scanSecretConcat('a.js', `const githubToken = '${PROVIDER_KEY.slice(0, 3)}' + '${PROVIDER_KEY.slice(3)}';\n`)[0] },
  { rule: 'Missing Unsigned Numeric Validation', cwe: 'CWE-20', about: /input validation/i, run: () => first(scanLogicVulns('src/o.js', 'async function h(req) {\n  const { amount } = req.body;\n  await Ledger.create({ amount });\n}\n', []), /Unsigned Numeric/) },
  { rule: 'Missing Timeout on Outbound HTTP Request (DoS)', cwe: 'CWE-400', about: /resource consumption/i, run: () => first(scanLogicVulns('src/c.js', 'async function e(u) {\n  return fetch(u);\n}\n', []), /Missing Timeout/) },
  { rule: 'Coupon/Discount Reuse Risk', cwe: 'CWE-840', about: /business logic/i, run: () => first(scanLogicVulns('src/c.js', 'async function redeemCoupon(req) {\n  await coupon.update({ used: true });\n}\n', []), /Coupon/) },
  { rule: 'Inline Privilege Check', cwe: 'CWE-863', about: /authorization/i, run: () => first(scanLogicVulns('src/a.js', 'if (user.isAdmin === true) {\n  await Account.destroy({});\n}\n', []), /Inline Privilege/) },
  { rule: 'Timing Oracle', cwe: 'CWE-208', about: /timing/i, run: () => first(scanLogicVulns('src/m.js', 'if (req.headers["x-api-key"] === process.env.API_KEY) next();\n', []), /Timing Oracle/) },
  { rule: 'Weak Randomness', cwe: 'CWE-330', about: /random/i, run: () => first(scanLogicVulns('src/a.js', 'const resetToken = Math.random().toString(36);\n', []), /^Weak Randomness$/) },
  { rule: 'Permissive CORS', cwe: 'CWE-942', about: /cross-domain/i, run: () => first(scanStructuralVulns('src/app.js', 'const cors = require("cors");\napp.use(cors({ origin: "*" }));\n', []), /Permissive CORS/) },
  { rule: 'TOCTOU existsSync', cwe: 'CWE-367', about: /time-of-check/i, run: () => first(scanBusinessLogic('src/d.js', 'function h(req, res) {\n  const t = path.join(os.tmpdir(), req.query.name);\n  if (fs.existsSync(t)) return fs.readFileSync(t);\n}\n'), /TOCTOU/) },
];
test('CWE mapping: every touched rule carries the id whose official title describes it', () => {
  for (const c of CWE_CASES) {
    const f = c.run();
    assert.ok(f, `${c.rule}: the triggering case fired`);
    assert.equal(f.cwe, c.cwe, c.rule);
    assert.ok(CWE_TITLES[f.cwe], `${c.rule}: ${f.cwe} has a title in the table`);
    assert.match(CWE_TITLES[f.cwe], c.about, `${c.rule}: "${CWE_TITLES[f.cwe]}" is not what the rule reports`);
    assert.notEqual(f.cwe, 'CWE-1077', `${c.rule}: CWE-1077 is a floating point comparison`);
  }
});
