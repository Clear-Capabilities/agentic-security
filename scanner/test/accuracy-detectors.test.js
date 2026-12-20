// Detector accuracy: reduced fixtures from a field report of one large scan.
//
// Every case is tested in both directions: the false finding is gone, AND a real finding of the same rule still fires.
// A rule that withholds a result records it (an info-level record marked `isSanitized`, which the engine files in the
// suppression ledger with the evidence), so "withheld" below always means "recorded with its reason", never "dropped".
//
// Sections: Ruby command text against execution (P0-5, DET-01), API contract against inbound routes (P0-7, DET-04),
// single-purpose detectors that assumed an outside value (P1-6, DET-07), one finding per defect (P2-3, REP-02).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { mkTestTmp } from './helpers/tmp.js';
import { runScan } from '../src/runScan.js';
import { normalizeFindings } from '../src/report/index.js';
import { scanRuby } from '../src/sast/ruby.js';
import { lexRuby, _classes } from '../src/sast/ruby-lex.js';
const { CODE, STRING, COMMAND, HEREDOC, COMMENT } = _classes;
import { runApiContractScan, _internals as contractInternals } from '../src/posture/api-contract.js';
const { notInboundReason, normalizeRoutePath, isFixtureContractPath } = contractInternals;
import { scanSSRFCloudMetadata } from '../src/sast/ssrf-cloud-metadata.js';
import { scanSensitiveDataLogging } from '../src/sast/sensitive-data-logging.js';
import { scanModelLoad } from '../src/sast/model-load.js';
import { scanCpp } from '../src/sast/cpp.js';
import { scanCsvInjection } from '../src/sast/csv-injection.js';
import { scanUnboundedRecursion } from '../src/sast/unbounded-recursion.js';
import { scanCodeInjectionMultilang } from '../src/sast/code-injection-multilang.js';
import { scanRust } from '../src/sast/rust.js';
import { confirmBacktracking, _limits } from '../src/sast/redos-confirm.js';
import { _reported as reported, cliRequestTargetEvidence, toolingPathEvidence, constantBindingEvidence } from '../src/sast/input-origin.js';

const withheldOnly = (fs_) => fs_.filter((f) => f.isSanitized === true && f.severity === 'info');
const cmd = (fs_) => fs_.filter((f) => f.id.startsWith('ruby-cmdInjectionStructural') || f.id.startsWith('ruby-backtick') || f.id.startsWith('ruby-systemUser'));

function tree(prefix, files) {
  const dir = fs.realpathSync(mkTestTmp(prefix));
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  return dir;
}
async function scanTree(prefix, files, env = {}) {
  const dir = tree(prefix, files);
  const prev = {};
  for (const [k, v] of Object.entries(env)) { prev[k] = process.env[k]; process.env[k] = v; }
  try {
    const { scan } = await runScan(dir);
    return { dir, scan, findings: normalizeFindings(scan), suppressions: scan.suppressions || [] };
  } finally {
    for (const k of Object.keys(env)) { if (prev[k] === undefined) delete process.env[k]; else process.env[k] = prev[k]; }
  }
}

// ── P0-5 / DET-01: Ruby backticks in text are not commands ───────────────────────────────────────────────────────────

test('ruby lexer: a backtick inside a string, a heredoc body or a comment is not a command literal', () => {
  const src = [
    'raise "found multiple functions named `#{name}`"',
    "puts 'run `make` first'",
    'msg = <<~MSG',
    '  Run `bundle exec #{task}` to fix',
    'MSG',
    '# use `#{x}` here',
    'out = `git log #{ref}`',
    '',
  ].join('\n');
  const lex = lexRuby(src);
  assert.equal(lex.commands.length, 1, 'only the real backtick command is a command literal');
  assert.equal(lex.commands[0].interps[0].expr, 'ref');
  const at = (needle) => lex.ctx[src.indexOf(needle)];
  assert.equal(at('`#{name}`'), STRING);
  assert.equal(at('`make`'), STRING);
  assert.equal(at('`bundle'), HEREDOC);
  assert.equal(at('# use'), COMMENT);
  assert.equal(at('`git log'), COMMAND);
  assert.equal(at('out ='), CODE);
});

test('P0-5: Markdown backticks in a raise message, a heredoc and a comment produce no command finding', () => {
  const formatter = [
    'class Formatter',
    '  def pick(name, list)',
    '    raise "found multiple functions named `#{name}`" if list.size > 1',
    '    warn "no function named `#{name}`; see `#{list.first}` instead"',
    '    text = <<~TEXT',
    '      Changed `#{name}` in the schema. Run `rake db:migrate` and tell #{list.join(", ")}.',
    '    TEXT',
    '    text # `#{name}` is quoted for the chat message',
    '  end',
    'end',
    '',
  ].join('\n');
  assert.deepEqual(cmd(scanRuby('db/notifications/formatter.rb', formatter)), []);
  const pragma = 'def parse(line)\n  raise ArgumentError, "unknown pragma `#{line}`, expected `-- pragma: #{KNOWN.join("|")}`"\nend\n';
  assert.deepEqual(cmd(scanRuby('db/sql_file_migrations/pragma_parser.rb', pragma)), []);
  // a call named inside a string is prose too
  assert.deepEqual(cmd(scanRuby('a.rb', 'puts "then call system(\\"rm #{dir}\\") by hand"\n')), []);
});

test('P0-5: a real backtick command, %x literal and system() with interpolation are still reported, at medium when the origin is unknown', () => {
  const real = cmd(scanRuby('lib/git.rb', 'def log(ref)\n  `git log #{ref}`\nend\n'));
  assert.equal(real.length, 1);
  assert.equal(real[0].line, 2);
  assert.equal(real[0].severity, 'medium');
  assert.equal(real[0].cwe, 'CWE-78');
  assert.equal(real[0].decisiveEvidence.kind, 'value-origin:unknown');
  assert.equal(cmd(scanRuby('lib/git.rb', 'def log(ref)\n  %x(git log #{ref})\nend\n'))[0].severity, 'medium');
  assert.equal(cmd(scanRuby('lib/ls.rb', 'def ls(dir)\n  system("ls #{dir}")\nend\n'))[0].severity, 'medium');
  assert.equal(cmd(scanRuby('lib/ls.rb', "def ls(dir)\n  system('ls ' + dir)\nend\n"))[0].severity, 'medium');
});

test('P0-5: critical only when the value traces to the request; command-line input is high, never critical', () => {
  const ctl = 'class PingController\n  def show\n    host = params[:host]\n    system("ping -c1 #{host}")\n  end\nend\n';
  const req = cmd(scanRuby('app/controllers/ping_controller.rb', ctl)).filter((f) => f.id.startsWith('ruby-cmdInjectionStructural'));
  assert.equal(req.length, 1);
  assert.equal(req[0].severity, 'critical', 'a local assigned from params is request input');
  assert.match(req[0].decisiveEvidence.detail, /params\[:host\]/);
  const cli = cmd(scanRuby('bin/ping.rb', 'target = ARGV[0]\nsystem("ping #{target}")\n'));
  assert.equal(cli[0].severity, 'high');
});

test('P0-5 / DET-01: Integer(x), .to_i and Shellwords.escape sanitise the interpolated value: not reported, recorded as withheld', () => {
  const rerun = [
    'run_id = Integer(ARGV.fetch(0))',
    'out = `gh run rerun #{run_id} --failed`',
    'system("gh run view #{count.to_i}")',
    'system("ls #{Shellwords.escape(dir)}")',
    '',
  ].join('\n');
  const all = cmd(scanRuby('.github/workflows/rerun-checks.rb', rerun));
  assert.deepEqual(reported(all), [], 'nothing is reported');
  assert.equal(withheldOnly(all).length, 3, 'each process call is recorded with its sanitiser');
  assert.match(withheldOnly(all)[0].sanitizerType, /Integer\(ARGV\.fetch\(0\)\)/);
  // control with a different role: the same command without the conversion is reported
  const raw = cmd(scanRuby('.github/workflows/rerun-checks.rb', 'run_id = ARGV.fetch(0)\nout = `gh run rerun #{run_id} --failed`\n'));
  assert.equal(reported(raw).length, 1);
  assert.equal(raw[0].severity, 'high');
});

test('P0-5 / DET-01: a command built from a fixed path stays visible as a low observation with the evidence', () => {
  const gen = 'ROOT = File.expand_path("..", __dir__)\n\ndef generate\n  system("cd #{ROOT} && bin/generate-types")\n  `#{__dir__}/bin/tool --all`\nend\n';
  const out = cmd(scanRuby('scripts/generate_form_types.rb', gen));
  assert.equal(out.length, 2);
  for (const f of out) {
    assert.equal(f.severity, 'low', 'medium or lower');
    assert.equal(f.decisiveEvidence.kind, 'value-origin:fixed');
    assert.match(f.vuln, /^Process call/);
    assert.ok(!f.isSanitized, 'reported, not withheld');
  }
});

test('DET-01: an integer-converted command value reaches the suppression ledger of a real scan, and a real one is still a finding', async () => {
  const r = await scanTree('acc-ruby-', {
    'tools/rerun.rb': 'run_id = Integer(ARGV.fetch(0))\nputs `gh run rerun #{run_id} --failed`\n',
    'lib/runner.rb': 'class Runner\n  def run(ref)\n    `git checkout #{ref}`\n  end\nend\n',
    'lib/notes.rb': 'class Notes\n  def fail!(name)\n    raise "found multiple functions named `#{name}`"\n  end\nend\n',
  });
  const cmds = r.findings.filter((f) => /Command Injection|Process call/.test(f.vuln));
  assert.deepEqual(cmds.map((f) => `${f.file}:${f.line}`), ['lib/runner.rb:3']);
  assert.ok(cmds[0].stableId, 'stableId is populated');
  const led = r.suppressions.filter((s) => s.file === 'tools/rerun.rb' && /^sanitized:ruby-command-value/.test(s.reason));
  assert.equal(led.length, 1, JSON.stringify(r.suppressions));
  assert.match(led[0].reason, /^sanitized:ruby-command-value:.*Integer/);
  assert.equal(led[0].line, 2);
});

test('DET-01: YAML.load is judged by where the document comes from; a repository configuration file is a low observation, never critical', () => {
  const cfg = scanRuby('config/boot.rb', 'settings = YAML.load(File.read(File.join(__dir__, "settings.yml")))\nraw = File.read("config/app.yml")\nmore = YAML.load(raw)\n');
  assert.equal(cfg.length, 2);
  for (const f of cfg) {
    assert.equal(f.severity, 'low');
    assert.equal(f.decisiveEvidence.kind, 'document-origin:config');
  }
  // control: the same loader on the request body is critical
  const req = scanRuby('app/controllers/import_controller.rb', 'class ImportController\n  def create\n    doc = request.body.read\n    YAML.load(doc)\n  end\nend\n');
  assert.ok(req.some((f) => f.severity === 'critical' && f.decisiveEvidence.kind === 'document-origin:request'));
  // an unexplained document is reported, below critical
  const unk = scanRuby('lib/loader.rb', 'def load(doc)\n  YAML.load(doc)\nend\n');
  assert.equal(unk[0].severity, 'high');
});

// ── P0-7 / DET-04: the contract is compared with inbound routes only ───────────────────────────────────────────────

const OPENAPI_USERS = [
  'openapi: 3.0.0',
  'info: { title: app, version: "1" }',
  'paths:',
  '  /users:',
  '    get: { responses: { "200": { description: ok } } }',
  '  /users/{id}:',
  '    get: { responses: { "200": { description: ok } } }',
  '',
].join('\n');
const EXPRESS_APP = [
  "const express = require('express');",
  'const app = express();',
  "app.get('/users', (req, res) => res.json([]));",
  "app.get('/users/:id', (req, res) => res.json({}));",
  "app.post('/admin/reindex', (req, res) => res.json({ ok: true }));",
  'app.listen(3000);',
  '',
].join('\n');
const contractFindings = (fs_) => fs_.filter((f) => f.family === 'api-contract');

test('P0-7: an Express app with a matching OpenAPI file reports its one undeclared route once, with the right verb and a repository-relative path', async () => {
  const r = await scanTree('acc-contract-', { 'openapi.yaml': OPENAPI_USERS, 'server.js': EXPRESS_APP });
  const cf = contractFindings(r.findings);
  assert.equal(cf.length, 1, JSON.stringify(cf.map((f) => f.vuln)));
  assert.match(cf[0].vuln, /^Route POST \/admin\/reindex is implemented but not declared/);
  assert.equal(cf[0].file, 'server.js');
  assert.equal(cf[0].line, 5);
  assert.ok(cf[0].stableId, 'stableId is populated');
  for (const f of r.findings) assert.ok(!path.isAbsolute(String(f.file || '')), `relative path: ${f.file}`);
  assert.ok(!JSON.stringify(cf).includes(r.dir), 'no absolute host path anywhere in the contract findings');
});

test('P0-7: an outbound client URL constant that starts with /api/ is not an implemented route', async () => {
  const client = [
    "const BASE = 'https://support.example.com';",
    "const TICKETS_PATH = '/api/v2/tickets';",
    "const USERS_PATH = '/api/v2/users/search';",
    'export async function createTicket(http, body) {',
    '  return http.post(BASE + TICKETS_PATH, body);',
    '}',
    'export async function findUser(http, q) {',
    "  return http.get(BASE + USERS_PATH + '?query=' + encodeURIComponent(q));",
    '}',
    '',
  ].join('\n');
  const r = await scanTree('acc-client-', {
    'openapi.yaml': OPENAPI_USERS,
    'server.js': EXPRESS_APP.replace("app.post('/admin/reindex', (req, res) => res.json({ ok: true }));\n", ''),
    'src/Client/support.js': client,
    'docs/api.md': 'Call `"/api/v2/tickets"` to open a ticket.\n',
    'nix/service.nix': '{ healthCheck = "/api/health"; }\n',
  });
  assert.deepEqual(contractFindings(r.findings), []);
  assert.ok(!(r.scan.routes || []).some((x) => String(x.path).startsWith('/api/')), 'a string literal is not a route declaration');
});

test('DET-04: a registered route against a matching and a mismatched contract', () => {
  const routes = [
    { method: 'GET', path: '/users', file: 'server.js', line: 3, framework: 'Express' },
    { method: 'GET', path: '/users/:id', file: 'server.js', line: 4, framework: 'Express' },
  ];
  const match = tree('acc-match-', { 'openapi.yaml': OPENAPI_USERS });
  assert.deepEqual([...runApiContractScan(match, routes)], [], 'matching contract: `/users/:id` is `/users/{id}`, nothing to report');
  // one route the contract lacks: reported; a contract that declares none of the routes is not this code's contract
  const drift = [...runApiContractScan(match, [...routes, { method: 'DELETE', path: '/users/:id', file: 'server.js', line: 9, framework: 'Express' }])];
  assert.deepEqual(drift.map((f) => f.vuln), ['Route DELETE /users/:id is implemented but not declared in the API contract']);
  const mismatch = tree('acc-mismatch-', { 'openapi.yaml': 'openapi: 3.0.0\npaths:\n  /pets:\n    get: {}\n  /pets/{id}:\n    get: {}\n' });
  const out = runApiContractScan(mismatch, routes);
  assert.deepEqual([...out], [], 'under 10% of the extracted routes are declared: the comparison is not run');
  assert.equal(out.notes.length, 1, 'said once');
  assert.equal(out.notes[0].message, 'no applicable contract found');
});

test('P0-7 item 4: a mismatched contract yields no finding in a real scan and one ledger line', async () => {
  const r = await scanTree('acc-nocontract-', { 'openapi.yaml': 'openapi: 3.0.0\npaths:\n  /pets:\n    get: {}\n', 'server.js': EXPRESS_APP });
  assert.deepEqual(contractFindings(r.findings), []);
  const notes = r.suppressions.filter((s) => /no applicable contract found/.test(s.reason));
  assert.equal(notes.length, 1);
});

test('P0-7 item 3: a contract under test, tests, fixtures, examples or testdata is not a contract, in any language', () => {
  for (const rel of ['test/openapi.yaml', 'tests/api/openapi.json', 'pkg/fixtures/swagger.json', 'examples/petstore/openapi.yaml', 'internal/testdata/openapi.yaml']) assert.equal(isFixtureContractPath(rel), true, rel);
  assert.equal(isFixtureContractPath('api/openapi.yaml'), false);
  const routes = [{ method: 'GET', path: '/users', file: 'server.js', line: 3, framework: 'Express' }, { method: 'POST', path: '/x', file: 'server.js', line: 5, framework: 'Express' }];
  const fixture = tree('acc-fixture-', { 'packages/compiler/test/fixtures/openapi.yaml': OPENAPI_USERS });
  assert.deepEqual([...runApiContractScan(fixture, routes)], []);
  // the same file where a contract lives is read
  const real = tree('acc-real-', { 'api/openapi.yaml': OPENAPI_USERS });
  assert.equal([...runApiContractScan(real, routes)].filter((f) => f.subfamily === 'undocumented-endpoint').length, 1);
});

test('DET-04: only an inbound registration with a method and a path is compared', () => {
  const ok = { method: 'POST', path: '/orders', file: 'src/server/orders.ts', line: 4, framework: 'Express' };
  assert.equal(notInboundReason(ok), null);
  assert.match(notInboundReason({ ...ok, framework: 'API' }), /framework/);
  assert.match(notInboundReason({ ...ok, framework: undefined }), /framework/);
  assert.match(notInboundReason({ ...ok, method: '' }), /method/);
  assert.match(notInboundReason({ ...ok, file: 'src/Client/Orders.hs' }), /client/);
  assert.match(notInboundReason({ ...ok, file: 'lib/billing/ApiClient.ts' }), /client/);
  assert.match(notInboundReason({ ...ok, file: 'lib/links/LinkBuilder.ts' }), /link builder/);
  assert.match(notInboundReason({ ...ok, file: 'ops/readiness_probe.py' }), /probe/);
  assert.match(notInboundReason({ ...ok, file: 'docs/api.md' }), /documentation/);
  assert.match(notInboundReason({ ...ok, file: 'nix/module.nix' }), /package expression/);
  assert.equal(normalizeRoutePath('/users/:id/'), '/users/{}');
  assert.equal(normalizeRoutePath('/users/<int:id>'), normalizeRoutePath('/users/{userId}'));
  assert.equal(normalizeRoutePath('users?x=1'), '/users');
});

test('P0-7 item 5: a contract route with no handler names the contract by its repository-relative path', () => {
  const dir = tree('acc-rel-', { 'api/openapi.yaml': OPENAPI_USERS });
  const out = [...runApiContractScan(dir, [{ method: 'GET', path: '/users', file: path.join(dir, 'server.js'), line: 3, framework: 'Express' }, { method: 'PUT', path: '/y', file: 'server.js', line: 7, framework: 'Express' }])];
  assert.ok(out.length >= 2);
  for (const f of out) assert.ok(!path.isAbsolute(f.file) && !f.file.includes(dir), f.file);
  assert.ok(out.some((f) => f.subfamily === 'undeclared-route' && f.file === 'api/openapi.yaml'));
});

test('P1-6 SSRF in a real scan: `ARGV.fetch(0)` in a command-line script is not a request forgery; it is ledgered with the reason', async () => {
  const r = await scanTree('acc-cli-', {
    'tools/rerun.rb': 'run_id = Integer(ARGV.fetch(0))\nputs `gh run rerun #{run_id} --failed`\n',
    'src/proxy.js': "const express = require('express');\nconst app = express();\napp.get('/p', (req, res) => { fetch(req.query.url).then((x) => x.text()).then((t) => res.json({ t })); });\n",
  });
  assert.deepEqual(r.findings.filter((f) => f.file === 'tools/rerun.rb' && f.cwe === 'CWE-918'), []);
  const led = r.suppressions.filter((s) => s.file === 'tools/rerun.rb' && /^sanitized:cli-argument/.test(s.reason));
  assert.equal(led.length, 1, JSON.stringify(r.suppressions.filter((s) => s.file === 'tools/rerun.rb')));
  // control: a request value as the destination, in a server, is still server-side request forgery
  assert.ok(r.findings.some((f) => f.file === 'src/proxy.js' && f.cwe === 'CWE-918'), JSON.stringify(r.findings.map((f) => `${f.file}:${f.cwe}`)));
});

// ── P1-6 / DET-07: a claim about an outside value needs one ─────────────────────────────────────────────────────────

test('P1-6 SSRF: a constant metadata URL is the intended client (withheld, fixed destination); a request-shaped one is reported', () => {
  const own = scanSSRFCloudMetadata('src/identity.py', 'METADATA_URL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"\n\ndef my_role():\n    return requests.get(METADATA_URL, timeout=2).text\n');
  assert.deepEqual(reported(own), []);
  assert.equal(withheldOnly(own).length, 1);
  assert.equal(own[0].decisiveEvidence.kind, 'fixed-http-destination');
  const forged = scanSSRFCloudMetadata('src/proxy.js', "app.get('/m', (req, res) => {\n  fetch(`http://169.254.169.254/latest/${req.query.path}`).then((r) => r.text()).then((t) => res.send(t));\n});\n");
  assert.equal(reported(forged).length, 1);
  assert.equal(forged[0].decisiveEvidence.kind, 'request-influenced-destination');
  assert.equal(forged[0].cwe, 'CWE-918');
});

test('P1-6 SSRF: a destination read from the command line in a script that handles no request is not a server-side request', () => {
  const f = { vuln: 'SSRF', cwe: 'CWE-918', file: 'scripts/submit.rb', line: 4, source: { label: 'ARGV', snippet: 'application_id = ARGV[0]' } };
  const script = "require 'net/http'\napplication_id = ARGV[0]\nhttp = Net::HTTP.new('api.example.com', 443)\nhttp.get(\"/v1/applications/#{application_id}\")\n";
  assert.equal(cliRequestTargetEvidence(f, script).kind, 'cli-argument');
  // controls: a request source, a file that handles requests, another weakness
  assert.equal(cliRequestTargetEvidence({ ...f, source: { label: 'req.query.url' } }, script), null);
  assert.equal(cliRequestTargetEvidence(f, "require 'sinatra'\nget '/x' do\n  Net::HTTP.get(URI(params[:u]))\nend\n"), null);
  assert.equal(cliRequestTargetEvidence({ ...f, vuln: 'Command Injection', cwe: 'CWE-78' }, script), null);
});

test('P1-6 PII logging: email.team and address.port are not personal data; user.email and a postal address are', () => {
  const src = [
    "logger.info('sending digest', email.team);",
    "console.log('listening on', address.port);",
    "logger.info('signed in', user.email);",
    "console.log('shipping to', address.street);",
    'logger.info({ email });',
    '',
  ].join('\n');
  const out = scanSensitiveDataLogging('src/mailer.ts', src);
  assert.deepEqual(reported(out).map((f) => f.line).sort(), [3, 4, 5]);
  const held = withheldOnly(out);
  assert.deepEqual(held.map((f) => f.line).sort(), [1, 2]);
  assert.match(held.find((f) => f.line === 1).decisiveEvidence.detail, /email\.team is the team/);
  assert.match(held.find((f) => f.line === 2).decisiveEvidence.detail, /address\.port is the port/);
});

test('P1-6 path traversal: a path from a deployment variable in a script is not reported; a request value under the same root is', async () => {
  const r = await scanTree('acc-path-', {
    'scripts/sync.py': "import os\n\ndef read_manifest():\n    p = os.environ['TARGET_ROOT'] + '/manifest.json'\n    return open(p).read()\n",
    'src/app.py': "import os\nfrom flask import Flask, request\napp = Flask(__name__)\nROOT = os.environ['DATA_ROOT']\n\n@app.route('/f')\ndef f():\n    return open(os.path.join(ROOT, request.args.get('name'))).read()\n",
  }, { AGENTIC_SECURITY_DEEP: '1', AGENTIC_SECURITY_DEEP_IN_CI: '1' });
  const pt = r.findings.filter((f) => f.cwe === 'CWE-22');
  assert.deepEqual(pt.map((f) => f.file), ['src/app.py'], JSON.stringify(pt.map((f) => `${f.file}:${f.line}:${f.vuln}`)));
});

test('P1-6 joblib.load: a constant or configured path is a low review item with the evidence; a request path keeps its rating', () => {
  const src = "import joblib\nfrom flask import request\nMODEL_PATH = 'models/classifier.joblib'\n\ndef load_default():\n    return joblib.load(MODEL_PATH)\n\ndef load_any():\n    return joblib.load(request.args.get('path'))\n";
  const out = scanModelLoad('src/model.py', src);
  const byLine = Object.fromEntries(out.map((f) => [f.line, f]));
  assert.equal(byLine[6].severity, 'low');
  assert.equal(byLine[6].decisiveEvidence.kind, 'configured-file-path');
  assert.match(byLine[6].vuln, /configured path/);
  assert.equal(byLine[9].severity, 'high');
  assert.equal(byLine[9].decisiveEvidence, undefined);
});

test('P1-6 memcpy: a compile-time length is not externally controlled; a length read at run time still is', () => {
  const src = [
    '#include <cstring>',
    '#include <unistd.h>',
    'static const size_t kBlockSize = 64;',
    'void fill(char *dst, const char *src) {',
    '  memcpy(dst, src, kBlockSize);',
    '}',
    'void net(char *dst, const char *src, int fd) {',
    '  size_t pkt_len = 0;',
    '  read(fd, &pkt_len, sizeof(pkt_len));',
    '  memcpy(dst, src, pkt_len);',
    '}',
    '',
  ].join('\n');
  const out = scanCpp('src/copy.cpp', src).filter((f) => f.id.startsWith('cpp-memcpy-usersz'));
  assert.deepEqual(reported(out).map((f) => f.line), [10]);
  assert.equal(reported(out)[0].severity, 'high');
  const held = withheldOnly(out);
  assert.equal(held.length, 1);
  assert.equal(held[0].line, 5);
  assert.equal(held[0].decisiveEvidence.kind, 'constant-copy-length');
  assert.match(held[0].decisiveEvidence.detail, /kBlockSize = 64/);
});

test('P1-6 CSV injection: a script writing fields it generated is withheld; a request value written to a cell is reported', () => {
  const script = "import csv\n\ndef export(stats):\n    with open('out.csv', 'w') as fh:\n        w = csv.writer(fh)\n        for row in stats:\n            w.writerow([row.name, row.total])\n";
  const gen = scanCsvInjection('reporting/export_stats.py', script);
  assert.deepEqual(reported(gen), []);
  assert.equal(withheldOnly(gen)[0].decisiveEvidence.kind, 'generated-csv-field');
  const view = "import csv\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/export', methods=['POST'])\ndef export():\n    w = csv.writer(open('/tmp/o.csv', 'w'))\n    w.writerow([request.form.get('name'), request.form.get('note')])\n    return 'ok'\n";
  const real = scanCsvInjection('src/export_view.py', view);
  assert.equal(reported(real).length, 1);
  assert.equal(real[0].line, 8);
});

const PARSER_PY = "def parse(text, i):\n    out = []\n    while i < len(text):\n        ch = text[i]\n        if ch == '(':\n            sub, i = parse(text, i + 1)\n            out.append(sub)\n        elif ch == ')':\n            return out, i + 1\n        else:\n            out.append(ch)\n            i += 1\n    return out, i\n";

test('P1-6 recursion: a parser under experimental/, scripts/, tools/ or bench/ parses the project\'s own text; the same parser in the application is reported', () => {
  for (const dir of ['experimental', 'scripts', 'tools', '.storybook']) {
    const out = scanUnboundedRecursion(`${dir}/parse.py`, PARSER_PY);
    assert.deepEqual(reported(out), [], dir);
    assert.equal(withheldOnly(out).length, 1, dir);
    assert.equal(out[0].decisiveEvidence.kind, 'tooling-path');
  }
  assert.deepEqual(reported(scanUnboundedRecursion('bench/parse.py', PARSER_PY)), [], 'bench code is not reported either');
  const app = scanUnboundedRecursion('src/parse.py', PARSER_PY);
  assert.equal(reported(app).length, 1);
  assert.equal(app[0].severity, 'medium');
  assert.equal(toolingPathEvidence('src/tooling_report.py'), null, 'a word inside a file name is not a tooling directory');
});

test('P1-6 vm.Script: constant code in a Storybook file is withheld; request code is reported, at the line where the code enters', () => {
  const story = "import vm from 'vm';\nconst TEMPLATE_SOURCE = 'module.exports = function render() { return 1; }';\nexport function compile() {\n  const script = new vm.Script(TEMPLATE_SOURCE);\n  return script.runInNewContext({ module: {} });\n}\n";
  const s = scanCodeInjectionMultilang('.storybook/emailStories.ts', story);
  assert.deepEqual(reported(s), []);
  assert.equal(withheldOnly(s).length, 1, 'the compile and the run are one site, recorded once');
  assert.equal(s[0].line, 4);
  assert.equal(s[0].decisiveEvidence.kind, 'constant-code');
  // the same constant outside a tooling path is still constant
  assert.deepEqual(reported(scanCodeInjectionMultilang('src/render.ts', story)), []);
  const handler = "import vm from 'vm';\nexport function run(req, res) {\n  const script = new vm.Script(req.body.code);\n  res.send(String(script.runInNewContext({})));\n}\n";
  const h = scanCodeInjectionMultilang('src/run.ts', handler);
  assert.deepEqual(reported(h).map((f) => f.line), [3], 'one finding, at the constructor: the context argument of runInNewContext is not code');
  assert.equal(h[0].severity, 'critical');
  assert.ok(constantBindingEvidence(story, 'TEMPLATE_SOURCE'));
  assert.equal(constantBindingEvidence('let x = "a";\nx = req.body.x;\n', 'x'), null, 'a name assigned twice is not a constant');
  // a zero-initialised length that a read fills in through its address is a variable (the replay corpus entry that pins this)
  assert.equal(constantBindingEvidence('size_t user_len = 0;\nrecv(fd, &user_len, sizeof(user_len), 0);\nmemcpy(dst, src, user_len);\n', 'user_len'), null);
  assert.equal(constantBindingEvidence('size_t n = 0;\nmemcpy(dst, src, n);\n', 'n'), null, 'a plain numeric initialiser is not a declared constant');
  assert.ok(constantBindingEvidence('static const size_t kBlockSize = 64;\n', 'kBlockSize'));
});

test('P1-6 vm.Script in a real scan: the story yields no finding and two ledger lines; the handler yields one finding naming every detector', async () => {
  const r = await scanTree('acc-vm-', {
    '.storybook/emailStories.ts': "import vm from 'vm';\nconst TEMPLATE_SOURCE = 'module.exports = function render() { return 1; }';\nexport function compile() {\n  const script = new vm.Script(TEMPLATE_SOURCE);\n  return script.runInNewContext({ module: {} });\n}\n",
    'src/run.ts': "import vm from 'vm';\nimport express from 'express';\nconst app = express();\napp.post('/run', (req, res) => {\n  const script = new vm.Script(req.body.code);\n  res.json({ out: String(script.runInNewContext({})) });\n});\n",
  });
  assert.deepEqual(r.findings.filter((f) => f.file === '.storybook/emailStories.ts' && f.cwe === 'CWE-94'), []);
  assert.ok(r.suppressions.filter((s) => s.file === '.storybook/emailStories.ts' && /constant-code/.test(s.reason)).length >= 1);
  const vm94 = r.findings.filter((f) => f.file === 'src/run.ts' && f.cwe === 'CWE-94');
  assert.equal(vm94.length, 1, JSON.stringify(vm94.map((f) => `${f.line}:${f.vuln}`)));
  assert.equal(vm94[0].line, 5);
  assert.ok(vm94[0].corroboration.by.length >= 2, JSON.stringify(vm94[0].corroboration));
  assert.ok(vm94[0].stableId);
});

test('P1-6 Rust Command: separate arguments with a constant in a tool are withheld; a request value formatted into an argument is reported', () => {
  const tool = 'use std::process::Command;\nconst PROFILE: &str = "release";\nfn build() {\n    Command::new("cargo").arg("build").arg(format!("--profile={}", PROFILE)).status().unwrap();\n}\n';
  for (const fp of ['tools/runner.rs', 'src/build_info.rs']) {
    const t = scanRust(fp, tool).filter((f) => f.id.startsWith('rust-cmd-arg-format'));
    assert.deepEqual(reported(t), [], fp);
    assert.equal(withheldOnly(t).length, 1, fp);
    assert.equal(t[0].decisiveEvidence.kind, 'separate-process-arguments');
  }
  const handler = 'use actix_web::{web, HttpResponse};\nuse std::process::Command;\nasync fn convert(q: web::Query<Params>) -> HttpResponse {\n    Command::new("convert").arg(format!("--size={}", q.size)).status().unwrap();\n    HttpResponse::Ok().finish()\n}\n';
  const h = scanRust('src/handler.rs', handler).filter((f) => f.id.startsWith('rust-cmd-arg-format'));
  assert.equal(reported(h).length, 1);
  assert.equal(h[0].severity, 'high');
});

test('P1-6 ReDoS: an ambiguous group in tail position, or with nothing after it that can fail, is not confirmed; a failing suffix is', () => {
  for (const p of [String.raw`^v(\d+\.)*(\d+)*`, String.raw`^foo(a+)+`, String.raw`^[\w.]+@([\w-]+\.)+[\w-]+$`]) {
    const c = confirmBacktracking(p);
    assert.equal(c.status, 'not-confirmed', p);
    assert.match(c.detail, /tail position|no generated input/);
  }
  for (const p of [String.raw`^foo(a+)+$`, String.raw`^(\w+\s?)+$`, String.raw`(x+x+)+y`]) {
    const c = confirmBacktracking(p);
    assert.equal(c.status, 'confirmed', p);
    assert.ok(c.attack.pump.length > 0);
  }
  assert.equal(confirmBacktracking('(?<=a').status, 'not-executable');
});

test('P1-6 ReDoS: the timing experiment has a hard time cap', () => {
  // (a|a)+$ doubles per character: uncapped, 60 characters would run for years
  const t0 = Date.now();
  const c = confirmBacktracking(String.raw`^(a|a|aa)+$`);
  const ms = Date.now() - t0;
  assert.equal(c.status, 'confirmed');
  assert.ok(ms < _limits.CAP_MS + 1500, `stopped within the cap: ${ms} ms`);
  assert.ok(_limits.CAP_MS <= 500);
});

test('P1-6 ReDoS in a real scan: confirmed and rated by input origin; the tail-position pattern is ledgered, not reported', async () => {
  const r = await scanTree('acc-redos-', {
    'src/validate.js': "const express = require('express');\nconst app = express();\nconst WORDS = /^(\\w+\\s?)+$/;\nconst VERSION = /^v(\\d+\\.)*(\\d+)*/;\napp.get('/v', (req, res) => res.json({ ok: WORDS.test(req.query.q) && VERSION.test(req.query.v) }));\n",
    'lib/format.js': 'const WORDS = /^(\\w+\\s?)+$/;\nmodule.exports = (s) => WORDS.test(s);\n',
  });
  const redos = r.findings.filter((f) => /ReDoS/.test(f.vuln));
  const at = Object.fromEntries(redos.map((f) => [`${f.file}:${f.line}`, f]));
  assert.deepEqual(Object.keys(at).sort(), ['lib/format.js:1', 'src/validate.js:3']);
  assert.equal(at['src/validate.js:3'].severity, 'medium', 'the file handles requests');
  assert.equal(at['lib/format.js:1'].severity, 'low', 'no request input found');
  assert.equal(at['src/validate.js:3'].decisiveEvidence.kind, 'redos-confirmed-by-timing');
  const led = r.suppressions.filter((s) => s.file === 'src/validate.js' && /redos-not-confirmed/.test(s.reason));
  assert.equal(led.length, 1);
  assert.equal(led[0].line, 4);
});

// ── P2-3 / REP-02: one finding per defect ─────────────────────────────────────────────────────────────────────────────

test('P2-3: two detectors on one line for one weakness are one finding that names both; no two findings share rule, file and line', async () => {
  const r = await scanTree('acc-dedupe-', {
    'src/adapter.ts': 'export function makeSessionToken() {\n  const token = Math.random().toString(36).slice(2);\n  return token;\n}\n',
    'src/text.rs': 'pub fn as_str(bytes: &[u8]) -> &str {\n    unsafe { std::mem::transmute::<&[u8], &str>(bytes) }\n}\n',
    'openapi.yaml': OPENAPI_USERS,
    'server.js': EXPRESS_APP,
  });
  const rng = r.findings.filter((f) => f.file === 'src/adapter.ts' && f.line === 2);
  assert.equal(rng.length, 1, JSON.stringify(rng.map((f) => f.vuln)));
  assert.ok(rng[0].corroboration.by.length >= 2, JSON.stringify(rng[0].corroboration));
  assert.ok(rng[0].corroboration.rules.length >= 2, 'both rule titles are kept');
  assert.ok(Array.isArray(rng[0].mergedFrom) && rng[0].mergedFrom.length >= 1, 'the absorbed finding stays linked');
  assert.equal(rng[0].mergedFrom[0].file, 'src/adapter.ts');
  assert.equal(rng[0].mergedFrom[0].line, 2);
  assert.ok(rng[0].stableId, 'stableId is populated on the survivor');
  assert.equal(rng[0].severity, 'medium', 'the merge keeps the more severe report');

  const mem = r.findings.filter((f) => f.file === 'src/text.rs' && f.line === 2);
  assert.equal(mem.length, 1, JSON.stringify(mem.map((f) => f.vuln)));
  assert.ok(mem[0].corroboration.rules.length >= 2);
  assert.ok(mem[0].stableId);

  const seen = new Map();
  for (const f of r.findings) {
    if (!f.line) continue;
    const k = `${f.vuln}|${f.file}|${f.line}`;
    assert.ok(!seen.has(k), `duplicate ${k}`);
    seen.set(k, f);
  }
  assert.equal(contractFindings(r.findings).length, 1, 'the contract finding appears once');
});

test('REP-02: two different weaknesses at one site stay two findings and name each other', async () => {
  const r = await scanTree('acc-site-', {
    'src/app.js': "const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\napp.get('/x', (req, res) => { exec('ping ' + req.query.host, (e, out) => res.send('<p>' + req.query.host + out + '</p>')); });\n",
  });
  const site = r.findings.filter((f) => f.file === 'src/app.js' && f.line === 4);
  const cwes = new Set(site.map((f) => f.cwe));
  assert.ok(cwes.has('CWE-78'), JSON.stringify(site.map((f) => `${f.cwe}:${f.vuln}`)));
  assert.ok(cwes.size >= 2, 'the command injection and the other weakness are separate findings');
  const cmdi = site.find((f) => f.cwe === 'CWE-78');
  assert.ok(Array.isArray(cmdi.relatedAtSite) && cmdi.relatedAtSite.length >= 1);
  assert.ok(cmdi.relatedAtSite.every((x) => x.cwe !== 'CWE-78'), 'cross-referenced, not conflated');
  for (const f of site) assert.ok(f.stableId, `stableId on ${f.vuln}`);
  assert.equal(new Set(site.map((f) => f.cwe)).size, site.length, 'one finding per weakness class at the site');
});
