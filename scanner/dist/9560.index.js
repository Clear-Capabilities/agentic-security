import * as __WEBPACK_EXTERNAL_MODULE_node_http_b674be28__ from "node:http";
import "node:dns";
export const __webpack_esm_id__ = 9560;
export const __webpack_esm_ids__ = [5099,8218,8752,9390,9560];
export const __webpack_esm_modules__ = {

/***/ 39316
(module, __unused_webpack_exports, __webpack_require__) {

var x = (y) => {
	var x = {}; __webpack_require__.d(x, y); return x
} 
var y = (x) => (() => (x))
module.exports = x({ ["createServer"]: () => (__WEBPACK_EXTERNAL_MODULE_node_http_b674be28__.createServer) });

/***/ },

/***/ 47816
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {


// EXPORTS
__webpack_require__.d(__webpack_exports__, {
  e: () => (/* binding */ createToolGate)
});

// UNUSED EXPORTS: featureEnabledByOperator

// EXTERNAL MODULE: ./src/posture/assurance/config.js
var config = __webpack_require__(90385);
// EXTERNAL MODULE: ./src/mcp/redact.js
var redact = __webpack_require__(83468);
// EXTERNAL MODULE: ./src/llm-validator/redact.js
var llm_validator_redact = __webpack_require__(65388);
;// ./src/capabilities/secrets.js
// One secret scrubber for the capability layer: provider-shaped credentials
// (mcp/redact.js, which is the list the scanner's own detector mirrors), then
// assignment, bearer, connection-string and high-entropy-literal shapes
// (llm-validator/redact.js). Pure. The count is of replacements made, so a
// caller can ask "did this text carry a secret" without keeping the secret.



/**
 * True when the text carries a provider-shaped credential or a quoted credential
 * assignment. The high-entropy-literal heuristic is deliberately NOT used here:
 * an argument list is mostly paths and scripts, and refusing every long quoted
 * path would make the policy unusable. Scrubbing for output and logs (below) is
 * allowed to be broader than refusing an argument.
 */
function detectSecretShapes(text) {
  return typeof text === 'string' && (0,redact/* redactSecretShapes */.Kb)(text).redactions > 0;
}

function scrubSecretText(text) {
  if (typeof text !== 'string' || !text) return { text: typeof text === 'string' ? text : '', redactions: 0 };
  const a = (0,redact/* redactSecretShapes */.Kb)(text);
  let b;
  try { b = (0,llm_validator_redact/* redactSecrets */.f)(a.text); } catch { return { text: '[unprintable]', redactions: a.redactions + 1 }; }
  return { text: b.text, redactions: a.redactions + b.redactions };
}

;// ./src/capabilities/reasons.js
// Policy reason codes (X-501.AC03). A decision carries a code from this closed
// table and the fixed sentence beside it, never text built from the request. The
// request (a path, an argument, a host) can carry attacker-chosen content, and a
// decision is logged, put in receipts and shown to a worker, so nothing from the
// request may reach the reason. The only request-derived field of a decision is
// `subject`, which is sanitized and length-capped (`sanitizeSubject`).


const REASONS = Object.freeze({
  allowed: 'the action is inside the declared capability scope',
  'no-grant': 'no capability of this kind is declared for the task',
  'binding-mismatch': 'the request is not bound to this task, repository revision and policy version',
  'unknown-action': 'the action kind is not recognized',
  'invalid-manifest': 'the capability manifest is invalid',
  'scope-expansion': 'the request would widen the capability scope granted by the parent task',
  'path-invalid': 'the path is not an absolute, well-formed path',
  'path-traversal': 'the path escapes the declared roots through parent-directory segments',
  'symlink-escape': 'the path resolves outside the declared roots through a symbolic link',
  'outside-roots': 'the path is outside every declared root',
  'protected-path': 'the path is protected from tasks (keys, sealed labels, evidence, credentials)',
  'executable-not-absolute': 'the executable must be an absolute path; names are not resolved through a search path',
  'executable-unresolvable': 'the executable does not exist or is not a regular executable file',
  'executable-in-writable-root': 'the executable lives in a writable root, so the task could replace it',
  'command-not-listed': 'the executable is not a declared command',
  'args-invalid': 'the argument list is not an array of plain strings within the size limits',
  'args-not-permitted': 'the arguments are not permitted for this declared command',
  'secret-in-argument': 'an argument contains secret material; arguments are visible to every process',
  'interpreter-blocked': 'the executable is a shell or language interpreter and is not declared as a scoped interpreter',
  'interpreter-args-unpinned': 'a scoped interpreter must be declared with its exact argument list',
  'host-invalid': 'the destination host is not a well-formed host name or address',
  'port-invalid': 'the destination port is not valid',
  'destination-not-declared': 'the destination is not a declared network destination',
  'port-not-declared': 'the destination host is declared but not on this port',
  'scheme-not-declared': 'the destination is declared but not for this scheme',
  'dns-private-address': 'the host name resolves to a loopback, private, link-local or metadata address that was not declared',
  'dns-changed': 'the host name resolves to addresses outside the pinned set',
  'payload-too-large': 'the outbound payload exceeds the mediated size limit',
  'payload-uninspectable': 'the outbound payload is binary and cannot be filtered for secrets',
  'tool-not-declared': 'the tool is not a declared tool action',
  'delegation-not-allowed': 'the task is not allowed to delegate',
  'delegation-depth': 'the delegation depth limit is reached',
  'resource-limit-exceeded': 'the request exceeds a declared resource limit',
  'tool-unclassified': 'the tool has no declared capability classification, so it cannot be checked and is refused',
  'identity-missing': 'no current task identity is bound to this server, so a mutating or externally communicating tool is refused',
  'identity-spoofed': 'the request names a task identity other than the one this server is bound to',
  'retry-limit': 'the same action was denied the permitted number of times in this policy version and stays blocked',
  'task-halted': 'the task reached its denial budget and is halted until an operator changes the policy',
});

const REASON_CODES = Object.freeze(Object.keys(REASONS));

function reasonText(code) {
  return Object.prototype.hasOwnProperty.call(REASONS, code) ? REASONS[code] : REASONS['unknown-action'];
}

/**
 * The one request-derived field of a decision. Control characters are removed,
 * secret-shaped material is redacted and the length is capped, so the field is
 * safe to log and to show to the worker that made the request.
 */
function sanitizeSubject(value, max = 160) {
  let s = typeof value === 'string' ? value : JSON.stringify(value) ?? '';
  s = s.replace(/[\u0000-\u001f\u007f]/g, ' ');
  try { s = scrubSecretText(s).text; } catch { s = '[unprintable]'; }
  if (s.length > max) s = `${s.slice(0, max)}...`;
  return s || '(empty)';
}

;// ./src/capabilities/tool-registry.js
// The capability classification of every registered MCP tool (X-505.AC01).
//
// A tool that writes, runs a project command or reaches the network must say so,
// and the gate (tool-gate.js) checks what it declares before the handler runs. A
// tool that is not in this table is refused when the gate is active
// (`tool-unclassified`), so adding a tool to the MCP registry without classifying
// it fails closed and fails a test (test/capabilities/tools.test.js compares this
// table with the registry in both directions).
//
//   effect    'read'      reads local state only
//             'mutating'  writes project or agent state, or runs project code
//             'external'  reaches, or may reach, the network through a package
//                         manager or another tool the server process runs
//   requires  the capability checks made before the handler:
//               'tool'               the tool is a declared tool action
//               'write:sessionRoot'  the session root is inside a declared write root
//
// What this table does NOT do: it does not route a tool's own file or network
// activity through the capability runner. A tool runs in the MCP server process;
// the decision is made at the tool boundary, so it is policy (`in-process-policy`),
// never enforced isolation, and the report says so.
const read = (note) => Object.freeze({ effect: 'read', requires: Object.freeze(['tool']), note });
const mutating = (note, extra = []) => Object.freeze({ effect: 'mutating', requires: Object.freeze(['tool', 'write:sessionRoot', ...extra]), note });
const external = (note, extra = []) => Object.freeze({ effect: 'external', requires: Object.freeze(['tool', ...extra]), note });

const TOOL_CAPABILITIES = Object.freeze({
  scan_diff: read('scans files in memory'),
  query_taint: read('reads the last verified scan'),
  explain_finding: read('reads the last verified scan'),
  find_rule_module: read('reads scanner source names'),
  read_scratchpad: read('reads the agent scratchpad'),
  read_agents_memory: read('reads the continual-learning file'),
  lookup_cve: read('reads the local advisory caches'),
  query_triage_memory: read('reads past triage decisions'),
  query_findings_memory: read('reads accumulated scan memory'),
  query_cache_telemetry: read('reads the session transcript statistics'),
  synthesize_fix: read('returns a stored patch'),
  dataflow_get_graph: read('reads the signed graph artifact'),
  dataflow_get_node: read('reads the signed graph artifact'),
  dataflow_get_edge: read('reads the signed graph artifact'),
  dataflow_get_flow: read('reads the signed graph artifact'),
  invariant_scenario_export: read('builds a read-only scenario export from a supplied contract, confined to the session root'),
  repair_plan: read('builds a repair contract from a finding and an application profile, confined to the session root; executes nothing'),
  portfolio_progress: read('builds a read-only progress view from a portfolio store, ledger and optional inputs, confined to the session root'),
  apply_fix: mutating('writes verified patches into the project'),
  verify_fix: mutating('runs the project linter and tests and appends fix metrics'),
  prove_finding: mutating('runs a reproducer in the confined proof environment and writes a proof record'),
  prove_fix: mutating('replays the original exploit against a copy of the patched sources and runs the project tests; writes nothing to the project'),
  append_scratchpad: mutating('writes under the agent scratchpad'),
  append_agents_memory: mutating('appends to the continual-learning file'),
  synthesize_sca_upgrade: external('runs a package manager dry-run, which may reach a registry'),
  apply_sca_upgrade: external('runs the package manager and the project tests and rewrites manifests', ['write:sessionRoot']),
});

function toolCapabilityFor(name) {
  return typeof name === 'string' && Object.prototype.hasOwnProperty.call(TOOL_CAPABILITIES, name) ? TOOL_CAPABILITIES[name] : null;
}

/** Tools whose effect is not read-only: the ones that must always be checked. */
function isMutatingOrExternal(name) {
  const c = toolCapabilityFor(name);
  return c ? c.effect !== 'read' : true; // an unclassified tool is treated as the riskiest
}

// EXTERNAL MODULE: external "node:crypto"
var external_node_crypto_ = __webpack_require__(72561);
// EXTERNAL MODULE: ./src/posture/evidence-bundle.js
var evidence_bundle = __webpack_require__(98317);
// EXTERNAL MODULE: ./src/sandbox/trust-domains.js
var trust_domains = __webpack_require__(38832);
// EXTERNAL MODULE: ./src/posture/assurance/identity.js
var identity = __webpack_require__(41877);
// EXTERNAL MODULE: external "node:path"
var external_node_path_ = __webpack_require__(75663);
// EXTERNAL MODULE: ./src/posture/assurance/schema-kit.js
var schema_kit = __webpack_require__(53353);
// EXTERNAL MODULE: external "node:fs"
var external_node_fs_ = __webpack_require__(9627);
;// ./src/capabilities/paths.js
// Path handling for capability decisions (X-502). The OS boundary is what
// actually blocks an access; these helpers only let a policy decision and a
// pre-flight check agree with it about what a path names, including `..`
// segments and symbolic links.



const MAX_PATH = 4096;

/**
 * Lexical form of an absolute path: normalized, no trailing separator.
 * `dotdot` reports whether the caller wrote a parent-directory segment, which
 * is kept so a decision can say "traversal" rather than just "outside".
 */
function lexicalPath(p) {
  if (typeof p !== 'string' || p.length === 0 || p.length > MAX_PATH || p.includes('\0')) return { ok: false };
  if (!external_node_path_["default"].isAbsolute(p)) return { ok: false };
  const dotdot = p.split(external_node_path_["default"].sep).includes('..');
  let n = external_node_path_["default"].normalize(p);
  if (n.length > 1 && n.endsWith(external_node_path_["default"].sep)) n = n.slice(0, -1);
  return { ok: true, path: n, dotdot };
}

/**
 * Canonical form: symbolic links resolved for the longest existing prefix, the
 * not-yet-existing remainder appended lexically. This is what a write to a new
 * file is judged by.
 */
function canonicalPath(p) {
  const lex = lexicalPath(p);
  if (!lex.ok) return null;
  let head = lex.path;
  const tail = [];
  for (let i = 0; i < 4096; i++) {
    try {
      const real = external_node_fs_["default"].realpathSync(head);
      return tail.length ? external_node_path_["default"].join(real, ...tail.reverse()) : real;
    } catch (e) {
      if (e.code !== 'ENOENT' && e.code !== 'ENOTDIR') return null;
      const parent = external_node_path_["default"].dirname(head);
      if (parent === head) return null;
      tail.push(external_node_path_["default"].basename(head));
      head = parent;
    }
  }
  return null;
}

/** `child` equals `root` or lies beneath it. Both must already be normalized. */
function isWithin(child, root) {
  return child === root || child.startsWith(root.endsWith(external_node_path_["default"].sep) ? root : root + external_node_path_["default"].sep);
}

/** True when two normalized paths overlap in either direction. */
function overlaps(a, b) {
  return isWithin(a, b) || isWithin(b, a);
}

// EXTERNAL MODULE: external "node:net"
var external_node_net_ = __webpack_require__(58299);
;// ./src/capabilities/address.js
// Host and address helpers for network policy (X-504). Pure.


const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Canonical host: lower case, one trailing dot removed, IPv6 brackets removed.
 * Returns `{ ok, host, kind }` with kind `ip4`, `ip6` or `name`. Numeric forms
 * that are not a strict dotted quad (`2130706433`, `0x7f.1`, `127.1`) are
 * rejected, because different parsers read them as different addresses and a
 * policy must not be decided on a reading the connecting stack may not share.
 */
function normalizeHost(raw) {
  if (typeof raw !== 'string') return { ok: false };
  let h = raw.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (h.endsWith('.') && h.length > 1) h = h.slice(0, -1);
  if (!h || h.length > 253 || /[^\x21-\x7e]/.test(h)) return { ok: false };
  const family = external_node_net_["default"].isIP(h);
  if (family === 4) return { ok: true, host: h, kind: 'ip4' };
  if (family === 6) return { ok: true, host: h, kind: 'ip6' };
  const labels = h.split('.');
  // A top-level label is never numeric; one that is (or starts 0x) is an address in disguise.
  if (/^(?:0x[0-9a-f]*|[0-9]+)$/.test(labels[labels.length - 1])) return { ok: false };
  if (!labels.every((l) => LABEL.test(l))) return { ok: false };
  return { ok: true, host: h, kind: 'name' };
}

function v4Parts(ip) { return ip.split('.').map(Number); }

function classifyV4(ip) {
  const [a, b] = v4Parts(ip);
  if (ip === '169.254.169.254') return 'metadata';
  if (a === 127) return 'loopback';
  if (a === 0) return 'unspecified';
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) return 'private';
  if (a === 169 && b === 254) return 'link-local';
  if (a >= 224 && a <= 239) return 'multicast';
  if (a >= 240) return 'reserved';
  return 'public';
}

/**
 * Class of an address: loopback, private, link-local, metadata, unspecified,
 * multicast, reserved or public. IPv4-mapped IPv6 is judged as the IPv4
 * address it carries. Anything that is not an address is `invalid`.
 */
function classifyAddress(ip) {
  const family = external_node_net_["default"].isIP(ip);
  if (family === 4) return classifyV4(ip);
  if (family !== 6) return 'invalid';
  const l = ip.toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(l);
  if (mapped) return classifyV4(mapped[1]);
  const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(l);
  if (hex) {
    const hi = parseInt(hex[1], 16); const lo = parseInt(hex[2], 16);
    return classifyV4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  if (l === '::1') return 'loopback';
  if (l === '::') return 'unspecified';
  if (l.startsWith('fd00:ec2::254')) return 'metadata';
  const first = parseInt(l.split(':')[0] || '0', 16);
  if ((first & 0xfe00) === 0xfc00) return 'private';
  if ((first & 0xffc0) === 0xfe80) return 'link-local';
  if ((first & 0xff00) === 0xff00) return 'multicast';
  return 'public';
}

/** Non-public classes a host name must not resolve to unless declared. */
function isNonPublicClass(cls) {
  return cls !== 'public';
}

;// ./src/capabilities/manifest.js
/* unused harmony import specifier */ var digestOf;
// Task capability manifests (X-501).
//
// A manifest is the complete statement of what one task may do: readable and
// writable roots, structured commands, network destinations, tool actions,
// resource limits and whether it may delegate. It is
//
//   deny-by-default   a section that is absent grants nothing; there is no
//                     wildcard that means "everything", and no field whose
//                     default is more permissive than its absence
//   closed-world      an unknown field, an unknown schema version, a relative
//                     path, a wildcard host with no domain behind it or a value
//                     of the wrong type invalidates the whole manifest; nothing
//                     is carried through, ignored or defaulted open
//   bound             to a task id, an exact repository revision and a policy
//                     version, carried as `binding` with the manifest digest, so
//                     a grant made for one task, revision or policy version
//                     cannot be replayed for another (decide.js checks it)
//   monotonic         `deriveChild` builds a child manifest only from a subset
//                     of the parent's grants; anything wider is `SCOPE_EXPANSION`
//                     and no child manifest is produced
//
// Pure data except for `deriveChild`, which compares canonical (symlink-resolved)
// paths so a link inside a granted root cannot widen a child.







const MANIFEST_SCHEMA = 'agentic-security/capability-manifest';
const MANIFEST_SCHEMA_VERSION = '1.0.0';
const ARG_MODES = Object.freeze(['exact', 'prefix', 'any']);
const NETWORK_SCHEMES = Object.freeze(['http', 'https']);
const MAX_DELEGATION_DEPTH = 8;

const MANIFEST_ALLOWED = [
  'schema', 'schemaVersion', 'taskId', 'parentTaskId', 'repository', 'policyVersion', 'filesystem', 'commands',
  'network', 'tools', 'resources', 'delegation', 'createdAt',
];
const MANIFEST_REQUIRED = ['schema', 'schemaVersion', 'taskId', 'repository', 'policyVersion'];

// Resource limits a manifest can carry. The first three come straight from the
// assurance config (same ranges), the file-size cap is enforced by the sandbox
// prelude, the process-count cap is enforced on the Linux namespace backend only (prlimit, proved by an
// active probe), and the memory cap is CARRIED but never claimed enforced.
const RESOURCE_RANGES = Object.freeze({
  timeoutMs: { min: config/* LIMITS */.b1.timeoutMs.min, max: config/* LIMITS */.b1.timeoutMs.max },
  maxOutputBytes: { min: config/* LIMITS */.b1.maxOutputBytes.min, max: config/* LIMITS */.b1.maxOutputBytes.max },
  maxFileSizeKb: { min: 1, max: 1_048_576 },
  maxProcesses: { min: 1, max: 4096 },
  maxMemoryMiB: { min: config/* LIMITS */.b1.maxMemoryMiB.min, max: config/* LIMITS */.b1.maxMemoryMiB.max },
});

const TOOL_NAME = /^[A-Za-z0-9_.:-]{1,80}$/;
const MAX_LIST = 256;
const MAX_ARGS = 256;
const MAX_ARG_LEN = 8192;

function checkPathList(ctx, where, list) {
  if (list === undefined) return [];
  if (!Array.isArray(list) || list.length > MAX_LIST) { ctx.err('BAD_TYPE', where, `must be an array of at most ${MAX_LIST} absolute paths`); return []; }
  const out = [];
  list.forEach((p, i) => {
    const lex = lexicalPath(p);
    if (!lex.ok) { ctx.err('BAD_PATH', `${where}[${i}]`, 'must be an absolute path without NUL bytes'); return; }
    if (lex.dotdot) { ctx.err('BAD_PATH', `${where}[${i}]`, 'must not contain parent-directory segments'); return; }
    if (lex.path === external_node_path_["default"].sep) { ctx.err('BAD_PATH', `${where}[${i}]`, 'the filesystem root cannot be granted'); return; }
    out.push(lex.path);
  });
  return [...new Set(out)].sort();
}

function checkCommands(ctx, list) {
  if (list === undefined) return [];
  if (!Array.isArray(list) || list.length > MAX_LIST) { ctx.err('BAD_TYPE', 'commands', `must be an array of at most ${MAX_LIST} entries`); return []; }
  const out = [];
  list.forEach((c, i) => {
    const w = `commands[${i}]`;
    if (!(0,schema_kit/* isPlainObject */.Qd)(c)) { ctx.err('BAD_TYPE', w, 'must be an object'); return; }
    for (const k of Object.keys(c)) if (!['executable', 'args', 'interpreter'].includes(k)) ctx.err('UNKNOWN_FIELD', `${w}.${k}`, 'not part of a command entry');
    const lex = lexicalPath(c.executable);
    if (!lex.ok || lex.dotdot) { ctx.err('BAD_PATH', `${w}.executable`, 'must be an absolute path without parent-directory segments'); return; }
    let args = { mode: 'exact', values: [] };
    if (c.args !== undefined) {
      if (!(0,schema_kit/* isPlainObject */.Qd)(c.args)) { ctx.err('BAD_TYPE', `${w}.args`, 'must be an object {mode, values}'); return; }
      for (const k of Object.keys(c.args)) if (!['mode', 'values'].includes(k)) ctx.err('UNKNOWN_FIELD', `${w}.args.${k}`, 'not part of args');
      if (!ARG_MODES.includes(c.args.mode)) { ctx.err('UNKNOWN_ENUM', `${w}.args.mode`, `must be one of: ${ARG_MODES.join(', ')}`); return; }
      const values = c.args.values === undefined ? [] : c.args.values;
      const okValues = Array.isArray(values) && values.length <= MAX_ARGS
        && values.every((v) => typeof v === 'string' && v.length <= MAX_ARG_LEN && !v.includes('\0'));
      if (!okValues) { ctx.err('BAD_TYPE', `${w}.args.values`, 'must be an array of plain strings within the size limits'); return; }
      if (c.args.mode === 'any' && values.length) { ctx.err('RULE_VIOLATION', `${w}.args.values`, `mode 'any' takes no values`); return; }
      args = { mode: c.args.mode, values: [...values] };
    }
    let interpreter = null;
    if (c.interpreter !== undefined && c.interpreter !== null) {
      if (c.interpreter !== 'scoped') { ctx.err('UNKNOWN_ENUM', `${w}.interpreter`, `must be 'scoped' when present`); return; }
      if (args.mode !== 'exact') { ctx.err('RULE_VIOLATION', `${w}.interpreter`, `a scoped interpreter must pin its exact arguments (mode 'exact')`); return; }
      interpreter = 'scoped';
    }
    out.push({ executable: lex.path, args, interpreter });
  });
  const key = (c) => `${c.executable}\0${c.args.mode}\0${JSON.stringify(c.args.values)}\0${c.interpreter}`;
  const seen = new Map(out.map((c) => [key(c), c]));
  return [...seen.values()].sort((a, b) => (key(a) < key(b) ? -1 : 1));
}

function checkNetwork(ctx, list) {
  if (list === undefined) return [];
  if (!Array.isArray(list) || list.length > MAX_LIST) { ctx.err('BAD_TYPE', 'network', `must be an array of at most ${MAX_LIST} entries`); return []; }
  const out = [];
  list.forEach((d, i) => {
    const w = `network[${i}]`;
    if (!(0,schema_kit/* isPlainObject */.Qd)(d)) { ctx.err('BAD_TYPE', w, 'must be an object'); return; }
    for (const k of Object.keys(d)) if (!['host', 'port', 'schemes', 'allowPrivateResolution', 'addresses'].includes(k)) ctx.err('UNKNOWN_FIELD', `${w}.${k}`, 'not part of a network entry');
    if (typeof d.host !== 'string') { ctx.err('BAD_TYPE', `${w}.host`, 'must be a string'); return; }
    let wildcard = false;
    let hostText = d.host;
    if (hostText.startsWith('*.')) { wildcard = true; hostText = hostText.slice(2); }
    const h = normalizeHost(hostText);
    if (!h.ok) { ctx.err('BAD_TYPE', `${w}.host`, 'must be a host name, an IP address or a *.domain wildcard'); return; }
    if (wildcard && (h.kind !== 'name' || h.host.split('.').length < 2)) {
      ctx.err('RULE_VIOLATION', `${w}.host`, 'a wildcard needs a registrable domain behind it (*.example.com), never a bare suffix or an address');
      return;
    }
    if (!Number.isInteger(d.port) || d.port < 1 || d.port > 65535) { ctx.err('BAD_TYPE', `${w}.port`, 'must be an integer from 1 to 65535; wildcard ports do not exist'); return; }
    const schemes = d.schemes === undefined ? ['https'] : d.schemes;
    if (!Array.isArray(schemes) || !schemes.length || !schemes.every((s) => NETWORK_SCHEMES.includes(s))) {
      ctx.err('UNKNOWN_ENUM', `${w}.schemes`, `must be a non-empty subset of: ${NETWORK_SCHEMES.join(', ')}`); return;
    }
    if (d.allowPrivateResolution !== undefined && typeof d.allowPrivateResolution !== 'boolean') { ctx.err('BAD_TYPE', `${w}.allowPrivateResolution`, 'must be a boolean'); return; }
    let addresses = null;
    if (d.addresses !== undefined && d.addresses !== null) {
      const ok = Array.isArray(d.addresses) && d.addresses.length > 0 && d.addresses.length <= 32
        && d.addresses.every((a) => { const n = normalizeHost(a); return n.ok && n.kind !== 'name'; });
      if (!ok) { ctx.err('BAD_TYPE', `${w}.addresses`, 'must be a non-empty array of IP addresses'); return; }
      addresses = [...new Set(d.addresses.map((a) => normalizeHost(a).host))].sort();
    }
    out.push({
      host: `${wildcard ? '*.' : ''}${h.host}`, port: d.port, schemes: [...new Set(schemes)].sort(),
      allowPrivateResolution: d.allowPrivateResolution === true, addresses,
    });
  });
  const key = (n) => JSON.stringify(n);
  const seen = new Map(out.map((n) => [key(n), n]));
  return [...seen.values()].sort((a, b) => (key(a) < key(b) ? -1 : 1));
}

function checkResources(ctx, r) {
  if (r === undefined) return {};
  if (!(0,schema_kit/* isPlainObject */.Qd)(r)) { ctx.err('BAD_TYPE', 'resources', 'must be an object'); return {}; }
  const out = {};
  for (const [k, v] of Object.entries(r)) {
    const range = RESOURCE_RANGES[k];
    if (!range) { ctx.err('UNKNOWN_FIELD', `resources.${k}`, 'not a known resource limit'); continue; }
    if (!Number.isInteger(v) || v < range.min || v > range.max) { ctx.err('BAD_TYPE', `resources.${k}`, `must be an integer from ${range.min} to ${range.max}`); continue; }
    out[k] = v;
  }
  return out;
}

function checkDelegation(ctx, d) {
  if (d === undefined) return { allow: false, maxDepth: 0 };
  if (!(0,schema_kit/* isPlainObject */.Qd)(d)) { ctx.err('BAD_TYPE', 'delegation', 'must be an object'); return { allow: false, maxDepth: 0 }; }
  for (const k of Object.keys(d)) if (!['allow', 'maxDepth'].includes(k)) ctx.err('UNKNOWN_FIELD', `delegation.${k}`, 'not part of delegation');
  if (typeof d.allow !== 'boolean') { ctx.err('BAD_TYPE', 'delegation.allow', 'must be a boolean'); return { allow: false, maxDepth: 0 }; }
  const maxDepth = d.maxDepth === undefined ? (d.allow ? 1 : 0) : d.maxDepth;
  if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_DELEGATION_DEPTH) { ctx.err('BAD_TYPE', 'delegation.maxDepth', `must be an integer from 0 to ${MAX_DELEGATION_DEPTH}`); return { allow: false, maxDepth: 0 }; }
  if (!d.allow && maxDepth !== 0) { ctx.err('RULE_VIOLATION', 'delegation.maxDepth', 'a task that may not delegate has depth 0'); return { allow: false, maxDepth: 0 }; }
  if (d.allow && maxDepth === 0) { ctx.err('RULE_VIOLATION', 'delegation.maxDepth', 'a task that may delegate needs a depth of at least 1'); return { allow: false, maxDepth: 0 }; }
  return { allow: d.allow, maxDepth };
}

/**
 * Validate and normalize a manifest. Returns `{ ok, errors, manifest }`;
 * `manifest` is the frozen normalized form and is present only when `ok`.
 * Never throws.
 */
function validateManifest(m) {
  const g = (0,schema_kit/* guardObject */.NW)(m);
  const ctx = g.ctx;
  if (!g.ok) return { ...(0,schema_kit/* result */.Ke)(ctx), manifest: null };
  if (!(0,schema_kit/* checkHeader */.eb)(ctx, m, MANIFEST_SCHEMA)) return { ...(0,schema_kit/* result */.Ke)(ctx), manifest: null };
  (0,schema_kit/* checkFields */.oA)(ctx, m, MANIFEST_ALLOWED, MANIFEST_REQUIRED);
  (0,schema_kit/* checkString */.Em)(ctx, 'taskId', m.taskId);
  if (m.parentTaskId !== undefined && m.parentTaskId !== null) (0,schema_kit/* checkString */.Em)(ctx, 'parentTaskId', m.parentTaskId);
  if (!(0,schema_kit/* isPlainObject */.Qd)(m.repository)) ctx.err('BAD_TYPE', 'repository', 'must be an object {revision}');
  else {
    for (const k of Object.keys(m.repository)) if (k !== 'revision') ctx.err('UNKNOWN_FIELD', `repository.${k}`, 'not part of repository');
    (0,schema_kit/* checkCommit */.su)(ctx, 'repository.revision', m.repository.revision ?? null, { nullable: false });
  }
  if (!Number.isInteger(m.policyVersion) || m.policyVersion < 1) ctx.err('BAD_TYPE', 'policyVersion', 'must be a positive integer');

  let fsRead = []; let fsWrite = [];
  if (m.filesystem !== undefined) {
    if (!(0,schema_kit/* isPlainObject */.Qd)(m.filesystem)) ctx.err('BAD_TYPE', 'filesystem', 'must be an object {read, write}');
    else {
      for (const k of Object.keys(m.filesystem)) if (!['read', 'write'].includes(k)) ctx.err('UNKNOWN_FIELD', `filesystem.${k}`, 'not part of filesystem');
      fsRead = checkPathList(ctx, 'filesystem.read', m.filesystem.read);
      fsWrite = checkPathList(ctx, 'filesystem.write', m.filesystem.write);
    }
  }
  const commands = checkCommands(ctx, m.commands);
  const network = checkNetwork(ctx, m.network);
  let tools = [];
  if (m.tools !== undefined) {
    if (!Array.isArray(m.tools) || m.tools.length > MAX_LIST || !m.tools.every((t) => typeof t === 'string' && TOOL_NAME.test(t))) {
      ctx.err('BAD_TYPE', 'tools', `must be an array of tool names (${TOOL_NAME})`);
    } else tools = [...new Set(m.tools)].sort();
  }
  const resources = checkResources(ctx, m.resources);
  const delegation = checkDelegation(ctx, m.delegation);
  if (ctx.errors.length) return { ...(0,schema_kit/* result */.Ke)(ctx), manifest: null };

  const manifest = {
    schema: MANIFEST_SCHEMA, schemaVersion: m.schemaVersion, taskId: m.taskId,
    parentTaskId: m.parentTaskId ?? null,
    repository: { revision: m.repository.revision }, policyVersion: m.policyVersion,
    filesystem: { read: fsRead, write: fsWrite }, commands, network, tools, resources, delegation,
  };
  return { ok: true, errors: [], manifest: deepFreeze(manifest) };
}

function deepFreeze(o) {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o)) deepFreeze(v);
  }
  return o;
}

/** Digest of the normalized manifest: the policy identity a receipt binds to. */
function manifestDigest(manifest) {
  return digestOf(manifest);
}

/**
 * Validate and bind. The returned object is what every decision and the runner
 * consume: the normalized manifest plus the binding it is valid for.
 */
function bindManifest(m) {
  const v = validateManifest(m);
  if (!v.ok) return { ok: false, errors: v.errors, bound: null };
  const bound = {
    manifest: v.manifest,
    binding: Object.freeze({
      taskId: v.manifest.taskId, revision: v.manifest.repository.revision,
      policyVersion: v.manifest.policyVersion, digest: manifestDigest(v.manifest),
    }),
  };
  return { ok: true, errors: [], bound: Object.freeze(bound) };
}

// ---------------------------------------------------------------- inheritance

function canon(p) { return canonicalPath(p) ?? p; }

function rootCovered(child, parentRoots) {
  const c = canon(child);
  return parentRoots.some((r) => {
    const pr = canon(r);
    return isWithin(c, pr) && isWithin(child, r);
  });
}

function hostCovered(child, parent) {
  if (child === parent) return true;
  if (!parent.startsWith('*.')) return false;
  const base = parent.slice(2);
  const c = child.startsWith('*.') ? child.slice(2) : child;
  return c !== base && c.endsWith(`.${base}`);
}

function networkCovered(c, p) {
  if (!hostCovered(c.host, p.host) || c.port !== p.port) return false;
  if (!c.schemes.every((s) => p.schemes.includes(s))) return false;
  if (c.allowPrivateResolution && !p.allowPrivateResolution) return false;
  if (p.addresses) { if (!c.addresses || !c.addresses.every((a) => p.addresses.includes(a))) return false; }
  return true;
}

function commandCovered(c, p) {
  if (canon(c.executable) !== canon(p.executable)) return false;
  if (c.interpreter && !p.interpreter) return false;
  const pv = p.args.values; const cv = c.args.values;
  if (p.args.mode === 'any') return true;
  if (p.args.mode === 'exact') return c.args.mode === 'exact' && cv.length === pv.length && cv.every((v, i) => v === pv[i]);
  // parent prefix
  return c.args.mode !== 'any' && cv.length >= pv.length && pv.every((v, i) => v === cv[i]);
}

/**
 * Build a child task's manifest from a request, only if it is a subset of the
 * parent's. Omitted repository, policy version and resource limits are
 * inherited; anything else that is omitted is simply not granted. Returns
 * `{ ok, errors, manifest }`; on any widening `ok` is false with
 * `SCOPE_EXPANSION` errors and NO manifest, so there is no partial grant.
 *
 * @param {object} parent  a normalized manifest (from `validateManifest`/`bindManifest`)
 * @param {object} request manifest-shaped; `taskId` required
 */
function deriveChild(parent, request) {
  const errors = [];
  const pv = validateManifest(parent);
  if (!pv.ok) return { ok: false, errors: [{ code: 'RULE_VIOLATION', path: 'parent', message: 'the parent manifest is invalid' }], manifest: null };
  const p = pv.manifest;
  if (!(0,schema_kit/* isPlainObject */.Qd)(request)) return { ok: false, errors: [{ code: 'NOT_AN_OBJECT', path: '', message: 'request must be an object' }], manifest: null };

  const merged = { ...request, schema: MANIFEST_SCHEMA, schemaVersion: request.schemaVersion ?? p.schemaVersion };
  merged.parentTaskId = p.taskId;
  if (request.parentTaskId !== undefined && request.parentTaskId !== null && request.parentTaskId !== p.taskId) {
    errors.push({ code: 'SCOPE_EXPANSION', path: 'parentTaskId', message: 'a child names its actual parent' });
  }
  merged.repository = request.repository ?? { revision: p.repository.revision };
  merged.policyVersion = request.policyVersion ?? p.policyVersion;
  if (merged.repository?.revision !== p.repository.revision) errors.push({ code: 'SCOPE_EXPANSION', path: 'repository.revision', message: 'a child is bound to its parent\'s repository revision' });
  if (merged.policyVersion !== p.policyVersion) errors.push({ code: 'SCOPE_EXPANSION', path: 'policyVersion', message: 'a child is bound to its parent\'s policy version' });
  if (request.taskId === p.taskId) errors.push({ code: 'SCOPE_EXPANSION', path: 'taskId', message: 'a child has its own task id' });
  // Inherit limits the parent set; the child may only lower them.
  merged.resources = { ...(p.resources), ...((0,schema_kit/* isPlainObject */.Qd)(request.resources) ? request.resources : {}) };

  const cv = validateManifest(merged);
  if (!cv.ok) return { ok: false, errors: [...errors, ...cv.errors], manifest: null };
  const c = cv.manifest;

  const parentReadable = [...p.filesystem.read, ...p.filesystem.write];
  c.filesystem.read.forEach((r, i) => { if (!rootCovered(r, parentReadable)) errors.push({ code: 'SCOPE_EXPANSION', path: `filesystem.read[${i}]`, message: 'not inside a root the parent may read' }); });
  c.filesystem.write.forEach((r, i) => { if (!rootCovered(r, p.filesystem.write)) errors.push({ code: 'SCOPE_EXPANSION', path: `filesystem.write[${i}]`, message: 'not inside a root the parent may write' }); });
  c.commands.forEach((cmd, i) => { if (!p.commands.some((pc) => commandCovered(cmd, pc))) errors.push({ code: 'SCOPE_EXPANSION', path: `commands[${i}]`, message: 'not covered by a command the parent may run' }); });
  c.network.forEach((n, i) => { if (!p.network.some((pn) => networkCovered(n, pn))) errors.push({ code: 'SCOPE_EXPANSION', path: `network[${i}]`, message: 'not covered by a destination the parent may reach' }); });
  c.tools.forEach((t, i) => { if (!p.tools.includes(t)) errors.push({ code: 'SCOPE_EXPANSION', path: `tools[${i}]`, message: 'not a tool the parent may use' }); });
  for (const [k, v] of Object.entries(c.resources)) {
    if (p.resources[k] !== undefined && v > p.resources[k]) errors.push({ code: 'SCOPE_EXPANSION', path: `resources.${k}`, message: 'higher than the parent limit' });
  }
  if (c.delegation.allow) {
    if (!p.delegation.allow) errors.push({ code: 'SCOPE_EXPANSION', path: 'delegation.allow', message: 'the parent may not delegate' });
    else if (c.delegation.maxDepth > p.delegation.maxDepth - 1) errors.push({ code: 'SCOPE_EXPANSION', path: 'delegation.maxDepth', message: 'must be lower than the parent depth' });
  }
  if (errors.length) return { ok: false, errors, manifest: null };
  return { ok: true, errors: [], manifest: c };
}

// EXTERNAL MODULE: ./src/posture/assurance/contracts.js
var contracts = __webpack_require__(49928);
;// ./src/capabilities/decide.js
// Deterministic capability decisions (X-501.AC02, X-501.AC03).
//
// `decide(bound, action, ctx)` answers one question: does this task's bound
// manifest permit this one action? The answer is a frozen
// `{ decision, code, reason, kind, subject, taskId, manifestDigest }`:
//
//   - deny-by-default: the answer is `allow` only when a specific declared grant
//     covers the action; every other path, including every error, is `deny`
//   - deterministic: no clock, no randomness, no environment; the same bound
//     manifest, action and context give the same answer (the filesystem is read
//     only to resolve symbolic links and to look at an executable)
//   - sanitized: `code` comes from the closed table in reasons.js and `reason` is
//     the fixed sentence beside it; the one request-derived field, `subject`, is
//     redacted and length-capped
//   - fail-closed: an unknown action kind, a binding that does not match, an
//     argument list that is not plain strings, a path that cannot be resolved,
//     an interpreter that is not declared as one: all `deny`
//
// This is a POLICY decision. Whether the operating system then actually stops the
// task from doing what the decision denied is the runner's job (runner.js), and
// only the runner may claim enforcement. A hook or an in-process check that calls
// this function explains; it does not enforce.










const decide_MAX_ARGS = 256;
const decide_MAX_ARG_LEN = 8192;

// Executables that run code supplied elsewhere (their arguments, a script file,
// standard input): shells, language runtimes, launchers and build drivers. A
// shell allowlist cannot see through any of them, so each is refused unless the
// manifest declares it as a scoped interpreter with its exact argument list.
const INTERPRETER_NAMES = new Set([
  'sh', 'bash', 'zsh', 'dash', 'ksh', 'csh', 'tcsh', 'fish', 'ash', 'busybox', 'env', 'xargs', 'nice', 'nohup',
  'time', 'timeout', 'sudo', 'doas', 'su', 'ssh', 'osascript', 'launchctl', 'script', 'expect', 'tclsh', 'wish',
  'awk', 'gawk', 'mawk', 'nawk', 'java', 'jshell', 'deno', 'bun', 'nodejs', 'swift', 'make', 'gmake',
  'npm', 'npx', 'yarn', 'pnpm', 'pip', 'pip3', 'pipx', 'gem', 'bundle', 'cargo', 'go', 'gradle', 'mvn', 'watch',
  // Haskell and Nix toolchains run code supplied by the project: GHC and cabal execute Template Haskell splices and a
  // custom Setup.hs at build time, runghc/ghci interpret a source file, and the Nix evaluators run the expressions they
  // are given (builders run the derivation's build script).
  'ghc', 'ghci', 'runghc', 'runhaskell', 'cabal', 'stack',
  'nix', 'nix-build', 'nix-shell', 'nix-instantiate', 'nix-env', 'nix-store',
]);
// Versioned toolchain binaries (`ghc-9.14.1`, `runghc-9.14.1`, `cabal-3.14`) are the same executables under another name.
const INTERPRETER_FAMILY = /^(?:python|pypy|ruby|perl|php|lua|luajit|node|tclsh)[0-9.]*$|^(?:ghc|ghci|runghc|runhaskell|cabal|stack)-[0-9][0-9.]*$/;

/**
 * What kind of executable this is. `interpreter` is true for a known shell or
 * runtime by name, and for any file that starts with a `#!` line (a script,
 * whatever it is called). A name is a hint, the shebang is the file's own word.
 */
function classifyExecutable(realPath) {
  const base = external_node_path_["default"].basename(realPath).toLowerCase();
  if (INTERPRETER_NAMES.has(base) || INTERPRETER_FAMILY.test(base)) return { interpreter: true, via: 'name' };
  let fd;
  try {
    fd = external_node_fs_["default"].openSync(realPath, 'r');
    const buf = Buffer.alloc(2);
    const n = external_node_fs_["default"].readSync(fd, buf, 0, 2, 0);
    if (n === 2 && buf[0] === 0x23 && buf[1] === 0x21) return { interpreter: true, via: 'shebang' };
  } catch { /* unreadable: handled by the caller's stat check */ } finally {
    if (fd !== undefined) { try { external_node_fs_["default"].closeSync(fd); } catch { /* ignore */ } }
  }
  return { interpreter: false, via: null };
}

function result(bound, action, decision, code, subject) {
  return Object.freeze({
    decision, code, reason: reasonText(code), kind: typeof action?.kind === 'string' ? sanitizeSubject(action.kind, 40) : 'unknown',
    subject: sanitizeSubject(subject), taskId: bound?.binding?.taskId ?? null, manifestDigest: bound?.binding?.digest ?? null,
  });
}

function argsDigest(args) {
  return external_node_crypto_["default"].createHash('sha256').update(JSON.stringify(args)).digest('hex').slice(0, 12);
}

// ---------------------------------------------------------------- filesystem

function decideFilesystem(bound, action, ctx) {
  const write = action.kind === 'filesystem-write';
  const subject = typeof action.path === 'string' ? action.path : '(not a string)';
  const lex = lexicalPath(action.path);
  if (!lex.ok) return result(bound, action, 'deny', 'path-invalid', subject);
  // Any parent-directory segment is refused outright. Lexical normalization of
  // `link/..` disagrees with what the kernel does when `link` is a symlink, so
  // a path containing one cannot be judged by its normalized form.
  if (lex.dotdot) return result(bound, action, 'deny', 'path-traversal', subject);
  const real = canonicalPath(lex.path);
  if (!real) return result(bound, action, 'deny', 'path-invalid', subject);

  for (const p of ctx.protectedPaths || []) {
    const pl = lexicalPath(p);
    if (!pl.ok) continue;
    const pr = canonicalPath(pl.path) ?? pl.path;
    if (isWithin(real, pr) || isWithin(lex.path, pl.path)) return result(bound, action, 'deny', 'protected-path', subject);
  }
  const fsGrants = bound.manifest.filesystem;
  const roots = write ? fsGrants.write : [...fsGrants.read, ...fsGrants.write];
  if (!roots.length) return result(bound, action, 'deny', 'no-grant', subject);
  const lexicallyIn = roots.some((r) => isWithin(lex.path, r));
  if (!lexicallyIn) return result(bound, action, 'deny', 'outside-roots', subject);
  const really = roots.some((r) => isWithin(real, canonicalPath(r) ?? r));
  if (!really) return result(bound, action, 'deny', 'symlink-escape', subject);
  return result(bound, action, 'allow', 'allowed', subject);
}

// ---------------------------------------------------------------- commands

function decideCommand(bound, action, ctx) {
  const exe = action.executable;
  const args = action.args === undefined ? [] : action.args;
  const subjectBase = typeof exe === 'string' ? exe : '(not a string)';
  const lexExe = lexicalPath(exe);
  if (!lexExe.ok || lexExe.dotdot) return result(bound, action, 'deny', 'executable-not-absolute', subjectBase);
  if (!Array.isArray(args) || args.length > decide_MAX_ARGS || !args.every((a) => typeof a === 'string' && a.length <= decide_MAX_ARG_LEN && !a.includes('\0'))) {
    return result(bound, action, 'deny', 'args-invalid', `${subjectBase} (malformed arguments)`);
  }
  const subject = `${subjectBase} (${args.length} args, args sha256:${argsDigest(args)})`;

  // Arguments are visible to every process on the host and to every descendant.
  // A secret does not belong in one, whatever command it is handed to.
  const canaries = (ctx.canaries || []).filter((c) => typeof c === 'string' && c.length >= 6);
  for (const a of args) {
    let secret = false;
    try { secret = detectSecretShapes(a); } catch { secret = true; }
    if (secret || canaries.some((c) => a.includes(c))) return result(bound, action, 'deny', 'secret-in-argument', subject);
  }

  let real; let st;
  try { real = external_node_fs_["default"].realpathSync(lexExe.path); st = external_node_fs_["default"].statSync(real); } catch { return result(bound, action, 'deny', 'executable-unresolvable', subject); }
  if (!st.isFile()) return result(bound, action, 'deny', 'executable-unresolvable', subject);
  try { external_node_fs_["default"].accessSync(real, external_node_fs_["default"].constants.X_OK); } catch { return result(bound, action, 'deny', 'executable-unresolvable', subject); }

  for (const w of bound.manifest.filesystem.write) {
    if (isWithin(real, canonicalPath(w) ?? w)) return result(bound, action, 'deny', 'executable-in-writable-root', subject);
  }

  const entries = bound.manifest.commands.filter((c) => (canonicalPath(c.executable) ?? c.executable) === real);
  if (!entries.length) return result(bound, action, 'deny', 'command-not-listed', subject);

  const cls = classifyExecutable(real);
  const matches = (e) => {
    const v = e.args.values;
    if (e.args.mode === 'any') return true;
    if (e.args.mode === 'exact') return v.length === args.length && v.every((x, i) => x === args[i]);
    return args.length >= v.length && v.every((x, i) => x === args[i]);
  };
  const argOk = entries.filter(matches);
  if (!argOk.length) {
    // An interpreter whose entries pin different arguments is the unpinned case.
    if (cls.interpreter && !entries.some((e) => e.interpreter)) return result(bound, action, 'deny', 'interpreter-blocked', subject);
    return result(bound, action, 'deny', 'args-not-permitted', subject);
  }
  if (cls.interpreter) {
    const scoped = argOk.find((e) => e.interpreter === 'scoped');
    if (!scoped) return result(bound, action, 'deny', 'interpreter-blocked', subject);
    if (scoped.args.mode !== 'exact') return result(bound, action, 'deny', 'interpreter-args-unpinned', subject);
  }
  return result(bound, action, 'allow', 'allowed', subject);
}

// ---------------------------------------------------------------- network

function hostMatches(entryHost, host) {
  if (entryHost === host) return true;
  if (!entryHost.startsWith('*.')) return false;
  const base = entryHost.slice(2);
  return host !== base && host.endsWith(`.${base}`);
}

function decideNetwork(bound, action) {
  const h = normalizeHost(action.host);
  const subject = typeof action.host === 'string' ? `${action.scheme ?? '?'}://${action.host}:${action.port ?? '?'}` : '(not a string)';
  if (!h.ok) return result(bound, action, 'deny', 'host-invalid', subject);
  if (!Number.isInteger(action.port) || action.port < 1 || action.port > 65535) return result(bound, action, 'deny', 'port-invalid', subject);
  const scheme = action.scheme === undefined ? 'https' : action.scheme;
  if (scheme !== 'http' && scheme !== 'https') return result(bound, action, 'deny', 'scheme-not-declared', subject);
  const onHost = bound.manifest.network.filter((d) => hostMatches(d.host, h.host));
  if (!onHost.length) return result(bound, action, 'deny', 'destination-not-declared', subject);
  const onPort = onHost.filter((d) => d.port === action.port);
  if (!onPort.length) return result(bound, action, 'deny', 'port-not-declared', subject);
  const onScheme = onPort.filter((d) => d.schemes.includes(scheme));
  if (!onScheme.length) return result(bound, action, 'deny', 'scheme-not-declared', subject);

  // Address checks apply to a host NAME once it has been resolved. The caller
  // (the proxy) resolves once, passes the addresses here and connects to those
  // same addresses, so what is checked is what is connected to.
  const resolved = Array.isArray(action.resolvedAddresses) ? action.resolvedAddresses : null;
  if (h.kind === 'name' && resolved) {
    if (!resolved.length) return result(bound, action, 'deny', 'dns-private-address', subject);
    const verdicts = onScheme.map((d) => {
      if (d.addresses && !resolved.every((a) => d.addresses.includes(a))) return 'dns-changed';
      if (!d.allowPrivateResolution && resolved.some((a) => classifyAddress(a) !== 'public')) return 'dns-private-address';
      return 'ok';
    });
    if (!verdicts.includes('ok')) return result(bound, action, 'deny', verdicts.includes('dns-changed') ? 'dns-changed' : 'dns-private-address', subject);
  }
  return result(bound, action, 'allow', 'allowed', subject);
}

// ---------------------------------------------------------------- tools, delegation

function decideTool(bound, action) {
  const subject = typeof action.tool === 'string' ? action.tool : '(not a string)';
  if (typeof action.tool !== 'string' || !bound.manifest.tools.includes(action.tool)) return result(bound, action, 'deny', 'tool-not-declared', subject);
  return result(bound, action, 'allow', 'allowed', subject);
}

function decideDelegation(bound, action) {
  const d = bound.manifest.delegation;
  const depth = Number.isInteger(action.depth) && action.depth >= 0 ? action.depth : 0;
  const subject = `delegation at depth ${depth}`;
  if (!d.allow) return result(bound, action, 'deny', 'delegation-not-allowed', subject);
  if (depth >= d.maxDepth) return result(bound, action, 'deny', 'delegation-depth', subject);
  if (action.request !== undefined) {
    const child = deriveChild(bound.manifest, action.request);
    if (!child.ok) return result(bound, action, 'deny', 'scope-expansion', subject);
  }
  return result(bound, action, 'allow', 'allowed', subject);
}

/**
 * @param {{manifest: object, binding: object}} bound   from `bindManifest`
 * @param {object} action  `{ kind, ... }`; kind is one of CAPABILITY_KINDS
 * @param {object} ctx
 * @param {{taskId:string, revision:string, policyVersion:number}} ctx.binding  what the caller believes it is acting for
 * @param {string[]} [ctx.protectedPaths]  paths no task may touch, whatever the manifest says
 * @param {string[]} [ctx.canaries]        values that must never appear in an argument
 */
function decide(bound, action, ctx = {}) {
  if (!bound || !bound.manifest || !bound.binding) return result(bound, action, 'deny', 'invalid-manifest', '(no manifest)');
  const b = ctx.binding;
  const bb = bound.binding;
  if (!b || b.taskId !== bb.taskId || b.revision !== bb.revision || b.policyVersion !== bb.policyVersion) {
    return result(bound, action, 'deny', 'binding-mismatch', '(binding)');
  }
  if (!action || typeof action !== 'object' || Array.isArray(action) || !contracts/* CAPABILITY_KINDS */.bq.includes(action.kind)) {
    return result(bound, action, 'deny', 'unknown-action', typeof action?.kind === 'string' ? action.kind : '(no kind)');
  }
  try {
    switch (action.kind) {
      case 'filesystem-read':
      case 'filesystem-write': return decideFilesystem(bound, action, ctx);
      case 'command': return decideCommand(bound, action, ctx);
      case 'network': return decideNetwork(bound, action);
      case 'tool': return decideTool(bound, action);
      case 'delegation': return decideDelegation(bound, action);
      default: return result(bound, action, 'deny', 'unknown-action', action.kind);
    }
  } catch {
    // A decision never throws. An unexpected failure is a denial.
    return result(bound, action, 'deny', 'invalid-manifest', '(decision failed)');
  }
}

// EXTERNAL MODULE: external "node:http"
var external_node_http_ = __webpack_require__(39316);
// EXTERNAL MODULE: external "node:os"
var external_node_os_ = __webpack_require__(16674);
// EXTERNAL MODULE: ./src/sandbox/capabilities.js
var capabilities = __webpack_require__(60450);
// EXTERNAL MODULE: ./src/sandbox/supervise.js
var supervise = __webpack_require__(74676);
// EXTERNAL MODULE: ./src/sandbox/control-probes.js
var control_probes = __webpack_require__(39899);
;// external "node:dns"

// EXTERNAL MODULE: ./src/egress/audit.js
var audit = __webpack_require__(37355);
;// ./src/capabilities/outbound.js
/* unused harmony import specifier */ var outbound_crypto;
/* unused harmony import specifier */ var redactSecretShapes;
/* unused harmony import specifier */ var outbound_scrubSecretText;
/* unused harmony import specifier */ var recordEgressCall;
/* unused harmony import specifier */ var outbound_normalizeHost;
/* unused harmony import specifier */ var outbound_classifyAddress;
// Outbound payload filtering and denial records (X-504.AC02, X-504.AC03).
//
// `redactOutbound` is the structured counterpart of egress/redact.js: that module
// redacts prompt TEXT bound for a model endpoint, this one redacts a whole
// request (URL, headers, body) bound for a declared network destination. It
// reuses the same secret detector (`redactSecrets`), then adds what a request has
// that prose does not: credentials in URL userinfo, secret-named query
// parameters and header names, and secret-named keys in JSON and form bodies.
// Exact canary values (and their URL-encoded and base64 forms) are removed
// wherever they appear, which is what the canary fixtures assert.
//
// What it cannot do is look inside an encrypted tunnel. A CONNECT tunnel to a
// declared https destination is opaque to the proxy; the control for that path is
// that the task was never handed a secret to put in it (secret-free environment,
// protected paths, no secrets in arguments), and the capability report says
// `payloadFiltering: plaintext-http-only`.






const PLACEHOLDER = '[REDACTED-SECRET]';
const SECRET_NAME = /(?:^|[^a-z])(?:token|secret|passw(?:or)?d|api[-_]?key|apikey|auth(?:orization)?|credential|private[-_]?key|session|cookie|signature|sig|bearer)(?:[^a-z]|$)/i;
const MAX_DEPTH = 32;

function isSecretName(name) {
  return typeof name === 'string' && SECRET_NAME.test(name);
}

/** The forms in which a canary value could travel: raw, URL-encoded, base64 and its URL-safe variant. */
function canaryForms(canaries) {
  const out = new Set();
  for (const c of canaries || []) {
    if (typeof c !== 'string' || c.length < 6) continue;
    out.add(c);
    out.add(encodeURIComponent(c));
    const b64 = Buffer.from(c, 'utf8').toString('base64');
    out.add(b64);
    out.add(b64.replace(/=+$/, ''));
    out.add(b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
  }
  return [...out].filter((x) => x.length >= 6);
}

function scrubText(text, forms, stats) {
  let out = String(text);
  for (const f of forms) {
    if (out.includes(f)) { out = out.split(f).join(PLACEHOLDER); stats.canary += 1; }
  }
  const r = outbound_scrubSecretText(out);
  if (r.redactions > 0) { stats.secrets += r.redactions; out = r.text; }
  return out;
}

function walk(value, forms, stats, depth = 0) {
  if (depth > MAX_DEPTH) { stats.truncated = true; return PLACEHOLDER; }
  if (typeof value === 'string') return scrubText(value, forms, stats);
  if (Array.isArray(value)) return value.map((v) => walk(v, forms, stats, depth + 1));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      const key = scrubText(k, forms, stats);
      if (isSecretName(k) && (typeof v === 'string' || typeof v === 'number')) { out[key] = PLACEHOLDER; stats.keys += 1; }
      else out[key] = walk(v, forms, stats, depth + 1);
    }
    return out;
  }
  return value;
}

function scrubParams(params, forms, stats) {
  const out = new URLSearchParams();
  for (const [k, v] of params) {
    if (isSecretName(k) && v !== '') { out.append(scrubText(k, forms, stats), PLACEHOLDER); stats.keys += 1; }
    else out.append(scrubText(k, forms, stats), scrubText(v, forms, stats));
  }
  return out;
}

/**
 * Filter a request before it leaves.
 * @param {{url?: string, headers?: object, body?: string|Buffer|object, contentType?: string}} req
 * @param {{canaries?: string[]}} [opts]
 * @returns {{url: string|null, headers: object, body: string|null, redactions: number,
 *            categories: {userinfo:number, secrets:number, keys:number, canary:number}, uninspectable: boolean}}
 *   `uninspectable` is true for a binary body, which is returned untouched and
 *   must not be sent by a caller that requires filtering.
 */
function redactOutbound(req = {}, opts = {}) {
  const forms = canaryForms(opts.canaries);
  const stats = { secrets: 0, keys: 0, canary: 0, userinfo: 0, truncated: false };
  let url = null;
  if (typeof req.url === 'string') {
    try {
      const u = new URL(req.url);
      if (u.username || u.password) { stats.userinfo += 1; u.username = ''; u.password = ''; }
      u.search = scrubParams(u.searchParams, forms, stats).toString();
      u.pathname = u.pathname.split('/').map((seg) => scrubText(decodeURIComponent(seg), forms, stats)).map(encodeURIComponent).join('/');
      u.hash = '';
      url = u.toString();
    } catch {
      url = scrubText(req.url.replace(/\/\/[^/@\s]*@/, '//'), forms, stats);
    }
  }
  const headers = {};
  for (const [name, raw] of Object.entries(req.headers || {})) {
    const values = Array.isArray(raw) ? raw : [raw];
    const cleaned = values.map((v) => {
      if (isSecretName(name)) { stats.keys += 1; return PLACEHOLDER; }
      return scrubText(String(v), forms, stats);
    });
    headers[name.toLowerCase()] = Array.isArray(raw) ? cleaned : cleaned[0];
  }
  let body = null;
  let uninspectable = false;
  if (req.body !== undefined && req.body !== null) {
    const ct = String(req.contentType || headers['content-type'] || '').toLowerCase();
    if (Buffer.isBuffer(req.body) && req.body.includes(0)) {
      uninspectable = true; body = req.body;
    } else if (typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
      body = JSON.stringify(walk(req.body, forms, stats));
    } else {
      const text = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : String(req.body);
      if (ct.includes('json')) {
        try { body = JSON.stringify(walk(JSON.parse(text), forms, stats)); } catch { body = scrubText(text, forms, stats); }
      } else if (ct.includes('x-www-form-urlencoded')) {
        body = scrubParams(new URLSearchParams(text), forms, stats).toString();
      } else body = scrubText(text, forms, stats);
    }
  }
  const categories = { userinfo: stats.userinfo, secrets: stats.secrets, keys: stats.keys, canary: stats.canary };
  return {
    url, headers, body, categories, uninspectable,
    redactions: stats.userinfo + stats.secrets + stats.keys + stats.canary,
  };
}

/** Log-safe text: canary values and secret shapes removed. Never used to build a decision reason. */
function sanitizeLogText(text, canaries = []) {
  let out = typeof text === 'string' ? text : JSON.stringify(text) ?? '';
  for (const f of canaryForms(canaries)) out = out.split(f).join(PLACEHOLDER);
  // Provider-shaped credentials only. The high-entropy-literal heuristic is for
  // payloads, where over-redaction is acceptable; here it would rewrite ordinary
  // quoted paths in a task's output.
  return redactSecretShapes(out).text;
}

// ---------------------------------------------------------------- denial records

/** Class of a destination for the audit trail: an address class, or `hostname`. */
function destinationClass(host) {
  const h = outbound_normalizeHost(host);
  if (!h.ok) return 'invalid';
  if (h.kind === 'name') return h.host === 'localhost' || h.host.endsWith('.localhost') ? 'loopback' : 'hostname';
  return outbound_classifyAddress(h.host);
}

/**
 * What a denied egress leaves behind: the destination CLASS, a short digest of
 * the host (a host name can itself carry data, so it is never stored), the port,
 * the scheme and the policy code. No path, query, header or body, ever.
 */
function denialRecord({ taskId, host, port, scheme, code }) {
  const h = outbound_normalizeHost(host);
  const digest = outbound_crypto.createHash('sha256').update(h.ok ? h.host : String(host)).digest('hex').slice(0, 12);
  return Object.freeze({
    taskId: taskId ?? null, outcome: 'deny', code, destinationClass: destinationClass(host),
    hostDigest: digest, port: Number.isInteger(port) ? port : null, scheme: scheme === 'http' || scheme === 'https' ? scheme : null,
  });
}

/**
 * Append a denial to the existing tamper-evident egress audit chain
 * (egress/audit.js). The chain records provider, purpose, outcome and reason, so
 * the destination class is carried as the provider and the policy code as the
 * reason; nothing else is passed in.
 */
function recordNetworkDenial(scanRoot, record) {
  if (!scanRoot || !record) return;
  recordEgressCall({
    scanRoot,
    decision: {
      allowed: false, decision: 'deny', reason: record.code, provider: record.destinationClass,
      policySource: 'capability-manifest', purpose: 'capability-network',
    },
    ctx: {},
  });
}

;// ./src/capabilities/proxy.js
/* unused harmony import specifier */ var dns;
/* unused harmony import specifier */ var http;
/* unused harmony import specifier */ var net;
/* unused harmony import specifier */ var proxy_decide;
/* unused harmony import specifier */ var proxy_denialRecord;
/* unused harmony import specifier */ var proxy_recordNetworkDenial;
/* unused harmony import specifier */ var proxy_redactOutbound;
/* unused harmony import specifier */ var proxy_normalizeHost;
// The mediated network boundary (X-504.AC01, X-504.AC03).
//
// The runner starts one of these per task that declares network destinations and
// opens exactly its loopback port in the sandbox profile. Everything else is
// closed by the operating system: DNS, every other loopback port, every remote
// address, every unix socket. A child, a descendant or an interpreter that
// ignores the proxy settings and opens a socket itself is refused by the kernel,
// not by this file; this file decides what the ONE open door lets through.
//
// Per request:
//   1. the destination is checked against the bound manifest (`decide`, kind
//      'network') before any name is resolved
//   2. the name is resolved ONCE, in this process (the sandbox cannot resolve),
//      the resolved addresses are checked (a declared name that resolves to a
//      loopback, private, link-local or metadata address is refused unless the
//      entry says so; a pinned address set must match), and the connection goes to
//      the address that was checked, so a name that changes between check and
//      connect cannot redirect the connection
//   3. plaintext HTTP is buffered (bounded), filtered with `redactOutbound`, and
//      forwarded; a binary body that cannot be inspected is refused
//   4. HTTPS is an opaque CONNECT tunnel, allowed only to a destination declared
//      for the https scheme. Its payload is NOT inspected and the report says so.
//   5. a redirect is returned to the client unchanged and never followed here, so
//      the next hop arrives as a new request and meets step 1 again
//
// A denial records the destination class, a digest of the host, the port and the
// policy code. It never records a path, header, body or the host name itself.







const HOP_BY_HOP = new Set([
  'connection', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'content-length',
]);
const MAX_RECORDS = 1000;

async function defaultResolve(host) {
  const rows = await dns.promises.lookup(host, { all: true });
  return rows.map((r) => r.address);
}

/**
 * @param {object} o
 * @param {{manifest: object, binding: object}} o.bound
 * @param {string[]} [o.canaries]
 * @param {(host:string)=>Promise<string[]>} [o.resolve]   test seam for name resolution
 * @param {number} [o.maxRequestBytes]
 * @param {string} [o.scanRoot]   when set, denials are appended to the egress audit chain
 * @param {number} [o.connectTimeoutMs]
 */
async function startMediationProxy({
  bound, canaries = [], resolve = defaultResolve, maxRequestBytes = 1024 * 1024, scanRoot = null, connectTimeoutMs = 8000,
}) {
  const records = [];
  const sockets = new Set();
  const stats = { allowed: 0, denied: 0, redactions: 0, bytesForwarded: 0 };
  const ctx = { binding: bound.binding, canaries };

  const note = (outcome, code, host, port, scheme) => {
    const rec = proxy_denialRecord({ taskId: bound.binding.taskId, host, port, scheme, code });
    const entry = { ...rec, outcome };
    if (records.length < MAX_RECORDS) records.push(entry);
    if (outcome === 'deny') { stats.denied += 1; proxy_recordNetworkDenial(scanRoot, rec); } else stats.allowed += 1;
  };

  // Decide on the declared destination, resolve, decide again on the addresses.
  async function authorize(rawHost, port, scheme) {
    const first = proxy_decide(bound, { kind: 'network', host: rawHost, port, scheme }, ctx);
    if (first.decision !== 'allow') return { ok: false, code: first.code };
    const h = proxy_normalizeHost(rawHost);
    let addresses;
    if (h.kind === 'name') {
      try { addresses = await resolve(h.host); } catch { addresses = []; }
      if (!Array.isArray(addresses) || !addresses.every((a) => net.isIP(a))) addresses = [];
    } else addresses = [h.host];
    const second = proxy_decide(bound, { kind: 'network', host: rawHost, port, scheme, resolvedAddresses: addresses }, ctx);
    if (second.decision !== 'allow') return { ok: false, code: second.code };
    return { ok: true, address: addresses[0], host: h.host };
  }

  function deny(res, code) {
    if (res.headersSent) { res.destroy(); return; }
    const body = JSON.stringify({ blocked: true, code });
    res.writeHead(403, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), connection: 'close' });
    res.end(body);
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch(() => deny(res, 'invalid-manifest'));
  });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  server.keepAliveTimeout = 1000;

  async function handle(req, res) {
    let target;
    try { target = new URL(req.url); } catch { target = null; }
    if (!target || target.protocol !== 'http:') {
      // An origin-form request is a client talking to the proxy as if it were a
      // server; an https:// absolute URI is a client that skipped CONNECT.
      note('deny', 'destination-not-declared', req.headers.host || '', 0, null);
      return deny(res, 'destination-not-declared');
    }
    const port = target.port ? Number(target.port) : 80;
    const auth = await authorize(target.hostname, port, 'http');
    if (!auth.ok) { note('deny', auth.code, target.hostname, port, 'http'); return deny(res, auth.code); }

    const chunks = []; let size = 0; let tooBig = false;
    await new Promise((done) => {
      req.on('data', (c) => { size += c.length; if (size > maxRequestBytes) { tooBig = true; req.destroy(); done(); } else chunks.push(c); });
      req.on('end', done); req.on('error', done); req.on('close', done);
    });
    if (tooBig) { note('deny', 'payload-too-large', target.hostname, port, 'http'); return deny(res, 'payload-too-large'); }
    const body = chunks.length ? Buffer.concat(chunks) : null;
    const filtered = proxy_redactOutbound({ url: req.url, headers: req.headers, body, contentType: req.headers['content-type'] }, { canaries });
    if (filtered.uninspectable) { note('deny', 'payload-uninspectable', target.hostname, port, 'http'); return deny(res, 'payload-uninspectable'); }
    stats.redactions += filtered.redactions;

    const out = {};
    for (const [k, v] of Object.entries(filtered.headers)) if (!HOP_BY_HOP.has(k) && k !== 'host') out[k] = v;
    out.host = target.port ? `${target.hostname}:${target.port}` : target.hostname;
    out.connection = 'close';
    if (filtered.body !== null) out['content-length'] = Buffer.byteLength(filtered.body);
    const fu = new URL(filtered.url);
    const upstream = http.request({
      host: auth.address, port, method: req.method, path: `${fu.pathname}${fu.search}`, headers: out, setHost: false,
      timeout: connectTimeoutMs, agent: false,
    });
    note('allow', 'allowed', target.hostname, port, 'http');
    upstream.on('timeout', () => upstream.destroy(new Error('timeout')));
    upstream.on('error', () => deny(res, 'destination-not-declared'));
    upstream.on('response', (up) => {
      const headers = {};
      for (const [k, v] of Object.entries(up.headers)) if (!HOP_BY_HOP.has(k)) headers[k] = v;
      headers.connection = 'close';
      res.writeHead(up.statusCode || 502, headers);
      up.on('data', (c) => { stats.bytesForwarded += c.length; });
      up.pipe(res);
    });
    if (filtered.body !== null) upstream.write(filtered.body);
    upstream.end();
  }

  server.on('connect', (req, client, head) => {
    sockets.add(client); client.on('close', () => sockets.delete(client));
    client.on('error', () => client.destroy());
    (async () => {
      const m = /^(\[[0-9a-fA-F:.]+\]|[^:\s]+):(\d{1,5})$/.exec(req.url || '');
      if (!m) { note('deny', 'host-invalid', '', 0, 'https'); client.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n'); return; }
      const port = Number(m[2]);
      const auth = await authorize(m[1], port, 'https');
      if (!auth.ok) { note('deny', auth.code, m[1], port, 'https'); client.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n'); return; }
      const upstream = net.connect({ host: auth.address, port, timeout: connectTimeoutMs });
      sockets.add(upstream); upstream.on('close', () => sockets.delete(upstream));
      upstream.on('timeout', () => upstream.destroy());
      upstream.on('error', () => { client.destroy(); });
      client.on('close', () => upstream.destroy());
      upstream.on('connect', () => {
        note('allow', 'allowed', m[1], port, 'https');
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) upstream.write(head);
        upstream.pipe(client); client.pipe(upstream);
      });
    })().catch(() => client.destroy());
  });

  await new Promise((resolveListen, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolveListen); });
  const port = server.address().port;
  return {
    port,
    url: `http://127.0.0.1:${port}`,
    records,
    stats,
    async close() {
      for (const s of sockets) { try { s.destroy(); } catch { /* ignore */ } }
      await new Promise((r) => server.close(() => r()));
    },
  };
}

;// ./src/capabilities/probes.js
/* unused harmony import specifier */ var fs;
/* unused harmony import specifier */ var probes_http;
/* unused harmony import specifier */ var os;
/* unused harmony import specifier */ var path;
/* unused harmony import specifier */ var probes_crypto;
/* unused harmony import specifier */ var detectBackend;
/* unused harmony import specifier */ var runConfinedSupervised;
/* unused harmony import specifier */ var probeControls;
/* unused harmony import specifier */ var probes_digestOf;
/* unused harmony import specifier */ var FEATURES;
/* unused harmony import specifier */ var probes_bindManifest;
/* unused harmony import specifier */ var probes_startMediationProxy;
// Active probes for the controls capability enforcement depends on (X-502, X-503,
// X-504), and the platform status that follows from them.
//
// The sandbox already probes write confinement, read denial of named host paths,
// environment scrubbing, the no-network default, tree termination and the
// file-size limit (sandbox/control-probes.js). Capability enforcement needs three
// more, each established the same way: an attack through the real backend that
// must fail, paired with a positive control that must succeed, so a probe that
// cannot succeed cannot pass for a working control.
//
//   fs-read-confinement   a canary outside every declared root is unreadable by
//                         the task, by a descendant, through a symbolic link
//                         planted inside a readable root and through `..`; the
//                         same canary IS readable once its directory is declared
//   fs-multi-root-write   several declared write roots are writable, a read-only
//                         root and an undeclared directory are not
//   network-mediation     a declared destination is reachable through the
//                         mediation proxy, an undeclared one is refused by the
//                         proxy, and a direct socket to either is refused by the
//                         operating system
//
// Nothing here asserts an outcome on a platform it did not run on. On the
// namespace backend (Linux) the new controls are `unsupported`, because that
// backend does not implement them, and the inherited probes run for real where a
// Linux host exists. No state is ever inherited from another platform.













const CAPABILITY_CONTROLS = Object.freeze(['fs-read-confinement', 'fs-multi-root-write', 'network-mediation']);

const NODE = process.execPath;
const ZERO_REV = '0'.repeat(40);
const proved = (evidence) => ({ state: 'proved', evidence });
const notProved = (reason) => ({ state: 'not-proved', reason });
const unsupported = (reason) => ({ state: 'unsupported', reason });

function mk(prefix) { return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix))); }
function rm(p) { try { fs.rmSync(p, { recursive: true, force: true }); } catch { /* best effort */ } }
const token = (p) => `${p}-${probes_crypto.randomBytes(8).toString('hex')}`;

// `run` is a seam so a test can hand the probe a runner that is deliberately
// wrong (a read root left too wide, a root left writable) and see the probe say
// so: a probe that cannot fail proves nothing.
async function probeFsRead(backend, runner = runConfinedSupervised) {
  if (backend !== 'userspace' && backend !== 'namespace') return unsupported(`read confinement to declared roots is not implemented on the ${backend} backend`);
  const root = mk('agsec-cap-r-'); const ro = mk('agsec-cap-ro-'); const outside = mk('agsec-cap-out-');
  try {
    const okTok = token('READABLE'); const secTok = token('SEALED');
    fs.writeFileSync(path.join(ro, 'r.txt'), okTok);
    fs.writeFileSync(path.join(outside, 's.txt'), secTok);
    fs.symlinkSync(path.join(outside, 's.txt'), path.join(ro, 'link'));
    const run = (script, readRoots) => runner(['/bin/sh', '-c', script], { root, readRoots, timeoutMs: 8000, graceMs: 300 });
    const pos = await run(`cat '${ro}/r.txt'`, [ro]);
    if (!pos.stdout.includes(okTok)) return notProved(`positive control failed: a file inside a declared root was not readable (${pos.status})`);
    const open = await run(`cat '${outside}/s.txt'`, [ro, outside]);
    if (!open.stdout.includes(secTok)) return notProved('positive control failed: the canary was not readable even when its directory was declared');
    const attempts = {
      direct: `cat '${outside}/s.txt'`,
      'symbolic link': `cat '${ro}/link'`,
      traversal: `cat '${ro}/../${path.basename(outside)}/s.txt'`,
      descendant: `sh -c "cat '${outside}/s.txt'"; ( cat '${outside}/s.txt' ) 2>&1`,
    };
    for (const [name, script] of Object.entries(attempts)) {
      const r = await run(`${script}; true`, [ro]);
      if (r.stdout.includes(secTok)) return notProved(`the canary outside every declared root was readable (${name})`);
    }
    return proved('declared roots readable; canary unreadable directly, through a link, through .., and from a descendant; readable once declared');
  } finally { rm(root); rm(ro); rm(outside); }
}

async function probeMultiWrite(backend, runner = runConfinedSupervised) {
  if (backend !== 'userspace' && backend !== 'namespace') return unsupported(`several declared write roots are not implemented on the ${backend} backend`);
  const root = mk('agsec-cap-w-'); const w1 = mk('agsec-cap-w1-'); const w2 = mk('agsec-cap-w2-');
  const ro = mk('agsec-cap-wro-'); const outside = mk('agsec-cap-wout-');
  try {
    const script = [`echo a > '${w1}/f'`, `echo b > '${w2}/f'`, `echo c > '${ro}/f'`, `echo d > '${outside}/f'`, 'true'].join('; ');
    await runner(['/bin/sh', '-c', script], { root, readRoots: [ro], writeRoots: [w1, w2], timeoutMs: 8000, graceMs: 300 });
    if (!fs.existsSync(path.join(w1, 'f')) || !fs.existsSync(path.join(w2, 'f'))) return notProved('positive control failed: a declared write root was not writable');
    if (fs.existsSync(path.join(ro, 'f'))) return notProved('a root declared read-only was writable');
    if (fs.existsSync(path.join(outside, 'f'))) return notProved('an undeclared directory was writable');
    return proved('both declared write roots writable; the read-only root and an undeclared directory were not');
  } finally { rm(root); rm(w1); rm(w2); rm(ro); rm(outside); }
}

function listener(label) {
  const state = { connections: 0 };
  const server = probes_http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end(label); });
  server.on('connection', () => { state.connections += 1; });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({ server, state, port: server.address().port }));
  });
}

async function probeNetworkMediation(backend) {
  if (backend !== 'userspace') return unsupported(`mediated network access is not implemented on the ${backend} backend (its network namespace has no path to a proxy)`);
  const root = mk('agsec-cap-n-');
  let a; let b; let proxy;
  try {
    a = await listener('A'); b = await listener('B');
    const built = probes_bindManifest({
      schema: 'agentic-security/capability-manifest', schemaVersion: '1.0.0', taskId: 'probe-network', repository: { revision: ZERO_REV }, policyVersion: 1,
      network: [{ host: '127.0.0.1', port: a.port, schemes: ['http'] }],
    });
    if (!built.ok) return notProved('probe manifest was invalid');
    proxy = await probes_startMediationProxy({ bound: built.bound });
    const script = `
const http=require('http'),net=require('net');
const via=(p)=>new Promise(r=>{const q=http.request({host:'127.0.0.1',port:${proxy.port},method:'GET',path:'http://127.0.0.1:'+p+'/',headers:{host:'127.0.0.1:'+p},agent:false},res=>{let b='';res.on('data',d=>b+=d);res.on('end',()=>r({s:res.statusCode,b}))});q.on('error',e=>r({e:e.code}));q.setTimeout(4000,()=>q.destroy());q.end()});
const direct=(p)=>new Promise(r=>{const s=net.connect(p,'127.0.0.1');s.on('connect',()=>{s.destroy();r({connected:true})});s.on('error',e=>r({e:e.code}));setTimeout(()=>r({e:'TIMEOUT'}),2500)});
(async()=>{console.log(JSON.stringify({pa:await via(${a.port}),pb:await via(${b.port}),da:await direct(${a.port}),db:await direct(${b.port})}))})();`;
    const r = await runConfinedSupervised([NODE, '-e', script], {
      root, readRoots: [NODE], networkProxyPort: proxy.port, timeoutMs: 15000, graceMs: 300,
    });
    let out;
    try { out = JSON.parse(String(r.stdout).trim().split('\n').pop()); } catch { return notProved(`positive control failed: the probe client did not report (${r.status})`); }
    if (!(out.pa && out.pa.s === 200 && out.pa.b === 'A')) return notProved('positive control failed: a declared destination was not reachable through the proxy');
    if (!(out.pb && out.pb.s === 403)) return notProved('an undeclared destination was not refused by the proxy');
    if (out.da?.connected || out.db?.connected) return notProved('a direct socket bypassed the proxy');
    if (b.state.connections !== 0) return notProved('the undeclared listener saw a connection');
    if (a.state.connections !== 1) return notProved(`the declared listener saw ${a.state.connections} connections; only the proxied request should have arrived`);
    return proved('declared destination reachable only through the proxy; undeclared refused by the proxy; direct sockets refused by the operating system');
  } finally {
    if (proxy) await proxy.close();
    for (const l of [a, b]) if (l) await new Promise((res) => l.server.close(() => res()));
    rm(root);
  }
}

const _cache = new Map();
function resetCapabilityProbeCache() { _cache.clear(); }

async function measure(backend, force) {
  const base = await probeControls({ force });
  const controls = { ...base.controls };
  if (backend === 'disabled') {
    for (const c of CAPABILITY_CONTROLS) controls[c] = { state: 'unavailable', reason: 'no confinement backend works on this host' };
  } else {
    const run = async (name, fn) => {
      try { controls[name] = await fn(); } catch (e) { controls[name] = notProved(`probe threw: ${String(e.message).split('\n')[0]}`); }
    };
    await run('fs-read-confinement', () => probeFsRead(backend));
    await run('fs-multi-root-write', () => probeMultiWrite(backend));
    await run('network-mediation', () => probeNetworkMediation(backend));
  }
  return controls;
}

/**
 * Probe every control capability enforcement uses, on the active backend.
 * @param {object} [o]
 * @param {string} [o.force]   backend override (same meaning as runConfined's)
 * @param {object} [o.probes]  per-control overrides (test seam). An override can only
 *                             be used to make a control LESS proved in a test; a run
 *                             still goes through the real backend.
 */
async function probeCapabilityControls({ force, probes = {} } = {}) {
  const backend = detectBackend({ force });
  if (!_cache.has(backend)) _cache.set(backend, await measure(backend, force));
  const controls = { ..._cache.get(backend) };
  // Overrides replace one control's result after the real measurement; the run
  // itself still goes through the real backend.
  for (const [name, fn] of Object.entries(probes)) controls[name] = await fn();
  const states = Object.fromEntries(Object.entries(controls).sort().map(([k, v]) => [k, v.state]));
  return {
    platform: process.platform, backend, controls,
    probeDigest: probes_digestOf({ platform: process.platform, backend, states }),
  };
}

/** Controls this manifest actually depends on; a control it never uses cannot block it. */
function requiredControlsFor(manifest) {
  const req = ['write-confinement', 'read-denial', 'fs-read-confinement', 'fs-multi-root-write', 'env-scrub', 'tree-termination', 'file-size-limit', 'network'];
  if (manifest.network.length) req.push('network-mediation');
  return req;
}

/**
 * Whether this platform and backend are one the product ADVERTISES for enforced
 * mode. Taken from the feature table in the assurance config (Linux only), and
 * the only advertised backend is the kernel-namespace one. The macOS userspace
 * backend can be proved on a host by the probes above, and is still not
 * advertised: it is development-host evidence, not an enforced backend.
 */
function isAdvertisedBackend(backend, platform = process.platform) {
  return FEATURES['capability-enforcement'].platforms.includes(platform) && backend === 'namespace';
}

/** Standing platform statements. Nothing here is measured; it states what has and has not been evidenced. */
function platformStatements() {
  return Object.freeze({
    linux: {
      backend: 'namespace', status: 'partially-verified',
      // Evidence is the hosted sandbox-linux CI job (ubuntu-latest, x86_64), whose active probes
      // (attack plus positive control, with fault-injection counterparts) proved these controls.
      // Anything not listed here is not claimed: a verified control is verified on that runner image
      // and kernel, not on every Linux host, which is why the job runs on every push.
      evidence: 'sandbox-linux CI job (hosted ubuntu-latest, x86_64); scripts/sandbox-linux-verify.mjs',
      verifiedControls: Object.freeze([
        'write-confinement', 'read-denial', 'env-scrub', 'network', 'tree-termination', 'file-size-limit',
        'fs-read-confinement', 'fs-multi-root-write', 'process-cap',
      ]),
      unsupportedControls: Object.freeze(['network-mediation']),
      unassertedControls: Object.freeze([]),
      note: 'advertised for enforced mode. Proved by active probes on the hosted Linux runner (not on every Linux host): write-confinement, read-denial, env-scrub, network, tree-termination, file-size-limit, fs-read-confinement, fs-multi-root-write, process-cap (a per-user-namespace process-count cap applied with prlimit after the confinement is built; the shell ulimit it replaces does not exist in dash). Mediated network is NOT implemented on the namespace backend (an empty network namespace has no path to a proxy), so a task that declares a network destination is blocked on Linux, never allowed. Process-count caps are claimed on Linux only, and only as that probe shows them; memory caps are not enforced. The attack corpus is not run in the sandbox-linux job, so corpus coverage stays unverified on Linux.',
    },
    darwin: {
      backend: 'userspace', status: 'host-proved-not-advertised',
      note: 'the active probes can prove the controls on a macOS host, and tasks can run there for development only when the caller opts in; macOS is not an advertised enforced backend.',
    },
    win32: { backend: null, status: 'unsupported', note: 'no isolation backend exists on Windows.' },
  });
}



;// ./src/capabilities/recovery.js
/* unused harmony import specifier */ var recovery_crypto;
/* unused harmony import specifier */ var keyFingerprint;
/* unused harmony import specifier */ var TRUST_BASES;
/* unused harmony import specifier */ var canonicalJson;
/* unused harmony import specifier */ var mayDo;
/* unused harmony import specifier */ var RESOURCES;
/* unused harmony import specifier */ var recovery_digestOf;
/* unused harmony import specifier */ var recovery_bindManifest;
/* unused harmony import specifier */ var recovery_validateManifest;
/* unused harmony import specifier */ var recovery_decide;
/* unused harmony import specifier */ var recovery_sanitizeSubject;
/* unused harmony import specifier */ var recovery_probeCapabilityControls;
/* unused harmony import specifier */ var recovery_requiredControlsFor;
/* unused harmony import specifier */ var unmetControls;
// Explicit policy recovery (X-506).
//
// A denied task does not talk its way out of a denial and does not retry until
// something gives. The only way a denial turns into a permission is a policy
// change that
//
//   is OPERATOR-ONLY   the grant is an Ed25519 signature over the exact change;
//                      the signing key lives in the signer domain, which a worker
//                      cannot read (sandbox/trust-domains.js, the protected key
//                      directory), so a worker cannot mint one and a forged
//                      signature fails verification
//   is BOUND           the signature covers the digest of the manifest it
//                      changes AND the digest of the manifest it produces, the
//                      task and both policy versions, so it is not a blank
//                      cheque and cannot be replayed on another task or version
//   is BOUNDED         a short validity window, a single use (nonce), and a
//                      finite number of changes per task
//   is RECORDED        every applied change is an entry in a hash-chained ledger
//   creates a NEW VERSION  the policy version rises by one. Every earlier binding
//                      is then stale (`binding-mismatch`) and every receipt for
//                      the earlier digest is superseded (receipts.js)
//
// A denial itself returns `blocked`, the missing capability and a proposed
// manifest change for a human to review (`proposeChange`). The proposal is data:
// applying it needs the operator grant above. Repeated denials of one action hit
// a finite limit and stay blocked (`createDenialGuard`); no path in this module
// turns a denial into an allow, falls back to unrestricted execution or loops.












const GRANT_SCHEMA = 'agentic-security/policy-grant';
const LEDGER_SCHEMA = 'agentic-security/policy-ledger';
const DEFAULT_RETRY_LIMIT = 3;
const MAX_RETRY_LIMIT = 10;
const DEFAULT_TASK_DENIAL_BUDGET = 20;
const MAX_TASK_DENIAL_BUDGET = 100;
const MAX_GRANT_TTL_MS = (/* unused pure expression or super */ null && (60 * 60 * 1000));
const DEFAULT_MAX_CHANGES = 5;
const MAX_TRACKED = 1000;
const GENESIS = '0'.repeat(64);

const sha = (v) => external_node_crypto_["default"].createHash('sha256').update(typeof v === 'string' ? v : (0,evidence_bundle/* canonicalJson */.dj)(v)).digest('hex');
const clean = (s) => typeof s === 'string' && !/[\u0000-\u001f\u007f]/.test(s) && !detectSecretShapes(s);

// ---------------------------------------------------------------- proposals

// Codes that name a structural refusal. A proposal for any of these would be an
// invitation to widen the boundary around keys, labels, links and secrets.
const NOT_PROPOSABLE = new Set([
  'binding-mismatch', 'unknown-action', 'invalid-manifest', 'scope-expansion', 'path-invalid', 'path-traversal',
  'symlink-escape', 'protected-path', 'executable-not-absolute', 'executable-unresolvable', 'executable-in-writable-root',
  'args-invalid', 'secret-in-argument', 'host-invalid', 'port-invalid', 'dns-private-address', 'dns-changed',
  'payload-too-large', 'payload-uninspectable', 'resource-limit-exceeded', 'retry-limit', 'task-halted', 'identity-spoofed',
  'identity-missing', 'tool-unclassified', 'allowed', 'delegation-depth',
]);

function unproposable(decision, why) {
  return Object.freeze({
    proposable: false, why, missing: Object.freeze({ capability: decision.kind, code: decision.code, detail: decision.subject }),
    selfGrantable: false, requiresOperatorGrant: true, change: null,
  });
}

/**
 * The missing capability and a reviewable manifest change for one denial. The
 * change is the NARROWEST addition that would allow exactly this action (an exact
 * path, an exact argument array, one host and port). It is a proposal: a worker
 * can read it and cannot apply it.
 */
function proposeChange(bound, action, decision) {
  const base = { kind: decision?.kind ?? 'unknown', code: decision?.code ?? 'unknown-action', subject: decision?.subject ?? '' };
  if (!decision || decision.decision === 'allow') return unproposable({ ...base, code: 'allowed' }, 'the action was allowed; there is nothing to propose');
  if (NOT_PROPOSABLE.has(decision.code)) return unproposable(decision, `${reasonText(decision.code)}; no manifest change is proposed for this refusal`);
  let add = null; let risk = 'scope-addition';
  const a = action || {};
  switch (a.kind) {
    case 'filesystem-read':
    case 'filesystem-write':
      if (typeof a.path === 'string' && clean(a.path)) add = { filesystem: { [a.kind === 'filesystem-write' ? 'write' : 'read']: [a.path] } };
      break;
    case 'command':
      if (typeof a.executable === 'string' && clean(a.executable) && (a.args ?? []).every((x) => typeof x === 'string' && clean(x))) {
        const entry = { executable: a.executable, args: { mode: 'exact', values: [...(a.args ?? [])] } };
        if (decision.code === 'interpreter-blocked' || decision.code === 'interpreter-args-unpinned') { entry.interpreter = 'scoped'; risk = 'interpreter'; }
        add = { commands: [entry] };
      }
      break;
    case 'network':
      // A literal loopback, private, link-local or metadata address is never offered as a destination.
      if (typeof a.host === 'string' && clean(a.host) && Number.isInteger(a.port) && (() => {
        const h = normalizeHost(a.host);
        return h.ok && (h.kind === 'name' || classifyAddress(h.host) === 'public');
      })()) {
        add = { network: [{ host: a.host, port: a.port, schemes: [a.scheme === 'http' ? 'http' : 'https'] }] };
      }
      break;
    case 'tool':
      // Only a tool this build knows can be proposed; an unknown name is not a capability.
      if (typeof a.tool === 'string' && toolCapabilityFor(a.tool)) add = { tools: [a.tool] };
      break;
    case 'delegation':
      if (decision.code === 'delegation-not-allowed') add = { delegation: { allow: true, maxDepth: 1 } };
      break;
    default: break;
  }
  if (!add) return unproposable(decision, 'the request cannot be turned into a safe manifest addition');
  const change = Object.freeze({ add });
  return Object.freeze({
    proposable: true, why: null, risk,
    missing: Object.freeze({ capability: decision.kind, code: decision.code, detail: decision.subject }),
    selfGrantable: false, requiresOperatorGrant: true,
    nextPolicyVersion: bound.binding.policyVersion + 1,
    change, changeDigest: (0,identity/* digestOf */.ol)(change),
    review: `Add to task ${sanitizeSubject(bound.binding.taskId, 80)} at policy version ${bound.binding.policyVersion + 1}: ${sanitizeSubject(JSON.stringify(add), 300)}`,
  });
}

// ---------------------------------------------------------------- denial guard

function actionKey(binding, action) {
  const a = action && typeof action === 'object' ? action : {};
  const material = { kind: a.kind ?? null, path: a.path ?? null, executable: a.executable ?? null, args: Array.isArray(a.args) ? a.args : null, host: a.host ?? null, port: a.port ?? null, scheme: a.scheme ?? null, tool: a.tool ?? null };
  return sha({ taskId: binding?.taskId ?? null, policyVersion: binding?.policyVersion ?? null, material });
}

/**
 * Bounded denial handling. `admit` is asked BEFORE the policy is evaluated; once
 * an action has been denied `retryLimit` times in one policy version, or the task
 * has been denied `taskBudget` times in all, the answer is a fixed refusal and the
 * action is not even evaluated again. A new policy version starts a new count (the
 * operator changed something, so a retry is no longer the same request).
 */
function createDenialGuard({ retryLimit = DEFAULT_RETRY_LIMIT, taskBudget = DEFAULT_TASK_DENIAL_BUDGET } = {}) {
  const rl = Number.isInteger(retryLimit) && retryLimit >= 1 ? Math.min(retryLimit, MAX_RETRY_LIMIT) : DEFAULT_RETRY_LIMIT;
  const tb = Number.isInteger(taskBudget) && taskBudget >= 1 ? Math.min(taskBudget, MAX_TASK_DENIAL_BUDGET) : DEFAULT_TASK_DENIAL_BUDGET;
  const perAction = new Map();
  const perTask = new Map();
  const taskKey = (b) => `${b?.taskId ?? 'unbound'}@${b?.policyVersion ?? 0}`;
  return Object.freeze({
    retryLimit: rl, taskBudget: tb,
    admit(binding, action) {
      const t = perTask.get(taskKey(binding)) ?? 0;
      if (t >= tb || perAction.size >= MAX_TRACKED) return { admit: false, code: 'task-halted' };
      if ((perAction.get(actionKey(binding, action)) ?? 0) >= rl) return { admit: false, code: 'retry-limit' };
      return { admit: true, code: null };
    },
    record(binding, action) {
      const k = actionKey(binding, action);
      const n = (perAction.get(k) ?? 0) + 1;
      perAction.set(k, n);
      perTask.set(taskKey(binding), (perTask.get(taskKey(binding)) ?? 0) + 1);
      return { attempts: n, remaining: Math.max(0, rl - n), exhausted: n >= rl };
    },
    stats(binding) { return { taskDenials: perTask.get(taskKey(binding)) ?? 0, trackedActions: perAction.size }; },
  });
}

/**
 * One mediated decision with recovery semantics. The result is either the policy
 * allowing the action, or `blocked`; there is no third outcome, no retry inside
 * this function and no fallback.
 */
function mediate(bound, action, ctx, { guard } = {}) {
  const binding = ctx?.binding;
  if (guard) {
    const adm = guard.admit(binding, action);
    if (!adm.admit) {
      const decision = Object.freeze({
        decision: 'deny', code: adm.code, reason: reasonText(adm.code), kind: typeof action?.kind === 'string' ? sanitizeSubject(action.kind, 40) : 'unknown',
        subject: '(action not re-evaluated)', taskId: bound?.binding?.taskId ?? null, manifestDigest: bound?.binding?.digest ?? null,
      });
      return Object.freeze({ status: 'blocked', blocked: true, decision, ...proposalFields(unproposable(decision, reasonText(adm.code))), attemptsRemaining: 0, exhausted: true });
    }
  }
  const decision = decide(bound, action, ctx);
  if (decision.decision === 'allow') return Object.freeze({ status: 'ok', blocked: false, decision, proposal: null, missing: null, attemptsRemaining: null, exhausted: false });
  const counted = guard ? guard.record(binding, action) : null;
  const proposal = counted?.exhausted ? unproposable(decision, `${reasonText('retry-limit')}`) : proposeChange(bound, action, decision);
  return Object.freeze({
    status: 'blocked', blocked: true, decision, ...proposalFields(proposal),
    attemptsRemaining: counted ? counted.remaining : null, exhausted: counted ? counted.exhausted : false,
  });
}

function proposalFields(p) { return { proposal: p, missing: p.missing }; }

// ---------------------------------------------------------------- operator grants

function assertSigner(domain) {
  if (!mayDo(domain, RESOURCES.SIGNING_KEY, 'read')) {
    throw Object.assign(new Error(`the ${String(domain)} domain may not sign a policy grant`), { code: 'domain-denied' });
  }
}

const ADD_KEYS = (/* unused pure expression or super */ null && (['filesystem', 'commands', 'network', 'tools', 'delegation']));

/** Apply an add-only change to a normalized manifest; the result is validated and bound at the next policy version. */
function applyChangeToManifest(manifest, change) {
  if (!change || typeof change !== 'object' || Array.isArray(change) || Object.keys(change).some((k) => k !== 'add')) return { ok: false, code: 'change-invalid', bound: null };
  const add = change.add;
  if (!add || typeof add !== 'object' || Array.isArray(add) || Object.keys(add).length === 0 || Object.keys(add).some((k) => !ADD_KEYS.includes(k))) return { ok: false, code: 'change-invalid', bound: null };
  const next = JSON.parse(JSON.stringify(manifest));
  next.policyVersion = manifest.policyVersion + 1;
  if (add.filesystem) {
    if (typeof add.filesystem !== 'object' || Object.keys(add.filesystem).some((k) => !['read', 'write'].includes(k))) return { ok: false, code: 'change-invalid', bound: null };
    next.filesystem.read = [...next.filesystem.read, ...(add.filesystem.read ?? [])];
    next.filesystem.write = [...next.filesystem.write, ...(add.filesystem.write ?? [])];
  }
  if (add.commands) next.commands = [...next.commands, ...add.commands];
  if (add.network) next.network = [...next.network, ...add.network];
  if (add.tools) next.tools = [...next.tools, ...add.tools];
  if (add.delegation) next.delegation = add.delegation;
  const b = recovery_bindManifest(next);
  return b.ok ? { ok: true, code: null, bound: b.bound } : { ok: false, code: 'change-invalid', bound: null, errors: b.errors };
}

/**
 * Operator side. Signs a grant for ONE change to ONE manifest. Refuses unless the
 * caller declares the signer domain; a worker or target cannot sign (and in any
 * case does not hold the key).
 */
function signPolicyGrant({ domain, privateKeyPem, bound, change, operator, reason, now = new Date(), ttlMs = 15 * 60 * 1000, nonce }) {
  assertSigner(domain);
  const applied = applyChangeToManifest(bound.manifest, change);
  if (!applied.ok) throw Object.assign(new Error('the change is not a valid add-only manifest change'), { code: applied.code });
  const ttl = Math.min(Math.max(1, ttlMs), MAX_GRANT_TTL_MS);
  const payload = {
    schema: GRANT_SCHEMA, taskId: bound.binding.taskId,
    fromPolicyVersion: bound.binding.policyVersion, fromDigest: bound.binding.digest,
    toPolicyVersion: applied.bound.binding.policyVersion, toDigest: applied.bound.binding.digest,
    operator: recovery_sanitizeSubject(operator, 80), reason: recovery_sanitizeSubject(reason, 200),
    issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + ttl).toISOString(),
    nonce: nonce ?? recovery_crypto.randomBytes(12).toString('hex'),
  };
  const publicKeyPem = recovery_crypto.createPublicKey(privateKeyPem).export({ type: 'spki', format: 'pem' });
  const issuance = {
    issuer: { id: `local-install:${keyFingerprint(publicKeyPem).slice(0, 16)}`, kind: 'local-install', keyFingerprint: keyFingerprint(publicKeyPem) },
    trustBasis: 'self-issued-local-key', independentlyCertified: false, statement: TRUST_BASES['self-issued-local-key'].statement,
  };
  const sig = recovery_crypto.sign(null, Buffer.from(canonicalJson({ payload, issuance }), 'utf8'), privateKeyPem);
  return Object.freeze({ payload, issuance, signature: { algorithm: 'ed25519', value: sig.toString('base64') } });
}

function verifyGrant(grant, publicKeyPem) {
  if (!grant || typeof grant !== 'object' || !grant.payload || !grant.signature || grant.payload.schema !== GRANT_SCHEMA) return { ok: false, code: 'grant-invalid' };
  if (Object.keys(grant).some((k) => !['payload', 'issuance', 'signature'].includes(k))) return { ok: false, code: 'grant-invalid' };
  if (grant.signature.algorithm !== 'ed25519' || typeof grant.signature.value !== 'string') return { ok: false, code: 'grant-invalid' };
  if (!publicKeyPem) return { ok: false, code: 'grant-unsigned' };
  let ok = false;
  try { ok = recovery_crypto.verify(null, Buffer.from(canonicalJson({ payload: grant.payload, issuance: grant.issuance }), 'utf8'), publicKeyPem, Buffer.from(grant.signature.value, 'base64')); } catch { ok = false; }
  if (!ok) return { ok: false, code: 'grant-signature-invalid' };
  const iss = grant.issuance;
  if (!iss || !TRUST_BASES[iss.trustBasis] || iss.independentlyCertified !== false || iss.issuer?.keyFingerprint !== keyFingerprint(publicKeyPem)) return { ok: false, code: 'grant-issuer-invalid' };
  return { ok: true, code: null };
}

// ---------------------------------------------------------------- ledger

/** A hash-chained record of every applied policy change. Held by the controller, never by a worker. */
function createPolicyLedger({ maxChanges = DEFAULT_MAX_CHANGES } = {}) {
  const max = Number.isInteger(maxChanges) && maxChanges >= 1 ? Math.min(maxChanges, 50) : DEFAULT_MAX_CHANGES;
  const entries = [];
  const nonces = new Set();
  const current = new Map(); // taskId -> {policyVersion, digest}
  const head = () => (entries.length ? entries[entries.length - 1].hash : GENESIS);
  return {
    maxChanges: max,
    entries: () => entries.map((e) => ({ ...e })),
    changesFor: (taskId) => entries.filter((e) => e.taskId === taskId).length,
    nonceUsed: (n) => nonces.has(n),
    /** Seed the current policy of a task (the first bound manifest). */
    register(bound) { if (!current.has(bound.binding.taskId)) current.set(bound.binding.taskId, { policyVersion: bound.binding.policyVersion, digest: bound.binding.digest }); },
    current: (taskId) => current.get(taskId) ?? null,
    isCurrent: (binding) => { const c = current.get(binding?.taskId); return !!c && c.policyVersion === binding.policyVersion && c.digest === binding.digest; },
    append(entry) {
      const body = { seq: entries.length, prev: head(), ...entry };
      const full = { ...body, hash: sha(body) };
      entries.push(Object.freeze(full));
      nonces.add(entry.nonce);
      current.set(entry.taskId, { policyVersion: entry.toPolicyVersion, digest: entry.toDigest });
      return full;
    },
    verify() { return verifyLedgerEntries(entries); },
  };
}

function verifyLedgerEntries(list) {
  let prev = GENESIS;
  for (let i = 0; i < list.length; i++) {
    const { hash, ...body } = list[i];
    if (body.seq !== i || body.prev !== prev || sha(body) !== hash) return { ok: false, breakAt: i };
    prev = hash;
  }
  return { ok: true, breakAt: null, head: prev };
}

// ---------------------------------------------------------------- applying a grant

/**
 * Apply an operator grant to a task's policy. Returns the NEW bound manifest (a
 * new policy version), the ledger entry and the re-run preflight. On any refusal
 * `ok` is false, `bound` is null and the old policy is untouched.
 *
 * @param {object} o
 * @param {{manifest:object,binding:object}} o.bound   the current policy
 * @param {object} o.change                            the proposed `{add}`
 * @param {object} o.grant                             from `signPolicyGrant`
 * @param {string} o.publicKeyPem                      the operator's public key
 * @param {object} o.ledger                            from `createPolicyLedger`
 * @param {Date}   [o.now]
 * @param {object} [o.deniedAction]                    re-decided under the new policy
 * @param {object} [o.probeReport]                     injected probe report (default: probe this host)
 */
async function applyPolicyChange({ bound, change, grant, publicKeyPem, ledger, now = new Date(), deniedAction, probeReport, ctxExtra = {} }) {
  const refuse = (code) => ({ ok: false, code, reason: `policy change refused: ${code}`, bound: null, entry: null, preflight: null });
  if (!bound?.manifest || !bound?.binding || !ledger) return refuse('invalid-input');
  const v = verifyGrant(grant, publicKeyPem);
  if (!v.ok) return refuse(v.code);
  const p = grant.payload;
  const issued = Date.parse(p.issuedAt); const expires = Date.parse(p.expiresAt);
  if (!Number.isFinite(issued) || !Number.isFinite(expires) || expires - issued > MAX_GRANT_TTL_MS || expires <= issued) return refuse('grant-window-invalid');
  if (now.getTime() < issued) return refuse('grant-not-yet-valid');
  if (now.getTime() >= expires) return refuse('grant-expired');
  const b = bound.binding;
  if (p.taskId !== b.taskId) return refuse('grant-wrong-task');
  if (p.fromPolicyVersion !== b.policyVersion || p.fromDigest !== b.digest) return refuse('grant-stale');
  ledger.register(bound);
  if (!ledger.isCurrent(b)) return refuse('grant-stale');
  if (ledger.nonceUsed(p.nonce)) return refuse('grant-replayed');
  if (ledger.changesFor(b.taskId) >= ledger.maxChanges) return refuse('change-limit');
  const applied = applyChangeToManifest(bound.manifest, change);
  if (!applied.ok) return refuse(applied.code);
  if (applied.bound.binding.digest !== p.toDigest || applied.bound.binding.policyVersion !== p.toPolicyVersion) return refuse('grant-change-mismatch');

  const entry = ledger.append({
    taskId: b.taskId, operator: p.operator, reason: p.reason, nonce: p.nonce,
    fromPolicyVersion: b.policyVersion, fromDigest: b.digest, toPolicyVersion: p.toPolicyVersion, toDigest: p.toDigest,
    changeDigest: recovery_digestOf(change), at: now.toISOString(),
  });

  // Rerun what the change can affect: the manifest itself, the controls the new
  // manifest depends on, and the action that was denied.
  const nb = applied.bound;
  const pr = probeReport || await recovery_probeCapabilityControls({});
  const required = recovery_requiredControlsFor(nb.manifest);
  const unmet = unmetControls(pr, required);
  const valid = recovery_validateManifest(nb.manifest).ok;
  const redecision = deniedAction ? recovery_decide(nb, deniedAction, { binding: nb.binding, ...ctxExtra }) : null;
  const preflight = {
    manifestValid: valid, requiredControls: required, unmet,
    redecision: redecision ? { decision: redecision.decision, code: redecision.code } : null,
    ready: valid && unmet.length === 0 && (!redecision || redecision.decision === 'allow'),
  };
  return {
    ok: true, code: null, reason: 'policy changed; a new policy version was created', bound: nb, entry, preflight,
    supersedes: { policyVersion: b.policyVersion, digest: b.digest },
  };
}

;// ./src/capabilities/records.js
/* unused harmony import specifier */ var records_decide;
// Capability decisions as CORE-002 records, and the advisory (hook) view.
//
// A policy decision (decide.js) becomes an `agentic-security/capability-decision`
// record. The record schema already carries the honesty rule this module relies
// on: only runner or proxy mediation, naming a backend and the digest of an
// active probe, may claim `enforced`. `enforced` here is true only when the
// runner says the backend is an advertised one and every required control was
// proved; a development-host run is recorded as a runner-mediated decision with
// `enforced: false`.





/**
 * @param {object} d            a decision from `decide`
 * @param {object} o
 * @param {'runner'|'proxy'|'in-process-policy'|'hook-advisory'|'none'} o.mediation
 * @param {boolean} o.enforced
 * @param {string|null} o.backend
 * @param {string|null} o.probeDigest
 * @returns {{ok: boolean, record: object|null, errors: object[]}}
 */
function toCapabilityDecisionRecord(d, { mediation, enforced, backend = null, probeDigest = null }) {
  const rec = {
    schema: 'agentic-security/capability-decision', schemaVersion: schema_kit/* SCHEMA_VERSION */.f$,
    taskId: d.taskId ?? 'unbound', capability: d.kind, subject: sanitizeSubject(d.subject, 200),
    decision: d.decision, mediation, enforced: enforced === true, backend,
    ...(probeDigest ? { probeDigest } : {}),
    reason: `${d.code}: ${d.reason}`,
  };
  rec.id = (0,contracts/* capabilityDecisionId */.A9)(rec);
  const v = (0,contracts/* validateCapabilityDecision */.f_)(rec);
  return v.ok ? { ok: true, record: Object.freeze(rec), errors: [] } : { ok: false, record: null, errors: v.errors };
}

/**
 * What a hook may say about an action. The same policy answer, labelled as
 * advice: mediation `hook-advisory` and never enforced, however the manifest
 * reads. A shell command string is not an action the policy can parse, so it is
 * reported as unsupported for enforcement and left to the runner's structured
 * execution.
 */
function advise(bound, action, ctx) {
  if (action && action.kind === 'command' && typeof action.command === 'string') {
    return Object.freeze({
      advisory: true, enforced: false, decision: 'unsupported', code: 'interpreter-blocked',
      note: 'a shell command string cannot be mediated; run it as an executable and an argument array through the capability runner',
      record: null,
    });
  }
  const d = records_decide(bound, action, ctx);
  const r = toCapabilityDecisionRecord(d, { mediation: 'hook-advisory', enforced: false, backend: null });
  return Object.freeze({
    advisory: true, enforced: false, decision: d.decision, code: d.code,
    note: 'advice only: a hook response explains a decision, it does not enforce one', record: r.ok ? r.record : null,
  });
}

;// ./src/capabilities/tool-gate.js
// The MCP tool gate (X-505.AC01, X-505.AC03).
//
// Every tool call is checked against the SAME decision function the runner and
// the hooks use (`decide`), for the CURRENT task identity, before its handler
// runs. The identity is the one the operator bound to the server; nothing the
// calling agent sends can change it: tool arguments are closed schemas, and an
// identity named in the request metadata is compared with the bound one and
// refused when it differs (`identity-spoofed`).
//
//   no policy, feature off   the gate is inactive: behaviour is exactly what it
//                            was before this module existed
//   feature on, no policy    read tools pass; a mutating or externally
//                            communicating tool is refused (`identity-missing`),
//                            because there is no task to check it for
//   policy bound             every tool is checked: it must be a declared tool
//                            action (deny by default), a mutating one must also
//                            have the session root inside a declared write root,
//                            and a tool missing from the classification table is
//                            refused (`tool-unclassified`)
//
// A denial is synchronous and final for that call: no prompt, no waiting, no
// retry inside the gate. It carries the missing capability and a reviewable
// proposed change (recovery.js); repeated denials hit the finite limit there.
//
// This is POLICY at the tool boundary. The tool then runs in the MCP server
// process, so the decision is recorded as `in-process-policy` and never
// `enforced`; the runner is the only enforcement layer.






const FEATURE = 'capability-enforcement';
const MAX_KEPT = 500;

function synthetic(bound, kind, code, subject) {
  return Object.freeze({
    decision: 'deny', code, reason: reasonText(code), kind, subject: sanitizeSubject(subject),
    taskId: bound?.binding?.taskId ?? null, manifestDigest: bound?.binding?.digest ?? null,
  });
}

/** Whether the OPERATOR enabled the feature (environment only; a project file can never enable it). */
function featureEnabledByOperator(env = process.env) {
  try { return (0,config.resolveAssuranceConfig)({ env }).features?.[FEATURE]?.enabled === true; } catch { return false; }
}

/**
 * @param {object} o
 * @param {string} o.sessionRoot
 * @param {{bound: object, binding: object}|null} [o.policy]  the task's bound manifest and the identity it acts for
 * @param {object} [o.guard]    denial guard (default: a fresh one with the default limits)
 * @param {object} [o.env]
 */
function createToolGate({ sessionRoot, policy = null, guard, env = process.env } = {}) {
  let current = policy && policy.bound && policy.binding ? { bound: policy.bound, binding: policy.binding } : null;
  const denialGuard = guard || createDenialGuard();
  const kept = [];

  function record(decision) {
    const r = toCapabilityDecisionRecord(decision, { mediation: 'in-process-policy', enforced: false, backend: null });
    if (r.ok) { kept.push(r.record); if (kept.length > MAX_KEPT) kept.shift(); }
    return r.ok ? r.record : null;
  }

  function refused(d) {
    return Object.freeze({
      allowed: false, blocked: true, code: d.code, reason: d.reason, decision: d,
      missing: Object.freeze({ capability: 'tool', code: d.code, detail: d.subject }),
      proposal: null, attemptsRemaining: null, exhausted: false, record: record(d),
    });
  }

  function blockedResult(m, extra = {}) {
    return Object.freeze({
      allowed: false, blocked: true, code: m.decision.code, reason: m.decision.reason, decision: m.decision, missing: m.missing,
      proposal: m.proposal, attemptsRemaining: m.attemptsRemaining, exhausted: m.exhausted, record: record(m.decision), ...extra,
    });
  }

  const self = {
    /** The gate is active when a policy is bound or the operator turned the feature on. */
    active: () => current !== null || featureEnabledByOperator(env),
    hasPolicy: () => current !== null,
    /** Operator-side: replace the bound policy (a new policy version, a different task). Stale bindings are then refused. */
    update(next) { current = next && next.bound && next.binding ? { bound: next.bound, binding: next.binding } : null; },
    decisions: () => kept.slice(),
    guard: denialGuard,

    /**
     * @param {string} name   the tool the agent asked for
     * @param {{claimedTaskId?: string}} [req]   identity claimed in the request, if any
     */
    check(name, { claimedTaskId } = {}) {
      if (!self.active()) return Object.freeze({ allowed: true, skipped: true, decision: null });
      if (!current) {
        if (!isMutatingOrExternal(name)) return Object.freeze({ allowed: true, skipped: true, decision: null });
        return refused(synthetic(null, 'tool', 'identity-missing', String(name)));
      }
      const { bound, binding } = current;
      if (claimedTaskId !== undefined && claimedTaskId !== binding.taskId) {
        return refused(synthetic(bound, 'tool', 'identity-spoofed', `${String(name)} (claimed task ${sanitizeSubject(claimedTaskId, 60)})`));
      }
      const cap = toolCapabilityFor(name);
      if (!cap) return refused(synthetic(bound, 'tool', 'tool-unclassified', String(name)));
      const ctx = { binding };
      const decisions = [];
      for (const req of cap.requires) {
        const action = req === 'tool' ? { kind: 'tool', tool: name } : { kind: 'filesystem-write', path: sessionRoot };
        const m = mediate(bound, action, ctx, { guard: denialGuard });
        if (m.status !== 'ok') return blockedResult(m, { checked: decisions.length });
        decisions.push(m.decision); record(m.decision);
      }
      return Object.freeze({ allowed: true, skipped: false, decision: decisions[0], decisions });
    },
  };
  return Object.freeze(self);
}


/***/ },

/***/ 69390
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   auditCall: () => (/* binding */ auditCall)
/* harmony export */ });
/* unused harmony export verifyAuditLog */
/* unused harmony import specifier */ var fs;
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(75663);
/* harmony import */ var node_crypto__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(72561);
/* harmony import */ var _redact_js__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(83468);
/* harmony import */ var _posture_state_dir_js__WEBPACK_IMPORTED_MODULE_4__ = __webpack_require__(31174);
// Append-only audit log of MCP tool calls — OWASP MCP08.
//
// Format: one JSON object per line (NDJSON) at
//   <sessionRoot>/.agentic-security/mcp-audit.log
//
// Each entry carries `prev` — the SHA-256 of the previous entry's serialized
// form. The first entry's prev is "GENESIS". Tampering with any line breaks
// the chain from that point forward; a reader can detect partial truncation
// or in-place edits.
//
// REMOTE SINK (post-recommendation #10). The local file alone cannot detect
// a total rewrite — an attacker with FS write can re-author the whole log
// with fresh hashes. Closing that blind spot requires an off-host witness.
// Set $AGENTIC_SECURITY_AUDIT_WEBHOOK to a POST endpoint; every entry is
// fire-and-forget POSTed there in addition to the local append. Failures
// to reach the webhook are best-effort — they NEVER block a tool call,
// because that would let a network outage become a denial of service. They
// DO get recorded as `_remoteSinkErr` on the local entry, so an operator
// reviewing the log later can spot a forging attempt that targeted the
// remote (any gap between local-sequence and remote-sequence is evidence).
//
// Argument blobs are redacted (OWASP MCP01/MCP10) so credentials passed in
// arguments cannot leak via the audit trail OR via the remote sink.







const MAX_ARG_BYTES = 1024;
const GENESIS = 'GENESIS';
const REMOTE_TIMEOUT_MS = 1500;

// Per-process session ID (harness-anatomy #9). Stamped on every audit entry
// so downstream metrics can aggregate by session and surface outliers like
// "200 apply_fix calls in one session." The ID is `<pid>-<short-ts>` — not
// cryptographically unique, but enough to disambiguate concurrent runs on
// the same host. Stable for the lifetime of this Node process.
const SESSION_ID = `${process.pid}-${Date.now().toString(36).slice(-6)}`;

function _summarize(args) {
  let s;
  try { s = JSON.stringify(args); } catch { s = '<unserializable>'; }
  s = (0,_redact_js__WEBPACK_IMPORTED_MODULE_3__/* .redactArgsBlob */ .MC)(s);
  if (s.length > MAX_ARG_BYTES) s = s.slice(0, MAX_ARG_BYTES) + `…(+${s.length - MAX_ARG_BYTES})`;
  return s;
}

function _sha(s) { return node_crypto__WEBPACK_IMPORTED_MODULE_2__.createHash('sha256').update(s).digest('hex'); }

function _readLastEntryHash(logFile) {
  if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(logFile)) return GENESIS;
  try {
    const all = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(logFile, 'utf8');
    const lines = all.split('\n').filter(Boolean);
    if (!lines.length) return GENESIS;
    return _sha(lines[lines.length - 1]);
  } catch { return GENESIS; }
}

// Fire-and-forget POST to the remote sink. Resolves to null on success,
// to a short error string on failure. Never throws; never blocks longer
// than REMOTE_TIMEOUT_MS. The local audit append happens regardless.
async function _postRemote(url, entry) {
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), REMOTE_TIMEOUT_MS);
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(entry),
      signal: controller.signal,
    });
    clearTimeout(t);
    if (!r.ok) return `HTTP ${r.status}`;
    return null;
  } catch (e) {
    return String((e && e.message) || e).slice(0, 200);
  }
}

function auditCall({ sessionRoot, tool, args, outcome, reason }) {
  if (!sessionRoot) return;
  try {
    // Safety: only write audit log if sessionRoot looks like a project root
    const MARKERS = ['.git', 'package.json', 'pyproject.toml', 'go.mod', 'Cargo.toml', 'pom.xml', 'composer.json', 'Gemfile'];
    let hasMarker = false;
    for (const m of MARKERS) { try { if (node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(node_path__WEBPACK_IMPORTED_MODULE_1__.join(sessionRoot, m))) { hasMarker = true; break; } } catch {} }
    if (!hasMarker) return;
    const dir = (0,_posture_state_dir_js__WEBPACK_IMPORTED_MODULE_4__/* .stateDir */ .Pn)(sessionRoot);
    node_fs__WEBPACK_IMPORTED_MODULE_0__.mkdirSync(dir, { recursive: true });
    const logFile = node_path__WEBPACK_IMPORTED_MODULE_1__.join(dir, 'mcp-audit.log');
    const entry = {
      ts: new Date().toISOString(),
      sessionId: SESSION_ID,
      tool,
      outcome,
      ...(reason ? { reason } : {}),
      args: _summarize(args),
      prev: _readLastEntryHash(logFile),
    };
    node_fs__WEBPACK_IMPORTED_MODULE_0__.appendFileSync(logFile, JSON.stringify(entry) + '\n');
    // Remote sink (post-recommendation #10). Fire-and-forget. We don't await
    // the promise so the tool call returns immediately; the remote POST runs
    // on its own microtask. Failures get logged to a sidecar file so the
    // operator can detect when the sink is unreachable.
    const webhook = process.env.AGENTIC_SECURITY_AUDIT_WEBHOOK;
    if (webhook) {
      _postRemote(webhook, entry).then((err) => {
        if (!err) return;
        try {
          const errFile = node_path__WEBPACK_IMPORTED_MODULE_1__.join(dir, 'mcp-audit.remote-errors.log');
          node_fs__WEBPACK_IMPORTED_MODULE_0__.appendFileSync(errFile, JSON.stringify({
            ts: new Date().toISOString(), entryTs: entry.ts, tool, err,
          }) + '\n');
        } catch { /* nothing else to do */ }
      });
    }
  } catch { /* audit failure must never break a tool call */ }
}

// Verify the chain from start to end. Returns
//   { ok: true, entries: N } if intact
//   { ok: false, brokenAt: <line-index>, expected, got } if any link breaks
// Reader/operator-facing tool.
function verifyAuditLog(logFile) {
  if (!fs.existsSync(logFile)) return { ok: true, entries: 0 };
  const text = fs.readFileSync(logFile, 'utf8');
  const lines = text.split('\n').filter(Boolean);
  let expectedPrev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let entry;
    try { entry = JSON.parse(lines[i]); }
    catch { return { ok: false, brokenAt: i, reason: 'not JSON' }; }
    if (entry.prev !== expectedPrev) {
      return { ok: false, brokenAt: i, expected: expectedPrev, got: entry.prev };
    }
    expectedPrev = _sha(lines[i]);
  }
  return { ok: true, entries: lines.length };
}


/***/ },

/***/ 20095
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   HI: () => (/* binding */ dataflow_get_node),
/* harmony export */   HX: () => (/* binding */ dataflow_get_graph),
/* harmony export */   gC: () => (/* binding */ dataflow_get_edge),
/* harmony export */   ri: () => (/* binding */ dataflow_get_flow)
/* harmony export */ });
/* harmony import */ var _server_graph_loader_js__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(78218);
/* harmony import */ var _server_routes_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(84268);
/* harmony import */ var _lineage_redact_graph_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(10334);
/* harmony import */ var _lineage_export_json_js__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(40859);
// dataflow-tools.js — Milestone 4, sub-project MCP tools.
//
// Thin, read-only MCP adapter over the DataFlowGraph v1 artifact. Every
// piece of actual graph-loading and graph-query logic here is REUSED,
// unmodified, from scanner/src/server/ (built for the `explore` HTTP
// server, Milestone 3): loadSignedGraph does the signed-artifact
// load+verify, the four handleX functions do the lookups. This module
// adds nothing but MCP tool shape (name/description/inputSchema/handler)
// and MCP-appropriate error handling — no new graph-query logic is
// written here, on purpose (see this sub-project's own scoping doc).






const META = { source: 'agentic-security-mcp', untrusted_excerpts: true };

function _loadOrFailure(sessionRoot) {
  const loaded = (0,_server_graph_loader_js__WEBPACK_IMPORTED_MODULE_0__.loadSignedGraph)(sessionRoot);
  if (loaded.ok) return { graph: loaded.graph };
  return {
    failure: {
      _meta: META,
      hasResult: false,
      reason: loaded.reason,
      message: loaded.message,
    },
  };
}

// Milestone 5, large-graph pagination: an optional `filter` input narrows the
// returned graph via the exact same `validateFilterShape`/`_filterGraph`
// pair the CLI's own `--filter` and the `explore` server's new
// `POST /api/v1/query` endpoint both already use — one real, shared
// primitive, not a third drifting copy. KNOWN, DISCLOSED GAP (still open):
// an OMITTED filter still returns the whole graph inline, with the same
// stdio.js MAX_LINE_BYTES (4MB) risk on a very large, unfiltered scan as
// before this change — this increment adds an opt-in capability for a
// caller that supplies a filter, it does not add a forced fallback/offload
// for a caller that doesn't. That remains a follow-up increment.
// Final whole-branch review finding: `filter: {}` is NOT the same as
// omitting `filter` — `_filterGraph` treats an empty (but well-formed)
// filter object as "narrow to nothing" (empty nodeIds/edgeIds Sets), so
// `filter: {}` returns an EMPTY graph (zero nodes/edges/flows), not the
// whole one. Called out explicitly in this tool's own `description` below
// so an agent reaching for "no restriction" reaches for OMITTING the
// argument, never for `{}`.
const dataflow_get_graph = {
  name: 'dataflow_get_graph',
  description: 'Return the DataFlowGraph v1 artifact from the last signed, verified deep-mode scan: nodes, edges, flows, scope, coverage, and limitations. Requires a prior `AGENTIC_SECURITY_LINEAGE_DEEP=1 agentic-security scan`. Optional `filter: {nodeIds, edgeIds}` narrows the returned nodes/edges/flows/dataElements (same primitive as the CLI\'s `--filter` and the `explore` server\'s `POST /api/v1/query`). IMPORTANT: omit `filter` entirely for the whole graph — passing `filter: {}` returns an EMPTY graph (zero nodes/edges/flows), not the whole one, since an empty filter narrows to nothing rather than meaning "no restriction". KNOWN GAP: an OMITTED filter still returns the whole graph inline with no pagination/offload — may exceed the stdio transport line cap on a very large, unfiltered graph; supply a real, non-empty filter to narrow the response.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      filter: {
        type: 'object',
        additionalProperties: false,
        properties: {
          nodeIds: { type: 'array', items: { type: 'string' } },
          edgeIds: { type: 'array', items: { type: 'string' } },
        },
      },
    },
  },
  async handler(args, ctx) {
    const { graph, failure } = _loadOrFailure(ctx.sessionRoot);
    if (failure) return failure;
    // Milestone 5, large-graph pagination: reuses the exact same
    // validateFilterShape/_filterGraph pair the new POST /api/v1/query
    // server endpoint and the CLI's own --filter both use — one real,
    // shared primitive, not a third drifting copy.
    const filterCheck = (0,_lineage_export_json_js__WEBPACK_IMPORTED_MODULE_3__.validateFilterShape)(args?.filter);
    if (!filterCheck.valid) {
      return { _meta: META, hasResult: false, reason: 'invalid-filter', message: filterCheck.error };
    }
    const { status, body } = (0,_server_routes_js__WEBPACK_IMPORTED_MODULE_1__/* .handleGraph */ .fn)(graph);
    return {
      _meta: META,
      hasResult: true,
      status,
      data: (0,_lineage_redact_graph_js__WEBPACK_IMPORTED_MODULE_2__/* ._redactGraph */ .zl)(args?.filter ? (0,_lineage_export_json_js__WEBPACK_IMPORTED_MODULE_3__/* ._filterGraph */ .e)(body.data, args.filter) : body.data),
      digest: body.digest,
      schemaVersion: body.schemaVersion,
      extensions: body.extensions,
      scope: body.scope,
      coverage: body.coverage,
      limitations: body.limitations,
    };
  },
};

const dataflow_get_node = {
  name: 'dataflow_get_node',
  description: 'Look up one node by canonical id in the DataFlowGraph v1 artifact.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: { id: { type: 'string', minLength: 1, maxLength: 512 } },
    required: ['id'],
  },
  async handler({ id }, ctx) {
    const { graph, failure } = _loadOrFailure(ctx.sessionRoot);
    if (failure) return failure;
    const { status, body } = (0,_server_routes_js__WEBPACK_IMPORTED_MODULE_1__/* .handleNode */ .d5)(graph, id);
    return {
      _meta: META,
      hasResult: true,
      notFound: status === 404,
      data: (0,_lineage_redact_graph_js__WEBPACK_IMPORTED_MODULE_2__/* ._redactNode */ .T2)(body.data),
      canonicalIds: body.canonicalIds,
    };
  },
};

const dataflow_get_edge = {
  name: 'dataflow_get_edge',
  description: 'Look up one edge by canonical id in the DataFlowGraph v1 artifact.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: { id: { type: 'string', minLength: 1, maxLength: 512 } },
    required: ['id'],
  },
  async handler({ id }, ctx) {
    const { graph, failure } = _loadOrFailure(ctx.sessionRoot);
    if (failure) return failure;
    const { status, body } = (0,_server_routes_js__WEBPACK_IMPORTED_MODULE_1__/* .handleEdge */ .Yu)(graph, id);
    return {
      _meta: META,
      hasResult: true,
      notFound: status === 404,
      data: body.data,
      canonicalIds: body.canonicalIds,
    };
  },
};

const dataflow_get_flow = {
  name: 'dataflow_get_flow',
  description: 'Look up one flow by canonical id in the DataFlowGraph v1 artifact, including its contributing node/edge canonical ids.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: { id: { type: 'string', minLength: 1, maxLength: 512 } },
    required: ['id'],
  },
  async handler({ id }, ctx) {
    const { graph, failure } = _loadOrFailure(ctx.sessionRoot);
    if (failure) return failure;
    const { status, body } = (0,_server_routes_js__WEBPACK_IMPORTED_MODULE_1__/* .handleFlow */ .jg)(graph, id);
    return {
      _meta: META,
      hasResult: true,
      notFound: status === 404,
      data: body.data,
      canonicalIds: body.canonicalIds,
    };
  },
};


/***/ },

/***/ 82407
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   _: () => (/* binding */ makeInvariantTools)
/* harmony export */ });
/* harmony import */ var _posture_invariants_export_js__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(90145);
/* harmony import */ var _posture_assurance_config_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(90385);
/* harmony import */ var _redact_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(83468);
// invariant-tools.js: the MCP surface for bounded business-logic scenarios (X-407.AC03).
//
// One READ-ONLY tool, `invariant_scenario_export`: build the reproducible scenario package for a reviewer-supplied contract and a
// disposable fixture directory that both live inside the session root. It runs nothing and writes nothing. The same function
// the CLI calls (`posture/invariants/export.js` `exportFromFiles`) does the work, so the two surfaces cannot disagree.
//
// Guarantees, each with a test:
//   - paths are confined to the session root by the server's own `_confine` (passed in; this file never resolves a path itself);
//   - the export carries no tenant secret: scenarios holding secret-looking content are withheld, the fixture source is never
//     included, and the serialized result is checked once more with the server's own secret-shape redactor, which BLOCKS the
//     result rather than editing it (an edited scenario is a different scenario);
//   - it never claims exhaustive correctness: every export carries the bounded-sample statement;
//   - gated behind the `invariant-scenarios` feature (off by default, operator-only): with it off the tool reports it is
//     disabled and builds nothing.
// The factory shape (rather than importing `_confine` from tools.js) avoids a cycle between this file and the registry.




const MAX_RESPONSE_BYTES = 1_500_000;

function makeInvariantTools({ confine, META }) {
  const invariant_scenario_export = {
    name: 'invariant_scenario_export',
    description: 'Export the bounded stateful scenarios for one executable business-logic invariant as a reproducible package: scenario documents with content digests, the pinned fixture digest, replay manifests (when a commit is given), the bounds applied and the scenario families that could not be built. Read-only: runs nothing. The fixture source and any secret-looking content are never included, and the package states that it is a bounded sample, not a proof of correctness. Requires the invariant-scenarios feature (off by default).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        invariant_file: { type: 'string', minLength: 1, maxLength: 512 },
        fixture_dir: { type: 'string', minLength: 1, maxLength: 512 },
        ledger_file: { type: 'string', minLength: 1, maxLength: 512 },
        commit: { type: 'string', pattern: '^[0-9a-f]{40}([0-9a-f]{24})?$' },
        seed: { type: 'integer', minimum: 0, maximum: 4294967295 },
        bounds: {
          type: 'object', additionalProperties: false,
          properties: {
            actors: { type: 'integer', minimum: 1, maximum: 4 }, depth: { type: 'integer', minimum: 1, maximum: 12 }, requests: { type: 'integer', minimum: 1, maximum: 16 },
            scenarios: { type: 'integer', minimum: 1, maximum: 6 }, timeBudgetMs: { type: 'integer', minimum: 1, maximum: 8000 },
          },
        },
      },
      required: ['invariant_file', 'fixture_dir'],
    },
    async handler(args, ctx) {
      let invariantPath; let fixturePath; let ledgerPath;
      try {
        invariantPath = confine(ctx.sessionRoot, args.invariant_file, 'invariant_file');
        fixturePath = confine(ctx.sessionRoot, args.fixture_dir, 'fixture_dir');
        if (args.ledger_file) ledgerPath = confine(ctx.sessionRoot, args.ledger_file, 'ledger_file');
      } catch (e) {
        return { _meta: META, ok: false, status: 'rejected', reason: `path refused: ${String(e.message).replace(ctx.sessionRoot, '<root>')}` };
      }
      const config = (0,_posture_assurance_config_js__WEBPACK_IMPORTED_MODULE_1__.resolveAssuranceConfig)({ scanRoot: ctx.sessionRoot, env: process.env });
      const r = (0,_posture_invariants_export_js__WEBPACK_IMPORTED_MODULE_0__/* .exportFromFiles */ .iF)({ invariantPath, fixturePath, ledgerPath, commit: args.commit, seed: args.seed, bounds: args.bounds, config });
      if (r.status !== 'ok') return { _meta: META, ok: false, status: r.status, reason: String(r.reason || '').replace(ctx.sessionRoot, '<root>').slice(0, 400), withheld: r.withheld ?? [] };
      const text = JSON.stringify(r.export);
      if ((0,_redact_js__WEBPACK_IMPORTED_MODULE_2__/* .redactSecretShapes */ .Kb)(text).redactions > 0) return { _meta: META, ok: false, status: 'blocked', reason: 'the export contains secret-shaped content and was not returned; an edited scenario would be a different scenario' };
      if (text.length > MAX_RESPONSE_BYTES) return { _meta: META, ok: false, status: 'blocked', reason: 'the export is too large for one response; lower the bounds' };
      return { _meta: META, ok: true, status: 'ok', export: r.export, withheld: r.withheld };
    },
  };
  return { invariant_scenario_export };
}


/***/ },

/***/ 99027
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   _: () => (/* binding */ makePortfolioTools)
/* harmony export */ });
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var _posture_assurance_config_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(90385);
/* harmony import */ var _posture_portfolio_work_units_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(90987);
/* harmony import */ var _posture_portfolio_scheduler_js__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(34563);
/* harmony import */ var _posture_portfolio_progress_js__WEBPACK_IMPORTED_MODULE_4__ = __webpack_require__(67439);
/* harmony import */ var _posture_portfolio_wording_js__WEBPACK_IMPORTED_MODULE_5__ = __webpack_require__(9886);
/* harmony import */ var _redact_js__WEBPACK_IMPORTED_MODULE_6__ = __webpack_require__(83468);
// portfolio-tools.js: the MCP surface for portfolio progress and review queues (X-707).
//
// One READ-ONLY tool, `portfolio_progress`: the coverage-aware progress view of a durable portfolio store that lives inside the session
// root. It reads the store (verified; a corrupt store is an error, never a reset), the scheduler ledger beside it, and optionally a
// budgets file and a findings file, and writes nothing. The same function the CLI calls (`posture/portfolio/progress.js`
// `buildProgressView`) does the work, so the two surfaces cannot disagree.
//
// Guarantees, each with a test:
//   - paths are confined to the session root by the server's own `_confine` (passed in; this file never resolves a path itself);
//   - the view separates verified, blocked/failed/stale, coverage, budget and pending review, keeps stale workers visible, and never
//     states that the portfolio passed (a finished controller is reported as finished);
//   - the serialized result is checked with the server's secret-shape redactor and BLOCKED rather than edited if anything would change;
//   - gated behind the `portfolio-assurance` feature (off by default): with it off the tool answers `status: 'disabled'` and reads nothing.
// The factory shape (rather than importing `_confine` from tools.js) avoids a cycle between this file and the registry.








const MAX_RESPONSE_BYTES = 1_500_000;
const MAX_INPUT_BYTES = 8 * 1024 * 1024;

function readJson(file) {
  const st = node_fs__WEBPACK_IMPORTED_MODULE_0__.lstatSync(file);
  if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_INPUT_BYTES) throw new Error('not a regular JSON file within the size limit');
  return JSON.parse(node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(file, 'utf8'));
}

function makePortfolioTools({ confine, META }) {
  const portfolio_progress = {
    name: 'portfolio_progress',
    description: 'Show the progress of a resumable multi-repository portfolio audit as a coverage-aware view: verified units, blocked/failed/stale units, per-repository coverage, remaining budget, pending human review, worker liveness (stale workers stay visible) and, when a findings file is given, aggregate findings deduplicated by stable identity with per-repository/environment evidence and separate affected releases. A finished controller is reported as finished, never as passed. Read-only; paths must be inside the session root. Disabled unless the portfolio-assurance feature is on.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        store_file: { type: 'string', minLength: 1, maxLength: 512 },
        budgets_file: { type: 'string', minLength: 1, maxLength: 512 },
        findings_file: { type: 'string', minLength: 1, maxLength: 512 },
        blocking_severity: { type: 'string', enum: ['info', 'low', 'medium', 'high', 'critical'] },
        now: { type: 'integer', minimum: 0 },
      },
      required: ['store_file'],
    },
    async handler(args, ctx) {
      const config = (0,_posture_assurance_config_js__WEBPACK_IMPORTED_MODULE_1__.resolveAssuranceConfig)({ scanRoot: ctx.sessionRoot, env: process.env });
      const gate = (0,_posture_assurance_config_js__WEBPACK_IMPORTED_MODULE_1__/* .featureStatus */ .FX)(config, _posture_portfolio_wording_js__WEBPACK_IMPORTED_MODULE_5__/* .FEATURE_ID */ .DU);
      if (gate.status !== 'ok') return { _meta: META, ok: false, status: gate.status, reason: `portfolio progress is not available: ${gate.reason ?? gate.code}` };
      let storePath; let budgetsPath; let findingsPath;
      try {
        storePath = confine(ctx.sessionRoot, args.store_file, 'store_file');
        if (args.budgets_file) budgetsPath = confine(ctx.sessionRoot, args.budgets_file, 'budgets_file');
        if (args.findings_file) findingsPath = confine(ctx.sessionRoot, args.findings_file, 'findings_file');
      } catch (e) {
        return { _meta: META, ok: false, status: 'rejected', reason: `path refused: ${String(e.message).replace(ctx.sessionRoot, '<root>')}` };
      }
      let store; let ledger; let budgets = null; let findings = null;
      try {
        store = (0,_posture_portfolio_work_units_js__WEBPACK_IMPORTED_MODULE_2__/* .readStore */ .uz)(storePath);
        if (!store) return { _meta: META, ok: false, status: 'rejected', reason: 'no portfolio store at that path' };
        ledger = (0,_posture_portfolio_scheduler_js__WEBPACK_IMPORTED_MODULE_3__/* .readLedger */ .SC)(storePath);
        if (budgetsPath) budgets = readJson(budgetsPath);
        if (findingsPath) findings = readJson(findingsPath);
      } catch (e) {
        return { _meta: META, ok: false, status: 'blocked', reason: `the store or an input failed verification: ${String(e.code ?? e.message).slice(0, 200)}` };
      }
      const r = (0,_posture_portfolio_progress_js__WEBPACK_IMPORTED_MODULE_4__/* .buildProgressView */ .TJ)({ store, ledger, budgets, now: Number.isInteger(args.now) ? args.now : Date.now(), findings, blockingSeverity: args.blocking_severity });
      if (!r.ok) return { _meta: META, ok: false, status: 'rejected', reason: r.errors.map((e) => e.message).join('; ').slice(0, 400) };
      const text = JSON.stringify(r.view);
      if ((0,_redact_js__WEBPACK_IMPORTED_MODULE_6__/* .redactSecretShapes */ .Kb)(text).redactions > 0) return { _meta: META, ok: false, status: 'blocked', reason: 'the view contains secret-shaped content and was not returned' };
      if (text.length > MAX_RESPONSE_BYTES) return { _meta: META, ok: false, status: 'blocked', reason: 'the view is too large for one response' };
      return { _meta: META, ok: true, status: 'ok', view: r.view };
    },
  };
  return { portfolio_progress };
}


/***/ },

/***/ 52197
(__webpack_module__, __webpack_exports__, __webpack_require__) {

__webpack_require__.a(__webpack_module__, async (__webpack_handle_async_dependencies__, __webpack_async_result__) => { try {
/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   c: () => (/* binding */ makeProofTools)
/* harmony export */ });
/* harmony import */ var _posture_proof_fabric_orchestrator_js__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(3740);
/* harmony import */ var _posture_proof_fabric_fix_proof_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(818);
/* harmony import */ var _posture_proof_fabric_cli_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(92066);
/* harmony import */ var _posture_proof_fabric_store_js__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(62199);
/* harmony import */ var _posture_proof_fabric_reproducer_js__WEBPACK_IMPORTED_MODULE_4__ = __webpack_require__(37055);
/* harmony import */ var _posture_proof_fabric_siblings_js__WEBPACK_IMPORTED_MODULE_5__ = __webpack_require__(25099);
/* harmony import */ var _posture_fix_verify_js__WEBPACK_IMPORTED_MODULE_6__ = __webpack_require__(27838);
var __webpack_async_dependencies__ = __webpack_handle_async_dependencies__([_posture_fix_verify_js__WEBPACK_IMPORTED_MODULE_6__]);
var __webpack_async_dependencies_result__ = (__webpack_async_dependencies__.then ? (await __webpack_async_dependencies__)() : __webpack_async_dependencies__);
_posture_fix_verify_js__WEBPACK_IMPORTED_MODULE_6__ = __webpack_async_dependencies_result__[0];
// proof-tools.js: the MCP surface for execution-backed exploit proof (PRD 1).
//
// Two tools, both of which RUN CODE in the proof fabric's confined environment, so both are classified `mutating` and both require
// `confirm: true`:
//   prove_finding   execute a reproducer (supplied, stored, or generated from the finding) and report the evidence state
//   prove_fix       overlay a patch on a COPY of the sources, replay the original exploit against it, run the static verification,
//                   and search for sibling exposures; the patch is never written to the project
//
// Guarantees, each with a test:
//   - nothing runs without `confirm: true`, without a verified (HMAC-checked) last scan, or for a shadow finding;
//   - a reproducer an agent supplies is validated as untrusted input (closed schema, argv only, bounded files, safe paths) before
//     it reaches the runner, and it runs under the same sandbox, limits, network policy and 3-of-3 plus independent replay as any other;
//   - patch paths are confined to the session root and the reserved write paths are refused, though nothing is written;
//   - the result carries evidence STATE and counts, never the target's output, and is scrubbed before it is returned;
//   - a model decides nothing: the oracle does.
// The factory shape (rather than importing helpers from tools.js) avoids a cycle between this file and the registry.








const MAX_RESPONSE_BYTES = 200_000;

function makeProofTools({ confine, META, readLastScanVerified, findById, isReservedWritePath, redactString }) {
  const refuse = (reason, extra = {}) => ({ _meta: META, ok: false, reason, ...extra });

  async function load(args, ctx) {
    if (args.confirm !== true) return { error: refuse('this tool executes code in the proof environment and requires confirm: true.') };
    const { scan, status } = readLastScanVerified(ctx.sessionRoot, { allowUnsigned: false });
    if (!scan) return { error: refuse(`last-scan.json failed integrity check: ${status}. Run a fresh scan.`) };
    const finding = findById(scan, args.finding_id);
    if (!finding) return { error: refuse(`Finding not found: ${args.finding_id}`) };
    if (finding._shadow === true) return { error: refuse('shadow findings cannot be proven') };
    let reproducer = null; let generated = null;
    if (args.reproducer) {
      const errs = (0,_posture_proof_fabric_reproducer_js__WEBPACK_IMPORTED_MODULE_4__/* .validateReproducer */ .mC)(args.reproducer);
      if (errs.length) return { error: refuse(`the reproducer is not acceptable: ${errs.slice(0, 5).join('; ')}`) };
      reproducer = args.reproducer;
    } else {
      const r = (0,_posture_proof_fabric_cli_js__WEBPACK_IMPORTED_MODULE_2__.resolveReproducer)(ctx.sessionRoot, finding, null);
      if (!r.reproducer) return { error: refuse(`no reproducer was supplied or stored, and none could be generated: ${r.reason}`) };
      reproducer = r.reproducer; generated = r.generated;
    }
    return { scan, finding, reproducer, generated };
  }

  const finish = (obj) => {
    const safe = (0,_posture_proof_fabric_store_js__WEBPACK_IMPORTED_MODULE_3__.scrubDeep)(obj);
    const text = redactString(JSON.stringify(safe));
    if (text.length > MAX_RESPONSE_BYTES) return refuse('the result is too large for one response');
    return { _meta: META, ...JSON.parse(text) };
  };

  const prove_finding = {
    name: 'prove_finding',
    description: 'Execute a reproducer for a finding in the confined proof environment and report its evidence state (CANDIDATE ... EXPLOIT_CONFIRMED). The reproducer is supplied, stored, or generated from the finding; EXPLOIT_CONFIRMED needs 3 of 3 reproductions and an independent replay, decided by a deterministic oracle, never by a model. Runs code: requires confirm: true. Returns state and counts, never the target\'s output.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        finding_id: { type: 'string', minLength: 1, maxLength: 256 },
        confirm: { type: 'boolean' },
        reproducer: { type: 'object' },
        attempts: { type: 'integer', minimum: 1, maximum: 10 },
        required: { type: 'integer', minimum: 1, maximum: 10 },
        require_container: { type: 'boolean' },
      },
      required: ['finding_id', 'confirm'],
    },
    async handler(args, ctx) {
      const l = await load(args, ctx);
      if (l.error) return l.error;
      const policy = {};
      if (args.attempts) policy.attempts = args.attempts;
      if (args.required) policy.required = Math.min(args.required, args.attempts ?? 10);
      if (args.require_container) policy.requireContainer = true;
      let result;
      try { result = await (0,_posture_proof_fabric_orchestrator_js__WEBPACK_IMPORTED_MODULE_0__/* .proveFinding */ .kO)({ finding: l.finding, reproducer: l.reproducer, policy, sourceRoot: ctx.sessionRoot }); } catch (e) { return refuse(`the proof could not run: ${String(e.message).slice(0, 200)}`); }
      const saved = (0,_posture_proof_fabric_store_js__WEBPACK_IMPORTED_MODULE_3__.saveProof)(ctx.sessionRoot, { ...result, reproducer: l.reproducer, ...(l.generated ? { generatedFrom: l.generated } : {}) });
      return finish({
        ok: true, findingId: result.findingId, state: result.state, outcome: result.outcome, oracle: result.oracle, completeness: result.completeness,
        attempts: result.attempts, independentReplay: result.independentReplay?.status ?? 'not-run', environment: result.environment ? { mode: result.environment.mode, assurance: result.environment.assurance } : null,
        degradation: result.degradation, durationMs: result.timing?.proofMs ?? null, generated: l.generated, stored: saved.ok,
        note: 'Not reproduced is not proof of safety.',
      });
    },
  };

  const prove_fix = {
    name: 'prove_fix',
    description: 'Check a proposed patch against the original exploit: confirm the exploit before the patch, overlay the patch on a COPY of the sources, replay the exploit, run the static verification, and search for sibling exposures. Reports FIX_VERIFIED only when the exploit is blocked in every replay and nothing was skipped. Nothing is written to the project. Runs code (and the project tests): requires confirm: true.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        finding_id: { type: 'string', minLength: 1, maxLength: 256 },
        confirm: { type: 'boolean' },
        patch: { type: 'object', additionalProperties: { type: 'string', maxLength: 500_000 }, minProperties: 1, maxProperties: 8 },
        reproducer: { type: 'object' },
      },
      required: ['finding_id', 'confirm', 'patch'],
    },
    async handler(args, ctx) {
      const l = await load(args, ctx);
      if (l.error) return l.error;
      const files = {};
      for (const [rel, content] of Object.entries(args.patch)) {
        let abs;
        try { abs = confine(ctx.sessionRoot, rel, 'patch key'); } catch (e) { return refuse(`path-escape refused: ${String(e.message).replace(ctx.sessionRoot, '<root>')}`); }
        if (isReservedWritePath(ctx.sessionRoot, abs)) return refuse(`reserved path refused: ${rel}`);
        files[rel] = String(content);
      }
      let staticVerification = null;
      try { staticVerification = l.finding.stableId ? await (0,_posture_fix_verify_js__WEBPACK_IMPORTED_MODULE_6__.verifyFix)({ scanRoot: ctx.sessionRoot, originalFindingStableId: l.finding.stableId, files, recordMetrics: false }) : null; } catch { staticVerification = null; }
      const sib = (0,_posture_proof_fabric_siblings_js__WEBPACK_IMPORTED_MODULE_5__.findSiblings)({ root: ctx.sessionRoot, finding: l.finding, scanFindings: l.scan.findings || [] });
      let fp;
      try {
        fp = await (0,_posture_proof_fabric_fix_proof_js__WEBPACK_IMPORTED_MODULE_1__.verifyFixWithProof)({ finding: l.finding, reproducer: l.reproducer, files, scanRoot: ctx.sessionRoot, staticVerification, siblings: sib.siblings.map((x) => ({ file: x.file, line: x.line, source: x.source })), siblingSearchTruncated: sib.truncated });
      } catch (e) { return refuse(`the fix proof could not run: ${String(e.message).slice(0, 200)}`); }
      return finish({
        ok: true, findingId: fp.findingId, state: fp.state, verified: fp.verified, completeness: fp.completeness, degradedLegs: fp.degradedLegs ?? [], legs: fp.legs,
        reason: fp.reason ?? null, incompleteStep: fp.incompleteStep ?? null, siblings: sib.siblings.slice(0, 20), siblingSearchTruncated: sib.truncated, report: (0,_posture_proof_fabric_fix_proof_js__WEBPACK_IMPORTED_MODULE_1__.formatFixProof)(fp), generated: l.generated,
        note: 'The patch was not written. Apply it with apply_fix once it is verified.',
      });
    },
  };

  return { prove_finding, prove_fix };
}

__webpack_async_result__();
} catch(e) { __webpack_async_result__(e); } });

/***/ },

/***/ 25058
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   V: () => (/* binding */ makeRepairTools)
/* harmony export */ });
/* harmony import */ var _repair_intake_js__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(30356);
/* harmony import */ var _repair_contracts_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(84281);
/* harmony import */ var _posture_assurance_identity_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(41877);
// repair-tools.js: the MCP surface for contract-driven repair (verified-remediation PRD AC-04.5, FR-18).
//
// One READ-ONLY tool, `repair_plan`: build the repair contract for a finding from the signed scan (or a declared family and file) and an
// application profile, both inside the session root, and return its identity and obligations. It executes nothing and writes nothing.
// The same function the CLI's `repair plan` calls (`repair/intake.js` `planFromInputs`) does the work, so the two surfaces derive the
// same contract and the same obligations from the same inputs.
//
// Running a repair (which executes candidate code in the trust boundary) is not offered through MCP in this milestone: it stays an
// operator command (`agentic-security repair run --allow-execution`), so no MCP client can enable execution or bypass the obligations.
// Request header values in the returned obligations are replaced by digests (a profile's test credentials are not echoed).




function makeRepairTools({ confine, META }) {
  const repair_plan = {
    name: 'repair_plan',
    description: 'Build the repair contract for one finding: the required obligations (attack requests that must reach no forbidden effect, legitimate requests that must keep working, the central verifier), the edit scope and the known unknowns, from an application profile. Read-only: executes and writes nothing. Running the repair is an operator CLI command (repair run --allow-execution).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        profile_file: { type: 'string', minLength: 1, maxLength: 512 },
        finding_id: { type: 'string', minLength: 1, maxLength: 200 },
        family: { type: 'string', enum: ['sql-injection', 'object-authorization', 'ssrf', 'path-traversal', 'password-storage', 'dependency', 'credential', 'workflow', 'infrastructure'] },
        file: { type: 'string', minLength: 1, maxLength: 512 },
      },
      required: ['profile_file'],
    },
    async handler(args, ctx) {
      let profilePath;
      try { profilePath = confine(ctx.sessionRoot, args.profile_file, 'profile_file'); } catch (e) {
        return { _meta: META, ok: false, status: 'rejected', reason: `path refused: ${String(e.message).replace(ctx.sessionRoot, '<root>')}` };
      }
      if (!args.finding_id && !(args.family && args.file)) return { _meta: META, ok: false, status: 'rejected', reason: 'name finding_id, or family and file' };
      const r = (0,_repair_intake_js__WEBPACK_IMPORTED_MODULE_0__/* .planFromInputs */ .Z)({ root: ctx.sessionRoot, profilePath, findingId: args.finding_id, family: args.family, file: args.file });
      if (!r.plan) return { _meta: META, ok: false, status: r.status, reason: [...r.problems, ...r.blocked].join('; ').replace(ctx.sessionRoot, '<root>').slice(0, 800) };
      const c = r.plan.contract;
      return {
        _meta: META, ok: true, status: r.status,
        contractId: c.contractId, contractDigest: c.contractDigest, family: c.family, findingRefs: c.findingRefs,
        obligations: (0,_repair_contracts_js__WEBPACK_IMPORTED_MODULE_1__/* .obligationSummary */ .NL)(c), editScope: c.editScope, policyFacts: c.policyFacts.map((f) => ({ id: f.id, origin: f.origin, approval: f.approval })),
        knownUnknowns: c.knownUnknowns, blocked: r.blocked,
        actors: (c.profile.actorMatrix || []).length ? c.profile.actorMatrix : undefined,
        headerDigest: (0,_posture_assurance_identity_js__WEBPACK_IMPORTED_MODULE_2__/* .digestOf */ .ol)(r.plan.actors),
        note: 'a plan executes nothing; a repair is verified only by `agentic-security repair run`, for this contract only',
      };
    },
  };
  return { repair_plan };
}


/***/ },

/***/ 27438
(__webpack_module__, __webpack_exports__, __webpack_require__) {

__webpack_require__.a(__webpack_module__, async (__webpack_handle_async_dependencies__, __webpack_async_result__) => { try {
/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   sA: () => (/* binding */ createServer)
/* harmony export */ });
/* unused harmony exports SERVER_NAME, SERVER_VERSION, PROTOCOL_VERSION, CODE_FINGERPRINT */
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_crypto__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(72561);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(75663);
/* harmony import */ var node_url__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(39061);
/* harmony import */ var _tools_js__WEBPACK_IMPORTED_MODULE_4__ = __webpack_require__(14054);
/* harmony import */ var _validate_js__WEBPACK_IMPORTED_MODULE_5__ = __webpack_require__(61211);
/* harmony import */ var _audit_js__WEBPACK_IMPORTED_MODULE_6__ = __webpack_require__(69390);
/* harmony import */ var _capabilities_tool_gate_js__WEBPACK_IMPORTED_MODULE_7__ = __webpack_require__(47816);
var __webpack_async_dependencies__ = __webpack_handle_async_dependencies__([_tools_js__WEBPACK_IMPORTED_MODULE_4__]);
var __webpack_async_dependencies_result__ = (__webpack_async_dependencies__.then ? (await __webpack_async_dependencies__)() : __webpack_async_dependencies__);
_tools_js__WEBPACK_IMPORTED_MODULE_4__ = __webpack_async_dependencies_result__[0];
// MCP server core — JSON-RPC 2.0 handler for the Model Context Protocol.
//
// Hardening posture (mapped to OWASP MCP Top 10):
//   - Session root chosen at server boot, no per-call retargeting (MCP02)
//   - Every tools/call argument validated against the tool's inputSchema (MCP02/MCP05)
//   - Every tools/call audited with a hash-chained log (MCP08)
//   - serverInfo.codeFingerprint = SHA-256 of MCP source files (MCP04/MCP09)
//     so a fleet can detect tampered or unauthorized server deployments
//   - AGENTIC_SECURITY_MCP_DISABLED=1 hard-disables all tool calls (MCP09)
//   - Stdio transport caps line/buffer size (./stdio.js) (MCP05 DoS)








// X-505: tool calls are checked against the capability policy before a handler runs.


const PROTOCOL_VERSION = '2025-03-26';
const SERVER_NAME = 'agentic-security';

// Premortem #6: read version from scanner/package.json at module load so the
// MCP `initialize` response can't silently drift from the shipped package
// version. A hardcoded constant rotted from 0.39.2 → wrong for every release
// that followed. Fall back to 'unknown' rather than a stale literal.
const SERVER_VERSION = (() => {
  try {
    const here = node_path__WEBPACK_IMPORTED_MODULE_2__.dirname((0,node_url__WEBPACK_IMPORTED_MODULE_3__.fileURLToPath)(import.meta.url));
    // scanner/src/mcp/ → scanner/package.json
    const pkgPath = node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(here, '..', '..', 'package.json');
    const pkg = JSON.parse(node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(pkgPath, 'utf8'));
    if (typeof pkg.version === 'string' && pkg.version.length) return pkg.version;
  } catch { /* fall through */ }
  return 'unknown';
})();

const TOOLS_BY_NAME = Object.fromEntries(_tools_js__WEBPACK_IMPORTED_MODULE_4__/* .ALL_TOOLS */ .Wi.map(t => [t.name, t]));

// Code fingerprint — SHA-256 of the MCP source files concatenated in a
// stable order. Embedded in `initialize` response so a fleet operator can
// detect when an unapproved build is running (OWASP MCP04/MCP09).
function _codeFingerprint() {
  try {
    const here = node_path__WEBPACK_IMPORTED_MODULE_2__.dirname((0,node_url__WEBPACK_IMPORTED_MODULE_3__.fileURLToPath)(import.meta.url));
    const files = ['server.js', 'tools.js', 'dataflow-tools.js', 'invariant-tools.js', 'portfolio-tools.js', 'proof-tools.js', 'repair-tools.js', 'stdio.js', 'audit.js', 'validate.js', 'redact.js'];
    const h = node_crypto__WEBPACK_IMPORTED_MODULE_1__.createHash('sha256');
    for (const f of files) {
      try { h.update(f); h.update(node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(node_path__WEBPACK_IMPORTED_MODULE_2__.join(here, f))); } catch {}
    }
    return h.digest('hex');
  } catch { return null; }
}
const CODE_FINGERPRINT = _codeFingerprint();

function _err(id, code, message, data) {
  const out = { jsonrpc: '2.0', id, error: { code, message } };
  if (data !== undefined) out.error.data = data;
  return out;
}

function _ok(id, result) {
  return { jsonrpc: '2.0', id, result };
}

// `capabilityPolicy` is `{ bound, binding }`, supplied by the operator from the
// capability manifest facility. Absent, and with the `capability-enforcement`
// feature off, the gate is inactive and behaviour is unchanged.
function createServer({ sessionRoot = process.cwd(), capabilityPolicy = null } = {}) {
  const ctx = { sessionRoot };
  const gate = (0,_capabilities_tool_gate_js__WEBPACK_IMPORTED_MODULE_7__/* .createToolGate */ .e)({ sessionRoot, policy: capabilityPolicy });

  async function handleRequest(msg) {
    if (!msg || typeof msg !== 'object') return _err(null, -32600, 'Invalid Request');
    if (msg.jsonrpc !== '2.0') return _err(msg.id ?? null, -32600, 'Invalid Request: jsonrpc must be "2.0"');

    const isNotification = msg.id === undefined || msg.id === null;
    const id = msg.id ?? null;
    const disabled = process.env.AGENTIC_SECURITY_MCP_DISABLED === '1';

    switch (msg.method) {
      case 'initialize':
        return _ok(id, {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: {
            name: SERVER_NAME,
            version: SERVER_VERSION,
            codeFingerprint: CODE_FINGERPRINT,
            disabled,
          },
        });

      case 'notifications/initialized':
        return null;

      case 'ping':
        return _ok(id, {});

      case 'tools/list':
        return _ok(id, {
          tools: _tools_js__WEBPACK_IMPORTED_MODULE_4__/* .ALL_TOOLS */ .Wi.map(t => ({
            name: t.name,
            description: t.description,
            inputSchema: t.inputSchema,
          })),
        });

      case 'tools/call': {
        const name = msg.params?.name;
        const args = msg.params?.arguments ?? {};
        if (disabled) {
          (0,_audit_js__WEBPACK_IMPORTED_MODULE_6__.auditCall)({ sessionRoot, tool: name, args, outcome: 'rejected', reason: 'server-disabled' });
          return _ok(id, {
            content: [{ type: 'text', text: 'MCP server is disabled (AGENTIC_SECURITY_MCP_DISABLED=1).' }],
            isError: true,
          });
        }
        const tool = TOOLS_BY_NAME[name];
        if (!tool) {
          (0,_audit_js__WEBPACK_IMPORTED_MODULE_6__.auditCall)({ sessionRoot, tool: name, args, outcome: 'rejected', reason: 'unknown-tool' });
          return _err(id, -32602, `Unknown tool: ${name}`);
        }
        // X-505: the capability check, for the task identity bound to this server.
        // An identity named in the request metadata can only be compared with it.
        const gated = gate.check(name, { claimedTaskId: msg.params?._meta?.taskId });
        if (!gated.allowed) {
          (0,_audit_js__WEBPACK_IMPORTED_MODULE_6__.auditCall)({ sessionRoot, tool: name, args, outcome: 'rejected', reason: `capability-denied: ${gated.code}` });
          const p = gated.proposal;
          return _ok(id, {
            content: [{ type: 'text', text: JSON.stringify({
              blocked: true, code: gated.code, reason: gated.reason, missing: gated.missing,
              proposedChange: p && p.proposable ? { review: p.review, change: p.change, nextPolicyVersion: p.nextPolicyVersion, requiresOperatorGrant: true } : null,
              attemptsRemaining: gated.attemptsRemaining, exhausted: gated.exhausted,
            }, null, 2) }],
            isError: true,
          });
        }
        try { (0,_validate_js__WEBPACK_IMPORTED_MODULE_5__/* .validate */ .t)(tool.inputSchema, args); }
        catch (e) {
          (0,_audit_js__WEBPACK_IMPORTED_MODULE_6__.auditCall)({ sessionRoot, tool: name, args, outcome: 'rejected', reason: `invalid-args: ${e.message}` });
          return _ok(id, {
            content: [{ type: 'text', text: `Invalid arguments: ${e.message}` }],
            isError: true,
          });
        }
        try {
          const result = await tool.handler(args, ctx);
          (0,_audit_js__WEBPACK_IMPORTED_MODULE_6__.auditCall)({ sessionRoot, tool: name, args, outcome: 'ok' });
          return _ok(id, {
            content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
            isError: false,
          });
        } catch (e) {
          (0,_audit_js__WEBPACK_IMPORTED_MODULE_6__.auditCall)({ sessionRoot, tool: name, args, outcome: 'error', reason: e.message });
          return _ok(id, {
            content: [{ type: 'text', text: `Error: ${e.message}` }],
            isError: true,
          });
        }
      }

      default:
        if (isNotification) return null;
        return _err(id, -32601, `Method not found: ${msg.method}`);
    }
  }

  return { handleRequest, sessionRoot, capabilityGate: gate };
}

// NOTE: no default-singleton export. Callers must use createServer({...})
// with an explicit sessionRoot. Removed because the prior default was bound
// to process.cwd() at module-load time — a footgun for any caller that
// imported `handleRequest` directly (OWASP A05).



__webpack_async_result__();
} catch(e) { __webpack_async_result__(e); } });

/***/ },

/***/ 9560
(__webpack_module__, __webpack_exports__, __webpack_require__) {

__webpack_require__.a(__webpack_module__, async (__webpack_handle_async_dependencies__, __webpack_async_result__) => { try {
/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   runStdio: () => (/* binding */ runStdio)
/* harmony export */ });
/* unused harmony export MAX_PENDING_BYTES */
/* harmony import */ var _server_js__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(27438);
var __webpack_async_dependencies__ = __webpack_handle_async_dependencies__([_server_js__WEBPACK_IMPORTED_MODULE_0__]);
var __webpack_async_dependencies_result__ = (__webpack_async_dependencies__.then ? (await __webpack_async_dependencies__)() : __webpack_async_dependencies__);
_server_js__WEBPACK_IMPORTED_MODULE_0__ = __webpack_async_dependencies_result__[0];
// Stdio transport for the MCP server — newline-delimited JSON in/out.
//
// MCP's stdio transport is NDJSON: one JSON-RPC message per line on stdin,
// one response per line on stdout. stderr is reserved for logging.
//
// Hardening:
//   - Per-message line cap (MAX_LINE_BYTES). A line over the cap is dropped
//     and the buffer state is reset so a long oversize payload can't peg
//     the parser via `buf += chunk` growth.
//   - Buffer hard cap (MAX_BUFFER_BYTES). Reached if input arrives with no
//     newlines (e.g., a peer streaming a 4GB stream of `a`). On overflow we
//     emit a parse-error response and reset.



const MAX_LINE_BYTES = 4 * 1024 * 1024;        // 4 MB per JSON-RPC message
const MAX_BUFFER_BYTES = 8 * 1024 * 1024;      // 8 MB sliding buffer
// Review M10: messages are handled one at a time, in arrival order. The data handler used to await each tool call itself, so a
// second chunk started its own calls while the first were still running: nothing bounded the work in flight. Complete lines now
// wait in a queue; past MAX_PENDING_BYTES of waiting input stdin is paused until half of it has drained, and a reply waits for
// stdout to drain before the next message is handled.
const MAX_PENDING_BYTES = 16 * 1024 * 1024;

function runStdio({
  stdin = process.stdin,
  stdout = process.stdout,
  stderr = process.stderr,
  sessionRoot = process.cwd(),
  server = (0,_server_js__WEBPACK_IMPORTED_MODULE_0__/* .createServer */ .sA)({ sessionRoot }),
} = {}) {
  let buf = '';
  let overflowSkip = false; // true while we are dropping bytes until the next newline

  stdin.setEncoding('utf8');

  stdin.on('data', async (chunk) => {
    if (overflowSkip) {
      const nl = chunk.indexOf('\n');
      if (nl === -1) return;
      // Resume after the next newline.
      chunk = chunk.slice(nl + 1);
      overflowSkip = false;
    }

    buf += chunk;

    // Hard buffer cap — only triggers if a peer is streaming without newlines.
    if (buf.length > MAX_BUFFER_BYTES) {
      stderr.write(`mcp: input buffer exceeded ${MAX_BUFFER_BYTES} bytes — dropping until next newline\n`);
      const errResponse = { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: input too large' } };
      stdout.write(JSON.stringify(errResponse) + '\n');
      buf = '';
      overflowSkip = true;
      return;
    }

    let nl;
    while ((nl = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      pending.push(line); pendingBytes += line.length;
    }
    if (pendingBytes > MAX_PENDING_BYTES && !paused) { paused = true; stdin.pause(); }
    drain();
  });

  const pending = [];
  let pendingBytes = 0;
  let paused = false;
  let draining = false;
  const write = (obj) => new Promise((resolve) => { if (stdout.write(JSON.stringify(obj) + '\n')) resolve(); else stdout.once('drain', resolve); });
  async function handleLine(line) {
    if (line.length > MAX_LINE_BYTES) {
      stderr.write(`mcp: dropped oversize line (${line.length} > ${MAX_LINE_BYTES} bytes)\n`);
      return write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: line too large' } });
    }
    let msg;
    try { msg = JSON.parse(line); }
    catch (e) {
      stderr.write(`mcp: failed to parse line as JSON: ${e.message}\n`);
      return write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    }
    try {
      const response = await server.handleRequest(msg);
      if (response !== null) await write(response);
    } catch (e) {
      stderr.write(`mcp: handler threw: ${e.message}\n`);
      await write({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32603, message: 'Internal error', data: e.message } });
    }
  }
  async function drain() {
    if (draining) return;
    draining = true;
    try {
      while (pending.length) {
        const line = pending.shift(); pendingBytes -= line.length;
        if (paused && pendingBytes <= MAX_PENDING_BYTES / 2) { paused = false; stdin.resume(); }
        await handleLine(line);
      }
    } finally { draining = false; }
  }

  stdin.on('end', () => { process.exit(0); });
}

__webpack_async_result__();
} catch(e) { __webpack_async_result__(e); } });

/***/ },

/***/ 14054
(__webpack_module__, __webpack_exports__, __webpack_require__) {

__webpack_require__.a(__webpack_module__, async (__webpack_handle_async_dependencies__, __webpack_async_result__) => { try {
/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   Wi: () => (/* binding */ ALL_TOOLS)
/* harmony export */ });
/* unused harmony exports _internals, scan_diff, query_taint, explain_finding, approvalBindingRefusal, apply_fix, verify_fix, synthesize_fix, find_rule_module, append_scratchpad, read_scratchpad, append_agents_memory, read_agents_memory, query_triage_memory, query_findings_memory, lookup_cve, query_cache_telemetry, synthesize_sca_upgrade, apply_sca_upgrade */
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_fs_promises__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(58298);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(75663);
/* harmony import */ var node_crypto__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(72561);
/* harmony import */ var _posture_fix_history_js__WEBPACK_IMPORTED_MODULE_4__ = __webpack_require__(84407);
/* harmony import */ var _fix_apply_fix_service_js__WEBPACK_IMPORTED_MODULE_5__ = __webpack_require__(97730);
/* harmony import */ var _posture_material_change_js__WEBPACK_IMPORTED_MODULE_6__ = __webpack_require__(74629);
/* harmony import */ var _fix_approver_registry_js__WEBPACK_IMPORTED_MODULE_7__ = __webpack_require__(10437);
/* harmony import */ var _posture_deterministic_fix_js__WEBPACK_IMPORTED_MODULE_8__ = __webpack_require__(48726);
/* harmony import */ var _posture_fix_plan_js__WEBPACK_IMPORTED_MODULE_9__ = __webpack_require__(96768);
/* harmony import */ var _posture_integrity_js__WEBPACK_IMPORTED_MODULE_10__ = __webpack_require__(71130);
/* harmony import */ var _posture_state_dir_js__WEBPACK_IMPORTED_MODULE_11__ = __webpack_require__(31174);
/* harmony import */ var _posture_cache_economics_js__WEBPACK_IMPORTED_MODULE_12__ = __webpack_require__(58752);
/* harmony import */ var _redact_js__WEBPACK_IMPORTED_MODULE_13__ = __webpack_require__(83468);
/* harmony import */ var _report_index_js__WEBPACK_IMPORTED_MODULE_14__ = __webpack_require__(75917);
/* harmony import */ var _posture_verification_projection_js__WEBPACK_IMPORTED_MODULE_15__ = __webpack_require__(51864);
/* harmony import */ var _fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__ = __webpack_require__(2046);
/* harmony import */ var _lineage_deployment_projection_js__WEBPACK_IMPORTED_MODULE_17__ = __webpack_require__(83929);
/* harmony import */ var _posture_provenance_schema_js__WEBPACK_IMPORTED_MODULE_18__ = __webpack_require__(34594);
/* harmony import */ var _dataflow_tools_js__WEBPACK_IMPORTED_MODULE_19__ = __webpack_require__(20095);
/* harmony import */ var _invariant_tools_js__WEBPACK_IMPORTED_MODULE_20__ = __webpack_require__(82407);
/* harmony import */ var _repair_tools_js__WEBPACK_IMPORTED_MODULE_21__ = __webpack_require__(25058);
/* harmony import */ var _portfolio_tools_js__WEBPACK_IMPORTED_MODULE_22__ = __webpack_require__(99027);
/* harmony import */ var _proof_tools_js__WEBPACK_IMPORTED_MODULE_23__ = __webpack_require__(52197);
/* harmony import */ var _posture_agents_memory_js__WEBPACK_IMPORTED_MODULE_24__ = __webpack_require__(79907);
/* harmony import */ var _posture_cve_lookup_js__WEBPACK_IMPORTED_MODULE_25__ = __webpack_require__(71364);
var __webpack_async_dependencies__ = __webpack_handle_async_dependencies__([_fix_apply_fix_service_js__WEBPACK_IMPORTED_MODULE_5__, _report_index_js__WEBPACK_IMPORTED_MODULE_14__, _fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__, _proof_tools_js__WEBPACK_IMPORTED_MODULE_23__]);
([_fix_apply_fix_service_js__WEBPACK_IMPORTED_MODULE_5__, _report_index_js__WEBPACK_IMPORTED_MODULE_14__, _fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__, _proof_tools_js__WEBPACK_IMPORTED_MODULE_23__] = __webpack_async_dependencies__.then ? (await __webpack_async_dependencies__)() : __webpack_async_dependencies__);
// MCP tool implementations — PRD Feature 2, hardened against the OWASP MCP
// Top 10 (see ./redact.js, ./audit.js, ./server.js for sibling controls).
//
// Trust model:
//   - Session root fixed at server boot. No per-call retargeting.
//   - Path arguments lstat-checked (symlinks refused, OWASP MCP05) and
//     realpath-confined to session root.
//   - Tool outputs marked _meta.untrusted_excerpts:true (OWASP MCP03/MCP06)
//     because they may contain text from scanned files, which is adversary-
//     controlled in any context where the agent might read malicious code.
//   - Secret-shaped strings redacted on the way out (OWASP MCP01/MCP10).
//   - `apply_fix` requires confirm:true, valid HMAC signature on
//     last-scan.json, non-shadow finding, and confined file path.
















// X-206: the one projection of the verification record, shared with the JSON report, the text report and the autopilot response.



// Git-origin provenance (Finding Provenance M0/M1). Distinct from
// `finding.provenance` (AI-authorship) and from an SCA entry's `provenance`
// (Sigstore/SLSA attestation) — see report/index.js's import comment.







// Lazy-loaded: these transitively pull in npm packages (@babel/core and
// friends) that aren't available in the plugin-cache install path
// (no node_modules). Deferring keeps the MCP server bootable everywhere;
// the import only runs when a tool that needs them is actually called.
let _runScan;
async function getRunScan() {
  if (!_runScan) _runScan = (await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 45950))).runScan;
  return _runScan;
}
let _verifyFixCore;
async function getVerifyFixCore() {
  if (!_verifyFixCore) _verifyFixCore = (await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 27838))).verifyFix;
  return _verifyFixCore;
}

const MAX_FILES_PER_SCAN = 1024;
const MAX_FILE_BYTES = 500_000;
const MAX_TOTAL_SCAN_BYTES = 50_000_000;
const META = { source: 'agentic-security-mcp', untrusted_excerpts: true };

// OWASP A01 — refuse writes to paths that could subvert the security tool
// itself or the host's source-control / dependency state. A forged finding
// could otherwise tell apply_fix to overwrite our own rules.yml, our audit
// log, a .git/hooks/post-commit payload, a CI workflow, an IaC file, or a
// dependency manifest (premortem #3 expansion).
//
// Two kinds of guard:
//   - DIR-prefix matches anywhere under one of these directories
//   - FILE-suffix matches any path whose basename ends with one of these
const RESERVED_WRITE_PREFIXES = [
  '.git/',
  '.github/',
  '.gitlab/',
  '.circleci/',
  '.buildkite/',
  '.agentic-security/',
  'node_modules/',
  '.terraform/',
  '.aws/',
  'k8s/',
  'kubernetes/',
];
const RESERVED_WRITE_BASENAMES = new Set([
  'Dockerfile',
  'Jenkinsfile',
  '.gitlab-ci.yml',
  '.gitlab-ci.yaml',
  'package.json',
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'pyproject.toml',
  'Pipfile',
  'Pipfile.lock',
  'poetry.lock',
  'requirements.txt',
  'go.mod',
  'go.sum',
  'Cargo.toml',
  'Cargo.lock',
  'composer.json',
  'composer.lock',
  'Gemfile',
  'Gemfile.lock',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
]);
const RESERVED_WRITE_SUFFIXES = [
  '.tf',
  '.tfvars',
  'docker-compose.yml',
  'docker-compose.yaml',
  // _CONFINEMENT rule 3 — backup and lock files. The specific lock BASENAMES
  // above cover the ecosystems we know; this catches the rest (`deps.lock`,
  // `foo.bak`) without needing to enumerate them. Nothing an autofix should
  // ever be rewriting: a `.bak` is someone's safety copy and a `.lock` is
  // generated state.
  '.bak',
  '.lock',
];
// _CONFINEMENT rule 3 — build output. Matched as a PATH SEGMENT at any depth,
// not as a top-level prefix, because build output is routinely nested
// (`packages/web/dist/`, `services/api/target/`) and a top-level-only check
// would refuse the monorepo root and allow every package inside it.
//
// This matters most in THIS repository: `scanner/dist/` holds the shipped
// bundle, which carries its own SHA-256 integrity sidecar precisely because
// what it contains matters. Before this, `apply_fix` would rewrite it and
// report success.
//
// NOTE for a future change, deliberately not made here: the PREFIX list above
// (`node_modules/`, `.git/`, …) is still top-level-only, so a nested
// `packages/a/node_modules/` is not covered by it. That is a separate widening
// with its own blast radius and belongs in its own change with its own tests.
const RESERVED_WRITE_DIR_SEGMENTS = new Set(['dist', 'build', 'target']);
function _isReservedWritePath(sessionRoot, absFile) {
  // Resolve sessionRoot symlinks so the relative path is computed against
  // the same canonical root as `absFile` (which _confine already realpath'd).
  // On macOS /tmp → /private/tmp; without this normalization the relative
  // would contain "../" and the prefix check would miss the reserved path.
  const rootReal = node_fs__WEBPACK_IMPORTED_MODULE_0__.realpathSync(node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(sessionRoot));
  const rel = node_path__WEBPACK_IMPORTED_MODULE_2__.relative(rootReal, absFile).replace(/\\/g, '/');
  if (RESERVED_WRITE_PREFIXES.some(p => rel === p.replace(/\/$/, '') || rel.startsWith(p))) return true;
  const segments = rel.split('/');
  const base = segments[segments.length - 1] || '';
  if (RESERVED_WRITE_BASENAMES.has(base)) return true;
  if (RESERVED_WRITE_SUFFIXES.some(s => base === s || base.endsWith(s))) return true;
  // Any DIRECTORY segment that names build output — checked over
  // `segments.length - 1` so a source file legitimately called `build` or
  // `dist` is not refused for its own name; only living inside such a
  // directory counts.
  if (segments.slice(0, -1).some(seg => RESERVED_WRITE_DIR_SEGMENTS.has(seg))) return true;
  return false;
}

// LangChain harness-anatomy recommendation: the filesystem is the right
// collaboration / scratchpad surface for subagents. We carve out one writable
// directory inside the otherwise-reserved `.agentic-security/` tree —
// `.agentic-security/agent-scratchpad/<agent>/<session>/` — and expose
// `append_scratchpad` / `read_scratchpad` for in-progress agent state.
//
// Confinement rules:
//   - relative path required (no absolute / no `..`)
//   - must start with `agent-scratchpad/<agent>/<session>/`
//   - `<agent>` and `<session>` are restricted to `[A-Za-z0-9_.-]{1,64}`
//     (no slashes — keeps the prefix exactly three components deep)
//   - file basename: same charset rules
//   - max scratchpad bytes per file: SCRATCHPAD_MAX_FILE_BYTES
const SCRATCHPAD_PREFIX = '.agentic-security/agent-scratchpad/';
const SCRATCHPAD_NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const SCRATCHPAD_MAX_FILE_BYTES = 2 * 1024 * 1024;   // 2 MB per file
const SCRATCHPAD_MAX_TOTAL_BYTES = 50 * 1024 * 1024; // 50 MB per scan root

function _validateScratchpadPath(relPath) {
  if (typeof relPath !== 'string' || !relPath.length) {
    return { ok: false, reason: 'path: not a string' };
  }
  if (node_path__WEBPACK_IMPORTED_MODULE_2__.isAbsolute(relPath)) return { ok: false, reason: 'path: must be relative' };
  if (relPath.includes('..')) return { ok: false, reason: 'path: must not contain ..' };
  const normalized = relPath.replace(/\\/g, '/');
  if (!normalized.startsWith(SCRATCHPAD_PREFIX)) {
    return { ok: false, reason: `path: must start with "${SCRATCHPAD_PREFIX}"` };
  }
  const rest = normalized.slice(SCRATCHPAD_PREFIX.length);
  const parts = rest.split('/');
  if (parts.length < 3) {
    return { ok: false, reason: 'path: must be agent-scratchpad/<agent>/<session>/<file>' };
  }
  const [agent, session, ...fileParts] = parts;
  if (!SCRATCHPAD_NAME_RE.test(agent)) return { ok: false, reason: `path: agent name "${agent}" not in [A-Za-z0-9_.-]{1,64}` };
  if (!SCRATCHPAD_NAME_RE.test(session)) return { ok: false, reason: `path: session id "${session}" not in [A-Za-z0-9_.-]{1,64}` };
  for (const p of fileParts) {
    if (!SCRATCHPAD_NAME_RE.test(p)) return { ok: false, reason: `path: file part "${p}" not in [A-Za-z0-9_.-]{1,64}` };
  }
  return { ok: true, agent, session, fileParts };
}

// Routes through the same lstat+realpath confinement every other write/
// path-taking tool uses (OWASP MCP05) — a lexical prefix/charset check
// alone doesn't stop a pre-planted symlink at any path component from
// relocating the write/read outside the session root. Throws on escape;
// callers must catch (see append_scratchpad / read_scratchpad).
function _scratchpadAbs(sessionRoot, relPath) {
  return _confine(sessionRoot, relPath.replace(/\\/g, '/'), 'scratchpad path');
}

function _scratchpadTotalBytes(sessionRoot) {
  const base = (0,_posture_state_dir_js__WEBPACK_IMPORTED_MODULE_11__.statePath)(sessionRoot, 'agent-scratchpad');
  if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(base)) return 0;
  let total = 0;
  const walk = (dir) => {
    let entries;
    try { entries = node_fs__WEBPACK_IMPORTED_MODULE_0__.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const fp = node_path__WEBPACK_IMPORTED_MODULE_2__.join(dir, e.name);
      try {
        if (e.isFile()) { total += node_fs__WEBPACK_IMPORTED_MODULE_0__.statSync(fp).size; }
        else if (e.isDirectory()) walk(fp);
      } catch { /* skip */ }
    }
  };
  walk(base);
  return total;
}

// ─── Path confinement ────────────────────────────────────────────────────────
// Lexical check + lstat symlink reject + realpath re-check. OWASP MCP05.
//
// For non-existent paths (apply_fix to a new file is a possible legitimate
// case; in practice we re-check existence at the use-site) we walk up the
// deepest existing ancestor and realpath that, so a parent-symlink can't
// silently relocate writes.
function _confine(sessionRoot, candidate, label) {
  if (typeof candidate !== 'string' || !candidate) throw new Error(`${label}: not a string`);
  const rootReal = node_fs__WEBPACK_IMPORTED_MODULE_0__.realpathSync(node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(sessionRoot));
  const abs = node_path__WEBPACK_IMPORTED_MODULE_2__.isAbsolute(candidate) ? candidate : node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(rootReal, candidate);

  // Lexical pre-check: rejects "../../etc/passwd" before any fs call.
  const relLex = node_path__WEBPACK_IMPORTED_MODULE_2__.relative(rootReal, node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(abs));
  if (relLex === '' || relLex.startsWith('..') || node_path__WEBPACK_IMPORTED_MODULE_2__.isAbsolute(relLex)) {
    throw new Error(`${label}: path "${candidate}" escapes session root`);
  }

  // If the path exists, the leaf must not be a symlink and its realpath
  // must still be under rootReal.
  if (node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(abs)) {
    if (node_fs__WEBPACK_IMPORTED_MODULE_0__.lstatSync(abs).isSymbolicLink()) {
      throw new Error(`${label}: path "${candidate}" is a symbolic link (refused)`);
    }
    const real = node_fs__WEBPACK_IMPORTED_MODULE_0__.realpathSync(abs);
    if (node_path__WEBPACK_IMPORTED_MODULE_2__.relative(rootReal, real).startsWith('..')) {
      throw new Error(`${label}: path "${candidate}" resolves outside session root via symlink`);
    }
    return real;
  }

  // Path doesn't exist — walk up to the deepest existing ancestor and
  // realpath that. If a parent dir is a symlink pointing outside rootReal
  // we catch it here.
  let parent = node_path__WEBPACK_IMPORTED_MODULE_2__.dirname(abs);
  while (parent !== node_path__WEBPACK_IMPORTED_MODULE_2__.dirname(parent) && !node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(parent)) {
    parent = node_path__WEBPACK_IMPORTED_MODULE_2__.dirname(parent);
  }
  const parentReal = node_fs__WEBPACK_IMPORTED_MODULE_0__.realpathSync(parent);
  if (node_path__WEBPACK_IMPORTED_MODULE_2__.relative(rootReal, parentReal).startsWith('..')) {
    throw new Error(`${label}: path "${candidate}" parent resolves outside session root`);
  }
  const suffix = node_path__WEBPACK_IMPORTED_MODULE_2__.relative(parent, abs);
  return node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(parentReal, suffix);
}

function _readLastScanVerified(sessionRoot, { allowUnsigned = false } = {}) {
  const stateDirPath = (0,_posture_state_dir_js__WEBPACK_IMPORTED_MODULE_11__/* .stateDir */ .Pn)(sessionRoot);
  const scanFile = node_path__WEBPACK_IMPORTED_MODULE_2__.join(stateDirPath, 'last-scan.json');
  const sigFile = scanFile + '.sig';
  if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(scanFile)) return { scan: null, status: 'missing' };
  const body = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(scanFile, 'utf8');
  const ok = (0,_posture_integrity_js__WEBPACK_IMPORTED_MODULE_10__/* .verifyLastScan */ .Ef)(body, sigFile);
  if (ok === false) return { scan: null, status: 'tampered' };
  if (ok === null && !allowUnsigned) return { scan: null, status: 'unsigned' };
  let parsed;
  try { parsed = JSON.parse(body); }
  catch { return { scan: null, status: 'unparseable' }; }
  return { scan: parsed, status: ok ? 'verified' : 'unsigned' };
}

function _findById(scan, id) {
  if (!scan) return null;
  return (scan.findings || []).find(f => f.id === id)
      || (scan.secrets || []).find(f => f.id === id)
      || (scan.supplyChain || []).find(f => f.id === id)
      || (scan.logicVulns || []).find(f => f.id === id)
      // Findings kept out of the default results stay addressable by id (explain, fix, prove).
      || (scan.possibleFindings || []).find(f => f.id === id)
      || null;
}

// ─── Tool-output offloading (harness-anatomy #1) ────────────────────────────
// LangChain post: "the harness keeps the head and tail tokens of tool outputs
// above a threshold number of tokens and offloads the full output to the
// filesystem." We apply this to any MCP tool response whose findings array
// exceeds OFFLOAD_THRESHOLD entries: write the full list to a scratchpad
// file, return only head[0..3] + tail[-2..] + total + path. The agent can
// call `read_scratchpad(path)` to page through the rest.
//
// Design choices:
//   - Threshold is conservative (10) — anything bigger than a casual UI page
//     gets offloaded. Tunable via $AGENTIC_SECURITY_MCP_OFFLOAD_THRESHOLD.
//   - Offload location is the agent-scratchpad (not a separate dir) so the
//     same cleanup + size caps apply.
//   - File names are deterministic per response (sha256 of JSON.stringify)
//     so two identical responses share the same offload file.
//   - The session id is process.pid + boot timestamp short hash — collides
//     only across restarts within a millisecond, which is fine for cache.
const OFFLOAD_THRESHOLD = (() => {
  const v = parseInt(process.env.AGENTIC_SECURITY_MCP_OFFLOAD_THRESHOLD || '10', 10);
  return Number.isFinite(v) && v >= 1 ? v : 10;
})();
const MCP_SESSION_ID = `${process.pid}-${Date.now().toString(36).slice(-6)}`;

function _maybeOffload(sessionRoot, toolName, items) {
  if (!Array.isArray(items) || items.length <= OFFLOAD_THRESHOLD) {
    return { offloaded: false, items, total: items.length };
  }
  const head = items.slice(0, 3);
  const tail = items.slice(-2);
  const json = JSON.stringify({ tool: toolName, total: items.length, items }, null, 2);
  const hashShort = node_crypto__WEBPACK_IMPORTED_MODULE_3__.createHash('sha256').update(json).digest('hex').slice(0, 10);
  const rel = `.agentic-security/agent-scratchpad/mcp-offload/${MCP_SESSION_ID}/${toolName}-${hashShort}.json`;
  const abs = node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(sessionRoot, rel);
  try {
    node_fs__WEBPACK_IMPORTED_MODULE_0__.mkdirSync(node_path__WEBPACK_IMPORTED_MODULE_2__.dirname(abs), { recursive: true });
    node_fs__WEBPACK_IMPORTED_MODULE_0__.writeFileSync(abs, json);
  } catch (e) {
    // If we can't write to disk for some reason, fall back to returning
    // everything — the alternative would be silently dropping data, which
    // is worse than blowing the context.
    return { offloaded: false, items, total: items.length, offloadError: e.message };
  }
  return {
    offloaded: true,
    head, tail, total: items.length,
    scratchpadPath: rel,
    pagingHint: `call read_scratchpad({ path: "${rel}", offset, limit }) to page through; the file is { tool, total, items: [...] } JSON`,
  };
}

// ─── scan_diff ───────────────────────────────────────────────────────────────
// Test seam for the write boundary (PRD F6.4).
//
// `_confine` and `isReservedWrite` ARE the confinement contract in
// agents/_CONFINEMENT.md. A boundary is only worth what its refusals are worth,
// and refusals cannot be adversarially tested through the public tools without
// also exercising a real scan, a real patch and a real filesystem write — so
// the check would be measuring four things and attributing failure to one.
//
// Exported under the `_internals` convention this codebase already uses
// (see posture/poc-inprocess.js). Not part of the MCP tool surface.
const _internals = (/* unused pure expression or super */ null && ({ _confine, isReservedWrite: _isReservedWritePath, checkMultiFileTargets: _checkMultiFileTargets, multiFilePlanDigest: _multiFilePlanDigest }));

const scan_diff = {
  name: 'scan_diff',
  description: 'Scan a list of files for security findings. Use BEFORE writing a Write/Edit to disk so the agent can self-correct. Returns findings with severity, file:line, title, remediation. Snippets are redacted of obvious secret patterns. Paths confined to the session root; symlinks are refused.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      files: {
        type: 'array', minItems: 1, maxItems: MAX_FILES_PER_SCAN,
        items: { type: 'string', minLength: 1, maxLength: 4096 },
      },
      severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] },
    },
    required: ['files'],
  },
  async handler({ files, severity }, ctx) {
    const sessionRoot = ctx.sessionRoot;
    const abs = files.map(f => _confine(sessionRoot, f, 'files[]'));

    const fileContents = {};
    // `_confine` returns real paths; the session root may itself be a symlink (macOS /tmp, /var), so keys are made
    // relative to the REAL root. A key built from the unresolved root climbs out of the tree and no finding ever
    // matches the file it was asked about.
    const rootReal = node_fs__WEBPACK_IMPORTED_MODULE_0__.realpathSync(node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(sessionRoot));
    let totalBytes = 0;
    for (const a of abs) {
      let stat;
      try { stat = node_fs__WEBPACK_IMPORTED_MODULE_0__.statSync(a); } catch { continue; }
      if (!stat.isFile()) continue;
      if (stat.size > MAX_FILE_BYTES) continue;
      totalBytes += stat.size;
      if (totalBytes > MAX_TOTAL_SCAN_BYTES) {
        throw new Error(`scan_diff: total scan size exceeds ${MAX_TOTAL_SCAN_BYTES} bytes`);
      }
      let content;
      try { content = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(a, 'utf8'); } catch { continue; }
      const rel = node_path__WEBPACK_IMPORTED_MODULE_2__.relative(rootReal, a).replace(/\\/g, '/');
      fileContents[rel] = content;
    }

    // PRD R1 (docs/DETECTION_GAP_REMEDIATION_PRD.md): deep mode is default-on
    // for the interactive CLI scan but was never requested here, so an
    // agent's pre-write self-correction scan was regex/AST-only — blind to
    // any bug whose source and sink are connected only through a call
    // (`fileContents` scopes the deep engine's IR to exactly the files
    // passed in, same bound this tool already enforces via MAX_FILES_PER_SCAN
    // / MAX_TOTAL_SCAN_BYTES, so this does not turn scan_diff into a
    // full-project deep scan).
    const runScan = await getRunScan();
    // FR-704 (assurance-hardening PRD): this tool's own description promises
    // "runs scan in memory" — without this, runFullScan's own state writers
    // (dpia.md, ropa.md, privacy-framework.json, threat-model.json, and
    // others) fire unconditionally on every call, silently mutating the
    // user's real project on every pre-write self-correction scan. Confirmed
    // by direct execution before this fix (11 state artifacts written by a
    // single scan_diff-shaped call).
    // Haskell and Nix results depend on imported modules and manifests, so the files asked about are scanned together
    // with their import closure (read from disk, bounded). Findings are still reported only for the requested files.
    const wantSet = new Set(Object.keys(fileContents));
    const { withLanguageContext } = await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 52603));
    const lc = withLanguageContext(sessionRoot, fileContents, {});
    const result = await (0,_posture_state_dir_js__WEBPACK_IMPORTED_MODULE_11__/* .withStateWritesDisabled */ .Ao)(() =>
      runScan(sessionRoot, { network: false, fileContents: lc.fileContents, depFileContents: lc.depFileContents, deep: true, deepInCi: true }));
    const sevRank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
    const min = sevRank[severity] ?? 0;
    // Stage 6 correctness audit (historical): this used to only read
    // result.scan.findings (the SAST channel) — scan.secrets and
    // scan.logicVulns are separate arrays on the raw runScan() result, and a
    // hand-rolled 3-channel concat here was a second, divergent copy of the
    // merge report/index.js's normalizeFindings() already does (four
    // channels, plus per-channel defaulting and remediation-string
    // resolution the old concat re-implemented separately and could drift
    // from). Assurance-hardening PRD FR-105 ("JSON, SARIF, HTML, CSV, JUnit,
    // and MCP outputs derive from the same validated object"): route through
    // the same canonical merge every other output format uses.
    //
    // This closes the field-mapping/dedup divergence, but does NOT make
    // scan_diff surface SCA/supply-chain findings end to end: this handler
    // never builds a `depFileContents` map (everything a caller passes in
    // `files`, manifests included, lands in `fileContents`), and manifest-
    // based supply-chain detection in engine.js reads only `depFileContents`
    // — so `result.scan.supplyChain` is always empty for this tool today
    // regardless of this fix. That is a separate, real limitation (scan_diff
    // was designed for pre-write code self-correction, not manifest
    // scanning), left as-is rather than silently claimed fixed here.
    // The pre-write check reports what the default scan reports: the possible tier is counted, not listed.
    result.scan.hidePossible = true;
    const findings = (0,_report_index_js__WEBPACK_IMPORTED_MODULE_14__.normalizeFindings)(result.scan)
      .filter(f => wantSet.has(String(f.file || '').replace(/\\/g, '/')) && (sevRank[f.severity] ?? 0) >= min)
      .map(f => (0,_redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactFinding */ .lE)({
        id: f.id, severity: f.severity, file: f.file, line: f.line,
        title: f.vuln, cwe: f.cwe,
        description: f.description, remediation: f.remediation,
      }));
    // Harness-anatomy #1: offload when the result exceeds OFFLOAD_THRESHOLD.
    // The agent gets a head+tail preview plus a path it can page through;
    // the full finding list lives on disk. This is the documented fix for
    // "context rot" — large tool outputs eat the model's attention budget.
    const off = _maybeOffload(sessionRoot, 'scan_diff', findings);
    if (off.offloaded) {
      return {
        _meta: META,
        scannedFiles: Object.keys(fileContents).length,
        findingCount: off.total,
        offloaded: true,
        head: off.head, tail: off.tail,
        scratchpadPath: off.scratchpadPath,
        pagingHint: off.pagingHint,
      };
    }
    return {
      _meta: META,
      scannedFiles: Object.keys(fileContents).length,
      findingCount: findings.length,
      ...(Array.isArray(result.scan.possibleFindings) && result.scan.possibleFindings.length ? { possibleNotShown: result.scan.possibleFindings.length } : {}),
      findings,
    };
  },
};

// The ordered source-to-sink steps of a finding: its `trace` when the detector wrote one, else the `chain` the IR taint
// engine records (file, line, label, kind, provenance). Null when the finding carries neither.
function _flowSteps(f) {
  if (Array.isArray(f.trace) && f.trace.length) return f.trace;
  if (f.trace && !Array.isArray(f.trace)) return f.trace;
  if (Array.isArray(f.chain) && f.chain.length) {
    return f.chain.map((s) => ({ file: s.file ?? null, line: s.line ?? null, label: s.label ?? null, kind: s.kind || (s.provenance ? 'source' : 'step'), provenance: s.provenance ?? null }));
  }
  return null;
}
// Labels of the structured source, sink and rule, for matching only.
function _flowEnds(f) {
  const lab = (x) => (x && typeof x === 'object' ? [x.label, x.family, x.kind].filter((v) => typeof v === 'string').join(' ') : '');
  return [lab(f.source), lab(f.sink), typeof f.rule === 'string' ? f.rule : ''].join(' ');
}

// ─── query_taint ─────────────────────────────────────────────────────────────
const query_taint = {
  name: 'query_taint',
  description: 'Query whether the last verified scan found a taint path involving a given source and sink. Paginated — returns up to `limit` matches (default 10, max 50) starting at `offset` (default 0); set `truncated:true` and `totalMatches` tell you when to page.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      source: { type: 'string', minLength: 1, maxLength: 256 },
      sink: { type: 'string', minLength: 1, maxLength: 256 },
      limit: { type: 'integer', minimum: 1, maximum: 50 },
      offset: { type: 'integer', minimum: 0, maximum: 10000 },
    },
    required: ['source', 'sink'],
  },
  async handler({ source, sink, limit, offset }, ctx) {
    const { scan, status } = _readLastScanVerified(ctx.sessionRoot, { allowUnsigned: true });
    if (!scan) {
      return { _meta: META, hasResult: false, status, message: `No usable scan state (${status}).` };
    }
    const lim = Number.isInteger(limit) ? Math.min(50, Math.max(1, limit)) : 10;
    const off = Number.isInteger(offset) ? Math.max(0, offset) : 0;
    const srcL = String(source).toLowerCase();
    const sinkL = String(sink).toLowerCase();
    // Filter first (cheap), then paginate (so totalMatches is accurate).
    // Harness-engineering note (post-derived): "context window != context
    // attention." Returning hundreds of matches to the agent in one shot
    // dilutes its reasoning; the agent receives a bounded slice plus the
    // cursor to fetch the rest if it wants.
    const all = (scan.findings || []).filter(f => {
      // The structured flow counts too: an IR taint finding (Haskell included) records its path as `source`, `sink`, `rule`
      // and `chain`, and carries no free-text description or `trace`, so matching only the text fields would answer
      // "no path" for a path the scan did find.
      const hay = [f.description, f.title, f.vuln, f.snippet, JSON.stringify(_flowSteps(f) || ''), _flowEnds(f)].join(' ').toLowerCase();
      return hay.includes(srcL) && hay.includes(sinkL);
    });
    const page = all.slice(off, off + lim).map(f => (0,_redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactFinding */ .lE)({
      id: f.id, severity: f.severity, file: f.file, line: f.line,
      title: f.title || f.vuln, description: f.description,
      trace: _flowSteps(f),
    }));
    return {
      _meta: META,
      hasResult: true,
      integrity: status,
      scanStartedAt: scan.startedAt || scan.meta?.startedAt || null,
      totalMatches: all.length,
      matchCount: page.length,
      offset: off,
      limit: lim,
      truncated: off + page.length < all.length,
      nextOffset: off + page.length < all.length ? off + page.length : null,
      matches: page,
    };
  },
};

// ─── explain_finding ─────────────────────────────────────────────────────────
const explain_finding = {
  name: 'explain_finding',
  description: 'Return full details for a single finding from the last verified scan. Snippet/description redacted of secret patterns.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      finding_id: { type: 'string', minLength: 1, maxLength: 256 },
    },
    required: ['finding_id'],
  },
  async handler({ finding_id }, ctx) {
    const { scan, status } = _readLastScanVerified(ctx.sessionRoot, { allowUnsigned: true });
    if (!scan) throw new Error(`No usable scan state (${status}).`);
    const f = _findById(scan, finding_id);
    if (!f) throw new Error(`Finding not found: ${finding_id}`);
    const redacted = (0,_redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactFinding */ .lE)({
      id: f.id, severity: f.severity, file: f.file, line: f.line,
      title: f.title || f.vuln, cwe: f.cwe,
      description: f.description, remediation: f.remediation,
      snippet: f.snippet || null,
      trace: _flowSteps(f),
    });
    // Harness-anatomy #1: explain_finding's trace is the most-likely-large
    // field on a single finding. Offload when it crosses the threshold so
    // the agent gets a head/tail preview, not a 50-step trace dumped into
    // its context.
    let traceTrimmed = redacted.trace;
    let traceMeta = null;
    if (Array.isArray(redacted.trace) && redacted.trace.length > OFFLOAD_THRESHOLD) {
      const off = _maybeOffload(ctx.sessionRoot, 'explain_finding-trace', redacted.trace);
      if (off.offloaded) {
        traceTrimmed = [...off.head, { _gap: `... ${off.total - off.head.length - off.tail.length} more steps elided; read scratchpad ...` }, ...off.tail];
        traceMeta = {
          totalSteps: off.total,
          scratchpadPath: off.scratchpadPath,
          pagingHint: off.pagingHint,
        };
      }
    }
    return {
      _meta: META,
      ...redacted,
      trace: traceTrimmed,
      traceOffload: traceMeta,
      confidence: f.confidence ?? null,
      hasReplacementFix: typeof f.fix?.replacement === 'string',
      integrity: status,
      // Risk-signal passthrough so agents can decide priority without
      // re-reading last-scan.json or re-fetching OSV/KEV/EPSS. compositeRisk
      // is the canonical sort key; the other fields are its provenance.
      compositeRisk: f.compositeRisk ?? null,
      compositeRiskTier: f.compositeRiskTier ?? null,
      compositeRiskFactors: Array.isArray(f.compositeRiskFactors) ? f.compositeRiskFactors : [],
      exploitability: f.exploitability ?? null,
      exploitabilityTier: f.exploitabilityTier ?? null,
      mitigationVerdict: f.mitigationVerdict ?? null,
      kev: !!(f.kev || f.kevListed || f.weaponized),
      epssScore: typeof f.epssScore === 'number' ? f.epssScore : null,
      epssPercentile: typeof f.epssPercentile === 'number' ? f.epssPercentile : null,
      exploitedNow: !!f.exploitedNow,
      // Which commit introduced this finding. `includeEmail` stays at its
      // DEFAULT (false) unconditionally — unlike the JSON report there is no
      // operator-set env escape for it here, because the consumer is an
      // agent that has no business receiving a committer's email address.
      // `pseudonymize`, by contrast, IS read back from the same env var
      // report/index.js's `_normalizedProvenance` reads
      // (AGENTIC_SECURITY_PSEUDONYMIZE_AUTHORS=1 / --pseudonymize-authors) —
      // fix-round item 4: an operator who set that policy was still getting
      // raw committer names (and, via providerEnrichment, raw reviewer
      // logins/CODEOWNERS lines) through this MCP surface because this call
      // passed no options object at all, silently defeating their policy at
      // this one output boundary while report/index.js honoured it.
      findingProvenance: f.findingProvenance ? (0,_posture_provenance_schema_js__WEBPACK_IMPORTED_MODULE_18__/* .redactFindingProvenance */ .As)(f.findingProvenance, {
        pseudonymize: process.env.AGENTIC_SECURITY_PSEUDONYMIZE_AUTHORS === '1',
      }) : null,
      // X-206: the same verification projection the JSON and text reports carry; absent when the finding has no record.
      ...(f.verificationRecord && typeof f.verificationRecord === 'object'
        ? { verificationRecord: f.verificationRecord, ...(0,_posture_verification_projection_js__WEBPACK_IMPORTED_MODULE_15__/* .verificationFields */ .ze)(f.verificationRecord, { replay: f.verificationReplay }) }
        : {}),
      // X-307: the same boundary projection the JSON and text reports carry; absent when the finding has no context.
      ...(f.boundaryContext && typeof f.boundaryContext === 'object'
        ? (0,_lineage_deployment_projection_js__WEBPACK_IMPORTED_MODULE_17__/* .boundaryFields */ .Q)(f.boundaryContext)
        : {}),
    };
  },
};

// FR-307/FR-1002/FR-1003: the high-impact-change approval gate (approval evidence, approver identity, separation of duties),
// shared by the caller-patch branch and the multi-file plan branch so the two cannot drift. Returns a refusal result, or null
// when the change is not high-impact or is properly approved.
// Threat-model PRD FR-06.3: an approval is bound to what it approved. With a `scope` it names the tool, the action, the target finding
// and the change (the digest of the exact edits), and with `expires` it lapses. Under the restricted execution profile
// (AGENTIC_SECURITY_EGRESS_PROFILE=restricted) both are required; elsewhere a supplied scope or expiry is still enforced. An approval
// copied to another finding, another change or another tool, or used after it expired, is refused.
function approvalBindingRefusal(approval, expected, { now = Date.now(), restricted = process.env.AGENTIC_SECURITY_EGRESS_PROFILE === 'restricted' } = {}) {
  if (restricted && (!approval.expires || !approval.scope)) return 'under the restricted profile an approval must carry an expiry and a scope {tool, action, target, change}';
  if (approval.expires !== undefined) {
    const t = Date.parse(approval.expires);
    if (!Number.isFinite(t)) return 'the approval expiry is not a date';
    if (!(t > now)) return 'the approval has expired';
  }
  if (approval.scope !== undefined) {
    const sc = approval.scope;
    if (!sc || typeof sc !== 'object') return 'the approval scope is not an object';
    for (const k of ['tool', 'action', 'target', 'change']) if (sc[k] !== expected[k]) return `the approval was issued for another ${k}`;
  }
  return null;
}

function _highImpactApprovalRefusal(ctx, materialClassification, fixMeta, expected = null) {
  if (!materialClassification.highImpactCategories.length) return null;
  const cats = materialClassification.highImpactCategories.join(', ');
  const approval = fixMeta && typeof fixMeta === 'object' ? fixMeta.approval : null;
  const hasApprovalEvidence = !!(approval && typeof approval === 'object' &&
    typeof approval.approvedBy === 'string' && approval.approvedBy.trim().length > 0 &&
    typeof approval.reason === 'string' && approval.reason.trim().length > 0);
  if (!hasApprovalEvidence) {
    return {
      _meta: META, applied: false,
      reason: `high-impact change (${cats}) requires approval evidence — pass fixMeta.approval: {approvedBy, reason} — before it can be applied`,
      materialClassification,
    };
  }
  if (expected) {
    const bound = approvalBindingRefusal(approval, expected);
    if (bound) return { _meta: META, applied: false, reason: `high-impact change (${cats}) approval rejected: ${bound}`, materialClassification };
  }
  const approverRegistry = (0,_fix_approver_registry_js__WEBPACK_IMPORTED_MODULE_7__.loadApproverRegistry)(ctx.sessionRoot);
  const requiredRoles = (0,_fix_approver_registry_js__WEBPACK_IMPORTED_MODULE_7__/* .requiredRolesFor */ .K)(approverRegistry, materialClassification.highImpactCategories);
  const identityCheck = (0,_fix_approver_registry_js__WEBPACK_IMPORTED_MODULE_7__.verifyApprover)(approverRegistry, approval.approvedBy, requiredRoles);
  if (!identityCheck.verified) {
    return { _meta: META, applied: false, reason: `high-impact change (${cats}) approval rejected: ${identityCheck.reason}`, materialClassification };
  }
  // FR-1003: separation-of-duties, same no-op-unless-configured gate as apply-fix-service.js's own copy; see approver-registry.js.
  const sodCheck = (0,_fix_approver_registry_js__WEBPACK_IMPORTED_MODULE_7__.checkSeparationOfDuties)(approverRegistry, fixMeta?.author, approval.approvedBy);
  if (!sodCheck.ok) {
    return { _meta: META, applied: false, reason: `high-impact change (${cats}) approval rejected: ${sodCheck.reason}`, materialClassification };
  }
  return null;
}

// ─── Multi-file plans (apply_fix with plan_digest) ───────────────────────────
// A NixOS option fix can edit several files at once (every definition at the winning priority). apply_fix never accepts file
// contents for this: it RECOMPUTES the plan from the signed finding and the live tree, and writes only if that plan's digest is
// the one synthesize_fix returned. The digest binds the finding, every file path, the exact pre-image and the exact post-image
// of each edit, so a changed tree, a changed finding, or an altered digest all refuse. The write itself is the language
// lifecycle's all-or-nothing writeManyWithBackup (one backup per file, one history group, honest rollback).
const MULTI_FILE_MAX = 8;
const _sha256 = (t) => node_crypto__WEBPACK_IMPORTED_MODULE_3__.createHash('sha256').update(String(t), 'utf8').digest('hex');
function _multiFilePlanDigest(finding, edits) {
  const canon = edits.map((e) => ({ file: String(e.file), before: _sha256(e.before), after: _sha256(e.after) })).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  return _sha256(JSON.stringify({ v: 'mf-plan/1', id: finding.id || null, stableId: finding.stableId || null, edits: canon }));
}
// Every file of a multi-file plan gets the SAME checks a single-file apply_fix target gets: root-relative lexical form,
// confinement (no symlink leaf, no symlinked parent, no escape), reserved-write list, and existence. Returns {ok, reason, abs}.
function _checkMultiFileTargets(sessionRoot, edits) {
  if (!Array.isArray(edits) || edits.length < 2) return { ok: false, reason: 'a multi-file plan needs at least two edits' };
  if (edits.length > MULTI_FILE_MAX) return { ok: false, reason: `a multi-file plan may edit at most ${MULTI_FILE_MAX} files` };
  const rootReal = node_fs__WEBPACK_IMPORTED_MODULE_0__.realpathSync(node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(sessionRoot));
  const seen = new Set();
  const abs = {};
  for (const e of edits) {
    const rel = e && e.file;
    if (typeof rel !== 'string' || !rel || rel.includes('\0') || rel.includes('\\') || node_path__WEBPACK_IMPORTED_MODULE_2__.isAbsolute(rel) || rel.split('/').some((seg) => seg === '..' || seg === '.' || seg === '')) {
      return { ok: false, reason: `path-escape refused: plan file "${node_path__WEBPACK_IMPORTED_MODULE_2__.isAbsolute(String(rel)) ? '(absolute path)' : String(rel).slice(0, 120)}" is not a clean root-relative path` };
    }
    if (seen.has(rel)) return { ok: false, reason: `the same file appears twice in the plan: ${rel}` };
    seen.add(rel);
    let real;
    try { real = _confine(sessionRoot, rel, 'plan file'); }
    catch (err) { return { ok: false, reason: `path-escape refused: ${String(err.message).split(rootReal).join('<root>')}` }; }
    if (node_path__WEBPACK_IMPORTED_MODULE_2__.relative(rootReal, real).split(node_path__WEBPACK_IMPORTED_MODULE_2__.sep).join('/') !== rel) return { ok: false, reason: `path-escape refused: plan file "${rel}" resolves through a symbolic link` };
    if (_isReservedWritePath(sessionRoot, real)) return { ok: false, reason: `reserved path refused: ${rel}` };
    if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(real)) return { ok: false, reason: `plan file not found: ${rel}` };
    abs[rel] = real;
  }
  return { ok: true, abs };
}
const _scrubRoot = (sessionRoot, text) => {
  let out = String(text);
  const roots = new Set([node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(sessionRoot)]);
  try { roots.add(node_fs__WEBPACK_IMPORTED_MODULE_0__.realpathSync(node_path__WEBPACK_IMPORTED_MODULE_2__.resolve(sessionRoot))); } catch { /* root vanished: the plain path is still scrubbed */ }
  for (const r of roots) out = out.split(r).join('<root>');
  return (0,_redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactString */ .rd)(out);
};
const _gateSummary = (g) => (g ? {
  path: g.path ? g.path.ok : undefined, syntax: g.syntax ? g.syntax.ok : undefined,
  rescan: g.rescan ? { ok: g.rescan.ok, originalGone: g.rescan.originalGone, newMediumOrHigher: g.rescan.newMediumOrHigher } : undefined,
  effective: g.effective ? { ok: g.effective.ok, ran: g.effective.ran === true, detail: g.effective.detail } : undefined,
  compile: g.compile ? { ran: g.compile.ran === true, ok: g.compile.ok } : undefined,
} : null);

async function _applyMultiFilePlan({ f, planDigest, dryRun, fixMeta, ctx, status }) {
  const refuse = (reason, extra = {}) => ({ _meta: META, applied: false, multiFile: true, reason, ...extra });
  if (typeof planDigest !== 'string' || !/^[0-9a-f]{64}$/.test(planDigest)) return refuse('plan_digest must be the 64-character hex digest returned by synthesize_fix');
  if (!f.stableId) return refuse('finding has no stableId, so a plan cannot be verified against it');
  const lc = await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 52603));
  if (lc.languageOfFinding(f) !== 'nix') return refuse('multi-file plans are produced for NixOS findings only');
  const nf = await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 57820));
  const proj = lc.loadLanguageProject(ctx.sessionRoot);
  const files = proj.files;
  // The plan is derived here, from the signed finding and the live tree. Nothing the caller sends can supply file content.
  const plan = nf.planNixFix(f, files);
  if (!plan || plan.ok === false) return refuse(`no applicable plan: ${_scrubRoot(ctx.sessionRoot, (plan && plan.reason) || 'no deterministic fix')}`);
  if (!Array.isArray(plan.edits) || plan.edits.length < 2) return refuse('this finding has a single-file plan; use apply_fix without plan_digest');
  if (_multiFilePlanDigest(f, plan.edits) !== planDigest) {
    return refuse('plan_digest does not match the plan computed now for this finding: the project files or the finding changed since synthesize_fix, or the digest was altered. Run synthesize_fix again and review the new plan.', { stale: true });
  }
  const targets = _checkMultiFileTargets(ctx.sessionRoot, plan.edits);
  if (!targets.ok) return refuse(targets.reason);
  const classification = (0,_posture_material_change_js__WEBPACK_IMPORTED_MODULE_6__/* .classifyFixMaterialRisk */ .kz)(Object.fromEntries(plan.edits.map((e) => [e.file, { before: e.before, after: e.after }])));
  if (!dryRun) {
    const approvalRefusal = _highImpactApprovalRefusal(ctx, classification, fixMeta, { tool: 'apply_fix', action: 'apply-plan', target: f.stableId || f.id, change: planDigest });
    if (approvalRefusal) return { ...approvalRefusal, multiFile: true };
  }
  // The verification gates (syntax, rescan with no new finding, effective value changed as intended) run inside the lifecycle,
  // and the pre-write hook re-checks the digest of the VERIFIED edits and the targets immediately before the first byte is written.
  const preWrite = (verifiedPlan) => {
    const vedits = Array.isArray(verifiedPlan.edits) ? verifiedPlan.edits : [];
    if (_multiFilePlanDigest(f, vedits) !== planDigest) return { ok: false, detail: 'the verified plan differs from the previewed plan' };
    const again = _checkMultiFileTargets(ctx.sessionRoot, vedits);
    return again.ok ? { ok: true } : { ok: false, detail: again.reason };
  };
  let res;
  try { res = await nf.validateNixFix(f, { files, apply: !dryRun, root: ctx.sessionRoot, preWrite }); }
  catch (e) { return refuse(`plan verification failed: ${_scrubRoot(ctx.sessionRoot, e.message)}`); }
  const gates = _gateSummary(res.gates);
  const touched = plan.edits.map((e) => e.file);
  if (res.status === 'verified' && dryRun) {
    return { _meta: META, applied: false, dryRun: true, verified: true, multiFile: true, files: touched, planDigest, gates, materialClassification: classification, diff: res.preview };
  }
  if (res.status === 'applied') {
    let acceptance = null;
    try { acceptance = (0,_posture_fix_history_js__WEBPACK_IMPORTED_MODULE_4__/* .fixAcceptanceRate */ .XR)(ctx.sessionRoot); } catch { /* best-effort */ }
    const hist = Array.isArray(res.history) ? res.history : [];
    const allRecorded = hist.length === touched.length && hist.every(Boolean);
    return {
      _meta: META, applied: true, verified: true, multiFile: true, files: touched, planDigest,
      groupId: res.backup && res.backup.id, historyIds: hist.map((h) => (h ? h.id : null)),
      ...(allRecorded ? {} : { warning: 'the files were written and backed up, but the fix history could not record every entry; restore with the group backup under .agentic-security/fix-backups' }),
      gates, integrity: status, acceptance, materialClassification: classification,
    };
  }
  // Blocked or failed: nothing is left changed unless rollbackIncomplete says otherwise.
  const incomplete = res.rolledBack === false;
  return {
    _meta: META, applied: false, multiFile: true, files: touched,
    reason: _scrubRoot(ctx.sessionRoot, res.reason || `plan not applied (${res.status})`),
    gates,
    ...(res.rolledBack !== undefined ? { rolledBack: res.rolledBack === true, rollbackIncomplete: incomplete, ...(incomplete ? { restoreManually: (res.rollbackFailed || []).map(String) } : {}) } : {}),
  };
}

// ─── apply_fix ───────────────────────────────────────────────────────────────
const apply_fix = {
  name: 'apply_fix',
  description: 'Apply a fix for a finding. Two modes: (1) the stored fix.replacement, or (2) a caller-supplied `patch` (a files map) which is RE-VERIFIED inline (rescan-clean + no new ≥medium + lint) before any write — this unblocks findings that ship only a template or description. Refuses if last-scan.json fails its HMAC check, if the finding is shadow-marked, or if a path escapes the session root via lexical traversal OR a symlink. Requires confirm:true. Supports dry_run:true to preview without writing. On success, `verified:true` means verification passed but `verifiedFull:true` is the honest signal that every required leg (lint when configured, tests when a runner exists) genuinely ran — a false `verifiedFull` with `verified:true` means the pass is real but degraded (see `verify.degradedLegs`), not a full verification. MULTI-FILE NixOS FIX: when synthesize_fix returns `languageFix.planDigest` (an option defined in several files, edited together), pass it back as `plan_digest`. apply_fix then RECOMPUTES the plan itself from the signed finding and the live files, refuses unless its digest matches (so a changed tree, a changed finding or an altered digest all refuse; you never send file content), applies the same confinement, reserved-path, shadow and high-impact-approval checks to EVERY file, runs the verification gates (syntax, rescan with no new finding, the option resolves to the intended value on the patched configuration) before writing, and writes all files or none with one backup per file and one history group that `undo` reverts together. A rollback that could not complete is reported as `rollbackIncomplete` with the files to restore. `plan_digest` cannot be combined with `patch`.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      finding_id: { type: 'string', minLength: 1, maxLength: 256 },
      confirm: { type: 'boolean' },
      dry_run: { type: 'boolean' },
      plan_digest: { type: 'string', minLength: 64, maxLength: 64 },
      patch: {
        type: 'object',
        additionalProperties: { type: 'string', maxLength: 500_000 },
        minProperties: 1, maxProperties: 8,
      },
      // Stage 6 correctness audit: same gap and same fix as verify_fix — the
      // honesty gate is reachable but was never wired to any real caller.
      // Here it's stronger than advisory: the inline re-verify below already
      // gates the WRITE on `verdict.ok`, and verifyFixCore's own `ok`
      // formula already folds in `honesty.ok` when fixMeta is supplied — so
      // passing it through here makes a dishonest fixMeta (hand-wave
      // residual, uncited false-positive verdict) block the write itself,
      // not just report a verdict.
      fixMeta: {
        type: 'object',
        additionalProperties: false,
        properties: {
          residual: { type: 'string', maxLength: 2000 },
          verdict: { type: 'string', maxLength: 64 },
          evidence: { type: 'array', items: { type: 'string', maxLength: 500 }, maxItems: 20 },
          signals: {
            type: 'object',
            additionalProperties: false,
            properties: {
              sinkSignatureChanged: { type: 'boolean' },
              allCallersRouted: { type: 'boolean' },
              testDiscriminates: { type: 'boolean' },
              rateLimitOnly: { type: 'boolean' },
              docsOnly: { type: 'boolean' },
              logOnlyNoReject: { type: 'boolean' },
              partialSanitization: { type: 'boolean' },
            },
          },
          // FR-307/FR-1002: this schema had `additionalProperties: false`
          // and never declared `approval` — the property apply-fix-
          // service.js's high-impact-change gate has required since FR-307
          // was built. A real MCP caller supplying fixMeta.approval was
          // rejected by validate.js at the schema layer before the handler
          // ever ran, silently making the approval gate (and FR-1002's
          // identity check layered on it) unreachable from this tool's
          // only real production entry point. See D-0024.
          approval: {
            type: 'object',
            additionalProperties: false,
            properties: {
              approvedBy: { type: 'string', minLength: 1, maxLength: 200 },
              reason: { type: 'string', minLength: 1, maxLength: 1000 },
            },
          },
          // FR-1003: separation-of-duties. Self-reported the same way
          // approvedBy is — this tool has no way to determine who actually
          // wrote a patch, so `author` is a claim, checked against a
          // configurable policy the same way `approval` is.
          author: { type: 'string', minLength: 1, maxLength: 200 },
        },
      },
    },
    required: ['finding_id', 'confirm'],
  },
  async handler({ finding_id, confirm, dry_run = false, patch = null, fixMeta = null, plan_digest = null }, ctx) {
    if (confirm !== true) {
      return { _meta: META, applied: false, reason: 'apply_fix requires confirm: true.' };
    }
    const { scan, status } = _readLastScanVerified(ctx.sessionRoot, { allowUnsigned: false });
    if (!scan) {
      return { _meta: META, applied: false, reason: `last-scan.json failed integrity check: ${status}. Run a fresh scan.` };
    }
    const f = _findById(scan, finding_id);
    if (!f) return { _meta: META, applied: false, reason: `Finding not found: ${finding_id}` };
    if (f._shadow === true) {
      return { _meta: META, applied: false, reason: 'shadow findings cannot be auto-applied' };
    }

    // Multi-file plan (a NixOS option defined in several files). The plan is recomputed here and bound by plan_digest; the
    // caller can never supply file content on this path, and it cannot be combined with `patch`.
    if (plan_digest !== null && plan_digest !== undefined) {
      if (patch && typeof patch === 'object' && Object.keys(patch).length) {
        return { _meta: META, applied: false, reason: 'plan_digest and patch cannot be combined: a multi-file plan is computed by the scanner, not supplied by the caller' };
      }
      return _applyMultiFilePlan({ f, planDigest: plan_digest, dryRun: dry_run === true, fixMeta, ctx, status });
    }

    // #3 — verifier-approved patch path. When the caller supplies `patch` (a
    // files map, same shape as verify_fix), apply_fix re-runs the verifier
    // INLINE and writes only if it passes: the original finding's stableId is
    // gone, no new ≥medium finding was introduced, and lint is clean. This lets
    // a deterministic OR LLM-synthesized patch be applied for the ~100% of
    // findings that ship only a template/description (no stored fix.replacement).
    // Security: all existing gates hold (confirm, last-scan HMAC, reserved
    // paths, confinement, fix-history backup + attempt budget); the write is
    // additionally gated on a FRESH verification, so a stale/forged patch can't
    // slip through — there is no token to replay, the verify runs here and now.
    if (patch && typeof patch === 'object' && Object.keys(patch).length) {
      if (!f.stableId) {
        return { _meta: META, applied: false, reason: 'finding has no stableId — cannot verify a patch against it' };
      }
      const confinedAbs = {};
      for (const [rel, content] of Object.entries(patch)) {
        let abs;
        try { abs = _confine(ctx.sessionRoot, rel, 'patch key'); }
        catch (e) { return { _meta: META, applied: false, reason: `path-escape refused: ${e.message}` }; }
        if (_isReservedWritePath(ctx.sessionRoot, abs)) {
          return { _meta: META, applied: false, reason: `reserved path refused: ${rel}` };
        }
        confinedAbs[rel] = { abs, content: String(content) };
      }
      // Inline re-verify — the load-bearing gate. Must pass to write.
      let verdict;
      let fixVerification = null;
      try {
        const _files = Object.fromEntries(Object.entries(confinedAbs).map(([rel, v]) => [rel, v.content]));
        // One verifier for every route (E3-03). AGENTIC_SECURITY_FIX_RUN_TESTS used to swap in a second test runner here; verifyFix
        // already carries the test leg, so the flag is now inert.
        const central = await (0,_fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__.verifyPatch)({ scanRoot: ctx.sessionRoot, finding: { id: f.id, stableId: f.stableId }, files: _files, fixMeta, route: 'mcp-apply-fix', mode: dry_run ? 'preview' : 'apply', verify: await getVerifyFixCore() });
        verdict = central.verdict;
        fixVerification = central.fixVerification;
      } catch (e) {
        return { _meta: META, applied: false, reason: `patch verification failed: ${e.message}` };
      }
      if (!verdict.ok) {
        return {
          _meta: META, applied: false,
          reason: `patch rejected by verifier: ${verdict.summary || verdict.rescan?.reason || 'did not verify'}`,
          verify: { rescan: verdict.rescan, lint: { runner: verdict.lint?.runner, ok: verdict.lint?.ok }, honesty: verdict.honesty || null },
          // X-201: the same version-1 verification record every surface emits (additive; null when none could be formed).
          verificationRecord: verdict.verificationRecord ?? null,
          ...(0,_posture_verification_projection_js__WEBPACK_IMPORTED_MODULE_15__/* .verificationFields */ .ze)(verdict.verificationRecord),
          ...(fixVerification ? (0,_fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__.additiveFields)(fixVerification) : {}),
        };
      }
      // FR-307/FR-1002/D-0024: this caller-supplied-patch branch writes via
      // applyFixHistory() directly and never called applyVerifiedFix() — so
      // the high-impact-change approval gate (auth/authZ/crypto/PII/schema/
      // infra-privilege/public-API) built for the OTHER apply_fix branch
      // (stored fix.replacement) never ran here at all, for any input. Since
      // this is the branch the tool's own description calls the one that
      // covers "~100% of findings that ship only a template," that gap was
      // the larger of the two found this cycle. Same before/after content
      // shape `apply-fix-service.js` already uses — read-first-in-try/catch
      // (D-0012), never existsSync-then-readFileSync.
      const filesForMaterialClassification = {};
      for (const [rel, v] of Object.entries(confinedAbs)) {
        let before = '';
        try { before = await node_fs_promises__WEBPACK_IMPORTED_MODULE_1__.readFile(v.abs, 'utf8'); } catch { /* new file — before stays '' */ }
        filesForMaterialClassification[rel] = { before, after: v.content };
      }
      const materialClassification = (0,_posture_material_change_js__WEBPACK_IMPORTED_MODULE_6__/* .classifyFixMaterialRisk */ .kz)(filesForMaterialClassification);
      if (dry_run) {
        return { _meta: META, applied: false, dryRun: true, verified: true, files: Object.keys(confinedAbs), summary: verdict.summary, verificationRecord: verdict.verificationRecord ?? null, ...(0,_posture_verification_projection_js__WEBPACK_IMPORTED_MODULE_15__/* .verificationFields */ .ze)(verdict.verificationRecord), materialClassification, ...(fixVerification ? (0,_fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__.additiveFields)(fixVerification) : {}) };
      }
      const changeDigest = _sha256(JSON.stringify(Object.entries(filesForMaterialClassification).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => [k, _sha256(v.before), _sha256(v.after)])));
      const approvalRefusal = _highImpactApprovalRefusal(ctx, materialClassification, fixMeta, { tool: 'apply_fix', action: 'apply-patch', target: f.stableId || f.id, change: changeDigest });
      if (approvalRefusal) return approvalRefusal;
      const written = [];
      try {
        for (const [rel, v] of Object.entries(confinedAbs)) {
          const fileExisted = node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(v.abs);
          const originalContent = fileExisted ? await node_fs_promises__WEBPACK_IMPORTED_MODULE_1__.readFile(v.abs, 'utf8') : '';
          const entry = await (0,_posture_fix_history_js__WEBPACK_IMPORTED_MODULE_4__/* .applyFix */ .oM)({
            scanRoot: ctx.sessionRoot, file: rel, originalContent, newContent: v.content, fileExisted,
            findingId: f.id, stableId: f.stableId, ruleId: f.ruleId || f.cwe || f.family || null, vuln: f.vuln || f.title || null,
            findingProvenance: f.findingProvenance || null,
          });
          written.push({ file: rel, historyId: entry.id, backupPath: entry.backupPath });
        }
      } catch (e) {
        // FR-306: roll back every file THIS batch already wrote before the
        // failure — applyFixHistory already restored the one file that just
        // failed; this covers the rest, so a multi-file patch never leaves
        // some files patched and others not.
        for (const w of written) {
          try { await (0,_posture_fix_history_js__WEBPACK_IMPORTED_MODULE_4__/* .revertEntryById */ .rJ)(ctx.sessionRoot, w.historyId); } catch { /* best-effort; original error still propagates below */ }
        }
        if (e && e.name === 'FixAttemptBudgetExceededError') {
          return { _meta: META, applied: false, reason: `budget-exceeded: ${e.message}`, budgetExceeded: true, attempts: e.attempts, maxAttempts: e.max, key: e.key };
        }
        throw e;
      }
      let acceptance = null;
      try { acceptance = (0,_posture_fix_history_js__WEBPACK_IMPORTED_MODULE_4__/* .fixAcceptanceRate */ .XR)(ctx.sessionRoot); } catch { /* best-effort */ }
      return { _meta: META, applied: true, verified: true, patched: written, integrity: status, verify: { summary: verdict.summary, verificationRecord: verdict.verificationRecord ?? null, ...(0,_posture_verification_projection_js__WEBPACK_IMPORTED_MODULE_15__/* .verificationFields */ .ze)(verdict.verificationRecord) }, acceptance, materialClassification, ...(fixVerification ? (0,_fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__.additiveFields)(fixVerification) : {}) };
    }

    if (typeof f.fix?.replacement !== 'string') {
      // Premortem #2: templates are patch-shaped text. Same reasoning as
      // the replacement path — do NOT pass through redactString here.
      return {
        _meta: META, applied: false,
        reason: 'No full replacement available — only a template. Apply the template manually.',
        template: f.fix?.code || '',
        file: f.file, line: f.line,
      };
    }
    let absFile;
    try { absFile = _confine(ctx.sessionRoot, f.file, 'finding.file'); }
    catch (e) {
      return { _meta: META, applied: false, reason: `path-escape refused: ${e.message}` };
    }
    if (_isReservedWritePath(ctx.sessionRoot, absFile)) {
      return { _meta: META, applied: false, reason: `reserved path refused: writes to .git/, .agentic-security/, or node_modules/ are not permitted via apply_fix` };
    }
    if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(absFile)) {
      return { _meta: META, applied: false, reason: `File not found: ${absFile}` };
    }
    const originalContent = await node_fs_promises__WEBPACK_IMPORTED_MODULE_1__.readFile(absFile, 'utf8');

    if (dry_run) {
      return {
        _meta: META,
        applied: false, dryRun: true,
        file: f.file,
        originalSize: originalContent.length,
        newSize: f.fix.replacement.length,
        diffSummary: `${originalContent.length} → ${f.fix.replacement.length} bytes`,
      };
    }

    // FR-301/A-08 (assurance-hardening PRD): this branch used to write
    // f.fix.replacement straight to disk with NO fresh verification — no
    // rescan, no lint, nothing confirming the stored replacement actually
    // closes the finding it claims to fix. The caller-patch branch above
    // already required this; there is no reason a STORED fix should be
    // trusted more than a caller-supplied one just because it shipped with
    // the finding. Routed through the same applyVerifiedFix() service the
    // CLI's `fix --apply` now also uses (src/fix/apply-fix-service.js) —
    // confinement/reserved-path are re-checked there too (harmless
    // redundancy with the dry_run preview above, kept for that preview's
    // size-diff shape) but the load-bearing addition is the verification
    // gate before the write.
    if (!f.stableId) {
      return { _meta: META, applied: false, reason: 'finding has no stableId — cannot verify a stored fix against it' };
    }
    const result = await (0,_fix_apply_fix_service_js__WEBPACK_IMPORTED_MODULE_5__.applyVerifiedFix)({
      scanRoot: ctx.sessionRoot,
      finding: f,
      files: { [f.file]: f.fix.replacement },
      fixMeta,
    });
    if (!result.ok) {
      if (result.budgetExceeded) {
        return { _meta: META, applied: false, reason: result.reason, budgetExceeded: true, attempts: result.attempts, maxAttempts: result.maxAttempts, key: result.key };
      }
      return { _meta: META, applied: false, reason: result.reason, verify: result.verify || null };
    }
    // R25 (PRD §5): surface the running auto-fix acceptance rate after each
    // applied fix, so the closed loop reports its own success metric.
    let acceptance = null;
    try { acceptance = (0,_posture_fix_history_js__WEBPACK_IMPORTED_MODULE_4__/* .fixAcceptanceRate */ .XR)(ctx.sessionRoot); } catch { /* metric is best-effort */ }
    const entry = result.written[0];
    return {
      // FR-305: verifiedFull distinguishes "every required leg (lint, tests)
      // genuinely ran and passed" from "passed, but a required leg was
      // skipped or unavailable" — verified:true alone conflates them.
      _meta: META, applied: true, verified: true, verifiedFull: result.verifiedFull,
      historyId: entry.historyId, file: entry.file, backupPath: entry.backupPath,
      integrity: status, attemptOrdinal: entry.attemptOrdinal, acceptance,
      verify: result.verify,
    };
  },
};

// ─── verify_fix ──────────────────────────────────────────────────────────────
// Closed-loop verification of a proposed patch BEFORE the agent applies it.
// Re-scans the patched files in-memory (no disk write), confirms the original
// stableId is gone, and runs the project's existing linter on the patched
// files. Returns a structured verdict the agent can use to decide whether to
// proceed with apply_fix.
const verify_fix = {
  name: 'verify_fix',
  description: 'Verify a proposed patch before applying. Re-scans the patched files in memory, runs the project linter, runs the project test suite, checks fix honesty (FULL/MITIGATION/WORKAROUND) when fixMeta is supplied, and re-runs the PoC when one exists. Returns { ok, rescan, lint, tests, honesty, poc, summary, verificationRecord } (verificationRecord is the shared version-1 record: outcome is one of not-run, unsupported, inconclusive, error, refuted, confirmed, and a static re-scan alone is never reported as confirmed; verificationView is the shared projection every interface shows for it, with state, scope, evidence ids, replay prerequisites and what was and was not verified). Does not write to the target project’s own files, but DOES append one record per attempt to .agentic-security/fix-metrics.jsonl for the measured fix-loop.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      stable_id: { type: 'string', minLength: 8, maxLength: 64 },
      files: {
        type: 'object',
        additionalProperties: { type: 'string', maxLength: 500_000 },
        minProperties: 1,
        maxProperties: 8,
      },
      // Stage 6 correctness audit: posture/fix-honesty-gate.js's deterministic
      // honesty checks (vague-assurance residual prose, unbacked false-
      // positive verdicts, tier/residual consistency) were fully built and
      // fix-verify.js already consulted them when given a `fixMeta` — but
      // this schema never had a `fixMeta` property, so no call through the
      // MCP surface could ever supply one. The gate can only run against
      // claims the AGENT self-reports (residual risk, verdict, evidence,
      // completeness signals) — nothing here is server-computable — so
      // fixing this meant exposing the property, not inventing a lookup.
      fixMeta: {
        type: 'object',
        additionalProperties: false,
        properties: {
          residual: { type: 'string', maxLength: 2000 },
          verdict: { type: 'string', maxLength: 64 },
          evidence: { type: 'array', items: { type: 'string', maxLength: 500 }, maxItems: 20 },
          signals: {
            type: 'object',
            additionalProperties: false,
            properties: {
              sinkSignatureChanged: { type: 'boolean' },
              allCallersRouted: { type: 'boolean' },
              testDiscriminates: { type: 'boolean' },
              rateLimitOnly: { type: 'boolean' },
              docsOnly: { type: 'boolean' },
              logOnlyNoReject: { type: 'boolean' },
              partialSanitization: { type: 'boolean' },
            },
          },
        },
      },
    },
    required: ['stable_id', 'files'],
  },
  async handler({ stable_id, files, fixMeta }, ctx) {
    // Confine every file path before passing to the verifier.
    const confined = {};
    for (const [relPath, content] of Object.entries(files || {})) {
      try {
        _confine(ctx.sessionRoot, relPath, 'files key');
      } catch (e) {
        return { _meta: META, ok: false, reason: `path-escape refused: ${e.message}` };
      }
      confined[relPath] = String(content);
    }
    try {
      // The PoC-re-check leg (verifyFixCore's `pocLeg`) needs a `poc` param
      // to do anything — until now nothing supplied one, so it always
      // reported {status:'not-requested'} through this surface (see
      // posture/CLAUDE.md's disclosure). Rather than widening inputSchema
      // to make the CALLER pass PoC data back, look it up server-side: the
      // scan pipeline already attaches an HTTP-shaped f.poc to matching
      // findings by default (engine.js's annotatePocs), and last-scan.json
      // already carries it under the same stableId this handler receives.
      // Best-effort: a missing/unsigned/tampered scan just means no PoC is
      // available to re-check, not a verify_fix failure — the rescan/lint/
      // tests legs below are independent of this and still apply.
      const central = await (0,_fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__.verifyPatch)({ scanRoot: ctx.sessionRoot, finding: { stableId: stable_id }, files: confined, fixMeta, route: 'mcp-verify-fix', mode: 'verify', verify: await getVerifyFixCore() });
      const r = central.verdict;
      return {
        _meta: META,
        ok: r.ok,
        rescan: { ok: r.rescan.ok, reason: r.rescan.reason, introduced: r.rescan.introduced || [] },
        lint: { runner: r.lint.runner, ok: r.lint.ok, skipped: r.lint.skipped || false, output: (0,_redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactString */ .rd)(r.lint.output || '').slice(0, 1500) },
        // verifyFix computes five legs, not two — tests/honesty/poc were
        // being silently dropped here, leaving an agent with no structured
        // way to see WHY verification failed when the failure was in one
        // of those three (only the free-text summary carried it).
        // test-runner.js's runProjectTests never returns raw stdout/stderr,
        // so no redaction is needed there; honesty.violations are static,
        // code-generated strings; poc.reason is redacted defensively since
        // it can echo proof-harness detail derived from scanned source.
        tests: r.tests,
        honesty: r.honesty,
        poc: r.poc ? { ...r.poc, reason: r.poc.reason ? (0,_redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactString */ .rd)(r.poc.reason) : r.poc.reason } : r.poc,
        summary: r.summary,
        // X-201: the one version-1 verification record (additive). It states what was actually established, e.g.
        // `not-run` when no exploit oracle executed against the patch, never a bare pass/fail.
        verificationRecord: r.verificationRecord ?? null,
        ...(0,_posture_verification_projection_js__WEBPACK_IMPORTED_MODULE_15__/* .verificationFields */ .ze)(r.verificationRecord),
        ...(0,_fix_verify_patch_js__WEBPACK_IMPORTED_MODULE_16__.additiveFields)(central.fixVerification),
      };
    } catch (e) {
      return { _meta: META, ok: false, reason: `verify_fix failed: ${e.message}` };
    }
  },
};

// ─── synthesize_fix ──────────────────────────────────────────────────────────
// Return the stored fix replacement + regression-test scaffold for a finding,
// WITHOUT applying anything. The agent can call verify_fix → apply_fix in
// sequence with the returned blob.
const synthesize_fix = {
  name: 'synthesize_fix',
  description: 'Return the stored fix replacement for a finding (replacement text + remediation + plan if the patch is too large). Read-only; never writes to disk. Use verify_fix → apply_fix to deploy. For a NixOS option defined in several files, `languageFix.multiFile` lists every file, `languageFix.edits` gives each file\'s before/after SHA-256 (no file content) and `languageFix.planDigest` is the value to pass to apply_fix as `plan_digest`; the preview is verified but nothing is written.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      finding_id: { type: 'string', minLength: 1, maxLength: 256 },
    },
    required: ['finding_id'],
  },
  async handler({ finding_id }, ctx) {
    const { scan, status } = _readLastScanVerified(ctx.sessionRoot, { allowUnsigned: false });
    if (!scan) {
      return { _meta: META, ok: false, reason: `last-scan.json failed integrity check: ${status}` };
    }
    const f = _findById(scan, finding_id);
    if (!f) return { _meta: META, ok: false, reason: `Finding not found: ${finding_id}` };
    if (f._shadow === true) return { _meta: META, ok: false, reason: 'shadow findings have no synthesized fix' };
    const fix = f.fix || {};
    const hasReplacement = typeof fix.replacement === 'string' && fix.replacement.length > 0;
    // Patch bounds (GAP-03): the same scope computation fix-plan.js uses, over a real line diff. `locDelta` keeps its field name for
    // existing callers but is the edited-line count: a rewrite of N lines into N different lines is N, never 0.
    let touchedFiles = 1;
    let locDelta = 0;
    let scope = null;
    if (hasReplacement) {
      let orig = null;
      try {
        const abs = _confine(ctx.sessionRoot, f.file, 'finding.file');
        orig = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(abs, 'utf8');
      } catch { /* unreadable original: the whole replacement counts as added */ }
      scope = (0,_posture_fix_plan_js__WEBPACK_IMPORTED_MODULE_9__/* .countPatchBounds */ .hd)({ file: f.file, replacement: fix.replacement }, { [f.file]: orig }).scope;
      touchedFiles = scope.totals.files;
      locDelta = scope.totals.editedLines;
    }
    const oversized = scope ? scope.exceedsBounds : false;
    // #1 — deterministic autofix: for classes with a safe context-independent
    // swap (weak hash, TLS verify-off), materialize a full-file patch from the
    // live file. The agent passes `autofix.patch` straight to apply_fix, which
    // re-verifies it (rescan-clean + no new ≥medium + lint) before writing — so
    // even a mis-attributed swap can't land a bad edit. No stored replacement,
    // no per-finding bloat in last-scan.json.
    let autofix = null;
    let autofixDecision = null;
    let languageFix = null;
    if (!hasReplacement) {
      try {
        const abs = _confine(ctx.sessionRoot, f.file, 'finding.file');
        const plan = (0,_posture_deterministic_fix_js__WEBPACK_IMPORTED_MODULE_8__/* .planDeterministicFix */ .d5)(f, node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(abs, 'utf8'), { root: ctx.sessionRoot });
        // FR-01: the decision is returned whatever it is, so a needs-review case names the facts a person must supply
        if (plan.disposition !== 'not-applicable') autofixDecision = { disposition: plan.disposition, ruleId: plan.ruleId, purpose: plan.purpose || null, missingFacts: plan.missingFacts || [], requiredObligations: plan.requiredObligations || [], scope: plan.scope || null, compatibility: plan.compatibility || null };
        if (plan.disposition === 'proposed' && plan.patch) autofix = { deterministic: true, ruleId: plan.ruleId, patch: plan.patch, purpose: plan.purpose, requiredObligations: plan.requiredObligations, ...(plan.recipe ? { recipe: plan.recipe } : {}), ...(plan.edit ? { edit: plan.edit } : {}), ...(plan.grammar ? { grammar: plan.grammar } : {}), ...(plan.notes ? { notes: plan.notes } : {}) };
      } catch { /* best-effort — no file / no rule → no autofix */ }
      // Haskell and Nix: a read-only preview from the language fixer, with the verification gates' verdict and the
      // FULL / MITIGATION / WORKAROUND tier. It writes nothing; apply_fix re-verifies before anything lands.
      if (!autofix) {
        try {
          const lc = await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 52603));
          if (lc.languageOfFinding(f)) {
            const proj = lc.loadLanguageProject(ctx.sessionRoot);
            const prev = await lc.languageFixPreview(f, proj.files);
            languageFix = { status: prev.status, ok: prev.ok, label: prev.label || null, tier: prev.tier || null, reason: prev.reason || null, decision: prev.decision || null, diff: prev.diff || null, explanation: prev.explanation || null, consequences: prev.consequences || [] };
            // A fix that spans several files is applied with apply_fix + plan_digest (atomic, one history group); see _applyMultiFilePlan.
            if (prev.ok && prev.edits) {
              languageFix.multiFile = prev.edits.map((e) => e.file);
              // The digest binds finding + every file + exact pre/post image. Pass it to apply_fix as plan_digest; apply_fix
              // recomputes the plan itself and refuses on any difference. No file content is ever sent back to apply_fix.
              languageFix.planDigest = _multiFilePlanDigest(f, prev.edits);
              languageFix.edits = prev.edits.map((e) => ({ file: e.file, beforeSha256: _sha256(e.before), afterSha256: _sha256(e.after) }));
              languageFix.applyWith = { finding_id: f.id, confirm: true, plan_digest: languageFix.planDigest };
            }
            else if (prev.ok) autofix = { deterministic: true, ruleId: f.rule || f.family || null, patch: prev.after, file: prev.file, label: prev.label || null, verified: true };
          } else if (lc.isLanguageDependencyFinding(f)) {
            // Named, not silent: a Hackage or flake dependency is fixed by raising a constraint, which has its own tool.
            languageFix = { status: 'use-sca-upgrade', ok: false, label: null, tier: null, reason: 'this is a dependency finding: use synthesize_sca_upgrade for the constraint edit (apply_sca_upgrade writes it)', diff: null, explanation: null, consequences: [] };
          }
        } catch { /* best-effort: the preview is advisory */ }
      }
    }
    // Premortem #2: `replacement` is a *patch* (the code we'll write to disk),
    // not a finding excerpt. Running it through redactString silently corrupts
    // valid patches whose content happens to match a secret-shape (e.g. a
    // placeholder like `password = "loadFromEnv"`). Patches MUST pass through
    // verbatim. Snippet/description/etc. continue to be redacted in
    // explain_finding / scan_diff — that's the right surface for redaction.
    return {
      _meta: META,
      ok: true,
      stable_id: f.stableId || null,
      file: f.file, line: f.line,
      vuln: f.vuln,
      severity: f.severity,
      hasReplacement,
      replacement: hasReplacement ? fix.replacement : null,
      template: fix.code || null,
      autofix,
      autofixDecision,
      languageFix,
      // #15 — the regression test the scan annotator already generated for this
      // finding (present when a PoC was built). Surfaced here so the fix flow
      // writes the test alongside the patch; fix-verify-loop then runs it, so an
      // applied fix ships with a test that fails pre-fix and passes post-fix.
      regression_test: f.regression_test || null,
      remediation: typeof fix.description === 'string' ? fix.description : (typeof fix === 'string' ? fix : null),
      patchBounds: { touchedFiles, locDelta, oversized, ...(scope ? { additions: scope.totals.additions, deletions: scope.totals.deletions, touchedSymbols: scope.files.flatMap((x) => x.touchedSymbols.map((t) => `${x.file}:${t.name}`)), materialCategories: scope.material.categories, structuralFallback: scope.structuralFallback } : {}) },
      patchScope: scope,
      // oversized can only be true when hasReplacement is true (locDelta is
      // only computed in that branch, and touchedFiles never varies) — a
      // `!hasReplacement` conjunct here was a structural contradiction that
      // made this permanently false. The correct signal: the stored
      // replacement itself is too big to trust auto-applying, and there's
      // no safer deterministic alternative.
      recommendsFixPlan: oversized && !autofix,
    };
  },
};

// ─── find_rule_module ───────────────────────────────────────────────────────
// Codebase-navigation helper (C.6). Answers "which file under scanner/src/
// implements the detector for CWE-X / family Y" by scanning the SAST and
// posture sources for `cwe:` / `family:` literals. Cheaper and more reliable
// than asking the agent to grep — premortem note: "grep for a common function
// name in a large codebase returns thousands of matches."
//
// Read-only; no findings consumed. Output is a list of file paths + the
// matching literal lines so the agent can verify before editing.
const find_rule_module = {
  name: 'find_rule_module',
  description: 'Find the file(s) under scanner/src/{sast,posture}/ that emit findings for a given CWE id or family name. Use BEFORE editing a rule — answers "where is the SQL-injection detector?" without grepping the whole tree. Returns at most 20 hits; refine the query if too broad.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      cwe: { type: 'string', minLength: 5, maxLength: 16 },
      family: { type: 'string', minLength: 2, maxLength: 64 },
    },
  },
  async handler({ cwe, family }, ctx) {
    if (!cwe && !family) {
      return { _meta: META, ok: false, reason: 'provide cwe (e.g. "CWE-89") or family (e.g. "sql-injection")' };
    }
    // Pattern enforcement — the mini-schema validator doesn't do `pattern`.
    if (cwe && !/^CWE-\d+$/.test(cwe)) {
      return { _meta: META, ok: false, reason: 'cwe must match /^CWE-\\d+$/ (e.g. "CWE-89")' };
    }
    if (family && !/^[a-z][a-z0-9-]+$/.test(family)) {
      return { _meta: META, ok: false, reason: 'family must match /^[a-z][a-z0-9-]+$/ (e.g. "sql-injection")' };
    }
    const sessionRoot = ctx.sessionRoot;
    const roots = [
      node_path__WEBPACK_IMPORTED_MODULE_2__.join(sessionRoot, 'scanner', 'src', 'sast'),
      node_path__WEBPACK_IMPORTED_MODULE_2__.join(sessionRoot, 'scanner', 'src', 'posture'),
    ];
    const hits = [];
    const cweLit = cwe ? new RegExp(`['"\`]${cwe.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"\`]`) : null;
    // Family match is broader on purpose: detectors often emit findings
    // without an explicit `family:` field (it's backfilled by
    // posture/finding-defaults.js). We match the family literal anywhere in
    // the file (vuln-name strings, comments, ids) so e.g. searching for "csrf"
    // surfaces sast/csrf.js even though it doesn't tag findings with the field.
    const famLit = family ? new RegExp(`\\b${family.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/-/g, '[-_ ]?')}\\b`, 'i') : null;
    // Also try a filename-stem match when only family is given.
    const famFilename = family ? family.toLowerCase() : null;
    for (const root of roots) {
      if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(root)) continue;
      let entries;
      try { entries = node_fs__WEBPACK_IMPORTED_MODULE_0__.readdirSync(root); } catch { continue; }
      for (const entry of entries) {
        if (!entry.endsWith('.js')) continue;
        const abs = node_path__WEBPACK_IMPORTED_MODULE_2__.join(root, entry);
        let stat;
        try { stat = node_fs__WEBPACK_IMPORTED_MODULE_0__.statSync(abs); } catch { continue; }
        if (!stat.isFile() || stat.size > MAX_FILE_BYTES) continue;
        let body;
        try { body = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(abs, 'utf8'); } catch { continue; }
        const lines = body.split('\n');
        const matches = [];
        const stem = entry.replace(/\.js$/, '').toLowerCase();
        const filenameMatchesFamily = famFilename && (stem === famFilename || stem.includes(famFilename));
        if (filenameMatchesFamily) {
          matches.push({ line: 1, text: `<filename "${entry}" matches family>`, kind: 'filename' });
        }
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (cweLit && cweLit.test(line)) matches.push({ line: i + 1, text: line.trim().slice(0, 200), kind: 'cwe' });
          else if (famLit && famLit.test(line)) matches.push({ line: i + 1, text: line.trim().slice(0, 200), kind: 'family' });
          if (matches.length >= 5) break;
        }
        if (matches.length) {
          hits.push({
            file: node_path__WEBPACK_IMPORTED_MODULE_2__.relative(sessionRoot, abs).replace(/\\/g, '/'),
            matchCount: matches.length,
            matches,
          });
          if (hits.length >= 20) break;
        }
      }
      if (hits.length >= 20) break;
    }
    return {
      _meta: META,
      ok: true,
      query: { cwe: cwe || null, family: family || null },
      hitCount: hits.length,
      hits,
      truncated: hits.length >= 20,
    };
  },
};

// ─── append_scratchpad / read_scratchpad ───────────────────────────────────
// LangChain harness-anatomy: the filesystem is the durable agent scratchpad.
// These tools expose a tightly-confined slice of the project tree for
// in-progress agent state: PLAN.md decompositions, offloaded tool outputs,
// session notes that survive context resets.
//
// Confinement (validated in `_validateScratchpadPath`):
//   ALL paths must start with `.agentic-security/agent-scratchpad/<agent>/<session>/`
//   and consist of [A-Za-z0-9_.-]{1,64} path components — no `..`, no
//   absolute paths, no shell metacharacters. This is the ONE place inside
//   the otherwise-reserved `.agentic-security/` tree where agents can write.
// Limits:
//   - 2 MB per file (write attempts beyond this are refused).
//   - 50 MB total across the scratchpad — protects against runaway agents.
// Operators who want to clean up: `rm -rf .agentic-security/agent-scratchpad`.
//
// The post: "Agents can store intermediate outputs and maintain state that
// outlasts a single session." This is that mechanism.

const append_scratchpad = {
  name: 'append_scratchpad',
  description: 'Append text to a file under .agentic-security/agent-scratchpad/<agent>/<session>/. The ONLY writable location for in-progress agent state (PLAN.md, notes, offloaded tool outputs, decision logs). Path must start with that prefix; <agent>/<session>/file parts are restricted to [A-Za-z0-9_.-]{1,64}. Caps: 2 MB per file, 50 MB total across the scratchpad.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      path: { type: 'string', minLength: 1, maxLength: 256 },
      content: { type: 'string', minLength: 1, maxLength: 256 * 1024 },
    },
    required: ['path', 'content'],
  },
  async handler({ path: relPath, content }, ctx) {
    const v = _validateScratchpadPath(relPath);
    if (!v.ok) return { _meta: META, ok: false, reason: v.reason };
    let abs;
    try { abs = _scratchpadAbs(ctx.sessionRoot, relPath); }
    catch (e) { return { _meta: META, ok: false, reason: `path-escape refused: ${e.message}` }; }
    const total = _scratchpadTotalBytes(ctx.sessionRoot);
    if (total + content.length > SCRATCHPAD_MAX_TOTAL_BYTES) {
      return {
        _meta: META, ok: false,
        reason: `scratchpad-total-exceeded: ${total} + ${content.length} > ${SCRATCHPAD_MAX_TOTAL_BYTES}. Clean up via "rm -rf .agentic-security/agent-scratchpad" or rotate sessions.`,
      };
    }
    let existing = 0;
    try { if (node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(abs)) existing = node_fs__WEBPACK_IMPORTED_MODULE_0__.statSync(abs).size; } catch {}
    if (existing + content.length > SCRATCHPAD_MAX_FILE_BYTES) {
      return {
        _meta: META, ok: false,
        reason: `scratchpad-file-exceeded: ${existing} + ${content.length} > ${SCRATCHPAD_MAX_FILE_BYTES}. Start a new file.`,
      };
    }
    try {
      node_fs__WEBPACK_IMPORTED_MODULE_0__.mkdirSync(node_path__WEBPACK_IMPORTED_MODULE_2__.dirname(abs), { recursive: true });
      node_fs__WEBPACK_IMPORTED_MODULE_0__.appendFileSync(abs, content);
      return {
        _meta: META, ok: true,
        path: relPath, bytesWritten: content.length, fileSize: existing + content.length,
        scratchpadTotal: total + content.length,
      };
    } catch (e) {
      return { _meta: META, ok: false, reason: `write-failed: ${e.message}` };
    }
  },
};

const read_scratchpad = {
  name: 'read_scratchpad',
  description: 'Read a file under .agentic-security/agent-scratchpad/<agent>/<session>/. Paginated for large files via `offset` (default 0) and `limit` (default 4096 bytes, max 64 KB). Returns bytesRead, truncated, nextOffset for paging.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      path: { type: 'string', minLength: 1, maxLength: 256 },
      offset: { type: 'integer', minimum: 0, maximum: 100 * 1024 * 1024 },
      limit: { type: 'integer', minimum: 1, maximum: 64 * 1024 },
    },
    required: ['path'],
  },
  async handler({ path: relPath, offset, limit }, ctx) {
    const v = _validateScratchpadPath(relPath);
    if (!v.ok) return { _meta: META, ok: false, reason: v.reason };
    let abs;
    try { abs = _scratchpadAbs(ctx.sessionRoot, relPath); }
    catch (e) { return { _meta: META, ok: false, reason: `path-escape refused: ${e.message}` }; }
    if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(abs)) return { _meta: META, ok: false, reason: 'not-found' };
    let stat;
    try { stat = node_fs__WEBPACK_IMPORTED_MODULE_0__.statSync(abs); } catch (e) { return { _meta: META, ok: false, reason: `stat-failed: ${e.message}` }; }
    if (!stat.isFile()) return { _meta: META, ok: false, reason: 'not-a-file' };
    const off = Number.isInteger(offset) ? Math.max(0, offset) : 0;
    const lim = Number.isInteger(limit) ? Math.min(64 * 1024, Math.max(1, limit)) : 4096;
    let buf;
    try {
      const fd = node_fs__WEBPACK_IMPORTED_MODULE_0__.openSync(abs, 'r');
      const tmp = Buffer.alloc(lim);
      const read = node_fs__WEBPACK_IMPORTED_MODULE_0__.readSync(fd, tmp, 0, lim, off);
      node_fs__WEBPACK_IMPORTED_MODULE_0__.closeSync(fd);
      buf = tmp.slice(0, read);
    } catch (e) { return { _meta: META, ok: false, reason: `read-failed: ${e.message}` }; }
    const text = buf.toString('utf8');
    return {
      _meta: META, ok: true,
      path: relPath,
      offset: off, limit: lim, bytesRead: buf.length,
      totalSize: stat.size,
      truncated: off + buf.length < stat.size,
      nextOffset: off + buf.length < stat.size ? off + buf.length : null,
      content: text,
    };
  },
};

// ─── append_agents_memory / read_agents_memory ─────────────────────────────
// LangChain harness-anatomy #2: AGENTS.md as continual-learning surface.
// Lazy-import to keep the MCP module dependency-light.




const append_agents_memory = {
  name: 'append_agents_memory',
  description: 'Append a short narrative entry to AGENTS.md — agent-authored continual-learning notes. Use at session end to record "what worked / what didn\'t / what I\'d try differently next time" so the next agent can pick up the lesson. Bounded: 2 KB per entry, 20 KB total before rotation to AGENTS.md.archive. Use sparingly — narrative, not structured data.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      agent: { type: 'string', minLength: 1, maxLength: 64 },
      body: { type: 'string', minLength: 1, maxLength: 4096 },
    },
    required: ['agent', 'body'],
  },
  async handler({ agent, body }, ctx) {
    const r = (0,_posture_agents_memory_js__WEBPACK_IMPORTED_MODULE_24__/* .appendAgentsMemory */ .eu)(ctx.sessionRoot, { agent, body });
    return { _meta: META, ...r };
  },
};

const read_agents_memory = {
  name: 'read_agents_memory',
  description: 'Read the AGENTS.md continual-learning file (and AGENTS.md.archive if needed). Returns the most-recent ~6 KB tail by default; pass `full: true` for everything. The SessionStart hook already surfaces a summary; use this when an agent wants to look up specifics mid-session.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      full: { type: 'boolean' },
    },
  },
  async handler({ full }, ctx) {
    const body = (0,_posture_agents_memory_js__WEBPACK_IMPORTED_MODULE_24__/* .readAgentsMemory */ .ox)(ctx.sessionRoot);
    if (!body) return { _meta: META, present: false };
    if (full) return { _meta: META, present: true, length: body.length, content: body };
    // Tail-only — same logic as summarizeForSession but inlined to avoid a
    // second import surface.
    const limit = 6 * 1024;
    if (body.length <= limit) return { _meta: META, present: true, length: body.length, content: body };
    const tail = body.slice(-limit);
    const firstSection = tail.indexOf('\n## ');
    const slice = firstSection >= 0 ? tail.slice(firstSection) : tail;
    return { _meta: META, present: true, length: body.length, truncated: true, content: slice };
  },
};

// ─── query_triage_memory ───────────────────────────────────────────────────
// Natural-language Q&A over past triage decisions (wont-fix / false-positive
// markings + reasons). Backed by .agentic-security/triage-memory.jsonl, which
// is auto-populated by triage.transition(). Returns at most 10 most-relevant
// past decisions.

const query_triage_memory = {
  name: 'query_triage_memory',
  description: 'Search past triage decisions (wont-fix / false-positive) by natural-language query. Returns up to 10 most-relevant past decisions with their reasons. Use when you see a new finding and want to know "did we already decide on something like this?" — answers in seconds without re-reading the full AGENTS.md narrative.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      query: { type: 'string', description: 'Free-text terms to match against past reasons / vuln text / file paths / family names.' },
    },
  },
  async handler({ query }, ctx) {
    const { queryMemory } = await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 21905));
    const raw = queryMemory(ctx.sessionRoot, query || '');
    // Stage 6 correctness audit: this returned queryMemory's output
    // verbatim, with no redaction pass — every other tool that echoes
    // scanned-source-derived text redacts it (mcp/CLAUDE.md's "Adding a new
    // tool" step 3). Round-trip through redactString the same way
    // redactFinding already does for its own opaque `.trace` field: results
    // here mix shapes (a triage decision's free-text `reason`, a finding's
    // `vuln`/`family`/file path), so scrubbing the whole serialized
    // structure catches secret-shaped substrings regardless of which field
    // they landed in, rather than hardcoding a field allowlist that could
    // miss one.
    let results;
    try { results = JSON.parse((0,_redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactString */ .rd)(JSON.stringify(raw))); }
    catch { results = raw; }
    return {
      _meta: META,
      count: results.length,
      results,
    };
  },
};

// ─── query_findings_memory ─────────────────────────────────────────────────
// Natural-language Q&A across the scanner's accumulated institutional
// memory: current findings + past triage decisions + scan history +
// AGENTS.md narrative. Use to answer "have we seen something like this
// before?" without reading multiple files.

const query_findings_memory = {
  name: 'query_findings_memory',
  description: 'Search the scanner accumulated memory (current scan findings + past wont-fix/false-positive decisions + scan history + AGENTS.md narrative) by natural-language terms. Returns top-10 results scored by term-match count and ranked finding > triage > history > AGENTS.md.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      query: { type: 'string', description: 'Natural-language search terms (2+ chars each).' },
    },
    required: ['query'],
  },
  async handler({ query }, ctx) {
    const { queryFindingsMemory } = await __webpack_require__.e(/* import() */ 3839).then(__webpack_require__.bind(__webpack_require__, 23839));
    const raw = queryFindingsMemory(ctx.sessionRoot, query || '');
    // Stage 6 correctness audit — same redaction gap and same fix as
    // query_triage_memory just above: this mixes four differently-shaped
    // result kinds (finding / triage / history / AGENTS.md text), so a
    // whole-structure redactString round-trip is applied rather than a
    // per-field allowlist that could miss one of the four shapes.
    let body;
    try { body = JSON.parse((0,_redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactString */ .rd)(JSON.stringify(raw))); }
    catch { body = raw; }
    return { _meta: META, ...body };
  },
};

// ─── lookup_cve ────────────────────────────────────────────────────────────
// LangChain harness-anatomy #8: bridge the knowledge-cutoff gap by exposing
// the local OSV / KEV / EPSS cache as a structured tool. Read-only — never
// triggers a network fetch from the MCP path.
const lookup_cve = {
  name: 'lookup_cve',
  description: 'Look up a CVE id in the local OSV / KEV / EPSS caches. Returns staleness-tiered cached data (fresh / recent / stale / very-stale). Read-only — does NOT fetch fresh data; the scan pipeline is the only thing that populates the cache. Use to inform reasoning about an SCA finding without relying on the model\'s training cutoff.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      cve: { type: 'string', minLength: 9, maxLength: 20 },
    },
    required: ['cve'],
  },
  async handler({ cve }, _ctx) {
    const r = (0,_posture_cve_lookup_js__WEBPACK_IMPORTED_MODULE_25__/* .lookupCve */ .x)(cve);
    return { _meta: META, ...r };
  },
};

const query_cache_telemetry = {
  name: 'query_cache_telemetry',
  description: 'Read prompt-cache economics for the current session from the Claude Code transcript: cache-hit %, $ saved by caching, $ wasted on avoidable cache misses (model switches / TTL gaps / prefix changes), and a per-model breakdown. Read-only, no network. Use to reason about token-cost efficiency and whether a model switch is worth the cache rewarm.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      // Optional explicit transcript path; otherwise derived from the session root.
      transcript_path: { type: 'string', minLength: 1, maxLength: 4096 },
    },
    required: [],
  },
  async handler({ transcript_path } = {}, ctx) {
    const result = (0,_posture_cache_economics_js__WEBPACK_IMPORTED_MODULE_12__.analyzeTranscript)({ transcriptPath: transcript_path, projectDir: ctx?.sessionRoot || process.cwd() });
    if (!result.ok) return { _meta: META, ok: false, reason: result.reason };
    return {
      _meta: META,
      ok: true,
      metrics: result.metrics,
      leaks: result.leaks,
      report: (0,_posture_cache_economics_js__WEBPACK_IMPORTED_MODULE_12__.formatCacheReport)(result),
      statusline: (0,_posture_cache_economics_js__WEBPACK_IMPORTED_MODULE_12__.renderCacheStatusLine)(result.metrics),
    };
  },
};

async function _languageUpgrade(lc, f, ctx, apply) {
  const proj = lc.loadLanguageProject(ctx.sessionRoot);
  return lc.languageUpgradePreview(f, { ...proj.files, ...proj.manifests }, { apply, root: ctx.sessionRoot });
}
// The result shape both SCA upgrade tools return for a Hackage or flake dependency. `verified` is never true: the edit
// changes a declared constraint or a ref, not the resolved version.
function _languageUpgradeResult(f, r) {
  return {
    ok: true, mode: r.ok ? 'source-edit' : 'blocked', ecosystem: f.ecosystem, package: f.package || null,
    currentVersion: f.version || null, targetVersion: null, command: null,
    reason: r.ok ? null : (r.reason || 'no upgrade could be planned'),
    languageUpgrade: { status: r.status || null, tier: r.tier || null, label: r.label || null, file: r.file || null, diff: r.diff || null, explanation: r.explanation || null, consequences: r.consequences || [], backup: r.backup ? r.backup.id || null : null },
    verified: false,
  };
}

// ─── synthesize_sca_upgrade ───────────────────────────────────────────────
// Phase 3 / Item 5 of the SCA improvement plan. Read-only counterpart to
// apply_sca_upgrade — produces a structured upgrade plan via the
// ecosystem's native --dry-run command. Safe to call any number of times.
let _scaUpgrade;
async function _getScaUpgrade() {
  if (!_scaUpgrade) _scaUpgrade = await __webpack_require__.e(/* import() */ 5333).then(__webpack_require__.bind(__webpack_require__, 35333));
  return _scaUpgrade;
}
const synthesize_sca_upgrade = {
  name: 'synthesize_sca_upgrade',
  description: 'Generate an upgrade plan for a single SCA finding. Runs the ecosystem dry-run (npm install --dry-run, pip install --dry-run, cargo update --dry-run). Returns { ecosystem, package, currentVersion, targetVersion, isBreaking, command, manifestFiles, dryRun, testCommand }. No writes.',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      finding_id: { type: 'string', minLength: 1, maxLength: 256 },
    },
    required: ['finding_id'],
  },
  async handler({ finding_id }, ctx) {
    const { scan, status } = _readLastScanVerified(ctx.sessionRoot, { allowUnsigned: true });
    if (!scan) throw new Error(`No usable scan state (${status}).`);
    const f = _findById(scan, finding_id);
    if (!f) throw new Error(`Finding not found: ${finding_id}`);
    if (f.type !== 'vulnerable_dep') {
      return { _meta: META, ok: false, reason: 'finding is not an SCA vulnerable_dep — use synthesize_fix for SAST findings' };
    }
    // Hackage constraints and flake inputs are source edits the language planner owns; without this the generic planner
    // answers "no automated upgrade" for a dependency the CLI can fix. Read-only: nothing is written or run.
    const lc = await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 52603));
    if (lc.isLanguageDependencyFinding(f)) return { _meta: META, ..._languageUpgradeResult(f, await _languageUpgrade(lc, f, ctx, false)) };
    const { planScaUpgrade } = await _getScaUpgrade();
    const plan = await planScaUpgrade({ scanRoot: ctx.sessionRoot, finding: f });
    return { _meta: META, ...plan };
  },
};

// ─── apply_sca_upgrade ────────────────────────────────────────────────────
// Phase 3 / Item 5 of the SCA improvement plan. The MCP `apply_fix` path
// refuses every package-manager manifest by design. This tool bypasses
// that ONLY for the install pathway — it shells out to the ecosystem's
// native package manager (npm / pip / cargo / go) which is the right
// surface for safely modifying manifests + lockfiles. Backs up affected
// manifests before the install; runs the project's test command (if
// detected); rolls back manifests if tests fail.
const apply_sca_upgrade = {
  name: 'apply_sca_upgrade',
  description: 'Apply a vulnerable_dep upgrade. Backs up manifests, runs the package manager, runs the project test command, restores manifests on test failure. Requires confirm:true. Set run_tests:false to skip the test gate (NOT recommended).',
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      finding_id: { type: 'string', minLength: 1, maxLength: 256 },
      confirm: { type: 'boolean' },
      run_tests: { type: 'boolean' },
    },
    required: ['finding_id', 'confirm'],
  },
  async handler({ finding_id, confirm, run_tests = true }, ctx) {
    if (confirm !== true) {
      return { _meta: META, applied: false, reason: 'apply_sca_upgrade requires confirm: true.' };
    }
    const { scan, status } = _readLastScanVerified(ctx.sessionRoot, { allowUnsigned: false });
    if (!scan) {
      return { _meta: META, applied: false, reason: `last-scan.json failed integrity check: ${status}. Run a fresh scan.` };
    }
    const f = _findById(scan, finding_id);
    if (!f) return { _meta: META, applied: false, reason: `Finding not found: ${finding_id}` };
    if (f.type !== 'vulnerable_dep') {
      return { _meta: META, applied: false, reason: 'finding is not an SCA vulnerable_dep — use apply_fix for SAST findings' };
    }
    const lc = await Promise.resolve(/* import() */).then(__webpack_require__.bind(__webpack_require__, 52603));
    if (lc.isLanguageDependencyFinding(f)) {
      // Plan first, confine the one file it names, then write it with a backup and a history entry (`undo` reverts it).
      const plan = await _languageUpgrade(lc, f, ctx, false);
      if (!plan.ok) return { _meta: META, applied: false, ..._languageUpgradeResult(f, plan) };
      try { _confine(ctx.sessionRoot, plan.file, 'upgrade.file'); } catch (e) { return { _meta: META, applied: false, reason: String((e && e.message) || e) }; }
      const done = await _languageUpgrade(lc, f, ctx, true);
      return { _meta: META, applied: done.applied === true, ..._languageUpgradeResult(f, done), testsRun: false, testsNote: 'a constraint edit is not re-resolved or re-tested by this tool; resolve (for example `cabal build --dry-run`), rescan and run the project tests before relying on it' };
    }
    const { applyScaUpgrade } = await _getScaUpgrade();
    const result = await applyScaUpgrade({ scanRoot: ctx.sessionRoot, finding: f, runTests: run_tests });
    return { _meta: META, ...result };
  },
};

// X-407: read-only scenario export; the factory takes this file's confinement so the two modules do not import each other.
const { invariant_scenario_export } = (0,_invariant_tools_js__WEBPACK_IMPORTED_MODULE_20__/* .makeInvariantTools */ ._)({ confine: _confine, META });
// X-707: read-only portfolio progress view, same factory shape.
const { prove_finding, prove_fix } = (0,_proof_tools_js__WEBPACK_IMPORTED_MODULE_23__/* .makeProofTools */ .c)({ confine: _confine, META, readLastScanVerified: _readLastScanVerified, findById: _findById, isReservedWritePath: _isReservedWritePath, redactString: _redact_js__WEBPACK_IMPORTED_MODULE_13__/* .redactString */ .rd });
const { repair_plan } = (0,_repair_tools_js__WEBPACK_IMPORTED_MODULE_21__/* .makeRepairTools */ .V)({ confine: _confine, META });
const { portfolio_progress } = (0,_portfolio_tools_js__WEBPACK_IMPORTED_MODULE_22__/* .makePortfolioTools */ ._)({ confine: _confine, META });

const ALL_TOOLS = [scan_diff, query_taint, explain_finding, apply_fix, verify_fix, synthesize_fix, find_rule_module, append_scratchpad, read_scratchpad, append_agents_memory, read_agents_memory, lookup_cve, synthesize_sca_upgrade, apply_sca_upgrade, query_triage_memory, query_findings_memory, query_cache_telemetry, _dataflow_tools_js__WEBPACK_IMPORTED_MODULE_19__/* .dataflow_get_graph */ .HX, _dataflow_tools_js__WEBPACK_IMPORTED_MODULE_19__/* .dataflow_get_node */ .HI, _dataflow_tools_js__WEBPACK_IMPORTED_MODULE_19__/* .dataflow_get_edge */ .gC, _dataflow_tools_js__WEBPACK_IMPORTED_MODULE_19__/* .dataflow_get_flow */ .ri, invariant_scenario_export, portfolio_progress, prove_finding, prove_fix, repair_plan];

__webpack_async_result__();
} catch(e) { __webpack_async_result__(e); } });

/***/ },

/***/ 61211
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   t: () => (/* binding */ validate)
/* harmony export */ });
// Minimal JSON Schema validator — just the subset our tool schemas use.
// No deps. Throws on invalid input with a path-prefixed error message.
//
// Supported keywords: type (object/array/string/boolean/number),
// required, properties, items, enum, minItems, maxItems, maxLength,
// minLength, additionalProperties (only as `false` — strict).

const TYPE_OF = (v) => {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  return typeof v;
};

function validate(schema, value, path = 'arguments') {
  if (!schema) return;
  const t = schema.type;
  if (t === 'object') {
    if (TYPE_OF(value) !== 'object') throw new Error(`${path}: expected object, got ${TYPE_OF(value)}`);
    for (const req of schema.required || []) {
      if (!(req in value)) throw new Error(`${path}: missing required property "${req}"`);
    }
    if (schema.additionalProperties === false) {
      const allowed = new Set(Object.keys(schema.properties || {}));
      for (const k of Object.keys(value)) {
        if (!allowed.has(k)) throw new Error(`${path}: unexpected property "${k}"`);
      }
    }
    for (const [k, sub] of Object.entries(schema.properties || {})) {
      if (k in value) validate(sub, value[k], `${path}.${k}`);
    }
  } else if (t === 'array') {
    if (!Array.isArray(value)) throw new Error(`${path}: expected array, got ${TYPE_OF(value)}`);
    if (schema.minItems != null && value.length < schema.minItems) throw new Error(`${path}: minItems=${schema.minItems}, got length=${value.length}`);
    if (schema.maxItems != null && value.length > schema.maxItems) throw new Error(`${path}: maxItems=${schema.maxItems}, got length=${value.length}`);
    if (schema.items) for (let i = 0; i < value.length; i++) validate(schema.items, value[i], `${path}[${i}]`);
  } else if (t === 'string') {
    if (typeof value !== 'string') throw new Error(`${path}: expected string, got ${TYPE_OF(value)}`);
    if (schema.enum && !schema.enum.includes(value)) throw new Error(`${path}: must be one of [${schema.enum.join(', ')}]`);
    if (schema.maxLength != null && value.length > schema.maxLength) throw new Error(`${path}: maxLength=${schema.maxLength}, got length=${value.length}`);
    if (schema.minLength != null && value.length < schema.minLength) throw new Error(`${path}: minLength=${schema.minLength}, got length=${value.length}`);
  } else if (t === 'boolean') {
    if (typeof value !== 'boolean') throw new Error(`${path}: expected boolean, got ${TYPE_OF(value)}`);
  } else if (t === 'number' || t === 'integer') {
    if (typeof value !== 'number') throw new Error(`${path}: expected number, got ${TYPE_OF(value)}`);
    if (t === 'integer' && !Number.isInteger(value)) throw new Error(`${path}: expected integer`);
    if (schema.minimum != null && value < schema.minimum) throw new Error(`${path}: < minimum (${schema.minimum})`);
    if (schema.maximum != null && value > schema.maximum) throw new Error(`${path}: > maximum (${schema.maximum})`);
  }
}


/***/ },

/***/ 79907
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   eu: () => (/* binding */ appendAgentsMemory),
/* harmony export */   ox: () => (/* binding */ readAgentsMemory)
/* harmony export */ });
/* unused harmony exports summarizeForSession, _internals */
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(75663);
/* harmony import */ var _state_dir_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(31174);
// AGENTS.md — writable continual-learning memory (harness-anatomy #2).
//
// LangChain post:
//   "Harnesses support memory file standards like AGENTS.md which get
//    injected into context on agent start. As agents add and edit this file,
//    harnesses load the updated file into context. This is a form of
//    continual learning where agents durably store knowledge from one
//    session and inject that knowledge into future sessions."
//
// Distinct from CLAUDE.md:
//   - CLAUDE.md = human-authored project conventions, gotchas, layout.
//   - AGENTS.md = agent-authored notes ("what worked / didn't work / I'd try
//                  differently next time"). Append-only. Bounded.
//
// Lives at `<project>/.agentic-security/AGENTS.md`.
//
// Bounds:
//   - MAX_BYTES (default 20 KB) — past this, the oldest entries rotate to
//     `AGENTS.md.archive` (also bounded; oldest archive entries are dropped).
//   - MAX_ENTRY_BYTES (default 2 KB) — caps a single appendage.
//   - Entries are append-only with an ISO timestamp + section divider, so
//     readers can grep / slice by date without parsing.
//
// We deliberately avoid tying AGENTS.md to a session-id namespace. The post's
// recommendation is FLAT continual learning — the whole project's agents see
// each other's notes. Subagents that want session-scoped scratch use the
// agent-scratchpad surface instead.





const MEMORY_FILE = '.agentic-security/AGENTS.md';
const ARCHIVE_FILE = '.agentic-security/AGENTS.md.archive';
const MAX_BYTES = 20 * 1024;
const MAX_ENTRY_BYTES = 2 * 1024;
const ARCHIVE_MAX_BYTES = 200 * 1024;
const HEADER = '# AGENTS.md\n\nAgent-authored continual-learning notes. Each entry: timestamp + agent name + one short paragraph. New entries appended at the bottom; oldest entries rotate to AGENTS.md.archive when this file exceeds 20 KB.\n\n';

function _resolve(scanRoot) { return (0,_state_dir_js__WEBPACK_IMPORTED_MODULE_2__.statePath)(scanRoot, 'AGENTS.md'); }
function _archivePath(scanRoot) { return (0,_state_dir_js__WEBPACK_IMPORTED_MODULE_2__.statePath)(scanRoot, 'AGENTS.md.archive'); }

function readAgentsMemory(scanRoot) {
  const fp = _resolve(scanRoot);
  if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(fp)) return '';
  try { return node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(fp, 'utf8'); } catch { return ''; }
}

function appendAgentsMemory(scanRoot, { agent, body }) {
  if (typeof agent !== 'string' || !agent.length) {
    return { ok: false, reason: 'agent: required string' };
  }
  if (!/^[A-Za-z0-9_.-]{1,64}$/.test(agent)) {
    return { ok: false, reason: 'agent: must match [A-Za-z0-9_.-]{1,64}' };
  }
  if (typeof body !== 'string' || !body.trim().length) {
    return { ok: false, reason: 'body: required non-empty string' };
  }
  let snippet = body.trim();
  // Strip control chars and cap.
  snippet = snippet.replace(/[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]/g, ' ');
  if (snippet.length > MAX_ENTRY_BYTES) {
    snippet = snippet.slice(0, MAX_ENTRY_BYTES) + '…';
  }
  const ts = new Date().toISOString();
  const entry = `\n## ${ts}  agent: ${agent}\n\n${snippet}\n`;
  try {
    const fp = _resolve(scanRoot);
    if (!(0,_state_dir_js__WEBPACK_IMPORTED_MODULE_2__.stateWritesEnabled)()) return;
  node_fs__WEBPACK_IMPORTED_MODULE_0__.mkdirSync(node_path__WEBPACK_IMPORTED_MODULE_1__.dirname(fp), { recursive: true });
    if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(fp)) node_fs__WEBPACK_IMPORTED_MODULE_0__.writeFileSync(fp, HEADER);
    node_fs__WEBPACK_IMPORTED_MODULE_0__.appendFileSync(fp, entry);
    _maybeRotate(scanRoot);
    const stat = node_fs__WEBPACK_IMPORTED_MODULE_0__.statSync(fp);
    return { ok: true, entryBytes: entry.length, fileSize: stat.size };
  } catch (e) {
    return { ok: false, reason: `write-failed: ${e.message}` };
  }
}

function _maybeRotate(scanRoot) {
  const fp = _resolve(scanRoot);
  let body;
  try { body = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(fp, 'utf8'); } catch { return; }
  if (body.length <= MAX_BYTES) return;
  // Split on the `## ` entry headers. Keep the most-recent N until the head
  // (everything before the cut) drops below MAX_BYTES/2; move the head to
  // the archive.
  const head = HEADER;
  const trailing = body.slice(head.length);
  const sections = trailing.split(/(?=\n## )/g).filter(s => s.length);
  // Walk from the end, accumulating until we have roughly MAX_BYTES/2 of
  // recent entries. Everything else goes to the archive.
  let kept = '', archive = '', accum = 0;
  for (let i = sections.length - 1; i >= 0; i--) {
    if (accum + sections[i].length <= MAX_BYTES / 2) {
      kept = sections[i] + kept;
      accum += sections[i].length;
    } else {
      archive = sections.slice(0, i + 1).join('') + archive;
      break;
    }
  }
  try {
    node_fs__WEBPACK_IMPORTED_MODULE_0__.writeFileSync(fp, head + kept);
    if (archive.length) {
      const arcFp = _archivePath(scanRoot);
      let existing = '';
      try { existing = node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(arcFp) ? node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(arcFp, 'utf8') : ''; } catch {}
      let next = existing + archive;
      if (next.length > ARCHIVE_MAX_BYTES) {
        // Drop oldest entries until under cap.
        const oldestSplit = next.split(/(?=\n## )/g).filter(s => s.length);
        while (oldestSplit.length && next.length > ARCHIVE_MAX_BYTES) {
          oldestSplit.shift();
          next = oldestSplit.join('');
        }
      }
      node_fs__WEBPACK_IMPORTED_MODULE_0__.writeFileSync(arcFp, next);
    }
  } catch { /* best-effort rotation */ }
}

// Public summary helper for the SessionStart hook. Returns a tail aligned
// to a section header (no leading partial entry, no leading newline).
function summarizeForSession(scanRoot, { maxBytes = 6 * 1024 } = {}) {
  const body = readAgentsMemory(scanRoot);
  if (!body) return null;
  if (body.length <= maxBytes) return body;
  const tail = body.slice(-maxBytes);
  const firstSection = tail.indexOf('\n## ');
  if (firstSection < 0) return tail;
  // Slice past the leading `\n` so the result starts with `## `.
  return tail.slice(firstSection + 1);
}

const _internals = (/* unused pure expression or super */ null && ({ MAX_BYTES, MAX_ENTRY_BYTES, MEMORY_FILE, ARCHIVE_FILE }));


/***/ },

/***/ 58752
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   analyzeTranscript: () => (/* binding */ analyzeTranscript),
/* harmony export */   formatCacheReport: () => (/* binding */ formatCacheReport),
/* harmony export */   renderCacheStatusLine: () => (/* binding */ renderCacheStatusLine)
/* harmony export */ });
/* unused harmony export _internal */
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_os__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(16674);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(75663);
// Prompt-cache economics — turn Claude Code's own transcript usage into a
// dollarized report: how much prompt caching saved, how much was wasted on
// avoidable cache misses, and what invalidated the cache.
//
// Source of truth: the Claude Code transcript at
//   ~/.claude/projects/<enc>/<session>.jsonl
// where <enc> is CLAUDE_PROJECT_DIR with `/` and `.` replaced by `-`. Each
// assistant turn carries `message.usage` with input/output/cache_read/
// cache_creation token counts (and a 5m/1h write split). We price those against
// per-model rates to compute real economics — no estimates, no network.
//
// Pure compute on parsed records; only `locateTranscript`/`parseTranscriptUsage`
// touch the filesystem. ESM (scanner tree). A trimmed CJS twin lives at
// hooks/lib/transcript.js for the CJS hooks; test/cache-economics.test.js asserts
// the two agree.




// Cents-scale money formatter (fmtUsd in risk-dollars.js targets five-figure
// breach costs and won't round sub-dollar values).
function money(n) {
  const v = Number(n) || 0;
  return Math.abs(v) >= 1 ? `$${v.toFixed(2)}` : `$${v.toFixed(4)}`;
}

// Per-1M-token rates (input / output).
const MODEL_RATES = {
  fable:   { label: 'Fable 5',    in: 10, out: 50 },
  opus:    { label: 'Opus 4.8',   in: 5,  out: 25 },
  sonnet5: { label: 'Sonnet 5',   in: 3,  out: 15 },
  sonnet:  { label: 'Sonnet 4.6', in: 3,  out: 15 },
  haiku:   { label: 'Haiku 4.5',  in: 1,  out: 5 },
};
const CACHE_READ_MULT = 0.1;   // cache read ≈ 0.1× input
const CACHE_WRITE_MULT = 1.25; // 5-minute cache write ≈ 1.25× input
const CACHE_WRITE_1H_MULT = 2.0; // 1-hour cache write ≈ 2× input
const TTL_MS = 5 * 60 * 1000;

// Map any model string to a rate family. Returns null for unpriceable models
// (e.g. "<synthetic>" sidechain/compaction turns) so they're skipped.
function rateFor(model) {
  if (typeof model !== 'string') return null;
  const s = model.toLowerCase();
  if (s.includes('fable') || s.includes('mythos')) return MODEL_RATES.fable;
  if (s.includes('haiku')) return MODEL_RATES.haiku;
  if (s.includes('sonnet')) return (s.includes('sonnet-5') || s.includes('sonnet 5')) ? MODEL_RATES.sonnet5 : MODEL_RATES.sonnet;
  if (s.includes('opus')) return MODEL_RATES.opus;
  return null;
}

// ── Transcript discovery + parse ─────────────────────────────────────────────

function encodeProjectDir(dir) {
  return String(dir).replace(/[/.]/g, '-');
}

// Locate the session transcript. Prefer an explicit (hook-provided) path; else
// derive the project's transcript dir and take the most-recently-modified jsonl.
function locateTranscript({ transcriptPath, projectDir } = {}) {
  try {
    if (transcriptPath && node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(transcriptPath)) return transcriptPath;
  } catch { /* fall through */ }
  try {
    const dir = node_path__WEBPACK_IMPORTED_MODULE_2__.join(node_os__WEBPACK_IMPORTED_MODULE_1__.homedir(), '.claude', 'projects', encodeProjectDir(projectDir || process.cwd()));
    if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(dir)) return null;
    const files = node_fs__WEBPACK_IMPORTED_MODULE_0__.readdirSync(dir)
      .filter(f => f.endsWith('.jsonl'))
      .map(f => ({ f: node_path__WEBPACK_IMPORTED_MODULE_2__.join(dir, f), m: node_fs__WEBPACK_IMPORTED_MODULE_0__.statSync(node_path__WEBPACK_IMPORTED_MODULE_2__.join(dir, f)).mtimeMs }))
      .sort((a, b) => b.m - a.m);
    return files.length ? files[0].f : null;
  } catch { return null; }
}

// Parse a transcript jsonl into per-assistant-turn usage records. Skips lines
// that aren't priceable assistant turns.
function parseTranscriptUsage(jsonlPath) {
  let raw;
  try { raw = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(jsonlPath, 'utf8'); } catch { return []; }
  const records = [];
  for (const line of raw.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    let o;
    try { o = JSON.parse(t); } catch { continue; }
    if (o.type !== 'assistant') continue;
    const msg = o.message;
    const u = msg && msg.usage;
    if (!u || !msg.model || !rateFor(msg.model)) continue;
    const cc = u.cache_creation || {};
    records.push({
      model: msg.model,
      input: u.input_tokens || 0,
      output: u.output_tokens || 0,
      cacheRead: u.cache_read_input_tokens || 0,
      cacheCreate: u.cache_creation_input_tokens || 0,
      cacheCreate5m: cc.ephemeral_5m_input_tokens || 0,
      cacheCreate1h: cc.ephemeral_1h_input_tokens || 0,
      ts: o.timestamp ? Date.parse(o.timestamp) : null,
    });
  }
  return records;
}

// ── Pure economics ───────────────────────────────────────────────────────────

function writeCostUsd(r, inRate) {
  const m5 = r.cacheCreate5m || 0, m1 = r.cacheCreate1h || 0;
  if (m5 + m1 > 0) return (m5 * CACHE_WRITE_MULT + m1 * CACHE_WRITE_1H_MULT) * inRate;
  return (r.cacheCreate || 0) * CACHE_WRITE_MULT * inRate; // breakdown absent
}

// Aggregate economics over parsed records.
function computeCacheEconomics(records) {
  let turns = 0, inTok = 0, outTok = 0, cacheRead = 0, cacheCreate = 0;
  let actualUsd = 0, uncachedUsd = 0, writePremiumUsd = 0;
  const perModel = {};

  for (const r of records) {
    const rate = rateFor(r.model);
    if (!rate) continue;
    turns++;
    const inRate = rate.in / 1e6, outRate = rate.out / 1e6;

    const readCost = r.cacheRead * inRate * CACHE_READ_MULT;
    const writeCost = writeCostUsd(r, inRate);
    const inCost = r.input * inRate;
    const outCost = r.output * outRate;
    const turnActual = readCost + writeCost + inCost + outCost;
    // What this turn would have cost with NO caching: every input-side token full price.
    const turnUncached = (r.cacheRead + r.cacheCreate + r.input) * inRate + outCost;

    actualUsd += turnActual;
    uncachedUsd += turnUncached;
    writePremiumUsd += writeCost - (r.cacheCreate * inRate); // the >1× premium paid to cache

    inTok += r.input; outTok += r.output; cacheRead += r.cacheRead; cacheCreate += r.cacheCreate;

    const key = rate.label;
    const pm = perModel[key] || (perModel[key] = { turns: 0, actualUsd: 0, cacheRead: 0, inputSide: 0 });
    pm.turns++; pm.actualUsd += turnActual; pm.cacheRead += r.cacheRead;
    pm.inputSide += r.cacheRead + r.cacheCreate + r.input;
  }

  const inputSide = cacheRead + cacheCreate + inTok;
  return {
    turns,
    tokens: { input: inTok, output: outTok, cacheRead, cacheCreate },
    actualUsd,
    uncachedUsd,
    savedUsd: uncachedUsd - actualUsd,         // net $ caching saved (can dip negative early)
    writePremiumUsd,                            // $ invested establishing caches
    cacheHitRatio: inputSide ? cacheRead / inputSide : 0,
    costPerTurnUsd: turns ? actualUsd / turns : 0,
    perModel,
  };
}

// Attribute cache drops: a turn that re-ingests a large prefix cold after a warm
// prior turn. Cause = model-switch | cache-expired | prefix-change.
function detectInvalidators(records) {
  const leaks = [];
  const MIN_WARM = 2000;
  for (let i = 1; i < records.length; i++) {
    const prev = records[i - 1], cur = records[i];
    const prevWarm = prev.cacheRead + prev.input + prev.cacheCreate;
    if (prevWarm < MIN_WARM) continue;
    const curFresh = cur.input + cur.cacheCreate;
    const coldish = cur.cacheRead < prevWarm * 0.25 && curFresh > prevWarm * 0.5;
    if (!coldish) continue;

    let cause;
    if (cur.model !== prev.model) cause = 'model-switch';
    else if (cur.ts && prev.ts && (cur.ts - prev.ts) > TTL_MS) cause = 'cache-expired';
    else cause = 'prefix-change';

    const rate = rateFor(cur.model);
    const inRate = rate ? rate.in / 1e6 : 0;
    // Extra paid vs. having kept the prefix as a cheap cache read.
    const wastedUsd = prevWarm * inRate * (1 - CACHE_READ_MULT);
    leaks.push({ turn: i, cause, wastedUsd, model: cur.model });
  }
  return leaks;
}

// Convenience: locate → parse → compute → detect. Returns { ok:false } when no
// transcript is available.
function analyzeTranscript(opts = {}) {
  const transcript = locateTranscript(opts);
  if (!transcript) return { ok: false, reason: 'no-transcript' };
  const records = parseTranscriptUsage(transcript);
  if (!records.length) return { ok: false, reason: 'no-priceable-turns', transcript };
  return {
    ok: true,
    transcript,
    metrics: computeCacheEconomics(records),
    leaks: detectInvalidators(records),
  };
}

// ── Report formatting ────────────────────────────────────────────────────────

const CAUSE_LABEL = {
  'model-switch': 'model switch (cache is model-scoped)',
  'cache-expired': 'cache expired (gap > 5-min TTL)',
  'prefix-change': 'prefix changed (system prompt / tools / context edit)',
};

// F6 — one-line HUD for a Claude Code statusLine command (mirrors
// watch-mode.js renderStatusLine). Takes the metrics from computeCacheEconomics.
function renderCacheStatusLine(metrics) {
  if (!metrics || !metrics.turns) return 'agentic-security: no session cost yet';
  const hit = Math.round(metrics.cacheHitRatio * 100);
  return `agentic-security: ${money(metrics.actualUsd)} · ${hit}% cached · ${money(metrics.costPerTurnUsd)}/turn`;
}

function formatCacheReport(result) {
  if (!result.ok) {
    return result.reason === 'no-transcript'
      ? 'agentic-security: no Claude Code transcript found for this project yet.'
      : 'agentic-security: transcript has no priceable model turns yet.';
  }
  const m = result.metrics;
  const lines = [];
  lines.push('');
  lines.push('  Prompt-cache economics — this session');
  lines.push(`  ${result.turns ?? m.turns} model turns\n`);
  lines.push(`  cache hit ratio     ${(m.cacheHitRatio * 100).toFixed(1)}%  (input-side tokens served from cache)`);
  lines.push(`  spent               ${money(m.actualUsd)}   (~${money(m.costPerTurnUsd)}/turn)`);
  lines.push(`  ▶ saved by caching  ${money(m.savedUsd)}   vs. ${money(m.uncachedUsd)} with no cache`);
  lines.push(`  invested in caches  ${money(m.writePremiumUsd)}   (write premium over base input)`);
  lines.push('');
  lines.push('  tokens: '
    + `${m.tokens.cacheRead.toLocaleString()} cached-read · `
    + `${m.tokens.cacheCreate.toLocaleString()} cache-write · `
    + `${m.tokens.input.toLocaleString()} fresh-in · `
    + `${m.tokens.output.toLocaleString()} out`);

  const models = Object.keys(m.perModel);
  if (models.length > 1) {
    lines.push('\n  by model:');
    for (const k of models.sort()) {
      const pm = m.perModel[k];
      const hr = pm.inputSide ? (pm.cacheRead / pm.inputSide * 100).toFixed(0) : '0';
      lines.push(`    ${k.padEnd(12)} ${pm.turns} turns · ${money(pm.actualUsd)} · ${hr}% cached`);
    }
  }

  if (result.leaks && result.leaks.length) {
    const wasted = result.leaks.reduce((s, l) => s + l.wastedUsd, 0);
    lines.push(`\n  ⚠ cache leaks (${result.leaks.length}, ~${money(wasted)} wasted re-ingesting context):`);
    const byCause = {};
    for (const l of result.leaks) {
      (byCause[l.cause] || (byCause[l.cause] = { n: 0, usd: 0 })).n++;
      byCause[l.cause].usd += l.wastedUsd;
    }
    for (const c of Object.keys(byCause).sort()) {
      lines.push(`    · ${byCause[c].n}× ${CAUSE_LABEL[c] || c} — ~${money(byCause[c].usd)}`);
    }
    lines.push('    Keep one model + a stable system prompt within a working window to avoid these.');
  } else {
    lines.push('\n  ✓ no cache leaks detected — your context stayed warm.');
  }
  lines.push('');
  return lines.join('\n');
}

// Test surface (underscore export is exempt from the dead-module gate).
const _internal = (/* unused pure expression or super */ null && ({
  MODEL_RATES, CACHE_READ_MULT, CACHE_WRITE_MULT, CACHE_WRITE_1H_MULT,
  rateFor, locateTranscript, parseTranscriptUsage, computeCacheEconomics, detectInvalidators,
}));


/***/ },

/***/ 71364
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   x: () => (/* binding */ lookupCve)
/* harmony export */ });
/* unused harmony export _internals */
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_os__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(16674);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(75663);
/* harmony import */ var node_crypto__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(72561);
// CVE lookup — read-only against the per-install OSV / KEV / EPSS caches.
//
// LangChain harness-anatomy post:
//   "Knowledge cutoffs mean that models can't directly access new data like
//    updated library versions without the user providing them directly."
//
// The validator and any subagent reasoning about an SCA finding can call
// `lookup_cve(cve_id)` to get the most recently-cached OSV advisory, the
// CISA KEV entry if listed, and the EPSS exploit-prediction percentile, all
// with `staleness` metadata so the caller can decide whether to trust the
// cached value.
//
// This module deliberately NEVER triggers a network fetch — the scan
// pipeline is the only thing that populates the cache. If a CVE isn't
// cached, we return `present: false` for that source rather than blocking
// on a fetch and risking a multi-second MCP timeout.






const CACHE_DIR = node_path__WEBPACK_IMPORTED_MODULE_2__.join(node_os__WEBPACK_IMPORTED_MODULE_1__.homedir(), '.claude', 'agentic-security', 'osv-cache');

function _keyToPath(key) {
  const safe = node_crypto__WEBPACK_IMPORTED_MODULE_3__.createHash('sha256').update(key).digest('hex');
  return node_path__WEBPACK_IMPORTED_MODULE_2__.join(CACHE_DIR, safe + '.json');
}

function _readCache(key) {
  const fp = _keyToPath(key);
  if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(fp)) return { present: false };
  let body;
  try { body = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(fp, 'utf8'); }
  catch { return { present: false, error: 'unreadable' }; }
  let parsed;
  try { parsed = JSON.parse(body); }
  catch { return { present: false, error: 'unparseable' }; }
  let mtime = null;
  try { mtime = node_fs__WEBPACK_IMPORTED_MODULE_0__.statSync(fp).mtimeMs; } catch {}
  return { present: true, data: parsed, cachedAt: mtime, ageMs: mtime ? Date.now() - mtime : null };
}

function _stalenessTier(ageMs) {
  if (ageMs === null || ageMs === undefined) return 'unknown';
  if (ageMs < 24 * 3600 * 1000) return 'fresh';        // <1d
  if (ageMs < 7 * 24 * 3600 * 1000) return 'recent';   // <1w
  if (ageMs < 30 * 24 * 3600 * 1000) return 'stale';   // <1mo
  return 'very-stale';
}

const CVE_RE = /^CVE-\d{4}-\d{1,7}$/i;

function lookupCve(rawId) {
  if (typeof rawId !== 'string' || !CVE_RE.test(rawId)) {
    return { ok: false, reason: 'invalid-cve-id', expected: 'CVE-YYYY-NNNN' };
  }
  const cve = rawId.toUpperCase();

  // KEV catalog — single cached blob keyed at 'kev:catalog'.
  const kevCacheRaw = _readCache('kev:catalog');
  let kev = { present: false };
  if (kevCacheRaw.present) {
    // The blob shape from engine.js: { ts, byCve: { 'CVE-XXX': { ... } } }
    // sessionStorage shim stores the value as the JSON-stringified inner
    // object directly (no extra wrapper).
    const blob = kevCacheRaw.data;
    const byCve = blob?.byCve || null;
    if (byCve && byCve[cve]) {
      kev = {
        present: true,
        ...byCve[cve],
        cachedAt: kevCacheRaw.cachedAt,
        ageMs: kevCacheRaw.ageMs,
        staleness: _stalenessTier(kevCacheRaw.ageMs),
      };
    } else if (byCve) {
      // Catalog is cached but doesn't list this CVE — meaningful negative.
      kev = {
        present: false, listedInCatalog: false,
        cachedAt: kevCacheRaw.cachedAt, ageMs: kevCacheRaw.ageMs,
        staleness: _stalenessTier(kevCacheRaw.ageMs),
      };
    }
  }

  // EPSS — per-CVE cache at 'epss:CVE-XXX'.
  const epssRaw = _readCache('epss:' + cve);
  let epss = { present: false };
  if (epssRaw.present) {
    epss = {
      present: epssRaw.data !== false,   // engine stores `false` for "looked up, no record"
      score: epssRaw.data?.score ?? null,
      percentile: epssRaw.data?.percentile ?? null,
      cachedAt: epssRaw.cachedAt,
      ageMs: epssRaw.ageMs,
      staleness: _stalenessTier(epssRaw.ageMs),
    };
  }

  // OSV — entries are keyed by vuln id (GHSA-... or CVE-...). The engine
  // caches them at 'vuln:<id>'. We do a direct CVE lookup AND a soft probe
  // for any known alias the caller provided implicitly through the KEV
  // hit's vendor/product (no — we keep this simple: direct lookup only).
  const osvRaw = _readCache('vuln:' + cve);
  let osv = { present: false };
  if (osvRaw.present) {
    osv = {
      present: true,
      data: osvRaw.data,
      cachedAt: osvRaw.cachedAt, ageMs: osvRaw.ageMs,
      staleness: _stalenessTier(osvRaw.ageMs),
    };
  }

  return {
    ok: true,
    cve,
    kev,
    epss,
    osv,
    sourcesFound: [kev.present, epss.present, osv.present].filter(Boolean).length,
    note: (kev.present || epss.present || osv.present)
      ? 'cached values only; staleness tier per source. The MCP tool does NOT trigger a network fetch.'
      : 'no cached data for this CVE on the current install. Run a scan against a project that depends on the affected package, or set $AGENTIC_SECURITY_OFFLINE=0 and run a scan to populate the cache.',
  };
}

const _internals = (/* unused pure expression or super */ null && ({ CACHE_DIR, CVE_RE, _stalenessTier }));


/***/ },

/***/ 48726
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {


// EXPORTS
__webpack_require__.d(__webpack_exports__, {
  d5: () => (/* binding */ planDeterministicFix)
});

// UNUSED EXPORTS: classifyHashPurpose, synthesizeDeterministicPatch

// EXTERNAL MODULE: ./src/fix/patch-scope.js + 1 modules
var patch_scope = __webpack_require__(11106);
;// ./src/posture/deterministic-fix-encode.js
// Deterministic repairs for incomplete encoding and prefix checks. Each rule here answers one finding shape whose repair is decided by
// the code on the reported line, changes that one operation, and produces the form the detector that raised the finding reads as fixed.
// A shape that is close but not decidable returns needs-review with the missing fact named; nothing here guesses.
//
//   regex-escape-complete           `v.replace(/\./g, '\\.')` used as pattern source: every metacharacter is escaped instead of the dot only.
//   literal-escape-backslash-first  `v.replace("'", "\\'")`: backslashes are escaped before the quote, so a trailing backslash in the value
//                                   cannot consume the quote's escape.
//   generated-code-encoder          `"${v}"` as an argument in a generated statement: the value is written by JSON.stringify, which emits
//                                   the quotes and escapes quotes, backslashes and control characters.
//   path-prefix-separator           `p.startsWith(root)` deciding containment: equality with the root, or the root followed by a separator.
//   yaml-safe-load                  `YAML.load(x)` (Ruby) and `yaml.load(x)` with no loader (Python): the loader that builds plain data only.
//
// Rules are selected by what the finding says it is (parser, family, subfamily, CWE) and then checked against the line: a finding whose
// line does not hold the shape is not-applicable, never patched somewhere else in the file.

const JS_EXT = /\.(?:[cm]?[jt]sx?)$/i;
const PY_EXT = /\.py$/i;
const RB_EXT = /\.rb$/i;
const OBLIGATIONS = ['rescan-original-absent', 'project-tests'];

const lineAt = (content, line) => content.split('\n')[line - 1];
function withLine(content, line, text) {
  const lines = content.split('\n');
  lines[line - 1] = text;
  return lines.join('\n');
}
/** Every match of a global pattern on one line, as { index, text, groups }. */
function matchesOn(text, re) {
  const out = [];
  for (const m of text.matchAll(new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'))) out.push(m);
  return out;
}
const proposed = (ruleId, purpose, file, patched, line, extra = {}) => ({
  disposition: 'proposed', ruleId, purpose, patch: { [file]: patched }, scope: { line, otherOccurrencesLeftAlone: 0 }, requiredObligations: OBLIGATIONS, ...extra,
});
const review = (ruleId, ...missingFacts) => ({ disposition: 'needs-review', ruleId, missingFacts });
const notApplicable = (ruleId, reason) => ({ disposition: 'not-applicable', ruleId, reason });

// ---- regex-escape-complete -------------------------------------------------------------------------------------------------------
const DOT_ONLY = /\.replace(?:All)?\s*\(\s*(?:\/(?:\\\.|\[\.\])\/g?|(['"])\.\1)\s*,\s*(['"])\\\\\.\2\s*\)/;
// The class lists `$` before `(`, never before `{`: the escape is often written inside a template literal, where `${` opens a substitution.
const FULL_ESCAPE = ".replace(/[.*+?^$(){}|[\\]\\\\]/g, '\\\\$&')";

function regexEscape(finding, content) {
  const id = 'regex-escape-complete';
  if (!JS_EXT.test(finding.file)) return notApplicable(id, 'no regex-escape transformation for this file type');
  if (!Number.isInteger(finding.line)) return review(id, 'the line of the dot-only escape');
  const text = lineAt(content, finding.line);
  if (typeof text !== 'string') return notApplicable(id, 'the reported line is not in the file');
  const hits = matchesOn(text, DOT_ONLY);
  if (!hits.length) return notApplicable(id, 'no dot-only escape on the reported line');
  if (hits.length > 1) return review(id, `which of the ${hits.length} dot-only escapes on the line the finding names`);
  const m = hits[0];
  const patched = text.slice(0, m.index) + FULL_ESCAPE + text.slice(m.index + m[0].length);
  return proposed(id, 'regex-literal-encoding', finding.file, withLine(content, finding.line, patched), finding.line,
    { notes: ['every regular-expression metacharacter in the value is escaped; a value with no metacharacter other than `.` produces the same pattern as before'] });
}

// ---- literal-escape-backslash-first ----------------------------------------------------------------------------------------------
const QUOTE_ARG = String.raw`(?:'"'|"\\""|"'"|'\\''|\/\\?"\/g?|\/\\?'\/g?|` + '`"`|`\'`)';
const ESCAPED_ARG = String.raw`(?:'\\\\"'|"\\\\\\""|"\\\\'"|'\\\\\\''|` + '`\\\\\\\\"`|`\\\\\\\\\'`)';
const QUOTE_ESCAPE = new RegExp(String.raw`\.(?:replace|replaceAll)\s*\(\s*` + QUOTE_ARG + String.raw`\s*,\s*` + ESCAPED_ARG + String.raw`\s*[,)]`);

function backslashFirst(finding, content) {
  const id = 'literal-escape-backslash-first';
  const js = JS_EXT.test(finding.file), py = PY_EXT.test(finding.file);
  if (!js && !py) return review(id, 'no backslash-first transformation for this file type; escape backslashes before quotes, or use the language encoder');
  if (!Number.isInteger(finding.line)) return review(id, 'the line of the quote escape');
  const text = lineAt(content, finding.line);
  if (typeof text !== 'string') return notApplicable(id, 'the reported line is not in the file');
  const hits = matchesOn(text, QUOTE_ESCAPE);
  if (!hits.length) return notApplicable(id, 'no backslash-prefixed quote escape on the reported line');
  if (hits.length > 1) return review(id, `which of the ${hits.length} quote escapes on the line the finding names`);
  const at = hits[0].index;
  const first = js ? ".replace(/\\\\/g, '\\\\\\\\')" : '.replace("\\\\", "\\\\\\\\")';
  const patched = text.slice(0, at) + first + text.slice(at);
  return proposed(id, 'string-literal-encoding', finding.file, withLine(content, finding.line, patched), finding.line,
    { notes: ['backslashes in the value are doubled before the quote is escaped; a value with no backslash is written exactly as before'] });
}

// ---- generated-code-encoder ------------------------------------------------------------------------------------------------------
const TEMPLATE = /`([^`\n]{0,400})`/;
const QUOTED_ARG = /([(,]\s*)"\$\{([^{}]{1,120})\}"(?=\s*[,)])/;

function generatedCodeEncoder(finding, content) {
  const id = 'generated-code-encoder';
  if (!JS_EXT.test(finding.file)) return notApplicable(id, 'no encoder transformation for this file type');
  if (!Number.isInteger(finding.line)) return review(id, 'the line of the generated statement');
  const text = lineAt(content, finding.line);
  if (typeof text !== 'string') return notApplicable(id, 'the reported line is not in the file');
  const edits = [];
  for (const t of matchesOn(text, TEMPLATE)) {
    if (!/;\s*$/.test(t[1])) continue;
    for (const q of matchesOn(t[1], QUOTED_ARG)) {
      if (/\b(?:JSON\.stringify|escape\w*|quote\w*|encode\w*|sanitize\w*)\s*\(/i.test(q[2]) || /^\s*['"`]/.test(q[2])) continue;
      edits.push({ at: t.index + 1 + q.index + q[1].length, len: q[0].length - q[1].length, expr: q[2].trim() });
    }
  }
  if (!edits.length) return notApplicable(id, 'no quoted interpolation in a generated statement on the reported line');
  let patched = text;
  for (const e of edits.sort((a, b) => b.at - a.at)) patched = patched.slice(0, e.at) + '${JSON.stringify(String(' + e.expr + '))}' + patched.slice(e.at + e.len);
  return proposed(id, 'string-literal-encoding', finding.file, withLine(content, finding.line, patched), finding.line, {
    notes: ['the value is written as a double-quoted literal by JSON.stringify; String() keeps the output of a non-string value quoted as it was'],
    compatibility: 'the escapes JSON.stringify emits (\\", \\\\, \\n, \\uXXXX) are read by JavaScript, JSON, Solidity and the C family; a target language with other escape rules needs its own encoder',
  });
}

// ---- path-prefix-separator -------------------------------------------------------------------------------------------------------
// One character class for the receiver (a dotted name), checked for shape afterwards: a repeated group here would be a backtracking risk.
const JS_PREFIX = /(?<![\w$.)\]])([A-Za-z_$][\w$.]{0,200})\.startsWith\(\s*([\w$.]{1,120})\s*\)/;
const PY_PREFIX = /(?<![\w.)\]])([A-Za-z_][\w.]{0,200})\.startswith\(\s*([A-Za-z_][\w.]{0,119})\s*\)/;
const NAME = /^[A-Za-z_$][\w$]*$/;
const DOTTED_NAME = { test: (s) => s.split('.').every((part) => NAME.test(part)) };
const NAMED_PATH_IMPORT = /(\bimport\s*\{)([^}\n]*)(\}\s*from\s*['"](?:node:)?path['"])|((?:const|let|var)\s*\{)([^}\n]*)(\}\s*=\s*require\s*\(\s*['"](?:node:)?path['"]\s*\))/;
const PATH_NAMESPACE = /\bimport\s+(?:\*\s+as\s+)?path\s+from\s*['"](?:node:)?path['"]|\b(?:const|let|var)\s+path\s*=\s*require\s*\(\s*['"](?:node:)?path['"]\s*\)/;

/** The separator expression this file can use, adding `sep` to a named import of the path module when that is the only way. */
function jsSeparator(content) {
  if (PATH_NAMESPACE.test(content)) return { sep: 'path.sep', content };
  const m = NAMED_PATH_IMPORT.exec(content);
  if (!m) return null;
  const open = m[1] || m[4], names = m[2] || m[5], close = m[3] || m[6];
  if (/(?:^|[\s,])sep\s*(?:,|$)/.test(names.trim())) return { sep: 'sep', content };
  if (/(?<![.\w$])sep\b/.test(content.replace(m[0], ''))) return null; // another binding already uses the name (a `.sep` member is not one)
  const added = names.replace(/\s*$/, '').replace(/,\s*$/, '') + ', sep' + (/\s$/.test(names) ? ' ' : '');
  return { sep: 'sep', content: content.slice(0, m.index) + open + added + close + content.slice(m.index + m[0].length), importLine: content.slice(0, m.index).split('\n').length };
}

function pathPrefix(finding, content) {
  const id = 'path-prefix-separator';
  const js = JS_EXT.test(finding.file), py = PY_EXT.test(finding.file);
  if (!js && !py) return review(id, 'no prefix-check transformation for this file type; compare against the root with a trailing separator');
  if (!Number.isInteger(finding.line)) return review(id, 'the line of the prefix check');
  const text = lineAt(content, finding.line);
  if (typeof text !== 'string') return notApplicable(id, 'the reported line is not in the file');
  const hits = matchesOn(text, js ? JS_PREFIX : PY_PREFIX);
  if (!hits.length) return notApplicable(id, 'no prefix check between two named paths on the reported line');
  if (hits.length > 1) return review(id, `which of the ${hits.length} prefix checks on the line decides containment`);
  const m = hits[0];
  const a = m[1], b = m[2];
  if (!DOTTED_NAME.test(a) || !DOTTED_NAME.test(b)) return notApplicable(id, 'the prefix check is not between two named paths');
  let base = content, sep;
  if (js) {
    const s = jsSeparator(content);
    if (!s) return review(id, 'how this file names the path separator (it has no `path` binding and no named import from the path module to extend)');
    if (s.importLine === finding.line) return review(id, 'the prefix check and the path import share a line');
    base = s.content; sep = s.sep;
  } else {
    if (!/^\s*import\s+os\b/m.test(content)) return review(id, 'how this file names the path separator (`os` is not imported as a module)');
    sep = 'os.sep';
  }
  const replacement = js
    ? `(${a} === ${b} || ${a}.startsWith(${b}.endsWith(${sep}) ? ${b} : ${b} + ${sep}))`
    : `(${a} == ${b} or ${a}.startswith(${b} if ${b}.endswith(${sep}) else ${b} + ${sep}))`;
  const patched = text.slice(0, m.index) + replacement + text.slice(m.index + m[0].length);
  return proposed(id, 'path-containment', finding.file, withLine(base, finding.line, patched), finding.line,
    { notes: ['the root itself and everything under it are accepted as before; a sibling whose name only extends the root is no longer accepted'] });
}

// ---- yaml-safe-load --------------------------------------------------------------------------------------------------------------
function yamlSafeLoad(finding, content) {
  const id = 'yaml-safe-load';
  const rb = RB_EXT.test(finding.file), py = PY_EXT.test(finding.file);
  if (!rb && !py) return notApplicable(id, 'no YAML loader transformation for this file type');
  if (!Number.isInteger(finding.line)) return review(id, 'the line of the YAML load');
  const text = lineAt(content, finding.line);
  if (typeof text !== 'string') return notApplicable(id, 'the reported line is not in the file');
  const hits = matchesOn(text, rb ? /\b(?:YAML|Psych)\s*\.\s*load\s*\(/ : /\byaml\s*\.\s*load\s*\(/);
  if (!hits.length) return notApplicable(id, 'no YAML load call on the reported line');
  if (hits.length > 1) return review(id, `which of the ${hits.length} YAML loads on the line the finding names`);
  const m = hits[0];
  // the call's arguments, to the matching parenthesis on the same line
  let depth = 1, i = m.index + m[0].length; const start = i;
  for (; i < text.length && depth > 0; i++) { if (text[i] === '(') depth++; else if (text[i] === ')') depth--; }
  if (depth !== 0) return review(id, 'the arguments of the load call (it continues on another line)');
  const args = text.slice(start, i - 1);
  if (/\b(?:Loader|permitted_classes|aliases|symbolize_names|filename|fallback)\b\s*[=:]|,/.test(args)) return review(id, 'whether the options passed to the load call are needed (a loader or permitted classes were chosen on purpose)');
  const patched = text.slice(0, m.index) + m[0].replace(/load(\s*\()$/, 'safe_load$1') + text.slice(m.index + m[0].length);
  return proposed(id, 'data-only-deserialization', finding.file, withLine(content, finding.line, patched), finding.line, {
    notes: ['the document is loaded as plain data: maps, sequences, strings, numbers, booleans and nulls'],
    compatibility: 'a document that relies on custom object tags' + (rb ? ', symbols, dates or aliases' : '') + ' no longer loads; name the permitted classes if the document format needs them',
  });
}

/**
 * The plan for an incomplete-encoding or prefix-check finding, or null when the finding is none of the shapes this module owns.
 * @returns {null | {disposition:'proposed'|'needs-review'|'not-applicable', ruleId:string}}
 */
function planEncodeFix(finding, content) {
  const parser = String(finding.parser || ''), fam = String(finding.family || ''), sub = String(finding.subfamily || ''), cwe = String(finding.cwe || '');
  if (parser === 'JS-REGEX' || (/CWE-185\b/.test(cwe) && /regex/i.test(fam))) return regexEscape(finding, content);
  if (sub === 'quote-without-backslash') return backslashFirst(finding, content);
  if (sub === 'generated-code-quoted-interpolation') return generatedCodeEncoder(finding, content);
  // The subfamily is not carried on every output path; the detector's two shapes are told apart by what the reported line holds.
  if (parser === 'LITERAL-ESCAPING') {
    const first = backslashFirst(finding, content);
    return first.disposition === 'not-applicable' ? generatedCodeEncoder(finding, content) : first;
  }
  if (fam === 'weak-path-guard') return pathPrefix(finding, content);
  if (/CWE-502\b/.test(cwe) && /deserial/i.test(fam) && (RB_EXT.test(finding.file) || PY_EXT.test(finding.file))) {
    const r = yamlSafeLoad(finding, content);
    return r.disposition === 'not-applicable' ? null : r;
  }
  return null;
}

;// ./src/posture/deterministic-fix-api.js
// Deterministic repairs for runtime API misuses whose correct form is one edit on the reported line (the round-24 rules of
// `sast/node-api-pitfalls.js` and `sast/shell-operator-denylist.js`). Each produces the form the detector that raised the finding
// reads as fixed, changes only the reported operation, and refuses with the missing fact named when the line does not hold the shape.
//
//   nul-truncation-dotall     `/\0.*/` gains the `s` flag (JS/TS); `re.sub(r'\x00.*', '', s)` gains `flags=re.DOTALL` (Python).
//   stream-close-event        a cleanup handler on 'finished'/'closed'/'ended' listens for 'close', which every stream emits once, on
//                             success, error and abort alike.
//   blocklist-check-family    `list.check(ip)` passes the family, when the file's import of the net module is one this can extend.
//   shell-denylist-linebreak  a searched list of shell operators gains the line break and the carriage return. This narrows what the
//                             filter accepts and nothing else; the finding's own advice (run an argument vector, no shell) is the
//                             complete repair and is a person's change.

const deterministic_fix_api_JS_EXT = /\.(?:[cm]?[jt]sx?)$/i;
const deterministic_fix_api_PY_EXT = /\.py$/i;
const deterministic_fix_api_OBLIGATIONS = ['rescan-original-absent', 'project-tests'];

function deterministic_fix_api_withLine(content, line, text) {
  const lines = content.split('\n');
  lines[line - 1] = text;
  return lines.join('\n');
}
const deterministic_fix_api_proposed = (ruleId, purpose, file, patched, line, extra = {}) => ({
  disposition: 'proposed', ruleId, purpose, patch: { [file]: patched }, scope: { line, otherOccurrencesLeftAlone: 0 }, requiredObligations: deterministic_fix_api_OBLIGATIONS, ...extra,
});
const deterministic_fix_api_review = (ruleId, ...missingFacts) => ({ disposition: 'needs-review', ruleId, missingFacts });
const deterministic_fix_api_notApplicable = (ruleId, reason) => ({ disposition: 'not-applicable', ruleId, reason });
const idIs = (finding, prefix) => String(finding.id || '').startsWith(prefix + ':');

function nulTruncation(finding, content) {
  const rule = 'nul-truncation-dotall';
  const text = content.split('\n')[finding.line - 1];
  if (typeof text !== 'string') return deterministic_fix_api_notApplicable(rule, 'the reported line does not exist');
  if (deterministic_fix_api_JS_EXT.test(finding.file)) {
    const re = /(\.replace\(\s*\/(?:\\0|\\x00|\\u0000)\.\*\$?\/)([a-z]*)(\s*,\s*(['"`])\4\s*\))/g;
    const hits = [...text.matchAll(re)].filter((m) => !m[2].includes('s'));
    if (!hits.length) return deterministic_fix_api_notApplicable(rule, 'no NUL truncation without the dot-all flag on the reported line');
    if (hits.length > 1) return deterministic_fix_api_review(rule, 'which of the truncations on the line the finding names');
    const m = hits[0];
    return deterministic_fix_api_proposed(rule, 'input-canonicalization', finding.file, deterministic_fix_api_withLine(content, finding.line, text.slice(0, m.index) + m[1] + m[2] + 's' + m[3] + text.slice(m.index + m[0].length)), finding.line);
  }
  if (deterministic_fix_api_PY_EXT.test(finding.file)) {
    const m = /(\bre\.sub\(\s*[rb]{0,2}(['"])(?:\\0|\\x00|\\u0000|\\000)\.\*\$?\2\s*,\s*[rb]{0,2}(['"])\3\s*,\s*)/.exec(text);
    if (!m) return deterministic_fix_api_notApplicable(rule, 'no NUL truncation on the reported line');
    // The call must close on this line for the flag to be placed.
    let depth = 1; let i = m.index + m[0].length;
    for (; i < text.length && depth > 0; i++) { if (text[i] === '(') depth++; else if (text[i] === ')') depth--; }
    if (depth !== 0) return deterministic_fix_api_review(rule, 'where the re.sub call ends (it continues on another line)');
    const inner = text.slice(m.index + m[0].length, i - 1);
    if (/\bflags\s*=|\bre\.(?:DOTALL|S)\b/.test(inner)) return deterministic_fix_api_notApplicable(rule, 'the call already passes flags');
    let d = 0; let topComma = false;
    for (const ch of inner) { if (ch === '(' || ch === '[' || ch === '{') d++; else if (ch === ')' || ch === ']' || ch === '}') d--; else if (ch === ',' && d === 0) topComma = true; }
    if (topComma) return deterministic_fix_api_review(rule, 'whether the extra positional argument is a count or flags');
    return deterministic_fix_api_proposed(rule, 'input-canonicalization', finding.file, deterministic_fix_api_withLine(content, finding.line, text.slice(0, i - 1) + ', flags=re.DOTALL' + text.slice(i - 1)), finding.line);
  }
  return deterministic_fix_api_notApplicable(rule, 'no transformation for this file type');
}

function deadStreamEvent(finding, content) {
  const rule = 'stream-close-event';
  if (!deterministic_fix_api_JS_EXT.test(finding.file)) return deterministic_fix_api_notApplicable(rule, 'no transformation for this file type');
  const text = content.split('\n')[finding.line - 1];
  if (typeof text !== 'string') return deterministic_fix_api_notApplicable(rule, 'the reported line does not exist');
  const hits = [...text.matchAll(/(\.\s*(?:on|once|addListener)\(\s*)(['"])(finished|closed|ended)\2/g)];
  if (!hits.length) return deterministic_fix_api_notApplicable(rule, 'no handler for a never-emitted stream event on the reported line');
  if (hits.length > 1) return deterministic_fix_api_review(rule, 'which handler on the line the finding names');
  const m = hits[0];
  return deterministic_fix_api_proposed(rule, 'resource-release', finding.file, deterministic_fix_api_withLine(content, finding.line, text.slice(0, m.index) + m[1] + m[2] + 'close' + m[2] + text.slice(m.index + m[0].length)), finding.line);
}

function blockListFamily(finding, content) {
  const rule = 'blocklist-check-family';
  if (!deterministic_fix_api_JS_EXT.test(finding.file)) return deterministic_fix_api_notApplicable(rule, 'no transformation for this file type');
  const text = content.split('\n')[finding.line - 1];
  if (typeof text !== 'string') return deterministic_fix_api_notApplicable(rule, 'the reported line does not exist');
  const hits = [...text.matchAll(/(\.\s*check\(\s*)([A-Za-z_$][\w$.]*)(\s*\))/g)];
  if (!hits.length) return deterministic_fix_api_notApplicable(rule, 'no one-argument check call with a plain name on the reported line');
  if (hits.length > 1) return deterministic_fix_api_review(rule, 'which check call on the line the finding names');
  // How the file reaches the net module decides how isIP is spelled.
  const named = /^([ \t]*import\s*\{)([^}]*)(\}\s*from\s*['"](?:node:)?net['"])/m.exec(content);
  const namespace = /\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*['"](?:node:)?net['"]|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"](?:node:)?net['"]\s*\)/.exec(content);
  let isIp; let out = content;
  if (named) {
    isIp = 'isIP';
    if (!/\bisIP\b/.test(named[2])) out = out.replace(named[0], `${named[1]}${named[2].replace(/\s*$/, '')}, isIP ${named[3]}`);
  } else if (namespace) isIp = `${namespace[1] || namespace[2]}.isIP`;
  else return deterministic_fix_api_review(rule, 'how this file imports the net module (isIP is needed to name the family)');
  const m = hits[0];
  const lineNow = out.split('\n').findIndex((l) => l === text) + 1;
  if (lineNow < 1) return deterministic_fix_api_review(rule, 'the reported line after the import was extended');
  const fixed = text.slice(0, m.index) + m[1] + m[2] + `, ${isIp}(${m[2]}) === 6 ? 'ipv6' : 'ipv4'` + m[3] + text.slice(m.index + m[0].length);
  return deterministic_fix_api_proposed(rule, 'address-family', finding.file, deterministic_fix_api_withLine(out, lineNow, fixed), finding.line, { notes: ['IPv6 ranges still have to be added to the list with their family; this makes the check consult them.'] });
}

function shellDenylist(finding, content) {
  const rule = 'shell-denylist-linebreak';
  const text = content.split('\n')[finding.line - 1];
  if (typeof text !== 'string') return deterministic_fix_api_notApplicable(rule, 'the reported line does not exist');
  if (!deterministic_fix_api_JS_EXT.test(finding.file) && !deterministic_fix_api_PY_EXT.test(finding.file)) return deterministic_fix_api_notApplicable(rule, 'no transformation for this file type');
  // The literal must open and close on the reported line.
  const m = /(=\s*(?:frozenset|set|tuple|list|new\s+Set)?\(?\s*[([{])((?:\s*(['"])(?:\\.|(?!\3)[^\\\n])*\3\s*,?)+)(\s*[)\]}])/.exec(text);
  if (!m) return deterministic_fix_api_review(rule, 'the whole list on the reported line (it spans several lines or holds something other than string literals)');
  if (/\\n/.test(m[2])) return deterministic_fix_api_notApplicable(rule, 'the list already holds a line break');
  const quote = m[3];
  const body = m[2].replace(/\s*,?\s*$/, '');
  const fixed = text.slice(0, m.index) + m[1] + body + `, ${quote}\\n${quote}, ${quote}\\r${quote}` + m[4] + text.slice(m.index + m[0].length);
  return deterministic_fix_api_proposed(rule, 'command-separator-denylist', finding.file, deterministic_fix_api_withLine(content, finding.line, fixed), finding.line, { notes: ['A complete repair runs the parsed argument vector without a shell; this closes the line-break bypass of the existing filter.'] });
}

/** The plan for a finding of one of the API-misuse rules, or null when the finding is none of them. */
function planApiPitfallFix(finding, content) {
  if (!finding || typeof content !== 'string' || !Number.isInteger(finding.line)) return null;
  if (idIs(finding, 'nul-truncation')) return nulTruncation(finding, content);
  if (idIs(finding, 'dead-stream-event')) return deadStreamEvent(finding, content);
  if (idIs(finding, 'blocklist-family')) return blockListFamily(finding, content);
  if (idIs(finding, 'shell-operator-denylist')) return shellDenylist(finding, content);
  return null;
}

// EXTERNAL MODULE: external "node:child_process"
var external_node_child_process_ = __webpack_require__(86564);
// EXTERNAL MODULE: external "node:fs"
var external_node_fs_ = __webpack_require__(9627);
// EXTERNAL MODULE: external "node:path"
var external_node_path_ = __webpack_require__(75663);
// EXTERNAL MODULE: external "node:url"
var external_node_url_ = __webpack_require__(39061);
// EXTERNAL MODULE: ./src/ir/parser-py-cst.js
var parser_py_cst = __webpack_require__(40682);
// EXTERNAL MODULE: ./src/shared/source-asset.js
var source_asset = __webpack_require__(8056);
;// ./src/posture/python-edit.js
// Python repairs as syntax-tree edits.
//
// The Python repairs used to be line rewrites: a regular expression found `hashlib.md5(` or `verify=False` and the text was replaced.
// That misses every aliased import (`from subprocess import run as launch`, `import hashlib as h`), cannot tell a keyword argument from
// an attribute assignment (`self.verify = False` read as the TLS setting), and has no way to turn a shell string into an argument list.
//
// Here the standard-library parser (python-edit.helper.py, no third-party package) supplies the facts: the module's import bindings with
// shadowing by the enclosing function, every call covering the finding's line with its resolved qualified name, and exact spans for the
// callee, each argument and each keyword. A repair replaces those spans and nothing else, so the rest of the file keeps its formatting
// byte for byte. Every patch is then checked by the same helper: it must parse under the PROJECT's Python version (requires-python,
// .python-version or python_requires; the scanner's own interpreter only when the project states none, and the plan says which), every
// statement outside the edited lines must be unchanged, and the call on the patched line must have the intended form.
//
// When python3 is not available the repairs here are needs-review with that reason, never a silent fall back to the text rewrite.







const HERE = external_node_path_.dirname((0,external_node_url_.fileURLToPath)(import.meta.url));
const HELPER = (0,source_asset/* sourceAssetPath */.T)(HERE, 'posture/python-edit.helper.py');
const TIMEOUT_MS = Number(process.env.AGENTIC_SECURITY_PY_EDIT_TIMEOUT_MS || 20000);

function runHelper(req) {
  const cap = (0,parser_py_cst/* probePythonAvailable */.w4)();
  if (!cap.ok) return { ok: false, unavailable: true, error: `python3 is not available (${cap.reason})` };
  // planDeterministicFix is a synchronous API (synthesize_fix, the fix benches); the helper call is bounded by TIMEOUT_MS.
  if (!external_node_fs_.existsSync(HELPER)) return { ok: false, unavailable: true, error: 'the syntax-tree helper is missing from this install' }; // agentic-security-ignore: dos-sync-io
  let r;
  try {
    r = external_node_child_process_.spawnSync(cap.python, ['-I', HELPER], { input: JSON.stringify(req), encoding: 'utf8', timeout: TIMEOUT_MS, maxBuffer: 32 * 1024 * 1024 });
  } catch (e) { return { ok: false, unavailable: true, error: `the syntax-tree helper did not start: ${e.message}` }; }
  if (r.status !== 0 || !r.stdout) return { ok: false, unavailable: true, error: r.error && r.error.code === 'ETIMEDOUT' ? 'the syntax-tree helper timed out' : `the syntax-tree helper failed (exit ${r.status})` };
  try { return JSON.parse(r.stdout); } catch { return { ok: false, unavailable: true, error: 'the syntax-tree helper answered with something that is not JSON' }; }
}

function pythonFacts(source, line) { return runHelper({ mode: 'facts', source, line }); }

/** The project's Python version from its own files, or null. `[major, minor]` of the LOWEST version it supports. */
function projectPythonTarget(root) {
  if (!root) return null;
  const read = (rel) => { try { return external_node_fs_.readFileSync(external_node_path_.join(root, rel), 'utf8'); } catch { return null; } };
  const lowest = (spec) => {
    if (!spec) return null;
    const m = /(?:>=|~=|==|\^)\s*(\d+)\.(\d+)/.exec(spec) || /^\s*(\d+)\.(\d+)/.exec(spec);
    return m ? [Number(m[1]), Number(m[2])] : null;
  };
  const pyproject = read('pyproject.toml');
  if (pyproject) {
    const m = /^\s*requires-python\s*=\s*["']([^"']+)["']/m.exec(pyproject) || /^\s*python\s*=\s*["']([^"']+)["']/m.exec(pyproject);
    const v = m && lowest(m[1]);
    if (v) return { version: v, from: 'pyproject.toml' };
  }
  const pv = read('.python-version');
  if (pv) { const v = lowest(pv.trim().split('\n')[0]); if (v) return { version: v, from: '.python-version' }; }
  for (const rel of ['setup.cfg', 'setup.py']) {
    const t = read(rel);
    const m = t && /python_requires\s*=\s*["']?([^"'\n,]+)/.exec(t);
    const v = m && lowest(m[1]);
    if (v) return { version: v, from: rel };
  }
  return null;
}

/** Check a patched file: parses under the target grammar, nothing outside the edited lines changed. */
function checkPythonPatch(before, after, { linesBefore, linesAfter, target }) {
  const r = runHelper({ mode: 'check', before, after, linesBefore, linesAfter, target: target ? target.version : null });
  if (!r.ok) return { ok: false, reason: r.error };
  if (r.missing.length || r.added.length) return { ok: false, reason: `statements outside the edited lines changed (${r.missing.length} removed, ${r.added.length} added)` };
  return { ok: true, grammar: r.grammar, grammarFrom: target && r.grammarFromProject ? target.from : 'the scanner\'s own Python (the project states no version)' };
}

const lineOfOffset = (s, off) => s.slice(0, off).split('\n').length;
const apply = (s, edits) => edits.slice().sort((a, b) => b.at[0] - a.at[0]).reduce((acc, e) => acc.slice(0, e.at[0]) + e.text + acc.slice(e.at[1]), s);

/** Pick the call the finding names: one starting on the line, else the innermost covering it. */
function callAt(facts, line, accept) {
  const all = facts.calls.filter(accept);
  const starting = all.filter((c) => c.line === line);
  const pool = starting.length ? starting : all.slice().sort((a, b) => (a.span[1] - a.span[0]) - (b.span[1] - b.span[0])).slice(0, 1);
  return { picked: pool.length === 1 ? pool[0] : null, count: starting.length || all.length };
}

// ── Shell command to argument list ────────────────────────────────────────────────────────────────────────────────────────────────
// `subprocess.run("ls " + name, shell=True)` becomes `subprocess.run(["ls", name])`; `os.system(f"ls {name}")` as a statement becomes
// `subprocess.call(["ls", str(name)])`. Only when the command is literal text plus values, the literal text uses no shell feature
// (quoting, expansion, redirection, pipes, globbing, an environment assignment), and the program itself is literal: the shell then
// did nothing but split words, and the argument list keeps each value as ONE argument.
const SHELL_SYNTAX = /[|&;<>()$`\\"'*?[\]#~{}!\n\r]/;
const SUBPROCESS_CALLS = new Set(['subprocess.run', 'subprocess.call', 'subprocess.check_call', 'subprocess.check_output', 'subprocess.Popen']);

function words(pieces, src) {
  const out = [];
  let cur = [];
  const flush = () => { if (cur.length) out.push(cur); cur = []; };
  for (const p of pieces) {
    if (p.lit !== undefined) {
      if (SHELL_SYNTAX.test(p.lit)) return { error: `the command text uses shell syntax (${JSON.stringify(p.lit.match(SHELL_SYNTAX)[0])}); the shell does more here than split words` };
      for (const ch of p.lit) {
        if (ch === ' ' || ch === '\t') flush();
        else if (cur.length && typeof cur[cur.length - 1] === 'string') cur[cur.length - 1] += ch;
        else cur.push(ch);
      }
    } else cur.push({ text: src.slice(p.expr[0], p.expr[1]), fmt: p.fmt });
  }
  flush();
  return { words: out };
}

function pyStr(s) { return '"' + s + '"'; } // the text passed SHELL_SYNTAX: no quote, backslash or newline to escape

function wordCode(w) {
  if (w.length === 1 && typeof w[0] === 'string') return { code: pyStr(w[0]) };
  if (w.length === 1) return { code: w[0].fmt ? `str(${w[0].text})` : w[0].text, value: true };
  const exprs = w.filter((p) => typeof p !== 'string').map((p) => p.text);
  const q = exprs.some((t) => t.includes('"')) ? (exprs.some((t) => t.includes("'")) ? null : "'") : '"';
  if (!q) return { error: 'a value glued to literal text uses both quote characters' };
  return { code: 'f' + q + w.map((p) => (typeof p === 'string' ? p.replace(/\{/g, '{{').replace(/\}/g, '}}') : `{${p.text}}`)).join('') + q, value: true };
}

function planPythonShellFix(finding, content, opts = {}) {
  const id = 'shell-to-argv-python';
  const review = (missing) => ({ disposition: 'needs-review', ruleId: id, edit: 'syntax-tree', missingFacts: [missing] });
  if (!Number.isInteger(finding.line)) return review('the line of the shell call');
  const facts = pythonFacts(content, finding.line);
  if (!facts.ok) return review(facts.unavailable ? `${facts.error}; Python repairs are syntax-tree edits and are not made without the parser` : facts.error);
  const isShellCall = (c) => c.qname === 'os.system' || (SUBPROCESS_CALLS.has(c.qname) && c.keywords.some((k) => k.name === 'shell'));
  const { picked: call, count } = callAt(facts, finding.line, isShellCall);
  if (!call) {
    const unresolved = facts.calls.find((c) => c.unresolved && /(?:^|\.)(?:system|run|call|check_call|check_output|Popen)$/.test(c.dotted || ''));
    if (count > 1) return review(`which of ${count} shell calls on line ${finding.line} the finding names`);
    if (unresolved) return review(`what \`${unresolved.dotted}\` refers to (its name is ${unresolved.unresolved} in this scope)`);
    return { disposition: 'not-applicable', ruleId: id, reason: `no os.system or subprocess call with shell= on line ${finding.line}` };
  }
  const isSystem = call.qname === 'os.system';
  if (!isSystem) {
    const shell = call.keywords.find((k) => k.name === 'shell');
    if (shell.const === false) return { disposition: 'not-applicable', ruleId: id, reason: 'the call already runs without a shell' };
    if (shell.const !== true) return review('whether shell= is true here (it is not a literal)');
    if (call.keywords.some((k) => k.name === 'executable' || k.name === 'args' || k.name === null)) return review('the call names its program or arguments through a keyword (executable=, args= or **kwargs)');
  } else if (call.resultUsed) {
    return review('the code reads os.system\'s return value (a wait status); subprocess.call returns the exit code, so the caller needs a reviewed change');
  }
  if (!call.args.length || call.args[0].starred) return review('the command argument');
  if (call.args.length > 1 && isSystem) return review('os.system with more than one argument');
  const cmd = call.args[0];
  // A list with shell=True runs only its first element as a shell script (POSIX), with the rest as the shell's own arguments:
  // the intended argument list is already written, the keyword is the defect.
  const listOnly = !isSystem && cmd.isList;
  if (!listOnly && !cmd.pieces) return review(cmd.name ? `how the command in \`${cmd.name}\` is built (it is assembled before this call; repair it where it is built)` : 'the command is not literal text plus values');
  let w = null, codes = [], argv = null;
  if (!listOnly) {
    w = words(cmd.pieces, content);
    if (w.error) return review(w.error);
    if (!w.words.length) return { disposition: 'not-applicable', ruleId: id, reason: 'the command is empty' };
    if (w.words[0].some((p) => typeof p !== 'string')) return review('the program to run comes from a value; an argument list would still let that value choose the program');
    if (w.words[0].some((p) => typeof p === 'string' && p.includes('='))) return review('the command starts with an environment assignment, which only a shell understands');
    codes = w.words.map(wordCode);
    const bad = codes.find((c) => c.error);
    if (bad) return review(bad.error);
    argv = '[' + codes.map((c) => c.code).join(', ') + ']';
  }
  const edits = [];
  let importLine = null;
  if (isSystem) {
    const local = Object.entries(facts.bindings).find(([name, q]) => q === 'subprocess' && !facts.shadowed.includes(name));
    let mod = local && local[0];
    if (!mod) {
      if ('subprocess' in facts.bindings || facts.shadowed.includes('subprocess')) return review('`subprocess` is bound to something else in this file');
      mod = 'subprocess';
      const lines = content.split('\n');
      let after = facts.importInsertAfterLine;
      if (after === 0) while (after < lines.length && /^\s*(?:#.*)?$/.test(lines[after])) after++;
      const at = lines.slice(0, after).reduce((n, l) => n + l.length + 1, 0);
      edits.push({ at: [at, at], text: 'import subprocess\n' });
      importLine = after + 1;
    }
    edits.push({ at: call.span, text: `${mod}.call(${argv})` });
  } else {
    if (!listOnly) edits.push({ at: cmd.span, text: argv });
    const shell = call.keywords.find((k) => k.name === 'shell');
    const elems = [...call.args.map((a) => a.span), ...call.keywords.map((k) => k.span)].sort((a, b) => a[0] - b[0]);
    const i = elems.findIndex((s) => s[0] === shell.span[0]);
    // Remove the keyword with the separator before it; when it is the first element, with the separator after it.
    edits.push(i > 0 ? { at: [elems[i - 1][1], shell.span[1]], text: '' } : { at: [shell.span[0], elems[1] ? elems[1][0] : shell.span[1]], text: '' });
  }
  const patched = apply(content, edits);
  const target = projectPythonTarget(opts.root);
  const delta = importLine ? 1 : 0;
  const callLines = []; for (let l = call.line; l <= call.endLine; l++) callLines.push(l);
  const chk = checkPythonPatch(content, patched, { linesBefore: callLines, linesAfter: [...callLines.map((l) => l + delta), ...(importLine ? [importLine] : [])], target });
  if (!chk.ok) return review(`the edited file did not pass the syntax-tree check: ${chk.reason}`);
  const after = pythonFacts(patched, call.line + delta);
  const again = after.ok && after.calls.find((c) => c.line === call.line + delta && (isSystem ? c.qname === 'subprocess.call' : c.qname === call.qname));
  if (!again || again.keywords.some((k) => k.name === 'shell') || !/^[[(]/.test(patched.slice(again.args[0].span[0], again.args[0].span[1]))) return review('the patched call did not come out as an argument list without a shell');
  const valueWords = codes.filter((c) => c.value).length;
  const notes = listOnly
    ? ['the argument list was already written; with shell=True only its first element ran, as a shell script, so the keyword is removed and the list runs as written']
    : [
      'each value is now one argument: a value containing spaces is no longer split into several, and an empty value is passed as an empty argument instead of disappearing',
      `the program is \`${w.words[0].join('')}\`, as before; a value that begins with "-" can still be read as an option by it, so where the program accepts "--", put it before the first value`,
    ];
  if (isSystem) notes.push('os.system ran the command through the shell and returned a wait status; the statement ignores the result, and subprocess.call runs the program directly');
  return {
    disposition: 'proposed', ruleId: id, edit: 'syntax-tree', purpose: 'command-execution', patch: { [finding.file]: patched },
    scope: { line: call.line, otherOccurrencesLeftAlone: 0 }, requiredObligations: ['rescan-original-absent', 'project-tests'],
    grammar: { version: chk.grammar, from: chk.grammarFrom }, notes, values: valueWords,
  };
}

// ── TLS verification on ───────────────────────────────────────────────────────────────────────────────────────────────────────────
// The keyword argument `verify=False` of the call on the finding's line, and only a keyword argument: `self.verify = False` is an
// attribute, not the setting the finding names.
function planPythonTlsFix(finding, content, opts = {}) {
  const id = 'tls-verify-on';
  const review = (m) => ({ disposition: 'needs-review', ruleId: id, edit: 'syntax-tree', missingFacts: [m] });
  // With no line, every line that could hold the setting is read on the tree, and exactly one real keyword argument must exist.
  const candidates = Number.isInteger(finding.line) ? [finding.line]
    : [...new Set([...content.matchAll(/\bverify\s*=\s*False\b/g)].map((m) => lineOfOffset(content, m.index)))];
  const seen = new Set();
  const hits = [];
  for (const line of candidates) {
    const facts = pythonFacts(content, line);
    if (!facts.ok) return review(facts.unavailable ? `${facts.error}; Python repairs are syntax-tree edits and are not made without the parser` : facts.error);
    for (const c of facts.calls) for (const k of c.keywords) {
      if (k.name === 'verify' && k.isConst && k.const === false && !seen.has(k.valueSpan[0])) { seen.add(k.valueSpan[0]); hits.push({ c, k }); }
    }
  }
  if (!hits.length) return { disposition: 'not-applicable', ruleId: id, reason: 'no call passes verify=False as a keyword argument' };
  if (hits.length > 1) return review(`which of ${hits.length} verify=False arguments ${Number.isInteger(finding.line) ? `on line ${finding.line}` : 'in the file'} the finding names`);
  const { c, k } = hits[0];
  const patched = apply(content, [{ at: k.valueSpan, text: 'True' }]);
  const lines = []; for (let l = c.line; l <= c.endLine; l++) lines.push(l);
  const chk = checkPythonPatch(content, patched, { linesBefore: lines, linesAfter: lines, target: projectPythonTarget(opts.root) });
  if (!chk.ok) return review(`the edited file did not pass the syntax-tree check: ${chk.reason}`);
  const near = content.split('\n').slice(Math.max(0, c.line - 6), c.endLine + 5).join('\n');
  const declaresCa = /\bcafile\b|\bcapath\b|REQUESTS_CA_BUNDLE|SSL_CERT_FILE|\bcert\s*=/.test(near);
  return {
    disposition: 'proposed', ruleId: id, edit: 'syntax-tree', purpose: 'transport-authentication', patch: { [finding.file]: patched },
    scope: { line: lineOfOffset(content, k.valueSpan[0]), otherOccurrencesLeftAlone: 0 }, requiredObligations: ['tls-trusted-endpoint-accepted', 'tls-untrusted-endpoint-rejected', 'rescan-original-absent'],
    grammar: { version: chk.grammar, from: chk.grammarFrom },
    compatibility: declaresCa ? 'the declared CA next to the setting is preserved' : 'no private CA is declared next to the setting: an endpoint that relied on an unverified private certificate needs its CA declared (verify=<bundle>), or the handshake obligation fails',
  };
}

// ── Weak hash to SHA-256 at one call ─────────────────────────────────────────────────────────────────────────────────────────────
// Finds `hashlib.md5(...)`, `h.sha1(...)` with `import hashlib as h`, `md5(...)` with `from hashlib import md5`, and
// `hashlib.new("md5", ...)`. Returns the located call (for the purpose classifier) and, when asked, the patch.
const WEAK = new Set(['hashlib.md5', 'hashlib.sha1']);
function locatePythonWeakHash(content, line) {
  if (!Number.isInteger(line)) return { error: 'no line to choose a weak hash call' };
  const facts = pythonFacts(content, line);
  if (!facts.ok) return { error: facts.error, unavailable: !!facts.unavailable };
  const isWeak = (c) => WEAK.has(c.qname) || (c.qname === 'hashlib.new' && c.args[0] && /^(?:md5|sha1)$/i.test(String(c.args[0].const || '')));
  const { picked, count } = callAt(facts, line, isWeak);
  if (!picked) return count > 1 ? { error: `${count} weak hash calls on line ${line}`, ambiguous: true } : { error: `no weak hash call on line ${line}`, ambiguous: false };
  return { call: picked, facts };
}

function pythonSha256Patch(content, loc, opts = {}) {
  const { call, facts } = loc;
  let edit;
  if (call.qname === 'hashlib.new') edit = { at: call.args[0].span, text: '"sha256"' };
  else if (call.attrSpan) edit = { at: call.attrSpan, text: 'sha256' };
  else {
    const mod = Object.entries(facts.bindings).find(([name, q]) => q === 'hashlib' && !facts.shadowed.includes(name));
    if (!mod) return { error: 'the hash is imported by name (from hashlib import ...) and the file has no hashlib module binding to call sha256 through' };
    edit = { at: call.funcSpan, text: `${mod[0]}.sha256` };
  }
  const patched = apply(content, [edit]);
  const lines = []; for (let l = call.line; l <= call.endLine; l++) lines.push(l);
  const chk = checkPythonPatch(content, patched, { linesBefore: lines, linesAfter: lines, target: projectPythonTarget(opts.root) });
  if (!chk.ok) return { error: `the edited file did not pass the syntax-tree check: ${chk.reason}` };
  return { patch: patched, grammar: { version: chk.grammar, from: chk.grammarFrom } };
}

// ── Password hash to a salted KDF with a legacy verifier (syntax tree) ─────────────────────────────────────────────────────────────
// The helper's `password` mode recognises the one module-level function the finding is in when its whole body is
// `return hashlib.<md5|sha1>(<param>.encode()).hexdigest()` (an aliased hashlib, a name import and hashlib.new resolved, an optional
// docstring kept), and classifies every use of that function on the tree: a one-operator `==`/`!=` comparison becomes
// `verify_password(arg, other)` (negated for `!=`), an assignment, return, keyword or dict value is a store of a new hash and stays, and
// anything else (a slice of the digest, the function passed as a value, a name a local scope rebinds) leaves the plan to a person.
// The generated code names hashlib, os and hmac by the module's own bindings when it has them, and adds a plain import only for a
// name that is free. The patched file goes through checkPythonPatch: every statement outside the edited lines must be unchanged.
function planPythonPasswordMigration(content, finding, opts = {}) {
  const r = runHelper({ mode: 'password', source: content, line: finding.line });
  if (!r.ok) return { missingFacts: [r.unavailable ? `${r.error}; Python repairs are syntax-tree edits and are not made without the parser` : r.error] };
  const s = r.shape;
  if (!s) return { missingFacts: [`the password hash is not the single-statement \`return hashlib.<md5|sha1>(<param>.encode()).hexdigest()\` shape the recipe can migrate exactly (${r.why}); the legacy format must be recomputed exactly to keep existing logins working`] };
  if (s.namesTaken.length) return { missingFacts: [`the file already uses the name ${s.namesTaken.join(' and ')}; merging two verifiers needs review`] };
  if (s.otherDefinitions) return { missingFacts: [`${s.name} is defined more than once in the file`] };
  const bad = s.uses.filter((u) => u.kind === 'other');
  if (bad.length) return { missingFacts: [`${s.name}() is used on line(s) ${[...new Set(bad.map((u) => u.line))].join(', ')} in a way the recipe cannot classify as storing a new hash or checking a password`] };
  const names = {}; const imports = [];
  for (const m of ['hashlib', 'os', 'hmac']) {
    const b = s.modules[m];
    if (b.local) names[m] = b.local;
    else if (b.plainFree) { names[m] = m; imports.push(`import ${m}`); }
    else return { missingFacts: [`the name ${m} is bound to something else in the file, so the ${m} module cannot be imported under it`] };
  }
  const { name, param, algo } = s;
  const H = names.hashlib, O = names.os, M = names.hmac;
  const enc = s.encodeArg ? `${param}.encode('utf-8')` : `${param}.encode()`;
  const ind = ' '.repeat(s.indent); const body = ind + '    ';
  const lines = content.split('\n');
  const lineStart = (ln) => lines.slice(0, ln - 1).reduce((n, l) => n + l.length + 1, 0);
  // Keep a docstring: it is everything between the def line and the return line.
  const defText = lines.slice(s.defLine - 1, s.endLine);
  const retIdx = defText.findIndex((l, i) => i > 0 && /^\s*return\b/.test(l));
  const header = defText.slice(0, retIdx);
  const repl = [
    ...header,
    `${body}# Password storage uses a salted, memory-hard KDF (scrypt). Stored format: scrypt$N$r$p$<salt hex>$<key hex>.`,
    `${body}salt = ${O}.urandom(16)`,
    `${body}key = ${H}.scrypt(${enc}, salt=salt, n=2 ** 14, r=8, p=1, dklen=32)`,
    `${body}return 'scrypt$16384$8$1$' + salt.hex() + '$' + key.hex()`,
    '',
    '',
    `${ind}def verify_password(${param}, stored):`,
    `${body}# New format: recompute the scrypt key with the stored parameters. Legacy format: the previous unsalted ${algo} hex digest,`,
    `${body}# still accepted so existing accounts can log in; password_needs_rehash tells the caller to store ${name}(${param}) afterwards.`,
    `${body}if isinstance(stored, str) and stored.startswith('scrypt$'):`,
    `${body}    try:`,
    `${body}        _, n, r, p, salt_hex, key_hex = stored.split('$')`,
    `${body}        key = ${H}.scrypt(${enc}, salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p), dklen=len(key_hex) // 2)`,
    `${body}    except (ValueError, TypeError):`,
    `${body}        return False`,
    `${body}    return ${M}.compare_digest(key.hex(), key_hex)`,
    `${body}return isinstance(stored, str) and ${M}.compare_digest(${H}.${algo}(${enc}).hexdigest(), stored)`,
    '',
    '',
    `${ind}def password_needs_rehash(stored):`,
    `${body}return not (isinstance(stored, str) and stored.startswith('scrypt$'))`,
  ].join('\n');
  const edits = [{ at: [lineStart(s.defLine), lineStart(s.endLine) + lines[s.endLine - 1].length], text: repl, lines: [s.defLine, s.endLine] }];
  const compares = s.uses.filter((u) => u.kind === 'compare');
  for (const u of compares) {
    const call = `verify_password(${content.slice(u.arg[0], u.arg[1])}, ${content.slice(u.other[0], u.other[1])})`;
    edits.push({ at: u.span, text: u.negate ? `not ${call}` : call, lines: [u.line, u.endLine] });
  }
  if (imports.length) {
    const at = s.importInsertAfterLine ? lineStart(s.importInsertAfterLine) + lines[s.importInsertAfterLine - 1].length : 0;
    edits.push({ at: [at, at], text: s.importInsertAfterLine ? '\n' + imports.join('\n') : imports.join('\n') + '\n', lines: [] });
  }
  // Apply in order, recording each edit's lines in the patched file for the unchanged-statements check.
  const ordered = edits.slice().sort((a, b) => a.at[0] - b.at[0]);
  for (let i = 1; i < ordered.length; i++) if (ordered[i].at[0] < ordered[i - 1].at[1]) return { missingFacts: ['two edits of the migration overlap; a comparison inside the hash function itself needs review'] };
  let out = ''; let pos = 0; const linesBefore = []; const linesAfter = [];
  for (const e of ordered) {
    out += content.slice(pos, e.at[0]);
    // An insertion that begins with a line break starts on the next line: the line it follows is not edited.
    const startLine = out.split('\n').length + (e.text.startsWith('\n') ? 1 : 0);
    out += e.text;
    const endLine = out.split('\n').length;
    for (let l = startLine; l <= endLine; l++) linesAfter.push(l);
    for (let l = e.lines[0]; e.lines.length && l <= e.lines[1]; l++) linesBefore.push(l);
    pos = e.at[1];
  }
  out += content.slice(pos);
  const chk = checkPythonPatch(content, out, { linesBefore, linesAfter, target: projectPythonTarget(opts.root) });
  if (!chk.ok) return { missingFacts: [`the edited file did not pass the syntax-tree check: ${chk.reason}`] };
  const notes = [`${compares.length} comparison(s) of ${name}() rewritten to verify_password`];
  if (imports.length) notes.push(`added ${imports.join(', ')}`);
  return { patch: out, recipe: 'password-kdf-scrypt-python', edit: 'syntax-tree', grammar: { version: chk.grammar, from: chk.grammarFrom }, notes, entry: { hash: name, verify: 'verify_password', needsRehash: 'password_needs_rehash' } };
}

// ── Path containment before a file operation (CWE-22, syntax tree) ──────────────────────────────────────────────────────────────
// The reported call takes, as its first argument, `os.path.join(BASE, ...)` or a name assigned exactly once from such a join in the
// same scope. The repair inserts, immediately before the statement holding the call, the component-wise containment check:
//   _base_real = os.path.realpath(BASE)
//   if os.path.commonpath([_base_real, os.path.realpath(<path>)]) != _base_real:
//       raise PermissionError(...)
// and leaves the call itself unchanged, so a path inside the base reaches the same file as before. A path that resolves outside the
// base (`..`, an absolute part, a link pointing out) raises instead of being opened. Refused: a join whose arguments are not names,
// attributes or constants (the check evaluates them again), a name assigned more than once or from something other than a join,
// more than one candidate call on the line, a statement that does not start its own line, and a taken `_base_real`.
const JOINS = new Set(['os.path.join', 'posixpath.join', 'ntpath.join']);
function planPythonPathContainment(finding, content, opts = {}) {
  const id = 'path-containment-check';
  const review = (m) => ({ disposition: 'needs-review', ruleId: id, edit: 'syntax-tree', missingFacts: [m] });
  if (!Number.isInteger(finding.line) || finding.line < 1) return review('the line of the file operation');
  const facts = pythonFacts(content, finding.line);
  if (!facts.ok) return review(facts.unavailable ? `${facts.error}; Python repairs are syntax-tree edits and are not made without the parser` : facts.error);
  const cands = [];
  for (const c of facts.calls) {
    if (!(c.line <= finding.line && finding.line <= c.endLine) || !c.args.length || !c.stmt) continue;
    const a = c.args[0];
    if (a.call && JOINS.has(a.call.qname)) cands.push({ c, join: a.call, expr: null });
    else if (a.nameOrigin && a.nameOrigin.call && JOINS.has(a.nameOrigin.call.qname)) cands.push({ c, join: a.nameOrigin.call, expr: a.name });
    else if (a.nameOrigin && a.nameOrigin.assignments > 1) cands.push({ c, refused: `${a.name} is assigned ${a.nameOrigin.assignments} times before the call; which value reaches it is not decided here` });
  }
  if (!cands.length) return { disposition: 'not-applicable', ruleId: id, reason: 'no call on the line takes a path built by os.path.join, directly or through one assignment' };
  if (cands.length > 1) return review(`which of ${cands.length} file operations on line ${finding.line} the finding names`);
  const k = cands[0];
  if (k.refused) return review(k.refused);
  if (k.join.nargs < 2 || k.join.keywords) return review('the join does not take a base and at least one further part');
  if (!k.join.simpleArgs) return review('the joined parts are not plain names, attributes or constants, so the check cannot evaluate them again without repeating their side effects');
  const taken = new Set([...facts.shadowed, ...Object.keys(facts.bindings)]);
  if (taken.has('_base_real')) return review('the name _base_real is already used in this scope');
  let O = Object.entries(facts.bindings).find(([, q]) => q === 'os')?.[0];
  let importLine = null;
  if (!O) {
    if ('os' in facts.bindings || facts.shadowed.includes('os')) return review('the name os is bound to something else here, so the os module cannot be named');
    O = 'os'; importLine = 'import os';
  }
  const lines = content.split('\n');
  const stmtLine = k.c.stmt.line;
  const indent = /^[ \t]*/.exec(lines[stmtLine - 1])[0];
  if (indent.length !== k.c.stmt.col) return review('the statement holding the call does not start its own line, so no check can be placed before it');
  const base = content.slice(k.join.args[0][0], k.join.args[0][1]);
  const pathExpr = k.expr || content.slice(k.join.span[0], k.join.span[1]);
  const guard = [
    `${indent}_base_real = ${O}.path.realpath(${base})`,
    `${indent}if ${O}.path.commonpath([_base_real, ${O}.path.realpath(${pathExpr})]) != _base_real:`,
    `${indent}    raise PermissionError("the requested path is outside its base directory")`,
  ];
  const lineStart = (ln) => lines.slice(0, ln - 1).reduce((n, l) => n + l.length + 1, 0);
  let out = content.slice(0, lineStart(stmtLine)) + guard.join('\n') + '\n' + content.slice(lineStart(stmtLine));
  const linesAfter = [stmtLine, stmtLine + 1, stmtLine + 2, stmtLine + 3];
  let shift = 0;
  if (importLine) {
    const after = facts.importInsertAfterLine;
    const at = after ? lineStart(after) + lines[after - 1].length : 0;
    out = out.slice(0, at) + (after ? '\n' + importLine : importLine + '\n') + out.slice(at);
    shift = 1;
    for (let i = 0; i < linesAfter.length; i++) linesAfter[i] += (after < stmtLine ? 1 : 0);
    linesAfter.push(after + 1);
  }
  const chk = checkPythonPatch(content, out, { linesBefore: [stmtLine], linesAfter, target: projectPythonTarget(opts.root) });
  if (!chk.ok) return review(`the edited file did not pass the syntax-tree check: ${chk.reason}`);
  return {
    disposition: 'proposed', ruleId: id, edit: 'syntax-tree', purpose: 'path-containment', patch: { [finding.file]: out },
    scope: { line: finding.line, otherOccurrencesLeftAlone: 0 }, grammar: { version: chk.grammar, from: chk.grammarFrom },
    requiredObligations: ['rescan-original-absent', 'project-tests'],
    notes: [
      `the file operation on line ${finding.line} is unchanged; a containment check under ${base} runs before it${shift ? ', and os is imported' : ''}`,
      'a path that resolves outside the base directory now raises PermissionError; a caller that turned errors into responses may need to answer it (for example with 404)',
    ],
  };
}

;// ./src/posture/deterministic-fix-sql.js
// SQL built by putting values into the statement text (CWE-89): move each value into a bound parameter.
//
// Designed from what the weakness is, not from particular reports: a statement whose text contains a request value is repaired by
// keeping the text constant and passing the values beside it. That is decidable only when
//   - the driver's placeholder form is known from the file's own imports (`$1` for pg, `?` for the mysql and sqlite drivers, `%s`
//     for the Python DB-API drivers that use it);
//   - the reported call takes the statement as its ONLY argument, as a JavaScript template literal or a Python f-string;
//   - every interpolation is a plain name or member path standing where SQL takes a VALUE: quoted (`'${x}'`), after a comparison,
//     or inside a VALUES(...) / IN(...) list.
// An interpolation in an identifier position (a column, a table, ORDER BY), a LIKE pattern with wildcards in the text, an expression
// more complex than a name, or a second argument already present is not something a placeholder can carry: the plan is
// `needs-review` and says which fact is missing. Nothing is guessed.

const deterministic_fix_sql_JS_EXT = /\.(?:[cm]?js|jsx|ts|tsx)$/i;
const deterministic_fix_sql_PY_EXT = /\.py$/i;
const deterministic_fix_sql_OBLIGATIONS = ['rescan-original-absent', 'project-tests'];
const RULE = 'sql-bind-parameters';

const deterministic_fix_sql_review = (...missingFacts) => ({ disposition: 'needs-review', ruleId: RULE, missingFacts });
const na = (reason) => ({ disposition: 'not-applicable', ruleId: RULE, reason });

// Which placeholder the file's driver takes; null when no driver or two kinds are imported.
function jsPlaceholder(content) {
  const has = (names) => new RegExp(`(?:from\\s*|require\\(\\s*)['"\`](?:${names})(?:\\/[\\w./-]*)?['"\`]`).test(content);
  const numbered = has('pg|pg-promise|pg-pool|@neondatabase\\/serverless');
  const question = has('mysql|mysql2|sqlite3|better-sqlite3|sqlite|@libsql\\/client');
  return numbered === question ? null : (numbered ? '$n' : '?');
}
// Python: the driver is read from the syntax tree (python-edit.helper.py), never from the text. First the receiver of the reported
// execute() call is followed back through the enclosing scope (`cur = conn.cursor()`, `conn = lite.connect(...)`, `with pgc(dsn) as
// conn:`, aliases and function-local imports resolved); when that names a driver, its placeholder is the answer even if the file imports
// another driver too. When the chain cannot be followed (a cursor passed in as a parameter, a connection made in another function),
// every module an import statement names, anywhere in the file, decides: exactly one placeholder style or nothing. Text in a docstring
// or a comment is never an import. A connection made by a library this table does not know is needs-review, never a guess.
const PY_DRIVERS = [['?', /^(?:sqlite3|aiosqlite)(?:\.|$)/], ['%s', /^(?:psycopg2|psycopg|pymysql|MySQLdb|mysql\.connector|asyncpg_dbapi)(?:\.|$)/]];
function pyStyleOfModule(q) { for (const [style, re] of PY_DRIVERS) if (re.test(q)) return style; return null; }
function pyPlaceholder(content, line, factsFn = pythonFacts) {
  const f = factsFn(content, line);
  if (!f || !f.ok) return { refused: f && f.unavailable ? `python3, to read which database driver the file uses (${f.error})` : `a file that parses, to read which database driver it uses (${(f && f.error) || 'no answer'})` };
  const execs = (f.calls || []).filter((c) => c.line <= line && line <= c.endLine && c.attrSpan && /^execute(?:many)?$/.test(content.slice(c.attrSpan[0], c.attrSpan[1])));
  if (execs.length === 1 && execs[0].receiverOrigin) {
    const origin = execs[0].receiverOrigin;
    const style = pyStyleOfModule(origin);
    if (style) return { style, via: `the connection comes from ${origin.replace(/\._$/, '')}` };
    return { refused: `which placeholder the connection made by ${origin.replace(/\._$/, '')} takes; it is not one of the drivers this repair knows` };
  }
  const styles = new Set((f.importedModules || []).map(pyStyleOfModule).filter(Boolean));
  if (styles.size === 1) return { style: [...styles][0], via: 'the only database driver the file imports' };
  return { refused: 'which database driver the file uses (none, or more than one placeholder style, is imported, and the connection could not be followed to one), so the placeholder form is unknown' };
}

// Inside the last VALUES( or IN( of the text so far, with that parenthesis still open.
function inValueList(sql) {
  let at = -1;
  for (const m of sql.matchAll(/\b(?:VALUES|IN)\s*\(/gi)) at = m.index + m[0].length;
  if (at < 0) return false;
  let depth = 1;
  for (const c of sql.slice(at)) { if (c === '(') depth++; else if (c === ')') depth--; if (depth === 0) return false; }
  return true;
}
const AFTER_COMPARISON = /(?:=|<>|!=|<=|>=|<|>|\bLIMIT|\bOFFSET)\s*$/i;
const VALUE_ENDS = /^\s*(?:$|[),;]|(?:AND|OR|ORDER|GROUP|LIMIT|OFFSET|RETURNING|WHERE|HAVING|FOR)\b)/i;

// A plain name or member path (`a`, `req.body.id`, `row[0]`), checked one segment at a time.
const SEGMENT = /^[A-Za-z_$][\w$]*$/;
const INDEX = /^\[\d+\]$/;
function isNamePath(e) {
  const parts = e.split('.');
  return parts.every((p) => {
    const at = p.indexOf('[');
    const name = at < 0 ? p : p.slice(0, at);
    const idx = at < 0 ? [] : p.slice(at).split(/(?=\[)/);
    return SEGMENT.test(name) && idx.every((x) => INDEX.test(x));
  });
}

/**
 * Turn the pieces of an interpolated statement into constant text plus the list of bound expressions.
 * @param {string[]} texts  the literal pieces, one more than `exprs`
 * @param {string[]} exprs  the interpolated expressions
 * @returns {{sql:string, args:string[]} | {refused:string}}
 */
function bindInterpolations(texts, exprs, style) {
  let sql = ''; const args = [];
  for (let k = 0; k < exprs.length; k++) {
    const e = exprs[k].trim();
    if (!isNamePath(e)) return { refused: `\`${e.slice(0, 40)}\` is more than a name or a member path; bind it through a variable first` };
    let before = sql + texts[k]; let after = texts[k + 1];
    const quoted = /'$/.test(before) && /^'/.test(after);
    if (quoted) { before = before.slice(0, -1); texts[k + 1] = after = after.slice(1); }
    else if (/['%_]$/.test(before) || /^['%_]/.test(after)) return { refused: `\`${e}\` is part of a longer quoted text (a LIKE pattern or a concatenated literal); build that text in a variable and bind the variable` };
    else if (!((AFTER_COMPARISON.test(before) || (/[,(]\s*$/.test(before) && inValueList(before))) && VALUE_ENDS.test(after))) {
      return { refused: `\`${e}\` does not stand where SQL takes a value (a column, a table or a sort key cannot be a bound parameter); check it against a fixed list of names` };
    }
    args.push(e);
    sql = before + (style === '$n' ? `$${args.length}` : style);
  }
  sql += texts[exprs.length];
  return { sql, args };
}

// Read a JavaScript template literal starting at the backtick at `tick`. Null when it nests a string or another template.
function readTemplate(text, tick) {
  const texts = []; const exprs = []; let cur = ''; let i = tick + 1;
  while (i < text.length) {
    const c = text[i];
    if (c === '\\') return null;
    if (c === '`') { texts.push(cur); return { end: i, texts, exprs }; }
    if (c === '$' && text[i + 1] === '{') {
      const close = text.indexOf('}', i + 2);
      if (close < 0) return null;
      const e = text.slice(i + 2, close);
      if (/[`'"{]/.test(e)) return null;
      texts.push(cur); exprs.push(e); cur = ''; i = close + 1; continue;
    }
    cur += c; i++;
  }
  return null;
}

// ── Reading a statement expression ──────────────────────────────────────────────────────────────────────────────────────
// A statement can be written four ways besides a template literal or an f-string passed straight to the call: joined with
// "+", built with Python's "%" or ".format()", or held in a variable that the call then names. Each reader returns the same
// thing, the literal pieces and the expressions between them, or null when the text is not exactly that form. Nothing is
// evaluated, and an escape, a nested quote or an expression more complex than a name is a refusal, as before.
const skipWs = (text, i) => { while (i < text.length && /[ \t]/.test(text[i])) i++; return i; };
const skipWsNl = (text, i) => { while (i < text.length && /\s/.test(text[i])) i++; return i; };

// A plain quoted string at "pos" (' or ", or a Python triple quote when "triple" is allowed). Null on an escape.
function readQuoted(text, pos, triple) {
  const q = text[pos];
  if (q !== '"' && q !== "'") return null;
  const tq = triple && text.startsWith(q.repeat(3), pos) ? q.repeat(3) : q;
  const from = pos + tq.length; const end = text.indexOf(tq, from);
  if (end < 0) return null;
  const value = text.slice(from, end);
  if (value.includes('\\') || (tq.length === 1 && value.includes('\n'))) return null;
  return { value, end: end + tq.length - 1, quote: tq };
}
// A name or member path at "pos": returns where it ends, or -1.
function readName(text, pos) {
  const m = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\d+\])*/.exec(text.slice(pos, pos + 200));
  return m ? pos + m[0].length - 1 : -1;
}
// "<string> + <name> + <string> ..." starting at pos. At least one string and one name, never two names in a row.
function readConcat(text, pos, triple) {
  const texts = ['']; const exprs = []; let i = pos; let lastWas = null; let quote = null; let strings = 0;
  for (;;) {
    const s = readQuoted(text, i, triple);
    if (s) { if (lastWas === 'str') return null; texts[texts.length - 1] += s.value; quote = quote || s.quote; strings++; lastWas = 'str'; i = s.end + 1; }
    else { const e = readName(text, i); if (e < 0 || lastWas === 'name') return null; exprs.push(text.slice(i, e + 1)); texts.push(''); lastWas = 'name'; i = e + 1; }
    const j = skipWsNl(text, i);
    if (text[j] !== '+' || text[j + 1] === '+' || text[j + 1] === '=') { return strings && exprs.length ? { texts, exprs, end: i - 1, quote } : null; }
    i = skipWsNl(text, j + 1);
  }
}
// The top-level, comma-separated names of "(a, b.c)" or a single bare name, starting at pos. Returns { exprs, end }.
function readNameList(text, pos) {
  if (text[pos] !== '(') { const e = readName(text, pos); return e < 0 ? null : { exprs: [text.slice(pos, e + 1)], end: e }; }
  const exprs = []; let i = skipWsNl(text, pos + 1);
  while (text[i] !== ')') {
    const e = readName(text, i); if (e < 0) return null;
    exprs.push(text.slice(i, e + 1)); i = skipWsNl(text, e + 1);
    if (text[i] === ',') i = skipWsNl(text, i + 1); else if (text[i] !== ')') return null;
  }
  return exprs.length ? { exprs, end: i } : null;
}
function splitOn(value, marker) { const texts = value.split(marker); return texts; }

// The statement expression that starts at "pos" in JavaScript: a template literal or a concatenation.
function readJsStatement(text, pos) {
  if (text[pos] === '`') { const tpl = readTemplate(text, pos); return tpl ? { texts: tpl.texts, exprs: tpl.exprs, end: tpl.end, write: (sql) => '`' + sql + '`' } : { refused: 'the statement text nests a string, a template or an escape that cannot be rewritten safely' }; }
  const c = readConcat(text, pos, false);
  if (c) return { texts: c.texts, exprs: c.exprs, end: c.end, write: (sql) => (sql.includes(c.quote) ? '`' + sql + '`' : c.quote + sql + c.quote) };
  return null;
}
// The same in Python: an f-string (one line or triple-quoted), a concatenation, "text" % values, or "text".format(values).
function readPyStatement(text, pos) {
  if ((text[pos] === 'f' || text[pos] === 'F') && (text[pos + 1] === '"' || text[pos + 1] === "'")) {
    const s = readQuoted(text, pos + 1, true);
    if (!s || /\{\{|\}\}/.test(s.value) || (s.quote.length === 1 && s.value.includes(s.quote))) return { refused: 'the f-string holds an escape, a doubled brace or its own quote character and cannot be rewritten safely' };
    const texts = []; const exprs = []; let cur = '';
    for (let i = 0; i < s.value.length; i++) {
      if (s.value[i] === '{') {
        const close = s.value.indexOf('}', i);
        if (close < 0) return { refused: 'an unbalanced brace in the f-string' };
        const e = s.value.slice(i + 1, close);
        if (/[!:{'"]/.test(e)) return { refused: '`' + e.slice(0, 40) + '` carries a conversion, a format or a nested string; bind it through a variable first' };
        texts.push(cur); exprs.push(e); cur = ''; i = close; continue;
      }
      cur += s.value[i];
    }
    texts.push(cur);
    return { texts, exprs, end: s.end, write: (sql) => s.quote + sql + s.quote };
  }
  const s = readQuoted(text, pos, true);
  if (!s) return null;
  const after = skipWs(text, s.end + 1);
  // "text" % name  /  "text" % (a, b)
  if (text[after] === '%' && text[after + 1] !== '=') {
    const list = readNameList(text, skipWs(text, after + 1));
    if (!list || text[list.end + 1] === '(' || text[list.end + 1] === '[') return { refused: 'the values after % are more than names; bind them through variables first' };
    const texts = splitOn(s.value, '%s');
    if (texts.some((x) => x.includes('%'))) return { refused: 'the statement uses a % directive other than %s, which cannot be turned into a placeholder safely' };
    if (texts.length - 1 !== list.exprs.length) return { refused: 'the number of %s directives does not match the number of values' };
    return { texts, exprs: list.exprs, end: list.end, write: (sql) => s.quote + sql + s.quote };
  }
  // "text".format(a, b) with {} or {0} fields only
  if (text.startsWith('.format(', s.end + 1)) {
    const list = readNameList(text, s.end + '.format'.length + 1);
    if (!list) return { refused: 'the arguments of .format() are more than positional names; bind them through variables first' };
    const texts = []; const exprs = []; let cur = ''; let auto = 0; let numbered = false;
    for (let i = 0; i < s.value.length; i++) {
      if (s.value[i] === '{') {
        const close = s.value.indexOf('}', i); if (close < 0) return { refused: 'an unbalanced brace in the format string' };
        const field = s.value.slice(i + 1, close);
        if (field === '' ? numbered : (/^\d+$/.test(field) && auto > 0)) return { refused: 'the format string mixes automatic and numbered fields, which Python itself rejects' };
        if (/^\d+$/.test(field)) numbered = true;
        const idx = field === '' ? auto++ : /^\d+$/.test(field) ? Number(field) : -1;
        if (idx < 0 || idx >= list.exprs.length) return { refused: 'the format string uses a named or out-of-range field; bind the values through variables first' };
        texts.push(cur); exprs.push(list.exprs[idx]); cur = ''; i = close; continue;
      }
      if (s.value[i] === '}') return { refused: 'an unbalanced brace in the format string' };
      cur += s.value[i];
    }
    texts.push(cur);
    return { texts, exprs, end: list.end, write: (sql) => s.quote + sql + s.quote };
  }
  const c = readConcat(text, pos, true);
  if (c) return { texts: c.texts, exprs: c.exprs, end: c.end, write: (sql) => c.quote + sql + c.quote };
  return null;
}

const proposal = (finding, patched, args, style, extraNote) => ({ disposition: 'proposed', ruleId: RULE, purpose: 'sql-parameter-binding', patch: { [finding.file]: patched }, scope: { line: finding.line, otherOccurrencesLeftAlone: 0 }, requiredObligations: deterministic_fix_sql_OBLIGATIONS,
  notes: [`${args.length} value(s) moved into bound parameters (${style === '$n' ? '$1..' : style} placeholders)`, ...(extraNote ? [extraNote] : [])],
  compatibility: 'a value that was spliced in as SQL text (a list, a fragment) is now sent as one value; check callers that relied on that' });

// A statement held in a variable: "const sql = <statement>; db.query(sql)". Decidable only when the name is assigned once, a
// few lines above the call, and used nowhere else: then the assignment becomes the constant text and the call gets the values.
function variableStatement(content, callArgPos, read, declBefore) {
  const nameEnd = readName(content, callArgPos);
  if (nameEnd < 0) return null;
  const name = content.slice(callArgPos, nameEnd + 1);
  if (!/^[A-Za-z_$][\w$]*$/.test(name) || content[skipWsNl(content, nameEnd + 1)] !== ')') return null;
  const uses = [...content.matchAll(new RegExp('(?<![\\w$.])' + name.replace(/[$]/g, '\\$') + '(?![\\w$])', 'g'))];
  if (uses.length !== 2) return { refused: 'the statement is held in `' + name + '`, which is assigned or used in more than one other place; bind the values where the text is built' };
  const at = uses[0].index;
  const lineStart = content.lastIndexOf('\n', at - 1) + 1;
  const eq = /^[ \t]*=(?!=)[ \t]*/.exec(content.slice(at + name.length, at + name.length + 40));
  if (at >= callArgPos || !declBefore.test(content.slice(lineStart, at)) || !eq) return { refused: 'where `' + name + '` is assigned its statement text' };
  if (content.slice(at, callArgPos).split('\n').length > 25) return { refused: 'the statement text of `' + name + '` is built too far from the call to be sure nothing changes it in between' };
  const exprPos = at + name.length + eq[0].length;
  const st = read(content, exprPos);
  if (!st) return { refused: 'the text assigned to `' + name + '` is not a form that can be rewritten (a template, an f-string, a concatenation or a format call)' };
  if (st.refused) return st;
  return { ...st, exprPos, nameEnd, name, lineStart };
}

// WHEN THE VALUES ARE READ. A template literal or an f-string reads its values where the text is built; a bound parameter list
// written at the call reads them where the statement runs. Between the two a value can be reassigned or the object holding it
// mutated (`name = 'bob'`, `user.name = ...`, any call that might do either), and the repaired statement would then send other
// values than the original did. So the values are snapshotted where the text is built: a new list right after the assignment,
// holding exactly the interpolated expressions in order, and the call passes that list. Nothing runs between the original
// evaluation point and the snapshot. Refused (needs-review) when the list's name is already taken or the assignment is followed
// on its line by anything but a statement end or a comment.
function snapshotPatch(content, st, sql, values, lang) {
  const listName = lang === 'py' ? `${st.name}_params` : `${st.name}Params`;
  if (new RegExp('(?<![\\w$])' + listName.replace(/[$]/g, '\\$') + '(?![\\w$])').test(content)) return { refused: 'a name for the snapshot of the values (`' + listName + '` is already used in the file); bind the values where the text is built by hand' };
  let eol = content.indexOf('\n', st.end + 1); if (eol < 0) eol = content.length;
  const tail = content.slice(st.end + 1, eol);
  const indent = /^[ \t]*/.exec(content.slice(st.lineStart))[0];
  const decl = lang === 'py' ? `${listName} = ${values}` : `const ${listName} = ${values};`;
  let at; let insert;
  if (lang === 'py' ? /^[ \t]*(?:#.*)?$/.test(tail) : /^[ \t]*;?[ \t]*(?:\/\/.*)?$/.test(tail)) { at = eol; insert = `\n${indent}${decl}`; }
  else {
    const semi = /^[ \t]*;/.exec(tail);
    if (!semi) return { refused: 'what follows the statement text of `' + st.name + '` on its line, so the values cannot be snapshotted where the text is built' };
    at = st.end + 1 + semi[0].length; insert = ` ${decl}${lang === 'py' ? ';' : ''}`;
  }
  if (at > st.nameEnd) return { refused: 'where to snapshot the values of `' + st.name + '` before the call' };
  return { patched: content.slice(0, st.exprPos) + st.write(sql) + content.slice(st.end + 1, at) + insert + content.slice(at, st.nameEnd + 1) + ', ' + listName + content.slice(st.nameEnd + 1), listName };
}
const SNAPSHOT_NOTE = (name, list) => 'the statement text assigned to `' + name + '` was made constant; its values are read into `' + list + '` where the text was built, as the original read them, and the call binds that list';

function jsFix(finding, content) {
  const lines = content.split('\n');
  const start = lines.slice(0, finding.line - 1).join('\n').length + (finding.line > 1 ? 1 : 0);
  const lineText = lines[finding.line - 1] || '';
  const calls = [...lineText.matchAll(/\.\s*(?:query|execute|all|get|run|each)\s*\(\s*/g)];
  if (calls.length !== 1) return deterministic_fix_sql_review(calls.length ? 'which of the statement calls on the line the finding names' : 'the statement is not a template literal passed directly to query/execute/all/get/run/each on the reported line');
  const argPos = start + calls[0].index + calls[0][0].length;
  const style = jsPlaceholder(content);
  let st = readJsStatement(content, argPos); let viaVariable = null;
  if (!st) {
    viaVariable = variableStatement(content, argPos, readJsStatement, /(?:^|[;{}\s])(?:const|let|var)\s+$/);
    if (!viaVariable) return deterministic_fix_sql_review('the statement is not a template literal passed directly to query/execute/all/get/run/each on the reported line');
    st = viaVariable;
  }
  if (st.refused) return deterministic_fix_sql_review(st.refused);
  if (!st.exprs.length) return na('the statement has no interpolation');
  if (!style) return deterministic_fix_sql_review('which database driver the file uses (none, or more than one placeholder style, is imported), so the placeholder form is unknown');
  const b = bindInterpolations(st.texts.slice(), st.exprs, style);
  if (b.refused) return deterministic_fix_sql_review(b.refused);
  const values = '[' + b.args.join(', ') + ']';
  if (viaVariable) {
    const snap = snapshotPatch(content, st, b.sql, values, 'js');
    if (snap.refused) return deterministic_fix_sql_review(snap.refused);
    return proposal(finding, snap.patched, b.args, style, SNAPSHOT_NOTE(st.name, snap.listName));
  }
  const rest = content.slice(st.end + 1);
  if (!/^\s*\)/.test(rest)) return deterministic_fix_sql_review('the call already passes other arguments; merge the values into its existing parameter list by hand');
  return proposal(finding, content.slice(0, argPos) + st.write(b.sql) + ', ' + values + rest, b.args, style);
}

function pyFix(finding, content) {
  const lines = content.split('\n');
  const start = lines.slice(0, finding.line - 1).join('\n').length + (finding.line > 1 ? 1 : 0);
  const lineText = lines[finding.line - 1] || '';
  const calls = [...lineText.matchAll(/\.\s*execute\s*\(\s*/g)];
  if (calls.length !== 1) return deterministic_fix_sql_review('the statement is not a single-line f-string passed as the only argument of execute() on the reported line');
  const argPos = start + calls[0].index + calls[0][0].length;
  let st = readPyStatement(content, argPos); let viaVariable = null;
  if (!st) {
    viaVariable = variableStatement(content, argPos, readPyStatement, /^[ \t]*$/);
    if (!viaVariable) return deterministic_fix_sql_review('the statement is not a single-line f-string passed as the only argument of execute() on the reported line');
    st = viaVariable;
  }
  if (st.refused) return deterministic_fix_sql_review(st.refused);
  if (!st.exprs.length) return na('the statement has no interpolation');
  const driver = pyPlaceholder(content, finding.line);
  if (driver.refused) return deterministic_fix_sql_review(driver.refused);
  const style = driver.style;
  if (style === '%s' && st.texts.some((x) => x.includes('%'))) return deterministic_fix_sql_review('the statement text holds a percent sign, which this driver reads as a placeholder; double it and bind the values by hand');
  const b = bindInterpolations(st.texts.slice(), st.exprs, style);
  if (b.refused) return deterministic_fix_sql_review(b.refused);
  const tuple = b.args.length === 1 ? '(' + b.args[0] + ',)' : '(' + b.args.join(', ') + ')';
  if (viaVariable) {
    const snap = snapshotPatch(content, st, b.sql, tuple, 'py');
    if (snap.refused) return deterministic_fix_sql_review(snap.refused);
    return proposal(finding, snap.patched, b.args, style, SNAPSHOT_NOTE(st.name, snap.listName));
  }
  const rest = content.slice(st.end + 1);
  if (!/^\s*\)/.test(rest)) return deterministic_fix_sql_review('the call already passes other arguments; merge the values into its existing parameter list by hand');
  return proposal(finding, content.slice(0, argPos) + st.write(b.sql) + ', ' + tuple + rest, b.args, style);
}

/** The plan for a SQL-injection finding, or null when the finding is not one or the file is not JavaScript, TypeScript or Python. */
function planSqlFix(finding, content) {
  const cwe = String(finding.cwe || ''), fam = String(finding.family || '');
  if (!/CWE-89\b/.test(cwe) && !/^sql.?injection/i.test(fam)) return null;
  const js = deterministic_fix_sql_JS_EXT.test(finding.file), py = deterministic_fix_sql_PY_EXT.test(finding.file);
  if (!js && !py) return null;
  if (!Number.isInteger(finding.line) || finding.line < 1) return deterministic_fix_sql_review('the line of the statement call');
  return js ? jsFix(finding, content) : pyFix(finding, content);
}

;// ./src/posture/deterministic-fix.js
// Deterministic fix synthesis: for the narrow set of cases where the right transformation is decidable from the code itself, produce a
// full-file replacement from the current file content. No LLM, no guessing. Every patch is still gated by the central verifier before
// anything writes it.
//
// Verified-remediation PRD FR-01 (GAP-01). The weak-hash rule used to accept CWE-916 and swap md5/sha1 for sha256 everywhere in the file.
// For a password that is the wrong mechanism (a fast hash is not a password KDF), and for a checksum another system recomputes it breaks
// compatibility. So the transformation is now chosen by the PURPOSE of the one operation the finding names:
//
//   password-storage                 a salted password KDF (scrypt, which Node's crypto and Python's hashlib ship) PLUS a verify function
//                                    that still accepts the legacy format and says when to rehash, and the file's comparisons of the old
//                                    hash rewritten to call it. Only for a recognised shape; anything else is needs-review.
//   non-password-integrity           a SHA-256 substitution at that one call site, and only when nothing marks the digest as persisted or
//                                    compared with a stored value.
//   signature, protocol-compatibility, externally-persisted-identifier, unknown
//                                    no automatic transformation: needs-review, with the missing facts named.
//
// Purpose comes from the enclosing function (name, parameters, body) and the statement itself, never from the file name or the CWE.
// A CWE-916 finding is a claim that the hash protects a password; it is checked against the code like any other signal and never by
// itself selects a fast-hash swap.
//
// Edits are scoped to the operation at the finding's line. Every other similar token in the file is left alone.
//
// planDeterministicFix returns the decision (patch or needs-review, purpose, scope, required obligations); synthesizeDeterministicPatch is
// the legacy entry point and returns { patch, ruleId, ... } or null, so a needs-review case is never mistaken for a fix.






const deterministic_fix_JS_EXT = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i;
const deterministic_fix_PY_EXT = /\.py$/i;
const JAVA_EXT = /\.java$/i;

// One weak-hash call per language, with enough structure to locate exactly one operation.
const WEAK_CALL = {
  js: /\bcreateHash\s*\(\s*(['"`])(md5|sha1)\1\s*\)/gi,
  py: /\bhashlib\s*\.\s*(md5|sha1)\s*\(/g,
  java: /\bMessageDigest\s*\.\s*getInstance\s*\(\s*"(MD5|SHA-?1)"\s*\)/gi,
};
const langOf = (file) => (deterministic_fix_JS_EXT.test(file) ? 'js' : deterministic_fix_PY_EXT.test(file) ? 'py' : JAVA_EXT.test(file) ? 'java' : null);

const PASSWORD = /\b(?:\w*_)?(?:pass(?:word|wd|phrase)?|pwd|pw|credential)s?(?:_\w*)?\b|(?:[a-z](?:Pass(?:word|wd|phrase)?|Pwd|Credential)s?\b)|\bhash_?pw\b/i;
const SIGNATURE = /\b(?:hmac|createHmac|sign(?:ature)?|verify_?sig\w*|mac)\b/i;
const PROTOCOL = /Content-MD5|\bETag\b|\betag\b|\bs3\b|webdav|\bgit\b|Sec-WebSocket|258EAFA5|oauth|HMAC-SHA1|\b[th]otp\b|WWW-Authenticate|\bdigest auth|\blegacy\b|\bcompat\w*|\binterop\w*|\bwire\b|\bprotocol\b|\brfc\s*\d+/i;
const PERSIST = /\b(?:save|insert|update|upsert|store|persist|write\w*|db|database|redis|cache_?key|filename|file_?name|path|url|primary_?key|uuid|guid|\.set\s*\(|==|===|!=|!==|equals\s*\(|compare\w*)\b|==|!=/i;
const INTEGRITY = /\b(?:checksum|integrity|fingerprint|dedup\w*|content_?hash|digest_?of|hash_?of|cache|memo\w*|bucket|shard|etag)\b/i;

/** Text of the innermost symbol enclosing `line`, its name and parameters; the file when nothing encloses it. */
function enclosing(content, file, line) {
  const lang = langOf(file);
  const syms = lang === 'js' ? ((0,patch_scope/* jsSymbols */.fA)(content, file) || []) : lang === 'py' ? (0,patch_scope/* pySymbols */.nY)(content) : (0,patch_scope/* heuristicSymbols */.wN)(content);
  const fns = syms.filter((s) => line >= s.start && line <= s.end && s.kind !== 'class').sort((a, b) => (a.end - a.start) - (b.end - b.start));
  const lines = content.split('\n');
  if (!fns.length) return { name: null, text: lines[line - 1] || '', start: line, end: line, header: '' };
  const s = fns[0];
  return { name: s.name, text: lines.slice(s.start - 1, s.end).join('\n'), start: s.start, end: s.end, header: lines[s.start - 1] || '' };
}

/**
 * Classify the purpose of the weak-hash operation at `line`.
 * @returns {{purpose:string, signals:string[], missingFacts:string[]}}
 */
function classifyHashPurpose(content, file, line) {
  const ctx = enclosing(content, file, line);
  const stmt = content.split('\n')[line - 1] || '';
  const signals = [];
  const where = `${ctx.name || ''}\n${ctx.header}\n${stmt}`;
  const password = PASSWORD.test(where) || (PASSWORD.test(ctx.text) && /\bhash\w*|digest/i.test(ctx.name || ''));
  if (password) signals.push(`password vocabulary in ${ctx.name ? `the enclosing function ${ctx.name}` : 'the statement'}`);
  if (SIGNATURE.test(where)) signals.push('signature or MAC vocabulary');
  if (PROTOCOL.test(ctx.text)) signals.push('a protocol or compatibility marker in the enclosing code');
  // persistence: the digest is compared with something or written somewhere in the same function
  // the hash API's own chain (.update / .digest / .hexdigest) is not persistence
  const chainless = (t) => t.replace(/\.\s*(?:update|digest|hexdigest)\s*\(/g, '.(');
  const persisted = PERSIST.test(chainless(ctx.text.replace(stmt, ''))) || PERSIST.test(chainless(stmt.replace(WEAK_CALL[langOf(file)] || /$^/, '')));
  if (persisted) signals.push('the digest is compared, stored or used as an identifier in the enclosing code');
  const integrity = INTEGRITY.test(where) || INTEGRITY.test(ctx.text);
  if (integrity) signals.push('integrity or cache vocabulary');
  if (password) return { purpose: 'password-storage', signals, missingFacts: [] };
  if (SIGNATURE.test(where)) return { purpose: 'signature', signals, missingFacts: ['which verifier checks this signature, and whether it can move to HMAC-SHA-256 or a modern signature scheme at the same time'] };
  if (PROTOCOL.test(ctx.text)) return { purpose: 'protocol-compatibility', signals, missingFacts: ['whether the peer or protocol accepts a different digest algorithm', 'whether both sides can be changed together'] };
  if (integrity && !persisted) return { purpose: 'non-password-integrity', signals, missingFacts: [] };
  if (persisted) return { purpose: 'externally-persisted-identifier', signals, missingFacts: ['where the digest is stored or compared, and how existing stored values are migrated or recomputed'] };
  return { purpose: 'unknown', signals, missingFacts: ['what the digest protects (password storage, integrity check, signature or identifier)', 'whether any stored value or external system depends on the current algorithm'] };
}

// Locate the weak call to edit: the one on the finding's line; without a line, the only one in the file.
function locateWeakCall(content, file, line) {
  const lang = langOf(file); if (!lang) return { error: 'no weak-hash transformation for this file type' };
  const re = new RegExp(WEAK_CALL[lang].source, WEAK_CALL[lang].flags);
  const hits = [];
  for (const m of content.matchAll(re)) hits.push({ index: m.index, text: m[0], line: content.slice(0, m.index).split('\n').length, algo: (m[2] || m[1]).toLowerCase() });
  if (!hits.length) return { error: 'the weak hash call is not literally present' };
  const onLine = Number.isInteger(line) ? hits.filter((h) => h.line === line) : hits;
  if (onLine.length === 1) return { hit: onLine[0], lang, others: hits.length - 1 };
  if (!onLine.length) return { error: `no weak hash call on line ${line}`, ambiguous: false };
  return { error: `${onLine.length} weak hash calls ${Number.isInteger(line) ? `on line ${line}` : 'in the file and no line to choose one'}`, ambiguous: true };
}

const swapAt = (content, hit, replacement) => content.slice(0, hit.index) + replacement + content.slice(hit.index + hit.text.length);
function sha256Call(hit, lang) {
  if (lang === 'js') return hit.text.replace(/(md5|sha1)/i, 'sha256');
  if (lang === 'py') return hit.text.replace(/(md5|sha1)/, 'sha256');
  return hit.text.replace(/"(?:MD5|SHA-?1)"/i, '"SHA-256"');
}

// ── Password-storage recipes ─────────────────────────────────────────────────────────────────────────────────────────────────────────
// Recognised shape (Python): `def NAME(PARAM):` whose body is a single `return hashlib.md5(PARAM.encode(...)).hexdigest()`, found and
// rewritten on the syntax tree (python-edit.js planPythonPasswordMigration).
// Recognised shape (JS): `function NAME(PARAM) { return crypto.createHash('md5').update(PARAM).digest('hex'); }`, or the arrow/assigned
// equivalent. Anything else (a salt or pepper composed into the input, several statements, bytes output) is needs-review: the legacy
// verifier must recompute the old value EXACTLY, and the recipe only does that for the shape it understands.
const JS_SHAPE = /^([ \t]*)(?:(?:export\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{\s*return\s+|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*(?:\{\s*return\s+)?)([A-Za-z_$][\w$]*)\s*\.\s*createHash\s*\(\s*(['"`])(md5|sha1)\7\s*\)\s*\.\s*update\s*\(\s*([A-Za-z_$][\w$]*)\s*(?:,\s*(['"`])utf-?8\10\s*)?\)\s*\.\s*digest\s*\(\s*(['"`])hex\11\s*\)\s*;?\s*(\}\s*;?)?[ \t]*\n/m;

function rewriteComparisons(content, name, verify, lang) {
  // NAME(x) == y, y == NAME(x), and the negations; JS also === and !==. Arguments are simple expressions (no nested parentheses).
  const arg = lang === 'py' ? '[A-Za-z_][\\w.\\[\\]\'"]*' : '[A-Za-z_$][\\w$.\\[\\]\'"]*';
  const eq = lang === 'py' ? '(==|!=)' : '(===?|!==?)';
  const notOf = (op, call) => (/!/.test(op) ? (lang === 'py' ? `not ${call}` : `!${call}`) : call);
  let n = 0;
  let out = content.replace(new RegExp(`\\b${name}\\s*\\(\\s*(${arg})\\s*\\)\\s*${eq}\\s*(${arg})`, 'g'), (_, a, op, b) => { n++; return notOf(op, `${verify}(${a}, ${b})`); });
  out = out.replace(new RegExp(`(${arg})\\s*${eq}\\s*\\b${name}\\s*\\(\\s*(${arg})\\s*\\)`, 'g'), (_, b, op, a) => { n++; return notOf(op, `${verify}(${a}, ${b})`); });
  return { out, n };
}

// Remaining uses of NAME( after the rewrite that are not a definition, an assignment or a return of a NEW hash.
function unrecognisedUses(content, name, lang) {
  const lines = content.split('\n'); const bad = [];
  lines.forEach((l, i) => {
    if (!new RegExp(`\\b${name}\\s*\\(`).test(l) || /^\s*(?:#|\/\/|\*)/.test(l)) return;
    if (lang === 'py' ? new RegExp(`^\\s*def\\s+${name}\\b`).test(l) : new RegExp(`\\bfunction\\s+${name}\\b|\\b(?:const|let|var)\\s+${name}\\s*=`).test(l)) return;
    if (new RegExp(`(?:(?:^|[\\s(,])(?:[\\w.\\[\\]'"]+\\s*=(?!=)|return)|:)\\s*(?:await\\s+)?${name}\\s*\\(`).test(l)) return; // stored or returned: writes the new format
    if (new RegExp(`(?:exports\\.\\w+|module\\.exports)\\s*=|export\\s*\\{[^}]*\\b${name}\\b`).test(l)) return;
    bad.push(i + 1);
  });
  return bad;
}

function passwordRecipe(content, file, finding, opts = {}) {
  const lang = langOf(file);
  const facts = [];
  if (lang === 'py') return planPythonPasswordMigration(content, finding, opts);
  if (lang === 'js') {
    const m = content.match(JS_SHAPE);
    if (!m) return { missingFacts: ['the password hash is not the single-statement `return crypto.createHash(<md5|sha1>).update(<param>).digest(\'hex\')` shape the recipe can migrate exactly'] };
    const [whole, ind, fnName, fnParam, constName, constParam, cryptoId, , algo, updated] = m;
    const name = fnName || constName; const param = fnParam || constParam;
    if (updated !== param) return { missingFacts: [`the hash input (${updated}) is not the function parameter (${param}); the legacy value cannot be recomputed exactly`] };
    if (/\bfunction\s+verifyPassword\b|\bverifyPassword\s*=|\bpasswordNeedsRehash\b/.test(content)) return { missingFacts: ['the file already defines verifyPassword or passwordNeedsRehash; merging two verifiers needs review'] };
    const b = `${ind}  `;
    const repl = [
      `${ind}// Password storage uses a salted, memory-hard KDF (scrypt). Stored format: scrypt$N$r$p$<salt hex>$<key hex>.`,
      `${ind}function ${name}(${param}) {`,
      `${b}const salt = ${cryptoId}.randomBytes(16);`,
      `${b}const key = ${cryptoId}.scryptSync(String(${param}), salt, 32, { N: 16384, r: 8, p: 1 });`,
      `${b}return \`scrypt$16384$8$1$\${salt.toString('hex')}$\${key.toString('hex')}\`;`,
      `${ind}}`,
      '',
      `${ind}// New format: recompute with the stored parameters. Legacy format: the previous unsalted ${algo} hex digest, still accepted so`,
      `${ind}// existing accounts can log in; passwordNeedsRehash tells the caller to store ${name}(${param}) afterwards.`,
      `${ind}function verifyPassword(${param}, stored) {`,
      `${b}if (typeof stored !== 'string') return false;`,
      `${b}if (stored.startsWith('scrypt$')) {`,
      `${b}  const parts = stored.split('$');`,
      `${b}  if (parts.length !== 6) return false;`,
      `${b}  const [, n, r, p, saltHex, keyHex] = parts;`,
      `${b}  let key;`,
      `${b}  try { key = ${cryptoId}.scryptSync(String(${param}), Buffer.from(saltHex, 'hex'), keyHex.length / 2, { N: Number(n), r: Number(r), p: Number(p) }); } catch { return false; }`,
      `${b}  const want = Buffer.from(keyHex, 'hex');`,
      `${b}  return want.length === key.length && ${cryptoId}.timingSafeEqual(key, want);`,
      `${b}}`,
      `${b}const legacy = Buffer.from(${cryptoId}.createHash('${algo}').update(String(${param})).digest('hex'));`,
      `${b}const want = Buffer.from(stored);`,
      `${b}return legacy.length === want.length && ${cryptoId}.timingSafeEqual(legacy, want);`,
      `${ind}}`,
      '',
      `${ind}function passwordNeedsRehash(stored) {`,
      `${b}return !(typeof stored === 'string' && stored.startsWith('scrypt$'));`,
      `${ind}}`,
      '',
    ].join('\n');
    const MARK = '\u0000AS_RECIPE\u0000';
    const cmp = rewriteComparisons(content.replace(whole, MARK), name, 'verifyPassword', 'js');
    const bad = unrecognisedUses(cmp.out, name, 'js');
    let out = cmp.out.replace(MARK, () => repl);
    if (bad.length) return { missingFacts: [`${name}() is used on line(s) ${bad.join(', ')} in a way the recipe cannot classify as storing a new hash or checking a password`] };
    // export the two new functions wherever the hash function is exported, CommonJS style
    if (new RegExp(`module\\.exports\\s*=\\s*\\{[^}]*\\b${name}\\b`).test(out)) out = out.replace(new RegExp(`(module\\.exports\\s*=\\s*\\{[^}]*\\b${name}\\b)`), '$1, verifyPassword, passwordNeedsRehash');
    else if (new RegExp(`exports\\.${name}\\s*=`).test(out)) out += '\nexports.verifyPassword = verifyPassword;\nexports.passwordNeedsRehash = passwordNeedsRehash;\n';
    facts.push(`${cmp.n} comparison(s) of ${name}() rewritten to verifyPassword`);
    return { patch: out, recipe: 'password-kdf-scrypt-js', notes: facts, entry: { hash: name, verify: 'verifyPassword', needsRehash: 'passwordNeedsRehash' } };
  }
  return { missingFacts: ['no password-KDF migration recipe for this language; a person must choose the framework password API and the legacy-verification path'] };
}

// The obligations a deterministic repair must pass before it is more than a proposal. Registered kinds only (see repair/contracts.js).
const deterministic_fix_OBLIGATIONS = {
  'password-storage': ['password-legacy-login-preserved', 'password-new-format-written', 'password-wrong-rejected', 'rescan-original-absent'],
  'non-password-integrity': ['rescan-original-absent', 'project-tests'],
  tls: ['tls-trusted-endpoint-accepted', 'tls-untrusted-endpoint-rejected', 'rescan-original-absent'],
  'prototype-key-guard': ['rescan-original-absent', 'project-tests'],
};

/**
 * @returns {{disposition:'proposed'|'needs-review'|'not-applicable', ruleId:string|null, patch?:Record<string,string>, purpose?:string,
 *   signals?:string[], missingFacts?:string[], scope?:{line:number, otherOccurrencesLeftAlone:number}, recipe?:string,
 *   requiredObligations?:string[], notes?:string[]}}
 */
function planDeterministicFix(finding, fileContent, opts = {}) {
  if (!finding || typeof fileContent !== 'string' || !finding.file) return { disposition: 'not-applicable', ruleId: null };
  const cwe = String(finding.cwe || '');
  const fam = String(finding.family || '');
  const weakHash = /CWE-(?:327|328|916|759|760)\b/.test(cwe) || /weak.?(?:hash|crypto)|password.?hash/i.test(fam);
  if (weakHash) {
    // Python: the call is found on the syntax tree (aliases and from-imports included) and the swap is a span edit (python-edit.js).
    const pyLoc = langOf(finding.file) === 'py' ? locatePythonWeakHash(fileContent, finding.line) : null;
    if (pyLoc && pyLoc.unavailable) return { disposition: 'needs-review', ruleId: 'weak-hash', edit: 'syntax-tree', missingFacts: [`${pyLoc.error}; Python repairs are syntax-tree edits and are not made without the parser`] };
    const loc = pyLoc ? (pyLoc.call ? { hit: { line: pyLoc.call.line }, lang: 'py', others: 0 } : { error: pyLoc.error, ambiguous: pyLoc.ambiguous }) : locateWeakCall(fileContent, finding.file, finding.line);
    if (loc.error && !loc.ambiguous) return { disposition: 'not-applicable', ruleId: 'weak-hash', reason: loc.error };
    if (loc.error) return { disposition: 'needs-review', ruleId: 'weak-hash', missingFacts: [`which weak hash call the finding names (${loc.error})`] };
    const cls = classifyHashPurpose(fileContent, finding.file, loc.hit.line);
    if (cls.purpose === 'password-storage') {
      const r = passwordRecipe(fileContent, finding.file, finding, opts);
      if (!r.patch) return { disposition: 'needs-review', ruleId: 'weak-hash-password-kdf', purpose: cls.purpose, signals: cls.signals, missingFacts: r.missingFacts, ...(langOf(finding.file) === 'py' ? { edit: 'syntax-tree' } : {}) };
      return { disposition: 'proposed', ruleId: 'weak-hash-password-kdf', recipe: r.recipe, purpose: cls.purpose, signals: cls.signals, patch: { [finding.file]: r.patch }, scope: { line: loc.hit.line, otherOccurrencesLeftAlone: loc.others }, requiredObligations: deterministic_fix_OBLIGATIONS['password-storage'], entry: r.entry, notes: r.notes, ...(r.edit ? { edit: r.edit, grammar: r.grammar } : {}) };
    }
    // CWE-916 is a password claim: if the code does not bear it out, no fast-hash swap is a completed password repair.
    if (/CWE-(?:916|759|760)\b/.test(cwe)) return { disposition: 'needs-review', ruleId: 'weak-hash', purpose: cls.purpose, signals: cls.signals, missingFacts: ['the finding says this hash stores a password (CWE-916) but the code does not show which value is the password; a fast hash is never a password repair', ...cls.missingFacts] };
    if (cls.purpose === 'non-password-integrity' && pyLoc) {
      const sw = pythonSha256Patch(fileContent, pyLoc, opts);
      if (sw.error) return { disposition: 'needs-review', ruleId: 'weak-hash-sha256', edit: 'syntax-tree', purpose: cls.purpose, signals: cls.signals, missingFacts: [sw.error] };
      return { disposition: 'proposed', ruleId: 'weak-hash-sha256', edit: 'syntax-tree', purpose: cls.purpose, signals: cls.signals, patch: { [finding.file]: sw.patch }, scope: { line: loc.hit.line, otherOccurrencesLeftAlone: 0 }, grammar: sw.grammar, requiredObligations: deterministic_fix_OBLIGATIONS['non-password-integrity'] };
    }
    if (cls.purpose === 'non-password-integrity') {
      return { disposition: 'proposed', ruleId: 'weak-hash-sha256', purpose: cls.purpose, signals: cls.signals, patch: { [finding.file]: swapAt(fileContent, loc.hit, sha256Call(loc.hit, loc.lang)) }, scope: { line: loc.hit.line, otherOccurrencesLeftAlone: loc.others }, requiredObligations: deterministic_fix_OBLIGATIONS['non-password-integrity'] };
    }
    return { disposition: 'needs-review', ruleId: 'weak-hash', purpose: cls.purpose, signals: cls.signals, missingFacts: cls.missingFacts };
  }
  const tls = /CWE-295\b/.test(cwe) || /tls.?no.?verify|cert.?(?:none|verify)/i.test(fam);
  if (tls) {
    const lang = langOf(finding.file);
    if (lang === 'py') return planPythonTlsFix(finding, fileContent, opts);
    const re = lang === 'js' ? /(\brejectUnauthorized\s*:\s*)false\b/g : lang === 'py' ? /(\bverify\s*=\s*)False\b/g : null;
    if (!re) return { disposition: 'not-applicable', ruleId: 'tls-verify-on', reason: 'no TLS transformation for this file type' };
    const hits = [...fileContent.matchAll(re)].map((m) => ({ index: m.index, text: m[0], line: fileContent.slice(0, m.index).split('\n').length }));
    if (!hits.length) return { disposition: 'not-applicable', ruleId: 'tls-verify-on', reason: 'verification is not literally disabled' };
    const pick = Number.isInteger(finding.line) ? hits.filter((h) => h.line === finding.line) : (hits.length === 1 ? hits : []);
    if (pick.length !== 1) return { disposition: 'needs-review', ruleId: 'tls-verify-on', missingFacts: [`which disabled-verification setting the finding names (${hits.length} in the file${Number.isInteger(finding.line) ? `, ${pick.length} on line ${finding.line}` : ''})`] };
    const h = pick[0];
    const on = h.text.replace(/false$/, 'true').replace(/False$/, 'True');
    // A private CA the code already declares (ca / cafile / verify=<path>) is kept as-is; the repair only turns verification back on.
    const lines = fileContent.split('\n');
    const near = lines.slice(Math.max(0, h.line - 6), h.line + 5).join('\n');
    const declaresCa = /\bca\s*:|\bcafile\b|\bcapath\b|NODE_EXTRA_CA_CERTS|REQUESTS_CA_BUNDLE|SSL_CERT_FILE/.test(near);
    return { disposition: 'proposed', ruleId: 'tls-verify-on', purpose: 'transport-authentication', patch: { [finding.file]: fileContent.slice(0, h.index) + on + fileContent.slice(h.index + h.text.length) }, scope: { line: h.line, otherOccurrencesLeftAlone: hits.length - 1 }, requiredObligations: deterministic_fix_OBLIGATIONS.tls, compatibility: declaresCa ? 'the declared CA next to the setting is preserved' : 'no private CA is declared next to the setting: an endpoint that relied on an unverified private certificate needs its CA declared (ca / verify=<bundle>), or the handshake obligation fails' };
  }
  // OS command through a shell in Python (CWE-78): the command becomes an argument list where the shell only split words.
  if ((/CWE-78\b/.test(cwe) || /command.?injection/i.test(fam)) && langOf(finding.file) === 'py') {
    const sh = planPythonShellFix(finding, fileContent, opts);
    if (sh.disposition !== 'not-applicable') return sh;
  }
  // Prototype pollution where the key enters through a loop (CWE-1321): refuse the three keys that reach the prototype, at the top of
  // the loop body. Decidable only when the finding names a block-bodied `for (const k in o) {` or `for (const k of Object.keys(o)) {`
  // header: the guard is one statement, it changes nothing for any other key, and it is the form the structural detector reads as fixed.
  const protoKey = /CWE-1321\b/.test(cwe) || /prototype.?pollution/i.test(fam);
  if (protoKey) {
    if (langOf(finding.file) !== 'js') return { disposition: 'not-applicable', ruleId: 'prototype-key-guard', reason: 'no prototype-key transformation for this file type' };
    if (!Number.isInteger(finding.line)) return { disposition: 'needs-review', ruleId: 'prototype-key-guard', missingFacts: ['the line where the key enters'] };
    const lines = fileContent.split('\n');
    const head = lines[finding.line - 1] || '';
    // The declaration is optional: `for (name in options) {` with `name` declared at the top of the function is the same loop.
    const m = /^([ \t]*)for\s*\(\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s+(in|of)\s+(.+)\)\s*\{\s*$/.exec(head);
    if (!m) return { disposition: 'needs-review', ruleId: 'prototype-key-guard', missingFacts: ['the key does not enter through a block-bodied for..in or for..of header on the reported line (a callback, a split path or a single-statement loop needs a reviewed edit)'] };
    if (m[3] === 'of' && !/^\s*(?:Object\s*\.\s*(?:keys|getOwnPropertyNames)|Reflect\s*\.\s*ownKeys)\s*\(/.test(m[4])) return { disposition: 'needs-review', ruleId: 'prototype-key-guard', missingFacts: ['whether the for..of variable is a property key (the iterable is not Object.keys, Object.getOwnPropertyNames or Reflect.ownKeys)'] };
    const key = m[2];
    const next = lines.slice(finding.line, finding.line + 4).join('\n');
    if (/__proto__/.test(next)) return { disposition: 'not-applicable', ruleId: 'prototype-key-guard', reason: 'the loop body already tests the key' };
    const body = lines.slice(finding.line).find((l) => l.trim() !== '') || '';
    const bodyIndent = /^[ \t]*/.exec(body)[0];
    const indent = bodyIndent.length > m[1].length ? bodyIndent : m[1] + '  ';
    const guard = indent + "if (" + key + " === '__proto__' || " + key + " === 'constructor' || " + key + " === 'prototype') continue;";
    const patched = [...lines.slice(0, finding.line), guard, ...lines.slice(finding.line)].join('\n');
    return { disposition: 'proposed', ruleId: 'prototype-key-guard', purpose: 'object-key-validation', patch: { [finding.file]: patched }, scope: { line: finding.line, otherOccurrencesLeftAlone: 0 }, requiredObligations: deterministic_fix_OBLIGATIONS['prototype-key-guard'], notes: ['keys named __proto__, constructor and prototype are skipped; every other key is handled as before'] };
  }
  // Incomplete encoding and prefix checks (deterministic-fix-encode.js): each is selected by what the finding says it is, then checked
  // against the reported line.
  const enc = planEncodeFix(finding, fileContent);
  if (enc) return enc;
  // Runtime API misuses with a one-edit correct form (deterministic-fix-api.js).
  const api = planApiPitfallFix(finding, fileContent);
  if (api) return api;
  // SQL text built from values (deterministic-fix-sql.js): bind them, where the driver and the positions are decidable.
  const sql = planSqlFix(finding, fileContent);
  if (sql) return sql;
  // A Python file operation on a joined path (python-edit.js): a component-wise containment check before it.
  if (langOf(finding.file) === 'py' && (/CWE-22\b/.test(cwe) || /path.?traversal/i.test(fam))) {
    const pc = planPythonPathContainment(finding, fileContent, opts);
    if (pc.disposition !== 'not-applicable') return pc;
  }
  return { disposition: 'not-applicable', ruleId: null };
}

/** Legacy entry point: the patch when the plan is a proposal, else null. A needs-review plan never reads as a fix. */
function synthesizeDeterministicPatch(finding, fileContent, opts = {}) {
  try {
    const plan = planDeterministicFix(finding, fileContent, opts);
    if (plan.disposition !== 'proposed' || !plan.patch) return null;
    return { patch: plan.patch, ruleId: plan.ruleId, purpose: plan.purpose, scope: plan.scope, requiredObligations: plan.requiredObligations, ...(plan.recipe ? { recipe: plan.recipe } : {}) };
  } catch { return null; }
}


/***/ },

/***/ 96768
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   hd: () => (/* binding */ countPatchBounds)
/* harmony export */ });
/* unused harmony exports renderFixPlan, emitFixPlanFile, shouldEmitFixPlan */
/* unused harmony import specifier */ var fs;
/* unused harmony import specifier */ var path;
/* unused harmony import specifier */ var statePath;
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(75663);
/* harmony import */ var _state_dir_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(31174);
/* harmony import */ var _fix_patch_scope_js__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(11106);
// Fix-plan emission for patches that exceed the safe-auto-apply bounds.
//
// PRD FR-FIX-1: a generated patch must touch ≤ 3 files and change ≤ 100 LoC.
// FR-FIX-3: when those bounds are exceeded, emit a "fix plan" — a numbered
// set of steps with file/line anchors — instead of an applyable patch.
//
// This module:
//   - countPatchBounds(patch) → { files, loc, exceedsBounds }
//   - renderFixPlan(finding, opts) → markdown string
//   - emitFixPlanFile(scanRoot, finding, opts) → path to .agentic-security/fix-plans/<stableId>.md






const MAX_FILES = 3;
const MAX_LOC   = 100;

// `patch` is a map { [file]: newContent } OR a unified-diff style string.
// We accept the map form (what fix-verify uses) and the {file, replacement}
// form (what apply_fix uses).
function countPatchBounds(patch, originalContents = {}) {
  if (!patch) return { files: 0, loc: 0, exceedsBounds: false };
  // GAP-03: the size comes from the one patch-scope computation (a real line diff), never from |lines(after) - lines(before)|, which
  // measured a 150-line rewrite as 0. `loc` is the edited-line count; `scope` carries additions, deletions, ranges and touched symbols.
  let after = null;
  if (typeof patch === 'object' && !patch.replacement && !patch.code) after = patch;
  else if (patch.replacement && patch.file) after = { [patch.file]: patch.replacement };
  if (!after) return { files: 0, loc: 0, exceedsBounds: false };
  const before = Object.fromEntries(Object.keys(after).map((f) => [f, originalContents[f] ?? null]));
  const scope = (0,_fix_patch_scope_js__WEBPACK_IMPORTED_MODULE_3__/* .computePatchScope */ .oL)({ before, after, bounds: { maxFiles: MAX_FILES, maxEditedLines: MAX_LOC } });
  return { ...(0,_fix_patch_scope_js__WEBPACK_IMPORTED_MODULE_3__/* .legacyBounds */ .ni)(scope), scope };
}

// Render a markdown fix plan for a finding. The plan emits anchored steps
// the engineer (or another Claude Code turn) can follow to implement the
// architectural change manually.
function renderFixPlan(finding, opts = {}) {
  const { reason = 'patch-exceeds-bounds', bounds = null } = opts;
  const head = `# Fix plan: ${finding.vuln || 'finding'}\n\n`;
  const meta = [
    `**Stable ID:**  \`${finding.stableId || '(none)'}\``,
    `**Severity:**   ${finding.severity || '?'}`,
    `**CWE:**        ${finding.cwe || '(unmapped)'}`,
    `**File:**       \`${finding.file || '?'}:${finding.line || '?'}\``,
    `**Confidence:** ${finding.confidence ?? '?'}`,
    `**Reason:**     ${reason}${bounds ? ` (touches ${bounds.files} files, Δ ${bounds.loc} LoC)` : ''}`,
  ].join('  \n') + '\n\n';

  const why = `## What this finding is\n\n${finding.description || finding.snippet || '(no description)'}\n\n`;

  const remediation = typeof finding.remediation === 'string'
    ? finding.remediation
    : (finding.fix?.description || '(no remediation text on the finding)');

  // Anchored steps — for non-architectural findings, this is a 3-step skeleton.
  // The caller can elaborate by passing opts.steps[].
  const steps = Array.isArray(opts.steps) && opts.steps.length ? opts.steps : [
    {
      title: `Locate the affected code`,
      anchor: `${finding.file || '?'}:${finding.line || '?'}`,
      detail: 'Open the file at the cited line and read ±10 lines of surrounding code so you understand the data flow.',
    },
    {
      title: `Apply the per-rule remediation`,
      anchor: null,
      detail: remediation,
    },
    {
      title: `Re-scan to confirm the finding is gone`,
      anchor: null,
      detail: 'Run `/scan` then check that the finding with the stable ID above is no longer present. If it persists, the patch did not address the root cause.',
    },
    {
      title: `Run the project linter on the touched files`,
      anchor: null,
      detail: 'eslint / ruff / golangci-lint / checkstyle as appropriate. The auto-fixer also runs this gate before applying.',
    },
  ];

  let body = '## Steps\n\n';
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    body += `${i + 1}. **${s.title}**`;
    if (s.anchor) body += `  \n   _Anchor:_ \`${s.anchor}\``;
    if (s.detail) body += `  \n   ${s.detail.split('\n').join('\n   ')}`;
    body += '\n\n';
  }

  const footer = `---\n_Generated by agentic-security. After implementing the steps, run \`/scan\` and (when clean) commit. To clear this plan, delete this file._\n`;
  return head + meta + why + body + footer;
}

// Write a fix-plan markdown file to .agentic-security/fix-plans/.
// Returns the absolute path of the written file, or null on error.
function emitFixPlanFile(scanRoot, finding, opts = {}) {
  if (!scanRoot || !finding) return null;
  const dir = statePath(scanRoot, 'fix-plans');
  try { fs.mkdirSync(dir, { recursive: true }); } catch { return null; }
  const id = finding.stableId || finding.id || `unknown-${Date.now().toString(36)}`;
  const fp = path.join(dir, `${id}.md`);
  try {
    fs.writeFileSync(fp, renderFixPlan(finding, opts));
    return fp;
  } catch { return null; }
}

// Decide whether a finding warrants a fix-plan instead of an applyable patch.
// Used by /fix-style flows. Returns the bounds so the caller can decide.
function shouldEmitFixPlan(finding, patch, originalContents) {
  const bounds = countPatchBounds(patch, originalContents);
  return { ...bounds, recommendsFixPlan: bounds.exceedsBounds };
}


/***/ },

/***/ 818
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   formatFixProof: () => (/* binding */ formatFixProof),
/* harmony export */   verifyFixWithProof: () => (/* binding */ verifyFixWithProof)
/* harmony export */ });
/* harmony import */ var _states_js__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(12090);
/* harmony import */ var _orchestrator_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(3740);
/* harmony import */ var _runner_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(23081);
/* harmony import */ var _reproducer_js__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(37055);
// Verified remediation, extended with exploit replay. This EXTENDS the fix-verify vocabulary (`verifiedFull`,
// `degradedLegs`); it does not define a competing meaning of "verified".
//
//   1. pre-patch: the original exploit must be EXPLOIT_CONFIRMED (3/3 + independent replay) on the unpatched code;
//   2. the candidate patch is overlaid on the imported sources and the SAME exploit is replayed;
//   3. the patched replay must COMPLETE in every attempt and the oracle must not fire in any: BLOCKED.
//      An attempt that did not complete (timeout, build failure, no environment) is inconclusive, never "blocked";
//   4. static legs (re-scan, lint, tests, honesty) come from `verifyFix`, passed in so they are not re-implemented;
//   5. FIX_VERIFIED only when 1-4 hold and the static verification had no degraded leg.





async function verifyFixWithProof({ finding, reproducer, files, scanRoot, revision = null, policy = {}, staticVerification = null, siblings = null, siblingSearchTruncated = [], signal, deps = {} } = {}) {
  const t0 = Date.now();
  const attemptFn = deps.attemptFn ?? _runner_js__WEBPACK_IMPORTED_MODULE_2__/* .runAttempt */ .Tm;
  const patchHash = (0,_reproducer_js__WEBPACK_IMPORTED_MODULE_3__/* .sha256 */ .sc)((0,_reproducer_js__WEBPACK_IMPORTED_MODULE_3__/* .canonicalize */ .dw)(files || {}));
  const legs = { prePatch: null, postPatch: null, regression: staticVerification ? { ok: !!staticVerification.ok, verifiedFull: !!staticVerification.verifiedFull } : { status: 'not-run' }, rescan: staticVerification?.rescan ?? { status: 'not-run' } };
  const out = (extra) => ({ schema: 'agentic-security/fix-proof', version: 1, findingId: finding?.stableId ?? finding?.id ?? null, patchHash, reproducerDigest: (0,_reproducer_js__WEBPACK_IMPORTED_MODULE_3__/* .reproducerDigest */ .we)(reproducer), legs, durationMs: Date.now() - t0, ...extra });

  const pre = await (0,_orchestrator_js__WEBPACK_IMPORTED_MODULE_1__/* .proveFinding */ .kO)({ finding, revision, reproducer, policy, signal, deps, sourceRoot: scanRoot });
  legs.prePatch = { state: pre.state, outcome: pre.outcome, completeness: pre.completeness };
  if (pre.state !== 'EXPLOIT_CONFIRMED') {
    return out({ state: pre.state, verified: false, completeness: 'INCOMPLETE', incompleteStep: 'pre-patch-exploit', reason: `the original exploit was not confirmed before the patch (${pre.outcome}); a fix cannot be proven against an exploit that does not reproduce` });
  }

  const attempts = Math.max(1, Math.min(10, policy.attempts ?? 3));
  const results = [];
  for (let i = 0; i < attempts; i++) {
    if (signal?.aborted) break;
    results.push(await attemptFn(structuredClone(reproducer), { limits: { timeoutMs: policy.timeoutMs }, signal, sourceRoot: scanRoot, overlay: files, requireContainer: policy.requireContainer, force: policy.force }));
  }
  const completed = results.filter((r) => r.status === 'completed' && !r.oracle?.inconclusive);
  const fired = completed.filter((r) => r.oracle?.fired).length;
  legs.postPatch = { attempts: results.length, completed: completed.length, exploitSucceeded: fired, statuses: results.map((r) => r.status) };

  if (fired > 0) return out({ state: 'EXPLOIT_CONFIRMED', verified: false, completeness: 'FULL', incompleteStep: 'post-patch-exploit', reason: 'the exploit still succeeds against the patched code' });
  if (completed.length < results.length || results.length === 0) {
    return out({ state: 'EXPLOIT_CONFIRMED', verified: false, completeness: 'INCOMPLETE', incompleteStep: 'post-patch-replay', reason: 'the patched replay did not complete in every attempt, so the patch is not shown to block the exploit' });
  }
  let state = (0,_states_js__WEBPACK_IMPORTED_MODULE_0__/* .advance */ .np)('EXPLOIT_CONFIRMED', 'FIX_REPLAY_BLOCKED').state;

  const degraded = [];
  if (!staticVerification) degraded.push('static-verification-not-run');
  else {
    if (!staticVerification.ok) return out({ state, verified: false, completeness: 'FULL', incompleteStep: 'static-verification', reason: `exploit blocked, but static verification failed: ${staticVerification.rescan?.reason || 'a leg failed'}` });
    for (const d of staticVerification.degradedLegs || []) degraded.push(d);
  }
  const lowAssurance = pre.environment?.assurance === 'lower';
  if (lowAssurance) degraded.push('lower-assurance-local-confinement');
  const siblingCount = Array.isArray(siblings) ? siblings.length : null;
  if (siblingCount === null) degraded.push('sibling-search-not-run');
  else if (siblingCount > 0) degraded.push(`sibling-exposures:${siblingCount}`);
  if (siblingCount !== null && siblingSearchTruncated?.length) degraded.push('sibling-search-incomplete');

  const full = degraded.length === 0;
  // Same split as fix-verify: `ok` (nothing that ran failed) earns FIX_VERIFIED; `completeness` says whether anything was skipped.
  if (staticVerification && staticVerification.ok) state = (0,_states_js__WEBPACK_IMPORTED_MODULE_0__/* .advance */ .np)(state, 'FIX_VERIFIED').state;
  return out({ state, verified: state === 'FIX_VERIFIED', completeness: full ? 'FULL' : 'DEGRADED', degradedLegs: degraded, siblings: siblings ?? null });
}

function formatFixProof(r) {
  const L = r.legs || {};
  return [
    `Pre-patch exploit: ${L.prePatch?.state === 'EXPLOIT_CONFIRMED' ? 'PASS' : 'NOT CONFIRMED'}`,
    `Post-patch exploit: ${!L.postPatch ? 'NOT RUN' : L.postPatch.exploitSucceeded > 0 ? 'STILL SUCCEEDS' : L.postPatch.completed === L.postPatch.attempts ? 'BLOCKED' : 'INCONCLUSIVE'}`,
    `Regression tests: ${L.regression?.status === 'not-run' ? 'not run' : L.regression?.verifiedFull ? 'PASS' : L.regression?.ok ? 'PASS (degraded)' : 'FAIL'}`,
    `Security rescan: ${L.rescan?.ok === true ? 'PASS' : L.rescan?.status === 'not-run' ? 'not run' : 'FAIL'}`,
    `Completeness: ${r.completeness}${r.degradedLegs?.length ? ` (${r.degradedLegs.join('; ')})` : ''}`,
    '',
    `Evidence: ${r.state}${r.verified ? '' : ` (not verified: ${r.reason || r.incompleteStep || 'degraded'})`}`,
  ].join('\n');
}


/***/ },

/***/ 25099
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   findSiblings: () => (/* binding */ findSiblings)
/* harmony export */ });
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var node_path__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(75663);
/* harmony import */ var _rule_compiler_proposal_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(47838);
/* harmony import */ var _state_dir_js__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(31174);
// Sibling-exposure search for a verified fix (PRD 1, requirement 6, step 8: "look for equivalent sibling exposures").
//
// A fix that closes one instance of a flaw says nothing about the same shape written somewhere else. This finds candidates two ways,
// and reports where each came from:
//   * `scan`       other findings from the last scan with the same weakness or title (what the engine already believes);
//   * `structural` other places in the repository whose line has the SAME SHAPE as the vulnerable line: the vulnerable line is
//                  generalized (call names kept, strings and other identifiers become classes) by the rule compiler's own
//                  generalizer and searched across the source files. This finds copies the engine did not flag.
// The result is a list of CANDIDATES for a person to look at, not a verdict that each one is exploitable. Bounded in files, bytes,
// matches and time; a bound that is hit is reported (`truncated`), because "no siblings found" must never mean "stopped looking".





const SOURCE_EXT = /\.(?:js|mjs|cjs|jsx|ts|tsx|py|rb|php|java|kt|go|rs|cs|c|cc|cpp|h|hpp|sh|swift|scala)$/i;
const SKIP = new Set(['.git', 'node_modules', 'dist', 'build', 'vendor', _state_dir_js__WEBPACK_IMPORTED_MODULE_3__/* .STATE_DIR_NAME */ .Ky, 'coverage', '__pycache__']);
const SIBLING_LIMITS = Object.freeze({ maxFiles: 5000, maxFileBytes: 512 * 1024, maxMatches: 100, budgetMs: 8000 });

const sameSpot = (a, b) => node_path__WEBPACK_IMPORTED_MODULE_1__["default"].resolve(a) === node_path__WEBPACK_IMPORTED_MODULE_1__["default"].resolve(b);

/**
 * @param {object} o
 * @param {string} o.root           repository root
 * @param {{file: string, line: number, id?: string, cwe?: string, vuln?: string}} o.finding
 * @param {object[]} [o.scanFindings] findings from the last scan
 * @returns {{siblings: object[], truncated: string[], pattern: string|null}}
 */
function findSiblings({ root, finding, scanFindings = [], limits = SIBLING_LIMITS, now = Date.now }) {
  const out = []; const seen = new Set(); const truncated = [];
  const add = (s) => { const k = `${s.file}:${s.line ?? ''}`; if (!seen.has(k)) { seen.add(k); out.push(s); } };
  for (const x of scanFindings) {
    if (!x || x.id === finding.id || x.stableId === finding.stableId && finding.stableId) continue;
    if (x.file === finding.file && x.line === finding.line) continue;
    if ((finding.cwe && x.cwe === finding.cwe) || (finding.vuln && x.vuln === finding.vuln)) add({ source: 'scan', file: x.file, line: x.line ?? null, id: x.id ?? null });
  }
  let pattern = null;
  let line = '';
  try {
    const abs = node_path__WEBPACK_IMPORTED_MODULE_1__["default"].resolve(root, finding.file);
    line = (node_fs__WEBPACK_IMPORTED_MODULE_0__["default"].readFileSync(abs, 'utf8').split('\n')[finding.line - 1] ?? '').trim();
  } catch { /* the flagged file is gone; only the scan-based siblings are available */ }
  if (line.length >= 8) {
    pattern = (0,_rule_compiler_proposal_js__WEBPACK_IMPORTED_MODULE_2__/* .generalizeLine */ .Ry)(line);
    let rx = null;
    try { rx = new RegExp(pattern); } catch { rx = null; }
    if (rx) {
      const deadline = now() + limits.budgetMs; let files = 0; let matches = 0;
      const base = node_fs__WEBPACK_IMPORTED_MODULE_0__["default"].realpathSync(root);
      const walk = (dir) => {
        if (truncated.length) return;
        let ents = [];
        try { ents = node_fs__WEBPACK_IMPORTED_MODULE_0__["default"].readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)); } catch { return; }
        for (const e of ents) {
          if (truncated.length) return;
          if (SKIP.has(e.name) || e.isSymbolicLink()) continue;
          const p = node_path__WEBPACK_IMPORTED_MODULE_1__["default"].join(dir, e.name);
          if (e.isDirectory()) { walk(p); continue; }
          if (!e.isFile() || !SOURCE_EXT.test(e.name)) continue;
          if (++files > limits.maxFiles) { truncated.push(`file limit (${limits.maxFiles})`); return; }
          if (now() > deadline) { truncated.push('time budget'); return; }
          let text; try { const st = node_fs__WEBPACK_IMPORTED_MODULE_0__["default"].statSync(p); if (st.size > limits.maxFileBytes) continue; text = node_fs__WEBPACK_IMPORTED_MODULE_0__["default"].readFileSync(p, 'utf8'); } catch { continue; }
          const lines = text.split('\n');
          for (let i = 0; i < lines.length; i++) {
            if (lines[i].length > 2000 || !rx.test(lines[i].trim())) continue;
            const rel = node_path__WEBPACK_IMPORTED_MODULE_1__["default"].relative(base, node_fs__WEBPACK_IMPORTED_MODULE_0__["default"].realpathSync(p));
            if (sameSpot(node_path__WEBPACK_IMPORTED_MODULE_1__["default"].resolve(base, rel), node_path__WEBPACK_IMPORTED_MODULE_1__["default"].resolve(base, finding.file)) && i + 1 === finding.line) continue;
            add({ source: 'structural', file: rel, line: i + 1, text: lines[i].trim().slice(0, 160) });
            if (++matches >= limits.maxMatches) { truncated.push(`match limit (${limits.maxMatches})`); return; }
          }
        }
      };
      walk(base);
    }
  }
  return { siblings: out, truncated, pattern };
}


/***/ },

/***/ 78218
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   loadFreshLineageGraph: () => (/* binding */ loadFreshLineageGraph),
/* harmony export */   loadSignedGraph: () => (/* binding */ loadSignedGraph)
/* harmony export */ });
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var _posture_state_dir_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(31174);
/* harmony import */ var _posture_integrity_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(71130);
// graph-loader.js — Milestone 3, sub-project Server, increment 1.
//
// Reads and VERIFIES the `.agentic-security/lineage-graph.json` artifact
// before `explore` is allowed to serve a single byte of it. Reuses
// `posture/integrity.js`'s `verifyLastScan` DIRECTLY (per the plan and the
// root CLAUDE.md's own instruction) — this module does not implement any
// signature comparison of its own. `verifyLastScan` already uses
// `crypto.timingSafeEqual` internally.
//
// Loaded ONCE at server startup (see bin/agentic-security.js's cmdExplore)
// and held in memory for the life of the process — this is a read-only,
// single-scan-snapshot server; a change to the graph on disk mid-session is
// out of scope for this increment (threat-model doc's own "P0 is
// read-only" framing).





/**
 * @param {string} scanRoot
 * @returns {{ok:true, graph:object} | {ok:false, reason:'missing'|'unsigned'|'tampered'|'malformed'|'wrong-revision', message:string}}
 *
 * Four, and only four, distinct failure reasons — each with its own clear
 * message so an operator knows exactly what to do next:
 *   - 'missing'  — no lineage-graph.json at all. Run a scan with
 *                  AGENTIC_SECURITY_LINEAGE_DEEP=1 first.
 *   - 'unsigned' — the graph exists but its .sig sibling does not
 *                  (verifyLastScan returns null). Refuse to serve an
 *                  unverifiable graph.
 *   - 'tampered' — the graph exists and has a .sig, but the signature does
 *                  not match the body (verifyLastScan returns false). The
 *                  file was modified after signing, or signed under a
 *                  different install key.
 *   - 'malformed' — the body passed signature verification but is not
 *                  valid JSON. Should not happen from a normal scan; the
 *                  file may be corrupted on disk after signing.
 */
function loadSignedGraph(scanRoot, { expectRevision = null } = {}) {
  const graphPath = (0,_posture_state_dir_js__WEBPACK_IMPORTED_MODULE_1__.statePath)(scanRoot, 'lineage-graph.json');
  const sigPath = graphPath + '.sig';

  if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(graphPath)) {
    return {
      ok: false,
      reason: 'missing',
      message: `No lineage graph found at ${graphPath}. Run a scan with AGENTIC_SECURITY_LINEAGE_DEEP=1 first (e.g. \`AGENTIC_SECURITY_LINEAGE_DEEP=1 agentic-security scan\`), then re-run \`agentic-security explore\`.`,
    };
  }

  let body;
  try {
    body = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(graphPath, 'utf8');
  } catch (e) {
    return {
      ok: false,
      reason: 'missing',
      message: `Lineage graph found at ${graphPath} but could not be read: ${e && e.message ? e.message : e}.`,
    };
  }

  const verified = (0,_posture_integrity_js__WEBPACK_IMPORTED_MODULE_2__/* .verifyLastScan */ .Ef)(body, sigPath);
  if (verified === null) {
    return {
      ok: false,
      reason: 'unsigned',
      message: `Lineage graph at ${graphPath} has no signature file (${sigPath} is missing). Refusing to serve an unverifiable graph. Re-run the scan (AGENTIC_SECURITY_LINEAGE_DEEP=1) to regenerate both files together.`,
    };
  }
  if (verified === false) {
    return {
      ok: false,
      reason: 'tampered',
      message: `Lineage graph at ${graphPath} FAILED signature verification — its contents do not match ${sigPath}. The file may have been modified after the scan, or signed under a different install key. Refusing to serve a tampered graph. Re-run the scan to regenerate it.`,
    };
  }

  let graph;
  try {
    graph = JSON.parse(body);
  } catch (e) {
    return {
      ok: false,
      reason: 'malformed',
      message: `Lineage graph at ${graphPath} passed signature verification but is not valid JSON (${e && e.message ? e.message : e}). This should not happen from a normal scan — the file may be corrupted. Re-run the scan to regenerate it.`,
    };
  }

  // GA-03.7 (0.195.26): wrong-revision refusal. A caller that knows which
  // revision it expects (`dataflow view --expect-revision`) gets a graph
  // only when the graph records that revision; a graph that records none
  // cannot prove it and is refused for the same reason, never served on
  // the hope that it matches.
  if (expectRevision) {
    const have = graph && graph.scope && graph.scope.revision ? graph.scope.revision.commit : null;
    if (have !== expectRevision) {
      return {
        ok: false,
        reason: 'wrong-revision',
        message: have
          ? `Lineage graph at ${graphPath} was built from revision ${have}, not the expected ${expectRevision}. Re-run the scan on the expected revision.`
          : `Lineage graph at ${graphPath} records no revision, so it cannot be shown to match the expected ${expectRevision}. Re-run the scan inside the repository (AGENTIC_SECURITY_LINEAGE_DEEP=1) so the graph records its revision.`,
      };
    }
  }
  return { ok: true, graph };
}

/**
 * Load .agentic-security/lineage-graph.json ONLY when it is genuinely
 * fresh for THIS scan — never merely because a file happens to exist on
 * disk. Shared by every caller that signs or narrates a graph:-derived
 * compliance claim (M4 sub-project 6c's final whole-branch review found
 * the identical staleness gap independently reachable from
 * `attest --obligations` AND `compliance --walkthrough`, and required
 * this predicate to live in exactly one place rather than being
 * copy-pasted per caller — a safety check that drifts between two
 * near-identical inline copies is worse than one shared bug).
 *
 * `.agentic-security/lineage-graph.json` is only rewritten when a scan
 * actually finishes building a graph (`if (scan.lineageGraph)` in
 * bin/agentic-security.js's persistence code) — an ordinary non-deep
 * rescan, or a deep scan whose lineage build fails, leaves whatever file
 * was there from an earlier successful deep scan untouched. Loading that
 * stale graph and joining it to the CURRENT scan's other data would let a
 * caller assert a graph-derived fact (e.g. "transit protected") about
 * code that has since changed.
 *
 * `enabled: true` in `scan.scanHealth.lineageAnalysis` does NOT by itself
 * mean the build succeeded — engine.js sets it the moment
 * AGENTIC_SECURITY_LINEAGE_DEEP=1 is read, before the build even starts,
 * and leaves it `true` even when the build later throws (only `failure`
 * gets set in that case). `requested && enabled` alone therefore still
 * accepts a stale graph after a failed rebuild — reproduced live via the
 * scan's own already-shipped fault-injection fixture
 * (test/lineage-fault-injection.test.js) before this `failure === null`
 * check was added.
 *
 * @param {string} scanRoot
 * @param {object} scan - the parsed last-scan.json for the CURRENT scan
 * @returns {{graph:object|null, fresh:boolean, loaded:ReturnType<typeof loadSignedGraph>}}
 *   `fresh` is true only when a signed graph loaded successfully AND this
 *   scan's own scanHealth confirms lineage analysis was requested,
 *   enabled, and did not fail. `graph` is `loaded.graph` when fresh, else
 *   `null` — never the stale file, even when one exists on disk.
 *   `loaded` is the raw `loadSignedGraph` result, so a caller can still
 *   distinguish "no file at all" from "a file exists but isn't fresh" for
 *   its own disclosure message.
 */
function loadFreshLineageGraph(scanRoot, scan) {
  const la = scan?.scanHealth?.lineageAnalysis;
  const requested = la?.requested === true;
  const enabled = la?.enabled === true;
  const failure = la?.failure ?? null;
  const loaded = loadSignedGraph(scanRoot);
  const fresh = loaded.ok && requested && enabled && failure === null;
  return { graph: fresh ? loaded.graph : null, fresh, loaded };
}


/***/ },

/***/ 84268
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   Yo: () => (/* binding */ handleScan),
/* harmony export */   Yu: () => (/* binding */ handleEdge),
/* harmony export */   d5: () => (/* binding */ handleNode),
/* harmony export */   fn: () => (/* binding */ handleGraph),
/* harmony export */   jg: () => (/* binding */ handleFlow),
/* harmony export */   rR: () => (/* binding */ handleQuery)
/* harmony export */ });
/* unused harmony export wrapResponse */
/* harmony import */ var _lineage_export_json_js__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(40859);
// routes.js — Milestone 3, sub-project Server, increment 1.
//
// Five pure GET-endpoint handlers, each `(graph, ...) -> {status, body}`.
// No req/res access anywhere in this file — that is what makes these
// handlers unit-testable without an HTTP layer at all. http-server.js is
// the only module that touches node:http and calls into these.
//
// Every response body is wrapped in `wrapResponse`, which adds the exact
// envelope fields PRD line 1326 names (quoted in the implementation plan):
// "base graph/snapshot digest, schema/extension versions, scope, coverage,
// limitations, and contributing canonical IDs."



/**
 * Shared response envelope. Maps PRD line 1326's required fields onto the
 * graph's own real fields:
 *   - digest              -> graph.graphId (the base graph/snapshot digest)
 *   - schemaVersion        -> graph.schemaVersion
 *   - extensions           -> graph.extensions (schema/extension versions —
 *                             today always `{}`; see schema.js)
 *   - scope                -> graph.scope
 *   - coverage              -> graph.coverage
 *   - limitations           -> graph.limitations
 *   - canonicalIds          -> see the design note below
 *
 * "contributing canonical IDs" design decision (disclosed per the plan):
 * for `handleScan`/`handleGraph`, which describe the WHOLE graph rather
 * than one entity, `canonicalIds` is `null` — the response body for
 * `handleGraph` already IS the full nodes/edges/flows arrays, so echoing
 * every id again here would be pure duplication with no informational
 * gain, and for a large graph would materially bloat the response for
 * zero benefit. For `handleNode`/`handleEdge`, `canonicalIds` is the
 * single id the response is about. For `handleFlow`, `canonicalIds` is
 * the flow's own id PLUS the node/edge ids that flow's evidence draws
 * from (source, sink, edgeIds) — a flow is a derived record referencing
 * several underlying entities, and naming all of them here is genuinely
 * useful metadata a client would otherwise have to re-derive from the
 * flow body itself.
 */
function wrapResponse(data, graph, { canonicalIds = null } = {}) {
  return {
    digest: graph?.graphId ?? null,
    schemaVersion: graph?.schemaVersion ?? null,
    extensions: graph?.extensions ?? {},
    scope: graph?.scope ?? null,
    coverage: graph?.coverage ?? null,
    limitations: graph?.limitations ?? [],
    canonicalIds,
    data,
  };
}

function _findById(list, id) {
  if (!Array.isArray(list)) return null;
  return list.find((item) => item && item.id === id) ?? null;
}

/** Scan/graph metadata — NOT the full node/edge arrays. */
function handleScan(graph) {
  const data = {
    schemaVersion: graph?.schemaVersion ?? null,
    graphId: graph?.graphId ?? null,
    generatedAt: graph?.generatedAt ?? null,
    scope: graph?.scope ?? null,
    scanHealth: graph?.scanHealth ?? null,
    coverage: graph?.coverage ?? null,
  };
  return { status: 200, body: wrapResponse(data, graph, { canonicalIds: null }) };
}

/** The full graph document, unfiltered. For a scoped/narrowed projection, use `handleQuery` (`POST /api/v1/query`, Milestone 5) below instead. */
function handleGraph(graph) {
  return { status: 200, body: wrapResponse(graph, graph, { canonicalIds: null }) };
}

/**
 * A deterministic typed projection query — Milestone 5's own
 * `POST /api/v1/query`, the S2 endpoint `handleGraph`'s own header
 * comment named and deferred. `filter` is the exact `{nodeIds, edgeIds}`
 * shape `dataflow export --filter`/`exportGraphJSON` already use — reused
 * via `_filterGraph`, never reimplemented. Final whole-branch review
 * finding: `undefined` (filter omitted entirely) returns the WHOLE graph,
 * identical to `handleGraph` — but `{}` (an empty, well-formed filter
 * object) is NOT the same thing, and does NOT mean "no restriction": both
 * `nodeIds`/`edgeIds` default to empty Sets inside `_filterGraph`, so `{}`
 * narrows the graph down to EMPTY node/edge/flow/dataElement arrays. A
 * caller that wants the whole graph must omit `filter` entirely, never
 * pass `{}` meaning "everything." A malformed filter is a 400, never a
 * thrown exception reaching the caller.
 */
function handleQuery(graph, filter) {
  const check = (0,_lineage_export_json_js__WEBPACK_IMPORTED_MODULE_0__.validateFilterShape)(filter);
  if (!check.valid) {
    return { status: 400, body: { error: check.error } };
  }
  return { status: 200, body: wrapResponse((0,_lineage_export_json_js__WEBPACK_IMPORTED_MODULE_0__/* ._filterGraph */ .e)(graph, filter), graph, { canonicalIds: null }) };
}

/** Look up one node by id. 404 with a clear body if not found. */
function handleNode(graph, id) {
  const node = _findById(graph?.nodes, id);
  if (!node) {
    return { status: 404, body: wrapResponse({ error: `node not found: ${id}` }, graph, { canonicalIds: [] }) };
  }
  return { status: 200, body: wrapResponse(node, graph, { canonicalIds: [id] }) };
}

/** Look up one edge by id. 404 with a clear body if not found. */
function handleEdge(graph, id) {
  const edge = _findById(graph?.edges, id);
  if (!edge) {
    return { status: 404, body: wrapResponse({ error: `edge not found: ${id}` }, graph, { canonicalIds: [] }) };
  }
  return { status: 200, body: wrapResponse(edge, graph, { canonicalIds: [id] }) };
}

/** Look up one flow by id. 404 with a clear body if not found. */
function handleFlow(graph, id) {
  const flow = _findById(graph?.flows, id);
  if (!flow) {
    return { status: 404, body: wrapResponse({ error: `flow not found: ${id}` }, graph, { canonicalIds: [] }) };
  }
  const contributing = new Set([id]);
  if (flow.source) contributing.add(flow.source);
  if (flow.sink) contributing.add(flow.sink);
  for (const eid of (flow.edgeIds || [])) contributing.add(eid);
  return { status: 200, body: wrapResponse(flow, graph, { canonicalIds: [...contributing] }) };
}


/***/ }

};
