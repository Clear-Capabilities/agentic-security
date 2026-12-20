import { blankComments } from './_comment-strip.js';
import { lexRuby, CODE, COMMAND } from './ruby-lex.js';
// Ruby-specific detectors. Targets Rails idioms and the eval-family methods
// that make Ruby code easy to compromise when fed untrusted input.
//
//   - User input into eval / instance_eval / class_eval / module_eval
//   - send / public_send with a user-controlled method name
//   - Marshal.load on user input
//   - YAML.load (not safe_load) on user input
//   - ERB.new(...).result on user input
//   - Open / `` (backtick) with user input (command injection)
//   - Rails: attributes = params (without strong_params)
//   - Open::URI.open(user_url) — SSRF
//   - File.read(params[...]) — path traversal

const RE = {
  evalFamily: /\b(?:eval|instance_eval|class_eval|module_eval)\s*\(?\s*(?:params|request|@\w+\.params|cookies|session)\b/g,
  send: /\.(?:send|public_send)\s*\(\s*(?:params|request|@\w+\.params)\b/g,
  marshalLoad: /\bMarshal\s*\.\s*load\s*\(\s*(?:params|request|@\w+\.params|cookies|session)\b/g,
  yamlUnsafe: /\bYAML\s*\.\s*load\s*\(\s*(?:params|request|@\w+\.params|cookies|session)\b/g,
  erbResult: /\bERB\.new\s*\(\s*(?:params|request|@\w+\.params)\b[^)]*\)\s*\.\s*result/g,
  backtick: /`[^`]*#\{[^}]*\b(?:params|request|@\w+\.params)\b[^}]*\}/g,
  systemUser: /\b(?:system|exec|Open3\.capture\d*|IO\.popen)\s*\(\s*[^)]*\b(?:params|request|@\w+\.params)\b/g,
  attributesEq: /\.\s*attributes\s*=\s*params\b(?!\s*\.permit)/g,
  openSsrf: /\b(?:open|URI\.open|URI\.parse\([^)]*\)\.read)\s*\(\s*(?:params|request|@\w+\.params)\b/g,
  fileRead: /\bFile\s*\.\s*(?:read|open|new|readlines)\s*\(\s*params\s*\[/g,
  // Structural (taint-independent): an ActiveRecord query or shell command
  // built with string interpolation (#{...}) or concat is the injection shape
  // regardless of whether the value is `params` or a local variable that came
  // from params — the existing rules above require the literal `params` token
  // on the sink line, which misses `name = params[:x]; where("... #{name}")`.
  sqlInjectionStructural: /\.(?:where|find_by_sql|having|order|group|joins|select|from|pluck|update_all|delete_all|exec_query|execute|select_all|select_value|find_by)\s*\(\s*(?:"[^"\n]*#\{|['"][^'"\n]*['"]\s*\+)/g,
  // cmdInjectionStructural is not a regex any more: see `_commandFindings` below, which reads command literals from the lexer
  // (a backtick inside a string, a heredoc body or a comment is text, not a subshell) and judges each interpolated value.
  // Structural path traversal: File/IO op whose path is built by interpolation
  // (#{...}) or concat. `File.read("/data/" + name)` routes through a local var
  // so the `params[`-on-sink fileRead rule misses it. Containment-guarded forms
  // (File.expand_path + start_with?) are dropped by engine.js dropGuardedFindings.
  pathTraversalStructural: /\b(?:File|IO)\s*\.\s*(?:read|open|new|readlines|binread|write|foreach)\s*\(\s*(?:"[^"\n]*#\{|['"][^'"\n]*['"]\s*\+)/g,
  // Structural deserialization (taint-independent): Marshal.load / YAML.load /
  // YAML.unsafe_load are unsafe on ANY non-trivial argument — the danger is the
  // sink, not the source. The `params`-on-sink marshalLoad/yamlUnsafe rules
  // above miss `data = request.body.read; Marshal.load(data)`. A bare string
  // literal arg (Marshal.load("...")) won't match (`\w` requires an identifier).
  deserStructural: /\bMarshal\s*\.\s*load\s*\(\s*[A-Za-z_@]\w*|\bYAML\s*\.\s*(?:load|unsafe_load)\s*\(\s*[A-Za-z_@]\w*/g,
};

function lineOf(raw, idx) { return raw.substring(0, idx).split('\n').length; }

// ── Where an interpolated value comes from ──────────────────────────────────
//
// "A process is invoked" and "an outside value controls it" are separate facts. The command rule reports the
// first only together with what it could establish about the second:
//   request    the value reads the request (params, cookies, headers): critical
//   external   the command line or standard input: high
//   unknown    a parameter or a value this file does not explain: medium
//   fixed      a literal, a constant bound to one, a path built from the script's own directory, a deployment
//              variable: low, reported as an observation with the evidence attached
//   sanitized  an integer conversion or a shell escape: not reported, recorded in the suppression ledger
const REQUEST_RE = /\b(?:params|request|cookies|session|headers)\b|@\w+\.params\b/;
const EXTERNAL_RE = /\bARGV\b|\bARGF\b|\bSTDIN\b|\$stdin\b|(?<![\w.])gets\b|\breadlines?\b/;
const SANITIZER_RE = /^(?:Integer|Float)\s*\(|^Shellwords\s*\.\s*(?:shell)?escape\s*\(|^Shellwords\s*\.\s*join\s*\(|\.\s*shellescape\s*(?:\(\s*\))?$|\.\s*to_i\s*(?:\(\s*\d*\s*\))?$|\.\s*to_f\s*$/;
const FIXED_ATOM_RE = /^(?:__dir__|__FILE__|__method__|Dir\.pwd|Rails\.root|Bundler\.root|RUBY_VERSION|RUBY_PLATFORM|\d[\d_.]*|:\w+|nil|true|false|"[^"#\\]*"|'[^'\\]*')$/;

function _splitArgsQuoted(text) {
  const out = []; let depth = 0, cur = '', q = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { cur += c; if (c === '\\') { cur += text[++i] || ''; } else if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; cur += c; continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    if (c === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

// The most recent `name = <rhs>` before `before` (an offset), read from comment-blanked text.
const ASSIGN_HEAD = '(?:^|[\\n;])[ \\t]*';
const ASSIGN_TAIL = '[ \\t]*(?:\\|\\|)?=(?![=~>])[ \\t]*([^\\n]*)';
function _assignmentBefore(code, name, before) {
  const re = new RegExp(ASSIGN_HEAD + name.replace(/[$@]/g, '\\$&') + ASSIGN_TAIL, 'g');
  let m, last = null;
  while ((m = re.exec(code)) && m.index < before) last = m[1].replace(/\s+(?:if|unless)\s.*$/, '').trim();
  return last;
}

/** @returns {{kind:'request'|'external'|'unknown'|'fixed'|'sanitized', detail:string}} */
function _originOf(expr, code, before, depth = 0) {
  const e = String(expr || '').trim();
  if (!e) return { kind: 'fixed', detail: 'empty' };
  if (SANITIZER_RE.test(e)) {
    const how = /Shellwords|shellescape/.test(e) ? 'shell escape' : 'numeric conversion';
    return { kind: 'sanitized', detail: `${how}: ${e.slice(0, 80)}` };
  }
  if (REQUEST_RE.test(e)) return { kind: 'request', detail: e.slice(0, 80) };
  if (EXTERNAL_RE.test(e)) return { kind: 'external', detail: e.slice(0, 80) };
  if (FIXED_ATOM_RE.test(e)) return { kind: 'fixed', detail: `fixed value: ${e.slice(0, 80)}` };
  if (/^ENV\s*(?:\[|\.fetch\s*\()/.test(e)) return { kind: 'fixed', detail: `deployment variable: ${e.slice(0, 80)}` };
  // a path built from fixed parts: File.join(__dir__, "bin"), File.expand_path("..", __dir__), Rails.root.join("bin", "tool")
  const call = /^(?:File\s*\.\s*(?:join|expand_path|dirname|basename|absolute_path)|Pathname\s*\.\s*new|(?:Rails|Bundler)\.root\s*\.\s*join)\s*\((.*)\)(?:\s*\.\s*to_s)?$/s.exec(e);
  if (call && depth < 4) {
    const parts = _splitArgsQuoted(call[1]).map((a) => _originOf(a, code, before, depth + 1));
    const worst = _worst(parts);
    return worst.kind === 'fixed' ? { kind: 'fixed', detail: `fixed path: ${e.slice(0, 80)}` } : worst;
  }
  // a name: follow the nearest assignment in the file
  if (/^[@$]?[A-Za-z_]\w*(?:::[A-Z]\w*)*$/.test(e) && depth < 4) {
    const leaf = e.split('::').pop();
    const rhs = _assignmentBefore(code, leaf, /^[A-Z]/.test(leaf) ? code.length : before);
    if (rhs != null && rhs !== e) {
      const o = _originOf(rhs, code, before, depth + 1);
      if (o.kind === 'fixed' || o.kind === 'sanitized') return { kind: o.kind, detail: `${e} = ${rhs.slice(0, 80)}` };
      return o.kind === 'unknown' ? { kind: 'unknown', detail: e } : o;
    }
  }
  return { kind: 'unknown', detail: e.slice(0, 80) };
}

const _ORIGIN_RANK = { request: 4, external: 3, unknown: 2, fixed: 1, sanitized: 0 };
function _worst(list) {
  let w = null;
  for (const o of list) if (!w || _ORIGIN_RANK[o.kind] > _ORIGIN_RANK[w.kind]) w = o;
  return w || { kind: 'fixed', detail: 'no interpolated value' };
}

// `system("...#{x}")`, `exec("...#{x}")`, `IO.popen("...#{x}")`, and `system('cmd ' + x)`
const SHELL_CALL_RE = /\b(system|exec|IO\.popen)\s*\(\s*(["'])/g;

function _commandFindings(fp, raw, code, lex) {
  const out = [];
  const lines = raw.split('\n');
  const emit = (at, origins, what) => {
    const line = lineOf(raw, at);
    const worst = _worst(origins);
    const base = {
      id: `ruby-cmdInjectionStructural:${fp}:${line}`,
      file: fp, line, cwe: 'CWE-78', parser: 'RUBY', family: 'command-injection',
      snippet: (lines[line - 1] || '').trim().slice(0, 200),
      remediation: 'Use `Open3.capture2("cmd", arg1, arg2)` with separate arguments (no shell). Backticks and `system("... #{x}")` run through the shell.',
      decisiveEvidence: { kind: `value-origin:${worst.kind}`, detail: origins.map((o) => `${o.kind} (${o.detail})`).join('; ').slice(0, 300), processCall: what },
    };
    if (worst.kind === 'sanitized') {
      // every interpolated value is converted or escaped: a process call, not an injection. The engine moves an
      // info-level sanitized finding to the suppression ledger, where `--include-suppressed` shows it with this reason.
      out.push({ ...base, vuln: 'Command Injection: shell command built with string interpolation / concat', severity: 'info', confidence: 0.3,
        isSanitized: true, sanitizerType: `ruby-command-value:${worst.detail}` });
      return;
    }
    if (worst.kind === 'fixed') {
      out.push({ ...base, vuln: 'Process call: shell command built from fixed values (observation, no outside value found)', severity: 'low', confidence: 0.4,
        description: `A shell command is assembled by interpolation, and every interpolated value is fixed in this file (${base.decisiveEvidence.detail}). Nothing outside the program was found to control it.` });
      return;
    }
    const sev = worst.kind === 'request' ? 'critical' : worst.kind === 'external' ? 'high' : 'medium';
    out.push({ ...base, vuln: 'Command Injection: shell command built with string interpolation / concat', severity: sev, confidence: worst.kind === 'unknown' ? 0.55 : 0.8,
      description: worst.kind === 'unknown'
        ? `A shell command is assembled by interpolation of a value this file does not explain (${worst.detail}). It is an injection only if a caller can pass outside input.`
        : `A shell command is assembled by interpolation of ${worst.kind === 'request' ? 'request data' : 'command-line or standard input'} (${worst.detail}).` });
  };
  for (const c of lex.commands) {
    if (!c.interps.length) continue;
    emit(c.start, c.interps.map((i) => _originOf(i.expr, code, c.start)), c.kind);
  }
  const r = new RegExp(SHELL_CALL_RE.source, 'g');
  let m;
  while ((m = r.exec(code))) {
    if (lex.ctx[m.index] !== CODE) continue;
    if (/[.:\w]/.test(code[m.index - 1] || '') && m[1] !== 'IO.popen' && !/Kernel\.$/.test(code.slice(Math.max(0, m.index - 7), m.index))) continue; // `obj.system(` is someone else's method
    const q = m.index + m[0].length - 1;
    const str = lex.strings.get(q);
    if (!str) continue;
    const origins = (m[2] === '"' ? str.interps : []).map((i) => _originOf(i.expr, code, m.index));
    // concatenation after the literal: system('ls ' + dir)
    const tail = /^\s*\+\s*([^,)\n]+)/.exec(code.slice(str.end, str.end + 200));
    if (tail && m[1] !== 'IO.popen') origins.push(_originOf(tail[1], code, m.index));
    if (!origins.length) continue;
    emit(m.index, origins, m[1]);
  }
  return out;
}

// YAML.load is judged by what it loads. A document read from a fixed path in the repository is configuration,
// not attacker input; the request is. Anything else is unexplained.
function _yamlProvenance(arg, code, before) {
  const a = String(arg || '').trim();
  if (REQUEST_RE.test(a)) return { kind: 'request', detail: a.slice(0, 80) };
  const read = /^(?:ERB\s*\.\s*new\s*\(\s*)?(?:File|IO)\s*\.\s*(?:read|open|binread)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)/.exec(a);
  if (read) {
    const o = _originOf(_splitArgsQuoted(read[1])[0] || '', code, before);
    return o.kind === 'fixed' ? { kind: 'config', detail: `configuration file: ${read[1].trim().slice(0, 80)}` } : o;
  }
  if (/^[@$]?[A-Za-z_]\w*$/.test(a)) {
    const rhs = _assignmentBefore(code, a, before);
    if (rhs != null && rhs !== a) { const o = _yamlProvenance(rhs, code, before); if (o.kind !== 'unknown') return o; }
  }
  if (EXTERNAL_RE.test(a)) return { kind: 'external', detail: a.slice(0, 80) };
  return { kind: 'unknown', detail: a.slice(0, 80) };
}

function _callArgAt(code, openParen) {
  let depth = 0;
  for (let i = openParen; i < code.length && i < openParen + 400; i++) {
    if (code[i] === '(') depth++;
    else if (code[i] === ')') { depth--; if (depth === 0) return code.slice(openParen + 1, i); }
  }
  return code.slice(openParen + 1, openParen + 200);
}

export function scanRuby(fp, raw) {
  if (!/\.rb$/i.test(fp)) return [];
  if (!raw || raw.length > 500_000) return [];
  // Ruby's comment char is # (same as Python) — use the py stripper.
  const code = blankComments(raw, 'py');
  const findings = [];
  const seen = new Set();
  const push = (f) => { if (!seen.has(f.id)) { seen.add(f.id); findings.push(f); } };
  const lex = lexRuby(raw);

  for (const [key, re] of Object.entries(RE)) {
    const r = new RegExp(re.source, re.flags);
    let m;
    while ((m = r.exec(code))) {
      // Every rule here begins at a code token (a call, a method name, the backtick that opens a command). A match
      // that begins inside a string, a heredoc body or a comment is prose about code, not code.
      if (key === 'backtick' ? lex.ctx[m.index] !== COMMAND || !lex.commands.some((c) => c.start === m.index) : lex.ctx[m.index] !== CODE) continue;
      const line = lineOf(raw, m.index);
      const meta = {
        evalFamily: {
          vuln: 'Code Injection: eval/instance_eval/class_eval on user-controlled input',
          severity: 'critical', cwe: 'CWE-94',
          remediation: 'Never call eval on user input — there is no safe sanitization. Replace with explicit branching on enumerated values, a method dispatch table (whitelist), or a parser for a constrained DSL.',
        },
        send: {
          vuln: 'Method Reflection: send/public_send with user-controlled method name',
          severity: 'high', cwe: 'CWE-470',
          remediation: 'Validate the method name against an explicit whitelist before sending. `params[:action]` straight into `send` lets the client invoke any method on the receiver, including private ones with `send`.',
        },
        marshalLoad: {
          vuln: 'Insecure Deserialization: Marshal.load on user input',
          severity: 'critical', cwe: 'CWE-502',
          remediation: 'Marshal is unsafe by design — never use it on data crossing a trust boundary. Replace with JSON or msgpack with an explicit schema.',
        },
        yamlUnsafe: {
          vuln: 'Insecure Deserialization: YAML.load on user input',
          severity: 'critical', cwe: 'CWE-502',
          remediation: 'Replace `YAML.load(input)` with `YAML.safe_load(input, permitted_classes: [Symbol], aliases: true)` — the default `load` will instantiate arbitrary Ruby classes from a crafted document (same risk class as Marshal).',
        },
        erbResult: {
          vuln: 'Server-Side Template Injection: ERB.new(user_template).result',
          severity: 'critical', cwe: 'CWE-94',
          remediation: 'Never feed a user-supplied string into ERB. Predefine templates server-side; the client may pass *values*, never the template body.',
        },
        backtick: {
          vuln: 'Command Injection: backtick command interpolates request data',
          severity: 'critical', cwe: 'CWE-78',
          remediation: 'Use `Open3.capture2(["cmd", arg1, arg2])` with an array form so the shell does not parse anything. Backticks and `system("cmd #{params[...]}")` are pure shell injection.',
        },
        systemUser: {
          vuln: 'Command Injection: system/exec/Open3 with user-controlled input',
          severity: 'critical', cwe: 'CWE-78',
          remediation: 'Use the array form: `system(["cmd", arg])`. The string form lets the shell parse — any quoting trick wins.',
        },
        attributesEq: {
          vuln: 'Mass Assignment: model.attributes = params (no strong_params)',
          severity: 'high', cwe: 'CWE-915',
          remediation: 'Use `params.require(:user).permit(:name, :email)` — explicit allow-list. Assigning raw `params` lets the client set fields the controller never intended (admin: true, role: ...).',
        },
        openSsrf: {
          vuln: 'SSRF: open/URI.open with user-controlled URL',
          severity: 'high', cwe: 'CWE-918',
          remediation: 'Resolve and validate the host against an allow-list before fetching. `open(params[:url])` is also a path-traversal vector under older Ruby (open-uri inherits Kernel#open semantics).',
        },
        fileRead: {
          vuln: 'Path Traversal: File.read/open with user-controlled path',
          severity: 'high', cwe: 'CWE-22',
          remediation: 'Canonicalize the path and verify it stays under an allowed base: `path = File.expand_path(File.join(base, name)); raise unless path.start_with?(base)`.',
        },
        sqlInjectionStructural: {
          vuln: 'SQL Injection: ActiveRecord query built with string interpolation / concat',
          severity: 'critical', cwe: 'CWE-89',
          remediation: 'Use the parameterized form: `User.where("name = ?", name)` or `where(name: name)`. Never interpolate (`#{...}`) or concatenate values into a SQL fragment.',
        },
        cmdInjectionStructural: {
          vuln: 'Command Injection: shell command built with string interpolation / concat',
          severity: 'critical', cwe: 'CWE-78',
          remediation: 'Use `Open3.capture2("cmd", arg1, arg2)` with separate arguments (no shell). Backticks and `system("... #{x}")` run through the shell.',
        },
        pathTraversalStructural: {
          vuln: 'Path Traversal: File/IO operation built with interpolated/concatenated path',
          severity: 'high', cwe: 'CWE-22',
          remediation: 'Canonicalize and assert containment: `path = File.expand_path(File.join(base, name)); raise unless path.start_with?(base)`. Never interpolate/concatenate request input straight into a file path.',
        },
        deserStructural: {
          vuln: 'Insecure Deserialization: Marshal.load / YAML.load on a non-literal value',
          severity: 'critical', cwe: 'CWE-502', family: 'insecure-deserialization',
          remediation: 'Marshal and YAML.load instantiate arbitrary Ruby objects (RCE gadget chains). Use JSON for data crossing a trust boundary, or YAML.safe_load(input, permitted_classes: [Symbol]). Never Marshal.load attacker-controlled bytes.',
        },
      }[key];
      let extra = null;
      if ((key === 'deserStructural' || key === 'yamlUnsafe') && /^YAML/.test(m[0])) {
        // Loader semantics: `YAML.load`/`unsafe_load` can build objects, `safe_load` (not matched here) cannot. What decides the
        // rating is where the document comes from.
        const prov = _yamlProvenance(_callArgAt(code, m.index + m[0].indexOf('(')), code, m.index);
        const evidence = { kind: `document-origin:${prov.kind}`, detail: prov.detail };
        if (prov.kind === 'config') extra = { severity: 'low', confidence: 0.4, decisiveEvidence: evidence,
          vuln: 'YAML.load of a configuration file in the repository (observation: prefer safe_load)',
          description: `The document is read from a fixed path in the repository (${prov.detail}), which an attacker does not supply. The loader can still build arbitrary objects, so safe_load is the better default.` };
        else if (prov.kind !== 'request') extra = { severity: 'high', decisiveEvidence: evidence };
        else extra = { decisiveEvidence: evidence };
      }
      push({
        id: `ruby-${key}:${fp}:${line}`,
        file: fp, line,
        vuln: meta.vuln, severity: meta.severity, cwe: meta.cwe,
        ...(meta.family ? { family: meta.family } : {}),
        snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
        remediation: meta.remediation,
        parser: 'RUBY',
        confidence: 0.80,
        ...(extra || {}),
      });
    }
  }
  for (const f of _commandFindings(fp, raw, code, lex)) push(f);
  return findings;
}

// ── PRD F1.3 — `File.join(<root>, …, <untrusted>)` ──────────────────────────
//
// The dominant Ruby CWE-22 shape on real code, and the one
// `pathTraversalStructural` above cannot reach: that rule needs a STRING
// LITERAL as the first component (`File.read("/data/" + name)`), and the real
// advisories join variables.
//
//   File.join(adapter.document_root, request.path_info.sub(/\.html$/,'') + '.html')
//     — lsegal/yard, GHSA-pxcc-8665-phx8; the fix rejects `..` segments
//   File.join(root, tenant, folder_for(key), key)
//     — basecamp/activerecord-tenanted, GHSA-pmwx-rm49-xv39; the fix raises on
//       `key.split("/").intersect?(%w[. ..])`
//
// Measured baseline before this rule: 23 cached Ruby CWE-22/CWE-79 entries,
// 0 localized hits, 18 of them producing no finding of any kind.
//
// PRECISION IS THE WHOLE DESIGN. The F1.2 attempt at Ruby resource-exhaustion
// was reverted because it fired on `File.read(File.join(__dir__, "…/data.json"))`
// — a path built entirely from constants. So:
//
//   · the LAST component must be a variable-ish expression, never a literal;
//   · a join rooted at `__dir__` / `Rails.root` / `File.dirname(__FILE__)` /
//     `Dir.pwd` is a project-relative constant path and is skipped outright;
//   · the join must actually reach a filesystem operation, either wrapped
//     directly or through a variable used by one nearby;
//   · any containment guard in the enclosing window silences it — that is the
//     whole vulnerability, so a guard means there is nothing to report.
//
// A single `if path.include?("..")` silences this, which is exactly the fix
// each of these advisories shipped.

// Trailing (?!\w) rather than \b: Ruby predicate methods end in \, and a
// word boundary after a non-word character never matches, so \
// silently failed to count as a filesystem operation — the miss that made this
// rule silent on lsegal/yard's static_caching.rb, one of the two advisories it
// was written from.
// Trailing (?!\w) rather than \b. Ruby predicate methods end in `?`, and a word
// boundary after a non-word character can never match — so `File.file?(x)` did
// not count as a filesystem operation, and this rule was silent on
// lsegal/yard's static_caching.rb, one of the two advisories it was written
// from. The rule looked correct in isolation and found nothing; the bug was one
// character of regex.
const RB_FS_OP = /\b(?:File|IO|FileUtils|Dir)\s*\.\s*(?:read|open|new|readlines|binread|binwrite|write|foreach|delete|unlink|mkdir_p|rm_rf|cp|mv|file\?|exist\?|directory\?|entries|glob)(?!\w)/;
// Constant roots: a path assembled from these is not attacker-reachable.
const RB_CONST_ROOT = /\b(?:__dir__|__FILE__|Rails\.root|Dir\.pwd|Gem\.dir|File\.dirname\s*\(\s*__FILE__)/;
// Any of these in the enclosing window means containment was considered.
const RB_PATH_GUARD = /\b(?:expand_path[\s\S]{0,200}?start_with\?|start_with\?[\s\S]{0,200}?expand_path|include\?\s*\(\s*['"]\.\.|\.\.\s*['"]\s*\)|intersect\?\s*\(\s*%w\[|cleanpath|realpath|File\s*\.\s*basename|sanitize_filename|secure_filename|ValidPath|absolute_path\?)/;
// A literal argument — the thing that must NOT be the last component.
const RB_LITERAL_ARG = /^\s*(?:['"][^'"]*['"]|:[A-Za-z_]\w*)\s*$/;

function _splitArgs(s) {
  const out = [];
  let depth = 0, cur = '';
  for (const ch of s) {
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    if (ch === ',' && depth === 0) { out.push(cur); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

const RB_PATH_METHOD = /(?:^|_)(?:path|file|filename|filepath|dir|folder)s?(?:_for|_of)?\??$|^path_for$/;
const RB_TAIL_CLOSERS = /^(?:end|else|elsif|rescue|ensure|when|in)\b/;
/** Is the File.join call at [start, end) the returned value of a method whose name says it resolves a path? */
function _returnedFromPathResolver(code, start, end) {
  let name = null; let params = '';
  for (const dm of code.slice(0, start).matchAll(/^[ \t]*def[ \t]+(?:self\.)?([A-Za-z_][\w]*[?!]?)[ \t]*(?:\(([^)\n]*)\)|([^\n]*))/gm)) { name = dm[1]; params = dm[2] ?? dm[3] ?? ''; }
  if (!name || !RB_PATH_METHOD.test(name)) return false;
  // the value the caller controls must come in through the method's own parameters: the last component is a parameter (or the first name bound from one)
  const paramNames = new Set(params.split(',').map((x) => x.trim().replace(/^[*&]+/, '').replace(/[:=].*$/, '').trim()).filter((x) => /^[A-Za-z_]\w*$/.test(x)));
  const lastArg = _splitArgs(code.slice(start, end).replace(/^[^(]*\(/, '').replace(/\)$/, '')).pop() || '';
  const lastName = (lastArg.trim().match(/^[A-Za-z_]\w*/) || [''])[0];
  if (!paramNames.has(lastName)) return false;
  const lineStart = code.lastIndexOf('\n', start - 1) + 1;
  const head = code.slice(lineStart, start);
  if (!/^[ \t]*(?:return[ \t]+)?$/.test(head)) return false;            // the join begins its own statement
  const lineEnd = code.indexOf('\n', end) < 0 ? code.length : code.indexOf('\n', end);
  if (code.slice(end, lineEnd).trim() !== '') return false;               // nothing chained onto it
  if (/return[ \t]+$/.test(head)) return true;
  const next = code.slice(lineEnd).split('\n').map((l) => l.trim()).find((l) => l !== '');
  return next === undefined || RB_TAIL_CLOSERS.test(next);                // last expression of its branch or method
}

// Kernel#open with a path that is not a literal (CWE-78). Receiver-less `open(x)` is Kernel#open: when x begins with `|` Ruby starts
// the rest of x as a shell command and returns a pipe to it. File.open never does that, so a name that comes from a directory listing,
// an argument or a config can run a command. Silent on a literal first argument, on any receiver (`File.open`, `URI.open`, `io.open`),
// and in a file that defines its own `open` method, where the bare call is that method.
const KERNEL_OPEN_RE = /(^|[^\w.:@$])open(?:\s*\(\s*|[ \t]+)(?!nil\b|true\b|false\b|self\b)([A-Za-z_@][\w@.:?!\[\]]{0,80})\s*(?=[,)\n]|\s+do\b|\s*\{)/gm;
export function scanRubyKernelOpen(fp, raw) {
  if (!/\.(?:rb|rake)$/i.test(fp)) return [];
  if (!raw || raw.length > 500_000 || !/\bopen\b/.test(raw)) return [];
  const code = blankComments(raw, 'py');
  if (/\bdef\s+(?:self\.)?open\b|\balias(?:_method)?\s+:?open\b|define_method\s*\(?\s*:open\b/.test(code)) return [];
  const out = []; const seen = new Set();
  const re = new RegExp(KERNEL_OPEN_RE.source, 'gm');
  let m;
  while ((m = re.exec(code))) {
    const at = m.index + m[1].length;
    const before = code.slice(code.lastIndexOf('\n', at - 1) + 1, at);
    // a definition, or a word inside a string on this line
    if (/\bdef\s+$/.test(before) || /['"]/.test(before.replace(/(['"])(?:\\.|(?!\1)[^\\\n])*\1/g, ''))) continue;
    if (/%[wiWI][([{][^)\]}]*$/.test(before)) continue; // a word in a %w() list
    // without parentheses, `open x` must start an expression (prose in a heredoc reads `..., open Xcode.app,`)
    if (!/^\s*\(/.test(code.slice(at + 4)) && !/(?:^\s*|[=(|&{]\s*|\b(?:return|and|or|unless|if|then|do)\s+)$/.test(before)) continue;
    const arg = m[2];
    if (/^[A-Z][A-Z0-9_]*$/.test(arg)) continue; // a constant
    const line = lineOf(raw, at);
    if (seen.has(line)) continue;
    seen.add(line);
    out.push({
      id: `ruby-kernel-open:${fp}:${line}`, file: fp, line,
      vuln: 'Command Injection: Kernel#open with a non-literal path',
      severity: 'high', cwe: 'CWE-78', family: 'command-injection', parser: 'RUBY',
      description: `\`open(${arg}, ...)\` is Kernel#open, not File.open: a value that starts with \`|\` makes Ruby run the rest of it as a shell command. A file name from a directory listing, an argument or a setting is enough.`,
      remediation: 'Use File.open (or File.read / IO.binread) for files, and URI.open only for URLs you have validated. Neither treats a leading `|` as a command.',
      snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
      confidence: 0.6,
    });
  }
  return out;
}

/** File.join(...) whose last component is variable and which reaches the filesystem. */
export function scanRubyPathJoin(fp, raw) {
  if (!/\.rb$/i.test(fp)) return [];
  if (!raw || raw.length > 500_000) return [];
  const code = blankComments(raw, 'py');
  const lines = code.split('\n');
  const out = [];
  const seen = new Set();

  const JOIN = /\bFile\s*\.\s*join\s*\(/g;
  let m;
  while ((m = JOIN.exec(code))) {
    // Balanced scan for the closing paren of this call.
    let i = m.index + m[0].length, depth = 1;
    for (; i < code.length && depth > 0; i++) {
      if (code[i] === '(') depth++;
      else if (code[i] === ')') depth--;
    }
    if (depth !== 0) continue;
    const inner = code.slice(m.index + m[0].length, i - 1);
    const args = _splitArgs(inner);
    if (args.length < 2) continue;
    const last = args[args.length - 1];
    if (RB_LITERAL_ARG.test(last)) continue;                 // File.join(root, "index.html")
    if (RB_CONST_ROOT.test(inner)) continue;                 // project-relative constant path

    const line = code.slice(0, m.index).split('\n').length;

    // The join must reach the filesystem: wrapped directly, or assigned to a
    // variable that a nearby filesystem call uses.
    const before = code.slice(Math.max(0, m.index - 120), m.index);
    let reaches = RB_FS_OP.test(before);
    let assigned = null;
    if (!reaches) {
      const am = before.match(/([A-Za-z_@][\w]*)\s*=\s*$/);
      if (am) {
        assigned = am[1];
        const after = lines.slice(line, line + 12).join('\n');
        const use = new RegExp(`${assigned.replace('@', '@')}\\b`);
        reaches = RB_FS_OP.test(after) && use.test(after);
      }
    }
    // A path RESOLVER hands its result to a caller (`def path_for(key); File.join(root, tenant, key); end`, the Active Storage disk service shape of
    // basecamp/activerecord-tenanted, GHSA-pmwx-rm49-xv39). Nothing in the file touches the filesystem with it, because the caller does. It counts as reaching the
    // filesystem only when BOTH hold: the enclosing method is named for a path, and the join is the value that method returns.
    if (!reaches && !/(?:^|\/)(?:spec|test|tests)\/|_(?:spec|test)\.rb$/.test(fp) && _returnedFromPathResolver(code, m.index, i)) reaches = true;
    if (!reaches) continue;

    // Containment guard anywhere in the enclosing window — that IS the fix.
    const windowText = lines.slice(Math.max(0, line - 15), line + 15).join('\n');
    if (RB_PATH_GUARD.test(windowText)) continue;

    const id = `ruby-pathJoinUnguarded:${fp}:${line}`;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({
      id, file: fp, line,
      vuln: 'Path Traversal: File.join builds a filesystem path from a variable component with no containment check',
      severity: 'high', cwe: 'CWE-22', family: 'path-traversal',
      parser: 'RUBY', confidence: 0.7,
      description:
        `The last component of this File.join is a variable, the result reaches a filesystem operation, and nothing in ` +
        `the surrounding code rejects \`..\` segments or asserts the resolved path stays under the base. A value ` +
        `containing \`../\` walks out of the intended directory.`,
      remediation:
        'Reject traversal segments before joining — `raise if key.split("/").intersect?(%w[. ..])` — or canonicalize ' +
        'and assert containment: `path = File.expand_path(File.join(base, name)); raise unless path.start_with?(base)`.',
      snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
    });
  }
  return out;
}
