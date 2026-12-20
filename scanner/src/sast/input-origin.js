// Where does the value at a sink come from? Shared answers for rules that used to assume "outside".
//
// A rule that reports a sink says two things: the sink is there, and something outside the program controls what
// reaches it. The second claim needs evidence. This module holds the small recognisers that give the opposite
// evidence (the value is a constant, a deployment variable, a compile-time size; the file is build tooling) and
// one way to record a finding a rule withheld because of it.
//
// A withheld result is not dropped silently. It is returned as an info-level finding marked `isSanitized`, which
// the engine's final filter moves to the suppression ledger (reason `sanitized:<kind>: <detail>`), where
// `--include-suppressed` shows it. The evidence that changed the conclusion travels as `decisiveEvidence`.

/** Paths that hold build scripts, developer tools, experiments, benchmarks, stories and tests: no request reaches them. */
const TOOLING_SEGMENT = /(?:^|\/)(?:scripts?|tools?|tooling|experimental|experiments?|bench|benches|benchmarks?|\.storybook|__tests__|tests?|spec|specs|testdata|e2e)\//i;
const TOOLING_FILE = /(?:\.(?:test|spec|stories|story|bench)\.[A-Za-z0-9]+|_test\.(?:go|py|rb|rs)|(?:^|\/)test_[^/]+\.py|(?:^|\/)build\.rs|(?:^|\/)conftest\.py)$/i;

export function toolingPathEvidence(fp) {
  const p = String(fp || '').split('\\').join('/');
  const seg = TOOLING_SEGMENT.exec(p);
  if (seg) return { kind: 'tooling-path', detail: `file under ${seg[0].replace(/^\//, '')} (build, tooling, benchmark, story or test code; no request reaches it)` };
  if (TOOLING_FILE.test(p)) return { kind: 'tooling-path', detail: 'test, story, benchmark or build-script file' };
  return null;
}

const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const LITERAL = String.raw`(?:[rRbBuU]{0,2}"(?:[^"\\\n$#{]|\\.)*"|[rRbBuU]{0,2}'(?:[^'\\\n]|\\.)*'|` + '`[^`$]*`' + String.raw`|-?\d[\w.]*)`;

/**
 * The literal a name is bound to, when the file binds it exactly once to a literal (or, for C, to a compile-time
 * size). Returns `{ kind, detail }` or null. Text in, text out: no evaluation.
 */
export function constantBindingEvidence(code, name) {
  if (!name || !/^[A-Za-z_$][\w$]*$/.test(name)) return null;
  const n = esc(name);
  const text = String(code || '');
  // every plain assignment to the name; more than one means it is not a constant
  const assigns = text.match(new RegExp(String.raw`(?:^|[\n;{(,])[ \t]*(?:(?:export|pub|pub\(crate\)|static|const|constexpr|final|let|var|val|private|public|inline|unsigned|signed)\s+)*(?:[\w:<>&*\[\]]+\s+)?${n}\s*(?::\s*[^=\n;]+?)?\s*=(?![=>])`, 'g')) || [];
  const lit = new RegExp(String.raw`(?:^|[\n;{])[ \t]*(?:(?:export|pub|pub\(crate\)|static|const|constexpr|final|let|val|private|public|inline)\s+)*(?:[\w:<>&*\[\]]+\s+)?${n}\s*(?::\s*[^=\n;]+?)?\s*=\s*(${LITERAL})\s*(?:;|$|\n|\.freeze\b)`, 'm').exec(text);
  // A name whose address is taken (`recv(fd, &len, ...)`) or that is passed by mutable reference is written elsewhere: not a constant.
  if (new RegExp(String.raw`(?<![&\w])&\s*(?:mut\s+)?${n}\b`).test(text)) return null;
  // A numeric initialiser is a constant only when the declaration says so (`const`, `constexpr`, `static const`, `final`, `val`)
  // or the name is written as one (CAPITALS, the `kName` convention); `size_t n = 0;` is a variable about to be filled in.
  const declaredConst = (decl) => /\b(?:const|constexpr|final|val)\b/.test(decl) || /^(?:[A-Z][A-Z0-9_]*|k[A-Z]\w*)$/.test(name);
  const numeric = (v) => /^-?\d/.test(v);
  if (lit && assigns.length === 1 && (!numeric(lit[1]) || declaredConst(lit[0]))) return { kind: 'constant', detail: `${name} = ${lit[1].slice(0, 60)}` };
  const size = new RegExp(String.raw`(?:^|[\n;{])[ \t]*(?:(?:static|const|constexpr|inline|unsigned|signed)\s+)*[\w:<>]+\s+${n}\s*=\s*((?:sizeof\b|std::size\b|ARRAY_SIZE\b|_countof\b|offsetof\b)[^;\n]*|-?\d[\w]*(?:\s*[*+]\s*\d\w*)*)\s*;`).exec(text);
  if (size && assigns.length === 1 && (!numeric(size[1].trim()) || declaredConst(size[0]))) return { kind: 'compile-time-size', detail: `${name} = ${size[1].trim().slice(0, 60)}` };
  const def = new RegExp(String.raw`^[ \t]*#\s*define\s+${n}\s+(\(?\s*(?:sizeof\b[^\n]*|-?\d[\w]*(?:\s*[*+]\s*\d\w*)*)\s*\)?)\s*$`, 'm').exec(text);
  if (def) return { kind: 'compile-time-size', detail: `#define ${name} ${def[1].trim().slice(0, 60)}` };
  const enumMember = new RegExp(String.raw`\benum\b[^{;]*\{[^}]*\b${n}\b[^}]*\}`).test(text);
  if (enumMember) return { kind: 'compile-time-size', detail: `${name} is an enumerator` };
  return null;
}

/** A deployment variable read: the operator sets it, a request does not. */
export function deploymentVariableEvidence(expr) {
  const e = String(expr || '');
  const m = /\bos\.environ(?:\.get)?\s*[\[(]\s*['"]([\w.-]+)['"]|\bos\.getenv\s*\(\s*['"]([\w.-]+)['"]|\bprocess\.env\.([A-Za-z_]\w*)|\bprocess\.env\[\s*['"]([\w.-]+)['"]|\bENV\s*(?:\[|\.fetch\s*\()\s*['"]([\w.-]+)['"]|\b(?:std::)?env::var(?:_os)?\s*\(\s*"([\w.-]+)"|\bgetenv\s*\(\s*"([\w.-]+)"/.exec(e);
  if (!m) return null;
  return { kind: 'deployment-variable', detail: `environment variable ${m.slice(1).find(Boolean)}` };
}

/** Text that reads the request in the common web frameworks of JS/TS, Python, Ruby, Go, Java, PHP, Rust. */
export const REQUEST_VALUE_RE = /\b(?:req|request|ctx|context|c|r|event)\s*\.\s*(?:body|query|params|param|headers?|cookies|files?|form|args|values|json|data|GET|POST|url|URL|Query|Param|FormValue|PostForm|getParameter|getHeader|queryStringParameters|pathParameters)\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\bparams\s*\[|\bweb::(?:Query|Path|Json|Form)\b|\b(?:Query|Path|Json|Form)\s*<|\bHttpRequest\b|\binput\s*\(/;

/** Does this file handle requests at all? Evidence of an inbound framework, not of a particular flow. */
export const REQUEST_FRAMEWORK_RE = /\b(?:express|fastify|koa|hapi|restify|next\/server|flask|django|fastapi|starlette|aiohttp|tornado|bottle|sanic|pyramid|actix_web|axum|rocket|warp|hyper|tide|poem|sinatra|rails|ActionController|gin\.|echo\.|http\.HandleFunc|http\.ListenAndServe|javax\.servlet|jakarta\.servlet|springframework|Illuminate\\Http|lambda_handler|APIGatewayProxy)\b/;

/**
 * The record of a result a rule withheld. `base` carries the usual finding fields (id, file, line, vuln, cwe).
 * The engine files it in the suppression ledger; a direct caller of the rule sees it as info with `isSanitized`.
 */
export function withheld(base, evidence) {
  return {
    ...base,
    severity: 'info',
    isSanitized: true,
    sanitizerType: `${evidence.kind}: ${evidence.detail}`,
    decisiveEvidence: evidence,
    confidence: Math.min(0.3, typeof base.confidence === 'number' ? base.confidence : 0.3),
  };
}

/** Results a caller should count as reported (everything that is not a withheld record). */
export function _reported(findings) {
  return (findings || []).filter((f) => !(f && f.isSanitized === true && f.severity === 'info'));
}

const CLI_SOURCE = /(?:^|[^\w.])(?:ARGV|ARGF|process\.argv|sys\.argv|os\.Args|argparse|args\.parse_args|optparse|OptionParser|flag\.(?:String|Arg|Args)|env::args)\b/;
/**
 * Server-side request forgery needs a server whose request an outsider shapes. A flow whose recorded source is the command
 * line, in a file that handles no request, is the operator telling their own script where to connect.
 * @param {object} f finding  @param {string} [content] the file's text
 */
export function cliRequestTargetEvidence(f, content) {
  if (!f || !(f.cwe === 'CWE-918' || /\bSSRF\b/.test(String(f.vuln || '')))) return null;
  const label = `${f.source?.label || ''} ${f.source?.snippet || ''}`;
  if (!(f.sourceProvenance === 'cli' || CLI_SOURCE.test(label))) return null;
  if (typeof content === 'string' && (REQUEST_FRAMEWORK_RE.test(content) || /\b(?:req|request)\s*\.\s*(?:body|query|params)\b|\bparams\s*\[/.test(content))) return null;
  return { kind: 'cli-argument', detail: `the destination comes from the command line (${String(f.source?.label || 'argv').slice(0, 40)}); no request reaches this file, so there is no server-side request to forge` };
}
