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
export function planEncodeFix(finding, content) {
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
