// Markup stripped with a pattern that stops at a line break (CWE-79).
//
// `text.replace(/<.*?>/g, '')` is written to remove every tag. In a regular expression a dot does not match a line break unless
// the pattern says so, and a tag may legally contain one: `<img\nsrc=x onerror=...>` passes through untouched and is still a tag
// to the browser. What makes this decidable from the call alone: the pattern is a literal, the replacement is the empty string
// (so the call is a removal), the part between `<` and `>` relies on a quantified dot, and the flag that lets a dot cross lines
// is absent. A pattern built on a negated class (`<[^>]*>`), on an explicit alternative (`<(?:.|\n)*?>`) or carrying the flag is
// left alone, and so is a replacement by anything other than the empty string.
import { blankComments } from './_comment-strip.js';

const JS = /\.(?:[cm]?js|jsx|ts|tsx|vue|svelte)$/i;
const PY = /\.py$/i;
const RB = /\.rb$/i;
const PHP = /\.php$/i;

const REGEX_BODY = '((?:\\\\.|\\[(?:\\\\.|[^\\]\\\\\\n])*\\]|[^/\\\\\\n\\[])+)';
// `.replace(/.../flags, '')`, `.replaceAll(...)`, and Ruby's `.gsub(/.../flags, '')`
const SLASH_CALL = new RegExp(`\\.\\s*(replace|replaceAll|gsub!?|sub!?)\\s*\\(\\s*/${REGEX_BODY}/([a-z]*)\\s*,\\s*(['"\`])\\4\\s*\\)`, 'g');
const PY_STR = "[rR]?(?:'((?:\\\\.|[^'\\\\\\n])+)'|\"((?:\\\\.|[^\"\\\\\\n])+)\")";
const PY_EMPTY = "[rR]?(?:''|\"\")";
const PY_SUB = new RegExp(`\\bre\\s*\\.\\s*sub\\s*\\(\\s*${PY_STR}\\s*,\\s*${PY_EMPTY}\\s*,([^\\n]*)`, 'g');
const PY_COMPILE = new RegExp(`^[ \\t]*([A-Za-z_]\\w*)\\s*=\\s*re\\s*\\.\\s*compile\\s*\\(\\s*${PY_STR}\\s*\\)`, 'gm');
const PY_DOTALL = /\bre\s*\.\s*(?:S|DOTALL)\b/;
const PHP_CALL = /\bpreg_replace\s*\(\s*(['"])([\/#~@!%])((?:\\.|(?!\2)[^\\\n])+)\2([a-zA-Z]*)\1\s*,\s*(['"])\5\s*,/g;

/** True when a pattern removes tags by a quantified dot between `<` and `>`, the shape a line break defeats. Pure. */
export function tagGapReliesOnDot(body) {
  let s = '';
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '\\') { s += 'E'; i++; continue; }
    if (c === '[') {
      let j = i + 1;
      while (j < body.length && body[j] !== ']') j += body[j] === '\\' ? 2 : 1;
      s += 'C'; i = j; continue;
    }
    s += c;
  }
  for (let at = s.indexOf('<'); at >= 0; at = s.indexOf('<', at + 1)) {
    const rest = s.slice(at + 1);
    const end = rest.search(/[<>]/);
    if (end < 0 || rest[end] !== '>') continue;
    const gap = rest.slice(0, end);
    if (gap.startsWith('!')) continue;
    if (/\.[*+]/.test(gap)) return true;
  }
  return false;
}

const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;

export function scanIncompleteTagStrip(fp, raw) {
  // Minified bundles are third-party builds: not this project's code to fix, and one line holds the whole library.
  if (!raw || raw.length > 500_000 || !raw.includes('<') || /\.min\.[cm]?js$/i.test(fp)) return [];
  const js = JS.test(fp); const py = PY.test(fp); const rb = RB.test(fp); const php = PHP.test(fp);
  if (!js && !py && !rb && !php) return [];
  const code = py || rb ? raw : blankComments(raw);
  const out = []; const seen = new Set();
  const add = (idx, flagHint) => {
    const line = lineOf(raw, idx);
    if (seen.has(line) || (raw.split('\n')[line - 1] || '').length > 1000) return; seen.add(line);
    out.push({
      id: `incomplete-tag-strip:${fp}:${line}`, file: fp, line,
      vuln: 'Tags removed by a pattern that stops at a line break',
      severity: 'medium', cwe: 'CWE-79', family: 'xss', parser: 'INCOMPLETE-TAG-STRIP', confidence: 0.7,
      snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
      description: 'This call removes markup with a pattern whose dot cannot match a line break, so a tag written across two lines is not removed and reaches the output as markup.',
      remediation: `Do not remove markup with a pattern: escape the text for the place it is written to, or use an HTML sanitiser. If a pattern must stay, match the inside of a tag with a negated class (\`<[^>]*>\`) or ${flagHint}.`,
    });
  };
  if (js || rb) {
    for (const m of code.matchAll(SLASH_CALL)) {
      const ruby = /^g?sub/.test(m[1]);
      if (ruby !== rb) continue;
      // In Ruby the flag that lets a dot cross lines is `m`; in JavaScript it is `s`.
      if (m[3].includes(rb ? 'm' : 's') || !tagGapReliesOnDot(m[2])) continue;
      add(m.index, rb ? 'add the `m` flag' : 'add the `s` flag');
    }
  }
  if (py) {
    for (const m of code.matchAll(PY_SUB)) {
      const body = m[1] || m[2];
      if (body.includes('(?s') || PY_DOTALL.test(m[3]) || !tagGapReliesOnDot(body)) continue;
      add(m.index, 'pass `re.DOTALL`');
    }
    for (const m of code.matchAll(PY_COMPILE)) {
      const body = m[2] || m[3];
      if (body.includes('(?s') || !tagGapReliesOnDot(body)) continue;
      const use = new RegExp(`\\b${m[1]}\\s*\\.\\s*sub\\s*\\(\\s*${PY_EMPTY}\\s*,`).exec(code);
      if (use) add(use.index, 'pass `re.DOTALL`');
    }
  }
  if (php) {
    for (const m of code.matchAll(PHP_CALL)) {
      if (m[4].includes('s') || !tagGapReliesOnDot(m[3])) continue;
      add(m.index, 'add the `s` modifier');
    }
  }
  return out;
}
