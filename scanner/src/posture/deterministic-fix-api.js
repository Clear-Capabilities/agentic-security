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

const JS_EXT = /\.(?:[cm]?[jt]sx?)$/i;
const PY_EXT = /\.py$/i;
const OBLIGATIONS = ['rescan-original-absent', 'project-tests'];

function withLine(content, line, text) {
  const lines = content.split('\n');
  lines[line - 1] = text;
  return lines.join('\n');
}
const proposed = (ruleId, purpose, file, patched, line, extra = {}) => ({
  disposition: 'proposed', ruleId, purpose, patch: { [file]: patched }, scope: { line, otherOccurrencesLeftAlone: 0 }, requiredObligations: OBLIGATIONS, ...extra,
});
const review = (ruleId, ...missingFacts) => ({ disposition: 'needs-review', ruleId, missingFacts });
const notApplicable = (ruleId, reason) => ({ disposition: 'not-applicable', ruleId, reason });
const idIs = (finding, prefix) => String(finding.id || '').startsWith(prefix + ':');

function nulTruncation(finding, content) {
  const rule = 'nul-truncation-dotall';
  const text = content.split('\n')[finding.line - 1];
  if (typeof text !== 'string') return notApplicable(rule, 'the reported line does not exist');
  if (JS_EXT.test(finding.file)) {
    const re = /(\.replace\(\s*\/(?:\\0|\\x00|\\u0000)\.\*\$?\/)([a-z]*)(\s*,\s*(['"`])\4\s*\))/g;
    const hits = [...text.matchAll(re)].filter((m) => !m[2].includes('s'));
    if (!hits.length) return notApplicable(rule, 'no NUL truncation without the dot-all flag on the reported line');
    if (hits.length > 1) return review(rule, 'which of the truncations on the line the finding names');
    const m = hits[0];
    return proposed(rule, 'input-canonicalization', finding.file, withLine(content, finding.line, text.slice(0, m.index) + m[1] + m[2] + 's' + m[3] + text.slice(m.index + m[0].length)), finding.line);
  }
  if (PY_EXT.test(finding.file)) {
    const m = /(\bre\.sub\(\s*[rb]{0,2}(['"])(?:\\0|\\x00|\\u0000|\\000)\.\*\$?\2\s*,\s*[rb]{0,2}(['"])\3\s*,\s*)/.exec(text);
    if (!m) return notApplicable(rule, 'no NUL truncation on the reported line');
    // The call must close on this line for the flag to be placed.
    let depth = 1; let i = m.index + m[0].length;
    for (; i < text.length && depth > 0; i++) { if (text[i] === '(') depth++; else if (text[i] === ')') depth--; }
    if (depth !== 0) return review(rule, 'where the re.sub call ends (it continues on another line)');
    const inner = text.slice(m.index + m[0].length, i - 1);
    if (/\bflags\s*=|\bre\.(?:DOTALL|S)\b/.test(inner)) return notApplicable(rule, 'the call already passes flags');
    let d = 0; let topComma = false;
    for (const ch of inner) { if (ch === '(' || ch === '[' || ch === '{') d++; else if (ch === ')' || ch === ']' || ch === '}') d--; else if (ch === ',' && d === 0) topComma = true; }
    if (topComma) return review(rule, 'whether the extra positional argument is a count or flags');
    return proposed(rule, 'input-canonicalization', finding.file, withLine(content, finding.line, text.slice(0, i - 1) + ', flags=re.DOTALL' + text.slice(i - 1)), finding.line);
  }
  return notApplicable(rule, 'no transformation for this file type');
}

function deadStreamEvent(finding, content) {
  const rule = 'stream-close-event';
  if (!JS_EXT.test(finding.file)) return notApplicable(rule, 'no transformation for this file type');
  const text = content.split('\n')[finding.line - 1];
  if (typeof text !== 'string') return notApplicable(rule, 'the reported line does not exist');
  const hits = [...text.matchAll(/(\.\s*(?:on|once|addListener)\(\s*)(['"])(finished|closed|ended)\2/g)];
  if (!hits.length) return notApplicable(rule, 'no handler for a never-emitted stream event on the reported line');
  if (hits.length > 1) return review(rule, 'which handler on the line the finding names');
  const m = hits[0];
  return proposed(rule, 'resource-release', finding.file, withLine(content, finding.line, text.slice(0, m.index) + m[1] + m[2] + 'close' + m[2] + text.slice(m.index + m[0].length)), finding.line);
}

function blockListFamily(finding, content) {
  const rule = 'blocklist-check-family';
  if (!JS_EXT.test(finding.file)) return notApplicable(rule, 'no transformation for this file type');
  const text = content.split('\n')[finding.line - 1];
  if (typeof text !== 'string') return notApplicable(rule, 'the reported line does not exist');
  const hits = [...text.matchAll(/(\.\s*check\(\s*)([A-Za-z_$][\w$.]*)(\s*\))/g)];
  if (!hits.length) return notApplicable(rule, 'no one-argument check call with a plain name on the reported line');
  if (hits.length > 1) return review(rule, 'which check call on the line the finding names');
  // How the file reaches the net module decides how isIP is spelled.
  const named = /^([ \t]*import\s*\{)([^}]*)(\}\s*from\s*['"](?:node:)?net['"])/m.exec(content);
  const namespace = /\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*['"](?:node:)?net['"]|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"](?:node:)?net['"]\s*\)/.exec(content);
  let isIp; let out = content;
  if (named) {
    isIp = 'isIP';
    if (!/\bisIP\b/.test(named[2])) out = out.replace(named[0], `${named[1]}${named[2].replace(/\s*$/, '')}, isIP ${named[3]}`);
  } else if (namespace) isIp = `${namespace[1] || namespace[2]}.isIP`;
  else return review(rule, 'how this file imports the net module (isIP is needed to name the family)');
  const m = hits[0];
  const lineNow = out.split('\n').findIndex((l) => l === text) + 1;
  if (lineNow < 1) return review(rule, 'the reported line after the import was extended');
  const fixed = text.slice(0, m.index) + m[1] + m[2] + `, ${isIp}(${m[2]}) === 6 ? 'ipv6' : 'ipv4'` + m[3] + text.slice(m.index + m[0].length);
  return proposed(rule, 'address-family', finding.file, withLine(out, lineNow, fixed), finding.line, { notes: ['IPv6 ranges still have to be added to the list with their family; this makes the check consult them.'] });
}

function shellDenylist(finding, content) {
  const rule = 'shell-denylist-linebreak';
  const text = content.split('\n')[finding.line - 1];
  if (typeof text !== 'string') return notApplicable(rule, 'the reported line does not exist');
  if (!JS_EXT.test(finding.file) && !PY_EXT.test(finding.file)) return notApplicable(rule, 'no transformation for this file type');
  // The literal must open and close on the reported line.
  const m = /(=\s*(?:frozenset|set|tuple|list|new\s+Set)?\(?\s*[([{])((?:\s*(['"])(?:\\.|(?!\3)[^\\\n])*\3\s*,?)+)(\s*[)\]}])/.exec(text);
  if (!m) return review(rule, 'the whole list on the reported line (it spans several lines or holds something other than string literals)');
  if (/\\n/.test(m[2])) return notApplicable(rule, 'the list already holds a line break');
  const quote = m[3];
  const body = m[2].replace(/\s*,?\s*$/, '');
  const fixed = text.slice(0, m.index) + m[1] + body + `, ${quote}\\n${quote}, ${quote}\\r${quote}` + m[4] + text.slice(m.index + m[0].length);
  return proposed(rule, 'command-separator-denylist', finding.file, withLine(content, finding.line, fixed), finding.line, { notes: ['A complete repair runs the parsed argument vector without a shell; this closes the line-break bypass of the existing filter.'] });
}

/** The plan for a finding of one of the API-misuse rules, or null when the finding is none of them. */
export function planApiPitfallFix(finding, content) {
  if (!finding || typeof content !== 'string' || !Number.isInteger(finding.line)) return null;
  if (idIs(finding, 'nul-truncation')) return nulTruncation(finding, content);
  if (idIs(finding, 'dead-stream-event')) return deadStreamEvent(finding, content);
  if (idIs(finding, 'blocklist-family')) return blockListFamily(finding, content);
  if (idIs(finding, 'shell-operator-denylist')) return shellDenylist(finding, content);
  return null;
}
