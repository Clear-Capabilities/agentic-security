// A list of shell operators used to refuse "compound" commands that leaves out the line break (CWE-78). Python, JS/TS.
//
// A filter that lets `ls` through and refuses `ls; rm -rf x` by looking for `;`, `|`, `&&`, `$(` and a backtick in the
// command text is checking the command the way the author reads it. The shell reads a line break as a command separator
// too: `ls\nrm -rf x` contains none of the listed operators and runs both commands under `sh -c`. A list that names the
// other separators and not the line break is incomplete wherever it appears.
//
// Reported at the literal: a list, tuple or set of string literals holding at least three distinct shell operators, one
// of them a command separator (`;`, `&&`, `||`) and one a substitution or pipe (`|`, `$(`, a backtick), with no element
// containing a line break, which the file searches for inside a string (`op in command`, `.includes(op)`, `indexOf`).
// Silent when the list has a line break, when it is never searched for in a string (a tokenizer's table), and in test
// paths. The complete fix is not a longer list: run the parsed argument vector without a shell.

const SKIP = /(?:^|[\\/])(?:tests?|__tests__|spec|fixtures?|bench(?:marks?)?|examples?|node_modules|site-packages|dist|build)(?:[\\/]|$)|(?:^|[\\/])(?:test_[^\\/]*|[^\\/]*_test)\.py$|\.(?:test|spec)\.[cm]?[jt]sx?$|\.min\.js$/i;
const lineOf = (text, idx) => { let n = 1; for (let i = 0; i < idx; i++) if (text.charCodeAt(i) === 10) n++; return n; };
const reEscape = (t) => String(t).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const SEPARATORS = new Set([';', '&&', '||']);
const SUBST = new Set(['|', '$(', '`']);
const OPERATORS = new Set([';', '&&', '||', '|', '$(', '`', '>', '>>', '<', '&', '${']);

export function scanShellOperatorDenylist(file, raw) {
  if (!file || typeof raw !== 'string' || SKIP.test(file) || raw.length > 600_000) return [];
  const py = /\.py$/i.test(file);
  const js = /\.(?:[cm]?js|jsx|ts|tsx)$/i.test(file);
  if (!py && !js) return [];
  if (!raw.includes('&&') || !/['"`]\$\(['"`]|['"]`['"]/.test(raw)) return [];
  const findings = [];
  // NAME = ( ... ) / [ ... ] / { ... } / frozenset({ ... }) ; const NAME = [ ... ] / new Set([ ... ])
  const decl = py
    ? /^[ \t]*([A-Za-z_]\w*)[ \t]*(?::[^=\n]{1,60})?=[ \t]*(?:frozenset|set|tuple|list)?\(?[ \t]*([([{])/gm
    : /\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[^=\n]{1,60})?=[ \t]*(?:new[ \t]+Set\([ \t]*)?(\[)/g;
  let m;
  while ((m = decl.exec(raw))) {
    const open = m.index + m[0].length - 1;
    const close = { '(': ')', '[': ']', '{': '}' }[m[2]];
    // The literal's elements: string literals only, up to the matching close.
    const elems = [];
    let i = open + 1; let ok = true; let end = -1;
    for (; i < raw.length && i < open + 1500; i++) {
      const c = raw[i];
      if (c === close) { end = i; break; }
      if (/[\s,]/.test(c)) continue;
      if (c === '#' && py) { while (i < raw.length && raw[i] !== '\n') i++; continue; }
      if (c === '"' || c === "'" || (c === '`' && js)) {
        let j = i + 1; let s = '';
        for (; j < raw.length && raw[j] !== c; j++) { if (raw[j] === '\\') { s += raw[j] + (raw[j + 1] ?? ''); j++; } else s += raw[j]; }
        elems.push(s); i = j; continue;
      }
      ok = false; break;
    }
    if (!ok || end < 0 || elems.length < 3 || elems.length > 40) continue;
    const ops = new Set(elems.filter((e) => OPERATORS.has(e)));
    if (ops.size < 3 || ![...ops].some((o) => SEPARATORS.has(o)) || ![...ops].some((o) => SUBST.has(o))) continue;
    // Every element must be operator-like (short, no letters): a table of keywords or tokens is something else.
    if (elems.some((e) => /[A-Za-z0-9]/.test(e.replace(/\\[nrt]/g, '')) || e.length > 4)) continue;
    if (elems.some((e) => /\\n|\\r|\n/.test(e))) continue;
    const name = m[1];
    const N = reEscape(name);
    // The list is searched for inside a string.
    const searched = py
      ? new RegExp(`\\bfor\\s+(\\w+)\\s+in\\s+${N}\\b|\\bin\\s+${N}\\b`).test(raw) && new RegExp(`\\bany\\(|\\ball\\(|\\bfor\\s+\\w+\\s+in\\s+${N}\\b`).test(raw)
      : new RegExp(`\\b${N}\\s*\\.\\s*(?:some|every|find|filter|forEach)\\(|\\bfor\\s*\\(\\s*(?:const|let|var)\\s+\\w+\\s+of\\s+${N}\\b`).test(raw) && /\.(?:includes|indexOf)\(/.test(raw);
    if (!searched) continue;
    const line = lineOf(raw, m.index);
    findings.push({
      id: `shell-operator-denylist:${file}:${line}`,
      file, line,
      vuln: 'Shell operator denylist omits the line break',
      severity: 'high',
      cwe: 'CWE-78',
      family: 'command-injection',
      parser: 'DENYLIST',
      confidence: 0.7,
      description: `\`${name}\` lists the shell operators a command is refused for (${[...ops].slice(0, 6).map((o) => `\`${o}\``).join(', ')}) and has no line break. A shell treats a line break as a command separator, so a command with a second line carries none of the listed operators and both lines run.`,
      remediation: 'Do not pass the text to a shell: split it into an argument vector (shlex.split, or an explicit array) and run that without a shell, so no operator has any meaning. If a shell is unavoidable, refuse line breaks and carriage returns as well, and prefer an allowlist of whole commands to a list of operators.',
      snippet: raw.slice(m.index, Math.min(end + 1, m.index + 160)).split('\n')[0].trim(),
    });
  }
  return findings;
}
