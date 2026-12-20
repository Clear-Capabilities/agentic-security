// A small Ruby lexer that answers one question for the detectors in ruby.js: at this offset, is the text
// program code, the inside of a string, a heredoc body, a comment, or a command literal (the text the shell runs)?
//
// Why it exists: a backtick inside a double-quoted string is Markdown, not a subshell. A rule that reads
// `raise "found multiple functions named `#{name}`"` as a command reports ordinary diagnostics as injection.
// The lexer never throws and never guesses toward "code": an offset it cannot classify keeps the class of the
// construct it is in, and an unterminated literal ends at the end of its line (strings) or file (heredocs).
//
// Not a parser. Known limits: a heredoc opened inside an interpolation is not followed; `?x` character literals
// and `/` division against regex literals are told apart by the token before them, as the language itself does.

export const CODE = 0, COMMAND = 4;
const STRING = 1, COMMENT = 2, HEREDOC = 3;
/** The other context classes, for tests. */
export const _classes = { CODE, STRING, COMMENT, HEREDOC, COMMAND };

const CLOSER = { '(': ')', '[': ']', '{': '}', '<': '>' };
const REGEX_BEFORE_WORDS = new Set(['if', 'elsif', 'unless', 'when', 'while', 'until', 'and', 'or', 'not', 'return', 'puts', 'print', 'p', 'then', 'in', 'case', 'do', 'else', 'raise', 'yield', 'match', 'match?', 'scan', 'sub', 'gsub', 'split', 'grep', 'assert_match', 'expect']);

/**
 * @param {string} raw
 * @returns {{ ctx: Uint8Array, commands: Array<{kind:string,start:number,end:number,interps:Array<{expr:string,start:number}>}>,
 *            strings: Map<number, {start:number,end:number,interps:Array<{expr:string,start:number}>}> }}
 */
export function lexRuby(raw) {
  const n = raw.length;
  const ctx = new Uint8Array(n);
  const commands = [];
  const strings = new Map();
  const pendingHeredocs = [];
  let lastSig = '';        // last significant (non-space) code character
  let lastWord = '';       // last identifier seen in code
  let spaceBefore = false; // whitespace between lastSig and the current character

  const mark = (a, b, v) => { for (let k = a; k < b && k < n; k++) ctx[k] = v; };

  // Reads the code of an interpolation: from just after `#{` to its closing brace. Returns the index after `}`.
  function interpolation(i, interps) {
    const start = i;
    const end = code(i, true);
    interps.push({ expr: raw.slice(start, Math.max(start, end - 1)), start });
    return end;
  }

  // Reads a delimited literal body. `kind` is the class to mark; `interp` says whether `#{}` is code.
  function body(i, close, open, kind, interp, interps, sameLine) {
    let depth = 0;
    let from = i;
    while (i < n) {
      const c = raw[i];
      if (c === '\\') { i += 2; continue; }
      if (sameLine && c === '\n') { mark(from, i, kind); return { end: i, closed: false }; }
      if (interp && c === '#' && raw[i + 1] === '{') {
        mark(from, i + 2, kind);
        const after = interpolation(i + 2, interps);
        // the closing brace belongs to the literal
        if (after - 1 < n) ctx[after - 1] = kind;
        from = after; i = after;
        continue;
      }
      if (open && c === open) depth++;
      else if (c === close) { if (depth === 0) { mark(from, i + 1, kind); return { end: i + 1, closed: true }; } depth--; }
      i++;
    }
    mark(from, n, kind);
    return { end: n, closed: false };
  }

  function heredocBodies(i) {
    // `i` is the index just after a newline; consume every pending heredoc body in order.
    while (pendingHeredocs.length) {
      const h = pendingHeredocs.shift();
      const from = i;
      let end = -1, bodyEnd = n;
      while (i < n) {
        let e = raw.indexOf('\n', i); if (e < 0) e = n;
        const line = raw.slice(i, e);
        if ((h.indent ? line.trim() : line.replace(/\r$/, '')) === h.id) { bodyEnd = i; end = Math.min(n, e + 1); break; }
        i = e + 1;
      }
      // no terminator line: this was not a heredoc (`list <<ITEM`); leave the text as code rather than hide it
      if (end < 0) { i = from; continue; }
      mark(from, end, h.command ? COMMAND : HEREDOC);
      if (h.command) {
        const text = raw.slice(from, bodyEnd);
        const interps = [];
        for (const m of text.matchAll(/#\{([^}]*)\}/g)) interps.push({ expr: m[1], start: from + m.index + 2 });
        commands.push({ kind: 'heredoc', start: h.at, end, interps });
      }
      i = end;
    }
    return i;
  }

  // Reads program code. With `untilBrace`, stops after the brace that closes an interpolation.
  function code(i, untilBrace) {
    let depth = 0;
    while (i < n) {
      const c = raw[i];
      if (c === '\n') {
        i++;
        if (pendingHeredocs.length && !untilBrace) i = heredocBodies(i);
        lastSig = '\n'; spaceBefore = true;
        if (raw.startsWith('=begin', i)) {
          let e = raw.indexOf('\n=end', i); e = e < 0 ? n : e + 5;
          mark(i, e, COMMENT); i = e;
        } else if (raw.startsWith('__END__', i) && (raw[i + 7] === '\n' || raw[i + 7] === '\r' || i + 7 >= n)) {
          mark(i, n, HEREDOC); return n;
        }
        continue;
      }
      if (c === ' ' || c === '\t' || c === '\r') { spaceBefore = true; i++; continue; }
      if (untilBrace) {
        if (c === '{') depth++;
        else if (c === '}') { if (depth === 0) return i + 1; depth--; }
      }
      if (c === '#') { let e = raw.indexOf('\n', i); if (e < 0) e = n; mark(i, e, COMMENT); i = e; continue; }
      if (c === '"' || c === "'") {
        const interps = [];
        ctx[i] = STRING;
        const r = body(i + 1, c, null, STRING, c === '"', interps, false);
        strings.set(i, { start: i, end: r.end, interps });
        i = r.end; lastSig = '"'; spaceBefore = false; continue;
      }
      if (c === '`') {
        // `def `(cmd)`, `:`` and `.`` name the method; they do not run anything
        if (lastWord === 'def' && /def\s*$/.test(raw.slice(Math.max(0, i - 8), i)) || (!spaceBefore && (lastSig === '.' || lastSig === ':'))) { i++; lastSig = '`'; continue; }
        const interps = [];
        ctx[i] = COMMAND;
        const r = body(i + 1, '`', null, COMMAND, true, interps, false);
        commands.push({ kind: 'backtick', start: i, end: r.end, interps });
        i = r.end; lastSig = '"'; spaceBefore = false; continue;
      }
      if (c === '%') {
        const m = /^%([qQwWiIxrs]?)([^\w\s=])/.exec(raw.slice(i, i + 3));
        const operand = lastSig === '' || lastSig === '\n' || /[(,=\[{|&!?:;+\-*<>~]/.test(lastSig) || (spaceBefore && /\w/.test(lastSig) && raw[i + 1] !== ' ' && raw[i + 1] !== '=');
        if (m && (m[1] ? (operand || !/[\w)\]]/.test(lastSig) || spaceBefore) : operand)) {
          const open = m[2];
          const close = CLOSER[open] || open;
          const kind = m[1] === 'x' ? COMMAND : STRING;
          const interp = !/[qwis]/.test(m[1] || 'Q') || m[1] === '';
          const interps = [];
          const at = i;
          mark(i, i + m[0].length, kind);
          const r = body(i + m[0].length, close, CLOSER[open] ? open : null, kind, interp, interps, false);
          if (kind === COMMAND) commands.push({ kind: '%x', start: at, end: r.end, interps });
          else strings.set(at, { start: at, end: r.end, interps });
          i = r.end; lastSig = '"'; spaceBefore = false; continue;
        }
      }
      if (c === '<' && raw[i + 1] === '<') {
        const m = /^<<([~-]?)(?:([A-Z_][A-Za-z0-9_]*)|"([^"\n]+)"|'([^'\n]+)'|`([^`\n]+)`)/.exec(raw.slice(i, i + 120));
        // `list <<ITEM` is an append; a bare identifier is taken as a heredoc tag only when it is written in capitals
        if (m && (m[1] || !m[2] || /^[A-Z_][A-Z0-9_]*$/.test(m[2])) && !/[\w)\]]/.test(lastSig === '\n' ? '' : (spaceBefore ? '' : lastSig))) {
          pendingHeredocs.push({ id: m[2] || m[3] || m[4] || m[5], indent: !!m[1], command: m[5] != null, at: i });
          mark(i, i + m[0].length, STRING);
          i += m[0].length; lastSig = '"'; spaceBefore = false; continue;
        }
      }
      if (c === '/') {
        const prevIsOperand = /[\w)\]}"]/.test(lastSig);
        const regexHere = !prevIsOperand || (spaceBefore && REGEX_BEFORE_WORDS.has(lastWord) && /\w/.test(lastSig)) ||
          (spaceBefore && /\w/.test(lastSig) && raw[i + 1] !== ' ' && raw[i + 1] !== '=' && lastSig !== ')' );
        if (regexHere && raw[i + 1] !== '/' ) {
          // a regex literal ends on its own line here; anything else is read as division
          let j = i + 1, inClass = false, ok = false;
          while (j < n && raw[j] !== '\n') {
            if (raw[j] === '\\') { j += 2; continue; }
            if (raw[j] === '[') inClass = true; else if (raw[j] === ']') inClass = false;
            else if (raw[j] === '/' && !inClass) { ok = true; break; }
            j++;
          }
          if (ok) { mark(i, j + 1, STRING); i = j + 1; while (i < n && /[a-z]/.test(raw[i])) i++; lastSig = '"'; spaceBefore = false; continue; }
        }
      }
      if (c === '?' && i + 1 < n && !/[\w)\]}"]/.test(spaceBefore ? '' : lastSig)) {
        // character literal: ?a, ?\n, ?`
        const len = raw[i + 1] === '\\' ? 3 : 2;
        if (raw[i + 1] !== ' ' && raw[i + 1] !== '\n' && !/\w/.test(raw[i + len] || '')) { mark(i, i + len, STRING); i += len; lastSig = '"'; spaceBefore = false; continue; }
      }
      if (c === '$' && /[`'"&+~*$?!@\/\\;,.=:<>]/.test(raw[i + 1] || '')) { i += 2; lastSig = 'x'; spaceBefore = false; continue; }
      if (/[A-Za-z_]/.test(c)) {
        let j = i + 1;
        while (j < n && /[\w?!]/.test(raw[j])) j++;
        lastWord = raw.slice(i, j); lastSig = raw[j - 1] === '?' || raw[j - 1] === '!' ? 'x' : raw[j - 1]; spaceBefore = false; i = j; continue;
      }
      lastSig = c; spaceBefore = false; i++;
    }
    return n;
  }

  try { code(0, false); } catch (_) { /* a lexer fault leaves the remainder classified as code, the previous behaviour */ }
  return { ctx, commands, strings };
}
