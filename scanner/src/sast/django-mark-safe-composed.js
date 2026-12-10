// `mark_safe` over markup assembled from a value (CWE-79), Python.
//
// `mark_safe` tells the template engine the string is finished HTML and must not be escaped. Applied to a literal that is
// true. Applied to `"<b>" + title + "</b>"` it also vouches for `title`, which nobody escaped: whatever markup the value
// carries is rendered. The safe form builds the same string with `format_html("<b>{}</b>", title)`, which escapes each
// argument, and that form is silent here.
//
// Reported when the argument of `mark_safe(...)` joins a string literal containing a tag with at least one value that is
// not a literal: `+`, an f-string field, `%` formatting or `.format(...)`. Silent when every joined value is visibly
// escaped or inert at the call (escape, conditional_escape, format_html, escapejs, urlencode, quote, a number conversion,
// a translation of a literal, `reverse(...)`, a constant in capitals, a `.pk`/`.id`), and in tests and migrations.

const SKIP = /(?:^|[\\/])(?:tests?|fixtures?|bench(?:marks?)?|examples?|migrations|site-packages|node_modules)(?:[\\/]|$)|(?:^|[\\/])(?:test_[^\\/]*|[^\\/]*_test|conftest)\.py$/i;
const lineOf = (text, idx) => { let n = 1; for (let i = 0; i < idx; i++) if (text.charCodeAt(i) === 10) n++; return n; };

// Calls whose result is escaped or inert, by the last segment of the dotted name (`html.escape(` and `escape(` alike).
const SAFE_NAMES = new Set(['escape', 'conditional_escape', 'format_html', 'format_html_join', 'escapejs', 'urlencode', 'urlquote', 'quote', 'quote_plus', 'force_escape', 'strip_tags', 'linebreaks', 'json_script', 'int', 'float', 'len', 'reverse', 'reverse_lazy', 'static', '_', 'gettext', 'gettext_lazy', 'ugettext', 'ugettext_lazy', 'ngettext', 'pgettext', 'clean', 'render_to_string', 'mark_safe', 'date_format', 'localize', 'number_format', 'floatformat', 'intcomma']);
function isSafeCall(e) {
  const open = e.indexOf('(');
  if (open <= 0) return false;
  const dotted = e.slice(0, open).trim();
  if (!/^[\w.]+$/.test(dotted)) return false;
  const name = dotted.slice(dotted.lastIndexOf('.') + 1);
  if (SAFE_NAMES.has(name) || name.startsWith('sanitize')) return true;
  // str(int(x)), str(len(x)), capfirst(_("...")): a wrapper around an inert value.
  const inner = e.slice(open + 1).trimStart();
  return (name === 'str' && /^(?:int|len|float)\(/.test(inner)) || (name === 'capfirst' && /^_\(/.test(inner));
}

/** Balanced argument text of the call opening at `open`, with string literal spans. */
function readCall(text, open) {
  let depth = 0; let quote = null; const strings = [];
  for (let i = open; i < text.length && i < open + 3000; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\') { i++; continue; }
      if (text.startsWith(quote.q, i)) { strings.push({ start: quote.start, end: i + quote.q.length, prefix: quote.prefix, body: text.slice(quote.bodyStart, i) }); i += quote.q.length - 1; quote = null; }
      continue;
    }
    if (c === '"' || c === "'") {
      const q = text.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
      const pm = /([A-Za-z]{0,3})$/.exec(text.slice(Math.max(0, i - 3), i));
      const prefix = pm && /^[rRfFbBuU]+$/.test(pm[1]) ? pm[1].toLowerCase() : '';
      quote = { q, start: i - prefix.length, bodyStart: i + q.length, prefix };
      i += q.length - 1; continue;
    }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { depth--; if (depth === 0) return { end: i, args: text.slice(open + 1, i), strings: strings.map((s) => ({ ...s, start: s.start - open - 1, end: s.end - open - 1 })) }; }
  }
  return null;
}

const inert = (expr) => {
  const e = expr.trim();
  if (!e) return true;
  if (/^[A-Z][A-Z0-9_]*$/.test(e)) return true;            // a constant
  if (/^\d+$/.test(e)) return true;
  if (/\.(?:pk|id|count\(\)|language|language_code|lang|locale|slug)$/.test(e)) return true;   // identifiers and codes, not free text
  if (isSafeCall(e)) return true;
  return false;
};

export function scanDjangoMarkSafeComposed(file, raw) {
  if (!file || typeof raw !== 'string' || !/\.py$/i.test(file) || SKIP.test(file) || raw.length > 600_000) return [];
  if (!raw.includes('mark_safe(')) return [];
  const findings = [];
  for (const m of raw.matchAll(/\bmark_safe\(/g)) {
    if (/\bdef\s+$/.test(raw.slice(Math.max(0, m.index - 8), m.index))) continue;
    const call = readCall(raw, m.index + m[0].length - 1);
    if (!call) continue;
    const { args, strings } = call;
    // A literal holding a tag.
    if (!strings.some((s) => /<\/?[A-Za-z][^>]*>?/.test(s.body))) continue;
    // The parts of the argument outside string literals.
    let outside = ''; let pos = 0;
    for (const s of strings) { outside += args.slice(pos, s.start) + ' \u0000 '; pos = s.end; }
    outside += args.slice(pos);
    const values = [];
    // f-string fields
    for (const s of strings) if (s.prefix.includes('f')) for (const f of s.body.matchAll(/(?<!\{)\{([^{}!:]+)(?:![rsa])?(?::[^{}]*)?\}(?!\})/g)) values.push(f[1]);
    // a + b + c
    if (/\+/.test(outside)) for (const part of outside.split('+')) { const p = part.replace(/\u0000/g, '').trim(); if (p && !/^[()\s]*$/.test(p)) values.push(p.replace(/^\(+|\)+$/g, '')); }
    // "..." % x  and  "...".format(x)
    const pct = /\u0000\s*%\s*(.+)$/s.exec(outside);
    if (pct) for (const part of pct[1].replace(/^\(|\)\s*$/g, '').split(',')) if (part.trim()) values.push(part);
    const fmt = /\u0000\s*\.format\((.*)\)\s*$/s.exec(outside);
    if (fmt) for (const part of fmt[1].split(',')) if (part.trim()) values.push(part.replace(/^\s*\w+\s*=\s*/, ''));
    const live = values.filter((v) => !inert(v));
    if (!live.length) continue;
    const line = lineOf(raw, m.index);
    findings.push({
      id: `mark-safe-composed:${file}:${line}`,
      file, line,
      vuln: 'mark_safe over markup assembled from an unescaped value',
      severity: 'medium',
      cwe: 'CWE-79',
      family: 'xss',
      parser: 'DJANGO',
      confidence: 0.55,
      description: `\`mark_safe\` marks the whole string as trusted HTML, including \`${live[0].trim().slice(0, 60)}\`, which is joined into the markup without escaping. If that value can hold text a user typed (an object's title or name, a field shown in the admin), its markup is rendered as written.`,
      remediation: 'Build the markup with `format_html("<b>{}</b>", value)`, which escapes each argument, or wrap the value in `escape(...)` before joining it.',
      snippet: raw.slice(m.index, Math.min(call.end + 1, m.index + 160)).split('\n')[0],
    });
  }
  return findings;
}
