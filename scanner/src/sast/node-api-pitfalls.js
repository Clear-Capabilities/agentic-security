// Three small, decidable misuses of runtime APIs where the code reads as protective and does nothing. Each was found in a
// real advisory's vulnerable code; each has one unambiguous correct form to point at, and that form silences the rule.
//
//   scanDeadStreamEvent   a cleanup handler registered for a stream event that Node streams never emit ('finished',
//                         'closed', 'ended'). The handler never runs, so the connection, client or descriptor it releases
//                         is held for the life of the process (CWE-772). JS/TS.
//   scanBlockListFamily   `net.BlockList#check(address)` with one argument. The family defaults to 'ipv4'; an IPv6 address,
//                         including an IPv4-mapped one, is reported as not blocked whatever the list holds (CWE-918 when the
//                         list guards an outbound request, else CWE-284). JS/TS.
//   scanNulTruncation     truncation at a NUL byte written as "NUL, then any characters" with a dot that does not cross a
//                         line break: text after the first line break survives, so two readers of the same field disagree
//                         about where the name ends (CWE-158). JS/TS and Python.

const lineOf = (text, idx) => { let n = 1; for (let i = 0; i < idx; i++) if (text.charCodeAt(i) === 10) n++; return n; };
const reEscape = (t) => String(t).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const isJs = (file) => /\.(?:[cm]?js|jsx|ts|tsx)$/i.test(file);
const SKIP = /(?:^|[\\/])(?:tests?|__tests__|spec|fixtures?|bench(?:marks?)?|examples?|node_modules|dist|build)(?:[\\/]|$)|\.(?:test|spec)\.[cm]?[jt]sx?$|\.min\.js$|\.d\.ts$/i;

// ── A handler for an event no stream emits ──────────────────────────────────

const DEAD_EVENTS = { finished: 'finish (writable side done), end (readable side done) or close', closed: 'close', ended: 'end' };
const STREAM_MAKERS = /\b(?:create(?:Read|Write)Stream|new\s+(?:PassThrough|Transform|Readable|Writable|Duplex)|Readable\.from|\.pipe|pipeline|GetObjectCommand|createGunzip|createGzip|createInflate|createDeflate)\b/;

export function scanDeadStreamEvent(file, raw) {
  if (!file || typeof raw !== 'string' || !isJs(file) || SKIP.test(file) || raw.length > 600_000) return [];
  if (!/\.\s*(?:on|once|addListener)\(\s*['"](?:finished|closed|ended)['"]/.test(raw)) return [];
  const findings = [];
  const re = /\b([A-Za-z_$][\w$]*)\s*\.\s*(on|once|addListener)\(\s*(['"])(finished|closed|ended)\3\s*,/g;
  let m;
  while ((m = re.exec(raw))) {
    const [, recv, , , evt] = m;
    // A custom emitter that does emit the event (here or by an emitter the file declares) is its own protocol.
    if (new RegExp(`\\.emit\\(\\s*['"]${evt}['"]`).test(raw)) continue;
    // The receiver must be a stream: by what it was assigned from, or by a name that says so.
    const R = reEscape(recv);
    const assign = new RegExp(`(?:\\b(?:const|let|var)\\s+|[{,]\\s*(?:\\w+\\s*:\\s*)?)${R}\\b[^=;\\n]{0,60}=\\s*([^;\\n]{0,200})`).exec(raw);
    const destructured = new RegExp(`\\{[^}]{0,80}\\bBody\\s*:\\s*${R}\\b[^}]{0,80}\\}\\s*=`).test(raw);
    const byMaker = destructured || (assign && STREAM_MAKERS.test(assign[1]));
    const byName = /stream$/i.test(recv) || /^(?:res|response|req|request|socket|writer|reader|upload|download|archive|output|input)$/i.test(recv);
    if (!byMaker && !byName) continue;
    // The handler has to release something for the missing call to matter.
    const handler = raw.slice(m.index, m.index + 400);
    if (!/\b(?:destroy|close|end|release|unlink|disconnect|abort|cleanup|clean|delete|clear\w*|dispose|resolve|reject|done|next|callback|cb)\b/.test(handler.slice(m[0].length))) continue;
    const line = lineOf(raw, m.index);
    findings.push({
      id: `dead-stream-event:${file}:${line}`,
      file, line,
      vuln: `Cleanup registered for a stream event that is never emitted ('${evt}')`,
      severity: 'medium',
      cwe: 'CWE-772',
      family: 'resource-exhaustion',
      parser: 'API-PITFALL',
      confidence: byMaker ? 0.75 : 0.55,
      description: `\`${recv}.${m[2]}('${evt}', ...)\` waits for an event Node streams do not have, so the handler never runs and whatever it releases (a client, a connection, a file descriptor, a pending promise) is kept. Under load each request leaks one, until the pool or the descriptor table is exhausted.`,
      remediation: `Listen for ${DEAD_EVENTS[evt]}. To release a resource when a stream is done for any reason, including an error or a client that went away, use 'close' or stream.finished(stream, callback).`,
      snippet: raw.slice(raw.lastIndexOf('\n', m.index) + 1, raw.indexOf('\n', m.index) === -1 ? raw.length : raw.indexOf('\n', m.index)).trim().slice(0, 160),
    });
  }
  return findings;
}

// ── net.BlockList#check without the address family ──────────────────────────

export function scanBlockListFamily(file, raw) {
  if (!file || typeof raw !== 'string' || !isJs(file) || SKIP.test(file) || raw.length > 600_000) return [];
  if (!/\bnew\s+(?:net\s*\.\s*)?BlockList\s*\(/.test(raw)) return [];
  const names = new Set();
  for (const m of raw.matchAll(/\b([A-Za-z_$][\w$.]*)\s*(?::\s*[\w.]+\s*)?=\s*new\s+(?:net\s*\.\s*)?BlockList\s*\(/g)) names.add(m[1].replace(/^this\./, ''));
  if (!names.size) return [];
  // The file already separates the families somewhere: a caller that only ever passes IPv4 is not judged.
  if (/\bisIPv4\s*\(|\bisIP\s*\([^)]*\)\s*(?:===?|!==?)\s*4\b|\bfamily\s*===?\s*['"]?(?:IPv4|4)\b/.test(raw)) return [];
  const findings = [];
  for (const name of names) {
    const re = new RegExp(`(?:\\bthis\\s*\\.\\s*)?\\b${reEscape(name)}\\s*\\.\\s*check\\(\\s*([^(),]{1,80})\\)`, 'g');
    let m;
    while ((m = re.exec(raw))) {
      const line = lineOf(raw, m.index);
      const outbound = /\b(?:fetch|axios|request|got|lookup|dns|url|URL|redirect|webhook|import|download|proxy)\b/.test(raw);
      findings.push({
        id: `blocklist-family:${file}:${line}`,
        file, line,
        vuln: 'IP block list checked without the address family (IPv6 addresses never match)',
        severity: 'medium',
        cwe: outbound ? 'CWE-918' : 'CWE-284',
        family: outbound ? 'ssrf' : 'access-control',
        parser: 'API-PITFALL',
        confidence: 0.7,
        description: `\`${name}.check(${m[1].trim()})\` passes no family, and the default is 'ipv4'. When the address is IPv6 (\`::1\`, a unique-local or link-local address, or an IPv4-mapped \`::ffff:127.0.0.1\`) the call answers "not blocked" whatever ranges the list holds, so a deny list of private ranges is bypassed by naming the host in IPv6.`,
        remediation: "Pass the family: `list.check(ip, net.isIP(ip) === 6 ? 'ipv6' : 'ipv4')`, add the IPv6 ranges with `addSubnet(net, prefix, 'ipv6')`, and treat an IPv4-mapped IPv6 address as the IPv4 address it carries.",
        snippet: m[0].slice(0, 160),
      });
    }
  }
  return findings;
}

// ── Truncation at NUL that stops at a line break ────────────────────────────

export function scanNulTruncation(file, raw) {
  if (!file || typeof raw !== 'string' || SKIP.test(file) || raw.length > 600_000) return [];
  const findings = [];
  const push = (idx, text, how) => {
    const line = lineOf(raw, idx);
    findings.push({
      id: `nul-truncation:${file}:${line}`,
      file, line,
      vuln: 'NUL truncation that stops at a line break',
      severity: 'medium',
      cwe: 'CWE-158',
      family: 'input-validation',
      parser: 'API-PITFALL',
      confidence: 0.7,
      description: `This removes "a NUL byte and everything after it", but the dot does not match a line break, so for \`name\\0junk\\nmore\` the text after the line break is kept and the NUL stays. A second reader of the same bytes that stops at the NUL (a C library, the kernel, another parser) sees a different name, which is how a checked name and a used name come apart.`,
      remediation: how,
      snippet: text.slice(0, 160),
    });
  };
  if (isJs(file)) {
    // .replace(/\0.*/, '')   also \x00, \u0000, an optional `$`, any flags without `s`
    for (const m of raw.matchAll(/\.replace\(\s*\/(?:\\0|\\x00|\\u0000)\.\*\$?\/([a-z]*)\s*,\s*(['"`])\2\s*\)/g)) {
      if (m[1].includes('s')) continue;
      push(m.index, m[0], "Add the `s` flag (`/\\0.*/s`) or use `[^]*`, or cut at the index: `const i = s.indexOf('\\0'); if (i !== -1) s = s.slice(0, i)`.");
    }
  } else if (/\.py$/i.test(file)) {
    for (const m of raw.matchAll(/\bre\.sub\(\s*[rb]{0,2}(['"])(?:\\0|\\x00|\\u0000|\\000)\.\*\$?\1\s*,\s*[rb]{0,2}(['"])\2\s*,([^\n]{0,160})/g)) {
      if (/\bre\.(?:DOTALL|S)\b|flags\s*=/.test(m[3])) continue;
      push(m.index, m[0], "Pass `flags=re.DOTALL`, or cut at the index: `s = s.split('\\x00', 1)[0]`.");
    }
  }
  return findings;
}
