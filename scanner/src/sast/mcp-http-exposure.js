// An MCP server reachable over HTTP from the whole network (JS/TS).
//
// The stdio transport is reachable only by the process that started the server. The HTTP transports (SSE, streamable HTTP)
// are reachable by whoever can connect to the port, and every tool the server offers runs with the server's own credentials.
// `listen(port)` with no host binds every interface, so the tools are offered to the local network; and a browser on the
// same machine can be pointed at the port by any web page (DNS rebinding) unless the server checks Host or Origin.
//
// Reported at the `listen` call when the file builds an MCP HTTP transport from the SDK and listens with no host (or an
// all-interfaces literal). CWE-306 when the file has no request authentication at all; CWE-346 when it has some but nothing
// validates Host or Origin. Silent when listen names a host (a literal loopback address, or a variable: the operator
// chose), when the SDK's own rebinding protection or allowed-host list is configured, or when a middleware reads the Host
// or Origin header.

const SKIP = /(?:^|[\\/])(?:tests?|__tests__|spec|fixtures?|bench(?:marks?)?|examples?|samples?|node_modules|dist|build)(?:[\\/]|$)|\.(?:test|spec)\.[cm]?[jt]sx?$|\.d\.ts$/i;
const lineOf = (text, idx) => { let n = 1; for (let i = 0; i < idx; i++) if (text.charCodeAt(i) === 10) n++; return n; };

/** Split the top-level arguments of a call whose `(` is at `open`. Returns null when the call does not close nearby. */
function topLevelArgs(text, open) {
  const args = [];
  let depth = 0; let start = open + 1; let quote = null;
  for (let i = open; i < text.length && i < open + 4000; i++) {
    const c = text[i];
    if (quote) { if (c === '\\') i++; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      depth--;
      if (depth === 0) { const last = text.slice(start, i).trim(); if (last) args.push(last); return args; }
    } else if (c === ',' && depth === 1) { args.push(text.slice(start, i).trim()); start = i + 1; }
  }
  return null;
}

const isFunctionArg = (a) => /^(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::\s*[\w<>[\]| ]+)?\s*=>|[A-Za-z_$][\w$]*\s*=>)/.test(a);
const isAllInterfaces = (a) => /^['"`](?:0\.0\.0\.0|::|\[::\]|)['"`]$/.test(a);

export function scanMcpHttpExposure(file, raw) {
  if (!file || typeof raw !== 'string' || !/\.(?:[cm]?js|ts|tsx)$/i.test(file) || SKIP.test(file) || raw.length > 600_000) return [];
  // An HTTP transport of the MCP SDK, by import or by construction.
  if (!/@modelcontextprotocol\/sdk\/server\/(?:sse|streamableHttp)|\bnew\s+(?:SSEServerTransport|StreamableHTTPServerTransport)\s*\(/.test(raw)) return [];
  if (!/\.\s*listen\s*\(/.test(raw)) return [];
  // The SDK's rebinding protection, or the file's own Host/Origin validation.
  if (/\benableDnsRebindingProtection\s*:\s*true|\ballowedHosts\s*:|\ballowedOrigins\s*:|\bhostHeaderValidation\b|\blocalhostHostValidation\b/.test(raw)) return [];
  if (/\bheaders\s*(?:\.\s*(?:host|origin)\b|\[\s*['"](?:host|origin)['"]\s*\])|\.(?:get|header)\(\s*['"](?:host|origin)['"]\s*\)/i.test(raw)) return [];
  const authenticated = /\bheaders\s*(?:\.\s*authorization\b|\[\s*['"]authorization['"]\s*\])|\.(?:get|header)\(\s*['"]authorization['"]\s*\)|\b(?:requireBearerAuth|bearerAuth|passport\.authenticate|verifyToken|authenticate\w*|requireAuth\w*)\s*\(|\bextract\w*Token\w*\s*\(/i.test(raw);
  const findings = [];
  for (const m of raw.matchAll(/\b([A-Za-z_$][\w$]*)\s*\.\s*listen\s*\(/g)) {
    const args = topLevelArgs(raw, m.index + m[0].length - 1);
    if (!args || !args.length) continue;
    // listen(port), listen(port, callback), listen(port, '0.0.0.0', ...), listen({ port }) with no host.
    let exposed = false;
    if (/^\{/.test(args[0])) exposed = !/\bhost\s*:/.test(args[0]) || /\bhost\s*:\s*['"`](?:0\.0\.0\.0|::)['"`]/.test(args[0]);
    else if (args.length === 1) exposed = true;
    else exposed = isFunctionArg(args[1]) || isAllInterfaces(args[1]);
    if (!exposed) continue;
    const line = lineOf(raw, m.index);
    findings.push({
      id: `mcp-http-exposure:${file}:${line}`,
      file, line,
      vuln: authenticated
        ? 'MCP server listens on every interface with no Host or Origin check'
        : 'MCP server listens on every interface with no authentication',
      severity: authenticated ? 'medium' : 'high',
      cwe: authenticated ? 'CWE-346' : 'CWE-306',
      family: authenticated ? 'origin-validation' : 'missing-auth',
      parser: 'MCP',
      confidence: 0.7,
      description: authenticated
        ? `This MCP server is served over HTTP and \`${m[1]}.listen\` names no host, so it accepts connections on every interface, and nothing in the file checks the Host or Origin header. A web page open in a browser on the same machine can reach the port through DNS rebinding and call the server's tools with whatever credentials the server holds.`
        : `This MCP server is served over HTTP and \`${m[1]}.listen\` names no host, so it accepts connections on every interface, and nothing in the file authenticates a request. Anyone on the same network, and any web page through DNS rebinding, can call every tool the server offers.`,
      remediation: "Bind to loopback unless remote access is intended (`listen(port, '127.0.0.1')`), require a bearer token on every request, and validate the Host and Origin headers (the SDK transport takes `enableDnsRebindingProtection: true` with `allowedHosts`).",
      snippet: raw.slice(m.index, m.index + 80).split('\n')[0],
    });
  }
  return findings;
}
