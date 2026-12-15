// Stdio transport for the MCP server — newline-delimited JSON in/out.
//
// MCP's stdio transport is NDJSON: one JSON-RPC message per line on stdin,
// one response per line on stdout. stderr is reserved for logging.
//
// Hardening:
//   - Per-message line cap (MAX_LINE_BYTES). A line over the cap is dropped
//     and the buffer state is reset so a long oversize payload can't peg
//     the parser via `buf += chunk` growth.
//   - Buffer hard cap (MAX_BUFFER_BYTES). Reached if input arrives with no
//     newlines (e.g., a peer streaming a 4GB stream of `a`). On overflow we
//     emit a parse-error response and reset.

import { createServer } from './server.js';

const MAX_LINE_BYTES = 4 * 1024 * 1024;        // 4 MB per JSON-RPC message
const MAX_BUFFER_BYTES = 8 * 1024 * 1024;      // 8 MB sliding buffer
// Review M10: messages are handled one at a time, in arrival order. The data handler used to await each tool call itself, so a
// second chunk started its own calls while the first were still running: nothing bounded the work in flight. Complete lines now
// wait in a queue; past MAX_PENDING_BYTES of waiting input stdin is paused until half of it has drained, and a reply waits for
// stdout to drain before the next message is handled.
export const MAX_PENDING_BYTES = 16 * 1024 * 1024;

export function runStdio({
  stdin = process.stdin,
  stdout = process.stdout,
  stderr = process.stderr,
  sessionRoot = process.cwd(),
  server = createServer({ sessionRoot }),
} = {}) {
  let buf = '';
  let overflowSkip = false; // true while we are dropping bytes until the next newline

  stdin.setEncoding('utf8');

  stdin.on('data', async (chunk) => {
    if (overflowSkip) {
      const nl = chunk.indexOf('\n');
      if (nl === -1) return;
      // Resume after the next newline.
      chunk = chunk.slice(nl + 1);
      overflowSkip = false;
    }

    buf += chunk;

    // Hard buffer cap — only triggers if a peer is streaming without newlines.
    if (buf.length > MAX_BUFFER_BYTES) {
      stderr.write(`mcp: input buffer exceeded ${MAX_BUFFER_BYTES} bytes — dropping until next newline\n`);
      const errResponse = { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: input too large' } };
      stdout.write(JSON.stringify(errResponse) + '\n');
      buf = '';
      overflowSkip = true;
      return;
    }

    let nl;
    while ((nl = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      pending.push(line); pendingBytes += line.length;
    }
    if (pendingBytes > MAX_PENDING_BYTES && !paused) { paused = true; stdin.pause(); }
    drain();
  });

  const pending = [];
  let pendingBytes = 0;
  let paused = false;
  let draining = false;
  const write = (obj) => new Promise((resolve) => { if (stdout.write(JSON.stringify(obj) + '\n')) resolve(); else stdout.once('drain', resolve); });
  async function handleLine(line) {
    if (line.length > MAX_LINE_BYTES) {
      stderr.write(`mcp: dropped oversize line (${line.length} > ${MAX_LINE_BYTES} bytes)\n`);
      return write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: line too large' } });
    }
    let msg;
    try { msg = JSON.parse(line); }
    catch (e) {
      stderr.write(`mcp: failed to parse line as JSON: ${e.message}\n`);
      return write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    }
    try {
      const response = await server.handleRequest(msg);
      if (response !== null) await write(response);
    } catch (e) {
      stderr.write(`mcp: handler threw: ${e.message}\n`);
      await write({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32603, message: 'Internal error', data: e.message } });
    }
  }
  async function drain() {
    if (draining) return;
    draining = true;
    try {
      while (pending.length) {
        const line = pending.shift(); pendingBytes -= line.length;
        if (paused && pendingBytes <= MAX_PENDING_BYTES / 2) { paused = false; stdin.resume(); }
        await handleLine(line);
      }
    } finally { draining = false; }
  }

  stdin.on('end', () => { process.exit(0); });
}
