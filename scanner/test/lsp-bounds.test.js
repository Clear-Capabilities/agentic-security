// Review M10: the LSP server bounds what it buffers and how many scans it runs at once.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scheduleScan, MAX_FRAME_BYTES } from '../src/lsp/server.js';

const LSP_BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'agentic-security-lsp.js');
const frame = (obj) => { const j = JSON.stringify(obj); return `Content-Length: ${Buffer.byteLength(j)}\r\n\r\n${j}`; };

test('scans run one at a time; a burst of saves of one file costs at most two scans of it', async () => {
  let running = 0, peak = 0; const seen = [];
  let release; const gate = new Promise((r) => { release = r; });
  const run = async (uri) => { running++; peak = Math.max(peak, running); seen.push(uri); if (seen.length === 1) await gate; running--; };
  scheduleScan('file:///a', run);
  for (let i = 0; i < 10; i++) scheduleScan('file:///a', run); // saved ten times while the first scan runs
  scheduleScan('file:///b', run);
  release();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(peak, 1);
  assert.deepEqual(seen, ['file:///a', 'file:///a', 'file:///b']);
});

test('an oversized message is skipped without being held, and the next one is answered', async () => {
  const proc = spawn(process.execPath, [LSP_BIN], { stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '', err = '';
  proc.stdout.on('data', (d) => { out += d; });
  proc.stderr.on('data', (d) => { err += d; });
  try {
    const big = MAX_FRAME_BYTES + 1024;
    proc.stdin.write(`Content-Length: ${big}\r\n\r\n`);
    const chunk = Buffer.alloc(1024 * 1024, 0x20);
    for (let sent = 0; sent < big; sent += chunk.length) proc.stdin.write(chunk.subarray(0, Math.min(chunk.length, big - sent)));
    proc.stdin.write(frame({ jsonrpc: '2.0', id: 7, method: 'shutdown' }));
    const deadline = Date.now() + 20000;
    while (!/"id":7/.test(out) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    assert.match(out, /"id":7/, 'the message after the oversized one is answered');
    assert.match(err, /over the \d+-byte limit, skipped/);
  } finally { proc.kill(); }
});
