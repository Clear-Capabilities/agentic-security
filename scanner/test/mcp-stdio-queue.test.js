// Review M10: the MCP stdio transport handles one message at a time, in order, and pauses its input when too much is waiting.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { runStdio, MAX_PENDING_BYTES } from '../src/mcp/stdio.js';

function harness(delayMs) {
  const stdin = new PassThrough(); const stdout = new PassThrough(); const stderr = new PassThrough();
  let active = 0, peak = 0; const order = [];
  const server = { async handleRequest(msg) { active++; peak = Math.max(peak, active); await new Promise((r) => setTimeout(r, delayMs)); active--; order.push(msg.id); return { jsonrpc: '2.0', id: msg.id, result: {} }; } };
  let out = ''; stdout.on('data', (d) => { out += d; });
  runStdio({ stdin, stdout, stderr, server });
  return { stdin, get out() { return out; }, get peak() { return peak; }, order };
}

test('messages arriving in separate chunks are handled one at a time, in order', async () => {
  const h = harness(30);
  for (let i = 1; i <= 5; i++) h.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method: 'x' }) + '\n');
  await new Promise((r) => setTimeout(r, 400));
  assert.equal(h.peak, 1);
  assert.deepEqual(h.order, [1, 2, 3, 4, 5]);
  assert.equal(h.out.trim().split('\n').length, 5);
});

test('input is paused while more than MAX_PENDING_BYTES wait, and resumed as it drains', async () => {
  const h = harness(5);
  const line = JSON.stringify({ jsonrpc: '2.0', id: 0, method: 'x', params: { pad: 'p'.repeat(1024 * 1024) } }) + '\n';
  const n = Math.ceil(MAX_PENDING_BYTES / line.length) + 4;
  for (let i = 0; i < n; i++) h.stdin.write(line.replace('"id":0', `"id":${i + 1}`));
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(h.stdin.isPaused(), true, 'paused while the queue is over the limit');
  const deadline = Date.now() + 10000;
  while (h.order.length < n && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
  assert.equal(h.order.length, n, 'every message is still answered');
  assert.equal(h.stdin.isPaused(), false, 'resumed once drained');
});
