// Review M09: the context a request was admitted with is sent (num_ctx), the configured concurrency is enforced per server, and
// a model that ran out of memory at a context is not asked the same thing again in the run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { callOllamaChat, buildOllamaChatBody, _resetOllamaAdmission } from '../src/llm-validator/ollama-provider.js';
import { answerLocalTags, registerLocalTestModel } from './helpers/fake-ollama-tags.js';

const MODEL = registerLocalTestModel('admission-test:1b');
const T = { connectTimeoutMs: 2000, requestTimeoutMs: 5000 };
const ok = (res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ message: { role: 'assistant', content: 'x' }, done: true, prompt_eval_count: 3, eval_count: 1 })); };

function server(chat) {
  const s = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/api/chat') return chat(req, res, JSON.parse(body));
      if (answerLocalTags(req, res)) return;
      res.writeHead(404); res.end('{}');
    });
  });
  return new Promise((r) => s.listen(0, '127.0.0.1', () => r({ s, host: `http://127.0.0.1:${s.address().port}` })));
}

test('num_ctx carries the admitted context, from the call or AGENTIC_SECURITY_OLLAMA_NUM_CTX; absent means the server default', async () => {
  assert.equal(buildOllamaChatBody({ model: 'm', messages: [], contextTokens: 2048 }).options.num_ctx, 2048);
  assert.equal('num_ctx' in buildOllamaChatBody({ model: 'm', messages: [] }).options, false);
  _resetOllamaAdmission();
  const seen = [];
  const { s, host } = await server((req, res, json) => { seen.push(json.options.num_ctx); ok(res); });
  const prev = process.env.AGENTIC_SECURITY_OLLAMA_NUM_CTX;
  try {
    await callOllamaChat({ host, model: MODEL, messages: [{ role: 'user', content: 'a' }], contextTokens: 4096, timeouts: T });
    process.env.AGENTIC_SECURITY_OLLAMA_NUM_CTX = '8192';
    await callOllamaChat({ host, model: MODEL, messages: [{ role: 'user', content: 'a' }], timeouts: T });
    assert.deepEqual(seen, [4096, 8192]);
  } finally { if (prev === undefined) delete process.env.AGENTIC_SECURITY_OLLAMA_NUM_CTX; else process.env.AGENTIC_SECURITY_OLLAMA_NUM_CTX = prev; s.close(); }
});

test('overlapping calls to one server never exceed AGENTIC_SECURITY_OLLAMA_MAX_CONCURRENCY', async () => {
  _resetOllamaAdmission();
  let active = 0, peak = 0;
  const { s, host } = await server((req, res) => { active++; peak = Math.max(peak, active); setTimeout(() => { active--; ok(res); }, 60); });
  const prev = process.env.AGENTIC_SECURITY_OLLAMA_MAX_CONCURRENCY;
  try {
    for (const limit of [1, 2]) {
      process.env.AGENTIC_SECURITY_OLLAMA_MAX_CONCURRENCY = String(limit); peak = 0;
      const rs = await Promise.all(Array.from({ length: 5 }, () => callOllamaChat({ host, model: MODEL, messages: [{ role: 'user', content: 'a' }], timeouts: T })));
      assert.ok(rs.every((r) => r.ok));
      assert.equal(peak, limit, `limit ${limit}`);
    }
  } finally { if (prev === undefined) delete process.env.AGENTIC_SECURITY_OLLAMA_MAX_CONCURRENCY; else process.env.AGENTIC_SECURITY_OLLAMA_MAX_CONCURRENCY = prev; s.close(); }
});

test('after an out-of-memory reply the same model and context fail at once; a smaller context is asked', async () => {
  _resetOllamaAdmission();
  const asked = [];
  const { s, host } = await server((req, res, json) => {
    asked.push(json.options.num_ctx);
    if (json.options.num_ctx >= 8192) { res.writeHead(500, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: 'model requires more system memory than is available' })); return; }
    ok(res);
  });
  try {
    const call = (ctx) => callOllamaChat({ host, model: MODEL, messages: [{ role: 'user', content: 'a' }], contextTokens: ctx, timeouts: T });
    const first = await call(8192);
    assert.equal(first.ok, false); assert.equal(first.code, 'ollama-model-out-of-memory');
    const again = await call(8192);
    assert.equal(again.ok, false); assert.equal(again.code, 'ollama-model-out-of-memory');
    assert.match(again.reason, /not asked again/);
    assert.deepEqual(asked, [8192], 'the server was not asked a second time');
    assert.equal((await call(2048)).ok, true, 'a smaller context is a different request');
    assert.deepEqual(asked, [8192, 2048]);
  } finally { s.close(); }
});
