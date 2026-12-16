// The `mlx` preset: an OpenAI-compatible chat server on loopback (llm-validator/mlx-endpoint.js). A stand-in HTTP server on
// loopback plays the model, so these run anywhere; nothing here needs MLX or Apple Silicon.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { resolveProvider, buildProviderRequest } from '../src/llm-validator/providers.js';
import { mlxEndpointConfig, DEFAULT_MLX_HOST, DEFAULT_MLX_MODEL } from '../src/llm-validator/mlx-endpoint.js';
import { listMlxModels } from '../src/llm-validator/mlx-models.js';
import { defaultLlmInvoke, resolveLlmInvokeWithDecision } from '../src/discovery/llm-invoke.js';
import { modelFetch } from '../src/egress/transport.js';
import { discoveryOptionsFromArgv, discoveryEnv, preflightDiscovery } from '../../bench/independent/discovery.mjs';

const VARS = ['AGENTIC_SECURITY_LLM_PRESET', 'AGENTIC_SECURITY_MLX_HOST', 'AGENTIC_SECURITY_LLM_MODEL', 'AGENTIC_SECURITY_LLM_ENDPOINT', 'AGENTIC_SECURITY_LLM_ENDPOINTS', 'AGENTIC_SECURITY_LLM_TIMEOUT_MS'];
async function withEnv(set, fn) {
  const saved = Object.fromEntries(VARS.map((k) => [k, process.env[k]]));
  for (const k of VARS) delete process.env[k];
  for (const [k, v] of Object.entries(set)) if (v !== undefined) process.env[k] = v;
  try { return await fn(); } finally { for (const k of VARS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } }
}
/** A loopback chat server: records each request and answers with `reply(body)`. */
async function chatServer(reply) {
  const seen = [];
  const srv = http.createServer((req, res) => {
    let raw = ''; req.on('data', (d) => { raw += d; }).on('end', () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: raw ? JSON.parse(raw) : null });
      if (req.url === '/v1/models') { res.setHeader('content-type', 'application/json'); return res.end(JSON.stringify({ object: 'list', data: [{ id: 'org/served-model' }] })); }
      const out = reply(raw ? JSON.parse(raw) : null);
      res.statusCode = out.status || 200; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(out.json ?? {}));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { host: `http://127.0.0.1:${srv.address().port}`, seen, close: () => new Promise((r) => srv.close(r)) };
}
const answer = (content, extra = {}) => ({ json: { choices: [{ message: { role: 'assistant', content }, finish_reason: 'stop' }], usage: { prompt_tokens: 11, completion_tokens: 3 }, ...extra } });

test('the mlx preset resolves to a loopback chat endpoint and never carries a credential', () => {
  const r = resolveProvider({ role: 'hunt', env: { AGENTIC_SECURITY_LLM_PRESET: 'mlx', AGENTIC_SECURITY_LLM_API_KEY: 'k-should-not-be-used' } });
  assert.equal(r.ok, true);
  assert.equal(r.config.provider, 'mlx'); assert.equal(r.config.egress, 'loopback-only');
  assert.equal(r.config.endpoint, `${DEFAULT_MLX_HOST}/v1/chat/completions`);
  assert.equal(r.config.model, DEFAULT_MLX_MODEL, 'the default asks for whatever the server was started with');
  assert.equal(r.config.apiKey, null);
  const req = buildProviderRequest(r.config, 'hello', 100);
  // Reasoning is turned off in the chat template: a thinking model (the Qwen3.5 family `mlx_lm` serves) otherwise spends the
  // whole output budget reasoning and returns no answer, which the validator reads as malformed (measured: every one of 8).
  assert.deepEqual(req.body, { model: DEFAULT_MLX_MODEL, max_tokens: 100, temperature: 0, chat_template_kwargs: { enable_thinking: false }, messages: [{ role: 'user', content: 'hello' }] });
  assert.equal(req.headers.Authorization, undefined);
  assert.deepEqual(req.extractUsage({ usage: { prompt_tokens: 5, completion_tokens: 2 } }), { inputTokens: 5, outputTokens: 2 });
  const named = resolveProvider({ role: 'validate', env: { AGENTIC_SECURITY_LLM_PRESET: 'mlx', AGENTIC_SECURITY_LLM_MODEL: 'org/m', AGENTIC_SECURITY_MLX_HOST: 'http://localhost:9000/' } });
  assert.equal(named.config.model, 'org/m'); assert.equal(named.config.endpoint, 'http://localhost:9000/v1/chat/completions');
});

test('a host that is not loopback is refused, with no opt-out, and the refusal does not fall through to another endpoint', () => {
  for (const host of ['http://models.example.com:8080', 'http://192.168.1.5:8080', 'http://0.0.0.0:8080', 'http://127.0.0.1@evil.example', 'http://user:pw@127.0.0.1:8080']) {
    const r = resolveProvider({ role: 'hunt', env: { AGENTIC_SECURITY_LLM_PRESET: 'mlx', AGENTIC_SECURITY_MLX_HOST: host, AGENTIC_SECURITY_LLM_ENDPOINT: 'https://api.example.com/v1', AGENTIC_SECURITY_OLLAMA_ALLOW_REMOTE: '1' } });
    assert.equal(r.ok, false, host); assert.equal(r.code, 'mlx-non-loopback-refused', host);
    assert.match(r.reason, /refuses a host that is not loopback/);
  }
  assert.equal(mlxEndpointConfig({ AGENTIC_SECURITY_MLX_HOST: 'not a url' }).code, 'mlx-host-invalid');
});

test('hunt calls go to the chat endpoint with a messages body; an empty or failed reply is a failed call', async () => {
  let mode = 'ok';
  const s = await chatServer(() => (mode === 'ok' ? answer('{"candidates":[]}') : mode === 'empty' ? answer('', {}) : { status: 500, json: { error: 'x' } }));
  try {
    await withEnv({ AGENTIC_SECURITY_LLM_PRESET: 'mlx', AGENTIC_SECURITY_MLX_HOST: s.host }, async () => {
      assert.equal(await defaultLlmInvoke('review this'), '{"candidates":[]}');
      const sent = s.seen.at(-1);
      assert.equal(sent.url, '/v1/chat/completions'); assert.equal(sent.method, 'POST');
      assert.deepEqual(sent.body.messages, [{ role: 'user', content: 'review this' }]);
      assert.equal(sent.body.temperature, 0); assert.equal(sent.body.model, DEFAULT_MLX_MODEL);
      assert.deepEqual(sent.body.chat_template_kwargs, { enable_thinking: false });
      assert.equal(sent.headers.authorization, undefined);
      mode = 'empty'; await assert.rejects(() => defaultLlmInvoke('x'), /mlx server returned no text/);
      mode = 'error'; await assert.rejects(() => defaultLlmInvoke('x'), /mlx server returned HTTP 500/);
      const d = resolveLlmInvokeWithDecision({ purpose: 'discovery-hunter' });
      assert.equal(typeof d.invoke, 'function'); assert.equal(d.decision.allowed, true); assert.equal(d.decision.provider, 'mlx');
    });
  } finally { await s.close(); }
});

test('under the mlx preset a refused host yields no callable model, and a remote consensus voter is refused', async () => {
  await withEnv({ AGENTIC_SECURITY_LLM_PRESET: 'mlx', AGENTIC_SECURITY_MLX_HOST: 'http://198.51.100.7:8080', AGENTIC_SECURITY_LLM_ENDPOINT: 'https://api.example.com/v1' }, async () => {
    const d = resolveLlmInvokeWithDecision({});
    assert.equal(d.invoke, null); assert.equal(d.decision.allowed, false); assert.match(d.decision.reason, /not loopback/);
    await assert.rejects(() => defaultLlmInvoke('x'), /not loopback/);
  });
  await withEnv({ AGENTIC_SECURITY_LLM_PRESET: 'mlx' }, async () => {
    const d = resolveLlmInvokeWithDecision({ endpoints: 'https://api.example.com/a' });
    assert.equal(d.invoke, null); assert.match(d.decision.reason, /'mlx' preset keeps every prompt on this machine/);
  });
});

test('listMlxModels reads the served models; an unreachable server is reported, not thrown', async () => {
  const s = await chatServer(() => answer('x'));
  try { assert.deepEqual(await listMlxModels({ host: s.host, fetchImpl: modelFetch }), { ok: true, models: ['org/served-model'] }); } finally { await s.close(); }
  const gone = await listMlxModels({ host: s.host, fetchImpl: modelFetch, timeoutMs: 500 });
  assert.equal(gone.ok, false); assert.equal(gone.code, 'mlx-unreachable');
  assert.equal((await listMlxModels({ host: 'http://example.com', fetchImpl: modelFetch })).code, 'mlx-non-loopback-refused');
});

test('the bench takes an MLX server as a local model and records it as loopback, never as hosted', async () => {
  const opts = discoveryOptionsFromArgv(['--discovery', '--discovery-provider=mlx', '--discovery-model=org/served-model'], {});
  assert.equal(opts.provider, 'mlx'); assert.equal(opts.host, 'http://127.0.0.1:8080');
  assert.equal(discoveryEnv(opts).AGENTIC_SECURITY_LLM_PRESET, 'mlx');
  assert.equal(discoveryEnv(opts).AGENTIC_SECURITY_MLX_HOST, 'http://127.0.0.1:8080');
  const id = await preflightDiscovery(opts, { listModels: async () => ({ ok: true, models: ['org/served-model'] }), env: {} });
  assert.equal(id.provider, 'mlx'); assert.equal(id.modelEndpointMode, 'loopback');
  await assert.rejects(() => preflightDiscovery(opts, { listModels: async () => ({ ok: true, models: ['other/model'] }), env: {} }), /is not the one the MLX server .* is serving/);
  await assert.rejects(() => preflightDiscovery(opts, { listModels: async () => ({ ok: false, code: 'mlx-unreachable', reason: 'refused' }), env: {} }), /no MLX server is reachable/);
  await assert.rejects(() => preflightDiscovery({ ...opts, host: 'http://10.0.0.5:8080' }, { env: {} }), /is not loopback/);
  assert.throws(() => discoveryOptionsFromArgv(['--discovery', '--discovery-provider=mlx', '--discovery-model=m', '--discovery-endpoint=http://127.0.0.1:1/', '--discovery-consent=hosted'], {}), /cannot be combined/);
  assert.throws(() => discoveryOptionsFromArgv(['--discovery', '--discovery-provider=other', '--discovery-model=m'], {}), /must be "ollama" or "mlx"/);
  assert.equal(discoveryOptionsFromArgv(['--discovery', '--discovery-model=m'], {}).provider, undefined, 'the default stays Ollama');
});
