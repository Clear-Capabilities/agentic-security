// The `mlx` preset: a model served on this machine by an OpenAI-compatible chat server.
//
// Written for `mlx_lm.server` (Apple's MLX runtime on Apple Silicon), which is what the name says. Nothing here is specific to
// MLX on the wire: the preset posts `{model, messages, max_tokens, temperature}` to `<host>/v1/chat/completions` and reads
// `choices[0].message.content`, so any local server that speaks that protocol answers it.
//
// WHY A THIRD LOCAL PRESET. `local` keeps the legacy `{prompt, model}` body for the servers that already expect it, and an
// OpenAI-compatible server rejects that body. `ollama` speaks Ollama's native protocol. A machine that runs MLX had no preset
// that both reached its server and kept the local promise, and the only way to call it was the bring-your-own endpoint, which
// promises nothing about where a prompt goes and is reported as remote.
//
// THE PROMISE IS THE SAME AS `local`: the host must be a literal loopback address or the name `localhost`, checked on the URL
// as written and never by resolving it (local-endpoint.js). There is no opt-out. A host that is not loopback is refused, and
// the refusal is returned to the caller; it never falls through to another provider.
//
// WHAT THE PRESET CANNOT SEE. It checks where the request goes, not what the server does with it. `mlx_lm.server` runs the
// model in its own process; a different program listening on the same port could forward a prompt anywhere.
import { isLoopbackUrl } from './local-endpoint.js';

export const DEFAULT_MLX_HOST = 'http://127.0.0.1:8080';
// `mlx_lm.server` answers this name with the model it was started with. A real model id in a request makes the server load
// that model, fetching it if it is not on disk, so the default never names one.
export const DEFAULT_MLX_MODEL = 'default_model';
const DEFAULT_CONNECT_TIMEOUT_MS = 3000;
const DEFAULT_REQUEST_TIMEOUT_MS = 300000;

const posInt = (v, d) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.round(n) : d; };

/**
 * @returns {{ok:true, config:{host:string, endpoint:string, modelsUrl:string, connectTimeoutMs:number, requestTimeoutMs:number}} | {ok:false, reason:string, code:string}}
 */
export function mlxEndpointConfig(env = process.env) {
  const raw = String(env.AGENTIC_SECURITY_MLX_HOST || DEFAULT_MLX_HOST).trim();
  let u;
  try { u = new URL(raw); } catch { return { ok: false, code: 'mlx-host-invalid', reason: `the 'mlx' preset cannot read its host: ${raw}. Set AGENTIC_SECURITY_MLX_HOST to an address such as ${DEFAULT_MLX_HOST}.` }; }
  if (!isLoopbackUrl(raw) || u.username || u.password) {
    return { ok: false, code: 'mlx-non-loopback-refused', reason: `the 'mlx' preset refuses a host that is not loopback: ${u.origin}. It exists so that source never leaves this machine; only a literal loopback address or the name localhost is accepted, and nothing overrides that. To call a model on another machine, configure an endpoint without this preset.` };
  }
  const host = u.origin;
  return { ok: true, config: {
    host, endpoint: `${host}/v1/chat/completions`, modelsUrl: `${host}/v1/models`,
    connectTimeoutMs: posInt(env.AGENTIC_SECURITY_MLX_CONNECT_TIMEOUT_MS, DEFAULT_CONNECT_TIMEOUT_MS),
    requestTimeoutMs: posInt(env.AGENTIC_SECURITY_MLX_REQUEST_TIMEOUT_MS, DEFAULT_REQUEST_TIMEOUT_MS),
  } };
}

/**
 * The models the server lists. `fetchImpl` is the caller's transport (the product passes `modelFetch`).
 * @returns {Promise<{ok:true, models:string[]} | {ok:false, code:string, reason:string}>}
 */
export async function listMlxModels({ host, fetchImpl, timeoutMs = DEFAULT_CONNECT_TIMEOUT_MS } = {}) {
  const r = mlxEndpointConfig({ AGENTIC_SECURITY_MLX_HOST: host });
  if (!r.ok) return { ok: false, code: r.code, reason: r.reason };
  try {
    const res = await fetchImpl(r.config.modelsUrl, { method: 'GET' }, { timeoutMs });
    if (!res.ok) return { ok: false, code: 'mlx-http-error', reason: `HTTP ${res.status}` };
    const j = await res.json();
    return { ok: true, models: (Array.isArray(j?.data) ? j.data : []).map((m) => m?.id).filter((x) => typeof x === 'string') };
  } catch (e) { return { ok: false, code: 'mlx-unreachable', reason: e?.message || String(e) }; }
}
