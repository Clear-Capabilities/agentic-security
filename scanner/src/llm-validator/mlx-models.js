// The model listing of a local MLX server (see mlx-endpoint.js for the preset and its loopback rule). Kept apart from the
// module that builds the chat request: this one only reads a list of names, and nothing it reads is ever placed in a prompt.
import { mlxEndpointConfig } from './mlx-endpoint.js';

const DEFAULT_CONNECT_TIMEOUT_MS = 3000;

/**
 * The models the server lists. `fetchImpl` is the caller's transport (the product passes `modelFetch`).
 * @returns {Promise<{ok:true, models:string[]} | {ok:false, code:string, reason:string}>}
 */
export async function listMlxModels({ host, fetchImpl, timeoutMs = DEFAULT_CONNECT_TIMEOUT_MS } = {}) {
  const r = mlxEndpointConfig({ AGENTIC_SECURITY_MLX_HOST: host });
  if (!r.ok) return { ok: false, code: r.code, reason: r.reason };
  try {
    const listing = await fetchImpl(r.config.modelsUrl, { method: 'GET' }, { timeoutMs });
    if (!listing.ok) return { ok: false, code: 'mlx-http-error', reason: `HTTP ${listing.status}` };
    const j = await listing.json();
    return { ok: true, models: (Array.isArray(j?.data) ? j.data : []).map((m) => m?.id).filter((x) => typeof x === 'string') };
  } catch (e) { return { ok: false, code: 'mlx-unreachable', reason: e?.message || String(e) }; }
}
