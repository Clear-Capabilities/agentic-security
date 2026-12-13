//
// Shared LLM endpoint caller. Both the hunter and the refutation panel need
// the same default endpoint caller when tests don't inject a mock. Two copies
// of a network call is one copy too many — if one path gets fixed and the
// other does not, the bug stays buried in one direction.
//

import { evaluateEgress } from '../egress/policy.js';
import { modelFetch } from '../egress/transport.js';
import { resolveProvider, buildProviderRequest } from '../llm-validator/providers.js';
import { callOllamaChat } from '../llm-validator/ollama-provider.js';
import { isLoopbackUrl } from '../llm-validator/local-endpoint.js';

const DEFAULT_TIMEOUT_MS = 60000;
// The presets that promise no prompt leaves this machine. Under any of them a non-loopback consensus voter is refused.
const LOOPBACK_PRESETS = new Set(['local', 'ollama', 'mlx']);
// Room for a reply holding several candidates; a hunter or panel answer is one JSON object.
const HUNT_MAX_TOKENS = 4096;

// agentic-security-ollama-offline-prd.md §32 — hunt is one of the highest-
// value initial Ollama use cases, and this is the single injected caller both
// hunter.js and disprove.js already share (per this directory's CLAUDE.md:
// "no other module may talk to an LLM directly"). Rather than give hunt its
// own separate provider-resolution copy, `defaultLlmInvoke` now checks
// `resolveProvider()` FIRST — but only when the caller hasn't already pinned
// a literal `opts.endpoint` (the multi-endpoint consensus path in this same
// file does exactly that, one resolved URL per voter, predating the provider
// abstraction; that path must keep POSTing `{prompt}` to that literal URL
// exactly as before, so it deliberately skips provider resolution).
//
// BACKWARD COMPATIBILITY: for every existing deployment that sets
// AGENTIC_SECURITY_LLM_ENDPOINT with no PRESET, resolveProvider() resolves
// that to `provider: 'byo'`, not `'ollama'` — so this function falls straight
// through to the untouched raw-fetch path below, byte-identical to before.
// Only `PRESET=ollama` takes the new branch. `'hunt'` is passed as the role
// deliberately: it is not a member of providers.js's ROLES set, so
// `resolveProvider` never picks up a role-specific override
// (AGENTIC_SECURITY_LLM_MODEL_VALIDATE etc.) that was never meant to apply
// to a hunt call — only the global AGENTIC_SECURITY_LLM_PRESET/_MODEL.
export async function defaultLlmInvoke(prompt, opts = {}) {
  const timeoutMs = Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : DEFAULT_TIMEOUT_MS;

  if (!opts.endpoint) {
    const resolved = resolveProvider({ role: opts.role || 'hunt' });
    // A REFUSAL (a preset was explicitly configured and declined — e.g. a
    // non-loopback Ollama host, or `local`'s own non-loopback refusal) must
    // propagate here, not silently fall through to the legacy raw-endpoint
    // path below. Falling through would mean a refused `ollama`/`local`
    // config could still reach a network call via a leftover
    // AGENTIC_SECURITY_LLM_ENDPOINT — exactly the bypass PRD §23.2 exists to
    // prevent. `resolved.reason` is non-null ONLY for a genuine refusal;
    // "nothing configured" always carries `reason: null` (providers.js).
    if (!resolved.ok && resolved.reason) throw new Error(resolved.reason);
    if (resolved.ok && resolved.config.provider === 'ollama') {
      const oc = resolved.config.ollama;
      const r = await callOllamaChat({
        host: resolved.config.endpoint,
        model: resolved.config.model,
        messages: [{ role: 'user', content: prompt }],
        keepAlive: oc?.keepAlive,
        timeouts: oc
          ? { connectTimeoutMs: oc.connectTimeoutMs, requestTimeoutMs: oc.requestTimeoutMs }
          : { connectTimeoutMs: 3000, requestTimeoutMs: timeoutMs },
        signal: opts.signal, // GA-06 §3 (0.195.31): a caller's cancellation reaches the transport
        // hunter and panel replies are one JSON object: a reasoning model's thinking only spends the run's wall clock
        shortAnswer: true,
      });
      // PRD §23.4: never fall back to a cloud provider on failure — throwing
      // here is exactly what the pre-existing raw-fetch path already does on
      // a non-2xx/network error, and both hunter.js and disprove.js already
      // treat a thrown/rejected llmInvoke as "this voter did not answer",
      // never as "try something else".
      if (!r.ok) throw new Error(`ollama ${r.code}: ${r.reason || 'request failed'}`);
      // Ollama cuts an over-long prompt silently, from the front, where the instructions are. An answer to the remainder is not
      // an answer to the question asked, so it degrades the run with a reason instead of being parsed as one.
      if (r.result.promptTruncated) {
        throw new Error(`ollama prompt truncated: ${r.result.usage?.inputTokens} prompt tokens filled the loaded model's ${r.result.contextLength}-token context window; raise the server's context length (OLLAMA_CONTEXT_LENGTH) or narrow the scope`);
      }
      return r.result.text;
    }
    // The `mlx` preset: an OpenAI-compatible chat server on loopback. The resolved shape builds the request, the one transport
    // sends it, and a reply with no text is a failed call (a reasoning model that spent its whole allowance thinking answers
    // with an empty message), never an empty "nothing found".
    if (resolved.ok && resolved.config.provider === 'mlx') {
      const req = buildProviderRequest(resolved.config, prompt, HUNT_MAX_TOKENS);
      const ms = Math.min(resolved.config.mlx?.requestTimeoutMs || timeoutMs, Number(process.env.AGENTIC_SECURITY_LLM_TIMEOUT_MS) > 0 ? Number(process.env.AGENTIC_SECURITY_LLM_TIMEOUT_MS) : Infinity);
      const res = await modelFetch(resolved.config.endpoint, { method: 'POST', headers: req.headers, body: JSON.stringify(req.body) }, { timeoutMs: ms, signal: opts.signal });
      if (!res.ok) throw new Error(`mlx server returned HTTP ${res.status}`);
      const j = await res.json();
      const text = req.extractText(j);
      if (!text) throw new Error(`mlx server returned no text (finish reason: ${j?.choices?.[0]?.finish_reason || 'unknown'})`);
      return text;
    }
  }

  // The URL is the operator's own configured endpoint, read from an environment
  // variable they set. Reaching it is this module's entire purpose; no
  // request-controlled input exists anywhere on this path, and an operator who
  // can set this variable can already run code.
  // `opts.endpoint` lets the consensus caller target one specific provider.
  // Absent, it falls back to the single configured endpoint — so the ordinary
  // single-model path is byte-identical to what it was before consensus existed.
  const endpoint = opts.endpoint || process.env.AGENTIC_SECURITY_LLM_ENDPOINT;
  const res = await modelFetch(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ prompt }),
  }, { timeoutMs, signal: opts.signal });
  if (!res.ok) throw new Error(`llm endpoint returned ${res.status}`);
  const body = await res.json();
  return typeof body === 'string' ? body : (body?.text ?? JSON.stringify(body));
}

// --- PRD Phase 3 / C2: multi-model consensus --------------------------------
//
// One model's opinion is one model's opinion. Asking several INDEPENDENT
// endpoints the same question and keeping only what a majority agree on
// collapses the idiosyncratic failures of any single one — a model that
// hallucinates a sink, or that is simply having a bad day on a prompt shape.
//
// WHY IT LIVES HERE AND NOWHERE ELSE. Every LLM call in the discovery layer
// already funnels through `resolveLlmInvoke`. Consensus is therefore a property
// of the seam, not of the hunter or the panel, and adding a provider cannot
// require touching either.
//
// WHAT CONSENSUS DOES AND DOES NOT MEAN. It reduces variance. It does NOT make
// the answer true — three models can agree and all be wrong, which is precisely
// why the deterministic confirmation gate still runs afterwards and still sets
// severity. Consensus is a noise filter in front of the real check, never a
// replacement for it.
//
// A provider that errors is EXCLUDED from the vote, not counted as dissent —
// the same rule `disprove.js` applies to its voters, for the same reason: an
// outage must never look like disagreement.
// Internal: read by resolveLlmInvoke below. Exporting it with no external
// caller is shipped dead code by the dead-module guard's definition.
const DEFAULT_CONSENSUS_ENV = 'AGENTIC_SECURITY_LLM_ENDPOINTS';

/** Split a comma-separated endpoint list into distinct URLs. */
export function parseEndpoints(raw) {
  return String(raw || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
    .filter((v, i, a) => a.indexOf(v) === i); // duplicates would fake agreement
}

/**
 * Combine N responses into one, keeping the most common answer.
 *
 * Ties are resolved towards the FIRST endpoint listed, deterministically, rather
 * than arbitrarily — a caller ordering their endpoints by trust should get the
 * behaviour that ordering implies, and a random tie-break would make the whole
 * pipeline non-reproducible.
 */
export function consensusOf(responses) {
  const usable = (responses || []).filter(r => typeof r === 'string' && r.trim());
  if (usable.length === 0) return { value: null, agreement: 0, voters: 0 };
  const counts = new Map();
  for (const r of usable) counts.set(r, (counts.get(r) || 0) + 1);
  let best = usable[0];
  let bestCount = counts.get(best);
  for (const r of usable) {
    const c = counts.get(r);
    if (c > bestCount) { best = r; bestCount = c; }
  }
  return { value: best, agreement: bestCount / usable.length, voters: usable.length };
}

/**
 * An llmInvoke that queries several endpoints and returns the consensus answer.
 * Returns null when no endpoint answered — the callers already treat a null or
 * a throw as degradation, so an all-providers-down run degrades honestly.
 *
 * FR-605 (assurance-hardening PRD): each endpoint gets its OWN egress
 * decision before being included — `mode: local-only` / `deniedProviders`
 * must not be smuggled past just because the SINGLE-endpoint path already
 * checks it. A policy-denied endpoint is EXCLUDED from the vote, the exact
 * same treatment an unreachable endpoint already gets a few lines below
 * (never counted as dissent) — the module's own established pattern
 * extended to a second exclusion reason. Returns `{invoke, decisions}`:
 * `invoke` is null only when EVERY endpoint was denied (the all-down
 * equivalent); `decisions` is the full per-endpoint array for a caller
 * that wants it, kept alongside the single aggregate `decision` the
 * pre-existing callers already read.
 */
function makeConsensusInvoke(endpoints, { timeoutMs, scanRoot, purpose } = {}) {
  const list = parseEndpoints(endpoints);
  if (list.length === 0) return { invoke: null, decisions: [] };
  const decisions = list.map(url => evaluateEgress({ scanRoot, purpose: purpose || 'discovery-consensus', endpoint: url }));
  const allowedList = list.filter((_, i) => decisions[i].allowed);
  if (allowedList.length === 0) return { invoke: null, decisions };
  const invoke = async (prompt) => {
    const answers = await Promise.all(allowedList.map(async (url) => {
      try { return await defaultLlmInvoke(prompt, { timeoutMs, endpoint: url }); }
      catch { return null; } // excluded from the vote, never counted as dissent
    }));
    const { value } = consensusOf(answers);
    if (value === null) throw new Error('no LLM endpoint answered');
    return value;
  };
  return { invoke, decisions };
}

// FR-601: egress policy is evaluated here, BEFORE returning a callable and
// therefore before either caller (hunter.js, disprove.js) builds a prompt —
// a denied decision makes this resolve to `invoke: null`, which both callers
// already treat as "nothing to call" via their existing degrade path, so a
// denial produces no network request through the exact same code path a
// missing endpoint always has. `decision` carries the machine-readable
// reason so callers can distinguish "not configured" from "configured but
// policy-denied" in their own degrade message, rather than reporting a
// generic "not set" that would be actively wrong once policy is what
// blocked the call.
//
// FR-605 (assurance-hardening PRD): consensus mode (multiple endpoints) is
// now egress-filtered per endpoint, same as the single-endpoint path below —
// this is what closes the actual "a remote URL cannot be smuggled into
// local-only configuration" gap the paragraph below used to describe as
// open. Per-endpoint CONSTRAINT dimensions beyond allow/deny/local-only
// (role/region/repository/path/data-class — one provider allowed, another
// denied for a REASON beyond the deny-list) remain FR-602's separate scope;
// what changed here is that the single allow/deny/local-only gate FR-601
// already built is no longer bypassable just by using multiple endpoints
// instead of one.
export function resolveLlmInvokeWithDecision(opts = {}) {
  // An injected callback is a test/consumer-controlled escape hatch — it
  // bypasses egress the same way it already bypasses endpoint resolution,
  // because there is no real endpoint here for a policy to evaluate.
  if (opts.llmInvoke) return { invoke: opts.llmInvoke, decision: null };

  const multi = opts.endpoints || process.env[DEFAULT_CONSENSUS_ENV];
  if (multi) {
    // GA-06 §3 (0.195.31): the `local` and `ollama` presets promise that no prompt leaves this machine, and the consensus list
    // used to bypass that promise (only the egress policy's own `local-only` mode caught a remote voter). Under either preset a
    // non-loopback voter is refused here with a decision that says so: never silently called, never silently dropped.
    let voters = multi;
    const presetDecisions = [];
    const provider = resolveProvider({ role: opts.role || 'hunt' });
    // A preset that was configured and refused (a non-loopback host, a model that would forward prompts off the machine) refuses
    // the consensus list too. Without this, a refused `ollama` or `local` preset made `preset` below null, and the voter list was
    // then called without the loopback restriction the preset exists to keep.
    if (!provider?.ok && provider?.reason) return { invoke: null, decision: { allowed: false, reason: provider.reason }, decisions: [] };
    const preset = provider?.ok && LOOPBACK_PRESETS.has(provider.config?.provider) ? provider.config.provider : null;
    if (preset) {
      const kept = [];
      for (const url of parseEndpoints(multi)) {
        if (isLoopbackUrl(url)) kept.push(url);
        else presetDecisions.push({ allowed: false, endpoint: url, reason: `the '${preset}' preset keeps every prompt on this machine; a non-loopback consensus endpoint is refused: ${url}` });
      }
      voters = kept.join(',');
      if (!kept.length) return { invoke: null, decision: presetDecisions[0] || null, decisions: presetDecisions };
    }
    const { invoke, decisions } = makeConsensusInvoke(voters, { timeoutMs: opts.timeoutMs, scanRoot: opts.scanRoot, purpose: opts.purpose });
    // A single aggregate `decision` for the pre-existing callers (hunter.js,
    // disprove.js), which only ever read `.reason` when `invoke` is null —
    // the all-denied case. The full per-endpoint detail is on `decisions`
    // for a caller that wants it.
    const all = [...presetDecisions, ...decisions];
    const decision = all.find(d => !d.allowed) || all[0] || null;
    return { invoke, decision, decisions: all };
  }

  // ollama-offline-prd.md §32: PRESET=ollama is a configured provider even
  // when no raw AGENTIC_SECURITY_LLM_ENDPOINT is set — resolve it the exact
  // same way llm-validator/index.js's endpointConfig() does, so hunt gets
  // the SAME egress-evaluated-before-any-call treatment every other
  // configured provider already gets here (this function's whole reason to
  // exist, per the block comment above). Checked BEFORE the legacy
  // raw-endpoint fallback below, matching providers.js's own precedence
  // (ollama/local checked before a bare BYO endpoint).
  const resolved = resolveProvider({ role: opts.role || 'hunt' });
  if (!resolved.ok && resolved.reason) {
    // A REFUSAL (non-loopback ollama/local, explicitly configured and
    // declined) is itself a policy decision — same shape as an egress
    // denial below, so callers' existing "read .reason when invoke is
    // null" handling covers it without a new branch on their side.
    return { invoke: null, decision: { allowed: false, reason: resolved.reason } };
  }
  if (resolved.ok && (resolved.config.provider === 'ollama' || resolved.config.provider === 'mlx')) {
    const decision = evaluateEgress({ scanRoot: opts.scanRoot, purpose: opts.purpose || 'discovery', endpoint: resolved.config.endpoint, provider: resolved.config.provider });
    if (!decision.allowed) return { invoke: null, decision };
    return { invoke: (prompt) => defaultLlmInvoke(prompt, { timeoutMs: opts.timeoutMs, role: opts.role }), decision };
  }

  const endpoint = process.env.AGENTIC_SECURITY_LLM_ENDPOINT;
  if (!endpoint) return { invoke: null, decision: null };

  const decision = evaluateEgress({ scanRoot: opts.scanRoot, purpose: opts.purpose || 'discovery', endpoint });
  if (!decision.allowed) return { invoke: null, decision };

  return { invoke: (prompt) => defaultLlmInvoke(prompt, { timeoutMs: opts.timeoutMs }), decision };
}

export function resolveLlmInvoke(opts = {}) {
  // Precedence, most explicit first: an injected callback beats configuration,
  // and a multi-endpoint list beats a single endpoint. A caller who supplied
  // their own function must always get exactly that function.
  return resolveLlmInvokeWithDecision(opts).invoke;
}
