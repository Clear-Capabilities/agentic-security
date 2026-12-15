// A minimal OCI Distribution (v2) client for ONE purpose: fetching a single image the operator named explicitly
// (`image scan --registry <ref>`), so it can be scanned like a local archive (PRD 5, requirement 1: "explicit remote OCI reference").
//
// It is deliberately small and deliberately strict. It is hostile-input handling first:
//   * a reference is parsed, not interpolated: no scheme, no userinfo, no whitespace, no path tricks;
//   * transport is HTTPS. Plain HTTP is accepted only for a loopback registry (a local test or a local mirror); anything else is refused;
//   * every redirect is followed by hand, at most 5 hops, to an HTTPS (or loopback) target, and the credential is NOT sent to a host
//     other than the registry's own, which is what keeps a blob redirected to a CDN from receiving it;
//   * every body is digest-verified against what the manifest said, and size-capped while it streams, so a registry that lies about
//     a size or sends endless bytes is cut off, not buffered;
//   * the manifest a registry returns for a tag is hashed and checked against `Docker-Content-Digest` when one is sent, and for a
//     digest reference against the reference itself;
//   * credentials come from the environment or the Docker config for that registry only, are never logged, never put in an error,
//     and live in an object that refuses to serialize.
// Nothing is executed and nothing is extracted to disk; the result is an OCI-layout archive in memory for `image-archive.js`.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { sha256Hex, planOciArchive } from './oci-layout.js';

export class RegistryError extends Error {
  constructor(message, code) { super(message); this.name = 'RegistryError'; this.code = code; }
}

export const REGISTRY_LIMITS = Object.freeze({ maxManifestBytes: 1024 * 1024, maxConfigBytes: 4 * 1024 * 1024, maxLayerBytes: 512 * 1024 * 1024, maxTotalBytes: 1024 * 1024 * 1024, maxLayers: 128, maxRedirects: 5, requestTimeoutMs: 60_000, totalTimeoutMs: 15 * 60_000 });

const MANIFEST_ACCEPT = [
  'application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');
const INDEX_TYPES = new Set(['application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json']);
const MANIFEST_TYPES = new Set(['application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json']);
const LOOPBACK_HOST = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])$/i;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

/** Credentials that cannot be printed: `JSON.stringify`, `String()` and `util.inspect` all give a placeholder. */
class Credentials {
  #basic = null; #bearer = null;
  constructor({ user, password, token }) { if (token) this.#bearer = token; else if (user && password) this.#basic = Buffer.from(`${user}:${password}`).toString('base64'); }
  get present() { return !!(this.#basic || this.#bearer); }
  basicHeader() { return this.#basic ? `Basic ${this.#basic}` : null; }
  bearerHeader() { return this.#bearer ? `Bearer ${this.#bearer}` : null; }
  toJSON() { return '[credentials]'; }
  toString() { return '[credentials]'; }
  [Symbol.for('nodejs.util.inspect.custom')]() { return '[credentials]'; }
}

/** The registry's own credentials: environment first, then the Docker config entry for exactly this registry. Never another host's. */
export function resolveCredentials(registry, { env = process.env, dockerConfig = path.join(os.homedir(), '.docker', 'config.json') } = {}) {
  if (env.AGENTIC_SECURITY_REGISTRY_TOKEN) return new Credentials({ token: env.AGENTIC_SECURITY_REGISTRY_TOKEN });
  if (env.AGENTIC_SECURITY_REGISTRY_USER && env.AGENTIC_SECURITY_REGISTRY_PASSWORD) return new Credentials({ user: env.AGENTIC_SECURITY_REGISTRY_USER, password: env.AGENTIC_SECURITY_REGISTRY_PASSWORD });
  try {
    const cfg = JSON.parse(fs.readFileSync(dockerConfig, 'utf8'));
    const keys = [registry, `https://${registry}`, ...(registry === 'registry-1.docker.io' ? ['https://index.docker.io/v1/', 'docker.io'] : [])];
    for (const k of keys) {
      const auth = cfg.auths?.[k]?.auth;
      if (typeof auth === 'string') { const [user, ...rest] = Buffer.from(auth, 'base64').toString('utf8').split(':'); if (user && rest.length) return new Credentials({ user, password: rest.join(':') }); }
    }
  } catch { /* no usable Docker config */ }
  return new Credentials({});
}

/** @returns {{registry: string, repository: string, reference: string, isDigest: boolean, loopback: boolean}} */
export function parseReference(input) {
  const raw = String(input ?? '');
  if (!raw || raw.length > 300 || /[\s\0\\]/.test(raw) || /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) || raw.includes('@') && !/@sha256:[0-9a-f]{64}$/.test(raw) || raw.includes('..') || raw.startsWith('-')) throw new RegistryError('not a valid image reference', 'bad_reference');
  let rest = raw; let reference = 'latest'; let isDigest = false;
  const at = rest.indexOf('@');
  if (at !== -1) { reference = rest.slice(at + 1); rest = rest.slice(0, at); isDigest = true; }
  const parts = rest.split('/');
  let registry = 'registry-1.docker.io';
  if (parts.length > 1 && (parts[0].includes('.') || parts[0].includes(':') || parts[0] === 'localhost')) registry = parts.shift();
  let repo = parts.join('/');
  if (!isDigest) { const colon = repo.lastIndexOf(':'); if (colon !== -1) { reference = repo.slice(colon + 1); repo = repo.slice(0, colon); } }
  if (registry === 'registry-1.docker.io' && !repo.includes('/')) repo = `library/${repo}`;
  if (registry === 'docker.io' || registry === 'index.docker.io') registry = 'registry-1.docker.io';
  if (!/^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/.test(repo)) throw new RegistryError('not a valid repository name', 'bad_reference');
  if (!isDigest && !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(reference)) throw new RegistryError('not a valid tag', 'bad_reference');
  if (isDigest && !DIGEST_RE.test(reference)) throw new RegistryError('only sha256 digests are supported', 'bad_reference');
  if (!/^(?:\[::1\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::\d{1,5})?$/.test(registry)) throw new RegistryError('not a valid registry host', 'bad_reference');
  const host = registry.replace(/:\d+$/, '');
  return { registry, repository: repo, reference, isDigest, loopback: LOOPBACK_HOST.test(host) };
}

const scrubUrl = (u) => { try { const x = new URL(u); return `${x.protocol}//${x.host}${x.pathname}`; } catch { return '[url]'; } };

export async function fetchImage(input, { platform = 'linux/amd64', credentials = null, fetchImpl = globalThis.fetch, limits = REGISTRY_LIMITS, signal = null, env = process.env, allowLoopbackHttp = false } = {}) {
  const ref = parseReference(input);
  const L = { ...REGISTRY_LIMITS, ...limits };
  const creds = credentials ?? resolveCredentials(ref.registry, { env });
  const scheme = ref.loopback && allowLoopbackHttp ? 'http' : 'https';
  const origin = `${scheme}://${ref.registry}`;
  const deadline = Date.now() + L.totalTimeoutMs;
  let authHeader = null; let total = 0;
  const allowedUrl = (u) => { try { const x = new URL(u); return x.protocol === 'https:' || (x.protocol === 'http:' && LOOPBACK_HOST.test(x.hostname)); } catch { return false; } };

  // `into` ({ buffer, offset, size }) writes the body straight into a reserved slot of the archive and hashes it as it arrives (review
  // M11): nothing is accumulated. Without it the body is collected and returned, as for a manifest or a config.
  async function request(url, { accept, auth = true, maxBytes, expectDigest = null, into = null } = {}) {
    let current = url; let sendAuth = auth;
    for (let hop = 0; hop <= L.maxRedirects; hop++) {
      if (!allowedUrl(current)) throw new RegistryError(`refusing a non-HTTPS target: ${scrubUrl(current)}`, 'insecure_transport');
      if (Date.now() > deadline) throw new RegistryError('the total time budget was exhausted', 'timeout');
      if (signal?.aborted) throw new RegistryError('the request was cancelled', 'network');
      const sameOrigin = new URL(current).origin === new URL(origin).origin;
      const headers = { 'user-agent': 'agentic-security-image-scan', ...(accept ? { accept } : {}) };
      if (sendAuth && sameOrigin) { const h = authHeader ?? creds.bearerHeader(); if (h) headers.authorization = h; }
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), L.requestTimeoutMs);
      const onAbort = () => ctl.abort(); signal?.addEventListener('abort', onAbort, { once: true });
      let res;
      try { res = await fetchImpl(current, { headers, redirect: 'manual', signal: ctl.signal }); }
      catch (e) { throw new RegistryError(ctl.signal.aborted ? 'the request timed out or was cancelled' : `request failed: ${String(e.cause?.code ?? e.code ?? e.message).slice(0, 80)}`, 'network'); }
      finally { clearTimeout(t); signal?.removeEventListener('abort', onAbort); }
      if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
        const next = new URL(res.headers.get('location'), current).toString();
        if (new URL(next).origin !== new URL(origin).origin) sendAuth = false; // never carry the registry credential to another host
        current = next; continue;
      }
      if (res.status === 401 && sameOrigin && !authHeader) return { status: 401, challenge: res.headers.get('www-authenticate') ?? '' };
      if (res.status === 404) throw new RegistryError('not found in the registry', 'not_found');
      if (res.status === 401 || res.status === 403) throw new RegistryError('the registry refused access (authentication required or not permitted)', 'unauthorized');
      if (!res.ok) throw new RegistryError(`the registry answered ${res.status}`, 'registry_error');
      const declared = Number(res.headers.get('content-length'));
      if (Number.isFinite(declared) && declared > maxBytes) throw new RegistryError(`a response larger than the ${maxBytes}-byte limit`, 'too_large');
      const chunks = into ? null : []; let got = 0;
      const hash = into ? crypto.createHash('sha256') : null;
      const limit = into ? Math.min(maxBytes, into.size) : maxBytes;
      for await (const c of res.body) {
        got += c.length; total += c.length;
        if (got > limit || total > L.maxTotalBytes) {
          try { await res.body.cancel(); } catch { /* closing */ }
          if (into && got > into.size && got <= maxBytes) throw new RegistryError('a blob is not the size its manifest declared', 'digest_mismatch');
          throw new RegistryError('the response exceeded its size limit', 'too_large');
        }
        if (into) { Buffer.from(c.buffer, c.byteOffset, c.length).copy(into.buffer, into.offset + got - c.length); hash.update(c); } else chunks.push(c);
      }
      if (into) {
        if (got !== into.size) throw new RegistryError('a blob is not the size its manifest declared', 'digest_mismatch');
        if (expectDigest && `sha256:${hash.digest('hex')}` !== expectDigest) throw new RegistryError('a downloaded blob does not match its digest', 'digest_mismatch');
        return { status: res.status, body: into.buffer.subarray(into.offset, into.offset + got), headers: res.headers };
      }
      const body = Buffer.concat(chunks);
      if (expectDigest && `sha256:${sha256Hex(body)}` !== expectDigest) throw new RegistryError('a downloaded blob does not match its digest', 'digest_mismatch');
      return { status: res.status, body, headers: res.headers };
    }
    throw new RegistryError('too many redirects', 'redirect_loop');
  }

  async function authed(url, opts) {
    let r = await request(url, opts);
    if (r.status !== 401) return r;
    const basic = creds.basicHeader();
    if (/^Basic\b/i.test(r.challenge)) {
      if (!basic) throw new RegistryError('the registry requires authentication and none is configured', 'unauthorized');
      authHeader = basic;
      r = await request(url, opts);
      if (r.status === 401) throw new RegistryError('the registry rejected the credentials', 'unauthorized');
      return r;
    }
    const m = /^Bearer\s+(.*)$/i.exec(r.challenge);
    if (!m) throw new RegistryError(basic ? 'the registry asked for a scheme this client does not support' : 'the registry requires authentication and none is configured', 'unauthorized');
    const params = Object.fromEntries([...m[1].matchAll(/(\w+)="([^"]*)"/g)].map((x) => [x[1], x[2]]));
    if (!params.realm) throw new RegistryError('the authentication challenge named no token endpoint', 'unauthorized');
    const tokenUrl = new URL(params.realm);
    if (params.service) tokenUrl.searchParams.set('service', params.service);
    tokenUrl.searchParams.set('scope', params.scope || `repository:${ref.repository}:pull`);
    if (!allowedUrl(tokenUrl.toString())) throw new RegistryError('refusing a non-HTTPS token endpoint', 'insecure_transport');
    // the token endpoint may be a different host (Docker Hub's is); the registry credential goes only to the host the challenge named, over HTTPS
    const headers = { 'user-agent': 'agentic-security-image-scan', ...(basic ? { authorization: basic } : {}) };
    let tr;
    try { tr = await fetchImpl(tokenUrl.toString(), { headers, redirect: 'error' }); } catch { throw new RegistryError('the token request failed', 'network'); }
    if (!tr.ok) throw new RegistryError(`the token endpoint answered ${tr.status}`, 'unauthorized');
    let tj; try { tj = JSON.parse((await tr.text()).slice(0, 65536)); } catch { throw new RegistryError('the token endpoint returned something that is not JSON', 'unauthorized'); }
    const token = tj.token ?? tj.access_token;
    if (typeof token !== 'string' || !token) throw new RegistryError('the token endpoint returned no token', 'unauthorized');
    authHeader = `Bearer ${token}`;
    r = await request(url, opts);
    if (r.status === 401) throw new RegistryError('the registry rejected the token', 'unauthorized');
    return r;
  }

  const base = `${origin}/v2/${ref.repository}`;
  let m = await authed(`${base}/manifests/${ref.reference}`, { accept: MANIFEST_ACCEPT, maxBytes: L.maxManifestBytes, ...(ref.isDigest ? { expectDigest: ref.reference } : {}) });
  let manifestBytes = m.body;
  const topDigest = `sha256:${sha256Hex(m.body)}`;
  const headerDigest = m.headers.get('docker-content-digest');
  if (headerDigest && headerDigest !== `sha256:${sha256Hex(manifestBytes)}`) throw new RegistryError('the manifest does not match the digest the registry reported for it', 'digest_mismatch');
  let doc = parseJson(manifestBytes, 'manifest');
  let mediaType = doc.mediaType ?? m.headers.get('content-type')?.split(';')[0];
  let selected = null;
  if (INDEX_TYPES.has(mediaType) || Array.isArray(doc.manifests)) {
    const [os_, arch] = platform.split('/');
    const entries = (doc.manifests ?? []).filter((e) => e?.platform && e.platform.os === os_ && e.platform.architecture === arch && DIGEST_RE.test(String(e.digest)));
    if (!entries.length) throw new RegistryError(`the image has no ${platform} variant (available: ${(doc.manifests ?? []).map((e) => `${e?.platform?.os}/${e?.platform?.architecture}`).filter((x) => !x.includes('undefined')).slice(0, 12).join(', ') || 'none'})`, 'platform_not_found');
    selected = entries[0];
    m = await authed(`${base}/manifests/${selected.digest}`, { accept: MANIFEST_ACCEPT, maxBytes: L.maxManifestBytes, expectDigest: selected.digest });
    manifestBytes = m.body; doc = parseJson(manifestBytes, 'platform manifest'); mediaType = doc.mediaType ?? selected.mediaType;
  }
  if (!MANIFEST_TYPES.has(mediaType) && !(Array.isArray(doc.layers) && doc.config)) throw new RegistryError('the registry returned a manifest of a kind this client does not read', 'unsupported_manifest');
  if (!doc.config || !DIGEST_RE.test(String(doc.config.digest)) || !Array.isArray(doc.layers)) throw new RegistryError('the manifest is malformed', 'malformed_manifest');
  if (doc.layers.length > L.maxLayers) throw new RegistryError(`the image has more than ${L.maxLayers} layers`, 'too_large');
  for (const l of doc.layers) {
    if (!DIGEST_RE.test(String(l.digest))) throw new RegistryError('a layer has no sha256 digest', 'malformed_manifest');
    if (/foreign|nondistributable/i.test(String(l.mediaType)) || Array.isArray(l.urls)) throw new RegistryError('the image has a foreign (externally hosted) layer, which is not fetched', 'unsupported_manifest');
    if (!Number.isInteger(l.size) || l.size < 0 || l.size > L.maxLayerBytes) throw new RegistryError(`a layer is larger than the ${L.maxLayerBytes}-byte limit`, 'too_large');
  }
  const blob = async (desc, cap) => {
    if (Number.isInteger(desc.size) && desc.size > cap) throw new RegistryError('a blob is larger than its limit', 'too_large');
    const r = await authed(`${base}/blobs/${desc.digest}`, { maxBytes: cap, expectDigest: desc.digest });
    if (Number.isInteger(desc.size) && r.body.length !== desc.size) throw new RegistryError('a blob is not the size its manifest declared', 'digest_mismatch');
    return r.body;
  };
  const config = await blob(doc.config, L.maxConfigBytes);
  // The archive is laid out once at its final size and each distinct layer is downloaded into its slot (review M11). The declared sizes
  // are checked against the total limit before anything is allocated.
  const distinct = new Map(doc.layers.map((l) => [l.digest, l.size]));
  const declared = [...distinct.values()].reduce((n, s) => n + s, 0);
  if (declared + total > L.maxTotalBytes) throw new RegistryError('the image is larger than the total size limit', 'too_large');
  const built = planOciArchive({ manifest: manifestBytes, config, layers: doc.layers, mediaType: MANIFEST_TYPES.has(mediaType) ? mediaType : 'application/vnd.oci.image.manifest.v1+json' });
  for (const [digest, slot] of built.slots) {
    await authed(`${base}/blobs/${digest}`, { maxBytes: L.maxLayerBytes, expectDigest: digest, into: { buffer: built.buffer, offset: slot.offset, size: slot.size } });
  }
  return {
    tar: built.buffer, manifestDigest: built.manifestDigest,
    source: { kind: 'registry', registry: ref.registry, repository: ref.repository, reference: ref.reference, platform: selected ? `${selected.platform.os}/${selected.platform.architecture}` : null, indexDigest: selected ? topDigest : null, bytes: total, authenticated: creds.present },
  };
}

function parseJson(buf, what) {
  try { const j = JSON.parse(buf.toString('utf8')); if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Error('not an object'); return j; } catch { throw new RegistryError(`the ${what} is not valid JSON`, 'malformed_manifest'); }
}
