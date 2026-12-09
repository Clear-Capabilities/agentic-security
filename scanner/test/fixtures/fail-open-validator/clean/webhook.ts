import { createHmac, timingSafeEqual } from 'node:crypto';

export function isWebhookSignatureValid(body: string, signature: string, config: { encryptKey?: string }): boolean {
  if (!config.encryptKey) return false;
  const expected = createHmac('sha256', config.encryptKey).update(body).digest('hex');
  return expected.length === signature.length && timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}

// A switch, not a secret: the caller decided the check is off.
export function verifyRequest(given: string, options: { requireToken?: boolean; token: string }) {
  if (!options.requireToken) return true;
  return given === options.token;
}

// Not a validity decision: an ordinary early return on a missing value.
export function shouldRefresh(cache: { token?: string }) {
  if (!cache.token) return true;
  return false;
}

export function isSessionValid(session?: { expires: number }) {
  if (!session) return false;
  return session.expires > Date.now();
}
