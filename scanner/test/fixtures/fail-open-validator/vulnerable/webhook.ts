import { createHmac, timingSafeEqual } from 'node:crypto';

export function isWebhookSignatureValid(body: string, signature: string, config: { encryptKey?: string }): boolean {
  if (!config.encryptKey) return true;
  const expected = createHmac('sha256', config.encryptKey).update(body).digest('hex');
  return expected.length === signature.length && timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}

export const verifyCallbackToken = (given: string, verificationToken?: string) => {
  if (!verificationToken) {
    return true;
  }
  return given === verificationToken;
};
