import { timingSafeEqual } from 'node:crypto';
import { computeHmac } from './signing.js';
import { ZevtrustError } from './errors.js';
import type { VerifySignatureParams } from './types.js';

const DEFAULT_TOLERANCE_SECONDS = 300;

/**
 * Static helper for verifying Zevtrust webhook signatures.
 */
export class ZevtrustWebhooks {
  /**
   * Verify that a webhook request was genuinely sent by Zevtrust.
   *
   * @returns `true` if the signature is valid and the timestamp is within tolerance.
   * @throws {ZevtrustError} if the signature header is malformed.
   */
  static verifySignature(params: VerifySignatureParams): boolean {
    const { rawBody, timestamp, signature, secret, tolerance } = params;

    if (!signature || !timestamp) {
      throw new ZevtrustError('Missing signature or timestamp header.');
    }

    // Parse signature header: t=<unix>,v1=<hex>
    const parts = signature.split(',');
    const tPart = parts.find((p) => p.startsWith('t='));
    const v1Part = parts.find((p) => p.startsWith('v1='));

    if (!tPart || !v1Part) {
      throw new ZevtrustError(
        'Malformed signature header. Expected format: t=<unix>,v1=<hex>',
      );
    }

    const sigTimestamp = tPart.slice(2);
    const sigHex = v1Part.slice(3);

    // Verify timestamp matches the header
    if (sigTimestamp !== timestamp) {
      return false;
    }

    // Check tolerance
    const maxAge = tolerance ?? DEFAULT_TOLERANCE_SECONDS;
    const now = Math.floor(Date.now() / 1000);
    const diff = Math.abs(now - Number(sigTimestamp));
    if (diff > maxAge) {
      return false;
    }

    // Compute expected HMAC
    const body = typeof rawBody === 'string' ? rawBody : rawBody.toString('utf-8');
    const expected = computeHmac(sigTimestamp, body, secret);

    // Timing-safe comparison
    const a = Buffer.from(sigHex, 'hex');
    const b = Buffer.from(expected, 'hex');
    if (a.length !== b.length) {
      return false;
    }
    return timingSafeEqual(a, b);
  }
}
