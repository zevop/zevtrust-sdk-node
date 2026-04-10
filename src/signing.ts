import { createHmac } from 'node:crypto';

/**
 * Produce the HMAC-SHA256 signature for a request body.
 *
 * @returns An object with the `timestamp` (unix seconds string) and the
 *   full `signature` header value in `t=<unix>,v1=<hex>` format.
 */
export function signPayload(
  body: string,
  secret: string,
  timestampOverride?: number,
): { timestamp: string; signature: string } {
  const ts = timestampOverride ?? Math.floor(Date.now() / 1000);
  const payload = `${ts}.${body}`;
  const hmac = createHmac('sha256', secret).update(payload).digest('hex');
  return {
    timestamp: String(ts),
    signature: `t=${ts},v1=${hmac}`,
  };
}

/**
 * Compute just the hex digest for verification purposes.
 */
export function computeHmac(
  timestamp: string,
  body: string,
  secret: string,
): string {
  const payload = `${timestamp}.${body}`;
  return createHmac('sha256', secret).update(payload).digest('hex');
}
