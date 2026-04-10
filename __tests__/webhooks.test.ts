import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createHmac } from 'node:crypto';
import { ZevtrustWebhooks } from '../src/webhooks.js';

const SECRET = 'whsec_test_webhook_secret';

function makeSignature(body: string, secret: string, ts: number) {
  const hmac = createHmac('sha256', secret)
    .update(`${ts}.${body}`)
    .digest('hex');
  return { timestamp: String(ts), signature: `t=${ts},v1=${hmac}` };
}

describe('ZevtrustWebhooks.verifySignature', () => {
  const NOW = 1700000100;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW * 1000);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('returns true for a valid signature within tolerance', () => {
    const body = '{"event":"transfer_completed"}';
    const ts = NOW - 10;
    const { timestamp, signature } = makeSignature(body, SECRET, ts);

    expect(
      ZevtrustWebhooks.verifySignature({
        rawBody: body,
        timestamp,
        signature,
        secret: SECRET,
      }),
    ).toBe(true);
  });

  it('returns false for an invalid signature', () => {
    const body = '{"event":"transfer_completed"}';
    const ts = NOW - 10;
    const { timestamp } = makeSignature(body, SECRET, ts);

    expect(
      ZevtrustWebhooks.verifySignature({
        rawBody: body,
        timestamp,
        signature: `t=${ts},v1=${'a'.repeat(64)}`,
        secret: SECRET,
      }),
    ).toBe(false);
  });

  it('returns false when the timestamp is outside tolerance', () => {
    const body = '{"event":"transfer_completed"}';
    const ts = NOW - 600; // 10 min ago, default tolerance is 300s
    const { timestamp, signature } = makeSignature(body, SECRET, ts);

    expect(
      ZevtrustWebhooks.verifySignature({
        rawBody: body,
        timestamp,
        signature,
        secret: SECRET,
      }),
    ).toBe(false);
  });

  it('respects custom tolerance', () => {
    const body = '{"event":"transfer_completed"}';
    const ts = NOW - 400;
    const { timestamp, signature } = makeSignature(body, SECRET, ts);

    // Default tolerance (300s) would reject
    expect(
      ZevtrustWebhooks.verifySignature({
        rawBody: body,
        timestamp,
        signature,
        secret: SECRET,
        tolerance: 300,
      }),
    ).toBe(false);

    // Larger tolerance accepts
    expect(
      ZevtrustWebhooks.verifySignature({
        rawBody: body,
        timestamp,
        signature,
        secret: SECRET,
        tolerance: 500,
      }),
    ).toBe(true);
  });

  it('accepts Buffer rawBody', () => {
    const body = '{"event":"transfer_completed"}';
    const ts = NOW - 5;
    const { timestamp, signature } = makeSignature(body, SECRET, ts);

    expect(
      ZevtrustWebhooks.verifySignature({
        rawBody: Buffer.from(body, 'utf-8'),
        timestamp,
        signature,
        secret: SECRET,
      }),
    ).toBe(true);
  });

  it('throws on malformed signature header', () => {
    expect(() =>
      ZevtrustWebhooks.verifySignature({
        rawBody: '{}',
        timestamp: '1700000090',
        signature: 'garbage',
        secret: SECRET,
      }),
    ).toThrow('Malformed signature header');
  });

  it('throws when signature or timestamp is missing', () => {
    expect(() =>
      ZevtrustWebhooks.verifySignature({
        rawBody: '{}',
        timestamp: '',
        signature: '',
        secret: SECRET,
      }),
    ).toThrow('Missing signature or timestamp');
  });
});
