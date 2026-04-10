import { describe, it, expect } from 'vitest';
import { createHmac } from 'node:crypto';
import { signPayload, computeHmac } from '../src/signing.js';

const SECRET = 'whsec_test_secret_1234';

describe('signPayload', () => {
  it('produces a valid t=,v1= signature', () => {
    const body = '{"foo":"bar"}';
    const ts = 1700000000;
    const result = signPayload(body, SECRET, ts);

    expect(result.timestamp).toBe('1700000000');
    expect(result.signature).toMatch(/^t=1700000000,v1=[a-f0-9]{64}$/);
  });

  it('HMAC matches manual computation', () => {
    const body = '{"amount":50000}';
    const ts = 1700000000;
    const result = signPayload(body, SECRET, ts);

    const expected = createHmac('sha256', SECRET)
      .update(`${ts}.${body}`)
      .digest('hex');

    expect(result.signature).toBe(`t=${ts},v1=${expected}`);
  });
});

describe('computeHmac', () => {
  it('returns the raw hex digest', () => {
    const body = '{"test":true}';
    const ts = '1700000000';
    const hex = computeHmac(ts, body, SECRET);

    const expected = createHmac('sha256', SECRET)
      .update(`${ts}.${body}`)
      .digest('hex');

    expect(hex).toBe(expected);
    expect(hex).toMatch(/^[a-f0-9]{64}$/);
  });
});
