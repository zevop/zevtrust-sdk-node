import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { ZevtrustClient } from '../src/client.js';
import { ZevtrustApiError, ZevtrustError } from '../src/errors.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const CLIENT_CONFIG = {
  consumerKey: 'zt_test_key_abc',
  consumerSecret: 'zt_test_secret_xyz',
  signingSecret: 'whsec_test_sign',
  baseUrl: 'https://mock.api.zevtrust.com',
};

function tokenResponse(expiresIn = 3600) {
  return {
    access_token: 'tok_' + Math.random().toString(36).slice(2),
    token_type: 'Bearer' as const,
    expires_in: expiresIn,
  };
}

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('ZevtrustClient', () => {
  let fetchSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // --- Constructor validation ---

  it('throws if consumerKey is missing', () => {
    expect(
      () =>
        new ZevtrustClient({
          ...CLIENT_CONFIG,
          consumerKey: '',
        }),
    ).toThrow(ZevtrustError);
  });

  // --- Token management ---

  it('fetches a token on the first request and reuses it', async () => {
    const tok = tokenResponse();
    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tok)) // /oauth/token
      .mockResolvedValueOnce(
        jsonResponse({ ingested: true, event_id: 'evt_1' }),
      ) // /v1/events
      .mockResolvedValueOnce(
        jsonResponse({ ingested: true, event_id: 'evt_2' }),
      ); // second call, no new token

    const client = new ZevtrustClient(CLIENT_CONFIG);

    await client.ingestEvent({
      event_type: 'transfer_completed',
      entity_type: 'wallet',
      entity_hash: 'a'.repeat(64),
    });

    await client.ingestEvent({
      event_type: 'transfer_completed',
      entity_type: 'wallet',
      entity_hash: 'b'.repeat(64),
    });

    // Should have called /oauth/token only once
    const tokenCalls = fetchSpy.mock.calls.filter(
      (c: [string]) => typeof c[0] === 'string' && c[0].includes('/oauth/token'),
    );
    expect(tokenCalls).toHaveLength(1);
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  // --- Signed request ---

  it('sends HMAC headers on signed endpoints', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tokenResponse()))
      .mockResolvedValueOnce(
        jsonResponse({
          match: false,
          matched_tier: null,
          matched_identifier_type: null,
          risk_level: null,
          advisory_only: true,
          _disclaimer: 'test',
        }),
      );

    const client = new ZevtrustClient(CLIENT_CONFIG);
    await client.watchlistCheck({ bvn: '12345678901' });

    const [, apiCall] = fetchSpy.mock.calls;
    const headers = apiCall[1].headers;
    expect(headers['X-ZevTrust-Timestamp']).toMatch(/^\d+$/);
    expect(headers['X-ZevTrust-Signature']).toMatch(/^t=\d+,v1=[a-f0-9]{64}$/);
    expect(headers['Authorization']).toMatch(/^Bearer tok_/);
  });

  // --- Bearer-only request (no HMAC headers) ---

  it('does NOT send HMAC headers on bearer-only endpoints', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tokenResponse()))
      .mockResolvedValueOnce(
        jsonResponse({ ingested: true, event_id: 'evt_3' }),
      );

    const client = new ZevtrustClient(CLIENT_CONFIG);
    await client.ingestEvent({
      event_type: 'transfer_completed',
      entity_type: 'wallet',
      entity_hash: 'c'.repeat(64),
    });

    const [, apiCall] = fetchSpy.mock.calls;
    const headers = apiCall[1].headers;
    expect(headers['X-ZevTrust-Timestamp']).toBeUndefined();
    expect(headers['X-ZevTrust-Signature']).toBeUndefined();
    expect(headers['Authorization']).toMatch(/^Bearer tok_/);
  });

  // --- API error handling ---

  it('throws ZevtrustApiError on non-2xx', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tokenResponse()))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            error: 'validation_error',
            message: 'entity_hash is required',
            requestId: 'req_abc',
          },
          400,
        ),
      );

    const client = new ZevtrustClient(CLIENT_CONFIG);

    await expect(
      client.ingestEvent({
        event_type: 'transfer_completed',
        entity_type: 'wallet',
        entity_hash: '',
      }),
    ).rejects.toThrow(ZevtrustApiError);

    try {
      await client.ingestEvent({
        event_type: 'transfer_completed',
        entity_type: 'wallet',
        entity_hash: '',
      });
    } catch (e) {
      // The second call will also fail since we need another mock.
      // The first rejection is enough for the assertion above.
    }
  });

  // --- Token refresh on 401 ---

  it('refreshes token and retries on 401', async () => {
    const tok1 = tokenResponse();
    const tok2 = tokenResponse();

    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tok1)) // first token
      .mockResolvedValueOnce(jsonResponse({}, 401)) // 401 on API call
      .mockResolvedValueOnce(jsonResponse(tok2)) // new token
      .mockResolvedValueOnce(
        jsonResponse({ ingested: true, event_id: 'evt_retry' }),
      ); // retry succeeds

    const client = new ZevtrustClient(CLIENT_CONFIG);
    const result = await client.ingestEvent({
      event_type: 'transfer_completed',
      entity_type: 'wallet',
      entity_hash: 'd'.repeat(64),
    });

    expect(result.event_id).toBe('evt_retry');
    expect(fetchSpy).toHaveBeenCalledTimes(4);
  });

  // --- All public methods resolve ---

  it('checkExternalTransfer calls the correct endpoint', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tokenResponse()))
      .mockResolvedValueOnce(
        jsonResponse({
          allowed: true,
          risk_score: 12,
          recommendation: 'allow',
          contributing_factors: [],
          hard_block_reason: null,
          security_event_id: 'se_1',
          advisory_only: true,
          _disclaimer: 'test',
        }),
      );

    const client = new ZevtrustClient(CLIENT_CONFIG);
    const result = await client.checkExternalTransfer({
      entity_hash: 'a'.repeat(64),
      entity_type: 'wallet',
      counterparty_hash: 'b'.repeat(64),
      amount: 50000,
      direction: 'outbound',
    });

    expect(result.allowed).toBe(true);
    expect(result.risk_score).toBe(12);

    const url = fetchSpy.mock.calls[1][0];
    expect(url).toBe(
      'https://mock.api.zevtrust.com/v1/check/external-transfer',
    );
  });

  it('screenIdentity calls the correct endpoint', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tokenResponse()))
      .mockResolvedValueOnce(
        jsonResponse({
          allowed: true,
          risk_score: 5,
          recommendation: 'allow',
          contributing_factors: [],
          matched_watchlist_entries: [],
          email_signals: null,
          hard_block_reason: null,
          screening_log_id: 'sl_1',
          advisory_only: true,
          _disclaimer: 'test',
        }),
      );

    const client = new ZevtrustClient(CLIENT_CONFIG);
    const result = await client.screenIdentity({
      screening_type: 'signup',
      bvn: '12345678901',
    });

    expect(result.screening_log_id).toBe('sl_1');
    const url = fetchSpy.mock.calls[1][0];
    expect(url).toBe('https://mock.api.zevtrust.com/v1/screen/identity');
  });

  it('ingestEventBatch calls the correct endpoint', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tokenResponse()))
      .mockResolvedValueOnce(jsonResponse({ ingested: 5, skipped: 0 }));

    const client = new ZevtrustClient(CLIENT_CONFIG);
    const result = await client.ingestEventBatch({
      events: Array.from({ length: 5 }, (_, i) => ({
        event_type: 'transfer_completed',
        entity_type: 'wallet' as const,
        entity_hash: String(i).repeat(64).slice(0, 64),
      })),
    });

    expect(result.ingested).toBe(5);
    const url = fetchSpy.mock.calls[1][0];
    expect(url).toBe('https://mock.api.zevtrust.com/v1/events/batch');
  });

  it('submitFraudCase calls the correct endpoint', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse(tokenResponse()))
      .mockResolvedValueOnce(
        jsonResponse({
          watchlist_entry_id: 'wl_1',
          tier: 'client',
          contributed_to_network: true,
        }),
      );

    const client = new ZevtrustClient(CLIENT_CONFIG);
    const result = await client.submitFraudCase({
      identifier_type: 'bvn',
      identifier_value: '12345678901',
      risk_level: 'block',
      reason: 'Confirmed money mule.',
    });

    expect(result.watchlist_entry_id).toBe('wl_1');
    const url = fetchSpy.mock.calls[1][0];
    expect(url).toBe('https://mock.api.zevtrust.com/v1/fraud-cases');
  });
});
