import { signPayload } from './signing.js';
import { TokenCache } from './token-cache.js';
import { ZevtrustApiError, ZevtrustError } from './errors.js';
import type {
  ZevtrustClientConfig,
  OAuthTokenResponse,
  CheckExternalTransferRequest,
  CheckExternalTransferResponse,
  ScreenIdentityRequest,
  ScreenIdentityResponse,
  WatchlistCheckRequest,
  WatchlistCheckResponse,
  IngestEventRequest,
  IngestEventResponse,
  IngestEventBatchRequest,
  IngestEventBatchResponse,
  SubmitFraudCaseRequest,
  SubmitFraudCaseResponse,
} from './types.js';

const DEFAULT_BASE_URL = 'https://api.zevtrust.com';

export class ZevtrustClient {
  private readonly consumerKey: string;
  private readonly consumerSecret: string;
  private readonly signingSecret: string;
  private readonly baseUrl: string;
  private readonly tokenCache = new TokenCache();

  /** In-flight token request, used to avoid duplicate concurrent token fetches. */
  private tokenPromise: Promise<string> | null = null;

  constructor(config: ZevtrustClientConfig) {
    if (!config.consumerKey) throw new ZevtrustError('consumerKey is required');
    if (!config.consumerSecret) throw new ZevtrustError('consumerSecret is required');
    if (!config.signingSecret) throw new ZevtrustError('signingSecret is required');

    this.consumerKey = config.consumerKey;
    this.consumerSecret = config.consumerSecret;
    this.signingSecret = config.signingSecret;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
  }

  // ---------------------------------------------------------------------------
  // Public API methods
  // ---------------------------------------------------------------------------

  /**
   * Check risk for an external transfer (signed endpoint).
   */
  async checkExternalTransfer(
    req: CheckExternalTransferRequest,
  ): Promise<CheckExternalTransferResponse> {
    return this.postSigned('/v1/check/external-transfer', req);
  }

  /**
   * Screen an identity (signed endpoint).
   */
  async screenIdentity(
    req: ScreenIdentityRequest,
  ): Promise<ScreenIdentityResponse> {
    return this.postSigned('/v1/screen/identity', req);
  }

  /**
   * Check an identifier against the watchlist (signed endpoint).
   */
  async watchlistCheck(
    req: WatchlistCheckRequest,
  ): Promise<WatchlistCheckResponse> {
    return this.postSigned('/v1/watchlist/check', req);
  }

  /**
   * Ingest a single event (bearer-only endpoint).
   */
  async ingestEvent(req: IngestEventRequest): Promise<IngestEventResponse> {
    return this.postBearer('/v1/events', req);
  }

  /**
   * Ingest a batch of events (bearer-only endpoint, max 1000).
   */
  async ingestEventBatch(
    req: IngestEventBatchRequest,
  ): Promise<IngestEventBatchResponse> {
    return this.postBearer('/v1/events/batch', req);
  }

  /**
   * Submit a fraud case (bearer-only endpoint).
   */
  async submitFraudCase(
    req: SubmitFraudCaseRequest,
  ): Promise<SubmitFraudCaseResponse> {
    return this.postBearer('/v1/fraud-cases', req);
  }

  // ---------------------------------------------------------------------------
  // Internal: token management
  // ---------------------------------------------------------------------------

  private async getAccessToken(): Promise<string> {
    const cached = this.tokenCache.get();
    if (cached) return cached;

    // Deduplicate concurrent callers
    if (this.tokenPromise) return this.tokenPromise;

    this.tokenPromise = this.fetchToken();
    try {
      return await this.tokenPromise;
    } finally {
      this.tokenPromise = null;
    }
  }

  private async fetchToken(): Promise<string> {
    const url = `${this.baseUrl}/oauth/token`;
    const body = JSON.stringify({
      grant_type: 'client_credentials',
      consumer_key: this.consumerKey,
      consumer_secret: this.consumerSecret,
    });

    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    });

    if (!res.ok) {
      await this.throwApiError(res);
    }

    const data = (await res.json()) as OAuthTokenResponse;
    this.tokenCache.set(data);
    return data.access_token;
  }

  // ---------------------------------------------------------------------------
  // Internal: request helpers
  // ---------------------------------------------------------------------------

  private async postSigned<T>(path: string, payload: unknown): Promise<T> {
    const token = await this.getAccessToken();
    const rawBody = JSON.stringify(payload);
    const { timestamp, signature } = signPayload(rawBody, this.signingSecret);

    const res = await fetch(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
        'X-ZevTrust-Timestamp': timestamp,
        'X-ZevTrust-Signature': signature,
      },
      body: rawBody,
    });

    if (res.status === 401) {
      // Token may have been revoked; clear cache and retry once.
      this.tokenCache.clear();
      return this.postSigned(path, payload);
    }

    if (!res.ok) {
      await this.throwApiError(res);
    }

    return (await res.json()) as T;
  }

  private async postBearer<T>(path: string, payload: unknown): Promise<T> {
    const token = await this.getAccessToken();
    const res = await fetch(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(payload),
    });

    if (res.status === 401) {
      this.tokenCache.clear();
      return this.postBearer(path, payload);
    }

    if (!res.ok) {
      await this.throwApiError(res);
    }

    return (await res.json()) as T;
  }

  private async throwApiError(res: Response): Promise<never> {
    let body: Record<string, unknown> = {};
    try {
      body = (await res.json()) as Record<string, unknown>;
    } catch {
      // non-JSON response
    }

    throw new ZevtrustApiError({
      error: (body.error as string) ?? 'unknown_error',
      message: (body.message as string) ?? res.statusText,
      status: res.status,
      requestId: (body.request_id ?? body.requestId) as string | undefined,
    });
  }
}
