// ---------------------------------------------------------------------------
// Client configuration
// ---------------------------------------------------------------------------

export interface ZevtrustClientConfig {
  /** Consumer key issued from the Zevtrust dashboard. */
  consumerKey: string;
  /** Consumer secret issued from the Zevtrust dashboard. */
  consumerSecret: string;
  /** HMAC signing secret used for signed endpoints. */
  signingSecret: string;
  /** Base URL of the Zevtrust API. Defaults to `https://api.zevtrust.com`. */
  baseUrl?: string;
}

// ---------------------------------------------------------------------------
// OAuth
// ---------------------------------------------------------------------------

export interface OAuthTokenRequest {
  grant_type: 'client_credentials';
  consumer_key: string;
  consumer_secret: string;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
}

// ---------------------------------------------------------------------------
// External Transfer Check  (POST /v1/check/external-transfer) — signed
// ---------------------------------------------------------------------------

export interface CheckExternalTransferRequest {
  entity_hash: string;
  entity_type: 'wallet' | 'user';
  counterparty_hash: string;
  amount: number;
  direction: 'inbound' | 'outbound';
  account_age_days?: number;
  initiated_at?: string;
}

export interface ContributingFactor {
  rule: string;
  weight: number;
  severity: string;
  description: string;
}

export interface CheckExternalTransferResponse {
  allowed: boolean;
  risk_score: number;
  recommendation: 'allow' | 'review' | 'block';
  contributing_factors: ContributingFactor[];
  hard_block_reason: string | null;
  security_event_id: string;
  advisory_only: true;
  _disclaimer: string;
}

// ---------------------------------------------------------------------------
// Identity Screening  (POST /v1/screen/identity) — signed
// ---------------------------------------------------------------------------

export interface ScreenIdentityRequest {
  screening_type: 'signup' | 'kyc_bvn' | 'kyc_nin' | 'kyb_director' | 'transfer';
  bvn?: string;
  nin?: string;
  phone?: string;
  email?: string;
  bank_account?: { nuban: string; bank_code: string };
  device_id?: string;
  ip?: string;
  zevid_user_id?: string;
}

export interface MatchedWatchlistEntry {
  tier: string;
  matched_identifier_type: string;
  risk_level: string;
}

export interface EmailSignals {
  domain_type: string;
  is_disposable: boolean;
  has_platform_name: boolean;
  has_sequential_number: boolean;
  has_embedded_phone: boolean;
  has_plus_alias: boolean;
}

export interface ScreenIdentityResponse {
  allowed: boolean;
  risk_score: number;
  recommendation: 'allow' | 'review' | 'block';
  contributing_factors: ContributingFactor[];
  matched_watchlist_entries: MatchedWatchlistEntry[];
  email_signals: EmailSignals | null;
  hard_block_reason: string | null;
  screening_log_id: string;
  advisory_only: true;
  _disclaimer: string;
}

// ---------------------------------------------------------------------------
// Watchlist Check  (POST /v1/watchlist/check) — signed
// ---------------------------------------------------------------------------

export type WatchlistCheckRequest =
  | { bvn: string }
  | { nin: string }
  | { phone: string }
  | { email: string }
  | { bank_account: { nuban: string; bank_code: string } }
  | { device_id: string }
  | { ip: string };

export interface WatchlistCheckResponse {
  match: boolean;
  matched_tier: 'global' | 'client' | null;
  matched_identifier_type: string | null;
  risk_level: 'block' | 'flag' | 'monitor' | null;
  advisory_only: true;
  _disclaimer: string;
}

// ---------------------------------------------------------------------------
// Event Ingestion  (POST /v1/events) — bearer only
// ---------------------------------------------------------------------------

export interface IngestEventRequest {
  event_type: string;
  entity_type: 'wallet' | 'user' | 'device' | 'ip';
  entity_hash: string;
  counterparty_hash?: string;
  amount?: number;
  direction?: 'inbound' | 'outbound';
  details?: Record<string, unknown>;
  ip_subnet?: string;
  device_hash?: string;
  occurred_at?: string;
}

export interface IngestEventResponse {
  ingested: true;
  event_id: string;
}

// ---------------------------------------------------------------------------
// Event Batch  (POST /v1/events/batch) — bearer only
// ---------------------------------------------------------------------------

export interface IngestEventBatchRequest {
  events: IngestEventRequest[];
}

export interface IngestEventBatchResponse {
  ingested: number;
  skipped: number;
}

// ---------------------------------------------------------------------------
// Fraud Cases  (POST /v1/fraud-cases) — bearer only
// ---------------------------------------------------------------------------

export interface SubmitFraudCaseRequest {
  identifier_type: 'bvn' | 'nin' | 'phone' | 'email' | 'bank_account' | 'device_id';
  identifier_value?: string;
  nuban?: string;
  bank_code?: string;
  risk_level: 'block' | 'flag' | 'monitor';
  reason: string;
  metadata?: Record<string, unknown>;
}

export interface SubmitFraudCaseResponse {
  watchlist_entry_id: string;
  tier: 'client';
  contributed_to_network: boolean;
}

// ---------------------------------------------------------------------------
// Webhook verification
// ---------------------------------------------------------------------------

export interface VerifySignatureParams {
  /** The raw request body as a string or Buffer. */
  rawBody: string | Buffer;
  /** Value of the `X-ZevTrust-Timestamp` header. */
  timestamp: string;
  /** Value of the `X-ZevTrust-Signature` header (format: `t=<unix>,v1=<hex>`). */
  signature: string;
  /** Your webhook signing secret. */
  secret: string;
  /** Maximum age in seconds. Defaults to 300 (5 min). */
  tolerance?: number;
}

// ---------------------------------------------------------------------------
// Error shape returned by the API
// ---------------------------------------------------------------------------

export interface ZevtrustErrorBody {
  error: string;
  message: string;
  requestId?: string;
}
