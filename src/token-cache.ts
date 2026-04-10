import type { OAuthTokenResponse } from './types.js';

const REFRESH_MARGIN_SECONDS = 60;

/**
 * In-memory cache for a single OAuth access token.
 * Automatically considers the token expired 60 seconds before its actual expiry.
 */
export class TokenCache {
  private token: string | null = null;
  private expiresAt = 0; // unix ms

  /**
   * Store a fresh token response.
   */
  set(response: OAuthTokenResponse): void {
    this.token = response.access_token;
    this.expiresAt =
      Date.now() + (response.expires_in - REFRESH_MARGIN_SECONDS) * 1000;
  }

  /**
   * Return the cached token if still valid, or `null` if expired / missing.
   */
  get(): string | null {
    if (this.token && Date.now() < this.expiresAt) {
      return this.token;
    }
    return null;
  }

  /**
   * Clear the cached token (e.g. after a 401).
   */
  clear(): void {
    this.token = null;
    this.expiresAt = 0;
  }
}
