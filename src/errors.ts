/**
 * Base error class for all Zevtrust SDK errors.
 */
export class ZevtrustError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ZevtrustError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Error thrown when the Zevtrust API returns a non-2xx response.
 */
export class ZevtrustApiError extends ZevtrustError {
  /** Machine-readable error code (e.g. `"invalid_request"`). */
  readonly error: string;
  /** HTTP status code. */
  readonly status: number;
  /** Zevtrust request ID for support enquiries. */
  readonly requestId: string | undefined;

  constructor(opts: {
    error: string;
    message: string;
    status: number;
    requestId?: string;
  }) {
    super(opts.message);
    this.name = 'ZevtrustApiError';
    this.error = opts.error;
    this.status = opts.status;
    this.requestId = opts.requestId;
  }
}
