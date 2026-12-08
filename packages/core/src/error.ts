/**
 * Error codes and the error body of spec/14.
 */

/** HTTP status of every core error code. */
export const ERROR_STATUS = {
  HAIL_BAD_REQUEST: 400,
  HAIL_BAD_EVENT: 400,
  HAIL_UNKNOWN_VERSION: 400,
  HAIL_UNAUTHORIZED: 401,
  HAIL_FORBIDDEN: 403,
  HAIL_KNOCK_REQUIRED: 403,
  HAIL_GRANT_REQUIRED: 403,
  HAIL_CHAIN_TOO_DEEP: 403,
  HAIL_NOT_FOUND: 404,
  HAIL_HANDLE_MOVED: 410,
  HAIL_TOO_LARGE: 413,
  HAIL_BUDGET_EXCEEDED: 429,
  HAIL_RATE_LIMITED: 429,
} as const;

/** A code defined by Hail Core. */
export type CoreErrorCode = keyof typeof ERROR_STATUS;

/** The body of every error answer. */
export interface ErrorBody {
  /** Stable machine readable code. */
  code: string;
  /** Text for logs. Never reveals hidden principals or blocks. */
  message: string;
  /** When to retry, for 429 and some 5xx answers. */
  retryAfterMs?: number;
  /** New handle, with `HAIL_HANDLE_MOVED`. */
  handle?: string;
}

/** True for a code Hail Core defines. */
export function isCoreErrorCode(code: string): code is CoreErrorCode {
  return Object.hasOwn(ERROR_STATUS, code);
}

/** True for a code a receiver may see: core, proposal (`HAIL_HIP<N>_`) or extension (reverse domain). */
export function isValidErrorCode(code: string): boolean {
  return (
    isCoreErrorCode(code) ||
    /^HAIL_HIP[0-9]+_[A-Z0-9_]+$/.test(code) ||
    /^(?!HAIL_)[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(code)
  );
}

/** A Hail error, raised locally or read from another server's answer. */
export class HailError extends Error {
  /** Error code. */
  readonly code: string;
  /** HTTP status. Unknown codes keep the status the server sent. */
  readonly status: number;
  /** Retry hint in milliseconds. */
  readonly retryAfterMs: number | undefined;
  /** New handle for `HAIL_HANDLE_MOVED`. */
  readonly handle: string | undefined;

  constructor(
    code: CoreErrorCode | string,
    message: string,
    options: { status?: number; retryAfterMs?: number; handle?: string } = {},
  ) {
    super(message);
    this.name = "HailError";
    this.code = code;
    this.status = options.status ?? (isCoreErrorCode(code) ? ERROR_STATUS[code] : 400);
    this.retryAfterMs = options.retryAfterMs;
    this.handle = options.handle;
  }

  /** The wire body. */
  toBody(): ErrorBody {
    const body: ErrorBody = { code: this.code, message: this.message };
    if (this.retryAfterMs !== undefined) body.retryAfterMs = this.retryAfterMs;
    if (this.handle !== undefined) body.handle = this.handle;
    return body;
  }

  /** Rebuilds an error from an answer body and its HTTP status. */
  static fromBody(body: ErrorBody, status: number): HailError {
    const options: { status: number; retryAfterMs?: number; handle?: string } = { status };
    if (typeof body.retryAfterMs === "number") options.retryAfterMs = body.retryAfterMs;
    if (typeof body.handle === "string") options.handle = body.handle;
    return new HailError(body.code, body.message, options);
  }
}

/** Shorthand for `new HailError(code, message)`. */
export function hailError(code: CoreErrorCode, message: string, retryAfterMs?: number): HailError {
  return retryAfterMs === undefined
    ? new HailError(code, message)
    : new HailError(code, message, { retryAfterMs });
}

/** The one answer for missing and hidden principals (spec/04 Section 2 rule 2). */
export function notFound(): HailError {
  return new HailError("HAIL_NOT_FOUND", "Not found");
}
