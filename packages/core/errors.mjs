const OPTION_KEYS = new Set([
  'status',
  'retryable',
  'details',
  'requestKey',
  'suggestedTool',
  'retryAfterSec',
])

/**
 * 判断入参是否为错误选项对象。
 * @param {unknown} value
 * @returns {boolean}
 */
function isOptionsBag(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const keys = Object.keys(value)
  if (keys.length === 0) return true
  return keys.some((k) => OPTION_KEYS.has(k))
}

/**
 * Spectra 统一领域异常基类。
 */
export class SpectraError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {{
   *   status?: number,
   *   retryable?: boolean,
   *   details?: unknown,
   *   requestKey?: string,
   *   suggestedTool?: string,
   * }} [options]
   */
  constructor(
    code,
    message,
    {
      status = 500,
      retryable = false,
      details = undefined,
      requestKey = undefined,
      suggestedTool = undefined,
    } = {},
  ) {
    super(message)
    this.name = new.target.name
    this.code = code
    this.status = status
    this.retryable = Boolean(retryable)
    this.details = details
    this.requestKey = requestKey
    this.suggestedTool = suggestedTool
  }
}

export class ValidationError extends SpectraError {
  /**
   * 支持 new ValidationError(msg, issues) 或 new ValidationError(msg, { details, requestKey, ... })。
   * @param {string} [message]
   * @param {unknown} [detailsOrOptions]
   * @param {{
   *   retryable?: boolean,
   *   requestKey?: string,
   *   suggestedTool?: string,
   * }} [extraOptions]
   */
  constructor(message = 'Validation failed', detailsOrOptions = undefined, extraOptions = {}) {
    /** @type {Record<string, unknown>} */
    const opts = isOptionsBag(detailsOrOptions)
      ? { ...extraOptions, .../** @type {Record<string, unknown>} */ (detailsOrOptions) }
      : { ...extraOptions, details: detailsOrOptions }
    super('VALIDATION_ERROR', message, {
      status: 400,
      retryable: Boolean(opts.retryable ?? false),
      details: opts.details,
      requestKey: /** @type {string | undefined} */ (opts.requestKey),
      suggestedTool: /** @type {string | undefined} */ (opts.suggestedTool),
    })
  }
}

export class UnauthorizedError extends SpectraError {
  constructor(message = 'Unauthorized', options = {}) {
    super('UNAUTHORIZED', message, { ...options, status: 401 })
  }
}

export class ForbiddenError extends SpectraError {
  constructor(message = 'Forbidden', options = {}) {
    super('FORBIDDEN', message, { ...options, status: 403 })
  }
}

export class NotFoundError extends SpectraError {
  constructor(message = 'Not found', options = {}) {
    super('NOT_FOUND', message, { ...options, status: 404 })
  }
}

export class ConflictError extends SpectraError {
  constructor(message = 'Conflict', options = {}) {
    super('CONFLICT', message, { ...options, status: 409 })
  }
}

export class RateLimitError extends SpectraError {
  /**
   * @param {string} [message]
   * @param {{
   *   retryAfterSec?: number,
   *   retryable?: boolean,
   *   details?: unknown,
   *   requestKey?: string,
   *   suggestedTool?: string,
   * } | number} [options]
   */
  constructor(message = 'Too many requests', options = {}) {
    const normalized = typeof options === 'number' ? { retryAfterSec: options } : (options ?? {})
    super('RATE_LIMITED', message, {
      ...normalized,
      status: 429,
      retryable: normalized.retryable ?? true,
    })
    this.retryAfterSec = normalized.retryAfterSec
  }
}

export class ServiceUnavailableError extends SpectraError {
  constructor(message = 'Service unavailable', options = {}) {
    super('SERVICE_UNAVAILABLE', message, {
      ...options,
      status: 503,
      retryable: options?.retryable ?? true,
    })
  }
}

/**
 * 将任意错误规范化为可安全返回客户端的 HTTP 错误结构（普通未知错误收敛为 500 INTERNAL_ERROR，不泄漏堆栈）。
 * @param {unknown} err
 * @returns {{
 *   status: number,
 *   code: string,
 *   message: string,
 *   retryable: boolean,
 *   details: unknown,
 *   requestKey: string | undefined,
 *   suggestedTool: string | undefined,
 *   retryAfterSec?: number,
 * }}
 */
export function toHttpError(err) {
  if (err instanceof SpectraError) {
    /** @type {{
     *   status: number,
     *   code: string,
     *   message: string,
     *   retryable: boolean,
     *   details: unknown,
     *   requestKey: string | undefined,
     *   suggestedTool: string | undefined,
     *   retryAfterSec?: number,
     * }} */
    const payload = {
      status: err.status,
      code: err.code,
      message: err.message,
      retryable: err.retryable,
      details: err.details,
      requestKey: err.requestKey,
      suggestedTool: err.suggestedTool,
    }
    if (err instanceof RateLimitError && err.retryAfterSec !== undefined) {
      payload.retryAfterSec = err.retryAfterSec
    }
    return payload
  }

  return {
    status: 500,
    code: 'INTERNAL_ERROR',
    message: 'Internal server error',
    retryable: false,
    details: undefined,
    requestKey: undefined,
    suggestedTool: undefined,
  }
}
