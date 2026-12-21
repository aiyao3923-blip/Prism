/**
 * Spectra v2 Automation API Dual-Channel Server (Named Pipe/UDS + Loopback HTTP).
 * Implements the strict 7-stage ordered request pipeline:
 *   1) Pre-Auth guardrails (Origin/Host anti-DNS-rebinding, URL <= 4096, draining writes -> 503)
 *   2) AuthN before rate limiting (timingSafeEqual control/ephemeral + apiTokens; fail -> unauth fuse + audit)
 *   3) Scoped bucketed rate limiting (scope:principalId:sessionId + X-RateLimit-* headers)
 *   4) AuthZ scope & emergency stop guard
 *   5) Unified body limit (128KB default / 8MB import-export) & Schema validation
 *   6) SQLite persistent Idempotency-Key check (replay on match, 409 CONFLICT on mismatch)
 *   7) Unified JSON envelope & redacted error envelope
 */

import { createHash, randomUUID, timingSafeEqual } from 'node:crypto'
import { unlinkSync } from 'node:fs'
import { createServer } from 'node:http'
import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  RateLimitError,
  ServiceUnavailableError,
  SpectraError,
  toHttpError,
  UnauthorizedError,
  ValidationError,
} from '../core/errors.mjs'
import { redactObject, redactSensitiveText, safeErrorText } from '../core/redaction.mjs'
import { createEventBus } from './event-bus.mjs'
import { createRateLimiter } from './rate-limiter.mjs'
import { registerAuditRoutes } from './routes/audit.mjs'
import { registerEventsRoutes } from './routes/events.mjs'
import { registerExtensionsRoutes } from './routes/extensions.mjs'
import { registerHealthRoutes } from './routes/health.mjs'
import { registerKernelsRoutes } from './routes/kernels.mjs'
import { registerMcpRoutes } from './routes/mcp.mjs'
import { registerPagesRoutes } from './routes/pages.mjs'
import { registerProfilesRoutes } from './routes/profiles.mjs'
import { registerSchedulerRoutes } from './routes/scheduler.mjs'
import { registerSyncRoutes } from './routes/sync.mjs'

const MAX_URL_LENGTH = 4096
const DEFAULT_MAX_BODY_BYTES = 128 * 1024
const DEFAULT_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000
const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._:-]{1,128}$/

const SCOPE_RANK = {
  read: 1,
  write: 2,
  control: 3,
  admin: 3,
}

/**
 * Constant-time UTF-8 string equality check.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function safeTokenEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || b.length === 0) {
    return false
  }
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.length !== bufB.length) {
    // Perform a dummy constant-time compare to avoid fast-return timing divergence.
    timingSafeEqual(bufA, bufA)
    return false
  }
  return timingSafeEqual(bufA, bufB)
}

/**
 * Deterministic JSON serialization with sorted object keys for request hashing.
 * @param {unknown} value
 * @returns {string}
 */
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`
  }
  const keys = Object.keys(value).sort()
  const entries = keys
    .filter((key) => value[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
  return `{${entries.join(',')}}`
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function sha256Hex(value) {
  return createHash('sha256').update(canonicalJson(value)).digest('hex')
}

/**
 * Compile a route pattern like '/v2/profiles/:id/restore' into segments.
 * @param {string} pattern
 */
function compilePattern(pattern) {
  const normalized = pattern.length > 1 && pattern.endsWith('/') ? pattern.slice(0, -1) : pattern
  const segments = normalized.split('/').filter(Boolean)
  let staticScore = 0
  for (const seg of segments) {
    if (!seg.startsWith(':')) staticScore += 1
  }
  return {
    pattern: normalized,
    segments,
    staticScore,
  }
}

/**
 * Create a lightweight deterministic router supporting static priority over :params.
 */
export function createRouter() {
  /** @type {Array<{ method: string, pattern: string, segments: string[], staticScore: number, options: any, handler: Function }>} */
  const routes = []

  function add(method, pattern, optionsOrHandler, maybeHandler) {
    const hasOptions = typeof optionsOrHandler === 'object' && optionsOrHandler !== null
    const options = hasOptions ? optionsOrHandler : {}
    const handler = hasOptions ? maybeHandler : optionsOrHandler
    if (typeof handler !== 'function') {
      throw new TypeError(`Route handler must be a function for ${method} ${pattern}`)
    }
    const upperMethod = String(method).toUpperCase()
    const compiled = compilePattern(pattern)
    const isWrite = options.isWrite ?? (upperMethod !== 'GET' && upperMethod !== 'HEAD')
    routes.push({
      method: upperMethod,
      pattern: compiled.pattern,
      segments: compiled.segments,
      staticScore: compiled.staticScore,
      options: {
        scope: options.scope ?? (isWrite ? 'write' : 'read'),
        isWrite,
        allowDuringDraining: options.allowDuringDraining ?? !isWrite,
        allowDuringEmergencyStop:
          options.allowDuringEmergencyStop ?? (options.scope === 'control' || !isWrite),
        bodySchema: options.bodySchema ?? null,
        maxBodyBytes: options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
        allowEmptyBody: options.allowEmptyBody ?? false,
        idempotent: Boolean(options.idempotent),
        rawResponse: Boolean(options.rawResponse),
        rawBody: Boolean(options.rawBody),
        exemptRequestTimeout: Boolean(options.exemptRequestTimeout),
      },
      handler,
    })
    // Keep routes with higher static specificity checked before parameterized routes.
    routes.sort((a, b) => b.staticScore - a.staticScore)
  }

  /**
   * Match method + pathname against registered routes.
   * @param {string} method
   * @param {string} pathname
   */
  function match(method, pathname) {
    const normalized = pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname
    const pathSegments = normalized.split('/').filter(Boolean)
    const allowedMethods = new Set()

    for (const route of routes) {
      if (route.segments.length !== pathSegments.length) continue
      const params = {}
      let matched = true
      for (let i = 0; i < route.segments.length; i += 1) {
        const seg = route.segments[i]
        const actual = pathSegments[i]
        if (seg.startsWith(':')) {
          try {
            params[seg.slice(1)] = decodeURIComponent(actual)
          } catch {
            matched = false
            break
          }
        } else if (seg !== actual) {
          matched = false
          break
        }
      }
      if (!matched) continue
      if (route.method === method) {
        return { route, params, methodNotAllowed: false, allowedMethods: [] }
      }
      allowedMethods.add(route.method)
    }

    if (allowedMethods.size > 0) {
      return {
        route: null,
        params: {},
        methodNotAllowed: true,
        allowedMethods: Array.from(allowedMethods).sort(),
      }
    }
    return { route: null, params: {}, methodNotAllowed: false, allowedMethods: [] }
  }

  return {
    route: add,
    get: (pattern, optOrHandler, maybeHandler) => add('GET', pattern, optOrHandler, maybeHandler),
    post: (pattern, optOrHandler, maybeHandler) => add('POST', pattern, optOrHandler, maybeHandler),
    patch: (pattern, optOrHandler, maybeHandler) => add('PATCH', pattern, optOrHandler, maybeHandler),
    put: (pattern, optOrHandler, maybeHandler) => add('PUT', pattern, optOrHandler, maybeHandler),
    delete: (pattern, optOrHandler, maybeHandler) => add('DELETE', pattern, optOrHandler, maybeHandler),
    match,
    listRoutes: () => routes.map((r) => ({ method: r.method, pattern: r.pattern, scope: r.options.scope })),
  }
}

/**
 * Read and parse an HTTP request JSON body with strict byte cap enforcement.
 * @param {import('node:http').IncomingMessage} req
 * @param {{ maxBytes: number, requireBody: boolean }} opts
 */
async function readRequestBody(req, { maxBytes, requireBody }) {
  const contentLengthHeader = req.headers['content-length']
  if (contentLengthHeader !== undefined) {
    const declared = Number(contentLengthHeader)
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new SpectraError('PAYLOAD_TOO_LARGE', `Request body exceeds maximum size of ${maxBytes} bytes`, {
        status: 413,
        retryable: false,
      })
    }
  }

  let totalBytes = 0
  const chunks = []
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    totalBytes += buf.length
    if (totalBytes > maxBytes) {
      throw new SpectraError('PAYLOAD_TOO_LARGE', `Request body exceeds maximum size of ${maxBytes} bytes`, {
        status: 413,
        retryable: false,
      })
    }
    chunks.push(buf)
  }

  if (totalBytes === 0) {
    if (requireBody) {
      throw new ValidationError('JSON request body is required')
    }
    return undefined
  }

  const contentType = String(req.headers['content-type'] ?? '').toLowerCase()
  if (contentType && !contentType.includes('application/json') && !contentType.includes('+json')) {
    throw new ValidationError('Content-Type must be application/json')
  }

  const text = Buffer.concat(chunks).toString('utf8')
  try {
    return JSON.parse(text)
  } catch {
    throw new ValidationError('Malformed JSON request body')
  }
}

/**
 * Normalize any error into a redacted HTTP status + standard Spectra v2 error envelope.
 * @param {unknown} err
 * @param {string} requestId
 * @param {string | null} [idempotencyKey]
 */
function normalizeHttpError(err, requestId, idempotencyKey = null) {
  const mapped = toHttpError(err)
  let statusCode = Number(mapped.status ?? 500)
  let code = String(mapped.code ?? 'INTERNAL_ERROR')
  const message = String(mapped.message ?? 'Internal server error')
  const retryable = Boolean(mapped.retryable ?? (statusCode >= 500 || statusCode === 429))
  const details = mapped.details

  if (err && typeof err === 'object' && 'status' in err && Number.isInteger(err.status)) {
    statusCode = Number(err.status)
  } else if (err && typeof err === 'object' && 'statusCode' in err && Number.isInteger(err.statusCode)) {
    statusCode = Number(err.statusCode)
  }
  if (
    err &&
    typeof err === 'object' &&
    'code' in err &&
    typeof err.code === 'string' &&
    code === 'INTERNAL_ERROR'
  ) {
    code = err.code
  }

  const safeMessage =
    statusCode >= 500 && !(err instanceof SpectraError)
      ? safeErrorText(message || 'Internal server error')
      : redactSensitiveText(message || 'Request failed')

  let safeDetails = details !== undefined ? redactObject(details) : undefined
  if (idempotencyKey) {
    if (safeDetails && typeof safeDetails === 'object' && !Array.isArray(safeDetails)) {
      safeDetails = { ...safeDetails, idempotencyKey }
    } else if (safeDetails === undefined) {
      safeDetails = { idempotencyKey }
    }
  }

  return {
    statusCode,
    envelope: {
      ok: false,
      error: {
        code,
        message: safeMessage,
        retryable,
        ...(safeDetails !== undefined ? { details: safeDetails } : {}),
        requestId,
      },
    },
  }
}

/**
 * Check whether an error came from schema parsing and wrap non-SpectraError failures as 400 ValidationError.
 * @param {any} schema
 * @param {unknown} value
 */
function parseWithSchema(schema, value) {
  if (!schema) return value
  try {
    if (typeof schema.parse === 'function') {
      return schema.parse(value)
    }
    if (typeof schema.safeParse === 'function') {
      const res = schema.safeParse(value)
      if (res?.ok || res?.success) return res.value ?? res.data
      throw new ValidationError('Request validation failed', res?.issues ?? res?.error)
    }
    return value
  } catch (err) {
    if (err instanceof SpectraError) throw err
    if (Array.isArray(err)) {
      throw new ValidationError('Request validation failed', { issues: err })
    }
    throw new ValidationError(err instanceof Error ? err.message : 'Request validation failed')
  }
}

/**
 * Send a JSON HTTP response with standard security headers.
 * @param {import('node:http').ServerResponse} res
 * @param {number} statusCode
 * @param {unknown} payload
 * @param {Record<string, string>} [extraHeaders]
 */
function sendJson(res, statusCode, payload, extraHeaders = {}) {
  if (res.destroyed || res.writableEnded) return
  const body = JSON.stringify(payload)
  const headers = {
    'cache-control': 'no-store',
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(body)),
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    ...extraHeaders,
  }
  try {
    res.writeHead(statusCode, headers)
    res.end(body)
  } catch {
    res.destroy()
  }
}

/**
 * Gracefully close an http.Server without hanging on keep-alive or slow sockets.
 * @param {import('node:http').Server | null} server
 * @param {number} drainTimeoutMs
 */
async function closeHttpServerGracefully(server, drainTimeoutMs) {
  if (!server) return
  server.closeIdleConnections?.()
  await new Promise((resolve) => {
    let settled = false
    const done = () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(undefined)
    }
    const timer = setTimeout(() => {
      server.closeAllConnections?.()
      done()
    }, drainTimeoutMs)
    timer.unref?.()
    try {
      server.close(() => done())
    } catch {
      server.closeAllConnections?.()
      done()
    }
  })
}

/**
 * Create the Spectra v2 Automation API server.
 * @param {object} [options]
 * @param {any} [options.storage]
 * @param {any} [options.eventBus]
 * @param {string} [options.controlToken]
 * @param {string} [options.ephemeralToken]
 * @param {string} [options.instanceId]
 * @param {any} [options.runtimeInfo]
 * @param {(opts?: any) => Promise<void> | void} [options.onShutdown]
 * @param {(router: any, ctx: any) => void} [options.registerExtraRoutes]
 * @param {any} [options.rateLimiter]
 * @param {any} [options.rateLimitOptions]
 * @param {() => boolean} [options.isEmergencyStopped]
 * @param {(active: boolean) => void | null} [options.setEmergencyStopped]
 * @param {any} [options.kernelManager]
 * @param {any} [options.extensionManager]
 * @param {any} [options.browserPool]
 * @param {any} [options.pageDriver]
 * @param {any} [options.schedulerEngine]
 * @param {any} [options.windowSyncManager]
 * @param {any} [options.mcpServer]
 * @param {any} [options.mcpBroker]
 * @param {any} [options.mcpPermissions]
 * @param {any} [options.hitlManager]
 * @param {any} [options.serviceController]
 * @param {string | null} [options.operatorToken]
 * @param {Record<string, any>} [options.hitlOptions]
 * @param {string[]} [options.mcpAllowedOrigins]
 * @param {number} [options.mcpSseKeepAliveMs]
 * @param {string | undefined} [options.downloadsRoot]
 * @param {string[]} [options.allowedFileRoots]
 * @param {string | null} [options.ipcPath]
 * @param {string} [options.httpHost]
 * @param {number} [options.httpPort]
 * @param {boolean} [options.enableHttp]
 * @param {boolean} [options.enableIpc]
 * @param {number} [options.headersTimeout]
 * @param {number} [options.requestTimeout]
 * @param {number} [options.keepAliveTimeout]
 * @param {number} [options.shutdownDrainTimeoutMs]
 */
export function createApiServer({
  storage,
  eventBus = createEventBus(),
  controlToken,
  ephemeralToken = null,
  instanceId = randomUUID(),
  runtimeInfo = {},
  onShutdown = null,
  registerExtraRoutes = null,
  rateLimiter = null,
  rateLimitOptions = {},
  isEmergencyStopped = () => false,
  setEmergencyStopped = null,
  kernelManager = null,
  extensionManager = null,
  browserPool = null,
  pageDriver = null,
  schedulerEngine = null,
  windowSyncManager = null,
  mcpServer = null,
  mcpBroker = null,
  mcpPermissions = null,
  hitlManager = null,
  serviceController = null,
  operatorToken = null,
  hitlOptions = {},
  mcpAllowedOrigins = [],
  mcpSseKeepAliveMs = 25_000,
  downloadsRoot = undefined,
  allowedFileRoots = [],
  ipcPath = null,
  httpHost = '127.0.0.1',
  httpPort = 0,
  enableHttp = true,
  enableIpc = Boolean(ipcPath),
  headersTimeout = 10_000,
  requestTimeout = 35_000,
  keepAliveTimeout = 60_000,
  shutdownDrainTimeoutMs = 5_000,
} = {}) {
  const limiter = rateLimiter ?? createRateLimiter(rateLimitOptions)
  const ownsLimiter = !rateLimiter
  const router = createRouter()
  const allowedMcpOriginSet = new Set(
    (Array.isArray(mcpAllowedOrigins) ? mcpAllowedOrigins : []).map((o) => String(o).trim().toLowerCase()),
  )

  let draining = false
  let stopped = false
  let stopPromise = null
  /** @type {import('node:http').Server | null} */
  let httpServer = null
  /** @type {import('node:http').Server | null} */
  let ipcServer = null
  /** @type {number | null} */
  let actualHttpPort = null
  /** @type {string | null} */
  let actualIpcPath = null

  function recordAudit(event) {
    try {
      const recordFn = storage?.audit?.record ?? storage?.audit?.append
      if (typeof recordFn !== 'function') return
      recordFn({
        category: event.category,
        action: event.action,
        actorType: event.actorType ?? (event.actor ? 'api' : 'system'),
        actorId: event.actorId ?? event.actor ?? 'system',
        resourceType: event.resourceType ?? '',
        resourceId: event.resourceId ?? '',
        outcome: event.outcome === 'ok' ? 'success' : (event.outcome ?? 'success'),
        detail: event.detail ?? event.details ?? {},
      })
    } catch {
      // Never crash request handling if secondary audit write fails unexpectedly
    }
  }

  const routeContext = {
    storage,
    eventBus,
    instanceId,
    runtimeInfo,
    controlToken,
    operatorToken: operatorToken ?? controlToken ?? null,
    kernelManager,
    extensionManager,
    browserPool,
    pageDriver,
    schedulerEngine,
    scheduler: schedulerEngine,
    windowSyncManager,
    windowSync: windowSyncManager,
    mcpServer,
    mcpBroker,
    mcpPermissions,
    hitlManager,
    serviceController,
    hitlOptions,
    mcpAllowedOrigins: Array.isArray(mcpAllowedOrigins) ? mcpAllowedOrigins : [],
    mcpSseKeepAliveMs,
    downloadsRoot,
    allowedFileRoots: Array.isArray(allowedFileRoots) ? allowedFileRoots : [],
    isDraining: () => draining,
    isEmergencyStopped: () => Boolean(isEmergencyStopped()),
    setEmergencyStopped: (active) => {
      setEmergencyStopped?.(Boolean(active))
    },
    requestShutdown: (opts) => onShutdown?.(opts),
    recordAudit,
  }

  registerHealthRoutes(router, routeContext)
  registerEventsRoutes(router, routeContext)
  registerProfilesRoutes(router, routeContext)
  registerAuditRoutes(router, routeContext)
  registerKernelsRoutes(router, routeContext)
  registerExtensionsRoutes(router, routeContext)
  registerPagesRoutes(router, routeContext)
  registerSchedulerRoutes(router, routeContext)
  registerSyncRoutes(router, routeContext)
  registerMcpRoutes(router, routeContext)

  if (typeof registerExtraRoutes === 'function') {
    registerExtraRoutes(router, routeContext)
  }

  /**
   * Authenticate Bearer token before any authenticated rate-limiting happens.
   * @param {import('node:http').IncomingMessage} req
   * @param {'http' | 'ipc'} channel
   */
  async function authenticate(req, channel) {
    const authHeader = req.headers.authorization
    if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
      return null
    }
    const rawToken = authHeader.slice(7).trim()
    if (!rawToken) return null

    const rawSession = req.headers['x-spectra-session'] ?? req.headers['x-session-id']
    const sessionId =
      typeof rawSession === 'string' && rawSession.trim().length > 0
        ? rawSession.trim().slice(0, 64)
        : channel === 'ipc'
          ? 'ipc'
          : 'default'

    if (controlToken && safeTokenEqual(rawToken, controlToken)) {
      return {
        scope: 'control',
        principalId: 'control',
        sessionId,
        tokenId: 'control',
        capabilities: ['*'],
        rateLimitPerMin: null,
        isControl: true,
      }
    }

    if (ephemeralToken && safeTokenEqual(rawToken, ephemeralToken)) {
      return {
        scope: 'write',
        principalId: 'ephemeral',
        sessionId,
        tokenId: 'ephemeral',
        capabilities: ['read', 'write'],
        rateLimitPerMin: null,
        isControl: false,
      }
    }

    const apiTokensRepo = storage?.repos?.apiTokens ?? storage?.apiTokens
    const verifyFn = apiTokensRepo?.verifyToken ?? apiTokensRepo?.verify
    if (typeof verifyFn === 'function') {
      const tokenRecord = await verifyFn.call(apiTokensRepo, rawToken)
      if (tokenRecord) {
        const scope = String(tokenRecord.scope ?? 'read')
        return {
          scope,
          principalId: String(tokenRecord.id ?? tokenRecord.name ?? 'token'),
          sessionId,
          tokenId: String(tokenRecord.id ?? 'token'),
          capabilities: Array.isArray(tokenRecord.capabilities) ? tokenRecord.capabilities : [],
          rateLimitPerMin: tokenRecord.rateLimitPerMin ?? tokenRecord.rate_limit_per_min ?? null,
          isControl: scope === 'control' || scope === 'admin',
        }
      }
    }

    return null
  }

  /**
   * Check Host header strictly against bound loopback address & port.
   * @param {string | undefined} hostHeader
   * @returns {boolean}
   */
  function isAllowedLoopbackHost(hostHeader) {
    if (typeof hostHeader !== 'string' || !actualHttpPort) return false
    const lowered = hostHeader.trim().toLowerCase()
    return lowered === `127.0.0.1:${actualHttpPort}` || lowered === `[::1]:${actualHttpPort}`
  }

  /**
   * Handle one incoming HTTP or IPC request through the strict 7-stage pipeline.
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {'http' | 'ipc'} channel
   */
  async function handleRequest(req, res, channel) {
    const requestId = randomUUID()
    const ts = new Date().toISOString()
    const baseHeaders = { 'x-request-id': requestId }
    /** @type {string | null} */
    let idempotencyKey = null
    /** @type {Record<string, string>} */
    const rateLimitHeaders = {}

    try {
      const rawUrl = String(req.url ?? '/')
      const method = String(req.method ?? 'GET').toUpperCase()

      // ==================== Stage 1: Pre-Auth Guardrails ====================
      if (rawUrl.length > MAX_URL_LENGTH) {
        throw new SpectraError('URI_TOO_LONG', `URL exceeds maximum length of ${MAX_URL_LENGTH} characters`, {
          status: 414,
          retryable: false,
        })
      }

      let parsedUrl
      try {
        parsedUrl = new URL(rawUrl, 'http://127.0.0.1')
      } catch {
        throw new ValidationError('Invalid request URL')
      }

      if (channel === 'http') {
        const origin = req.headers.origin
        if (typeof origin === 'string' && origin.trim().length > 0) {
          const isMcpPath = parsedUrl.pathname === '/v2/mcp' || parsedUrl.pathname === '/v2/mcp/'
          const originAllowedForMcp = isMcpPath && allowedMcpOriginSet.has(origin.trim().toLowerCase())
          if (!originAllowedForMcp) {
            recordAudit({
              category: 'security',
              action: 'http.origin_blocked',
              outcome: 'denied',
              details: { origin: redactSensitiveText(origin), path: rawUrl.slice(0, 256) },
            })
            if (isMcpPath) {
              sendJson(
                res,
                403,
                {
                  jsonrpc: '2.0',
                  error: {
                    code: -32600,
                    message: 'Forbidden: invalid Origin header',
                  },
                },
                baseHeaders,
              )
              return
            }
            throw new ForbiddenError('Cross-origin requests are forbidden on loopback API')
          }
        }

        if (!isAllowedLoopbackHost(req.headers.host)) {
          recordAudit({
            category: 'security',
            action: 'http.host_blocked',
            outcome: 'denied',
            details: { host: String(req.headers.host ?? ''), path: rawUrl.slice(0, 256) },
          })
          throw new ForbiddenError('Invalid Host header')
        }
      }

      const matched = router.match(method, parsedUrl.pathname)
      const isWriteMethod = method !== 'GET' && method !== 'HEAD'
      if (draining && isWriteMethod && !matched.route?.options?.allowDuringDraining) {
        throw new ServiceUnavailableError('Daemon is draining and cannot accept write requests')
      }

      // ==================== Stage 2: AuthN Before Rate Limiting ====================
      const auth = await authenticate(req, channel)
      if (!auth) {
        const remoteKey =
          channel === 'ipc' ? 'ipc:unauth' : `http:${String(req.socket?.remoteAddress ?? 'loopback')}`
        const unauthRl = limiter.consumeUnauth(remoteKey)
        recordAudit({
          category: 'security',
          action: 'auth.failed',
          outcome: 'denied',
          details: {
            channel,
            method,
            path: parsedUrl.pathname,
            remoteKey,
            rateLimited: !unauthRl.allowed,
          },
        })
        if (!unauthRl.allowed) {
          rateLimitHeaders['x-ratelimit-limit'] = String(unauthRl.limit)
          rateLimitHeaders['x-ratelimit-remaining'] = String(unauthRl.remaining)
          rateLimitHeaders['x-ratelimit-reset'] = String(unauthRl.resetEpochSec)
          rateLimitHeaders['retry-after'] = String(unauthRl.retryAfterSec)
          throw new RateLimitError('Too many failed authentication attempts', {
            retryAfterSec: unauthRl.retryAfterSec,
          })
        }
        throw new UnauthorizedError('Valid Bearer token required')
      }

      // ==================== Stage 3: Scoped Bucketed Rate Limiting ====================
      const bucketKey = `${auth.scope}:${auth.principalId}:${auth.sessionId}`
      const rl = limiter.consumeAuth(bucketKey, {
        limitPerMin: auth.rateLimitPerMin ?? undefined,
      })
      rateLimitHeaders['x-ratelimit-limit'] = String(rl.limit)
      rateLimitHeaders['x-ratelimit-remaining'] = String(rl.remaining)
      rateLimitHeaders['x-ratelimit-reset'] = String(rl.resetEpochSec)

      if (!rl.allowed) {
        rateLimitHeaders['retry-after'] = String(rl.retryAfterSec)
        throw new RateLimitError('Rate limit exceeded', {
          retryAfterSec: rl.retryAfterSec,
        })
      }

      // ==================== Stage 4: Route Lookup & AuthZ Guard ====================
      if (matched.methodNotAllowed) {
        sendJson(
          res,
          405,
          {
            ok: false,
            error: {
              code: 'METHOD_NOT_ALLOWED',
              message: `Method ${method} is not allowed on ${parsedUrl.pathname}`,
              retryable: false,
              requestId,
            },
          },
          {
            ...baseHeaders,
            ...rateLimitHeaders,
            allow: matched.allowedMethods.join(', '),
          },
        )
        return
      }

      if (!matched.route) {
        throw new NotFoundError(`Route not found: ${method} ${parsedUrl.pathname}`)
      }

      const route = matched.route
      const requiredScope = route.options.scope ?? 'read'
      const callerRank = SCOPE_RANK[auth.scope] ?? 0
      const requiredRank = SCOPE_RANK[requiredScope] ?? 1
      if (callerRank < requiredRank) {
        recordAudit({
          category: 'security',
          action: 'authz.scope_denied',
          actor: auth.principalId,
          outcome: 'denied',
          details: {
            requiredScope,
            callerScope: auth.scope,
            method,
            path: parsedUrl.pathname,
          },
        })
        throw new ForbiddenError(`Insufficient scope: requires '${requiredScope}'`)
      }

      if (
        routeContext.isEmergencyStopped() &&
        route.options.isWrite &&
        !route.options.allowDuringEmergencyStop &&
        !auth.isControl
      ) {
        throw new ServiceUnavailableError('Service is in emergency stop mode; write operations are blocked')
      }

      if (route.options.exemptRequestTimeout) {
        req.setTimeout?.(0)
        res.setTimeout?.(0)
        req.socket?.setTimeout?.(0)
      }

      // ==================== Stage 5: Unified Body Parsing & Schema Validation ====================
      let body
      const expectsBody = method === 'POST' || method === 'PATCH' || method === 'PUT'
      if (expectsBody && !route.options.rawBody) {
        const rawBody = await readRequestBody(req, {
          maxBytes: route.options.maxBodyBytes,
          requireBody: Boolean(route.options.bodySchema) && !route.options.allowEmptyBody,
        })
        if (rawBody !== undefined) {
          body = parseWithSchema(route.options.bodySchema, rawBody)
        } else {
          body = route.options.allowEmptyBody ? {} : undefined
        }
      } else if (!route.options.rawResponse && !route.options.rawBody) {
        req.resume?.()
      }

      // ==================== Stage 6: Persistent SQLite Idempotency Check ====================
      const rawIdemHeader = req.headers['idempotency-key']
      if (typeof rawIdemHeader === 'string' && rawIdemHeader.trim().length > 0) {
        idempotencyKey = rawIdemHeader.trim()
        if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
          throw new ValidationError('Invalid Idempotency-Key header format')
        }
      }

      let idemScope = null
      let idemRequestHash = null
      const idemRepo = storage?.repos?.idempotency ?? storage?.idempotency

      if (route.options.idempotent && idempotencyKey && idemRepo) {
        idemScope = `${auth.principalId}:${method}:${route.pattern}`
        idemRequestHash = sha256Hex({ method, path: parsedUrl.pathname, body: body ?? null })

        const existing = await idemRepo.get(idemScope, idempotencyKey)
        if (existing) {
          const storedHash = existing.requestHash ?? existing.request_hash
          if (storedHash !== idemRequestHash) {
            throw new ConflictError('Idempotency-Key was already used with a different request payload', {
              idempotencyKey,
            })
          }
          const storedStatus = Number(existing.statusCode ?? existing.status_code ?? 200)
          const rawStored =
            existing.response !== undefined
              ? existing.response
              : (existing.responseJson ?? existing.response_json)
          const parsedStored = typeof rawStored === 'string' ? JSON.parse(rawStored) : (rawStored ?? {})
          sendJson(res, storedStatus, parsedStored, {
            ...baseHeaders,
            ...rateLimitHeaders,
            'x-idempotent-replayed': 'true',
          })
          return
        }
      }

      // ==================== Stage 7: Execute Handler & Send Unified Envelope ====================
      let responseStatus = 200
      const reqCtx = {
        req,
        res,
        url: parsedUrl,
        method,
        path: parsedUrl.pathname,
        params: matched.params,
        query: parsedUrl.searchParams,
        headers: req.headers,
        body,
        auth,
        requestId,
        channel,
        idempotencyKey,
        setStatus(code) {
          responseStatus = code
        },
      }

      const data = await route.handler(reqCtx)

      if (route.options.rawResponse || res.headersSent) {
        return
      }

      const envelope = {
        ok: true,
        data,
        meta: {
          requestId,
          ts,
          ...(idempotencyKey ? { idempotencyKey } : {}),
        },
      }

      if (route.options.idempotent && idempotencyKey && idemRepo && idemScope && idemRequestHash) {
        await idemRepo.save({
          scope: idemScope,
          key: idempotencyKey,
          requestHash: idemRequestHash,
          statusCode: responseStatus,
          response: envelope,
          responseJson: JSON.stringify(envelope),
          ttlMs: DEFAULT_IDEMPOTENCY_TTL_MS,
        })
      }

      sendJson(res, responseStatus, envelope, {
        ...baseHeaders,
        ...rateLimitHeaders,
      })
    } catch (err) {
      if (res.headersSent) {
        if (!res.destroyed && !res.writableEnded) {
          try {
            res.end()
          } catch {
            res.destroy()
          }
        }
        return
      }
      const { statusCode, envelope } = normalizeHttpError(err, requestId, idempotencyKey)
      sendJson(res, statusCode, envelope, {
        ...baseHeaders,
        ...rateLimitHeaders,
      })
    }
  }

  /**
   * Configure standard Node HTTP server timeouts and error guards.
   * @param {'http' | 'ipc'} channel
   */
  function createConfiguredServer(channel) {
    const srv = createServer((req, res) => {
      req.on('error', () => {
        if (!res.destroyed) res.destroy()
      })
      res.on('error', () => void 0)
      void handleRequest(req, res, channel).catch(() => {
        if (!res.destroyed) res.destroy()
      })
    })
    srv.headersTimeout = headersTimeout
    srv.requestTimeout = requestTimeout
    srv.keepAliveTimeout = keepAliveTimeout
    srv.on('clientError', (_error, socket) => {
      try {
        if (socket.writable) {
          socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
        }
      } catch {
        socket.destroy()
      }
    })
    return srv
  }

  /**
   * Start IPC and/or Loopback HTTP listeners.
   * @param {object} [startOpts]
   * @param {string | null} [startOpts.ipcPath]
   * @param {number} [startOpts.httpPort]
   * @param {boolean} [startOpts.enableHttp]
   * @param {boolean} [startOpts.enableIpc]
   */
  async function start(startOpts = {}) {
    if (httpServer || ipcServer) {
      throw new SpectraError('ALREADY_RUNNING', 'API server is already running', {
        status: 409,
        retryable: false,
      })
    }

    const useHttp = startOpts.enableHttp ?? enableHttp
    const targetPort = startOpts.httpPort ?? httpPort
    const targetIpcPath = startOpts.ipcPath !== undefined ? startOpts.ipcPath : ipcPath
    const useIpc = startOpts.enableIpc ?? (Boolean(targetIpcPath) || enableIpc)

    stopped = false
    draining = false

    try {
      if (useIpc && targetIpcPath) {
        if (process.platform !== 'win32') {
          try {
            unlinkSync(targetIpcPath)
          } catch {
            // ignore ENOENT
          }
        }
        const srv = createConfiguredServer('ipc')
        await new Promise((resolve, reject) => {
          srv.once('error', reject)
          srv.listen(targetIpcPath, () => {
            srv.off('error', reject)
            resolve(undefined)
          })
        })
        ipcServer = srv
        actualIpcPath = targetIpcPath
      }

      if (useHttp) {
        const srv = createConfiguredServer('http')
        await new Promise((resolve, reject) => {
          srv.once('error', reject)
          srv.listen(targetPort, httpHost, () => {
            srv.off('error', reject)
            resolve(undefined)
          })
        })
        const addr = srv.address()
        if (!addr || typeof addr === 'string') {
          await closeHttpServerGracefully(srv, 500)
          throw new Error('Loopback HTTP server address unavailable')
        }
        httpServer = srv
        actualHttpPort = addr.port
      }
    } catch (err) {
      await stop()
      throw err
    }

    return {
      ipcPath: actualIpcPath,
      httpPort: actualHttpPort,
      httpEndpoint: actualHttpPort ? `http://${httpHost}:${actualHttpPort}` : null,
    }
  }

  /**
   * Idempotently drain and stop SSE + HTTP + IPC servers without hanging.
   */
  async function stop() {
    if (stopPromise) return stopPromise
    draining = true
    stopPromise = (async () => {
      if (stopped) return
      stopped = true
      try {
        routeContext.mcpServer?.httpHandler?.closeAllStreams?.()
        routeContext.mcpServer?.subscriptions?.closeAll?.()
      } catch {
        // ignore
      }
      eventBus.closeAll()
      if (ownsLimiter) {
        limiter.close()
      }

      const hSrv = httpServer
      const iSrv = ipcServer
      const boundIpc = actualIpcPath
      httpServer = null
      ipcServer = null
      actualHttpPort = null
      actualIpcPath = null

      await Promise.all([
        closeHttpServerGracefully(hSrv, shutdownDrainTimeoutMs),
        closeHttpServerGracefully(iSrv, shutdownDrainTimeoutMs),
      ])

      if (boundIpc && process.platform !== 'win32') {
        try {
          unlinkSync(boundIpc)
        } catch {
          // ignore ENOENT
        }
      }
    })()
    return stopPromise
  }

  return {
    router,
    eventBus,
    rateLimiter: limiter,
    registerRoutes(registerFn) {
      if (typeof registerFn === 'function') {
        registerFn(router, routeContext)
      }
    },
    setDraining(value) {
      draining = Boolean(value)
    },
    isDraining() {
      return draining
    },
    start,
    stop,
    get httpPort() {
      return actualHttpPort
    },
    get httpEndpoint() {
      return actualHttpPort ? `http://${httpHost}:${actualHttpPort}` : null
    },
    get ipcPath() {
      return actualIpcPath
    },
  }
}
