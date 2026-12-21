/**
 * Spectra v2 Network Capture Ring Buffer & HAR 1.2 Recorder.
 * - Zero dependency, zero Runtime enable.
 * - Lazily activates Network.enable per session.
 * - Maintains a bounded ring buffer (default 500 entries) + HAR 1.2 recorder.
 * - R2-05 Default redaction: masks Authorization / Cookie / Set-Cookie / JWT / API keys unless
 *   includeSecrets=true is explicitly passed by an authorized upper-layer gate.
 */

import { ValidationError } from '../errors.mjs'
import { redactSensitiveText } from '../redaction.mjs'

const DEFAULT_MAX_ENTRIES = 500

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-session-token',
])

/**
 * Redact sensitive HTTP header values unless includeSecrets is explicitly true.
 * @param {Record<string, unknown> | undefined | null} headers
 * @param {boolean} includeSecrets
 * @returns {Record<string, string>}
 */
function formatHeaders(headers, includeSecrets) {
  /** @type {Record<string, string>} */
  const out = {}
  if (!headers || typeof headers !== 'object') return out
  for (const [key, rawVal] of Object.entries(headers)) {
    const valStr = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal ?? '')
    if (includeSecrets) {
      out[key] = valStr
      continue
    }
    const lower = key.toLowerCase()
    if (SENSITIVE_HEADER_NAMES.has(lower)) {
      if (lower === 'authorization' || lower === 'proxy-authorization') {
        const schemeMatch = valStr.match(/^(Basic|Bearer|Digest|Token|ApiKey)\s+/i)
        out[key] = schemeMatch ? `${schemeMatch[1]} [REDACTED]` : '[REDACTED]'
      } else {
        out[key] = '[REDACTED]'
      }
    } else {
      out[key] = redactSensitiveText(valStr)
    }
  }
  return out
}

/**
 * Parse Cookie / Set-Cookie header string into HAR cookie entries.
 * @param {Record<string, string>} headers
 * @param {'request' | 'response'} kind
 * @param {boolean} includeSecrets
 */
function extractHarCookies(headers, kind, includeSecrets) {
  /** @type {Array<{ name: string, value: string }>} */
  const cookies = []
  const targetHeader = kind === 'request' ? 'cookie' : 'set-cookie'
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== targetHeader) continue
    if (!includeSecrets) {
      cookies.push({ name: targetHeader, value: '[REDACTED]' })
      continue
    }
    const parts = kind === 'request' ? String(v).split(';') : String(v).split(/\r?\n/)
    for (const part of parts) {
      const trimmed = part.trim()
      if (!trimmed) continue
      const eq = trimmed.indexOf('=')
      if (eq > 0) {
        cookies.push({
          name: trimmed.slice(0, eq).trim(),
          value: trimmed.slice(eq + 1).trim(),
        })
      }
    }
  }
  return cookies
}

/**
 * Parse query string parameters from a URL for HAR 1.2 request objects.
 * @param {string} urlStr
 * @param {boolean} includeSecrets
 */
function extractQueryParams(urlStr, includeSecrets) {
  /** @type {Array<{ name: string, value: string }>} */
  const params = []
  try {
    const parsed = new URL(includeSecrets ? urlStr : redactSensitiveText(urlStr))
    for (const [name, value] of parsed.searchParams.entries()) {
      params.push({
        name,
        value: includeSecrets ? value : redactSensitiveText(value),
      })
    }
  } catch {
    // non-URL or data URL
  }
  return params
}

/**
 * Convert header dictionary to HAR 1.2 [{ name, value }] array.
 * @param {Record<string, string>} headers
 */
function headersToHarList(headers) {
  return Object.entries(headers).map(([name, value]) => ({ name, value }))
}

/**
 * Build a sanitized (or raw if includeSecrets=true) view of a captured network entry.
 * @param {any} raw
 * @param {{ includeBody?: boolean, includeSecrets?: boolean }} opts
 */
function serializeEntry(raw, { includeBody = false, includeSecrets = false } = {}) {
  const url = includeSecrets ? raw.url : redactSensitiveText(raw.url)
  const requestHeaders = formatHeaders(raw.requestHeaders, includeSecrets)
  const responseHeaders = formatHeaders(raw.responseHeaders, includeSecrets)
  const postData =
    raw.postData !== undefined
      ? includeSecrets
        ? raw.postData
        : redactSensitiveText(raw.postData)
      : undefined

  /** @type {Record<string, unknown>} */
  const out = {
    requestId: raw.requestId,
    sessionId: raw.sessionId,
    frameId: raw.frameId,
    method: raw.method,
    url,
    resourceType: raw.resourceType,
    status: raw.status,
    statusText: raw.statusText,
    mimeType: raw.mimeType,
    protocol: raw.protocol,
    failed: raw.failed,
    errorText: raw.errorText,
    canceled: raw.canceled,
    encodedDataLength: raw.encodedDataLength,
    startedAt: raw.startedAt,
    completedAt: raw.completedAt,
    durationMs: raw.completedAt !== null ? Math.max(0, raw.completedAt - raw.startedAt) : null,
    requestHeaders,
    responseHeaders,
    ...(postData !== undefined ? { postData } : {}),
  }

  if (includeBody && raw.responseBody !== undefined) {
    out.body = raw.base64Encoded || includeSecrets ? raw.responseBody : redactSensitiveText(raw.responseBody)
    out.base64Encoded = Boolean(raw.base64Encoded)
  }

  return out
}

/**
 * Create a per-profile NetworkCapture instance attached to a CdpConnection.
 *
 * @param {any} cdp
 * @param {{ maxEntries?: number }} [options]
 */
export function createNetworkCapture(cdp, { maxEntries = DEFAULT_MAX_ENTRIES } = {}) {
  if (!cdp || typeof cdp.on !== 'function' || typeof cdp.send !== 'function') {
    throw new TypeError('createNetworkCapture requires a valid CdpConnection')
  }

  const capacity =
    typeof maxEntries === 'number' && Number.isFinite(maxEntries) && maxEntries > 0
      ? Math.floor(maxEntries)
      : DEFAULT_MAX_ENTRIES

  /** @type {Set<string>} */
  const enabledSessions = new Set()
  /** @type {Map<string, any>} */
  const entries = new Map()
  /** @type {Map<string, { offline: boolean, latencyMs: number, downloadBps: number, uploadBps: number }>} */
  const networkConditions = new Map()

  let harRecording = false
  let harStartedAt = null
  /** @type {any[]} */
  let harEntries = []
  let disposed = false

  /**
   * Append or update an entry in the ring buffer, evicting oldest entries beyond capacity.
   * @param {string} requestId
   * @param {any} entry
   */
  function upsertEntry(requestId, entry) {
    if (!entries.has(requestId)) {
      entries.set(requestId, entry)
      while (entries.size > capacity) {
        const oldestKey = entries.keys().next().value
        if (oldestKey === undefined) break
        entries.delete(oldestKey)
      }
      if (harRecording) {
        harEntries.push(entry)
      }
    } else {
      entries.set(requestId, entry)
    }
  }

  const offRequest = cdp.on('Network.requestWillBeSent', (params, sessionId) => {
    if (disposed || !params?.requestId) return
    const requestId = String(params.requestId)
    const now = Date.now()
    const entry = {
      requestId,
      sessionId: sessionId ?? null,
      frameId: params.frameId ?? null,
      method: String(params.request?.method ?? 'GET').toUpperCase(),
      url: String(params.request?.url ?? ''),
      resourceType: String(params.type ?? 'Other'),
      requestHeaders: { ...(params.request?.headers ?? {}) },
      postData: typeof params.request?.postData === 'string' ? params.request.postData : undefined,
      responseHeaders: {},
      status: null,
      statusText: '',
      mimeType: '',
      protocol: 'HTTP/1.1',
      encodedDataLength: 0,
      failed: false,
      errorText: null,
      canceled: false,
      startedAt: now,
      startedWallTime: typeof params.wallTime === 'number' ? params.wallTime * 1000 : now,
      responseAt: null,
      completedAt: null,
      responseBody: undefined,
      base64Encoded: false,
    }
    upsertEntry(requestId, entry)
  })

  const offRequestExtra = cdp.on('Network.requestWillBeSentExtraInfo', (params) => {
    if (disposed || !params?.requestId) return
    const entry = entries.get(String(params.requestId))
    if (!entry) return
    if (params.headers && typeof params.headers === 'object') {
      entry.requestHeaders = { ...entry.requestHeaders, ...params.headers }
    }
  })

  const offResponse = cdp.on('Network.responseReceived', (params, sessionId) => {
    if (disposed || !params?.requestId) return
    const requestId = String(params.requestId)
    let entry = entries.get(requestId)
    if (!entry) {
      entry = {
        requestId,
        sessionId: sessionId ?? null,
        frameId: params.frameId ?? null,
        method: 'GET',
        url: String(params.response?.url ?? ''),
        resourceType: String(params.type ?? 'Other'),
        requestHeaders: {},
        postData: undefined,
        responseHeaders: {},
        status: null,
        statusText: '',
        mimeType: '',
        protocol: 'HTTP/1.1',
        encodedDataLength: 0,
        failed: false,
        errorText: null,
        canceled: false,
        startedAt: Date.now(),
        startedWallTime: Date.now(),
        responseAt: null,
        completedAt: null,
        responseBody: undefined,
        base64Encoded: false,
      }
      upsertEntry(requestId, entry)
    }
    const resp = params.response ?? {}
    entry.status = typeof resp.status === 'number' ? resp.status : entry.status
    entry.statusText = typeof resp.statusText === 'string' ? resp.statusText : entry.statusText
    entry.mimeType = typeof resp.mimeType === 'string' ? resp.mimeType : entry.mimeType
    entry.protocol = typeof resp.protocol === 'string' && resp.protocol ? resp.protocol : entry.protocol
    if (resp.headers && typeof resp.headers === 'object') {
      entry.responseHeaders = { ...entry.responseHeaders, ...resp.headers }
    }
    entry.responseAt = Date.now()
  })

  const offResponseExtra = cdp.on('Network.responseReceivedExtraInfo', (params) => {
    if (disposed || !params?.requestId) return
    const entry = entries.get(String(params.requestId))
    if (!entry) return
    if (params.headers && typeof params.headers === 'object') {
      entry.responseHeaders = { ...entry.responseHeaders, ...params.headers }
    }
  })

  const offFinished = cdp.on('Network.loadingFinished', (params) => {
    if (disposed || !params?.requestId) return
    const entry = entries.get(String(params.requestId))
    if (!entry) return
    entry.encodedDataLength = Number(params.encodedDataLength ?? entry.encodedDataLength ?? 0)
    entry.completedAt = Date.now()
  })

  const offFailed = cdp.on('Network.loadingFailed', (params) => {
    if (disposed || !params?.requestId) return
    const entry = entries.get(String(params.requestId))
    if (!entry) return
    entry.failed = true
    entry.errorText = String(params.errorText ?? 'Failed')
    entry.canceled = Boolean(params.canceled)
    entry.completedAt = Date.now()
  })

  const offDetached = cdp.on('Target.detachedFromTarget', (params) => {
    if (typeof params?.sessionId === 'string') {
      enabledSessions.delete(params.sessionId)
      networkConditions.delete(params.sessionId)
    }
  })

  /**
   * Lazily enable Network domain for a session.
   * @param {string} [sessionId]
   */
  async function ensureEnabled(sessionId) {
    if (!sessionId) return
    if (enabledSessions.has(sessionId)) return
    await cdp.send('Network.enable', {}, { sessionId })
    enabledSessions.add(sessionId)
  }

  /**
   * Lazily fetch and cache a response body via Network.getResponseBody.
   * @param {any} entry
   */
  async function fetchBodyIfNeeded(entry) {
    if (!entry || entry.responseBody !== undefined) return
    try {
      const res = await cdp.send(
        'Network.getResponseBody',
        { requestId: entry.requestId },
        entry.sessionId ? { sessionId: entry.sessionId } : {},
      )
      if (typeof res?.body === 'string') {
        entry.responseBody = res.body
        entry.base64Encoded = Boolean(res.base64Encoded)
      }
    } catch {
      // Response body may have been evicted by Chromium or unavailable for failed/redirect requests
    }
  }

  /**
   * List captured network entries with optional filters (redacted by default).
   * @param {{
   *   sessionId?: string,
   *   urlContains?: string,
   *   urlRegex?: string,
   *   method?: string,
   *   status?: number,
   *   statusMin?: number,
   *   statusMax?: number,
   *   resourceType?: string,
   *   failedOnly?: boolean,
   *   limit?: number,
   *   offset?: number,
   *   includeSecrets?: boolean,
   * }} [filter]
   */
  function list(filter = {}) {
    const includeSecrets = Boolean(filter.includeSecrets)
    let regex = null
    if (filter.urlRegex) {
      try {
        regex = new RegExp(filter.urlRegex)
      } catch {
        throw new ValidationError(`Invalid urlRegex: ${filter.urlRegex}`)
      }
    }

    const methodFilter = filter.method ? String(filter.method).toUpperCase() : null
    const typeFilter = filter.resourceType ? String(filter.resourceType).toLowerCase() : null
    const urlNeedle = filter.urlContains ? String(filter.urlContains).toLowerCase() : null

    const matched = []
    for (const raw of entries.values()) {
      if (filter.sessionId && raw.sessionId !== filter.sessionId) continue
      if (methodFilter && raw.method !== methodFilter) continue
      if (typeFilter && raw.resourceType.toLowerCase() !== typeFilter) continue
      if (filter.failedOnly && !raw.failed) continue
      if (typeof filter.status === 'number' && raw.status !== filter.status) continue
      if (typeof filter.statusMin === 'number' && (raw.status === null || raw.status < filter.statusMin)) {
        continue
      }
      if (typeof filter.statusMax === 'number' && (raw.status === null || raw.status > filter.statusMax)) {
        continue
      }
      if (urlNeedle && !raw.url.toLowerCase().includes(urlNeedle)) continue
      if (regex && !regex.test(raw.url)) continue
      matched.push(raw)
    }

    const offset = Math.max(0, Math.floor(Number(filter.offset) || 0))
    const limit =
      typeof filter.limit === 'number' && Number.isFinite(filter.limit) && filter.limit > 0
        ? Math.floor(filter.limit)
        : matched.length

    const sliced = matched
      .slice(offset, offset + limit)
      .map((item) => serializeEntry(item, { includeBody: false, includeSecrets }))

    return {
      total: matched.length,
      bufferSize: entries.size,
      maxEntries: capacity,
      redacted: !includeSecrets,
      entries: sliced,
    }
  }

  /**
   * Fetch a single captured network entry by requestId (redacted by default).
   * @param {string} requestId
   * @param {{ includeBody?: boolean, includeSecrets?: boolean }} [options]
   */
  async function get(requestId, { includeBody = false, includeSecrets = false } = {}) {
    if (!requestId || typeof requestId !== 'string') {
      throw new ValidationError('requestId must be a non-empty string')
    }
    const raw = entries.get(requestId)
    if (!raw) return null
    if (includeBody) {
      await fetchBodyIfNeeded(raw)
    }
    return serializeEntry(raw, { includeBody: Boolean(includeBody), includeSecrets: Boolean(includeSecrets) })
  }

  /**
   * Start HAR 1.2 recording session.
   * @param {{ sessionId?: string }} [options]
   */
  async function harStart({ sessionId } = {}) {
    if (sessionId) {
      await ensureEnabled(sessionId)
    }
    harRecording = true
    harStartedAt = new Date().toISOString()
    harEntries = []
    return {
      recording: true,
      startedAt: harStartedAt,
    }
  }

  /**
   * Stop HAR 1.2 recording and generate standard HAR 1.2 JSON (redacted by default).
   * @param {{ includeBodies?: boolean, includeSecrets?: boolean }} [options]
   */
  async function harStop({ includeBodies = false, includeSecrets = false } = {}) {
    const captured = harRecording ? [...harEntries] : [...entries.values()]
    const startedAt = harStartedAt ?? new Date().toISOString()
    harRecording = false
    harStartedAt = null
    harEntries = []

    if (includeBodies) {
      for (const item of captured) {
        await fetchBodyIfNeeded(item)
      }
    }

    const formattedEntries = captured.map((raw) => {
      const reqHeaders = formatHeaders(raw.requestHeaders, includeSecrets)
      const resHeaders = formatHeaders(raw.responseHeaders, includeSecrets)
      const safeUrl = includeSecrets ? raw.url : redactSensitiveText(raw.url)
      const totalTime = raw.completedAt !== null ? Math.max(0, raw.completedAt - raw.startedAt) : 0
      const waitTime = raw.responseAt !== null ? Math.max(0, raw.responseAt - raw.startedAt) : totalTime
      const receiveTime = Math.max(0, totalTime - waitTime)
      const safePostData =
        raw.postData !== undefined
          ? includeSecrets
            ? raw.postData
            : redactSensitiveText(raw.postData)
          : undefined

      const contentObj = {
        size: raw.encodedDataLength ?? 0,
        mimeType: raw.mimeType || 'application/octet-stream',
        ...(includeBodies && raw.responseBody !== undefined
          ? {
              text:
                raw.base64Encoded || includeSecrets
                  ? raw.responseBody
                  : redactSensitiveText(raw.responseBody),
              ...(raw.base64Encoded ? { encoding: 'base64' } : {}),
            }
          : {}),
      }

      return {
        startedDateTime: new Date(raw.startedWallTime || raw.startedAt).toISOString(),
        time: totalTime,
        request: {
          method: raw.method,
          url: safeUrl,
          httpVersion: raw.protocol || 'HTTP/1.1',
          cookies: extractHarCookies(reqHeaders, 'request', includeSecrets),
          headers: headersToHarList(reqHeaders),
          queryString: extractQueryParams(raw.url, includeSecrets),
          headersSize: -1,
          bodySize: safePostData !== undefined ? Buffer.byteLength(safePostData, 'utf8') : 0,
          ...(safePostData !== undefined
            ? {
                postData: {
                  mimeType: reqHeaders['content-type'] ?? reqHeaders['Content-Type'] ?? 'text/plain',
                  text: safePostData,
                },
              }
            : {}),
        },
        response: {
          status: raw.status ?? 0,
          statusText: raw.statusText ?? '',
          httpVersion: raw.protocol || 'HTTP/1.1',
          cookies: extractHarCookies(resHeaders, 'response', includeSecrets),
          headers: headersToHarList(resHeaders),
          content: contentObj,
          redirectURL: resHeaders.location ?? resHeaders.Location ?? '',
          headersSize: -1,
          bodySize: raw.encodedDataLength ?? 0,
        },
        cache: {},
        timings: {
          send: 0,
          wait: waitTime,
          receive: receiveTime,
        },
      }
    })

    return {
      recording: false,
      redacted: !includeSecrets,
      entryCount: formattedEntries.length,
      har: {
        log: {
          version: '1.2',
          creator: {
            name: 'Spectra',
            version: '2.0.0',
          },
          pages: [
            {
              startedDateTime: startedAt,
              id: 'page_1',
              title: 'Spectra Capture',
              pageTimings: { onContentLoad: -1, onLoad: -1 },
            },
          ],
          entries: formattedEntries,
        },
      },
    }
  }

  /**
   * Emulate offline mode or network bandwidth / latency throttling via Network.emulateNetworkConditions.
   * @param {{
   *   sessionId?: string,
   *   offline?: boolean,
   *   latencyMs?: number,
   *   downloadBps?: number,
   *   uploadBps?: number,
   * }} [options]
   */
  async function setOffline({
    sessionId,
    offline = false,
    latencyMs = 0,
    downloadBps = -1,
    uploadBps = -1,
  } = {}) {
    if (sessionId) {
      await ensureEnabled(sessionId)
    }
    const state = {
      offline: Boolean(offline),
      latencyMs: Math.max(0, Number(latencyMs) || 0),
      downloadBps: Number.isFinite(Number(downloadBps)) ? Number(downloadBps) : -1,
      uploadBps: Number.isFinite(Number(uploadBps)) ? Number(uploadBps) : -1,
    }
    await cdp.send(
      'Network.emulateNetworkConditions',
      {
        offline: state.offline,
        latency: state.latencyMs,
        downloadThroughput: state.downloadBps,
        uploadThroughput: state.uploadBps,
      },
      sessionId ? { sessionId } : {},
    )
    networkConditions.set(sessionId ?? 'default', state)
    return {
      ok: true,
      sessionId: sessionId ?? null,
      ...state,
    }
  }

  /**
   * Clear ring buffer and active HAR entries.
   */
  function clear() {
    const removed = entries.size
    entries.clear()
    harEntries = []
    return { cleared: true, removed }
  }

  /**
   * Dispose all CDP event listeners and release captured entries.
   */
  function dispose() {
    if (disposed) return
    disposed = true
    offRequest()
    offRequestExtra()
    offResponse()
    offResponseExtra()
    offFinished()
    offFailed()
    offDetached()
    entries.clear()
    harEntries = []
    enabledSessions.clear()
    networkConditions.clear()
  }

  return {
    ensureEnabled,
    list,
    get,
    harStart,
    harStop,
    setOffline,
    clear,
    dispose,
    get isHarRecording() {
      return harRecording
    },
    get size() {
      return entries.size
    },
  }
}
