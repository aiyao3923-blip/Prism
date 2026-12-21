/**
 * Spectra v2 零第三方依赖多源出口 IP / GeoIP / 延迟预检引擎与网络身份派生器。
 * - 支持通过代理桥直连探测、并发 2 源交叉验证（国家码不一致或时区偏移差 >1h 标 geoConfidence: 'conflict'）。
 * - 支持检测 exitChanged 与带 TTL 的有界 LRU 缓存。
 * - 统一导出 effectiveNetworkIdentity / hasCompleteProxyIdentity / proxyLaunchError / geoConflictLaunchQuestion。
 */
import { createHash } from 'node:crypto'
import { request as httpRequest } from 'node:http'
import { isIP, connect as netConnect } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import { BufferedSocketReader } from './buffered-reader.mjs'
import { localeForCountry, timezoneOffsetMinutes, validTimeZone } from './locale.mjs'
import { openProxyBridge, upstreamProxyUrl } from './proxy-bridge.mjs'

const MAX_CACHE_ENTRIES = 128
const MAX_PROBE_BODY_BYTES = 2 * 1024 * 1024
const DEFAULT_ACCURACY_METERS = 25_000

/**
 * 默认多源 GeoIP 探测源（全部支持 JSON 响应）。
 */
export const DEFAULT_GEOIP_SOURCES = Object.freeze([
  Object.freeze({
    id: 'ipwho.is',
    url: 'https://ipwho.is/',
    parse(data) {
      if (!data || data.success === false || !data.ip) {
        throw new Error(data?.message || 'ipwho.is returned unsuccessful response')
      }
      return {
        source: 'ipwho.is',
        ip: String(data.ip).trim(),
        countryCode: String(data.country_code ?? '')
          .trim()
          .toUpperCase(),
        country: String(data.country ?? '').trim(),
        region: String(data.region ?? '').trim(),
        city: String(data.city ?? '').trim(),
        timezone: validTimeZone(data.timezone?.id ?? data.timezone),
        latitude: Number.isFinite(Number(data.latitude)) ? Number(data.latitude) : undefined,
        longitude: Number.isFinite(Number(data.longitude)) ? Number(data.longitude) : undefined,
        isp: String(data.connection?.isp ?? data.isp ?? '').trim(),
        org: String(data.connection?.org ?? data.org ?? '').trim(),
      }
    },
  }),
  Object.freeze({
    id: 'ipapi.co',
    url: 'https://ipapi.co/json/',
    parse(data) {
      if (!data || data.error || !data.ip) {
        throw new Error(data?.reason || 'ipapi.co returned error response')
      }
      return {
        source: 'ipapi.co',
        ip: String(data.ip).trim(),
        countryCode: String(data.country_code ?? data.country ?? '')
          .trim()
          .toUpperCase(),
        country: String(data.country_name ?? data.country ?? '').trim(),
        region: String(data.region ?? '').trim(),
        city: String(data.city ?? '').trim(),
        timezone: validTimeZone(data.timezone),
        latitude: Number.isFinite(Number(data.latitude)) ? Number(data.latitude) : undefined,
        longitude: Number.isFinite(Number(data.longitude)) ? Number(data.longitude) : undefined,
        isp: String(data.org ?? '').trim(),
        org: String(data.org ?? '').trim(),
      }
    },
  }),
])

/**
 * 通用 GeoIP JSON 归一化器（适配自定义 sources）。
 * @param {Record<string, unknown>} data
 * @param {string} sourceId
 */
function genericParseGeoPayload(data, sourceId) {
  if (!data || typeof data !== 'object') {
    throw new Error(`Invalid GeoIP response from ${sourceId}`)
  }
  const ip = String(data.ip ?? data.query ?? '').trim()
  if (!ip) {
    throw new Error(`GeoIP response from ${sourceId} missing ip`)
  }
  const rawCountry = String(data.countryCode ?? data.country_code ?? data.country ?? '')
    .trim()
    .toUpperCase()
  const countryCode = /^[A-Z]{2}$/.test(rawCountry) ? rawCountry : ''
  const tzRaw =
    typeof data.timezone === 'object' && data.timezone !== null
      ? /** @type {{ id?: string }} */ (data.timezone).id
      : data.timezone
  const lat = Number(data.latitude ?? data.lat)
  const lon = Number(data.longitude ?? data.lon)
  const rawAcc = data.accuracyMeters ?? data.accuracy
  const acc = rawAcc !== undefined && rawAcc !== null && rawAcc !== '' ? Number(rawAcc) : Number.NaN
  return {
    source: sourceId,
    ip,
    countryCode,
    country: String(data.country_name ?? data.country ?? '').trim(),
    region: String(data.regionName ?? data.region ?? '').trim(),
    city: String(data.city ?? '').trim(),
    timezone: validTimeZone(typeof tzRaw === 'string' ? tzRaw : undefined),
    latitude: Number.isFinite(lat) ? lat : undefined,
    longitude: Number.isFinite(lon) ? lon : undefined,
    accuracyMeters: Number.isFinite(acc) && acc > 0 ? acc : undefined,
    isp: String(data.isp ?? data.org ?? '').trim(),
    org: String(data.org ?? data.isp ?? '').trim(),
  }
}

/** @type {Map<string, { expiresAt: number, value: Record<string, unknown> }>} */
const probeCache = new Map()

export function clearProxyProbeCache() {
  probeCache.clear()
}

function getCacheKey(resolvedProxyUrl, sources) {
  const sourceSig = sources.map((s) => s.url).join('|')
  return createHash('sha256')
    .update(`${resolvedProxyUrl || 'direct'}::${sourceSig}`)
    .digest('hex')
}

function cacheGet(key) {
  const entry = probeCache.get(key)
  if (!entry) return undefined
  if (Date.now() > entry.expiresAt) {
    probeCache.delete(key)
    return undefined
  }
  // LRU 刷新至末尾
  probeCache.delete(key)
  probeCache.set(key, entry)
  return entry.value
}

function cacheSet(key, value, ttlMs) {
  if (ttlMs <= 0) return
  if (probeCache.has(key)) probeCache.delete(key)
  probeCache.set(key, { expiresAt: Date.now() + ttlMs, value })
  while (probeCache.size > MAX_CACHE_ENTRIES) {
    const oldestKey = probeCache.keys().next().value
    if (oldestKey === undefined) break
    probeCache.delete(oldestKey)
  }
}

function createCodedError(message, code) {
  return Object.assign(new Error(message), { code })
}

function classifyFailureKind(errors) {
  const combined = errors.map((e) => `${e?.code ?? ''} ${e?.message ?? String(e)}`).join(' | ')
  if (/PROXY_AUTH_FAILED|407|auth|认证|用户名和密码/i.test(combined)) return 'authentication'
  if (/TIMEOUT|AbortError|TimeoutError|timed out|超时/i.test(combined)) return 'timeout'
  return 'network'
}

/**
 * 通过本地 HTTP 代理桥发起 GET JSON 请求（原生零依赖支持 HTTP 与 HTTPS 目标）。
 * HTTPS 目标完全在已建立的 CONNECT -> TLS 隧道上直接收发 HTTP/1.1 报文，
 * 严禁触发任何本机 DNS 解析或直连。
 * @param {string} targetUrl
 * @param {string} bridgeUrl
 * @param {number} timeoutMs
 * @param {{ tlsRejectUnauthorized?: boolean, tlsCa?: string | Buffer | Array<string | Buffer> }} [tlsOpts]
 */
async function fetchJsonViaBridge(targetUrl, bridgeUrl, timeoutMs, tlsOpts = {}) {
  const target = new URL(targetUrl)
  const bridge = new URL(bridgeUrl)
  const bridgeHost = bridge.hostname.replace(/^\[|\]$/g, '')
  const bridgePort = Number(bridge.port)

  if (target.protocol === 'http:') {
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          host: bridgeHost,
          port: bridgePort,
          method: 'GET',
          path: target.href,
          headers: {
            Host: target.host,
            Accept: 'application/json',
            'Accept-Encoding': 'identity',
            'User-Agent': 'Spectra/2.0',
          },
          agent: false,
          timeout: timeoutMs,
        },
        (res) => {
          const chunks = []
          res.on('data', (chunk) => chunks.push(chunk))
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8')
            if ((res.statusCode ?? 0) === 407) {
              reject(createCodedError(`HTTP 407 from ${targetUrl}`, 'PROXY_AUTH_FAILED'))
              return
            }
            if ((res.statusCode ?? 0) < 200 || (res.statusCode ?? 0) >= 300) {
              reject(new Error(`HTTP ${res.statusCode} from ${targetUrl}`))
              return
            }
            try {
              resolve(JSON.parse(raw))
            } catch (err) {
              reject(new Error(`Invalid JSON from ${targetUrl}: ${err.message}`))
            }
          })
          res.on('error', reject)
        },
      )
      req.on('timeout', () => {
        req.destroy(
          createCodedError(
            `Probe request to ${targetUrl} timed out after ${timeoutMs}ms`,
            'PROXY_PROBE_TIMEOUT',
          ),
        )
      })
      req.on('error', reject)
      req.end()
    })
  }

  // HTTPS 目标：先通过本地代理桥发 CONNECT，再在同一 socket 上升级 TLS 并直接收发 HTTP/1.1（0 本地 DNS、0 直连）
  const targetHost = target.hostname.replace(/^\[|\]$/g, '')
  const targetPort = target.port ? Number(target.port) : 443
  const authority = isIP(targetHost) === 6 ? `[${targetHost}]:${targetPort}` : `${targetHost}:${targetPort}`
  const deadline = Date.now() + timeoutMs
  const remainingMs = () => {
    const left = deadline - Date.now()
    if (left <= 0) {
      throw createCodedError(
        `Probe request to ${targetUrl} timed out after ${timeoutMs}ms`,
        'PROXY_PROBE_TIMEOUT',
      )
    }
    return left
  }

  const rawSocket = await new Promise((resolve, reject) => {
    const sock = netConnect({ host: bridgeHost, port: bridgePort })
    const timer = setTimeout(() => {
      const err = createCodedError(`Bridge connect timed out after ${timeoutMs}ms`, 'PROXY_PROBE_TIMEOUT')
      sock.destroy(err)
      reject(err)
    }, remainingMs())
    if (typeof timer.unref === 'function') timer.unref()
    sock.once('connect', () => {
      clearTimeout(timer)
      resolve(sock)
    })
    sock.once('error', (err) => {
      clearTimeout(timer)
      reject(err)
    })
  })

  const reader = new BufferedSocketReader(rawSocket)
  /** @type {import('node:tls').TLSSocket | undefined} */
  let tlsSocket
  /** @type {BufferedSocketReader | undefined} */
  let tlsReader
  try {
    rawSocket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`)
    const headerBuf = await reader.readUntil(Buffer.from('\r\n\r\n'), 16384, remainingMs())
    const statusLine = headerBuf.toString('latin1').split('\r\n', 1)[0] ?? ''
    const status = Number(statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/i)?.[1] ?? 0)
    if (status === 407) {
      throw createCodedError(`Bridge CONNECT failed: ${statusLine}`, 'PROXY_AUTH_FAILED')
    }
    if (status !== 200) {
      throw new Error(`Bridge CONNECT failed: ${statusLine}`)
    }
    const residue = reader.detach()
    if (residue.length > 0) rawSocket.unshift(residue)

    tlsSocket = await new Promise((resolve, reject) => {
      const sock = tlsConnect({
        socket: rawSocket,
        servername: isIP(targetHost) ? undefined : targetHost,
        rejectUnauthorized: tlsOpts.tlsRejectUnauthorized ?? true,
        ...(tlsOpts.tlsCa ? { ca: tlsOpts.tlsCa } : {}),
      })
      const timer = setTimeout(() => {
        const err = createCodedError(
          `TLS handshake to ${targetHost} timed out after ${timeoutMs}ms`,
          'PROXY_PROBE_TIMEOUT',
        )
        sock.destroy(err)
        reject(err)
      }, remainingMs())
      if (typeof timer.unref === 'function') timer.unref()
      sock.once('secureConnect', () => {
        clearTimeout(timer)
        resolve(sock)
      })
      sock.once('error', (err) => {
        clearTimeout(timer)
        reject(err)
      })
    })

    // 直接在已连通的 tlsSocket 上收发 HTTP/1.1 GET 请求与解析响应（避免 https.request(agent:false) 忽略 createConnection 触发直连/本地 DNS）
    tlsReader = new BufferedSocketReader(tlsSocket)
    const reqPath = `${target.pathname || '/'}${target.search || ''}`
    const httpRequestText =
      `GET ${reqPath} HTTP/1.1\r\n` +
      `Host: ${target.host}\r\n` +
      'Accept: application/json\r\n' +
      'Accept-Encoding: identity\r\n' +
      'User-Agent: Spectra/2.0\r\n' +
      'Connection: close\r\n\r\n'
    tlsSocket.write(httpRequestText)

    const respHeaderBuf = await tlsReader.readUntil(Buffer.from('\r\n\r\n'), 65536, remainingMs())
    const headerLines = respHeaderBuf.toString('latin1').slice(0, -4).split('\r\n')
    const respStatusLine = headerLines[0] ?? ''
    const respStatus = Number(respStatusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/i)?.[1] ?? 0)
    if (respStatus === 407) {
      throw createCodedError(`HTTP 407 from ${targetUrl}`, 'PROXY_AUTH_FAILED')
    }
    if (respStatus < 200 || respStatus >= 300) {
      throw new Error(`HTTP ${respStatus || 'unknown'} from ${targetUrl}`)
    }

    /** @type {Map<string, string>} */
    const headers = new Map()
    for (let i = 1; i < headerLines.length; i += 1) {
      const line = headerLines[i]
      const colonIdx = line.indexOf(':')
      if (colonIdx <= 0) continue
      const key = line.slice(0, colonIdx).trim().toLowerCase()
      const val = line.slice(colonIdx + 1).trim()
      headers.set(key, headers.has(key) ? `${headers.get(key)}, ${val}` : val)
    }

    /** @type {Buffer} */
    let bodyBuf
    const transferEncoding = headers.get('transfer-encoding') ?? ''
    if (/\bchunked\b/i.test(transferEncoding)) {
      /** @type {Buffer[]} */
      const chunks = []
      let total = 0
      while (true) {
        const sizeLineBuf = await tlsReader.readUntil(Buffer.from('\r\n'), 1024, remainingMs())
        const sizeStr = sizeLineBuf.toString('latin1').trim().split(';', 1)[0].trim()
        if (!/^[0-9a-fA-F]+$/.test(sizeStr)) {
          throw new Error(`Invalid chunk size "${sizeStr}" from ${targetUrl}`)
        }
        const chunkSize = Number.parseInt(sizeStr, 16)
        if (chunkSize === 0) break
        total += chunkSize
        if (total > MAX_PROBE_BODY_BYTES) {
          throw new Error(`Response body exceeded ${MAX_PROBE_BODY_BYTES} bytes from ${targetUrl}`)
        }
        const chunkData = await tlsReader.readExact(chunkSize, remainingMs())
        chunks.push(chunkData)
        const crlf = await tlsReader.readExact(2, remainingMs())
        if (crlf[0] !== 0x0d || crlf[1] !== 0x0a) {
          throw new Error(`Malformed chunk delimiter from ${targetUrl}`)
        }
      }
      bodyBuf = Buffer.concat(chunks, total)
    } else if (headers.has('content-length')) {
      const rawLen = String(headers.get('content-length') ?? '').trim()
      if (!/^\d+$/.test(rawLen)) {
        throw new Error(`Invalid Content-Length "${rawLen}" from ${targetUrl}`)
      }
      const contentLength = Number(rawLen)
      if (contentLength > MAX_PROBE_BODY_BYTES) {
        throw new Error(`Response body exceeded ${MAX_PROBE_BODY_BYTES} bytes from ${targetUrl}`)
      }
      bodyBuf = await tlsReader.readExact(contentLength, remainingMs())
    } else {
      const initialResidue = tlsReader.detach()
      /** @type {Buffer[]} */
      const chunks = initialResidue.length > 0 ? [initialResidue] : []
      let total = initialResidue.length
      if (total > MAX_PROBE_BODY_BYTES) {
        throw new Error(`Response body exceeded ${MAX_PROBE_BODY_BYTES} bytes from ${targetUrl}`)
      }
      const sockRef = tlsSocket
      bodyBuf = await new Promise((resolve, reject) => {
        if (sockRef.readableEnded || sockRef.destroyed) {
          resolve(Buffer.concat(chunks, total))
          return
        }
        let settled = false
        /** @type {ReturnType<typeof setTimeout>} */
        let timer
        const finish = (err, val) => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          sockRef.off('data', onData)
          sockRef.off('end', onEnd)
          sockRef.off('close', onEnd)
          sockRef.off('error', onError)
          if (err) reject(err)
          else resolve(val)
        }
        timer = setTimeout(() => {
          finish(
            createCodedError(
              `Probe response body from ${targetUrl} timed out after ${timeoutMs}ms`,
              'PROXY_PROBE_TIMEOUT',
            ),
          )
        }, remainingMs())
        if (typeof timer.unref === 'function') timer.unref()
        const onData = (chunk) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
          total += buf.length
          if (total > MAX_PROBE_BODY_BYTES) {
            finish(new Error(`Response body exceeded ${MAX_PROBE_BODY_BYTES} bytes from ${targetUrl}`))
            return
          }
          chunks.push(buf)
        }
        const onEnd = () => finish(null, Buffer.concat(chunks, total))
        const onError = (err) => finish(err)
        sockRef.on('data', onData)
        sockRef.once('end', onEnd)
        sockRef.once('close', onEnd)
        sockRef.once('error', onError)
      })
    }

    try {
      return JSON.parse(bodyBuf.toString('utf8'))
    } catch (err) {
      throw new Error(`Invalid JSON from ${targetUrl}: ${err instanceof Error ? err.message : String(err)}`)
    }
  } finally {
    tlsReader?.detach()
    reader.detach()
    if (tlsSocket && !tlsSocket.destroyed) tlsSocket.destroy()
    if (!rawSocket.destroyed) rawSocket.destroy()
  }
}

async function querySource(
  source,
  { timeoutMs, fetchImpl, bridgeUrl, resolvedProxyUrl, tlsRejectUnauthorized, tlsCa },
) {
  const startedAt = Date.now()
  let payload
  if (typeof fetchImpl === 'function') {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(new Error(`Timed out after ${timeoutMs}ms`)), timeoutMs)
    if (typeof timer.unref === 'function') timer.unref()
    try {
      const res = await fetchImpl(source.url, {
        signal: controller.signal,
        headers: { Accept: 'application/json' },
        proxyUrl: resolvedProxyUrl,
        bridgeUrl,
      })
      if (res && typeof res.json === 'function') {
        if (res.ok === false) {
          throw res.status === 407
            ? createCodedError(`HTTP 407 from ${source.url}`, 'PROXY_AUTH_FAILED')
            : new Error(`HTTP ${res.status ?? 500} from ${source.url}`)
        }
        payload = await res.json()
      } else {
        payload = res
      }
    } finally {
      clearTimeout(timer)
    }
  } else if (bridgeUrl) {
    payload = await fetchJsonViaBridge(source.url, bridgeUrl, timeoutMs, {
      tlsRejectUnauthorized,
      tlsCa,
    })
  } else {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(new Error(`Timed out after ${timeoutMs}ms`)), timeoutMs)
    if (typeof timer.unref === 'function') timer.unref()
    try {
      const res = await fetch(source.url, {
        signal: controller.signal,
        headers: { Accept: 'application/json', 'User-Agent': 'Spectra/2.0' },
      })
      if (!res.ok) throw new Error(`HTTP ${res.status} from ${source.url}`)
      payload = await res.json()
    } finally {
      clearTimeout(timer)
    }
  }

  const parsed =
    typeof source.parse === 'function'
      ? source.parse(payload)
      : genericParseGeoPayload(payload, source.id ?? source.url)
  return {
    ...parsed,
    latencyMs: Date.now() - startedAt,
  }
}

function normalizeSourceList(sources) {
  if (!Array.isArray(sources) || sources.length === 0) return DEFAULT_GEOIP_SOURCES
  return sources.map((entry, idx) => {
    if (typeof entry === 'string') {
      return { id: `source-${idx + 1}`, url: entry }
    }
    return {
      id: entry.id ?? `source-${idx + 1}`,
      url: entry.url,
      parse: entry.parse,
    }
  })
}

/**
 * 并发多源探测代理出口 IP、国家、时区、坐标与延迟，并执行交叉验证与 LRU+TTL 缓存。
 * @param {string | Record<string, unknown> | null | undefined} proxyUrl
 * @param {{
 *   previousIp?: string,
 *   sources?: Array<string | { id?: string, url: string, parse?: (data: unknown) => Record<string, unknown> }>,
 *   timeoutMs?: number,
 *   forceRefresh?: boolean,
 *   cacheTtlMs?: number,
 *   tlsRejectUnauthorized?: boolean,
 *   tlsCa?: string | Buffer | Array<string | Buffer>,
 *   fetchImpl?: (url: string, init?: Record<string, unknown>) => Promise<unknown>,
 * }} [options]
 */
export async function probeProxyIdentity(
  proxyUrl,
  {
    previousIp,
    sources,
    timeoutMs = 8000,
    forceRefresh = false,
    cacheTtlMs = 300000,
    tlsRejectUnauthorized = true,
    tlsCa,
    fetchImpl,
  } = {},
) {
  const resolvedProxyUrl = upstreamProxyUrl(proxyUrl)
  const normalizedSources = normalizeSourceList(sources).slice(0, 2)
  const cacheKey = getCacheKey(resolvedProxyUrl, normalizedSources)

  if (!forceRefresh && cacheTtlMs > 0) {
    const cached = cacheGet(cacheKey)
    if (cached) {
      const exitChanged = Boolean(previousIp && cached.ip && previousIp !== cached.ip)
      return {
        ...cached,
        previousIp: previousIp ?? cached.previousIp,
        exitChanged,
        cached: true,
      }
    }
  }

  const startedAt = Date.now()
  let bridge
  /** @type {Error[]} */
  const bridgeFailures = []

  try {
    if (!fetchImpl && resolvedProxyUrl) {
      bridge = await openProxyBridge(resolvedProxyUrl, {
        connectTimeoutMs: timeoutMs,
        handshakeTimeoutMs: timeoutMs,
        socketIdleTimeoutMs: timeoutMs,
        tlsRejectUnauthorized,
        onFailure: (err) => bridgeFailures.push(err),
      })
    }

    const settled = await Promise.allSettled(
      normalizedSources.map((src) =>
        querySource(src, {
          timeoutMs,
          fetchImpl,
          bridgeUrl: bridge?.url,
          resolvedProxyUrl,
          tlsRejectUnauthorized,
          tlsCa,
        }),
      ),
    )

    const successes = []
    const failures = [...bridgeFailures]
    for (const item of settled) {
      if (item.status === 'fulfilled') {
        successes.push(item.value)
      } else {
        failures.push(item.reason instanceof Error ? item.reason : new Error(String(item.reason)))
      }
    }

    if (successes.length === 0) {
      return {
        ok: false,
        failureKind: classifyFailureKind(failures),
        error: failures[0]?.message ?? '无法连接代理出口',
        latencyMs: Date.now() - startedAt,
        checkedAt: new Date().toISOString(),
        cached: false,
      }
    }

    const primary = successes[0]
    const secondary = successes[1]
    const countryFallback = localeForCountry(primary.countryCode)

    const resolvedTimezone = primary.timezone ?? secondary?.timezone ?? countryFallback?.timezone
    const resolvedLatitude = primary.latitude ?? secondary?.latitude ?? countryFallback?.latitude
    const resolvedLongitude = primary.longitude ?? secondary?.longitude ?? countryFallback?.longitude

    let geoConfidence = successes.length >= 2 ? 'high' : 'medium'
    /** @type {string | undefined} */
    let conflictReason

    if (secondary) {
      const countryConflict =
        Boolean(primary.countryCode && secondary.countryCode) && primary.countryCode !== secondary.countryCode

      const offsetA = primary.timezone ? timezoneOffsetMinutes(primary.timezone) : undefined
      const offsetB = secondary.timezone ? timezoneOffsetMinutes(secondary.timezone) : undefined
      const tzDiffMinutes = offsetA !== undefined && offsetB !== undefined ? Math.abs(offsetA - offsetB) : 0
      const tzConflict = tzDiffMinutes > 60

      if (countryConflict) {
        geoConfidence = 'conflict'
        conflictReason = `GeoIP 多源国家码冲突：${primary.source} 返回 ${primary.countryCode}，${secondary.source} 返回 ${secondary.countryCode}`
      } else if (tzConflict) {
        geoConfidence = 'conflict'
        conflictReason = `GeoIP 多源时区冲突：${primary.source} (${primary.timezone}) 与 ${secondary.source} (${secondary.timezone}) 偏移差 ${Math.round(tzDiffMinutes / 60)} 小时`
      }
    }

    const exitChanged = Boolean(previousIp && primary.ip && previousIp !== primary.ip)
    const latencyMs = Math.round(successes.reduce((sum, item) => sum + item.latencyMs, 0) / successes.length)

    const result = {
      ok: true,
      ip: primary.ip,
      countryCode: primary.countryCode || secondary?.countryCode || '',
      country: primary.country || secondary?.country || '',
      region: primary.region || secondary?.region || '',
      city: primary.city || secondary?.city || '',
      timezone: resolvedTimezone,
      latitude: resolvedLatitude,
      longitude: resolvedLongitude,
      accuracyMeters: primary.accuracyMeters ?? secondary?.accuracyMeters ?? DEFAULT_ACCURACY_METERS,
      isp: primary.isp || secondary?.isp || '',
      org: primary.org || secondary?.org || '',
      latencyMs,
      geoConfidence,
      conflictReason,
      exitChanged,
      previousIp: previousIp ?? undefined,
      sources: successes.map((s) => ({
        source: s.source,
        ip: s.ip,
        countryCode: s.countryCode,
        timezone: s.timezone,
        latencyMs: s.latencyMs,
      })),
      checkedAt: new Date().toISOString(),
      cached: false,
    }

    cacheSet(cacheKey, result, cacheTtlMs)
    return result
  } finally {
    if (bridge) {
      await bridge.close().catch(() => {})
    }
  }
}

/**
 * 判断代理探测结果是否包含完整的网络身份信息。
 * @param {Record<string, unknown> | null | undefined} probe
 * @param {{ allowGeoConflict?: boolean }} [options]
 * @returns {boolean}
 */
export function hasCompleteProxyIdentity(probe, options = {}) {
  return Boolean(
    probe?.ok &&
      (probe.geoConfidence !== 'conflict' || options.allowGeoConflict) &&
      probe.ip &&
      probe.countryCode &&
      probe.timezone &&
      probe.latitude !== undefined &&
      probe.longitude !== undefined,
  )
}

/**
 * 将代理探测结果与指纹基础配置融合为最终生效的语言、时区与地理坐标。
 * @param {Record<string, unknown>} fingerprint
 * @param {Record<string, unknown> | null | undefined} probe
 * @param {{ allowGeoConflict?: boolean }} [options]
 */
export function effectiveNetworkIdentity(fingerprint, probe, options = {}) {
  const fallback = {
    language: String(fingerprint?.language ?? 'en-US'),
    acceptLanguages: String(fingerprint?.acceptLanguages ?? 'en-US,en'),
    timezone: String(fingerprint?.timezone ?? 'UTC'),
    source: 'manual',
  }
  if (fingerprint?.networkIdentityMode !== 'proxy' || !hasCompleteProxyIdentity(probe, options)) {
    return fallback
  }
  const locale = localeForCountry(String(probe.countryCode ?? ''))
  return {
    language: locale?.language ?? fallback.language,
    acceptLanguages: locale?.acceptLanguages ?? fallback.acceptLanguages,
    timezone: String(probe.timezone ?? locale?.timezone ?? fallback.timezone),
    latitude: Number(probe.latitude),
    longitude: Number(probe.longitude),
    accuracyMeters:
      probe.accuracyMeters !== undefined && Number.isFinite(Number(probe.accuracyMeters))
        ? Number(probe.accuracyMeters)
        : DEFAULT_ACCURACY_METERS,
    countryCode: String(probe.countryCode ?? ''),
    ip: String(probe.ip ?? ''),
    geoConfidence: String(probe.geoConfidence ?? 'medium'),
    source: 'proxy',
  }
}

/**
 * 生成 GeoIP 地理冲突启动确认提示文案（兼容传入 probe 对象或纯字符串原因）。
 * @param {Record<string, unknown> | string} probeOrReason
 * @returns {string}
 */
export function geoConflictLaunchQuestion(probeOrReason) {
  const reason =
    typeof probeOrReason === 'string'
      ? probeOrReason
      : String(
          probeOrReason?.conflictReason ??
            `代理出口 ${probeOrReason?.ip ?? '未知 IP'} 的多源 GeoIP 地理/时区结果不一致`,
        )
  return `${reason}；继续使用可能导致 IP 地区与时区、语言或地理位置不一致，影响指纹效果。是否仍要启动？`
}

/**
 * 按代理出口策略判断是否阻断启动并返回可读错误原因。
 * @param {Record<string, unknown> | null | undefined} probe
 * @param {'block' | 'warn' | 'allow' | string} [policy='block']
 * @returns {string | undefined}
 */
export function proxyLaunchError(probe, policy = 'block') {
  if (!probe) return undefined
  if (!probe.ok) {
    if (probe.failureKind === 'authentication') return '代理认证失败，请检查用户名和密码'
    if (probe.failureKind === 'timeout') return '代理连接超时，请检查线路或更换代理'
    return `代理启动前检测失败：${probe.error ?? '无法连接代理出口'}`
  }
  if (probe.geoConfidence === 'conflict' && policy === 'block') {
    return geoConflictLaunchQuestion(probe)
  }
  if (probe.exitChanged && policy === 'block') {
    return `代理出口已从 ${probe.previousIp ?? '原地址'} 变为 ${probe.ip ?? '新地址'}；请确认后再次检测再启动`
  }
  return undefined
}
