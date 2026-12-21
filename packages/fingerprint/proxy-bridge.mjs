/**
 * Spectra v2 零第三方依赖本地代理桥（HTTP / HTTPS / SOCKS5 / SOCKS5H）。
 * - 使用 BufferedSocketReader 根治 SOCKS5 粘包/半包与 HTTP 拆包问题，完整支持 IPv4 / IPv6 / 域名。
 * - 明文 HTTP 请求复用 Node 原生 http.request / https.request（SOCKS5 通过 createConnection 复用隧道）。
 * - CONNECT 与 WS Upgrade 隧道使用 stream.pipeline 实现真实背压控制与零 FD 泄漏。
 * - 内置三级超时、R2-05 代理层域名白名单拦截（403）与 1000ms 节流统计推送。
 */
import { createServer, Agent as HttpAgent, request as httpRequest } from 'node:http'
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https'
import { isIP, connect as netConnect } from 'node:net'
import { Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { connect as tlsConnect } from 'node:tls'
import { BufferedSocketReader } from './buffered-reader.mjs'

const DEFAULT_CONNECT_TIMEOUT_MS = 15_000
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 15_000
const DEFAULT_SOCKET_IDLE_TIMEOUT_MS = 120_000
const DEFAULT_STATS_INTERVAL_MS = 1_000

const SOCKS5_REPLY_MESSAGES = Object.freeze({
  1: '常规 SOCKS 服务器故障',
  2: '规则集不允许连接',
  3: '网络不可达',
  4: '主机不可达',
  5: '连接被拒绝',
  6: 'TTL 超时',
  7: '命令不支持',
  8: '地址类型不支持',
})

/**
 * 将代理配置对象或字符串 URL 规范化为上游代理 URL（direct 返回 undefined）。
 * @param {string | {
 *   protocol?: string,
 *   type?: string,
 *   host?: string,
 *   port?: number | string,
 *   username?: string,
 *   password?: string,
 * } | null | undefined} proxy
 * @returns {string | undefined}
 */
export function upstreamProxyUrl(proxy) {
  if (!proxy) return undefined
  if (typeof proxy === 'string') {
    const trimmed = proxy.trim()
    if (!trimmed || trimmed === 'direct') return undefined
    return trimmed
  }
  const protocol = String(proxy.protocol ?? proxy.type ?? 'direct')
    .trim()
    .toLowerCase()
  if (!protocol || protocol === 'direct') return undefined
  const rawHost = String(proxy.host ?? '').trim()
  if (!rawHost) return undefined
  const unbracketed = rawHost.replace(/^\[|\]$/g, '')
  const host = isIP(unbracketed) === 6 ? `[${unbracketed}]` : unbracketed
  const port = Number(proxy.port)
  const portSuffix = Number.isInteger(port) && port > 0 && port <= 65535 ? `:${port}` : ''
  const user = proxy.username ? String(proxy.username) : ''
  const pass = proxy.password ? String(proxy.password) : ''
  const credentials = user || pass ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@` : ''
  return `${protocol}://${credentials}${host}${portSuffix}`
}

/**
 * 将 IPv6 地址字符串（支持 :: 压缩、方括号、Zone ID 与 IPv4 映射如 ::ffff:127.0.0.1）编码为 16 字节 Buffer。
 * @param {string} ip
 * @returns {Buffer}
 */
export function ipv6ToBytes(ip) {
  if (typeof ip !== 'string') {
    throw new TypeError('ipv6ToBytes expects a string')
  }
  const stripped = ip
    .trim()
    .replace(/^\[|\]$/g, '')
    .split('%')[0]
    .trim()

  if (isIP(stripped) !== 6) {
    throw new Error(`Invalid IPv6 address: ${ip}`)
  }

  // 处理内嵌 IPv4 尾部（如 ::ffff:192.0.2.128）
  let normalized = stripped
  const lastColon = normalized.lastIndexOf(':')
  const tail = lastColon >= 0 ? normalized.slice(lastColon + 1) : ''
  if (tail.includes('.')) {
    if (isIP(tail) !== 4) {
      throw new Error(`Invalid embedded IPv4 in IPv6 address: ${ip}`)
    }
    const octets = tail.split('.').map(Number)
    const hi = ((octets[0] << 8) | octets[1]).toString(16)
    const lo = ((octets[2] << 8) | octets[3]).toString(16)
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`
  }

  const doubleColonParts = normalized.split('::')
  if (doubleColonParts.length > 2) {
    throw new Error(`Invalid IPv6 address (multiple ::): ${ip}`)
  }

  const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : []
  const right = doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(':') : []

  let groups
  if (doubleColonParts.length === 2) {
    const missing = 8 - (left.length + right.length)
    if (missing < 1) {
      throw new Error(`Invalid IPv6 address group count: ${ip}`)
    }
    groups = [...left, ...new Array(missing).fill('0'), ...right]
  } else {
    if (left.length !== 8) {
      throw new Error(`Invalid IPv6 address group count: ${ip}`)
    }
    groups = left
  }

  const out = Buffer.alloc(16)
  for (let i = 0; i < 8; i += 1) {
    const val = Number.parseInt(groups[i], 16)
    if (!Number.isInteger(val) || val < 0 || val > 0xffff) {
      throw new Error(`Invalid IPv6 hextet "${groups[i]}" in ${ip}`)
    }
    out.writeUInt16BE(val, i * 2)
  }
  return out
}

/**
 * 解析 HTTP CONNECT 目标 authority（支持 host:port 与 [ipv6]:port）。
 * @param {string} authority
 * @returns {{ host: string, port: number }}
 */
export function parseConnectAuthority(authority) {
  if (typeof authority !== 'string' || !authority.trim()) {
    throw new Error(`Invalid CONNECT authority: ${String(authority)}`)
  }
  const value = authority.trim()
  let host = ''
  let portStr = ''

  if (value.startsWith('[')) {
    const closeIdx = value.indexOf(']')
    if (closeIdx <= 1 || value[closeIdx + 1] !== ':') {
      throw new Error(`Invalid bracketed IPv6 CONNECT authority: ${authority}`)
    }
    host = value.slice(1, closeIdx)
    portStr = value.slice(closeIdx + 2)
    if (isIP(host) !== 6) {
      throw new Error(`Invalid IPv6 host in CONNECT authority: ${authority}`)
    }
  } else {
    const firstColon = value.indexOf(':')
    const lastColon = value.lastIndexOf(':')
    if (firstColon <= 0 || firstColon !== lastColon) {
      throw new Error(`Invalid CONNECT authority: ${authority}`)
    }
    host = value.slice(0, firstColon)
    portStr = value.slice(firstColon + 1)
  }

  if (!host || /[\s/\\]/.test(host) || !/^\d+$/.test(portStr)) {
    throw new Error(`Invalid CONNECT authority: ${authority}`)
  }
  const port = Number(portStr)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port in CONNECT authority: ${authority}`)
  }
  return { host, port }
}

/**
 * 解析明文 HTTP 代理转发请求的目标（彻底根治旧版把 http://host/path 拆成 host="http", port=NaN 的 Bug）。
 * @param {{ url?: string, headers?: Record<string, string | string[] | undefined> } | string} req
 * @returns {{ protocol: 'http:' | 'https:', host: string, port: number, path: string, href: string }}
 */
export function parseHttpForwardTarget(req) {
  const rawUrl = typeof req === 'string' ? req.trim() : String(req?.url ?? '').trim()
  const hostHeader = typeof req === 'object' && req?.headers?.host ? String(req.headers.host).trim() : ''

  let parsed
  if (/^https?:\/\//i.test(rawUrl)) {
    parsed = new URL(rawUrl)
  } else if (hostHeader) {
    const relPath = rawUrl ? (rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`) : '/'
    parsed = new URL(relPath, `http://${hostHeader}`)
  } else {
    throw new Error(`Unable to resolve HTTP forward target: ${rawUrl || '(empty)'}`)
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported HTTP forward protocol: ${parsed.protocol}`)
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '')
  if (!host) {
    throw new Error(`Missing host in HTTP forward target: ${rawUrl}`)
  }

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port in HTTP forward target: ${rawUrl}`)
  }

  return {
    protocol: /** @type {'http:' | 'https:'} */ (parsed.protocol),
    host,
    port,
    path: `${parsed.pathname || '/'}${parsed.search || ''}`,
    href: parsed.href,
  }
}

function normalizeHostname(value) {
  let s = String(value ?? '')
    .trim()
    .toLowerCase()
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1)
  }
  while (s.endsWith('.')) {
    s = s.slice(0, -1)
  }
  return s
}

/**
 * 与 CDP SessionRouter.matchDomainRule 完全一致的域名匹配语义：
 * - '*' 匹配所有域名
 * - '*.example.com' / '.example.com' 仅匹配严格子域（不匹配裸域 'example.com'）
 * - 普通规则 'example.com' 同时匹配裸域 'example.com' 及所有子域 '*.example.com'（IP 字面量仅精确匹配）
 * @param {string} host
 * @param {string} rule
 * @returns {boolean}
 */
function matchesDomainRule(host, rule) {
  const normalizedRule = normalizeHostname(rule)
  if (!host || !normalizedRule) return false
  if (normalizedRule === '*') return true

  if (normalizedRule.startsWith('*.')) {
    const base = normalizedRule.slice(2)
    return Boolean(base) && host.length > base.length + 1 && host.endsWith(`.${base}`)
  }

  if (normalizedRule.startsWith('.')) {
    const base = normalizedRule.slice(1)
    return Boolean(base) && host.length > base.length + 1 && host.endsWith(`.${base}`)
  }

  if (isIP(normalizedRule) !== 0) {
    return host === normalizedRule
  }

  return host === normalizedRule || host.endsWith(`.${normalizedRule}`)
}

/**
 * 代理层域名白名单/黑名单策略校验（R2-05：blockDomains 优先于 allowDomains）。
 * @param {string} hostname
 * @param {{
 *   allowDomains?: string[],
 *   blockDomains?: string[],
 *   allow?: string[],
 *   block?: string[],
 * } | null | undefined} domainPolicy
 * @returns {boolean}
 */
export function isDomainAllowed(hostname, domainPolicy) {
  if (!domainPolicy || typeof domainPolicy !== 'object') return true
  const host = normalizeHostname(hostname)
  if (!host) return false
  const blockList = Array.isArray(domainPolicy.blockDomains)
    ? domainPolicy.blockDomains
    : Array.isArray(domainPolicy.block)
      ? domainPolicy.block
      : []
  const allowList = Array.isArray(domainPolicy.allowDomains)
    ? domainPolicy.allowDomains
    : Array.isArray(domainPolicy.allow)
      ? domainPolicy.allow
      : []

  if (blockList.some((rule) => matchesDomainRule(host, rule))) {
    return false
  }
  if (allowList.length > 0) {
    return allowList.some((rule) => matchesDomainRule(host, rule))
  }
  return true
}

function parseUpstream(urlStr) {
  const parsed = new URL(urlStr)
  const protocol = parsed.protocol.replace(':', '').toLowerCase()
  if (!['http', 'https', 'socks5', 'socks5h'].includes(protocol)) {
    throw new Error(`Unsupported upstream proxy protocol: ${protocol}`)
  }
  const defaultPort = protocol === 'https' ? 443 : protocol === 'socks5' || protocol === 'socks5h' ? 1080 : 80
  const port = parsed.port ? Number(parsed.port) : defaultPort
  const host = parsed.hostname.replace(/^\[|\]$/g, '')
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid upstream proxy address: ${urlStr}`)
  }
  return {
    protocol,
    host,
    port,
    username: decodeURIComponent(parsed.username ?? ''),
    password: decodeURIComponent(parsed.password ?? ''),
  }
}

function buildBasicAuthValue(upstream) {
  if (!upstream.username && !upstream.password) return ''
  return `Basic ${Buffer.from(`${upstream.username}:${upstream.password}`).toString('base64')}`
}

function formatAuthority(host, port) {
  return isIP(host) === 6 ? `[${host}]:${port}` : `${host}:${port}`
}

function createCodedError(message, code) {
  return Object.assign(new Error(message), { code })
}

function createAuthError(message) {
  return createCodedError(message, 'PROXY_AUTH_FAILED')
}

function dialTcp(host, port, connectTimeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = netConnect({ host, port })
    let settled = false

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      const err = createCodedError(
        `Upstream TCP connect to ${formatAuthority(host, port)} timed out after ${connectTimeoutMs}ms`,
        'PROXY_CONNECT_TIMEOUT',
      )
      socket.destroy(err)
      reject(err)
    }, connectTimeoutMs)
    if (typeof timer.unref === 'function') timer.unref()

    const cleanup = () => {
      clearTimeout(timer)
      socket.off('connect', onConnect)
      socket.off('error', onError)
    }

    const onConnect = () => {
      if (settled) return
      settled = true
      cleanup()
      resolve(socket)
    }

    const onError = (err) => {
      if (settled) return
      settled = true
      cleanup()
      reject(err)
    }

    socket.once('connect', onConnect)
    socket.once('error', onError)
  })
}

function dialTls(host, port, connectTimeoutMs, tlsOptions = {}) {
  return new Promise((resolve, reject) => {
    const servername = isIP(host) ? undefined : host
    const socket = tlsConnect({
      host,
      port,
      servername,
      rejectUnauthorized: tlsOptions.rejectUnauthorized ?? true,
    })
    let settled = false

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      const err = createCodedError(
        `Upstream TLS connect to ${formatAuthority(host, port)} timed out after ${connectTimeoutMs}ms`,
        'PROXY_CONNECT_TIMEOUT',
      )
      socket.destroy(err)
      reject(err)
    }, connectTimeoutMs)
    if (typeof timer.unref === 'function') timer.unref()

    const cleanup = () => {
      clearTimeout(timer)
      socket.off('secureConnect', onConnect)
      socket.off('error', onError)
    }

    const onConnect = () => {
      if (settled) return
      settled = true
      cleanup()
      resolve(socket)
    }

    const onError = (err) => {
      if (settled) return
      settled = true
      cleanup()
      reject(err)
    }

    socket.once('secureConnect', onConnect)
    socket.once('error', onError)
  })
}

/**
 * RFC 1928 / RFC 1929 SOCKS5 隧道握手（使用 BufferedSocketReader，完整支持 IPv4/IPv6/域名与粘包余量保留）。
 */
async function socks5Connect(upstream, targetHost, targetPort, timeouts) {
  const socket = await dialTcp(upstream.host, upstream.port, timeouts.connectTimeoutMs)
  const reader = new BufferedSocketReader(socket)

  try {
    const hasAuth = Boolean(upstream.username || upstream.password)
    const greeting = hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00])
    socket.write(greeting)

    const methodReply = await reader.readExact(2, timeouts.handshakeTimeoutMs)
    if (methodReply[0] !== 0x05) {
      throw new Error(`Invalid SOCKS5 version byte: 0x${methodReply[0].toString(16)}`)
    }
    const chosenMethod = methodReply[1]
    if (chosenMethod === 0x02) {
      const userBuf = Buffer.from(upstream.username, 'utf8')
      const passBuf = Buffer.from(upstream.password, 'utf8')
      if (userBuf.length > 255 || passBuf.length > 255) {
        throw createAuthError('SOCKS5 用户名或密码超出 RFC 1929 255 字节上限')
      }
      socket.write(
        Buffer.concat([Buffer.from([0x01, userBuf.length]), userBuf, Buffer.from([passBuf.length]), passBuf]),
      )
      const authReply = await reader.readExact(2, timeouts.handshakeTimeoutMs)
      if (authReply[1] !== 0x00) {
        throw createAuthError('代理认证失败，请检查用户名和密码')
      }
    } else if (chosenMethod !== 0x00) {
      throw createAuthError(`SOCKS5 代理拒绝认证协商 (method=0x${chosenMethod.toString(16)})`)
    }

    const ipKind = isIP(targetHost)
    let atyp
    let addrPart
    if (ipKind === 4) {
      atyp = 0x01
      addrPart = Buffer.from(targetHost.split('.').map(Number))
    } else if (ipKind === 6) {
      atyp = 0x04
      addrPart = ipv6ToBytes(targetHost)
    } else {
      atyp = 0x03
      const domainBuf = Buffer.from(targetHost, 'utf8')
      if (domainBuf.length === 0 || domainBuf.length > 255) {
        throw new Error(`Invalid SOCKS5 target domain length: ${domainBuf.length}`)
      }
      addrPart = Buffer.concat([Buffer.from([domainBuf.length]), domainBuf])
    }

    const portBuf = Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff])
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, atyp]), addrPart, portBuf]))

    const replyHead = await reader.readExact(4, timeouts.handshakeTimeoutMs)
    if (replyHead[0] !== 0x05) {
      throw new Error(`Invalid SOCKS5 reply version: 0x${replyHead[0].toString(16)}`)
    }
    if (replyHead[1] !== 0x00) {
      const reason = SOCKS5_REPLY_MESSAGES[replyHead[1]] ?? `错误码 ${replyHead[1]}`
      throw new Error(`代理拒绝连接目标：${reason}`)
    }

    const replyAtyp = replyHead[3]
    if (replyAtyp === 0x01) {
      await reader.readExact(4 + 2, timeouts.handshakeTimeoutMs)
    } else if (replyAtyp === 0x04) {
      await reader.readExact(16 + 2, timeouts.handshakeTimeoutMs)
    } else if (replyAtyp === 0x03) {
      const lenBuf = await reader.readExact(1, timeouts.handshakeTimeoutMs)
      await reader.readExact(lenBuf[0] + 2, timeouts.handshakeTimeoutMs)
    } else {
      throw new Error(`Unsupported SOCKS5 reply ATYP: 0x${replyAtyp.toString(16)}`)
    }

    const residue = reader.detach()
    return { socket, residue }
  } catch (err) {
    reader.detach()
    socket.destroy()
    throw err
  }
}

/**
 * 上游 HTTP / HTTPS CONNECT 隧道握手（使用 BufferedSocketReader，完整保留边界后余量）。
 */
async function httpUpstreamConnect(upstream, targetHost, targetPort, timeouts, tlsOptions) {
  const socket =
    upstream.protocol === 'https'
      ? await dialTls(upstream.host, upstream.port, timeouts.connectTimeoutMs, tlsOptions)
      : await dialTcp(upstream.host, upstream.port, timeouts.connectTimeoutMs)
  const reader = new BufferedSocketReader(socket)

  try {
    const authority = formatAuthority(targetHost, targetPort)
    const authValue = buildBasicAuthValue(upstream)
    const authHeader = authValue ? `Proxy-Authorization: ${authValue}\r\n` : ''
    socket.write(
      `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\nProxy-Connection: Keep-Alive\r\n${authHeader}\r\n`,
    )

    const headerBuf = await reader.readUntil(Buffer.from('\r\n\r\n'), 65536, timeouts.handshakeTimeoutMs)
    const statusLine = headerBuf.toString('latin1').split('\r\n', 1)[0] ?? ''
    const match = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/i)
    const status = match ? Number(match[1]) : 0
    if (status === 407) {
      throw createAuthError('代理认证失败，请检查用户名和密码')
    }
    if (status !== 200) {
      throw new Error(`代理 CONNECT 失败：${statusLine || '无效响应'}`)
    }
    const residue = reader.detach()
    return { socket, residue }
  } catch (err) {
    reader.detach()
    socket.destroy()
    throw err
  }
}

function createByteMeter(onBytes) {
  return new Transform({
    transform(chunk, _encoding, callback) {
      onBytes(chunk.length)
      callback(null, chunk)
    },
  })
}

function attachIdleTimeout(socket, timeoutMs) {
  socket.setTimeout(timeoutMs)
  socket.once('timeout', () => {
    socket.destroy(new Error(`Proxy socket idle timeout after ${timeoutMs}ms`))
  })
}

/**
 * 打开零第三方依赖本地代理桥（绑定 127.0.0.1 临时端口）。
 * @param {Parameters<typeof upstreamProxyUrl>[0]} proxyConfig
 * @param {{
 *   connectTimeoutMs?: number,
 *   handshakeTimeoutMs?: number,
 *   socketIdleTimeoutMs?: number,
 *   statsIntervalMs?: number,
 *   domainPolicy?: { allowDomains?: string[], blockDomains?: string[], allow?: string[], block?: string[] },
 *   tlsRejectUnauthorized?: boolean,
 *   observer?: {
 *     onStats?: (stats: Record<string, number>) => void,
 *     onFailure?: (err: Error) => void,
 *     onBlocked?: (info: { host: string, port: number, method: string, type: string }) => void,
 *     onTraffic?: () => void,
 *     onConnectionClosed?: (payload: { stats: Record<string, number> }) => void,
 *   },
 *   onStats?: (stats: Record<string, number>) => void,
 *   onFailure?: (err: Error) => void,
 *   onBlocked?: (info: { host: string, port: number, method: string, type: string }) => void,
 *   onTraffic?: () => void,
 *   onConnectionClosed?: (payload: { stats: Record<string, number> }) => void,
 * }} [options]
 */
export async function openProxyBridge(proxyConfig, options = {}) {
  const upstreamUrl = upstreamProxyUrl(proxyConfig)
  if (!upstreamUrl) return undefined
  const upstream = parseUpstream(upstreamUrl)

  const timeouts = {
    connectTimeoutMs: options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
    handshakeTimeoutMs: options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS,
    socketIdleTimeoutMs: options.socketIdleTimeoutMs ?? DEFAULT_SOCKET_IDLE_TIMEOUT_MS,
  }
  const statsIntervalMs = options.statsIntervalMs ?? DEFAULT_STATS_INTERVAL_MS
  const domainPolicy = options.domainPolicy ?? null
  const tlsOptions = { rejectUnauthorized: options.tlsRejectUnauthorized ?? true }

  const observer = {
    onStats: options.observer?.onStats ?? options.onStats,
    onFailure: options.observer?.onFailure ?? options.onFailure,
    onBlocked: options.observer?.onBlocked ?? options.onBlocked,
    onTraffic: options.observer?.onTraffic ?? options.onTraffic,
    onConnectionClosed: options.observer?.onConnectionClosed ?? options.onConnectionClosed,
  }

  const counters = {
    rxBytes: 0,
    txBytes: 0,
    totalRequests: 0,
    activeConnections: 0,
    failedRequests: 0,
    blockedRequests: 0,
  }

  const getStats = () => ({
    rxBytes: counters.rxBytes,
    txBytes: counters.txBytes,
    trgRxBytes: counters.rxBytes,
    trgTxBytes: counters.txBytes,
    totalRequests: counters.totalRequests,
    activeConnections: counters.activeConnections,
    failedRequests: counters.failedRequests,
    blockedRequests: counters.blockedRequests,
  })

  /** @type {ReturnType<typeof setTimeout> | null} */
  let statsTimer = null
  let statsDirty = false
  let lastStatsPushAt = 0
  let closed = false

  const emitStatsNow = () => {
    statsDirty = false
    lastStatsPushAt = Date.now()
    if (statsTimer) {
      clearTimeout(statsTimer)
      statsTimer = null
    }
    observer.onStats?.(getStats())
  }

  const scheduleStatsEmit = () => {
    if (closed || !observer.onStats) return
    statsDirty = true
    const elapsed = Date.now() - lastStatsPushAt
    if (elapsed >= statsIntervalMs && !statsTimer) {
      emitStatsNow()
      return
    }
    if (!statsTimer) {
      const waitMs = Math.max(10, statsIntervalMs - elapsed)
      statsTimer = setTimeout(() => {
        statsTimer = null
        if (!closed && statsDirty) emitStatsNow()
      }, waitMs)
      if (typeof statsTimer.unref === 'function') statsTimer.unref()
    }
  }

  const addTx = (n) => {
    if (n <= 0) return
    counters.txBytes += n
    scheduleStatsEmit()
  }

  const addRx = (n) => {
    if (n <= 0) return
    counters.rxBytes += n
    scheduleStatsEmit()
  }

  /** @type {Set<import('node:net').Socket>} */
  const activeSockets = new Set()
  const trackSocket = (sock) => {
    activeSockets.add(sock)
    sock.once('close', () => activeSockets.delete(sock))
    return sock
  }

  const openTunnel = async (host, port) => {
    const result =
      upstream.protocol === 'socks5' || upstream.protocol === 'socks5h'
        ? await socks5Connect(upstream, host, port, timeouts)
        : await httpUpstreamConnect(upstream, host, port, timeouts, tlsOptions)
    trackSocket(result.socket)
    attachIdleTimeout(result.socket, timeouts.socketIdleTimeoutMs)
    return result
  }

  const pipeBidirectional = async (clientSocket, upstreamSocket, clientHead, upstreamResidue) => {
    if (upstreamResidue?.length) upstreamSocket.unshift(upstreamResidue)
    if (clientHead?.length) clientSocket.unshift(clientHead)

    const txMeter = createByteMeter(addTx)
    const rxMeter = createByteMeter(addRx)

    await Promise.allSettled([
      pipeline(clientSocket, txMeter, upstreamSocket),
      pipeline(upstreamSocket, rxMeter, clientSocket),
    ])
  }

  const server = createServer((req, res) => {
    counters.totalRequests += 1
    counters.activeConnections += 1
    scheduleStatsEmit()

    let finished = false
    const finalize = () => {
      if (finished) return
      finished = true
      counters.activeConnections = Math.max(0, counters.activeConnections - 1)
      if (counters.rxBytes + counters.txBytes > 0) observer.onTraffic?.()
      observer.onConnectionClosed?.({ stats: getStats() })
      scheduleStatsEmit()
    }

    const fail = (err, statusCode = 502) => {
      counters.failedRequests += 1
      observer.onFailure?.(err instanceof Error ? err : new Error(String(err)))
      if (!res.headersSent) {
        res.writeHead(statusCode, { 'Content-Type': 'text/plain; charset=utf-8' })
      }
      if (!res.writableEnded) {
        res.end(statusCode === 400 ? 'Bad Request' : 'Bad Gateway')
      }
      finalize()
    }

    let target
    try {
      target = parseHttpForwardTarget(req)
    } catch (err) {
      fail(err, 400)
      return
    }

    if (!isDomainAllowed(target.host, domainPolicy)) {
      counters.blockedRequests += 1
      observer.onBlocked?.({
        host: target.host,
        port: target.port,
        method: req.method ?? 'GET',
        type: 'http',
      })
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Forbidden by Spectra domain policy')
      finalize()
      return
    }

    const forwardHeaders = { ...req.headers }
    delete forwardHeaders['proxy-connection']
    forwardHeaders.host = req.headers.host ?? formatAuthority(target.host, target.port)

    const runForward = async () => {
      let proxyReq
      if (upstream.protocol === 'http' || upstream.protocol === 'https') {
        const authValue = buildBasicAuthValue(upstream)
        if (authValue) {
          forwardHeaders['proxy-authorization'] = authValue
        } else {
          delete forwardHeaders['proxy-authorization']
        }
        const requestFn = upstream.protocol === 'https' ? httpsRequest : httpRequest
        proxyReq = requestFn({
          host: upstream.host,
          port: upstream.port,
          method: req.method,
          path: target.href,
          headers: forwardHeaders,
          agent: false,
          timeout: timeouts.socketIdleTimeoutMs,
          ...(upstream.protocol === 'https'
            ? {
                servername: isIP(upstream.host) ? undefined : upstream.host,
                rejectUnauthorized: tlsOptions.rejectUnauthorized,
              }
            : {}),
        })
      } else {
        delete forwardHeaders['proxy-authorization']
        const { socket: tunnelSocket, residue } = await openTunnel(target.host, target.port)
        if (residue.length > 0) tunnelSocket.unshift(residue)
        const isHttpsTarget = target.protocol === 'https:'
        const requestFn = isHttpsTarget ? httpsRequest : httpRequest
        // 必须通过自定义 Agent 的 createConnection 注入已连通隧道，避免 Node 对 target.host 触发本机 DNS 解析（防 DNS 泄露！）
        const tunnelAgent = isHttpsTarget
          ? new HttpsAgent({ keepAlive: false })
          : new HttpAgent({ keepAlive: false })
        tunnelAgent.createConnection = () => {
          if (isHttpsTarget) {
            const tlsSock = tlsConnect({
              socket: tunnelSocket,
              servername: isIP(target.host) ? undefined : target.host,
              rejectUnauthorized: tlsOptions.rejectUnauthorized,
            })
            trackSocket(tlsSock)
            return tlsSock
          }
          return tunnelSocket
        }
        proxyReq = requestFn({
          host: target.host,
          port: target.port,
          method: req.method,
          path: target.path,
          headers: forwardHeaders,
          agent: tunnelAgent,
          timeout: timeouts.socketIdleTimeoutMs,
        })
      }

      const connectTimer = setTimeout(() => {
        proxyReq.destroy(new Error(`HTTP forward request timed out after ${timeouts.connectTimeoutMs}ms`))
      }, timeouts.connectTimeoutMs)
      if (typeof connectTimer.unref === 'function') connectTimer.unref()

      proxyReq.on('socket', (sock) => {
        trackSocket(sock)
        if (!sock.connecting) {
          clearTimeout(connectTimer)
        } else {
          sock.once('connect', () => clearTimeout(connectTimer))
          sock.once('secureConnect', () => clearTimeout(connectTimer))
        }
      })
      proxyReq.once('response', () => clearTimeout(connectTimer))
      proxyReq.once('error', () => clearTimeout(connectTimer))
      proxyReq.once('close', () => clearTimeout(connectTimer))

      proxyReq.on('timeout', () => {
        proxyReq.destroy(new Error(`HTTP forward idle timeout after ${timeouts.socketIdleTimeoutMs}ms`))
      })

      proxyReq.on('response', async (proxyRes) => {
        clearTimeout(connectTimer)
        try {
          res.writeHead(proxyRes.statusCode ?? 502, proxyRes.statusMessage, proxyRes.headers)
          const rxMeter = createByteMeter(addRx)
          await pipeline(proxyRes, rxMeter, res)
          finalize()
        } catch (err) {
          proxyReq.destroy()
          if (!res.writableEnded) res.destroy()
          fail(err)
        }
      })

      proxyReq.on('error', (err) => {
        clearTimeout(connectTimer)
        fail(err)
      })

      res.on('close', () => {
        if (!res.writableEnded) {
          proxyReq.destroy()
          finalize()
        }
      })

      const txMeter = createByteMeter(addTx)
      await pipeline(req, txMeter, proxyReq)
    }

    runForward().catch((err) => fail(err))
  })

  // 处理明文 HTTP WebSocket Upgrade（ws://），同样受 R2-05 域名白名单约束
  server.on('upgrade', (req, clientSocket, head) => {
    trackSocket(clientSocket)
    attachIdleTimeout(clientSocket, timeouts.socketIdleTimeoutMs)
    counters.totalRequests += 1
    counters.activeConnections += 1
    scheduleStatsEmit()

    let finished = false
    const finalize = () => {
      if (finished) return
      finished = true
      counters.activeConnections = Math.max(0, counters.activeConnections - 1)
      if (counters.rxBytes + counters.txBytes > 0) observer.onTraffic?.()
      observer.onConnectionClosed?.({ stats: getStats() })
      scheduleStatsEmit()
    }

    clientSocket.on('error', () => {
      clientSocket.destroy()
      finalize()
    })

    let target
    try {
      target = parseHttpForwardTarget(req)
    } catch (err) {
      counters.failedRequests += 1
      observer.onFailure?.(err instanceof Error ? err : new Error(String(err)))
      if (!clientSocket.destroyed) clientSocket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
      finalize()
      return
    }

    if (!isDomainAllowed(target.host, domainPolicy)) {
      counters.blockedRequests += 1
      observer.onBlocked?.({
        host: target.host,
        port: target.port,
        method: req.method ?? 'GET',
        type: 'upgrade',
      })
      if (!clientSocket.destroyed) {
        clientSocket.end(
          'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nForbidden by Spectra domain policy',
        )
      }
      finalize()
      return
    }

    openTunnel(target.host, target.port)
      .then(async ({ socket: upstreamSocket, residue }) => {
        try {
          const headers = { ...req.headers }
          delete headers['proxy-connection']
          delete headers['proxy-authorization']
          headers.host = req.headers.host ?? formatAuthority(target.host, target.port)
          const rawHeaderLines = Object.entries(headers)
            .filter(([, val]) => val !== undefined)
            .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
            .join('\r\n')
          const reqHead = Buffer.from(
            `${req.method ?? 'GET'} ${target.path} HTTP/1.1\r\n${rawHeaderLines}\r\n\r\n`,
          )
          const initialClientData = head?.length ? Buffer.concat([reqHead, head]) : reqHead
          await pipeBidirectional(clientSocket, upstreamSocket, initialClientData, residue)
        } finally {
          if (!clientSocket.destroyed) clientSocket.destroy()
          if (!upstreamSocket.destroyed) upstreamSocket.destroy()
          finalize()
        }
      })
      .catch((err) => {
        counters.failedRequests += 1
        observer.onFailure?.(err instanceof Error ? err : new Error(String(err)))
        if (!clientSocket.destroyed) clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n')
        finalize()
      })
  })

  // 处理 HTTP CONNECT 隧道（HTTPS / WSS 等）
  server.on('connect', (req, clientSocket, head) => {
    trackSocket(clientSocket)
    attachIdleTimeout(clientSocket, timeouts.socketIdleTimeoutMs)
    counters.totalRequests += 1
    counters.activeConnections += 1
    scheduleStatsEmit()

    let finished = false
    const finalize = () => {
      if (finished) return
      finished = true
      counters.activeConnections = Math.max(0, counters.activeConnections - 1)
      if (counters.rxBytes + counters.txBytes > 0) observer.onTraffic?.()
      observer.onConnectionClosed?.({ stats: getStats() })
      scheduleStatsEmit()
    }

    clientSocket.on('error', () => {
      clientSocket.destroy()
      finalize()
    })

    let parsedAuthority
    try {
      parsedAuthority = parseConnectAuthority(req.url ?? '')
    } catch (err) {
      counters.failedRequests += 1
      observer.onFailure?.(err instanceof Error ? err : new Error(String(err)))
      if (!clientSocket.destroyed) clientSocket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
      finalize()
      return
    }

    const { host, port } = parsedAuthority
    if (!isDomainAllowed(host, domainPolicy)) {
      counters.blockedRequests += 1
      observer.onBlocked?.({ host, port, method: 'CONNECT', type: 'connect' })
      if (!clientSocket.destroyed) {
        clientSocket.end(
          'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nForbidden by Spectra domain policy',
        )
      }
      finalize()
      return
    }

    openTunnel(host, port)
      .then(async ({ socket: upstreamSocket, residue }) => {
        try {
          if (clientSocket.destroyed) return
          clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
          await pipeBidirectional(clientSocket, upstreamSocket, head, residue)
        } finally {
          if (!clientSocket.destroyed) clientSocket.destroy()
          if (!upstreamSocket.destroyed) upstreamSocket.destroy()
          finalize()
        }
      })
      .catch((err) => {
        counters.failedRequests += 1
        observer.onFailure?.(err instanceof Error ? err : new Error(String(err)))
        if (!clientSocket.destroyed) {
          clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n')
        }
        finalize()
      })
  })

  server.on('connection', (sock) => {
    trackSocket(sock)
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve(undefined))
  })

  const address = server.address()
  const port = typeof address === 'object' && address ? address.port : 0
  const url = `http://127.0.0.1:${port}`

  return {
    url,
    port,
    stats: getStats,
    close: async () => {
      if (closed) return
      closed = true
      if (statsTimer) {
        clearTimeout(statsTimer)
        statsTimer = null
      }
      for (const sock of activeSockets) {
        sock.destroy()
      }
      activeSockets.clear()
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections()
      }
      await new Promise((resolve) => {
        server.close(() => resolve())
      })
    },
  }
}
