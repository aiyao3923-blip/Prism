/**
 * Spectra v2 Dual-Era MCP Streamable HTTP 传输层（`/v2/mcp`）。
 * 严格遵循 MCP 2026-07-28 Streamable HTTP 规范与 R2-02 核销项：
 * - 非空非法 `Origin` 立即返回 `403 Forbidden`；
 * - Modern `GET` / `DELETE` 返回 `405 Method Not Allowed`（`Allow: POST`）；
 * - 强制校验 `MCP-Protocol-Version`、`Mcp-Method`、`Mcp-Name`（`tools/call` 必带）、`Mcp-Param-*`（支持 `=?base64?...?=` 解码），
 *   缺失或头体不符返回 `400 Bad Request` + JSON-RPC `-32020` (`HeaderMismatch`)；
 * - 不支持版本返回 `400 Bad Request` + JSON-RPC `-32022` (`UnsupportedProtocolVersionError`)；
 * - 未知 RPC 方法返回 `404 Not Found` + JSON-RPC `-32601`；
 * - 完整实现 `subscriptions/listen` 单 POST 长响应 SSE 流（`toolsListChanged`、无 `Last-Event-ID`、断连自动清理）；
 * - 完整兼容 Legacy (`2025-11-25` / `2025-06-18` / `2025-03-26` / `2024-11-05`) 握手与调用分支。
 */

import { randomUUID } from 'node:crypto'
import { buildServerResultMeta, classifyProtocolVersion, jsonRpcError, MCP_ERROR_CODES } from './protocol.mjs'
import { DEFAULT_LEGACY_VERSION, SUPPORTED_VERSIONS, TOOL_BY_NAME } from './tools.mjs'

const BASE64_PREFIX = '=?base64?'
const BASE64_SUFFIX = '?='
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024
const DEFAULT_SSE_KEEPALIVE_MS = 25_000

/**
 * 校验单行 HTTP Header 值是否仅包含 RFC 9110 允许字符（0x21-0x7E、0x20、0x09）。
 * @param {string} raw
 * @returns {boolean}
 */
function isValidHttpHeaderChars(raw) {
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i)
    const valid = (code >= 0x21 && code <= 0x7e) || code === 0x20 || code === 0x09
    if (!valid) return false
  }
  return true
}

/**
 * 按 MCP 2026-07-28 规则对头值进行编码（必要时采用 `=?base64?...?=`）。
 * @param {string | number | boolean} value
 * @returns {string}
 */
export function encodeMcpHeaderValue(value) {
  const str = typeof value === 'boolean' ? (value ? 'true' : 'false') : String(value)
  const needsEncoding =
    str.length === 0 ||
    /^\s|\s$/.test(str) ||
    (str.startsWith(BASE64_PREFIX) && str.endsWith(BASE64_SUFFIX)) ||
    !isValidHttpHeaderChars(str)
  if (!needsEncoding) return str
  return `${BASE64_PREFIX}${Buffer.from(str, 'utf8').toString('base64')}${BASE64_SUFFIX}`
}

/**
 * 按 MCP 2026-07-28 规则校验并解码 `Mcp-Name` / `Mcp-Param-*` 头值。
 * @param {string} raw
 * @returns {{ ok: boolean, value?: string, encoded?: boolean, reason?: string }}
 */
export function decodeMcpHeaderValue(raw) {
  if (typeof raw !== 'string') {
    return { ok: false, reason: 'Header value must be a string' }
  }
  if (!isValidHttpHeaderChars(raw)) {
    return { ok: false, reason: 'Header contains invalid or control characters' }
  }
  if (raw.startsWith(BASE64_PREFIX) && raw.endsWith(BASE64_SUFFIX)) {
    const b64 = raw.slice(BASE64_PREFIX.length, raw.length - BASE64_SUFFIX.length)
    if (b64.length % 4 !== 0 || !STRICT_BASE64_RE.test(b64)) {
      return { ok: false, reason: 'Malformed =?base64?...?= header encoding' }
    }
    try {
      const buf = Buffer.from(b64, 'base64')
      const decoded = new TextDecoder('utf-8', { fatal: true }).decode(buf)
      return { ok: true, value: decoded, encoded: true }
    } catch {
      return { ok: false, reason: 'Invalid UTF-8 inside =?base64?...?= header value' }
    }
  }
  return { ok: true, value: raw, encoded: false }
}

/**
 * 读取 HTTP 请求头（大小写不敏感；多值头视作字符串合并或首个）。
 * @param {Record<string, string | string[] | undefined>} headers
 * @param {string} name
 * @returns {string | undefined}
 */
function getHeader(headers, name) {
  const lower = name.toLowerCase()
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (k.toLowerCase() === lower) {
      if (Array.isArray(v)) return v[0]
      return v
    }
  }
  return undefined
}

/**
 * 发送 JSON 响应。
 * @param {import('node:http').ServerResponse} res
 * @param {number} statusCode
 * @param {unknown} payload
 * @param {Record<string, string>} [extraHeaders]
 */
function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload)
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(body)),
    'cache-control': 'no-store',
    ...extraHeaders,
  })
  res.end(body)
}

/**
 * 从工具 inputSchema 中静态提取所有 `x-mcp-header` 属性路径。
 * @param {Record<string, any> | undefined} schema
 * @param {string[]} [prefix]
 * @param {Array<{ headerSuffix: string, path: string[], type?: string }>} [acc]
 */
function extractDeclaredHeaderParams(schema, prefix = [], acc = []) {
  if (!schema || typeof schema !== 'object') return acc
  const props = schema.properties
  if (!props || typeof props !== 'object') return acc
  for (const [key, propSchema] of Object.entries(props)) {
    if (!propSchema || typeof propSchema !== 'object') continue
    const path = [...prefix, key]
    if (typeof propSchema['x-mcp-header'] === 'string' && propSchema['x-mcp-header'].length > 0) {
      acc.push({
        headerSuffix: propSchema['x-mcp-header'],
        path,
        type: propSchema.type,
      })
    }
    if (propSchema.type === 'object' && propSchema.properties) {
      extractDeclaredHeaderParams(propSchema, path, acc)
    }
  }
  return acc
}

/**
 * 按路径读取对象属性值。
 * @param {Record<string, any> | undefined} obj
 * @param {string[]} path
 */
function getAtPath(obj, path) {
  let cur = obj
  for (const seg of path) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined
    cur = cur[seg]
  }
  return cur
}

/**
 * 归一化参数名用于 `Mcp-Param-{Name}` 匹配（忽略大小写与连字符/下划线差异）。
 * @param {string} name
 */
function normalizeParamKey(name) {
  return String(name).toLowerCase().replace(/[-_]/g, '')
}

/**
 * 比对解码后的 `Mcp-Param-*` 头值与请求体实际参数值（遵循 2026-07-28 数值等价规则）。
 * @param {string} decodedHeader
 * @param {unknown} bodyVal
 * @returns {boolean}
 */
function headerMatchesBodyValue(decodedHeader, bodyVal) {
  if (typeof bodyVal === 'string') {
    return decodedHeader === bodyVal
  }
  if (typeof bodyVal === 'boolean') {
    return decodedHeader === (bodyVal ? 'true' : 'false')
  }
  if (typeof bodyVal === 'number' && Number.isFinite(bodyVal)) {
    if (!/^[-+]?\d+(?:\.\d+)?$/.test(decodedHeader.trim())) return false
    return Number(decodedHeader) === bodyVal
  }
  return false
}

/**
 * 校验 Modern `2026-07-28` 请求的全部标准头与 `Mcp-Param-*` 头体一致性。
 * @param {Record<string, string | string[] | undefined>} headers
 * @param {Record<string, any>} body
 * @returns {{ ok: boolean, message?: string }}
 */
export function validateModernHeaders(headers, body) {
  const versionHeader = getHeader(headers, 'mcp-protocol-version')
  if (!versionHeader) {
    return { ok: false, message: 'Header mismatch: missing required MCP-Protocol-Version header' }
  }

  const metaVersion = body?.params?._meta?.['io.modelcontextprotocol/protocolVersion']
  if (metaVersion !== undefined && metaVersion !== versionHeader) {
    return {
      ok: false,
      message: `Header mismatch: MCP-Protocol-Version '${versionHeader}' does not match body _meta '${String(metaVersion)}'`,
    }
  }

  const methodHeader = getHeader(headers, 'mcp-method')
  if (!methodHeader) {
    return { ok: false, message: 'Header mismatch: missing required Mcp-Method header' }
  }
  if (!isValidHttpHeaderChars(methodHeader) || methodHeader !== body.method) {
    return {
      ok: false,
      message: `Header mismatch: Mcp-Method '${methodHeader}' does not match body method '${String(body.method)}'`,
    }
  }

  const requiresName =
    body.method === 'tools/call' || body.method === 'resources/read' || body.method === 'prompts/get'
  const rawNameHeader = getHeader(headers, 'mcp-name')

  if (requiresName) {
    if (rawNameHeader === undefined) {
      return { ok: false, message: `Header mismatch: missing required Mcp-Name header for ${body.method}` }
    }
    const decoded = decodeMcpHeaderValue(rawNameHeader)
    if (!decoded.ok) {
      return { ok: false, message: `Header mismatch: invalid Mcp-Name header (${decoded.reason})` }
    }
    const expectedName = body.method === 'resources/read' ? body.params?.uri : body.params?.name
    if (typeof expectedName !== 'string' || decoded.value !== expectedName) {
      return {
        ok: false,
        message: `Header mismatch: Mcp-Name '${decoded.value}' does not match body value '${String(expectedName)}'`,
      }
    }
  } else if (rawNameHeader !== undefined) {
    const decoded = decodeMcpHeaderValue(rawNameHeader)
    if (!decoded.ok) {
      return { ok: false, message: `Header mismatch: invalid Mcp-Name header (${decoded.reason})` }
    }
  }

  // 收集所有客户端传入的 Mcp-Param-* 头
  /** @type {Map<string, { headerName: string, suffix: string, raw: string }>} */
  const incomingParamHeaders = new Map()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lower = k.toLowerCase()
    if (!lower.startsWith('mcp-param-')) continue
    const suffix = k.slice('mcp-param-'.length)
    const rawVal = Array.isArray(v) ? v[0] : v
    if (typeof rawVal !== 'string') continue
    incomingParamHeaders.set(lower.slice('mcp-param-'.length), {
      headerName: k,
      suffix,
      raw: rawVal,
    })
  }

  if (body.method === 'tools/call') {
    const tool = typeof body.params?.name === 'string' ? TOOL_BY_NAME.get(body.params.name) : null
    const args =
      body.params?.arguments && typeof body.params.arguments === 'object' ? body.params.arguments : {}
    const declared = tool ? extractDeclaredHeaderParams(tool.inputSchema) : []
    const declaredByLower = new Map(declared.map((d) => [d.headerSuffix.toLowerCase(), d]))

    // 1. 校验所有在 inputSchema 中显式声明 x-mcp-header 的参数
    for (const item of declared) {
      const bodyVal = getAtPath(args, item.path)
      const headerEntry = incomingParamHeaders.get(item.headerSuffix.toLowerCase())
      if (bodyVal === undefined || bodyVal === null) {
        if (headerEntry) {
          return {
            ok: false,
            message: `Header mismatch: Mcp-Param-${item.headerSuffix} sent for omitted/null argument`,
          }
        }
        continue
      }
      if (!headerEntry) {
        return {
          ok: false,
          message: `Header mismatch: missing required Mcp-Param-${item.headerSuffix} header`,
        }
      }
      const decoded = decodeMcpHeaderValue(headerEntry.raw)
      if (!decoded.ok) {
        return {
          ok: false,
          message: `Header mismatch: invalid Mcp-Param-${item.headerSuffix} (${decoded.reason})`,
        }
      }
      if (!headerMatchesBodyValue(decoded.value, bodyVal)) {
        return {
          ok: false,
          message: `Header mismatch: Mcp-Param-${item.headerSuffix} does not match body argument`,
        }
      }
    }

    // 2. 校验客户端发送的任意其他 Mcp-Param-* 头均与 body.params.arguments 严格一致
    for (const [lowerSuffix, entry] of incomingParamHeaders.entries()) {
      if (declaredByLower.has(lowerSuffix)) continue
      const decoded = decodeMcpHeaderValue(entry.raw)
      if (!decoded.ok) {
        return {
          ok: false,
          message: `Header mismatch: invalid ${entry.headerName} (${decoded.reason})`,
        }
      }

      const normTarget = normalizeParamKey(entry.suffix)
      let matchedKey = null
      for (const argKey of Object.keys(args)) {
        if (argKey === entry.suffix || normalizeParamKey(argKey) === normTarget) {
          matchedKey = argKey
          break
        }
      }
      if (!matchedKey || args[matchedKey] === undefined || args[matchedKey] === null) {
        return {
          ok: false,
          message: `Header mismatch: ${entry.headerName} has no matching argument in request body`,
        }
      }
      if (!headerMatchesBodyValue(decoded.value, args[matchedKey])) {
        return {
          ok: false,
          message: `Header mismatch: ${entry.headerName} value '${decoded.value}' does not match body argument '${matchedKey}'`,
        }
      }
    }
  } else if (incomingParamHeaders.size > 0) {
    for (const entry of incomingParamHeaders.values()) {
      const decoded = decodeMcpHeaderValue(entry.raw)
      if (!decoded.ok) {
        return {
          ok: false,
          message: `Header mismatch: invalid ${entry.headerName} (${decoded.reason})`,
        }
      }
    }
  }

  return { ok: true }
}

/**
 * 读取并解析原始 HTTP JSON 请求体（仅当调用方未传入 parsedBody 时使用）。
 * @param {import('node:http').IncomingMessage} req
 * @param {number} maxBytes
 */
async function readJsonBody(req, maxBytes) {
  let total = 0
  const chunks = []
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    total += buf.length
    if (total > maxBytes) {
      throw Object.assign(new Error(`Request body exceeds ${maxBytes} bytes`), { statusCode: 413 })
    }
    chunks.push(buf)
  }
  const text = Buffer.concat(chunks).toString('utf8').trim()
  if (!text) {
    throw Object.assign(new Error('Empty JSON-RPC body'), { statusCode: 400, isParseError: true })
  }
  try {
    return JSON.parse(text)
  } catch {
    throw Object.assign(new Error('Invalid JSON body'), { statusCode: 400, isParseError: true })
  }
}

/**
 * 创建 Dual-Era MCP Streamable HTTP 请求处理器。
 * @param {{
 *   protocol: ReturnType<import('./protocol.mjs').createMcpProtocolEngine>,
 *   allowedOrigins?: string[],
 *   maxBodyBytes?: number,
 *   sseKeepAliveMs?: number,
 * }} options
 */
export function createHttpMcpHandler({
  protocol,
  allowedOrigins = [],
  maxBodyBytes = MAX_HTTP_BODY_BYTES,
  sseKeepAliveMs = DEFAULT_SSE_KEEPALIVE_MS,
}) {
  const allowedOriginSet = new Set(allowedOrigins.map((o) => String(o).trim().toLowerCase()))
  /** @type {Map<string, { id: string, protocolVersion: string, clientCapabilities: Record<string, any>, initialized: boolean }>} */
  const legacySessions = new Map()
  /** @type {Set<() => void>} */
  const activeStreamClosers = new Set()

  /**
   * 校验非空 Origin 头。
   * @param {string | undefined} origin
   * @returns {boolean}
   */
  function isOriginAllowed(origin) {
    if (origin === undefined || origin.trim() === '') return true
    return allowedOriginSet.has(origin.trim().toLowerCase())
  }

  /**
   * 开启 Modern `subscriptions/listen` 单 POST 长响应 SSE 流（无 `Last-Event-ID`，断连即清理）。
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {{
   *   subscriptionId: string | number,
   *   honoredFilter: Record<string, any>,
   *   acknowledgeNotification: Record<string, any>,
   * }} subInfo
   */
  function openSubscriptionsListenStream(req, res, subInfo) {
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    })

    let closed = false
    const writeSseMessage = (msg) => {
      if (closed || res.destroyed || res.writableEnded) return
      try {
        res.write(`data: ${JSON.stringify(msg)}\n\n`)
      } catch {
        cleanup(false)
      }
    }

    const keepAliveTimer =
      sseKeepAliveMs > 0
        ? setInterval(() => {
            if (closed || res.destroyed || res.writableEnded) return
            try {
              res.write(':\n\n')
            } catch {
              cleanup(false)
            }
          }, sseKeepAliveMs)
        : null
    keepAliveTimer?.unref?.()

    let subKey = ''
    const cleanup = (sendFinalResult) => {
      if (closed) return
      closed = true
      if (keepAliveTimer) clearInterval(keepAliveTimer)
      if (subKey) protocol.subscriptions.remove(subKey)
      activeStreamClosers.delete(gracefulClose)
      req.off('close', onDisconnect)
      res.off('close', onDisconnect)

      if (sendFinalResult && !res.destroyed && !res.writableEnded) {
        try {
          const finalMsg = {
            jsonrpc: '2.0',
            id: subInfo.subscriptionId,
            result: {
              resultType: 'complete',
              _meta: buildServerResultMeta({
                'io.modelcontextprotocol/subscriptionId': subInfo.subscriptionId,
              }),
            },
          }
          res.write(`data: ${JSON.stringify(finalMsg)}\n\n`)
          res.end()
        } catch {
          res.destroy()
        }
      } else if (!res.destroyed && !res.writableEnded) {
        try {
          res.end()
        } catch {
          res.destroy()
        }
      }
    }

    const gracefulClose = () => cleanup(true)
    const onDisconnect = () => cleanup(false)

    activeStreamClosers.add(gracefulClose)
    req.on('close', onDisconnect)
    res.on('close', onDisconnect)

    subKey = protocol.subscriptions.add({
      subscriptionId: subInfo.subscriptionId,
      era: 'modern',
      filter: subInfo.honoredFilter,
      send: writeSseMessage,
      close: gracefulClose,
    })

    // 规范要求首条消息必须是 notifications/subscriptions/acknowledged
    writeSseMessage(subInfo.acknowledgeNotification)
  }

  /**
   * 处理单次 `/v2/mcp` HTTP 请求。
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {{
   *   parsedBody?: any,
   *   auth?: { principalId?: string, capabilities?: string[] } | null,
   * }} [opts]
   */
  async function handle(req, res, opts = {}) {
    const method = String(req.method ?? 'GET').toUpperCase()
    const headers = req.headers ?? {}

    // 1. Origin 校验（防 DNS Rebinding）：无效非空 Origin 必返 403 Forbidden
    const origin = getHeader(headers, 'origin')
    if (!isOriginAllowed(origin)) {
      sendJson(
        res,
        403,
        jsonRpcError(undefined, MCP_ERROR_CODES.INVALID_REQUEST, 'Forbidden: invalid Origin header'),
      )
      return
    }

    const versionHeader = getHeader(headers, 'mcp-protocol-version')
    const legacySessionId = getHeader(headers, 'mcp-session-id')

    // 2. 处理非 POST 方法：Modern 一律 405 Method Not Allowed；Legacy 可按需兼容 DELETE 会话关闭
    if (method !== 'POST') {
      const versionCls = versionHeader ? classifyProtocolVersion(versionHeader) : 'unsupported'
      if (
        method === 'DELETE' &&
        versionCls === 'legacy' &&
        legacySessionId &&
        legacySessions.has(legacySessionId)
      ) {
        legacySessions.delete(legacySessionId)
        res.writeHead(204, { 'cache-control': 'no-store' })
        res.end()
        return
      }
      sendJson(
        res,
        405,
        jsonRpcError(
          undefined,
          MCP_ERROR_CODES.INVALID_REQUEST,
          `Method ${method} not allowed; Streamable HTTP MCP requires POST`,
        ),
        { allow: 'POST' },
      )
      return
    }

    // 3. 若带了 MCP-Protocol-Version 且不在支持清单内，立即返 400 + -32022
    if (versionHeader !== undefined) {
      const cls = classifyProtocolVersion(versionHeader)
      if (cls === 'unsupported') {
        sendJson(
          res,
          400,
          jsonRpcError(
            null,
            MCP_ERROR_CODES.UNSUPPORTED_PROTOCOL_VERSION,
            `Unsupported MCP protocol version: ${versionHeader}`,
            {
              requested: versionHeader,
              supported: [...SUPPORTED_VERSIONS],
            },
          ),
        )
        return
      }
    }

    // 4. 解析 JSON-RPC 请求体
    let body = opts.parsedBody
    if (body === undefined) {
      try {
        body = await readJsonBody(req, maxBodyBytes)
      } catch (err) {
        const status = Number(/** @type {any} */ (err)?.statusCode ?? 400)
        const code = /** @type {any} */ (err)?.isParseError
          ? MCP_ERROR_CODES.PARSE_ERROR
          : MCP_ERROR_CODES.INVALID_REQUEST
        sendJson(res, status, jsonRpcError(null, code, err instanceof Error ? err.message : 'Bad request'))
        return
      }
    }

    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      sendJson(
        res,
        400,
        jsonRpcError(null, MCP_ERROR_CODES.INVALID_REQUEST, 'JSON-RPC request body must be a single object'),
      )
      return
    }

    const reqId = body.id
    const bodyMetaVersion = body?.params?._meta?.['io.modelcontextprotocol/protocolVersion']

    // 5. 判定 Modern vs Legacy 时代
    /** @type {'modern' | 'legacy'} */
    let era
    /** @type {string} */
    let effectiveVersion

    if (versionHeader !== undefined) {
      era = classifyProtocolVersion(versionHeader) === 'modern' ? 'modern' : 'legacy'
      effectiveVersion = versionHeader
    } else if (typeof bodyMetaVersion === 'string') {
      const metaCls = classifyProtocolVersion(bodyMetaVersion)
      if (metaCls === 'unsupported') {
        sendJson(
          res,
          400,
          jsonRpcError(
            reqId ?? null,
            MCP_ERROR_CODES.UNSUPPORTED_PROTOCOL_VERSION,
            `Unsupported MCP protocol version: ${bodyMetaVersion}`,
            {
              requested: bodyMetaVersion,
              supported: [...SUPPORTED_VERSIONS],
            },
          ),
        )
        return
      }
      if (metaCls === 'modern') {
        // Modern 请求漏带 MCP-Protocol-Version 头 -> 400 + -32020 HeaderMismatch
        sendJson(
          res,
          400,
          jsonRpcError(
            reqId ?? null,
            MCP_ERROR_CODES.HEADER_MISMATCH,
            'Header mismatch: missing required MCP-Protocol-Version header',
          ),
        )
        return
      }
      era = 'legacy'
      effectiveVersion = bodyMetaVersion
    } else if (
      body.method === 'initialize' ||
      body.method === 'notifications/initialized' ||
      (legacySessionId && legacySessions.has(legacySessionId))
    ) {
      era = 'legacy'
      effectiveVersion =
        (legacySessionId && legacySessions.get(legacySessionId)?.protocolVersion) || DEFAULT_LEGACY_VERSION
    } else if (
      body.method === 'server/discover' ||
      body.method === 'subscriptions/listen' ||
      getHeader(headers, 'mcp-method') !== undefined ||
      getHeader(headers, 'mcp-name') !== undefined
    ) {
      // Modern 风格请求但漏带 MCP-Protocol-Version 头 -> 400 + -32020
      sendJson(
        res,
        400,
        jsonRpcError(
          reqId ?? null,
          MCP_ERROR_CODES.HEADER_MISMATCH,
          'Header mismatch: missing required MCP-Protocol-Version header',
        ),
      )
      return
    } else {
      // 兼容不带头的老版本 2025-03-26 / 2024-11-05 客户端
      era = 'legacy'
      effectiveVersion = DEFAULT_LEGACY_VERSION
    }

    // 6. Modern 强制标准头与 Mcp-Param-* 头体一致性校验
    if (era === 'modern' && body.id !== undefined) {
      const headerValidation = validateModernHeaders(headers, body)
      if (!headerValidation.ok) {
        sendJson(
          res,
          400,
          jsonRpcError(reqId ?? null, MCP_ERROR_CODES.HEADER_MISMATCH, headerValidation.message),
        )
        return
      }
    }

    // 7. 绑定连接中断取消信号
    const abortCtrl = new AbortController()
    const onAbort = () => {
      if (!res.writableEnded) {
        abortCtrl.abort(new Error('HTTP client disconnected'))
      }
    }
    req.on('close', onAbort)
    res.on('close', onAbort)

    // 8. Legacy 会话上下文解析
    let legacySession = null
    let mintedLegacySessionId = null
    if (era === 'legacy') {
      if (body.method === 'initialize') {
        const sid = legacySessionId || `mcp_legacy_${randomUUID()}`
        legacySession = {
          id: sid,
          protocolVersion: DEFAULT_LEGACY_VERSION,
          clientCapabilities: {},
          initialized: false,
        }
        legacySessions.set(sid, legacySession)
        mintedLegacySessionId = sid
      } else if (legacySessionId && legacySessions.has(legacySessionId)) {
        legacySession = legacySessions.get(legacySessionId)
      } else {
        legacySession = {
          id: 'ephemeral-legacy',
          protocolVersion: effectiveVersion,
          clientCapabilities: {},
          initialized: true,
        }
      }
    }

    try {
      const outcome = await protocol.handleMessage(body, {
        era,
        protocolVersion: effectiveVersion,
        principalId: opts.auth?.principalId ?? 'mcp-http',
        principalCapabilities: opts.auth?.capabilities ?? null,
        legacySession,
        signal: abortCtrl.signal,
      })

      req.off('close', onAbort)
      res.off('close', onAbort)

      if (res.destroyed || res.writableEnded) return

      // Modern subscriptions/listen 长 SSE 响应流
      if (outcome.stream === 'subscriptions/listen' && outcome.subscriptionId !== undefined) {
        openSubscriptionsListenStream(req, res, {
          subscriptionId: outcome.subscriptionId,
          honoredFilter: outcome.honoredFilter ?? {},
          acknowledgeNotification: outcome.acknowledgeNotification,
        })
        return
      }

      if (outcome.response === null) {
        res.writeHead(outcome.httpStatus || 202, { 'cache-control': 'no-store' })
        res.end()
        return
      }

      /** @type {Record<string, string>} */
      const responseHeaders = {}
      if (era === 'legacy' && mintedLegacySessionId) {
        responseHeaders['mcp-session-id'] = mintedLegacySessionId
      }

      sendJson(res, outcome.httpStatus || 200, outcome.response, responseHeaders)
    } catch (err) {
      req.off('close', onAbort)
      res.off('close', onAbort)
      if (res.destroyed || res.writableEnded) return
      sendJson(
        res,
        500,
        jsonRpcError(
          reqId ?? null,
          MCP_ERROR_CODES.INTERNAL_ERROR,
          err instanceof Error ? err.message : 'Internal server error',
        ),
      )
    }
  }

  function closeAllStreams() {
    for (const closeFn of [...activeStreamClosers]) {
      try {
        closeFn()
      } catch {
        // ignore
      }
    }
    activeStreamClosers.clear()
  }

  return {
    handle,
    closeAllStreams,
    getActiveStreamCount: () => activeStreamClosers.size,
  }
}
