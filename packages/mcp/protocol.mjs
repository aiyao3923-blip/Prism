/**
 * Spectra v2 Dual-Era MCP JSON-RPC 2.0 协议引擎。
 * - Modern (`2026-07-28`): 无状态、每请求 `_meta`、`server/discover`、`tools/list`（含 ttlMs/cacheScope:'private'）、
 *   `tools/call`（含 resultType:'complete' / MRTR InputRequiredResult）、`subscriptions/listen`、
 *   响应 `_meta['io.modelcontextprotocol/serverInfo']`、未知方法 -32601 (HTTP 404)、不支持版本 -32022 (HTTP 400)。
 * - Legacy (`2025-11-25` / `2025-06-18` / `2025-03-26` / `2024-11-05`): `initialize` / `notifications/initialized` / `ping` /
 *   `tools/list` / `tools/call`（支持客户端 `elicitation/create` 与桌面审批回调）。
 */

import { SpectraError } from '../core/errors.mjs'
import { redactSensitiveText } from '../core/redaction.mjs'
import {
  DEFAULT_LEGACY_VERSION,
  DISCOVER_RESULT,
  INSTRUCTIONS,
  SERVER_INFO,
  SUPPORTED_LEGACY_VERSIONS,
  SUPPORTED_MODERN_VERSIONS,
  SUPPORTED_VERSIONS,
  TOOL_BY_NAME,
  TOOLS,
  TOOLS_CACHE_META,
} from './tools.mjs'

export const MCP_ERROR_CODES = Object.freeze({
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  HEADER_MISMATCH: -32020,
  UNSUPPORTED_PROTOCOL_VERSION: -32022,
})

const MODERN_SET = new Set(SUPPORTED_MODERN_VERSIONS)
const LEGACY_SET = new Set(SUPPORTED_LEGACY_VERSIONS)

/**
 * 判定协议版本归属时代。
 * @param {string | null | undefined} version
 * @returns {'modern' | 'legacy' | 'unsupported'}
 */
export function classifyProtocolVersion(version) {
  if (!version || typeof version !== 'string') return 'unsupported'
  if (MODERN_SET.has(version)) return 'modern'
  if (LEGACY_SET.has(version)) return 'legacy'
  return 'unsupported'
}

/**
 * 构造标准 JSON-RPC 2.0 错误响应对象。
 * @param {string | number | null | undefined} id
 * @param {number} code
 * @param {string} message
 * @param {unknown} [data]
 */
export function jsonRpcError(id, code, message, data = undefined) {
  /** @type {Record<string, unknown>} */
  const err = { code, message }
  if (data !== undefined) err.data = data
  const out = { jsonrpc: '2.0', error: err }
  if (id !== undefined) out.id = id
  return out
}

/**
 * 构造 MCP 2026-07-28 标准响应 `_meta`。
 */
export function buildServerResultMeta(extra = {}) {
  return {
    'io.modelcontextprotocol/serverInfo': SERVER_INFO,
    ...extra,
  }
}

/**
 * 格式化普通或截图工具结果。
 * @param {{ data: any, isScreenshot?: boolean }} outcome
 * @param {'modern' | 'legacy'} era
 */
function formatSuccessToolResult(outcome, era) {
  const value = outcome.data
  let content
  let structuredContent

  const imageData =
    outcome.isScreenshot && value && typeof value === 'object'
      ? typeof value.data === 'string'
        ? value.data
        : typeof value.dataBase64 === 'string'
          ? value.dataBase64
          : null
      : null
  const imageMimeType =
    outcome.isScreenshot && value && typeof value === 'object'
      ? typeof value.mimeType === 'string'
        ? value.mimeType
        : typeof value.format === 'string'
          ? `image/${String(value.format).toLowerCase() === 'jpg' ? 'jpeg' : String(value.format).toLowerCase()}`
          : null
      : null

  if (imageData !== null && imageMimeType !== null) {
    const { data: _data, dataBase64: _dataBase64, ...meta } = value
    content = [
      { type: 'image', data: imageData, mimeType: imageMimeType },
      { type: 'text', text: JSON.stringify(meta) },
    ]
    structuredContent = meta
  } else {
    content = [{ type: 'text', text: JSON.stringify(value ?? {}) }]
    structuredContent = value ?? {}
  }

  if (era === 'modern') {
    return {
      resultType: 'complete',
      content,
      structuredContent,
      _meta: buildServerResultMeta(),
    }
  }
  return {
    content,
    structuredContent,
  }
}

/**
 * 格式化工具执行错误为安全脱敏的 CallToolResult（isError: true）。
 * @param {unknown} err
 * @param {'modern' | 'legacy'} era
 */
function formatErrorToolResult(err, era) {
  const isSpectra = err instanceof SpectraError
  const code = isSpectra
    ? err.code
    : typeof (/** @type {any} */ (err)?.code) === 'string'
      ? /** @type {any} */ (err).code
      : 'SPECTRA_TOOL_ERROR'
  const message = redactSensitiveText(err instanceof Error ? err.message : String(err))
  const detail = {
    code,
    message,
    retryable: isSpectra ? err.retryable : false,
    ...(isSpectra && err.details !== undefined ? { details: err.details } : {}),
    ...(isSpectra && err.requestKey ? { requestKey: err.requestKey } : {}),
    ...(isSpectra && err.suggestedTool ? { suggestedTool: err.suggestedTool } : {}),
  }

  const base = {
    isError: true,
    content: [{ type: 'text', text: JSON.stringify({ error: detail }) }],
    structuredContent: { error: detail },
  }

  if (era === 'modern') {
    return {
      resultType: 'complete',
      ...base,
      _meta: buildServerResultMeta(),
    }
  }
  return base
}

/**
 * MCP 订阅管理器（服务于 Modern `subscriptions/listen` 与 Legacy `tools/list_changed`）。
 */
export class McpSubscriptionManager {
  /** @type {Map<string, { key: string, subscriptionId: string | number, era: 'modern' | 'legacy', filter: { toolsListChanged?: boolean }, send: (msg: any) => void, close?: () => void }>} */
  #subscribers = new Map()
  #seq = 0

  /**
   * @param {{
   *   subscriptionId: string | number,
   *   era?: 'modern' | 'legacy',
   *   filter: { toolsListChanged?: boolean },
   *   send: (msg: any) => void,
   *   close?: () => void,
   * }} sub
   * @returns {string} internal key for unsubscribing
   */
  add({ subscriptionId, era = 'modern', filter, send, close }) {
    this.#seq += 1
    const key = `sub_${this.#seq}_${String(subscriptionId)}`
    this.#subscribers.set(key, {
      key,
      subscriptionId,
      era,
      filter: { ...filter },
      send,
      close,
    })
    return key
  }

  /**
   * @param {string} key
   */
  remove(key) {
    return this.#subscribers.delete(key)
  }

  /**
   * 广播 `notifications/tools/list_changed` 至所有已订阅 `toolsListChanged` 的活跃监听者。
   */
  notifyToolsListChanged() {
    let delivered = 0
    for (const sub of [...this.#subscribers.values()]) {
      if (!sub.filter.toolsListChanged) continue
      try {
        const msg =
          sub.era === 'modern'
            ? {
                jsonrpc: '2.0',
                method: 'notifications/tools/list_changed',
                params: {
                  _meta: {
                    'io.modelcontextprotocol/subscriptionId': sub.subscriptionId,
                  },
                },
              }
            : {
                jsonrpc: '2.0',
                method: 'notifications/tools/list_changed',
              }
        sub.send(msg)
        delivered += 1
      } catch {
        this.#subscribers.delete(sub.key)
      }
    }
    return delivered
  }

  /**
   * 优雅关闭所有活跃订阅流。
   */
  closeAll() {
    for (const sub of [...this.#subscribers.values()]) {
      this.#subscribers.delete(sub.key)
      try {
        sub.close?.()
      } catch {
        // ignore close failure
      }
    }
  }

  get count() {
    return this.#subscribers.size
  }
}

/**
 * 计算服务端实际同意履约的 SubscriptionFilter 子集（仅含服务端支持且客户端显式请求的项）。
 * @param {Record<string, unknown>} requested
 */
export function negotiateSubscriptionFilter(requested) {
  /** @type {{ toolsListChanged?: boolean }} */
  const honored = {}
  if (requested?.toolsListChanged === true) {
    honored.toolsListChanged = true
  }
  return honored
}

/**
 * 创建 Dual-Era MCP JSON-RPC 2.0 协议引擎。
 * @param {{
 *   broker: any,
 *   subscriptions?: McpSubscriptionManager,
 * }} deps
 */
export function createMcpProtocolEngine({ broker, subscriptions = new McpSubscriptionManager() }) {
  /**
   * 处理单条 JSON-RPC 2.0 消息（同时支持 HTTP 与 STDIO 传输层调用）。
   * @param {any} message
   * @param {{
   *   era?: 'modern' | 'legacy' | null,
   *   protocolVersion?: string | null,
   *   principalId?: string,
   *   principalCapabilities?: string[] | null,
   *   legacySession?: { protocolVersion?: string, clientCapabilities?: Record<string, any>, initialized?: boolean } | null,
   *   requestClientElicitation?: ((params: any, signal?: AbortSignal) => Promise<any>) | null,
   *   onCancelRequest?: ((requestId: string | number) => void) | null,
   *   signal?: AbortSignal,
   * }} [context]
   * @returns {Promise<{
   *   httpStatus: number,
   *   response: Record<string, any> | null,
   *   stream?: 'subscriptions/listen',
   *   subscriptionId?: string | number,
   *   honoredFilter?: Record<string, any>,
   *   acknowledgeNotification?: Record<string, any>,
   *   negotiatedVersion?: string,
   * }>}
   */
  async function handleMessage(message, context = {}) {
    if (!message || typeof message !== 'object' || Array.isArray(message)) {
      return {
        httpStatus: 400,
        response: jsonRpcError(null, MCP_ERROR_CODES.INVALID_REQUEST, 'JSON-RPC message must be an object'),
      }
    }

    const { jsonrpc, id, method, params } = message
    const isNotification = id === undefined

    if (jsonrpc !== '2.0' || typeof method !== 'string' || method.length === 0) {
      return {
        httpStatus: 400,
        response: jsonRpcError(
          id ?? null,
          MCP_ERROR_CODES.INVALID_REQUEST,
          'Invalid JSON-RPC 2.0 envelope (requires jsonrpc:"2.0" and string method)',
        ),
      }
    }

    const reqMeta = params && typeof params === 'object' ? params._meta : undefined
    const bodyVersion =
      reqMeta &&
      typeof reqMeta === 'object' &&
      typeof reqMeta['io.modelcontextprotocol/protocolVersion'] === 'string'
        ? reqMeta['io.modelcontextprotocol/protocolVersion']
        : null

    // 版本判定优先级：显式 context.protocolVersion > body _meta > legacySession > initialize 推断
    const explicitVersion = context.protocolVersion ?? bodyVersion
    if (explicitVersion && method !== 'initialize') {
      const cls = classifyProtocolVersion(explicitVersion)
      if (cls === 'unsupported') {
        return {
          httpStatus: 400,
          response: jsonRpcError(
            id ?? null,
            MCP_ERROR_CODES.UNSUPPORTED_PROTOCOL_VERSION,
            `Unsupported MCP protocol version: ${explicitVersion}`,
            {
              requested: explicitVersion,
              supported: [...SUPPORTED_VERSIONS],
            },
          ),
        }
      }
    }

    /** @type {'modern' | 'legacy'} */
    let era
    if (context.era === 'modern' || context.era === 'legacy') {
      era = context.era
    } else if (method === 'initialize' || method === 'notifications/initialized') {
      era = 'legacy'
    } else if (explicitVersion) {
      era = classifyProtocolVersion(explicitVersion) === 'modern' ? 'modern' : 'legacy'
    } else if (context.legacySession?.protocolVersion) {
      era = classifyProtocolVersion(context.legacySession.protocolVersion) === 'modern' ? 'modern' : 'legacy'
    } else {
      era = 'modern'
    }

    // ---------- 通用客户端通知 ----------
    if (method === 'notifications/initialized') {
      if (context.legacySession) {
        context.legacySession.initialized = true
      }
      return { httpStatus: 202, response: null }
    }

    if (method === 'notifications/cancelled') {
      const targetId = params?.requestId
      if (targetId !== undefined) {
        context.onCancelRequest?.(targetId)
      }
      return { httpStatus: 202, response: null }
    }

    // ---------- Legacy initialize 握手 ----------
    if (method === 'initialize') {
      const requested = typeof params?.protocolVersion === 'string' ? params.protocolVersion : null
      const modernDeclared =
        context.era === 'modern' ||
        (explicitVersion && MODERN_SET.has(explicitVersion)) ||
        (requested && MODERN_SET.has(requested))
      if (modernDeclared) {
        const declaredVersion =
          (explicitVersion && MODERN_SET.has(explicitVersion) ? explicitVersion : null) ??
          (requested && MODERN_SET.has(requested) ? requested : null) ??
          SUPPORTED_MODERN_VERSIONS[0]
        return {
          httpStatus: 400,
          response: jsonRpcError(
            id ?? null,
            MCP_ERROR_CODES.UNSUPPORTED_PROTOCOL_VERSION,
            `UnsupportedProtocolVersionError: protocol version ${declaredVersion} uses server/discover instead of deprecated initialize; Legacy initialize requires protocolVersion <= ${SUPPORTED_LEGACY_VERSIONS[0]}`,
            {
              requested: declaredVersion,
              supportedLegacyVersions: [...SUPPORTED_LEGACY_VERSIONS],
              supported: [...SUPPORTED_VERSIONS],
              recommendedMethod: 'server/discover',
            },
          ),
        }
      }

      let negotiated = SUPPORTED_LEGACY_VERSIONS[0] // '2025-11-25'
      if (requested && LEGACY_SET.has(requested)) {
        negotiated = requested
      } else if (!requested) {
        negotiated = DEFAULT_LEGACY_VERSION
      }

      if (context.legacySession) {
        context.legacySession.protocolVersion = negotiated
        context.legacySession.clientCapabilities =
          params?.capabilities && typeof params.capabilities === 'object' ? params.capabilities : {}
      }

      return {
        httpStatus: 200,
        negotiatedVersion: negotiated,
        response: {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: negotiated,
            capabilities: { tools: { listChanged: true } },
            serverInfo: SERVER_INFO,
            instructions: INSTRUCTIONS,
          },
        },
      }
    }

    // ---------- server/discover (Modern 必选，Legacy 兼容) ----------
    if (method === 'server/discover') {
      return {
        httpStatus: 200,
        response: {
          jsonrpc: '2.0',
          id,
          result: {
            ...DISCOVER_RESULT,
            _meta: buildServerResultMeta(),
          },
        },
      }
    }

    // ---------- ping ----------
    if (method === 'ping') {
      return {
        httpStatus: 200,
        response: {
          jsonrpc: '2.0',
          id,
          result: era === 'modern' ? { resultType: 'complete', _meta: buildServerResultMeta() } : {},
        },
      }
    }

    // ---------- tools/list ----------
    if (method === 'tools/list') {
      const result =
        era === 'modern'
          ? {
              resultType: 'complete',
              tools: TOOLS,
              ttlMs: TOOLS_CACHE_META.ttlMs,
              cacheScope: TOOLS_CACHE_META.cacheScope,
              _meta: buildServerResultMeta(),
            }
          : {
              tools: TOOLS,
            }
      return {
        httpStatus: 200,
        response: {
          jsonrpc: '2.0',
          id,
          result,
        },
      }
    }

    // ---------- subscriptions/listen (Modern 2026-07-28) ----------
    if (method === 'subscriptions/listen') {
      if (id === undefined) {
        return {
          httpStatus: 400,
          response: jsonRpcError(
            null,
            MCP_ERROR_CODES.INVALID_REQUEST,
            'subscriptions/listen requires a request id',
          ),
        }
      }
      if (
        !params ||
        typeof params !== 'object' ||
        !params.notifications ||
        typeof params.notifications !== 'object'
      ) {
        return {
          httpStatus: 400,
          response: jsonRpcError(
            id,
            MCP_ERROR_CODES.INVALID_PARAMS,
            'subscriptions/listen requires params.notifications object',
          ),
        }
      }
      const honoredFilter = negotiateSubscriptionFilter(params.notifications)
      return {
        httpStatus: 200,
        stream: 'subscriptions/listen',
        subscriptionId: id,
        honoredFilter,
        acknowledgeNotification: {
          jsonrpc: '2.0',
          method: 'notifications/subscriptions/acknowledged',
          params: {
            notifications: honoredFilter,
            _meta: {
              'io.modelcontextprotocol/subscriptionId': id,
            },
          },
        },
        response: null,
      }
    }

    // ---------- tools/call ----------
    if (method === 'tools/call') {
      const toolName = params?.name
      if (typeof toolName !== 'string' || toolName.length === 0) {
        return {
          httpStatus: 400,
          response: jsonRpcError(
            id ?? null,
            MCP_ERROR_CODES.INVALID_PARAMS,
            'tools/call requires params.name',
          ),
        }
      }
      if (!TOOL_BY_NAME.has(toolName)) {
        return {
          httpStatus: 200,
          response: jsonRpcError(id ?? null, MCP_ERROR_CODES.INVALID_PARAMS, `Tool not found: ${toolName}`),
        }
      }

      const clientCapabilities =
        era === 'modern'
          ? (reqMeta?.['io.modelcontextprotocol/clientCapabilities'] ?? {})
          : (context.legacySession?.clientCapabilities ?? {})

      try {
        const outcome = await broker.callTool({
          name: toolName,
          arguments: params?.arguments ?? {},
          principalId: context.principalId ?? 'mcp-client',
          principalCapabilities: context.principalCapabilities ?? null,
          protocolEra: era,
          requestState: typeof params?.requestState === 'string' ? params.requestState : null,
          inputResponses:
            params?.inputResponses && typeof params.inputResponses === 'object'
              ? params.inputResponses
              : null,
          clientCapabilities,
          requestClientElicitation: context.requestClientElicitation ?? null,
          signal: context.signal,
        })

        if (outcome.type === 'input_required') {
          return {
            httpStatus: 200,
            response: {
              jsonrpc: '2.0',
              id,
              result: {
                ...outcome.inputRequired,
                _meta: buildServerResultMeta(),
              },
            },
          }
        }

        return {
          httpStatus: 200,
          response: {
            jsonrpc: '2.0',
            id,
            result: formatSuccessToolResult(outcome, era),
          },
        }
      } catch (err) {
        return {
          httpStatus: 200,
          response: {
            jsonrpc: '2.0',
            id,
            result: formatErrorToolResult(err, era),
          },
        }
      }
    }

    // ---------- 未知通知静默接受 / 未知 RPC 方法返回 404 + -32601 ----------
    if (isNotification) {
      return { httpStatus: 202, response: null }
    }

    return {
      httpStatus: 404,
      response: jsonRpcError(id, MCP_ERROR_CODES.METHOD_NOT_FOUND, `Method not found: ${method}`),
    }
  }

  return {
    subscriptions,
    handleMessage,
    notifyToolsListChanged: () => subscriptions.notifyToolsListChanged(),
  }
}
