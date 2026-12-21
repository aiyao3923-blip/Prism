/**
 * Spectra v2 调度工作流执行器（WorkflowRunner）与 R2-05 SSRF 硬防护。
 * - 支持 4 类受控任务：launch / close / action_pipeline / agent_hook
 * - R2-05 SSRF 硬防护：isSafeWebhookUrl 仅允许 https（测试可显式 allowHttpLocalhost），
 *   严格阻断 localhost / 127.* / 10.* / 172.16-31.* / 192.168.* / 169.254.* / 0.0.0.0 /
 *   [::1] / fc00::/7 / fe80::/10 及 IPv4-mapped IPv6 内网与云元数据段。
 * - agent_hook 严禁任何 Shell / exec / cmd 命令执行，仅允许受限 internal_actions（强制 Capability 校验）
 *   与显式白名单 webhook（带超时、禁止 3xx 重定向跳转与响应脱敏）。
 */

import { isIP } from 'node:net'
import { ForbiddenError, ServiceUnavailableError, SpectraError, ValidationError } from '../core/errors.mjs'
import { redactObject, redactSensitiveText, safeErrorText } from '../core/redaction.mjs'

const FORBIDDEN_HOOK_KEYS = new Set([
  'shell',
  'exec',
  'cmd',
  'command',
  'commands',
  'spawn',
  'script',
  'bash',
  'sh',
  'powershell',
  'pwsh',
  'eval',
  'code',
])

const FORBIDDEN_HOOK_TYPES = new Set(['shell', 'exec', 'cmd', 'command', 'spawn', 'script', 'eval'])

const ALLOWED_PIPELINE_STEPS = new Set([
  'navigate',
  'snapshot',
  'click',
  'type',
  'wait',
  'extract',
  'screenshot',
  'close',
])

const DEFAULT_INTERNAL_ACTIONS = new Set([
  'profile.launch',
  'profile.close',
  'profile.status',
  'profile.proxy_check',
  'page.navigate',
  'page.snapshot',
  'page.extract',
  'page.screenshot',
])

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
])

const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa']
const MAX_WEBHOOK_RESPONSE_BYTES = 64 * 1024
const DEFAULT_WEBHOOK_TIMEOUT_MS = 15_000

/**
 * 规范化主机名（去方括号、小写、去尾点）。
 * @param {string} raw
 * @returns {string}
 */
function normalizeHost(raw) {
  let s = String(raw ?? '')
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
 * 判断 IPv4 地址（四个 0..255 字节）是否落入内网、环回、链路本地、元数据、组播或保留段。
 * @param {number} a
 * @param {number} b
 * @param {number} c
 * @param {number} d
 * @returns {boolean}
 */
function isBlockedIpv4Octets(a, b, c, d) {
  if (
    !Number.isInteger(a) ||
    !Number.isInteger(b) ||
    !Number.isInteger(c) ||
    !Number.isInteger(d) ||
    a < 0 ||
    a > 255 ||
    b < 0 ||
    b > 255 ||
    c < 0 ||
    c > 255 ||
    d < 0 ||
    d > 255
  ) {
    return true
  }
  if (a === 0) return true // 0.0.0.0/8
  if (a === 10) return true // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true // TEST-NET-1
  if (a === 192 && b === 168) return true // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true // 198.18.0.0/15 benchmark
  if (a >= 224) return true // multicast 224.0.0.0/4 & reserved/broadcast 240.0.0.0/4
  return false
}

/**
 * 解析标准点分 IPv4 字符串为 4 字节数组；非 IPv4 返回 null。
 * @param {string} host
 * @returns {[number, number, number, number] | null}
 */
function parseIpv4(host) {
  const parts = host.split('.')
  if (parts.length !== 4) return null
  const octets = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const n = Number.parseInt(part, 10)
    if (n < 0 || n > 255) return null
    octets.push(n)
  }
  return /** @type {[number, number, number, number]} */ (octets)
}

/**
 * 将 IPv6 地址展开为 8 个 16-bit 分组（处理 `::` 压缩和末尾嵌入 IPv4）。
 * @param {string} rawHost
 * @returns {number[] | null}
 */
function parseIpv6Groups(rawHost) {
  let host = rawHost.toLowerCase()
  const zoneIdx = host.indexOf('%')
  if (zoneIdx >= 0) host = host.slice(0, zoneIdx)

  // 处理尾部嵌入 IPv4（如 ::ffff:127.0.0.1）
  const lastColon = host.lastIndexOf(':')
  if (lastColon >= 0 && host.slice(lastColon + 1).includes('.')) {
    const ipv4Part = host.slice(lastColon + 1)
    const octets = parseIpv4(ipv4Part)
    if (!octets) return null
    const hi = ((octets[0] << 8) | octets[1]).toString(16)
    const lo = ((octets[2] << 8) | octets[3]).toString(16)
    host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`
  }

  const dblParts = host.split('::')
  if (dblParts.length > 2) return null

  const parseSide = (side) => {
    if (!side) return []
    const tokens = side.split(':')
    const nums = []
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null
      nums.push(Number.parseInt(tok, 16))
    }
    return nums
  }

  const left = parseSide(dblParts[0])
  if (!left) return null

  if (dblParts.length === 1) {
    return left.length === 8 ? left : null
  }

  const right = parseSide(dblParts[1])
  if (!right) return null
  const missing = 8 - (left.length + right.length)
  if (missing < 1) return null
  return [...left, ...new Array(missing).fill(0), ...right]
}

/**
 * 判断 IPv6 地址是否落入环回、未指定、ULA（fc00::/7）、链路本地（fe80::/10）、组播或内网 IPv4-mapped 段。
 * @param {string} host
 * @returns {boolean}
 */
function isBlockedIpv6(host) {
  const groups = parseIpv6Groups(host)
  if (!groups) return true

  const allZero = groups.every((g) => g === 0)
  if (allZero) return true // :: unspecified

  const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1
  if (isLoopback) return true // ::1 loopback

  const first = groups[0]
  if ((first & 0xfe00) === 0xfc00) return true // fc00::/7 unique local address
  if ((first & 0xffc0) === 0xfe80) return true // fe80::/10 link-local
  if ((first & 0xff00) === 0xff00) return true // ff00::/8 multicast
  if ((first & 0xffc0) === 0xfec0) return true // fec0::/10 deprecated site-local

  // IPv4-mapped IPv6 (::ffff:a.b.c.d / ::ffff:xxxx:yyyy) 或 IPv4-compatible (::a.b.c.d)
  const isIpv4Mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    (groups[5] === 0xffff || groups[5] === 0)
  if (isIpv4Mapped) {
    const a = (groups[6] >> 8) & 0xff
    const b = groups[6] & 0xff
    const c = (groups[7] >> 8) & 0xff
    const d = groups[7] & 0xff
    if (isBlockedIpv4Octets(a, b, c, d)) return true
  }

  // 6to4 (2002::/16) 内嵌 IPv4
  if (first === 0x2002) {
    const a = (groups[1] >> 8) & 0xff
    const b = groups[1] & 0xff
    const c = (groups[2] >> 8) & 0xff
    const d = groups[2] & 0xff
    if (isBlockedIpv4Octets(a, b, c, d)) return true
  }

  return false
}

/**
 * 匹配主机名是否在白名单规则列表中（支持精确主机名或 `*.example.com` 通配）。
 * @param {string} hostname
 * @param {string[]} allowedHosts
 * @returns {boolean}
 */
function matchesAllowedHost(hostname, allowedHosts) {
  const host = normalizeHost(hostname)
  for (const rawRule of allowedHosts) {
    const rule = normalizeHost(rawRule)
    if (!rule) continue
    if (rule.startsWith('*.')) {
      const base = rule.slice(2)
      if (base && host.length > base.length + 1 && host.endsWith(`.${base}`)) {
        return true
      }
    } else if (host === rule) {
      return true
    }
  }
  return false
}

/**
 * 判断主机是否为本机回环地址（仅用于测试显式 allowHttpLocalhost 场景）。
 * @param {string} host
 * @returns {boolean}
 */
function isLocalhostHost(host) {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1'
}

/**
 * R2-05 SSRF 硬防护校验：
 * - 仅允许 `https:`（仅当 `allowHttpLocalhost: true` 时放行本地回环 `http:` 用于测试）
 * - 严格禁止内网、环回、链路本地、云元数据 IPv4/IPv6 与局域网域名
 * - 当 `allowedHosts` 非空时强制校验目标主机命中白名单
 *
 * @param {unknown} urlStr
 * @param {{ allowedHosts?: string[], allowHttpLocalhost?: boolean }} [options]
 * @returns {boolean}
 */
export function isSafeWebhookUrl(urlStr, { allowedHosts = [], allowHttpLocalhost = false } = {}) {
  if (typeof urlStr !== 'string' || !urlStr.trim()) return false

  let parsed
  try {
    parsed = new URL(urlStr.trim())
  } catch {
    return false
  }

  if (parsed.username || parsed.password) {
    return false
  }

  const protocol = parsed.protocol.toLowerCase()
  const host = normalizeHost(parsed.hostname)
  if (!host) return false

  const normalizedAllowlist = Array.isArray(allowedHosts)
    ? allowedHosts.filter((h) => typeof h === 'string' && h.trim().length > 0)
    : []

  if (allowHttpLocalhost && (protocol === 'http:' || protocol === 'https:') && isLocalhostHost(host)) {
    if (normalizedAllowlist.length > 0 && !matchesAllowedHost(host, normalizedAllowlist)) {
      return false
    }
    return true
  }

  if (protocol !== 'https:') {
    return false
  }

  if (BLOCKED_HOSTNAMES.has(host)) {
    return false
  }
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) return false
  }

  const ipVersion = isIP(host)
  if (ipVersion === 4) {
    const octets = parseIpv4(host)
    if (!octets || isBlockedIpv4Octets(octets[0], octets[1], octets[2], octets[3])) {
      return false
    }
  } else if (ipVersion === 6 || host.includes(':')) {
    if (isBlockedIpv6(host)) {
      return false
    }
  } else if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    // 阻断未归一化的纯整数/十六进制 IP 绕过
    return false
  }

  if (normalizedAllowlist.length > 0 && !matchesAllowedHost(host, normalizedAllowlist)) {
    return false
  }

  return true
}

/**
 * 构造可被 AbortSignal 中断的轻量延迟。
 * @param {number} ms
 * @param {AbortSignal} [signal]
 * @returns {Promise<void>}
 */
function sleepWithSignal(ms, signal) {
  if (signal?.aborted) {
    const err = new Error('Operation aborted')
    err.name = 'AbortError'
    return Promise.reject(err)
  }
  const safeMs = Math.max(0, Math.min(600_000, Number(ms) || 0))
  if (safeMs === 0) return Promise.resolve()

  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer)
      const err = new Error('Operation aborted')
      err.name = 'AbortError'
      reject(err)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, safeMs)
    timer.unref?.()
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

/**
 * 校验当前 AbortSignal，若已中止则立即抛出 AbortError。
 * @param {AbortSignal | undefined} signal
 */
function assertNotAborted(signal) {
  if (!signal?.aborted) return
  if (signal.reason instanceof Error) throw signal.reason
  const err = new Error(typeof signal.reason === 'string' ? signal.reason : 'Workflow aborted')
  err.name = 'AbortError'
  throw err
}

/**
 * 深度扫描 agent_hook 载荷是否包含任何被禁止的 shell / exec / cmd 字段。
 * @param {unknown} payload
 * @param {number} [depth]
 */
function assertNoForbiddenShellPayload(payload, depth = 0) {
  if (depth > 8 || payload === null || payload === undefined || typeof payload !== 'object') return

  if (Array.isArray(payload)) {
    for (const item of payload) {
      assertNoForbiddenShellPayload(item, depth + 1)
    }
    return
  }

  const obj = /** @type {Record<string, unknown>} */ (payload)
  for (const [key, value] of Object.entries(obj)) {
    const loweredKey = key.trim().toLowerCase()
    if (FORBIDDEN_HOOK_KEYS.has(loweredKey)) {
      throw new ForbiddenError(`agent_hook 严禁任意 Shell / 命令执行字段: "${key}"`, {
        details: { reasonCode: 'FORBIDDEN_SHELL_HOOK', field: key },
      })
    }
    if (loweredKey === 'hooktype' || loweredKey === 'type' || loweredKey === 'kind') {
      const loweredVal = String(value ?? '')
        .trim()
        .toLowerCase()
      if (FORBIDDEN_HOOK_TYPES.has(loweredVal)) {
        throw new ForbiddenError(`agent_hook 严禁执行受限类型: "${value}"`, {
          details: { reasonCode: 'FORBIDDEN_SHELL_HOOK', hookType: loweredVal },
        })
      }
    }
    if (value && typeof value === 'object') {
      assertNoForbiddenShellPayload(value, depth + 1)
    }
  }
}

/**
 * 调用 checkPermission 并统一解析布尔或 `{ allowed, reason }` 响应。
 * @param {Function | undefined} checkPermission
 * @param {Record<string, unknown>} request
 * @param {{ required?: boolean }} [opts]
 */
async function enforcePermission(checkPermission, request, { required = false } = {}) {
  if (typeof checkPermission !== 'function') {
    if (required) {
      throw new ForbiddenError('执行受控内部动作前必须通过权限校验器（checkPermission 未配置）', {
        details: { reasonCode: 'PERMISSION_CHECKER_REQUIRED' },
      })
    }
    return
  }
  const decision = await checkPermission(request)
  const allowed =
    typeof decision === 'boolean'
      ? decision
      : Boolean(decision && typeof decision === 'object' && decision.allowed === true)
  if (!allowed) {
    const reason =
      decision && typeof decision === 'object' && typeof decision.reason === 'string'
        ? decision.reason
        : 'Capability permission denied'
    throw new ForbiddenError(reason, {
      details: {
        reasonCode: 'PERMISSION_DENIED',
        action: request.action ?? request.stepType ?? request.hookType,
      },
    })
  }
}

/**
 * 读取有界长度的响应文本并脱敏。
 * @param {Response} response
 * @returns {Promise<string>}
 */
async function readBoundedRedactedText(response) {
  if (typeof response.text !== 'function') return ''
  const raw = await response.text()
  const truncated =
    raw.length > MAX_WEBHOOK_RESPONSE_BYTES
      ? `${raw.slice(0, MAX_WEBHOOK_RESPONSE_BYTES)}...[truncated]`
      : raw
  return redactSensitiveText(truncated)
}

/**
 * 创建 Spectra v2 调度工作流执行器。
 * @param {{
 *   browserPool?: Record<string, any> | null,
 *   pageDriver?: Record<string, any> | null,
 *   fetchImpl?: typeof globalThis.fetch,
 *   checkPermission?: (req: Record<string, any>) => boolean | { allowed: boolean, reason?: string } | Promise<boolean | { allowed: boolean, reason?: string }>,
 *   allowedWebhookHosts?: string[],
 *   allowHttpLocalhost?: boolean,
 *   internalActions?: Record<string, (ctx: Record<string, any>) => unknown | Promise<unknown>>,
 *   webhookTimeoutMs?: number,
 * }} [deps]
 */
export function createWorkflowRunner({
  browserPool = null,
  pageDriver = null,
  fetchImpl = globalThis.fetch,
  checkPermission = undefined,
  allowedWebhookHosts = [],
  allowHttpLocalhost = false,
  internalActions = {},
  webhookTimeoutMs = DEFAULT_WEBHOOK_TIMEOUT_MS,
} = {}) {
  const configuredWebhookHosts = Array.isArray(allowedWebhookHosts)
    ? allowedWebhookHosts.filter((h) => typeof h === 'string' && h.trim().length > 0)
    : []

  /**
   * 执行单步 action_pipeline 动作。
   * @param {string} profileId
   * @param {Record<string, any>} step
   * @param {{ signal?: AbortSignal, task: Record<string, any>, run: Record<string, any> }} ctx
   */
  async function executePipelineStep(profileId, step, ctx) {
    const stepType = String(step?.type ?? step?.action ?? '')
      .trim()
      .toLowerCase()
    if (!ALLOWED_PIPELINE_STEPS.has(stepType)) {
      throw new ValidationError(`不支持的 action_pipeline 步骤类型: "${stepType}"`, {
        details: { reasonCode: 'INVALID_PIPELINE_STEP', stepType },
      })
    }

    assertNotAborted(ctx.signal)

    await enforcePermission(checkPermission, {
      profileId,
      taskId: ctx.task.id,
      runId: ctx.run.id,
      taskKind: 'action_pipeline',
      stepType,
      action: stepType,
      capability: stepType === 'navigate' || stepType === 'click' || stepType === 'type' ? 'write' : 'read',
      url: typeof step.url === 'string' ? step.url : undefined,
      step,
    })

    if (stepType === 'wait') {
      if (typeof pageDriver?.wait === 'function' && (step.selector || step.condition || step.text)) {
        return pageDriver.wait(profileId, step, { signal: ctx.signal })
      }
      const durationMs = Number(step.ms ?? step.durationMs ?? 500)
      await sleepWithSignal(durationMs, ctx.signal)
      return { waitedMs: Math.max(0, durationMs) }
    }

    if (stepType === 'close') {
      if (!browserPool || typeof browserPool.close !== 'function') {
        throw new ServiceUnavailableError('browserPool 未配置，无法执行 close 步骤')
      }
      return browserPool.close(profileId, {
        ...(step.graceMs !== undefined ? { graceMs: step.graceMs } : {}),
        signal: ctx.signal,
      })
    }

    if (!pageDriver || typeof pageDriver[stepType] !== 'function') {
      throw new ServiceUnavailableError(`pageDriver 未实现步骤处理器: ${stepType}`, {
        details: { reasonCode: 'PAGE_DRIVER_UNAVAILABLE', stepType },
      })
    }

    return pageDriver[stepType](profileId, step, { signal: ctx.signal })
  }

  /**
   * 执行受限内部动作白名单（internal_actions）。
   * @param {string} profileId
   * @param {Record<string, any>} payload
   * @param {{ signal?: AbortSignal, task: Record<string, any>, run: Record<string, any> }} ctx
   */
  async function executeInternalActionsHook(profileId, payload, ctx) {
    const actionsList = Array.isArray(payload.actions)
      ? payload.actions
      : payload.action
        ? [{ action: payload.action, params: payload.params ?? {}, capability: payload.capability }]
        : []

    if (actionsList.length === 0) {
      throw new ValidationError('internal_actions 钩子必须提供 action 或非空 actions 数组')
    }

    const results = []
    for (const entry of actionsList) {
      assertNotAborted(ctx.signal)
      const actionName = String(typeof entry === 'string' ? entry : (entry?.action ?? '')).trim()
      const params =
        entry && typeof entry === 'object' && entry.params && typeof entry.params === 'object'
          ? entry.params
          : {}
      const customHandler =
        Object.hasOwn(internalActions, actionName) && typeof internalActions[actionName] === 'function'
          ? internalActions[actionName]
          : null

      if (!customHandler && !DEFAULT_INTERNAL_ACTIONS.has(actionName)) {
        throw new ForbiddenError(`internal_actions 不允许未授权动作: "${actionName}"`, {
          details: { reasonCode: 'DISALLOWED_INTERNAL_ACTION', action: actionName },
        })
      }

      const capability =
        (entry && typeof entry === 'object' && typeof entry.capability === 'string' && entry.capability) ||
        (actionName.endsWith('.status') || actionName.endsWith('.snapshot') || actionName.endsWith('.extract')
          ? 'read'
          : 'write')

      // 强制经过 checkPermission 校验 Capability
      await enforcePermission(
        checkPermission,
        {
          profileId,
          taskId: ctx.task.id,
          runId: ctx.run.id,
          taskKind: 'agent_hook',
          hookType: 'internal_actions',
          action: actionName,
          capability,
          params,
        },
        { required: true },
      )

      let output
      if (customHandler) {
        output = await customHandler({
          profileId,
          params,
          signal: ctx.signal,
          task: ctx.task,
          run: ctx.run,
        })
      } else if (actionName === 'profile.launch') {
        if (!browserPool?.launch) throw new ServiceUnavailableError('browserPool.launch 不可用')
        output = await browserPool.launch(profileId, { ...params, signal: ctx.signal })
      } else if (actionName === 'profile.close') {
        if (!browserPool?.close) throw new ServiceUnavailableError('browserPool.close 不可用')
        output = await browserPool.close(profileId, { ...params, signal: ctx.signal })
      } else if (actionName === 'profile.status') {
        if (!browserPool?.status) throw new ServiceUnavailableError('browserPool.status 不可用')
        output = await browserPool.status(profileId)
      } else if (actionName === 'profile.proxy_check') {
        if (!browserPool?.checkProxy) throw new ServiceUnavailableError('browserPool.checkProxy 不可用')
        output = await browserPool.checkProxy(profileId, params)
      } else if (actionName.startsWith('page.')) {
        const method = actionName.slice('page.'.length)
        if (!pageDriver || typeof pageDriver[method] !== 'function') {
          throw new ServiceUnavailableError(`pageDriver.${method} 不可用`)
        }
        output = await pageDriver[method](profileId, params, { signal: ctx.signal })
      }

      results.push({
        action: actionName,
        ok: true,
        output: redactObject(output ?? null),
      })
    }

    return {
      hookType: 'internal_actions',
      executed: results.length,
      results,
    }
  }

  /**
   * 执行显式白名单 Webhook（带 SSRF 硬校验、超时控制、禁止重定向与响应脱敏）。
   * @param {string} profileId
   * @param {Record<string, any>} payload
   * @param {{ signal?: AbortSignal, task: Record<string, any>, run: Record<string, any> }} ctx
   */
  async function executeWebhookHook(profileId, payload, ctx) {
    const url = String(payload.url ?? '').trim()
    if (!url) {
      throw new ValidationError('webhook 钩子缺少必填字段 url')
    }

    // 显式白名单硬要求：未配置任何允许主机时一律拒绝，防止开放 SSRF
    if (configuredWebhookHosts.length === 0) {
      throw new ForbiddenError('webhook 目标主机未配置显式白名单，已拒绝请求', {
        details: { reasonCode: 'WEBHOOK_ALLOWLIST_EMPTY' },
      })
    }

    if (
      !isSafeWebhookUrl(url, {
        allowedHosts: configuredWebhookHosts,
        allowHttpLocalhost,
      })
    ) {
      throw new ForbiddenError('webhook URL 未通过 SSRF 安全校验或不在显式白名单内', {
        details: { reasonCode: 'UNSAFE_WEBHOOK_URL' },
      })
    }

    if (typeof checkPermission === 'function') {
      await enforcePermission(checkPermission, {
        profileId,
        taskId: ctx.task.id,
        runId: ctx.run.id,
        taskKind: 'agent_hook',
        hookType: 'webhook',
        action: 'webhook.send',
        capability: 'webhook',
        url,
      })
    }

    if (typeof fetchImpl !== 'function') {
      throw new ServiceUnavailableError('fetch 实现不可用，无法发送 webhook')
    }

    const method = String(payload.method ?? 'POST')
      .trim()
      .toUpperCase()
    if (!['POST', 'PUT', 'PATCH', 'GET'].includes(method)) {
      throw new ValidationError(`不支持的 webhook HTTP 方法: ${method}`)
    }

    const timeoutMs = Math.max(
      500,
      Math.min(60_000, Number(payload.timeoutMs ?? webhookTimeoutMs) || DEFAULT_WEBHOOK_TIMEOUT_MS),
    )

    const timeoutController = new AbortController()
    const onParentAbort = () => timeoutController.abort(ctx.signal?.reason)
    if (ctx.signal) {
      if (ctx.signal.aborted) {
        timeoutController.abort(ctx.signal.reason)
      } else {
        ctx.signal.addEventListener('abort', onParentAbort, { once: true })
      }
    }
    const timer = setTimeout(() => {
      const err = new Error(`Webhook request timed out after ${timeoutMs}ms`)
      err.name = 'TimeoutError'
      timeoutController.abort(err)
    }, timeoutMs)
    timer.unref?.()

    try {
      const headers = {
        'content-type': 'application/json',
        'user-agent': 'Spectra-Scheduler/2.0',
        ...(payload.headers && typeof payload.headers === 'object' ? payload.headers : {}),
      }

      const bodyPayload =
        method === 'GET'
          ? undefined
          : JSON.stringify(
              payload.body !== undefined
                ? payload.body
                : {
                    taskId: ctx.task.id,
                    runId: ctx.run.id,
                    profileId,
                    attempt: ctx.run.attempt,
                    triggeredAt: new Date().toISOString(),
                  },
            )

      const response = await fetchImpl(url, {
        method,
        headers,
        body: bodyPayload,
        redirect: 'error',
        signal: timeoutController.signal,
      })

      const bodyText = await readBoundedRedactedText(response)
      if (!response.ok) {
        const retryable = response.status === 429 || response.status >= 500
        throw new SpectraError('WEBHOOK_HTTP_ERROR', `Webhook 返回异常状态码 HTTP ${response.status}`, {
          status: 502,
          retryable,
          details: {
            httpStatus: response.status,
            responseSnippet: bodyText.slice(0, 512),
          },
        })
      }

      return {
        hookType: 'webhook',
        ok: true,
        httpStatus: response.status,
        body: bodyText.slice(0, 2048),
      }
    } finally {
      clearTimeout(timer)
      ctx.signal?.removeEventListener('abort', onParentAbort)
    }
  }

  /**
   * 统一执行单个调度任务运行实例。
   * @param {{
   *   task: Record<string, any>,
   *   run: Record<string, any>,
   *   signal?: AbortSignal,
   *   appendStepLog?: (entry: Record<string, any>) => void,
   *   onStepProgress?: (nextStepIdx: number) => void | Promise<void>,
   * }} params
   */
  async function execute({ task, run, signal, appendStepLog, onStepProgress }) {
    assertNotAborted(signal)

    const profileId = String(task.profileId ?? run.profileId ?? '')
    const payload = task.payload && typeof task.payload === 'object' ? task.payload : {}
    let taskKind = String(task.taskKind ?? '')
      .trim()
      .toLowerCase()

    // 兼容从旧数据迁移而来的 profile_action 任务
    if (taskKind === 'profile_action') {
      const legacyAction = String(payload.action ?? '')
        .trim()
        .toLowerCase()
      if (legacyAction === 'launch' || legacyAction === 'close') {
        taskKind = legacyAction
      }
    }

    if (taskKind === 'launch') {
      if (!browserPool || typeof browserPool.launch !== 'function') {
        throw new ServiceUnavailableError('browserPool 未配置，无法执行 launch 任务')
      }
      await enforcePermission(checkPermission, {
        profileId,
        taskId: task.id,
        runId: run.id,
        taskKind: 'launch',
        action: 'launch',
        capability: 'write',
      })
      assertNotAborted(signal)
      const res = await browserPool.launch(profileId, { ...payload, signal })
      return redactObject({ taskKind: 'launch', profileId, result: res ?? { launched: true } })
    }

    if (taskKind === 'close') {
      if (!browserPool || typeof browserPool.close !== 'function') {
        throw new ServiceUnavailableError('browserPool 未配置，无法执行 close 任务')
      }
      await enforcePermission(checkPermission, {
        profileId,
        taskId: task.id,
        runId: run.id,
        taskKind: 'close',
        action: 'close',
        capability: 'write',
      })
      assertNotAborted(signal)
      const res = await browserPool.close(profileId, { ...payload, signal })
      return redactObject({ taskKind: 'close', profileId, result: res ?? { closed: true } })
    }

    if (taskKind === 'action_pipeline') {
      const steps = Array.isArray(payload.steps) ? payload.steps : []
      if (steps.length === 0) {
        throw new ValidationError('action_pipeline 任务缺少非空 payload.steps 数组')
      }

      const startIdx = Math.max(0, Number(run.currentStepIdx ?? 0))
      const stepOutputs = []

      for (let i = startIdx; i < steps.length; i += 1) {
        assertNotAborted(signal)
        const step = steps[i] ?? {}
        const stepId = String(step.id ?? `step-${i}`)
        const stepType = String(step.type ?? step.action ?? 'unknown')
          .trim()
          .toLowerCase()
        const startedMs = Date.now()
        const startedAt = new Date(startedMs).toISOString()

        try {
          const output = await executePipelineStep(profileId, step, { signal, task, run })
          const finishedMs = Date.now()
          const safeOutput = redactObject(output ?? null)
          appendStepLog?.({
            runId: run.id,
            attempt: Number(run.attempt || 1),
            stepIndex: i,
            stepId,
            stepType,
            status: 'succeeded',
            durationMs: Math.max(0, finishedMs - startedMs),
            output: safeOutput,
            errorText: null,
            startedAt,
            finishedAt: new Date(finishedMs).toISOString(),
          })
          await onStepProgress?.(i + 1)
          stepOutputs.push({ stepIndex: i, stepId, stepType, status: 'succeeded', output: safeOutput })
        } catch (err) {
          const finishedMs = Date.now()
          const errorText = safeErrorText(err)
          appendStepLog?.({
            runId: run.id,
            attempt: Number(run.attempt || 1),
            stepIndex: i,
            stepId,
            stepType,
            status: 'failed',
            durationMs: Math.max(0, finishedMs - startedMs),
            output: null,
            errorText,
            startedAt,
            finishedAt: new Date(finishedMs).toISOString(),
          })
          throw err
        }
      }

      return {
        taskKind: 'action_pipeline',
        profileId,
        completedSteps: stepOutputs.length,
        totalSteps: steps.length,
        steps: stepOutputs,
      }
    }

    if (taskKind === 'agent_hook') {
      assertNoForbiddenShellPayload(payload)
      const hookType = String(payload.hookType ?? '')
        .trim()
        .toLowerCase()
      if (hookType === 'internal_actions') {
        return executeInternalActionsHook(profileId, payload, { signal, task, run })
      }
      if (hookType === 'webhook') {
        return executeWebhookHook(profileId, payload, { signal, task, run })
      }
      throw new ForbiddenError(
        `agent_hook 仅允许 hookType 为 internal_actions 或 webhook，收到: "${hookType || '(empty)'}"`,
        { details: { reasonCode: 'DISALLOWED_HOOK_TYPE', hookType } },
      )
    }

    throw new ValidationError(`不支持的 taskKind: "${task.taskKind}"`, {
      details: { reasonCode: 'INVALID_TASK_KIND', taskKind: task.taskKind },
    })
  }

  return {
    execute,
    isSafeWebhookUrl: (urlStr, opts = {}) =>
      isSafeWebhookUrl(urlStr, {
        allowedHosts: opts.allowedHosts ?? configuredWebhookHosts,
        allowHttpLocalhost: opts.allowHttpLocalhost ?? allowHttpLocalhost,
      }),
  }
}
