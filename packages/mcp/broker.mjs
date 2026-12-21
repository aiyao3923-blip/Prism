/**
 * Spectra v2 MCP Broker（并发调度器 + 权限/HITL 执行点 + 可恢复急停 + HMAC 审计闭环）。
 * - 彻底废除全局串行队列：实现 Per-Profile Lane 读写锁调度（跨 Profile 全并行，同 Profile 读并行、写串行）。
 * - 显式 `taskSessionHandle` 签发与主语/Profile 归属校验。
 * - 全量 24 个 `spectra_*` 工具执行分发（对接 profiles / browserPool / pageDriver / scheduler / windowSync / serviceController）。
 * - 可恢复急停：同步置位 + 全局 AbortController 立即中止在途任务 + 可选 browserPool.closeAll()；
 *   恢复 `resumeFromEmergencyStop` 仅暴露给本地控制面口令，绝不暴露给任何 MCP 工具（R2-05）。
 */

import { randomBytes, timingSafeEqual } from 'node:crypto'
import { SpectraError, UnauthorizedError, ValidationError } from '../core/errors.mjs'
import { redactObject, redactSensitiveText } from '../core/redaction.mjs'
import { createHitlManager, HitlError } from './hitl.mjs'
import { createMcpPermissionManager } from './permissions.mjs'
import { isAgentHookSchedule, resolveToolPolicy, TOOL_BY_NAME, validateToolArguments } from './tools.mjs'

export class McpControlError extends SpectraError {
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
  constructor(code, message, options = {}) {
    super(code, message, {
      status: options.status ?? 400,
      retryable: Boolean(options.retryable ?? false),
      details: options.details,
      requestKey: options.requestKey,
      suggestedTool: options.suggestedTool,
    })
  }
}

/**
 * 恒定时间字符串比对。
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || b.length === 0) {
    return false
  }
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, bufA)
    return false
  }
  return timingSafeEqual(bufA, bufB)
}

/**
 * 合并多个 AbortSignal（兼容任意节点状态，无事件监听泄漏）。
 * @param {Array<AbortSignal | null | undefined>} signals
 * @returns {{ signal: AbortSignal, cleanup: () => void }}
 */
function combineSignals(signals) {
  const active = signals.filter(Boolean)
  const controller = new AbortController()
  const listeners = []

  const abortWith = (reason) => {
    if (!controller.signal.aborted) {
      controller.abort(reason)
    }
  }

  for (const sig of active) {
    if (sig.aborted) {
      abortWith(sig.reason)
      return { signal: controller.signal, cleanup: () => {} }
    }
    const onAbort = () => abortWith(sig.reason)
    sig.addEventListener('abort', onAbort, { once: true })
    listeners.push({ sig, onAbort })
  }

  return {
    signal: controller.signal,
    cleanup() {
      for (const { sig, onAbort } of listeners) {
        sig.removeEventListener('abort', onAbort)
      }
      listeners.length = 0
    },
  }
}

/**
 * 可中止的睡眠等待。
 * @param {number} ms
 * @param {AbortSignal} [signal]
 */
function abortableSleep(ms, signal) {
  if (ms <= 0) return Promise.resolve()
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new McpControlError('ABORTED', 'Operation aborted', { status: 499 }))
      return
    }
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal?.reason ?? new McpControlError('ABORTED', 'Operation aborted', { status: 499 }))
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    timer.unref?.()
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

/**
 * 校验 agent_hook / Webhook 目标 URL：仅允许公网 HTTPS，阻断内网 SSRF 地址。
 * @param {string} rawUrl
 */
function assertSafeWebhookUrl(rawUrl) {
  let parsed
  try {
    parsed = new URL(rawUrl)
  } catch {
    throw new McpControlError('INVALID_WEBHOOK_URL', `Malformed webhook URL: ${rawUrl}`)
  }
  if (parsed.protocol !== 'https:') {
    throw new McpControlError('WEBHOOK_HTTPS_REQUIRED', 'agent_hook webhook URL must use https://')
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '')
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === '::1' ||
    host === '0.0.0.0' ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    /^f[cd][0-9a-f]{2}:/i.test(host) ||
    /^fe80:/i.test(host)
  ) {
    throw new McpControlError('WEBHOOK_SSRF_BLOCKED', `Webhook target "${host}" is blocked by SSRF policy`, {
      status: 403,
    })
  }
}

/**
 * 从 schedule 参数中提取所有 webhook URL 并校验。
 * @param {Record<string, any>} args
 */
function validateScheduleWebhooks(args) {
  const payload = args.payload
  if (!payload || typeof payload !== 'object') return
  const urls = []
  if (typeof payload.webhookUrl === 'string') urls.push(payload.webhookUrl)
  if (typeof payload.webhook === 'string') urls.push(payload.webhook)
  if (payload.webhook && typeof payload.webhook.url === 'string') urls.push(payload.webhook.url)
  if (typeof payload.hookUrl === 'string') urls.push(payload.hookUrl)
  if (Array.isArray(payload.steps)) {
    for (const step of payload.steps) {
      if (step && typeof step === 'object') {
        if (typeof step.webhookUrl === 'string') urls.push(step.webhookUrl)
        if (typeof step.url === 'string' && (step.type === 'webhook' || step.type === 'agent_hook')) {
          urls.push(step.url)
        }
      }
    }
  }
  for (const url of urls) {
    assertSafeWebhookUrl(url)
  }
}

/**
 * Per-Profile 读写锁并发调度器：
 * - 不同 profileId 完全并行，互不阻塞；
 * - 同一 profileId 下读任务并发执行，写任务互斥串行（写者优先防饥饿）。
 */
export class ProfileLaneScheduler {
  /** @type {Map<string, { activeReaders: number, activeWriter: boolean, queue: Array<any> }>} */
  #lanes = new Map()

  #getLane(profileId) {
    let lane = this.#lanes.get(profileId)
    if (!lane) {
      lane = { activeReaders: 0, activeWriter: false, queue: [] }
      this.#lanes.set(profileId, lane)
    }
    return lane
  }

  #cleanupLane(profileId, lane) {
    if (lane.activeReaders === 0 && !lane.activeWriter && lane.queue.length === 0) {
      this.#lanes.delete(profileId)
    }
  }

  #drain(profileId) {
    const lane = this.#lanes.get(profileId)
    if (!lane) return

    while (lane.queue.length > 0) {
      const next = lane.queue[0]
      if (next.cancelled) {
        lane.queue.shift()
        continue
      }
      if (next.isWrite) {
        if (lane.activeWriter || lane.activeReaders > 0) break
        lane.queue.shift()
        lane.activeWriter = true
        next.grant()
        break
      }
      // Read task: allowed only when no active writer
      if (lane.activeWriter) break
      lane.queue.shift()
      lane.activeReaders += 1
      next.grant()
    }

    this.#cleanupLane(profileId, lane)
  }

  /**
   * 在指定 profileId 的并发通道内执行任务。
   * @template T
   * @param {string | null | undefined} profileId
   * @param {{ isWrite: boolean, signal?: AbortSignal }} opts
   * @param {() => Promise<T>} task
   * @returns {Promise<T>}
   */
  async run(profileId, { isWrite, signal }, task) {
    if (!profileId) {
      if (signal?.aborted) {
        throw signal.reason ?? new McpControlError('ABORTED', 'Operation aborted', { status: 499 })
      }
      return await task()
    }

    const lane = this.#getLane(profileId)

    await new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason ?? new McpControlError('ABORTED', 'Operation aborted', { status: 499 }))
        return
      }

      const canGrantNow = isWrite
        ? !lane.activeWriter && lane.activeReaders === 0 && lane.queue.length === 0
        : !lane.activeWriter && lane.queue.length === 0

      if (canGrantNow) {
        if (isWrite) lane.activeWriter = true
        else lane.activeReaders += 1
        resolve(undefined)
        return
      }

      const entry = {
        isWrite,
        cancelled: false,
        grant() {
          signal?.removeEventListener('abort', onAbort)
          resolve(undefined)
        },
      }

      const onAbort = () => {
        entry.cancelled = true
        const idx = lane.queue.indexOf(entry)
        if (idx >= 0) lane.queue.splice(idx, 1)
        this.#cleanupLane(profileId, lane)
        reject(signal?.reason ?? new McpControlError('ABORTED', 'Queued operation aborted', { status: 499 }))
      }

      signal?.addEventListener('abort', onAbort, { once: true })
      lane.queue.push(entry)
    })

    try {
      if (signal?.aborted) {
        throw signal.reason ?? new McpControlError('ABORTED', 'Operation aborted', { status: 499 })
      }
      return await task()
    } finally {
      if (isWrite) lane.activeWriter = false
      else lane.activeReaders = Math.max(0, lane.activeReaders - 1)
      this.#drain(profileId)
    }
  }

  getStats() {
    /** @type {Record<string, { activeReaders: number, activeWriter: boolean, queued: number }>} */
    const lanes = {}
    for (const [id, lane] of this.#lanes.entries()) {
      lanes[id] = {
        activeReaders: lane.activeReaders,
        activeWriter: lane.activeWriter,
        queued: lane.queue.length,
      }
    }
    return {
      activeLaneCount: this.#lanes.size,
      lanes,
    }
  }
}

/**
 * 对审计参数进行安全脱敏（如 spectra_type 的文本输入与各类敏感键）。
 * @param {string} toolName
 * @param {Record<string, any>} args
 */
function sanitizeAuditArgs(toolName, args) {
  const cloned = redactObject(args)
  if (toolName === 'spectra_type' && cloned && typeof cloned === 'object' && 'text' in cloned) {
    return { ...cloned, text: '[REDACTED_INPUT]', textLength: String(args.text ?? '').length }
  }
  return cloned
}

/**
 * 剔除 Profile 返回对象中的明文代理密码字段。
 * @param {any} profile
 */
function sanitizeProfileSummary(profile) {
  if (!profile || typeof profile !== 'object') return profile
  const out = { ...profile }
  delete out.password
  delete out.proxyPassword
  if (out.proxy && typeof out.proxy === 'object') {
    const proxy = { ...out.proxy }
    delete proxy.password
    out.proxy = proxy
  }
  return out
}

/**
 * 创建 Spectra v2 MCP Broker。
 * @param {{
 *   storage?: any,
 *   profiles?: any,
 *   browserPool?: any,
 *   launcher?: any,
 *   pageDriver?: any,
 *   scheduler?: any,
 *   windowSync?: any,
 *   serviceController?: any,
 *   eventBus?: any,
 *   permissions?: ReturnType<typeof createMcpPermissionManager>,
 *   hitl?: ReturnType<typeof createHitlManager>,
 *   operatorToken?: string | null,
 *   controlToken?: string | null,
 *   hitlOptions?: Record<string, any>,
 *   now?: () => Date,
 * }} [deps]
 */
export function createMcpBroker({
  storage = null,
  profiles = null,
  browserPool = null,
  launcher = null,
  pageDriver = null,
  scheduler = null,
  windowSync = null,
  serviceController = null,
  eventBus = null,
  permissions = null,
  hitl = null,
  operatorToken = null,
  controlToken = null,
  hitlOptions = {},
  now = () => new Date(),
} = {}) {
  const permManager = permissions ?? createMcpPermissionManager({ storage, now })
  const hitlManager = hitl ?? createHitlManager({ storage, eventBus, now, ...hitlOptions })
  const laneScheduler = new ProfileLaneScheduler()

  const profilesRepo = profiles ?? storage?.profiles ?? storage?.repos?.profiles ?? null
  const pool = browserPool ?? launcher ?? null
  const expectedOperatorToken = operatorToken ?? controlToken ?? null

  /** @type {Map<string, { handle: string, principalId: string, profileId: string, targetId: string | null, createdAt: string }>} */
  const taskSessions = new Map()
  let emergencyStopped = false
  /** @type {{ stoppedAt: string, reason: string, actor: string } | null} */
  let emergencyStopInfo = null
  let globalAbortController = new AbortController()
  let inFlightCount = 0

  /**
   * 写入 HMAC 防篡改审计链（任何失败不破坏主业务流，但尽力保证落盘）。
   * @param {{
   *   category?: string,
   *   action: string,
   *   actorType?: string,
   *   actorId?: string,
   *   resourceType?: string,
   *   resourceId?: string,
   *   outcome: string,
   *   detail?: Record<string, unknown>,
   * }} ev
   */
  function recordAudit(ev) {
    try {
      const fn = storage?.audit?.record ?? storage?.audit?.append
      if (typeof fn !== 'function') return
      fn({
        category: ev.category ?? 'mcp',
        actorType: ev.actorType ?? 'mcp',
        actorId: ev.actorId ?? 'mcp-client',
        action: ev.action,
        resourceType: ev.resourceType ?? 'mcp_tool',
        resourceId: ev.resourceId ?? '',
        outcome: ev.outcome,
        detail: redactObject(ev.detail ?? {}),
      })
    } catch {
      // Do not crash broker on secondary audit persistence failure
    }
  }

  /**
   * 校验显式 `taskSessionHandle` 的存在性、主语归属与 Profile 绑定。
   * @param {string | undefined} handle
   * @param {string} principalId
   * @param {string | null} profileId
   */
  function verifyTaskSession(handle, principalId, profileId) {
    if (!handle) return null
    const session = taskSessions.get(handle)
    if (!session) {
      throw new McpControlError('INVALID_TASK_SESSION', `Task session handle not found: ${handle}`, {
        status: 404,
        suggestedTool: 'spectra_session',
      })
    }
    if (session.principalId !== principalId) {
      throw new McpControlError(
        'TASK_SESSION_FORBIDDEN',
        'Task session handle belongs to another principal',
        {
          status: 403,
        },
      )
    }
    if (profileId && session.profileId !== profileId) {
      throw new McpControlError(
        'TASK_SESSION_PROFILE_MISMATCH',
        `Task session handle is bound to profile "${session.profileId}", not "${profileId}"`,
        { status: 400 },
      )
    }
    return session
  }

  /**
   * 调用页面驱动执行具体浏览器动作。
   * @param {string} method
   * @param {Record<string, any>} params
   * @param {AbortSignal} signal
   */
  async function invokePageDriver(method, params, signal) {
    if (!pageDriver) {
      throw new McpControlError('PAGE_DRIVER_UNAVAILABLE', `Page driver is not configured for ${method}`, {
        status: 503,
        retryable: true,
      })
    }
    if (typeof pageDriver.run === 'function') {
      return await pageDriver.run(method, params, { signal })
    }
    const shortName = method.split('.').pop()
    if (shortName && typeof pageDriver[shortName] === 'function') {
      return await pageDriver[shortName](params, { signal })
    }
    throw new McpControlError('PAGE_METHOD_UNSUPPORTED', `Page driver does not support ${method}`, {
      status: 501,
    })
  }

  /**
   * 提取工具涉及的待访问 URL（用于域名白名单与 Scheme 硬防护）。
   * @param {string} toolName
   * @param {Record<string, any>} args
   * @returns {string | null}
   */
  function extractTargetUrl(toolName, args) {
    if (toolName === 'spectra_navigate' && args.action === 'goto' && typeof args.url === 'string') {
      return args.url
    }
    if (toolName === 'spectra_tabs' && args.action === 'open' && typeof args.url === 'string') {
      return args.url
    }
    if (toolName === 'spectra_sync_layout' && args.action === 'visit' && typeof args.url === 'string') {
      return args.url
    }
    return null
  }

  /**
   * 执行单个已通过鉴权与 HITL 的工具调用。
   * @param {string} toolName
   * @param {Record<string, any>} args
   * @param {{ principalId: string, signal: AbortSignal, session: any }} execCtx
   */
  async function dispatchTool(toolName, args, { principalId, signal, session }) {
    const targetParams = {
      ...args,
      ...(session?.targetId && !args.targetId ? { targetId: session.targetId } : {}),
    }

    switch (toolName) {
      case 'spectra_service': {
        const action = args.action ?? 'status'
        if (action === 'status') {
          const base = typeof serviceController?.status === 'function' ? await serviceController.status() : {}
          return {
            ok: !emergencyStopped,
            emergencyStopped,
            ...(emergencyStopInfo ? { emergencyStopInfo } : {}),
            policy: permManager.getPolicy(),
            activeSessions: taskSessions.size,
            inFlight: inFlightCount,
            ...base,
          }
        }
        if (emergencyStopped) {
          throw new McpControlError(
            'EMERGENCY_STOPPED',
            'Service is in emergency stop mode; MCP cannot self-recover via start/restart',
            { status: 503 },
          )
        }
        if (action === 'start') {
          if (typeof serviceController?.start === 'function') return await serviceController.start({ signal })
          throw new McpControlError(
            'SERVICE_UNAVAILABLE',
            'Service start is not supported by the active service controller',
            { status: 503 },
          )
        }
        if (action === 'restart') {
          if (typeof serviceController?.restart === 'function') {
            return await serviceController.restart({ signal })
          }
          throw new McpControlError(
            'SERVICE_UNAVAILABLE',
            'Service restart is not supported by the active service controller',
            { status: 503 },
          )
        }
        throw new ValidationError(`Unsupported service action: ${action}`)
      }

      case 'spectra_profile_list': {
        if (!profilesRepo) {
          return { items: [], total: 0 }
        }
        const listed = await profilesRepo.list({
          group: args.group,
          tag: args.tag,
          q: args.search,
          limit: args.limit ?? 100,
          offset: args.offset ?? 0,
          includeDeleted: false,
        })
        const rawItems = Array.isArray(listed) ? listed : Array.isArray(listed?.items) ? listed.items : []
        const authorized = []
        for (const p of rawItems) {
          const eff = permManager.resolveEffectivePermission(p.id)
          if (!eff.enabled) continue
          let running = false
          if (typeof pool?.isRunning === 'function') {
            running = Boolean(pool.isRunning(p.id))
          } else if (typeof pool?.status === 'function') {
            const st = await pool.status(p.id)
            running = Boolean(st?.running ?? st?.state === 'running')
          } else if (typeof pool?.profileStatus === 'function') {
            const st = await pool.profileStatus(p.id)
            running = Boolean(st?.running ?? st?.state === 'running')
          }
          if (args.state === 'running' && !running) continue
          if (args.state === 'stopped' && running) continue
          authorized.push({
            ...sanitizeProfileSummary(p),
            running,
            mcpEnabled: true,
            capabilities: eff.capabilities,
          })
        }
        return { items: authorized, total: authorized.length }
      }

      case 'spectra_profile_create': {
        if (!profilesRepo) {
          throw new McpControlError('STORAGE_UNAVAILABLE', 'Profiles repository is not configured', {
            status: 503,
          })
        }
        if (Array.isArray(args.profiles)) {
          const createdList =
            typeof profilesRepo.createBatch === 'function'
              ? await profilesRepo.createBatch(args.profiles)
              : await Promise.all(args.profiles.map((item) => profilesRepo.create(item)))
          return {
            created: createdList.map((p) => ({
              id: p.id,
              serialNumber: p.serialNumber,
              name: p.name,
              mcpEnabled: permManager.isProfileEnabled(p.id),
            })),
            count: createdList.length,
            ...(args.idempotencyKey ? { idempotencyKey: args.idempotencyKey } : {}),
          }
        }
        const { idempotencyKey, ...profileInput } = args
        const created = await profilesRepo.create(profileInput)
        return {
          id: created.id,
          serialNumber: created.serialNumber,
          name: created.name,
          mcpEnabled: permManager.isProfileEnabled(created.id),
          ...(idempotencyKey ? { idempotencyKey } : {}),
        }
      }

      case 'spectra_profile_lifecycle': {
        if (!pool) {
          throw new McpControlError('BROWSER_POOL_UNAVAILABLE', 'Browser pool is not configured', {
            status: 503,
          })
        }
        const { profileId, action } = args
        if (action === 'status') {
          if (typeof pool.status === 'function') {
            const st = await pool.status(profileId)
            return { ...st, running: Boolean(st?.running ?? st?.state === 'running') }
          }
          if (typeof pool.getStatus === 'function') return await pool.getStatus(profileId)
          if (typeof pool.profileStatus === 'function') return await pool.profileStatus(profileId)
          return { profileId, running: Boolean(pool.isRunning?.(profileId)) }
        }
        if (action === 'start') {
          const eff = permManager.resolveEffectivePermission(profileId)
          return await pool.launch(profileId, {
            headless: args.headless,
            allowGeoConflict: args.allowGeoConflict,
            skipProxyCheck: args.skipProxyCheck,
            startUrls: args.startUrls,
            urlPolicy: {
              allowDomains: eff.domainAllow,
              blockDomains: eff.domainBlock,
            },
            signal,
          })
        }
        if (action === 'close') {
          return await pool.close(profileId, { graceMs: args.graceMs })
        }
        throw new ValidationError(`Unsupported profile lifecycle action: ${action}`)
      }

      case 'spectra_session': {
        if (args.action === 'create') {
          if (!args.profileId) {
            throw new ValidationError('profileId is required when action is "create"')
          }
          const handle = `ts_${randomBytes(18).toString('base64url')}`
          const record = {
            handle,
            taskSessionHandle: handle,
            principalId,
            profileId: args.profileId,
            targetId: args.targetId ?? null,
            createdAt: now().toISOString(),
          }
          taskSessions.set(handle, record)
          return {
            taskSessionHandle: handle,
            profileId: record.profileId,
            targetId: record.targetId,
            createdAt: record.createdAt,
          }
        }
        if (args.action === 'list') {
          const items = [...taskSessions.values()]
            .filter(
              (s) => s.principalId === principalId && (!args.profileId || s.profileId === args.profileId),
            )
            .map((s) => ({
              taskSessionHandle: s.handle,
              profileId: s.profileId,
              targetId: s.targetId,
              createdAt: s.createdAt,
            }))
          return { sessions: items, total: items.length }
        }
        if (args.action === 'close') {
          if (!args.taskSessionHandle) {
            throw new ValidationError('taskSessionHandle is required when action is "close"')
          }
          verifyTaskSession(args.taskSessionHandle, principalId, args.profileId ?? null)
          taskSessions.delete(args.taskSessionHandle)
          return { closed: true, taskSessionHandle: args.taskSessionHandle }
        }
        throw new ValidationError(`Unsupported session action: ${args.action}`)
      }

      case 'spectra_tabs': {
        const methodMap = {
          list: 'mcp.pages.targets',
          open: 'mcp.pages.open',
          select: 'mcp.pages.select',
          close: 'mcp.pages.close',
        }
        return await invokePageDriver(methodMap[args.action], targetParams, signal)
      }

      case 'spectra_navigate': {
        const methodMap = {
          goto: 'mcp.pages.navigate',
          back: 'mcp.pages.back',
          forward: 'mcp.pages.forward',
          reload: 'mcp.pages.reload',
        }
        return await invokePageDriver(methodMap[args.action], targetParams, signal)
      }

      case 'spectra_snapshot': {
        const method = args.mode === 'schema' ? 'mcp.pages.schema' : 'mcp.pages.read'
        return await invokePageDriver(method, targetParams, signal)
      }

      case 'spectra_screenshot': {
        const method = args.fullPage ? 'mcp.pages.fullScreenshot' : 'mcp.pages.screenshot'
        return await invokePageDriver(method, targetParams, signal)
      }

      case 'spectra_click': {
        let method = 'mcp.pages.click'
        if (args.waitForPage) method = 'mcp.pages.clickAndWait'
        else if (args.holdMs && args.holdMs > 0) method = 'mcp.pages.clickAndHold'
        else if (!args.ref && args.x !== undefined && args.y !== undefined) method = 'mcp.pages.clickPoint'
        return await invokePageDriver(method, targetParams, signal)
      }

      case 'spectra_type':
        return await invokePageDriver('mcp.pages.type', targetParams, signal)

      case 'spectra_press': {
        const method = Array.isArray(args.keys) && args.keys.length > 0 ? 'mcp.pages.keys' : 'mcp.pages.key'
        return await invokePageDriver(method, targetParams, signal)
      }

      case 'spectra_form': {
        const methodMap = {
          select: 'mcp.pages.selectOption',
          check: 'mcp.pages.setChecked',
          upload: 'mcp.pages.setInputFiles',
        }
        return await invokePageDriver(methodMap[args.action], targetParams, signal)
      }

      case 'spectra_pointer': {
        const methodMap = {
          hover: 'mcp.pages.hover',
          drag: 'mcp.pages.drag',
          scroll: 'mcp.pages.scroll',
          scroll_into_view: 'mcp.pages.scrollIntoView',
        }
        return await invokePageDriver(methodMap[args.action], targetParams, signal)
      }

      case 'spectra_dialog':
        return await invokePageDriver('mcp.pages.dialog', targetParams, signal)

      case 'spectra_wait': {
        if (args.condition === 'sleep') {
          const ms = Number(args.milliseconds ?? 0)
          await abortableSleep(ms, signal)
          return { waitedMilliseconds: ms }
        }
        const methodMap = {
          stable: 'mcp.pages.waitStable',
          element: 'mcp.pages.waitElement',
          text: 'mcp.pages.waitText',
          url: 'mcp.pages.waitUrl',
          page: 'mcp.pages.wait',
        }
        return await invokePageDriver(methodMap[args.condition], targetParams, signal)
      }

      case 'spectra_extract': {
        const methodMap = {
          text: 'mcp.pages.text',
          markdown: 'mcp.pages.markdown',
          attribute: 'mcp.pages.attribute',
          table: 'mcp.pages.table',
          list: 'mcp.pages.list',
          rect: 'mcp.pages.rect',
        }
        return await invokePageDriver(methodMap[args.format], targetParams, signal)
      }

      case 'spectra_find':
        return await invokePageDriver('mcp.pages.find', targetParams, signal)

      case 'spectra_network_inspect': {
        const method = args.action === 'get' ? 'mcp.network.get' : 'mcp.network.list'
        const res = await invokePageDriver(method, targetParams, signal)
        return args.includeSecrets === true ? res : redactObject(res)
      }

      case 'spectra_network_control': {
        const methodMap = {
          har_start: 'mcp.network.harStart',
          har_stop: 'mcp.network.harStop',
          set_offline: 'mcp.network.offline',
          clear: 'mcp.network.clear',
        }
        const res = await invokePageDriver(methodMap[args.action], targetParams, signal)
        return args.includeSecrets === true ? res : redactObject(res)
      }

      case 'spectra_download_wait':
        return await invokePageDriver('mcp.pages.waitDownload', targetParams, signal)

      case 'spectra_schedule': {
        if ((args.action === 'create' || args.action === 'update') && isAgentHookSchedule(args)) {
          validateScheduleWebhooks(args)
        }
        if (!scheduler) {
          throw new McpControlError('SCHEDULER_UNAVAILABLE', 'Scheduler service is not configured', {
            status: 503,
          })
        }
        if (args.action === 'list') {
          if (typeof scheduler.listTasks === 'function') {
            const tasks = await scheduler.listTasks({ profileId: args.profileId })
            return Array.isArray(tasks) ? { tasks, total: tasks.length } : tasks
          }
          if (typeof scheduler.list === 'function') {
            return await scheduler.list({ profileId: args.profileId })
          }
          throw new McpControlError('SCHEDULER_UNAVAILABLE', 'Scheduler does not support list', {
            status: 503,
          })
        }
        if (args.action === 'create') {
          if (typeof scheduler.createTask === 'function') {
            const { action: _action, taskId: _taskId, ...draft } = args
            return await scheduler.createTask(draft)
          }
          if (typeof scheduler.create === 'function') {
            return await scheduler.create(args)
          }
          throw new McpControlError('SCHEDULER_UNAVAILABLE', 'Scheduler does not support create', {
            status: 503,
          })
        }
        if (args.action === 'update') {
          if (!args.taskId) {
            throw new ValidationError('taskId is required for schedule update')
          }
          if (typeof scheduler.updateTask === 'function') {
            const { action: _action, taskId, ...patch } = args
            return await scheduler.updateTask(taskId, patch)
          }
          if (typeof scheduler.update === 'function') {
            return await scheduler.update(args.taskId, args)
          }
          throw new McpControlError('SCHEDULER_UNAVAILABLE', 'Scheduler does not support update', {
            status: 503,
          })
        }
        if (args.action === 'remove') {
          if (!args.taskId) {
            throw new ValidationError('taskId is required for schedule remove')
          }
          if (typeof scheduler.removeTask === 'function') {
            return await scheduler.removeTask(args.taskId)
          }
          if (typeof scheduler.remove === 'function') {
            return await scheduler.remove(args.taskId)
          }
          throw new McpControlError('SCHEDULER_UNAVAILABLE', 'Scheduler does not support remove', {
            status: 503,
          })
        }
        if (args.action === 'toggle') {
          if (!args.taskId) {
            throw new ValidationError('taskId is required for schedule toggle')
          }
          if (typeof scheduler.toggle === 'function') {
            return await scheduler.toggle(args.taskId, args.enabled)
          }
          if (typeof scheduler.updateTask === 'function') {
            return await scheduler.updateTask(args.taskId, { enabled: args.enabled })
          }
          throw new McpControlError('SCHEDULER_UNAVAILABLE', 'Scheduler does not support toggle', {
            status: 503,
          })
        }
        if (args.action === 'run_now') {
          if (!args.taskId) {
            throw new ValidationError('taskId is required for schedule run_now')
          }
          if (typeof scheduler.runNow === 'function') {
            return await scheduler.runNow(args.taskId, { force: Boolean(args.force), actorId: principalId })
          }
          throw new McpControlError('SCHEDULER_UNAVAILABLE', 'Scheduler does not support runNow', {
            status: 503,
          })
        }
        throw new ValidationError(`Unsupported schedule action: ${args.action}`)
      }

      case 'spectra_sync_control': {
        if (!windowSync) {
          throw new McpControlError('WINDOW_SYNC_UNAVAILABLE', 'Window sync service is not configured', {
            status: 503,
          })
        }
        if (args.action === 'status') return await windowSync.status()
        if (args.action === 'start') {
          const settings = args.settings ?? args.options ?? {}
          return await windowSync.start({
            masterProfileId: args.masterProfileId,
            followerProfileIds: args.followerProfileIds ?? [],
            settings,
            options: args.options ?? settings,
          })
        }
        if (args.action === 'stop') return await windowSync.stop()
        throw new ValidationError(`Unsupported sync control action: ${args.action}`)
      }

      case 'spectra_sync_layout': {
        if (!windowSync) {
          throw new McpControlError('WINDOW_SYNC_UNAVAILABLE', 'Window sync service is not configured', {
            status: 503,
          })
        }
        const layoutActions = new Set(['tile', 'uniform_size', 'bring_to_front'])
        const tabActions = new Set(['same_tabs', 'close_tabs', 'visit'])

        if (layoutActions.has(args.action) && typeof windowSync.applyLayout === 'function') {
          const layoutOpts = {
            ...args,
            ...(args.bounds && !args.workArea ? { workArea: args.bounds } : {}),
          }
          return await windowSync.applyLayout(args.action, layoutOpts)
        }
        if (tabActions.has(args.action) && typeof windowSync.syncTabs === 'function') {
          const tabOpts = { ...args }
          if (args.action === 'same_tabs' && Array.isArray(args.profileIds) && args.profileIds.length >= 2) {
            if (!tabOpts.masterProfileId) tabOpts.masterProfileId = args.profileIds[0]
            if (!tabOpts.followerProfileIds) tabOpts.followerProfileIds = args.profileIds.slice(1)
          }
          return await windowSync.syncTabs(args.action, tabOpts)
        }
        if (typeof windowSync.layout === 'function') {
          return await windowSync.layout(args)
        }
        const fnMap = {
          tile: 'tile',
          uniform_size: 'uniformSize',
          bring_to_front: 'bringToFront',
          same_tabs: 'sameTabs',
          close_tabs: 'closeTabs',
          visit: 'visit',
        }
        const method = fnMap[args.action]
        if (method && typeof windowSync[method] === 'function') {
          return await windowSync[method](args)
        }
        throw new McpControlError(
          'SYNC_ACTION_UNSUPPORTED',
          `Window sync action not supported: ${args.action}`,
        )
      }

      default:
        throw new McpControlError('UNKNOWN_TOOL', `Unknown Spectra tool: ${toolName}`, { status: 404 })
    }
  }

  /**
   * 统一工具调用主入口（所有 MCP Modern / Legacy / CLI 均走此安全检查与并发调度闭环）。
   * @param {{
   *   name: string,
   *   arguments?: Record<string, unknown>,
   *   principalId?: string,
   *   principalCapabilities?: string[] | null,
   *   protocolEra?: 'modern' | 'legacy',
   *   requestState?: string | null,
   *   inputResponses?: Record<string, any> | null,
   *   clientCapabilities?: Record<string, any> | null,
   *   requestClientElicitation?: ((params: any, signal?: AbortSignal) => Promise<any>) | null,
   *   signal?: AbortSignal,
   * }} req
   */
  async function callTool({
    name,
    arguments: rawArgs = {},
    principalId = 'mcp-client',
    principalCapabilities = null,
    protocolEra = 'modern',
    requestState = null,
    inputResponses = null,
    clientCapabilities = null,
    requestClientElicitation = null,
    signal = undefined,
  }) {
    // 1. 急停同步硬拒绝（< 1ms，满足 <= 100ms 验收要求）
    if (emergencyStopped) {
      recordAudit({
        category: 'security',
        action: 'mcp.tool.blocked_emergency_stop',
        actorId: principalId,
        resourceId: String(name ?? ''),
        outcome: 'denied',
        detail: { tool: name, emergencyStopInfo },
      })
      throw new McpControlError(
        'EMERGENCY_STOPPED',
        'Spectra MCP is in emergency stop mode; all tool calls are halted until operator resume',
        { status: 503, retryable: false },
      )
    }

    if (!TOOL_BY_NAME.has(name)) {
      throw new McpControlError('TOOL_NOT_FOUND', `Tool "${name}" not found`, { status: 404 })
    }

    // 2. 参数 Schema 严格校验
    let args
    try {
      args = validateToolArguments(name, rawArgs)
    } catch (err) {
      recordAudit({
        action: 'mcp.tool.invalid_args',
        actorId: principalId,
        resourceId: name,
        outcome: 'denied',
        detail: { tool: name, error: redactSensitiveText(err instanceof Error ? err.message : String(err)) },
      })
      throw err
    }

    // 3. 显式 taskSessionHandle 归属校验（跳过 session close 自身避免重复前先校验）
    const profileId = typeof args.profileId === 'string' ? args.profileId : null
    const session =
      name !== 'spectra_session' && args.taskSessionHandle
        ? verifyTaskSession(args.taskSessionHandle, principalId, profileId)
        : null

    // 4. 解析 Capability / Write-Lane / Mandatory HITL
    const toolPolicy = resolveToolPolicy(name, args)
    const targetUrl = extractTargetUrl(name, args)

    // 对于多 Profile 群控操作（spectra_sync_control / spectra_sync_layout），逐一校验每个 profile 权限
    const extraProfiles = []
    if (name === 'spectra_sync_control' && args.action === 'start') {
      if (args.masterProfileId) extraProfiles.push(args.masterProfileId)
      if (Array.isArray(args.followerProfileIds)) extraProfiles.push(...args.followerProfileIds)
    } else if (name === 'spectra_sync_layout' && Array.isArray(args.profileIds)) {
      extraProfiles.push(...args.profileIds)
    }

    const accessCheck = permManager.checkToolAccess({
      profileId,
      toolName: name,
      capability: toolPolicy.capability,
      url: targetUrl,
      principalCapabilities,
    })

    if (!accessCheck.allowed) {
      recordAudit({
        category: 'security',
        action: 'mcp.permission.denied',
        actorId: principalId,
        resourceType: profileId ? 'profile' : 'mcp_tool',
        resourceId: profileId ?? name,
        outcome: 'denied',
        detail: {
          tool: name,
          capability: toolPolicy.capability,
          code: accessCheck.code,
          reason: accessCheck.reason,
        },
      })
      throw new McpControlError(
        accessCheck.code ?? 'PERMISSION_DENIED',
        accessCheck.reason ?? 'Access denied',
        {
          status: 403,
        },
      )
    }

    for (const pid of extraProfiles) {
      const subCheck = permManager.checkToolAccess({
        profileId: pid,
        toolName: name,
        capability: toolPolicy.capability,
        url: targetUrl,
        principalCapabilities,
      })
      if (!subCheck.allowed) {
        recordAudit({
          category: 'security',
          action: 'mcp.permission.denied',
          actorId: principalId,
          resourceType: 'profile',
          resourceId: pid,
          outcome: 'denied',
          detail: {
            tool: name,
            capability: toolPolicy.capability,
            code: subCheck.code,
            reason: subCheck.reason,
          },
        })
        throw new McpControlError(subCheck.code ?? 'PERMISSION_DENIED', subCheck.reason ?? 'Access denied', {
          status: 403,
        })
      }
    }

    // 5. 合并全局急停信号与调用方取消信号
    const combined = combineSignals([globalAbortController.signal, signal])

    try {
      // 6. HITL 检查（工具强制规则 OR Profile 策略覆写）
      const hitlRequired = Boolean(toolPolicy.hitl.required || accessCheck.requireHitl)
      if (hitlRequired) {
        const riskSummary =
          toolPolicy.hitl.riskSummary || accessCheck.hitlReason || `High-risk action: ${name}`
        let hitlOutcome
        try {
          hitlOutcome = await hitlManager.evaluate({
            protocolEra,
            principalId,
            profileId,
            tool: name,
            args,
            riskSummary,
            requestState,
            inputResponses,
            clientCapabilities,
            requestClientElicitation,
            signal: combined.signal,
          })
        } catch (err) {
          recordAudit({
            category: 'security',
            action: 'mcp.hitl.denied',
            actorId: principalId,
            resourceType: profileId ? 'profile' : 'mcp_tool',
            resourceId: profileId ?? name,
            outcome: 'denied',
            detail: {
              tool: name,
              code: err instanceof SpectraError ? err.code : 'HITL_DENIED',
              reason: redactSensitiveText(err instanceof Error ? err.message : String(err)),
            },
          })
          throw err
        }

        if (hitlOutcome.status === 'input_required') {
          recordAudit({
            category: 'security',
            action: 'mcp.hitl.requested',
            actorId: principalId,
            resourceType: profileId ? 'profile' : 'mcp_tool',
            resourceId: profileId ?? name,
            outcome: 'pending',
            detail: {
              tool: name,
              approvalId: hitlOutcome.request.id,
              riskSummary,
            },
          })
          return {
            type: 'input_required',
            inputRequired: hitlOutcome.inputRequired,
            approvalId: hitlOutcome.request.id,
          }
        }

        recordAudit({
          category: 'security',
          action: 'mcp.hitl.approved',
          actorId: principalId,
          resourceType: profileId ? 'profile' : 'mcp_tool',
          resourceId: profileId ?? name,
          outcome: 'success',
          detail: { tool: name, approvalId: hitlOutcome.approvalId },
        })
      }

      // 7. 进入 Per-Profile Lane 并发执行
      inFlightCount += 1
      try {
        const result = await laneScheduler.run(
          profileId,
          { isWrite: toolPolicy.isWrite, signal: combined.signal },
          async () => {
            if (emergencyStopped) {
              throw new McpControlError('EMERGENCY_STOPPED', 'Aborted due to emergency stop', { status: 503 })
            }
            return await dispatchTool(name, args, {
              principalId,
              signal: combined.signal,
              session,
            })
          },
        )

        recordAudit({
          action: 'mcp.tool.executed',
          actorId: principalId,
          resourceType: profileId ? 'profile' : 'mcp_tool',
          resourceId: profileId ?? name,
          outcome: 'success',
          detail: {
            tool: name,
            capability: toolPolicy.capability,
            args: sanitizeAuditArgs(name, args),
          },
        })

        return {
          type: 'complete',
          data: result,
          isScreenshot: name === 'spectra_screenshot',
        }
      } catch (err) {
        if (emergencyStopped) {
          throw new McpControlError('EMERGENCY_STOPPED', 'Tool call aborted by emergency stop', {
            status: 503,
          })
        }
        recordAudit({
          action: 'mcp.tool.failed',
          actorId: principalId,
          resourceType: profileId ? 'profile' : 'mcp_tool',
          resourceId: profileId ?? name,
          outcome: 'error',
          detail: {
            tool: name,
            code: err instanceof SpectraError ? err.code : 'TOOL_EXECUTION_FAILED',
            error: redactSensitiveText(err instanceof Error ? err.message : String(err)),
          },
        })
        throw err
      } finally {
        inFlightCount = Math.max(0, inFlightCount - 1)
      }
    } finally {
      combined.cleanup()
    }
  }

  /**
   * 紧急停止：同步置位 -> 立即中止所有在途请求 -> 清理会话 -> 关键安全审计 -> 可选强清浏览器池。
   * @param {{ reason?: string, actor?: string, closeBrowsers?: boolean }} [opts]
   */
  async function emergencyStop({
    reason = 'operator_emergency_stop',
    actor = 'operator',
    closeBrowsers = true,
  } = {}) {
    emergencyStopped = true
    emergencyStopInfo = {
      stoppedAt: now().toISOString(),
      reason: String(reason),
      actor: String(actor),
    }

    const abortErr = new McpControlError('EMERGENCY_STOPPED', `Emergency stop triggered: ${reason}`, {
      status: 503,
    })
    globalAbortController.abort(abortErr)
    taskSessions.clear()

    recordAudit({
      category: 'security',
      actorType: 'control',
      actorId: actor,
      action: 'mcp.emergency_stop',
      resourceType: 'mcp_broker',
      resourceId: 'global',
      outcome: 'success',
      detail: { reason, closeBrowsers, stoppedAt: emergencyStopInfo.stoppedAt },
    })

    eventBus?.publish?.('mcp.emergency_stopped', {
      ...emergencyStopInfo,
      closeBrowsers,
    })

    let browsersClosed = null
    if (closeBrowsers && typeof pool?.closeAll === 'function') {
      browsersClosed = await pool.closeAll({ reason: 'emergency_stop' })
    }

    return {
      emergencyStopped: true,
      ...emergencyStopInfo,
      browsersClosed,
    }
  }

  /**
   * 仅限本地控制面口令恢复急停（绝不暴露给任何 MCP 工具）。
   * @param {{ operatorToken?: string | null, actor?: string }} opts
   */
  function resumeFromEmergencyStop({ operatorToken: providedToken, actor = 'operator' } = {}) {
    if (!expectedOperatorToken) {
      throw new UnauthorizedError('Operator resume token is not configured on this broker')
    }
    if (!providedToken || !safeEqual(String(providedToken), String(expectedOperatorToken))) {
      recordAudit({
        category: 'security',
        actorType: 'control',
        actorId: actor,
        action: 'mcp.emergency_resume_denied',
        resourceType: 'mcp_broker',
        resourceId: 'global',
        outcome: 'denied',
        detail: { reason: 'invalid_operator_token' },
      })
      throw new UnauthorizedError('Invalid operatorToken for emergency stop resume')
    }

    emergencyStopped = false
    const previous = emergencyStopInfo
    emergencyStopInfo = null
    globalAbortController = new AbortController()

    recordAudit({
      category: 'security',
      actorType: 'control',
      actorId: actor,
      action: 'mcp.emergency_resume',
      resourceType: 'mcp_broker',
      resourceId: 'global',
      outcome: 'success',
      detail: { previousStop: previous, resumedAt: now().toISOString() },
    })

    eventBus?.publish?.('mcp.emergency_resumed', {
      actor,
      resumedAt: now().toISOString(),
    })

    return {
      emergencyStopped: false,
      resumedAt: now().toISOString(),
    }
  }

  function getStatus() {
    return {
      emergencyStopped,
      emergencyStopInfo,
      policy: permManager.getPolicy(),
      permissionCount: permManager.listPermissions().length,
      pendingApprovals: hitlManager.listPending().length,
      activeTaskSessions: taskSessions.size,
      inFlight: inFlightCount,
      lanes: laneScheduler.getStats(),
    }
  }

  return {
    permissions: permManager,
    hitl: hitlManager,
    lanes: laneScheduler,
    callTool,
    emergencyStop,
    resumeFromEmergencyStop,
    isEmergencyStopped: () => emergencyStopped,
    getStatus,
    listTaskSessions: () => [...taskSessions.values()],
  }
}

export { HitlError }
