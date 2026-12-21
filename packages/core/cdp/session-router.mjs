/**
 * Spectra v2 会话路由与 Fetch 域名拦截器（SessionRouter）。
 * - 统一管理 pageTargets（严格使用 targetId，杜绝旧版误用 .id 的 Bug）、oopifSessions、frameRegistry
 * - 对新 attach 的 page/iframe session 仅开启 Page.enable（零 Runtime enable）
 * - 对 page session 递归下发 Target.setAutoAttach 追踪跨域 OOPIF
 * - CDP Fetch 网络层域名白名单真实拦截器（B5/R2-05）：
 *   blockDomains 优先，allowDomains 支持精确匹配与 *.example.com 通配，
 *   硬拒 file:/javascript:/chrome: 等非法协议跳转。
 */

import { isIP } from 'node:net'
import { CdpError } from './connection.mjs'

const HARD_BLOCKED_PROTOCOLS = new Set([
  'file:',
  'javascript:',
  'chrome:',
  'chrome-untrusted:',
  'devtools:',
  'view-source:',
  'vbscript:',
])

const NETWORK_PROTOCOLS = new Set(['http:', 'https:', 'ws:', 'wss:'])

/**
 * 规范化主机名或域名规则（小写、去首尾空白、去 FQDN 尾部点、去 IPv6 方括号）。
 * @param {unknown} raw
 * @returns {string}
 */
function normalizeDomain(raw) {
  if (typeof raw !== 'string') return ''
  let s = raw.trim().toLowerCase()
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1)
  }
  while (s.endsWith('.')) {
    s = s.slice(0, -1)
  }
  return s
}

/**
 * 纯函数：匹配单个主机名与域名规则（与代理桥 ProxyBridge 保持完全一致的安全口径）。
 * - 支持 '*' 全匹配
 * - 支持普通规则（'example.com' 同时匹配裸域 'example.com' 及所有子域 'sub.example.com' / 'a.b.example.com'，不匹配 'notexample.com'；IP 字面量仅精确匹配）
 * - 支持 '*.example.com' / '.example.com' 通配严格子域（匹配 'sub.example.com'、'a.b.example.com'，不匹配裸域 'example.com' 或 'notexample.com'）
 * @param {string} hostname
 * @param {string} pattern
 * @returns {boolean}
 */
export function matchDomainRule(hostname, pattern) {
  const host = normalizeDomain(hostname)
  const pat = normalizeDomain(pattern)
  if (!host || !pat) return false
  if (pat === '*') return true

  if (pat.startsWith('*.')) {
    const base = pat.slice(2)
    if (!base) return false
    return host.length > base.length + 1 && host.endsWith(`.${base}`)
  }

  if (pat.startsWith('.')) {
    const base = pat.slice(1)
    if (!base) return false
    return host.length > base.length + 1 && host.endsWith(`.${base}`)
  }

  if (isIP(pat) !== 0) {
    return host === pat
  }

  return host === pat || host.endsWith(`.${pat}`)
}

/**
 * 纯函数：按域名策略评估 URL，返回详细判定结果。
 * 优先级：
 * 1) 非法 URL 拒绝
 * 2) 硬拒 file:/javascript:/chrome:/devtools:/view-source:/vbscript:
 * 3) blob: 递归校验内部源 URL
 * 4) blockDomains 优先于 allowDomains
 * 5) 若配置了非空 allowDomains，仅允许命中的域名
 *
 * @param {string} urlStr
 * @param {{
 *   allowDomains?: string[],
 *   blockDomains?: string[],
 *   allowDataUrls?: boolean,
 * }} [policy]
 * @returns {{
 *   allowed: boolean,
 *   reason: string,
 *   protocol?: string,
 *   hostname?: string,
 *   matchedRule?: string,
 * }}
 */
export function evaluateUrlPolicy(urlStr, policy = {}) {
  if (typeof urlStr !== 'string' || urlStr.trim().length === 0) {
    return { allowed: false, reason: 'invalid_url' }
  }

  let parsed
  try {
    parsed = new URL(urlStr.trim())
  } catch {
    return { allowed: false, reason: 'invalid_url' }
  }

  const protocol = parsed.protocol.toLowerCase()

  if (HARD_BLOCKED_PROTOCOLS.has(protocol)) {
    return { allowed: false, reason: 'blocked_protocol', protocol }
  }

  if (protocol === 'blob:') {
    const inner = urlStr.trim().slice('blob:'.length)
    if (!inner || inner.toLowerCase().startsWith('blob:')) {
      return { allowed: false, reason: 'invalid_blob_url', protocol }
    }
    return evaluateUrlPolicy(inner, policy)
  }

  const allowDomains = Array.isArray(policy?.allowDomains)
    ? policy.allowDomains.filter((item) => typeof item === 'string' && item.trim().length > 0)
    : []
  const blockDomains = Array.isArray(policy?.blockDomains)
    ? policy.blockDomains.filter((item) => typeof item === 'string' && item.trim().length > 0)
    : []

  if (protocol === 'about:') {
    if (urlStr.trim().toLowerCase() === 'about:blank') {
      return { allowed: true, reason: 'about_blank', protocol }
    }
    return { allowed: false, reason: 'blocked_protocol', protocol }
  }

  if (protocol === 'data:') {
    const dataAllowed =
      typeof policy?.allowDataUrls === 'boolean' ? policy.allowDataUrls : allowDomains.length === 0
    return {
      allowed: dataAllowed,
      reason: dataAllowed ? 'allowed_data_url' : 'blocked_data_url',
      protocol,
    }
  }

  if (!NETWORK_PROTOCOLS.has(protocol)) {
    return { allowed: false, reason: 'unsupported_protocol', protocol }
  }

  const hostname = normalizeDomain(parsed.hostname)
  if (!hostname) {
    return { allowed: false, reason: 'missing_hostname', protocol }
  }

  for (const rule of blockDomains) {
    if (matchDomainRule(hostname, rule)) {
      return {
        allowed: false,
        reason: 'blocked_domain',
        protocol,
        hostname,
        matchedRule: rule,
      }
    }
  }

  if (allowDomains.length > 0) {
    for (const rule of allowDomains) {
      if (matchDomainRule(hostname, rule)) {
        return {
          allowed: true,
          reason: 'allowed_domain',
          protocol,
          hostname,
          matchedRule: rule,
        }
      }
    }
    return {
      allowed: false,
      reason: 'not_in_allowlist',
      protocol,
      hostname,
    }
  }

  return {
    allowed: true,
    reason: 'default_allow',
    protocol,
    hostname,
  }
}

/**
 * 纯函数：判断 URL 是否被域名策略放行。
 * @param {string} urlStr
 * @param {{
 *   allowDomains?: string[],
 *   blockDomains?: string[],
 *   allowDataUrls?: boolean,
 * }} [policy]
 * @returns {boolean}
 */
export function isUrlAllowedByPolicy(urlStr, policy = {}) {
  return evaluateUrlPolicy(urlStr, policy).allowed
}

/**
 * 从 CDP TargetInfo 严格提取 targetId（拒绝旧版误用 .id）。
 * @param {Record<string, unknown> | undefined | null} targetInfo
 * @returns {string}
 */
function extractTargetId(targetInfo) {
  if (!targetInfo || typeof targetInfo !== 'object') return ''
  return typeof targetInfo.targetId === 'string' ? targetInfo.targetId : ''
}

export class SessionRouter {
  #connection
  #defaultDomainPolicy = null
  #onBlocked = null
  #onError = null
  #started = false
  #startPromise = null

  /** @type {Map<string, { targetId: string, type: string, title: string, url: string, attached: boolean, sessionId: string | null, openerId: string | null, browserContextId: string | null }>} */
  #pageTargets = new Map()
  /** @type {Map<string, { sessionId: string, targetId: string, rootTargetId: string, parentSessionId: string | undefined, type: string, title: string, url: string }>} */
  #oopifSessions = new Map()
  /** @type {Map<string, { targetId: string, type: string, parentSessionId: string | undefined, rootTargetId: string }>} */
  #sessionToTarget = new Map()
  /** @type {Map<string, string>} */
  #targetToSession = new Map()
  /** @type {Map<string, Map<string, { frameId: string, targetId: string, sessionId: string, parentId: string | null, url: string, name: string, loaderId: string, securityOrigin: string, isOopif: boolean }>>} */
  #frameRegistry = new Map()
  /** @type {Map<string, { targetId: string, sessionId: string }>} */
  #frameToSession = new Map()
  /** @type {Map<string, { allowDomains: string[], blockDomains: string[], allowDataUrls?: boolean, onBlocked?: Function }>} */
  #domainPolicies = new Map()
  /** @type {Map<string, Promise<void>>} */
  #sessionInitPromises = new Map()
  /** @type {Map<string, Promise<string>>} */
  #attachPromises = new Map()
  /** @type {Array<() => void>} */
  #unsubscribers = []

  /**
   * @param {import('./connection.mjs').CdpConnection} connection
   * @param {{
   *   defaultDomainPolicy?: { allowDomains?: string[], blockDomains?: string[], allowDataUrls?: boolean, onBlocked?: Function },
   *   onBlocked?: (detail: { sessionId: string, requestId: string, url: string, reason: string, matchedRule?: string, resourceType?: string, frameId?: string }) => void,
   *   onError?: (err: unknown, context: string) => void,
   * }} [options]
   */
  constructor(connection, { defaultDomainPolicy = null, onBlocked = null, onError = null } = {}) {
    if (!connection || typeof connection.send !== 'function' || typeof connection.on !== 'function') {
      throw new TypeError('SessionRouter requires a valid CdpConnection instance')
    }
    this.#connection = connection
    this.#defaultDomainPolicy = defaultDomainPolicy
    this.#onBlocked = typeof onBlocked === 'function' ? onBlocked : null
    this.#onError = typeof onError === 'function' ? onError : null
  }

  /**
   * 启动目标发现与扁平自动附着（绝不触发 Runtime enable）。
   * @returns {Promise<void>}
   */
  async start() {
    if (this.#started) return
    if (this.#startPromise) return this.#startPromise

    this.#bindListeners()

    const run = (async () => {
      try {
        await this.#enableDiscovery()
        this.#started = true
      } catch (err) {
        this.#unbindListeners()
        throw err
      } finally {
        this.#startPromise = null
      }
    })()

    this.#startPromise = run
    return run
  }

  /**
   * 停止路由监听并清理内部回调。
   */
  stop() {
    this.#started = false
    this.#startPromise = null
    this.#unbindListeners()
  }

  dispose() {
    this.stop()
    this.#pageTargets.clear()
    this.#oopifSessions.clear()
    this.#sessionToTarget.clear()
    this.#targetToSession.clear()
    this.#frameRegistry.clear()
    this.#frameToSession.clear()
    this.#domainPolicies.clear()
    this.#sessionInitPromises.clear()
    this.#attachPromises.clear()
  }

  /**
   * 列出当前追踪的所有 page target（严格包含 targetId 字段）。
   */
  listPages() {
    return [...this.#pageTargets.values()].map((item) => ({ ...item }))
  }

  /**
   * 列出当前追踪的所有跨域 OOPIF 会话。
   */
  listOopifSessions() {
    return [...this.#oopifSessions.values()].map((item) => ({ ...item }))
  }

  /**
   * 列出指定 page target 下的全部 frame（包含同源子 frame 与跨域 OOPIF frame）。
   * @param {string} targetId
   */
  listFrames(targetId) {
    const frames = this.#frameRegistry.get(targetId)
    if (!frames) return []
    return [...frames.values()].map((item) => ({ ...item }))
  }

  /**
   * 根据 targetId 获取已附着的 sessionId。
   * @param {string} targetId
   * @returns {string | undefined}
   */
  getSessionForTarget(targetId) {
    if (typeof targetId !== 'string' || targetId.length === 0) return undefined
    const direct = this.#targetToSession.get(targetId)
    if (direct) return direct
    const page = this.#pageTargets.get(targetId)
    return page?.sessionId ?? undefined
  }

  /**
   * 解析指定 target 与 frame 的执行句柄（若该 frame 为 OOPIF，自动路由到 OOPIF 的 sessionId）。
   * 若省略 frameId，则解析该 target 的主 frame。
   * @param {string} targetId
   * @param {string} [frameId]
   * @returns {{ targetId: string, frameId: string, sessionId: string, parentId: string | null, url: string, name: string, isOopif: boolean } | null}
   */
  getFrameHandle(targetId, frameId) {
    if (typeof targetId !== 'string' || targetId.length === 0) return null
    const frames = this.#frameRegistry.get(targetId)

    if (typeof frameId === 'string' && frameId.length > 0) {
      const registered = frames?.get(frameId)
      if (registered) {
        return {
          targetId: registered.targetId,
          frameId: registered.frameId,
          sessionId: registered.sessionId,
          parentId: registered.parentId,
          url: registered.url,
          name: registered.name,
          isOopif: registered.isOopif,
        }
      }

      const fallback = this.#frameToSession.get(frameId)
      if (
        fallback &&
        (fallback.targetId === targetId ||
          this.#resolveRootTargetId(fallback.sessionId, targetId) === targetId)
      ) {
        return {
          targetId,
          frameId,
          sessionId: fallback.sessionId,
          parentId: null,
          url: '',
          name: '',
          isOopif: this.#oopifSessions.has(fallback.sessionId),
        }
      }

      const pageSession = this.getSessionForTarget(targetId)
      if (pageSession && frameId === targetId) {
        const page = this.#pageTargets.get(targetId)
        return {
          targetId,
          frameId,
          sessionId: pageSession,
          parentId: null,
          url: page?.url ?? '',
          name: '',
          isOopif: false,
        }
      }

      return null
    }

    if (frames) {
      for (const rec of frames.values()) {
        if (!rec.parentId && !rec.isOopif) {
          return {
            targetId: rec.targetId,
            frameId: rec.frameId,
            sessionId: rec.sessionId,
            parentId: null,
            url: rec.url,
            name: rec.name,
            isOopif: false,
          }
        }
      }
      const first = frames.values().next().value
      if (first) {
        return {
          targetId: first.targetId,
          frameId: first.frameId,
          sessionId: first.sessionId,
          parentId: first.parentId,
          url: first.url,
          name: first.name,
          isOopif: first.isOopif,
        }
      }
    }

    const sessionId = this.getSessionForTarget(targetId)
    if (!sessionId) return null
    const page = this.#pageTargets.get(targetId)
    return {
      targetId,
      frameId: targetId,
      sessionId,
      parentId: null,
      url: page?.url ?? '',
      name: '',
      isOopif: false,
    }
  }

  /**
   * 确保指定 targetId 已附着并完成 Page.enable 初始化（Single-flight 防重入，绝不调用 Runtime enable）。
   * @param {string} targetId
   * @returns {Promise<string>}
   */
  async ensureAttached(targetId) {
    if (typeof targetId !== 'string' || targetId.length === 0) {
      throw new TypeError('ensureAttached requires a non-empty targetId')
    }

    const existingSession = this.getSessionForTarget(targetId)
    if (existingSession) {
      const pendingInit = this.#sessionInitPromises.get(existingSession)
      if (pendingInit) await pendingInit
      return existingSession
    }

    const inflight = this.#attachPromises.get(targetId)
    if (inflight) return inflight

    const attachPromise = (async () => {
      const res = await this.#connection.send('Target.attachToTarget', {
        targetId,
        flatten: true,
      })
      const sessionId = res?.sessionId
      if (typeof sessionId !== 'string' || sessionId.length === 0) {
        throw new CdpError(`Target.attachToTarget did not return sessionId for target ${targetId}`, {
          code: 'CDP_ATTACH_FAILED',
          method: 'Target.attachToTarget',
          data: res,
        })
      }

      const existingPage = this.#pageTargets.get(targetId)
      const type = existingPage?.type ?? 'page'
      this.#registerAttachedSession({
        sessionId,
        targetId,
        type,
        title: existingPage?.title ?? '',
        url: existingPage?.url ?? '',
        openerId: existingPage?.openerId ?? null,
        browserContextId: existingPage?.browserContextId ?? null,
        parentSessionId: undefined,
      })

      await this.#initializeSession(sessionId, type)
      return sessionId
    })()

    this.#attachPromises.set(targetId, attachPromise)
    attachPromise.finally(() => {
      if (this.#attachPromises.get(targetId) === attachPromise) {
        this.#attachPromises.delete(targetId)
      }
    })

    return attachPromise
  }

  /**
   * 为指定 session 开启 CDP Fetch 网络层域名拦截策略（B5/R2-05）。
   * - blockDomains 优先于 allowDomains
   * - allowDomains 支持精确匹配与 *.example.com 通配
   * - 硬拒 file:/javascript:/chrome: 等非法协议跳转
   * - 不合规调用 Fetch.failRequest({ requestId, errorReason: 'BlockedByClient' }) 并触发 onBlocked
   * - 合规调用 Fetch.continueRequest({ requestId })
   *
   * @param {string} sessionId
   * @param {{
   *   allowDomains?: string[],
   *   blockDomains?: string[],
   *   allowDataUrls?: boolean,
   *   onBlocked?: (detail: { sessionId: string, requestId: string, url: string, reason: string, matchedRule?: string, resourceType?: string, frameId?: string }) => void,
   * }} [policy]
   * @returns {Promise<void>}
   */
  async setDomainPolicy(sessionId, { allowDomains = [], blockDomains = [], allowDataUrls, onBlocked } = {}) {
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      throw new TypeError('setDomainPolicy requires a non-empty sessionId')
    }

    const normalizedPolicy = {
      allowDomains: Array.isArray(allowDomains)
        ? allowDomains.filter((item) => typeof item === 'string' && item.trim().length > 0)
        : [],
      blockDomains: Array.isArray(blockDomains)
        ? blockDomains.filter((item) => typeof item === 'string' && item.trim().length > 0)
        : [],
      ...(typeof allowDataUrls === 'boolean' ? { allowDataUrls } : {}),
      ...(typeof onBlocked === 'function' ? { onBlocked } : {}),
    }

    this.#domainPolicies.set(sessionId, normalizedPolicy)
    await this.#connection.send('Fetch.enable', { patterns: [{ urlPattern: '*' }] }, { sessionId })

    // 同步向该 session 下已附着的跨域 OOPIF 继承策略，防止 iframe 绕过域名白名单
    const childOopifs = [...this.#oopifSessions.values()].filter(
      (oopif) => oopif.parentSessionId === sessionId,
    )
    for (const oopif of childOopifs) {
      if (!this.#domainPolicies.has(oopif.sessionId)) {
        this.setDomainPolicy(oopif.sessionId, normalizedPolicy).catch((err) => {
          this.#reportError(err, 'inherit_oopif_domain_policy')
        })
      }
    }
  }

  /**
   * 清除指定 session 的域名拦截策略并关闭 Fetch 域。
   * @param {string} sessionId
   * @returns {Promise<void>}
   */
  async clearDomainPolicy(sessionId) {
    if (!this.#domainPolicies.has(sessionId)) return
    this.#domainPolicies.delete(sessionId)
    await this.#connection.send('Fetch.disable', {}, { sessionId })
  }

  /**
   * 查询指定 session 当前生效的域名策略。
   * @param {string} sessionId
   */
  getDomainPolicy(sessionId) {
    const policy = this.#domainPolicies.get(sessionId)
    if (!policy) return undefined
    return {
      allowDomains: [...policy.allowDomains],
      blockDomains: [...policy.blockDomains],
      ...(policy.allowDataUrls !== undefined ? { allowDataUrls: policy.allowDataUrls } : {}),
    }
  }

  async #enableDiscovery() {
    await this.#connection.send('Target.setDiscoverTargets', { discover: true })
    await this.#connection.send('Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    })
  }

  #bindListeners() {
    if (this.#unsubscribers.length > 0) return

    this.#unsubscribers.push(
      this.#connection.on('Target.targetCreated', (params) => {
        const info = params?.targetInfo
        const targetId = extractTargetId(info)
        if (!targetId || info?.type !== 'page') return
        this.#upsertPageTarget(info)
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Target.targetInfoChanged', (params) => {
        const info = params?.targetInfo
        const targetId = extractTargetId(info)
        if (!targetId) return

        if (info?.type === 'page' || this.#pageTargets.has(targetId)) {
          this.#upsertPageTarget(info)
        }

        const sessionId = this.#targetToSession.get(targetId)
        if (sessionId && this.#oopifSessions.has(sessionId)) {
          const prev = this.#oopifSessions.get(sessionId)
          if (prev) {
            this.#oopifSessions.set(sessionId, {
              ...prev,
              title: typeof info.title === 'string' ? info.title : prev.title,
              url: typeof info.url === 'string' ? info.url : prev.url,
            })
          }
        }
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Target.targetDestroyed', (params) => {
        const targetId = typeof params?.targetId === 'string' ? params.targetId : ''
        if (!targetId) return
        this.#removeTarget(targetId)
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Target.attachedToTarget', (params, parentSessionId) => {
        const sessionId = typeof params?.sessionId === 'string' ? params.sessionId : ''
        const info = params?.targetInfo
        const targetId = extractTargetId(info)
        const type = typeof info?.type === 'string' ? info.type : ''
        if (!sessionId || !targetId) return
        if (type !== 'page' && type !== 'iframe') return

        this.#registerAttachedSession({
          sessionId,
          targetId,
          type,
          title: typeof info.title === 'string' ? info.title : '',
          url: typeof info.url === 'string' ? info.url : '',
          openerId: typeof info.openerId === 'string' ? info.openerId : null,
          browserContextId: typeof info.browserContextId === 'string' ? info.browserContextId : null,
          parentSessionId,
        })

        this.#initializeSession(sessionId, type, parentSessionId).catch((err) => {
          this.#reportError(err, `init_session:${type}:${sessionId}`)
        })
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Target.detachedFromTarget', (params) => {
        const sessionId = typeof params?.sessionId === 'string' ? params.sessionId : ''
        const targetId = typeof params?.targetId === 'string' ? params.targetId : ''
        this.#handleDetachedSession(sessionId, targetId)
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Page.frameAttached', (params, sessionId) => {
        if (!sessionId) return
        const frameId = typeof params?.frameId === 'string' ? params.frameId : ''
        if (!frameId) return
        const parentId = typeof params?.parentFrameId === 'string' ? params.parentFrameId : null
        this.#upsertFrame(sessionId, {
          frameId,
          parentId,
          url: '',
          name: '',
          loaderId: '',
          securityOrigin: '',
        })
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Page.frameNavigated', (params, sessionId) => {
        if (!sessionId) return
        const frame = params?.frame
        const frameId = typeof frame?.id === 'string' ? frame.id : ''
        if (!frameId) return

        const parentId = typeof frame.parentId === 'string' ? frame.parentId : null
        const url = typeof frame.url === 'string' ? frame.url : ''
        this.#upsertFrame(sessionId, {
          frameId,
          parentId,
          url,
          name: typeof frame.name === 'string' ? frame.name : '',
          loaderId: typeof frame.loaderId === 'string' ? frame.loaderId : '',
          securityOrigin: typeof frame.securityOrigin === 'string' ? frame.securityOrigin : '',
        })

        const meta = this.#sessionToTarget.get(sessionId)
        if (!parentId && meta) {
          if (meta.type === 'page') {
            const page = this.#pageTargets.get(meta.targetId)
            if (page) {
              this.#pageTargets.set(meta.targetId, { ...page, url })
            }
          } else if (meta.type === 'iframe') {
            const oopif = this.#oopifSessions.get(sessionId)
            if (oopif) {
              this.#oopifSessions.set(sessionId, { ...oopif, url })
            }
          }
        }
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Page.frameDetached', (params, sessionId) => {
        if (!sessionId) return
        const frameId = typeof params?.frameId === 'string' ? params.frameId : ''
        if (!frameId) return
        const reason = typeof params?.reason === 'string' ? params.reason : 'remove'
        this.#removeFrame(sessionId, frameId, reason)
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Fetch.requestPaused', (params, sessionId) => {
        if (!sessionId) return
        this.#handleFetchRequestPaused(params, sessionId).catch((err) => {
          this.#reportError(err, `fetch_request_paused:${sessionId}`)
        })
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('cdp:reconnected', () => {
        this.#handleReconnect().catch((err) => {
          this.#reportError(err, 'cdp_reconnected')
        })
      }),
    )
  }

  #unbindListeners() {
    for (const off of this.#unsubscribers) {
      try {
        off()
      } catch {
        // ignore
      }
    }
    this.#unsubscribers.length = 0
  }

  /**
   * @param {Record<string, any>} info
   */
  #upsertPageTarget(info) {
    const targetId = extractTargetId(info)
    if (!targetId) return
    const prev = this.#pageTargets.get(targetId)
    const knownSession = this.#targetToSession.get(targetId) ?? prev?.sessionId ?? null
    this.#pageTargets.set(targetId, {
      targetId,
      type: typeof info.type === 'string' ? info.type : (prev?.type ?? 'page'),
      title: typeof info.title === 'string' ? info.title : (prev?.title ?? ''),
      url: typeof info.url === 'string' ? info.url : (prev?.url ?? ''),
      attached: Boolean(knownSession ?? info.attached),
      sessionId: knownSession,
      openerId: typeof info.openerId === 'string' ? info.openerId : (prev?.openerId ?? null),
      browserContextId:
        typeof info.browserContextId === 'string' ? info.browserContextId : (prev?.browserContextId ?? null),
    })
  }

  /**
   * @param {{
   *   sessionId: string,
   *   targetId: string,
   *   type: string,
   *   title: string,
   *   url: string,
   *   openerId: string | null,
   *   browserContextId: string | null,
   *   parentSessionId: string | undefined,
   * }} entry
   */
  #registerAttachedSession({
    sessionId,
    targetId,
    type,
    title,
    url,
    openerId,
    browserContextId,
    parentSessionId,
  }) {
    const rootTargetId = type === 'iframe' ? this.#resolveRootTargetId(parentSessionId, targetId) : targetId

    this.#sessionToTarget.set(sessionId, {
      targetId,
      type,
      parentSessionId,
      rootTargetId,
    })
    this.#targetToSession.set(targetId, sessionId)

    if (type === 'page') {
      const prev = this.#pageTargets.get(targetId)
      this.#pageTargets.set(targetId, {
        targetId,
        type: 'page',
        title: title || prev?.title || '',
        url: url || prev?.url || '',
        attached: true,
        sessionId,
        openerId: openerId ?? prev?.openerId ?? null,
        browserContextId: browserContextId ?? prev?.browserContextId ?? null,
      })
    } else if (type === 'iframe') {
      this.#oopifSessions.set(sessionId, {
        sessionId,
        targetId,
        rootTargetId,
        parentSessionId,
        type: 'iframe',
        title,
        url,
      })
      // 在 Chromium 中，OOPIF 的 targetId 即其所在父页面中的 frameId
      this.#upsertFrame(sessionId, {
        frameId: targetId,
        parentId: parentSessionId ? (this.#sessionToTarget.get(parentSessionId)?.targetId ?? null) : null,
        url,
        name: title,
        loaderId: '',
        securityOrigin: '',
      })
    }
  }

  /**
   * 对新附着的 page / iframe session 仅启用 Page.enable（绝不调用 Runtime enable），
   * 并对 page session 递归开启 Target.setAutoAttach 追踪跨域 OOPIF。
   * @param {string} sessionId
   * @param {string} type
   * @param {string | undefined} [parentSessionId]
   * @returns {Promise<void>}
   */
  #initializeSession(sessionId, type, parentSessionId) {
    const existing = this.#sessionInitPromises.get(sessionId)
    if (existing) return existing

    const initPromise = (async () => {
      await this.#connection.send('Page.enable', {}, { sessionId })

      if (type === 'page') {
        await this.#connection.send(
          'Target.setAutoAttach',
          {
            autoAttach: true,
            waitForDebuggerOnStart: false,
            flatten: true,
          },
          { sessionId },
        )
      }

      const inheritedPolicy =
        (parentSessionId ? this.#domainPolicies.get(parentSessionId) : undefined) ?? this.#defaultDomainPolicy
      if (inheritedPolicy && !this.#domainPolicies.has(sessionId)) {
        await this.setDomainPolicy(sessionId, inheritedPolicy)
      }
    })()

    this.#sessionInitPromises.set(sessionId, initPromise)
    return initPromise
  }

  /**
   * @param {string | undefined} parentSessionId
   * @param {string} fallbackTargetId
   * @returns {string}
   */
  #resolveRootTargetId(parentSessionId, fallbackTargetId) {
    let cursor = parentSessionId
    const visited = new Set()
    while (cursor && !visited.has(cursor)) {
      visited.add(cursor)
      const meta = this.#sessionToTarget.get(cursor)
      if (!meta) break
      if (meta.type === 'page') return meta.targetId
      if (!meta.parentSessionId) return meta.rootTargetId || meta.targetId
      cursor = meta.parentSessionId
    }
    return fallbackTargetId
  }

  /**
   * @param {string} sessionId
   * @param {{
   *   frameId: string,
   *   parentId: string | null,
   *   url: string,
   *   name: string,
   *   loaderId: string,
   *   securityOrigin: string,
   * }} frameData
   */
  #upsertFrame(sessionId, frameData) {
    const meta = this.#sessionToTarget.get(sessionId)
    const rootTargetId = meta?.rootTargetId ?? meta?.targetId ?? sessionId
    const isOopif = meta?.type === 'iframe' || this.#oopifSessions.has(sessionId)

    let bucket = this.#frameRegistry.get(rootTargetId)
    if (!bucket) {
      bucket = new Map()
      this.#frameRegistry.set(rootTargetId, bucket)
    }

    const prev = bucket.get(frameData.frameId)
    bucket.set(frameData.frameId, {
      frameId: frameData.frameId,
      targetId: rootTargetId,
      sessionId,
      parentId: frameData.parentId ?? prev?.parentId ?? null,
      url: frameData.url || prev?.url || '',
      name: frameData.name || prev?.name || '',
      loaderId: frameData.loaderId || prev?.loaderId || '',
      securityOrigin: frameData.securityOrigin || prev?.securityOrigin || '',
      isOopif,
    })

    this.#frameToSession.set(frameData.frameId, {
      targetId: rootTargetId,
      sessionId,
    })
  }

  /**
   * @param {string} sessionId
   * @param {string} frameId
   * @param {string} reason
   */
  #removeFrame(sessionId, frameId, reason) {
    const meta = this.#sessionToTarget.get(sessionId)
    const rootTargetId = meta?.rootTargetId ?? meta?.targetId
    const bucket = rootTargetId ? this.#frameRegistry.get(rootTargetId) : undefined
    const existing = bucket?.get(frameId)

    // 当 Chromium 将同源 frame 切换为 OOPIF 时，父 session 会触发 reason='swap' 的 frameDetached，
    // 若新 OOPIF session 已经接管该 frameId，禁止误删。
    if (reason === 'swap' && existing && existing.sessionId !== sessionId) {
      return
    }

    if (bucket && existing && existing.sessionId === sessionId) {
      bucket.delete(frameId)
      if (bucket.size === 0) {
        this.#frameRegistry.delete(rootTargetId)
      }
    }

    const mapped = this.#frameToSession.get(frameId)
    if (mapped && mapped.sessionId === sessionId) {
      this.#frameToSession.delete(frameId)
    }
  }

  /**
   * @param {string} sessionId
   * @param {string} targetIdHint
   */
  #handleDetachedSession(sessionId, targetIdHint) {
    const meta = sessionId ? this.#sessionToTarget.get(sessionId) : undefined
    const targetId = targetIdHint || meta?.targetId || ''

    if (sessionId) {
      this.#sessionToTarget.delete(sessionId)
      this.#oopifSessions.delete(sessionId)
      this.#domainPolicies.delete(sessionId)
      this.#sessionInitPromises.delete(sessionId)
    }

    if (targetId && this.#targetToSession.get(targetId) === sessionId) {
      this.#targetToSession.delete(targetId)
    }

    if (targetId && this.#pageTargets.has(targetId)) {
      const page = this.#pageTargets.get(targetId)
      if (page && (!sessionId || page.sessionId === sessionId)) {
        this.#pageTargets.set(targetId, {
          ...page,
          attached: false,
          sessionId: null,
        })
      }
    }

    if (sessionId) {
      for (const [rootTargetId, bucket] of [...this.#frameRegistry.entries()]) {
        for (const [fid, rec] of [...bucket.entries()]) {
          if (rec.sessionId === sessionId) {
            bucket.delete(fid)
          }
        }
        if (bucket.size === 0) {
          this.#frameRegistry.delete(rootTargetId)
        }
      }
      for (const [fid, mapped] of [...this.#frameToSession.entries()]) {
        if (mapped.sessionId === sessionId) {
          this.#frameToSession.delete(fid)
        }
      }
    }
  }

  /**
   * @param {string} targetId
   */
  #removeTarget(targetId) {
    const sessionId = this.#targetToSession.get(targetId)
    if (sessionId) {
      this.#handleDetachedSession(sessionId, targetId)
    }
    this.#pageTargets.delete(targetId)
    this.#frameRegistry.delete(targetId)
    this.#targetToSession.delete(targetId)
  }

  /**
   * 处理 Fetch.requestPaused 拦截事件。
   * @param {Record<string, any>} params
   * @param {string} sessionId
   */
  async #handleFetchRequestPaused(params, sessionId) {
    const policy = this.#domainPolicies.get(sessionId)
    if (!policy) return

    const requestId = params?.requestId
    if (typeof requestId !== 'string' || requestId.length === 0) return

    const url = typeof params?.request?.url === 'string' ? params.request.url : ''
    const verdict = evaluateUrlPolicy(url, policy)

    if (!verdict.allowed) {
      await this.#connection.send(
        'Fetch.failRequest',
        {
          requestId,
          errorReason: 'BlockedByClient',
        },
        { sessionId },
      )

      const detail = {
        sessionId,
        requestId,
        url,
        reason: verdict.reason,
        matchedRule: verdict.matchedRule,
        resourceType: params?.resourceType,
        frameId: params?.frameId,
      }

      if (typeof policy.onBlocked === 'function') {
        try {
          policy.onBlocked(detail)
        } catch (err) {
          this.#reportError(err, 'policy_onBlocked')
        }
      }
      if (this.#onBlocked && this.#onBlocked !== policy.onBlocked) {
        try {
          this.#onBlocked(detail)
        } catch (err) {
          this.#reportError(err, 'router_onBlocked')
        }
      }
      return
    }

    await this.#connection.send('Fetch.continueRequest', { requestId }, { sessionId })
  }

  async #handleReconnect() {
    this.#oopifSessions.clear()
    this.#sessionToTarget.clear()
    this.#targetToSession.clear()
    this.#frameRegistry.clear()
    this.#frameToSession.clear()
    this.#sessionInitPromises.clear()
    this.#attachPromises.clear()
    for (const [tid, page] of this.#pageTargets.entries()) {
      this.#pageTargets.set(tid, { ...page, attached: false, sessionId: null })
    }
    if (this.#started) {
      await this.#enableDiscovery()
    }
  }

  /**
   * @param {unknown} err
   * @param {string} context
   */
  #reportError(err, context) {
    if (this.#onError) {
      try {
        this.#onError(err, context)
      } catch {
        // never propagate error handler failures
      }
    }
  }
}
