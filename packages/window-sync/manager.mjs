/**
 * Spectra v2 多窗口同步管理器（WindowSyncManager v2）。
 * - 为每个受控 Profile 维护有界 FollowerQueue（最大深度 128，连续滚动/输入自动尾缘合并防积压）
 * - 主控采集走零轮询 StealthExecutor.startLongPollPump（CDP 轮询次数 = 0，零 Runtime enable）
 * - 受控重放走 SessionRouter 持久化 flatten sessionId（点击 ≤ 2 RTT）
 * - 地址栏导航走跨平台纯 CDP cdp-nav-sync（B9 确认口径，零 Win32 钩子、零 600ms Ctrl+L）
 * - reconcileRunningProfiles(runningIds) 自动收敛已关闭主控/受控窗口（彻底消除旧版未接线与闭包过期引用 Bug）
 * - applyLayout / syncTabs 严格使用 targetId，杜绝旧版 .id Bug
 */

import { ConflictError, ValidationError } from '../core/errors.mjs'
import { safeErrorText } from '../core/redaction.mjs'
import { createCdpNavSync, isSyncableNavUrl } from './address-bar/cdp-nav-sync.mjs'
import { startMasterCapture } from './capture.mjs'
import { computeActionJitterMs, createFollowerReplayer, validateWebUrl } from './replay.mjs'
import {
  computeMultiDisplayTileBounds,
  computeTileBounds,
  DEFAULT_SETTINGS,
  delay,
  normalizedSettings,
} from './tile.mjs'

export { DEFAULT_SETTINGS, normalizedSettings }

const DEFAULT_MAX_QUEUE_DEPTH = 128

/**
 * 提取动作的合并归并键（连续相同目标的 scroll 或 input 可安全尾缘覆盖）。
 * @param {Record<string, any>} action
 * @returns {string | null}
 */
function coalescingKey(action) {
  if (!action || typeof action !== 'object') return null
  if (action.kind !== 'scroll' && action.kind !== 'input') return null
  const tabKey = Number.isInteger(action.tabIndex) ? String(action.tabIndex) : '0'
  const pathKey =
    Array.isArray(action.shadowPath) && action.shadowPath.length > 0
      ? action.shadowPath.join(' >> ')
      : String(action.selector ?? (action.isRoot ? '__root__' : ''))
  return `${action.kind}:${tabKey}:${pathKey}`
}

/**
 * 单受控窗口有界动作队列（最大深度默认 128，支持连续 scroll / input 尾缘合并与抗关联抖动）。
 */
export class FollowerQueue {
  #maxDepth
  #handler
  #onError
  #random
  /** @type {Array<{ action: Record<string, any>, settings: Record<string, any> }>} */
  #items = []
  #draining = false
  #disposed = false
  #processed = 0
  #coalesced = 0
  #dropped = 0
  #errors = 0
  /** @type {Promise<void> | null} */
  #drainPromise = null

  /**
   * @param {{
   *   maxDepth?: number,
   *   handler: (action: Record<string, any>, settings: Record<string, any>) => Promise<unknown>,
   *   onError?: (err: unknown, action: Record<string, any>) => void,
   *   random?: () => number,
   * }} options
   */
  constructor({ maxDepth = DEFAULT_MAX_QUEUE_DEPTH, handler, onError = undefined, random = Math.random }) {
    if (typeof handler !== 'function') {
      throw new TypeError('FollowerQueue requires a handler function')
    }
    this.#maxDepth = Math.max(1, Math.floor(Number(maxDepth) || DEFAULT_MAX_QUEUE_DEPTH))
    this.#handler = handler
    this.#onError = typeof onError === 'function' ? onError : null
    this.#random = random
  }

  /**
   * 入队单条同步动作（连续 scroll / input 自动尾缘合并；超限时优先丢弃最旧 scroll 防止积压）。
   * @param {Record<string, any>} action
   * @param {Record<string, any>} [settings]
   * @returns {{ enqueued: boolean, coalesced: boolean, dropped: boolean, depth: number }}
   */
  enqueue(action, settings = DEFAULT_SETTINGS) {
    if (this.#disposed) {
      return { enqueued: false, coalesced: false, dropped: false, depth: 0 }
    }

    const incomingKey = coalescingKey(action)
    if (incomingKey && this.#items.length > 0) {
      const tail = this.#items[this.#items.length - 1]
      if (coalescingKey(tail.action) === incomingKey) {
        this.#items[this.#items.length - 1] = { action, settings }
        this.#coalesced += 1
        this.#ensureDrain()
        return { enqueued: true, coalesced: true, dropped: false, depth: this.#items.length }
      }
    }

    let dropped = false
    if (this.#items.length >= this.#maxDepth) {
      const oldestScrollIdx = this.#items.findIndex((entry) => entry.action?.kind === 'scroll')
      if (oldestScrollIdx >= 0) {
        this.#items.splice(oldestScrollIdx, 1)
      } else {
        this.#items.shift()
      }
      this.#dropped += 1
      dropped = true
    }

    this.#items.push({ action, settings })
    this.#ensureDrain()
    return { enqueued: true, coalesced: false, dropped, depth: this.#items.length }
  }

  get size() {
    return this.#items.length
  }

  get maxDepth() {
    return this.#maxDepth
  }

  stats() {
    return {
      pending: this.#items.length,
      maxDepth: this.#maxDepth,
      processed: this.#processed,
      coalesced: this.#coalesced,
      dropped: this.#dropped,
      errors: this.#errors,
    }
  }

  async flush() {
    if (this.#drainPromise) {
      await this.#drainPromise
    }
  }

  clear() {
    this.#items.length = 0
  }

  dispose() {
    this.#disposed = true
    this.#items.length = 0
  }

  #ensureDrain() {
    if (this.#draining || this.#disposed) return
    this.#draining = true
    const run = (async () => {
      try {
        while (!this.#disposed && this.#items.length > 0) {
          const next = this.#items.shift()
          if (!next) break
          const jitterMs = computeActionJitterMs(next.action, next.settings, this.#random)
          if (jitterMs > 0) {
            await delay(jitterMs)
          }
          if (this.#disposed) break
          try {
            await this.#handler(next.action, next.settings)
            this.#processed += 1
          } catch (err) {
            this.#errors += 1
            if (this.#onError) {
              try {
                this.#onError(err, next.action)
              } catch {
                // ignore
              }
            }
          }
        }
      } finally {
        this.#draining = false
        if (this.#drainPromise === run) {
          this.#drainPromise = null
        }
        if (!this.#disposed && this.#items.length > 0) {
          this.#ensureDrain()
        }
      }
    })()
    this.#drainPromise = run
  }
}

/**
 * 判断动作类型在当前设置下是否允许同步。
 * @param {Record<string, any>} action
 * @param {ReturnType<typeof normalizedSettings>} settings
 * @returns {boolean}
 */
function isActionEnabled(action, settings) {
  if (!action || typeof action !== 'object') return false
  if (action.kind === 'click') return settings.syncClicks
  if (action.kind === 'input') return settings.syncTyping
  if (action.kind === 'key') return settings.syncKeys
  if (action.kind === 'scroll') return settings.syncScroll
  if (action.kind === 'navigate') return settings.syncNavigation
  if (action.kind === 'openTab' || action.kind === 'closeTab' || action.kind === 'activateTab') {
    return settings.syncTabs
  }
  return true
}

/**
 * 从 browserPool 统一提取当前运行中的 profileId 集合。
 * @param {Record<string, any>} browserPool
 * @returns {Set<string>}
 */
function getPoolRunningIds(browserPool) {
  if (typeof browserPool?.listRunning === 'function') {
    const items = browserPool.listRunning()
    return new Set(
      (Array.isArray(items) ? items : [])
        .map((item) => (typeof item === 'string' ? item : item?.profileId))
        .filter((id) => typeof id === 'string' && id.length > 0),
    )
  }
  if (typeof browserPool?.runningProfileIds === 'function') {
    return new Set(browserPool.runningProfileIds().map(String))
  }
  return new Set()
}

/**
 * 通过 CDP 获取某个运行中 Profile 的首个 page targetId（严格使用 targetId）。
 * @param {Record<string, any>} browserPool
 * @param {string} profileId
 */
async function resolveFirstPageTarget(browserPool, profileId) {
  const conn = browserPool.getConnection(profileId)
  if (conn?.targetId) {
    return { cdp: conn.cdp, targetId: conn.targetId, sessionId: conn.sessionId ?? null }
  }
  const targets =
    typeof browserPool.getTargets === 'function'
      ? await browserPool.getTargets(profileId)
      : ((await conn.cdp.send('Target.getTargets', {}))?.targetInfos ?? [])
  const page = targets.find((t) => t?.type === 'page' && typeof t.targetId === 'string')
  if (!page) {
    throw new ConflictError(`环境 ${profileId} 没有可操作的网页目标`)
  }
  return { cdp: conn.cdp, targetId: page.targetId, sessionId: conn.sessionId ?? null }
}

/**
 * 通过 CDP Browser.getWindowForTarget + Browser.setWindowBounds 设置窗口位置尺寸。
 * @param {Record<string, any>} browserPool
 * @param {string} profileId
 * @param {{ left?: number, top?: number, width?: number, height?: number }} bounds
 */
async function setProfileWindowBounds(browserPool, profileId, bounds) {
  if (typeof browserPool?.setWindowBounds === 'function') {
    await browserPool.setWindowBounds(profileId, bounds)
    return
  }
  const { cdp, targetId } = await resolveFirstPageTarget(browserPool, profileId)
  const win = await cdp.send('Browser.getWindowForTarget', { targetId })
  const windowId = win?.windowId
  if (!Number.isInteger(windowId)) {
    throw new Error(`无法获取环境 ${profileId} 的窗口句柄`)
  }
  await cdp.send('Browser.setWindowBounds', {
    windowId,
    bounds: {
      windowState: 'normal',
      ...(bounds.left !== undefined ? { left: Math.round(bounds.left) } : {}),
      ...(bounds.top !== undefined ? { top: Math.round(bounds.top) } : {}),
      ...(bounds.width !== undefined ? { width: Math.round(bounds.width) } : {}),
      ...(bounds.height !== undefined ? { height: Math.round(bounds.height) } : {}),
    },
  })
}

/**
 * 通过 CDP 获取环境当前窗口尺寸与坐标。
 * @param {Record<string, any>} browserPool
 * @param {string} profileId
 */
async function getProfileWindowBounds(browserPool, profileId) {
  if (typeof browserPool?.getWindowBounds === 'function') {
    return browserPool.getWindowBounds(profileId)
  }
  const { cdp, targetId } = await resolveFirstPageTarget(browserPool, profileId)
  const win = await cdp.send('Browser.getWindowForTarget', { targetId })
  if (win?.bounds) return win.bounds
  const res = await cdp.send('Browser.getWindowBounds', { windowId: win.windowId })
  return res?.bounds ?? { left: 0, top: 0, width: 1280, height: 800 }
}

/**
 * 创建 Spectra v2 多窗口同步管理器。
 * @param {{
 *   browserPool: Record<string, any>,
 *   eventBus?: { emit?: Function } | null,
 *   audit?: { record?: Function, append?: Function } | null,
 *   platform?: string,
 *   random?: () => number,
 *   maxQueueDepth?: number,
 *   heartbeatMs?: number,
 * }} deps
 */
export function createWindowSyncManager({
  browserPool,
  eventBus = null,
  audit = null,
  platform = process.platform,
  random = Math.random,
  maxQueueDepth = DEFAULT_MAX_QUEUE_DEPTH,
  heartbeatMs = 25_000,
}) {
  if (!browserPool || typeof browserPool.getConnection !== 'function') {
    throw new ValidationError('createWindowSyncManager 需要包含 getConnection 的 browserPool')
  }

  let generation = 0
  let state = 'stopped'
  let message = '窗口同步尚未启动'
  /** @type {string | null} */
  let masterProfileId = null
  /** @type {ReturnType<typeof normalizedSettings>} */
  let currentSettings = { ...DEFAULT_SETTINGS }
  /** @type {string | null} */
  let startedAt = null
  /** @type {string | null} */
  let lastActionAt = null
  let actionCount = 0
  let errorCount = 0
  let navSyncCount = 0

  /**
   * 当前活跃会话（可变引用，彻底消除旧版闭包捕获过期 followerProfileIds 的 Bug！）
   * @type {{
   *   generation: number,
   *   masterProfileId: string,
   *   activeFollowers: Set<string>,
   *   followers: Map<string, { profileId: string, cdp: any, replayer: any, queue: FollowerQueue }>,
   *   capture: { stop: () => Promise<void>, router: any, executor: any, getTrackedTargets: () => string[] } | null,
   *   navSync: { start: () => void, stop: () => void, stats: () => any } | null,
   *   settings: ReturnType<typeof normalizedSettings>,
   * } | null}
   */
  let activeSession = null

  function recordAudit(event) {
    try {
      const fn = audit?.record ?? audit?.append
      if (typeof fn !== 'function') return
      fn({
        category: 'window_sync',
        action: event.action,
        actorType: 'system',
        actorId: event.actorId ?? 'window-sync',
        resourceType: event.resourceType ?? 'window_sync',
        resourceId: event.resourceId ?? masterProfileId ?? '',
        outcome: event.outcome ?? 'success',
        detail: event.detail ?? {},
      })
    } catch {
      // ignore
    }
  }

  function emitEvent(topic, data) {
    try {
      eventBus?.emit?.(topic, data)
    } catch {
      // ignore
    }
  }

  function buildQueueStats() {
    /** @type {Record<string, ReturnType<FollowerQueue['stats']>>} */
    const map = {}
    if (!activeSession) return map
    for (const [id, entry] of activeSession.followers.entries()) {
      map[id] = entry.queue.stats()
    }
    return map
  }

  function status() {
    const followerIds = activeSession ? [...activeSession.activeFollowers] : []
    return {
      state,
      message,
      masterProfileId,
      followerProfileIds: followerIds,
      settings: { ...currentSettings },
      startedAt,
      lastActionAt,
      actionCount,
      errorCount,
      navSyncCount,
      queueStats: buildQueueStats(),
    }
  }

  /**
   * 销毁单个受控窗口句柄。
   * @param {{ followers: Map<string, any>, activeFollowers: Set<string> }} session
   * @param {string} profileId
   */
  function removeFollowerFromSession(session, profileId) {
    session.activeFollowers.delete(profileId)
    const entry = session.followers.get(profileId)
    if (entry) {
      session.followers.delete(profileId)
      try {
        entry.queue.dispose()
      } catch {
        // ignore
      }
      try {
        entry.replayer.dispose()
      } catch {
        // ignore
      }
    }
  }

  /**
   * 启动多窗口同步（主控零轮询采集 + 持久 sessionId 重放 + 跨平台 CDP 地址栏导航同步）。
   * @param {{
   *   masterProfileId?: string,
   *   mainProfileId?: string,
   *   followerProfileIds?: string[],
   *   settings?: Record<string, any>,
   * }} [options]
   */
  async function start(options = {}) {
    const masterId = String(options.masterProfileId ?? options.mainProfileId ?? '').trim()
    const followerIds = [
      ...new Set((Array.isArray(options.followerProfileIds) ? options.followerProfileIds : []).map(String)),
    ].filter((id) => id.length > 0 && id !== masterId)

    if (!masterId || followerIds.length < 1) {
      throw new ValidationError('请选择 1 个主控环境和至少 1 个不同的受控环境', {
        details: { reasonCode: 'INVALID_SYNC_PROFILES' },
      })
    }

    const settings = normalizedSettings(options.settings)
    const runningSet = getPoolRunningIds(browserPool)
    const requiredIds = [masterId, ...followerIds]
    const missing = requiredIds.filter((id) => {
      if (runningSet.size > 0 && !runningSet.has(id)) return true
      try {
        const conn = browserPool.getConnection(id)
        return !conn?.cdp
      } catch {
        return true
      }
    })
    if (missing.length > 0) {
      throw new ConflictError(`有 ${missing.length} 个环境尚未运行，请先启动后再开启同步`, {
        details: { reasonCode: 'PROFILES_NOT_RUNNING', missingProfileIds: missing },
      })
    }

    if (activeSession) {
      await stop('restart')
    }

    const gen = ++generation
    state = 'starting'
    masterProfileId = masterId
    currentSettings = settings
    actionCount = 0
    errorCount = 0
    navSyncCount = 0
    message = '正在建立主控与受控窗口同步通道…'

    const session = {
      generation: gen,
      masterProfileId: masterId,
      activeFollowers: new Set(followerIds),
      followers: new Map(),
      capture: null,
      navSync: null,
      settings,
    }

    try {
      const masterConn = browserPool.getConnection(masterId)

      // 1. 为每个受控窗口装配持久 Replayer 与有界 FollowerQueue(128)
      for (const fId of followerIds) {
        const fConn = browserPool.getConnection(fId)
        const replayer = createFollowerReplayer({
          cdp: fConn.cdp,
          random,
        })
        await replayer.ensureStarted()

        const queue = new FollowerQueue({
          maxDepth: maxQueueDepth,
          random,
          handler: async (action) => {
            if (gen !== generation || !session.activeFollowers.has(fId)) return
            await replayer.replay(action, { settings, applyJitter: false })
          },
          onError: (err, action) => {
            if (gen !== generation) return
            errorCount += 1
            message = `同步到部分窗口失败，已继续运行（累计 ${errorCount} 次）`
            emitEvent('sync.action_error', {
              profileId: fId,
              actionKind: action?.kind ?? 'unknown',
              error: safeErrorText(err),
              errorCount,
            })
          },
        })

        session.followers.set(fId, {
          profileId: fId,
          cdp: fConn.cdp,
          replayer,
          queue,
        })
      }

      // 2. 启动主控零轮询 Long-Poll 采集（每次派发均读取实时 session.activeFollowers，杜绝过期闭包引用）
      const capture = await startMasterCapture({
        cdp: masterConn.cdp,
        heartbeatMs,
        onAction: (action) => {
          if (gen !== generation || activeSession !== session) return
          if (!isActionEnabled(action, settings)) return
          actionCount += 1
          lastActionAt = new Date().toISOString()
          for (const fId of session.activeFollowers) {
            const entry = session.followers.get(fId)
            entry?.queue.enqueue(action, settings)
          }
        },
        onError: (err) => {
          if (gen !== generation) return
          errorCount += 1
          emitEvent('sync.capture_error', {
            masterProfileId: masterId,
            error: safeErrorText(err),
          })
        },
      })
      session.capture = capture

      // 3. 启动跨平台 CDP 地址栏 / 主帧导航同步（B9）
      if (settings.syncNavigation) {
        const navSync = createCdpNavSync({
          masterCdp: masterConn.cdp,
          masterRouter: capture.router,
          getFollowers: () =>
            [...session.activeFollowers]
              .map((id) => session.followers.get(id))
              .filter(Boolean)
              .map((entry) => ({
                profileId: entry.profileId,
                cdp: entry.cdp,
                replayer: entry.replayer,
                router: entry.replayer.router,
              })),
          getTabIndex: (targetId) => {
            const idx = capture.getTrackedTargets().indexOf(targetId)
            return Math.max(idx, 0)
          },
          onSynced: (detail) => {
            if (gen !== generation) return
            navSyncCount += 1
            lastActionAt = new Date().toISOString()
            emitEvent('sync.nav_synced', detail)
          },
          onError: (err, ctx) => {
            if (gen !== generation) return
            errorCount += 1
            emitEvent('sync.nav_error', {
              profileId: ctx?.profileId ?? null,
              error: safeErrorText(err),
            })
          },
        })
        navSync.start()
        session.navSync = navSync
      }

      activeSession = session
      state = 'running'
      startedAt = new Date().toISOString()
      message = `正在同步到 ${session.activeFollowers.size} 个受控窗口`

      recordAudit({
        action: 'sync.start',
        resourceId: masterId,
        outcome: 'success',
        detail: {
          masterProfileId: masterId,
          followerProfileIds: [...session.activeFollowers],
          settings,
        },
      })
      emitEvent('sync.started', status())
      return status()
    } catch (err) {
      session.navSync?.stop()
      await session.capture?.stop().catch(() => undefined)
      for (const fId of [...session.followers.keys()]) {
        removeFollowerFromSession(session, fId)
      }
      state = 'error'
      message = safeErrorText(err)
      emitEvent('sync.error', { masterProfileId: masterId, error: message })
      throw err
    }
  }

  /**
   * 停止当前多窗口同步会话并彻底回收所有事件泵、导航监听器、队列与 Replayer。
   * @param {string} [reason]
   */
  async function stop(reason = 'manual') {
    generation += 1
    const prev = activeSession
    activeSession = null

    if (prev) {
      try {
        prev.navSync?.stop()
      } catch {
        // ignore
      }
      try {
        await prev.capture?.stop()
      } catch {
        // ignore
      }
      for (const fId of [...prev.followers.keys()]) {
        removeFollowerFromSession(prev, fId)
      }
    }

    const wasRunning = state !== 'stopped'
    const prevMaster = masterProfileId
    state = 'stopped'
    masterProfileId = null
    startedAt = null
    message = '窗口同步已停止'

    if (wasRunning && reason !== 'restart') {
      recordAudit({
        action: 'sync.stop',
        resourceId: prevMaster ?? '',
        outcome: 'success',
        detail: { reason, actionCount, errorCount, navSyncCount },
      })
      emitEvent('sync.stopped', { reason, actionCount, errorCount, navSyncCount })
    }

    return status()
  }

  /**
   * 根据当前实际运行中的 Profile IDs 自动收敛同步会话：
   * - 主控已关闭 -> 自动 stop()
   * - 全部受控已关闭 -> 自动 stop()
   * - 部分受控已关闭 -> 实时从 activeFollowers 移除并销毁对应队列/Replayer，剩余受控无缝继续同步
   * @param {Iterable<string> | null | undefined} [runningIds]
   */
  async function reconcileRunningProfiles(runningIds = undefined) {
    if (!activeSession || (state !== 'running' && state !== 'starting')) {
      return status()
    }

    const runningSet =
      runningIds !== undefined && runningIds !== null
        ? new Set(Array.from(runningIds, String))
        : getPoolRunningIds(browserPool)

    const session = activeSession
    if (!runningSet.has(session.masterProfileId)) {
      await stop('master_closed')
      message = '主控窗口已关闭，同步已自动停止'
      emitEvent('sync.reconciled', { reason: 'master_closed', status: status() })
      return status()
    }

    const closedFollowers = [...session.activeFollowers].filter((id) => !runningSet.has(id))
    if (closedFollowers.length === 0) {
      return status()
    }

    for (const closedId of closedFollowers) {
      removeFollowerFromSession(session, closedId)
    }

    if (session.activeFollowers.size === 0) {
      await stop('followers_closed')
      message = '受控窗口均已关闭，同步已自动停止'
      emitEvent('sync.reconciled', {
        reason: 'followers_closed',
        removedProfileIds: closedFollowers,
        status: status(),
      })
      return status()
    }

    message = `已移除 ${closedFollowers.length} 个已关闭窗口，继续同步到 ${session.activeFollowers.size} 个受控窗口`
    recordAudit({
      action: 'sync.reconcile',
      resourceId: session.masterProfileId,
      outcome: 'success',
      detail: {
        removedProfileIds: closedFollowers,
        remainingFollowerIds: [...session.activeFollowers],
      },
    })
    emitEvent('sync.reconciled', {
      reason: 'followers_pruned',
      removedProfileIds: closedFollowers,
      remainingFollowerIds: [...session.activeFollowers],
    })
    return status()
  }

  /**
   * 执行窗口排布操作：tile / overlap / cascade / uniform_size / bring_to_front。
   * @param {'tile' | 'overlap' | 'cascade' | 'uniform_size' | 'bring_to_front'} action
   * @param {{
   *   profileIds?: string[],
   *   masterProfileId?: string,
   *   followerProfileIds?: string[],
   *   displays?: Array<Record<string, any>>,
   *   workArea?: { x?: number, y?: number, width: number, height: number },
   *   layout?: 'grid' | 'overlap' | 'cascade' | 'horizontal' | 'vertical',
   *   gap?: number,
   *   minWidth?: number,
   *   minHeight?: number,
   * }} [options]
   */
  async function applyLayout(action = 'tile', options = {}) {
    const normalizedAction = String(action || 'tile')
      .trim()
      .toLowerCase()
    const runningSet = getPoolRunningIds(browserPool)
    const rawIds =
      Array.isArray(options.profileIds) && options.profileIds.length > 0
        ? options.profileIds
        : [
            ...(options.masterProfileId
              ? [options.masterProfileId]
              : masterProfileId
                ? [masterProfileId]
                : []),
            ...(Array.isArray(options.followerProfileIds)
              ? options.followerProfileIds
              : activeSession
                ? [...activeSession.activeFollowers]
                : []),
          ]
    const targetIds = [...new Set(rawIds.map(String))].filter(
      (id) => id.length > 0 && (runningSet.size === 0 || runningSet.has(id)),
    )

    if (normalizedAction === 'bring_to_front') {
      if (targetIds.length < 1) {
        throw new ValidationError('至少需要 1 个运行中的环境')
      }
      for (const id of [...targetIds].reverse()) {
        const { cdp, targetId, sessionId } = await resolveFirstPageTarget(browserPool, id)
        const sid =
          sessionId ?? (await cdp.send('Target.attachToTarget', { targetId, flatten: true }))?.sessionId
        if (sid) {
          await cdp.send('Page.bringToFront', {}, { sessionId: sid })
        }
      }
      recordAudit({
        action: 'sync.layout',
        outcome: 'success',
        detail: { layoutAction: 'bring_to_front', profileIds: targetIds },
      })
      emitEvent('sync.layout_applied', { action: 'bring_to_front', profileIds: targetIds })
      return { action: 'bring_to_front', profileIds: targetIds, applied: targetIds.length }
    }

    if (normalizedAction === 'uniform_size') {
      const refId = String(options.masterProfileId ?? masterProfileId ?? targetIds[0] ?? '').trim()
      const followers = targetIds.filter((id) => id !== refId)
      if (!refId || followers.length < 1) {
        throw new ValidationError('uniform_size 需要主控与至少 1 个受控运行环境')
      }
      const refBounds = await getProfileWindowBounds(browserPool, refId)
      const appliedBounds = []
      await Promise.all(
        followers.map(async (id) => {
          const cur = await getProfileWindowBounds(browserPool, id)
          const next = {
            left: cur.left,
            top: cur.top,
            width: refBounds.width,
            height: refBounds.height,
          }
          await setProfileWindowBounds(browserPool, id, next)
          appliedBounds.push({ profileId: id, bounds: next })
        }),
      )
      recordAudit({
        action: 'sync.layout',
        outcome: 'success',
        detail: { layoutAction: 'uniform_size', masterProfileId: refId, count: appliedBounds.length },
      })
      emitEvent('sync.layout_applied', { action: 'uniform_size', masterProfileId: refId })
      return { action: 'uniform_size', masterProfileId: refId, applied: appliedBounds }
    }

    if (normalizedAction === 'tile' || normalizedAction === 'overlap' || normalizedAction === 'cascade') {
      if (targetIds.length < 1) {
        throw new ValidationError('平铺布局至少需要 1 个运行中的环境')
      }
      const effectiveLayout = normalizedAction === 'tile' ? (options.layout ?? 'grid') : normalizedAction
      const boundsList =
        Array.isArray(options.displays) && options.displays.length > 0
          ? computeMultiDisplayTileBounds(targetIds.length, options.displays, {
              layout: /** @type {any} */ (effectiveLayout),
              platform,
              gap: options.gap,
              minWidth: options.minWidth,
              minHeight: options.minHeight,
            })
          : computeTileBounds(
              targetIds.length,
              options.workArea ?? { x: 0, y: 0, width: 1920, height: 1080 },
              {
                layout: /** @type {any} */ (effectiveLayout),
                platform,
                gap: options.gap,
                minWidth: options.minWidth,
                minHeight: options.minHeight,
              },
            )

      const placements = []
      await Promise.all(
        targetIds.map(async (profileId, idx) => {
          const b = boundsList[idx]
          if (!b) return
          await setProfileWindowBounds(browserPool, profileId, b)
          placements.push({ profileId, bounds: b })
        }),
      )

      recordAudit({
        action: 'sync.layout',
        outcome: 'success',
        detail: { layoutAction: normalizedAction, layout: effectiveLayout, count: placements.length },
      })
      emitEvent('sync.layout_applied', {
        action: normalizedAction,
        layout: effectiveLayout,
        count: placements.length,
      })
      return { action: normalizedAction, layout: effectiveLayout, placements }
    }

    throw new ValidationError(`不支持的布局操作: "${action}"`)
  }

  /**
   * 批量标签页同步操作（严格使用 targetId）：same_tabs / close_tabs / visit。
   * @param {'same_tabs' | 'close_tabs' | 'visit'} action
   * @param {{
   *   masterProfileId?: string,
   *   followerProfileIds?: string[],
   *   profileIds?: string[],
   *   url?: string,
   *   mode?: 'current' | 'others' | 'blank',
   *   newTab?: boolean,
   * }} [options]
   */
  async function syncTabs(action, options = {}) {
    const normalizedAction = String(action ?? '')
      .trim()
      .toLowerCase()
    const runningSet = getPoolRunningIds(browserPool)
    const resolveTargets = (ids) =>
      [...new Set((ids ?? []).map(String))].filter(
        (id) => id.length > 0 && (runningSet.size === 0 || runningSet.has(id)),
      )

    if (normalizedAction === 'same_tabs' || normalizedAction === 'mirror') {
      const refId = String(options.masterProfileId ?? masterProfileId ?? '').trim()
      const followers = resolveTargets(
        options.followerProfileIds ?? (activeSession ? [...activeSession.activeFollowers] : []),
      ).filter((id) => id !== refId)

      if (!refId || (runningSet.size > 0 && !runningSet.has(refId)) || followers.length < 1) {
        throw new ValidationError('same_tabs 需要运行中的主控环境与至少 1 个受控环境')
      }

      const masterTargets =
        typeof browserPool.getTargets === 'function'
          ? await browserPool.getTargets(refId)
          : ((await browserPool.getConnection(refId).cdp.send('Target.getTargets', {}))?.targetInfos ?? [])
      const urls = masterTargets
        .filter((t) => t?.type === 'page' && typeof t.targetId === 'string' && isSyncableNavUrl(t.url))
        .map((t) => t.url)

      const results = await Promise.all(
        followers.map(async (fId) => {
          if (typeof browserPool.replaceTabs === 'function') {
            return browserPool.replaceTabs(fId, urls)
          }
          const conn = browserPool.getConnection(fId)
          const existing = ((await conn.cdp.send('Target.getTargets', {}))?.targetInfos ?? []).filter(
            (t) => t?.type === 'page' && typeof t.targetId === 'string',
          )
          for (const extra of existing.slice(1)) {
            await conn.cdp.send('Target.closeTarget', { targetId: extra.targetId }).catch(() => undefined)
          }
          const first = existing[0]
          if (first && urls[0]) {
            const sid =
              conn.sessionId ??
              (await conn.cdp.send('Target.attachToTarget', { targetId: first.targetId, flatten: true }))
                ?.sessionId
            if (sid) await conn.cdp.send('Page.navigate', { url: urls[0] }, { sessionId: sid })
          }
          for (const extraUrl of urls.slice(1)) {
            await conn.cdp.send('Target.createTarget', { url: extraUrl })
          }
          return { profileId: fId, targetId: first?.targetId ?? null, count: urls.length }
        }),
      )

      recordAudit({
        action: 'sync.tabs',
        outcome: 'success',
        detail: { tabAction: 'same_tabs', masterProfileId: refId, urlCount: urls.length, followers },
      })
      emitEvent('sync.tabs_synced', { action: 'same_tabs', masterProfileId: refId, count: followers.length })
      return { action: 'same_tabs', masterProfileId: refId, urls, results }
    }

    if (normalizedAction === 'close_tabs') {
      const mode = String(options.mode ?? 'current')
      if (!['current', 'others', 'blank'].includes(mode)) {
        throw new ValidationError(`无效的 close_tabs mode: "${mode}"（仅允许 current / others / blank）`)
      }
      const targetIds = resolveTargets(
        options.profileIds ??
          options.followerProfileIds ??
          (activeSession ? [...activeSession.activeFollowers] : []),
      )
      if (targetIds.length === 0) {
        throw new ValidationError('close_tabs 至少需要 1 个运行中的环境')
      }

      const results = await Promise.all(
        targetIds.map(async (id) => {
          if (typeof browserPool.closeTabs === 'function') {
            return browserPool.closeTabs(id, /** @type {'current' | 'others' | 'blank'} */ (mode))
          }
          const conn = browserPool.getConnection(id)
          const pages = ((await conn.cdp.send('Target.getTargets', {}))?.targetInfos ?? []).filter(
            (t) => t?.type === 'page' && typeof t.targetId === 'string',
          )
          if (mode === 'blank') {
            for (const p of pages) {
              await conn.cdp.send('Target.closeTarget', { targetId: p.targetId }).catch(() => undefined)
            }
            const created = await conn.cdp.send('Target.createTarget', { url: 'about:blank' })
            return { profileId: id, mode, targetId: created?.targetId ?? null }
          }
          if (mode === 'others') {
            for (const p of pages.slice(1)) {
              await conn.cdp.send('Target.closeTarget', { targetId: p.targetId }).catch(() => undefined)
            }
            return { profileId: id, mode, closed: Math.max(0, pages.length - 1) }
          }
          const first = pages[0]
          if (first) {
            await conn.cdp.send('Target.closeTarget', { targetId: first.targetId })
          }
          return { profileId: id, mode, targetId: first?.targetId ?? null }
        }),
      )

      recordAudit({
        action: 'sync.tabs',
        outcome: 'success',
        detail: { tabAction: 'close_tabs', mode, profileIds: targetIds },
      })
      emitEvent('sync.tabs_synced', { action: 'close_tabs', mode, count: targetIds.length })
      return { action: 'close_tabs', mode, results }
    }

    if (normalizedAction === 'visit' || normalizedAction === 'open_url') {
      const safeUrl = validateWebUrl(options.url)
      const newTab = Boolean(options.newTab)
      const targetIds = resolveTargets(
        options.profileIds ??
          options.followerProfileIds ??
          (activeSession ? [activeSession.masterProfileId, ...activeSession.activeFollowers] : []),
      )
      if (targetIds.length === 0) {
        throw new ValidationError('visit 至少需要 1 个运行中的环境')
      }

      const results = await Promise.all(
        targetIds.map(async (id) => {
          const conn = browserPool.getConnection(id)
          if (newTab) {
            const created = await conn.cdp.send('Target.createTarget', { url: safeUrl })
            return { profileId: id, targetId: created?.targetId ?? null, url: safeUrl, newTab: true }
          }
          const { cdp, targetId, sessionId } = await resolveFirstPageTarget(browserPool, id)
          const sid =
            sessionId ?? (await cdp.send('Target.attachToTarget', { targetId, flatten: true }))?.sessionId
          if (!sid) throw new Error(`环境 ${id} 无法附着页面会话`)
          await cdp.send('Page.navigate', { url: safeUrl }, { sessionId: sid })
          return { profileId: id, targetId, url: safeUrl, newTab: false }
        }),
      )

      recordAudit({
        action: 'sync.tabs',
        outcome: 'success',
        detail: { tabAction: 'visit', url: safeUrl, newTab, profileIds: targetIds },
      })
      emitEvent('sync.tabs_synced', { action: 'visit', url: safeUrl, count: targetIds.length })
      return { action: 'visit', url: safeUrl, newTab, results }
    }

    throw new ValidationError(`不支持的标签页同步操作: "${action}"`)
  }

  return {
    start,
    stop,
    status,
    reconcileRunningProfiles,
    applyLayout,
    syncTabs,
  }
}
