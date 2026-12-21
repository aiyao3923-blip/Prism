/**
 * Spectra v2 主控窗口零轮询采集器（Capture）。
 * - 基于 StealthExecutor.startLongPollPump 消费隔离世界事件队列（CDP 轮询次数 = 0，全链路零 Runtime enable）
 * - 结合 SessionRouter 持久化管理扁平 sessionId，严格使用 targetId 追踪标签页创建 / 关闭 / 切换
 */

import { SessionRouter, StealthExecutor } from '../core/cdp/index.mjs'
import { SYNC_WORLD_NAME, validWindowSyncAction, WINDOW_SYNC_CAPTURE_SCRIPT } from './capture-script.mjs'

const IGNORED_TARGET_PREFIXES = ['devtools://', 'chrome-extension://']

/**
 * 判断 CDP target 是否为可同步的普通网页标签页。
 * @param {{ type?: string, targetId?: string, url?: string } | null | undefined} targetInfo
 * @returns {boolean}
 */
function isSyncablePageTarget(targetInfo) {
  if (targetInfo?.type !== 'page') return false
  if (typeof targetInfo.targetId !== 'string' || targetInfo.targetId.length === 0) return false
  const url = String(targetInfo.url ?? '')
  return !IGNORED_TARGET_PREFIXES.some((prefix) => url.startsWith(prefix))
}

/**
 * 启动主控窗口零轮询采集。
 * @param {{
 *   cdp: import('../core/cdp/connection.mjs').CdpConnection,
 *   router?: SessionRouter | null,
 *   executor?: StealthExecutor | null,
 *   onAction: (action: Record<string, any>) => void,
 *   onError?: (err: unknown) => void,
 *   heartbeatMs?: number,
 *   worldName?: string,
 * }} options
 */
export async function startMasterCapture({
  cdp,
  router = null,
  executor = null,
  onAction,
  onError = undefined,
  heartbeatMs = 25_000,
  worldName = SYNC_WORLD_NAME,
}) {
  if (!cdp || typeof cdp.send !== 'function' || typeof cdp.on !== 'function') {
    throw new TypeError('startMasterCapture requires a valid CdpConnection')
  }
  if (typeof onAction !== 'function') {
    throw new TypeError('startMasterCapture requires an onAction callback')
  }

  const ownsRouter = !router
  const ownsExecutor = !executor
  const activeRouter = router ?? new SessionRouter(cdp, { onError })
  const activeExecutor = executor ?? new StealthExecutor(cdp)

  let stopped = false
  let ready = false

  /** @type {string[]} */
  const targetOrder = []
  /** @type {Map<string, string>} */
  const targetUrls = new Map()
  /** @type {Map<string, { stop: () => void, done: Promise<void>, sessionId: string, frameId: string }>} */
  const pumps = new Map()
  /** @type {Map<string, Promise<void>>} */
  const attachingTargets = new Map()
  /** @type {Array<() => void>} */
  const unsubscribers = []

  const reportError = (err) => {
    if (typeof onError === 'function') {
      try {
        onError(err)
      } catch {
        // ignore
      }
    }
  }

  const tabIndexOf = (targetId) => targetOrder.indexOf(targetId)

  const stopTargetPump = (targetId) => {
    const pump = pumps.get(targetId)
    if (!pump) return
    pumps.delete(targetId)
    try {
      pump.stop()
    } catch {
      // ignore
    }
  }

  /**
   * 为单个主控标签页建立隔离世界 Long-Poll 事件泵（防重入、零 Runtime enable）。
   * @param {string} targetId
   */
  const ensureTargetPump = (targetId) => {
    if (stopped || pumps.has(targetId)) return Promise.resolve()
    const inflight = attachingTargets.get(targetId)
    if (inflight) return inflight

    const task = (async () => {
      if (stopped || pumps.has(targetId)) return
      const sessionId = await activeRouter.ensureAttached(targetId)
      if (stopped) return

      const handle = activeRouter.getFrameHandle(targetId)
      const frameId = handle?.frameId || targetId

      const pump = activeExecutor.startLongPollPump({
        sessionId,
        frameId,
        collectorScript: WINDOW_SYNC_CAPTURE_SCRIPT,
        worldName,
        heartbeatMs,
        onEvents: (events) => {
          if (stopped) return
          const tabIndex = Math.max(0, tabIndexOf(targetId))
          const tabUrl = targetUrls.get(targetId) ?? ''
          for (const ev of events) {
            if (!validWindowSyncAction(ev)) continue
            onAction({
              .../** @type {Record<string, any>} */ (ev),
              targetId,
              tabIndex,
              tabUrl,
            })
          }
        },
        onError: reportError,
      })

      if (stopped) {
        pump.stop()
        return
      }

      pumps.set(targetId, {
        stop: pump.stop,
        done: pump.done,
        sessionId,
        frameId,
      })
    })()

    attachingTargets.set(targetId, task)
    task.finally(() => {
      if (attachingTargets.get(targetId) === task) {
        attachingTargets.delete(targetId)
      }
    })
    return task
  }

  // 监听标签页创建 / 关闭 / URL 更新事件（严格基于 targetId）
  unsubscribers.push(
    cdp.on('Target.targetCreated', (params) => {
      if (stopped) return
      const info = params?.targetInfo
      if (!isSyncablePageTarget(info)) return

      const targetId = info.targetId
      if (!targetOrder.includes(targetId)) {
        targetOrder.push(targetId)
      }
      targetUrls.set(targetId, String(info.url ?? ''))

      if (ready) {
        const url = String(info.url ?? '')
        onAction({
          kind: 'openTab',
          targetId,
          tabIndex: tabIndexOf(targetId),
          url: /^https?:\/\//i.test(url) ? url : 'about:blank',
          tabUrl: url,
        })
      }

      void ensureTargetPump(targetId).catch(reportError)
    }),
  )

  unsubscribers.push(
    cdp.on('Target.targetInfoChanged', (params) => {
      if (stopped) return
      const info = params?.targetInfo
      if (!isSyncablePageTarget(info)) return
      targetUrls.set(info.targetId, String(info.url ?? ''))
    }),
  )

  unsubscribers.push(
    cdp.on('Target.targetDestroyed', (params) => {
      if (stopped) return
      const targetId = typeof params?.targetId === 'string' ? params.targetId : ''
      if (!targetId) return

      stopTargetPump(targetId)
      const tabIndex = targetOrder.indexOf(targetId)
      const tabUrl = targetUrls.get(targetId) ?? ''
      targetUrls.delete(targetId)

      if (tabIndex >= 0) {
        targetOrder.splice(tabIndex, 1)
        if (ready) {
          onAction({
            kind: 'closeTab',
            targetId,
            tabIndex,
            tabUrl,
          })
        }
      }
    }),
  )

  try {
    await activeRouter.start()
    let pages = activeRouter.listPages().filter((p) => isSyncablePageTarget(p))
    if (pages.length === 0) {
      const targetRes = await cdp.send('Target.getTargets', {}).catch(() => null)
      const infos = Array.isArray(targetRes?.targetInfos) ? targetRes.targetInfos : []
      pages = infos.filter((p) => isSyncablePageTarget(p))
    }

    for (const page of pages) {
      if (!targetOrder.includes(page.targetId)) {
        targetOrder.push(page.targetId)
      }
      targetUrls.set(page.targetId, String(page.url ?? ''))
    }

    if (pages.length > 0) {
      const settled = await Promise.allSettled(pages.map((p) => ensureTargetPump(p.targetId)))
      if (!settled.some((r) => r.status === 'fulfilled') && pumps.size === 0) {
        const firstErr = settled.find((r) => r.status === 'rejected')
        throw firstErr?.status === 'rejected' ? firstErr.reason : new Error('主控窗口没有可同步的网页标签')
      }
    }

    ready = true
  } catch (err) {
    await stop()
    throw err
  }

  async function stop() {
    if (stopped) return
    stopped = true
    for (const off of unsubscribers) {
      try {
        off()
      } catch {
        // ignore
      }
    }
    unsubscribers.length = 0

    const donePromises = []
    for (const targetId of [...pumps.keys()]) {
      const pump = pumps.get(targetId)
      pumps.delete(targetId)
      try {
        pump?.stop()
      } catch {
        // ignore
      }
      if (pump?.done) donePromises.push(pump.done)
    }
    if (donePromises.length > 0) {
      await Promise.allSettled(donePromises)
    }

    if (ownsExecutor) activeExecutor.dispose()
    if (ownsRouter) activeRouter.dispose()
  }

  return {
    stop,
    router: activeRouter,
    executor: activeExecutor,
    getTrackedTargets: () => [...targetOrder],
    getStats: () => ({
      stopped,
      activePumps: pumps.size,
      trackedTargets: targetOrder.length,
    }),
  }
}
