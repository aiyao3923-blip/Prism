/**
 * Spectra v2 跨平台地址栏 / 主帧导航同步器（B9 确认口径）。
 * - 彻底废除旧版缺陷 Win32 键盘钩子与每 600ms Ctrl+L 轮询
 * - 纯 CDP 事件驱动：监听主控 Page.frameNavigated（仅顶层主帧 parentId === undefined）
 *   与 Target.targetInfoChanged，自动过滤回环与内部页面（about:blank / chrome:// 等）
 * - 毫秒级并发驱动所有受控窗口同步调用 Page.navigate 跳转至相同 URL（零 Runtime enable）
 */

const BLOCKED_URL_PREFIXES = [
  'about:',
  'chrome://',
  'chrome-untrusted://',
  'chrome-extension://',
  'devtools://',
  'edge://',
  'view-source:',
  'javascript:',
  'data:',
  'file:',
  'blob:',
]

/**
 * 判断导航 URL 是否为允许跨窗口同步的普通网页地址（仅 http / https，过滤内部页面）。
 * @param {unknown} rawUrl
 * @returns {boolean}
 */
export function isSyncableNavUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return false
  const trimmed = rawUrl.trim()
  if (!trimmed) return false
  const lower = trimmed.toLowerCase()
  for (const prefix of BLOCKED_URL_PREFIXES) {
    if (lower.startsWith(prefix)) return false
  }
  try {
    const parsed = new URL(trimmed)
    return parsed.protocol === 'http:' || parsed.protocol === 'https:'
  } catch {
    return false
  }
}

/**
 * 创建跨平台 CDP 导航同步器。
 * @param {{
 *   masterCdp: import('../../core/cdp/connection.mjs').CdpConnection,
 *   masterRouter?: import('../../core/cdp/session-router.mjs').SessionRouter | null,
 *   getFollowers: () => Array<{
 *     profileId: string,
 *     cdp: import('../../core/cdp/connection.mjs').CdpConnection,
 *     replayer?: { resolvePageSession: Function, replay: Function } | null,
 *     router?: import('../../core/cdp/session-router.mjs').SessionRouter | null,
 *     targetId?: string | null,
 *     sessionId?: string | null,
 *   }>,
 *   getTabIndex?: (targetId: string) => number,
 *   onSynced?: (detail: {
 *     url: string,
 *     masterTargetId: string,
 *     tabIndex: number,
 *     followerCount: number,
 *     succeeded: number,
 *     failed: number,
 *     source: 'frameNavigated' | 'targetInfoChanged',
 *   }) => void,
 *   onError?: (err: unknown, context: { profileId?: string, url?: string }) => void,
 *   dedupeWindowMs?: number,
 *   now?: () => number,
 * }} options
 */
export function createCdpNavSync({
  masterCdp,
  masterRouter = null,
  getFollowers,
  getTabIndex = undefined,
  onSynced = undefined,
  onError = undefined,
  dedupeWindowMs = 400,
  now = () => Date.now(),
}) {
  if (!masterCdp || typeof masterCdp.on !== 'function') {
    throw new TypeError('createCdpNavSync requires a valid masterCdp connection')
  }
  if (typeof getFollowers !== 'function') {
    throw new TypeError('createCdpNavSync requires a getFollowers function')
  }

  let running = false
  let syncedCount = 0
  let skippedCount = 0
  let errorCount = 0

  /** @type {Array<() => void>} */
  const unsubscribers = []
  /** @type {Map<string, { url: string, atMs: number }>} */
  const lastMasterNavByTarget = new Map()
  /** @type {Map<string, { url: string, atMs: number }>} */
  const lastFollowerNav = new Map()
  /** @type {Map<string, string>} */
  const sessionToTarget = new Map()

  const reportError = (err, ctx) => {
    errorCount += 1
    if (typeof onError === 'function') {
      try {
        onError(err, ctx)
      } catch {
        // ignore
      }
    }
  }

  /**
   * 反查 sessionId 对应的 master targetId。
   * @param {string | undefined} sessionId
   * @returns {string}
   */
  function resolveMasterTargetId(sessionId) {
    if (!sessionId) return ''
    const cached = sessionToTarget.get(sessionId)
    if (cached) return cached
    if (masterRouter) {
      for (const page of masterRouter.listPages()) {
        if (page.sessionId === sessionId) {
          sessionToTarget.set(sessionId, page.targetId)
          return page.targetId
        }
      }
    }
    return sessionId
  }

  /**
   * 向所有受控窗口并发广播 Page.navigate。
   * @param {{ targetId: string, url: string, source: 'frameNavigated' | 'targetInfoChanged' }} nav
   */
  async function handleMasterNavigation({ targetId, url, source }) {
    if (!running) return
    if (!isSyncableNavUrl(url)) {
      skippedCount += 1
      return
    }

    const normalizedUrl = new URL(url.trim()).href
    const nowMs = now()
    const key = targetId || '__default__'
    const prev = lastMasterNavByTarget.get(key)
    if (prev && prev.url === normalizedUrl && nowMs - prev.atMs < dedupeWindowMs) {
      skippedCount += 1
      return
    }
    lastMasterNavByTarget.set(key, { url: normalizedUrl, atMs: nowMs })

    const tabIndex = typeof getTabIndex === 'function' ? Math.max(0, getTabIndex(targetId)) : 0
    const followers = getFollowers() ?? []
    if (followers.length === 0) return

    let succeeded = 0
    let failed = 0

    await Promise.allSettled(
      followers.map(async (follower) => {
        if (!running) return
        const fKey = `${follower.profileId}:${tabIndex}`
        const fPrev = lastFollowerNav.get(fKey)
        if (fPrev && fPrev.url === normalizedUrl && now() - fPrev.atMs < dedupeWindowMs) {
          return
        }
        lastFollowerNav.set(fKey, { url: normalizedUrl, atMs: now() })

        try {
          if (follower.replayer && typeof follower.replayer.replay === 'function') {
            await follower.replayer.replay({
              kind: 'navigate',
              url: normalizedUrl,
              tabIndex,
              tabUrl: normalizedUrl,
            })
          } else {
            let sessionId = follower.sessionId ?? undefined
            if (!sessionId && follower.router && follower.targetId) {
              sessionId =
                follower.router.getSessionForTarget(follower.targetId) ??
                (await follower.router.ensureAttached(follower.targetId))
            } else if (!sessionId && follower.router) {
              const pages = follower.router.listPages()
              const target = pages[tabIndex] ?? pages[0]
              if (target) {
                sessionId =
                  follower.router.getSessionForTarget(target.targetId) ??
                  (await follower.router.ensureAttached(target.targetId))
              }
            }
            if (!sessionId) {
              throw new Error(`受控窗口 ${follower.profileId} 缺少可用 sessionId`)
            }
            await follower.cdp.send('Page.navigate', { url: normalizedUrl }, { sessionId })
          }
          succeeded += 1
        } catch (err) {
          failed += 1
          reportError(err, { profileId: follower.profileId, url: normalizedUrl })
        }
      }),
    )

    if (succeeded > 0) {
      syncedCount += 1
    }

    onSynced?.({
      url: normalizedUrl,
      masterTargetId: targetId,
      tabIndex,
      followerCount: followers.length,
      succeeded,
      failed,
      source,
    })
  }

  function start() {
    if (running) return
    running = true

    // 1. 监听主控 Page.frameNavigated（严格仅限顶层主帧 parentId === undefined）
    unsubscribers.push(
      masterCdp.on('Page.frameNavigated', (params, sessionId) => {
        if (!running) return
        const frame = params?.frame
        if (!frame || frame.parentId !== undefined) return
        const url = typeof frame.url === 'string' ? frame.url : ''
        const targetId = resolveMasterTargetId(sessionId)
        void handleMasterNavigation({ targetId, url, source: 'frameNavigated' })
      }),
    )

    // 2. 监听主控 Target.targetInfoChanged（捕获地址栏即时跳转 / SPA history 变更）
    unsubscribers.push(
      masterCdp.on('Target.targetInfoChanged', (params) => {
        if (!running) return
        const info = params?.targetInfo
        if (info?.type !== 'page' || typeof info.targetId !== 'string') return
        const url = typeof info.url === 'string' ? info.url : ''
        void handleMasterNavigation({
          targetId: info.targetId,
          url,
          source: 'targetInfoChanged',
        })
      }),
    )

    // 维护 session -> target 映射（避免重复遍历）
    unsubscribers.push(
      masterCdp.on('Target.attachedToTarget', (params) => {
        const sid = params?.sessionId
        const tid = params?.targetInfo?.targetId
        if (typeof sid === 'string' && typeof tid === 'string') {
          sessionToTarget.set(sid, tid)
        }
      }),
    )

    unsubscribers.push(
      masterCdp.on('Target.detachedFromTarget', (params) => {
        if (typeof params?.sessionId === 'string') {
          sessionToTarget.delete(params.sessionId)
        }
      }),
    )
  }

  function stop() {
    if (!running) return
    running = false
    for (const off of unsubscribers) {
      try {
        off()
      } catch {
        // ignore
      }
    }
    unsubscribers.length = 0
    lastMasterNavByTarget.clear()
    lastFollowerNav.clear()
    sessionToTarget.clear()
  }

  return {
    start,
    stop,
    get isRunning() {
      return running
    },
    stats: () => ({
      running,
      syncedCount,
      skippedCount,
      errorCount,
    }),
  }
}
