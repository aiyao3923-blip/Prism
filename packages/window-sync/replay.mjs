/**
 * Spectra v2 受控窗口动作重放器（Replay）。
 * - 复用 SessionRouter 持久化 flatten sessionId（彻底废除每次重复 Target.attachToTarget，全链路零 Runtime enable）
 * - 点击 ≤ 2 次 RTT：缓存视口尺寸 + 隔离世界单次 Shadow DOM 定位 + 管线化 mousePressed/mouseReleased
 * - 支持 Open Shadow DOM 深度穿透定位与原生 setter + input/change 事件派发
 * - 支持 [delayMinMs, delayMaxMs] 抗关联随机微抖动
 */

import { SessionRouter, StealthExecutor } from '../core/cdp/index.mjs'
import { ValidationError } from '../core/errors.mjs'
import { SYNC_WORLD_NAME } from './capture-script.mjs'
import { delay } from './tile.mjs'

const HTTP_URL_RE = /^https?:\/\//i

/**
 * 校验网页跳转地址（仅允许 http / https）。
 * @param {unknown} value
 * @returns {string}
 */
export function validateWebUrl(value) {
  let parsed
  try {
    parsed = new URL(String(value ?? ''))
  } catch {
    throw new ValidationError(`无效的网页 URL: ${String(value ?? '')}`)
  }
  if (!HTTP_URL_RE.test(parsed.href)) {
    throw new ValidationError('仅支持 http/https 地址')
  }
  return parsed.href
}

/**
 * 计算抗关联随机微抖动延迟（毫秒）。滚动动作不加抖动以保证丝滑跟手。
 * @param {Record<string, any>} action
 * @param {{ delayMinMs?: number, delayMaxMs?: number }} [settings]
 * @param {() => number} [random]
 * @returns {number}
 */
export function computeActionJitterMs(action, settings = {}, random = Math.random) {
  if (!action || action.kind === 'scroll') return 0
  const min = Math.max(0, Math.floor(Number(settings.delayMinMs ?? 0) || 0))
  const max = Math.max(min, Math.floor(Number(settings.delayMaxMs ?? 0) || 0))
  if (max <= 0) return 0
  if (max === min) return min
  return min + Math.floor(random() * (max - min + 1))
}

/**
 * 在隔离世界中穿透 Open Shadow DOM 定位点击坐标并返回当前视口尺寸（单次 RTT）。
 * @param {{ shadowPath?: string[], selector?: string, xRatio?: number, yRatio?: number }} params
 */
function resolveClickPointInWorld(params) {
  const path =
    Array.isArray(params.shadowPath) && params.shadowPath.length > 0
      ? params.shadowPath
      : params.selector
        ? [params.selector]
        : []

  let element = null
  if (path.length > 0) {
    /** @type {Document | ShadowRoot | null} */
    let root = document
    for (let i = 0; i < path.length; i += 1) {
      if (!root || typeof root.querySelector !== 'function') {
        element = null
        break
      }
      element = root.querySelector(path[i])
      if (!element) break
      if (i < path.length - 1) {
        root = element.shadowRoot
        if (!root) {
          element = null
          break
        }
      }
    }
  }

  const vw = Math.max(1, window.innerWidth || document.documentElement?.clientWidth || 1280)
  const vh = Math.max(1, window.innerHeight || document.documentElement?.clientHeight || 720)

  if (element && typeof element.getBoundingClientRect === 'function') {
    if (typeof element.scrollIntoView === 'function') {
      try {
        element.scrollIntoView({ block: 'center', inline: 'center' })
      } catch {
        // ignore
      }
    }
    const rect = element.getBoundingClientRect()
    if (rect.width > 0 && rect.height > 0) {
      return {
        x: rect.left + rect.width / 2,
        y: rect.top + rect.height / 2,
        vw,
        vh,
        located: true,
      }
    }
  }

  const xr = Math.max(0, Math.min(1, Number(params.xRatio ?? 0)))
  const yr = Math.max(0, Math.min(1, Number(params.yRatio ?? 0)))
  return {
    x: Math.max(0, Math.min(vw - 1, xr * vw)),
    y: Math.max(0, Math.min(vh - 1, yr * vh)),
    vw,
    vh,
    located: false,
  }
}

/**
 * 在隔离世界中穿透 Open Shadow DOM 定位目标元素并使用原生 setter 写值 + 派发 input/change 事件。
 * @param {Record<string, any>} action
 */
function applyInputInWorld(action) {
  const path =
    Array.isArray(action.shadowPath) && action.shadowPath.length > 0
      ? action.shadowPath
      : action.selector
        ? [action.selector]
        : []

  let element = null
  if (path.length > 0) {
    /** @type {Document | ShadowRoot | null} */
    let root = document
    for (let i = 0; i < path.length; i += 1) {
      if (!root || typeof root.querySelector !== 'function') {
        element = null
        break
      }
      element = root.querySelector(path[i])
      if (!element) break
      if (i < path.length - 1) {
        root = element.shadowRoot
        if (!root) {
          element = null
          break
        }
      }
    }
  }

  if (!element) return { status: 'missing' }
  if (typeof element.focus === 'function') element.focus()

  if (element instanceof HTMLInputElement && element.type === 'file') {
    return { status: 'unsupported_file' }
  }

  if (element instanceof HTMLInputElement && (element.type === 'checkbox' || element.type === 'radio')) {
    const checkedSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'checked')?.set
    const nextChecked = Boolean(action.checked)
    if (checkedSetter) checkedSetter.call(element, nextChecked)
    else element.checked = nextChecked
    element.dispatchEvent(new Event('input', { bubbles: true, composed: true }))
    element.dispatchEvent(new Event('change', { bubbles: true, composed: true }))
    return { status: 'done' }
  }

  if (element instanceof HTMLSelectElement) {
    const selectSetter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set
    const nextValue = String(action.value ?? '')
    if (selectSetter) selectSetter.call(element, nextValue)
    else element.value = nextValue
    element.dispatchEvent(new Event('input', { bubbles: true, composed: true }))
    element.dispatchEvent(new Event('change', { bubbles: true, composed: true }))
    return { status: 'done' }
  }

  if (element instanceof HTMLElement && element.isContentEditable) {
    const selection = window.getSelection?.()
    const range = document.createRange()
    range.selectNodeContents(element)
    selection?.removeAllRanges()
    selection?.addRange(range)
    return { status: 'insert_text' }
  }

  const proto =
    element instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
  const valueSetter = Object.getOwnPropertyDescriptor(proto, 'value')?.set
  const nextValue = String(action.value ?? '')
  if (valueSetter) valueSetter.call(element, nextValue)
  else element.value = nextValue

  if (typeof element.setSelectionRange === 'function' && Number.isInteger(action.selectionStart)) {
    try {
      const start = Number(action.selectionStart)
      const end = Number.isInteger(action.selectionEnd) ? Number(action.selectionEnd) : start
      element.setSelectionRange(start, end)
    } catch {
      // 部分 input type（如 email/number）不支持 setSelectionRange
    }
  }

  element.dispatchEvent(new Event('input', { bubbles: true, composed: true }))
  element.dispatchEvent(new Event('change', { bubbles: true, composed: true }))
  return { status: 'done' }
}

/**
 * 在隔离世界中执行根文档或 Shadow DOM 容器滚动。
 * @param {{ isRoot?: boolean, shadowPath?: string[], selector?: string, xRatio?: number, yRatio?: number }} action
 */
function applyScrollInWorld(action) {
  const rootEl = document.scrollingElement || document.documentElement
  let target = rootEl

  if (!action.isRoot) {
    const path =
      Array.isArray(action.shadowPath) && action.shadowPath.length > 0
        ? action.shadowPath
        : action.selector
          ? [action.selector]
          : []
    if (path.length > 0) {
      /** @type {Document | ShadowRoot | null} */
      let root = document
      let found = null
      for (let i = 0; i < path.length; i += 1) {
        if (!root || typeof root.querySelector !== 'function') {
          found = null
          break
        }
        found = root.querySelector(path[i])
        if (!found) break
        if (i < path.length - 1) {
          root = found.shadowRoot
          if (!root) {
            found = null
            break
          }
        }
      }
      if (!found) return false
      target = found
    }
  }

  if (!target) return false
  const xr = Math.max(0, Math.min(1, Number(action.xRatio ?? 0)))
  const yr = Math.max(0, Math.min(1, Number(action.yRatio ?? 0)))
  const maxX = Math.max(0, target.scrollWidth - target.clientWidth)
  const maxY = Math.max(0, target.scrollHeight - target.clientHeight)
  target.scrollTo(xr * maxX, yr * maxY)
  return true
}

/**
 * 为单个受控 Profile 创建持久复用 sessionId 的动作重放器。
 * @param {{
 *   cdp: import('../core/cdp/connection.mjs').CdpConnection,
 *   router?: SessionRouter | null,
 *   executor?: StealthExecutor | null,
 *   worldName?: string,
 *   random?: () => number,
 * }} options
 */
export function createFollowerReplayer({
  cdp,
  router = null,
  executor = null,
  worldName = SYNC_WORLD_NAME,
  random = Math.random,
}) {
  if (!cdp || typeof cdp.send !== 'function') {
    throw new TypeError('createFollowerReplayer requires a valid CdpConnection')
  }

  const ownsRouter = !router
  const ownsExecutor = !executor
  const activeRouter = router ?? new SessionRouter(cdp)
  const activeExecutor = executor ?? new StealthExecutor(cdp)

  let started = false
  let disposed = false
  /** @type {number | undefined} */
  let activeTabIndex
  /** @type {Map<number, string>} */
  const tabTargets = new Map()
  /** @type {Map<string, { width: number, height: number }>} */
  const viewportCache = new Map()
  /** @type {Array<() => void>} */
  const unsubscribers = []

  if (typeof cdp.on === 'function') {
    unsubscribers.push(
      cdp.on('Target.detachedFromTarget', (params) => {
        if (typeof params?.sessionId === 'string') {
          viewportCache.delete(params.sessionId)
        }
      }),
    )
    unsubscribers.push(
      cdp.on('Page.frameResized', (_params, sessionId) => {
        if (sessionId) viewportCache.delete(sessionId)
      }),
    )
    unsubscribers.push(
      cdp.on('Target.targetDestroyed', (params) => {
        const destroyedId = typeof params?.targetId === 'string' ? params.targetId : ''
        if (!destroyedId) return
        for (const [idx, tid] of [...tabTargets.entries()]) {
          if (tid === destroyedId) {
            tabTargets.delete(idx)
          }
        }
      }),
    )
  }

  async function discoverPages() {
    const routerPages = activeRouter.listPages().filter((p) => p.type === 'page')
    if (routerPages.length > 0) return routerPages
    const targetRes = await cdp.send('Target.getTargets', {}).catch(() => null)
    const infos = Array.isArray(targetRes?.targetInfos) ? targetRes.targetInfos : []
    return infos.filter((p) => p?.type === 'page' && typeof p.targetId === 'string')
  }

  async function ensureStarted() {
    if (started) return
    started = true
    await activeRouter.start()
    const pages = await discoverPages()
    pages.forEach((p, idx) => {
      if (!tabTargets.has(idx)) {
        tabTargets.set(idx, p.targetId)
      }
    })
  }

  /**
   * 解析目标标签页的 targetId、持久 sessionId 与主 frameId（绝不重复 attach！）。
   * @param {number | undefined} tabIndex
   * @param {string | undefined} tabUrl
   */
  async function resolvePageSession(tabIndex, tabUrl) {
    await ensureStarted()

    let targetId = Number.isInteger(tabIndex) ? tabTargets.get(tabIndex) : undefined

    if (targetId && !activeRouter.getSessionForTarget(targetId)) {
      const routerPages = activeRouter.listPages()
      if (routerPages.length > 0 && !routerPages.some((p) => p.targetId === targetId)) {
        targetId = undefined
        if (Number.isInteger(tabIndex)) tabTargets.delete(tabIndex)
      }
    }

    if (!targetId) {
      const pages = await discoverPages()
      if (Number.isInteger(tabIndex) && tabIndex >= 0 && tabIndex < pages.length) {
        targetId = pages[tabIndex].targetId
        tabTargets.set(tabIndex, targetId)
      } else if (typeof tabUrl === 'string' && HTTP_URL_RE.test(tabUrl)) {
        const created = await cdp.send('Target.createTarget', { url: validateWebUrl(tabUrl) })
        targetId = created?.targetId
        if (targetId && Number.isInteger(tabIndex)) {
          tabTargets.set(tabIndex, targetId)
        }
      } else if (pages.length > 0) {
        targetId = pages[0].targetId
        if (Number.isInteger(tabIndex)) tabTargets.set(tabIndex, targetId)
      }
    }

    if (!targetId) {
      throw new Error('受控窗口没有可操作的网页标签')
    }

    // 关键优化：优先复用已附着的 flatten sessionId，仅在未附着时调用一次 ensureAttached
    const sessionId =
      activeRouter.getSessionForTarget(targetId) ?? (await activeRouter.ensureAttached(targetId))
    const handle = activeRouter.getFrameHandle(targetId)
    const frameId = handle?.frameId || targetId

    return { targetId, sessionId, frameId }
  }

  /**
   * 重放单条动作到受控窗口。
   * @param {Record<string, any>} action
   * @param {{ settings?: { delayMinMs?: number, delayMaxMs?: number }, applyJitter?: boolean, signal?: AbortSignal }} [options]
   */
  async function replay(action, { settings = {}, applyJitter = false, signal } = {}) {
    if (disposed) return { skipped: true, reason: 'disposed' }
    if (!action || typeof action !== 'object') {
      throw new ValidationError('replay 需要有效的 action 对象')
    }

    if (applyJitter) {
      const jitterMs = computeActionJitterMs(action, settings, random)
      if (jitterMs > 0) {
        await delay(jitterMs)
      }
    }

    if (disposed || signal?.aborted) {
      return { skipped: true, reason: 'aborted' }
    }

    if (action.kind === 'openTab') {
      await ensureStarted()
      const targetUrl = action.url === 'about:blank' ? 'about:blank' : validateWebUrl(action.url)
      const created = await cdp.send('Target.createTarget', { url: targetUrl }, { signal })
      const targetId = created?.targetId
      if (targetId && Number.isInteger(action.tabIndex)) {
        tabTargets.set(Number(action.tabIndex), targetId)
        activeTabIndex = Number(action.tabIndex)
      }
      return { kind: 'openTab', targetId }
    }

    const { targetId, sessionId, frameId } = await resolvePageSession(action.tabIndex, action.tabUrl)

    if (action.kind === 'closeTab') {
      await cdp.send('Target.closeTarget', { targetId }, { signal })
      viewportCache.delete(sessionId)
      if (Number.isInteger(action.tabIndex)) {
        const closedIdx = Number(action.tabIndex)
        const shifted = new Map()
        for (const [idx, tid] of tabTargets.entries()) {
          if (idx < closedIdx) shifted.set(idx, tid)
          else if (idx > closedIdx) shifted.set(idx - 1, tid)
        }
        tabTargets.clear()
        for (const [idx, tid] of shifted.entries()) tabTargets.set(idx, tid)
        if (activeTabIndex === closedIdx) activeTabIndex = undefined
        else if (activeTabIndex !== undefined && activeTabIndex > closedIdx) activeTabIndex -= 1
      }
      return { kind: 'closeTab', targetId }
    }

    if (action.kind === 'activateTab') {
      await cdp.send('Page.bringToFront', {}, { sessionId, signal })
      activeTabIndex = Number.isInteger(action.tabIndex) ? Number(action.tabIndex) : activeTabIndex
      return { kind: 'activateTab', targetId, sessionId }
    }

    if (action.kind === 'navigate') {
      const safeUrl = validateWebUrl(action.url)
      await cdp.send('Page.navigate', { url: safeUrl }, { sessionId, signal })
      return { kind: 'navigate', targetId, sessionId, url: safeUrl }
    }

    if (action.kind === 'click') {
      const hasLocator =
        (Array.isArray(action.shadowPath) && action.shadowPath.length > 0) ||
        (typeof action.selector === 'string' && action.selector.length > 0)

      let x = 0
      let y = 0

      if (hasLocator) {
        // RTT 1：隔离世界单次穿透定位（同时刷新视口缓存，避免额外 Page.getLayoutMetrics）
        const point = await activeExecutor.evaluateInIsolatedWorld(
          sessionId,
          frameId,
          resolveClickPointInWorld,
          {
            args: [
              {
                shadowPath: action.shadowPath,
                selector: action.selector,
                xRatio: action.xRatio,
                yRatio: action.yRatio,
              },
            ],
            worldName,
            signal,
          },
        )
        if (point && Number.isFinite(point.vw) && Number.isFinite(point.vh)) {
          viewportCache.set(sessionId, { width: point.vw, height: point.vh })
        }
        x = Number(point?.x ?? 0)
        y = Number(point?.y ?? 0)
      } else {
        let viewport = viewportCache.get(sessionId)
        if (!viewport) {
          const metrics = await cdp.send('Page.getLayoutMetrics', {}, { sessionId, signal })
          const cssViewport = metrics?.cssLayoutViewport ?? metrics?.layoutViewport ?? {}
          viewport = {
            width: Math.max(1, Number(cssViewport.clientWidth) || 1280),
            height: Math.max(1, Number(cssViewport.clientHeight) || 720),
          }
          viewportCache.set(sessionId, viewport)
        }
        const xr = Math.max(0, Math.min(1, Number(action.xRatio ?? 0)))
        const yr = Math.max(0, Math.min(1, Number(action.yRatio ?? 0)))
        x = Math.max(0, Math.min(viewport.width - 1, xr * viewport.width))
        y = Math.max(0, Math.min(viewport.height - 1, yr * viewport.height))
      }

      const mouseParams = {
        x,
        y,
        button: action.button || 'left',
        clickCount: Math.max(1, Math.min(3, Number(action.clickCount) || 1)),
      }

      // RTT 2：同一条 WebSocket 管线保序下发 mousePressed + mouseReleased（单次往返完成点击）
      await Promise.all([
        cdp.send('Input.dispatchMouseEvent', { ...mouseParams, type: 'mousePressed' }, { sessionId, signal }),
        cdp.send(
          'Input.dispatchMouseEvent',
          { ...mouseParams, type: 'mouseReleased' },
          { sessionId, signal },
        ),
      ])

      return { kind: 'click', targetId, sessionId, x, y }
    }

    if (action.kind === 'key') {
      const keyParams = {
        key: String(action.key ?? ''),
        code: String(action.code ?? ''),
        modifiers: Number(action.modifiers ?? 0) || 0,
      }
      await Promise.all([
        cdp.send('Input.dispatchKeyEvent', { ...keyParams, type: 'keyDown' }, { sessionId, signal }),
        cdp.send('Input.dispatchKeyEvent', { ...keyParams, type: 'keyUp' }, { sessionId, signal }),
      ])
      return { kind: 'key', targetId, sessionId, key: keyParams.key }
    }

    if (action.kind === 'scroll') {
      await activeExecutor.evaluateInIsolatedWorld(sessionId, frameId, applyScrollInWorld, {
        args: [
          {
            isRoot: Boolean(action.isRoot),
            shadowPath: action.shadowPath,
            selector: action.selector,
            xRatio: action.xRatio,
            yRatio: action.yRatio,
          },
        ],
        worldName,
        signal,
      })
      return { kind: 'scroll', targetId, sessionId }
    }

    if (action.kind === 'input') {
      const outcome = await activeExecutor.evaluateInIsolatedWorld(sessionId, frameId, applyInputInWorld, {
        args: [action],
        worldName,
        signal,
      })
      if (outcome?.status === 'missing') {
        throw new Error('受控窗口缺少目标输入元素')
      }
      if (outcome?.status === 'insert_text') {
        await cdp.send('Input.insertText', { text: String(action.value ?? '') }, { sessionId, signal })
      }
      return { kind: 'input', targetId, sessionId, status: outcome?.status ?? 'done' }
    }

    throw new ValidationError(`不支持的重放动作类型: "${action.kind}"`)
  }

  function dispose() {
    if (disposed) return
    disposed = true
    for (const off of unsubscribers) {
      try {
        off()
      } catch {
        // ignore
      }
    }
    unsubscribers.length = 0
    viewportCache.clear()
    tabTargets.clear()
    if (ownsExecutor) activeExecutor.dispose()
    if (ownsRouter) activeRouter.dispose()
  }

  return {
    router: activeRouter,
    executor: activeExecutor,
    ensureStarted,
    resolvePageSession,
    replay,
    dispose,
    getTabTargets: () => new Map(tabTargets),
  }
}
