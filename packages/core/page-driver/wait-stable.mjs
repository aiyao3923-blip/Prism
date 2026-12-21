/**
 * Spectra v2 Four-Gate Page Stability State Machine & Condition Waiter.
 * - Zero Runtime enable: all DOM/rAF/MutationObserver probes run via StealthExecutor isolated world.
 * - Four-gate joint check:
 *     1) document.readyState === 'complete'
 *     2) Network inflight <= maxInflight && quiet >= networkIdleMs (excluding WebSocket / EventSource)
 *     3) One-shot MutationObserver quiet >= domQuietMs in isolated world
 *     4) Two consecutive requestAnimationFrame ticks
 * - Timeout returns a full diagnostic payload rather than an opaque error.
 */

import { ValidationError } from '../errors.mjs'
import { redactSensitiveText } from '../redaction.mjs'

const DEFAULT_TIMEOUT_MS = 30_000
const DEFAULT_NETWORK_IDLE_MS = 400
const DEFAULT_DOM_QUIET_MS = 250
const DEFAULT_POLL_INTERVAL_MS = 80

const IGNORED_RESOURCE_TYPES = new Set(['websocket', 'eventsource'])

/**
 * Create a standardized AbortError.
 * @param {string} context
 * @param {unknown} [reason]
 */
function createAbortError(context, reason) {
  if (reason instanceof Error) return reason
  const err = new Error(
    typeof reason === 'string' && reason.length > 0
      ? `Aborted (${context}): ${reason}`
      : `Aborted (${context})`,
  )
  err.name = 'AbortError'
  return err
}

/**
 * Cancellable sleep helper that never leaks timers or signal listeners.
 * @param {number} ms
 * @param {AbortSignal} [signal]
 */
function sleepCancellable(ms, signal) {
  if (signal?.aborted) return Promise.reject(createAbortError('sleep', signal.reason))
  const delay = Math.max(0, Math.floor(ms))
  if (delay === 0) return Promise.resolve()
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer)
      reject(createAbortError('sleep', signal?.reason))
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, delay)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

/**
 * Determine whether a CDP network request should be excluded from inflight tracking
 * (WebSocket and EventSource streams stay open indefinitely by design).
 * @param {any} params
 * @returns {boolean}
 */
function isExcludedStreamRequest(params) {
  const resType = String(params?.type ?? '').toLowerCase()
  if (IGNORED_RESOURCE_TYPES.has(resType)) return true
  const url = String(params?.request?.url ?? params?.response?.url ?? '').toLowerCase()
  if (url.startsWith('ws://') || url.startsWith('wss://')) return true
  const mime = String(params?.response?.mimeType ?? '').toLowerCase()
  if (mime.includes('text/event-stream')) return true
  const accept = String(
    params?.request?.headers?.Accept ?? params?.request?.headers?.accept ?? '',
  ).toLowerCase()
  if (accept.includes('text/event-stream')) return true
  return false
}

/**
 * Resolve frameId from explicit input or SessionRouter fallback.
 * @param {any} router
 * @param {string} sessionId
 * @param {string | undefined} frameId
 */
function resolveFrameId(router, sessionId, frameId) {
  if (typeof frameId === 'string' && frameId.length > 0) return frameId
  const pages = router?.listPages?.() ?? []
  const matched = pages.find((p) => p?.sessionId === sessionId)
  if (matched?.targetId) {
    const handle = router?.getFrameHandle?.(matched.targetId)
    if (handle?.frameId) return handle.frameId
    return matched.targetId
  }
  return sessionId
}

/**
 * Wait for a page to reach joint 4-gate stability:
 *   1) document.readyState === 'complete'
 *   2) Network inflight <= maxInflight & quiet >= networkIdleMs (excluding WebSocket / EventSource)
 *   3) One-shot MutationObserver quiet >= domQuietMs in isolated world
 *   4) Two consecutive requestAnimationFrame ticks
 *
 * Returns a structured diagnostic object on both success and timeout (never throws opaque timeout errors).
 *
 * @param {any} cdp
 * @param {any} router
 * @param {any} executor
 * @param {{
 *   sessionId?: string,
 *   frameId?: string,
 *   timeoutMs?: number,
 *   networkIdleMs?: number,
 *   domQuietMs?: number,
 *   maxInflight?: number,
 *   signal?: AbortSignal,
 * }} [options]
 */
export async function waitForPageStable(
  cdp,
  router,
  executor,
  {
    sessionId,
    frameId,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    networkIdleMs = DEFAULT_NETWORK_IDLE_MS,
    domQuietMs = DEFAULT_DOM_QUIET_MS,
    maxInflight = 0,
    signal,
  } = {},
) {
  if (!cdp || typeof cdp.on !== 'function') {
    throw new TypeError('waitForPageStable requires a valid CdpConnection')
  }
  if (!executor || typeof executor.evaluateInIsolatedWorld !== 'function') {
    throw new TypeError('waitForPageStable requires a valid StealthExecutor')
  }
  if (!sessionId) {
    throw new ValidationError('waitForPageStable requires a non-empty sessionId')
  }
  if (signal?.aborted) {
    throw createAbortError('waitForPageStable', signal.reason)
  }

  const effectiveTimeout =
    typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs >= 0
      ? timeoutMs
      : DEFAULT_TIMEOUT_MS
  const effectiveNetIdle =
    typeof networkIdleMs === 'number' && Number.isFinite(networkIdleMs) && networkIdleMs >= 0
      ? networkIdleMs
      : DEFAULT_NETWORK_IDLE_MS
  const effectiveDomQuiet =
    typeof domQuietMs === 'number' && Number.isFinite(domQuietMs) && domQuietMs >= 0
      ? domQuietMs
      : DEFAULT_DOM_QUIET_MS
  const effectiveMaxInflight =
    typeof maxInflight === 'number' && Number.isFinite(maxInflight) && maxInflight >= 0
      ? Math.floor(maxInflight)
      : 0

  const resolvedFrameId = resolveFrameId(router, sessionId, frameId)
  const startedAt = Date.now()
  const deadline = startedAt + effectiveTimeout

  /** @type {Map<string, string>} */
  const inflight = new Map()
  let lastNetworkActivityAt = startedAt
  let readyState = 'unknown'
  let domQuietSatisfied = false
  let domMutationsObserved = 0
  let rafCompleted = false
  let currentUrl = ''
  let lastError = null

  // Best-effort lazy Network.enable so inflight events arrive.
  try {
    await cdp.send(
      'Network.enable',
      {},
      { sessionId, timeoutMs: Math.min(3000, Math.max(500, effectiveTimeout)) },
    )
  } catch {
    // Ignore if already enabled or mocked without Network.enable handler
  }

  const offRequest = cdp.on(
    'Network.requestWillBeSent',
    (params) => {
      if (!params?.requestId) return
      if (isExcludedStreamRequest(params)) return
      inflight.set(String(params.requestId), String(params.request?.url ?? ''))
      lastNetworkActivityAt = Date.now()
    },
    { sessionId },
  )

  const offResponse = cdp.on(
    'Network.responseReceived',
    (params) => {
      if (!params?.requestId) return
      if (isExcludedStreamRequest(params)) {
        inflight.delete(String(params.requestId))
        return
      }
      lastNetworkActivityAt = Date.now()
    },
    { sessionId },
  )

  const offFinished = cdp.on(
    'Network.loadingFinished',
    (params) => {
      if (params?.requestId) {
        inflight.delete(String(params.requestId))
      }
      lastNetworkActivityAt = Date.now()
    },
    { sessionId },
  )

  const offFailed = cdp.on(
    'Network.loadingFailed',
    (params) => {
      if (params?.requestId) {
        inflight.delete(String(params.requestId))
      }
      lastNetworkActivityAt = Date.now()
    },
    { sessionId },
  )

  const offNav = cdp.on(
    'Page.frameNavigated',
    (params) => {
      if (!params?.frame?.parentId) {
        inflight.clear()
        lastNetworkActivityAt = Date.now()
        domQuietSatisfied = false
        rafCompleted = false
        if (typeof params?.frame?.url === 'string') {
          currentUrl = params.frame.url
        }
      }
    },
    { sessionId },
  )

  const buildResult = (stable) => {
    const now = Date.now()
    const msSinceLastNet = now - lastNetworkActivityAt
    const networkIdle = inflight.size <= effectiveMaxInflight && msSinceLastNet >= effectiveNetIdle
    return {
      stable,
      timedOut: !stable,
      elapsedMs: now - startedAt,
      timeoutMs: effectiveTimeout,
      diagnostics: {
        readyState,
        readyStateComplete: readyState === 'complete',
        networkIdle,
        inflightCount: inflight.size,
        inflightUrls: [...inflight.values()].slice(0, 10).map((u) => redactSensitiveText(u)),
        msSinceLastNetworkActivity: msSinceLastNet,
        networkIdleMs: effectiveNetIdle,
        maxInflight: effectiveMaxInflight,
        domQuiet: domQuietSatisfied,
        domQuietMs: effectiveDomQuiet,
        domMutationsObserved,
        rafCompleted,
        url: redactSensitiveText(currentUrl),
        lastError: lastError ? redactSensitiveText(lastError) : null,
      },
    }
  }

  try {
    while (true) {
      if (signal?.aborted) {
        throw createAbortError('waitForPageStable', signal.reason)
      }
      const remaining = deadline - Date.now()
      if (remaining <= 0) {
        return buildResult(false)
      }

      // Gate 1: document.readyState === 'complete'
      try {
        const stateInfo = await executor.evaluateInIsolatedWorld(
          sessionId,
          resolvedFrameId,
          () => ({
            readyState: document.readyState,
            url: String(window.location?.href || ''),
          }),
          { timeoutMs: Math.min(remaining, 3000), signal },
        )
        readyState = String(stateInfo?.readyState ?? 'unknown')
        if (typeof stateInfo?.url === 'string') currentUrl = stateInfo.url
        lastError = null
      } catch (err) {
        if (signal?.aborted || err?.name === 'AbortError') throw err
        lastError = err instanceof Error ? err.message : String(err)
        readyState = 'loading'
      }

      if (readyState !== 'complete') {
        await sleepCancellable(
          Math.min(DEFAULT_POLL_INTERVAL_MS, Math.max(10, deadline - Date.now())),
          signal,
        )
        continue
      }

      // Gate 2: Network inflight <= maxInflight && quiet >= networkIdleMs
      const nowAfterReady = Date.now()
      const msQuiet = nowAfterReady - lastNetworkActivityAt
      if (inflight.size > effectiveMaxInflight || msQuiet < effectiveNetIdle) {
        const waitSlice =
          inflight.size > effectiveMaxInflight
            ? DEFAULT_POLL_INTERVAL_MS
            : Math.min(DEFAULT_POLL_INTERVAL_MS, Math.max(10, effectiveNetIdle - msQuiet))
        const left = deadline - Date.now()
        if (left <= 0) return buildResult(false)
        await sleepCancellable(Math.min(waitSlice, left), signal)
        continue
      }

      // Gate 3: One-shot MutationObserver quiet >= domQuietMs in isolated world
      const remainingForDom = deadline - Date.now()
      if (remainingForDom <= 0) return buildResult(false)

      domQuietSatisfied = false
      try {
        const domRes = await executor.evaluateInIsolatedWorld(
          sessionId,
          resolvedFrameId,
          (quietMs, capMs) =>
            new Promise((resolve) => {
              let mutations = 0
              let settled = false
              let quietTimer = null
              let capTimer = null
              let observer = null

              const finish = (quiet) => {
                if (settled) return
                settled = true
                if (quietTimer !== null) clearTimeout(quietTimer)
                if (capTimer !== null) clearTimeout(capTimer)
                try {
                  observer?.disconnect()
                } catch {
                  // ignore
                }
                resolve({ quiet, mutations })
              }

              const scheduleQuiet = () => {
                if (quietTimer !== null) clearTimeout(quietTimer)
                quietTimer = setTimeout(() => finish(true), quietMs)
              }

              capTimer = setTimeout(() => finish(false), capMs)

              const target = document.documentElement || document.body || document
              if (typeof MutationObserver === 'function' && target) {
                observer = new MutationObserver((records) => {
                  mutations += records.length
                  scheduleQuiet()
                })
                observer.observe(target, {
                  subtree: true,
                  childList: true,
                  attributes: true,
                  characterData: true,
                })
              }
              scheduleQuiet()
            }),
          {
            args: [effectiveDomQuiet, Math.max(20, remainingForDom)],
            timeoutMs: Math.max(50, remainingForDom + 500),
            awaitPromise: true,
            signal,
          },
        )

        domQuietSatisfied = Boolean(domRes?.quiet)
        domMutationsObserved += Number(domRes?.mutations ?? 0)
        lastError = null
      } catch (err) {
        if (signal?.aborted || err?.name === 'AbortError') throw err
        lastError = err instanceof Error ? err.message : String(err)
        domQuietSatisfied = false
        continue
      }

      if (!domQuietSatisfied) {
        if (Date.now() >= deadline) return buildResult(false)
        continue
      }

      // Gate 4: Two consecutive requestAnimationFrame frames + final joint verification
      const remainingForRaf = deadline - Date.now()
      if (remainingForRaf <= 0) return buildResult(false)

      rafCompleted = false
      try {
        const rafRes = await executor.evaluateInIsolatedWorld(
          sessionId,
          resolvedFrameId,
          () =>
            new Promise((resolve) => {
              const raf =
                typeof requestAnimationFrame === 'function'
                  ? requestAnimationFrame
                  : (fn) => setTimeout(fn, 16)
              raf(() => {
                raf(() => {
                  resolve({
                    raf: true,
                    readyState: document.readyState,
                    url: String(window.location?.href || ''),
                  })
                })
              })
            }),
          { timeoutMs: Math.min(remainingForRaf, 3000), awaitPromise: true, signal },
        )
        rafCompleted = Boolean(rafRes?.raf)
        if (typeof rafRes?.readyState === 'string') readyState = rafRes.readyState
        if (typeof rafRes?.url === 'string') currentUrl = rafRes.url
      } catch (err) {
        if (signal?.aborted || err?.name === 'AbortError') throw err
        lastError = err instanceof Error ? err.message : String(err)
        rafCompleted = false
        continue
      }

      // Joint re-check: verify Gates 1, 2, 3, 4 all hold together at completion.
      const finalNetQuiet =
        inflight.size <= effectiveMaxInflight && Date.now() - lastNetworkActivityAt >= effectiveNetIdle
      if (readyState === 'complete' && finalNetQuiet && domQuietSatisfied && rafCompleted) {
        return buildResult(true)
      }
    }
  } finally {
    offRequest()
    offResponse()
    offFinished()
    offFailed()
    offNav()
  }
}

/**
 * Wait for a page condition: stable | element | text | url | page | sleep.
 *
 * @param {any} cdp
 * @param {any} router
 * @param {any} executor
 * @param {{
 *   sessionId?: string,
 *   frameId?: string,
 *   condition?: 'stable' | 'element' | 'text' | 'url' | 'page' | 'sleep',
 *   selector?: string,
 *   text?: string,
 *   urlContains?: string,
 *   urlRegex?: string,
 *   timeoutMs?: number,
 *   networkIdleMs?: number,
 *   domQuietMs?: number,
 *   maxInflight?: number,
 *   sleepMs?: number,
 *   ms?: number,
 *   pollIntervalMs?: number,
 *   signal?: AbortSignal,
 * }} [options]
 */
export async function waitForCondition(
  cdp,
  router,
  executor,
  {
    sessionId,
    frameId,
    condition = 'stable',
    selector,
    text,
    urlContains,
    urlRegex,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    networkIdleMs = DEFAULT_NETWORK_IDLE_MS,
    domQuietMs = DEFAULT_DOM_QUIET_MS,
    maxInflight = 0,
    sleepMs,
    ms,
    pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
    signal,
  } = {},
) {
  if (condition === 'stable') {
    const res = await waitForPageStable(cdp, router, executor, {
      sessionId,
      frameId,
      timeoutMs,
      networkIdleMs,
      domQuietMs,
      maxInflight,
      signal,
    })
    return {
      condition: 'stable',
      matched: res.stable,
      ...res,
    }
  }

  if (condition === 'sleep') {
    const startedAt = Date.now()
    const delay =
      typeof sleepMs === 'number'
        ? sleepMs
        : typeof ms === 'number'
          ? ms
          : typeof timeoutMs === 'number'
            ? timeoutMs
            : 1000
    if (!Number.isFinite(delay) || delay < 0 || delay > 300_000) {
      throw new ValidationError('sleep duration must be between 0 and 300000 ms')
    }
    await sleepCancellable(delay, signal)
    return {
      condition: 'sleep',
      matched: true,
      timedOut: false,
      elapsedMs: Date.now() - startedAt,
    }
  }

  if (!sessionId) {
    throw new ValidationError(`waitForCondition(${condition}) requires sessionId`)
  }
  const resolvedFrameId = resolveFrameId(router, sessionId, frameId)
  const effectiveTimeout =
    typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs >= 0
      ? timeoutMs
      : DEFAULT_TIMEOUT_MS
  const startedAt = Date.now()
  const deadline = startedAt + effectiveTimeout
  const interval = Math.max(20, Math.min(500, Number(pollIntervalMs) || DEFAULT_POLL_INTERVAL_MS))

  if (condition === 'page') {
    // Wait for Page.loadEventFired / Page.frameNavigated or readyState === 'complete'
    let loaded = false
    let navigatedUrl = ''
    const offLoad = cdp.on(
      'Page.loadEventFired',
      () => {
        loaded = true
      },
      { sessionId },
    )
    const offNav = cdp.on(
      'Page.frameNavigated',
      (params) => {
        if (!params?.frame?.parentId && typeof params?.frame?.url === 'string') {
          navigatedUrl = params.frame.url
        }
      },
      { sessionId },
    )
    try {
      while (true) {
        if (signal?.aborted) throw createAbortError('waitForCondition:page', signal.reason)
        if (loaded) {
          return {
            condition: 'page',
            matched: true,
            timedOut: false,
            url: redactSensitiveText(navigatedUrl),
            elapsedMs: Date.now() - startedAt,
          }
        }
        try {
          const probe = await executor.evaluateInIsolatedWorld(
            sessionId,
            resolvedFrameId,
            () => ({
              readyState: document.readyState,
              url: String(window.location?.href || ''),
            }),
            { timeoutMs: Math.min(2000, Math.max(100, deadline - Date.now())), signal },
          )
          if (typeof probe?.url === 'string') navigatedUrl = probe.url
          if (probe?.readyState === 'complete') {
            return {
              condition: 'page',
              matched: true,
              timedOut: false,
              url: redactSensitiveText(navigatedUrl),
              elapsedMs: Date.now() - startedAt,
            }
          }
        } catch (err) {
          if (signal?.aborted || err?.name === 'AbortError') throw err
        }
        const left = deadline - Date.now()
        if (left <= 0) {
          return {
            condition: 'page',
            matched: false,
            timedOut: true,
            url: redactSensitiveText(navigatedUrl),
            elapsedMs: Date.now() - startedAt,
            timeoutMs: effectiveTimeout,
          }
        }
        await sleepCancellable(Math.min(interval, left), signal)
      }
    } finally {
      offLoad()
      offNav()
    }
  }

  if (condition === 'element') {
    if (typeof selector !== 'string' || selector.trim().length === 0) {
      throw new ValidationError('waitForCondition(element) requires a non-empty selector')
    }
    let lastError = null
    while (true) {
      if (signal?.aborted) throw createAbortError('waitForCondition:element', signal.reason)
      try {
        const res = await executor.evaluateInIsolatedWorld(
          sessionId,
          resolvedFrameId,
          (sel) => {
            function findDeep(root, q) {
              let found = null
              try {
                found = root.querySelector(q)
              } catch {
                return null
              }
              if (found) return found
              for (const el of root.querySelectorAll('*')) {
                if (el.shadowRoot) {
                  const nested = findDeep(el.shadowRoot, q)
                  if (nested) return nested
                }
              }
              return null
            }
            const el = findDeep(document, sel)
            if (!el) return { found: false }
            const r = el.getBoundingClientRect()
            const st = window.getComputedStyle(el)
            const visible =
              !el.hasAttribute('hidden') &&
              st.display !== 'none' &&
              st.visibility !== 'hidden' &&
              (r.width > 0 || r.height > 0)
            return {
              found: true,
              visible,
              rect: { x: r.left, y: r.top, width: r.width, height: r.height },
            }
          },
          { args: [selector], timeoutMs: Math.min(2000, Math.max(100, deadline - Date.now())), signal },
        )
        if (res?.found) {
          return {
            condition: 'element',
            matched: true,
            timedOut: false,
            selector,
            visible: Boolean(res.visible),
            rect: res.rect ?? null,
            elapsedMs: Date.now() - startedAt,
          }
        }
      } catch (err) {
        if (signal?.aborted || err?.name === 'AbortError') throw err
        lastError = err instanceof Error ? err.message : String(err)
      }

      const left = deadline - Date.now()
      if (left <= 0) {
        return {
          condition: 'element',
          matched: false,
          timedOut: true,
          selector,
          elapsedMs: Date.now() - startedAt,
          timeoutMs: effectiveTimeout,
          lastError,
        }
      }
      await sleepCancellable(Math.min(interval, left), signal)
    }
  }

  if (condition === 'text') {
    if (typeof text !== 'string' || text.length === 0) {
      throw new ValidationError('waitForCondition(text) requires a non-empty text string')
    }
    let lastError = null
    while (true) {
      if (signal?.aborted) throw createAbortError('waitForCondition:text', signal.reason)
      try {
        const res = await executor.evaluateInIsolatedWorld(
          sessionId,
          resolvedFrameId,
          (needle, sel) => {
            const root = sel ? document.querySelector(sel) : document.body || document.documentElement
            if (!root) return { matched: false }
            const content = root.textContent ?? ''
            return { matched: String(content).includes(needle) }
          },
          {
            args: [text, selector ?? null],
            timeoutMs: Math.min(2000, Math.max(100, deadline - Date.now())),
            signal,
          },
        )
        if (res?.matched) {
          return {
            condition: 'text',
            matched: true,
            timedOut: false,
            text,
            elapsedMs: Date.now() - startedAt,
          }
        }
      } catch (err) {
        if (signal?.aborted || err?.name === 'AbortError') throw err
        lastError = err instanceof Error ? err.message : String(err)
      }

      const left = deadline - Date.now()
      if (left <= 0) {
        return {
          condition: 'text',
          matched: false,
          timedOut: true,
          text,
          elapsedMs: Date.now() - startedAt,
          timeoutMs: effectiveTimeout,
          lastError,
        }
      }
      await sleepCancellable(Math.min(interval, left), signal)
    }
  }

  if (condition === 'url') {
    if (!urlContains && !urlRegex) {
      throw new ValidationError('waitForCondition(url) requires urlContains or urlRegex')
    }
    /** @type {RegExp | null} */
    let regex = null
    if (urlRegex) {
      try {
        regex = new RegExp(urlRegex)
      } catch {
        throw new ValidationError(`Invalid urlRegex: ${urlRegex}`)
      }
    }

    let lastUrl = ''
    let lastError = null
    while (true) {
      if (signal?.aborted) throw createAbortError('waitForCondition:url', signal.reason)
      try {
        const url = await executor.evaluateInIsolatedWorld(
          sessionId,
          resolvedFrameId,
          () => String(window.location?.href || ''),
          { timeoutMs: Math.min(2000, Math.max(100, deadline - Date.now())), signal },
        )
        lastUrl = String(url ?? '')
        const containsOk = !urlContains || lastUrl.includes(urlContains)
        const regexOk = !regex || regex.test(lastUrl)
        if (containsOk && regexOk) {
          return {
            condition: 'url',
            matched: true,
            timedOut: false,
            url: redactSensitiveText(lastUrl),
            elapsedMs: Date.now() - startedAt,
          }
        }
      } catch (err) {
        if (signal?.aborted || err?.name === 'AbortError') throw err
        lastError = err instanceof Error ? err.message : String(err)
      }

      const left = deadline - Date.now()
      if (left <= 0) {
        return {
          condition: 'url',
          matched: false,
          timedOut: true,
          url: redactSensitiveText(lastUrl),
          elapsedMs: Date.now() - startedAt,
          timeoutMs: effectiveTimeout,
          lastError,
        }
      }
      await sleepCancellable(Math.min(interval, left), signal)
    }
  }

  throw new ValidationError(`Unsupported wait condition: ${String(condition)}`, {
    details: { supportedConditions: ['stable', 'element', 'text', 'url', 'page', 'sleep'] },
  })
}
