/**
 * Spectra v2 隐身隔离世界执行器（StealthExecutor）。
 * - 零 Runtime enable：仅通过 Page.createIsolatedWorld 同步拿 executionContextId，
 *   再直接向该 contextId 下发 Runtime.evaluate，彻底规避反爬检测。
 * - Single-flight 隔离世界缓存 + 导航/销毁/重连自动失效 + -32000 自动重建重试一次。
 * - 零轮询长挂起 Promise 事件泵：单条 timeoutMs=0 的 Runtime.evaluate(awaitPromise: true)
 *   等待页面队列推送或心跳空包，页面导航销毁后无缝续接。
 */

import { CDP_STATES, CdpDisconnectedError, CdpError } from './connection.mjs'

export const DEFAULT_ISOLATED_WORLD_NAME = '__spectra_iso_v2'
export const DEFAULT_SYNC_WORLD_NAME = '__spectra_sync_v2'

const DEFAULT_EVAL_TIMEOUT_MS = 15_000
const DEFAULT_HEARTBEAT_MS = 25_000
const NAV_WAIT_TIMEOUT_MS = 1_500
const ERROR_BACKOFF_MIN_MS = 150
const ERROR_BACKOFF_MAX_MS = 2_000
const COLLECTOR_MISSING_SENTINEL = '__SPECTRA_COLLECTOR_NOT_INSTALLED__'

/**
 * 构造隔离世界缓存键。
 * @param {string} sessionId
 * @param {string} frameId
 * @param {string} worldName
 * @returns {string}
 */
function buildCacheKey(sessionId, frameId, worldName) {
  return `${sessionId}:${frameId}:${worldName}`
}

/**
 * 将函数或字符串表达式与参数序列化为可直接在隔离世界求值的 JS 表达式。
 * @param {string | Function} expressionOrFn
 * @param {unknown[]} args
 * @returns {string}
 */
function serializeExpression(expressionOrFn, args = []) {
  const argList = Array.isArray(args) ? args : []
  const serializedArgs = argList
    .map((item) => (item === undefined ? 'undefined' : JSON.stringify(item)))
    .join(', ')

  if (typeof expressionOrFn === 'function') {
    return `(${expressionOrFn.toString()})(${serializedArgs})`
  }
  if (typeof expressionOrFn === 'string') {
    if (argList.length > 0) {
      return `(${expressionOrFn})(${serializedArgs})`
    }
    return expressionOrFn
  }
  throw new TypeError('expressionOrFn must be a string or function')
}

/**
 * 判断错误是否为 CDP 执行上下文已销毁 / 找不到上下文（-32000）。
 * @param {unknown} err
 * @returns {boolean}
 */
function isContextDestroyedError(err) {
  if (!err || typeof err !== 'object') return false
  const code = /** @type {{ code?: unknown }} */ (err).code
  if (code !== -32000) return false
  const message = String(/** @type {{ message?: unknown }} */ (err).message ?? '')
  return (
    message.length === 0 ||
    /cannot find context|context.*destroyed|execution context|no execution context/i.test(message)
  )
}

/**
 * 判断错误是否为取消错误。
 * @param {unknown} err
 * @returns {boolean}
 */
function isAbortError(err) {
  return Boolean(
    err && typeof err === 'object' && /** @type {{ name?: unknown }} */ (err).name === 'AbortError',
  )
}

/**
 * 从 Runtime.evaluate 的 exceptionDetails 提取可读错误信息。
 * @param {Record<string, any>} details
 * @returns {string}
 */
function formatExceptionDetails(details) {
  if (!details || typeof details !== 'object') return 'Isolated world evaluation failed'
  const desc = details.exception?.description
  if (typeof desc === 'string' && desc.length > 0) return desc
  const val = details.exception?.value
  if (val !== undefined) return String(val)
  if (typeof details.text === 'string' && details.text.length > 0) return details.text
  return 'Isolated world evaluation failed'
}

/**
 * 可被 AbortSignal 中断的轻量睡眠。
 * @param {number} ms
 * @param {AbortSignal} [signal]
 * @returns {Promise<void>}
 */
function sleepWithSignal(ms, signal) {
  if (signal?.aborted) return Promise.resolve()
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer)
      resolve()
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export class StealthExecutor {
  #connection
  /** @type {Map<string, number>} */
  #contextCache = new Map()
  /** @type {Map<string, Promise<number>>} */
  #inflightWorlds = new Map()
  /** @type {Array<() => void>} */
  #unsubscribers = []
  #disposed = false

  /**
   * @param {import('./connection.mjs').CdpConnection} connection
   */
  constructor(connection) {
    if (!connection || typeof connection.send !== 'function' || typeof connection.on !== 'function') {
      throw new TypeError('StealthExecutor requires a valid CdpConnection instance')
    }
    this.#connection = connection
    this.#bindInvalidationListeners()
  }

  /**
   * 获取当前缓存的 executionContextId（用于诊断与测试）。
   * @param {string} sessionId
   * @param {string} frameId
   * @param {string} [worldName]
   * @returns {number | undefined}
   */
  getCachedContextId(sessionId, frameId, worldName = DEFAULT_ISOLATED_WORLD_NAME) {
    return this.#contextCache.get(buildCacheKey(sessionId, frameId, worldName))
  }

  /**
   * 主动失效指定维度的隔离世界缓存。
   * - 传全三参：仅失效该 (sessionId, frameId, worldName)
   * - 传 (sessionId, frameId)：失效该 frame 下全部隔离世界
   * - 仅传 sessionId：失效该 session 下全部隔离世界
   * - 无参：清空全部缓存
   * @param {string} [sessionId]
   * @param {string} [frameId]
   * @param {string} [worldName]
   */
  invalidateContext(sessionId, frameId, worldName) {
    if (sessionId === undefined) {
      this.#contextCache.clear()
      this.#inflightWorlds.clear()
      return
    }
    if (frameId !== undefined && worldName !== undefined) {
      const exactKey = buildCacheKey(sessionId, frameId, worldName)
      this.#contextCache.delete(exactKey)
      this.#inflightWorlds.delete(exactKey)
      return
    }
    const prefix = frameId !== undefined ? `${sessionId}:${frameId}:` : `${sessionId}:`
    for (const key of [...this.#contextCache.keys()]) {
      if (key.startsWith(prefix)) this.#contextCache.delete(key)
    }
    for (const key of [...this.#inflightWorlds.keys()]) {
      if (key.startsWith(prefix)) this.#inflightWorlds.delete(key)
    }
  }

  /**
   * 在指定 session 与 frame 的隔离世界中隐身求值。
   * - Single-flight 缓存 executionContextId
   * - 遇到 -32000 上下文销毁自动清缓存重建重试一次
   * @param {string} sessionId
   * @param {string} frameId
   * @param {string | Function} expressionOrFn
   * @param {{
   *   args?: unknown[],
   *   worldName?: string,
   *   timeoutMs?: number,
   *   awaitPromise?: boolean,
   *   signal?: AbortSignal,
   * }} [options]
   * @returns {Promise<any>}
   */
  async evaluateInIsolatedWorld(
    sessionId,
    frameId,
    expressionOrFn,
    {
      args = [],
      worldName = DEFAULT_ISOLATED_WORLD_NAME,
      timeoutMs = DEFAULT_EVAL_TIMEOUT_MS,
      awaitPromise = true,
      signal,
    } = {},
  ) {
    if (!sessionId) throw new TypeError('evaluateInIsolatedWorld requires sessionId')
    if (!frameId) throw new TypeError('evaluateInIsolatedWorld requires frameId')

    const expression = serializeExpression(expressionOrFn, args)

    for (let attempt = 0; attempt < 2; attempt++) {
      const contextId = await this.#ensureIsolatedWorld(sessionId, frameId, worldName, {
        timeoutMs,
        signal,
      })

      try {
        const res = await this.#connection.send(
          'Runtime.evaluate',
          {
            expression,
            contextId,
            returnByValue: true,
            awaitPromise,
            userGesture: false,
          },
          { sessionId, timeoutMs, signal },
        )

        if (res?.exceptionDetails) {
          throw new CdpError(formatExceptionDetails(res.exceptionDetails), {
            code: 'CDP_EVAL_EXCEPTION',
            method: 'Runtime.evaluate',
            sessionId,
            data: res.exceptionDetails,
          })
        }

        return res?.result?.value
      } catch (err) {
        if (attempt === 0 && isContextDestroyedError(err) && !signal?.aborted) {
          this.invalidateContext(sessionId, frameId, worldName)
          continue
        }
        throw err
      }
    }

    return undefined
  }

  /**
   * 零轮询异步 Promise 事件泵：
   * 1) 在隔离世界注入 collectorScript（维护 queue[] 与 globalThis.__spectraPullEvents(heartbeatMs)）
   * 2) Node 侧维持单个长挂起 Runtime.evaluate(awaitPromise: true, timeoutMs: 0) 等待事件批次或心跳空包
   * 3) 页面导航导致上下文销毁后自动等待导航并重注脚本无缝续接
   *
   * @param {{
   *   sessionId: string,
   *   frameId: string,
   *   collectorScript?: string,
   *   worldName?: string,
   *   onEvents?: (events: unknown[]) => void | Promise<void>,
   *   onError?: (err: unknown) => void,
   *   heartbeatMs?: number,
   *   signal?: AbortSignal,
   * }} options
   * @returns {{ stop: () => void, readonly isRunning: boolean, done: Promise<void> }}
   */
  startLongPollPump({
    sessionId,
    frameId,
    collectorScript,
    worldName = DEFAULT_SYNC_WORLD_NAME,
    onEvents,
    onError,
    heartbeatMs = DEFAULT_HEARTBEAT_MS,
    signal,
  }) {
    if (!sessionId) throw new TypeError('startLongPollPump requires sessionId')
    if (!frameId) throw new TypeError('startLongPollPump requires frameId')

    const safeHeartbeatMs =
      typeof heartbeatMs === 'number' && Number.isFinite(heartbeatMs) && heartbeatMs > 0
        ? Math.floor(heartbeatMs)
        : DEFAULT_HEARTBEAT_MS

    const controller = new AbortController()
    const pumpSignal = controller.signal
    let stopped = false
    let navVersion = 0
    /** @type {Set<() => void>} */
    const navWaiters = new Set()

    const reportError = (err) => {
      if (typeof onError === 'function') {
        try {
          onError(err)
        } catch {
          // ignore onError exceptions
        }
      }
    }

    const notifyNavigated = () => {
      navVersion += 1
      for (const wake of [...navWaiters]) {
        navWaiters.delete(wake)
        wake()
      }
    }

    const waitForNextNavigation = (afterVersion) => {
      if (stopped || pumpSignal.aborted || navVersion > afterVersion) {
        return Promise.resolve()
      }
      return new Promise((resolve) => {
        let settled = false
        const finish = () => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          navWaiters.delete(finish)
          pumpSignal.removeEventListener('abort', finish)
          resolve()
        }
        const timer = setTimeout(finish, Math.min(NAV_WAIT_TIMEOUT_MS, safeHeartbeatMs))
        navWaiters.add(finish)
        pumpSignal.addEventListener('abort', finish, { once: true })
      })
    }

    const offNav = this.#connection.on(
      'Page.frameNavigated',
      (params) => {
        const navigatedId = params?.frame?.id
        if (navigatedId === frameId || !params?.frame?.parentId) {
          notifyNavigated()
        }
      },
      { sessionId },
    )

    const offFrameDetached = this.#connection.on(
      'Page.frameDetached',
      (params) => {
        if (params?.frameId === frameId && params?.reason !== 'swap') {
          stop()
        }
      },
      { sessionId },
    )

    const offTargetDetached = this.#connection.on('Target.detachedFromTarget', (params) => {
      if (params?.sessionId === sessionId) {
        stop()
      }
    })

    const offClosed = this.#connection.on('cdp:closed', () => {
      stop()
    })

    const onExternalAbort = () => stop()
    if (signal) {
      if (signal.aborted) {
        stopped = true
        controller.abort(signal.reason)
      } else {
        signal.addEventListener('abort', onExternalAbort, { once: true })
      }
    }

    const cleanupListeners = () => {
      offNav()
      offFrameDetached()
      offTargetDetached()
      offClosed()
      if (signal) {
        signal.removeEventListener('abort', onExternalAbort)
      }
      for (const wake of [...navWaiters]) {
        navWaiters.delete(wake)
        wake()
      }
    }

    function stop() {
      if (stopped) return
      stopped = true
      cleanupListeners()
      if (!controller.signal.aborted) {
        controller.abort(new Error('Long-poll pump stopped'))
      }
    }

    const pullExpression = `(() => {
      if (typeof globalThis.__spectraPullEvents !== 'function') {
        throw new Error('${COLLECTOR_MISSING_SENTINEL}')
      }
      return globalThis.__spectraPullEvents(${safeHeartbeatMs})
    })()`

    const injectCollector = async () => {
      if (typeof collectorScript === 'string' && collectorScript.trim().length > 0) {
        await this.evaluateInIsolatedWorld(sessionId, frameId, collectorScript, {
          worldName,
          awaitPromise: false,
          signal: pumpSignal,
        })
      }
    }

    const done = (async () => {
      let needsInject = true
      let consecutiveErrors = 0

      try {
        while (!stopped && !pumpSignal.aborted) {
          if (this.#connection.isClosed) break

          const pullStartNavVersion = navVersion

          try {
            if (needsInject) {
              await injectCollector()
              if (stopped || pumpSignal.aborted) break
              needsInject = false
            }

            const contextId = await this.#ensureIsolatedWorld(sessionId, frameId, worldName, {
              timeoutMs: DEFAULT_EVAL_TIMEOUT_MS,
              signal: pumpSignal,
            })
            if (stopped || pumpSignal.aborted) break

            const res = await this.#connection.send(
              'Runtime.evaluate',
              {
                expression: pullExpression,
                contextId,
                returnByValue: true,
                awaitPromise: true,
                userGesture: false,
              },
              { sessionId, timeoutMs: 0, signal: pumpSignal },
            )

            if (stopped || pumpSignal.aborted) break

            if (res?.exceptionDetails) {
              const errMsg = formatExceptionDetails(res.exceptionDetails)
              if (errMsg.includes(COLLECTOR_MISSING_SENTINEL)) {
                needsInject = true
                continue
              }
              throw new CdpError(errMsg, {
                code: 'CDP_EVAL_EXCEPTION',
                method: 'Runtime.evaluate',
                sessionId,
                data: res.exceptionDetails,
              })
            }

            consecutiveErrors = 0
            const events = res?.result?.value
            if (Array.isArray(events) && events.length > 0 && typeof onEvents === 'function') {
              try {
                await onEvents(events)
              } catch (callbackErr) {
                reportError(callbackErr)
              }
            }
          } catch (err) {
            if (stopped || pumpSignal.aborted || isAbortError(err)) break

            if (isContextDestroyedError(err)) {
              this.invalidateContext(sessionId, frameId, worldName)
              needsInject = true
              consecutiveErrors = 0
              await waitForNextNavigation(pullStartNavVersion)
              continue
            }

            if (err instanceof CdpDisconnectedError) {
              if (this.#connection.isClosed) break
              if (this.#connection.state === CDP_STATES.RECONNECTING) {
                needsInject = true
                try {
                  await this.#connection.waitForEvent('cdp:reconnected', {
                    timeoutMs: 0,
                    signal: pumpSignal,
                  })
                  consecutiveErrors = 0
                  continue
                } catch {
                  break
                }
              }
            }

            consecutiveErrors += 1
            reportError(err)
            const backoff = Math.min(
              ERROR_BACKOFF_MAX_MS,
              ERROR_BACKOFF_MIN_MS * 2 ** Math.min(consecutiveErrors - 1, 4),
            )
            await sleepWithSignal(backoff, pumpSignal)
          }
        }
      } finally {
        stop()
      }
    })()

    return {
      stop,
      get isRunning() {
        return !stopped
      },
      done,
    }
  }

  /**
   * 注册新文档加载前预注入脚本（直接走 Page 域，不触碰 Runtime enable）。
   * @param {string} sessionId
   * @param {string} source
   * @param {{ worldName?: string, timeoutMs?: number, signal?: AbortSignal }} [options]
   * @returns {Promise<{ identifier: string }>}
   */
  async addNewDocumentScript(sessionId, source, { worldName, timeoutMs, signal } = {}) {
    if (!sessionId) throw new TypeError('addNewDocumentScript requires sessionId')
    if (typeof source !== 'string') throw new TypeError('addNewDocumentScript requires source string')

    /** @type {Record<string, unknown>} */
    const params = { source }
    if (typeof worldName === 'string' && worldName.length > 0) {
      params.worldName = worldName
    }

    return this.#connection.send('Page.addScriptToEvaluateOnNewDocument', params, {
      sessionId,
      timeoutMs,
      signal,
    })
  }

  /**
   * 释放事件监听与缓存。
   */
  dispose() {
    if (this.#disposed) return
    this.#disposed = true
    for (const off of this.#unsubscribers) {
      try {
        off()
      } catch {
        // ignore
      }
    }
    this.#unsubscribers.length = 0
    this.#contextCache.clear()
    this.#inflightWorlds.clear()
  }

  /**
   * Single-flight 获取或创建隔离世界 executionContextId。
   * @param {string} sessionId
   * @param {string} frameId
   * @param {string} worldName
   * @param {{ timeoutMs?: number, signal?: AbortSignal }} [options]
   * @returns {Promise<number>}
   */
  #ensureIsolatedWorld(sessionId, frameId, worldName, { timeoutMs, signal } = {}) {
    const key = buildCacheKey(sessionId, frameId, worldName)
    const cached = this.#contextCache.get(key)
    if (typeof cached === 'number') {
      return Promise.resolve(cached)
    }

    const inflight = this.#inflightWorlds.get(key)
    if (inflight) {
      return inflight
    }

    const createPromise = (async () => {
      const result = await this.#connection.send(
        'Page.createIsolatedWorld',
        {
          frameId,
          worldName,
          grantUniveralAccess: true,
        },
        { sessionId, timeoutMs, signal },
      )

      const executionContextId = result?.executionContextId
      if (typeof executionContextId !== 'number') {
        throw new CdpError('Page.createIsolatedWorld did not return a numeric executionContextId', {
          code: 'CDP_INVALID_CONTEXT',
          method: 'Page.createIsolatedWorld',
          sessionId,
          data: result,
        })
      }

      if (this.#inflightWorlds.get(key) === createPromise) {
        this.#contextCache.set(key, executionContextId)
      }
      return executionContextId
    })()

    this.#inflightWorlds.set(key, createPromise)
    createPromise.finally(() => {
      if (this.#inflightWorlds.get(key) === createPromise) {
        this.#inflightWorlds.delete(key)
      }
    })

    return createPromise
  }

  #bindInvalidationListeners() {
    this.#unsubscribers.push(
      this.#connection.on('Page.frameNavigated', (params, sessionId) => {
        if (!sessionId) return
        const frame = params?.frame
        if (!frame?.parentId) {
          this.invalidateContext(sessionId)
        } else if (typeof frame.id === 'string') {
          this.invalidateContext(sessionId, frame.id)
        }
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Page.frameDetached', (params, sessionId) => {
        if (!sessionId) return
        if (typeof params?.frameId === 'string') {
          this.invalidateContext(sessionId, params.frameId)
        }
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('Target.detachedFromTarget', (params) => {
        if (typeof params?.sessionId === 'string') {
          this.invalidateContext(params.sessionId)
        }
      }),
    )

    this.#unsubscribers.push(
      this.#connection.on('cdp:reconnected', () => {
        this.invalidateContext()
      }),
    )
  }
}
