/**
 * Spectra v2 零依赖隐身 CDP 连接层。
 * - 纯 Node >=22.13 原生 WebSocket（不附带 Origin 头），支持注入 mock webSocketImpl
 * - 显式有限状态机：IDLE -> CONNECTING -> OPEN -> RECONNECTING -> CLOSED（终态拒绝 send）
 * - Timer & AbortSignal 零泄漏：所有 pending 结算统一经由 #settlePending 清理
 * - 两级隔离事件总线（按 method / sessionId 隔离 + 独立 try/catch 保护）
 */

export const CDP_STATES = Object.freeze({
  IDLE: 'IDLE',
  CONNECTING: 'CONNECTING',
  OPEN: 'OPEN',
  RECONNECTING: 'RECONNECTING',
  CLOSED: 'CLOSED',
})

const DEFAULT_TIMEOUT_MS = 30_000
const DEFAULT_RECONNECT_INITIAL_DELAY_MS = 200
const DEFAULT_RECONNECT_MAX_DELAY_MS = 10_000
const DEFAULT_RECONNECT_FACTOR = 2
const DEFAULT_RECONNECT_MAX_ATTEMPTS = 10

/**
 * 构造统一的取消错误。
 * @param {string} context
 * @param {unknown} [reason]
 * @returns {Error}
 */
function createAbortError(context, reason) {
  if (reason instanceof Error) return reason
  const msg =
    typeof reason === 'string' && reason.length > 0
      ? `CDP aborted (${context}): ${reason}`
      : `CDP aborted (${context})`
  const err = new Error(msg)
  err.name = 'AbortError'
  return err
}

/**
 * 将 WebSocket message.data 解码为 UTF-8 字符串。
 * @param {unknown} data
 * @returns {string}
 */
function decodeWsPayload(data) {
  if (typeof data === 'string') return data
  if (Buffer.isBuffer(data)) return data.toString('utf8')
  if (data instanceof ArrayBuffer) return Buffer.from(data).toString('utf8')
  if (ArrayBuffer.isView(data)) {
    return Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString('utf8')
  }
  return String(data)
}

/**
 * 规范化 reconnect 配置。
 * @param {boolean | Record<string, unknown> | undefined} reconnect
 */
function normalizeReconnectConfig(reconnect) {
  if (!reconnect) {
    return {
      enabled: false,
      initialDelayMs: DEFAULT_RECONNECT_INITIAL_DELAY_MS,
      maxDelayMs: DEFAULT_RECONNECT_MAX_DELAY_MS,
      factor: DEFAULT_RECONNECT_FACTOR,
      maxAttempts: DEFAULT_RECONNECT_MAX_ATTEMPTS,
    }
  }
  if (reconnect === true) {
    return {
      enabled: true,
      initialDelayMs: DEFAULT_RECONNECT_INITIAL_DELAY_MS,
      maxDelayMs: DEFAULT_RECONNECT_MAX_DELAY_MS,
      factor: DEFAULT_RECONNECT_FACTOR,
      maxAttempts: DEFAULT_RECONNECT_MAX_ATTEMPTS,
    }
  }
  return {
    enabled: reconnect.enabled !== false,
    initialDelayMs:
      typeof reconnect.initialDelayMs === 'number' && reconnect.initialDelayMs >= 0
        ? reconnect.initialDelayMs
        : typeof reconnect.baseDelayMs === 'number' && reconnect.baseDelayMs >= 0
          ? reconnect.baseDelayMs
          : DEFAULT_RECONNECT_INITIAL_DELAY_MS,
    maxDelayMs:
      typeof reconnect.maxDelayMs === 'number' && reconnect.maxDelayMs >= 0
        ? reconnect.maxDelayMs
        : DEFAULT_RECONNECT_MAX_DELAY_MS,
    factor:
      typeof reconnect.factor === 'number' && reconnect.factor >= 1
        ? reconnect.factor
        : DEFAULT_RECONNECT_FACTOR,
    maxAttempts:
      typeof reconnect.maxAttempts === 'number' && reconnect.maxAttempts >= 0
        ? reconnect.maxAttempts
        : DEFAULT_RECONNECT_MAX_ATTEMPTS,
  }
}

export class CdpError extends Error {
  /**
   * @param {string} message
   * @param {{
   *   code?: number | string,
   *   method?: string,
   *   sessionId?: string,
   *   data?: unknown,
   *   cause?: unknown,
   * }} [options]
   */
  constructor(message, { code = 'CDP_ERROR', method, sessionId, data, cause } = {}) {
    super(message, cause !== undefined ? { cause } : undefined)
    this.name = new.target.name
    this.code = code
    this.method = method
    this.sessionId = sessionId
    this.data = data
  }
}

export class CdpTimeoutError extends CdpError {
  /**
   * @param {string} method
   * @param {number} timeoutMs
   * @param {{ sessionId?: string }} [options]
   */
  constructor(method, timeoutMs, { sessionId } = {}) {
    super(`CDP request timed out after ${timeoutMs}ms: ${method}`, {
      code: 'CDP_TIMEOUT',
      method,
      sessionId,
    })
    this.timeoutMs = timeoutMs
  }
}

export class CdpDisconnectedError extends CdpError {
  /**
   * @param {string} [message]
   * @param {{ method?: string, sessionId?: string, reason?: string }} [options]
   */
  constructor(message = 'CDP connection closed', { method, sessionId, reason } = {}) {
    super(message, {
      code: 'CDP_DISCONNECTED',
      method,
      sessionId,
    })
    this.reason = reason
  }
}

export class CdpConnection {
  /** @type {'IDLE' | 'CONNECTING' | 'OPEN' | 'RECONNECTING' | 'CLOSED'} */
  #state = CDP_STATES.IDLE
  #ws = null
  #url = null
  #resolveEndpoint = null
  #webSocketImpl = null
  #defaultTimeoutMs = DEFAULT_TIMEOUT_MS
  #reconnectConfig
  #onError = null
  #nextId = 1
  /** @type {Map<number, { resolve: Function, reject: Function, timer: ReturnType<typeof setTimeout> | null, abortCleanup: (() => void) | null, method: string, sessionId: string | undefined }>} */
  #pending = new Map()
  /** @type {Map<string, Set<{ fn: Function, sessionId: string | undefined }>>} */
  #listeners = new Map()
  /** @type {Set<{ fn: Function, sessionId: string | undefined }>} */
  #wildcardListeners = new Set()
  #connectPromise = null
  #abortOpen = null
  #reconnectTimer = null
  #reconnectCancel = null
  #reconnecting = false

  /**
   * @param {string | {
   *   url?: string,
   *   resolveEndpoint?: () => Promise<string> | string,
   *   webSocketImpl?: typeof WebSocket,
   *   defaultTimeoutMs?: number,
   *   timeoutMs?: number,
   *   reconnect?: boolean | {
   *     enabled?: boolean,
   *     initialDelayMs?: number,
   *     baseDelayMs?: number,
   *     maxDelayMs?: number,
   *     factor?: number,
   *     maxAttempts?: number,
   *   },
   *   onError?: (err: unknown, context: { method: string, sessionId?: string }) => void,
   * }} [urlOrOptions]
   * @param {Record<string, unknown>} [extraOptions]
   */
  constructor(urlOrOptions = {}, extraOptions = {}) {
    const opts =
      typeof urlOrOptions === 'string'
        ? { ...extraOptions, url: urlOrOptions }
        : { ...urlOrOptions, ...extraOptions }

    this.#url = typeof opts.url === 'string' ? opts.url : null
    this.#resolveEndpoint = typeof opts.resolveEndpoint === 'function' ? opts.resolveEndpoint : null
    this.#webSocketImpl = opts.webSocketImpl ?? globalThis.WebSocket ?? null
    const timeoutOpt = opts.defaultTimeoutMs ?? opts.timeoutMs
    this.#defaultTimeoutMs =
      typeof timeoutOpt === 'number' && timeoutOpt >= 0 ? timeoutOpt : DEFAULT_TIMEOUT_MS
    this.#reconnectConfig = normalizeReconnectConfig(opts.reconnect)
    this.#onError = typeof opts.onError === 'function' ? opts.onError : null
  }

  /**
   * 便捷附着工厂：创建 CdpConnection 并完成首次建连。
   * @param {string | Record<string, unknown>} wsUrlOrOptions
   * @param {Record<string, unknown>} [options]
   * @returns {Promise<CdpConnection>}
   */
  static async attach(wsUrlOrOptions, options = {}) {
    const connection = new CdpConnection(wsUrlOrOptions, options)
    await connection.connect()
    return connection
  }

  get state() {
    return this.#state
  }

  get isOpen() {
    return this.#state === CDP_STATES.OPEN
  }

  get isClosed() {
    return this.#state === CDP_STATES.CLOSED
  }

  get pendingCount() {
    return this.#pending.size
  }

  get url() {
    return this.#url
  }

  /**
   * 建立 WebSocket 连接（状态转换：IDLE -> CONNECTING -> OPEN）。
   * @returns {Promise<void>}
   */
  async connect() {
    if (this.#state === CDP_STATES.CLOSED) {
      throw new CdpDisconnectedError('Cannot connect a closed CDP connection', {
        reason: 'terminal_closed',
      })
    }
    if (this.#state === CDP_STATES.OPEN) return
    if (this.#connectPromise) return this.#connectPromise

    if (!this.#webSocketImpl) {
      throw new CdpError('No WebSocket implementation available in current runtime', {
        code: 'CDP_NO_WEBSOCKET',
      })
    }

    this.#state = CDP_STATES.CONNECTING
    const run = (async () => {
      try {
        const endpoint = await this.#resolveTargetUrl()
        await this.#openSocket(endpoint)
        if (this.#state === CDP_STATES.CLOSED) {
          this.#closeSocketSafely(this.#ws)
          this.#ws = null
          throw new CdpDisconnectedError('CDP connection closed during connect')
        }
        this.#state = CDP_STATES.OPEN
      } catch (err) {
        if (this.#state !== CDP_STATES.CLOSED) {
          this.#state = CDP_STATES.IDLE
        }
        throw err
      } finally {
        this.#connectPromise = null
      }
    })()

    this.#connectPromise = run
    return run
  }

  /**
   * 发送 CDP 命令。
   * - timeoutMs === 0 表示永不超时（适用于长挂起异步事件泵）
   * - 支持 AbortSignal 主动取消
   * - 所有退出路径统一经由 #settlePending 清理 timer 与 signal 监听
   * @param {string} method
   * @param {Record<string, unknown>} [params]
   * @param {{ sessionId?: string, timeoutMs?: number, signal?: AbortSignal } | string} [options]
   * @returns {Promise<any>}
   */
  send(method, params = {}, options = {}) {
    const opts = typeof options === 'string' ? { sessionId: options } : (options ?? {})
    const sessionId =
      typeof opts.sessionId === 'string' && opts.sessionId.length > 0 ? opts.sessionId : undefined
    const signal = opts.signal
    const effectiveTimeout =
      typeof opts.timeoutMs === 'number' && opts.timeoutMs >= 0 ? opts.timeoutMs : this.#defaultTimeoutMs

    if (this.#state === CDP_STATES.CLOSED) {
      return Promise.reject(
        new CdpDisconnectedError('CDP connection is closed', {
          method,
          sessionId,
          reason: 'closed',
        }),
      )
    }

    if (this.#state !== CDP_STATES.OPEN || !this.#ws) {
      return Promise.reject(
        new CdpDisconnectedError(`CDP connection is not open (state=${this.#state})`, {
          method,
          sessionId,
          reason: this.#state,
        }),
      )
    }

    if (signal?.aborted) {
      return Promise.reject(createAbortError(method, signal.reason))
    }

    const id = this.#nextId++
    /** @type {Record<string, unknown>} */
    const payload = { id, method, params: params ?? {} }
    if (sessionId !== undefined) payload.sessionId = sessionId

    return new Promise((resolve, reject) => {
      /** @type {{ resolve: Function, reject: Function, timer: ReturnType<typeof setTimeout> | null, abortCleanup: (() => void) | null, method: string, sessionId: string | undefined }} */
      const entry = {
        resolve,
        reject,
        timer: null,
        abortCleanup: null,
        method,
        sessionId,
      }

      if (effectiveTimeout > 0 && Number.isFinite(effectiveTimeout)) {
        entry.timer = setTimeout(() => {
          this.#settlePending(id, ({ reject: rejectPending }) => {
            rejectPending(new CdpTimeoutError(method, effectiveTimeout, { sessionId }))
          })
        }, effectiveTimeout)
      }

      if (signal) {
        const onAbort = () => {
          this.#settlePending(id, ({ reject: rejectPending }) => {
            rejectPending(createAbortError(method, signal.reason))
          })
        }
        signal.addEventListener('abort', onAbort, { once: true })
        entry.abortCleanup = () => {
          signal.removeEventListener('abort', onAbort)
        }
      }

      this.#pending.set(id, entry)

      try {
        this.#ws.send(JSON.stringify(payload))
      } catch (err) {
        this.#settlePending(id, ({ reject: rejectPending }) => {
          rejectPending(
            new CdpDisconnectedError(
              `Failed to send CDP message (${method}): ${err instanceof Error ? err.message : String(err)}`,
              { method, sessionId, reason: 'send_failed' },
            ),
          )
        })
      }
    })
  }

  /**
   * 订阅指定 CDP 事件或内部事件（如 'cdp:reconnected'）。
   * 传入 sessionId 时仅接收该 session 下的事件，实现两级隔离。
   * @param {string} method
   * @param {(params: any, sessionId: string | undefined, event: { method: string, params: any, sessionId: string | undefined }) => void} fn
   * @param {{ sessionId?: string }} [options]
   * @returns {() => void}
   */
  on(method, fn, { sessionId } = {}) {
    if (typeof method !== 'string' || method.length === 0) {
      throw new TypeError('CdpConnection.on requires a non-empty method string')
    }
    if (typeof fn !== 'function') {
      throw new TypeError('CdpConnection.on requires a listener function')
    }

    const record = { fn, sessionId }
    let bucket = this.#listeners.get(method)
    if (!bucket) {
      bucket = new Set()
      this.#listeners.set(method, bucket)
    }
    bucket.add(record)

    return () => {
      const current = this.#listeners.get(method)
      if (!current) return
      current.delete(record)
      if (current.size === 0) {
        this.#listeners.delete(method)
      }
    }
  }

  /**
   * 订阅全部事件（可按 sessionId 过滤）。
   * @param {(event: { method: string, params: any, sessionId: string | undefined }) => void} fn
   * @param {{ sessionId?: string }} [options]
   * @returns {() => void}
   */
  onEvent(fn, { sessionId } = {}) {
    if (typeof fn !== 'function') {
      throw new TypeError('CdpConnection.onEvent requires a listener function')
    }
    const record = { fn, sessionId }
    this.#wildcardListeners.add(record)
    return () => {
      this.#wildcardListeners.delete(record)
    }
  }

  /**
   * 等待满足条件的单个事件，自动管理 timer 清理与事件/信号解绑。
   * @param {string} method
   * @param {{
   *   sessionId?: string,
   *   predicate?: (params: any, sessionId: string | undefined) => boolean,
   *   timeoutMs?: number,
   *   signal?: AbortSignal,
   * }} [options]
   * @returns {Promise<{ method: string, params: any, sessionId: string | undefined }>}
   */
  waitForEvent(method, { sessionId, predicate, timeoutMs, signal } = {}) {
    if (this.#state === CDP_STATES.CLOSED && method !== 'cdp:closed') {
      return Promise.reject(
        new CdpDisconnectedError('CDP connection is closed', {
          method,
          sessionId,
          reason: 'closed',
        }),
      )
    }

    if (signal?.aborted) {
      return Promise.reject(createAbortError(`waitForEvent:${method}`, signal.reason))
    }

    const effectiveTimeout =
      typeof timeoutMs === 'number' && timeoutMs >= 0 ? timeoutMs : this.#defaultTimeoutMs

    return new Promise((resolve, reject) => {
      let settled = false
      /** @type {ReturnType<typeof setTimeout> | null} */
      let timer = null
      let offTarget = () => {}
      let offClosed = () => {}
      let abortCleanup = () => {}

      const cleanup = () => {
        if (timer !== null) {
          clearTimeout(timer)
          timer = null
        }
        offTarget()
        offClosed()
        abortCleanup()
      }

      const finishResolve = (value) => {
        if (settled) return
        settled = true
        cleanup()
        resolve(value)
      }

      const finishReject = (err) => {
        if (settled) return
        settled = true
        cleanup()
        reject(err)
      }

      offTarget = this.on(
        method,
        (params, evSessionId, event) => {
          if (typeof predicate === 'function') {
            let matched = false
            try {
              matched = Boolean(predicate(params, evSessionId))
            } catch (err) {
              finishReject(err)
              return
            }
            if (!matched) return
          }
          finishResolve(event)
        },
        { sessionId },
      )

      if (method !== 'cdp:closed') {
        offClosed = this.on('cdp:closed', () => {
          finishReject(
            new CdpDisconnectedError(`CDP connection closed while waiting for ${method}`, {
              method,
              sessionId,
              reason: 'closed',
            }),
          )
        })
      }

      if (effectiveTimeout > 0 && Number.isFinite(effectiveTimeout)) {
        timer = setTimeout(() => {
          finishReject(new CdpTimeoutError(`waitForEvent:${method}`, effectiveTimeout, { sessionId }))
        }, effectiveTimeout)
      }

      if (signal) {
        const onAbort = () => {
          finishReject(createAbortError(`waitForEvent:${method}`, signal.reason))
        }
        signal.addEventListener('abort', onAbort, { once: true })
        abortCleanup = () => {
          signal.removeEventListener('abort', onAbort)
        }
      }
    })
  }

  /**
   * 终态关闭连接：立即取消重连、拒绝全部 pending、清理全部 timer 与 WebSocket。
   * @param {string} [reason]
   */
  close(reason = 'manual_close') {
    if (this.#state === CDP_STATES.CLOSED) return

    this.#state = CDP_STATES.CLOSED
    this.#cancelPendingReconnectSleep()
    if (this.#abortOpen) {
      const abortFn = this.#abortOpen
      this.#abortOpen = null
      abortFn(new CdpDisconnectedError('CDP connection closed', { reason }))
    }

    const ws = this.#ws
    this.#ws = null
    this.#closeSocketSafely(ws)

    this.#rejectAllPending(new CdpDisconnectedError('CDP connection closed', { reason }))
    this.#emit('cdp:closed', { reason }, undefined)
  }

  /**
   * 统一结算 pending 条目：必然执行 clearTimeout 与 AbortSignal 解绑。
   * @param {number} id
   * @param {(entry: { resolve: Function, reject: Function, timer: ReturnType<typeof setTimeout> | null, abortCleanup: (() => void) | null, method: string, sessionId: string | undefined }) => void} fn
   * @returns {boolean}
   */
  #settlePending(id, fn) {
    const entry = this.#pending.get(id)
    if (!entry) return false
    this.#pending.delete(id)

    if (entry.timer !== null && entry.timer !== undefined) {
      clearTimeout(entry.timer)
      entry.timer = null
    }
    if (typeof entry.abortCleanup === 'function') {
      try {
        entry.abortCleanup()
      } catch {
        // ignore abort listener cleanup errors
      }
      entry.abortCleanup = null
    }

    fn(entry)
    return true
  }

  /**
   * 拒绝所有未完成请求（确保逐一经由 #settlePending 释放资源）。
   * @param {Error} error
   */
  #rejectAllPending(error) {
    const ids = [...this.#pending.keys()]
    for (const id of ids) {
      this.#settlePending(id, ({ reject }) => reject(error))
    }
  }

  /**
   * 解析目标 WebSocket 端点。
   * @returns {Promise<string>}
   */
  async #resolveTargetUrl() {
    if (this.#resolveEndpoint) {
      const resolved = await this.#resolveEndpoint()
      if (typeof resolved === 'string' && resolved.length > 0) {
        this.#url = resolved
        return resolved
      }
    }
    if (typeof this.#url === 'string' && this.#url.length > 0) {
      return this.#url
    }
    throw new CdpError('No WebSocket endpoint URL provided or resolved', {
      code: 'CDP_MISSING_ENDPOINT',
    })
  }

  /**
   * 打开底层 WebSocket（不附带任何 Origin 请求头）并绑定生命周期监听。
   * @param {string} url
   * @returns {Promise<void>}
   */
  #openSocket(url) {
    return new Promise((resolve, reject) => {
      const WsImpl = this.#webSocketImpl
      /** @type {WebSocket} */
      let ws
      try {
        ws = new WsImpl(url)
      } catch (err) {
        reject(
          new CdpError(`Failed to construct WebSocket: ${err instanceof Error ? err.message : String(err)}`, {
            code: 'CDP_CONNECT_ERROR',
            cause: err,
          }),
        )
        return
      }

      this.#ws = ws
      let opened = false
      let handshakeSettled = false

      this.#abortOpen = (err) => {
        if (handshakeSettled) return
        handshakeSettled = true
        this.#abortOpen = null
        this.#closeSocketSafely(ws)
        reject(err)
      }

      const onOpen = () => {
        this.#abortOpen = null
        if (this.#ws !== ws) {
          this.#closeSocketSafely(ws)
          return
        }
        opened = true
        if (!handshakeSettled) {
          handshakeSettled = true
          resolve()
        }
      }

      const onError = (event) => {
        if (this.#ws !== ws) return
        const msg = event?.error?.message ?? event?.message ?? 'WebSocket connection error'
        if (!opened && !handshakeSettled) {
          handshakeSettled = true
          this.#ws = null
          reject(new CdpError(`CDP WebSocket error: ${msg}`, { code: 'CDP_WS_ERROR' }))
        }
      }

      const onMessage = (event) => {
        if (this.#ws !== ws) return
        this.#handleRawMessage(event?.data)
      }

      const onClose = (event) => {
        if (this.#ws !== ws) return
        this.#ws = null

        const closeCode = event?.code
        const closeReason = typeof event?.reason === 'string' ? event.reason : ''

        if (!opened && !handshakeSettled) {
          handshakeSettled = true
          reject(
            new CdpDisconnectedError(`CDP WebSocket closed before open (code=${closeCode ?? 'unknown'})`, {
              reason: closeReason || 'closed_before_open',
            }),
          )
          return
        }

        if (this.#state === CDP_STATES.CLOSED) return

        this.#rejectAllPending(
          new CdpDisconnectedError('CDP WebSocket disconnected', {
            reason: closeReason || `ws_close_${closeCode ?? 'unknown'}`,
          }),
        )
        this.#emit('cdp:disconnected', { code: closeCode, reason: closeReason }, undefined)

        if (this.#reconnectConfig.enabled) {
          this.#startReconnectLoop()
        } else {
          this.#state = CDP_STATES.CLOSED
          this.#emit('cdp:closed', { code: closeCode, reason: closeReason || 'ws_closed' }, undefined)
        }
      }

      ws.addEventListener('open', onOpen)
      ws.addEventListener('error', onError)
      ws.addEventListener('message', onMessage)
      ws.addEventListener('close', onClose)
    })
  }

  /**
   * 处理收到的单帧 CDP JSON 消息。
   * @param {unknown} rawData
   */
  #handleRawMessage(rawData) {
    let message
    try {
      message = JSON.parse(decodeWsPayload(rawData))
    } catch {
      return
    }
    if (!message || typeof message !== 'object') return

    if (typeof message.id === 'number' && this.#pending.has(message.id)) {
      this.#settlePending(message.id, ({ resolve, reject, method, sessionId }) => {
        if (message.error) {
          reject(
            new CdpError(message.error.message || 'CDP protocol error', {
              code: message.error.code ?? 'CDP_PROTOCOL_ERROR',
              data: message.error.data,
              method,
              sessionId,
            }),
          )
        } else {
          resolve(message.result)
        }
      })
      return
    }

    if (typeof message.method === 'string' && message.method.length > 0) {
      const sessionId = typeof message.sessionId === 'string' ? message.sessionId : undefined
      this.#emit(message.method, message.params ?? {}, sessionId)
    }
  }

  /**
   * 指数退避自动重连循环。重连成功后发射 'cdp:reconnected' 内部事件。
   */
  #startReconnectLoop() {
    if (this.#reconnecting || this.#state === CDP_STATES.CLOSED) return
    this.#reconnecting = true
    this.#state = CDP_STATES.RECONNECTING

    const { initialDelayMs, maxDelayMs, factor, maxAttempts } = this.#reconnectConfig

    ;(async () => {
      try {
        for (let attempt = 1; attempt <= maxAttempts; attempt++) {
          if (this.isClosed) return

          const delayMs = Math.min(maxDelayMs, Math.round(initialDelayMs * factor ** (attempt - 1)))
          const slept = await this.#sleepReconnect(delayMs)
          if (!slept || this.isClosed) return

          try {
            const endpoint = await this.#resolveTargetUrl()
            if (this.isClosed) return
            await this.#openSocket(endpoint)
            if (this.isClosed) {
              this.#closeSocketSafely(this.#ws)
              this.#ws = null
              return
            }
            this.#state = CDP_STATES.OPEN
            this.#emit('cdp:reconnected', { attempt, url: endpoint }, undefined)
            return
          } catch (err) {
            this.#emit(
              'cdp:reconnect_failed',
              { attempt, error: err instanceof Error ? err.message : String(err) },
              undefined,
            )
          }
        }

        if (this.#state !== CDP_STATES.CLOSED) {
          this.#state = CDP_STATES.CLOSED
          this.#emit('cdp:closed', { reason: 'reconnect_exhausted' }, undefined)
        }
      } finally {
        this.#reconnecting = false
      }
    })()
  }

  /**
   * 可被 close() 立即中断的退避等待。
   * @param {number} ms
   * @returns {Promise<boolean>}
   */
  #sleepReconnect(ms) {
    if (this.#state === CDP_STATES.CLOSED) return Promise.resolve(false)
    return new Promise((resolve) => {
      const finish = (ok) => {
        this.#reconnectTimer = null
        this.#reconnectCancel = null
        resolve(ok)
      }
      this.#reconnectCancel = () => {
        if (this.#reconnectTimer !== null) {
          clearTimeout(this.#reconnectTimer)
        }
        finish(false)
      }
      this.#reconnectTimer = setTimeout(() => finish(true), ms)
    })
  }

  #cancelPendingReconnectSleep() {
    if (typeof this.#reconnectCancel === 'function') {
      this.#reconnectCancel()
    }
  }

  /**
   * 安全关闭底层 WebSocket。
   * @param {WebSocket | null} ws
   */
  #closeSocketSafely(ws) {
    if (!ws) return
    try {
      ws.close()
    } catch {
      // ignore close errors
    }
  }

  /**
   * 两级隔离事件派发：每个 listener 独立 try/catch 绝不互相中断。
   * @param {string} method
   * @param {any} params
   * @param {string | undefined} sessionId
   */
  #emit(method, params, sessionId) {
    const event = { method, params, sessionId }

    const bucket = this.#listeners.get(method)
    if (bucket && bucket.size > 0) {
      for (const entry of [...bucket]) {
        if (entry.sessionId !== undefined && entry.sessionId !== sessionId) continue
        try {
          entry.fn(params, sessionId, event)
        } catch (err) {
          this.#reportListenerError(err, method, sessionId)
        }
      }
    }

    if (this.#wildcardListeners.size > 0) {
      for (const entry of [...this.#wildcardListeners]) {
        if (entry.sessionId !== undefined && entry.sessionId !== sessionId) continue
        try {
          entry.fn(event)
        } catch (err) {
          this.#reportListenerError(err, method, sessionId)
        }
      }
    }
  }

  /**
   * @param {unknown} err
   * @param {string} method
   * @param {string | undefined} sessionId
   */
  #reportListenerError(err, method, sessionId) {
    if (this.#onError) {
      try {
        this.#onError(err, { method, sessionId })
      } catch {
        // never allow error reporter to propagate
      }
    }
  }
}
