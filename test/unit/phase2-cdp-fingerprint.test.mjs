import assert from 'node:assert/strict'
import { createSign, generateKeyPairSync, randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import { createServer as createNetServer, connect as netConnect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import vm from 'node:vm'

import {
  attachStealthCdp,
  CDP_STATES,
  CdpConnection,
  CdpDisconnectedError,
  CdpError,
  CdpTimeoutError,
  DEFAULT_ISOLATED_WORLD_NAME,
  DEFAULT_SYNC_WORLD_NAME,
  evaluateUrlPolicy,
  isUrlAllowedByPolicy,
  matchDomainRule,
  StealthExecutor,
} from '../../packages/core/cdp/index.mjs'
import { ValidationError } from '../../packages/core/errors.mjs'
import {
  acceptLanguagesForLanguage,
  applyHardwareProfile,
  assertFingerprintKernelCompatibility,
  BufferedSocketReader,
  browserLanguageTag,
  buildK1CdpOverrides,
  buildK1StealthScript,
  buildLaunchArgs,
  buildWebRtcPreferencesPatch,
  COUNTRY_LOCALES,
  CURATED_LINUX_GPUS,
  CURATED_MACOS_GPUS,
  CURATED_WINDOWS_DESKTOP_GPUS,
  clearProxyProbeCache,
  createFingerprintProfile,
  createMulberry32,
  DEFAULT_GEOIP_SOURCES,
  DEFAULT_START_URL,
  defaultFingerprint,
  defaultFingerprintLocale,
  defaultHardwareProfileId,
  defaultPlatform,
  defaultProfileDraft,
  defaultProfileWindow,
  effectiveDisabledSpoofing,
  effectiveFingerprintSeed,
  effectiveNetworkIdentity,
  FALLBACK_FINGERPRINT_LOCALE,
  fingerprintLocaleFromSystem,
  GEOIP_CONFLICT_CONFIRMATION_PREFIX,
  geoConflictLaunchQuestion,
  HARDWARE_PROFILES,
  hardwareProfile,
  hardwareProfileOptions,
  hardwareProfileSummary,
  hasCompleteProxyIdentity,
  ipv6ToBytes,
  isDomainAllowed,
  K1_METADATA,
  localeForCountry,
  majorVersion,
  normalizeLocale,
  normalizePlatform,
  openProxyBridge,
  PROFILE_COLORS,
  parseConnectAuthority,
  parseHttpForwardTarget,
  probeProxyIdentity,
  profileWindowName,
  proxyLaunchError,
  randomSeed,
  refreshSeededGpuIdentity,
  resolveFingerprintBrandVersion,
  runtimeSystemLocaleInfo,
  SCREEN_PROFILES,
  seedFromId,
  setSystemFingerprintLocale,
  timezoneOffsetMinutes,
  upstreamProxyUrl,
  VALID_DEVICE_MEMORY_GB,
  validateFingerprintConsistency,
  validTimeZone,
  WIN11_PLATFORM_VERSIONS,
  WINDOWS_GPU_CATALOG,
  withLanguage,
} from '../../packages/fingerprint/index.mjs'
import {
  buildK1InjectionScript,
  buildSpectraLaunchArgs,
  createBrowserPool,
  validateFingerprintConsistency as validatePoolFingerprintConsistency,
} from '../../packages/launcher/browser-pool.mjs'

// ---------------------------------------------------------------------------
// 轻量可控 MockWebSocket 工厂（零外部依赖）
// ---------------------------------------------------------------------------
function createMockWsFactory(behavior = {}) {
  /** @type {MockWebSocket[]} */
  const instances = []
  /** @type {Array<{ id?: number, method: string, params?: any, sessionId?: string }>} */
  const sentMessages = []
  let constructCount = 0

  class MockWebSocket {
    constructor(url) {
      constructCount += 1
      this.index = constructCount
      this.url = url
      this.closed = false
      this.sent = []
      this._listeners = new Map()

      if (typeof behavior.onConstruct === 'function') {
        behavior.onConstruct(this, constructCount)
      }

      instances.push(this)

      const autoOpen =
        typeof behavior.autoOpen === 'function'
          ? behavior.autoOpen(this, constructCount)
          : behavior.autoOpen !== false

      if (autoOpen) {
        queueMicrotask(() => {
          if (!this.closed) this.emit('open', {})
        })
      }
    }

    addEventListener(type, fn) {
      let set = this._listeners.get(type)
      if (!set) {
        set = new Set()
        this._listeners.set(type, set)
      }
      set.add(fn)
    }

    removeEventListener(type, fn) {
      this._listeners.get(type)?.delete(fn)
    }

    emit(type, event = {}) {
      const set = this._listeners.get(type)
      if (!set) return
      for (const fn of [...set]) {
        fn(event)
      }
    }

    emitJson(payload) {
      this.emit('message', { data: JSON.stringify(payload) })
    }

    send(raw) {
      if (typeof behavior.beforeSend === 'function') {
        behavior.beforeSend(raw, this)
      }
      const parsed = JSON.parse(raw)
      this.sent.push(parsed)
      sentMessages.push(parsed)
      if (typeof behavior.onSend === 'function') {
        behavior.onSend(parsed, this)
      }
    }

    close(code = 1000, reason = '') {
      if (this.closed) return
      this.closed = true
      if (behavior.emitCloseOnClose) {
        queueMicrotask(() => this.emit('close', { code, reason }))
      }
    }
  }

  return {
    WebSocket: MockWebSocket,
    instances,
    sentMessages,
    get latest() {
      return instances[instances.length - 1]
    },
  }
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// ---------------------------------------------------------------------------
// 1. packages/core/cdp/connection.mjs
// ---------------------------------------------------------------------------
describe('packages/core/cdp/connection.mjs', () => {
  it('follows explicit state machine IDLE -> CONNECTING -> OPEN -> CLOSED and rejects send on CLOSED', async () => {
    const mock = createMockWsFactory({ autoOpen: false })
    const conn = new CdpConnection('ws://127.0.0.1:9222/devtools/browser/1', {
      webSocketImpl: mock.WebSocket,
      defaultTimeoutMs: 500,
    })

    assert.equal(conn.state, CDP_STATES.IDLE)
    assert.equal(conn.isOpen, false)
    assert.equal(conn.isClosed, false)
    assert.equal(conn.url, 'ws://127.0.0.1:9222/devtools/browser/1')

    await assert.rejects(() => conn.send('Browser.getVersion'), CdpDisconnectedError)

    const p1 = conn.connect()
    const p2 = conn.connect()
    assert.equal(conn.state, CDP_STATES.CONNECTING)
    await Promise.resolve()
    assert.equal(mock.instances.length, 1)

    mock.latest.emit('open', {})
    await Promise.all([p1, p2])
    assert.equal(conn.state, CDP_STATES.OPEN)
    assert.equal(conn.isOpen, true)

    // 重复 connect 幂等
    await conn.connect()
    assert.equal(mock.instances.length, 1)

    // 发送请求并立即返回，验证 pendingCount 归零（timer 零泄漏）
    const sendPromise = conn.send('Browser.getVersion', {}, 'sess-1')
    assert.equal(conn.pendingCount, 1)
    const msg = mock.sentMessages[0]
    assert.equal(msg.method, 'Browser.getVersion')
    assert.equal(msg.sessionId, 'sess-1')
    mock.latest.emitJson({ id: msg.id, result: { product: 'Chrome/144' } })
    const result = await sendPromise
    assert.deepEqual(result, { product: 'Chrome/144' })
    assert.equal(conn.pendingCount, 0)

    // 支持 Buffer / ArrayBuffer / Uint8Array / 非法 JSON 容错
    const pBuf = conn.send('Test.buf')
    mock.latest.emit('message', {
      data: Buffer.from(JSON.stringify({ id: mock.sentMessages.at(-1).id, result: { ok: 1 } })),
    })
    assert.deepEqual(await pBuf, { ok: 1 })

    const pAb = conn.send('Test.ab')
    const abBytes = Buffer.from(JSON.stringify({ id: mock.sentMessages.at(-1).id, result: { ok: 2 } }))
    mock.latest.emit('message', {
      data: abBytes.buffer.slice(abBytes.byteOffset, abBytes.byteOffset + abBytes.byteLength),
    })
    assert.deepEqual(await pAb, { ok: 2 })

    const pView = conn.send('Test.view')
    const viewBytes = new Uint8Array(
      Buffer.from(JSON.stringify({ id: mock.sentMessages.at(-1).id, result: { ok: 3 } })),
    )
    mock.latest.emit('message', { data: viewBytes })
    assert.deepEqual(await pView, { ok: 3 })

    // 非法 JSON 与非对象消息被静默忽略
    mock.latest.emit('message', { data: '{not-valid-json' })
    mock.latest.emit('message', { data: 'null' })

    // 协议错误转为 CdpError
    const pErr = conn.send('Page.navigate', { url: 'bad' })
    mock.latest.emitJson({
      id: mock.sentMessages.at(-1).id,
      error: { code: -32602, message: 'Invalid parameters', data: { field: 'url' } },
    })
    await assert.rejects(
      () => pErr,
      (err) => err instanceof CdpError && err.code === -32602 && err.method === 'Page.navigate',
    )

    // 关闭进入终态 CLOSED，拒绝所有后续 send 与 connect
    let closedEvent
    conn.on('cdp:closed', (params) => {
      closedEvent = params
    })
    const pendingBeforeClose = conn.send('Page.reload')
    conn.close('done_test')
    conn.close('idempotent_close')
    assert.equal(conn.state, CDP_STATES.CLOSED)
    assert.equal(conn.isClosed, true)
    assert.equal(conn.pendingCount, 0)
    assert.deepEqual(closedEvent, { reason: 'done_test' })
    await assert.rejects(() => pendingBeforeClose, CdpDisconnectedError)
    await assert.rejects(() => conn.send('Browser.getVersion'), CdpDisconnectedError)
    await assert.rejects(() => conn.connect(), CdpDisconnectedError)
  })

  it('handles per-request timeoutMs (CdpTimeoutError), AbortSignal cancellation, and send failures', async () => {
    let shouldThrowSend = false
    const mock = createMockWsFactory({
      beforeSend: () => {
        if (shouldThrowSend) throw new Error('socket write EPIPE')
      },
    })
    const conn = await CdpConnection.attach({
      url: 'ws://127.0.0.1:9222/devtools/browser/2',
      webSocketImpl: mock.WebSocket,
      timeoutMs: 500,
    })

    // per-request timeoutMs 触发 CdpTimeoutError
    await assert.rejects(
      () => conn.send('Page.captureScreenshot', {}, { timeoutMs: 25, sessionId: 's1' }),
      (err) => err instanceof CdpTimeoutError && err.timeoutMs === 25 && err.sessionId === 's1',
    )
    assert.equal(conn.pendingCount, 0)

    // 预取消 AbortSignal
    const preAborted = new AbortController()
    preAborted.abort('already_cancelled')
    await assert.rejects(
      () => conn.send('Page.reload', {}, { signal: preAborted.signal }),
      (err) => err.name === 'AbortError' && err.message.includes('already_cancelled'),
    )

    // 请求中 AbortSignal 取消（Error reason）
    const midAbort = new AbortController()
    const customAbortErr = new Error('custom abort')
    const pAbort = conn.send(
      'Runtime.evaluate',
      { expression: '1' },
      { timeoutMs: 0, signal: midAbort.signal },
    )
    assert.equal(conn.pendingCount, 1)
    midAbort.abort(customAbortErr)
    await assert.rejects(
      () => pAbort,
      (err) => err === customAbortErr,
    )
    assert.equal(conn.pendingCount, 0)

    // ws.send 抛异常时转换为 CdpDisconnectedError 并清理 pending
    shouldThrowSend = true
    await assert.rejects(
      () => conn.send('Page.enable'),
      (err) => err instanceof CdpDisconnectedError && err.reason === 'send_failed',
    )
    assert.equal(conn.pendingCount, 0)

    conn.close()
  })

  it('supports exponential backoff reconnect emitting cdp:reconnected, exhaustion, and close during backoff', async () => {
    let attempt = 0
    const mock = createMockWsFactory({
      autoOpen: false,
      onConstruct: (ws, count) => {
        attempt = count
        if (count === 1) {
          queueMicrotask(() => ws.emit('open', {}))
        } else if (count === 2) {
          // 第一次重连失败（error before open）
          queueMicrotask(() => ws.emit('error', { message: 'ECONNREFUSED' }))
        } else {
          // 第二次重连成功
          queueMicrotask(() => ws.emit('open', {}))
        }
      },
    })

    let endpointVersion = 1
    const conn = await CdpConnection.attach({
      resolveEndpoint: async () => `ws://127.0.0.1:9222/v${endpointVersion++}`,
      webSocketImpl: mock.WebSocket,
      reconnect: { baseDelayMs: 15, maxDelayMs: 60, factor: 2, maxAttempts: 4 },
    })

    const reconnectedP = conn.waitForEvent('cdp:reconnected', { timeoutMs: 1000 })
    const failedEvents = []
    conn.on('cdp:reconnect_failed', (p) => failedEvents.push(p))

    // 模拟底层断开
    mock.instances[0].emit('close', { code: 1006, reason: 'network drop' })
    assert.equal(conn.state, CDP_STATES.RECONNECTING)
    await assert.rejects(() => conn.send('Browser.getVersion'), CdpDisconnectedError)

    const ev = await reconnectedP
    assert.equal(conn.state, CDP_STATES.OPEN)
    assert.equal(ev.params.attempt, 2)
    assert.equal(failedEvents.length, 1)
    assert.equal(attempt, 3)
    assert.match(conn.url, /\/v3$/)
    conn.close()

    // 测试重连耗尽后转入 CLOSED
    const failMock = createMockWsFactory({
      autoOpen: false,
      onConstruct: (ws, count) => {
        if (count === 1) {
          queueMicrotask(() => ws.emit('open', {}))
        } else {
          queueMicrotask(() => ws.emit('close', { code: 1006, reason: 'down' }))
        }
      },
    })
    const conn2 = await CdpConnection.attach('ws://127.0.0.1:9222/exhaust', {
      webSocketImpl: failMock.WebSocket,
      reconnect: { initialDelayMs: 10, maxDelayMs: 20, factor: 2, maxAttempts: 2 },
    })
    const closedP = conn2.waitForEvent('cdp:closed', { timeoutMs: 1000 })
    failMock.instances[0].emit('close', { code: 1006, reason: 'boom' })
    const closedEv = await closedP
    assert.equal(conn2.state, CDP_STATES.CLOSED)
    assert.equal(closedEv.params.reason, 'reconnect_exhausted')

    // 测试重连等待期间调用 close() 立即中断
    const cancelMock = createMockWsFactory({
      autoOpen: (_ws, count) => count === 1,
    })
    const conn3 = await CdpConnection.attach('ws://127.0.0.1:9222/cancel', {
      webSocketImpl: cancelMock.WebSocket,
      reconnect: { initialDelayMs: 5000, maxAttempts: 3 },
    })
    cancelMock.instances[0].emit('close', { code: 1006, reason: 'drop' })
    assert.equal(conn3.state, CDP_STATES.RECONNECTING)
    conn3.close('user_cancel')
    assert.equal(conn3.state, CDP_STATES.CLOSED)
  })

  it('isolates listener exceptions, supports sessionId filtering and waitForEvent cleanup', async () => {
    const reported = []
    const mock = createMockWsFactory()
    const conn = await CdpConnection.attach('ws://127.0.0.1:9222/events', {
      webSocketImpl: mock.WebSocket,
      onError: (err, ctx) => reported.push({ err, ctx }),
    })

    assert.throws(() => conn.on('', () => {}), TypeError)
    assert.throws(() => conn.on('Page.load', 'not-fn'), TypeError)
    assert.throws(() => conn.onEvent('not-fn'), TypeError)

    const hits = []
    const off1 = conn.on('Page.load', () => {
      throw new Error('listener boom')
    })
    const off2 = conn.on(
      'Page.load',
      (params, sid) => {
        hits.push({ from: 'specific', params, sid })
      },
      { sessionId: 's-a' },
    )
    const offWild = conn.onEvent(
      (ev) => {
        hits.push({ from: 'wildcard', method: ev.method, sid: ev.sessionId })
        throw new Error('wildcard boom')
      },
      { sessionId: 's-a' },
    )

    // 发送到 s-b 时仅无 session 过滤的 listener 收到
    mock.latest.emitJson({ method: 'Page.load', params: { t: 1 }, sessionId: 's-b' })
    assert.equal(hits.length, 0)
    assert.equal(reported.length, 1)

    // 发送到 s-a 时异常被隔离，后续 listener 与 wildcard 照常触发
    mock.latest.emitJson({ method: 'Page.load', params: { t: 2 }, sessionId: 's-a' })
    assert.equal(hits.length, 2)
    assert.equal(reported.length, 3)

    off1()
    off2()
    offWild()

    // waitForEvent 正常命中（含 predicate 过滤）
    const waitP = conn.waitForEvent('Custom.ev', {
      sessionId: 's-1',
      predicate: (p) => p.n === 2,
      timeoutMs: 500,
    })
    mock.latest.emitJson({ method: 'Custom.ev', params: { n: 1 }, sessionId: 's-1' })
    mock.latest.emitJson({ method: 'Custom.ev', params: { n: 2 }, sessionId: 's-2' })
    mock.latest.emitJson({ method: 'Custom.ev', params: { n: 2 }, sessionId: 's-1' })
    const matched = await waitP
    assert.deepEqual(matched.params, { n: 2 })

    // waitForEvent 超时清理
    await assert.rejects(() => conn.waitForEvent('Never.fires', { timeoutMs: 20 }), CdpTimeoutError)

    // waitForEvent predicate 抛错
    const predErrP = conn.waitForEvent('Bad.pred', {
      predicate: () => {
        throw new Error('predicate exploded')
      },
      timeoutMs: 500,
    })
    mock.latest.emitJson({ method: 'Bad.pred', params: {} })
    await assert.rejects(() => predErrP, /predicate exploded/)

    // waitForEvent AbortSignal 取消
    const ac = new AbortController()
    const abortWaitP = conn.waitForEvent('Wait.abort', { signal: ac.signal, timeoutMs: 500 })
    ac.abort('stop_wait')
    await assert.rejects(
      () => abortWaitP,
      (err) => err.name === 'AbortError',
    )

    // 连接关闭时未决 waitForEvent 立即拒绝
    const pendingWait = conn.waitForEvent('Wait.close', { timeoutMs: 5000 })
    conn.close('bye')
    await assert.rejects(() => pendingWait, CdpDisconnectedError)
    await assert.rejects(() => conn.waitForEvent('Any.ev'), CdpDisconnectedError)
  })

  it('handles connection error paths (missing endpoint, constructor throw, no WebSocket)', async () => {
    const connNoEndpoint = new CdpConnection({ webSocketImpl: createMockWsFactory().WebSocket })
    await assert.rejects(
      () => connNoEndpoint.connect(),
      (err) => err instanceof CdpError && err.code === 'CDP_MISSING_ENDPOINT',
    )

    const throwMock = createMockWsFactory({
      onConstruct: () => {
        throw new Error('ctor boom')
      },
    })
    const connThrow = new CdpConnection('ws://127.0.0.1:1/x', { webSocketImpl: throwMock.WebSocket })
    await assert.rejects(
      () => connThrow.connect(),
      (err) => err instanceof CdpError && err.code === 'CDP_CONNECT_ERROR',
    )

    // close during connect
    const slowMock = createMockWsFactory({ autoOpen: false })
    const connSlow = new CdpConnection('ws://127.0.0.1:1/slow', { webSocketImpl: slowMock.WebSocket })
    const cp = connSlow.connect()
    await Promise.resolve()
    connSlow.close('abort_connect')
    slowMock.latest?.emit('open', {})
    await assert.rejects(() => cp, CdpDisconnectedError)

    // ws closes without reconnect enabled -> transitions to CLOSED
    const noReconMock = createMockWsFactory()
    const connNoRecon = await CdpConnection.attach('ws://127.0.0.1:1/nr', {
      webSocketImpl: noReconMock.WebSocket,
      reconnect: false,
    })
    noReconMock.latest.emit('close', { code: 1001, reason: 'going away' })
    assert.equal(connNoRecon.state, CDP_STATES.CLOSED)
  })
})

// ---------------------------------------------------------------------------
// 2. packages/core/cdp/stealth-exec.mjs
// ---------------------------------------------------------------------------
describe('packages/core/cdp/stealth-exec.mjs', () => {
  it('NEVER calls Runtime.enable; supports single-flight cache, frameNavigated invalidation, -32000 retry and addNewDocumentScript', async () => {
    let nextCtxId = 100
    let failEvalWithDestroyedOnce = false

    const mock = createMockWsFactory({
      onSend: (msg, ws) => {
        if (msg.method === 'Page.createIsolatedWorld') {
          const ctxId = nextCtxId++
          queueMicrotask(() => ws.emitJson({ id: msg.id, result: { executionContextId: ctxId } }))
          return
        }
        if (msg.method === 'Runtime.evaluate') {
          if (failEvalWithDestroyedOnce) {
            failEvalWithDestroyedOnce = false
            queueMicrotask(() =>
              ws.emitJson({
                id: msg.id,
                error: { code: -32000, message: 'Execution context was destroyed.' },
              }),
            )
            return
          }
          if (msg.params.expression.includes('__THROW__')) {
            queueMicrotask(() =>
              ws.emitJson({
                id: msg.id,
                result: {
                  exceptionDetails: {
                    text: 'Uncaught',
                    exception: { description: 'ReferenceError: boom' },
                  },
                },
              }),
            )
            return
          }
          queueMicrotask(() =>
            ws.emitJson({
              id: msg.id,
              result: {
                result: {
                  type: 'object',
                  value: { contextId: msg.params.contextId, expr: msg.params.expression },
                },
              },
            }),
          )
          return
        }
        if (msg.method === 'Page.addScriptToEvaluateOnNewDocument') {
          queueMicrotask(() => ws.emitJson({ id: msg.id, result: { identifier: 'script-1' } }))
        }
      },
    })

    const conn = await CdpConnection.attach('ws://127.0.0.1:9222/stealth', {
      webSocketImpl: mock.WebSocket,
    })

    assert.throws(() => new StealthExecutor(null), TypeError)
    const exec = new StealthExecutor(conn)

    await assert.rejects(() => exec.evaluateInIsolatedWorld('', 'f1', '1+1'), TypeError)
    await assert.rejects(() => exec.evaluateInIsolatedWorld('s1', '', '1+1'), TypeError)
    await assert.rejects(() => exec.evaluateInIsolatedWorld('s1', 'f1', 123), TypeError)

    // Single-flight 并发 3 次求值只触发 1 次 Page.createIsolatedWorld
    const [r1, r2, r3] = await Promise.all([
      exec.evaluateInIsolatedWorld('s1', 'f1', (a, b) => a + b, { args: [1, undefined] }),
      exec.evaluateInIsolatedWorld('s1', 'f1', 'x => x * 2', { args: [5] }),
      exec.evaluateInIsolatedWorld('s1', 'f1', 'document.title'),
    ])
    assert.equal(r1.contextId, 100)
    assert.equal(r2.contextId, 100)
    assert.equal(r3.contextId, 100)
    assert.equal(exec.getCachedContextId('s1', 'f1'), 100)
    assert.equal(mock.sentMessages.filter((m) => m.method === 'Page.createIsolatedWorld').length, 1)

    // 异常结果转为 CdpError(CDP_EVAL_EXCEPTION)
    await assert.rejects(
      () => exec.evaluateInIsolatedWorld('s1', 'f1', '__THROW__'),
      (err) => err instanceof CdpError && err.code === 'CDP_EVAL_EXCEPTION' && /boom/.test(err.message),
    )

    // Page.frameNavigated（子帧仅失效子帧，主帧失效整个 session）
    await exec.evaluateInIsolatedWorld('s1', 'f2', '1')
    assert.equal(exec.getCachedContextId('s1', 'f2'), 101)
    mock.latest.emitJson({
      method: 'Page.frameNavigated',
      sessionId: 's1',
      params: { frame: { id: 'f2', parentId: 'f1' } },
    })
    assert.equal(exec.getCachedContextId('s1', 'f2'), undefined)
    assert.equal(exec.getCachedContextId('s1', 'f1'), 100)

    mock.latest.emitJson({
      method: 'Page.frameNavigated',
      sessionId: 's1',
      params: { frame: { id: 'f1' } },
    })
    assert.equal(exec.getCachedContextId('s1', 'f1'), undefined)

    // 重新建立缓存，然后模拟 -32000 上下文销毁 -> 自动清缓存重建并重试一次成功
    const rBefore = await exec.evaluateInIsolatedWorld('s1', 'f1', 'ok1')
    assert.equal(rBefore.contextId, 102)
    failEvalWithDestroyedOnce = true
    const rRetry = await exec.evaluateInIsolatedWorld('s1', 'f1', 'ok2')
    assert.equal(rRetry.contextId, 103)
    assert.equal(exec.getCachedContextId('s1', 'f1'), 103)

    // frameDetached / Target.detachedFromTarget / invalidateContext 各类重载
    mock.latest.emitJson({ method: 'Page.frameDetached', sessionId: 's1', params: { frameId: 'f1' } })
    assert.equal(exec.getCachedContextId('s1', 'f1'), undefined)

    await exec.evaluateInIsolatedWorld('s2', 'f1', 'a', { worldName: 'w1' })
    exec.invalidateContext('s2', 'f1', 'w1')
    assert.equal(exec.getCachedContextId('s2', 'f1', 'w1'), undefined)

    await exec.evaluateInIsolatedWorld('s2', 'f1', 'a')
    mock.latest.emitJson({ method: 'Target.detachedFromTarget', params: { sessionId: 's2' } })
    assert.equal(exec.getCachedContextId('s2', 'f1'), undefined)

    // addNewDocumentScript
    const docScript = await exec.addNewDocumentScript('s1', 'window.__x = 1;', {
      worldName: DEFAULT_ISOLATED_WORLD_NAME,
    })
    assert.deepEqual(docScript, { identifier: 'script-1' })
    await assert.rejects(() => exec.addNewDocumentScript('', '1'), TypeError)
    await assert.rejects(() => exec.addNewDocumentScript('s1', 42), TypeError)

    // 全程断言：0 次调用 Runtime.enable！
    const runtimeEnables = mock.sentMessages.filter((m) => m.method === 'Runtime.enable')
    assert.equal(runtimeEnables.length, 0, 'StealthExecutor must NEVER call Runtime.enable')

    exec.dispose()
    exec.dispose()
    conn.close()
  })

  it('runs zero-polling startLongPollPump with batches, heartbeat empty packs, navigation recovery and stop()', async () => {
    let nextCtxId = 200
    let injectCount = 0
    let pullStep = 0
    const receivedBatches = []
    const pumpErrors = []

    const mock = createMockWsFactory({
      onSend: (msg, ws) => {
        if (msg.method === 'Page.createIsolatedWorld') {
          const ctxId = nextCtxId++
          queueMicrotask(() => ws.emitJson({ id: msg.id, result: { executionContextId: ctxId } }))
          return
        }
        if (msg.method === 'Runtime.evaluate') {
          if (msg.params.expression.includes('INSTALL_COLLECTOR')) {
            injectCount += 1
            queueMicrotask(() => ws.emitJson({ id: msg.id, result: { result: { value: true } } }))
            return
          }
          // pull 请求
          pullStep += 1
          const step = pullStep
          if (step === 1) {
            // 第一批正常事件
            queueMicrotask(() =>
              ws.emitJson({ id: msg.id, result: { result: { value: [{ type: 'click', x: 10 }] } } }),
            )
          } else if (step === 2) {
            // 心跳空包 [] 不应触发 onEvents
            queueMicrotask(() => ws.emitJson({ id: msg.id, result: { result: { value: [] } } }))
          } else if (step === 3) {
            // 模拟页面导航导致上下文销毁 -32000，随后发射 Page.frameNavigated
            queueMicrotask(() => {
              ws.emitJson({
                id: msg.id,
                error: { code: -32000, message: 'Cannot find context with specified id' },
              })
              setTimeout(() => {
                ws.emitJson({
                  method: 'Page.frameNavigated',
                  sessionId: 'sess-pump',
                  params: { frame: { id: 'frame-main' } },
                })
              }, 10)
            })
          } else if (step === 4) {
            // 导航重建重注后收到第二批事件
            queueMicrotask(() =>
              ws.emitJson({ id: msg.id, result: { result: { value: [{ type: 'nav_recovered' }] } } }),
            )
          }
          // step >= 5 挂起等待 stop() 取消
        }
      },
    })

    const conn = await CdpConnection.attach('ws://127.0.0.1:9222/pump', {
      webSocketImpl: mock.WebSocket,
    })
    const exec = new StealthExecutor(conn)

    assert.throws(() => exec.startLongPollPump({ sessionId: '', frameId: 'f1' }), TypeError)
    assert.throws(() => exec.startLongPollPump({ sessionId: 's1', frameId: '' }), TypeError)

    const pump = exec.startLongPollPump({
      sessionId: 'sess-pump',
      frameId: 'frame-main',
      worldName: DEFAULT_SYNC_WORLD_NAME,
      collectorScript: '/* INSTALL_COLLECTOR */',
      heartbeatMs: 200,
      onEvents: (events) => {
        receivedBatches.push(events)
        if (receivedBatches.length === 2) {
          // 收到导航恢复后的第二批事件后立即停止
          queueMicrotask(() => pump.stop())
        }
      },
      onError: (err) => pumpErrors.push(err),
    })

    assert.equal(pump.isRunning, true)
    await pump.done
    assert.equal(pump.isRunning, false)

    assert.deepEqual(receivedBatches, [[{ type: 'click', x: 10 }], [{ type: 'nav_recovered' }]])
    assert.equal(injectCount, 2, 'Collector should be injected initially and re-injected after navigation')
    assert.equal(pumpErrors.length, 0)
    assert.equal(
      mock.sentMessages.filter((m) => m.method === 'Runtime.enable').length,
      0,
      'Long-poll pump must NEVER call Runtime.enable',
    )

    // 测试预取消 signal 的 pump 立即退出
    const preAc = new AbortController()
    preAc.abort('pre')
    const pAborted = exec.startLongPollPump({
      sessionId: 'sess-pump',
      frameId: 'frame-main',
      signal: preAc.signal,
    })
    await pAborted.done
    assert.equal(pAborted.isRunning, false)

    exec.dispose()
    conn.close()
  })
})

// ---------------------------------------------------------------------------
// 3. packages/core/cdp/session-router.mjs & index.mjs
// ---------------------------------------------------------------------------
describe('packages/core/cdp/session-router.mjs & index.mjs', () => {
  it('evaluates matchDomainRule, evaluateUrlPolicy and isUrlAllowedByPolicy accurately', () => {
    assert.equal(matchDomainRule('example.com', 'example.com'), true)
    assert.equal(matchDomainRule('EXAMPLE.COM.', 'example.com'), true)
    // 统一口径：普通规则 example.com 同时匹配裸域与所有子域，不匹配后缀伪装域 notexample.com
    assert.equal(matchDomainRule('sub.example.com', 'example.com'), true)
    assert.equal(matchDomainRule('a.b.example.com', 'example.com'), true)
    assert.equal(matchDomainRule('notexample.com', 'example.com'), false)
    // 通配子域 *.example.com / .example.com 仅匹配严格子域，不匹配裸域
    assert.equal(matchDomainRule('sub.example.com', '*.example.com'), true)
    assert.equal(matchDomainRule('a.b.example.com', '*.example.com'), true)
    assert.equal(matchDomainRule('example.com', '*.example.com'), false)
    assert.equal(matchDomainRule('notexample.com', '*.example.com'), false)
    assert.equal(matchDomainRule('sub.example.com', '.example.com'), true)
    assert.equal(matchDomainRule('example.com', '.example.com'), false)
    assert.equal(matchDomainRule('anything.org', '*'), true)
    assert.equal(matchDomainRule('[::1]', '::1'), true)
    assert.equal(matchDomainRule('127.0.0.1', '127.0.0.1'), true)
    assert.equal(matchDomainRule('evil.127.0.0.1', '127.0.0.1'), false)
    assert.equal(matchDomainRule('', 'example.com'), false)

    // 硬拒协议
    for (const badUrl of [
      'file:///etc/passwd',
      'javascript:alert(1)',
      'chrome://settings',
      'chrome-untrusted://print',
      'devtools://devtools/bundled/inspector.html',
      'view-source:https://example.com',
      'vbscript:msgbox(1)',
    ]) {
      const v = evaluateUrlPolicy(badUrl, { allowDomains: ['*'] })
      assert.equal(v.allowed, false, `Expected hard block for ${badUrl}`)
      assert.equal(v.reason, 'blocked_protocol')
    }

    // 非法 URL / 非网络协议 / about / data / blob
    assert.equal(evaluateUrlPolicy('').reason, 'invalid_url')
    assert.equal(evaluateUrlPolicy('not a url').reason, 'invalid_url')
    assert.equal(evaluateUrlPolicy('ftp://files.example.com/a').reason, 'unsupported_protocol')
    assert.equal(evaluateUrlPolicy('about:blank').allowed, true)
    assert.equal(evaluateUrlPolicy('about:srcdoc').allowed, false)
    assert.equal(evaluateUrlPolicy('data:text/plain,hello').allowed, true)
    assert.equal(evaluateUrlPolicy('data:text/plain,hello', { allowDomains: ['a.com'] }).allowed, false)
    assert.equal(
      evaluateUrlPolicy('data:text/plain,hello', { allowDomains: ['a.com'], allowDataUrls: true }).allowed,
      true,
    )
    assert.equal(
      evaluateUrlPolicy('blob:https://api.example.com/123', { allowDomains: ['*.example.com'] }).allowed,
      true,
    )
    assert.equal(evaluateUrlPolicy('blob:blob:https://example.com/1').reason, 'invalid_blob_url')

    // blockDomains 优先于 allowDomains
    const policy = {
      allowDomains: ['example.com', '*.example.com'],
      blockDomains: ['evil.example.com'],
    }
    assert.equal(isUrlAllowedByPolicy('https://example.com/home', policy), true)
    assert.equal(isUrlAllowedByPolicy('https://app.example.com/v1', policy), true)
    assert.equal(isUrlAllowedByPolicy('https://evil.example.com/x', policy), false)
    assert.equal(isUrlAllowedByPolicy('https://other.org/', policy), false)
    assert.equal(evaluateUrlPolicy('https://evil.example.com/x', policy).reason, 'blocked_domain')
    assert.equal(evaluateUrlPolicy('https://other.org/', policy).reason, 'not_in_allowlist')
    assert.equal(evaluateUrlPolicy('https://free.org/', {}).reason, 'default_allow')
  })

  it('auto-attaches page + OOPIF iframe using strict targetId, routes frames, and enforces Fetch domain policy', async () => {
    const mock = createMockWsFactory({
      onSend: (msg, ws) => {
        if (msg.method === 'Target.attachToTarget') {
          queueMicrotask(() =>
            ws.emitJson({ id: msg.id, result: { sessionId: `sess-for-${msg.params.targetId}` } }),
          )
          return
        }
        queueMicrotask(() => ws.emitJson({ id: msg.id, result: {} }))
      },
    })

    const blockedLog = []
    const routerErrors = []
    const { connection, router, executor, close } = await attachStealthCdp('ws://127.0.0.1:9222/router', {
      webSocketImpl: mock.WebSocket,
      onBlocked: (detail) => blockedLog.push(detail),
      onError: (err, ctx) => routerErrors.push({ err, ctx }),
    })

    // start() 下发了 Target.setDiscoverTargets 和 Target.setAutoAttach
    assert.ok(mock.sentMessages.some((m) => m.method === 'Target.setDiscoverTargets'))
    assert.ok(mock.sentMessages.some((m) => m.method === 'Target.setAutoAttach'))

    // targetCreated 严格使用 targetId，忽略只有 .id 的旧格式
    mock.latest.emitJson({
      method: 'Target.targetCreated',
      params: { targetInfo: { id: 'legacy-only-id', type: 'page', title: 'Bad' } },
    })
    assert.equal(router.listPages().length, 0)

    mock.latest.emitJson({
      method: 'Target.targetCreated',
      params: {
        targetInfo: {
          targetId: 'page-1',
          type: 'page',
          title: 'Home',
          url: 'https://app.example.com/',
        },
      },
    })
    assert.equal(router.listPages().length, 1)
    assert.equal(router.listPages()[0].targetId, 'page-1')

    // 自动附着 page-1 -> 触发 Page.enable + 递归 Target.setAutoAttach
    mock.latest.emitJson({
      method: 'Target.attachedToTarget',
      params: {
        sessionId: 'sess-page-1',
        targetInfo: {
          targetId: 'page-1',
          type: 'page',
          title: 'Home',
          url: 'https://app.example.com/',
        },
      },
    })
    await delay(10)

    assert.equal(router.getSessionForTarget('page-1'), 'sess-page-1')
    assert.ok(mock.sentMessages.some((m) => m.method === 'Page.enable' && m.sessionId === 'sess-page-1'))
    assert.ok(
      mock.sentMessages.some((m) => m.method === 'Target.setAutoAttach' && m.sessionId === 'sess-page-1'),
    )

    // 主 frame 导航 + 同源子 frame 附着
    mock.latest.emitJson({
      method: 'Page.frameNavigated',
      sessionId: 'sess-page-1',
      params: { frame: { id: 'frame-root-1', url: 'https://app.example.com/dash', name: 'main' } },
    })
    mock.latest.emitJson({
      method: 'Page.frameAttached',
      sessionId: 'sess-page-1',
      params: { frameId: 'frame-child-1', parentFrameId: 'frame-root-1' },
    })

    // 附着跨域 OOPIF iframe（parentSessionId = sess-page-1）
    mock.latest.emitJson({
      method: 'Target.attachedToTarget',
      sessionId: 'sess-page-1',
      params: {
        sessionId: 'sess-oopif-1',
        targetInfo: {
          targetId: 'oopif-frame-1',
          type: 'iframe',
          title: 'Payment',
          url: 'https://pay.example.com/embed',
        },
      },
    })
    await delay(10)

    assert.equal(router.listOopifSessions().length, 1)
    assert.equal(router.listOopifSessions()[0].rootTargetId, 'page-1')
    assert.equal(router.listFrames('page-1').length, 3)

    // getFrameHandle 正确区分主 frame、同源子 frame 与 OOPIF session 路由
    const rootHandle = router.getFrameHandle('page-1')
    assert.equal(rootHandle?.frameId, 'frame-root-1')
    assert.equal(rootHandle?.sessionId, 'sess-page-1')
    assert.equal(rootHandle?.isOopif, false)

    const oopifHandle = router.getFrameHandle('page-1', 'oopif-frame-1')
    assert.equal(oopifHandle?.sessionId, 'sess-oopif-1')
    assert.equal(oopifHandle?.isOopif, true)
    assert.equal(router.getFrameHandle('unknown-target'), null)

    // frameDetached reason='swap' 不误删已被 OOPIF 接管的 frame
    mock.latest.emitJson({
      method: 'Page.frameDetached',
      sessionId: 'sess-page-1',
      params: { frameId: 'oopif-frame-1', reason: 'swap' },
    })
    assert.equal(router.getFrameHandle('page-1', 'oopif-frame-1')?.sessionId, 'sess-oopif-1')

    // targetInfoChanged 更新 page 与 oopif 信息
    mock.latest.emitJson({
      method: 'Target.targetInfoChanged',
      params: {
        targetInfo: {
          targetId: 'oopif-frame-1',
          type: 'iframe',
          title: 'Updated',
          url: 'https://pay.example.com/v2',
        },
      },
    })
    assert.equal(router.listOopifSessions()[0].title, 'Updated')

    // ensureAttached 对未附着 target 的 single-flight 附着
    mock.latest.emitJson({
      method: 'Target.targetCreated',
      params: { targetInfo: { targetId: 'page-2', type: 'page', title: 'Tab 2', url: 'about:blank' } },
    })
    const [att1, att2] = await Promise.all([router.ensureAttached('page-2'), router.ensureAttached('page-2')])
    assert.equal(att1, 'sess-for-page-2')
    assert.equal(att2, 'sess-for-page-2')
    assert.equal(
      mock.sentMessages.filter((m) => m.method === 'Target.attachToTarget' && m.params.targetId === 'page-2')
        .length,
      1,
    )

    // Fetch 网络层域名白名单拦截（含 OOPIF 自动继承策略）
    const policyBlocked = []
    await router.setDomainPolicy('sess-page-1', {
      allowDomains: ['*.example.com', 'example.com'],
      blockDomains: ['blocked.example.com'],
      onBlocked: (d) => policyBlocked.push(d),
    })
    await delay(10)

    assert.deepEqual(router.getDomainPolicy('sess-page-1')?.blockDomains, ['blocked.example.com'])
    // OOPIF 自动继承父 session 的域名策略
    assert.deepEqual(router.getDomainPolicy('sess-oopif-1')?.allowDomains, ['*.example.com', 'example.com'])

    // 合法请求 -> Fetch.continueRequest
    mock.latest.emitJson({
      method: 'Fetch.requestPaused',
      sessionId: 'sess-page-1',
      params: { requestId: 'req-ok', request: { url: 'https://api.example.com/data' } },
    })
    // 黑名单优先于白名单 -> Fetch.failRequest(BlockedByClient)
    mock.latest.emitJson({
      method: 'Fetch.requestPaused',
      sessionId: 'sess-page-1',
      params: { requestId: 'req-blk', request: { url: 'https://blocked.example.com/steal' } },
    })
    // 硬拒 file: 与 javascript:
    mock.latest.emitJson({
      method: 'Fetch.requestPaused',
      sessionId: 'sess-page-1',
      params: { requestId: 'req-file', request: { url: 'file:///C:/Windows/win.ini' } },
    })
    mock.latest.emitJson({
      method: 'Fetch.requestPaused',
      sessionId: 'sess-oopif-1',
      params: { requestId: 'req-js', request: { url: 'javascript:alert(1)' } },
    })
    await delay(15)

    assert.ok(
      mock.sentMessages.some((m) => m.method === 'Fetch.continueRequest' && m.params.requestId === 'req-ok'),
    )
    for (const rid of ['req-blk', 'req-file', 'req-js']) {
      assert.ok(
        mock.sentMessages.some(
          (m) =>
            m.method === 'Fetch.failRequest' &&
            m.params.requestId === rid &&
            m.params.errorReason === 'BlockedByClient',
        ),
        `Expected Fetch.failRequest(BlockedByClient) for ${rid}`,
      )
    }
    assert.equal(policyBlocked.length, 3)
    assert.equal(blockedLog.length, 3)

    // clearDomainPolicy 发送 Fetch.disable
    await router.clearDomainPolicy('sess-page-1')
    assert.equal(router.getDomainPolicy('sess-page-1'), undefined)
    assert.ok(mock.sentMessages.some((m) => m.method === 'Fetch.disable' && m.sessionId === 'sess-page-1'))

    // Target.detachedFromTarget 与 Target.targetDestroyed 清理状态
    mock.latest.emitJson({
      method: 'Target.detachedFromTarget',
      params: { sessionId: 'sess-oopif-1', targetId: 'oopif-frame-1' },
    })
    assert.equal(router.listOopifSessions().length, 0)

    mock.latest.emitJson({
      method: 'Target.targetDestroyed',
      params: { targetId: 'page-2' },
    })
    assert.equal(router.listPages().length, 1)

    // 全程零 Runtime.enable 断言
    assert.equal(
      mock.sentMessages.filter((m) => m.method === 'Runtime.enable').length,
      0,
      'SessionRouter must NEVER call Runtime.enable',
    )
    assert.equal(routerErrors.length, 0)
    assert.ok(executor instanceof StealthExecutor)

    // close 幂等关闭全部资源
    close('finished')
    close('finished-again')
    assert.equal(connection.isClosed, true)
  })

  it('handles attachStealthCdp autoStart:false and start failure cleanup', async () => {
    const mock = createMockWsFactory({
      onSend: (msg, ws) => {
        if (msg.method === 'Target.setDiscoverTargets') {
          queueMicrotask(() =>
            ws.emitJson({ id: msg.id, error: { code: -32000, message: 'discover denied' } }),
          )
        }
      },
    })

    const handle = await attachStealthCdp('ws://127.0.0.1:9222/no-auto', {
      webSocketImpl: mock.WebSocket,
      autoStart: false,
    })
    assert.equal(mock.sentMessages.length, 0)
    handle.close()

    await assert.rejects(
      () =>
        attachStealthCdp('ws://127.0.0.1:9222/fail-start', {
          webSocketImpl: mock.WebSocket,
          autoStart: true,
        }),
      /discover denied/,
    )
  })
})

// ---------------------------------------------------------------------------
// 4. packages/fingerprint/buffered-reader.mjs
// ---------------------------------------------------------------------------
describe('packages/fingerprint/buffered-reader.mjs', () => {
  it('preserves bytes on sticky packets, fragmented packets, cross-chunk readUntil, maxBytes and detach residue', async () => {
    assert.throws(() => new BufferedSocketReader(null), TypeError)

    // 1) 单包粘包：一次塞 10B，分 readExact(4) + readExact(6) 不丢字节
    const sock1 = new EventEmitter()
    const reader1 = new BufferedSocketReader(sock1)
    sock1.emit('data', Buffer.from('0123456789'))
    assert.equal(reader1.bufferedLength, 10)
    assert.equal((await reader1.readExact(0)).length, 0)
    assert.equal((await reader1.readExact(4)).toString(), '0123')
    assert.equal(reader1.bufferedLength, 6)
    assert.equal((await reader1.readExact(6)).toString(), '456789')
    assert.equal(reader1.bufferedLength, 0)
    assert.equal(reader1.detach().length, 0)
    assert.equal(reader1.detached, true)

    // 2) 分片半包 + 多块拼接 + detach 返回精确余量
    const sock2 = new EventEmitter()
    const reader2 = new BufferedSocketReader(sock2)
    const p8 = reader2.readExact(8, 500)
    // 并发读拒绝
    await assert.rejects(() => reader2.readExact(1), /Concurrent reads/)
    sock2.emit('data', Buffer.from('AB'))
    sock2.emit('data', Buffer.from('CDE'))
    sock2.emit('data', Buffer.from('FGHIJ'))
    assert.equal((await p8).toString(), 'ABCDEFGH')
    assert.equal(reader2.bufferedLength, 2)
    const residue = reader2.detach()
    assert.equal(residue.toString(), 'IJ')
    assert.equal(reader2.detach().length, 0)
    await assert.rejects(() => reader2.readExact(1), /already been detached/)

    // 3) readUntil 跨 chunk 查找与保留后续余量
    const sock3 = new EventEmitter()
    const reader3 = new BufferedSocketReader(sock3)
    const pHdr = reader3.readUntil('\r\n\r\n', 128, 500)
    sock3.emit('data', Buffer.from('HTTP/1.1 200 OK\r'))
    sock3.emit('data', Buffer.from('\n\r'))
    sock3.emit('data', Buffer.from('\nBODY_RESIDUE'))
    const header = await pHdr
    assert.equal(header.toString(), 'HTTP/1.1 200 OK\r\n\r\n')
    assert.equal(reader3.detach().toString(), 'BODY_RESIDUE')

    // 4) readUntil maxBytes 超限报错（有分隔符但超限 + 无分隔符达上限）
    const sock4 = new EventEmitter()
    const reader4 = new BufferedSocketReader(sock4)
    sock4.emit('data', Buffer.from('1234567890\r\n'))
    await assert.rejects(() => reader4.readUntil('\r\n', 8), /exceeded maxBytes/)
    reader4.detach()

    const sock5 = new EventEmitter()
    const reader5 = new BufferedSocketReader(sock5)
    const pMax = reader5.readUntil('\r\n', 6, 500)
    sock5.emit('data', Buffer.from('ABCDEF'))
    await assert.rejects(() => pMax, /not found within maxBytes/)
    reader5.detach()

    // 参数校验
    const sock6 = new EventEmitter()
    const reader6 = new BufferedSocketReader(sock6)
    await assert.rejects(() => reader6.readExact(-1), RangeError)
    await assert.rejects(() => reader6.readUntil('', 10), RangeError)
    await assert.rejects(() => reader6.readUntil('\r\n', 1), RangeError)

    // 超时测试
    await assert.rejects(() => reader6.readExact(4, 20), /timed out/)
    await assert.rejects(() => reader6.readUntil('\r\n', 32, 20), /timed out/)

    // 提前 EOF（等待中触发 end + 已结束后再读）
    const pEof = reader6.readExact(4, 500)
    sock6.emit('data', Buffer.from('XY'))
    sock6.emit('end')
    await assert.rejects(() => pEof, /closed unexpectedly/)
    await assert.rejects(() => reader6.readExact(4), /Unexpected EOF/)
    await assert.rejects(() => reader6.readUntil('\r\n'), /Unexpected EOF/)
    reader6.detach()

    // socket error 传播与 detach 中断挂起读
    const sock7 = new EventEmitter()
    const reader7 = new BufferedSocketReader(sock7)
    const pDet = reader7.readExact(10, 500)
    reader7.detach()
    await assert.rejects(() => pDet, /detached while read was pending/)

    const sock8 = new EventEmitter()
    const reader8 = new BufferedSocketReader(sock8)
    const pErr = reader8.readExact(4, 500)
    sock8.emit('error', new Error('ECONNRESET'))
    await assert.rejects(() => pErr, /ECONNRESET/)
    reader8.detach()
  })
})

// ---------------------------------------------------------------------------
// 5. packages/fingerprint/proxy-bridge.mjs
// ---------------------------------------------------------------------------
describe('packages/fingerprint/proxy-bridge.mjs', () => {
  it('validates pure helpers: ipv6ToBytes, parseConnectAuthority, parseHttpForwardTarget, isDomainAllowed, upstreamProxyUrl', () => {
    // ipv6ToBytes
    assert.equal(
      ipv6ToBytes('2001:0db8:0000:0000:0000:0000:0000:0001').toString('hex'),
      '20010db8000000000000000000000001',
    )
    assert.equal(ipv6ToBytes('::1').toString('hex'), '00000000000000000000000000000001')
    assert.equal(ipv6ToBytes('[2001:db8::1]').toString('hex'), '20010db8000000000000000000000001')
    assert.equal(ipv6ToBytes('fe80::1%eth0').toString('hex'), 'fe800000000000000000000000000001')
    assert.equal(ipv6ToBytes('::ffff:127.0.0.1').toString('hex'), '00000000000000000000ffff7f000001')
    assert.throws(() => ipv6ToBytes(123), TypeError)
    assert.throws(() => ipv6ToBytes('127.0.0.1'), /Invalid IPv6/)
    assert.throws(() => ipv6ToBytes('2001::db8::1'), /Invalid IPv6/)

    // parseConnectAuthority
    assert.deepEqual(parseConnectAuthority('example.com:443'), { host: 'example.com', port: 443 })
    assert.deepEqual(parseConnectAuthority('[::1]:8443'), { host: '::1', port: 8443 })
    assert.throws(() => parseConnectAuthority(''), /Invalid CONNECT/)
    assert.throws(() => parseConnectAuthority('example.com'), /Invalid CONNECT/)
    assert.throws(() => parseConnectAuthority('example.com:99999'), /Invalid port/)
    assert.throws(() => parseConnectAuthority('[bad]:443'), /Invalid IPv6/)
    assert.throws(() => parseConnectAuthority('[::1]'), /Invalid bracketed/)

    // parseHttpForwardTarget
    assert.deepEqual(parseHttpForwardTarget('http://example.com/a?x=1'), {
      protocol: 'http:',
      host: 'example.com',
      port: 80,
      path: '/a?x=1',
      href: 'http://example.com/a?x=1',
    })
    assert.deepEqual(parseHttpForwardTarget('https://[::1]:8443/p'), {
      protocol: 'https:',
      host: '::1',
      port: 8443,
      path: '/p',
      href: 'https://[::1]:8443/p',
    })
    assert.deepEqual(parseHttpForwardTarget({ url: '/rel?k=v', headers: { host: 'local.test:8080' } }), {
      protocol: 'http:',
      host: 'local.test',
      port: 8080,
      path: '/rel?k=v',
      href: 'http://local.test:8080/rel?k=v',
    })
    assert.throws(() => parseHttpForwardTarget({ url: '/no-host', headers: {} }), /Unable to resolve/)

    // isDomainAllowed（与 CDP matchDomainRule 规则语义完全一致）
    assert.equal(isDomainAllowed('any.com', null), true)
    assert.equal(isDomainAllowed('', { allowDomains: ['*'] }), false)
    const dp = { allowDomains: ['*.example.com'], blockDomains: ['secret.example.com'] }
    assert.equal(isDomainAllowed('api.example.com', dp), true)
    assert.equal(isDomainAllowed('example.com', dp), false)
    assert.equal(isDomainAllowed('secret.example.com', dp), false)
    assert.equal(isDomainAllowed('sub.secret.example.com', dp), false)
    assert.equal(isDomainAllowed('other.com', dp), false)
    assert.equal(isDomainAllowed('a.com', { block: ['a.com'] }), false)
    assert.equal(isDomainAllowed('sub.a.com', { block: ['a.com'] }), false)
    assert.equal(isDomainAllowed('a.com', { allow: ['*'] }), true)
    assert.equal(isDomainAllowed('example.com', { allowDomains: ['.example.com'] }), false)
    assert.equal(isDomainAllowed('sub.example.com', { allowDomains: ['.example.com'] }), true)
    assert.equal(isDomainAllowed('evil.127.0.0.1', { allowDomains: ['127.0.0.1'] }), false)

    // upstreamProxyUrl
    assert.equal(upstreamProxyUrl(null), undefined)
    assert.equal(upstreamProxyUrl('direct'), undefined)
    assert.equal(upstreamProxyUrl('http://127.0.0.1:8080'), 'http://127.0.0.1:8080')
    assert.equal(
      upstreamProxyUrl({
        protocol: 'socks5h',
        host: '::1',
        port: 1080,
        username: 'u@1',
        password: 'p:2',
      }),
      'socks5h://u%401:p%3A2@[::1]:1080',
    )
    assert.equal(upstreamProxyUrl({ protocol: 'direct', host: '127.0.0.1', port: 80 }), undefined)
  })

  it('forwards HTTP GET/POST, CONNECT tunnels with sticky residue, WS Upgrade, SOCKS5 (RFC 1929 + split/coalesced + ATYP 0x01/0x03/0x04), domainPolicy 403 and 1Hz stats', async () => {
    // 1. 本地目标 HTTP + WS Upgrade 服务器
    const targetServer = createHttpServer((req, res) => {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            method: req.method,
            url: req.url,
            body,
            host: req.headers.host,
          }),
        )
      })
    })
    targetServer.on('upgrade', (_req, socket) => {
      socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
      socket.on('data', (d) => {
        socket.write(Buffer.concat([Buffer.from('WS_ECHO:'), d]))
      })
    })
    await new Promise((r) => targetServer.listen(0, '127.0.0.1', r))
    const targetPort = targetServer.address().port

    const testNetSockets = new Set()
    const trackTestSock = (s) => {
      testNetSockets.add(s)
      s.once('close', () => testNetSockets.delete(s))
      return s
    }

    // 2. 本地 Raw TCP Banner Echo 服务器（连接即立刻发送 banner，用于测试粘包 residue 转发）
    const bannerServer = createNetServer((sock) => {
      trackTestSock(sock)
      sock.write('BANNER:HELLO\n')
      sock.on('data', (d) => {
        sock.write(Buffer.concat([Buffer.from('ECHO:'), d]))
      })
    })
    bannerServer.unref()
    await new Promise((r) => bannerServer.listen(0, '127.0.0.1', r))
    const bannerPort = bannerServer.address().port

    // 3. 本地 Mock HTTP 代理（支持 Basic 认证、明文 HTTP 转发、CONNECT 粘包合并写）
    const expectedBasic = `Basic ${Buffer.from('alice:s3cr3t').toString('base64')}`
    const mockHttpProxy = createHttpServer((req, res) => {
      if (req.headers['proxy-authorization'] !== expectedBasic) {
        res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="test"' })
        res.end('Proxy Auth Required')
        return
      }
      const parsed = new URL(req.url)
      const upReq = httpRequest(
        {
          host: parsed.hostname,
          port: Number(parsed.port || 80),
          method: req.method,
          path: `${parsed.pathname}${parsed.search}`,
          headers: { ...req.headers, host: parsed.host },
        },
        (upRes) => {
          res.writeHead(upRes.statusCode ?? 502, upRes.headers)
          upRes.pipe(res)
        },
      )
      upReq.on('error', () => {
        res.writeHead(502)
        res.end('Upstream error')
      })
      req.pipe(upReq)
    })
    mockHttpProxy.on('connect', (req, clientSock, head) => {
      if (req.headers['proxy-authorization'] !== expectedBasic) {
        clientSock.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n')
        return
      }
      const { host, port } = parseConnectAuthority(req.url)
      const upSock = netConnect({ host: host === 'local.test' ? '127.0.0.1' : host, port }, () => {
        trackTestSock(upSock)
        // 故意等待目标首包（若是 bannerServer）并和 200 响应合并成一个 TCP chunk 下发测试 residue！
        if (port === bannerPort) {
          upSock.once('data', (firstBanner) => {
            clientSock.write(
              Buffer.concat([Buffer.from('HTTP/1.1 200 Connection Established\r\n\r\n'), firstBanner]),
            )
            if (head?.length) upSock.write(head)
            upSock.pipe(clientSock)
            clientSock.pipe(upSock)
          })
        } else {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
          if (head?.length) upSock.write(head)
          upSock.pipe(clientSock)
          clientSock.pipe(upSock)
        }
      })
      upSock.on('error', () => clientSock.destroy())
      clientSock.on('error', () => upSock.destroy())
    })
    await new Promise((r) => mockHttpProxy.listen(0, '127.0.0.1', r))
    const mockHttpProxyPort = mockHttpProxy.address().port

    // 4. 本地 Mock SOCKS5 代理（RFC 1929 认证 + 故意拆包/粘包 + ATYP 0x01/0x03/0x04）
    let socks5ReplyAtyp = 0x01
    let socks5ForceRejectCode = 0x00
    const mockSocks5 = createNetServer(async (clientSock) => {
      trackTestSock(clientSock)
      const reader = new BufferedSocketReader(clientSock)
      try {
        const head = await reader.readExact(2, 2000)
        assert.equal(head[0], 0x05)
        const methods = await reader.readExact(head[1], 2000)
        const offersUserPass = methods.includes(0x02)
        // 故意拆成 2 次写（每次 1 字节）测试半包
        clientSock.write(Buffer.from([0x05]))
        await delay(5)
        clientSock.write(Buffer.from([offersUserPass ? 0x02 : 0x00]))

        if (offersUserPass) {
          const authVer = await reader.readExact(2, 2000)
          assert.equal(authVer[0], 0x01)
          const uLen = authVer[1]
          const user = (await reader.readExact(uLen, 2000)).toString('utf8')
          const pLen = (await reader.readExact(1, 2000))[0]
          const pass = (await reader.readExact(pLen, 2000)).toString('utf8')
          const ok = user === 's5user' && pass === 's5pass'
          clientSock.write(Buffer.from([0x01, ok ? 0x00 : 0x01]))
          if (!ok) {
            reader.detach()
            clientSock.end()
            return
          }
        }

        const reqHead = await reader.readExact(4, 2000)
        assert.equal(reqHead[0], 0x05)
        assert.equal(reqHead[1], 0x01)
        const atyp = reqHead[3]
        let dstHost = '127.0.0.1'
        if (atyp === 0x01) {
          const ipBytes = await reader.readExact(4, 2000)
          dstHost = [...ipBytes].join('.')
        } else if (atyp === 0x03) {
          const dLen = (await reader.readExact(1, 2000))[0]
          const domain = (await reader.readExact(dLen, 2000)).toString('utf8')
          dstHost = domain === 'local.test' ? '127.0.0.1' : domain
        } else if (atyp === 0x04) {
          await reader.readExact(16, 2000)
          dstHost = '127.0.0.1'
        }
        const dstPort = (await reader.readExact(2, 2000)).readUInt16BE(0)

        if (socks5ForceRejectCode !== 0x00) {
          clientSock.write(Buffer.from([0x05, socks5ForceRejectCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          reader.detach()
          clientSock.end()
          return
        }

        const upSock = netConnect({ host: dstHost, port: dstPort })
        trackTestSock(upSock)
        await new Promise((resolve, reject) => {
          upSock.once('connect', resolve)
          upSock.once('error', reject)
        })

        let reply
        if (socks5ReplyAtyp === 0x04) {
          reply = Buffer.concat([
            Buffer.from([0x05, 0x00, 0x00, 0x04]),
            Buffer.alloc(16),
            Buffer.from([0, 0]),
          ])
        } else if (socks5ReplyAtyp === 0x03) {
          const bnd = Buffer.from('ok.local')
          reply = Buffer.concat([Buffer.from([0x05, 0x00, 0x00, 0x03, bnd.length]), bnd, Buffer.from([0, 0])])
        } else {
          reply = Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        }

        const clientResidue = reader.detach()
        // 如果是 bannerServer，故意把 SOCKS5 成功响应 + 目标 banner 粘在同一个包发送
        if (dstPort === bannerPort) {
          upSock.once('data', (firstBanner) => {
            clientSock.write(Buffer.concat([reply, firstBanner]))
            if (clientResidue.length > 0) upSock.write(clientResidue)
            upSock.pipe(clientSock)
            clientSock.pipe(upSock)
          })
        } else {
          clientSock.write(reply)
          if (clientResidue.length > 0) upSock.write(clientResidue)
          upSock.pipe(clientSock)
          clientSock.pipe(upSock)
        }
        upSock.on('error', () => clientSock.destroy())
        clientSock.on('error', () => upSock.destroy())
      } catch {
        reader.detach()
        clientSock.destroy()
      }
    })
    await new Promise((r) => mockSocks5.listen(0, '127.0.0.1', r))
    const mockSocks5Port = mockSocks5.address().port

    // 辅助函数：通过代理桥发 HTTP 请求
    const proxyHttpCall = (bridgePort, method, targetUrl, body) =>
      new Promise((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: bridgePort,
            method,
            path: targetUrl,
            agent: false,
            headers: body ? { 'Content-Type': 'text/plain', 'Content-Length': Buffer.byteLength(body) } : {},
          },
          (res) => {
            const chunks = []
            res.on('data', (c) => chunks.push(c))
            res.on('end', () =>
              resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }),
            )
          },
        )
        req.on('error', reject)
        if (body) req.write(body)
        req.end()
      })

    // 辅助函数：通过代理桥发 CONNECT 隧道并验证双向流与粘包 residue
    const proxyConnectBanner = async (bridgePort, authority) => {
      const sock = netConnect({ host: '127.0.0.1', port: bridgePort })
      await new Promise((r) => sock.once('connect', r))
      const reader = new BufferedSocketReader(sock)
      sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`)
      const head = (await reader.readUntil('\r\n\r\n', 4096, 2000)).toString('latin1')
      if (!head.startsWith('HTTP/1.1 200')) {
        reader.detach()
        sock.destroy()
        return { head }
      }
      const banner = (await reader.readUntil('\n', 1024, 2000)).toString('utf8')
      sock.write('PING!')
      const echo = (await reader.readExact(10, 2000)).toString('utf8')
      reader.detach()
      sock.destroy()
      return { head, banner, echo }
    }

    const openedBridges = []
    try {
      // direct 返回 undefined；非法协议抛错
      assert.equal(await openProxyBridge('direct'), undefined)
      await assert.rejects(() => openProxyBridge('ftp://127.0.0.1:21'), /Unsupported upstream/)

      // --- A. 测试 HTTP 上游代理桥（含 domainPolicy 拦截与统计节流）---
      const statsSnapshots = []
      const blockedEvents = []
      let trafficNotified = 0
      const httpBridge = await openProxyBridge(`http://alice:s3cr3t@127.0.0.1:${mockHttpProxyPort}`, {
        statsIntervalMs: 30,
        domainPolicy: {
          allowDomains: ['127.0.0.1', 'local.test', '::1'],
          blockDomains: ['blocked.local.test'],
        },
        observer: {
          onStats: (s) => statsSnapshots.push(s),
          onBlocked: (info) => blockedEvents.push(info),
          onTraffic: () => {
            trafficNotified += 1
          },
        },
      })

      openedBridges.push(httpBridge)
      // 明文 HTTP GET 与 POST（彻底告别 502！）
      const getRes = await proxyHttpCall(httpBridge.port, 'GET', `http://127.0.0.1:${targetPort}/hello?a=1`)
      assert.equal(getRes.status, 200)
      assert.equal(JSON.parse(getRes.body).url, '/hello?a=1')

      const postRes = await proxyHttpCall(
        httpBridge.port,
        'POST',
        `http://127.0.0.1:${targetPort}/echo`,
        'payload-123',
      )
      assert.equal(postRes.status, 200)
      assert.equal(JSON.parse(postRes.body).body, 'payload-123')

      // HTTP CONNECT 双向流 + 粘包 residue 完整透传
      const connRes = await proxyConnectBanner(httpBridge.port, `127.0.0.1:${bannerPort}`)
      assert.match(connRes.head, /^HTTP\/1\.1 200/)
      assert.equal(connRes.banner, 'BANNER:HELLO\n')
      assert.equal(connRes.echo, 'ECHO:PING!')

      // 明文 WebSocket Upgrade 放行与拦截
      const wsSock = netConnect({ host: '127.0.0.1', port: httpBridge.port })
      await new Promise((r) => wsSock.once('connect', r))
      const wsReader = new BufferedSocketReader(wsSock)
      wsSock.write(
        `GET http://127.0.0.1:${targetPort}/ws HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n`,
      )
      const wsHead = (await wsReader.readUntil('\r\n\r\n', 4096, 2000)).toString('latin1')
      assert.match(wsHead, /101 Switching Protocols/)
      wsSock.write('HI')
      assert.equal((await wsReader.readExact(10, 2000)).toString('utf8'), 'WS_ECHO:HI')
      wsReader.detach()
      wsSock.destroy()

      // 代理层 domainPolicy 拦截 HTTP / CONNECT / WS Upgrade -> 403
      const blockedHttp = await proxyHttpCall(httpBridge.port, 'GET', 'http://blocked.local.test:80/x')
      assert.equal(blockedHttp.status, 403)

      const blockedConn = await proxyConnectBanner(httpBridge.port, 'blocked.local.test:443')
      assert.match(blockedConn.head, /^HTTP\/1\.1 403 Forbidden/)

      const wsBlkSock = netConnect({ host: '127.0.0.1', port: httpBridge.port })
      await new Promise((r) => wsBlkSock.once('connect', r))
      const wsBlkReader = new BufferedSocketReader(wsBlkSock)
      wsBlkSock.write(
        'GET http://blocked.local.test/ws HTTP/1.1\r\nHost: blocked.local.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n',
      )
      const wsBlkHead = (await wsBlkReader.readUntil('\r\n\r\n', 4096, 2000)).toString('latin1')
      assert.match(wsBlkHead, /^HTTP\/1\.1 403 Forbidden/)
      wsBlkReader.detach()
      wsBlkSock.destroy()

      assert.equal(blockedEvents.length, 3)
      await delay(50)
      const httpStats = httpBridge.stats()
      assert.ok(httpStats.rxBytes > 0)
      assert.ok(httpStats.txBytes > 0)
      assert.equal(httpStats.blockedRequests, 3)
      assert.ok(statsSnapshots.length >= 1)
      assert.ok(trafficNotified >= 1)

      await httpBridge.close()
      await httpBridge.close()

      // --- B. 测试 SOCKS5 上游代理桥（RFC 1929 认证 + 拆包/粘包 + ATYP 0x01/0x03/0x04）---
      const s5Bridge = await openProxyBridge(`socks5h://s5user:s5pass@127.0.0.1:${mockSocks5Port}`, {
        statsIntervalMs: 30,
      })

      openedBridges.push(s5Bridge)
      // ATYP=0x01 (IPv4) 明文 HTTP GET & POST
      socks5ReplyAtyp = 0x01
      const s5Get = await proxyHttpCall(s5Bridge.port, 'GET', `http://127.0.0.1:${targetPort}/s5-ipv4`)
      assert.equal(s5Get.status, 200)
      assert.equal(JSON.parse(s5Get.body).url, '/s5-ipv4')

      // ATYP=0x03 (域名) + reply ATYP=0x03
      socks5ReplyAtyp = 0x03
      const s5DomainPost = await proxyHttpCall(
        s5Bridge.port,
        'POST',
        `http://local.test:${targetPort}/s5-domain`,
        'hello-s5',
      )
      assert.equal(s5DomainPost.status, 200)
      assert.equal(JSON.parse(s5DomainPost.body).body, 'hello-s5')

      // ATYP=0x04 (IPv6) CONNECT + reply ATYP=0x04 + 粘包 residue 转发
      socks5ReplyAtyp = 0x04
      const s5Ipv6Conn = await proxyConnectBanner(s5Bridge.port, `[::1]:${bannerPort}`)
      assert.match(s5Ipv6Conn.head, /^HTTP\/1\.1 200/)
      assert.equal(s5Ipv6Conn.banner, 'BANNER:HELLO\n')
      assert.equal(s5Ipv6Conn.echo, 'ECHO:PING!')

      // SOCKS5 错误码拒绝（0x05 连接被拒绝 -> 502）
      socks5ForceRejectCode = 0x05
      const s5Rej = await proxyConnectBanner(s5Bridge.port, `127.0.0.1:${bannerPort}`)
      assert.match(s5Rej.head, /^HTTP\/1\.1 502/)
      socks5ForceRejectCode = 0x00

      await s5Bridge.close()

      // --- C. 测试上游认证失败（407 与 SOCKS5 错误密码）触发 onFailure ---
      const failures = []
      const badAuthS5 = await openProxyBridge(`socks5://s5user:wrong@127.0.0.1:${mockSocks5Port}`, {
        onFailure: (err) => failures.push(err),
      })
      openedBridges.push(badAuthS5)
      const badS5Res = await proxyConnectBanner(badAuthS5.port, `127.0.0.1:${bannerPort}`)
      assert.match(badS5Res.head, /^HTTP\/1\.1 502/)
      assert.ok(failures.some((e) => e.code === 'PROXY_AUTH_FAILED'))
      await badAuthS5.close()

      const badHttpFailures = []
      const badAuthHttp = await openProxyBridge(`http://alice:wrong@127.0.0.1:${mockHttpProxyPort}`, {
        onFailure: (err) => badHttpFailures.push(err),
      })
      openedBridges.push(badAuthHttp)
      const badHttpConn = await proxyConnectBanner(badAuthHttp.port, `127.0.0.1:${bannerPort}`)
      assert.match(badHttpConn.head, /^HTTP\/1\.1 502/)
      assert.ok(badHttpFailures.some((e) => e.code === 'PROXY_AUTH_FAILED'))
      await badAuthHttp.close()
    } finally {
      await Promise.allSettled(openedBridges.map((b) => b.close()))
      for (const s of testNetSockets) s.destroy()
      testNetSockets.clear()
      targetServer.closeAllConnections?.()
      mockHttpProxy.closeAllConnections?.()
      targetServer.close()
      bannerServer.close()
      mockHttpProxy.close()
      mockSocks5.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 6. packages/fingerprint/proxy-probe.mjs
// ---------------------------------------------------------------------------
describe('packages/fingerprint/proxy-probe.mjs', () => {
  it('performs dual-source verification (high/conflict/medium), exitChanged, LRU cache & forceRefresh, and helper checks', async () => {
    clearProxyProbeCache()
    assert.equal(DEFAULT_GEOIP_SOURCES.length, 2)

    // 1) 双源国家码一致 -> high + 缓存命中 + forceRefresh
    let fetchCalls = 0
    const matchingFetch = async (url) => {
      fetchCalls += 1
      if (url.includes('ipwho.is')) {
        return {
          ok: true,
          json: async () => ({
            success: true,
            ip: '198.51.100.10',
            country_code: 'JP',
            country: 'Japan',
            region: 'Tokyo',
            city: 'Tokyo',
            timezone: { id: 'Asia/Tokyo' },
            latitude: 35.68,
            longitude: 139.76,
            connection: { isp: 'NTT', org: 'NTT' },
          }),
        }
      }
      return {
        ok: true,
        json: async () => ({
          ip: '198.51.100.10',
          country_code: 'JP',
          country_name: 'Japan',
          region: 'Tokyo',
          city: 'Tokyo',
          timezone: 'Asia/Tokyo',
          latitude: 35.67,
          longitude: 139.65,
          org: 'NTT',
        }),
      }
    }

    const res1 = await probeProxyIdentity('http://127.0.0.1:8080', {
      previousIp: '198.51.100.1',
      fetchImpl: matchingFetch,
    })
    assert.equal(res1.ok, true)
    assert.equal(res1.geoConfidence, 'high')
    assert.equal(res1.countryCode, 'JP')
    assert.equal(res1.exitChanged, true)
    assert.equal(res1.cached, false)
    assert.equal(fetchCalls, 2)

    // 缓存命中（不发新请求，仍按新 previousIp 动态计算 exitChanged）
    const resCached = await probeProxyIdentity('http://127.0.0.1:8080', {
      previousIp: '198.51.100.10',
      fetchImpl: matchingFetch,
    })
    assert.equal(resCached.cached, true)
    assert.equal(resCached.exitChanged, false)
    assert.equal(fetchCalls, 2)

    // forceRefresh 强制刷新
    const resRefreshed = await probeProxyIdentity('http://127.0.0.1:8080', {
      forceRefresh: true,
      fetchImpl: matchingFetch,
    })
    assert.equal(resRefreshed.cached, false)
    assert.equal(fetchCalls, 4)

    // 2) 双源国家码冲突 -> conflict
    const countryConflictRes = await probeProxyIdentity('http://127.0.0.1:8081', {
      forceRefresh: true,
      fetchImpl: async (url) => {
        if (url.includes('ipwho.is')) {
          return {
            success: true,
            ip: '203.0.113.5',
            country_code: 'US',
            timezone: { id: 'America/New_York' },
            latitude: 40.71,
            longitude: -74.0,
          }
        }
        return {
          ip: '203.0.113.5',
          country_code: 'DE',
          timezone: 'Europe/Berlin',
          latitude: 50.11,
          longitude: 8.68,
        }
      },
    })
    assert.equal(countryConflictRes.ok, true)
    assert.equal(countryConflictRes.geoConfidence, 'conflict')
    assert.match(countryConflictRes.conflictReason, /国家码冲突/)

    // 3) 同国家但时区偏移差 > 1h -> conflict
    const tzConflictRes = await probeProxyIdentity('http://127.0.0.1:8082', {
      forceRefresh: true,
      sources: ['https://geo-a.test', 'https://geo-b.test'],
      fetchImpl: async (url) => {
        if (url.includes('geo-a')) {
          return { ip: '203.0.113.9', countryCode: 'US', timezone: 'America/New_York', lat: 40.7, lon: -74 }
        }
        return { ip: '203.0.113.9', countryCode: 'US', timezone: 'America/Los_Angeles', lat: 34.0, lon: -118 }
      },
    })
    assert.equal(tzConflictRes.geoConfidence, 'conflict')
    assert.match(tzConflictRes.conflictReason, /时区冲突/)

    // 4) 单源降级 -> medium
    const singleSourceRes = await probeProxyIdentity('http://127.0.0.1:8083', {
      forceRefresh: true,
      fetchImpl: async (url) => {
        if (url.includes('ipwho.is')) {
          return {
            success: true,
            ip: '198.51.100.77',
            country_code: 'SG',
            timezone: { id: 'Asia/Singapore' },
          }
        }
        throw new Error('secondary unreachable')
      },
    })
    assert.equal(singleSourceRes.ok, true)
    assert.equal(singleSourceRes.geoConfidence, 'medium')
    assert.equal(singleSourceRes.countryCode, 'SG')
    // 缺失经纬度自动从 COUNTRY_LOCALES 回退补全
    assert.equal(singleSourceRes.latitude, COUNTRY_LOCALES.SG.latitude)

    // 5) 全源失败分类：authentication / timeout / network
    const authFail = await probeProxyIdentity('http://127.0.0.1:8084', {
      forceRefresh: true,
      fetchImpl: async () => ({ ok: false, status: 407, json: async () => ({}) }),
    })
    assert.equal(authFail.ok, false)
    assert.equal(authFail.failureKind, 'authentication')

    const timeoutFail = await probeProxyIdentity('http://127.0.0.1:8085', {
      forceRefresh: true,
      fetchImpl: async () => {
        throw new Error('Request timed out')
      },
    })
    assert.equal(timeoutFail.failureKind, 'timeout')

    const netFail = await probeProxyIdentity('http://127.0.0.1:8086', {
      forceRefresh: true,
      fetchImpl: async () => {
        throw new Error('ECONNREFUSED')
      },
    })
    assert.equal(netFail.failureKind, 'network')

    // 6) hasCompleteProxyIdentity / effectiveNetworkIdentity / proxyLaunchError / geoConflictLaunchQuestion
    assert.equal(hasCompleteProxyIdentity(res1), true)
    assert.equal(hasCompleteProxyIdentity(countryConflictRes), false)
    assert.equal(hasCompleteProxyIdentity(countryConflictRes, { allowGeoConflict: true }), true)

    const fpManual = {
      networkIdentityMode: 'manual',
      language: 'en-US',
      acceptLanguages: 'en-US,en',
      timezone: 'UTC',
    }
    assert.equal(effectiveNetworkIdentity(fpManual, res1).source, 'manual')

    const fpProxy = { ...fpManual, networkIdentityMode: 'proxy' }
    const eff = effectiveNetworkIdentity(fpProxy, res1)
    assert.equal(eff.source, 'proxy')
    assert.equal(eff.language, 'ja-JP')
    assert.equal(eff.timezone, 'Asia/Tokyo')
    assert.equal(eff.countryCode, 'JP')

    assert.equal(effectiveNetworkIdentity(fpProxy, countryConflictRes).source, 'manual')
    assert.equal(
      effectiveNetworkIdentity(fpProxy, countryConflictRes, { allowGeoConflict: true }).source,
      'proxy',
    )

    assert.equal(proxyLaunchError(null), undefined)
    assert.match(proxyLaunchError(authFail), /认证失败/)
    assert.match(proxyLaunchError(timeoutFail), /超时/)
    assert.match(proxyLaunchError(netFail), /检测失败/)
    assert.match(proxyLaunchError(countryConflictRes, 'block'), /是否仍要启动/)
    assert.equal(proxyLaunchError(countryConflictRes, 'warn'), undefined)
    assert.match(proxyLaunchError(res1, 'block'), /已从 198\.51\.100\.1 变为 198\.51\.100\.10/)
    assert.equal(proxyLaunchError(res1, 'allow'), undefined)
    assert.match(geoConflictLaunchQuestion('custom reason'), /^custom reason；/)

    // 7) 真实经由本地代理桥的 HTTP GeoIP 探测（覆盖 fetchJsonViaBridge）
    const geoTarget = createHttpServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(
        JSON.stringify({
          ip: '198.51.100.88',
          countryCode: 'GB',
          timezone: 'Europe/London',
          latitude: 51.5,
          longitude: -0.12,
        }),
      )
    })
    const localHttpProxy = createHttpServer((req, res) => {
      const parsed = new URL(req.url)
      const up = httpRequest(
        { host: parsed.hostname, port: Number(parsed.port), path: parsed.pathname },
        (upRes) => {
          res.writeHead(upRes.statusCode ?? 502, upRes.headers)
          upRes.pipe(res)
        },
      )
      up.end()
    })
    await new Promise((r) => geoTarget.listen(0, '127.0.0.1', r))
    await new Promise((r) => localHttpProxy.listen(0, '127.0.0.1', r))
    try {
      const viaBridgeRes = await probeProxyIdentity(`http://127.0.0.1:${localHttpProxy.address().port}`, {
        forceRefresh: true,
        sources: [`http://127.0.0.1:${geoTarget.address().port}/geo`],
        timeoutMs: 3000,
      })
      assert.equal(viaBridgeRes.ok, true)
      assert.equal(viaBridgeRes.countryCode, 'GB')
      assert.equal(viaBridgeRes.ip, '198.51.100.88')
    } finally {
      geoTarget.closeAllConnections?.()
      localHttpProxy.closeAllConnections?.()
      await Promise.all([new Promise((r) => geoTarget.close(r)), new Promise((r) => localHttpProxy.close(r))])
      clearProxyProbeCache()
    }
  })

  it('tunnels HTTPS GeoIP probes strictly through proxy CONNECT with 0 local DNS lookup (chunked & content-length)', async () => {
    clearProxyProbeCache()

    // 零外部依赖纯 Node 生成带 SAN DNS:probe.invalid.test 的自签名 X.509 v3 证书
    const derLen = (len) => {
      if (len < 0x80) return Buffer.from([len])
      const bytes = []
      let n = len
      while (n > 0) {
        bytes.unshift(n & 0xff)
        n >>= 8
      }
      return Buffer.from([0x80 | bytes.length, ...bytes])
    }
    const derTag = (tag, content) => {
      const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content)
      return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf])
    }
    const derSeq = (items) => derTag(0x30, items)
    const derSet = (items) => derTag(0x31, items)
    const derInt = (buf) => {
      let b = Buffer.isBuffer(buf) ? buf : Buffer.from([buf])
      if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b])
      return derTag(0x02, b)
    }
    const derBitString = (buf) => derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]))
    const derOctetString = (buf) => derTag(0x04, buf)
    const derOid = (oid) => {
      const parts = oid.split('.').map(Number)
      const out = [parts[0] * 40 + parts[1]]
      for (let i = 2; i < parts.length; i += 1) {
        let v = parts[i]
        const tmp = [v & 0x7f]
        v >>>= 7
        while (v > 0) {
          tmp.unshift((v & 0x7f) | 0x80)
          v >>>= 7
        }
        out.push(...tmp)
      }
      return derTag(0x06, Buffer.from(out))
    }
    const derUtcTime = (date) => {
      const pad = (n) => String(n).padStart(2, '0')
      const s =
        String(date.getUTCFullYear()).slice(-2) +
        pad(date.getUTCMonth() + 1) +
        pad(date.getUTCDate()) +
        pad(date.getUTCHours()) +
        pad(date.getUTCMinutes()) +
        pad(date.getUTCSeconds()) +
        'Z'
      return derTag(0x17, Buffer.from(s, 'ascii'))
    }
    const generateSelfSignedCert = (dnsName) => {
      const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
      const spki = publicKey.export({ type: 'spki', format: 'der' })
      const sigAlg = derSeq([derOid('1.2.840.113549.1.1.11'), derTag(0x05, Buffer.alloc(0))])
      const name = derSeq([derSet([derSeq([derOid('2.5.4.3'), derTag(0x0c, Buffer.from(dnsName, 'utf8'))])])])
      const now = new Date(Date.now() - 60_000)
      const exp = new Date(Date.now() + 86_400_000)
      const sanExt = derSeq([
        derOid('2.5.29.17'),
        derOctetString(derSeq([derTag(0x82, Buffer.from(dnsName, 'ascii'))])),
      ])
      const bcExt = derSeq([
        derOid('2.5.29.19'),
        derTag(0x01, Buffer.from([0xff])),
        derOctetString(derSeq([derTag(0x01, Buffer.from([0xff]))])),
      ])
      const exts = derTag(0xa3, derSeq([bcExt, sanExt]))
      const serial = randomBytes(8)
      serial[0] = (serial[0] & 0x7f) | 0x01
      const tbs = derSeq([
        derTag(0xa0, derInt(2)),
        derInt(serial),
        sigAlg,
        name,
        derSeq([derUtcTime(now), derUtcTime(exp)]),
        name,
        spki,
        exts,
      ])
      const signer = createSign('sha256')
      signer.update(tbs)
      const sig = signer.sign(privateKey)
      const certDer = derSeq([tbs, sigAlg, derBitString(sig)])
      const certPem = `-----BEGIN CERTIFICATE-----\n${certDer
        .toString('base64')
        .match(/.{1,64}/g)
        .join('\n')}\n-----END CERTIFICATE-----\n`
      const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' })
      return { certPem, keyPem }
    }

    const unresolvableHost = 'probe.invalid.test'
    const { certPem, keyPem } = generateSelfSignedCert(unresolvableHost)

    // 模拟 HTTPS 上游 GeoIP 服务：/chunked 返回 Transfer-Encoding: chunked，/length 返回显式 Content-Length
    const httpsGeoServer = createHttpsServer({ key: keyPem, cert: certPem }, (req, res) => {
      const payloadStr = JSON.stringify({
        ip: '198.51.100.99',
        countryCode: 'JP',
        country: 'Japan',
        city: 'Tokyo',
        timezone: 'Asia/Tokyo',
        latitude: 35.6762,
        longitude: 139.6503,
      })
      if (req.url === '/chunked') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Transfer-Encoding': 'chunked',
        })
        const mid = Math.floor(payloadStr.length / 2)
        res.write(payloadStr.slice(0, mid))
        res.end(payloadStr.slice(mid))
        return
      }
      const body = Buffer.from(payloadStr, 'utf8')
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Content-Length': body.length,
      })
      res.end(body)
    })

    /** @type {string[]} */
    const connectTargets = []
    const tunnelSockets = new Set()
    const mockConnectProxy = createHttpServer((_req, res) => {
      res.writeHead(405)
      res.end('CONNECT only')
    })
    mockConnectProxy.on('connect', (req, clientSock, head) => {
      connectTargets.push(req.url ?? '')
      tunnelSockets.add(clientSock)
      clientSock.once('close', () => tunnelSockets.delete(clientSock))

      // 无论目标是不可解析域名 probe.invalid.test:443，均在代理侧转发到本地 HTTPS 服务
      const upSock = netConnect({ host: '127.0.0.1', port: httpsGeoServer.address().port })
      tunnelSockets.add(upSock)
      upSock.once('close', () => tunnelSockets.delete(upSock))
      upSock.once('connect', () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        if (head?.length) upSock.write(head)
        upSock.pipe(clientSock)
        clientSock.pipe(upSock)
      })
      upSock.on('error', () => clientSock.destroy())
      clientSock.on('error', () => upSock.destroy())
    })

    await new Promise((r) => httpsGeoServer.listen(0, '127.0.0.1', r))
    await new Promise((r) => mockConnectProxy.listen(0, '127.0.0.1', r))

    try {
      const res = await probeProxyIdentity(`http://127.0.0.1:${mockConnectProxy.address().port}`, {
        forceRefresh: true,
        timeoutMs: 5000,
        tlsCa: certPem,
        sources: [`https://${unresolvableHost}/chunked`, `https://${unresolvableHost}/length`],
      })

      assert.equal(res.ok, true, `HTTPS probe over CONNECT tunnel should succeed, got error: ${res.error}`)
      assert.equal(res.ip, '198.51.100.99')
      assert.equal(res.countryCode, 'JP')
      assert.equal(res.timezone, 'Asia/Tokyo')
      assert.equal(res.accuracyMeters, 25_000)
      assert.equal(res.geoConfidence, 'high')
      assert.equal(res.sources.length, 2)
      // 断言本地代理真实收到针对不可解析域名 probe.invalid.test:443 的 CONNECT 请求（0 本地 DNS、0 直连）
      assert.equal(
        connectTargets.filter((t) => t === `${unresolvableHost}:443`).length,
        2,
        `Expected 2 CONNECT requests for ${unresolvableHost}:443, got ${JSON.stringify(connectTargets)}`,
      )
    } finally {
      for (const s of tunnelSockets) s.destroy()
      httpsGeoServer.closeAllConnections?.()
      mockConnectProxy.closeAllConnections?.()
      await Promise.all([
        new Promise((r) => httpsGeoServer.close(r)),
        new Promise((r) => mockConnectProxy.close(r)),
      ])
      clearProxyProbeCache()
    }
  })
})

// ---------------------------------------------------------------------------
// 7. packages/fingerprint/{locale,catalog,model,consistency}.mjs
// ---------------------------------------------------------------------------
describe('packages/fingerprint/{locale,catalog,model,consistency}.mjs', () => {
  it('verifies COUNTRY_LOCALES >= 60 countries, localeForCountry, normalizeLocale and timezone helpers', () => {
    const keys = Object.keys(COUNTRY_LOCALES)
    assert.ok(keys.length >= 60, `Expected >= 60 countries, got ${keys.length}`)
    assert.ok(GEOIP_CONFLICT_CONFIRMATION_PREFIX.includes('SPECTRA'))
    assert.equal(FALLBACK_FINGERPRINT_LOCALE.language, 'en-US')

    for (const code of keys) {
      const info = COUNTRY_LOCALES[code]
      assert.ok(validTimeZone(info.timezone), `Invalid timezone for ${code}: ${info.timezone}`)
      assert.ok(Number.isFinite(info.latitude) && Number.isFinite(info.longitude))
    }

    assert.equal(localeForCountry('us')?.language, 'en-US')
    assert.equal(localeForCountry(' jp ')?.timezone, 'Asia/Tokyo')
    assert.equal(localeForCountry('ZZ'), undefined)
    assert.equal(localeForCountry(null), undefined)

    assert.equal(normalizeLocale('en_us'), 'en-US')
    assert.equal(normalizeLocale('zh_Hant'), 'zh-TW')
    assert.equal(normalizeLocale('zh'), 'zh-CN')
    assert.equal(normalizeLocale('fr'), 'fr-FR')
    assert.equal(normalizeLocale('en-DE'), 'en-US')
    assert.equal(browserLanguageTag('de-DE;q=0.8'), 'de-DE')
    assert.equal(normalizeLocale('und'), undefined)
    assert.equal(normalizeLocale('!!!'), undefined)

    assert.equal(acceptLanguagesForLanguage('ja-JP'), COUNTRY_LOCALES.JP.acceptLanguages)
    assert.equal(acceptLanguagesForLanguage('en-XY'), 'en-US,en')
    assert.match(acceptLanguagesForLanguage('eo'), /^eo/)

    assert.equal(validTimeZone('Etc/Unknown'), undefined)
    assert.equal(validTimeZone('Mars/Olympus'), undefined)
    assert.equal(timezoneOffsetMinutes('UTC', new Date('2026-01-01T00:00:00Z')), 0)
    assert.equal(timezoneOffsetMinutes('Asia/Tokyo', new Date('2026-01-01T00:00:00Z')), 540)
    assert.equal(timezoneOffsetMinutes('Invalid/TZ'), undefined)

    const sysLocale = fingerprintLocaleFromSystem({ languages: ['fr'], timezone: 'Europe/Paris' })
    assert.equal(sysLocale.language, 'fr-FR')
    assert.equal(sysLocale.timezone, 'Europe/Paris')
    assert.ok(Array.isArray(runtimeSystemLocaleInfo().languages))

    setSystemFingerprintLocale({ language: 'de-DE', acceptLanguages: 'de-DE,de', timezone: 'Europe/Berlin' })
    assert.equal(defaultFingerprintLocale().language, 'de-DE')
    setSystemFingerprintLocale(undefined)
  })

  it('verifies catalog R2-06 Win11 platformVersion >= 13.0.0, valid deviceMemory, Linux defaultPlatform and Mulberry32 determinism', () => {
    assert.ok(CURATED_WINDOWS_DESKTOP_GPUS.length >= 20)
    assert.ok(CURATED_MACOS_GPUS.length >= 10)
    assert.ok(CURATED_LINUX_GPUS.length >= 6)
    assert.ok(WINDOWS_GPU_CATALOG.kernelCatalogSize >= 50)
    assert.ok(SCREEN_PROFILES.windows.length > 0 && SCREEN_PROFILES.linux.length > 0)

    // R2-06：所有 Win11 模板 platformVersion >= 13.0.0
    for (const v of WIN11_PLATFORM_VERSIONS) {
      assert.ok(majorVersion(v) >= 13)
    }
    for (const prof of HARDWARE_PROFILES) {
      assert.ok(
        VALID_DEVICE_MEMORY_GB.includes(prof.browserDeviceMemoryGb),
        `Invalid deviceMemory in ${prof.id}`,
      )
      if (prof.osFamily === 'win11') {
        assert.ok(
          majorVersion(prof.platformVersion) >= 13,
          `Win11 profile ${prof.id} has invalid platformVersion=${prof.platformVersion}`,
        )
      }
    }

    // Linux 平台不再错判为 macOS
    assert.equal(defaultPlatform('linux'), 'linux')
    assert.equal(defaultPlatform('win32'), 'windows')
    assert.equal(defaultPlatform('darwin'), 'macos')
    assert.equal(normalizePlatform('freebsd'), 'linux')
    assert.equal(normalizePlatform('unknown'), 'linux')

    // Mulberry32 与 createFingerprintProfile 确定性派生
    const rngA = createMulberry32(123456)
    const rngB = createMulberry32(123456)
    assert.deepEqual([rngA(), rngA(), rngA()], [rngB(), rngB(), rngB()])
    assert.equal(seedFromId('profile-alpha'), seedFromId('profile-alpha'))
    assert.ok(Number.isInteger(randomSeed()))

    const fp1 = createFingerprintProfile({ seed: 'env-01', hostPlatform: 'win32' })
    const fp2 = createFingerprintProfile({ seed: 'env-01', hostPlatform: 'win32' })
    assert.deepEqual(fp1, fp2)
    assert.equal(fp1.platform, 'windows')
    assert.ok(majorVersion(fp1.platformVersion) >= 13)
    assert.ok(VALID_DEVICE_MEMORY_GB.includes(fp1.deviceMemory))

    const fpLinux = createFingerprintProfile({
      seed: 42,
      hostPlatform: 'linux',
      overrides: { language: 'de-DE', deviceMemory: 4 },
    })
    assert.equal(fpLinux.platform, 'linux')
    assert.equal(fpLinux.hardwareProfileId, defaultHardwareProfileId('linux'))
    assert.equal(fpLinux.acceptLanguages, COUNTRY_LOCALES.DE.acceptLanguages)
    assert.equal(fpLinux.browserDeviceMemoryGb, 4)

    // effectiveFingerprintSeed 对齐 gpuBucket（含 uint32 上界回绕）
    const aligned = effectiveFingerprintSeed({
      seed: 4294967295,
      hardwareProfileId: 'windows-11-rtx4060',
    })
    assert.equal(aligned % WINDOWS_GPU_CATALOG.kernelCatalogSize, 29)
    assert.ok(aligned <= 4294967295)

    // refreshSeededGpuIdentity / effectiveDisabledSpoofing / summaries / options / compatibility
    const refreshed = refreshSeededGpuIdentity(fp1)
    assert.equal(refreshed.hardwareProfileId, fp1.hardwareProfileId)

    const hostFp = applyHardwareProfile({ seed: 1 }, 'windows-host')
    assert.deepEqual(effectiveDisabledSpoofing(hostFp).sort(), [
      'audio',
      'canvas',
      'clientrects',
      'font',
      'gpu',
    ])
    assert.equal(applyHardwareProfile({ seed: 1 }, 'nonexistent').gpuBucket, undefined)
    assert.equal(hardwareProfileSummary('legacy-custom'), '旧版自定义硬件配置')
    assert.equal(hardwareProfileSummary('unknown-id'), '未知硬件模板')
    assert.match(hardwareProfileSummary('windows-host'), /本机 GPU/)
    assert.match(hardwareProfileSummary('windows-11-rtx4060'), /12 核/)
    assert.ok(hardwareProfileOptions('macos').every((o) => hardwareProfile(o.id)?.platform === 'macos'))

    const draft = defaultProfileDraft(2, 'linux')
    assert.equal(draft.color, PROFILE_COLORS[1])
    assert.deepEqual(draft.startUrls, [DEFAULT_START_URL])
    assert.deepEqual(draft.window, defaultProfileWindow())
    assert.equal(
      withLanguage(defaultFingerprint(9, 'win32'), 'fr-FR').acceptLanguages,
      COUNTRY_LOCALES.FR.acceptLanguages,
    )

    assert.equal(
      resolveFingerprintBrandVersion('140.0.0.0', { fingerprintKernel: true, version: '144.0.0.0' }),
      '144.0.0.0',
    )
    assert.equal(resolveFingerprintBrandVersion('140.0.0.0', { fingerprintKernel: false }), '140.0.0.0')
    assert.throws(
      () =>
        assertFingerprintKernelCompatibility(
          { brandVersion: '140.0.0.0' },
          { fingerprintKernel: true, version: '144.0.0.0' },
        ),
      /主版本不一致/,
    )
    assert.throws(
      () =>
        assertFingerprintKernelCompatibility(
          { disabledSpoofing: ['canvas'] },
          { fingerprintKernel: true, version: '142.0.0.0' },
        ),
      /144 或更高/,
    )
    assert.doesNotThrow(() =>
      assertFingerprintKernelCompatibility(
        { brandVersion: '144.0.0.0', disabledSpoofing: ['canvas'] },
        { fingerprintKernel: true, version: '144.0.7559.109' },
      ),
    )
  })

  it('validates validateFingerprintConsistency rules (cross-OS block/override, Win11 version, deviceMemory, brandVersion alignment)', () => {
    // 非法输入
    const badInput = validateFingerprintConsistency({ fingerprint: null })
    assert.equal(badInput.ok, false)
    assert.equal(badInput.errors[0].code, 'INVALID_FINGERPRINT')

    const win11Fp = createFingerprintProfile({
      seed: 777,
      hostPlatform: 'win32',
      hardwareProfileId: 'windows-11-rtx4060',
    })

    // 1) 同 OS 校验通过 + brandVersion 自动对齐内核版本
    const okRes = validateFingerprintConsistency({
      fingerprint: win11Fp,
      kernel: { version: '144.0.7559.109', track: 'K0' },
      hostPlatform: 'win32',
    })
    assert.equal(okRes.ok, true)
    assert.equal(okRes.errors.length, 0)
    assert.equal(okRes.normalized.brandVersion, '144.0.7559.109')

    // 2) 默认阻断跨 OS 伪装
    const crossBlocked = validateFingerprintConsistency({
      fingerprint: win11Fp,
      kernel: { major: 144, track: 'K0' },
      hostPlatform: 'darwin',
    })
    assert.equal(crossBlocked.ok, false)
    assert.ok(crossBlocked.errors.some((e) => e.code === 'CROSS_OS_SPOOFING_BLOCKED'))
    assert.equal(crossBlocked.normalized.brandVersion, '144.0.0.0')

    // 3) unsafeAllowCrossOs: true 放行并产出警告
    const crossAllowed = validateFingerprintConsistency({
      fingerprint: win11Fp,
      kernel: { version: '144.0.0.0', track: 'K1' },
      hostPlatform: 'linux',
      unsafeAllowCrossOs: true,
    })
    assert.equal(crossAllowed.ok, true)
    assert.ok(crossAllowed.warnings.some((w) => w.code === 'CROSS_OS_SPOOFING_OVERRIDE'))
    assert.ok(crossAllowed.warnings.some((w) => w.code === 'K1_NON_STEALTH_FALLBACK'))

    // 4) Win11 违规版本、非法 deviceMemory、非法 hardwareConcurrency、硬件平台冲突、brandVersion 冲突、K0<144
    const multiErr = validateFingerprintConsistency({
      fingerprint: {
        ...win11Fp,
        platform: 'windows',
        platformVersion: '10.0.0',
        deviceMemory: 16,
        hardwareConcurrency: 0,
        brandVersion: '130.0.0.0',
        disabledSpoofing: ['canvas'],
      },
      kernel: { version: '142.0.0.0', track: 'K0' },
      hostPlatform: 'win32',
    })
    assert.equal(multiErr.ok, false)
    const codes = new Set(multiErr.errors.map((e) => e.code))
    assert.ok(codes.has('WIN11_PLATFORM_VERSION_INVALID'))
    assert.ok(codes.has('INVALID_DEVICE_MEMORY'))
    assert.ok(codes.has('INVALID_HARDWARE_CONCURRENCY'))
    assert.ok(codes.has('BRAND_VERSION_MISMATCH'))
    assert.ok(codes.has('K0_DISABLED_SPOOFING_UNSUPPORTED'))

    // 硬件模板平台与指纹平台冲突 & 无法解析 brandVersion & 自动推导 deviceMemory
    const hwMismatch = validateFingerprintConsistency({
      fingerprint: {
        platform: 'linux',
        hardwareProfileId: 'windows-10-rtx3060',
        brandVersion: 'abc',
      },
      hostPlatform: 'linux',
    })
    assert.ok(hwMismatch.errors.some((e) => e.code === 'HARDWARE_PLATFORM_MISMATCH'))
    assert.ok(hwMismatch.errors.some((e) => e.code === 'INVALID_BRAND_VERSION'))
    assert.equal(hwMismatch.normalized.deviceMemory, 8)
  })
})

// ---------------------------------------------------------------------------
// 8. packages/fingerprint/launch-args.mjs & k1-stealth-script.mjs
// ---------------------------------------------------------------------------
describe('packages/fingerprint/launch-args.mjs & k1-stealth-script.mjs', () => {
  it('builds deduplicated anti-leak launch args for K0 and K1 without forbidden flags', () => {
    assert.equal(profileWindowName({ name: 'My\n\tProfile', serialNumber: 7 }), '[7] My Profile')
    assert.equal(profileWindowName({ name: '' }), 'Spectra 环境')

    // WebRTC preferences patch 全策略校验
    assert.equal(
      buildWebRtcPreferencesPatch('proxy_only').webrtc.ip_handling_policy,
      'disable_non_proxied_udp',
    )
    assert.equal(
      buildWebRtcPreferencesPatch('public_only').webrtc.ip_handling_policy,
      'default_public_interface_only',
    )
    assert.equal(buildWebRtcPreferencesPatch('disabled').webrtc.udp_port_range, '0-0')
    assert.equal(buildWebRtcPreferencesPatch('default').webrtc.multiple_routes_enabled, true)

    const profile = {
      name: 'Shop Alpha',
      serialNumber: 12,
      window: { mode: 'custom', width: 1280, height: 800, x: 50, y: 60 },
      startUrls: ['https://example.com'],
      fingerprint: createFingerprintProfile({
        seed: 2026,
        hostPlatform: 'win32',
        hardwareProfileId: 'windows-11-rtx4060',
        overrides: { disabledSpoofing: ['font'], webrtcPolicy: 'proxy_only' },
      }),
    }

    const k0Args = buildLaunchArgs({
      profile,
      userDataDir: '/tmp/u1',
      proxyUrl: 'http://127.0.0.1:18080',
      kernelTrack: 'K0',
      engineVersion: '144.0.7559.109',
      remoteDebuggingPort: 9222,
      extensionPaths: ['/ext/a', '/ext/b'],
      networkIdentity: {
        language: 'ja-JP',
        acceptLanguages: 'ja-JP,ja,en-US,en',
        timezone: 'Asia/Tokyo',
        latitude: 35.6762,
        longitude: 139.6503,
        accuracyMeters: 15000,
      },
      extraArgs: [
        '--disable-features=AsyncDns,Translate,CustomFeat',
        '--disable-features=CustomFeat,MediaRouter',
        '--disable-blink-features=AutomationControlled,CustomBlink',
        '--remote-allow-origins=*',
        '--prism-profile-id=legacy',
        '--mute-audio',
      ],
    })

    // 单条去重 --disable-features 与 --disable-blink-features
    const disableFeatFlags = k0Args.filter((a) => a.startsWith('--disable-features='))
    assert.equal(disableFeatFlags.length, 1)
    const feats = disableFeatFlags[0].slice('--disable-features='.length).split(',')
    assert.equal(feats.length, new Set(feats).size)
    assert.ok(feats.includes('AsyncDns'))
    assert.ok(feats.includes('DnsOverHttps'))
    assert.ok(feats.includes('WebRtcHideLocalIpsWithMdns'))
    assert.ok(feats.includes('Translate'))
    assert.ok(feats.includes('MediaRouter'))

    const blinkFlags = k0Args.filter((a) => a.startsWith('--disable-blink-features='))
    assert.equal(blinkFlags.length, 1)
    assert.equal(blinkFlags[0], '--disable-blink-features=AutomationControlled,CustomBlink')

    // 严禁 --remote-allow-origins=* 与 --prism-*
    assert.equal(
      k0Args.some((a) => a === '--remote-allow-origins=*'),
      false,
    )
    assert.equal(
      k0Args.some((a) => /^--prism-/i.test(a)),
      false,
    )

    // 代理防泄露与 K0 私有参数
    assert.ok(k0Args.includes('--proxy-server=http://127.0.0.1:18080'))
    assert.ok(k0Args.some((a) => a.startsWith('--host-resolver-rules=')))
    assert.ok(k0Args.includes('--disable-quic'))
    assert.ok(k0Args.includes('--dns-prefetch-disable'))
    assert.ok(k0Args.includes('--no-pings'))
    assert.ok(k0Args.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'))
    assert.ok(k0Args.includes('--disable-non-proxied-udp'))
    assert.ok(k0Args.some((a) => a.startsWith('--fingerprint=')))
    assert.ok(k0Args.includes('--fingerprint-location=35.6762,139.6503,15000'))
    assert.ok(k0Args.includes('--disable-spoofing=font'))
    assert.ok(k0Args.includes('--window-position=50,60'))
    assert.ok(k0Args.includes('--load-extension=/ext/a,/ext/b'))
    assert.ok(k0Args.includes('--mute-audio'))

    // K1 轨道绝不输出 --fingerprint* / --disable-spoofing，且 enableCdpExtensionLoading 输出 --enable-unsafe-extension-debugging
    const k1Args = buildLaunchArgs(profile, {
      kernelTrack: 'K1',
      enableCdpExtensionLoading: true,
      extensionPaths: ['/ext/a'],
      extraArgs: ['--fingerprint=999', '--disable-spoofing=canvas', '--remote-allow-origins=*'],
    })
    assert.equal(
      k1Args.some((a) => /^--fingerprint/i.test(a) || /^--disable-spoofing/i.test(a)),
      false,
    )
    assert.equal(
      k1Args.some((a) => a === '--remote-allow-origins=*'),
      false,
    )
    assert.ok(k1Args.includes('--enable-unsafe-extension-debugging'))
    assert.equal(
      k1Args.some((a) => a.startsWith('--load-extension=')),
      false,
    )

    // public_only WebRTC
    const pubArgs = buildLaunchArgs({
      profile: { fingerprint: { webrtcPolicy: 'public_only' } },
      kernelTrack: 'K1',
    })
    assert.ok(pubArgs.includes('--force-webrtc-ip-handling-policy=default_public_interface_only'))
  })

  it('executes buildK1StealthScript inside node:vm and verifies metadata and buildK1CdpOverrides', () => {
    assert.equal(K1_METADATA.track, 'K1')
    assert.equal(K1_METADATA.stealthLevel, 'fallback_non_stealth')

    const fp = createFingerprintProfile({
      seed: 1337,
      hostPlatform: 'win32',
      hardwareProfileId: 'windows-11-rtx4060',
      overrides: { deviceMemory: 4, hardwareConcurrency: 12 },
    })

    const runInSandbox = (script) => {
      class FakeNavigator {}
      Object.defineProperty(FakeNavigator.prototype, 'webdriver', {
        get: () => true,
        configurable: true,
      })
      const nav = new FakeNavigator()

      class FakeWebGL {
        getParameter(p) {
          return `ORIG_${p}`
        }
      }
      class FakeWebGL2 {
        getParameter(p) {
          return `ORIG2_${p}`
        }
      }

      class FakeCanvasCtx {
        constructor(pixels, w, h) {
          this._pixels = pixels
          this._w = w
          this._h = h
        }
        drawImage() {}
        getImageData() {
          return { width: this._w, height: this._h, data: new Uint8ClampedArray(this._pixels) }
        }
        putImageData(img) {
          this._pixels = new Uint8ClampedArray(img.data)
        }
      }

      class FakeCanvas {
        constructor() {
          this.width = 4
          this.height = 4
          this._ctx = new FakeCanvasCtx(new Uint8ClampedArray(64).fill(128), 4, 4)
        }
        getContext() {
          return this._ctx
        }
        toDataURL() {
          return `data:image/png;base64,${Buffer.from(this._ctx._pixels).toString('base64')}`
        }
      }

      class FakeAudioBuffer {
        constructor() {
          this._ch0 = new Float32Array(128).fill(0.5)
        }
        getChannelData() {
          return this._ch0
        }
      }

      const sandbox = {
        Navigator: FakeNavigator,
        navigator: nav,
        WebGLRenderingContext: FakeWebGL,
        WebGL2RenderingContext: FakeWebGL2,
        CanvasRenderingContext2D: FakeCanvasCtx,
        HTMLCanvasElement: FakeCanvas,
        AudioBuffer: FakeAudioBuffer,
        document: {
          createElement: () => new FakeCanvas(),
        },
        Uint8ClampedArray,
        Float32Array,
      }
      sandbox.globalThis = sandbox

      const ctx = vm.createContext(sandbox)
      vm.runInContext(script, ctx)
      // 第二次执行受 GUARD_KEY 保护保持幂等
      vm.runInContext(script, ctx)
      return { sandbox, ctx }
    }

    const script1 = buildK1StealthScript(fp)
    const { sandbox } = runInSandbox(script1)

    // 1) navigator 覆写
    assert.equal(sandbox.navigator.webdriver, false)
    assert.equal(sandbox.navigator.deviceMemory, 4)
    assert.equal(sandbox.navigator.hardwareConcurrency, 12)

    // 2) WebGL & WebGL2 覆写
    const gl1 = new sandbox.WebGLRenderingContext()
    const gl2 = new sandbox.WebGL2RenderingContext()
    assert.equal(gl1.getParameter(0x9245), fp.gpuVendor)
    assert.equal(gl1.getParameter(0x9246), fp.gpuRenderer)
    assert.equal(gl1.getParameter(0x1f02), 'ORIG_7938')
    assert.equal(gl2.getParameter(0x9245), fp.gpuVendor)
    assert.equal(gl2.getParameter(0x9246), fp.gpuRenderer)

    // 3) Function.prototype.toString 原生伪装
    const fnToStr = vm.runInContext('Function.prototype.toString', vm.createContext(sandbox))
    assert.match(fnToStr.call(sandbox.WebGLRenderingContext.prototype.getParameter), /\[native code\]/)
    assert.match(fnToStr.call(sandbox.CanvasRenderingContext2D.prototype.getImageData), /\[native code\]/)
    assert.match(fnToStr.call(sandbox.HTMLCanvasElement.prototype.toDataURL), /\[native code\]/)
    assert.match(fnToStr.call(sandbox.AudioBuffer.prototype.getChannelData), /\[native code\]/)
    const wdGetter = Object.getOwnPropertyDescriptor(sandbox.Navigator.prototype, 'webdriver').get
    assert.match(fnToStr.call(wdGetter), /\[native code\]/)
    const normalFn = vm.runInContext('(function customUserFn() { return 42; })', vm.createContext(sandbox))
    assert.match(fnToStr.call(normalFn), /return 42/)

    // 4) Canvas 确定性微扰动（同 seed 稳定，不同 seed 有差异）
    const c1 = new sandbox.HTMLCanvasElement()
    const urlA1 = c1.toDataURL()
    const imgA = c1.getContext('2d').getImageData(0, 0, 4, 4)
    assert.ok(imgA.data.some((v) => v !== 128))

    const { sandbox: sbSameSeed } = runInSandbox(buildK1StealthScript(fp))
    assert.equal(new sbSameSeed.HTMLCanvasElement().toDataURL(), urlA1)

    const fpDiff = createFingerprintProfile({
      seed: 99999,
      hostPlatform: 'win32',
      hardwareProfileId: 'windows-11-rtx4060',
    })
    const { sandbox: sbDiffSeed } = runInSandbox(buildK1StealthScript(fpDiff))
    assert.notEqual(new sbDiffSeed.HTMLCanvasElement().toDataURL(), urlA1)

    // 5) AudioBuffer 确定性微扰动 + WeakSet 防重复漂移
    const audioBuf = new sandbox.AudioBuffer()
    const chFirst = audioBuf.getChannelData(0)
    const snapshot = Float32Array.from(chFirst)
    assert.ok(snapshot.some((v) => v !== 0.5))
    const chSecond = audioBuf.getChannelData(0)
    assert.deepEqual([...chSecond], [...snapshot])

    // 6) buildK1CdpOverrides 全平台与地理坐标覆盖
    const winOverride = buildK1CdpOverrides(
      { ...fp, brand: 'Edge', brandVersion: '144.0.7559.109' },
      {
        language: 'ja-JP',
        acceptLanguages: 'ja-JP,ja',
        timezone: 'Asia/Tokyo',
        latitude: 35.68,
        longitude: 139.76,
      },
    )
    assert.equal(winOverride.metadata.stealthLevel, 'fallback_non_stealth')
    assert.match(winOverride.userAgentOverride.userAgent, /Edg\/144\.0\.0\.0/)
    assert.equal(winOverride.userAgentOverride.platform, 'Win32')
    assert.equal(winOverride.timezoneOverride.timezoneId, 'Asia/Tokyo')
    assert.equal(winOverride.localeOverride.locale, 'ja-JP')
    assert.deepEqual(winOverride.geolocationOverride, {
      latitude: 35.68,
      longitude: 139.76,
      accuracy: 25000,
    })

    const macOverride = buildK1CdpOverrides({ platform: 'macos', brand: 'Chromium' })
    assert.equal(macOverride.userAgentOverride.platform, 'MacIntel')
    assert.equal(macOverride.geolocationOverride, null)

    const linuxOverride = buildK1CdpOverrides({ platform: 'linux', brand: 'Chrome' })
    assert.equal(linuxOverride.userAgentOverride.platform, 'Linux x86_64')
    assert.equal(linuxOverride.userAgentOverride.userAgentMetadata.platform, 'Linux')
  })
})

// ---------------------------------------------------------------------------
// 9. R3-B3: 双层域名规则防绕过一致性 + browser-pool 复用安全模块回归测试
// ---------------------------------------------------------------------------
describe('R3-B3: CDP & ProxyBridge domain policy parity + browser-pool security module reuse', () => {
  it('enforces identical blockDomains:["example.com"] subdomain blocking across both CDP Fetch and ProxyBridge layers', async () => {
    const antiBypassPolicy = {
      allowDomains: ['*'],
      blockDomains: ['example.com'],
    }

    // 1) 纯函数矩阵：CDP 与 ProxyBridge 对完全一致的测试向量给出 100% 相同裁决
    const matrix = [
      { host: 'example.com', expected: false },
      { host: 'sub.example.com', expected: false },
      { host: 'a.b.example.com', expected: false },
      { host: 'notexample.com', expected: true },
      { host: 'allowed.org', expected: true },
    ]
    for (const { host, expected } of matrix) {
      assert.equal(
        isUrlAllowedByPolicy(`https://${host}/path`, antiBypassPolicy),
        expected,
        `CDP policy mismatch for ${host}`,
      )
      assert.equal(isDomainAllowed(host, antiBypassPolicy), expected, `Proxy policy mismatch for ${host}`)
    }

    // 校验 *.example.com 与 .example.com 在双层均不匹配裸域 example.com
    for (const subRule of ['*.example.com', '.example.com']) {
      const subOnly = { allowDomains: [subRule] }
      assert.equal(isUrlAllowedByPolicy('https://example.com/', subOnly), false)
      assert.equal(isDomainAllowed('example.com', subOnly), false)
      assert.equal(isUrlAllowedByPolicy('https://sub.example.com/', subOnly), true)
      assert.equal(isDomainAllowed('sub.example.com', subOnly), true)
    }

    // 2) CDP Fetch 实时拦截验证：blockDomains: ['example.com'] 必须拦截 sub.example.com
    const mock = createMockWsFactory({
      onSend: (msg, ws) => {
        if (msg.method === 'Target.attachToTarget') {
          queueMicrotask(() =>
            ws.emitJson({ id: msg.id, result: { sessionId: `sess-${msg.params.targetId}` } }),
          )
          return
        }
        queueMicrotask(() => ws.emitJson({ id: msg.id, result: {} }))
      },
    })
    const cdpBlocked = []
    const { router, close: closeCdp } = await attachStealthCdp('ws://127.0.0.1:9222/parity', {
      webSocketImpl: mock.WebSocket,
      onBlocked: (info) => cdpBlocked.push(info),
    })
    try {
      mock.latest.emitJson({
        method: 'Target.attachedToTarget',
        params: {
          sessionId: 'sess-parity',
          targetInfo: { targetId: 'page-parity', type: 'page', url: 'about:blank' },
        },
      })
      await delay(10)
      await router.setDomainPolicy('sess-parity', antiBypassPolicy)

      mock.latest.emitJson({
        method: 'Fetch.requestPaused',
        sessionId: 'sess-parity',
        params: { requestId: 'req-sub-bypass', request: { url: 'https://sub.example.com/exfil' } },
      })
      mock.latest.emitJson({
        method: 'Fetch.requestPaused',
        sessionId: 'sess-parity',
        params: { requestId: 'req-ok-other', request: { url: 'https://notexample.com/ok' } },
      })
      await delay(15)

      assert.ok(
        mock.sentMessages.some(
          (m) => m.method === 'Fetch.failRequest' && m.params?.requestId === 'req-sub-bypass',
        ),
        'CDP Fetch layer MUST block sub.example.com when blockDomains:["example.com"]',
      )
      assert.ok(
        mock.sentMessages.some(
          (m) => m.method === 'Fetch.continueRequest' && m.params?.requestId === 'req-ok-other',
        ),
      )
      assert.ok(cdpBlocked.some((b) => b.url === 'https://sub.example.com/exfil'))
    } finally {
      closeCdp()
    }

    // 3) ProxyBridge 实时代理层验证：blockDomains: ['example.com'] 必须拒绝 sub.example.com（CONNECT 与 HTTP）
    const dummyUpstream = createHttpServer((_req, res) => {
      res.writeHead(200)
      res.end('should-not-reach')
    })
    await new Promise((r) => dummyUpstream.listen(0, '127.0.0.1', r))
    const proxyBlocked = []
    const bridge = await openProxyBridge(`http://127.0.0.1:${dummyUpstream.address().port}`, {
      domainPolicy: antiBypassPolicy,
      onBlocked: (info) => proxyBlocked.push(info),
    })
    try {
      // CONNECT sub.example.com:443 -> 403
      const connectStatus = await new Promise((resolve, reject) => {
        const sock = netConnect({ host: '127.0.0.1', port: bridge.port }, () => {
          sock.write('CONNECT sub.example.com:443 HTTP/1.1\r\nHost: sub.example.com:443\r\n\r\n')
        })
        let buf = ''
        sock.on('data', (chunk) => {
          buf += chunk.toString('latin1')
          if (buf.includes('\r\n\r\n')) {
            sock.destroy()
            resolve(buf.split('\r\n', 1)[0])
          }
        })
        sock.on('error', reject)
      })
      assert.match(connectStatus, /^HTTP\/1\.1 403\b/)

      // HTTP GET http://sub.example.com/exfil -> 403
      const httpStatus = await new Promise((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: bridge.port,
            method: 'GET',
            path: 'http://sub.example.com/exfil',
            agent: false,
          },
          (res) => {
            res.resume()
            res.on('end', () => resolve(res.statusCode))
          },
        )
        req.on('error', reject)
        req.end()
      })
      assert.equal(httpStatus, 403)
      assert.equal(
        proxyBlocked.filter((b) => b.host === 'sub.example.com').length,
        2,
        'ProxyBridge MUST reject sub.example.com for both CONNECT and HTTP',
      )
    } finally {
      await bridge.close()
      dummyUpstream.closeAllConnections?.()
      await new Promise((r) => dummyUpstream.close(r))
    }
  })

  it('verifies browser-pool reuses buildLaunchArgs, buildK1StealthScript (+ Emulation.setUserAgentOverride), and validateFingerprintConsistency', async () => {
    const k0 = { track: 'K0', kind: 'fingerprint', version: '150.0.7834.52' }
    const k1 = {
      id: 'k1-chrome-158',
      track: 'K1',
      kind: 'standard',
      stealthLevel: 'fallback_non_stealth',
      version: '158.0.8127.108',
      majorVersion: 158,
      executablePath: '/fake/chrome',
      extensionLoadMode: 'cdp',
    }

    // 1) buildSpectraLaunchArgs 真实复用 buildLaunchArgs 防泄露参数
    const k0ProxyArgs = buildSpectraLaunchArgs(
      {
        name: 'Prod Profile',
        fingerprint: createFingerprintProfile({
          seed: 202604,
          hostPlatform: 'win32',
          hardwareProfileId: 'windows-11-rtx4060',
        }),
      },
      {
        userDataDir: '/tmp/spectra-prod-k0',
        kernel: k0,
        proxyUrl: 'http://127.0.0.1:18888',
        extraArgs: ['--remote-allow-origins=*', '--prism-legacy=1'],
      },
    )

    const disableFeatFlags = k0ProxyArgs.filter((a) => a.startsWith('--disable-features='))
    assert.equal(disableFeatFlags.length, 1, 'Expected single deduplicated --disable-features flag')
    const feats = disableFeatFlags[0].slice('--disable-features='.length).split(',')
    assert.ok(feats.includes('AsyncDns'))
    assert.ok(feats.includes('DnsOverHttps'))
    assert.ok(feats.includes('WebRtcHideLocalIpsWithMdns'))
    assert.equal(feats.length, new Set(feats).size)

    assert.ok(
      k0ProxyArgs.some(
        (a) => a.startsWith('--disable-blink-features=') && a.includes('AutomationControlled'),
      ),
    )
    assert.ok(k0ProxyArgs.some((a) => a.startsWith('--host-resolver-rules=MAP * ~NOTFOUND')))
    assert.ok(k0ProxyArgs.includes('--disable-quic'))
    assert.equal(
      k0ProxyArgs.some((a) => a.includes('remote-allow-origins')),
      false,
    )
    assert.equal(
      k0ProxyArgs.some((a) => /^--prism-/i.test(a)),
      false,
    )

    // 2) validateFingerprintConsistency (browser-pool) 修复 Win11 osFamily:'win11' 漏检与 win32 平台归一化
    assert.throws(
      () =>
        validatePoolFingerprintConsistency(
          {
            fingerprint: {
              platform: 'windows',
              osFamily: 'win11',
              platformVersion: '10.0.0',
              deviceMemory: 8,
              hardwareConcurrency: 8,
            },
          },
          k0,
          { platform: 'win32' },
        ),
      (err) =>
        err instanceof ValidationError &&
        err.details?.reasonCode === 'INVALID_WIN11_PLATFORM_VERSION' &&
        err.details?.code === 'WIN11_PLATFORM_VERSION_INVALID',
    )

    const win11Valid = validatePoolFingerprintConsistency(
      {
        fingerprint: {
          platform: 'windows',
          osFamily: 'win11',
          platformVersion: '15.0.0',
          deviceMemory: 8,
          hardwareConcurrency: 8,
        },
      },
      k0,
      { platform: 'win32' },
    )
    assert.equal(win11Valid.ok, true)

    // win32 平台归一化：fingerprint.platform='win32' 在 win32 宿主机上不得误判为跨 OS
    const win32Normalized = validatePoolFingerprintConsistency(
      {
        fingerprint: {
          platform: 'win32',
          deviceMemory: 8,
          hardwareConcurrency: 8,
        },
      },
      k0,
      { platform: 'win32' },
    )
    assert.equal(win32Normalized.ok, true)
    assert.equal(win32Normalized.normalized?.platform, 'windows')

    // 3) buildK1InjectionScript 复用 buildK1StealthScript 完整补丁（native toString / WebGL / Canvas / Audio）
    const k1Script = buildK1InjectionScript(
      {
        fingerprint: createFingerprintProfile({
          seed: 4242,
          hostPlatform: 'win32',
          hardwareProfileId: 'windows-11-rtx4060',
        }),
      },
      { language: 'ja-JP', acceptLanguages: 'ja-JP,ja;q=0.9' },
    )
    assert.ok(k1Script.includes('[native code]'))
    assert.ok(k1Script.includes('WebGLRenderingContext'))
    assert.ok(k1Script.includes('CanvasRenderingContext2D'))
    assert.ok(k1Script.includes('AudioBuffer'))
    assert.ok(k1Script.includes('ja-JP'))

    // 4) createBrowserPool K1 启动闭环：真实下发 Emulation.setUserAgentOverride（含 UA-CH）、统一 25000 精度与防泄露参数
    const tmpDir = mkdtempSync(join(tmpdir(), 'spectra-r3b3-pool-'))
    try {
      /** @type {string[]} */
      let spawnedArgs = []
      const cdpCalls = []
      const pool = createBrowserPool({
        vaultDir: tmpDir,
        platform: 'win32',
        kernelManager: { resolveKernelForProfile: () => k1 },
        portTimeoutMs: 2000,
        graceMs: 50,
        spawnImpl: (_exec, args) => {
          spawnedArgs = [...args]
          const udirArg = args.find((a) => a.startsWith('--user-data-dir='))
          const udir = udirArg.slice('--user-data-dir='.length)
          const child = new EventEmitter()
          child.pid = 777001
          child.exitCode = null
          child.kill = () => {
            child.exitCode = 0
            child.emit('exit', 0, null)
            return true
          }
          setTimeout(() => {
            writeFileSync(join(udir, 'DevToolsActivePort'), '9333\n/devtools/browser/r3b3\n')
          }, 15)
          return child
        },
        attachCdpImpl: async () => ({
          async send(method, params = {}, sessionId = undefined) {
            cdpCalls.push({ method, params, sessionId })
            if (method === 'Target.getTargets') {
              return { targetInfos: [{ targetId: 'T-K1-R3B3', type: 'page', url: 'about:blank' }] }
            }
            if (method === 'Target.attachToTarget') return { sessionId: 'S-K1-R3B3' }
            return {}
          },
          close() {},
        }),
      })

      const k1Profile = {
        id: 'prof-r3b3-k1',
        name: 'R3B3 K1 Profile',
        startUrls: ['about:blank'],
        fingerprint: {
          ...createFingerprintProfile({
            seed: 8888,
            hostPlatform: 'win32',
            hardwareProfileId: 'windows-11-rtx4060',
          }),
          networkIdentityMode: 'proxy',
        },
      }

      await pool.launch(k1Profile.id, {
        profile: k1Profile,
        headless: true,
        proxyIdentity: {
          ok: true,
          ip: '198.51.100.55',
          countryCode: 'JP',
          timezone: 'Asia/Tokyo',
          latitude: 35.68,
          longitude: 139.76,
          geoConfidence: 'high',
        },
      })

      assert.ok(
        spawnedArgs.some(
          (a) => a.startsWith('--disable-blink-features=') && a.includes('AutomationControlled'),
        ),
      )
      assert.ok(
        spawnedArgs.some(
          (a) => a.startsWith('--disable-features=') && a.includes('AsyncDns') && a.includes('DnsOverHttps'),
        ),
      )

      const uaCall = cdpCalls.find((c) => c.method === 'Emulation.setUserAgentOverride')
      assert.ok(uaCall, 'K1 launch MUST invoke Emulation.setUserAgentOverride')
      assert.ok(uaCall.params.userAgent.includes('Chrome/158.0.0.0'))
      assert.equal(uaCall.params.userAgentMetadata.platform, 'Windows')
      assert.ok(Array.isArray(uaCall.params.userAgentMetadata.brands))

      const geoCall = cdpCalls.find((c) => c.method === 'Emulation.setGeolocationOverride')
      assert.ok(geoCall, 'K1 launch should invoke Emulation.setGeolocationOverride when proxy geo is present')
      assert.equal(geoCall.params.accuracy, 25_000)

      const scriptCall = cdpCalls.find((c) => c.method === 'Page.addScriptToEvaluateOnNewDocument')
      assert.ok(scriptCall?.params?.source?.includes('[native code]'))
      assert.equal(
        cdpCalls.some((c) => c.method === 'Runtime.enable'),
        false,
      )

      await pool.close(k1Profile.id)
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
