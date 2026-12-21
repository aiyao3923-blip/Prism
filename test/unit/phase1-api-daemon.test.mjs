import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createEventBus } from '../../packages/api/event-bus.mjs'
import { createRateLimiter } from '../../packages/api/rate-limiter.mjs'
import { createApiServer, createRouter } from '../../packages/api/server.mjs'
import { resolveIpcPath } from '../../packages/core/paths.mjs'
import { createDaemonClient, readDaemonState } from '../../packages/daemon/client.mjs'
import { startDaemon } from '../../packages/daemon/index.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'

function makeTempDir(prefix = 'spectra-p1-unit-') {
  return mkdtempSync(join(tmpdir(), prefix))
}

async function safeRemoveDir(dirPath) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      rmSync(dirPath, { recursive: true, force: true })
      return
    } catch {
      await new Promise((r) => setTimeout(r, 40 * (attempt + 1)))
    }
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Low-level HTTP helper supporting custom Host/Origin headers, Keep-Alive agent, and chunked bodies.
 */
function rawHttpRequest({
  port,
  host = '127.0.0.1',
  method = 'GET',
  path = '/',
  headers = {},
  body = null,
  agent = undefined,
}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: host,
        port,
        method,
        path,
        headers,
        agent,
      },
      (res) => {
        const chunks = []
        res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)))
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          let json = null
          try {
            json = text ? JSON.parse(text) : null
          } catch {
            json = null
          }
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            text,
            json,
          })
        })
      },
    )
    req.on('error', reject)
    if (body !== null && body !== undefined) {
      req.write(body)
    }
    req.end()
  })
}

/**
 * Create a lightweight fake HTTP IncomingMessage/ServerResponse pair for direct EventBus unit tests.
 */
function createMockSsePair({ headers = {}, writableLength = 0 } = {}) {
  const req = new EventEmitter()
  req.headers = headers
  req.complete = true
  req.setTimeout = () => {}
  req.resume = () => {}
  req.socket = { setTimeout: () => {} }

  const res = new EventEmitter()
  res.statusCode = null
  res.headers = {}
  res.chunks = []
  res.destroyed = false
  res.writableEnded = false
  res.writableLength = writableLength
  res.setTimeout = () => {}
  res.flushHeaders = () => {}
  res.writeHead = (code, hdrs = {}) => {
    res.statusCode = code
    res.headers = { ...hdrs }
  }
  res.write = (chunk) => {
    res.chunks.push(String(chunk))
    return true
  }
  res.end = (chunk) => {
    if (chunk !== undefined) res.chunks.push(String(chunk))
    res.writableEnded = true
    res.emit('close')
  }
  res.destroy = () => {
    res.destroyed = true
    res.emit('close')
  }

  return { req, res }
}

/**
 * Parse raw SSE text into structured frame objects.
 */
function parseSseFrames(rawText) {
  const frames = []
  const blocks = rawText.split('\n\n').filter((b) => b.trim().length > 0)
  for (const block of blocks) {
    const lines = block.split('\n')
    let id = null
    let event = null
    const dataLines = []
    const comments = []
    for (const line of lines) {
      if (line.startsWith(':')) {
        comments.push(line.slice(1).trim())
      } else if (line.startsWith('id:')) {
        id = line.slice(3).trim()
      } else if (line.startsWith('event:')) {
        event = line.slice(6).trim()
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trim())
      }
    }
    if (event || dataLines.length > 0) {
      const rawData = dataLines.join('\n')
      let data = rawData
      try {
        data = JSON.parse(rawData)
      } catch {
        // keep string
      }
      frames.push({ id, event, data })
    } else if (comments.length > 0) {
      frames.push({ comment: comments.join('\n') })
    }
  }
  return frames
}

// ============================================================================
// 1. packages/api/rate-limiter.mjs
// ============================================================================
describe('L1: packages/api/rate-limiter.mjs', () => {
  it('strictly isolates unauth and auth buckets, enforces token refill, retryAfterSec, and idle cleanup', () => {
    let nowMs = 1_700_000_000_000
    const limiter = createRateLimiter({
      defaultPerMin: 60,
      burst: 3,
      unauthPerMin: 60,
      unauthBurst: 2,
      cleanupIntervalMs: 0,
      idleTtlMs: 10_000,
      now: () => nowMs,
    })

    try {
      // Exhaust unauth bucket completely (burst=2)
      const u1 = limiter.consumeUnauth('http:127.0.0.1')
      const u2 = limiter.consumeUnauth('http:127.0.0.1')
      const u3 = limiter.consumeUnauth('http:127.0.0.1')

      assert.equal(u1.allowed, true)
      assert.equal(u1.remaining, 1)
      assert.equal(u1.retryAfterSec, 0)
      assert.equal(u2.allowed, true)
      assert.equal(u2.remaining, 0)
      assert.equal(u3.allowed, false)
      assert.equal(u3.remaining, 0)
      assert.ok(u3.retryAfterSec >= 1, 'denied request must report retryAfterSec >= 1')
      assert.ok(u3.resetEpochSec >= Math.ceil(nowMs / 1000))

      // Authenticated bucket with same or different key MUST remain completely unaffected
      const a1 = limiter.consumeAuth('http:127.0.0.1')
      const a2 = limiter.consumeAuth('read:principal-1:sess-a')
      assert.equal(a1.allowed, true)
      assert.equal(a1.remaining, 2)
      assert.equal(a2.allowed, true)
      assert.equal(a2.remaining, 2)

      // Custom per-caller limit/burst override on consumeAuth
      const custom1 = limiter.consumeAuth('write:custom:s1', { limitPerMin: 30, burst: 1 })
      const custom2 = limiter.consumeAuth('write:custom:s1', { limitPerMin: 30, burst: 1 })
      assert.equal(custom1.allowed, true)
      assert.equal(custom1.limit, 30)
      assert.equal(custom2.allowed, false)
      assert.equal(custom2.retryAfterSec, 2) // 30/min = 0.5/sec => 2s for 1 token

      // Advance clock by 1000ms => 60/min refills 1 token for unauth bucket
      nowMs += 1000
      const u4 = limiter.consumeUnauth('http:127.0.0.1')
      assert.equal(u4.allowed, true)
      assert.equal(u4.remaining, 0)

      // Check stats before cleanup
      const beforeCleanup = limiter.stats()
      assert.equal(beforeCleanup.unauthBucketCount, 1)
      assert.equal(beforeCleanup.authBucketCount, 3)

      // Advance time by 11s (> idleTtlMs=10s) and touch only one auth bucket
      nowMs += 11_000
      limiter.consumeAuth('read:principal-1:sess-a')
      const removed = limiter.cleanup()
      assert.equal(removed, 3, 'should remove 1 idle unauth + 2 idle auth buckets')
      assert.equal(limiter.stats().unauthBucketCount, 0)
      assert.equal(limiter.stats().authBucketCount, 1)

      // reset() clears all buckets
      limiter.reset()
      assert.equal(limiter.stats().authBucketCount, 0)
    } finally {
      limiter.close()
    }
  })
})

// ============================================================================
// 2. packages/api/event-bus.mjs
// ============================================================================
describe('L1: packages/api/event-bus.mjs', () => {
  it('increments seq, filters topics (exact & prefix wildcard), and handles Last-Event-ID replay & resync', () => {
    const bus = createEventBus({
      bufferSize: 4,
      metricsIntervalMs: 500,
      heartbeatIntervalMs: 60_000,
    })

    try {
      const e1 = bus.emit('profiles.created', { profileId: 'p1' })
      const e2 = bus.emit('profiles.updated', { profileId: 'p1' })
      const e3 = bus.emit('audit.recorded', { seq: 1 })
      assert.equal(e1.seq, 1)
      assert.equal(e2.seq, 2)
      assert.equal(e3.seq, 3)
      assert.equal(bus.eventSeq, 3)

      // Live topic filtering with prefix wildcard 'profiles.*'
      const subA = createMockSsePair()
      const handleA = bus.subscribe(subA.req, subA.res, { topics: 'profiles.*' })
      assert.ok(handleA)
      assert.equal(bus.subscriberCount, 1)
      bus.emit('profiles.deleted', { profileId: 'p1' }) // seq 4 - matches
      bus.emit('system.notice', { ok: true }) // seq 5 - filtered out

      const framesA = parseSseFrames(subA.res.chunks.join(''))
      const eventNamesA = framesA.filter((f) => f.event).map((f) => f.event)
      assert.deepEqual(eventNamesA, ['profiles.deleted'])
      handleA.close()
      assert.equal(bus.subscriberCount, 0)

      // Ring buffer now holds seq 2, 3, 4, 5 (bufferSize = 4)
      assert.equal(bus.getStats().bufferedCount, 4)

      // Last-Event-ID = 2 -> replays seq 3, 4, 5 (filtered by topics)
      const subReplay = createMockSsePair({ headers: { 'last-event-id': '2' } })
      const handleReplay = bus.subscribe(subReplay.req, subReplay.res, {
        topics: ['audit.recorded', 'profiles.*'],
      })
      const replayFrames = parseSseFrames(subReplay.res.chunks.join('')).filter((f) => f.event)
      assert.deepEqual(
        replayFrames.map((f) => [f.id, f.event]),
        [
          ['3', 'audit.recorded'],
          ['4', 'profiles.deleted'],
        ],
      )
      handleReplay.close()

      // Last-Event-ID = 0 -> older than oldestSeq-1 (2-1=1) => buffer_overflow resync
      const subOverflow = createMockSsePair()
      const handleOverflow = bus.subscribe(subOverflow.req, subOverflow.res, { lastEventId: '0' })
      const overflowFrames = parseSseFrames(subOverflow.res.chunks.join('')).filter((f) => f.event)
      assert.equal(overflowFrames.length, 1)
      assert.equal(overflowFrames[0].event, 'system.resync_required')
      assert.equal(overflowFrames[0].data.reason, 'buffer_overflow')
      handleOverflow.close()

      // Last-Event-ID > currentSeq => sequence_reset resync
      const subFuture = createMockSsePair()
      const handleFuture = bus.subscribe(subFuture.req, subFuture.res, { lastEventId: '999' })
      const futureFrames = parseSseFrames(subFuture.res.chunks.join('')).filter((f) => f.event)
      assert.equal(futureFrames[0].event, 'system.resync_required')
      assert.equal(futureFrames[0].data.reason, 'sequence_reset')
      handleFuture.close()

      // Invalid Last-Event-ID => invalid_last_event_id resync
      const subInvalid = createMockSsePair()
      const handleInvalid = bus.subscribe(subInvalid.req, subInvalid.res, { lastEventId: 'not-a-num' })
      const invalidFrames = parseSseFrames(subInvalid.res.chunks.join('')).filter((f) => f.event)
      assert.equal(invalidFrames[0].event, 'system.resync_required')
      assert.equal(invalidFrames[0].data.reason, 'invalid_last_event_id')
      handleInvalid.close()
    } finally {
      bus.closeAll()
    }
  })

  it('coalesces emitMetric over 500ms into profiles.traffic_batch, drops slow consumers, and broadcasts shutting_down', async () => {
    const bus = createEventBus({
      bufferSize: 100,
      metricsIntervalMs: 500,
      heartbeatIntervalMs: 120,
      maxWritableBytes: 2048,
    })

    try {
      const fastSub = createMockSsePair()
      bus.subscribe(fastSub.req, fastSub.res)

      // Empty flush returns null
      assert.equal(bus.flushMetrics(), null)

      // Emit many metric deltas across two profiles within <50ms
      for (let i = 0; i < 20; i += 1) {
        bus.emitMetric('prof-1', { bytesIn: 100, bytesOut: 50, status: i === 19 ? 'active' : 'busy' })
      }
      bus.emitMetric('prof-2', { bytesIn: 700, status: 'idle' })

      // Wait ~650ms for the 500ms coalescing interval to flush once
      await sleep(650)

      const frames = parseSseFrames(fastSub.res.chunks.join(''))
      const batchFrames = frames.filter((f) => f.event === 'profiles.traffic_batch')
      assert.equal(batchFrames.length, 1, 'should coalesce into a single profiles.traffic_batch event')
      assert.equal(batchFrames[0].data.count, 2)
      const byId = new Map(batchFrames[0].data.items.map((item) => [item.profileId, item]))
      assert.equal(byId.get('prof-1').bytesIn, 2000)
      assert.equal(byId.get('prof-1').bytesOut, 1000)
      assert.equal(byId.get('prof-1').status, 'active')
      assert.equal(byId.get('prof-2').bytesIn, 700)

      // Verify heartbeat comments were emitted too
      assert.ok(
        frames.some((f) => typeof f.comment === 'string' && f.comment.startsWith('heartbeat')),
        'should emit SSE heartbeat comments',
      )

      // Slow consumer whose writableLength exceeds maxWritableBytes gets destroyed on next write
      const slowSub = createMockSsePair({ writableLength: 0 })
      bus.subscribe(slowSub.req, slowSub.res)
      assert.equal(bus.subscriberCount, 2)
      slowSub.res.writableLength = 4096 // > 2048
      bus.emit('profiles.updated', { profileId: 'prof-1' })
      assert.equal(slowSub.res.destroyed, true, 'slow consumer response must be destroyed')
      assert.equal(bus.subscriberCount, 1, 'slow consumer must be removed from subscribers')

      // closeAll broadcasts daemon.shutting_down and closes remaining subscribers
      bus.closeAll()
      assert.equal(bus.subscriberCount, 0)
      assert.equal(bus.getStats().closed, true)
      assert.equal(fastSub.res.writableEnded, true)
      const finalFrames = parseSseFrames(fastSub.res.chunks.join(''))
      assert.ok(
        finalFrames.some((f) => f.event === 'daemon.shutting_down'),
        'closeAll must broadcast daemon.shutting_down',
      )

      // Subscribing after closeAll yields 503 JSON
      const lateSub = createMockSsePair()
      const lateHandle = bus.subscribe(lateSub.req, lateSub.res)
      assert.equal(lateHandle, null)
      assert.equal(lateSub.res.statusCode, 503)
      const errBody = JSON.parse(lateSub.res.chunks.join(''))
      assert.equal(errBody.error.code, 'SERVICE_UNAVAILABLE')
    } finally {
      bus.closeAll()
    }
  })
})

// ============================================================================
// 3. packages/api/server.mjs & routes/{health,events,profiles,audit}.mjs
// ============================================================================
describe('L1: packages/api/server.mjs & routes/{health,events,profiles,audit}.mjs', () => {
  it('covers router static priority, dual-channel HTTP + IPC, full profiles CRUD, idempotency, audit, security guardrails, extraRoutes, and Keep-Alive stop()', async () => {
    // Quick router unit check for static-before-param specificity
    const r = createRouter()
    r.get('/v2/profiles/:id', () => 'param')
    r.get('/v2/profiles/export', () => 'static')
    assert.equal(r.match('GET', '/v2/profiles/export').route.pattern, '/v2/profiles/export')
    assert.equal(r.match('POST', '/v2/profiles/export').methodNotAllowed, true)

    const tmpDir = makeTempDir('spectra-api-srv-')
    const masterKey = randomBytes(32)
    const storage = openSpectraStorage({ dataDir: tmpDir, masterKey })
    const ipcPath = resolveIpcPath({ env: { ...process.env, SPECTRA_DATA_DIR: tmpDir } })
    mkdirSync(join(tmpDir, 'runtime'), { recursive: true })

    const controlToken = `ctrl_${randomBytes(16).toString('base64url')}`
    const ephemeralToken = `eph_${randomBytes(16).toString('base64url')}`
    const readTokenIssued = storage.apiTokens.create({
      name: 'reader-unit',
      scope: 'read',
      capabilities: ['read'],
    })
    const writeTokenIssued = storage.apiTokens.create({
      name: 'writer-unit',
      scope: 'write',
      capabilities: ['read', 'write'],
    })

    let emergencyStopped = false
    let shutdownCalledWith = null

    const apiServer = createApiServer({
      storage,
      controlToken,
      ephemeralToken,
      ipcPath,
      httpPort: 0,
      enableHttp: true,
      enableIpc: true,
      isEmergencyStopped: () => emergencyStopped,
      onShutdown: (opts) => {
        shutdownCalledWith = opts
      },
      registerExtraRoutes: (router) => {
        router.get('/v2/custom/ping', { scope: 'read' }, async () => ({ pong: true, extra: 'mounted' }))
      },
      shutdownDrainTimeoutMs: 500,
    })

    const keepAliveAgent = new http.Agent({ keepAlive: true, keepAliveMsecs: 30_000 })

    try {
      const listenInfo = await apiServer.start()
      assert.ok(listenInfo.httpPort > 0)
      assert.equal(listenInfo.ipcPath, ipcPath)
      const port = listenInfo.httpPort

      const apiCall = (method, path, { token = controlToken, body = undefined, headers = {} } = {}) => {
        const hdrs = {
          authorization: `Bearer ${token}`,
          ...headers,
        }
        let bodyStr = null
        if (body !== undefined) {
          bodyStr = typeof body === 'string' ? body : JSON.stringify(body)
          if (!hdrs['content-type']) hdrs['content-type'] = 'application/json'
          hdrs['content-length'] = String(Buffer.byteLength(bodyStr))
        }
        return rawHttpRequest({ port, method, path, headers: hdrs, body: bodyStr })
      }

      // ---- Health endpoints (HTTP + IPC) ----
      const liveHttp = await apiCall('GET', '/v2/health/live', { token: readTokenIssued.token })
      assert.equal(liveHttp.statusCode, 200)
      assert.equal(liveHttp.json.ok, true)
      assert.equal(liveHttp.json.data.status, 'live')
      assert.equal(liveHttp.json.data.protocolVersion, 2)
      assert.ok(liveHttp.headers['x-ratelimit-limit'])
      assert.ok(liveHttp.headers['x-request-id'])

      const readyHttp = await apiCall('GET', '/v2/health/ready', { token: readTokenIssued.token })
      assert.equal(readyHttp.statusCode, 200)
      assert.equal(readyHttp.json.data.ready, true)
      assert.equal(readyHttp.json.data.sqlite.ok, true)
      assert.equal(readyHttp.json.data.keyProvider.ready, true)

      const metricsHttp = await apiCall('GET', '/v2/health/metrics', { token: readTokenIssued.token })
      assert.equal(metricsHttp.statusCode, 200)
      assert.equal(typeof metricsHttp.json.data.memory.rss, 'number')
      assert.equal(metricsHttp.json.data.profiles.total, 0)

      // IPC channel check via createDaemonClient
      const ipcClient = createDaemonClient({ ipcPath, controlToken })
      const ipcLive = await ipcClient.checkLive()
      assert.equal(ipcLive.alive, true)
      assert.equal(ipcLive.status, 'live')

      // Custom extraRoutes check
      const customRes = await apiCall('GET', '/v2/custom/ping', { token: readTokenIssued.token })
      assert.equal(customRes.statusCode, 200)
      assert.deepEqual(customRes.json.data, { pong: true, extra: 'mounted' })

      // ---- Pre-Auth Guardrails: Origin 403, Host 403, URL > 4096 414 ----
      const originBlocked = await rawHttpRequest({
        port,
        method: 'GET',
        path: '/v2/health/live',
        headers: {
          origin: 'https://evil.attacker.example',
          authorization: `Bearer ${controlToken}`,
        },
      })
      assert.equal(originBlocked.statusCode, 403)
      assert.equal(originBlocked.json.error.code, 'FORBIDDEN')

      const hostBlocked = await rawHttpRequest({
        port,
        method: 'GET',
        path: '/v2/health/live',
        headers: {
          host: 'rebinding.attacker.example:1337',
          authorization: `Bearer ${controlToken}`,
        },
      })
      assert.equal(hostBlocked.statusCode, 403)
      assert.equal(hostBlocked.json.error.code, 'FORBIDDEN')

      const longUrlRes = await apiCall('GET', `/v2/profiles?q=${'a'.repeat(4200)}`)
      assert.equal(longUrlRes.statusCode, 414)
      assert.equal(longUrlRes.json.error.code, 'URI_TOO_LONG')

      // ---- AuthN / AuthZ ----
      const unauthRes = await rawHttpRequest({ port, method: 'GET', path: '/v2/profiles' })
      assert.equal(unauthRes.statusCode, 401)
      assert.equal(unauthRes.json.error.code, 'UNAUTHORIZED')

      const readWriteDenied = await apiCall('POST', '/v2/profiles', {
        token: readTokenIssued.token,
        body: { name: 'ShouldFail' },
      })
      assert.equal(readWriteDenied.statusCode, 403)
      assert.equal(readWriteDenied.json.error.code, 'FORBIDDEN')

      const ephShutdownDenied = await apiCall('POST', '/v2/daemon/shutdown', {
        token: ephemeralToken,
        body: { mode: 'graceful' },
      })
      assert.equal(ephShutdownDenied.statusCode, 403)

      // ---- Large Request Body 413 ----
      const hugePayload = JSON.stringify({ name: 'Big', note: 'x'.repeat(140 * 1024) })
      const tooLargeRes = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: hugePayload,
      })
      assert.equal(tooLargeRes.statusCode, 413)
      assert.equal(tooLargeRes.json.error.code, 'PAYLOAD_TOO_LARGE')

      // ---- 400 ValidationError & 405 Method Not Allowed & 404 NOT_FOUND (N13) ----
      const badJsonRes = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: '{invalid-json',
      })
      assert.equal(badJsonRes.statusCode, 400)
      assert.equal(badJsonRes.json.error.code, 'VALIDATION_ERROR')

      const badContentTypeRes = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: JSON.stringify({ name: 'test' }),
        headers: { 'content-type': 'text/plain' },
      })
      assert.equal(badContentTypeRes.statusCode, 400)

      const schemaFailRes = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: { name: 12345 }, // name must be string
      })
      assert.equal(schemaFailRes.statusCode, 400)
      assert.equal(schemaFailRes.json.error.code, 'VALIDATION_ERROR')

      const badQueryRes = await apiCall('GET', '/v2/profiles?limit=notanint')
      assert.equal(badQueryRes.statusCode, 400)

      const badIdemHeader = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: { name: 'BadIdem' },
        headers: { 'idempotency-key': 'invalid key with spaces!' },
      })
      assert.equal(badIdemHeader.statusCode, 400)

      const methodNotAllowed = await apiCall('PUT', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: { name: 'Nope' },
      })
      assert.equal(methodNotAllowed.statusCode, 405)
      assert.ok(methodNotAllowed.headers.allow)

      const missingProfileGet = await apiCall('GET', '/v2/profiles/non-existent-profile-id')
      assert.equal(missingProfileGet.statusCode, 404)
      assert.equal(missingProfileGet.json.error.code, 'NOT_FOUND')

      const missingProfilePatch = await apiCall('PATCH', '/v2/profiles/non-existent-profile-id', {
        body: { name: 'Ghost' },
      })
      assert.equal(missingProfilePatch.statusCode, 404)
      assert.equal(missingProfilePatch.json.error.code, 'NOT_FOUND')

      const missingProfileDelete = await apiCall('DELETE', '/v2/profiles/non-existent-profile-id')
      assert.equal(missingProfileDelete.statusCode, 404)
      assert.equal(missingProfileDelete.json.error.code, 'NOT_FOUND')

      const unknownRoute = await apiCall('GET', '/v2/does-not-exist')
      assert.equal(unknownRoute.statusCode, 404)
      assert.equal(unknownRoute.json.error.code, 'NOT_FOUND')

      // ---- Profiles Lifecycle: CRUD / Idempotency (N14) / Batch / SoftDelete / Restore / Purge / Export / Import ----
      const idemKey = 'create-prof-idem-001'
      const createPayload = {
        name: 'Alpha Profile',
        group: 'ops',
        tags: ['tier1', 'us'],
        favorite: true,
        proxy: {
          type: 'http',
          host: '10.0.0.5',
          port: 8080,
          username: 'proxyuser',
          password: 'UltraSecretUnitPassword!',
        },
      }

      const created1 = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: createPayload,
        headers: { 'idempotency-key': idemKey },
      })
      assert.equal(created1.statusCode, 201)
      assert.equal(created1.json.ok, true)
      assert.equal(created1.json.meta.idempotencyKey, idemKey)
      const alphaId = created1.json.data.id
      assert.ok(alphaId)
      assert.equal(created1.json.data.proxy.password, undefined)
      assert.equal(created1.json.data.proxy.hasAuth, true)

      // Replay with identical payload -> cached replay (same id, x-idempotent-replayed: true)
      const replayed = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: createPayload,
        headers: { 'idempotency-key': idemKey },
      })
      assert.equal(replayed.statusCode, 201)
      assert.equal(replayed.headers['x-idempotent-replayed'], 'true')
      assert.equal(replayed.json.data.id, alphaId)

      // Same Idempotency-Key with DIFFERENT payload -> 409 CONFLICT (fixes N14)
      const conflictRes = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: { ...createPayload, name: 'Different Name' },
        headers: { 'idempotency-key': idemKey },
      })
      assert.equal(conflictRes.statusCode, 409)
      assert.equal(conflictRes.json.error.code, 'CONFLICT')

      // GET /v2/profiles with filters
      const listed = await apiCall('GET', '/v2/profiles?group=ops&tag=tier1&favorite=true&q=Alpha')
      assert.equal(listed.statusCode, 200)
      assert.equal(listed.json.data.total, 1)
      assert.equal(listed.json.data.items[0].id, alphaId)

      // GET /v2/profiles/:id & PATCH /v2/profiles/:id
      const fetched = await apiCall('GET', `/v2/profiles/${alphaId}`)
      assert.equal(fetched.statusCode, 200)
      assert.equal(fetched.json.data.name, 'Alpha Profile')

      const updated = await apiCall('PATCH', `/v2/profiles/${alphaId}`, {
        token: writeTokenIssued.token,
        body: { name: 'Alpha Renamed', note: 'updated-note' },
      })
      assert.equal(updated.statusCode, 200)
      assert.equal(updated.json.data.name, 'Alpha Renamed')
      assert.equal(updated.json.data.note, 'updated-note')

      // Batch create
      const batchRes = await apiCall('POST', '/v2/profiles/batch', {
        token: writeTokenIssued.token,
        body: {
          profiles: [
            { name: 'Batch-1', group: 'batch' },
            { name: 'Batch-2', group: 'batch' },
          ],
        },
        headers: { 'idempotency-key': 'batch-idem-001' },
      })
      assert.equal(batchRes.statusCode, 201)
      assert.equal(batchRes.json.data.count, 2)
      const batchId1 = batchRes.json.data.items[0].id

      // SoftDelete -> hidden by default -> visible with includeDeleted=true -> Restore -> Purge
      const softDel = await apiCall('DELETE', `/v2/profiles/${batchId1}`, {
        token: writeTokenIssued.token,
      })
      assert.equal(softDel.statusCode, 200)
      assert.equal(softDel.json.data.soft, true)

      const afterSoftDelGet = await apiCall('GET', `/v2/profiles/${batchId1}`)
      assert.equal(afterSoftDelGet.statusCode, 404)

      const listWithDeleted = await apiCall('GET', '/v2/profiles?includeDeleted=true')
      assert.equal(listWithDeleted.json.data.total, 3)

      const restored = await apiCall('POST', `/v2/profiles/${batchId1}/restore`, {
        token: writeTokenIssued.token,
      })
      assert.equal(restored.statusCode, 200)
      assert.equal(restored.json.data.id, batchId1)
      assert.equal(restored.json.data.deletedAt, null)

      const purged = await apiCall('DELETE', `/v2/profiles/${batchId1}/purge`, {
        token: writeTokenIssued.token,
      })
      assert.equal(purged.statusCode, 200)
      assert.equal(purged.json.data.purged, true)

      const afterPurgeRestore = await apiCall('POST', `/v2/profiles/${batchId1}/restore`, {
        token: writeTokenIssued.token,
      })
      assert.equal(afterPurgeRestore.statusCode, 404)

      // Export & Import
      const secretExportDenied = await apiCall('POST', '/v2/profiles/export', {
        token: writeTokenIssued.token,
        body: { includeSecrets: true },
      })
      assert.equal(secretExportDenied.statusCode, 403)

      const exported = await apiCall('POST', '/v2/profiles/export', {
        token: writeTokenIssued.token,
        body: { profileIds: [alphaId] },
      })
      assert.equal(exported.statusCode, 200)
      assert.equal(exported.json.data.profiles.length, 1)
      assert.ok(!exported.text.includes('UltraSecretUnitPassword!'))

      const imported = await apiCall('POST', '/v2/profiles/import', {
        token: writeTokenIssued.token,
        body: exported.json.data,
      })
      assert.equal(imported.statusCode, 201)
      assert.equal(imported.json.data.importedCount, 1)
      assert.notEqual(imported.json.data.profiles[0].id, alphaId)

      // ---- Audit Routes: Query / Verify / Control Anchor Export ----
      const auditList = await apiCall('GET', '/v2/audit?category=profile&limit=20', {
        token: readTokenIssued.token,
      })
      assert.equal(auditList.statusCode, 200)
      assert.ok(auditList.json.data.items.length >= 4)

      const auditVerify = await apiCall('GET', '/v2/audit/verify', {
        token: readTokenIssued.token,
      })
      assert.equal(auditVerify.statusCode, 200)
      assert.equal(auditVerify.json.data.ok, true)

      const anchorDenied = await apiCall('POST', '/v2/audit/anchor', {
        token: writeTokenIssued.token,
      })
      assert.equal(anchorDenied.statusCode, 403)

      const anchorRes = await apiCall('POST', '/v2/audit/anchor', {
        token: controlToken,
      })
      assert.equal(anchorRes.statusCode, 200)
      assert.ok(anchorRes.json.data.anchor)
      assert.ok(anchorRes.json.data.snapshot.anchors.length >= 1)

      // ---- Emergency Stop Mode: rejects non-control writes with 503, allows reads & control ----
      emergencyStopped = true
      const blockedWrite = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: { name: 'BlockedDuringEstop' },
      })
      assert.equal(blockedWrite.statusCode, 503)
      assert.equal(blockedWrite.json.error.code, 'SERVICE_UNAVAILABLE')

      const allowedRead = await apiCall('GET', '/v2/profiles', {
        token: readTokenIssued.token,
      })
      assert.equal(allowedRead.statusCode, 200)

      const allowedControlAnchor = await apiCall('POST', '/v2/audit/anchor', {
        token: controlToken,
      })
      assert.equal(allowedControlAnchor.statusCode, 200)
      emergencyStopped = false

      // ---- SSE Route /v2/events over IPC ----
      const receivedEvents = []
      const sseSub = ipcClient.subscribeEvents({
        topics: 'profiles.*',
        onEvent: (ev) => receivedEvents.push(ev),
      })
      await sseSub.ready
      await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: { name: 'SseTrigger' },
      })
      await sleep(80)
      assert.ok(
        receivedEvents.some((ev) => ev.topic === 'profiles.created' && ev.data?.name === 'SseTrigger'),
        'IPC SSE subscriber should receive profiles.created',
      )
      sseSub.close()

      // ---- POST /v2/daemon/shutdown (control scope -> 202) ----
      const shutdownRes = await apiCall('POST', '/v2/daemon/shutdown', {
        token: controlToken,
        body: { mode: 'graceful', stopBrowsers: false, reason: 'unit_test' },
      })
      assert.equal(shutdownRes.statusCode, 202)
      assert.equal(shutdownRes.json.data.accepted, true)
      await sleep(50)
      assert.deepEqual(shutdownCalledWith, {
        mode: 'graceful',
        stopBrowsers: false,
        reason: 'unit_test',
      })

      // ---- Draining state returns 503 on ready and writes ----
      apiServer.setDraining(true)
      const readyDraining = await apiCall('GET', '/v2/health/ready')
      assert.equal(readyDraining.statusCode, 503)
      assert.equal(readyDraining.json.data.ready, false)
      assert.equal(readyDraining.json.data.draining, true)

      const writeDraining = await apiCall('POST', '/v2/profiles', {
        token: writeTokenIssued.token,
        body: { name: 'BlockedDraining' },
      })
      assert.equal(writeDraining.statusCode, 503)
      apiServer.setDraining(false)

      // ---- Active Keep-Alive socket must NOT make stop() hang ----
      const kaRes = await rawHttpRequest({
        port,
        method: 'GET',
        path: '/v2/health/live',
        headers: {
          authorization: `Bearer ${controlToken}`,
          connection: 'keep-alive',
        },
        agent: keepAliveAgent,
      })
      assert.equal(kaRes.statusCode, 200)

      const stopStart = Date.now()
      await apiServer.stop()
      const stopElapsed = Date.now() - stopStart
      assert.ok(stopElapsed < 2000, `stop() should not hang on keep-alive sockets (took ${stopElapsed}ms)`)
    } finally {
      keepAliveAgent.destroy()
      await apiServer.stop().catch(() => void 0)
      storage.close()
      await safeRemoveDir(tmpDir)
    }
  })
})

// ============================================================================
// 4. packages/daemon/index.mjs & packages/daemon/client.mjs
// ============================================================================
describe('L1: packages/daemon/index.mjs & packages/daemon/client.mjs', () => {
  it('starts daemon, writes daemon-state.json atomically, communicates over IPC client, detects single-instance, recovers stale lock, and cleans state/lock on 5-stage shutdown (N3)', async () => {
    const tmpDir = makeTempDir('spectra-daemon-unit-')
    const masterKey = randomBytes(32)
    let daemon = null

    try {
      // Pre-plant a stale lock file with a guaranteed dead PID to verify stale lock recovery
      const runtimeDir = join(tmpDir, 'runtime')
      mkdirSync(runtimeDir, { recursive: true })
      const staleLockPath = join(runtimeDir, 'daemon.lock')
      writeFileSync(
        staleLockPath,
        JSON.stringify({ pid: 99999999, instanceId: 'stale-inst', acquiredAt: new Date().toISOString() }),
        'utf8',
      )

      daemon = await startDaemon({
        dataDir: tmpDir,
        httpPort: 0,
        enableHttp: true,
        masterKey,
      })

      assert.equal(daemon.alreadyRunning, false)
      assert.ok(daemon.instanceId)
      assert.ok(daemon.httpPort > 0)
      assert.ok(daemon.httpEndpoint.startsWith('http://127.0.0.1:'))
      assert.equal(existsSync(daemon.statePath), true)
      assert.equal(existsSync(daemon.lockPath), true)

      // Verify daemon-state.json fields directly & via readDaemonState()
      const diskState = JSON.parse(readFileSync(daemon.statePath, 'utf8'))
      const helperState = readDaemonState(tmpDir)
      assert.deepEqual(helperState, diskState)
      assert.equal(diskState.schemaVersion, 2)
      assert.equal(diskState.instanceId, daemon.instanceId)
      assert.equal(diskState.pid, process.pid)
      assert.equal(diskState.dataDir, daemon.dataDir)
      assert.equal(diskState.ipcPath, daemon.ipcPath)
      assert.equal(diskState.httpEndpoint, daemon.httpEndpoint)
      assert.equal(diskState.controlToken, daemon.controlToken)
      assert.ok(diskState.nodeVersion)
      assert.ok(diskState.startedAt)

      // Communicate via createDaemonClient over Named Pipe / UDS
      const client = createDaemonClient({ dataDir: tmpDir })
      const live = await client.checkLive()
      assert.equal(live.alive, true)
      assert.equal(live.instanceId, daemon.instanceId)
      assert.equal(live.protocolVersion, 2)

      // Request over IPC
      const created = await client.request('POST', '/v2/profiles', {
        body: { name: 'IPC Created Profile' },
        idempotencyKey: 'ipc-idem-1',
      })
      assert.equal(created.statusCode, 201)
      assert.equal(created.ok, true)
      assert.equal(created.data.name, 'IPC Created Profile')

      // Subscribe to SSE over IPC and verify live event + shutting_down broadcast
      const events = []
      const sse = client.subscribeEvents({
        onEvent: (ev) => events.push(ev),
      })
      await sse.ready

      daemon.setEmergencyStop(true)
      assert.equal(daemon.isEmergencyStopped(), true)
      daemon.setEmergencyStop(false)
      await sleep(60)
      assert.ok(
        events.some((ev) => ev.topic === 'daemon.emergency_stop_changed'),
        'IPC SSE should receive daemon.emergency_stop_changed',
      )

      // Duplicate startDaemon on same dataDir must detect existing healthy instance
      const duplicate = await startDaemon({
        dataDir: tmpDir,
        httpPort: 0,
        masterKey,
      })
      assert.equal(duplicate.alreadyRunning, true)
      assert.equal(duplicate.instanceId, daemon.instanceId)
      assert.equal(duplicate.ipcPath, daemon.ipcPath)
      assert.deepEqual(await duplicate.shutdown(), { alreadyRunning: true })

      // 5-stage idempotent shutdown physically removes daemon-state.json & daemon.lock (fixes N3)
      const [s1, s2] = await Promise.all([
        daemon.shutdown({ mode: 'graceful', stopBrowsers: false }),
        daemon.shutdown({ mode: 'graceful', stopBrowsers: false }),
      ])
      assert.equal(s1.stopped, true)
      assert.equal(s2.stopped, true)
      assert.equal(s1.instanceId, daemon.instanceId)

      assert.equal(existsSync(daemon.statePath), false, 'daemon-state.json must be unlinked on shutdown (N3)')
      assert.equal(existsSync(daemon.lockPath), false, 'daemon.lock must be unlinked on shutdown (N3)')
      if (process.platform !== 'win32') {
        assert.equal(existsSync(daemon.ipcPath), false, 'POSIX socket must be unlinked on shutdown')
      }
      assert.equal(readDaemonState(tmpDir), null)

      sse.close()

      // After shutdown, client.checkLive() reports alive: false without throwing
      const afterStopLive = await client.checkLive()
      assert.equal(afterStopLive.alive, false)
      assert.ok(afterStopLive.reason)
      daemon = null
    } finally {
      if (daemon) {
        await daemon.shutdown({ mode: 'force', stopBrowsers: false }).catch(() => void 0)
      }
      await safeRemoveDir(tmpDir)
    }
  })
})
