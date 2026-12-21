import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createDaemonClient } from '../../packages/daemon/client.mjs'
import { startDaemon } from '../../packages/daemon/index.mjs'

function makeTempDir(prefix = 'spectra-p1-l2-') {
  return mkdtempSync(join(tmpdir(), prefix))
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function safeRemoveDir(dirPath) {
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      rmSync(dirPath, { recursive: true, force: true })
      return
    } catch {
      await sleep(50 * (attempt + 1))
    }
  }
}

async function httpJson(endpoint, path, { method = 'GET', token = null, body = undefined } = {}) {
  const headers = {
    accept: 'application/json',
  }
  if (token) {
    headers.authorization = `Bearer ${token}`
  }
  let bodyStr
  if (body !== undefined) {
    headers['content-type'] = 'application/json'
    bodyStr = JSON.stringify(body)
  }
  const res = await fetch(`${endpoint}${path}`, {
    method,
    headers,
    body: bodyStr,
  })
  const text = await res.text()
  let json = null
  try {
    json = text ? JSON.parse(text) : null
  } catch {
    json = null
  }
  return {
    status: res.status,
    headers: res.headers,
    text,
    json,
  }
}

describe('L2 Security & v1-vs-v2 Integration Tests (Phase 1 Daemon + API)', () => {
  it('Scenario 1 (vs v1 Rate-Limit DoS): 200 unauth/invalid-token requests trigger 429 without locking out a valid API token', async () => {
    const tmpDir = makeTempDir('spectra-l2-s1-')
    let daemon = null

    try {
      daemon = await startDaemon({
        dataDir: tmpDir,
        httpPort: 0,
        enableHttp: true,
        masterKey: randomBytes(32),
      })

      const legit = daemon.storage.apiTokens.create({
        name: 'legit-reader',
        scope: 'read',
        capabilities: ['read'],
        rateLimitPerMin: 120,
      })

      let unauthorizedCount = 0
      let rateLimitedCount = 0
      let sawRetryAfter = false

      // Flood 200 unauthenticated / invalid-token requests in small concurrent waves
      const waveSize = 20
      for (let base = 0; base < 200; base += waveSize) {
        const promises = []
        for (let i = 0; i < waveSize; i += 1) {
          const idx = base + i
          const badToken = idx % 2 === 0 ? null : `invalid_attacker_token_${idx}`
          promises.push(httpJson(daemon.httpEndpoint, '/v2/profiles', { token: badToken }))
        }
        const results = await Promise.all(promises)
        for (const r of results) {
          if (r.status === 401) unauthorizedCount += 1
          if (r.status === 429) {
            rateLimitedCount += 1
            if (r.headers.get('retry-after')) sawRetryAfter = true
          }
        }
      }

      assert.ok(unauthorizedCount > 0, 'initial unauth probes should return 401')
      assert.ok(
        rateLimitedCount > 0,
        `expected 200 unauth requests to trigger 429 rate limit, got 401=${unauthorizedCount}, 429=${rateLimitedCount}`,
      )
      assert.equal(sawRetryAfter, true, '429 responses should include Retry-After header')

      // Immediately after unauth flood, a valid API token MUST still get 200 OK
      const legitRes = await httpJson(daemon.httpEndpoint, '/v2/profiles', {
        token: legit.token,
      })
      assert.equal(legitRes.status, 200, 'legitimate API token must NEVER be locked out by unauth flood')
      assert.equal(legitRes.json.ok, true)
      assert.ok(Array.isArray(legitRes.json.data.items))
    } finally {
      if (daemon) {
        await daemon.shutdown({ mode: 'graceful', stopBrowsers: false }).catch(() => void 0)
      }
      await safeRemoveDir(tmpDir)
    }
  })

  it('Scenario 2 (vs v1 Plaintext Proxy Password Exposure): zero plaintext password leakage across profiles CRUD, audit, and exportBundle', async () => {
    const tmpDir = makeTempDir('spectra-l2-s2-')
    let daemon = null
    const secretPassword = 'S3cr3tProxyPassword_NoLeak_2026!'
    const proxyUser = 'vault_proxy_user_01'

    try {
      daemon = await startDaemon({
        dataDir: tmpDir,
        httpPort: 0,
        enableHttp: true,
        masterKey: randomBytes(32),
      })

      const writer = daemon.storage.apiTokens.create({
        name: 'profile-writer',
        scope: 'write',
        capabilities: ['read', 'write'],
      })

      const created = await httpJson(daemon.httpEndpoint, '/v2/profiles', {
        method: 'POST',
        token: writer.token,
        body: {
          name: 'Proxy Vault Profile',
          group: 'sec-test',
          proxy: {
            type: 'socks5',
            host: 'proxy.example.internal',
            port: 1080,
            username: proxyUser,
            password: secretPassword,
          },
        },
      })
      assert.equal(created.status, 201)
      const profileId = created.json.data.id
      assert.ok(profileId)
      assert.equal(created.json.data.proxy.hasAuth, true)
      assert.equal(created.text.includes(secretPassword), false, 'POST /v2/profiles must not leak password')

      const listRes = await httpJson(daemon.httpEndpoint, '/v2/profiles', { token: writer.token })
      assert.equal(listRes.status, 200)
      assert.equal(listRes.text.includes(secretPassword), false, 'GET /v2/profiles must not leak password')

      const getRes = await httpJson(daemon.httpEndpoint, `/v2/profiles/${profileId}`, {
        token: writer.token,
      })
      assert.equal(getRes.status, 200)
      assert.equal(getRes.json.data.proxy.hasAuth, true)
      assert.equal(getRes.text.includes(secretPassword), false, 'GET /v2/profiles/:id must not leak password')

      const exportRes = await httpJson(daemon.httpEndpoint, '/v2/profiles/export', {
        method: 'POST',
        token: writer.token,
        body: { profileIds: [profileId] },
      })
      assert.equal(exportRes.status, 200)
      assert.equal(exportRes.json.data.profiles.length, 1)
      assert.equal(
        exportRes.text.includes(secretPassword),
        false,
        'exportBundle response must not leak password',
      )

      const auditRes = await httpJson(daemon.httpEndpoint, '/v2/audit?limit=100', {
        token: writer.token,
      })
      assert.equal(auditRes.status, 200)
      assert.ok(auditRes.json.data.items.length >= 2)
      assert.equal(auditRes.text.includes(secretPassword), false, 'GET /v2/audit must not leak password')

      // Confirm credentials are genuinely encrypted in vault and recoverable internally
      const internalCreds = daemon.storage.profiles.getProxyCredentials(profileId)
      assert.deepEqual(internalCreds, {
        username: proxyUser,
        password: secretPassword,
      })
    } finally {
      if (daemon) {
        await daemon.shutdown({ mode: 'graceful', stopBrowsers: false }).catch(() => void 0)
      }
      await safeRemoveDir(tmpDir)
    }
  })

  it('Scenario 3 (vs v1 SSE Refresh Storm): 100 rapid emitMetric calls coalesce into <= 3 profiles.traffic_batch events within 1.2s', async () => {
    const tmpDir = makeTempDir('spectra-l2-s3-')
    let daemon = null

    try {
      daemon = await startDaemon({
        dataDir: tmpDir,
        httpPort: 0,
        enableHttp: true,
        masterKey: randomBytes(32),
      })

      const client = createDaemonClient({ dataDir: tmpDir })
      const trafficBatches = []

      const sub = client.subscribeEvents({
        topics: 'profiles.traffic_batch',
        onEvent: (ev) => {
          if (ev.topic === 'profiles.traffic_batch') {
            trafficBatches.push(ev)
          }
        },
      })
      await sub.ready

      // Burst 100 high-frequency traffic metric deltas
      const targetProfileId = 'prof-storm-01'
      for (let i = 0; i < 100; i += 1) {
        daemon.eventBus.emitMetric(targetProfileId, {
          bytesIn: 1024,
          bytesOut: 512,
          requests: 1,
        })
      }

      // Observe for 1.2 seconds
      await sleep(1200)
      sub.close()

      assert.ok(
        trafficBatches.length >= 1 && trafficBatches.length <= 3,
        `expected 1..3 coalesced profiles.traffic_batch events in 1.2s, got ${trafficBatches.length}`,
      )

      // Verify zero metric loss across coalesced batches
      let totalIn = 0
      let totalOut = 0
      let totalReqs = 0
      for (const batch of trafficBatches) {
        for (const item of batch.data?.items ?? []) {
          if (item.profileId === targetProfileId) {
            totalIn += Number(item.bytesIn ?? 0)
            totalOut += Number(item.bytesOut ?? 0)
            totalReqs += Number(item.requests ?? 0)
          }
        }
      }
      assert.equal(totalIn, 100 * 1024)
      assert.equal(totalOut, 100 * 512)
      assert.equal(totalReqs, 100)
    } finally {
      if (daemon) {
        await daemon.shutdown({ mode: 'graceful', stopBrowsers: false }).catch(() => void 0)
      }
      await safeRemoveDir(tmpDir)
    }
  })

  it('Scenario 4 (vs v1 Audit Tamper Blind Spot): tampering with a single SQLite audit_events row is detected by GET /v2/audit/verify with exact seq', async () => {
    const tmpDir = makeTempDir('spectra-l2-s4-')
    let daemon = null

    try {
      daemon = await startDaemon({
        dataDir: tmpDir,
        httpPort: 0,
        enableHttp: true,
        masterKey: randomBytes(32),
      })

      // Generate several auditable operations
      const p1 = await httpJson(daemon.httpEndpoint, '/v2/profiles', {
        method: 'POST',
        token: daemon.controlToken,
        body: { name: 'Audit-P1' },
      })
      assert.equal(p1.status, 201)

      const p2 = await httpJson(daemon.httpEndpoint, '/v2/profiles', {
        method: 'POST',
        token: daemon.controlToken,
        body: { name: 'Audit-P2' },
      })
      assert.equal(p2.status, 201)

      const upd = await httpJson(daemon.httpEndpoint, `/v2/profiles/${p1.json.data.id}`, {
        method: 'PATCH',
        token: daemon.controlToken,
        body: { note: 'audited-update' },
      })
      assert.equal(upd.status, 200)

      // Flush anchor and confirm chain is clean before tampering
      const anchorRes = await httpJson(daemon.httpEndpoint, '/v2/audit/anchor', {
        method: 'POST',
        token: daemon.controlToken,
      })
      assert.equal(anchorRes.status, 200)

      const verifyBefore = await httpJson(daemon.httpEndpoint, '/v2/audit/verify', {
        token: daemon.controlToken,
      })
      assert.equal(verifyBefore.status, 200)
      assert.equal(verifyBefore.json.data.ok, true)
      assert.ok(verifyBefore.json.data.totalEvents >= 4)

      // Pick a middle audit row (profile.create) and tamper with it directly in SQLite
      const auditList = await httpJson(daemon.httpEndpoint, '/v2/audit?limit=50', {
        token: daemon.controlToken,
      })
      const targetEvent = auditList.json.data.items.find((ev) => ev.action === 'profile.create')
      assert.ok(targetEvent, 'should find a profile.create audit row')
      const tamperedSeq = targetEvent.seq

      daemon.storage.db
        .prepare('UPDATE audit_events SET action = ? WHERE seq = ?')
        .run('profile.tampered_maliciously', tamperedSeq)

      // Verify chain now detects tamper and pinpoints exact tampered seq
      const verifyAfter = await httpJson(daemon.httpEndpoint, '/v2/audit/verify', {
        token: daemon.controlToken,
      })
      assert.equal(verifyAfter.status, 200)
      assert.equal(verifyAfter.json.data.ok, false)
      assert.equal(verifyAfter.json.data.brokenAtSeq, tamperedSeq)
      assert.ok(typeof verifyAfter.json.data.reason === 'string' && verifyAfter.json.data.reason.length > 0)
    } finally {
      if (daemon) {
        await daemon.shutdown({ mode: 'graceful', stopBrowsers: false }).catch(() => void 0)
      }
      await safeRemoveDir(tmpDir)
    }
  })

  it('Scenario 5 (Concurrency & Graceful Shutdown): 15 parallel profile creates have strictly unique monotonic serial_numbers, and POST /v2/daemon/shutdown cleans all runtime files', async () => {
    const tmpDir = makeTempDir('spectra-l2-s5-')
    let daemon = null

    try {
      daemon = await startDaemon({
        dataDir: tmpDir,
        httpPort: 0,
        enableHttp: true,
        masterKey: randomBytes(32),
      })

      const client = createDaemonClient({ dataDir: tmpDir })
      const statePath = daemon.statePath
      const lockPath = daemon.lockPath
      const ipcPath = daemon.ipcPath

      assert.equal(existsSync(statePath), true)
      assert.equal(existsSync(lockPath), true)

      // Fire 15 concurrent profile creations
      const createPromises = Array.from({ length: 15 }, (_, idx) =>
        httpJson(daemon.httpEndpoint, '/v2/profiles', {
          method: 'POST',
          token: daemon.controlToken,
          body: { name: `Concurrent-${idx + 1}`, group: 'parallel' },
        }),
      )
      const results = await Promise.all(createPromises)

      for (const r of results) {
        assert.equal(r.status, 201, `expected 201 for parallel create, got ${r.status}: ${r.text}`)
        assert.equal(r.json.ok, true)
      }

      const serials = results.map((r) => r.json.data.serialNumber)
      const uniqueSerials = new Set(serials)
      assert.equal(uniqueSerials.size, 15, 'all 15 serial_numbers must be strictly unique')
      const sortedSerials = [...serials].sort((a, b) => a - b)
      assert.deepEqual(
        sortedSerials,
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        'serial_numbers must be strictly monotonic 1..15 with no gaps or collisions',
      )

      // Trigger graceful shutdown via controlToken over HTTP API
      const shutdownRes = await httpJson(daemon.httpEndpoint, '/v2/daemon/shutdown', {
        method: 'POST',
        token: daemon.controlToken,
        body: { mode: 'graceful', stopBrowsers: true, reason: 'l2_security_test' },
      })
      assert.equal(shutdownRes.status, 202)
      assert.equal(shutdownRes.json.data.accepted, true)

      // Wait for async 5-stage shutdown to finish and physically unlink all runtime files
      const deadline = Date.now() + 5000
      while (Date.now() < deadline && (existsSync(statePath) || existsSync(lockPath))) {
        await sleep(30)
      }

      assert.equal(existsSync(statePath), false, 'daemon-state.json must be cleaned up after shutdown')
      assert.equal(existsSync(lockPath), false, 'daemon.lock must be cleaned up after shutdown')
      if (process.platform !== 'win32') {
        assert.equal(existsSync(ipcPath), false, 'POSIX IPC socket must be cleaned up after shutdown')
      }

      const liveAfter = await client.checkLive()
      assert.equal(liveAfter.alive, false, 'daemon must no longer respond as alive after shutdown')
      daemon = null
    } finally {
      if (daemon) {
        await daemon.shutdown({ mode: 'force', stopBrowsers: false }).catch(() => void 0)
      }
      await safeRemoveDir(tmpDir)
    }
  })
})
