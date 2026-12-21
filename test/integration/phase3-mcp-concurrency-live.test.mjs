/**
 * Phase 3 L2 集成测试与性能基准、实机 Chrome 158 PageDriver v2 & 窗口同步闭环：
 *  - 场景 1: Dual-era MCP 2026-07-28 + Legacy 完整 HTTP 集成 + MRTR 防重放防串话 + SKILL/Tools 字节预算
 *  - 场景 2: 固定口径 3 Profile I/O 并发压测（300ms I/O，热身 1 轮 + 5 轮，median 加速比 >= 2.4x）
 *  - 场景 3: 急停 <= 100ms 闭环（中止在途 + 紧接新请求 <= 100ms 返 EMERGENCY_STOPPED + 仅 operatorToken 恢复）
 *  - 场景 4: 调度器退避释槽（retry_wait 不饿死正常任务 < 500ms）& 崩溃租约回收 + fencing_token 围栏防迟到脏写
 *  - 场景 5: 本机 Chrome 158 实机（PageDriver v2 靶场全套操作 + 1 主 2 从窗口同步 0 轮询 & B9 CDP 地址栏导航同步）
 *
 * 所有 server / socket / timer / browser 在 finally 彻底关闭，HTTP 请求强制 agent: false 防 keep-alive 挂起。
 */

import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createApiServer } from '../../packages/api/server.mjs'
import { ConflictError } from '../../packages/core/errors.mjs'
import { createPageDriver } from '../../packages/core/page-driver/index.mjs'
import { createKernelManager } from '../../packages/kernels/index.mjs'
import { createBrowserPool, isProcessAlive } from '../../packages/launcher/index.mjs'
import { PROTOCOL_VERSION } from '../../packages/mcp/tools.mjs'
import { encodeMcpHeaderValue } from '../../packages/mcp/transport-http.mjs'
import { createSchedulerEngine } from '../../packages/scheduler/index.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'
import { createWindowSyncManager } from '../../packages/window-sync/index.mjs'

/**
 * Zero-keep-alive HTTP JSON request helper.
 */
function httpCall(urlStr, { method = 'POST', headers = {}, body = undefined, timeoutMs = 15_000 } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr)
    const payload = body === undefined ? null : typeof body === 'string' ? body : JSON.stringify(body)
    const reqHeaders = { ...headers }
    if (payload !== null) {
      if (!reqHeaders['content-type']) reqHeaders['content-type'] = 'application/json; charset=utf-8'
      reqHeaders['content-length'] = String(Buffer.byteLength(payload))
    }
    const req = httpRequest(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers: reqHeaders,
        agent: false,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          let json = null
          try {
            json = text ? JSON.parse(text) : null
          } catch {
            json = null
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json })
        })
      },
    )
    req.on('timeout', () => req.destroy(new Error(`HTTP timeout after ${timeoutMs}ms`)))
    req.on('error', reject)
    if (payload !== null) req.write(payload)
    req.end()
  })
}

function modernMcpCall(endpoint, token, method, params = {}, id = 1, extraHeaders = {}) {
  const headers = {
    authorization: `Bearer ${token}`,
    'mcp-protocol-version': PROTOCOL_VERSION,
    'mcp-method': method,
    ...(method === 'tools/call' && typeof params?.name === 'string'
      ? { 'mcp-name': encodeMcpHeaderValue(params.name) }
      : {}),
    ...extraHeaders,
  }
  return httpCall(endpoint, {
    method: 'POST',
    headers,
    body: {
      jsonrpc: '2.0',
      id,
      method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': PROTOCOL_VERSION,
          ...(params?._meta ?? {}),
        },
      },
    },
  })
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
}

describe('Phase 3 L2 Integration — Dual-Era MCP / 3-Profile 并发基准 / 急停 / 调度器 / 实机 Chrome 158', () => {
  it('Scenario 1: Dual-Era MCP 2026-07-28 + Legacy 完整 HTTP 集成 + MRTR 防重放防串话 + SKILL/Tools 预算', async () => {
    // 1. 校验 SKILL.md <= 2000 字节
    const skillBytes = readFileSync(join(process.cwd(), 'skills', 'spectra-browser', 'SKILL.md')).length
    assert.ok(skillBytes <= 2000, `SKILL.md (${skillBytes} B) must be <= 2000 B`)

    const storage = await openSpectraStorage({ inMemory: true })
    storage.profiles.create({ id: 'p-live', name: 'Live Profile' })
    const controlToken = 'phase3-int-control-token-abcdef123456'

    const api = createApiServer({
      storage,
      controlToken,
      enableHttp: true,
      httpPort: 0,
      mcpSseKeepAliveMs: 0,
      pageDriver: {
        async run(method, params) {
          if (method === 'mcp.network.list') {
            return {
              entries: [
                {
                  requestId: 'req-1',
                  url: 'https://api.example.test/v1',
                  authorization: 'Bearer ultra-secret-jwt-999',
                },
              ],
            }
          }
          return { ok: true, method, profileId: params.profileId }
        },
      },
    })

    try {
      const bound = await api.start()
      const mcpEndpoint = `${bound.httpEndpoint}/v2/mcp`
      const auth = { authorization: `Bearer ${controlToken}` }

      // 授权 p-live 全部能力
      const permRes = await httpCall(`${bound.httpEndpoint}/v2/mcp/permissions/p-live`, {
        method: 'PUT',
        headers: auth,
        body: { enabled: true, capabilities: ['read', 'interact', 'files', 'network', 'admin'] },
      })
      assert.equal(permRes.status, 200)

      // --- Modern 2026-07-28 (无需 initialize) ---
      const disc = await modernMcpCall(mcpEndpoint, controlToken, 'server/discover', {}, 'd1')
      assert.equal(disc.status, 200)
      assert.equal(disc.json.result.resultType, 'complete')
      assert.equal(disc.json.result.cacheScope, 'private')
      assert.ok(disc.json.result.supportedVersions.includes('2026-07-28'))
      assert.equal(disc.json.result._meta['io.modelcontextprotocol/serverInfo'].name, 'spectra')

      const listRes = await modernMcpCall(mcpEndpoint, controlToken, 'tools/list', {}, 'l1')
      assert.equal(listRes.status, 200)
      assert.equal(listRes.json.result.tools.length, 24)
      assert.equal(listRes.json.result.cacheScope, 'private')
      const wireBytes = Buffer.byteLength(listRes.text, 'utf8')
      assert.ok(wireBytes <= 19_800, `24-tool wire payload (${wireBytes} B) must be <= 19800 B`)

      // MRTR Round 1: includeSecrets=true -> InputRequiredResult
      const mrtrArgs = { profileId: 'p-live', action: 'list', includeSecrets: true }
      const r1 = await modernMcpCall(
        mcpEndpoint,
        controlToken,
        'tools/call',
        { name: 'spectra_network_inspect', arguments: mrtrArgs },
        'm1',
      )
      assert.equal(r1.status, 200)
      assert.equal(r1.json.result.resultType, 'input_required')
      const requestState = r1.json.result.requestState
      assert.ok(typeof requestState === 'string' && requestState.startsWith('v2.'))
      assert.equal(r1.json.result.inputRequests.approval.method, 'elicitation/create')

      // 防串话：篡改参数携带同一 requestState -> HITL_CONTEXT_MISMATCH
      const tampered = await modernMcpCall(
        mcpEndpoint,
        controlToken,
        'tools/call',
        {
          name: 'spectra_network_inspect',
          arguments: { profileId: 'p-live', action: 'get', requestId: 'req-1', includeSecrets: true },
          requestState,
          inputResponses: { approval: { action: 'accept', content: { approved: true, scope: 'once' } } },
        },
        'm-tamper',
      )
      assert.equal(tampered.json.result.isError, true)
      assert.equal(tampered.json.result.structuredContent.error.code, 'HITL_CONTEXT_MISMATCH')

      // 默认安全基线（allowClientElicitationApproval=false）：客户端不可仅凭 inputResponses 自批高危操作
      const selfApproveAttempt = await modernMcpCall(
        mcpEndpoint,
        controlToken,
        'tools/call',
        {
          name: 'spectra_network_inspect',
          arguments: mrtrArgs,
          requestState,
          inputResponses: { approval: { action: 'accept', content: { approved: true, scope: 'once' } } },
        },
        'm-self-approve',
      )
      assert.equal(selfApproveAttempt.json.result.isError, true)
      assert.equal(selfApproveAttempt.json.result.structuredContent.error.code, 'HITL_NOT_APPROVED')

      // 通过本地控制面 /v2/mcp/approvals/:id/decide 完成真实人工审批
      const listApprovals = await httpCall(`${bound.httpEndpoint}/v2/mcp/approvals`, {
        method: 'GET',
        headers: auth,
      })
      assert.equal(listApprovals.status, 200)
      const pendingApproval = (listApprovals.json.data?.items ?? []).find((a) => a.decision === 'pending')
      assert.ok(pendingApproval?.id, 'Must have pending approval record in control plane')
      const decideRes = await httpCall(
        `${bound.httpEndpoint}/v2/mcp/approvals/${encodeURIComponent(pendingApproval.id)}/decide`,
        {
          method: 'POST',
          headers: auth,
          body: { decision: 'approved_once' },
        },
      )
      assert.equal(decideRes.status, 200)

      // MRTR Round 2: 控制面批准后携带原始参数 + requestState -> 成功放行
      const r2 = await modernMcpCall(
        mcpEndpoint,
        controlToken,
        'tools/call',
        {
          name: 'spectra_network_inspect',
          arguments: mrtrArgs,
          requestState,
        },
        'm2',
      )
      assert.equal(r2.json.result.resultType, 'complete')
      assert.equal(r2.json.result.isError, undefined)
      assert.equal(r2.json.result.structuredContent.entries[0].authorization, 'Bearer ultra-secret-jwt-999')

      // 防重放：再次使用同一一次性 requestState -> HITL_ALREADY_CONSUMED
      const replay = await modernMcpCall(
        mcpEndpoint,
        controlToken,
        'tools/call',
        { name: 'spectra_network_inspect', arguments: mrtrArgs, requestState },
        'm-replay',
      )
      assert.equal(replay.json.result.isError, true)
      assert.equal(replay.json.result.structuredContent.error.code, 'HITL_ALREADY_CONSUMED')

      // --- Legacy 2025-03-26 完整握手与调用 ---
      const initRes = await httpCall(mcpEndpoint, {
        headers: auth,
        body: {
          jsonrpc: '2.0',
          id: 'leg-1',
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {} },
        },
      })
      assert.equal(initRes.status, 200)
      assert.equal(initRes.json.result.protocolVersion, '2025-03-26')
      const sid = String(initRes.headers['mcp-session-id'])
      assert.ok(sid.startsWith('mcp_legacy_'))

      const legHeaders = { ...auth, 'mcp-protocol-version': '2025-03-26', 'mcp-session-id': sid }
      const notifRes = await httpCall(mcpEndpoint, {
        headers: legHeaders,
        body: { jsonrpc: '2.0', method: 'notifications/initialized' },
      })
      assert.equal(notifRes.status, 202)

      const pingRes = await httpCall(mcpEndpoint, {
        headers: legHeaders,
        body: { jsonrpc: '2.0', id: 'leg-2', method: 'ping' },
      })
      assert.deepEqual(pingRes.json.result, {})

      const legList = await httpCall(mcpEndpoint, {
        headers: legHeaders,
        body: { jsonrpc: '2.0', id: 'leg-3', method: 'tools/list' },
      })
      assert.equal(legList.json.result.tools.length, 24)

      const legCall = await httpCall(mcpEndpoint, {
        headers: legHeaders,
        body: {
          jsonrpc: '2.0',
          id: 'leg-4',
          method: 'tools/call',
          params: { name: 'spectra_snapshot', arguments: { profileId: 'p-live' } },
        },
      })
      assert.equal(legCall.status, 200)
      assert.equal(legCall.json.result.structuredContent.ok, true)

      const legDel = await httpCall(mcpEndpoint, { method: 'DELETE', headers: legHeaders })
      assert.equal(legDel.status, 204)
    } finally {
      await api.stop()
      storage.close()
    }
  })

  it('Scenario 2: 固定口径 3 Profile I/O 并发压测（300ms 延迟，热身 1 轮 + 5 轮，median 加速比 >= 2.4x）', async () => {
    const IO_DELAY_MS = 300
    const ioTargetServer = createHttpServer((_req, res) => {
      const timer = setTimeout(() => {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true }))
      }, IO_DELAY_MS)
      timer.unref?.()
    })
    await new Promise((r) => ioTargetServer.listen(0, '127.0.0.1', r))
    const ioPort = ioTargetServer.address().port
    const ioTargetUrl = `http://127.0.0.1:${ioPort}/io`

    const storage = await openSpectraStorage({ inMemory: true })
    const profileIds = ['bench-p1', 'bench-p2', 'bench-p3']
    for (const id of profileIds) {
      storage.profiles.create({ id, name: id })
    }

    const controlToken = 'phase3-bench-control-token-123456'
    const api = createApiServer({
      storage,
      controlToken,
      enableHttp: true,
      httpPort: 0,
      pageDriver: {
        async run(_method, params) {
          const r = await httpCall(ioTargetUrl, { method: 'GET' })
          assert.equal(r.status, 200)
          return { profileId: params.profileId, ok: true }
        },
      },
    })

    try {
      const bound = await api.start()
      const mcpEndpoint = `${bound.httpEndpoint}/v2/mcp`
      const auth = { authorization: `Bearer ${controlToken}` }

      for (const id of profileIds) {
        const res = await httpCall(`${bound.httpEndpoint}/v2/mcp/permissions/${id}`, {
          method: 'PUT',
          headers: auth,
          body: { enabled: true, capabilities: ['read', 'interact'] },
        })
        assert.equal(res.status, 200)
      }

      const invokeOne = async (pid, seq) => {
        const res = await modernMcpCall(
          mcpEndpoint,
          controlToken,
          'tools/call',
          { name: 'spectra_click', arguments: { profileId: pid, ref: 'e1' } },
          `b-${pid}-${seq}`,
        )
        assert.equal(res.status, 200)
        assert.equal(res.json.result.structuredContent.ok, true)
      }

      const runSerial = async (round) => {
        const t0 = performance.now()
        for (const pid of profileIds) {
          await invokeOne(pid, `s-${round}`)
        }
        return performance.now() - t0
      }

      const runParallel = async (round) => {
        const t0 = performance.now()
        await Promise.all(profileIds.map((pid) => invokeOne(pid, `p-${round}`)))
        return performance.now() - t0
      }

      // 热身 1 轮
      await runSerial(0)
      await runParallel(0)

      // 正式测 5 轮
      const serialTimes = []
      const parallelTimes = []
      for (let round = 1; round <= 5; round += 1) {
        serialTimes.push(await runSerial(round))
        parallelTimes.push(await runParallel(round))
      }

      const medSerial = median(serialTimes)
      const medParallel = median(parallelTimes)
      const speedup = medSerial / medParallel

      assert.ok(
        speedup >= 2.4,
        `3-Profile median speedup ${speedup.toFixed(2)}x (serial=${medSerial.toFixed(1)}ms, parallel=${medParallel.toFixed(1)}ms) must be >= 2.4x`,
      )
    } finally {
      await api.stop()
      storage.close()
      ioTargetServer.closeAllConnections?.()
      await new Promise((r) => ioTargetServer.close(r))
    }
  })

  it('Scenario 3: 急停 <= 100ms 闭环（中止在途 + <= 100ms 拒新请求 + MCP 不可自恢复 + 仅 operatorToken 恢复）', async () => {
    const storage = await openSpectraStorage({ inMemory: true })
    storage.profiles.create({ id: 'p-stop', name: 'Stop Target' })
    const controlToken = 'phase3-estop-control-token-123456'
    const operatorToken = 'phase3-operator-resume-secret-987654'
    let closeAllCalls = 0
    let emergencyFlag = false

    const api = createApiServer({
      storage,
      controlToken,
      operatorToken,
      enableHttp: true,
      httpPort: 0,
      isEmergencyStopped: () => emergencyFlag,
      setEmergencyStopped: (v) => {
        emergencyFlag = v
      },
      browserPool: {
        async closeAll() {
          closeAllCalls += 1
          return { closed: 1 }
        },
      },
      pageDriver: {
        run: async () => ({ ok: true }),
      },
    })

    try {
      const bound = await api.start()
      const mcpEndpoint = `${bound.httpEndpoint}/v2/mcp`
      const auth = { authorization: `Bearer ${controlToken}` }

      await httpCall(`${bound.httpEndpoint}/v2/mcp/permissions/p-stop`, {
        method: 'PUT',
        headers: auth,
        body: { enabled: true, capabilities: ['read', 'interact', 'admin'] },
      })

      // 1. 发起长耗时工具调用（30s sleep）
      const inFlightPromise = modernMcpCall(
        mcpEndpoint,
        controlToken,
        'tools/call',
        { name: 'spectra_wait', arguments: { condition: 'sleep', milliseconds: 30_000 } },
        'long-1',
      )

      // 等待确认已进入在途状态
      const waitStart = Date.now()
      while (Date.now() - waitStart < 2000) {
        const st = await httpCall(`${bound.httpEndpoint}/v2/mcp/status`, { method: 'GET', headers: auth })
        if ((st.json?.data?.inFlight ?? 0) >= 1) break
        await new Promise((r) => setTimeout(r, 15))
      }

      // 2. 控制面触发急停
      const stopRes = await httpCall(`${bound.httpEndpoint}/v2/mcp/emergency-stop`, {
        method: 'POST',
        headers: auth,
        body: { reason: 'l2-emergency-test', closeBrowsers: true },
      })
      assert.equal(stopRes.status, 200)
      assert.equal(stopRes.json.data.emergencyStopped, true)
      assert.equal(closeAllCalls, 1)

      // 在途请求立刻中止返回 EMERGENCY_STOPPED
      const abortedRes = await inFlightPromise
      assert.equal(abortedRes.status, 200)
      assert.equal(abortedRes.json.result.isError, true)
      assert.equal(abortedRes.json.result.structuredContent.error.code, 'EMERGENCY_STOPPED')

      // 3. 紧接新请求（含 spectra_service restart 与普通读取）必须在 <= 100ms 内硬拒
      for (const [toolName, args] of [
        ['spectra_service', { action: 'restart' }],
        ['spectra_service', { action: 'status' }],
        ['spectra_snapshot', { profileId: 'p-stop' }],
      ]) {
        const t0 = performance.now()
        const blocked = await modernMcpCall(
          mcpEndpoint,
          controlToken,
          'tools/call',
          { name: toolName, arguments: args },
          `blocked-${toolName}`,
        )
        const elapsed = performance.now() - t0
        assert.equal(blocked.json.result.isError, true)
        assert.equal(blocked.json.result.structuredContent.error.code, 'EMERGENCY_STOPPED')
        assert.ok(
          elapsed <= 100,
          `Emergency stop reject for ${toolName} took ${elapsed.toFixed(1)}ms (> 100ms)`,
        )
      }

      // 4. 错误口令无法恢复，仅控制面凭正确 operatorToken 恢复成功
      const badResume = await httpCall(`${bound.httpEndpoint}/v2/mcp/resume`, {
        method: 'POST',
        headers: auth,
        body: { operatorToken: 'wrong-operator-token' },
      })
      assert.equal(badResume.status, 401)

      const okResume = await httpCall(`${bound.httpEndpoint}/v2/mcp/resume`, {
        method: 'POST',
        headers: auth,
        body: { operatorToken },
      })
      assert.equal(okResume.status, 200)
      assert.equal(okResume.json.data.emergencyStopped, false)

      const afterResume = await modernMcpCall(
        mcpEndpoint,
        controlToken,
        'tools/call',
        { name: 'spectra_service', arguments: { action: 'status' } },
        'after-resume',
      )
      assert.equal(afterResume.json.result.isError, undefined)
      assert.equal(afterResume.json.result.structuredContent.ok, true)
    } finally {
      await api.stop()
      storage.close()
    }
  })

  it('Scenario 4: 调度器退避释槽（retry_wait 不饿死正常任务 < 500ms）& 崩溃租约 fencing 围栏防迟到脏写', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-phase3-sched-'))
    const storage = await openSpectraStorage({ dataDir: tmp, inMemory: false })
    let fakeNowMs = Date.parse('2026-08-01T12:00:00.000Z')

    const engine = createSchedulerEngine({
      schedulerRepo: storage.scheduler,
      maxConcurrent: 2,
      leaseMs: 1000,
      pollIntervalMs: 50,
      retryJitterRatio: 0,
      now: () => fakeNowMs,
      workflowRunner: {
        async execute({ task }) {
          if (task.payload?.shouldFail) {
            throw new Error(`simulated failure for ${task.name}`)
          }
          await new Promise((r) => setTimeout(r, 15))
          return { ok: true, taskName: task.name }
        },
      },
    })

    try {
      const p1 = storage.profiles.create({ name: 'Sched-P1' })

      // --- Part A: 2 个失败任务进 retry_wait (60s) 立刻释放并发槽，第 3 个正常任务 < 500ms 完成 ---
      const failTask1 = engine.createTask({
        name: 'Fail-1',
        profileId: p1.id,
        taskKind: 'profile_action',
        scheduleKind: 'interval',
        scheduleExpr: '60m',
        maxRetries: 2,
        retryBaseDelayMs: 60_000,
        payload: { shouldFail: true },
      })
      const failTask2 = engine.createTask({
        name: 'Fail-2',
        profileId: p1.id,
        taskKind: 'profile_action',
        scheduleKind: 'interval',
        scheduleExpr: '60m',
        maxRetries: 2,
        retryBaseDelayMs: 60_000,
        payload: { shouldFail: true },
      })
      const healthyTask = engine.createTask({
        name: 'Healthy-3',
        profileId: p1.id,
        taskKind: 'profile_action',
        scheduleKind: 'interval',
        scheduleExpr: '60m',
        maxRetries: 0,
        payload: { shouldFail: false },
      })

      const t0 = performance.now()
      const runF1 = await engine.runNow(failTask1.id)
      const runF2 = await engine.runNow(failTask2.id)
      const runOk = await engine.runNow(healthyTask.id)

      // 第 1 轮 tick 占满 2 个并发槽执行 2 个失败任务 -> 失败转入 retry_wait 并立刻释放槽位
      await engine.tick()
      await engine.waitForIdle()
      // 第 2 轮 tick 立刻认领第 3 个正常任务并执行完毕
      await engine.tick()
      await engine.waitForIdle()
      const elapsedMs = performance.now() - t0

      assert.ok(elapsedMs < 500, `Healthy task should complete in < 500ms, took ${elapsedMs.toFixed(1)}ms`)
      assert.equal(engine.getRun(runF1.id).state, 'retry_wait')
      assert.equal(engine.getRun(runF2.id).state, 'retry_wait')
      assert.equal(engine.getRun(runOk.id).state, 'succeeded')
      assert.equal(engine.stats().inFlightCount, 0)

      // 校验 retry_wait 的 nextAttemptAt 约 60 秒后
      const nextAttemptMs = Date.parse(engine.getRun(runF1.id).nextAttemptAt)
      assert.ok(nextAttemptMs - fakeNowMs >= 55_000)

      // --- Part B: 崩溃租约回收递增 fencing_token + 旧执行者迟到写入被拒绝 ---
      const idempTask = engine.createTask({
        name: 'Idempotent-Crash-Recovery',
        profileId: p1.id,
        taskKind: 'profile_action',
        scheduleKind: 'interval',
        scheduleExpr: '60m',
        idempotent: true,
        maxRetries: 2,
      })
      const crashRun = storage.scheduler.createRun({
        taskId: idempTask.id,
        profileId: p1.id,
        triggerKind: 'manual',
        scheduledAt: new Date(fakeNowMs).toISOString(),
        maxAttempts: 3,
      })

      // 1) worker-crashed 认领，获得 fencingToken = 1
      const claimed1 = storage.scheduler.claimNextRun({
        leaseOwner: 'worker-crashed',
        leaseDurationMs: 1000,
        nowIso: new Date(fakeNowMs).toISOString(),
      })
      assert.equal(claimed1?.id, crashRun.id)
      assert.equal(claimed1.fencingToken, 1)

      // 2) 模拟 worker-crashed 卡死崩溃，时间推进超过租约 TTL (+2000ms)
      fakeNowMs += 2000
      const reclaimed = storage.scheduler.reclaimExpiredLeases({
        nowIso: new Date(fakeNowMs).toISOString(),
      })
      assert.equal(reclaimed.requeued.length, 1)
      assert.equal(reclaimed.requeued[0].id, crashRun.id)
      assert.equal(reclaimed.requeued[0].fencingToken, 2)

      // 3) worker-healthy 重新认领，fencingToken 递增至 3
      const claimed2 = storage.scheduler.claimNextRun({
        leaseOwner: 'worker-healthy',
        leaseDurationMs: 5000,
        nowIso: new Date(fakeNowMs).toISOString(),
      })
      assert.equal(claimed2?.id, crashRun.id)
      assert.equal(claimed2.fencingToken, 3)

      // 4) 旧执行者 worker-crashed 凭过期 fencingToken=1 迟到写入 / 续租 / 释放，全部被硬拒！
      assert.throws(
        () =>
          storage.scheduler.updateRunWithFencing(crashRun.id, {
            fencingToken: 1,
            state: 'succeeded',
            result: { stale: true },
          }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'STALE_FENCING_TOKEN',
      )
      assert.throws(
        () =>
          storage.scheduler.releaseLease(crashRun.id, {
            leaseOwner: 'worker-crashed',
            fencingToken: 1,
            nextState: 'queued',
          }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'STALE_FENCING_TOKEN',
      )
      const staleHb = storage.scheduler.heartbeatRun(crashRun.id, {
        leaseOwner: 'worker-crashed',
        fencingToken: 1,
        nowIso: new Date(fakeNowMs).toISOString(),
      })
      assert.equal(staleHb.ok, false)

      // 5) 新执行者 worker-healthy 凭有效 fencingToken=3 正常写回成功
      const finalRun = storage.scheduler.updateRunWithFencing(crashRun.id, {
        fencingToken: 3,
        state: 'succeeded',
        result: { recoveredBy: 'worker-healthy' },
      })
      assert.equal(finalRun.state, 'succeeded')
      assert.equal(finalRun.result.recoveredBy, 'worker-healthy')
    } finally {
      await engine.shutdown()
      storage.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('Scenario 5 (Live Chrome 158): PageDriver v2 靶场 + 1 主 2 从窗口同步 0 轮询 & B9 CDP 地址栏导航同步', async (t) => {
    const chromePath = [
      process.env.SPECTRA_CHROME_PATH,
      process.env.SPECTRA_TEST_CHROME,
      'C:/Program Files/Google/Chrome/Application/chrome.exe',
      'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
      'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/usr/bin/google-chrome',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
    ].find((p) => p && existsSync(p))
    if (!chromePath) {
      if (process.env.SPECTRA_REQUIRE_CHROME === '1') {
        assert.fail('SPECTRA_REQUIRE_CHROME=1 启用但本机未找到 Chrome/Chromium 可执行文件')
      }
      t.skip('本机未安装 Chrome/Chromium')
      return
    }

    const tmp = mkdtempSync(join(tmpdir(), 'spectra-phase3-live-'))
    const vaultDir = join(tmp, 'vault')

    const rangeHtml = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Spectra PageDriver Range</title></head>
<body>
  <h1>Spectra Range Target</h1>
  <form id="demo-form" onsubmit="event.preventDefault()">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" value="" />
    <label for="pwd">Password</label>
    <input id="pwd" name="password" type="password" value="SuperSecretPass!99" />
    <label for="role">Role</label>
    <select id="role" name="role">
      <option value="viewer">Viewer</option>
      <option value="admin">Admin</option>
    </select>
    <label><input id="agree" type="checkbox" /> Accept Terms</label>
    <button id="alert-btn" type="button" onclick="window.__alertDone = true; setTimeout(() => alert('Spectra Dialog OK'), 10)">Trigger Alert</button>
    <button id="ajax-btn" type="button" onclick="loadAjax()">Fetch Secret API</button>
  </form>
  <div id="ajax-status">idle</div>
  <table id="metrics">
    <thead><tr><th>Metric</th><th>Value</th></tr></thead>
    <tbody><tr><td>Alpha</td><td>95</td></tr></tbody>
  </table>
  <script>
    function loadAjax() {
      document.getElementById('ajax-status').textContent = 'loading';
      fetch('/api/secret', {
        headers: { 'Authorization': 'Bearer live-secret-jwt-12345' }
      })
        .then(r => r.json())
        .then(d => { document.getElementById('ajax-status').textContent = 'loaded:' + d.tag; });
    }
  </script>
</body>
</html>`

    const syncHtml = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Spectra Sync Target</title></head>
<body><h1>Synced Navigation Destination</h1></body>
</html>`

    const webServer = createHttpServer((req, res) => {
      if (req.url === '/api/secret') {
        const timer = setTimeout(() => {
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': 'session_id=topsecretcookie999; HttpOnly',
          })
          res.end(JSON.stringify({ ok: true, tag: 'ajax-done' }))
        }, 100)
        timer.unref?.()
        return
      }
      if (req.url === '/sync-target') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(syncHtml)
        return
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(rangeHtml)
    })
    await new Promise((r) => webServer.listen(0, '127.0.0.1', r))
    const webPort = webServer.address().port
    const rangeUrl = `http://127.0.0.1:${webPort}/range`
    const syncTargetUrl = `http://127.0.0.1:${webPort}/sync-target`

    const storage = await openSpectraStorage({ dataDir: tmp, inMemory: false })
    const kernelManager = createKernelManager({
      vaultDir,
      kernelsRepo: storage.kernels,
      profilesRepo: storage.profiles,
      standardBrowserCandidates: [{ brand: 'chrome', name: 'Local Chrome', executablePath: chromePath }],
    })
    const pool = createBrowserPool({
      vaultDir,
      profilesRepo: storage.profiles,
      kernelManager,
    })
    const pageDriver = createPageDriver({
      browserPool: pool,
      downloadsRoot: join(tmp, 'downloads'),
    })
    const windowSync = createWindowSyncManager({
      browserPool: pool,
      heartbeatMs: 25_000,
    })

    const launchedPids = []

    try {
      // 创建 1 主 + 2 从共 3 个 Profile
      const masterProfile = storage.profiles.create({ name: 'Live-Master', startUrls: ['about:blank'] })
      const follower1 = storage.profiles.create({ name: 'Live-Follower-1', startUrls: ['about:blank'] })
      const follower2 = storage.profiles.create({ name: 'Live-Follower-2', startUrls: ['about:blank'] })

      // 启动 3 个无头 Chrome 158
      const [mLaunch, f1Launch, f2Launch] = await Promise.all([
        pool.launch(masterProfile.id, { headless: true }),
        pool.launch(follower1.id, { headless: true }),
        pool.launch(follower2.id, { headless: true }),
      ])
      launchedPids.push(mLaunch.pid, f1Launch.pid, f2Launch.pid)

      // ===================== Part A: PageDriver v2 全套实机验证 =====================
      // 提前开启网络捕获 + HAR 录制
      await pageDriver.networkInspect(masterProfile.id, { action: 'har_start' })

      const navRes = await pageDriver.navigate(masterProfile.id, { url: rangeUrl, waitUntil: 'stable' })
      assert.ok(navRes.url.includes('/range'))

      // 1. snapshot(a11y) + 密码框强制 [REDACTED]
      const snap1 = await pageDriver.snapshot(masterProfile.id, { mode: 'a11y' })
      assert.ok(snap1.refCount >= 4)
      assert.equal(
        snap1.yaml.includes('SuperSecretPass!99'),
        false,
        'Password plaintext must never appear in snapshot',
      )
      assert.ok(snap1.yaml.includes('[REDACTED]'), 'Password field must be redacted as [REDACTED]')

      // 2. extract(markdown) 含表格且密码脱敏
      const md = await pageDriver.extract(masterProfile.id, { format: 'markdown' })
      assert.ok(md.markdown.includes('Spectra Range Target'))
      assert.ok(md.markdown.includes('Alpha'))
      assert.equal(md.markdown.includes('SuperSecretPass!99'), false)

      // 3. type + form(select / check)
      const userRef = snap1.refs.find((r) => r.role === 'textbox' && !r.isPassword)?.ref
      const selectRef = snap1.refs.find((r) => r.role === 'combobox')?.ref
      const checkRef = snap1.refs.find((r) => r.role === 'checkbox')?.ref
      const alertBtnRef = snap1.refs.find((r) => r.role === 'button' && r.name.includes('Trigger Alert'))?.ref
      const ajaxBtnRef = snap1.refs.find(
        (r) => r.role === 'button' && r.name.includes('Fetch Secret API'),
      )?.ref
      assert.ok(
        userRef && selectRef && checkRef && alertBtnRef && ajaxBtnRef,
        'Expected refs must be present',
      )

      await pageDriver.type(masterProfile.id, { ref: userRef, text: 'spectra-agent', clear: true })
      await pageDriver.form(masterProfile.id, { action: 'select', ref: selectRef, values: ['admin'] })
      await pageDriver.form(masterProfile.id, { action: 'check', ref: checkRef, checked: true })

      // 4. snapshot(delta)
      const snapDelta = await pageDriver.snapshot(masterProfile.id, {
        mode: 'delta',
        previousSnapshotId: snap1.snapshotId,
      })
      assert.equal(snapDelta.deltaStats.fallbackFull, false)

      // 5. dialog(arm + click 触发 alert + inspect 历史校验 + handle 测试)
      const armRes = await pageDriver.dialog(masterProfile.id, { mode: 'arm', accept: true })
      assert.equal(armRes.armed, true)
      await pageDriver.click(masterProfile.id, { ref: alertBtnRef })
      let inspDialog = null
      const dlgDeadline = Date.now() + 3000
      while (Date.now() < dlgDeadline) {
        inspDialog = await pageDriver.dialog(masterProfile.id, { mode: 'inspect' })
        if (inspDialog.history.some((h) => h.message.includes('Spectra Dialog OK'))) break
        if (inspDialog.pending) {
          await pageDriver.dialog(masterProfile.id, { mode: 'handle', accept: true })
        }
        await new Promise((r) => setTimeout(r, 50))
      }
      assert.ok(
        inspDialog?.history.some((h) => h.message.includes('Spectra Dialog OK')),
        `Armed dialog handler must accept JS alert and record history (got: ${JSON.stringify(inspDialog)})`,
      )

      // 6. click 触发延迟 AJAX + wait(text & stable)
      await pageDriver.click(masterProfile.id, { ref: ajaxBtnRef })
      const waitText = await pageDriver.wait(masterProfile.id, {
        condition: 'text',
        text: 'loaded:ajax-done',
        timeoutMs: 5000,
      })
      assert.equal(waitText.matched ?? waitText.ok ?? true, true)
      const stableRes = await pageDriver.wait(masterProfile.id, { condition: 'stable', timeoutMs: 5000 })
      assert.equal(stableRes.stable, true)

      // 7. screenshot(fullPage + maskPasswords)
      const shot = await pageDriver.screenshot(masterProfile.id, { fullPage: true, maskPasswords: true })
      assert.equal(shot.format, 'png')
      assert.equal(shot.fullPage, true)
      assert.equal(shot.maskedPasswords, true)
      assert.ok(shot.maskedCount >= 1)
      assert.ok(shot.byteLength > 200)

      // 8. network(list / get 脱敏 + HAR 1.2)
      const netList = await pageDriver.networkInspect(masterProfile.id, { action: 'list' })
      const apiEntry = netList.entries.find((e) => String(e.url).includes('/api/secret'))
      assert.ok(apiEntry, 'Captured network list must include /api/secret')

      const netDetail = await pageDriver.networkInspect(masterProfile.id, {
        action: 'get',
        requestId: apiEntry.requestId,
      })
      const detailJson = JSON.stringify(netDetail)
      assert.equal(
        detailJson.includes('live-secret-jwt-12345'),
        false,
        'Authorization token must be redacted',
      )
      assert.equal(detailJson.includes('topsecretcookie999'), false, 'Set-Cookie value must be redacted')

      const harRes = await pageDriver.networkInspect(masterProfile.id, { action: 'har_stop' })
      assert.equal(harRes.har.log.version, '1.2')
      assert.ok(harRes.entryCount >= 1)
      assert.equal(JSON.stringify(harRes.har).includes('live-secret-jwt-12345'), false)

      // 释放 PageDriver 会话后再启动 WindowSync，保证主控 CDP 观测纯净
      pageDriver.disposeProfile(masterProfile.id)

      // ===================== Part B: 1 主 2 从窗口同步 0 轮询 & B9 CDP 地址栏导航同步 =====================
      const masterCdp = pool.getConnection(masterProfile.id).cdp
      const origSend = masterCdp.send.bind(masterCdp)
      let runtimeEnableCalls = 0
      let observeIdle = false
      let idlePollCalls = 0

      masterCdp.send = (method, params, opts) => {
        if (method === 'Runtime.enable') runtimeEnableCalls += 1
        if (observeIdle) idlePollCalls += 1
        return origSend(method, params, opts)
      }

      const syncStarted = await windowSync.start({
        masterProfileId: masterProfile.id,
        followerProfileIds: [follower1.id, follower2.id],
        settings: { syncNavigation: true },
      })
      assert.equal(syncStarted.state, 'running')
      assert.equal(syncStarted.followerProfileIds.length, 2)

      // 静默观测 450ms：验证零轮询（CDP 轮询计数 === 0）
      await new Promise((r) => setTimeout(r, 100))
      observeIdle = true
      await new Promise((r) => setTimeout(r, 450))
      observeIdle = false
      assert.equal(idlePollCalls, 0, `Expected 0 CDP polling calls during idle, got ${idlePollCalls}`)
      assert.equal(runtimeEnableCalls, 0, 'Runtime.enable must never be called')

      // 主控导航至 syncTargetUrl，验证 2 个受控端经 B9 CDP 地址栏导航同步自动跳转至同一 URL
      const masterPages = ((await origSend('Target.getTargets', {}))?.targetInfos ?? []).filter(
        (p) => p.type === 'page',
      )
      const mAttach = await origSend('Target.attachToTarget', {
        targetId: masterPages[0].targetId,
        flatten: true,
      })
      await origSend('Page.navigate', { url: syncTargetUrl }, { sessionId: mAttach.sessionId })

      const waitUrlForFollower = async (pid) => {
        const fCdp = pool.getConnection(pid).cdp
        const deadline = Date.now() + 8000
        while (Date.now() < deadline) {
          const infos = ((await fCdp.send('Target.getTargets', {}))?.targetInfos ?? []).filter(
            (p) => p.type === 'page',
          )
          if (infos.some((p) => p.url === syncTargetUrl)) return true
          await new Promise((r) => setTimeout(r, 80))
        }
        return false
      }

      const [f1Synced, f2Synced] = await Promise.all([
        waitUrlForFollower(follower1.id),
        waitUrlForFollower(follower2.id),
      ])
      assert.equal(f1Synced, true, 'Follower 1 must auto-navigate to syncTargetUrl via B9 CDP nav sync')
      assert.equal(f2Synced, true, 'Follower 2 must auto-navigate to syncTargetUrl via B9 CDP nav sync')
      assert.ok(windowSync.status().navSyncCount >= 1)
      assert.equal(runtimeEnableCalls, 0)

      await windowSync.stop('test_complete')
      assert.equal(windowSync.status().state, 'stopped')
    } finally {
      await windowSync.stop('finally_cleanup').catch(() => undefined)
      pageDriver.disposeAll()
      await pool.closeAll({ graceMs: 1500 }).catch(() => undefined)
      // 校验所有拉起的 Chrome 进程 0 残留
      await new Promise((r) => setTimeout(r, 200))
      for (const pid of launchedPids) {
        assert.equal(isProcessAlive(pid), false, `Chrome PID ${pid} must exit cleanly with 0 orphans`)
      }
      storage.close()
      webServer.closeAllConnections?.()
      await new Promise((r) => webServer.close(r))
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
