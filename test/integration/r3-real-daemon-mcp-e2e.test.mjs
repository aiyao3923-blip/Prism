/**
 * R3-B1 & R3-B5 零 Mock 全链路实机 E2E 集成测试：
 * - 真实 startDaemon()（零 mock pageDriver / 零 mock scheduler / 零 mock windowSync）
 * - 真实本机 Chrome 158（无头模式）+ 本地 HTTP 靶场
 * - 真实 HTTP POST /v2/mcp (MCP 2026-07-28) 全量验证：
 *   1) 启动期自动清理过期 7 天 `.enc` 旧备份 + GET /v2/mcp/status 契约字段 + 2026-07-28 initialize 返 400/-32022
 *   2) spectra_service (status 成功; start/restart 默认禁止客户端自批且控制面审批后真实返 503 SERVICE_UNAVAILABLE)
 *   3) spectra_profile_create / spectra_profile_list / spectra_profile_lifecycle (真实启停 Chrome)
 *   4) spectra_session (create / list / close)
 *   5) 全部 16 类页面与网络工具经真实 PageDriver 驱动真实 Chrome：
 *      tabs / navigate / snapshot / screenshot / click / type / press / form(select/check/upload) /
 *      pointer(hover/scroll/scroll_into_view/drag) / dialog / wait / extract / find /
 *      network_inspect / network_control / download_wait
 *   6) spectra_schedule (list / create / update / toggle / run_now / remove 全部经真实 SchedulerEngine 落库与执行)
 *   7) spectra_sync_control (status / start 透传 settings / stop) & spectra_sync_layout (tile / same_tabs / visit)
 *   8) 真实 CLI 子进程 (packages/cli/bin.mjs): profile list / snapshot / schedule list / sync status
 * - 所有 daemon / HTTP server / Chrome 进程在 finally 彻底清理，确保零孤儿进程。
 */

import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { promisify } from 'node:util'
import { startDaemon } from '../../packages/daemon/index.mjs'
import { isProcessAlive } from '../../packages/launcher/index.mjs'
import { MCP_ERROR_CODES } from '../../packages/mcp/protocol.mjs'
import { PROTOCOL_VERSION, SUPPORTED_VERSIONS } from '../../packages/mcp/tools.mjs'
import { encodeMcpHeaderValue } from '../../packages/mcp/transport-http.mjs'

const execFileAsync = promisify(execFile)

/**
 * Zero-keep-alive HTTP helper to prevent socket leaks.
 */
function httpCall(urlStr, { method = 'POST', headers = {}, body = undefined, timeoutMs = 25_000 } = {}) {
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

let rpcSeq = 1
function nextId() {
  rpcSeq += 1
  return `r3-${rpcSeq}`
}

function mcpCall(endpoint, token, method, params = {}, extraHeaders = {}) {
  const id = nextId()
  const headers = {
    authorization: `Bearer ${token}`,
    'x-spectra-session': `r3-batch-${Math.floor(rpcSeq / 15)}`,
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

async function callToolOk(endpoint, token, name, args = {}, extraParams = {}) {
  const res = await mcpCall(endpoint, token, 'tools/call', {
    name,
    arguments: args,
    ...extraParams,
  })
  assert.equal(res.status, 200, `Expected HTTP 200 for ${name}, got ${res.status}: ${res.text}`)
  assert.equal(res.json?.error, undefined, `Unexpected JSON-RPC error for ${name}: ${res.text}`)
  assert.equal(
    res.json?.result?.isError,
    undefined,
    `Unexpected tool error for ${name}: ${JSON.stringify(res.json?.result?.structuredContent)}`,
  )
  assert.equal(res.json?.result?.resultType, 'complete', `Expected complete result for ${name}`)
  return res.json.result
}

function decodeApprovalIdFromRequestState(requestState) {
  const parts = String(requestState).split('.')
  assert.equal(parts.length, 3, 'requestState must be v2.<payload>.<sig>')
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
  assert.ok(typeof payload.id === 'string' && payload.id.length > 0)
  return payload.id
}

async function runCliJson(dataDir, args) {
  const binPath = join(process.cwd(), 'packages', 'cli', 'bin.mjs')
  const { stdout } = await execFileAsync(process.execPath, [binPath, '--data-dir', dataDir, ...args], {
    timeout: 20_000,
    env: { ...process.env, SPECTRA_DATA_DIR: dataDir },
  })
  return JSON.parse(stdout.trim())
}

describe('R3 Zero-Mock Real Daemon + Live Chrome 158 + MCP + Scheduler + WindowSync + CLI E2E', () => {
  it('全链路零 Mock 实机打通（Daemon / Chrome 158 / 16类页面网络工具 / 调度器 / 窗口同步 / CLI）', async (t) => {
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

    const tmpRoot = mkdtempSync(join(tmpdir(), 'spectra-r3-e2e-'))
    const dataDir = join(tmpRoot, 'data')
    const vaultDir = join(dataDir, 'vault')
    const uploadDir = join(tmpRoot, 'uploads')
    mkdirSync(vaultDir, { recursive: true })
    mkdirSync(uploadDir, { recursive: true })

    // 预置一个已过期的 7 天 .enc 备份文件与一个未过期的 .enc 备份文件，验证 Daemon 启动自动清理
    const expiredBackupPath = join(vaultDir, 'legacy-backup-2020-01-01.enc')
    const freshBackupPath = join(vaultDir, 'legacy-backup-2099-01-01.enc')
    writeFileSync(
      expiredBackupPath,
      JSON.stringify({ expiresAt: '2020-01-01T00:00:00.000Z', iv_b64: 'AA==' }),
      'utf8',
    )
    writeFileSync(
      freshBackupPath,
      JSON.stringify({ expiresAt: '2099-01-01T00:00:00.000Z', iv_b64: 'AA==' }),
      'utf8',
    )

    const sampleUploadFile = join(uploadDir, 'r3-upload-proof.txt')
    writeFileSync(sampleUploadFile, 'Spectra R3 real upload payload\n', 'utf8')

    // 启动本地真实 HTTP 靶场
    const rangeHtml = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Spectra R3 E2E Range</title></head>
<body>
  <h1 id="main-title">Spectra R3 E2E Range</h1>
  <form id="demo-form" onsubmit="event.preventDefault(); document.getElementById('submit-state').textContent='submitted';">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" value="" data-test-attr="r3-attr-value" />
    <label for="pwd">Password</label>
    <input id="pwd" name="password" type="password" value="UltraSecretR3!Pass" />
    <label for="role">Role</label>
    <select id="role" name="role">
      <option value="viewer">Viewer</option>
      <option value="admin">Admin</option>
    </select>
    <label><input id="agree" type="checkbox" /> Accept Terms</label>
    <label for="upload-file">Attachment</label>
    <input id="upload-file" type="file" />
    <button id="hover-btn" type="button" onmouseover="document.getElementById('hover-state').textContent='hovered'">Hover Target</button>
    <button id="alert-btn" type="button" onclick="setTimeout(() => alert('R3 Dialog Confirmed'), 10)">Trigger Dialog</button>
    <button id="ajax-btn" type="button" onclick="loadSecretApi()">Fetch Secret API</button>
    <button id="click-counter" type="button" onclick="window.__clicks=(window.__clicks||0)+1; this.textContent='Clicks:'+window.__clicks">Clicks:0</button>
  </form>
  <div id="submit-state">idle</div>
  <div id="hover-state">unhovered</div>
  <div id="ajax-result">pending</div>
  <div style="display:flex;gap:16px;margin:12px 0;">
    <button id="drag-src" type="button" style="width:90px;height:40px;">Drag Source</button>
    <button id="drag-dst" type="button" style="width:90px;height:40px;" onmouseup="document.getElementById('drag-state').textContent='dropped'">Drag Target</button>
  </div>
  <div id="drag-state">not-dropped</div>
  <a id="dl-link" href="/download/spectra-e2e-report.txt">Download Report</a>
  <a id="page2-link" href="/page2">Go To Page 2</a>
  <table id="metrics">
    <thead><tr><th>Metric</th><th>Value</th></tr></thead>
    <tbody><tr><td>Latency</td><td>12ms</td></tr><tr><td>Throughput</td><td>999</td></tr></tbody>
  </table>
  <ul id="items"><li>Alpha Item</li><li>Beta Item</li></ul>
  <div style="height:1200px;"></div>
  <button id="bottom-btn" type="button">Bottom Anchor</button>
  <script>
    function loadSecretApi() {
      document.getElementById('ajax-result').textContent = 'loading';
      fetch('/api/secret', {
        headers: { 'Authorization': 'Bearer r3-live-secret-jwt-token' }
      })
        .then(r => r.json())
        .then(d => { document.getElementById('ajax-result').textContent = 'done:' + d.tag; });
    }
  </script>
</body>
</html>`

    const page2Html = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Spectra R3 Page Two</title></head>
<body><h1 id="p2-heading">Spectra Page Two</h1></body>
</html>`

    const syncVisitHtml = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Spectra Sync Visit</title></head>
<body><h1>Synced Visit Destination</h1></body>
</html>`

    const webServer = createHttpServer((req, res) => {
      if (req.url === '/api/secret') {
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'set-cookie': 'session_id=r3-topsecret-cookie; HttpOnly',
        })
        res.end(JSON.stringify({ ok: true, tag: 'r3-ok' }))
        return
      }
      if (req.url === '/download/spectra-e2e-report.txt') {
        const content = 'Spectra R3 real download content\n'
        const timer = setTimeout(() => {
          res.writeHead(200, {
            'content-type': 'text/plain; charset=utf-8',
            'content-disposition': 'attachment; filename="spectra-e2e-report.txt"',
            'content-length': String(Buffer.byteLength(content)),
          })
          res.end(content)
        }, 350)
        timer.unref?.()
        return
      }
      if (req.url === '/page2') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(page2Html)
        return
      }
      if (req.url === '/sync-visit') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(syncVisitHtml)
        return
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(rangeHtml)
    })
    await new Promise((resolve) => webServer.listen(0, '127.0.0.1', () => resolve(undefined)))
    const webPort = /** @type {import('node:net').AddressInfo} */ (webServer.address()).port
    const rangeUrl = `http://127.0.0.1:${webPort}/range`
    const page2Url = `http://127.0.0.1:${webPort}/page2`
    const syncVisitUrl = `http://127.0.0.1:${webPort}/sync-visit`

    let daemon = null
    const launchedPids = []

    try {
      // 启动真实 Daemon（零 Mock，全真实存储 / 浏览器池 / PageDriver / Scheduler / WindowSync）
      daemon = await startDaemon({
        dataDir,
        httpPort: 0,
        enableHttp: true,
        enableSchedulerLoop: true,
        mcpSseKeepAliveMs: 0,
        allowedFileRoots: [uploadDir],
        schedulerOptions: { pollIntervalMs: 100 },
        windowSyncOptions: { heartbeatMs: 25_000 },
      })

      assert.equal(daemon.alreadyRunning, false)
      assert.ok(daemon.httpEndpoint, 'Daemon must expose loopback httpEndpoint')

      // 验证启动时自动清理过期 7 天 .enc 备份，保留未过期备份
      assert.equal(existsSync(expiredBackupPath), false, 'Expired .enc backup must be purged on startup')
      assert.equal(existsSync(freshBackupPath), true, 'Unexpired .enc backup must be preserved')

      const base = daemon.httpEndpoint
      const mcpEndpoint = `${base}/v2/mcp`
      const token = daemon.controlToken
      const authHeaders = { authorization: `Bearer ${token}` }

      // 1. 验证 GET /v2/mcp/status 完整契约字段
      const statusRes = await httpCall(`${base}/v2/mcp/status`, {
        method: 'GET',
        headers: authHeaders,
      })
      assert.equal(statusRes.status, 200)
      assert.equal(statusRes.json.data.protocolVersion, PROTOCOL_VERSION)
      assert.deepEqual(statusRes.json.data.supportedVersions, [...SUPPORTED_VERSIONS])
      assert.equal(statusRes.json.data.mcpPath, '/v2/mcp')
      assert.equal(statusRes.json.data.httpEndpoint, base)

      // 2. 验证 Modern 2026-07-28 调用已废弃 initialize 严格返 400 + -32022（不静默降级）
      const badModernInit = await mcpCall(mcpEndpoint, token, 'initialize', {
        protocolVersion: PROTOCOL_VERSION,
      })
      assert.equal(badModernInit.status, 400)
      assert.equal(badModernInit.json.error.code, MCP_ERROR_CODES.UNSUPPORTED_PROTOCOL_VERSION)

      // 3. 验证 spectra_service (status 成功; start/restart 经控制面审批后真实返 503 SERVICE_UNAVAILABLE)
      const svcStatus = await callToolOk(mcpEndpoint, token, 'spectra_service', { action: 'status' })
      assert.equal(svcStatus.structuredContent.ok, true)
      assert.equal(svcStatus.structuredContent.status, 'running')

      for (const action of ['start', 'restart']) {
        const r1 = await mcpCall(mcpEndpoint, token, 'tools/call', {
          name: 'spectra_service',
          arguments: { action },
        })
        assert.equal(r1.status, 200)
        assert.equal(r1.json.result.resultType, 'input_required')
        const requestState = r1.json.result.requestState

        // 默认 allowClientElicitationApproval=false：客户端 inputResponses 绝不可自批
        const selfApproveAttempt = await mcpCall(mcpEndpoint, token, 'tools/call', {
          name: 'spectra_service',
          arguments: { action },
          requestState,
          inputResponses: { approval: { action: 'accept', content: { approved: true, scope: 'once' } } },
        })
        assert.equal(selfApproveAttempt.json.result.isError, true)
        assert.equal(selfApproveAttempt.json.result.structuredContent.error.code, 'HITL_NOT_APPROVED')

        // 通过本地控制面 POST /v2/mcp/approvals/:id/decide 真实人工批准
        const approvalId = decodeApprovalIdFromRequestState(requestState)
        const decideRes = await httpCall(
          `${base}/v2/mcp/approvals/${encodeURIComponent(approvalId)}/decide`,
          {
            method: 'POST',
            headers: authHeaders,
            body: { decision: 'approved_once' },
          },
        )
        assert.equal(decideRes.status, 200)

        // 重放携带 requestState -> 真实返回 SERVICE_UNAVAILABLE（绝非假成功）
        const r2 = await mcpCall(mcpEndpoint, token, 'tools/call', {
          name: 'spectra_service',
          arguments: { action },
          requestState,
        })
        assert.equal(r2.status, 200)
        assert.equal(r2.json.result.isError, true)
        assert.equal(r2.json.result.structuredContent.error.code, 'SERVICE_UNAVAILABLE')
      }

      // 4. 开启 Profile 创建策略 + 创建 2 个真实 Profile + 授权 + 真实启动 Chrome 158
      const polRes = await httpCall(`${base}/v2/mcp/policy`, {
        method: 'PUT',
        headers: authHeaders,
        body: { enabled: true, allowProfileCreation: true },
      })
      assert.equal(polRes.status, 200)

      const createdMaster = await callToolOk(mcpEndpoint, token, 'spectra_profile_create', {
        name: 'R3-E2E-Master',
        startUrls: ['about:blank'],
      })
      const createdFollower = await callToolOk(mcpEndpoint, token, 'spectra_profile_create', {
        name: 'R3-E2E-Follower',
        startUrls: ['about:blank'],
      })
      const masterId = createdMaster.structuredContent.id
      const followerId = createdFollower.structuredContent.id
      assert.ok(masterId && followerId && masterId !== followerId)

      for (const pid of [masterId, followerId]) {
        const permRes = await httpCall(`${base}/v2/mcp/permissions/${encodeURIComponent(pid)}`, {
          method: 'PUT',
          headers: authHeaders,
          body: { enabled: true, capabilities: ['read', 'interact', 'files', 'network', 'admin'] },
        })
        assert.equal(permRes.status, 200)
      }

      const listedProfiles = await callToolOk(mcpEndpoint, token, 'spectra_profile_list', { state: 'all' })
      assert.equal(listedProfiles.structuredContent.total, 2)

      // 真实启动两个无头 Chrome 158 实例
      const [launchMaster, launchFollower] = await Promise.all([
        callToolOk(mcpEndpoint, token, 'spectra_profile_lifecycle', {
          profileId: masterId,
          action: 'start',
          headless: true,
        }),
        callToolOk(mcpEndpoint, token, 'spectra_profile_lifecycle', {
          profileId: followerId,
          action: 'start',
          headless: true,
        }),
      ])
      if (launchMaster.structuredContent?.pid) launchedPids.push(launchMaster.structuredContent.pid)
      if (launchFollower.structuredContent?.pid) launchedPids.push(launchFollower.structuredContent.pid)

      const masterLifeStatus = await callToolOk(mcpEndpoint, token, 'spectra_profile_lifecycle', {
        profileId: masterId,
        action: 'status',
      })
      assert.equal(masterLifeStatus.structuredContent.running, true)

      // 5. spectra_session (create / list / close)
      const sessCreate = await callToolOk(mcpEndpoint, token, 'spectra_session', {
        action: 'create',
        profileId: masterId,
      })
      const taskSessionHandle = sessCreate.structuredContent.taskSessionHandle
      assert.ok(typeof taskSessionHandle === 'string' && taskSessionHandle.startsWith('ts_'))

      const sessList = await callToolOk(mcpEndpoint, token, 'spectra_session', {
        action: 'list',
        profileId: masterId,
      })
      assert.equal(sessList.structuredContent.total, 1)

      // ===================== 6. 全部 16 类页面与网络工具（真实 PageDriver + Chrome 158） =====================

      // (1) spectra_network_control (har_start) 提前开启网络捕获
      const harStartRes = await callToolOk(mcpEndpoint, token, 'spectra_network_control', {
        profileId: masterId,
        taskSessionHandle,
        action: 'har_start',
      })
      assert.equal(harStartRes.structuredContent.recording, true)

      // (2) spectra_tabs (list / open / select / close)
      const tabsInitial = await callToolOk(mcpEndpoint, token, 'spectra_tabs', {
        profileId: masterId,
        action: 'list',
      })
      assert.ok(tabsInitial.structuredContent.targets.length >= 1)
      const mainTargetId = tabsInitial.structuredContent.targets[0].targetId

      const openedTab = await callToolOk(mcpEndpoint, token, 'spectra_tabs', {
        profileId: masterId,
        action: 'open',
        url: page2Url,
      })
      const extraTargetId = openedTab.structuredContent.targetId
      assert.ok(extraTargetId && extraTargetId !== mainTargetId)

      await callToolOk(mcpEndpoint, token, 'spectra_tabs', {
        profileId: masterId,
        action: 'select',
        targetId: mainTargetId,
      })
      const closedTab = await callToolOk(mcpEndpoint, token, 'spectra_tabs', {
        profileId: masterId,
        action: 'close',
        targetId: extraTargetId,
      })
      assert.equal(closedTab.structuredContent.closed, true)

      // (3) spectra_navigate (goto -> page2 -> back -> forward -> reload -> back to range)
      const navRange = await callToolOk(mcpEndpoint, token, 'spectra_navigate', {
        profileId: masterId,
        taskSessionHandle,
        action: 'goto',
        url: rangeUrl,
        waitUntil: 'networkidle',
      })
      assert.ok(navRange.structuredContent.url.includes('/range'))

      await callToolOk(mcpEndpoint, token, 'spectra_navigate', {
        profileId: masterId,
        taskSessionHandle,
        action: 'goto',
        url: page2Url,
        waitUntil: 'load',
      })
      await callToolOk(mcpEndpoint, token, 'spectra_wait', {
        profileId: masterId,
        condition: 'url',
        url: '/page2',
        timeoutMs: 5000,
      })
      const navBack = await callToolOk(mcpEndpoint, token, 'spectra_navigate', {
        profileId: masterId,
        action: 'back',
        waitUntil: 'load',
      })
      assert.ok(navBack.structuredContent.url.includes('/range'))

      const navFwd = await callToolOk(mcpEndpoint, token, 'spectra_navigate', {
        profileId: masterId,
        action: 'forward',
        waitUntil: 'load',
      })
      assert.ok(navFwd.structuredContent.url.includes('/page2'))

      await callToolOk(mcpEndpoint, token, 'spectra_navigate', {
        profileId: masterId,
        action: 'back',
        waitUntil: 'load',
      })
      await callToolOk(mcpEndpoint, token, 'spectra_navigate', {
        profileId: masterId,
        action: 'reload',
        waitUntil: 'networkidle',
      })

      // (4) spectra_snapshot (a11y + schema) + 密码强制脱敏
      const snapA11y = await callToolOk(mcpEndpoint, token, 'spectra_snapshot', {
        profileId: masterId,
        taskSessionHandle,
        mode: 'a11y',
      })
      assert.ok(snapA11y.structuredContent.refCount >= 5)
      assert.equal(
        snapA11y.structuredContent.yaml.includes('UltraSecretR3!Pass'),
        false,
        'Password must never leak in a11y snapshot',
      )
      assert.ok(snapA11y.structuredContent.yaml.includes('[REDACTED]'))

      const snapSchema = await callToolOk(mcpEndpoint, token, 'spectra_snapshot', {
        profileId: masterId,
        mode: 'schema',
      })
      assert.equal(snapSchema.structuredContent.mode, 'schema')

      const refs = snapA11y.structuredContent.refs
      const userRef = refs.find((r) => r.role === 'textbox' && !r.isPassword)?.ref
      const selectRef = refs.find((r) => r.role === 'combobox')?.ref
      const checkRef = refs.find((r) => r.role === 'checkbox')?.ref
      const hoverBtnRef = refs.find((r) => r.role === 'button' && r.name.includes('Hover Target'))?.ref
      const alertBtnRef = refs.find((r) => r.role === 'button' && r.name.includes('Trigger Dialog'))?.ref
      const ajaxBtnRef = refs.find((r) => r.role === 'button' && r.name.includes('Fetch Secret API'))?.ref
      const clickBtnRef = refs.find((r) => r.role === 'button' && r.name.includes('Clicks:0'))?.ref
      const dragSrcRef = refs.find((r) => r.role === 'button' && r.name.includes('Drag Source'))?.ref
      const dragDstRef = refs.find((r) => r.role === 'button' && r.name.includes('Drag Target'))?.ref
      const bottomBtnRef = refs.find((r) => r.role === 'button' && r.name.includes('Bottom Anchor'))?.ref
      const dlLinkRef = refs.find((r) => r.role === 'link' && r.name.includes('Download Report'))?.ref
      const uploadRef = refs.find(
        (r) => (r.role === 'button' || r.role === 'file') && r.name.includes('Attachment'),
      )?.ref

      assert.ok(
        userRef &&
          selectRef &&
          checkRef &&
          hoverBtnRef &&
          alertBtnRef &&
          ajaxBtnRef &&
          clickBtnRef &&
          dragSrcRef &&
          dragDstRef &&
          bottomBtnRef &&
          dlLinkRef,
        'All expected target refs must exist in live snapshot',
      )

      // (5) spectra_screenshot (viewport + fullPage)
      const shotViewport = await callToolOk(mcpEndpoint, token, 'spectra_screenshot', {
        profileId: masterId,
        fullPage: false,
        maskSensitive: true,
      })
      assert.equal(shotViewport.content[0].type, 'image')
      assert.equal(shotViewport.content[0].mimeType, 'image/png')
      assert.ok(shotViewport.content[0].data.length > 100)

      const shotFull = await callToolOk(mcpEndpoint, token, 'spectra_screenshot', {
        profileId: masterId,
        fullPage: true,
      })
      assert.equal(shotFull.content[0].type, 'image')

      // (6) spectra_type
      await callToolOk(mcpEndpoint, token, 'spectra_type', {
        profileId: masterId,
        ref: userRef,
        text: 'r3-agent-user',
        clear: true,
      })

      // (7) spectra_press (single key + key sequence)
      await callToolOk(mcpEndpoint, token, 'spectra_press', {
        profileId: masterId,
        key: 'Enter',
      })
      await callToolOk(mcpEndpoint, token, 'spectra_press', {
        profileId: masterId,
        keys: ['Tab'],
      })
      await callToolOk(mcpEndpoint, token, 'spectra_wait', {
        profileId: masterId,
        condition: 'text',
        text: 'submitted',
        timeoutMs: 5000,
      })

      // (8) spectra_click (ref click + point click)
      await callToolOk(mcpEndpoint, token, 'spectra_click', {
        profileId: masterId,
        ref: clickBtnRef,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_wait', {
        profileId: masterId,
        condition: 'text',
        text: 'Clicks:1',
        timeoutMs: 5000,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_click', {
        profileId: masterId,
        x: 5,
        y: 5,
      })

      // (9) spectra_form (select / check / upload with real control-plane HITL approval)
      const selRes = await callToolOk(mcpEndpoint, token, 'spectra_form', {
        profileId: masterId,
        action: 'select',
        ref: selectRef,
        values: ['admin'],
      })
      assert.equal(selRes.structuredContent.ok, true)

      const chkRes = await callToolOk(mcpEndpoint, token, 'spectra_form', {
        profileId: masterId,
        action: 'check',
        ref: checkRef,
        checked: true,
      })
      assert.equal(chkRes.structuredContent.checked, true)

      if (uploadRef) {
        const upArgs = {
          profileId: masterId,
          action: 'upload',
          ref: uploadRef,
          files: [sampleUploadFile],
        }
        const upR1 = await mcpCall(mcpEndpoint, token, 'tools/call', {
          name: 'spectra_form',
          arguments: upArgs,
        })
        assert.equal(upR1.json.result.resultType, 'input_required')
        const upState = upR1.json.result.requestState
        const upApprovalId = decodeApprovalIdFromRequestState(upState)
        const upDecide = await httpCall(
          `${base}/v2/mcp/approvals/${encodeURIComponent(upApprovalId)}/decide`,
          {
            method: 'POST',
            headers: authHeaders,
            body: { decision: 'approved_once' },
          },
        )
        assert.equal(upDecide.status, 200)
        const upR2 = await callToolOk(mcpEndpoint, token, 'spectra_form', upArgs, {
          requestState: upState,
        })
        assert.equal(upR2.structuredContent.ok, true)
      }

      // (10) spectra_pointer (hover / scroll / scroll_into_view / drag)
      await callToolOk(mcpEndpoint, token, 'spectra_pointer', {
        profileId: masterId,
        action: 'hover',
        ref: hoverBtnRef,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_wait', {
        profileId: masterId,
        condition: 'text',
        text: 'hovered',
        timeoutMs: 5000,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_pointer', {
        profileId: masterId,
        action: 'drag',
        ref: dragSrcRef,
        targetRef: dragDstRef,
        steps: 6,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_pointer', {
        profileId: masterId,
        action: 'scroll_into_view',
        ref: bottomBtnRef,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_pointer', {
        profileId: masterId,
        action: 'scroll',
        deltaY: -400,
      })

      // (11) spectra_dialog (arm -> click alert -> inspect)
      await callToolOk(mcpEndpoint, token, 'spectra_dialog', {
        profileId: masterId,
        mode: 'arm',
        accept: true,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_click', {
        profileId: masterId,
        ref: alertBtnRef,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_wait', {
        condition: 'sleep',
        milliseconds: 120,
      })
      const dlgInspect = await callToolOk(mcpEndpoint, token, 'spectra_dialog', {
        profileId: masterId,
        mode: 'inspect',
      })
      assert.ok(dlgInspect.structuredContent.history.length >= 1)

      // (12) spectra_wait (stable / element / text / sleep) + 触发带敏感头的 API 请求
      await callToolOk(mcpEndpoint, token, 'spectra_click', {
        profileId: masterId,
        ref: ajaxBtnRef,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_wait', {
        profileId: masterId,
        condition: 'text',
        text: 'done:r3-ok',
        timeoutMs: 5000,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_wait', {
        profileId: masterId,
        condition: 'element',
        selector: '#metrics',
        timeoutMs: 5000,
      })
      const stableRes = await callToolOk(mcpEndpoint, token, 'spectra_wait', {
        profileId: masterId,
        condition: 'stable',
        timeoutMs: 8000,
      })
      assert.equal(stableRes.structuredContent.matched, true)

      // (13) spectra_extract (text / markdown / attribute / table / list / rect)
      const extText = await callToolOk(mcpEndpoint, token, 'spectra_extract', {
        profileId: masterId,
        format: 'text',
        maxLength: 5000,
      })
      assert.ok(String(extText.structuredContent.text ?? '').includes('Spectra R3 E2E Range'))

      const extMd = await callToolOk(mcpEndpoint, token, 'spectra_extract', {
        profileId: masterId,
        format: 'markdown',
      })
      assert.ok(String(extMd.structuredContent.markdown ?? '').includes('Latency'))
      assert.equal(String(extMd.structuredContent.markdown ?? '').includes('UltraSecretR3!Pass'), false)

      const extAttr = await callToolOk(mcpEndpoint, token, 'spectra_extract', {
        profileId: masterId,
        format: 'attribute',
        ref: userRef,
        attribute: 'data-test-attr',
      })
      assert.equal(extAttr.structuredContent.items?.[0]?.value, 'r3-attr-value')

      const extTable = await callToolOk(mcpEndpoint, token, 'spectra_extract', {
        profileId: masterId,
        format: 'table',
      })
      assert.ok(
        Array.isArray(extTable.structuredContent.tables) && extTable.structuredContent.tables.length >= 1,
      )

      const extList = await callToolOk(mcpEndpoint, token, 'spectra_extract', {
        profileId: masterId,
        format: 'list',
      })
      assert.ok(Array.isArray(extList.structuredContent.items) && extList.structuredContent.items.length >= 2)

      const extRect = await callToolOk(mcpEndpoint, token, 'spectra_extract', {
        profileId: masterId,
        format: 'rect',
        ref: userRef,
      })
      assert.ok(typeof extRect.structuredContent.rect?.width === 'number')

      // (14) spectra_find
      const found = await callToolOk(mcpEndpoint, token, 'spectra_find', {
        profileId: masterId,
        query: 'Fetch Secret API',
        limit: 5,
      })
      assert.ok(Array.isArray(found.structuredContent.matches) && found.structuredContent.matches.length >= 1)

      // (15) spectra_network_inspect (list / get 脱敏验证) & spectra_network_control (har_stop / set_offline / clear)
      const netList = await callToolOk(mcpEndpoint, token, 'spectra_network_inspect', {
        profileId: masterId,
        action: 'list',
        limit: 50,
      })
      const secretEntry = (netList.structuredContent.entries ?? []).find((e) =>
        String(e.url ?? '').includes('/api/secret'),
      )
      assert.ok(secretEntry, 'Captured network entries must include /api/secret')
      assert.equal(
        JSON.stringify(secretEntry).includes('r3-live-secret-jwt-token'),
        false,
        'Authorization secret must be redacted by default',
      )

      const netGet = await callToolOk(mcpEndpoint, token, 'spectra_network_inspect', {
        profileId: masterId,
        action: 'get',
        requestId: secretEntry.requestId,
      })
      assert.equal(
        JSON.stringify(netGet.structuredContent).includes('r3-topsecret-cookie'),
        false,
        'Set-Cookie secret must be redacted by default',
      )

      const harStop = await callToolOk(mcpEndpoint, token, 'spectra_network_control', {
        profileId: masterId,
        action: 'har_stop',
      })
      assert.equal(harStop.structuredContent.har?.log?.version, '1.2')

      await callToolOk(mcpEndpoint, token, 'spectra_network_control', {
        profileId: masterId,
        action: 'set_offline',
        offline: true,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_network_control', {
        profileId: masterId,
        action: 'set_offline',
        offline: false,
      })
      await callToolOk(mcpEndpoint, token, 'spectra_network_control', {
        profileId: masterId,
        action: 'clear',
      })

      // (16) spectra_download_wait（点击触发服务端延迟响应的真实附件下载，再经 waitDownload 等待落盘完成）
      await callToolOk(mcpEndpoint, token, 'spectra_click', {
        profileId: masterId,
        ref: dlLinkRef,
      })
      const dlResult = await callToolOk(mcpEndpoint, token, 'spectra_download_wait', {
        profileId: masterId,
        filenamePattern: 'spectra-e2e-report',
        timeoutMs: 12_000,
      })
      assert.equal(dlResult.structuredContent.status, 'completed')
      assert.equal(dlResult.structuredContent.completed, true)
      assert.ok(String(dlResult.structuredContent.suggestedFilename ?? '').includes('spectra-e2e-report'))

      // 关闭 taskSessionHandle
      const sessClose = await callToolOk(mcpEndpoint, token, 'spectra_session', {
        action: 'close',
        taskSessionHandle,
      })
      assert.equal(sessClose.structuredContent.closed, true)

      // ===================== 7. spectra_schedule（真实 SchedulerEngine 落库与执行） =====================
      const schedList0 = await callToolOk(mcpEndpoint, token, 'spectra_schedule', { action: 'list' })
      assert.equal(schedList0.structuredContent.total, 0)

      const schedCreated = await callToolOk(mcpEndpoint, token, 'spectra_schedule', {
        action: 'create',
        name: 'R3-Real-Pipeline',
        profileId: masterId,
        taskKind: 'action_pipeline',
        scheduleExpr: '0 3 * * *',
        timezone: 'Etc/UTC',
        payload: {
          steps: [{ id: 'step-snap', type: 'snapshot', mode: 'a11y' }],
        },
      })
      const taskId = schedCreated.structuredContent.id
      assert.ok(typeof taskId === 'string' && taskId.length > 0)

      const schedUpdated = await callToolOk(mcpEndpoint, token, 'spectra_schedule', {
        action: 'update',
        taskId,
        name: 'R3-Real-Pipeline-Updated',
      })
      assert.equal(schedUpdated.structuredContent.name, 'R3-Real-Pipeline-Updated')

      // toggle off -> toggle on
      const toggledOff = await callToolOk(mcpEndpoint, token, 'spectra_schedule', {
        action: 'toggle',
        taskId,
        enabled: false,
      })
      assert.equal(toggledOff.structuredContent.enabled, false)

      const toggledOn = await callToolOk(mcpEndpoint, token, 'spectra_schedule', {
        action: 'toggle',
        taskId,
        enabled: true,
      })
      assert.equal(toggledOn.structuredContent.enabled, true)

      // run_now 真实入队并由真实 SchedulerEngine + WorkflowRunner 执行成功
      const runNowRes = await callToolOk(mcpEndpoint, token, 'spectra_schedule', {
        action: 'run_now',
        taskId,
      })
      const runId = runNowRes.structuredContent.id
      assert.ok(runId)

      let finalRun = null
      const runDeadline = Date.now() + 10_000
      while (Date.now() < runDeadline) {
        finalRun = daemon.schedulerEngine.getRun(runId)
        if (finalRun.state === 'succeeded' || finalRun.state === 'failed' || finalRun.state === 'dlq') {
          break
        }
        await new Promise((r) => setTimeout(r, 80))
      }
      assert.equal(finalRun?.state, 'succeeded', `Expected scheduled run to succeed, got ${finalRun?.state}`)

      // ===================== 8. spectra_sync_control & spectra_sync_layout（真实 WindowSyncManager） =====================
      const syncStatus0 = await callToolOk(mcpEndpoint, token, 'spectra_sync_control', { action: 'status' })
      assert.equal(syncStatus0.structuredContent.state, 'stopped')

      const syncStarted = await callToolOk(mcpEndpoint, token, 'spectra_sync_control', {
        action: 'start',
        masterProfileId: masterId,
        followerProfileIds: [followerId],
        options: { syncClicks: true, syncNavigation: true, delayMinMs: 0, delayMaxMs: 0 },
      })
      assert.equal(syncStarted.structuredContent.state, 'running')
      assert.equal(syncStarted.structuredContent.settings.syncNavigation, true)
      assert.equal(syncStarted.structuredContent.settings.delayMaxMs, 0)

      const tileRes = await callToolOk(mcpEndpoint, token, 'spectra_sync_layout', {
        action: 'tile',
        profileIds: [masterId, followerId],
        bounds: { x: 0, y: 0, width: 1280, height: 720 },
      })
      assert.equal(tileRes.structuredContent.action, 'tile')
      assert.equal(tileRes.structuredContent.placements.length, 2)

      const visitRes = await callToolOk(mcpEndpoint, token, 'spectra_sync_layout', {
        action: 'visit',
        profileIds: [masterId, followerId],
        url: syncVisitUrl,
      })
      assert.equal(visitRes.structuredContent.action, 'visit')
      assert.equal(visitRes.structuredContent.results.length, 2)

      const sameTabsRes = await callToolOk(mcpEndpoint, token, 'spectra_sync_layout', {
        action: 'same_tabs',
        profileIds: [masterId, followerId],
      })
      assert.equal(sameTabsRes.structuredContent.action, 'same_tabs')
      assert.ok(sameTabsRes.structuredContent.results.length >= 1)

      // ===================== 9. 真实 CLI 子进程命令（packages/cli/bin.mjs） =====================
      const cliProfiles = await runCliJson(dataDir, ['profile', 'list'])
      assert.equal(cliProfiles.ok, true)
      assert.ok(cliProfiles.data.items.length >= 2)

      const cliSnap = await runCliJson(dataDir, ['snapshot', '-p', masterId, '--mode', 'a11y'])
      assert.equal(cliSnap.ok, true)
      assert.ok(typeof cliSnap.data.yaml === 'string' && cliSnap.data.yaml.length > 0)

      const cliSched = await runCliJson(dataDir, ['schedule', 'list'])
      assert.equal(cliSched.ok, true)
      assert.equal(cliSched.data.total, 1)

      const cliSync = await runCliJson(dataDir, ['sync', 'status'])
      assert.equal(cliSync.ok, true)
      assert.equal(cliSync.data.state, 'running')

      // 清理计划任务与窗口同步并关闭两个真实 Chrome 实例
      const schedRemoved = await callToolOk(mcpEndpoint, token, 'spectra_schedule', {
        action: 'remove',
        taskId,
      })
      assert.equal(schedRemoved.structuredContent.removed, true)

      const syncStopped = await callToolOk(mcpEndpoint, token, 'spectra_sync_control', { action: 'stop' })
      assert.equal(syncStopped.structuredContent.state, 'stopped')

      await callToolOk(mcpEndpoint, token, 'spectra_profile_lifecycle', {
        profileId: masterId,
        action: 'close',
      })
      await callToolOk(mcpEndpoint, token, 'spectra_profile_lifecycle', {
        profileId: followerId,
        action: 'close',
      })
    } finally {
      if (daemon) {
        await daemon.shutdown({ mode: 'graceful', stopBrowsers: true }).catch(() => undefined)
      }
      await new Promise((resolve) => webServer.close(() => resolve(undefined)))
      for (const pid of launchedPids) {
        if (pid) {
          assert.equal(isProcessAlive(pid), false, `Chrome process ${pid} must exit cleanly`)
        }
      }
      rmSync(tmpRoot, { recursive: true, force: true })
    }
  })
})
