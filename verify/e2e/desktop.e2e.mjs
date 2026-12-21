#!/usr/bin/env node
/**
 * Spectra v2 Phase 4 — 真实 Electron 45.8.2 安全审计 / UX / 500 Profile 100Hz 流畅度 / 干净机冷启动全链路 E2E
 *
 * 覆盖全部 Phase 4 硬验收项：
 * 1. 真实 Electron 45.8.2 启动 + node:sqlite + 单文件 CJS Preload (sandbox: true)
 * 2. 安全审计：nodeIntegration=false/sandbox=true/contextIsolation=true、XSS 纯文本渲染、0 CSP 违规、
 *    导航/弹窗拦截、非法 IPC channel 与畸形参数拒绝
 * 3. UX：浅/深/系统三态切换、中英文切换、8 页面切换零报错、二次确认 AlertDialog、HITL 审批触发
 * 4. 500 固定种子 Profile × 100Hz 模拟流量 × 3 秒连续虚拟滚动：
 *    验证主进程推送频率 <= 1 Hz、虚拟滚动生效、帧间隔 median <= 16.7ms / P95 <= 20ms
 * 5. 干净机器冷启动实测（B2 闭环）：
 *    - ASAR 0 测试代码、ASAR 外独立 Node 24 + Daemon + CLI + SKILL.md
 *    - Electron Fuses RunAsNode=false 熔断实测
 *    - 清空系统 PATH 中 node 后冷启动 Spectra.exe -> 自动拉起 Daemon -> spectra.cmd + MCP 2026-07-28 全部成功
 */

import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { CdpConnection } from '../../packages/core/cdp/connection.mjs'
import { startDaemon } from '../../packages/daemon/index.mjs'

const ROOT = resolve(fileURLToPath(import.meta.url), '../../..')
const APP_DIR = join(ROOT, 'app')
const ELECTRON_EXE = join(
  APP_DIR,
  'node_modules/electron/dist',
  process.platform === 'win32' ? 'electron.exe' : 'electron',
)
const PACKED_DIR = join(ROOT, 'dist/win-unpacked')
const PACKED_EXE = join(PACKED_DIR, 'Spectra.exe')

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms))
}

function killTree(pid) {
  if (!pid || pid <= 0) return
  try {
    if (process.platform === 'win32') {
      spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true })
    } else {
      process.kill(pid, 'SIGKILL')
    }
  } catch {
    // already dead
  }
}

function killByCmdContains(marker) {
  if (!marker || process.platform !== 'win32') return
  try {
    const safe = marker.replace(/'/g, "''")
    spawnSync(
      'powershell',
      [
        '-NoProfile',
        '-Command',
        `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*${safe}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
      ],
      { stdio: 'ignore', windowsHide: true, timeout: 6000 },
    )
  } catch {
    // ignore
  }
}

function safeRmDir(dirPath) {
  for (let i = 0; i < 6; i += 1) {
    try {
      rmSync(dirPath, { recursive: true, force: true })
      return
    } catch {
      spawnSync(process.execPath, ['-e', 'setTimeout(() => {}, 150)'], { stdio: 'ignore' })
    }
  }
}

function ipcRequest(socketPath, token, method, path, body) {
  return new Promise((resolvePromise, rejectPromise) => {
    const payload = body !== undefined ? JSON.stringify(body) : undefined
    const req = httpRequest(
      {
        socketPath,
        method,
        path,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
          ...(payload !== undefined
            ? { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(payload)) }
            : {}),
        },
        timeout: 15_000,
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
            json = { raw: text }
          }
          resolvePromise({ status: res.statusCode ?? 0, json })
        })
      },
    )
    req.on('error', rejectPromise)
    if (payload !== undefined) req.write(payload)
    req.end()
  })
}

async function waitForCdpTarget(port, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`)
      if (res.ok) {
        const list = await res.json()
        const target = list.find(
          (t) =>
            t.type === 'page' &&
            typeof t.webSocketDebuggerUrl === 'string' &&
            (t.url?.includes('index.html') || t.title === 'Spectra'),
        )
        if (target) return target
      }
    } catch {
      // retry
    }
    await sleep(150)
  }
  throw new Error(`Timed out waiting for Electron renderer CDP target on port ${port}`)
}

async function evalJs(cdp, expression) {
  const res = await cdp.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  })
  if (res.exceptionDetails) {
    const msg = res.exceptionDetails.exception?.description ?? res.exceptionDetails.text ?? 'Eval failed'
    throw new Error(`Renderer eval error: ${msg}`)
  }
  return res.result?.value
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))
  return sorted[idx]
}

/**
 * 创建一个本地 Named Pipe 透明代理，连接到真实 Daemon，
 * 同时在 /v2/events SSE 流上支持按需向 Electron 主进程注入 100Hz 模拟流量帧。
 */
async function createSseStormProxy(realIpcPath, proxyDataDir) {
  const hash8 = createHash('sha256').update(proxyDataDir.toLowerCase()).digest('hex').slice(0, 8)
  const proxyIpcPath =
    process.platform === 'win32'
      ? `\\\\.\\pipe\\spectra-v2-${hash8}`
      : join(proxyDataDir, 'runtime', 'daemon.sock')

  const sseClients = new Set()

  const server = createServer((req, res) => {
    const upstream = httpRequest(
      {
        socketPath: realIpcPath,
        method: req.method,
        path: req.url,
        headers: req.headers,
      },
      (upRes) => {
        res.writeHead(upRes.statusCode ?? 500, upRes.headers)
        if (req.url?.startsWith('/v2/events') && upRes.statusCode === 200) {
          sseClients.add(res)
          res.on('close', () => sseClients.delete(res))
        }
        upRes.pipe(res)
      },
    )
    upstream.on('error', (err) => {
      if (!res.headersSent) res.writeHead(502)
      res.end(String(err))
    })
    req.pipe(upstream)
  })

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen)
    server.listen(proxyIpcPath, () => resolveListen())
  })

  return {
    proxyIpcPath,
    emitTrafficFrame(items) {
      const frame = `event: profiles.traffic_batch\ndata: ${JSON.stringify({ items, count: items.length, flushedAt: new Date().toISOString() })}\n\n`
      for (const client of [...sseClients]) {
        if (client.writableEnded || client.destroyed) {
          sseClients.delete(client)
          continue
        }
        try {
          client.write(frame)
        } catch {
          sseClients.delete(client)
        }
      }
    },
    emitHitlEvent(approval) {
      const frame = `event: mcp.approval_requested\ndata: ${JSON.stringify(approval)}\n\n`
      for (const client of [...sseClients]) {
        if (client.writableEnded || client.destroyed) {
          sseClients.delete(client)
          continue
        }
        try {
          client.write(frame)
        } catch {
          sseClients.delete(client)
        }
      }
    },
    async close() {
      for (const client of sseClients) {
        try {
          client.end()
        } catch {
          // ignore
        }
      }
      await new Promise((r) => server.close(() => r()))
    },
  }
}

async function runSuiteA() {
  console.log('\n=== [Suite A] Electron 45.8.2 安全审计 / UX / 500 Profile 100Hz 滚动帧率 E2E ===')
  assert.ok(existsSync(ELECTRON_EXE), `Missing Electron binary: ${ELECTRON_EXE}`)

  const realDataDir = mkdtempSync(join(tmpdir(), 'spectra-p4-real-'))
  const proxyDataDir = mkdtempSync(join(tmpdir(), 'spectra-p4-ui-'))
  mkdirSync(join(proxyDataDir, 'runtime'), { recursive: true })

  const daemon = await startDaemon({ dataDir: realDataDir, httpPort: 0, enableHttp: true })
  const proxy = await createSseStormProxy(daemon.ipcPath, proxyDataDir)

  // 写入指向透明代理的 daemon-state.json，让 Electron 主进程自动连入代理
  writeFileSync(
    join(proxyDataDir, 'runtime', 'daemon-state.json'),
    JSON.stringify({
      schemaVersion: 2,
      instanceId: daemon.instanceId,
      pid: process.pid,
      nodeVersion: process.version,
      sqliteVersion: daemon.state?.sqliteVersion ?? '3.54.1',
      ipcPath: proxy.proxyIpcPath,
      httpEndpoint: daemon.httpEndpoint,
      controlToken: daemon.controlToken,
    }),
    'utf8',
  )

  const debugPort = 19220 + Math.floor(Math.random() * 500)
  const electronProc = spawn(
    ELECTRON_EXE,
    [APP_DIR, `--remote-debugging-port=${debugPort}`, '--disable-gpu-sandbox'],
    {
      env: {
        ...process.env,
        SPECTRA_DATA_DIR: proxyDataDir,
        SPECTRA_ALLOW_MULTI_INSTANCE: '1',
      },
      stdio: 'pipe',
      windowsHide: false,
    },
  )

  let cdp = null
  const metricsReport = {}

  try {
    // 1. 批量创建 499 个固定种子 Profile，最后创建带 XSS Payload 的环境（排在默认最新列表首位，确保立即可见渲染）
    const seedIds = []
    for (let batch = 0; batch < 5; batch += 1) {
      const count = batch === 4 ? 99 : 100
      const profiles = []
      for (let i = 0; i < count; i += 1) {
        const idx = batch * 100 + i + 1
        profiles.push({
          name: `seed-profile-${String(idx).padStart(3, '0')}`,
          groupName: `group-${idx % 5}`,
        })
      }
      const res = await ipcRequest(daemon.ipcPath, daemon.controlToken, 'POST', '/v2/profiles/batch', {
        profiles,
      })
      assert.equal(res.status, 201, `Batch ${batch} 创建失败`)
      for (const item of res.json.data.items) seedIds.push(item.id)
    }

    await sleep(20)
    const xssPayload = '<img src=x onerror="window.__xssPwned=1"><script>window.__xssScript=1</script>'
    const createdXss = await ipcRequest(daemon.ipcPath, daemon.controlToken, 'POST', '/v2/profiles', {
      name: xssPayload,
      groupName: 'security-xss',
    })
    assert.equal(createdXss.status, 201, '创建 XSS 测试环境应成功')
    seedIds.push(createdXss.json.data.id)
    assert.equal(seedIds.length, 500, '必须准确创建 500 个固定种子 Profile')

    // 2. 连接 Electron 主窗口渲染器 CDP
    const target = await waitForCdpTarget(debugPort)
    cdp = new CdpConnection(target.webSocketDebuggerUrl)
    await cdp.connect()
    await cdp.send('Runtime.enable')
    await cdp.send('Page.enable')

    const cspViolations = []
    const pageErrors = []
    cdp.on('Runtime.exceptionThrown', (params) => {
      pageErrors.push(params.exceptionDetails?.text ?? 'exception')
    })

    // 等待前端应用挂载完成并加载完 500 个环境，同时确保页面已刷出最新列表
    let loadedCount = 0
    for (let i = 0; i < 40; i += 1) {
      loadedCount = await evalJs(
        cdp,
        `(async () => {
          if (!window.spectra) return -1
          const res = await window.spectra.invoke('profiles:list', { includeDeleted: false, limit: 500 })
          return res?.ok ? (res.data?.items?.length ?? 0) : -2
        })()`,
      )
      if (loadedCount === 500) break
      await sleep(250)
    }
    assert.equal(loadedCount, 500, `渲染器经 IPC 应拉取 500 个环境，实得 ${loadedCount}`)

    // 点击刷新按钮确保 React store 已同步最新 500 个环境（含顶部 XSS 行）
    await evalJs(
      cdp,
      `(async () => {
        const btns = [...document.querySelectorAll('main button')]
        const refreshBtn = btns.find((b) => /刷新|Refresh/i.test(b.textContent || ''))
        refreshBtn?.click()
        for (let i = 0; i < 30; i += 1) {
          if ((document.body.textContent || '').includes('<img src=x onerror=')) return true
          await new Promise((r) => setTimeout(r, 100))
        }
        return false
      })()`,
    )

    // 3. 安全审计断言
    const secAudit = await evalJs(
      cdp,
      `(async () => {
        const initialViolations = []
        const probeViolations = []
        let inProbe = false
        document.addEventListener('securitypolicyviolation', (e) => {
          const item = { directive: e.violatedDirective, blockedURI: e.blockedURI }
          if (inProbe) probeViolations.push(item)
          else initialViolations.push(item)
        })

        // 3.1 沙箱与隔离检查
        const hasNodeGlobals =
          typeof window.require !== 'undefined' ||
          typeof window.process !== 'undefined' ||
          typeof window.Buffer !== 'undefined' ||
          typeof window.global !== 'undefined'

        // 3.2 非法 IPC channel & 畸形参数拒绝
        const badChannel = await window.spectra.invoke('evil:shell-exec', { cmd: 'calc' })
        const badPayload = await window.spectra.invoke('profiles:get', { id: '' })

        // 3.3 检查 XSS payload 纯文本渲染
        const bodyText = document.body.textContent || ''
        const hasXssLiteralText = bodyText.includes('<img src=x onerror=')
        const xssExecuted = Boolean(window.__xssPwned || window.__xssScript)

        // 3.4 检查正常渲染期 0 CSP 违规，并随后用主动探针验证严格 CSP 拦截 eval 与内联脚本
        inProbe = true
        let evalBlocked = false
        try {
          // eslint-disable-next-line no-eval
          eval('1 + 1')
        } catch {
          evalBlocked = true
        }
        const s = document.createElement('script')
        s.textContent = 'window.__inlineScriptRan = true'
        document.head.appendChild(s)
        await new Promise((r) => setTimeout(r, 80))
        const inlineBlocked = !window.__inlineScriptRan

        // 3.5 检查 window.open 弹窗拦截
        const popup = window.open('https://evil.example.com')
        const popupDenied = popup === null

        // 3.6 获取 AppInfo 验证 Electron 45.8.2
        const appInfoRes = await window.spectra.invoke('app:info')

        return {
          hasNodeGlobals,
          badChannel,
          badPayload,
          hasXssLiteralText,
          xssExecuted,
          evalBlocked,
          inlineBlocked,
          popupDenied,
          initialCspViolations: initialViolations.length,
          probeCspViolations: probeViolations.length,
          appInfo: appInfoRes?.ok ? appInfoRes.data : null,
          beforeNavUrl: location.href,
        }
      })()`,
    )

    assert.equal(secAudit.hasNodeGlobals, false, 'sandbox/nodeIntegration=false 下禁止暴露 Node 全局对象')
    assert.equal(secAudit.badChannel.ok, false)
    assert.equal(secAudit.badChannel.code, 'FORBIDDEN_CHANNEL', '必须拒绝白名单外 IPC 通道')
    assert.equal(secAudit.badPayload.ok, false)
    assert.equal(secAudit.badPayload.code, 'VALIDATION_ERROR', '必须拒绝畸形 IPC 参数')
    assert.equal(secAudit.hasXssLiteralText, true, 'XSS payload 环境名应作为纯文本渲染展示')
    assert.equal(secAudit.xssExecuted, false, 'XSS payload 绝对不能被执行')
    assert.equal(secAudit.initialCspViolations, 0, '正常渲染期间不得产生任何 CSP 违规')
    assert.ok(secAudit.probeCspViolations >= 1, '主动注入内联脚本/eval 探针必须被严格 CSP 拦截并触发违规事件')
    assert.equal(secAudit.evalBlocked, true, '严格 CSP 必须阻止 eval()')
    assert.equal(secAudit.inlineBlocked, true, '严格 CSP 必须阻止内联 <script> 执行')
    assert.equal(secAudit.popupDenied, true, 'setWindowOpenHandler 必须拒绝未知外部弹窗')
    assert.equal(secAudit.appInfo?.electronVersion, '45.8.2', '运行中 Electron 版本必须为 45.8.2')

    // 3.7 验证 will-navigate 拦截外部跳转
    await evalJs(cdp, `(() => { try { location.href = 'https://evil.example.com' } catch {} return true })()`)
    await sleep(350)
    const afterNavUrl = await evalJs(cdp, 'location.href')
    assert.ok(afterNavUrl.includes('index.html'), `外部导航必须被 will-navigate 拦截，当前 URL: ${afterNavUrl}`)

    // 4. UX 实测：浅/深/系统三态切换 + 中英文切换 + 8 页面切换 + 二次确认弹窗 + HITL 弹窗
    const uxResult = await evalJs(
      cdp,
      `(async () => {
        const waitFrame = () => new Promise((r) => setTimeout(r, 40))

        // 切换主题三次（light / dark / system）
        const headerBtns = [...document.querySelectorAll('header button')]
        const themeBtn = headerBtns[0]
        const langBtn = headerBtns[1]
        const themesSeen = []
        const bgColorsSeen = []
        for (let i = 0; i < 3; i += 1) {
          themeBtn.click()
          await waitFrame()
          themesSeen.push(document.documentElement.dataset.theme)
          bgColorsSeen.push(getComputedStyle(document.documentElement).getPropertyValue('--bg-canvas').trim())
        }

        // 切换中英文
        const langBefore = document.documentElement.lang
        langBtn.click()
        await waitFrame()
        const langAfter = document.documentElement.lang
        langBtn.click()
        await waitFrame()

        // 遍历侧边栏 8 个页面
        const navBtns = [...document.querySelectorAll('aside nav button')]
        for (const btn of navBtns) {
          btn.click()
          await waitFrame()
        }
        // 回到 Profiles 页面
        navBtns[0].click()
        await waitFrame()

        // 测试删除二次确认弹窗（点击第一行删除按钮，再点取消）
        const deleteBtn = document.querySelector('main button[title="删除"], main button[title="Delete"]')
        let confirmDialogOpened = false
        if (deleteBtn) {
          deleteBtn.click()
          await waitFrame()
          confirmDialogOpened = Boolean(document.querySelector('[role="alertdialog"]'))
          const cancelBtn = document.querySelector('[role="alertdialog"] button')
          cancelBtn?.click()
          await waitFrame()
        }

        return {
          themesSeen,
          bgColorsSeen,
          langBefore,
          langAfter,
          navCount: navBtns.length,
          confirmDialogOpened,
        }
      })()`,
    )

    assert.ok(uxResult.themesSeen.includes('light') && uxResult.themesSeen.includes('dark'), `主题必须可切换浅色与深色: ${JSON.stringify(uxResult.themesSeen)}`)
    assert.ok(new Set(uxResult.bgColorsSeen).size >= 2, '浅色与深色 --bg-canvas 颜色值必须不同')
    assert.notEqual(uxResult.langBefore, uxResult.langAfter, '中英文切换必须更新 document.lang')
    assert.equal(uxResult.navCount, 8, '侧边栏必须具备 8 个核心业务页面')
    assert.equal(uxResult.confirmDialogOpened, true, '高危删除动作必须触发二次确认弹窗')
    console.log('[Suite A] Security + UX checks passed, testing HITL...')

    // 4.2 触发 HITL 审批事件，确认 HitlModal 真实弹出
    proxy.emitHitlEvent({
      id: 'hitl-e2e-001',
      profileId: seedIds[0],
      tool: 'spectra_file_upload',
      riskSummary: 'E2E test high-risk file upload approval',
      decision: 'pending',
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      createdAt: new Date().toISOString(),
    })
    await sleep(180)
    const hitlRendered = await evalJs(
      cdp,
      `(() => {
        const txt = document.body.textContent || ''
        const ok = txt.includes('spectra_file_upload') && txt.includes('E2E test high-risk file upload approval')
        const denyBtn = [...document.querySelectorAll('button')].find((b) => /拒绝|Deny/i.test(b.textContent || ''))
        denyBtn?.click()
        return { ok, visibility: document.visibilityState }
      })()`,
    )
    console.log('[Suite A] HITL result:', hitlRendered)
    assert.equal(hitlRendered.ok, true, 'HITL 审批请求必须弹出 HitlModal 并展示工具与风险摘要')

    // 5. 500 固定种子 Profile × 100Hz 模拟流量 × 3 秒连续虚拟滚动压测
    console.log('[Suite A] Starting 500-profile 100Hz 3s virtual scroll benchmark...')
    // 在渲染器挂载推送计数器与实时流速校验
    await evalJs(
      cdp,
      `(() => {
        window.__metricsPushCount = 0
        window.__metricsLatestProfiles = 0
        window.__metricsMaxRxBps = 0
        window.__metricsLastTs = 0
        window.__metricsUnsub = window.spectra.onMetricsBatch((batch) => {
          window.__metricsPushCount += 1
          const entries = Object.values(batch?.profiles || {})
          window.__metricsLatestProfiles = Math.max(window.__metricsLatestProfiles, entries.length)
          if (batch?.ts) window.__metricsLastTs = Number(batch.ts)
          for (const item of entries) {
            if (item && Number(item.rxBps) > window.__metricsMaxRxBps) {
              window.__metricsMaxRxBps = Number(item.rxBps)
            }
          }
        })
      })()`,
    )

    // 后台按 performance.now() 补帧节奏以真实 >= 100Hz（每 10ms 一帧，3 秒内 >= 300 帧）连续发射 500 Profile 流量帧
    let emittedFrames = 0
    const stormStart = performance.now()
    const emitOneTrafficFrame = () => {
      emittedFrames += 1
      const items = []
      // 每次更新 60 个环境形成高密度风暴（覆盖全部 500 环境）
      const start = (emittedFrames * 60) % 500
      for (let i = 0; i < 60; i += 1) {
        const pid = seedIds[(start + i) % 500]
        items.push({
          profileId: pid,
          rxBps: 1024 + ((emittedFrames * 37 + i) % 500_000),
          txBps: 512 + ((emittedFrames * 19 + i) % 100_000),
          rxBytes: emittedFrames * 1024,
          txBytes: emittedFrames * 512,
          activeConns: (i % 8) + 1,
        })
      }
      proxy.emitTrafficFrame(items)
    }
    emitOneTrafficFrame()
    const stormTimer = setInterval(() => {
      const elapsedMs = performance.now() - stormStart
      const targetFrames = Math.floor(elapsedMs / 10) + 1
      while (emittedFrames < targetFrames) {
        emitOneTrafficFrame()
      }
    }, 4)

    const scrollBench = await evalJs(
      cdp,
      `(async () => {
        const scroller = document.querySelector('main div.overflow-auto')
        if (!scroller) throw new Error('Virtual table scroll container not found')
        const countVirtualRows = () =>
          [...scroller.querySelectorAll('div')].filter((el) => (el.style.transform || '').includes('translate')).length
        const renderedRowsBefore = countVirtualRows()

        // 热身 250ms，稳定帧率
        await new Promise((r) => setTimeout(r, 250))
        window.__metricsPushCount = 0
        window.__metricsLatestProfiles = 0
        window.__metricsMaxRxBps = 0

        const deltas = []
        let last = performance.now()
        const start = last
        let pos = 0
        const maxScroll = Math.max(1000, scroller.scrollHeight - scroller.clientHeight)

        await new Promise((resolveDone) => {
          function tick(now) {
            const dt = now - last
            last = now
            deltas.push(dt)
            pos = (pos + 48) % maxScroll
            scroller.scrollTop = pos
            if (now - start >= 3000) {
              resolveDone()
            } else {
              requestAnimationFrame(tick)
            }
          }
          requestAnimationFrame(tick)
        })

        const renderedRowsAfter = countVirtualRows()
        const pushCount = window.__metricsPushCount
        const latestProfiles = window.__metricsLatestProfiles
        const maxRxBps = window.__metricsMaxRxBps
        const lastBatchTs = window.__metricsLastTs
        window.__metricsUnsub?.()
        return {
          renderedRowsBefore,
          renderedRowsAfter,
          pushCount,
          latestProfiles,
          maxRxBps,
          lastBatchTs,
          deltas,
          durationMs: performance.now() - start,
        }
      })()`,
    )

    clearInterval(stormTimer)

    // 剔除首帧冷启动间隔
    const sortedDeltas = scrollBench.deltas.slice(1).sort((a, b) => a - b)
    const medianMs = percentile(sortedDeltas, 50)
    const p95Ms = percentile(sortedDeltas, 95)
    const pushHz = scrollBench.pushCount / (scrollBench.durationMs / 1000)

    metricsReport.suiteA = {
      electronVersion: secAudit.appInfo?.electronVersion,
      profilesLoaded: loadedCount,
      emittedFrames100Hz: emittedFrames,
      rendererPushCount3s: scrollBench.pushCount,
      rendererReceivedProfiles: scrollBench.latestProfiles,
      rendererMaxRxBps: scrollBench.maxRxBps,
      pushHz: Number(pushHz.toFixed(2)),
      virtualDomRows: scrollBench.renderedRowsAfter,
      frameCount: sortedDeltas.length,
      frameMedianMs: Number(medianMs.toFixed(2)),
      frameP95Ms: Number(p95Ms.toFixed(2)),
      pageErrors: pageErrors.length,
    }
    console.log('[Suite A Metrics]', JSON.stringify(metricsReport.suiteA, null, 2))

    assert.ok(
      emittedFrames >= 300,
      `100Hz 流量发射器 3 秒内必须真实发出 >= 300 帧，实得 ${emittedFrames}`,
    )
    assert.ok(
      scrollBench.renderedRowsAfter > 0 && scrollBench.renderedRowsAfter < 80,
      `TanStack Virtual 必须生效（DOM 行数应在 1..79，实得 ${scrollBench.renderedRowsAfter}）`,
    )
    assert.ok(
      scrollBench.pushCount >= 2 && scrollBench.pushCount <= 4,
      `主进程 1Hz 聚合器必须真实推送且节流：3 秒内推送次数应在 2..4，实得 ${scrollBench.pushCount}`,
    )
    assert.ok(
      scrollBench.latestProfiles > 0 && scrollBench.maxRxBps > 0,
      `渲染器必须实际收到最新实时流速更新（profiles=${scrollBench.latestProfiles}, maxRxBps=${scrollBench.maxRxBps}）`,
    )
    assert.ok(medianMs <= 16.7, `滚动帧间隔 median 应 <= 16.7ms，实得 ${medianMs.toFixed(2)}ms`)
    assert.ok(p95Ms <= 20.0, `滚动帧间隔 P95 应 <= 20ms，实得 ${p95Ms.toFixed(2)}ms`)
    assert.equal(pageErrors.length, 0, `渲染器不应有未捕获页面错误，实得 ${pageErrors.join('; ')}`)
    console.log('✅ Suite A 全部通过！')
  } finally {
    if (cdp) {
      try {
        await cdp.close()
      } catch {
        // ignore
      }
    }
    killTree(electronProc.pid)
    await proxy.close()
    await daemon.shutdown({ mode: 'graceful', stopBrowsers: true })
    await sleep(300)
    rmSync(realDataDir, { recursive: true, force: true })
    rmSync(proxyDataDir, { recursive: true, force: true })
  }

  return metricsReport.suiteA
}

async function runSuiteB() {
  console.log('\n=== [Suite B] 干净机器冷启动 + ASAR/extraResources 审计 + Electron Fuses RunAsNode=false ===')
  assert.ok(existsSync(PACKED_EXE), `缺少打包产物 ${PACKED_EXE}，请先运行 npm --prefix app run pack:dir`)

  // 1. 审计 app.asar 精确 8 文件清单、0 测试代码、0 node_modules
  const asarBuf = readFileSync(join(PACKED_DIR, 'resources/app.asar'))
  const headerLen = asarBuf.readUInt32LE(12)
  const header = JSON.parse(asarBuf.subarray(16, 16 + headerLen).toString('utf8'))
  const asarFiles = []
  const walk = (node, prefix = '') => {
    for (const [k, v] of Object.entries(node.files ?? {})) {
      const p = prefix ? `${prefix}/${k}` : k
      if (v.files) walk(v, p)
      else asarFiles.push(p)
    }
  }
  walk(header)
  assert.equal(
    asarFiles.length,
    8,
    `app.asar 文件数必须精确等于 8，实得 ${asarFiles.length}: ${asarFiles.join(', ')}`,
  )
  for (const f of asarFiles) {
    assert.ok(!/\.(test|spec)\./i.test(f), `ASAR 不应含测试代码: ${f}`)
    assert.ok(!f.includes('node_modules/'), `ASAR 不应含冗余 node_modules: ${f}`)
  }

  // 2. 审计 ASAR 外部 extraResources 与随包独立 Node 24 + SHA-256 校验文件
  const bundledNode = join(PACKED_DIR, 'resources/runtime/node.exe')
  const bundledNodeShaFile = join(PACKED_DIR, 'resources/runtime/node.sha256')
  const bundledDaemon = join(PACKED_DIR, 'resources/app-core/packages/daemon/index.mjs')
  const bundledCli = join(PACKED_DIR, 'resources/app-core/packages/cli/bin.mjs')
  const bundledSkill = join(PACKED_DIR, 'resources/app-core/skills/spectra-browser/SKILL.md')
  const cliShim = join(PACKED_DIR, 'bin/spectra.cmd')
  for (const required of [
    bundledNode,
    bundledNodeShaFile,
    bundledDaemon,
    bundledCli,
    bundledSkill,
    cliShim,
  ]) {
    assert.ok(existsSync(required), `缺少打包外部资源: ${required}`)
  }
  const bundledNodeVer = execFileSync(bundledNode, ['-v'], { encoding: 'utf8' }).trim()
  assert.ok(bundledNodeVer.startsWith('v24.'), `独立随包 Node 必须为 v24.x，实得: ${bundledNodeVer}`)
  const expectedSha = readFileSync(bundledNodeShaFile, 'utf8').trim().split(/\s+/)[0]
  const actualSha = createHash('sha256').update(readFileSync(bundledNode)).digest('hex')
  assert.equal(actualSha, expectedSha, 'resources/runtime/node.sha256 校验和必须与 node.exe 一致')

  // 3. 使用 @electron/fuses getCurrentFuseWire 直接读取 Spectra.exe 二进制 Fuse Wire 并做实机熔断验证
  const fusesMod = await import(
    pathToFileURL(join(APP_DIR, 'node_modules/@electron/fuses/dist/index.js')).href
  )
  const fusesConst = await import(
    pathToFileURL(join(APP_DIR, 'node_modules/@electron/fuses/dist/constants.js')).href
  )
  const { getCurrentFuseWire, FuseV1Options } = fusesMod
  const { FuseState } = fusesConst
  const fuseWire = await getCurrentFuseWire(PACKED_EXE)
  assert.equal(
    fuseWire[FuseV1Options.RunAsNode],
    FuseState.DISABLE,
    `Spectra.exe Fuse RunAsNode 必须为 DISABLE(${FuseState.DISABLE})，实得 ${fuseWire[FuseV1Options.RunAsNode]}`,
  )
  assert.equal(
    fuseWire[FuseV1Options.OnlyLoadAppFromAsar],
    FuseState.ENABLE,
    `Spectra.exe Fuse OnlyLoadAppFromAsar 必须为 ENABLE(${FuseState.ENABLE})，实得 ${fuseWire[FuseV1Options.OnlyLoadAppFromAsar]}`,
  )
  assert.equal(
    fuseWire[FuseV1Options.EnableEmbeddedAsarIntegrityValidation],
    FuseState.ENABLE,
    `Spectra.exe Fuse EnableEmbeddedAsarIntegrityValidation 必须为 ENABLE(${FuseState.ENABLE})，实得 ${fuseWire[FuseV1Options.EnableEmbeddedAsarIntegrityValidation]}`,
  )
  assert.equal(fuseWire[FuseV1Options.EnableNodeOptionsEnvironmentVariable], FuseState.DISABLE)
  assert.equal(fuseWire[FuseV1Options.EnableNodeCliInspectArguments], FuseState.DISABLE)
  const fuseTmpDir = mkdtempSync(join(tmpdir(), 'spectra-p4-fuse-'))
  try {
    const fuseCheck = spawnSync(PACKED_EXE, ['-e', "console.log('RUN_AS_NODE_BYPASSED')"], {
      env: {
        ...process.env,
        ELECTRON_RUN_AS_NODE: '1',
        SPECTRA_HIDE_WINDOW: '1',
        SPECTRA_ALLOW_MULTI_INSTANCE: '1',
        SPECTRA_DATA_DIR: fuseTmpDir,
      },
      timeout: 2500,
      encoding: 'utf8',
      windowsHide: true,
    })
    assert.ok(
      !(fuseCheck.stdout || '').includes('RUN_AS_NODE_BYPASSED'),
      'RunAsNode Fuse 已被禁用，ELECTRON_RUN_AS_NODE=1 绝对不能执行 JS 脚本！',
    )
    if (fuseCheck.pid) killTree(fuseCheck.pid)
    // 若因 RunAsNode 失效而进入 GUI 模式拉起了临时 Daemon，立刻优雅回收
    const fuseStateFile = join(fuseTmpDir, 'runtime/daemon-state.json')
    if (existsSync(fuseStateFile)) {
      try {
        const st = JSON.parse(readFileSync(fuseStateFile, 'utf8'))
        if (st?.ipcPath && st?.controlToken) {
          await ipcRequest(st.ipcPath, st.controlToken, 'POST', '/v2/daemon/shutdown', {
            mode: 'graceful',
            stopBrowsers: true,
          })
        }
        if (st?.pid) killTree(st.pid)
      } catch {
        // ignore
      }
    }
  } finally {
    killByCmdContains(fuseTmpDir)
    await sleep(250)
    safeRmDir(fuseTmpDir)
  }

  // 4. 构造彻底清空 node 的干净 PATH 隔离环境，冷启动 Spectra.exe + Daemon + CLI + MCP
  const cleanDataDir = mkdtempSync(join(tmpdir(), 'spectra-p4-clean-'))
  const cleanPath = 'C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem'
  const cleanEnv = {
    ...process.env,
    PATH: cleanPath,
    Path: cleanPath,
    SPECTRA_DATA_DIR: cleanDataDir,
    SPECTRA_HIDE_WINDOW: '1',
    SPECTRA_ALLOW_MULTI_INSTANCE: '1',
  }
  // 删除可能残留的 Node 覆盖变量，确保 100% 走随包内置 runtime/node.exe
  delete cleanEnv.SPECTRA_NODE_BIN
  delete cleanEnv.SPECTRA_DAEMON_ENTRY
  delete cleanEnv.NVM_HOME
  delete cleanEnv.NVM_SYMLINK

  // 先铁证确认当前隔离 PATH 中绝对没有系统 node
  const whereNode = spawnSync('where', ['node'], { env: cleanEnv, encoding: 'utf8', windowsHide: true })
  assert.notEqual(whereNode.status, 0, '干净隔离环境中 where node 必须失败（无系统 Node）')

  const guiProc = spawn(PACKED_EXE, [], {
    env: cleanEnv,
    stdio: 'ignore',
    windowsHide: true,
  })

  let daemonState = null
  let daemonLiveInfo = null
  try {
    // 等待打包后的 Spectra.exe 自动使用 resources/runtime/node.exe 冷启动独立 Daemon
    const stateFile = join(cleanDataDir, 'runtime/daemon-state.json')
    const deadline = Date.now() + 20_000
    while (Date.now() < deadline) {
      if (existsSync(stateFile)) {
        try {
          const parsed = JSON.parse(readFileSync(stateFile, 'utf8'))
          if (parsed?.ipcPath && parsed?.controlToken) {
            const live = await ipcRequest(parsed.ipcPath, parsed.controlToken, 'GET', '/v2/health/live')
            if (live.status === 200 && live.json?.ok) {
              daemonState = parsed
              daemonLiveInfo = live.json.data ?? live.json
              break
            }
          }
        } catch {
          // retry
        }
      }
      await sleep(250)
    }
    assert.ok(daemonState, '无系统 Node 环境下冷启动 Spectra.exe 必须自动拉起可用 Daemon')

    // 精确验证运行中 Daemon 的可执行路径为随包 dist\win-unpacked\resources\runtime\node.exe 且 nodeVersion 为 v24.
    const liveNodeVersion = String(daemonLiveInfo?.nodeVersion ?? daemonState.nodeVersion ?? '')
    assert.ok(
      /^v?24\./.test(liveNodeVersion),
      `/v2/health/live 报告的运行中 Daemon nodeVersion 必须为 24.x，实得 ${liveNodeVersion}`,
    )
    const daemonExePath = execFileSync(
      'powershell',
      [
        '-NoProfile',
        '-Command',
        `(Get-CimInstance Win32_Process -Filter "ProcessId = ${Number(daemonState.pid)}").ExecutablePath`,
      ],
      { encoding: 'utf8', windowsHide: true, timeout: 6000 },
    ).trim()
    assert.equal(
      resolve(daemonExePath).toLowerCase(),
      resolve(bundledNode).toLowerCase(),
      `运行中 Daemon 可执行路径必须精确等于随包 Node (${bundledNode})，实得 ${daemonExePath}`,
    )

    // 在同一无系统 Node 的隔离 PATH 下调用 bin\spectra.cmd
    const cliStatus = spawnSync('cmd.exe', ['/c', cliShim, 'service', 'status'], {
      env: cleanEnv,
      encoding: 'utf8',
      timeout: 15_000,
      windowsHide: true,
    })
    assert.equal(cliStatus.status, 0, `无 Node 环境下 spectra.cmd service status 应成功，stderr=${cliStatus.stderr}`)

    const cliProfiles = spawnSync('cmd.exe', ['/c', cliShim, 'profile', 'list'], {
      env: cleanEnv,
      encoding: 'utf8',
      timeout: 15_000,
      windowsHide: true,
    })
    assert.equal(cliProfiles.status, 0, `无 Node 环境下 spectra.cmd profile list 应成功，stderr=${cliProfiles.stderr}`)

    // 通过 HTTP 调用 Dual-Era MCP 2026-07-28 server/discover & tools/list
    assert.ok(daemonState.httpEndpoint, 'Daemon 必须暴露本机 HTTP 端点')
    const discoverRes = await fetch(`${daemonState.httpEndpoint}/v2/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${daemonState.controlToken}`,
        'Content-Type': 'application/json',
        'Mcp-Protocol-Version': '2026-07-28',
        'Mcp-Method': 'server/discover',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server/discover', params: {} }),
    })
    assert.equal(discoverRes.status, 200, 'MCP 2026-07-28 server/discover 应返回 200')
    const discoverJson = await discoverRes.json()
    assert.equal(discoverJson.result?.resultType, 'complete', 'server/discover resultType 必须为 complete')
    assert.ok(
      Array.isArray(discoverJson.result?.supportedVersions) &&
        discoverJson.result.supportedVersions.includes('2026-07-28'),
      'server/discover supportedVersions 必须包含 2026-07-28',
    )
    assert.equal(discoverJson.result?.cacheScope, 'private', 'cacheScope 必须为 private')

    const listToolsRes = await fetch(`${daemonState.httpEndpoint}/v2/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${daemonState.controlToken}`,
        'Content-Type': 'application/json',
        'Mcp-Protocol-Version': '2026-07-28',
        'Mcp-Method': 'tools/list',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    })
    assert.equal(listToolsRes.status, 200, 'MCP 2026-07-28 tools/list 应返回 200')
    const listToolsJson = await listToolsRes.json()
    assert.equal(listToolsJson.result?.tools?.length, 24, 'MCP 应返回 24 个 spectra_* 工具')

    const summary = {
      asarFileCount: asarFiles.length,
      bundledNodeVersion: bundledNodeVer,
      bundledNodeSha256Verified: true,
      fuseWireVerified: {
        RunAsNode: fuseWire[FuseV1Options.RunAsNode],
        OnlyLoadAppFromAsar: fuseWire[FuseV1Options.OnlyLoadAppFromAsar],
        EnableEmbeddedAsarIntegrityValidation:
          fuseWire[FuseV1Options.EnableEmbeddedAsarIntegrityValidation],
      },
      runAsNodeFusedDisabled: true,
      cleanPathHasSystemNode: false,
      daemonPid: daemonState.pid,
      daemonExePath,
      daemonLiveNodeVersion: liveNodeVersion,
      cliStatusExit: cliStatus.status,
      cliProfilesExit: cliProfiles.status,
      mcpSupportedVersions: discoverJson.result.supportedVersions,
      mcpToolCount: listToolsJson.result.tools.length,
    }
    console.log('[Suite B Metrics]', JSON.stringify(summary, null, 2))
    console.log('✅ Suite B 干净机器冷启动 + Fuses 熔断全部通过！')
    return summary
  } finally {
    if (daemonState?.ipcPath && daemonState?.controlToken) {
      try {
        await ipcRequest(daemonState.ipcPath, daemonState.controlToken, 'POST', '/v2/daemon/shutdown', {
          mode: 'graceful',
          stopBrowsers: true,
        })
      } catch {
        // ignore
      }
      if (daemonState.pid) killTree(daemonState.pid)
    }
    killTree(guiProc.pid)
    killByCmdContains(cleanDataDir)
    await sleep(300)
    safeRmDir(cleanDataDir)
  }
}

const a = await runSuiteA()
const b = await runSuiteB()
console.log('\n=== DESKTOP E2E SUMMARY ===')
console.log(JSON.stringify({ ok: true, suiteA: a, suiteB: b }, null, 2))
