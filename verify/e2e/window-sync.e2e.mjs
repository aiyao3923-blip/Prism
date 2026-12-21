#!/usr/bin/env node
/**
 * Spectra v2 窗口同步实机 E2E（verify/e2e/window-sync.e2e.mjs）
 * 严格按 g/01-重构总体计划书 第四章验收口径：
 *  1. 真实 Chrome 1 主 2 从进程闭环
 *  2. 静默期 1.2s 插桩 master + follower1 + follower2：0 次/秒轮询，全程 0 次 Runtime.enable
 *  3. 真实端到端点击同步：在 master 派发真实 Input.dispatchMouseEvent，经 windowSync 采集器 ->
 *     FollowerQueue -> replayer 重放到 follower1/follower2，统计 follower 实际收到的
 *     Input.dispatchMouseEvent RTT 数（<= 2 RTT）与端到端 P95 延迟（<= 60ms），
 *     并断言 follower DOM window.__clicks 计数真实递增！
 *  4. B9 跨平台 CDP 地址栏导航同步：主控导航后 2 个受控窗口自动同步至相同 URL
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { createKernelManager } from '../../packages/kernels/index.mjs'
import { createBrowserPool, isProcessAlive } from '../../packages/launcher/index.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'
import { createWindowSyncManager } from '../../packages/window-sync/index.mjs'

function findLocalChrome() {
  const candidates = [
    process.env.SPECTRA_TEST_CHROME,
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean)
  return candidates.find((p) => existsSync(p)) ?? null
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0
  return sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))]
}

function createDeferred(timeoutMs, label) {
  let resolveFn
  let rejectFn
  const promise = new Promise((res, rej) => {
    resolveFn = res
    rejectFn = rej
  })
  const timer = setTimeout(() => rejectFn(new Error(`Timed out waiting for ${label} (${timeoutMs}ms)`)), timeoutMs)
  return {
    promise,
    resolve: (val) => {
      clearTimeout(timer)
      resolveFn(val)
    },
    reject: (err) => {
      clearTimeout(timer)
      rejectFn(err)
    },
  }
}

const chromePath = findLocalChrome()
assert.ok(chromePath, '未找到本机 Chrome/Edge 内核，无法执行窗口同步实机 E2E')

const tmp = mkdtempSync(join(tmpdir(), 'spectra-sync-e2e-'))
const vaultDir = join(tmp, 'vault')

const htmlClick = `<!doctype html><html><body style="margin:0">
<button id="hit" style="width:200px;height:80px" onclick="window.__clicks=(window.__clicks||0)+1;this.dataset.clicks=String(window.__clicks)">HIT</button>
</body></html>`
const htmlNav = `<!doctype html><html><body><h1>Synced Page B9</h1></body></html>`

const webServer = createHttpServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
  res.end(req.url === '/nav' ? htmlNav : htmlClick)
})
await new Promise((r) => webServer.listen(0, '127.0.0.1', r))
const port = webServer.address().port
const clickUrl = `http://127.0.0.1:${port}/click`
const navUrl = `http://127.0.0.1:${port}/nav`

const storage = await openSpectraStorage({ dataDir: tmp, inMemory: false })
const kernelManager = createKernelManager({
  vaultDir,
  kernelsRepo: storage.kernels,
  profilesRepo: storage.profiles,
  standardBrowserCandidates: [{ brand: 'chrome', name: 'Local Chrome', executablePath: chromePath }],
})
const pool = createBrowserPool({ vaultDir, profilesRepo: storage.profiles, kernelManager })
const windowSync = createWindowSyncManager({ browserPool: pool })

const launchedPids = []
try {
  const master = storage.profiles.create({ name: 'sync-master', startUrls: [clickUrl] })
  const f1 = storage.profiles.create({ name: 'sync-follower-1', startUrls: [clickUrl] })
  const f2 = storage.profiles.create({ name: 'sync-follower-2', startUrls: [clickUrl] })

  for (const p of [master, f1, f2]) {
    const res = await pool.launch(p.id, { headless: true })
    launchedPids.push(res.pid)
  }

  // 等待 3 个页面的 #hit 按钮全部就绪（使用原始 send，零 Runtime.enable）
  const waitButtonReady = async (profileId) => {
    const cdp = pool.getConnection(profileId).cdp
    const deadline = Date.now() + 10_000
    while (Date.now() < deadline) {
      const pages = ((await cdp.send('Target.getTargets', {}))?.targetInfos ?? []).filter(
        (t) => t.type === 'page',
      )
      const target = pages.find((t) => t.url === clickUrl)
      if (target) {
        const attached = await cdp.send('Target.attachToTarget', { targetId: target.targetId, flatten: true })
        try {
          const check = await cdp.send(
            'Runtime.evaluate',
            { expression: 'Boolean(document.getElementById("hit"))', returnByValue: true },
            { sessionId: attached.sessionId },
          )
          if (check?.result?.value === true) return { targetId: target.targetId, sessionId: attached.sessionId }
        } catch {
          // retry
        }
      }
      await new Promise((r) => setTimeout(r, 80))
    }
    throw new Error(`Timed out waiting for #hit ready on ${profileId}`)
  }

  const masterReady = await waitButtonReady(master.id)
  const f1Ready = await waitButtonReady(f1.id)
  const f2Ready = await waitButtonReady(f2.id)

  // 插桩 master / follower1 / follower2 全部 3 条 CDP 连接
  const masterCdp = pool.getConnection(master.id).cdp
  const f1Cdp = pool.getConnection(f1.id).cdp
  const f2Cdp = pool.getConnection(f2.id).cdp

  const origSend = {
    master: masterCdp.send.bind(masterCdp),
    f1: f1Cdp.send.bind(f1Cdp),
    f2: f2Cdp.send.bind(f2Cdp),
  }

  let runtimeEnableCalls = 0
  let observeIdle = false
  const idlePollCalls = { master: 0, f1: 0, f2: 0 }

  /** @type {{ f1: { count: number, done: ReturnType<typeof createDeferred> | null, doneAt: number }, f2: { count: number, done: ReturnType<typeof createDeferred> | null, doneAt: number } }} */
  const clickTracker = {
    f1: { count: 0, done: null, doneAt: 0 },
    f2: { count: 0, done: null, doneAt: 0 },
  }

  const wrapCdp = (role, cdp) => {
    const baseSend = origSend[role]
    cdp.send = (method, params, opts) => {
      if (method === 'Runtime.enable') runtimeEnableCalls += 1
      if (observeIdle) idlePollCalls[role] += 1

      if ((role === 'f1' || role === 'f2') && method === 'Input.dispatchMouseEvent') {
        const slot = clickTracker[role]
        slot.count += 1
        const p = baseSend(method, params, opts)
        if (params?.type === 'mouseReleased' && slot.done) {
          const currentDone = slot.done
          p.then(
            () => {
              slot.doneAt = performance.now()
              currentDone.resolve(slot.doneAt)
            },
            (err) => currentDone.reject(err),
          )
        }
        return p
      }
      return baseSend(method, params, opts)
    }
  }

  wrapCdp('master', masterCdp)
  wrapCdp('f1', f1Cdp)
  wrapCdp('f2', f2Cdp)

  await windowSync.start({
    masterProfileId: master.id,
    followerProfileIds: [f1.id, f2.id],
    settings: { syncClicks: true, syncNavigation: true, delayMinMs: 0, delayMaxMs: 0 },
  })

  // 1. 静默期 1.2s 验证 master 与 followers 均 0 次轮询且 0 次 Runtime.enable
  await new Promise((r) => setTimeout(r, 250))
  observeIdle = true
  await new Promise((r) => setTimeout(r, 1200))
  observeIdle = false
  assert.equal(idlePollCalls.master, 0, `静默期 master 轮询必须为 0 次，实得 ${idlePollCalls.master}`)
  assert.equal(idlePollCalls.f1, 0, `静默期 follower1 轮询必须为 0 次，实得 ${idlePollCalls.f1}`)
  assert.equal(idlePollCalls.f2, 0, `静默期 follower2 轮询必须为 0 次，实得 ${idlePollCalls.f2}`)
  assert.equal(runtimeEnableCalls, 0, '静默期全程不得调用 Runtime.enable')

  // 辅助：在 master 派发一次真实点击并等待经 windowSync -> FollowerQueue -> replayer 重放到两个 follower
  const dispatchMasterClickAndMeasure = async (label) => {
    clickTracker.f1.count = 0
    clickTracker.f2.count = 0
    clickTracker.f1.doneAt = 0
    clickTracker.f2.doneAt = 0
    clickTracker.f1.done = createDeferred(5000, `${label}:f1`)
    clickTracker.f2.done = createDeferred(5000, `${label}:f2`)

    const t0 = performance.now()
    await origSend.master(
      'Input.dispatchMouseEvent',
      { type: 'mousePressed', x: 60, y: 40, button: 'left', clickCount: 1 },
      { sessionId: masterReady.sessionId },
    )
    await origSend.master(
      'Input.dispatchMouseEvent',
      { type: 'mouseReleased', x: 60, y: 40, button: 'left', clickCount: 1 },
      { sessionId: masterReady.sessionId },
    )

    const [f1DoneAt, f2DoneAt] = await Promise.all([clickTracker.f1.done.promise, clickTracker.f2.done.promise])
    clickTracker.f1.done = null
    clickTracker.f2.done = null

    return {
      f1Rtt: clickTracker.f1.count,
      f2Rtt: clickTracker.f2.count,
      f1LatencyMs: f1DoneAt - t0,
      f2LatencyMs: f2DoneAt - t0,
      maxFollowerLatencyMs: Math.max(f1DoneAt - t0, f2DoneAt - t0),
    }
  }

  // 热身 1 次点击（完成隔离世界初始化）
  const warmup = await dispatchMasterClickAndMeasure('warmup')
  assert.ok(warmup.f1Rtt >= 1 && warmup.f1Rtt <= 2, `热身 follower1 鼠标事件数异常: ${warmup.f1Rtt}`)
  assert.ok(warmup.f2Rtt >= 1 && warmup.f2Rtt <= 2, `热身 follower2 鼠标事件数异常: ${warmup.f2Rtt}`)

  // 2. 5 轮 × 10 次 = 50 次真实端到端点击同步基准（每点击真实重放到 2 个 follower = 100 次 follower 点击）
  const rounds = 5
  const clicksPerRound = 10
  const formalClicks = rounds * clicksPerRound
  const e2eLatencies = []
  let maxMouseRttPerClick = 0

  for (let round = 0; round < rounds; round += 1) {
    for (let i = 0; i < clicksPerRound; i += 1) {
      const m = await dispatchMasterClickAndMeasure(`r${round}-c${i}`)
      assert.equal(m.f1Rtt, 2, `follower1 单次点击必须恰好 2 次 Input.dispatchMouseEvent，实得 ${m.f1Rtt}`)
      assert.equal(m.f2Rtt, 2, `follower2 单次点击必须恰好 2 次 Input.dispatchMouseEvent，实得 ${m.f2Rtt}`)
      maxMouseRttPerClick = Math.max(maxMouseRttPerClick, m.f1Rtt, m.f2Rtt)
      e2eLatencies.push(m.f1LatencyMs, m.f2LatencyMs)
    }
  }

  const sortedLat = [...e2eLatencies].sort((a, b) => a - b)
  const clickMedianMs = percentile(sortedLat, 50)
  const clickP95Ms = percentile(sortedLat, 95)
  assert.ok(maxMouseRttPerClick <= 2, `每次重放 Input.dispatchMouseEvent RTT 必须 <= 2，实得 ${maxMouseRttPerClick}`)
  assert.ok(clickP95Ms <= 60, `端到端点击重放 P95 必须 <= 60ms，实得 ${clickP95Ms.toFixed(2)}ms`)

  // 验证 master / follower1 / follower2 DOM window.__clicks 真实递增到 1 + formalClicks
  const readClicks = async (role, sessionId) => {
    const res = await origSend[role](
      'Runtime.evaluate',
      { expression: 'Number(window.__clicks || 0)', returnByValue: true },
      { sessionId },
    )
    return Number(res?.result?.value ?? 0)
  }
  const expectedClicks = 1 + formalClicks
  const masterClicks = await readClicks('master', masterReady.sessionId)
  const f1Clicks = await readClicks('f1', f1Ready.sessionId)
  const f2Clicks = await readClicks('f2', f2Ready.sessionId)
  assert.equal(masterClicks, expectedClicks, `master window.__clicks 应为 ${expectedClicks}，实得 ${masterClicks}`)
  assert.equal(f1Clicks, expectedClicks, `follower1 window.__clicks 应为 ${expectedClicks}，实得 ${f1Clicks}`)
  assert.equal(f2Clicks, expectedClicks, `follower2 window.__clicks 应为 ${expectedClicks}，实得 ${f2Clicks}`)

  // 3. B9 跨平台 CDP 地址栏导航同步
  await origSend.master('Page.navigate', { url: navUrl }, { sessionId: masterReady.sessionId })

  const waitSynced = async (role) => {
    const deadline = Date.now() + 8000
    while (Date.now() < deadline) {
      const infos = ((await origSend[role]('Target.getTargets', {}))?.targetInfos ?? []).filter(
        (t) => t.type === 'page',
      )
      if (infos.some((p) => p.url === navUrl)) return true
      await new Promise((r) => setTimeout(r, 60))
    }
    return false
  }
  assert.equal(await waitSynced('f1'), true, 'Follower 1 必须经 B9 CDP 导航同步跳转至目标 URL')
  assert.equal(await waitSynced('f2'), true, 'Follower 2 必须经 B9 CDP 导航同步跳转至目标 URL')
  assert.equal(runtimeEnableCalls, 0, '全链路绝对禁止调用 Runtime.enable')

  console.log(
    JSON.stringify(
      {
        ok: true,
        idleWindowMs: 1200,
        idlePollCalls,
        runtimeEnableCalls,
        masterClicks,
        follower1Clicks: f1Clicks,
        follower2Clicks: f2Clicks,
        followerReplaySamples: e2eLatencies.length,
        maxMouseRttPerClick,
        e2eMedianMs: Number(clickMedianMs.toFixed(2)),
        e2eP95Ms: Number(clickP95Ms.toFixed(2)),
        b9NavSyncFollowersSynced: 2,
      },
      null,
      2,
    ),
  )
} finally {
  await windowSync.stop('e2e_done').catch(() => undefined)
  await pool.closeAll({ graceMs: 1500 }).catch(() => undefined)
  await new Promise((r) => setTimeout(r, 200))
  for (const pid of launchedPids) {
    assert.equal(isProcessAlive(pid), false, `Chrome PID ${pid} 退出后不得残留`)
  }
  storage.close()
  webServer.closeAllConnections?.()
  await new Promise((r) => webServer.close(r))
  rmSync(tmp, { recursive: true, force: true })
}
