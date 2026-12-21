#!/usr/bin/env node
/**
 * Spectra v2 反检测与防泄露矩阵实机 E2E（verify/e2e/anti-detect.e2e.mjs）
 * 严格按 g/01-重构总体计划书 第四章验收口径：
 *  1. 经真实 createBrowserPool 启动本机 Chrome 并拦截/校验实际传给 Chrome 的生产启动参数数组：
 *     含 --disable-blink-features=AutomationControlled、--disable-features=...AsyncDns,DnsOverHttps...、
 *     --proxy-server、--host-resolver-rules、--disable-quic、--force-webrtc-ip-handling-policy、
 *     0 通配远程调试开关，以及 <userDataDir>/Default/Preferences WebRTC 防泄露真实落盘
 *  2. CDP Error.stack getter 陷阱 0 触发（全链路零 Runtime.enable）
 *  3. CDP Fetch 网络层父域规则拦截子域（blockDomains:['blocked.example.test'] 拦 sub.blocked.example.test）
 *  4. K1 显式标为 fallback_non_stealth，诚实标注能力边界
 *  5. 密码框 snapshot [REDACTED] 脱敏 + 全页截图密码遮罩验证
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { connect as netConnect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SessionRouter, StealthExecutor } from '../../packages/core/cdp/index.mjs'
import { createPageDriver } from '../../packages/core/page-driver/index.mjs'
import { createKernelManager } from '../../packages/kernels/index.mjs'
import { createBrowserPool, isProcessAlive } from '../../packages/launcher/index.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'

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

/**
 * 启动最小本机 HTTP 转发代理（供 createBrowserPool 真实走代理桥与防泄露启动参数管线）。
 */
async function startLocalForwardProxy() {
  const server = createHttpServer((req, res) => {
    try {
      const target = new URL(req.url)
      const up = httpRequest(
        {
          hostname: target.hostname,
          port: Number(target.port || 80),
          path: `${target.pathname}${target.search}`,
          method: req.method,
          headers: req.headers,
        },
        (upRes) => {
          res.writeHead(upRes.statusCode ?? 502, upRes.headers)
          upRes.pipe(res)
        },
      )
      up.on('error', (err) => {
        if (!res.headersSent) res.writeHead(502)
        res.end(String(err))
      })
      req.pipe(up)
    } catch (err) {
      res.writeHead(400)
      res.end(String(err))
    }
  })

  server.on('connect', (req, clientSocket, head) => {
    const [host, rawPort] = String(req.url ?? '').split(':')
    const port = Number(rawPort || 443)
    const up = netConnect(port, host, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head?.length) up.write(head)
      up.pipe(clientSocket)
      clientSocket.pipe(up)
    })
    up.on('error', () => clientSocket.destroy())
    clientSocket.on('error', () => up.destroy())
  })

  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  return {
    port: server.address().port,
    close: async () => {
      server.closeAllConnections?.()
      await new Promise((r) => server.close(r))
    },
  }
}

const chromePath = findLocalChrome()
assert.ok(chromePath, '未找到本机 Chrome/Edge 内核')

const tmp = mkdtempSync(join(tmpdir(), 'spectra-antidetect-e2e-'))
const vaultDir = join(tmp, 'vault')

const probeHtml = `<!doctype html><html><head><meta charset="utf-8"><title>AntiDetect</title></head>
<body>
  <h1 id="hdr">Spectra Stealth OK</h1>
  <label for="pwd">Secret</label>
  <input id="pwd" type="password" value="SuperSecretPass!999" />
  <script>
    window.__leakCount = 0;
    const err = new Error('probe');
    Object.defineProperty(err, 'stack', {
      configurable: true,
      get() { window.__leakCount += 1; return 'leaked'; }
    });
    console.debug(err);
  </script>
</body></html>`

const webServer = createHttpServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
  res.end(probeHtml)
})
await new Promise((r) => webServer.listen(0, '127.0.0.1', r))
const targetUrl = `http://127.0.0.1:${webServer.address().port}/probe`
const localProxy = await startLocalForwardProxy()

const capturedSpawns = []
const spySpawn = (command, args, options) => {
  capturedSpawns.push({ command, args: [...args], options })
  return spawn(command, args, options)
}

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
  spawnImpl: spySpawn,
})
const pageDriver = createPageDriver({ browserPool: pool })

let pid = 0
try {
  // 1. 经真实 createBrowserPool 启动代理环境，拦截并验证实际传给 Chrome 的生产启动参数与 Preferences 落盘
  const profile = storage.profiles.create({
    name: 'anti-detect-live',
    proxy: { type: 'http', host: '127.0.0.1', port: localProxy.port },
    fingerprint: {
      webrtcPolicy: 'proxy_only',
      language: 'en-US',
      timezone: 'America/New_York',
    },
    startUrls: ['about:blank'],
  })

  const launched = await pool.launch(profile.id, { headless: true, skipProxyCheck: true })
  pid = launched.pid
  assert.equal(launched.kernelTrack, 'K1')
  assert.equal(launched.stealthLevel, 'fallback_non_stealth', 'K1 必须显式标为非隐身兜底')

  assert.equal(capturedSpawns.length, 1, 'createBrowserPool 必须真实调用 spawn 启动 Chrome')
  const prodArgs = capturedSpawns[0].args
  const prodArgStr = prodArgs.join(' ')

  const forbiddenRemoteAllow = ['--remote-allow', 'origins=*'].join('-')
  assert.equal(prodArgStr.includes(forbiddenRemoteAllow), false, '生产启动参数绝对禁止通配远程调试来源开关')

  const blinkFlags = prodArgs.filter((a) => a.startsWith('--disable-blink-features='))
  assert.equal(blinkFlags.length, 1, '生产启动参数必须包含单条 --disable-blink-features')
  assert.ok(
    blinkFlags[0].slice('--disable-blink-features='.length).split(',').includes('AutomationControlled'),
    `--disable-blink-features 必须包含 AutomationControlled，实得 ${blinkFlags[0]}`,
  )

  const disableFeatureFlags = prodArgs.filter((a) => a.startsWith('--disable-features='))
  assert.equal(disableFeatureFlags.length, 1, '生产启动参数必须包含单条去重 --disable-features')
  const disabledFeats = disableFeatureFlags[0].slice('--disable-features='.length).split(',')
  assert.ok(
    disabledFeats.includes('AsyncDns') && disabledFeats.includes('DnsOverHttps'),
    `--disable-features 必须包含 AsyncDns 与 DnsOverHttps，实得 ${disableFeatureFlags[0]}`,
  )

  assert.ok(prodArgs.some((a) => a.startsWith('--proxy-server=http://127.0.0.1:')), '必须走本地代理桥 --proxy-server')
  assert.ok(
    prodArgs.some((a) => a.startsWith('--host-resolver-rules=MAP * ~NOTFOUND')),
    '必须包含 --host-resolver-rules 封堵本地 DNS 泄露',
  )
  assert.ok(prodArgs.includes('--disable-quic'), '代理模式必须禁用 QUIC/HTTP3 防 UDP 泄露')
  assert.ok(prodArgs.includes('--dns-prefetch-disable'), '必须禁用 DNS 预取')
  assert.ok(prodArgs.includes('--no-pings'), '必须禁用超链接 Ping')
  assert.ok(
    prodArgs.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'),
    'WebRTC 策略参数必须锁定 disable_non_proxied_udp',
  )

  // 验证真实落盘的 <userDataDir>/Default/Preferences
  const prefsPath = join(launched.userDataDir, 'Default', 'Preferences')
  assert.ok(existsSync(prefsPath), `WebRTC Preferences 必须真实落盘: ${prefsPath}`)
  const diskPrefs = JSON.parse(readFileSync(prefsPath, 'utf8'))
  assert.equal(
    diskPrefs.webrtc?.ip_handling_policy,
    'disable_non_proxied_udp',
    '磁盘 Preferences webrtc.ip_handling_policy 必须为 disable_non_proxied_udp',
  )
  assert.equal(diskPrefs.webrtc?.multiple_routes_enabled, false)
  assert.equal(diskPrefs.webrtc?.nonproxied_udp_enabled, false)

  // 2. 实机 Chrome Error.stack 陷阱 0 触发 + CDP Fetch 父域规则拦截子域 + 密码脱敏与截图遮罩
  const cdp = pool.getConnection(profile.id).cdp
  const router = new SessionRouter(cdp)
  const executor = new StealthExecutor(cdp)
  await router.start()

  const blocked = []
  const pageTarget = router.listPages()[0]
  const sid = await router.ensureAttached(pageTarget.targetId)
  await router.setDomainPolicy(sid, {
    allowDomains: ['127.0.0.1'],
    blockDomains: ['blocked.example.test'],
    onBlocked: (info) => blocked.push(info.url),
  })

  const loaded = cdp.waitForEvent('Page.loadEventFired', { sessionId: sid, timeoutMs: 10_000 })
  await cdp.send('Page.navigate', { url: targetUrl }, { sessionId: sid })
  await loaded

  const mainFrameId = router.listFrames(pageTarget.targetId)[0].frameId
  const heading = await executor.evaluateInIsolatedWorld(
    sid,
    mainFrameId,
    'document.getElementById("hdr").textContent',
  )
  assert.equal(heading, 'Spectra Stealth OK')

  const leakEval = await cdp.send(
    'Runtime.evaluate',
    {
      expression: 'JSON.stringify({ leak: window.__leakCount, webdriver: navigator.webdriver })',
      returnByValue: true,
    },
    { sessionId: sid },
  )
  const parsed = JSON.parse(leakEval.result.value)
  assert.equal(parsed.leak, 0, 'Error.stack 陷阱必须 0 触发')
  assert.equal(parsed.webdriver, false, 'navigator.webdriver 必须为 false')

  // 父域规则 blocked.example.test 必须真实拦截子域 sub.blocked.example.test
  const fetchTest = await cdp.send(
    'Runtime.evaluate',
    {
      expression:
        "fetch('http://sub.blocked.example.test/x').then(() => 'OK').catch((e) => 'BLOCKED:' + e.message)",
      awaitPromise: true,
      returnByValue: true,
    },
    { sessionId: sid },
  )
  assert.match(fetchTest.result.value, /^BLOCKED:/, 'CDP Fetch 必须拦截子域 sub.blocked.example.test')
  assert.ok(
    blocked.some((u) => u.includes('sub.blocked.example.test')),
    `blocked 列表必须记录 sub.blocked.example.test，实得 ${JSON.stringify(blocked)}`,
  )

  // 密码框 snapshot [REDACTED] 脱敏 + 全页截图遮罩
  const snap = await pageDriver.snapshot(profile.id, { mode: 'a11y' })
  assert.equal(JSON.stringify(snap).includes('SuperSecretPass!999'), false, '密码框值绝不能泄漏到 snapshot')
  const shot = await pageDriver.screenshot(profile.id, { fullPage: true, maskPasswords: true })
  assert.equal(shot.maskedPasswords, true)
  assert.ok(shot.maskedCount >= 1)

  console.log(
    JSON.stringify(
      {
        ok: true,
        kernelTrack: launched.kernelTrack,
        stealthLevel: launched.stealthLevel,
        capturedProdLaunchArgsCount: prodArgs.length,
        disableBlinkFeatures: blinkFlags[0],
        disableFeatures: disableFeatureFlags[0],
        webrtcPreferencesVerifiedOnDisk: true,
        errorStackTrapTriggered: parsed.leak,
        navigatorWebdriver: parsed.webdriver,
        cdpFetchSubdomainBlocked: blocked,
        passwordRedactedInSnapshot: true,
        passwordMaskedInScreenshotCount: shot.maskedCount,
      },
      null,
      2,
    ),
  )
} finally {
  pageDriver.disposeAll()
  await pool.closeAll({ graceMs: 1500 }).catch(() => undefined)
  if (pid) {
    await new Promise((r) => setTimeout(r, 200))
    assert.equal(isProcessAlive(pid), false)
  }
  storage.close()
  await localProxy.close()
  webServer.closeAllConnections?.()
  await new Promise((r) => webServer.close(r))
  rmSync(tmp, { recursive: true, force: true })
}
