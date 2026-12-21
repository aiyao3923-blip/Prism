/**
 * Phase 2 L2 集成压测、实机 Chrome 158 隐身 CDP & 进程树强清验证
 * 覆盖：
 *  1. 代理桥固定口径压测：50 并发连接 × 20 请求 = 1,000 总请求（含 SOCKS5 认证+粘包+明文 HTTP+1MB 流背压），错误率 0%
 *  2. Windows 3 层子进程树强清实测（R2-03）：父 -> 子 -> 孙全部退出，0 孤儿残留
 *  3. 本机 Chrome 158 (K1) 实机闭环：Vault 扩展入库 -> Extensions.loadUnpacked -> Error.stack 陷阱 0 触发 -> CDP Fetch 域名白名单真实拦截 -> purgeProfileDataDir 磁盘清理
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { createServer as createNetServer, connect as netConnect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { SessionRouter, StealthExecutor } from '../../packages/core/cdp/index.mjs'
import { createExtensionManager } from '../../packages/extensions/index.mjs'
import { BufferedSocketReader, openProxyBridge } from '../../packages/fingerprint/index.mjs'
import { createKernelManager } from '../../packages/kernels/index.mjs'
import { createBrowserPool, isProcessAlive, terminateProcessTree } from '../../packages/launcher/index.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'

describe('Phase 2 L2 Integration — 代理桥 1000 压测 / 3 层进程树 / 本机 Chrome 158 实机闭环', () => {
  it('Scenario 1: 代理桥固定口径压测 50 并发 × 20 请求 = 1,000 总请求（含 SOCKS5 粘包 + 1MB 背压），错误率 0%', async () => {
    const sockets = new Set()
    const track = (s) => {
      sockets.add(s)
      s.once('close', () => sockets.delete(s))
      return s
    }

    // 1 MiB 非均匀确定性载荷，用于逐字节完整性与慢消费者背压校验
    const oneMbPayload = Buffer.allocUnsafe(1024 * 1024)
    for (let i = 0; i < oneMbPayload.length; i += 1) {
      oneMbPayload[i] = (i * 31 + 17) & 0xff
    }
    const targetServer = createHttpServer((req, res) => {
      if (req.url === '/1mb') {
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': oneMbPayload.length,
        })
        res.end(oneMbPayload)
        return
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end(`ok:${req.url}`)
    })
    await new Promise((r) => targetServer.listen(0, '127.0.0.1', r))
    const targetPort = targetServer.address().port

    // Mock SOCKS5（含 RFC 1929 认证与单包粘包回复）
    const socks5Server = createNetServer(async (clientSock) => {
      track(clientSock)
      const reader = new BufferedSocketReader(clientSock)
      try {
        const h = await reader.readExact(2, 5000)
        await reader.readExact(h[1], 5000)
        clientSock.write(Buffer.from([0x05, 0x02]))
        const ah = await reader.readExact(2, 5000)
        const u = (await reader.readExact(ah[1], 5000)).toString()
        const pl = (await reader.readExact(1, 5000))[0]
        const p = (await reader.readExact(pl, 5000)).toString()
        if (u !== 'bench' || p !== 'pass') {
          clientSock.end(Buffer.from([0x01, 0x01]))
          reader.detach()
          return
        }
        clientSock.write(Buffer.from([0x01, 0x00]))
        const rh = await reader.readExact(4, 5000)
        let host = '127.0.0.1'
        if (rh[3] === 0x01) {
          host = [...(await reader.readExact(4, 5000))].join('.')
        } else if (rh[3] === 0x03) {
          const dl = (await reader.readExact(1, 5000))[0]
          await reader.readExact(dl, 5000)
          host = '127.0.0.1'
        } else if (rh[3] === 0x04) {
          await reader.readExact(16, 5000)
          host = '127.0.0.1'
        }
        const port = (await reader.readExact(2, 5000)).readUInt16BE(0)
        const up = track(netConnect({ host, port }))
        await new Promise((res, rej) => {
          up.once('connect', res)
          up.once('error', rej)
        })
        clientSock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]))
        const rem = reader.detach()
        if (rem.length > 0) up.write(rem)
        up.pipe(clientSock)
        clientSock.pipe(up)
        up.on('error', () => clientSock.destroy())
        clientSock.on('error', () => up.destroy())
      } catch {
        reader.detach()
        clientSock.destroy()
      }
    })
    await new Promise((r) => socks5Server.listen(0, '127.0.0.1', r))
    const socks5Port = socks5Server.address().port

    const bridge = await openProxyBridge(`socks5h://bench:pass@127.0.0.1:${socks5Port}`, {
      connectTimeoutMs: 10_000,
      handshakeTimeoutMs: 10_000,
    })

    const sendReq = (path) =>
      new Promise((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: bridge.port,
            method: 'GET',
            path: `http://127.0.0.1:${targetPort}${path}`,
            agent: false,
            timeout: 10_000,
          },
          (res) => {
            const chunks = []
            res.on('data', (c) => chunks.push(c))
            res.on('end', () => resolve({ status: res.statusCode, buf: Buffer.concat(chunks) }))
          },
        )
        req.on('error', reject)
        req.on('timeout', () => req.destroy(new Error('req timeout')))
        req.end()
      })

    try {
      // 1. 50 并发 × 20 请求 = 1,000 总请求
      let succeeded = 0
      const workers = Array.from({ length: 50 }, (_, workerId) =>
        (async () => {
          for (let seq = 0; seq < 20; seq++) {
            const path = `/w${workerId}/r${seq}`
            const res = await sendReq(path)
            assert.equal(res.status, 200)
            assert.equal(res.buf.toString('utf8'), `ok:${path}`)
            succeeded += 1
          }
        })(),
      )
      await Promise.all(workers)
      assert.equal(succeeded, 1000)

      // 2. 真实慢消费者背压验证：对 /1mb 响应主动 res.pause() 持续 200ms，验证背压不爆内存/不丢包，恢复后逐字节完全一致
      const slowConsumer = await new Promise((resolve, reject) => {
        const memBefore = process.memoryUsage().rss
        let pausedAt = 0
        let pausedDurationMs = 0
        let chunksDuringPause = 0
        let isPaused = false
        let pauseTriggered = false

        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: bridge.port,
            method: 'GET',
            path: `http://127.0.0.1:${targetPort}/1mb`,
            agent: false,
            timeout: 15_000,
          },
          (res) => {
            /** @type {Buffer[]} */
            const chunks = []
            res.on('data', (chunk) => {
              if (isPaused) {
                chunksDuringPause += 1
              }
              chunks.push(chunk)
              if (!pauseTriggered) {
                pauseTriggered = true
                isPaused = true
                pausedAt = Date.now()
                res.pause()
                setTimeout(() => {
                  pausedDurationMs = Date.now() - pausedAt
                  isPaused = false
                  res.resume()
                }, 200)
              }
            })
            res.on('end', () => {
              const memAfter = process.memoryUsage().rss
              resolve({
                status: res.statusCode,
                buf: Buffer.concat(chunks),
                pausedDurationMs,
                chunksDuringPause,
                rssDeltaBytes: memAfter - memBefore,
              })
            })
            res.on('error', reject)
          },
        )
        req.on('error', reject)
        req.on('timeout', () => req.destroy(new Error('slow-consumer req timeout')))
        req.end()
      })

      assert.equal(slowConsumer.status, 200)
      assert.ok(
        slowConsumer.pausedDurationMs >= 180,
        `Slow consumer pause should last ~200ms, got ${slowConsumer.pausedDurationMs}ms`,
      )
      assert.equal(
        slowConsumer.chunksDuringPause,
        0,
        'Paused response stream must not emit data events while backpressured',
      )
      assert.ok(
        slowConsumer.rssDeltaBytes < 64 * 1024 * 1024,
        `Backpressure RSS growth should remain bounded (<64MiB), got ${slowConsumer.rssDeltaBytes}`,
      )
      assert.equal(slowConsumer.buf.length, oneMbPayload.length)
      assert.equal(
        Buffer.compare(slowConsumer.buf, oneMbPayload),
        0,
        '1 MiB payload after 200ms slow-consumer pause MUST match byte-for-byte',
      )

      const st = bridge.stats()
      assert.equal(st.failedRequests, 0)
      assert.ok(st.rxBytes >= oneMbPayload.length)
    } finally {
      await bridge.close()
      for (const s of sockets) s.destroy()
      targetServer.closeAllConnections?.()
      targetServer.close()
      socks5Server.close()
    }
  })

  it('Scenario 2 (R2-03): 3 层子进程树（父 -> 子 -> 孙）强清后断言 0 孤儿残留', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-proc-tree-'))
    const pidFile = join(tmp, 'pids.jsonl')

    // 父进程拉子进程，子进程拉孙进程，三者写入各自 PID 并常驻等待
    const grandScript = `
      const fs = require('node:fs');
      fs.appendFileSync(${JSON.stringify(pidFile)}, JSON.stringify({ role: 'grand', pid: process.pid }) + '\\n');
      setInterval(() => {}, 60000);
    `
    const childScript = `
      const { spawn } = require('node:child_process');
      const fs = require('node:fs');
      fs.appendFileSync(${JSON.stringify(pidFile)}, JSON.stringify({ role: 'child', pid: process.pid }) + '\\n');
      spawn(process.execPath, ['-e', ${JSON.stringify(grandScript)}], { stdio: 'ignore' });
      setInterval(() => {}, 60000);
    `
    const parentScript = `
      const { spawn } = require('node:child_process');
      const fs = require('node:fs');
      fs.appendFileSync(${JSON.stringify(pidFile)}, JSON.stringify({ role: 'parent', pid: process.pid }) + '\\n');
      spawn(process.execPath, ['-e', ${JSON.stringify(childScript)}], { stdio: 'ignore' });
      setInterval(() => {}, 60000);
    `

    const parent = spawn(process.execPath, ['-e', parentScript], {
      stdio: 'ignore',
      detached: process.platform !== 'win32',
    })

    try {
      const deadline = Date.now() + 8000
      let pids = []
      while (Date.now() < deadline) {
        if (existsSync(pidFile)) {
          const { readFileSync } = await import('node:fs')
          const lines = readFileSync(pidFile, 'utf8').trim().split(/\r?\n/).filter(Boolean)
          if (lines.length >= 3) {
            pids = lines.map((l) => JSON.parse(l))
            break
          }
        }
        await new Promise((r) => setTimeout(r, 80))
      }

      assert.equal(pids.length, 3, '3 层进程树应全部成功启动')
      for (const entry of pids) {
        assert.equal(isProcessAlive(entry.pid), true, `${entry.role}(${entry.pid}) 应在清理前存活`)
      }

      const result = await terminateProcessTree(parent, { graceMs: 250 })
      assert.equal(result.exited, true)
      await new Promise((r) => setTimeout(r, 200))

      for (const entry of pids) {
        assert.equal(isProcessAlive(entry.pid), false, `${entry.role}(${entry.pid}) 强清后不得成为孤儿残留`)
      }
    } finally {
      await terminateProcessTree(parent, { graceMs: 0 }).catch(() => undefined)
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('Scenario 3 (Live Chrome 158 K1): 扩展加载 + Error.stack 陷阱 0 触发 + CDP Fetch 域名拦截 + purge 清盘', async (t) => {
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

    const tmp = mkdtempSync(join(tmpdir(), 'spectra-phase2-live-'))
    const vaultDir = join(tmp, 'vault')
    const extSrc = join(tmp, 'probe-ext')
    mkdirSync(extSrc, { recursive: true })
    writeFileSync(
      join(extSrc, 'manifest.json'),
      JSON.stringify({ manifest_version: 3, name: 'SpectraLiveProbeExt', version: '1.0.0' }),
    )

    // 本地反检测靶场页（内置 Error.stack getter 陷阱检测 Runtime.enable 泄漏）
    const targetHtml = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Spectra Anti-Detect Probe</title></head>
<body>
  <h1 id="title">Spectra Stealth Target</h1>
  <script>
    window.__runtimeEnableLeakCount = 0;
    const trap = new Error('stealth-probe');
    Object.defineProperty(trap, 'stack', {
      configurable: true,
      get() {
        window.__runtimeEnableLeakCount += 1;
        return 'trapped';
      },
    });
    console.debug(trap);
    console.log('ready');
    window.__probeReady = true;
  </script>
</body>
</html>`

    const webServer = createHttpServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' })
      res.end(targetHtml)
    })
    await new Promise((r) => webServer.listen(0, '127.0.0.1', r))
    const webPort = webServer.address().port
    const targetUrl = `http://127.0.0.1:${webPort}/probe`

    const storage = await openSpectraStorage({ dataDir: tmp, inMemory: false })
    const kernelManager = createKernelManager({
      vaultDir,
      kernelsRepo: storage.kernels,
      profilesRepo: storage.profiles,
      standardBrowserCandidates: [{ brand: 'chrome', name: 'Local Chrome', executablePath: chromePath }],
    })
    const extensionManager = createExtensionManager({
      vaultDir,
      extensionsRepo: storage.extensions,
      profilesRepo: storage.profiles,
    })
    /** @type {string[]} */
    let capturedChromeArgs = []
    const pool = createBrowserPool({
      vaultDir,
      profilesRepo: storage.profiles,
      kernelManager,
      extensionManager,
      spawnImpl: (command, args, options) => {
        capturedChromeArgs = [...args]
        return spawn(command, args, options)
      },
    })

    try {
      // 1. 扩展入库 Vault 并绑定至测试环境
      const installedExt = await extensionManager.installFromDirectory(extSrc)
      const profile = storage.profiles.create({
        name: 'Live Chrome K1 Probe',
        startUrls: ['about:blank'],
      })
      extensionManager.setProfileExtensions(profile.id, [installedExt.id])

      // 2. 以 K1 无头模式启动真实 Chrome 158（无 --remote-allow-origins=*，通过 CDP Extensions.loadUnpacked 加载扩展）
      const launched = await pool.launch(profile.id, { headless: true })
      assert.equal(launched.kernelTrack, 'K1')
      assert.equal(launched.stealthLevel, 'fallback_non_stealth')
      assert.equal(launched.extensionLoadMode, 'cdp')
      assert.equal(launched.loadedExtensions.length, 1)

      // 断言真实 Chrome 进程启动参数含防泄露核心开关（复用 buildLaunchArgs）
      assert.ok(
        capturedChromeArgs.some(
          (a) => a.startsWith('--disable-blink-features=') && a.includes('AutomationControlled'),
        ),
        `Expected real Chrome args to include --disable-blink-features=AutomationControlled, got: ${JSON.stringify(capturedChromeArgs)}`,
      )
      assert.ok(
        capturedChromeArgs.some((a) => a.startsWith('--disable-features=') && a.includes('AsyncDns')),
        `Expected real Chrome args to include AsyncDns in --disable-features, got: ${JSON.stringify(capturedChromeArgs)}`,
      )
      assert.equal(
        capturedChromeArgs.some((a) => a.includes('remote-allow-origins')),
        false,
        'Real Chrome args MUST NOT contain remote-allow-origins',
      )

      const entry = pool.getConnection(profile.id)
      const cdp = entry.cdp

      // 验证 Extensions.getExtensions 可见已加载扩展
      const extList = await cdp.send('Extensions.getExtensions')
      assert.ok(
        extList.extensions?.some((e) => e.id === launched.loadedExtensions[0].id),
        'Chrome 158 应已通过 CDP Extensions.loadUnpacked 挂载扩展',
      )

      // 3. 挂载隐身 SessionRouter + StealthExecutor + CDP Fetch 域名白名单（仅允许 127.0.0.1）
      const router = new SessionRouter(cdp)
      const executor = new StealthExecutor(cdp)
      await router.start()

      const blockedUrls = []
      const pages = router.listPages()
      assert.ok(pages.length >= 1)
      const pageSessionId = await router.ensureAttached(pages[0].targetId)
      await router.setDomainPolicy(pageSessionId, {
        allowDomains: ['127.0.0.1'],
        blockDomains: ['blocked.example.test'],
        onBlocked: (info) => blockedUrls.push(info.url),
      })

      // 导航至本地靶场并等待加载
      const loadPromise = cdp.waitForEvent('Page.loadEventFired', {
        sessionId: pageSessionId,
        timeoutMs: 10_000,
      })
      await cdp.send('Page.navigate', { url: targetUrl }, { sessionId: pageSessionId })
      await loadPromise

      const frames = router.listFrames(pages[0].targetId)
      const mainFrameId = frames[0]?.frameId
      assert.ok(mainFrameId)

      // 在隔离世界读取 DOM 并通过 Page.evaluate(无 Runtime.enable) 读主世界泄漏计数器
      const isoTitle = await executor.evaluateInIsolatedWorld(
        pageSessionId,
        mainFrameId,
        'document.getElementById("title").textContent',
      )
      assert.equal(isoTitle, 'Spectra Stealth Target')

      // 读取主世界 __runtimeEnableLeakCount（仍不调用 Runtime.enable！）
      const leakCheck = await cdp.send(
        'Runtime.evaluate',
        {
          expression:
            'JSON.stringify({ leak: window.__runtimeEnableLeakCount, webdriver: navigator.webdriver, mem: navigator.deviceMemory })',
          returnByValue: true,
        },
        { sessionId: pageSessionId },
      )
      const parsedLeak = JSON.parse(leakCheck.result.value)
      assert.equal(parsedLeak.leak, 0, '全程零 Runtime.enable，Error.stack 陷阱必须 0 触发！')
      assert.equal(parsedLeak.webdriver, false, 'K1 首帧脚本应抹除 navigator.webdriver')

      // 4. 在页面内发起非法域名的 JS fetch，断言被 CDP Fetch 网络层真实拦截
      const blockedFetchRes = await cdp.send(
        'Runtime.evaluate',
        {
          expression: `fetch('http://blocked.example.test/secret').then(() => 'ALLOWED').catch((e) => 'BLOCKED:' + e.message)`,
          awaitPromise: true,
          returnByValue: true,
        },
        { sessionId: pageSessionId },
      )
      assert.match(blockedFetchRes.result.value, /^BLOCKED:/)
      assert.ok(blockedUrls.some((u) => u.includes('blocked.example.test')))

      // 5. 关闭浏览器并 purgeProfileDataDir 验证 0 孤儿 + 磁盘清理（N4/N5）
      const userDataDir = launched.userDataDir
      assert.equal(existsSync(userDataDir), true)
      await pool.close(profile.id, { graceMs: 1500 })
      assert.equal(isProcessAlive(launched.pid), false)

      const purged = await pool.purgeProfileDataDir(profile.id)
      assert.equal(purged.purged, true)
      assert.equal(existsSync(userDataDir), false)
    } finally {
      await pool.closeAll({ graceMs: 1000 }).catch(() => undefined)
      storage.close()
      webServer.closeAllConnections?.()
      webServer.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
