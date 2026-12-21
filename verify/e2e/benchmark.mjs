#!/usr/bin/env node
/**
 * Spectra v2 标准化性能基准脚本（verify/e2e/benchmark.mjs）
 * 严格按 g/01-重构总体计划书 第四章固定口径：
 *  1. 3 Profile 真实浏览器并发吞吐基准：启动 3 个本机真实 Chrome 158 实例 + 真实 createPageDriver +
 *     真实 createApiServer MCP HTTP，访问本地 300ms I/O 延迟靶场页并执行真实 spectra_navigate +
 *     spectra_extract，热身 1 轮 + 5 轮正式对比串行 vs 并行，取 median 计算加速比，
 *     记录硬件环境（CPU/核数/内存/OS/Node），断言加速比 >= 2.4x。
 *  2. 代理桥压力基准：50 并发 × 20 请求 = 1,000 总请求（含 SOCKS5 认证、粘包与 1MB 背压），错误率 = 0%。
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { createServer as createNetServer, connect as netConnect } from 'node:net'
import { arch, cpus, platform, tmpdir, totalmem } from 'node:os'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { createApiServer } from '../../packages/api/server.mjs'
import { createPageDriver } from '../../packages/core/page-driver/index.mjs'
import { BufferedSocketReader, openProxyBridge } from '../../packages/fingerprint/index.mjs'
import { createKernelManager } from '../../packages/kernels/index.mjs'
import { createBrowserPool, isProcessAlive } from '../../packages/launcher/index.mjs'
import { PROTOCOL_VERSION } from '../../packages/mcp/tools.mjs'
import { encodeMcpHeaderValue } from '../../packages/mcp/transport-http.mjs'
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

function median(values) {
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
}

function httpJsonCall(urlStr, { method = 'POST', headers = {}, body, timeoutMs = 20_000 } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr)
    const payload = JSON.stringify(body)
    const req = httpRequest(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: parsed.pathname,
        method,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'content-length': String(Buffer.byteLength(payload)),
          ...headers,
        },
        agent: false,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          resolve({ status: res.statusCode ?? 0, json: text ? JSON.parse(text) : null })
        })
      },
    )
    req.on('error', reject)
    req.on('timeout', () => req.destroy(new Error('HTTP timeout')))
    req.write(payload)
    req.end()
  })
}

async function runConcurrencyBench() {
  const chromePath = findLocalChrome()
  assert.ok(chromePath, '未找到本机 Chrome/Edge 内核，无法执行真实 3 Profile 并发基准')

  // 300ms 延迟本地 I/O 靶场
  const targetServer = createHttpServer((req, res) => {
    setTimeout(() => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(
        `<!doctype html><html><head><title>Bench</title></head><body><h1>Range ${req.url}</h1><p>benchmark-ok</p></body></html>`,
      )
    }, 300)
  })
  await new Promise((r) => targetServer.listen(0, '127.0.0.1', r))
  const targetPort = targetServer.address().port

  const tmp = mkdtempSync(join(tmpdir(), 'spectra-bench-e2e-'))
  const vaultDir = join(tmp, 'vault')
  const storage = await openSpectraStorage({ dataDir: tmp, inMemory: false })
  const kernelManager = createKernelManager({
    vaultDir,
    kernelsRepo: storage.kernels,
    profilesRepo: storage.profiles,
    standardBrowserCandidates: [{ brand: 'chrome', name: 'Local Chrome', executablePath: chromePath }],
  })
  const pool = createBrowserPool({ vaultDir, profilesRepo: storage.profiles, kernelManager })
  const pageDriver = createPageDriver({ browserPool: pool })

  const pids = ['bench-p1', 'bench-p2', 'bench-p3']
  for (const id of pids) storage.profiles.create({ id, name: id, startUrls: ['about:blank'] })
  const controlToken = 'bench-control-token-abcdef1234567890'

  const api = createApiServer({
    storage,
    controlToken,
    enableHttp: true,
    httpPort: 0,
    rateLimitOptions: { defaultPerMin: 1200, burst: 200 },
    browserPool: pool,
    pageDriver,
  })

  const launchedPids = []
  let started = null
  try {
    // 真实启动 3 个隔离本机 Chrome 实例
    const launched = await Promise.all(pids.map((id) => pool.launch(id, { headless: true })))
    for (const item of launched) launchedPids.push(item.pid)

    started = await api.start()
    const mcpUrl = `${started.httpEndpoint}/v2/mcp`

    // 允许 3 个测试环境的 read + interact 能力及本机靶场域名
    for (const id of pids) {
      const permRes = await httpJsonCall(`${started.httpEndpoint}/v2/mcp/permissions/${id}`, {
        method: 'PUT',
        headers: { authorization: `Bearer ${controlToken}` },
        body: { enabled: true, capabilities: ['read', 'interact'], domainAllow: ['127.0.0.1'] },
      })
      assert.equal(permRes.status, 200)
    }

    const callTool = (toolName, args, id) =>
      httpJsonCall(mcpUrl, {
        headers: {
          authorization: `Bearer ${controlToken}`,
          'mcp-protocol-version': PROTOCOL_VERSION,
          'mcp-method': 'tools/call',
          'mcp-name': encodeMcpHeaderValue(toolName),
        },
        body: {
          jsonrpc: '2.0',
          id,
          method: 'tools/call',
          params: {
            name: toolName,
            arguments: args,
            _meta: { 'io.modelcontextprotocol/protocolVersion': PROTOCOL_VERSION },
          },
        },
      })

    const runProfileTask = async (profileId, seq) => {
      const url = `http://127.0.0.1:${targetPort}/${profileId}?seq=${seq}`
      const navRes = await callTool(
        'spectra_navigate',
        { profileId, action: 'goto', url, waitUntil: 'load' },
        seq * 10 + 1,
      )
      assert.equal(navRes.status, 200, `spectra_navigate HTTP 异常: ${JSON.stringify(navRes)}`)
      assert.notEqual(
        navRes.json?.result?.isError,
        true,
        `spectra_navigate 执行失败: ${JSON.stringify(navRes.json)}`,
      )

      const extRes = await callTool(
        'spectra_extract',
        { profileId, format: 'text' },
        seq * 10 + 2,
      )
      assert.equal(extRes.status, 200, `spectra_extract HTTP 异常: ${JSON.stringify(extRes)}`)
      assert.notEqual(
        extRes.json?.result?.isError,
        true,
        `spectra_extract 执行失败: ${JSON.stringify(extRes.json)}`,
      )
      const combined = JSON.stringify(extRes.json?.result?.structuredContent ?? extRes.json?.result ?? '')
      assert.ok(
        combined.includes(`Range /${profileId}?seq=${seq}`),
        `spectra_extract 必须返回真实页面内容，实得 ${combined.slice(0, 200)}`,
      )
    }

    // 1 轮热身
    await Promise.all(pids.map((pid, i) => runProfileTask(pid, i + 1)))

    // 5 轮正式对比（串行 vs 并行）
    const serialSamples = []
    const parallelSamples = []
    for (let round = 0; round < 5; round += 1) {
      const s0 = performance.now()
      for (let i = 0; i < pids.length; i += 1) {
        await runProfileTask(pids[i], 100 + round * 10 + i)
      }
      serialSamples.push(performance.now() - s0)

      const p0 = performance.now()
      await Promise.all(pids.map((pid, i) => runProfileTask(pid, 200 + round * 10 + i)))
      parallelSamples.push(performance.now() - p0)
    }

    const serialMedianMs = median(serialSamples)
    const parallelMedianMs = median(parallelSamples)
    const speedup = serialMedianMs / parallelMedianMs
    assert.ok(speedup >= 2.4, `3 Profile 真实浏览器并发加速比必须 >= 2.4x，实测 ${speedup.toFixed(2)}x`)

    return {
      realChromeInstances: launchedPids.length,
      serialMedianMs: Number(serialMedianMs.toFixed(1)),
      parallelMedianMs: Number(parallelMedianMs.toFixed(1)),
      speedup: Number(speedup.toFixed(2)),
    }
  } finally {
    pageDriver.disposeAll()
    if (started) await api.stop().catch(() => undefined)
    await pool.closeAll({ graceMs: 2000 }).catch(() => undefined)
    await new Promise((r) => setTimeout(r, 250))
    for (const pid of launchedPids) {
      assert.equal(isProcessAlive(pid), false, `基准测试 Chrome PID ${pid} 退出后不得残留`)
    }
    storage.close()
    targetServer.closeAllConnections?.()
    await new Promise((r) => targetServer.close(r))
    rmSync(tmp, { recursive: true, force: true })
  }
}

async function runProxyStressBench() {
  const sockets = new Set()
  const track = (s) => {
    sockets.add(s)
    s.once('close', () => sockets.delete(s))
    return s
  }
  const oneMb = Buffer.alloc(1024 * 1024, 0x61)
  const targetServer = createHttpServer((req, res) => {
    if (req.url === '/1mb') {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': oneMb.length })
      res.end(oneMb)
      return
    }
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(`ok:${req.url}`)
  })
  await new Promise((r) => targetServer.listen(0, '127.0.0.1', r))
  const targetPort = targetServer.address().port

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
      if (rh[3] === 0x01) host = [...(await reader.readExact(4, 5000))].join('.')
      else if (rh[3] === 0x03) {
        const dl = (await reader.readExact(1, 5000))[0]
        await reader.readExact(dl, 5000)
      } else if (rh[3] === 0x04) {
        await reader.readExact(16, 5000)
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
          res.on('end', () => resolve({ status: res.statusCode, len: Buffer.concat(chunks).length }))
        },
      )
      req.on('error', reject)
      req.on('timeout', () => req.destroy(new Error('Proxy request timeout')))
      req.end()
    })

  try {
    const t0 = performance.now()
    let failures = 0
    let okCount = 0
    const workers = Array.from({ length: 50 }, (_, w) =>
      (async () => {
        for (let i = 0; i < 20; i += 1) {
          const path = w % 10 === 0 && i === 0 ? '/1mb' : `/w${w}/r${i}`
          try {
            const res = await sendReq(path)
            if (res.status !== 200) failures += 1
            else if (path === '/1mb' && res.len !== oneMb.length) failures += 1
            else okCount += 1
          } catch {
            failures += 1
          }
        }
      })(),
    )
    await Promise.all(workers)
    const elapsedMs = performance.now() - t0
    assert.equal(okCount, 1000, `必须完成 1,000 次成功请求，实得 ${okCount}`)
    assert.equal(failures, 0, `代理桥压测错误率必须为 0%，失败数 ${failures}`)
    return {
      totalRequests: 1000,
      concurrency: 50,
      failures,
      errorRatePct: 0,
      elapsedMs: Number(elapsedMs.toFixed(1)),
      rps: Number((1000 / (elapsedMs / 1000)).toFixed(1)),
    }
  } finally {
    await bridge.close()
    for (const s of sockets) s.destroy()
    socks5Server.close()
    targetServer.closeAllConnections?.()
    targetServer.close()
  }
}

const envMeta = {
  platform: platform(),
  arch: arch(),
  nodeVersion: process.version,
  cpuModel: cpus()[0]?.model ?? 'unknown',
  cpuCores: cpus().length,
  totalMemGb: Number((totalmem() / 1024 ** 3).toFixed(1)),
}

const concurrency = await runConcurrencyBench()
const proxyStress = await runProxyStressBench()
console.log(JSON.stringify({ ok: true, env: envMeta, concurrency, proxyStress }, null, 2))
