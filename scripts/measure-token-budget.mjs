#!/usr/bin/env node
/**
 * MCP 上下文预算实测脚本（Phase 0 基线 & Phase 3/5 强制门禁）
 * - v1 基线从 baselines/v1-baseline.json 动态读取（禁止硬编码）；
 * - v2 模式启动真实本地 createApiServer + openSpectraStorage({ inMemory: true })，
 *   通过真实 HTTP POST /v2/mcp (2026-07-28) 测量 server/discover 与 tools/list 真实线上 UTF-8 字节数！
 *
 * 用法：
 *   node scripts/measure-token-budget.mjs --mode v1
 *   node scripts/measure-token-budget.mjs --mode v2 --max-bytes 19800
 */
import { existsSync, readFileSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const args = process.argv.slice(2)
const getArg = (flag, fallback) => {
  const i = args.indexOf(flag)
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback
}

const mode = getArg('--mode', 'v1')
const maxBytes = Number(getArg('--max-bytes', '0'))
const baselinePath = resolve(getArg('--baseline', 'baselines/v1-baseline.json'))

function loadV1BaselineBytes() {
  if (!existsSync(baselinePath)) {
    throw new Error(`Missing v1 baseline file: ${baselinePath}`)
  }
  const parsed = JSON.parse(readFileSync(baselinePath, 'utf8'))
  const bytes = Number(
    parsed?.mcpBaseline?.combinedContextBytes ??
      parsed?.mcpTokenBudget?.combinedContextBytes ??
      parsed?.combinedContextBytes ??
      0,
  )
  if (!Number.isFinite(bytes) || bytes <= 0) {
    throw new Error(`Invalid combinedContextBytes in ${baselinePath}`)
  }
  return bytes
}

function postJson(urlStr, headers, body) {
  return new Promise((resolvePromise, rejectPromise) => {
    const parsed = new URL(urlStr)
    const payload = JSON.stringify(body)
    const req = httpRequest(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: parsed.pathname,
        method: 'POST',
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'content-length': String(Buffer.byteLength(payload)),
          ...headers,
        },
        agent: false,
        timeout: 10_000,
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const buf = Buffer.concat(chunks)
          resolvePromise({ status: res.statusCode ?? 0, bytes: buf.byteLength, text: buf.toString('utf8') })
        })
      },
    )
    req.on('error', rejectPromise)
    req.on('timeout', () => req.destroy(new Error('HTTP timeout')))
    req.write(payload)
    req.end()
  })
}

const v1BaselineBytes = loadV1BaselineBytes()
const toolsModulePath = resolve(getArg('--tools', 'packages/mcp/tools.mjs'))
const sourceBytes = readFileSync(toolsModulePath).byteLength

let toolCount = 0
let toolsJsonBytes = 0
let toolsListBytes = 0
let discoverOrInitBytes = 0
let measurementMethod = 'module_envelope'

if (mode === 'v2') {
  measurementMethod = 'live_http_post_v2_mcp_2026_07_28'
  const { createApiServer } = await import(pathToFileURL(resolve('packages/api/server.mjs')).href)
  const { openSpectraStorage } = await import(pathToFileURL(resolve('packages/storage/index.mjs')).href)
  const storage = await openSpectraStorage({ inMemory: true })
  const token = 'token-budget-measure-secret-1234567890'
  const api = createApiServer({ storage, controlToken: token, enableHttp: true, httpPort: 0 })
  try {
    const bound = await api.start()
    const endpoint = `${bound.httpEndpoint}/v2/mcp`
    const commonHeaders = {
      authorization: `Bearer ${token}`,
      'mcp-protocol-version': '2026-07-28',
    }
    const discoverRes = await postJson(
      endpoint,
      { ...commonHeaders, 'mcp-method': 'server/discover' },
      { jsonrpc: '2.0', id: 0, method: 'server/discover', params: {} },
    )
    if (discoverRes.status !== 200) {
      throw new Error(`Live server/discover failed with HTTP ${discoverRes.status}`)
    }
    const listRes = await postJson(
      endpoint,
      { ...commonHeaders, 'mcp-method': 'tools/list' },
      { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} },
    )
    if (listRes.status !== 200) {
      throw new Error(`Live tools/list failed with HTTP ${listRes.status}`)
    }
    const parsedList = JSON.parse(listRes.text)
    const tools = parsedList?.result?.tools ?? []
    toolCount = tools.length
    toolsJsonBytes = Buffer.byteLength(JSON.stringify(tools), 'utf8')
    toolsListBytes = listRes.bytes
    discoverOrInitBytes = discoverRes.bytes
  } finally {
    await api.stop()
    storage.close()
  }
} else {
  const mod = await import(pathToFileURL(toolsModulePath).href)
  const tools = mod.TOOLS ?? mod.SPECTRA_TOOLS ?? []
  toolCount = tools.length
  const rawToolsListEnvelope = { jsonrpc: '2.0', id: 1, result: { tools } }
  const initEnvelope = {
    jsonrpc: '2.0',
    id: 0,
    result: {
      protocolVersion: mod.PROTOCOL_VERSION ?? '2024-11-05',
      capabilities: { tools: { listChanged: true } },
      serverInfo: mod.SERVER_INFO ?? {},
      instructions: mod.INSTRUCTIONS ?? '',
    },
  }
  toolsJsonBytes = Buffer.byteLength(JSON.stringify(tools), 'utf8')
  toolsListBytes = Buffer.byteLength(JSON.stringify(rawToolsListEnvelope), 'utf8')
  discoverOrInitBytes = Buffer.byteLength(JSON.stringify(initEnvelope), 'utf8')
}

const combinedBytes = toolsListBytes + discoverOrInitBytes
const approxTokens = Math.ceil(combinedBytes / 4)
const reductionPct = Number((((v1BaselineBytes - combinedBytes) / v1BaselineBytes) * 100).toFixed(2))

const report = {
  mode,
  measurementMethod,
  measuredAt: new Date().toISOString(),
  baselinePath,
  toolsModulePath,
  toolCount,
  sourceBytes,
  toolsJsonBytes,
  toolsListEnvelopeBytes: toolsListBytes,
  initOrDiscoverBytes: discoverOrInitBytes,
  combinedContextBytes: combinedBytes,
  approxTokens4CharsPerToken: approxTokens,
  vsV1CombinedBytes: v1BaselineBytes,
  reductionPct,
  budgetMaxBytes: maxBytes || null,
  passed: maxBytes > 0 ? combinedBytes <= maxBytes : true,
}

console.log(JSON.stringify(report, null, 2))
if (!report.passed) {
  console.error(`FAIL: combinedContextBytes (${combinedBytes}) > budgetMaxBytes (${maxBytes})`)
  process.exit(2)
}
