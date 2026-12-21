/**
 * Spectra v2 MCP 统一装配门面（Dual-Era 2026-07-28 + Legacy）。
 * 支持两种运行模式：
 * 1) 嵌入式 Broker 模式（Daemon 进程内直连 SQLite / BrowserPool / PageDriver / Scheduler / WindowSync）
 * 2) 远程 Daemon 桥接模式（独立 stdio/http 代理进程，经 SpectraServiceConnection 转发至本机 Daemon `/v2/mcp`）
 */

import { createServer } from 'node:http'
import { createMcpBroker, McpControlError } from './broker.mjs'
import { SpectraServiceConnection } from './client.mjs'
import { createMcpProtocolEngine, McpSubscriptionManager } from './protocol.mjs'
import { createHttpMcpHandler } from './transport-http.mjs'
import { startStdioTransport } from './transport-stdio.mjs'

/**
 * 创建代理 Broker，将工具调用经 `SpectraServiceConnection` 转发至本机 Daemon `/v2/mcp`。
 * @param {{ connection: SpectraServiceConnection }} opts
 */
export function createRemoteBridgeBroker({ connection }) {
  return {
    async callTool({ name, arguments: args = {}, requestState = null, inputResponses = null }) {
      const params = {
        name,
        arguments: args,
        ...(requestState ? { requestState } : {}),
        ...(inputResponses ? { inputResponses } : {}),
      }
      const rpc = await connection.mcpRequest('tools/call', params)
      if (rpc?.error) {
        throw new McpControlError(
          String(rpc.error.code ?? 'MCP_BRIDGE_ERROR'),
          String(rpc.error.message ?? 'Remote MCP bridge error'),
        )
      }
      const result = rpc?.result
      if (result?.resultType === 'input_required') {
        return {
          type: 'input_required',
          inputRequired: {
            resultType: 'input_required',
            requestState: result.requestState,
            inputRequests: result.inputRequests,
          },
        }
      }
      if (result?.isError) {
        const errInfo = result?.structuredContent?.error
        throw new McpControlError(
          errInfo?.code ?? 'MCP_REMOTE_TOOL_ERROR',
          errInfo?.message ?? result?.content?.[0]?.text ?? 'Tool call failed on Spectra daemon',
          { retryable: Boolean(errInfo?.retryable), details: errInfo?.details },
        )
      }
      const imgBlock = Array.isArray(result?.content) ? result.content.find((b) => b?.type === 'image') : null
      if (imgBlock) {
        return {
          type: 'complete',
          isScreenshot: true,
          data: {
            ...(result?.structuredContent ?? {}),
            data: imgBlock.data,
            mimeType: imgBlock.mimeType,
          },
        }
      }
      return {
        type: 'complete',
        data: result?.structuredContent ?? {},
      }
    },
    isEmergencyStopped: () => false,
    getStatus: () => ({ mode: 'bridge' }),
  }
}

/**
 * 装配完整的 Spectra v2 Dual-Era MCP 运行实例（Broker + Protocol + HTTP Handler）。
 * @param {{
 *   broker?: any,
 *   connection?: SpectraServiceConnection,
 *   brokerOptions?: Parameters<typeof createMcpBroker>[0],
 *   allowedOrigins?: string[],
 *   sseKeepAliveMs?: number,
 * }} [options]
 */
export function createSpectraMcpServer({
  broker = null,
  connection = null,
  brokerOptions = {},
  allowedOrigins = [],
  sseKeepAliveMs = 25_000,
} = {}) {
  const effectiveBroker =
    broker ?? (connection ? createRemoteBridgeBroker({ connection }) : createMcpBroker(brokerOptions))
  const subscriptions = new McpSubscriptionManager()
  const protocol = createMcpProtocolEngine({
    broker: effectiveBroker,
    subscriptions,
  })
  const httpHandler = createHttpMcpHandler({
    protocol,
    allowedOrigins,
    sseKeepAliveMs,
  })

  return {
    broker: effectiveBroker,
    subscriptions,
    protocol,
    httpHandler,
    handleHttp: httpHandler.handle,
    startStdio: (opts = {}) => startStdioTransport({ protocol, ...opts }),
    close() {
      httpHandler.closeAllStreams()
      subscriptions.closeAll()
    },
  }
}

/**
 * 启动独立回环 HTTP MCP 服务（`POST /v2/mcp`）。
 * @param {{
 *   server: ReturnType<typeof createSpectraMcpServer>,
 *   host?: string,
 *   port?: number,
 *   endpointPath?: string,
 * }} opts
 */
export async function startStandaloneHttpMcpServer({
  server,
  host = '127.0.0.1',
  port = 0,
  endpointPath = '/v2/mcp',
}) {
  const httpServer = createServer((req, res) => {
    const parsedUrl = new URL(req.url ?? '/', `http://${host}`)
    if (parsedUrl.pathname !== endpointPath) {
      res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify({ error: { code: -32601, message: 'Not Found' } }))
      return
    }
    void server.handleHttp(req, res)
  })

  await new Promise((resolve, reject) => {
    httpServer.once('error', reject)
    httpServer.listen(port, host, () => {
      httpServer.off('error', reject)
      resolve(undefined)
    })
  })

  const addr = httpServer.address()
  const boundPort = typeof addr === 'object' && addr ? addr.port : port

  return {
    host,
    port: boundPort,
    endpoint: `http://${host}:${boundPort}${endpointPath}`,
    async close() {
      server.close()
      httpServer.closeIdleConnections?.()
      await new Promise((resolve) => httpServer.close(() => resolve(undefined)))
    },
  }
}
