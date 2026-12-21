/**
 * Spectra v2 MCP STDIO 传输层（Dual-Era 2026-07-28 + Legacy）。
 * - 4 MiB 单帧硬上限（增量字节计数，超限丢弃并回传 -32600，绝不 OOM）。
 * - 显式背压控制（`input.pause()` / `input.resume()`，默认 `maxInFlight = 64`）。
 * - 异步非阻塞并发分发（互不队头阻塞，支持 `notifications/cancelled` 与 `subscriptions/listen`）。
 * - 串行写锁（严格处理 `output.write() === false` 与 `drain`，绝不交错损坏 JSON 帧）。
 * - 支持 Legacy 反向 `elicitation/create` 双向请求-响应匹配。
 * - 全链路 try/catch 兜底，永不因畸形输入或单请求异常崩溃进程。
 */

import { randomUUID } from 'node:crypto'
import { redactSensitiveText } from '../core/redaction.mjs'
import { buildServerResultMeta, jsonRpcError, MCP_ERROR_CODES } from './protocol.mjs'

export const MAX_STDIO_FRAME_BYTES = 4 * 1024 * 1024
export const DEFAULT_MAX_IN_FLIGHT = 64

/**
 * 运行 Dual-Era MCP STDIO 传输服务。
 * @param {{
 *   protocol: ReturnType<import('./protocol.mjs').createMcpProtocolEngine>,
 *   input?: NodeJS.ReadableStream,
 *   output?: NodeJS.WritableStream,
 *   maxFrameBytes?: number,
 *   maxInFlight?: number,
 *   principalId?: string,
 *   principalCapabilities?: string[] | null,
 * }} options
 * @returns {{
 *   done: Promise<void>,
 *   close: () => Promise<void>,
 *   send: (message: Record<string, unknown>) => Promise<void>,
 *   getStats: () => { inFlight: number, maxInFlight: number, paused: boolean, subscriptions: number },
 * }}
 */
export function startStdioTransport({
  protocol,
  input = process.stdin,
  output = process.stdout,
  maxFrameBytes = MAX_STDIO_FRAME_BYTES,
  maxInFlight = DEFAULT_MAX_IN_FLIGHT,
  principalId = 'mcp-stdio',
  principalCapabilities = null,
}) {
  /** @type {Buffer[]} */
  let lineChunks = []
  let lineBytes = 0
  let droppingOversized = false

  let inFlight = 0
  let paused = false
  let closed = false
  let inputEnded = false

  /** @type {{ protocolVersion?: string, clientCapabilities?: Record<string, any>, initialized?: boolean }} */
  const legacySession = {}
  /** @type {Map<string, AbortController>} */
  const inFlightControllers = new Map()
  /** @type {Map<string, { subKey: string, subscriptionId: string | number }>} */
  const activeSubscriptions = new Map()
  /** @type {Map<string, { resolve: (v: any) => void, reject: (e: Error) => void, cleanup: () => void }>} */
  const pendingClientRequests = new Map()

  // 串行写锁
  let writeChain = Promise.resolve()

  /**
   * 串行写入单行 JSON-RPC 帧至 output，遵循背压 `drain`。
   * @param {Record<string, unknown>} payload
   */
  function send(payload) {
    const line = `${JSON.stringify(payload)}\n`
    const op = writeChain.then(async () => {
      if (closed && /** @type {any} */ (output).writableEnded) return
      try {
        const ok = output.write(line, 'utf8')
        if (!ok) {
          await new Promise((resolve) => {
            const onDone = () => {
              output.off?.('error', onDone)
              output.off?.('close', onDone)
              resolve(undefined)
            }
            output.once?.('drain', onDone)
            output.once?.('error', onDone)
            output.once?.('close', onDone)
          })
        }
      } catch {
        // Never crash process if peer closed stdout early
      }
    })
    writeChain = op.catch(() => undefined)
    return op
  }

  /**
   * Legacy 双向通道：向客户端发送 `elicitation/create` 请求并等待匹配 id 的响应。
   * @param {Record<string, any>} elicitParams
   * @param {AbortSignal} [signal]
   */
  function requestClientElicitation(elicitParams, signal) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(new Error('Elicitation aborted'))
        return
      }
      const reqId = `elicit_${randomUUID()}`
      const onAbort = () => {
        pendingClientRequests.delete(reqId)
        reject(new Error('Elicitation aborted or timed out'))
      }
      const cleanup = () => {
        signal?.removeEventListener('abort', onAbort)
      }
      signal?.addEventListener('abort', onAbort, { once: true })
      pendingClientRequests.set(reqId, { resolve, reject, cleanup })

      void send({
        jsonrpc: '2.0',
        id: reqId,
        method: 'elicitation/create',
        params: elicitParams,
      })
    })
  }

  function updateBackpressure() {
    if (closed || inputEnded) return
    if (!paused && inFlight >= maxInFlight) {
      paused = true
      input.pause?.()
    } else if (paused && inFlight < maxInFlight) {
      paused = false
      input.resume?.()
    }
  }

  /**
   * 取消指定 JSON-RPC id 对应的在途请求或订阅。
   * @param {string | number} targetId
   */
  function cancelById(targetId) {
    const key = String(targetId)
    const ctrl = inFlightControllers.get(key)
    if (ctrl) {
      ctrl.abort(new Error('Cancelled by client notification'))
    }
    const sub = activeSubscriptions.get(key)
    if (sub) {
      activeSubscriptions.delete(key)
      protocol.subscriptions.remove(sub.subKey)
    }
  }

  /** @type {(value?: unknown) => void} */
  let resolveDone
  const done = new Promise((resolve) => {
    resolveDone = resolve
  })

  function maybeFinish() {
    if (inputEnded && inFlight === 0 && !closed) {
      closed = true
      cleanupAllSubscriptions(false)
      void writeChain.finally(() => resolveDone())
    }
  }

  /**
   * 清理全部活跃 stdio 订阅。
   * @param {boolean} graceful
   */
  function cleanupAllSubscriptions(graceful) {
    for (const [key, sub] of [...activeSubscriptions.entries()]) {
      activeSubscriptions.delete(key)
      protocol.subscriptions.remove(sub.subKey)
      if (graceful) {
        void send({
          jsonrpc: '2.0',
          id: sub.subscriptionId,
          result: {
            resultType: 'complete',
            _meta: buildServerResultMeta({
              'io.modelcontextprotocol/subscriptionId': sub.subscriptionId,
            }),
          },
        })
      }
    }
  }

  /**
   * 异步非阻塞分发一条已切分的完整帧。
   * @param {string} rawLine
   */
  function dispatchLine(rawLine) {
    const trimmed = rawLine.trim()
    if (!trimmed) return

    let message
    try {
      message = JSON.parse(trimmed)
    } catch {
      void send(jsonRpcError(null, MCP_ERROR_CODES.PARSE_ERROR, 'Parse error: invalid JSON'))
      return
    }

    // 处理客户端对服务端发起请求（如 Legacy elicitation/create）的 JSON-RPC 响应
    if (
      message &&
      typeof message === 'object' &&
      !Array.isArray(message) &&
      message.method === undefined &&
      message.id !== undefined &&
      pendingClientRequests.has(String(message.id))
    ) {
      const pending = pendingClientRequests.get(String(message.id))
      pendingClientRequests.delete(String(message.id))
      pending.cleanup()
      if (message.error) {
        pending.reject(new Error(String(message.error.message ?? 'Client returned JSON-RPC error')))
      } else {
        pending.resolve(message.result)
      }
      return
    }

    const reqKey = message?.id !== undefined ? String(message.id) : null
    const ctrl = new AbortController()
    if (reqKey !== null) {
      inFlightControllers.set(reqKey, ctrl)
    }

    inFlight += 1
    updateBackpressure()

    void (async () => {
      try {
        const outcome = await protocol.handleMessage(message, {
          principalId,
          principalCapabilities,
          legacySession,
          requestClientElicitation,
          onCancelRequest: cancelById,
          signal: ctrl.signal,
        })

        if (outcome.stream === 'subscriptions/listen' && outcome.subscriptionId !== undefined) {
          const subKey = protocol.subscriptions.add({
            subscriptionId: outcome.subscriptionId,
            era: 'modern',
            filter: outcome.honoredFilter ?? {},
            send: (notif) => {
              void send(notif)
            },
            close: () => {
              activeSubscriptions.delete(String(outcome.subscriptionId))
              void send({
                jsonrpc: '2.0',
                id: outcome.subscriptionId,
                result: {
                  resultType: 'complete',
                  _meta: buildServerResultMeta({
                    'io.modelcontextprotocol/subscriptionId': outcome.subscriptionId,
                  }),
                },
              })
            },
          })
          activeSubscriptions.set(String(outcome.subscriptionId), {
            subKey,
            subscriptionId: outcome.subscriptionId,
          })
          if (outcome.acknowledgeNotification) {
            await send(outcome.acknowledgeNotification)
          }
          return
        }

        if (outcome.response) {
          await send(outcome.response)
        }
      } catch (err) {
        if (message?.id !== undefined) {
          await send(
            jsonRpcError(
              message.id,
              MCP_ERROR_CODES.INTERNAL_ERROR,
              `Internal error: ${redactSensitiveText(err instanceof Error ? err.message : String(err))}`,
            ),
          )
        }
      } finally {
        if (reqKey !== null && inFlightControllers.get(reqKey) === ctrl) {
          inFlightControllers.delete(reqKey)
        }
        inFlight = Math.max(0, inFlight - 1)
        updateBackpressure()
        maybeFinish()
      }
    })()
  }

  /**
   * 增量处理二进制/字符串数据块，强制执行 4 MiB 单帧上限。
   * @param {Buffer | string} chunk
   */
  function handleChunk(chunk) {
    if (closed) return
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8')
    let offset = 0

    while (offset < buf.length) {
      const nlIdx = buf.indexOf(0x0a, offset)

      if (droppingOversized) {
        if (nlIdx === -1) {
          return
        }
        droppingOversized = false
        offset = nlIdx + 1
        continue
      }

      if (nlIdx === -1) {
        const slice = buf.subarray(offset)
        if (lineBytes + slice.length > maxFrameBytes) {
          lineChunks = []
          lineBytes = 0
          droppingOversized = true
          void send(
            jsonRpcError(
              null,
              MCP_ERROR_CODES.INVALID_REQUEST,
              `Frame exceeds maximum size of ${maxFrameBytes} bytes`,
            ),
          )
          return
        }
        lineChunks.push(slice)
        lineBytes += slice.length
        return
      }

      const slice = buf.subarray(offset, nlIdx)
      if (lineBytes + slice.length > maxFrameBytes) {
        lineChunks = []
        lineBytes = 0
        offset = nlIdx + 1
        void send(
          jsonRpcError(
            null,
            MCP_ERROR_CODES.INVALID_REQUEST,
            `Frame exceeds maximum size of ${maxFrameBytes} bytes`,
          ),
        )
        continue
      }

      lineChunks.push(slice)
      const fullBuf = lineChunks.length === 1 ? lineChunks[0] : Buffer.concat(lineChunks)
      lineChunks = []
      lineBytes = 0
      offset = nlIdx + 1

      dispatchLine(fullBuf.toString('utf8'))
    }
  }

  const onData = (chunk) => {
    try {
      handleChunk(chunk)
    } catch {
      // Never allow framing error to bubble uncaught
    }
  }

  const onEnd = () => {
    inputEnded = true
    if (!droppingOversized && lineBytes > 0) {
      const fullBuf = lineChunks.length === 1 ? lineChunks[0] : Buffer.concat(lineChunks)
      lineChunks = []
      lineBytes = 0
      dispatchLine(fullBuf.toString('utf8'))
    }
    maybeFinish()
  }

  const onError = () => {
    inputEnded = true
    maybeFinish()
  }

  input.on('data', onData)
  input.on('end', onEnd)
  input.on('error', onError)

  async function close() {
    if (closed) return done
    closed = true
    inputEnded = true
    input.off?.('data', onData)
    input.off?.('end', onEnd)
    input.off?.('error', onError)

    for (const ctrl of inFlightControllers.values()) {
      ctrl.abort(new Error('STDIO transport closing'))
    }
    inFlightControllers.clear()

    for (const pending of pendingClientRequests.values()) {
      pending.cleanup()
      pending.reject(new Error('STDIO transport closing'))
    }
    pendingClientRequests.clear()

    cleanupAllSubscriptions(true)
    await writeChain
    resolveDone()
    return done
  }

  return {
    done,
    close,
    send,
    getStats: () => ({
      inFlight,
      maxInFlight,
      paused,
      subscriptions: activeSubscriptions.size,
    }),
  }
}
