/**
 * Spectra v2 Daemon Control Plane Client (Named Pipe / Unix Domain Socket).
 * Communicates with the Core Daemon over node:http { socketPath }.
 */

import { readFileSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { join } from 'node:path'
import { resolveIpcPath, resolveRuntimeDir } from '../core/paths.mjs'

/**
 * Build options object for packages/core/paths.mjs functions when an explicit dataDir override is given.
 * @param {string | undefined} dataDir
 */
function buildPathOptions(dataDir) {
  if (!dataDir) return {}
  return {
    env: {
      ...process.env,
      SPECTRA_DATA_DIR: dataDir,
    },
  }
}

/**
 * Read and parse runtime/daemon-state.json for the given dataDir.
 * Returns null if the file does not exist or cannot be parsed.
 * @param {string} [dataDir]
 * @returns {any | null}
 */
export function readDaemonState(dataDir) {
  try {
    const opts = buildPathOptions(dataDir)
    const statePath = join(resolveRuntimeDir(opts), 'daemon-state.json')
    const raw = readFileSync(statePath, 'utf8')
    if (!raw?.trim()) return null
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') return null
    return parsed
  } catch {
    return null
  }
}

/**
 * Create an IPC client for communicating with a Spectra Core Daemon.
 * @param {object} [options]
 * @param {string} [options.dataDir]
 * @param {string} [options.ipcPath]
 * @param {string} [options.controlToken]
 * @param {number} [options.timeoutMs]
 */
export function createDaemonClient({ dataDir, ipcPath, controlToken, timeoutMs = 5000 } = {}) {
  function resolveConnection() {
    const state = readDaemonState(dataDir)
    const opts = buildPathOptions(dataDir)
    const socketPath = ipcPath ?? state?.ipcPath ?? resolveIpcPath(opts)
    const token = controlToken ?? state?.controlToken ?? null
    return { socketPath, token, state }
  }

  /**
   * Perform an HTTP request over the daemon IPC Named Pipe / Unix Domain Socket.
   * @param {string} method
   * @param {string} path
   * @param {{ body?: unknown, headers?: Record<string, string>, idempotencyKey?: string, timeoutMs?: number }} [opts]
   */
  async function request(method, path, opts = {}) {
    const { socketPath, token } = resolveConnection()
    if (!socketPath) {
      throw new Error('Daemon IPC socket path is unavailable')
    }

    const reqTimeout = opts.timeoutMs ?? timeoutMs
    const hasBody = opts.body !== undefined
    const bodyText = hasBody ? JSON.stringify(opts.body) : null

    /** @type {Record<string, string>} */
    const headers = {
      accept: 'application/json',
      ...(opts.headers ?? {}),
    }
    if (token && !headers.authorization && !headers.Authorization) {
      headers.authorization = `Bearer ${token}`
    }
    if (opts.idempotencyKey) {
      headers['idempotency-key'] = opts.idempotencyKey
    }
    if (bodyText !== null) {
      headers['content-type'] = 'application/json; charset=utf-8'
      headers['content-length'] = String(Buffer.byteLength(bodyText))
    }

    return await new Promise((resolve, reject) => {
      let settled = false
      const done = (fn, val) => {
        if (settled) return
        settled = true
        fn(val)
      }

      const req = httpRequest(
        {
          socketPath,
          path,
          method: String(method || 'GET').toUpperCase(),
          headers,
          timeout: reqTimeout,
        },
        (res) => {
          const chunks = []
          res.on('data', (chunk) => {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
          })
          res.on('error', (err) => done(reject, err))
          res.on('end', () => {
            const rawText = Buffer.concat(chunks).toString('utf8')
            let parsed = null
            if (rawText) {
              try {
                parsed = JSON.parse(rawText)
              } catch {
                parsed = { raw: rawText }
              }
            }
            const statusCode = res.statusCode ?? 0
            done(resolve, {
              statusCode,
              headers: res.headers,
              ok:
                parsed && typeof parsed.ok === 'boolean' ? parsed.ok : statusCode >= 200 && statusCode < 300,
              data: parsed?.data,
              error: parsed?.error ?? null,
              meta: parsed?.meta ?? null,
              body: parsed,
            })
          })
        },
      )

      req.on('timeout', () => {
        req.destroy(new Error(`Daemon IPC request timed out after ${reqTimeout}ms`))
      })
      req.on('error', (err) => done(reject, err))

      if (bodyText !== null) {
        req.write(bodyText)
      }
      req.end()
    })
  }

  /**
   * Probe GET /v2/health/live over IPC. Never throws.
   */
  async function checkLive() {
    try {
      const res = await request('GET', '/v2/health/live', {
        timeoutMs: Math.min(timeoutMs, 2000),
      })
      if (res.statusCode === 200 && res.ok && res.data?.status === 'live') {
        return {
          alive: true,
          ...res.data,
        }
      }
      return {
        alive: false,
        statusCode: res.statusCode,
        reason: res.error?.message ?? `Unexpected status ${res.statusCode}`,
      }
    } catch (err) {
      return {
        alive: false,
        reason: err instanceof Error ? err.message : String(err),
      }
    }
  }

  /**
   * Subscribe to the daemon SSE stream (/v2/events) over IPC.
   * @param {object} [opts]
   * @param {string | string[]} [opts.topics]
   * @param {string | number | null} [opts.lastEventId]
   * @param {(ev: { id: string | null, event: string, topic: string, data: any }) => void} [opts.onEvent]
   * @param {(err: Error) => void} [opts.onError]
   * @param {() => void} [opts.onClose]
   * @param {AbortSignal} [opts.signal]
   */
  function subscribeEvents({ topics, lastEventId, onEvent, onError, onClose, signal } = {}) {
    const { socketPath, token } = resolveConnection()
    if (!socketPath) {
      throw new Error('Daemon IPC socket path is unavailable')
    }

    const query = new URLSearchParams()
    if (topics) {
      const joined = Array.isArray(topics) ? topics.join(',') : String(topics)
      if (joined.trim()) query.set('topics', joined.trim())
    }
    const qs = query.toString()
    const path = qs ? `/v2/events?${qs}` : '/v2/events'

    /** @type {Record<string, string>} */
    const headers = {
      accept: 'text/event-stream',
      'cache-control': 'no-cache',
    }
    if (token) {
      headers.authorization = `Bearer ${token}`
    }
    if (lastEventId !== undefined && lastEventId !== null && String(lastEventId).trim() !== '') {
      headers['last-event-id'] = String(lastEventId).trim()
    }

    let closed = false
    let resolveReady
    let rejectReady
    const ready = new Promise((resolve, reject) => {
      resolveReady = resolve
      rejectReady = reject
    })

    const req = httpRequest(
      {
        socketPath,
        path,
        method: 'GET',
        headers,
      },
      (res) => {
        const statusCode = res.statusCode ?? 0
        if (statusCode !== 200) {
          const err = new Error(`SSE subscription failed with HTTP ${statusCode}`)
          res.resume()
          rejectReady(err)
          onError?.(err)
          return
        }

        resolveReady(undefined)
        res.setEncoding('utf8')

        let buffer = ''
        let curId = null
        let curEvent = 'message'
        /** @type {string[]} */
        let curData = []

        const dispatch = () => {
          if (curData.length === 0 && curEvent === 'message' && curId === null) return
          const rawData = curData.join('\n')
          let parsedData = rawData
          if (rawData.length > 0) {
            try {
              parsedData = JSON.parse(rawData)
            } catch {
              parsedData = rawData
            }
          }
          const ev = {
            id: curId,
            event: curEvent,
            topic: curEvent,
            data: parsedData,
          }
          curId = null
          curEvent = 'message'
          curData = []
          onEvent?.(ev)
        }

        res.on('data', (chunk) => {
          buffer += chunk
          let idx = buffer.indexOf('\n')
          while (idx >= 0) {
            let line = buffer.slice(0, idx)
            buffer = buffer.slice(idx + 1)
            if (line.endsWith('\r')) line = line.slice(0, -1)

            if (line === '') {
              dispatch()
            } else if (line.startsWith(':')) {
              // SSE comment / heartbeat
            } else {
              const colonIdx = line.indexOf(':')
              const field = colonIdx >= 0 ? line.slice(0, colonIdx) : line
              let value = colonIdx >= 0 ? line.slice(colonIdx + 1) : ''
              if (value.startsWith(' ')) value = value.slice(1)

              if (field === 'id') curId = value
              else if (field === 'event') curEvent = value
              else if (field === 'data') curData.push(value)
            }
            idx = buffer.indexOf('\n')
          }
        })

        res.on('end', () => {
          if (!closed) {
            closed = true
            onClose?.()
          }
        })
        res.on('error', (err) => {
          if (!closed) {
            closed = true
            onError?.(err)
          }
        })
      },
    )

    req.on('error', (err) => {
      rejectReady(err)
      if (!closed) {
        closed = true
        onError?.(err)
      }
    })

    const close = () => {
      if (closed) return
      closed = true
      try {
        req.destroy()
      } catch {
        // ignore
      }
      onClose?.()
    }

    if (signal) {
      if (signal.aborted) {
        close()
      } else {
        signal.addEventListener('abort', close, { once: true })
      }
    }

    req.end()

    return {
      ready,
      close,
    }
  }

  return {
    readDaemonState: () => readDaemonState(dataDir),
    request,
    checkLive,
    subscribeEvents,
  }
}
