import { spawn } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { type ClientRequest, request as httpRequest } from 'node:http'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import type { DaemonStatusPayload, LiveMetricItem, MetricsBatchPayload } from '../shared/ipc-contracts'

interface DaemonStateFile {
  schemaVersion: number
  instanceId: string
  pid: number
  nodeVersion?: string
  sqliteVersion?: string
  ipcPath: string
  httpEndpoint?: string
  controlToken: string
}

export interface DaemonBridgeOptions {
  dataDir?: string
  resourcesPath?: string
  onEvent: (topic: string, data: unknown) => void
  onMetricsBatch: (batch: MetricsBatchPayload) => void
  onStatusChange: (status: DaemonStatusPayload) => void
}

function defaultDataDir(): string {
  if (process.env.SPECTRA_DATA_DIR) return resolve(process.env.SPECTRA_DATA_DIR)
  if (process.platform === 'win32') {
    const base = process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local')
    return join(base, 'Spectra')
  }
  if (process.platform === 'darwin') {
    return join(homedir(), 'Library', 'Application Support', 'Spectra')
  }
  return join(process.env.XDG_DATA_HOME ?? join(homedir(), '.local', 'share'), 'spectra')
}

export function resolveStandaloneNodeBin(resourcesPath?: string): string {
  if (process.env.SPECTRA_NODE_BIN && existsSync(process.env.SPECTRA_NODE_BIN)) {
    return process.env.SPECTRA_NODE_BIN
  }
  const resBase = resourcesPath ?? process.resourcesPath
  if (resBase) {
    const bundled = join(resBase, 'runtime', process.platform === 'win32' ? 'node.exe' : 'node')
    if (existsSync(bundled)) return bundled
  }
  return 'node'
}

export function resolveDaemonEntry(resourcesPath?: string): string {
  if (process.env.SPECTRA_DAEMON_ENTRY && existsSync(process.env.SPECTRA_DAEMON_ENTRY)) {
    return process.env.SPECTRA_DAEMON_ENTRY
  }
  const resBase = resourcesPath ?? process.resourcesPath
  if (resBase) {
    const packed = join(resBase, 'app-core', 'packages', 'daemon', 'index.mjs')
    if (existsSync(packed)) return packed
  }
  return resolve(__dirname, '../../../packages/daemon/index.mjs')
}

export function createDaemonBridge(options: DaemonBridgeOptions) {
  const dataDir = options.dataDir ? resolve(options.dataDir) : defaultDataDir()
  const statePath = join(dataDir, 'runtime', 'daemon-state.json')

  let state: DaemonStatusPayload = { connected: false }
  let currentDaemon: DaemonStateFile | null = null
  let sseReq: ClientRequest | null = null
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null
  let metricsTimer: ReturnType<typeof setInterval> | null = null
  let disposed = false
  let lastEventId = ''

  // 1 Hz 指标聚合器（彻底消灭短连接高流量引发的 UI 刷新风暴）
  const pendingMetrics = new Map<string, LiveMetricItem>()

  const flushMetrics = () => {
    if (pendingMetrics.size === 0) return
    const profiles: Record<string, LiveMetricItem> = {}
    for (const [id, item] of pendingMetrics.entries()) {
      profiles[id] = item
    }
    pendingMetrics.clear()
    options.onMetricsBatch({ ts: Date.now(), profiles })
  }

  metricsTimer = setInterval(flushMetrics, 1000)

  const readStateFile = (): DaemonStateFile | null => {
    try {
      if (!existsSync(statePath)) return null
      const parsed = JSON.parse(readFileSync(statePath, 'utf8')) as DaemonStateFile
      if (!parsed?.ipcPath || !parsed?.controlToken) return null
      return parsed
    } catch {
      return null
    }
  }

  const updateStatus = (next: DaemonStatusPayload) => {
    state = next
    options.onStatusChange(next)
  }

  const rawIpcRequest = <T>(
    daemon: DaemonStateFile,
    method: string,
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>,
    timeoutMs = 15_000,
  ): Promise<T> =>
    new Promise((resolvePromise, rejectPromise) => {
      const payload = body !== undefined ? JSON.stringify(body) : undefined
      const headers: Record<string, string> = {
        Authorization: `Bearer ${daemon.controlToken}`,
        Accept: 'application/json',
        ...(payload !== undefined
          ? { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(payload)) }
          : {}),
        ...extraHeaders,
      }
      const req = httpRequest(
        {
          socketPath: daemon.ipcPath,
          method,
          path,
          headers,
          timeout: timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = []
          res.on('data', (c: Buffer) => chunks.push(c))
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8')
            type ApiEnvelope = { ok?: boolean; data?: T; error?: { code?: string; message?: string } }
            let parsed: ApiEnvelope | null = null
            try {
              parsed = raw ? (JSON.parse(raw) as ApiEnvelope) : null
            } catch {
              parsed = null
            }
            const status = res.statusCode ?? 500
            if (status >= 200 && status < 300 && parsed?.ok !== false) {
              resolvePromise((parsed?.data ?? parsed) as T)
              return
            }
            const err = new Error(parsed?.error?.message ?? `Daemon HTTP ${status}`) as Error & {
              code?: string
            }
            err.code = parsed?.error?.code ?? `HTTP_${status}`
            rejectPromise(err)
          })
        },
      )
      req.on('error', rejectPromise)
      req.on('timeout', () => req.destroy(new Error('Daemon IPC request timed out')))
      if (payload !== undefined) req.write(payload)
      req.end()
    })

  const probeLive = async (daemon: DaemonStateFile): Promise<DaemonStatusPayload | null> => {
    try {
      const live = await rawIpcRequest<{
        instanceId: string
        nodeVersion?: string
        sqliteVersion?: string
        emergencyStopped?: boolean
      }>(daemon, 'GET', '/v2/health/live', undefined, undefined, 1200)
      if (live.instanceId !== daemon.instanceId) return null
      return {
        connected: true,
        instanceId: daemon.instanceId,
        pid: daemon.pid,
        httpEndpoint: daemon.httpEndpoint,
        nodeVersion: live.nodeVersion ?? daemon.nodeVersion,
        sqliteVersion: live.sqliteVersion ?? daemon.sqliteVersion,
        emergencyStopped: Boolean(live.emergencyStopped),
      }
    } catch {
      return null
    }
  }

  const startSse = (daemon: DaemonStateFile) => {
    if (disposed) return
    if (sseReq) {
      sseReq.destroy()
      sseReq = null
    }
    const headers: Record<string, string> = {
      Authorization: `Bearer ${daemon.controlToken}`,
      Accept: 'text/event-stream',
    }
    if (lastEventId) headers['Last-Event-ID'] = lastEventId

    const req = httpRequest(
      { socketPath: daemon.ipcPath, method: 'GET', path: '/v2/events', headers },
      (res) => {
        if ((res.statusCode ?? 500) !== 200) {
          res.resume()
          scheduleReconnect()
          return
        }
        let buffer = ''
        let currentEvent = 'message'
        let currentData: string[] = []
        let currentId = ''

        res.setEncoding('utf8')
        res.on('data', (chunk: string) => {
          buffer += chunk
          const lines = buffer.split(/\r?\n/)
          buffer = lines.pop() ?? ''
          for (const line of lines) {
            if (line === '') {
              if (currentId) lastEventId = currentId
              if (currentData.length > 0) {
                const rawJson = currentData.join('\n')
                try {
                  const parsed = JSON.parse(rawJson) as Record<string, unknown>
                  if (currentEvent === 'profiles.traffic_batch') {
                    const dataObj =
                      parsed.data && typeof parsed.data === 'object'
                        ? (parsed.data as Record<string, unknown>)
                        : parsed
                    if (Array.isArray(dataObj.items)) {
                      for (const raw of dataObj.items) {
                        if (!raw || typeof raw !== 'object') continue
                        const item = raw as Record<string, unknown>
                        const pid = typeof item.profileId === 'string' ? item.profileId : ''
                        if (!pid) continue
                        pendingMetrics.set(pid, {
                          rxBps: Number(item.rxBps ?? item.bytesInPerSec ?? 0),
                          txBps: Number(item.txBps ?? item.bytesOutPerSec ?? 0),
                          rxBytes: Number(item.rxBytes ?? item.bytesIn ?? 0),
                          txBytes: Number(item.txBytes ?? item.bytesOut ?? 0),
                          activeConns: Number(item.activeConns ?? item.connections ?? 0),
                        })
                      }
                    } else if (dataObj.profiles && typeof dataObj.profiles === 'object') {
                      for (const [pid, m] of Object.entries(
                        dataObj.profiles as Record<string, LiveMetricItem>,
                      )) {
                        pendingMetrics.set(pid, m)
                      }
                    }
                  } else {
                    options.onEvent(currentEvent, parsed)
                  }
                } catch {
                  // ignore malformed event payload
                }
              }
              currentEvent = 'message'
              currentData = []
              currentId = ''
            } else if (line.startsWith('event:')) {
              currentEvent = line.slice(6).trim()
            } else if (line.startsWith('id:')) {
              currentId = line.slice(3).trim()
            } else if (line.startsWith('data:')) {
              currentData.push(line.slice(5).trimStart())
            }
          }
        })

        res.on('end', () => {
          if (!disposed) {
            updateStatus({ connected: false, error: 'SSE stream closed' })
            scheduleReconnect()
          }
        })
      },
    )

    req.on('error', () => {
      if (!disposed) {
        updateStatus({ connected: false, error: 'Daemon connection lost' })
        scheduleReconnect()
      }
    })
    req.end()
    sseReq = req
  }

  const scheduleReconnect = () => {
    if (disposed || reconnectTimer) return
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null
      void ensureConnected().catch(() => undefined)
    }, 1500)
  }

  const spawnDaemon = () => {
    const nodeBin = resolveStandaloneNodeBin(options.resourcesPath)
    const entry = resolveDaemonEntry(options.resourcesPath)
    const child = spawn(nodeBin, [entry, '--data-dir', dataDir], {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
      env: { ...process.env, SPECTRA_DATA_DIR: dataDir },
    })
    child.on('error', (err) => {
      updateStatus({ connected: false, error: err.message })
    })
    child.unref()
  }

  const ensureConnected = async (): Promise<DaemonStatusPayload> => {
    const existing = readStateFile()
    if (existing) {
      const live = await probeLive(existing)
      if (live) {
        currentDaemon = existing
        updateStatus(live)
        startSse(existing)
        return live
      }
    }

    spawnDaemon()
    const delays = [100, 200, 300, 500, 700, 1000, 1000, 1200]
    for (const ms of delays) {
      await new Promise((r) => setTimeout(r, ms))
      const candidate = readStateFile()
      if (!candidate) continue
      const live = await probeLive(candidate)
      if (live) {
        currentDaemon = candidate
        updateStatus(live)
        startSse(candidate)
        return live
      }
    }

    const failed: DaemonStatusPayload = { connected: false, error: 'Failed to start or reach Spectra Daemon' }
    updateStatus(failed)
    return failed
  }

  const request = async <T>(
    method: string,
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>,
  ): Promise<T> => {
    if (!currentDaemon) {
      const status = await ensureConnected()
      if (!status.connected || !currentDaemon) {
        throw new Error(status.error ?? 'Spectra Daemon unavailable')
      }
    }
    return rawIpcRequest<T>(currentDaemon, method, path, body, extraHeaders)
  }

  const shutdownDaemon = async (mode: 'graceful' | 'force' = 'graceful', stopBrowsers = true) => {
    if (!currentDaemon) return
    try {
      await rawIpcRequest(
        currentDaemon,
        'POST',
        '/v2/daemon/shutdown',
        { mode, stopBrowsers },
        undefined,
        5000,
      )
    } catch {
      // daemon may already be shutting down
    }
  }

  const dispose = () => {
    disposed = true
    if (reconnectTimer) clearTimeout(reconnectTimer)
    if (metricsTimer) clearInterval(metricsTimer)
    if (sseReq) {
      sseReq.destroy()
      sseReq = null
    }
  }

  return {
    getStatus: () => state,
    ensureConnected,
    request,
    shutdownDaemon,
    dispose,
  }
}
