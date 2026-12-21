/**
 * Spectra v2 Core Daemon Entry & Lifecycle Controller.
 * - First-line runtime self-check via assertRuntimeCompatibility() (Node >=22.13 + node:sqlite).
 * - Single-instance lock + Named Pipe / UDS liveness probe (idempotent exit when healthy instance exists).
 * - Opens SQLite WAL storage + runs idempotent legacy migrator automatically.
 * - Generates 32-byte random controlToken & ephemeralToken, starts dual-channel API Server.
 * - Atomically writes runtime/daemon-state.json (schemaVersion: 2) with restricted ACL.
 * - 5-stage idempotent graceful shutdown with physical unlinkSync of state/lock/socket files (fixes N3).
 */

import { randomBytes, randomUUID } from 'node:crypto'
import { closeSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createEventBus } from '../api/event-bus.mjs'
import { createApiServer } from '../api/server.mjs'
import { createPageDriver } from '../core/page-driver/index.mjs'
import {
  atomicWriteJson,
  resolveDataDir,
  resolveIpcPath,
  resolveRuntimeDir,
  resolveVaultDir,
  restrictPathAcl,
} from '../core/paths.mjs'
import { assertRuntimeCompatibility } from '../core/runtime-check.mjs'
import { createExtensionManager } from '../extensions/manager.mjs'
import { probeProxyIdentity } from '../fingerprint/index.mjs'
import { createKernelManager } from '../kernels/manager.mjs'
import { createBrowserPool } from '../launcher/browser-pool.mjs'
import { createMcpBroker } from '../mcp/broker.mjs'
import { createHitlManager } from '../mcp/hitl.mjs'
import { createMcpPermissionManager } from '../mcp/permissions.mjs'
import { createSpectraMcpServer } from '../mcp/server.mjs'
import { createSchedulerEngine } from '../scheduler/engine.mjs'
import { createWorkflowRunner } from '../scheduler/workflow-runner.mjs'
import { openSpectraStorage, purgeExpiredBackups } from '../storage/index.mjs'
import { createWindowSyncManager } from '../window-sync/manager.mjs'
import { createDaemonClient, readDaemonState } from './client.mjs'

/**
 * Safely check whether an OS process ID is currently alive.
 * @param {number} pid
 * @returns {boolean}
 */
function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code === 'EPERM'
  }
}

/**
 * Safely unlink a file if it exists, ignoring ENOENT.
 * @param {string | null | undefined} filePath
 */
function safeUnlink(filePath) {
  if (!filePath) return
  try {
    unlinkSync(filePath)
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      // best-effort cleanup
    }
  }
}

/**
 * Probe whether an existing daemon for this dataDir is healthy over IPC.
 * @param {string} dataDir
 * @param {string} ipcPath
 */
async function probeExistingDaemon(dataDir, ipcPath) {
  const existingState = readDaemonState(dataDir)
  const targetIpc = existingState?.ipcPath ?? ipcPath
  const token = existingState?.controlToken ?? null

  if (!existingState && process.platform !== 'win32') {
    return { running: false, state: null }
  }

  const client = createDaemonClient({
    dataDir,
    ipcPath: targetIpc,
    controlToken: token ?? undefined,
    timeoutMs: 1500,
  })
  const live = await client.checkLive()
  if (live.alive) {
    return {
      running: true,
      state: existingState ?? {
        schemaVersion: 2,
        instanceId: live.instanceId,
        ipcPath: targetIpc,
      },
      live,
    }
  }

  return { running: false, state: existingState }
}

/**
 * Acquire exclusive single-instance lock file, recovering stale locks from dead processes.
 * @param {string} lockPath
 * @param {string} instanceId
 */
function acquireLockFile(lockPath, instanceId) {
  const payload = JSON.stringify({
    pid: process.pid,
    instanceId,
    acquiredAt: new Date().toISOString(),
  })

  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = openSync(lockPath, 'wx', 0o600)
      try {
        writeFileSync(fd, `${payload}\n`, 'utf8')
      } finally {
        closeSync(fd)
      }
      restrictPathAcl(lockPath)
      return true
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      // Check whether the lock holder is still alive; if not, clean up stale lock and retry once.
      let holderPid = 0
      try {
        const parsed = JSON.parse(readFileSync(lockPath, 'utf8'))
        holderPid = Number(parsed?.pid ?? 0)
      } catch {
        holderPid = 0
      }
      if (holderPid > 0 && isPidAlive(holderPid)) {
        return false
      }
      safeUnlink(lockPath)
    }
  }
  return false
}

/**
 * Run legacy migrator if exposed by storage and purge expired 7-day `.enc` backups.
 * @param {any} storage
 * @param {string | null} [vaultDir]
 */
async function runLegacyMigratorIfPresent(storage, vaultDir = null) {
  const migrator = storage?.migrator
  if (migrator) {
    if (typeof migrator.migrate === 'function') {
      await migrator.migrate()
    } else if (typeof migrator.run === 'function') {
      await migrator.run()
    }
    if (typeof migrator.purgeExpiredBackups === 'function') {
      await migrator.purgeExpiredBackups(vaultDir ?? storage?.vaultDir)
      return
    }
  }
  const targetVaultDir = vaultDir || storage?.vaultDir || null
  if (targetVaultDir) {
    try {
      purgeExpiredBackups(targetVaultDir)
    } catch {
      // best-effort cleanup of expired 7-day .enc backups
    }
  }
}

/**
 * Start the Spectra v2 Core Daemon.
 * @param {object} [options]
 * @param {string} [options.dataDir]
 * @param {number} [options.httpPort]
 * @param {boolean} [options.enableHttp]
 * @param {boolean} [options.inMemoryStorage]
 * @param {string | null} [options.passphrase]
 * @param {Buffer | Uint8Array | string | null} [options.masterKey]
 * @param {(router: any, ctx: any) => void | null} [options.registerExtraRoutes]
 * @param {boolean} [options.enableSchedulerLoop]
 * @param {Record<string, any>} [options.browserPoolOptions]
 * @param {Record<string, any>} [options.schedulerOptions]
 * @param {Record<string, any>} [options.workflowRunnerOptions]
 * @param {Record<string, any>} [options.windowSyncOptions]
 * @param {Record<string, any>} [options.hitlOptions]
 * @param {string[]} [options.mcpAllowedOrigins]
 * @param {number} [options.mcpSseKeepAliveMs]
 * @param {string} [options.downloadsRoot]
 * @param {string[]} [options.allowedFileRoots]
 * @param {any} [options.kernelManager]
 * @param {any} [options.extensionManager]
 * @param {any} [options.browserPool]
 * @param {any} [options.pageDriver]
 * @param {any} [options.workflowRunner]
 * @param {any} [options.schedulerEngine]
 * @param {any} [options.windowSyncManager]
 * @param {any} [options.mcpPermissions]
 * @param {any} [options.hitlManager]
 * @param {any} [options.mcpBroker]
 * @param {any} [options.mcpServer]
 */
export async function startDaemon({
  dataDir,
  httpPort = 0,
  enableHttp = true,
  inMemoryStorage = false,
  passphrase = null,
  masterKey = null,
  registerExtraRoutes = null,
  enableSchedulerLoop = true,
  browserPoolOptions = {},
  schedulerOptions = {},
  workflowRunnerOptions = {},
  windowSyncOptions = {},
  hitlOptions = {},
  mcpAllowedOrigins = [],
  mcpSseKeepAliveMs = 25_000,
  downloadsRoot = undefined,
  allowedFileRoots = [],
  kernelManager: injectedKernelManager = null,
  extensionManager: injectedExtensionManager = null,
  browserPool: injectedBrowserPool = null,
  pageDriver: injectedPageDriver = null,
  workflowRunner: injectedWorkflowRunner = null,
  schedulerEngine: injectedSchedulerEngine = null,
  windowSyncManager: injectedWindowSyncManager = null,
  mcpPermissions: injectedMcpPermissions = null,
  hitlManager: injectedHitlManager = null,
  mcpBroker: injectedMcpBroker = null,
  mcpServer: injectedMcpServer = null,
} = {}) {
  const runtimeInfo = assertRuntimeCompatibility()

  const pathOpts = dataDir
    ? {
        env: {
          ...process.env,
          SPECTRA_DATA_DIR: dataDir,
        },
      }
    : {}

  const resolvedDataDir = resolveDataDir(pathOpts)
  const runtimeDir = resolveRuntimeDir(pathOpts)
  const vaultDir = resolveVaultDir(pathOpts)
  const ipcPath = resolveIpcPath(pathOpts)
  const lockPath = join(runtimeDir, 'daemon.lock')
  const statePath = join(runtimeDir, 'daemon-state.json')

  mkdirSync(runtimeDir, { recursive: true })
  mkdirSync(vaultDir, { recursive: true })

  // Single-instance check: probe existing healthy daemon over Named Pipe / UDS first.
  const existing = await probeExistingDaemon(resolvedDataDir, ipcPath)
  if (existing.running) {
    return {
      alreadyRunning: true,
      instanceId: existing.state?.instanceId ?? null,
      dataDir: resolvedDataDir,
      runtimeDir,
      statePath,
      lockPath,
      ipcPath: existing.state?.ipcPath ?? ipcPath,
      httpEndpoint: existing.state?.httpEndpoint ?? null,
      state: existing.state,
      shutdown: async () => ({ alreadyRunning: true }),
    }
  }

  const instanceId = randomUUID()
  const acquired = acquireLockFile(lockPath, instanceId)
  if (!acquired) {
    // Another daemon raced us during startup; re-probe to return its state.
    const raced = await probeExistingDaemon(resolvedDataDir, ipcPath)
    if (raced.running) {
      return {
        alreadyRunning: true,
        instanceId: raced.state?.instanceId ?? null,
        dataDir: resolvedDataDir,
        runtimeDir,
        statePath,
        lockPath,
        ipcPath: raced.state?.ipcPath ?? ipcPath,
        httpEndpoint: raced.state?.httpEndpoint ?? null,
        state: raced.state,
        shutdown: async () => ({ alreadyRunning: true }),
      }
    }
    throw new Error(`Another Spectra daemon holds lock file: ${lockPath}`)
  }

  let storage = null
  let eventBus = null
  let apiServer = null
  let kernelManager = null
  let extensionManager = null
  let browserPool = null
  let pageDriver = null
  let workflowRunner = null
  let schedulerEngine = null
  let windowSyncManager = null
  let mcpPermissions = null
  let hitlManager = null
  let mcpBroker = null
  let mcpServer = null
  let emergencyStopped = false
  let shutdownPromise = null

  function setEmergencyStop(active) {
    emergencyStopped = Boolean(active)
    eventBus?.emit('daemon.emergency_stop_changed', {
      emergencyStopped,
    })
  }

  /**
   * 5-stage idempotent graceful shutdown:
   *   1) Enter draining state & audit shutdown start, stop schedulerEngine -> windowSyncManager -> browserPool
   *   2) Close all SSE & MCP streams ('daemon.shutting_down')
   *   3) Stop HTTP + IPC servers (closeIdleConnections + drain timeout -> closeAllConnections)
   *   4) Flush audit anchor + WAL checkpoint(TRUNCATE) + close storage + zeroize keyProvider
   *   5) Unlink daemon-state.json, daemon.lock & POSIX socket file (fixes N3)
   * @param {{ mode?: string, stopBrowsers?: boolean }} [opts]
   */
  async function shutdown({ mode = 'graceful', stopBrowsers = true } = {}) {
    if (shutdownPromise) return shutdownPromise
    shutdownPromise = (async () => {
      // Stage 1: Draining & stop active subsystems (scheduler -> windowSync -> browserPool)
      apiServer?.setDraining?.(true)
      try {
        const recordFn = storage?.audit?.record ?? storage?.audit?.append
        recordFn?.({
          category: 'daemon',
          action: 'daemon.stopping',
          actorType: 'system',
          actorId: 'daemon',
          resourceType: 'daemon',
          resourceId: instanceId,
          outcome: 'success',
          detail: { mode, stopBrowsers },
        })
      } catch {
        // ignore secondary audit error during shutdown
      }

      try {
        await schedulerEngine?.shutdown?.()
      } catch {
        // ignore
      }

      try {
        await windowSyncManager?.stop?.('daemon_shutdown')
      } catch {
        // ignore
      }

      if (stopBrowsers) {
        try {
          await browserPool?.closeAll?.()
        } catch {
          // ignore
        }
      }

      try {
        pageDriver?.disposeAll?.()
        pageDriver?.closeAll?.()
      } catch {
        // ignore
      }

      // Stage 2: Close MCP & SSE streams
      try {
        mcpServer?.close?.()
      } catch {
        // ignore
      }
      try {
        eventBus?.closeAll?.()
      } catch {
        // ignore
      }

      // Stage 3: Close HTTP & IPC servers
      try {
        await apiServer?.stop?.()
      } catch {
        // ignore
      }

      // Stage 4: Flush audit anchor, checkpoint WAL, close storage, zeroize keys
      if (storage) {
        try {
          await storage.audit?.flushAnchor?.()
        } catch {
          // ignore
        }
        try {
          if (typeof storage.checkpoint === 'function') {
            storage.checkpoint('TRUNCATE')
          } else {
            storage.db?.exec?.('PRAGMA wal_checkpoint(TRUNCATE)')
          }
        } catch {
          // ignore
        }
        try {
          storage.auditDb?.exec?.('PRAGMA wal_checkpoint(TRUNCATE)')
        } catch {
          // ignore
        }
        try {
          await storage.close?.()
        } catch {
          // ignore
        }
        try {
          storage.keyProvider?.zeroize?.()
        } catch {
          // ignore
        }
        storage = null
      }

      // Stage 5: Physically unlink state, lock, and POSIX socket files (fixes N3)
      safeUnlink(statePath)
      safeUnlink(lockPath)
      if (process.platform !== 'win32') {
        safeUnlink(ipcPath)
      }

      return { stopped: true, instanceId, mode }
    })()

    return shutdownPromise
  }

  try {
    storage = await openSpectraStorage({
      dataDir: resolvedDataDir,
      vaultDir,
      inMemory: inMemoryStorage,
      masterKey:
        masterKey instanceof Uint8Array && !Buffer.isBuffer(masterKey) ? Buffer.from(masterKey) : masterKey,
      passphrase,
      runLegacyMigration: !inMemoryStorage,
    })

    await runLegacyMigratorIfPresent(storage, inMemoryStorage ? null : vaultDir)

    const controlToken = randomBytes(32).toString('base64url')
    const ephemeralToken = randomBytes(32).toString('base64url')
    const resolvedDownloadsRoot = downloadsRoot ?? join(runtimeDir, 'downloads')

    eventBus = createEventBus()

    kernelManager =
      injectedKernelManager ??
      createKernelManager({
        vaultDir,
        kernelsRepo: storage.kernels,
        profilesRepo: storage.profiles,
      })

    extensionManager =
      injectedExtensionManager ??
      createExtensionManager({
        vaultDir,
        extensionsRepo: storage.extensions,
        profilesRepo: storage.profiles,
      })

    browserPool =
      injectedBrowserPool ??
      createBrowserPool({
        vaultDir,
        runtimeDir,
        profilesRepo: storage.profiles,
        kernelManager,
        extensionManager,
        eventBus,
        probeProxyImpl: ({ proxyUrl, proxy, profile } = {}) =>
          probeProxyIdentity(proxyUrl ?? proxy, {
            previousIp: profile?.proxy?.lastKnownIp ?? profile?.fingerprint?.lastKnownIp,
          }),
        ...browserPoolOptions,
      })

    pageDriver =
      injectedPageDriver ??
      createPageDriver({
        browserPool,
        downloadsRoot: resolvedDownloadsRoot,
        allowedFileRoots,
        eventBus,
      })

    workflowRunner =
      injectedWorkflowRunner ??
      createWorkflowRunner({
        browserPool,
        pageDriver,
        ...workflowRunnerOptions,
      })

    schedulerEngine =
      injectedSchedulerEngine ??
      createSchedulerEngine({
        schedulerRepo: storage.scheduler,
        workflowRunner,
        audit: storage.audit,
        eventBus,
        instanceId,
        ...schedulerOptions,
      })

    windowSyncManager =
      injectedWindowSyncManager ??
      createWindowSyncManager({
        browserPool,
        eventBus,
        audit: storage.audit,
        ...windowSyncOptions,
      })

    mcpPermissions =
      injectedMcpPermissions ??
      createMcpPermissionManager({
        mcpRepo: storage.mcp,
        storage,
      })

    hitlManager =
      injectedHitlManager ??
      createHitlManager({
        mcpRepo: storage.mcp,
        storage,
        eventBus,
        ...hitlOptions,
      })

    let resolvedHttpEndpoint = null
    const serviceController = {
      status: () => ({
        status: 'running',
        instanceId,
        pid: process.pid,
        httpEndpoint: resolvedHttpEndpoint,
        emergencyStopped: emergencyStopped || Boolean(mcpBroker?.isEmergencyStopped?.()),
        runningBrowsers:
          typeof browserPool?.listRunning === 'function'
            ? browserPool.listRunning().length
            : (browserPool?.runningProfileIds?.()?.length ?? 0),
      }),
    }

    mcpBroker =
      injectedMcpBroker ??
      createMcpBroker({
        storage,
        profiles: storage.profiles,
        browserPool,
        pageDriver,
        scheduler: schedulerEngine,
        windowSync: windowSyncManager,
        serviceController,
        eventBus,
        permissions: mcpPermissions,
        hitl: hitlManager,
        operatorToken: controlToken,
        controlToken,
        hitlOptions,
      })

    mcpServer =
      injectedMcpServer ??
      createSpectraMcpServer({
        broker: mcpBroker,
        allowedOrigins: mcpAllowedOrigins,
        sseKeepAliveMs: mcpSseKeepAliveMs,
      })

    apiServer = createApiServer({
      storage,
      eventBus,
      controlToken,
      ephemeralToken,
      instanceId,
      runtimeInfo,
      onShutdown: (opts) => shutdown(opts),
      registerExtraRoutes,
      isEmergencyStopped: () => emergencyStopped || Boolean(mcpBroker?.isEmergencyStopped?.()),
      setEmergencyStopped: setEmergencyStop,
      kernelManager,
      extensionManager,
      browserPool,
      pageDriver,
      schedulerEngine,
      windowSyncManager,
      mcpServer,
      mcpBroker,
      mcpPermissions,
      hitlManager,
      serviceController,
      operatorToken: controlToken,
      hitlOptions,
      mcpAllowedOrigins,
      mcpSseKeepAliveMs,
      downloadsRoot: resolvedDownloadsRoot,
      allowedFileRoots,
      ipcPath,
      httpPort,
      enableHttp,
      enableIpc: true,
    })

    const listenInfo = await apiServer.start()
    resolvedHttpEndpoint = listenInfo.httpEndpoint ?? null

    if (enableSchedulerLoop !== false) {
      schedulerEngine?.start?.()
    }

    if (process.platform !== 'win32' && listenInfo.ipcPath) {
      restrictPathAcl(listenInfo.ipcPath)
    }

    const state = {
      schemaVersion: 2,
      instanceId,
      pid: process.pid,
      nodeVersion: runtimeInfo?.nodeVersion ?? process.version,
      sqliteVersion: runtimeInfo?.sqliteVersion ?? null,
      startedAt: new Date().toISOString(),
      dataDir: resolvedDataDir,
      ipcPath: listenInfo.ipcPath,
      httpEndpoint: listenInfo.httpEndpoint,
      controlToken,
    }

    atomicWriteJson(statePath, state)
    restrictPathAcl(statePath)

    try {
      const recordFn = storage.audit?.record ?? storage.audit?.append
      recordFn?.({
        category: 'daemon',
        action: 'daemon.started',
        actorType: 'system',
        actorId: 'daemon',
        resourceType: 'daemon',
        resourceId: instanceId,
        outcome: 'success',
        detail: {
          pid: process.pid,
          httpEnabled: Boolean(listenInfo.httpEndpoint),
        },
      })
    } catch {
      // ignore
    }

    return {
      alreadyRunning: false,
      instanceId,
      dataDir: resolvedDataDir,
      runtimeDir,
      vaultDir,
      statePath,
      lockPath,
      ipcPath: listenInfo.ipcPath,
      httpEndpoint: listenInfo.httpEndpoint,
      httpPort: listenInfo.httpPort,
      controlToken,
      ephemeralToken,
      storage,
      eventBus,
      apiServer,
      kernelManager,
      extensionManager,
      browserPool,
      pageDriver,
      workflowRunner,
      schedulerEngine,
      windowSyncManager,
      mcpPermissions,
      hitlManager,
      mcpBroker,
      mcpServer,
      state,
      setEmergencyStop,
      isEmergencyStopped() {
        return emergencyStopped || Boolean(mcpBroker?.isEmergencyStopped?.())
      },
      shutdown,
    }
  } catch (err) {
    await shutdown({ mode: 'abort', stopBrowsers: false })
    throw err
  }
}

function isMainEntry() {
  if (!process.argv[1]) return false
  try {
    return resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])
  } catch {
    return false
  }
}

if (isMainEntry()) {
  const args = process.argv.slice(2)
  const getArg = (flag) => {
    const idx = args.indexOf(flag)
    return idx >= 0 && args[idx + 1] ? args[idx + 1] : undefined
  }

  const dataDirArg = getArg('--data-dir')
  const httpPortArg = getArg('--http-port')
  const enableHttpArg = !args.includes('--no-http')

  startDaemon({
    dataDir: dataDirArg,
    httpPort: httpPortArg !== undefined ? Number(httpPortArg) : 0,
    enableHttp: enableHttpArg,
  })
    .then((daemon) => {
      if (daemon.alreadyRunning) {
        console.log(
          JSON.stringify({
            status: 'already_running',
            instanceId: daemon.instanceId,
            ipcPath: daemon.ipcPath,
            httpEndpoint: daemon.httpEndpoint,
          }),
        )
        process.exit(0)
      }

      const handleSignal = () => {
        void daemon.shutdown({ mode: 'graceful', stopBrowsers: true }).finally(() => {
          process.exit(0)
        })
      }
      process.once('SIGINT', handleSignal)
      process.once('SIGTERM', handleSignal)
    })
    .catch((err) => {
      console.error(err instanceof Error ? err.message : String(err))
      process.exit(1)
    })
}
