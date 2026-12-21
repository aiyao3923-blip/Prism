import { resolve } from 'node:path'
import { app, type BrowserWindow, nativeTheme, screen } from 'electron'
import { type AppInfo, IPC_CHANNELS, IPC_EVENTS, IPC_SCHEMAS } from '../shared/ipc-contracts'
import { createDaemonBridge } from './daemon-bridge'
import { registerSecureIpc } from './ipc-guard'
import { createAppTray } from './tray'
import { createMainWindow } from './window'

function bootstrap(): void {
  const allowMulti = process.env.SPECTRA_ALLOW_MULTI_INSTANCE === '1'
  if (!allowMulti) {
    const gotLock = app.requestSingleInstanceLock()
    if (!gotLock) {
      app.quit()
      return
    }
  }

  let mainWin: BrowserWindow | null = null
  let allowedOrigins: string[] = []
  let quitting = false
  let stopDaemonOnQuit = false

  const sendToRenderer = (channel: string, payload: unknown) => {
    if (mainWin && !mainWin.isDestroyed()) {
      mainWin.webContents.send(channel, payload)
    }
  }

  const daemon = createDaemonBridge({
    onEvent: (topic, data) => {
      if (topic === 'mcp.approval_requested') {
        sendToRenderer(IPC_EVENTS.HITL_REQUEST, data)
      } else {
        sendToRenderer(IPC_EVENTS.STATE_CHANGED, { topic, data })
      }
    },
    onMetricsBatch: (batch) => {
      sendToRenderer(IPC_EVENTS.METRICS_BATCH, batch)
    },
    onStatusChange: (status) => {
      trayHandle?.updateState({ daemonConnected: status.connected })
      sendToRenderer(IPC_EVENTS.DAEMON_STATUS, status)
    },
  })

  let trayHandle: ReturnType<typeof createAppTray> | null = null

  const getAllowedOrigins = () => allowedOrigins
  const getExpectedWebContents = () => (mainWin && !mainWin.isDestroyed() ? mainWin.webContents : null)

  function registerAllIpcHandlers() {
    registerSecureIpc(
      IPC_CHANNELS.APP_INFO,
      IPC_SCHEMAS[IPC_CHANNELS.APP_INFO],
      (): AppInfo => ({
        name: 'Spectra',
        version: app.getVersion() || '2.0.0',
        platform: process.platform,
        arch: process.arch,
        electronVersion: process.versions.electron,
        chromeVersion: process.versions.chrome,
        nodeVersion: process.versions.node,
      }),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.APP_THEME_SET,
      IPC_SCHEMAS[IPC_CHANNELS.APP_THEME_SET],
      ({ theme }: { theme: 'light' | 'dark' | 'system' }) => {
        nativeTheme.themeSource = theme
        return { theme }
      },
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.APP_DAEMON_STATUS,
      IPC_SCHEMAS[IPC_CHANNELS.APP_DAEMON_STATUS],
      () => daemon.getStatus(),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.APP_DAEMON_RESTART,
      IPC_SCHEMAS[IPC_CHANNELS.APP_DAEMON_RESTART],
      async () => {
        await daemon.shutdownDaemon('graceful', false)
        return daemon.ensureConnected()
      },
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.APP_MINIMIZE_TO_TRAY,
      IPC_SCHEMAS[IPC_CHANNELS.APP_MINIMIZE_TO_TRAY],
      () => {
        mainWin?.hide()
        return { hidden: true }
      },
      getAllowedOrigins,
      getExpectedWebContents,
    )

    // Profiles
    registerSecureIpc(
      IPC_CHANNELS.PROFILES_LIST,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_LIST],
      (q: Record<string, unknown> | undefined) => {
        const qs = new URLSearchParams()
        if (q) {
          for (const [k, v] of Object.entries(q)) {
            if (v !== undefined && v !== '') qs.set(k, String(v))
          }
        }
        const suffix = qs.toString() ? `?${qs.toString()}` : ''
        return daemon.request('GET', `/v2/profiles${suffix}`)
      },
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_GET,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_GET],
      ({ id }: { id: string }) => daemon.request('GET', `/v2/profiles/${encodeURIComponent(id)}`),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_CREATE,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_CREATE],
      (body: Record<string, unknown>) => daemon.request('POST', '/v2/profiles', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_CREATE_BATCH,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_CREATE_BATCH],
      (body: { profiles: Record<string, unknown>[] }) => daemon.request('POST', '/v2/profiles/batch', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_UPDATE,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_UPDATE],
      ({ id, patch }: { id: string; patch: Record<string, unknown> }) =>
        daemon.request('PATCH', `/v2/profiles/${encodeURIComponent(id)}`, patch),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_DELETE,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_DELETE],
      ({ id }: { id: string }) => daemon.request('DELETE', `/v2/profiles/${encodeURIComponent(id)}`),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_RESTORE,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_RESTORE],
      ({ id }: { id: string }) => daemon.request('POST', `/v2/profiles/${encodeURIComponent(id)}/restore`),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_PURGE,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_PURGE],
      ({ id }: { id: string }) => daemon.request('DELETE', `/v2/profiles/${encodeURIComponent(id)}/purge`),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_LAUNCH,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_LAUNCH],
      ({
        id,
        ...opts
      }: {
        id: string
        headless?: boolean
        allowGeoConflict?: boolean
        allowCrossOs?: boolean
      }) => daemon.request('POST', `/v2/profiles/${encodeURIComponent(id)}/launch`, opts),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_CLOSE,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_CLOSE],
      ({ id }: { id: string }) => daemon.request('POST', `/v2/profiles/${encodeURIComponent(id)}/close`),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_PROXY_CHECK,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_PROXY_CHECK],
      ({ id, allowGeoConflict }: { id: string; allowGeoConflict?: boolean }) =>
        daemon.request('POST', `/v2/profiles/${encodeURIComponent(id)}/proxy-check`, { allowGeoConflict }),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_EXPORT,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_EXPORT],
      (body: { ids?: string[] } | undefined) => daemon.request('POST', '/v2/profiles/export', body ?? {}),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_IMPORT,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_IMPORT],
      ({ bundle }: { bundle: Record<string, unknown> }) =>
        daemon.request('POST', '/v2/profiles/import', bundle),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    registerSecureIpc(
      IPC_CHANNELS.PROFILES_BATCH_ACTION,
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_BATCH_ACTION],
      async ({
        action,
        ids,
        groupName,
      }: {
        action: 'launch' | 'close' | 'delete' | 'group'
        ids: string[]
        groupName?: string
      }) => {
        const results = await Promise.allSettled(
          ids.map((id) => {
            if (action === 'launch')
              return daemon.request('POST', `/v2/profiles/${encodeURIComponent(id)}/launch`, {})
            if (action === 'close')
              return daemon.request('POST', `/v2/profiles/${encodeURIComponent(id)}/close`)
            if (action === 'delete') return daemon.request('DELETE', `/v2/profiles/${encodeURIComponent(id)}`)
            return daemon.request('PATCH', `/v2/profiles/${encodeURIComponent(id)}`, {
              groupName: groupName ?? '',
            })
          }),
        )
        return {
          total: ids.length,
          succeeded: results.filter((r) => r.status === 'fulfilled').length,
          failed: results.filter((r) => r.status === 'rejected').length,
        }
      },
      getAllowedOrigins,
      getExpectedWebContents,
    )

    // Kernels
    registerSecureIpc(
      IPC_CHANNELS.KERNELS_LIST,
      IPC_SCHEMAS[IPC_CHANNELS.KERNELS_LIST],
      (q: { includeStandard?: boolean } | undefined) =>
        daemon.request('GET', `/v2/kernels?includeStandard=${q?.includeStandard !== false}`),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.KERNELS_REMOTE,
      IPC_SCHEMAS[IPC_CHANNELS.KERNELS_REMOTE],
      (q: { mirrorPrefix?: string } | undefined) =>
        daemon.request(
          'GET',
          `/v2/kernels/remote${q?.mirrorPrefix ? `?mirrorPrefix=${encodeURIComponent(q.mirrorPrefix)}` : ''}`,
        ),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.KERNELS_INSTALL,
      IPC_SCHEMAS[IPC_CHANNELS.KERNELS_INSTALL],
      (body: Record<string, unknown>) => daemon.request('POST', '/v2/kernels/install', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.KERNELS_SET_DEFAULT,
      IPC_SCHEMAS[IPC_CHANNELS.KERNELS_SET_DEFAULT],
      ({ id }: { id: string }) => daemon.request('POST', `/v2/kernels/${encodeURIComponent(id)}/default`),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.KERNELS_UNINSTALL,
      IPC_SCHEMAS[IPC_CHANNELS.KERNELS_UNINSTALL],
      ({ id }: { id: string }) => daemon.request('DELETE', `/v2/kernels/${encodeURIComponent(id)}`),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    // Extensions
    registerSecureIpc(
      IPC_CHANNELS.EXTENSIONS_LIST,
      IPC_SCHEMAS[IPC_CHANNELS.EXTENSIONS_LIST],
      () => daemon.request('GET', '/v2/extensions'),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.EXTENSIONS_INSTALL,
      IPC_SCHEMAS[IPC_CHANNELS.EXTENSIONS_INSTALL],
      (body: Record<string, unknown>) => daemon.request('POST', '/v2/extensions', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.EXTENSIONS_REMOVE,
      IPC_SCHEMAS[IPC_CHANNELS.EXTENSIONS_REMOVE],
      ({ id, force }: { id: string; force?: boolean }) =>
        daemon.request('DELETE', `/v2/extensions/${encodeURIComponent(id)}${force ? '?force=true' : ''}`),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.EXTENSIONS_SET_PROFILE,
      IPC_SCHEMAS[IPC_CHANNELS.EXTENSIONS_SET_PROFILE],
      ({ profileId, extensionIds }: { profileId: string; extensionIds: string[] }) =>
        daemon.request('PUT', `/v2/profiles/${encodeURIComponent(profileId)}/extensions`, { extensionIds }),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    // Scheduler
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_LIST,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_LIST],
      () => daemon.request('GET', '/v2/scheduler/tasks'),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_CREATE,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_CREATE],
      (body: Record<string, unknown>) => daemon.request('POST', '/v2/scheduler/tasks', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_UPDATE,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_UPDATE],
      ({ id, patch }: { id: string; patch: Record<string, unknown> }) =>
        daemon.request('PATCH', `/v2/scheduler/tasks/${encodeURIComponent(id)}`, patch),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_DELETE,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_DELETE],
      ({ id }: { id: string }) => daemon.request('DELETE', `/v2/scheduler/tasks/${encodeURIComponent(id)}`),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_TOGGLE,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_TOGGLE],
      ({ id, enabled }: { id: string; enabled: boolean }) =>
        daemon.request('PATCH', `/v2/scheduler/tasks/${encodeURIComponent(id)}`, { enabled }),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_RUN_NOW,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_RUN_NOW],
      ({ id, force }: { id: string; force?: boolean }) =>
        daemon.request('POST', `/v2/scheduler/tasks/${encodeURIComponent(id)}/run-now`, { force }),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_CRON_PREVIEW,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_CRON_PREVIEW],
      (body: Record<string, unknown>) => daemon.request('POST', '/v2/scheduler/cron/preview', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_RUNS,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_RUNS],
      (q: Record<string, unknown> | undefined) => {
        const qs = new URLSearchParams()
        if (q) {
          for (const [k, v] of Object.entries(q)) {
            if (v !== undefined) qs.set(k, String(v))
          }
        }
        return daemon.request('GET', `/v2/scheduler/runs${qs.toString() ? `?${qs.toString()}` : ''}`)
      },
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_RUN_CANCEL,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_RUN_CANCEL],
      ({ runId }: { runId: string }) =>
        daemon.request('POST', `/v2/scheduler/runs/${encodeURIComponent(runId)}/cancel`),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SCHEDULER_RUN_REPLAY,
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_RUN_REPLAY],
      ({ runId }: { runId: string }) =>
        daemon.request('POST', `/v2/scheduler/runs/${encodeURIComponent(runId)}/replay`),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    // MCP
    registerSecureIpc(
      IPC_CHANNELS.MCP_STATUS,
      IPC_SCHEMAS[IPC_CHANNELS.MCP_STATUS],
      () => daemon.request('GET', '/v2/mcp/status'),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.MCP_POLICY_UPDATE,
      IPC_SCHEMAS[IPC_CHANNELS.MCP_POLICY_UPDATE],
      (body: Record<string, unknown>) => daemon.request('PATCH', '/v2/mcp/policy', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.MCP_PERMISSIONS_GET,
      IPC_SCHEMAS[IPC_CHANNELS.MCP_PERMISSIONS_GET],
      ({ profileId }: { profileId: string }) =>
        daemon.request('GET', `/v2/mcp/permissions/${encodeURIComponent(profileId)}`),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.MCP_PERMISSIONS_SET,
      IPC_SCHEMAS[IPC_CHANNELS.MCP_PERMISSIONS_SET],
      ({ profileId, ...body }: { profileId: string; [k: string]: unknown }) =>
        daemon.request('PUT', `/v2/mcp/permissions/${encodeURIComponent(profileId)}`, body),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.MCP_APPROVALS_LIST,
      IPC_SCHEMAS[IPC_CHANNELS.MCP_APPROVALS_LIST],
      () => daemon.request('GET', '/v2/mcp/approvals'),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.MCP_APPROVAL_DECIDE,
      IPC_SCHEMAS[IPC_CHANNELS.MCP_APPROVAL_DECIDE],
      ({ id, decision }: { id: string; decision: string }) =>
        daemon.request('POST', `/v2/mcp/approvals/${encodeURIComponent(id)}/decide`, { decision }),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.MCP_EMERGENCY_STOP,
      IPC_SCHEMAS[IPC_CHANNELS.MCP_EMERGENCY_STOP],
      (body: Record<string, unknown>) => daemon.request('POST', '/v2/mcp/emergency-stop', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.MCP_RESUME,
      IPC_SCHEMAS[IPC_CHANNELS.MCP_RESUME],
      (body: Record<string, unknown> | undefined) => daemon.request('POST', '/v2/mcp/resume', body ?? {}),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    // Window Sync
    registerSecureIpc(
      IPC_CHANNELS.SYNC_STATUS,
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_STATUS],
      () => daemon.request('GET', '/v2/sync/status'),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SYNC_START,
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_START],
      (body: Record<string, unknown>) => daemon.request('POST', '/v2/sync/start', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SYNC_STOP,
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_STOP],
      () => daemon.request('POST', '/v2/sync/stop', {}),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SYNC_LAYOUT,
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_LAYOUT],
      (body: Record<string, unknown>) => {
        const displays = screen.getAllDisplays().map((d) => ({
          id: d.id,
          workArea: d.workArea,
          scaleFactor: d.scaleFactor,
        }))
        return daemon.request('POST', '/v2/sync/layout', { ...body, displays })
      },
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.SYNC_TABS,
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_TABS],
      (body: Record<string, unknown>) => daemon.request('POST', '/v2/sync/tabs', body),
      getAllowedOrigins,
      getExpectedWebContents,
    )

    // Audit
    registerSecureIpc(
      IPC_CHANNELS.AUDIT_LIST,
      IPC_SCHEMAS[IPC_CHANNELS.AUDIT_LIST],
      (q: Record<string, unknown> | undefined) => {
        const qs = new URLSearchParams()
        if (q) {
          for (const [k, v] of Object.entries(q)) {
            if (v !== undefined && v !== '') qs.set(k, String(v))
          }
        }
        return daemon.request('GET', `/v2/audit${qs.toString() ? `?${qs.toString()}` : ''}`)
      },
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.AUDIT_VERIFY,
      IPC_SCHEMAS[IPC_CHANNELS.AUDIT_VERIFY],
      () => daemon.request('GET', '/v2/audit/verify'),
      getAllowedOrigins,
      getExpectedWebContents,
    )
    registerSecureIpc(
      IPC_CHANNELS.AUDIT_ANCHOR,
      IPC_SCHEMAS[IPC_CHANNELS.AUDIT_ANCHOR],
      () => daemon.request('POST', '/v2/audit/anchor', {}),
      getAllowedOrigins,
      getExpectedWebContents,
    )
  }

  app.on('second-instance', () => {
    if (mainWin) {
      if (mainWin.isMinimized()) mainWin.restore()
      mainWin.show()
      mainWin.focus()
    }
  })

  app.on('before-quit', (event) => {
    if (quitting) return
    event.preventDefault()
    quitting = true
    void (async () => {
      try {
        trayHandle?.destroy()
        if (stopDaemonOnQuit) {
          await daemon.shutdownDaemon('graceful', true)
        }
        daemon.dispose()
      } finally {
        app.exit(0)
      }
    })()
  })

  app.on('window-all-closed', () => {
    // 托盘常驻模式：不因窗口关闭退出主进程
  })

  void app.whenReady().then(async () => {
    const preloadPath = resolve(__dirname, '../preload/index.cjs')
    const rendererHtmlPath = resolve(__dirname, '../renderer/index.html')
    const devServerUrl = process.env.VITE_DEV_SERVER_URL

    const created = createMainWindow({
      preloadPath,
      rendererHtmlPath,
      devServerUrl,
      onCloseToTray: () => !quitting,
      onRenderGone: (reason) => {
        sendToRenderer(IPC_EVENTS.TOAST, {
          level: 'error',
          title: 'Renderer Crashed',
          message: `Renderer exited unexpectedly: ${reason}`,
        })
      },
    })
    mainWin = created.window
    allowedOrigins = created.allowedOrigins

    trayHandle = createAppTray({
      onShowWindow: () => {
        mainWin?.show()
        mainWin?.focus()
      },
      onEmergencyStop: () => {
        void daemon.request('POST', '/v2/mcp/emergency-stop', {
          reason: 'tray_emergency_stop',
          closeBrowsers: true,
        })
      },
      onQuitKeepDaemon: () => {
        stopDaemonOnQuit = false
        app.quit()
      },
      onQuitAll: () => {
        stopDaemonOnQuit = true
        app.quit()
      },
    })

    registerAllIpcHandlers()
    void daemon.ensureConnected()
  })
}

bootstrap()
