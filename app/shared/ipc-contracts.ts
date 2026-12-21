import { z } from 'zod'

export const IPC_CHANNELS = {
  APP_INFO: 'app:info',
  APP_THEME_SET: 'app:theme-set',
  APP_DAEMON_STATUS: 'app:daemon-status',
  APP_DAEMON_RESTART: 'app:daemon-restart',
  APP_MINIMIZE_TO_TRAY: 'app:window-minimize-to-tray',

  PROFILES_LIST: 'profiles:list',
  PROFILES_GET: 'profiles:get',
  PROFILES_CREATE: 'profiles:create',
  PROFILES_CREATE_BATCH: 'profiles:create-batch',
  PROFILES_UPDATE: 'profiles:update',
  PROFILES_DELETE: 'profiles:delete',
  PROFILES_RESTORE: 'profiles:restore',
  PROFILES_PURGE: 'profiles:purge',
  PROFILES_LAUNCH: 'profiles:launch',
  PROFILES_CLOSE: 'profiles:close',
  PROFILES_PROXY_CHECK: 'profiles:proxy-check',
  PROFILES_EXPORT: 'profiles:export',
  PROFILES_IMPORT: 'profiles:import',
  PROFILES_BATCH_ACTION: 'profiles:batch-action',

  KERNELS_LIST: 'kernels:list',
  KERNELS_REMOTE: 'kernels:remote',
  KERNELS_INSTALL: 'kernels:install',
  KERNELS_SET_DEFAULT: 'kernels:set-default',
  KERNELS_UNINSTALL: 'kernels:uninstall',

  EXTENSIONS_LIST: 'extensions:list',
  EXTENSIONS_INSTALL: 'extensions:install',
  EXTENSIONS_REMOVE: 'extensions:remove',
  EXTENSIONS_SET_PROFILE: 'extensions:set-profile',

  SCHEDULER_LIST: 'scheduler:list',
  SCHEDULER_CREATE: 'scheduler:create',
  SCHEDULER_UPDATE: 'scheduler:update',
  SCHEDULER_DELETE: 'scheduler:delete',
  SCHEDULER_TOGGLE: 'scheduler:toggle',
  SCHEDULER_RUN_NOW: 'scheduler:run-now',
  SCHEDULER_CRON_PREVIEW: 'scheduler:cron-preview',
  SCHEDULER_RUNS: 'scheduler:runs',
  SCHEDULER_RUN_CANCEL: 'scheduler:run-cancel',
  SCHEDULER_RUN_REPLAY: 'scheduler:run-replay',

  MCP_STATUS: 'mcp:status',
  MCP_POLICY_UPDATE: 'mcp:policy-update',
  MCP_PERMISSIONS_GET: 'mcp:permissions-get',
  MCP_PERMISSIONS_SET: 'mcp:permissions-set',
  MCP_APPROVALS_LIST: 'mcp:approvals-list',
  MCP_APPROVAL_DECIDE: 'mcp:approval-decide',
  MCP_EMERGENCY_STOP: 'mcp:emergency-stop',
  MCP_RESUME: 'mcp:resume',

  SYNC_STATUS: 'sync:status',
  SYNC_START: 'sync:start',
  SYNC_STOP: 'sync:stop',
  SYNC_LAYOUT: 'sync:layout',
  SYNC_TABS: 'sync:tabs',

  AUDIT_LIST: 'audit:list',
  AUDIT_VERIFY: 'audit:verify',
  AUDIT_ANCHOR: 'audit:anchor',
} as const

export type IpcChannel = (typeof IPC_CHANNELS)[keyof typeof IPC_CHANNELS]

export const IPC_EVENTS = {
  STATE_CHANGED: 'spectra:state-changed',
  METRICS_BATCH: 'spectra:metrics-batch',
  HITL_REQUEST: 'spectra:hitl-request',
  DAEMON_STATUS: 'spectra:daemon-status',
  TOAST: 'spectra:toast',
} as const

const idSchema = z.string().trim().min(1).max(128)
const emptyStrictObj = z.object({}).strict().optional()

const proxyInputSchema = z
  .object({
    type: z.enum(['direct', 'http', 'https', 'socks5']).optional(),
    protocol: z.enum(['direct', 'http', 'https', 'socks5']).optional(),
    host: z.string().max(255).optional(),
    port: z.number().int().min(0).max(65535).nullable().optional(),
    username: z.string().max(1000).optional(),
    password: z.string().max(1000).optional(),
    clearAuth: z.boolean().optional(),
    country: z.string().max(16).optional(),
  })
  .strict()

const fingerprintInputSchema = z
  .object({
    seed: z.number().int().min(0).max(4294967295).optional(),
    platform: z.enum(['macos', 'windows', 'linux']).optional(),
    platformVersion: z.string().max(64).optional(),
    osVersion: z.string().max(64).optional(),
    hardwareProfileId: z.string().max(80).optional(),
    hardwareConcurrency: z.number().int().min(1).max(128).optional(),
    deviceMemory: z.number().min(0.25).max(128).optional(),
    browserDeviceMemoryGb: z.number().min(0.25).max(128).optional(),
    screenWidth: z.number().int().min(320).max(7680).optional(),
    screenHeight: z.number().int().min(240).max(4320).optional(),
    brand: z.enum(['Chrome', 'Edge', 'Chromium']).optional(),
    brandVersion: z.string().max(40).optional(),
    renderIdentityVersion: z.number().int().min(1).max(10).optional(),
    gpuBucket: z.number().int().min(0).max(1000).optional(),
    language: z.string().max(100).optional(),
    acceptLanguages: z.string().max(200).optional(),
    timezone: z.string().max(100).optional(),
    networkIdentityMode: z.enum(['proxy', 'manual']).optional(),
    proxyExitPolicy: z.enum(['block', 'warn']).optional(),
    webrtcPolicy: z.enum(['proxy_only', 'public_only', 'disabled', 'default']).optional(),
    disabledSpoofing: z.array(z.string().max(64)).max(32).optional(),
    allowCrossOs: z.boolean().optional(),
  })
  .strict()

const windowConfigSchema = z
  .object({
    mode: z.enum(['auto', 'custom']).optional(),
    width: z.number().int().min(200).max(7680).optional(),
    height: z.number().int().min(200).max(4320).optional(),
    x: z.number().int().min(-16384).max(16384).optional(),
    y: z.number().int().min(-16384).max(16384).optional(),
  })
  .strict()

const profilePatchSchema = z
  .object({
    name: z.string().trim().min(1).max(128).optional(),
    group: z.string().max(64).optional(),
    groupName: z.string().max(64).optional(),
    color: z.string().max(32).optional(),
    note: z.string().max(2000).optional(),
    favorite: z.boolean().optional(),
    kernelId: z.string().max(128).nullable().optional(),
    kernelVersion: z.string().max(64).optional(),
    proxy: proxyInputSchema.optional(),
    fingerprint: fingerprintInputSchema.optional(),
    window: windowConfigSchema.optional(),
    startUrls: z.array(z.string().max(2048)).max(50).optional(),
    tags: z.array(z.string().max(64)).max(30).optional(),
    extensionIds: z.array(idSchema).max(50).optional(),
  })
  .strict()

const profileCreateSchema = profilePatchSchema.extend({
  name: z.string().trim().min(1).max(128),
})

const schedulerStepArgSchema = z.union([z.string().max(4096), z.number(), z.boolean(), z.null()])

const schedulerPayloadSchema = z
  .object({
    headless: z.boolean().optional(),
    allowGeoConflict: z.boolean().optional(),
    allowCrossOs: z.boolean().optional(),
    action: z.string().max(64).optional(),
    url: z.string().max(2048).optional(),
    hookUrl: z.string().max(2048).optional(),
    prompt: z.string().max(4096).optional(),
    steps: z
      .array(
        z
          .object({
            action: z.string().trim().min(1).max(64),
            args: z.record(z.string().max(64), schedulerStepArgSchema).optional(),
            timeoutMs: z.number().int().min(100).max(300_000).optional(),
          })
          .strict(),
      )
      .max(100)
      .optional(),
  })
  .strict()

const schedulerTaskPatchSchema = z
  .object({
    name: z.string().trim().min(1).max(120).optional(),
    description: z.string().max(1000).optional(),
    taskKind: z.enum(['launch', 'close', 'action_pipeline', 'agent_hook', 'profile_action']).optional(),
    payload: schedulerPayloadSchema.optional(),
    scheduleKind: z.enum(['once', 'interval', 'cron']).optional(),
    scheduleExpr: z.string().trim().min(1).max(200).optional(),
    timezone: z.string().trim().min(1).max(100).optional(),
    enabled: z.boolean().optional(),
    missedPolicy: z.enum(['skip', 'run_once', 'catch_up_bounded']).optional(),
    concurrencyPolicy: z.enum(['forbid', 'queue', 'allow']).optional(),
    idempotent: z.boolean().optional(),
    timeoutMs: z.number().int().min(100).max(3_600_000).optional(),
    maxRetries: z.number().int().min(0).max(20).optional(),
    retryBaseDelayMs: z.number().int().min(100).max(3_600_000).optional(),
    retryBackoffFactor: z.number().min(1).max(10).optional(),
    onFailureAction: z.enum(['none', 'dlq', 'notify']).optional(),
  })
  .strict()

const schedulerTaskCreateSchema = schedulerTaskPatchSchema.extend({
  id: idSchema.optional(),
  name: z.string().trim().min(1).max(120),
  profileId: idSchema,
  scheduleExpr: z.string().trim().min(1).max(200),
})

const syncSettingsSchema = z
  .object({
    syncClicks: z.boolean().optional(),
    syncTyping: z.boolean().optional(),
    syncKeys: z.boolean().optional(),
    syncScroll: z.boolean().optional(),
    syncNavigation: z.boolean().optional(),
    syncTabs: z.boolean().optional(),
    delayMinMs: z.number().int().min(0).max(5000).optional(),
    delayMaxMs: z.number().int().min(0).max(5000).optional(),
  })
  .strict()

const workAreaSchema = z
  .object({
    x: z.number().int().min(-16384).max(16384),
    y: z.number().int().min(-16384).max(16384),
    width: z.number().int().min(120).max(16384),
    height: z.number().int().min(120).max(16384),
  })
  .strict()

export const IPC_SCHEMAS = {
  [IPC_CHANNELS.APP_INFO]: z.undefined().optional(),
  [IPC_CHANNELS.APP_THEME_SET]: z.object({ theme: z.enum(['light', 'dark', 'system']) }).strict(),
  [IPC_CHANNELS.APP_DAEMON_STATUS]: z.undefined().optional(),
  [IPC_CHANNELS.APP_DAEMON_RESTART]: z.undefined().optional(),
  [IPC_CHANNELS.APP_MINIMIZE_TO_TRAY]: z.undefined().optional(),

  [IPC_CHANNELS.PROFILES_LIST]: z
    .object({
      group: z.string().max(128).optional(),
      tag: z.string().max(64).optional(),
      q: z.string().max(256).optional(),
      favorite: z.boolean().optional(),
      includeDeleted: z.boolean().optional(),
      limit: z.number().int().min(1).max(2000).optional(),
      offset: z.number().int().min(0).optional(),
    })
    .strict()
    .optional(),
  [IPC_CHANNELS.PROFILES_GET]: z.object({ id: idSchema }).strict(),
  [IPC_CHANNELS.PROFILES_CREATE]: profileCreateSchema,
  [IPC_CHANNELS.PROFILES_CREATE_BATCH]: z
    .object({
      profiles: z.array(profileCreateSchema).min(1).max(100),
    })
    .strict(),
  [IPC_CHANNELS.PROFILES_UPDATE]: z
    .object({
      id: idSchema,
      patch: profilePatchSchema,
    })
    .strict(),
  [IPC_CHANNELS.PROFILES_DELETE]: z.object({ id: idSchema }).strict(),
  [IPC_CHANNELS.PROFILES_RESTORE]: z.object({ id: idSchema }).strict(),
  [IPC_CHANNELS.PROFILES_PURGE]: z.object({ id: idSchema }).strict(),
  [IPC_CHANNELS.PROFILES_LAUNCH]: z
    .object({
      id: idSchema,
      headless: z.boolean().optional(),
      allowGeoConflict: z.boolean().optional(),
      allowCrossOs: z.boolean().optional(),
    })
    .strict(),
  [IPC_CHANNELS.PROFILES_CLOSE]: z.object({ id: idSchema }).strict(),
  [IPC_CHANNELS.PROFILES_PROXY_CHECK]: z
    .object({
      id: idSchema,
      allowGeoConflict: z.boolean().optional(),
    })
    .strict(),
  [IPC_CHANNELS.PROFILES_EXPORT]: z
    .object({
      ids: z.array(idSchema).max(1000).optional(),
      profileIds: z.array(idSchema).max(1000).optional(),
      includeDeleted: z.boolean().optional(),
      includeSecrets: z.boolean().optional(),
    })
    .strict()
    .optional(),
  [IPC_CHANNELS.PROFILES_IMPORT]: z
    .object({
      bundle: z
        .object({
          schemaVersion: z.number().int().min(1).max(10).optional(),
          version: z.number().int().min(1).max(10).optional(),
          exportedAt: z.string().max(64).optional(),
          format: z.string().max(64).optional(),
          profiles: z.array(profilePatchSchema).min(1).max(1000),
          conflictStrategy: z.enum(['skip', 'rename', 'overwrite']).optional(),
        })
        .strict(),
    })
    .strict(),
  [IPC_CHANNELS.PROFILES_BATCH_ACTION]: z
    .object({
      action: z.enum(['launch', 'close', 'delete', 'group']),
      ids: z.array(idSchema).min(1).max(200),
      groupName: z.string().max(64).optional(),
    })
    .strict(),

  [IPC_CHANNELS.KERNELS_LIST]: z.object({ includeStandard: z.boolean().optional() }).strict().optional(),
  [IPC_CHANNELS.KERNELS_REMOTE]: z
    .object({ mirrorPrefix: z.string().max(512).optional() })
    .strict()
    .optional(),
  [IPC_CHANNELS.KERNELS_INSTALL]: z
    .object({
      archivePath: z.string().max(2048).optional(),
      url: z.string().max(2048).optional(),
      dirPath: z.string().max(2048).optional(),
      version: z.string().max(64).optional(),
      kind: z.enum(['fingerprint', 'standard', 'cft']).optional(),
      expectedSha256: z.string().max(128).optional(),
      kernelId: z.string().max(128).optional(),
      setAsDefault: z.boolean().optional(),
    })
    .strict(),
  [IPC_CHANNELS.KERNELS_SET_DEFAULT]: z.object({ id: idSchema }).strict(),
  [IPC_CHANNELS.KERNELS_UNINSTALL]: z.object({ id: idSchema }).strict(),

  [IPC_CHANNELS.EXTENSIONS_LIST]: z.undefined().optional(),
  [IPC_CHANNELS.EXTENSIONS_INSTALL]: z
    .object({
      dirPath: z.string().max(2048).optional(),
      zipPath: z.string().max(2048).optional(),
      crxPath: z.string().max(2048).optional(),
      sourcePath: z.string().max(2048).optional(),
      enabledGlobal: z.boolean().optional(),
    })
    .strict(),
  [IPC_CHANNELS.EXTENSIONS_REMOVE]: z.object({ id: idSchema, force: z.boolean().optional() }).strict(),
  [IPC_CHANNELS.EXTENSIONS_SET_PROFILE]: z
    .object({
      profileId: idSchema,
      extensionIds: z.array(idSchema).max(50),
    })
    .strict(),

  [IPC_CHANNELS.SCHEDULER_LIST]: z.undefined().optional(),
  [IPC_CHANNELS.SCHEDULER_CREATE]: schedulerTaskCreateSchema,
  [IPC_CHANNELS.SCHEDULER_UPDATE]: z
    .object({
      id: idSchema,
      patch: schedulerTaskPatchSchema,
    })
    .strict(),
  [IPC_CHANNELS.SCHEDULER_DELETE]: z.object({ id: idSchema }).strict(),
  [IPC_CHANNELS.SCHEDULER_TOGGLE]: z.object({ id: idSchema, enabled: z.boolean() }).strict(),
  [IPC_CHANNELS.SCHEDULER_RUN_NOW]: z.object({ id: idSchema, force: z.boolean().optional() }).strict(),
  [IPC_CHANNELS.SCHEDULER_CRON_PREVIEW]: z
    .object({
      scheduleKind: z.enum(['once', 'interval', 'cron']),
      scheduleExpr: z.string().trim().min(1).max(256),
      timezone: z.string().trim().min(1).max(128),
      count: z.number().int().min(1).max(20).optional(),
    })
    .strict(),
  [IPC_CHANNELS.SCHEDULER_RUNS]: z
    .object({
      taskId: idSchema.optional(),
      state: z.string().max(32).optional(),
      limit: z.number().int().min(1).max(200).optional(),
    })
    .strict()
    .optional(),
  [IPC_CHANNELS.SCHEDULER_RUN_CANCEL]: z.object({ runId: idSchema }).strict(),
  [IPC_CHANNELS.SCHEDULER_RUN_REPLAY]: z.object({ runId: idSchema }).strict(),

  [IPC_CHANNELS.MCP_STATUS]: z.undefined().optional(),
  [IPC_CHANNELS.MCP_POLICY_UPDATE]: z
    .object({
      enabled: z.boolean().optional(),
      defaultAccess: z.enum(['allow', 'deny']).optional(),
      allowProfileCreation: z.boolean().optional(),
    })
    .strict(),
  [IPC_CHANNELS.MCP_PERMISSIONS_GET]: z.object({ profileId: idSchema }).strict(),
  [IPC_CHANNELS.MCP_PERMISSIONS_SET]: z
    .object({
      profileId: idSchema,
      enabled: z.boolean(),
      capabilities: z.array(z.enum(['read', 'interact', 'files', 'network', 'admin'])).max(10),
      domainAllow: z.array(z.string().trim().min(1).max(255)).max(500),
      domainBlock: z.array(z.string().trim().min(1).max(255)).max(500),
      requireHitl: z.array(z.string().trim().min(1).max(128)).max(100).optional(),
    })
    .strict(),
  [IPC_CHANNELS.MCP_APPROVALS_LIST]: z.undefined().optional(),
  [IPC_CHANNELS.MCP_APPROVAL_DECIDE]: z
    .object({
      id: idSchema,
      decision: z.enum(['approved_once', 'approved_session', 'denied']),
    })
    .strict(),
  [IPC_CHANNELS.MCP_EMERGENCY_STOP]: z
    .object({
      reason: z.string().trim().max(300).optional(),
      closeBrowsers: z.boolean().optional(),
    })
    .strict(),
  [IPC_CHANNELS.MCP_RESUME]: z
    .object({ operatorToken: z.string().min(1).max(512).optional() })
    .strict()
    .optional(),

  [IPC_CHANNELS.SYNC_STATUS]: z.undefined().optional(),
  [IPC_CHANNELS.SYNC_START]: z
    .object({
      masterProfileId: idSchema,
      followerProfileIds: z.array(idSchema).min(1).max(64),
      settings: syncSettingsSchema.optional(),
    })
    .strict(),
  [IPC_CHANNELS.SYNC_STOP]: z.undefined().optional(),
  [IPC_CHANNELS.SYNC_LAYOUT]: z
    .object({
      action: z.enum(['tile', 'overlap', 'cascade', 'uniform_size', 'bring_to_front']),
      profileIds: z.array(idSchema).min(1).max(64),
      masterProfileId: idSchema.optional(),
      followerProfileIds: z.array(idSchema).max(64).optional(),
      layout: z.enum(['grid', 'overlap', 'cascade', 'horizontal', 'vertical']).optional(),
      workArea: workAreaSchema.optional(),
      gap: z.number().int().min(0).max(200).optional(),
      minWidth: z.number().int().min(120).max(4096).optional(),
      minHeight: z.number().int().min(120).max(4096).optional(),
    })
    .strict(),
  [IPC_CHANNELS.SYNC_TABS]: z
    .object({
      action: z.enum(['same_tabs', 'mirror', 'close_tabs', 'visit', 'open_url']),
      masterProfileId: idSchema.optional(),
      followerProfileIds: z.array(idSchema).max(64).optional(),
      profileIds: z.array(idSchema).max(64).optional(),
      url: z.string().trim().min(1).max(2048).optional(),
      mode: z.enum(['current', 'others', 'blank']).optional(),
      newTab: z.boolean().optional(),
    })
    .strict(),

  [IPC_CHANNELS.AUDIT_LIST]: z
    .object({
      category: z.string().max(64).optional(),
      outcome: z.string().max(32).optional(),
      limit: z.number().int().min(1).max(500).optional(),
      offset: z.number().int().min(0).optional(),
    })
    .strict()
    .optional(),
  [IPC_CHANNELS.AUDIT_VERIFY]: emptyStrictObj,
  [IPC_CHANNELS.AUDIT_ANCHOR]: emptyStrictObj,
} as const

export interface IpcSuccess<T> {
  ok: true
  data: T
}

export interface IpcFailure {
  ok: false
  code: string
  message: string
}

export type IpcResult<T> = IpcSuccess<T> | IpcFailure

export interface ProfileRecord {
  id: string
  serialNumber: number
  name: string
  groupName: string
  color: string
  note: string
  favorite: boolean
  kernelId: string | null
  proxyType: 'direct' | 'http' | 'https' | 'socks5'
  proxyHost: string
  proxyPort: number | null
  hasProxyAuth?: boolean
  proxyMeta?: Record<string, unknown>
  fingerprint: Record<string, unknown>
  startUrls: string[]
  tags: string[]
  running?: boolean
  runtimeState?: 'running' | 'starting' | 'stopped' | 'error'
  kernelTrack?: 'K0' | 'K1' | null
  stealthLevel?: string | null
  deletedAt: string | null
  createdAt: string
  updatedAt: string
}

export interface KernelRecord {
  id: string
  kind: 'fingerprint' | 'standard' | 'cft'
  version: string
  majorVersion: number
  track: 'K0' | 'K1'
  stealthLevel: string
  extensionLoadMode: 'cli' | 'cdp' | 'unsupported'
  executablePath: string
  isDefault: boolean
  status: string
  exists: boolean
}

export interface ExtensionRecord {
  id: string
  name: string
  version: string
  manifestVersion: number
  sourcePath: string
  enabledGlobal: boolean
  warning?: string
  addedAt: string
}

export interface SchedulerTaskRecord {
  id: string
  name: string
  description: string
  profileId: string
  taskKind: 'launch' | 'close' | 'action_pipeline' | 'agent_hook'
  payload: Record<string, unknown>
  scheduleKind: 'once' | 'interval' | 'cron'
  scheduleExpr: string
  timezone: string
  enabled: boolean
  nextRunAt: string | null
  lastRunAt: string | null
  lastOutcome: string | null
}

export interface SchedulerRunRecord {
  id: string
  taskId: string
  profileId: string
  triggerKind: string
  state: string
  attempt: number
  maxAttempts: number
  nextAttemptAt: string | null
  errorMessage: string | null
  startedAt: string | null
  finishedAt: string | null
}

export interface HitlApprovalRecord {
  id: string
  profileId: string | null
  tool: string
  riskSummary: string
  decision: string
  expiresAt: string
  createdAt: string
}

export interface AuditRecord {
  seq: number
  eventId: string
  occurredAt: string
  category: string
  actorType: string
  actorId: string
  action: string
  resourceType: string | null
  resourceId: string | null
  outcome: string
  detail: Record<string, unknown>
}

export interface LiveMetricItem {
  rxBps: number
  txBps: number
  rxBytes: number
  txBytes: number
  activeConns: number
}

export interface MetricsBatchPayload {
  ts: number
  profiles: Record<string, LiveMetricItem>
}

export interface DaemonStatusPayload {
  connected: boolean
  instanceId?: string
  pid?: number
  httpEndpoint?: string
  nodeVersion?: string
  sqliteVersion?: string
  emergencyStopped?: boolean
  error?: string
}

export interface AppInfo {
  name: string
  version: string
  platform: string
  arch: string
  electronVersion: string
  chromeVersion: string
  nodeVersion: string
}

export interface ToastPayload {
  level: 'info' | 'success' | 'warning' | 'error'
  title: string
  message: string
}

export interface SpectraBridge {
  invoke<T = unknown>(channel: IpcChannel, payload?: unknown): Promise<IpcResult<T>>
  onStateChanged(cb: (payload: { topic: string; data: unknown }) => void): () => void
  onMetricsBatch(cb: (payload: MetricsBatchPayload) => void): () => void
  onHitlRequest(cb: (payload: HitlApprovalRecord) => void): () => void
  onDaemonStatus(cb: (payload: DaemonStatusPayload) => void): () => void
  onToast(cb: (payload: ToastPayload) => void): () => void
}
