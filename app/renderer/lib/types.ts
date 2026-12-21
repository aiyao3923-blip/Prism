export type PageId =
  'profiles' | 'trash' | 'extensions' | 'kernels' | 'automation' | 'scheduler' | 'mcp' | 'sync'

export type ThemeMode = 'light' | 'dark' | 'system'
export type ResolvedTheme = 'light' | 'dark'
export type Locale = 'zh-CN' | 'en-US'

export type ProxyProtocol = 'direct' | 'http' | 'https' | 'socks5'
export type OsPlatform = 'windows' | 'macos' | 'linux'
export type WebRtcPolicy = 'proxy_only' | 'public_only' | 'default'
export type RuntimeStatus = 'running' | 'starting' | 'stopped'
export type KernelTrack = 'K0' | 'K1'
export type KernelKind = 'fingerprint' | 'standard' | 'cft'
export type CapabilityLevel = 'read' | 'interact' | 'files' | 'network' | 'admin'
export type HitlDecision = 'approved_once' | 'approved_session' | 'denied'
export type ScheduleKind = 'once' | 'interval' | 'cron'
export type TaskKind = 'launch' | 'close' | 'action_pipeline' | 'agent_hook'

export interface ProfileProxy {
  type: ProxyProtocol
  host: string
  port: number
  hasAuth: boolean
  secretId?: string | null
  country?: string
}

export interface ProfileFingerprint {
  seed?: number
  platform?: OsPlatform
  hardwareProfileId?: string
  brand?: 'Chrome' | 'Edge' | 'Chromium'
  brandVersion?: string
  language?: string
  acceptLanguages?: string
  timezone?: string
  webrtcPolicy?: WebRtcPolicy
}

export interface ProfileItem {
  id: string
  serialNumber: number
  name: string
  groupName: string
  color: string
  note: string
  favorite: boolean
  kernelId: string | null
  kernelTrack?: KernelTrack
  kernelVersion?: string | null
  status?: RuntimeStatus
  proxy: ProfileProxy
  fingerprint: ProfileFingerprint
  startUrls: string[]
  tags: string[]
  extensionIds: string[]
  lastLaunchedAt: string | null
  deletedAt: string | null
  createdAt: string
  updatedAt: string
}

export interface ProfileUpsertPayload {
  name: string
  groupName?: string
  note?: string
  favorite?: boolean
  color?: string
  tags?: string[]
  startUrls?: string[]
  kernelId?: string | null
  extensionIds?: string[]
  proxy?: {
    type: ProxyProtocol
    host?: string
    port?: number
    username?: string
    password?: string
    clearAuth?: boolean
    country?: string
  }
  fingerprint?: ProfileFingerprint
}

export interface ProxyCheckResult {
  ok: boolean
  latencyMs?: number
  exitIp?: string
  country?: string
  timezone?: string
  message?: string
  error?: string
}

export interface KernelItem {
  id: string
  kind: KernelKind
  track?: KernelTrack
  version: string
  majorVersion: number
  channel: string
  installPath: string
  executablePath: string
  sha256: string | null
  sourceUrl: string | null
  status: string
  isDefault: boolean
  installedAt: string
  updatedAt: string
}

export interface RemoteKernelEntry {
  id: string
  version: string
  kind: KernelKind
  channel: string
  url: string
  sha256?: string
  sizeBytes?: number
  publishedAt?: string
  notes?: string
}

export interface ExtensionItem {
  id: string
  name: string
  version: string
  manifestVersion: number
  sourcePath: string
  sourceType?: 'dir' | 'zip' | 'crx'
  checksum: string | null
  enabledGlobal: boolean
  addedAt: string
  updatedAt: string
}

export interface DaemonStatus {
  online: boolean
  version: string
  endpoint: string
  pid: number | null
  uptimeSec: number
  activeBrowsers: number
  profilesTotal: number
  profilesActive: number
  profilesDeleted: number
  emergencyStop?: boolean
}

export interface AuditEvent {
  seq: number
  eventId: string
  occurredAt: string
  category: string
  actorType: string
  actorId: string
  action: string
  resourceType: string
  resourceId: string
  outcome: string
  detail: Record<string, unknown>
  prevHmac: string
  eventHmac: string
}

export interface AuditVerifyResult {
  ok: boolean
  checked: number
  brokenAtSeq?: number
  reason?: string
}

export interface AuditAnchorResult {
  seqStart: number
  seqEnd: number
  tailHmac: string
  anchoredAt: string
  anchorPath?: string
}

export interface ScheduledTaskItem {
  id: string
  name: string
  description: string
  profileId: string
  taskKind: TaskKind
  payload: Record<string, unknown>
  scheduleKind: ScheduleKind
  scheduleExpr: string
  timezone: string
  enabled: boolean
  missedPolicy: 'skip' | 'run_once' | 'catch_up_bounded'
  concurrencyPolicy: 'forbid' | 'queue' | 'allow'
  maxRetries: number
  nextRunAt: string | null
  lastRunAt: string | null
  lastOutcome: string | null
  createdAt: string
  updatedAt: string
}

export interface TaskRunItem {
  id: string
  taskId: string
  profileId: string
  triggerKind: string
  scheduledAt: string
  state: string
  attempt: number
  maxAttempts: number
  errorCode: string | null
  errorMessage: string | null
  startedAt: string | null
  finishedAt: string | null
  createdAt: string
}

export interface McpPolicy {
  enabled: boolean
  defaultAccess: 'allow' | 'deny'
  allowProfileCreation: boolean
}

export interface McpProfilePermission {
  profileId: string
  enabled: boolean
  capabilities: CapabilityLevel[]
  domainAllow: string[]
  domainBlock: string[]
  requireHitl: string[]
}

export interface HitlApprovalRequest {
  id: string
  tool: string
  profileId: string | null
  targetUrl?: string | null
  riskSummary: string
  principalId?: string
  createdAt: string
  expiresAt: string
  status: string
}

export interface McpStatus {
  enabled: boolean
  protocolVersion: string
  supportedVersions: string[]
  endpoint: string
  emergencyStop: boolean
  emergencyReason?: string | null
  activeLanes: number
  pendingApprovals: number
  policy: McpPolicy
}

export interface SyncSettings {
  syncClicks: boolean
  syncTyping: boolean
  syncKeys: boolean
  syncScroll: boolean
  syncNavigation: boolean
  syncTabs: boolean
  delayMinMs: number
  delayMaxMs: number
}

export interface SyncStatus {
  active: boolean
  masterProfileId: string | null
  followerProfileIds: string[]
  settings: SyncSettings
  cdpNavSyncActive: boolean
}

export interface LiveProfileMetrics {
  rxBps: number
  txBps: number
  totalBytes: number
  activeConns: number
}

export interface ToastItem {
  id: string
  kind: 'success' | 'error' | 'warning' | 'info'
  title: string
  message: string
  details?: string
  createdAt: number
}

export interface ConfirmDialogState {
  title: string
  description: string
  confirmLabel?: string
  danger?: boolean
  onConfirm: () => Promise<void> | void
}

export interface ProfileFilters {
  search: string
  group: string
  favoriteOnly: boolean
  status: 'all' | RuntimeStatus
  sortBy: 'updated' | 'name' | 'status'
}

export interface McpToolInfo {
  name: string
  capability: CapabilityLevel
  summary: string
}

export const SPECTRA_MCP_TOOLS: readonly McpToolInfo[] = [
  {
    name: 'spectra_click',
    capability: 'interact',
    summary: 'Click ref or (x, y) point with optional holdMs',
  },
  { name: 'spectra_dialog', capability: 'interact', summary: 'Inspect, arm, or handle JS dialogs' },
  { name: 'spectra_download_wait', capability: 'files', summary: 'Wait for download completion in Vault' },
  { name: 'spectra_extract', capability: 'read', summary: 'Extract structured text, links, or markdown' },
  { name: 'spectra_find', capability: 'read', summary: 'Locate elements by role, label, or selector' },
  { name: 'spectra_form', capability: 'interact', summary: 'Fill form fields, selects, and checkboxes' },
  { name: 'spectra_navigate', capability: 'interact', summary: 'Navigate to URL, back, forward, or reload' },
  {
    name: 'spectra_network_control',
    capability: 'network',
    summary: 'Intercept, mock, or block network requests',
  },
  {
    name: 'spectra_network_inspect',
    capability: 'network',
    summary: 'Inspect recent network requests and timings',
  },
  { name: 'spectra_pointer', capability: 'interact', summary: 'Hover, drag-and-drop, or wheel scroll' },
  { name: 'spectra_press', capability: 'interact', summary: 'Press keyboard keys or shortcut chords' },
  {
    name: 'spectra_profile_create',
    capability: 'admin',
    summary: 'Create a new fingerprint browser profile',
  },
  {
    name: 'spectra_profile_lifecycle',
    capability: 'admin',
    summary: 'Launch, close, or inspect profile runtime',
  },
  { name: 'spectra_profile_list', capability: 'read', summary: 'List authorized profiles and runtime state' },
  { name: 'spectra_schedule', capability: 'admin', summary: 'Manage scheduled tasks and inspect runs' },
  { name: 'spectra_screenshot', capability: 'read', summary: 'Capture viewport or element screenshot' },
  { name: 'spectra_service', capability: 'read', summary: 'Inspect Spectra daemon health and metrics' },
  { name: 'spectra_session', capability: 'read', summary: 'Acquire or release isolated taskSessionHandle' },
  { name: 'spectra_snapshot', capability: 'read', summary: 'Capture accessibility tree snapshot with refs' },
  { name: 'spectra_sync_control', capability: 'admin', summary: 'Start or stop multi-window sync session' },
  { name: 'spectra_sync_layout', capability: 'admin', summary: 'Tile, cascade, or align browser windows' },
  { name: 'spectra_tabs', capability: 'interact', summary: 'List, open, switch, or close browser tabs' },
  { name: 'spectra_type', capability: 'interact', summary: 'Type text into active or referenced element' },
  { name: 'spectra_wait', capability: 'read', summary: 'Wait for network idle, selector, or stability' },
] as const

export const HARDWARE_PRESETS: Record<OsPlatform, ReadonlyArray<{ id: string; label: string }>> = {
  windows: [
    { id: 'win11-rtx4070-16c', label: 'Win11 · RTX 4070 · 16 Cores · 8GB W3C' },
    { id: 'win11-rtx3060-12c', label: 'Win11 · RTX 3060 · 12 Cores · 8GB W3C' },
    { id: 'win11-rtx4090-24c', label: 'Win11 · RTX 4090 · 24 Cores · 8GB W3C' },
    { id: 'win11-rtx3050-8c', label: 'Win11 · RTX 3050 · 8 Cores · 4GB W3C' },
  ],
  macos: [
    { id: 'mac-m3-pro-12c', label: 'macOS · Apple M3 Pro · 12 Cores · 8GB W3C' },
    { id: 'mac-m2-8c', label: 'macOS · Apple M2 · 8 Cores · 8GB W3C' },
    { id: 'mac-m4-max-16c', label: 'macOS · Apple M4 Max · 16 Cores · 8GB W3C' },
    { id: 'mac-m1-8c', label: 'macOS · Apple M1 · 8 Cores · 8GB W3C' },
  ],
  linux: [
    { id: 'linux-mesa-uhd630-8c', label: 'Linux x86_64 · Mesa UHD 630 · 8 Cores · 8GB W3C' },
    { id: 'linux-mesa-rx6700xt-16c', label: 'Linux x86_64 · Mesa RX 6700 XT · 16 Cores · 8GB W3C' },
    { id: 'linux-rtx3060-12c', label: 'Linux x86_64 · NVIDIA RTX 3060 · 12 Cores · 8GB W3C' },
  ],
}
