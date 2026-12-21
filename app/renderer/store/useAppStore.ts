import { create } from 'zustand'
import {
  type AppInfo,
  type AuditRecord,
  type DaemonStatusPayload,
  type ExtensionRecord,
  type HitlApprovalRecord,
  IPC_CHANNELS,
  type KernelRecord,
  type ProfileRecord,
  type SchedulerRunRecord,
  type SchedulerTaskRecord,
} from '../../shared/ipc-contracts'
import type { Locale } from '../i18n'
import { invokeIpc } from '../lib/bridge'

export type PageId =
  'profiles' | 'trash' | 'extensions' | 'kernels' | 'automation' | 'scheduler' | 'mcp' | 'sync'

export type ThemeMode = 'light' | 'dark' | 'system'

export interface ToastItem {
  id: string
  level: 'info' | 'success' | 'warning' | 'error'
  title: string
  message: string
}

export interface ConfirmState {
  open: boolean
  title: string
  description: string
  danger?: boolean
  onConfirm: () => Promise<void> | void
}

interface AppStoreState {
  appInfo: AppInfo | null
  theme: ThemeMode
  locale: Locale
  activePage: PageId
  daemonStatus: DaemonStatusPayload
  profiles: ProfileRecord[]
  trash: ProfileRecord[]
  kernels: KernelRecord[]
  extensions: ExtensionRecord[]
  tasks: SchedulerTaskRecord[]
  runs: SchedulerRunRecord[]
  auditEvents: AuditRecord[]
  mcpStatus: Record<string, unknown> | null
  approvals: HitlApprovalRecord[]
  syncStatus: Record<string, unknown> | null
  selectedIds: string[]
  filters: {
    search: string
    group: string
    favoriteOnly: boolean
    status: 'all' | 'running' | 'stopped'
    sortBy: 'updated' | 'serial' | 'name'
  }
  toasts: ToastItem[]
  confirmDialog: ConfirmState | null
  pendingHitl: HitlApprovalRecord | null

  setTheme: (theme: ThemeMode) => void
  setLocale: (locale: Locale) => void
  setActivePage: (page: PageId) => void
  setDaemonStatus: (status: DaemonStatusPayload) => void
  setFilter: <K extends keyof AppStoreState['filters']>(key: K, value: AppStoreState['filters'][K]) => void
  toggleSelectId: (id: string) => void
  setSelectedIds: (ids: string[]) => void
  pushToast: (toast: Omit<ToastItem, 'id'>) => void
  dismissToast: (id: string) => void
  openConfirm: (cfg: Omit<ConfirmState, 'open'>) => void
  closeConfirm: () => void
  setPendingHitl: (item: HitlApprovalRecord | null) => void

  refreshAppInfo: () => Promise<void>
  refreshProfiles: () => Promise<void>
  refreshKernels: () => Promise<void>
  refreshExtensions: () => Promise<void>
  refreshScheduler: () => Promise<void>
  refreshMcp: () => Promise<void>
  refreshSync: () => Promise<void>
  refreshAudit: () => Promise<void>
  refreshAll: () => Promise<void>
}

function readStored<T extends string>(key: string, fallback: T): T {
  try {
    const val = localStorage.getItem(key)
    return (val as T) || fallback
  } catch {
    return fallback
  }
}

export function applyThemeToDom(theme: ThemeMode) {
  const prefersDark =
    typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches
  const resolved = theme === 'system' ? (prefersDark ? 'dark' : 'light') : theme
  document.documentElement.dataset.theme = resolved
}

export const useAppStore = create<AppStoreState>((set, get) => ({
  appInfo: null,
  theme: readStored<ThemeMode>('spectra.theme', 'system'),
  locale: readStored<Locale>('spectra.locale', 'zh-CN'),
  activePage: 'profiles',
  daemonStatus: { connected: false },
  profiles: [],
  trash: [],
  kernels: [],
  extensions: [],
  tasks: [],
  runs: [],
  auditEvents: [],
  mcpStatus: null,
  approvals: [],
  syncStatus: null,
  selectedIds: [],
  filters: {
    search: '',
    group: '',
    favoriteOnly: false,
    status: 'all',
    sortBy: 'updated',
  },
  toasts: [],
  confirmDialog: null,
  pendingHitl: null,

  setTheme: (theme) => {
    try {
      localStorage.setItem('spectra.theme', theme)
    } catch {
      // ignore
    }
    applyThemeToDom(theme)
    void invokeIpc(IPC_CHANNELS.APP_THEME_SET, { theme })
    set({ theme })
  },

  setLocale: (locale) => {
    try {
      localStorage.setItem('spectra.locale', locale)
    } catch {
      // ignore
    }
    document.documentElement.lang = locale
    set({ locale })
  },

  setActivePage: (activePage) => set({ activePage }),
  setDaemonStatus: (daemonStatus) => set({ daemonStatus }),
  setFilter: (key, value) => set((s) => ({ filters: { ...s.filters, [key]: value } })),
  toggleSelectId: (id) =>
    set((s) => ({
      selectedIds: s.selectedIds.includes(id)
        ? s.selectedIds.filter((x) => x !== id)
        : [...s.selectedIds, id],
    })),
  setSelectedIds: (selectedIds) => set({ selectedIds }),

  pushToast: (toast) => {
    const id = `t-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
    set((s) => ({ toasts: [...s.toasts.slice(-4), { ...toast, id }] }))
    setTimeout(() => {
      get().dismissToast(id)
    }, 5500)
  },

  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  openConfirm: (cfg) => set({ confirmDialog: { ...cfg, open: true } }),
  closeConfirm: () => set({ confirmDialog: null }),
  setPendingHitl: (pendingHitl) => set({ pendingHitl }),

  refreshAppInfo: async () => {
    const res = await invokeIpc<AppInfo>(IPC_CHANNELS.APP_INFO)
    if (res.ok) set({ appInfo: res.data })
    const dRes = await invokeIpc<DaemonStatusPayload>(IPC_CHANNELS.APP_DAEMON_STATUS)
    if (dRes.ok) set({ daemonStatus: dRes.data })
  },

  refreshProfiles: async () => {
    const [activeRes, allRes] = await Promise.all([
      invokeIpc<{ items: ProfileRecord[] }>(IPC_CHANNELS.PROFILES_LIST, {
        includeDeleted: false,
        limit: 2000,
      }),
      invokeIpc<{ items: ProfileRecord[] }>(IPC_CHANNELS.PROFILES_LIST, {
        includeDeleted: true,
        limit: 2000,
      }),
    ])
    if (activeRes.ok) {
      const activeItems = activeRes.data.items ?? []
      const trashItems = allRes.ok ? (allRes.data.items ?? []).filter((p) => Boolean(p.deletedAt)) : []
      set({ profiles: activeItems, trash: trashItems })
    }
  },

  refreshKernels: async () => {
    const res = await invokeIpc<{ items: KernelRecord[]; standardBrowsers?: KernelRecord[] }>(
      IPC_CHANNELS.KERNELS_LIST,
      { includeStandard: true },
    )
    if (res.ok) {
      const merged = [...(res.data.items ?? []), ...(res.data.standardBrowsers ?? [])]
      set({ kernels: merged })
    }
  },

  refreshExtensions: async () => {
    const res = await invokeIpc<{ items: ExtensionRecord[] }>(IPC_CHANNELS.EXTENSIONS_LIST)
    if (res.ok) set({ extensions: res.data.items ?? [] })
  },

  refreshScheduler: async () => {
    const [tRes, rRes] = await Promise.all([
      invokeIpc<{ items: SchedulerTaskRecord[] }>(IPC_CHANNELS.SCHEDULER_LIST),
      invokeIpc<{ items: SchedulerRunRecord[] }>(IPC_CHANNELS.SCHEDULER_RUNS, { limit: 50 }),
    ])
    if (tRes.ok) set({ tasks: tRes.data.items ?? [] })
    if (rRes.ok) set({ runs: rRes.data.items ?? [] })
  },

  refreshMcp: async () => {
    const [sRes, aRes] = await Promise.all([
      invokeIpc<Record<string, unknown>>(IPC_CHANNELS.MCP_STATUS),
      invokeIpc<{ items: HitlApprovalRecord[] }>(IPC_CHANNELS.MCP_APPROVALS_LIST),
    ])
    if (sRes.ok) set({ mcpStatus: sRes.data })
    if (aRes.ok) {
      const pending = (aRes.data.items ?? []).filter((a) => a.decision === 'pending')
      set({ approvals: aRes.data.items ?? [], pendingHitl: pending[0] ?? get().pendingHitl })
    }
  },

  refreshSync: async () => {
    const res = await invokeIpc<Record<string, unknown>>(IPC_CHANNELS.SYNC_STATUS)
    if (res.ok) set({ syncStatus: res.data })
  },

  refreshAudit: async () => {
    const res = await invokeIpc<{ items: AuditRecord[] }>(IPC_CHANNELS.AUDIT_LIST, { limit: 100 })
    if (res.ok) set({ auditEvents: res.data.items ?? [] })
  },

  refreshAll: async () => {
    await Promise.allSettled([
      get().refreshAppInfo(),
      get().refreshProfiles(),
      get().refreshKernels(),
      get().refreshExtensions(),
      get().refreshScheduler(),
      get().refreshMcp(),
      get().refreshSync(),
      get().refreshAudit(),
    ])
  },
}))
