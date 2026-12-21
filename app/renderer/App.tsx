import {
  Activity,
  Bot,
  CalendarClock,
  Cpu,
  Globe,
  Layers,
  Monitor,
  Moon,
  OctagonAlert,
  Puzzle,
  Radio,
  Sun,
  Trash2,
} from 'lucide-react'
import { startTransition, useEffect } from 'react'
import { ConfirmDialog } from './components/ConfirmDialog'
import { HitlModal } from './components/HitlModal'
import { ToastHost } from './components/ToastHost'
import { useI18n } from './i18n'
import { getBridge } from './lib/bridge'
import { AutomationPage } from './pages/AutomationPage'
import { ExtensionsPage } from './pages/ExtensionsPage'
import { KernelsPage } from './pages/KernelsPage'
import { McpPage } from './pages/McpPage'
import { ProfilesPage } from './pages/ProfilesPage'
import { SchedulerPage } from './pages/SchedulerPage'
import { SyncPage } from './pages/SyncPage'
import { TrashPage } from './pages/TrashPage'
import { applyThemeToDom, type PageId, type ThemeMode, useAppStore } from './store/useAppStore'
import { useMetricsStore } from './store/useMetricsStore'

export function App() {
  const { t, locale, setLocale } = useI18n()
  const activePage = useAppStore((s) => s.activePage)
  const setActivePage = useAppStore((s) => s.setActivePage)
  const theme = useAppStore((s) => s.theme)
  const setTheme = useAppStore((s) => s.setTheme)
  const appInfo = useAppStore((s) => s.appInfo)
  const daemonStatus = useAppStore((s) => s.daemonStatus)
  const kernels = useAppStore((s) => s.kernels)
  const refreshAll = useAppStore((s) => s.refreshAll)
  const refreshProfiles = useAppStore((s) => s.refreshProfiles)
  const setDaemonStatus = useAppStore((s) => s.setDaemonStatus)
  const setPendingHitl = useAppStore((s) => s.setPendingHitl)
  const pushToast = useAppStore((s) => s.pushToast)
  const applyMetricsBatch = useMetricsStore((s) => s.applyBatch)

  useEffect(() => {
    applyThemeToDom(theme)
    document.documentElement.lang = locale
    void refreshAll()

    const bridge = getBridge()
    if (!bridge) return

    const unsubs = [
      bridge.onMetricsBatch((batch) => startTransition(() => applyMetricsBatch(batch))),
      bridge.onDaemonStatus((status) => setDaemonStatus(status)),
      bridge.onHitlRequest((req) => setPendingHitl(req)),
      bridge.onToast((toast) => pushToast(toast)),
      bridge.onStateChanged(({ topic }) => {
        if (topic.startsWith('profiles.')) void refreshProfiles()
      }),
    ]
    return () => {
      for (const fn of unsubs) fn()
    }
  }, [
    applyMetricsBatch,
    locale,
    pushToast,
    refreshAll,
    refreshProfiles,
    setDaemonStatus,
    setPendingHitl,
    theme,
  ])

  const defaultKernel = kernels.find((k) => k.isDefault) ?? kernels[0]

  const navWorkspace: Array<{ id: PageId; label: string; icon: typeof Layers }> = [
    { id: 'profiles', label: t('nav.profiles'), icon: Layers },
    { id: 'trash', label: t('nav.trash'), icon: Trash2 },
    { id: 'extensions', label: t('nav.extensions'), icon: Puzzle },
    { id: 'kernels', label: t('nav.kernels'), icon: Cpu },
  ]
  const navAutomation: Array<{ id: PageId; label: string; icon: typeof Layers }> = [
    { id: 'automation', label: t('nav.automation'), icon: Activity },
    { id: 'scheduler', label: t('nav.scheduler'), icon: CalendarClock },
    { id: 'mcp', label: t('nav.mcp'), icon: Bot },
    { id: 'sync', label: t('nav.sync'), icon: Radio },
  ]

  const cycleTheme = () => {
    const order: ThemeMode[] = ['light', 'dark', 'system']
    const next = order[(order.indexOf(theme) + 1) % order.length] ?? 'system'
    setTheme(next)
  }

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* 侧边栏 */}
      <aside className="flex w-56 shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-3.5">
          <div className="flex items-center gap-2">
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-[var(--accent)] text-xs font-bold text-white">
              S
            </span>
            <div>
              <div className="text-sm font-semibold leading-none">{appInfo?.name ?? t('app.name')}</div>
              <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                v{appInfo?.version ?? '2.0.0'}
              </div>
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4 text-sm">
          <div>
            <div className="mb-1.5 px-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              {t('nav.group.workspace')}
            </div>
            <div className="space-y-0.5">
              {navWorkspace.map((item) => {
                const Icon = item.icon
                const active = activePage === item.id
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActivePage(item.id)}
                    className={`flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-sm transition-colors ${
                      active
                        ? 'bg-[var(--accent-soft)] font-medium text-[var(--accent)]'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    <span>{item.label}</span>
                  </button>
                )
              })}
            </div>
          </div>

          <div>
            <div className="mb-1.5 px-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              {t('nav.group.automation')}
            </div>
            <div className="space-y-0.5">
              {navAutomation.map((item) => {
                const Icon = item.icon
                const active = activePage === item.id
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActivePage(item.id)}
                    className={`flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-sm transition-colors ${
                      active
                        ? 'bg-[var(--accent-soft)] font-medium text-[var(--accent)]'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    <span>{item.label}</span>
                  </button>
                )
              })}
            </div>
          </div>
        </nav>

        <div className="border-t border-[var(--border-subtle)] p-3 text-xs">
          <div className="flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${
                daemonStatus.connected ? 'bg-[var(--status-running)]' : 'bg-[var(--status-danger)]'
              }`}
            />
            <span className="font-medium">
              {daemonStatus.connected ? t('app.daemon.online') : t('app.daemon.offline')}
            </span>
          </div>
          <div className="mt-1 truncate font-mono text-[11px] text-[var(--text-muted)]">
            {defaultKernel ? `[${defaultKernel.track}] ${defaultKernel.version}` : 'No kernel'}
          </div>
        </div>
      </aside>

      {/* 主内容区 */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-12 shrink-0 items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-5">
          <div className="flex items-center gap-3 text-xs text-[var(--text-secondary)]">
            <span className="font-semibold text-[var(--text-primary)]">SPECTRA</span>
            {daemonStatus.emergencyStopped && (
              <span className="inline-flex items-center gap-1 rounded bg-[var(--status-danger)] px-2 py-0.5 text-white">
                <OctagonAlert className="h-3.5 w-3.5" />
                {t('app.emergency.active')}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={cycleTheme}
              className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1 text-xs hover:bg-[var(--bg-hover)]"
            >
              {theme === 'dark' ? (
                <Moon className="h-3.5 w-3.5" />
              ) : theme === 'light' ? (
                <Sun className="h-3.5 w-3.5" />
              ) : (
                <Monitor className="h-3.5 w-3.5" />
              )}
              <span>{t(`app.theme.${theme}`)}</span>
            </button>
            <button
              type="button"
              onClick={() => setLocale(locale === 'zh-CN' ? 'en-US' : 'zh-CN')}
              className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1 text-xs hover:bg-[var(--bg-hover)]"
            >
              <Globe className="h-3.5 w-3.5" />
              <span>{locale === 'zh-CN' ? 'EN' : '中文'}</span>
            </button>
          </div>
        </header>

        <main className="min-h-0 flex-1 overflow-auto p-5">
          {activePage === 'profiles' && <ProfilesPage />}
          {activePage === 'trash' && <TrashPage />}
          {activePage === 'extensions' && <ExtensionsPage />}
          {activePage === 'kernels' && <KernelsPage />}
          {activePage === 'automation' && <AutomationPage />}
          {activePage === 'scheduler' && <SchedulerPage />}
          {activePage === 'mcp' && <McpPage />}
          {activePage === 'sync' && <SyncPage />}
        </main>
      </div>

      <ToastHost />
      <ConfirmDialog />
      <HitlModal />
    </div>
  )
}
