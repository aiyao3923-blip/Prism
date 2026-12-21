import { Layers, LayoutGrid, Play, Square } from 'lucide-react'
import { useState } from 'react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

export function SyncPage() {
  const { t } = useI18n()
  const profiles = useAppStore((s) => s.profiles)
  const syncStatus = useAppStore((s) => s.syncStatus)
  const refreshSync = useAppStore((s) => s.refreshSync)
  const pushToast = useAppStore((s) => s.pushToast)

  const [masterId, setMasterId] = useState('')
  const [followerIds, setFollowerIds] = useState<string[]>([])
  const [delayMaxMs, setDelayMaxMs] = useState(80)

  const running = Boolean(syncStatus?.running)

  const toggleFollower = (id: string) => {
    setFollowerIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const startSync = async () => {
    const mId = masterId || profiles[0]?.id
    if (!mId || followerIds.length === 0) return
    const res = await invokeIpc(IPC_CHANNELS.SYNC_START, {
      masterProfileId: mId,
      followerProfileIds: followerIds,
      settings: { delayMinMs: 0, delayMaxMs },
    })
    if (!res.ok) pushToast({ level: 'error', title: t('sync.start'), message: res.message })
    else await refreshSync()
  }

  const stopSync = async () => {
    await invokeIpc(IPC_CHANNELS.SYNC_STOP)
    await refreshSync()
  }

  const tile = async () => {
    const ids = [masterId || profiles[0]?.id, ...followerIds].filter(Boolean) as string[]
    if (ids.length === 0) return
    const res = await invokeIpc(IPC_CHANNELS.SYNC_LAYOUT, { action: 'tile', profileIds: ids, layout: 'grid' })
    if (!res.ok) pushToast({ level: 'error', title: t('sync.tile'), message: res.message })
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">{t('sync.title')}</h1>
        <p className="text-xs text-[var(--text-secondary)]">{t('sync.subtitle')}</p>
      </div>

      <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3.5 py-2 text-xs text-[var(--text-secondary)]">
        {t('sync.navNotice')}
      </div>

      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-3 text-sm">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <label className="block">
            <span className="text-xs text-[var(--text-secondary)]">{t('sync.master')}</span>
            <select
              value={masterId}
              onChange={(e) => setMasterId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5"
            >
              {profiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            <span className="text-xs text-[var(--text-secondary)]">Jitter Max ({delayMaxMs}ms)</span>
            <input
              type="range"
              min={0}
              max={300}
              value={delayMaxMs}
              onChange={(e) => setDelayMaxMs(Number(e.target.value))}
              className="mt-2 w-full"
            />
          </label>
        </div>

        <div>
          <div className="mb-1 text-xs text-[var(--text-secondary)]">{t('sync.followers')}</div>
          <div className="flex flex-wrap gap-2">
            {profiles.map((p) => (
              <label
                key={p.id}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1 text-xs"
              >
                <input
                  type="checkbox"
                  checked={followerIds.includes(p.id)}
                  onChange={() => toggleFollower(p.id)}
                />
                <span>{p.name}</span>
              </label>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap gap-2 pt-2">
          {running ? (
            <button
              type="button"
              onClick={() => void stopSync()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--status-danger)] px-3.5 py-1.5 text-sm font-medium text-white"
            >
              <Square className="h-4 w-4" />
              {t('sync.stop')}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void startSync()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--accent)] px-3.5 py-1.5 text-sm font-medium text-white"
            >
              <Play className="h-4 w-4" />
              {t('sync.start')}
            </button>
          )}
          <button
            type="button"
            onClick={() => void tile()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] px-3 py-1.5 text-sm hover:bg-[var(--bg-hover)]"
          >
            <LayoutGrid className="h-4 w-4" />
            {t('sync.tile')}
          </button>
          <button
            type="button"
            onClick={() =>
              void invokeIpc(IPC_CHANNELS.SYNC_TABS, {
                action: 'same_tabs',
                masterProfileId: masterId || profiles[0]?.id,
                followerProfileIds: followerIds,
              })
            }
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] px-3 py-1.5 text-sm hover:bg-[var(--bg-hover)]"
          >
            <Layers className="h-4 w-4" />
            {t('sync.sameTabs')}
          </button>
        </div>
      </div>
    </div>
  )
}
