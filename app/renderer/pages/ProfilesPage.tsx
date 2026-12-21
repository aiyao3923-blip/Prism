import { type ColumnDef, flexRender, getCoreRowModel, useReactTable } from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual'
import { Pencil, Play, Plus, RefreshCw, Search, ShieldCheck, Square, Star, Trash2 } from 'lucide-react'
import { memo, useCallback, useMemo, useRef, useState } from 'react'
import { IPC_CHANNELS, type ProfileRecord } from '../../shared/ipc-contracts'
import { BatchActionBar } from '../components/BatchActionBar'
import { ProfileDrawer } from '../components/ProfileDrawer'
import { type I18nKey, useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'
import { useMetricsStore } from '../store/useMetricsStore'

function formatRate(bps: number): string {
  if (!bps || bps <= 0) return '0 B/s'
  if (bps < 1024) return `${bps} B/s`
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`
}

// 仅订阅自身 profileId 的格式化流速字符串（React.memo + 原始值比较，未变化零重绘）
const LiveRateCell = memo(function LiveRateCell({ profileId }: { profileId: string }) {
  const label = useMetricsStore((s) => {
    const m = s.liveMetrics[profileId]
    return m ? `↓${formatRate(m.rxBps)} ↑${formatRate(m.txBps)}` : ''
  })
  if (!label) return <span className="font-mono text-xs text-[var(--text-muted)]">-</span>
  return <span className="font-mono text-xs text-[var(--text-secondary)]">{label}</span>
})

const ProfileVirtualRow = memo(function ProfileVirtualRow({
  profile,
  selected,
  busy,
  size,
  start,
  t,
  onToggleSelect,
  onToggleFavorite,
  onAction,
  onEdit,
  onConfirmDelete,
}: {
  profile: ProfileRecord
  selected: boolean
  busy: boolean
  size: number
  start: number
  t: (key: I18nKey) => string
  onToggleSelect: (id: string) => void
  onToggleFavorite: (profile: ProfileRecord) => void
  onAction: (profile: ProfileRecord, kind: 'launch' | 'close' | 'proxyCheck' | 'delete') => void
  onEdit: (profile: ProfileRecord) => void
  onConfirmDelete: (profile: ProfileRecord) => void
}) {
  const running = Boolean(profile.running || profile.runtimeState === 'running')
  const track = profile.kernelTrack
  return (
    <div
      style={{
        position: 'absolute',
        top: 0,
        left: 0,
        width: '100%',
        height: `${size}px`,
        transform: `translate3d(0, ${start}px, 0)`,
        contain: 'layout style paint',
      }}
      className="flex items-center border-b border-[var(--border-subtle)] px-3 text-sm hover:bg-[var(--bg-hover)]"
    >
      <div style={{ width: 38, flexShrink: 0 }} className="px-1.5">
        <input type="checkbox" checked={selected} onChange={() => onToggleSelect(profile.id)} />
      </div>
      <div style={{ width: 56, flexShrink: 0 }} className="px-1.5">
        <span className="font-mono text-xs text-[var(--text-muted)]">#{profile.serialNumber}</span>
      </div>
      <div style={{ width: 210, flexShrink: 0 }} className="px-1.5">
        <div className="flex items-center gap-2 truncate">
          <button
            type="button"
            onClick={() => onToggleFavorite(profile)}
            className="text-[var(--text-muted)] hover:text-[var(--status-warning)]"
          >
            <Star
              className={`h-3.5 w-3.5 ${profile.favorite ? 'fill-[var(--status-warning)] text-[var(--status-warning)]' : ''}`}
            />
          </button>
          <span className="truncate font-medium text-[var(--text-primary)]">{profile.name}</span>
        </div>
      </div>
      <div style={{ width: 110, flexShrink: 0 }} className="px-1.5">
        <span className="rounded bg-[var(--bg-elevated)] px-2 py-0.5 text-xs text-[var(--text-secondary)]">
          {profile.groupName || '-'}
        </span>
      </div>
      <div style={{ width: 136, flexShrink: 0 }} className="px-1.5">
        {!track ? (
          <span className="text-xs text-[var(--text-muted)]">-</span>
        ) : (
          <span
            className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium ${
              track === 'K0'
                ? 'bg-[var(--status-running)]/15 text-[var(--status-running)]'
                : 'bg-[var(--status-warning)]/15 text-[var(--status-warning)]'
            }`}
          >
            {track === 'K0' ? t('profiles.track.k0') : t('profiles.track.k1')}
          </span>
        )}
      </div>
      <div style={{ width: 170, flexShrink: 0 }} className="px-1.5">
        <span className="font-mono text-xs text-[var(--text-secondary)]">
          {profile.proxyType === 'direct'
            ? 'direct'
            : `${profile.proxyType}://${profile.proxyHost}:${profile.proxyPort ?? ''}`}
        </span>
      </div>
      <div style={{ width: 150, flexShrink: 0 }} className="px-1.5">
        <LiveRateCell profileId={profile.id} />
      </div>
      <div style={{ width: 92, flexShrink: 0 }} className="px-1.5">
        <span
          className={`inline-flex items-center gap-1.5 text-xs font-medium ${
            running ? 'text-[var(--status-running)]' : 'text-[var(--text-muted)]'
          }`}
        >
          <span
            className={`h-2 w-2 rounded-full ${running ? 'bg-[var(--status-running)]' : 'bg-[var(--text-muted)]'}`}
          />
          {running ? t('common.running') : t('common.stopped')}
        </span>
      </div>
      <div style={{ width: 146, flexShrink: 0 }} className="px-1.5">
        <div className="flex items-center gap-1">
          <button
            type="button"
            disabled={busy}
            onClick={() => onAction(profile, running ? 'close' : 'launch')}
            className="rounded border border-[var(--border-strong)] px-2 py-1 text-xs hover:bg-[var(--bg-hover)] disabled:opacity-50"
            title={running ? t('common.stop') : t('common.launch')}
          >
            {running ? (
              <Square className="h-3.5 w-3.5" />
            ) : (
              <Play className="h-3.5 w-3.5 text-[var(--status-running)]" />
            )}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => onAction(profile, 'proxyCheck')}
            className="rounded border border-[var(--border-strong)] p-1 hover:bg-[var(--bg-hover)]"
            title={t('profiles.proxyCheck')}
          >
            <ShieldCheck className="h-3.5 w-3.5 text-[var(--accent)]" />
          </button>
          <button
            type="button"
            onClick={() => onEdit(profile)}
            className="rounded border border-[var(--border-strong)] p-1 hover:bg-[var(--bg-hover)]"
            title={t('common.edit')}
          >
            <Pencil className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onConfirmDelete(profile)}
            className="rounded border border-[var(--border-strong)] p-1 text-[var(--status-danger)] hover:bg-[var(--bg-hover)]"
            title={t('common.delete')}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </div>
  )
})

export function ProfilesPage() {
  const { t } = useI18n()
  const profiles = useAppStore((s) => s.profiles)
  const filters = useAppStore((s) => s.filters)
  const setFilter = useAppStore((s) => s.setFilter)
  const selectedIds = useAppStore((s) => s.selectedIds)
  const toggleSelectId = useAppStore((s) => s.toggleSelectId)
  const setSelectedIds = useAppStore((s) => s.setSelectedIds)
  const refreshProfiles = useAppStore((s) => s.refreshProfiles)
  const pushToast = useAppStore((s) => s.pushToast)
  const openConfirm = useAppStore((s) => s.openConfirm)

  const [drawerOpen, setDrawerOpen] = useState(false)
  const [editing, setEditing] = useState<ProfileRecord | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)
  const tableContainerRef = useRef<HTMLDivElement>(null)

  const groups = useMemo(() => {
    const set = new Set<string>()
    for (const p of profiles) {
      if (p.groupName) set.add(p.groupName)
    }
    return [...set].sort()
  }, [profiles])

  const filtered = useMemo(() => {
    const q = filters.search.trim().toLowerCase()
    const list = profiles.filter((p) => {
      if (filters.favoriteOnly && !p.favorite) return false
      if (filters.group && p.groupName !== filters.group) return false
      const isRun = Boolean(p.running || p.runtimeState === 'running')
      if (filters.status === 'running' && !isRun) return false
      if (filters.status === 'stopped' && isRun) return false
      if (!q) return true
      return (
        p.name.toLowerCase().includes(q) ||
        p.groupName.toLowerCase().includes(q) ||
        p.proxyHost.toLowerCase().includes(q) ||
        (p.tags ?? []).some((tag) => tag.toLowerCase().includes(q))
      )
    })
    return [...list].sort((a, b) => {
      if (filters.sortBy === 'serial') return a.serialNumber - b.serialNumber
      if (filters.sortBy === 'name') return a.name.localeCompare(b.name)
      return b.updatedAt.localeCompare(a.updatedAt)
    })
  }, [profiles, filters])

  const toggleFavorite = useCallback(
    async (profile: ProfileRecord) => {
      const res = await invokeIpc(IPC_CHANNELS.PROFILES_UPDATE, {
        id: profile.id,
        patch: { favorite: !profile.favorite },
      })
      if (!res.ok) pushToast({ level: 'error', title: profile.name, message: res.message })
      else await refreshProfiles()
    },
    [pushToast, refreshProfiles],
  )

  const runAction = useCallback(
    async (profile: ProfileRecord, kind: 'launch' | 'close' | 'proxyCheck' | 'delete') => {
      setBusyId(profile.id)
      try {
        const ch =
          kind === 'launch'
            ? IPC_CHANNELS.PROFILES_LAUNCH
            : kind === 'close'
              ? IPC_CHANNELS.PROFILES_CLOSE
              : kind === 'proxyCheck'
                ? IPC_CHANNELS.PROFILES_PROXY_CHECK
                : IPC_CHANNELS.PROFILES_DELETE
        const res = await invokeIpc<Record<string, unknown>>(ch, { id: profile.id })
        if (!res.ok) {
          pushToast({ level: 'error', title: profile.name, message: res.message })
        } else {
          pushToast({
            level: 'success',
            title: profile.name,
            message: kind === 'proxyCheck' ? JSON.stringify(res.data).slice(0, 140) : `${kind} OK`,
          })
          await refreshProfiles()
        }
      } finally {
        setBusyId(null)
      }
    },
    [pushToast, refreshProfiles],
  )

  const allSelected = filtered.length > 0 && filtered.every((p) => selectedIds.includes(p.id))

  const columns = useMemo<ColumnDef<ProfileRecord>[]>(
    () => [
      {
        id: 'select',
        header: () => (
          <input
            type="checkbox"
            checked={allSelected}
            onChange={(e) => setSelectedIds(e.target.checked ? filtered.map((p) => p.id) : [])}
          />
        ),
        cell: ({ row }) => (
          <input
            type="checkbox"
            checked={selectedIds.includes(row.original.id)}
            onChange={() => toggleSelectId(row.original.id)}
          />
        ),
        size: 38,
      },
      {
        accessorKey: 'serialNumber',
        header: t('profiles.col.serial'),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-[var(--text-muted)]">#{row.original.serialNumber}</span>
        ),
        size: 56,
      },
      {
        accessorKey: 'name',
        header: t('profiles.col.name'),
        cell: ({ row }) => (
          <div className="flex items-center gap-2 truncate">
            <button
              type="button"
              onClick={() => void toggleFavorite(row.original)}
              className="text-[var(--text-muted)] hover:text-[var(--status-warning)]"
            >
              <Star
                className={`h-3.5 w-3.5 ${row.original.favorite ? 'fill-[var(--status-warning)] text-[var(--status-warning)]' : ''}`}
              />
            </button>
            <span className="truncate font-medium text-[var(--text-primary)]">{row.original.name}</span>
          </div>
        ),
        size: 210,
      },
      {
        accessorKey: 'groupName',
        header: t('profiles.col.group'),
        cell: ({ row }) => (
          <span className="rounded bg-[var(--bg-elevated)] px-2 py-0.5 text-xs text-[var(--text-secondary)]">
            {row.original.groupName || '-'}
          </span>
        ),
        size: 110,
      },
      {
        id: 'kernel',
        header: t('profiles.col.kernel'),
        cell: ({ row }) => {
          const isK0 = row.original.kernelTrack === 'K0'
          return (
            <span
              className={`rounded px-2 py-0.5 text-xs font-medium ${
                isK0
                  ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                  : 'bg-[var(--bg-elevated)] text-[var(--text-secondary)]'
              }`}
            >
              {isK0 ? t('profiles.track.k0') : t('profiles.track.k1')}
            </span>
          )
        },
        size: 130,
      },
      {
        id: 'proxy',
        header: t('profiles.col.proxy'),
        cell: ({ row }) => (
          <span className="truncate font-mono text-xs text-[var(--text-secondary)]">
            {row.original.proxyType === 'direct'
              ? 'direct'
              : `${row.original.proxyType}://${row.original.proxyHost}:${row.original.proxyPort ?? ''}`}
          </span>
        ),
        size: 180,
      },
      {
        id: 'rate',
        header: t('profiles.col.rate'),
        cell: ({ row }) => <LiveRateCell profileId={row.original.id} />,
        size: 140,
      },
      {
        id: 'status',
        header: t('profiles.col.status'),
        cell: ({ row }) => {
          const running = Boolean(row.original.running || row.original.runtimeState === 'running')
          return (
            <span className="inline-flex items-center gap-1.5 text-xs">
              <span
                className={`h-2 w-2 rounded-full ${
                  running ? 'bg-[var(--status-running)]' : 'bg-[var(--status-stopped)]'
                }`}
              />
              {running ? t('common.running') : t('common.stopped')}
            </span>
          )
        },
        size: 86,
      },
      {
        id: 'actions',
        header: t('common.actions'),
        cell: ({ row }) => {
          const p = row.original
          const running = Boolean(p.running || p.runtimeState === 'running')
          const busy = busyId === p.id
          return (
            <div className="flex items-center gap-1">
              <button
                type="button"
                disabled={busy}
                onClick={() => void runAction(p, running ? 'close' : 'launch')}
                className="rounded border border-[var(--border-strong)] px-2 py-1 text-xs hover:bg-[var(--bg-hover)] disabled:opacity-50"
                title={running ? t('common.stop') : t('common.launch')}
              >
                {running ? (
                  <Square className="h-3.5 w-3.5" />
                ) : (
                  <Play className="h-3.5 w-3.5 text-[var(--status-running)]" />
                )}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void runAction(p, 'proxyCheck')}
                className="rounded border border-[var(--border-strong)] p-1 hover:bg-[var(--bg-hover)]"
                title={t('profiles.proxyCheck')}
              >
                <ShieldCheck className="h-3.5 w-3.5 text-[var(--accent)]" />
              </button>
              <button
                type="button"
                onClick={() => {
                  setEditing(p)
                  setDrawerOpen(true)
                }}
                className="rounded border border-[var(--border-strong)] p-1 hover:bg-[var(--bg-hover)]"
                title={t('common.edit')}
              >
                <Pencil className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() =>
                  openConfirm({
                    title: t('common.delete'),
                    description: p.name,
                    danger: true,
                    onConfirm: () => runAction(p, 'delete'),
                  })
                }
                className="rounded border border-[var(--border-strong)] p-1 text-[var(--status-danger)] hover:bg-[var(--bg-hover)]"
                title={t('common.delete')}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          )
        },
        size: 146,
      },
    ],
    [
      allSelected,
      busyId,
      filtered,
      openConfirm,
      runAction,
      selectedIds,
      setSelectedIds,
      t,
      toggleFavorite,
      toggleSelectId,
    ],
  )

  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds])

  const handleEdit = useCallback((profile: ProfileRecord) => {
    setEditing(profile)
    setDrawerOpen(true)
  }, [])

  const handleConfirmDelete = useCallback(
    (profile: ProfileRecord) => {
      openConfirm({
        title: t('common.delete'),
        description: profile.name,
        danger: true,
        onConfirm: () => runAction(profile, 'delete'),
      })
    },
    [openConfirm, runAction, t],
  )

  const handleToggleFavorite = useCallback(
    (profile: ProfileRecord) => {
      void toggleFavorite(profile)
    },
    [toggleFavorite],
  )

  const handleAction = useCallback(
    (profile: ProfileRecord, kind: 'launch' | 'close' | 'proxyCheck' | 'delete') => {
      void runAction(profile, kind)
    },
    [runAction],
  )

  const table = useReactTable({
    data: filtered,
    columns,
    getCoreRowModel: getCoreRowModel(),
  })

  const rows = table.getRowModel().rows
  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => tableContainerRef.current,
    estimateSize: () => 48,
    overscan: 4,
  })

  return (
    <div className="flex h-full flex-col">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[var(--text-primary)]">{t('profiles.title')}</h1>
          <p className="text-xs text-[var(--text-secondary)]">{t('profiles.subtitle')}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void refreshProfiles()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-1.5 text-sm hover:bg-[var(--bg-hover)]"
          >
            <RefreshCw className="h-4 w-4" />
            {t('common.refresh')}
          </button>
          <button
            type="button"
            onClick={() => {
              setEditing(null)
              setDrawerOpen(true)
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--accent)] px-3.5 py-1.5 text-sm font-medium text-white"
          >
            <Plus className="h-4 w-4" />
            {t('profiles.new')}
          </button>
        </div>
      </div>

      {/* 真实可用筛选栏（零死按钮） */}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative min-w-60 flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-[var(--text-muted)]" />
          <input
            value={filters.search}
            onChange={(e) => setFilter('search', e.target.value)}
            placeholder={t('common.searchPlaceholder')}
            className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] py-1.5 pl-8 pr-3 text-sm"
          />
        </div>
        <button
          type="button"
          onClick={() => setFilter('favoriteOnly', !filters.favoriteOnly)}
          className={`inline-flex items-center gap-1 rounded-lg border px-3 py-1.5 text-xs ${
            filters.favoriteOnly
              ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
              : 'border-[var(--border-strong)] bg-[var(--bg-surface)]'
          }`}
        >
          <Star className="h-3.5 w-3.5" />
          {t('common.favorite')}
        </button>
        <select
          value={filters.group}
          onChange={(e) => setFilter('group', e.target.value)}
          className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs"
        >
          <option value="">
            {t('common.all')} ({groups.length})
          </option>
          {groups.map((g) => (
            <option key={g} value={g}>
              {g}
            </option>
          ))}
        </select>
        <select
          value={filters.status}
          onChange={(e) => setFilter('status', e.target.value as 'all' | 'running' | 'stopped')}
          className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs"
        >
          <option value="all">{t('common.all')}</option>
          <option value="running">{t('common.running')}</option>
          <option value="stopped">{t('common.stopped')}</option>
        </select>
        <select
          value={filters.sortBy}
          onChange={(e) => setFilter('sortBy', e.target.value as 'updated' | 'serial' | 'name')}
          className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs"
        >
          <option value="updated">{t('profiles.sort.updated')}</option>
          <option value="serial">{t('profiles.sort.serial')}</option>
          <option value="name">{t('profiles.sort.name')}</option>
        </select>
      </div>

      <BatchActionBar />

      <div
        ref={tableContainerRef}
        className="flex-1 overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]"
      >
        <div className="sticky top-0 z-10 flex border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2.5 text-xs font-semibold text-[var(--text-secondary)]">
          {table.getHeaderGroups()[0]?.headers.map((header) => (
            <div key={header.id} style={{ width: header.getSize(), flexShrink: 0 }} className="px-1.5">
              {flexRender(header.column.columnDef.header, header.getContext())}
            </div>
          ))}
        </div>
        {rows.length === 0 ? (
          <div className="p-10 text-center text-sm text-[var(--text-muted)]">{t('common.empty')}</div>
        ) : (
          <div style={{ height: `${rowVirtualizer.getTotalSize()}px`, position: 'relative' }}>
            {rowVirtualizer.getVirtualItems().map((vRow) => {
              const row = rows[vRow.index]
              if (!row) return null
              const profile = row.original
              return (
                <ProfileVirtualRow
                  key={profile.id}
                  profile={profile}
                  selected={selectedSet.has(profile.id)}
                  busy={busyId === profile.id}
                  size={vRow.size}
                  start={vRow.start}
                  t={t}
                  onToggleSelect={toggleSelectId}
                  onToggleFavorite={handleToggleFavorite}
                  onAction={handleAction}
                  onEdit={handleEdit}
                  onConfirmDelete={handleConfirmDelete}
                />
              )
            })}
          </div>
        )}
      </div>

      <ProfileDrawer open={drawerOpen} editing={editing} onClose={() => setDrawerOpen(false)} />
    </div>
  )
}
