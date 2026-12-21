import { FolderInput, Play, Square, Trash2, X } from 'lucide-react'
import { useState } from 'react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

export function BatchActionBar() {
  const { t } = useI18n()
  const selectedIds = useAppStore((s) => s.selectedIds)
  const setSelectedIds = useAppStore((s) => s.setSelectedIds)
  const refreshProfiles = useAppStore((s) => s.refreshProfiles)
  const pushToast = useAppStore((s) => s.pushToast)
  const openConfirm = useAppStore((s) => s.openConfirm)
  const [groupInput, setGroupInput] = useState('')
  const [busy, setBusy] = useState(false)

  if (selectedIds.length === 0) return null

  const runBatch = async (action: 'launch' | 'close' | 'delete' | 'group', groupName?: string) => {
    setBusy(true)
    try {
      const res = await invokeIpc<{ total: number; succeeded: number; failed: number }>(
        IPC_CHANNELS.PROFILES_BATCH_ACTION,
        { action, ids: selectedIds, groupName },
      )
      if (!res.ok) {
        pushToast({ level: 'error', title: action, message: res.message })
      } else {
        pushToast({
          level: res.data.failed > 0 ? 'warning' : 'success',
          title: action,
          message: `${res.data.succeeded}/${res.data.total} succeeded`,
        })
        setSelectedIds([])
        await refreshProfiles()
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-sm">
      <span className="font-medium text-[var(--text-primary)]">
        {t('profiles.batch.selected', { count: selectedIds.length })}
      </span>
      <button
        type="button"
        disabled={busy}
        onClick={() => void runBatch('launch')}
        className="inline-flex items-center gap-1 rounded-md bg-[var(--bg-surface)] px-2.5 py-1 text-xs font-medium hover:bg-[var(--bg-hover)]"
      >
        <Play className="h-3.5 w-3.5 text-[var(--status-running)]" />
        {t('profiles.batch.launch')}
      </button>
      <button
        type="button"
        disabled={busy}
        onClick={() => void runBatch('close')}
        className="inline-flex items-center gap-1 rounded-md bg-[var(--bg-surface)] px-2.5 py-1 text-xs font-medium hover:bg-[var(--bg-hover)]"
      >
        <Square className="h-3.5 w-3.5 text-[var(--status-stopped)]" />
        {t('profiles.batch.close')}
      </button>
      <div className="inline-flex items-center gap-1">
        <input
          value={groupInput}
          onChange={(e) => setGroupInput(e.target.value)}
          placeholder={t('profiles.col.group')}
          className="w-28 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 py-1 text-xs"
        />
        <button
          type="button"
          disabled={busy}
          onClick={() => void runBatch('group', groupInput.trim())}
          className="inline-flex items-center gap-1 rounded-md bg-[var(--bg-surface)] px-2.5 py-1 text-xs font-medium hover:bg-[var(--bg-hover)]"
        >
          <FolderInput className="h-3.5 w-3.5" />
          {t('profiles.batch.group')}
        </button>
      </div>
      <button
        type="button"
        disabled={busy}
        onClick={() =>
          openConfirm({
            title: t('profiles.batch.delete'),
            description: t('profiles.batch.selected', { count: selectedIds.length }),
            danger: true,
            onConfirm: () => runBatch('delete'),
          })
        }
        className="inline-flex items-center gap-1 rounded-md bg-[var(--bg-surface)] px-2.5 py-1 text-xs font-medium text-[var(--status-danger)] hover:bg-[var(--bg-hover)]"
      >
        <Trash2 className="h-3.5 w-3.5" />
        {t('profiles.batch.delete')}
      </button>
      <button
        type="button"
        onClick={() => setSelectedIds([])}
        className="ml-auto rounded p-1 text-[var(--text-secondary)] hover:bg-[var(--bg-surface)]"
      >
        <X className="h-4 w-4" />
      </button>
    </div>
  )
}
