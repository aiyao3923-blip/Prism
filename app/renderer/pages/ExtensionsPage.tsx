import { Puzzle, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

export function ExtensionsPage() {
  const { t } = useI18n()
  const extensions = useAppStore((s) => s.extensions)
  const refreshExtensions = useAppStore((s) => s.refreshExtensions)
  const pushToast = useAppStore((s) => s.pushToast)
  const openConfirm = useAppStore((s) => s.openConfirm)
  const [sourcePath, setSourcePath] = useState('')
  const [busy, setBusy] = useState(false)

  const install = async () => {
    if (!sourcePath.trim()) return
    setBusy(true)
    try {
      const res = await invokeIpc(IPC_CHANNELS.EXTENSIONS_INSTALL, { sourcePath: sourcePath.trim() })
      if (!res.ok) pushToast({ level: 'error', title: t('extensions.install'), message: res.message })
      else {
        pushToast({ level: 'success', title: t('extensions.install'), message: sourcePath.trim() })
        setSourcePath('')
        await refreshExtensions()
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">{t('extensions.title')}</h1>
        <p className="text-xs text-[var(--text-secondary)]">{t('extensions.subtitle')}</p>
      </div>
      <div className="rounded-lg border border-[var(--status-warning)] bg-[var(--bg-elevated)] px-3.5 py-2 text-xs text-[var(--text-secondary)]">
        {t('extensions.crxNotice')}
      </div>
      <div className="flex gap-2">
        <input
          value={sourcePath}
          onChange={(e) => setSourcePath(e.target.value)}
          placeholder={t('extensions.installPlaceholder')}
          className="flex-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-2 text-sm"
        />
        <button
          type="button"
          disabled={busy}
          onClick={() => void install()}
          className="rounded-lg bg-[var(--accent)] px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
        >
          {t('extensions.install')}
        </button>
      </div>
      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] divide-y divide-[var(--border-subtle)]">
        {extensions.length === 0 ? (
          <div className="p-10 text-center text-sm text-[var(--text-muted)]">{t('common.empty')}</div>
        ) : (
          extensions.map((ext) => (
            <div key={ext.id} className="flex items-center justify-between px-4 py-3 text-sm">
              <div className="flex items-center gap-2.5">
                <Puzzle className="h-4 w-4 text-[var(--accent)]" />
                <div>
                  <div className="font-medium">
                    {ext.name}{' '}
                    <span className="text-xs text-[var(--text-muted)]">
                      v{ext.version} (MV{ext.manifestVersion})
                    </span>
                  </div>
                  <div className="font-mono text-xs text-[var(--text-muted)]">{ext.sourcePath}</div>
                </div>
              </div>
              <button
                type="button"
                onClick={() =>
                  openConfirm({
                    title: t('common.delete'),
                    description: ext.name,
                    danger: true,
                    onConfirm: async () => {
                      const res = await invokeIpc(IPC_CHANNELS.EXTENSIONS_REMOVE, { id: ext.id, force: true })
                      if (!res.ok) pushToast({ level: 'error', title: ext.name, message: res.message })
                      else await refreshExtensions()
                    },
                  })
                }
                className="rounded border border-[var(--border-strong)] p-1.5 text-[var(--status-danger)] hover:bg-[var(--bg-hover)]"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
