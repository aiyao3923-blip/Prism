import { Cpu, Download, Star, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

export function KernelsPage() {
  const { t } = useI18n()
  const kernels = useAppStore((s) => s.kernels)
  const refreshKernels = useAppStore((s) => s.refreshKernels)
  const pushToast = useAppStore((s) => s.pushToast)
  const openConfirm = useAppStore((s) => s.openConfirm)
  const [pathInput, setPathInput] = useState('')
  const [remoteSummary, setRemoteSummary] = useState<string>('')
  const [busy, setBusy] = useState(false)

  const installLocal = async () => {
    if (!pathInput.trim()) return
    setBusy(true)
    try {
      const val = pathInput.trim()
      const payload = val.toLowerCase().endsWith('.zip') ? { archivePath: val } : { dirPath: val }
      const res = await invokeIpc(IPC_CHANNELS.KERNELS_INSTALL, payload)
      if (!res.ok) pushToast({ level: 'error', title: t('kernels.install'), message: res.message })
      else {
        pushToast({ level: 'success', title: t('kernels.install'), message: val })
        setPathInput('')
        await refreshKernels()
      }
    } finally {
      setBusy(false)
    }
  }

  const fetchRemote = async () => {
    setBusy(true)
    try {
      const res = await invokeIpc<{ releases?: unknown[]; offline?: boolean }>(
        IPC_CHANNELS.KERNELS_REMOTE,
        {},
      )
      if (!res.ok) pushToast({ level: 'error', title: t('kernels.fetchRemote'), message: res.message })
      else
        setRemoteSummary(`Releases: ${res.data.releases?.length ?? 0} (offline=${Boolean(res.data.offline)})`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold">{t('kernels.title')}</h1>
          <p className="text-xs text-[var(--text-secondary)]">{t('kernels.subtitle')}</p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void fetchRemote()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-1.5 text-sm hover:bg-[var(--bg-hover)]"
        >
          <Download className="h-4 w-4" />
          {t('kernels.fetchRemote')}
        </button>
      </div>

      {remoteSummary && (
        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2 text-xs">
          {remoteSummary}
        </div>
      )}

      <div className="flex gap-2">
        <input
          value={pathInput}
          onChange={(e) => setPathInput(e.target.value)}
          placeholder={t('kernels.installArchivePlaceholder')}
          className="flex-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-2 text-sm"
        />
        <button
          type="button"
          disabled={busy}
          onClick={() => void installLocal()}
          className="rounded-lg bg-[var(--accent)] px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
        >
          {t('kernels.install')}
        </button>
      </div>

      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] divide-y divide-[var(--border-subtle)]">
        {kernels.length === 0 ? (
          <div className="p-10 text-center text-sm text-[var(--text-muted)]">{t('common.empty')}</div>
        ) : (
          kernels.map((k) => (
            <div key={k.id} className="flex items-center justify-between px-4 py-3 text-sm">
              <div className="flex items-center gap-3">
                <Cpu className="h-4 w-4 text-[var(--accent)]" />
                <div>
                  <div className="flex items-center gap-2 font-medium">
                    <span>{k.id}</span>
                    <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-xs">
                      {k.track === 'K0' ? t('profiles.track.k0') : t('profiles.track.k1')}
                    </span>
                    {k.isDefault && (
                      <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-xs text-[var(--accent)]">
                        {t('kernels.defaultBadge')}
                      </span>
                    )}
                  </div>
                  <div className="font-mono text-xs text-[var(--text-muted)]">
                    v{k.version} · ext={k.extensionLoadMode} · {k.executablePath}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {k.track === 'K0' && !k.isDefault && (
                  <button
                    type="button"
                    onClick={async () => {
                      const res = await invokeIpc(IPC_CHANNELS.KERNELS_SET_DEFAULT, { id: k.id })
                      if (!res.ok) pushToast({ level: 'error', title: k.id, message: res.message })
                      else await refreshKernels()
                    }}
                    className="inline-flex items-center gap-1 rounded border border-[var(--border-strong)] px-2.5 py-1 text-xs hover:bg-[var(--bg-hover)]"
                  >
                    <Star className="h-3.5 w-3.5" />
                    {t('kernels.setDefault')}
                  </button>
                )}
                {k.track === 'K0' && (
                  <button
                    type="button"
                    onClick={() =>
                      openConfirm({
                        title: t('kernels.uninstall'),
                        description: k.id,
                        danger: true,
                        onConfirm: async () => {
                          const res = await invokeIpc(IPC_CHANNELS.KERNELS_UNINSTALL, { id: k.id })
                          if (!res.ok) pushToast({ level: 'error', title: k.id, message: res.message })
                          else await refreshKernels()
                        },
                      })
                    }
                    className="rounded border border-[var(--border-strong)] p-1 text-[var(--status-danger)] hover:bg-[var(--bg-hover)]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
