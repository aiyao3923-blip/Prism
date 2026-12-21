import { RotateCcw, Trash2 } from 'lucide-react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

export function TrashPage() {
  const { t } = useI18n()
  const trash = useAppStore((s) => s.trash)
  const refreshProfiles = useAppStore((s) => s.refreshProfiles)
  const pushToast = useAppStore((s) => s.pushToast)
  const openConfirm = useAppStore((s) => s.openConfirm)

  const restore = async (id: string) => {
    const res = await invokeIpc(IPC_CHANNELS.PROFILES_RESTORE, { id })
    if (!res.ok) pushToast({ level: 'error', title: t('trash.restore'), message: res.message })
    else {
      pushToast({ level: 'success', title: t('trash.restore'), message: id })
      await refreshProfiles()
    }
  }

  const purge = async (id: string) => {
    const res = await invokeIpc(IPC_CHANNELS.PROFILES_PURGE, { id })
    if (!res.ok) pushToast({ level: 'error', title: t('trash.purge'), message: res.message })
    else {
      pushToast({ level: 'success', title: t('trash.purge'), message: id })
      await refreshProfiles()
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">{t('trash.title')}</h1>
        <p className="text-xs text-[var(--text-secondary)]">{t('trash.subtitle')}</p>
      </div>
      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        {trash.length === 0 ? (
          <div className="p-10 text-center text-sm text-[var(--text-muted)]">{t('common.empty')}</div>
        ) : (
          <div className="divide-y divide-[var(--border-subtle)]">
            {trash.map((item) => (
              <div key={item.id} className="flex items-center justify-between px-4 py-3 text-sm">
                <div>
                  <div className="font-medium">{item.name}</div>
                  <div className="text-xs text-[var(--text-muted)]">
                    #{item.serialNumber} · {item.deletedAt}
                  </div>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => void restore(item.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-strong)] px-3 py-1 text-xs hover:bg-[var(--bg-hover)]"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    {t('trash.restore')}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      openConfirm({
                        title: t('trash.purgeConfirmTitle'),
                        description: t('trash.purgeConfirmDesc'),
                        danger: true,
                        onConfirm: () => purge(item.id),
                      })
                    }
                    className="inline-flex items-center gap-1 rounded-lg bg-[var(--status-danger)] px-3 py-1 text-xs text-white"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {t('trash.purge')}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
