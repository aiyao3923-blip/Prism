import { useEffect, useState } from 'react'
import { useI18n } from '../i18n'
import { useAppStore } from '../store/useAppStore'

export function ConfirmDialog() {
  const { t } = useI18n()
  const dialog = useAppStore((s) => s.confirmDialog)
  const closeConfirm = useAppStore((s) => s.closeConfirm)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!dialog?.open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) closeConfirm()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [dialog?.open, busy, closeConfirm])

  if (!dialog?.open) return null

  const handleConfirm = async () => {
    setBusy(true)
    try {
      await dialog.onConfirm()
    } finally {
      setBusy(false)
      closeConfirm()
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <button
        type="button"
        aria-label={t('common.cancel')}
        disabled={busy}
        onClick={() => {
          if (!busy) closeConfirm()
        }}
        className="fixed inset-0 bg-black/50"
      />
      <div
        className="relative z-10 w-full max-w-md rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] p-5 shadow-xl"
        role="alertdialog"
        aria-modal="true"
      >
        <h3 className="text-base font-semibold text-[var(--text-primary)]">{dialog.title}</h3>
        <p className="mt-2 text-sm text-[var(--text-secondary)]">{dialog.description}</p>
        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={closeConfirm}
            className="rounded-lg border border-[var(--border-strong)] px-3.5 py-1.5 text-sm hover:bg-[var(--bg-hover)] disabled:opacity-50"
          >
            {t('common.cancel')}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleConfirm()}
            className={`rounded-lg px-3.5 py-1.5 text-sm font-medium text-white disabled:opacity-50 ${
              dialog.danger ? 'bg-[var(--status-danger)]' : 'bg-[var(--accent)]'
            }`}
          >
            {busy ? t('common.loading') : t('common.confirm')}
          </button>
        </div>
      </div>
    </div>
  )
}
