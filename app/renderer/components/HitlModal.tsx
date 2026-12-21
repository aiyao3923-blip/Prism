import { ShieldAlert } from 'lucide-react'
import { useEffect, useState } from 'react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

export function HitlModal() {
  const { t } = useI18n()
  const pending = useAppStore((s) => s.pendingHitl)
  const setPendingHitl = useAppStore((s) => s.setPendingHitl)
  const pushToast = useAppStore((s) => s.pushToast)
  const refreshMcp = useAppStore((s) => s.refreshMcp)
  const [secLeft, setSecLeft] = useState(60)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!pending) return
    const update = () => {
      const rem = Math.max(0, Math.ceil((Date.parse(pending.expiresAt) - Date.now()) / 1000))
      setSecLeft(Number.isFinite(rem) ? rem : 0)
      if (rem <= 0) setPendingHitl(null)
    }
    update()
    const timer = setInterval(update, 1000)
    return () => clearInterval(timer)
  }, [pending, setPendingHitl])

  if (!pending) return null

  const decide = async (decision: 'approved_once' | 'approved_session' | 'denied') => {
    setBusy(true)
    try {
      const res = await invokeIpc(IPC_CHANNELS.MCP_APPROVAL_DECIDE, { id: pending.id, decision })
      if (!res.ok) {
        pushToast({ level: 'error', title: 'HITL', message: res.message })
      } else {
        pushToast({ level: 'success', title: 'HITL', message: `Decision recorded: ${decision}` })
      }
      setPendingHitl(null)
      await refreshMcp()
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div className="w-full max-w-lg rounded-xl border border-[var(--status-warning)] bg-[var(--bg-surface)] p-5 shadow-2xl">
        <div className="flex items-center gap-2 text-[var(--status-warning)]">
          <ShieldAlert className="h-5 w-5" />
          <h3 className="text-base font-semibold text-[var(--text-primary)]">{t('hitl.title')}</h3>
        </div>
        <div className="mt-3 space-y-1.5 rounded-lg bg-[var(--bg-elevated)] p-3 text-sm">
          <div>
            <span className="text-[var(--text-muted)]">Tool: </span>
            <code className="font-mono text-[var(--accent)]">{pending.tool}</code>
          </div>
          {pending.profileId && (
            <div>
              <span className="text-[var(--text-muted)]">Profile: </span>
              <span>{pending.profileId}</span>
            </div>
          )}
          <div className="break-words text-xs text-[var(--text-secondary)]">{pending.riskSummary}</div>
        </div>
        <div className="mt-2 text-xs text-[var(--text-muted)]">{t('hitl.remaining', { sec: secLeft })}</div>
        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void decide('denied')}
            className="rounded-lg border border-[var(--status-danger)] px-3 py-1.5 text-sm text-[var(--status-danger)] hover:bg-[var(--bg-hover)]"
          >
            {t('hitl.deny')}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void decide('approved_session')}
            className="rounded-lg border border-[var(--border-strong)] px-3 py-1.5 text-sm hover:bg-[var(--bg-hover)]"
          >
            {t('hitl.approveSession')}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void decide('approved_once')}
            className="rounded-lg bg-[var(--accent)] px-3.5 py-1.5 text-sm font-medium text-white"
          >
            {t('hitl.approveOnce')}
          </button>
        </div>
      </div>
    </div>
  )
}
