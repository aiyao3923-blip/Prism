import { CheckCircle2, FileDown, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

export function AutomationPage() {
  const { t } = useI18n()
  const daemonStatus = useAppStore((s) => s.daemonStatus)
  const auditEvents = useAppStore((s) => s.auditEvents)
  const refreshAudit = useAppStore((s) => s.refreshAudit)
  const pushToast = useAppStore((s) => s.pushToast)
  const [verifyResult, setVerifyResult] = useState<{
    ok: boolean
    totalEvents: number
    reason?: string
  } | null>(null)

  const verify = async () => {
    const res = await invokeIpc<{ ok: boolean; totalEvents: number; reason?: string }>(
      IPC_CHANNELS.AUDIT_VERIFY,
    )
    if (!res.ok) pushToast({ level: 'error', title: 'Audit', message: res.message })
    else {
      setVerifyResult(res.data)
      pushToast({
        level: res.data.ok ? 'success' : 'error',
        title: t('automation.verifyChain'),
        message: res.data.ok ? `OK (${res.data.totalEvents} events)` : (res.data.reason ?? 'Broken'),
      })
    }
  }

  const anchor = async () => {
    const res = await invokeIpc<Record<string, unknown>>(IPC_CHANNELS.AUDIT_ANCHOR)
    if (!res.ok) pushToast({ level: 'error', title: 'Anchor', message: res.message })
    else
      pushToast({
        level: 'success',
        title: t('automation.flushAnchor'),
        message: JSON.stringify(res.data).slice(0, 120),
      })
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold">{t('automation.title')}</h1>
          <p className="text-xs text-[var(--text-secondary)]">{t('automation.subtitle')}</p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => void verify()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--accent)] px-3 py-1.5 text-sm font-medium text-white"
          >
            <ShieldCheck className="h-4 w-4" />
            {t('automation.verifyChain')}
          </button>
          <button
            type="button"
            onClick={() => void anchor()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-1.5 text-sm hover:bg-[var(--bg-hover)]"
          >
            <FileDown className="h-4 w-4" />
            {t('automation.flushAnchor')}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-sm">
          <div className="text-xs text-[var(--text-muted)]">Core Daemon</div>
          <div className="mt-1 font-semibold">
            {daemonStatus.connected ? t('app.daemon.online') : t('app.daemon.offline')} (PID{' '}
            {daemonStatus.pid ?? '-'})
          </div>
          <div className="mt-1 font-mono text-xs text-[var(--text-secondary)]">
            {daemonStatus.httpEndpoint ?? '-'}
          </div>
        </div>
        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-sm">
          <div className="text-xs text-[var(--text-muted)]">Runtime</div>
          <div className="mt-1 font-mono text-xs">
            Node {daemonStatus.nodeVersion ?? '-'} · SQLite {daemonStatus.sqliteVersion ?? '-'}
          </div>
        </div>
        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-sm">
          <div className="text-xs text-[var(--text-muted)]">HMAC-SHA256 Chain</div>
          <div className="mt-1 flex items-center gap-1.5 font-medium">
            {verifyResult === null ? (
              <span className="text-xs text-[var(--text-muted)]">-</span>
            ) : verifyResult.ok ? (
              <>
                <CheckCircle2 className="h-4 w-4 text-[var(--status-running)]" />
                <span>
                  {t('automation.chainValid')} ({verifyResult.totalEvents})
                </span>
              </>
            ) : (
              <>
                <ShieldAlert className="h-4 w-4 text-[var(--status-danger)]" />
                <span className="text-[var(--status-danger)]">{t('automation.chainBroken')}</span>
              </>
            )}
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-2.5 text-xs font-semibold">
          <span>Audit Events ({auditEvents.length})</span>
          <button
            type="button"
            onClick={() => void refreshAudit()}
            className="text-[var(--accent)] hover:underline"
          >
            {t('common.refresh')}
          </button>
        </div>
        <div className="max-h-96 divide-y divide-[var(--border-subtle)] overflow-auto font-mono text-xs">
          {auditEvents.map((ev) => (
            <div key={ev.eventId} className="flex items-center justify-between gap-2 px-4 py-2">
              <span className="text-[var(--text-muted)]">#{ev.seq}</span>
              <span className="font-semibold text-[var(--accent)]">{ev.action}</span>
              <span className="flex-1 truncate text-[var(--text-secondary)]">{ev.resourceId ?? '-'}</span>
              <span
                className={
                  ev.outcome === 'denied' || ev.outcome === 'failure'
                    ? 'text-[var(--status-danger)]'
                    : 'text-[var(--status-running)]'
                }
              >
                {ev.outcome}
              </span>
              <span className="text-[var(--text-muted)]">{ev.occurredAt.slice(11, 19)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
