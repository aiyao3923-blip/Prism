import { AlertCircle, CheckCircle2, Copy, Info, X } from 'lucide-react'
import { useAppStore } from '../store/useAppStore'

export function ToastHost() {
  const toasts = useAppStore((s) => s.toasts)
  const dismissToast = useAppStore((s) => s.dismissToast)

  if (toasts.length === 0) return null

  return (
    <div
      className="fixed bottom-4 right-4 z-50 flex w-96 max-w-[calc(100vw-2rem)] flex-col gap-2"
      role="status"
      aria-live="polite"
    >
      {toasts.map((item) => {
        const icon =
          item.level === 'error' ? (
            <AlertCircle className="h-4 w-4 shrink-0 text-[var(--status-danger)]" />
          ) : item.level === 'success' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-[var(--status-running)]" />
          ) : (
            <Info className="h-4 w-4 shrink-0 text-[var(--accent)]" />
          )
        return (
          <div
            key={item.id}
            className="flex items-start gap-2.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] p-3 shadow-lg"
          >
            <div className="mt-0.5">{icon}</div>
            <div className="min-w-0 flex-1 text-sm">
              <div className="font-medium text-[var(--text-primary)]">{item.title}</div>
              <div className="mt-0.5 break-words text-xs text-[var(--text-secondary)]">{item.message}</div>
            </div>
            <button
              type="button"
              onClick={() => void navigator.clipboard?.writeText(`${item.title}: ${item.message}`)}
              className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
              title="Copy"
            >
              <Copy className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => dismissToast(item.id)}
              className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
              title="Close"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )
      })}
    </div>
  )
}
