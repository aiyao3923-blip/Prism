import { CalendarClock, Play, Plus, RotateCcw, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

export function SchedulerPage() {
  const { t } = useI18n()
  const profiles = useAppStore((s) => s.profiles)
  const tasks = useAppStore((s) => s.tasks)
  const runs = useAppStore((s) => s.runs)
  const refreshScheduler = useAppStore((s) => s.refreshScheduler)
  const pushToast = useAppStore((s) => s.pushToast)

  const [name, setName] = useState('')
  const [profileId, setProfileId] = useState('')
  const [taskKind, setTaskKind] = useState<'launch' | 'close' | 'action_pipeline'>('launch')
  const [scheduleKind, setScheduleKind] = useState<'cron' | 'interval' | 'once'>('cron')
  const [scheduleExpr, setScheduleExpr] = useState('0 9 * * *')
  const [timezone, setTimezone] = useState('Asia/Shanghai')
  const [preview, setPreview] = useState<string[]>([])

  const doPreview = async () => {
    const res = await invokeIpc<{ runs: string[] }>(IPC_CHANNELS.SCHEDULER_CRON_PREVIEW, {
      scheduleKind,
      scheduleExpr,
      timezone,
      count: 5,
    })
    if (!res.ok) pushToast({ level: 'error', title: 'Cron', message: res.message })
    else setPreview(res.data.runs ?? [])
  }

  const createTask = async () => {
    const targetPid = profileId || profiles[0]?.id
    if (!name.trim() || !targetPid) return
    const res = await invokeIpc(IPC_CHANNELS.SCHEDULER_CREATE, {
      name: name.trim(),
      profileId: targetPid,
      taskKind,
      scheduleKind,
      scheduleExpr,
      timezone,
      enabled: true,
    })
    if (!res.ok) pushToast({ level: 'error', title: t('scheduler.newTask'), message: res.message })
    else {
      setName('')
      await refreshScheduler()
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">{t('scheduler.title')}</h1>
        <p className="text-xs text-[var(--text-secondary)]">{t('scheduler.subtitle')}</p>
      </div>

      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
        <div className="grid grid-cols-1 gap-2 md:grid-cols-6">
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('scheduler.newTask')}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-sm"
          />
          <select
            value={profileId}
            onChange={(e) => setProfileId(e.target.value)}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2 py-1.5 text-sm"
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
          <select
            value={taskKind}
            onChange={(e) => setTaskKind(e.target.value as 'launch' | 'close' | 'action_pipeline')}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2 py-1.5 text-sm"
          >
            <option value="launch">launch</option>
            <option value="close">close</option>
            <option value="action_pipeline">action_pipeline</option>
          </select>
          <select
            value={scheduleKind}
            onChange={(e) => setScheduleKind(e.target.value as 'cron' | 'interval' | 'once')}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2 py-1.5 text-sm"
          >
            <option value="cron">cron</option>
            <option value="interval">interval</option>
            <option value="once">once</option>
          </select>
          <input
            value={scheduleExpr}
            onChange={(e) => setScheduleExpr(e.target.value)}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5 font-mono text-sm"
          />
          <input
            value={timezone}
            onChange={(e) => setTimezone(e.target.value)}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5 font-mono text-sm"
          />
        </div>
        <div className="mt-2.5 flex items-center gap-2">
          <button
            type="button"
            onClick={() => void createTask()}
            className="inline-flex items-center gap-1 rounded-lg bg-[var(--accent)] px-3 py-1.5 text-xs font-medium text-white"
          >
            <Plus className="h-3.5 w-3.5" />
            {t('common.create')}
          </button>
          <button
            type="button"
            onClick={() => void doPreview()}
            className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-strong)] px-3 py-1.5 text-xs hover:bg-[var(--bg-hover)]"
          >
            <CalendarClock className="h-3.5 w-3.5" />
            {t('scheduler.cronPreview')}
          </button>
          {preview.length > 0 && (
            <span className="truncate font-mono text-xs text-[var(--text-muted)]">
              Next: {preview.slice(0, 3).join(' | ')}
            </span>
          )}
        </div>
      </div>

      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] divide-y divide-[var(--border-subtle)]">
        {tasks.length === 0 ? (
          <div className="p-8 text-center text-sm text-[var(--text-muted)]">{t('common.empty')}</div>
        ) : (
          tasks.map((task) => (
            <div key={task.id} className="flex items-center justify-between px-4 py-3 text-sm">
              <div>
                <div className="font-medium">
                  {task.name}{' '}
                  <span className="font-mono text-xs text-[var(--accent)]">[{task.taskKind}]</span>
                </div>
                <div className="font-mono text-xs text-[var(--text-muted)]">
                  {task.scheduleKind}: {task.scheduleExpr} ({task.timezone}) · Next: {task.nextRunAt ?? '-'}
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={async () => {
                    const res = await invokeIpc(IPC_CHANNELS.SCHEDULER_RUN_NOW, { id: task.id })
                    if (!res.ok) pushToast({ level: 'error', title: task.name, message: res.message })
                    else await refreshScheduler()
                  }}
                  className="rounded border border-[var(--border-strong)] p-1.5 hover:bg-[var(--bg-hover)]"
                  title={t('scheduler.runNow')}
                >
                  <Play className="h-3.5 w-3.5 text-[var(--status-running)]" />
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    await invokeIpc(IPC_CHANNELS.SCHEDULER_DELETE, { id: task.id })
                    await refreshScheduler()
                  }}
                  className="rounded border border-[var(--border-strong)] p-1.5 text-[var(--status-danger)] hover:bg-[var(--bg-hover)]"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="border-b border-[var(--border-subtle)] px-4 py-2 text-xs font-semibold">
          {t('scheduler.runsTitle')} ({runs.length})
        </div>
        <div className="max-h-56 divide-y divide-[var(--border-subtle)] overflow-auto font-mono text-xs">
          {runs.map((r) => (
            <div key={r.id} className="flex items-center justify-between px-4 py-2">
              <span>
                {r.state} (try {r.attempt}/{r.maxAttempts})
              </span>
              <span className="truncate text-[var(--text-muted)]">
                {r.errorMessage ?? r.startedAt ?? '-'}
              </span>
              {(r.state === 'failed' || r.state === 'dlq') && (
                <button
                  type="button"
                  onClick={async () => {
                    await invokeIpc(IPC_CHANNELS.SCHEDULER_RUN_REPLAY, { runId: r.id })
                    await refreshScheduler()
                  }}
                  className="inline-flex items-center gap-1 text-[var(--accent)] hover:underline"
                >
                  <RotateCcw className="h-3 w-3" />
                  {t('scheduler.replay')}
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
