import { Copy, OctagonAlert, PlayCircle, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { IPC_CHANNELS } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

const ALL_CAPS = ['read', 'interact', 'files', 'network', 'admin'] as const
type Cap = (typeof ALL_CAPS)[number]

export function McpPage() {
  const { t } = useI18n()
  const profiles = useAppStore((s) => s.profiles)
  const mcpStatus = useAppStore((s) => s.mcpStatus)
  const approvals = useAppStore((s) => s.approvals)
  const daemonStatus = useAppStore((s) => s.daemonStatus)
  const refreshMcp = useAppStore((s) => s.refreshMcp)
  const pushToast = useAppStore((s) => s.pushToast)
  const openConfirm = useAppStore((s) => s.openConfirm)
  const setPendingHitl = useAppStore((s) => s.setPendingHitl)

  const [selectedProfileId, setSelectedProfileId] = useState('')
  const [caps, setCaps] = useState<Cap[]>(['read', 'interact'])
  const [allowDomains, setAllowDomains] = useState('')
  const [blockDomains, setBlockDomains] = useState('')
  const [permEnabled, setPermEnabled] = useState(true)

  const emergencyStopped = Boolean(mcpStatus?.emergencyStopped || daemonStatus.emergencyStopped)

  const toggleCap = (c: Cap) => {
    setCaps((prev) => (prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]))
  }

  const savePermissions = async () => {
    const pid = selectedProfileId || profiles[0]?.id
    if (!pid) return
    const res = await invokeIpc(IPC_CHANNELS.MCP_PERMISSIONS_SET, {
      profileId: pid,
      enabled: permEnabled,
      capabilities: caps,
      domainAllow: allowDomains
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      domainBlock: blockDomains
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    })
    if (!res.ok) pushToast({ level: 'error', title: 'MCP Permissions', message: res.message })
    else {
      pushToast({ level: 'success', title: 'MCP Permissions', message: `Updated ${pid}` })
      await refreshMcp()
    }
  }

  const copyClientConfig = () => {
    const cfg = JSON.stringify(
      {
        mcpServers: {
          spectra: {
            command: 'spectra',
            args: ['mcp', '--transport', 'stdio'],
            url: daemonStatus.httpEndpoint
              ? `${daemonStatus.httpEndpoint}/v2/mcp`
              : 'http://127.0.0.1:<port>/v2/mcp',
          },
        },
      },
      null,
      2,
    )
    void navigator.clipboard?.writeText(cfg)
    pushToast({ level: 'success', title: t('mcp.copyConfig'), message: t('common.copied') })
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold">{t('mcp.title')}</h1>
          <p className="text-xs text-[var(--text-secondary)]">{t('mcp.subtitle')}</p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={copyClientConfig}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-1.5 text-sm hover:bg-[var(--bg-hover)]"
          >
            <Copy className="h-4 w-4" />
            {t('mcp.copyConfig')}
          </button>
          {emergencyStopped ? (
            <button
              type="button"
              onClick={async () => {
                const res = await invokeIpc(IPC_CHANNELS.MCP_RESUME, {})
                if (!res.ok) pushToast({ level: 'error', title: t('mcp.resume'), message: res.message })
                else await refreshMcp()
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--status-running)] px-3.5 py-1.5 text-sm font-medium text-white"
            >
              <PlayCircle className="h-4 w-4" />
              {t('mcp.resume')}
            </button>
          ) : (
            <button
              type="button"
              onClick={() =>
                openConfirm({
                  title: t('mcp.emergencyStop'),
                  description: 'Immediately abort all in-flight MCP tool calls and block new Agent actions.',
                  danger: true,
                  onConfirm: async () => {
                    await invokeIpc(IPC_CHANNELS.MCP_EMERGENCY_STOP, {
                      reason: 'ui_emergency_stop',
                      closeBrowsers: false,
                    })
                    await refreshMcp()
                  },
                })
              }
              className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--status-danger)] px-3.5 py-1.5 text-sm font-medium text-white"
            >
              <OctagonAlert className="h-4 w-4" />
              {t('mcp.emergencyStop')}
            </button>
          )}
        </div>
      </div>

      {/* 5 级 Capability 矩阵与域名白名单编辑器 */}
      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-3 text-sm">
        <div className="flex items-center gap-2 font-semibold">
          <ShieldCheck className="h-4 w-4 text-[var(--accent)]" />
          <span>{t('mcp.capabilities')}</span>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <select
            value={selectedProfileId}
            onChange={(e) => setSelectedProfileId(e.target.value)}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5"
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
          <input
            value={allowDomains}
            onChange={(e) => setAllowDomains(e.target.value)}
            placeholder={t('mcp.domainAllow')}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5"
          />
          <input
            value={blockDomains}
            onChange={(e) => setBlockDomains(e.target.value)}
            placeholder={t('mcp.domainBlock')}
            className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5"
          />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex items-center gap-1.5 text-xs">
            <input type="checkbox" checked={permEnabled} onChange={(e) => setPermEnabled(e.target.checked)} />
            Enabled
          </label>
          {ALL_CAPS.map((cap) => (
            <label
              key={cap}
              className="inline-flex items-center gap-1.5 rounded bg-[var(--bg-elevated)] px-2.5 py-1 text-xs"
            >
              <input type="checkbox" checked={caps.includes(cap)} onChange={() => toggleCap(cap)} />
              <span className="font-mono">{cap}</span>
            </label>
          ))}
          <button
            type="button"
            onClick={() => void savePermissions()}
            className="ml-auto rounded-lg bg-[var(--accent)] px-3.5 py-1.5 text-xs font-medium text-white"
          >
            {t('common.save')}
          </button>
        </div>
      </div>

      {/* 待审批 HITL */}
      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="border-b border-[var(--border-subtle)] px-4 py-2.5 text-xs font-semibold">
          {t('mcp.approvalsTitle')} ({approvals.length})
        </div>
        <div className="divide-y divide-[var(--border-subtle)] text-xs">
          {approvals.length === 0 ? (
            <div className="p-6 text-center text-[var(--text-muted)]">{t('common.empty')}</div>
          ) : (
            approvals.map((a) => (
              <div key={a.id} className="flex items-center justify-between px-4 py-2.5">
                <div>
                  <span className="font-mono font-semibold text-[var(--accent)]">{a.tool}</span>
                  <span className="ml-2 text-[var(--text-secondary)]">{a.riskSummary}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setPendingHitl(a)}
                  className="rounded bg-[var(--accent)] px-2.5 py-1 text-white"
                >
                  Review ({a.decision})
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  )
}
