import { X } from 'lucide-react'
import { type FormEvent, useEffect, useState } from 'react'
import { IPC_CHANNELS, type ProfileRecord } from '../../shared/ipc-contracts'
import { useI18n } from '../i18n'
import { invokeIpc } from '../lib/bridge'
import { useAppStore } from '../store/useAppStore'

interface ProfileDrawerProps {
  open: boolean
  editing: ProfileRecord | null
  onClose: () => void
}

export function ProfileDrawer({ open, editing, onClose }: ProfileDrawerProps) {
  const { t } = useI18n()
  const kernels = useAppStore((s) => s.kernels)
  const refreshProfiles = useAppStore((s) => s.refreshProfiles)
  const pushToast = useAppStore((s) => s.pushToast)

  const [name, setName] = useState('')
  const [groupName, setGroupName] = useState('')
  const [proxyType, setProxyType] = useState<'direct' | 'http' | 'https' | 'socks5'>('direct')
  const [proxyHost, setProxyHost] = useState('')
  const [proxyPort, setProxyPort] = useState('')
  const [proxyUser, setProxyUser] = useState('')
  const [proxyPass, setProxyPass] = useState('')
  const [platform, setPlatform] = useState<'windows' | 'macos' | 'linux'>('windows')
  const [webrtcPolicy, setWebrtcPolicy] = useState<'proxy_only' | 'public_only' | 'disabled'>('proxy_only')
  const [kernelId, setKernelId] = useState('')
  const [startUrl, setStartUrl] = useState('https://example.com')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!open) return
    if (editing) {
      setName(editing.name)
      setGroupName(editing.groupName)
      setProxyType(editing.proxyType)
      setProxyHost(editing.proxyHost)
      setProxyPort(editing.proxyPort ? String(editing.proxyPort) : '')
      setProxyUser('')
      setProxyPass('')
      setPlatform((editing.fingerprint?.platform as 'windows' | 'macos' | 'linux') ?? 'windows')
      setWebrtcPolicy(
        (editing.fingerprint?.webrtcPolicy as 'proxy_only' | 'public_only' | 'disabled') ?? 'proxy_only',
      )
      setKernelId(editing.kernelId ?? '')
      setStartUrl(editing.startUrls?.[0] ?? '')
    } else {
      setName('')
      setGroupName('')
      setProxyType('direct')
      setProxyHost('')
      setProxyPort('')
      setProxyUser('')
      setProxyPass('')
      setPlatform('windows')
      setWebrtcPolicy('proxy_only')
      setKernelId('')
      setStartUrl('https://example.com')
    }
  }, [open, editing])

  if (!open) return null

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    setBusy(true)
    try {
      const payload = {
        name: name.trim(),
        groupName: groupName.trim(),
        kernelId: kernelId || null,
        proxy: {
          type: proxyType,
          host: proxyHost.trim(),
          port: proxyPort ? Number(proxyPort) : null,
          ...(proxyUser ? { username: proxyUser } : {}),
          ...(proxyPass ? { password: proxyPass } : {}),
        },
        fingerprint: {
          platform,
          platformVersion: platform === 'windows' ? '15.0.0' : platform === 'macos' ? '15.2.0' : '6.8.0',
          webrtcPolicy,
          browserDeviceMemoryGb: 8,
        },
        startUrls: startUrl.trim() ? [startUrl.trim()] : [],
      }

      const res = editing
        ? await invokeIpc(IPC_CHANNELS.PROFILES_UPDATE, { id: editing.id, patch: payload })
        : await invokeIpc(IPC_CHANNELS.PROFILES_CREATE, payload)

      if (!res.ok) {
        pushToast({ level: 'error', title: t('common.save'), message: res.message })
      } else {
        pushToast({ level: 'success', title: t('common.save'), message: name.trim() })
        await refreshProfiles()
        onClose()
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex justify-end">
      <button
        type="button"
        aria-label={t('common.cancel')}
        onClick={onClose}
        className="fixed inset-0 bg-black/40"
      />
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="relative z-10 flex h-full w-full max-w-md flex-col border-l border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-2xl"
      >
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-4">
          <h3 className="text-base font-semibold">
            {editing ? t('profiles.drawer.editTitle') : t('profiles.drawer.createTitle')}
          </h3>
          <button type="button" onClick={onClose} className="rounded p-1 hover:bg-[var(--bg-hover)]">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-3.5 overflow-y-auto p-5 text-sm">
          <label className="block">
            <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.name')}</span>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2"
            />
          </label>
          <label className="block">
            <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.group')}</span>
            <input
              value={groupName}
              onChange={(e) => setGroupName(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2"
            />
          </label>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.os')}</span>
              <select
                value={platform}
                onChange={(e) => setPlatform(e.target.value as 'windows' | 'macos' | 'linux')}
                className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-2"
              >
                <option value="windows">Windows 11 (CH &gt;= 13)</option>
                <option value="macos">macOS Apple Silicon</option>
                <option value="linux">Linux x86_64</option>
              </select>
            </label>
            <label className="block">
              <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.webrtc')}</span>
              <select
                value={webrtcPolicy}
                onChange={(e) => setWebrtcPolicy(e.target.value as 'proxy_only' | 'public_only' | 'disabled')}
                className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-2"
              >
                <option value="proxy_only">proxy_only</option>
                <option value="public_only">public_only</option>
                <option value="disabled">disabled</option>
              </select>
            </label>
          </div>

          <label className="block">
            <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.kernel')}</span>
            <select
              value={kernelId}
              onChange={(e) => setKernelId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-2"
            >
              <option value="">Auto (Default K0 / Fallback K1)</option>
              {kernels.map((k) => (
                <option key={k.id} value={k.id}>
                  [{k.track}] {k.id} ({k.version})
                </option>
              ))}
            </select>
          </label>

          <div className="grid grid-cols-3 gap-2">
            <label className="block">
              <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.proxyType')}</span>
              <select
                value={proxyType}
                onChange={(e) => setProxyType(e.target.value as 'direct' | 'http' | 'https' | 'socks5')}
                className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2 py-2"
              >
                <option value="direct">direct</option>
                <option value="http">http</option>
                <option value="https">https</option>
                <option value="socks5">socks5</option>
              </select>
            </label>
            <label className="block">
              <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.proxyHost')}</span>
              <input
                value={proxyHost}
                onChange={(e) => setProxyHost(e.target.value)}
                disabled={proxyType === 'direct'}
                className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-2 disabled:opacity-50"
              />
            </label>
            <label className="block">
              <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.proxyPort')}</span>
              <input
                type="number"
                value={proxyPort}
                onChange={(e) => setProxyPort(e.target.value)}
                disabled={proxyType === 'direct'}
                className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-2 disabled:opacity-50"
              />
            </label>
          </div>

          {proxyType !== 'direct' && (
            <div className="grid grid-cols-2 gap-3">
              <label className="block">
                <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.proxyUser')}</span>
                <input
                  value={proxyUser}
                  onChange={(e) => setProxyUser(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-2"
                />
              </label>
              <label className="block">
                <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.proxyPass')}</span>
                <input
                  type="password"
                  value={proxyPass}
                  onChange={(e) => setProxyPass(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-2"
                />
              </label>
            </div>
          )}

          <label className="block">
            <span className="text-xs text-[var(--text-secondary)]">{t('profiles.drawer.startUrl')}</span>
            <input
              value={startUrl}
              onChange={(e) => setStartUrl(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2"
            />
          </label>
        </div>

        <div className="flex justify-end gap-2 border-t border-[var(--border-subtle)] px-5 py-3.5">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-[var(--border-strong)] px-4 py-1.5 text-sm hover:bg-[var(--bg-hover)]"
          >
            {t('common.cancel')}
          </button>
          <button
            type="submit"
            disabled={busy}
            className="rounded-lg bg-[var(--accent)] px-4 py-1.5 text-sm font-medium text-white disabled:opacity-50"
          >
            {busy ? t('common.loading') : t('common.save')}
          </button>
        </div>
      </form>
    </div>
  )
}
