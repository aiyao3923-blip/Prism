import { contextBridge, ipcRenderer } from 'electron'
import {
  type DaemonStatusPayload,
  type HitlApprovalRecord,
  IPC_CHANNELS,
  IPC_EVENTS,
  type IpcChannel,
  type IpcResult,
  type MetricsBatchPayload,
  type SpectraBridge,
  type ToastPayload,
} from '../shared/ipc-contracts'

const ALLOWED_INVOKE_SET = new Set<string>(Object.values(IPC_CHANNELS))

function subscribeEvent<T>(channel: string, cb: (payload: T) => void): () => void {
  // 彻底剥离原始 IpcRendererEvent，绝不暴露 sender 给渲染进程，且返回 unsubscribe 防内存泄漏
  const listener = (_event: Electron.IpcRendererEvent, payload: T) => {
    cb(payload)
  }
  ipcRenderer.on(channel, listener)
  return () => {
    ipcRenderer.removeListener(channel, listener)
  }
}

const spectraApi: SpectraBridge = {
  async invoke<T = unknown>(channel: IpcChannel, payload?: unknown): Promise<IpcResult<T>> {
    if (!ALLOWED_INVOKE_SET.has(channel)) {
      return {
        ok: false,
        code: 'FORBIDDEN_CHANNEL',
        message: `IPC channel not allowed: ${String(channel)}`,
      }
    }
    return (await ipcRenderer.invoke(channel, payload)) as IpcResult<T>
  },
  onStateChanged: (cb) => subscribeEvent<{ topic: string; data: unknown }>(IPC_EVENTS.STATE_CHANGED, cb),
  onMetricsBatch: (cb) => subscribeEvent<MetricsBatchPayload>(IPC_EVENTS.METRICS_BATCH, cb),
  onHitlRequest: (cb) => subscribeEvent<HitlApprovalRecord>(IPC_EVENTS.HITL_REQUEST, cb),
  onDaemonStatus: (cb) => subscribeEvent<DaemonStatusPayload>(IPC_EVENTS.DAEMON_STATUS, cb),
  onToast: (cb) => subscribeEvent<ToastPayload>(IPC_EVENTS.TOAST, cb),
}

contextBridge.exposeInMainWorld('spectra', spectraApi)
