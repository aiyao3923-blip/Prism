import type { IpcChannel, IpcResult, SpectraBridge } from '../../shared/ipc-contracts'

declare global {
  interface Window {
    spectra?: SpectraBridge
  }
}

export function getBridge(): SpectraBridge | null {
  return typeof window !== 'undefined' && window.spectra ? window.spectra : null
}

export async function invokeIpc<T = unknown>(channel: IpcChannel, payload?: unknown): Promise<IpcResult<T>> {
  const bridge = getBridge()
  if (!bridge) {
    return {
      ok: false,
      code: 'BRIDGE_UNAVAILABLE',
      message: 'Desktop preload bridge is not available',
    }
  }
  return bridge.invoke<T>(channel, payload)
}
