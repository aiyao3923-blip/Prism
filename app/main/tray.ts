import { Menu, nativeImage, Tray } from 'electron'

export interface AppTrayOptions {
  onShowWindow: () => void
  onEmergencyStop: () => void
  onQuitKeepDaemon: () => void
  onQuitAll: () => void
}

const FALLBACK_TRAY_PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAWElEQVR42mP8z8BQz0BAwMDAwMDIwMDAwAgVY0SVx6oYpxpGBgYGIwYGBgYGKgwYN2Aw+P///38GqAZGRkaG////M6JLYDUAXQOrAegaGBgYGAg2gIEMAwAz+xE5d0k03gAAAABJRU5ErkJggg=='

export function createAppTray(options: AppTrayOptions) {
  const icon = nativeImage.createFromDataURL(`data:image/png;base64,${FALLBACK_TRAY_PNG_BASE64}`)
  const tray = new Tray(icon)
  tray.setToolTip('Spectra v2')

  let runningProfiles = 0
  let daemonConnected = false

  const rebuildMenu = () => {
    const menu = Menu.buildFromTemplate([
      { label: `Spectra v2 (${daemonConnected ? 'Daemon 在线' : 'Daemon 离线'})`, enabled: false },
      { label: `运行中环境：${runningProfiles}`, enabled: false },
      { type: 'separator' },
      { label: '打开主界面', click: () => options.onShowWindow() },
      { label: '一键急停（MCP & 受控环境）', click: () => options.onEmergencyStop() },
      { type: 'separator' },
      { label: '关闭界面（保持后台常驻）', click: () => options.onQuitKeepDaemon() },
      { label: '优雅退出全部（含后台引擎）', click: () => options.onQuitAll() },
    ])
    tray.setContextMenu(menu)
    tray.setToolTip(`Spectra v2 — ${daemonConnected ? '在线' : '离线'} | 运行中: ${runningProfiles}`)
  }

  tray.on('double-click', () => options.onShowWindow())
  rebuildMenu()

  return {
    updateState(next: { runningProfiles?: number; daemonConnected?: boolean }) {
      if (next.runningProfiles !== undefined) runningProfiles = next.runningProfiles
      if (next.daemonConnected !== undefined) daemonConnected = next.daemonConnected
      rebuildMenu()
    },
    destroy() {
      if (!tray.isDestroyed()) tray.destroy()
    },
  }
}
