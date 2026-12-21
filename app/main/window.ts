import { pathToFileURL } from 'node:url'
import { BrowserWindow, session, shell } from 'electron'

export interface MainWindowOptions {
  preloadPath: string
  rendererHtmlPath: string
  devServerUrl?: string
  onCloseToTray: () => boolean
  onRenderGone?: (reason: string) => void
}

const ALLOWED_EXTERNAL_HOSTS = new Set(['github.com', 'modelcontextprotocol.io', 'docs.spectra.dev'])

export function buildCspPolicy(devServerUrl?: string): string {
  if (devServerUrl) {
    const origin = new URL(devServerUrl).origin
    const wsOrigin = origin.replace(/^http/, 'ws')
    return [
      `default-src 'self' ${origin}`,
      `script-src 'self' 'unsafe-inline' ${origin}`,
      `style-src 'self' 'unsafe-inline' ${origin}`,
      `img-src 'self' data: blob: ${origin}`,
      `font-src 'self' ${origin}`,
      `connect-src 'self' http://127.0.0.1:* ${origin} ${wsOrigin}`,
      "object-src 'none'",
      "base-uri 'none'",
      "frame-ancestors 'none'",
      "form-action 'none'",
    ].join('; ')
  }
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'none'",
  ].join('; ')
}

export function createMainWindow(options: MainWindowOptions): {
  window: BrowserWindow
  allowedOrigins: string[]
} {
  const { preloadPath, rendererHtmlPath, devServerUrl, onCloseToTray, onRenderGone } = options
  const fileUrl = pathToFileURL(rendererHtmlPath).href
  const allowedOrigins = devServerUrl ? [new URL(devServerUrl).origin, fileUrl] : [fileUrl]
  const csp = buildCspPolicy(devServerUrl)

  session.defaultSession.setPermissionRequestHandler((_wc, _perm, cb) => cb(false))
  session.defaultSession.setPermissionCheckHandler(() => false)

  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    const headers = { ...(details.responseHeaders ?? {}) }
    headers['Content-Security-Policy'] = [csp]
    callback({ responseHeaders: headers })
  })

  const win = new BrowserWindow({
    width: 1320,
    height: 860,
    minWidth: 1024,
    minHeight: 680,
    show: false,
    title: 'Spectra',
    backgroundColor: '#f6f7f5',
    webPreferences: {
      preload: preloadPath,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      navigateOnDragDrop: false,
      spellcheck: false,
    },
  })

  const isTrustedNavigation = (targetUrl: string): boolean => {
    if (devServerUrl) {
      try {
        return new URL(targetUrl).origin === new URL(devServerUrl).origin
      } catch {
        return false
      }
    }
    return targetUrl === fileUrl || targetUrl.startsWith(`${fileUrl}#`) || targetUrl.startsWith(`${fileUrl}?`)
  }

  win.webContents.on('will-navigate', (event, targetUrl) => {
    if (!isTrustedNavigation(targetUrl)) {
      event.preventDefault()
    }
  })

  win.webContents.on('will-redirect', (event, targetUrl) => {
    if (!isTrustedNavigation(targetUrl)) {
      event.preventDefault()
    }
  })

  win.webContents.setWindowOpenHandler(({ url }) => {
    try {
      const parsed = new URL(url)
      if (parsed.protocol === 'https:' && ALLOWED_EXTERNAL_HOSTS.has(parsed.hostname)) {
        void shell.openExternal(url)
      }
    } catch {
      // ignore invalid URL
    }
    return { action: 'deny' }
  })

  win.webContents.on('render-process-gone', (_event, details) => {
    onRenderGone?.(details.reason)
  })

  win.on('close', (event) => {
    if (onCloseToTray()) {
      event.preventDefault()
      win.hide()
    }
  })

  win.once('ready-to-show', () => {
    if (process.env.SPECTRA_HIDE_WINDOW !== '1') {
      win.show()
    }
  })

  if (devServerUrl) {
    void win.loadURL(devServerUrl)
  } else {
    void win.loadFile(rendererHtmlPath)
  }

  return { window: win, allowedOrigins }
}
