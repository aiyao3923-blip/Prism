/**
 * Spectra v2 Dialog Handling, Password-Safe Screenshot & Download Waiter.
 * - Zero dependency, zero Runtime enable, zero innerHTML.
 * - dialog(ctx, { mode: 'handle' | 'arm' | 'inspect', accept, promptText })
 * - screenshot(ctx, { fullPage, ref, format, quality, maskPasswords }) with 16384px fullPage cap & R2-05 password masking
 * - waitDownload(ctx, { downloadsDir, filenameContains, timeoutMs, signal }) via Browser.setDownloadBehavior allowAndName
 */

import { mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { SpectraError, ValidationError } from '../errors.mjs'
import { redactSensitiveText } from '../redaction.mjs'

const MAX_FULLPAGE_HEIGHT = 16_384
const MAX_DIALOG_HISTORY = 50
const ALLOWED_IMAGE_FORMATS = new Set(['png', 'jpeg', 'webp'])

/** @type {WeakMap<object, ReturnType<typeof createDialogTracker>>} */
const fallbackDialogTrackers = new WeakMap()

/**
 * Create a per-profile JS dialog tracker attached to a CdpConnection.
 * Listens to Page.javascriptDialogOpening & Page.javascriptDialogClosed, supporting arm/handle/inspect.
 * @param {any} cdp
 */
export function createDialogTracker(cdp) {
  if (!cdp || typeof cdp.on !== 'function' || typeof cdp.send !== 'function') {
    throw new TypeError('createDialogTracker requires a valid CdpConnection')
  }

  /** @type {Map<string, any>} */
  const pendingBySession = new Map()
  /** @type {Map<string, { accept: boolean, promptText: string, once: boolean, armedAt: number }>} */
  const armedBySession = new Map()
  /** @type {Array<Record<string, unknown>>} */
  const history = []
  let disposed = false

  function pushHistory(record) {
    history.push(record)
    while (history.length > MAX_DIALOG_HISTORY) {
      history.shift()
    }
  }

  const offOpening = cdp.on('Page.javascriptDialogOpening', (params, sessionId) => {
    if (disposed) return
    const sid = sessionId || 'default'
    const entry = {
      sessionId: sid,
      type: String(params?.type ?? 'alert'),
      message: redactSensitiveText(params?.message ?? ''),
      url: redactSensitiveText(params?.url ?? ''),
      defaultPrompt: redactSensitiveText(params?.defaultPrompt ?? ''),
      hasBrowserHandler: Boolean(params?.hasBrowserHandler),
      openedAt: Date.now(),
    }
    pendingBySession.set(sid, entry)

    const rule = armedBySession.get(sid) ?? armedBySession.get('*')
    if (rule) {
      if (rule.once) {
        if (armedBySession.has(sid)) armedBySession.delete(sid)
        else armedBySession.delete('*')
      }
      const handleParams = {
        accept: Boolean(rule.accept),
        ...(entry.type === 'prompt' ? { promptText: rule.promptText } : {}),
      }
      void cdp
        .send('Page.handleJavaScriptDialog', handleParams, { sessionId: sid === 'default' ? undefined : sid })
        .then(() => {
          pendingBySession.delete(sid)
          pushHistory({
            ...entry,
            handled: true,
            handledBy: 'armed',
            accept: Boolean(rule.accept),
            handledAt: Date.now(),
          })
        })
        .catch(() => {
          // keep pending if auto-handle failed
        })
    }
  })

  const offClosed = cdp.on('Page.javascriptDialogClosed', (params, sessionId) => {
    if (disposed) return
    const sid = sessionId || 'default'
    const prev = pendingBySession.get(sid)
    if (prev) {
      pendingBySession.delete(sid)
      pushHistory({
        ...prev,
        handled: true,
        handledBy: 'closed_event',
        result: Boolean(params?.result),
        closedAt: Date.now(),
      })
    }
  })

  const offDetached = cdp.on('Target.detachedFromTarget', (params) => {
    if (typeof params?.sessionId === 'string') {
      pendingBySession.delete(params.sessionId)
      armedBySession.delete(params.sessionId)
    }
  })

  return {
    getPending(sessionId) {
      const sid = sessionId || 'default'
      return pendingBySession.get(sid) ?? null
    },
    getArmed(sessionId) {
      const sid = sessionId || 'default'
      return armedBySession.get(sid) ?? armedBySession.get('*') ?? null
    },
    getHistory() {
      return [...history]
    },
    arm(sessionId, { accept = true, promptText = '', once = true } = {}) {
      const sid = sessionId || '*'
      const rule = {
        accept: Boolean(accept),
        promptText: String(promptText ?? ''),
        once: once !== false,
        armedAt: Date.now(),
      }
      armedBySession.set(sid, rule)
      return rule
    },
    async handle(sessionId, { accept = true, promptText = '' } = {}) {
      const sid = sessionId || 'default'
      const pending = pendingBySession.get(sid) ?? null
      const params = {
        accept: Boolean(accept),
        ...(promptText !== undefined && promptText !== '' ? { promptText: String(promptText) } : {}),
      }
      await cdp.send('Page.handleJavaScriptDialog', params, {
        sessionId: sid === 'default' ? undefined : sid,
      })
      pendingBySession.delete(sid)
      if (pending) {
        pushHistory({
          ...pending,
          handled: true,
          handledBy: 'manual',
          accept: Boolean(accept),
          handledAt: Date.now(),
        })
      }
      return {
        handled: true,
        accept: Boolean(accept),
        dialog: pending,
      }
    },
    dispose() {
      if (disposed) return
      disposed = true
      offOpening()
      offClosed()
      offDetached()
      pendingBySession.clear()
      armedBySession.clear()
      history.length = 0
    },
  }
}

/**
 * Resolve or lazily initialize a DialogTracker for a CDP connection.
 * @param {any} ctx
 */
function resolveDialogTracker(ctx) {
  if (ctx.dialogTracker) return ctx.dialogTracker
  let tracker = fallbackDialogTrackers.get(ctx.cdp)
  if (!tracker) {
    tracker = createDialogTracker(ctx.cdp)
    fallbackDialogTrackers.set(ctx.cdp, tracker)
  }
  return tracker
}

/**
 * Inspect, arm, or handle JavaScript dialogs (alert / confirm / prompt / beforeunload).
 *
 * @param {any} ctx
 * @param {{
 *   mode?: 'handle' | 'arm' | 'inspect',
 *   accept?: boolean,
 *   promptText?: string,
 *   once?: boolean,
 * }} options
 */
export async function dialog(ctx, { mode = 'handle', accept = true, promptText = '', once = true } = {}) {
  const tracker = resolveDialogTracker(ctx)
  const sessionId = ctx.sessionId

  if (mode === 'inspect') {
    return {
      mode: 'inspect',
      pending: tracker.getPending(sessionId),
      armed: tracker.getArmed(sessionId),
      history: tracker.getHistory(),
    }
  }

  if (mode === 'arm') {
    const rule = tracker.arm(sessionId, { accept, promptText, once })
    return {
      mode: 'arm',
      armed: true,
      accept: rule.accept,
      once: rule.once,
      pending: tracker.getPending(sessionId),
    }
  }

  if (mode === 'handle') {
    const res = await tracker.handle(sessionId, { accept, promptText })
    return {
      mode: 'handle',
      ...res,
    }
  }

  throw new ValidationError(`Unsupported dialog mode: ${String(mode)}`, {
    details: { supportedModes: ['handle', 'arm', 'inspect'] },
  })
}

/**
 * Temporarily mask all password inputs (including inside open Shadow DOM roots) in isolated world
 * before taking a screenshot, without mutating `.value` or using innerHTML (R2-05).
 * @param {any} executor
 * @param {string} sessionId
 * @param {string} frameId
 */
async function maskPasswordInputsInPage(executor, sessionId, frameId) {
  if (!executor || !sessionId || !frameId) return { token: null, count: 0 }
  const token = `__pw_mask_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
  try {
    const count = await executor.evaluateInIsolatedWorld(
      sessionId,
      frameId,
      (maskToken) => {
        /** @type {Array<{ el: HTMLElement, prevColor: string, prevShadow: string, prevCaret: string, prevFilter: string, prevBg: string }>} */
        const saved = []
        function walk(root) {
          for (const el of root.querySelectorAll('*')) {
            if (el.tagName === 'INPUT') {
              const t = String(
                el.getAttribute('type') || /** @type {HTMLInputElement} */ (el).type || '',
              ).toLowerCase()
              const ac = String(el.getAttribute('autocomplete') || '').toLowerCase()
              if (t === 'password' || ac === 'current-password' || ac === 'new-password') {
                const htmlEl = /** @type {HTMLElement} */ (el)
                saved.push({
                  el: htmlEl,
                  prevColor: htmlEl.style.color,
                  prevShadow: htmlEl.style.textShadow,
                  prevCaret: htmlEl.style.caretColor,
                  prevFilter: htmlEl.style.filter,
                  prevBg: htmlEl.style.backgroundColor,
                })
                htmlEl.style.color = 'transparent'
                htmlEl.style.textShadow = 'none'
                htmlEl.style.caretColor = 'transparent'
                htmlEl.style.filter = 'blur(8px)'
                htmlEl.style.backgroundColor = '#1e293b'
              }
            }
            if (el.shadowRoot) walk(el.shadowRoot)
          }
        }
        walk(document)
        globalThis.__spectraPwMasks = globalThis.__spectraPwMasks || {}
        globalThis.__spectraPwMasks[maskToken] = saved
        return saved.length
      },
      { args: [token] },
    )
    return { token, count: Number(count || 0) }
  } catch {
    return { token: null, count: 0 }
  }
}

/**
 * Restore previously masked password inputs inside isolated world.
 * @param {any} executor
 * @param {string} sessionId
 * @param {string} frameId
 * @param {string | null} token
 */
async function restorePasswordInputsInPage(executor, sessionId, frameId, token) {
  if (!executor || !sessionId || !frameId || !token) return
  try {
    await executor.evaluateInIsolatedWorld(
      sessionId,
      frameId,
      (maskToken) => {
        const store = globalThis.__spectraPwMasks
        const saved = store?.[maskToken]
        if (!Array.isArray(saved)) return
        for (const item of saved) {
          if (!item?.el?.style) continue
          item.el.style.color = item.prevColor
          item.el.style.textShadow = item.prevShadow
          item.el.style.caretColor = item.prevCaret
          item.el.style.filter = item.prevFilter
          item.el.style.backgroundColor = item.prevBg
        }
        delete store[maskToken]
      },
      { args: [token] },
    )
  } catch {
    // best-effort restore
  }
}

/**
 * Capture a viewport, element, or full-page screenshot (with 16384px max height protection
 * and automatic R2-05 password field masking).
 *
 * @param {any} ctx
 * @param {{
 *   fullPage?: boolean,
 *   ref?: string,
 *   selector?: string,
 *   format?: 'png' | 'jpeg' | 'webp',
 *   quality?: number,
 *   maskPasswords?: boolean,
 *   maxHeight?: number,
 *   signal?: AbortSignal,
 * }} options
 */
export async function screenshot(
  ctx,
  {
    fullPage = false,
    ref,
    selector,
    format = 'png',
    quality,
    maskPasswords = true,
    maxHeight = MAX_FULLPAGE_HEIGHT,
    signal,
  } = {},
) {
  const fmt = String(format || 'png').toLowerCase()
  if (!ALLOWED_IMAGE_FORMATS.has(fmt)) {
    throw new ValidationError(`Unsupported screenshot format: ${fmt}`, {
      details: { supportedFormats: [...ALLOWED_IMAGE_FORMATS] },
    })
  }
  if (quality !== undefined && fmt !== 'png') {
    const q = Number(quality)
    if (!Number.isFinite(q) || q < 0 || q > 100) {
      throw new ValidationError('Screenshot quality must be between 0 and 100')
    }
  }

  let sessionId = ctx.sessionId
  let frameId = ctx.frameId
  /** @type {{ x: number, y: number, width: number, height: number, scale: number } | undefined} */
  let clip
  let captureBeyondViewport = false
  let clamped = false

  if (ref && ctx.refRegistry) {
    const resolved = await ctx.refRegistry.resolveRef(ctx.profileId ?? 'default', ref, {
      cdp: ctx.cdp,
      router: ctx.router,
      executor: ctx.executor,
    })
    sessionId = resolved.sessionId ?? sessionId
    frameId = resolved.frameId ?? frameId
    if (resolved.rect && resolved.rect.width > 0 && resolved.rect.height > 0) {
      clip = {
        x: Math.max(0, resolved.rect.x),
        y: Math.max(0, resolved.rect.y),
        width: resolved.rect.width,
        height: Math.min(resolved.rect.height, MAX_FULLPAGE_HEIGHT),
        scale: 1,
      }
      captureBeyondViewport = true
    }
  } else if (selector && ctx.executor && sessionId && frameId) {
    const elemRect = await ctx.executor.evaluateInIsolatedWorld(
      sessionId,
      frameId,
      (sel) => {
        const el = document.querySelector(sel)
        if (!el) return null
        el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' })
        const r = el.getBoundingClientRect()
        return {
          x: r.left + window.scrollX,
          y: r.top + window.scrollY,
          width: r.width,
          height: r.height,
        }
      },
      { args: [selector], signal },
    )
    if (elemRect && elemRect.width > 0 && elemRect.height > 0) {
      clip = {
        x: Math.max(0, elemRect.x),
        y: Math.max(0, elemRect.y),
        width: elemRect.width,
        height: Math.min(elemRect.height, MAX_FULLPAGE_HEIGHT),
        scale: 1,
      }
      captureBeyondViewport = true
    }
  } else if (fullPage) {
    const metrics = await ctx.cdp.send('Page.getLayoutMetrics', {}, { sessionId, signal })
    const contentSize = metrics?.cssContentSize ?? metrics?.contentSize ?? {}
    const rawWidth = Math.max(1, Math.ceil(Number(contentSize.width) || 1280))
    const rawHeight = Math.max(1, Math.ceil(Number(contentSize.height) || 720))
    const heightLimit = Math.min(
      MAX_FULLPAGE_HEIGHT,
      typeof maxHeight === 'number' && Number.isFinite(maxHeight) && maxHeight > 0
        ? Math.floor(maxHeight)
        : MAX_FULLPAGE_HEIGHT,
    )
    const clampedHeight = Math.min(rawHeight, heightLimit)
    clamped = rawHeight > clampedHeight
    clip = {
      x: 0,
      y: 0,
      width: Math.min(rawWidth, MAX_FULLPAGE_HEIGHT),
      height: clampedHeight,
      scale: 1,
    }
    captureBeyondViewport = true
  }

  let maskToken = null
  let maskedCount = 0
  if (maskPasswords !== false && ctx.executor && sessionId && frameId) {
    const maskRes = await maskPasswordInputsInPage(ctx.executor, sessionId, frameId)
    maskToken = maskRes.token
    maskedCount = maskRes.count
  }

  try {
    /** @type {Record<string, unknown>} */
    const captureParams = {
      format: fmt,
      ...(quality !== undefined && fmt !== 'png' ? { quality: Math.round(Number(quality)) } : {}),
      ...(captureBeyondViewport ? { captureBeyondViewport: true } : {}),
      ...(clip ? { clip } : {}),
    }

    const res = await ctx.cdp.send('Page.captureScreenshot', captureParams, { sessionId, signal })
    const dataBase64 = typeof res?.data === 'string' ? res.data : ''
    return {
      format: fmt,
      dataBase64,
      byteLength: Buffer.byteLength(dataBase64, 'base64'),
      fullPage: Boolean(fullPage),
      maskedPasswords: maskPasswords !== false,
      maskedCount,
      clamped,
      ...(clip ? { clip } : {}),
    }
  } finally {
    if (maskToken) {
      await restorePasswordInputsInPage(ctx.executor, sessionId, frameId, maskToken)
    }
  }
}

/**
 * Create a per-profile DownloadTracker for tracking Browser.downloadWillBegin / Browser.downloadProgress.
 * @param {any} cdp
 */
export function createDownloadTracker(cdp) {
  if (!cdp || typeof cdp.on !== 'function') {
    throw new TypeError('createDownloadTracker requires a valid CdpConnection')
  }

  /** @type {Map<string, any>} */
  const downloads = new Map()
  /** @type {Set<(record: any) => void>} */
  const waiters = new Set()
  let disposed = false

  const notify = (record) => {
    for (const fn of [...waiters]) {
      try {
        fn(record)
      } catch {
        // isolate waiter errors
      }
    }
  }

  const offBegin = cdp.on('Browser.downloadWillBegin', (params) => {
    if (disposed || !params?.guid) return
    const guid = String(params.guid)
    const record = {
      guid,
      frameId: params.frameId ?? null,
      url: redactSensitiveText(params.url ?? ''),
      suggestedFilename: String(params.suggestedFilename ?? ''),
      state: 'inProgress',
      totalBytes: 0,
      receivedBytes: 0,
      startedAt: Date.now(),
      updatedAt: Date.now(),
    }
    downloads.set(guid, record)
    notify(record)
  })

  const offProgress = cdp.on('Browser.downloadProgress', (params) => {
    if (disposed || !params?.guid) return
    const guid = String(params.guid)
    const existing = downloads.get(guid) ?? {
      guid,
      frameId: null,
      url: '',
      suggestedFilename: '',
      startedAt: Date.now(),
    }
    const updated = {
      ...existing,
      totalBytes: Number(params.totalBytes ?? existing.totalBytes ?? 0),
      receivedBytes: Number(params.receivedBytes ?? existing.receivedBytes ?? 0),
      state: String(params.state ?? 'inProgress'),
      updatedAt: Date.now(),
    }
    downloads.set(guid, updated)
    notify(updated)
  })

  return {
    list() {
      return [...downloads.values()]
    },
    subscribe(fn) {
      waiters.add(fn)
      return () => {
        waiters.delete(fn)
      }
    },
    dispose() {
      if (disposed) return
      disposed = true
      offBegin()
      offProgress()
      waiters.clear()
      downloads.clear()
    },
  }
}

/**
 * Enable Browser.setDownloadBehavior(allowAndName) and wait until a matching download completes or is canceled.
 *
 * @param {any} ctx
 * @param {{
 *   downloadsDir?: string,
 *   filenameContains?: string,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 * }} [options]
 */
export async function waitDownload(ctx, { downloadsDir, filenameContains, timeoutMs = 30_000, signal } = {}) {
  if (!downloadsDir || typeof downloadsDir !== 'string' || downloadsDir.trim().length === 0) {
    throw new ValidationError('waitDownload requires a non-empty downloadsDir')
  }
  if (signal?.aborted) {
    const err = new Error('waitDownload aborted')
    err.name = 'AbortError'
    throw err
  }

  const resolvedDir = resolve(downloadsDir)
  mkdirSync(resolvedDir, { recursive: true })

  await ctx.cdp.send('Browser.setDownloadBehavior', {
    behavior: 'allowAndName',
    downloadPath: resolvedDir,
    eventsEnabled: true,
  })

  const needle =
    typeof filenameContains === 'string' && filenameContains.trim().length > 0
      ? filenameContains.trim().toLowerCase()
      : ''
  const effectiveTimeout =
    typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 30_000
  const startedAt = Date.now()

  const ownedTracker = !ctx.downloadTracker
  const tracker = ctx.downloadTracker ?? createDownloadTracker(ctx.cdp)

  const matchesRecord = (rec) => {
    if (!rec) return false
    if (
      needle &&
      !String(rec.suggestedFilename || '')
        .toLowerCase()
        .includes(needle)
    ) {
      return false
    }
    return rec.state === 'completed' || rec.state === 'canceled'
  }

  const formatRecord = (rec) => ({
    status: rec.state,
    completed: rec.state === 'completed',
    guid: rec.guid,
    suggestedFilename: rec.suggestedFilename,
    filePath: join(resolvedDir, rec.guid),
    downloadsDir: resolvedDir,
    url: rec.url,
    totalBytes: rec.totalBytes,
    receivedBytes: rec.receivedBytes,
    elapsedMs: Date.now() - startedAt,
  })

  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false
    /** @type {ReturnType<typeof setTimeout> | null} */
    let timer = null
    let unsub = () => {}

    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer)
        timer = null
      }
      unsub()
      if (signal) signal.removeEventListener('abort', onAbort)
      if (ownedTracker) tracker.dispose()
    }

    const onAbort = () => {
      if (settled) return
      settled = true
      cleanup()
      const err = new Error('waitDownload aborted')
      err.name = 'AbortError'
      rejectPromise(err)
    }

    const onUpdate = (rec) => {
      if (settled) return
      if (!matchesRecord(rec)) return
      settled = true
      cleanup()
      resolvePromise(formatRecord(rec))
    }

    unsub = tracker.subscribe(onUpdate)

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true })
    }

    timer = setTimeout(() => {
      if (settled) return
      settled = true
      const activeDownloads = tracker.list().map((d) => ({
        guid: d.guid,
        suggestedFilename: d.suggestedFilename,
        state: d.state,
        receivedBytes: d.receivedBytes,
        totalBytes: d.totalBytes,
      }))
      cleanup()
      rejectPromise(
        new SpectraError('DOWNLOAD_TIMEOUT', `Timed out waiting for download after ${effectiveTimeout}ms`, {
          status: 408,
          retryable: true,
          details: {
            reasonCode: 'DOWNLOAD_TIMEOUT',
            timeoutMs: effectiveTimeout,
            filenameContains: filenameContains ?? null,
            activeDownloads,
          },
        }),
      )
    }, effectiveTimeout)
  })
}
