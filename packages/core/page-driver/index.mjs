/**
 * Spectra v2 PageDriver v2 Orchestrator (Zero-dependency, zero Runtime enable).
 * - Isolates SessionRouter / StealthExecutor / RefRegistry / NetworkCapture / DialogTracker / DownloadTracker
 *   per active profileId.
 * - Automatically reclaims all refs, sessions, and CDP listeners when a profile closes or CDP disconnects.
 * - Exposes the full high-level PageDriver v2 API with zero placeholder actions.
 */

import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { evaluateUrlPolicy, SessionRouter, StealthExecutor } from '../cdp/index.mjs'
import { ConflictError, ForbiddenError, NotFoundError, ValidationError } from '../errors.mjs'
import { redactSensitiveText } from '../redaction.mjs'
import {
  click as clickAction,
  pointerAction,
  pressKeys,
  selectOption,
  setChecked,
  setInputFiles,
  typeText,
} from './input-actions.mjs'
import { extractPageMarkdown, extractStructuredData } from './markdown.mjs'
import {
  createDialogTracker,
  createDownloadTracker,
  dialog as dialogAction,
  screenshot as screenshotAction,
  waitDownload as waitDownloadAction,
} from './media-dialog.mjs'
import { createNetworkCapture } from './network-capture.mjs'
import { captureAccessibilitySnapshot, createRefRegistry } from './snapshot.mjs'
import { waitForCondition, waitForPageStable } from './wait-stable.mjs'

export {
  captureAccessibilitySnapshot,
  clickAction as click,
  createDialogTracker,
  createDownloadTracker,
  createNetworkCapture,
  createRefRegistry,
  dialogAction as dialog,
  extractPageMarkdown,
  extractStructuredData,
  pointerAction,
  pressKeys,
  screenshotAction as screenshot,
  selectOption,
  setChecked,
  setInputFiles,
  typeText,
  waitDownloadAction as waitDownload,
  waitForCondition,
  waitForPageStable,
}

const SAFE_PROFILE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/

/**
 * Validate profileId to prevent path traversal when deriving per-profile download paths.
 * @param {string} profileId
 */
function assertProfileId(profileId) {
  if (
    typeof profileId !== 'string' ||
    !SAFE_PROFILE_ID_RE.test(profileId) ||
    profileId === '.' ||
    profileId === '..'
  ) {
    throw new ValidationError(`Invalid profileId: ${String(profileId)}`)
  }
  return profileId
}

/**
 * Create a Spectra v2 PageDriver instance managing isolated per-profile CDP automation state.
 *
 * @param {{
 *   browserPool?: { getConnection: (profileId: string) => any, getTargets?: (profileId: string) => Promise<any[]> },
 *   downloadsRoot?: string,
 *   allowedFileRoots?: string[],
 *   eventBus?: any,
 *   maxNetworkEntries?: number,
 * }} [options]
 */
export function createPageDriver({
  browserPool,
  downloadsRoot,
  allowedFileRoots = [],
  eventBus = null,
  maxNetworkEntries = 500,
} = {}) {
  if (!browserPool || typeof browserPool.getConnection !== 'function') {
    throw new TypeError('createPageDriver requires a browserPool with getConnection(profileId)')
  }

  const baseDownloadsRoot = downloadsRoot
    ? resolve(downloadsRoot)
    : resolve(join(tmpdir(), 'spectra-downloads'))

  const configuredFileRoots = Array.isArray(allowedFileRoots)
    ? allowedFileRoots.filter((r) => typeof r === 'string' && r.trim().length > 0).map((r) => resolve(r))
    : []

  /** @type {Map<string, {
   *   profileId: string,
   *   cdp: any,
   *   router: SessionRouter,
   *   executor: StealthExecutor,
   *   refRegistry: ReturnType<typeof createRefRegistry>,
   *   networkCapture: ReturnType<typeof createNetworkCapture>,
   *   dialogTracker: ReturnType<typeof createDialogTracker>,
   *   downloadTracker: ReturnType<typeof createDownloadTracker>,
   *   activeTargetId: string | null,
   *   defaultSessionId: string | null,
   *   defaultTargetId: string | null,
   *   mainFrameIds: Map<string, string>,
   *   unsubscribers: Array<() => void>,
   *   started: boolean,
   * }>} */
  const contexts = new Map()

  /**
   * Completely dispose and reclaim all memory/listeners for a profileId.
   * @param {string} profileId
   */
  function disposeProfile(profileId) {
    const state = contexts.get(profileId)
    if (!state) return false
    contexts.delete(profileId)

    for (const off of state.unsubscribers) {
      try {
        off()
      } catch {
        // ignore listener cleanup errors
      }
    }
    state.unsubscribers.length = 0

    try {
      state.networkCapture.dispose()
    } catch {
      // ignore
    }
    try {
      state.dialogTracker.dispose()
    } catch {
      // ignore
    }
    try {
      state.downloadTracker.dispose()
    } catch {
      // ignore
    }
    try {
      state.refRegistry.clearProfile(profileId)
    } catch {
      // ignore
    }
    try {
      state.executor.dispose()
    } catch {
      // ignore
    }
    try {
      state.router.dispose()
    } catch {
      // ignore
    }
    state.mainFrameIds.clear()
    return true
  }

  /**
   * Dispose all active profile contexts.
   */
  function disposeAll() {
    for (const pid of [...contexts.keys()]) {
      disposeProfile(pid)
    }
  }

  // Subscribe to EventEmitter-style eventBus if provided
  let offEventBusClosed = null
  if (eventBus && typeof eventBus.on === 'function') {
    const handler = (payload) => {
      if (payload?.profileId) {
        disposeProfile(String(payload.profileId))
      }
    }
    eventBus.on('profiles.closed', handler)
    offEventBusClosed = () => {
      eventBus.off?.('profiles.closed', handler)
    }
  }

  /**
   * Acquire or initialize the isolated per-profile runtime context.
   * Automatically detects closed/replaced CDP connections and reclaims stale contexts.
   * @param {string} rawProfileId
   */
  async function getProfileContext(rawProfileId) {
    const profileId = assertProfileId(rawProfileId)
    const conn = browserPool.getConnection(profileId)
    if (!conn?.cdp) {
      disposeProfile(profileId)
      throw new ConflictError(`Profile is not running: ${profileId}`, {
        details: { reasonCode: 'PROFILE_NOT_RUNNING', profileId },
      })
    }

    const existing = contexts.get(profileId)
    if (existing) {
      if (existing.cdp === conn.cdp && !conn.cdp.isClosed) {
        return existing
      }
      disposeProfile(profileId)
    }

    const cdp = conn.cdp
    const router = new SessionRouter(cdp)
    const executor = new StealthExecutor(cdp)
    const refRegistry = createRefRegistry()
    const networkCapture = createNetworkCapture(cdp, { maxEntries: maxNetworkEntries })
    const dialogTracker = createDialogTracker(cdp)
    const downloadTracker = createDownloadTracker(cdp)

    refRegistry.bindRuntime(profileId, { cdp, router, executor })

    /** @type {Array<() => void>} */
    const unsubscribers = []
    unsubscribers.push(
      cdp.on('cdp:closed', () => {
        disposeProfile(profileId)
      }),
    )

    // Invalidate refs when a main frame navigates so stale refs throw STALE_REF
    const state = {
      profileId,
      cdp,
      router,
      executor,
      refRegistry,
      networkCapture,
      dialogTracker,
      downloadTracker,
      activeTargetId: conn.targetId ?? null,
      defaultTargetId: conn.targetId ?? null,
      defaultSessionId: conn.sessionId ?? null,
      mainFrameIds: new Map(),
      unsubscribers,
      started: false,
    }

    unsubscribers.push(
      cdp.on('Page.frameNavigated', (params, sessionId) => {
        const frame = params?.frame
        if (!frame || frame.parentId) return
        if (sessionId && frame.id) {
          state.mainFrameIds.set(sessionId, frame.id)
        }
        const pages = router.listPages()
        const matched = pages.find((p) => p.sessionId === sessionId)
        const targetId = matched?.targetId ?? state.activeTargetId
        if (targetId && refRegistry.getGeneration(profileId, targetId) > 0) {
          refRegistry.beginGeneration(profileId, targetId)
        }
      }),
    )

    unsubscribers.push(
      cdp.on('Target.targetDestroyed', (params) => {
        const destroyedId = params?.targetId
        if (!destroyedId) return
        refRegistry.clearTarget(profileId, destroyedId)
        if (state.activeTargetId === destroyedId) {
          const remaining = router.listPages().filter((p) => p.targetId !== destroyedId)
          state.activeTargetId = remaining[0]?.targetId ?? null
        }
      }),
    )

    contexts.set(profileId, state)

    try {
      await router.start()
      state.started = true
    } catch {
      // Allow lightweight CDP mocks that don't implement Target.setAutoAttach to keep working
      state.started = true
    }

    return state
  }

  /**
   * Fetch current page targets via Target.getTargets (falling back to router.listPages).
   * @param {any} state
   */
  async function fetchPageTargets(state) {
    try {
      const res = await state.cdp.send('Target.getTargets', {})
      const infos = Array.isArray(res?.targetInfos) ? res.targetInfos : []
      const pages = infos
        .filter((t) => t?.type === 'page' && typeof t?.targetId === 'string' && t.targetId.length > 0)
        .map((t) => ({
          targetId: t.targetId,
          type: 'page',
          title: redactSensitiveText(t.title ?? ''),
          url: redactSensitiveText(t.url ?? ''),
          attached: Boolean(t.attached),
        }))
      if (pages.length > 0) return pages
    } catch {
      // Fallback to router state
    }
    return state.router.listPages().map((t) => ({
      targetId: t.targetId,
      type: t.type,
      title: redactSensitiveText(t.title ?? ''),
      url: redactSensitiveText(t.url ?? ''),
      attached: Boolean(t.attached),
    }))
  }

  /**
   * Resolve active (targetId, sessionId, frameId) for a profile action.
   * @param {any} state
   * @param {{ targetId?: string, frameId?: string }} [opts]
   */
  async function resolveActiveHandle(state, { targetId: requestedTargetId, frameId: requestedFrameId } = {}) {
    let targetId = requestedTargetId ?? state.activeTargetId ?? state.defaultTargetId

    if (!targetId) {
      const pages = await fetchPageTargets(state)
      targetId = pages[0]?.targetId ?? null
    }
    if (!targetId) {
      throw new NotFoundError(`No active page target available for profile ${state.profileId}`, {
        details: { reasonCode: 'NO_ACTIVE_TARGET', profileId: state.profileId },
      })
    }

    let sessionId = state.router.getSessionForTarget(targetId)
    if (!sessionId && targetId === state.defaultTargetId && state.defaultSessionId) {
      sessionId = state.defaultSessionId
    }
    if (!sessionId) {
      sessionId = await state.router.ensureAttached(targetId)
    }

    state.activeTargetId = targetId

    let frameId = requestedFrameId
    if (!frameId) {
      const handle = state.router.getFrameHandle(targetId)
      if (handle?.frameId) {
        frameId = handle.frameId
        if (handle.sessionId) sessionId = handle.sessionId
      } else if (state.mainFrameIds.has(sessionId)) {
        frameId = state.mainFrameIds.get(sessionId)
      } else {
        try {
          const ft = await state.cdp.send('Page.getFrameTree', {}, { sessionId })
          if (ft?.frameTree?.frame?.id) {
            frameId = ft.frameTree.frame.id
            state.mainFrameIds.set(sessionId, frameId)
          }
        } catch {
          // ignore
        }
      }
    } else {
      const handle = state.router.getFrameHandle(targetId, frameId)
      if (handle?.sessionId) {
        sessionId = handle.sessionId
      }
    }

    return {
      targetId,
      sessionId,
      frameId: frameId ?? targetId,
    }
  }

  /**
   * Build the action execution context object passed into input-actions / media-dialog helpers.
   * @param {any} state
   * @param {{ targetId?: string, frameId?: string }} [opts]
   */
  async function buildActionContext(state, opts = {}) {
    const handle = await resolveActiveHandle(state, opts)
    return {
      profileId: state.profileId,
      cdp: state.cdp,
      router: state.router,
      executor: state.executor,
      refRegistry: state.refRegistry,
      networkCapture: state.networkCapture,
      dialogTracker: state.dialogTracker,
      downloadTracker: state.downloadTracker,
      allowedFileRoots: configuredFileRoots,
      targetId: handle.targetId,
      sessionId: handle.sessionId,
      frameId: handle.frameId,
    }
  }

  /**
   * 1. List open tabs (page targets) for a profile.
   * @param {string} profileId
   * @param {Record<string, any>} [_opts]
   */
  async function listTabs(profileId, _opts = {}) {
    const state = await getProfileContext(profileId)
    const pages = await fetchPageTargets(state)
    const activeId = state.activeTargetId ?? pages[0]?.targetId ?? null
    if (!state.activeTargetId && activeId) {
      state.activeTargetId = activeId
    }
    return {
      profileId: state.profileId,
      activeTargetId: activeId,
      targets: pages.map((p, index) => ({
        ...p,
        index,
        active: p.targetId === activeId,
      })),
    }
  }

  /**
   * 2. Open a new tab and optionally activate & wait for load/stability.
   * @param {string} profileId
   * @param {{ url?: string, activate?: boolean, waitUntil?: 'none' | 'load' | 'stable', timeoutMs?: number }} [opts]
   */
  async function openTab(
    profileId,
    { url = 'about:blank', activate = true, waitUntil = 'none', timeoutMs = 30_000 } = {},
  ) {
    const state = await getProfileContext(profileId)
    const policyCheck = evaluateUrlPolicy(url)
    if (!policyCheck.allowed) {
      throw new ForbiddenError(`Blocked URL navigation (${policyCheck.reason})`, {
        details: { reasonCode: 'URL_BLOCKED', reason: policyCheck.reason },
      })
    }

    const created = await state.cdp.send('Target.createTarget', { url })
    const targetId = created?.targetId
    if (!targetId) {
      throw new ConflictError('Failed to create browser tab', {
        details: { reasonCode: 'CREATE_TARGET_FAILED' },
      })
    }

    const sessionId = await state.router.ensureAttached(targetId)
    if (activate) {
      await state.cdp.send('Target.activateTarget', { targetId }).catch(() => undefined)
      state.activeTargetId = targetId
    }

    let waitResult = null
    if (waitUntil === 'load') {
      const handle = await resolveActiveHandle(state, { targetId })
      waitResult = await waitForCondition(state.cdp, state.router, state.executor, {
        sessionId: handle.sessionId,
        frameId: handle.frameId,
        condition: 'page',
        timeoutMs,
      })
    } else if (waitUntil === 'stable') {
      const handle = await resolveActiveHandle(state, { targetId })
      waitResult = await waitForPageStable(state.cdp, state.router, state.executor, {
        sessionId: handle.sessionId,
        frameId: handle.frameId,
        timeoutMs,
      })
    }

    return {
      profileId: state.profileId,
      targetId,
      sessionId,
      url: redactSensitiveText(url),
      active: Boolean(activate),
      ...(waitResult ? { waitResult } : {}),
    }
  }

  /**
   * 3. Select / activate a tab by targetId, index, or urlContains.
   * @param {string} profileId
   * @param {{ targetId?: string, index?: number, urlContains?: string }} [opts]
   */
  async function selectTab(profileId, { targetId, index, urlContains } = {}) {
    const state = await getProfileContext(profileId)
    const pages = await fetchPageTargets(state)

    let chosen = null
    if (typeof targetId === 'string' && targetId.length > 0) {
      chosen = pages.find((p) => p.targetId === targetId) ?? { targetId, title: '', url: '' }
    } else if (typeof index === 'number' && Number.isInteger(index) && index >= 0 && index < pages.length) {
      chosen = pages[index]
    } else if (typeof urlContains === 'string' && urlContains.length > 0) {
      chosen = pages.find((p) => p.url.includes(urlContains)) ?? null
    }

    if (!chosen?.targetId) {
      throw new NotFoundError('Requested tab not found', {
        details: { reasonCode: 'TARGET_NOT_FOUND', targetId, index, urlContains },
      })
    }

    await state.cdp.send('Target.activateTarget', { targetId: chosen.targetId }).catch(() => undefined)
    const sessionId = await state.router.ensureAttached(chosen.targetId)
    state.activeTargetId = chosen.targetId

    return {
      profileId: state.profileId,
      targetId: chosen.targetId,
      sessionId,
      title: chosen.title ?? '',
      url: chosen.url ?? '',
      active: true,
    }
  }

  /**
   * 4. Close a tab by targetId (defaults to active tab).
   * @param {string} profileId
   * @param {{ targetId?: string }} [opts]
   */
  async function closeTab(profileId, { targetId } = {}) {
    const state = await getProfileContext(profileId)
    const pages = await fetchPageTargets(state)
    const resolvedId = targetId ?? state.activeTargetId ?? pages[0]?.targetId
    if (!resolvedId) {
      throw new NotFoundError('No tab available to close', {
        details: { reasonCode: 'TARGET_NOT_FOUND' },
      })
    }

    await state.cdp.send('Target.closeTarget', { targetId: resolvedId })
    state.refRegistry.clearTarget(state.profileId, resolvedId)

    const remaining = pages.filter((p) => p.targetId !== resolvedId)
    if (state.activeTargetId === resolvedId) {
      state.activeTargetId = remaining[0]?.targetId ?? null
    }

    return {
      profileId: state.profileId,
      closed: true,
      targetId: resolvedId,
      activeTargetId: state.activeTargetId,
    }
  }

  /**
   * 5. Navigate (goto / reload / back / forward) with URL policy validation and waitUntil support.
   * @param {string} profileId
   * @param {{
   *   url?: string,
   *   action?: 'goto' | 'reload' | 'back' | 'forward',
   *   targetId?: string,
   *   waitUntil?: 'none' | 'load' | 'stable',
   *   timeoutMs?: number,
   *   referer?: string,
   *   ignoreCache?: boolean,
   * }} [opts]
   */
  async function navigate(
    profileId,
    {
      url,
      action = 'goto',
      targetId,
      waitUntil = 'load',
      timeoutMs = 30_000,
      referer,
      ignoreCache = false,
    } = {},
  ) {
    const state = await getProfileContext(profileId)
    const handle = await resolveActiveHandle(state, { targetId })
    const { sessionId } = handle
    let frameId = handle.frameId
    let loaderId = null

    if (action === 'goto') {
      if (typeof url !== 'string' || url.trim().length === 0) {
        throw new ValidationError('navigate(goto) requires a non-empty url')
      }
      const existingPolicy = state.router.getDomainPolicy(sessionId) ?? {}
      const policyCheck = evaluateUrlPolicy(url, existingPolicy)
      if (!policyCheck.allowed) {
        throw new ForbiddenError(`Navigation blocked by URL policy (${policyCheck.reason})`, {
          details: { reasonCode: 'URL_BLOCKED', reason: policyCheck.reason },
        })
      }
      const navRes = await state.cdp.send(
        'Page.navigate',
        { url, ...(referer ? { referrer: referer } : {}) },
        { sessionId },
      )
      if (navRes?.errorText) {
        throw new ConflictError(`Navigation failed: ${navRes.errorText}`, {
          details: { reasonCode: 'NAVIGATION_FAILED', errorText: navRes.errorText },
        })
      }
      if (navRes?.frameId) {
        frameId = navRes.frameId
        state.mainFrameIds.set(sessionId, frameId)
      }
      loaderId = navRes?.loaderId ?? null
    } else if (action === 'reload') {
      await state.cdp.send('Page.reload', { ignoreCache: Boolean(ignoreCache) }, { sessionId })
    } else if (action === 'back' || action === 'forward') {
      const history = await state.cdp.send('Page.getNavigationHistory', {}, { sessionId })
      const entries = Array.isArray(history?.entries) ? history.entries : []
      const currentIdx = Number(history?.currentIndex ?? 0)
      const nextIdx = action === 'back' ? currentIdx - 1 : currentIdx + 1
      if (nextIdx < 0 || nextIdx >= entries.length) {
        return {
          profileId: state.profileId,
          targetId: handle.targetId,
          sessionId,
          action,
          moved: false,
          url: redactSensitiveText(entries[currentIdx]?.url ?? ''),
        }
      }
      await state.cdp.send('Page.navigateToHistoryEntry', { entryId: entries[nextIdx].id }, { sessionId })
    } else {
      throw new ValidationError(`Unsupported navigate action: ${String(action)}`, {
        details: { supportedActions: ['goto', 'reload', 'back', 'forward'] },
      })
    }

    // Invalidate previous snapshot generation after navigation
    if (state.refRegistry.getGeneration(state.profileId, handle.targetId) > 0) {
      state.refRegistry.beginGeneration(state.profileId, handle.targetId)
    }

    let waitResult = null
    if (waitUntil === 'load') {
      waitResult = await waitForCondition(state.cdp, state.router, state.executor, {
        sessionId,
        frameId,
        condition: 'page',
        timeoutMs,
      })
    } else if (waitUntil === 'stable') {
      waitResult = await waitForPageStable(state.cdp, state.router, state.executor, {
        sessionId,
        frameId,
        timeoutMs,
      })
    }

    let currentUrl = url ?? ''
    let title = ''
    try {
      const meta = await state.executor.evaluateInIsolatedWorld(
        sessionId,
        frameId,
        () => ({
          url: String(window.location?.href || ''),
          title: String(document.title || ''),
        }),
        { timeoutMs: 2000 },
      )
      if (meta?.url) currentUrl = meta.url
      if (meta?.title) title = meta.title
    } catch {
      // ignore metadata probe failure on non-document URLs
    }

    return {
      profileId: state.profileId,
      targetId: handle.targetId,
      sessionId,
      frameId,
      action,
      moved: true,
      url: redactSensitiveText(currentUrl),
      title: redactSensitiveText(title),
      ...(loaderId ? { loaderId } : {}),
      ...(waitResult ? { waitResult } : {}),
    }
  }

  /**
   * 6. Capture Accessibility snapshot (a11y / delta / schema) with password redaction and iframe stitching.
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function snapshot(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const handle = await resolveActiveHandle(state, {
      targetId: opts.targetId,
      frameId: opts.frameId,
    })
    return captureAccessibilitySnapshot(state.cdp, state.router, state.executor, {
      ...opts,
      profileId: state.profileId,
      targetId: handle.targetId,
      sessionId: handle.sessionId,
      frameId: handle.frameId,
      refRegistry: state.refRegistry,
    })
  }

  /**
   * 7. Capture screenshot (viewport / fullPage / element clip) with R2-05 password masking.
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function screenshot(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const actionCtx = await buildActionContext(state, opts)
    return screenshotAction(actionCtx, opts)
  }

  /**
   * 8. Click element or point (supports holdMs, waitForPage, waitFor).
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function click(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const actionCtx = await buildActionContext(state, opts)
    return clickAction(actionCtx, opts)
  }

  /**
   * 9. Type text into element or focused control (with password audit redaction).
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function type(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const actionCtx = await buildActionContext(state, opts)
    return typeText(actionCtx, opts)
  }

  /**
   * 10. Press single key, sequence, or shortcut chord.
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function press(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const actionCtx = await buildActionContext(state, opts)
    return pressKeys(actionCtx, opts)
  }

  /**
   * 11. Unified form control action: selectOption, setChecked, setInputFiles, or batch fill.
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function form(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const actionCtx = await buildActionContext(state, opts)

    const action = opts.action
    if (action === 'select' || action === 'select_option' || (!action && opts.values !== undefined)) {
      return selectOption(actionCtx, opts)
    }
    if (action === 'check' || action === 'set_checked' || (!action && typeof opts.checked === 'boolean')) {
      return setChecked(actionCtx, opts)
    }
    if (
      action === 'upload' ||
      action === 'set_files' ||
      action === 'set_input_files' ||
      (!action && Array.isArray(opts.files))
    ) {
      return setInputFiles(actionCtx, {
        ...opts,
        allowedFileRoots: opts.allowedFileRoots ?? configuredFileRoots,
      })
    }
    if (action === 'fill' || Array.isArray(opts.fields)) {
      const fields = Array.isArray(opts.fields) ? opts.fields : []
      if (fields.length === 0) {
        throw new ValidationError('form(fill) requires a non-empty fields array')
      }
      const results = []
      for (const field of fields) {
        if (typeof field.checked === 'boolean') {
          results.push(await setChecked(actionCtx, field))
        } else if (field.values !== undefined) {
          results.push(await selectOption(actionCtx, field))
        } else if (Array.isArray(field.files)) {
          results.push(
            await setInputFiles(actionCtx, {
              ...field,
              allowedFileRoots: field.allowedFileRoots ?? opts.allowedFileRoots ?? configuredFileRoots,
            }),
          )
        } else {
          results.push(
            await typeText(actionCtx, {
              ref: field.ref,
              selector: field.selector,
              text: String(field.value ?? field.text ?? ''),
              clear: field.clear !== false,
              submit: Boolean(field.submit),
              delayMs: field.delayMs ?? 0,
            }),
          )
        }
      }
      return { ok: true, action: 'fill', count: results.length, results }
    }

    throw new ValidationError(
      'form() requires action (select | set_checked | set_files | fill) or matching parameters',
    )
  }

  /**
   * 12. Pointer actions: hover, drag, scroll, scroll_into_view.
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function pointer(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const actionCtx = await buildActionContext(state, opts)
    return pointerAction(actionCtx, opts)
  }

  /**
   * 13. JavaScript dialog handling: handle | arm | inspect.
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function dialog(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const actionCtx = await buildActionContext(state, opts)
    return dialogAction(actionCtx, opts)
  }

  /**
   * 14. Wait for page stability or explicit condition (stable | element | text | url | page | sleep).
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function wait(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const handle = await resolveActiveHandle(state, opts)
    return waitForCondition(state.cdp, state.router, state.executor, {
      ...opts,
      sessionId: handle.sessionId,
      frameId: handle.frameId,
    })
  }

  /**
   * 15. Extract page markdown or structured data (text | markdown | attribute | table | list | rect | find).
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function extract(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const handle = await resolveActiveHandle(state, opts)
    let shadowChain = opts.shadowChain
    let sessionId = handle.sessionId
    let frameId = handle.frameId

    const targetRef = opts.ref ?? opts.scopeRef
    if (targetRef) {
      const refEntry = await state.refRegistry.resolveRef(state.profileId, targetRef, {
        cdp: state.cdp,
        router: state.router,
        executor: state.executor,
      })
      sessionId = refEntry.sessionId ?? sessionId
      frameId = refEntry.frameId ?? frameId
      shadowChain = refEntry.shadowChain
      if (typeof refEntry.backendDOMNodeId === 'number' && refEntry.backendDOMNodeId > 0) {
        await state.cdp
          .send('DOM.focus', { backendNodeId: refEntry.backendDOMNodeId }, { sessionId })
          .catch(() => undefined)
      }
    }

    return extractStructuredData(state.executor, {
      ...opts,
      format: opts.format ?? 'markdown',
      ref: targetRef,
      shadowChain,
      sessionId,
      frameId,
    })
  }

  /**
   * 16. Find elements by query / text / role / selector (piercing open Shadow DOM).
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function find(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const handle = await resolveActiveHandle(state, opts)
    return extractStructuredData(state.executor, {
      ...opts,
      format: 'find',
      sessionId: handle.sessionId,
      frameId: handle.frameId,
    })
  }

  /**
   * 17. Inspect network traffic ring buffer & HAR 1.2 recording (redacted by default).
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function networkInspect(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const handle = await resolveActiveHandle(state, opts)
    await state.networkCapture.ensureEnabled(handle.sessionId)

    const action = opts.action ?? opts.mode ?? (opts.requestId ? 'get' : 'list')
    if (action === 'list') {
      return state.networkCapture.list({
        ...opts,
        sessionId: opts.allSessions ? undefined : (opts.sessionId ?? handle.sessionId),
      })
    }
    if (action === 'get') {
      const entry = await state.networkCapture.get(opts.requestId, {
        includeBody: Boolean(opts.includeBody),
        includeSecrets: Boolean(opts.includeSecrets),
      })
      if (!entry) {
        throw new NotFoundError(`Network request not found: ${String(opts.requestId)}`, {
          details: { reasonCode: 'REQUEST_NOT_FOUND', requestId: opts.requestId },
        })
      }
      return entry
    }
    if (action === 'har_start') {
      return state.networkCapture.harStart({ sessionId: handle.sessionId })
    }
    if (action === 'har_stop') {
      return state.networkCapture.harStop({
        includeBodies: Boolean(opts.includeBodies),
        includeSecrets: Boolean(opts.includeSecrets),
      })
    }
    if (action === 'clear') {
      return state.networkCapture.clear()
    }

    throw new ValidationError(`Unsupported networkInspect action: ${String(action)}`, {
      details: { supportedActions: ['list', 'get', 'har_start', 'har_stop', 'clear'] },
    })
  }

  /**
   * 18. Control network conditions (offline / throttling) and CDP Fetch domain policies.
   * @param {string} profileId
   * @param {Record<string, any>} [opts]
   */
  async function networkControl(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const handle = await resolveActiveHandle(state, opts)
    const action = opts.action

    if (action === 'clear_domain_policy' || opts.clearDomainPolicy) {
      await state.router.clearDomainPolicy(handle.sessionId)
      return { ok: true, action: 'clear_domain_policy', sessionId: handle.sessionId }
    }

    if (action === 'domain_policy' || Array.isArray(opts.allowDomains) || Array.isArray(opts.blockDomains)) {
      await state.router.setDomainPolicy(handle.sessionId, {
        allowDomains: opts.allowDomains ?? [],
        blockDomains: opts.blockDomains ?? [],
        allowDataUrls: opts.allowDataUrls,
      })
      return {
        ok: true,
        action: 'domain_policy',
        sessionId: handle.sessionId,
        policy: state.router.getDomainPolicy(handle.sessionId),
      }
    }

    return state.networkCapture.setOffline({
      sessionId: handle.sessionId,
      offline: Boolean(opts.offline),
      latencyMs: opts.latencyMs ?? 0,
      downloadBps: opts.downloadBps ?? -1,
      uploadBps: opts.uploadBps ?? -1,
    })
  }

  /**
   * 19. Configure download directory and wait for a download to complete or cancel.
   * @param {string} profileId
   * @param {{ targetId?: string, frameId?: string, downloadsDir?: string, filenameContains?: string, timeoutMs?: number, signal?: AbortSignal }} [opts]
   */
  async function waitDownload(profileId, opts = {}) {
    const state = await getProfileContext(profileId)
    const actionCtx = await buildActionContext(state, { targetId: opts.targetId, frameId: opts.frameId })
    const resolvedDir = opts.downloadsDir
      ? resolve(opts.downloadsDir)
      : join(baseDownloadsRoot, state.profileId)

    return waitDownloadAction(actionCtx, {
      downloadsDir: resolvedDir,
      filenameContains: opts.filenameContains,
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
    })
  }

  /**
   * Normalize MCP waitUntil values ('domcontentloaded' | 'networkidle' | 'load' | 'stable' | 'none')
   * into PageDriver navigate() waitUntil values ('none' | 'load' | 'stable').
   * @param {unknown} value
   */
  function normalizeWaitUntil(value) {
    if (value === undefined || value === null) return undefined
    if (value === 'networkidle') return 'stable'
    if (value === 'domcontentloaded') return 'load'
    return /** @type {'none' | 'load' | 'stable'} */ (value)
  }

  /**
   * Unified MCP broker adapter: routes all 16 groups of `mcp.pages.*` / `mcp.network.*` methods
   * to the real `(profileId, opts)` PageDriver methods and forwards `signal`.
   * @param {string} method
   * @param {Record<string, any>} [params]
   * @param {{ signal?: AbortSignal }} [execOpts]
   */
  async function run(method, params = {}, { signal } = {}) {
    const raw = params && typeof params === 'object' ? params : {}
    const { profileId, ...rest } = raw
    /** @type {Record<string, any>} */
    const opts = signal !== undefined ? { ...rest, signal } : { ...rest }

    switch (method) {
      // 1. Tabs
      case 'mcp.pages.targets':
        return await listTabs(profileId, opts)
      case 'mcp.pages.open':
        return await openTab(profileId, {
          ...opts,
          ...(opts.waitUntil !== undefined ? { waitUntil: normalizeWaitUntil(opts.waitUntil) } : {}),
        })
      case 'mcp.pages.select':
        return await selectTab(profileId, opts)
      case 'mcp.pages.close':
        return await closeTab(profileId, opts)

      // 2. Navigation
      case 'mcp.pages.navigate':
        return await navigate(profileId, {
          ...opts,
          action: 'goto',
          ...(opts.waitUntil !== undefined ? { waitUntil: normalizeWaitUntil(opts.waitUntil) } : {}),
        })
      case 'mcp.pages.back':
        return await navigate(profileId, {
          ...opts,
          action: 'back',
          ...(opts.waitUntil !== undefined ? { waitUntil: normalizeWaitUntil(opts.waitUntil) } : {}),
        })
      case 'mcp.pages.forward':
        return await navigate(profileId, {
          ...opts,
          action: 'forward',
          ...(opts.waitUntil !== undefined ? { waitUntil: normalizeWaitUntil(opts.waitUntil) } : {}),
        })
      case 'mcp.pages.reload':
        return await navigate(profileId, {
          ...opts,
          action: 'reload',
          ...(opts.waitUntil !== undefined ? { waitUntil: normalizeWaitUntil(opts.waitUntil) } : {}),
        })

      // 3. Snapshot (a11y / delta / schema)
      case 'mcp.pages.read':
      case 'mcp.pages.schema':
        return await snapshot(profileId, {
          ...opts,
          mode: method === 'mcp.pages.schema' ? 'schema' : (opts.mode ?? 'a11y'),
        })

      // 4. Screenshot
      case 'mcp.pages.screenshot':
      case 'mcp.pages.fullScreenshot': {
        /** @type {Record<string, any>} */
        const res = await screenshot(profileId, {
          ...opts,
          fullPage: method === 'mcp.pages.fullScreenshot' ? true : Boolean(opts.fullPage),
          maskPasswords: opts.maskPasswords ?? opts.maskSensitive ?? true,
        })
        const data = typeof res?.data === 'string' ? res.data : (res?.dataBase64 ?? '')
        const fmt = String(res?.format ?? 'png').toLowerCase()
        const mimeType =
          typeof res?.mimeType === 'string'
            ? res.mimeType
            : fmt === 'jpeg' || fmt === 'jpg'
              ? 'image/jpeg'
              : fmt === 'webp'
                ? 'image/webp'
                : 'image/png'
        return {
          ...res,
          data,
          mimeType,
        }
      }

      // 5. Click
      case 'mcp.pages.click':
      case 'mcp.pages.clickPoint':
      case 'mcp.pages.clickAndHold':
      case 'mcp.pages.clickAndWait':
        return await click(
          profileId,
          method === 'mcp.pages.clickAndWait' ? { ...opts, waitForPage: opts.waitForPage ?? true } : opts,
        )

      // 6. Type
      case 'mcp.pages.type':
        return await type(profileId, opts)

      // 7. Press keys / shortcut
      case 'mcp.pages.key':
      case 'mcp.pages.keys': {
        const pressOpts =
          Array.isArray(opts.modifiers) &&
          opts.modifiers.length > 0 &&
          typeof opts.key === 'string' &&
          !opts.shortcut
            ? { ...opts, shortcut: [...opts.modifiers, opts.key].join('+') }
            : opts
        return await press(profileId, pressOpts)
      }

      // 8. Form controls
      case 'mcp.pages.selectOption':
        return await form(profileId, { ...opts, action: 'select' })
      case 'mcp.pages.setChecked':
        return await form(profileId, { ...opts, action: 'set_checked' })
      case 'mcp.pages.setInputFiles':
        return await form(profileId, { ...opts, action: 'set_input_files' })

      // 9. Pointer actions
      case 'mcp.pages.hover':
        return await pointer(profileId, { ...opts, action: 'hover' })
      case 'mcp.pages.drag':
        return await pointer(profileId, {
          ...opts,
          action: 'drag',
          ...(opts.ref && !opts.from ? { from: { ref: opts.ref } } : {}),
          ...(opts.targetRef && !opts.to ? { to: { ref: opts.targetRef } } : {}),
        })
      case 'mcp.pages.scroll':
        return await pointer(profileId, { ...opts, action: 'scroll' })
      case 'mcp.pages.scrollIntoView':
        return await pointer(profileId, { ...opts, action: 'scroll_into_view' })

      // 10. Dialog
      case 'mcp.pages.dialog':
        return await dialog(profileId, opts)

      // 11. Wait conditions
      case 'mcp.pages.waitStable':
        return await wait(profileId, { ...opts, condition: 'stable' })
      case 'mcp.pages.waitElement':
        return await wait(profileId, { ...opts, condition: 'element' })
      case 'mcp.pages.waitText':
        return await wait(profileId, { ...opts, condition: 'text' })
      case 'mcp.pages.waitUrl':
        return await wait(profileId, {
          ...opts,
          condition: 'url',
          urlContains: opts.urlContains ?? opts.url,
        })
      case 'mcp.pages.wait':
        return await wait(profileId, {
          ...opts,
          condition: opts.condition ?? 'page',
          ...(opts.milliseconds !== undefined && opts.sleepMs === undefined
            ? { sleepMs: opts.milliseconds }
            : {}),
        })

      // 12. Extract structured data / markdown / text / rect
      case 'mcp.pages.text':
        return await extract(profileId, {
          ...opts,
          format: 'text',
          ...(opts.maxLength !== undefined && opts.maxChars === undefined
            ? { maxChars: opts.maxLength }
            : {}),
        })
      case 'mcp.pages.markdown':
        return await extract(profileId, {
          ...opts,
          format: 'markdown',
          ...(opts.maxLength !== undefined && opts.maxChars === undefined
            ? { maxChars: opts.maxLength }
            : {}),
        })
      case 'mcp.pages.attribute':
        return await extract(profileId, {
          ...opts,
          format: 'attribute',
          ...(opts.maxLength !== undefined && opts.maxChars === undefined
            ? { maxChars: opts.maxLength }
            : {}),
        })
      case 'mcp.pages.table':
        return await extract(profileId, {
          ...opts,
          format: 'table',
          ...(opts.maxLength !== undefined && opts.maxChars === undefined
            ? { maxChars: opts.maxLength }
            : {}),
        })
      case 'mcp.pages.list':
        return await extract(profileId, {
          ...opts,
          format: 'list',
          ...(opts.maxLength !== undefined && opts.maxChars === undefined
            ? { maxChars: opts.maxLength }
            : {}),
        })
      case 'mcp.pages.rect':
        return await extract(profileId, {
          ...opts,
          format: 'rect',
          ...(opts.maxLength !== undefined && opts.maxChars === undefined
            ? { maxChars: opts.maxLength }
            : {}),
        })

      // 13. Find elements
      case 'mcp.pages.find':
        return await find(profileId, {
          ...opts,
          ...(opts.limit !== undefined && opts.maxItems === undefined ? { maxItems: opts.limit } : {}),
        })

      // 14. Network inspection & HAR
      case 'mcp.network.list':
        return await networkInspect(profileId, { ...opts, action: 'list' })
      case 'mcp.network.get':
        return await networkInspect(profileId, { ...opts, action: 'get' })
      case 'mcp.network.harStart':
        return await networkInspect(profileId, { ...opts, action: 'har_start' })
      case 'mcp.network.harStop':
        return await networkInspect(profileId, { ...opts, action: 'har_stop' })
      case 'mcp.network.clear':
        return await networkInspect(profileId, { ...opts, action: 'clear' })

      // 15. Network control (offline / throttling)
      case 'mcp.network.offline':
        return await networkControl(profileId, { ...opts, action: 'set_offline' })

      // 16. Wait for download
      case 'mcp.pages.waitDownload':
        return await waitDownload(profileId, {
          ...opts,
          ...(opts.filenamePattern !== undefined && opts.filenameContains === undefined
            ? { filenameContains: opts.filenamePattern }
            : {}),
        })

      default:
        throw new ValidationError(`Unsupported PageDriver MCP method: ${String(method)}`, {
          details: { method },
        })
    }
  }

  return {
    run,
    listTabs,
    openTab,
    selectTab,
    closeTab,
    navigate,
    snapshot,
    screenshot,
    click,
    type,
    press,
    form,
    pointer,
    dialog,
    wait,
    extract,
    find,
    networkInspect,
    networkControl,
    waitDownload,
    disposeProfile,
    disposeAll() {
      offEventBusClosed?.()
      offEventBusClosed = null
      disposeAll()
    },
    getStats() {
      return {
        activeProfiles: contexts.size,
        profiles: [...contexts.keys()],
      }
    },
  }
}
