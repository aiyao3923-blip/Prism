/**
 * Spectra v2 Complete Page Input Actions (Zero-dependency, zero Runtime enable, zero placeholders).
 * Implements:
 * - click (ref / selector / point, clickCount, clickAndHold via holdMs, race-free clickAndWait)
 * - typeText (clear, submit, delayMs, R2-05 password redaction audit marker)
 * - pressKeys (single key, key sequence, modifier shortcuts like Control+A / Meta+C, durationMs)
 * - selectOption (native <select> single & multiple matching by value or label)
 * - setChecked (native checkbox/radio + ARIA checkbox/switch, label fallback, final state verification)
 * - setInputFiles (strict existence + realpath allowedFileRoots whitelist, direct DOM.setFileInputFiles + fileChooser dual path)
 * - pointerAction (hover, scroll, scroll_into_view, quadratic Bézier eased drag)
 */

import { realpathSync, statSync } from 'node:fs'
import { resolve, sep } from 'node:path'
import { ConflictError, ForbiddenError, NotFoundError, ValidationError } from '../errors.mjs'
import { redactSensitiveText } from '../redaction.mjs'
import { waitForCondition } from './wait-stable.mjs'

const MOUSE_BUTTON_MASK = {
  none: 0,
  left: 1,
  right: 2,
  middle: 4,
  back: 8,
  forward: 16,
}

const MODIFIER_BITS = {
  alt: 1,
  control: 2,
  ctrl: 2,
  meta: 4,
  cmd: 4,
  command: 4,
  shift: 8,
}

/** @type {Record<string, { key: string, code: string, keyCode: number, text?: string }>} */
const NAMED_KEYS = {
  enter: { key: 'Enter', code: 'Enter', keyCode: 13, text: '\r' },
  return: { key: 'Enter', code: 'Enter', keyCode: 13, text: '\r' },
  tab: { key: 'Tab', code: 'Tab', keyCode: 9 },
  escape: { key: 'Escape', code: 'Escape', keyCode: 27 },
  esc: { key: 'Escape', code: 'Escape', keyCode: 27 },
  backspace: { key: 'Backspace', code: 'Backspace', keyCode: 8 },
  delete: { key: 'Delete', code: 'Delete', keyCode: 46 },
  space: { key: ' ', code: 'Space', keyCode: 32, text: ' ' },
  ' ': { key: ' ', code: 'Space', keyCode: 32, text: ' ' },
  arrowup: { key: 'ArrowUp', code: 'ArrowUp', keyCode: 38 },
  arrowdown: { key: 'ArrowDown', code: 'ArrowDown', keyCode: 40 },
  arrowleft: { key: 'ArrowLeft', code: 'ArrowLeft', keyCode: 37 },
  arrowright: { key: 'ArrowRight', code: 'ArrowRight', keyCode: 39 },
  home: { key: 'Home', code: 'Home', keyCode: 36 },
  end: { key: 'End', code: 'End', keyCode: 35 },
  pageup: { key: 'PageUp', code: 'PageUp', keyCode: 33 },
  pagedown: { key: 'PageDown', code: 'PageDown', keyCode: 34 },
  insert: { key: 'Insert', code: 'Insert', keyCode: 45 },
  control: { key: 'Control', code: 'ControlLeft', keyCode: 17 },
  ctrl: { key: 'Control', code: 'ControlLeft', keyCode: 17 },
  alt: { key: 'Alt', code: 'AltLeft', keyCode: 18 },
  shift: { key: 'Shift', code: 'ShiftLeft', keyCode: 16 },
  meta: { key: 'Meta', code: 'MetaLeft', keyCode: 91 },
  cmd: { key: 'Meta', code: 'MetaLeft', keyCode: 91 },
  command: { key: 'Meta', code: 'MetaLeft', keyCode: 91 },
  f1: { key: 'F1', code: 'F1', keyCode: 112 },
  f2: { key: 'F2', code: 'F2', keyCode: 113 },
  f3: { key: 'F3', code: 'F3', keyCode: 114 },
  f4: { key: 'F4', code: 'F4', keyCode: 115 },
  f5: { key: 'F5', code: 'F5', keyCode: 116 },
  f6: { key: 'F6', code: 'F6', keyCode: 117 },
  f7: { key: 'F7', code: 'F7', keyCode: 118 },
  f8: { key: 'F8', code: 'F8', keyCode: 119 },
  f9: { key: 'F9', code: 'F9', keyCode: 120 },
  f10: { key: 'F10', code: 'F10', keyCode: 121 },
  f11: { key: 'F11', code: 'F11', keyCode: 122 },
  f12: { key: 'F12', code: 'F12', keyCode: 123 },
}

/**
 * Cancellable sleep helper.
 * @param {number} ms
 * @param {AbortSignal} [signal]
 */
function sleep(ms, signal) {
  if (signal?.aborted) {
    const err = new Error('Input action aborted')
    err.name = 'AbortError'
    return Promise.reject(err)
  }
  const delay = Math.max(0, Math.floor(ms))
  if (delay === 0) return Promise.resolve()
  return new Promise((resolvePromise, rejectPromise) => {
    const onAbort = () => {
      clearTimeout(timer)
      const err = new Error('Input action aborted')
      err.name = 'AbortError'
      rejectPromise(err)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolvePromise()
    }, delay)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

/**
 * Resolve a single key specification into CDP dispatchKeyEvent parameters.
 * @param {string} rawKey
 */
function resolveKeySpec(rawKey) {
  const trimmed = String(rawKey ?? '')
  const lower = trimmed.toLowerCase()
  if (Object.hasOwn(NAMED_KEYS, lower)) {
    return { ...NAMED_KEYS[lower] }
  }
  if (trimmed.length === 1) {
    const ch = trimmed
    const upper = ch.toUpperCase()
    const codePoint = upper.charCodeAt(0)
    let code = ''
    if (codePoint >= 65 && codePoint <= 90) {
      code = `Key${upper}`
    } else if (codePoint >= 48 && codePoint <= 57) {
      code = `Digit${ch}`
    }
    return {
      key: ch,
      code,
      keyCode: codePoint,
      text: ch,
    }
  }
  return {
    key: trimmed,
    code: trimmed,
    keyCode: 0,
  }
}

/**
 * Check whether candidatePath is strictly inside rootDir (cross-platform boundary safe).
 * @param {string} candidatePath
 * @param {string} rootDir
 * @returns {boolean}
 */
function isPathInsideRoot(candidatePath, rootDir) {
  const normCandidate = process.platform === 'win32' ? candidatePath.toLowerCase() : candidatePath
  const normRoot = process.platform === 'win32' ? rootDir.toLowerCase() : rootDir
  const rootWithSep = normRoot.endsWith(sep) ? normRoot : `${normRoot}${sep}`
  return normCandidate === normRoot || normCandidate.startsWith(rootWithSep)
}

/**
 * Resolve a target location (x, y, sessionId, frameId, backendDOMNodeId, refInfo) from ref, selector, or coordinates.
 * @param {any} ctx
 * @param {{ ref?: string, selector?: string, x?: number, y?: number }} target
 */
async function resolveTargetPoint(ctx, { ref, selector, x, y } = {}) {
  if (typeof ref === 'string' && ref.length > 0) {
    if (!ctx.refRegistry) {
      throw new ValidationError('RefRegistry is unavailable to resolve element ref')
    }
    const resolved = await ctx.refRegistry.resolveRef(ctx.profileId ?? 'default', ref, {
      cdp: ctx.cdp,
      router: ctx.router,
      executor: ctx.executor,
    })
    if (typeof resolved.x !== 'number' || typeof resolved.y !== 'number') {
      throw new ConflictError(`Element ref "${ref}" has no clickable coordinates`, {
        details: { reasonCode: 'NO_ELEMENT_BOX', ref },
      })
    }
    return {
      x: resolved.x,
      y: resolved.y,
      rect: resolved.rect ?? null,
      sessionId: resolved.sessionId ?? ctx.sessionId,
      frameId: resolved.frameId ?? ctx.frameId,
      backendDOMNodeId: resolved.backendDOMNodeId ?? null,
      shadowChain: resolved.shadowChain ?? [],
      role: resolved.role ?? '',
      name: resolved.name ?? '',
      isPassword: Boolean(resolved.isPassword),
      ref,
    }
  }

  if (typeof selector === 'string' && selector.trim().length > 0) {
    if (!ctx.executor || !ctx.sessionId || !ctx.frameId) {
      throw new ValidationError('Selector resolution requires executor, sessionId, and frameId')
    }
    const located = await ctx.executor.evaluateInIsolatedWorld(
      ctx.sessionId,
      ctx.frameId,
      (sel) => {
        function findDeep(root, q) {
          let el = null
          try {
            el = root.querySelector(q)
          } catch {
            return null
          }
          if (el) return el
          for (const node of root.querySelectorAll('*')) {
            if (node.shadowRoot) {
              const nested = findDeep(node.shadowRoot, q)
              if (nested) return nested
            }
          }
          return null
        }
        const el = findDeep(document, sel)
        if (!el) return null
        el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' })
        const r = el.getBoundingClientRect()
        const tag = el.tagName.toLowerCase()
        const type = tag === 'input' ? String(el.getAttribute('type') || 'text').toLowerCase() : ''
        return {
          x: r.left + r.width / 2,
          y: r.top + r.height / 2,
          rect: { x: r.left, y: r.top, width: r.width, height: r.height },
          isPassword: tag === 'input' && type === 'password',
        }
      },
      { args: [selector] },
    )
    if (!located) {
      throw new NotFoundError(`Element not found for selector: ${selector}`, {
        details: { reasonCode: 'ELEMENT_NOT_FOUND', selector },
      })
    }
    return {
      x: located.x,
      y: located.y,
      rect: located.rect,
      sessionId: ctx.sessionId,
      frameId: ctx.frameId,
      backendDOMNodeId: null,
      shadowChain: [selector],
      role: '',
      name: '',
      isPassword: Boolean(located.isPassword),
      ref: null,
    }
  }

  if (typeof x === 'number' && Number.isFinite(x) && typeof y === 'number' && Number.isFinite(y)) {
    return {
      x,
      y,
      rect: null,
      sessionId: ctx.sessionId,
      frameId: ctx.frameId,
      backendDOMNodeId: null,
      shadowChain: [],
      role: '',
      name: '',
      isPassword: false,
      ref: null,
    }
  }

  throw new ValidationError('Target requires ref, selector, or numeric (x, y) coordinates')
}

/**
 * Click an element or coordinate, supporting clickCount, clickAndHold (holdMs),
 * and race-free clickAndWait (waitForPage / waitFor registered BEFORE dispatching mouse click).
 *
 * @param {any} ctx
 * @param {{
 *   ref?: string,
 *   selector?: string,
 *   x?: number,
 *   y?: number,
 *   button?: 'left' | 'right' | 'middle',
 *   clickCount?: number,
 *   holdMs?: number,
 *   waitForPage?: boolean,
 *   waitFor?: string | Record<string, unknown>,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 * }} options
 */
export async function click(
  ctx,
  {
    ref,
    selector,
    x,
    y,
    button = 'left',
    clickCount = 1,
    holdMs = 0,
    waitForPage = false,
    waitFor,
    timeoutMs = 30_000,
    signal,
  } = {},
) {
  if (!Object.hasOwn(MOUSE_BUTTON_MASK, button) || String(button) === 'none') {
    throw new ValidationError(`Invalid mouse button: ${String(button)}`)
  }
  const safeClickCount = Math.max(1, Math.min(3, Math.floor(Number(clickCount) || 1)))
  const safeHoldMs = Math.max(0, Math.min(30_000, Math.floor(Number(holdMs) || 0)))

  const target = await resolveTargetPoint(ctx, { ref, selector, x, y })
  const sessionId = target.sessionId
  const frameId = target.frameId
  const buttonMask = MOUSE_BUTTON_MASK[button]

  // CRITICAL: Register wait promise BEFORE dispatching mouse events to eliminate navigation/popup races!
  /** @type {Promise<any> | null} */
  let waitPromise = null
  /** @type {Array<() => void>} */
  const preClickCleanups = []

  if (waitForPage) {
    waitPromise = new Promise((resolveWait) => {
      const startedAt = Date.now()
      let settled = false
      let timer = null

      const finish = (payload) => {
        if (settled) return
        settled = true
        if (timer !== null) clearTimeout(timer)
        for (const off of preClickCleanups) off()
        resolveWait({ ...payload, elapsedMs: Date.now() - startedAt })
      }

      const offLoad = ctx.cdp.on(
        'Page.loadEventFired',
        () => finish({ event: 'Page.loadEventFired', matched: true, timedOut: false }),
        { sessionId },
      )
      const offNav = ctx.cdp.on(
        'Page.frameNavigated',
        (params) => {
          if (!params?.frame?.parentId) {
            finish({
              event: 'Page.frameNavigated',
              matched: true,
              timedOut: false,
              url: redactSensitiveText(params?.frame?.url ?? ''),
            })
          }
        },
        { sessionId },
      )
      const offPopup = ctx.cdp.on('Target.targetCreated', (params) => {
        if (params?.targetInfo?.type === 'page' && params?.targetInfo?.targetId) {
          finish({
            event: 'Target.targetCreated',
            matched: true,
            timedOut: false,
            targetId: params.targetInfo.targetId,
            url: redactSensitiveText(params.targetInfo.url ?? ''),
          })
        }
      })

      preClickCleanups.push(offLoad, offNav, offPopup)

      if (signal) {
        const onAbort = () => finish({ event: 'aborted', matched: false, timedOut: false, aborted: true })
        signal.addEventListener('abort', onAbort, { once: true })
        preClickCleanups.push(() => signal.removeEventListener('abort', onAbort))
      }

      timer = setTimeout(() => {
        finish({ event: 'timeout', matched: false, timedOut: true, timeoutMs })
      }, timeoutMs)
    })
  } else if (waitFor) {
    const waitOpts = /** @type {Record<string, any>} */ (
      typeof waitFor === 'string'
        ? { condition: waitFor, timeoutMs, signal }
        : { timeoutMs, signal, ...waitFor }
    )
    waitPromise = waitForCondition(ctx.cdp, ctx.router, ctx.executor, {
      sessionId,
      frameId,
      ...waitOpts,
    })
  }

  try {
    await ctx.cdp.send(
      'Input.dispatchMouseEvent',
      {
        type: 'mouseMoved',
        x: target.x,
        y: target.y,
        button: 'none',
        buttons: 0,
      },
      { sessionId, signal },
    )

    for (let i = 1; i <= safeClickCount; i += 1) {
      await ctx.cdp.send(
        'Input.dispatchMouseEvent',
        {
          type: 'mousePressed',
          x: target.x,
          y: target.y,
          button,
          buttons: buttonMask,
          clickCount: i,
        },
        { sessionId, signal },
      )

      if (safeHoldMs > 0) {
        await sleep(safeHoldMs, signal)
      }

      await ctx.cdp.send(
        'Input.dispatchMouseEvent',
        {
          type: 'mouseReleased',
          x: target.x,
          y: target.y,
          button,
          buttons: 0,
          clickCount: i,
        },
        { sessionId, signal },
      )
    }

    const waitResult = waitPromise ? await waitPromise : null
    return {
      ok: true,
      action: 'click',
      ref: target.ref,
      x: target.x,
      y: target.y,
      button,
      clickCount: safeClickCount,
      holdMs: safeHoldMs,
      ...(waitResult ? { waitResult } : {}),
    }
  } catch (err) {
    for (const off of preClickCleanups) off()
    throw err
  }
}

/**
 * Type text into an element or currently focused input, with clear/submit/delayMs and password audit redaction.
 *
 * @param {any} ctx
 * @param {{
 *   ref?: string,
 *   selector?: string,
 *   text?: string,
 *   clear?: boolean,
 *   submit?: boolean,
 *   delayMs?: number,
 *   signal?: AbortSignal,
 * }} [options]
 */
export async function typeText(
  ctx,
  { ref, selector, text, clear = false, submit = false, delayMs = 0, signal } = {},
) {
  if (typeof text !== 'string') {
    throw new ValidationError('typeText requires a string text parameter')
  }

  let sessionId = ctx.sessionId
  let frameId = ctx.frameId
  let isPassword = false
  let targetRef = ref ?? null

  if (ref || selector) {
    const target = await resolveTargetPoint(ctx, { ref, selector })
    sessionId = target.sessionId
    frameId = target.frameId
    isPassword = target.isPassword
    targetRef = target.ref

    if (typeof target.backendDOMNodeId === 'number' && target.backendDOMNodeId > 0) {
      await ctx.cdp
        .send('DOM.focus', { backendNodeId: target.backendDOMNodeId }, { sessionId, signal })
        .catch(() => undefined)
    }
    await click(ctx, { x: target.x, y: target.y, signal })
  }

  // Verify whether active element is a password input inside isolated world (R2-05)
  if (!isPassword && ctx.executor && sessionId && frameId) {
    try {
      const activeInfo = await ctx.executor.evaluateInIsolatedWorld(
        sessionId,
        frameId,
        () => {
          const el = document.activeElement
          if (el?.tagName !== 'INPUT') return { isPassword: false }
          const t = String(
            el.getAttribute('type') || /** @type {HTMLInputElement} */ (el).type || '',
          ).toLowerCase()
          const ac = String(el.getAttribute('autocomplete') || '').toLowerCase()
          return {
            isPassword: t === 'password' || ac === 'current-password' || ac === 'new-password',
          }
        },
        { signal },
      )
      if (activeInfo?.isPassword) isPassword = true
    } catch {
      // keep existing isPassword flag
    }
  }

  if (clear) {
    const selectAllChord = process.platform === 'darwin' ? 'Meta+a' : 'Control+a'
    await pressKeys(ctx, { shortcut: selectAllChord, signal })
    await pressKeys(ctx, { key: 'Backspace', signal })
  }

  const safeDelay = Math.max(0, Math.min(2000, Math.floor(Number(delayMs) || 0)))
  if (safeDelay > 0 && text.length > 0) {
    for (const ch of text) {
      await ctx.cdp.send('Input.insertText', { text: ch }, { sessionId, signal })
      await sleep(safeDelay, signal)
    }
  } else if (text.length > 0) {
    await ctx.cdp.send('Input.insertText', { text }, { sessionId, signal })
  }

  if (submit) {
    await pressKeys(ctx, { key: 'Enter', signal })
  }

  return {
    ok: true,
    action: 'type',
    ref: targetRef,
    length: text.length,
    cleared: Boolean(clear),
    submitted: Boolean(submit),
    isPassword,
    auditText: isPassword ? '[REDACTED]' : redactSensitiveText(text),
  }
}

/**
 * Dispatch a single key, sequence of keys, or modifier chord (e.g. Control+A, Meta+C).
 *
 * @param {any} ctx
 * @param {{
 *   key?: string,
 *   keys?: string[],
 *   shortcut?: string,
 *   durationMs?: number,
 *   signal?: AbortSignal,
 * }} options
 */
export async function pressKeys(ctx, { key, keys, shortcut, durationMs = 0, signal } = {}) {
  const sessionId = ctx.sessionId
  const safeDuration = Math.max(0, Math.min(30_000, Math.floor(Number(durationMs) || 0)))

  /**
   * Dispatch one chord like "Control+Shift+A" or single key like "Enter".
   * @param {string} combo
   */
  async function dispatchCombo(combo) {
    const tokens =
      combo === '+'
        ? ['+']
        : combo
            .split('+')
            .map((t) => t.trim())
            .filter(Boolean)

    if (tokens.length === 0) {
      throw new ValidationError('Empty key combination')
    }

    /** @type {string[]} */
    const modTokens = []
    const mainToken = tokens[tokens.length - 1]
    for (let i = 0; i < tokens.length - 1; i += 1) {
      const lower = tokens[i].toLowerCase()
      if (Object.hasOwn(MODIFIER_BITS, lower)) {
        modTokens.push(tokens[i])
      } else {
        modTokens.push(tokens[i])
      }
    }

    let modifiers = 0
    const pressedMods = []
    for (const mod of modTokens) {
      const bit = MODIFIER_BITS[mod.toLowerCase()] ?? 0
      modifiers |= bit
      const spec = resolveKeySpec(mod)
      pressedMods.push({ spec, bit })
      await ctx.cdp.send(
        'Input.dispatchKeyEvent',
        {
          type: 'rawKeyDown',
          key: spec.key,
          code: spec.code,
          windowsVirtualKeyCode: spec.keyCode,
          nativeVirtualKeyCode: spec.keyCode,
          modifiers,
        },
        { sessionId, signal },
      )
    }

    const mainSpec = resolveKeySpec(mainToken)
    const isModifierOnly = Object.hasOwn(MODIFIER_BITS, mainToken.toLowerCase())
    const keyDownType = mainSpec.text && modifiers === 0 ? 'keyDown' : 'rawKeyDown'
    await ctx.cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: keyDownType,
        key: mainSpec.key,
        code: mainSpec.code,
        windowsVirtualKeyCode: mainSpec.keyCode,
        nativeVirtualKeyCode: mainSpec.keyCode,
        modifiers: isModifierOnly ? modifiers | (MODIFIER_BITS[mainToken.toLowerCase()] ?? 0) : modifiers,
        ...(mainSpec.text && modifiers === 0 ? { text: mainSpec.text, unmodifiedText: mainSpec.text } : {}),
      },
      { sessionId, signal },
    )

    if (safeDuration > 0) {
      await sleep(safeDuration, signal)
    }

    await ctx.cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'keyUp',
        key: mainSpec.key,
        code: mainSpec.code,
        windowsVirtualKeyCode: mainSpec.keyCode,
        nativeVirtualKeyCode: mainSpec.keyCode,
        modifiers,
      },
      { sessionId, signal },
    )

    for (let i = pressedMods.length - 1; i >= 0; i -= 1) {
      const { spec, bit } = pressedMods[i]
      modifiers &= ~bit
      await ctx.cdp.send(
        'Input.dispatchKeyEvent',
        {
          type: 'keyUp',
          key: spec.key,
          code: spec.code,
          windowsVirtualKeyCode: spec.keyCode,
          nativeVirtualKeyCode: spec.keyCode,
          modifiers,
        },
        { sessionId, signal },
      )
    }
  }

  /** @type {string[]} */
  const sequence = []
  if (typeof shortcut === 'string' && shortcut.trim().length > 0) {
    sequence.push(shortcut.trim())
  } else if (Array.isArray(keys) && keys.length > 0) {
    for (const k of keys) {
      if (typeof k === 'string' && k.length > 0) sequence.push(k)
    }
  } else if (typeof key === 'string' && key.length > 0) {
    sequence.push(key)
  }

  if (sequence.length === 0) {
    throw new ValidationError('pressKeys requires key, keys, or shortcut')
  }

  for (const item of sequence) {
    await dispatchCombo(item)
  }

  return {
    ok: true,
    action: 'press',
    pressed: sequence,
    durationMs: safeDuration,
  }
}

/**
 * Locate an interactive form element inside isolated world using DOM.focus + activeElement,
 * shadowChain, selector, or (role, name).
 * @param {any} ctx
 * @param {any} target
 * @param {string | undefined} selector
 */
async function focusTargetElement(ctx, target, selector) {
  if (typeof target.backendDOMNodeId === 'number' && target.backendDOMNodeId > 0) {
    await ctx.cdp
      .send('DOM.focus', { backendNodeId: target.backendDOMNodeId }, { sessionId: target.sessionId })
      .catch(() => undefined)
  }
  return {
    shadowChain: Array.isArray(target.shadowChain) ? target.shadowChain : [],
    selector: selector ?? null,
    role: target.role ?? '',
    name: target.name ?? '',
  }
}

/**
 * Select option(s) on a <select> element by value or visible label text.
 *
 * @param {any} ctx
 * @param {{ ref?: string, selector?: string, values?: string | string[], signal?: AbortSignal }} [options]
 */
export async function selectOption(ctx, { ref, selector, values, signal } = {}) {
  const normalizedValues = Array.isArray(values)
    ? values.map((v) => String(v))
    : values !== undefined && values !== null
      ? [String(values)]
      : []

  if (normalizedValues.length === 0) {
    throw new ValidationError('selectOption requires at least one value')
  }

  const target = await resolveTargetPoint(ctx, { ref, selector })
  const locator = await focusTargetElement(ctx, target, selector)

  const res = await ctx.executor.evaluateInIsolatedWorld(
    target.sessionId,
    target.frameId,
    (loc, desired) => {
      function findByChain(chain) {
        if (!Array.isArray(chain) || chain.length === 0) return null
        let cur = document
        for (let i = 0; i < chain.length; i += 1) {
          let next = null
          try {
            next = cur.querySelector(chain[i])
          } catch {
            return null
          }
          if (!next) return null
          cur = i < chain.length - 1 ? next.shadowRoot || next : next
        }
        return cur
      }

      let el =
        (document.activeElement && document.activeElement.tagName === 'SELECT'
          ? document.activeElement
          : null) ||
        findByChain(loc.shadowChain) ||
        (loc.selector ? document.querySelector(loc.selector) : null)

      if (!el && loc.name) {
        const needle = loc.name.trim().toLowerCase()
        el = Array.from(document.querySelectorAll('select')).find((s) => {
          const lbl = (s.getAttribute('aria-label') || s.getAttribute('name') || '').trim().toLowerCase()
          return lbl === needle || lbl.includes(needle)
        })
      }

      if (el?.tagName !== 'SELECT') {
        return { ok: false, reason: 'NOT_A_SELECT' }
      }

      const selectEl = /** @type {HTMLSelectElement} */ (el)
      if (selectEl.disabled) {
        return { ok: false, reason: 'ELEMENT_DISABLED' }
      }

      const desiredSet = new Set(desired)
      const matchedValues = []
      const matchedLabels = []

      for (const opt of Array.from(selectEl.options)) {
        const label = (opt.label || opt.textContent || '').trim()
        const match = desiredSet.has(opt.value) || desiredSet.has(label)
        if (selectEl.multiple) {
          opt.selected = match
        } else if (match && matchedValues.length === 0) {
          opt.selected = true
        } else if (!selectEl.multiple && matchedValues.length === 0) {
          opt.selected = false
        }
        if (opt.selected) {
          matchedValues.push(opt.value)
          matchedLabels.push(label)
        }
      }

      if (matchedValues.length === 0) {
        return {
          ok: false,
          reason: 'OPTION_NOT_FOUND',
          available: Array.from(selectEl.options).map((o) => ({
            value: o.value,
            label: (o.label || o.textContent || '').trim(),
          })),
        }
      }

      selectEl.dispatchEvent(new Event('input', { bubbles: true }))
      selectEl.dispatchEvent(new Event('change', { bubbles: true }))
      return { ok: true, selectedValues: matchedValues, selectedLabels: matchedLabels }
    },
    { args: [locator, normalizedValues], signal },
  )

  if (!res?.ok) {
    if (res?.reason === 'ELEMENT_DISABLED') {
      throw new ConflictError('Target <select> element is disabled', {
        details: { reasonCode: 'ELEMENT_DISABLED', ref: target.ref },
      })
    }
    if (res?.reason === 'OPTION_NOT_FOUND') {
      throw new ValidationError(`No matching <option> found for values: ${normalizedValues.join(', ')}`, {
        details: { reasonCode: 'OPTION_NOT_FOUND', available: res.available },
      })
    }
    throw new ValidationError('Target element is not a <select> control', {
      details: { reasonCode: res?.reason ?? 'NOT_A_SELECT', ref: target.ref },
    })
  }

  return {
    ok: true,
    action: 'select_option',
    ref: target.ref,
    selectedValues: res.selectedValues,
    selectedLabels: res.selectedLabels,
  }
}

/**
 * Set checked state for native checkbox/radio or ARIA checkbox/switch/radio.
 * Clicks target element, falls back to associated <label> if needed, and verifies final checked state.
 *
 * @param {any} ctx
 * @param {{ ref?: string, selector?: string, checked?: boolean, signal?: AbortSignal }} [options]
 */
export async function setChecked(ctx, { ref, selector, checked, signal } = {}) {
  if (typeof checked !== 'boolean') {
    throw new ValidationError('setChecked requires a boolean checked parameter')
  }

  const target = await resolveTargetPoint(ctx, { ref, selector })
  const locator = await focusTargetElement(ctx, target, selector)

  /**
   * Read checked status and optional associated label coordinates in isolated world.
   */
  const inspectState = () =>
    ctx.executor.evaluateInIsolatedWorld(
      target.sessionId,
      target.frameId,
      (loc) => {
        function findByChain(chain) {
          if (!Array.isArray(chain) || chain.length === 0) return null
          let cur = document
          for (let i = 0; i < chain.length; i += 1) {
            let next = null
            try {
              next = cur.querySelector(chain[i])
            } catch {
              return null
            }
            if (!next) return null
            cur = i < chain.length - 1 ? next.shadowRoot || next : next
          }
          return cur
        }

        function isCheckable(el) {
          if (el?.nodeType !== 1) return false
          const tag = el.tagName.toLowerCase()
          if (tag === 'input') {
            const t = (el.getAttribute('type') || '').toLowerCase()
            return t === 'checkbox' || t === 'radio'
          }
          const role = (el.getAttribute('role') || '').toLowerCase()
          return role === 'checkbox' || role === 'switch' || role === 'radio'
        }

        let el =
          (isCheckable(document.activeElement) ? document.activeElement : null) ||
          findByChain(loc.shadowChain) ||
          (loc.selector ? document.querySelector(loc.selector) : null)

        if (!el && loc.name) {
          const needle = loc.name.trim().toLowerCase()
          el = Array.from(
            document.querySelectorAll(
              'input[type="checkbox"], input[type="radio"], [role="checkbox"], [role="switch"], [role="radio"]',
            ),
          ).find((c) => {
            const lbl = (c.getAttribute('aria-label') || c.textContent || '').trim().toLowerCase()
            return lbl === needle || lbl.includes(needle)
          })
        }

        if (!el) return { found: false }

        const tag = el.tagName.toLowerCase()
        const isNative =
          tag === 'input' && ['checkbox', 'radio'].includes((el.getAttribute('type') || '').toLowerCase())
        const disabled =
          Boolean(/** @type {HTMLInputElement} */ (el).disabled) ||
          String(el.getAttribute('aria-disabled') || '').toLowerCase() === 'true'
        const currentChecked = isNative
          ? Boolean(/** @type {HTMLInputElement} */ (el).checked)
          : String(el.getAttribute('aria-checked') || '').toLowerCase() === 'true'

        let labelPoint = null
        let labelEl = null
        if (el.id) {
          try {
            labelEl = document.querySelector(`label[for="${CSS.escape ? CSS.escape(el.id) : el.id}"]`)
          } catch {
            labelEl = null
          }
        }
        if (!labelEl) labelEl = el.closest('label')
        if (labelEl) {
          const lr = labelEl.getBoundingClientRect()
          if (lr.width > 0 || lr.height > 0) {
            labelPoint = { x: lr.left + lr.width / 2, y: lr.top + lr.height / 2 }
          }
        }

        return {
          found: true,
          isNative,
          disabled,
          checked: currentChecked,
          labelPoint,
        }
      },
      { args: [locator], signal },
    )

  const before = await inspectState()
  if (!before?.found) {
    throw new NotFoundError('Checkable control not found', {
      details: { reasonCode: 'ELEMENT_NOT_FOUND', ref: target.ref, selector },
    })
  }
  if (before.disabled) {
    throw new ConflictError('Cannot change checked state of a disabled control', {
      details: { reasonCode: 'ELEMENT_DISABLED', ref: target.ref },
    })
  }
  if (before.checked === checked) {
    return {
      ok: true,
      action: 'set_checked',
      ref: target.ref,
      checked,
      changed: false,
      method: 'already_matched',
    }
  }

  // Step 1: Click element directly via CDP
  await click(ctx, { x: target.x, y: target.y, signal })
  let after = await inspectState()
  if (after?.checked === checked) {
    return {
      ok: true,
      action: 'set_checked',
      ref: target.ref,
      checked: after.checked,
      changed: true,
      method: 'click',
    }
  }

  // Step 2: Click associated <label> if direct click didn't toggle (common for custom styled inputs)
  if (after?.labelPoint) {
    await click(ctx, { x: after.labelPoint.x, y: after.labelPoint.y, signal })
    after = await inspectState()
    if (after?.checked === checked) {
      return {
        ok: true,
        action: 'set_checked',
        ref: target.ref,
        checked: after.checked,
        changed: true,
        method: 'label_click',
      }
    }
  }

  throw new ConflictError(`Failed to set checked=${String(checked)} on target control`, {
    details: {
      reasonCode: 'CHECKED_STATE_UNCHANGED',
      ref: target.ref,
      expected: checked,
      actual: after?.checked ?? before.checked,
    },
  })
}

/**
 * Validate upload file paths against allowedFileRoots whitelist (with symlink realpath protection)
 * and verify every file exists on disk.
 * @param {string[]} files
 * @param {string[]} allowedFileRoots
 * @returns {string[]}
 */
function validateUploadFiles(files, allowedFileRoots) {
  if (!Array.isArray(files)) {
    throw new ValidationError('setInputFiles requires files to be an array of file paths')
  }
  if (files.length === 0) return []

  const rawRoots = Array.isArray(allowedFileRoots)
    ? allowedFileRoots.filter((r) => typeof r === 'string' && r.trim().length > 0)
    : []

  if (rawRoots.length === 0) {
    throw new ForbiddenError('File upload blocked: allowedFileRoots whitelist is not configured', {
      details: { reasonCode: 'FILE_ROOTS_NOT_CONFIGURED' },
    })
  }

  const resolvedRoots = rawRoots.map((root) => {
    const abs = resolve(root)
    try {
      return realpathSync(abs)
    } catch {
      return abs
    }
  })

  /** @type {string[]} */
  const validated = []
  for (const rawFile of files) {
    if (typeof rawFile !== 'string' || rawFile.trim().length === 0) {
      throw new ValidationError('Every file path in files must be a non-empty string')
    }

    const absPath = resolve(rawFile)
    if (!resolvedRoots.some((root) => isPathInsideRoot(absPath, root))) {
      throw new ForbiddenError('File path is outside configured allowedFileRoots', {
        details: { reasonCode: 'FILE_PATH_NOT_ALLOWED' },
      })
    }

    const st = statSync(absPath, { throwIfNoEntry: false })
    if (!st?.isFile()) {
      throw new ValidationError(`Upload file does not exist or is not a regular file: ${rawFile}`, {
        details: { reasonCode: 'FILE_NOT_FOUND' },
      })
    }

    const realFile = realpathSync(absPath)
    if (!resolvedRoots.some((root) => isPathInsideRoot(realFile, root))) {
      throw new ForbiddenError('Resolved symlink target is outside configured allowedFileRoots', {
        details: { reasonCode: 'FILE_SYMLINK_NOT_ALLOWED' },
      })
    }

    validated.push(realFile)
  }

  return validated
}

/**
 * Upload files to a file input or custom upload trigger.
 * Enforces allowedFileRoots whitelist + existence check, and supports dual path:
 *   1) Direct DOM.setFileInputFiles({ backendNodeId, files })
 *   2) Page.setInterceptFileChooserDialog + click + DOM.setFileInputFiles
 *
 * @param {any} ctx
 * @param {{
 *   ref?: string,
 *   selector?: string,
 *   files?: string[],
 *   allowedFileRoots?: string[],
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 * }} [options]
 */
export async function setInputFiles(
  ctx,
  { ref, selector, files, allowedFileRoots, timeoutMs = 10_000, signal } = {},
) {
  const effectiveRoots = allowedFileRoots ?? ctx.allowedFileRoots ?? []
  const validatedFiles = validateUploadFiles(files, effectiveRoots)

  const target = await resolveTargetPoint(ctx, { ref, selector })
  const sessionId = target.sessionId

  // Path 1: Try direct DOM.setFileInputFiles when we have a backendDOMNodeId for an <input type="file">
  let isDirectFileInput = false
  if (typeof target.backendDOMNodeId === 'number' && target.backendDOMNodeId > 0) {
    try {
      const desc = await ctx.cdp.send(
        'DOM.describeNode',
        { backendNodeId: target.backendDOMNodeId, depth: 0 },
        { sessionId, signal },
      )
      const tag = String(desc?.node?.localName || desc?.node?.nodeName || '').toLowerCase()
      const attrs = Array.isArray(desc?.node?.attributes) ? desc.node.attributes : []
      let inputType = ''
      for (let i = 0; i + 1 < attrs.length; i += 2) {
        if (String(attrs[i]).toLowerCase() === 'type') {
          inputType = String(attrs[i + 1] ?? '').toLowerCase()
          break
        }
      }
      isDirectFileInput = tag === 'input' && inputType === 'file'
    } catch {
      // Fallback to direct attempt or file chooser path
    }

    if (isDirectFileInput) {
      await ctx.cdp.send(
        'DOM.setFileInputFiles',
        { backendNodeId: target.backendDOMNodeId, files: validatedFiles },
        { sessionId, signal },
      )
      return {
        ok: true,
        action: 'set_input_files',
        ref: target.ref,
        files: validatedFiles,
        count: validatedFiles.length,
        method: 'direct',
      }
    }
  }

  // If selector was given without backendDOMNodeId, try DOM.getDocument + DOM.querySelector for direct file input
  if (!isDirectFileInput && selector) {
    try {
      const doc = await ctx.cdp.send('DOM.getDocument', { depth: 0 }, { sessionId, signal })
      const q = await ctx.cdp.send(
        'DOM.querySelector',
        { nodeId: doc?.root?.nodeId, selector },
        { sessionId, signal },
      )
      if (q?.nodeId) {
        const desc = await ctx.cdp.send(
          'DOM.describeNode',
          { nodeId: q.nodeId, depth: 0 },
          { sessionId, signal },
        )
        const tag = String(desc?.node?.localName || desc?.node?.nodeName || '').toLowerCase()
        const attrs = Array.isArray(desc?.node?.attributes) ? desc.node.attributes : []
        let inputType = ''
        for (let i = 0; i + 1 < attrs.length; i += 2) {
          if (String(attrs[i]).toLowerCase() === 'type') {
            inputType = String(attrs[i + 1] ?? '').toLowerCase()
            break
          }
        }
        if (tag === 'input' && inputType === 'file' && desc?.node?.backendNodeId) {
          await ctx.cdp.send(
            'DOM.setFileInputFiles',
            { backendNodeId: desc.node.backendNodeId, files: validatedFiles },
            { sessionId, signal },
          )
          return {
            ok: true,
            action: 'set_input_files',
            ref: target.ref,
            files: validatedFiles,
            count: validatedFiles.length,
            method: 'direct',
          }
        }
      }
    } catch {
      // Continue to file chooser interception path
    }
  }

  // Path 2: Intercept file chooser dialog for custom upload triggers
  await ctx.cdp.send('Page.setInterceptFileChooserDialog', { enabled: true }, { sessionId, signal })
  try {
    const chooserPromise = ctx.cdp.waitForEvent('Page.fileChooserOpened', {
      sessionId,
      timeoutMs,
      signal,
    })

    await click(ctx, { x: target.x, y: target.y, signal })
    const event = await chooserPromise
    const chooserBackendId = event?.params?.backendNodeId
    if (typeof chooserBackendId !== 'number' || chooserBackendId <= 0) {
      throw new ConflictError('File chooser opened without a valid backendNodeId', {
        details: { reasonCode: 'FILE_CHOOSER_INVALID_NODE' },
      })
    }

    await ctx.cdp.send(
      'DOM.setFileInputFiles',
      { backendNodeId: chooserBackendId, files: validatedFiles },
      { sessionId, signal },
    )

    return {
      ok: true,
      action: 'set_input_files',
      ref: target.ref,
      files: validatedFiles,
      count: validatedFiles.length,
      method: 'fileChooser',
    }
  } finally {
    await ctx.cdp
      .send('Page.setInterceptFileChooserDialog', { enabled: false }, { sessionId })
      .catch(() => undefined)
  }
}

/**
 * Smooth easeInOutQuad easing function for natural pointer drag movement.
 * @param {number} t
 * @returns {number}
 */
function easeInOutQuad(t) {
  return t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2
}

/**
 * Pointer actions: hover, scroll, scroll_into_view, and quadratic Bézier eased drag.
 *
 * @param {any} ctx
 * @param {{
 *   action?: 'hover' | 'drag' | 'scroll' | 'scroll_into_view',
 *   ref?: string,
 *   selector?: string,
 *   from?: { ref?: string, selector?: string, x?: number, y?: number },
 *   to?: { ref?: string, selector?: string, x?: number, y?: number },
 *   deltaX?: number,
 *   deltaY?: number,
 *   steps?: number,
 *   durationMs?: number,
 *   signal?: AbortSignal,
 * }} [options]
 */
export async function pointerAction(
  ctx,
  { action, ref, selector, from, to, deltaX = 0, deltaY = 0, steps = 12, durationMs = 300, signal } = {},
) {
  if (action === 'hover') {
    const target = await resolveTargetPoint(ctx, {
      ref: ref ?? to?.ref,
      selector: selector ?? to?.selector,
      x: to?.x,
      y: to?.y,
    })
    await ctx.cdp.send(
      'Input.dispatchMouseEvent',
      {
        type: 'mouseMoved',
        x: target.x,
        y: target.y,
        button: 'none',
        buttons: 0,
      },
      { sessionId: target.sessionId, signal },
    )
    return { ok: true, action: 'hover', ref: target.ref, x: target.x, y: target.y }
  }

  if (action === 'scroll_into_view') {
    const target = await resolveTargetPoint(ctx, { ref, selector })
    if (typeof target.backendDOMNodeId === 'number' && target.backendDOMNodeId > 0) {
      await ctx.cdp
        .send(
          'DOM.scrollIntoViewIfNeeded',
          { backendNodeId: target.backendDOMNodeId },
          { sessionId: target.sessionId, signal },
        )
        .catch(() => undefined)
    }
    return {
      ok: true,
      action: 'scroll_into_view',
      ref: target.ref,
      x: target.x,
      y: target.y,
      rect: target.rect,
    }
  }

  if (action === 'scroll') {
    let x = 0
    let y = 0
    let sessionId = ctx.sessionId
    if (ref || selector || (to && typeof to.x === 'number' && typeof to.y === 'number')) {
      const anchor = await resolveTargetPoint(ctx, { ref, selector, x: to?.x, y: to?.y })
      x = anchor.x
      y = anchor.y
      sessionId = anchor.sessionId
    } else if (ctx.executor && ctx.sessionId && ctx.frameId) {
      try {
        const vp = await ctx.executor.evaluateInIsolatedWorld(
          ctx.sessionId,
          ctx.frameId,
          () => ({ w: window.innerWidth || 1280, h: window.innerHeight || 720 }),
          { signal },
        )
        x = Math.floor((vp?.w ?? 1280) / 2)
        y = Math.floor((vp?.h ?? 720) / 2)
      } catch {
        x = 640
        y = 360
      }
    }

    await ctx.cdp.send(
      'Input.dispatchMouseEvent',
      {
        type: 'mouseWheel',
        x,
        y,
        deltaX: Number(deltaX) || 0,
        deltaY: Number(deltaY) || 0,
      },
      { sessionId, signal },
    )

    return {
      ok: true,
      action: 'scroll',
      x,
      y,
      deltaX: Number(deltaX) || 0,
      deltaY: Number(deltaY) || 0,
    }
  }

  if (action === 'drag') {
    const startSource = from ?? (ref || selector ? { ref, selector } : null)
    if (!startSource || !to) {
      throw new ValidationError('pointerAction(drag) requires both "from" (or ref/selector) and "to"')
    }
    const start = await resolveTargetPoint(ctx, startSource)
    const end = await resolveTargetPoint(ctx, to)
    const sessionId = start.sessionId

    const safeSteps = Math.max(2, Math.min(100, Math.floor(Number(steps) || 12)))
    const safeDuration = Math.max(0, Math.min(30_000, Math.floor(Number(durationMs) || 300)))
    const stepDelay = safeDuration > 0 ? safeDuration / safeSteps : 0

    // Compute quadratic Bézier control point slightly offset perpendicular to the drag vector
    const dx = end.x - start.x
    const dy = end.y - start.y
    const dist = Math.hypot(dx, dy)
    const curveOffset = Math.min(40, dist * 0.12)
    const nx = dist > 0 ? -dy / dist : 0
    const ny = dist > 0 ? dx / dist : 0
    const ctrlX = (start.x + end.x) / 2 + nx * curveOffset
    const ctrlY = (start.y + end.y) / 2 + ny * curveOffset

    await ctx.cdp.send(
      'Input.dispatchMouseEvent',
      {
        type: 'mouseMoved',
        x: start.x,
        y: start.y,
        button: 'none',
        buttons: 0,
      },
      { sessionId, signal },
    )

    await ctx.cdp.send(
      'Input.dispatchMouseEvent',
      {
        type: 'mousePressed',
        x: start.x,
        y: start.y,
        button: 'left',
        buttons: MOUSE_BUTTON_MASK.left,
        clickCount: 1,
      },
      { sessionId, signal },
    )

    for (let i = 1; i <= safeSteps; i += 1) {
      const u = easeInOutQuad(i / safeSteps)
      const inv = 1 - u
      const px = inv * inv * start.x + 2 * inv * u * ctrlX + u * u * end.x
      const py = inv * inv * start.y + 2 * inv * u * ctrlY + u * u * end.y
      await ctx.cdp.send(
        'Input.dispatchMouseEvent',
        {
          type: 'mouseMoved',
          x: px,
          y: py,
          button: 'left',
          buttons: MOUSE_BUTTON_MASK.left,
        },
        { sessionId, signal },
      )
      if (stepDelay > 0) {
        await sleep(stepDelay, signal)
      }
    }

    await ctx.cdp.send(
      'Input.dispatchMouseEvent',
      {
        type: 'mouseReleased',
        x: end.x,
        y: end.y,
        button: 'left',
        buttons: 0,
        clickCount: 1,
      },
      { sessionId, signal },
    )

    return {
      ok: true,
      action: 'drag',
      from: { x: start.x, y: start.y },
      to: { x: end.x, y: end.y },
      steps: safeSteps,
      durationMs: safeDuration,
    }
  }

  throw new ValidationError(`Unsupported pointer action: ${String(action)}`, {
    details: { supportedActions: ['hover', 'drag', 'scroll', 'scroll_into_view'] },
  })
}
