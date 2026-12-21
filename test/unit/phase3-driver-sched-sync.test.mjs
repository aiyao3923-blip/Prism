import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import vm from 'node:vm'
import { createEventBus } from '../../packages/api/event-bus.mjs'
import { registerPagesRoutes } from '../../packages/api/routes/pages.mjs'
import { registerSchedulerRoutes } from '../../packages/api/routes/scheduler.mjs'
import { registerSyncRoutes } from '../../packages/api/routes/sync.mjs'
import { createApiServer } from '../../packages/api/server.mjs'
import { SessionRouter } from '../../packages/core/cdp/index.mjs'
import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  SpectraError,
  ValidationError,
} from '../../packages/core/errors.mjs'
import {
  captureAccessibilitySnapshot,
  click,
  createDialogTracker,
  createDownloadTracker,
  createNetworkCapture,
  createPageDriver,
  createRefRegistry,
  dialog,
  extractPageMarkdown,
  extractStructuredData,
  pointerAction,
  pressKeys,
  screenshot,
  selectOption,
  setChecked,
  setInputFiles,
  typeText,
  waitDownload,
  waitForCondition,
  waitForPageStable,
} from '../../packages/core/page-driver/index.mjs'
import {
  computeNextRunAt,
  createSchedulerEngine,
  createWorkflowRunner,
  isSafeWebhookUrl,
  isValidTimezone,
  parseCronExpression,
  parseIntervalExpression,
  previewScheduleRuns,
} from '../../packages/scheduler/index.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'
import {
  computeActionJitterMs,
  computeMultiDisplayTileBounds,
  computeTileBounds,
  createCdpNavSync,
  createFollowerReplayer,
  createWindowSyncManager,
  DEFAULT_SETTINGS,
  delay,
  FollowerQueue,
  isSyncableNavUrl,
  normalizedSettings,
  SYNC_WORLD_NAME,
  startMasterCapture,
  validateWebUrl,
  validWindowSyncAction,
  WINDOW_SYNC_CAPTURE_SCRIPT,
} from '../../packages/window-sync/index.mjs'

// ---------------------------------------------------------------------------
// Shared Utilities & HTTP Helper (strictly agent: false to prevent hangs)
// ---------------------------------------------------------------------------

function makeTempDir(prefix = 'spectra-p3-unit-') {
  return mkdtempSync(join(tmpdir(), prefix))
}

async function safeRemoveDir(dirPath) {
  for (let i = 0; i < 5; i += 1) {
    try {
      rmSync(dirPath, { recursive: true, force: true })
      return
    } catch {
      await new Promise((r) => setTimeout(r, 25 * (i + 1)))
    }
  }
}

function sleep(ms) {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms)
    t.unref?.()
  })
}

function httpJson({ port, method = 'GET', path = '/', token = null, body = undefined, headers = {} }) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : null
    const reqHeaders = {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(payload !== null
        ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(payload)) }
        : {}),
      ...headers,
    }
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        method,
        path,
        headers: reqHeaders,
        agent: false,
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          let json = null
          try {
            json = text ? JSON.parse(text) : null
          } catch {
            json = null
          }
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers, text, json })
        })
      },
    )
    req.on('error', reject)
    if (payload !== null) req.write(payload)
    req.end()
  })
}

// ---------------------------------------------------------------------------
// Lightweight Fake DOM (supports isolated-world function execution & Shadow DOM)
// ---------------------------------------------------------------------------

function createFakeDom({
  url = 'https://app.example.test/dashboard',
  title = 'Spectra Test Page',
  readyState = 'complete',
  visibilityState = 'visible',
} = {}) {
  class FakeNode {
    constructor(nodeType) {
      this.nodeType = nodeType
      this.parentNode = null
      this.parentElement = null
      this.childNodes = []
    }
    getRootNode() {
      let cur = this
      while (cur.parentNode) cur = cur.parentNode
      return cur
    }
  }

  class FakeTextNode extends FakeNode {
    constructor(text) {
      super(3)
      this.nodeValue = String(text)
    }
    get textContent() {
      return this.nodeValue
    }
  }

  class FakeShadowRoot extends FakeNode {
    constructor(host) {
      super(11)
      this.host = host
      this.children = []
    }
    appendChild(child) {
      child.parentNode = this
      child.parentElement = null
      this.childNodes.push(child)
      if (child.nodeType === 1) this.children.push(child)
      return child
    }
    querySelector(sel) {
      return querySelectorAllIn(this, sel)[0] ?? null
    }
    querySelectorAll(sel) {
      return querySelectorAllIn(this, sel)
    }
  }

  class FakeElement extends FakeNode {
    constructor(tagName, attrs = {}, opts = {}) {
      super(1)
      this.tagName = String(tagName).toUpperCase()
      this._attrs = new Map()
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) this._attrs.set(String(k).toLowerCase(), String(v))
      }
      this.children = []
      this.style = {
        color: '',
        textShadow: '',
        caretColor: '',
        filter: '',
        backgroundColor: '',
        display: 'block',
        visibility: 'visible',
        ...(opts.style ?? {}),
      }
      this._rect = opts.rect ?? { left: 10, top: 20, width: 120, height: 32, right: 130, bottom: 52 }
      this.shadowRoot = null
      this.disabled = Boolean(opts.disabled)
      this.isContentEditable = Boolean(opts.isContentEditable)
      this.scrollLeft = opts.scrollLeft ?? 0
      this.scrollTop = opts.scrollTop ?? 0
      this.scrollWidth = opts.scrollWidth ?? 1000
      this.scrollHeight = opts.scrollHeight ?? 2000
      this.clientWidth = opts.clientWidth ?? 500
      this.clientHeight = opts.clientHeight ?? 500
      this._events = []
      this._scrollToCalls = []
    }
    get id() {
      return this._attrs.get('id') ?? ''
    }
    set id(val) {
      this._attrs.set('id', String(val))
    }
    get className() {
      return this._attrs.get('class') ?? ''
    }
    set className(val) {
      this._attrs.set('class', String(val))
    }
    get attributes() {
      return [...this._attrs.entries()].map(([name, value]) => ({ name, value }))
    }
    getAttribute(name) {
      const k = String(name).toLowerCase()
      return this._attrs.has(k) ? this._attrs.get(k) : null
    }
    setAttribute(name, val) {
      this._attrs.set(String(name).toLowerCase(), String(val))
    }
    hasAttribute(name) {
      return this._attrs.has(String(name).toLowerCase())
    }
    appendChild(child) {
      child.parentNode = this
      child.parentElement = this
      this.childNodes.push(child)
      if (child.nodeType === 1) this.children.push(child)
      return child
    }
    appendText(str) {
      return this.appendChild(new FakeTextNode(str))
    }
    attachShadow() {
      this.shadowRoot = new FakeShadowRoot(this)
      return this.shadowRoot
    }
    get textContent() {
      return this.childNodes.map((c) => c.textContent ?? '').join('')
    }
    get innerText() {
      return this.textContent
    }
    focus() {
      doc.activeElement = this
    }
    scrollIntoView() {}
    scrollTo(x, y) {
      this.scrollLeft = x
      this.scrollTop = y
      this._scrollToCalls.push({ x, y })
    }
    getBoundingClientRect() {
      return { ...this._rect }
    }
    dispatchEvent(ev) {
      this._events.push(ev?.type ?? 'unknown')
      return true
    }
    matches(selector) {
      return matchesSelector(this, selector)
    }
    closest(selector) {
      let cur = this
      while (cur && cur.nodeType === 1) {
        if (matchesSelector(cur, selector)) return cur
        cur = cur.parentElement
      }
      return null
    }
    querySelector(sel) {
      return querySelectorAllIn(this, sel)[0] ?? null
    }
    querySelectorAll(sel) {
      return querySelectorAllIn(this, sel)
    }
  }

  class FakeHTMLElement extends FakeElement {}

  class FakeHTMLInputElement extends FakeHTMLElement {
    constructor(attrs = {}, opts = {}) {
      super('INPUT', attrs, opts)
      this._value = opts.value ?? attrs.value ?? ''
      this._checked = Boolean(opts.checked ?? false)
      this.selectionStart = opts.selectionStart ?? null
      this.selectionEnd = opts.selectionEnd ?? null
      this._nativeValueSets = 0
      this._nativeCheckedSets = 0
    }
    get type() {
      return (this.getAttribute('type') ?? 'text').toLowerCase()
    }
    setSelectionRange(start, end) {
      this.selectionStart = start
      this.selectionEnd = end
    }
  }
  Object.defineProperty(FakeHTMLInputElement.prototype, 'value', {
    get() {
      return this._value
    },
    set(v) {
      this._nativeValueSets += 1
      this._value = String(v)
    },
    configurable: true,
  })
  Object.defineProperty(FakeHTMLInputElement.prototype, 'checked', {
    get() {
      return this._checked
    },
    set(v) {
      this._nativeCheckedSets += 1
      this._checked = Boolean(v)
    },
    configurable: true,
  })

  class FakeHTMLTextAreaElement extends FakeHTMLElement {
    constructor(attrs = {}, opts = {}) {
      super('TEXTAREA', attrs, opts)
      this._value = opts.value ?? ''
      this._nativeValueSets = 0
    }
  }
  Object.defineProperty(FakeHTMLTextAreaElement.prototype, 'value', {
    get() {
      return this._value
    },
    set(v) {
      this._nativeValueSets += 1
      this._value = String(v)
    },
    configurable: true,
  })

  class FakeHTMLSelectElement extends FakeHTMLElement {
    constructor(attrs = {}, opts = {}) {
      super('SELECT', attrs, opts)
      this.multiple = Boolean(opts.multiple)
      this._value = ''
      this._nativeValueSets = 0
    }
    get options() {
      return this.children.filter((c) => c.tagName === 'OPTION')
    }
    get selectedOptions() {
      return this.options.filter((o) => o.selected)
    }
  }
  Object.defineProperty(FakeHTMLSelectElement.prototype, 'value', {
    get() {
      return this._value
    },
    set(v) {
      this._nativeValueSets += 1
      this._value = String(v)
      for (const opt of this.options) {
        opt.selected = opt.value === this._value
      }
    },
    configurable: true,
  })

  function matchesSimple(el, part) {
    const trimmed = part.trim()
    if (!trimmed) return false
    if (trimmed === '*') return true

    let rest = trimmed
    let tagPart = ''
    const tagMatch = rest.match(/^[a-zA-Z0-9_-]+/)
    if (tagMatch) {
      tagPart = tagMatch[0].toUpperCase()
      rest = rest.slice(tagMatch[0].length)
    }
    if (tagPart && el.tagName !== tagPart) return false

    while (rest.length > 0) {
      if (rest.startsWith('#')) {
        const m = rest.match(/^#([a-zA-Z0-9_\\-]+)/)
        if (!m) return false
        const idVal = m[1].replace(/\\/g, '')
        if (el.id !== idVal) return false
        rest = rest.slice(m[0].length)
      } else if (rest.startsWith('.')) {
        const m = rest.match(/^\.([a-zA-Z0-9_-]+)/)
        if (!m) return false
        const classes = el.className.split(/\s+/).filter(Boolean)
        if (!classes.includes(m[1])) return false
        rest = rest.slice(m[0].length)
      } else if (rest.startsWith('[')) {
        const m = rest.match(/^\[([a-zA-Z0-9_-]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/)
        if (!m) return false
        const attrName = m[1].toLowerCase()
        const expected = m[2] ?? m[3] ?? m[4]
        if (expected === undefined) {
          if (!el.hasAttribute(attrName)) return false
        } else {
          const cleanExp = expected.replace(/\\/g, '')
          if (el.getAttribute(attrName) !== cleanExp) return false
        }
        rest = rest.slice(m[0].length)
      } else {
        return false
      }
    }
    return true
  }

  function matchesSingleSelector(el, selector, scopeRoot = null) {
    const sel = selector.trim()
    if (!sel) return false
    if (sel.startsWith(':scope >')) {
      const sub = sel.slice(':scope >'.length).trim()
      return el.parentElement === scopeRoot && matchesSimple(el, sub)
    }
    if (sel.includes('>')) {
      const parts = sel.split('>').map((s) => s.trim())
      if (!matchesSimple(el, parts[parts.length - 1])) return false
      let cur = el.parentElement
      for (let i = parts.length - 2; i >= 0; i -= 1) {
        if (!cur || !matchesSimple(cur, parts[i])) return false
        cur = cur.parentElement
      }
      return true
    }
    if (/\s+/.test(sel)) {
      const parts = sel.split(/\s+/).filter(Boolean)
      if (!matchesSimple(el, parts[parts.length - 1])) return false
      let cur = el.parentElement
      for (let i = parts.length - 2; i >= 0; i -= 1) {
        let matched = false
        while (cur) {
          if (matchesSimple(cur, parts[i])) {
            matched = true
            cur = cur.parentElement
            break
          }
          cur = cur.parentElement
        }
        if (!matched) return false
      }
      return true
    }
    return matchesSimple(el, sel)
  }

  function matchesSelector(el, selector, scopeRoot = null) {
    return selector
      .split(',')
      .map((s) => s.trim())
      .some((part) => matchesSingleSelector(el, part, scopeRoot))
  }

  function collectDescendants(root, out = []) {
    const kids = root.children ?? []
    for (const child of kids) {
      out.push(child)
      collectDescendants(child, out)
    }
    return out
  }

  function querySelectorAllIn(root, selector) {
    const all = collectDescendants(root)
    return all.filter((el) => matchesSelector(el, selector, root))
  }

  const body = new FakeHTMLElement('BODY', {}, { rect: { left: 0, top: 0, width: 1280, height: 720 } })
  const docEl = new FakeHTMLElement(
    'HTML',
    {},
    { scrollWidth: 1280, scrollHeight: 3000, clientWidth: 1280, clientHeight: 720 },
  )
  docEl.appendChild(body)

  const docListeners = new Map()
  const winListeners = new Map()

  const doc = {
    nodeType: 9,
    title,
    readyState,
    visibilityState,
    body,
    documentElement: docEl,
    scrollingElement: docEl,
    activeElement: body,
    children: [docEl],
    querySelector(sel) {
      return querySelectorAllIn(docEl, sel)[0] ?? null
    },
    querySelectorAll(sel) {
      return querySelectorAllIn(docEl, sel)
    },
    createRange() {
      return {
        selectNodeContents() {},
      }
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, [])
      docListeners.get(type).push(fn)
    },
  }
  docEl.parentNode = doc

  const win = {
    location: { href: url },
    innerWidth: 1280,
    innerHeight: 720,
    scrollX: 0,
    scrollY: 0,
    document: doc,
    getComputedStyle(el) {
      return el?.style ?? { display: 'block', visibility: 'visible' }
    },
    getSelection() {
      return {
        removeAllRanges() {},
        addRange() {},
      }
    },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, [])
      winListeners.get(type).push(fn)
    },
    dispatchWindowEvent(type, event) {
      for (const fn of winListeners.get(type) ?? []) {
        fn(event)
      }
    },
  }

  let mutationTrigger = null
  class FakeMutationObserver {
    constructor(cb) {
      this._cb = cb
      this._disconnected = false
    }
    observe() {
      if (typeof mutationTrigger === 'function') {
        mutationTrigger(this._cb, () => this._disconnected)
      }
    }
    disconnect() {
      this._disconnected = true
    }
  }

  const globals = {
    window: win,
    document: doc,
    Element: FakeElement,
    HTMLElement: FakeHTMLElement,
    HTMLInputElement: FakeHTMLInputElement,
    HTMLTextAreaElement: FakeHTMLTextAreaElement,
    HTMLSelectElement: FakeHTMLSelectElement,
    ShadowRoot: FakeShadowRoot,
    MutationObserver: FakeMutationObserver,
    CSS: { escape: (s) => String(s).replace(/([^a-zA-Z0-9_-])/g, '\\$1') },
    innerWidth: 1280,
    innerHeight: 720,
    addEventListener: win.addEventListener,
    requestAnimationFrame: (fn) => {
      const t = setTimeout(() => fn(Date.now()), 2)
      t.unref?.()
      return t
    },
  }

  async function runWithGlobals(fn, args = []) {
    const saved = new Map()
    for (const [k, v] of Object.entries(globals)) {
      saved.set(k, Object.hasOwn(globalThis, k) ? { had: true, val: globalThis[k] } : { had: false })
      globalThis[k] = v
    }
    try {
      return await fn(...args)
    } finally {
      for (const [k, info] of saved.entries()) {
        if (info.had) globalThis[k] = info.val
        else delete globalThis[k]
      }
    }
  }

  function makeEl(tag, attrs = {}, opts = {}) {
    const upper = tag.toUpperCase()
    if (upper === 'INPUT') return new FakeHTMLInputElement(attrs, opts)
    if (upper === 'TEXTAREA') return new FakeHTMLTextAreaElement(attrs, opts)
    if (upper === 'SELECT') return new FakeHTMLSelectElement(attrs, opts)
    const el = new FakeHTMLElement(upper, attrs, opts)
    if (upper === 'OPTION') {
      el.value = opts.value ?? attrs.value ?? ''
      el.label = opts.label ?? ''
      el.selected = Boolean(opts.selected)
    }
    return el
  }

  return {
    doc,
    win,
    body,
    docEl,
    globals,
    makeEl,
    FakeTextNode,
    runWithGlobals,
    setMutationTrigger(fn) {
      mutationTrigger = fn
    },
  }
}

// ---------------------------------------------------------------------------
// Controllable MockCDP + MockExecutor + MockBrowserPool
// ---------------------------------------------------------------------------

function createMockCdp({
  targets = [{ targetId: 'T1', type: 'page', title: 'Home', url: 'https://example.test/', attached: false }],
  handlers = {},
  dom = null,
} = {}) {
  const listeners = new Map()
  const calls = []
  let closed = false
  let nextSessionSeq = 1
  let nextTargetSeq = targets.length + 1
  let nextContextSeq = 1
  const targetList = targets.map((t) => ({ ...t }))
  const sessionByTarget = new Map()
  const vmContexts = new Map()
  let windowBounds = { left: 0, top: 0, width: 1280, height: 800 }

  function emitEvent(method, params = {}, sessionId = undefined) {
    const set = listeners.get(method)
    if (!set) return
    for (const rec of [...set]) {
      if (rec.sessionId !== undefined && rec.sessionId !== sessionId) continue
      rec.fn(params, sessionId, { method, params, sessionId })
    }
  }

  function ensureVmContext(contextId) {
    let ctx = vmContexts.get(contextId)
    if (ctx) return ctx
    const activeDom = dom ?? createFakeDom()
    const sandbox = {
      ...activeDom.globals,
      console,
      Date,
      Math,
      JSON,
      Number,
      String,
      Boolean,
      Array,
      Object,
      Map,
      Set,
      Promise,
      Event,
      setTimeout: (fn, ms) => {
        const t = setTimeout(fn, ms)
        t.unref?.()
        return t
      },
      clearTimeout,
      setInterval: (...args) => {
        sandbox.__intervalCalls += 1
        const t = setInterval(...args)
        t.unref?.()
        return t
      },
      clearInterval,
      __intervalCalls: 0,
    }
    sandbox.globalThis = sandbox
    ctx = { context: vm.createContext(sandbox), sandbox, dom: activeDom }
    vmContexts.set(contextId, ctx)
    return ctx
  }

  async function send(method, params = {}, options = {}) {
    const opts = typeof options === 'string' ? { sessionId: options } : (options ?? {})
    const sessionId = opts.sessionId
    if (opts.signal?.aborted) {
      const err = new Error(`Aborted (${method})`)
      err.name = 'AbortError'
      throw err
    }
    if (closed) {
      const err = new Error('CDP connection is closed')
      err.code = 'CDP_DISCONNECTED'
      throw err
    }

    calls.push({ method, params, sessionId })

    if (Object.hasOwn(handlers, method)) {
      return handlers[method](params, sessionId, api)
    }

    switch (method) {
      case 'Target.setAutoAttach':
      case 'Target.setDiscoverTargets':
      case 'Page.enable':
      case 'DOM.enable':
      case 'Network.enable':
      case 'Accessibility.enable':
      case 'Fetch.enable':
      case 'Fetch.disable':
      case 'Page.bringToFront':
      case 'Page.reload':
      case 'Page.handleJavaScriptDialog':
      case 'Page.setInterceptFileChooserDialog':
      case 'Browser.setDownloadBehavior':
      case 'Network.emulateNetworkConditions':
      case 'DOM.scrollIntoViewIfNeeded':
      case 'DOM.focus':
      case 'DOM.setFileInputFiles':
      case 'Input.dispatchMouseEvent':
      case 'Input.dispatchKeyEvent':
      case 'Input.insertText':
        return {}
      case 'Target.getTargets':
        return { targetInfos: targetList.map((t) => ({ ...t })) }
      case 'Target.attachToTarget': {
        const tid = params.targetId
        let sid = sessionByTarget.get(tid)
        if (!sid) {
          sid = `S${nextSessionSeq++}`
          sessionByTarget.set(tid, sid)
        }
        const info = targetList.find((t) => t.targetId === tid) ?? {
          targetId: tid,
          type: 'page',
          title: '',
          url: 'https://example.test/',
        }
        info.attached = true
        emitEvent('Target.attachedToTarget', { sessionId: sid, targetInfo: { ...info } })
        return { sessionId: sid }
      }
      case 'Target.activateTarget':
        return {}
      case 'Target.createTarget': {
        const targetId = `T${nextTargetSeq++}`
        const info = { targetId, type: 'page', title: '', url: params.url ?? 'about:blank', attached: false }
        targetList.push(info)
        emitEvent('Target.targetCreated', { targetInfo: { ...info } })
        return { targetId }
      }
      case 'Target.closeTarget': {
        const idx = targetList.findIndex((t) => t.targetId === params.targetId)
        if (idx >= 0) targetList.splice(idx, 1)
        emitEvent('Target.targetDestroyed', { targetId: params.targetId })
        return { success: true }
      }
      case 'Page.getFrameTree': {
        const first = targetList[0]
        return {
          frameTree: {
            frame: { id: first?.targetId ?? 'F1', url: first?.url ?? 'https://example.test/', name: '' },
            childFrames: [],
          },
        }
      }
      case 'Page.navigate': {
        const tid =
          [...sessionByTarget.entries()].find(([, s]) => s === sessionId)?.[0] ?? targetList[0]?.targetId
        const entry = targetList.find((t) => t.targetId === tid)
        if (entry && params.url) entry.url = params.url
        if (dom) dom.win.location.href = params.url
        queueMicrotask(() => {
          emitEvent('Page.frameNavigated', { frame: { id: tid ?? 'F1', url: params.url } }, sessionId)
          emitEvent('Page.loadEventFired', { timestamp: Date.now() }, sessionId)
        })
        return { frameId: tid ?? 'F1', loaderId: 'L1' }
      }
      case 'Page.getNavigationHistory':
        return {
          currentIndex: 1,
          entries: [
            { id: 10, url: 'https://example.test/prev' },
            { id: 11, url: 'https://example.test/curr' },
            { id: 12, url: 'https://example.test/next' },
          ],
        }
      case 'Page.navigateToHistoryEntry':
        queueMicrotask(() => emitEvent('Page.loadEventFired', { timestamp: Date.now() }, sessionId))
        return {}
      case 'Page.createIsolatedWorld': {
        const executionContextId = nextContextSeq++
        ensureVmContext(executionContextId)
        return { executionContextId }
      }
      case 'Runtime.evaluate': {
        const ctxEntry = ensureVmContext(params.contextId ?? 1)
        let evalResult = vm.runInContext(params.expression, ctxEntry.context)
        if (params.awaitPromise && evalResult && typeof evalResult.then === 'function') {
          evalResult = await new Promise((resolve, reject) => {
            const onAbort = () => {
              const err = new Error('Aborted (Runtime.evaluate)')
              err.name = 'AbortError'
              reject(err)
            }
            if (opts.signal?.aborted) {
              onAbort()
              return
            }
            opts.signal?.addEventListener('abort', onAbort, { once: true })
            evalResult.then(
              (val) => {
                opts.signal?.removeEventListener('abort', onAbort)
                resolve(val)
              },
              (err) => {
                opts.signal?.removeEventListener('abort', onAbort)
                reject(err)
              },
            )
          })
        }
        return { result: { value: evalResult } }
      }
      case 'Page.getLayoutMetrics':
        return {
          cssLayoutViewport: { clientWidth: 1280, clientHeight: 720 },
          cssContentSize: { width: 1280, height: 2400 },
        }
      case 'Page.captureScreenshot':
        return { data: Buffer.from('fake-png-bytes').toString('base64') }
      case 'Accessibility.getFullAXTree':
        return {
          nodes: [
            { nodeId: '1', role: { value: 'RootWebArea' }, name: { value: 'Home' }, childIds: ['2'] },
            { nodeId: '2', role: { value: 'button' }, name: { value: 'Submit' }, backendDOMNodeId: 101 },
          ],
        }
      case 'DOM.getContentQuads':
        return { quads: [[10, 20, 110, 20, 110, 60, 10, 60]] }
      case 'DOM.describeNode':
        return { node: { localName: 'button', attributes: ['id', 'submit-btn'] } }
      case 'Browser.getWindowForTarget':
        return { windowId: 1, bounds: { ...windowBounds } }
      case 'Browser.getWindowBounds':
        return { bounds: { ...windowBounds } }
      case 'Browser.setWindowBounds':
        windowBounds = { ...windowBounds, ...(params.bounds ?? {}) }
        return {}
      default:
        return {}
    }
  }

  function on(method, fn, { sessionId } = {}) {
    let set = listeners.get(method)
    if (!set) {
      set = new Set()
      listeners.set(method, set)
    }
    const rec = { fn, sessionId }
    set.add(rec)
    return () => {
      set.delete(rec)
    }
  }

  function waitForEvent(method, { sessionId, predicate, timeoutMs = 5000, signal } = {}) {
    return new Promise((resolve, reject) => {
      let settled = false
      let timer = null
      const cleanup = () => {
        if (timer !== null) clearTimeout(timer)
        off()
        signal?.removeEventListener('abort', onAbort)
      }
      const onAbort = () => {
        if (settled) return
        settled = true
        cleanup()
        const err = new Error(`Aborted (${method})`)
        err.name = 'AbortError'
        reject(err)
      }
      if (signal?.aborted) {
        onAbort()
        return
      }
      const off = on(
        method,
        (params, sid) => {
          if (settled) return
          if (predicate && !predicate(params, sid)) return
          settled = true
          cleanup()
          resolve({ method, params, sessionId: sid })
        },
        { sessionId },
      )
      signal?.addEventListener('abort', onAbort, { once: true })
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          if (settled) return
          settled = true
          cleanup()
          reject(new Error(`Timeout waiting for ${method}`))
        }, timeoutMs)
        timer.unref?.()
      }
    })
  }

  const api = {
    send,
    on,
    waitForEvent,
    emitEvent,
    calls,
    targetList,
    getVmContext: (id = 1) => vmContexts.get(id),
    getWindowBounds: () => ({ ...windowBounds }),
    get isClosed() {
      return closed
    },
    close() {
      if (closed) return
      closed = true
      emitEvent('cdp:closed', {})
    },
  }
  return api
}

function createDirectMockExecutor(dom) {
  return {
    async evaluateInIsolatedWorld(_sessionId, _frameId, fn, { args = [], signal } = {}) {
      if (signal?.aborted) {
        const err = new Error('Aborted')
        err.name = 'AbortError'
        throw err
      }
      return dom.runWithGlobals(fn, args)
    },
    dispose() {},
  }
}

function createMockBrowserPool(connections = {}) {
  const map = new Map(Object.entries(connections))
  return {
    getConnection(profileId) {
      return map.get(profileId) ?? null
    },
    listRunning() {
      return [...map.keys()]
    },
    setConnection(profileId, conn) {
      map.set(profileId, conn)
    },
    removeConnection(profileId) {
      map.delete(profileId)
    },
    async launch(profileId, opts = {}) {
      return { profileId, launched: true, opts }
    },
    async close(profileId, opts = {}) {
      map.delete(profileId)
      return { profileId, closed: true, opts }
    },
    async status(profileId) {
      return { profileId, running: map.has(profileId) }
    },
    async checkProxy(profileId) {
      return { profileId, ok: true, latencyMs: 12 }
    },
  }
}

// ===========================================================================
// 1. PageDriver v2 + API Routes (/v2/pages/:profileId/*)
// ===========================================================================

describe('Phase 3 - PageDriver v2 (snapshot / markdown / wait / input / media / network / routes)', () => {
  it('snapshot.mjs: a11y/delta/schema modes, OOPIF stitching (e1, f2:e1), password [REDACTED], 3-tier RefRegistry & STALE_REF', async () => {
    const dom = createFakeDom()
    const shadowHost = dom.makeEl('div', { id: 'host' })
    const sr = shadowHost.attachShadow()
    const shadowBtn = dom.makeEl(
      'button',
      { 'aria-label': 'Shadow Pay' },
      { rect: { left: 40, top: 50, width: 80, height: 30 } },
    )
    shadowBtn.appendText('Shadow Pay')
    sr.appendChild(shadowBtn)
    dom.body.appendChild(shadowHost)

    let axVersion = 1
    let quadsMode = 'normal'
    const cdp = createMockCdp({
      handlers: {
        'Accessibility.getFullAXTree': (params, sessionId) => {
          if (sessionId === 'S_OOPIF') {
            return {
              nodes: [
                {
                  nodeId: 'o1',
                  role: { value: 'RootWebArea' },
                  name: { value: 'Checkout Frame' },
                  childIds: ['o2'],
                },
                {
                  nodeId: 'o2',
                  role: { value: 'button' },
                  name: { value: 'Pay Now' },
                  backendDOMNodeId: 201,
                },
              ],
            }
          }
          if (params.frameId === 'F_SAME') {
            return {
              nodes: [
                {
                  nodeId: 's1',
                  role: { value: 'RootWebArea' },
                  name: { value: 'Same Frame' },
                  childIds: ['s2'],
                },
                {
                  nodeId: 's2',
                  role: { value: 'link' },
                  name: { value: 'Terms' },
                  backendDOMNodeId: 301,
                  properties: [{ name: 'url', value: { value: 'https://example.test/terms' } }],
                },
              ],
            }
          }
          return {
            nodes: [
              {
                nodeId: '1',
                role: { value: 'RootWebArea' },
                name: { value: 'Login' },
                childIds: ['2', '3', '4'],
              },
              { nodeId: '2', role: { value: 'generic' }, ignored: true, childIds: ['5'] },
              {
                nodeId: '5',
                role: { value: 'heading' },
                name: { value: 'Sign In' },
                properties: [{ name: 'level', value: { value: 1 } }],
                backendDOMNodeId: 10,
              },
              {
                nodeId: '3',
                role: { value: 'form' },
                name: { value: 'Auth Form' },
                backendDOMNodeId: 11,
                childIds: ['6', '7', '8', '9'],
              },
              {
                nodeId: '6',
                role: { value: 'textbox' },
                name: { value: 'Password' },
                value: { value: 'SuperSecret123!' },
                backendDOMNodeId: 12,
                properties: [{ name: 'required', value: { value: true } }],
              },
              {
                nodeId: '7',
                role: { value: 'checkbox' },
                name: { value: 'Remember' },
                backendDOMNodeId: 13,
                properties: [
                  { name: 'checked', value: { value: 'mixed' } },
                  { name: 'focused', value: { value: true } },
                ],
              },
              {
                nodeId: '8',
                role: { value: 'button' },
                name: { value: axVersion === 1 ? 'Login' : 'Continue' },
                backendDOMNodeId: 14,
                properties: [
                  { name: 'expanded', value: { value: true } },
                  { name: 'pressed', value: { value: 'true' } },
                ],
              },
              { nodeId: '9', role: { value: 'StaticText' }, name: { value: 'Auth Form' } },
              { nodeId: '4', role: { value: 'generic' }, childIds: ['10'] },
              {
                nodeId: '10',
                role: { value: 'textbox' },
                name: { value: 'Email' },
                value: { value: 'user@example.test' },
                backendDOMNodeId: 15,
                properties: [
                  { name: 'disabled', value: { value: true } },
                  { name: 'readonly', value: { value: true } },
                ],
              },
            ],
          }
        },
        'DOM.describeNode': (params) => {
          if (params.backendNodeId === 12) {
            return {
              node: { localName: 'input', attributes: ['type', 'password', 'name', 'pwd', 'id', 'pw-field'] },
            }
          }
          if (params.backendNodeId === 14) {
            return { node: { localName: 'button', attributes: ['aria-label', 'Shadow Pay'] } }
          }
          return { node: { localName: 'input', attributes: ['type', 'email', 'name', 'email'] } }
        },
        'Page.getFrameTree': () => ({
          frameTree: {
            frame: { id: 'F_MAIN', url: 'https://example.test/login', name: '' },
            childFrames: [
              { frame: { id: 'F_SAME', url: 'https://example.test/terms', name: 'terms-frame' } },
            ],
          },
        }),
        'DOM.getContentQuads': (params) => {
          if (quadsMode === 'empty-for-14' && params.backendNodeId === 14) return { quads: [] }
          if (quadsMode === 'fail-old' && params.backendNodeId === 999) throw new Error('Node detached')
          return { quads: [[10, 20, 110, 20, 110, 50, 10, 50]] }
        },
        'DOM.getBoxModel': (params) => {
          if (quadsMode === 'empty-for-14' && params.backendNodeId === 14) {
            return { model: { content: [5, 5, 105, 5, 105, 45, 5, 45] } }
          }
          throw new Error('no box')
        },
      },
    })

    const router = {
      getFrameHandle: (_tid, fid) =>
        fid === 'F_OOPIF'
          ? { frameId: 'F_OOPIF', sessionId: 'S_OOPIF', isOopif: true }
          : { frameId: 'F_MAIN', sessionId: 'S_MAIN', isOopif: false },
      listFrames: () => [],
      listOopifSessions: () => [
        {
          sessionId: 'S_OOPIF',
          targetId: 'F_OOPIF',
          rootTargetId: 'T1',
          url: 'https://pay.example.test',
          title: 'Pay',
        },
      ],
    }
    const executor = createDirectMockExecutor(dom)
    const refRegistry = createRefRegistry()

    // 1) a11y mode with OOPIF + same-process iframe stitching & password [REDACTED]
    const snap1 = await captureAccessibilitySnapshot(cdp, router, executor, {
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      mode: 'a11y',
      refRegistry,
    })
    assert.ok(snap1.yaml.includes('[REDACTED]'))
    assert.ok(!snap1.yaml.includes('SuperSecret123!'), 'password plaintext must NEVER appear in snapshot')
    assert.ok(snap1.refs.some((r) => r.ref === 'e1'))
    assert.ok(
      snap1.refs.some((r) => r.ref.startsWith('f2:e')),
      'OOPIF ref prefix f2:e* expected',
    )
    assert.ok(
      snap1.refs.some((r) => r.ref.startsWith('f3:e')),
      'Same-process iframe ref prefix f3:e* expected',
    )
    assert.equal(snap1.frames.length, 3)

    // 2) delta mode: identical snapshot -> no changes; mutated snapshot -> diff lines
    const snapSame = await captureAccessibilitySnapshot(cdp, router, executor, {
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      mode: 'delta',
      previousSnapshotId: snap1.snapshotId,
      refRegistry,
    })
    assert.equal(snapSame.deltaStats.fallbackFull, false)
    assert.equal(snapSame.deltaStats.added, 0)
    assert.ok(snapSame.delta.includes('No changes'))

    axVersion = 2
    const snapDelta = await captureAccessibilitySnapshot(cdp, router, executor, {
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      mode: 'delta',
      previousSnapshotId: snap1.snapshotId,
      refRegistry,
    })
    assert.ok(snapDelta.deltaStats.added >= 1 && snapDelta.deltaStats.removed >= 1)
    assert.ok(snapDelta.delta.includes('+ ') && snapDelta.delta.includes('- '))

    // delta fallback when previousSnapshotId missing
    const snapDeltaFallback = await captureAccessibilitySnapshot(cdp, router, executor, {
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      mode: 'delta',
      previousSnapshotId: 'nonexistent',
      refRegistry,
    })
    assert.equal(snapDeltaFallback.deltaStats.fallbackFull, true)

    // 3) schema mode + maxNodes truncation
    const snapSchema = await captureAccessibilitySnapshot(cdp, router, executor, {
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      mode: 'schema',
      refRegistry,
    })
    assert.equal(snapSchema.schema.forms.length, 1)
    const pwControl = snapSchema.schema.interactiveControls.find((c) => c.isPassword)
    assert.ok(pwControl)
    assert.equal(pwControl.value, '[REDACTED]')

    const snapTrunc = await captureAccessibilitySnapshot(cdp, router, executor, {
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      maxNodes: 2,
      refRegistry,
    })
    assert.equal(snapTrunc.truncated, true)
    assert.ok(snapTrunc.yaml.includes('truncated'))

    // 4) Three-tier RefRegistry resolution & STALE_REF
    const currentGen = refRegistry.beginGeneration('p1', 'T1')
    // Tier 1: backendDOMNodeId -> getContentQuads, and boxModel fallback
    refRegistry.register({
      ref: 't1',
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      generation: currentGen,
      backendDOMNodeId: 14,
      role: 'button',
      name: 'Continue',
    })
    const resT1 = await refRegistry.resolveRef('p1', 't1')
    assert.equal(resT1.resolvedBy, 'backendDOMNodeId')
    assert.equal(resT1.x, 60)

    quadsMode = 'empty-for-14'
    const resT1Box = await refRegistry.resolveRef('p1', 't1')
    assert.equal(resT1Box.resolvedBy, 'backendDOMNodeId')
    assert.equal(resT1Box.x, 55)

    // Tier 2: shadowChain isolated world fallback
    quadsMode = 'fail-old'
    refRegistry.register({
      ref: 't2',
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      generation: currentGen,
      backendDOMNodeId: 999,
      role: 'button',
      name: 'Shadow Pay',
      shadowChain: ['#host', 'button[aria-label="Shadow Pay"]'],
    })
    const resT2 = await refRegistry.resolveRef('p1', 't2')
    assert.equal(resT2.resolvedBy, 'shadowChain')
    assert.equal(resT2.x, 80)

    // Tier 3: AX (role, name) rematch when backendDOMNodeId fails and shadowChain misses
    refRegistry.register({
      ref: 't3',
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      generation: currentGen,
      backendDOMNodeId: 999,
      role: 'button',
      name: 'Continue',
      shadowChain: ['#missing-el'],
    })
    const resT3 = await refRegistry.resolveRef('p1', 't3', { executor: null })
    assert.equal(resT3.resolvedBy, 'axRematch')
    assert.equal(resT3.backendDOMNodeId, 14)

    // Exhausted all 3 tiers -> STALE_REF
    refRegistry.register({
      ref: 't_gone',
      profileId: 'p1',
      targetId: 'T1',
      sessionId: 'S_MAIN',
      frameId: 'F_MAIN',
      generation: currentGen,
      backendDOMNodeId: 999,
      role: 'button',
      name: 'NonExistentButton',
      shadowChain: ['#nope'],
    })
    await assert.rejects(
      () => refRegistry.resolveRef('p1', 't_gone'),
      (err) => err instanceof SpectraError && err.code === 'STALE_REF',
    )

    // Generation bump -> STALE_REF
    refRegistry.beginGeneration('p1', 'T1')
    await assert.rejects(
      () => refRegistry.resolveRef('p1', 't1'),
      (err) => err instanceof SpectraError && err.code === 'STALE_REF',
    )

    // Unknown ref -> NotFoundError
    await assert.rejects(() => refRegistry.resolveRef('p1', 'no_such_ref'), NotFoundError)

    refRegistry.clearTarget('p1', 'T1')
    assert.equal(refRegistry.size('p1'), 0)
    refRegistry.clearProfile('p1')
  })

  it('markdown.mjs: full GFM elements, password [REDACTED], and all 7 extractStructuredData formats', async () => {
    const dom = createFakeDom({ title: 'Docs', url: 'https://docs.example.test/guide' })

    const nav = dom.makeEl('nav')
    nav.appendText('Site Navigation')
    const main = dom.makeEl('main', { id: 'content' })
    const h1 = dom.makeEl('h1')
    h1.appendText('Main Title')
    const h2 = dom.makeEl('h2')
    h2.appendText('Sub Heading')
    const p = dom.makeEl('p')
    const strong = dom.makeEl('strong')
    strong.appendText('Bold')
    const em = dom.makeEl('em')
    em.appendText('Italic')
    const del = dom.makeEl('del')
    del.appendText('Old')
    const codeInline = dom.makeEl('code')
    codeInline.appendText('a`b')
    const link = dom.makeEl('a', { href: 'https://example.test/doc' })
    link.appendText('Read Docs')
    const img = dom.makeEl('img', { src: 'https://example.test/pic.png', alt: 'Logo' })
    p.appendChild(strong)
    p.appendText(' ')
    p.appendChild(em)
    p.appendText(' ')
    p.appendChild(del)
    p.appendText(' ')
    p.appendChild(codeInline)
    p.appendText(' ')
    p.appendChild(link)
    p.appendText(' ')
    p.appendChild(img)

    const pre = dom.makeEl('pre', { class: 'language-js' })
    const preCode = dom.makeEl('code')
    preCode.appendText('const x = 1\n// ```fence')
    pre.appendChild(preCode)

    const bq = dom.makeEl('blockquote')
    bq.appendText('Quoted wisdom')

    const hr = dom.makeEl('hr')

    const table = dom.makeEl('table', { id: 'pricing' })
    const caption = dom.makeEl('caption')
    caption.appendText('Plans')
    const thead = dom.makeEl('thead')
    const trH = dom.makeEl('tr')
    const th1 = dom.makeEl('th')
    th1.appendText('Plan')
    const th2 = dom.makeEl('th')
    th2.appendText('Price')
    trH.appendChild(th1)
    trH.appendChild(th2)
    thead.appendChild(trH)
    const tbody = dom.makeEl('tbody')
    const trB = dom.makeEl('tr')
    const td1 = dom.makeEl('td')
    td1.appendText('Pro | Plus')
    const td2 = dom.makeEl('td')
    td2.appendText('$20')
    trB.appendChild(td1)
    trB.appendChild(td2)
    tbody.appendChild(trB)
    table.appendChild(caption)
    table.appendChild(thead)
    table.appendChild(tbody)

    const ul = dom.makeEl('ul', { id: 'features' })
    const li1 = dom.makeEl('li')
    const liLink = dom.makeEl('a', { href: '/feat1' })
    liLink.appendText('Feature One')
    li1.appendChild(liLink)
    const nestedOl = dom.makeEl('ol', { start: '2' })
    const nli = dom.makeEl('li')
    nli.appendText('Sub Step')
    nestedOl.appendChild(nli)
    li1.appendChild(nestedOl)
    ul.appendChild(li1)

    const pwInput = dom.makeEl(
      'input',
      { type: 'password', id: 'secret-pw', value: 'MyPass!99' },
      { value: 'MyPass!99' },
    )
    const cbInput = dom.makeEl('input', { type: 'checkbox', id: 'agree' }, { checked: true })
    const script = dom.makeEl('script')
    script.appendText('alert("secret")')
    const hiddenDiv = dom.makeEl('div', { hidden: '' })
    hiddenDiv.appendText('Hidden Text')

    for (const el of [h1, h2, p, pre, bq, hr, table, ul, pwInput, cbInput, script, hiddenDiv]) {
      main.appendChild(el)
    }
    dom.body.appendChild(nav)
    dom.body.appendChild(main)

    const executor = createDirectMockExecutor(dom)

    // extractPageMarkdown
    const mdRes = await extractPageMarkdown(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      mainContentOnly: true,
    })
    assert.ok(mdRes.markdown.includes('# Main Title'))
    assert.ok(mdRes.markdown.includes('## Sub Heading'))
    assert.ok(mdRes.markdown.includes('**Bold**'))
    assert.ok(mdRes.markdown.includes('*Italic*'))
    assert.ok(mdRes.markdown.includes('~~Old~~'))
    assert.ok(mdRes.markdown.includes('`` a`b ``'))
    assert.ok(mdRes.markdown.includes('[Read Docs](https://example.test/doc)'))
    assert.ok(mdRes.markdown.includes('![Logo](https://example.test/pic.png)'))
    assert.ok(mdRes.markdown.includes('~~~~js'))
    assert.ok(mdRes.markdown.includes('> Quoted wisdom'))
    assert.ok(mdRes.markdown.includes('---'))
    assert.ok(mdRes.markdown.includes('| Plan | Price |'))
    assert.ok(mdRes.markdown.includes('Pro \\| Plus'))
    assert.ok(mdRes.markdown.includes('- [Feature One](/feat1)'))
    assert.ok(mdRes.markdown.includes('  2. Sub Step'))
    assert.ok(mdRes.markdown.includes('[REDACTED]'))
    assert.ok(!mdRes.markdown.includes('MyPass!99'))
    assert.ok(!mdRes.markdown.includes('Hidden Text'))
    assert.ok(!mdRes.markdown.includes('Site Navigation'))

    // All 7 extractStructuredData formats
    const fText = await extractStructuredData(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      format: 'text',
      maxChars: 40,
    })
    assert.equal(fText.format, 'text')
    assert.equal(fText.truncated, true)
    assert.ok(!fText.text.includes('MyPass!99'))

    const fMd = await extractStructuredData(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      format: 'markdown',
      selector: '#content',
    })
    assert.equal(fMd.format, 'markdown')
    assert.ok(fMd.markdown.includes('# Main Title'))

    const fAttrSingle = await extractStructuredData(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      format: 'attribute',
      selector: '#secret-pw',
      attribute: 'value',
    })
    assert.equal(fAttrSingle.items[0].value, '[REDACTED]')

    const fAttrAll = await extractStructuredData(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      format: 'attribute',
      selector: '#secret-pw',
    })
    assert.equal(fAttrAll.items[0].attributes.value, '[REDACTED]')

    const fTable = await extractStructuredData(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      format: 'table',
      selector: '#pricing',
    })
    assert.equal(fTable.tables.length, 1)
    assert.deepEqual(fTable.tables[0].headers, ['Plan', 'Price'])
    assert.equal(fTable.tables[0].objects[0].Price, '$20')

    const fList = await extractStructuredData(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      format: 'list',
      selector: '#features',
    })
    assert.equal(fList.total, 1)
    assert.equal(fList.items[0].href, '/feat1')

    const fRect = await extractStructuredData(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      format: 'rect',
      selector: '#pricing',
    })
    assert.equal(fRect.found, true)
    assert.equal(fRect.visible, true)

    const fFind = await extractStructuredData(executor, {
      sessionId: 'S1',
      frameId: 'F1',
      format: 'find',
      query: 'read docs',
      role: 'link',
    })
    assert.equal(fFind.total, 1)
    assert.equal(fFind.matches[0].role, 'link')

    await assert.rejects(
      () => extractStructuredData(executor, { sessionId: 'S1', frameId: 'F1', format: 'xml' }),
      ValidationError,
    )
  })

  it('wait-stable.mjs: 4-gate joint stability (excluding WS/SSE), timeout diagnostics & all 6 waitForCondition types', async () => {
    const dom = createFakeDom({ url: 'https://app.example.test/step1', readyState: 'loading' })
    const btn = dom.makeEl('button', { id: 'ready-btn' })
    btn.appendText('Welcome Dashboard')
    dom.body.appendChild(btn)

    dom.setMutationTrigger((cb, isDisconnected) => {
      const t = setTimeout(() => {
        if (!isDisconnected()) cb([{ type: 'childList' }])
      }, 5)
      t.unref?.()
    })

    const cdp = createMockCdp({ dom })
    const executor = createDirectMockExecutor(dom)

    // Schedule readyState -> complete, normal XHR finish, plus open WS & SSE streams that MUST be ignored!
    const t1 = setTimeout(() => {
      cdp.emitEvent(
        'Network.requestWillBeSent',
        { requestId: 'ws1', type: 'WebSocket', request: { url: 'wss://app.example.test/ws' } },
        'S1',
      )
      cdp.emitEvent(
        'Network.requestWillBeSent',
        {
          requestId: 'sse1',
          type: 'EventSource',
          request: { url: 'https://app.example.test/events', headers: { Accept: 'text/event-stream' } },
        },
        'S1',
      )
      cdp.emitEvent(
        'Network.requestWillBeSent',
        { requestId: 'xhr1', type: 'XHR', request: { url: 'https://app.example.test/api/data' } },
        'S1',
      )
      dom.doc.readyState = 'complete'
    }, 15)
    t1.unref?.()
    const t2 = setTimeout(() => {
      cdp.emitEvent('Network.loadingFinished', { requestId: 'xhr1' }, 'S1')
    }, 35)
    t2.unref?.()

    const stableRes = await waitForPageStable(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      timeoutMs: 2000,
      networkIdleMs: 30,
      domQuietMs: 25,
    })
    assert.equal(stableRes.stable, true)
    assert.equal(stableRes.timedOut, false)
    assert.equal(stableRes.diagnostics.readyStateComplete, true)
    assert.equal(stableRes.diagnostics.inflightCount, 0, 'WS and SSE must not count as inflight')
    assert.equal(stableRes.diagnostics.domQuiet, true)
    assert.equal(stableRes.diagnostics.rafCompleted, true)
    assert.ok(stableRes.diagnostics.domMutationsObserved >= 1)

    // Timeout diagnostic object when inflight XHR never finishes
    const t3 = setTimeout(() => {
      cdp.emitEvent(
        'Network.requestWillBeSent',
        {
          requestId: 'stuck1',
          type: 'Fetch',
          request: { url: 'https://app.example.test/hang?token=secret123' },
        },
        'S1',
      )
    }, 5)
    t3.unref?.()
    const timeoutRes = await waitForPageStable(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      timeoutMs: 90,
      networkIdleMs: 50,
      domQuietMs: 20,
    })
    assert.equal(timeoutRes.stable, false)
    assert.equal(timeoutRes.timedOut, true)
    assert.equal(timeoutRes.diagnostics.inflightCount, 1)

    // All 6 waitForCondition types
    const cStable = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'stable',
      timeoutMs: 1000,
      networkIdleMs: 15,
      domQuietMs: 15,
    })
    assert.equal(cStable.matched, true)

    const cElem = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'element',
      selector: '#ready-btn',
      timeoutMs: 500,
    })
    assert.equal(cElem.matched, true)
    assert.equal(cElem.visible, true)

    const cText = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'text',
      text: 'Welcome Dashboard',
      timeoutMs: 500,
    })
    assert.equal(cText.matched, true)

    const cUrl = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'url',
      urlContains: '/step1',
      urlRegex: '^https://app\\.example\\.test/',
      timeoutMs: 500,
    })
    assert.equal(cUrl.matched, true)

    const cPage = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'page',
      timeoutMs: 500,
    })
    assert.equal(cPage.matched, true)

    const cSleep = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'sleep',
      sleepMs: 10,
    })
    assert.equal(cSleep.matched, true)

    // Page load via Page.loadEventFired, plus timeouts, AbortSignal & validation errors
    dom.doc.readyState = 'loading'
    const pLoad = waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'page',
      timeoutMs: 500,
    })
    queueMicrotask(() => {
      cdp.emitEvent(
        'Page.frameNavigated',
        { frame: { id: 'F1', url: 'https://app.example.test/loaded' } },
        'S1',
      )
      cdp.emitEvent('Page.loadEventFired', {}, 'S1')
    })
    const cPageLoaded = await pLoad
    assert.equal(cPageLoaded.matched, true)

    const tPageTimeout = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'page',
      timeoutMs: 40,
      pollIntervalMs: 20,
    })
    assert.equal(tPageTimeout.timedOut, true)
    dom.doc.readyState = 'complete'

    const tElemTimeout = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'element',
      selector: '#never-appears',
      timeoutMs: 40,
      pollIntervalMs: 20,
    })
    assert.equal(tElemTimeout.timedOut, true)

    const tTextTimeout = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'text',
      text: 'NEVER_FOUND_TEXT',
      timeoutMs: 40,
      pollIntervalMs: 20,
    })
    assert.equal(tTextTimeout.timedOut, true)

    const tUrlTimeout = await waitForCondition(cdp, null, executor, {
      sessionId: 'S1',
      frameId: 'F1',
      condition: 'url',
      urlContains: '/never-matches',
      timeoutMs: 40,
      pollIntervalMs: 20,
    })
    assert.equal(tUrlTimeout.timedOut, true)

    // Network.loadingFailed & Page.frameNavigated during waitForPageStable + AbortSignal cancellation
    const ac = new AbortController()
    ac.abort('user_abort')
    await assert.rejects(
      () => waitForPageStable(cdp, null, executor, { sessionId: 'S1', frameId: 'F1', signal: ac.signal }),
      (err) => err.name === 'AbortError',
    )
    const acSleep = new AbortController()
    setTimeout(() => acSleep.abort('stop'), 10).unref?.()
    await assert.rejects(
      () =>
        waitForCondition(cdp, null, executor, {
          sessionId: 'S1',
          frameId: 'F1',
          condition: 'sleep',
          sleepMs: 500,
          signal: acSleep.signal,
        }),
      (err) => err.name === 'AbortError',
    )

    await assert.rejects(
      () =>
        waitForCondition(cdp, null, executor, {
          sessionId: 'S1',
          frameId: 'F1',
          condition: 'url',
          urlRegex: '[',
        }),
      ValidationError,
    )
    await assert.rejects(
      () => waitForCondition(cdp, null, executor, { sessionId: 'S1', frameId: 'F1', condition: 'unknown' }),
      ValidationError,
    )
  })

  it('input-actions.mjs: click (ref/point/holdMs/waitForPage), typeText, pressKeys, selectOption, setChecked, setInputFiles, pointerAction', async () => {
    const tmpDir = makeTempDir('spectra-p3-upload-')
    try {
      const allowedFile = join(tmpDir, 'doc.txt')
      writeFileSync(allowedFile, 'hello-upload', 'utf8')
      const outsideDir = makeTempDir('spectra-p3-outside-')
      const outsideFile = join(outsideDir, 'secret.txt')
      writeFileSync(outsideFile, 'nope', 'utf8')

      const dom = createFakeDom()
      const pwEl = dom.makeEl(
        'input',
        { id: 'pw', type: 'password' },
        { rect: { left: 10, top: 10, width: 100, height: 24 } },
      )
      const selEl = dom.makeEl(
        'select',
        { id: 'country' },
        { multiple: true, rect: { left: 10, top: 50, width: 100, height: 24 } },
      )
      const opt1 = dom.makeEl('option', { value: 'cn' }, { value: 'cn', label: 'China' })
      opt1.appendText('China')
      const opt2 = dom.makeEl('option', { value: 'us' }, { value: 'us', label: 'USA' })
      opt2.appendText('USA')
      selEl.appendChild(opt1)
      selEl.appendChild(opt2)

      const cbEl = dom.makeEl(
        'input',
        { id: 'terms', type: 'checkbox' },
        { checked: false, rect: { left: 10, top: 90, width: 20, height: 20 } },
      )
      const lblEl = dom.makeEl(
        'label',
        { for: 'terms' },
        { rect: { left: 35, top: 90, width: 80, height: 20 } },
      )
      lblEl.appendText('Accept')
      const ariaSwitch = dom.makeEl(
        'div',
        { id: 'dark-mode', role: 'switch', 'aria-checked': 'false' },
        { rect: { left: 10, top: 130, width: 40, height: 20 } },
      )

      for (const el of [pwEl, selEl, cbEl, lblEl, ariaSwitch]) dom.body.appendChild(el)

      let clickNavTrigger = false
      let fileChooserTrigger = false
      const cdp = createMockCdp({
        dom,
        handlers: {
          'DOM.describeNode': (params) => {
            if (params.backendNodeId === 500) {
              return { node: { localName: 'input', attributes: ['type', 'file'] } }
            }
            return { node: { localName: 'button', attributes: ['id', 'custom-upload'] } }
          },
          'Input.dispatchMouseEvent': (params, sid) => {
            if (params.type === 'mouseReleased') {
              // Simulate label click toggling native checkbox, and direct click toggling ariaSwitch
              if (params.x >= 35 && params.x <= 115 && params.y >= 90 && params.y <= 110) {
                cbEl.checked = !cbEl.checked
              }
              if (params.x >= 10 && params.x <= 50 && params.y >= 130 && params.y <= 150) {
                const cur = ariaSwitch.getAttribute('aria-checked') === 'true'
                ariaSwitch.setAttribute('aria-checked', String(!cur))
              }
              if (clickNavTrigger) {
                clickNavTrigger = false
                queueMicrotask(() =>
                  cdp.emitEvent(
                    'Page.frameNavigated',
                    { frame: { id: 'F1', url: 'https://example.test/after' } },
                    sid,
                  ),
                )
              }
              if (fileChooserTrigger) {
                fileChooserTrigger = false
                queueMicrotask(() =>
                  cdp.emitEvent('Page.fileChooserOpened', { backendNodeId: 601, mode: 'selectSingle' }, sid),
                )
              }
            }
            return {}
          },
        },
      })

      const executor = createDirectMockExecutor(dom)
      const refRegistry = createRefRegistry()
      refRegistry.bindRuntime('p1', { cdp, executor })
      const gen = refRegistry.beginGeneration('p1', 'T1')
      refRegistry.register({
        ref: 'e_btn',
        profileId: 'p1',
        targetId: 'T1',
        sessionId: 'S1',
        frameId: 'F1',
        generation: gen,
        backendDOMNodeId: 101,
        role: 'button',
        name: 'Go',
      })
      refRegistry.register({
        ref: 'e_file',
        profileId: 'p1',
        targetId: 'T1',
        sessionId: 'S1',
        frameId: 'F1',
        generation: gen,
        backendDOMNodeId: 500,
        role: 'file',
        name: 'Upload',
      })
      refRegistry.register({
        ref: 'e_custom_up',
        profileId: 'p1',
        targetId: 'T1',
        sessionId: 'S1',
        frameId: 'F1',
        generation: gen,
        backendDOMNodeId: 501,
        role: 'button',
        name: 'Custom Upload',
      })

      const ctx = {
        profileId: 'p1',
        cdp,
        executor,
        refRegistry,
        sessionId: 'S1',
        frameId: 'F1',
        allowedFileRoots: [tmpDir],
      }

      // 1) click: ref + holdMs + race-free waitForPage
      clickNavTrigger = true
      const clkRef = await click(ctx, { ref: 'e_btn', holdMs: 10, waitForPage: true, timeoutMs: 1000 })
      assert.equal(clkRef.ok, true)
      assert.equal(clkRef.waitResult.matched, true)
      assert.equal(clkRef.waitResult.event, 'Page.frameNavigated')

      // click by point
      const clkPt = await click(ctx, { x: 25, y: 35, button: 'right', clickCount: 2 })
      assert.equal(clkPt.clickCount, 2)
      assert.equal(clkPt.button, 'right')

      // 2) typeText: clear + submit + delayMs + password audit redaction
      const typed = await typeText(ctx, {
        selector: '#pw',
        text: 'ab',
        clear: true,
        submit: true,
        delayMs: 2,
      })
      assert.equal(typed.isPassword, true)
      assert.equal(typed.auditText, '[REDACTED]')
      assert.equal(typed.cleared, true)
      assert.equal(typed.submitted, true)
      assert.ok(cdp.calls.some((c) => c.method === 'Input.insertText' && c.params.text === 'a'))

      // 3) pressKeys: single key + Control+A chord
      const pressed = await pressKeys(ctx, { shortcut: 'Control+A' })
      assert.deepEqual(pressed.pressed, ['Control+A'])
      const ctrlDown = cdp.calls.find(
        (c) =>
          c.method === 'Input.dispatchKeyEvent' &&
          c.params.key === 'Control' &&
          c.params.type === 'rawKeyDown',
      )
      assert.ok(ctrlDown)
      const seqPress = await pressKeys(ctx, { keys: ['Tab', 'Enter'] })
      assert.deepEqual(seqPress.pressed, ['Tab', 'Enter'])

      // 4) selectOption: value & label matching
      const selected = await selectOption(ctx, { selector: '#country', values: ['cn', 'USA'] })
      assert.deepEqual(selected.selectedValues, ['cn', 'us'])

      // 5) setChecked: native checkbox via label fallback + ARIA switch via direct click
      const chkNative = await setChecked(ctx, { selector: '#terms', checked: true })
      assert.equal(chkNative.method, 'label_click')
      assert.equal(chkNative.checked, true)
      const chkAlready = await setChecked(ctx, { selector: '#terms', checked: true })
      assert.equal(chkAlready.method, 'already_matched')

      const chkAria = await setChecked(ctx, { selector: '#dark-mode', checked: true })
      assert.equal(chkAria.method, 'click')
      assert.equal(chkAria.checked, true)

      // 6) setInputFiles: allowedFileRoots block & allow + direct & fileChooser dual path
      await assert.rejects(() => setInputFiles(ctx, { ref: 'e_file', files: [outsideFile] }), ForbiddenError)
      await assert.rejects(
        () => setInputFiles(ctx, { ref: 'e_file', files: [allowedFile], allowedFileRoots: [] }),
        ForbiddenError,
      )
      const upDirect = await setInputFiles(ctx, { ref: 'e_file', files: [allowedFile] })
      assert.equal(upDirect.method, 'direct')
      assert.equal(upDirect.count, 1)

      fileChooserTrigger = true
      const upChooser = await setInputFiles(ctx, {
        ref: 'e_custom_up',
        files: [allowedFile],
        timeoutMs: 1000,
      })
      assert.equal(upChooser.method, 'fileChooser')
      assert.ok(
        cdp.calls.some(
          (c) => c.method === 'Page.setInterceptFileChooserDialog' && c.params.enabled === false,
        ),
      )

      // 7) pointerAction: hover / scroll_into_view / scroll / Bézier drag
      const hov = await pointerAction(ctx, { action: 'hover', ref: 'e_btn' })
      assert.equal(hov.ok, true)
      const siv = await pointerAction(ctx, { action: 'scroll_into_view', ref: 'e_btn' })
      assert.equal(siv.ok, true)
      const scr = await pointerAction(ctx, { action: 'scroll', deltaY: 320 })
      assert.equal(scr.deltaY, 320)
      assert.equal(scr.x, 640)

      const dragBefore = cdp.calls.length
      const drg = await pointerAction(ctx, {
        action: 'drag',
        from: { x: 10, y: 10 },
        to: { x: 210, y: 110 },
        steps: 6,
        durationMs: 12,
      })
      assert.equal(drg.ok, true)
      const dragMoves = cdp.calls
        .slice(dragBefore)
        .filter((c) => c.method === 'Input.dispatchMouseEvent' && c.params.type === 'mouseMoved')
      assert.equal(dragMoves.length, 7) // start move + 6 Bézier steps

      // Additional edge cases: waitForPage popup/timeout/waitFor, selectOption & setChecked errors, selector direct upload, pointer errors
      const clkTimeout = await click(ctx, { x: 5, y: 5, waitForPage: true, timeoutMs: 25 })
      assert.equal(clkTimeout.waitResult.timedOut, true)
      const clkWaitFor = await click(ctx, { x: 5, y: 5, waitFor: { condition: 'sleep', sleepMs: 5 } })
      assert.equal(clkWaitFor.waitResult.matched, true)

      await assert.rejects(
        () => selectOption(ctx, { selector: '#country', values: ['missing-opt'] }),
        ValidationError,
      )
      await assert.rejects(() => selectOption(ctx, { selector: '#pw', values: ['x'] }), ValidationError)
      selEl.disabled = true
      await assert.rejects(() => selectOption(ctx, { selector: '#country', values: ['cn'] }), ConflictError)
      selEl.disabled = false

      cbEl.disabled = true
      await assert.rejects(() => setChecked(ctx, { selector: '#terms', checked: false }), ConflictError)
      cbEl.disabled = false

      // Selector direct upload via DOM.getDocument + DOM.querySelector
      const upDomCdp = createMockCdp({
        dom,
        handlers: {
          'DOM.getDocument': () => ({ root: { nodeId: 1 } }),
          'DOM.querySelector': () => ({ nodeId: 2 }),
          'DOM.describeNode': () => ({
            node: { localName: 'input', attributes: ['type', 'file'], backendNodeId: 777 },
          }),
        },
      })
      const upSelFile = dom.makeEl(
        'input',
        { id: 'f-up', type: 'file' },
        { rect: { left: 1, top: 1, width: 10, height: 10 } },
      )
      dom.body.appendChild(upSelFile)
      const upSelRes = await setInputFiles(
        { ...ctx, cdp: upDomCdp },
        { selector: '#f-up', files: [allowedFile] },
      )
      assert.equal(upSelRes.method, 'direct')
      await assert.rejects(
        () => setInputFiles(ctx, { ref: 'e_file', files: [join(tmpDir, 'does-not-exist.txt')] }),
        ValidationError,
      )
      await assert.rejects(() => pointerAction(ctx, { action: 'drag' }), ValidationError)
      await assert.rejects(() => pointerAction(ctx, { action: 'pinch' }), ValidationError)

      await safeRemoveDir(outsideDir)
    } finally {
      await safeRemoveDir(tmpDir)
    }
  })

  it('media-dialog.mjs: dialog (handle/arm/inspect), screenshot (viewport/ref/fullPage 16384px cap + maskPasswords), waitDownload', async () => {
    const dlDir = makeTempDir('spectra-p3-dl-')
    try {
      const dom = createFakeDom()
      const pw = dom.makeEl('input', { type: 'password', id: 'p' }, { style: { color: 'black', filter: '' } })
      dom.body.appendChild(pw)

      let capturedFilterDuringShot = null
      const cdp = createMockCdp({
        dom,
        handlers: {
          'Page.getLayoutMetrics': () => ({ cssContentSize: { width: 1280, height: 25_000 } }),
          'Page.captureScreenshot': () => {
            capturedFilterDuringShot = pw.style.filter
            return { data: Buffer.from('imgdata').toString('base64') }
          },
        },
      })
      const executor = createDirectMockExecutor(dom)
      const dialogTracker = createDialogTracker(cdp)
      const downloadTracker = createDownloadTracker(cdp)
      const refRegistry = createRefRegistry()
      refRegistry.bindRuntime('p1', { cdp, executor })
      const gen = refRegistry.beginGeneration('p1', 'T1')
      refRegistry.register({
        ref: 'e1',
        profileId: 'p1',
        targetId: 'T1',
        sessionId: 'S1',
        frameId: 'F1',
        generation: gen,
        backendDOMNodeId: 101,
        role: 'button',
        name: 'Ok',
      })

      const ctx = {
        profileId: 'p1',
        cdp,
        executor,
        dialogTracker,
        downloadTracker,
        refRegistry,
        sessionId: 'S1',
        frameId: 'F1',
      }

      // Dialog: inspect -> arm -> auto-handle -> manual handle
      const armRes = await dialog(ctx, { mode: 'arm', accept: true, promptText: '42', once: true })
      assert.equal(armRes.armed, true)
      cdp.emitEvent(
        'Page.javascriptDialogOpening',
        { type: 'prompt', message: 'Enter code', url: 'https://example.test' },
        'S1',
      )
      await sleep(10)
      const insp1 = await dialog(ctx, { mode: 'inspect' })
      assert.equal(insp1.pending, null)
      assert.equal(insp1.history.length, 1)
      assert.equal(insp1.history[0].handledBy, 'armed')

      cdp.emitEvent('Page.javascriptDialogOpening', { type: 'confirm', message: 'Sure?' }, 'S1')
      assert.equal(dialogTracker.getPending('S1').type, 'confirm')
      const handleRes = await dialog(ctx, { mode: 'handle', accept: false })
      assert.equal(handleRes.handled, true)
      assert.equal(handleRes.accept, false)

      // Screenshot: viewport, ref clip, fullPage 16384px cap + password mask & restore
      const shotVp = await screenshot(ctx, { format: 'jpeg', quality: 80, maskPasswords: true })
      assert.equal(shotVp.maskedCount, 1)
      assert.equal(capturedFilterDuringShot, 'blur(8px)')
      assert.equal(pw.style.filter, '', 'password input style must be restored after screenshot')

      const shotRef = await screenshot(ctx, { ref: 'e1', format: 'png' })
      assert.ok(shotRef.clip && shotRef.clip.width === 100)

      const shotFull = await screenshot(ctx, { fullPage: true })
      assert.equal(shotFull.clamped, true)
      assert.equal(shotFull.clip.height, 16_384)

      // waitDownload: completed & canceled
      const pDone = waitDownload(ctx, { downloadsDir: dlDir, filenameContains: 'report', timeoutMs: 1000 })
      queueMicrotask(() => {
        cdp.emitEvent('Browser.downloadWillBegin', {
          guid: 'g1',
          url: 'https://example.test/report.csv',
          suggestedFilename: 'report.csv',
        })
        cdp.emitEvent('Browser.downloadProgress', {
          guid: 'g1',
          totalBytes: 100,
          receivedBytes: 100,
          state: 'completed',
        })
      })
      const dlOk = await pDone
      assert.equal(dlOk.status, 'completed')
      assert.equal(dlOk.completed, true)

      const pCancel = waitDownload(ctx, { downloadsDir: dlDir, filenameContains: 'cancel', timeoutMs: 1000 })
      queueMicrotask(() => {
        cdp.emitEvent('Browser.downloadWillBegin', {
          guid: 'g2',
          url: 'https://example.test/cancel.zip',
          suggestedFilename: 'cancel.zip',
        })
        cdp.emitEvent('Browser.downloadProgress', {
          guid: 'g2',
          totalBytes: 100,
          receivedBytes: 10,
          state: 'canceled',
        })
      })
      const dlCancel = await pCancel
      assert.equal(dlCancel.status, 'canceled')
      assert.equal(dlCancel.completed, false)

      // Additional edge cases: dialogClosed/detached, selector screenshot, invalid format, download timeout & abort
      cdp.emitEvent('Page.javascriptDialogOpening', { type: 'alert', message: 'Hi' }, 'S1')
      cdp.emitEvent('Page.javascriptDialogClosed', { result: true }, 'S1')
      assert.equal(dialogTracker.getPending('S1'), null)
      cdp.emitEvent('Target.detachedFromTarget', { sessionId: 'S1' })
      await assert.rejects(() => dialog(ctx, { mode: 'invalid' }), ValidationError)

      const shotSel = await screenshot(ctx, { selector: '#p', format: 'webp', quality: 75 })
      assert.equal(shotSel.format, 'webp')
      assert.ok(shotSel.clip)
      await assert.rejects(() => screenshot(ctx, { format: 'gif' }), ValidationError)
      await assert.rejects(() => screenshot(ctx, { format: 'jpeg', quality: 200 }), ValidationError)

      await assert.rejects(
        () => waitDownload(ctx, { downloadsDir: dlDir, filenameContains: 'never', timeoutMs: 30 }),
        (err) => err instanceof SpectraError && err.code === 'DOWNLOAD_TIMEOUT',
      )
      const dlAc = new AbortController()
      setTimeout(() => dlAc.abort(), 10).unref?.()
      await assert.rejects(
        () => waitDownload(ctx, { downloadsDir: dlDir, timeoutMs: 500, signal: dlAc.signal }),
        (err) => err.name === 'AbortError',
      )

      dialogTracker.dispose()
      downloadTracker.dispose()
    } finally {
      await safeRemoveDir(dlDir)
    }
  })

  it('network-capture.mjs: default secret redaction, includeSecrets, HAR 1.2, setOffline & clear', async () => {
    const fakeJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
    const cdp = createMockCdp({
      handlers: {
        'Network.getResponseBody': () => ({
          body: JSON.stringify({ token: fakeJwt, ok: true }),
          base64Encoded: false,
        }),
      },
    })
    const net = createNetworkCapture(cdp, { maxEntries: 10 })
    await net.ensureEnabled('S1')
    await net.harStart({ sessionId: 'S1' })

    cdp.emitEvent(
      'Network.requestWillBeSent',
      {
        requestId: 'r1',
        type: 'XHR',
        wallTime: Date.now() / 1000,
        request: {
          method: 'POST',
          url: `https://api.example.test/v1/auth?jwt=${fakeJwt}`,
          headers: {
            Authorization: `Bearer ${fakeJwt}`,
            Cookie: 'sid=topsecret',
            'Content-Type': 'application/json',
          },
          postData: JSON.stringify({ secret: fakeJwt }),
        },
      },
      'S1',
    )
    cdp.emitEvent(
      'Network.requestWillBeSentExtraInfo',
      { requestId: 'r1', headers: { 'X-Api-Key': 'sk-live-secret' } },
      'S1',
    )
    cdp.emitEvent(
      'Network.responseReceived',
      {
        requestId: 'r1',
        type: 'XHR',
        response: {
          status: 200,
          statusText: 'OK',
          mimeType: 'application/json',
          protocol: 'h2',
          headers: { 'Set-Cookie': 'session=abc123; HttpOnly' },
        },
      },
      'S1',
    )
    cdp.emitEvent('Network.loadingFinished', { requestId: 'r1', encodedDataLength: 256 }, 'S1')

    cdp.emitEvent(
      'Network.requestWillBeSent',
      { requestId: 'r2', type: 'Fetch', request: { method: 'GET', url: 'https://api.example.test/fail' } },
      'S1',
    )
    cdp.emitEvent(
      'Network.loadingFailed',
      { requestId: 'r2', errorText: 'net::ERR_FAILED', canceled: true },
      'S1',
    )

    // Default list redacts Authorization, Cookie, Set-Cookie, X-Api-Key, JWT
    const listRedacted = net.list({ method: 'POST', statusMin: 200, statusMax: 299 })
    assert.equal(listRedacted.redacted, true)
    assert.equal(listRedacted.entries.length, 1)
    assert.equal(listRedacted.entries[0].requestHeaders.Authorization, 'Bearer [REDACTED]')
    assert.equal(listRedacted.entries[0].requestHeaders.Cookie, '[REDACTED]')
    assert.equal(listRedacted.entries[0].requestHeaders['X-Api-Key'], '[REDACTED]')
    assert.equal(listRedacted.entries[0].responseHeaders['Set-Cookie'], '[REDACTED]')
    assert.ok(!listRedacted.entries[0].url.includes(fakeJwt))

    // get() default redacted vs includeSecrets: true
    const gotRedacted = await net.get('r1', { includeBody: true })
    assert.ok(!gotRedacted.body.includes(fakeJwt))
    const gotSecrets = await net.get('r1', { includeBody: true, includeSecrets: true })
    assert.equal(gotSecrets.requestHeaders.Authorization, `Bearer ${fakeJwt}`)
    assert.ok(gotSecrets.body.includes(fakeJwt))

    // HAR 1.2 export
    const harRes = await net.harStop({ includeBodies: true, includeSecrets: false })
    assert.equal(harRes.har.log.version, '1.2')
    assert.equal(harRes.har.log.creator.name, 'Spectra')
    assert.equal(harRes.entryCount, 2)
    assert.equal(harRes.har.log.entries[0].request.cookies[0].value, '[REDACTED]')

    // setOffline & clear
    const offRes = await net.setOffline({ sessionId: 'S1', offline: true, latencyMs: 50 })
    assert.equal(offRes.offline, true)
    const cleared = net.clear()
    assert.equal(cleared.removed, 2)
    assert.equal(net.size, 0)
    net.dispose()
  })

  it('page-driver/index.mjs & routes/pages.mjs: all 13 /v2/pages/:profileId/* routes + auto memory reclaim on profile close', async () => {
    const tmpDir = makeTempDir('spectra-p3-pages-api-')
    const uploadFile = join(tmpDir, 'sample.txt')
    writeFileSync(uploadFile, 'payload', 'utf8')

    const dom = createFakeDom({ url: 'https://example.test/home', title: 'API Page' })
    const btn = dom.makeEl('button', { id: 'go' }, { rect: { left: 10, top: 10, width: 80, height: 30 } })
    btn.appendText('Submit Form')
    const input = dom.makeEl(
      'input',
      { id: 'q', type: 'text' },
      { rect: { left: 10, top: 50, width: 120, height: 24 } },
    )
    const cb = dom.makeEl(
      'input',
      { id: 'chk', type: 'checkbox' },
      { checked: false, rect: { left: 10, top: 90, width: 20, height: 20 } },
    )
    const sel = dom.makeEl('select', { id: 'sel' }, { rect: { left: 10, top: 120, width: 100, height: 24 } })
    const opt = dom.makeEl('option', { value: 'a' }, { value: 'a', label: 'Alpha' })
    opt.appendText('Alpha')
    sel.appendChild(opt)
    for (const el of [btn, input, cb, sel]) dom.body.appendChild(el)

    const cdp = createMockCdp({
      dom,
      handlers: {
        'Input.dispatchMouseEvent': (params) => {
          if (params.type === 'mouseReleased' && params.y >= 90 && params.y <= 110) {
            cb.checked = !cb.checked
          }
          return {}
        },
        'DOM.describeNode': () => ({ node: { localName: 'input', attributes: ['type', 'file'] } }),
      },
    })
    const pool = createMockBrowserPool({ p1: { cdp } })
    const eventBus = createEventBus()
    const storage = openSpectraStorage({ inMemory: true })
    const readToken = storage.apiTokens.create({ name: 'reader', scope: 'read' }).token
    const controlToken = 'control-secret-token-p3'

    const pageDriver = createPageDriver({
      browserPool: pool,
      downloadsRoot: join(tmpDir, 'downloads'),
      allowedFileRoots: [tmpDir],
      eventBus,
    })

    const server = createApiServer({
      storage,
      eventBus,
      controlToken,
      enableHttp: true,
      httpPort: 0,
      enableIpc: false,
      registerExtraRoutes: (router, ctx) => {
        ctx.pageDriver = pageDriver
        registerPagesRoutes(router, ctx)
      },
    })

    try {
      const addr = await server.start()
      const port = addr.httpPort

      // 1) GET /targets
      const rTargets = await httpJson({
        port,
        method: 'GET',
        path: '/v2/pages/p1/targets',
        token: controlToken,
      })
      assert.equal(rTargets.statusCode, 200)
      assert.equal(rTargets.json.data.targets.length, 1)

      // 2) POST /open
      const rOpen = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/open',
        token: controlToken,
        body: { url: 'https://example.test/tab2', waitUntil: 'none' },
      })
      assert.equal(rOpen.statusCode, 201)
      const tab2Id = rOpen.json.data.targetId

      // 3) POST /select
      const rSel = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/select',
        token: controlToken,
        body: { targetId: tab2Id },
      })
      assert.equal(rSel.statusCode, 200)

      // 4) POST /navigate (goto + reload + back)
      const rNav = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/navigate',
        token: controlToken,
        body: { action: 'goto', url: 'https://example.test/home', waitUntil: 'none' },
      })
      assert.equal(rNav.statusCode, 200)
      const rBack = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/navigate',
        token: controlToken,
        body: { action: 'back', waitUntil: 'none' },
      })
      assert.equal(rBack.statusCode, 200)

      // 5) POST /snapshot
      const rSnap = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/snapshot',
        token: controlToken,
        body: { mode: 'a11y' },
      })
      assert.equal(rSnap.statusCode, 200)
      assert.ok(rSnap.json.data.yaml.includes('Submit'))

      // 6) POST /actions (click, type, press, select_option, set_checked, set_input_files, hover, scroll, dialog)
      const rActClick = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'click', x: 20, y: 20 },
      })
      assert.equal(rActClick.statusCode, 200)
      const rActType = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'type', selector: '#q', text: 'hi' },
      })
      assert.equal(rActType.statusCode, 200)
      const rActPress = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'press', key: 'Enter' },
      })
      assert.equal(rActPress.statusCode, 200)
      const rActSel = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'select_option', selector: '#sel', values: ['a'] },
      })
      assert.equal(rActSel.statusCode, 200)
      const rActChk = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'set_checked', selector: '#chk', checked: true },
      })
      assert.equal(rActChk.statusCode, 200)
      const rActUp = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'set_input_files', ref: 'e1', files: [uploadFile] },
      })
      assert.equal(rActUp.statusCode, 200)
      const rActFill = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'fill', fields: [{ selector: '#q', value: 'hello' }] },
      })
      assert.equal(rActFill.statusCode, 200)
      const rActHov = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'hover', to: { x: 15, y: 15 } },
      })
      assert.equal(rActHov.statusCode, 200)
      const rActDlg = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/actions',
        token: controlToken,
        body: { type: 'dialog', mode: 'inspect' },
      })
      assert.equal(rActDlg.statusCode, 200)

      // 7) POST /wait
      const rWait = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/wait',
        token: controlToken,
        body: { condition: 'sleep', sleepMs: 5 },
      })
      assert.equal(rWait.statusCode, 200)

      // 8) POST /extract
      const rExt = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/extract',
        token: controlToken,
        body: { format: 'text' },
      })
      assert.equal(rExt.statusCode, 200)
      assert.ok(rExt.json.data.text.includes('Submit Form'))

      // 9) POST /find
      const rFind = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/find',
        token: controlToken,
        body: { query: 'submit', role: 'button' },
      })
      assert.equal(rFind.statusCode, 200)
      assert.equal(rFind.json.data.total, 1)

      // 10) POST /screenshot
      const rShot = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/screenshot',
        token: controlToken,
        body: { format: 'png' },
      })
      assert.equal(rShot.statusCode, 200)
      assert.ok(rShot.json.data.byteLength > 0)

      // 11) POST /network (list, har_start, har_stop, offline, domain_policy, clear_domain_policy, plus scope guard)
      const rNetForbidden = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/network',
        token: readToken,
        body: { action: 'list', includeSecrets: true },
      })
      assert.equal(rNetForbidden.statusCode, 403)

      const rNetList = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/network',
        token: readToken,
        body: { action: 'list' },
      })
      assert.equal(rNetList.statusCode, 200)
      const rNetHarStart = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/network',
        token: controlToken,
        body: { action: 'har_start' },
      })
      assert.equal(rNetHarStart.statusCode, 200)
      const rNetHarStop = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/network',
        token: controlToken,
        body: { action: 'har_stop' },
      })
      assert.equal(rNetHarStop.statusCode, 200)
      const rNetOff = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/network',
        token: controlToken,
        body: { action: 'offline', offline: true },
      })
      assert.equal(rNetOff.statusCode, 200)
      const rNetPol = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/network',
        token: controlToken,
        body: { action: 'domain_policy', allowDomains: ['example.test'] },
      })
      assert.equal(rNetPol.statusCode, 200)
      const rNetClrPol = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/network',
        token: controlToken,
        body: { action: 'clear_domain_policy' },
      })
      assert.equal(rNetClrPol.statusCode, 200)

      // 12) POST /download/wait
      const dlReq = httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/download/wait',
        token: controlToken,
        body: { filenameContains: 'out', timeoutMs: 1000 },
      })
      await sleep(15)
      cdp.emitEvent('Browser.downloadWillBegin', {
        guid: 'g-api',
        url: 'https://example.test/out.bin',
        suggestedFilename: 'out.bin',
      })
      cdp.emitEvent('Browser.downloadProgress', {
        guid: 'g-api',
        totalBytes: 10,
        receivedBytes: 10,
        state: 'completed',
      })
      const rDl = await dlReq
      assert.equal(rDl.statusCode, 200)
      assert.equal(rDl.json.data.completed, true)

      // 13) POST /close-tab
      const rClose = await httpJson({
        port,
        method: 'POST',
        path: '/v2/pages/p1/close-tab',
        token: controlToken,
        body: { targetId: tab2Id },
      })
      assert.equal(rClose.statusCode, 200)
      assert.equal(rClose.json.data.closed, true)

      // Extra pageDriver coverage: selectTab by index/urlContains, navigate reload/forward/blocked, extract with ref, network get/clear, EventEmitter profiles.closed reclaim
      const openedLoad = await pageDriver.openTab('p1', {
        url: 'https://example.test/loaded',
        waitUntil: 'load',
        timeoutMs: 500,
      })
      assert.equal(openedLoad.waitResult.matched, true)
      await assert.rejects(() => pageDriver.openTab('p1', { url: 'file:///etc/passwd' }), ForbiddenError)
      const selByIdx = await pageDriver.selectTab('p1', { index: 0 })
      assert.ok(selByIdx.targetId)
      const selByUrl = await pageDriver.selectTab('p1', { urlContains: 'example.test' })
      assert.ok(selByUrl.targetId)
      await assert.rejects(() => pageDriver.selectTab('p1', { urlContains: 'no-such-url' }), NotFoundError)

      await pageDriver.navigate('p1', { action: 'reload', waitUntil: 'none' })
      await pageDriver.navigate('p1', { action: 'forward', waitUntil: 'none' })
      await assert.rejects(
        () => pageDriver.navigate('p1', { action: 'goto', url: 'file:///secret' }),
        ForbiddenError,
      )
      await assert.rejects(() => pageDriver.navigate('p1', { action: 'warp' }), ValidationError)

      const snapForRef = await pageDriver.snapshot('p1', { mode: 'a11y' })
      const firstRef = snapForRef.refs[0].ref
      const extByRef = await pageDriver.extract('p1', { ref: firstRef, format: 'text' })
      assert.equal(extByRef.format, 'text')

      cdp.emitEvent(
        'Network.requestWillBeSent',
        { requestId: 'req-p1', request: { method: 'GET', url: 'https://example.test/api' } },
        openedLoad.sessionId,
      )
      const netGot = await pageDriver.networkInspect('p1', { action: 'get', requestId: 'req-p1' })
      assert.equal(netGot.requestId, 'req-p1')
      const netCleared = await pageDriver.networkInspect('p1', { action: 'clear' })
      assert.equal(netCleared.cleared, true)
      await assert.rejects(() => pageDriver.networkInspect('p1', { action: 'unknown' }), ValidationError)

      // EventEmitter-based auto memory reclaim on profiles.closed
      const emitterBus = new EventEmitter()
      const driver2 = createPageDriver({ browserPool: pool, eventBus: emitterBus })
      await driver2.listTabs('p1')
      assert.equal(driver2.getStats().activeProfiles, 1)
      emitterBus.emit('profiles.closed', { profileId: 'p1' })
      assert.equal(driver2.getStats().activeProfiles, 0)
      driver2.disposeAll()

      // Auto memory reclamation when CDP closes
      assert.equal(pageDriver.getStats().activeProfiles, 1)
      cdp.close()
      assert.equal(pageDriver.getStats().activeProfiles, 0)
      await assert.rejects(() => pageDriver.listTabs('nonexistent-profile'), ConflictError)
    } finally {
      pageDriver.disposeAll()
      await server.stop()
      eventBus.closeAll()
      storage.close()
      await safeRemoveDir(tmpDir)
    }
  })
})

// ===========================================================================
// 2. Scheduler v2 (cron / workflow-runner / engine / routes/scheduler.mjs)
// ===========================================================================

describe('Phase 3 - Scheduler v2 (cron / workflow-runner / engine / routes)', () => {
  it('cron.mjs: 5-field syntax, macros, Vixie DOM+DOW OR, once/interval/cron, IANA tz, DST spring-forward & fall-back, leap year 2/29, previewScheduleRuns', () => {
    // 5-field syntax + aliases + macros
    const p1 = parseCronExpression('*/15 9-17/2 1,15 JAN-MAR MON-FRI')
    assert.deepEqual(p1.minutes, [0, 15, 30, 45])
    assert.deepEqual(p1.hours, [9, 11, 13, 15, 17])
    assert.deepEqual(p1.doms, [1, 15])
    assert.deepEqual(p1.months, [1, 2, 3])
    assert.deepEqual(p1.dows, [1, 2, 3, 4, 5])

    const pMacro = parseCronExpression('@daily')
    assert.equal(pMacro.normalized, '0 0 * * *')
    const pSun = parseCronExpression('0 0 * * 7')
    assert.deepEqual(pSun.dows, [0])

    assert.throws(() => parseCronExpression('* * * *'), ValidationError)
    assert.throws(() => parseCronExpression('60 * * * *'), ValidationError)
    assert.throws(() => parseCronExpression('10-5 * * * *'), ValidationError)
    assert.throws(() => parseCronExpression('*/0 * * * *'), ValidationError)

    // Vixie DOM + DOW OR semantics: 15th OR Monday in Jan 2026 (Jan 5 is Monday, Jan 15 is Thursday)
    const vixieNext = computeNextRunAt({
      scheduleKind: 'cron',
      scheduleExpr: '0 8 15 * MON',
      timezone: 'Etc/UTC',
      afterMs: Date.UTC(2026, 0, 4, 0, 0, 0),
    })
    assert.equal(vixieNext, '2026-01-05T08:00:00.000Z')

    // once & interval
    assert.equal(
      computeNextRunAt({
        scheduleKind: 'once',
        scheduleExpr: '2026-06-01T00:00:00.000Z',
        afterMs: Date.UTC(2026, 0, 1),
      }),
      '2026-06-01T00:00:00.000Z',
    )
    assert.equal(
      computeNextRunAt({
        scheduleKind: 'once',
        scheduleExpr: '2020-01-01T00:00:00.000Z',
        afterMs: Date.UTC(2026, 0, 1),
      }),
      null,
    )
    assert.equal(parseIntervalExpression('30s'), 30_000)
    assert.equal(parseIntervalExpression('2h'), 7_200_000)
    assert.equal(parseIntervalExpression('1d'), 86_400_000)
    assert.equal(parseIntervalExpression(500), 500)
    assert.throws(() => parseIntervalExpression('50ms'), ValidationError)
    assert.throws(() => parseIntervalExpression('bad'), ValidationError)

    // IANA timezone validation
    assert.equal(isValidTimezone('Asia/Shanghai'), true)
    assert.equal(isValidTimezone('America/New_York'), true)
    assert.equal(isValidTimezone('Invalid/Zone_999'), false)
    assert.equal(isValidTimezone(''), false)

    // DST Spring-Forward: America/New_York 2026-03-08 02:00 jumps to 03:00 EDT; 02:30 shifts forward to 03:30 EDT (07:30Z)
    const springRun = computeNextRunAt({
      scheduleKind: 'cron',
      scheduleExpr: '30 2 8 3 *',
      timezone: 'America/New_York',
      afterMs: Date.UTC(2026, 2, 8, 5, 0, 0), // 00:00 EST
    })
    assert.equal(springRun, '2026-03-08T07:30:00.000Z')

    // DST Fall-Back: America/New_York 2026-11-01 01:30 occurs twice (05:30Z EDT and 06:30Z EST)
    // Must fire ONCE at first occurrence (05:30Z), and next run after 05:30Z must be Nov 2 (06:30Z), NOT Nov 1 06:30Z!
    const fallFirst = computeNextRunAt({
      scheduleKind: 'cron',
      scheduleExpr: '30 1 * * *',
      timezone: 'America/New_York',
      afterMs: Date.UTC(2026, 10, 1, 4, 0, 0), // 00:00 EDT
    })
    assert.equal(fallFirst, '2026-11-01T05:30:00.000Z')
    const fallSecond = computeNextRunAt({
      scheduleKind: 'cron',
      scheduleExpr: '30 1 * * *',
      timezone: 'America/New_York',
      afterMs: Date.parse(fallFirst),
    })
    assert.equal(
      fallSecond,
      '2026-11-02T06:30:00.000Z',
      'fall-back ambiguous wall time must never double-trigger',
    )

    // Leap year Feb 29
    const leapRun = computeNextRunAt({
      scheduleKind: 'cron',
      scheduleExpr: '0 12 29 2 *',
      timezone: 'Etc/UTC',
      afterMs: Date.UTC(2025, 0, 1, 0, 0, 0),
    })
    assert.equal(leapRun, '2028-02-29T12:00:00.000Z')

    // previewScheduleRuns
    const preview = previewScheduleRuns({
      scheduleKind: 'interval',
      scheduleExpr: '5m',
      count: 4,
      afterMs: Date.UTC(2026, 0, 1, 0, 0, 0),
    })
    assert.equal(preview.length, 4)
    assert.equal(preview[0], '2026-01-01T00:05:00.000Z')
    assert.equal(preview[3], '2026-01-01T00:20:00.000Z')
    assert.throws(
      () => previewScheduleRuns({ scheduleKind: 'cron', scheduleExpr: '@hourly', count: 0 }),
      ValidationError,
    )
  })

  it('workflow-runner.mjs: SSRF isSafeWebhookUrl, launch/close/action_pipeline, agent_hook (forbid shell/exec/cmd, internal_actions checkPermission, webhook)', async () => {
    // SSRF hard block matrix
    const blockedUrls = [
      'http://hooks.example.com/ok',
      'https://127.0.0.1/hook',
      'https://10.0.0.5/hook',
      'https://172.16.1.1/hook',
      'https://192.168.1.10/hook',
      'https://169.254.169.254/latest/meta-data/',
      'https://[::1]/hook',
      'https://[fc00::1]/hook',
      'https://[fe80::1]/hook',
      'https://[::ffff:127.0.0.1]/hook',
      'https://localhost/hook',
      'https://metadata.google.internal/computeMetadata',
      'https://internal.local/hook',
      'https://user:pass@hooks.example.com/hook',
      'https://2130706433/hook',
      'not-a-url',
    ]
    for (const u of blockedUrls) {
      assert.equal(
        isSafeWebhookUrl(u, { allowedHosts: ['*.example.com', 'hooks.example.com'] }),
        false,
        `must block ${u}`,
      )
    }
    assert.equal(isSafeWebhookUrl('https://hooks.example.com/ok', { allowedHosts: ['*.example.com'] }), true)
    assert.equal(isSafeWebhookUrl('https://evil.other.com/ok', { allowedHosts: ['*.example.com'] }), false)
    assert.equal(isSafeWebhookUrl('http://127.0.0.1:9999/test', { allowHttpLocalhost: true }), true)

    const permCalls = []
    const stepLogs = []
    const pool = createMockBrowserPool({ p1: { cdp: createMockCdp() } })
    const fakeDriver = {
      async navigate(pid, step) {
        return { pid, url: step.url }
      },
      async snapshot(pid) {
        return { pid, yaml: '- button "Go"' }
      },
      async screenshot(pid) {
        return { pid, format: 'png' }
      },
    }

    let webhookCallCount = 0
    const runner = createWorkflowRunner({
      browserPool: pool,
      pageDriver: fakeDriver,
      allowedWebhookHosts: ['*.example.com'],
      checkPermission: (req) => {
        permCalls.push(req)
        if (req.action === 'profile.close' && req.params?.deny) {
          return { allowed: false, reason: 'Denied by policy' }
        }
        return true
      },
      internalActions: {
        'custom.ping': async ({ profileId, params }) => ({ pong: true, profileId, echo: params.msg }),
      },
      fetchImpl: async (url, init) => {
        webhookCallCount += 1
        if (String(url).includes('/500')) {
          return { ok: false, status: 500, text: async () => 'server boom' }
        }
        assert.equal(init.redirect, 'error')
        return { ok: true, status: 200, text: async () => '{"ok":true,"Authorization":"Bearer secret"}' }
      },
    })

    // launch & close
    const launchRes = await runner.execute({
      task: { id: 't1', profileId: 'p1', taskKind: 'launch', payload: {} },
      run: { id: 'r1', attempt: 1 },
    })
    assert.equal(launchRes.taskKind, 'launch')
    const closeRes = await runner.execute({
      task: { id: 't2', profileId: 'p1', taskKind: 'close', payload: {} },
      run: { id: 'r2', attempt: 1 },
    })
    assert.equal(closeRes.taskKind, 'close')

    // action_pipeline with step logging & step progress
    const progress = []
    const pipeRes = await runner.execute({
      task: {
        id: 't3',
        profileId: 'p1',
        taskKind: 'action_pipeline',
        payload: {
          steps: [
            { id: 's0', type: 'navigate', url: 'https://example.test' },
            { id: 's1', type: 'wait', ms: 5 },
            { id: 's2', type: 'snapshot' },
          ],
        },
      },
      run: { id: 'r3', attempt: 1, currentStepIdx: 0 },
      appendStepLog: (entry) => stepLogs.push(entry),
      onStepProgress: (idx) => progress.push(idx),
    })
    assert.equal(pipeRes.completedSteps, 3)
    assert.equal(stepLogs.length, 3)
    assert.deepEqual(progress, [1, 2, 3])

    // agent_hook: FORBIDS shell/exec/cmd (top-level & nested)
    for (const badPayload of [
      { hookType: 'shell', cmd: 'whoami' },
      { hookType: 'internal_actions', action: 'profile.status', exec: 'rm -rf /' },
      { hookType: 'webhook', url: 'https://hooks.example.com/a', body: { nested: { shell: 'bash -c id' } } },
    ]) {
      await assert.rejects(
        () =>
          runner.execute({
            task: { id: 't_bad', profileId: 'p1', taskKind: 'agent_hook', payload: badPayload },
            run: { id: 'r_bad', attempt: 1 },
          }),
        ForbiddenError,
      )
    }

    // agent_hook: internal_actions passes checkPermission & rejects denied / unconfigured checker
    const iaOk = await runner.execute({
      task: {
        id: 't4',
        profileId: 'p1',
        taskKind: 'agent_hook',
        payload: {
          hookType: 'internal_actions',
          actions: [{ action: 'custom.ping', params: { msg: 'hi' } }, { action: 'profile.status' }],
        },
      },
      run: { id: 'r4', attempt: 1 },
    })
    assert.equal(iaOk.executed, 2)
    assert.ok(permCalls.some((c) => c.action === 'custom.ping'))

    await assert.rejects(
      () =>
        runner.execute({
          task: {
            id: 't4b',
            profileId: 'p1',
            taskKind: 'agent_hook',
            payload: { hookType: 'internal_actions', action: 'profile.close', params: { deny: true } },
          },
          run: { id: 'r4b', attempt: 1 },
        }),
      ForbiddenError,
    )

    const runnerNoPerm = createWorkflowRunner({ browserPool: pool })
    await assert.rejects(
      () =>
        runnerNoPerm.execute({
          task: {
            id: 't4c',
            profileId: 'p1',
            taskKind: 'agent_hook',
            payload: { hookType: 'internal_actions', action: 'profile.status' },
          },
          run: { id: 'r4c', attempt: 1 },
        }),
      ForbiddenError,
    )

    // agent_hook: webhook success, HTTP 500 error, SSRF reject
    const whOk = await runner.execute({
      task: {
        id: 't5',
        profileId: 'p1',
        taskKind: 'agent_hook',
        payload: { hookType: 'webhook', url: 'https://hooks.example.com/notify' },
      },
      run: { id: 'r5', attempt: 1 },
    })
    assert.equal(whOk.ok, true)
    assert.equal(webhookCallCount, 1)

    await assert.rejects(
      () =>
        runner.execute({
          task: {
            id: 't5b',
            profileId: 'p1',
            taskKind: 'agent_hook',
            payload: { hookType: 'webhook', url: 'https://hooks.example.com/500' },
          },
          run: { id: 'r5b', attempt: 1 },
        }),
      (err) => err instanceof SpectraError && err.code === 'WEBHOOK_HTTP_ERROR' && err.retryable === true,
    )

    await assert.rejects(
      () =>
        runner.execute({
          task: {
            id: 't5c',
            profileId: 'p1',
            taskKind: 'agent_hook',
            payload: { hookType: 'webhook', url: 'https://169.254.169.254/latest' },
          },
          run: { id: 'r5c', attempt: 1 },
        }),
      ForbiddenError,
    )
  })

  it('engine.mjs: zero-starvation retry_wait slot release, tick re-entrancy, heartbeat lease-loss abort, timeout, crash lease reclaim & fencing_token, N18 runNow, cancel/replay/shutdown', async () => {
    const storage = openSpectraStorage({ inMemory: true })
    for (let i = 1; i <= 9; i += 1) {
      storage.profiles.create({ id: `p${i}`, name: `Profile ${i}` })
    }
    const eventBus = createEventBus()
    let nowMs = Date.UTC(2026, 4, 1, 10, 0, 0)

    const executionLog = []
    let mode = 'starvation'
    let slowStartedResolve = null

    const workflowRunner = {
      async execute({ task, run, signal }) {
        executionLog.push({ taskId: task.id, runId: run.id, attempt: run.attempt })
        if (mode === 'starvation') {
          if (task.name.startsWith('fail-')) {
            throw new Error(`Transient error in ${task.name}`)
          }
          return { ok: true, task: task.name }
        }
        if (mode === 'timeout') {
          await new Promise((resolve, reject) => {
            const onAbort = () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))
            signal.addEventListener('abort', onAbort, { once: true })
            const t = setTimeout(resolve, 5000)
            t.unref?.()
          })
        }
        if (mode === 'heartbeat-loss') {
          slowStartedResolve?.()
          await new Promise((resolve, reject) => {
            const onAbort = () => reject(Object.assign(new Error('lost'), { name: 'AbortError' }))
            signal.addEventListener('abort', onAbort, { once: true })
            const t = setTimeout(resolve, 5000)
            t.unref?.()
          })
        }
        if (mode === 'cancel') {
          slowStartedResolve?.()
          await new Promise((resolve, reject) => {
            const onAbort = () => reject(Object.assign(new Error('cancelled'), { name: 'AbortError' }))
            signal.addEventListener('abort', onAbort, { once: true })
            const t = setTimeout(resolve, 5000)
            t.unref?.()
          })
        }
        return { ok: true }
      },
    }

    const engine = createSchedulerEngine({
      schedulerRepo: storage.scheduler,
      workflowRunner,
      audit: storage.audit,
      eventBus,
      maxConcurrent: 2,
      pollIntervalMs: 500,
      leaseMs: 1_000,
      heartbeatIntervalMs: 100,
      retryJitterRatio: 0,
      now: () => nowMs,
      random: () => 0.5,
    })

    try {
      // 1) Zero-starvation: 2 failing tasks enter retry_wait and immediately release slots so 3rd normal task runs!
      const tFail1 = engine.createTask({
        name: 'fail-1',
        profileId: 'p1',
        taskKind: 'launch',
        scheduleKind: 'interval',
        scheduleExpr: '10m',
        maxRetries: 2,
        retryBaseDelayMs: 60_000,
        nextRunAt: new Date(nowMs - 1000).toISOString(),
      })
      const tFail2 = engine.createTask({
        name: 'fail-2',
        profileId: 'p2',
        taskKind: 'launch',
        scheduleKind: 'interval',
        scheduleExpr: '10m',
        maxRetries: 2,
        retryBaseDelayMs: 60_000,
        nextRunAt: new Date(nowMs - 1000).toISOString(),
      })
      const tNormal3 = engine.createTask({
        name: 'normal-3',
        profileId: 'p3',
        taskKind: 'launch',
        scheduleKind: 'interval',
        scheduleExpr: '10m',
        maxRetries: 0,
        nextRunAt: new Date(nowMs - 1000).toISOString(),
      })

      // Tick re-entrancy guard: concurrent calls share single tick
      const [resA, resB] = await Promise.all([engine.tick(), engine.tick()])
      assert.deepEqual(resA, resB)
      assert.equal(resA.createdCount, 3)

      // Wait for first 2 slots (fail-1, fail-2) to finish failing -> enter retry_wait -> slots freed!
      await engine.waitForIdle()
      assert.equal(
        engine.stats().inFlightCount,
        0,
        'retry_wait tasks MUST release concurrency slots immediately',
      )

      // Next tick immediately claims and succeeds normal-3 without waiting 60s for fail-1/fail-2 retries!
      await engine.tick()
      await engine.waitForIdle()

      const runsFail1 = engine.listRuns({ taskId: tFail1.id })
      const runsFail2 = engine.listRuns({ taskId: tFail2.id })
      const runsNormal3 = engine.listRuns({ taskId: tNormal3.id })
      assert.equal(runsFail1[0].state, 'retry_wait')
      assert.equal(runsFail2[0].state, 'retry_wait')
      assert.equal(
        runsNormal3[0].state,
        'succeeded',
        '3rd normal task must succeed immediately (zero starvation)',
      )

      // 2) N18 fix: runNow rejects disabled task unless force: true
      const tDisabled = engine.createTask({
        name: 'disabled-task',
        profileId: 'p4',
        taskKind: 'launch',
        scheduleKind: 'cron',
        scheduleExpr: '@daily',
        enabled: false,
      })
      await assert.rejects(() => engine.runNow(tDisabled.id), ConflictError)
      const forcedRun = await engine.runNow(tDisabled.id, { force: true, actorId: 'admin-1' })
      assert.equal(forcedRun.triggerKind, 'manual_forced')
      await engine.tick()
      await engine.waitForIdle()
      assert.equal(engine.getRun(forcedRun.id).state, 'succeeded')

      // 3) Timeout control
      mode = 'timeout'
      const tSlow = engine.createTask({
        name: 'slow-timeout',
        profileId: 'p5',
        taskKind: 'launch',
        scheduleKind: 'cron',
        scheduleExpr: '@daily',
        timeoutMs: 110,
        maxRetries: 0,
        onFailureAction: 'dlq',
      })
      const rSlow = await engine.runNow(tSlow.id)
      await engine.tick()
      await engine.waitForIdle()
      const slowDone = engine.getRun(rSlow.id)
      assert.equal(slowDone.state, 'dlq')

      // 4) Replay from dlq -> succeeds
      mode = 'starvation'
      const replayed = await engine.replayRun(rSlow.id)
      assert.equal(replayed.triggerKind, 'replay')
      await engine.tick()
      await engine.waitForIdle()
      assert.equal(engine.getRun(replayed.id).state, 'succeeded')

      // 5) Crash lease recovery (idempotent -> requeued vs non-idempotent -> dlq) + fencing_token stale write protection
      const tIdem = engine.createTask({
        name: 'idem-crash',
        profileId: 'p6',
        taskKind: 'launch',
        scheduleKind: 'cron',
        scheduleExpr: '@daily',
        idempotent: true,
        maxRetries: 2,
      })
      const tNonIdem = engine.createTask({
        name: 'non-idem-crash',
        profileId: 'p7',
        taskKind: 'launch',
        scheduleKind: 'cron',
        scheduleExpr: '@daily',
        idempotent: false,
        maxRetries: 2,
      })
      const rIdem = storage.scheduler.createRun({
        taskId: tIdem.id,
        profileId: 'p6',
        triggerKind: 'manual',
        scheduledAt: new Date(nowMs).toISOString(),
        maxAttempts: 3,
      })
      const rNonIdem = storage.scheduler.createRun({
        taskId: tNonIdem.id,
        profileId: 'p7',
        triggerKind: 'manual',
        scheduledAt: new Date(nowMs).toISOString(),
        maxAttempts: 3,
      })
      const claimedIdem = storage.scheduler.claimNextRun({
        leaseOwner: 'crashed-worker',
        leaseDurationMs: 1000,
        nowIso: new Date(nowMs).toISOString(),
      })
      const claimedNonIdem = storage.scheduler.claimNextRun({
        leaseOwner: 'crashed-worker',
        leaseDurationMs: 1000,
        nowIso: new Date(nowMs).toISOString(),
      })
      assert.equal(claimedIdem.id, rIdem.id)
      assert.equal(claimedNonIdem.id, rNonIdem.id)

      // Advance time past lease expiry
      nowMs += 5000
      const reclaimTick = await engine.tick()
      assert.equal(reclaimTick.requeuedCount, 1)
      assert.equal(reclaimTick.dlqCount, 1)
      await engine.waitForIdle()
      assert.equal(
        engine.getRun(rIdem.id).state,
        'succeeded',
        'idempotent expired lease should be requeued and succeed',
      )
      assert.equal(engine.getRun(rNonIdem.id).state, 'dlq', 'non-idempotent expired lease should move to DLQ')

      // Fencing token blocks stale worker from overwriting new run state
      assert.throws(
        () =>
          storage.scheduler.updateRunWithFencing(rIdem.id, {
            fencingToken: claimedIdem.fencingToken,
            state: 'failed',
            nowIso: new Date(nowMs).toISOString(),
          }),
        ConflictError,
      )

      // 6) Heartbeat renewal & lease loss abort
      mode = 'heartbeat-loss'
      const tHb = engine.createTask({
        name: 'hb-loss',
        profileId: 'p8',
        taskKind: 'launch',
        scheduleKind: 'cron',
        scheduleExpr: '@daily',
        timeoutMs: 5000,
      })
      const rHb = await engine.runNow(tHb.id)
      const hbStarted = new Promise((r) => {
        slowStartedResolve = r
      })
      await engine.tick()
      await hbStarted
      // Simulate another node stealing the run by bumping fencing_token directly in DB
      storage.db
        .prepare('UPDATE task_runs SET fencing_token = fencing_token + 5, lease_owner = ? WHERE id = ?')
        .run('other-node', rHb.id)
      await engine.waitForIdle()
      // Because lease was lost, engine aborted without overwriting DB state
      assert.equal(engine.getRun(rHb.id).leaseOwner, 'other-node')

      // 7) cancelRun on in-flight run
      mode = 'cancel'
      const tCancel = engine.createTask({
        name: 'cancel-me',
        profileId: 'p9',
        taskKind: 'launch',
        scheduleKind: 'cron',
        scheduleExpr: '@daily',
        timeoutMs: 5000,
      })
      const rCancel = await engine.runNow(tCancel.id)
      const cancelStarted = new Promise((r) => {
        slowStartedResolve = r
      })
      await engine.tick()
      await cancelStarted
      const cancelled = await engine.cancelRun(rCancel.id)
      assert.equal(cancelled.state, 'cancelled')
      await engine.waitForIdle()

      // 8) Additional engine policies: missedPolicy (skip overdue, run_once, catch_up_bounded), concurrencyPolicy forbid, start/stop, fallback wake/reclaim
      mode = 'starvation'
      const tSkipOverdue = engine.createTask({
        name: 'skip-overdue',
        profileId: 'p1',
        taskKind: 'launch',
        scheduleKind: 'once',
        scheduleExpr: new Date(nowMs - 600_000).toISOString(),
        missedPolicy: 'skip',
        nextRunAt: new Date(nowMs - 600_000).toISOString(),
      })
      const tRunOnce = engine.createTask({
        name: 'missed-run-once',
        profileId: 'p2',
        taskKind: 'launch',
        scheduleKind: 'interval',
        scheduleExpr: '1m',
        missedPolicy: 'run_once',
        nextRunAt: new Date(nowMs - 180_000).toISOString(),
      })
      const tCatchUp = engine.createTask({
        name: 'missed-catchup',
        profileId: 'p3',
        taskKind: 'launch',
        scheduleKind: 'interval',
        scheduleExpr: '1m',
        missedPolicy: 'catch_up_bounded',
        concurrencyPolicy: 'allow',
        nextRunAt: new Date(nowMs - 180_000).toISOString(),
      })
      const missedTick = await engine.tick()
      assert.ok(missedTick.skippedCount >= 1)
      assert.ok(missedTick.createdCount >= 3)
      await engine.waitForIdle()
      assert.equal(engine.getTask(tSkipOverdue.id).lastOutcome, 'skipped')
      assert.ok(engine.listRuns({ taskId: tRunOnce.id }).length >= 1)
      assert.ok(engine.listRuns({ taskId: tCatchUp.id }).length >= 2)

      // Validation errors on terminal cancel & non-replayable replay
      const okRun = engine.listRuns({ taskId: tRunOnce.id }).find((r) => r.state === 'succeeded')
      if (okRun) {
        await assert.rejects(() => engine.cancelRun(okRun.id), ConflictError)
        await assert.rejects(() => engine.replayRun(okRun.id), ConflictError)
      }

      // Start & stop polling loop cleanly
      engine.start()
      assert.equal(engine.stats().started, true)
      await engine.stop()
      assert.equal(engine.stats().started, false)

      // Fallback wakeDueRetryRuns & reclaimStaleLeases when repo lacks batch helpers
      const minimalRepo = {
        ...storage.scheduler,
        wakeRetryWaitRuns: undefined,
        reclaimExpiredLeases: undefined,
      }
      const fallbackEngine = createSchedulerEngine({
        schedulerRepo: minimalRepo,
        workflowRunner,
        now: () => nowMs + 120_000,
      })
      const fbTick = await fallbackEngine.tick()
      assert.ok(fbTick.wokenCount >= 2, 'fallback wakeDueRetryRuns should wake due retry_wait runs')
      await fallbackEngine.shutdown()
    } finally {
      await engine.shutdown()
      eventBus.closeAll()
      storage.close()
    }
  })

  it('routes/scheduler.mjs: all /v2/scheduler/* REST endpoints', async () => {
    const storage = openSpectraStorage({ inMemory: true })
    storage.profiles.create({ id: 'p1', name: 'Profile 1' })
    const eventBus = createEventBus()
    const controlToken = 'sched-control-token'
    const workflowRunner = {
      async execute({ task, run, appendStepLog }) {
        appendStepLog?.({
          runId: run.id,
          attempt: run.attempt,
          stepIndex: 0,
          stepId: 's0',
          stepType: 'wait',
          status: 'succeeded',
          durationMs: 2,
          output: { ok: true },
          errorText: null,
          startedAt: new Date().toISOString(),
          finishedAt: new Date().toISOString(),
        })
        if (task.name === 'will-fail') throw new Error('boom')
        return { ok: true }
      },
    }
    const schedulerEngine = createSchedulerEngine({
      schedulerRepo: storage.scheduler,
      workflowRunner,
      audit: storage.audit,
      eventBus,
    })
    const server = createApiServer({
      storage,
      eventBus,
      controlToken,
      enableHttp: true,
      httpPort: 0,
      enableIpc: false,
      registerExtraRoutes: (router, ctx) => {
        ctx.schedulerEngine = schedulerEngine
        registerSchedulerRoutes(router, ctx)
      },
    })

    try {
      const { httpPort: port } = await server.start()

      // POST & GET cron/preview
      const pPost = await httpJson({
        port,
        method: 'POST',
        path: '/v2/scheduler/cron/preview',
        token: controlToken,
        body: { scheduleKind: 'cron', scheduleExpr: '0 9 * * *', timezone: 'Asia/Shanghai', count: 3 },
      })
      assert.equal(pPost.statusCode, 200)
      assert.equal(pPost.json.data.runs.length, 3)

      const pGet = await httpJson({
        port,
        method: 'GET',
        path: '/v2/scheduler/cron/preview?scheduleKind=interval&scheduleExpr=10m&count=2',
        token: controlToken,
      })
      assert.equal(pGet.statusCode, 200)
      assert.equal(pGet.json.data.runs.length, 2)

      // POST /tasks
      const cTask = await httpJson({
        port,
        method: 'POST',
        path: '/v2/scheduler/tasks',
        token: controlToken,
        body: {
          name: 'will-fail',
          profileId: 'p1',
          taskKind: 'launch',
          scheduleKind: 'cron',
          scheduleExpr: '0 10 * * *',
          timezone: 'Asia/Shanghai',
          enabled: false,
          maxRetries: 0,
        },
      })
      assert.equal(cTask.statusCode, 201)
      const taskId = cTask.json.data.id

      // GET /tasks & GET /tasks/:id & PATCH /tasks/:id
      const lTasks = await httpJson({
        port,
        method: 'GET',
        path: '/v2/scheduler/tasks?enabled=false',
        token: controlToken,
      })
      assert.equal(lTasks.statusCode, 200)
      assert.equal(lTasks.json.data.total, 1)

      const gTask = await httpJson({
        port,
        method: 'GET',
        path: `/v2/scheduler/tasks/${taskId}`,
        token: controlToken,
      })
      assert.equal(gTask.statusCode, 200)

      // run-now rejected when disabled, allowed with force: true
      const rnDeny = await httpJson({
        port,
        method: 'POST',
        path: `/v2/scheduler/tasks/${taskId}/run-now`,
        token: controlToken,
        body: {},
      })
      assert.equal(rnDeny.statusCode, 409)

      const rnForce = await httpJson({
        port,
        method: 'POST',
        path: `/v2/scheduler/tasks/${taskId}/run-now`,
        token: controlToken,
        body: { force: true },
      })
      assert.equal(rnForce.statusCode, 202)
      const runId = rnForce.json.data.id

      await schedulerEngine.tick()
      await schedulerEngine.waitForIdle()

      // GET /runs, GET /runs/:runId, GET /runs/:runId/steps
      const lRuns = await httpJson({
        port,
        method: 'GET',
        path: `/v2/scheduler/runs?taskId=${taskId}`,
        token: controlToken,
      })
      assert.equal(lRuns.statusCode, 200)
      assert.equal(lRuns.json.data.total, 1)

      const gRun = await httpJson({
        port,
        method: 'GET',
        path: `/v2/scheduler/runs/${runId}`,
        token: controlToken,
      })
      assert.equal(gRun.statusCode, 200)
      assert.equal(gRun.json.data.state, 'failed')

      const gSteps = await httpJson({
        port,
        method: 'GET',
        path: `/v2/scheduler/runs/${runId}/steps`,
        token: controlToken,
      })
      assert.equal(gSteps.statusCode, 200)
      assert.equal(gSteps.json.data.total, 1)

      // PATCH task -> replay -> cancel queued run -> DELETE task
      const uTask = await httpJson({
        port,
        method: 'PATCH',
        path: `/v2/scheduler/tasks/${taskId}`,
        token: controlToken,
        body: { name: 'renamed-task', enabled: true },
      })
      assert.equal(uTask.statusCode, 200)
      assert.equal(uTask.json.data.name, 'renamed-task')

      const rep = await httpJson({
        port,
        method: 'POST',
        path: `/v2/scheduler/runs/${runId}/replay`,
        token: controlToken,
        body: {},
      })
      assert.equal(rep.statusCode, 201)
      const replayRunId = rep.json.data.id

      const can = await httpJson({
        port,
        method: 'POST',
        path: `/v2/scheduler/runs/${replayRunId}/cancel`,
        token: controlToken,
        body: {},
      })
      assert.equal(can.statusCode, 200)
      assert.equal(can.json.data.state, 'cancelled')

      const del = await httpJson({
        port,
        method: 'DELETE',
        path: `/v2/scheduler/tasks/${taskId}`,
        token: controlToken,
      })
      assert.equal(del.statusCode, 200)
    } finally {
      await schedulerEngine.shutdown()
      await server.stop()
      eventBus.closeAll()
      storage.close()
    }
  })
})

// ===========================================================================
// 3. Window Sync v2 (tile / capture / replay / cdp-nav-sync / manager / routes)
// ===========================================================================

describe('Phase 3 - Window Sync v2 (tile / capture / replay / cdp-nav-sync / manager / routes)', () => {
  it('tile.mjs: computeTileBounds (grid/overlap/Win/macOS) & computeMultiDisplayTileBounds DPI scaleFactor', async () => {
    assert.deepEqual(normalizedSettings(null), DEFAULT_SETTINGS)
    assert.throws(() => normalizedSettings({ delayMinMs: 200, delayMaxMs: 100 }), ValidationError)
    await delay(1)

    const winGrid = computeTileBounds(
      4,
      { x: 0, y: 0, width: 1920, height: 1080 },
      { layout: 'grid', platform: 'win32' },
    )
    assert.equal(winGrid.length, 4)
    assert.equal(winGrid[0].left, 0)
    assert.equal(winGrid[0].width, 960)
    assert.equal(winGrid[1].left, 960)

    const macGrid = computeTileBounds(
      2,
      { x: 0, y: 25, width: 1440, height: 875 },
      { layout: 'grid', platform: 'darwin' },
    )
    assert.equal(macGrid[0].left, 10)
    assert.equal(macGrid[0].top, 35)

    const overlap = computeTileBounds(
      3,
      { x: 0, y: 0, width: 1600, height: 900 },
      { layout: 'overlap', platform: 'win32' },
    )
    assert.equal(overlap[1].left - overlap[0].left, 28)
    assert.equal(overlap[1].top - overlap[0].top, 28)

    const horiz = computeTileBounds(
      2,
      { x: 0, y: 0, width: 1200, height: 800 },
      { layout: 'horizontal', platform: 'win32' },
    )
    assert.equal(horiz[0].width, 1200)
    assert.equal(horiz[1].top, 400)

    const vert = computeTileBounds(
      2,
      { x: 0, y: 0, width: 1200, height: 800 },
      { layout: 'vertical', platform: 'win32' },
    )
    assert.equal(vert[0].height, 800)
    assert.equal(vert[1].left, 600)

    // Legacy array signature
    const legacy = computeTileBounds(['a', 'b'], 'grid', { x: 0, y: 0, width: 1000, height: 800 }, 'win32')
    assert.equal(legacy.length, 2)

    // Multi-display DPI scaleFactor (1x FHD + 2x 4K physical -> equal logical area, accurate physicalBounds)
    const multi = computeMultiDisplayTileBounds(
      4,
      [
        { id: 'disp-1', workArea: { x: 0, y: 0, width: 1920, height: 1080 }, scaleFactor: 1 },
        { id: 'disp-2', workArea: { x: 3840, y: 0, width: 3840, height: 2160 }, scaleFactor: 2 },
      ],
      { inputUnits: 'physical', outputUnits: 'physical', platform: 'win32' },
    )
    assert.equal(multi.length, 4)
    const onD1 = multi.filter((b) => b.displayId === 'disp-1')
    const onD2 = multi.filter((b) => b.displayId === 'disp-2')
    assert.equal(onD1.length, 2)
    assert.equal(onD2.length, 2)
    assert.equal(onD2[0].scaleFactor, 2)
    assert.equal(onD2[0].physicalBounds.width, onD2[0].logicalBounds.width * 2)
    assert.equal(onD2[0].width, onD2[0].physicalBounds.width)
  })

  it('capture-script.mjs & capture.mjs: isolated-world syntax, 0 setInterval Long-Poll, IME compositionend & Open Shadow DOM path', async () => {
    assert.equal(SYNC_WORLD_NAME, '__spectra_sync_v2')
    assert.equal(validWindowSyncAction({ kind: 'click', xRatio: 0.5, yRatio: 0.5 }), true)
    assert.equal(validWindowSyncAction({ kind: 'input', selector: '#a', value: 'x' }), true)
    assert.equal(validWindowSyncAction({ kind: 'input', value: 'x' }), false)
    assert.equal(validWindowSyncAction({ kind: 'navigate', url: 'https://example.test' }), true)
    assert.equal(validWindowSyncAction({ kind: 'bad' }), false)

    // Execute capture script inside VM sandbox & verify ZERO setInterval calls + IME + Open Shadow DOM
    const dom = createFakeDom()
    const host = dom.makeEl('div', { id: 'wc-host' })
    const sr = host.attachShadow()
    const innerBtn = dom.makeEl('button', { id: 'inner-btn' })
    const innerInput = dom.makeEl('input', { id: 'ime-input', type: 'text' }, { value: '' })
    sr.appendChild(innerBtn)
    sr.appendChild(innerInput)
    dom.body.appendChild(host)

    let intervalCalls = 0
    const sandbox = {
      ...dom.globals,
      console,
      Date,
      Math,
      Number,
      String,
      Boolean,
      Array,
      Object,
      Map,
      Set,
      Promise,
      setTimeout: (fn, ms) => {
        const t = setTimeout(fn, ms)
        t.unref?.()
        return t
      },
      clearTimeout,
      setInterval: () => {
        intervalCalls += 1
        return 0
      },
      clearInterval,
    }
    sandbox.globalThis = sandbox
    vm.runInNewContext(WINDOW_SYNC_CAPTURE_SCRIPT, sandbox)
    assert.equal(intervalCalls, 0, 'capture script MUST use zero setInterval polling')
    assert.equal(typeof sandbox.__spectraPullEvents, 'function')

    // 1) Open Shadow DOM click with isTrusted: true (untrusted ignored)
    const pull1 = sandbox.__spectraPullEvents(1000)
    dom.win.dispatchWindowEvent('click', {
      isTrusted: false,
      clientX: 10,
      clientY: 10,
      button: 0,
      composedPath: () => [innerBtn, sr, host],
    })
    dom.win.dispatchWindowEvent('click', {
      isTrusted: true,
      clientX: 640,
      clientY: 360,
      button: 0,
      detail: 1,
      composedPath: () => [innerBtn, sr, host],
    })
    const evs1 = await pull1
    assert.equal(evs1.length, 1)
    assert.equal(evs1[0].kind, 'click')
    assert.deepEqual([...evs1[0].shadowPath], ['#wc-host', '#inner-btn'])
    assert.equal(evs1[0].xRatio, 0.5)

    // 2) Chinese IME compositionstart -> input suppressed -> compositionend flushes complete value
    dom.win.dispatchWindowEvent('compositionstart', { isTrusted: true, composedPath: () => [innerInput] })
    innerInput.value = 'ni'
    dom.win.dispatchWindowEvent('input', {
      isTrusted: true,
      isComposing: true,
      composedPath: () => [innerInput],
    })
    innerInput.value = '你好世界'
    dom.win.dispatchWindowEvent('compositionend', { isTrusted: true, composedPath: () => [innerInput] })
    const evsIme = await sandbox.__spectraPullEvents(50)
    assert.equal(evsIme.length, 1)
    assert.equal(evsIme[0].kind, 'input')
    assert.equal(evsIme[0].value, '你好世界')
    assert.equal(evsIme[0].inputType, 'compositionend')
    assert.deepEqual([...evsIme[0].shadowPath], ['#wc-host', '#ime-input'])

    // 3) keydown skips Shift & emits Control+a; visibilitychange emits activateTab
    dom.win.dispatchWindowEvent('keydown', { isTrusted: true, key: 'Shift', code: 'ShiftLeft' })
    dom.win.dispatchWindowEvent('keydown', { isTrusted: true, key: 'a', code: 'KeyA', ctrlKey: true })
    dom.win.dispatchWindowEvent('visibilitychange', {})
    const evsKey = await sandbox.__spectraPullEvents(50)
    assert.equal(
      evsKey.some((e) => e.kind === 'key' && e.key === 'a' && e.modifiers === 2),
      true,
    )
    assert.equal(
      evsKey.some((e) => e.kind === 'activateTab'),
      true,
    )

    // 4) startMasterCapture end-to-end Long-Poll pump over MockCDP (0 Runtime.enable, 0 setInterval)
    const capDom = createFakeDom()
    const capBtn = capDom.makeEl('button', { id: 'cap-btn' })
    capDom.body.appendChild(capBtn)
    const masterCdp = createMockCdp({ dom: capDom })
    const received = []
    const capture = await startMasterCapture({
      cdp: masterCdp,
      heartbeatMs: 200,
      onAction: (act) => received.push(act),
    })

    try {
      await sleep(15)
      capDom.win.dispatchWindowEvent('click', {
        isTrusted: true,
        clientX: 128,
        clientY: 72,
        button: 0,
        detail: 1,
        composedPath: () => [capBtn],
      })
      await sleep(25)
      assert.equal(
        received.some((a) => a.kind === 'click' && a.selector === '#cap-btn'),
        true,
      )
      assert.equal(
        masterCdp.calls.some((c) => c.method === 'Runtime.enable'),
        false,
        'must NEVER call Runtime.enable',
      )
      assert.equal(masterCdp.getVmContext(1).sandbox.__intervalCalls, 0)

      // Tab created & destroyed events tracked by targetId
      masterCdp.emitEvent('Target.targetCreated', {
        targetInfo: { targetId: 'T_NEW', type: 'page', url: 'https://example.test/new' },
      })
      assert.equal(
        received.some((a) => a.kind === 'openTab' && a.targetId === 'T_NEW'),
        true,
      )
      masterCdp.emitEvent('Target.targetDestroyed', { targetId: 'T_NEW' })
      assert.equal(
        received.some((a) => a.kind === 'closeTab' && a.targetId === 'T_NEW'),
        true,
      )
    } finally {
      await capture.stop()
    }
  })

  it('replay.mjs: persistent sessionId reuse (single attach), click <= 2 RTT, random jitter, native setter input & Shadow DOM scroll', async () => {
    assert.equal(validateWebUrl('https://example.test/a'), 'https://example.test/a')
    assert.throws(() => validateWebUrl('javascript:alert(1)'), ValidationError)
    assert.equal(computeActionJitterMs({ kind: 'scroll' }, { delayMinMs: 10, delayMaxMs: 50 }), 0)
    assert.equal(
      computeActionJitterMs({ kind: 'click' }, { delayMinMs: 10, delayMaxMs: 30 }, () => 0.5),
      20,
    )

    // 1) Direct MockExecutor test covering all in-world functions (resolveClickPointInWorld, applyInputInWorld, applyScrollInWorld)
    const dom = createFakeDom()
    const host = dom.makeEl('div', { id: 'host' })
    const sr = host.attachShadow()
    const sBtn = dom.makeEl(
      'button',
      { id: 's-btn' },
      { rect: { left: 100, top: 80, width: 60, height: 20 } },
    )
    const sInput = dom.makeEl('input', { id: 's-in', type: 'text' })
    const sCheck = dom.makeEl('input', { id: 's-chk', type: 'checkbox' })
    const sSelect = dom.makeEl('select', { id: 's-sel' })
    const sOpt = dom.makeEl('option', { value: 'v2' }, { value: 'v2' })
    sSelect.appendChild(sOpt)
    const sArea = dom.makeEl('textarea', { id: 's-ta' })
    const sEdit = dom.makeEl('div', { id: 's-ce' }, { isContentEditable: true })
    const sBox = dom.makeEl(
      'div',
      { id: 's-scroll' },
      { scrollWidth: 1000, clientWidth: 200, scrollHeight: 2000, clientHeight: 400 },
    )
    for (const el of [sBtn, sInput, sCheck, sSelect, sArea, sEdit, sBox]) sr.appendChild(el)
    dom.body.appendChild(host)

    const cdpDirect = createMockCdp({ dom })
    const routerDirect = new SessionRouter(cdpDirect)
    const replayerDirect = createFollowerReplayer({
      cdp: cdpDirect,
      router: routerDirect,
      executor: createDirectMockExecutor(dom),
      random: () => 0.5,
    })

    try {
      const clkRes = await replayerDirect.replay(
        { kind: 'click', shadowPath: ['#host', '#s-btn'], xRatio: 0.1, yRatio: 0.1 },
        { settings: { delayMinMs: 2, delayMaxMs: 4 }, applyJitter: true },
      )
      assert.equal(clkRes.x, 130)
      assert.equal(clkRes.y, 90)

      // Native setter input across text, checkbox, select, textarea, contentEditable
      await replayerDirect.replay({
        kind: 'input',
        shadowPath: ['#host', '#s-in'],
        value: 'hello',
        selectionStart: 2,
        selectionEnd: 5,
      })
      assert.equal(sInput.value, 'hello')
      assert.equal(sInput._nativeValueSets, 1)
      assert.deepEqual(sInput._events, ['input', 'change'])

      await replayerDirect.replay({ kind: 'input', shadowPath: ['#host', '#s-chk'], checked: true })
      assert.equal(sCheck.checked, true)
      assert.equal(sCheck._nativeCheckedSets, 1)

      await replayerDirect.replay({ kind: 'input', shadowPath: ['#host', '#s-sel'], value: 'v2' })
      assert.equal(sSelect.value, 'v2')

      await replayerDirect.replay({ kind: 'input', shadowPath: ['#host', '#s-ta'], value: 'notes' })
      assert.equal(sArea.value, 'notes')

      const ceRes = await replayerDirect.replay({
        kind: 'input',
        shadowPath: ['#host', '#s-ce'],
        value: 'rich',
      })
      assert.equal(ceRes.status, 'insert_text')
      assert.ok(cdpDirect.calls.some((c) => c.method === 'Input.insertText' && c.params.text === 'rich'))

      // Scroll root & Shadow DOM container
      await replayerDirect.replay({ kind: 'scroll', isRoot: true, xRatio: 0, yRatio: 0.5 })
      assert.ok(dom.docEl._scrollToCalls.length === 1)
      await replayerDirect.replay({
        kind: 'scroll',
        isRoot: false,
        shadowPath: ['#host', '#s-scroll'],
        xRatio: 0.25,
        yRatio: 0.5,
      })
      assert.equal(sBox.scrollLeft, 200)
      assert.equal(sBox.scrollTop, 800)

      // Key, navigate, openTab, activateTab, closeTab
      await replayerDirect.replay({ kind: 'key', key: 'Enter', code: 'Enter', modifiers: 0 })
      await replayerDirect.replay({ kind: 'navigate', url: 'https://example.test/page2' })
      const opened = await replayerDirect.replay({
        kind: 'openTab',
        url: 'https://example.test/t2',
        tabIndex: 1,
      })
      assert.ok(opened.targetId)
      await replayerDirect.replay({ kind: 'activateTab', tabIndex: 1 })
      await replayerDirect.replay({ kind: 'closeTab', tabIndex: 1 })
    } finally {
      replayerDirect.dispose()
      routerDirect.dispose()
    }

    // 2) Real SessionRouter + real StealthExecutor: assert single Target.attachToTarget & click <= 2 RTT!
    const cdpPerf = createMockCdp({ dom })
    const replayerPerf = createFollowerReplayer({ cdp: cdpPerf })
    try {
      await replayerPerf.ensureStarted()
      // First click attaches once
      await replayerPerf.replay({ kind: 'click', shadowPath: ['#host', '#s-btn'] })
      const countBefore = cdpPerf.calls.length
      // Subsequent clicks reuse persistent sessionId & cached isolated world context -> exactly 1 eval + 1 pipelined mouse batch (<= 2 RTT)
      await replayerPerf.replay({ kind: 'click', shadowPath: ['#host', '#s-btn'] })
      const deltaCalls = cdpPerf.calls.slice(countBefore)
      assert.equal(
        deltaCalls.some((c) => c.method === 'Target.attachToTarget'),
        false,
        'must NOT re-attach session',
      )
      assert.equal(deltaCalls.filter((c) => c.method === 'Runtime.evaluate').length, 1)
      assert.equal(deltaCalls.filter((c) => c.method === 'Input.dispatchMouseEvent').length, 2)
      assert.equal(
        cdpPerf.calls.filter((c) => c.method === 'Target.attachToTarget').length,
        1,
        'entire session should attach only once',
      )
    } finally {
      replayerPerf.dispose()
    }
  })

  it('cdp-nav-sync.mjs (B9): main-frame Page.frameNavigated & Target.targetInfoChanged drive follower Page.navigate, filtering subframes, about:blank & loops', async () => {
    assert.equal(isSyncableNavUrl('https://example.test/a'), true)
    assert.equal(isSyncableNavUrl('about:blank'), false)
    assert.equal(isSyncableNavUrl('chrome://settings'), false)
    assert.equal(isSyncableNavUrl('devtools://devtools'), false)
    assert.equal(isSyncableNavUrl('javascript:void(0)'), false)

    const masterCdp = createMockCdp()
    const followerCdp = createMockCdp()
    let clockMs = 10_000
    const syncedEvents = []

    const navSync = createCdpNavSync({
      masterCdp,
      getFollowers: () => [{ profileId: 'f1', cdp: followerCdp, sessionId: 'SF1' }],
      onSynced: (d) => syncedEvents.push(d),
      dedupeWindowMs: 400,
      now: () => clockMs,
    })

    try {
      navSync.start()
      masterCdp.emitEvent('Target.attachedToTarget', { sessionId: 'SM1', targetInfo: { targetId: 'T1' } })

      // 1) Subframe navigation MUST be ignored
      masterCdp.emitEvent(
        'Page.frameNavigated',
        { frame: { id: 'SUB1', parentId: 'T1', url: 'https://ads.example.test' } },
        'SM1',
      )
      // 2) about:blank MUST be ignored
      masterCdp.emitEvent('Page.frameNavigated', { frame: { id: 'T1', url: 'about:blank' } }, 'SM1')
      await sleep(10)
      assert.equal(followerCdp.calls.filter((c) => c.method === 'Page.navigate').length, 0)

      // 3) Main-frame Page.frameNavigated drives follower Page.navigate
      masterCdp.emitEvent(
        'Page.frameNavigated',
        { frame: { id: 'T1', url: 'https://example.test/orders' } },
        'SM1',
      )
      // 4) Duplicate Target.targetInfoChanged for same URL within dedupeWindowMs is deduplicated (anti-loop)
      masterCdp.emitEvent('Target.targetInfoChanged', {
        targetInfo: { type: 'page', targetId: 'T1', url: 'https://example.test/orders' },
      })
      await sleep(15)
      assert.equal(followerCdp.calls.filter((c) => c.method === 'Page.navigate').length, 1)
      assert.equal(syncedEvents.length, 1)

      // 5) Target.targetInfoChanged for a NEW URL drives follower Page.navigate
      clockMs += 500
      masterCdp.emitEvent('Target.targetInfoChanged', {
        targetInfo: { type: 'page', targetId: 'T1', url: 'https://example.test/profile' },
      })
      await sleep(15)
      const navCalls = followerCdp.calls.filter((c) => c.method === 'Page.navigate')
      assert.equal(navCalls.length, 2)
      assert.equal(navCalls[1].params.url, 'https://example.test/profile')

      // 6) Follower replayer path, router path, error callback & detached cleanup
      const replayedNavs = []
      const errorsCaught = []
      const routerFollowerCdp = createMockCdp()
      const routerFollower = new SessionRouter(routerFollowerCdp)
      await routerFollower.start()
      await routerFollower.ensureAttached('T1')
      const navSync2 = createCdpNavSync({
        masterCdp,
        getFollowers: () => [
          { profileId: 'f-rep', cdp: followerCdp, replayer: { replay: async (a) => replayedNavs.push(a) } },
          { profileId: 'f-rtr', cdp: routerFollowerCdp, router: routerFollower, targetId: 'T1' },
          { profileId: 'f-err', cdp: followerCdp },
        ],
        onError: (err, ctx) => errorsCaught.push({ err, ctx }),
        now: () => clockMs,
      })
      navSync2.start()
      clockMs += 600
      masterCdp.emitEvent(
        'Page.frameNavigated',
        { frame: { id: 'T1', url: 'https://example.test/multi' } },
        'SM1',
      )
      await sleep(20)
      assert.equal(replayedNavs.length, 1)
      assert.equal(routerFollowerCdp.calls.filter((c) => c.method === 'Page.navigate').length, 1)
      assert.equal(errorsCaught.length, 1)
      assert.equal(navSync2.stats().errorCount, 1)
      masterCdp.emitEvent('Target.detachedFromTarget', { sessionId: 'SM1' })
      navSync2.stop()
      routerFollower.dispose()
    } finally {
      navSync.stop()
    }
  })

  it('manager.mjs & routes/sync.mjs: FollowerQueue(128) coalescing, start/stop/reconcileRunningProfiles, applyLayout, syncTabs & all /v2/sync/* routes', async () => {
    // 1) FollowerQueue bounded 128 + consecutive scroll/input coalescing
    let releaseFirst = null
    const processed = []
    const q = new FollowerQueue({
      maxDepth: 128,
      handler: async (act) => {
        if (act.block) {
          await new Promise((r) => {
            releaseFirst = r
          })
        }
        processed.push(act)
      },
    })

    const fastSettings = { delayMinMs: 0, delayMaxMs: 0 }
    q.enqueue({ kind: 'click', block: true, id: 0 }, fastSettings)
    // Consecutive scrolls coalesce into 1 item
    const s1 = q.enqueue({ kind: 'scroll', isRoot: true, yRatio: 0.1 }, fastSettings)
    const s2 = q.enqueue({ kind: 'scroll', isRoot: true, yRatio: 0.2 }, fastSettings)
    assert.equal(s1.coalesced, false)
    assert.equal(s2.coalesced, true)
    assert.equal(q.size, 1)

    // Consecutive inputs on same selector coalesce
    const i1 = q.enqueue({ kind: 'input', selector: '#name', value: 'a' }, fastSettings)
    const i2 = q.enqueue({ kind: 'input', selector: '#name', value: 'ab' }, fastSettings)
    assert.equal(i1.coalesced, false)
    assert.equal(i2.coalesced, true)

    // Overflow beyond 128 drops oldest scroll first and caps depth at 128
    for (let k = 0; k < 135; k += 1) {
      q.enqueue({ kind: 'click', id: k + 1 }, fastSettings)
    }
    assert.equal(q.size, 128)
    assert.ok(q.stats().dropped >= 1)
    releaseFirst?.()
    await q.flush()
    q.dispose()

    // 2) Full WindowSyncManager + /v2/sync/* API routes
    const mCdp = createMockCdp({
      targets: [
        { targetId: 'TM1', type: 'page', title: 'Master 1', url: 'https://example.test/m1', attached: false },
        { targetId: 'TM2', type: 'page', title: 'Master 2', url: 'https://example.test/m2', attached: false },
      ],
    })
    const f1Cdp = createMockCdp({
      targets: [
        { targetId: 'TF1', type: 'page', title: 'F1', url: 'https://example.test/f1', attached: false },
      ],
    })
    const f2Cdp = createMockCdp({
      targets: [
        { targetId: 'TF2', type: 'page', title: 'F2', url: 'https://example.test/f2', attached: false },
      ],
    })
    const pool = createMockBrowserPool({ m1: { cdp: mCdp }, f1: { cdp: f1Cdp }, f2: { cdp: f2Cdp } })
    const eventBus = createEventBus()
    const storage = openSpectraStorage({ inMemory: true })
    const controlToken = 'sync-control-token'
    const syncManager = createWindowSyncManager({
      browserPool: pool,
      eventBus,
      audit: storage.audit,
      heartbeatMs: 200,
    })

    const server = createApiServer({
      storage,
      eventBus,
      controlToken,
      enableHttp: true,
      httpPort: 0,
      enableIpc: false,
      registerExtraRoutes: (router, ctx) => {
        ctx.windowSyncManager = syncManager
        registerSyncRoutes(router, ctx)
      },
    })

    try {
      const { httpPort: port } = await server.start()

      // GET /v2/sync/status
      const st0 = await httpJson({ port, method: 'GET', path: '/v2/sync/status', token: controlToken })
      assert.equal(st0.statusCode, 200)
      assert.equal(st0.json.data.state, 'stopped')

      // POST /v2/sync/start
      const stStart = await httpJson({
        port,
        method: 'POST',
        path: '/v2/sync/start',
        token: controlToken,
        body: {
          masterProfileId: 'm1',
          followerProfileIds: ['f1', 'f2'],
          settings: { delayMinMs: 0, delayMaxMs: 5 },
        },
      })
      assert.equal(stStart.statusCode, 200)
      assert.equal(stStart.json.data.state, 'running')
      assert.deepEqual(stStart.json.data.followerProfileIds, ['f1', 'f2'])

      // POST /v2/sync/layout: tile, uniform_size, bring_to_front
      const layTile = await httpJson({
        port,
        method: 'POST',
        path: '/v2/sync/layout',
        token: controlToken,
        body: { action: 'tile', layout: 'grid', workArea: { x: 0, y: 0, width: 1920, height: 1080 } },
      })
      assert.equal(layTile.statusCode, 200)
      assert.equal(layTile.json.data.placements.length, 3)

      const layUni = await httpJson({
        port,
        method: 'POST',
        path: '/v2/sync/layout',
        token: controlToken,
        body: { action: 'uniform_size', masterProfileId: 'm1', followerProfileIds: ['f1', 'f2'] },
      })
      assert.equal(layUni.statusCode, 200)
      assert.equal(layUni.json.data.applied.length, 2)

      const layFront = await httpJson({
        port,
        method: 'POST',
        path: '/v2/sync/layout',
        token: controlToken,
        body: { action: 'bring_to_front', profileIds: ['m1', 'f1'] },
      })
      assert.equal(layFront.statusCode, 200)
      assert.equal(layFront.json.data.applied, 2)

      // POST /v2/sync/tabs: same_tabs, visit, close_tabs (others / blank)
      const tabMirror = await httpJson({
        port,
        method: 'POST',
        path: '/v2/sync/tabs',
        token: controlToken,
        body: { action: 'same_tabs', masterProfileId: 'm1', followerProfileIds: ['f1'] },
      })
      assert.equal(tabMirror.statusCode, 200)
      assert.deepEqual(tabMirror.json.data.urls, ['https://example.test/m1', 'https://example.test/m2'])

      const tabVisit = await httpJson({
        port,
        method: 'POST',
        path: '/v2/sync/tabs',
        token: controlToken,
        body: { action: 'visit', profileIds: ['f1'], url: 'https://example.test/visited', newTab: true },
      })
      assert.equal(tabVisit.statusCode, 200)
      assert.ok(tabVisit.json.data.results[0].targetId)

      const tabClose = await httpJson({
        port,
        method: 'POST',
        path: '/v2/sync/tabs',
        token: controlToken,
        body: { action: 'close_tabs', profileIds: ['f1'], mode: 'others' },
      })
      assert.equal(tabClose.statusCode, 200)

      // reconcileRunningProfiles: prune closed follower f2 -> f1 continues; close master -> auto stop
      const rec1 = await syncManager.reconcileRunningProfiles(['m1', 'f1'])
      assert.equal(rec1.state, 'running')
      assert.deepEqual(rec1.followerProfileIds, ['f1'])

      const rec2 = await syncManager.reconcileRunningProfiles(['f1'])
      assert.equal(rec2.state, 'stopped')

      // Restart and stop via POST /v2/sync/stop + additional layout/tabs/reconcile branches
      await syncManager.start({
        masterProfileId: 'm1',
        followerProfileIds: ['f1'],
        settings: { delayMinMs: 0, delayMaxMs: 0, syncClicks: true, syncScroll: false },
      })
      // Multi-display tile, overlap, cascade, close_tabs (blank & current), visit (newTab: false), followers_closed reconcile
      const layMulti = await syncManager.applyLayout('tile', {
        displays: [
          { id: 'd1', workArea: { x: 0, y: 0, width: 1920, height: 1080 }, scaleFactor: 1 },
          { id: 'd2', workArea: { x: 1920, y: 0, width: 1920, height: 1080 }, scaleFactor: 1.5 },
        ],
      })
      assert.equal(layMulti.placements.length, 2)
      const layOv = await syncManager.applyLayout('overlap')
      assert.equal(layOv.layout, 'overlap')
      await assert.rejects(() => syncManager.applyLayout('invalid_layout'), ValidationError)

      const tabVisitSame = await syncManager.syncTabs('visit', {
        profileIds: ['f1'],
        url: 'https://example.test/in-place',
        newTab: false,
      })
      assert.equal(tabVisitSame.results[0].newTab, false)
      const tabCloseBlank = await syncManager.syncTabs('close_tabs', { profileIds: ['f1'], mode: 'blank' })
      assert.equal(tabCloseBlank.mode, 'blank')
      const tabCloseCur = await syncManager.syncTabs('close_tabs', { profileIds: ['f1'], mode: 'current' })
      assert.equal(tabCloseCur.mode, 'current')
      await assert.rejects(() => syncManager.syncTabs('bad_action'), ValidationError)

      const recAllFollowersClosed = await syncManager.reconcileRunningProfiles(['m1'])
      assert.equal(recAllFollowersClosed.state, 'stopped')

      await syncManager.start({ masterProfileId: 'm1', followerProfileIds: ['f1'] })
      const stStop = await httpJson({ port, method: 'POST', path: '/v2/sync/stop', token: controlToken })
      assert.equal(stStop.statusCode, 200)
      assert.equal(stStop.json.data.state, 'stopped')
    } finally {
      await syncManager.stop('test_cleanup')
      await server.stop()
      eventBus.closeAll()
      storage.close()
    }
  })
})
