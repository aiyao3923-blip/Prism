/**
 * Spectra v2 PageDriver REST API Routes:
 * - GET  /v2/pages/:profileId/targets
 * - POST /v2/pages/:profileId/open
 * - POST /v2/pages/:profileId/select
 * - POST /v2/pages/:profileId/close-tab
 * - POST /v2/pages/:profileId/snapshot
 * - POST /v2/pages/:profileId/navigate
 * - POST /v2/pages/:profileId/actions
 * - POST /v2/pages/:profileId/wait
 * - POST /v2/pages/:profileId/extract
 * - POST /v2/pages/:profileId/find
 * - POST /v2/pages/:profileId/screenshot
 * - POST /v2/pages/:profileId/network
 * - POST /v2/pages/:profileId/download/wait
 */

import { ForbiddenError, ServiceUnavailableError, ValidationError } from '../../core/errors.mjs'
import { createPageDriver } from '../../core/page-driver/index.mjs'
import { redactSensitiveText } from '../../core/redaction.mjs'
import { s } from '../../core/schema.mjs'

const SCOPE_RANK = {
  read: 1,
  write: 2,
  control: 3,
  admin: 3,
}

const openTabSchema = s.object(
  {
    url: s.string().max(4096).optional(),
    activate: s.boolean().optional(),
    waitUntil: s.enum(['none', 'load', 'stable']).optional(),
    timeoutMs: s.integer().min(0).max(120_000).optional(),
  },
  { strict: false },
)

const selectTabSchema = s.object(
  {
    targetId: s.string().min(1).max(256).optional(),
    index: s.integer().min(0).max(1000).optional(),
    urlContains: s.string().min(1).max(2048).optional(),
  },
  { strict: false },
)

const closeTabSchema = s.object(
  {
    targetId: s.string().min(1).max(256).optional(),
  },
  { strict: false },
)

const snapshotSchema = s.object(
  {
    targetId: s.string().min(1).max(256).optional(),
    frameId: s.string().min(1).max(256).optional(),
    mode: s.enum(['a11y', 'delta', 'schema']).optional(),
    previousSnapshotId: s.string().min(1).max(128).optional(),
    compact: s.boolean().optional(),
    includeIframes: s.boolean().optional(),
    maxNodes: s.integer().min(1).max(5000).optional(),
  },
  { strict: false },
)

const navigateSchema = s.object(
  {
    url: s.string().max(4096).optional(),
    action: s.enum(['goto', 'reload', 'back', 'forward']).optional(),
    targetId: s.string().min(1).max(256).optional(),
    waitUntil: s.enum(['none', 'load', 'stable']).optional(),
    timeoutMs: s.integer().min(0).max(120_000).optional(),
    referer: s.string().max(2048).optional(),
    ignoreCache: s.boolean().optional(),
  },
  { strict: false },
)

const pageActionSchema = s.object(
  {
    type: s.string().min(1).max(64).optional(),
    action: s.string().min(1).max(64).optional(),
    targetId: s.string().min(1).max(256).optional(),
    frameId: s.string().min(1).max(256).optional(),
    ref: s.string().min(1).max(64).optional(),
    selector: s.string().min(1).max(1024).optional(),
    x: s.number().optional(),
    y: s.number().optional(),
    button: s.enum(['left', 'right', 'middle']).optional(),
    clickCount: s.integer().min(1).max(3).optional(),
    holdMs: s.integer().min(0).max(30_000).optional(),
    waitForPage: s.boolean().optional(),
    text: s.string().max(100_000).optional(),
    clear: s.boolean().optional(),
    submit: s.boolean().optional(),
    delayMs: s.integer().min(0).max(2000).optional(),
    key: s.string().min(1).max(64).optional(),
    keys: s.array(s.string().min(1).max(64)).max(100).optional(),
    shortcut: s.string().min(1).max(128).optional(),
    durationMs: s.integer().min(0).max(30_000).optional(),
    checked: s.boolean().optional(),
    files: s.array(s.string().min(1).max(4096)).max(100).optional(),
    deltaX: s.number().optional(),
    deltaY: s.number().optional(),
    steps: s.integer().min(2).max(100).optional(),
    mode: s.enum(['handle', 'arm', 'inspect']).optional(),
    accept: s.boolean().optional(),
    promptText: s.string().max(4096).optional(),
    timeoutMs: s.integer().min(0).max(120_000).optional(),
  },
  { strict: false },
)

const waitSchema = s.object(
  {
    targetId: s.string().min(1).max(256).optional(),
    frameId: s.string().min(1).max(256).optional(),
    condition: s.enum(['stable', 'element', 'text', 'url', 'page', 'sleep']).optional(),
    selector: s.string().min(1).max(1024).optional(),
    text: s.string().min(1).max(2048).optional(),
    urlContains: s.string().min(1).max(2048).optional(),
    urlRegex: s.string().min(1).max(1024).optional(),
    timeoutMs: s.integer().min(0).max(120_000).optional(),
    networkIdleMs: s.integer().min(0).max(30_000).optional(),
    domQuietMs: s.integer().min(0).max(30_000).optional(),
    maxInflight: s.integer().min(0).max(100).optional(),
    sleepMs: s.integer().min(0).max(300_000).optional(),
    ms: s.integer().min(0).max(300_000).optional(),
  },
  { strict: false },
)

const extractSchema = s.object(
  {
    targetId: s.string().min(1).max(256).optional(),
    frameId: s.string().min(1).max(256).optional(),
    format: s.enum(['text', 'markdown', 'attribute', 'table', 'list', 'rect', 'find']).optional(),
    ref: s.string().min(1).max(64).optional(),
    scopeRef: s.string().min(1).max(64).optional(),
    selector: s.string().min(1).max(1024).optional(),
    attribute: s.string().min(1).max(256).optional(),
    mainContentOnly: s.boolean().optional(),
    maxItems: s.integer().min(1).max(2000).optional(),
    maxChars: s.integer().min(100).max(500_000).optional(),
  },
  { strict: false },
)

const findSchema = s.object(
  {
    targetId: s.string().min(1).max(256).optional(),
    frameId: s.string().min(1).max(256).optional(),
    query: s.string().max(1024).optional(),
    text: s.string().max(1024).optional(),
    role: s.string().max(128).optional(),
    selector: s.string().max(1024).optional(),
    maxItems: s.integer().min(1).max(2000).optional(),
  },
  { strict: false },
)

const screenshotSchema = s.object(
  {
    targetId: s.string().min(1).max(256).optional(),
    frameId: s.string().min(1).max(256).optional(),
    fullPage: s.boolean().optional(),
    ref: s.string().min(1).max(64).optional(),
    selector: s.string().min(1).max(1024).optional(),
    format: s.enum(['png', 'jpeg', 'webp']).optional(),
    quality: s.integer().min(0).max(100).optional(),
    maskPasswords: s.boolean().optional(),
    maxHeight: s.integer().min(1).max(16_384).optional(),
  },
  { strict: false },
)

const networkSchema = s.object(
  {
    targetId: s.string().min(1).max(256).optional(),
    action: s
      .enum([
        'list',
        'get',
        'har_start',
        'har_stop',
        'clear',
        'offline',
        'throttle',
        'domain_policy',
        'clear_domain_policy',
      ])
      .optional(),
    mode: s.enum(['list', 'get', 'har_start', 'har_stop', 'clear']).optional(),
    requestId: s.string().min(1).max(256).optional(),
    includeBody: s.boolean().optional(),
    includeBodies: s.boolean().optional(),
    includeSecrets: s.boolean().optional(),
    urlContains: s.string().max(2048).optional(),
    urlRegex: s.string().max(1024).optional(),
    method: s.string().max(32).optional(),
    status: s.integer().min(0).max(999).optional(),
    statusMin: s.integer().min(0).max(999).optional(),
    statusMax: s.integer().min(0).max(999).optional(),
    resourceType: s.string().max(64).optional(),
    failedOnly: s.boolean().optional(),
    limit: s.integer().min(1).max(500).optional(),
    offset: s.integer().min(0).max(500).optional(),
    offline: s.boolean().optional(),
    latencyMs: s.number().min(0).max(60_000).optional(),
    downloadBps: s.number().optional(),
    uploadBps: s.number().optional(),
    allowDomains: s.array(s.string().min(1).max(256)).max(200).optional(),
    blockDomains: s.array(s.string().min(1).max(256)).max(200).optional(),
    allowDataUrls: s.boolean().optional(),
  },
  { strict: false },
)

const downloadWaitSchema = s.object(
  {
    downloadsDir: s.string().min(1).max(2048).optional(),
    filenameContains: s.string().min(1).max(512).optional(),
    timeoutMs: s.integer().min(100).max(300_000).optional(),
  },
  { strict: false },
)

/**
 * Resolve PageDriver instance from context or lazily initialize it when browserPool is present.
 * @param {any} ctx
 */
function resolvePageDriver(ctx) {
  if (ctx.pageDriver) return ctx.pageDriver
  if (ctx.browserPool) {
    ctx.pageDriver = createPageDriver({
      browserPool: ctx.browserPool,
      downloadsRoot: ctx.downloadsRoot,
      allowedFileRoots: ctx.allowedFileRoots ?? [],
      eventBus: ctx.eventBus ?? null,
    })
    return ctx.pageDriver
  }
  throw new ServiceUnavailableError('Page driver is not configured', {
    retryable: false,
    details: { reasonCode: 'PAGE_DRIVER_UNAVAILABLE' },
  })
}

/**
 * Check whether caller auth scope satisfies minimum required scope.
 * @param {any} auth
 * @param {'read' | 'write' | 'control'} minScope
 */
function assertMinScope(auth, minScope) {
  const actual = SCOPE_RANK[auth?.scope] ?? 0
  const needed = SCOPE_RANK[minScope] ?? 2
  if (actual < needed) {
    throw new ForbiddenError(`Insufficient scope: requires "${minScope}"`, {
      details: { reasonCode: 'INSUFFICIENT_SCOPE', required: minScope, actual: auth?.scope ?? null },
    })
  }
}

/**
 * Register Spectra v2 PageDriver REST endpoints on the API router.
 * @param {any} router
 * @param {any} ctx
 */
export function registerPagesRoutes(router, ctx) {
  router.get(
    '/v2/pages/:profileId/targets',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      return driver.listTabs(reqCtx.params.profileId)
    },
  )

  router.post(
    '/v2/pages/:profileId/open',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
      bodySchema: openTabSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      const profileId = reqCtx.params.profileId
      const result = await driver.openTab(profileId, reqCtx.body ?? {})

      ctx.recordAudit?.({
        category: 'page',
        action: 'page.open_tab',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          targetId: result?.targetId ?? null,
          url: result?.url ?? null,
        },
      })

      reqCtx.setStatus(201)
      return result
    },
  )

  router.post(
    '/v2/pages/:profileId/select',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: selectTabSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      const profileId = reqCtx.params.profileId
      const result = await driver.selectTab(profileId, reqCtx.body ?? {})

      ctx.recordAudit?.({
        category: 'page',
        action: 'page.select_tab',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          targetId: result?.targetId ?? null,
        },
      })

      return result
    },
  )

  router.post(
    '/v2/pages/:profileId/close-tab',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
      bodySchema: closeTabSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      const profileId = reqCtx.params.profileId
      const result = await driver.closeTab(profileId, reqCtx.body ?? {})

      ctx.recordAudit?.({
        category: 'page',
        action: 'page.close_tab',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          targetId: result?.targetId ?? null,
        },
      })

      return result
    },
  )

  router.post(
    '/v2/pages/:profileId/snapshot',
    {
      scope: 'read',
      isWrite: false,
      allowEmptyBody: true,
      bodySchema: snapshotSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      return driver.snapshot(reqCtx.params.profileId, reqCtx.body ?? {})
    },
  )

  router.post(
    '/v2/pages/:profileId/navigate',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: navigateSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      const profileId = reqCtx.params.profileId
      const result = await driver.navigate(profileId, reqCtx.body ?? {})

      ctx.recordAudit?.({
        category: 'page',
        action: 'page.navigate',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          action: result?.action ?? 'goto',
          targetId: result?.targetId ?? null,
          url: result?.url ? redactSensitiveText(result.url) : null,
        },
      })

      return result
    },
  )

  router.post(
    '/v2/pages/:profileId/actions',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: pageActionSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      const profileId = reqCtx.params.profileId
      const body = reqCtx.body ?? {}
      const kind = String(body.type ?? body.action ?? '').toLowerCase()

      if (!kind) {
        throw new ValidationError('Page action requires "type" or "action" field')
      }

      let result
      if (
        kind === 'click' ||
        kind === 'click_point' ||
        kind === 'click_and_hold' ||
        kind === 'click_and_wait'
      ) {
        result = await driver.click(profileId, body)
      } else if (kind === 'type' || kind === 'type_text') {
        result = await driver.type(profileId, body)
      } else if (kind === 'press' || kind === 'press_keys' || kind === 'shortcut') {
        result = await driver.press(profileId, body)
      } else if (kind === 'select' || kind === 'select_option') {
        result = await driver.form(profileId, { ...body, action: 'select' })
      } else if (kind === 'check' || kind === 'set_checked') {
        result = await driver.form(profileId, { ...body, action: 'set_checked' })
      } else if (kind === 'upload' || kind === 'set_files' || kind === 'set_input_files') {
        result = await driver.form(profileId, { ...body, action: 'set_files' })
      } else if (kind === 'form' || kind === 'fill') {
        result = await driver.form(profileId, {
          ...body,
          action: body.type === 'form' ? body.action : 'fill',
        })
      } else if (kind === 'hover' || kind === 'drag' || kind === 'scroll' || kind === 'scroll_into_view') {
        result = await driver.pointer(profileId, { ...body, action: kind })
      } else if (kind === 'pointer') {
        result = await driver.pointer(profileId, body)
      } else if (kind === 'dialog') {
        result = await driver.dialog(profileId, body)
      } else {
        throw new ValidationError(`Unsupported page action type: ${kind}`, {
          details: {
            supportedTypes: [
              'click',
              'type',
              'press',
              'select_option',
              'set_checked',
              'set_input_files',
              'fill',
              'hover',
              'drag',
              'scroll',
              'scroll_into_view',
              'dialog',
            ],
          },
        })
      }

      ctx.recordAudit?.({
        category: 'page',
        action: `page.action.${kind}`,
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          action: kind,
          ref: body.ref ?? null,
          isPassword: Boolean(result?.isPassword),
          ...(result?.auditText !== undefined ? { auditText: result.auditText } : {}),
        },
      })

      return result
    },
  )

  router.post(
    '/v2/pages/:profileId/wait',
    {
      scope: 'read',
      isWrite: false,
      allowEmptyBody: true,
      bodySchema: waitSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      return driver.wait(reqCtx.params.profileId, reqCtx.body ?? {})
    },
  )

  router.post(
    '/v2/pages/:profileId/extract',
    {
      scope: 'read',
      isWrite: false,
      allowEmptyBody: true,
      bodySchema: extractSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      return driver.extract(reqCtx.params.profileId, reqCtx.body ?? {})
    },
  )

  router.post(
    '/v2/pages/:profileId/find',
    {
      scope: 'read',
      isWrite: false,
      allowEmptyBody: true,
      bodySchema: findSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      return driver.find(reqCtx.params.profileId, reqCtx.body ?? {})
    },
  )

  router.post(
    '/v2/pages/:profileId/screenshot',
    {
      scope: 'read',
      isWrite: false,
      allowEmptyBody: true,
      bodySchema: screenshotSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      return driver.screenshot(reqCtx.params.profileId, reqCtx.body ?? {})
    },
  )

  router.post(
    '/v2/pages/:profileId/network',
    {
      scope: 'read',
      isWrite: false,
      allowEmptyBody: true,
      bodySchema: networkSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      const profileId = reqCtx.params.profileId
      const body = reqCtx.body ?? {}
      const action = String(body.action ?? body.mode ?? (body.requestId ? 'get' : 'list')).toLowerCase()

      const isControlAction =
        action === 'offline' ||
        action === 'throttle' ||
        action === 'domain_policy' ||
        action === 'clear_domain_policy' ||
        body.offline !== undefined ||
        Array.isArray(body.allowDomains) ||
        Array.isArray(body.blockDomains)

      const isMutatingInspect = action === 'har_start' || action === 'har_stop' || action === 'clear'

      if (body.includeSecrets) {
        assertMinScope(reqCtx.auth, 'control')
      } else if (isControlAction || isMutatingInspect) {
        assertMinScope(reqCtx.auth, 'write')
      }

      const result = isControlAction
        ? await driver.networkControl(profileId, { ...body, action })
        : await driver.networkInspect(profileId, { ...body, action })

      if (isControlAction || isMutatingInspect || body.includeSecrets) {
        ctx.recordAudit?.({
          category: 'page',
          action: `page.network.${action}`,
          resourceType: 'profile',
          resourceId: profileId,
          actor: reqCtx.auth?.principalId ?? 'system',
          outcome: 'ok',
          details: {
            action,
            includeSecrets: Boolean(body.includeSecrets),
          },
        })
      }

      return result
    },
  )

  router.post(
    '/v2/pages/:profileId/download/wait',
    {
      scope: 'read',
      isWrite: false,
      allowEmptyBody: true,
      bodySchema: downloadWaitSchema,
    },
    async (reqCtx) => {
      const driver = resolvePageDriver(ctx)
      const profileId = reqCtx.params.profileId
      const result = await driver.waitDownload(profileId, reqCtx.body ?? {})

      ctx.recordAudit?.({
        category: 'page',
        action: 'page.download_wait',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: result?.completed ? 'ok' : 'failure',
        details: {
          status: result?.status ?? null,
          suggestedFilename: result?.suggestedFilename ?? null,
        },
      })

      return result
    },
  )
}
