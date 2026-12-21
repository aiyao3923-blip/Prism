/**
 * Spectra v2 Window Sync API Routes:
 * - GET  /v2/sync/status
 * - POST /v2/sync/start
 * - POST /v2/sync/stop
 * - POST /v2/sync/layout
 * - POST /v2/sync/tabs
 */

import { ServiceUnavailableError } from '../../core/errors.mjs'
import { s } from '../../core/schema.mjs'
import { createWindowSyncManager } from '../../window-sync/manager.mjs'

const syncSettingsSchema = s.object(
  {
    syncClicks: s.boolean().optional(),
    syncTyping: s.boolean().optional(),
    syncKeys: s.boolean().optional(),
    syncScroll: s.boolean().optional(),
    syncNavigation: s.boolean().optional(),
    syncTabs: s.boolean().optional(),
    delayMinMs: s.integer().min(0).max(5000).optional(),
    delayMaxMs: s.integer().min(0).max(5000).optional(),
  },
  { strict: false },
)

const startSyncSchema = s.object(
  {
    masterProfileId: s.string().trim().min(1).max(128).optional(),
    mainProfileId: s.string().trim().min(1).max(128).optional(),
    followerProfileIds: s.array(s.string().trim().min(1).max(128)).min(1).max(64),
    settings: syncSettingsSchema.optional(),
  },
  { strict: false },
)

const layoutSyncSchema = s.object(
  {
    action: s.enum(['tile', 'overlap', 'cascade', 'uniform_size', 'bring_to_front']).optional(),
    profileIds: s.array(s.string().trim().min(1).max(128)).max(64).optional(),
    masterProfileId: s.string().trim().min(1).max(128).optional(),
    followerProfileIds: s.array(s.string().trim().min(1).max(128)).max(64).optional(),
    layout: s.enum(['grid', 'overlap', 'cascade', 'horizontal', 'vertical']).optional(),
    workArea: s.record(s.any()).optional(),
    displays: s.array(s.record(s.any())).max(16).optional(),
    gap: s.integer().min(0).max(200).optional(),
    minWidth: s.integer().min(120).max(4096).optional(),
    minHeight: s.integer().min(120).max(4096).optional(),
  },
  { strict: false },
)

const tabsSyncSchema = s.object(
  {
    action: s.enum(['same_tabs', 'mirror', 'close_tabs', 'visit', 'open_url']),
    masterProfileId: s.string().trim().min(1).max(128).optional(),
    followerProfileIds: s.array(s.string().trim().min(1).max(128)).max(64).optional(),
    profileIds: s.array(s.string().trim().min(1).max(128)).max(64).optional(),
    url: s.string().trim().min(1).max(2048).optional(),
    mode: s.enum(['current', 'others', 'blank']).optional(),
    newTab: s.boolean().optional(),
  },
  { strict: false },
)

/**
 * 解析窗口同步管理器（优先复用 ctx.windowSyncManager，否则基于 ctx.browserPool 按需装配）。
 * @param {any} ctx
 */
function resolveSyncManager(ctx) {
  if (ctx.windowSyncManager) return ctx.windowSyncManager
  if (ctx.browserPool) {
    ctx.windowSyncManager = createWindowSyncManager({
      browserPool: ctx.browserPool,
      eventBus: ctx.eventBus ?? null,
      audit: ctx.storage?.audit ?? null,
    })
    return ctx.windowSyncManager
  }
  throw new ServiceUnavailableError('Window sync manager is not configured', {
    retryable: false,
    details: { reasonCode: 'WINDOW_SYNC_UNAVAILABLE' },
  })
}

/**
 * 注册窗口同步 v2 API 路由。
 * @param {any} router
 * @param {any} ctx
 */
export function registerSyncRoutes(router, ctx) {
  router.get(
    '/v2/sync/status',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async () => {
      const mgr = resolveSyncManager(ctx)
      return mgr.status()
    },
  )

  router.post(
    '/v2/sync/start',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: startSyncSchema,
    },
    async (reqCtx) => {
      const mgr = resolveSyncManager(ctx)
      const body = reqCtx.body ?? {}
      const result = await mgr.start({
        masterProfileId: body.masterProfileId ?? body.mainProfileId,
        followerProfileIds: body.followerProfileIds,
        settings: body.settings,
      })

      ctx.recordAudit?.({
        category: 'window_sync',
        action: 'sync.api_start',
        resourceType: 'window_sync',
        resourceId: result?.masterProfileId ?? null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          followerCount: Array.isArray(result?.followerProfileIds) ? result.followerProfileIds.length : 0,
        },
      })

      return result
    },
  )

  router.post(
    '/v2/sync/stop',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
    },
    async (reqCtx) => {
      const mgr = resolveSyncManager(ctx)
      const result = await mgr.stop('api')

      ctx.recordAudit?.({
        category: 'window_sync',
        action: 'sync.api_stop',
        resourceType: 'window_sync',
        resourceId: null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
      })

      return result
    },
  )

  router.post(
    '/v2/sync/layout',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: layoutSyncSchema,
    },
    async (reqCtx) => {
      const mgr = resolveSyncManager(ctx)
      const body = reqCtx.body ?? {}
      const action = body.action ?? 'tile'
      const result = await mgr.applyLayout(action, body)

      ctx.recordAudit?.({
        category: 'window_sync',
        action: 'sync.api_layout',
        resourceType: 'window_sync',
        resourceId: null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: { action, layout: body.layout ?? null },
      })

      return result
    },
  )

  router.post(
    '/v2/sync/tabs',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: tabsSyncSchema,
    },
    async (reqCtx) => {
      const mgr = resolveSyncManager(ctx)
      const body = reqCtx.body ?? {}
      const result = await mgr.syncTabs(body.action, body)

      ctx.recordAudit?.({
        category: 'window_sync',
        action: 'sync.api_tabs',
        resourceType: 'window_sync',
        resourceId: body.masterProfileId ?? null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: { action: body.action, mode: body.mode ?? null },
      })

      return result
    },
  )
}
