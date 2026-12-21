/**
 * Spectra v2 Extensions & Profile Runtime Lifecycle API Routes:
 * - GET    /v2/extensions
 * - POST   /v2/extensions
 * - DELETE /v2/extensions/:id
 * - PUT    /v2/profiles/:id/extensions
 * - POST   /v2/profiles/:id/launch
 * - POST   /v2/profiles/:id/close
 * - POST   /v2/profiles/:id/proxy-check
 */

import { existsSync, statSync } from 'node:fs'
import { ServiceUnavailableError, ValidationError } from '../../core/errors.mjs'
import { s } from '../../core/schema.mjs'
import { createExtensionManager } from '../../extensions/manager.mjs'

const installExtensionSchema = s.object(
  {
    dirPath: s.string().trim().min(1).max(2048).optional(),
    zipPath: s.string().trim().min(1).max(2048).optional(),
    crxPath: s.string().trim().min(1).max(2048).optional(),
    sourcePath: s.string().trim().min(1).max(2048).optional(),
    path: s.string().trim().min(1).max(2048).optional(),
    name: s.string().trim().max(120).optional(),
    enabledGlobal: s.boolean().optional(),
  },
  { strict: false },
)

const setProfileExtensionsSchema = s.object({
  extensionIds: s.array(s.string().trim().min(1).max(128)).max(100),
})

const launchProfileSchema = s.object(
  {
    headless: s.boolean().optional(),
    allowGeoConflict: s.boolean().optional(),
    allowCrossOs: s.boolean().optional(),
    skipProxyCheck: s.boolean().optional(),
    startUrls: s.array(s.string().max(2048)).max(50).optional(),
  },
  { strict: false },
)

const closeProfileSchema = s.object(
  {
    graceMs: s.integer().min(0).max(60_000).optional(),
  },
  { strict: false },
)

const proxyCheckSchema = s.object(
  {
    allowGeoConflict: s.boolean().optional(),
  },
  { strict: false },
)

/**
 * @param {string | null | undefined} raw
 * @param {boolean | undefined} fallback
 */
function parseBoolQuery(raw, fallback) {
  if (raw === null || raw === undefined || raw === '') return fallback
  const lowered = String(raw).trim().toLowerCase()
  if (lowered === 'true' || lowered === '1') return true
  if (lowered === 'false' || lowered === '0') return false
  return fallback
}

/**
 * 解析扩展管理器实例（优先使用显式注入的 ctx.extensionManager，否则基于 storage 按需装配）。
 * @param {any} ctx
 */
function resolveExtensionManager(ctx) {
  if (ctx.extensionManager) return ctx.extensionManager
  const extensionsRepo = ctx.storage?.repos?.extensions ?? ctx.storage?.extensions
  const profilesRepo = ctx.storage?.repos?.profiles ?? ctx.storage?.profiles ?? null
  const vaultDir = ctx.storage?.vaultDir
  if (extensionsRepo && vaultDir) {
    ctx.extensionManager = createExtensionManager({
      vaultDir,
      extensionsRepo,
      profilesRepo,
    })
    return ctx.extensionManager
  }
  throw new ServiceUnavailableError('Extension manager is not configured', {
    retryable: false,
    details: { reasonCode: 'EXTENSION_MANAGER_UNAVAILABLE' },
  })
}

/**
 * 解析浏览器池实例。
 * @param {any} ctx
 */
function requireBrowserPool(ctx) {
  if (!ctx.browserPool) {
    throw new ServiceUnavailableError('Browser pool is not configured', {
      retryable: false,
      details: { reasonCode: 'BROWSER_POOL_UNAVAILABLE' },
    })
  }
  return ctx.browserPool
}

/**
 * 注册扩展托管与环境生命周期路由。
 * @param {any} router
 * @param {any} ctx
 */
export function registerExtensionsRoutes(router, ctx) {
  router.get(
    '/v2/extensions',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const em = resolveExtensionManager(ctx)
      const enabledGlobal = parseBoolQuery(reqCtx.query.get('enabledGlobal'), undefined)
      const items = await em.list(enabledGlobal !== undefined ? { enabledGlobal } : {})
      return {
        items,
        total: items.length,
      }
    },
  )

  router.post(
    '/v2/extensions',
    {
      scope: 'write',
      isWrite: true,
      idempotent: true,
      bodySchema: installExtensionSchema,
    },
    async (reqCtx) => {
      const em = resolveExtensionManager(ctx)
      const body = reqCtx.body ?? {}
      const opts = {
        ...(body.name ? { name: body.name } : {}),
        ...(body.enabledGlobal !== undefined ? { enabledGlobal: Boolean(body.enabledGlobal) } : {}),
      }

      let installed
      if (body.crxPath) {
        installed = await em.installFromCrx(body.crxPath, opts)
      } else if (body.zipPath) {
        installed = await em.installFromZip(body.zipPath, opts)
      } else if (body.dirPath) {
        installed = await em.installFromDirectory(body.dirPath, opts)
      } else {
        const genericPath = body.sourcePath ?? body.path
        if (!genericPath) {
          throw new ValidationError('必须提供 dirPath、zipPath、crxPath 或 sourcePath 之一')
        }
        const lower = String(genericPath).toLowerCase()
        if (lower.endsWith('.crx')) {
          installed = await em.installFromCrx(genericPath, opts)
        } else if (lower.endsWith('.zip')) {
          installed = await em.installFromZip(genericPath, opts)
        } else if (existsSync(genericPath) && statSync(genericPath).isDirectory()) {
          installed = await em.installFromDirectory(genericPath, opts)
        } else {
          throw new ValidationError(`无法识别扩展来源类型或路径不存在: ${genericPath}`)
        }
      }

      ctx.recordAudit?.({
        category: 'extension',
        action: 'extension.install',
        resourceType: 'extension',
        resourceId: installed?.id ?? null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          name: installed?.name ?? null,
          version: installed?.version ?? null,
          manifestVersion: installed?.manifestVersion ?? null,
          warning: installed?.warning ?? null,
        },
      })

      ctx.eventBus?.emit?.('extensions.installed', {
        extensionId: installed?.id ?? null,
        name: installed?.name ?? null,
        version: installed?.version ?? null,
      })

      reqCtx.setStatus(201)
      return installed
    },
  )

  router.delete(
    '/v2/extensions/:id',
    {
      scope: 'write',
      isWrite: true,
    },
    async (reqCtx) => {
      const em = resolveExtensionManager(ctx)
      const force = Boolean(parseBoolQuery(reqCtx.query.get('force'), false))
      const result = await em.remove(reqCtx.params.id, { force })

      ctx.recordAudit?.({
        category: 'extension',
        action: 'extension.remove',
        resourceType: 'extension',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: { force },
      })

      ctx.eventBus?.emit?.('extensions.removed', {
        extensionId: reqCtx.params.id,
      })

      return result
    },
  )

  router.put(
    '/v2/profiles/:id/extensions',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: setProfileExtensionsSchema,
    },
    async (reqCtx) => {
      const em = resolveExtensionManager(ctx)
      const profileId = reqCtx.params.id
      const extensionIds = reqCtx.body.extensionIds
      const extensions = await em.setProfileExtensions(profileId, extensionIds)

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.set_extensions',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: { count: extensions.length },
      })

      ctx.eventBus?.emit?.('profiles.extensions_updated', {
        profileId,
        extensionIds: extensions.map((e) => e.id),
      })

      return {
        profileId,
        extensions,
        extensionIds: extensions.map((e) => e.id),
      }
    },
  )

  router.post(
    '/v2/profiles/:id/launch',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
      bodySchema: launchProfileSchema,
    },
    async (reqCtx) => {
      const pool = requireBrowserPool(ctx)
      const profileId = reqCtx.params.id
      const result = await pool.launch(profileId, reqCtx.body ?? {})

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.launch',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          kernelId: result?.kernelId ?? null,
          kernelTrack: result?.kernelTrack ?? null,
          extensionLoadMode: result?.extensionLoadMode ?? null,
        },
      })

      return result
    },
  )

  router.post(
    '/v2/profiles/:id/close',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
      bodySchema: closeProfileSchema,
    },
    async (reqCtx) => {
      const pool = requireBrowserPool(ctx)
      const profileId = reqCtx.params.id
      const result = await pool.close(profileId, reqCtx.body ?? {})

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.close',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          forced: Boolean(result?.terminated?.forced),
          method: result?.terminated?.method ?? null,
        },
      })

      return result
    },
  )

  router.post(
    '/v2/profiles/:id/proxy-check',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
      bodySchema: proxyCheckSchema,
    },
    async (reqCtx) => {
      const pool = requireBrowserPool(ctx)
      const profileId = reqCtx.params.id
      const result = await pool.checkProxy(profileId, reqCtx.body ?? {})

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.proxy_check',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: result?.ok ? 'ok' : 'failure',
        details: {
          mode: result?.mode ?? null,
          geoConflict: Boolean(result?.geoConflict),
        },
      })

      return result
    },
  )
}
