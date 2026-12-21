/**
 * Spectra v2 Dual-Track Kernels Management API Routes:
 * - GET    /v2/kernels
 * - GET    /v2/kernels/remote
 * - POST   /v2/kernels/install
 * - POST   /v2/kernels/:id/default
 * - DELETE /v2/kernels/:id
 */

import { ServiceUnavailableError, ValidationError } from '../../core/errors.mjs'
import { s } from '../../core/schema.mjs'
import { createKernelManager } from '../../kernels/manager.mjs'

const installKernelSchema = s.object(
  {
    archivePath: s.string().trim().min(1).max(2048).optional(),
    url: s.string().trim().min(1).max(2048).optional(),
    dirPath: s.string().trim().min(1).max(2048).optional(),
    version: s.string().trim().max(64).optional(),
    kind: s.enum(['fingerprint', 'standard', 'cft']).optional(),
    channel: s.string().trim().max(32).optional(),
    expectedSha256: s.string().trim().max(128).optional(),
    kernelId: s.string().trim().min(1).max(128).optional(),
    copyToVault: s.boolean().optional(),
    setAsDefault: s.boolean().optional(),
  },
  { strict: false },
)

/**
 * @param {string | null | undefined} raw
 * @param {boolean} fallback
 */
function parseBoolQuery(raw, fallback) {
  if (raw === null || raw === undefined || raw === '') return fallback
  const lowered = String(raw).trim().toLowerCase()
  if (lowered === 'true' || lowered === '1') return true
  if (lowered === 'false' || lowered === '0') return false
  return fallback
}

/**
 * 解析内核管理器实例（优先使用显式注入的 ctx.kernelManager，否则基于 storage 按需装配）。
 * @param {any} ctx
 */
function resolveKernelManager(ctx) {
  if (ctx.kernelManager) return ctx.kernelManager
  const kernelsRepo = ctx.storage?.repos?.kernels ?? ctx.storage?.kernels
  const profilesRepo = ctx.storage?.repos?.profiles ?? ctx.storage?.profiles ?? null
  const vaultDir = ctx.storage?.vaultDir
  if (kernelsRepo && vaultDir) {
    ctx.kernelManager = createKernelManager({
      vaultDir,
      kernelsRepo,
      profilesRepo,
    })
    return ctx.kernelManager
  }
  throw new ServiceUnavailableError('Kernel manager is not configured', {
    retryable: false,
    details: { reasonCode: 'KERNEL_MANAGER_UNAVAILABLE' },
  })
}

/**
 * 注册内核管理路由。
 * @param {any} router
 * @param {any} ctx
 */
export function registerKernelsRoutes(router, ctx) {
  router.get(
    '/v2/kernels',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const km = resolveKernelManager(ctx)
      const includeStandard = parseBoolQuery(reqCtx.query.get('includeStandard'), true)
      return km.list({ includeStandard })
    },
  )

  router.get(
    '/v2/kernels/remote',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const km = resolveKernelManager(ctx)
      const mirrorPrefix = reqCtx.query.get('mirrorPrefix') ?? ''
      if (typeof km.fetchRemoteManifest !== 'function') {
        throw new ServiceUnavailableError('Remote kernel manifest lookup is not supported')
      }
      return km.fetchRemoteManifest({ mirrorPrefix })
    },
  )

  router.post(
    '/v2/kernels/install',
    {
      scope: 'write',
      isWrite: true,
      idempotent: true,
      bodySchema: installKernelSchema,
    },
    async (reqCtx) => {
      const km = resolveKernelManager(ctx)
      const body = reqCtx.body ?? {}

      const sourcesProvided = [body.archivePath, body.url, body.dirPath].filter(Boolean).length
      if (sourcesProvided !== 1) {
        throw new ValidationError('必须且只能指定 archivePath、url、dirPath 三者之一')
      }

      let installed
      let sourceKind = 'archive'
      if (body.archivePath) {
        sourceKind = 'archive'
        installed = await km.installFromArchive({
          archivePath: body.archivePath,
          version: body.version,
          kind: body.kind ?? 'fingerprint',
          channel: body.channel ?? 'stable',
          expectedSha256: body.expectedSha256,
          kernelId: body.kernelId,
          setAsDefault: Boolean(body.setAsDefault),
        })
      } else if (body.url) {
        sourceKind = 'url'
        installed = await km.installFromUrl({
          url: body.url,
          version: body.version,
          kind: body.kind ?? 'fingerprint',
          channel: body.channel ?? 'stable',
          expectedSha256: body.expectedSha256,
          kernelId: body.kernelId,
          setAsDefault: Boolean(body.setAsDefault),
        })
      } else {
        sourceKind = 'directory'
        installed = await km.registerDirectory({
          dirPath: body.dirPath,
          version: body.version,
          kind: body.kind ?? 'fingerprint',
          channel: body.channel ?? 'stable',
          kernelId: body.kernelId,
          copyToVault: Boolean(body.copyToVault),
          setAsDefault: Boolean(body.setAsDefault),
        })
      }

      ctx.recordAudit?.({
        category: 'kernel',
        action: 'kernel.install',
        resourceType: 'kernel',
        resourceId: installed?.id ?? null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          sourceKind,
          kind: installed?.kind ?? null,
          version: installed?.version ?? null,
        },
      })

      ctx.eventBus?.emit?.('kernels.installed', {
        kernelId: installed?.id ?? null,
        kind: installed?.kind ?? null,
        version: installed?.version ?? null,
      })

      reqCtx.setStatus(201)
      return installed
    },
  )

  router.post(
    '/v2/kernels/:id/default',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
    },
    async (reqCtx) => {
      const km = resolveKernelManager(ctx)
      const updated = await km.setDefault(reqCtx.params.id)

      ctx.recordAudit?.({
        category: 'kernel',
        action: 'kernel.set_default',
        resourceType: 'kernel',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
      })

      ctx.eventBus?.emit?.('kernels.default_changed', {
        kernelId: updated?.id ?? reqCtx.params.id,
        version: updated?.version ?? null,
      })

      return updated
    },
  )

  router.delete(
    '/v2/kernels/:id',
    {
      scope: 'write',
      isWrite: true,
    },
    async (reqCtx) => {
      const km = resolveKernelManager(ctx)
      const force = parseBoolQuery(reqCtx.query.get('force'), false)
      const runningKernelIds = ctx.browserPool?.runningKernelIds?.() ?? []
      const result = await km.uninstall(reqCtx.params.id, { runningKernelIds, force })

      ctx.recordAudit?.({
        category: 'kernel',
        action: 'kernel.uninstall',
        resourceType: 'kernel',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: { force },
      })

      ctx.eventBus?.emit?.('kernels.uninstalled', {
        kernelId: reqCtx.params.id,
      })

      return result
    },
  )
}
