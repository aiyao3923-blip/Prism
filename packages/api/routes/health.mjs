/**
 * Spectra v2 Health & Daemon Control Routes.
 */

import { s } from '../../core/schema.mjs'

const shutdownBodySchema = s.object({
  mode: s.enum(['graceful', 'force']).optional(),
  stopBrowsers: s.boolean().optional(),
  reason: s.string().max(200).optional(),
})

/**
 * Safely count profiles from storage without exposing secrets.
 * @param {any} storage
 */
function countProfiles(storage) {
  try {
    if (storage?.db && typeof storage.db.prepare === 'function') {
      const row = storage.db
        .prepare(
          'SELECT COUNT(*) AS total, SUM(CASE WHEN deleted_at IS NULL THEN 1 ELSE 0 END) AS active, SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END) AS deleted FROM profiles',
        )
        .get()
      return {
        total: Number(row?.total ?? 0),
        active: Number(row?.active ?? 0),
        deleted: Number(row?.deleted ?? 0),
      }
    }
  } catch {
    // fall back to repository listing below
  }

  try {
    const profilesRepo = storage?.repos?.profiles ?? storage?.profiles
    const listed = profilesRepo?.list?.({ includeDeleted: true, limit: 10_000 })
    const items = Array.isArray(listed) ? listed : Array.isArray(listed?.items) ? listed.items : []
    let active = 0
    let deleted = 0
    for (const item of items) {
      if (item?.deletedAt || item?.deleted_at) deleted += 1
      else active += 1
    }
    return {
      total: Number(listed?.total ?? items.length),
      active,
      deleted,
    }
  } catch {
    return { total: 0, active: 0, deleted: 0 }
  }
}

/**
 * @param {any} router
 * @param {any} ctx
 */
export function registerHealthRoutes(router, ctx) {
  router.get(
    '/v2/health/live',
    {
      scope: 'read',
      allowDuringDraining: true,
      allowDuringEmergencyStop: true,
    },
    async () => {
      return {
        status: 'live',
        draining: Boolean(ctx.isDraining?.()),
        instanceId: ctx.instanceId,
        protocolVersion: 2,
        uptimeSec: Math.floor(process.uptime()),
        nodeVersion: ctx.runtimeInfo?.nodeVersion ?? process.version,
        sqliteVersion: ctx.runtimeInfo?.sqliteVersion ?? null,
      }
    },
  )

  router.get(
    '/v2/health/ready',
    {
      scope: 'read',
      allowDuringDraining: true,
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      let sqliteOk = false
      let sqliteError = null
      try {
        if (ctx.storage?.db && typeof ctx.storage.db.prepare === 'function') {
          const row = ctx.storage.db.prepare('SELECT 1 AS ok').get()
          sqliteOk = Number(row?.ok) === 1
        } else {
          sqliteOk = Boolean(ctx.storage)
        }
      } catch (err) {
        sqliteOk = false
        sqliteError = err instanceof Error ? err.message : String(err)
      }

      const kp = ctx.storage?.keyProvider
      let keyProviderReady = false
      if (kp) {
        if (typeof kp.isReady === 'function') {
          keyProviderReady = Boolean(kp.isReady())
        } else {
          keyProviderReady = kp.zeroized !== true
        }
      }

      const emergencyStopped = Boolean(ctx.isEmergencyStopped?.())
      const draining = Boolean(ctx.isDraining?.())
      const ready = sqliteOk && keyProviderReady && !draining

      if (!ready) {
        reqCtx.setStatus(503)
      }

      return {
        ready,
        sqlite: {
          ok: sqliteOk,
          ...(sqliteError ? { error: sqliteError } : {}),
        },
        keyProvider: {
          ready: keyProviderReady,
          backend: kp?.backend ?? kp?.name ?? 'unknown',
        },
        emergencyStopped,
        draining,
        instanceId: ctx.instanceId,
      }
    },
  )

  router.get(
    '/v2/health/metrics',
    {
      scope: 'read',
      allowDuringDraining: true,
      allowDuringEmergencyStop: true,
    },
    async () => {
      const mem = process.memoryUsage()
      const busStats = ctx.eventBus?.getStats?.() ?? {
        subscriberCount: ctx.eventBus?.subscriberCount ?? 0,
        eventSeq: ctx.eventBus?.eventSeq ?? 0,
      }
      const profiles = countProfiles(ctx.storage)
      return {
        instanceId: ctx.instanceId,
        uptimeSec: Math.floor(process.uptime()),
        sse: {
          activeSubscribers: busStats.subscriberCount ?? 0,
          eventSeq: busStats.eventSeq ?? 0,
          bufferedEvents: busStats.bufferedCount ?? 0,
        },
        profiles,
        memory: {
          rss: mem.rss,
          heapTotal: mem.heapTotal,
          heapUsed: mem.heapUsed,
          external: mem.external,
          arrayBuffers: mem.arrayBuffers,
        },
      }
    },
  )

  router.post(
    '/v2/daemon/shutdown',
    {
      scope: 'control',
      isWrite: true,
      allowDuringDraining: true,
      allowDuringEmergencyStop: true,
      bodySchema: shutdownBodySchema,
      allowEmptyBody: true,
    },
    async (reqCtx) => {
      const options = {
        mode: reqCtx.body?.mode ?? 'graceful',
        stopBrowsers: reqCtx.body?.stopBrowsers !== false,
        reason: reqCtx.body?.reason ?? 'api_request',
      }

      ctx.recordAudit?.({
        category: 'daemon',
        action: 'daemon.shutdown',
        resourceType: 'daemon',
        resourceId: ctx.instanceId,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
        details: {
          mode: options.mode,
          stopBrowsers: options.stopBrowsers,
        },
      })

      if (typeof ctx.requestShutdown === 'function') {
        setTimeout(() => {
          void Promise.resolve(ctx.requestShutdown(options)).catch(() => void 0)
        }, 15).unref?.()
      }

      reqCtx.setStatus(202)
      return {
        accepted: true,
        instanceId: ctx.instanceId,
        mode: options.mode,
        stopBrowsers: options.stopBrowsers,
      }
    },
  )
}
