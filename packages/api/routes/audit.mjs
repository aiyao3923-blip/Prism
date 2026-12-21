/**
 * Spectra v2 Tamper-Evident Audit Query, Chain Verification & Anchor Export Routes.
 */

import { ValidationError } from '../../core/errors.mjs'

function parseIntParam(raw, fallback, { min = 0, max = 10_000 } = {}) {
  if (raw === null || raw === undefined || raw === '') return fallback
  const n = Number(raw)
  if (!Number.isInteger(n)) {
    throw new ValidationError(`Invalid integer query parameter: ${raw}`)
  }
  return Math.max(min, Math.min(max, n))
}

/**
 * @param {any} router
 * @param {any} ctx
 */
export function registerAuditRoutes(router, ctx) {
  const getAudit = () => ctx.storage?.audit

  router.get(
    '/v2/audit',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const limit = parseIntParam(reqCtx.query.get('limit'), 100, { min: 1, max: 1000 })
      const offset = parseIntParam(reqCtx.query.get('offset'), 0, { min: 0, max: 1_000_000 })
      const category = reqCtx.query.get('category') ?? undefined
      const resourceId = reqCtx.query.get('resourceId') ?? reqCtx.query.get('resource_id') ?? undefined
      const outcome = reqCtx.query.get('outcome') ?? undefined
      const action = reqCtx.query.get('action') ?? undefined
      const actor = reqCtx.query.get('actor') ?? undefined

      const filter = {
        limit,
        offset,
        ...(category ? { category } : {}),
        ...(resourceId ? { resourceId } : {}),
        ...(outcome ? { outcome } : {}),
        ...(action ? { action } : {}),
        ...(actor ? { actor } : {}),
      }

      const audit = getAudit()
      const queryFn = audit?.query ?? audit?.list
      const queried = await queryFn(filter)
      if (Array.isArray(queried)) {
        return {
          items: queried,
          total: queried.length,
          limit,
          offset,
        }
      }
      return {
        items: Array.isArray(queried?.items) ? queried.items : [],
        total: Number(queried?.total ?? queried?.items?.length ?? 0),
        limit: Number(queried?.limit ?? limit),
        offset: Number(queried?.offset ?? offset),
      }
    },
  )

  router.get(
    '/v2/audit/verify',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const fromSeqRaw = reqCtx.query.get('fromSeq')
      const limitRaw = reqCtx.query.get('limit')
      const opts = {}
      if (fromSeqRaw !== null && fromSeqRaw !== '') {
        opts.fromSeq = parseIntParam(fromSeqRaw, 1, { min: 0, max: Number.MAX_SAFE_INTEGER })
      }
      if (limitRaw !== null && limitRaw !== '') {
        opts.limit = parseIntParam(limitRaw, 10_000, { min: 1, max: 1_000_000 })
      }
      return await getAudit().verifyChain(opts)
    },
  )

  router.post(
    '/v2/audit/anchor',
    {
      scope: 'control',
      isWrite: true,
      allowDuringEmergencyStop: true,
      allowEmptyBody: true,
    },
    async (reqCtx) => {
      const audit = getAudit()
      const anchor = await audit.flushAnchor()
      const snapshot = await audit.exportAnchorSnapshot()

      ctx.recordAudit?.({
        category: 'audit',
        action: 'audit.anchor_export',
        resourceType: 'audit_anchor',
        resourceId: anchor?.id ?? null,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
      })

      return {
        anchor,
        snapshot,
      }
    },
  )
}
