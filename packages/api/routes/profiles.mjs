/**
 * Spectra v2 Profiles CRUD, Recycle Bin, Batch & Import/Export Routes.
 * - Strictly validates inputs via packages/core/schema.mjs.
 * - Never leaks plaintext proxy/credential passwords in responses.
 * - Maps missing profiles precisely to 404 NOT_FOUND (fixes N13).
 * - Persists Idempotency-Key results in SQLite with 409 CONFLICT on payload mismatch.
 * - Emits audit records and lightweight eventBus notifications on every write.
 */

import { ForbiddenError, NotFoundError, ValidationError } from '../../core/errors.mjs'
import { s } from '../../core/schema.mjs'

const EIGHT_MIB = 8 * 1024 * 1024

const proxySchema = s.object(
  {
    type: s.enum(['direct', 'http', 'https', 'socks5']).optional(),
    protocol: s.enum(['direct', 'http', 'https', 'socks5']).optional(),
    host: s.string().max(255).optional(),
    port: s.integer().min(0).max(65535).optional(),
    username: s.string().max(1000).optional(),
    password: s.string().max(1000).optional(),
    clearAuth: s.boolean().optional(),
    country: s.string().max(16).optional(),
  },
  { strict: false },
)

const fingerprintSchema = s.object(
  {
    seed: s.integer().min(0).max(4294967295).optional(),
    platform: s.enum(['macos', 'windows', 'linux']).optional(),
    hardwareProfileId: s.string().max(80).optional(),
    brand: s.enum(['Chrome', 'Edge', 'Chromium']).optional(),
    brandVersion: s.string().max(40).optional(),
    language: s.string().max(100).optional(),
    acceptLanguages: s.string().max(200).optional(),
    timezone: s.string().max(100).optional(),
    networkIdentityMode: s.enum(['proxy', 'manual']).optional(),
    proxyExitPolicy: s.enum(['block', 'warn']).optional(),
    webrtcPolicy: s.enum(['proxy_only', 'public_only', 'default']).optional(),
  },
  { strict: false },
)

const profileInputShape = {
  name: s.string().trim().min(1).max(120).optional(),
  note: s.string().max(2000).optional(),
  group: s.string().max(60).optional(),
  groupName: s.string().max(60).optional(),
  tags: s.array(s.string().max(40)).max(30).optional(),
  favorite: s.boolean().optional(),
  color: s.string().max(32).optional(),
  startUrls: s.array(s.string().max(2048)).max(50).optional(),
  kernelVersion: s.string().max(64).optional(),
  kernelId: s.string().max(128).optional(),
  extensionIds: s.array(s.string().max(128)).max(50).optional(),
  proxy: proxySchema.optional(),
  fingerprint: fingerprintSchema.optional(),
  window: s.record(s.any()).optional(),
  metadata: s.record(s.any()).optional(),
}

const createProfileSchema = s.object(profileInputShape)

const updateProfileSchema = s.object({
  ...profileInputShape,
})

const createProfilesBatchSchema = s.object({
  profiles: s.array(createProfileSchema).min(1).max(100),
})

const exportProfilesSchema = s.object({
  profileIds: s.array(s.string().min(1).max(128)).max(1000).optional(),
  includeDeleted: s.boolean().optional(),
  includeSecrets: s.boolean().optional(),
})

const importProfilesSchema = s.object(
  {
    schemaVersion: s.integer().min(1).max(10).optional(),
    version: s.integer().min(1).max(10).optional(),
    exportedAt: s.string().max(64).optional(),
    format: s.string().max(64).optional(),
    profiles: s.array(s.any()).min(1).max(1000),
    conflictStrategy: s.enum(['skip', 'rename', 'overwrite']).optional(),
  },
  { strict: false },
)

/**
 * Strip plaintext credentials from a profile object before sending over API.
 * @param {any} profile
 */
export function sanitizeProfile(profile) {
  if (!profile || typeof profile !== 'object') return profile
  const cloned = { ...profile }
  delete cloned.password
  delete cloned.proxyPassword
  delete cloned.proxy_password
  delete cloned.passwordEnc
  delete cloned.password_enc
  delete cloned.secretCiphertext

  if (cloned.proxy && typeof cloned.proxy === 'object') {
    const proxy = { ...cloned.proxy }
    const hasPassword = Boolean(
      proxy.hasPassword ||
        proxy.password ||
        proxy.passwordSecretId ||
        proxy.password_secret_id ||
        proxy.encryptedPassword,
    )
    delete proxy.password
    delete proxy.encryptedPassword
    delete proxy.ciphertext
    proxy.hasPassword = hasPassword
    cloned.proxy = proxy
  }

  return cloned
}

function parseBoolParam(raw) {
  if (raw === null || raw === undefined || raw === '') return undefined
  const lowered = String(raw).trim().toLowerCase()
  if (lowered === 'true' || lowered === '1') return true
  if (lowered === 'false' || lowered === '0') return false
  return undefined
}

function parseIntParam(raw, fallback, { min = 0, max = 1000 } = {}) {
  if (raw === null || raw === undefined || raw === '') return fallback
  const n = Number(raw)
  if (!Number.isInteger(n)) {
    throw new ValidationError(`Invalid integer query parameter: ${raw}`)
  }
  return Math.max(min, Math.min(max, n))
}

function normalizeListResult(result, { limit, offset }) {
  if (Array.isArray(result)) {
    return {
      items: result.map(sanitizeProfile),
      total: result.length,
      limit,
      offset,
    }
  }
  const rawItems = Array.isArray(result?.items) ? result.items : []
  return {
    items: rawItems.map(sanitizeProfile),
    total: Number(result?.total ?? rawItems.length),
    limit: Number(result?.limit ?? limit),
    offset: Number(result?.offset ?? offset),
  }
}

/**
 * @param {any} router
 * @param {any} ctx
 */
export function registerProfilesRoutes(router, ctx) {
  const getRepo = () => ctx.storage?.repos?.profiles ?? ctx.storage?.profiles

  router.get(
    '/v2/profiles',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const limit = parseIntParam(reqCtx.query.get('limit'), 50, { min: 1, max: 500 })
      const offset = parseIntParam(reqCtx.query.get('offset'), 0, { min: 0, max: 100_000 })
      const group = reqCtx.query.get('group') ?? reqCtx.query.get('groupName') ?? undefined
      const tag = reqCtx.query.get('tag') ?? undefined
      const q = reqCtx.query.get('q') ?? reqCtx.query.get('search') ?? undefined
      const favorite = parseBoolParam(reqCtx.query.get('favorite'))
      const includeDeleted = parseBoolParam(reqCtx.query.get('includeDeleted')) ?? false

      const filter = {
        limit,
        offset,
        ...(group ? { group, groupName: group } : {}),
        ...(tag ? { tag } : {}),
        ...(q ? { q, search: q } : {}),
        ...(favorite !== undefined ? { favorite } : {}),
        includeDeleted,
      }

      const listed = await getRepo().list(filter)
      return normalizeListResult(listed, { limit, offset })
    },
  )

  router.post(
    '/v2/profiles',
    {
      scope: 'write',
      isWrite: true,
      idempotent: true,
      bodySchema: createProfileSchema,
    },
    async (reqCtx) => {
      const created = await getRepo().create(reqCtx.body)
      const sanitized = sanitizeProfile(created)

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.create',
        resourceType: 'profile',
        resourceId: sanitized?.id ?? null,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
        details: {
          name: sanitized?.name ?? null,
          group: sanitized?.group ?? sanitized?.groupName ?? null,
        },
      })

      ctx.eventBus?.emit('profiles.created', {
        profileId: sanitized?.id ?? null,
        name: sanitized?.name ?? null,
        group: sanitized?.group ?? sanitized?.groupName ?? null,
      })

      reqCtx.setStatus(201)
      return sanitized
    },
  )

  router.post(
    '/v2/profiles/batch',
    {
      scope: 'write',
      isWrite: true,
      idempotent: true,
      bodySchema: createProfilesBatchSchema,
    },
    async (reqCtx) => {
      const profilesInput = reqCtx.body.profiles
      if (!Array.isArray(profilesInput) || profilesInput.length === 0 || profilesInput.length > 100) {
        throw new ValidationError('Batch size must be between 1 and 100 profiles')
      }

      const createdList = await getRepo().createBatch(profilesInput)
      const items = (Array.isArray(createdList) ? createdList : (createdList?.items ?? [])).map(
        sanitizeProfile,
      )

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.create_batch',
        resourceType: 'profile',
        resourceId: null,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
        details: {
          count: items.length,
        },
      })

      ctx.eventBus?.emit('profiles.batch_created', {
        count: items.length,
        profileIds: items.map((item) => item?.id).filter(Boolean),
      })

      reqCtx.setStatus(201)
      return {
        items,
        count: items.length,
      }
    },
  )

  router.post(
    '/v2/profiles/export',
    {
      scope: 'write',
      isWrite: true,
      maxBodyBytes: EIGHT_MIB,
      bodySchema: exportProfilesSchema,
      allowEmptyBody: true,
    },
    async (reqCtx) => {
      const opts = reqCtx.body ?? {}
      if (opts.includeSecrets && !reqCtx.auth.isControl) {
        throw new ForbiddenError('Exporting secrets requires control scope')
      }

      const bundle = await getRepo().exportBundle(Array.isArray(opts.profileIds) ? opts.profileIds : null)

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.export',
        resourceType: 'profile',
        resourceId: null,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
        details: {
          count: Array.isArray(bundle?.profiles) ? bundle.profiles.length : 0,
          includeSecrets: Boolean(opts.includeSecrets),
        },
      })

      ctx.eventBus?.emit('profiles.exported', {
        count: Array.isArray(bundle?.profiles) ? bundle.profiles.length : 0,
      })

      return bundle
    },
  )

  router.post(
    '/v2/profiles/import',
    {
      scope: 'write',
      isWrite: true,
      maxBodyBytes: EIGHT_MIB,
      bodySchema: importProfilesSchema,
    },
    async (reqCtx) => {
      const result = await getRepo().importBundle(reqCtx.body)

      const importedCount = Number(
        result?.importedCount ??
          result?.created ??
          result?.imported ??
          (Array.isArray(result?.profiles)
            ? result.profiles.length
            : Array.isArray(result?.items)
              ? result.items.length
              : 0),
      )

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.import',
        resourceType: 'profile',
        resourceId: null,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
        details: {
          importedCount,
        },
      })

      ctx.eventBus?.emit('profiles.imported', {
        importedCount,
      })

      reqCtx.setStatus(201)
      if (Array.isArray(result?.profiles)) {
        return {
          ...result,
          importedCount,
          profiles: result.profiles.map(sanitizeProfile),
        }
      }
      if (Array.isArray(result?.items)) {
        return {
          ...result,
          importedCount,
          items: result.items.map(sanitizeProfile),
        }
      }
      return { ...result, importedCount }
    },
  )

  router.get(
    '/v2/profiles/:id',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const profile = await getRepo().get(reqCtx.params.id)
      if (!profile) {
        throw new NotFoundError(`Profile not found: ${reqCtx.params.id}`)
      }
      return sanitizeProfile(profile)
    },
  )

  router.patch(
    '/v2/profiles/:id',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: updateProfileSchema,
    },
    async (reqCtx) => {
      const updated = await getRepo().update(reqCtx.params.id, reqCtx.body)
      if (!updated) {
        throw new NotFoundError(`Profile not found: ${reqCtx.params.id}`)
      }
      const sanitized = sanitizeProfile(updated)

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.update',
        resourceType: 'profile',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
        details: {
          fields: Object.keys(reqCtx.body ?? {}).filter((k) => k !== 'proxy'),
        },
      })

      ctx.eventBus?.emit('profiles.updated', {
        profileId: reqCtx.params.id,
      })

      return sanitized
    },
  )

  router.delete(
    '/v2/profiles/:id',
    {
      scope: 'write',
      isWrite: true,
    },
    async (reqCtx) => {
      const result = await getRepo().softDelete(reqCtx.params.id)
      if (result === false || result === null || result === undefined) {
        throw new NotFoundError(`Profile not found: ${reqCtx.params.id}`)
      }

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.soft_delete',
        resourceType: 'profile',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
      })

      ctx.eventBus?.emit('profiles.deleted', {
        profileId: reqCtx.params.id,
        soft: true,
      })

      return {
        id: reqCtx.params.id,
        deleted: true,
        soft: true,
      }
    },
  )

  router.post(
    '/v2/profiles/:id/restore',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
    },
    async (reqCtx) => {
      const restored = await getRepo().restore(reqCtx.params.id)
      if (restored === false || restored === null || restored === undefined) {
        throw new NotFoundError(`Profile not found: ${reqCtx.params.id}`)
      }

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.restore',
        resourceType: 'profile',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
      })

      ctx.eventBus?.emit('profiles.restored', {
        profileId: reqCtx.params.id,
      })

      return typeof restored === 'object'
        ? sanitizeProfile(restored)
        : { id: reqCtx.params.id, restored: true }
    },
  )

  router.delete(
    '/v2/profiles/:id/purge',
    {
      scope: 'write',
      isWrite: true,
    },
    async (reqCtx) => {
      const purged = await getRepo().purge(reqCtx.params.id)
      if (purged === false || purged === null || purged === undefined) {
        throw new NotFoundError(`Profile not found: ${reqCtx.params.id}`)
      }

      ctx.recordAudit?.({
        category: 'profile',
        action: 'profile.purge',
        resourceType: 'profile',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
      })

      ctx.eventBus?.emit('profiles.purged', {
        profileId: reqCtx.params.id,
      })

      return {
        id: reqCtx.params.id,
        purged: true,
      }
    },
  )
}
