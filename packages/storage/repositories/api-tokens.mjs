// API 访问令牌仓库（数据库仅存 SHA-256 不可逆摘要，绝不存储明文 Token）
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { NotFoundError, ValidationError } from '../../core/errors.mjs'

export function hashApiToken(rawToken) {
  if (typeof rawToken !== 'string' || !rawToken) {
    throw new ValidationError('Token 必须是非空字符串')
  }
  return createHash('sha256').update(rawToken, 'utf8').digest('hex')
}

function parseJsonSafe(raw, fallback) {
  try {
    return JSON.parse(String(raw ?? ''))
  } catch {
    return fallback
  }
}

function mapTokenRow(row) {
  return {
    id: String(row.id),
    name: String(row.name),
    scope: String(row.scope),
    capabilities: parseJsonSafe(row.capabilities_json, []),
    allowedProfiles: parseJsonSafe(row.allowed_profiles_json, ['*']),
    rateLimitPerMin: Number(row.rate_limit_per_min),
    revokedAt: row.revoked_at ? String(row.revoked_at) : null,
    expiresAt: row.expires_at ? String(row.expires_at) : null,
    lastUsedAt: row.last_used_at ? String(row.last_used_at) : null,
    createdAt: String(row.created_at),
  }
}

/**
 * @param {{ db: import('node:sqlite').DatabaseSync }} deps
 */
export function createApiTokensRepository({ db }) {
  const selectByIdStmt = db.prepare('SELECT * FROM api_tokens WHERE id = ?')
  const selectByHashStmt = db.prepare('SELECT * FROM api_tokens WHERE token_hash = ?')

  return {
    /**
     * 签发新 API 令牌：仅在创建瞬间返回一次明文 token，数据库仅存 SHA-256 摘要。
     */
    create({
      id = randomUUID(),
      name,
      scope = 'control',
      capabilities = ['read'],
      allowedProfiles = ['*'],
      rateLimitPerMin = 120,
      expiresAt = null,
      rawToken = null,
    }) {
      if (typeof name !== 'string' || !name.trim()) {
        throw new ValidationError('API 令牌缺少名称 name')
      }
      const token = rawToken || `spv2_${randomBytes(32).toString('base64url')}`
      const tokenHash = hashApiToken(token)
      const nowIso = new Date().toISOString()

      db.prepare(`
        INSERT INTO api_tokens (
          id, name, token_hash, scope, capabilities_json, allowed_profiles_json,
          rate_limit_per_min, revoked_at, expires_at, last_used_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?)
      `).run(
        id,
        name.trim(),
        tokenHash,
        String(scope),
        JSON.stringify(Array.isArray(capabilities) ? capabilities : []),
        JSON.stringify(Array.isArray(allowedProfiles) ? allowedProfiles : ['*']),
        Math.max(1, Number(rateLimitPerMin) || 120),
        expiresAt,
        nowIso,
      )

      return {
        token,
        record: mapTokenRow(selectByIdStmt.get(id)),
      }
    },

    /**
     * 校验明文令牌（按 SHA-256 摘要查找，过滤已吊销与已过期令牌）。
     */
    verify(rawToken, { nowIso = new Date().toISOString(), touchLastUsed = true } = {}) {
      if (typeof rawToken !== 'string' || !rawToken.trim()) return null
      const tokenHash = hashApiToken(rawToken.trim())
      const row = /** @type {Record<string, unknown> | undefined} */ (selectByHashStmt.get(tokenHash))
      if (!row) return null
      if (row.revoked_at) return null
      if (row.expires_at && String(row.expires_at) <= nowIso) return null

      if (touchLastUsed) {
        db.prepare('UPDATE api_tokens SET last_used_at = ? WHERE id = ?').run(nowIso, String(row.id))
        return mapTokenRow({ ...row, last_used_at: nowIso })
      }
      return mapTokenRow(row)
    },

    list({ includeRevoked = false } = {}) {
      const rows = includeRevoked
        ? db.prepare('SELECT * FROM api_tokens ORDER BY created_at DESC').all()
        : db.prepare('SELECT * FROM api_tokens WHERE revoked_at IS NULL ORDER BY created_at DESC').all()
      return rows.map(mapTokenRow)
    },

    get(id) {
      const row = selectByIdStmt.get(id)
      if (!row) throw new NotFoundError(`API 令牌不存在: ${id}`)
      return mapTokenRow(row)
    },

    revoke(id, { nowIso = new Date().toISOString() } = {}) {
      const info = db
        .prepare('UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
        .run(nowIso, id)
      if (Number(info.changes) === 0) {
        const exists = selectByIdStmt.get(id)
        if (!exists) throw new NotFoundError(`API 令牌不存在: ${id}`)
      }
      return mapTokenRow(selectByIdStmt.get(id))
    },

    delete(id) {
      const info = db.prepare('DELETE FROM api_tokens WHERE id = ?').run(id)
      if (Number(info.changes) === 0) throw new NotFoundError(`API 令牌不存在: ${id}`)
      return { deleted: true, id }
    },
  }
}
