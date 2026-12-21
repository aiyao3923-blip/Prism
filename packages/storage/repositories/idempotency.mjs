// 持久化幂等键仓库（防重放与参数冲突检测）
import { ConflictError, ValidationError } from '../../core/errors.mjs'
import { withTransaction } from '../db.mjs'

function mapIdempotencyRow(row) {
  let response = null
  try {
    response = JSON.parse(String(row.response_json))
  } catch {
    response = null
  }
  return {
    scope: String(row.scope),
    idempotencyKey: String(row.idempotency_key),
    requestHash: String(row.request_hash),
    statusCode: Number(row.status_code),
    response,
    createdAt: String(row.created_at),
    expiresAt: String(row.expires_at),
  }
}

/**
 * @param {{ db: import('node:sqlite').DatabaseSync }} deps
 */
export function createIdempotencyRepository({ db }) {
  const selectStmt = db.prepare('SELECT * FROM idempotency_keys WHERE scope = ? AND idempotency_key = ?')

  return {
    get(scope, key, { nowIso = new Date().toISOString() } = {}) {
      const row = /** @type {Record<string, unknown> | undefined} */ (selectStmt.get(scope, key))
      if (!row) return null
      if (String(row.expires_at) <= nowIso) {
        db.prepare('DELETE FROM idempotency_keys WHERE scope = ? AND idempotency_key = ?').run(scope, key)
        return null
      }
      return mapIdempotencyRow(row)
    },

    save({
      scope,
      key,
      requestHash,
      statusCode,
      response,
      ttlMs = 86_400_000,
      nowIso = new Date().toISOString(),
    }) {
      if (!scope || !key || !requestHash) {
        throw new ValidationError('幂等键缺少必填字段 (scope / key / requestHash)')
      }
      return withTransaction(db, () => {
        const existing = /** @type {Record<string, unknown> | undefined} */ (selectStmt.get(scope, key))
        if (existing && String(existing.expires_at) > nowIso) {
          if (String(existing.request_hash) !== String(requestHash)) {
            throw new ConflictError('相同 Idempotency-Key 携带了不同的请求体摘要', {
              details: { reasonCode: 'IDEMPOTENCY_CONFLICT' },
            })
          }
          return { replayed: true, record: mapIdempotencyRow(existing) }
        }

        const expiresAt = new Date(
          Date.parse(nowIso) + Math.max(1000, Number(ttlMs) || 86_400_000),
        ).toISOString()
        db.prepare(`
          INSERT OR REPLACE INTO idempotency_keys (
            scope, idempotency_key, request_hash, status_code, response_json, created_at, expires_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(
          scope,
          key,
          requestHash,
          Number(statusCode),
          JSON.stringify(response ?? null),
          nowIso,
          expiresAt,
        )

        return { replayed: false, record: mapIdempotencyRow(selectStmt.get(scope, key)) }
      })
    },

    purgeExpired(nowIso = new Date().toISOString()) {
      const info = db.prepare('DELETE FROM idempotency_keys WHERE expires_at <= ?').run(nowIso)
      return { purged: Number(info.changes) }
    },
  }
}
