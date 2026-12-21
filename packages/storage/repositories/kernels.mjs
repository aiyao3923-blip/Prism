// 浏览器内核注册表仓库（支持多内核并行、原子默认切换与引用保护）
import { randomUUID } from 'node:crypto'
import { ConflictError, NotFoundError, ValidationError } from '../../core/errors.mjs'
import { withTransaction } from '../db.mjs'

function mapKernelRow(row) {
  return {
    id: String(row.id),
    kind: String(row.kind),
    version: String(row.version),
    majorVersion: Number(row.major_version),
    channel: String(row.channel),
    installPath: String(row.install_path),
    executablePath: String(row.executable_path),
    sha256: row.sha256 ? String(row.sha256) : null,
    sourceUrl: row.source_url ? String(row.source_url) : null,
    status: String(row.status),
    isDefault: Number(row.is_default) === 1,
    installedAt: String(row.installed_at),
    updatedAt: String(row.updated_at),
  }
}

/**
 * @param {{ db: import('node:sqlite').DatabaseSync }} deps
 */
export function createKernelsRepository({ db }) {
  const selectByIdStmt = db.prepare('SELECT * FROM kernels WHERE id = ?')

  return {
    list({ status = null, kind = null } = {}) {
      const clauses = []
      const params = []
      if (status) {
        clauses.push('status = ?')
        params.push(status)
      }
      if (kind) {
        clauses.push('kind = ?')
        params.push(kind)
      }
      const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : ''
      return db
        .prepare(
          `SELECT * FROM kernels ${whereSql} ORDER BY is_default DESC, major_version DESC, installed_at DESC`,
        )
        .all(...params)
        .map(mapKernelRow)
    },

    get(id) {
      const row = selectByIdStmt.get(id)
      if (!row) throw new NotFoundError(`内核不存在: ${id}`)
      return mapKernelRow(row)
    },

    getDefault() {
      const row = db
        .prepare('SELECT * FROM kernels WHERE is_default = 1 ORDER BY updated_at DESC LIMIT 1')
        .get()
      return row ? mapKernelRow(row) : null
    },

    upsert(input) {
      if (!input || typeof input !== 'object') {
        throw new ValidationError('内核参数必须是对象')
      }
      if (!input.kind || !input.version || !input.installPath || !input.executablePath) {
        throw new ValidationError('内核缺少必填字段 (kind / version / installPath / executablePath)')
      }
      const id = input.id?.trim() || randomUUID()
      const nowIso = new Date().toISOString()
      const majorVersion =
        Number.isInteger(input.majorVersion) && input.majorVersion > 0
          ? input.majorVersion
          : Number.parseInt(String(input.version).split('.')[0], 10) || 0
      const isDefault = input.isDefault ? 1 : 0

      return withTransaction(db, () => {
        const existing = /** @type {Record<string, unknown> | undefined} */ (selectByIdStmt.get(id))
        if (isDefault === 1) {
          db.prepare('UPDATE kernels SET is_default = 0, updated_at = ? WHERE is_default = 1').run(nowIso)
        }
        db.prepare(`
          INSERT INTO kernels (
            id, kind, version, major_version, channel, install_path, executable_path,
            sha256, source_url, status, is_default, installed_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            kind = excluded.kind,
            version = excluded.version,
            major_version = excluded.major_version,
            channel = excluded.channel,
            install_path = excluded.install_path,
            executable_path = excluded.executable_path,
            sha256 = excluded.sha256,
            source_url = excluded.source_url,
            status = excluded.status,
            is_default = excluded.is_default,
            updated_at = excluded.updated_at
        `).run(
          id,
          String(input.kind),
          String(input.version),
          majorVersion,
          String(input.channel ?? 'stable'),
          String(input.installPath),
          String(input.executablePath),
          input.sha256 ? String(input.sha256) : null,
          input.sourceUrl ? String(input.sourceUrl) : null,
          String(input.status ?? 'ready'),
          isDefault,
          existing ? String(existing.installed_at) : String(input.installedAt ?? nowIso),
          nowIso,
        )
        return mapKernelRow(selectByIdStmt.get(id))
      })
    },

    setDefault(id) {
      return withTransaction(db, () => {
        const existing = selectByIdStmt.get(id)
        if (!existing) throw new NotFoundError(`内核不存在: ${id}`)
        const nowIso = new Date().toISOString()
        db.prepare('UPDATE kernels SET is_default = 0, updated_at = ? WHERE is_default = 1').run(nowIso)
        db.prepare('UPDATE kernels SET is_default = 1, updated_at = ? WHERE id = ?').run(nowIso, id)
        return mapKernelRow(selectByIdStmt.get(id))
      })
    },

    updateStatus(id, status) {
      const nowIso = new Date().toISOString()
      const info = db
        .prepare('UPDATE kernels SET status = ?, updated_at = ? WHERE id = ?')
        .run(String(status), nowIso, id)
      if (Number(info.changes) === 0) throw new NotFoundError(`内核不存在: ${id}`)
      return mapKernelRow(selectByIdStmt.get(id))
    },

    remove(id, { force = false } = {}) {
      return withTransaction(db, () => {
        const existing = selectByIdStmt.get(id)
        if (!existing) throw new NotFoundError(`内核不存在: ${id}`)
        if (!force) {
          const refRow = /** @type {{ cnt: number }} */ (
            db
              .prepare('SELECT COUNT(*) AS cnt FROM profiles WHERE kernel_id = ? AND deleted_at IS NULL')
              .get(id)
          )
          if (Number(refRow?.cnt ?? 0) > 0) {
            throw new ConflictError(`内核 ${id} 正被 ${refRow.cnt} 个环境引用，请先解绑或使用 force=true`, {
              details: { reasonCode: 'KERNEL_IN_USE', refCount: Number(refRow.cnt) },
            })
          }
        }
        db.prepare('DELETE FROM kernels WHERE id = ?').run(id)
        return { removed: true, id }
      })
    },
  }
}
