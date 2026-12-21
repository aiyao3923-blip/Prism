// 扩展注册表与环境关联仓库
import { randomUUID } from 'node:crypto'
import { NotFoundError, ValidationError } from '../../core/errors.mjs'
import { withTransaction } from '../db.mjs'

function mapExtensionRow(row) {
  return {
    id: String(row.id),
    name: String(row.name),
    version: String(row.version ?? ''),
    manifestVersion: Number(row.manifest_version ?? 3),
    sourcePath: String(row.source_path),
    checksum: row.checksum ? String(row.checksum) : null,
    enabledGlobal: Number(row.enabled_global) === 1,
    addedAt: String(row.added_at),
    updatedAt: String(row.updated_at),
  }
}

/**
 * @param {{ db: import('node:sqlite').DatabaseSync }} deps
 */
export function createExtensionsRepository({ db }) {
  const selectByIdStmt = db.prepare('SELECT * FROM extensions WHERE id = ?')

  return {
    list({ enabledGlobal = undefined } = {}) {
      const rows =
        typeof enabledGlobal === 'boolean'
          ? db
              .prepare('SELECT * FROM extensions WHERE enabled_global = ? ORDER BY added_at ASC')
              .all(enabledGlobal ? 1 : 0)
          : db.prepare('SELECT * FROM extensions ORDER BY added_at ASC').all()
      return rows.map(mapExtensionRow)
    },

    get(id) {
      const row = selectByIdStmt.get(id)
      if (!row) throw new NotFoundError(`扩展不存在: ${id}`)
      return mapExtensionRow(row)
    },

    findBySourcePath(sourcePath) {
      const row = db
        .prepare('SELECT * FROM extensions WHERE LOWER(source_path) = LOWER(?) LIMIT 1')
        .get(String(sourcePath))
      return row ? mapExtensionRow(row) : null
    },

    create(input) {
      if (!input || typeof input !== 'object') {
        throw new ValidationError('扩展参数必须是对象')
      }
      const sourcePath = String(input.sourcePath ?? '').trim()
      if (!sourcePath) {
        throw new ValidationError('扩展缺少 sourcePath')
      }
      const id = input.id?.trim() || randomUUID()
      const name = String(input.name ?? '').trim() || id
      const nowIso = new Date().toISOString()

      db.prepare(`
        INSERT INTO extensions (
          id, name, version, manifest_version, source_path, checksum, enabled_global, added_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        name,
        String(input.version ?? ''),
        Number.isInteger(input.manifestVersion) ? input.manifestVersion : 3,
        sourcePath,
        input.checksum ? String(input.checksum) : null,
        input.enabledGlobal ? 1 : 0,
        nowIso,
        nowIso,
      )
      return mapExtensionRow(selectByIdStmt.get(id))
    },

    update(id, patch = {}) {
      const current = /** @type {Record<string, unknown> | undefined} */ (selectByIdStmt.get(id))
      if (!current) throw new NotFoundError(`扩展不存在: ${id}`)
      const nowIso = new Date().toISOString()
      db.prepare(`
        UPDATE extensions SET
          name = ?, version = ?, manifest_version = ?, source_path = ?,
          checksum = ?, enabled_global = ?, updated_at = ?
        WHERE id = ?
      `).run(
        patch.name !== undefined ? String(patch.name).trim() || String(current.name) : String(current.name),
        patch.version !== undefined ? String(patch.version) : String(current.version),
        patch.manifestVersion !== undefined
          ? Number(patch.manifestVersion)
          : Number(current.manifest_version),
        patch.sourcePath !== undefined ? String(patch.sourcePath) : String(current.source_path),
        patch.checksum !== undefined
          ? patch.checksum
            ? String(patch.checksum)
            : null
          : current.checksum == null
            ? null
            : String(current.checksum),
        patch.enabledGlobal !== undefined ? (patch.enabledGlobal ? 1 : 0) : Number(current.enabled_global),
        nowIso,
        id,
      )
      return mapExtensionRow(selectByIdStmt.get(id))
    },

    remove(id) {
      const info = db.prepare('DELETE FROM extensions WHERE id = ?').run(id)
      if (Number(info.changes) === 0) throw new NotFoundError(`扩展不存在: ${id}`)
      return { removed: true, id }
    },

    listForProfile(profileId) {
      return db
        .prepare(`
          SELECT e.* FROM extensions e
          INNER JOIN profile_extensions pe ON pe.extension_id = e.id
          WHERE pe.profile_id = ?
          ORDER BY pe.created_at ASC
        `)
        .all(profileId)
        .map(mapExtensionRow)
    },

    setForProfile(profileId, extensionIds) {
      if (!Array.isArray(extensionIds)) {
        throw new ValidationError('extensionIds 必须是数组')
      }
      return withTransaction(db, () => {
        const nowIso = new Date().toISOString()
        db.prepare('DELETE FROM profile_extensions WHERE profile_id = ?').run(profileId)
        const stmt = db.prepare(
          'INSERT OR IGNORE INTO profile_extensions (profile_id, extension_id, created_at) VALUES (?, ?, ?)',
        )
        for (const extId of new Set(extensionIds.map((e) => String(e).trim()).filter(Boolean))) {
          stmt.run(profileId, extId, nowIso)
        }
        return this.listForProfile(profileId)
      })
    },
  }
}
