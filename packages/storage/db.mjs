// Spectra v2 统一 SQLite WAL 数据面底座（零第三方依赖，基于 Node >=22.13 原生 node:sqlite）
import { createHash } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ConflictError, ValidationError } from '../core/errors.mjs'

const VALID_SYNC_MODES = new Set(['NORMAL', 'FULL'])
const VALID_CHECKPOINT_MODES = new Set(['PASSIVE', 'FULL', 'RESTART', 'TRUNCATE'])

/** @type {WeakMap<DatabaseSync, number>} */
const txDepthMap = new WeakMap()

/**
 * 打开或创建 SQLite 数据库并初始化标准 WAL / 安全 PRAGMA。
 * @param {string} dbPath 数据库路径或 ':memory:'
 * @param {{ synchronous?: 'NORMAL' | 'FULL' }} [options]
 * @returns {DatabaseSync}
 */
export function openDatabase(dbPath, { synchronous = 'NORMAL' } = {}) {
  if (typeof dbPath !== 'string' || !dbPath.trim()) {
    throw new ValidationError('dbPath 必须是非空字符串')
  }
  const syncMode = String(synchronous).toUpperCase()
  if (!VALID_SYNC_MODES.has(syncMode)) {
    throw new ValidationError(`非法 synchronous 模式: ${synchronous}，仅允许 NORMAL 或 FULL`)
  }
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true })
  }

  const db = new DatabaseSync(dbPath)
  db.exec('PRAGMA journal_mode = WAL;')
  db.exec(`PRAGMA synchronous = ${syncMode};`)
  db.exec('PRAGMA foreign_keys = ON;')
  db.exec('PRAGMA busy_timeout = 5000;')
  db.exec('PRAGMA temp_store = MEMORY;')
  db.exec('PRAGMA cache_size = -16000;')
  db.exec('PRAGMA wal_autocheckpoint = 1000;')
  db.exec('PRAGMA mmap_size = 0;')
  return db
}

/**
 * 在显式写事务中执行同步函数。
 * 顶层使用 BEGIN IMMEDIATE，重入调用自动降级为 SAVEPOINT 避免嵌套事务报错。
 * @template T
 * @param {DatabaseSync} db
 * @param {(db: DatabaseSync) => T} fn
 * @returns {T}
 */
export function withTransaction(db, fn) {
  const depth = txDepthMap.get(db) ?? 0
  if (depth === 0) {
    db.exec('BEGIN IMMEDIATE')
    txDepthMap.set(db, 1)
    try {
      const result = fn(db)
      db.exec('COMMIT')
      return result
    } catch (error) {
      try {
        db.exec('ROLLBACK')
      } catch {
        // 事务可能已由 SQLite 自动回滚
      }
      throw error
    } finally {
      txDepthMap.delete(db)
    }
  }

  const savepoint = `sp_spectra_${depth}`
  db.exec(`SAVEPOINT ${savepoint}`)
  txDepthMap.set(db, depth + 1)
  try {
    const result = fn(db)
    db.exec(`RELEASE SAVEPOINT ${savepoint}`)
    return result
  } catch (error) {
    try {
      db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}`)
      db.exec(`RELEASE SAVEPOINT ${savepoint}`)
    } catch {
      // 忽略回滚时的级联状态错误
    }
    throw error
  } finally {
    txDepthMap.set(db, depth)
  }
}

/**
 * 执行 WAL Checkpoint。
 * @param {DatabaseSync} db
 * @param {'PASSIVE' | 'FULL' | 'RESTART' | 'TRUNCATE'} [mode]
 * @returns {{ busy: number, log: number, checkpointed: number }}
 */
export function checkpoint(db, mode = 'PASSIVE') {
  const normalized = String(mode).toUpperCase()
  if (!VALID_CHECKPOINT_MODES.has(normalized)) {
    throw new ValidationError(`非法 wal_checkpoint 模式: ${mode}`)
  }
  const row = /** @type {Record<string, unknown> | undefined} */ (
    db.prepare(`PRAGMA wal_checkpoint(${normalized})`).get()
  )
  return {
    busy: Number(row?.busy ?? 0),
    log: Number(row?.log ?? 0),
    checkpointed: Number(row?.checkpointed ?? 0),
  }
}

/**
 * 按版本号顺序执行数据库迁移，并对已应用的迁移校验 SHA-256 摘要防篡改。
 * @param {DatabaseSync} db
 * @param {Array<{ version: number, name: string, sql: string }>} migrations
 * @returns {{ applied: Array<{ version: number, name: string, checksum: string }>, skipped: number[] }}
 */
export function runMigrations(db, migrations) {
  if (!Array.isArray(migrations)) {
    throw new ValidationError('migrations 必须是数组')
  }

  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      checksum TEXT NOT NULL,
      applied_at TEXT NOT NULL
    ) STRICT;
  `)

  const ordered = [...migrations].sort((a, b) => a.version - b.version)
  const selectStmt = db.prepare(
    'SELECT version, name, checksum, applied_at FROM schema_migrations WHERE version = ?',
  )
  const insertStmt = db.prepare(
    'INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)',
  )

  const applied = []
  const skipped = []

  for (const migration of ordered) {
    if (!Number.isInteger(migration.version) || migration.version <= 0) {
      throw new ValidationError(`非法迁移版本号: ${migration.version}`)
    }
    if (typeof migration.name !== 'string' || !migration.name.trim()) {
      throw new ValidationError(`迁移 ${migration.version} 缺少合法名称`)
    }
    if (typeof migration.sql !== 'string' || !migration.sql.trim()) {
      throw new ValidationError(`迁移 ${migration.version} 缺少 SQL 内容`)
    }

    const checksum = createHash('sha256').update(migration.sql, 'utf8').digest('hex')
    const existing = /** @type {{ version: number, name: string, checksum: string } | undefined} */ (
      selectStmt.get(migration.version)
    )

    if (existing) {
      if (existing.checksum !== checksum) {
        throw new ConflictError(
          `迁移版本 ${migration.version} (${migration.name}) 校验和不匹配: 数据库记录与当前脚本不一致`,
          {
            details: {
              reasonCode: 'MIGRATION_CHECKSUM_MISMATCH',
              version: migration.version,
              expected: existing.checksum,
              actual: checksum,
            },
          },
        )
      }
      skipped.push(migration.version)
      continue
    }

    withTransaction(db, () => {
      db.exec(migration.sql)
      insertStmt.run(migration.version, migration.name, checksum, new Date().toISOString())
    })
    applied.push({ version: migration.version, name: migration.name, checksum })
  }

  return { applied, skipped }
}
