// Spectra v2 统一存储门面：装配 SQLite WAL + 迁移 + 密钥托管 + 加密金库 + 强耐久审计链 + 全部仓库
import { join } from 'node:path'
import { resolveVaultDir } from '../core/paths.mjs'
import { createAuditStore } from './audit-store.mjs'
import { createCryptoVault, decryptPayload, encryptPayload } from './crypto-vault.mjs'
import { checkpoint, openDatabase, runMigrations, withTransaction } from './db.mjs'
import { createKeyProvider } from './key-provider.mjs'
import {
  convertLegacyScheduleToCron,
  decryptLegacyBackup,
  migrateLegacyVault,
  purgeExpiredBackups,
} from './legacy-migrator.mjs'
import { MIGRATIONS, migration001 } from './migrations/001_init.mjs'
import { createApiTokensRepository, hashApiToken } from './repositories/api-tokens.mjs'
import { createExtensionsRepository } from './repositories/extensions.mjs'
import { createIdempotencyRepository } from './repositories/idempotency.mjs'
import { createKernelsRepository } from './repositories/kernels.mjs'
import { createMcpRepository } from './repositories/mcp.mjs'
import { createProfilesRepository } from './repositories/profiles.mjs'
import { createSchedulerRepository } from './repositories/scheduler.mjs'
import { createSecretsRepository } from './repositories/secrets.mjs'

export {
  checkpoint,
  convertLegacyScheduleToCron,
  createApiTokensRepository,
  createAuditStore,
  createCryptoVault,
  createExtensionsRepository,
  createIdempotencyRepository,
  createKernelsRepository,
  createKeyProvider,
  createMcpRepository,
  createProfilesRepository,
  createSchedulerRepository,
  createSecretsRepository,
  decryptLegacyBackup,
  decryptPayload,
  encryptPayload,
  hashApiToken,
  MIGRATIONS,
  migrateLegacyVault,
  migration001,
  openDatabase,
  purgeExpiredBackups,
  runMigrations,
  withTransaction,
}

/**
 * 统一打开并初始化 Spectra v2 存储层。
 * @param {{
 *   dataDir?: string,
 *   vaultDir?: string,
 *   dbPath?: string,
 *   inMemory?: boolean,
 *   masterKey?: Buffer | string | null,
 *   auditHmacKey?: Buffer | string | null,
 *   passphrase?: string | null,
 *   forceTier?: 'env' | 'os' | 'scrypt' | 'memory' | null,
 *   synchronous?: 'NORMAL' | 'FULL',
 *   anchorInterval?: number,
 *   runLegacyMigration?: boolean,
 *   dryRunMigration?: boolean,
 *   now?: () => Date,
 * }} [options]
 */
export function openSpectraStorage({
  dataDir = undefined,
  vaultDir = undefined,
  dbPath = undefined,
  inMemory = false,
  masterKey = null,
  auditHmacKey = null,
  passphrase = null,
  forceTier = null,
  synchronous = 'NORMAL',
  anchorInterval = 50,
  runLegacyMigration = false,
  dryRunMigration = false,
  now = () => new Date(),
} = {}) {
  const resolvedVaultDir = inMemory
    ? ''
    : (vaultDir ??
      (dataDir ? resolveVaultDir({ env: { ...process.env, SPECTRA_DATA_DIR: dataDir } }) : resolveVaultDir()))
  const resolvedDbPath = inMemory ? ':memory:' : (dbPath ?? join(resolvedVaultDir, 'spectra.db'))

  const db = openDatabase(resolvedDbPath, { synchronous })
  const migrationResult = runMigrations(db, MIGRATIONS)

  const keyProvider = createKeyProvider({
    vaultDir: resolvedVaultDir,
    inMemory,
    masterKey,
    auditHmacKey,
    passphrase,
    forceTier,
  })

  const cryptoVault = createCryptoVault({ db, keyProvider })
  const audit = createAuditStore({
    db,
    dbPath: inMemory ? null : resolvedDbPath,
    vaultDir: inMemory ? null : resolvedVaultDir,
    keyProvider,
    anchorInterval,
    now,
  })

  const legacyMigration =
    runLegacyMigration && !inMemory
      ? migrateLegacyVault({
          db,
          vaultDir: resolvedVaultDir,
          cryptoVault,
          keyProvider,
          dryRun: dryRunMigration,
          now,
        })
      : null

  const profiles = createProfilesRepository({ db, cryptoVault })
  const secrets = createSecretsRepository({ db, cryptoVault })
  const kernels = createKernelsRepository({ db })
  const extensions = createExtensionsRepository({ db })
  const scheduler = createSchedulerRepository({ db })
  const mcp = createMcpRepository({ db })
  const idempotency = createIdempotencyRepository({ db })
  const apiTokens = createApiTokensRepository({ db })

  const settings = {
    get(key, fallback = null) {
      const row = /** @type {{ value_json: string } | undefined} */ (
        db.prepare('SELECT value_json FROM settings WHERE key = ?').get(key)
      )
      if (!row) return fallback
      try {
        return JSON.parse(row.value_json)
      } catch {
        return fallback
      }
    },
    set(key, value) {
      const nowIso = now().toISOString()
      db.prepare('INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)').run(
        key,
        JSON.stringify(value),
        nowIso,
      )
      return value
    },
    delete(key) {
      const info = db.prepare('DELETE FROM settings WHERE key = ?').run(key)
      return { deleted: Number(info.changes) > 0, key }
    },
  }

  let closed = false

  return {
    db,
    dbPath: resolvedDbPath,
    vaultDir: resolvedVaultDir,
    migrationResult,
    legacyMigration,
    keyProvider,
    cryptoVault,
    audit,
    settings,
    profiles,
    secrets,
    kernels,
    extensions,
    scheduler,
    mcp,
    idempotency,
    apiTokens,
    withTransaction: (fn) => withTransaction(db, fn),
    /** @param {'PASSIVE' | 'FULL' | 'RESTART' | 'TRUNCATE'} [mode] */
    checkpoint: (mode = 'PASSIVE') => checkpoint(db, mode),
    close() {
      if (closed) return
      closed = true
      try {
        audit.close()
      } finally {
        try {
          if (!inMemory) {
            checkpoint(db, 'PASSIVE')
          }
        } catch {
          // 忽略关闭时 checkpoint 异常
        }
        db.close()
        keyProvider.zeroize()
      }
    },
  }
}
