import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { ConflictError, NotFoundError, SpectraError, ValidationError } from '../../packages/core/errors.mjs'
import { createAuditStore, GENESIS_PREV_HMAC } from '../../packages/storage/audit-store.mjs'
import {
  createCryptoVault,
  decryptPayload,
  encryptPayload,
  VAULT_ALG,
} from '../../packages/storage/crypto-vault.mjs'
import { checkpoint, openDatabase, runMigrations, withTransaction } from '../../packages/storage/db.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'
import {
  computeKeyId,
  createKeyProvider,
  decodeKey32,
  deriveAuditHmacKey,
} from '../../packages/storage/key-provider.mjs'
import {
  convertLegacyScheduleToCron,
  decryptLegacyBackup,
  LEGACY_MIGRATION_SETTING_KEY,
  migrateLegacyVault,
  purgeExpiredBackups,
} from '../../packages/storage/legacy-migrator.mjs'
import { MIGRATIONS, migration001 } from '../../packages/storage/migrations/001_init.mjs'
import { createApiTokensRepository, hashApiToken } from '../../packages/storage/repositories/api-tokens.mjs'
import { createExtensionsRepository } from '../../packages/storage/repositories/extensions.mjs'
import { createIdempotencyRepository } from '../../packages/storage/repositories/idempotency.mjs'
import { createKernelsRepository } from '../../packages/storage/repositories/kernels.mjs'
import { createMcpRepository } from '../../packages/storage/repositories/mcp.mjs'
import { createProfilesRepository } from '../../packages/storage/repositories/profiles.mjs'
import { createSchedulerRepository } from '../../packages/storage/repositories/scheduler.mjs'
import { createSecretsRepository } from '../../packages/storage/repositories/secrets.mjs'

function walkFiles(dir, acc = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) walkFiles(full, acc)
    else acc.push(full)
  }
  return acc
}

function flipBase64Byte(b64) {
  const buf = Buffer.from(b64, 'base64')
  buf[0] ^= 0xff
  return buf.toString('base64')
}

describe('packages/storage/db.mjs & migrations/001_init.mjs', () => {
  it('opens SQLite database with WAL PRAGMAs and validates arguments', () => {
    assert.throws(() => openDatabase(''), ValidationError)
    assert.throws(
      () => openDatabase(':memory:', { synchronous: /** @type {any} */ ('OFF') }),
      ValidationError,
    )

    const tmp = mkdtempSync(join(tmpdir(), 'spectra-db-'))
    const dbPath = join(tmp, 'nested', 'test.db')
    const db = openDatabase(dbPath, { synchronous: 'FULL' })
    try {
      const journalMode = /** @type {{ journal_mode: string }} */ (db.prepare('PRAGMA journal_mode').get())
      const fk = /** @type {{ foreign_keys: number }} */ (db.prepare('PRAGMA foreign_keys').get())
      const sync = /** @type {{ synchronous: number }} */ (db.prepare('PRAGMA synchronous').get())
      const busy = /** @type {{ timeout: number }} */ (db.prepare('PRAGMA busy_timeout').get())
      const mmap = /** @type {{ mmap_size: number }} */ (db.prepare('PRAGMA mmap_size').get())
      assert.equal(journalMode.journal_mode.toLowerCase(), 'wal')
      assert.equal(fk.foreign_keys, 1)
      assert.equal(sync.synchronous, 2) // FULL
      assert.equal(busy.timeout, 5000)
      assert.equal(mmap.mmap_size, 0)

      // checkpoint modes
      const cp = checkpoint(db, 'PASSIVE')
      assert.equal(typeof cp.busy, 'number')
      assert.equal(typeof cp.log, 'number')
      assert.equal(typeof cp.checkpointed, 'number')
      checkpoint(db, 'FULL')
      checkpoint(db, 'TRUNCATE')
      assert.throws(() => checkpoint(db, /** @type {any} */ ('INVALID')), ValidationError)
    } finally {
      db.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('supports withTransaction commit, rollback, and nested SAVEPOINT reentrancy', () => {
    const db = openDatabase(':memory:')
    try {
      db.exec('CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL) STRICT;')

      // Normal commit
      withTransaction(db, () => {
        db.prepare('INSERT INTO items (id, val) VALUES (?, ?)').run(1, 'committed')
      })
      assert.equal(db.prepare('SELECT COUNT(*) AS c FROM items').get().c, 1)

      // Outer rollback on error
      assert.throws(() => {
        withTransaction(db, () => {
          db.prepare('INSERT INTO items (id, val) VALUES (?, ?)').run(2, 'rolled-back')
          throw new Error('force rollback')
        })
      }, /force rollback/)
      assert.equal(db.prepare('SELECT COUNT(*) AS c FROM items').get().c, 1)

      // Nested SAVEPOINT: inner commits, then second inner rolls back (caught), outer commits
      withTransaction(db, () => {
        db.prepare('INSERT INTO items (id, val) VALUES (?, ?)').run(3, 'outer-ok')
        withTransaction(db, () => {
          db.prepare('INSERT INTO items (id, val) VALUES (?, ?)').run(4, 'inner-ok')
        })
        assert.throws(() => {
          withTransaction(db, () => {
            db.prepare('INSERT INTO items (id, val) VALUES (?, ?)').run(5, 'inner-fail')
            throw new Error('savepoint rollback')
          })
        }, /savepoint rollback/)
      })

      const rows = db.prepare('SELECT id, val FROM items ORDER BY id ASC').all()
      assert.deepEqual(
        rows.map((r) => ({ id: r.id, val: r.val })),
        [
          { id: 1, val: 'committed' },
          { id: 3, val: 'outer-ok' },
          { id: 4, val: 'inner-ok' },
        ],
      )
    } finally {
      db.close()
    }
  })

  it('runMigrations is idempotent and rejects tampered checksums', () => {
    const db = openDatabase(':memory:')
    try {
      assert.throws(() => runMigrations(db, /** @type {any} */ ('bad')), ValidationError)
      assert.throws(() => runMigrations(db, [{ version: 0, name: 'bad', sql: 'SELECT 1;' }]), ValidationError)
      assert.throws(() => runMigrations(db, [{ version: 1, name: '', sql: 'SELECT 1;' }]), ValidationError)
      assert.throws(() => runMigrations(db, [{ version: 1, name: 'x', sql: '   ' }]), ValidationError)

      const first = runMigrations(db, MIGRATIONS)
      assert.equal(first.applied.length, 1)
      assert.deepEqual(first.skipped, [])

      // Idempotent second run
      const second = runMigrations(db, MIGRATIONS)
      assert.equal(second.applied.length, 0)
      assert.deepEqual(second.skipped, [1])

      // Verify all 16 tables exist
      const tables = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .all()
        .map((r) => String(r.name))
      assert.equal(tables.length, 16)

      // Tampered checksum rejected with ConflictError
      const tampered = [{ ...migration001, sql: `${migration001.sql}\n-- tampered` }]
      assert.throws(
        () => runMigrations(db, tampered),
        (err) => {
          assert.ok(err instanceof ConflictError)
          assert.equal(err.details?.reasonCode, 'MIGRATION_CHECKSUM_MISMATCH')
          return true
        },
      )
    } finally {
      db.close()
    }
  })
})

describe('packages/storage/key-provider.mjs', () => {
  it('decodes 32-byte keys, derives auditHmacKey, and handles Tier 1 ENV / inMemory / rotate / zeroize', () => {
    const raw = randomBytes(32)
    assert.deepEqual(decodeKey32(raw), raw)
    assert.deepEqual(decodeKey32(raw.toString('hex')), raw)
    assert.deepEqual(decodeKey32(raw.toString('base64url')), raw)
    assert.deepEqual(decodeKey32(raw.toString('base64')), raw)

    assert.throws(() => decodeKey32(Buffer.alloc(16)), ValidationError)
    assert.throws(() => decodeKey32(''), ValidationError)
    assert.throws(() => decodeKey32('short'), ValidationError)

    const derived = deriveAuditHmacKey(raw)
    assert.equal(derived.length, 32)
    assert.notDeepEqual(derived, raw)
    assert.match(computeKeyId(raw), /^mk-[0-9a-f]{12}$/)

    // Tier 1 ENV (with derived auditHmacKey)
    const envKp = createKeyProvider({
      env: { SPECTRA_MASTER_KEY: raw.toString('base64url') },
      forceTier: 'env',
    })
    assert.equal(envKp.tier, 'env')
    assert.deepEqual(envKp.getMasterKey(), raw)
    assert.deepEqual(envKp.getAuditHmacKey(), derived)

    // Tier 1 ENV with explicit audit key
    const explicitAudit = randomBytes(32)
    const envKp2 = createKeyProvider({
      env: {
        SPECTRA_MASTER_KEY: raw.toString('hex'),
        SPECTRA_AUDIT_HMAC_KEY: explicitAudit.toString('hex'),
      },
    })
    assert.deepEqual(envKp2.getAuditHmacKey(), explicitAudit)

    assert.throws(() => createKeyProvider({ env: {}, forceTier: 'env' }), ValidationError)

    // inMemory + rotateMasterKey (auditHmacKey stays unchanged!) + zeroize
    const memKp = createKeyProvider({ inMemory: true })
    assert.equal(memKp.tier, 'memory')
    const oldId = memKp.keyId
    const origAudit = memKp.getAuditHmacKey()
    const nextRaw = randomBytes(32)
    const rot = memKp.rotateMasterKey(nextRaw)
    assert.equal(rot.previousKeyId, oldId)
    assert.equal(rot.keyId, computeKeyId(nextRaw))
    assert.equal(rot.persisted, false)
    assert.deepEqual(memKp.getMasterKey(), nextRaw)
    assert.deepEqual(memKp.getAuditHmacKey(), origAudit)
    rot.previousKey.fill(0)

    memKp.zeroize()
    assert.throws(
      () => memKp.getMasterKey(),
      (err) => err instanceof SpectraError && err.code === 'KEY_PROVIDER_ZEROIZED',
    )
    assert.throws(() => memKp.getAuditHmacKey(), SpectraError)
    assert.throws(() => memKp.keyId, SpectraError)
    assert.throws(() => memKp.rotateMasterKey(), SpectraError)
  })

  it('supports Tier 3 scrypt wrap/unwrap, rotation, wrong passphrase rejection, and corrupt file detection', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-kp-scrypt-'))
    try {
      assert.throws(() => createKeyProvider({ vaultDir: tmp, forceTier: 'scrypt', env: {} }), ValidationError)

      const kp1 = createKeyProvider({
        vaultDir: tmp,
        passphrase: 'correct-horse-battery-staple',
        forceTier: 'scrypt',
        env: {},
      })
      assert.equal(kp1.tier, 'scrypt')
      const m1 = kp1.getMasterKey()
      const a1 = kp1.getAuditHmacKey()
      assert.ok(existsSync(join(tmp, 'master.key.scrypt')))
      assert.ok(existsSync(join(tmp, 'audit-hmac.key.scrypt')))

      // Reopen via auto-detection when scrypt file exists + passphrase provided
      const kp2 = createKeyProvider({
        vaultDir: tmp,
        passphrase: 'correct-horse-battery-staple',
        env: {},
      })
      assert.equal(kp2.tier, 'scrypt')
      assert.deepEqual(kp2.getMasterKey(), m1)
      assert.deepEqual(kp2.getAuditHmacKey(), a1)

      // Rotate persisted master key and reload
      const rot = kp2.rotateMasterKey()
      assert.equal(rot.persisted, true)
      const rotatedMaster = kp2.getMasterKey()
      assert.notDeepEqual(rotatedMaster, m1)
      const kp3 = createKeyProvider({
        vaultDir: tmp,
        passphrase: 'correct-horse-battery-staple',
        forceTier: 'scrypt',
        env: {},
      })
      assert.deepEqual(kp3.getMasterKey(), rotatedMaster)
      assert.deepEqual(kp3.getAuditHmacKey(), a1)

      // Wrong passphrase fails with KEY_SCRYPT_AUTH_FAILED
      assert.throws(
        () =>
          createKeyProvider({
            vaultDir: tmp,
            passphrase: 'wrong-passphrase',
            forceTier: 'scrypt',
            env: {},
          }),
        (err) => err instanceof SpectraError && err.code === 'KEY_SCRYPT_AUTH_FAILED',
      )

      // Corrupt JSON fails with KEY_SCRYPT_CORRUPT
      const badDir = join(tmp, 'corrupt')
      mkdirSync(badDir)
      writeFileSync(join(badDir, 'master.key.scrypt'), '{not-json', 'utf8')
      assert.throws(
        () => createKeyProvider({ vaultDir: badDir, passphrase: 'pw', forceTier: 'scrypt', env: {} }),
        (err) => err instanceof SpectraError && err.code === 'KEY_SCRYPT_CORRUPT',
      )

      // Invalid structure / wrong purpose fails with KEY_SCRYPT_INVALID
      writeFileSync(
        join(badDir, 'master.key.scrypt'),
        JSON.stringify({ purpose: 'other', salt_b64: 'AA==', iv_b64: 'AA==', tag_b64: 'AA==' }),
        'utf8',
      )
      assert.throws(
        () => createKeyProvider({ vaultDir: badDir, passphrase: 'pw', forceTier: 'scrypt', env: {} }),
        (err) => err instanceof SpectraError && err.code === 'KEY_SCRYPT_INVALID',
      )
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('supports Tier 2 OS mocked darwin/linux & fallback, plus real Windows DPAPI on win32', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-kp-os-'))
    try {
      // Missing vaultDir for forceTier='os'
      assert.throws(() => createKeyProvider({ forceTier: 'os', env: {} }), SpectraError)

      // Mocked macOS Keychain
      const keychainStore = new Map()
      const macExec = (_cmd, args, opts = {}) => {
        if (args[0] === 'find-generic-password') {
          const account = args[args.indexOf('-a') + 1]
          if (!keychainStore.has(account)) return { status: 44, stdout: '', stderr: 'not found' }
          return { status: 0, stdout: keychainStore.get(account), stderr: '' }
        }
        if (args[0] === '-i') {
          const match = /-a "([^"]+)" -w "([^"]+)"/.exec(String(opts.input))
          if (match) keychainStore.set(match[1], match[2])
          return { status: 0, stdout: '', stderr: '' }
        }
        return { status: 1, stdout: '', stderr: 'bad' }
      }
      const macKp1 = createKeyProvider({
        vaultDir: tmp,
        platform: 'darwin',
        forceTier: 'os',
        env: {},
        execCommand: macExec,
      })
      assert.equal(macKp1.tier, 'os-keychain')
      const macMaster = macKp1.getMasterKey()
      const macKp2 = createKeyProvider({
        vaultDir: tmp,
        platform: 'darwin',
        forceTier: 'os',
        env: {},
        execCommand: macExec,
      })
      assert.deepEqual(macKp2.getMasterKey(), macMaster)
      macKp2.rotateMasterKey()

      // Mocked Linux secret-tool
      const linuxStore = new Map()
      const linuxExec = (_cmd, args, opts = {}) => {
        if (args[0] === 'lookup') {
          const account = args[args.indexOf('account') + 1]
          if (!linuxStore.has(account)) return { status: 1, stdout: '', stderr: '' }
          return { status: 0, stdout: linuxStore.get(account), stderr: '' }
        }
        if (args[0] === 'store') {
          const account = args[args.indexOf('account') + 1]
          linuxStore.set(account, String(opts.input))
          return { status: 0, stdout: '', stderr: '' }
        }
        return { status: 1, stdout: '', stderr: 'err' }
      }
      const linuxKp1 = createKeyProvider({
        vaultDir: tmp,
        platform: 'linux',
        forceTier: 'os',
        env: {},
        execCommand: linuxExec,
      })
      assert.equal(linuxKp1.tier, 'os-secret-tool')
      const linuxMaster = linuxKp1.getMasterKey()
      const linuxKp2 = createKeyProvider({
        vaultDir: tmp,
        platform: 'linux',
        forceTier: 'os',
        env: {},
        execCommand: linuxExec,
      })
      assert.deepEqual(linuxKp2.getMasterKey(), linuxMaster)
      linuxKp2.rotateMasterKey()

      // OS failure silently falls back to Tier 3 scrypt; without scrypt passphrase throws KEY_PROVIDER_UNAVAILABLE
      const failingExec = () => ({ status: 1, stdout: '', stderr: 'daemon unavailable' })
      const fallbackDir = join(tmp, 'fallback')
      const fbKp = createKeyProvider({
        vaultDir: fallbackDir,
        platform: 'linux',
        passphrase: 'fallback-password',
        env: {},
        execCommand: failingExec,
      })
      assert.equal(fbKp.tier, 'scrypt')

      assert.throws(
        () =>
          createKeyProvider({
            vaultDir: join(tmp, 'no-fallback'),
            platform: 'freebsd',
            env: {},
            execCommand: failingExec,
          }),
        (err) => err instanceof SpectraError && err.code === 'KEY_PROVIDER_UNAVAILABLE',
      )

      // Real Windows DPAPI end-to-end test on win32
      if (process.platform === 'win32') {
        const dpapiDir = join(tmp, 'dpapi-real')
        const winKp1 = createKeyProvider({ vaultDir: dpapiDir, forceTier: 'os', env: {} })
        assert.equal(winKp1.tier, 'os-dpapi')
        const m1 = winKp1.getMasterKey()
        const a1 = winKp1.getAuditHmacKey()
        assert.ok(existsSync(join(dpapiDir, 'master.key.dpapi')))
        assert.ok(existsSync(join(dpapiDir, 'audit-hmac.key.dpapi')))

        const winKp2 = createKeyProvider({ vaultDir: dpapiDir, forceTier: 'os', env: {} })
        assert.deepEqual(winKp2.getMasterKey(), m1)
        assert.deepEqual(winKp2.getAuditHmacKey(), a1)

        const rot = winKp2.rotateMasterKey()
        assert.equal(rot.persisted, true)
        const m2 = winKp2.getMasterKey()
        assert.notDeepEqual(m2, m1)
        const winKp3 = createKeyProvider({ vaultDir: dpapiDir, forceTier: 'os', env: {} })
        assert.deepEqual(winKp3.getMasterKey(), m2)
        assert.deepEqual(winKp3.getAuditHmacKey(), a1)
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})

describe('packages/storage/crypto-vault.mjs', () => {
  it('encrypts/decrypts payloads and rejects tampered ciphertext, tag, IV, AAD, or wrong key', () => {
    const key = randomBytes(32)
    const otherKey = randomBytes(32)
    const enc = encryptPayload(key, {
      secretId: 'sec-1',
      purpose: 'proxy_auth',
      keyId: 'mk-1234567890ab',
      payload: { username: 'alice', password: 'pw!' },
    })
    assert.equal(enc.alg, VAULT_ALG)

    const dec = decryptPayload(key, { id: 'sec-1', purpose: 'proxy_auth', ...enc })
    assert.deepEqual(dec, { username: 'alice', password: 'pw!' })

    // Validation errors
    assert.throws(
      () => encryptPayload(Buffer.alloc(16), { secretId: 'a', purpose: 'b', keyId: 'c', payload: 1 }),
      ValidationError,
    )
    assert.throws(
      () => encryptPayload(key, { secretId: '', purpose: 'b', keyId: 'c', payload: 1 }),
      ValidationError,
    )
    assert.throws(
      () => encryptPayload(key, { secretId: 'a', purpose: '', keyId: 'c', payload: 1 }),
      ValidationError,
    )
    assert.throws(
      () => encryptPayload(key, { secretId: 'a', purpose: 'b', keyId: '', payload: 1 }),
      ValidationError,
    )
    assert.throws(() => decryptPayload(key, /** @type {any} */ (null)), ValidationError)
    assert.throws(
      () => decryptPayload(key, /** @type {any} */ ({ purpose: 'p', key_id: 'k', alg: VAULT_ALG })),
      ValidationError,
    )
    assert.throws(
      () => decryptPayload(key, { id: 'sec-1', purpose: 'proxy_auth', ...enc, alg: 'aes-128-ecb' }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_UNSUPPORTED_ALG',
    )
    assert.throws(
      () => decryptPayload(key, { id: 'sec-1', purpose: 'proxy_auth', ...enc, iv_b64: 'AA==' }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_DECRYPT_FAILED',
    )

    // Tampering ciphertext / tag / IV / AAD (id, purpose, key_id) / wrong masterKey MUST fail
    assert.throws(
      () =>
        decryptPayload(key, {
          id: 'sec-1',
          purpose: 'proxy_auth',
          ...enc,
          ciphertext_b64: flipBase64Byte(enc.ciphertext_b64),
        }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_DECRYPT_FAILED',
    )
    assert.throws(
      () =>
        decryptPayload(key, {
          id: 'sec-1',
          purpose: 'proxy_auth',
          ...enc,
          tag_b64: flipBase64Byte(enc.tag_b64),
        }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_DECRYPT_FAILED',
    )
    assert.throws(
      () =>
        decryptPayload(key, {
          id: 'sec-1',
          purpose: 'proxy_auth',
          ...enc,
          iv_b64: flipBase64Byte(enc.iv_b64),
        }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_DECRYPT_FAILED',
    )
    assert.throws(
      () => decryptPayload(key, { id: 'sec-OTHER', purpose: 'proxy_auth', ...enc }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_DECRYPT_FAILED',
    )
    assert.throws(
      () => decryptPayload(key, { id: 'sec-1', purpose: 'other_purpose', ...enc }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_DECRYPT_FAILED',
    )
    assert.throws(
      () => decryptPayload(key, { id: 'sec-1', purpose: 'proxy_auth', ...enc, key_id: 'mk-wrong' }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_DECRYPT_FAILED',
    )
    assert.throws(
      () => decryptPayload(otherKey, { id: 'sec-1', purpose: 'proxy_auth', ...enc }),
      (err) => err instanceof SpectraError && err.code === 'VAULT_DECRYPT_FAILED',
    )
  })

  it('putSecret/getSecret/getSecretRecord/deleteSecret/rotateAllSecrets work atomically', () => {
    const db = openDatabase(':memory:')
    runMigrations(db, MIGRATIONS)
    const kp = createKeyProvider({ inMemory: true })
    const vault = createCryptoVault({ db, keyProvider: kp })
    try {
      assert.throws(() => vault.putSecret({ purpose: '', payload: {} }), ValidationError)

      const m1 = vault.putSecret({ purpose: 'proxy_auth', payload: { username: 'u1', password: 'p1' } })
      assert.equal('payload' in m1, false)
      assert.deepEqual(vault.getSecret(m1.id, { expectedPurpose: 'proxy_auth' }), {
        username: 'u1',
        password: 'p1',
      })
      assert.equal(vault.getSecret('non-existent'), null)
      assert.equal(vault.getSecretRecord('non-existent'), null)

      assert.throws(
        () => vault.getSecret(m1.id, { expectedPurpose: 'api_key' }),
        (err) => err instanceof SpectraError && err.code === 'VAULT_PURPOSE_MISMATCH',
      )
      assert.throws(
        () => vault.getSecretRecord(m1.id, { expectedPurpose: 'api_key' }),
        (err) => err instanceof SpectraError && err.code === 'VAULT_PURPOSE_MISMATCH',
      )

      // Update preserves createdAt
      const m1Upd = vault.putSecret({
        id: m1.id,
        purpose: 'proxy_auth',
        payload: { username: 'u1', password: 'p2' },
      })
      assert.equal(m1Upd.createdAt, m1.createdAt)
      const rec = vault.getSecretRecord(m1.id)
      assert.deepEqual(rec?.payload, { username: 'u1', password: 'p2' })

      const m2 = vault.putSecret({ purpose: 'webhook_secret', payload: { token: 'wh_123' } })
      const beforeRow = db.prepare('SELECT key_id, iv_b64 FROM secrets WHERE id = ?').get(m1.id)

      // Rotate master key and re-encrypt all secrets
      const rotated = vault.rotateAllSecrets()
      assert.equal(rotated.rotatedCount, 2)
      assert.notEqual(rotated.keyId, rotated.previousKeyId)

      const afterRow = db.prepare('SELECT key_id, iv_b64 FROM secrets WHERE id = ?').get(m1.id)
      assert.equal(afterRow.key_id, rotated.keyId)
      assert.notEqual(afterRow.iv_b64, beforeRow.iv_b64)
      assert.deepEqual(vault.getSecret(m1.id), { username: 'u1', password: 'p2' })
      assert.deepEqual(vault.getSecret(m2.id), { token: 'wh_123' })

      // Delete
      assert.deepEqual(vault.deleteSecret(m2.id), { deleted: true, id: m2.id })
      assert.deepEqual(vault.deleteSecret(m2.id), { deleted: false, id: m2.id })
      assert.equal(vault.getSecret(m2.id), null)
    } finally {
      kp.zeroize()
      db.close()
    }
  })
})

describe('packages/storage/audit-store.mjs (R2-01)', () => {
  it('writes HMAC-SHA256 chained redacted audit events, checkpoints critical events, writes anchors, and detects all tampering', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-audit-'))
    const dbPath = join(tmp, 'spectra.db')
    const db = openDatabase(dbPath)
    runMigrations(db, MIGRATIONS)
    const kp = createKeyProvider({ inMemory: true })
    const audit = createAuditStore({ db, dbPath, vaultDir: tmp, keyProvider: kp, anchorInterval: 2 })

    try {
      assert.throws(() => createAuditStore({ db: null, keyProvider: kp }), ValidationError)
      assert.throws(() => createAuditStore({ db, keyProvider: null }), ValidationError)
      assert.throws(() => audit.append(/** @type {any} */ (null)), ValidationError)
      assert.throws(() => audit.append({ category: '', action: 'a' }), ValidationError)
      assert.throws(() => audit.append({ category: 'auth', action: '' }), ValidationError)

      const e1 = audit.append({
        category: 'profile',
        actorType: 'api',
        actorId: 'user:http://u:secret@host',
        action: 'profile.create',
        resourceType: 'profile',
        resourceId: 'p1',
        outcome: 'success',
        detail: { password: 'my-secret-password', note: 'key sk-abcd1234', arr: [1, { token: 'tok' }] },
      })
      assert.equal(e1.seq, 1)
      assert.equal(e1.prevHmac, GENESIS_PREV_HMAC)
      assert.equal(e1.actorId, 'user:http://***:***@host')
      assert.equal(e1.detail.password, '[REDACTED]')
      assert.equal(e1.detail.note, 'key [REDACTED]')
      assert.equal(e1.detail.arr[1].token, '[REDACTED]')

      // Critical security event triggers checkpoint(FULL) + auto anchor at seq 2
      const e2 = audit.append({
        category: 'security',
        actorType: 'mcp',
        actorId: 'agent-1',
        action: 'hitl_approve',
        resourceType: 'hitl',
        resourceId: 'h-1',
        outcome: 'denied',
        detail: { reason: 'policy' },
      })
      assert.equal(e2.seq, 2)
      assert.equal(e2.prevHmac, e1.eventHmac)
      assert.ok(audit.anchorPath && existsSync(audit.anchorPath))

      const e3 = audit.append({
        category: 'scheduler',
        action: 'task.run',
        outcome: 'success',
        detail: { step: 1 },
      })
      assert.equal(e3.seq, 3)

      // Export anchor snapshot with flush
      const snap = audit.exportAnchorSnapshot({ flush: true })
      assert.equal(snap.headSeq, 3)
      assert.equal(snap.anchors.length, 2)
      assert.equal(snap.latestAnchor.seqEnd, 3)
      assert.equal(audit.flushAnchor(), null) // already anchored up to seq 3

      // Query & getBySeq
      assert.equal(audit.getBySeq(2)?.eventId, e2.eventId)
      assert.equal(audit.getBySeq(999), null)
      const listed = audit.list({
        category: 'security',
        actorId: 'agent-1',
        action: 'hitl_approve',
        resourceType: 'hitl',
        resourceId: 'h-1',
        outcome: 'denied',
        since: '2000-01-01T00:00:00.000Z',
        until: '2999-01-01T00:00:00.000Z',
        limit: 10,
        offset: 0,
      })
      assert.equal(listed.total, 1)
      assert.equal(listed.items[0].seq, 2)

      // Clean chain verifies 100%
      const okRes = audit.verifyChain()
      assert.deepEqual(okRes, {
        ok: true,
        totalEvents: 3,
        checkedAnchors: 2,
        brokenAtSeq: null,
        reason: null,
      })

      // Reopening audit store picks up lastAnchoredSeq
      const auditReopened = createAuditStore({
        db,
        dbPath,
        vaultDir: tmp,
        keyProvider: kp,
        anchorInterval: 50,
      })
      try {
        assert.equal(auditReopened.verifyChain().ok, true)
      } finally {
        auditReopened.close()
      }

      // 1) Detect single-row tampering
      const origAction = db.prepare('SELECT action FROM audit_events WHERE seq = 2').get().action
      db.prepare('UPDATE audit_events SET action = ? WHERE seq = 2').run('tampered.action')
      const tamperRowRes = audit.verifyChain()
      assert.equal(tamperRowRes.ok, false)
      assert.equal(tamperRowRes.brokenAtSeq, 2)
      db.prepare('UPDATE audit_events SET action = ? WHERE seq = 2').run(origAction)
      assert.equal(audit.verifyChain().ok, true)

      // 2) Detect anchor file tampering (corrupt JSON / bad anchorHmac / bad tailHmac / bad structure)
      const origAnchorContent = readFileSync(audit.anchorPath, 'utf8')
      const anchorLines = origAnchorContent.trim().split('\n')
      const parsedAnchor = JSON.parse(anchorLines[0])
      parsedAnchor.anchorHmac = '0'.repeat(64)
      writeFileSync(audit.anchorPath, `${JSON.stringify(parsedAnchor)}\n`, 'utf8')
      assert.equal(audit.verifyChain().ok, false)

      writeFileSync(audit.anchorPath, '{corrupt-json\n', 'utf8')
      assert.equal(audit.verifyChain().ok, false)

      writeFileSync(audit.anchorPath, `${JSON.stringify({ seqStart: 5, seqEnd: 2 })}\n`, 'utf8')
      assert.equal(audit.verifyChain().ok, false)

      // Restore anchors, then delete middle row -> detect broken prev_hmac
      writeFileSync(audit.anchorPath, origAnchorContent, 'utf8')
      db.prepare('DELETE FROM audit_events WHERE seq = 2').run()
      const delMidRes = audit.verifyChain()
      assert.equal(delMidRes.ok, false)
      assert.equal(delMidRes.brokenAtSeq, 3)

      // Delete first row -> detect forged/missing genesis head
      db.prepare('DELETE FROM audit_events WHERE seq = 1').run()
      const delHeadRes = audit.verifyChain()
      assert.equal(delHeadRes.ok, false)
      assert.equal(delHeadRes.brokenAtSeq, 3)

      // Empty DB with existing anchors -> detect missing seqEnd in DB
      db.prepare('DELETE FROM audit_events').run()
      const truncRes = audit.verifyChain()
      assert.equal(truncRes.ok, false)
      assert.match(truncRes.reason ?? '', /缺失/)
    } finally {
      audit.close()
      kp.zeroize()
      db.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})

describe('packages/storage/legacy-migrator.mjs', () => {
  it('converts legacy daily/weekly/cron/once schedules accurately', () => {
    assert.deepEqual(convertLegacyScheduleToCron({ kind: 'daily', time: '09:30' }), {
      scheduleKind: 'cron',
      scheduleExpr: '30 9 * * *',
    })
    assert.deepEqual(convertLegacyScheduleToCron({ kind: 'weekly', time: '08:05', weekdays: [5, 1, 1, 3] }), {
      scheduleKind: 'cron',
      scheduleExpr: '5 8 * * 1,3,5',
    })
    assert.deepEqual(convertLegacyScheduleToCron({ kind: 'cron', expr: '*/15 * * * *' }), {
      scheduleKind: 'cron',
      scheduleExpr: '*/15 * * * *',
    })
    assert.deepEqual(convertLegacyScheduleToCron({ kind: 'once', runAt: '2026-06-01T12:00:00Z' }), {
      scheduleKind: 'once',
      scheduleExpr: '2026-06-01T12:00:00.000Z',
    })
    assert.equal(convertLegacyScheduleToCron(null), null)
    assert.equal(convertLegacyScheduleToCron({ kind: 'daily', time: '25:99' }), null)
    assert.equal(convertLegacyScheduleToCron({ kind: 'weekly', time: '09:00', weekdays: [] }), null)
    assert.equal(convertLegacyScheduleToCron({ kind: 'cron', expr: '* *' }), null)
    assert.equal(convertLegacyScheduleToCron({ kind: 'once', runAt: 'invalid' }), null)
    assert.equal(convertLegacyScheduleToCron({ kind: 'unknown' }), null)
  })

  it('performs dryRun, full lossless encrypted migration with 0 plaintext leaks, quarantine, idempotency, and backup expiry purge', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-migrate-'))
    const vaultDir = join(tmp, 'vault')
    mkdirSync(join(vaultDir, 'mcp'), { recursive: true })
    mkdirSync(join(vaultDir, 'scheduler'), { recursive: true })

    const PLAIN_PROXY_PW = 'UltraSecretProxyPass_987654!'

    writeFileSync(
      join(vaultDir, 'extensions.json'),
      JSON.stringify([
        { id: 'ext-1', name: 'AdBlock', version: '1.0.0', sourcePath: '/ext/adblock', enabledGlobal: true },
        { id: 'ext-bad', name: 'MissingPath' }, // quarantined
      ]),
      'utf8',
    )
    writeFileSync(
      join(vaultDir, 'profiles.json'),
      JSON.stringify({
        profiles: [
          {
            id: 'prof-1',
            serialNumber: 10,
            name: 'Main Shop',
            group: 'Ecom',
            proxy: {
              type: 'http',
              host: 'proxy.local',
              port: 8080,
              username: 'shopuser',
              password: PLAIN_PROXY_PW,
            },
            tags: ['vip'],
            extensionIds: ['ext-1'],
          },
          { id: 'prof-bad-no-name', proxy: { password: PLAIN_PROXY_PW } }, // quarantined & redacted!
          { id: 'prof-1', name: 'Duplicate ID' }, // quarantined
        ],
        trash: [{ id: 'prof-trash-1', name: 'Old Env', deletedAt: '2026-01-02T00:00:00.000Z' }],
      }),
      'utf8',
    )
    writeFileSync(join(vaultDir, 'profiles.json.backup'), '{"old":"backup"}', 'utf8')
    writeFileSync(
      join(vaultDir, 'mcp', 'permissions.json'),
      JSON.stringify({
        policy: { enabled: true, defaultAccess: 'deny', allowProfileCreation: true },
        permissions: [
          {
            profileId: 'prof-1',
            enabled: true,
            capabilities: ['read', 'interact'],
            domainAllow: ['example.com'],
          },
          { profileId: 'missing-prof', enabled: true }, // quarantined
          { bad: true }, // quarantined
        ],
      }),
      'utf8',
    )
    writeFileSync(
      join(vaultDir, 'scheduler', 'tasks.json'),
      JSON.stringify({
        tasks: [
          {
            id: 'task-daily',
            name: 'Daily Check',
            profileId: 'prof-1',
            action: 'launch',
            schedule: { kind: 'daily', time: '09:30' },
            enabled: true,
          },
          {
            id: 'task-weekly',
            name: 'Weekly Report',
            profileId: 'prof-1',
            schedule: { kind: 'weekly', time: '14:05', weekdays: [5, 1] },
            enabled: true,
            retryDelayMinutes: 2,
          },
          {
            id: 'task-bad-sched',
            name: 'Broken Task',
            profileId: 'prof-1',
            schedule: { kind: 'daily', time: '99:99' },
          },
          {
            id: 'task-missing-prof',
            name: 'Orphan Task',
            profileId: 'no-such-prof',
            schedule: { kind: 'daily', time: '10:00' },
          },
        ],
      }),
      'utf8',
    )

    const dbPath = join(vaultDir, 'spectra.db')
    const db = openDatabase(dbPath)
    runMigrations(db, MIGRATIONS)
    const kp = createKeyProvider({ inMemory: true })
    const cryptoVault = createCryptoVault({ db, keyProvider: kp })
    const fixedNow = () => new Date('2026-05-01T00:00:00.000Z')

    try {
      // 1. dryRun does NOT write to DB, does NOT create backup, does NOT delete files
      const dry = migrateLegacyVault({
        db,
        vaultDir,
        cryptoVault,
        keyProvider: kp,
        dryRun: true,
        now: fixedNow,
      })
      assert.equal(dry.skipped, false)
      assert.equal(dry.dryRun, true)
      assert.equal(dry.backupPath, null)
      assert.equal(dry.counts.profiles, 2)
      assert.equal(dry.counts.secrets, 1)
      assert.equal(dry.counts.tasks, 2)
      assert.ok(dry.counts.quarantined >= 5)
      assert.equal(db.prepare('SELECT COUNT(*) AS c FROM profiles').get().c, 0)
      assert.ok(existsSync(join(vaultDir, 'profiles.json')))

      // 2. Real migration
      const real = migrateLegacyVault({
        db,
        vaultDir,
        cryptoVault,
        keyProvider: kp,
        dryRun: false,
        now: fixedNow,
        retentionDays: 7,
      })
      assert.equal(real.skipped, false)
      assert.equal(real.dryRun, false)
      assert.ok(real.backupPath && existsSync(real.backupPath))
      assert.equal(existsSync(join(vaultDir, 'profiles.json')), false)
      assert.equal(existsSync(join(vaultDir, 'profiles.json.backup')), false)

      // Full-directory scan: ZERO occurrences of plaintext proxy password anywhere in vaultDir!
      checkpoint(db, 'TRUNCATE')
      const allVaultFiles = walkFiles(vaultDir)
      assert.ok(allVaultFiles.length >= 2)
      for (const file of allVaultFiles) {
        const content = readFileSync(file)
        assert.equal(
          content.includes(Buffer.from(PLAIN_PROXY_PW, 'utf8')),
          false,
          `Plaintext password leaked in ${file}`,
        )
      }

      // Encrypted backup decrypts cleanly with masterKey and rejects wrong key
      const masterKey = kp.getMasterKey()
      try {
        const restored = decryptLegacyBackup(masterKey, real.backupPath)
        assert.equal(Object.keys(restored.files).length, 4)
        assert.throws(
          () => decryptLegacyBackup(randomBytes(32), real.backupPath),
          (err) => err instanceof SpectraError && err.code === 'BACKUP_DECRYPT_FAILED',
        )
      } finally {
        masterKey.fill(0)
      }

      // Verify password stored in secrets table & accessible via profiles repo
      const profilesRepo = createProfilesRepository({ db, cryptoVault })
      const creds = profilesRepo.getProxyCredentials('prof-1')
      assert.deepEqual(creds, { username: 'shopuser', password: PLAIN_PROXY_PW })

      // Verify daily / weekly converted to 5-part Cron
      const schedulerRepo = createSchedulerRepository({ db })
      assert.equal(schedulerRepo.getTask('task-daily').scheduleExpr, '30 9 * * *')
      assert.equal(schedulerRepo.getTask('task-weekly').scheduleExpr, '5 14 * * 1,5')
      assert.equal(schedulerRepo.getTask('task-weekly').retryBaseDelayMs, 120_000)

      // Verify quarantined rows recorded and redacted
      const quarantineRows = db.prepare('SELECT * FROM legacy_migration_quarantine').all()
      assert.ok(quarantineRows.length >= 5)
      for (const q of quarantineRows) {
        assert.equal(String(q.raw_redacted_json).includes(PLAIN_PROXY_PW), false)
      }

      // 3. Second run is idempotent and skips
      const second = migrateLegacyVault({ db, vaultDir, cryptoVault, keyProvider: kp, now: fixedNow })
      assert.equal(second.skipped, true)
      assert.equal(second.reason, 'already_migrated')

      // 4. purgeExpiredBackups keeps unexpired, purges expired
      const kept = purgeExpiredBackups(vaultDir, () => new Date('2026-05-05T00:00:00.000Z'))
      assert.equal(kept.scanned, 1)
      assert.equal(kept.purged, 0)
      assert.equal(kept.kept, 1)

      const purged = purgeExpiredBackups(vaultDir, () => new Date('2026-05-10T00:00:00.000Z'))
      assert.equal(purged.scanned, 1)
      assert.equal(purged.purged, 1)
      assert.equal(existsSync(real.backupPath), false)
      assert.deepEqual(purgeExpiredBackups(join(tmp, 'no-such-dir')), {
        scanned: 0,
        purged: 0,
        kept: 0,
        purgedFiles: [],
      })
    } finally {
      kp.zeroize()
      db.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('quarantines syntactically corrupt JSON files without crashing and handles empty vaultDir', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-migrate-corrupt-'))
    const db = openDatabase(':memory:')
    runMigrations(db, MIGRATIONS)
    const kp = createKeyProvider({ inMemory: true })
    const cryptoVault = createCryptoVault({ db, keyProvider: kp })
    try {
      // Empty vaultDir -> skipped with no_legacy_files
      const emptyDir = join(tmp, 'empty')
      mkdirSync(emptyDir)
      const emptyDry = migrateLegacyVault({
        db,
        vaultDir: emptyDir,
        cryptoVault,
        keyProvider: kp,
        dryRun: true,
      })
      assert.equal(emptyDry.skipped, true)
      assert.equal(emptyDry.reason, 'no_legacy_files')

      // Corrupt syntax in all 4 files
      const badDir = join(tmp, 'bad')
      mkdirSync(join(badDir, 'mcp'), { recursive: true })
      mkdirSync(join(badDir, 'scheduler'), { recursive: true })
      writeFileSync(join(badDir, 'extensions.json'), '{broken', 'utf8')
      writeFileSync(join(badDir, 'profiles.json'), '[broken', 'utf8')
      writeFileSync(join(badDir, 'mcp', 'permissions.json'), '{broken', 'utf8')
      writeFileSync(join(badDir, 'scheduler', 'tasks.json'), '{broken', 'utf8')

      const res = migrateLegacyVault({ db, vaultDir: badDir, cryptoVault, keyProvider: kp })
      assert.equal(res.skipped, false)
      assert.equal(res.counts.quarantined, 4)
      assert.equal(db.prepare('SELECT COUNT(*) AS c FROM legacy_migration_quarantine').get().c, 4)
      assert.ok(db.prepare('SELECT 1 FROM settings WHERE key = ?').get(LEGACY_MIGRATION_SETTING_KEY))
    } finally {
      kp.zeroize()
      db.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})

describe('packages/storage/repositories/*.mjs & packages/storage/index.mjs', () => {
  it('openSpectraStorage wires facade, settings, transaction, checkpoint, and idempotent close', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-facade-'))
    const storage = openSpectraStorage({
      dataDir: tmp,
      masterKey: randomBytes(32),
      runLegacyMigration: true,
    })
    try {
      assert.equal(storage.legacyMigration?.reason, 'no_legacy_files')
      assert.equal(storage.settings.get('missing', 'def'), 'def')
      storage.settings.set('theme', { dark: true })
      assert.deepEqual(storage.settings.get('theme'), { dark: true })
      assert.deepEqual(storage.settings.delete('theme'), { deleted: true, key: 'theme' })
      assert.equal(storage.settings.get('theme'), null)

      storage.withTransaction(() => {
        storage.settings.set('tx_key', 123)
      })
      assert.equal(storage.settings.get('tx_key'), 123)
      assert.equal(typeof storage.checkpoint('PASSIVE').busy, 'number')
    } finally {
      storage.close()
      storage.close() // idempotent close
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('profiles & secrets repositories: CRUD, softDelete/restore/purge, monotonic serial_number, batch, export/importBundle', () => {
    const storage = openSpectraStorage({ inMemory: true })
    const { profiles, secrets, extensions, kernels } = storage
    try {
      const ext1 = extensions.create({ name: 'Ext1', sourcePath: '/ext/1' })
      const k1 = kernels.upsert({
        kind: 'chromium',
        version: '134.0.1',
        installPath: '/k/134',
        executablePath: '/k/134/chrome',
        isDefault: true,
      })

      const p1 = profiles.create({
        name: 'Alpha',
        groupName: 'G1',
        favorite: true,
        kernelId: k1.id,
        proxy: { type: 'http', host: '1.2.3.4', port: 8080, username: 'u1', password: 'secret-password-1' },
        tags: ['shop', 'us'],
        extensionIds: [ext1.id],
      })
      assert.equal(p1.serialNumber, 1)
      assert.equal(p1.proxy.hasAuth, true)
      assert.equal('password' in p1.proxy, false)
      assert.deepEqual(profiles.getProxyCredentials(p1.id), { username: 'u1', password: 'secret-password-1' })

      // Batch creation & monotonic serial_number even after purge
      const batch = profiles.createBatch([
        { name: 'Beta', groupName: 'G2', tags: ['eu'] },
        { name: 'Gamma', groupName: 'G1', note: 'special note' },
      ])
      assert.deepEqual(
        batch.map((p) => p.serialNumber),
        [2, 3],
      )
      assert.throws(() => profiles.createBatch([]), ValidationError)

      // Purge highest serial (3) -> next created must get serial 4, NEVER colliding or reusing 3!
      profiles.purge(batch[1].id)
      const p4 = profiles.create({ name: 'Delta' })
      assert.equal(p4.serialNumber, 4)

      // List filters
      assert.equal(profiles.list({ group: 'G1' }).total, 1)
      assert.equal(profiles.list({ tag: 'shop' }).total, 1)
      assert.equal(profiles.list({ favorite: true }).total, 1)
      assert.equal(profiles.list({ q: 'beta' }).total, 1)

      // Update proxy password partially, then clearAuth
      const p1Upd = profiles.update(p1.id, {
        name: 'Alpha-2',
        proxy: { password: 'new-password-2' },
        fingerprint: { locale: 'en-US' },
        window: { width: 1280 },
        startUrls: ['https://example.com'],
        tags: ['shop'],
        extensionIds: [],
      })
      assert.equal(p1Upd.name, 'Alpha-2')
      assert.deepEqual(p1Upd.extensionIds, [])
      assert.deepEqual(profiles.getProxyCredentials(p1.id), { username: 'u1', password: 'new-password-2' })

      const p1Cleared = profiles.update(p1.id, { proxy: { clearAuth: true } })
      assert.equal(p1Cleared.proxy.hasAuth, false)
      assert.equal(profiles.getProxyCredentials(p1.id), null)

      // Soft delete -> hidden from default list/get -> restore -> visible again
      profiles.softDelete(p1.id)
      assert.throws(() => profiles.get(p1.id), NotFoundError)
      assert.equal(profiles.get(p1.id, { includeDeleted: true }).id, p1.id)
      assert.throws(() => profiles.softDelete(p1.id), NotFoundError)

      const restored = profiles.restore(p1.id)
      assert.equal(restored.deletedAt, null)
      assert.throws(() => profiles.restore(p1.id), NotFoundError)

      // Export & importBundle (assigns fresh IDs and serial numbers, strips unknown extensions/kernels)
      const bundle = profiles.exportBundle([p1.id])
      assert.equal(bundle.schemaVersion, 2)
      assert.equal(bundle.profiles.length, 1)
      const imported = profiles.importBundle({
        profiles: [
          {
            ...bundle.profiles[0],
            kernelId: 'missing-kernel',
            extensionIds: ['missing-ext', ext1.id],
            proxy: { type: 'socks5', host: '5.6.7.8', port: 1080, username: 'imp', password: 'imp-pw' },
          },
        ],
      })
      assert.equal(imported.created, 1)
      const impProf = imported.profiles[0]
      assert.notEqual(impProf.id, p1.id)
      assert.equal(impProf.serialNumber, 5)
      assert.equal(impProf.kernelId, null)
      assert.deepEqual(impProf.extensionIds, [ext1.id])
      assert.deepEqual(profiles.getProxyCredentials(impProf.id), { username: 'imp', password: 'imp-pw' })
      assert.throws(() => profiles.importBundle({ profiles: [] }), ValidationError)

      // Secrets repository
      const sec = secrets.put({ purpose: 'api_key', payload: { key: 'k1' } })
      assert.ok(secrets.list({ purpose: 'api_key' }).some((s) => s.id === sec.id))
      assert.equal(secrets.getMetadata(sec.id).purpose, 'api_key')
      assert.throws(() => secrets.getMetadata('missing-sec'), NotFoundError)
      assert.deepEqual(secrets.getDecrypted(sec.id), { key: 'k1' })
      const rotRes = secrets.rotateAll()
      assert.ok(rotRes.rotatedCount >= 1)
      assert.deepEqual(secrets.getDecrypted(sec.id), { key: 'k1' })
      assert.equal(secrets.delete(sec.id).deleted, true)
    } finally {
      storage.close()
    }
  })

  it('kernels & extensions repositories: default switching, reference conflict, binding and cascade', () => {
    const storage = openSpectraStorage({ inMemory: true })
    const { kernels, extensions, profiles } = storage
    try {
      assert.equal(kernels.getDefault(), null)
      assert.throws(() => kernels.upsert({}), ValidationError)

      const k1 = kernels.upsert({
        kind: 'chromium',
        version: '133.0.0',
        installPath: '/k/133',
        executablePath: '/k/133/chrome',
        isDefault: true,
      })
      const k2 = kernels.upsert({
        kind: 'chromium',
        version: '134.0.0',
        installPath: '/k/134',
        executablePath: '/k/134/chrome',
      })
      assert.equal(kernels.getDefault()?.id, k1.id)
      assert.equal(kernels.list({ status: 'ready', kind: 'chromium' }).length, 2)

      // Atomic default switch
      kernels.setDefault(k2.id)
      assert.equal(kernels.getDefault()?.id, k2.id)
      assert.equal(kernels.get(k1.id).isDefault, false)
      assert.equal(kernels.updateStatus(k1.id, 'broken').status, 'broken')
      assert.throws(() => kernels.get('no-such'), NotFoundError)

      // Reference conflict protection when profile uses k2
      const p = profiles.create({ name: 'Bound', kernelId: k2.id })
      assert.throws(
        () => kernels.remove(k2.id),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'KERNEL_IN_USE',
      )
      // Force removal succeeds and ON DELETE SET NULL clears profile.kernelId
      assert.deepEqual(kernels.remove(k2.id, { force: true }), { removed: true, id: k2.id })
      assert.equal(profiles.get(p.id).kernelId, null)

      // Extensions create, lookup, update, profile binding, cascade delete
      assert.throws(() => extensions.create({}), ValidationError)
      const e1 = extensions.create({ name: 'ExtA', sourcePath: '/Ext/A', enabledGlobal: true })
      const e2 = extensions.create({ name: 'ExtB', sourcePath: '/Ext/B', enabledGlobal: false })
      assert.equal(extensions.findBySourcePath('/ext/a')?.id, e1.id)
      assert.equal(extensions.list({ enabledGlobal: true }).length, 1)
      assert.equal(extensions.update(e2.id, { name: 'ExtB2', enabledGlobal: true }).name, 'ExtB2')

      const bound = extensions.setForProfile(p.id, [e1.id, e2.id])
      assert.equal(bound.length, 2)
      assert.equal(extensions.listForProfile(p.id).length, 2)
      assert.throws(() => extensions.setForProfile(p.id, /** @type {any} */ ('not-array')), ValidationError)

      // Removing extension cascades profile_extensions
      extensions.remove(e1.id)
      assert.deepEqual(
        extensions.listForProfile(p.id).map((e) => e.id),
        [e2.id],
      )
      assert.throws(() => extensions.get(e1.id), NotFoundError)
    } finally {
      storage.close()
    }
  })

  it('scheduler repository: tasks, lease claim, heartbeat, expired lease reclamation, fencing_token anti-stale write, and step logs', () => {
    const storage = openSpectraStorage({ inMemory: true })
    const { profiles, scheduler } = storage
    try {
      const p = profiles.create({ name: 'RunnerEnv' })
      assert.throws(() => scheduler.createTask({}), ValidationError)

      const t = scheduler.createTask({
        name: 'SyncTask',
        profileId: p.id,
        scheduleExpr: '*/5 * * * *',
        nextRunAt: '2026-05-01T10:00:00.000Z',
      })
      assert.equal(scheduler.listTasks({ profileId: p.id, enabled: true }).length, 1)
      assert.equal(scheduler.findDueTasks('2026-05-01T10:01:00.000Z').length, 1)
      assert.equal(scheduler.updateTask(t.id, { description: 'updated', maxRetries: 2 }).maxRetries, 2)

      const run = scheduler.createRun({
        taskId: t.id,
        profileId: p.id,
        scheduledAt: '2026-05-01T10:00:00.000Z',
        maxAttempts: 3,
      })
      assert.equal(run.state, 'queued')
      assert.equal(run.fencingToken, 0)

      // Worker A claims lease -> fencingToken becomes 1
      const claimedA = scheduler.claimNextRun({
        leaseOwner: 'worker-A',
        leaseDurationMs: 10_000,
        nowIso: '2026-05-01T10:00:05.000Z',
      })
      assert.ok(claimedA)
      assert.equal(claimedA.id, run.id)
      assert.equal(claimedA.state, 'running')
      assert.equal(claimedA.attempt, 1)
      assert.equal(claimedA.fencingToken, 1)
      assert.equal(claimedA.leaseOwner, 'worker-A')

      // Nothing else to claim while lease active
      assert.equal(
        scheduler.claimNextRun({ leaseOwner: 'worker-B', nowIso: '2026-05-01T10:00:10.000Z' }),
        null,
      )

      // Heartbeat succeeds for worker-A, fails for wrong owner / wrong fencingToken
      assert.equal(
        scheduler.heartbeatRun(run.id, {
          leaseOwner: 'worker-A',
          fencingToken: 1,
          leaseDurationMs: 10_000,
          nowIso: '2026-05-01T10:00:10.000Z',
        }).ok,
        true,
      )
      assert.equal(
        scheduler.heartbeatRun(run.id, {
          leaseOwner: 'worker-B',
          fencingToken: 1,
          nowIso: '2026-05-01T10:00:11.000Z',
        }).ok,
        false,
      )

      // Lease expires at 10:00:20 -> Worker B reclaims it -> fencingToken becomes 2!
      const claimedB = scheduler.claimNextRun({
        leaseOwner: 'worker-B',
        leaseDurationMs: 30_000,
        nowIso: '2026-05-01T10:00:25.000Z',
      })
      assert.ok(claimedB)
      assert.equal(claimedB.leaseOwner, 'worker-B')
      assert.equal(claimedB.attempt, 2)
      assert.equal(claimedB.fencingToken, 2)

      // Stale Worker A tries to write back progress/completion with fencingToken=1 -> REJECTED!
      assert.throws(
        () =>
          scheduler.updateRunWithFencing(run.id, {
            fencingToken: 1,
            state: 'succeeded',
            result: { stale: true },
          }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'STALE_FENCING_TOKEN',
      )
      assert.throws(
        () =>
          scheduler.releaseLease(run.id, {
            leaseOwner: 'worker-A',
            fencingToken: 1,
          }),
        ConflictError,
      )

      // Worker B updates step progress, logs step, and completes with fencingToken=2
      const stepLog = scheduler.appendStepLog({
        runId: run.id,
        attempt: 2,
        stepIndex: 0,
        stepId: 's0',
        stepType: 'navigate',
        status: 'ok',
        durationMs: 120,
        output: { url: 'https://example.com' },
      })
      assert.equal(stepLog.stepType, 'navigate')
      assert.equal(scheduler.listStepLogs(run.id).length, 1)

      const done = scheduler.updateRunWithFencing(run.id, {
        fencingToken: 2,
        state: 'succeeded',
        currentStepIdx: 1,
        result: { ok: true },
        nowIso: '2026-05-01T10:00:30.000Z',
      })
      assert.equal(done.state, 'succeeded')
      assert.equal(done.leaseOwner, null)
      assert.deepEqual(done.result, { ok: true })
      assert.equal(scheduler.listRuns({ taskId: t.id, state: 'succeeded' }).length, 1)

      // Also test valid releaseLease flow on a second run
      const run2 = scheduler.createRun({ taskId: t.id, profileId: p.id })
      const c2 = scheduler.claimNextRun({ leaseOwner: 'worker-C' })
      assert.ok(c2)
      const rel = scheduler.releaseLease(run2.id, {
        leaseOwner: 'worker-C',
        fencingToken: c2.fencingToken,
        nextState: 'retry_wait',
        errorCode: 'E_TEMP',
      })
      assert.equal(rel.state, 'retry_wait')
      assert.equal(rel.leaseOwner, null)

      assert.deepEqual(scheduler.removeTask(t.id), { removed: true, id: t.id })
      assert.throws(() => scheduler.getTask(t.id), NotFoundError)
    } finally {
      storage.close()
    }
  })

  it('mcp repository: permissions & HITL atomic single-consume anti-replay and anti-tamper context binding', () => {
    const storage = openSpectraStorage({ inMemory: true })
    const { profiles, mcp } = storage
    try {
      const p1 = profiles.create({ name: 'McpEnv1' })
      const p2 = profiles.create({ name: 'McpEnv2' })

      assert.equal(mcp.getPolicy().defaultAccess, 'deny')
      assert.equal(mcp.setPolicy({ allowProfileCreation: true }).allowProfileCreation, true)
      assert.throws(() => mcp.setPolicy({ defaultAccess: 'invalid' }), ValidationError)

      const perm = mcp.upsertPermission(p1.id, {
        enabled: true,
        capabilities: ['read', 'interact', 'read'],
        domainAllow: ['example.com'],
        requireHitl: ['browser_eval'],
      })
      assert.deepEqual(perm.capabilities, ['read', 'interact'])
      assert.equal(mcp.listPermissions().length, 1)
      assert.equal(mcp.deletePermission(p1.id).deleted, true)

      // Create HITL request
      const req1 = mcp.createHitlRequest({
        requestHash: 'hash-abc',
        principalId: 'tok-1',
        profileId: p1.id,
        tool: 'browser_eval',
        riskSummary: 'Execute JS on page',
        expiresAt: '2026-05-01T12:00:00.000Z',
        nowIso: '2026-05-01T11:55:00.000Z',
      })
      assert.equal(mcp.listPendingHitlRequests({ nowIso: '2026-05-01T11:56:00.000Z' }).length, 1)

      // Cannot consume while still pending
      assert.throws(
        () =>
          mcp.consumeHitlApproval({
            id: req1.id,
            requestHash: 'hash-abc',
            principalId: 'tok-1',
            profileId: p1.id,
            tool: 'browser_eval',
            nowIso: '2026-05-01T11:56:00.000Z',
          }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'HITL_NOT_APPROVED',
      )

      // Approve once
      mcp.decideHitlRequest(req1.id, { decision: 'approved_once', nowIso: '2026-05-01T11:56:00.000Z' })
      assert.throws(
        () => mcp.decideHitlRequest(req1.id, { decision: 'denied', nowIso: '2026-05-01T11:56:01.000Z' }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'HITL_ALREADY_DECIDED',
      )

      // Context mismatch (tampered requestHash, wrong principal, wrong profile, wrong tool) rejected!
      for (const badCtx of [
        { requestHash: 'hash-TAMPERED', principalId: 'tok-1', profileId: p1.id, tool: 'browser_eval' },
        { requestHash: 'hash-abc', principalId: 'tok-OTHER', profileId: p1.id, tool: 'browser_eval' },
        { requestHash: 'hash-abc', principalId: 'tok-1', profileId: p2.id, tool: 'browser_eval' },
        { requestHash: 'hash-abc', principalId: 'tok-1', profileId: p1.id, tool: 'other_tool' },
      ]) {
        assert.throws(
          () => mcp.consumeHitlApproval({ id: req1.id, ...badCtx, nowIso: '2026-05-01T11:57:00.000Z' }),
          (err) => err instanceof ConflictError && err.details?.reasonCode === 'HITL_CONTEXT_MISMATCH',
        )
      }

      // First valid consume succeeds atomically
      const consumed = mcp.consumeHitlApproval({
        id: req1.id,
        requestHash: 'hash-abc',
        principalId: 'tok-1',
        profileId: p1.id,
        tool: 'browser_eval',
        nowIso: '2026-05-01T11:57:00.000Z',
      })
      assert.equal(consumed.consumed, true)
      assert.ok(consumed.request.consumedAt)

      // Replay attempt fails with HITL_ALREADY_CONSUMED
      assert.throws(
        () =>
          mcp.consumeHitlApproval({
            id: req1.id,
            requestHash: 'hash-abc',
            principalId: 'tok-1',
            profileId: p1.id,
            tool: 'browser_eval',
            nowIso: '2026-05-01T11:57:01.000Z',
          }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'HITL_ALREADY_CONSUMED',
      )

      // approved_session allows reuse before expiry, fails after expiry
      const reqSess = mcp.createHitlRequest({
        requestHash: 'hash-sess',
        principalId: 'tok-1',
        profileId: p1.id,
        tool: 'browser_click',
        riskSummary: 'Click buttons',
        expiresAt: '2026-05-01T12:00:00.000Z',
        nowIso: '2026-05-01T11:55:00.000Z',
      })
      mcp.decideHitlRequest(reqSess.id, { decision: 'approved_session', nowIso: '2026-05-01T11:55:30.000Z' })
      assert.equal(
        mcp.consumeHitlApproval({
          id: reqSess.id,
          requestHash: 'hash-sess',
          principalId: 'tok-1',
          profileId: p1.id,
          tool: 'browser_click',
          nowIso: '2026-05-01T11:56:00.000Z',
        }).consumed,
        true,
      )
      assert.equal(
        mcp.consumeHitlApproval({
          id: reqSess.id,
          requestHash: 'hash-sess',
          principalId: 'tok-1',
          profileId: p1.id,
          tool: 'browser_click',
          nowIso: '2026-05-01T11:57:00.000Z',
        }).consumed,
        true,
      )
      assert.throws(
        () =>
          mcp.consumeHitlApproval({
            id: reqSess.id,
            requestHash: 'hash-sess',
            principalId: 'tok-1',
            profileId: p1.id,
            tool: 'browser_click',
            nowIso: '2026-05-01T12:05:00.000Z',
          }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'HITL_EXPIRED',
      )

      // Expire stale pending requests
      const reqPending = mcp.createHitlRequest({
        requestHash: 'hash-exp',
        principalId: 'tok-1',
        tool: 't',
        riskSummary: 'r',
        expiresAt: '2026-05-01T12:00:00.000Z',
        nowIso: '2026-05-01T11:55:00.000Z',
      })
      assert.deepEqual(mcp.expireStaleHitlRequests('2026-05-01T12:01:00.000Z'), { expired: 1 })
      assert.equal(mcp.getHitlRequest(reqPending.id)?.decision, 'expired')
    } finally {
      storage.close()
    }
  })

  it('idempotency & api-tokens repositories: replay/conflict/expiry and SHA-256 hash-only storage/revocation', () => {
    const storage = openSpectraStorage({ inMemory: true })
    const { db, idempotency, apiTokens } = storage
    try {
      // Idempotency
      assert.throws(
        () => idempotency.save({ scope: '', key: 'k', requestHash: 'h', statusCode: 200 }),
        ValidationError,
      )
      const s1 = idempotency.save({
        scope: 'POST:/v1/profiles',
        key: 'idem-1',
        requestHash: 'req-hash-1',
        statusCode: 201,
        response: { id: 'p1' },
        ttlMs: 60_000,
        nowIso: '2026-05-01T10:00:00.000Z',
      })
      assert.equal(s1.replayed, false)
      assert.deepEqual(s1.record.response, { id: 'p1' })

      // Identical replay
      const s2 = idempotency.save({
        scope: 'POST:/v1/profiles',
        key: 'idem-1',
        requestHash: 'req-hash-1',
        statusCode: 201,
        response: { id: 'ignored' },
        nowIso: '2026-05-01T10:00:10.000Z',
      })
      assert.equal(s2.replayed, true)
      assert.deepEqual(s2.record.response, { id: 'p1' })

      // Different requestHash -> ConflictError
      assert.throws(
        () =>
          idempotency.save({
            scope: 'POST:/v1/profiles',
            key: 'idem-1',
            requestHash: 'req-hash-DIFFERENT',
            statusCode: 201,
            response: {},
            nowIso: '2026-05-01T10:00:15.000Z',
          }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'IDEMPOTENCY_CONFLICT',
      )

      // Get active vs expired auto-delete & purgeExpired
      assert.ok(idempotency.get('POST:/v1/profiles', 'idem-1', { nowIso: '2026-05-01T10:00:20.000Z' }))
      assert.equal(
        idempotency.get('POST:/v1/profiles', 'idem-1', { nowIso: '2026-05-01T10:02:00.000Z' }),
        null,
      )

      idempotency.save({
        scope: 's',
        key: 'k2',
        requestHash: 'h2',
        statusCode: 200,
        response: { ok: true },
        ttlMs: 5_000,
        nowIso: '2026-05-01T10:00:00.000Z',
      })
      assert.deepEqual(idempotency.purgeExpired('2026-05-01T10:01:00.000Z'), { purged: 1 })

      // API Tokens: only SHA-256 hash stored in DB
      assert.throws(() => hashApiToken(''), ValidationError)
      assert.throws(() => apiTokens.create({ name: '' }), ValidationError)

      const { token, record } = apiTokens.create({
        name: 'CI Runner',
        scope: 'mcp',
        capabilities: ['read', 'interact'],
        allowedProfiles: ['p1'],
        expiresAt: '2026-06-01T00:00:00.000Z',
      })
      assert.ok(token.startsWith('spv2_'))
      const rawRow = db.prepare('SELECT token_hash FROM api_tokens WHERE id = ?').get(record.id)
      assert.equal(rawRow.token_hash, hashApiToken(token))
      assert.notEqual(rawRow.token_hash, token)

      // Verify valid, touchLastUsed=false, wrong token, expired token, revoked token
      const v1 = apiTokens.verify(token, { nowIso: '2026-05-01T10:00:00.000Z' })
      assert.equal(v1?.id, record.id)
      assert.equal(v1?.lastUsedAt, '2026-05-01T10:00:00.000Z')
      assert.equal(
        apiTokens.verify(token, { nowIso: '2026-05-01T10:05:00.000Z', touchLastUsed: false })?.lastUsedAt,
        '2026-05-01T10:00:00.000Z',
      )
      assert.equal(apiTokens.verify('spv2_wrong_token'), null)
      assert.equal(apiTokens.verify(''), null)
      assert.equal(apiTokens.verify(token, { nowIso: '2026-07-01T00:00:00.000Z' }), null)

      // Revoke & list filtering
      const revoked = apiTokens.revoke(record.id, { nowIso: '2026-05-02T00:00:00.000Z' })
      assert.equal(revoked.revokedAt, '2026-05-02T00:00:00.000Z')
      assert.equal(apiTokens.verify(token, { nowIso: '2026-05-03T00:00:00.000Z' }), null)
      assert.equal(apiTokens.list().length, 0)
      assert.equal(apiTokens.list({ includeRevoked: true }).length, 1)
      assert.equal(apiTokens.get(record.id).id, record.id)
      assert.throws(() => apiTokens.revoke('no-such-id'), NotFoundError)

      assert.deepEqual(apiTokens.delete(record.id), { deleted: true, id: record.id })
      assert.throws(() => apiTokens.delete(record.id), NotFoundError)
      assert.throws(() => apiTokens.get(record.id), NotFoundError)
    } finally {
      storage.close()
    }
  })

  it('standalone repository factories work directly when passed db', () => {
    const db = openDatabase(':memory:')
    runMigrations(db, MIGRATIONS)
    try {
      const idemp = createIdempotencyRepository({ db })
      const tokens = createApiTokensRepository({ db })
      const kernels = createKernelsRepository({ db })
      const exts = createExtensionsRepository({ db })
      const mcp = createMcpRepository({ db })
      const kp = createKeyProvider({ inMemory: true })
      const secrets = createSecretsRepository({ db, cryptoVault: createCryptoVault({ db, keyProvider: kp }) })
      assert.equal(idemp.get('s', 'k'), null)
      assert.deepEqual(tokens.list(), [])
      assert.deepEqual(kernels.list(), [])
      assert.deepEqual(exts.list(), [])
      assert.deepEqual(mcp.listPermissions(), [])
      assert.deepEqual(secrets.list(), [])
      kp.zeroize()
    } finally {
      db.close()
    }
  })
})
