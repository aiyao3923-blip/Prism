// Spectra v2 信封加密金库：AES-256-GCM + 12 字节随机 IV + 结构化 AAD 绑定
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto'
import { SpectraError, ValidationError } from '../core/errors.mjs'
import { withTransaction } from './db.mjs'

export const VAULT_ALG = 'aes-256-gcm'
const IV_LENGTH = 12
const TAG_LENGTH = 16

function assertMasterKey(masterKey) {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) {
    throw new ValidationError('masterKey 必须是 32 字节 Buffer')
  }
}

function buildAad(secretId, purpose, keyId) {
  return Buffer.from(`spectra:v2:${secretId}:${purpose}:${keyId}`, 'utf8')
}

/**
 * 使用 AES-256-GCM + AAD 加密任意可 JSON 序列化的凭据载荷。
 * @param {Buffer} masterKey 32 字节主密钥
 * @param {{ secretId: string, purpose: string, keyId: string, payload: unknown }} input
 * @returns {{ iv_b64: string, tag_b64: string, ciphertext_b64: string, alg: string, key_id: string }}
 */
export function encryptPayload(masterKey, { secretId, purpose, keyId, payload }) {
  assertMasterKey(masterKey)
  if (typeof secretId !== 'string' || !secretId.trim()) {
    throw new ValidationError('secretId 必须是非空字符串')
  }
  if (typeof purpose !== 'string' || !purpose.trim()) {
    throw new ValidationError('purpose 必须是非空字符串')
  }
  if (typeof keyId !== 'string' || !keyId.trim()) {
    throw new ValidationError('keyId 必须是非空字符串')
  }

  const plaintext = Buffer.from(JSON.stringify(payload ?? null), 'utf8')
  const iv = randomBytes(IV_LENGTH)
  const aad = buildAad(secretId, purpose, keyId)
  const cipher = createCipheriv(VAULT_ALG, masterKey, iv)
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()

  return {
    iv_b64: iv.toString('base64'),
    tag_b64: tag.toString('base64'),
    ciphertext_b64: ciphertext.toString('base64'),
    alg: VAULT_ALG,
    key_id: keyId,
  }
}

/**
 * 校验 AAD 与 GCM 认证标签并解密凭据载荷；任何篡改或密钥不匹配均抛明确错误。
 * @param {Buffer} masterKey 32 字节主密钥
 * @param {{
 *   id?: string,
 *   secretId?: string,
 *   purpose: string,
 *   key_id: string,
 *   alg: string,
 *   iv_b64: string,
 *   tag_b64: string,
 *   ciphertext_b64: string,
 * }} row
 * @returns {unknown}
 */
export function decryptPayload(masterKey, row) {
  assertMasterKey(masterKey)
  if (!row || typeof row !== 'object') {
    throw new ValidationError('密文记录不能为空')
  }
  const secretId = row.id ?? row.secretId
  if (!secretId || !row.purpose || !row.key_id) {
    throw new ValidationError('密文记录缺少 AAD 绑定元数据 (id / purpose / key_id)')
  }
  if (row.alg !== VAULT_ALG) {
    throw new SpectraError('VAULT_UNSUPPORTED_ALG', `不支持的加密算法: ${row.alg}`, {
      status: 500,
    })
  }

  const iv = Buffer.from(String(row.iv_b64 ?? ''), 'base64')
  const tag = Buffer.from(String(row.tag_b64 ?? ''), 'base64')
  const ciphertext = Buffer.from(String(row.ciphertext_b64 ?? ''), 'base64')
  if (iv.length !== IV_LENGTH || tag.length !== TAG_LENGTH) {
    throw new SpectraError('VAULT_DECRYPT_FAILED', '密文信封 IV 或认证标签长度非法（疑似篡改）', {
      status: 500,
    })
  }

  const aad = buildAad(secretId, row.purpose, row.key_id)
  let plaintext
  try {
    const decipher = createDecipheriv(VAULT_ALG, masterKey, iv)
    decipher.setAAD(aad)
    decipher.setAuthTag(tag)
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  } catch {
    throw new SpectraError(
      'VAULT_DECRYPT_FAILED',
      '金库凭据解密认证失败：密文/标签/AAD 已被篡改或主密钥不匹配',
      { status: 500 },
    )
  }

  try {
    return JSON.parse(plaintext.toString('utf8'))
  } catch {
    throw new SpectraError('VAULT_PAYLOAD_CORRUPT', '金库凭据明文载荷 JSON 解析失败', {
      status: 500,
    })
  }
}

/**
 * 创建与 SQLite secrets 表绑定的加密金库服务。
 * @param {{ db: import('node:sqlite').DatabaseSync, keyProvider: ReturnType<import('./key-provider.mjs').createKeyProvider> }} deps
 */
export function createCryptoVault({ db, keyProvider }) {
  const selectByIdStmt = db.prepare(
    'SELECT id, purpose, key_id, alg, iv_b64, tag_b64, ciphertext_b64, created_at, updated_at FROM secrets WHERE id = ?',
  )
  const selectAllStmt = db.prepare(
    'SELECT id, purpose, key_id, alg, iv_b64, tag_b64, ciphertext_b64, created_at, updated_at FROM secrets ORDER BY created_at ASC',
  )
  const upsertStmt = db.prepare(`
    INSERT INTO secrets (id, purpose, key_id, alg, iv_b64, tag_b64, ciphertext_b64, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      purpose = excluded.purpose,
      key_id = excluded.key_id,
      alg = excluded.alg,
      iv_b64 = excluded.iv_b64,
      tag_b64 = excluded.tag_b64,
      ciphertext_b64 = excluded.ciphertext_b64,
      updated_at = excluded.updated_at
  `)
  const deleteStmt = db.prepare('DELETE FROM secrets WHERE id = ?')

  return {
    /**
     * 加密并写入（或更新）一条凭据，仅返回元数据，绝不返回明文。
     * @param {{ id?: string, purpose: string, payload: unknown }} input
     */
    putSecret({ id, purpose, payload }) {
      const secretId = id?.trim() || randomUUID()
      if (typeof purpose !== 'string' || !purpose.trim()) {
        throw new ValidationError('purpose 必须是非空字符串')
      }
      const nowIso = new Date().toISOString()
      const masterKey = keyProvider.getMasterKey()
      try {
        const keyId = keyProvider.keyId
        const enc = encryptPayload(masterKey, { secretId, purpose, keyId, payload })
        const existing = selectByIdStmt.get(secretId)
        const createdAt = existing ? String(existing.created_at) : nowIso
        upsertStmt.run(
          secretId,
          purpose,
          enc.key_id,
          enc.alg,
          enc.iv_b64,
          enc.tag_b64,
          enc.ciphertext_b64,
          createdAt,
          nowIso,
        )
        return { id: secretId, purpose, keyId: enc.key_id, alg: enc.alg, createdAt, updatedAt: nowIso }
      } finally {
        masterKey.fill(0)
      }
    },

    /**
     * 按 ID 读取并解密凭据载荷；不存在时返回 null，篡改或用途不匹配时抛明确错。
     * @param {string} id
     * @param {{ expectedPurpose?: string | null }} [options]
     */
    getSecret(id, { expectedPurpose = null } = {}) {
      const row = /** @type {Record<string, unknown> | undefined} */ (selectByIdStmt.get(id))
      if (!row) return null
      if (expectedPurpose && row.purpose !== expectedPurpose) {
        throw new SpectraError(
          'VAULT_PURPOSE_MISMATCH',
          `凭据用途不匹配: 期望 ${expectedPurpose}，实际为 ${String(row.purpose)}`,
          { status: 403 },
        )
      }
      const masterKey = keyProvider.getMasterKey()
      try {
        return decryptPayload(masterKey, /** @type {never} */ ({ ...row }))
      } finally {
        masterKey.fill(0)
      }
    },

    /**
     * 读取包含元数据与解密载荷的完整记录。
     * @param {string} id
     * @param {{ expectedPurpose?: string | null }} [options]
     */
    getSecretRecord(id, { expectedPurpose = null } = {}) {
      const row = /** @type {Record<string, unknown> | undefined} */ (selectByIdStmt.get(id))
      if (!row) return null
      if (expectedPurpose && row.purpose !== expectedPurpose) {
        throw new SpectraError(
          'VAULT_PURPOSE_MISMATCH',
          `凭据用途不匹配: 期望 ${expectedPurpose}，实际为 ${String(row.purpose)}`,
          { status: 403 },
        )
      }
      const masterKey = keyProvider.getMasterKey()
      try {
        const payload = decryptPayload(masterKey, /** @type {never} */ ({ ...row }))
        return {
          id: String(row.id),
          purpose: String(row.purpose),
          keyId: String(row.key_id),
          alg: String(row.alg),
          createdAt: String(row.created_at),
          updatedAt: String(row.updated_at),
          payload,
        }
      } finally {
        masterKey.fill(0)
      }
    },

    /**
     * 删除凭据记录。
     * @param {string} id
     */
    deleteSecret(id) {
      const info = deleteStmt.run(id)
      return { deleted: Number(info.changes) > 0, id }
    },

    /**
     * 原子轮换主密钥并重加密金库内全部密文（带新随机 IV 与新 key_id AAD）。
     * @param {Buffer | string | null} [nextKey]
     */
    rotateAllSecrets(nextKey = null) {
      return withTransaction(db, () => {
        const rows = selectAllStmt.all().map((row) => ({ ...row }))
        const oldKey = keyProvider.getMasterKey()
        /** @type {Array<{ id: string, purpose: string, createdAt: string, payload: unknown }>} */
        const decrypted = []
        try {
          for (const row of rows) {
            decrypted.push({
              id: String(row.id),
              purpose: String(row.purpose),
              createdAt: String(row.created_at),
              payload: decryptPayload(oldKey, /** @type {never} */ (row)),
            })
          }
        } finally {
          oldKey.fill(0)
        }

        const rotated = keyProvider.rotateMasterKey(nextKey)
        const newKey = keyProvider.getMasterKey()
        const nowIso = new Date().toISOString()
        try {
          for (const item of decrypted) {
            const enc = encryptPayload(newKey, {
              secretId: item.id,
              purpose: item.purpose,
              keyId: rotated.keyId,
              payload: item.payload,
            })
            upsertStmt.run(
              item.id,
              item.purpose,
              enc.key_id,
              enc.alg,
              enc.iv_b64,
              enc.tag_b64,
              enc.ciphertext_b64,
              item.createdAt,
              nowIso,
            )
          }
          return {
            rotatedCount: decrypted.length,
            previousKeyId: rotated.previousKeyId,
            keyId: rotated.keyId,
            persisted: rotated.persisted,
          }
        } finally {
          newKey.fill(0)
          rotated.previousKey.fill(0)
        }
      })
    },
  }
}
