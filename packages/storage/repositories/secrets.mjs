// 凭据金库仓库（列表与元数据查询绝不返回明文或密文）
import { NotFoundError } from '../../core/errors.mjs'

function mapSecretMeta(row) {
  return {
    id: String(row.id),
    purpose: String(row.purpose),
    keyId: String(row.key_id),
    alg: String(row.alg),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  }
}

/**
 * @param {{
 *   db: import('node:sqlite').DatabaseSync,
 *   cryptoVault: ReturnType<import('../crypto-vault.mjs').createCryptoVault>,
 * }} deps
 */
export function createSecretsRepository({ db, cryptoVault }) {
  const selectMetaStmt = db.prepare(
    'SELECT id, purpose, key_id, alg, created_at, updated_at FROM secrets WHERE id = ?',
  )

  return {
    list({ purpose = null } = {}) {
      const rows = purpose
        ? db
            .prepare(
              'SELECT id, purpose, key_id, alg, created_at, updated_at FROM secrets WHERE purpose = ? ORDER BY created_at ASC',
            )
            .all(purpose)
        : db
            .prepare(
              'SELECT id, purpose, key_id, alg, created_at, updated_at FROM secrets ORDER BY created_at ASC',
            )
            .all()
      return rows.map((row) => mapSecretMeta(row))
    },

    getMetadata(id) {
      const row = selectMetaStmt.get(id)
      if (!row) throw new NotFoundError(`凭据不存在: ${id}`)
      return mapSecretMeta(row)
    },

    put(input) {
      return cryptoVault.putSecret(input)
    },

    getDecrypted(id, options) {
      return cryptoVault.getSecret(id, options)
    },

    delete(id) {
      return cryptoVault.deleteSecret(id)
    },

    rotateAll(nextKey = null) {
      return cryptoVault.rotateAllSecrets(nextKey)
    },
  }
}
