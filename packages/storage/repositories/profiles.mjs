// 环境档案仓库（永不返回明文代理密码；事务内单调递增 serial_number 修 N6）
import { randomUUID } from 'node:crypto'
import { NotFoundError, ValidationError } from '../../core/errors.mjs'
import { withTransaction } from '../db.mjs'

const SERIAL_SEQ_SETTING_KEY = 'profile_serial_seq'

function parseJsonSafe(raw, fallback) {
  try {
    return JSON.parse(String(raw ?? ''))
  } catch {
    return fallback
  }
}

function normalizeProxyInput(proxyInput) {
  const raw = proxyInput && typeof proxyInput === 'object' ? { ...proxyInput } : {}
  const type = String(raw.type ?? raw.protocol ?? 'direct').trim() || 'direct'
  const host = String(raw.host ?? '').trim()
  const portNum = Number(raw.port ?? 0)
  const port = Number.isInteger(portNum) && portNum > 0 && portNum <= 65535 ? portNum : 0

  const hasUsernameKey = Object.hasOwn(raw, 'username')
  const hasPasswordKey = Object.hasOwn(raw, 'password')
  const username = hasUsernameKey ? String(raw.username ?? '') : undefined
  const password = hasPasswordKey ? String(raw.password ?? '') : undefined
  const clearAuth = Boolean(raw.clearAuth) || (hasUsernameKey && hasPasswordKey && !username && !password)

  const meta = { ...raw }
  delete meta.type
  delete meta.protocol
  delete meta.host
  delete meta.port
  delete meta.username
  delete meta.password
  delete meta.clearAuth
  delete meta.hasAuth
  delete meta.secretId

  return {
    type,
    host,
    port,
    hasAuthKeys: hasUsernameKey || hasPasswordKey,
    clearAuth,
    credentials:
      !clearAuth && (username || password) ? { username: username ?? '', password: password ?? '' } : null,
    meta,
  }
}

function mapProfileRow(row, extensionIds = []) {
  const proxyMeta = parseJsonSafe(row.proxy_meta_json, {})
  // 再次防御性剥离可能残留在 meta 中的敏感键
  delete proxyMeta.password
  delete proxyMeta.username

  return {
    id: String(row.id),
    serialNumber: Number(row.serial_number),
    name: String(row.name),
    groupName: String(row.group_name ?? ''),
    color: String(row.color ?? '#3b82f6'),
    note: String(row.note ?? ''),
    favorite: Number(row.favorite) === 1,
    kernelId: row.kernel_id ? String(row.kernel_id) : null,
    proxy: {
      ...proxyMeta,
      type: String(row.proxy_type ?? 'direct'),
      host: String(row.proxy_host ?? ''),
      port: Number(row.proxy_port ?? 0),
      hasAuth: Boolean(row.proxy_secret_id),
      secretId: row.proxy_secret_id ? String(row.proxy_secret_id) : null,
    },
    fingerprint: parseJsonSafe(row.fingerprint_json, {}),
    window: parseJsonSafe(row.window_json, {}),
    startUrls: parseJsonSafe(row.start_urls_json, []),
    tags: parseJsonSafe(row.tags_json, []),
    extensionIds,
    lastLaunchedAt: row.last_launched_at ? String(row.last_launched_at) : null,
    deletedAt: row.deleted_at ? String(row.deleted_at) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  }
}

/**
 * 创建环境档案仓库。
 * @param {{
 *   db: import('node:sqlite').DatabaseSync,
 *   cryptoVault: ReturnType<import('../crypto-vault.mjs').createCryptoVault>,
 * }} deps
 */
export function createProfilesRepository({ db, cryptoVault }) {
  const selectByIdStmt = db.prepare('SELECT * FROM profiles WHERE id = ?')
  const selectExtIdsStmt = db.prepare(
    'SELECT extension_id FROM profile_extensions WHERE profile_id = ? ORDER BY created_at ASC',
  )
  const insertProfileStmt = db.prepare(`
    INSERT INTO profiles (
      id, serial_number, name, group_name, color, note, favorite,
      kernel_id, proxy_type, proxy_host, proxy_port, proxy_secret_id, proxy_meta_json,
      fingerprint_json, window_json, start_urls_json, tags_json,
      last_launched_at, deleted_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)
  const insertProfileExtStmt = db.prepare(
    'INSERT OR IGNORE INTO profile_extensions (profile_id, extension_id, created_at) VALUES (?, ?, ?)',
  )
  const deleteProfileExtStmt = db.prepare('DELETE FROM profile_extensions WHERE profile_id = ?')
  const selectSeqSettingStmt = db.prepare('SELECT value_json FROM settings WHERE key = ?')
  const upsertSeqSettingStmt = db.prepare(
    'INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)',
  )
  const selectMaxSerialStmt = db.prepare('SELECT COALESCE(MAX(serial_number), 0) AS max_serial FROM profiles')

  function getExtensionIds(profileId) {
    return selectExtIdsStmt.all(profileId).map((r) => String(r.extension_id))
  }

  function allocateNextSerialTx(nowIso) {
    const seqRow = /** @type {{ value_json: string } | undefined} */ (
      selectSeqSettingStmt.get(SERIAL_SEQ_SETTING_KEY)
    )
    const storedSeq = seqRow ? Number(parseJsonSafe(seqRow.value_json, 0)) || 0 : 0
    const maxRow = /** @type {{ max_serial: number } | undefined} */ (selectMaxSerialStmt.get())
    const maxSerial = Number(maxRow?.max_serial ?? 0)
    const nextSerial = Math.max(storedSeq, maxSerial) + 1
    upsertSeqSettingStmt.run(SERIAL_SEQ_SETTING_KEY, JSON.stringify(nextSerial), nowIso)
    return nextSerial
  }

  /** @param {Record<string, unknown>} [input] */
  function createOneInTx(input = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new ValidationError('环境草稿必须是对象')
    }
    /** @type {Record<string, unknown>} */
    const draft = input
    const nowIso = new Date().toISOString()
    const serialNumber = allocateNextSerialTx(nowIso)
    const id = typeof draft.id === 'string' && draft.id.trim() ? draft.id.trim() : randomUUID()
    const name = String(draft.name ?? '').trim() || `环境 ${serialNumber}`
    const groupName = String(draft.groupName ?? draft.group ?? '').trim()
    const color = String(draft.color ?? '#3b82f6').trim() || '#3b82f6'
    const note = String(draft.note ?? '')
    const favorite = draft.favorite ? 1 : 0
    const kernelId = draft.kernelId ? String(draft.kernelId) : null

    const proxyNorm = normalizeProxyInput(draft.proxy)
    let proxySecretId = null
    if (proxyNorm.credentials) {
      const secretMeta = cryptoVault.putSecret({
        purpose: 'proxy_auth',
        payload: proxyNorm.credentials,
      })
      proxySecretId = secretMeta.id
    }

    const fingerprint = draft.fingerprint && typeof draft.fingerprint === 'object' ? draft.fingerprint : {}
    const windowCfg = draft.window && typeof draft.window === 'object' ? draft.window : {}
    const startUrls = Array.isArray(draft.startUrls) ? draft.startUrls.map(String) : []
    const tags = Array.isArray(draft.tags)
      ? [...new Set(draft.tags.map((t) => String(t).trim()).filter(Boolean))]
      : []
    const extensionIds = Array.isArray(draft.extensionIds)
      ? [...new Set(draft.extensionIds.map((e) => String(e).trim()).filter(Boolean))]
      : []

    insertProfileStmt.run(
      id,
      serialNumber,
      name,
      groupName,
      color,
      note,
      favorite,
      kernelId,
      proxyNorm.type,
      proxyNorm.host,
      proxyNorm.port,
      proxySecretId,
      JSON.stringify(proxyNorm.meta),
      JSON.stringify(fingerprint),
      JSON.stringify(windowCfg),
      JSON.stringify(startUrls),
      JSON.stringify(tags),
      null,
      null,
      nowIso,
      nowIso,
    )

    for (const extId of extensionIds) {
      insertProfileExtStmt.run(id, extId, nowIso)
    }

    const createdRow = selectByIdStmt.get(id)
    return mapProfileRow(createdRow, getExtensionIds(id))
  }

  return {
    /**
     * 分页与多条件检索环境列表（永不返回明文代理密码）。
     */
    list({
      group = null,
      tag = null,
      q = null,
      favorite = undefined,
      includeDeleted = false,
      limit = 100,
      offset = 0,
    } = {}) {
      const clauses = []
      const params = []

      if (!includeDeleted) {
        clauses.push('deleted_at IS NULL')
      }
      if (typeof group === 'string' && group.length > 0) {
        clauses.push('group_name = ?')
        params.push(group)
      }
      if (typeof favorite === 'boolean') {
        clauses.push('favorite = ?')
        params.push(favorite ? 1 : 0)
      }
      if (typeof tag === 'string' && tag.trim().length > 0) {
        clauses.push('EXISTS (SELECT 1 FROM json_each(tags_json) WHERE value = ?)')
        params.push(tag.trim())
      }
      if (typeof q === 'string' && q.trim().length > 0) {
        const pattern = `%${q.trim().toLowerCase()}%`
        clauses.push(
          '(LOWER(name) LIKE ? OR LOWER(note) LIKE ? OR LOWER(group_name) LIKE ? OR CAST(serial_number AS TEXT) LIKE ?)',
        )
        params.push(pattern, pattern, pattern, pattern)
      }

      const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : ''
      const safeLimit = Math.min(1000, Math.max(1, Number(limit) || 100))
      const safeOffset = Math.max(0, Number(offset) || 0)

      const countRow = /** @type {{ total: number }} */ (
        db.prepare(`SELECT COUNT(*) AS total FROM profiles ${whereSql}`).get(...params)
      )
      const rows = db
        .prepare(`SELECT * FROM profiles ${whereSql} ORDER BY serial_number ASC LIMIT ? OFFSET ?`)
        .all(...params, safeLimit, safeOffset)

      return {
        items: rows.map((row) => mapProfileRow(row, getExtensionIds(String(row.id)))),
        total: Number(countRow?.total ?? 0),
        limit: safeLimit,
        offset: safeOffset,
      }
    },

    get(id, { includeDeleted = false } = {}) {
      const row = /** @type {Record<string, unknown> | undefined} */ (selectByIdStmt.get(id))
      if (!row || (!includeDeleted && row.deleted_at)) {
        throw new NotFoundError(`环境不存在: ${id}`)
      }
      return mapProfileRow(row, getExtensionIds(String(row.id)))
    },

    /**
     * 仅供内部启动器/代理桥在运行时按需解密代理凭据，绝不通过常规列表 API 暴露。
     */
    getProxyCredentials(id) {
      const row = /** @type {Record<string, unknown> | undefined} */ (selectByIdStmt.get(id))
      if (!row || row.deleted_at) {
        throw new NotFoundError(`环境不存在: ${id}`)
      }
      if (!row.proxy_secret_id) return null
      return /** @type {{ username: string, password: string } | null} */ (
        cryptoVault.getSecret(String(row.proxy_secret_id), { expectedPurpose: 'proxy_auth' })
      )
    },

    create(draft = {}) {
      return withTransaction(db, () => createOneInTx(draft))
    },

    createBatch(drafts) {
      if (!Array.isArray(drafts) || drafts.length === 0) {
        throw new ValidationError('createBatch 需要非空数组')
      }
      return withTransaction(db, () => drafts.map((draft) => createOneInTx(draft)))
    },

    /**
     * @param {string} id
     * @param {Record<string, unknown>} [inputPatch]
     */
    update(id, inputPatch = {}) {
      if (!inputPatch || typeof inputPatch !== 'object' || Array.isArray(inputPatch)) {
        throw new ValidationError('更新补丁必须是对象')
      }
      /** @type {Record<string, unknown>} */
      const patch = inputPatch
      return withTransaction(db, () => {
        const current = /** @type {Record<string, import('node:sqlite').SQLInputValue> | undefined} */ (
          selectByIdStmt.get(id)
        )
        if (!current || current.deleted_at) {
          throw new NotFoundError(`环境不存在: ${id}`)
        }
        const nowIso = new Date().toISOString()

        const name =
          patch.name !== undefined ? String(patch.name).trim() || String(current.name) : String(current.name)
        const groupName =
          patch.groupName !== undefined
            ? String(patch.groupName).trim()
            : patch.group !== undefined
              ? String(patch.group).trim()
              : String(current.group_name)
        const color =
          patch.color !== undefined
            ? String(patch.color).trim() || String(current.color)
            : String(current.color)
        const note = patch.note !== undefined ? String(patch.note) : String(current.note)
        const favorite = patch.favorite !== undefined ? (patch.favorite ? 1 : 0) : Number(current.favorite)
        const kernelId =
          patch.kernelId !== undefined ? (patch.kernelId ? String(patch.kernelId) : null) : current.kernel_id
        const lastLaunchedAt =
          patch.lastLaunchedAt !== undefined
            ? patch.lastLaunchedAt
              ? String(patch.lastLaunchedAt)
              : null
            : current.last_launched_at

        let proxyType = String(current.proxy_type)
        let proxyHost = String(current.proxy_host)
        let proxyPort = Number(current.proxy_port)
        let proxySecretId = current.proxy_secret_id ? String(current.proxy_secret_id) : null
        let proxyMeta = parseJsonSafe(current.proxy_meta_json, {})

        if (patch.proxy !== undefined) {
          const patchProxyObj =
            patch.proxy && typeof patch.proxy === 'object'
              ? /** @type {Record<string, unknown>} */ (patch.proxy)
              : {}
          const mergedProxy = {
            ...proxyMeta,
            type: proxyType,
            host: proxyHost,
            port: proxyPort,
            ...patchProxyObj,
          }
          const norm = normalizeProxyInput(mergedProxy)
          proxyType = norm.type
          proxyHost = norm.host
          proxyPort = norm.port
          proxyMeta = norm.meta

          if (norm.clearAuth) {
            if (proxySecretId) {
              cryptoVault.deleteSecret(proxySecretId)
              proxySecretId = null
            }
          } else if (norm.credentials) {
            const existingCreds = proxySecretId
              ? /** @type {{ username?: string, password?: string } | null} */ (
                  cryptoVault.getSecret(proxySecretId, { expectedPurpose: 'proxy_auth' })
                )
              : null
            const mergedCreds = {
              username: Object.hasOwn(patchProxyObj, 'username')
                ? norm.credentials.username
                : (existingCreds?.username ?? ''),
              password: Object.hasOwn(patchProxyObj, 'password')
                ? norm.credentials.password
                : (existingCreds?.password ?? ''),
            }
            const stored = cryptoVault.putSecret({
              id: proxySecretId ?? undefined,
              purpose: 'proxy_auth',
              payload: mergedCreds,
            })
            proxySecretId = stored.id
          }
        }

        const fingerprint =
          patch.fingerprint && typeof patch.fingerprint === 'object'
            ? {
                ...parseJsonSafe(current.fingerprint_json, {}),
                .../** @type {Record<string, unknown>} */ (patch.fingerprint),
              }
            : parseJsonSafe(current.fingerprint_json, {})
        const windowCfg =
          patch.window && typeof patch.window === 'object'
            ? {
                ...parseJsonSafe(current.window_json, {}),
                .../** @type {Record<string, unknown>} */ (patch.window),
              }
            : parseJsonSafe(current.window_json, {})
        const startUrls =
          patch.startUrls !== undefined
            ? Array.isArray(patch.startUrls)
              ? patch.startUrls.map(String)
              : []
            : parseJsonSafe(current.start_urls_json, [])
        const tags =
          patch.tags !== undefined
            ? Array.isArray(patch.tags)
              ? [...new Set(patch.tags.map((t) => String(t).trim()).filter(Boolean))]
              : []
            : parseJsonSafe(current.tags_json, [])

        db.prepare(`
          UPDATE profiles SET
            name = ?, group_name = ?, color = ?, note = ?, favorite = ?, kernel_id = ?,
            proxy_type = ?, proxy_host = ?, proxy_port = ?, proxy_secret_id = ?, proxy_meta_json = ?,
            fingerprint_json = ?, window_json = ?, start_urls_json = ?, tags_json = ?,
            last_launched_at = ?, updated_at = ?
          WHERE id = ?
        `).run(
          name,
          groupName,
          color,
          note,
          favorite,
          kernelId,
          proxyType,
          proxyHost,
          proxyPort,
          proxySecretId,
          JSON.stringify(proxyMeta),
          JSON.stringify(fingerprint),
          JSON.stringify(windowCfg),
          JSON.stringify(startUrls),
          JSON.stringify(tags),
          lastLaunchedAt,
          nowIso,
          id,
        )

        if (Array.isArray(patch.extensionIds)) {
          deleteProfileExtStmt.run(id)
          for (const extId of new Set(patch.extensionIds.map((e) => String(e).trim()).filter(Boolean))) {
            insertProfileExtStmt.run(id, extId, nowIso)
          }
        }

        return mapProfileRow(selectByIdStmt.get(id), getExtensionIds(id))
      })
    },

    softDelete(id) {
      const nowIso = new Date().toISOString()
      const info = db
        .prepare('UPDATE profiles SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL')
        .run(nowIso, nowIso, id)
      if (Number(info.changes) === 0) {
        throw new NotFoundError(`环境不存在或已在回收站: ${id}`)
      }
      return { id, deletedAt: nowIso }
    },

    restore(id) {
      const nowIso = new Date().toISOString()
      const info = db
        .prepare(
          'UPDATE profiles SET deleted_at = NULL, updated_at = ? WHERE id = ? AND deleted_at IS NOT NULL',
        )
        .run(nowIso, id)
      if (Number(info.changes) === 0) {
        throw new NotFoundError(`回收站中不存在该环境: ${id}`)
      }
      return mapProfileRow(selectByIdStmt.get(id), getExtensionIds(id))
    },

    purge(id) {
      return withTransaction(db, () => {
        const row = /** @type {Record<string, unknown> | undefined} */ (selectByIdStmt.get(id))
        if (!row) {
          throw new NotFoundError(`环境不存在: ${id}`)
        }
        const secretId = row.proxy_secret_id ? String(row.proxy_secret_id) : null
        db.prepare('DELETE FROM profiles WHERE id = ?').run(id)
        if (secretId) {
          cryptoVault.deleteSecret(secretId)
        }
        return { purged: true, id }
      })
    },

    /**
     * 导出环境包（默认永不导出明文代理密码）。
     * @param {string[] | null} [ids]
     */
    exportBundle(ids = null) {
      let rows
      if (Array.isArray(ids) && ids.length > 0) {
        const placeholders = ids.map(() => '?').join(', ')
        rows = db
          .prepare(
            `SELECT * FROM profiles WHERE id IN (${placeholders}) AND deleted_at IS NULL ORDER BY serial_number ASC`,
          )
          .all(...ids)
      } else {
        rows = db.prepare('SELECT * FROM profiles WHERE deleted_at IS NULL ORDER BY serial_number ASC').all()
      }

      return {
        schemaVersion: 2,
        exportedAt: new Date().toISOString(),
        profiles: rows.map((row) => mapProfileRow(row, getExtensionIds(String(row.id)))),
      }
    },

    /**
     * 导入环境包：单事务分配新 ID 与单调递增序号，自动将代理密码剥离入金库。
     * @param {{ profiles?: Array<Record<string, unknown>> } | Array<Record<string, unknown>>} bundle
     */
    importBundle(bundle) {
      const incoming = Array.isArray(bundle)
        ? bundle
        : Array.isArray(bundle?.profiles)
          ? bundle.profiles
          : null
      if (!incoming || incoming.length === 0) {
        throw new ValidationError('导入包中不包含任何环境记录')
      }
      return withTransaction(db, () => {
        const created = []
        for (const item of incoming) {
          if (!item || typeof item !== 'object' || Array.isArray(item)) continue
          const draft = { ...item }
          delete draft.id
          delete draft.serialNumber
          // 若导出包携带了非本地扩展 ID，过滤仅保留本地存在的扩展
          if (Array.isArray(draft.extensionIds) && draft.extensionIds.length > 0) {
            const validExts = draft.extensionIds.filter((extId) =>
              Boolean(db.prepare('SELECT 1 FROM extensions WHERE id = ?').get(String(extId))),
            )
            draft.extensionIds = validExts
          }
          // 过滤不存在的本地 kernelId
          if (
            draft.kernelId &&
            !db.prepare('SELECT 1 FROM kernels WHERE id = ?').get(String(draft.kernelId))
          ) {
            draft.kernelId = null
          }
          created.push(createOneInTx(draft))
        }
        return { created: created.length, profiles: created }
      })
    },
  }
}
