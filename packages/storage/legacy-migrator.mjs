// Spectra v2 旧版 vault/*.json 无损安全迁移器（落实 B4 + N2）
// - 仅按标准文件名检测旧 JSON（零历史品牌硬编码）
// - 迁移前强制使用 masterKey AES-256-GCM 加密备份为 vault/legacy-backup-<ts>.enc（零明文副本）+ ACL + 过期清理
// - 幂等守卫 settings('legacy_migration_v1') 防重复导入
// - 单事务原子导入 + PRAGMA foreign_key_check + 损坏条目脱敏入 legacy_migration_quarantine
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { ConflictError, SpectraError, ValidationError } from '../core/errors.mjs'
import { restrictPathAcl } from '../core/paths.mjs'
import { redactObject, redactSensitiveText } from '../core/redaction.mjs'
import { withTransaction } from './db.mjs'

export const LEGACY_MIGRATION_SETTING_KEY = 'legacy_migration_v1'
const BACKUP_FILE_PREFIX = 'legacy-backup-'
const BACKUP_FILE_SUFFIX = '.enc'
const TIME_PATTERN = /^(?:[01]\d|2[0-3]):[0-5]\d$/

const LEGACY_REL_PATHS = ['extensions.json', 'profiles.json', 'mcp/permissions.json', 'scheduler/tasks.json']

/**
 * 将旧版 daily / weekly 调度结构转换为标准 5 段 Cron 表达式。
 * @param {Record<string, unknown>} schedule
 * @returns {{ scheduleKind: string, scheduleExpr: string } | null}
 */
export function convertLegacyScheduleToCron(schedule) {
  if (!schedule || typeof schedule !== 'object') return null
  const kind = String(schedule.kind ?? '')

  if (kind === 'once') {
    const runAt = typeof schedule.runAt === 'string' ? schedule.runAt.trim() : ''
    if (!runAt || !Number.isFinite(Date.parse(runAt))) return null
    return { scheduleKind: 'once', scheduleExpr: new Date(Date.parse(runAt)).toISOString() }
  }

  if (kind === 'cron') {
    const expr = typeof schedule.expr === 'string' ? schedule.expr.trim() : ''
    if (expr.length === 0 || expr.split(/\s+/).length !== 5) return null
    return { scheduleKind: 'cron', scheduleExpr: expr }
  }

  if (kind === 'daily' || kind === 'weekly') {
    const time = typeof schedule.time === 'string' ? schedule.time.trim() : ''
    if (!TIME_PATTERN.test(time)) return null
    const [hourStr, minStr] = time.split(':')
    const hour = Number(hourStr)
    const minute = Number(minStr)
    if (kind === 'daily') {
      return { scheduleKind: 'cron', scheduleExpr: `${minute} ${hour} * * *` }
    }
    const rawWeekdays = Array.isArray(schedule.weekdays) ? schedule.weekdays : []
    const weekdays = [...new Set(rawWeekdays.map(Number))]
      .filter((day) => Number.isInteger(day) && day >= 0 && day <= 6)
      .sort((a, b) => a - b)
    if (weekdays.length === 0) return null
    return { scheduleKind: 'cron', scheduleExpr: `${minute} ${hour} * * ${weekdays.join(',')}` }
  }

  return null
}

function writeEncryptedBackup({ vaultDir, filesMap, masterKey, keyId, nowDate, retentionDays }) {
  const tsSlug = nowDate.toISOString().replace(/[:.]/g, '-')
  const expiresAt = new Date(nowDate.getTime() + retentionDays * 86_400_000).toISOString()
  const backupPath = join(vaultDir, `${BACKUP_FILE_PREFIX}${tsSlug}${BACKUP_FILE_SUFFIX}`)
  const bundle = {
    version: 1,
    createdAt: nowDate.toISOString(),
    expiresAt,
    files: filesMap,
  }
  const plaintext = Buffer.from(JSON.stringify(bundle), 'utf8')
  const iv = randomBytes(12)
  const aad = Buffer.from(`spectra:v2:legacy-backup:${tsSlug}:${keyId}`, 'utf8')
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv)
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()

  const envelope = {
    version: 1,
    alg: 'aes-256-gcm',
    key_id: keyId,
    ts_slug: tsSlug,
    createdAt: nowDate.toISOString(),
    expiresAt,
    fileCount: Object.keys(filesMap).length,
    iv_b64: iv.toString('base64'),
    tag_b64: tag.toString('base64'),
    ciphertext_b64: ciphertext.toString('base64'),
  }

  mkdirSync(dirname(backupPath), { recursive: true })
  const tmpPath = `${backupPath}.${process.pid}.tmp`
  writeFileSync(tmpPath, `${JSON.stringify(envelope, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  renameSync(tmpPath, backupPath)
  try {
    restrictPathAcl(backupPath)
  } catch {
    // 忽略不支持 ACL 工具的环境
  }
  return { backupPath, expiresAt }
}

/**
 * 解密加密备份包（供恢复工具与验收测试使用）。
 * @param {Buffer} masterKey
 * @param {string} backupPath
 */
export function decryptLegacyBackup(masterKey, backupPath) {
  const raw = JSON.parse(readFileSync(backupPath, 'utf8'))
  const iv = Buffer.from(String(raw.iv_b64 ?? ''), 'base64')
  const tag = Buffer.from(String(raw.tag_b64 ?? ''), 'base64')
  const ciphertext = Buffer.from(String(raw.ciphertext_b64 ?? ''), 'base64')
  const aad = Buffer.from(`spectra:v2:legacy-backup:${raw.ts_slug}:${raw.key_id}`, 'utf8')
  try {
    const decipher = createDecipheriv('aes-256-gcm', masterKey, iv)
    decipher.setAAD(aad)
    decipher.setAuthTag(tag)
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    return JSON.parse(plain.toString('utf8'))
  } catch {
    throw new SpectraError('BACKUP_DECRYPT_FAILED', '旧数据加密备份解密失败（密文损坏或密钥不匹配）', {
      status: 500,
    })
  }
}

/**
 * 清理已过期的旧数据加密备份文件。
 * @param {string} vaultDir
 * @param {() => Date} [now]
 * @returns {{ scanned: number, purged: number, kept: number, purgedFiles: string[] }}
 */
export function purgeExpiredBackups(vaultDir, now = () => new Date()) {
  if (!vaultDir || !existsSync(vaultDir)) {
    return { scanned: 0, purged: 0, kept: 0, purgedFiles: [] }
  }
  const nowMs = now().getTime()
  const entries = readdirSync(vaultDir).filter(
    (name) => name.startsWith(BACKUP_FILE_PREFIX) && name.endsWith(BACKUP_FILE_SUFFIX),
  )
  const purgedFiles = []
  let kept = 0

  for (const name of entries) {
    const fullPath = join(vaultDir, name)
    let expired = false
    try {
      const meta = JSON.parse(readFileSync(fullPath, 'utf8'))
      const expMs = Date.parse(String(meta.expiresAt ?? ''))
      if (Number.isFinite(expMs) && expMs <= nowMs) {
        expired = true
      }
    } catch {
      // 无法解析元数据时不误删，由管理员处理
      expired = false
    }
    if (expired) {
      unlinkSync(fullPath)
      purgedFiles.push(fullPath)
    } else {
      kept += 1
    }
  }

  return {
    scanned: entries.length,
    purged: purgedFiles.length,
    kept,
    purgedFiles,
  }
}

function safeQuarantineRaw(rawValue) {
  if (typeof rawValue === 'string') {
    return JSON.stringify({ rawText: redactSensitiveText(rawValue).slice(0, 4000) })
  }
  return JSON.stringify(redactObject(rawValue))
}

function stripProxySecrets(rawProxy) {
  const proxy = rawProxy && typeof rawProxy === 'object' ? { ...rawProxy } : {}
  const username = typeof proxy.username === 'string' ? proxy.username : ''
  const password = typeof proxy.password === 'string' ? proxy.password : ''
  const hasAuth = Boolean(username || password)
  const type = String(proxy.type ?? proxy.protocol ?? 'direct').trim() || 'direct'
  const host = String(proxy.host ?? '').trim()
  const portNum = Number(proxy.port ?? 0)
  const port = Number.isInteger(portNum) && portNum > 0 && portNum <= 65535 ? portNum : 0

  const meta = { ...proxy }
  delete meta.username
  delete meta.password
  delete meta.type
  delete meta.protocol
  delete meta.host
  delete meta.port

  return {
    type,
    host,
    port,
    hasAuth,
    credentials: hasAuth ? { username, password } : null,
    meta,
  }
}

/**
 * 将旧版 vault/*.json 无损迁移到 SQLite WAL，支持 dryRun、幂等守卫、加密备份与损坏隔离。
 * @param {{
 *   db: import('node:sqlite').DatabaseSync,
 *   vaultDir: string,
 *   cryptoVault: ReturnType<import('./crypto-vault.mjs').createCryptoVault>,
 *   keyProvider: ReturnType<import('./key-provider.mjs').createKeyProvider>,
 *   dryRun?: boolean,
 *   now?: () => Date,
 *   retentionDays?: number,
 * }} options
 */
export function migrateLegacyVault({
  db,
  vaultDir,
  cryptoVault,
  keyProvider,
  dryRun = false,
  now = () => new Date(),
  retentionDays = 7,
}) {
  if (!db) throw new ValidationError('migrateLegacyVault 缺少 db')
  if (!vaultDir) throw new ValidationError('migrateLegacyVault 缺少 vaultDir')
  if (!cryptoVault) throw new ValidationError('migrateLegacyVault 缺少 cryptoVault')
  if (!keyProvider) throw new ValidationError('migrateLegacyVault 缺少 keyProvider')

  // 1. 幂等守卫：即使上次旧文件清理失败，再次启动也绝不重复导入
  const guardRow = /** @type {{ value_json: string } | undefined} */ (
    db.prepare('SELECT value_json FROM settings WHERE key = ?').get(LEGACY_MIGRATION_SETTING_KEY)
  )
  if (guardRow) {
    let previous = null
    try {
      previous = JSON.parse(guardRow.value_json)
    } catch {
      previous = { raw: guardRow.value_json }
    }
    return {
      skipped: true,
      dryRun,
      reason: 'already_migrated',
      previous,
    }
  }

  // 2. 检测旧 JSON 文件（仅按标准文件名）
  /** @type {Record<string, string>} */
  const foundFiles = {}
  /** @type {Array<{ relPath: string, fullPath: string }>} */
  const foundPaths = []
  for (const relPath of LEGACY_REL_PATHS) {
    const fullPath = join(vaultDir, relPath)
    if (existsSync(fullPath)) {
      foundFiles[relPath] = readFileSync(fullPath, 'utf8')
      foundPaths.push({ relPath, fullPath })
    }
  }

  const nowDate = now()
  const nowIso = nowDate.toISOString()

  if (foundPaths.length === 0) {
    if (!dryRun) {
      db.prepare('INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)').run(
        LEGACY_MIGRATION_SETTING_KEY,
        JSON.stringify({ status: 'no_legacy_files', migratedAt: nowIso }),
        nowIso,
      )
    }
    return {
      skipped: true,
      dryRun,
      reason: 'no_legacy_files',
      foundFiles: [],
    }
  }

  // 3. 解析与规划（不崩溃，损坏条目进入 quarantine 队列）
  /** @type {Array<{ sourceFile: string, rawRedactedJson: string, reason: string }>} */
  const quarantined = []
  /** @type {Array<Record<string, unknown>>} */
  const extensionsPlan = []
  /** @type {Array<Record<string, unknown>>} */
  const profilesPlan = []
  /** @type {Array<{ profileId: string, extensionId: string }>} */
  const profileExtensionsPlan = []
  /** @type {Record<string, unknown> | null} */
  let mcpPolicyPlan = null
  /** @type {Array<Record<string, unknown>>} */
  const mcpPermsPlan = []
  /** @type {Array<Record<string, unknown>>} */
  const tasksPlan = []

  const knownExtensionIds = new Set(
    db
      .prepare('SELECT id FROM extensions')
      .all()
      .map((r) => String(r.id)),
  )
  const knownProfileIds = new Set(
    db
      .prepare('SELECT id FROM profiles')
      .all()
      .map((r) => String(r.id)),
  )
  const usedSerials = new Set(
    db
      .prepare('SELECT serial_number FROM profiles')
      .all()
      .map((r) => Number(r.serial_number)),
  )
  let maxSerial = 0
  for (const s of usedSerials) {
    if (s > maxSerial) maxSerial = s
  }

  const allocateSerial = (preferred) => {
    if (Number.isInteger(preferred) && preferred > 0 && !usedSerials.has(preferred)) {
      usedSerials.add(preferred)
      if (preferred > maxSerial) maxSerial = preferred
      return preferred
    }
    maxSerial += 1
    usedSerials.add(maxSerial)
    return maxSerial
  }

  // 3.1 extensions.json
  if (Object.hasOwn(foundFiles, 'extensions.json')) {
    try {
      const parsed = JSON.parse(foundFiles['extensions.json'])
      const list = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.extensions)
          ? parsed.extensions
          : null
      if (!list) {
        quarantined.push({
          sourceFile: 'extensions.json',
          rawRedactedJson: safeQuarantineRaw(parsed),
          reason: 'extensions.json 顶层结构无效（缺少 extensions 数组）',
        })
      } else {
        for (const item of list) {
          const sourcePath = String(item?.sourcePath ?? item?.path ?? '').trim()
          const id = String(item?.id ?? '').trim()
          if (!item || typeof item !== 'object' || !id || !sourcePath) {
            quarantined.push({
              sourceFile: 'extensions.json',
              rawRedactedJson: safeQuarantineRaw(item),
              reason: '扩展记录缺少 id 或 path',
            })
            continue
          }
          if (knownExtensionIds.has(id)) continue
          knownExtensionIds.add(id)
          extensionsPlan.push({
            id,
            name: String(item.name ?? id).trim() || id,
            version: String(item.version ?? ''),
            manifestVersion: Number.isInteger(item.manifestVersion) ? item.manifestVersion : 3,
            sourcePath,
            checksum: item.checksum ? String(item.checksum) : null,
            enabledGlobal: item.enabledGlobal ? 1 : 0,
            addedAt:
              typeof item.addedAt === 'string' && Number.isFinite(Date.parse(item.addedAt))
                ? item.addedAt
                : nowIso,
            updatedAt:
              typeof item.updatedAt === 'string' && Number.isFinite(Date.parse(item.updatedAt))
                ? item.updatedAt
                : nowIso,
          })
        }
      }
    } catch (error) {
      quarantined.push({
        sourceFile: 'extensions.json',
        rawRedactedJson: safeQuarantineRaw(foundFiles['extensions.json']),
        reason: `extensions.json JSON 解析失败: ${error instanceof Error ? error.message : String(error)}`,
      })
    }
  }

  // 3.2 profiles.json
  if (Object.hasOwn(foundFiles, 'profiles.json')) {
    try {
      const parsed = JSON.parse(foundFiles['profiles.json'])
      const activeList = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.profiles)
          ? parsed.profiles
          : null
      const trashList = Array.isArray(parsed?.trash) ? parsed.trash : []

      if (!activeList) {
        quarantined.push({
          sourceFile: 'profiles.json',
          rawRedactedJson: safeQuarantineRaw(parsed),
          reason: 'profiles.json 顶层结构无效（缺少 profiles 数组）',
        })
      } else {
        const handleProfileList = (items, isTrash) => {
          for (const raw of items) {
            if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
              quarantined.push({
                sourceFile: 'profiles.json',
                rawRedactedJson: safeQuarantineRaw(raw),
                reason: '环境记录不是合法对象',
              })
              continue
            }
            const id = String(raw.id ?? '').trim() || randomUUID()
            const name = String(raw.name ?? '').trim()
            if (!name) {
              quarantined.push({
                sourceFile: 'profiles.json',
                rawRedactedJson: safeQuarantineRaw(raw),
                reason: '环境记录缺少合法名称 name',
              })
              continue
            }
            if (knownProfileIds.has(id)) {
              quarantined.push({
                sourceFile: 'profiles.json',
                rawRedactedJson: safeQuarantineRaw(raw),
                reason: `环境 ID 重复: ${id}`,
              })
              continue
            }
            knownProfileIds.add(id)

            const serialNumber = allocateSerial(Number(raw.serialNumber))
            const proxyInfo = stripProxySecrets(raw.proxy)
            const createdAt =
              typeof raw.createdAt === 'string' && Number.isFinite(Date.parse(raw.createdAt))
                ? raw.createdAt
                : nowIso
            const updatedAt =
              typeof raw.updatedAt === 'string' && Number.isFinite(Date.parse(raw.updatedAt))
                ? raw.updatedAt
                : createdAt
            const deletedAt = isTrash
              ? typeof raw.deletedAt === 'string' && Number.isFinite(Date.parse(raw.deletedAt))
                ? raw.deletedAt
                : nowIso
              : null

            profilesPlan.push({
              id,
              serialNumber,
              name,
              groupName: String(raw.groupName ?? raw.group ?? ''),
              color: String(raw.color ?? '#3b82f6'),
              note: String(raw.note ?? ''),
              favorite: raw.favorite ? 1 : 0,
              proxyInfo,
              fingerprint: raw.fingerprint && typeof raw.fingerprint === 'object' ? raw.fingerprint : {},
              window: raw.window && typeof raw.window === 'object' ? raw.window : {},
              startUrls: Array.isArray(raw.startUrls) ? raw.startUrls.map(String) : [],
              tags: Array.isArray(raw.tags) ? raw.tags.map(String) : [],
              lastLaunchedAt:
                typeof raw.lastLaunchedAt === 'string' && Number.isFinite(Date.parse(raw.lastLaunchedAt))
                  ? raw.lastLaunchedAt
                  : null,
              deletedAt,
              createdAt,
              updatedAt,
            })

            if (Array.isArray(raw.extensionIds)) {
              for (const extId of new Set(raw.extensionIds.map(String))) {
                if (knownExtensionIds.has(extId)) {
                  profileExtensionsPlan.push({ profileId: id, extensionId: extId })
                }
              }
            }
          }
        }

        handleProfileList(activeList, false)
        handleProfileList(trashList, true)
      }
    } catch (error) {
      quarantined.push({
        sourceFile: 'profiles.json',
        rawRedactedJson: safeQuarantineRaw(foundFiles['profiles.json']),
        reason: `profiles.json JSON 解析失败: ${error instanceof Error ? error.message : String(error)}`,
      })
    }
  }

  // 3.3 mcp/permissions.json
  if (Object.hasOwn(foundFiles, 'mcp/permissions.json')) {
    try {
      const parsed = JSON.parse(foundFiles['mcp/permissions.json'])
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        quarantined.push({
          sourceFile: 'mcp/permissions.json',
          rawRedactedJson: safeQuarantineRaw(parsed),
          reason: 'mcp/permissions.json 顶层不是对象',
        })
      } else {
        if (parsed.policy && typeof parsed.policy === 'object') {
          mcpPolicyPlan = {
            enabled: Boolean(parsed.policy.enabled ?? true),
            defaultAccess: parsed.policy.defaultAccess === 'allow' ? 'allow' : 'deny',
            allowProfileCreation: Boolean(parsed.policy.allowProfileCreation ?? false),
          }
        }
        const perms = Array.isArray(parsed.permissions) ? parsed.permissions : []
        const seenProfiles = new Set()
        for (const perm of perms) {
          const profileId = String(perm?.profileId ?? '').trim()
          if (!perm || typeof perm !== 'object' || !profileId || typeof perm.enabled !== 'boolean') {
            quarantined.push({
              sourceFile: 'mcp/permissions.json',
              rawRedactedJson: safeQuarantineRaw(perm),
              reason: 'MCP 权限条目格式无效',
            })
            continue
          }
          if (!knownProfileIds.has(profileId)) {
            quarantined.push({
              sourceFile: 'mcp/permissions.json',
              rawRedactedJson: safeQuarantineRaw(perm),
              reason: `MCP 权限引用的环境不存在: ${profileId}`,
            })
            continue
          }
          if (seenProfiles.has(profileId)) continue
          seenProfiles.add(profileId)
          mcpPermsPlan.push({
            profileId,
            enabled: perm.enabled ? 1 : 0,
            capabilities: Array.isArray(perm.capabilities) ? perm.capabilities : ['read', 'interact'],
            domainAllow: Array.isArray(perm.domainAllow) ? perm.domainAllow : [],
            domainBlock: Array.isArray(perm.domainBlock) ? perm.domainBlock : [],
            requireHitl: Array.isArray(perm.requireHitl) ? perm.requireHitl : [],
            updatedAt:
              typeof perm.updatedAt === 'string' && Number.isFinite(Date.parse(perm.updatedAt))
                ? perm.updatedAt
                : nowIso,
          })
        }
      }
    } catch (error) {
      quarantined.push({
        sourceFile: 'mcp/permissions.json',
        rawRedactedJson: safeQuarantineRaw(foundFiles['mcp/permissions.json']),
        reason: `mcp/permissions.json JSON 解析失败: ${error instanceof Error ? error.message : String(error)}`,
      })
    }
  }

  // 3.4 scheduler/tasks.json
  if (Object.hasOwn(foundFiles, 'scheduler/tasks.json')) {
    try {
      const parsed = JSON.parse(foundFiles['scheduler/tasks.json'])
      const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.tasks) ? parsed.tasks : null
      if (!list) {
        quarantined.push({
          sourceFile: 'scheduler/tasks.json',
          rawRedactedJson: safeQuarantineRaw(parsed),
          reason: 'scheduler/tasks.json 顶层结构无效（缺少 tasks 数组）',
        })
      } else {
        const seenTaskIds = new Set()
        for (const task of list) {
          if (!task || typeof task !== 'object' || Array.isArray(task)) {
            quarantined.push({
              sourceFile: 'scheduler/tasks.json',
              rawRedactedJson: safeQuarantineRaw(task),
              reason: '定时任务记录不是合法对象',
            })
            continue
          }
          const profileId = String(task.profileId ?? '').trim()
          const name = String(task.name ?? '').trim()
          const converted = convertLegacyScheduleToCron(task.schedule)
          if (!name || !profileId || !converted) {
            quarantined.push({
              sourceFile: 'scheduler/tasks.json',
              rawRedactedJson: safeQuarantineRaw(task),
              reason: '定时任务缺少名称/环境 ID 或调度表达式非法',
            })
            continue
          }
          if (!knownProfileIds.has(profileId)) {
            quarantined.push({
              sourceFile: 'scheduler/tasks.json',
              rawRedactedJson: safeQuarantineRaw(task),
              reason: `定时任务引用的环境不存在: ${profileId}`,
            })
            continue
          }
          const id = String(task.id ?? '').trim() || randomUUID()
          if (seenTaskIds.has(id)) continue
          seenTaskIds.add(id)

          const retryDelayMinutes = Number(task.retryDelayMinutes ?? 1)
          const retryBaseDelayMs =
            Number.isFinite(retryDelayMinutes) && retryDelayMinutes > 0
              ? Math.round(retryDelayMinutes * 60_000)
              : 60_000

          tasksPlan.push({
            id,
            name,
            description: String(task.description ?? ''),
            profileId,
            taskKind: 'profile_action',
            payload: { action: String(task.action ?? 'launch') },
            scheduleKind: converted.scheduleKind,
            scheduleExpr: converted.scheduleExpr,
            timezone: String(task.timezone ?? 'Etc/UTC'),
            enabled: task.enabled ? 1 : 0,
            missedPolicy: task.missedPolicy === 'run_once' ? 'run_once' : 'skip',
            concurrencyPolicy: 'forbid',
            idempotent: 0,
            timeoutMs: 60_000,
            maxRetries: Number.isInteger(task.maxRetries) && task.maxRetries >= 0 ? task.maxRetries : 0,
            retryBaseDelayMs,
            retryBackoffFactor: 2.0,
            onFailureAction: 'none',
            nextRunAt:
              typeof task.nextRunAt === 'string' && Number.isFinite(Date.parse(task.nextRunAt))
                ? task.nextRunAt
                : null,
            lastRunAt:
              typeof task.lastRunAt === 'string' && Number.isFinite(Date.parse(task.lastRunAt))
                ? task.lastRunAt
                : null,
            lastOutcome: typeof task.lastOutcome === 'string' ? task.lastOutcome : null,
            createdAt:
              typeof task.createdAt === 'string' && Number.isFinite(Date.parse(task.createdAt))
                ? task.createdAt
                : nowIso,
            updatedAt:
              typeof task.updatedAt === 'string' && Number.isFinite(Date.parse(task.updatedAt))
                ? task.updatedAt
                : nowIso,
          })
        }
      }
    } catch (error) {
      quarantined.push({
        sourceFile: 'scheduler/tasks.json',
        rawRedactedJson: safeQuarantineRaw(foundFiles['scheduler/tasks.json']),
        reason: `scheduler/tasks.json JSON 解析失败: ${error instanceof Error ? error.message : String(error)}`,
      })
    }
  }

  const secretCount = profilesPlan.filter(
    (p) => /** @type {{ hasAuth: boolean }} */ (p.proxyInfo).hasAuth,
  ).length
  const counts = {
    extensions: extensionsPlan.length,
    profiles: profilesPlan.length,
    profileExtensions: profileExtensionsPlan.length,
    secrets: secretCount,
    mcpPermissions: mcpPermsPlan.length,
    tasks: tasksPlan.length,
    quarantined: quarantined.length,
  }

  if (dryRun) {
    return {
      skipped: false,
      dryRun: true,
      foundFiles: foundPaths.map((f) => f.relPath),
      backupPath: null,
      backupExpiresAt: null,
      counts,
      quarantined: quarantined.map((q) => ({ sourceFile: q.sourceFile, reason: q.reason })),
      cleanupWarnings: [],
    }
  }

  // 4. 加密备份（绝不留明文副本）
  const masterKey = keyProvider.getMasterKey()
  let backupMeta
  try {
    backupMeta = writeEncryptedBackup({
      vaultDir,
      filesMap: foundFiles,
      masterKey,
      keyId: keyProvider.keyId,
      nowDate,
      retentionDays,
    })
  } finally {
    masterKey.fill(0)
  }

  // 5. 单事务原子导入 + PRAGMA foreign_key_check + 写入幂等守卫标记
  withTransaction(db, () => {
    const insertExt = db.prepare(`
      INSERT OR IGNORE INTO extensions (
        id, name, version, manifest_version, source_path, checksum, enabled_global, added_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `)
    for (const ext of /** @type {Array<Record<string, import('node:sqlite').SQLInputValue>>} */ (
      extensionsPlan
    )) {
      insertExt.run(
        ext.id,
        ext.name,
        ext.version,
        ext.manifestVersion,
        ext.sourcePath,
        ext.checksum,
        ext.enabledGlobal,
        ext.addedAt,
        ext.updatedAt,
      )
    }

    const insertProfile = db.prepare(`
      INSERT INTO profiles (
        id, serial_number, name, group_name, color, note, favorite,
        kernel_id, proxy_type, proxy_host, proxy_port, proxy_secret_id, proxy_meta_json,
        fingerprint_json, window_json, start_urls_json, tags_json,
        last_launched_at, deleted_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `)
    for (const prof of /** @type {Array<Record<string, any>>} */ (profilesPlan)) {
      const proxyInfo = /** @type {ReturnType<typeof stripProxySecrets>} */ (prof.proxyInfo)
      let proxySecretId = null
      if (proxyInfo.hasAuth && proxyInfo.credentials) {
        const stored = cryptoVault.putSecret({
          purpose: 'proxy_auth',
          payload: proxyInfo.credentials,
        })
        proxySecretId = stored.id
      }
      insertProfile.run(
        prof.id,
        prof.serialNumber,
        prof.name,
        prof.groupName,
        prof.color,
        prof.note,
        prof.favorite,
        proxyInfo.type,
        proxyInfo.host,
        proxyInfo.port,
        proxySecretId,
        JSON.stringify(proxyInfo.meta),
        JSON.stringify(prof.fingerprint),
        JSON.stringify(prof.window),
        JSON.stringify(prof.startUrls),
        JSON.stringify(prof.tags),
        prof.lastLaunchedAt,
        prof.deletedAt,
        prof.createdAt,
        prof.updatedAt,
      )
    }

    const insertProfileExt = db.prepare(
      'INSERT OR IGNORE INTO profile_extensions (profile_id, extension_id, created_at) VALUES (?, ?, ?)',
    )
    for (const link of profileExtensionsPlan) {
      insertProfileExt.run(link.profileId, link.extensionId, nowIso)
    }

    if (mcpPolicyPlan) {
      db.prepare('INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)').run(
        'mcp_policy',
        JSON.stringify(mcpPolicyPlan),
        nowIso,
      )
    }

    const insertMcpPerm = db.prepare(`
      INSERT OR REPLACE INTO mcp_profile_permissions (
        profile_id, enabled, capabilities_json, domain_allow_json, domain_block_json, require_hitl_json, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `)
    for (const perm of /** @type {Array<Record<string, any>>} */ (mcpPermsPlan)) {
      insertMcpPerm.run(
        perm.profileId,
        perm.enabled,
        JSON.stringify(perm.capabilities),
        JSON.stringify(perm.domainAllow),
        JSON.stringify(perm.domainBlock),
        JSON.stringify(perm.requireHitl),
        perm.updatedAt,
      )
    }

    const insertTask = db.prepare(`
      INSERT INTO scheduled_tasks (
        id, name, description, profile_id, task_kind, payload_json,
        schedule_kind, schedule_expr, timezone, enabled, missed_policy,
        concurrency_policy, idempotent, timeout_ms, max_retries,
        retry_base_delay_ms, retry_backoff_factor, on_failure_action,
        next_run_at, last_run_id, last_run_at, last_outcome, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)
    `)
    for (const task of /** @type {Array<Record<string, any>>} */ (tasksPlan)) {
      insertTask.run(
        task.id,
        task.name,
        task.description,
        task.profileId,
        task.taskKind,
        JSON.stringify(task.payload),
        task.scheduleKind,
        task.scheduleExpr,
        task.timezone,
        task.enabled,
        task.missedPolicy,
        task.concurrencyPolicy,
        task.idempotent,
        task.timeoutMs,
        task.maxRetries,
        task.retryBaseDelayMs,
        task.retryBackoffFactor,
        task.onFailureAction,
        task.nextRunAt,
        task.lastRunAt,
        task.lastOutcome,
        task.createdAt,
        task.updatedAt,
      )
    }

    const insertQuarantine = db.prepare(`
      INSERT INTO legacy_migration_quarantine (source_file, raw_redacted_json, reason, quarantined_at)
      VALUES (?, ?, ?, ?)
    `)
    for (const q of quarantined) {
      insertQuarantine.run(q.sourceFile, q.rawRedactedJson, q.reason, nowIso)
    }

    if (maxSerial > 0) {
      db.prepare('INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)').run(
        'profile_serial_seq',
        JSON.stringify(maxSerial),
        nowIso,
      )
    }

    // 提交前严格验证零外键违约
    const fkViolations = db.prepare('PRAGMA foreign_key_check').all()
    if (fkViolations.length > 0) {
      throw new ConflictError(`旧数据迁移外键约束检查失败（共 ${fkViolations.length} 项违约）`, {
        details: { reasonCode: 'MIGRATION_FK_VIOLATION', violations: fkViolations.slice(0, 10) },
      })
    }

    // 写入幂等守卫标记
    db.prepare('INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)').run(
      LEGACY_MIGRATION_SETTING_KEY,
      JSON.stringify({
        status: 'completed',
        migratedAt: nowIso,
        backupPath: backupMeta.backupPath,
        backupExpiresAt: backupMeta.expiresAt,
        counts,
      }),
      nowIso,
    )
  })

  // 6. 事务提交后安全删除旧明文 JSON（若权限/锁导致删除失败仅记告警，绝不影响下次幂等守卫）
  const cleanupWarnings = []
  for (const { relPath, fullPath } of foundPaths) {
    try {
      unlinkSync(fullPath)
    } catch (error) {
      cleanupWarnings.push(
        `未能清理旧文件 ${relPath}: ${error instanceof Error ? error.message : String(error)}`,
      )
    }
    const companionBackup = `${fullPath}.backup`
    if (existsSync(companionBackup)) {
      try {
        unlinkSync(companionBackup)
      } catch {
        // 忽略伴生备份清理失败
      }
    }
  }

  return {
    skipped: false,
    dryRun: false,
    foundFiles: foundPaths.map((f) => f.relPath),
    backupPath: backupMeta.backupPath,
    backupExpiresAt: backupMeta.expiresAt,
    counts,
    quarantined: quarantined.map((q) => ({ sourceFile: q.sourceFile, reason: q.reason })),
    cleanupWarnings,
  }
}
