// Spectra v2 密钥托管层：独立托管 32 字节 masterKey 与 auditHmacKey（绝不存入 SQLite 数据库）
// 三级自适应加载：Tier 1 ENV -> Tier 2 OS 原生保护（Win DPAPI stdin / macOS Keychain / Linux secret-tool）-> Tier 3 scrypt 口令封装
import { spawnSync } from 'node:child_process'
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, scryptSync } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { SpectraError, ValidationError } from '../core/errors.mjs'
import { restrictPathAcl } from '../core/paths.mjs'

const KEY_LENGTH = 32
const AUDIT_HKDF_SALT = Buffer.from('spectra-v2-audit-salt', 'utf8')
const AUDIT_HKDF_INFO = Buffer.from('audit-hmac-v1', 'utf8')
const DPAPI_PROTECT_SCRIPT =
  'Add-Type -AssemblyName System.Security; ' +
  '$raw = [Console]::In.ReadToEnd().Trim(); ' +
  '$bytes = [Convert]::FromBase64String($raw); ' +
  '$enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); ' +
  '[Console]::Out.Write([Convert]::ToBase64String($enc))'
const DPAPI_UNPROTECT_SCRIPT =
  'Add-Type -AssemblyName System.Security; ' +
  '$raw = [Console]::In.ReadToEnd().Trim(); ' +
  '$bytes = [Convert]::FromBase64String($raw); ' +
  '$dec = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); ' +
  '[Console]::Out.Write([Convert]::ToBase64String($dec))'

/**
 * 解析 32 字节密钥（支持 Buffer、base64url、base64 或 64 位 hex）。
 * @param {Buffer | string} input
 * @param {string} label
 * @returns {Buffer}
 */
export function decodeKey32(input, label = 'key') {
  if (Buffer.isBuffer(input)) {
    if (input.length !== KEY_LENGTH) {
      throw new ValidationError(`${label} 必须是 ${KEY_LENGTH} 字节，实际为 ${input.length} 字节`)
    }
    return Buffer.from(input)
  }
  if (typeof input !== 'string' || !input.trim()) {
    throw new ValidationError(`${label} 必须是非空字符串或 32 字节 Buffer`)
  }
  const trimmed = input.trim()
  if (/^[0-9a-f]{64}$/i.test(trimmed)) {
    return Buffer.from(trimmed, 'hex')
  }
  const b64url = Buffer.from(trimmed, 'base64url')
  if (b64url.length === KEY_LENGTH) return b64url
  const b64 = Buffer.from(trimmed, 'base64')
  if (b64.length === KEY_LENGTH) return b64
  throw new ValidationError(`${label} 解码后长度不是 ${KEY_LENGTH} 字节（期望 base64url/base64/hex）`)
}

/**
 * 基于 masterKey 通过 HKDF-SHA256 派生独立 32 字节 auditHmacKey。
 * @param {Buffer} masterKey
 * @returns {Buffer}
 */
export function deriveAuditHmacKey(masterKey) {
  return Buffer.from(hkdfSync('sha256', masterKey, AUDIT_HKDF_SALT, AUDIT_HKDF_INFO, KEY_LENGTH))
}

/**
 * 计算密钥短标识（仅取单向 SHA-256 前 12 位 hex，不泄露密钥材料）。
 * @param {Buffer} keyBuf
 * @returns {string}
 */
export function computeKeyId(keyBuf) {
  return `mk-${createHash('sha256').update(keyBuf).digest('hex').slice(0, 12)}`
}

function defaultExecCommand(command, args, options = {}) {
  return spawnSync(command, args, {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 15_000,
    ...options,
  })
}

function writeRestrictedFileAtomic(filePath, content) {
  mkdirSync(dirname(filePath), { recursive: true })
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmpPath, content, { mode: 0o600 })
  renameSync(tmpPath, filePath)
  try {
    restrictPathAcl(filePath)
  } catch {
    // 某些临时文件系统或测试目录不支持 ACL 工具时保持 0600 权限
  }
}

function resolvePowershellBin() {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows'
  const fullPath = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  return existsSync(fullPath) ? fullPath : 'powershell.exe'
}

function dpapiProtect(rawKey, execCommand) {
  const res = execCommand(
    resolvePowershellBin(),
    ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', DPAPI_PROTECT_SCRIPT],
    { input: rawKey.toString('base64') },
  )
  if (res.error || res.status !== 0 || !String(res.stdout ?? '').trim()) {
    const reason = res.error?.message || String(res.stderr ?? '').trim() || `exit ${res.status}`
    throw new SpectraError('KEY_DPAPI_FAILED', `Windows DPAPI Protect 失败: ${reason}`, {
      status: 500,
    })
  }
  return Buffer.from(String(res.stdout).trim(), 'base64')
}

function dpapiUnprotect(protectedBuf, execCommand) {
  const res = execCommand(
    resolvePowershellBin(),
    ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', DPAPI_UNPROTECT_SCRIPT],
    { input: protectedBuf.toString('base64') },
  )
  if (res.error || res.status !== 0 || !String(res.stdout ?? '').trim()) {
    const reason = res.error?.message || String(res.stderr ?? '').trim() || `exit ${res.status}`
    throw new SpectraError('KEY_DPAPI_FAILED', `Windows DPAPI Unprotect 失败: ${reason}`, {
      status: 500,
    })
  }
  const decoded = Buffer.from(String(res.stdout).trim(), 'base64')
  if (decoded.length !== KEY_LENGTH) {
    throw new SpectraError('KEY_DPAPI_INVALID', 'DPAPI 解密结果长度非法', { status: 500 })
  }
  return decoded
}

function loadOrCreateDpapiFile(filePath, execCommand) {
  if (existsSync(filePath)) {
    const blob = readFileSync(filePath)
    return dpapiUnprotect(blob, execCommand)
  }
  const generated = randomBytes(KEY_LENGTH)
  const protectedBlob = dpapiProtect(generated, execCommand)
  writeRestrictedFileAtomic(filePath, protectedBlob)
  return generated
}

function keychainServiceFor(vaultDir) {
  const hash = createHash('sha256')
    .update(String(vaultDir || 'default'))
    .digest('hex')
    .slice(0, 12)
  return `spectra-v2-vault-${hash}`
}

function keychainRead(service, account, execCommand) {
  const res = execCommand('/usr/bin/security', ['find-generic-password', '-s', service, '-a', account, '-w'])
  if (res.error || res.status !== 0) return null
  const text = String(res.stdout ?? '').trim()
  if (!text) return null
  return decodeKey32(text, `keychain:${account}`)
}

function keychainWrite(service, account, keyBuf, execCommand) {
  // 通过 security -i 的 stdin 传入密钥，避免命令行参数暴露
  const secretB64 = keyBuf.toString('base64url')
  const cmdLine = `add-generic-password -U -s "${service}" -a "${account}" -w "${secretB64}"\n`
  const res = execCommand('/usr/bin/security', ['-i'], { input: cmdLine })
  if (res.error || res.status !== 0) {
    const reason = res.error?.message || String(res.stderr ?? '').trim() || `exit ${res.status}`
    throw new SpectraError('KEY_KEYCHAIN_FAILED', `macOS Keychain 写入失败: ${reason}`, {
      status: 500,
    })
  }
}

function secretToolRead(service, account, execCommand) {
  const res = execCommand('secret-tool', ['lookup', 'service', service, 'account', account])
  if (res.error || res.status !== 0) return null
  const text = String(res.stdout ?? '').trim()
  if (!text) return null
  return decodeKey32(text, `secret-tool:${account}`)
}

function secretToolWrite(service, account, keyBuf, execCommand) {
  const res = execCommand(
    'secret-tool',
    ['store', `--label=Spectra ${account}`, 'service', service, 'account', account],
    { input: keyBuf.toString('base64url') },
  )
  if (res.error || res.status !== 0) {
    const reason = res.error?.message || String(res.stderr ?? '').trim() || `exit ${res.status}`
    throw new SpectraError('KEY_SECRET_TOOL_FAILED', `Linux secret-tool 写入失败: ${reason}`, {
      status: 500,
    })
  }
}

function encryptScryptEnvelope(passphrase, keyBuf, purpose) {
  const salt = randomBytes(16)
  const iv = randomBytes(12)
  const kek = scryptSync(passphrase, salt, KEY_LENGTH, { N: 16384, r: 8, p: 1 })
  try {
    const aad = Buffer.from(`spectra:v2:scrypt:${purpose}`, 'utf8')
    const cipher = createCipheriv('aes-256-gcm', kek, iv)
    cipher.setAAD(aad)
    const ciphertext = Buffer.concat([cipher.update(keyBuf), cipher.final()])
    const tag = cipher.getAuthTag()
    return JSON.stringify(
      {
        version: 1,
        kdf: 'scrypt',
        params: { N: 16384, r: 8, p: 1 },
        purpose,
        salt_b64: salt.toString('base64'),
        iv_b64: iv.toString('base64'),
        tag_b64: tag.toString('base64'),
        ciphertext_b64: ciphertext.toString('base64'),
      },
      null,
      2,
    )
  } finally {
    kek.fill(0)
  }
}

function decryptScryptEnvelope(passphrase, rawJson, expectedPurpose) {
  let envelope
  try {
    envelope = JSON.parse(rawJson)
  } catch {
    throw new SpectraError('KEY_SCRYPT_CORRUPT', 'scrypt 密钥文件损坏（非合法 JSON）', {
      status: 500,
    })
  }
  const params = envelope.params ?? { N: 16384, r: 8, p: 1 }
  const salt = Buffer.from(String(envelope.salt_b64 ?? ''), 'base64')
  const iv = Buffer.from(String(envelope.iv_b64 ?? ''), 'base64')
  const tag = Buffer.from(String(envelope.tag_b64 ?? ''), 'base64')
  const ciphertext = Buffer.from(String(envelope.ciphertext_b64 ?? ''), 'base64')
  const purpose = String(envelope.purpose ?? expectedPurpose)
  if (purpose !== expectedPurpose || salt.length < 8 || iv.length !== 12 || tag.length !== 16) {
    throw new SpectraError('KEY_SCRYPT_INVALID', 'scrypt 密钥信封结构非法', { status: 500 })
  }
  const kek = scryptSync(passphrase, salt, KEY_LENGTH, {
    N: Number(params.N ?? 16384),
    r: Number(params.r ?? 8),
    p: Number(params.p ?? 1),
  })
  try {
    const aad = Buffer.from(`spectra:v2:scrypt:${purpose}`, 'utf8')
    const decipher = createDecipheriv('aes-256-gcm', kek, iv)
    decipher.setAAD(aad)
    decipher.setAuthTag(tag)
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    if (plain.length !== KEY_LENGTH) {
      throw new SpectraError('KEY_SCRYPT_INVALID', 'scrypt 解密密钥长度非法', { status: 500 })
    }
    return plain
  } catch (error) {
    if (error instanceof SpectraError) throw error
    throw new SpectraError('KEY_SCRYPT_AUTH_FAILED', 'scrypt 口令错误或密钥文件已被篡改', {
      status: 403,
    })
  } finally {
    kek.fill(0)
  }
}

function loadOrCreateScryptFile(filePath, passphrase, purpose) {
  if (existsSync(filePath)) {
    return decryptScryptEnvelope(passphrase, readFileSync(filePath, 'utf8'), purpose)
  }
  const generated = randomBytes(KEY_LENGTH)
  const envelope = encryptScryptEnvelope(passphrase, generated, purpose)
  writeRestrictedFileAtomic(filePath, `${envelope}\n`)
  return generated
}

/**
 * 创建三层自适应密钥提供者（同时管理独立的 masterKey 与 auditHmacKey）。
 * @param {{
 *   vaultDir?: string,
 *   inMemory?: boolean,
 *   passphrase?: string | null,
 *   forceTier?: 'env' | 'os' | 'scrypt' | 'memory' | null,
 *   masterKey?: Buffer | string | null,
 *   auditHmacKey?: Buffer | string | null,
 *   platform?: string,
 *   env?: Record<string, string | undefined>,
 *   execCommand?: typeof defaultExecCommand | null,
 * }} [options]
 */
export function createKeyProvider({
  vaultDir = '',
  inMemory = false,
  passphrase = null,
  forceTier = null,
  masterKey = null,
  auditHmacKey = null,
  platform = process.platform,
  env = process.env,
  execCommand = null,
} = {}) {
  const runner = execCommand ?? defaultExecCommand
  const effectivePassphrase = passphrase ?? env.SPECTRA_KEY_PASSPHRASE ?? null
  const envMaster = masterKey ?? env.SPECTRA_MASTER_KEY ?? null
  const envAudit = auditHmacKey ?? env.SPECTRA_AUDIT_HMAC_KEY ?? null

  /** @type {Buffer | null} */
  let currentMasterKey = null
  /** @type {Buffer | null} */
  let currentAuditHmacKey = null
  /** @type {string} */
  let activeTier = 'memory'
  let zeroized = false

  /** @type {((nextKey: Buffer) => void) | null} */
  let persistMasterKeyFn = null

  const tryTierMemory = () => {
    currentMasterKey = envMaster ? decodeKey32(envMaster, 'masterKey') : randomBytes(KEY_LENGTH)
    currentAuditHmacKey = envAudit ? decodeKey32(envAudit, 'auditHmacKey') : randomBytes(KEY_LENGTH)
    activeTier = 'memory'
    persistMasterKeyFn = () => {}
    return true
  }

  const tryTierEnv = () => {
    if (!envMaster) return false
    currentMasterKey = decodeKey32(envMaster, 'SPECTRA_MASTER_KEY')
    currentAuditHmacKey = envAudit
      ? decodeKey32(envAudit, 'SPECTRA_AUDIT_HMAC_KEY')
      : deriveAuditHmacKey(currentMasterKey)
    activeTier = 'env'
    persistMasterKeyFn = () => {}
    return true
  }

  const tryTierOs = () => {
    if (!vaultDir) return false
    if (platform === 'win32') {
      const masterPath = join(vaultDir, 'master.key.dpapi')
      const auditPath = join(vaultDir, 'audit-hmac.key.dpapi')
      currentMasterKey = loadOrCreateDpapiFile(masterPath, runner)
      currentAuditHmacKey = loadOrCreateDpapiFile(auditPath, runner)
      activeTier = 'os-dpapi'
      persistMasterKeyFn = (nextKey) => {
        const blob = dpapiProtect(nextKey, runner)
        writeRestrictedFileAtomic(masterPath, blob)
      }
      return true
    }

    if (platform === 'darwin') {
      const service = keychainServiceFor(vaultDir)
      let loadedMaster = keychainRead(service, 'master-key', runner)
      let loadedAudit = keychainRead(service, 'audit-hmac-key', runner)
      if (!loadedMaster) {
        loadedMaster = randomBytes(KEY_LENGTH)
        keychainWrite(service, 'master-key', loadedMaster, runner)
      }
      if (!loadedAudit) {
        loadedAudit = randomBytes(KEY_LENGTH)
        keychainWrite(service, 'audit-hmac-key', loadedAudit, runner)
      }
      currentMasterKey = loadedMaster
      currentAuditHmacKey = loadedAudit
      activeTier = 'os-keychain'
      persistMasterKeyFn = (nextKey) => {
        keychainWrite(service, 'master-key', nextKey, runner)
      }
      return true
    }

    if (platform === 'linux') {
      const service = keychainServiceFor(vaultDir)
      let loadedMaster = secretToolRead(service, 'master-key', runner)
      let loadedAudit = secretToolRead(service, 'audit-hmac-key', runner)
      if (!loadedMaster) {
        loadedMaster = randomBytes(KEY_LENGTH)
        secretToolWrite(service, 'master-key', loadedMaster, runner)
      }
      if (!loadedAudit) {
        loadedAudit = randomBytes(KEY_LENGTH)
        secretToolWrite(service, 'audit-hmac-key', loadedAudit, runner)
      }
      currentMasterKey = loadedMaster
      currentAuditHmacKey = loadedAudit
      activeTier = 'os-secret-tool'
      persistMasterKeyFn = (nextKey) => {
        secretToolWrite(service, 'master-key', nextKey, runner)
      }
      return true
    }

    return false
  }

  const tryTierScrypt = () => {
    if (!effectivePassphrase || !vaultDir) return false
    const masterPath = join(vaultDir, 'master.key.scrypt')
    const auditPath = join(vaultDir, 'audit-hmac.key.scrypt')
    currentMasterKey = loadOrCreateScryptFile(masterPath, effectivePassphrase, 'master')
    currentAuditHmacKey = loadOrCreateScryptFile(auditPath, effectivePassphrase, 'audit-hmac')
    activeTier = 'scrypt'
    persistMasterKeyFn = (nextKey) => {
      const envJson = encryptScryptEnvelope(effectivePassphrase, nextKey, 'master')
      writeRestrictedFileAtomic(masterPath, `${envJson}\n`)
    }
    return true
  }

  // 解析执行顺序
  if (inMemory || forceTier === 'memory') {
    tryTierMemory()
  } else if (forceTier === 'env') {
    if (!tryTierEnv()) {
      throw new ValidationError('forceTier=env 但未提供 SPECTRA_MASTER_KEY / masterKey')
    }
  } else if (forceTier === 'os') {
    if (!tryTierOs()) {
      throw new SpectraError('KEY_PROVIDER_UNAVAILABLE', 'OS 原生密钥保护不可用且未提供 vaultDir', {
        status: 500,
      })
    }
  } else if (forceTier === 'scrypt') {
    if (!tryTierScrypt()) {
      throw new ValidationError('forceTier=scrypt 但未提供 passphrase / SPECTRA_KEY_PASSPHRASE 或 vaultDir')
    }
  } else {
    // 默认自适应：Tier 1 ENV -> Tier 2 OS (失败静默降级至 Tier 3) -> Tier 3 scrypt
    let initialized = tryTierEnv()
    if (!initialized && effectivePassphrase && vaultDir && existsSync(join(vaultDir, 'master.key.scrypt'))) {
      // 若已存在 scrypt 金库且显式传了口令，直接解锁 scrypt
      initialized = tryTierScrypt()
    }
    if (!initialized) {
      try {
        initialized = tryTierOs()
      } catch {
        initialized = false
      }
    }
    if (!initialized) {
      initialized = tryTierScrypt()
    }
    if (!initialized) {
      throw new SpectraError(
        'KEY_PROVIDER_UNAVAILABLE',
        '无法初始化安全密钥提供者：系统密钥环不可用，请设置 SPECTRA_MASTER_KEY 或 SPECTRA_KEY_PASSPHRASE（绝不明文落盘）',
        { status: 500 },
      )
    }
  }

  const assertActive = () => {
    if (zeroized || !currentMasterKey || !currentAuditHmacKey) {
      throw new SpectraError('KEY_PROVIDER_ZEROIZED', 'KeyProvider 已被 zeroize 销毁，不可继续读取密钥', {
        status: 500,
      })
    }
  }

  return {
    get keyId() {
      assertActive()
      return computeKeyId(/** @type {Buffer} */ (currentMasterKey))
    },

    get tier() {
      return activeTier
    },

    getMasterKey() {
      assertActive()
      return Buffer.from(/** @type {Buffer} */ (currentMasterKey))
    },

    getAuditHmacKey() {
      assertActive()
      return Buffer.from(/** @type {Buffer} */ (currentAuditHmacKey))
    },

    /**
     * 轮换主密钥（不影响独立的 auditHmacKey，从而保持历史审计链完整可验）。
     * @param {Buffer | string | null} [nextKey]
     * @returns {{ previousKeyId: string, keyId: string, previousKey: Buffer, persisted: boolean }}
     */
    rotateMasterKey(nextKey = null) {
      assertActive()
      const prevKey = Buffer.from(/** @type {Buffer} */ (currentMasterKey))
      const previousKeyId = computeKeyId(prevKey)
      const replacement = nextKey ? decodeKey32(nextKey, 'nextMasterKey') : randomBytes(KEY_LENGTH)
      if (persistMasterKeyFn) {
        persistMasterKeyFn(replacement)
      }
      currentMasterKey?.fill(0)
      currentMasterKey = replacement
      return {
        previousKeyId,
        keyId: computeKeyId(replacement),
        previousKey: prevKey,
        persisted: activeTier !== 'memory' && activeTier !== 'env',
      }
    },

    zeroize() {
      if (currentMasterKey) {
        currentMasterKey.fill(0)
        currentMasterKey = null
      }
      if (currentAuditHmacKey) {
        currentAuditHmacKey.fill(0)
        currentAuditHmacKey = null
      }
      zeroized = true
    },
  }
}
