// Spectra v2 Vault 扩展托管管理器：支持目录 / ZIP / CRX2 / CRX3 安全入库、双轨加载策略与孤儿目录 GC。
import { createHash, randomBytes } from 'node:crypto'
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
} from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { ConflictError, NotFoundError, ValidationError } from '../core/errors.mjs'
import { extractArchiveToDir } from '../kernels/extractor.mjs'
import { resolveKernelExtensionLoadMode } from '../kernels/manager.mjs'
import { DEFAULT_EXTENSION_MAX_BYTES, DEFAULT_EXTENSION_MAX_FILES, unpackCrxFile } from './crx-unpacker.mjs'

/**
 * 推导目标内核对应的扩展加载通道策略：
 * - K0 fingerprint-chromium -> 'cli' (--load-extension)
 * - K1 品牌 Chrome >=137 -> 'cdp' (--enable-unsafe-extension-debugging + CDP Extensions.loadUnpacked)
 * - Chrome for Testing (CfT) -> 'cli'（不依赖临时 DisableLoadExtensionCommandLineSwitch）
 * @param {Record<string, any> | null | undefined} kernelInfo
 * @returns {'cli' | 'cdp' | 'unsupported'}
 */
export function resolveExtensionLoadStrategy(kernelInfo) {
  return resolveKernelExtensionLoadMode(kernelInfo)
}

/**
 * 校验并解析扩展目录中的 manifest.json（强制要求 manifest_version 为 2 或 3，且含合法 name/version）。
 * @param {string} dirPath
 */
export function validateExtensionManifest(dirPath) {
  const manifestPath = join(dirPath, 'manifest.json')
  if (!existsSync(manifestPath)) {
    throw new ValidationError('扩展目录缺少 manifest.json', {
      details: { reasonCode: 'MANIFEST_MISSING', dirPath },
    })
  }
  const st = lstatSync(manifestPath)
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new ValidationError('manifest.json 必须是普通文件且不能为符号链接', {
      details: { reasonCode: 'MANIFEST_INVALID_FILE' },
    })
  }

  let manifest
  try {
    manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
  } catch (err) {
    throw new ValidationError(
      `manifest.json 不是合法 JSON: ${err instanceof Error ? err.message : String(err)}`,
      { details: { reasonCode: 'MANIFEST_PARSE_ERROR' } },
    )
  }

  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new ValidationError('manifest.json 根节点必须是 JSON 对象', {
      details: { reasonCode: 'MANIFEST_INVALID_OBJECT' },
    })
  }

  const manifestVersion = Number(manifest.manifest_version)
  if (manifestVersion !== 2 && manifestVersion !== 3) {
    throw new ValidationError(
      `不支持的 manifest_version (${String(manifest.manifest_version)})，仅支持 MV2 (2) 或 MV3 (3)`,
      { details: { reasonCode: 'UNSUPPORTED_MANIFEST_VERSION', manifestVersion: manifest.manifest_version } },
    )
  }

  const name = typeof manifest.name === 'string' ? manifest.name.trim() : ''
  if (!name) {
    throw new ValidationError('manifest.json 缺少有效的 name 字段', {
      details: { reasonCode: 'MANIFEST_MISSING_NAME' },
    })
  }

  const version = typeof manifest.version === 'string' ? manifest.version.trim() : ''
  if (!version) {
    throw new ValidationError('manifest.json 缺少有效的 version 字段', {
      details: { reasonCode: 'MANIFEST_MISSING_VERSION' },
    })
  }

  return {
    manifest,
    name,
    version,
    manifestVersion,
  }
}

/**
 * 递归校验扩展目录不包含符号链接、不超过安全上限，并计算确定性内容 SHA-256 摘要。
 * @param {string} rootDir
 * @param {{ maxFiles: number, maxTotalBytes: number }} limits
 * @returns {{ sha256: string, fileCount: number, totalBytes: number }}
 */
function hashAndVerifyDirectory(rootDir, { maxFiles, maxTotalBytes }) {
  /** @type {string[]} */
  const files = []
  let totalBytes = 0

  /**
   * @param {string} current
   */
  function walk(current) {
    const names = readdirSync(current).sort()
    for (const name of names) {
      const fullPath = join(current, name)
      const st = lstatSync(fullPath)
      if (st.isSymbolicLink()) {
        throw new ValidationError(`扩展目录禁止包含符号链接: ${relative(rootDir, fullPath)}`, {
          details: { reasonCode: 'EXTENSION_SYMLINK_FORBIDDEN' },
        })
      }
      if (st.isDirectory()) {
        walk(fullPath)
      } else if (st.isFile()) {
        files.push(fullPath)
        if (files.length > maxFiles) {
          throw new ValidationError(`扩展文件数量超过安全上限 (${files.length} > ${maxFiles})`, {
            details: { reasonCode: 'EXTENSION_TOO_MANY_FILES', maxFiles },
          })
        }
        totalBytes += st.size
        if (totalBytes > maxTotalBytes) {
          throw new ValidationError(`扩展总大小超过安全上限 (${totalBytes} > ${maxTotalBytes})`, {
            details: { reasonCode: 'EXTENSION_TOO_LARGE', totalBytes, maxTotalBytes },
          })
        }
      }
    }
  }

  walk(rootDir)

  const hash = createHash('sha256')
  for (const fullPath of files) {
    const rel = relative(rootDir, fullPath).replace(/\\/g, '/')
    hash.update(rel)
    hash.update('\0')
    hash.update(readFileSync(fullPath))
    hash.update('\0')
  }

  return {
    sha256: hash.digest('hex'),
    fileCount: files.length,
    totalBytes,
  }
}

/**
 * 深度优先搜索（最大深度 2）查找解压目录中的 manifest.json 所在根目录。
 * @param {string} dir
 * @param {number} [maxDepth]
 * @returns {string | null}
 */
function findExtensionRoot(dir, maxDepth = 2) {
  const start = resolve(dir)

  /**
   * @param {string} current
   * @param {number} depth
   * @returns {string | null}
   */
  function dfs(current, depth) {
    if (existsSync(join(current, 'manifest.json'))) {
      return current
    }
    if (depth >= maxDepth) return null
    let names
    try {
      names = readdirSync(current).sort()
    } catch {
      return null
    }
    for (const name of names) {
      if (name === '__MACOSX') continue
      const child = join(current, name)
      let st
      try {
        st = lstatSync(child)
      } catch {
        continue
      }
      if (!st.isDirectory() || st.isSymbolicLink()) continue
      const found = dfs(child, depth + 1)
      if (found) return found
    }
    return null
  }

  return dfs(start, 0)
}

/**
 * 将扩展版本号规整为安全路径片段。
 * @param {string} version
 */
function sanitizeVersionSegment(version) {
  const cleaned = String(version ?? '0.0.0')
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^\.+|\.+$/g, '')
  if (!cleaned || cleaned.includes('..')) return '0.0.0'
  return cleaned.slice(0, 64)
}

/**
 * 创建 Vault 扩展托管管理器。
 * 托管目录布局：`<vaultDir>/extensions/store/<extId>/<version>/`
 * @param {{
 *   vaultDir: string,
 *   extensionsRepo: any,
 *   profilesRepo?: any,
 *   maxFiles?: number,
 *   maxTotalBytes?: number,
 * }} options
 */
export function createExtensionManager({
  vaultDir,
  extensionsRepo,
  profilesRepo = null,
  maxFiles = DEFAULT_EXTENSION_MAX_FILES,
  maxTotalBytes = DEFAULT_EXTENSION_MAX_BYTES,
}) {
  if (!vaultDir || typeof vaultDir !== 'string') {
    throw new ValidationError('createExtensionManager 需要有效的 vaultDir')
  }
  if (!extensionsRepo) {
    throw new ValidationError('createExtensionManager 需要有效的 extensionsRepo')
  }

  const resolvedVaultDir = resolve(vaultDir)
  const extensionsRoot = join(resolvedVaultDir, 'extensions')
  const storeRoot = join(extensionsRoot, 'store')

  /**
   * 从本地未打包目录安装扩展（校验 manifest + 算 SHA-256 + 深拷贝入 Vault + 写 SQLite）。
   * @param {string} dirPath
   * @param {{ name?: string, enabledGlobal?: boolean }} [opts]
   */
  function installFromDirectory(dirPath, { name = undefined, enabledGlobal = false } = {}) {
    if (!dirPath || typeof dirPath !== 'string' || !existsSync(dirPath)) {
      throw new ValidationError(`扩展目录不存在: ${dirPath}`, {
        details: { reasonCode: 'EXTENSION_DIR_NOT_FOUND' },
      })
    }
    const resolvedSrc = resolve(dirPath)
    if (!statSync(resolvedSrc).isDirectory()) {
      throw new ValidationError(`指定路径不是目录: ${dirPath}`, {
        details: { reasonCode: 'EXTENSION_NOT_A_DIR' },
      })
    }

    const parsed = validateExtensionManifest(resolvedSrc)
    const { sha256 } = hashAndVerifyDirectory(resolvedSrc, { maxFiles, maxTotalBytes })

    const extId = `ext-${sha256.slice(0, 16)}`
    const safeVersion = sanitizeVersionSegment(parsed.version)
    const targetDir = join(storeRoot, extId, safeVersion)

    // 幂等处理：若该内容哈希已存在记录
    let existing = null
    try {
      existing = extensionsRepo.get(extId)
    } catch (err) {
      if (!(err instanceof NotFoundError)) throw err
    }

    if (!existsSync(join(targetDir, 'manifest.json'))) {
      mkdirSync(join(storeRoot, extId), { recursive: true })
      const stagingDir = join(storeRoot, extId, `.tmp-${process.pid}-${randomBytes(4).toString('hex')}`)
      try {
        cpSync(resolvedSrc, stagingDir, { recursive: true })
        if (existsSync(targetDir)) {
          rmSync(targetDir, { recursive: true, force: true })
        }
        renameSync(stagingDir, targetDir)
      } catch (err) {
        try {
          rmSync(stagingDir, { recursive: true, force: true })
        } catch {
          // ignore cleanup
        }
        throw err
      }
    }

    const displayName = String(name ?? parsed.name).trim() || parsed.name

    if (existing) {
      const updated = extensionsRepo.update(extId, {
        name: displayName,
        version: parsed.version,
        manifestVersion: parsed.manifestVersion,
        sourcePath: targetDir,
        checksum: sha256,
        enabledGlobal: enabledGlobal || existing.enabledGlobal,
      })
      return { ...updated, duplicate: true, sha256 }
    }

    const created = extensionsRepo.create({
      id: extId,
      name: displayName,
      version: parsed.version,
      manifestVersion: parsed.manifestVersion,
      sourcePath: targetDir,
      checksum: sha256,
      enabledGlobal: Boolean(enabledGlobal),
    })

    return { ...created, duplicate: false, sha256 }
  }

  /**
   * 从 ZIP 归档安全解包并安装扩展入 Vault。
   * @param {string} zipPath
   * @param {{ name?: string, enabledGlobal?: boolean }} [opts]
   */
  async function installFromZip(zipPath, opts = {}) {
    if (!zipPath || !existsSync(zipPath)) {
      throw new ValidationError(`找不到扩展 ZIP 文件: ${zipPath}`, {
        details: { reasonCode: 'EXTENSION_ZIP_NOT_FOUND' },
      })
    }

    mkdirSync(extensionsRoot, { recursive: true })
    const stagingDir = join(extensionsRoot, `.staging-zip-${process.pid}-${randomBytes(6).toString('hex')}`)
    try {
      await extractArchiveToDir(zipPath, stagingDir, { maxFiles, maxTotalBytes })
      const extRoot = findExtensionRoot(stagingDir, 2)
      if (!extRoot) {
        throw new ValidationError('ZIP 归档内未找到 manifest.json', {
          details: { reasonCode: 'MANIFEST_MISSING' },
        })
      }
      const installed = installFromDirectory(extRoot, opts)
      return { ...installed, sourceKind: 'zip' }
    } finally {
      try {
        rmSync(stagingDir, { recursive: true, force: true })
      } catch {
        // ignore cleanup
      }
    }
  }

  /**
   * 从 CRX2 / CRX3 文件安全解包并安装扩展入 Vault（透出未验签警告 warning）。
   * @param {string} crxPath
   * @param {{ name?: string, enabledGlobal?: boolean }} [opts]
   */
  async function installFromCrx(crxPath, opts = {}) {
    if (!crxPath || !existsSync(crxPath)) {
      throw new ValidationError(`找不到扩展 CRX 文件: ${crxPath}`, {
        details: { reasonCode: 'EXTENSION_CRX_NOT_FOUND' },
      })
    }

    mkdirSync(extensionsRoot, { recursive: true })
    const stagingDir = join(extensionsRoot, `.staging-crx-${process.pid}-${randomBytes(6).toString('hex')}`)
    try {
      const unpacked = unpackCrxFile(crxPath, stagingDir, { maxFiles, maxTotalBytes })
      const extRoot = findExtensionRoot(stagingDir, 2)
      if (!extRoot) {
        throw new ValidationError('CRX 归档内未找到 manifest.json', {
          details: { reasonCode: 'MANIFEST_MISSING' },
        })
      }
      const installed = installFromDirectory(extRoot, opts)
      return {
        ...installed,
        sourceKind: 'crx',
        crxVersion: unpacked.version,
        warning: unpacked.warning,
      }
    } finally {
      try {
        rmSync(stagingDir, { recursive: true, force: true })
      } catch {
        // ignore cleanup
      }
    }
  }

  /**
   * 列出全部已托管扩展。
   * @param {{ enabledGlobal?: boolean }} [filter]
   */
  function list(filter = {}) {
    return extensionsRepo.list(filter).map((ext) => ({
      ...ext,
      exists: Boolean(ext.sourcePath && existsSync(join(ext.sourcePath, 'manifest.json'))),
    }))
  }

  /**
   * 删除托管扩展及其 Vault 磁盘副本。若存在活跃环境绑定且未传 force=true，则拒绝删除。
   * @param {string} id
   * @param {{ force?: boolean }} [options]
   */
  function remove(id, { force = false } = {}) {
    if (!id || typeof id !== 'string') {
      throw new ValidationError('扩展 id 不能为空')
    }
    const existing = extensionsRepo.get(id)

    if (!force && profilesRepo && typeof profilesRepo.list === 'function') {
      const listed = profilesRepo.list({ limit: 1000, offset: 0 })
      const profiles = Array.isArray(listed) ? listed : (listed?.items ?? [])
      const boundCount = profiles.filter(
        (p) => Array.isArray(p?.extensionIds) && p.extensionIds.includes(id),
      ).length
      if (boundCount > 0) {
        throw new ConflictError(`扩展 ${id} 正被 ${boundCount} 个环境绑定，请先解绑或使用 force=true`, {
          details: { reasonCode: 'EXTENSION_IN_USE', boundCount, extensionId: id },
        })
      }
    }

    extensionsRepo.remove(id)

    let removedFiles = false
    const resolvedStore = resolve(storeRoot)
    const resolvedSource = resolve(existing.sourcePath)
    if (resolvedSource.startsWith(`${resolvedStore}${sep}`) && existsSync(resolvedSource)) {
      rmSync(resolvedSource, { recursive: true, force: true })
      removedFiles = true

      // 清理空的 <extId> 父目录
      const extParent = join(resolvedStore, existing.id)
      try {
        if (existsSync(extParent) && readdirSync(extParent).length === 0) {
          rmSync(extParent, { recursive: true, force: true })
        }
      } catch {
        // ignore cleanup
      }
    }

    return { removed: true, id, removedFiles }
  }

  /**
   * 为指定环境绑定扩展集合（校验环境与全部扩展均存在）。
   * @param {string} profileId
   * @param {string[]} extIds
   */
  function setProfileExtensions(profileId, extIds) {
    if (!profileId || typeof profileId !== 'string') {
      throw new ValidationError('profileId 不能为空')
    }
    if (!Array.isArray(extIds)) {
      throw new ValidationError('extIds 必须是字符串数组')
    }
    if (profilesRepo && typeof profilesRepo.get === 'function') {
      profilesRepo.get(profileId)
    }
    const uniqueIds = [...new Set(extIds.map((e) => String(e).trim()).filter(Boolean))]
    for (const extId of uniqueIds) {
      extensionsRepo.get(extId)
    }
    return extensionsRepo.setForProfile(profileId, uniqueIds)
  }

  /**
   * 解析指定环境启动时应加载的全部扩展 Vault 路径（含环境绑定 + 全局启用，按 id 去重，过滤损坏目录）。
   * @param {string} profileId
   * @returns {string[]}
   */
  function resolvePathsForProfile(profileId) {
    const profileExts = profileId ? extensionsRepo.listForProfile(profileId) : []
    const globalExts = extensionsRepo.list({ enabledGlobal: true })
    const seen = new Set()
    /** @type {string[]} */
    const paths = []

    for (const ext of [...profileExts, ...globalExts]) {
      if (!ext?.id || seen.has(ext.id)) continue
      seen.add(ext.id)
      if (ext.sourcePath && existsSync(join(ext.sourcePath, 'manifest.json'))) {
        paths.push(resolve(ext.sourcePath))
      }
    }
    return paths
  }

  /**
   * 清理 `<vaultDir>/extensions/store/` 中未被 SQLite 引用的孤儿扩展目录。
   */
  function gcOrphanedStoreDirs() {
    const resolvedStore = resolve(storeRoot)
    if (!existsSync(resolvedStore)) {
      return { removedDirs: [], count: 0 }
    }

    const activePaths = new Set(
      extensionsRepo.list().map((ext) => {
        const p = resolve(ext.sourcePath)
        return process.platform === 'win32' ? p.toLowerCase() : p
      }),
    )

    /** @type {string[]} */
    const removedDirs = []

    for (const extDirName of readdirSync(resolvedStore)) {
      const extDir = join(resolvedStore, extDirName)
      let st
      try {
        st = lstatSync(extDir)
      } catch {
        continue
      }
      if (!st.isDirectory() || st.isSymbolicLink()) continue

      const versionNames = readdirSync(extDir)
      for (const verName of versionNames) {
        const verDir = join(extDir, verName)
        const key = process.platform === 'win32' ? resolve(verDir).toLowerCase() : resolve(verDir)
        if (!activePaths.has(key)) {
          rmSync(verDir, { recursive: true, force: true })
          removedDirs.push(resolve(verDir))
        }
      }

      // 若 <extId> 目录已空，则一并删除
      try {
        if (readdirSync(extDir).length === 0) {
          rmSync(extDir, { recursive: true, force: true })
          removedDirs.push(resolve(extDir))
        }
      } catch {
        // ignore
      }
    }

    return {
      removedDirs,
      count: removedDirs.length,
    }
  }

  return {
    storeRoot,
    installFromDirectory,
    installFromZip,
    installFromCrx,
    list,
    get: (id) => extensionsRepo.get(id),
    remove,
    setProfileExtensions,
    resolvePathsForProfile,
    gcOrphanedStoreDirs,
  }
}
