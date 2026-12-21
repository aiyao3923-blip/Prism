// 双轨内核管理器：不可变版本目录 <vaultDir>/kernels/versions/<kernelId>/，彻底废除 current/ 改名换壳。
import { createHash, randomBytes } from 'node:crypto'
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, renameSync, rmSync } from 'node:fs'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { ConflictError, NotFoundError, ValidationError } from '../core/errors.mjs'
import { downloadFileWithResume } from './downloader.mjs'
import { extractKernelArchive, findKernelExecutable, sha256File } from './extractor.mjs'
import { fetchRemoteKernelManifest, lookupKnownHash, normalizeSha256 } from './registry.mjs'

const VERSION_DIR_RE = /^\d+\.\d+\.\d+\.\d+$/
const SAFE_KERNEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/

/**
 * 解析版本号中的主版本号。
 * @param {unknown} version
 * @returns {number}
 */
function parseMajorVersion(version) {
  const match = String(version ?? '')
    .trim()
    .match(/^(\d+)/)
  return match ? Number(match[1]) : 0
}

/**
 * 推导内核对应的扩展加载通道模式（cli / cdp / unsupported）。
 * - K0 fingerprint-chromium -> 'cli' (--load-extension)
 * - Chrome for Testing / Chromium -> 'cli'（不依赖临时 DisableLoadExtensionCommandLineSwitch）
 * - K1 品牌 Chrome/Edge >= 137 -> 'cdp' (--enable-unsafe-extension-debugging + CDP Extensions.loadUnpacked)
 * - K1 品牌 Chrome/Edge < 137 -> 'cli'
 * @param {Record<string, any> | null | undefined} kernelInfo
 * @returns {'cli' | 'cdp' | 'unsupported'}
 */
export function resolveKernelExtensionLoadMode(kernelInfo) {
  if (!kernelInfo || typeof kernelInfo !== 'object') return 'unsupported'
  const kind = String(kernelInfo.kind ?? '').toLowerCase()
  const brand = String(kernelInfo.brand ?? '').toLowerCase()
  const track = String(kernelInfo.track ?? (kind === 'fingerprint' ? 'K0' : 'K1')).toUpperCase()
  const major = Number(kernelInfo.majorVersion ?? 0) || parseMajorVersion(kernelInfo.version)

  if (kind === 'fingerprint' || track === 'K0') {
    return 'cli'
  }
  if (
    kind === 'cft' ||
    brand === 'cft' ||
    brand === 'chrome-for-testing' ||
    brand === 'chromium' ||
    brand === 'ungoogled'
  ) {
    return 'cli'
  }
  if (kind === 'standard' || brand === 'chrome' || brand === 'edge') {
    if (major >= 137 || major === 0) return 'cdp'
    return 'cli'
  }
  return 'unsupported'
}

/**
 * 从内核目录快速推断版本号（检查 *.manifest 或 Chrome 版本号子目录，无需启动浏览器）。
 * @param {string} dir
 * @returns {string}
 */
function detectVersionFromDirectory(dir) {
  try {
    const names = readdirSync(dir)
    const manifest = names.find((name) => name.endsWith('.manifest') && /^\d+\./.test(name))
    if (manifest) {
      return manifest.replace(/\.manifest$/, '')
    }
    const versionSubdirs = names
      .filter((name) => VERSION_DIR_RE.test(name))
      .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
    if (versionSubdirs.length > 0) {
      return versionSubdirs[0]
    }
  } catch {
    // ignore read errors
  }
  return '0.0.0'
}

/**
 * 生成安全的不可变 kernelId。
 * @param {string | undefined} requested
 * @param {string} kind
 * @param {string} version
 * @param {string} suffix
 * @returns {string}
 */
function normalizeKernelId(requested, kind, version, suffix) {
  if (requested !== undefined && requested !== null && String(requested).trim() !== '') {
    const trimmed = String(requested).trim()
    if (!SAFE_KERNEL_ID_RE.test(trimmed) || trimmed.includes('..')) {
      throw new ValidationError(`非法的 kernelId: ${trimmed}`, {
        details: { reasonCode: 'INVALID_KERNEL_ID' },
      })
    }
    return trimmed
  }
  const safeKind = String(kind || 'fingerprint')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
  const safeVer = String(version || '0.0.0').replace(/[^A-Za-z0-9._-]+/g, '-')
  const base = `${safeKind}-${safeVer}-${suffix}`.slice(0, 120)
  return SAFE_KERNEL_ID_RE.test(base) ? base : `kernel-${suffix}`
}

/**
 * 为已注册内核补充双轨属性（track / stealthLevel / extensionLoadMode / exists）。
 * @param {Record<string, any>} record
 */
function enrichKernelRecord(record) {
  const isK0 = String(record.kind ?? '').toLowerCase() === 'fingerprint'
  const track = record.track ?? (isK0 ? 'K0' : 'K1')
  const stealthLevel = record.stealthLevel ?? (isK0 ? 'kernel_stealth' : 'fallback_non_stealth')
  const enriched = {
    ...record,
    track,
    stealthLevel,
    managed: record.managed ?? true,
    exists: Boolean(record.executablePath && existsSync(record.executablePath)),
  }
  return {
    ...enriched,
    extensionLoadMode: resolveKernelExtensionLoadMode(enriched),
  }
}

/**
 * 构建不同操作系统的本机标准浏览器候选路径（零硬编码个人路径）。
 * @param {string} platform
 * @param {Record<string, string | undefined>} env
 */
function defaultStandardBrowserCandidates(platform, env) {
  if (platform === 'win32') {
    const pf = env.ProgramFiles || 'C:\\Program Files'
    const pf86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)'
    const localAppData = env.LOCALAPPDATA || ''
    const list = [
      {
        brand: 'chrome',
        name: 'Google Chrome',
        executablePath: join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      },
      {
        brand: 'chrome',
        name: 'Google Chrome (x86)',
        executablePath: join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      },
      {
        brand: 'edge',
        name: 'Microsoft Edge',
        executablePath: join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      },
      {
        brand: 'edge',
        name: 'Microsoft Edge (x64)',
        executablePath: join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      },
    ]
    if (localAppData) {
      list.splice(
        2,
        0,
        {
          brand: 'chrome',
          name: 'Google Chrome (User)',
          executablePath: join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        },
        {
          brand: 'chromium',
          name: 'Chromium',
          executablePath: join(localAppData, 'Chromium', 'Application', 'chrome.exe'),
        },
      )
    }
    return list
  }

  if (platform === 'darwin') {
    return [
      {
        brand: 'chrome',
        name: 'Google Chrome',
        executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      },
      {
        brand: 'chromium',
        name: 'Chromium',
        executablePath: '/Applications/Chromium.app/Contents/MacOS/Chromium',
      },
      {
        brand: 'edge',
        name: 'Microsoft Edge',
        executablePath: '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      },
    ]
  }

  return [
    { brand: 'chrome', name: 'Google Chrome', executablePath: '/usr/bin/google-chrome' },
    { brand: 'chrome', name: 'Google Chrome Stable', executablePath: '/usr/bin/google-chrome-stable' },
    { brand: 'chromium', name: 'Chromium', executablePath: '/usr/bin/chromium' },
    { brand: 'chromium', name: 'Chromium Browser', executablePath: '/usr/bin/chromium-browser' },
    { brand: 'edge', name: 'Microsoft Edge', executablePath: '/usr/bin/microsoft-edge' },
  ]
}

/**
 * 创建双轨内核管理器。
 * @param {{
 *   vaultDir: string,
 *   kernelsRepo: any,
 *   profilesRepo?: any,
 *   platform?: string,
 *   arch?: string,
 *   fetchImpl?: typeof globalThis.fetch,
 *   knownHashes?: Record<string, any> | null,
 *   env?: Record<string, string | undefined>,
 *   standardBrowserCandidates?: Array<{ brand: string, name?: string, executablePath: string, version?: string }> | null,
 * }} options
 */
export function createKernelManager({
  vaultDir,
  kernelsRepo,
  profilesRepo = null,
  platform = process.platform,
  arch = process.arch,
  fetchImpl = globalThis.fetch,
  knownHashes = null,
  env = process.env,
  standardBrowserCandidates = null,
}) {
  if (!vaultDir || typeof vaultDir !== 'string') {
    throw new ValidationError('createKernelManager 需要有效的 vaultDir')
  }
  if (!kernelsRepo) {
    throw new ValidationError('createKernelManager 需要有效的 kernelsRepo')
  }

  const resolvedVaultDir = resolve(vaultDir)
  const versionsDir = join(resolvedVaultDir, 'kernels', 'versions')
  const downloadsDir = join(resolvedVaultDir, 'kernels', '.downloads')

  /**
   * 自动探测本机 Chrome / Chromium / Edge 作为 K1 非隐身兜底。
   */
  function discoverLocalStandardBrowsers() {
    const candidates = Array.isArray(standardBrowserCandidates)
      ? standardBrowserCandidates
      : defaultStandardBrowserCandidates(platform, env)

    const seen = new Set()
    const discovered = []

    for (const candidate of candidates) {
      if (!candidate?.executablePath) continue
      const execPath = resolve(candidate.executablePath)
      const dedupeKey = platform === 'win32' ? execPath.toLowerCase() : execPath
      if (seen.has(dedupeKey)) continue

      let st
      try {
        st = lstatSync(execPath)
      } catch {
        continue
      }
      if (!st.isFile() && !st.isSymbolicLink()) continue

      seen.add(dedupeKey)
      const installPath = dirname(execPath)
      const candidateVersion = 'version' in candidate ? candidate.version : undefined
      const version = candidateVersion ? String(candidateVersion) : detectVersionFromDirectory(installPath)
      const majorVersion = parseMajorVersion(version)
      const brand = String(candidate.brand ?? 'chrome').toLowerCase()
      const hash8 = createHash('sha256').update(dedupeKey).digest('hex').slice(0, 8)
      const id = `k1-${brand}-${hash8}`

      const entry = {
        id,
        kind: 'standard',
        brand,
        name: candidate.name ?? `${brand} (${version})`,
        version,
        majorVersion,
        channel: 'system',
        installPath,
        executablePath: execPath,
        sha256: null,
        sourceUrl: null,
        status: 'ready',
        isDefault: false,
        track: 'K1',
        stealthLevel: 'fallback_non_stealth',
        managed: false,
        exists: true,
      }
      discovered.push({
        ...entry,
        extensionLoadMode: resolveKernelExtensionLoadMode(entry),
      })
    }

    return discovered
  }

  /**
   * 列出全部已安装内核（K0）+ 本机 K1 标准浏览器 + 当前默认内核 ID。
   */
  function list({ includeStandard = true } = {}) {
    const installed = kernelsRepo.list().map(enrichKernelRecord)
    const standardBrowsers = includeStandard ? discoverLocalStandardBrowsers() : []
    const defaultKernel = kernelsRepo.getDefault()
    return {
      items: installed,
      installed,
      standardBrowsers,
      defaultKernelId: defaultKernel?.id ?? null,
    }
  }

  /**
   * 从归档文件安装内核到不可变目录 <vaultDir>/kernels/versions/<kernelId>/。
   * 若提供 expectedSha256 或命中 known-hashes.json 固定哈希，则强校验 SHA-256；不匹配直接拒装。
   * @param {{
   *   archivePath: string,
   *   version?: string,
   *   kind?: string,
   *   channel?: string,
   *   expectedSha256?: string | null,
   *   sourceUrl?: string | null,
   *   kernelId?: string,
   *   setAsDefault?: boolean,
   * }} input
   */
  async function installFromArchive({
    archivePath,
    version = '',
    kind = 'fingerprint',
    channel = 'stable',
    expectedSha256 = null,
    sourceUrl = null,
    kernelId = undefined,
    setAsDefault = false,
  }) {
    if (!archivePath || !existsSync(archivePath)) {
      throw new ValidationError(`内核归档不存在: ${archivePath}`, {
        details: { reasonCode: 'ARCHIVE_NOT_FOUND' },
      })
    }

    const actualSha256 = await sha256File(archivePath)

    // 1. 解析调用方显式提供的 expectedSha256，并检索 known-hashes.json 固定哈希
    let normalizedExpected = null
    if (expectedSha256 !== null && expectedSha256 !== undefined && String(expectedSha256).trim() !== '') {
      normalizedExpected = normalizeSha256(expectedSha256)
      if (!normalizedExpected) {
        throw new ValidationError('expectedSha256 不是合法的 64 位十六进制 SHA-256 摘要', {
          details: { reasonCode: 'INVALID_EXPECTED_SHA256' },
        })
      }
    }

    const knownMatch = lookupKnownHash({
      url: sourceUrl || '',
      version,
      fileName: basename(archivePath),
      platform,
      arch,
      knownHashes,
      env,
    })
    const pinnedSha = normalizeSha256(knownMatch?.sha256)

    // 2. 双重哈希一致性校验（本地固定哈希 vs 调用方期望哈希）
    if (pinnedSha && normalizedExpected && pinnedSha !== normalizedExpected) {
      throw new ValidationError(
        `KERNEL_HASH_MISMATCH: 内核双重哈希校验冲突，本地固定哈希 ${pinnedSha} 与传入 expectedSha256 ${normalizedExpected} 不一致`,
        {
          details: {
            reasonCode: 'KERNEL_HASH_MISMATCH',
            pinnedSha256: pinnedSha,
            expectedSha256: normalizedExpected,
            fileName: knownMatch?.fileName ?? basename(archivePath),
          },
        },
      )
    }

    // 3. 强校验调用方显式提供的 expectedSha256
    if (normalizedExpected && actualSha256 !== normalizedExpected) {
      throw new ValidationError(
        `内核包 SHA-256 校验不匹配：期望 ${normalizedExpected}，实际 ${actualSha256}`,
        {
          details: {
            reasonCode: 'SHA256_MISMATCH',
            expected: normalizedExpected,
            actual: actualSha256,
          },
        },
      )
    }

    // 4. 强校验 known-hashes.json 固定哈希（若版本、URL 或文件名命中且存在固定 sha256）
    if (pinnedSha && actualSha256 !== pinnedSha) {
      throw new ValidationError(
        `内核包与 known-hashes.json 固定哈希不匹配：期望 ${pinnedSha}，实际 ${actualSha256}`,
        {
          details: {
            reasonCode: 'KNOWN_HASH_MISMATCH',
            expected: pinnedSha,
            actual: actualSha256,
            fileName: knownMatch?.fileName ?? basename(archivePath),
          },
        },
      )
    }

    const id = normalizeKernelId(
      kernelId,
      kind,
      version || knownMatch?.version || 'pkg',
      actualSha256.slice(0, 8),
    )
    const destDir = join(versionsDir, id)
    if (existsSync(destDir)) {
      throw new ConflictError(`不可变内核目录已存在: ${id}`, {
        details: { reasonCode: 'KERNEL_ALREADY_EXISTS', kernelId: id },
      })
    }

    mkdirSync(versionsDir, { recursive: true })
    const extracted = await extractKernelArchive(archivePath, destDir, { platform })

    const resolvedVersion =
      String(version || '').trim() ||
      detectVersionFromDirectory(extracted.installPath) ||
      knownMatch?.version ||
      '0.0.0'
    const majorVersion = parseMajorVersion(resolvedVersion)
    const shouldBeDefault = Boolean(setAsDefault) || (!kernelsRepo.getDefault() && kind === 'fingerprint')

    try {
      const saved = kernelsRepo.upsert({
        id,
        kind,
        version: resolvedVersion,
        majorVersion,
        channel,
        installPath: extracted.installPath,
        executablePath: extracted.executablePath,
        sha256: actualSha256,
        sourceUrl,
        status: 'ready',
        isDefault: shouldBeDefault,
      })
      return enrichKernelRecord(saved)
    } catch (err) {
      try {
        rmSync(destDir, { recursive: true, force: true })
      } catch {
        // ignore rollback cleanup
      }
      throw err
    }
  }

  /**
   * 从远端 URL 下载（断点续传 + 双重 SHA-256 强校验）并安装内核。
   * - 匹配本地 known-hashes.json（按 URL、文件名或 version+platform/arch）；
   * - 若本地固定哈希与调用方 expectedSha256 或远端 remoteDigest 冲突，立即抛出 KERNEL_HASH_MISMATCH 阻断安装；
   * - 若仅传 url（离线/本地 manifest 路径），自动使用 known-hashes.json 固定 sha256 校验；
   * - 若既无本地固定哈希也无显式 expectedSha256，一律抛出 MISSING_EXPECTED_SHA256 拒绝安装。
   * @param {{
   *   url: string,
   *   version?: string,
   *   fileName?: string,
   *   kind?: string,
   *   channel?: string,
   *   expectedSha256?: string | null,
   *   remoteDigest?: string | null,
   *   kernelId?: string,
   *   setAsDefault?: boolean,
   *   onProgress?: (info: any) => void,
   *   signal?: AbortSignal,
   * }} input
   */
  async function installFromUrl({
    url,
    version = '',
    fileName = '',
    kind = 'fingerprint',
    channel = 'stable',
    expectedSha256 = null,
    remoteDigest = null,
    kernelId = undefined,
    setAsDefault = false,
    onProgress = undefined,
    signal = undefined,
  }) {
    let normalizedExpected = null
    if (expectedSha256 !== null && expectedSha256 !== undefined && String(expectedSha256).trim() !== '') {
      normalizedExpected = normalizeSha256(expectedSha256)
      if (!normalizedExpected) {
        throw new ValidationError('expectedSha256 不是合法的 64 位十六进制 SHA-256 摘要', {
          details: { reasonCode: 'INVALID_EXPECTED_SHA256' },
        })
      }
    }

    let normalizedRemote = null
    if (remoteDigest !== null && remoteDigest !== undefined && String(remoteDigest).trim() !== '') {
      normalizedRemote = normalizeSha256(remoteDigest)
      if (!normalizedRemote) {
        throw new ValidationError('remoteDigest 不是合法的 64 位十六进制 SHA-256 摘要', {
          details: { reasonCode: 'INVALID_REMOTE_DIGEST' },
        })
      }
    }

    let derivedFileName = String(fileName || '').trim()
    if (!derivedFileName && typeof url === 'string' && url.trim()) {
      try {
        const parsedUrl = new URL(url.trim())
        derivedFileName = decodeURIComponent(basename(parsedUrl.pathname || ''))
      } catch {
        // invalid URL will be validated by downloadFileWithResume
      }
    }

    const knownMatch = lookupKnownHash({
      url,
      fileName: derivedFileName,
      version,
      platform,
      arch,
      knownHashes,
      env,
    })
    const pinnedSha = normalizeSha256(knownMatch?.sha256)

    if (pinnedSha && normalizedExpected && pinnedSha !== normalizedExpected) {
      throw new ValidationError(
        `KERNEL_HASH_MISMATCH: 内核双重哈希校验冲突，本地固定哈希 ${pinnedSha} 与传入 expectedSha256 ${normalizedExpected} 不一致`,
        {
          details: {
            reasonCode: 'KERNEL_HASH_MISMATCH',
            pinnedSha256: pinnedSha,
            expectedSha256: normalizedExpected,
            remoteSha256: normalizedRemote,
            fileName: knownMatch?.fileName ?? derivedFileName,
            url,
          },
        },
      )
    }

    if (pinnedSha && normalizedRemote && pinnedSha !== normalizedRemote) {
      throw new ValidationError(
        `KERNEL_HASH_MISMATCH: 内核双重哈希校验冲突，本地固定哈希 ${pinnedSha} 与远端摘要 ${normalizedRemote} 不一致`,
        {
          details: {
            reasonCode: 'KERNEL_HASH_MISMATCH',
            pinnedSha256: pinnedSha,
            expectedSha256: normalizedExpected,
            remoteSha256: normalizedRemote,
            fileName: knownMatch?.fileName ?? derivedFileName,
            url,
          },
        },
      )
    }

    if (normalizedExpected && normalizedRemote && normalizedExpected !== normalizedRemote) {
      throw new ValidationError(
        `KERNEL_HASH_MISMATCH: 内核双重哈希校验冲突，传入 expectedSha256 ${normalizedExpected} 与远端摘要 ${normalizedRemote} 不一致`,
        {
          details: {
            reasonCode: 'KERNEL_HASH_MISMATCH',
            pinnedSha256: pinnedSha,
            expectedSha256: normalizedExpected,
            remoteSha256: normalizedRemote,
            fileName: knownMatch?.fileName ?? derivedFileName,
            url,
          },
        },
      )
    }

    const effectiveSha = pinnedSha || normalizedExpected || normalizedRemote || ''
    if (!effectiveSha) {
      throw new ValidationError(
        'MISSING_EXPECTED_SHA256: 未命中 known-hashes.json 固定哈希且未提供 expectedSha256，拒绝无校验下载安装内核',
        {
          details: {
            reasonCode: 'MISSING_EXPECTED_SHA256',
            url,
            version: version || null,
            fileName: derivedFileName || null,
          },
        },
      )
    }

    mkdirSync(downloadsDir, { recursive: true })
    const tempFile = join(downloadsDir, `kernel-${Date.now()}-${randomBytes(4).toString('hex')}.archive`)

    try {
      const downloaded = await downloadFileWithResume({
        url,
        destPath: tempFile,
        expectedSha256: effectiveSha,
        onProgress,
        signal,
        fetchImpl,
      })
      return await installFromArchive({
        archivePath: downloaded.path,
        version: version || knownMatch?.version || '',
        kind,
        channel,
        expectedSha256: downloaded.sha256,
        sourceUrl: url,
        kernelId,
        setAsDefault,
      })
    } finally {
      try {
        rmSync(tempFile, { force: true })
      } catch {
        // ignore cleanup
      }
    }
  }

  /**
   * 登记一个本地已解压的内核目录（可选原子复制到不可变 versions 目录，或原地登记）。
   * @param {{
   *   dirPath: string,
   *   version?: string,
   *   kind?: string,
   *   channel?: string,
   *   kernelId?: string,
   *   copyToVault?: boolean,
   *   setAsDefault?: boolean,
   * }} input
   */
  function registerDirectory({
    dirPath,
    version = '',
    kind = 'fingerprint',
    channel = 'stable',
    kernelId = undefined,
    copyToVault = false,
    setAsDefault = false,
  }) {
    if (!dirPath || !existsSync(dirPath)) {
      throw new ValidationError(`内核目录不存在: ${dirPath}`, {
        details: { reasonCode: 'KERNEL_DIR_NOT_FOUND' },
      })
    }

    const found = findKernelExecutable(dirPath, platform, { maxDepth: 3 })
    if (!found) {
      throw new ValidationError(`该目录不包含合法的 ${platform} 内核可执行文件`, {
        details: { reasonCode: 'KERNEL_EXECUTABLE_NOT_FOUND', dirPath, platform },
      })
    }

    const resolvedVersion = String(version || '').trim() || detectVersionFromDirectory(found.rootDir)
    const majorVersion = parseMajorVersion(resolvedVersion)
    const pathHash = createHash('sha256').update(resolve(found.rootDir)).digest('hex').slice(0, 8)
    const id = normalizeKernelId(kernelId, kind, resolvedVersion, pathHash)

    let finalInstallPath = resolve(found.rootDir)
    let finalExecPath = resolve(found.executablePath)

    if (copyToVault) {
      mkdirSync(versionsDir, { recursive: true })
      const destDir = join(versionsDir, id)
      if (existsSync(destDir)) {
        throw new ConflictError(`不可变内核目录已存在: ${id}`, {
          details: { reasonCode: 'KERNEL_ALREADY_EXISTS', kernelId: id },
        })
      }
      const staging = join(versionsDir, `.copy-${process.pid}-${randomBytes(4).toString('hex')}`)
      try {
        cpSync(found.rootDir, staging, { recursive: true })
        renameSync(staging, destDir)
        const relExec = relative(found.rootDir, found.executablePath)
        finalInstallPath = destDir
        finalExecPath = join(destDir, relExec)
      } catch (err) {
        try {
          rmSync(staging, { recursive: true, force: true })
        } catch {
          // ignore
        }
        throw err
      }
    }

    const shouldBeDefault = Boolean(setAsDefault) || (!kernelsRepo.getDefault() && kind === 'fingerprint')
    const saved = kernelsRepo.upsert({
      id,
      kind,
      version: resolvedVersion,
      majorVersion,
      channel,
      installPath: finalInstallPath,
      executablePath: finalExecPath,
      sha256: null,
      sourceUrl: null,
      status: 'ready',
      isDefault: shouldBeDefault,
    })

    return enrichKernelRecord(saved)
  }

  /**
   * 仅原子更新 SQLite default 指针，不改名任何目录，支持多内核并行运行。
   * @param {string} kernelId
   */
  function setDefault(kernelId) {
    if (!kernelId || typeof kernelId !== 'string') {
      throw new ValidationError('kernelId 不能为空')
    }
    const updated = kernelsRepo.setDefault(kernelId)
    return enrichKernelRecord(updated)
  }

  /**
   * 卸载内核：拦截正在运行中的内核占用与活跃环境引用。
   * 仅删除位于不可变 <vaultDir>/kernels/versions/ 内的托管文件，绝不误删外部登记目录。
   * @param {string} kernelId
   * @param {{ runningKernelIds?: Iterable<string>, force?: boolean }} [options]
   */
  function uninstall(kernelId, { runningKernelIds = [], force = false } = {}) {
    if (!kernelId || typeof kernelId !== 'string') {
      throw new ValidationError('kernelId 不能为空')
    }
    const runningSet = new Set(runningKernelIds)
    if (runningSet.has(kernelId)) {
      throw new ConflictError(`内核 ${kernelId} 正被运行中的环境占用，请先关闭相关浏览器实例`, {
        details: { reasonCode: 'KERNEL_RUNNING', kernelId },
      })
    }

    const record = kernelsRepo.get(kernelId)

    // 额外校验外部注入的 profilesRepo（若未与 kernelsRepo 共享同一 SQLite 约束）
    if (!force && profilesRepo && typeof profilesRepo.list === 'function') {
      const listed = profilesRepo.list({ limit: 1000, offset: 0 })
      const items = Array.isArray(listed) ? listed : (listed?.items ?? [])
      const refCount = items.filter((p) => p?.kernelId === kernelId).length
      if (refCount > 0) {
        throw new ConflictError(`内核 ${kernelId} 正被 ${refCount} 个环境引用，请先解绑或使用 force=true`, {
          details: { reasonCode: 'KERNEL_IN_USE', refCount, kernelId },
        })
      }
    }

    kernelsRepo.remove(kernelId, { force })

    let removedFiles = false
    const resolvedVersionsDir = resolve(versionsDir)
    const resolvedInstall = resolve(record.installPath)
    if (resolvedInstall.startsWith(`${resolvedVersionsDir}${sep}`) && existsSync(resolvedInstall)) {
      rmSync(resolvedInstall, { recursive: true, force: true })
      removedFiles = true
    }

    return {
      uninstalled: true,
      id: kernelId,
      removedFiles,
    }
  }

  /**
   * 为指定环境解析实际启动内核：
   * 1. profile.kernelId（优先 DB 托管内核，其次探测到的 K1 ID）
   * 2. DB 默认内核（优先 K0）
   * 3. 任意已就绪 K0 内核
   * 4. 自动降级至本机 K1 标准浏览器（显式标记 track: 'K1', stealthLevel: 'fallback_non_stealth'）
   * @param {Record<string, any>} [profile]
   */
  function resolveKernelForProfile(profile = {}) {
    const requestedId = profile?.kernelId ? String(profile.kernelId).trim() : ''

    if (requestedId) {
      let foundDb = null
      try {
        foundDb = kernelsRepo.get(requestedId)
      } catch (err) {
        if (!(err instanceof NotFoundError)) throw err
      }
      if (foundDb) {
        const enriched = /** @type {Record<string, unknown>} */ (enrichKernelRecord(foundDb))
        if (!enriched.exists) {
          throw new NotFoundError(`指定内核 ${requestedId} 的可执行文件缺失: ${enriched.executablePath}`, {
            details: { reasonCode: 'KERNEL_BINARY_MISSING', kernelId: requestedId },
          })
        }
        return { ...enriched, fallback: false }
      }

      const localK1 = discoverLocalStandardBrowsers().find((b) => b.id === requestedId)
      if (localK1) {
        return { ...localK1, fallback: false }
      }

      throw new NotFoundError(`指定的内核不存在: ${requestedId}`, {
        details: { reasonCode: 'KERNEL_NOT_FOUND', kernelId: requestedId },
      })
    }

    // 2. 默认内核
    const defaultKernel = kernelsRepo.getDefault()
    if (defaultKernel) {
      const enriched = /** @type {Record<string, unknown>} */ (enrichKernelRecord(defaultKernel))
      if (enriched.exists && enriched.status === 'ready') {
        return { ...enriched, fallback: false }
      }
    }

    // 3. 任意就绪的 K0 指纹内核
    const readyK0 = kernelsRepo
      .list({ status: 'ready', kind: 'fingerprint' })
      .map(enrichKernelRecord)
      .find((k) => k.exists)
    if (readyK0) {
      return { ...readyK0, fallback: false }
    }

    // 4. 自动降级 K1 本机标准浏览器兜底
    const localStandards = discoverLocalStandardBrowsers()
    if (localStandards.length > 0) {
      return {
        ...localStandards[0],
        kind: 'standard',
        track: 'K1',
        stealthLevel: 'fallback_non_stealth',
        fallback: true,
      }
    }

    throw new NotFoundError('未找到可用浏览器内核（未安装 K0 指纹内核，且未探测到本机 K1 浏览器）', {
      details: { reasonCode: 'NO_KERNEL_AVAILABLE' },
    })
  }

  /**
   * 拉取远端内核版本清单（离线自动退回 known-hashes.json）。
   * @param {Parameters<typeof fetchRemoteKernelManifest>[0]} [opts]
   */
  function fetchRemoteManifest(opts = {}) {
    return fetchRemoteKernelManifest({
      fetchImpl,
      knownHashes,
      env,
      ...opts,
    })
  }

  return {
    versionsDir,
    discoverLocalStandardBrowsers,
    list,
    get: (id) => enrichKernelRecord(kernelsRepo.get(id)),
    installFromArchive,
    installFromUrl,
    registerDirectory,
    setDefault,
    uninstall,
    resolveKernelForProfile,
    fetchRemoteManifest,
  }
}
