// 远端内核清单拉取与固定哈希合并（支持 GitHub Releases / 镜像源 / 环境变量覆盖 / 离线退回本地清单）
import { existsSync, readFileSync } from 'node:fs'
import { ValidationError } from '../core/errors.mjs'

const DEFAULT_KNOWN_HASHES_URL = new URL('./known-hashes.json', import.meta.url)
export const DEFAULT_GITHUB_RELEASES_API =
  'https://api.github.com/repos/adryfish/fingerprint-chromium/releases?per_page=20'

const SHA256_RE = /^[0-9a-f]{64}$/i

/**
 * 规范化 SHA-256 摘要（兼容 GitHub API 的 `sha256:<hex>` 前缀）。
 * @param {unknown} value
 * @returns {string | null}
 */
export function normalizeSha256(value) {
  if (typeof value !== 'string') return null
  const trimmed = value.trim().replace(/^sha256:/i, '')
  if (!SHA256_RE.test(trimmed)) return null
  return trimmed.toLowerCase()
}

/**
 * 推导目标平台-架构资产键（如 win32-x64 / darwin-arm64 / darwin-x64 / linux-x64）。
 * @param {string} [platform]
 * @param {string} [arch]
 * @returns {string}
 */
export function resolveAssetKey(platform = process.platform, arch = process.arch) {
  const normPlatform = String(platform || process.platform).toLowerCase()
  const normArch = String(arch || process.arch).toLowerCase()
  if (normPlatform === 'win32') return normArch === 'arm64' ? 'win32-arm64' : 'win32-x64'
  if (normPlatform === 'darwin') return normArch === 'arm64' ? 'darwin-arm64' : 'darwin-x64'
  if (normPlatform === 'linux') return normArch === 'arm64' ? 'linux-arm64' : 'linux-x64'
  return `${normPlatform}-${normArch}`
}

/**
 * 从资产文件名推断平台-架构键：
 * - 跳过校验/签名侧车文件、Windows 安装器 (.exe/.msi/installer) 及 Linux .AppImage；
 * - 正确识别 windows_x64.zip -> win32-x64、x86_64_linux.tar.xz -> linux-x64；
 * - 正确识别 _macos.dmg：含 arm64/aarch64 -> darwin-arm64，含 x64/x86_64/intel -> darwin-x64，
 *   无架构后缀的通用 _macos.dmg -> darwin-universal。
 * @param {string} fileName
 * @returns {string | null}
 */
export function inferAssetKeyFromFileName(fileName) {
  const lower = String(fileName || '')
    .trim()
    .toLowerCase()
  if (!lower || /\.(sha256|sha512|asc|sig|txt|json)$/i.test(lower)) {
    return null
  }
  // 跳过 Windows 安装包与 Linux AppImage，避免当作便携压缩包覆盖主资产
  if (lower.endsWith('.exe') || lower.endsWith('.msi') || lower.includes('installer')) {
    return null
  }
  if (lower.endsWith('.appimage')) {
    return null
  }
  if (lower.includes('win64') || lower.includes('win32') || lower.includes('windows')) {
    return lower.includes('arm64') || lower.includes('aarch64') ? 'win32-arm64' : 'win32-x64'
  }
  if (lower.includes('mac') || lower.includes('darwin') || lower.includes('osx') || lower.endsWith('.dmg')) {
    if (lower.includes('arm64') || lower.includes('aarch64') || lower.includes('apple')) {
      return 'darwin-arm64'
    }
    if (
      lower.includes('x64') ||
      lower.includes('x86_64') ||
      lower.includes('amd64') ||
      lower.includes('intel')
    ) {
      return 'darwin-x64'
    }
    return 'darwin-universal'
  }
  if (lower.includes('linux')) {
    return lower.includes('arm64') || lower.includes('aarch64') ? 'linux-arm64' : 'linux-x64'
  }
  return null
}

/**
 * 计算同一平台资产不同归档格式的优先级（.tar.xz > .zip > .tar.gz/.tgz > .dmg > 其他）。
 * @param {string} fileName
 * @returns {number}
 */
function getAssetFormatPriority(fileName) {
  const lower = String(fileName || '').toLowerCase()
  if (lower.endsWith('.tar.xz')) return 50
  if (lower.endsWith('.zip')) return 45
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) return 40
  if (lower.endsWith('.dmg')) return 35
  if (lower.endsWith('.appimage')) return 10
  if (lower.endsWith('.exe') || lower.endsWith('.msi')) return 5
  return 20
}

/**
 * 按目标平台和架构解析资产条目（macOS 下自动兼容 darwin-universal 通用镜像）。
 * @param {Record<string, any> | null | undefined} releaseOrAssets
 * @param {string} [platform]
 * @param {string} [arch]
 * @returns {{ assetKey: string, asset: Record<string, any> } | null}
 */
export function resolveAssetForPlatform(releaseOrAssets, platform = process.platform, arch = process.arch) {
  if (!releaseOrAssets || typeof releaseOrAssets !== 'object') return null
  const assets =
    releaseOrAssets.assets && typeof releaseOrAssets.assets === 'object'
      ? releaseOrAssets.assets
      : releaseOrAssets
  const exactKey = resolveAssetKey(platform, arch)
  if (assets[exactKey]) {
    return { assetKey: exactKey, asset: assets[exactKey] }
  }
  if ((exactKey === 'darwin-arm64' || exactKey === 'darwin-x64') && assets['darwin-universal']) {
    return { assetKey: 'darwin-universal', asset: assets['darwin-universal'] }
  }
  return null
}

/**
 * 从 URL 中提取规范化的文件名（去除查询参数与片段）。
 * @param {unknown} rawUrl
 * @returns {string}
 */
function extractFileNameFromUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return ''
  try {
    const parsed = new URL(rawUrl.trim())
    const segments = parsed.pathname.split('/').filter(Boolean)
    return segments.length > 0 ? decodeURIComponent(segments[segments.length - 1]) : ''
  } catch {
    const cleaned = rawUrl.trim().split(/[?#]/)[0]
    const segments = cleaned.split('/').filter(Boolean)
    return segments.length > 0 ? segments[segments.length - 1] : ''
  }
}

/**
 * 解析版本号中的主版本号。
 * @param {unknown} version
 * @returns {number}
 */
function parseMajorVersion(version) {
  const match = String(version ?? '')
    .trim()
    .match(/(\d+)/)
  return match ? Number(match[1]) : 0
}

/**
 * 深合并两份 known-hashes 清单（override 覆盖 base）。
 * @param {Record<string, any>} base
 * @param {Record<string, any>} override
 */
function mergeKnownHashes(base, override) {
  if (!override || typeof override !== 'object') return base
  const mergedReleases = { ...(base.releases ?? {}) }
  const incomingReleases = override.releases && typeof override.releases === 'object' ? override.releases : {}

  for (const [key, rel] of Object.entries(incomingReleases)) {
    if (!rel || typeof rel !== 'object') continue
    const prev = mergedReleases[key] ?? {}
    const mergedAssets = { ...(prev.assets ?? {}) }
    if (rel.assets && typeof rel.assets === 'object') {
      for (const [assetKey, asset] of Object.entries(rel.assets)) {
        if (!asset || typeof asset !== 'object') continue
        mergedAssets[assetKey] = {
          ...(mergedAssets[assetKey] ?? {}),
          ...asset,
        }
      }
    }
    const mergedAlternateAssets = { ...(prev.alternateAssets ?? {}) }
    if (rel.alternateAssets && typeof rel.alternateAssets === 'object') {
      for (const [assetKey, asset] of Object.entries(rel.alternateAssets)) {
        if (!asset || typeof asset !== 'object') continue
        mergedAlternateAssets[assetKey] = {
          ...(mergedAlternateAssets[assetKey] ?? {}),
          ...asset,
        }
      }
    }
    mergedReleases[key] = {
      ...prev,
      ...rel,
      assets: mergedAssets,
      ...(Object.keys(mergedAlternateAssets).length > 0 ? { alternateAssets: mergedAlternateAssets } : {}),
    }
  }

  return {
    ...base,
    ...override,
    releases: mergedReleases,
  }
}

/**
 * 读取并合并 known-hashes.json（默认仓库清单 -> 环境变量文件/JSON -> 函数入参覆盖）。
 * @param {{
 *   knownHashes?: Record<string, any> | null,
 *   overridePath?: string,
 *   overrideJson?: string,
 *   env?: Record<string, string | undefined>,
 * }} [options]
 */
export function loadKnownHashes({
  knownHashes = null,
  overridePath = undefined,
  overrideJson = undefined,
  env = process.env,
} = {}) {
  let manifest = JSON.parse(readFileSync(DEFAULT_KNOWN_HASHES_URL, 'utf8'))

  const pathToLoad = overridePath ?? env?.SPECTRA_KNOWN_HASHES_PATH?.trim()
  if (pathToLoad) {
    if (!existsSync(pathToLoad)) {
      throw new ValidationError(`指定的 known-hashes 覆盖文件不存在: ${pathToLoad}`)
    }
    const parsed = JSON.parse(readFileSync(pathToLoad, 'utf8'))
    manifest = mergeKnownHashes(manifest, parsed)
  }

  const rawJson = overrideJson ?? env?.SPECTRA_KNOWN_HASHES_JSON?.trim()
  if (rawJson) {
    let parsed
    try {
      parsed = JSON.parse(rawJson)
    } catch (err) {
      throw new ValidationError(
        `SPECTRA_KNOWN_HASHES_JSON 不是合法 JSON: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
    manifest = mergeKnownHashes(manifest, parsed)
  }

  if (knownHashes && typeof knownHashes === 'object') {
    manifest = mergeKnownHashes(manifest, knownHashes)
  }

  return manifest
}

/**
 * 列出单个 release 中的全部资产条目（主资产优先，其次备选资产）。
 * @param {Record<string, any>} rel
 * @returns {Array<[string, Record<string, any>]>}
 */
function listReleaseAssetEntries(rel) {
  return [...Object.entries(rel?.assets ?? {}), ...Object.entries(rel?.alternateAssets ?? {})]
}

/**
 * 在已加载的 known-hashes 清单中检索固定 SHA-256 记录（支持按 URL、文件名、版本或主版本+平台匹配）。
 * @param {{
 *   url?: string,
 *   version?: string,
 *   majorVersion?: number,
 *   fileName?: string,
 *   platform?: string,
 *   arch?: string,
 *   knownHashes?: Record<string, any> | null,
 *   env?: Record<string, string | undefined>,
 * }} [options]
 */
export function lookupKnownHash({
  url = '',
  version = '',
  majorVersion = 0,
  fileName = '',
  platform = process.platform,
  arch = process.arch,
  knownHashes = null,
  env = process.env,
} = {}) {
  const manifest = loadKnownHashes({ knownHashes, env })
  const assetKey = resolveAssetKey(platform, arch)
  const releases = Object.values(manifest.releases ?? {})
  const targetUrl = String(url ?? '').trim()
  const targetVersion = String(version ?? '').trim()
  const targetMajor = majorVersion || parseMajorVersion(targetVersion)
  const targetFile = String(fileName || extractFileNameFromUrl(targetUrl))
    .trim()
    .toLowerCase()

  const buildHit = (rel, key, asset) => ({
    version: String(rel.version ?? targetVersion),
    majorVersion: Number(rel.majorVersion ?? parseMajorVersion(rel.version)),
    assetKey: key,
    fileName: String(asset.fileName ?? ''),
    url: asset.url ? String(asset.url) : null,
    sha256: normalizeSha256(asset.sha256),
  })

  // 1. 优先精确 URL 匹配（若同一资产映射到多个平台键，优先命中当前平台键或 darwin-universal）
  if (targetUrl) {
    let fallbackHit = null
    for (const rel of releases) {
      for (const [k, asset] of listReleaseAssetEntries(rel)) {
        if (String(asset?.url ?? '').trim() !== targetUrl) continue
        const hit = buildHit(rel, k, asset)
        if (k === assetKey) return hit
        if (!fallbackHit || k === 'darwin-universal') {
          fallbackHit = hit
        }
      }
    }
    if (fallbackHit) return fallbackHit
  }

  // 2. 精确文件名匹配（兼容传入 fileName 或从镜像 URL 中提取的文件名）
  if (targetFile) {
    let fallbackHit = null
    for (const rel of releases) {
      for (const [k, asset] of listReleaseAssetEntries(rel)) {
        if (String(asset?.fileName ?? '').toLowerCase() !== targetFile) continue
        const hit = buildHit(rel, k, asset)
        if (k === assetKey) return hit
        if (!fallbackHit || k === 'darwin-universal') {
          fallbackHit = hit
        }
      }
    }
    if (fallbackHit) return fallbackHit
  }

  // 3. 按精确版本或主版本匹配当前平台资产（自动兼容 darwin-universal）
  for (const rel of releases) {
    const relVersion = String(rel.version ?? '')
    const relMajor = Number(rel.majorVersion ?? parseMajorVersion(relVersion))
    const versionMatches =
      (targetVersion && (relVersion === targetVersion || String(rel.tag ?? '') === targetVersion)) ||
      (targetMajor > 0 && relMajor === targetMajor)
    if (!versionMatches) continue
    const resolved = resolveAssetForPlatform(rel, platform, arch)
    if (resolved) {
      return buildHit(rel, resolved.assetKey, resolved.asset)
    }
  }

  return null
}

/**
 * 为下载地址拼接可选镜像源前缀。
 * @param {string} url
 * @param {string} [mirrorPrefix]
 * @returns {string}
 */
function applyMirrorPrefix(url, mirrorPrefix) {
  if (!url) return ''
  const prefix = String(mirrorPrefix ?? '').trim()
  if (!prefix) return url
  const normalizedPrefix = prefix.endsWith('/') ? prefix : `${prefix}/`
  return `${normalizedPrefix}${url}`
}

/**
 * 将本地 known-hashes.json 转换为标准清单列表结构（供离线兜底使用）。
 * @param {Record<string, any>} manifest
 * @param {string} mirrorPrefix
 */
function buildOfflineReleaseList(manifest, mirrorPrefix) {
  return Object.values(manifest.releases ?? {})
    .map((rel) => {
      const assets = {}
      for (const [assetKey, asset] of Object.entries(rel.assets ?? {})) {
        const pinned = normalizeSha256(asset?.sha256)
        assets[assetKey] = {
          fileName: String(asset?.fileName ?? ''),
          url: applyMirrorPrefix(String(asset?.url ?? ''), mirrorPrefix),
          originalUrl: String(asset?.url ?? ''),
          sha256: pinned,
          pinnedSha256: pinned,
          remoteSha256: null,
          upstreamDigest: null,
          hashMismatch: false,
          sizeBytes: Number(asset?.sizeBytes ?? asset?.size ?? 0) || null,
          ...(asset?.universalMacos ? { universalMacos: true } : {}),
          ...(asset?.note ? { note: String(asset.note) } : {}),
        }
      }
      return {
        version: String(rel.version ?? ''),
        majorVersion: Number(rel.majorVersion ?? parseMajorVersion(rel.version)),
        tag: String(rel.tag ?? rel.version ?? ''),
        channel: String(rel.channel ?? 'stable'),
        kind: String(rel.kind ?? 'fingerprint'),
        publishedAt: rel.publishedAt ?? null,
        assets,
      }
    })
    .sort((a, b) => b.majorVersion - a.majorVersion)
}

/**
 * 从 GitHub Releases 或镜像源拉取远端内核清单，并与本地 known-hashes.json 合并固定哈希摘要。
 * 离线或远端不可达时自动退回本地清单缓存。
 * @param {{
 *   apiUrl?: string,
 *   mirrorPrefix?: string,
 *   fetchImpl?: typeof globalThis.fetch,
 *   knownHashes?: Record<string, any> | null,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 *   env?: Record<string, string | undefined>,
 * }} [options]
 */
export async function fetchRemoteKernelManifest({
  apiUrl = DEFAULT_GITHUB_RELEASES_API,
  mirrorPrefix = '',
  fetchImpl = globalThis.fetch,
  knownHashes = null,
  timeoutMs = 15_000,
  signal = undefined,
  env = process.env,
} = {}) {
  const localManifest = loadKnownHashes({ knownHashes, env })
  const baseMeta = {
    schemaVersion: localManifest.schemaVersion ?? 1,
    snapshotDate: localManifest.snapshotDate ?? null,
    digestSource: localManifest.digestSource ?? null,
    license: localManifest.license ?? 'BSD-3-Clause',
    upstream: localManifest.upstream ?? 'adryfish/fingerprint-chromium',
    notice: localManifest.notice ?? '',
  }

  if (typeof fetchImpl !== 'function') {
    return {
      ...baseMeta,
      source: 'offline_cache',
      offline: true,
      error: 'fetch implementation is unavailable',
      releases: buildOfflineReleaseList(localManifest, mirrorPrefix),
    }
  }

  const controller = new AbortController()
  let timer = null
  const onAbort = () => controller.abort(signal?.reason)
  if (signal) {
    if (signal.aborted) {
      controller.abort(signal.reason)
    } else {
      signal.addEventListener('abort', onAbort, { once: true })
    }
  }
  if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timer = setTimeout(() => controller.abort(new Error('Manifest fetch timed out')), timeoutMs)
    timer.unref?.()
  }

  try {
    const response = await fetchImpl(apiUrl, {
      method: 'GET',
      headers: {
        accept: 'application/vnd.github+json',
        'user-agent': 'spectra-v2-kernel-registry',
      },
      signal: controller.signal,
    })

    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText || ''}`.trim())
    }

    const payload = await response.json()
    const rawList = Array.isArray(payload)
      ? payload
      : Array.isArray(payload?.releases)
        ? payload.releases
        : payload?.tag_name || payload?.version
          ? [payload]
          : []

    const mergedByMajor = new Map()

    // 先装入本地固定清单，保证已知版本元数据不丢失
    for (const offlineRel of buildOfflineReleaseList(localManifest, mirrorPrefix)) {
      mergedByMajor.set(offlineRel.majorVersion || offlineRel.version, offlineRel)
    }

    for (const raw of rawList) {
      if (!raw || typeof raw !== 'object' || raw.draft) continue
      const tag = String(raw.tag_name ?? raw.tag ?? raw.version ?? '').trim()
      const version = tag.replace(/^v/i, '') || String(raw.name ?? '').trim()
      const majorVersion = parseMajorVersion(version)
      if (!version || majorVersion <= 0) continue

      const localRel =
        localManifest.releases?.[String(majorVersion)] ??
        Object.values(localManifest.releases ?? {}).find(
          (r) => String(r.version) === version || String(r.tag) === tag,
        )

      const existingEntry = mergedByMajor.get(majorVersion) ?? {
        version,
        majorVersion,
        tag,
        channel: raw.prerelease ? 'beta' : 'stable',
        kind: 'fingerprint',
        publishedAt: raw.published_at ?? null,
        assets: {},
      }

      const assetsMap = { ...existingEntry.assets }
      const seenRemotePriority = new Map()
      const rawAssets = Array.isArray(raw.assets) ? raw.assets : []
      for (const asset of rawAssets) {
        const fileName = String(asset?.name ?? '').trim()
        if (!fileName || /\.(sha256|sha512|asc|sig|txt)$/i.test(fileName)) continue
        const assetKey = inferAssetKeyFromFileName(fileName)
        if (!assetKey) continue

        const priority = getAssetFormatPriority(fileName)
        const prevPriority = seenRemotePriority.get(assetKey) ?? -1
        if (priority < prevPriority) continue
        seenRemotePriority.set(assetKey, priority)

        const downloadUrl = String(asset?.browser_download_url ?? asset?.url ?? '').trim()
        const remoteSha256 = normalizeSha256(asset?.digest ?? asset?.sha256)
        const localAsset =
          localRel?.assets?.[assetKey] ??
          (assetKey === 'darwin-universal'
            ? (localRel?.assets?.['darwin-arm64'] ?? localRel?.assets?.['darwin-x64'])
            : null) ??
          Object.values(localRel?.assets ?? {}).find(
            (a) => String(a?.fileName ?? '').toLowerCase() === fileName.toLowerCase(),
          )
        const pinnedSha256 = normalizeSha256(localAsset?.sha256)
        const hashMismatch = Boolean(pinnedSha256 && remoteSha256 && pinnedSha256 !== remoteSha256)

        const mergedAsset = {
          fileName,
          url: applyMirrorPrefix(downloadUrl, mirrorPrefix),
          originalUrl: downloadUrl,
          sha256: pinnedSha256 ?? remoteSha256,
          pinnedSha256,
          remoteSha256,
          upstreamDigest: remoteSha256,
          hashMismatch,
          sizeBytes: Number(asset?.size ?? 0) || null,
          ...(assetKey === 'darwin-universal' || localAsset?.universalMacos ? { universalMacos: true } : {}),
          ...(localAsset?.note ? { note: String(localAsset.note) } : {}),
        }

        assetsMap[assetKey] = mergedAsset

        // 若远端为通用 darwin-universal，同步刷新由本地种子展开的 universalMacos 别名键，避免残留不一致状态
        if (assetKey === 'darwin-universal') {
          for (const aliasKey of ['darwin-arm64', 'darwin-x64']) {
            const alias = assetsMap[aliasKey]
            if (alias && (alias.universalMacos || alias.fileName.toLowerCase() === fileName.toLowerCase())) {
              assetsMap[aliasKey] = { ...mergedAsset }
            }
          }
        }
      }

      mergedByMajor.set(majorVersion, {
        ...existingEntry,
        version,
        majorVersion,
        tag,
        publishedAt: raw.published_at ?? existingEntry.publishedAt,
        assets: assetsMap,
      })
    }

    const releases = [...mergedByMajor.values()].sort((a, b) => b.majorVersion - a.majorVersion)
    return {
      ...baseMeta,
      source: 'remote',
      offline: false,
      releases,
    }
  } catch (err) {
    return {
      ...baseMeta,
      source: 'offline_cache',
      offline: true,
      error: err instanceof Error ? err.message : String(err),
      releases: buildOfflineReleaseList(localManifest, mirrorPrefix),
    }
  } finally {
    if (timer) clearTimeout(timer)
    if (signal) signal.removeEventListener('abort', onAbort)
  }
}
