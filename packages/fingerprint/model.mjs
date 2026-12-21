/**
 * Spectra v2 指纹模型与 Mulberry32 确定性 PRNG 派生引擎。
 * 修复旧版 defaultPlatform 将 Linux 错判为 macOS 的缺陷，并保证所有硬件/渲染/屏幕字段内部自洽。
 */
import { randomBytes } from 'node:crypto'
import { HARDWARE_PROFILES } from './catalog.mjs'
import { acceptLanguagesForLanguage, defaultFingerprintLocale } from './locale.mjs'

export const PROFILE_COLORS = ['#5965e8', '#1d9a6c', '#d97706', '#d9506b', '#7c4dce', '#0784a8']
export const DEFAULT_START_URL = 'about:blank'

/**
 * Mulberry32 确定性伪随机数生成器（返回 [0, 1) 区间浮点数）。
 * @param {number} seed
 * @returns {() => number}
 */
export function createMulberry32(seed) {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/**
 * 从确定性 PRNG 选取数组元素。
 * @template T
 * @param {ArrayLike<T>} items
 * @param {() => number} rng
 * @returns {T}
 */
function pickSeeded(items, rng) {
  return items[Math.floor(rng() * items.length) % items.length]
}

/**
 * FNV-1a 32-bit 哈希，将任意字符串 ID 映射为确定性 uint32 种子。
 * @param {string} id
 * @returns {number}
 */
export function seedFromId(id) {
  let hash = 2166136261
  const text = String(id ?? '')
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index)
    hash = Math.imul(hash, 16777619)
  }
  return hash >>> 0
}

/**
 * 生成加密安全的 uint32 随机种子。
 * @returns {number}
 */
export function randomSeed() {
  return randomBytes(4).readUInt32BE(0)
}

/**
 * 将 Node / 浏览器平台标识规范化为 Spectra 三平台枚举：'windows' | 'macos' | 'linux'。
 * @param {string | undefined | null} rawPlatform
 * @returns {'windows' | 'macos' | 'linux'}
 */
export function normalizePlatform(rawPlatform) {
  const value = String(rawPlatform ?? '')
    .trim()
    .toLowerCase()
  if (value === 'win32' || value === 'windows' || value.startsWith('win')) return 'windows'
  if (value === 'darwin' || value === 'macos' || value === 'mac' || value.includes('mac')) return 'macos'
  if (
    value === 'linux' ||
    value === 'freebsd' ||
    value === 'openbsd' ||
    value === 'sunos' ||
    value.includes('linux')
  ) {
    return 'linux'
  }
  return 'linux'
}

/**
 * 获取当前宿主机的默认平台（修复旧版将 Linux 错判为 macOS 的 Bug）。
 * @param {string} [hostPlatform]
 * @returns {'windows' | 'macos' | 'linux'}
 */
export function defaultPlatform(hostPlatform) {
  if (hostPlatform) return normalizePlatform(hostPlatform)
  if (typeof process !== 'undefined' && process.platform) {
    return normalizePlatform(process.platform)
  }
  const ua = globalThis.navigator?.platform ?? globalThis.navigator?.userAgent ?? ''
  if (/Win/i.test(ua)) return 'windows'
  if (/Mac|Darwin/i.test(ua)) return 'macos'
  return 'linux'
}

/**
 * 按 ID 查找硬件模板。
 * @param {string | undefined} id
 */
export function hardwareProfile(id) {
  return HARDWARE_PROFILES.find((profile) => profile.id === id)
}

/**
 * 获取指定平台默认的推荐硬件模板 ID。
 * @param {'windows' | 'macos' | 'linux' | string} platform
 * @returns {string}
 */
export function defaultHardwareProfileId(platform) {
  const normalized = normalizePlatform(platform)
  if (normalized === 'windows') return 'windows-seeded-nvidia'
  if (normalized === 'macos') return 'macos-seeded-apple'
  return 'linux-seeded-mesa'
}

/**
 * 将硬件模板应用到指纹配置上，并在 seeded-curated 模式下使用 Mulberry32 派生高熵自洽硬件元组。
 * @param {Record<string, unknown>} config
 * @param {string} id
 * @param {{ refreshSeededGpu?: boolean }} [options]
 * @returns {Record<string, unknown>}
 */
export function applyHardwareProfile(config, id, options = {}) {
  const profile = hardwareProfile(id)
  if (!profile) {
    return {
      ...config,
      hardwareProfileId: id,
      gpuBucket: undefined,
      renderIdentityVersion: undefined,
    }
  }

  const seed = Number(config.seed ?? 0) >>> 0
  const rng = createMulberry32(seed ^ 0x9e3779b9)

  const refresh = Boolean(options.refreshSeededGpu)
  const isSeeded = profile.renderIdentityMode === 'seeded-curated'

  /** @type {{ bucket: number, model: string, vendor?: string, renderer?: string } | undefined} */
  let selectedGpu
  if (profile.gpuPool?.length) {
    const gpuPool =
      /** @type {readonly { bucket: number, model: string, vendor?: string, renderer?: string }[]} */ (
        profile.gpuPool
      )
    if (refresh || config.hardwareProfileId !== id || !Number.isInteger(config.gpuBucket)) {
      selectedGpu = pickSeeded(gpuPool, rng)
    } else {
      selectedGpu = gpuPool.find((g) => g.bucket === config.gpuBucket) ?? pickSeeded(gpuPool, rng)
    }
  }

  const gpuBucket =
    selectedGpu?.bucket ?? (profile.renderIdentityMode === 'fixed-template' ? profile.gpuBucket : undefined)

  const tier =
    isSeeded && profile.hardwareTierPool?.length
      ? pickSeeded(
          /** @type {readonly { hardwareConcurrency: number, physicalMemoryGb: number, browserDeviceMemoryGb: number }[]} */ (
            profile.hardwareTierPool
          ),
          rng,
        )
      : {
          hardwareConcurrency: profile.hardwareConcurrency,
          physicalMemoryGb: profile.physicalMemoryGb,
          browserDeviceMemoryGb: profile.browserDeviceMemoryGb,
        }

  const screen =
    isSeeded && profile.screenPool?.length
      ? pickSeeded(
          /** @type {readonly { screenWidth: number, screenHeight: number, availWidth: number, availHeight: number, devicePixelRatio: number }[]} */ (
            profile.screenPool
          ),
          rng,
        )
      : {
          screenWidth: profile.screenWidth,
          screenHeight: profile.screenHeight,
          availWidth: profile.availWidth,
          availHeight: profile.availHeight,
          devicePixelRatio: profile.devicePixelRatio,
        }

  const platformVersion =
    isSeeded && profile.platformVersionPool?.length
      ? pickSeeded(profile.platformVersionPool, rng)
      : profile.platformVersion

  return {
    ...config,
    hardwareProfileId: profile.id,
    osFamily: profile.osFamily,
    gpuBucket,
    gpuModel: selectedGpu?.model ?? profile.gpuModel,
    gpuVendor: selectedGpu?.vendor ?? profile.gpuVendor,
    gpuRenderer: selectedGpu?.renderer ?? profile.gpuRenderer,
    renderIdentityVersion: gpuBucket === undefined ? undefined : 4,
    platform: profile.platform,
    platformVersion,
    architecture: profile.architecture,
    bitness: profile.bitness,
    hardwareConcurrency: tier.hardwareConcurrency,
    physicalMemoryGb: tier.physicalMemoryGb,
    browserDeviceMemoryGb: tier.browserDeviceMemoryGb,
    deviceMemory: tier.browserDeviceMemoryGb,
    screenWidth: screen.screenWidth,
    screenHeight: screen.screenHeight,
    availWidth: screen.availWidth,
    availHeight: screen.availHeight,
    devicePixelRatio: screen.devicePixelRatio,
    colorDepth: 24,
  }
}

/**
 * 计算对齐到 K0 内核 gpuBucket 的有效 uint32 指纹种子。
 * @param {{ seed: number, hardwareProfileId?: string, gpuBucket?: number }} config
 * @returns {number}
 */
export function effectiveFingerprintSeed(config) {
  const seed = (Number(config.seed) || 0) >>> 0
  const profile = hardwareProfile(config.hardwareProfileId)
  if (!profile?.gpuBucketCount) return seed
  const bucket =
    profile.renderIdentityMode === 'fixed-template'
      ? profile.gpuBucket
      : Number.isInteger(config.gpuBucket)
        ? config.gpuBucket
        : undefined
  if (bucket === undefined) return seed
  const remainder = seed % profile.gpuBucketCount
  const candidate = seed - remainder + bucket
  return candidate <= 4294967295 ? candidate : candidate - profile.gpuBucketCount
}

export function refreshSeededGpuIdentity(config) {
  return applyHardwareProfile(config, config.hardwareProfileId, { refreshSeededGpu: true })
}

export function effectiveDisabledSpoofing(config) {
  const selected = new Set(Array.isArray(config?.disabledSpoofing) ? config.disabledSpoofing : [])
  const profile = hardwareProfile(config?.hardwareProfileId)
  if (profile?.hostMatched) {
    for (const surface of ['font', 'audio', 'canvas', 'clientrects', 'gpu']) {
      selected.add(surface)
    }
  }
  return [...selected]
}

export function hardwareProfileSummary(id) {
  if (id === 'legacy-custom') return '旧版自定义硬件配置'
  const profile = hardwareProfile(id)
  if (!profile) return '未知硬件模板'
  if (profile.hostMatched) {
    return `本机 CPU · 本机内存 · 本机 GPU · ${profile.screenWidth}×${profile.screenHeight}`
  }
  return `${profile.hardwareConcurrency} 核 · ${profile.physicalMemoryGb}GB (DM ${profile.browserDeviceMemoryGb}GB) · ${profile.gpuModel} · ${profile.screenWidth}×${profile.screenHeight}`
}

export function majorVersion(version) {
  const match = String(version ?? '')
    .trim()
    .match(/^(\d+)/)
  return match ? Number(match[1]) : undefined
}

export function resolveFingerprintBrandVersion(brandVersion, engine) {
  if (engine?.fingerprintKernel && engine?.version) return String(engine.version).trim()
  return String(brandVersion ?? '').trim()
}

export function assertFingerprintKernelCompatibility(profile, engine) {
  const fp = profile?.fingerprint ?? profile
  const requestedBrand = String(fp?.brandVersion ?? '').trim()
  const requestedMajor = majorVersion(requestedBrand)
  const engineMajor = majorVersion(engine?.version)
  if (
    requestedBrand &&
    engine?.fingerprintKernel &&
    requestedMajor !== undefined &&
    engineMajor !== undefined &&
    requestedMajor !== engineMajor
  ) {
    throw new Error(`品牌版本 ${requestedBrand} 与指纹内核 ${engine.version} 的主版本不一致，请留空自动匹配`)
  }
  if (!engine?.fingerprintKernel || !engine?.version) return
  if (effectiveDisabledSpoofing(fp).length && engineMajor !== undefined && engineMajor < 144) {
    throw new Error(`选择性关闭指纹伪装需要 Fingerprint Chromium 144 或更高版本，当前为 ${engine.version}`)
  }
}

/**
 * 使用确定性 Mulberry32 PRNG 从 seed 派生完整、内部自洽的指纹档案。
 * @param {{
 *   seed?: number | string,
 *   hostPlatform?: string,
 *   hardwareProfileId?: string,
 *   overrides?: Record<string, unknown>,
 * }} [params]
 */
export function createFingerprintProfile({
  seed = randomSeed(),
  hostPlatform,
  hardwareProfileId,
  overrides = {},
} = {}) {
  const numericSeed = typeof seed === 'string' ? seedFromId(seed) : Number(seed) >>> 0
  const platform = defaultPlatform(hostPlatform)
  const locale = defaultFingerprintLocale()
  const resolvedProfileId = hardwareProfileId ?? defaultHardwareProfileId(platform)

  const noiseRng = createMulberry32(numericSeed ^ 0xa5a5a5a5)
  const canvasNoiseSeed = Math.floor(noiseRng() * 0xffffffff) >>> 0
  const audioNoiseSeed = Math.floor(noiseRng() * 0xffffffff) >>> 0
  const webglNoiseSeed = Math.floor(noiseRng() * 0xffffffff) >>> 0

  const base = {
    seed: numericSeed,
    hardwareProfileId: resolvedProfileId,
    platform,
    platformVersion: platform === 'windows' ? '15.0.0' : platform === 'macos' ? '15.1.0' : '6.8.0',
    brand: 'Chrome',
    brandVersion: '',
    hardwareConcurrency: 8,
    physicalMemoryGb: 16,
    browserDeviceMemoryGb: 8,
    deviceMemory: 8,
    language: locale.language,
    acceptLanguages: locale.acceptLanguages,
    timezone: locale.timezone,
    webrtcPolicy: 'proxy_only',
    networkIdentityMode: 'proxy',
    proxyExitPolicy: 'block',
    screenWidth: platform === 'macos' ? 1440 : 1920,
    screenHeight: platform === 'macos' ? 900 : 1080,
    availWidth: platform === 'macos' ? 1440 : 1920,
    availHeight: platform === 'macos' ? 875 : 1040,
    devicePixelRatio: platform === 'macos' ? 2 : 1,
    colorDepth: 24,
    canvasNoiseSeed,
    audioNoiseSeed,
    webglNoiseSeed,
    disabledSpoofing: [],
  }

  const applied = applyHardwareProfile(base, resolvedProfileId, { refreshSeededGpu: true })
  const merged = { ...applied, ...overrides }

  if (overrides.language && !overrides.acceptLanguages) {
    merged.acceptLanguages = acceptLanguagesForLanguage(String(overrides.language))
  }
  if (overrides.deviceMemory !== undefined && overrides.browserDeviceMemoryGb === undefined) {
    merged.browserDeviceMemoryGb = overrides.deviceMemory
  } else if (overrides.browserDeviceMemoryGb !== undefined && overrides.deviceMemory === undefined) {
    merged.deviceMemory = overrides.browserDeviceMemoryGb
  }

  return merged
}

export function defaultFingerprint(seed = randomSeed(), hostPlatform) {
  return createFingerprintProfile({ seed, hostPlatform })
}

export function defaultProfileWindow() {
  return { mode: 'auto', x: 0, y: 0, width: 1200, height: 800 }
}

export function defaultProfileDraft(index = 1, hostPlatform) {
  return {
    name: `环境 ${index}`,
    note: '',
    group: '',
    tags: [],
    extensionIds: [],
    color: PROFILE_COLORS[(index - 1) % PROFILE_COLORS.length],
    startUrls: [DEFAULT_START_URL],
    kernelVersion: '',
    window: defaultProfileWindow(),
    proxy: {
      protocol: 'direct',
      host: '',
      port: '',
      username: '',
      password: '',
    },
    fingerprint: defaultFingerprint(randomSeed(), hostPlatform),
  }
}

export function hardwareProfileOptions(platform = defaultPlatform()) {
  const normalized = normalizePlatform(platform)
  return HARDWARE_PROFILES.filter((profile) => profile.platform === normalized).map((profile) => ({
    id: profile.id,
    label: profile.label,
    description: profile.description,
    summary: hardwareProfileSummary(profile.id),
    hostMatched: profile.hostMatched === true,
    osFamily: profile.osFamily,
    platformVersion: profile.platformVersion,
    renderIdentityMode: profile.renderIdentityMode,
    hardwareConcurrency: profile.hardwareConcurrency,
    physicalMemoryGb: profile.physicalMemoryGb,
    browserDeviceMemoryGb: profile.browserDeviceMemoryGb,
    screenWidth: profile.screenWidth,
    screenHeight: profile.screenHeight,
    availHeight: profile.availHeight,
    devicePixelRatio: profile.devicePixelRatio,
    gpuModel: profile.gpuModel,
    gpuVendor: profile.gpuVendor,
    gpuRenderer: profile.gpuRenderer,
  }))
}

export function withLanguage(fingerprint, language) {
  return { ...fingerprint, language, acceptLanguages: acceptLanguagesForLanguage(language) }
}
