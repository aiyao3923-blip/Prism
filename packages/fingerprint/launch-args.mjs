/**
 * Spectra v2 启动参数构建器与 WebRTC Preferences 补丁生成器。
 * - 单条去重合并 --disable-features 与 --disable-blink-features（防止后项覆盖前项）。
 * - 严禁输出通配远程调试来源开关（wildcard remote-allow-origins）或任何历史遗留品牌开关。
 * - 代理模式完整封堵 DNS / DoH / mDNS / QUIC / Prefetch / Pings 泄露。
 * - 严格区分 K0（Fingerprint Chromium 私有开关）与 K1（标准 Chromium 兜底，禁输未知 --fingerprint* 开关）。
 */
import {
  DEFAULT_START_URL,
  effectiveDisabledSpoofing,
  effectiveFingerprintSeed,
  hardwareProfile,
  resolveFingerprintBrandVersion,
} from './model.mjs'
import { effectiveNetworkIdentity } from './proxy-probe.mjs'

const FORBIDDEN_LEGACY_FLAG_RE = /^--prism-/i
const REMOTE_ALLOW_ORIGINS_RE = /^--remote-allow-origins=(.*)$/i
const K0_ONLY_FLAG_RE = /^--(?:fingerprint(?:-[a-z0-9-]+)?|disable-spoofing)(?:=|$)/i

function stripControlChars(text) {
  let out = ''
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i)
    out += code <= 0x1f || code === 0x7f ? ' ' : text[i]
  }
  return out
}

/**
 * 格式化浏览器窗口标题。
 * @param {{ name?: string, serialNumber?: number | string }} profile
 * @returns {string}
 */
export function profileWindowName(profile) {
  const rawName = String(profile?.name ?? '')
  const name = stripControlChars(rawName).replace(/\s+/g, ' ').trim().slice(0, 60) || 'Spectra 环境'
  const serial = profile?.serialNumber
  return serial !== undefined && serial !== '' ? `[${serial}] ${name}` : name
}

/**
 * 生成写入 Default/Preferences 的 WebRTC 策略补丁对象。
 * @param {'proxy_only' | 'public_only' | 'disabled' | 'default' | string} [policy='proxy_only']
 */
export function buildWebRtcPreferencesPatch(policy = 'proxy_only') {
  if (policy === 'proxy_only') {
    return {
      webrtc: {
        ip_handling_policy: 'disable_non_proxied_udp',
        multiple_routes_enabled: false,
        nonproxied_udp_enabled: false,
      },
    }
  }
  if (policy === 'public_only') {
    return {
      webrtc: {
        ip_handling_policy: 'default_public_interface_only',
        multiple_routes_enabled: false,
        nonproxied_udp_enabled: true,
      },
    }
  }
  if (policy === 'disabled') {
    return {
      webrtc: {
        ip_handling_policy: 'disable_non_proxied_udp',
        multiple_routes_enabled: false,
        nonproxied_udp_enabled: false,
        udp_port_range: '0-0',
      },
    }
  }
  return {
    webrtc: {
      ip_handling_policy: 'default',
      multiple_routes_enabled: true,
      nonproxied_udp_enabled: true,
    },
  }
}

function addCommaValues(targetSet, rawValue) {
  for (const part of String(rawValue ?? '').split(',')) {
    const trimmed = part.trim()
    if (trimmed) targetSet.add(trimmed)
  }
}

function isForbiddenArg(arg, isK1) {
  if (FORBIDDEN_LEGACY_FLAG_RE.test(arg)) return true
  const rao = arg.match(REMOTE_ALLOW_ORIGINS_RE)
  if (rao && rao[1].trim() === '*') return true
  if (isK1 && K0_ONLY_FLAG_RE.test(arg)) return true
  return false
}

/**
 * 构建双轨防泄露 Chromium 启动参数数组。
 * 支持 v2 单参数对象 buildLaunchArgs({ profile, userDataDir, proxyUrl, ... })，
 * 同时兼容历史两参签名 buildLaunchArgs(profile, options)。
 *
 * @param {Record<string, unknown>} paramsOrProfile
 * @param {Record<string, unknown>} [legacyOptions]
 * @returns {string[]}
 */
export function buildLaunchArgs(paramsOrProfile, legacyOptions) {
  const isLegacyCall =
    legacyOptions !== undefined ||
    (paramsOrProfile &&
      typeof paramsOrProfile === 'object' &&
      !('profile' in paramsOrProfile) &&
      'fingerprint' in paramsOrProfile)

  const opts = isLegacyCall ? { ...(legacyOptions ?? {}), profile: paramsOrProfile } : (paramsOrProfile ?? {})

  const profile = /** @type {Record<string, unknown>} */ (opts.profile ?? {})
  const fp = /** @type {Record<string, unknown>} */ (profile.fingerprint ?? {})
  const windowCfg = /** @type {Record<string, unknown>} */ (profile.window ?? { mode: 'auto' })

  const kernelTrack =
    opts.kernelTrack !== undefined
      ? String(opts.kernelTrack).toUpperCase()
      : opts.fingerprintKernel === false
        ? 'K1'
        : 'K0'
  const isK0 = kernelTrack === 'K0'
  const isK1 = !isK0

  const hardware = hardwareProfile(
    typeof fp.hardwareProfileId === 'string' ? fp.hardwareProfileId : undefined,
  )
  const hardwareConcurrency =
    hardware?.hostMatched && opts.hostHardwareConcurrency
      ? opts.hostHardwareConcurrency
      : (fp.hardwareConcurrency ?? hardware?.hardwareConcurrency ?? 8)
  const platformVersion =
    hardware?.hostMatched && opts.hostPlatformVersion
      ? opts.hostPlatformVersion
      : (fp.platformVersion ?? hardware?.platformVersion ?? '')

  const seed = effectiveFingerprintSeed(
    /** @type {{ seed: number, hardwareProfileId?: string, gpuBucket?: number }} */ (fp),
  )
  const disabledSpoofing = effectiveDisabledSpoofing(fp)

  const effectiveEngineVersion =
    opts.engineVersion ?? (opts.kernelMajor !== undefined ? `${opts.kernelMajor}.0.0.0` : undefined)
  const brandVersion = resolveFingerprintBrandVersion(fp.brandVersion, {
    fingerprintKernel: isK0,
    version: effectiveEngineVersion,
  })

  const netId = /** @type {{
    language: string,
    acceptLanguages: string,
    timezone: string,
    latitude?: number,
    longitude?: number,
    accuracyMeters?: number,
  }} */ (
    opts.networkIdentity ??
      effectiveNetworkIdentity(
        fp,
        /** @type {Record<string, unknown> | null | undefined} */ (opts.proxyIdentity),
        {
          allowGeoConflict: Boolean(opts.allowGeoConflict),
        },
      )
  )

  const disableFeatures = new Set()
  const disableBlinkFeatures = new Set(['AutomationControlled'])

  const args = []
  if (opts.userDataDir) {
    args.push(`--user-data-dir=${opts.userDataDir}`)
  }

  // K0 轨道输出完整 --fingerprint* 开关；K1 轨道严禁输出未知 --fingerprint* 参数
  if (isK0) {
    args.push(
      `--fingerprint=${seed}`,
      `--fingerprint-platform=${fp.platform ?? 'windows'}`,
      `--fingerprint-brand=${fp.brand ?? 'Chrome'}`,
      `--fingerprint-hardware-concurrency=${hardwareConcurrency}`,
      `--fingerprint-screen-width=${fp.screenWidth ?? 1920}`,
      `--fingerprint-screen-height=${fp.screenHeight ?? 1080}`,
      `--fingerprint-language=${netId.language}`,
    )
    if (platformVersion) args.push(`--fingerprint-platform-version=${platformVersion}`)
    if (brandVersion) args.push(`--fingerprint-brand-version=${brandVersion}`)
    if (fp.renderIdentityVersion !== undefined) {
      args.push(`--fingerprint-render-identity=v${fp.renderIdentityVersion}`)
    }
    if (netId.latitude !== undefined && netId.longitude !== undefined) {
      args.push(
        `--fingerprint-location=${netId.latitude},${netId.longitude},${netId.accuracyMeters ?? 25_000}`,
      )
    }
    if (disabledSpoofing.length > 0) {
      args.push(`--disable-spoofing=${disabledSpoofing.join(',')}`)
    }
    args.push(`--timezone=${netId.timezone}`)
  }

  // 通用语言与窗口参数（绝不输出任何历史遗留品牌开关）
  const winWidth = windowCfg.mode === 'custom' ? windowCfg.width : (fp.screenWidth ?? 1920)
  const winHeight = windowCfg.mode === 'custom' ? windowCfg.height : (fp.screenHeight ?? 1080)

  args.push(
    `--lang=${netId.language}`,
    `--accept-lang=${netId.acceptLanguages}`,
    `--window-size=${winWidth},${winHeight}`,
    `--window-name=${profileWindowName(profile)}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-mode',
    '--disable-background-networking',
    '--disable-component-update',
  )

  if (windowCfg.mode === 'custom' && windowCfg.x !== undefined && windowCfg.y !== undefined) {
    args.push(`--window-position=${windowCfg.x},${windowCfg.y}`)
  }

  // WebRTC 标准策略开关
  const webrtcPolicy = String(fp.webrtcPolicy ?? 'proxy_only')
  if (webrtcPolicy === 'proxy_only' || webrtcPolicy === 'disabled') {
    args.push('--force-webrtc-ip-handling-policy=disable_non_proxied_udp')
    args.push('--disable-non-proxied-udp')
  } else if (webrtcPolicy === 'public_only') {
    args.push('--force-webrtc-ip-handling-policy=default_public_interface_only')
  }

  // 代理防泄露矩阵：DNS / DoH / mDNS / QUIC / Prefetch / Pings 全封堵
  if (opts.proxyUrl) {
    disableFeatures.add('AsyncDns')
    disableFeatures.add('DnsOverHttps')
    disableFeatures.add('WebRtcHideLocalIpsWithMdns')
    args.push(
      `--proxy-server=${opts.proxyUrl}`,
      '--proxy-bypass-list=<-loopback>',
      '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost',
      '--disable-quic',
      '--dns-prefetch-disable',
      '--no-pings',
    )
  }

  if (opts.remoteDebuggingPort) {
    args.push(`--remote-debugging-port=${opts.remoteDebuggingPort}`)
  }

  // 扩展加载矩阵：K1 + enableCdpExtensionLoading 使用 CDP Extensions.loadUnpacked
  const extensionPaths = Array.isArray(opts.extensionPaths)
    ? opts.extensionPaths.map((p) => String(p).trim()).filter(Boolean)
    : []

  if (isK1 && opts.enableCdpExtensionLoading === true) {
    args.push('--enable-unsafe-extension-debugging')
  } else if (extensionPaths.length > 0) {
    args.push(`--load-extension=${extensionPaths.join(',')}`)
  }

  // 合并去重 extraArgs 中的 --disable-features / --disable-blink-features，并剥离禁止开关
  const filteredExtra = []
  const rawExtra = Array.isArray(opts.extraArgs) ? opts.extraArgs : []
  for (const item of rawExtra) {
    const arg = String(item ?? '').trim()
    if (!arg) continue
    if (arg.startsWith('--disable-features=')) {
      addCommaValues(disableFeatures, arg.slice('--disable-features='.length))
      continue
    }
    if (arg.startsWith('--disable-blink-features=')) {
      addCommaValues(disableBlinkFeatures, arg.slice('--disable-blink-features='.length))
      continue
    }
    if (isForbiddenArg(arg, isK1)) continue
    filteredExtra.push(arg)
  }

  if (disableFeatures.size > 0) {
    args.push(`--disable-features=${[...disableFeatures].join(',')}`)
  }
  if (disableBlinkFeatures.size > 0) {
    args.push(`--disable-blink-features=${[...disableBlinkFeatures].join(',')}`)
  }

  args.push(...filteredExtra)

  const startUrls = Array.isArray(profile.startUrls)
    ? profile.startUrls.map((u) => String(u ?? '').trim()).filter(Boolean)
    : []
  args.push(...(startUrls.length > 0 ? startUrls : [DEFAULT_START_URL]))

  return args
}
