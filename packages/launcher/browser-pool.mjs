// Spectra v2 浏览器池管理器：
// - 两级信号量背压（全局 maxConcurrentBrowsers + 单 Profile 启动互斥锁防双击双开）
// - 指纹一致性校验 + 代理桥与地理冲突拦截 + K0/K1 差异化启动参数（禁用不安全远程调试通配源）
// - WebRTC Preferences 落盘 + spawn 即刻绑定 error/exit（修复 N1，绝不傻等 30s）
// - 隐身 CDP 附着（零 Runtime.enable，严格使用 targetId）+ K1 Emulation/首帧脚本 + CDP 扩展加载
// - 关闭闭环（进程树强清 + CDP/代理桥回收）与 purgeProfileDataDir 磁盘清理闭环（修复 N4）。
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join, resolve, sep } from 'node:path'
import { CdpConnection } from '../core/cdp/index.mjs'
import { ConflictError, NotFoundError, ServiceUnavailableError, ValidationError } from '../core/errors.mjs'
import { atomicWriteJson } from '../core/paths.mjs'
import { resolveExtensionLoadStrategy } from '../extensions/manager.mjs'
import {
  buildK1CdpOverrides,
  buildK1StealthScript,
  buildLaunchArgs,
  buildWebRtcPreferencesPatch,
  effectiveNetworkIdentity,
  geoConflictLaunchQuestion,
  openProxyBridge,
  proxyLaunchError,
  validateFingerprintConsistency as validateFingerprintConsistencyCore,
} from '../fingerprint/index.mjs'
import { terminateProcessTree } from './process-tree.mjs'

const SAFE_PROFILE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/

/**
 * 校验 profileId 合法性，严格阻断路径穿越（.. / \ NUL）。
 * @param {unknown} profileId
 * @returns {string}
 */
export function assertSafeProfileId(profileId) {
  if (typeof profileId !== 'string') {
    throw new ValidationError('profileId 必须是字符串', {
      details: { reasonCode: 'INVALID_PROFILE_ID' },
    })
  }
  const trimmed = profileId.trim()
  if (
    !trimmed ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('\0') ||
    !SAFE_PROFILE_ID_RE.test(trimmed)
  ) {
    throw new ValidationError(`非法的 profileId（疑似路径穿越）: ${trimmed}`, {
      details: { reasonCode: 'INVALID_PROFILE_ID' },
    })
  }
  return trimmed
}

/**
 * 将统一一致性校验器错误码映射为 browser-pool 对外兼容的 reasonCode。
 * @param {string} code
 * @returns {string}
 */
function mapConsistencyReasonCode(code) {
  if (code === 'WIN11_PLATFORM_VERSION_INVALID') return 'INVALID_WIN11_PLATFORM_VERSION'
  if (
    code === 'BRAND_VERSION_MISMATCH' ||
    code === 'K0_DISABLED_SPOOFING_UNSUPPORTED' ||
    code === 'INVALID_BRAND_VERSION'
  ) {
    return 'FINGERPRINT_KERNEL_MISMATCH'
  }
  return code
}

/**
 * 校验环境指纹配置与目标内核及宿主操作系统的一致性（直接复用 packages/fingerprint/consistency.mjs）。
 * - 检查品牌版本与 K0 内核主版本兼容性
 * - 检查 Win11 Client Hints platformVersion >= 13.0.0（兼容 osFamily:'win11' / osVersion:'win11' / hardwareProfileId）
 * - 检查 deviceMemory 合法档位（0.25/0.5/1/2/4/8）与 hardwareConcurrency 范围
 * - 统一平台归一化（如 win32 -> windows）并默认阻断跨 OS 伪装（除非显式传入 allowCrossOs: true）
 * @param {Record<string, any>} profile
 * @param {Record<string, any>} kernelInfo
 * @param {{ allowCrossOs?: boolean, platform?: string }} [options]
 */
export function validateFingerprintConsistency(
  profile,
  kernelInfo,
  { allowCrossOs = false, platform = process.platform } = {},
) {
  const fp = profile?.fingerprint
  if (!fp || typeof fp !== 'object') {
    return { ok: true, warnings: [] }
  }

  const isK0 = kernelInfo?.track === 'K0' || kernelInfo?.kind === 'fingerprint'
  const normalizedInput = {
    ...fp,
    ...(fp.osFamily === undefined && String(fp.osVersion ?? '').toLowerCase() === 'win11'
      ? { osFamily: 'win11' }
      : {}),
  }

  const result = validateFingerprintConsistencyCore({
    fingerprint: normalizedInput,
    kernel: {
      version: typeof kernelInfo?.version === 'string' ? kernelInfo.version : undefined,
      major:
        typeof kernelInfo?.major === 'number'
          ? kernelInfo.major
          : typeof kernelInfo?.majorVersion === 'number'
            ? kernelInfo.majorVersion
            : undefined,
      track: isK0 ? 'K0' : 'K1',
      fingerprintKernel: isK0,
    },
    hostPlatform: platform,
    unsafeAllowCrossOs: Boolean(allowCrossOs || fp.allowCrossOs === true || fp.unsafeAllowCrossOs === true),
  })

  if (!result.ok) {
    const primaryError = result.errors[0]
    const reasonCode = mapConsistencyReasonCode(primaryError?.code ?? 'FINGERPRINT_CONSISTENCY_ERROR')
    throw new ValidationError(primaryError?.message ?? '指纹一致性校验失败', {
      details: {
        reasonCode,
        code: primaryError?.code ?? reasonCode,
        field: primaryError?.field ?? null,
        errors: result.errors,
      },
    })
  }

  const warnings = result.warnings.map((w) =>
    w.code === 'K1_NON_STEALTH_FALLBACK' ? 'k1_fallback_non_stealth' : w.code.toLowerCase(),
  )

  return { ok: true, warnings, normalized: result.normalized }
}

/**
 * 在浏览器启动前将 WebRTC 防泄露策略原子写入 `<userDataDir>/Default/Preferences`。
 * 复用 packages/fingerprint/launch-args.mjs 中的 buildWebRtcPreferencesPatch。
 * @param {string} userDataDir
 * @param {string} [webrtcPolicy]
 */
export function writeWebRtcPreferences(userDataDir, webrtcPolicy = 'proxy_only') {
  const defaultDir = join(userDataDir, 'Default')
  const prefsPath = join(defaultDir, 'Preferences')
  mkdirSync(defaultDir, { recursive: true })

  let prefs = {}
  if (existsSync(prefsPath)) {
    try {
      const parsed = JSON.parse(readFileSync(prefsPath, 'utf8'))
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        prefs = parsed
      }
    } catch {
      prefs = {}
    }
  }

  const policy = String(webrtcPolicy || 'proxy_only')
  const patch = buildWebRtcPreferencesPatch(policy)

  const updated = {
    ...prefs,
    webrtc: {
      ...(prefs.webrtc && typeof prefs.webrtc === 'object' ? prefs.webrtc : {}),
      ...patch.webrtc,
    },
  }

  atomicWriteJson(prefsPath, updated)
  return { prefsPath, policy, ipHandlingPolicy: patch.webrtc.ip_handling_policy }
}

/**
 * 为 K1 非隐身兜底内核生成首帧注入脚本（通过 Page.addScriptToEvaluateOnNewDocument 注入，零 Runtime.enable）。
 * 直接复用 packages/fingerprint/k1-stealth-script.mjs 的 buildK1StealthScript 完整隐身补丁，并叠加语言配置。
 * @param {Record<string, any>} profile
 * @param {Record<string, any>} networkIdentity
 * @returns {string}
 */
export function buildK1InjectionScript(profile, networkIdentity = {}) {
  const fp = profile?.fingerprint ?? {}
  const stealthCore = buildK1StealthScript(fp)
  const language = networkIdentity.language || fp.language
  const languages = String(networkIdentity.acceptLanguages || fp.acceptLanguages || language || '')
    .split(',')
    .map((s) => s.split(';')[0].trim())
    .filter(Boolean)

  if (!language && languages.length === 0) {
    return stealthCore
  }

  const localePayload = {
    language: language || undefined,
    languages,
  }

  const localePatch = `(() => {
  'use strict';
  const langCfg = ${JSON.stringify(localePayload)};
  const proto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(globalThis.navigator || {});
  if (!proto) return;
  const defineProp = (prop, value) => {
    try {
      Object.defineProperty(proto, prop, { get: () => value, configurable: true, enumerable: true });
    } catch {}
  };
  if (langCfg.language) defineProp('language', langCfg.language);
  if (Array.isArray(langCfg.languages) && langCfg.languages.length > 0) {
    defineProp('languages', Object.freeze(langCfg.languages));
  }
})();`

  return `${stealthCore}\n${localePatch}`
}

/**
 * 构建 Spectra v2 启动参数（直接复用 packages/fingerprint/launch-args.mjs 的 buildLaunchArgs）。
 * - 严格区分 K0/K1；绝不包含不安全远程调试通配源或历史品牌开关
 * - 强制合并去重 --disable-features（含 AsyncDns,DnsOverHttps,WebRtcHideLocalIpsWithMdns）与 --disable-blink-features=AutomationControlled
 * @param {Record<string, any>} profile
 * @param {{
 *   userDataDir: string,
 *   kernel: Record<string, any>,
 *   proxyUrl?: string | null,
 *   proxyIdentity?: Record<string, any> | null,
 *   allowGeoConflict?: boolean,
 *   extensionPaths?: string[],
 *   extensionLoadMode?: 'cli' | 'cdp' | 'unsupported',
 *   headless?: boolean,
 *   initialUrls?: string[],
 *   extraArgs?: string[],
 * }} options
 * @returns {string[]}
 */
export function buildSpectraLaunchArgs(
  profile,
  {
    userDataDir,
    kernel,
    proxyUrl = null,
    proxyIdentity = null,
    allowGeoConflict = false,
    extensionPaths = [],
    extensionLoadMode = 'cli',
    headless = false,
    initialUrls = ['about:blank'],
    extraArgs = [],
  },
) {
  const isK0 = kernel?.track === 'K0' || kernel?.kind === 'fingerprint'
  const effectiveInitialUrls =
    Array.isArray(initialUrls) && initialUrls.length > 0 ? initialUrls : ['about:blank']

  const effectiveExtensionPaths =
    extensionLoadMode === 'unsupported' || !Array.isArray(extensionPaths) ? [] : extensionPaths
  const enableCdpExtensionLoading = extensionLoadMode === 'cdp' && effectiveExtensionPaths.length > 0

  const mergedExtraArgs = [
    '--remote-debugging-port=0',
    '--remote-debugging-address=127.0.0.1',
    '--disable-features=AsyncDns,DnsOverHttps,WebRtcHideLocalIpsWithMdns',
    ...(headless ? ['--headless=new'] : []),
    ...(isK0 && enableCdpExtensionLoading ? ['--enable-unsafe-extension-debugging'] : []),
    ...(Array.isArray(extraArgs) ? extraArgs : []),
  ]

  return buildLaunchArgs({
    profile: {
      ...(profile ?? {}),
      startUrls: effectiveInitialUrls,
    },
    userDataDir,
    proxyUrl: proxyUrl || undefined,
    proxyIdentity,
    allowGeoConflict,
    kernelTrack: isK0 ? 'K0' : 'K1',
    fingerprintKernel: isK0,
    engineVersion: typeof kernel?.version === 'string' ? kernel.version : undefined,
    kernelMajor:
      typeof kernel?.majorVersion === 'number'
        ? kernel.majorVersion
        : typeof kernel?.major === 'number'
          ? kernel.major
          : undefined,
    extensionPaths: isK0 && enableCdpExtensionLoading ? [] : effectiveExtensionPaths,
    enableCdpExtensionLoading,
    extraArgs: mergedExtraArgs,
  })
}

/**
 * 轮询等待 DevToolsActivePort 落盘，同时与子进程早退/错误竞态（彻底修复 N1）。
 * @param {string} portFile
 * @param {{ timeoutMs: number, earlyFailPromise: Promise<never>, pollMs?: number }} options
 * @returns {Promise<{ port: number, wsPath: string }>}
 */
async function waitForDevToolsActivePort(portFile, { timeoutMs, earlyFailPromise, pollMs = 50 }) {
  let cancelled = false
  /** @type {ReturnType<typeof setTimeout> | null} */
  let sleepTimer = null
  let wakeSleep = null

  const cancelPoll = () => {
    cancelled = true
    if (sleepTimer !== null) {
      clearTimeout(sleepTimer)
      sleepTimer = null
    }
    if (wakeSleep) {
      const fn = wakeSleep
      wakeSleep = null
      fn()
    }
  }

  const pollPromise = (async () => {
    const deadline = Date.now() + timeoutMs
    while (!cancelled && Date.now() < deadline) {
      if (existsSync(portFile)) {
        try {
          const raw = readFileSync(portFile, 'utf8').trim()
          const lines = raw
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean)
          if (lines.length >= 2) {
            const port = Number(lines[0])
            const wsPath = lines[1]
            if (Number.isInteger(port) && port > 0 && wsPath.startsWith('/')) {
              return { port, wsPath }
            }
          }
        } catch {
          // 文件可能仍在写入中，下一拍重试
        }
      }
      if (cancelled) break
      await new Promise((r) => {
        wakeSleep = r
        sleepTimer = setTimeout(() => {
          sleepTimer = null
          wakeSleep = null
          r(undefined)
        }, pollMs)
      })
    }
    throw new ServiceUnavailableError(`Chromium 未在 ${timeoutMs}ms 内暴露 DevToolsActivePort`, {
      details: { reasonCode: 'DEVTOOLS_PORT_TIMEOUT', timeoutMs },
    })
  })()

  try {
    return await Promise.race([pollPromise, earlyFailPromise])
  } finally {
    cancelPoll()
  }
}

/**
 * 默认隐身 CDP 附着实现（使用 Node 22+ 原生 globalThis.WebSocket，严禁调用 Runtime.enable）。
 * @param {string} wsUrl
 */
export async function attachStealthCdp(wsUrl) {
  return CdpConnection.attach(wsUrl, { webSocketImpl: globalThis.WebSocket })
}

/**
 * 规范化 profile.proxy 结构（兼容 SQLite 仓库的 `type` 字段与旧模型的 `protocol` 字段）。
 * @param {Record<string, any>} profile
 * @param {{ username?: string, password?: string } | null} [credentials]
 */
function normalizeProfileProxy(profile, credentials = null) {
  const raw = profile?.proxy
  if (!raw || typeof raw !== 'object') return null
  const protocol = String(raw.protocol ?? raw.type ?? 'direct').toLowerCase()
  const host = String(raw.host ?? '').trim()
  const port = Number(raw.port ?? 0)
  if (protocol === 'direct' || !host || !Number.isInteger(port) || port <= 0) {
    return null
  }
  return {
    protocol,
    host,
    port,
    username: credentials?.username ?? String(raw.username ?? ''),
    password: credentials?.password ?? String(raw.password ?? ''),
  }
}

/**
 * 创建 Spectra v2 浏览器池管理器。
 * @param {{
 *   vaultDir: string,
 *   runtimeDir?: string,
 *   profilesRepo?: any,
 *   kernelManager: any,
 *   extensionManager?: any,
 *   eventBus?: any,
 *   maxConcurrentBrowsers?: number,
 *   portTimeoutMs?: number,
 *   graceMs?: number,
 *   platform?: string,
 *   spawnImpl?: typeof spawn,
 *   attachCdpImpl?: (wsUrl: string, meta?: any) => Promise<any>,
 *   probeProxyImpl?: (opts?: { proxyUrl?: string, proxy?: any, profile?: any }) => Promise<any>,
 *   openProxyBridgeImpl?: typeof openProxyBridge,
 * }} options
 */
export function createBrowserPool({
  vaultDir,
  runtimeDir = undefined,
  profilesRepo = null,
  kernelManager,
  extensionManager = null,
  eventBus = null,
  maxConcurrentBrowsers = 16,
  portTimeoutMs = 30_000,
  graceMs = 5_000,
  platform = process.platform,
  spawnImpl = spawn,
  attachCdpImpl = attachStealthCdp,
  probeProxyImpl = null,
  openProxyBridgeImpl = openProxyBridge,
}) {
  if (!vaultDir || typeof vaultDir !== 'string') {
    throw new ValidationError('createBrowserPool 需要有效的 vaultDir')
  }
  if (!kernelManager) {
    throw new ValidationError('createBrowserPool 需要有效的 kernelManager')
  }

  const resolvedVaultDir = resolve(vaultDir)
  const profilesRuntimeDir = runtimeDir
    ? resolve(runtimeDir, 'profiles')
    : join(resolvedVaultDir, 'runtime', 'profiles')
  const maxBrowsers = Math.max(1, Number(maxConcurrentBrowsers) || 16)

  /** @type {Map<string, any>} */
  const running = new Map()
  /** @type {Map<string, Promise<any>>} */
  const inFlightLaunches = new Map()
  let reservedSlots = 0

  /**
   * 构造只读状态快照（严禁暴露凭据）。
   * @param {string} profileId
   */
  function status(profileId) {
    const entry = running.get(profileId)
    if (!entry) {
      return {
        profileId,
        state: inFlightLaunches.has(profileId) ? 'starting' : 'stopped',
      }
    }
    return {
      profileId,
      state: entry.state,
      pid: entry.pid,
      port: entry.port,
      wsUrl: entry.wsUrl,
      kernelId: entry.kernel?.id ?? null,
      kernelTrack: entry.kernel?.track ?? null,
      stealthLevel: entry.kernel?.stealthLevel ?? null,
      extensionLoadMode: entry.extensionLoadMode,
      loadedExtensions: entry.loadedExtensions,
      targetId: entry.pageTargetId,
      sessionId: entry.sessionId,
      userDataDir: entry.userDataDir,
      startedAt: entry.startedAt,
    }
  }

  /**
   * 检测环境的代理连通性与出口身份（供 launch 前置检测与 API `/proxy-check` 复用）。
   * @param {string} profileId
   * @param {{ profile?: Record<string, any>, allowGeoConflict?: boolean }} [options]
   */
  async function checkProxy(profileId, { profile: profileOverride = null, allowGeoConflict = false } = {}) {
    const safeId = assertSafeProfileId(profileId)
    const profile = profileOverride ?? profilesRepo?.get?.(safeId)
    if (!profile) {
      throw new NotFoundError(`环境不存在: ${safeId}`)
    }
    const creds = profilesRepo?.getProxyCredentials?.(safeId) ?? null
    const proxy = normalizeProfileProxy(profile, creds)
    if (!proxy) {
      return {
        profileId: safeId,
        mode: 'direct',
        ok: true,
        proxyIdentity: null,
      }
    }
    if (typeof probeProxyImpl !== 'function') {
      return {
        profileId: safeId,
        mode: proxy.protocol,
        ok: true,
        probed: false,
        proxyIdentity: null,
      }
    }

    const bridge = await openProxyBridgeImpl(proxy)
    try {
      const identity = await probeProxyImpl({ proxyUrl: bridge.url, proxy, profile })
      const effectiveExitPolicy = allowGeoConflict ? 'allow' : profile.fingerprint?.proxyExitPolicy
      const launchErr = proxyLaunchError(identity ?? { ok: false }, effectiveExitPolicy)
      const geoConflict = Boolean(identity?.geoConfidence === 'conflict' || identity?.geoConflict)
      return {
        profileId: safeId,
        mode: proxy.protocol,
        ok: Boolean(identity?.ok) && !launchErr && (!geoConflict || allowGeoConflict),
        error:
          launchErr ??
          (geoConflict && !allowGeoConflict
            ? geoConflictLaunchQuestion(identity.geoConflict || 'IP 地区冲突')
            : null),
        geoConflict,
        proxyIdentity: identity ?? null,
      }
    } finally {
      await bridge?.close?.().catch(() => undefined)
    }
  }

  /**
   * 启动环境浏览器（具备两级信号量背压与完整启动闭环）。
   * @param {string} profileId
   * @param {{
   *   profile?: Record<string, any>,
   *   headless?: boolean,
   *   allowGeoConflict?: boolean,
   *   allowCrossOs?: boolean,
   *   skipProxyCheck?: boolean,
   *   proxyIdentity?: Record<string, any> | null,
   *   extensionPaths?: string[],
   *   startUrls?: string[],
   * }} [options]
   */
  async function launch(profileId, options = {}) {
    const safeId = assertSafeProfileId(profileId)

    // 幂等：已运行直接返回状态
    if (running.has(safeId)) {
      return status(safeId)
    }

    // 二级互斥锁：同一 Profile 并发双击启动时共享同一启动 Promise，严防启动两个同 user-data-dir 进程
    const existingFlight = inFlightLaunches.get(safeId)
    if (existingFlight) {
      return existingFlight
    }

    // 一级全局信号量：限制最大并发运行浏览器数
    if (reservedSlots >= maxBrowsers) {
      throw new ServiceUnavailableError(
        `已达到全局最大并发浏览器上限 (${maxBrowsers})，请关闭部分环境后重试`,
        {
          retryable: true,
          details: {
            reasonCode: 'MAX_CONCURRENT_BROWSERS',
            limit: maxBrowsers,
            active: running.size,
            starting: inFlightLaunches.size,
          },
        },
      )
    }

    reservedSlots += 1

    const launchPromise = (async () => {
      let slotTransferred = false
      let proxyBridge = null
      let child = null
      let cdp = null
      const userDataDir = join(profilesRuntimeDir, safeId)

      try {
        // 1. 读取环境记录
        const profile = options.profile ?? profilesRepo?.get?.(safeId)
        if (!profile) {
          throw new NotFoundError(`环境不存在: ${safeId}`)
        }

        // 2. 解析内核（K0 / K1 兜底）并判定扩展加载模式
        const kernel = kernelManager.resolveKernelForProfile(profile)
        const extensionLoadMode = kernel.extensionLoadMode ?? resolveExtensionLoadStrategy(kernel)

        // 3. 指纹一致性校验
        validateFingerprintConsistency(profile, kernel, {
          allowCrossOs: Boolean(options.allowCrossOs),
          platform,
        })

        // 4. 代理桥 + 代理出口探测 + 地理冲突拦截
        const creds = profilesRepo?.getProxyCredentials?.(safeId) ?? null
        const proxy = normalizeProfileProxy(profile, creds)
        let proxyUrl = null
        let proxyIdentity = options.proxyIdentity ?? null

        if (proxy) {
          proxyBridge = await openProxyBridgeImpl(proxy, {
            onFailure: (error) => {
              eventBus?.emit?.('profiles.proxy_error', {
                profileId: safeId,
                message: error instanceof Error ? error.message : String(error),
              })
            },
            onTraffic: () => {
              const stats =
                typeof proxyBridge?.stats === 'function' ? proxyBridge.stats() : proxyBridge?.stats
              if (stats) {
                eventBus?.emitMetric?.(safeId, {
                  rxBytes: Number(stats.trgRxBytes || 0),
                  txBytes: Number(stats.trgTxBytes || 0),
                })
              }
            },
          })
          proxyUrl = proxyBridge?.url ?? null

          if (!proxyIdentity && !options.skipProxyCheck && typeof probeProxyImpl === 'function' && proxyUrl) {
            proxyIdentity = await probeProxyImpl({ proxyUrl, proxy, profile })
          }

          if (proxyIdentity) {
            const hasGeoConflict = Boolean(
              proxyIdentity.geoConfidence === 'conflict' || proxyIdentity.geoConflict,
            )
            if (hasGeoConflict && !options.allowGeoConflict) {
              throw new ConflictError(
                geoConflictLaunchQuestion(proxyIdentity.geoConflict || 'IP 地区与时区/语言不一致'),
                {
                  details: { reasonCode: 'GEO_CONFLICT', proxyIdentity },
                },
              )
            }
            const effectiveExitPolicy = options.allowGeoConflict
              ? 'allow'
              : profile.fingerprint?.proxyExitPolicy
            const pErr = proxyLaunchError(proxyIdentity, effectiveExitPolicy)
            if (pErr) {
              throw new ValidationError(pErr, {
                details: { reasonCode: 'PROXY_CHECK_FAILED', proxyIdentity },
              })
            }
          }
        }

        // 5. 解析扩展路径
        const extensionPaths = Array.isArray(options.extensionPaths)
          ? options.extensionPaths
          : (extensionManager?.resolvePathsForProfile?.(safeId) ?? [])

        // 6. 准备 user-data-dir、清理过期 DevToolsActivePort、写入 WebRTC Preferences
        mkdirSync(userDataDir, { recursive: true })
        const portFile = join(userDataDir, 'DevToolsActivePort')
        try {
          rmSync(portFile, { force: true })
        } catch {
          // ignore
        }
        writeWebRtcPreferences(userDataDir, profile.fingerprint?.webrtcPolicy ?? 'proxy_only')

        // 7. 构建 K0 / K1 差异化启动参数（初始打开 about:blank，待 CDP/K1 注入与扩展加载完成后再导航 startUrls）
        const launchArgs = buildSpectraLaunchArgs(profile, {
          userDataDir,
          kernel,
          proxyUrl,
          proxyIdentity,
          allowGeoConflict: Boolean(options.allowGeoConflict),
          extensionPaths,
          extensionLoadMode,
          headless: Boolean(options.headless),
          initialUrls: ['about:blank'],
        })

        // 8. 启动子进程并立刻绑定 error / exit 事件（彻底修复 N1，绝不傻等 30s！）
        child = spawnImpl(kernel.executablePath, launchArgs, {
          stdio: 'ignore',
          detached: platform !== 'win32',
          windowsHide: Boolean(options.headless),
        })

        let earlyReject = null
        let earlySettled = false
        /** @type {Promise<never>} */
        const earlyFailPromise = new Promise((_, rejectPromise) => {
          earlyReject = rejectPromise
        })
        // 避免竞态结束后未捕获 rejection
        earlyFailPromise.catch(() => undefined)

        const onEarlyError = (err) => {
          if (earlySettled) return
          earlySettled = true
          earlyReject?.(
            new ServiceUnavailableError(
              `启动浏览器进程失败: ${err instanceof Error ? err.message : String(err)}`,
              {
                retryable: false,
                details: {
                  reasonCode: 'BROWSER_SPAWN_ERROR',
                  code: err?.code ?? null,
                  executablePath: kernel.executablePath,
                },
              },
            ),
          )
        }

        const onEarlyExit = (code, signal) => {
          if (earlySettled) return
          earlySettled = true
          earlyReject?.(
            new ServiceUnavailableError(
              `浏览器进程在调试端口就绪前提前退出 (code=${String(code)}, signal=${String(signal)})`,
              {
                retryable: false,
                details: {
                  reasonCode: 'BROWSER_EXITED_EARLY',
                  exitCode: code,
                  signal,
                },
              },
            ),
          )
        }

        child.once('error', onEarlyError)
        child.once('exit', onEarlyExit)

        // 9. 等待 DevToolsActivePort 就绪（与早退/错误竞态）
        const { port, wsPath } = await waitForDevToolsActivePort(portFile, {
          timeoutMs: portTimeoutMs,
          earlyFailPromise,
        })

        // 10. 隐身 CDP 附着（零 Runtime.enable，严格使用 targetId！）
        const wsUrl = `ws://127.0.0.1:${port}${wsPath}`
        cdp = await attachCdpImpl(wsUrl, { port, wsPath, profile, kernel })

        const targetsRes = await cdp.send('Target.getTargets', {})
        const targetInfos = Array.isArray(targetsRes?.targetInfos) ? targetsRes.targetInfos : []
        let pageTarget = targetInfos.find((t) => t?.type === 'page' && t?.targetId)

        if (!pageTarget) {
          const createdTarget = await cdp.send('Target.createTarget', { url: 'about:blank' })
          pageTarget = { targetId: createdTarget?.targetId }
        }

        const pageTargetId = pageTarget?.targetId ?? null
        let sessionId = null

        if (pageTargetId) {
          const attached = await cdp.send('Target.attachToTarget', {
            targetId: pageTargetId,
            flatten: true,
          })
          sessionId = attached?.sessionId ?? null
          if (sessionId) {
            // 仅启用 Page 域，严禁调用 Runtime.enable（防反爬检测陷阱）
            await cdp.send('Page.enable', {}, sessionId)
          }
        }

        // 11. K1 非隐身兜底：下发 CDP Emulation（含 UA/UA-CH 元数据）+ 完整 K1 首帧隐身注入脚本
        if (kernel.track === 'K1' && sessionId) {
          const fp = profile.fingerprint ?? {}
          const netId = effectiveNetworkIdentity(
            {
              language: fp.language ?? 'en-US',
              acceptLanguages: fp.acceptLanguages ?? 'en-US,en;q=0.9',
              timezone: fp.timezone ?? 'Etc/UTC',
              networkIdentityMode: fp.networkIdentityMode ?? 'manual',
            },
            proxyIdentity,
            { allowGeoConflict: Boolean(options.allowGeoConflict) },
          )

          const k1Overrides = buildK1CdpOverrides(
            {
              ...fp,
              brandVersion:
                String(fp.brandVersion ?? '').trim() || String(kernel.version ?? '').trim() || undefined,
            },
            netId,
          )

          if (k1Overrides.userAgentOverride) {
            await cdp
              .send('Emulation.setUserAgentOverride', k1Overrides.userAgentOverride, sessionId)
              .catch(() => undefined)
          }
          if (k1Overrides.timezoneOverride?.timezoneId) {
            await cdp
              .send('Emulation.setTimezoneOverride', k1Overrides.timezoneOverride, sessionId)
              .catch(() => undefined)
          }
          if (k1Overrides.localeOverride?.locale) {
            await cdp
              .send('Emulation.setLocaleOverride', k1Overrides.localeOverride, sessionId)
              .catch(() => undefined)
          }
          if (fp.screenWidth && fp.screenHeight) {
            await cdp
              .send(
                'Emulation.setDeviceMetricsOverride',
                {
                  width: Number(fp.screenWidth),
                  height: Number(fp.screenHeight),
                  deviceScaleFactor: 1,
                  mobile: false,
                },
                sessionId,
              )
              .catch(() => undefined)
          }
          if (k1Overrides.geolocationOverride) {
            await cdp
              .send('Emulation.setGeolocationOverride', k1Overrides.geolocationOverride, sessionId)
              .catch(() => undefined)
          }
          if (k1Overrides.hardwareConcurrencyOverride?.hardwareConcurrency) {
            await cdp
              .send(
                'Emulation.setHardwareConcurrencyOverride',
                k1Overrides.hardwareConcurrencyOverride,
                sessionId,
              )
              .catch(() => undefined)
          }

          const k1Script = buildK1InjectionScript(profile, netId)
          await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: k1Script }, sessionId)
        }

        // 12. 若 extensionLoadMode === 'cdp'，在导航前逐个通过 Browser 级 CDP Extensions.loadUnpacked 加载扩展
        const loadedExtensions = []
        if (extensionLoadMode === 'cdp' && extensionPaths.length > 0) {
          for (const extPath of extensionPaths) {
            const loaded = await cdp.send('Extensions.loadUnpacked', { path: extPath })
            loadedExtensions.push({
              path: extPath,
              id: loaded?.id ?? null,
              mode: 'cdp',
            })
          }
        } else if (extensionLoadMode === 'cli' && extensionPaths.length > 0) {
          for (const extPath of extensionPaths) {
            loadedExtensions.push({ path: extPath, id: null, mode: 'cli' })
          }
        }

        // 13. 导航至 startUrls（在扩展与 K1 首帧脚本就绪之后执行）
        const startUrls = Array.isArray(options.startUrls)
          ? options.startUrls
          : Array.isArray(profile.startUrls)
            ? profile.startUrls.filter((u) => typeof u === 'string' && u.trim().length > 0)
            : []

        if (startUrls.length > 0) {
          if (sessionId) {
            await cdp.send('Page.navigate', { url: startUrls[0] }, sessionId)
          }
          for (const extraUrl of startUrls.slice(1)) {
            await cdp.send('Target.createTarget', { url: extraUrl })
          }
        }

        // 启动成功：切换为运行态监听器并登记到运行表
        earlySettled = true
        child.off?.('error', onEarlyError)
        child.off?.('exit', onEarlyExit)

        const entry = {
          profileId: safeId,
          state: 'running',
          child,
          pid: child?.pid ?? null,
          port,
          wsUrl,
          cdp,
          pageTargetId,
          sessionId,
          proxyBridge,
          kernel,
          extensionLoadMode,
          loadedExtensions,
          launchArgs,
          userDataDir,
          startedAt: new Date().toISOString(),
          closing: false,
        }

        running.set(safeId, entry)
        slotTransferred = true

        child.once('exit', (code, signal) => {
          if (running.get(safeId) !== entry) return
          running.delete(safeId)
          reservedSlots = Math.max(0, reservedSlots - 1)
          entry.state = 'stopped'
          try {
            entry.cdp?.close?.()
          } catch {
            // ignore
          }
          void entry.proxyBridge?.close?.().catch(() => undefined)
          eventBus?.emit?.('profiles.closed', {
            profileId: safeId,
            pid: entry.pid,
            exitCode: code,
            signal,
            unexpected: !entry.closing,
          })
        })

        // 最佳努力更新最近启动时间
        try {
          profilesRepo?.update?.(safeId, { lastLaunchedAt: entry.startedAt })
        } catch {
          // ignore
        }

        eventBus?.emit?.('profiles.launched', {
          profileId: safeId,
          pid: entry.pid,
          kernelId: kernel.id,
          kernelTrack: kernel.track,
          stealthLevel: kernel.stealthLevel,
          extensionLoadMode,
        })

        return status(safeId)
      } catch (err) {
        // 启动任一环节失败：立即清理子进程树、CDP、代理桥并释放并发槽位
        try {
          cdp?.close?.()
        } catch {
          // ignore
        }
        if (child) {
          await terminateProcessTree(child, { graceMs: Math.min(graceMs, 1000), platform }).catch(
            () => undefined,
          )
        }
        await proxyBridge?.close?.().catch(() => undefined)
        if (!slotTransferred) {
          reservedSlots = Math.max(0, reservedSlots - 1)
        }
        throw err
      } finally {
        inFlightLaunches.delete(safeId)
      }
    })()

    inFlightLaunches.set(safeId, launchPromise)
    return launchPromise
  }

  /**
   * 关闭指定运行中的环境：CDP 关闭 -> 零依赖进程树强清 -> 关闭代理桥 -> 触发事件。
   * @param {string} profileId
   * @param {{ graceMs?: number }} [options]
   */
  async function close(profileId, { graceMs: closeGraceMs = graceMs } = {}) {
    const safeId = assertSafeProfileId(profileId)
    const entry = running.get(safeId)
    if (!entry) {
      return {
        profileId: safeId,
        state: 'stopped',
        terminated: { exited: true, forced: false, method: 'not_running', pid: null },
      }
    }

    entry.closing = true
    running.delete(safeId)
    reservedSlots = Math.max(0, reservedSlots - 1)

    // 先最佳努力发 Browser.close 让浏览器体面落盘，再关 WebSocket，随后用进程树强清兜底
    if (entry.cdp) {
      try {
        await Promise.race([
          entry.cdp.send('Browser.close', {}),
          new Promise((r) => {
            const t = setTimeout(r, 400)
            t.unref?.()
          }),
        ])
      } catch {
        // ignore
      }
      try {
        entry.cdp.close?.()
      } catch {
        // ignore
      }
    }

    const terminated = await terminateProcessTree(entry.child, {
      graceMs: closeGraceMs,
      platform,
    })

    await entry.proxyBridge?.close?.().catch(() => undefined)
    entry.state = 'stopped'

    eventBus?.emit?.('profiles.closed', {
      profileId: safeId,
      pid: entry.pid,
      forced: terminated.forced,
      method: terminated.method,
    })

    return {
      profileId: safeId,
      state: 'stopped',
      terminated,
    }
  }

  /**
   * 关闭池中全部运行中的浏览器实例。
   * @param {{ graceMs?: number }} [options]
   */
  async function closeAll(options = {}) {
    const ids = [...running.keys()]
    const results = await Promise.allSettled(ids.map((id) => close(id, options)))
    return {
      closed: ids.length,
      results: results.map((r, idx) =>
        r.status === 'fulfilled'
          ? r.value
          : { profileId: ids[idx], error: r.reason instanceof Error ? r.reason.message : String(r.reason) },
      ),
    }
  }

  /**
   * 彻底清理指定环境的磁盘运行目录 `<vaultDir>/runtime/profiles/<profileId>`（修复 N4）。
   * 强制校验 profileId 防路径穿越，并校验环境已停止。
   * @param {string} profileId
   * @param {{ forceStop?: boolean }} [options]
   */
  async function purgeProfileDataDir(profileId, { forceStop = false } = {}) {
    const safeId = assertSafeProfileId(profileId)

    if (running.has(safeId) || inFlightLaunches.has(safeId)) {
      if (!forceStop) {
        throw new ConflictError(`环境 ${safeId} 仍在运行中，无法清理数据目录，请先停止环境`, {
          details: { reasonCode: 'PROFILE_RUNNING', profileId: safeId },
        })
      }
      if (inFlightLaunches.has(safeId)) {
        await inFlightLaunches.get(safeId).catch(() => undefined)
      }
      await close(safeId)
    }

    const baseDir = resolve(profilesRuntimeDir)
    const targetDir = resolve(baseDir, safeId)
    if (!targetDir.startsWith(`${baseDir}${sep}`)) {
      throw new ValidationError(`检测到非法路径清理请求: ${safeId}`, {
        details: { reasonCode: 'PATH_TRAVERSAL_BLOCKED' },
      })
    }

    const existed = existsSync(targetDir)
    if (existed) {
      rmSync(targetDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })
    }

    return {
      purged: true,
      existed,
      profileId: safeId,
      path: targetDir,
    }
  }

  /**
   * 查询运行中环境的页面目标（严格使用 targetId）。
   * @param {string} profileId
   */
  async function getTargets(profileId) {
    const entry = running.get(assertSafeProfileId(profileId))
    if (!entry?.cdp) {
      throw new ConflictError(`环境未运行: ${profileId}`, {
        details: { reasonCode: 'PROFILE_NOT_RUNNING' },
      })
    }
    const res = await entry.cdp.send('Target.getTargets', {})
    return (res?.targetInfos ?? []).map((t) => ({
      targetId: t.targetId,
      type: t.type,
      title: t.title ?? '',
      url: t.url ?? '',
      attached: Boolean(t.attached),
    }))
  }

  /**
   * 替换运行中环境的标签页（严格使用 targetId，彻底修复旧版 .id Bug）。
   * @param {string} profileId
   * @param {string[]} urls
   */
  async function replaceTabs(profileId, urls) {
    const entry = running.get(assertSafeProfileId(profileId))
    if (!entry?.cdp) {
      throw new ConflictError(`环境未运行: ${profileId}`, {
        details: { reasonCode: 'PROFILE_NOT_RUNNING' },
      })
    }
    const targets = await getTargets(profileId)
    const pages = targets.filter((t) => t.type === 'page')
    for (const page of pages.slice(1)) {
      await entry.cdp.send('Target.closeTarget', { targetId: page.targetId }).catch(() => undefined)
    }
    const first = pages[0]
    if (first && urls[0]) {
      const attached = await entry.cdp.send('Target.attachToTarget', {
        targetId: first.targetId,
        flatten: true,
      })
      await entry.cdp.send('Page.navigate', { url: urls[0] }, attached.sessionId)
      entry.pageTargetId = first.targetId
      entry.sessionId = attached.sessionId
    }
    for (const url of urls.slice(1)) {
      await entry.cdp.send('Target.createTarget', { url })
    }
    return { profileId, targetId: entry.pageTargetId, count: urls.length }
  }

  /**
   * 关闭运行中环境的标签页（严格使用 targetId）。
   * @param {string} profileId
   * @param {'current' | 'others' | 'blank'} [mode]
   */
  async function closeTabs(profileId, mode = 'current') {
    const entry = running.get(assertSafeProfileId(profileId))
    if (!entry?.cdp) {
      throw new ConflictError(`环境未运行: ${profileId}`, {
        details: { reasonCode: 'PROFILE_NOT_RUNNING' },
      })
    }
    const targets = await getTargets(profileId)
    const pages = targets.filter((t) => t.type === 'page')
    if (mode === 'blank') {
      for (const page of pages) {
        await entry.cdp.send('Target.closeTarget', { targetId: page.targetId }).catch(() => undefined)
      }
      const created = await entry.cdp.send('Target.createTarget', { url: 'about:blank' })
      entry.pageTargetId = created?.targetId ?? null
      return { profileId, mode, targetId: entry.pageTargetId }
    }
    if (mode === 'others') {
      for (const page of pages.slice(1)) {
        await entry.cdp.send('Target.closeTarget', { targetId: page.targetId }).catch(() => undefined)
      }
      return { profileId, mode, closed: Math.max(0, pages.length - 1) }
    }
    const current = pages[0]
    if (current) {
      await entry.cdp.send('Target.closeTarget', { targetId: current.targetId })
    }
    return { profileId, mode, targetId: current?.targetId ?? null }
  }

  /**
   * 返回当前所有被运行中实例占用的 kernelId 列表（供内核卸载防误删使用）。
   * @returns {string[]}
   */
  function runningKernelIds() {
    const ids = new Set()
    for (const entry of running.values()) {
      if (entry.kernel?.id) ids.add(entry.kernel.id)
    }
    return [...ids]
  }

  /**
   * 返回当前运行中的所有环境状态。
   */
  function listRunning() {
    return [...running.keys()].map((id) => status(id))
  }

  /**
   * 获取指定运行中环境的底层 CDP 连接句柄。
   * @param {string} profileId
   */
  function getConnection(profileId) {
    const entry = running.get(assertSafeProfileId(profileId))
    if (!entry?.cdp) {
      throw new ConflictError(`环境未运行: ${profileId}`, {
        details: { reasonCode: 'PROFILE_NOT_RUNNING' },
      })
    }
    return {
      cdp: entry.cdp,
      targetId: entry.pageTargetId,
      sessionId: entry.sessionId,
      port: entry.port,
      wsUrl: entry.wsUrl,
    }
  }

  return {
    profilesRuntimeDir,
    maxConcurrentBrowsers: maxBrowsers,
    launch,
    close,
    closeAll,
    purgeProfileDataDir,
    checkProxy,
    status,
    listRunning,
    runningKernelIds,
    getTargets,
    replaceTabs,
    closeTabs,
    getConnection,
    stats: () => ({
      running: running.size,
      starting: inFlightLaunches.size,
      reservedSlots,
      maxConcurrentBrowsers: maxBrowsers,
    }),
  }
}
