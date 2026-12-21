/**
 * Spectra v2 启动前指纹强一致性校验器。
 * 规则：
 * 1. 默认阻断跨 OS 伪装（windows / macos / linux），仅当显式 unsafeAllowCrossOs: true 时放行并输出警告；
 * 2. Win11 硬件模板强制 platformVersion >= 13.0.0（修复 R2-06 Client Hints 矛盾）；
 * 3. deviceMemory 必须属于 W3C 合法档位 {0.25, 0.5, 1, 2, 4, 8}；
 * 4. brandVersion 主版本必须与内核主版本一致（留空时自动对齐至内核版本）。
 */
import { VALID_DEVICE_MEMORY_GB } from './catalog.mjs'
import { effectiveDisabledSpoofing, hardwareProfile, majorVersion, normalizePlatform } from './model.mjs'

const VALID_DEVICE_MEMORY_SET = new Set(VALID_DEVICE_MEMORY_GB)

/**
 * 判断硬件模板是否属于 Windows 11 家族。
 * @param {Record<string, unknown>} fingerprint
 * @param {ReturnType<typeof hardwareProfile>} hardware
 * @returns {boolean}
 */
function isWin11Template(fingerprint, hardware) {
  if (hardware?.osFamily === 'win11') return true
  if (fingerprint?.osFamily === 'win11') return true
  const id = String(fingerprint?.hardwareProfileId ?? '')
  if (/windows-11|win11/i.test(id)) return true
  if (hardware?.label && /Windows\s+11/i.test(hardware.label)) return true
  return false
}

/**
 * 校验指纹档案与目标内核、宿主机平台的内部一致性。
 * @param {{
 *   fingerprint?: Record<string, unknown>,
 *   kernel?: { version?: string, major?: number, track?: 'K0' | 'K1' | string, fingerprintKernel?: boolean },
 *   hostPlatform?: string,
 *   unsafeAllowCrossOs?: boolean,
 * }} [params]
 * @returns {{
 *   ok: boolean,
 *   errors: Array<{ code: string, field: string, message: string }>,
 *   warnings: Array<{ code: string, field: string, message: string }>,
 *   normalized: Record<string, unknown>,
 * }}
 */
export function validateFingerprintConsistency({
  fingerprint,
  kernel,
  hostPlatform = process.platform,
  unsafeAllowCrossOs = false,
} = {}) {
  /** @type {Array<{ code: string, field: string, message: string }>} */
  const errors = []
  /** @type {Array<{ code: string, field: string, message: string }>} */
  const warnings = []

  if (!fingerprint || typeof fingerprint !== 'object') {
    errors.push({
      code: 'INVALID_FINGERPRINT',
      field: 'fingerprint',
      message: '指纹配置不能为空且必须为对象',
    })
    return { ok: false, errors, warnings, normalized: {} }
  }

  const normalized = { ...fingerprint }
  const hardware = hardwareProfile(
    typeof normalized.hardwareProfileId === 'string' ? normalized.hardwareProfileId : undefined,
  )

  const hostOs = normalizePlatform(hostPlatform)
  const fpPlatform = normalized.platform ? normalizePlatform(String(normalized.platform)) : hostOs
  normalized.platform = fpPlatform

  // ① 默认阻断跨 OS 伪装
  if (fpPlatform !== hostOs) {
    if (unsafeAllowCrossOs === true) {
      warnings.push({
        code: 'CROSS_OS_SPOOFING_OVERRIDE',
        field: 'platform',
        message: `已显式启用跨 OS 伪装（宿主机 ${hostOs} → 目标 ${fpPlatform}），可能导致字体/图形栈信号暴露`,
      })
    } else {
      errors.push({
        code: 'CROSS_OS_SPOOFING_BLOCKED',
        field: 'platform',
        message: `默认禁止跨 OS 伪装：宿主机平台为 ${hostOs}，但指纹目标平台为 ${fpPlatform}（如需强制启用请显式设置 unsafeAllowCrossOs: true）`,
      })
    }
  }

  // 硬件模板平台与指纹平台一致性
  if (hardware && hardware.platform !== fpPlatform) {
    errors.push({
      code: 'HARDWARE_PLATFORM_MISMATCH',
      field: 'hardwareProfileId',
      message: `硬件模板 ${hardware.id} 属于 ${hardware.platform}，与指纹平台 ${fpPlatform} 冲突`,
    })
  }

  // ② Win11 硬件模板强制 platformVersion >= 13.0.0
  const platformVersion = String(normalized.platformVersion ?? '').trim()
  const platformMajor = majorVersion(platformVersion)
  if (isWin11Template(normalized, hardware)) {
    if (!platformVersion || platformMajor === undefined || platformMajor < 13) {
      errors.push({
        code: 'WIN11_PLATFORM_VERSION_INVALID',
        field: 'platformVersion',
        message: `Windows 11 模板的 Client Hints platformVersion 必须 >= 13.0.0（推荐 13.0.0 / 14.0.0 / 15.0.0 / 19.0.0），当前为 "${platformVersion || '(空)'}"`,
      })
    }
  } else if (fpPlatform === 'windows' && platformVersion && !/^\d+\.\d+\.\d+$/.test(platformVersion)) {
    warnings.push({
      code: 'PLATFORM_VERSION_FORMAT',
      field: 'platformVersion',
      message: `Windows platformVersion "${platformVersion}" 不符合 X.Y.Z 格式`,
    })
  }

  // ③ deviceMemory 必须符合 W3C 合法档位 {0.25, 0.5, 1, 2, 4, 8}
  const rawDeviceMemory =
    normalized.deviceMemory !== undefined ? normalized.deviceMemory : normalized.browserDeviceMemoryGb
  if (rawDeviceMemory === undefined || rawDeviceMemory === null) {
    const inferred = hardware?.browserDeviceMemoryGb ?? 8
    normalized.deviceMemory = inferred
    normalized.browserDeviceMemoryGb = inferred
  } else {
    const numMem = Number(rawDeviceMemory)
    if (!Number.isFinite(numMem) || !VALID_DEVICE_MEMORY_SET.has(numMem)) {
      errors.push({
        code: 'INVALID_DEVICE_MEMORY',
        field: 'deviceMemory',
        message: `deviceMemory 必须属于 W3C 合法档位 {0.25, 0.5, 1, 2, 4, 8}，当前为 ${String(rawDeviceMemory)}`,
      })
    } else {
      normalized.deviceMemory = numMem
      normalized.browserDeviceMemoryGb = numMem
    }
  }

  // hardwareConcurrency 基础合理性检查
  if (normalized.hardwareConcurrency !== undefined) {
    const cores = Number(normalized.hardwareConcurrency)
    if (!Number.isInteger(cores) || cores < 1 || cores > 128) {
      errors.push({
        code: 'INVALID_HARDWARE_CONCURRENCY',
        field: 'hardwareConcurrency',
        message: `hardwareConcurrency 必须为 1–128 的整数，当前为 ${String(normalized.hardwareConcurrency)}`,
      })
    }
  }

  // ④ brandVersion 主版本与内核主版本对齐（空串自动对齐）
  const kernelVersionStr = typeof kernel?.version === 'string' ? kernel.version.trim() : ''
  const kernelMajor =
    typeof kernel?.major === 'number' && Number.isInteger(kernel.major)
      ? kernel.major
      : majorVersion(kernelVersionStr)

  const rawBrandVersion = String(normalized.brandVersion ?? '').trim()
  if (!rawBrandVersion) {
    if (kernelVersionStr) {
      normalized.brandVersion = kernelVersionStr
    } else if (kernelMajor !== undefined) {
      normalized.brandVersion = `${kernelMajor}.0.0.0`
    }
  } else {
    const requestedMajor = majorVersion(rawBrandVersion)
    if (requestedMajor === undefined) {
      errors.push({
        code: 'INVALID_BRAND_VERSION',
        field: 'brandVersion',
        message: `brandVersion "${rawBrandVersion}" 无法解析主版本号`,
      })
    } else if (kernelMajor !== undefined && requestedMajor !== kernelMajor) {
      errors.push({
        code: 'BRAND_VERSION_MISMATCH',
        field: 'brandVersion',
        message: `品牌版本 ${rawBrandVersion}（主版本 ${requestedMajor}）与目标内核主版本 ${kernelMajor} 不一致，请留空自动对齐`,
      })
    }
  }

  // 内核轨道补充检查
  const isK0 = kernel?.track === 'K0' || kernel?.fingerprintKernel === true
  const isK1 = kernel?.track === 'K1' || kernel?.fingerprintKernel === false
  if (
    isK0 &&
    kernelMajor !== undefined &&
    kernelMajor < 144 &&
    effectiveDisabledSpoofing(normalized).length > 0
  ) {
    errors.push({
      code: 'K0_DISABLED_SPOOFING_UNSUPPORTED',
      field: 'disabledSpoofing',
      message: `选择性关闭指纹伪装需要 K0 Fingerprint Chromium >= 144，当前内核主版本为 ${kernelMajor}`,
    })
  }
  if (isK1) {
    warnings.push({
      code: 'K1_NON_STEALTH_FALLBACK',
      field: 'kernel',
      message: 'K1 标准 Chromium 为非隐身兜底轨道（Non-Stealth Fallback），仅提供首帧脚本与 CDP 覆盖。',
    })
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    normalized,
  }
}
