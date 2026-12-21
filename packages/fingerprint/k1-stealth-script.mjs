/**
 * Spectra v2 K1 标准 Chromium 首帧注入脚本与 CDP Emulation 覆盖参数生成器。
 * 明确标注 K1 为 Non-Stealth Fallback（非隐身可用性兜底轨道），仅提供基础 JS/CDP 覆盖。
 */
import { normalizeLocale } from './locale.mjs'
import { effectiveDisabledSpoofing, hardwareProfile, majorVersion, normalizePlatform } from './model.mjs'

export const K1_METADATA = Object.freeze({
  track: 'K1',
  stealthLevel: 'fallback_non_stealth',
  notice:
    'K1 标准 Chromium 为非隐身兜底轨道（Non-Stealth Fallback），仅通过首帧脚本与 CDP 覆盖基础指纹信号，不替代 K0 原生内核级反检测。',
})

/**
 * 构建 K1 首帧注入脚本（供 Page.addScriptToEvaluateOnNewDocument 注入）。
 * 覆盖：
 * - Function.prototype.toString 原生伪装
 * - navigator.webdriver = false
 * - navigator.deviceMemory & navigator.hardwareConcurrency
 * - WebGL / WebGL2 UNMASKED_VENDOR_WEBGL / UNMASKED_RENDERER_WEBGL
 * - 基于 seed 的确定性 Canvas 2D 与 AudioBuffer 微扰动
 *
 * @param {Record<string, unknown>} fingerprint
 * @returns {string}
 */
export function buildK1StealthScript(fingerprint = {}) {
  const hardware = hardwareProfile(
    typeof fingerprint.hardwareProfileId === 'string' ? fingerprint.hardwareProfileId : undefined,
  )
  const disabled = new Set(effectiveDisabledSpoofing(fingerprint))
  const hostMatched = Boolean(hardware?.hostMatched)

  const config = {
    seed: (Number(fingerprint.seed) || 0) >>> 0,
    canvasNoiseSeed: (Number(fingerprint.canvasNoiseSeed ?? fingerprint.seed) || 1) >>> 0,
    audioNoiseSeed: (Number(fingerprint.audioNoiseSeed ?? fingerprint.seed) || 2) >>> 0,
    deviceMemory: Number(
      fingerprint.deviceMemory ?? fingerprint.browserDeviceMemoryGb ?? hardware?.browserDeviceMemoryGb ?? 8,
    ),
    hardwareConcurrency: Number(fingerprint.hardwareConcurrency ?? hardware?.hardwareConcurrency ?? 8),
    gpuVendor:
      hostMatched || disabled.has('gpu') ? '' : String(fingerprint.gpuVendor ?? hardware?.gpuVendor ?? ''),
    gpuRenderer:
      hostMatched || disabled.has('gpu')
        ? ''
        : String(fingerprint.gpuRenderer ?? hardware?.gpuRenderer ?? ''),
    spoofCanvas: !hostMatched && !disabled.has('canvas'),
    spoofAudio: !hostMatched && !disabled.has('audio'),
  }

  const serializedConfig = JSON.stringify(config)

  return `(() => {
  'use strict';
  const GUARD_KEY = Symbol.for('spectra.k1.stealth.v2');
  if (globalThis[GUARD_KEY]) return;
  try {
    Object.defineProperty(globalThis, GUARD_KEY, { value: true, configurable: false, enumerable: false, writable: false });
  } catch {
    globalThis[GUARD_KEY] = true;
  }

  const cfg = ${serializedConfig};

  // Function.prototype.toString 原生代码伪装
  const nativeToString = Function.prototype.toString;
  const maskedFnMap = new WeakMap();
  const maskNative = (fn, name) => {
    if (typeof fn === 'function') {
      maskedFnMap.set(fn, 'function ' + (name || fn.name || '') + '() { [native code] }');
    }
    return fn;
  };
  const patchedToString = function toString() {
    if (maskedFnMap.has(this)) return maskedFnMap.get(this);
    return nativeToString.call(this);
  };
  maskNative(patchedToString, 'toString');
  try {
    Object.defineProperty(Function.prototype, 'toString', {
      value: patchedToString,
      writable: true,
      configurable: true,
      enumerable: false,
    });
  } catch {}

  const defineNativeGetter = (proto, prop, value) => {
    if (!proto) return;
    try {
      const getter = maskNative(function () { return value; }, 'get ' + prop);
      Object.defineProperty(proto, prop, {
        get: getter,
        configurable: true,
        enumerable: true,
      });
    } catch {}
  };

  // Mulberry32 确定性 PRNG
  const mulberry32 = (seed) => {
    let s = seed >>> 0;
    return () => {
      s = (s + 0x6d2b79f5) >>> 0;
      let t = Math.imul(s ^ (s >>> 15), 1 | s);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  };

  // 1. navigator.webdriver / deviceMemory / hardwareConcurrency
  const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(globalThis.navigator || {});
  defineNativeGetter(navProto, 'webdriver', false);
  if (Number.isFinite(cfg.deviceMemory) && cfg.deviceMemory > 0) {
    defineNativeGetter(navProto, 'deviceMemory', cfg.deviceMemory);
  }
  if (Number.isInteger(cfg.hardwareConcurrency) && cfg.hardwareConcurrency > 0) {
    defineNativeGetter(navProto, 'hardwareConcurrency', cfg.hardwareConcurrency);
  }

  // 2. WebGL UNMASKED_VENDOR_WEBGL (0x9245) / UNMASKED_RENDERER_WEBGL (0x9246)
  if (cfg.gpuVendor || cfg.gpuRenderer) {
    const patchWebGL = (Ctor) => {
      if (typeof Ctor === 'undefined' || !Ctor.prototype || typeof Ctor.prototype.getParameter !== 'function') return;
      const origGetParameter = Ctor.prototype.getParameter;
      const wrapped = maskNative(function getParameter(param) {
        if (param === 0x9245 && cfg.gpuVendor) return cfg.gpuVendor;
        if (param === 0x9246 && cfg.gpuRenderer) return cfg.gpuRenderer;
        return origGetParameter.apply(this, arguments);
      }, 'getParameter');
      try {
        Object.defineProperty(Ctor.prototype, 'getParameter', {
          value: wrapped,
          writable: true,
          configurable: true,
          enumerable: false,
        });
      } catch {}
    };
    patchWebGL(globalThis.WebGLRenderingContext);
    patchWebGL(globalThis.WebGL2RenderingContext);
  }

  // 3. Canvas 2D 确定性微扰动（同 seed 稳定一致，异 seed 产生差异）
  if (cfg.spoofCanvas && typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype) {
    const applyPixelNoise = (imageData) => {
      if (!imageData || !imageData.data || imageData.data.length < 4) return imageData;
      const data = imageData.data;
      const rng = mulberry32((cfg.canvasNoiseSeed ^ (imageData.width * 31 + imageData.height * 17)) >>> 0);
      const stride = Math.max(4, Math.floor(data.length / 64) & ~3);
      for (let i = 0; i < data.length; i += stride) {
        if (data[i + 3] === 0) continue;
        const delta = rng() < 0.5 ? -1 : 1;
        const ch = i + (Math.floor(rng() * 3) % 3);
        const next = data[ch] + delta;
        data[ch] = next < 0 ? 0 : next > 255 ? 255 : next;
      }
      return imageData;
    };

    const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    if (typeof origGetImageData === 'function') {
      const wrappedGetImageData = maskNative(function getImageData() {
        const res = origGetImageData.apply(this, arguments);
        return applyPixelNoise(res);
      }, 'getImageData');
      try {
        Object.defineProperty(CanvasRenderingContext2D.prototype, 'getImageData', {
          value: wrappedGetImageData,
          writable: true,
          configurable: true,
          enumerable: false,
        });
      } catch {}
    }

    if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
      const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
      if (typeof origToDataURL === 'function') {
        const wrappedToDataURL = maskNative(function toDataURL() {
          try {
            const ctx = this.getContext && this.getContext('2d');
            if (ctx && this.width > 0 && this.height > 0 && this.width * this.height <= 262144) {
              const clone = document.createElement('canvas');
              clone.width = this.width;
              clone.height = this.height;
              const cloneCtx = clone.getContext('2d');
              if (cloneCtx) {
                cloneCtx.drawImage(this, 0, 0);
                const img = origGetImageData.call(cloneCtx, 0, 0, clone.width, clone.height);
                applyPixelNoise(img);
                cloneCtx.putImageData(img, 0, 0);
                return origToDataURL.apply(clone, arguments);
              }
            }
          } catch {}
          return origToDataURL.apply(this, arguments);
        }, 'toDataURL');
        try {
          Object.defineProperty(HTMLCanvasElement.prototype, 'toDataURL', {
            value: wrappedToDataURL,
            writable: true,
            configurable: true,
            enumerable: false,
          });
        } catch {}
      }
    }
  }

  // 4. AudioBuffer 确定性微扰动（WeakSet 防重复叠加漂移）
  if (cfg.spoofAudio && typeof AudioBuffer !== 'undefined' && AudioBuffer.prototype) {
    const origGetChannelData = AudioBuffer.prototype.getChannelData;
    const perturbedBuffers = new WeakSet();
    if (typeof origGetChannelData === 'function') {
      const wrappedGetChannelData = maskNative(function getChannelData(channel) {
        const data = origGetChannelData.apply(this, arguments);
        if (data && data.length > 0 && !perturbedBuffers.has(data)) {
          perturbedBuffers.add(data);
          const rng = mulberry32((cfg.audioNoiseSeed ^ ((channel + 1) * 2654435761)) >>> 0);
          const step = Math.max(1, Math.floor(data.length / 64));
          for (let i = 0; i < data.length; i += step) {
            data[i] += (rng() - 0.5) * 1e-7;
          }
        }
        return data;
      }, 'getChannelData');
      try {
        Object.defineProperty(AudioBuffer.prototype, 'getChannelData', {
          value: wrappedGetChannelData,
          writable: true,
          configurable: true,
          enumerable: false,
        });
      } catch {}
    }
  }
})();`
}

/**
 * 构建 K1 轨道所需的全部 CDP Emulation 覆盖命令参数对象。
 * @param {Record<string, unknown>} fingerprint
 * @param {Record<string, unknown>} [networkIdentity]
 */
export function buildK1CdpOverrides(fingerprint = {}, networkIdentity = {}) {
  const platform = normalizePlatform(String(fingerprint.platform ?? 'windows'))
  const hardware = hardwareProfile(
    typeof fingerprint.hardwareProfileId === 'string' ? fingerprint.hardwareProfileId : undefined,
  )

  const brand = String(fingerprint.brand ?? 'Chrome')
  const rawVersion = String(fingerprint.brandVersion ?? '').trim() || '144.0.0.0'
  const major = String(majorVersion(rawVersion) ?? 144)
  const fullVersion = /^\d+\.\d+\.\d+\.\d+$/.test(rawVersion) ? rawVersion : `${major}.0.0.0`

  const platformToken =
    platform === 'windows'
      ? 'Windows NT 10.0; Win64; x64'
      : platform === 'macos'
        ? 'Macintosh; Intel Mac OS X 10_15_7'
        : 'X11; Linux x86_64'

  const navigatorPlatform =
    platform === 'windows' ? 'Win32' : platform === 'macos' ? 'MacIntel' : 'Linux x86_64'

  const chPlatform = platform === 'windows' ? 'Windows' : platform === 'macos' ? 'macOS' : 'Linux'
  const chPlatformVersion = String(
    fingerprint.platformVersion ??
      hardware?.platformVersion ??
      (platform === 'windows' ? '15.0.0' : platform === 'macos' ? '15.1.0' : '6.8.0'),
  )
  const architecture = String(
    fingerprint.architecture ?? hardware?.architecture ?? (platform === 'macos' ? 'arm' : 'x86'),
  )
  const bitness = String(fingerprint.bitness ?? hardware?.bitness ?? '64')

  const edgeSuffix = brand === 'Edge' ? ` Edg/${major}.0.0.0` : ''
  const userAgent = `Mozilla/5.0 (${platformToken}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36${edgeSuffix}`

  const primaryBrand =
    brand === 'Edge' ? 'Microsoft Edge' : brand === 'Chromium' ? 'Chromium' : 'Google Chrome'
  const brands = [
    { brand: 'Not(A:Brand', version: '24' },
    { brand: 'Chromium', version: major },
    ...(primaryBrand !== 'Chromium' ? [{ brand: primaryBrand, version: major }] : []),
  ]
  const fullVersionList = brands.map((entry) => ({
    brand: entry.brand,
    version: entry.brand === 'Not(A:Brand' ? '24.0.0.0' : fullVersion,
  }))

  const language =
    normalizeLocale(String(networkIdentity?.language ?? fingerprint.language ?? 'en-US')) ?? 'en-US'
  const acceptLanguage = String(
    networkIdentity?.acceptLanguages ?? fingerprint.acceptLanguages ?? `${language},en`,
  )
  const timezoneId = String(networkIdentity?.timezone ?? fingerprint.timezone ?? 'UTC')
  const hardwareConcurrency = Number(fingerprint.hardwareConcurrency ?? hardware?.hardwareConcurrency ?? 8)

  const hasGeo =
    networkIdentity?.latitude !== undefined &&
    networkIdentity?.longitude !== undefined &&
    Number.isFinite(Number(networkIdentity.latitude)) &&
    Number.isFinite(Number(networkIdentity.longitude))

  return {
    metadata: K1_METADATA,
    userAgentOverride: {
      userAgent,
      acceptLanguage,
      platform: navigatorPlatform,
      userAgentMetadata: {
        brands,
        fullVersionList,
        fullVersion,
        platform: chPlatform,
        platformVersion: chPlatformVersion,
        architecture,
        model: '',
        mobile: false,
        bitness,
        wow64: false,
      },
    },
    timezoneOverride: {
      timezoneId,
    },
    localeOverride: {
      locale: language,
    },
    geolocationOverride: hasGeo
      ? {
          latitude: Number(networkIdentity.latitude),
          longitude: Number(networkIdentity.longitude),
          accuracy: Number(networkIdentity.accuracyMeters ?? 25_000),
        }
      : null,
    hardwareConcurrencyOverride: {
      hardwareConcurrency,
    },
  }
}
