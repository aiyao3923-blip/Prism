/**
 * Spectra v2 全球 65+ 国家/地区语言、Accept-Language、默认时区与代表经纬度映射表。
 */

export const GEOIP_CONFLICT_CONFIRMATION_PREFIX = '[SPECTRA_GEOIP_CONFLICT_CONFIRMATION_REQUIRED]'

/**
 * @typedef {{
 *   language: string,
 *   acceptLanguages: string,
 *   timezone: string,
 *   latitude: number,
 *   longitude: number,
 * }} CountryLocaleInfo
 */

/** @type {Readonly<Record<string, CountryLocaleInfo>>} */
export const COUNTRY_LOCALES = Object.freeze({
  AE: {
    language: 'ar-AE',
    acceptLanguages: 'ar-AE,ar,en-US,en',
    timezone: 'Asia/Dubai',
    latitude: 25.2048,
    longitude: 55.2708,
  },
  AR: {
    language: 'es-AR',
    acceptLanguages: 'es-AR,es,en-US,en',
    timezone: 'America/Argentina/Buenos_Aires',
    latitude: -34.6037,
    longitude: -58.3816,
  },
  AT: {
    language: 'de-AT',
    acceptLanguages: 'de-AT,de,en-US,en',
    timezone: 'Europe/Vienna',
    latitude: 48.2082,
    longitude: 16.3738,
  },
  AU: {
    language: 'en-AU',
    acceptLanguages: 'en-AU,en',
    timezone: 'Australia/Sydney',
    latitude: -33.8688,
    longitude: 151.2093,
  },
  BE: {
    language: 'nl-BE',
    acceptLanguages: 'nl-BE,nl,fr-BE,fr,en-US,en',
    timezone: 'Europe/Brussels',
    latitude: 50.8503,
    longitude: 4.3517,
  },
  BG: {
    language: 'bg-BG',
    acceptLanguages: 'bg-BG,bg,en-US,en',
    timezone: 'Europe/Sofia',
    latitude: 42.6977,
    longitude: 23.3219,
  },
  BH: {
    language: 'ar-BH',
    acceptLanguages: 'ar-BH,ar,en-US,en',
    timezone: 'Asia/Bahrain',
    latitude: 26.2285,
    longitude: 50.586,
  },
  BR: {
    language: 'pt-BR',
    acceptLanguages: 'pt-BR,pt,en-US,en',
    timezone: 'America/Sao_Paulo',
    latitude: -23.5505,
    longitude: -46.6333,
  },
  CA: {
    language: 'en-CA',
    acceptLanguages: 'en-CA,en-US,en',
    timezone: 'America/Toronto',
    latitude: 43.6532,
    longitude: -79.3832,
  },
  CH: {
    language: 'de-CH',
    acceptLanguages: 'de-CH,de,fr-CH,en-US,en',
    timezone: 'Europe/Zurich',
    latitude: 47.3769,
    longitude: 8.5417,
  },
  CL: {
    language: 'es-CL',
    acceptLanguages: 'es-CL,es,en-US,en',
    timezone: 'America/Santiago',
    latitude: -33.4489,
    longitude: -70.6693,
  },
  CN: {
    language: 'zh-CN',
    acceptLanguages: 'zh-CN,zh,en-US,en',
    timezone: 'Asia/Shanghai',
    latitude: 31.2304,
    longitude: 121.4737,
  },
  CO: {
    language: 'es-CO',
    acceptLanguages: 'es-CO,es,en-US,en',
    timezone: 'America/Bogota',
    latitude: 4.711,
    longitude: -74.0721,
  },
  CZ: {
    language: 'cs-CZ',
    acceptLanguages: 'cs-CZ,cs,en-US,en',
    timezone: 'Europe/Prague',
    latitude: 50.0755,
    longitude: 14.4378,
  },
  DE: {
    language: 'de-DE',
    acceptLanguages: 'de-DE,de,en-US,en',
    timezone: 'Europe/Berlin',
    latitude: 50.1109,
    longitude: 8.6821,
  },
  DK: {
    language: 'da-DK',
    acceptLanguages: 'da-DK,da,en-US,en',
    timezone: 'Europe/Copenhagen',
    latitude: 55.6761,
    longitude: 12.5683,
  },
  EE: {
    language: 'et-EE',
    acceptLanguages: 'et-EE,et,en-US,en',
    timezone: 'Europe/Tallinn',
    latitude: 59.437,
    longitude: 24.7536,
  },
  EG: {
    language: 'ar-EG',
    acceptLanguages: 'ar-EG,ar,en-US,en',
    timezone: 'Africa/Cairo',
    latitude: 30.0444,
    longitude: 31.2357,
  },
  ES: {
    language: 'es-ES',
    acceptLanguages: 'es-ES,es,en-US,en',
    timezone: 'Europe/Madrid',
    latitude: 40.4168,
    longitude: -3.7038,
  },
  FI: {
    language: 'fi-FI',
    acceptLanguages: 'fi-FI,fi,en-US,en',
    timezone: 'Europe/Helsinki',
    latitude: 60.1699,
    longitude: 24.9384,
  },
  FR: {
    language: 'fr-FR',
    acceptLanguages: 'fr-FR,fr,en-US,en',
    timezone: 'Europe/Paris',
    latitude: 48.8566,
    longitude: 2.3522,
  },
  GB: {
    language: 'en-GB',
    acceptLanguages: 'en-GB,en-US,en',
    timezone: 'Europe/London',
    latitude: 51.5074,
    longitude: -0.1278,
  },
  GR: {
    language: 'el-GR',
    acceptLanguages: 'el-GR,el,en-US,en',
    timezone: 'Europe/Athens',
    latitude: 37.9838,
    longitude: 23.7275,
  },
  HK: {
    language: 'zh-HK',
    acceptLanguages: 'zh-HK,zh-TW,zh,en-US,en',
    timezone: 'Asia/Hong_Kong',
    latitude: 22.3193,
    longitude: 114.1694,
  },
  HR: {
    language: 'hr-HR',
    acceptLanguages: 'hr-HR,hr,en-US,en',
    timezone: 'Europe/Zagreb',
    latitude: 45.815,
    longitude: 15.9819,
  },
  HU: {
    language: 'hu-HU',
    acceptLanguages: 'hu-HU,hu,en-US,en',
    timezone: 'Europe/Budapest',
    latitude: 47.4979,
    longitude: 19.0402,
  },
  ID: {
    language: 'id-ID',
    acceptLanguages: 'id-ID,id,en-US,en',
    timezone: 'Asia/Jakarta',
    latitude: -6.2088,
    longitude: 106.8456,
  },
  IE: {
    language: 'en-IE',
    acceptLanguages: 'en-IE,en-GB,en-US,en',
    timezone: 'Europe/Dublin',
    latitude: 53.3498,
    longitude: -6.2603,
  },
  IL: {
    language: 'he-IL',
    acceptLanguages: 'he-IL,he,en-US,en',
    timezone: 'Asia/Jerusalem',
    latitude: 32.0853,
    longitude: 34.7818,
  },
  IN: {
    language: 'en-IN',
    acceptLanguages: 'en-IN,hi-IN,en',
    timezone: 'Asia/Kolkata',
    latitude: 19.076,
    longitude: 72.8777,
  },
  IS: {
    language: 'is-IS',
    acceptLanguages: 'is-IS,is,en-US,en',
    timezone: 'Atlantic/Reykjavik',
    latitude: 64.1466,
    longitude: -21.9426,
  },
  IT: {
    language: 'it-IT',
    acceptLanguages: 'it-IT,it,en-US,en',
    timezone: 'Europe/Rome',
    latitude: 45.4642,
    longitude: 9.19,
  },
  JP: {
    language: 'ja-JP',
    acceptLanguages: 'ja-JP,ja,en-US,en',
    timezone: 'Asia/Tokyo',
    latitude: 35.6762,
    longitude: 139.6503,
  },
  KE: {
    language: 'en-KE',
    acceptLanguages: 'en-KE,sw-KE,en-US,en',
    timezone: 'Africa/Nairobi',
    latitude: -1.2921,
    longitude: 36.8219,
  },
  KH: {
    language: 'km-KH',
    acceptLanguages: 'km-KH,km,en-US,en',
    timezone: 'Asia/Phnom_Penh',
    latitude: 11.5564,
    longitude: 104.9282,
  },
  KR: {
    language: 'ko-KR',
    acceptLanguages: 'ko-KR,ko,en-US,en',
    timezone: 'Asia/Seoul',
    latitude: 37.5665,
    longitude: 126.978,
  },
  KW: {
    language: 'ar-KW',
    acceptLanguages: 'ar-KW,ar,en-US,en',
    timezone: 'Asia/Kuwait',
    latitude: 29.3759,
    longitude: 47.9774,
  },
  KZ: {
    language: 'kk-KZ',
    acceptLanguages: 'kk-KZ,ru-KZ,ru,en-US,en',
    timezone: 'Asia/Almaty',
    latitude: 43.2389,
    longitude: 76.8897,
  },
  LT: {
    language: 'lt-LT',
    acceptLanguages: 'lt-LT,lt,en-US,en',
    timezone: 'Europe/Vilnius',
    latitude: 54.6872,
    longitude: 25.2797,
  },
  LU: {
    language: 'fr-LU',
    acceptLanguages: 'fr-LU,de-LU,fr,en-US,en',
    timezone: 'Europe/Luxembourg',
    latitude: 49.6116,
    longitude: 6.1319,
  },
  LV: {
    language: 'lv-LV',
    acceptLanguages: 'lv-LV,lv,en-US,en',
    timezone: 'Europe/Riga',
    latitude: 56.9496,
    longitude: 24.1052,
  },
  MA: {
    language: 'ar-MA',
    acceptLanguages: 'ar-MA,fr-MA,ar,fr,en-US,en',
    timezone: 'Africa/Casablanca',
    latitude: 33.5731,
    longitude: -7.5898,
  },
  MO: {
    language: 'zh-MO',
    acceptLanguages: 'zh-MO,zh-HK,zh-TW,zh,en-US,en',
    timezone: 'Asia/Macau',
    latitude: 22.1987,
    longitude: 113.5439,
  },
  MX: {
    language: 'es-MX',
    acceptLanguages: 'es-MX,es,en-US,en',
    timezone: 'America/Mexico_City',
    latitude: 19.4326,
    longitude: -99.1332,
  },
  MY: {
    language: 'ms-MY',
    acceptLanguages: 'ms-MY,ms,en-US,en',
    timezone: 'Asia/Kuala_Lumpur',
    latitude: 3.139,
    longitude: 101.6869,
  },
  NG: {
    language: 'en-NG',
    acceptLanguages: 'en-NG,en-GB,en-US,en',
    timezone: 'Africa/Lagos',
    latitude: 6.5244,
    longitude: 3.3792,
  },
  NL: {
    language: 'nl-NL',
    acceptLanguages: 'nl-NL,nl,en-US,en',
    timezone: 'Europe/Amsterdam',
    latitude: 52.3676,
    longitude: 4.9041,
  },
  NO: {
    language: 'nb-NO',
    acceptLanguages: 'nb-NO,nb,no,en-US,en',
    timezone: 'Europe/Oslo',
    latitude: 59.9139,
    longitude: 10.7522,
  },
  NZ: {
    language: 'en-NZ',
    acceptLanguages: 'en-NZ,en-AU,en',
    timezone: 'Pacific/Auckland',
    latitude: -36.8509,
    longitude: 174.7645,
  },
  OM: {
    language: 'ar-OM',
    acceptLanguages: 'ar-OM,ar,en-US,en',
    timezone: 'Asia/Muscat',
    latitude: 23.588,
    longitude: 58.3829,
  },
  PE: {
    language: 'es-PE',
    acceptLanguages: 'es-PE,es,en-US,en',
    timezone: 'America/Lima',
    latitude: -12.0464,
    longitude: -77.0428,
  },
  PH: {
    language: 'en-PH',
    acceptLanguages: 'en-PH,fil-PH,en-US,en',
    timezone: 'Asia/Manila',
    latitude: 14.5995,
    longitude: 120.9842,
  },
  PK: {
    language: 'ur-PK',
    acceptLanguages: 'ur-PK,en-PK,en-US,en',
    timezone: 'Asia/Karachi',
    latitude: 24.8607,
    longitude: 67.0011,
  },
  PL: {
    language: 'pl-PL',
    acceptLanguages: 'pl-PL,pl,en-US,en',
    timezone: 'Europe/Warsaw',
    latitude: 52.2297,
    longitude: 21.0122,
  },
  PT: {
    language: 'pt-PT',
    acceptLanguages: 'pt-PT,pt,en-US,en',
    timezone: 'Europe/Lisbon',
    latitude: 38.7223,
    longitude: -9.1393,
  },
  QA: {
    language: 'ar-QA',
    acceptLanguages: 'ar-QA,ar,en-US,en',
    timezone: 'Asia/Qatar',
    latitude: 25.2854,
    longitude: 51.531,
  },
  RO: {
    language: 'ro-RO',
    acceptLanguages: 'ro-RO,ro,en-US,en',
    timezone: 'Europe/Bucharest',
    latitude: 44.4268,
    longitude: 26.1025,
  },
  RS: {
    language: 'sr-RS',
    acceptLanguages: 'sr-RS,sr,en-US,en',
    timezone: 'Europe/Belgrade',
    latitude: 44.7866,
    longitude: 20.4489,
  },
  RU: {
    language: 'ru-RU',
    acceptLanguages: 'ru-RU,ru,en-US,en',
    timezone: 'Europe/Moscow',
    latitude: 55.7558,
    longitude: 37.6173,
  },
  SA: {
    language: 'ar-SA',
    acceptLanguages: 'ar-SA,ar,en-US,en',
    timezone: 'Asia/Riyadh',
    latitude: 24.7136,
    longitude: 46.6753,
  },
  SE: {
    language: 'sv-SE',
    acceptLanguages: 'sv-SE,sv,en-US,en',
    timezone: 'Europe/Stockholm',
    latitude: 59.3293,
    longitude: 18.0686,
  },
  SG: {
    language: 'en-SG',
    acceptLanguages: 'en-SG,zh-SG,en-US,en',
    timezone: 'Asia/Singapore',
    latitude: 1.3521,
    longitude: 103.8198,
  },
  SI: {
    language: 'sl-SI',
    acceptLanguages: 'sl-SI,sl,en-US,en',
    timezone: 'Europe/Ljubljana',
    latitude: 46.0569,
    longitude: 14.5058,
  },
  SK: {
    language: 'sk-SK',
    acceptLanguages: 'sk-SK,sk,en-US,en',
    timezone: 'Europe/Bratislava',
    latitude: 48.1486,
    longitude: 17.1077,
  },
  TH: {
    language: 'th-TH',
    acceptLanguages: 'th-TH,th,en-US,en',
    timezone: 'Asia/Bangkok',
    latitude: 13.7563,
    longitude: 100.5018,
  },
  TR: {
    language: 'tr-TR',
    acceptLanguages: 'tr-TR,tr,en-US,en',
    timezone: 'Europe/Istanbul',
    latitude: 41.0082,
    longitude: 28.9784,
  },
  TW: {
    language: 'zh-TW',
    acceptLanguages: 'zh-TW,zh,en-US,en',
    timezone: 'Asia/Taipei',
    latitude: 25.033,
    longitude: 121.5654,
  },
  UA: {
    language: 'uk-UA',
    acceptLanguages: 'uk-UA,uk,en-US,en',
    timezone: 'Europe/Kyiv',
    latitude: 50.4501,
    longitude: 30.5234,
  },
  US: {
    language: 'en-US',
    acceptLanguages: 'en-US,en',
    timezone: 'America/New_York',
    latitude: 40.7128,
    longitude: -74.006,
  },
  VN: {
    language: 'vi-VN',
    acceptLanguages: 'vi-VN,vi,en-US,en',
    timezone: 'Asia/Ho_Chi_Minh',
    latitude: 10.8231,
    longitude: 106.6297,
  },
  ZA: {
    language: 'en-ZA',
    acceptLanguages: 'en-ZA,en-GB,en-US,en',
    timezone: 'Africa/Johannesburg',
    latitude: -26.2041,
    longitude: 28.0473,
  },
})

/**
 * 按 ISO 3166-1 alpha-2 国家码查询默认语言、Accept-Language、时区与经纬度。
 * @param {string | undefined | null} countryCode
 * @returns {CountryLocaleInfo | undefined}
 */
export function localeForCountry(countryCode) {
  if (typeof countryCode !== 'string') return undefined
  const key = countryCode.trim().toUpperCase()
  if (!key) return undefined
  return COUNTRY_LOCALES[key]
}

export const FALLBACK_FINGERPRINT_LOCALE = Object.freeze({
  language: 'en-US',
  acceptLanguages: 'en-US,en',
  timezone: 'UTC',
})

const ENGLISH_REGIONS = new Set(['US', 'GB', 'AU', 'CA', 'IN', 'IE', 'NZ', 'ZA', 'SG', 'PH', 'KE', 'NG'])

/**
 * 规范化语言标签（如 en_us → en-US，zh_Hant → zh-TW，fr → fr-FR）。
 * @param {string | undefined | null} lang
 * @returns {string | undefined}
 */
export function normalizeLocale(lang) {
  if (typeof lang !== 'string' || !lang.trim()) return undefined
  const cleaned = lang.trim().replace(/_/g, '-').split(';')[0].trim()
  if (!cleaned) return undefined
  let locale
  try {
    locale = new Intl.Locale(cleaned)
  } catch {
    return undefined
  }
  const language = locale.language?.toLowerCase()
  if (!language || language === 'und') return undefined
  let region = locale.region?.toUpperCase()
  if (language === 'zh' && !region) {
    region = locale.script === 'Hant' ? 'TW' : 'CN'
  }
  if (!region) {
    try {
      region = locale.maximize().region?.toUpperCase()
    } catch {
      // 忽略无法 maximize 的语言标签
    }
  }
  if (language === 'en' && (!region || !ENGLISH_REGIONS.has(region))) {
    region = 'US'
  }
  return region && /^(?:[A-Z]{2}|d{3})$/.test(region) ? `${language}-${region}` : language
}

export const browserLanguageTag = normalizeLocale

/**
 * 为指定主语言生成合理的 Accept-Language 字符串。
 * @param {string} language
 * @returns {string}
 */
export function acceptLanguagesForLanguage(language) {
  const normalized = normalizeLocale(language) ?? language
  const known = Object.values(COUNTRY_LOCALES).find((locale) => locale.language === normalized)
  if (known) return known.acceptLanguages
  const base = normalized.split('-')[0]
  return [...new Set(base === 'en' ? [normalized, 'en-US', 'en'] : [normalized, base, 'en-US', 'en'])].join(
    ',',
  )
}

/**
 * 校验 IANA 时区名称是否受当前运行时支持。
 * @param {string | undefined | null} value
 * @returns {string | undefined}
 */
export function validTimeZone(value) {
  if (typeof value !== 'string' || !value.trim() || value === 'Etc/Unknown') return undefined
  const tz = value.trim()
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz }).format()
    return tz
  } catch {
    return undefined
  }
}

/**
 * 计算 IANA 时区在给定时刻相对 UTC 的偏移分钟数（东区为正，西区为负）。
 * @param {string} timeZone
 * @param {Date} [date]
 * @returns {number | undefined}
 */
export function timezoneOffsetMinutes(timeZone, date = new Date()) {
  const valid = validTimeZone(timeZone)
  if (!valid) return undefined
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: valid,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    }).formatToParts(date)
    const map = Object.fromEntries(parts.map((p) => [p.type, p.value]))
    const asUtc = Date.UTC(
      Number(map.year),
      Number(map.month) - 1,
      Number(map.day),
      Number(map.hour),
      Number(map.minute),
      Number(map.second),
    )
    return Math.round((asUtc - date.getTime()) / 60000)
  } catch {
    return undefined
  }
}

/**
 * 从系统语言与时区信息构建默认指纹地区配置。
 * @param {{ languages?: string[], timezone?: string }} [info]
 */
export function fingerprintLocaleFromSystem(info) {
  const languages = Array.isArray(info?.languages) ? info.languages : []
  const language = languages.map(normalizeLocale).find(Boolean) ?? FALLBACK_FINGERPRINT_LOCALE.language
  return {
    language,
    acceptLanguages: acceptLanguagesForLanguage(language),
    timezone: validTimeZone(info?.timezone) ?? FALLBACK_FINGERPRINT_LOCALE.timezone,
  }
}

export function runtimeSystemLocaleInfo() {
  let timezone = ''
  try {
    timezone = Intl.DateTimeFormat().resolvedOptions().timeZone ?? ''
  } catch {
    // 忽略
  }
  const languages = globalThis.navigator?.languages
  return { languages: Array.isArray(languages) ? [...languages] : [], timezone }
}

/** @type {{ language: string, acceptLanguages: string, timezone: string } | undefined} */
let systemFingerprintLocale

/**
 * @param {{ language: string, acceptLanguages: string, timezone: string } | undefined} locale
 */
export function setSystemFingerprintLocale(locale) {
  systemFingerprintLocale = locale
}

export function defaultFingerprintLocale() {
  return systemFingerprintLocale ?? fingerprintLocaleFromSystem(runtimeSystemLocaleInfo())
}
