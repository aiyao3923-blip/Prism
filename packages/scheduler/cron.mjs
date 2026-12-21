/**
 * Spectra v2 零依赖 5 段 Cron 解析与 IANA 时区求解器（修复 N18：彻底落地时区语义）。
 * - 支持标准 5 段 `<min> <hour> <dom> <month> <dow>` 与宏 `@hourly/@daily/@weekly/@monthly/@yearly`
 * - 支持 `*`、`* /n`、`a-b/n`、`a-b`、`a,b`、`JAN-DEC`、`SUN-SAT`、`0/7=Sun`
 * - 遵循 Vixie Cron 规范：DOM 与 DOW 同时受限时取 OR，单方受限时取 AND
 * - 支持 `scheduleKind: 'once' | 'interval' | 'cron'`
 * - 基于 `Intl.DateTimeFormat` 缓存 + 位图 Field-Skipping 跳步 + DST 安全反推：
 *   - Spring-Forward 春跳缺失时刻自动顺延至有效时刻
 *   - Fall-Back 秋回重复时刻优先首次触发且绝不重复触发
 *   - 4 年闰年搜索上界 + 2000 步安全上限防死循环
 */

import { ValidationError } from '../core/errors.mjs'

const MAX_CACHE_ENTRIES = 256
const MAX_SEARCH_YEARS = 4
const MAX_SEARCH_STEPS = 2000
const MAX_PREVIEW_COUNT = 100
const MIN_INTERVAL_MS = 100

const CRON_MACROS = Object.freeze({
  '@hourly': '0 * * * *',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@weekly': '0 0 * * 0',
  '@monthly': '0 0 1 * *',
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
})

const MONTH_NAMES = Object.freeze({
  JAN: 1,
  FEB: 2,
  MAR: 3,
  APR: 4,
  MAY: 5,
  JUN: 6,
  JUL: 7,
  AUG: 8,
  SEP: 9,
  OCT: 10,
  NOV: 11,
  DEC: 12,
})

const DOW_NAMES = Object.freeze({
  SUN: 0,
  MON: 1,
  TUE: 2,
  WED: 3,
  THU: 4,
  FRI: 5,
  SAT: 6,
})

const DURATION_UNITS_MS = Object.freeze({
  ms: 1,
  s: 1000,
  sec: 1000,
  m: 60_000,
  min: 60_000,
  h: 3_600_000,
  hr: 3_600_000,
  d: 86_400_000,
})

/** @type {Map<string, Intl.DateTimeFormat>} */
const formatterCache = new Map()
/** @type {Map<string, boolean>} */
const tzValidityCache = new Map()

/**
 * 校验 IANA 时区标识是否合法（带 LRU 上限缓存）。
 * @param {unknown} tz
 * @returns {boolean}
 */
export function isValidTimezone(tz) {
  if (typeof tz !== 'string') return false
  const trimmed = tz.trim()
  if (!trimmed || trimmed.length > 100) return false
  if (tzValidityCache.has(trimmed)) {
    return tzValidityCache.get(trimmed) === true
  }
  let valid = false
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: trimmed })
    valid = true
  } catch {
    valid = false
  }
  if (tzValidityCache.size >= MAX_CACHE_ENTRIES) {
    const firstKey = tzValidityCache.keys().next().value
    if (firstKey !== undefined) tzValidityCache.delete(firstKey)
  }
  tzValidityCache.set(trimmed, valid)
  return valid
}

/**
 * 获取缓存的指定时区 `Intl.DateTimeFormat` 实例（固定 h23 小时制）。
 * @param {string} tz
 * @returns {Intl.DateTimeFormat}
 */
function getFormatter(tz) {
  let fmt = formatterCache.get(tz)
  if (fmt) return fmt
  if (!isValidTimezone(tz)) {
    throw new ValidationError(`无效的 IANA 时区: ${tz}`, {
      details: { reasonCode: 'INVALID_TIMEZONE', timezone: tz },
    })
  }
  fmt = new Intl.DateTimeFormat('en-US', {
    timeZone: tz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  })
  if (formatterCache.size >= MAX_CACHE_ENTRIES) {
    const firstKey = formatterCache.keys().next().value
    if (firstKey !== undefined) formatterCache.delete(firstKey)
  }
  formatterCache.set(tz, fmt)
  return fmt
}

/**
 * 将 UTC 毫秒时间戳拆解为目标 IANA 时区的本地墙钟字段。
 * @param {number} epochMs
 * @param {string} tz
 * @returns {{ year: number, month: number, day: number, hour: number, minute: number, second: number }}
 */
function getLocalParts(epochMs, tz) {
  const parts = getFormatter(tz).formatToParts(new Date(epochMs))
  let year = 0
  let month = 1
  let day = 1
  let hour = 0
  let minute = 0
  let second = 0
  for (const part of parts) {
    switch (part.type) {
      case 'year':
        year = Number.parseInt(part.value, 10)
        break
      case 'month':
        month = Number.parseInt(part.value, 10)
        break
      case 'day':
        day = Number.parseInt(part.value, 10)
        break
      case 'hour':
        hour = Number.parseInt(part.value, 10)
        break
      case 'minute':
        minute = Number.parseInt(part.value, 10)
        break
      case 'second':
        second = Number.parseInt(part.value, 10)
        break
      default:
        break
    }
  }
  if (hour === 24) hour = 0
  return { year, month, day, hour, minute, second }
}

/**
 * 计算指定 UTC 毫秒时刻在目标时区下的偏移量（local - utc，毫秒）。
 * @param {number} epochMs
 * @param {string} tz
 * @returns {number}
 */
function getTzOffsetMs(epochMs, tz) {
  const truncatedSecMs = Math.floor(epochMs / 1000) * 1000
  const p = getLocalParts(truncatedSecMs, tz)
  const localAsUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second, 0)
  return localAsUtc - truncatedSecMs
}

/**
 * 将本地墙钟时间 `(year, month, day, hour, minute)` 安全反推为 UTC 毫秒时间戳：
 * - 常规时刻：返回唯一匹配 `epochMs`
 * - Fall-Back 秋回重复时刻：收集所有匹配并按升序排序，仅返回首次触发时刻（绝不二次重复）
 * - Spring-Forward 春跳缺失时刻：按跳变前偏移量自动向后顺延至首个有效 UTC 时刻
 *
 * @param {number} year
 * @param {number} month
 * @param {number} day
 * @param {number} hour
 * @param {number} minute
 * @param {string} tz
 * @returns {{ epochMs: number, kind: 'exact' | 'fall_back_first' | 'spring_forward_shifted' }}
 */
function resolveLocalWallTimeToUtc(year, month, day, hour, minute, tz) {
  const utcGuess = Date.UTC(year, month - 1, day, hour, minute, 0, 0)
  const off0 = getTzOffsetMs(utcGuess, tz)
  const est = utcGuess - off0

  // 探测估测时刻前后 ±3 小时（覆盖全球 30m/45m/1h/2h 所有夏令时跳变幅度）
  const offBefore = getTzOffsetMs(est - 3 * 3_600_000, tz)
  const offMid = getTzOffsetMs(est, tz)
  const offAfter = getTzOffsetMs(est + 3 * 3_600_000, tz)
  const candidateOffsets = [...new Set([offBefore, offMid, offAfter])]

  /** @type {number[]} */
  const matches = []
  for (const offset of candidateOffsets) {
    const candidateUtc = utcGuess - offset
    const check = getLocalParts(candidateUtc, tz)
    if (
      check.year === year &&
      check.month === month &&
      check.day === day &&
      check.hour === hour &&
      check.minute === minute
    ) {
      matches.push(candidateUtc)
    }
  }

  if (matches.length > 0) {
    matches.sort((a, b) => a - b)
    return {
      epochMs: matches[0],
      kind: matches.length > 1 ? 'fall_back_first' : 'exact',
    }
  }

  // Spring-Forward 缺失时刻：使用跳变前偏移量向前顺延（如 02:30 EST -> 03:30 EDT）
  const shiftedUtc = utcGuess - offBefore
  return {
    epochMs: shiftedUtc,
    kind: 'spring_forward_shifted',
  }
}

/**
 * 解析单个 Cron 字段中的数值或英文缩写（JAN-DEC / SUN-SAT）。
 * @param {string} token
 * @param {number} min
 * @param {number} max
 * @param {Record<string, number> | null} aliases
 * @param {boolean} allowSevenAsZero
 * @returns {number}
 */
function parseAtom(token, min, max, aliases, allowSevenAsZero) {
  const upper = token.trim().toUpperCase()
  if (!upper) {
    throw new ValidationError(`Cron 字段包含空值: "${token}"`)
  }
  if (aliases && Object.hasOwn(aliases, upper)) {
    return aliases[upper]
  }
  if (!/^\d+$/.test(upper)) {
    throw new ValidationError(`Cron 字段包含非法标记: "${token}"`)
  }
  let val = Number.parseInt(upper, 10)
  if (allowSevenAsZero && val === 7) {
    val = 0
  }
  const upperBound = allowSevenAsZero ? 7 : max
  if (val < min || val > upperBound) {
    throw new ValidationError(`Cron 数值 ${token} 超出允许范围 [${min}, ${max}]`)
  }
  return val
}

/**
 * 解析单个 Cron 字段为紧凑位图（Uint8Array）和有序值数组。
 * @param {string} field
 * @param {{ min: number, max: number, aliases?: Record<string, number> | null, allowSevenAsZero?: boolean, fieldName: string }} spec
 */
function parseCronField(field, { min, max, aliases = null, allowSevenAsZero = false, fieldName }) {
  const raw = String(field ?? '').trim()
  if (!raw) {
    throw new ValidationError(`Cron ${fieldName} 字段不能为空`)
  }

  const isWildcard = raw === '*'
  const bitmap = new Uint8Array(max + 1)
  const items = raw.split(',')

  for (const item of items) {
    const trimmed = item.trim()
    if (!trimmed) {
      throw new ValidationError(`Cron ${fieldName} 字段存在空逗号项: "${raw}"`)
    }

    const slashParts = trimmed.split('/')
    if (slashParts.length > 2) {
      throw new ValidationError(`Cron ${fieldName} 步长语法非法: "${trimmed}"`)
    }

    const rangePart = slashParts[0]
    let step = 1
    if (slashParts.length === 2) {
      if (!/^\d+$/.test(slashParts[1])) {
        throw new ValidationError(`Cron ${fieldName} 步长必须是正整数: "${trimmed}"`)
      }
      step = Number.parseInt(slashParts[1], 10)
      if (step <= 0 || step > max - min + 1) {
        throw new ValidationError(`Cron ${fieldName} 步长超出有效范围: "${trimmed}"`)
      }
    }

    let start = min
    let end = max

    if (rangePart === '*') {
      start = min
      end = max
    } else if (rangePart.includes('-')) {
      const bounds = rangePart.split('-')
      if (bounds.length !== 2) {
        throw new ValidationError(`Cron ${fieldName} 区间语法非法: "${trimmed}"`)
      }
      const rawStart = parseAtom(bounds[0], min, max, aliases, false)
      // 对 dow 区间支持如 FRI-SUN (5-7) 或 5-7
      let rawEnd
      if (allowSevenAsZero && bounds[1].trim() === '7') {
        rawEnd = 7
      } else {
        rawEnd = parseAtom(bounds[1], min, max, aliases, false)
      }
      if (allowSevenAsZero && rawStart === 7) {
        start = 0
      } else {
        start = rawStart
      }
      if (rawEnd < start) {
        throw new ValidationError(`Cron ${fieldName} 区间起点大于终点: "${trimmed}"`)
      }
      end = rawEnd
    } else {
      const single = parseAtom(rangePart, min, max, aliases, allowSevenAsZero)
      start = single
      end = slashParts.length === 2 ? max : single
    }

    for (let v = start; v <= end; v += step) {
      const normalized = allowSevenAsZero && v === 7 ? 0 : v
      if (normalized >= min && normalized <= max) {
        bitmap[normalized] = 1
      }
    }
  }

  /** @type {number[]} */
  const values = []
  for (let v = min; v <= max; v += 1) {
    if (bitmap[v] === 1) values.push(v)
  }

  if (values.length === 0) {
    throw new ValidationError(`Cron ${fieldName} 字段未产生任何有效匹配值: "${raw}"`)
  }

  return { bitmap, values, isWildcard }
}

/**
 * 解析标准 5 段 Cron 表达式或宏（`@hourly/@daily/@weekly/@monthly/@yearly`）。
 * @param {string} expr
 */
export function parseCronExpression(expr) {
  if (typeof expr !== 'string' || !expr.trim()) {
    throw new ValidationError('Cron 表达式必须是非空字符串', {
      details: { reasonCode: 'INVALID_CRON_EXPRESSION' },
    })
  }

  const trimmed = expr.trim()
  const lower = trimmed.toLowerCase()
  const expanded = Object.hasOwn(CRON_MACROS, lower) ? CRON_MACROS[lower] : trimmed
  const parts = expanded.split(/\s+/)

  if (parts.length !== 5) {
    throw new ValidationError(
      `仅支持标准 5 段 Cron 表达式 (<min> <hour> <dom> <month> <dow>)，收到 ${parts.length} 段: "${expr}"`,
      { details: { reasonCode: 'INVALID_CRON_EXPRESSION', expr } },
    )
  }

  const minute = parseCronField(parts[0], { min: 0, max: 59, fieldName: 'minute' })
  const hour = parseCronField(parts[1], { min: 0, max: 23, fieldName: 'hour' })
  const dom = parseCronField(parts[2], { min: 1, max: 31, fieldName: 'day-of-month' })
  const month = parseCronField(parts[3], {
    min: 1,
    max: 12,
    aliases: MONTH_NAMES,
    fieldName: 'month',
  })
  const dow = parseCronField(parts[4], {
    min: 0,
    max: 6,
    aliases: DOW_NAMES,
    allowSevenAsZero: true,
    fieldName: 'day-of-week',
  })

  return {
    raw: trimmed,
    normalized: expanded,
    minutes: minute.values,
    hours: hour.values,
    doms: dom.values,
    months: month.values,
    dows: dow.values,
    minuteBitmap: minute.bitmap,
    hourBitmap: hour.bitmap,
    domBitmap: dom.bitmap,
    monthBitmap: month.bitmap,
    dowBitmap: dow.bitmap,
    domWildcard: dom.isWildcard,
    dowWildcard: dow.isWildcard,
  }
}

/**
 * 解析 interval 周期表达式（支持 `500ms` / `30s` / `5m` / `2h` / `1d` 或正整数毫秒字符串）。
 * @param {string | number} expr
 * @returns {number}
 */
export function parseIntervalExpression(expr) {
  if (typeof expr === 'number') {
    if (!Number.isFinite(expr) || expr < MIN_INTERVAL_MS) {
      throw new ValidationError(`间隔调度周期必须 >= ${MIN_INTERVAL_MS}ms`, {
        details: { reasonCode: 'INVALID_INTERVAL_EXPRESSION', expr },
      })
    }
    return Math.floor(expr)
  }

  if (typeof expr !== 'string' || !expr.trim()) {
    throw new ValidationError('间隔调度表达式必须是非空字符串', {
      details: { reasonCode: 'INVALID_INTERVAL_EXPRESSION' },
    })
  }

  const trimmed = expr.trim().toLowerCase()
  if (/^\d+$/.test(trimmed)) {
    const ms = Number.parseInt(trimmed, 10)
    if (!Number.isFinite(ms) || ms < MIN_INTERVAL_MS) {
      throw new ValidationError(`间隔调度周期必须 >= ${MIN_INTERVAL_MS}ms: "${expr}"`, {
        details: { reasonCode: 'INVALID_INTERVAL_EXPRESSION', expr },
      })
    }
    return ms
  }

  const match = trimmed.match(/^(\d+)\s*(ms|sec|s|min|m|hr|h|d)$/)
  if (!match) {
    throw new ValidationError(`无效的间隔调度表达式（示例：30s、5m、2h、1d、60000）: "${expr}"`, {
      details: { reasonCode: 'INVALID_INTERVAL_EXPRESSION', expr },
    })
  }

  const amount = Number.parseInt(match[1], 10)
  const unitMs = DURATION_UNITS_MS[match[2]]
  const totalMs = amount * unitMs
  if (!Number.isFinite(totalMs) || totalMs < MIN_INTERVAL_MS) {
    throw new ValidationError(`间隔调度周期必须 >= ${MIN_INTERVAL_MS}ms: "${expr}"`, {
      details: { reasonCode: 'INVALID_INTERVAL_EXPRESSION', expr },
    })
  }
  return totalMs
}

/**
 * 将 afterMs 参数归一化为毫秒时间戳。
 * @param {number | Date | string | undefined} afterMs
 * @returns {number}
 */
function normalizeAfterMs(afterMs) {
  if (afterMs === undefined || afterMs === null) return Date.now()
  if (afterMs instanceof Date) {
    const t = afterMs.getTime()
    if (!Number.isFinite(t)) throw new ValidationError('无效的起始时间 Date')
    return t
  }
  if (typeof afterMs === 'string') {
    const t = Date.parse(afterMs)
    if (!Number.isFinite(t)) throw new ValidationError(`无效的起始时间字符串: ${afterMs}`)
    return t
  }
  if (typeof afterMs === 'number' && Number.isFinite(afterMs)) {
    return afterMs
  }
  throw new ValidationError('afterMs 必须是有效时间戳、Date 或 ISO 字符串')
}

/**
 * 计算公历指定年月的天数。
 * @param {number} year
 * @param {number} month 1..12
 * @returns {number}
 */
function daysInMonth(year, month) {
  return new Date(Date.UTC(year, month, 0)).getUTCDate()
}

/**
 * 计算公历日期的星期几（0=周日 .. 6=周六）。
 * @param {number} year
 * @param {number} month 1..12
 * @param {number} day 1..31
 * @returns {number}
 */
function dayOfWeek(year, month, day) {
  return new Date(Date.UTC(year, month - 1, day)).getUTCDay()
}

/**
 * 在位图中查找 `>= start` 的最小置位索引；不存在返回 -1。
 * @param {Uint8Array} bitmap
 * @param {number} start
 * @param {number} max
 * @returns {number}
 */
function nextSetBit(bitmap, start, max) {
  for (let i = start; i <= max; i += 1) {
    if (bitmap[i] === 1) return i
  }
  return -1
}

/**
 * 判断某公历日期是否满足 Vixie Cron DOM + DOW 约束：
 * - DOM 与 DOW 均受限时取 OR
 * - 其余情况取 AND
 * @param {ReturnType<typeof parseCronExpression>} parsed
 * @param {number} year
 * @param {number} month
 * @param {number} day
 * @returns {boolean}
 */
function dayMatchesCron(parsed, year, month, day) {
  const domMatch = parsed.domBitmap[day] === 1
  const dowMatch = parsed.dowBitmap[dayOfWeek(year, month, day)] === 1
  if (!parsed.domWildcard && !parsed.dowWildcard) {
    return domMatch || dowMatch
  }
  return domMatch && dowMatch
}

/**
 * 使用 Field-Skipping 位图跳步 + DST 安全反推求解下一个严格晚于 `afterMs` 的 Cron 触发时刻。
 * @param {ReturnType<typeof parseCronExpression>} parsed
 * @param {string} timezone
 * @param {number} afterMs
 * @returns {string | null}
 */
function solveNextCronRunIso(parsed, timezone, afterMs) {
  // 校验时区并预热缓存
  getFormatter(timezone)

  // 从 afterMs 所在本地时间的下一整分钟起步（确保严格晚于 afterMs）
  const baseParts = getLocalParts(afterMs, timezone)
  let year = baseParts.year
  let month = baseParts.month
  let day = baseParts.day
  let hour = baseParts.hour
  let minute = baseParts.minute + 1

  const maxYear = year + MAX_SEARCH_YEARS
  const firstMonth = parsed.months[0]
  const firstHour = parsed.hours[0]
  const firstMinute = parsed.minutes[0]

  const normalizeCarry = () => {
    if (minute > 59) {
      minute = 0
      hour += 1
    }
    if (hour > 23) {
      hour = 0
      day += 1
    }
    let dim = daysInMonth(year, month)
    while (day > dim) {
      day -= dim
      month += 1
      if (month > 12) {
        month = 1
        year += 1
      }
      dim = daysInMonth(year, month)
    }
  }

  normalizeCarry()

  for (let step = 0; step < MAX_SEARCH_STEPS; step += 1) {
    if (year > maxYear) return null

    // 1. Month Field-Skip
    const nextMonth = nextSetBit(parsed.monthBitmap, month, 12)
    if (nextMonth === -1) {
      year += 1
      month = firstMonth
      day = 1
      hour = firstHour
      minute = firstMinute
      continue
    }
    if (nextMonth !== month) {
      month = nextMonth
      day = 1
      hour = firstHour
      minute = firstMinute
    }

    // 2. Day Field-Skip（按 Vixie Cron DOM+DOW 语义扫描当月合法日）
    const dim = daysInMonth(year, month)
    let matchedDay = -1
    for (let d = day; d <= dim; d += 1) {
      if (dayMatchesCron(parsed, year, month, d)) {
        matchedDay = d
        break
      }
    }
    if (matchedDay === -1) {
      month += 1
      if (month > 12) {
        month = 1
        year += 1
      }
      day = 1
      hour = firstHour
      minute = firstMinute
      continue
    }
    if (matchedDay !== day) {
      day = matchedDay
      hour = firstHour
      minute = firstMinute
    }

    // 3. Hour Field-Skip
    const nextHour = nextSetBit(parsed.hourBitmap, hour, 23)
    if (nextHour === -1) {
      day += 1
      hour = firstHour
      minute = firstMinute
      normalizeCarry()
      continue
    }
    if (nextHour !== hour) {
      hour = nextHour
      minute = firstMinute
    }

    // 4. Minute Field-Skip
    const nextMinute = nextSetBit(parsed.minuteBitmap, minute, 59)
    if (nextMinute === -1) {
      hour += 1
      minute = firstMinute
      normalizeCarry()
      continue
    }
    minute = nextMinute

    // 5. DST 安全反推（春跳顺延，秋回仅取首次且不重复）
    const resolved = resolveLocalWallTimeToUtc(year, month, day, hour, minute, timezone)
    if (resolved.epochMs > afterMs) {
      return new Date(resolved.epochMs).toISOString()
    }

    // 若首次出现已 <= afterMs（例如当前处于 Fall-Back 第二次重复小时），推进到下一候选分钟
    minute += 1
    normalizeCarry()
  }

  return null
}

/**
 * 计算下一次触发时间（ISO-8601 UTC 字符串；无未来触发返回 `null`）。
 * @param {{
 *   scheduleKind: 'once' | 'interval' | 'cron',
 *   scheduleExpr: string | number,
 *   timezone?: string,
 *   afterMs?: number | Date | string,
 * }} options
 * @returns {string | null}
 */
export function computeNextRunAt({ scheduleKind, scheduleExpr, timezone = 'Etc/UTC', afterMs = Date.now() }) {
  const kind = String(scheduleKind ?? '')
    .trim()
    .toLowerCase()
  const baseMs = normalizeAfterMs(afterMs)
  const tz = typeof timezone === 'string' && timezone.trim() ? timezone.trim() : 'Etc/UTC'

  if (!isValidTimezone(tz)) {
    throw new ValidationError(`无效的 IANA 时区: ${tz}`, {
      details: { reasonCode: 'INVALID_TIMEZONE', timezone: tz },
    })
  }

  if (kind === 'once') {
    const targetMs =
      typeof scheduleExpr === 'number'
        ? scheduleExpr
        : /^\d{10,}$/.test(String(scheduleExpr ?? '').trim())
          ? Number.parseInt(String(scheduleExpr).trim(), 10)
          : Date.parse(String(scheduleExpr ?? ''))
    if (!Number.isFinite(targetMs)) {
      throw new ValidationError(`once 调度表达式必须是有效的 ISO 时间戳: "${scheduleExpr}"`, {
        details: { reasonCode: 'INVALID_ONCE_EXPRESSION', scheduleExpr },
      })
    }
    return targetMs > baseMs ? new Date(targetMs).toISOString() : null
  }

  if (kind === 'interval') {
    const intervalMs = parseIntervalExpression(scheduleExpr)
    return new Date(baseMs + intervalMs).toISOString()
  }

  if (kind === 'cron') {
    const parsed = parseCronExpression(String(scheduleExpr ?? ''))
    return solveNextCronRunIso(parsed, tz, baseMs)
  }

  throw new ValidationError(`不支持的 scheduleKind: "${scheduleKind}"（仅允许 once / interval / cron）`, {
    details: { reasonCode: 'INVALID_SCHEDULE_KIND', scheduleKind },
  })
}

/**
 * 预览未来 N 次调度触发时间（严格单调递增）。
 * @param {{
 *   scheduleKind: 'once' | 'interval' | 'cron',
 *   scheduleExpr: string | number,
 *   timezone?: string,
 *   count?: number,
 *   afterMs?: number | Date | string,
 * }} options
 * @returns {string[]}
 */
export function previewScheduleRuns({
  scheduleKind,
  scheduleExpr,
  timezone = 'Etc/UTC',
  count = 5,
  afterMs = Date.now(),
}) {
  const safeCount = Number(count)
  if (!Number.isInteger(safeCount) || safeCount < 1 || safeCount > MAX_PREVIEW_COUNT) {
    throw new ValidationError(`preview count 必须是 1..${MAX_PREVIEW_COUNT} 之间的整数`, {
      details: { reasonCode: 'INVALID_PREVIEW_COUNT', count },
    })
  }

  let cursorMs = normalizeAfterMs(afterMs)
  /** @type {string[]} */
  const runs = []

  for (let i = 0; i < safeCount; i += 1) {
    const nextIso = computeNextRunAt({
      scheduleKind,
      scheduleExpr,
      timezone,
      afterMs: cursorMs,
    })
    if (!nextIso) break
    const nextMs = Date.parse(nextIso)
    if (!Number.isFinite(nextMs) || nextMs <= cursorMs) break
    runs.push(nextIso)
    cursorMs = nextMs
  }

  return runs
}
