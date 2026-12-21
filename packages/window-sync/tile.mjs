/**
 * Spectra v2 多窗口同步布局算法（支持单屏平铺、层叠、跨屏多显示器与 DPI scaleFactor 感知）。
 */

import { ValidationError } from '../core/errors.mjs'

export const DEFAULT_SETTINGS = Object.freeze({
  syncClicks: true,
  syncTyping: true,
  syncKeys: true,
  syncScroll: true,
  syncNavigation: true,
  syncTabs: true,
  delayMinMs: 0,
  delayMaxMs: 120,
})

/**
 * 轻量异步延迟。
 * @param {number} milliseconds
 * @returns {Promise<void>}
 */
export function delay(milliseconds) {
  if (!Number.isFinite(milliseconds) || milliseconds <= 0) return Promise.resolve()
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, milliseconds)
    timer.unref?.()
  })
}

/**
 * 归一化并校验多窗口同步配置。
 * @param {Record<string, any> | null | undefined} raw
 */
export function normalizedSettings(raw) {
  const value = raw && typeof raw === 'object' ? raw : {}
  const min = value.delayMinMs === undefined ? DEFAULT_SETTINGS.delayMinMs : Number(value.delayMinMs)
  const max = value.delayMaxMs === undefined ? DEFAULT_SETTINGS.delayMaxMs : Number(value.delayMaxMs)
  if (!Number.isInteger(min) || !Number.isInteger(max) || min < 0 || max < min || max > 5000) {
    throw new ValidationError('同步延迟必须为 0 到 5000 毫秒的整数，且最大值不能小于最小值', {
      details: { reasonCode: 'INVALID_SYNC_DELAY', delayMinMs: min, delayMaxMs: max },
    })
  }
  return {
    syncClicks: value.syncClicks !== false,
    syncTyping: value.syncTyping !== false,
    syncKeys: value.syncKeys !== false,
    syncScroll: value.syncScroll !== false,
    syncNavigation: value.syncNavigation !== false,
    syncTabs: value.syncTabs !== false,
    delayMinMs: min,
    delayMaxMs: max,
  }
}

/**
 * 规范化工作区矩形。
 * @param {Record<string, any>} area
 */
function normalizeWorkArea(area) {
  if (!area || typeof area !== 'object') {
    throw new ValidationError('workArea 必须是包含 width / height 的对象')
  }
  const x = Number.isFinite(Number(area.x)) ? Number(area.x) : 0
  const y = Number.isFinite(Number(area.y)) ? Number(area.y) : 0
  const width = Number(area.width)
  const height = Number(area.height)
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    throw new ValidationError('workArea 的 width 与 height 必须为正数')
  }
  const scaleFactor =
    Number.isFinite(Number(area.scaleFactor)) && Number(area.scaleFactor) > 0 ? Number(area.scaleFactor) : 1
  return { x, y, width, height, scaleFactor }
}

/**
 * 单屏窗口平铺/层叠布局计算（保留 computeTileBounds 导出名，同时兼容 v2 与旧版参数顺序）。
 * - v2 签名：`computeTileBounds(count, workArea, { layout = 'grid', platform = process.platform, gap, minWidth = 320, minHeight = 240 })`
 * - 兼容签名：`computeTileBounds(idsArray, layout, workArea, platform)`
 *
 * @param {number | unknown[]} countOrIds
 * @param {Record<string, any> | string} workAreaOrLayout
 * @param {{
 *   layout?: 'grid' | 'overlap' | 'cascade' | 'horizontal' | 'vertical',
 *   platform?: string,
 *   gap?: number,
 *   minWidth?: number,
 *   minHeight?: number,
 * } | Record<string, any>} [optionsOrArea]
 * @param {string} [legacyPlatform]
 * @returns {Array<{ left: number, top: number, width: number, height: number }>}
 */
export function computeTileBounds(countOrIds, workAreaOrLayout, optionsOrArea = {}, legacyPlatform) {
  let count
  let rawArea
  let layout = 'grid'
  /** @type {string} */
  let platform = process.platform
  let gapOverride
  let minWidth = 320
  let minHeight = 240

  if (Array.isArray(countOrIds)) {
    // 兼容旧版 computeTileBounds(ids, layout, area, platform)
    count = countOrIds.length
    layout = typeof workAreaOrLayout === 'string' ? workAreaOrLayout : 'grid'
    rawArea = optionsOrArea
    platform = legacyPlatform ?? process.platform
  } else {
    count = Math.floor(Number(countOrIds) || 0)
    rawArea = workAreaOrLayout
    const opts = optionsOrArea && typeof optionsOrArea === 'object' ? optionsOrArea : {}
    layout = String(opts.layout ?? 'grid')
    platform = opts.platform ?? process.platform
    gapOverride = opts.gap
    minWidth = Math.max(120, Math.floor(Number(opts.minWidth ?? 320) || 320))
    minHeight = Math.max(120, Math.floor(Number(opts.minHeight ?? 240) || 240))
  }

  if (count <= 0) return []

  const area = normalizeWorkArea(/** @type {Record<string, any>} */ (rawArea))
  const gap =
    gapOverride !== undefined && Number.isFinite(Number(gapOverride))
      ? Math.max(0, Math.floor(Number(gapOverride)))
      : platform === 'win32'
        ? 0
        : 10

  if (layout === 'overlap' || layout === 'cascade') {
    const width = Math.max(Math.max(520, minWidth), Math.floor(area.width * 0.76))
    const height = Math.max(Math.max(420, minHeight), Math.floor(area.height * 0.78))
    const stepX = 28
    const stepY = 28
    const result = []
    for (let i = 0; i < count; i += 1) {
      result.push({
        left: Math.round(area.x + gap + i * stepX),
        top: Math.round(area.y + gap + i * stepY),
        width: Math.min(Math.round(area.width), width),
        height: Math.min(Math.round(area.height), height),
      })
    }
    return result
  }

  let columns
  let rows
  if (layout === 'vertical') {
    columns = count
    rows = 1
  } else if (layout === 'horizontal') {
    columns = 1
    rows = count
  } else {
    columns = Math.ceil(Math.sqrt(count))
    rows = Math.ceil(count / columns)
  }

  const width = Math.max(minWidth, Math.floor((area.width - gap * (columns + 1)) / columns))
  const height = Math.max(minHeight, Math.floor((area.height - gap * (rows + 1)) / rows))

  const result = []
  for (let i = 0; i < count; i += 1) {
    const col = i % columns
    const row = Math.floor(i / columns)
    result.push({
      left: Math.round(area.x + gap + col * (width + gap)),
      top: Math.round(area.y + gap + row * (height + gap)),
      width,
      height,
    })
  }
  return result
}

/**
 * 将 N 个窗口按多块显示器的逻辑面积权重智能分配到各块显示器。
 * @param {number} count
 * @param {Array<{ logicalArea: number }>} displays
 * @returns {number[]}
 */
function allocateWindowsAcrossDisplays(count, displays) {
  const n = displays.length
  if (n === 1) return [count]

  const totalArea = displays.reduce((acc, d) => acc + Math.max(1, d.logicalArea), 0)
  const rawQuotas = displays.map((d) => (count * Math.max(1, d.logicalArea)) / totalArea)
  const counts = rawQuotas.map((q) => Math.floor(q))
  const remaining = count - counts.reduce((acc, c) => acc + c, 0)

  // 最大余数法（Hamilton Method）分配剩余窗口
  const remainders = rawQuotas
    .map((q, idx) => ({ idx, rem: q - counts[idx], area: displays[idx].logicalArea }))
    .sort((a, b) => b.rem - a.rem || b.area - a.area || a.idx - b.idx)

  for (let i = 0; i < remaining; i += 1) {
    counts[remainders[i % remainders.length].idx] += 1
  }

  return counts
}

/**
 * 跨屏 DPI 感知多显示器窗口平铺计算：
 * - 将 N 个窗口按各显示器有效逻辑面积智能分配到多块显示器 workArea
 * - 支持按各显示器 `scaleFactor` 修正 DPI 坐标（支持 logical DIP 与 physical 两种坐标空间）
 *
 * @param {number} count
 * @param {Array<{
 *   id?: string | number,
 *   workArea?: { x?: number, y?: number, width: number, height: number },
 *   x?: number,
 *   y?: number,
 *   width?: number,
 *   height?: number,
 *   scaleFactor?: number,
 * }>} displays
 * @param {{
 *   layout?: 'grid' | 'overlap' | 'cascade' | 'horizontal' | 'vertical',
 *   platform?: string,
 *   gap?: number,
 *   minWidth?: number,
 *   minHeight?: number,
 *   inputUnits?: 'dip' | 'physical',
 *   outputUnits?: 'dip' | 'physical',
 * }} [options]
 * @returns {Array<{
 *   left: number,
 *   top: number,
 *   width: number,
 *   height: number,
 *   displayId: string,
 *   displayIndex: number,
 *   scaleFactor: number,
 *   logicalBounds: { left: number, top: number, width: number, height: number },
 *   physicalBounds: { left: number, top: number, width: number, height: number },
 * }>}
 */
export function computeMultiDisplayTileBounds(count, displays, options = {}) {
  const totalCount = Math.floor(Number(count) || 0)
  if (totalCount <= 0) return []

  if (!Array.isArray(displays) || displays.length === 0) {
    throw new ValidationError('computeMultiDisplayTileBounds 需要至少 1 块显示器信息')
  }

  const inputUnits = options.inputUnits === 'physical' ? 'physical' : 'dip'
  const outputUnits = options.outputUnits === 'physical' ? 'physical' : 'dip'

  const normalizedDisplays = displays.map((raw, index) => {
    const areaSource = raw?.workArea && typeof raw.workArea === 'object' ? raw.workArea : raw
    const baseArea = normalizeWorkArea(areaSource)
    const scaleFactor =
      Number.isFinite(Number(raw?.scaleFactor)) && Number(raw.scaleFactor) > 0
        ? Number(raw.scaleFactor)
        : baseArea.scaleFactor

    // 统一先转换到逻辑 DIP 工作区计算布局，消除高分屏与 100% 屏混排时的视觉尺寸失衡
    const dipArea =
      inputUnits === 'physical'
        ? {
            x: Math.round(baseArea.x / scaleFactor),
            y: Math.round(baseArea.y / scaleFactor),
            width: Math.max(1, Math.round(baseArea.width / scaleFactor)),
            height: Math.max(1, Math.round(baseArea.height / scaleFactor)),
          }
        : {
            x: Math.round(baseArea.x),
            y: Math.round(baseArea.y),
            width: Math.round(baseArea.width),
            height: Math.round(baseArea.height),
          }

    return {
      id: raw?.id !== undefined ? String(raw.id) : `display-${index}`,
      index,
      scaleFactor,
      dipArea,
      logicalArea: dipArea.width * dipArea.height,
    }
  })

  const allocations = allocateWindowsAcrossDisplays(totalCount, normalizedDisplays)
  const results = []

  for (let i = 0; i < normalizedDisplays.length; i += 1) {
    const disp = normalizedDisplays[i]
    const subCount = allocations[i]
    if (subCount <= 0) continue

    const sf = disp.scaleFactor
    const logicalBoundsList = computeTileBounds(subCount, disp.dipArea, {
      layout: options.layout ?? 'grid',
      platform: options.platform ?? process.platform,
      gap: options.gap,
      minWidth: options.minWidth ?? 320,
      minHeight: options.minHeight ?? 240,
    })

    for (const lb of logicalBoundsList) {
      // 按显示器各自的 scaleFactor 进行像素对齐与物理坐标换算
      const relLeft = lb.left - disp.dipArea.x
      const relTop = lb.top - disp.dipArea.y
      const physicalBounds = {
        left: Math.round(disp.dipArea.x * sf + relLeft * sf),
        top: Math.round(disp.dipArea.y * sf + relTop * sf),
        width: Math.round(lb.width * sf),
        height: Math.round(lb.height * sf),
      }

      const active = outputUnits === 'physical' ? physicalBounds : lb
      results.push({
        left: active.left,
        top: active.top,
        width: active.width,
        height: active.height,
        displayId: disp.id,
        displayIndex: disp.index,
        scaleFactor: sf,
        logicalBounds: lb,
        physicalBounds,
      })
    }
  }

  return results
}
