// 品牌图标生成器（零依赖）：超采样 + 转角矩形/三角形/圆头线段，输出多尺寸 PNG 与 .ico。
// 直接运行会把候选图渲到临时目录，便于肉眼比对：node scripts/make-icon.mjs
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { deflateSync } from 'node:zlib'

const CRC_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let n = 0; n < 256; n += 1) {
    let c = n
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    table[n] = c >>> 0
  }
  return table
})()
const crc32 = (buffer) => {
  let c = 0xffffffff
  for (const byte of buffer) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}
const chunk = (type, data) => {
  const length = Buffer.alloc(4)
  length.writeUInt32BE(data.length)
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data])
  const crc = Buffer.alloc(4)
  crc.writeUInt32BE(crc32(body))
  return Buffer.concat([length, body, crc])
}
const clamp01 = (value) => Math.min(1, Math.max(0, value))
const mix = (a, b, t) => a.map((value, index) => value + (b[index] - value) * t)

function encodePng(size, rgba) {
  const raw = Buffer.alloc((size * 4 + 1) * size)
  for (let y = 0; y < size; y += 1) {
    const rowStart = y * (size * 4 + 1)
    raw[rowStart] = 0
    for (let x = 0; x < size; x += 1) {
      const offset = rowStart + 1 + x * 4
      const source = (y * size + x) * 4
      raw[offset] = rgba[source]
      raw[offset + 1] = rgba[source + 1]
      raw[offset + 2] = rgba[source + 2]
      raw[offset + 3] = rgba[source + 3]
    }
  }
  const ihdr = Buffer.alloc(13)
  ihdr.writeUInt32BE(size, 0)
  ihdr.writeUInt32BE(size, 4)
  ihdr[8] = 8
  ihdr[9] = 6
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ])
}

/* ---------- 几何（坐标归一化到 0..1） ---------- */
const insideRoundRect = (x, y, radius) => {
  const dx = Math.max(radius - x, 0, x - (1 - radius))
  const dy = Math.max(radius - y, 0, y - (1 - radius))
  return Math.hypot(dx, dy) <= radius + 1e-6
}
const edgeDistance = (px, py, ax, ay, bx, by) => {
  const vx = bx - ax
  const vy = by - ay
  const lengthSquared = vx * vx + vy * vy
  const t = lengthSquared ? clamp01(((px - ax) * vx + (py - ay) * vy) / lengthSquared) : 0
  return { distance: Math.hypot(px - (ax + vx * t), py - (ay + vy * t)), t }
}
const insideTriangle = (px, py, a, b, c) => {
  const sign = (p1, p2, p3) => (p1[0] - p3[0]) * (p2[1] - p3[1]) - (p2[0] - p3[0]) * (p1[1] - p3[1])
  const d1 = sign([px, py], a, b)
  const d2 = sign([px, py], b, c)
  const d3 = sign([px, py], c, a)
  const hasNeg = d1 < 0 || d2 < 0 || d3 < 0
  const hasPos = d1 > 0 || d2 > 0 || d3 > 0
  return !(hasNeg && hasPos)
}
// 圆头线段覆盖（半径按归一化坐标给出）
const segmentCoverage = (px, py, ax, ay, bx, by, radius) => {
  const { distance } = edgeDistance(px, py, ax, ay, bx, by)
  // 超采样下只需要硬边界：8×8/4×4 采样自然给出抗锯齿
  return distance <= radius ? 1 : 0
}

/* ---------- 方案 A：棱镜 + 光谱（主推） ---------- */
function shadePrism(x, y, detail) {
  // 背景：深色圆角方块（纵向微渐变 + 顶部高光）
  if (!insideRoundRect(x, y, 0.235)) return [0, 0, 0, 0]
  const bgTop = [26, 32, 29]
  const bgBottom = [16, 20, 19]
  let color = mix(bgTop, bgBottom, clamp01((y - 0.08) / 0.84))
  // 顶部内高光
  const gloss = clamp01(1 - Math.abs(y - 0.14) / 0.16) * 0.16
  color = color.map((value) => Math.min(255, value + gloss * 255))

  const apex = [0.455, 0.235]
  const left = [0.225, 0.735]
  const right = [0.685, 0.735]
  const inPrism = insideTriangle(x, y, apex, left, right)
  // 棱镜描边（等距轮廓）
  const nearEdge = Math.min(
    edgeDistance(x, y, ...apex, ...left).distance,
    edgeDistance(x, y, ...left, ...right).distance,
    edgeDistance(x, y, ...right, ...apex).distance,
  )
  const stroke = detail ? 0.016 : 0.03

  if (inPrism) {
    const vertical = clamp01((y - apex[1]) / (left[1] - apex[1]))
    const glass = mix([104, 176, 152], [64, 128, 110], vertical)
    // 内部斜向高光
    const sheen = clamp01(1 - Math.abs(x - 0.36 + (y - 0.42) * 1.6) / 0.16) * 0.28
    color = glass.map((value) => Math.min(255, value + sheen * 255))
  } else if (nearEdge <= stroke) {
    color = mix(color, [206, 236, 224], 0.92)
  }

  if (detail) {
    // 入射白光：从左侧进入棱镜
    const inbound = segmentCoverage(x, y, 0.075, 0.5, 0.33, 0.5, 0.018)
    if (inbound > 0) color = mix(color, [236, 244, 240], inbound * 0.95)
    // 出射三色光谱：向右下扇形
    const rays = [
      [
        [0.66, 0.56],
        [0.945, 0.4],
        [111, 211, 181],
      ],
      [
        [0.66, 0.6],
        [0.945, 0.62],
        [79, 140, 255],
      ],
      [
        [0.66, 0.64],
        [0.945, 0.86],
        [228, 179, 99],
      ],
    ]
    for (const [[ax, ay], [bx, by], rgb] of rays) {
      const coverage = segmentCoverage(x, y, ax, ay, bx, by, 0.021)
      if (coverage > 0) color = mix(color, rgb, coverage)
    }
  }
  return [...color.map((value) => Math.round(value)), 255]
}

/* ---------- 方案 B：三段光谱竖条（极简，大小尺寸都清楚） ---------- */
function shadeBars(x, y) {
  if (!insideRoundRect(x, y, 0.235)) return [0, 0, 0, 0]
  let color = mix([26, 32, 29], [16, 20, 19], clamp01((y - 0.08) / 0.84))
  const bars = [
    [0.2, 0.3, [111, 211, 181]],
    [0.34, 0.62, [79, 140, 255]],
    [0.48, 0.8, [228, 179, 99]],
  ]
  for (const [top, bottom, rgb] of bars) {
    if (x > 0.26 && x < 0.74 && y > top && y < bottom) {
      const gradient = mix(rgb, [255, 255, 255], clamp01((y - top) / (bottom - top)) * 0.22)
      color = gradient
    }
  }
  return [...color.map((value) => Math.round(value)), 255]
}

/* ---------- 方案 C：几何 S 单色渐变 ---------- */
function shadeLetter(x, y) {
  if (!insideRoundRect(x, y, 0.235)) return [0, 0, 0, 0]
  let color = mix([26, 32, 29], [16, 20, 19], clamp01((y - 0.08) / 0.84))
  const thickness = 0.13
  const path = [
    [0.7, 0.29],
    [0.3, 0.29],
    [0.3, 0.475],
    [0.7, 0.475],
    [0.7, 0.71],
    [0.3, 0.71],
  ]
  let best = 1
  for (let index = 0; index < path.length - 1; index += 1) {
    const [ax, ay] = path[index]
    const [bx, by] = path[index + 1]
    best = Math.min(best, edgeDistance(x, y, ax, ay, bx, by).distance)
  }
  if (best <= thickness / 2) {
    const t = clamp01((y - 0.24) / 0.5)
    color = mix([111, 211, 181], [228, 179, 99], t)
  }
  return [...color.map((value) => Math.round(value)), 255]
}

/* ---------- 方案 D：白光折射（勋章式，小尺寸也读得出） ---------- */
function shadeRefract(x, y, level) {
  const detail = level === 'full'
  const minimal = level === 'minimal'
  if (!insideRoundRect(x, y, 0.235)) return [0, 0, 0, 0]
  let color = mix([24, 30, 28], [13, 17, 16], clamp01((y - 0.06) / 0.88))
  const edgeShade = clamp01((Math.min(x, y, 1 - x, 1 - y) - 0.02) / 0.12)
  color = color.map((value) => value * (0.84 + 0.16 * edgeShade))

  // 等腰棱镜（略偏左，给右侧光谱留出空间）
  const apex = [0.44, 0.19]
  const left = [0.185, 0.795]
  const right = [0.695, 0.795]
  const stroke = detail ? 0.028 : 0.038
  const enterY = 0.5
  // 水平线在左右两面上的交点（按线性插值算，保证光束正好落到边界面）
  const t = (enterY - apex[1]) / (left[1] - apex[1])
  const leftX = apex[0] + (left[0] - apex[0]) * t
  const rightX = apex[0] + (right[0] - apex[0]) * t

  const nearEdge = Math.min(
    edgeDistance(x, y, ...apex, ...left).distance,
    edgeDistance(x, y, ...left, ...right).distance,
    edgeDistance(x, y, ...right, ...apex).distance,
  )
  const inPrism = insideTriangle(x, y, apex, left, right)
  if (minimal) {
    // 16px：只留实心三角（同款轮廓），去掉光束避免糊成一团
    if (inPrism) color = mix([162, 224, 201], [104, 176, 152], clamp01((y - apex[1]) / 0.62))
    return [...color.map((value) => Math.round(value)), 255]
  }
  if (!detail) {
    // 32px：实心三角 + 三色出射，入射光略去
    if (inPrism) color = mix([156, 220, 197], [100, 172, 148], clamp01((y - apex[1]) / 0.62))
  } else {
    if (inPrism) color = mix(color, [96, 158, 138], 0.12 + 0.1 * clamp01((y - apex[1]) / 0.6))
    if (nearEdge <= stroke / 2) color = [234, 244, 238]
  }

  // 入射白光：从左边缘射到左面（32px 以下略去，避免与三角混色）
  if (detail) {
    const inbound = segmentCoverage(x, y, 0.1, enterY, leftX, enterY, 0.021)
    if (inbound > 0) color = mix(color, [255, 255, 255], inbound)
  }
  // 棱镜内部光程：左面 → 右面（略暗，像穿玻璃）
  if (inPrism) {
    const inside = segmentCoverage(x, y, leftX, enterY, rightX, enterY, detail ? 0.018 : 0.04)
    if (inside > 0) color = mix(color, [206, 232, 222], inside * 0.9)
  }
  // 出射三色光谱：自右面交点向外扇开
  const spread = detail ? [0.3, 0.5, 0.72] : [0.28, 0.5, 0.74]
  const tip = 0.9
  const rays = [
    [
      [rightX, enterY],
      [tip, spread[0]],
      [111, 211, 181],
    ],
    [
      [rightX, enterY],
      [tip, spread[1]],
      [79, 140, 255],
    ],
    [
      [rightX, enterY],
      [tip, spread[2]],
      [228, 179, 99],
    ],
  ]
  for (const [[ax, ay], [bx, by], rgb] of rays) {
    const coverage = segmentCoverage(x, y, ax, ay, bx, by, detail ? 0.022 : 0.055)
    if (coverage > 0) color = mix(color, rgb, coverage)
  }
  return [...color.map((value) => Math.round(value)), 255]
}
const SHADERS = { refract: shadeRefract, prism: shadePrism, letter: shadeLetter, bars: shadeBars }

/** 超采样渲染：SS×SS 采样后按 alpha 加权平均，边缘自然抗锯齿 */
export function renderIcon(size, { design = 'prism' } = {}) {
  const shader = SHADERS[design] ?? shadePrism
  const supersample = size <= 32 ? 6 : 4
  const rgba = Buffer.alloc(size * size * 4)
  const level = size >= 48 ? 'full' : size >= 24 ? 'compact' : 'minimal'
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let r = 0
      let g = 0
      let b = 0
      let a = 0
      for (let sy = 0; sy < supersample; sy += 1) {
        for (let sx = 0; sx < supersample; sx += 1) {
          const ux = (x + (sx + 0.5) / supersample) / size
          const uy = (y + (sy + 0.5) / supersample) / size
          const [pr, pg, pb, pa] = shader(ux, uy, level)
          const alpha = pa / 255
          r += pr * alpha
          g += pg * alpha
          b += pb * alpha
          a += alpha
        }
      }
      const offset = (y * size + x) * 4
      if (a > 0) {
        rgba[offset] = Math.round(r / a)
        rgba[offset + 1] = Math.round(g / a)
        rgba[offset + 2] = Math.round(b / a)
        rgba[offset + 3] = Math.round((a / (supersample * supersample)) * 255)
      }
    }
  }
  return encodePng(size, rgba)
}

/** 打包成 .ico（PNG 负载，Windows Vista+ 支持） */
export function buildIco(sizes = [16, 32, 48, 64, 128, 256], options = {}) {
  const pngs = sizes.map((size) => ({ size, data: renderIcon(size, options) }))
  const header = Buffer.alloc(6)
  header.writeUInt16LE(0, 0)
  header.writeUInt16LE(1, 2)
  header.writeUInt16LE(pngs.length, 4)
  const entries = []
  let offset = 6 + 16 * pngs.length
  for (const { size, data } of pngs) {
    const entry = Buffer.alloc(16)
    entry[0] = size >= 256 ? 0 : size
    entry[1] = size >= 256 ? 0 : size
    entry.writeUInt16LE(1, 4)
    entry.writeUInt16LE(32, 6)
    entry.writeUInt32LE(data.length, 8)
    entry.writeUInt32LE(offset, 12)
    offset += data.length
    entries.push(entry)
  }
  return Buffer.concat([header, ...entries, ...pngs.map((png) => png.data)])
}

// 直接运行：渲候选图到临时目录，便于挑选
if (process.argv[1]?.endsWith('make-icon.mjs')) {
  const outDir = join(process.env.LOCALAPPDATA ?? process.env.TEMP ?? '.', 'Temp', 'spectra-icons')
  mkdirSync(outDir, { recursive: true })
  for (const design of Object.keys(SHADERS)) {
    for (const size of [256, 48, 32, 16]) {
      const file = join(outDir, `${design}-${size}.png`)
      writeFileSync(file, renderIcon(size, { design }))
    }
  }
  writeFileSync(join(outDir, 'spectra-prism.ico'), buildIco([16, 32, 48, 64, 128, 256], { design: 'prism' }))
  // 放大预览：把 16/32 放大 8 倍，方便看清小尺寸效果
  for (const design of Object.keys(SHADERS)) {
    for (const size of [16, 32]) {
      const png = renderIcon(size, { design })
      writeFileSync(join(outDir, `${design}-${size}-zoom.png`), png)
    }
  }
  console.log(`候选图目录：${dirname(join(outDir, 'x'))}`)
  console.log(outDir)
}
