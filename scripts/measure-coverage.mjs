#!/usr/bin/env node
/**
 * 基于 NODE_V8_COVERAGE 的全仓分母反作弊覆盖率统计脚本
 * 核心原则：以目标目录内全部非测试 .mjs 文件作为分母；未加载文件强制按 0% 计入分母！
 *
 * 用法：
 *   node scripts/measure-coverage.mjs --include packages --min-pct 0
 *   node scripts/measure-coverage.mjs --include packages/core,packages/storage,packages/daemon,packages/api --min-pct 80
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const args = process.argv.slice(2)
const getArg = (flag, fallback) => {
  const i = args.indexOf(flag)
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback
}

const includeRoots = getArg('--include', 'packages')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean)
const testTarget = getArg('--tests', 'test')
const minPct = Number(getArg('--min-pct', '0'))
const requireAllLoaded = args.includes('--require-all-loaded')
const rootDir = process.cwd()

function walkMjs(entry, acc = []) {
  const st = statSync(entry, { throwIfNoEntry: false })
  if (!st) return acc
  if (st.isFile()) {
    if (entry.endsWith('.mjs') && !entry.endsWith('.test.mjs')) acc.push(resolve(entry))
    return acc
  }
  for (const name of readdirSync(entry)) {
    if (name === 'node_modules' || name.startsWith('.')) continue
    const full = join(entry, name)
    const child = statSync(full)
    if (child.isDirectory()) walkMjs(full, acc)
    else if (name.endsWith('.mjs') && !name.endsWith('.test.mjs')) acc.push(resolve(full))
  }
  return acc
}

const denominatorFiles = [...new Set(includeRoots.flatMap((r) => walkMjs(resolve(rootDir, r))))].sort()
const covDir = mkdtempSync(join(tmpdir(), 'spectra-v8-cov-'))

try {
  const testFiles = readdirSync(resolve(rootDir, testTarget), { recursive: true })
    .map(String)
    .filter((f) => f.endsWith('.test.mjs'))
    .map((f) => resolve(rootDir, testTarget, f))
  const uniqueTests = [...new Set(testFiles)].sort()
  const run = spawnSync(process.execPath, ['--test', ...uniqueTests], {
    env: { ...process.env, NODE_V8_COVERAGE: covDir },
    encoding: 'utf8',
  })

  if (run.status !== 0) {
    console.error(run.stdout)
    console.error(run.stderr)
    process.exit(1)
  }

  // 按单个 V8 进程独立计算区间，跨进程取并集（避免进程 B 未调用某函数时的 count=0 覆盖进程 A 的 count>0）
  const covEntriesByFile = new Map()
  for (const fname of readdirSync(covDir)) {
    if (!fname.endsWith('.json')) continue
    const data = JSON.parse(readFileSync(join(covDir, fname), 'utf8'))
    for (const entry of data.result ?? []) {
      if (!entry.url?.startsWith('file://')) continue
      let filePath
      try {
        filePath = resolve(fileURLToPath(entry.url))
      } catch {
        continue
      }
      const key = process.platform === 'win32' ? filePath.toLowerCase() : filePath
      if (!covEntriesByFile.has(key)) covEntriesByFile.set(key, [])
      covEntriesByFile.get(key).push(entry.functions ?? [])
    }
  }

  let totalLines = 0
  let coveredLines = 0
  let loadedFiles = 0
  const unloadedFiles = []
  const perFile = []

  for (const file of denominatorFiles) {
    const src = readFileSync(file, 'utf8')
    const lines = src.split(/\r?\n/)
    // 计算每行起止字节偏移（仅统计非空非纯注释行）
    const lineOffsets = []
    let offset = 0
    for (let i = 0; i < lines.length; i++) {
      const start = offset
      const len = lines[i].length
      const trimmed = lines[i].trim()
      const executable =
        trimmed.length > 0 &&
        !trimmed.startsWith('//') &&
        !trimmed.startsWith('*') &&
        !trimmed.startsWith('/*') &&
        trimmed !== '{' &&
        trimmed !== '}'
      lineOffsets.push({ start, end: start + len, executable })
      offset += len + (src[start + len] === '\r' ? 2 : 1)
    }

    const key = process.platform === 'win32' ? file.toLowerCase() : file
    const processFuncLists = covEntriesByFile.get(key)
    const fileExecLines = lineOffsets.filter((l) => l.executable).length
    totalLines += fileExecLines

    if (!processFuncLists) {
      unloadedFiles.push(relative(rootDir, file).replace(/\\/g, '/'))
      perFile.push({
        file: relative(rootDir, file).replace(/\\/g, '/'),
        loaded: false,
        executableLines: fileExecLines,
        coveredLines: 0,
        pct: 0,
      })
      continue
    }

    loadedFiles++
    // 每个测试进程内按嵌套 range 精确判定每行命中，跨进程取并集（OR）
    const hitLines = new Set()
    for (const funcs of processFuncLists) {
      const ranges = funcs
        .flatMap((fn) => fn.ranges ?? [])
        .sort((a, b) => a.startOffset - b.startOffset || b.endOffset - a.endOffset)
      for (let li = 0; li < lineOffsets.length; li++) {
        if (hitLines.has(li)) continue
        const l = lineOffsets[li]
        if (!l.executable) continue
        let effectiveCount = 0
        for (const r of ranges) {
          if (r.startOffset <= l.end && r.endOffset > l.start) {
            effectiveCount = r.count
          }
        }
        if (effectiveCount > 0) hitLines.add(li)
      }
    }

    coveredLines += hitLines.size
    perFile.push({
      file: relative(rootDir, file).replace(/\\/g, '/'),
      loaded: true,
      executableLines: fileExecLines,
      coveredLines: hitLines.size,
      pct: fileExecLines ? Number(((hitLines.size / fileExecLines) * 100).toFixed(2)) : 100,
    })
  }

  const totalPct = totalLines ? Number(((coveredLines / totalLines) * 100).toFixed(2)) : 0
  const passed = totalPct >= minPct && (!requireAllLoaded || unloadedFiles.length === 0)

  const summary = {
    measuredAt: new Date().toISOString(),
    includeRoots,
    denominatorFileCount: denominatorFiles.length,
    loadedFileCount: loadedFiles,
    unloadedFileCount: unloadedFiles.length,
    totalExecutableLines: totalLines,
    coveredExecutableLines: coveredLines,
    lineCoveragePct: totalPct,
    minPctThreshold: minPct,
    requireAllLoaded,
    passed,
    unloadedFiles,
    ...(args.includes('--verbose') ? { perFile } : {}),
  }

  console.log(JSON.stringify(summary, null, 2))
  if (!passed) {
    console.error(
      `FAIL: coverage ${totalPct}% < ${minPct}% (unloaded=${unloadedFiles.length}, requireAllLoaded=${requireAllLoaded})`,
    )
    process.exit(2)
  }
} finally {
  rmSync(covDir, { recursive: true, force: true })
}
