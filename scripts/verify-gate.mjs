#!/usr/bin/env node
/**
 * Spectra v2 统一严格退出码门禁脚本
 * 退出码约定：
 *   0 - 全部必选检查、测试、覆盖率与静态门禁通过
 *   1 - 单元测试 / 集成测试 / E2E 测试失败
 *   2 - 核心包覆盖率低于阈值或上下文/包体预算超限
 *   3 - 静态门禁（Biome / TypeScript / Hygiene / 桌面端构建）失败
 *   4 - 严格模式（--strict）下存在必选套件被跳过或缺失
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { gzipSync } from 'node:zlib'

const args = process.argv.slice(2)
const getArg = (flag, fallback) => {
  const i = args.indexOf(flag)
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback
}

const phase = getArg('--phase', '5')
const phaseNum = Number(phase)
const strict = args.includes('--strict')
const skipBuild = args.includes('--skip-build')
// --phase 5 --strict 默认自动执行全部 4 套实机 E2E，同时兼容显式 --e2e 参数
const withE2e = args.includes('--e2e') || (phaseNum >= 5 && strict)

const PHASE_COVERAGE_SCOPES = {
  1: 'packages/core/runtime-check.mjs,packages/core/errors.mjs,packages/core/redaction.mjs,packages/core/schema.mjs,packages/core/paths.mjs,packages/storage,packages/daemon,packages/api',
  2: 'packages/core/runtime-check.mjs,packages/core/errors.mjs,packages/core/redaction.mjs,packages/core/schema.mjs,packages/core/paths.mjs,packages/core/cdp,packages/storage,packages/daemon,packages/api,packages/fingerprint,packages/kernels,packages/extensions,packages/launcher',
  3: 'packages',
  4: 'packages',
  5: 'packages',
}

function runStep(name, cmd, cmdArgs, failCode, { rejectSkipped = false, extraEnv = null } = {}) {
  console.log(`\n=== [GATE:${name}] ${cmd} ${cmdArgs.join(' ')} ===`)
  const useShell = process.platform === 'win32' && cmd.endsWith('.cmd')
  const env = extraEnv ? { ...process.env, ...extraEnv } : process.env
  if (rejectSkipped) {
    const res = spawnSync(cmd, cmdArgs, { encoding: 'utf8', shell: useShell, env, windowsHide: true })
    if (res.stdout) process.stdout.write(res.stdout)
    if (res.stderr) process.stderr.write(res.stderr)
    if (res.status !== 0) {
      console.error(`GATE FAILED [${name}] with exit ${res.status} -> mapping to exit ${failCode}`)
      process.exit(failCode)
    }
    const combined = `${res.stdout ?? ''}\n${res.stderr ?? ''}`
    const skipMatch = combined.match(/^ℹ skipped (\d+)/m)
    const skippedCount = skipMatch ? Number(skipMatch[1]) : 0
    if (skippedCount > 0) {
      console.error(
        `GATE FAILED [${name}]: detected ${skippedCount} skipped test(s) in --strict mode -> exit 4`,
      )
      process.exit(4)
    }
    return
  }
  const res = spawnSync(cmd, cmdArgs, { stdio: 'inherit', shell: useShell, env, windowsHide: true })
  if (res.status !== 0) {
    console.error(`GATE FAILED [${name}] with exit ${res.status} -> mapping to exit ${failCode}`)
    process.exit(failCode)
  }
}

function requireFileOrExit(filePath, label) {
  if (!existsSync(filePath)) {
    if (strict) {
      console.error(`Missing required ${label} in strict mode: ${filePath}`)
      process.exit(4)
    }
    console.warn(`[WARN] Skipping missing ${label} (non-strict): ${filePath}`)
    return false
  }
  return true
}

function checkRendererBundleBudget(maxBytes = 300 * 1024) {
  const assetsDir = 'app/dist/renderer/assets'
  if (!existsSync(assetsDir)) {
    console.error('Missing app/dist/renderer/assets; build desktop renderer first.')
    process.exit(strict ? 4 : 2)
  }
  const files = readdirSync(assetsDir).filter((f) => /\.(js|css)$/.test(f))
  let totalGzip = 0
  for (const file of files) {
    totalGzip += gzipSync(readFileSync(join(assetsDir, file)), { level: 9 }).length
  }
  console.log(
    `\n=== [GATE:renderer-bundle-budget] ${files.length} assets, gzip=${totalGzip} B (${(totalGzip / 1024).toFixed(2)} KB) / max=${(maxBytes / 1024).toFixed(0)} KB ===`,
  )
  if (totalGzip > maxBytes) {
    console.error(`GATE FAILED [renderer-bundle-budget]: ${totalGzip} > ${maxBytes}`)
    process.exit(2)
  }
}

// 直接以 node 执行 npm-cli.js，避免 Windows 下 shell:true 的 DEP0190 与参数转义风险
const npmCliJs = join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js')
const useNodeNpm = existsSync(npmCliJs)
function runNpm(name, npmArgs, failCode, opts) {
  if (useNodeNpm) return runStep(name, process.execPath, [npmCliJs, ...npmArgs], failCode, opts)
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm'
  return runStep(name, npmCmd, npmArgs, failCode, opts)
}

// 1. 静态门禁与桌面端新鲜构建（Exit 3）
runNpm('biome', ['run', phaseNum >= 5 ? 'lint:all' : 'lint'], 3)
runNpm('typecheck-packages', ['run', 'typecheck:packages'], 3)
if (phaseNum >= 4) {
  runNpm('typecheck-app', ['run', 'typecheck:app'], 3)
}
runStep('hygiene', process.execPath, ['scripts/hygiene-check.mjs'], 3)

if (phaseNum >= 4 && (strict || !skipBuild)) {
  runNpm('build-app', ['--prefix', 'app', 'run', 'build'], 3)
}

// 2. 独立单元测试执行（Exit 1）+ 全分母覆盖率门禁（Exit 2）
const scope = PHASE_COVERAGE_SCOPES[phase] ?? 'packages'
if (!existsSync('test/unit')) {
  if (strict) {
    console.error('Missing required unit test directory in strict mode: test/unit')
    process.exit(4)
  }
} else {
  const unitTests = readdirSync('test/unit', { recursive: true })
    .map(String)
    .filter((f) => f.endsWith('.test.mjs'))
    .map((f) => join('test/unit', f))
    .sort()
  if (unitTests.length === 0) {
    if (strict) {
      console.error('No unit test files found under test/unit in strict mode')
      process.exit(4)
    }
  } else {
    // 先独立执行单测（单测失败严格映射退出码 1，strict 模式下存在 skipped 直接退出 4）
    runStep('unit-tests', process.execPath, ['--test', ...unitTests], 1, { rejectSkipped: strict })
    // 再执行全分母覆盖率度量（覆盖率不足严格映射退出码 2）
    if (requireFileOrExit('scripts/measure-coverage.mjs', 'coverage script')) {
      runStep(
        'coverage',
        process.execPath,
        [
          'scripts/measure-coverage.mjs',
          '--include',
          scope,
          '--tests',
          'test/unit',
          '--require-all-loaded',
          '--min-pct',
          '80',
        ],
        2,
      )
    }
  }
}

// 3. 固定必选集成测试清单（--strict 下缺失任意必选套件直接退出 4，失败映射退出码 1）
const requiredIntegFiles = []
if (phaseNum >= 1) requiredIntegFiles.push('test/integration/phase1-daemon-security.test.mjs')
if (phaseNum >= 2) requiredIntegFiles.push('test/integration/phase2-proxy-stealth-live.test.mjs')
if (phaseNum >= 3) {
  requiredIntegFiles.push('test/integration/phase3-mcp-concurrency-live.test.mjs')
  requiredIntegFiles.push('test/integration/r3-real-daemon-mcp-e2e.test.mjs')
}

const runnableIntegFiles = requiredIntegFiles.filter((file) => requireFileOrExit(file, 'integration test'))
if (runnableIntegFiles.length > 0) {
  runStep(
    'integration-tests',
    process.execPath,
    ['--test', '--test-timeout=90000', ...runnableIntegFiles],
    1,
    {
      rejectSkipped: strict,
      extraEnv: strict ? { SPECTRA_REQUIRE_CHROME: '1' } : null,
    },
  )
} else if (strict && requiredIntegFiles.length > 0) {
  process.exit(4)
}

// 4. 上下文与桌面端包体预算门禁（Exit 2）
if (phaseNum >= 3 && requireFileOrExit('scripts/measure-token-budget.mjs', 'token budget script')) {
  runStep(
    'token-budget',
    process.execPath,
    ['scripts/measure-token-budget.mjs', '--mode', 'v2', '--max-bytes', '19800'],
    2,
  )
}
if (phaseNum >= 4) {
  checkRendererBundleBudget(300 * 1024)
}

// 5. 全量 4 套实机 E2E 套件（--phase 5 --strict 默认自动执行，亦兼容 --e2e）
if (withE2e) {
  // desktop.e2e.mjs Suite B 依赖 dist/win-unpacked 打包产物：干净机器/目标机器上自动生成，避免残留过期 dist
  runNpm('pack-app', ['--prefix', 'app', 'run', 'pack:dir'], 3)
  const e2eScripts = [
    'verify/e2e/benchmark.mjs',
    'verify/e2e/window-sync.e2e.mjs',
    'verify/e2e/anti-detect.e2e.mjs',
    'verify/e2e/desktop.e2e.mjs',
  ]
  for (const script of e2eScripts) {
    if (!requireFileOrExit(script, 'E2E script')) continue
    runStep(`e2e:${script}`, process.execPath, [script], 1)
  }
}

console.log(`\nALL PHASE ${phase} GATES PASSED (exit 0)`)
