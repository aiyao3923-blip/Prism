import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { FuseV1Options, FuseVersion, flipFuses } from '@electron/fuses'

/**
 * electron-builder afterPack 钩子：
 * 1. 应用 Electron Fuses：禁用 RunAsNode / NodeOptions / NodeCliInspect，
 *    启用 OnlyLoadAppFromAsar + EnableEmbeddedAsarIntegrityValidation（B2/R3-B5 安全基线）；
 *    二进制缺失时直接抛错阻断打包，绝不静默跳过。
 * 2. 随包置入独立 Node >= 24 LTS 运行时（resources/runtime/node.exe）并写入 SHA-256 校验文件
 *    （resources/runtime/node.sha256）与 CLI PATH shim（bin/spectra.cmd），
 *    保证无系统 Node 的干净机器 100% 冷启动运行 Daemon / CLI / MCP。
 */
export default async function afterPack(context) {
  const { appOutDir, electronPlatformName, packager } = context
  const productFilename = packager.appInfo.productFilename

  const binaryPath =
    electronPlatformName === 'win32'
      ? join(appOutDir, `${productFilename}.exe`)
      : electronPlatformName === 'darwin'
        ? join(appOutDir, `${productFilename}.app`, 'Contents', 'MacOS', productFilename)
        : join(appOutDir, packager.executableName)

  if (!existsSync(binaryPath)) {
    throw new Error(`[afterPack] Electron binary not found for Fuse flipping: ${binaryPath}`)
  }

  await flipFuses(binaryPath, {
    version: FuseVersion.V1,
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableCookieEncryption]: true,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
    [FuseV1Options.OnlyLoadAppFromAsar]: true,
  })
  console.log(
    '[afterPack] Applied Electron Fuses (RunAsNode=false, OnlyLoadAppFromAsar=true, EnableEmbeddedAsarIntegrityValidation=true):',
    binaryPath,
  )

  // 随包置入独立 Node >= 24 运行时、SHA-256 留证与 CLI PATH shim（B2 闭环）
  const resourcesDir =
    electronPlatformName === 'darwin'
      ? join(appOutDir, `${productFilename}.app`, 'Contents', 'Resources')
      : join(appOutDir, 'resources')
  const runtimeDir = join(resourcesDir, 'runtime')
  mkdirSync(runtimeDir, { recursive: true })

  const nodeSrc = process.env.SPECTRA_BUNDLE_NODE_PATH || process.execPath
  if (!existsSync(nodeSrc)) {
    throw new Error(`[afterPack] Standalone Node binary not found: ${nodeSrc}`)
  }

  const nodeVersionText = execFileSync(nodeSrc, ['-v'], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 10_000,
  }).trim()
  const verMatch = /^v(\d+)\./.exec(nodeVersionText)
  const majorVersion = verMatch ? Number(verMatch[1]) : 0
  if (!Number.isInteger(majorVersion) || majorVersion < 24) {
    throw new Error(
      `[afterPack] Bundled standalone Node runtime must be >= v24 (got '${nodeVersionText}' from ${nodeSrc})`,
    )
  }

  const nodeFileName = electronPlatformName === 'win32' ? 'node.exe' : 'node'
  const nodeDest = join(runtimeDir, nodeFileName)
  copyFileSync(nodeSrc, nodeDest)

  const nodeSha256 = createHash('sha256').update(readFileSync(nodeDest)).digest('hex')
  const shaFile = join(runtimeDir, 'node.sha256')
  writeFileSync(shaFile, `${nodeSha256}  ${nodeFileName}\n`, 'utf8')
  console.log(
    `[afterPack] Bundled standalone Node ${nodeVersionText} (${nodeSha256.slice(0, 16)}...) -> ${nodeDest}`,
  )

  const binDir = join(appOutDir, 'bin')
  mkdirSync(binDir, { recursive: true })
  if (electronPlatformName === 'win32') {
    const shim = [
      '@echo off',
      'setlocal',
      'set "BASE=%~dp0.."',
      '"%BASE%\\resources\\runtime\\node.exe" "%BASE%\\resources\\app-core\\packages\\cli\\bin.mjs" %*',
      '',
    ].join('\r\n')
    writeFileSync(join(binDir, 'spectra.cmd'), shim, 'utf8')
    console.log('[afterPack] Wrote Windows CLI PATH shim:', join(binDir, 'spectra.cmd'))
  } else {
    const relResources =
      electronPlatformName === 'darwin' ? `${productFilename}.app/Contents/Resources` : 'resources'
    const shim = [
      '#!/usr/bin/env sh',
      'BASE="$(cd "$(dirname "$0")/.." && pwd)"',
      `exec "$BASE/${relResources}/runtime/node" "$BASE/${relResources}/app-core/packages/cli/bin.mjs" "$@"`,
      '',
    ].join('\n')
    writeFileSync(join(binDir, 'spectra'), shim, { mode: 0o755 })
  }

  // 额外校验：确保 app-core 已位于 ASAR 外部
  const daemonEntry = resolve(resourcesDir, 'app-core', 'packages', 'daemon', 'index.mjs')
  if (!existsSync(daemonEntry)) {
    throw new Error(`Missing external daemon entry in extraResources: ${daemonEntry}`)
  }
}
