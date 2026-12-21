#!/usr/bin/env node
/**
 * electron@45.8.2 的 npm 包不再自带 postinstall 脚本，
 * 仅 `npm install` 不会下载 Electron 二进制（node_modules/electron/dist 与 path.txt 均缺失），
 * 会导致 `npm start` 与 desktop.e2e.mjs Suite A 直接失败。
 * 本脚本作为 app 的 postinstall 钩子：已安装则跳过，缺失时调用 electron 自带 install.js。
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const appDir = join(dirname(fileURLToPath(import.meta.url)), '..')
const electronDir = join(appDir, 'node_modules', 'electron')
const pathFile = join(electronDir, 'path.txt')
const installScript = join(electronDir, 'install.js')

// 生产依赖裁剪时 electron 可能不存在，此时无需处理
if (!existsSync(electronDir) || !existsSync(installScript)) {
  process.exit(0)
}

if (existsSync(pathFile)) {
  const rel = readFileSync(pathFile, 'utf8').trim()
  const exe = join(electronDir, 'dist', rel)
  if (rel && existsSync(exe)) {
    console.log(`[ensure-electron] Electron binary already installed: ${rel}`)
    process.exit(0)
  }
}

console.log('[ensure-electron] Electron binary missing, downloading via electron/install.js ...')
const res = spawnSync(process.execPath, [installScript], {
  cwd: appDir,
  stdio: 'inherit',
  windowsHide: true,
})
if (res.status !== 0) {
  console.error(
    '[ensure-electron] Failed to download Electron binary. ' +
      'Check network access, or run `node app/node_modules/electron/install.js` manually.',
  )
  process.exit(res.status ?? 1)
}
