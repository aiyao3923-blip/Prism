import { execFileSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, userInfo } from 'node:os'
import { basename, dirname, join, posix, resolve, win32 } from 'node:path'

/**
 * 按目标平台选择路径实现（确保跨平台单元测试在任意宿主机均输出目标平台规范路径）。
 * @param {string} platform
 */
function pathFor(platform) {
  return platform === 'win32' ? win32 : posix
}

/**
 * 跨平台解析 Spectra 数据根目录：
 * 1. SPECTRA_DATA_DIR 环境变量优先
 * 2. Windows: %LOCALAPPDATA%/Spectra
 * 3. macOS: ~/Library/Application Support/Spectra
 * 4. Linux / 其他 POSIX: $XDG_DATA_HOME/spectra 或 ~/.local/share/spectra
 * @param {{
 *   env?: Record<string, string | undefined>,
 *   platform?: string,
 *   homeDir?: string,
 * }} [options]
 * @returns {string}
 */
export function resolveDataDir({ env = process.env, platform = process.platform, homeDir = homedir() } = {}) {
  const p = pathFor(platform)
  const override = env.SPECTRA_DATA_DIR?.trim()
  if (override) return p.resolve(override)

  if (platform === 'win32') {
    const base = env.LOCALAPPDATA?.trim() || p.join(homeDir, 'AppData', 'Local')
    return p.resolve(p.join(base, 'Spectra'))
  }

  if (platform === 'darwin') {
    return p.resolve(p.join(homeDir, 'Library', 'Application Support', 'Spectra'))
  }

  const xdg = env.XDG_DATA_HOME?.trim()
  if (xdg) return p.resolve(p.join(xdg, 'spectra'))
  return p.resolve(p.join(homeDir, '.local', 'share', 'spectra'))
}

/**
 * 解析密钥与凭据保险库目录。
 * @param {Parameters<typeof resolveDataDir>[0]} [options]
 * @returns {string}
 */
export function resolveVaultDir(options = {}) {
  const p = pathFor(options.platform ?? process.platform)
  return p.join(resolveDataDir(options), 'vault')
}

/**
 * 解析运行时状态目录（PID、socket、锁文件等）。
 * @param {Parameters<typeof resolveDataDir>[0]} [options]
 * @returns {string}
 */
export function resolveRuntimeDir(options = {}) {
  const p = pathFor(options.platform ?? process.platform)
  return p.join(resolveDataDir(options), 'runtime')
}

/**
 * 解析日志目录。
 * @param {Parameters<typeof resolveDataDir>[0]} [options]
 * @returns {string}
 */
export function resolveLogsDir(options = {}) {
  const p = pathFor(options.platform ?? process.platform)
  return p.join(resolveDataDir(options), 'logs')
}

/**
 * 解析 Daemon 本地 IPC 通道路径：
 * - Windows: \\.\pipe\spectra-v2-<hash8>
 * - POSIX: <runtimeDir>/daemon.sock
 * @param {Parameters<typeof resolveDataDir>[0]} [options]
 * @returns {string}
 */
export function resolveIpcPath(options = {}) {
  const platform = options.platform ?? process.platform
  const dataDir = resolveDataDir(options)
  if (platform === 'win32') {
    const hash8 = createHash('sha256').update(dataDir.toLowerCase()).digest('hex').slice(0, 8)
    return `\\\\.\\pipe\\spectra-v2-${hash8}`
  }
  return posix.join(resolveRuntimeDir(options), 'daemon.sock')
}

/**
 * 将目标文件或目录权限收敛为仅当前用户（及 Windows SYSTEM）可访问。
 * POSIX 使用 chmod 0600（目录 0700）；Windows 最佳努力调用 icacls 移除继承并仅授权当前用户与 SYSTEM。
 * 任何异常均安全兜底，不向外抛出崩溃。
 * @param {string} targetPath
 * @returns {{ ok: boolean, method: 'chmod' | 'icacls' | 'noop', error?: string }}
 */
export function restrictPathAcl(targetPath) {
  try {
    if (!targetPath || typeof targetPath !== 'string') {
      return { ok: false, method: 'noop', error: 'Invalid target path' }
    }
    const stat = statSync(targetPath, { throwIfNoEntry: false })
    if (!stat) {
      return { ok: false, method: 'noop', error: 'Target path does not exist' }
    }

    if (process.platform !== 'win32') {
      chmodSync(targetPath, stat.isDirectory() ? 0o700 : 0o600)
      return { ok: true, method: 'chmod' }
    }

    const username = userInfo().username
    const principal = process.env.USERDOMAIN ? `${process.env.USERDOMAIN}\\${username}` : username
    const perm = stat.isDirectory() ? '(OI)(CI)F' : 'F'
    execFileSync(
      'icacls',
      [targetPath, '/inheritance:r', '/grant:r', `${principal}:${perm}`, '/grant:r', `*S-1-5-18:${perm}`],
      { stdio: 'ignore', windowsHide: true, timeout: 5000 },
    )
    return { ok: true, method: 'icacls' }
  } catch (err) {
    return {
      ok: false,
      method: process.platform === 'win32' ? 'icacls' : 'chmod',
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

/**
 * 原子写文件：同目录创建随机 .tmp.<pid>.<rand> -> 写入 -> fsync -> 可选收紧 ACL -> renameSync 替换目标。
 * @param {string} filePath
 * @param {string | Uint8Array} content
 * @param {{ restrictAcl?: boolean }} [options]
 */
export function atomicWriteFile(filePath, content, { restrictAcl = false } = {}) {
  const resolved = resolve(filePath)
  const dir = dirname(resolved)
  mkdirSync(dir, { recursive: true })

  const rand = randomBytes(6).toString('hex')
  const tmpPath = join(dir, `.${basename(resolved)}.tmp.${process.pid}.${rand}`)
  const data = typeof content === 'string' ? Buffer.from(content, 'utf8') : content
  const mode = restrictAcl ? 0o600 : 0o666

  let fd
  try {
    fd = openSync(tmpPath, 'wx', mode)
    writeFileSync(fd, data)
    fsyncSync(fd)
    closeSync(fd)
    fd = undefined

    if (restrictAcl) {
      restrictPathAcl(tmpPath)
    }

    renameSync(tmpPath, resolved)
  } catch (err) {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {
        // 忽略关闭句柄兜底异常
      }
    }
    try {
      unlinkSync(tmpPath)
    } catch {
      // 忽略清理临时文件兜底异常
    }
    throw err
  }
}

/**
 * 原子写 JSON 文件（格式化输出并以换行结尾）。
 * @param {string} filePath
 * @param {unknown} data
 * @param {{ restrictAcl?: boolean, spaces?: number }} [opts]
 */
export function atomicWriteJson(filePath, data, opts = {}) {
  const spaces = typeof opts.spaces === 'number' ? opts.spaces : 2
  const serialized = `${JSON.stringify(data, null, spaces)}\n`
  atomicWriteFile(filePath, serialized, { restrictAcl: Boolean(opts.restrictAcl) })
}
