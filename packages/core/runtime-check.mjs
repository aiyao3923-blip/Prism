import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)

/**
 * 解析 Node 版本号字符串（支持带或不带前导 v）。
 * @param {string} rawVersion
 * @returns {{ major: number, minor: number, patch: number, normalized: string } | null}
 */
function parseNodeVersion(rawVersion) {
  if (typeof rawVersion !== 'string') return null
  const trimmed = rawVersion.trim().replace(/^[vV]/, '')
  const match = /^(\d+)\.(\d+)(?:\.(\d+))?/.exec(trimmed)
  if (!match) return null
  const major = Number(match[1])
  const minor = Number(match[2])
  const patch = match[3] !== undefined ? Number(match[3]) : 0
  if (!Number.isInteger(major) || !Number.isInteger(minor) || !Number.isInteger(patch)) {
    return null
  }
  return { major, minor, patch, normalized: trimmed }
}

/**
 * 校验当前运行时满足 Node.js 最低版本要求，且内置 node:sqlite (DatabaseSync) 可正常打开并查询。
 * @param {{ minMajor?: number, minMinor?: number, currentVersion?: string }} [options]
 * @returns {{ ok: true, nodeVersion: string, sqliteVersion: string }}
 */
export function assertRuntimeCompatibility({
  minMajor = 22,
  minMinor = 13,
  currentVersion = process.versions.node,
} = {}) {
  const parsed = parseNodeVersion(currentVersion)
  if (!parsed) {
    throw new Error(
      `Invalid Node.js version string: "${String(currentVersion)}". ` +
        `Spectra requires Node.js >= ${minMajor}.${minMinor}.0 with built-in node:sqlite support. ` +
        `Please upgrade Node.js from https://nodejs.org/.`,
    )
  }

  const versionOk = parsed.major > minMajor || (parsed.major === minMajor && parsed.minor >= minMinor)
  if (!versionOk) {
    throw new Error(
      `Unsupported Node.js version ${parsed.normalized}. ` +
        `Spectra requires Node.js >= ${minMajor}.${minMinor}.0 (for built-in node:sqlite). ` +
        `Please upgrade Node.js to v${minMajor}.${minMinor}.0 or newer.`,
    )
  }

  let sqliteModule
  try {
    sqliteModule = require('node:sqlite')
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err)
    throw new Error(
      `Failed to load built-in "node:sqlite" module on Node.js ${parsed.normalized}: ${reason}. ` +
        `Please upgrade to Node.js >= ${minMajor}.${minMinor}.0 without disabling SQLite support.`,
    )
  }

  const DatabaseSync = sqliteModule?.DatabaseSync
  if (typeof DatabaseSync !== 'function') {
    throw new Error(
      `Built-in "node:sqlite" does not export DatabaseSync on Node.js ${parsed.normalized}. ` +
        `Please upgrade to Node.js >= ${minMajor}.${minMinor}.0.`,
    )
  }

  let db
  try {
    db = new DatabaseSync(':memory:')
    const row = db.prepare('SELECT sqlite_version() AS version').get()
    const sqliteVersion = row && typeof row.version === 'string' ? row.version : ''
    if (!sqliteVersion) {
      throw new Error('SELECT sqlite_version() returned an empty version string')
    }
    return {
      ok: true,
      nodeVersion: parsed.normalized,
      sqliteVersion,
    }
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err)
    throw new Error(
      `Built-in "node:sqlite" health check failed on Node.js ${parsed.normalized}: ${reason}. ` +
        `Please verify your Node.js installation (>= ${minMajor}.${minMinor}.0).`,
    )
  } finally {
    if (db && typeof db.close === 'function') {
      try {
        db.close()
      } catch {
        // 忽略关闭内存库时的兜底异常
      }
    }
  }
}
