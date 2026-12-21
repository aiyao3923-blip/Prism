// 零依赖内核与归档安全解包器：SHA-256 流式校验、ZIP/TAR 条目预检、Zip Slip/符号链接/炸弹拦截与 DFS 内核定位。
import { spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  createReadStream,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { inflateRawSync } from 'node:zlib'
import { ConflictError, ValidationError } from '../core/errors.mjs'

const ZIP_EOCD_SIG = 0x06054b50
const ZIP_CD_HEADER_SIG = 0x02014b50
const ZIP_LOCAL_HEADER_SIG = 0x04034b50
const ZIP64_LOCATOR_SIG = 0x07064b50
const ZIP64_EOCD_SIG = 0x06064b50
const MAX_EOCD_SEARCH_BYTES = 65557

const UNIX_FILE_TYPE_MASK = 0o170000
const UNIX_SYMLINK_TYPE = 0o120000
const UNIX_DIR_TYPE = 0o040000

export const DEFAULT_ARCHIVE_MAX_FILES = 50_000
export const DEFAULT_ARCHIVE_MAX_BYTES = 2 * 1024 ** 3
export const DEFAULT_ARCHIVE_MAX_RATIO = 100

/**
 * 流式计算文件 SHA-256 十六进制摘要（小写 64 位）。
 * @param {string} filePath
 * @returns {Promise<string>}
 */
export async function sha256File(filePath) {
  if (!filePath || typeof filePath !== 'string') {
    throw new ValidationError('文件路径不能为空')
  }
  const hash = createHash('sha256')
  await new Promise((resolvePromise, rejectPromise) => {
    const stream = createReadStream(filePath)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('end', resolvePromise)
    stream.on('error', rejectPromise)
  })
  return hash.digest('hex')
}

/**
 * 在缓冲区尾部查找 ZIP EOCD 记录位置。
 * @param {Buffer} buf
 * @returns {number}
 */
function findEocdOffset(buf) {
  const minOffset = Math.max(0, buf.length - MAX_EOCD_SEARCH_BYTES)
  for (let offset = buf.length - 22; offset >= minOffset; offset -= 1) {
    if (buf.readUInt32LE(offset) === ZIP_EOCD_SIG) {
      const commentLen = buf.readUInt16LE(offset + 20)
      if (offset + 22 + commentLen === buf.length) {
        return offset
      }
    }
  }
  return -1
}

/**
 * 解析 ZIP Central Directory 字节切片为条目列表。
 * @param {Buffer} cdBuf
 * @param {number} expectedCount
 */
function parseCentralDirectoryBuffer(cdBuf, expectedCount) {
  const entries = []
  let offset = 0
  while (offset + 46 <= cdBuf.length) {
    const sig = cdBuf.readUInt32LE(offset)
    if (sig !== ZIP_CD_HEADER_SIG) break

    const versionMadeBy = cdBuf.readUInt16LE(offset + 4)
    const generalPurposeBitFlag = cdBuf.readUInt16LE(offset + 8)
    const compressionMethod = cdBuf.readUInt16LE(offset + 10)
    let compressedSize = cdBuf.readUInt32LE(offset + 20)
    let uncompressedSize = cdBuf.readUInt32LE(offset + 24)
    const fileNameLen = cdBuf.readUInt16LE(offset + 28)
    const extraLen = cdBuf.readUInt16LE(offset + 30)
    const commentLen = cdBuf.readUInt16LE(offset + 32)
    const externalAttr = cdBuf.readUInt32LE(offset + 38)
    let localHeaderOffset = cdBuf.readUInt32LE(offset + 42)

    const nameStart = offset + 46
    const extraStart = nameStart + fileNameLen
    const nextOffset = extraStart + extraLen + commentLen
    if (nextOffset > cdBuf.length) {
      throw new ValidationError('ZIP 中央目录损坏：条目长度越界', {
        details: { reasonCode: 'CORRUPT_ZIP_CD' },
      })
    }

    const name = cdBuf.subarray(nameStart, extraStart).toString('utf8')

    // 解析 ZIP64 扩展字段（0x0001）
    if (
      extraLen > 0 &&
      (uncompressedSize === 0xffffffff || compressedSize === 0xffffffff || localHeaderOffset === 0xffffffff)
    ) {
      let exOff = extraStart
      const exEnd = extraStart + extraLen
      while (exOff + 4 <= exEnd) {
        const headerId = cdBuf.readUInt16LE(exOff)
        const dataSize = cdBuf.readUInt16LE(exOff + 2)
        const dataStart = exOff + 4
        if (headerId === 0x0001 && dataStart + dataSize <= exEnd) {
          let cursor = dataStart
          if (uncompressedSize === 0xffffffff && cursor + 8 <= dataStart + dataSize) {
            uncompressedSize = Number(cdBuf.readBigUInt64LE(cursor))
            cursor += 8
          }
          if (compressedSize === 0xffffffff && cursor + 8 <= dataStart + dataSize) {
            compressedSize = Number(cdBuf.readBigUInt64LE(cursor))
            cursor += 8
          }
          if (localHeaderOffset === 0xffffffff && cursor + 8 <= dataStart + dataSize) {
            localHeaderOffset = Number(cdBuf.readBigUInt64LE(cursor))
          }
          break
        }
        exOff = dataStart + dataSize
      }
    }

    const unixMode = (externalAttr >>> 16) & 0xffff
    const unixType = unixMode & UNIX_FILE_TYPE_MASK
    const isSymlink = unixType === UNIX_SYMLINK_TYPE
    const isDirectory = name.endsWith('/') || name.endsWith('\\') || unixType === UNIX_DIR_TYPE

    entries.push({
      name,
      uncompressedSize,
      compressedSize,
      compressionMethod,
      generalPurposeBitFlag,
      versionMadeBy,
      mode: unixMode & 0o777,
      isSymlink,
      isDirectory,
      localHeaderOffset,
    })

    offset = nextOffset
    if (expectedCount > 0 && entries.length >= expectedCount) break
  }

  return entries
}

/**
 * 零依赖解析内存 ZIP 缓冲区中的全部条目元数据。
 * @param {Buffer | Uint8Array} input
 */
export function listZipBufferEntries(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input)
  if (buf.length < 22) {
    throw new ValidationError('无效的 ZIP 归档：文件过小', {
      details: { reasonCode: 'INVALID_ZIP' },
    })
  }
  const eocdOffset = findEocdOffset(buf)
  if (eocdOffset < 0) {
    throw new ValidationError('无效的 ZIP 归档：找不到 EOCD 目录尾', {
      details: { reasonCode: 'INVALID_ZIP_EOCD' },
    })
  }

  let totalEntries = buf.readUInt16LE(eocdOffset + 10)
  let cdSize = buf.readUInt32LE(eocdOffset + 12)
  let cdOffset = buf.readUInt32LE(eocdOffset + 16)

  // ZIP64 支持
  if (
    (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) &&
    eocdOffset >= 20 &&
    buf.readUInt32LE(eocdOffset - 20) === ZIP64_LOCATOR_SIG
  ) {
    const zip64EocdOffset = Number(buf.readBigUInt64LE(eocdOffset - 12))
    if (
      zip64EocdOffset >= 0 &&
      zip64EocdOffset + 56 <= buf.length &&
      buf.readUInt32LE(zip64EocdOffset) === ZIP64_EOCD_SIG
    ) {
      totalEntries = Number(buf.readBigUInt64LE(zip64EocdOffset + 32))
      cdSize = Number(buf.readBigUInt64LE(zip64EocdOffset + 40))
      cdOffset = Number(buf.readBigUInt64LE(zip64EocdOffset + 48))
    }
  }

  if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > buf.length) {
    throw new ValidationError('ZIP 中央目录偏移越界', {
      details: { reasonCode: 'CORRUPT_ZIP_CD_RANGE' },
    })
  }

  return parseCentralDirectoryBuffer(buf.subarray(cdOffset, cdOffset + cdSize), totalEntries)
}

/**
 * 低内存读取磁盘 ZIP 文件的 Central Directory 条目（不加载整个大归档到内存）。
 * @param {string} zipPath
 */
function listZipFileEntries(zipPath) {
  const st = statSync(zipPath)
  if (st.size < 22) {
    throw new ValidationError('无效的 ZIP 归档：文件过小', {
      details: { reasonCode: 'INVALID_ZIP' },
    })
  }

  const fd = openSync(zipPath, 'r')
  try {
    const tailSize = Math.min(st.size, MAX_EOCD_SEARCH_BYTES)
    const tailOffset = st.size - tailSize
    const tailBuf = Buffer.allocUnsafe(tailSize)
    readSync(fd, tailBuf, 0, tailSize, tailOffset)

    const relEocd = findEocdOffset(tailBuf)
    if (relEocd < 0) {
      throw new ValidationError('无效的 ZIP 归档：找不到 EOCD 目录尾', {
        details: { reasonCode: 'INVALID_ZIP_EOCD' },
      })
    }

    let totalEntries = tailBuf.readUInt16LE(relEocd + 10)
    let cdSize = tailBuf.readUInt32LE(relEocd + 12)
    let cdOffset = tailBuf.readUInt32LE(relEocd + 16)

    if (
      (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) &&
      relEocd >= 20 &&
      tailBuf.readUInt32LE(relEocd - 20) === ZIP64_LOCATOR_SIG
    ) {
      const zip64Offset = Number(tailBuf.readBigUInt64LE(relEocd - 12))
      if (zip64Offset >= 0 && zip64Offset + 56 <= st.size) {
        const z64Buf = Buffer.allocUnsafe(56)
        readSync(fd, z64Buf, 0, 56, zip64Offset)
        if (z64Buf.readUInt32LE(0) === ZIP64_EOCD_SIG) {
          totalEntries = Number(z64Buf.readBigUInt64LE(32))
          cdSize = Number(z64Buf.readBigUInt64LE(40))
          cdOffset = Number(z64Buf.readBigUInt64LE(48))
        }
      }
    }

    if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > st.size) {
      throw new ValidationError('ZIP 中央目录偏移越界', {
        details: { reasonCode: 'CORRUPT_ZIP_CD_RANGE' },
      })
    }
    if (cdSize > 128 * 1024 * 1024) {
      throw new ValidationError('ZIP 中央目录过大，拒绝解析', {
        details: { reasonCode: 'ARCHIVE_CD_TOO_LARGE', cdSize },
      })
    }

    const cdBuf = Buffer.allocUnsafe(cdSize)
    readSync(fd, cdBuf, 0, cdSize, cdOffset)
    return parseCentralDirectoryBuffer(cdBuf, totalEntries)
  } finally {
    closeSync(fd)
  }
}

/**
 * 获取系统 tar 命令路径。
 * @param {string} [platform]
 */
function systemTarBinary(platform = process.platform) {
  if (platform === 'win32') {
    return join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe')
  }
  return 'tar'
}

/**
 * 解析 `tar -tvf` 输出行（兼容 GNU tar 与 BSD tar / Windows bsdtar）。
 * @param {string} output
 */
function parseTarVerboseListing(output) {
  const entries = []
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    // 典型格式: -rw-r--r--  0 user group  12345 Dec 19 12:00 path/to/file
    // 或符号链接: lrwxrwxrwx  0 user group      0 Dec 19 12:00 link -> target
    const typeChar = line[0]
    const isSymlink = typeChar === 'l' || typeChar === 'h'
    const isDirectory = typeChar === 'd'

    const tokens = line.split(/\s+/)
    let size = 0
    let name = ''
    if (tokens.length >= 6) {
      // GNU tar: perms owner/group size date time name...
      // BSD tar: perms links owner group size month day time/year name...
      const bsdMatch = line.match(/^[a-zA-Z?-]{10}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\d+\s+\S+\s+(.+)$/)
      const gnuMatch = line.match(/^[a-zA-Z?-]{10}\s+\S+\s+(\d+)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+(.+)$/)
      if (bsdMatch) {
        size = Number(bsdMatch[1]) || 0
        name = bsdMatch[2]
      } else if (gnuMatch) {
        size = Number(gnuMatch[1]) || 0
        name = gnuMatch[2]
      } else {
        name = tokens.slice(5).join(' ')
      }
    } else {
      name = line
    }

    if (isSymlink && name.includes(' -> ')) {
      name = name.split(' -> ')[0]
    }

    entries.push({
      name,
      uncompressedSize: size,
      compressedSize: 0,
      isSymlink,
      isDirectory: isDirectory || name.endsWith('/'),
    })
  }
  return entries
}

/**
 * 判断磁盘文件是否以 ZIP 魔数开头。
 * @param {string} filePath
 */
function isZipFile(filePath) {
  const fd = openSync(filePath, 'r')
  try {
    const head = Buffer.allocUnsafe(4)
    const bytesRead = readSync(fd, head, 0, 4, 0)
    if (bytesRead < 4) return false
    const sig = head.readUInt32LE(0)
    return sig === ZIP_LOCAL_HEADER_SIG || sig === ZIP_EOCD_SIG || sig === 0x08074b50
  } finally {
    closeSync(fd)
  }
}

/**
 * 列出 ZIP 或 TAR 归档内的全部条目信息（供安全检查与预检）。
 * @param {string} archivePath
 * @returns {Promise<Array<{ name: string, uncompressedSize: number, compressedSize: number, isSymlink: boolean, isDirectory: boolean }>>}
 */
export async function listArchiveEntries(archivePath) {
  if (!archivePath || !existsSync(archivePath)) {
    throw new ValidationError(`找不到归档文件: ${archivePath}`, {
      details: { reasonCode: 'ARCHIVE_NOT_FOUND', archivePath },
    })
  }
  if (isZipFile(archivePath)) {
    return listZipFileEntries(archivePath)
  }

  const tarBin = systemTarBinary()
  const res = spawnSync(tarBin, ['-tvf', archivePath], {
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
  })
  if (res.error || res.status !== 0) {
    throw new ValidationError(
      `无法列出归档条目: ${(res.stderr || res.error?.message || '未知错误').trim().slice(0, 200)}`,
      { details: { reasonCode: 'ARCHIVE_LIST_FAILED' } },
    )
  }
  return parseTarVerboseListing(res.stdout || '')
}

/**
 * 校验归档条目安全性：严格拦截 Zip Slip ('..')、绝对路径、符号链接、文件数上限与解压炸弹。
 * @param {Array<{ name?: string, uncompressedSize?: number, size?: number, compressedSize?: number, isSymlink?: boolean, type?: string }>} entries
 * @param {{ maxFiles?: number, maxTotalBytes?: number, maxCompressionRatio?: number }} [options]
 */
export function validateArchiveSafety(
  entries,
  {
    maxFiles = DEFAULT_ARCHIVE_MAX_FILES,
    maxTotalBytes = DEFAULT_ARCHIVE_MAX_BYTES,
    maxCompressionRatio = DEFAULT_ARCHIVE_MAX_RATIO,
  } = {},
) {
  if (!Array.isArray(entries)) {
    throw new ValidationError('归档条目列表必须是数组', {
      details: { reasonCode: 'INVALID_ARCHIVE_ENTRIES' },
    })
  }

  if (entries.length > maxFiles) {
    throw new ValidationError(`归档文件数超过安全上限 (${entries.length} > ${maxFiles})`, {
      details: { reasonCode: 'ARCHIVE_TOO_MANY_FILES', fileCount: entries.length, maxFiles },
    })
  }

  let totalBytes = 0

  for (const entry of entries) {
    const rawName = String(entry?.name ?? '')
    if (!rawName || rawName.includes('\0')) {
      throw new ValidationError('归档包含非法空路径或 NUL 字节条目', {
        details: { reasonCode: 'ARCHIVE_INVALID_PATH', entry: rawName },
      })
    }

    if (entry?.isSymlink === true || entry?.type === 'symlink') {
      throw new ValidationError(`归档包含被禁止的符号链接条目: ${rawName}`, {
        details: { reasonCode: 'ARCHIVE_SYMLINK_FORBIDDEN', entry: rawName },
      })
    }

    if (
      rawName.startsWith('/') ||
      rawName.startsWith('\\') ||
      /^[A-Za-z]:/.test(rawName) ||
      rawName.startsWith('//') ||
      rawName.startsWith('\\\\')
    ) {
      throw new ValidationError(`归档包含被禁止的绝对路径条目: ${rawName}`, {
        details: { reasonCode: 'ARCHIVE_ABSOLUTE_PATH', entry: rawName },
      })
    }

    const segments = rawName.split(/[/\\]/)
    if (segments.some((seg) => seg === '..')) {
      throw new ValidationError(`检测到 Zip Slip 路径穿越攻击: ${rawName}`, {
        details: { reasonCode: 'ARCHIVE_ZIP_SLIP', entry: rawName },
      })
    }

    // 二次锚定校验：防止变体相对路径逃逸
    const fakeRoot = resolve('/spectra-archive-sandbox')
    const normalizedRel = segments.filter((seg) => seg.length > 0 && seg !== '.').join(sep)
    const resolvedTarget = resolve(fakeRoot, normalizedRel)
    if (resolvedTarget !== fakeRoot && !resolvedTarget.startsWith(`${fakeRoot}${sep}`)) {
      throw new ValidationError(`检测到归档路径逃逸: ${rawName}`, {
        details: { reasonCode: 'ARCHIVE_ZIP_SLIP', entry: rawName },
      })
    }

    const uncompressed = Number(entry?.uncompressedSize ?? entry?.size ?? 0)
    const compressed = Number(entry?.compressedSize ?? 0)
    if (!Number.isFinite(uncompressed) || uncompressed < 0) {
      throw new ValidationError(`归档条目大小非法: ${rawName}`, {
        details: { reasonCode: 'ARCHIVE_INVALID_SIZE', entry: rawName },
      })
    }

    totalBytes += uncompressed
    if (totalBytes > maxTotalBytes) {
      throw new ValidationError(`检测到解压炸弹：归档总大小超过上限 (${totalBytes} > ${maxTotalBytes})`, {
        details: { reasonCode: 'ARCHIVE_BOMB_MAX_BYTES', totalBytes, maxTotalBytes },
      })
    }

    if (
      compressed > 0 &&
      uncompressed > 10 * 1024 * 1024 &&
      uncompressed / compressed > maxCompressionRatio
    ) {
      throw new ValidationError(
        `检测到异常高压缩比炸弹 (${Math.round(uncompressed / compressed)}x): ${rawName}`,
        {
          details: {
            reasonCode: 'ARCHIVE_BOMB_RATIO',
            entry: rawName,
            compressedSize: compressed,
            uncompressedSize: uncompressed,
            maxCompressionRatio,
          },
        },
      )
    }
  }

  return {
    ok: true,
    fileCount: entries.length,
    totalBytes,
  }
}

/**
 * 零依赖安全解压内存 ZIP 缓冲区至目标目录（用于 CRX 解包与无系统 unzip 时的兜底）。
 * @param {Buffer | Uint8Array} input
 * @param {string} destDir
 * @param {{ maxFiles?: number, maxTotalBytes?: number, maxCompressionRatio?: number }} [safetyOpts]
 */
export function extractZipBufferSafe(input, destDir, safetyOpts = {}) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input)
  const entries = listZipBufferEntries(buf)
  const maxTotalBytes = safetyOpts.maxTotalBytes ?? DEFAULT_ARCHIVE_MAX_BYTES
  validateArchiveSafety(entries, safetyOpts)

  const resolvedDest = resolve(destDir)
  mkdirSync(resolvedDest, { recursive: true })

  let actualBytesWritten = 0

  for (const entry of entries) {
    const cleanRel = entry.name
      .split(/[/\\]/)
      .filter((seg) => seg.length > 0 && seg !== '.')
      .join(sep)
    if (!cleanRel) continue

    const targetPath = resolve(resolvedDest, cleanRel)
    if (targetPath !== resolvedDest && !targetPath.startsWith(`${resolvedDest}${sep}`)) {
      throw new ValidationError(`检测到解压路径逃逸: ${entry.name}`, {
        details: { reasonCode: 'ARCHIVE_ZIP_SLIP', entry: entry.name },
      })
    }

    if (entry.isDirectory) {
      mkdirSync(targetPath, { recursive: true })
      continue
    }

    const lfhOff = entry.localHeaderOffset
    if (lfhOff + 30 > buf.length || buf.readUInt32LE(lfhOff) !== ZIP_LOCAL_HEADER_SIG) {
      throw new ValidationError(`ZIP 本地文件头损坏: ${entry.name}`, {
        details: { reasonCode: 'CORRUPT_ZIP_LOCAL_HEADER', entry: entry.name },
      })
    }

    const lfhNameLen = buf.readUInt16LE(lfhOff + 26)
    const lfhExtraLen = buf.readUInt16LE(lfhOff + 28)
    const dataStart = lfhOff + 30 + lfhNameLen + lfhExtraLen
    const dataEnd = dataStart + entry.compressedSize
    if (dataEnd > buf.length) {
      throw new ValidationError(`ZIP 条目数据截断: ${entry.name}`, {
        details: { reasonCode: 'CORRUPT_ZIP_DATA', entry: entry.name },
      })
    }

    const compressedSlice = buf.subarray(dataStart, dataEnd)
    let payload
    if (entry.compressionMethod === 0) {
      payload = compressedSlice
    } else if (entry.compressionMethod === 8) {
      payload = inflateRawSync(compressedSlice, { maxOutputLength: maxTotalBytes - actualBytesWritten + 1 })
    } else {
      throw new ValidationError(`不支持的 ZIP 压缩算法 (${entry.compressionMethod}): ${entry.name}`, {
        details: { reasonCode: 'UNSUPPORTED_ZIP_METHOD', method: entry.compressionMethod },
      })
    }

    actualBytesWritten += payload.length
    if (actualBytesWritten > maxTotalBytes) {
      throw new ValidationError(
        `检测到真实解压炸弹：写入字节超过上限 (${actualBytesWritten} > ${maxTotalBytes})`,
        {
          details: { reasonCode: 'ARCHIVE_BOMB_MAX_BYTES', totalBytes: actualBytesWritten, maxTotalBytes },
        },
      )
    }

    mkdirSync(dirname(targetPath), { recursive: true })
    writeFileSync(targetPath, payload)
    if (process.platform !== 'win32' && entry.mode && (entry.mode & 0o111) !== 0) {
      try {
        chmodSync(targetPath, entry.mode & 0o777)
      } catch {
        // ignore chmod errors
      }
    }
  }

  return {
    destDir: resolvedDest,
    entryCount: entries.length,
    totalBytes: actualBytesWritten,
  }
}

/**
 * 解压后遍历落盘文件：确保无漏网符号链接且真实磁盘字节未超限。
 * @param {string} rootDir
 * @param {{ maxTotalBytes: number }} opts
 */
function verifyExtractedDirectory(rootDir, { maxTotalBytes }) {
  let totalBytes = 0
  const stack = [rootDir]
  while (stack.length > 0) {
    const current = stack.pop()
    if (!current) continue
    for (const name of readdirSync(current)) {
      const fullPath = join(current, name)
      const st = lstatSync(fullPath)
      if (st.isSymbolicLink()) {
        throw new ValidationError(`解压目录发现非法符号链接: ${relative(rootDir, fullPath)}`, {
          details: { reasonCode: 'ARCHIVE_SYMLINK_FORBIDDEN' },
        })
      }
      if (st.isDirectory()) {
        stack.push(fullPath)
      } else {
        totalBytes += st.size
        if (totalBytes > maxTotalBytes) {
          throw new ValidationError(`解压落盘字节超过安全上限 (${totalBytes} > ${maxTotalBytes})`, {
            details: { reasonCode: 'ARCHIVE_BOMB_MAX_BYTES', totalBytes, maxTotalBytes },
          })
        }
      }
    }
  }
  return totalBytes
}

/**
 * 安全解压磁盘归档（.zip / .tar*）至目标目录。
 * 先预检条目，再使用系统原生工具（Windows tar.exe / POSIX unzip 或 tar），ZIP 场景提供纯 Node 兜底。
 * @param {string} archivePath
 * @param {string} destDir
 * @param {{ platform?: string, maxFiles?: number, maxTotalBytes?: number, maxCompressionRatio?: number }} [options]
 */
export async function extractArchiveToDir(
  archivePath,
  destDir,
  {
    platform = process.platform,
    maxFiles = DEFAULT_ARCHIVE_MAX_FILES,
    maxTotalBytes = DEFAULT_ARCHIVE_MAX_BYTES,
    maxCompressionRatio = DEFAULT_ARCHIVE_MAX_RATIO,
  } = {},
) {
  const entries = await listArchiveEntries(archivePath)
  const safety = validateArchiveSafety(entries, { maxFiles, maxTotalBytes, maxCompressionRatio })

  const resolvedDest = resolve(destDir)
  mkdirSync(resolvedDest, { recursive: true })

  const archiveIsZip = isZipFile(archivePath)
  let extractedViaSystem = false

  if (platform === 'win32') {
    const tarBin = systemTarBinary('win32')
    const res = spawnSync(tarBin, ['-xf', archivePath, '-C', resolvedDest], {
      encoding: 'utf8',
      windowsHide: true,
    })
    if (!res.error && res.status === 0) {
      extractedViaSystem = true
    } else if (!archiveIsZip) {
      throw new ValidationError(
        `解压归档失败: ${(res.stderr || res.error?.message || '未知错误').trim().slice(0, 200)}`,
        { details: { reasonCode: 'ARCHIVE_EXTRACT_FAILED' } },
      )
    }
  } else if (archiveIsZip) {
    const unzipRes = spawnSync('unzip', ['-q', '-o', archivePath, '-d', resolvedDest], {
      encoding: 'utf8',
    })
    if (!unzipRes.error && unzipRes.status === 0) {
      extractedViaSystem = true
    } else {
      const tarRes = spawnSync('tar', ['-xf', archivePath, '-C', resolvedDest], { encoding: 'utf8' })
      if (!tarRes.error && tarRes.status === 0) {
        extractedViaSystem = true
      }
    }
  } else {
    const tarRes = spawnSync('tar', ['-xf', archivePath, '-C', resolvedDest], { encoding: 'utf8' })
    if (!tarRes.error && tarRes.status === 0) {
      extractedViaSystem = true
    } else {
      throw new ValidationError(
        `解压归档失败: ${(tarRes.stderr || tarRes.error?.message || '未知错误').trim().slice(0, 200)}`,
        { details: { reasonCode: 'ARCHIVE_EXTRACT_FAILED' } },
      )
    }
  }

  if (!extractedViaSystem && archiveIsZip) {
    const buf = readFileSync(archivePath)
    extractZipBufferSafe(buf, resolvedDest, { maxFiles, maxTotalBytes, maxCompressionRatio })
  }

  const diskBytes = verifyExtractedDirectory(resolvedDest, { maxTotalBytes })
  return {
    destDir: resolvedDest,
    entryCount: safety.fileCount,
    totalBytes: Math.max(safety.totalBytes, diskBytes),
  }
}

/**
 * 检查普通文件（非符号链接、非目录）是否存在。
 * @param {string} filePath
 */
function isRegularFile(filePath) {
  try {
    const st = lstatSync(filePath)
    return st.isFile() && !st.isSymbolicLink()
  } catch {
    return false
  }
}

/**
 * 仅检查 dir 当前层（不含多层嵌套）是否直接包含对应平台的内核可执行文件。
 * @param {string} dir
 * @param {string} [platform]
 * @returns {string | null}
 */
function findDirectKernelExecutable(dir, platform = process.platform) {
  if (!dir || !existsSync(dir)) return null

  if (platform === 'win32') {
    const candidate = join(dir, 'chrome.exe')
    return isRegularFile(candidate) ? candidate : null
  }

  if (platform === 'darwin') {
    // 情况 1: dir 本身就是 *.app 包
    if (dir.endsWith('.app')) {
      for (const binName of ['Chromium', 'Google Chrome']) {
        const candidate = join(dir, 'Contents', 'MacOS', binName)
        if (isRegularFile(candidate)) return candidate
      }
    }
    // 情况 2: dir 下直接包含 *.app 目录
    try {
      const children = readdirSync(dir).sort()
      for (const name of children) {
        if (!name.endsWith('.app')) continue
        const appDir = join(dir, name)
        const st = lstatSync(appDir)
        if (!st.isDirectory() || st.isSymbolicLink()) continue
        for (const binName of ['Chromium', 'Google Chrome']) {
          const candidate = join(appDir, 'Contents', 'MacOS', binName)
          if (isRegularFile(candidate)) return candidate
        }
      }
    } catch {
      return null
    }
    return null
  }

  // Linux / 其他 POSIX
  for (const binName of ['chrome', 'chromium']) {
    const candidate = join(dir, binName)
    if (isRegularFile(candidate)) return candidate
  }
  return null
}

/**
 * 判断指定目录本身是否为合法内核根目录。
 * @param {string} dir
 * @param {string} [platform]
 * @returns {boolean}
 */
export function looksLikeKernel(dir, platform = process.platform) {
  return Boolean(findDirectKernelExecutable(dir, platform))
}

/**
 * 深度优先搜索（默认最大深度 3）精确定位内核可执行文件及其真实根目录。
 * 彻底修复旧版 `!looksLikeKernel(...)` 逻辑取反缺陷。
 * @param {string} dir
 * @param {string} [platform]
 * @param {{ maxDepth?: number }} [options]
 * @returns {{ rootDir: string, executablePath: string } | null}
 */
export function findKernelExecutable(dir, platform = process.platform, { maxDepth = 3 } = {}) {
  if (!dir || !existsSync(dir)) return null
  const startDir = resolve(dir)

  /**
   * @param {string} currentDir
   * @param {number} depth
   * @returns {{ rootDir: string, executablePath: string } | null}
   */
  function dfs(currentDir, depth) {
    const direct = findDirectKernelExecutable(currentDir, platform)
    if (direct) {
      return { rootDir: currentDir, executablePath: direct }
    }
    if (depth >= maxDepth) return null

    let names
    try {
      names = readdirSync(currentDir).sort()
    } catch {
      return null
    }

    for (const name of names) {
      if (name === '__MACOSX') continue
      const childPath = join(currentDir, name)
      let st
      try {
        st = lstatSync(childPath)
      } catch {
        continue
      }
      if (!st.isDirectory() || st.isSymbolicLink()) continue
      const found = dfs(childPath, depth + 1)
      if (found) return found
    }

    return null
  }

  return dfs(startDir, 0)
}

/**
 * Windows 目录重命名短暂占用重试辅助。
 * @param {string} from
 * @param {string} to
 * @param {number} [attempts]
 */
function renameDirWithRetry(from, to, attempts = 4) {
  let lastError
  for (let i = 0; i < attempts; i += 1) {
    try {
      renameSync(from, to)
      return
    } catch (err) {
      lastError = err
      const code = /** @type {NodeJS.ErrnoException} */ (err)?.code
      if (code !== 'EBUSY' && code !== 'EPERM' && code !== 'EACCES') throw err
      const until = Date.now() + 120 * (i + 1)
      while (Date.now() < until) {
        // short backoff for transient Windows AV / indexer handle release
      }
    }
  }
  throw lastError
}

/**
 * 安全解包内核归档至同卷临时目录，DFS 定位内核真实根目录后原子移入不可变目标目录 destDir。
 * @param {string} archivePath
 * @param {string} destDir
 * @param {{ platform?: string, maxFiles?: number, maxTotalBytes?: number, maxCompressionRatio?: number }} [options]
 */
export async function extractKernelArchive(
  archivePath,
  destDir,
  {
    platform = process.platform,
    maxFiles = DEFAULT_ARCHIVE_MAX_FILES,
    maxTotalBytes = DEFAULT_ARCHIVE_MAX_BYTES,
    maxCompressionRatio = DEFAULT_ARCHIVE_MAX_RATIO,
  } = {},
) {
  if (!archivePath || !existsSync(archivePath)) {
    throw new ValidationError(`找不到内核压缩包: ${archivePath}`, {
      details: { reasonCode: 'ARCHIVE_NOT_FOUND' },
    })
  }

  const resolvedDest = resolve(destDir)
  if (existsSync(resolvedDest)) {
    throw new ConflictError(`目标内核目录已存在: ${resolvedDest}`, {
      details: { reasonCode: 'KERNEL_DIR_EXISTS', destDir: resolvedDest },
    })
  }

  const parentDir = dirname(resolvedDest)
  mkdirSync(parentDir, { recursive: true })
  const stagingDir = join(parentDir, `.staging-${process.pid}-${randomBytes(6).toString('hex')}`)

  try {
    const extracted = await extractArchiveToDir(archivePath, stagingDir, {
      platform,
      maxFiles,
      maxTotalBytes,
      maxCompressionRatio,
    })

    const found = findKernelExecutable(stagingDir, platform, { maxDepth: 3 })
    if (!found) {
      throw new ValidationError(`内核包结构异常：未能在最大深度 3 内找到平台 ${platform} 的可执行文件`, {
        details: { reasonCode: 'KERNEL_EXECUTABLE_NOT_FOUND', platform },
      })
    }

    const relExec = relative(found.rootDir, found.executablePath)
    renameDirWithRetry(found.rootDir, resolvedDest)

    return {
      installPath: resolvedDest,
      executablePath: join(resolvedDest, relExec),
      entryCount: extracted.entryCount,
      totalBytes: extracted.totalBytes,
    }
  } finally {
    try {
      rmSync(stagingDir, { recursive: true, force: true })
    } catch {
      // ignore staging cleanup errors
    }
  }
}
