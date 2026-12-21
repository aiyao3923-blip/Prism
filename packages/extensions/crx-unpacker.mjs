// 零依赖 CRX2 / CRX3 解析与安全解包器：复用 kernels/extractor.mjs 的 Zip Slip / 符号链接 / 炸弹防护。
import { existsSync, readFileSync } from 'node:fs'
import { ValidationError } from '../core/errors.mjs'
import { extractZipBufferSafe } from '../kernels/extractor.mjs'

const CRX_MAGIC = 'Cr24'
export const DEFAULT_EXTENSION_MAX_FILES = 10_000
export const DEFAULT_EXTENSION_MAX_BYTES = 256 * 1024 * 1024

/**
 * 零依赖解析 CRX2 / CRX3 缓冲区，剥离头部返回内嵌 ZIP 载荷。
 * 注意：离线 CRX 不校验商店私钥签名，调用方需向用户显式提示 warning。
 * @param {Buffer | Uint8Array} input
 * @returns {{
 *   version: 2 | 3,
 *   zipBuffer: Buffer,
 *   zipOffset: number,
 *   warning: 'offline_crx_signature_not_verified',
 *   publicKeyLength?: number,
 *   signatureLength?: number,
 *   headerSize?: number,
 * }}
 */
export function parseCrxBuffer(input) {
  if (!input || !(input instanceof Uint8Array)) {
    throw new ValidationError('CRX 输入必须是 Buffer 或 Uint8Array', {
      details: { reasonCode: 'INVALID_CRX_INPUT' },
    })
  }
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input)
  if (buf.length < 16) {
    throw new ValidationError('无效的 CRX 文件：文件过小', {
      details: { reasonCode: 'INVALID_CRX_TOO_SHORT' },
    })
  }

  const magic = buf.subarray(0, 4).toString('ascii')
  if (magic !== CRX_MAGIC) {
    throw new ValidationError(`无效的 CRX 文件魔数：期望 ${CRX_MAGIC}，实际 ${magic}`, {
      details: { reasonCode: 'INVALID_CRX_MAGIC' },
    })
  }

  const version = buf.readUInt32LE(4)

  if (version === 2) {
    const publicKeyLength = buf.readUInt32LE(8)
    const signatureLength = buf.readUInt32LE(12)
    const zipOffset = 16 + publicKeyLength + signatureLength
    if (zipOffset >= buf.length || zipOffset < 16) {
      throw new ValidationError('CRX2 头部偏移越界或缺少 ZIP 载荷', {
        details: { reasonCode: 'CORRUPT_CRX2_HEADER', publicKeyLength, signatureLength },
      })
    }
    const zipBuffer = buf.subarray(zipOffset)
    if (zipBuffer.length < 4 || zipBuffer[0] !== 0x50 || zipBuffer[1] !== 0x4b) {
      throw new ValidationError('CRX2 内嵌载荷不是合法 ZIP 归档', {
        details: { reasonCode: 'CORRUPT_CRX2_ZIP' },
      })
    }
    return {
      version: 2,
      publicKeyLength,
      signatureLength,
      zipOffset,
      zipBuffer,
      warning: 'offline_crx_signature_not_verified',
    }
  }

  if (version === 3) {
    const headerSize = buf.readUInt32LE(8)
    const zipOffset = 12 + headerSize
    if (zipOffset >= buf.length || zipOffset < 12) {
      throw new ValidationError('CRX3 头部偏移越界或缺少 ZIP 载荷', {
        details: { reasonCode: 'CORRUPT_CRX3_HEADER', headerSize },
      })
    }
    const zipBuffer = buf.subarray(zipOffset)
    if (zipBuffer.length < 4 || zipBuffer[0] !== 0x50 || zipBuffer[1] !== 0x4b) {
      throw new ValidationError('CRX3 内嵌载荷不是合法 ZIP 归档', {
        details: { reasonCode: 'CORRUPT_CRX3_ZIP' },
      })
    }
    return {
      version: 3,
      headerSize,
      zipOffset,
      zipBuffer,
      warning: 'offline_crx_signature_not_verified',
    }
  }

  throw new ValidationError(`不支持的 CRX 版本: ${version}（仅支持 CRX2 / CRX3）`, {
    details: { reasonCode: 'UNSUPPORTED_CRX_VERSION', version },
  })
}

/**
 * 解析并安全解包内存 CRX 缓冲区到目标目录。
 * @param {Buffer | Uint8Array} buf
 * @param {string} destDir
 * @param {{ maxFiles?: number, maxTotalBytes?: number, maxCompressionRatio?: number }} [safetyOpts]
 */
export function unpackCrxBuffer(
  buf,
  destDir,
  {
    maxFiles = DEFAULT_EXTENSION_MAX_FILES,
    maxTotalBytes = DEFAULT_EXTENSION_MAX_BYTES,
    maxCompressionRatio = 100,
  } = {},
) {
  const parsed = parseCrxBuffer(buf)
  const extracted = extractZipBufferSafe(parsed.zipBuffer, destDir, {
    maxFiles,
    maxTotalBytes,
    maxCompressionRatio,
  })
  return {
    version: parsed.version,
    warning: parsed.warning,
    destDir: extracted.destDir,
    entryCount: extracted.entryCount,
    totalBytes: extracted.totalBytes,
  }
}

/**
 * 解析并安全解包磁盘 .crx 文件到目标目录。
 * @param {string} crxPath
 * @param {string} destDir
 * @param {{ maxFiles?: number, maxTotalBytes?: number, maxCompressionRatio?: number }} [safetyOpts]
 */
export function unpackCrxFile(crxPath, destDir, safetyOpts = {}) {
  if (!crxPath || !existsSync(crxPath)) {
    throw new ValidationError(`找不到 CRX 扩展文件: ${crxPath}`, {
      details: { reasonCode: 'CRX_NOT_FOUND' },
    })
  }
  const buf = readFileSync(crxPath)
  return unpackCrxBuffer(buf, destDir, safetyOpts)
}
