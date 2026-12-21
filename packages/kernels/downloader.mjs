// 支持 Range 断点续传、进度回调、AbortSignal 取消与强制 SHA-256 校验的零依赖下载器。
import { createWriteStream, existsSync, mkdirSync, renameSync, statSync, unlinkSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { SpectraError, ValidationError } from '../core/errors.mjs'
import { sha256File } from './extractor.mjs'
import { normalizeSha256 } from './registry.mjs'

const DEFAULT_MAX_DOWNLOAD_BYTES = 2 * 1024 ** 3

/**
 * 解析 HTTP Content-Range 头获取总字节数（如 `bytes 100-199/500` -> 500）。
 * @param {string | null} header
 * @returns {number | null}
 */
function parseContentRangeTotal(header) {
  if (!header) return null
  const match = String(header).match(/\/(\d+)\s*$/)
  if (!match) return null
  const total = Number(match[1])
  return Number.isFinite(total) && total > 0 ? total : null
}

/**
 * 安全删除临时文件（忽略 ENOENT）。
 * @param {string} filePath
 */
function safeUnlink(filePath) {
  try {
    unlinkSync(filePath)
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err)?.code !== 'ENOENT') {
      // best-effort cleanup
    }
  }
}

/**
 * 写入一个块到 WriteStream，遵循背压并在流出错时拒绝。
 * @param {import('node:fs').WriteStream} stream
 * @param {Uint8Array} chunk
 */
function writeChunk(stream, chunk) {
  return new Promise((resolvePromise, rejectPromise) => {
    const onError = (err) => rejectPromise(err)
    stream.once('error', onError)
    const ok = stream.write(chunk, (err) => {
      stream.off('error', onError)
      if (err) rejectPromise(err)
      else if (ok) resolvePromise(undefined)
    })
    if (!ok) {
      stream.once('drain', () => {
        stream.off('error', onError)
        resolvePromise(undefined)
      })
    }
  })
}

/**
 * 优雅关闭 WriteStream 并等待落盘。
 * @param {import('node:fs').WriteStream} stream
 */
function closeWriteStream(stream) {
  return new Promise((resolvePromise, rejectPromise) => {
    if (stream.closed || stream.destroyed) {
      resolvePromise(undefined)
      return
    }
    stream.once('error', rejectPromise)
    stream.end(() => resolvePromise(undefined))
  })
}

/**
 * 校验已下载的 .part 文件哈希；不匹配立刻删除 .part 并抛错。
 * @param {string} partPath
 * @param {string} expectedHex
 */
async function verifyPartSha256OrDelete(partPath, expectedHex) {
  const actual = await sha256File(partPath)
  if (actual.toLowerCase() !== expectedHex) {
    safeUnlink(partPath)
    throw new ValidationError(
      `下载文件 SHA-256 校验失败：期望 ${expectedHex}，实际 ${actual}（已删除损坏的临时文件）`,
      {
        details: {
          reasonCode: 'SHA256_MISMATCH',
          expected: expectedHex,
          actual,
        },
      },
    )
  }
  return actual
}

/**
 * 带 .part Range 断点续传、进度回调、取消控制与强制 SHA-256 校验的下载器。
 * 校验通过后原子 rename 为 destPath；校验失败立刻删除 .part 并抛出异常。
 * @param {{
 *   url: string,
 *   destPath: string,
 *   expectedSha256: string,
 *   onProgress?: (info: { downloadedBytes: number, totalBytes: number | null, percent: number | null, resumed: boolean }) => void,
 *   signal?: AbortSignal,
 *   fetchImpl?: typeof globalThis.fetch,
 *   maxBytes?: number,
 * }} options
 */
export async function downloadFileWithResume({
  url,
  destPath,
  expectedSha256,
  onProgress = undefined,
  signal = undefined,
  fetchImpl = globalThis.fetch,
  maxBytes = DEFAULT_MAX_DOWNLOAD_BYTES,
}) {
  if (!url || typeof url !== 'string') {
    throw new ValidationError('下载地址 url 不能为空')
  }
  let parsedUrl
  try {
    parsedUrl = new URL(url)
  } catch {
    throw new ValidationError(`无效的下载地址: ${url}`)
  }
  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new ValidationError(`仅支持 HTTP/HTTPS 下载协议: ${parsedUrl.protocol}`)
  }

  if (!destPath || typeof destPath !== 'string') {
    throw new ValidationError('目标路径 destPath 不能为空')
  }

  const normalizedExpected = normalizeSha256(expectedSha256)
  if (!normalizedExpected) {
    throw new ValidationError('必须提供有效的 64 位十六进制 expectedSha256 才能下载内核包', {
      details: { reasonCode: 'MISSING_EXPECTED_SHA256' },
    })
  }

  if (typeof fetchImpl !== 'function') {
    throw new SpectraError('DOWNLOAD_UNAVAILABLE', '当前环境缺少 fetch 实现', { status: 503 })
  }

  if (signal?.aborted) {
    throw signal.reason ?? new DOMException('Download aborted', 'AbortError')
  }

  const resolvedDest = resolve(destPath)
  const partPath = `${resolvedDest}.part`
  mkdirSync(dirname(resolvedDest), { recursive: true })

  let existingBytes = 0
  if (existsSync(partPath)) {
    const st = statSync(partPath)
    if (st.isFile() && st.size > 0) {
      existingBytes = st.size
    }
  }

  /** @type {Record<string, string>} */
  const headers = {
    'user-agent': 'spectra-v2-downloader',
  }
  if (existingBytes > 0) {
    headers.range = `bytes=${existingBytes}-`
  }

  let response = await fetchImpl(url, {
    method: 'GET',
    headers,
    signal,
  })

  // 416 Range Not Satisfiable：可能已完整下载，先验哈希，否则清空重下
  if (response.status === 416 && existingBytes > 0) {
    const actual = await sha256File(partPath)
    if (actual === normalizedExpected) {
      renameSync(partPath, resolvedDest)
      onProgress?.({
        downloadedBytes: existingBytes,
        totalBytes: existingBytes,
        percent: 100,
        resumed: true,
      })
      return {
        path: resolvedDest,
        sha256: actual,
        bytes: existingBytes,
        resumed: true,
      }
    }
    safeUnlink(partPath)
    existingBytes = 0
    response = await fetchImpl(url, {
      method: 'GET',
      headers: { 'user-agent': 'spectra-v2-downloader' },
      signal,
    })
  }

  const resumed = existingBytes > 0 && response.status === 206
  if (response.status !== 200 && response.status !== 206) {
    throw new SpectraError(
      'DOWNLOAD_FAILED',
      `下载失败：HTTP ${response.status} ${response.statusText || ''}`.trim(),
      {
        status: response.status >= 500 ? 502 : 400,
        retryable: response.status >= 500 || response.status === 429,
        details: { httpStatus: response.status, url },
      },
    )
  }

  const contentLengthHeader = response.headers?.get?.('content-length') ?? null
  const contentLength = contentLengthHeader !== null ? Number(contentLengthHeader) : null
  const rangeTotal = parseContentRangeTotal(response.headers?.get?.('content-range') ?? null)
  const totalBytes = resumed
    ? (rangeTotal ?? (Number.isFinite(contentLength) ? existingBytes + Number(contentLength) : null))
    : Number.isFinite(contentLength) && Number(contentLength) > 0
      ? Number(contentLength)
      : null

  if (totalBytes !== null && totalBytes > maxBytes) {
    throw new ValidationError(`下载文件声明大小超过安全上限 (${totalBytes} > ${maxBytes})`, {
      details: { reasonCode: 'DOWNLOAD_TOO_LARGE', totalBytes, maxBytes },
    })
  }

  let downloadedBytes = resumed ? existingBytes : 0
  const writeFlags = resumed ? 'a' : 'w'
  const outStream = createWriteStream(partPath, { flags: writeFlags })

  try {
    if (response.body && typeof response.body.getReader === 'function') {
      const reader = response.body.getReader()
      try {
        while (true) {
          if (signal?.aborted) {
            await reader.cancel().catch(() => undefined)
            throw signal.reason ?? new DOMException('Download aborted', 'AbortError')
          }
          const { done, value } = await reader.read()
          if (done) break
          if (!value || value.byteLength === 0) continue
          downloadedBytes += value.byteLength
          if (downloadedBytes > maxBytes) {
            await reader.cancel().catch(() => undefined)
            throw new ValidationError(`下载流量超过安全上限 (${downloadedBytes} > ${maxBytes})`, {
              details: { reasonCode: 'DOWNLOAD_TOO_LARGE', downloadedBytes, maxBytes },
            })
          }
          await writeChunk(outStream, value)
          const percent = totalBytes ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100)) : null
          onProgress?.({ downloadedBytes, totalBytes, percent, resumed })
        }
      } finally {
        reader.releaseLock?.()
      }
    } else if (response.body && typeof response.body[Symbol.asyncIterator] === 'function') {
      for await (const rawChunk of response.body) {
        if (signal?.aborted) {
          throw signal.reason ?? new DOMException('Download aborted', 'AbortError')
        }
        const chunk = rawChunk instanceof Uint8Array ? rawChunk : Buffer.from(rawChunk)
        if (chunk.byteLength === 0) continue
        downloadedBytes += chunk.byteLength
        if (downloadedBytes > maxBytes) {
          throw new ValidationError(`下载流量超过安全上限 (${downloadedBytes} > ${maxBytes})`, {
            details: { reasonCode: 'DOWNLOAD_TOO_LARGE', downloadedBytes, maxBytes },
          })
        }
        await writeChunk(outStream, chunk)
        const percent = totalBytes ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100)) : null
        onProgress?.({ downloadedBytes, totalBytes, percent, resumed })
      }
    } else {
      const buf = new Uint8Array(await response.arrayBuffer())
      if (signal?.aborted) {
        throw signal.reason ?? new DOMException('Download aborted', 'AbortError')
      }
      downloadedBytes += buf.byteLength
      if (downloadedBytes > maxBytes) {
        throw new ValidationError(`下载流量超过安全上限 (${downloadedBytes} > ${maxBytes})`, {
          details: { reasonCode: 'DOWNLOAD_TOO_LARGE', downloadedBytes, maxBytes },
        })
      }
      if (buf.byteLength > 0) {
        await writeChunk(outStream, buf)
      }
      const percent = totalBytes ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100)) : 100
      onProgress?.({ downloadedBytes, totalBytes, percent, resumed })
    }

    await closeWriteStream(outStream)
  } catch (err) {
    outStream.destroy()
    // 超过大小上限则删除 .part；若为取消或网络中断则保留 .part 供下次续传
    if (err instanceof ValidationError) {
      safeUnlink(partPath)
    }
    throw err
  }

  // 下载完成强制校验 SHA-256（不匹配立删 .part 并抛错）
  const verifiedSha256 = await verifyPartSha256OrDelete(partPath, normalizedExpected)

  // 校验通过后原子 rename 为最终路径
  renameSync(partPath, resolvedDest)

  return {
    path: resolvedDest,
    sha256: verifiedSha256,
    bytes: downloadedBytes,
    resumed,
  }
}
