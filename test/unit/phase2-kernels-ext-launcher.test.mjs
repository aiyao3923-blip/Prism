import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { deflateRawSync } from 'node:zlib'
import { createEventBus } from '../../packages/api/event-bus.mjs'
import { registerExtensionsRoutes } from '../../packages/api/routes/extensions.mjs'
import { registerKernelsRoutes } from '../../packages/api/routes/kernels.mjs'
import { createApiServer } from '../../packages/api/server.mjs'
import {
  ConflictError,
  NotFoundError,
  ServiceUnavailableError,
  SpectraError,
  ValidationError,
} from '../../packages/core/errors.mjs'
import {
  createExtensionManager,
  parseCrxBuffer,
  resolveExtensionLoadStrategy,
  unpackCrxBuffer,
  unpackCrxFile,
  validateExtensionManifest,
} from '../../packages/extensions/index.mjs'
import {
  createKernelManager,
  downloadFileWithResume,
  extractArchiveToDir,
  extractKernelArchive,
  extractZipBufferSafe,
  fetchRemoteKernelManifest,
  findKernelExecutable,
  listArchiveEntries,
  listZipBufferEntries,
  loadKnownHashes,
  looksLikeKernel,
  lookupKnownHash,
  normalizeSha256,
  resolveAssetKey,
  resolveKernelExtensionLoadMode,
  sha256File,
  validateArchiveSafety,
} from '../../packages/kernels/index.mjs'
import { inferAssetKeyFromFileName, resolveAssetForPlatform } from '../../packages/kernels/registry.mjs'
import {
  assertSafeProfileId,
  buildK1InjectionScript,
  buildSpectraLaunchArgs,
  createBrowserPool,
  isProcessAlive,
  terminateProcessTree,
  validateFingerprintConsistency,
  writeWebRtcPreferences,
} from '../../packages/launcher/index.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'

// ==================== Pure Node Binary & Test Helpers ====================

function makeTempDir(prefix = 'spectra-p2-unit-') {
  return mkdtempSync(join(tmpdir(), prefix))
}

async function safeRemoveDir(dirPath) {
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      rmSync(dirPath, { recursive: true, force: true })
      return
    } catch {
      await new Promise((r) => setTimeout(r, 40 * (attempt + 1)))
    }
  }
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let i = 0; i < 256; i += 1) {
    let c = i
    for (let j = 0; j < 8; j += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    }
    table[i] = c >>> 0
  }
  return table
})()

function crc32(buf) {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  }
  return (c ^ 0xffffffff) >>> 0
}

/**
 * Pure Node minimal standard ZIP archive builder (Local File Headers + Central Directory + EOCD).
 * @param {Array<{
 *   name: string,
 *   data?: Buffer | string,
 *   compress?: boolean,
 *   compressionMethod?: number,
 *   isDirectory?: boolean,
 *   isSymlink?: boolean,
 *   unixMode?: number,
 *   declaredUncompressedSize?: number,
 *   declaredCompressedSize?: number,
 * }>} entries
 */
function buildZipBuffer(entries) {
  const localParts = []
  const centralParts = []
  let localOffset = 0

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8')
    const rawData = entry.isDirectory
      ? Buffer.alloc(0)
      : Buffer.isBuffer(entry.data)
        ? entry.data
        : Buffer.from(String(entry.data ?? ''), 'utf8')

    const method = entry.compressionMethod !== undefined ? entry.compressionMethod : entry.compress ? 8 : 0
    const payload = method === 8 ? deflateRawSync(rawData) : rawData
    const checksum = crc32(rawData)
    const compSize = entry.declaredCompressedSize ?? payload.length
    const uncompSize = entry.declaredUncompressedSize ?? rawData.length

    // Local File Header (30 bytes + name)
    const lfh = Buffer.alloc(30)
    lfh.writeUInt32LE(0x04034b50, 0)
    lfh.writeUInt16LE(20, 4) // version needed
    lfh.writeUInt16LE(0x0800, 6) // UTF-8 flag
    lfh.writeUInt16LE(method, 8)
    lfh.writeUInt16LE(0, 10)
    lfh.writeUInt16LE(0, 12)
    lfh.writeUInt32LE(checksum, 14)
    lfh.writeUInt32LE(compSize, 18)
    lfh.writeUInt32LE(uncompSize, 22)
    lfh.writeUInt16LE(nameBuf.length, 26)
    lfh.writeUInt16LE(0, 28)

    localParts.push(lfh, nameBuf, payload)

    // Unix external attributes (upper 16 bits)
    const unixMode =
      entry.unixMode !== undefined
        ? entry.unixMode
        : entry.isSymlink
          ? 0o120777
          : entry.isDirectory
            ? 0o040755
            : 0o100644
    const externalAttr = (unixMode << 16) >>> 0

    // Central Directory Header (46 bytes + name)
    const cdh = Buffer.alloc(46)
    cdh.writeUInt32LE(0x02014b50, 0)
    cdh.writeUInt16LE((3 << 8) | 20, 4) // version made by UNIX
    cdh.writeUInt16LE(20, 6) // version needed
    cdh.writeUInt16LE(0x0800, 8) // UTF-8
    cdh.writeUInt16LE(method, 10)
    cdh.writeUInt16LE(0, 12)
    cdh.writeUInt16LE(0, 14)
    cdh.writeUInt32LE(checksum, 16)
    cdh.writeUInt32LE(compSize, 20)
    cdh.writeUInt32LE(uncompSize, 24)
    cdh.writeUInt16LE(nameBuf.length, 28)
    cdh.writeUInt16LE(0, 30)
    cdh.writeUInt16LE(0, 32)
    cdh.writeUInt16LE(0, 34)
    cdh.writeUInt16LE(0, 36)
    cdh.writeUInt32LE(externalAttr, 38)
    cdh.writeUInt32LE(localOffset, 42)

    centralParts.push(cdh, nameBuf)
    localOffset += lfh.length + nameBuf.length + payload.length
  }

  const centralDirBuf = Buffer.concat(centralParts)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4)
  eocd.writeUInt16LE(0, 6)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralDirBuf.length, 12)
  eocd.writeUInt32LE(localOffset, 16)
  eocd.writeUInt16LE(0, 20)

  return Buffer.concat([...localParts, centralDirBuf, eocd])
}

/**
 * Pure Node CRX2 buffer builder (Cr24 + v2 + pubkeyLen + sigLen + pubkey + sig + zip).
 */
function buildCrx2Buffer(zipBuf, pubKey = Buffer.from('FAKE_RSA_PUBKEY_DER'), sig = Buffer.from('FAKE_SIG')) {
  const header = Buffer.alloc(16)
  header.write('Cr24', 0, 'ascii')
  header.writeUInt32LE(2, 4)
  header.writeUInt32LE(pubKey.length, 8)
  header.writeUInt32LE(sig.length, 12)
  return Buffer.concat([header, pubKey, sig, zipBuf])
}

/**
 * Pure Node CRX3 buffer builder (Cr24 + v3 + headerSize + headerProtoBytes + zip).
 */
function buildCrx3Buffer(zipBuf, crx3Header = Buffer.from([0x12, 0x04, 0x74, 0x65, 0x73, 0x74])) {
  const header = Buffer.alloc(12)
  header.write('Cr24', 0, 'ascii')
  header.writeUInt32LE(3, 4)
  header.writeUInt32LE(crx3Header.length, 8)
  return Buffer.concat([header, crx3Header, zipBuf])
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function rawHttpRequest({ port, host = '127.0.0.1', method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: host, port, method, path, headers }, (res) => {
      const chunks = []
      res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let json = null
        try {
          json = text ? JSON.parse(text) : null
        } catch {
          json = null
        }
        resolve({ statusCode: res.statusCode ?? 0, headers: res.headers, text, json })
      })
    })
    req.on('error', reject)
    if (body !== null && body !== undefined) req.write(body)
    req.end()
  })
}

/**
 * Create a lightweight Range-capable local HTTP server for downloader & kernel URL install tests.
 */
async function startRangeHttpServer(payloadBuf, { slowChunkMs = 0 } = {}) {
  let rangeRequests = 0
  let fullRequests = 0
  const server = http.createServer((req, res) => {
    const urlPath = req.url ?? '/'
    if (urlPath === '/error500') {
      res.writeHead(500, { 'Content-Type': 'text/plain' })
      res.end('Internal Error')
      return
    }
    if (urlPath === '/slow') {
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(payloadBuf.length),
      })
      let offset = 0
      const step = Math.max(1, Math.floor(payloadBuf.length / 8))
      const timer = setInterval(() => {
        if (res.destroyed || res.writableEnded) {
          clearInterval(timer)
          return
        }
        const slice = payloadBuf.subarray(offset, offset + step)
        if (slice.length === 0) {
          clearInterval(timer)
          res.end()
          return
        }
        offset += slice.length
        res.write(slice)
      }, slowChunkMs || 40)
      req.on('close', () => clearInterval(timer))
      return
    }

    const rangeHeader = req.headers.range
    if (typeof rangeHeader === 'string' && rangeHeader.startsWith('bytes=')) {
      rangeRequests += 1
      const match = rangeHeader.match(/^bytes=(\d+)-(\d*)$/)
      if (!match) {
        res.writeHead(416)
        res.end()
        return
      }
      const start = Number(match[1])
      const end = match[2] ? Number(match[2]) : payloadBuf.length - 1
      if (start >= payloadBuf.length || start > end) {
        res.writeHead(416, { 'Content-Range': `bytes */${payloadBuf.length}` })
        res.end()
        return
      }
      const chunk = payloadBuf.subarray(start, end + 1)
      res.writeHead(206, {
        'Content-Type': 'application/octet-stream',
        'Accept-Ranges': 'bytes',
        'Content-Range': `bytes ${start}-${start + chunk.length - 1}/${payloadBuf.length}`,
        'Content-Length': String(chunk.length),
      })
      res.end(chunk)
      return
    }

    fullRequests += 1
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Accept-Ranges': 'bytes',
      'Content-Length': String(payloadBuf.length),
    })
    res.end(payloadBuf)
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address()
  return {
    server,
    port: typeof addr === 'object' && addr ? addr.port : 0,
    baseUrl: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`,
    getCounts: () => ({ rangeRequests, fullRequests }),
    close: () => new Promise((resolve) => server.close(resolve)),
  }
}

// ==================== 1. packages/kernels/* ====================

describe('Phase 2 L1 — packages/kernels (extractor, registry, downloader, manager)', () => {
  it('extractor: nested kernel ZIP (fp-150/chrome.exe) installs cleanly & fixes !looksLikeKernel bug', async () => {
    const dir = makeTempDir('spectra-kern-ext-')
    try {
      const zipBuf = buildZipBuffer([
        { name: 'fp-150/', isDirectory: true },
        { name: 'fp-150/chrome.exe', data: 'MZ-fake-chrome-binary', compress: true, unixMode: 0o100755 },
        { name: 'fp-150/150.0.7834.52.manifest', data: '<assembly/>', compress: false },
        { name: '__MACOSX/._chrome.exe', data: 'ignore-me' },
      ])
      const zipPath = join(dir, 'fp-150.zip')
      writeFileSync(zipPath, zipBuf)

      const digest = await sha256File(zipPath)
      assert.equal(digest, sha256Hex(zipBuf))
      await assert.rejects(() => sha256File(''), ValidationError)

      const memEntries = listZipBufferEntries(zipBuf)
      assert.equal(memEntries.length, 4)

      const fileEntries = await listArchiveEntries(zipPath)
      assert.equal(fileEntries.length, 4)

      const destDir = join(dir, 'installed', 'fp-150')
      const result = await extractKernelArchive(zipPath, destDir, { platform: 'win32' })
      assert.equal(result.installPath, destDir)
      assert.equal(result.executablePath, join(destDir, 'chrome.exe'))
      assert.equal(existsSync(result.executablePath), true)
      assert.equal(looksLikeKernel(destDir, 'win32'), true)
      assert.equal(looksLikeKernel(join(dir, 'nonexistent'), 'win32'), false)

      // Conflict when destination already exists
      await assert.rejects(() => extractKernelArchive(zipPath, destDir, { platform: 'win32' }), ConflictError)

      // Multi-platform findKernelExecutable coverage: darwin .app & linux chrome/chromium
      const macRoot = join(dir, 'mac-bundle')
      const macBin = join(macRoot, 'nested', 'Chromium.app', 'Contents', 'MacOS', 'Chromium')
      mkdirSync(join(macRoot, 'nested', 'Chromium.app', 'Contents', 'MacOS'), { recursive: true })
      writeFileSync(macBin, '#!/bin/sh\n')
      const macFound = findKernelExecutable(macRoot, 'darwin')
      assert.ok(macFound)
      assert.equal(macFound.executablePath, macBin)
      assert.equal(looksLikeKernel(join(macRoot, 'nested', 'Chromium.app'), 'darwin'), true)

      const linuxRoot = join(dir, 'linux-bundle')
      mkdirSync(join(linuxRoot, 'sub'), { recursive: true })
      writeFileSync(join(linuxRoot, 'sub', 'chromium'), '#!/bin/sh\n')
      const linuxFound = findKernelExecutable(linuxRoot, 'linux')
      assert.ok(linuxFound)
      assert.equal(linuxFound.executablePath, join(linuxRoot, 'sub', 'chromium'))

      // Missing executable inside ZIP
      const emptyZip = join(dir, 'no-kernel.zip')
      writeFileSync(emptyZip, buildZipBuffer([{ name: 'readme.txt', data: 'hello' }]))
      await assert.rejects(
        () => extractKernelArchive(emptyZip, join(dir, 'installed', 'bad'), { platform: 'win32' }),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'KERNEL_EXECUTABLE_NOT_FOUND',
      )
      await assert.rejects(
        () => extractKernelArchive(join(dir, 'missing.zip'), join(dir, 'x')),
        ValidationError,
      )
    } finally {
      await safeRemoveDir(dir)
    }
  })

  it('extractor: 100% blocks Zip Slip, absolute paths, symlinks, file count & bomb archives', async () => {
    const dir = makeTempDir('spectra-kern-sec-')
    try {
      // Malicious Zip Slip ZIP
      const slipZip = buildZipBuffer([
        { name: 'fp-150/chrome.exe', data: 'ok' },
        { name: '../evil.txt', data: 'pwned' },
      ])
      const slipPath = join(dir, 'slip.zip')
      writeFileSync(slipPath, slipZip)
      assert.throws(
        () => extractZipBufferSafe(slipZip, join(dir, 'out-slip')),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_ZIP_SLIP',
      )
      await assert.rejects(
        () => extractArchiveToDir(slipPath, join(dir, 'out-slip2')),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_ZIP_SLIP',
      )

      // Malicious absolute path ZIP (POSIX + Windows drive + UNC)
      for (const badPath of ['/etc/passwd', 'C:\\Windows\\evil.dll', '\\\\server\\share\\x']) {
        const absZip = buildZipBuffer([{ name: badPath, data: 'bad' }])
        assert.throws(
          () => extractZipBufferSafe(absZip, join(dir, 'out-abs')),
          (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_ABSOLUTE_PATH',
        )
      }

      // Symlink ZIP entry
      const symZip = buildZipBuffer([{ name: 'link', data: '/etc/shadow', isSymlink: true }])
      assert.throws(
        () => extractZipBufferSafe(symZip, join(dir, 'out-sym')),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_SYMLINK_FORBIDDEN',
      )

      // validateArchiveSafety edge cases: non-array, NUL, maxFiles, maxTotalBytes, maxCompressionRatio, invalid size
      assert.throws(() => validateArchiveSafety(null), ValidationError)
      assert.throws(
        () => validateArchiveSafety([{ name: 'bad\0file.txt', uncompressedSize: 1 }]),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_INVALID_PATH',
      )
      assert.throws(
        () => validateArchiveSafety([{ name: 'a' }, { name: 'b' }], { maxFiles: 1 }),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_TOO_MANY_FILES',
      )
      assert.throws(
        () => validateArchiveSafety([{ name: 'a', uncompressedSize: -1 }]),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_INVALID_SIZE',
      )
      assert.throws(
        () => validateArchiveSafety([{ name: 'big', uncompressedSize: 2048 }], { maxTotalBytes: 1024 }),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_BOMB_MAX_BYTES',
      )
      assert.throws(
        () =>
          validateArchiveSafety(
            [{ name: 'bomb.bin', compressedSize: 1024, uncompressedSize: 20 * 1024 * 1024 }],
            { maxCompressionRatio: 100 },
          ),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'ARCHIVE_BOMB_RATIO',
      )

      // Corrupt / invalid ZIP buffers
      assert.throws(() => listZipBufferEntries(Buffer.from('short')), ValidationError)
      assert.throws(() => listZipBufferEntries(Buffer.alloc(32, 0x41)), ValidationError)

      const unsupportedMethodZip = buildZipBuffer([{ name: 'a.txt', data: 'abc', compressionMethod: 99 }])
      assert.throws(
        () => extractZipBufferSafe(unsupportedMethodZip, join(dir, 'out-method')),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'UNSUPPORTED_ZIP_METHOD',
      )

      // Safe pure-Node buffer extraction with deflate + store + subdirs
      const goodZip = buildZipBuffer([
        { name: 'dir/', isDirectory: true },
        { name: 'dir/hello.txt', data: 'hello world', compress: true },
        { name: 'plain.txt', data: 'plain text', compress: false },
      ])
      const extracted = extractZipBufferSafe(goodZip, join(dir, 'out-good'))
      assert.equal(extracted.entryCount, 3)
      assert.equal(readFileSync(join(dir, 'out-good', 'dir', 'hello.txt'), 'utf8'), 'hello world')
      assert.equal(readFileSync(join(dir, 'out-good', 'plain.txt'), 'utf8'), 'plain text')

      // Optional TAR archive test via system tar (covers tar listing & extraction paths)
      const tarSrc = join(dir, 'tar-src')
      mkdirSync(tarSrc, { recursive: true })
      writeFileSync(join(tarSrc, 'sample.txt'), 'tar-content')
      const tarPath = join(dir, 'sample.tar')
      const tarBin =
        process.platform === 'win32'
          ? join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe')
          : 'tar'
      const tarCreate = spawnSync(tarBin, ['-cf', tarPath, '-C', tarSrc, 'sample.txt'], {
        encoding: 'utf8',
        windowsHide: true,
      })
      if (!tarCreate.error && tarCreate.status === 0 && existsSync(tarPath)) {
        const tarEntries = await listArchiveEntries(tarPath)
        assert.ok(tarEntries.some((e) => e.name.includes('sample.txt')))
        const tarOut = join(dir, 'tar-out')
        await extractArchiveToDir(tarPath, tarOut)
        assert.equal(readFileSync(join(tarOut, 'sample.txt'), 'utf8'), 'tar-content')
      }
    } finally {
      await safeRemoveDir(dir)
    }
  })

  it('registry: known-hashes loading, overrides, online merge & offline cache fallback', async () => {
    const dir = makeTempDir('spectra-kern-reg-')
    try {
      const sampleHash = 'a'.repeat(64)
      const upperHash = `sha256:${'B'.repeat(64)}`
      assert.equal(normalizeSha256(sampleHash), sampleHash)
      assert.equal(normalizeSha256(upperHash), 'b'.repeat(64))
      assert.equal(normalizeSha256('not-a-hash'), null)
      assert.equal(normalizeSha256(123), null)

      assert.equal(resolveAssetKey('win32', 'x64'), 'win32-x64')
      assert.equal(resolveAssetKey('win32', 'arm64'), 'win32-arm64')
      assert.equal(resolveAssetKey('darwin', 'arm64'), 'darwin-arm64')
      assert.equal(resolveAssetKey('darwin', 'x64'), 'darwin-x64')
      assert.equal(resolveAssetKey('linux', 'x64'), 'linux-x64')
      assert.equal(resolveAssetKey('linux', 'arm64'), 'linux-arm64')
      assert.equal(resolveAssetKey('freebsd', 'x64'), 'freebsd-x64')

      const base = loadKnownHashes()
      assert.ok(base.releases['150'])
      assert.ok(base.releases['148'])
      assert.ok(base.releases['144'])

      // Override via file path and JSON string
      const overridePath = join(dir, 'override-hashes.json')
      writeFileSync(
        overridePath,
        JSON.stringify({
          releases: {
            150: {
              assets: {
                'win32-x64': { sha256: sampleHash },
              },
            },
          },
        }),
      )
      const merged = loadKnownHashes({
        overridePath,
        overrideJson: JSON.stringify({
          releases: {
            148: {
              assets: {
                'linux-x64': { sha256: 'c'.repeat(64) },
              },
            },
          },
        }),
      })
      assert.equal(merged.releases['150'].assets['win32-x64'].sha256, sampleHash)
      assert.equal(merged.releases['148'].assets['linux-x64'].sha256, 'c'.repeat(64))

      assert.throws(() => loadKnownHashes({ overridePath: join(dir, 'nope.json') }), ValidationError)
      assert.throws(() => loadKnownHashes({ overrideJson: '{bad-json' }), ValidationError)

      const byFile = lookupKnownHash({
        fileName: 'ungoogled-chromium_150.0.7871.186-1.1_windows_x64.zip',
        knownHashes: {
          releases: { 150: { assets: { 'win32-x64': { sha256: sampleHash } } } },
        },
      })
      assert.equal(byFile?.sha256, sampleHash)
      assert.equal(byFile?.assetKey, 'win32-x64')

      const byMajor = lookupKnownHash({
        majorVersion: 150,
        platform: 'win32',
        arch: 'x64',
        knownHashes: {
          releases: { 150: { assets: { 'win32-x64': { sha256: sampleHash } } } },
        },
      })
      assert.equal(byMajor?.sha256, sampleHash)
      assert.equal(lookupKnownHash({ version: '999.0.0.0', platform: 'win32', arch: 'x64' }), null)

      // Online fetchRemoteKernelManifest with mock fetchImpl (includes mirrorPrefix & hashMismatch)
      const online = await fetchRemoteKernelManifest({
        mirrorPrefix: 'https://mirror.example.test/proxy',
        knownHashes: {
          releases: {
            150: { assets: { 'win32-x64': { sha256: sampleHash } } },
          },
        },
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          json: async () => [
            { tag_name: 'draft-1', draft: true, assets: [] },
            {
              tag_name: '150.0.7871.186',
              published_at: '2026-10-02T14:02:29Z',
              assets: [
                {
                  name: 'ungoogled-chromium_150.0.7871.186-1.1_installer_x64.exe',
                  browser_download_url: 'https://github.com/example/installer.exe',
                  digest: `sha256:${'1'.repeat(64)}`,
                  size: 10000,
                },
                {
                  name: 'ungoogled-chromium_150.0.7871.186-1.1_windows_x64.zip',
                  browser_download_url: 'https://github.com/example/fp-150-win64.zip',
                  digest: `sha256:${'d'.repeat(64)}`,
                  size: 12345,
                },
                {
                  name: 'ungoogled-chromium_150.0.7871.186-1.1_windows_x64.zip.sha256',
                  browser_download_url: 'https://github.com/example/fp-150.sha256',
                },
                {
                  name: 'ungoogled-chromium_150.0.7871.186-1.1_macos_arm64.dmg',
                  browser_download_url: 'https://github.com/example/fp-150-mac-arm64.dmg',
                  digest: `sha256:${'e'.repeat(64)}`,
                },
                {
                  name: 'ungoogled-chromium-150.0.7871.186-1-x86_64.AppImage',
                  browser_download_url: 'https://github.com/example/fp-150.AppImage',
                },
                {
                  name: 'ungoogled-chromium-150.0.7871.186-1-x86_64_linux.tar.xz',
                  browser_download_url: 'https://github.com/example/fp-150-linux.tar.xz',
                },
              ],
            },
          ],
        }),
      })
      assert.equal(online.source, 'remote')
      assert.equal(online.offline, false)
      const rel150 = online.releases.find((r) => r.majorVersion === 150)
      assert.ok(rel150)
      assert.equal(rel150.assets['win32-x64'].hashMismatch, true)
      assert.equal(rel150.assets['win32-x64'].pinnedSha256, sampleHash)
      assert.equal(rel150.assets['win32-x64'].remoteSha256, 'd'.repeat(64))
      assert.equal(rel150.assets['win32-x64'].sha256, sampleHash) // pinned wins
      assert.ok(rel150.assets['win32-x64'].url.startsWith('https://mirror.example.test/proxy/'))
      assert.equal(rel150.assets['darwin-arm64'].sha256, 'e'.repeat(64))
      assert.equal(
        rel150.assets['linux-x64'].fileName,
        'ungoogled-chromium-150.0.7871.186-1-x86_64_linux.tar.xz',
      )

      // Offline fallbacks: HTTP 500, network throw, missing fetchImpl
      const fail500 = await fetchRemoteKernelManifest({
        fetchImpl: async () => ({ ok: false, status: 500, statusText: 'Server Error' }),
      })
      assert.equal(fail500.source, 'offline_cache')
      assert.equal(fail500.offline, true)
      assert.ok(fail500.releases.length >= 3)

      const netErr = await fetchRemoteKernelManifest({
        fetchImpl: async () => {
          throw new Error('ECONNREFUSED')
        },
      })
      assert.equal(netErr.source, 'offline_cache')
      assert.equal(netErr.offline, true)

      const noFetch = await fetchRemoteKernelManifest({ fetchImpl: null })
      assert.equal(noFetch.source, 'offline_cache')
      assert.equal(noFetch.offline, true)
    } finally {
      await safeRemoveDir(dir)
    }
  })

  it('downloader: HTTP 206 Range resume, SHA-256 verify, mismatch deletes .part, AbortSignal cancel', async () => {
    const dir = makeTempDir('spectra-kern-dl-')
    const payload = randomBytes(64 * 1024)
    const expectedSha = sha256Hex(payload)
    const srv = await startRangeHttpServer(payload)

    try {
      // 1. Fresh download (200)
      const dest1 = join(dir, 'fresh.bin')
      const progressEvents = []
      const res1 = await downloadFileWithResume({
        url: `${srv.baseUrl}/file.bin`,
        destPath: dest1,
        expectedSha256: expectedSha,
        onProgress: (info) => progressEvents.push(info),
      })
      assert.equal(res1.sha256, expectedSha)
      assert.equal(res1.bytes, payload.length)
      assert.equal(res1.resumed, false)
      assert.equal(existsSync(`${dest1}.part`), false)
      assert.deepEqual(readFileSync(dest1), payload)
      assert.ok(progressEvents.length > 0)

      // 2. 206 Range breakpoint resume from partial .part file
      const dest2 = join(dir, 'resumed.bin')
      const half = Math.floor(payload.length / 2)
      writeFileSync(`${dest2}.part`, payload.subarray(0, half))
      const res2 = await downloadFileWithResume({
        url: `${srv.baseUrl}/file.bin`,
        destPath: dest2,
        expectedSha256: expectedSha,
      })
      assert.equal(res2.resumed, true)
      assert.equal(res2.sha256, expectedSha)
      assert.equal(res2.bytes, payload.length)
      assert.deepEqual(readFileSync(dest2), payload)
      assert.ok(srv.getCounts().rangeRequests >= 1)

      // 3. 416 handling when .part is already complete & valid
      const dest416Ok = join(dir, 'already-done.bin')
      writeFileSync(`${dest416Ok}.part`, payload)
      const res416Ok = await downloadFileWithResume({
        url: `${srv.baseUrl}/file.bin`,
        destPath: dest416Ok,
        expectedSha256: expectedSha,
      })
      assert.equal(res416Ok.resumed, true)
      assert.deepEqual(readFileSync(dest416Ok), payload)

      // 4. 416 handling when .part is oversized/corrupt -> unlink & redownload
      const dest416Bad = join(dir, 'oversized.bin')
      writeFileSync(`${dest416Bad}.part`, Buffer.alloc(payload.length + 128, 0xee))
      const res416Bad = await downloadFileWithResume({
        url: `${srv.baseUrl}/file.bin`,
        destPath: dest416Bad,
        expectedSha256: expectedSha,
      })
      assert.equal(res416Bad.resumed, false)
      assert.deepEqual(readFileSync(dest416Bad), payload)

      // 5. SHA-256 mismatch -> MUST immediately delete .part and throw ValidationError
      const destMismatch = join(dir, 'mismatch.bin')
      await assert.rejects(
        () =>
          downloadFileWithResume({
            url: `${srv.baseUrl}/file.bin`,
            destPath: destMismatch,
            expectedSha256: '0'.repeat(64),
          }),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'SHA256_MISMATCH',
      )
      assert.equal(existsSync(`${destMismatch}.part`), false)
      assert.equal(existsSync(destMismatch), false)

      // 6. AbortSignal cancellation (pre-aborted + mid-stream)
      const preAc = new AbortController()
      preAc.abort(new Error('cancelled-before-start'))
      await assert.rejects(
        () =>
          downloadFileWithResume({
            url: `${srv.baseUrl}/file.bin`,
            destPath: join(dir, 'aborted-pre.bin'),
            expectedSha256: expectedSha,
            signal: preAc.signal,
          }),
        /cancelled-before-start/,
      )

      const midAc = new AbortController()
      const destSlow = join(dir, 'aborted-mid.bin')
      await assert.rejects(() =>
        downloadFileWithResume({
          url: `${srv.baseUrl}/slow`,
          destPath: destSlow,
          expectedSha256: expectedSha,
          signal: midAc.signal,
          onProgress: () => midAc.abort(new Error('mid-stream-cancel')),
        }),
      )
      assert.equal(existsSync(destSlow), false)

      // 7. Validation / HTTP error / maxBytes / arrayBuffer fallback
      await assert.rejects(
        () => downloadFileWithResume({ url: '', destPath: dest1, expectedSha256: expectedSha }),
        ValidationError,
      )
      await assert.rejects(
        () => downloadFileWithResume({ url: 'file:///tmp/x', destPath: dest1, expectedSha256: expectedSha }),
        ValidationError,
      )
      await assert.rejects(
        () => downloadFileWithResume({ url: `${srv.baseUrl}/file.bin`, destPath: dest1, expectedSha256: '' }),
        ValidationError,
      )
      await assert.rejects(
        () =>
          downloadFileWithResume({
            url: `${srv.baseUrl}/error500`,
            destPath: join(dir, 'err500.bin'),
            expectedSha256: expectedSha,
          }),
        SpectraError,
      )
      await assert.rejects(
        () =>
          downloadFileWithResume({
            url: `${srv.baseUrl}/file.bin`,
            destPath: join(dir, 'too-big.bin'),
            expectedSha256: expectedSha,
            maxBytes: 1024,
          }),
        ValidationError,
      )

      // arrayBuffer fallback body branch
      const destBuf = join(dir, 'arraybuf.bin')
      const tiny = Buffer.from('tiny-payload')
      const resBuf = await downloadFileWithResume({
        url: 'https://mock.local/tiny.bin',
        destPath: destBuf,
        expectedSha256: sha256Hex(tiny),
        fetchImpl: async () => ({
          status: 200,
          statusText: 'OK',
          headers: new Headers({ 'content-length': String(tiny.length) }),
          body: null,
          arrayBuffer: async () => tiny.buffer.slice(tiny.byteOffset, tiny.byteOffset + tiny.byteLength),
        }),
      })
      assert.equal(resBuf.bytes, tiny.length)
      assert.deepEqual(readFileSync(destBuf), tiny)
    } finally {
      await srv.close()
      await safeRemoveDir(dir)
    }
  })

  it('kernelManager: discoverLocalStandardBrowsers, installFromArchive/Url, registerDirectory, setDefault, uninstall, resolveKernelForProfile', async () => {
    const dir = makeTempDir('spectra-kern-mgr-')
    const vaultDir = join(dir, 'vault')
    const storage = openSpectraStorage({ vaultDir })

    // Create a mock local Chrome 158 binary for K1 discovery
    const fakeChromeDir = join(dir, 'fake-chrome')
    mkdirSync(join(fakeChromeDir, '158.0.8127.108'), { recursive: true })
    const fakeChromeExe = join(fakeChromeDir, 'chrome.exe')
    writeFileSync(fakeChromeExe, 'MZ-chrome-158')

    // Build two nested K0 kernel ZIPs (148 & 150)
    const zip148Buf = buildZipBuffer([
      { name: 'fp-148/chrome.exe', data: 'MZ-fp-148' },
      { name: 'fp-148/148.0.7712.84.manifest', data: '<m/>' },
    ])
    const zip150Buf = buildZipBuffer([
      { name: 'fp-150/chrome.exe', data: 'MZ-fp-150' },
      { name: 'fp-150/150.0.7834.52.manifest', data: '<m/>' },
    ])
    const zip148Path = join(dir, 'fp-148.zip')
    const zip150Path = join(dir, 'fp-150.zip')
    writeFileSync(zip148Path, zip148Buf)
    writeFileSync(zip150Path, zip150Buf)

    const srv = await startRangeHttpServer(zip150Buf)

    try {
      // Extension load strategy matrix
      assert.equal(resolveKernelExtensionLoadMode({ kind: 'fingerprint', track: 'K0' }), 'cli')
      assert.equal(resolveKernelExtensionLoadMode({ kind: 'cft', brand: 'cft', majorVersion: 140 }), 'cli')
      assert.equal(
        resolveKernelExtensionLoadMode({ kind: 'standard', brand: 'chrome', majorVersion: 158 }),
        'cdp',
      )
      assert.equal(
        resolveKernelExtensionLoadMode({ kind: 'standard', brand: 'chrome', majorVersion: 136 }),
        'cli',
      )
      assert.equal(resolveKernelExtensionLoadMode(null), 'unsupported')

      const km = createKernelManager({
        vaultDir,
        kernelsRepo: storage.kernels,
        profilesRepo: storage.profiles,
        platform: 'win32',
        arch: 'x64',
        standardBrowserCandidates: [
          { brand: 'chrome', name: 'Fake Chrome 158', executablePath: fakeChromeExe },
          { brand: 'chrome', name: 'Duplicate Chrome', executablePath: fakeChromeExe },
          { brand: 'edge', name: 'Missing Edge', executablePath: join(dir, 'missing-edge.exe') },
        ],
      })

      // 1. Discover K1 standard browser & automatic fallback when no K0 exists
      const discovered = km.discoverLocalStandardBrowsers()
      assert.equal(discovered.length, 1)
      assert.equal(discovered[0].track, 'K1')
      assert.equal(discovered[0].version, '158.0.8127.108')
      assert.equal(discovered[0].majorVersion, 158)
      assert.equal(discovered[0].extensionLoadMode, 'cdp')

      const fallbackResolved = km.resolveKernelForProfile({})
      assert.equal(fallbackResolved.track, 'K1')
      assert.equal(fallbackResolved.stealthLevel, 'fallback_non_stealth')
      assert.equal(fallbackResolved.fallback, true)

      // 2. Install K0 148 from archive -> becomes default automatically
      const k148 = await km.installFromArchive({
        archivePath: zip148Path,
        expectedSha256: sha256Hex(zip148Buf),
        kernelId: 'fp-148-stable',
      })
      assert.equal(k148.id, 'fp-148-stable')
      assert.equal(k148.version, '148.0.7712.84')
      assert.equal(k148.track, 'K0')
      assert.equal(k148.isDefault, true)
      assert.equal(k148.extensionLoadMode, 'cli')
      assert.equal(existsSync(k148.executablePath), true)

      // Reject mismatched SHA-256
      await assert.rejects(
        () => km.installFromArchive({ archivePath: zip148Path, expectedSha256: 'f'.repeat(64) }),
        ValidationError,
      )

      // 3. Install K0 150 via HTTP URL (multi-kernel coexistence)
      const k150 = await km.installFromUrl({
        url: `${srv.baseUrl}/fp-150.zip`,
        expectedSha256: sha256Hex(zip150Buf),
        kernelId: 'fp-150-stable',
      })
      assert.equal(k150.id, 'fp-150-stable')
      assert.equal(k150.version, '150.0.7834.52')
      assert.equal(k150.isDefault, false)

      // 4. setDefault only flips DB pointer; immutable directories untouched
      const before148Path = k148.installPath
      const before150Path = k150.installPath
      const switched = km.setDefault('fp-150-stable')
      assert.equal(switched.isDefault, true)
      assert.equal(existsSync(before148Path), true)
      assert.equal(existsSync(before150Path), true)
      assert.equal(km.list().defaultKernelId, 'fp-150-stable')

      // 5. registerDirectory (external in-place + copyToVault)
      const extDir = join(dir, 'external-k0')
      mkdirSync(extDir, { recursive: true })
      writeFileSync(join(extDir, 'chrome.exe'), 'MZ-external')
      const extReg = km.registerDirectory({
        dirPath: extDir,
        version: '144.0.0.1',
        kernelId: 'ext-144',
        copyToVault: false,
      })
      assert.equal(extReg.installPath, extDir)
      assert.throws(() => km.registerDirectory({ dirPath: extDir, kernelId: '../bad' }), ValidationError)

      const copiedReg = km.registerDirectory({
        dirPath: extDir,
        version: '144.0.0.2',
        kernelId: 'copied-144',
        copyToVault: true,
      })
      assert.ok(copiedReg.installPath.startsWith(km.versionsDir))

      // 6. resolveKernelForProfile priority: explicit -> default -> ready K0 -> K1
      assert.equal(km.resolveKernelForProfile({ kernelId: 'fp-148-stable' }).id, 'fp-148-stable')
      assert.equal(km.resolveKernelForProfile({ kernelId: discovered[0].id }).track, 'K1')
      assert.equal(km.resolveKernelForProfile({}).id, 'fp-150-stable')
      assert.throws(() => km.resolveKernelForProfile({ kernelId: 'missing-id' }), NotFoundError)

      // 7. uninstall blocks when running or referenced by profile
      assert.throws(
        () => km.uninstall('fp-150-stable', { runningKernelIds: ['fp-150-stable'] }),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'KERNEL_RUNNING',
      )

      const prof = storage.profiles.create({ name: 'Bound Profile', kernelId: 'fp-148-stable' })
      assert.throws(
        () => km.uninstall('fp-148-stable'),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'KERNEL_IN_USE',
      )

      // External directory uninstall removes DB record ONLY, never deletes external files
      const unExt = km.uninstall('ext-144')
      assert.equal(unExt.uninstalled, true)
      assert.equal(unExt.removedFiles, false)
      assert.equal(existsSync(extDir), true)

      // Managed version uninstall removes Vault dir
      const unCopied = km.uninstall('copied-144')
      assert.equal(unCopied.uninstalled, true)
      assert.equal(unCopied.removedFiles, true)
      assert.equal(existsSync(copiedReg.installPath), false)

      // Unbind profile & uninstall remaining K0s -> resolveKernelForProfile degrades back to K1!
      storage.profiles.update(prof.id, { kernelId: null })
      km.uninstall('fp-148-stable')
      km.uninstall('fp-150-stable')
      const degraded = km.resolveKernelForProfile({})
      assert.equal(degraded.track, 'K1')
      assert.equal(degraded.fallback, true)

      // When no K0 and no K1 exist -> NotFoundError
      const kmEmpty = createKernelManager({
        vaultDir,
        kernelsRepo: storage.kernels,
        standardBrowserCandidates: [],
      })
      assert.throws(() => kmEmpty.resolveKernelForProfile({}), NotFoundError)
    } finally {
      await srv.close()
      storage.close()
      await safeRemoveDir(dir)
    }
  })

  it('R3-B2: real known-hashes.json integrity, inferAssetKeyFromFileName, universal macOS & dual-hash verification', async () => {
    const dir = makeTempDir('spectra-kern-r3b2-')
    const vaultDir = join(dir, 'vault')
    const storage = openSpectraStorage({ vaultDir })

    const mockZip150Buf = buildZipBuffer([
      { name: 'fp-150/chrome.exe', data: 'MZ-fp-150-real-test' },
      { name: 'fp-150/150.0.7871.186.manifest', data: '<m/>' },
    ])
    const mockZip150Sha = sha256Hex(mockZip150Buf)
    const srv = await startRangeHttpServer(mockZip150Buf)

    try {
      // 1. 直接加载仓库真实 packages/kernels/known-hashes.json
      const rawManifest = JSON.parse(
        readFileSync(new URL('../../packages/kernels/known-hashes.json', import.meta.url), 'utf8'),
      )
      const loadedManifest = loadKnownHashes()
      assert.equal(rawManifest.snapshotDate, '2026-12-19')
      assert.equal(rawManifest.digestSource, 'github_release_api_verified')
      assert.equal(loadedManifest.snapshotDate, '2026-12-19')
      assert.equal(loadedManifest.digestSource, 'github_release_api_verified')

      // 断言包含 144 / 148 / 150 三个真实 tag
      assert.equal(rawManifest.releases['144']?.tag, '144.0.7559.132')
      assert.equal(rawManifest.releases['144']?.version, '144.0.7559.132')
      assert.equal(rawManifest.releases['148']?.tag, '148.0.7778.215')
      assert.equal(rawManifest.releases['148']?.version, '148.0.7778.215')
      assert.equal(rawManifest.releases['150']?.tag, '150.0.7871.186')
      assert.equal(rawManifest.releases['150']?.version, '150.0.7871.186')

      // 断言所有资产（含备选资产）的 sha256 均为 64 位小写 hex、0 个 null、且均为真实 ungoogled-chromium 文件名
      const hex64Re = /^[0-9a-f]{64}$/
      let checkedAssets = 0
      let nullShaCount = 0
      for (const rel of Object.values(rawManifest.releases)) {
        const allAssetEntries = [
          ...Object.entries(rel.assets ?? {}),
          ...Object.entries(rel.alternateAssets ?? {}),
        ]
        assert.ok(allAssetEntries.length > 0)
        for (const [, asset] of allAssetEntries) {
          checkedAssets += 1
          if (asset.sha256 === null || asset.sha256 === undefined) nullShaCount += 1
          assert.match(String(asset.sha256), hex64Re, `Invalid sha256 on ${asset.fileName}`)
          assert.ok(
            String(asset.fileName).startsWith('ungoogled-chromium'),
            `Expected real ungoogled-chromium filename, got ${asset.fileName}`,
          )
          assert.equal(String(asset.fileName).startsWith('fingerprint-chromium-'), false)
          assert.ok(
            String(asset.url).startsWith(
              `https://github.com/adryfish/fingerprint-chromium/releases/download/${rel.tag}/`,
            ),
          )
          assert.ok(Number.isInteger(asset.size) && asset.size > 0)
          assert.equal(asset.digestSource, 'github_release_api_verified')
        }
      }
      assert.ok(checkedAssets >= 13)
      assert.equal(nullShaCount, 0)

      // 144 / 150 上游无 macOS 资产，绝不虚构；148 有真实单包 macos.dmg
      assert.equal(rawManifest.releases['144'].assets['darwin-arm64'], undefined)
      assert.equal(rawManifest.releases['144'].assets['darwin-x64'], undefined)
      assert.equal(rawManifest.releases['150'].assets['darwin-arm64'], undefined)
      assert.equal(rawManifest.releases['150'].assets['darwin-x64'], undefined)
      assert.equal(
        rawManifest.releases['148'].assets['darwin-universal'].fileName,
        'ungoogled-chromium_148.0.7778.215-1.1_macos.dmg',
      )
      assert.equal(rawManifest.releases['148'].assets['darwin-universal'].universalMacos, true)
      assert.equal(
        rawManifest.releases['148'].assets['darwin-arm64'].sha256,
        'b72f091e2e1a7583eed389c4b8e3534ed355e568af8c8bbf8fc30a25e23ca679',
      )
      assert.equal(
        rawManifest.releases['148'].assets['darwin-x64'].sha256,
        'b72f091e2e1a7583eed389c4b8e3534ed355e568af8c8bbf8fc30a25e23ca679',
      )

      // 2. inferAssetKeyFromFileName & resolveAssetForPlatform 精确识别真实资产名
      assert.equal(
        inferAssetKeyFromFileName('ungoogled-chromium_150.0.7871.186-1.1_windows_x64.zip'),
        'win32-x64',
      )
      assert.equal(inferAssetKeyFromFileName('ungoogled-chromium_150.0.7871.186-1.1_installer_x64.exe'), null)
      assert.equal(
        inferAssetKeyFromFileName('ungoogled-chromium-150.0.7871.186-1-x86_64_linux.tar.xz'),
        'linux-x64',
      )
      assert.equal(inferAssetKeyFromFileName('ungoogled-chromium-150.0.7871.186-1-x86_64.AppImage'), null)
      assert.equal(
        inferAssetKeyFromFileName('ungoogled-chromium_148.0.7778.215-1.1_macos.dmg'),
        'darwin-universal',
      )
      assert.equal(
        inferAssetKeyFromFileName('ungoogled-chromium_148.0.7778.215-1.1_macos_arm64.dmg'),
        'darwin-arm64',
      )
      assert.equal(
        inferAssetKeyFromFileName('ungoogled-chromium_148.0.7778.215-1.1_macos_aarch64.dmg'),
        'darwin-arm64',
      )
      assert.equal(
        inferAssetKeyFromFileName('ungoogled-chromium_148.0.7778.215-1.1_macos_x64.dmg'),
        'darwin-x64',
      )
      assert.equal(
        inferAssetKeyFromFileName('ungoogled-chromium_148.0.7778.215-1.1_macos_x86_64.dmg'),
        'darwin-x64',
      )
      assert.equal(
        inferAssetKeyFromFileName('ungoogled-chromium_148.0.7778.215-1.1_macos_intel.dmg'),
        'darwin-x64',
      )

      const universalOnlyAssets = {
        'darwin-universal': {
          fileName: 'ungoogled-chromium_148.0.7778.215-1.1_macos.dmg',
          sha256: 'b72f091e2e1a7583eed389c4b8e3534ed355e568af8c8bbf8fc30a25e23ca679',
        },
      }
      assert.equal(
        resolveAssetForPlatform(universalOnlyAssets, 'darwin', 'arm64')?.assetKey,
        'darwin-universal',
      )
      assert.equal(
        resolveAssetForPlatform(universalOnlyAssets, 'darwin', 'x64')?.assetKey,
        'darwin-universal',
      )
      assert.equal(resolveAssetForPlatform(universalOnlyAssets, 'win32', 'x64'), null)

      // 3. 远端 GitHub API 合并本地真实固定哈希：投毒 digest 必标 hashMismatch + pinnedSha256 + remoteSha256
      const poisonedMacDigest = 'f'.repeat(64)
      const mergedRemote = await fetchRemoteKernelManifest({
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          json: async () => [
            {
              tag_name: '148.0.7778.215',
              published_at: '2026-06-21T04:34:00Z',
              assets: [
                {
                  name: 'ungoogled-chromium-148.0.7778.215-1-x86_64.AppImage',
                  browser_download_url:
                    'https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium-148.0.7778.215-1-x86_64.AppImage',
                  digest: 'sha256:a5fa5e6c05cb7fa3617ec2ca642ad3cc6e586ac5249cc29edb0a602d695685f0',
                  size: 188811768,
                },
                {
                  name: 'ungoogled-chromium-148.0.7778.215-1-x86_64_linux.tar.xz',
                  browser_download_url:
                    'https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium-148.0.7778.215-1-x86_64_linux.tar.xz',
                  digest: 'sha256:70d239830332e5820aa34dfcb284161cac0429eee25da642830afe04bda717f4',
                  size: 141269020,
                },
                {
                  name: 'ungoogled-chromium_148.0.7778.215-1.1_installer_x64.exe',
                  browser_download_url:
                    'https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_installer_x64.exe',
                  digest: 'sha256:1604e008130fbc2f6d10b9292fda5ff0a12f97dc9d27fef75312decd2df1cde2',
                  size: 119831040,
                },
                {
                  name: 'ungoogled-chromium_148.0.7778.215-1.1_macos.dmg',
                  browser_download_url:
                    'https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_macos.dmg',
                  digest: `sha256:${poisonedMacDigest}`,
                  size: 140187500,
                },
                {
                  name: 'ungoogled-chromium_148.0.7778.215-1.1_windows_x64.zip',
                  browser_download_url:
                    'https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_windows_x64.zip',
                  digest: 'sha256:9ef3f471b7a6641b4224532522b29141ce3746e27d55788d88e2fd951f362579',
                  size: 189767686,
                },
              ],
            },
          ],
        }),
      })
      const rel148 = mergedRemote.releases.find((r) => r.majorVersion === 148)
      assert.ok(rel148)
      assert.equal(rel148.assets['win32-x64'].hashMismatch, false)
      assert.equal(
        rel148.assets['win32-x64'].fileName,
        'ungoogled-chromium_148.0.7778.215-1.1_windows_x64.zip',
      )
      assert.equal(
        rel148.assets['linux-x64'].fileName,
        'ungoogled-chromium-148.0.7778.215-1-x86_64_linux.tar.xz',
      )
      assert.equal(rel148.assets['darwin-universal'].hashMismatch, true)
      assert.equal(
        rel148.assets['darwin-universal'].pinnedSha256,
        'b72f091e2e1a7583eed389c4b8e3534ed355e568af8c8bbf8fc30a25e23ca679',
      )
      assert.equal(rel148.assets['darwin-universal'].remoteSha256, poisonedMacDigest)
      assert.equal(rel148.assets['darwin-arm64'].hashMismatch, true)
      assert.equal(rel148.assets['darwin-x64'].hashMismatch, true)

      // 4. installFromUrl 双重哈希强校验与离线真实 known-hashes.json 校验路径
      const official150WinAsset = rawManifest.releases['150'].assets['win32-x64']
      let mockFetchCalls = 0
      const routeToLocalMockFetch = async (_url, init) => {
        mockFetchCalls += 1
        return globalThis.fetch(`${srv.baseUrl}/${official150WinAsset.fileName}`, init)
      }

      const kmReal = createKernelManager({
        vaultDir,
        kernelsRepo: storage.kernels,
        profilesRepo: storage.profiles,
        platform: 'win32',
        arch: 'x64',
        fetchImpl: routeToLocalMockFetch,
      })

      // 4a. 双重哈希冲突（本地 pinned sha256 ≠ 入参 expectedSha256）-> 立即 KERNEL_HASH_MISMATCH 拒装，且零下载
      await assert.rejects(
        () =>
          kmReal.installFromUrl({
            url: official150WinAsset.url,
            expectedSha256: 'f'.repeat(64),
          }),
        (err) =>
          err instanceof ValidationError &&
          err.details?.reasonCode === 'KERNEL_HASH_MISMATCH' &&
          err.details?.pinnedSha256 === official150WinAsset.sha256 &&
          err.details?.expectedSha256 === 'f'.repeat(64),
      )
      assert.equal(mockFetchCalls, 0)

      // 4b. 双重哈希冲突（本地 pinned sha256 ≠ 远端 remoteDigest）-> 立即 KERNEL_HASH_MISMATCH 拒装，且零下载
      await assert.rejects(
        () =>
          kmReal.installFromUrl({
            url: official150WinAsset.url,
            remoteDigest: `sha256:${'e'.repeat(64)}`,
          }),
        (err) =>
          err instanceof ValidationError &&
          err.details?.reasonCode === 'KERNEL_HASH_MISMATCH' &&
          err.details?.pinnedSha256 === official150WinAsset.sha256 &&
          err.details?.remoteSha256 === 'e'.repeat(64),
      )
      assert.equal(mockFetchCalls, 0)

      // 4c. 未知 URL 且未提供 expectedSha256 -> 一律抛出 MISSING_EXPECTED_SHA256 拒绝安装，且零下载
      await assert.rejects(
        () =>
          kmReal.installFromUrl({
            url: `${srv.baseUrl}/unlisted-kernel-binary.zip`,
          }),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'MISSING_EXPECTED_SHA256',
      )
      assert.equal(mockFetchCalls, 0)

      // 4d. 不传 expectedSha256、对清单内已知官方 URL 走真实 known-hashes.json 离线校验：
      //     实际下载本地 HTTP mock 内容并与真实 pinned sha256 校验（因 mock 字节非官方 193MB zip，触发真实 SHA256_MISMATCH）
      await assert.rejects(
        () =>
          kmReal.installFromUrl({
            url: official150WinAsset.url,
          }),
        (err) =>
          err instanceof ValidationError &&
          err.details?.reasonCode === 'SHA256_MISMATCH' &&
          err.details?.expected === official150WinAsset.sha256 &&
          err.details?.actual === mockZip150Sha,
      )
      assert.equal(mockFetchCalls, 1)

      // 4e. 不传 expectedSha256、本地 HTTP mock 内容与清单固定 sha256 一致时完整通过离线哈希校验并完成安装
      const kmPinnedMock = createKernelManager({
        vaultDir,
        kernelsRepo: storage.kernels,
        profilesRepo: storage.profiles,
        platform: 'win32',
        arch: 'x64',
        knownHashes: {
          releases: {
            150: {
              assets: {
                'win32-x64': {
                  sha256: mockZip150Sha,
                },
              },
            },
          },
        },
      })
      const installedOffline = await kmPinnedMock.installFromUrl({
        url: `${srv.baseUrl}/${official150WinAsset.fileName}`,
        kernelId: 'fp-150-offline-manifest',
      })
      assert.equal(installedOffline.id, 'fp-150-offline-manifest')
      assert.equal(installedOffline.version, '150.0.7871.186')
      assert.equal(installedOffline.sha256, mockZip150Sha)
      assert.equal(existsSync(installedOffline.executablePath), true)
    } finally {
      await srv.close()
      storage.close()
      await safeRemoveDir(dir)
    }
  })
})

// ==================== 2. packages/extensions/* ====================

describe('Phase 2 L1 — packages/extensions (crx-unpacker, manager)', () => {
  it('crx-unpacker: parses & unpacks real CRX2 and CRX3 buffers with offline warning', async () => {
    const dir = makeTempDir('spectra-ext-crx-')
    try {
      const extZip = buildZipBuffer([
        {
          name: 'manifest.json',
          data: JSON.stringify({ manifest_version: 3, name: 'Test CRX Ext', version: '1.2.3' }),
          compress: true,
        },
        { name: 'background.js', data: 'console.log("ok")' },
      ])

      const crx2 = buildCrx2Buffer(extZip)
      const parsed2 = parseCrxBuffer(crx2)
      assert.equal(parsed2.version, 2)
      assert.equal(parsed2.warning, 'offline_crx_signature_not_verified')
      assert.ok(parsed2.zipBuffer.length === extZip.length)

      const crx3 = buildCrx3Buffer(extZip)
      const parsed3 = parseCrxBuffer(crx3)
      assert.equal(parsed3.version, 3)
      assert.equal(parsed3.warning, 'offline_crx_signature_not_verified')
      assert.ok(parsed3.zipBuffer.length === extZip.length)

      const out2 = join(dir, 'unpacked-crx2')
      const res2 = unpackCrxBuffer(crx2, out2)
      assert.equal(res2.version, 2)
      assert.equal(res2.warning, 'offline_crx_signature_not_verified')
      assert.equal(existsSync(join(out2, 'manifest.json')), true)

      const crx3Path = join(dir, 'sample.crx')
      writeFileSync(crx3Path, crx3)
      const out3 = join(dir, 'unpacked-crx3')
      const res3 = unpackCrxFile(crx3Path, out3)
      assert.equal(res3.version, 3)
      assert.equal(res3.warning, 'offline_crx_signature_not_verified')
      assert.equal(readFileSync(join(out3, 'background.js'), 'utf8'), 'console.log("ok")')

      // Error handling branches
      assert.throws(() => parseCrxBuffer(null), ValidationError)
      assert.throws(() => parseCrxBuffer(Buffer.from('Cr24')), ValidationError)
      assert.throws(() => parseCrxBuffer(Buffer.from('XXXX0000000000000000')), ValidationError)
      const badVer = Buffer.alloc(24)
      badVer.write('Cr24', 0, 'ascii')
      badVer.writeUInt32LE(4, 4)
      assert.throws(() => parseCrxBuffer(badVer), ValidationError)
      assert.throws(() => unpackCrxFile(join(dir, 'missing.crx'), out3), ValidationError)

      // Malicious Zip Slip inside CRX3 is rejected
      const badZip = buildZipBuffer([{ name: '../escape.js', data: 'evil' }])
      assert.throws(() => unpackCrxBuffer(buildCrx3Buffer(badZip), join(dir, 'bad-out')), ValidationError)
    } finally {
      await safeRemoveDir(dir)
    }
  })

  it('extensionManager: dir/ZIP/CRX install, profile bindings, strategy matrix, remove & GC', async () => {
    const dir = makeTempDir('spectra-ext-mgr-')
    const vaultDir = join(dir, 'vault')
    const storage = openSpectraStorage({ vaultDir })

    try {
      // Strategy resolution matrix
      assert.equal(resolveExtensionLoadStrategy({ kind: 'fingerprint', track: 'K0' }), 'cli')
      assert.equal(
        resolveExtensionLoadStrategy({ kind: 'standard', brand: 'chrome', majorVersion: 137 }),
        'cdp',
      )
      assert.equal(
        resolveExtensionLoadStrategy({ kind: 'standard', brand: 'chrome', majorVersion: 158 }),
        'cdp',
      )
      assert.equal(resolveExtensionLoadStrategy({ kind: 'cft', brand: 'cft', majorVersion: 144 }), 'cli')

      // Manifest validation errors
      const badExtDir = join(dir, 'bad-ext')
      mkdirSync(badExtDir, { recursive: true })
      assert.throws(() => validateExtensionManifest(badExtDir), ValidationError)
      writeFileSync(join(badExtDir, 'manifest.json'), '{not-json')
      assert.throws(() => validateExtensionManifest(badExtDir), ValidationError)
      writeFileSync(
        join(badExtDir, 'manifest.json'),
        JSON.stringify({ manifest_version: 1, name: 'A', version: '1' }),
      )
      assert.throws(() => validateExtensionManifest(badExtDir), ValidationError)
      writeFileSync(
        join(badExtDir, 'manifest.json'),
        JSON.stringify({ manifest_version: 3, name: '', version: '1' }),
      )
      assert.throws(() => validateExtensionManifest(badExtDir), ValidationError)
      writeFileSync(
        join(badExtDir, 'manifest.json'),
        JSON.stringify({ manifest_version: 3, name: 'A', version: '' }),
      )
      assert.throws(() => validateExtensionManifest(badExtDir), ValidationError)

      const em = createExtensionManager({
        vaultDir,
        extensionsRepo: storage.extensions,
        profilesRepo: storage.profiles,
      })

      // 1. installFromDirectory (MV3) + idempotency
      const dirExtSrc = join(dir, 'src-dir-ext')
      mkdirSync(dirExtSrc, { recursive: true })
      writeFileSync(
        join(dirExtSrc, 'manifest.json'),
        JSON.stringify({ manifest_version: 3, name: 'Dir Ext', version: '1.0.0' }),
      )
      writeFileSync(join(dirExtSrc, 'worker.js'), 'self.oninstall = () => {}')

      const installedDir = em.installFromDirectory(dirExtSrc, { enabledGlobal: true })
      assert.equal(installedDir.duplicate, false)
      assert.equal(installedDir.enabledGlobal, true)
      assert.equal(installedDir.manifestVersion, 3)
      assert.ok(installedDir.sourcePath.startsWith(em.storeRoot))

      const duplicateDir = em.installFromDirectory(dirExtSrc, { name: 'Dir Ext Renamed' })
      assert.equal(duplicateDir.duplicate, true)
      assert.equal(duplicateDir.id, installedDir.id)
      assert.equal(duplicateDir.name, 'Dir Ext Renamed')

      // 2. installFromZip (nested subfolder)
      const zipExtPath = join(dir, 'nested-ext.zip')
      writeFileSync(
        zipExtPath,
        buildZipBuffer([
          {
            name: 'nested/manifest.json',
            data: JSON.stringify({ manifest_version: 2, name: 'Zip MV2 Ext', version: '2.0.0' }),
          },
          { name: 'nested/content.js', data: 'window.__zipExt = 1' },
        ]),
      )
      const installedZip = await em.installFromZip(zipExtPath)
      assert.equal(installedZip.sourceKind, 'zip')
      assert.equal(installedZip.manifestVersion, 2)

      // 3. installFromCrx (CRX3)
      const crxExtPath = join(dir, 'crx-ext.crx')
      writeFileSync(
        crxExtPath,
        buildCrx3Buffer(
          buildZipBuffer([
            {
              name: 'manifest.json',
              data: JSON.stringify({ manifest_version: 3, name: 'CRX3 Ext', version: '3.1.0' }),
            },
          ]),
        ),
      )
      const installedCrx = await em.installFromCrx(crxExtPath)
      assert.equal(installedCrx.sourceKind, 'crx')
      assert.equal(installedCrx.crxVersion, 3)
      assert.equal(installedCrx.warning, 'offline_crx_signature_not_verified')

      // 4. Bind to profile & resolvePathsForProfile (merges profile + global, deduplicated)
      const profile = storage.profiles.create({ name: 'Ext Test Profile' })
      em.setProfileExtensions(profile.id, [installedZip.id, installedCrx.id])
      const resolvedPaths = em.resolvePathsForProfile(profile.id)
      assert.equal(resolvedPaths.length, 3) // 2 profile + 1 global
      assert.ok(resolvedPaths.includes(installedDir.sourcePath))
      assert.ok(resolvedPaths.includes(installedZip.sourcePath))
      assert.ok(resolvedPaths.includes(installedCrx.sourcePath))

      assert.equal(em.list().length, 3)
      assert.equal(em.list({ enabledGlobal: true }).length, 1)

      // 5. remove blocks when bound unless force=true
      assert.throws(
        () => em.remove(installedZip.id),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'EXTENSION_IN_USE',
      )
      const forcedRemove = em.remove(installedZip.id, { force: true })
      assert.equal(forcedRemove.removed, true)
      assert.equal(forcedRemove.removedFiles, true)
      assert.equal(existsSync(installedZip.sourcePath), false)

      // 6. gcOrphanedStoreDirs removes unmanaged directories while preserving active ones
      const orphanDir = join(em.storeRoot, 'ext-orphan-deadbeef', '9.9.9')
      mkdirSync(orphanDir, { recursive: true })
      writeFileSync(join(orphanDir, 'junk.txt'), 'orphan')
      const gcRes = em.gcOrphanedStoreDirs()
      assert.ok(gcRes.count >= 1)
      assert.equal(existsSync(orphanDir), false)
      assert.equal(existsSync(installedDir.sourcePath), true)
      assert.equal(existsSync(installedCrx.sourcePath), true)
    } finally {
      storage.close()
      await safeRemoveDir(dir)
    }
  })
})

// ==================== 3. packages/launcher/* ====================

describe('Phase 2 L1 — packages/launcher (process-tree, browser-pool)', () => {
  it('process-tree: isProcessAlive, invalid/exited boundaries, Windows/POSIX mocks & live child kill', async () => {
    assert.equal(isProcessAlive(process.pid), true)
    assert.equal(isProcessAlive(0), false)
    assert.equal(isProcessAlive(-10), false)
    assert.equal(isProcessAlive(Number.NaN), false)

    // Invalid PID & already exited
    assert.deepEqual(await terminateProcessTree(null), {
      exited: true,
      forced: false,
      method: 'invalid_pid',
      pid: null,
    })
    assert.deepEqual(await terminateProcessTree(0), {
      exited: true,
      forced: false,
      method: 'invalid_pid',
      pid: null,
    })
    const already = await terminateProcessTree(99999, { isAliveImpl: () => false })
    assert.equal(already.method, 'already_exited')

    // Windows branch: graceful exit via taskkill /PID <pid> /T
    let winAlive = true
    const winCalls = []
    const winGrace = await terminateProcessTree(4321, {
      platform: 'win32',
      graceMs: 300,
      pollIntervalMs: 10,
      isAliveImpl: () => winAlive,
      execFileImpl: (bin, args) => {
        winCalls.push({ bin, args })
        winAlive = false
      },
    })
    assert.equal(winGrace.exited, true)
    assert.equal(winGrace.forced, false)
    assert.equal(winGrace.method, 'graceful')
    assert.deepEqual(winCalls[0], { bin: 'taskkill', args: ['/PID', '4321', '/T'] })

    // Windows branch: timeout -> forced taskkill /PID <pid> /T /F
    let winForceAlive = true
    const winForceCalls = []
    const winForced = await terminateProcessTree(4322, {
      platform: 'win32',
      graceMs: 30,
      pollIntervalMs: 10,
      forceVerifyMs: 200,
      isAliveImpl: () => winForceAlive,
      execFileImpl: (bin, args) => {
        winForceCalls.push({ bin, args })
        if (args.includes('/F')) {
          winForceAlive = false
        }
      },
    })
    assert.equal(winForced.exited, true)
    assert.equal(winForced.forced, true)
    assert.equal(winForced.method, 'taskkill')
    assert.ok(winForceCalls.some((c) => c.args.includes('/F')))

    // POSIX branch: graceful via -pid SIGTERM & forced via -pid SIGKILL
    let posixAlive = true
    const posixSignals = []
    const posixGrace = await terminateProcessTree(5555, {
      platform: 'linux',
      graceMs: 200,
      pollIntervalMs: 10,
      isAliveImpl: () => posixAlive,
      killImpl: (pid, sig) => {
        posixSignals.push({ pid, sig })
        posixAlive = false
      },
    })
    assert.equal(posixGrace.method, 'graceful')
    assert.deepEqual(posixSignals[0], { pid: -5555, sig: 'SIGTERM' })

    let posixForceAlive = true
    const posixForceSignals = []
    const posixForced = await terminateProcessTree(5556, {
      platform: 'linux',
      graceMs: 30,
      pollIntervalMs: 10,
      forceVerifyMs: 200,
      isAliveImpl: () => posixForceAlive,
      killImpl: (pid, sig) => {
        posixForceSignals.push({ pid, sig })
        if (sig === 'SIGKILL') posixForceAlive = false
      },
    })
    assert.equal(posixForced.forced, true)
    assert.equal(posixForced.method, 'sigkill_pgid')
    assert.ok(posixForceSignals.some((s) => s.pid === -5556 && s.sig === 'SIGKILL'))

    // Real local child process kill
    const liveChild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
      stdio: 'ignore',
      detached: process.platform !== 'win32',
      windowsHide: true,
    })
    assert.ok(liveChild.pid && isProcessAlive(liveChild.pid))
    const liveRes = await terminateProcessTree(liveChild, { graceMs: 150, pollIntervalMs: 20 })
    assert.equal(liveRes.exited, true)
    assert.equal(isProcessAlive(liveChild.pid), false)
  })

  it('browser-pool helpers: assertSafeProfileId, validateFingerprintConsistency, writeWebRtcPreferences, launchArgs', async () => {
    const dir = makeTempDir('spectra-bp-helper-')
    try {
      assert.equal(assertSafeProfileId('prof-01_a.b'), 'prof-01_a.b')
      for (const bad of ['', '../escape', 'a/b', 'a\\b', 'a\0b', 123]) {
        assert.throws(() => assertSafeProfileId(bad), ValidationError)
      }

      // Fingerprint consistency checks
      const k0 = { track: 'K0', kind: 'fingerprint', version: '150.0.7834.52' }
      const k1 = { track: 'K1', kind: 'standard', version: '158.0.8127.108' }
      assert.equal(validateFingerprintConsistency({}, k0).ok, true)
      assert.deepEqual(
        validateFingerprintConsistency(
          { fingerprint: { platform: 'windows', deviceMemory: 8, hardwareConcurrency: 8 } },
          k1,
          { platform: 'win32' },
        ).warnings,
        ['k1_fallback_non_stealth'],
      )
      assert.throws(
        () => validateFingerprintConsistency({ fingerprint: { deviceMemory: 3 } }, k0),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'INVALID_DEVICE_MEMORY',
      )
      assert.throws(
        () => validateFingerprintConsistency({ fingerprint: { hardwareConcurrency: 0 } }, k0),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'INVALID_HARDWARE_CONCURRENCY',
      )
      assert.throws(
        () =>
          validateFingerprintConsistency(
            { fingerprint: { platform: 'windows', osVersion: 'win11', platformVersion: '10.0.0' } },
            k0,
            { platform: 'win32' },
          ),
        (err) =>
          err instanceof ValidationError && err.details?.reasonCode === 'INVALID_WIN11_PLATFORM_VERSION',
      )
      assert.throws(
        () =>
          validateFingerprintConsistency({ fingerprint: { platform: 'macos' } }, k0, { platform: 'win32' }),
        (err) => err instanceof ValidationError && err.details?.reasonCode === 'CROSS_OS_SPOOFING_BLOCKED',
      )
      assert.equal(
        validateFingerprintConsistency({ fingerprint: { platform: 'macos' } }, k0, {
          platform: 'win32',
          allowCrossOs: true,
        }).ok,
        true,
      )

      // writeWebRtcPreferences
      const udir = join(dir, 'udir')
      const r1 = writeWebRtcPreferences(udir, 'proxy_only')
      assert.equal(r1.ipHandlingPolicy, 'disable_non_proxied_udp')
      const prefs1 = JSON.parse(readFileSync(r1.prefsPath, 'utf8'))
      assert.equal(prefs1.webrtc.nonproxied_udp_enabled, false)

      const r2 = writeWebRtcPreferences(udir, 'public_only')
      assert.equal(r2.ipHandlingPolicy, 'default_public_interface_only')
      const r3 = writeWebRtcPreferences(udir, 'default')
      assert.equal(r3.ipHandlingPolicy, 'default')

      // K1 injection script
      const script = buildK1InjectionScript(
        { fingerprint: { language: 'en-US', hardwareConcurrency: 8, deviceMemory: 4 } },
        { language: 'ja-JP', acceptLanguages: 'ja-JP,ja;q=0.9' },
      )
      assert.ok(script.includes('webdriver'))
      assert.ok(script.includes('ja-JP'))

      // buildSpectraLaunchArgs K0 vs K1
      const k0Args = buildSpectraLaunchArgs(
        {
          name: 'Alpha\nProfile',
          serialNumber: 7,
          fingerprint: {
            seed: 42,
            platform: 'windows',
            brand: 'Chrome',
            hardwareConcurrency: 8,
            screenWidth: 1440,
            screenHeight: 900,
            webrtcPolicy: 'proxy_only',
          },
          window: { mode: 'custom', width: 1200, height: 800, x: 10, y: 20 },
        },
        {
          userDataDir: udir,
          kernel: k0,
          proxyUrl: 'http://127.0.0.1:9000',
          extensionPaths: ['/ext/a'],
          extensionLoadMode: 'cli',
          headless: true,
        },
      )
      assert.ok(k0Args.includes('--headless=new'))
      assert.ok(k0Args.includes('--fingerprint-platform=windows'))
      assert.ok(k0Args.includes('--load-extension=/ext/a'))
      assert.ok(k0Args.includes('--proxy-server=http://127.0.0.1:9000'))
      assert.ok(k0Args.includes('--window-position=10,20'))
      assert.equal(
        k0Args.some((a) => a.includes('remote-allow-origins')),
        false,
      )

      const k1Args = buildSpectraLaunchArgs(
        { name: 'Beta' },
        {
          userDataDir: udir,
          kernel: k1,
          extensionPaths: ['/ext/b'],
          extensionLoadMode: 'cdp',
        },
      )
      assert.ok(k1Args.includes('--enable-unsafe-extension-debugging'))
      assert.equal(
        k1Args.some((a) => a.startsWith('--load-extension=')),
        false,
      )
    } finally {
      await safeRemoveDir(dir)
    }
  })

  it('createBrowserPool: mutex, backpressure, N1 fast-fail (<500ms), K0/K1 stealth CDP (0 Runtime.enable), tabs & N4 purge', async () => {
    const dir = makeTempDir('spectra-bp-pool-')
    const vaultDir = join(dir, 'vault')
    const storage = openSpectraStorage({ vaultDir })
    const eventBus = createEventBus()

    /**
     * Build a mock ChildProcess + fake DevToolsActivePort writer.
     */
    function makeMockChild(pid, { onSpawn = null } = {}) {
      const child = new EventEmitter()
      child.pid = pid
      child.exitCode = null
      child.signalCode = null
      child.kill = () => {
        child.exitCode = 0
        child.emit('exit', 0, null)
        return true
      }
      if (onSpawn) onSpawn(child)
      return child
    }

    function makeMockCdp({
      initialTargets = [{ targetId: 'T-PAGE-1', type: 'page', title: 'Blank', url: 'about:blank' }],
    } = {}) {
      const calls = []
      const targets = [...initialTargets]
      return {
        calls,
        closed: false,
        async send(method, params = {}, sessionId = undefined) {
          calls.push({ method, params, sessionId })
          if (method === 'Target.getTargets') return { targetInfos: [...targets] }
          if (method === 'Target.createTarget') {
            const id = `T-CREATED-${targets.length + 1}`
            targets.push({ targetId: id, type: 'page', title: '', url: params.url ?? 'about:blank' })
            return { targetId: id }
          }
          if (method === 'Target.attachToTarget') {
            return { sessionId: `SESS-${params.targetId}` }
          }
          if (method === 'Target.closeTarget') {
            const idx = targets.findIndex((t) => t.targetId === params.targetId)
            if (idx >= 0) targets.splice(idx, 1)
            return { success: true }
          }
          if (method === 'Extensions.loadUnpacked') {
            return { id: `ext-loaded-${calls.length}` }
          }
          return {}
        },
        close() {
          this.closed = true
        },
      }
    }

    try {
      const profK0 = storage.profiles.create({
        name: 'K0 Profile',
        startUrls: ['https://example.com', 'https://example.org'],
        fingerprint: {
          platform:
            process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux',
        },
      })
      const profK1 = storage.profiles.create({
        name: 'K1 Profile',
        fingerprint: {
          platform:
            process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux',
          timezone: 'America/New_York',
          language: 'en-US',
          screenWidth: 1366,
          screenHeight: 768,
        },
      })
      const profProxy = storage.profiles.create({
        name: 'Proxied Profile',
        proxy: { type: 'socks5', host: '127.0.0.1', port: 1080, username: 'u', password: 'p' },
      })

      let nextKernel = {
        id: 'k0-150',
        kind: 'fingerprint',
        track: 'K0',
        stealthLevel: 'kernel_stealth',
        version: '150.0.7834.52',
        executablePath: '/fake/fp/chrome.exe',
        extensionLoadMode: 'cli',
      }
      const mockKernelManager = {
        resolveKernelForProfile: () => nextKernel,
      }
      const mockExtManager = {
        resolvePathsForProfile: () => ['/vault/ext/demo'],
      }

      // 1. N1 fast-fail on spawn 'error' (<500ms despite portTimeoutMs = 30_000)
      const errPool = createBrowserPool({
        vaultDir,
        profilesRepo: storage.profiles,
        kernelManager: mockKernelManager,
        portTimeoutMs: 30_000,
        graceMs: 50,
        spawnImpl: () =>
          makeMockChild(null, {
            onSpawn: (c) => {
              setTimeout(() => {
                const err = new Error('spawn ENOENT')
                err.code = 'ENOENT'
                c.emit('error', err)
              }, 20)
            },
          }),
      })
      const t0 = Date.now()
      await assert.rejects(
        () => errPool.launch(profK0.id),
        (err) => err instanceof ServiceUnavailableError && err.details?.reasonCode === 'BROWSER_SPAWN_ERROR',
      )
      assert.ok(Date.now() - t0 < 500, 'spawn error must fail in <500ms, never wait 30s')
      assert.equal(errPool.stats().reservedSlots, 0)

      // 2. N1 fast-fail on early 'exit' (<500ms despite portTimeoutMs = 30_000)
      const earlyExitPool = createBrowserPool({
        vaultDir,
        profilesRepo: storage.profiles,
        kernelManager: mockKernelManager,
        portTimeoutMs: 30_000,
        graceMs: 50,
        spawnImpl: () =>
          makeMockChild(987654, {
            onSpawn: (c) => {
              setTimeout(() => {
                c.exitCode = 1
                c.emit('exit', 1, null)
              }, 20)
            },
          }),
      })
      const t1 = Date.now()
      await assert.rejects(
        () => earlyExitPool.launch(profK0.id),
        (err) => err instanceof ServiceUnavailableError && err.details?.reasonCode === 'BROWSER_EXITED_EARLY',
      )
      assert.ok(Date.now() - t1 < 500, 'early exit must fail in <500ms, never wait 30s')
      assert.equal(earlyExitPool.stats().reservedSlots, 0)

      // 3. Concurrency mutex, maxConcurrentBrowsers=1 backpressure, K0 launch & tab operations
      let spawnCount = 0
      const cdpMap = new Map()
      const pool = createBrowserPool({
        vaultDir,
        profilesRepo: storage.profiles,
        kernelManager: mockKernelManager,
        extensionManager: mockExtManager,
        eventBus,
        maxConcurrentBrowsers: 1,
        portTimeoutMs: 2000,
        graceMs: 50,
        spawnImpl: (_exec, args) => {
          spawnCount += 1
          const udirArg = args.find((a) => a.startsWith('--user-data-dir='))
          const udir = udirArg.slice('--user-data-dir='.length)
          const child = makeMockChild(700000 + spawnCount, {
            onSpawn: () => {
              setTimeout(() => {
                writeFileSync(join(udir, 'DevToolsActivePort'), '9222\n/devtools/browser/mock\n')
              }, 30)
            },
          })
          return child
        },
        attachCdpImpl: async (_wsUrl, meta) => {
          const mock = makeMockCdp({
            initialTargets:
              meta.kernel.track === 'K1'
                ? []
                : [{ targetId: 'T-K0-1', type: 'page', title: 'Start', url: 'about:blank' }],
          })
          cdpMap.set(meta.profile.id, mock)
          return mock
        },
      })

      // Concurrent double launch for same profileId -> single spawn via mutex
      const [sA, sB] = await Promise.all([pool.launch(profK0.id), pool.launch(profK0.id)])
      assert.equal(spawnCount, 1)
      assert.equal(sA.state, 'running')
      assert.equal(sB.state, 'running')
      assert.equal(sA.targetId, 'T-K0-1')
      assert.equal(sA.extensionLoadMode, 'cli')

      // K0 CDP calls: 0 Runtime.enable, no Emulation.*, strict targetId
      const k0Cdp = cdpMap.get(profK0.id)
      assert.equal(
        k0Cdp.calls.some((c) => c.method === 'Runtime.enable'),
        false,
      )
      assert.equal(
        k0Cdp.calls.some((c) => c.method.startsWith('Emulation.')),
        false,
      )
      assert.ok(
        k0Cdp.calls.some((c) => c.method === 'Target.attachToTarget' && c.params.targetId === 'T-K0-1'),
      )
      assert.ok(
        k0Cdp.calls.some((c) => c.method === 'Page.navigate' && c.params.url === 'https://example.com'),
      )

      // Global maxConcurrentBrowsers=1 rejects 2nd distinct profile
      await assert.rejects(
        () => pool.launch(profK1.id),
        (err) =>
          err instanceof ServiceUnavailableError && err.details?.reasonCode === 'MAX_CONCURRENT_BROWSERS',
      )

      // Running helpers: listRunning, runningKernelIds, getTargets, replaceTabs, closeTabs, getConnection
      assert.deepEqual(pool.runningKernelIds(), ['k0-150'])
      assert.equal(pool.listRunning().length, 1)
      assert.equal(pool.getConnection(profK0.id).targetId, 'T-K0-1')
      const targets = await pool.getTargets(profK0.id)
      assert.ok(targets.every((t) => typeof t.targetId === 'string'))

      await pool.replaceTabs(profK0.id, ['https://a.test', 'https://b.test'])
      await pool.closeTabs(profK0.id, 'others')
      await pool.closeTabs(profK0.id, 'blank')
      await pool.closeTabs(profK0.id, 'current')

      // purgeProfileDataDir rejects running profile (unless forceStop) & path traversal
      await assert.rejects(() => pool.purgeProfileDataDir(profK0.id), ConflictError)
      await assert.rejects(() => pool.purgeProfileDataDir('../outside'), ValidationError)

      // Close K0 & purge disk dir (N4 fix)
      const closeRes = await pool.close(profK0.id)
      assert.equal(closeRes.state, 'stopped')
      assert.equal(existsSync(sA.userDataDir), true)
      const purgeRes = await pool.purgeProfileDataDir(profK0.id)
      assert.equal(purgeRes.purged, true)
      assert.equal(purgeRes.existed, true)
      assert.equal(existsSync(sA.userDataDir), false)

      // Stopped profile tab queries throw ConflictError
      await assert.rejects(() => pool.getTargets(profK0.id), ConflictError)

      // 4. K1 launch: injects Emulation + Page.addScriptToEvaluateOnNewDocument + Extensions.loadUnpacked, 0 Runtime.enable
      nextKernel = {
        id: 'k1-chrome-158',
        kind: 'standard',
        brand: 'chrome',
        track: 'K1',
        stealthLevel: 'fallback_non_stealth',
        version: '158.0.8127.108',
        majorVersion: 158,
        executablePath: '/fake/chrome.exe',
        extensionLoadMode: 'cdp',
      }
      const k1Status = await pool.launch(profK1.id, { headless: true })
      assert.equal(k1Status.kernelTrack, 'K1')
      assert.equal(k1Status.extensionLoadMode, 'cdp')
      assert.equal(k1Status.loadedExtensions.length, 1)
      assert.equal(k1Status.loadedExtensions[0].mode, 'cdp')

      const k1Cdp = cdpMap.get(profK1.id)
      assert.equal(
        k1Cdp.calls.some((c) => c.method === 'Runtime.enable'),
        false,
      )
      assert.ok(k1Cdp.calls.some((c) => c.method === 'Emulation.setTimezoneOverride'))
      assert.ok(k1Cdp.calls.some((c) => c.method === 'Emulation.setLocaleOverride'))
      assert.ok(k1Cdp.calls.some((c) => c.method === 'Emulation.setDeviceMetricsOverride'))
      assert.ok(k1Cdp.calls.some((c) => c.method === 'Page.addScriptToEvaluateOnNewDocument'))
      assert.ok(
        k1Cdp.calls.some(
          (c) => c.method === 'Extensions.loadUnpacked' && c.params.path === '/vault/ext/demo',
        ),
      )

      const closedAll = await pool.closeAll()
      assert.equal(closedAll.closed, 1)

      // 5. Proxy check & geoConflict blocking on proxied profile
      let bridgeClosed = 0
      const proxyPool = createBrowserPool({
        vaultDir,
        profilesRepo: storage.profiles,
        kernelManager: mockKernelManager,
        openProxyBridgeImpl: async () => ({
          url: 'http://127.0.0.1:18080',
          stats: { trgRxBytes: 100, trgTxBytes: 50 },
          close: async () => {
            bridgeClosed += 1
          },
        }),
        probeProxyImpl: async () => ({
          ok: true,
          ip: '1.2.3.4',
          geoConfidence: 'conflict',
          conflictReason: 'JP vs US',
          geoConflict: 'JP vs US',
        }),
      })

      const directCheck = await proxyPool.checkProxy(profK0.id)
      assert.equal(directCheck.mode, 'direct')
      assert.equal(directCheck.ok, true)

      const conflictCheck = await proxyPool.checkProxy(profProxy.id)
      assert.equal(conflictCheck.geoConflict, true)
      assert.equal(conflictCheck.ok, false)
      assert.ok(bridgeClosed >= 1)

      const allowedCheck = await proxyPool.checkProxy(profProxy.id, { allowGeoConflict: true })
      assert.equal(allowedCheck.ok, true)

      await assert.rejects(
        () => proxyPool.launch(profProxy.id),
        (err) => err instanceof ConflictError && err.details?.reasonCode === 'GEO_CONFLICT',
      )
    } finally {
      storage.close()
      await safeRemoveDir(dir)
    }
  })
})

// ==================== 4. packages/api/routes/{kernels,extensions}.mjs ====================

describe('Phase 2 L1 — packages/api/routes/{kernels,extensions}.mjs full HTTP route coverage', () => {
  it('exercises all /v2/kernels*, /v2/extensions*, and /v2/profiles/:id/{extensions,launch,close,proxy-check} routes', async () => {
    const dir = makeTempDir('spectra-p2-api-')
    const vaultDir = join(dir, 'vault')
    const storage = openSpectraStorage({ vaultDir })
    const controlToken = randomBytes(16).toString('hex')
    const eventBus = createEventBus()

    // Prepare kernel ZIP, kernel dir, extension dir/zip/crx
    const kernelZipBuf = buildZipBuffer([
      { name: 'fp-150/chrome.exe', data: 'MZ-api-fp-150' },
      { name: 'fp-150/150.0.7834.52.manifest', data: '<m/>' },
    ])
    const kernelZipPath = join(dir, 'api-fp-150.zip')
    writeFileSync(kernelZipPath, kernelZipBuf)

    const kernelDir = join(dir, 'api-k-dir')
    mkdirSync(kernelDir, { recursive: true })
    writeFileSync(join(kernelDir, 'chrome.exe'), 'MZ-api-dir-kernel')

    const extDir = join(dir, 'api-ext-dir')
    mkdirSync(extDir, { recursive: true })
    writeFileSync(
      join(extDir, 'manifest.json'),
      JSON.stringify({ manifest_version: 3, name: 'API Dir Ext', version: '1.0.0' }),
    )

    const extZipPath = join(dir, 'api-ext.zip')
    writeFileSync(
      extZipPath,
      buildZipBuffer([
        {
          name: 'manifest.json',
          data: JSON.stringify({ manifest_version: 3, name: 'API Zip Ext', version: '1.1.0' }),
        },
      ]),
    )

    const extCrxPath = join(dir, 'api-ext.crx')
    writeFileSync(
      extCrxPath,
      buildCrx3Buffer(
        buildZipBuffer([
          {
            name: 'manifest.json',
            data: JSON.stringify({ manifest_version: 3, name: 'API Crx Ext', version: '1.2.0' }),
          },
        ]),
      ),
    )

    const kernelManager = createKernelManager({
      vaultDir,
      kernelsRepo: storage.kernels,
      profilesRepo: storage.profiles,
      platform: 'win32',
      arch: 'x64',
      standardBrowserCandidates: [],
      fetchImpl: async (url, init) =>
        String(url).startsWith(dlSrv.baseUrl)
          ? fetch(url, init)
          : { ok: false, status: 503, statusText: 'Offline' },
    })
    const extensionManager = createExtensionManager({
      vaultDir,
      extensionsRepo: storage.extensions,
      profilesRepo: storage.profiles,
    })

    let runningKIds = []
    const poolCalls = []
    const mockBrowserPool = {
      runningKernelIds: () => runningKIds,
      launch: async (id, opts) => {
        poolCalls.push({ op: 'launch', id, opts })
        return {
          profileId: id,
          state: 'running',
          kernelId: 'api-fp-150',
          kernelTrack: 'K0',
          extensionLoadMode: 'cli',
        }
      },
      close: async (id, opts) => {
        poolCalls.push({ op: 'close', id, opts })
        return {
          profileId: id,
          state: 'stopped',
          terminated: { exited: true, forced: false, method: 'graceful', pid: 1234 },
        }
      },
      checkProxy: async (id, opts) => {
        poolCalls.push({ op: 'checkProxy', id, opts })
        return { profileId: id, mode: 'direct', ok: true, geoConflict: false }
      },
    }

    const dlSrv = await startRangeHttpServer(kernelZipBuf)

    const api = createApiServer({
      storage,
      eventBus,
      controlToken,
      enableHttp: true,
      enableIpc: false,
      httpPort: 0,
      registerExtraRoutes: (router, ctx) => {
        ctx.kernelManager = kernelManager
        ctx.extensionManager = extensionManager
        ctx.browserPool = mockBrowserPool
        registerKernelsRoutes(router, ctx)
        registerExtensionsRoutes(router, ctx)
      },
    })

    const { httpPort: port } = await api.start()
    const authHeaders = {
      authorization: `Bearer ${controlToken}`,
      host: `127.0.0.1:${port}`,
      'content-type': 'application/json',
    }
    const call = (method, path, bodyObj = undefined, extraHeaders = {}) =>
      rawHttpRequest({
        port,
        method,
        path,
        headers: { ...authHeaders, ...extraHeaders },
        body: bodyObj !== undefined ? JSON.stringify(bodyObj) : null,
      })

    try {
      // 1. GET /v2/kernels & GET /v2/kernels/remote
      const list0 = await call('GET', '/v2/kernels?includeStandard=false')
      assert.equal(list0.statusCode, 200)
      assert.equal(list0.json.ok, true)
      assert.deepEqual(list0.json.data.items, [])

      const remoteRes = await call('GET', '/v2/kernels/remote?mirrorPrefix=https://m.test')
      assert.equal(remoteRes.statusCode, 200)
      assert.equal(remoteRes.json.data.offline, true)

      // 2. POST /v2/kernels/install validation (must specify exactly 1 source)
      const badInstall = await call('POST', '/v2/kernels/install', {})
      assert.equal(badInstall.statusCode, 400)

      // Install via archivePath (+ idempotency replay)
      const instArchive = await call(
        'POST',
        '/v2/kernels/install',
        {
          archivePath: kernelZipPath,
          expectedSha256: sha256Hex(kernelZipBuf),
          kernelId: 'api-fp-150',
        },
        { 'idempotency-key': 'idem-kern-1' },
      )
      assert.equal(instArchive.statusCode, 201)
      assert.equal(instArchive.json.data.id, 'api-fp-150')

      const replayed = await call(
        'POST',
        '/v2/kernels/install',
        {
          archivePath: kernelZipPath,
          expectedSha256: sha256Hex(kernelZipBuf),
          kernelId: 'api-fp-150',
        },
        { 'idempotency-key': 'idem-kern-1' },
      )
      assert.equal(replayed.statusCode, 201)
      assert.equal(replayed.headers['x-idempotent-replayed'], 'true')

      // Install via dirPath & via url
      const instDir = await call('POST', '/v2/kernels/install', {
        dirPath: kernelDir,
        version: '148.0.0.1',
        kernelId: 'api-dir-148',
      })
      assert.equal(instDir.statusCode, 201)

      const instUrl = await call('POST', '/v2/kernels/install', {
        url: `${dlSrv.baseUrl}/fp.zip`,
        expectedSha256: sha256Hex(kernelZipBuf),
        kernelId: 'api-url-150',
      })
      assert.equal(instUrl.statusCode, 201)

      // 3. POST /v2/kernels/:id/default
      const defRes = await call('POST', '/v2/kernels/api-dir-148/default')
      assert.equal(defRes.statusCode, 200)
      assert.equal(defRes.json.data.isDefault, true)

      // 4. DELETE /v2/kernels/:id blocked when running, succeeds when stopped
      runningKIds = ['api-url-150']
      const delBusy = await call('DELETE', '/v2/kernels/api-url-150')
      assert.equal(delBusy.statusCode, 409)
      runningKIds = []
      const delOk = await call('DELETE', '/v2/kernels/api-url-150')
      assert.equal(delOk.statusCode, 200)
      assert.equal(delOk.json.data.uninstalled, true)

      // 5. POST /v2/extensions (dirPath, zipPath, crxPath, sourcePath auto-detect, bad input)
      const ext1 = await call('POST', '/v2/extensions', { dirPath: extDir, enabledGlobal: true })
      assert.equal(ext1.statusCode, 201)
      assert.equal(ext1.json.data.enabledGlobal, true)

      const ext2 = await call('POST', '/v2/extensions', { zipPath: extZipPath })
      assert.equal(ext2.statusCode, 201)

      const ext3 = await call('POST', '/v2/extensions', { crxPath: extCrxPath })
      assert.equal(ext3.statusCode, 201)
      assert.equal(ext3.json.data.warning, 'offline_crx_signature_not_verified')

      const extAutoZip = await call('POST', '/v2/extensions', { sourcePath: extZipPath })
      assert.equal(extAutoZip.statusCode, 201)
      assert.equal(extAutoZip.json.data.duplicate, true)

      const extAutoCrx = await call('POST', '/v2/extensions', { sourcePath: extCrxPath })
      assert.equal(extAutoCrx.statusCode, 201)

      const extAutoDir = await call('POST', '/v2/extensions', { path: extDir })
      assert.equal(extAutoDir.statusCode, 201)

      const extMissing = await call('POST', '/v2/extensions', {})
      assert.equal(extMissing.statusCode, 400)

      const extInvalidSource = await call('POST', '/v2/extensions', { sourcePath: join(dir, 'nope.txt') })
      assert.equal(extInvalidSource.statusCode, 400)

      // GET /v2/extensions (all + enabledGlobal filter)
      const extListAll = await call('GET', '/v2/extensions')
      assert.equal(extListAll.statusCode, 200)
      assert.equal(extListAll.json.data.total, 3)

      const extListGlobal = await call('GET', '/v2/extensions?enabledGlobal=true')
      assert.equal(extListGlobal.statusCode, 200)
      assert.equal(extListGlobal.json.data.total, 1)

      // 6. PUT /v2/profiles/:id/extensions & DELETE /v2/extensions/:id
      const profile = storage.profiles.create({ name: 'API Route Profile' })
      const bindRes = await call('PUT', `/v2/profiles/${profile.id}/extensions`, {
        extensionIds: [ext2.json.data.id, ext3.json.data.id],
      })
      assert.equal(bindRes.statusCode, 200)
      assert.equal(bindRes.json.data.extensionIds.length, 2)

      const delExtBusy = await call('DELETE', `/v2/extensions/${ext2.json.data.id}`)
      assert.equal(delExtBusy.statusCode, 409)

      const delExtForce = await call('DELETE', `/v2/extensions/${ext2.json.data.id}?force=true`)
      assert.equal(delExtForce.statusCode, 200)
      assert.equal(delExtForce.json.data.removed, true)

      // 7. POST /v2/profiles/:id/{launch,close,proxy-check}
      const launchRes = await call('POST', `/v2/profiles/${profile.id}/launch`, { headless: true })
      assert.equal(launchRes.statusCode, 200)
      assert.equal(launchRes.json.data.state, 'running')

      const proxyCheckRes = await call('POST', `/v2/profiles/${profile.id}/proxy-check`, {
        allowGeoConflict: true,
      })
      assert.equal(proxyCheckRes.statusCode, 200)
      assert.equal(proxyCheckRes.json.data.ok, true)

      const closeRes = await call('POST', `/v2/profiles/${profile.id}/close`, { graceMs: 1000 })
      assert.equal(closeRes.statusCode, 200)
      assert.equal(closeRes.json.data.state, 'stopped')
      assert.equal(poolCalls.length, 3)
    } finally {
      await api.stop()
      await dlSrv.close()
      storage.close()
      await safeRemoveDir(dir)
    }
  })

  it('routes lazy-assemble managers from storage & return 503 when unconfigured', async () => {
    const dir = makeTempDir('spectra-p2-api-lazy-')
    const vaultDir = join(dir, 'vault')
    const storage = openSpectraStorage({ vaultDir })
    const controlToken = randomBytes(16).toString('hex')

    const apiLazy = createApiServer({
      storage,
      controlToken,
      enableHttp: true,
      enableIpc: false,
      httpPort: 0,
      registerExtraRoutes: (router, ctx) => {
        registerKernelsRoutes(router, ctx)
        registerExtensionsRoutes(router, ctx)
      },
    })

    const apiEmpty = createApiServer({
      storage: null,
      controlToken,
      enableHttp: true,
      enableIpc: false,
      httpPort: 0,
      registerExtraRoutes: (router, ctx) => {
        registerKernelsRoutes(router, ctx)
        registerExtensionsRoutes(router, ctx)
      },
    })

    const { httpPort: p1 } = await apiLazy.start()
    const { httpPort: p2 } = await apiEmpty.start()

    try {
      const h1 = { authorization: `Bearer ${controlToken}`, host: `127.0.0.1:${p1}` }
      const kList = await rawHttpRequest({
        port: p1,
        method: 'GET',
        path: '/v2/kernels?includeStandard=0',
        headers: h1,
      })
      assert.equal(kList.statusCode, 200)
      const eList = await rawHttpRequest({ port: p1, method: 'GET', path: '/v2/extensions', headers: h1 })
      assert.equal(eList.statusCode, 200)
      // browserPool not configured -> 503
      const launch503 = await rawHttpRequest({
        port: p1,
        method: 'POST',
        path: '/v2/profiles/p1/launch',
        headers: h1,
      })
      assert.equal(launch503.statusCode, 503)

      // storage null -> 503 on kernels & extensions
      const h2 = { authorization: `Bearer ${controlToken}`, host: `127.0.0.1:${p2}` }
      const k503 = await rawHttpRequest({ port: p2, method: 'GET', path: '/v2/kernels', headers: h2 })
      assert.equal(k503.statusCode, 503)
      const e503 = await rawHttpRequest({ port: p2, method: 'GET', path: '/v2/extensions', headers: h2 })
      assert.equal(e503.statusCode, 503)
    } finally {
      await apiLazy.stop()
      await apiEmpty.stop()
      storage.close()
      await safeRemoveDir(dir)
    }
  })
})
