// Spectra v2 双轨内核子系统统一出口
export { downloadFileWithResume } from './downloader.mjs'
export {
  DEFAULT_ARCHIVE_MAX_BYTES,
  DEFAULT_ARCHIVE_MAX_FILES,
  DEFAULT_ARCHIVE_MAX_RATIO,
  extractArchiveToDir,
  extractKernelArchive,
  extractZipBufferSafe,
  findKernelExecutable,
  listArchiveEntries,
  listZipBufferEntries,
  looksLikeKernel,
  sha256File,
  validateArchiveSafety,
} from './extractor.mjs'
export { createKernelManager, resolveKernelExtensionLoadMode } from './manager.mjs'
export {
  DEFAULT_GITHUB_RELEASES_API,
  fetchRemoteKernelManifest,
  loadKnownHashes,
  lookupKnownHash,
  normalizeSha256,
  resolveAssetKey,
} from './registry.mjs'
