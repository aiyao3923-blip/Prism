// Spectra v2 Vault 扩展托管子系统统一出口
export {
  DEFAULT_EXTENSION_MAX_BYTES,
  DEFAULT_EXTENSION_MAX_FILES,
  parseCrxBuffer,
  unpackCrxBuffer,
  unpackCrxFile,
} from './crx-unpacker.mjs'
export {
  createExtensionManager,
  resolveExtensionLoadStrategy,
  validateExtensionManifest,
} from './manager.mjs'
