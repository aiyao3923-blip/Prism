// Spectra v2 浏览器池与零依赖进程树管理子系统统一出口
export {
  assertSafeProfileId,
  attachStealthCdp,
  buildK1InjectionScript,
  buildSpectraLaunchArgs,
  createBrowserPool,
  validateFingerprintConsistency,
  writeWebRtcPreferences,
} from './browser-pool.mjs'
export { isProcessAlive, terminateProcessTree } from './process-tree.mjs'
