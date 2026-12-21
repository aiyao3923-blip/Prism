/**
 * Spectra v2 多窗口同步统一出口（纯 Node >=22.13 零第三方依赖，零 Runtime enable）。
 */

export { createCdpNavSync, isSyncableNavUrl } from './address-bar/cdp-nav-sync.mjs'
export { startMasterCapture } from './capture.mjs'
export {
  SYNC_WORLD_NAME,
  validWindowSyncAction,
  WINDOW_SYNC_CAPTURE_SCRIPT,
} from './capture-script.mjs'
export {
  createWindowSyncManager,
  DEFAULT_SETTINGS,
  FollowerQueue,
  normalizedSettings,
} from './manager.mjs'
export { computeActionJitterMs, createFollowerReplayer, validateWebUrl } from './replay.mjs'
export { computeMultiDisplayTileBounds, computeTileBounds, delay } from './tile.mjs'
