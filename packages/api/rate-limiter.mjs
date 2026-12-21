/**
 * Spectra v2 Token Bucket Rate Limiter.
 * Strictly isolates unauthenticated flood-protection buckets from authenticated
 * per-(scope:principalId:sessionId) buckets so unauthenticated DoS traffic can
 * never starve or lock out authenticated callers.
 */

const MS_PER_MINUTE = 60_000

/**
 * @typedef {Object} RateLimitResult
 * @property {boolean} allowed
 * @property {number} limit
 * @property {number} remaining
 * @property {number} resetEpochSec
 * @property {number} retryAfterSec
 */

/**
 * @param {object} [options]
 * @param {number} [options.defaultPerMin]
 * @param {number} [options.burst]
 * @param {number} [options.unauthPerMin]
 * @param {number} [options.unauthBurst]
 * @param {number} [options.cleanupIntervalMs]
 * @param {number} [options.idleTtlMs]
 * @param {() => number} [options.now]
 */
export function createRateLimiter({
  defaultPerMin = 120,
  burst = 30,
  unauthPerMin = 300,
  unauthBurst = undefined,
  cleanupIntervalMs = 60_000,
  idleTtlMs = 300_000,
  now = () => Date.now(),
} = {}) {
  const safeDefaultPerMin = Math.max(1, Number(defaultPerMin) || 120)
  const safeDefaultBurst = Math.max(1, Number(burst) || 30)
  const safeUnauthPerMin = Math.max(1, Number(unauthPerMin) || 300)
  const safeUnauthBurst = Math.max(
    1,
    unauthBurst !== undefined ? Number(unauthBurst) : Math.min(safeUnauthPerMin, safeDefaultBurst),
  )

  /** @type {Map<string, { tokens: number, capacity: number, refillPerMs: number, lastRefillMs: number, lastSeenMs: number }>} */
  const unauthBuckets = new Map()
  /** @type {Map<string, { tokens: number, capacity: number, refillPerMs: number, lastRefillMs: number, lastSeenMs: number }>} */
  const authBuckets = new Map()

  /**
   * @param {Map<string, { tokens: number, capacity: number, refillPerMs: number, lastRefillMs: number, lastSeenMs: number }>} store
   * @param {string} key
   * @param {number} limitPerMin
   * @param {number} capacity
   * @returns {RateLimitResult}
   */
  function consumeFromStore(store, key, limitPerMin, capacity) {
    const currentMs = now()
    const effLimit = Math.max(1, Number(limitPerMin) || safeDefaultPerMin)
    const effCapacity = Math.max(1, Number(capacity) || Math.min(effLimit, safeDefaultBurst))
    const refillPerMs = effLimit / MS_PER_MINUTE

    let bucket = store.get(key)
    if (!bucket) {
      bucket = {
        tokens: effCapacity,
        capacity: effCapacity,
        refillPerMs,
        lastRefillMs: currentMs,
        lastSeenMs: currentMs,
      }
      store.set(key, bucket)
    } else {
      const elapsedMs = Math.max(0, currentMs - bucket.lastRefillMs)
      bucket.capacity = effCapacity
      bucket.refillPerMs = refillPerMs
      bucket.tokens = Math.min(effCapacity, bucket.tokens + elapsedMs * refillPerMs)
      bucket.lastRefillMs = currentMs
      bucket.lastSeenMs = currentMs
    }

    let allowed = false
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1
      allowed = true
    }

    const remaining = Math.max(0, Math.floor(bucket.tokens))
    const missingForFull = Math.max(0, effCapacity - bucket.tokens)
    const resetMs = currentMs + Math.ceil(missingForFull / refillPerMs)
    const resetEpochSec = Math.ceil(resetMs / 1000)
    const retryAfterSec = allowed
      ? 0
      : Math.max(1, Math.ceil(Math.max(0, 1 - bucket.tokens) / refillPerMs / 1000))

    return {
      allowed,
      limit: effLimit,
      remaining,
      resetEpochSec,
      retryAfterSec,
    }
  }

  /**
   * Consume one token from the isolated unauthenticated flood-protection bucket.
   * NEVER shares state with authenticated caller buckets.
   * @param {string} remoteKey
   * @returns {RateLimitResult}
   */
  function consumeUnauth(remoteKey) {
    const normalized = String(remoteKey || 'unknown')
    return consumeFromStore(unauthBuckets, normalized, safeUnauthPerMin, safeUnauthBurst)
  }

  /**
   * Consume one token from an authenticated caller bucket keyed by
   * `${scope}:${principalId}:${sessionId}`.
   * @param {string} bucketKey
   * @param {{ limitPerMin?: number, burst?: number }} [opts]
   * @returns {RateLimitResult}
   */
  function consumeAuth(bucketKey, opts = {}) {
    const normalized = String(bucketKey || 'default')
    const effLimit =
      opts.limitPerMin !== undefined && opts.limitPerMin !== null
        ? Math.max(1, Number(opts.limitPerMin))
        : safeDefaultPerMin
    const effBurst =
      opts.burst !== undefined && opts.burst !== null
        ? Math.max(1, Number(opts.burst))
        : Math.min(effLimit, safeDefaultBurst)
    return consumeFromStore(authBuckets, normalized, effLimit, effBurst)
  }

  function cleanup() {
    const cutoff = now() - idleTtlMs
    let removed = 0
    for (const [key, bucket] of unauthBuckets.entries()) {
      if (bucket.lastSeenMs < cutoff) {
        unauthBuckets.delete(key)
        removed += 1
      }
    }
    for (const [key, bucket] of authBuckets.entries()) {
      if (bucket.lastSeenMs < cutoff) {
        authBuckets.delete(key)
        removed += 1
      }
    }
    return removed
  }

  let cleanupTimer = null
  if (cleanupIntervalMs > 0) {
    cleanupTimer = setInterval(() => {
      cleanup()
    }, cleanupIntervalMs)
    cleanupTimer.unref?.()
  }

  function stats() {
    return {
      unauthBucketCount: unauthBuckets.size,
      authBucketCount: authBuckets.size,
      defaultPerMin: safeDefaultPerMin,
      burst: safeDefaultBurst,
      unauthPerMin: safeUnauthPerMin,
      unauthBurst: safeUnauthBurst,
    }
  }

  function reset() {
    unauthBuckets.clear()
    authBuckets.clear()
  }

  function close() {
    if (cleanupTimer) {
      clearInterval(cleanupTimer)
      cleanupTimer = null
    }
    unauthBuckets.clear()
    authBuckets.clear()
  }

  return {
    consumeUnauth,
    consumeAuth,
    cleanup,
    stats,
    reset,
    close,
  }
}
