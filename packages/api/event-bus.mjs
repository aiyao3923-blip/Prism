/**
 * Spectra v2 SSE Event Bus + Ring Replay Buffer + High-Frequency Metrics Coalescer.
 * - Maintains a bounded ring buffer (default 1000 events) for Last-Event-ID replay.
 * - Coalesces high-frequency profile traffic deltas into at most 1
 *   'profiles.traffic_batch' broadcast per metricsIntervalMs (default 500ms).
 * - Protects daemon memory by disconnecting slow consumers when
 *   res.writableLength exceeds maxWritableBytes (default 256 KiB).
 */

import { randomUUID } from 'node:crypto'

/**
 * Parse comma-separated string or array of topic filters into a normalized Set.
 * Returns null if all topics are subscribed.
 * @param {string | string[] | Set<string> | null | undefined} topics
 * @returns {Set<string> | null}
 */
function normalizeTopics(topics) {
  if (!topics) return null
  const list =
    typeof topics === 'string'
      ? topics
          .split(',')
          .map((item) => item.trim())
          .filter(Boolean)
      : Array.from(topics)
          .map((item) => String(item).trim())
          .filter(Boolean)
  if (list.length === 0 || list.includes('*')) return null
  return new Set(list)
}

/**
 * Check whether a topic matches a subscriber's topic filter set.
 * Supports exact matches and trailing prefix wildcards (e.g. 'profiles.*').
 * @param {Set<string> | null} filterSet
 * @param {string} topic
 * @returns {boolean}
 */
function matchesTopic(filterSet, topic) {
  if (!filterSet) return true
  if (filterSet.has(topic)) return true
  for (const pattern of filterSet) {
    if (pattern.endsWith('.*')) {
      const prefix = pattern.slice(0, -1)
      if (topic.startsWith(prefix)) return true
    }
  }
  return false
}

/**
 * Format an SSE frame.
 * @param {{ id?: string | number | null, event: string, data: unknown }} frame
 * @returns {string}
 */
function formatSseFrame({ id, event, data }) {
  const lines = []
  if (id !== undefined && id !== null) {
    lines.push(`id: ${String(id)}`)
  }
  lines.push(`event: ${String(event).replace(/[\r\n]+/g, ' ')}`)
  const payload = JSON.stringify(data ?? {})
  for (const line of payload.split('\n')) {
    lines.push(`data: ${line}`)
  }
  return `${lines.join('\n')}\n\n`
}

/**
 * @param {object} [options]
 * @param {number} [options.bufferSize]
 * @param {number} [options.metricsIntervalMs]
 * @param {number} [options.heartbeatIntervalMs]
 * @param {number} [options.maxWritableBytes]
 */
export function createEventBus({
  bufferSize = 1000,
  metricsIntervalMs = 500,
  heartbeatIntervalMs = 15_000,
  maxWritableBytes = 256 * 1024,
} = {}) {
  const maxBuffer = Math.max(1, Number(bufferSize) || 1000)
  const safeMetricsMs = Math.max(10, Number(metricsIntervalMs) || 500)
  const safeHeartbeatMs = Math.max(100, Number(heartbeatIntervalMs) || 15_000)
  const safeMaxWritable = Math.max(1024, Number(maxWritableBytes) || 256 * 1024)

  let eventSeq = 0
  let closed = false

  /** @type {Array<{ id: string, seq: number, topic: string, data: unknown, ts: string }>} */
  const ringBuffer = []

  /** @type {Set<{ id: string, req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, topics: Set<string> | null, cleanup: () => void }>} */
  const subscribers = new Set()

  /** @type {Map<string, Record<string, unknown>>} */
  const pendingMetrics = new Map()

  /**
   * Safely write a chunk to a subscriber, disconnecting slow or broken consumers.
   * @param {{ id: string, req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, topics: Set<string> | null, cleanup: () => void }} sub
   * @param {string} chunk
   * @returns {boolean}
   */
  function writeToSubscriber(sub, chunk) {
    const { res } = sub
    if (res.destroyed || res.writableEnded) {
      sub.cleanup()
      return false
    }
    if (typeof res.writableLength === 'number' && res.writableLength > safeMaxWritable) {
      sub.cleanup()
      try {
        res.destroy()
      } catch {
        // ignore destroy error
      }
      return false
    }
    try {
      res.write(chunk)
      return true
    } catch {
      sub.cleanup()
      try {
        res.destroy()
      } catch {
        // ignore destroy error
      }
      return false
    }
  }

  /**
   * Emit a structured event into the ring buffer and fan out to matching subscribers.
   * @param {string} topic
   * @param {unknown} [data]
   */
  function emit(topic, data = {}) {
    eventSeq += 1
    const entry = {
      id: String(eventSeq),
      seq: eventSeq,
      topic: String(topic),
      data: data ?? {},
      ts: new Date().toISOString(),
    }

    ringBuffer.push(entry)
    if (ringBuffer.length > maxBuffer) {
      ringBuffer.splice(0, ringBuffer.length - maxBuffer)
    }

    if (subscribers.size > 0) {
      const frame = formatSseFrame({
        id: entry.id,
        event: entry.topic,
        data: entry.data,
      })
      for (const sub of [...subscribers]) {
        if (matchesTopic(sub.topics, entry.topic)) {
          writeToSubscriber(sub, frame)
        }
      }
    }

    return entry
  }

  /**
   * Merge a high-frequency traffic/metric delta for a profile into the coalescing map.
   * Numeric properties accumulate additively; non-numeric properties keep latest value.
   * @param {string} profileId
   * @param {Record<string, unknown>} delta
   */
  function emitMetric(profileId, delta) {
    if (closed || !profileId || !delta || typeof delta !== 'object') return
    const key = String(profileId)
    const current = pendingMetrics.get(key) ?? { profileId: key }

    for (const [field, value] of Object.entries(delta)) {
      if (field === 'profileId') continue
      if (typeof value === 'number' && Number.isFinite(value)) {
        const prev = typeof current[field] === 'number' ? /** @type {number} */ (current[field]) : 0
        current[field] = prev + value
      } else if (value !== undefined) {
        current[field] = value
      }
    }
    pendingMetrics.set(key, current)
  }

  /**
   * Flush coalesced profile metrics into a single 'profiles.traffic_batch' event.
   */
  function flushMetrics() {
    if (pendingMetrics.size === 0) return null
    const items = Array.from(pendingMetrics.values())
    pendingMetrics.clear()
    return emit('profiles.traffic_batch', {
      items,
      count: items.length,
      flushedAt: new Date().toISOString(),
    })
  }

  const metricsTimer = setInterval(() => {
    flushMetrics()
  }, safeMetricsMs)
  metricsTimer.unref?.()

  const heartbeatTimer = setInterval(() => {
    if (subscribers.size === 0) return
    const beat = `: heartbeat ${Date.now()}\n\n`
    for (const sub of [...subscribers]) {
      writeToSubscriber(sub, beat)
    }
  }, safeHeartbeatMs)
  heartbeatTimer.unref?.()

  /**
   * Attach an HTTP response as an SSE subscriber.
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {{ topics?: string | string[] | Set<string> | null, lastEventId?: string | number | null }} [opts]
   */
  function subscribe(req, res, { topics = null, lastEventId = null } = {}) {
    if (closed) {
      res.writeHead(503, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
      })
      res.end(
        JSON.stringify({
          ok: false,
          error: {
            code: 'SERVICE_UNAVAILABLE',
            message: 'Event bus is shutting down',
            retryable: true,
          },
        }),
      )
      return null
    }

    req.setTimeout?.(0)
    res.setTimeout?.(0)
    req.socket?.setTimeout?.(0)
    req.resume?.()

    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
      'x-content-type-options': 'nosniff',
    })
    res.flushHeaders?.()

    const filterSet = normalizeTopics(topics)
    const subId = randomUUID()
    let cleaned = false

    const onReqClose = () => {
      // In Node >=18, IncomingMessage emits 'close' once the request body finishes reading
      // (req.complete === true). Only treat it as a client disconnect when not cleanly completed.
      if (!req.complete) {
        sub.cleanup()
      }
    }

    const sub = {
      id: subId,
      req,
      res,
      topics: filterSet,
      cleanup: () => {
        if (cleaned) return
        cleaned = true
        subscribers.delete(sub)
        req.off?.('close', onReqClose)
        res.off?.('close', sub.cleanup)
        res.off?.('error', sub.cleanup)
      },
    }

    subscribers.add(sub)
    req.on?.('close', onReqClose)
    res.on?.('close', sub.cleanup)
    res.on?.('error', sub.cleanup)

    // Acknowledge connection immediately so clients don't wait for first event.
    if (!writeToSubscriber(sub, `: connected ${subId}\n\n`)) {
      return null
    }

    const rawLastId =
      lastEventId !== undefined && lastEventId !== null && String(lastEventId).trim() !== ''
        ? String(lastEventId).trim()
        : typeof req.headers?.['last-event-id'] === 'string' && req.headers['last-event-id'].trim() !== ''
          ? req.headers['last-event-id'].trim()
          : null

    if (rawLastId !== null) {
      const parsedId = Number(rawLastId)
      if (!Number.isInteger(parsedId) || parsedId < 0) {
        writeToSubscriber(
          sub,
          formatSseFrame({
            event: 'system.resync_required',
            data: {
              reason: 'invalid_last_event_id',
              requestedLastEventId: rawLastId,
              currentSeq: eventSeq,
            },
          }),
        )
      } else if (parsedId > eventSeq) {
        writeToSubscriber(
          sub,
          formatSseFrame({
            event: 'system.resync_required',
            data: {
              reason: 'sequence_reset',
              requestedLastEventId: parsedId,
              currentSeq: eventSeq,
            },
          }),
        )
      } else if (parsedId < eventSeq) {
        const oldestSeq = ringBuffer.length > 0 ? ringBuffer[0].seq : eventSeq + 1
        if (parsedId < oldestSeq - 1) {
          writeToSubscriber(
            sub,
            formatSseFrame({
              event: 'system.resync_required',
              data: {
                reason: 'buffer_overflow',
                requestedLastEventId: parsedId,
                oldestAvailableSeq: oldestSeq,
                currentSeq: eventSeq,
              },
            }),
          )
        } else {
          for (const ev of ringBuffer) {
            if (ev.seq > parsedId && matchesTopic(sub.topics, ev.topic)) {
              const ok = writeToSubscriber(
                sub,
                formatSseFrame({
                  id: ev.id,
                  event: ev.topic,
                  data: ev.data,
                }),
              )
              if (!ok) break
            }
          }
        }
      }
    }

    return {
      id: subId,
      close() {
        sub.cleanup()
        if (!res.destroyed && !res.writableEnded) {
          try {
            res.end()
          } catch {
            // ignore
          }
        }
      },
    }
  }

  /**
   * Broadcast 'daemon.shutting_down', close all active SSE streams, and clear timers.
   */
  function closeAll() {
    if (closed) return
    closed = true
    clearInterval(metricsTimer)
    clearInterval(heartbeatTimer)
    pendingMetrics.clear()

    if (subscribers.size > 0) {
      const frame = formatSseFrame({
        id: String(eventSeq + 1),
        event: 'daemon.shutting_down',
        data: { ts: new Date().toISOString() },
      })
      for (const sub of [...subscribers]) {
        try {
          if (!sub.res.destroyed && !sub.res.writableEnded) {
            sub.res.write(frame)
            sub.res.end()
          }
        } catch {
          try {
            sub.res.destroy()
          } catch {
            // ignore
          }
        } finally {
          sub.cleanup()
        }
      }
    }
    subscribers.clear()
  }

  function getStats() {
    return {
      subscriberCount: subscribers.size,
      eventSeq,
      bufferedCount: ringBuffer.length,
      pendingMetricsCount: pendingMetrics.size,
      closed,
    }
  }

  return {
    emit,
    emitMetric,
    flushMetrics,
    subscribe,
    closeAll,
    getStats,
    get subscriberCount() {
      return subscribers.size
    },
    get eventSeq() {
      return eventSeq
    },
  }
}
