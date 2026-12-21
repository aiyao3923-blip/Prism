// Spectra v2 强耐久 HMAC-SHA256 审计链与外部摘要锚点（落实 R2-01）
import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { ValidationError } from '../core/errors.mjs'
import { restrictPathAcl } from '../core/paths.mjs'
import { redactObject, redactSensitiveText } from '../core/redaction.mjs'
import { checkpoint, openDatabase, withTransaction } from './db.mjs'

export const GENESIS_PREV_HMAC = '0'.repeat(64)
const CRITICAL_ACTION_PATTERN = /emergency|permission|hitl/i

function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`
  }
  const entries = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(',')}}`
}

function buildCanonicalEvent(event) {
  return [
    String(event.event_id),
    String(event.occurred_at),
    String(event.category),
    String(event.actor_type),
    String(event.actor_id),
    String(event.action),
    String(event.resource_type),
    String(event.resource_id),
    String(event.outcome),
    String(event.detail_json),
    String(event.prev_hmac),
  ].join('\n')
}

function computeEventHmac(auditHmacKey, event) {
  return createHmac('sha256', auditHmacKey).update(buildCanonicalEvent(event), 'utf8').digest('hex')
}

function computeAnchorHmac(auditHmacKey, anchor) {
  const payload = `${anchor.seqStart}|${anchor.seqEnd}|${anchor.tailHmac}|${anchor.anchoredAt}`
  return createHmac('sha256', auditHmacKey).update(payload, 'utf8').digest('hex')
}

function safeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.length !== bufB.length) return false
  return timingSafeEqual(bufA, bufB)
}

function isCriticalSecurityEvent(event) {
  return (
    event.category === 'security' || event.outcome === 'denied' || CRITICAL_ACTION_PATTERN.test(event.action)
  )
}

function appendAnchorLineFsync(anchorPath, anchorObj) {
  const isNew = !existsSync(anchorPath)
  mkdirSync(dirname(anchorPath), { recursive: true })
  const line = `${JSON.stringify(anchorObj)}\n`
  const fd = openSync(anchorPath, 'a', 0o600)
  try {
    writeSync(fd, line, null, 'utf8')
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
  if (isNew) {
    try {
      restrictPathAcl(anchorPath)
    } catch {
      // 忽略不支持 ACL 工具的环境
    }
  }
}

function readAnchorsFromFile(anchorPath) {
  if (!anchorPath || !existsSync(anchorPath)) return []
  const raw = readFileSync(anchorPath, 'utf8')
  const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0)
  return lines.map((line, index) => ({ lineNumber: index + 1, raw: line }))
}

function mapAuditRow(row) {
  let detail = {}
  try {
    detail = JSON.parse(String(row.detail_json ?? '{}'))
  } catch {
    detail = {}
  }
  return {
    seq: Number(row.seq),
    eventId: String(row.event_id),
    occurredAt: String(row.occurred_at),
    category: String(row.category),
    actorType: String(row.actor_type),
    actorId: String(row.actor_id),
    action: String(row.action),
    resourceType: String(row.resource_type),
    resourceId: String(row.resource_id),
    outcome: String(row.outcome),
    detail,
    prevHmac: String(row.prev_hmac),
    eventHmac: String(row.event_hmac),
  }
}

/**
 * 创建强耐久 HMAC-SHA256 审计存储。
 * - 若传入物理 dbPath，则自动建立独立 synchronous=FULL 连接；否则在传入 db 上设置 synchronous=FULL。
 * - 独立 auditHmacKey 来自 keyProvider，绝不落盘于 SQLite 数据库。
 * - 关键安全事件提交后立即执行 PRAGMA wal_checkpoint(FULL)。
 * - 外部锚点文件 vault/audit-anchors.jsonl 通过 openSync+writeSync+fsyncSync+closeSync 强耐久追加。
 *
 * @param {{
 *   db: import('node:sqlite').DatabaseSync,
 *   dbPath?: string | null,
 *   vaultDir?: string | null,
 *   anchorPath?: string | null,
 *   keyProvider: ReturnType<import('./key-provider.mjs').createKeyProvider>,
 *   anchorInterval?: number,
 *   now?: () => Date,
 * }} options
 */
export function createAuditStore({
  db,
  dbPath = null,
  vaultDir = null,
  anchorPath = null,
  keyProvider,
  anchorInterval = 50,
  now = () => new Date(),
}) {
  if (!db) throw new ValidationError('createAuditStore 缺少 db 实例')
  if (!keyProvider) throw new ValidationError('createAuditStore 缺少 keyProvider')

  const ownsConnection = Boolean(dbPath && dbPath !== ':memory:')
  const auditDb = ownsConnection ? openDatabase(/** @type {string} */ (dbPath), { synchronous: 'FULL' }) : db
  if (!ownsConnection) {
    auditDb.exec('PRAGMA synchronous = FULL;')
  }

  const resolvedAnchorPath = anchorPath ?? (vaultDir ? join(vaultDir, 'audit-anchors.jsonl') : null)
  const interval = Math.max(1, Number.isInteger(anchorInterval) ? anchorInterval : 50)

  const selectTailStmt = auditDb.prepare('SELECT seq, event_hmac FROM audit_events ORDER BY seq DESC LIMIT 1')
  const selectBySeqStmt = auditDb.prepare('SELECT * FROM audit_events WHERE seq = ?')
  const selectAllAscStmt = auditDb.prepare('SELECT * FROM audit_events ORDER BY seq ASC')
  const insertStmt = auditDb.prepare(`
    INSERT INTO audit_events (
      event_id, occurred_at, category, actor_type, actor_id,
      action, resource_type, resource_id, outcome, detail_json,
      prev_hmac, event_hmac
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)

  let lastAnchoredSeq = 0
  if (resolvedAnchorPath && existsSync(resolvedAnchorPath)) {
    const existingLines = readAnchorsFromFile(resolvedAnchorPath)
    for (const item of existingLines) {
      try {
        const parsed = JSON.parse(item.raw)
        if (Number.isInteger(parsed?.seqEnd) && parsed.seqEnd > lastAnchoredSeq) {
          lastAnchoredSeq = parsed.seqEnd
        }
      } catch {
        // 损坏锚点行留待 verifyChain 显式检出
      }
    }
  }

  /**
   * 立即将未锚定的尾部事件刷新并 fsync 到外部锚点文件。
   */
  function flushAnchor() {
    if (!resolvedAnchorPath) return null
    const tail = /** @type {{ seq: number, event_hmac: string } | undefined} */ (selectTailStmt.get())
    if (!tail) return null
    const seqEnd = Number(tail.seq)
    if (seqEnd <= lastAnchoredSeq) return null
    const seqStart = lastAnchoredSeq + 1
    const anchoredAt = now().toISOString()
    const auditKey = keyProvider.getAuditHmacKey()
    try {
      const body = {
        seqStart,
        seqEnd,
        tailHmac: String(tail.event_hmac),
        anchoredAt,
      }
      const anchor = {
        ...body,
        anchorHmac: computeAnchorHmac(auditKey, body),
      }
      appendAnchorLineFsync(resolvedAnchorPath, anchor)
      lastAnchoredSeq = seqEnd
      return anchor
    } finally {
      auditKey.fill(0)
    }
  }

  /**
   * 追加一条脱敏并经 HMAC-SHA256 链式签名的审计事件。
   * @param {{
   *   eventId?: string,
   *   occurredAt?: string,
   *   category: string,
   *   actorType?: string,
   *   actorId?: string,
   *   action: string,
   *   resourceType?: string,
   *   resourceId?: string,
   *   outcome?: string,
   *   detail?: unknown,
   * }} input
   */
  function append(input) {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('审计事件对象不能为空')
    }
    if (typeof input.category !== 'string' || !input.category.trim()) {
      throw new ValidationError('审计事件缺少 category')
    }
    if (typeof input.action !== 'string' || !input.action.trim()) {
      throw new ValidationError('审计事件缺少 action')
    }

    const eventId = input.eventId?.trim() || randomUUID()
    const occurredAt = input.occurredAt || now().toISOString()
    const category = input.category.trim()
    const actorType = String(input.actorType ?? 'system').trim() || 'system'
    const actorId = redactSensitiveText(String(input.actorId ?? 'system'))
    const action = input.action.trim()
    const resourceType = String(input.resourceType ?? '')
    const resourceId = redactSensitiveText(String(input.resourceId ?? ''))
    const outcome = String(input.outcome ?? 'success').trim() || 'success'
    const sanitizedDetail = redactObject(input.detail ?? {})
    const detailJson = stableStringify(sanitizedDetail)

    const auditKey = keyProvider.getAuditHmacKey()
    /** @type {ReturnType<typeof mapAuditRow>} */
    let inserted
    try {
      inserted = withTransaction(auditDb, () => {
        const tail = /** @type {{ seq: number, event_hmac: string } | undefined} */ (selectTailStmt.get())
        const prevHmac = tail ? String(tail.event_hmac) : GENESIS_PREV_HMAC
        const candidate = {
          event_id: eventId,
          occurred_at: occurredAt,
          category,
          actor_type: actorType,
          actor_id: actorId,
          action,
          resource_type: resourceType,
          resource_id: resourceId,
          outcome,
          detail_json: detailJson,
          prev_hmac: prevHmac,
        }
        const eventHmac = computeEventHmac(auditKey, candidate)
        const res = insertStmt.run(
          eventId,
          occurredAt,
          category,
          actorType,
          actorId,
          action,
          resourceType,
          resourceId,
          outcome,
          detailJson,
          prevHmac,
          eventHmac,
        )
        const seq = Number(res.lastInsertRowid)
        return {
          seq,
          eventId,
          occurredAt,
          category,
          actorType,
          actorId,
          action,
          resourceType,
          resourceId,
          outcome,
          detail: sanitizedDetail,
          prevHmac,
          eventHmac,
        }
      })
    } finally {
      auditKey.fill(0)
    }

    // 关键安全事件提交后立即强制执行 PRAGMA wal_checkpoint(FULL)
    if (isCriticalSecurityEvent(inserted)) {
      checkpoint(auditDb, 'FULL')
    }

    // 达到锚点间隔时自动 fsync 写入外部锚点
    if (resolvedAnchorPath && inserted.seq - lastAnchoredSeq >= interval) {
      flushAnchor()
    }

    return inserted
  }

  /**
   * 查询审计事件（支持分类、操作者、资源、结果、时间范围与分页）。
   */
  function list({
    category = null,
    actorId = null,
    action = null,
    resourceType = null,
    resourceId = null,
    outcome = null,
    since = null,
    until = null,
    limit = 100,
    offset = 0,
  } = {}) {
    const clauses = []
    const params = []
    if (category) {
      clauses.push('category = ?')
      params.push(category)
    }
    if (actorId) {
      clauses.push('actor_id = ?')
      params.push(actorId)
    }
    if (action) {
      clauses.push('action = ?')
      params.push(action)
    }
    if (resourceType) {
      clauses.push('resource_type = ?')
      params.push(resourceType)
    }
    if (resourceId) {
      clauses.push('resource_id = ?')
      params.push(resourceId)
    }
    if (outcome) {
      clauses.push('outcome = ?')
      params.push(outcome)
    }
    if (since) {
      clauses.push('occurred_at >= ?')
      params.push(since)
    }
    if (until) {
      clauses.push('occurred_at <= ?')
      params.push(until)
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : ''
    const safeLimit = Math.min(1000, Math.max(1, Number(limit) || 100))
    const safeOffset = Math.max(0, Number(offset) || 0)

    const countRow = /** @type {{ total: number }} */ (
      auditDb.prepare(`SELECT COUNT(*) AS total FROM audit_events ${whereSql}`).get(...params)
    )
    const rows = auditDb
      .prepare(`SELECT * FROM audit_events ${whereSql} ORDER BY seq DESC LIMIT ? OFFSET ?`)
      .all(...params, safeLimit, safeOffset)

    return {
      items: rows.map((row) => mapAuditRow(row)),
      total: Number(countRow?.total ?? 0),
      limit: safeLimit,
      offset: safeOffset,
    }
  }

  function getBySeq(seq) {
    const row = selectBySeqStmt.get(seq)
    return row ? mapAuditRow(row) : null
  }

  /**
   * 导出外部可归档验证的锚点快照。
   * @param {{ flush?: boolean }} [options]
   */
  function exportAnchorSnapshot({ flush = false } = {}) {
    if (flush) {
      flushAnchor()
    }
    const tail = /** @type {{ seq: number, event_hmac: string } | undefined} */ (selectTailStmt.get())
    const anchors = []
    if (resolvedAnchorPath && existsSync(resolvedAnchorPath)) {
      for (const entry of readAnchorsFromFile(resolvedAnchorPath)) {
        try {
          anchors.push(JSON.parse(entry.raw))
        } catch {
          // 跳过非法行
        }
      }
    }
    return {
      exportedAt: now().toISOString(),
      anchorPath: resolvedAnchorPath,
      headSeq: tail ? Number(tail.seq) : 0,
      tailHmac: tail ? String(tail.event_hmac) : GENESIS_PREV_HMAC,
      anchors,
      latestAnchor: anchors.length > 0 ? anchors[anchors.length - 1] : null,
    }
  }

  /**
   * 全量重算并校验审计链完整性：检测单行篡改、删行、重排、伪造链头及外部锚点不符。
   * @param {{ checkAnchors?: boolean }} [options]
   * @returns {{ ok: boolean, totalEvents: number, checkedAnchors: number, brokenAtSeq: number | null, reason: string | null }}
   */
  function verifyChain({ checkAnchors = true } = {}) {
    const rows = selectAllAscStmt.all().map((row) => ({ ...row }))
    const auditKey = keyProvider.getAuditHmacKey()
    try {
      let expectedPrevHmac = GENESIS_PREV_HMAC
      /** @type {Map<number, string>} */
      const eventHmacBySeq = new Map()

      for (const row of rows) {
        const seq = Number(row.seq)
        const prevHmac = String(row.prev_hmac ?? '')
        const eventHmac = String(row.event_hmac ?? '')

        if (!safeHexEqual(prevHmac, expectedPrevHmac)) {
          return {
            ok: false,
            totalEvents: rows.length,
            checkedAnchors: 0,
            brokenAtSeq: seq,
            reason:
              expectedPrevHmac === GENESIS_PREV_HMAC
                ? `创世链头异常（疑似首行被删除或链头伪造），seq=${seq}`
                : `prev_hmac 断链（疑似存在删行或重排），seq=${seq}`,
          }
        }

        const expectedHmac = computeEventHmac(auditKey, row)
        if (!safeHexEqual(eventHmac, expectedHmac)) {
          return {
            ok: false,
            totalEvents: rows.length,
            checkedAnchors: 0,
            brokenAtSeq: seq,
            reason: `event_hmac 校验失败（疑似单行篡改或无密钥伪造），seq=${seq}`,
          }
        }

        eventHmacBySeq.set(seq, eventHmac)
        expectedPrevHmac = eventHmac
      }

      let checkedAnchors = 0
      if (checkAnchors && resolvedAnchorPath && existsSync(resolvedAnchorPath)) {
        const rawEntries = readAnchorsFromFile(resolvedAnchorPath)
        let prevAnchorEnd = 0
        for (const entry of rawEntries) {
          let anchor
          try {
            anchor = JSON.parse(entry.raw)
          } catch {
            return {
              ok: false,
              totalEvents: rows.length,
              checkedAnchors,
              brokenAtSeq: null,
              reason: `外部锚点文件第 ${entry.lineNumber} 行 JSON 损坏`,
            }
          }

          if (
            !Number.isInteger(anchor?.seqStart) ||
            !Number.isInteger(anchor?.seqEnd) ||
            anchor.seqStart > anchor.seqEnd ||
            anchor.seqEnd <= prevAnchorEnd ||
            typeof anchor.tailHmac !== 'string' ||
            typeof anchor.anchoredAt !== 'string' ||
            typeof anchor.anchorHmac !== 'string'
          ) {
            return {
              ok: false,
              totalEvents: rows.length,
              checkedAnchors,
              brokenAtSeq: Number.isInteger(anchor?.seqEnd) ? anchor.seqEnd : null,
              reason: `外部锚点第 ${entry.lineNumber} 行结构或序号单调性异常`,
            }
          }

          const expectedAnchorHmac = computeAnchorHmac(auditKey, anchor)
          if (!safeHexEqual(anchor.anchorHmac, expectedAnchorHmac)) {
            return {
              ok: false,
              totalEvents: rows.length,
              checkedAnchors,
              brokenAtSeq: anchor.seqEnd,
              reason: `外部锚点第 ${entry.lineNumber} 行 anchorHmac 验签失败（疑似篡改锚点文件）`,
            }
          }

          const dbTailHmac = eventHmacBySeq.get(anchor.seqEnd)
          if (!dbTailHmac) {
            return {
              ok: false,
              totalEvents: rows.length,
              checkedAnchors,
              brokenAtSeq: anchor.seqEnd,
              reason: `外部锚点 seqEnd=${anchor.seqEnd} 在数据库中缺失（疑似截断或删库重建）`,
            }
          }
          if (!safeHexEqual(dbTailHmac, anchor.tailHmac)) {
            return {
              ok: false,
              totalEvents: rows.length,
              checkedAnchors,
              brokenAtSeq: anchor.seqEnd,
              reason: `外部锚点 seqEnd=${anchor.seqEnd} 的 tailHmac 与数据库记录不匹配（疑似全链重签篡改）`,
            }
          }

          prevAnchorEnd = anchor.seqEnd
          checkedAnchors += 1
        }
      }

      return {
        ok: true,
        totalEvents: rows.length,
        checkedAnchors,
        brokenAtSeq: null,
        reason: null,
      }
    } finally {
      auditKey.fill(0)
    }
  }

  function close() {
    if (ownsConnection) {
      try {
        checkpoint(auditDb, 'PASSIVE')
      } catch {
        // 忽略关闭时的 checkpoint 异常
      }
      auditDb.close()
    }
  }

  return {
    append,
    list,
    getBySeq,
    flushAnchor,
    exportAnchorSnapshot,
    verifyChain,
    close,
    get anchorPath() {
      return resolvedAnchorPath
    },
  }
}
