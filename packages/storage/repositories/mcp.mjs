// MCP 权限策略、逐环境能力矩阵与无状态 MRTR HITL 审批单次原子消费仓库
import { randomUUID } from 'node:crypto'
import { ConflictError, NotFoundError, ValidationError } from '../../core/errors.mjs'
import { withTransaction } from '../db.mjs'

const MCP_POLICY_KEY = 'mcp_policy'
const DEFAULT_MCP_POLICY = {
  enabled: true,
  defaultAccess: 'deny',
  allowProfileCreation: false,
}
const VALID_HITL_DECISIONS = new Set(['approved_once', 'approved_session', 'denied', 'expired'])

function parseJsonSafe(raw, fallback) {
  try {
    return JSON.parse(String(raw ?? ''))
  } catch {
    return fallback
  }
}

function mapPermissionRow(row) {
  return {
    profileId: String(row.profile_id),
    enabled: Number(row.enabled) === 1,
    capabilities: parseJsonSafe(row.capabilities_json, ['read']),
    domainAllow: parseJsonSafe(row.domain_allow_json, []),
    domainBlock: parseJsonSafe(row.domain_block_json, []),
    requireHitl: parseJsonSafe(row.require_hitl_json, []),
    updatedAt: String(row.updated_at),
  }
}

function mapHitlRow(row) {
  return {
    id: String(row.id),
    requestHash: String(row.request_hash),
    principalId: String(row.principal_id),
    profileId: row.profile_id ? String(row.profile_id) : null,
    tool: String(row.tool),
    riskSummary: String(row.risk_summary),
    decision: String(row.decision),
    expiresAt: String(row.expires_at),
    consumedAt: row.consumed_at ? String(row.consumed_at) : null,
    createdAt: String(row.created_at),
  }
}

/**
 * @param {{ db: import('node:sqlite').DatabaseSync }} deps
 */
export function createMcpRepository({ db }) {
  const selectPermStmt = db.prepare('SELECT * FROM mcp_profile_permissions WHERE profile_id = ?')
  const selectHitlStmt = db.prepare('SELECT * FROM hitl_requests WHERE id = ?')

  return {
    getPolicy() {
      const row = /** @type {{ value_json: string } | undefined} */ (
        db.prepare('SELECT value_json FROM settings WHERE key = ?').get(MCP_POLICY_KEY)
      )
      if (!row) return { ...DEFAULT_MCP_POLICY }
      return { ...DEFAULT_MCP_POLICY, ...parseJsonSafe(row.value_json, {}) }
    },

    setPolicy(patch = {}) {
      if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
        throw new ValidationError('MCP 全局策略参数必须是对象')
      }
      const next = { ...this.getPolicy(), ...patch }
      if (
        typeof next.enabled !== 'boolean' ||
        !['allow', 'deny'].includes(next.defaultAccess) ||
        typeof next.allowProfileCreation !== 'boolean'
      ) {
        throw new ValidationError('MCP 全局策略字段值非法')
      }
      const nowIso = new Date().toISOString()
      db.prepare('INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)').run(
        MCP_POLICY_KEY,
        JSON.stringify(next),
        nowIso,
      )
      return next
    },

    listPermissions() {
      return db
        .prepare('SELECT * FROM mcp_profile_permissions ORDER BY profile_id ASC')
        .all()
        .map(mapPermissionRow)
    },

    getPermission(profileId) {
      const row = selectPermStmt.get(profileId)
      return row ? mapPermissionRow(row) : null
    },

    upsertPermission(profileId, patch = {}) {
      if (!profileId || typeof profileId !== 'string') {
        throw new ValidationError('profileId 不能为空')
      }
      const existing = this.getPermission(profileId)
      const nowIso = new Date().toISOString()
      const enabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing?.enabled ? 1 : 0
      const capabilities = Array.isArray(patch.capabilities)
        ? [...new Set(patch.capabilities.map(String))]
        : (existing?.capabilities ?? ['read'])
      const domainAllow = Array.isArray(patch.domainAllow)
        ? [...new Set(patch.domainAllow.map(String))]
        : (existing?.domainAllow ?? [])
      const domainBlock = Array.isArray(patch.domainBlock)
        ? [...new Set(patch.domainBlock.map(String))]
        : (existing?.domainBlock ?? [])
      const requireHitl = Array.isArray(patch.requireHitl)
        ? [...new Set(patch.requireHitl.map(String))]
        : (existing?.requireHitl ?? [])

      db.prepare(`
        INSERT INTO mcp_profile_permissions (
          profile_id, enabled, capabilities_json, domain_allow_json, domain_block_json, require_hitl_json, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(profile_id) DO UPDATE SET
          enabled = excluded.enabled,
          capabilities_json = excluded.capabilities_json,
          domain_allow_json = excluded.domain_allow_json,
          domain_block_json = excluded.domain_block_json,
          require_hitl_json = excluded.require_hitl_json,
          updated_at = excluded.updated_at
      `).run(
        profileId,
        enabled,
        JSON.stringify(capabilities),
        JSON.stringify(domainAllow),
        JSON.stringify(domainBlock),
        JSON.stringify(requireHitl),
        nowIso,
      )
      return mapPermissionRow(selectPermStmt.get(profileId))
    },

    deletePermission(profileId) {
      const info = db.prepare('DELETE FROM mcp_profile_permissions WHERE profile_id = ?').run(profileId)
      return { deleted: Number(info.changes) > 0, profileId }
    },

    // ---------- HITL 审批请求与防重放原子消费 ----------

    createHitlRequest({
      id = randomUUID(),
      requestHash,
      principalId,
      profileId = null,
      tool,
      riskSummary,
      expiresAt,
      nowIso = new Date().toISOString(),
    }) {
      if (!requestHash || !principalId || !tool || !riskSummary || !expiresAt) {
        throw new ValidationError(
          'HITL 请求缺少必填字段 (requestHash / principalId / tool / riskSummary / expiresAt)',
        )
      }
      db.prepare(`
        INSERT INTO hitl_requests (
          id, request_hash, principal_id, profile_id, tool, risk_summary,
          decision, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, NULL, ?)
      `).run(id, requestHash, principalId, profileId, tool, riskSummary, expiresAt, nowIso)
      return mapHitlRow(selectHitlStmt.get(id))
    },

    getHitlRequest(id) {
      const row = selectHitlStmt.get(id)
      return row ? mapHitlRow(row) : null
    },

    listPendingHitlRequests({ nowIso = new Date().toISOString() } = {}) {
      return db
        .prepare(
          "SELECT * FROM hitl_requests WHERE decision = 'pending' AND expires_at > ? ORDER BY created_at ASC",
        )
        .all(nowIso)
        .map(mapHitlRow)
    },

    decideHitlRequest(id, { decision, nowIso = new Date().toISOString() }) {
      if (!VALID_HITL_DECISIONS.has(decision)) {
        throw new ValidationError(`非法 HITL 审批决定: ${decision}`)
      }
      return withTransaction(db, () => {
        const row = /** @type {Record<string, unknown> | undefined} */ (selectHitlStmt.get(id))
        if (!row) throw new NotFoundError(`HITL 审批请求不存在: ${id}`)
        if (row.decision !== 'pending') {
          throw new ConflictError(`HITL 审批请求已决断: ${String(row.decision)}`, {
            details: { reasonCode: 'HITL_ALREADY_DECIDED' },
          })
        }
        if (String(row.expires_at) <= nowIso && decision !== 'expired') {
          db.prepare("UPDATE hitl_requests SET decision = 'expired' WHERE id = ?").run(id)
          throw new ConflictError('HITL 审批请求已过期', { details: { reasonCode: 'HITL_EXPIRED' } })
        }
        db.prepare('UPDATE hitl_requests SET decision = ? WHERE id = ? AND decision = ?').run(
          decision,
          id,
          'pending',
        )
        return mapHitlRow(selectHitlStmt.get(id))
      })
    },

    /**
     * 单次原子消费已批准的 HITL 令牌：严格校验未过期、未消费、requestHash/principal/profile/tool 全字段绑定。
     */
    consumeHitlApproval({
      id,
      requestHash,
      principalId,
      profileId = null,
      tool,
      nowIso = new Date().toISOString(),
    }) {
      return withTransaction(db, () => {
        const row = /** @type {Record<string, unknown> | undefined} */ (selectHitlStmt.get(id))
        if (!row) {
          throw new NotFoundError(`HITL 审批请求不存在: ${id}`)
        }
        if (String(row.expires_at) <= nowIso) {
          if (row.decision === 'pending') {
            db.prepare("UPDATE hitl_requests SET decision = 'expired' WHERE id = ?").run(id)
          }
          throw new ConflictError('HITL 审批令牌已过期', { details: { reasonCode: 'HITL_EXPIRED' } })
        }
        if (row.decision !== 'approved_once' && row.decision !== 'approved_session') {
          throw new ConflictError(`HITL 审批未通过（当前状态: ${String(row.decision)}）`, {
            details: { reasonCode: 'HITL_NOT_APPROVED' },
          })
        }
        if (
          String(row.request_hash) !== String(requestHash) ||
          String(row.principal_id) !== String(principalId) ||
          (row.profile_id ? String(row.profile_id) : null) !== (profileId ? String(profileId) : null) ||
          String(row.tool) !== String(tool)
        ) {
          throw new ConflictError('HITL 审批令牌与当前请求上下文不匹配（防串话/防参数篡改）', {
            details: { reasonCode: 'HITL_CONTEXT_MISMATCH' },
          })
        }

        if (row.decision === 'approved_once') {
          const info = db
            .prepare(
              "UPDATE hitl_requests SET consumed_at = ? WHERE id = ? AND decision = 'approved_once' AND consumed_at IS NULL",
            )
            .run(nowIso, id)
          if (Number(info.changes) !== 1) {
            throw new ConflictError('HITL 单次审批令牌已被消费（防重放攻击）', {
              details: { reasonCode: 'HITL_ALREADY_CONSUMED' },
            })
          }
        } else {
          // approved_session: 有效期内允许多次复用，仅记录首次使用时间
          db.prepare('UPDATE hitl_requests SET consumed_at = COALESCE(consumed_at, ?) WHERE id = ?').run(
            nowIso,
            id,
          )
        }

        return {
          consumed: true,
          request: mapHitlRow(selectHitlStmt.get(id)),
        }
      })
    },

    expireStaleHitlRequests(nowIso = new Date().toISOString()) {
      const info = db
        .prepare(
          "UPDATE hitl_requests SET decision = 'expired' WHERE decision = 'pending' AND expires_at <= ?",
        )
        .run(nowIso)
      return { expired: Number(info.changes) }
    },
  }
}
