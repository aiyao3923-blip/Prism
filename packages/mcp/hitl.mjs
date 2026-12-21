/**
 * Spectra v2 双栈 HITL 审批引擎（Modern 2026-07-28 MRTR + Legacy Elicitation / 桌面弹窗回调）。
 * - 持久化至 SQLite `hitl_requests` 表（支持单次原子消费防重放、防篡改、防跨请求串话）。
 * - 使用 HMAC-SHA256 签发 opaque `requestState` 令牌，严格 timingSafeEqual 验签。
 * - Modern 返回严格符合官方 2026-07-28 Schema 的 `InputRequiredResult`。
 * - Legacy 支持客户端 `elicitation/create` 或桌面审批等待回调；超时或无审批端一律 fail-closed。
 */

import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { ConflictError, NotFoundError, SpectraError, ValidationError } from '../core/errors.mjs'

const DEFAULT_TTL_MS = 120_000
const DEFAULT_LEGACY_TIMEOUT_MS = 30_000
const TOKEN_VERSION = 'v2'
const VALID_DECISIONS = new Set(['approved_once', 'approved_session', 'denied', 'expired'])

export class HitlError extends SpectraError {
  /**
   * @param {string} code
   * @param {string} message
   * @param {{ status?: number, retryable?: boolean, details?: unknown }} [options]
   */
  constructor(code, message, options = {}) {
    super(code, message, {
      status: options.status ?? 403,
      retryable: Boolean(options.retryable ?? false),
      details: options.details,
    })
  }
}

/**
 * 确定性规范 JSON 序列化（键按字典序排序）。
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`
  }
  const obj = /** @type {Record<string, unknown>} */ (value)
  const keys = Object.keys(obj).sort()
  const entries = keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
  return `{${entries.join(',')}}`
}

/**
 * 计算请求绑定哈希，覆盖 principalId / profileId / tool / 完整 args（防篡改与防跨请求串话）。
 * @param {{
 *   principalId: string,
 *   profileId?: string | null,
 *   tool: string,
 *   args?: Record<string, unknown>,
 * }} ctx
 * @returns {string}
 */
export function computeHitlRequestHash({ principalId, profileId = null, tool, args = {} }) {
  return createHash('sha256')
    .update(
      canonicalJson({
        principalId: String(principalId),
        profileId: profileId ? String(profileId) : null,
        tool: String(tool),
        args: args ?? {},
      }),
      'utf8',
    )
    .digest('hex')
}

/**
 * 构造符合 MCP 2026-07-28 `ElicitRequestFormParams` 规范的审批表单参数。
 * @param {string} riskSummary
 * @param {{ tool: string, profileId?: string | null }} meta
 */
function buildApprovalElicitParams(riskSummary, meta) {
  return {
    mode: 'form',
    message: `${riskSummary} [tool=${meta.tool}${meta.profileId ? `, profile=${meta.profileId}` : ''}]`,
    requestedSchema: {
      type: 'object',
      properties: {
        approved: {
          type: 'boolean',
          title: 'Approve high-risk action',
          description: 'Confirm whether to permit this operation',
        },
        scope: {
          type: 'string',
          title: 'Approval scope',
          enum: ['once', 'session'],
        },
      },
      required: ['approved'],
    },
  }
}

/**
 * 内存回退仓库（未注入 SQLite `storage.mcp` 时用于隔离单测，语义与 SQLite 版完全一致）。
 */
function createMemoryHitlRepo() {
  /** @type {Map<string, any>} */
  const rows = new Map()

  return {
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
      const record = {
        id,
        requestHash,
        principalId,
        profileId,
        tool,
        riskSummary,
        decision: 'pending',
        expiresAt,
        consumedAt: null,
        createdAt: nowIso,
      }
      rows.set(id, record)
      return { ...record }
    },
    getHitlRequest(id) {
      const row = rows.get(id)
      return row ? { ...row } : null
    },
    listPendingHitlRequests({ nowIso = new Date().toISOString() } = {}) {
      return [...rows.values()]
        .filter((r) => r.decision === 'pending' && r.expiresAt > nowIso)
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
        .map((r) => ({ ...r }))
    },
    decideHitlRequest(id, { decision, nowIso = new Date().toISOString() }) {
      if (!VALID_DECISIONS.has(decision)) {
        throw new ValidationError(`Invalid HITL decision: ${decision}`)
      }
      const row = rows.get(id)
      if (!row) throw new NotFoundError(`HITL request not found: ${id}`)
      if (row.decision !== 'pending') {
        throw new ConflictError(`HITL request already decided: ${row.decision}`, {
          details: { reasonCode: 'HITL_ALREADY_DECIDED' },
        })
      }
      if (row.expiresAt <= nowIso && decision !== 'expired') {
        row.decision = 'expired'
        throw new ConflictError('HITL request expired', { details: { reasonCode: 'HITL_EXPIRED' } })
      }
      row.decision = decision
      return { ...row }
    },
    consumeHitlApproval({
      id,
      requestHash,
      principalId,
      profileId = null,
      tool,
      nowIso = new Date().toISOString(),
    }) {
      const row = rows.get(id)
      if (!row) throw new NotFoundError(`HITL request not found: ${id}`)
      if (row.expiresAt <= nowIso) {
        if (row.decision === 'pending') row.decision = 'expired'
        throw new ConflictError('HITL approval token expired', { details: { reasonCode: 'HITL_EXPIRED' } })
      }
      if (row.decision !== 'approved_once' && row.decision !== 'approved_session') {
        throw new ConflictError(`HITL request not approved (state: ${row.decision})`, {
          details: { reasonCode: 'HITL_NOT_APPROVED' },
        })
      }
      if (
        row.requestHash !== String(requestHash) ||
        row.principalId !== String(principalId) ||
        (row.profileId ?? null) !== (profileId ? String(profileId) : null) ||
        row.tool !== String(tool)
      ) {
        throw new ConflictError('HITL token context mismatch', {
          details: { reasonCode: 'HITL_CONTEXT_MISMATCH' },
        })
      }
      if (row.decision === 'approved_once') {
        if (row.consumedAt !== null) {
          throw new ConflictError('HITL one-time approval already consumed', {
            details: { reasonCode: 'HITL_ALREADY_CONSUMED' },
          })
        }
        row.consumedAt = nowIso
      } else if (row.consumedAt === null) {
        row.consumedAt = nowIso
      }
      return { consumed: true, request: { ...row } }
    },
    expireStaleHitlRequests(nowIso = new Date().toISOString()) {
      let expired = 0
      for (const row of rows.values()) {
        if (row.decision === 'pending' && row.expiresAt <= nowIso) {
          row.decision = 'expired'
          expired += 1
        }
      }
      return { expired }
    },
  }
}

/**
 * 创建双栈 HITL 管理器。
 * @param {{
 *   mcpRepo?: any,
 *   storage?: any,
 *   eventBus?: any,
 *   signingKey?: Buffer | Uint8Array | string | null,
 *   ttlMs?: number,
 *   legacyTimeoutMs?: number,
 *   desktopApprover?: ((req: any, signal?: AbortSignal) => Promise<{ decision: string } | null>) | null,
 *   allowClientElicitationApproval?: boolean,
 *   now?: () => Date,
 * }} [options]
 */
export function createHitlManager({
  mcpRepo = null,
  storage = null,
  eventBus = null,
  signingKey = null,
  ttlMs = DEFAULT_TTL_MS,
  legacyTimeoutMs = DEFAULT_LEGACY_TIMEOUT_MS,
  desktopApprover = null,
  allowClientElicitationApproval = false,
  now = () => new Date(),
} = {}) {
  const repo = mcpRepo ?? storage?.mcp ?? storage?.repos?.mcp ?? createMemoryHitlRepo()

  let hmacKey
  if (signingKey) {
    hmacKey = Buffer.isBuffer(signingKey) ? signingKey : Buffer.from(signingKey)
  } else if (storage?.keyProvider && typeof storage.keyProvider.getAuditHmacKey === 'function') {
    const baseKey = storage.keyProvider.getAuditHmacKey()
    hmacKey = createHmac('sha256', baseKey).update('spectra-v2-hitl-request-state').digest()
  } else {
    hmacKey = randomBytes(32)
  }

  /** @type {Map<string, Set<(record: any) => void>>} */
  const decisionWaiters = new Map()

  /**
   * 签发 HMAC-SHA256 保护的 opaque `requestState`。
   * @param {{ id: string, requestHash: string, exp: number }} payload
   * @returns {string}
   */
  function signRequestState(payload) {
    const encoded = Buffer.from(
      JSON.stringify({
        id: payload.id,
        h: payload.requestHash.slice(0, 24),
        exp: payload.exp,
      }),
      'utf8',
    ).toString('base64url')
    const sig = createHmac('sha256', hmacKey)
      .update(`${TOKEN_VERSION}.${encoded}`, 'utf8')
      .digest('base64url')
    return `${TOKEN_VERSION}.${encoded}.${sig}`
  }

  /**
   * 校验并解析 HMAC 签名 `requestState`。
   * @param {unknown} token
   * @returns {{ id: string, h: string, exp: number }}
   */
  function verifyRequestState(token) {
    if (typeof token !== 'string' || token.length < 16 || token.length > 2048) {
      throw new HitlError('HITL_INVALID_STATE', 'Invalid or malformed HITL requestState token')
    }
    const parts = token.split('.')
    if (parts.length !== 3 || parts[0] !== TOKEN_VERSION) {
      throw new HitlError('HITL_INVALID_STATE', 'Invalid HITL requestState format')
    }
    const [ver, encoded, sig] = parts
    const expectedSig = createHmac('sha256', hmacKey).update(`${ver}.${encoded}`, 'utf8').digest('base64url')
    const bufA = Buffer.from(sig, 'utf8')
    const bufB = Buffer.from(expectedSig, 'utf8')
    if (bufA.length !== bufB.length || !timingSafeEqual(bufA, bufB)) {
      throw new HitlError('HITL_INVALID_SIGNATURE', 'HITL requestState HMAC signature verification failed')
    }

    let parsed
    try {
      parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'))
    } catch {
      throw new HitlError('HITL_INVALID_STATE', 'Corrupted HITL requestState payload')
    }
    if (
      !parsed ||
      typeof parsed.id !== 'string' ||
      typeof parsed.h !== 'string' ||
      typeof parsed.exp !== 'number'
    ) {
      throw new HitlError('HITL_INVALID_STATE', 'Incomplete HITL requestState payload')
    }
    if (now().getTime() > parsed.exp) {
      throw new HitlError('HITL_EXPIRED', 'HITL requestState token has expired')
    }
    return parsed
  }

  function notifyWaiters(id, record) {
    const set = decisionWaiters.get(id)
    if (!set) return
    decisionWaiters.delete(id)
    for (const resolve of set) {
      try {
        resolve(record)
      } catch {
        // ignore listener failure
      }
    }
  }

  /**
   * 列出当前未过期的待审批请求。
   */
  function listPending() {
    return repo.listPendingHitlRequests({ nowIso: now().toISOString() })
  }

  /**
   * 查询单条 HITL 审批记录。
   * @param {string} id
   */
  function getRequest(id) {
    return repo.getHitlRequest(id)
  }

  /**
   * 对 pending 状态的 HITL 请求做出裁决（本地桌面弹窗 / Control API 调用）。
   * @param {string} id
   * @param {{ decision: 'approved_once' | 'approved_session' | 'denied' | 'expired' }} opts
   */
  function decide(id, { decision }) {
    const updated = repo.decideHitlRequest(id, {
      decision,
      nowIso: now().toISOString(),
    })
    eventBus?.publish?.('mcp.hitl.decided', {
      id: updated.id,
      decision: updated.decision,
      tool: updated.tool,
      profileId: updated.profileId,
    })
    notifyWaiters(id, updated)
    return updated
  }

  function expireStale() {
    return repo.expireStaleHitlRequests(now().toISOString())
  }

  /**
   * 等待本地桌面控制面在超时期限内通过 decide() 决断，否则 fail-closed 过期。
   * @param {string} id
   * @param {number} timeoutMs
   * @param {AbortSignal | undefined} signal
   */
  function waitForDecision(id, timeoutMs, signal) {
    const existing = repo.getHitlRequest(id)
    if (existing && existing.decision !== 'pending') {
      return Promise.resolve(existing)
    }
    return new Promise((resolve, reject) => {
      let settled = false
      const cleanup = () => {
        clearTimeout(timer)
        signal?.removeEventListener('abort', onAbort)
        const set = decisionWaiters.get(id)
        if (set) {
          set.delete(onDecided)
          if (set.size === 0) decisionWaiters.delete(id)
        }
      }
      const onDecided = (record) => {
        if (settled) return
        settled = true
        cleanup()
        resolve(record)
      }
      const onAbort = () => {
        if (settled) return
        settled = true
        cleanup()
        try {
          repo.decideHitlRequest(id, { decision: 'denied', nowIso: now().toISOString() })
        } catch {
          // ignore if already decided
        }
        reject(new HitlError('HITL_ABORTED', 'HITL approval aborted by cancellation or emergency stop'))
      }
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        cleanup()
        try {
          repo.decideHitlRequest(id, { decision: 'expired', nowIso: now().toISOString() })
        } catch {
          // ignore if already decided
        }
        reject(new HitlError('HITL_TIMEOUT', `HITL approval timed out after ${timeoutMs}ms (fail-closed)`))
      }, timeoutMs)
      timer.unref?.()

      if (signal?.aborted) {
        onAbort()
        return
      }
      signal?.addEventListener('abort', onAbort, { once: true })
      let set = decisionWaiters.get(id)
      if (!set) {
        set = new Set()
        decisionWaiters.set(id, set)
      }
      set.add(onDecided)
    })
  }

  /**
   * 映射 SQLite 仓库抛出的 ConflictError / NotFoundError 为语义化 HitlError。
   * @param {unknown} err
   */
  function mapConsumeError(err) {
    if (err instanceof HitlError) return err
    const reasonCode =
      err && typeof err === 'object' && 'details' in err && err.details && typeof err.details === 'object'
        ? /** @type {any} */ (err.details).reasonCode
        : null
    if (reasonCode) {
      return new HitlError(String(reasonCode), err instanceof Error ? err.message : String(err), {
        status: 403,
      })
    }
    if (err instanceof NotFoundError) {
      return new HitlError('HITL_NOT_FOUND', err.message, { status: 403 })
    }
    if (err instanceof ConflictError) {
      return new HitlError('HITL_CONFLICT', err.message, { status: 403 })
    }
    return new HitlError('HITL_DENIED', err instanceof Error ? err.message : String(err), { status: 403 })
  }

  /**
   * 统一评估 HITL 流程：
   * - Modern (`2026-07-28`): 无 `requestState` 时签发 MRTR `InputRequiredResult`；携带 `requestState` 时验签并单次原子消费。
   * - Legacy (`2025-*` / `2024-11-05`): 若客户端声明 elicitation 或有桌面审批端，则同步等待批准并消费；否则 fail-closed。
   *
   * @param {{
   *   protocolEra: 'modern' | 'legacy',
   *   principalId: string,
   *   profileId?: string | null,
   *   tool: string,
   *   args: Record<string, unknown>,
   *   riskSummary: string,
   *   requestState?: string | null,
   *   inputResponses?: Record<string, any> | null,
   *   clientCapabilities?: Record<string, any> | null,
   *   requestClientElicitation?: ((params: any, signal?: AbortSignal) => Promise<any>) | null,
   *   signal?: AbortSignal,
   * }} ctx
   * @returns {Promise<
   *   | { status: 'approved', approvalId: string, request: any }
   *   | { status: 'input_required', request: any, inputRequired: { resultType: 'input_required', requestState: string, inputRequests: Record<string, any> } }
   * >}
   */
  async function evaluate({
    protocolEra = 'modern',
    principalId,
    profileId = null,
    tool,
    args,
    riskSummary,
    requestState = null,
    inputResponses = null,
    clientCapabilities = null,
    requestClientElicitation = null,
    signal = undefined,
  }) {
    const requestHash = computeHitlRequestHash({ principalId, profileId, tool, args })
    const nowDate = now()
    const nowIso = nowDate.toISOString()

    // 1. 若携带 requestState（Modern MRTR 第二轮或显式凭据重试），执行严格验签 + 原子消费
    if (requestState) {
      const verified = verifyRequestState(requestState)
      if (!requestHash.startsWith(verified.h)) {
        throw new HitlError(
          'HITL_CONTEXT_MISMATCH',
          'HITL requestState hash prefix does not match current request arguments',
        )
      }

      const existing = repo.getHitlRequest(verified.id)
      if (!existing) {
        throw new HitlError('HITL_NOT_FOUND', `HITL request not found: ${verified.id}`)
      }

      if (existing.decision === 'pending') {
        const approvalResp = inputResponses?.approval
        if (approvalResp && typeof approvalResp === 'object' && allowClientElicitationApproval) {
          const action = String(approvalResp.action ?? '')
          const approvedFlag = approvalResp.content?.approved === true
          if (action === 'accept' && approvedFlag) {
            const scope = approvalResp.content?.scope === 'session' ? 'approved_session' : 'approved_once'
            try {
              decide(verified.id, { decision: scope })
            } catch (err) {
              throw mapConsumeError(err)
            }
          } else {
            try {
              decide(verified.id, { decision: 'denied' })
            } catch {
              // ignore race
            }
            throw new HitlError(
              'HITL_DENIED',
              `HITL approval rejected by user (action=${action || 'denied'})`,
            )
          }
        } else {
          throw new HitlError('HITL_NOT_APPROVED', 'HITL approval is still pending operator decision')
        }
      }

      try {
        const consumed = repo.consumeHitlApproval({
          id: verified.id,
          requestHash,
          principalId,
          profileId,
          tool,
          nowIso,
        })
        return {
          status: 'approved',
          approvalId: verified.id,
          request: consumed.request,
        }
      } catch (err) {
        throw mapConsumeError(err)
      }
    }

    // 2. 新建 pending 审批单
    const expiresAtMs = nowDate.getTime() + ttlMs
    const expiresAt = new Date(expiresAtMs).toISOString()
    const created = repo.createHitlRequest({
      id: randomUUID(),
      requestHash,
      principalId,
      profileId,
      tool,
      riskSummary,
      expiresAt,
      nowIso,
    })

    const elicitParams = buildApprovalElicitParams(riskSummary, { tool, profileId })
    const signedState = signRequestState({
      id: created.id,
      requestHash,
      exp: expiresAtMs,
    })

    eventBus?.publish?.('mcp.hitl.requested', {
      id: created.id,
      tool: created.tool,
      profileId: created.profileId,
      principalId: created.principalId,
      riskSummary: created.riskSummary,
      expiresAt: created.expiresAt,
      protocolEra,
    })

    // 3. Modern 2026-07-28 MRTR：立即返回严格符合 Schema 的 InputRequiredResult
    if (protocolEra === 'modern') {
      return {
        status: 'input_required',
        request: created,
        inputRequired: {
          resultType: 'input_required',
          requestState: signedState,
          inputRequests: {
            approval: {
              method: 'elicitation/create',
              params: elicitParams,
            },
          },
        },
      }
    }

    // 4. Legacy 协议分支：仅在显式允许 allowClientElicitationApproval 时启用客户端 elicitation/create，
    //    否则走桌面审批回调；缺失或超时一律 fail-closed
    const supportsElicitation = Boolean(
      allowClientElicitationApproval &&
        clientCapabilities?.elicitation &&
        typeof requestClientElicitation === 'function',
    )
    if (supportsElicitation) {
      let elicitResult
      const timeoutCtrl = new AbortController()
      const onParentAbort = () => timeoutCtrl.abort(signal?.reason)
      signal?.addEventListener('abort', onParentAbort, { once: true })
      const timer = setTimeout(() => timeoutCtrl.abort(new Error('timeout')), legacyTimeoutMs)
      timer.unref?.()
      try {
        elicitResult = await requestClientElicitation(elicitParams, timeoutCtrl.signal)
      } catch {
        try {
          decide(created.id, { decision: 'expired' })
        } catch {
          // ignore
        }
        throw new HitlError('HITL_TIMEOUT', 'Legacy elicitation request failed or timed out (fail-closed)')
      } finally {
        clearTimeout(timer)
        signal?.removeEventListener('abort', onParentAbort)
      }

      if (elicitResult?.action === 'accept' && elicitResult?.content?.approved === true) {
        const decision = elicitResult.content?.scope === 'session' ? 'approved_session' : 'approved_once'
        decide(created.id, { decision })
        const consumed = repo.consumeHitlApproval({
          id: created.id,
          requestHash,
          principalId,
          profileId,
          tool,
          nowIso: now().toISOString(),
        })
        return { status: 'approved', approvalId: created.id, request: consumed.request }
      }

      try {
        decide(created.id, { decision: 'denied' })
      } catch {
        // ignore
      }
      throw new HitlError('HITL_DENIED', 'Legacy elicitation approval denied by user')
    }

    if (typeof desktopApprover === 'function') {
      let outcome
      try {
        outcome = await Promise.race([
          desktopApprover({ ...created, requestState: signedState, elicitParams }, signal),
          waitForDecision(created.id, legacyTimeoutMs, signal),
        ])
      } catch (err) {
        if (err instanceof HitlError) throw err
        try {
          decide(created.id, { decision: 'denied' })
        } catch {
          // ignore
        }
        throw new HitlError('HITL_DENIED', err instanceof Error ? err.message : 'Desktop approval failed')
      }

      const current = repo.getHitlRequest(created.id)
      if (current?.decision === 'pending' && outcome?.decision) {
        decide(created.id, { decision: outcome.decision })
      }

      try {
        const consumed = repo.consumeHitlApproval({
          id: created.id,
          requestHash,
          principalId,
          profileId,
          tool,
          nowIso: now().toISOString(),
        })
        return { status: 'approved', approvalId: created.id, request: consumed.request }
      } catch (err) {
        throw mapConsumeError(err)
      }
    }

    // 无 elicitation 也无桌面端审批器 -> 立即 fail-closed 拒绝
    try {
      decide(created.id, { decision: 'denied' })
    } catch {
      // ignore
    }
    throw new HitlError(
      'HITL_REQUIRED',
      `HITL approval required for ${tool}, but no interactive approver is available (fail-closed)`,
      { details: { approvalId: created.id, riskSummary } },
    )
  }

  return {
    signRequestState,
    verifyRequestState,
    computeRequestHash: computeHitlRequestHash,
    evaluate,
    listPending,
    getRequest,
    decide,
    expireStale,
  }
}
