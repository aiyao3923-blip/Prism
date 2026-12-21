/**
 * Spectra v2 MCP Dual-Era Streamable HTTP & Local Control Plane Routes:
 * - POST|GET|DELETE /v2/mcp                       (Dual-Era 2026-07-28 + Legacy Streamable HTTP)
 * - GET             /v2/mcp/status                (Broker / Lanes / Emergency Stop / HITL summary)
 * - GET|PUT|PATCH   /v2/mcp/policy                (Global MCP Policy)
 * - GET             /v2/mcp/permissions           (All per-profile MCP permissions)
 * - GET|PUT|DELETE  /v2/mcp/permissions/:profileId
 * - GET             /v2/mcp/approvals             (Pending HITL requests)
 * - GET             /v2/mcp/approvals/:id         (Single HITL request)
 * - POST            /v2/mcp/approvals/:id/decide  (Operator HITL decision)
 * - POST            /v2/mcp/emergency-stop        (Immediate halt + abort in-flight + optional closeAll)
 * - POST            /v2/mcp/resume                (Local control-plane operatorToken resume ONLY)
 */

import { NotFoundError } from '../../core/errors.mjs'
import { s } from '../../core/schema.mjs'
import { createMcpBroker } from '../../mcp/broker.mjs'
import { createSpectraMcpServer } from '../../mcp/server.mjs'
import { PROTOCOL_VERSION, SUPPORTED_VERSIONS } from '../../mcp/tools.mjs'

const FOUR_MIB = 4 * 1024 * 1024

const policyPatchSchema = s.object({
  enabled: s.boolean().optional(),
  defaultAccess: s.enum(['allow', 'deny']).optional(),
  allowProfileCreation: s.boolean().optional(),
})

const permissionUpsertSchema = s.object({
  enabled: s.boolean().optional(),
  capabilities: s
    .array(s.enum(['read', 'interact', 'files', 'network', 'admin']))
    .max(10)
    .optional(),
  domainAllow: s.array(s.string().trim().min(1).max(255)).max(500).optional(),
  domainBlock: s.array(s.string().trim().min(1).max(255)).max(500).optional(),
  requireHitl: s.array(s.string().trim().min(1).max(128)).max(100).optional(),
})

const hitlDecisionSchema = s.object({
  decision: s.enum(['approved_once', 'approved_session', 'denied', 'expired']),
})

const emergencyStopSchema = s.object({
  reason: s.string().max(300).optional(),
  closeBrowsers: s.boolean().optional(),
})

const resumeSchema = s.object({
  operatorToken: s.string().min(1).max(512).optional(),
})

/**
 * 解析或按需装配 Spectra MCP Server（支持测试与 Daemon 显式注入 ctx.mcpServer / ctx.mcpBroker）。
 * @param {any} ctx
 */
function resolveMcpServer(ctx) {
  if (ctx.mcpServer) return ctx.mcpServer

  const broker =
    ctx.mcpBroker ??
    createMcpBroker({
      storage: ctx.storage,
      profiles: ctx.storage?.profiles ?? ctx.storage?.repos?.profiles ?? null,
      browserPool: ctx.browserPool ?? null,
      pageDriver: ctx.pageDriver ?? null,
      scheduler: ctx.scheduler ?? ctx.schedulerEngine ?? null,
      windowSync: ctx.windowSync ?? ctx.windowSyncManager ?? null,
      serviceController: ctx.serviceController ?? null,
      eventBus: ctx.eventBus ?? null,
      permissions: ctx.mcpPermissions ?? null,
      hitl: ctx.hitlManager ?? null,
      operatorToken: ctx.operatorToken ?? ctx.controlToken ?? null,
      hitlOptions: ctx.hitlOptions ?? {},
    })

  ctx.mcpBroker = broker
  ctx.mcpServer = createSpectraMcpServer({
    broker,
    allowedOrigins: Array.isArray(ctx.mcpAllowedOrigins) ? ctx.mcpAllowedOrigins : [],
    sseKeepAliveMs: ctx.mcpSseKeepAliveMs ?? 25_000,
  })
  return ctx.mcpServer
}

/**
 * 注册全部 MCP 协议端点与本地控制面管理路由。
 * @param {any} router
 * @param {any} ctx
 */
export function registerMcpRoutes(router, ctx) {
  // ---------- Dual-Era MCP Streamable HTTP Endpoint (/v2/mcp) ----------
  const handleStreamableHttp = async (reqCtx) => {
    const srv = resolveMcpServer(ctx)
    await srv.handleHttp(reqCtx.req, reqCtx.res, {
      parsedBody: reqCtx.body,
      auth: reqCtx.auth,
    })
  }

  router.post(
    '/v2/mcp',
    {
      scope: 'read',
      isWrite: true,
      rawResponse: true,
      rawBody: true,
      exemptRequestTimeout: true,
      allowDuringEmergencyStop: true,
      allowEmptyBody: true,
      maxBodyBytes: FOUR_MIB,
    },
    handleStreamableHttp,
  )

  router.get(
    '/v2/mcp',
    {
      scope: 'read',
      rawResponse: true,
      exemptRequestTimeout: true,
      allowDuringEmergencyStop: true,
    },
    handleStreamableHttp,
  )

  router.delete(
    '/v2/mcp',
    {
      scope: 'read',
      isWrite: true,
      rawResponse: true,
      allowDuringEmergencyStop: true,
    },
    handleStreamableHttp,
  )

  // ---------- Local Control Plane: Status & Policy ----------
  router.get(
    '/v2/mcp/status',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const srv = resolveMcpServer(ctx)
      let httpEndpoint =
        (typeof ctx.getHttpEndpoint === 'function' ? ctx.getHttpEndpoint() : ctx.httpEndpoint) ?? null
      if (!httpEndpoint && typeof ctx.serviceController?.status === 'function') {
        try {
          const svcStatus = await ctx.serviceController.status()
          if (typeof svcStatus?.httpEndpoint === 'string' && svcStatus.httpEndpoint.length > 0) {
            httpEndpoint = svcStatus.httpEndpoint
          }
        } catch {
          // ignore secondary status lookup failure
        }
      }
      if (!httpEndpoint && reqCtx?.channel === 'http') {
        const host = typeof reqCtx.headers?.host === 'string' ? reqCtx.headers.host.trim() : ''
        if (host) {
          httpEndpoint = `http://${host}`
        }
      }
      return {
        ...srv.broker.getStatus(),
        protocolVersion: PROTOCOL_VERSION,
        supportedVersions: [...SUPPORTED_VERSIONS],
        mcpPath: '/v2/mcp',
        ...(httpEndpoint ? { httpEndpoint } : {}),
        activeSubscriptions: srv.subscriptions.count,
        activeHttpStreams: srv.httpHandler.getActiveStreamCount(),
      }
    },
  )

  router.get(
    '/v2/mcp/policy',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async () => {
      const srv = resolveMcpServer(ctx)
      return srv.broker.permissions.getPolicy()
    },
  )

  const updatePolicyHandler = async (reqCtx) => {
    const srv = resolveMcpServer(ctx)
    const updated = srv.broker.permissions.setPolicy(reqCtx.body ?? {})
    ctx.recordAudit?.({
      category: 'security',
      action: 'mcp.policy.updated',
      resourceType: 'mcp_policy',
      resourceId: 'global',
      actor: reqCtx.auth.principalId,
      outcome: 'ok',
      details: updated,
    })
    return updated
  }

  router.put(
    '/v2/mcp/policy',
    {
      scope: 'control',
      isWrite: true,
      allowDuringEmergencyStop: true,
      bodySchema: policyPatchSchema,
    },
    updatePolicyHandler,
  )

  router.patch(
    '/v2/mcp/policy',
    {
      scope: 'control',
      isWrite: true,
      allowDuringEmergencyStop: true,
      bodySchema: policyPatchSchema,
    },
    updatePolicyHandler,
  )

  // ---------- Local Control Plane: Per-Profile Permissions ----------
  router.get(
    '/v2/mcp/permissions',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async () => {
      const srv = resolveMcpServer(ctx)
      const items = srv.broker.permissions.listPermissions()
      return { items, total: items.length }
    },
  )

  router.get(
    '/v2/mcp/permissions/:profileId',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const srv = resolveMcpServer(ctx)
      const profileId = reqCtx.params.profileId
      const stored = srv.broker.permissions.getPermission(profileId)
      const effective = srv.broker.permissions.resolveEffectivePermission(profileId)
      return {
        profileId,
        hasOverride: Boolean(stored),
        permission: stored,
        effective,
      }
    },
  )

  router.put(
    '/v2/mcp/permissions/:profileId',
    {
      scope: 'control',
      isWrite: true,
      allowDuringEmergencyStop: true,
      bodySchema: permissionUpsertSchema,
    },
    async (reqCtx) => {
      const srv = resolveMcpServer(ctx)
      const profileId = reqCtx.params.profileId
      const updated = srv.broker.permissions.setPermission(profileId, reqCtx.body ?? {})
      ctx.recordAudit?.({
        category: 'security',
        action: 'mcp.permission.updated',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
        details: updated,
      })
      return updated
    },
  )

  router.delete(
    '/v2/mcp/permissions/:profileId',
    {
      scope: 'control',
      isWrite: true,
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const srv = resolveMcpServer(ctx)
      const profileId = reqCtx.params.profileId
      const deleted = srv.broker.permissions.deletePermission(profileId)
      ctx.recordAudit?.({
        category: 'security',
        action: 'mcp.permission.deleted',
        resourceType: 'profile',
        resourceId: profileId,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
      })
      return deleted
    },
  )

  // ---------- Local Control Plane: HITL Approvals ----------
  router.get(
    '/v2/mcp/approvals',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async () => {
      const srv = resolveMcpServer(ctx)
      srv.broker.hitl.expireStale()
      const items = srv.broker.hitl.listPending()
      return { items, total: items.length }
    },
  )

  router.get(
    '/v2/mcp/approvals/:id',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const srv = resolveMcpServer(ctx)
      const item = srv.broker.hitl.getRequest(reqCtx.params.id)
      if (!item) {
        throw new NotFoundError(`HITL approval request not found: ${reqCtx.params.id}`)
      }
      return item
    },
  )

  router.post(
    '/v2/mcp/approvals/:id/decide',
    {
      scope: 'control',
      isWrite: true,
      allowDuringEmergencyStop: true,
      bodySchema: hitlDecisionSchema,
    },
    async (reqCtx) => {
      const srv = resolveMcpServer(ctx)
      const updated = srv.broker.hitl.decide(reqCtx.params.id, {
        decision: reqCtx.body.decision,
      })
      ctx.recordAudit?.({
        category: 'security',
        action: 'mcp.hitl.decided',
        resourceType: 'hitl_request',
        resourceId: updated.id,
        actor: reqCtx.auth.principalId,
        outcome: 'ok',
        details: {
          decision: updated.decision,
          tool: updated.tool,
          profileId: updated.profileId,
        },
      })
      return updated
    },
  )

  // ---------- Local Control Plane: Emergency Stop & Operator Resume ----------
  router.post(
    '/v2/mcp/emergency-stop',
    {
      scope: 'control',
      isWrite: true,
      allowDuringEmergencyStop: true,
      allowEmptyBody: true,
      bodySchema: emergencyStopSchema,
    },
    async (reqCtx) => {
      const srv = resolveMcpServer(ctx)
      const result = await srv.broker.emergencyStop({
        reason: reqCtx.body?.reason ?? 'control_api_emergency_stop',
        actor: reqCtx.auth.principalId,
        closeBrowsers: reqCtx.body?.closeBrowsers !== false,
      })
      ctx.setEmergencyStopped?.(true)
      return result
    },
  )

  router.post(
    '/v2/mcp/resume',
    {
      scope: 'control',
      isWrite: true,
      allowDuringEmergencyStop: true,
      allowEmptyBody: true,
      bodySchema: resumeSchema,
    },
    async (reqCtx) => {
      const srv = resolveMcpServer(ctx)
      const authHeader = typeof reqCtx.headers?.authorization === 'string' ? reqCtx.headers.authorization : ''
      const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null
      const operatorToken = reqCtx.body?.operatorToken ?? bearerToken
      const result = srv.broker.resumeFromEmergencyStop({
        operatorToken,
        actor: reqCtx.auth.principalId,
      })
      ctx.setEmergencyStopped?.(false)
      return result
    },
  )
}
