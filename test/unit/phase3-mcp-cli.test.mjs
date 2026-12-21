/**
 * Phase 3 Unit Tests — Dual-Era MCP (2026-07-28 + Legacy) + Broker + HITL + Transports + Routes + Client + Entry + CLI.
 * 纯 Node node:test + node:assert/strict；所有 server/socket/timer 在 finally 彻底关闭，HTTP 请求显式 agent: false。
 */

import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, it } from 'node:test'
import { promisify } from 'node:util'
import { parseMcpEntryArgs, runMcpEntry } from '../../packages/agent/mcp-entry.mjs'
import { createApiServer } from '../../packages/api/server.mjs'
import {
  CliValidationError,
  COMMAND_NAMES,
  EXIT_CODES,
  executeCommand,
  getCliHelpText,
  mapErrorToExitCode,
  runCli,
} from '../../packages/cli/commands/index.mjs'
import { SpectraError, UnauthorizedError, ValidationError } from '../../packages/core/errors.mjs'
import { createMcpBroker, McpControlError, ProfileLaneScheduler } from '../../packages/mcp/broker.mjs'
import {
  defaultDaemonStatePath,
  SpectraServiceConnection,
  SpectraServiceError,
  safeMessage,
  validateLoopbackEndpoint,
  verifyStateFileSecurity,
} from '../../packages/mcp/client.mjs'
import {
  canonicalJson,
  computeHitlRequestHash,
  createHitlManager,
  HitlError,
} from '../../packages/mcp/hitl.mjs'
import {
  assertValidProfileId,
  createMcpPermissionManager,
  evaluateMcpUrlPolicy,
  HARD_BLOCKED_SCHEMES,
  matchDomainPattern,
  normalizeCapabilities,
} from '../../packages/mcp/permissions.mjs'
import {
  buildServerResultMeta,
  classifyProtocolVersion,
  createMcpProtocolEngine,
  jsonRpcError,
  MCP_ERROR_CODES,
  McpSubscriptionManager,
  negotiateSubscriptionFilter,
} from '../../packages/mcp/protocol.mjs'
import {
  createRemoteBridgeBroker,
  createSpectraMcpServer,
  startStandaloneHttpMcpServer,
} from '../../packages/mcp/server.mjs'
import {
  CAPABILITY_LEVELS,
  DISCOVER_RESULT,
  isAgentHookSchedule,
  PROTOCOL_VERSION,
  resolveToolPolicy,
  SPECTRA_TOOLS,
  SUPPORTED_LEGACY_VERSIONS,
  SUPPORTED_VERSIONS,
  TOOL_BY_NAME,
  TOOL_CAPABILITY_MAP,
  TOOLS,
  TOOLS_CACHE_META,
  validateToolArguments,
} from '../../packages/mcp/tools.mjs'
import {
  createHttpMcpHandler,
  decodeMcpHeaderValue,
  encodeMcpHeaderValue,
  validateModernHeaders,
} from '../../packages/mcp/transport-http.mjs'
import { MAX_STDIO_FRAME_BYTES, startStdioTransport } from '../../packages/mcp/transport-stdio.mjs'
import { openSpectraStorage } from '../../packages/storage/index.mjs'

const execFileAsync = promisify(execFile)

/**
 * Raw HTTP helper with agent: false to prevent keep-alive handle leaks.
 */
function rawReq(urlStr, { method = 'POST', headers = {}, body = undefined, timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr)
    const payload = body === undefined ? null : typeof body === 'string' ? body : JSON.stringify(body)
    const reqHeaders = { ...headers }
    if (payload !== null) {
      if (!reqHeaders['content-type']) reqHeaders['content-type'] = 'application/json; charset=utf-8'
      reqHeaders['content-length'] = String(Buffer.byteLength(payload))
    }
    const req = httpRequest(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers: reqHeaders,
        agent: false,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          let json = null
          try {
            json = text ? JSON.parse(text) : null
          } catch {
            json = null
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json })
        })
      },
    )
    req.on('timeout', () => req.destroy(new Error('HTTP request timeout')))
    req.on('error', reject)
    if (payload !== null) req.write(payload)
    req.end()
  })
}

function createMemoryWriter() {
  let buf = ''
  return {
    write(chunk) {
      buf += String(chunk)
    },
    text() {
      return buf
    },
    json() {
      return JSON.parse(buf.trim())
    },
  }
}

describe('Phase 3 Unit — tools.mjs: 24 工具目录、排序、Policy 与 Schema 严格校验', () => {
  it('24 个 spectra_* 工具确定性排序且 DISCOVER_RESULT / cacheScope 满足 R2-02 & R2-04', () => {
    assert.equal(TOOLS.length, 24)
    assert.equal(SPECTRA_TOOLS, TOOLS)
    assert.equal(TOOL_BY_NAME.size, 24)
    assert.equal(Object.keys(TOOL_CAPABILITY_MAP).length, 24)

    const names = TOOLS.map((t) => t.name)
    const sorted = [...names].sort((a, b) => a.localeCompare(b))
    assert.deepEqual(names, sorted)
    for (const name of names) {
      assert.ok(name.startsWith('spectra_'), `${name} must start with spectra_`)
      assert.ok(TOOL_BY_NAME.has(name))
      assert.ok(TOOL_CAPABILITY_MAP[name], `TOOL_CAPABILITY_MAP missing ${name}`)
    }

    assert.equal(TOOLS_CACHE_META.cacheScope, 'private')
    assert.equal(TOOLS_CACHE_META.ttlMs, 300000)
    assert.equal(DISCOVER_RESULT.resultType, 'complete')
    assert.deepEqual(DISCOVER_RESULT.supportedVersions, [...SUPPORTED_VERSIONS])
    assert.equal(DISCOVER_RESULT.capabilities.tools.listChanged, true)
    assert.equal(DISCOVER_RESULT.ttlMs, 300000)
    assert.equal(DISCOVER_RESULT.cacheScope, 'private')
    assert.equal(DISCOVER_RESULT.serverInfo.name, 'spectra')
    assert.equal(CAPABILITY_LEVELS.length, 5)
    assert.ok(Buffer.byteLength(JSON.stringify(TOOLS)) <= 19_800)
  })

  it('isAgentHookSchedule 与 resolveToolPolicy 准确判定权限等级与强制 HITL 规则', () => {
    assert.equal(isAgentHookSchedule({ taskKind: 'agent_hook' }), true)
    assert.equal(isAgentHookSchedule({ payload: { kind: 'agent_hook' } }), true)
    assert.equal(isAgentHookSchedule({ payload: { type: 'agent_hook' } }), true)
    assert.equal(isAgentHookSchedule({ payload: { webhookUrl: 'https://example.com/hook' } }), true)
    assert.equal(isAgentHookSchedule({ payload: { webhook: 'https://example.com/hook' } }), true)
    assert.equal(isAgentHookSchedule({ payload: { webhook: { url: 'https://example.com/hook' } } }), true)
    assert.equal(isAgentHookSchedule({ payload: { hookUrl: 'https://example.com/hook' } }), true)
    assert.equal(
      isAgentHookSchedule({ payload: { steps: [{ type: 'webhook', url: 'https://a.com' }] } }),
      true,
    )
    assert.equal(isAgentHookSchedule({ taskKind: 'profile_action', payload: { action: 'launch' } }), false)

    // spectra_service
    assert.deepEqual(resolveToolPolicy('spectra_service', { action: 'status' }), {
      capability: 'read',
      isWrite: false,
      hitl: { required: false },
    })
    const svcRestart = resolveToolPolicy('spectra_service', { action: 'restart' })
    assert.equal(svcRestart.capability, 'admin')
    assert.equal(svcRestart.isWrite, true)
    assert.equal(svcRestart.hitl.required, true)

    // spectra_profile_create: <=5 no HITL, >5 requires HITL
    assert.equal(
      resolveToolPolicy('spectra_profile_create', { profiles: [{}, {}, {}, {}, {}] }).hitl.required,
      false,
    )
    assert.equal(
      resolveToolPolicy('spectra_profile_create', { profiles: [{}, {}, {}, {}, {}, {}] }).hitl.required,
      true,
    )

    // spectra_form: upload -> files + HITL, select -> interact + no HITL
    const uploadPol = resolveToolPolicy('spectra_form', { action: 'upload', files: ['/tmp/a.txt'] })
    assert.equal(uploadPol.capability, 'files')
    assert.equal(uploadPol.hitl.required, true)
    assert.equal(resolveToolPolicy('spectra_form', { action: 'select' }).capability, 'interact')
    assert.equal(resolveToolPolicy('spectra_form', { action: 'select' }).hitl.required, false)

    // network inspect/control includeSecrets
    assert.equal(resolveToolPolicy('spectra_network_inspect', { includeSecrets: false }).hitl.required, false)
    assert.equal(resolveToolPolicy('spectra_network_inspect', { includeSecrets: true }).hitl.required, true)
    assert.equal(resolveToolPolicy('spectra_network_control', { includeSecrets: true }).hitl.required, true)

    // schedule
    assert.equal(resolveToolPolicy('spectra_schedule', { action: 'list' }).capability, 'read')
    const hookCreate = resolveToolPolicy('spectra_schedule', {
      action: 'create',
      taskKind: 'agent_hook',
    })
    assert.equal(hookCreate.capability, 'admin')
    assert.equal(hookCreate.hitl.required, true)
    assert.equal(
      resolveToolPolicy('spectra_schedule', { action: 'create', taskKind: 'profile_action' }).hitl.required,
      false,
    )

    // dialog / tabs / session / lifecycle / sync / unknown
    assert.equal(resolveToolPolicy('spectra_dialog', { mode: 'inspect' }).capability, 'read')
    assert.equal(resolveToolPolicy('spectra_dialog', { mode: 'handle' }).capability, 'interact')
    assert.equal(resolveToolPolicy('spectra_tabs', { action: 'list' }).capability, 'read')
    assert.equal(resolveToolPolicy('spectra_tabs', { action: 'open' }).capability, 'interact')
    assert.equal(resolveToolPolicy('spectra_session', { action: 'list' }).capability, 'read')
    assert.equal(resolveToolPolicy('spectra_session', { action: 'create' }).capability, 'interact')
    assert.equal(resolveToolPolicy('spectra_profile_lifecycle', { action: 'status' }).capability, 'read')
    assert.equal(resolveToolPolicy('spectra_profile_lifecycle', { action: 'start' }).capability, 'admin')
    assert.equal(resolveToolPolicy('spectra_sync_control', { action: 'status' }).capability, 'read')
    assert.equal(resolveToolPolicy('spectra_sync_control', { action: 'start' }).capability, 'admin')
    assert.equal(resolveToolPolicy('spectra_sync_layout', { action: 'tile' }).capability, 'interact')
    assert.equal(resolveToolPolicy('spectra_sync_layout', { action: 'close_tabs' }).capability, 'admin')
    assert.equal(resolveToolPolicy('spectra_download_wait', {}).capability, 'files')
    assert.equal(resolveToolPolicy('unknown_tool', {}).capability, 'admin')
  })

  it('validateToolArguments 覆盖必填、类型、范围、枚举、原型污染剥离与跨字段校验', () => {
    assert.throws(() => validateToolArguments('spectra_nope', {}), ValidationError)
    assert.throws(() => validateToolArguments('spectra_click', /** @type {any} */ ([])), ValidationError)
    assert.throws(() => validateToolArguments('spectra_click', null), ValidationError)

    // Strip prototype pollution keys
    const polluted = JSON.parse('{"profileId":"p1","ref":"e1","__proto__":{"polluted":true}}')
    const cleaned = validateToolArguments('spectra_click', polluted)
    assert.equal(cleaned.profileId, 'p1')
    assert.equal(Object.hasOwn(cleaned, '__proto__'), false)

    // Missing required & enum/type/range failures
    assert.throws(() => validateToolArguments('spectra_navigate', { profileId: 'p1' }), ValidationError)
    assert.throws(
      () => validateToolArguments('spectra_navigate', { profileId: 'p1', action: 'invalid' }),
      ValidationError,
    )
    assert.throws(
      () => validateToolArguments('spectra_navigate', { profileId: 'p1', action: 'goto' }),
      /url is required/,
    )
    assert.throws(
      () => validateToolArguments('spectra_click', { profileId: 'p1' }),
      /Either ref or both x and y/,
    )
    assert.throws(
      () => validateToolArguments('spectra_click', { profileId: 'p1', ref: 'e1', clickCount: 1.5 }),
      ValidationError,
    )
    assert.throws(
      () => validateToolArguments('spectra_click', { profileId: 'p1', ref: 'e1', clickCount: 99 }),
      ValidationError,
    )
    assert.throws(
      () => validateToolArguments('spectra_click', { profileId: 'p1', ref: 'e1', holdMs: -1 }),
      ValidationError,
    )
    assert.throws(
      () => validateToolArguments('spectra_click', { profileId: 'p1', ref: 'e1', waitForPage: 'yes' }),
      ValidationError,
    )
    assert.throws(
      () => validateToolArguments('spectra_press', { profileId: 'p1' }),
      /Either key or non-empty keys/,
    )
    assert.throws(
      () => validateToolArguments('spectra_form', { profileId: 'p1', action: 'upload', ref: 'e1' }),
      /files array is required/,
    )
    assert.throws(
      () => validateToolArguments('spectra_wait', { condition: 'stable' }),
      /profileId is required/,
    )
    assert.throws(
      () => validateToolArguments('spectra_profile_create', { tags: 'not-array' }),
      ValidationError,
    )
    assert.throws(
      () =>
        validateToolArguments('spectra_profile_create', {
          profiles: Array.from({ length: 101 }, () => ({})),
        }),
      ValidationError,
    )
    assert.throws(
      () => validateToolArguments('spectra_pointer', { profileId: 'p1', action: 'drag', from: 'bad' }),
      ValidationError,
    )

    // Valid cross-field cases
    assert.deepEqual(validateToolArguments('spectra_wait', { condition: 'sleep', milliseconds: 10 }), {
      condition: 'sleep',
      milliseconds: 10,
    })
    assert.equal(validateToolArguments('spectra_click', { profileId: 'p1', x: 10, y: 20 }).x, 10)
  })
})

describe('Phase 3 Unit — permissions.mjs: 5 级 Capability × Profile × 域名策略 × 危险 Scheme 硬拒', () => {
  it('assertValidProfileId / normalizeCapabilities / matchDomainPattern / evaluateMcpUrlPolicy', () => {
    assert.equal(assertValidProfileId(' prof-1.a_2 '), 'prof-1.a_2')
    assert.throws(() => assertValidProfileId('../etc'), ValidationError)
    assert.throws(() => assertValidProfileId('a/b'), ValidationError)
    assert.throws(() => assertValidProfileId('a\\b'), ValidationError)
    assert.throws(() => assertValidProfileId(''), ValidationError)
    assert.throws(() => assertValidProfileId(123), ValidationError)

    assert.deepEqual(normalizeCapabilities(['READ', 'interact', 'read']), ['read', 'interact'])
    assert.throws(() => normalizeCapabilities('read'), ValidationError)
    assert.throws(() => normalizeCapabilities(['superuser']), ValidationError)

    assert.equal(matchDomainPattern('app.example.com', '*.example.com'), true)
    assert.equal(matchDomainPattern('example.com', '*.example.com'), false)
    assert.equal(matchDomainPattern('sub.example.com.', '.example.com'), true)
    assert.equal(matchDomainPattern('any.org', '*'), true)
    assert.equal(matchDomainPattern('[::1]', '::1'), true)
    assert.equal(matchDomainPattern('', 'example.com'), false)

    // Hard blocked schemes
    for (const scheme of [
      'file:',
      'chrome:',
      'javascript:',
      'data:',
      'devtools:',
      'view-source:',
      'vbscript:',
    ]) {
      assert.ok(HARD_BLOCKED_SCHEMES.has(scheme))
      const res = evaluateMcpUrlPolicy(`${scheme}//test`)
      assert.equal(res.allowed, false, `${scheme} must be blocked`)
      assert.equal(res.code, 'BLOCKED_SCHEME')
    }
    assert.equal(evaluateMcpUrlPolicy('javascript:alert(1)').code, 'BLOCKED_SCHEME')
    assert.equal(evaluateMcpUrlPolicy('data:text/html,<h1>x</h1>').code, 'BLOCKED_SCHEME')
    assert.equal(evaluateMcpUrlPolicy('file:///C:/Windows/win.ini').code, 'BLOCKED_SCHEME')
    assert.equal(evaluateMcpUrlPolicy('chrome://settings').code, 'BLOCKED_SCHEME')
    assert.equal(evaluateMcpUrlPolicy('about:blank').allowed, true)
    assert.equal(evaluateMcpUrlPolicy('about:settings').code, 'BLOCKED_SCHEME')
    assert.equal(evaluateMcpUrlPolicy('ftp://example.com/a').code, 'BLOCKED_SCHEME')
    assert.equal(evaluateMcpUrlPolicy('blob:blob:https://a.com/1').code, 'BLOCKED_SCHEME')
    assert.equal(
      evaluateMcpUrlPolicy('blob:https://ok.example.com/uuid', { domainAllow: ['*.example.com'] }).allowed,
      true,
    )
    assert.equal(evaluateMcpUrlPolicy('').code, 'INVALID_URL')
    assert.equal(evaluateMcpUrlPolicy('not-a-url').code, 'INVALID_URL')

    // Block takes priority over allow
    const pol = { domainAllow: ['*.example.com', 'allowed.test'], domainBlock: ['evil.example.com'] }
    assert.equal(evaluateMcpUrlPolicy('https://evil.example.com/p', pol).code, 'DOMAIN_BLOCKED')
    assert.equal(evaluateMcpUrlPolicy('https://good.example.com/p', pol).allowed, true)
    assert.equal(evaluateMcpUrlPolicy('https://denied.other.com/p', pol).code, 'DOMAIN_NOT_ALLOWED')
  })

  it('createMcpPermissionManager: 内存与 SQLite 后端全权限矩阵检验', async () => {
    const storage = await openSpectraStorage({ inMemory: true })
    storage.profiles.create({ id: 'p1', name: 'P1' })
    try {
      for (const mgr of [createMcpPermissionManager(), createMcpPermissionManager({ storage })]) {
        assert.deepEqual(mgr.getPolicy(), {
          enabled: true,
          defaultAccess: 'deny',
          allowProfileCreation: false,
        })
        assert.throws(() => mgr.setPolicy({ unknownKey: 1 }), ValidationError)

        // Default deny
        const deniedDefault = mgr.checkToolAccess({
          profileId: 'p1',
          toolName: 'spectra_snapshot',
          capability: 'read',
        })
        assert.equal(deniedDefault.allowed, false)
        assert.equal(deniedDefault.code, 'PROFILE_NOT_ALLOWED')

        // Grant read + interact + files + network (no admin), domain policy + requireHitl
        mgr.setPermission('p1', {
          enabled: true,
          capabilities: ['read', 'interact', 'files', 'network'],
          domainAllow: ['*.trusted.test'],
          domainBlock: ['bad.trusted.test'],
          requireHitl: ['spectra_click'],
        })
        assert.equal(mgr.isProfileEnabled('p1'), true)
        assert.equal(mgr.listPermissions().length, 1)

        // Read allowed, click allowed with HITL override, admin denied
        assert.equal(
          mgr.checkToolAccess({ profileId: 'p1', toolName: 'spectra_snapshot', capability: 'read' }).allowed,
          true,
        )
        const clickRes = mgr.checkToolAccess({
          profileId: 'p1',
          toolName: 'spectra_click',
          capability: 'interact',
        })
        assert.equal(clickRes.allowed, true)
        assert.equal(clickRes.requireHitl, true)

        const adminRes = mgr.checkToolAccess({
          profileId: 'p1',
          toolName: 'spectra_profile_lifecycle',
          capability: 'admin',
        })
        assert.equal(adminRes.allowed, false)
        assert.equal(adminRes.code, 'CAPABILITY_DENIED')

        // URL check via checkToolAccess
        assert.equal(
          mgr.checkToolAccess({
            profileId: 'p1',
            toolName: 'spectra_navigate',
            capability: 'interact',
            url: 'https://app.trusted.test/home',
          }).allowed,
          true,
        )
        assert.equal(
          mgr.checkToolAccess({
            profileId: 'p1',
            toolName: 'spectra_navigate',
            capability: 'interact',
            url: 'https://bad.trusted.test/home',
          }).code,
          'DOMAIN_BLOCKED',
        )

        // Principal capability check
        assert.equal(
          mgr.checkToolAccess({
            profileId: 'p1',
            toolName: 'spectra_network_inspect',
            capability: 'network',
            principalCapabilities: ['read'],
          }).code,
          'CAPABILITY_DENIED',
        )
        assert.equal(
          mgr.checkToolAccess({
            profileId: 'p1',
            toolName: 'spectra_snapshot',
            capability: 'read',
            principalCapabilities: ['write'],
          }).allowed,
          true,
        )

        // Profile creation policy toggle
        assert.equal(
          mgr.checkToolAccess({ toolName: 'spectra_profile_create', capability: 'admin' }).code,
          'PROFILE_CREATION_DISABLED',
        )
        mgr.setPolicy({ allowProfileCreation: true, defaultAccess: 'allow' })
        assert.equal(
          mgr.checkToolAccess({ toolName: 'spectra_profile_create', capability: 'admin' }).allowed,
          true,
        )
        assert.equal(mgr.resolveEffectivePermission('p_unconfigured').enabled, true)

        // Global disable
        mgr.setPolicy({ enabled: false })
        assert.equal(
          mgr.checkToolAccess({ profileId: 'p1', toolName: 'spectra_snapshot', capability: 'read' }).code,
          'MCP_GLOBAL_DISABLED',
        )
        mgr.setPolicy({ enabled: true })

        // Delete permission
        const del = mgr.deletePermission('p1')
        assert.equal(del.deleted, true)
      }
    } finally {
      storage.close()
    }
  })
})

describe('Phase 3 Unit — hitl.mjs: Modern MRTR 防重放/防串话/验签/过期 + Legacy Elicitation/桌面审批/fail-closed', () => {
  it('canonicalJson & computeHitlRequestHash 确定性', () => {
    assert.equal(canonicalJson({ b: 1, a: [2, { d: 4, c: 3 }] }), '{"a":[2,{"c":3,"d":4}],"b":1}')
    const h1 = computeHitlRequestHash({ principalId: 'u1', profileId: 'p1', tool: 't', args: { b: 2, a: 1 } })
    const h2 = computeHitlRequestHash({ principalId: 'u1', profileId: 'p1', tool: 't', args: { a: 1, b: 2 } })
    assert.equal(h1, h2)
  })

  it('Modern MRTR 完整审批、单次消费防重放、篡改参数防串话、伪造签名与过期拒绝', async () => {
    let clockMs = Date.parse('2026-08-01T00:00:00.000Z')
    const storage = await openSpectraStorage({ inMemory: true })
    try {
      const hitl = createHitlManager({
        storage,
        ttlMs: 10_000,
        now: () => new Date(clockMs),
      })

      const baseCtx = {
        protocolEra: /** @type {const} */ ('modern'),
        principalId: 'agent-1',
        profileId: 'p1',
        tool: 'spectra_form',
        args: { profileId: 'p1', action: 'upload', ref: 'e1', files: ['/tmp/doc.pdf'] },
        riskSummary: 'Upload file',
      }

      // Round 1: returns InputRequiredResult
      const r1 = await hitl.evaluate(baseCtx)
      assert.equal(r1.status, 'input_required')
      assert.equal(r1.inputRequired.resultType, 'input_required')
      assert.equal(r1.inputRequired.inputRequests.approval.method, 'elicitation/create')
      const stateToken = r1.inputRequired.requestState
      assert.equal(hitl.listPending().length, 1)
      assert.equal(hitl.getRequest(r1.request.id)?.decision, 'pending')

      // Pending without inputResponses -> HITL_NOT_APPROVED
      await assert.rejects(
        () => hitl.evaluate({ ...baseCtx, requestState: stateToken }),
        (err) => err instanceof HitlError && err.code === 'HITL_NOT_APPROVED',
      )

      // Tampered arguments -> HITL_CONTEXT_MISMATCH
      await assert.rejects(
        () =>
          hitl.evaluate({
            ...baseCtx,
            args: { ...baseCtx.args, files: ['/etc/passwd'] },
            requestState: stateToken,
            inputResponses: { approval: { action: 'accept', content: { approved: true, scope: 'once' } } },
          }),
        (err) => err instanceof HitlError && err.code === 'HITL_CONTEXT_MISMATCH',
      )

      // Forged signature -> HITL_INVALID_SIGNATURE
      const parts = stateToken.split('.')
      const forged = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -4)}AAAA`
      await assert.rejects(
        () => hitl.evaluate({ ...baseCtx, requestState: forged }),
        (err) => err instanceof HitlError && err.code === 'HITL_INVALID_SIGNATURE',
      )
      assert.throws(
        () => hitl.verifyRequestState('bad'),
        (err) => err instanceof HitlError,
      )

      // Round 2 (default allowClientElicitationApproval=false): client inputResponses cannot self-approve
      await assert.rejects(
        () =>
          hitl.evaluate({
            ...baseCtx,
            requestState: stateToken,
            inputResponses: { approval: { action: 'accept', content: { approved: true, scope: 'once' } } },
          }),
        (err) => err instanceof HitlError && err.code === 'HITL_NOT_APPROVED',
      )

      // Operator control-plane decides approved_once -> succeeds
      hitl.decide(r1.request.id, { decision: 'approved_once' })
      const r2 = await hitl.evaluate({
        ...baseCtx,
        requestState: stateToken,
      })
      assert.equal(r2.status, 'approved')
      assert.equal(r2.approvalId, r1.request.id)

      // Round 3: Replay same requestState -> HITL_ALREADY_CONSUMED
      await assert.rejects(
        () => hitl.evaluate({ ...baseCtx, requestState: stateToken }),
        (err) => err instanceof HitlError && err.code === 'HITL_ALREADY_CONSUMED',
      )

      // Explicit opt-in allowClientElicitationApproval: true supports client inputResponses accept & decline
      const hitlClientOptIn = createHitlManager({
        storage,
        ttlMs: 10_000,
        allowClientElicitationApproval: true,
        now: () => new Date(clockMs),
      })
      const rOptInOk = await hitlClientOptIn.evaluate(baseCtx)
      const optInApproved = await hitlClientOptIn.evaluate({
        ...baseCtx,
        requestState: rOptInOk.inputRequired.requestState,
        inputResponses: { approval: { action: 'accept', content: { approved: true, scope: 'once' } } },
      })
      assert.equal(optInApproved.status, 'approved')

      // Decline via inputResponses when allowClientElicitationApproval=true -> HITL_DENIED
      const rDecline = await hitlClientOptIn.evaluate(baseCtx)
      await assert.rejects(
        () =>
          hitlClientOptIn.evaluate({
            ...baseCtx,
            requestState: rDecline.inputRequired.requestState,
            inputResponses: { approval: { action: 'decline', content: { approved: false } } },
          }),
        (err) => err instanceof HitlError && err.code === 'HITL_DENIED',
      )

      // Session approval reusable + expiry enforcement
      const rSess = await hitl.evaluate(baseCtx)
      hitl.decide(rSess.request.id, { decision: 'approved_session' })
      const ok1 = await hitl.evaluate({ ...baseCtx, requestState: rSess.inputRequired.requestState })
      const ok2 = await hitl.evaluate({ ...baseCtx, requestState: rSess.inputRequired.requestState })
      assert.equal(ok1.status, 'approved')
      assert.equal(ok2.status, 'approved')

      // Advance clock beyond TTL -> HITL_EXPIRED
      const rExp = await hitl.evaluate(baseCtx)
      clockMs += 20_000
      assert.ok(hitl.expireStale().expired >= 1)
      await assert.rejects(
        () => hitl.evaluate({ ...baseCtx, requestState: rExp.inputRequired.requestState }),
        (err) => err instanceof HitlError && err.code === 'HITL_EXPIRED',
      )
    } finally {
      storage.close()
    }
  })

  it('Legacy HITL: 客户端 elicitation / 桌面审批兜底 / 超时与无审批端 fail-closed', async () => {
    const baseCtx = {
      protocolEra: /** @type {const} */ ('legacy'),
      principalId: 'legacy-client',
      profileId: 'p1',
      tool: 'spectra_network_inspect',
      args: { profileId: 'p1', action: 'list', includeSecrets: true },
      riskSummary: 'Inspect secrets',
    }

    // 1. Default allowClientElicitationApproval=false -> even with client elicitation, fail-closed without desktopApprover
    const bare = createHitlManager()
    await assert.rejects(
      () => bare.evaluate(baseCtx),
      (err) => err instanceof HitlError && err.code === 'HITL_REQUIRED',
    )
    await assert.rejects(
      () =>
        bare.evaluate({
          ...baseCtx,
          clientCapabilities: { elicitation: {} },
          requestClientElicitation: async () => ({
            action: 'accept',
            content: { approved: true, scope: 'once' },
          }),
        }),
      (err) => err instanceof HitlError && err.code === 'HITL_REQUIRED',
    )

    // 2. Explicit allowClientElicitationApproval=true: Client elicitation accept & decline & error(timeout)
    const elicitAllowed = createHitlManager({ allowClientElicitationApproval: true })
    const okElicit = await elicitAllowed.evaluate({
      ...baseCtx,
      clientCapabilities: { elicitation: {} },
      requestClientElicitation: async () => ({
        action: 'accept',
        content: { approved: true, scope: 'once' },
      }),
    })
    assert.equal(okElicit.status, 'approved')

    await assert.rejects(
      () =>
        elicitAllowed.evaluate({
          ...baseCtx,
          clientCapabilities: { elicitation: {} },
          requestClientElicitation: async () => ({ action: 'decline', content: { approved: false } }),
        }),
      (err) => err instanceof HitlError && err.code === 'HITL_DENIED',
    )

    await assert.rejects(
      () =>
        elicitAllowed.evaluate({
          ...baseCtx,
          clientCapabilities: { elicitation: {} },
          requestClientElicitation: async () => {
            throw new Error('elicitation timeout')
          },
        }),
      (err) => err instanceof HitlError && err.code === 'HITL_TIMEOUT',
    )

    // 3. Desktop approver fallback (approve & timeout fail-closed & abort)
    const withDesktop = createHitlManager({
      legacyTimeoutMs: 120,
      desktopApprover: async () => ({ decision: 'approved_once' }),
    })
    const okDesk = await withDesktop.evaluate(baseCtx)
    assert.equal(okDesk.status, 'approved')

    const slowDesktop = createHitlManager({
      legacyTimeoutMs: 60,
      desktopApprover: () => new Promise(() => {}),
    })
    await assert.rejects(
      () => slowDesktop.evaluate(baseCtx),
      (err) => err instanceof HitlError && err.code === 'HITL_TIMEOUT',
    )

    const abortCtrl = new AbortController()
    const abortDesktop = createHitlManager({
      legacyTimeoutMs: 5000,
      desktopApprover: () => new Promise(() => {}),
    })
    setTimeout(() => abortCtrl.abort(), 20).unref?.()
    await assert.rejects(
      () => abortDesktop.evaluate({ ...baseCtx, signal: abortCtrl.signal }),
      (err) => err instanceof HitlError && err.code === 'HITL_ABORTED',
    )
  })
})

describe('Phase 3 Unit — broker.mjs: Per-Profile Lane、24 工具全分派、R2-05 边界与可恢复急停', () => {
  it('ProfileLaneScheduler: 跨 Profile 全并行，同 Profile 读并行、写串行，排队可取消', async () => {
    const sched = new ProfileLaneScheduler()
    const log = []

    // Concurrent readers on p1
    let activeReaders = 0
    let maxReaders = 0
    await Promise.all([
      sched.run('p1', { isWrite: false }, async () => {
        activeReaders += 1
        maxReaders = Math.max(maxReaders, activeReaders)
        await new Promise((r) => setTimeout(r, 40))
        activeReaders -= 1
      }),
      sched.run('p1', { isWrite: false }, async () => {
        activeReaders += 1
        maxReaders = Math.max(maxReaders, activeReaders)
        await new Promise((r) => setTimeout(r, 40))
        activeReaders -= 1
      }),
    ])
    assert.equal(maxReaders, 2)

    // Writers on same profile are strictly serialized
    let activeWriters = 0
    let maxWriters = 0
    await Promise.all([
      sched.run('p1', { isWrite: true }, async () => {
        activeWriters += 1
        maxWriters = Math.max(maxWriters, activeWriters)
        log.push('w1-start')
        await new Promise((r) => setTimeout(r, 30))
        log.push('w1-end')
        activeWriters -= 1
      }),
      sched.run('p1', { isWrite: true }, async () => {
        activeWriters += 1
        maxWriters = Math.max(maxWriters, activeWriters)
        log.push('w2-start')
        await new Promise((r) => setTimeout(r, 20))
        log.push('w2-end')
        activeWriters -= 1
      }),
    ])
    assert.equal(maxWriters, 1)
    assert.deepEqual(log, ['w1-start', 'w1-end', 'w2-start', 'w2-end'])

    // Queued writer can be aborted
    const ac = new AbortController()
    const hold = sched.run('p2', { isWrite: true }, async () => {
      await new Promise((r) => setTimeout(r, 80))
    })
    const queued = sched.run('p2', { isWrite: true, signal: ac.signal }, async () => 'never')
    assert.equal(sched.getStats().lanes.p2.queued, 1)
    ac.abort(new Error('abort-queued'))
    await assert.rejects(() => queued, /abort-queued/)
    await hold
    assert.equal(sched.getStats().activeLaneCount, 0)
  })

  it('24 个工具全分派 + taskSessionHandle 校验 + R2-05 安全边界 + 可恢复急停', async () => {
    const dispatched = []
    const closedBrowsers = []
    const auditLogs = []

    const storage = {
      audit: {
        record(ev) {
          auditLogs.push(ev)
        },
      },
    }
    const profiles = {
      async list() {
        return {
          items: [
            { id: 'p1', name: 'P1', proxy: { host: '1.2.3.4', password: 'secret-proxy-pw' } },
            { id: 'p2', name: 'P2' },
            { id: 'p_disabled', name: 'Disabled' },
          ],
        }
      },
      async create(item) {
        return { id: 'p_new', serialNumber: 1, name: item.name ?? 'New' }
      },
      async createBatch(items) {
        return items.map((it, idx) => ({
          id: `p_b_${idx}`,
          serialNumber: idx + 1,
          name: it.name ?? `B${idx}`,
        }))
      },
    }
    const browserPool = {
      isRunning: (id) => id === 'p1',
      async getStatus(id) {
        return { profileId: id, running: id === 'p1' }
      },
      async launch(id, opts) {
        dispatched.push(['pool.launch', id, opts.urlPolicy])
        return { profileId: id, started: true }
      },
      async close(id) {
        dispatched.push(['pool.close', id])
        return { profileId: id, closed: true }
      },
      async closeAll(opts) {
        closedBrowsers.push(opts)
        return { closed: 1 }
      },
    }
    const pageDriver = {
      async run(method, params) {
        dispatched.push([method, params])
        if (method === 'mcp.pages.screenshot' || method === 'mcp.pages.fullScreenshot') {
          return { data: 'iVBORw0KGgo=', mimeType: 'image/png', width: 100, height: 100 }
        }
        if (method === 'mcp.network.list' || method === 'mcp.network.get') {
          return {
            entries: [
              { url: 'https://api.example.test', authorization: 'Bearer topsecret123', cookie: 'sid=abc' },
            ],
          }
        }
        return { ok: true, method }
      },
    }
    const scheduler = {
      list: async () => ({ tasks: [] }),
      create: async (a) => ({ created: true, name: a.name }),
      update: async (id) => ({ updated: true, id }),
      remove: async (id) => ({ removed: true, id }),
      toggle: async (id, enabled) => ({ toggled: true, id, enabled }),
      runNow: async (id) => ({ triggered: true, id }),
    }
    const windowSync = {
      status: async () => ({ state: 'stopped' }),
      start: async (o) => ({ state: 'running', ...o }),
      stop: async () => ({ state: 'stopped' }),
      layout: async (a) => ({ layout: a.action }),
    }
    const serviceController = {
      status: async () => ({ version: '2.0.0' }),
      start: async () => ({ started: true }),
      restart: async () => ({ restarted: true }),
    }

    const operatorToken = 'op-secret-resume-token-123456'
    const broker = createMcpBroker({
      storage,
      profiles,
      browserPool,
      pageDriver,
      scheduler,
      windowSync,
      serviceController,
      operatorToken,
    })

    broker.permissions.setPolicy({ allowProfileCreation: true })
    for (const pid of ['p1', 'p2']) {
      broker.permissions.setPermission(pid, {
        enabled: true,
        capabilities: ['read', 'interact', 'files', 'network', 'admin'],
      })
    }

    // 1. taskSessionHandle lifecycle & cross-principal/profile rejection
    const sCreate = await broker.callTool({
      name: 'spectra_session',
      arguments: { action: 'create', profileId: 'p1', targetId: 't-1' },
      principalId: 'agent-a',
    })
    const handle = sCreate.data.taskSessionHandle
    assert.ok(handle.startsWith('ts_'))
    assert.equal(broker.listTaskSessions().length, 1)

    const sList = await broker.callTool({
      name: 'spectra_session',
      arguments: { action: 'list', profileId: 'p1' },
      principalId: 'agent-a',
    })
    assert.equal(sList.data.total, 1)

    await assert.rejects(
      () =>
        broker.callTool({
          name: 'spectra_snapshot',
          arguments: { profileId: 'p1', taskSessionHandle: handle },
          principalId: 'agent-b',
        }),
      (err) => err instanceof McpControlError && err.code === 'TASK_SESSION_FORBIDDEN',
    )
    await assert.rejects(
      () =>
        broker.callTool({
          name: 'spectra_snapshot',
          arguments: { profileId: 'p2', taskSessionHandle: handle },
          principalId: 'agent-a',
        }),
      (err) => err instanceof McpControlError && err.code === 'TASK_SESSION_PROFILE_MISMATCH',
    )
    await assert.rejects(
      () =>
        broker.callTool({
          name: 'spectra_snapshot',
          arguments: { profileId: 'p1', taskSessionHandle: 'ts_nonexistent' },
          principalId: 'agent-a',
        }),
      (err) => err instanceof McpControlError && err.code === 'INVALID_TASK_SESSION',
    )

    // Helper for MRTR local operator control-plane approval
    const callWithApprove = async (name, args) => {
      const r1 = await broker.callTool({ name, arguments: args, principalId: 'agent-a' })
      assert.equal(r1.type, 'input_required', `${name} must require HITL`)
      broker.hitl.decide(r1.approvalId, { decision: 'approved_once' })
      return broker.callTool({
        name,
        arguments: args,
        principalId: 'agent-a',
        requestState: r1.inputRequired.requestState,
      })
    }

    // 2. Dispatch all 24 tools!
    const svcStatus = await broker.callTool({ name: 'spectra_service', arguments: { action: 'status' } })
    assert.equal(svcStatus.data.ok, true)
    assert.equal((await callWithApprove('spectra_service', { action: 'start' })).data.started, true)
    assert.equal((await callWithApprove('spectra_service', { action: 'restart' })).data.restarted, true)

    const pList = await broker.callTool({ name: 'spectra_profile_list', arguments: { state: 'running' } })
    assert.equal(pList.data.total, 1)
    assert.equal(pList.data.items[0].proxy.password, undefined)

    const pCreate1 = await broker.callTool({
      name: 'spectra_profile_create',
      arguments: { name: 'Single', idempotencyKey: 'k1' },
    })
    assert.equal(pCreate1.data.id, 'p_new')

    // Batch > 5 requires HITL
    const batchProfiles = Array.from({ length: 6 }, (_, i) => ({ name: `B${i}` }))
    const pCreateBatch = await callWithApprove('spectra_profile_create', { profiles: batchProfiles })
    assert.equal(pCreateBatch.data.count, 6)

    for (const action of ['status', 'start', 'close']) {
      await broker.callTool({ name: 'spectra_profile_lifecycle', arguments: { profileId: 'p1', action } })
    }
    for (const action of ['list', 'open', 'select', 'close']) {
      await broker.callTool({
        name: 'spectra_tabs',
        arguments: {
          profileId: 'p1',
          action,
          ...(action === 'open' ? { url: 'https://example.com' } : {}),
        },
      })
    }
    for (const action of ['goto', 'back', 'forward', 'reload']) {
      await broker.callTool({
        name: 'spectra_navigate',
        arguments: {
          profileId: 'p1',
          action,
          ...(action === 'goto' ? { url: 'https://example.com' } : {}),
        },
      })
    }
    await broker.callTool({
      name: 'spectra_snapshot',
      arguments: { profileId: 'p1', taskSessionHandle: handle, mode: 'a11y' },
      principalId: 'agent-a',
    })
    await broker.callTool({ name: 'spectra_snapshot', arguments: { profileId: 'p1', mode: 'schema' } })

    const shot = await broker.callTool({
      name: 'spectra_screenshot',
      arguments: { profileId: 'p1', fullPage: true },
    })
    assert.equal(shot.isScreenshot, true)

    await broker.callTool({ name: 'spectra_click', arguments: { profileId: 'p1', ref: 'e1' } })
    await broker.callTool({ name: 'spectra_click', arguments: { profileId: 'p1', x: 10, y: 20 } })
    await broker.callTool({ name: 'spectra_click', arguments: { profileId: 'p1', ref: 'e1', holdMs: 50 } })
    await broker.callTool({
      name: 'spectra_click',
      arguments: { profileId: 'p1', ref: 'e1', waitForPage: true },
    })

    await broker.callTool({
      name: 'spectra_type',
      arguments: { profileId: 'p1', ref: 'e2', text: 'mySecretPw' },
    })
    // Verify typed text was redacted in audit log
    const typeAudit = auditLogs.find((a) => a.detail?.tool === 'spectra_type')
    assert.equal(typeAudit?.detail?.args?.text, '[REDACTED_INPUT]')

    await broker.callTool({ name: 'spectra_press', arguments: { profileId: 'p1', key: 'Enter' } })
    await broker.callTool({ name: 'spectra_press', arguments: { profileId: 'p1', keys: ['Control', 'a'] } })

    await broker.callTool({
      name: 'spectra_form',
      arguments: { profileId: 'p1', action: 'select', ref: 'e3', values: ['a'] },
    })
    await broker.callTool({
      name: 'spectra_form',
      arguments: { profileId: 'p1', action: 'check', ref: 'e4', checked: true },
    })
    await callWithApprove('spectra_form', {
      profileId: 'p1',
      action: 'upload',
      ref: 'e5',
      files: ['/tmp/f.txt'],
    })

    for (const action of ['hover', 'drag', 'scroll', 'scroll_into_view']) {
      await broker.callTool({ name: 'spectra_pointer', arguments: { profileId: 'p1', action, ref: 'e1' } })
    }
    await broker.callTool({
      name: 'spectra_dialog',
      arguments: { profileId: 'p1', mode: 'arm', accept: true },
    })
    await broker.callTool({ name: 'spectra_wait', arguments: { condition: 'sleep', milliseconds: 5 } })
    await broker.callTool({ name: 'spectra_wait', arguments: { profileId: 'p1', condition: 'stable' } })
    for (const format of ['text', 'markdown', 'attribute', 'table', 'list', 'rect']) {
      await broker.callTool({ name: 'spectra_extract', arguments: { profileId: 'p1', format } })
    }
    await broker.callTool({ name: 'spectra_find', arguments: { profileId: 'p1', query: 'Submit' } })

    // Network inspect: default redacts secrets, includeSecrets=true triggers HITL & returns raw
    const netRedacted = await broker.callTool({
      name: 'spectra_network_inspect',
      arguments: { profileId: 'p1', action: 'list' },
    })
    assert.notEqual(netRedacted.data.entries[0].authorization, 'Bearer topsecret123')
    const netRaw = await callWithApprove('spectra_network_inspect', {
      profileId: 'p1',
      action: 'get',
      requestId: 'r1',
      includeSecrets: true,
    })
    assert.equal(netRaw.data.entries[0].authorization, 'Bearer topsecret123')

    await broker.callTool({
      name: 'spectra_network_control',
      arguments: { profileId: 'p1', action: 'har_start' },
    })
    await callWithApprove('spectra_network_control', {
      profileId: 'p1',
      action: 'har_stop',
      includeSecrets: true,
    })
    await broker.callTool({ name: 'spectra_download_wait', arguments: { profileId: 'p1' } })

    // Schedule + agent_hook HITL & SSRF protection
    await broker.callTool({ name: 'spectra_schedule', arguments: { action: 'list' } })
    await broker.callTool({
      name: 'spectra_schedule',
      arguments: { action: 'create', name: 'Normal', taskKind: 'profile_action', profileId: 'p1' },
    })
    await callWithApprove('spectra_schedule', {
      action: 'create',
      name: 'HookOk',
      taskKind: 'agent_hook',
      profileId: 'p1',
      payload: { webhookUrl: 'https://hooks.example.com/notify' },
    })
    // SSRF private IP blocked even after HITL
    await assert.rejects(
      () =>
        callWithApprove('spectra_schedule', {
          action: 'create',
          name: 'HookSsrf',
          taskKind: 'agent_hook',
          profileId: 'p1',
          payload: { webhookUrl: 'https://127.0.0.1/internal' },
        }),
      (err) => err instanceof McpControlError && err.code === 'WEBHOOK_SSRF_BLOCKED',
    )
    // Non-HTTPS webhook blocked
    await assert.rejects(
      () =>
        callWithApprove('spectra_schedule', {
          action: 'update',
          taskId: 't1',
          taskKind: 'agent_hook',
          profileId: 'p1',
          payload: { webhookUrl: 'http://hooks.example.com/plain' },
        }),
      (err) => err instanceof McpControlError && err.code === 'WEBHOOK_HTTPS_REQUIRED',
    )
    await broker.callTool({
      name: 'spectra_schedule',
      arguments: { action: 'toggle', taskId: 't1', enabled: false },
    })
    await broker.callTool({ name: 'spectra_schedule', arguments: { action: 'run_now', taskId: 't1' } })
    await broker.callTool({ name: 'spectra_schedule', arguments: { action: 'remove', taskId: 't1' } })

    // Window sync control & layout (with multi-profile check)
    await broker.callTool({ name: 'spectra_sync_control', arguments: { action: 'status' } })
    await broker.callTool({
      name: 'spectra_sync_control',
      arguments: { action: 'start', masterProfileId: 'p1', followerProfileIds: ['p2'] },
    })
    await broker.callTool({ name: 'spectra_sync_control', arguments: { action: 'stop' } })
    await broker.callTool({
      name: 'spectra_sync_layout',
      arguments: { action: 'visit', profileIds: ['p1', 'p2'], url: 'https://example.com' },
    })
    // Unauthorized extra profile rejected
    await assert.rejects(
      () =>
        broker.callTool({
          name: 'spectra_sync_layout',
          arguments: { action: 'tile', profileIds: ['p1', 'p_disabled'] },
        }),
      (err) => err instanceof McpControlError && err.code === 'PROFILE_NOT_ALLOWED',
    )

    // Close session
    const sClose = await broker.callTool({
      name: 'spectra_session',
      arguments: { action: 'close', taskSessionHandle: handle },
      principalId: 'agent-a',
    })
    assert.equal(sClose.data.closed, true)

    // 3. Emergency Stop: aborts in-flight sleep, <= 100ms hard reject, MCP cannot self-recover, only operatorToken resumes
    const inFlightSleep = broker.callTool({
      name: 'spectra_wait',
      arguments: { condition: 'sleep', milliseconds: 30_000 },
    })
    await new Promise((r) => setTimeout(r, 20))
    const stopRes = await broker.emergencyStop({ reason: 'unit-test-halt', closeBrowsers: true })
    assert.equal(stopRes.emergencyStopped, true)
    assert.equal(broker.isEmergencyStopped(), true)
    assert.equal(closedBrowsers.length, 1)

    await assert.rejects(
      () => inFlightSleep,
      (err) => err instanceof McpControlError && err.code === 'EMERGENCY_STOPPED',
    )

    const t0 = performance.now()
    await assert.rejects(
      () => broker.callTool({ name: 'spectra_service', arguments: { action: 'restart' } }),
      (err) => err instanceof McpControlError && err.code === 'EMERGENCY_STOPPED',
    )
    assert.ok(performance.now() - t0 <= 100)

    assert.throws(() => broker.resumeFromEmergencyStop({ operatorToken: 'wrong-token' }), UnauthorizedError)
    const resumed = broker.resumeFromEmergencyStop({ operatorToken })
    assert.equal(resumed.emergencyStopped, false)
    assert.equal(broker.getStatus().emergencyStopped, false)

    // 4. Real-engine contract checks: spectra_service without start/restart -> 503 SERVICE_UNAVAILABLE;
    //    real scheduler methods (listTasks/createTask/updateTask/removeTask/runNow) & windowSync (applyLayout/syncTabs)
    const realCalls = []
    const realBroker = createMcpBroker({
      serviceController: { status: () => ({ status: 'running' }) },
      scheduler: {
        listTasks: (f) => {
          realCalls.push(['listTasks', f])
          return [{ id: 't-real', name: 'Job' }]
        },
        createTask: (d) => {
          realCalls.push(['createTask', d])
          return { id: 't-real', ...d }
        },
        updateTask: (id, p) => {
          realCalls.push(['updateTask', id, p])
          return { id, ...p }
        },
        removeTask: (id) => {
          realCalls.push(['removeTask', id])
          return { removed: true, id }
        },
        runNow: (id, opts) => {
          realCalls.push(['runNow', id, opts])
          return { runId: 'r-1', taskId: id }
        },
      },
      windowSync: {
        status: () => ({ state: 'stopped' }),
        start: (opts) => {
          realCalls.push(['sync.start', opts])
          return { state: 'running', settings: opts.settings }
        },
        stop: () => ({ state: 'stopped' }),
        applyLayout: (action, opts) => {
          realCalls.push(['applyLayout', action, opts])
          return { action, placements: [] }
        },
        syncTabs: (action, opts) => {
          realCalls.push(['syncTabs', action, opts])
          return { action, results: [] }
        },
      },
    })
    for (const pid of ['p1', 'p2']) {
      realBroker.permissions.setPermission(pid, {
        enabled: true,
        capabilities: ['read', 'interact', 'files', 'network', 'admin'],
      })
    }

    const rStart1 = await realBroker.callTool({ name: 'spectra_service', arguments: { action: 'start' } })
    assert.equal(rStart1.type, 'input_required')
    realBroker.hitl.decide(rStart1.approvalId, { decision: 'approved_once' })
    await assert.rejects(
      () =>
        realBroker.callTool({
          name: 'spectra_service',
          arguments: { action: 'start' },
          requestState: rStart1.inputRequired.requestState,
        }),
      (err) => err instanceof McpControlError && err.code === 'SERVICE_UNAVAILABLE' && err.status === 503,
    )

    const rRestart1 = await realBroker.callTool({ name: 'spectra_service', arguments: { action: 'restart' } })
    realBroker.hitl.decide(rRestart1.approvalId, { decision: 'approved_once' })
    await assert.rejects(
      () =>
        realBroker.callTool({
          name: 'spectra_service',
          arguments: { action: 'restart' },
          requestState: rRestart1.inputRequired.requestState,
        }),
      (err) => err instanceof McpControlError && err.code === 'SERVICE_UNAVAILABLE' && err.status === 503,
    )

    const realList = await realBroker.callTool({
      name: 'spectra_schedule',
      arguments: { action: 'list', profileId: 'p1' },
    })
    assert.equal(realList.data.total, 1)
    await realBroker.callTool({
      name: 'spectra_schedule',
      arguments: {
        action: 'create',
        name: 'CronJob',
        profileId: 'p1',
        taskKind: 'profile_action',
        scheduleExpr: '*/5 * * * *',
      },
    })
    await realBroker.callTool({
      name: 'spectra_schedule',
      arguments: { action: 'toggle', taskId: 't-real', enabled: false },
    })
    await realBroker.callTool({
      name: 'spectra_schedule',
      arguments: { action: 'run_now', taskId: 't-real' },
    })
    await realBroker.callTool({
      name: 'spectra_schedule',
      arguments: { action: 'remove', taskId: 't-real' },
    })
    await realBroker.callTool({
      name: 'spectra_sync_control',
      arguments: {
        action: 'start',
        masterProfileId: 'p1',
        followerProfileIds: ['p2'],
        options: { syncNavigation: true },
      },
    })
    await realBroker.callTool({
      name: 'spectra_sync_layout',
      arguments: {
        action: 'tile',
        profileIds: ['p1', 'p2'],
        bounds: { x: 0, y: 0, width: 1280, height: 720 },
      },
    })
    await realBroker.callTool({
      name: 'spectra_sync_layout',
      arguments: { action: 'same_tabs', profileIds: ['p1', 'p2'] },
    })
    assert.ok(realCalls.some((c) => c[0] === 'updateTask' && c[1] === 't-real' && c[2]?.enabled === false))
    assert.ok(realCalls.some((c) => c[0] === 'sync.start' && c[1]?.settings?.syncNavigation === true))
    assert.ok(
      realCalls.some((c) => c[0] === 'applyLayout' && c[1] === 'tile' && c[2]?.workArea?.width === 1280),
    )
    assert.ok(
      realCalls.some((c) => c[0] === 'syncTabs' && c[1] === 'same_tabs' && c[2]?.masterProfileId === 'p1'),
    )
  })
})

describe('Phase 3 Unit — protocol.mjs: Dual-Era 双矩阵 (Modern 2026-07-28 & Legacy 2025/2024)', () => {
  it('Modern & Legacy 协议方法、版本校验、订阅与错误码完整覆盖', async () => {
    assert.equal(classifyProtocolVersion('2026-07-28'), 'modern')
    for (const v of SUPPORTED_LEGACY_VERSIONS) {
      assert.equal(classifyProtocolVersion(v), 'legacy')
    }
    assert.equal(classifyProtocolVersion('2020-01-01'), 'unsupported')
    assert.equal(classifyProtocolVersion(null), 'unsupported')
    assert.equal(buildServerResultMeta()['io.modelcontextprotocol/serverInfo'].name, 'spectra')
    assert.deepEqual(negotiateSubscriptionFilter({ toolsListChanged: true, other: true }), {
      toolsListChanged: true,
    })

    const broker = createMcpBroker({
      pageDriver: {
        run: async () => ({ data: 'AAA=', mimeType: 'image/png', width: 1, height: 1 }),
      },
    })
    broker.permissions.setPermission('p1', { enabled: true, capabilities: ['read', 'admin'] })

    const subs = new McpSubscriptionManager()
    const engine = createMcpProtocolEngine({ broker, subscriptions: subs })

    // Invalid envelopes
    const inv1 = await engine.handleMessage('not-an-object')
    assert.equal(inv1.httpStatus, 400)
    assert.equal(inv1.response.error.code, MCP_ERROR_CODES.INVALID_REQUEST)

    const inv2 = await engine.handleMessage({ jsonrpc: '1.0', id: 1, method: 'ping' })
    assert.equal(inv2.response.error.code, MCP_ERROR_CODES.INVALID_REQUEST)

    // Unsupported version -> -32022
    const unsup = await engine.handleMessage(
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      { protocolVersion: '1999-01-01' },
    )
    assert.equal(unsup.httpStatus, 400)
    assert.equal(unsup.response.error.code, MCP_ERROR_CODES.UNSUPPORTED_PROTOCOL_VERSION)
    assert.deepEqual(unsup.response.error.data.supported, [...SUPPORTED_VERSIONS])

    // Modern without initialize: server/discover, ping, tools/list, tools/call, subscriptions/listen
    const disc = await engine.handleMessage(
      { jsonrpc: '2.0', id: 3, method: 'server/discover' },
      { protocolVersion: PROTOCOL_VERSION },
    )
    assert.equal(disc.httpStatus, 200)
    assert.equal(disc.response.result.resultType, 'complete')
    assert.equal(disc.response.result.cacheScope, 'private')

    const listMod = await engine.handleMessage(
      { jsonrpc: '2.0', id: 4, method: 'tools/list' },
      { protocolVersion: PROTOCOL_VERSION },
    )
    assert.equal(listMod.response.result.tools.length, 24)
    assert.equal(listMod.response.result.cacheScope, 'private')
    assert.equal(listMod.response.result.ttlMs, 300000)

    const pingMod = await engine.handleMessage(
      { jsonrpc: '2.0', id: 5, method: 'ping' },
      { protocolVersion: PROTOCOL_VERSION },
    )
    assert.equal(pingMod.response.result.resultType, 'complete')

    // tools/call: screenshot, MRTR input_required, error isError, invalid/unknown
    const shotRes = await engine.handleMessage(
      {
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'spectra_screenshot', arguments: { profileId: 'p1' } },
      },
      { protocolVersion: PROTOCOL_VERSION },
    )
    assert.equal(shotRes.response.result.content[0].type, 'image')

    const mrtrRes = await engine.handleMessage(
      {
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: { name: 'spectra_service', arguments: { action: 'restart' } },
      },
      { protocolVersion: PROTOCOL_VERSION },
    )
    assert.equal(mrtrRes.response.result.resultType, 'input_required')

    const errCall = await engine.handleMessage(
      {
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: { name: 'spectra_snapshot', arguments: { profileId: 'denied' } },
      },
      { protocolVersion: PROTOCOL_VERSION },
    )
    assert.equal(errCall.response.result.isError, true)
    assert.equal(errCall.response.result.structuredContent.error.code, 'PROFILE_NOT_ALLOWED')

    const noName = await engine.handleMessage({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: {} })
    assert.equal(noName.httpStatus, 400)
    assert.equal(noName.response.error.code, MCP_ERROR_CODES.INVALID_PARAMS)

    const unknownTool = await engine.handleMessage({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'spectra_does_not_exist', arguments: {} },
    })
    assert.equal(unknownTool.response.error.code, MCP_ERROR_CODES.INVALID_PARAMS)

    // subscriptions/listen validation & success
    const subNoId = await engine.handleMessage({ jsonrpc: '2.0', method: 'subscriptions/listen', params: {} })
    assert.equal(subNoId.httpStatus, 400)
    const subNoNotif = await engine.handleMessage({
      jsonrpc: '2.0',
      id: 11,
      method: 'subscriptions/listen',
      params: {},
    })
    assert.equal(subNoNotif.httpStatus, 400)
    const subOk = await engine.handleMessage({
      jsonrpc: '2.0',
      id: 'sub-1',
      method: 'subscriptions/listen',
      params: { notifications: { toolsListChanged: true } },
    })
    assert.equal(subOk.stream, 'subscriptions/listen')
    assert.equal(subOk.acknowledgeNotification.method, 'notifications/subscriptions/acknowledged')

    // McpSubscriptionManager notify & closeAll
    const received = []
    let closedCalled = 0
    subs.add({
      subscriptionId: 's1',
      era: 'modern',
      filter: { toolsListChanged: true },
      send: (m) => received.push(m),
      close: () => {
        closedCalled += 1
      },
    })
    subs.add({
      subscriptionId: 's2',
      era: 'legacy',
      filter: { toolsListChanged: true },
      send: (m) => received.push(m),
    })
    assert.equal(engine.notifyToolsListChanged(), 2)
    assert.equal(received[0].params._meta['io.modelcontextprotocol/subscriptionId'], 's1')
    assert.equal(received[1].params, undefined)
    subs.closeAll()
    assert.equal(closedCalled, 1)
    assert.equal(subs.count, 0)

    // Modern 2026-07-28 calling deprecated initialize -> 400 + -32022 (never silently downgrade to 2025-11-25)
    const modInitHeader = await engine.handleMessage(
      {
        jsonrpc: '2.0',
        id: 19,
        method: 'initialize',
        params: { protocolVersion: '2026-07-28' },
      },
      { era: 'modern', protocolVersion: PROTOCOL_VERSION },
    )
    assert.equal(modInitHeader.httpStatus, 400)
    assert.equal(modInitHeader.response.error.code, MCP_ERROR_CODES.UNSUPPORTED_PROTOCOL_VERSION)
    assert.match(modInitHeader.response.error.message, /server\/discover/)

    // Legacy 4 versions handshake + notifications + ping
    for (const ver of SUPPORTED_LEGACY_VERSIONS) {
      const legacySession = {}
      const init = await engine.handleMessage(
        {
          jsonrpc: '2.0',
          id: 20,
          method: 'initialize',
          params: { protocolVersion: ver, capabilities: { elicitation: {} } },
        },
        { legacySession },
      )
      assert.equal(init.httpStatus, 200)
      assert.equal(init.negotiatedVersion, ver)
      assert.equal(init.response.result.protocolVersion, ver)

      const notif = await engine.handleMessage(
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        { legacySession },
      )
      assert.equal(notif.httpStatus, 202)
      assert.equal(legacySession.initialized, true)

      const ping = await engine.handleMessage({ jsonrpc: '2.0', id: 21, method: 'ping' }, { legacySession })
      assert.deepEqual(ping.response.result, {})
    }

    // notifications/cancelled, unknown notification, unknown method -> 404 -32601
    let cancelledId = null
    await engine.handleMessage(
      { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 99 } },
      { onCancelRequest: (rid) => (cancelledId = rid) },
    )
    assert.equal(cancelledId, 99)

    const unkNotif = await engine.handleMessage({ jsonrpc: '2.0', method: 'notifications/custom' })
    assert.equal(unkNotif.httpStatus, 202)
    assert.equal(unkNotif.response, null)

    const unkMethod = await engine.handleMessage({ jsonrpc: '2.0', id: 30, method: 'foo/bar' })
    assert.equal(unkMethod.httpStatus, 404)
    assert.equal(unkMethod.response.error.code, MCP_ERROR_CODES.METHOD_NOT_FOUND)

    // jsonRpcError helper check
    assert.equal(jsonRpcError(1, -32000, 'err', { a: 1 }).error.data.a, 1)
  })
})

describe('Phase 3 Unit — transport-stdio.mjs: 4 MiB 上限、背压、异步并发、订阅、双向 elicitation 与抗崩', () => {
  it('帧上限 -32600、背压 pause/resume、异步无队头阻塞、取消与异常不崩进程', async () => {
    assert.equal(MAX_STDIO_FRAME_BYTES, 4 * 1024 * 1024)

    const input = new PassThrough()
    const output = new PassThrough()
    const received = []
    let outBuf = ''
    output.on('data', (chunk) => {
      outBuf += chunk.toString('utf8')
      let idx = outBuf.indexOf('\n')
      while (idx !== -1) {
        const line = outBuf.slice(0, idx).trim()
        outBuf = outBuf.slice(idx + 1)
        idx = outBuf.indexOf('\n')
        if (line) received.push(JSON.parse(line))
      }
    })

    let pauseCount = 0
    let resumeCount = 0
    const origPause = input.pause.bind(input)
    const origResume = input.resume.bind(input)
    input.pause = () => {
      pauseCount += 1
      return origPause()
    }
    input.resume = () => {
      resumeCount += 1
      return origResume()
    }

    const subs = new McpSubscriptionManager()
    let releaseSlow = null
    const mockProtocol = {
      subscriptions: subs,
      async handleMessage(msg, ctx) {
        if (msg.method === 'slow') {
          await new Promise((resolve) => {
            releaseSlow = resolve
            ctx.signal?.addEventListener('abort', resolve, { once: true })
          })
          return { httpStatus: 200, response: { jsonrpc: '2.0', id: msg.id, result: { ok: 'slow' } } }
        }
        if (msg.method === 'fast') {
          return { httpStatus: 200, response: { jsonrpc: '2.0', id: msg.id, result: { ok: 'fast' } } }
        }
        if (msg.method === 'crash') {
          throw new Error('simulated crash Authorization: Bearer tok_12345')
        }
        if (msg.method === 'elicit_test') {
          const r = await ctx.requestClientElicitation({ mode: 'form', message: 'ok?' }, ctx.signal)
          return { httpStatus: 200, response: { jsonrpc: '2.0', id: msg.id, result: r } }
        }
        if (msg.method === 'subscriptions/listen') {
          return {
            httpStatus: 200,
            stream: 'subscriptions/listen',
            subscriptionId: msg.id,
            honoredFilter: { toolsListChanged: true },
            acknowledgeNotification: {
              jsonrpc: '2.0',
              method: 'notifications/subscriptions/acknowledged',
              params: { notifications: { toolsListChanged: true } },
            },
            response: null,
          }
        }
        if (msg.method === 'notifications/cancelled') {
          ctx.onCancelRequest?.(msg.params?.requestId)
          return { httpStatus: 202, response: null }
        }
        return { httpStatus: 200, response: { jsonrpc: '2.0', id: msg.id, result: {} } }
      },
    }

    const transport = startStdioTransport({
      protocol: mockProtocol,
      input,
      output,
      maxFrameBytes: 256,
      maxInFlight: 2,
    })

    try {
      // 1. Parse error & oversized frame dropped with -32600 (process stays alive)
      input.write('{bad json\n')
      input.write(`${'x'.repeat(300)}\n`)
      // Oversized across chunks
      input.write('y'.repeat(180))
      input.write(`${'y'.repeat(180)}\n`)
      await new Promise((r) => setTimeout(r, 30))

      assert.ok(received.some((m) => m.error?.code === MCP_ERROR_CODES.PARSE_ERROR))
      assert.equal(received.filter((m) => m.error?.code === MCP_ERROR_CODES.INVALID_REQUEST).length, 2)

      // 2. Async concurrency + backpressure: slow (id=1) + fast (id=2) -> fast finishes first!
      received.length = 0
      input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'slow' })}\n`)
      input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'fast' })}\n`)
      await new Promise((r) => setTimeout(r, 30))
      assert.equal(received[0]?.id, 2, 'fast request must not be head-of-line blocked by slow request')
      assert.ok(pauseCount >= 1)
      releaseSlow?.()
      await new Promise((r) => setTimeout(r, 30))
      assert.ok(received.some((m) => m.id === 1))
      assert.ok(resumeCount >= 1)

      // 3. Handler crash does not crash process, returns -32603 redacted
      received.length = 0
      input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'crash' })}\n`)
      await new Promise((r) => setTimeout(r, 30))
      assert.equal(received[0]?.error?.code, MCP_ERROR_CODES.INTERNAL_ERROR)
      assert.equal(received[0]?.error?.message.includes('tok_12345'), false)

      // 4. Bidirectional Legacy elicitation/create round-trip
      received.length = 0
      input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'elicit_test' })}\n`)
      await new Promise((r) => setTimeout(r, 30))
      const elicitReq = received.find((m) => m.method === 'elicitation/create')
      assert.ok(elicitReq?.id)
      input.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: elicitReq.id, result: { action: 'accept', content: { approved: true } } })}\n`,
      )
      await new Promise((r) => setTimeout(r, 30))
      assert.equal(received.find((m) => m.id === 4)?.result?.action, 'accept')

      // 5. subscriptions/listen & tools/list_changed notification + notifications/cancelled
      received.length = 0
      input.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: 'sub9', method: 'subscriptions/listen', params: { notifications: { toolsListChanged: true } } })}\n`,
      )
      await new Promise((r) => setTimeout(r, 30))
      assert.equal(transport.getStats().subscriptions, 1)
      assert.equal(subs.notifyToolsListChanged(), 1)
      await new Promise((r) => setTimeout(r, 30))
      assert.ok(received.some((m) => m.method === 'notifications/tools/list_changed'))

      // Cancel slow in-flight & active subscription via notifications/cancelled
      input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 55, method: 'slow' })}\n`)
      await new Promise((r) => setTimeout(r, 20))
      input.write(
        `${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 55 } })}\n`,
      )
      input.write(
        `${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 'sub9' } })}\n`,
      )
      await new Promise((r) => setTimeout(r, 30))
      assert.equal(transport.getStats().subscriptions, 0)
    } finally {
      await transport.close()
      input.end()
      output.end()
    }

    // Trailing frame without newline on EOF
    const in2 = new PassThrough()
    const out2 = new PassThrough()
    const rec2 = []
    out2.on('data', (c) => {
      for (const l of c.toString('utf8').split('\n').filter(Boolean)) rec2.push(JSON.parse(l))
    })
    const t2 = startStdioTransport({ protocol: mockProtocol, input: in2, output: out2 })
    in2.end(JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'fast' }))
    await t2.done
    assert.equal(rec2[0]?.id, 99)
  })
})

describe('Phase 3 Unit — transport-http.mjs & server.mjs & routes/mcp.mjs', () => {
  it('encodeMcpHeaderValue / decodeMcpHeaderValue / validateModernHeaders', () => {
    assert.equal(encodeMcpHeaderValue('spectra_snapshot'), 'spectra_snapshot')
    assert.equal(encodeMcpHeaderValue(true), 'true')
    const encZh = encodeMcpHeaderValue('你好世界')
    assert.ok(encZh.startsWith('=?base64?') && encZh.endsWith('?='))
    assert.deepEqual(decodeMcpHeaderValue(encZh), { ok: true, value: '你好世界', encoded: true })

    // Literal =?base64?...?= gets double-encoded so it round-trips cleanly
    const lit = '=?base64?abc?='
    const encLit = encodeMcpHeaderValue(lit)
    assert.deepEqual(decodeMcpHeaderValue(encLit), { ok: true, value: lit, encoded: true })

    // Leading/trailing whitespace encoded
    const encWs = encodeMcpHeaderValue(' padded ')
    assert.deepEqual(decodeMcpHeaderValue(encWs), { ok: true, value: ' padded ', encoded: true })

    // Malformed / invalid chars
    assert.equal(decodeMcpHeaderValue('=?base64?not*valid?=').ok, false)
    assert.equal(decodeMcpHeaderValue('=?base64?////?=').ok, false) // invalid UTF-8
    assert.equal(decodeMcpHeaderValue('bad\r\nheader').ok, false)

    // validateModernHeaders checks
    const callBody = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'spectra_click',
        arguments: { profileId: 'p1', ref: 'e1', clickCount: 2, waitForPage: true },
        _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' },
      },
    }
    assert.equal(
      validateModernHeaders(
        {
          'mcp-protocol-version': '2026-07-28',
          'mcp-method': 'tools/call',
          'mcp-name': 'spectra_click',
          'mcp-param-profileid': 'p1',
          'mcp-param-click-count': '2.0',
          'mcp-param-waitForPage': 'true',
        },
        callBody,
      ).ok,
      true,
    )
    // Mismatched param value
    assert.equal(
      validateModernHeaders(
        {
          'mcp-protocol-version': '2026-07-28',
          'mcp-method': 'tools/call',
          'mcp-name': 'spectra_click',
          'mcp-param-profileid': 'p2',
        },
        callBody,
      ).ok,
      false,
    )
    // Missing Mcp-Name
    assert.equal(
      validateModernHeaders({ 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/call' }, callBody)
        .ok,
      false,
    )
    // Body _meta version mismatch
    assert.equal(
      validateModernHeaders(
        { 'mcp-protocol-version': '2025-11-25', 'mcp-method': 'tools/call', 'mcp-name': 'spectra_click' },
        callBody,
      ).ok,
      false,
    )
  })

  it('HTTP 405/403/400(-32020,-32022)/404(-32601)/SSE subscriptions + /v2/mcp/* 全控制面路由 + RemoteBridge', async () => {
    const storage = await openSpectraStorage({ inMemory: true })
    storage.profiles.create({ id: 'prof1', name: 'Prof1' })
    const controlToken = 'unit-control-token-abcdef123456'
    const api = createApiServer({
      storage,
      controlToken,
      enableHttp: true,
      httpPort: 0,
      mcpAllowedOrigins: ['http://127.0.0.1:5173'],
      mcpSseKeepAliveMs: 0,
      pageDriver: {
        run: async (method) => ({ ok: true, method }),
      },
    })

    let standalone = null
    try {
      const bound = await api.start()
      const base = bound.httpEndpoint
      const auth = { authorization: `Bearer ${controlToken}` }

      // 1. Origin 403
      const badOrigin = await rawReq(`${base}/v2/mcp`, {
        method: 'POST',
        headers: { ...auth, origin: 'https://evil.attacker' },
        body: { jsonrpc: '2.0', id: 1, method: 'ping' },
      })
      assert.equal(badOrigin.status, 403)

      // 2. Modern GET & DELETE -> 405 Allow: POST
      const get405 = await rawReq(`${base}/v2/mcp`, {
        method: 'GET',
        headers: { ...auth, 'mcp-protocol-version': '2026-07-28' },
      })
      assert.equal(get405.status, 405)
      assert.equal(get405.headers.allow, 'POST')

      const del405 = await rawReq(`${base}/v2/mcp`, {
        method: 'DELETE',
        headers: { ...auth, 'mcp-protocol-version': '2026-07-28' },
      })
      assert.equal(del405.status, 405)

      // 3. Unsupported version -> 400 + -32022
      const badVer = await rawReq(`${base}/v2/mcp`, {
        headers: { ...auth, 'mcp-protocol-version': '2099-01-01', 'mcp-method': 'ping' },
        body: { jsonrpc: '2.0', id: 1, method: 'ping' },
      })
      assert.equal(badVer.status, 400)
      assert.equal(badVer.json.error.code, -32022)

      // 4. Missing/mismatched headers -> 400 + -32020
      const missMethod = await rawReq(`${base}/v2/mcp`, {
        headers: { ...auth, 'mcp-protocol-version': '2026-07-28' },
        body: { jsonrpc: '2.0', id: 1, method: 'server/discover' },
      })
      assert.equal(missMethod.status, 400)
      assert.equal(missMethod.json.error.code, -32020)

      const missName = await rawReq(`${base}/v2/mcp`, {
        headers: { ...auth, 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/call' },
        body: {
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'spectra_service', arguments: {} },
        },
      })
      assert.equal(missName.status, 400)
      assert.equal(missName.json.error.code, -32020)

      const badParam = await rawReq(`${base}/v2/mcp`, {
        headers: {
          ...auth,
          'mcp-protocol-version': '2026-07-28',
          'mcp-method': 'tools/call',
          'mcp-name': encodeMcpHeaderValue('spectra_service'),
          'mcp-param-action': encodeMcpHeaderValue('restart'),
        },
        body: {
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'spectra_service', arguments: { action: 'status' } },
        },
      })
      assert.equal(badParam.status, 400)
      assert.equal(badParam.json.error.code, -32020)

      // 5. Unknown RPC method -> 404 + -32601
      const unk = await rawReq(`${base}/v2/mcp`, {
        headers: {
          ...auth,
          origin: 'http://127.0.0.1:5173',
          'mcp-protocol-version': '2026-07-28',
          'mcp-method': 'unknown/method',
        },
        body: { jsonrpc: '2.0', id: 1, method: 'unknown/method' },
      })
      assert.equal(unk.status, 404)
      assert.equal(unk.json.error.code, -32601)

      // 6. Control plane routes: /v2/mcp/{status,policy,permissions,approvals,emergency-stop,resume}
      const st = await rawReq(`${base}/v2/mcp/status`, { method: 'GET', headers: auth })
      assert.equal(st.status, 200)
      assert.equal(st.json.data.emergencyStopped, false)
      assert.equal(st.json.data.protocolVersion, PROTOCOL_VERSION)
      assert.deepEqual(st.json.data.supportedVersions, [...SUPPORTED_VERSIONS])
      assert.equal(st.json.data.mcpPath, '/v2/mcp')
      assert.equal(st.json.data.httpEndpoint, base)

      const polPut = await rawReq(`${base}/v2/mcp/policy`, {
        method: 'PUT',
        headers: auth,
        body: { allowProfileCreation: true },
      })
      assert.equal(polPut.status, 200)
      assert.equal(polPut.json.data.allowProfileCreation, true)

      const polPatch = await rawReq(`${base}/v2/mcp/policy`, {
        method: 'PATCH',
        headers: auth,
        body: { defaultAccess: 'deny' },
      })
      assert.equal(polPatch.status, 200)

      const polGet = await rawReq(`${base}/v2/mcp/policy`, { method: 'GET', headers: auth })
      assert.equal(polGet.json.data.allowProfileCreation, true)

      const permPut = await rawReq(`${base}/v2/mcp/permissions/prof1`, {
        method: 'PUT',
        headers: auth,
        body: { enabled: true, capabilities: ['read', 'interact', 'admin'] },
      })
      assert.equal(permPut.status, 200)

      const permList = await rawReq(`${base}/v2/mcp/permissions`, { method: 'GET', headers: auth })
      assert.equal(permList.json.data.total, 1)

      const permOne = await rawReq(`${base}/v2/mcp/permissions/prof1`, { method: 'GET', headers: auth })
      assert.equal(permOne.json.data.hasOverride, true)

      // Trigger HITL via Modern tools/call to test /v2/mcp/approvals routes
      const hitlCall = await rawReq(`${base}/v2/mcp`, {
        headers: {
          ...auth,
          'mcp-protocol-version': '2026-07-28',
          'mcp-method': 'tools/call',
          'mcp-name': 'spectra_service',
        },
        body: {
          jsonrpc: '2.0',
          id: 'h1',
          method: 'tools/call',
          params: { name: 'spectra_service', arguments: { action: 'restart' } },
        },
      })
      assert.equal(hitlCall.status, 200)
      assert.equal(hitlCall.json.result.resultType, 'input_required')

      const apprList = await rawReq(`${base}/v2/mcp/approvals`, { method: 'GET', headers: auth })
      assert.equal(apprList.json.data.total, 1)
      const apprId = apprList.json.data.items[0].id

      const apprGet = await rawReq(`${base}/v2/mcp/approvals/${apprId}`, { method: 'GET', headers: auth })
      assert.equal(apprGet.json.data.id, apprId)
      const appr404 = await rawReq(`${base}/v2/mcp/approvals/no-such-id`, { method: 'GET', headers: auth })
      assert.equal(appr404.status, 404)

      const apprDecide = await rawReq(`${base}/v2/mcp/approvals/${apprId}/decide`, {
        method: 'POST',
        headers: auth,
        body: { decision: 'approved_once' },
      })
      assert.equal(apprDecide.json.data.decision, 'approved_once')

      // Emergency stop & resume
      const emStop = await rawReq(`${base}/v2/mcp/emergency-stop`, {
        method: 'POST',
        headers: auth,
        body: { reason: 'route-test', closeBrowsers: false },
      })
      assert.equal(emStop.json.data.emergencyStopped, true)

      const badResume = await rawReq(`${base}/v2/mcp/resume`, {
        method: 'POST',
        headers: auth,
        body: { operatorToken: 'wrong' },
      })
      assert.equal(badResume.status, 401)

      const okResume = await rawReq(`${base}/v2/mcp/resume`, {
        method: 'POST',
        headers: auth,
        body: { operatorToken: controlToken },
      })
      assert.equal(okResume.json.data.emergencyStopped, false)

      const permDel = await rawReq(`${base}/v2/mcp/permissions/prof1`, { method: 'DELETE', headers: auth })
      assert.equal(permDel.json.data.deleted, true)

      // 7. Standalone HTTP server + subscriptions/listen SSE stream & cleanup + createRemoteBridgeBroker
      const standaloneMcp = createSpectraMcpServer({
        sseKeepAliveMs: 0,
        brokerOptions: {
          pageDriver: {
            run: async () => ({ data: 'iVBORw0KGgo=', mimeType: 'image/png', width: 10, height: 10 }),
          },
        },
      })
      standaloneMcp.broker.permissions.setPermission('p1', {
        enabled: true,
        capabilities: ['read', 'admin'],
      })
      standalone = await startStandaloneHttpMcpServer({ server: standaloneMcp, port: 0 })

      // 404 on wrong path
      const wrongPath = await rawReq(`http://127.0.0.1:${standalone.port}/other`, { method: 'GET' })
      assert.equal(wrongPath.status, 404)

      // Open subscriptions/listen SSE stream
      const sseEvents = []
      await new Promise((resolve, reject) => {
        const parsed = new URL(standalone.endpoint)
        const bodyStr = JSON.stringify({
          jsonrpc: '2.0',
          id: 'sse-1',
          method: 'subscriptions/listen',
          params: { notifications: { toolsListChanged: true } },
        })
        const req = httpRequest(
          {
            hostname: parsed.hostname,
            port: parsed.port,
            path: parsed.pathname,
            method: 'POST',
            agent: false,
            headers: {
              'content-type': 'application/json',
              'content-length': String(Buffer.byteLength(bodyStr)),
              'mcp-protocol-version': '2026-07-28',
              'mcp-method': 'subscriptions/listen',
            },
          },
          (res) => {
            assert.equal(res.statusCode, 200)
            assert.match(String(res.headers['content-type']), /text\/event-stream/)
            let buf = ''
            res.on('data', (chunk) => {
              buf += chunk.toString('utf8')
              const parts = buf.split('\n\n')
              buf = parts.pop() ?? ''
              for (const part of parts) {
                const line = part.trim()
                if (line.startsWith('data: ')) {
                  sseEvents.push(JSON.parse(line.slice(6)))
                  if (sseEvents.length === 1) {
                    standaloneMcp.protocol.notifyToolsListChanged()
                  } else if (sseEvents.length >= 2) {
                    req.destroy()
                    resolve(undefined)
                  }
                }
              }
            })
          },
        )
        req.on('error', (err) => {
          if (sseEvents.length >= 2) resolve(undefined)
          else reject(err)
        })
        req.write(bodyStr)
        req.end()
      })
      assert.equal(sseEvents[0].method, 'notifications/subscriptions/acknowledged')
      assert.equal(sseEvents[1].method, 'notifications/tools/list_changed')
      await new Promise((r) => setTimeout(r, 40))
      assert.equal(standaloneMcp.subscriptions.count, 0)

      // Remote bridge broker
      const conn = new SpectraServiceConnection({
        endpoint: `http://127.0.0.1:${standalone.port}`,
        token: controlToken,
      })
      const bridge = createRemoteBridgeBroker({ connection: conn })
      const bridgeShot = await bridge.callTool({ name: 'spectra_screenshot', arguments: { profileId: 'p1' } })
      assert.equal(bridgeShot.isScreenshot, true)
      const bridgeMrtr = await bridge.callTool({ name: 'spectra_service', arguments: { action: 'restart' } })
      assert.equal(bridgeMrtr.type, 'input_required')
      await assert.rejects(
        () => bridge.callTool({ name: 'spectra_snapshot', arguments: { profileId: 'nope' } }),
        McpControlError,
      )
      assert.equal(bridge.isEmergencyStopped(), false)
      assert.equal(bridge.getStatus().mode, 'bridge')

      // Legacy session + notifications/initialized (202) + headerless legacy + DELETE 204
      const legInit = await rawReq(standalone.endpoint, {
        body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
      })
      assert.equal(legInit.status, 200)
      const sid = String(legInit.headers['mcp-session-id'])
      assert.ok(sid.startsWith('mcp_legacy_'))

      const legNotif = await rawReq(standalone.endpoint, {
        headers: { 'mcp-protocol-version': '2025-03-26', 'mcp-session-id': sid },
        body: { jsonrpc: '2.0', method: 'notifications/initialized' },
      })
      assert.equal(legNotif.status, 202)

      // Headerless legacy tools/list -> 200
      const legList = await rawReq(standalone.endpoint, {
        body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      })
      assert.equal(legList.status, 200)
      assert.equal(legList.json.result.tools.length, 24)

      // Standalone body/header edge errors: empty body, bad JSON, array body, missing version on modern _meta & server/discover, unsupported _meta version
      assert.equal((await rawReq(standalone.endpoint, { body: '' })).status, 400)
      assert.equal((await rawReq(standalone.endpoint, { body: '{bad' })).status, 400)
      assert.equal((await rawReq(standalone.endpoint, { body: [] })).status, 400)
      const missVerMeta = await rawReq(standalone.endpoint, {
        body: {
          jsonrpc: '2.0',
          id: 3,
          method: 'ping',
          params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } },
        },
      })
      assert.equal(missVerMeta.status, 400)
      assert.equal(missVerMeta.json.error.code, -32020)
      const badVerMeta = await rawReq(standalone.endpoint, {
        body: {
          jsonrpc: '2.0',
          id: 4,
          method: 'ping',
          params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '1999-01-01' } },
        },
      })
      assert.equal(badVerMeta.status, 400)
      assert.equal(badVerMeta.json.error.code, -32022)
      const missVerDisc = await rawReq(standalone.endpoint, {
        body: { jsonrpc: '2.0', id: 5, method: 'server/discover' },
      })
      assert.equal(missVerDisc.status, 400)
      assert.equal(missVerDisc.json.error.code, -32020)

      // Graceful server-side close of active SSE stream
      const gracefulMsgs = []
      await new Promise((resolve, reject) => {
        const parsed = new URL(standalone.endpoint)
        const bodyStr = JSON.stringify({
          jsonrpc: '2.0',
          id: 'sse-graceful',
          method: 'subscriptions/listen',
          params: { notifications: { toolsListChanged: true } },
        })
        const req = httpRequest(
          {
            hostname: parsed.hostname,
            port: parsed.port,
            path: parsed.pathname,
            method: 'POST',
            agent: false,
            headers: {
              'content-type': 'application/json',
              'content-length': String(Buffer.byteLength(bodyStr)),
              'mcp-protocol-version': '2026-07-28',
              'mcp-method': 'subscriptions/listen',
            },
          },
          (res) => {
            let buf = ''
            res.on('data', (chunk) => {
              buf += chunk.toString('utf8')
              const parts = buf.split('\n\n')
              buf = parts.pop() ?? ''
              for (const p of parts) {
                const line = p.trim()
                if (line.startsWith('data: ')) {
                  gracefulMsgs.push(JSON.parse(line.slice(6)))
                  if (gracefulMsgs.length === 1) {
                    standaloneMcp.httpHandler.closeAllStreams()
                  }
                }
              }
            })
            res.on('end', () => resolve(undefined))
          },
        )
        req.on('error', reject)
        req.write(bodyStr)
        req.end()
      })
      assert.equal(gracefulMsgs.length, 2)
      assert.equal(gracefulMsgs[1].result.resultType, 'complete')

      const legDel = await rawReq(standalone.endpoint, {
        method: 'DELETE',
        headers: { 'mcp-protocol-version': '2025-03-26', 'mcp-session-id': sid },
      })
      assert.equal(legDel.status, 204)

      // Direct createHttpMcpHandler edge check
      const directHandler = createHttpMcpHandler({ protocol: standaloneMcp.protocol, sseKeepAliveMs: 0 })
      assert.equal(directHandler.getActiveStreamCount(), 0)
    } finally {
      if (standalone) await standalone.close()
      await api.stop()
      storage.close()
    }
  })
})

describe('Phase 3 Unit — client.mjs & agent/mcp-entry.mjs', () => {
  it('verifyStateFileSecurity / defaultDaemonStatePath / validateLoopbackEndpoint / SpectraServiceConnection', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-client-unit-'))
    const server = createHttpServer((req, res) => {
      if (req.url === '/v2/health/live') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true, data: { alive: true } }))
        return
      }
      if (req.url === '/v2/fail') {
        res.writeHead(403, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: false, error: { code: 'FORBIDDEN', message: 'denied' } }))
        return
      }
      res.writeHead(404, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'missing' } }))
    })
    await new Promise((r) => server.listen(0, '127.0.0.1', r))
    const port = server.address().port

    try {
      assert.equal(
        safeMessage(new Error('Authorization: Bearer secret123456')).includes('secret123456'),
        false,
      )
      assert.equal(
        validateLoopbackEndpoint(`http://127.0.0.1:${port}`, 'valid-token-12345678'),
        `http://127.0.0.1:${port}`,
      )
      assert.throws(
        () => validateLoopbackEndpoint('http://192.168.1.1:8080', 'valid-token-12345678'),
        SpectraServiceError,
      )
      assert.throws(() => validateLoopbackEndpoint('not-url', 'valid-token-12345678'), SpectraServiceError)
      assert.throws(() => validateLoopbackEndpoint(`http://127.0.0.1:${port}`, 'short'), SpectraServiceError)

      const statePath1 = defaultDaemonStatePath({ dataDir: tmp, env: {} })
      assert.ok(statePath1.endsWith(join('runtime', 'daemon-state.json')))
      assert.equal(
        defaultDaemonStatePath({ env: { SPECTRA_DAEMON_STATE_FILE: '/custom/state.json' } }),
        '/custom/state.json',
      )

      const stateFile = join(tmp, 'daemon-state.json')
      writeFileSync(
        stateFile,
        JSON.stringify({
          schemaVersion: 2,
          httpEndpoint: `http://127.0.0.1:${port}`,
          controlToken: 'state-control-token-123456',
          instanceId: 'inst-1',
          pid: process.pid,
        }),
      )

      // Windows ACL check via injected icaclsImpl
      const okWin = await verifyStateFileSecurity(stateFile, {
        platform: 'win32',
        icaclsImpl: () => `${stateFile} DESKTOP\\Admin:(F)\n`,
      })
      assert.equal(okWin.method, 'windows-icacls')

      await assert.rejects(
        () =>
          verifyStateFileSecurity(stateFile, {
            platform: 'win32',
            icaclsImpl: () => `${stateFile} Everyone:(F)\n`,
          }),
        (err) => err instanceof SpectraServiceError && err.code === 'UNSAFE_STATE_FILE',
      )
      await assert.rejects(
        () =>
          verifyStateFileSecurity(stateFile, {
            platform: 'win32',
            icaclsImpl: () => `${stateFile} BUILTIN\\Users:(RX)\n`,
          }),
        (err) => err instanceof SpectraServiceError && err.code === 'UNSAFE_STATE_FILE',
      )
      const skipWin = await verifyStateFileSecurity(stateFile, { platform: 'win32', checkWindowsAcl: false })
      assert.equal(skipWin.method, 'windows-skipped')

      // Directory rejected as non-regular file
      await assert.rejects(
        () => verifyStateFileSecurity(tmp, { platform: 'win32', checkWindowsAcl: false }),
        (err) => err instanceof SpectraServiceError && err.code === 'UNSAFE_STATE_FILE',
      )

      // Symlink rejection (when OS allows creating symlinks)
      const linkPath = join(tmp, 'state-link.json')
      let symlinkCreated = false
      try {
        symlinkSync(stateFile, linkPath)
        symlinkCreated = true
      } catch {
        symlinkCreated = false
      }
      if (symlinkCreated) {
        await assert.rejects(
          () => verifyStateFileSecurity(linkPath, { platform: 'win32', checkWindowsAcl: false }),
          (err) => err instanceof SpectraServiceError && err.code === 'UNSAFE_STATE_FILE',
        )
      }

      // SpectraServiceConnection reading state file
      const conn = new SpectraServiceConnection({ statePath: stateFile, verifyAcl: false })
      const desc = await conn.resolveDescriptor()
      assert.equal(desc.instanceId, 'inst-1')
      const h = await conn.health()
      assert.equal(h.ok, true)
      assert.equal(h.alive, true)

      await assert.rejects(
        () => conn.apiRequest('/v2/fail'),
        (err) => err instanceof SpectraServiceError && err.code === 'FORBIDDEN',
      )

      // Invalid schemaVersion
      const badState = join(tmp, 'bad-state.json')
      writeFileSync(badState, JSON.stringify({ schemaVersion: 1 }))
      const badConn = new SpectraServiceConnection({ statePath: badState, verifyAcl: false })
      await assert.rejects(
        () => badConn.resolveDescriptor(),
        (err) => err instanceof SpectraServiceError && err.code === 'INVALID_CONNECTION_STATE',
      )

      // Missing state file -> unreachable health
      const missConn = new SpectraServiceConnection({
        statePath: join(tmp, 'missing.json'),
        verifyAcl: false,
      })
      const mh = await missConn.health()
      assert.equal(mh.ok, false)
      assert.equal(mh.state, 'unreachable')
    } finally {
      server.closeAllConnections?.()
      await new Promise((r) => server.close(r))
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('parseMcpEntryArgs & runMcpEntry (--help / --transport http / --transport stdio)', async () => {
    const def = parseMcpEntryArgs([])
    assert.equal(def.transport, 'stdio')
    assert.equal(def.host, '127.0.0.1')
    assert.equal(def.port, 0)

    const httpOpts = parseMcpEntryArgs(['-t', 'http', '--host', '127.0.0.1', '-p', '19222'])
    assert.equal(httpOpts.transport, 'http')
    assert.equal(httpOpts.port, 19222)

    assert.throws(() => parseMcpEntryArgs(['--transport', 'ws']), /Invalid --transport/)
    assert.throws(() => parseMcpEntryArgs(['--host', '0.0.0.0']), /non-loopback/)
    assert.throws(() => parseMcpEntryArgs(['--port', '70000']), /Invalid --port/)

    // --help
    const stderrHelp = createMemoryWriter()
    const helpRes = await runMcpEntry(['--help'], { stderr: stderrHelp, registerSignals: false })
    assert.equal(helpRes.mode, 'help')
    assert.match(stderrHelp.text(), /Spectra v2 Dual-Era MCP Entry/)

    // --transport http
    const stderrHttp = createMemoryWriter()
    const mockConn = {
      mcpRequest: async () => ({
        jsonrpc: '2.0',
        id: 1,
        result: { resultType: 'complete', content: [], structuredContent: {} },
      }),
      close: async () => undefined,
    }
    const httpEntry = await runMcpEntry(['--transport', 'http', '--port', '0'], {
      stderr: stderrHttp,
      registerSignals: false,
      connection: /** @type {any} */ (mockConn),
    })
    try {
      assert.equal(httpEntry.mode, 'http')
      assert.ok(httpEntry.port > 0)
      const disc = await rawReq(httpEntry.endpoint, {
        headers: { 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'server/discover' },
        body: { jsonrpc: '2.0', id: 1, method: 'server/discover' },
      })
      assert.equal(disc.status, 200)
      assert.equal(disc.json.result.cacheScope, 'private')
    } finally {
      await httpEntry.close()
    }

    // --transport stdio
    const inStream = new PassThrough()
    const outStream = new PassThrough()
    let outStr = ''
    outStream.on('data', (c) => (outStr += c.toString('utf8')))
    inStream.write(`${JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'server/discover' })}\n`)
    inStream.end()
    const stdioEntry = await runMcpEntry(['--transport', 'stdio'], {
      input: inStream,
      output: outStream,
      registerSignals: false,
      connection: /** @type {any} */ (mockConn),
    })
    assert.equal(stdioEntry.mode, 'stdio')
    const parsedOut = JSON.parse(outStr.trim())
    assert.equal(parsedOut.id, 7)
    assert.equal(parsedOut.result.serverInfo.name, 'spectra')
  })
})

describe('Phase 3 Unit — cli/commands/index.mjs & cli/bin.mjs: 全部子命令族、退出码 0..5 与 install-skill', () => {
  it('mapErrorToExitCode 精准覆盖 0 / 1 / 2 / 3 / 4 / 5 全部规范退出码', () => {
    assert.equal(EXIT_CODES.OK, 0)
    assert.equal(mapErrorToExitCode(new Error('generic')), EXIT_CODES.ERROR)
    assert.equal(mapErrorToExitCode(new CliValidationError('bad')), EXIT_CODES.VALIDATION)
    assert.equal(mapErrorToExitCode(new ValidationError('bad')), EXIT_CODES.VALIDATION)
    assert.equal(mapErrorToExitCode({ code: 'ERR_PARSE_ARGS_UNKNOWN_OPTION' }), EXIT_CODES.VALIDATION)
    assert.equal(
      mapErrorToExitCode(new SpectraError('PERMISSION_DENIED', 'no', { status: 403 })),
      EXIT_CODES.PERMISSION_DENIED,
    )
    assert.equal(
      mapErrorToExitCode(new SpectraError('HITL_REQUIRED', 'hitl', { status: 403 })),
      EXIT_CODES.PERMISSION_DENIED,
    )
    assert.equal(
      mapErrorToExitCode(new SpectraError('SERVICE_UNREACHABLE', 'down', { status: 503 })),
      EXIT_CODES.UNREACHABLE,
    )
    assert.equal(mapErrorToExitCode(new SpectraError('UNSAFE_STATE_FILE', 'bad acl')), EXIT_CODES.UNREACHABLE)
    assert.equal(
      mapErrorToExitCode(new SpectraError('REQUEST_TIMEOUT', 'slow', { status: 504 })),
      EXIT_CODES.TIMEOUT,
    )
    assert.equal(mapErrorToExitCode({ code: 'ETIMEDOUT' }), EXIT_CODES.TIMEOUT)
  })

  it('覆盖全部 24 组子命令、mcp-config、audit verify、screenshot --out、install-skill 与 cli/bin.mjs', async () => {
    assert.equal(COMMAND_NAMES.length, 24)
    assert.match(getCliHelpText(), /Exit Codes: 0=ok/)

    const tmp = mkdtempSync(join(tmpdir(), 'spectra-cli-unit-'))
    const calls = []
    const mockClient = {
      async apiRequest(path, opts = {}) {
        calls.push(['api', opts.method ?? 'GET', path, opts.body])
        if (path === '/v2/audit/verify') return { valid: true, verifiedCount: 5 }
        return { ok: true, path, method: opts.method ?? 'GET' }
      },
      async mcpRequest(method, params) {
        calls.push(['mcp', method, params.name, params.arguments])
        if (params.name === 'spectra_screenshot') {
          return {
            jsonrpc: '2.0',
            id: 1,
            result: {
              resultType: 'complete',
              content: [
                { type: 'image', data: Buffer.from('PNGDATA').toString('base64'), mimeType: 'image/png' },
              ],
              structuredContent: { width: 10, height: 10 },
            },
          }
        }
        return {
          jsonrpc: '2.0',
          id: 1,
          result: {
            resultType: 'complete',
            content: [{ type: 'text', text: '{}' }],
            structuredContent: { tool: params.name, args: params.arguments },
          },
        }
      },
      async close() {},
    }

    const invoke = async (argv) => {
      const stdout = createMemoryWriter()
      const stderr = createMemoryWriter()
      const res = await runCli(argv, { stdout, stderr, client: /** @type {any} */ (mockClient) })
      return { ...res, stdout, stderr }
    }

    try {
      // Global flags: --version, --help, bad option, bad timeout, unknown command
      assert.equal((await invoke(['--version'])).exitCode, 0)
      assert.equal((await invoke(['--help'])).exitCode, 0)
      assert.equal((await invoke(['service', '--help'])).exitCode, 0)
      assert.equal((await invoke(['--unknown-flag'])).exitCode, EXIT_CODES.VALIDATION)
      assert.equal((await invoke(['--timeout', '-5', 'service', 'status'])).exitCode, EXIT_CODES.VALIDATION)
      assert.equal((await invoke(['unknown-cmd'])).exitCode, EXIT_CODES.VALIDATION)

      // Exercise all 24 command families!
      assert.equal((await invoke(['service', 'status'])).exitCode, 0)
      assert.equal((await invoke(['service', 'stop', '--mode', 'graceful'])).exitCode, 0)
      assert.equal((await invoke(['service', 'emergency-stop', '--reason', 'test'])).exitCode, 0)
      assert.equal((await invoke(['service', 'resume', '--operator-token', 'tok'])).exitCode, 0)
      assert.equal((await invoke(['service', 'restart'])).exitCode, 0)

      assert.equal((await invoke(['profile', 'list', '--group', 'g1', '--limit', '10'])).exitCode, 0)
      assert.equal((await invoke(['profile', 'get', 'p1'])).exitCode, 0)
      assert.equal(
        (await invoke(['profile', 'create', '--name', 'Demo', '--tags', 'a,b', '--idempotency-key', 'k1']))
          .exitCode,
        0,
      )
      assert.equal((await invoke(['profile', 'update', 'p1', '--note', 'hi'])).exitCode, 0)
      assert.equal((await invoke(['profile', 'delete', 'p1'])).exitCode, 0)
      assert.equal((await invoke(['profile', 'restore', 'p1'])).exitCode, 0)
      assert.equal((await invoke(['profile', 'start', 'p1', '--headless'])).exitCode, 0)

      assert.equal((await invoke(['tab', 'open', '-p', 'p1', '--url', 'https://example.com'])).exitCode, 0)
      assert.equal((await invoke(['nav', 'goto', '-p', 'p1', 'https://example.com'])).exitCode, 0)
      assert.equal(
        (await invoke(['snapshot', '-p', 'p1', '--mode', 'a11y', '--max-depth', '10'])).exitCode,
        0,
      )
      assert.equal((await invoke(['click', '-p', 'p1', '--ref', 'e1', '--click-count', '2'])).exitCode, 0)
      assert.equal(
        (await invoke(['type', '-p', 'p1', '--ref', 'e2', '--text', 'hello', '--submit'])).exitCode,
        0,
      )
      assert.equal((await invoke(['press', '-p', 'p1', '--key', 'Enter'])).exitCode, 0)
      assert.equal(
        (await invoke(['form', 'select', '-p', 'p1', '--ref', 'e3', '--values', 'v1,v2'])).exitCode,
        0,
      )
      assert.equal((await invoke(['pointer', 'scroll-into-view', '-p', 'p1', '--ref', 'e4'])).exitCode, 0)
      assert.equal((await invoke(['dialog', 'arm', '-p', 'p1', '--accept'])).exitCode, 0)
      assert.equal((await invoke(['wait', 'sleep', '--ms', '5'])).exitCode, 0)
      assert.equal((await invoke(['extract', 'markdown', '-p', 'p1'])).exitCode, 0)
      assert.equal((await invoke(['find', '-p', 'p1', 'Login'])).exitCode, 0)

      const shotOut = join(tmp, 'shot.png')
      const shotRes = await invoke(['screenshot', '-p', 'p1', '--full-page', '--out', shotOut])
      assert.equal(shotRes.exitCode, 0)
      assert.equal(existsSync(shotOut), true)
      assert.equal(readFileSync(shotOut, 'utf8'), 'PNGDATA')

      assert.equal((await invoke(['net', 'list', '-p', 'p1', '--limit', '20'])).exitCode, 0)
      assert.equal((await invoke(['net', 'har-start', '-p', 'p1'])).exitCode, 0)
      assert.equal((await invoke(['download', 'wait', '-p', 'p1', '--pattern', '*.pdf'])).exitCode, 0)
      assert.equal((await invoke(['schedule', 'list'])).exitCode, 0)
      assert.equal((await invoke(['schedule', 'run-now', 't1'])).exitCode, 0)
      assert.equal((await invoke(['sync', 'start', '--master', 'p1', '--followers', 'p2,p3'])).exitCode, 0)
      assert.equal((await invoke(['sync', 'tile', '--profiles', 'p1,p2'])).exitCode, 0)
      assert.equal((await invoke(['kernels', 'list'])).exitCode, 0)
      assert.equal((await invoke(['kernels', 'remote'])).exitCode, 0)
      assert.equal((await invoke(['kernels', 'set-default', 'k1'])).exitCode, 0)
      assert.equal((await invoke(['kernels', 'remove', 'k1'])).exitCode, 0)
      assert.equal((await invoke(['extensions', 'list'])).exitCode, 0)
      assert.equal((await invoke(['extensions', 'bind', '-p', 'p1', '--ids', 'ext1,ext2'])).exitCode, 0)
      assert.equal((await invoke(['extensions', 'remove', 'ext1'])).exitCode, 0)

      // audit list / verify / anchor
      assert.equal((await invoke(['audit', 'list', '--limit', '10'])).exitCode, 0)
      const auditVer = await invoke(['audit', 'verify'])
      assert.equal(auditVer.exitCode, 0)
      assert.equal(auditVer.output.data.valid, true)
      assert.equal((await invoke(['audit', 'anchor'])).exitCode, 0)

      // mcp-config snippet (stdio & http) + policy + permissions + approvals + approve/deny
      const cfgStdio = await invoke(['mcp-config', 'snippet', '--transport', 'stdio'])
      assert.equal(cfgStdio.exitCode, 0)
      assert.equal(cfgStdio.output.data.config.mcpServers.spectra.command, 'node')

      const cfgHttp = await invoke(['mcp-config', 'snippet', '--transport', 'http'])
      assert.equal(cfgHttp.exitCode, 0)
      assert.equal(cfgHttp.output.data.config.mcpServers.spectra.transport, 'streamable-http')

      assert.equal((await invoke(['mcp-config', 'policy'])).exitCode, 0)
      assert.equal((await invoke(['mcp-config', 'policy', '--allow-profile-creation'])).exitCode, 0)
      assert.equal((await invoke(['mcp-config', 'permissions'])).exitCode, 0)
      assert.equal(
        (
          await invoke([
            'mcp-config',
            'permissions',
            '-p',
            'p1',
            '--enabled',
            '--capabilities',
            'read,interact',
          ])
        ).exitCode,
        0,
      )
      assert.equal((await invoke(['mcp-config', 'approvals'])).exitCode, 0)
      assert.equal((await invoke(['mcp-config', 'approve', 'appr-1', '--scope', 'session'])).exitCode, 0)
      assert.equal((await invoke(['mcp-config', 'deny', 'appr-2'])).exitCode, 0)

      // install-skill into temporary directory (install -> alreadyExists -> --force overwrite)
      const skillTarget = join(tmp, 'installed-skill')
      const inst1 = await invoke(['install-skill', '--target', skillTarget])
      assert.equal(inst1.exitCode, 0)
      assert.equal(inst1.output.data.installed, true)
      assert.equal(existsSync(join(skillTarget, 'SKILL.md')), true)

      const inst2 = await invoke(['install-skill', '--target', skillTarget])
      assert.equal(inst2.exitCode, 0)
      assert.equal(inst2.output.data.alreadyExists, true)

      const inst3 = await invoke(['install-skill', '--target', skillTarget, '--force'])
      assert.equal(inst3.exitCode, 0)
      assert.equal(inst3.output.data.installed, true)

      // Validation error in subcommand
      assert.equal((await invoke(['click', '-p', 'p1'])).exitCode, EXIT_CODES.VALIDATION)
      await assert.rejects(
        () =>
          executeCommand('service', ['invalid-sub'], {
            client: /** @type {any} */ (mockClient),
            globalOpts: { timeoutMs: 1000 },
          }),
        CliValidationError,
      )

      // Real subprocess test of packages/cli/bin.mjs (exit 0 & exit 2)
      const binPath = join(process.cwd(), 'packages', 'cli', 'bin.mjs')
      const { stdout: binVerOut } = await execFileAsync(process.execPath, [binPath, '--version'])
      assert.equal(JSON.parse(binVerOut.trim()).name, 'spectra')

      let binErrCode = 0
      try {
        await execFileAsync(process.execPath, [binPath, '--bad-flag'])
      } catch (err) {
        binErrCode = /** @type {any} */ (err).code
      }
      assert.equal(binErrCode, EXIT_CODES.VALIDATION)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
