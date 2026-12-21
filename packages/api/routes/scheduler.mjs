/**
 * Spectra v2 Scheduler API Routes:
 * - POST /v2/scheduler/cron/preview
 * - GET  /v2/scheduler/cron/preview
 * - GET  /v2/scheduler/tasks
 * - POST /v2/scheduler/tasks
 * - GET  /v2/scheduler/tasks/:id
 * - PATCH /v2/scheduler/tasks/:id
 * - DELETE /v2/scheduler/tasks/:id
 * - POST /v2/scheduler/tasks/:id/run-now
 * - GET  /v2/scheduler/runs
 * - GET  /v2/scheduler/runs/:runId
 * - GET  /v2/scheduler/runs/:runId/steps
 * - POST /v2/scheduler/runs/:runId/cancel
 * - POST /v2/scheduler/runs/:runId/replay
 */

import { ServiceUnavailableError, ValidationError } from '../../core/errors.mjs'
import { s } from '../../core/schema.mjs'
import { previewScheduleRuns } from '../../scheduler/cron.mjs'

const cronPreviewSchema = s.object(
  {
    scheduleKind: s.enum(['once', 'interval', 'cron']).optional(),
    scheduleExpr: s.string().trim().min(1).max(200),
    timezone: s.string().trim().min(1).max(100).optional(),
    count: s.integer().min(1).max(100).optional(),
    afterMs: s.any().optional(),
  },
  { strict: false },
)

const createTaskSchema = s.object(
  {
    id: s.string().trim().min(1).max(128).optional(),
    name: s.string().trim().min(1).max(120),
    description: s.string().max(1000).optional(),
    profileId: s.string().trim().min(1).max(128),
    taskKind: s.enum(['launch', 'close', 'action_pipeline', 'agent_hook', 'profile_action']).optional(),
    payload: s.record(s.any()).optional(),
    scheduleKind: s.enum(['once', 'interval', 'cron']).optional(),
    scheduleExpr: s.string().trim().min(1).max(200),
    timezone: s.string().trim().min(1).max(100).optional(),
    enabled: s.boolean().optional(),
    missedPolicy: s.enum(['skip', 'run_once', 'catch_up_bounded']).optional(),
    concurrencyPolicy: s.enum(['forbid', 'queue', 'allow']).optional(),
    idempotent: s.boolean().optional(),
    timeoutMs: s.integer().min(100).max(3_600_000).optional(),
    maxRetries: s.integer().min(0).max(20).optional(),
    retryBaseDelayMs: s.integer().min(100).max(3_600_000).optional(),
    retryBackoffFactor: s.number().min(1).max(10).optional(),
    onFailureAction: s.enum(['none', 'dlq', 'notify']).optional(),
  },
  { strict: false },
)

const updateTaskSchema = s.object(
  {
    name: s.string().trim().min(1).max(120).optional(),
    description: s.string().max(1000).optional(),
    taskKind: s.enum(['launch', 'close', 'action_pipeline', 'agent_hook', 'profile_action']).optional(),
    payload: s.record(s.any()).optional(),
    scheduleKind: s.enum(['once', 'interval', 'cron']).optional(),
    scheduleExpr: s.string().trim().min(1).max(200).optional(),
    timezone: s.string().trim().min(1).max(100).optional(),
    enabled: s.boolean().optional(),
    missedPolicy: s.enum(['skip', 'run_once', 'catch_up_bounded']).optional(),
    concurrencyPolicy: s.enum(['forbid', 'queue', 'allow']).optional(),
    idempotent: s.boolean().optional(),
    timeoutMs: s.integer().min(100).max(3_600_000).optional(),
    maxRetries: s.integer().min(0).max(20).optional(),
    retryBaseDelayMs: s.integer().min(100).max(3_600_000).optional(),
    retryBackoffFactor: s.number().min(1).max(10).optional(),
    onFailureAction: s.enum(['none', 'dlq', 'notify']).optional(),
  },
  { strict: false },
)

const runNowSchema = s.object(
  {
    force: s.boolean().optional(),
  },
  { strict: false },
)

function parseBoolParam(raw) {
  if (raw === null || raw === undefined || raw === '') return undefined
  const lowered = String(raw).trim().toLowerCase()
  if (lowered === 'true' || lowered === '1') return true
  if (lowered === 'false' || lowered === '0') return false
  return undefined
}

function parseIntParam(raw, fallback, { min = 0, max = 1000 } = {}) {
  if (raw === null || raw === undefined || raw === '') return fallback
  const n = Number(raw)
  if (!Number.isInteger(n)) {
    throw new ValidationError(`Invalid integer query parameter: ${raw}`)
  }
  return Math.max(min, Math.min(max, n))
}

/**
 * 解析调度引擎实例。
 * @param {any} ctx
 */
function requireSchedulerEngine(ctx) {
  if (ctx.schedulerEngine) return ctx.schedulerEngine
  throw new ServiceUnavailableError('Scheduler engine is not configured', {
    retryable: false,
    details: { reasonCode: 'SCHEDULER_ENGINE_UNAVAILABLE' },
  })
}

/**
 * 注册调度器 v2 API 路由。
 * @param {any} router
 * @param {any} ctx
 */
export function registerSchedulerRoutes(router, ctx) {
  router.post(
    '/v2/scheduler/cron/preview',
    {
      scope: 'read',
      isWrite: false,
      allowDuringEmergencyStop: true,
      bodySchema: cronPreviewSchema,
    },
    async (reqCtx) => {
      const body = reqCtx.body ?? {}
      const scheduleKind = body.scheduleKind ?? 'cron'
      const timezone = body.timezone ?? 'Etc/UTC'
      const count = body.count ?? 5
      const runs = previewScheduleRuns({
        scheduleKind,
        scheduleExpr: body.scheduleExpr,
        timezone,
        count,
        afterMs: body.afterMs,
      })
      return {
        scheduleKind,
        scheduleExpr: body.scheduleExpr,
        timezone,
        count: runs.length,
        runs,
      }
    },
  )

  router.get(
    '/v2/scheduler/cron/preview',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const scheduleKind = /** @type {'once' | 'interval' | 'cron'} */ (
        reqCtx.query.get('scheduleKind') ?? 'cron'
      )
      const scheduleExpr = reqCtx.query.get('scheduleExpr') ?? reqCtx.query.get('expr') ?? ''
      if (!scheduleExpr.trim()) {
        throw new ValidationError('Missing required query parameter: scheduleExpr')
      }
      const timezone = reqCtx.query.get('timezone') ?? 'Etc/UTC'
      const count = parseIntParam(reqCtx.query.get('count'), 5, { min: 1, max: 100 })
      const rawAfter = reqCtx.query.get('afterMs') ?? undefined
      const afterMs =
        rawAfter !== undefined ? (/^\d+$/.test(rawAfter) ? Number(rawAfter) : rawAfter) : undefined

      const runs = previewScheduleRuns({
        scheduleKind,
        scheduleExpr,
        timezone,
        count,
        afterMs,
      })
      return {
        scheduleKind,
        scheduleExpr,
        timezone,
        count: runs.length,
        runs,
      }
    },
  )

  router.get(
    '/v2/scheduler/tasks',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const profileId = reqCtx.query.get('profileId') ?? null
      const enabled = parseBoolParam(reqCtx.query.get('enabled'))
      const items = await engine.listTasks({ profileId, enabled })
      return {
        items,
        total: items.length,
      }
    },
  )

  router.post(
    '/v2/scheduler/tasks',
    {
      scope: 'write',
      isWrite: true,
      idempotent: true,
      bodySchema: createTaskSchema,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const created = await engine.createTask(reqCtx.body)

      ctx.recordAudit?.({
        category: 'scheduler',
        action: 'scheduler.api_task_create',
        resourceType: 'scheduled_task',
        resourceId: created?.id ?? null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: {
          profileId: created?.profileId ?? null,
          taskKind: created?.taskKind ?? null,
          scheduleKind: created?.scheduleKind ?? null,
        },
      })

      reqCtx.setStatus(201)
      return created
    },
  )

  router.get(
    '/v2/scheduler/tasks/:id',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      return engine.getTask(reqCtx.params.id)
    },
  )

  router.patch(
    '/v2/scheduler/tasks/:id',
    {
      scope: 'write',
      isWrite: true,
      bodySchema: updateTaskSchema,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const updated = await engine.updateTask(reqCtx.params.id, reqCtx.body)

      ctx.recordAudit?.({
        category: 'scheduler',
        action: 'scheduler.api_task_update',
        resourceType: 'scheduled_task',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: { fields: Object.keys(reqCtx.body ?? {}) },
      })

      return updated
    },
  )

  router.delete(
    '/v2/scheduler/tasks/:id',
    {
      scope: 'write',
      isWrite: true,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const removed = await engine.removeTask(reqCtx.params.id)

      ctx.recordAudit?.({
        category: 'scheduler',
        action: 'scheduler.api_task_remove',
        resourceType: 'scheduled_task',
        resourceId: reqCtx.params.id,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
      })

      return removed
    },
  )

  router.post(
    '/v2/scheduler/tasks/:id/run-now',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
      bodySchema: runNowSchema,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const force = Boolean(reqCtx.body?.force)
      const run = await engine.runNow(reqCtx.params.id, {
        force,
        actorId: reqCtx.auth?.principalId ?? 'api',
      })

      ctx.recordAudit?.({
        category: 'scheduler',
        action: force ? 'scheduler.api_run_now_forced' : 'scheduler.api_run_now',
        resourceType: 'task_run',
        resourceId: run?.id ?? null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: { taskId: reqCtx.params.id, force },
      })

      reqCtx.setStatus(202)
      return run
    },
  )

  router.get(
    '/v2/scheduler/runs',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const taskId = reqCtx.query.get('taskId') ?? null
      const profileId = reqCtx.query.get('profileId') ?? null
      const state = reqCtx.query.get('state') ?? null
      const limit = parseIntParam(reqCtx.query.get('limit'), 100, { min: 1, max: 1000 })
      const offset = parseIntParam(reqCtx.query.get('offset'), 0, { min: 0, max: 100_000 })
      const items = await engine.listRuns({ taskId, profileId, state, limit, offset })
      return {
        items,
        total: items.length,
        limit,
        offset,
      }
    },
  )

  router.get(
    '/v2/scheduler/runs/:runId',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      return engine.getRun(reqCtx.params.runId)
    },
  )

  router.get(
    '/v2/scheduler/runs/:runId/steps',
    {
      scope: 'read',
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const runId = reqCtx.params.runId
      // 先校验 run 存在，否则返回 404 NOT_FOUND
      await engine.getRun(runId)
      const items = await engine.listStepLogs(runId)
      return {
        runId,
        items,
        total: items.length,
      }
    },
  )

  router.post(
    '/v2/scheduler/runs/:runId/cancel',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const runId = reqCtx.params.runId
      const cancelled = await engine.cancelRun(runId)

      ctx.recordAudit?.({
        category: 'scheduler',
        action: 'scheduler.api_run_cancel',
        resourceType: 'task_run',
        resourceId: runId,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
      })

      return cancelled
    },
  )

  router.post(
    '/v2/scheduler/runs/:runId/replay',
    {
      scope: 'write',
      isWrite: true,
      allowEmptyBody: true,
    },
    async (reqCtx) => {
      const engine = requireSchedulerEngine(ctx)
      const runId = reqCtx.params.runId
      const replayed = await engine.replayRun(runId)

      ctx.recordAudit?.({
        category: 'scheduler',
        action: 'scheduler.api_run_replay',
        resourceType: 'task_run',
        resourceId: replayed?.id ?? null,
        actor: reqCtx.auth?.principalId ?? 'system',
        outcome: 'ok',
        details: { sourceRunId: runId },
      })

      reqCtx.setStatus(201)
      return replayed
    },
  )
}
