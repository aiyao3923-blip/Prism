/**
 * Spectra v2 分布式租约持久化调度引擎（SchedulerEngine）。
 * - 严格基于 SQLite scheduled_tasks / task_runs / task_step_logs 与 fencing_token 围栏防脑裂脏写
 * - tick() 防重入，按序执行：扫描到期任务 -> 唤醒到期 retry_wait -> 回收过期崩溃租约 -> 原子认领并发执行
 * - 根治致命 Bug：失败任务转入 retry_wait 后在 finally 立即释放内存并发槽位，绝不阻塞其他正常任务
 * - 修复 N18：runNow 默认拒绝禁用任务（抛 ConflictError），仅 force: true 显式放行并记审计
 * - 执行期心跳续租（失权立即 abort 防脑裂）+ timeout_ms 超时中止 + shutdown 排空
 */

import { randomUUID } from 'node:crypto'
import { ConflictError, ForbiddenError, ValidationError } from '../core/errors.mjs'
import { safeErrorText } from '../core/redaction.mjs'
import { computeNextRunAt, isValidTimezone, parseCronExpression } from './cron.mjs'

const VALID_TASK_KINDS = new Set(['launch', 'close', 'action_pipeline', 'agent_hook', 'profile_action'])
const VALID_MISSED_POLICIES = new Set(['skip', 'run_once', 'catch_up_bounded'])
const VALID_CONCURRENCY_POLICIES = new Set(['forbid', 'queue', 'allow'])
const TERMINAL_RUN_STATES = new Set(['succeeded', 'failed', 'cancelled', 'dlq'])
const REPLAYABLE_RUN_STATES = new Set(['failed', 'dlq', 'cancelled'])

const DEFAULT_MAX_CONCURRENT = 2
const DEFAULT_POLL_INTERVAL_MS = 5_000
const DEFAULT_LEASE_MS = 45_000
const DEFAULT_HEARTBEAT_INTERVAL_MS = 15_000
const DEFAULT_MAX_RETRY_DELAY_MS = 300_000
const DEFAULT_RETRY_JITTER_RATIO = 0.2
const DEFAULT_CATCH_UP_MAX_RUNS = 5
const DEFAULT_MISSED_SKIP_GRACE_MS = 5 * 60_000

/**
 * 判断错误是否为明确不可重试错误（如安全禁止或显式 retryable: false）。
 * @param {unknown} err
 * @returns {boolean}
 */
function isRetryableError(err) {
  if (err instanceof ForbiddenError) return false
  if (err && typeof err === 'object' && 'retryable' in err) {
    if (/** @type {{ retryable?: unknown }} */ (err).retryable === false) {
      return false
    }
  }
  return true
}

/**
 * 提取结构化错误码。
 * @param {unknown} err
 * @returns {string}
 */
function extractErrorCode(err) {
  if (err && typeof err === 'object') {
    const code = /** @type {{ code?: unknown }} */ (err).code
    if (typeof code === 'string' && code.trim()) return code.trim()
    const name = /** @type {{ name?: unknown }} */ (err).name
    if (typeof name === 'string' && name.trim()) return name.trim()
  }
  return 'TASK_EXECUTION_FAILED'
}

/**
 * 创建 Spectra v2 调度引擎。
 * @param {{
 *   schedulerRepo: Record<string, any>,
 *   workflowRunner: { execute: Function },
 *   audit?: { record?: Function, append?: Function } | null,
 *   eventBus?: { emit?: Function } | null,
 *   instanceId?: string,
 *   maxConcurrent?: number,
 *   pollIntervalMs?: number,
 *   leaseMs?: number,
 *   heartbeatIntervalMs?: number,
 *   maxRetryDelayMs?: number,
 *   retryJitterRatio?: number,
 *   catchUpMaxRuns?: number,
 *   missedSkipGraceMs?: number,
 *   now?: () => number | Date,
 *   random?: () => number,
 * }} deps
 */
export function createSchedulerEngine({
  schedulerRepo,
  workflowRunner,
  audit = null,
  eventBus = null,
  instanceId = randomUUID(),
  maxConcurrent = DEFAULT_MAX_CONCURRENT,
  pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
  leaseMs = DEFAULT_LEASE_MS,
  heartbeatIntervalMs = DEFAULT_HEARTBEAT_INTERVAL_MS,
  maxRetryDelayMs = DEFAULT_MAX_RETRY_DELAY_MS,
  retryJitterRatio = DEFAULT_RETRY_JITTER_RATIO,
  catchUpMaxRuns = DEFAULT_CATCH_UP_MAX_RUNS,
  missedSkipGraceMs = DEFAULT_MISSED_SKIP_GRACE_MS,
  now = () => Date.now(),
  random = Math.random,
}) {
  if (!schedulerRepo) {
    throw new ValidationError('createSchedulerEngine 需要 schedulerRepo')
  }
  if (!workflowRunner || typeof workflowRunner.execute !== 'function') {
    throw new ValidationError('createSchedulerEngine 需要包含 execute 方法的 workflowRunner')
  }

  const safeMaxConcurrent = Math.max(1, Math.min(32, Math.floor(Number(maxConcurrent) || 2)))
  const safePollIntervalMs = Math.max(50, Math.floor(Number(pollIntervalMs) || DEFAULT_POLL_INTERVAL_MS))
  const safeLeaseMs = Math.max(1_000, Math.floor(Number(leaseMs) || DEFAULT_LEASE_MS))
  const safeHeartbeatMs = Math.max(
    100,
    Math.min(
      Math.floor(safeLeaseMs / 2),
      Math.floor(Number(heartbeatIntervalMs) || DEFAULT_HEARTBEAT_INTERVAL_MS),
    ),
  )
  const safeMaxRetryDelayMs = Math.max(100, Math.floor(Number(maxRetryDelayMs) || DEFAULT_MAX_RETRY_DELAY_MS))
  const safeJitterRatio = Math.max(0, Math.min(0.5, Number(retryJitterRatio) || 0))
  const safeCatchUpMax = Math.max(1, Math.min(50, Math.floor(Number(catchUpMaxRuns) || 5)))
  const safeSkipGraceMs = Math.max(0, Math.floor(Number(missedSkipGraceMs) || DEFAULT_MISSED_SKIP_GRACE_MS))

  let started = false
  let shuttingDown = false
  /** @type {ReturnType<typeof setInterval> | null} */
  let pollTimer = null
  /** @type {Promise<any> | null} */
  let tickPromise = null
  let globalAbortController = new AbortController()

  /** @type {Map<string, { run: Record<string, any>, task: Record<string, any>, abortController: AbortController, promise: Promise<void> }>} */
  const inFlightRuns = new Map()
  /** @type {Set<string>} */
  const cancelledRunIds = new Set()

  function getNowMs() {
    const value = now()
    if (value instanceof Date) return value.getTime()
    return Number(value)
  }

  function getNowIso() {
    return new Date(getNowMs()).toISOString()
  }

  /**
   * 写入审计事件（兼容 audit.record 与 audit.append）。
   * @param {{ action: string, resourceType?: string, resourceId?: string, outcome?: string, detail?: Record<string, unknown>, actorId?: string }} event
   */
  function recordAudit(event) {
    try {
      const fn = audit?.record ?? audit?.append
      if (typeof fn !== 'function') return
      fn({
        category: 'scheduler',
        action: event.action,
        actorType: 'system',
        actorId: event.actorId ?? instanceId,
        resourceType: event.resourceType ?? 'scheduled_task',
        resourceId: event.resourceId ?? '',
        outcome: event.outcome ?? 'success',
        detail: event.detail ?? {},
      })
    } catch {
      // 审计写入失败不阻断调度核心流
    }
  }

  /**
   * 推送 SSE 轻量事件。
   * @param {string} topic
   * @param {Record<string, unknown>} data
   */
  function emitEvent(topic, data) {
    try {
      eventBus?.emit?.(topic, data)
    } catch {
      // ignore
    }
  }

  /**
   * 校验并规范化任务调度配置，返回计算后的 nextRunAt。
   * @param {Record<string, any>} config
   * @param {number} afterMs
   */
  function validateAndComputeNextRun(config, afterMs) {
    const taskKind = String(config.taskKind ?? 'launch').trim()
    if (!VALID_TASK_KINDS.has(taskKind)) {
      throw new ValidationError(`不支持的 taskKind: "${taskKind}"`)
    }

    const missedPolicy = String(config.missedPolicy ?? 'skip').trim()
    if (!VALID_MISSED_POLICIES.has(missedPolicy)) {
      throw new ValidationError(`不支持的 missedPolicy: "${missedPolicy}"`)
    }

    const concurrencyPolicy = String(config.concurrencyPolicy ?? 'forbid').trim()
    if (!VALID_CONCURRENCY_POLICIES.has(concurrencyPolicy)) {
      throw new ValidationError(`不支持的 concurrencyPolicy: "${concurrencyPolicy}"`)
    }

    const timezone = String(config.timezone ?? 'Etc/UTC').trim() || 'Etc/UTC'
    if (!isValidTimezone(timezone)) {
      throw new ValidationError(`无效的 IANA 时区: "${timezone}"`)
    }

    const scheduleKind = String(config.scheduleKind ?? 'cron').trim()
    const scheduleExpr = String(config.scheduleExpr ?? '').trim()
    if (scheduleKind === 'cron') {
      parseCronExpression(scheduleExpr)
    }

    const enabled = config.enabled !== false
    const nextRunAt = computeNextRunAt({
      scheduleKind: /** @type {'once' | 'interval' | 'cron'} */ (scheduleKind),
      scheduleExpr,
      timezone,
      afterMs,
    })

    return {
      taskKind,
      missedPolicy,
      concurrencyPolicy,
      timezone,
      scheduleKind,
      scheduleExpr,
      nextRunAt: enabled ? nextRunAt : null,
    }
  }

  /**
   * 检查任务是否存在未终结的活跃运行记录（queued / running / retry_wait）。
   * @param {string} taskId
   * @returns {boolean}
   */
  function hasActiveRunForTask(taskId) {
    const runs = schedulerRepo.listRuns({ taskId, limit: 50 })
    return runs.some((r) => !TERMINAL_RUN_STATES.has(r.state))
  }

  /**
   * 检查当前内存执行池中是否已有同一 taskId 在运行。
   * @param {string} taskId
   * @returns {boolean}
   */
  function isTaskCurrentlyInFlight(taskId) {
    for (const entry of inFlightRuns.values()) {
      if (entry.task.id === taskId) return true
    }
    return false
  }

  /**
   * 收集任务在 `[task.nextRunAt, currentMs]` 期间所有到期（及离线错过）的计划时刻，并计算推进后的下一时刻。
   * @param {Record<string, any>} task
   * @param {number} currentMs
   * @returns {{ dueTimes: string[], nextRunAt: string | null }}
   */
  function computeDueOccurrences(task, currentMs) {
    const firstIso = task.nextRunAt
    const firstMs = Date.parse(firstIso)
    if (!Number.isFinite(firstMs) || firstMs > currentMs) {
      return { dueTimes: [], nextRunAt: task.nextRunAt }
    }

    if (task.scheduleKind === 'once') {
      return { dueTimes: [new Date(firstMs).toISOString()], nextRunAt: null }
    }

    const dueTimes = [new Date(firstMs).toISOString()]
    let cursorMs = firstMs
    const maxCollect = Math.max(safeCatchUpMax + 1, 256)

    for (let i = 0; i < maxCollect; i += 1) {
      const candidateIso = computeNextRunAt({
        scheduleKind: task.scheduleKind,
        scheduleExpr: task.scheduleExpr,
        timezone: task.timezone,
        afterMs: cursorMs,
      })
      if (!candidateIso) {
        return { dueTimes, nextRunAt: null }
      }
      const candidateMs = Date.parse(candidateIso)
      if (candidateMs > currentMs) {
        return { dueTimes, nextRunAt: candidateIso }
      }
      dueTimes.push(candidateIso)
      cursorMs = candidateMs
    }

    // 若离线时间极长超过采样上限，直接基于 currentMs 求解严格晚于现在的下一时刻
    const nextAfterNow = computeNextRunAt({
      scheduleKind: task.scheduleKind,
      scheduleExpr: task.scheduleExpr,
      timezone: task.timezone,
      afterMs: currentMs,
    })
    return { dueTimes, nextRunAt: nextAfterNow }
  }

  /**
   * Step 1：扫描到期任务，按 missed_policy 与 concurrency_policy 创建 queued Run 并推进 next_run_at。
   * @param {number} currentMs
   * @param {string} currentIso
   */
  function processDueTasks(currentMs, currentIso) {
    const dueTasks = schedulerRepo.findDueTasks(currentIso)
    let createdCount = 0
    let skippedCount = 0

    for (const task of dueTasks) {
      const { dueTimes, nextRunAt } = computeDueOccurrences(task, currentMs)
      if (dueTimes.length === 0) continue

      const oldestDueMs = Date.parse(dueTimes[0])
      /** @type {string[]} */
      let scheduledTimesToEnqueue = []

      if (task.missedPolicy === 'skip') {
        const latestDueIso = dueTimes[dueTimes.length - 1]
        const latestDueMs = Date.parse(latestDueIso)
        if (currentMs - latestDueMs > safeSkipGraceMs) {
          // 离线错过且超过宽限期：跳过本次触发
          skippedCount += 1
          schedulerRepo.updateTask(task.id, {
            nextRunAt,
            enabled: task.scheduleKind === 'once' ? false : task.enabled,
            lastOutcome: 'skipped',
          })
          recordAudit({
            action: 'scheduler.task_skipped',
            resourceId: task.id,
            outcome: 'skipped',
            detail: { reason: 'missed_policy_skip', missedCount: dueTimes.length, oldestDueMs },
          })
          emitEvent('scheduler.task_skipped', {
            taskId: task.id,
            profileId: task.profileId,
            missedCount: dueTimes.length,
          })
          continue
        }
        scheduledTimesToEnqueue = [latestDueIso]
      } else if (task.missedPolicy === 'run_once') {
        scheduledTimesToEnqueue = [dueTimes[dueTimes.length - 1]]
      } else {
        // catch_up_bounded：有界补跑最近 safeCatchUpMax 次
        scheduledTimesToEnqueue = dueTimes.slice(-safeCatchUpMax)
      }

      // 先推进 next_run_at，避免任何异常导致同一时刻被重复调度
      schedulerRepo.updateTask(task.id, {
        nextRunAt,
        enabled: task.scheduleKind === 'once' ? false : task.enabled,
      })

      for (const scheduledAt of scheduledTimesToEnqueue) {
        if (task.concurrencyPolicy === 'forbid' && hasActiveRunForTask(task.id)) {
          skippedCount += 1
          recordAudit({
            action: 'scheduler.concurrency_skipped',
            resourceId: task.id,
            outcome: 'skipped',
            detail: { concurrencyPolicy: 'forbid', scheduledAt },
          })
          emitEvent('scheduler.concurrency_skipped', {
            taskId: task.id,
            profileId: task.profileId,
            scheduledAt,
          })
          continue
        }

        const run = schedulerRepo.createRun({
          taskId: task.id,
          profileId: task.profileId,
          triggerKind: 'scheduled',
          scheduledAt,
          maxAttempts: Math.max(1, Number(task.maxRetries || 0) + 1),
          context: {},
        })
        createdCount += 1
        emitEvent('scheduler.run_queued', {
          runId: run.id,
          taskId: task.id,
          profileId: task.profileId,
          scheduledAt,
        })
      }
    }

    return { dueTaskCount: dueTasks.length, createdCount, skippedCount }
  }

  /**
   * Step 2：唤醒已到期的 retry_wait 运行记录。
   * @param {number} currentMs
   * @param {string} currentIso
   */
  function wakeDueRetryRuns(currentMs, currentIso) {
    if (typeof schedulerRepo.wakeRetryWaitRuns === 'function') {
      const woken = schedulerRepo.wakeRetryWaitRuns({ nowIso: currentIso })
      return Array.isArray(woken) ? woken.length : 0
    }

    const waiting = schedulerRepo.listRuns({ state: 'retry_wait', limit: 200 })
    let wokenCount = 0
    for (const run of waiting) {
      if (!run.nextAttemptAt || Date.parse(run.nextAttemptAt) <= currentMs) {
        try {
          schedulerRepo.updateRunWithFencing(run.id, {
            fencingToken: run.fencingToken,
            state: 'queued',
            nextAttemptAt: null,
            nowIso: currentIso,
          })
          wokenCount += 1
        } catch {
          // 已被其他竞争者处理
        }
      }
    }
    return wokenCount
  }

  /**
   * Step 3：回收已过期的崩溃租约（幂等且未耗尽重试 -> queued；否则 -> dlq）。
   * @param {number} currentMs
   * @param {string} currentIso
   */
  function reclaimStaleLeases(currentMs, currentIso) {
    let requeued = []
    let dlq = []

    if (typeof schedulerRepo.reclaimExpiredLeases === 'function') {
      const res = schedulerRepo.reclaimExpiredLeases({ nowIso: currentIso })
      requeued = Array.isArray(res?.requeued) ? res.requeued : []
      dlq = Array.isArray(res?.dlq) ? res.dlq : []
    } else {
      const running = schedulerRepo.listRuns({ state: 'running', limit: 200 })
      for (const run of running) {
        if (!run.leaseExpiresAt || Date.parse(run.leaseExpiresAt) > currentMs) continue
        let task = null
        try {
          task = schedulerRepo.getTask(run.taskId)
        } catch {
          task = null
        }
        const canRetry = Boolean(task?.idempotent) && run.attempt < run.maxAttempts
        try {
          const updated = schedulerRepo.updateRunWithFencing(run.id, {
            fencingToken: run.fencingToken,
            state: canRetry ? 'queued' : 'dlq',
            nextAttemptAt: null,
            errorCode: canRetry ? 'LEASE_EXPIRED' : 'LEASE_EXPIRED_DLQ',
            errorMessage: canRetry
              ? 'Worker lease expired; requeued for idempotent retry'
              : 'Worker lease expired; moved to DLQ',
            finishedAt: canRetry ? null : currentIso,
            clearLease: true,
            nowIso: currentIso,
          })
          if (canRetry) requeued.push(updated)
          else dlq.push(updated)
        } catch {
          // 围栏冲突则跳过
        }
      }
    }

    for (const run of requeued) {
      recordAudit({
        action: 'scheduler.lease_reclaimed',
        resourceType: 'task_run',
        resourceId: run.id,
        outcome: 'success',
        detail: { taskId: run.taskId, attempt: run.attempt, nextState: 'queued' },
      })
      emitEvent('scheduler.lease_reclaimed', {
        runId: run.id,
        taskId: run.taskId,
        nextState: 'queued',
      })
    }

    for (const run of dlq) {
      recordAudit({
        action: 'scheduler.run_dlq',
        resourceType: 'task_run',
        resourceId: run.id,
        outcome: 'failure',
        detail: { taskId: run.taskId, attempt: run.attempt, reason: run.errorCode },
      })
      emitEvent('scheduler.run_dlq', {
        runId: run.id,
        taskId: run.taskId,
        errorCode: run.errorCode,
      })
    }

    return { requeuedCount: requeued.length, dlqCount: dlq.length }
  }

  /**
   * 异步执行已认领的单个 Run（带心跳续租、超时中止、退避释放槽位与围栏写回）。
   * @param {Record<string, any>} claimedRun
   * @param {Record<string, any>} task
   */
  function dispatchRun(claimedRun, task) {
    const abortController = new AbortController()
    const onGlobalAbort = () => abortController.abort(globalAbortController.signal.reason)
    if (globalAbortController.signal.aborted) {
      abortController.abort(globalAbortController.signal.reason)
    } else {
      globalAbortController.signal.addEventListener('abort', onGlobalAbort, { once: true })
    }

    const timeoutMs = Math.max(100, Number(task.timeoutMs) || 60_000)
    const timeoutTimer = setTimeout(() => {
      const err = new Error(`任务执行超时 (${timeoutMs}ms)`)
      err.name = 'TimeoutError'
      abortController.abort(err)
    }, timeoutMs)
    timeoutTimer.unref?.()

    let leaseLost = false
    const heartbeatTimer = setInterval(() => {
      if (abortController.signal.aborted) return
      try {
        const hb = schedulerRepo.heartbeatRun(claimedRun.id, {
          leaseOwner: instanceId,
          fencingToken: claimedRun.fencingToken,
          leaseDurationMs: safeLeaseMs,
          nowIso: getNowIso(),
        })
        if (!hb?.ok) {
          leaseLost = true
          const err = new Error('Lease heartbeat lost (stale fencing token)')
          err.name = 'LeaseLostError'
          abortController.abort(err)
        }
      } catch {
        leaseLost = true
        abortController.abort(new Error('Lease heartbeat error'))
      }
    }, safeHeartbeatMs)
    heartbeatTimer.unref?.()

    emitEvent('scheduler.run_started', {
      runId: claimedRun.id,
      taskId: task.id,
      profileId: claimedRun.profileId,
      attempt: claimedRun.attempt,
      fencingToken: claimedRun.fencingToken,
    })

    const promise = (async () => {
      try {
        const result = await workflowRunner.execute({
          task,
          run: claimedRun,
          signal: abortController.signal,
          appendStepLog: (entry) => schedulerRepo.appendStepLog(entry),
          onStepProgress: (nextStepIdx) => {
            schedulerRepo.updateRunWithFencing(claimedRun.id, {
              fencingToken: claimedRun.fencingToken,
              currentStepIdx: nextStepIdx,
              nowIso: getNowIso(),
            })
          },
        })

        const finishedIso = getNowIso()
        schedulerRepo.updateRunWithFencing(claimedRun.id, {
          fencingToken: claimedRun.fencingToken,
          state: 'succeeded',
          result: result ?? { ok: true },
          finishedAt: finishedIso,
          clearLease: true,
          nowIso: finishedIso,
        })

        try {
          schedulerRepo.updateTask(task.id, {
            lastRunId: claimedRun.id,
            lastRunAt: finishedIso,
            lastOutcome: 'succeeded',
          })
        } catch {
          // 任务可能在执行期被删除
        }

        recordAudit({
          action: 'scheduler.run_succeeded',
          resourceType: 'task_run',
          resourceId: claimedRun.id,
          outcome: 'success',
          detail: { taskId: task.id, profileId: claimedRun.profileId, attempt: claimedRun.attempt },
        })
        emitEvent('scheduler.run_succeeded', {
          runId: claimedRun.id,
          taskId: task.id,
          profileId: claimedRun.profileId,
          attempt: claimedRun.attempt,
        })
      } catch (err) {
        const failIso = getNowIso()
        const errorCode = extractErrorCode(err)
        const errorMessage = safeErrorText(err)

        // 若因租约失权中止，禁止再写回数据库（且 fencing_token 也会拦截）
        if (leaseLost) {
          recordAudit({
            action: 'scheduler.lease_lost',
            resourceType: 'task_run',
            resourceId: claimedRun.id,
            outcome: 'failure',
            detail: { taskId: task.id, fencingToken: claimedRun.fencingToken },
          })
          return
        }

        if (cancelledRunIds.has(claimedRun.id)) {
          try {
            schedulerRepo.updateRunWithFencing(claimedRun.id, {
              fencingToken: claimedRun.fencingToken,
              state: 'cancelled',
              errorCode: 'CANCELLED',
              errorMessage: 'Run cancelled',
              finishedAt: failIso,
              clearLease: true,
              nowIso: failIso,
            })
          } catch {
            // cancelRun 可能已完成状态写回
          }
          return
        }

        const canRetry = !shuttingDown && claimedRun.attempt < claimedRun.maxAttempts && isRetryableError(err)

        if (canRetry) {
          // 致命 Bug 根治：仅写回 retry_wait 与退避时间，不占用内存并发槽位！
          const base = Math.max(100, Number(task.retryBaseDelayMs) || 5_000)
          const factor = Math.max(1, Number(task.retryBackoffFactor) || 2.0)
          const rawDelay = Math.min(safeMaxRetryDelayMs, base * factor ** Math.max(0, claimedRun.attempt - 1))
          const jitterMultiplier = 1 + (random() * 2 - 1) * safeJitterRatio
          const delayMs = Math.max(0, Math.round(rawDelay * jitterMultiplier))
          const nextAttemptAt = new Date(getNowMs() + delayMs).toISOString()

          try {
            schedulerRepo.updateRunWithFencing(claimedRun.id, {
              fencingToken: claimedRun.fencingToken,
              state: 'retry_wait',
              nextAttemptAt,
              errorCode,
              errorMessage,
              clearLease: true,
              nowIso: failIso,
            })
          } catch {
            // 忽略围栏冲突
          }

          recordAudit({
            action: 'scheduler.run_retry_wait',
            resourceType: 'task_run',
            resourceId: claimedRun.id,
            outcome: 'failure',
            detail: {
              taskId: task.id,
              attempt: claimedRun.attempt,
              maxAttempts: claimedRun.maxAttempts,
              nextAttemptAt,
              delayMs,
              errorCode,
            },
          })
          emitEvent('scheduler.run_retry_wait', {
            runId: claimedRun.id,
            taskId: task.id,
            attempt: claimedRun.attempt,
            nextAttemptAt,
            errorCode,
          })
        } else {
          const terminalState = task.onFailureAction === 'dlq' ? 'dlq' : 'failed'
          try {
            schedulerRepo.updateRunWithFencing(claimedRun.id, {
              fencingToken: claimedRun.fencingToken,
              state: terminalState,
              errorCode,
              errorMessage,
              finishedAt: failIso,
              clearLease: true,
              nowIso: failIso,
            })
          } catch {
            // 忽略围栏冲突
          }

          try {
            schedulerRepo.updateTask(task.id, {
              lastRunId: claimedRun.id,
              lastRunAt: failIso,
              lastOutcome: terminalState,
            })
          } catch {
            // ignore
          }

          recordAudit({
            action: terminalState === 'dlq' ? 'scheduler.run_dlq' : 'scheduler.run_failed',
            resourceType: 'task_run',
            resourceId: claimedRun.id,
            outcome: 'failure',
            detail: {
              taskId: task.id,
              profileId: claimedRun.profileId,
              attempt: claimedRun.attempt,
              errorCode,
              errorMessage,
            },
          })
          emitEvent(terminalState === 'dlq' ? 'scheduler.run_dlq' : 'scheduler.run_failed', {
            runId: claimedRun.id,
            taskId: task.id,
            profileId: claimedRun.profileId,
            attempt: claimedRun.attempt,
            errorCode,
          })
        }
      } finally {
        clearInterval(heartbeatTimer)
        clearTimeout(timeoutTimer)
        globalAbortController.signal.removeEventListener('abort', onGlobalAbort)
        cancelledRunIds.delete(claimedRun.id)
        // 立即释放并发槽位（即使进入 retry_wait，也绝不占着槽位阻塞第 3 个正常任务！）
        inFlightRuns.delete(claimedRun.id)
        if (started && !shuttingDown && inFlightRuns.size < safeMaxConcurrent) {
          queueMicrotask(() => {
            void tick().catch(() => undefined)
          })
        }
      }
    })()

    inFlightRuns.set(claimedRun.id, {
      run: claimedRun,
      task,
      abortController,
      promise,
    })

    return promise
  }

  /**
   * 调度主循环单步（严格防重入）：
   * 1) 扫描到期任务并按策略入队
   * 2) 唤醒到期 retry_wait
   * 3) 回收过期崩溃租约
   * 4) 在 maxConcurrent 槽位内原子认领并异步派发
   */
  async function tick() {
    if (shuttingDown) {
      return { skipped: true, reason: 'shutting_down' }
    }
    if (tickPromise) {
      return tickPromise
    }

    const runTick = (async () => {
      const currentMs = getNowMs()
      const currentIso = new Date(currentMs).toISOString()

      const dueSummary = processDueTasks(currentMs, currentIso)
      const wokenCount = wakeDueRetryRuns(currentMs, currentIso)
      const leaseSummary = reclaimStaleLeases(currentMs, currentIso)

      let claimedCount = 0
      const deferredInThisTick = new Set()

      while (!shuttingDown && inFlightRuns.size < safeMaxConcurrent) {
        const claimed = schedulerRepo.claimNextRun({
          leaseOwner: instanceId,
          leaseDurationMs: safeLeaseMs,
          nowIso: currentIso,
        })
        if (!claimed) break

        let task
        try {
          task = schedulerRepo.getTask(claimed.taskId)
        } catch {
          // 所属任务已被删，直接标记取消释放租约
          try {
            schedulerRepo.updateRunWithFencing(claimed.id, {
              fencingToken: claimed.fencingToken,
              state: 'cancelled',
              errorCode: 'TASK_DELETED',
              errorMessage: 'Parent scheduled task no longer exists',
              finishedAt: currentIso,
              clearLease: true,
              nowIso: currentIso,
            })
          } catch {
            // ignore
          }
          continue
        }

        // 若任务 concurrencyPolicy 为 queue/forbid 且同一任务已有运行中的实例，释放租约稍后再认领
        if (task.concurrencyPolicy !== 'allow' && isTaskCurrentlyInFlight(task.id)) {
          const deferAt = new Date(currentMs + Math.min(1_000, safePollIntervalMs)).toISOString()
          try {
            schedulerRepo.releaseLease(claimed.id, {
              leaseOwner: instanceId,
              fencingToken: claimed.fencingToken,
              nextState: 'queued',
              nextAttemptAt: deferAt,
              nowIso: currentIso,
            })
          } catch {
            // ignore
          }
          if (deferredInThisTick.has(claimed.id)) break
          deferredInThisTick.add(claimed.id)
          continue
        }

        claimedCount += 1
        dispatchRun(claimed, task)
      }

      return {
        skipped: false,
        at: currentIso,
        ...dueSummary,
        wokenCount,
        ...leaseSummary,
        claimedCount,
        inFlightCount: inFlightRuns.size,
      }
    })()

    tickPromise = runTick
    try {
      return await runTick
    } finally {
      if (tickPromise === runTick) {
        tickPromise = null
      }
    }
  }

  /**
   * 启动定时轮询调度循环。
   */
  function start() {
    if (started && !shuttingDown) return
    shuttingDown = false
    if (globalAbortController.signal.aborted) {
      globalAbortController = new AbortController()
    }
    started = true
    pollTimer = setInterval(() => {
      void tick().catch(() => undefined)
    }, safePollIntervalMs)
    pollTimer.unref?.()
    void tick().catch(() => undefined)
  }

  /**
   * 停止拉取新任务、触发全局 AbortController 并等待所有在途任务排空。
   */
  async function shutdown() {
    shuttingDown = true
    started = false
    if (pollTimer) {
      clearInterval(pollTimer)
      pollTimer = null
    }
    if (!globalAbortController.signal.aborted) {
      const err = new Error('Scheduler engine shutting down')
      err.name = 'AbortError'
      globalAbortController.abort(err)
    }
    if (tickPromise) {
      await tickPromise.catch(() => undefined)
    }
    const pending = [...inFlightRuns.values()].map((entry) => entry.promise)
    if (pending.length > 0) {
      await Promise.allSettled(pending)
    }
    return { stopped: true, drained: pending.length }
  }

  /**
   * 创建计划任务（严格校验 Cron/时区并计算初始 nextRunAt）。
   * @param {Record<string, any>} draft
   */
  function createTask(draft) {
    if (!draft || typeof draft !== 'object') {
      throw new ValidationError('计划任务草稿必须是对象')
    }
    const validated = validateAndComputeNextRun(draft, getNowMs())
    const task = schedulerRepo.createTask({
      ...draft,
      taskKind: validated.taskKind,
      missedPolicy: validated.missedPolicy,
      concurrencyPolicy: validated.concurrencyPolicy,
      timezone: validated.timezone,
      scheduleKind: validated.scheduleKind,
      scheduleExpr: validated.scheduleExpr,
      nextRunAt: draft.nextRunAt !== undefined ? draft.nextRunAt : validated.nextRunAt,
    })
    recordAudit({
      action: 'scheduler.task_created',
      resourceId: task.id,
      outcome: 'success',
      detail: {
        name: task.name,
        profileId: task.profileId,
        taskKind: task.taskKind,
        scheduleKind: task.scheduleKind,
        timezone: task.timezone,
      },
    })
    emitEvent('scheduler.task_created', { taskId: task.id, profileId: task.profileId })
    return task
  }

  /**
   * 更新计划任务（调度/时区/启停变更时自动重算 nextRunAt）。
   * @param {string} id
   * @param {Record<string, any>} patch
   */
  function updateTask(id, patch = {}) {
    const current = schedulerRepo.getTask(id)
    const merged = {
      ...current,
      ...patch,
    }
    const scheduleTouched =
      patch.scheduleKind !== undefined ||
      patch.scheduleExpr !== undefined ||
      patch.timezone !== undefined ||
      patch.enabled !== undefined ||
      patch.taskKind !== undefined ||
      patch.missedPolicy !== undefined ||
      patch.concurrencyPolicy !== undefined

    let nextRunAt = patch.nextRunAt
    if (scheduleTouched) {
      const validated = validateAndComputeNextRun(merged, getNowMs())
      if (patch.nextRunAt === undefined) {
        nextRunAt = validated.nextRunAt
      }
    }

    const updated = schedulerRepo.updateTask(id, {
      ...patch,
      ...(nextRunAt !== undefined ? { nextRunAt } : {}),
    })
    recordAudit({
      action: 'scheduler.task_updated',
      resourceId: updated.id,
      outcome: 'success',
      detail: { fields: Object.keys(patch ?? {}) },
    })
    emitEvent('scheduler.task_updated', { taskId: updated.id, profileId: updated.profileId })
    return updated
  }

  /**
   * 删除计划任务。
   * @param {string} id
   */
  function removeTask(id) {
    const existing = schedulerRepo.getTask(id)
    const res = schedulerRepo.removeTask(id)
    recordAudit({
      action: 'scheduler.task_removed',
      resourceId: id,
      outcome: 'success',
      detail: { profileId: existing.profileId },
    })
    emitEvent('scheduler.task_removed', { taskId: id, profileId: existing.profileId })
    return res
  }

  /**
   * 手动立即触发任务（修复 N18：默认拒绝禁用任务，仅 force: true 显式放行并记审计）。
   * @param {string} taskId
   * @param {{ force?: boolean, actorId?: string }} [options]
   */
  async function runNow(taskId, { force = false, actorId = undefined } = {}) {
    if (shuttingDown) {
      throw new ConflictError('调度器正在停机，无法接受新任务执行')
    }
    const task = schedulerRepo.getTask(taskId)
    if (!task.enabled && !force) {
      throw new ConflictError(
        `计划任务 ${taskId} 已禁用，默认禁止立即执行（如需强制执行请传入 force: true）`,
        {
          details: { reasonCode: 'TASK_DISABLED', taskId },
        },
      )
    }

    if (!force && task.concurrencyPolicy === 'forbid' && hasActiveRunForTask(taskId)) {
      throw new ConflictError(`计划任务 ${taskId} 已有运行中或排队中的实例（concurrency_policy=forbid）`, {
        details: { reasonCode: 'TASK_CONCURRENCY_FORBIDDEN', taskId },
      })
    }

    const nowIso = getNowIso()
    const run = schedulerRepo.createRun({
      taskId: task.id,
      profileId: task.profileId,
      triggerKind: force ? 'manual_forced' : 'manual',
      scheduledAt: nowIso,
      maxAttempts: Math.max(1, Number(task.maxRetries || 0) + 1),
      context: { forced: Boolean(force) },
    })

    recordAudit({
      action: !task.enabled && force ? 'scheduler.run_now_forced' : 'scheduler.run_now',
      resourceType: 'task_run',
      resourceId: run.id,
      actorId,
      outcome: 'success',
      detail: {
        taskId: task.id,
        profileId: task.profileId,
        taskEnabled: task.enabled,
        forced: Boolean(force),
      },
    })
    emitEvent('scheduler.run_queued', {
      runId: run.id,
      taskId: task.id,
      profileId: task.profileId,
      triggerKind: run.triggerKind,
    })

    if (started && !shuttingDown) {
      void tick().catch(() => undefined)
    }

    return run
  }

  /**
   * 取消运行中或等待中的任务运行记录。
   * @param {string} runId
   */
  async function cancelRun(runId) {
    const run = schedulerRepo.getRun(runId)
    if (TERMINAL_RUN_STATES.has(run.state)) {
      throw new ConflictError(`任务运行记录 ${runId} 已处于终态 (${run.state})，无法取消`, {
        details: { reasonCode: 'RUN_ALREADY_TERMINAL', state: run.state },
      })
    }

    const active = inFlightRuns.get(runId)
    if (active) {
      cancelledRunIds.add(runId)
      const err = new Error('Run cancelled by user')
      err.name = 'AbortError'
      active.abortController.abort(err)
    }

    const nowIso = getNowIso()
    let updated
    try {
      updated = schedulerRepo.updateRunWithFencing(run.id, {
        fencingToken: run.fencingToken,
        state: 'cancelled',
        errorCode: 'CANCELLED',
        errorMessage: 'Cancelled by user',
        finishedAt: nowIso,
        clearLease: true,
        nowIso,
      })
    } catch {
      updated = schedulerRepo.getRun(run.id)
    }

    recordAudit({
      action: 'scheduler.run_cancelled',
      resourceType: 'task_run',
      resourceId: runId,
      outcome: 'success',
      detail: { taskId: run.taskId, previousState: run.state },
    })
    emitEvent('scheduler.run_cancelled', { runId, taskId: run.taskId })
    return updated
  }

  /**
   * 从 failed / dlq / cancelled 状态重放任务运行记录（创建新 Run）。
   * @param {string} runId
   */
  async function replayRun(runId) {
    if (shuttingDown) {
      throw new ConflictError('调度器正在停机，无法重放任务')
    }
    const orig = schedulerRepo.getRun(runId)
    if (!REPLAYABLE_RUN_STATES.has(orig.state)) {
      throw new ConflictError(
        `仅允许重放处于 failed / dlq / cancelled 状态的运行记录，当前状态为 ${orig.state}`,
        { details: { reasonCode: 'RUN_NOT_REPLAYABLE', state: orig.state } },
      )
    }
    const task = schedulerRepo.getTask(orig.taskId)
    const nowIso = getNowIso()

    const replayed = schedulerRepo.createRun({
      taskId: task.id,
      profileId: task.profileId,
      triggerKind: 'replay',
      scheduledAt: nowIso,
      maxAttempts: Math.max(1, Number(task.maxRetries || 0) + 1),
      context: {
        ...(orig.context && typeof orig.context === 'object' ? orig.context : {}),
        replayedFromRunId: orig.id,
      },
    })

    recordAudit({
      action: 'scheduler.run_replayed',
      resourceType: 'task_run',
      resourceId: replayed.id,
      outcome: 'success',
      detail: { taskId: task.id, sourceRunId: orig.id, sourceState: orig.state },
    })
    emitEvent('scheduler.run_replayed', {
      runId: replayed.id,
      sourceRunId: orig.id,
      taskId: task.id,
    })

    if (started && !shuttingDown) {
      void tick().catch(() => undefined)
    }

    return replayed
  }

  /**
   * 等待当前所有在途任务完成（用于优雅停机与测试同步）。
   */
  async function waitForIdle() {
    const pending = [...inFlightRuns.values()].map((e) => e.promise)
    if (pending.length > 0) {
      await Promise.allSettled(pending)
    }
  }

  return {
    instanceId,
    maxConcurrent: safeMaxConcurrent,
    start,
    stop: shutdown,
    shutdown,
    tick,
    waitForIdle,
    createTask,
    updateTask,
    removeTask,
    getTask: (id) => schedulerRepo.getTask(id),
    listTasks: (filter) => schedulerRepo.listTasks(filter),
    getRun: (runId) => schedulerRepo.getRun(runId),
    listRuns: (filter) => schedulerRepo.listRuns(filter),
    listStepLogs: (runId) => schedulerRepo.listStepLogs(runId),
    runNow,
    cancelRun,
    replayRun,
    stats: () => ({
      started,
      shuttingDown,
      instanceId,
      maxConcurrent: safeMaxConcurrent,
      inFlightCount: inFlightRuns.size,
      inFlightRunIds: [...inFlightRuns.keys()],
    }),
  }
}
