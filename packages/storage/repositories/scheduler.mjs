// 调度任务与持久化运行态仓库（含分布式租约 claim / heartbeat / release / fencing_token 防脏写）
import { randomUUID } from 'node:crypto'
import { ConflictError, NotFoundError, ValidationError } from '../../core/errors.mjs'
import { withTransaction } from '../db.mjs'

function parseJsonSafe(raw, fallback) {
  if (raw === null || raw === undefined) return fallback
  try {
    return JSON.parse(String(raw))
  } catch {
    return fallback
  }
}

function mapTaskRow(row) {
  return {
    id: String(row.id),
    name: String(row.name),
    description: String(row.description ?? ''),
    profileId: String(row.profile_id),
    taskKind: String(row.task_kind),
    payload: parseJsonSafe(row.payload_json, {}),
    scheduleKind: String(row.schedule_kind),
    scheduleExpr: String(row.schedule_expr),
    timezone: String(row.timezone),
    enabled: Number(row.enabled) === 1,
    missedPolicy: String(row.missed_policy),
    concurrencyPolicy: String(row.concurrency_policy),
    idempotent: Number(row.idempotent) === 1,
    timeoutMs: Number(row.timeout_ms),
    maxRetries: Number(row.max_retries),
    retryBaseDelayMs: Number(row.retry_base_delay_ms),
    retryBackoffFactor: Number(row.retry_backoff_factor),
    onFailureAction: String(row.on_failure_action),
    nextRunAt: row.next_run_at ? String(row.next_run_at) : null,
    lastRunId: row.last_run_id ? String(row.last_run_id) : null,
    lastRunAt: row.last_run_at ? String(row.last_run_at) : null,
    lastOutcome: row.last_outcome ? String(row.last_outcome) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  }
}

function mapRunRow(row) {
  return {
    id: String(row.id),
    taskId: String(row.task_id),
    profileId: String(row.profile_id),
    triggerKind: String(row.trigger_kind),
    scheduledAt: String(row.scheduled_at),
    state: String(row.state),
    attempt: Number(row.attempt),
    maxAttempts: Number(row.max_attempts),
    nextAttemptAt: row.next_attempt_at ? String(row.next_attempt_at) : null,
    leaseOwner: row.lease_owner ? String(row.lease_owner) : null,
    leaseExpiresAt: row.lease_expires_at ? String(row.lease_expires_at) : null,
    heartbeatAt: row.heartbeat_at ? String(row.heartbeat_at) : null,
    fencingToken: Number(row.fencing_token),
    currentStepIdx: Number(row.current_step_idx),
    context: parseJsonSafe(row.context_json, {}),
    result: row.result_json ? parseJsonSafe(row.result_json, null) : null,
    errorCode: row.error_code ? String(row.error_code) : null,
    errorMessage: row.error_message ? String(row.error_message) : null,
    startedAt: row.started_at ? String(row.started_at) : null,
    finishedAt: row.finished_at ? String(row.finished_at) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  }
}

function mapStepLogRow(row) {
  return {
    id: Number(row.id),
    runId: String(row.run_id),
    attempt: Number(row.attempt),
    stepIndex: Number(row.step_index),
    stepId: String(row.step_id),
    stepType: String(row.step_type),
    status: String(row.status),
    durationMs: Number(row.duration_ms),
    output: row.output_json ? parseJsonSafe(row.output_json, null) : null,
    errorText: row.error_text ? String(row.error_text) : null,
    startedAt: String(row.started_at),
    finishedAt: row.finished_at ? String(row.finished_at) : null,
  }
}

/**
 * @param {{ db: import('node:sqlite').DatabaseSync }} deps
 */
export function createSchedulerRepository({ db }) {
  const selectTaskStmt = db.prepare('SELECT * FROM scheduled_tasks WHERE id = ?')
  const selectRunStmt = db.prepare('SELECT * FROM task_runs WHERE id = ?')

  return {
    listTasks({ profileId = null, enabled = undefined } = {}) {
      const clauses = []
      const params = []
      if (profileId) {
        clauses.push('profile_id = ?')
        params.push(profileId)
      }
      if (typeof enabled === 'boolean') {
        clauses.push('enabled = ?')
        params.push(enabled ? 1 : 0)
      }
      const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : ''
      return db
        .prepare(
          `SELECT * FROM scheduled_tasks ${whereSql} ORDER BY COALESCE(next_run_at, '9999') ASC, created_at ASC`,
        )
        .all(...params)
        .map(mapTaskRow)
    },

    getTask(id) {
      const row = selectTaskStmt.get(id)
      if (!row) throw new NotFoundError(`计划任务不存在: ${id}`)
      return mapTaskRow(row)
    },

    createTask(draft) {
      if (!draft || typeof draft !== 'object') {
        throw new ValidationError('计划任务草稿必须是对象')
      }
      if (!draft.name || !draft.profileId || !draft.scheduleExpr) {
        throw new ValidationError('计划任务缺少必填字段 (name / profileId / scheduleExpr)')
      }
      const id = draft.id?.trim() || randomUUID()
      const nowIso = new Date().toISOString()
      db.prepare(`
        INSERT INTO scheduled_tasks (
          id, name, description, profile_id, task_kind, payload_json,
          schedule_kind, schedule_expr, timezone, enabled, missed_policy,
          concurrency_policy, idempotent, timeout_ms, max_retries,
          retry_base_delay_ms, retry_backoff_factor, on_failure_action,
          next_run_at, last_run_id, last_run_at, last_outcome, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)
      `).run(
        id,
        String(draft.name).trim(),
        String(draft.description ?? ''),
        String(draft.profileId),
        String(draft.taskKind ?? 'profile_action'),
        JSON.stringify(draft.payload ?? {}),
        String(draft.scheduleKind ?? 'cron'),
        String(draft.scheduleExpr),
        String(draft.timezone ?? 'Etc/UTC'),
        draft.enabled === false ? 0 : 1,
        String(draft.missedPolicy ?? 'skip'),
        String(draft.concurrencyPolicy ?? 'forbid'),
        draft.idempotent ? 1 : 0,
        Number(draft.timeoutMs ?? 60_000),
        Number(draft.maxRetries ?? 0),
        Number(draft.retryBaseDelayMs ?? 5_000),
        Number(draft.retryBackoffFactor ?? 2.0),
        String(draft.onFailureAction ?? 'none'),
        draft.nextRunAt ? String(draft.nextRunAt) : null,
        nowIso,
        nowIso,
      )
      return mapTaskRow(selectTaskStmt.get(id))
    },

    updateTask(id, patch = {}) {
      const current = /** @type {Record<string, import('node:sqlite').SQLInputValue> | undefined} */ (
        selectTaskStmt.get(id)
      )
      if (!current) throw new NotFoundError(`计划任务不存在: ${id}`)
      const nowIso = new Date().toISOString()

      db.prepare(`
        UPDATE scheduled_tasks SET
          name = ?, description = ?, task_kind = ?, payload_json = ?,
          schedule_kind = ?, schedule_expr = ?, timezone = ?, enabled = ?,
          missed_policy = ?, concurrency_policy = ?, idempotent = ?, timeout_ms = ?,
          max_retries = ?, retry_base_delay_ms = ?, retry_backoff_factor = ?,
          on_failure_action = ?, next_run_at = ?, last_run_id = ?, last_run_at = ?,
          last_outcome = ?, updated_at = ?
        WHERE id = ?
      `).run(
        patch.name !== undefined ? String(patch.name).trim() : String(current.name),
        patch.description !== undefined ? String(patch.description) : String(current.description),
        patch.taskKind !== undefined ? String(patch.taskKind) : String(current.task_kind),
        patch.payload !== undefined ? JSON.stringify(patch.payload) : String(current.payload_json),
        patch.scheduleKind !== undefined ? String(patch.scheduleKind) : String(current.schedule_kind),
        patch.scheduleExpr !== undefined ? String(patch.scheduleExpr) : String(current.schedule_expr),
        patch.timezone !== undefined ? String(patch.timezone) : String(current.timezone),
        patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : Number(current.enabled),
        patch.missedPolicy !== undefined ? String(patch.missedPolicy) : String(current.missed_policy),
        patch.concurrencyPolicy !== undefined
          ? String(patch.concurrencyPolicy)
          : String(current.concurrency_policy),
        patch.idempotent !== undefined ? (patch.idempotent ? 1 : 0) : Number(current.idempotent),
        patch.timeoutMs !== undefined ? Number(patch.timeoutMs) : Number(current.timeout_ms),
        patch.maxRetries !== undefined ? Number(patch.maxRetries) : Number(current.max_retries),
        patch.retryBaseDelayMs !== undefined
          ? Number(patch.retryBaseDelayMs)
          : Number(current.retry_base_delay_ms),
        patch.retryBackoffFactor !== undefined
          ? Number(patch.retryBackoffFactor)
          : Number(current.retry_backoff_factor),
        patch.onFailureAction !== undefined
          ? String(patch.onFailureAction)
          : String(current.on_failure_action),
        patch.nextRunAt !== undefined
          ? patch.nextRunAt
            ? String(patch.nextRunAt)
            : null
          : current.next_run_at,
        patch.lastRunId !== undefined
          ? patch.lastRunId
            ? String(patch.lastRunId)
            : null
          : current.last_run_id,
        patch.lastRunAt !== undefined
          ? patch.lastRunAt
            ? String(patch.lastRunAt)
            : null
          : current.last_run_at,
        patch.lastOutcome !== undefined
          ? patch.lastOutcome
            ? String(patch.lastOutcome)
            : null
          : current.last_outcome,
        nowIso,
        id,
      )
      return mapTaskRow(selectTaskStmt.get(id))
    },

    removeTask(id) {
      const info = db.prepare('DELETE FROM scheduled_tasks WHERE id = ?').run(id)
      if (Number(info.changes) === 0) throw new NotFoundError(`计划任务不存在: ${id}`)
      return { removed: true, id }
    },

    findDueTasks(nowIso = new Date().toISOString()) {
      return db
        .prepare(
          'SELECT * FROM scheduled_tasks WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ? ORDER BY next_run_at ASC',
        )
        .all(nowIso)
        .map(mapTaskRow)
    },

    createRun({
      id = randomUUID(),
      taskId,
      profileId,
      triggerKind = 'scheduled',
      scheduledAt = new Date().toISOString(),
      maxAttempts = 1,
      nextAttemptAt = null,
      context = {},
    }) {
      const nowIso = new Date().toISOString()
      db.prepare(`
        INSERT INTO task_runs (
          id, task_id, profile_id, trigger_kind, scheduled_at, state,
          attempt, max_attempts, next_attempt_at,
          lease_owner, lease_expires_at, heartbeat_at, fencing_token,
          current_step_idx, context_json, result_json, error_code, error_message,
          started_at, finished_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'queued', 0, ?, ?, NULL, NULL, NULL, 0, 0, ?, NULL, NULL, NULL, NULL, NULL, ?, ?)
      `).run(
        id,
        taskId,
        profileId,
        triggerKind,
        scheduledAt,
        Math.max(1, Number(maxAttempts) || 1),
        nextAttemptAt,
        JSON.stringify(context ?? {}),
        nowIso,
        nowIso,
      )
      return mapRunRow(selectRunStmt.get(id))
    },

    getRun(id) {
      const row = selectRunStmt.get(id)
      if (!row) throw new NotFoundError(`任务运行记录不存在: ${id}`)
      return mapRunRow(row)
    },

    listRuns({ taskId = null, profileId = null, state = null, limit = 100, offset = 0 } = {}) {
      const clauses = []
      const params = []
      if (taskId) {
        clauses.push('task_id = ?')
        params.push(taskId)
      }
      if (profileId) {
        clauses.push('profile_id = ?')
        params.push(profileId)
      }
      if (state) {
        clauses.push('state = ?')
        params.push(state)
      }
      const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : ''
      const safeLimit = Math.min(1000, Math.max(1, Number(limit) || 100))
      const safeOffset = Math.max(0, Number(offset) || 0)
      return db
        .prepare(`SELECT * FROM task_runs ${whereSql} ORDER BY created_at DESC LIMIT ? OFFSET ?`)
        .all(...params, safeLimit, safeOffset)
        .map(mapRunRow)
    },

    /**
     * 原子认领下一条可执行的任务运行记录（支持接管已过期的崩溃租约，并单调递增 fencing_token）。
     */
    claimNextRun({ leaseOwner, leaseDurationMs = 30_000, nowIso = new Date().toISOString() }) {
      if (!leaseOwner) throw new ValidationError('claimNextRun 需要 leaseOwner')
      const nowMs = Date.parse(nowIso)
      const leaseExpiresAt = new Date(nowMs + Math.max(1000, Number(leaseDurationMs) || 30_000)).toISOString()

      return withTransaction(db, () => {
        const candidate = /** @type {{ id: string, fencing_token: number } | undefined} */ (
          db
            .prepare(`
              SELECT id, fencing_token FROM task_runs
              WHERE
                (state IN ('queued', 'retry_wait') AND (next_attempt_at IS NULL OR next_attempt_at <= ?))
                OR (state = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
              ORDER BY COALESCE(next_attempt_at, scheduled_at) ASC, created_at ASC
              LIMIT 1
            `)
            .get(nowIso, nowIso)
        )
        if (!candidate) return null

        const info = db
          .prepare(`
            UPDATE task_runs SET
              state = 'running',
              attempt = attempt + 1,
              lease_owner = ?,
              lease_expires_at = ?,
              heartbeat_at = ?,
              fencing_token = fencing_token + 1,
              started_at = COALESCE(started_at, ?),
              updated_at = ?
            WHERE id = ? AND fencing_token = ?
          `)
          .run(leaseOwner, leaseExpiresAt, nowIso, nowIso, nowIso, candidate.id, candidate.fencing_token)

        if (Number(info.changes) !== 1) return null
        return mapRunRow(selectRunStmt.get(candidate.id))
      })
    },

    /**
     * 续约心跳：强制校验 lease_owner 与 fencing_token，防止已失权的旧执行者续约。
     */
    heartbeatRun(
      runId,
      { leaseOwner, fencingToken, leaseDurationMs = 30_000, nowIso = new Date().toISOString() },
    ) {
      const leaseExpiresAt = new Date(
        Date.parse(nowIso) + Math.max(1000, Number(leaseDurationMs) || 30_000),
      ).toISOString()
      const info = db
        .prepare(`
          UPDATE task_runs SET
            heartbeat_at = ?,
            lease_expires_at = ?,
            updated_at = ?
          WHERE id = ? AND state = 'running' AND lease_owner = ? AND fencing_token = ?
        `)
        .run(nowIso, leaseExpiresAt, nowIso, runId, leaseOwner, fencingToken)
      return { ok: Number(info.changes) === 1, leaseExpiresAt, fencingToken }
    },

    /**
     * 释放租约并将任务切换回 queued / retry_wait / cancelled 等状态（严格带 fencing_token）。
     */
    releaseLease(
      runId,
      {
        leaseOwner,
        fencingToken,
        nextState = 'queued',
        nextAttemptAt = null,
        errorCode = null,
        errorMessage = null,
        nowIso = new Date().toISOString(),
      },
    ) {
      const info = db
        .prepare(`
          UPDATE task_runs SET
            state = ?,
            lease_owner = NULL,
            lease_expires_at = NULL,
            next_attempt_at = ?,
            error_code = COALESCE(?, error_code),
            error_message = COALESCE(?, error_message),
            updated_at = ?
          WHERE id = ? AND lease_owner = ? AND fencing_token = ?
        `)
        .run(nextState, nextAttemptAt, errorCode, errorMessage, nowIso, runId, leaseOwner, fencingToken)
      if (Number(info.changes) !== 1) {
        throw new ConflictError(`释放租约失败：fencing_token=${fencingToken} 已过期或租约归属不匹配`, {
          details: { reasonCode: 'STALE_FENCING_TOKEN' },
        })
      }
      return mapRunRow(selectRunStmt.get(runId))
    },

    /**
     * 围栏保护更新：所有运行态推进、步骤进度与结果写回均强制 WHERE id = ? AND fencing_token = ?。
     */
    updateRunWithFencing(
      runId,
      {
        fencingToken,
        state = undefined,
        currentStepIdx = undefined,
        context = undefined,
        result = undefined,
        errorCode = undefined,
        errorMessage = undefined,
        nextAttemptAt = undefined,
        finishedAt = undefined,
        clearLease = false,
        nowIso = new Date().toISOString(),
      },
    ) {
      return withTransaction(db, () => {
        const current = /** @type {Record<string, import('node:sqlite').SQLInputValue> | undefined} */ (
          selectRunStmt.get(runId)
        )
        if (!current) throw new NotFoundError(`任务运行记录不存在: ${runId}`)
        if (Number(current.fencing_token) !== Number(fencingToken)) {
          throw new ConflictError(
            `fencing_token 围栏校验失败（期望 ${current.fencing_token}，收到 ${fencingToken}），已拒绝迟到脏写`,
            { details: { reasonCode: 'STALE_FENCING_TOKEN' } },
          )
        }

        const nextState = state !== undefined ? String(state) : String(current.state)
        const isTerminal = ['succeeded', 'failed', 'cancelled', 'dlq'].includes(nextState)
        const shouldClearLease = clearLease || isTerminal || nextState === 'retry_wait'

        const info = db
          .prepare(`
            UPDATE task_runs SET
              state = ?,
              current_step_idx = ?,
              context_json = ?,
              result_json = ?,
              error_code = ?,
              error_message = ?,
              next_attempt_at = ?,
              lease_owner = ?,
              lease_expires_at = ?,
              finished_at = ?,
              updated_at = ?
            WHERE id = ? AND fencing_token = ?
          `)
          .run(
            nextState,
            currentStepIdx !== undefined ? Number(currentStepIdx) : Number(current.current_step_idx),
            context !== undefined ? JSON.stringify(context) : String(current.context_json),
            result !== undefined ? JSON.stringify(result) : current.result_json,
            errorCode !== undefined ? (errorCode ? String(errorCode) : null) : current.error_code,
            errorMessage !== undefined ? (errorMessage ? String(errorMessage) : null) : current.error_message,
            nextAttemptAt !== undefined
              ? nextAttemptAt
                ? String(nextAttemptAt)
                : null
              : current.next_attempt_at,
            shouldClearLease ? null : current.lease_owner,
            shouldClearLease ? null : current.lease_expires_at,
            finishedAt !== undefined
              ? finishedAt
              : isTerminal
                ? (current.finished_at ?? nowIso)
                : current.finished_at,
            nowIso,
            runId,
            fencingToken,
          )

        if (Number(info.changes) !== 1) {
          throw new ConflictError('fencing_token 围栏校验失败，更新未生效', {
            details: { reasonCode: 'STALE_FENCING_TOKEN' },
          })
        }
        return mapRunRow(selectRunStmt.get(runId))
      })
    },

    /**
     * 唤醒已到期的 retry_wait 运行记录，重新置为 queued 供原子认领。
     */
    wakeRetryWaitRuns({ nowIso = new Date().toISOString() } = {}) {
      return withTransaction(db, () => {
        const due = /** @type {Array<{ id: string, fencing_token: number }>} */ (
          db
            .prepare(`
              SELECT id, fencing_token FROM task_runs
              WHERE state = 'retry_wait' AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
              ORDER BY COALESCE(next_attempt_at, created_at) ASC
            `)
            .all(nowIso)
        )
        const woken = []
        const updateStmt = db.prepare(`
          UPDATE task_runs SET
            state = 'queued',
            next_attempt_at = NULL,
            updated_at = ?
          WHERE id = ? AND state = 'retry_wait' AND fencing_token = ?
        `)
        for (const item of due) {
          const info = updateStmt.run(nowIso, item.id, item.fencing_token)
          if (Number(info.changes) === 1) {
            woken.push(mapRunRow(selectRunStmt.get(item.id)))
          }
        }
        return woken
      })
    },

    /**
     * 回收已过期的崩溃租约：
     * - 幂等任务（idempotent=1）且 attempt < max_attempts -> 递增 fencing_token 并退回 queued 重试
     * - 非幂等任务或已耗尽最大重试次数 -> 递增 fencing_token 并转入 dlq（死信队列）
     */
    reclaimExpiredLeases({ nowIso = new Date().toISOString() } = {}) {
      return withTransaction(db, () => {
        const expired = /** @type {Array<Record<string, any>>} */ (
          db
            .prepare(`
              SELECT r.id, r.attempt, r.max_attempts, r.fencing_token, t.idempotent AS task_idempotent
              FROM task_runs r
              JOIN scheduled_tasks t ON t.id = r.task_id
              WHERE r.state = 'running' AND r.lease_expires_at IS NOT NULL AND r.lease_expires_at <= ?
              ORDER BY r.lease_expires_at ASC
            `)
            .all(nowIso)
        )

        const requeued = []
        const dlq = []

        const requeueStmt = db.prepare(`
          UPDATE task_runs SET
            state = 'queued',
            lease_owner = NULL,
            lease_expires_at = NULL,
            next_attempt_at = NULL,
            fencing_token = fencing_token + 1,
            error_code = 'LEASE_EXPIRED',
            error_message = 'Worker lease expired; requeued for idempotent retry',
            updated_at = ?
          WHERE id = ? AND state = 'running' AND fencing_token = ?
        `)

        const dlqStmt = db.prepare(`
          UPDATE task_runs SET
            state = 'dlq',
            lease_owner = NULL,
            lease_expires_at = NULL,
            fencing_token = fencing_token + 1,
            error_code = 'LEASE_EXPIRED_DLQ',
            error_message = ?,
            finished_at = ?,
            updated_at = ?
          WHERE id = ? AND state = 'running' AND fencing_token = ?
        `)

        for (const row of expired) {
          const isIdempotent = Number(row.task_idempotent) === 1
          const canRetry = isIdempotent && Number(row.attempt) < Number(row.max_attempts)
          if (canRetry) {
            const info = requeueStmt.run(nowIso, row.id, row.fencing_token)
            if (Number(info.changes) === 1) {
              requeued.push(mapRunRow(selectRunStmt.get(row.id)))
            }
          } else {
            const reason = isIdempotent
              ? 'Worker lease expired and max attempts exhausted; moved to DLQ'
              : 'Worker lease expired for non-idempotent task; moved to DLQ'
            const info = dlqStmt.run(reason, nowIso, nowIso, row.id, row.fencing_token)
            if (Number(info.changes) === 1) {
              dlq.push(mapRunRow(selectRunStmt.get(row.id)))
            }
          }
        }

        return { requeued, dlq }
      })
    },

    appendStepLog({
      runId,
      attempt = 1,
      stepIndex,
      stepId = '',
      stepType,
      status,
      durationMs = 0,
      output = null,
      errorText = null,
      startedAt = new Date().toISOString(),
      finishedAt = null,
    }) {
      const info = db
        .prepare(`
          INSERT INTO task_step_logs (
            run_id, attempt, step_index, step_id, step_type, status,
            duration_ms, output_json, error_text, started_at, finished_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          runId,
          Number(attempt),
          Number(stepIndex),
          String(stepId),
          String(stepType),
          String(status),
          Number(durationMs) || 0,
          output !== null && output !== undefined ? JSON.stringify(output) : null,
          errorText !== null && errorText !== undefined ? String(errorText) : null,
          startedAt,
          finishedAt,
        )
      const row = db.prepare('SELECT * FROM task_step_logs WHERE id = ?').get(Number(info.lastInsertRowid))
      return mapStepLogRow(row)
    },

    listStepLogs(runId) {
      return db
        .prepare('SELECT * FROM task_step_logs WHERE run_id = ? ORDER BY attempt ASC, step_index ASC, id ASC')
        .all(runId)
        .map(mapStepLogRow)
    },
  }
}
