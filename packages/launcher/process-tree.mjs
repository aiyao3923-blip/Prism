// 零依赖跨平台进程树强清器（R2-03）：
// - 先尝试优雅退出并等待 graceMs
// - 超时仍在运行：Windows 执行原生 `taskkill /PID <pid> /T /F`，POSIX 执行进程组 `process.kill(-pid, 'SIGKILL')`
// - 最终复检进程存活状态，确保 0 孤儿子进程残留。
import { execFileSync } from 'node:child_process'

/**
 * 探测指定 PID 当前是否仍存活。
 * @param {number} pid
 * @returns {boolean}
 */
export function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return /** @type {NodeJS.ErrnoException} */ (err)?.code === 'EPERM'
  }
}

/**
 * 等待进程在指定超时内退出（监听 child 'exit' 并结合短间隔存活轮询，零 Timer 泄漏）。
 * @param {{ child: any, pid: number, timeoutMs: number, pollIntervalMs: number, checkAlive: (pid: number) => boolean }} opts
 * @returns {Promise<boolean>}
 */
function waitForProcessExit({ child, pid, timeoutMs, pollIntervalMs, checkAlive }) {
  if (timeoutMs <= 0) {
    return Promise.resolve(!checkAlive(pid))
  }
  if (child && ((child.exitCode !== null && child.exitCode !== undefined) || child.signalCode)) {
    if (!checkAlive(pid)) return Promise.resolve(true)
  }
  if (!checkAlive(pid)) {
    return Promise.resolve(true)
  }

  return new Promise((resolvePromise) => {
    let settled = false
    const finish = (exited) => {
      if (settled) return
      settled = true
      clearTimeout(deadlineTimer)
      clearInterval(pollTimer)
      child?.off?.('exit', onExit)
      resolvePromise(exited)
    }

    const onExit = () => {
      // 给内核极短时间释放进程表项，随即确认
      if (!checkAlive(pid)) {
        finish(true)
      }
    }

    child?.once?.('exit', onExit)

    const pollTimer = setInterval(
      () => {
        if (!checkAlive(pid)) {
          finish(true)
        }
      },
      Math.max(10, pollIntervalMs),
    )
    pollTimer.unref?.()

    const deadlineTimer = setTimeout(() => {
      finish(!checkAlive(pid))
    }, timeoutMs)
  })
}

/**
 * 终止进程及其整个子进程树（纯系统原生能力，零第三方依赖）。
 * @param {import('node:child_process').ChildProcess | number | null | undefined} childOrPid
 * @param {{
 *   graceMs?: number,
 *   pollIntervalMs?: number,
 *   forceVerifyMs?: number,
 *   platform?: string,
 *   execFileImpl?: typeof execFileSync,
 *   killImpl?: typeof process.kill,
 *   isAliveImpl?: (pid: number) => boolean,
 * }} [options]
 * @returns {Promise<{ exited: boolean, forced: boolean, method: string, pid: number | null }>}
 */
export async function terminateProcessTree(
  childOrPid,
  {
    graceMs = 5000,
    pollIntervalMs = 50,
    forceVerifyMs = 2000,
    platform = process.platform,
    execFileImpl = execFileSync,
    killImpl = process.kill.bind(process),
    isAliveImpl = isProcessAlive,
  } = {},
) {
  const child =
    childOrPid && typeof childOrPid === 'object'
      ? /** @type {import('node:child_process').ChildProcess} */ (childOrPid)
      : null
  const pid = typeof childOrPid === 'number' ? childOrPid : Number(child?.pid)

  if (!Number.isInteger(pid) || pid <= 0) {
    return { exited: true, forced: false, method: 'invalid_pid', pid: null }
  }

  if (!isAliveImpl(pid)) {
    return { exited: true, forced: false, method: 'already_exited', pid }
  }

  // 阶段 1：优雅退出（等待 graceMs）
  if (graceMs > 0) {
    if (platform === 'win32') {
      // Windows 上不先调用 child.kill('SIGTERM')（其底层直接 TerminateProcess 仅杀父进程，会切断父子关系导致孙进程变孤儿）。
      // 改为先发温和的 taskkill /PID <pid> /T（WM_CLOSE），保留进程树完整性；若超时未退再 taskkill /T /F 一网打尽。
      try {
        execFileImpl('taskkill', ['/PID', String(pid), '/T'], {
          stdio: 'ignore',
          windowsHide: true,
          timeout: Math.min(graceMs, 3000),
        })
      } catch {
        // 控制台进程不支持 WM_CLOSE 时会返回非零，等待 graceMs 后进入强清阶段
      }
    } else {
      // POSIX：配合 spawn({ detached: true }) 向整个进程组 -pid 发送 SIGTERM
      let sentGroup = false
      try {
        killImpl(-pid, 'SIGTERM')
        sentGroup = true
      } catch {
        sentGroup = false
      }
      if (!sentGroup) {
        try {
          if (child && typeof child.kill === 'function') {
            child.kill('SIGTERM')
          } else {
            killImpl(pid, 'SIGTERM')
          }
        } catch {
          // ignore ESRCH
        }
      }
    }

    const exitedGracefully = await waitForProcessExit({
      child,
      pid,
      timeoutMs: graceMs,
      pollIntervalMs,
      checkAlive: isAliveImpl,
    })
    if (exitedGracefully) {
      return { exited: true, forced: false, method: 'graceful', pid }
    }
  }

  // 阶段 2：超时仍在运行 -> 跨平台零依赖进程树强清
  if (platform === 'win32') {
    try {
      execFileImpl('taskkill', ['/PID', String(pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
        timeout: 10_000,
      })
    } catch {
      // 若进程刚好在调用瞬间退出，忽略非零退出码，以下方存活复检为准
      try {
        if (child && typeof child.kill === 'function') {
          child.kill('SIGKILL')
        }
      } catch {
        // ignore
      }
    }

    const exitedAfterTaskkill = await waitForProcessExit({
      child,
      pid,
      timeoutMs: forceVerifyMs,
      pollIntervalMs,
      checkAlive: isAliveImpl,
    })

    return {
      exited: exitedAfterTaskkill,
      forced: true,
      method: 'taskkill',
      pid,
    }
  }

  // POSIX 强清：优先强杀进程组 -pid，再兜底单 PID
  try {
    killImpl(-pid, 'SIGKILL')
  } catch {
    // 非独立进程组时退回单进程 SIGKILL
  }
  try {
    killImpl(pid, 'SIGKILL')
  } catch {
    // ignore ESRCH
  }

  const exitedAfterKill = await waitForProcessExit({
    child,
    pid,
    timeoutMs: forceVerifyMs,
    pollIntervalMs,
    checkAlive: isAliveImpl,
  })

  return {
    exited: exitedAfterKill,
    forced: true,
    method: 'sigkill_pgid',
    pid,
  }
}
