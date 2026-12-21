/**
 * Spectra v2 隐身 CDP 引擎统一入口。
 * - 100% 零第三方运行时依赖（纯 Node >=22.13 原生 WebSocket）
 * - 默认全链路零 Runtime enable
 */

import { CDP_STATES, CdpConnection, CdpDisconnectedError, CdpError, CdpTimeoutError } from './connection.mjs'
import { evaluateUrlPolicy, isUrlAllowedByPolicy, matchDomainRule, SessionRouter } from './session-router.mjs'
import { DEFAULT_ISOLATED_WORLD_NAME, DEFAULT_SYNC_WORLD_NAME, StealthExecutor } from './stealth-exec.mjs'

export {
  CDP_STATES,
  CdpConnection,
  CdpDisconnectedError,
  CdpError,
  CdpTimeoutError,
  DEFAULT_ISOLATED_WORLD_NAME,
  DEFAULT_SYNC_WORLD_NAME,
  evaluateUrlPolicy,
  isUrlAllowedByPolicy,
  matchDomainRule,
  SessionRouter,
  StealthExecutor,
}

/**
 * 便捷工厂：一步完成隐身 CDP 连接、会话路由启动与隔离世界执行器装配。
 * @param {string} wsUrl
 * @param {{
 *   resolveEndpoint?: () => Promise<string> | string,
 *   webSocketImpl?: typeof WebSocket,
 *   defaultTimeoutMs?: number,
 *   timeoutMs?: number,
 *   reconnect?: boolean | Record<string, unknown>,
 *   defaultDomainPolicy?: { allowDomains?: string[], blockDomains?: string[], allowDataUrls?: boolean, onBlocked?: Function },
 *   onBlocked?: (detail: { sessionId: string, requestId: string, url: string, reason: string, matchedRule?: string, resourceType?: string, frameId?: string }) => void,
 *   onError?: (err: unknown, context: unknown) => void,
 *   autoStart?: boolean,
 * }} [opts]
 * @returns {Promise<{
 *   connection: CdpConnection,
 *   router: SessionRouter,
 *   executor: StealthExecutor,
 *   close: (reason?: string) => void,
 * }>}
 */
export async function attachStealthCdp(wsUrl, opts = {}) {
  const {
    defaultDomainPolicy = null,
    onBlocked = null,
    onError = null,
    autoStart = true,
    ...connectionOpts
  } = opts ?? {}

  const connection = await CdpConnection.attach(wsUrl, {
    ...connectionOpts,
    onError: typeof onError === 'function' ? onError : undefined,
  })

  const router = new SessionRouter(connection, {
    defaultDomainPolicy,
    onBlocked,
    onError,
  })
  const executor = new StealthExecutor(connection)

  let closed = false
  const close = (reason = 'manual_close') => {
    if (closed) return
    closed = true
    executor.dispose()
    router.dispose()
    connection.close(reason)
  }

  if (autoStart) {
    try {
      await router.start()
    } catch (err) {
      close('start_failed')
      throw err
    }
  }

  return {
    connection,
    router,
    executor,
    close,
  }
}
