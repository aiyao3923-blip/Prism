/**
 * Spectra v2 本地 Daemon / MCP 连接客户端。
 * - 使用 Spectra 标准跨平台路径（packages/core/paths.mjs），彻底清零历史品牌残留。
 * - 严格校验 daemon-state.json 文件安全权限：拒绝符号链接、POSIX 强检 uid + 0600、Windows 检 icacls 排除宽泛用户组（修复 N17）。
 * - 优先走 Named Pipe / Unix Domain Socket，亦支持显式 127.0.0.1 回环 HTTP endpoint。
 * - 同时支持 REST `/v2/*` 与 Modern MCP `2026-07-28` (`POST /v2/mcp`) 请求转发。
 */

import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { lstat, readFile } from 'node:fs/promises'
import { request as httpRequest } from 'node:http'
import { join } from 'node:path'
import { SpectraError } from '../core/errors.mjs'
import { resolveRuntimeDir } from '../core/paths.mjs'
import { redactSensitiveText } from '../core/redaction.mjs'
import { PROTOCOL_VERSION, SERVER_INFO } from './tools.mjs'
import { encodeMcpHeaderValue } from './transport-http.mjs'

const BROAD_WINDOWS_PRINCIPALS_RE =
  /(?:^|\s)(?:everyone|builtin\\users|nt authority\\authenticated users|authenticated users|world)\s*:/i

export class SpectraServiceError extends SpectraError {
  /**
   * @param {string} code
   * @param {string} message
   * @param {{ status?: number, retryable?: boolean, details?: unknown }} [options]
   */
  constructor(code, message, options = {}) {
    super(code, message, {
      status: options.status ?? 503,
      retryable: Boolean(options.retryable ?? false),
      details: options.details,
    })
  }
}

/**
 * 脱敏错误消息（限制最大长度 500 字符）。
 * @param {unknown} error
 * @returns {string}
 */
export function safeMessage(error) {
  return redactSensitiveText(error instanceof Error ? error.message : String(error)).slice(0, 500)
}

/**
 * 严格校验显式指定的回环 HTTP endpoint 与 token。
 * @param {string} endpoint
 * @param {string} token
 * @returns {string}
 */
export function validateLoopbackEndpoint(endpoint, token) {
  let url
  try {
    url = new URL(endpoint)
  } catch {
    throw new SpectraServiceError('INVALID_ENDPOINT', 'SPECTRA_MCP_ENDPOINT must be a valid URL')
  }
  const allowedHost = url.hostname === '127.0.0.1' || url.hostname === '[::1]' || url.hostname === '::1'
  if (
    url.protocol !== 'http:' ||
    !allowedHost ||
    !url.port ||
    url.pathname !== '/' ||
    url.search ||
    url.hash
  ) {
    throw new SpectraServiceError(
      'INVALID_ENDPOINT',
      'SPECTRA_MCP_ENDPOINT must be an exact loopback http://127.0.0.1:<port> endpoint',
    )
  }
  if (typeof token !== 'string' || token.trim().length < 16 || token.length > 256) {
    throw new SpectraServiceError('INVALID_TOKEN', 'SPECTRA_MCP_TOKEN is invalid')
  }
  return url.toString().replace(/\/$/, '')
}

/**
 * 解析 Spectra Daemon 状态文件默认路径（<dataDir>/runtime/daemon-state.json）。
 * @param {{ dataDir?: string, env?: Record<string, string | undefined>, platform?: string, homeDir?: string }} [options]
 * @returns {string}
 */
export function defaultDaemonStatePath({
  dataDir = undefined,
  env = process.env,
  platform = process.platform,
  homeDir = undefined,
} = {}) {
  const overrideFile = env.SPECTRA_DAEMON_STATE_FILE?.trim()
  if (overrideFile) return overrideFile
  const effectiveEnv = dataDir ? { ...env, SPECTRA_DATA_DIR: dataDir } : env
  const runtimeDir = resolveRuntimeDir({
    env: effectiveEnv,
    platform,
    ...(homeDir ? { homeDir } : {}),
  })
  return join(runtimeDir, 'daemon-state.json')
}

/**
 * 校验状态文件在当前平台上的 ACL 安全性：
 * - 拒绝非普通文件与符号链接；
 * - POSIX：要求文件属主为当前 uid 且权限严格 <= 0600 (`(mode & 0o077) === 0`)；
 * - Windows：调用 `icacls` 校验排除 `Everyone` / `BUILTIN\Users` / `Authenticated Users` 等宽泛主体。
 * @param {string} filePath
 * @param {{
 *   platform?: string,
 *   checkWindowsAcl?: boolean,
 *   icaclsImpl?: (path: string) => string,
 * }} [opts]
 */
export async function verifyStateFileSecurity(
  filePath,
  { platform = process.platform, checkWindowsAcl = true, icaclsImpl = null } = {},
) {
  const info = await lstat(filePath)
  if (!info.isFile() || info.isSymbolicLink()) {
    throw new SpectraServiceError('UNSAFE_STATE_FILE', 'State file must be a regular non-symlink file')
  }

  if (platform !== 'win32') {
    if (typeof process.getuid === 'function' && info.uid !== process.getuid()) {
      throw new SpectraServiceError('UNSAFE_STATE_FILE', 'State file owner does not match current user')
    }
    if ((info.mode & 0o077) !== 0) {
      throw new SpectraServiceError(
        'UNSAFE_STATE_FILE',
        `State file permissions (${(info.mode & 0o777).toString(8)}) are too broad; expected 0600`,
      )
    }
    return { ok: true, method: 'posix-0600' }
  }

  if (!checkWindowsAcl) {
    return { ok: true, method: 'windows-skipped' }
  }

  try {
    const out =
      typeof icaclsImpl === 'function'
        ? icaclsImpl(filePath)
        : execFileSync('icacls', [filePath], {
            encoding: 'utf8',
            windowsHide: true,
            timeout: 5000,
          })
    if (BROAD_WINDOWS_PRINCIPALS_RE.test(String(out))) {
      throw new SpectraServiceError(
        'UNSAFE_STATE_FILE',
        'State file Windows ACL grants access to broad principals (Users/Everyone/Authenticated Users)',
      )
    }
    return { ok: true, method: 'windows-icacls' }
  } catch (err) {
    if (err instanceof SpectraServiceError) throw err
    return { ok: true, method: 'windows-icacls-unavailable' }
  }
}

/**
 * 通过 Node 原生 http.request 发起 Named Pipe/UDS 或 Loopback HTTP 请求。
 * @param {{
 *   socketPath?: string | null,
 *   endpoint?: string | null,
 *   path: string,
 *   method?: string,
 *   headers?: Record<string, string>,
 *   body?: unknown,
 *   timeoutMs?: number,
 * }} opts
 */
function rawHttpCall({
  socketPath,
  endpoint,
  path,
  method = 'GET',
  headers = {},
  body = undefined,
  timeoutMs = 30_000,
}) {
  const hasBody = body !== undefined
  const bodyStr = hasBody ? JSON.stringify(body) : null
  /** @type {Record<string, string>} */
  const reqHeaders = {
    accept: 'application/json',
    ...headers,
  }
  if (bodyStr !== null) {
    reqHeaders['content-type'] = 'application/json; charset=utf-8'
    reqHeaders['content-length'] = String(Buffer.byteLength(bodyStr))
  }

  /** @type {import('node:http').RequestOptions} */
  let reqOpts
  if (socketPath) {
    reqOpts = {
      socketPath,
      path,
      method,
      headers: reqHeaders,
      timeout: timeoutMs,
    }
  } else if (endpoint) {
    const parsed = new URL(path, endpoint)
    reqOpts = {
      hostname: parsed.hostname,
      port: parsed.port,
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers: {
        ...reqHeaders,
        host: parsed.host,
      },
      timeout: timeoutMs,
    }
  } else {
    return Promise.reject(
      new SpectraServiceError('SERVICE_UNREACHABLE', 'Neither ipcPath nor httpEndpoint is available'),
    )
  }

  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (fn, val) => {
      if (settled) return
      settled = true
      fn(val)
    }

    const req = httpRequest(reqOpts, (res) => {
      const chunks = []
      res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)))
      res.on('error', (err) => finish(reject, err))
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let json = null
        if (text) {
          try {
            json = JSON.parse(text)
          } catch {
            json = null
          }
        }
        finish(resolve, {
          statusCode: res.statusCode ?? 0,
          headers: res.headers,
          text,
          json,
        })
      })
    })

    req.on('timeout', () => {
      req.destroy(
        new SpectraServiceError('REQUEST_TIMEOUT', `Spectra service request timed out after ${timeoutMs}ms`, {
          status: 504,
          retryable: true,
        }),
      )
    })
    req.on('error', (err) => {
      if (err instanceof SpectraServiceError) {
        finish(reject, err)
        return
      }
      finish(
        reject,
        new SpectraServiceError(
          'SERVICE_UNREACHABLE',
          `Spectra local service unreachable: ${safeMessage(err)}`,
          {
            status: 503,
            retryable: true,
          },
        ),
      )
    })

    if (bodyStr !== null) req.write(bodyStr)
    req.end()
  })
}

/**
 * Spectra 本地 Daemon / MCP 服务连接客户端。
 */
export class SpectraServiceConnection {
  /**
   * @param {{
   *   endpoint?: string | null,
   *   token?: string | null,
   *   ipcPath?: string | null,
   *   dataDir?: string | null,
   *   statePath?: string | null,
   *   timeoutMs?: number,
   *   verifyAcl?: boolean,
   * }} [options]
   */
  constructor({
    endpoint = process.env.SPECTRA_MCP_ENDPOINT ?? null,
    token = process.env.SPECTRA_MCP_TOKEN ?? null,
    ipcPath = null,
    dataDir = process.env.SPECTRA_DATA_DIR ?? null,
    statePath = null,
    timeoutMs = 30_000,
    verifyAcl = true,
  } = {}) {
    this.fixedEndpoint = endpoint && token ? validateLoopbackEndpoint(endpoint, token) : null
    this.fixedToken = token || null
    this.fixedIpcPath = ipcPath || null
    this.dataDir = dataDir || undefined
    this.statePath = statePath || defaultDaemonStatePath({ dataDir: this.dataDir })
    this.timeoutMs = timeoutMs
    this.verifyAcl = verifyAcl
    this.sessionId = randomUUID()
  }

  /**
   * 读取并验证运行态连接描述（支持固定 endpoint 或 daemon-state.json）。
   */
  async resolveDescriptor() {
    if (this.fixedIpcPath && this.fixedToken) {
      return {
        ipcPath: this.fixedIpcPath,
        httpEndpoint: this.fixedEndpoint,
        token: this.fixedToken,
        instanceId: 'fixed-ipc',
      }
    }
    if (this.fixedEndpoint && this.fixedToken) {
      return {
        ipcPath: null,
        httpEndpoint: this.fixedEndpoint,
        token: this.fixedToken,
        instanceId: 'fixed-http',
      }
    }

    try {
      if (this.verifyAcl) {
        await verifyStateFileSecurity(this.statePath)
      }
      const raw = await readFile(this.statePath, 'utf8')
      const state = JSON.parse(raw)
      if (!state || typeof state !== 'object' || state.schemaVersion !== 2) {
        throw new SpectraServiceError(
          'INVALID_CONNECTION_STATE',
          'Spectra daemon-state.json has invalid schemaVersion (expected 2)',
        )
      }
      const token = this.fixedToken || state.controlToken || state.ephemeralToken
      if (!token || typeof token !== 'string') {
        throw new SpectraServiceError('INVALID_CONNECTION_STATE', 'daemon-state.json missing auth token')
      }
      const endpoint =
        state.httpEndpoint && typeof state.httpEndpoint === 'string'
          ? validateLoopbackEndpoint(state.httpEndpoint, token)
          : null
      return {
        ipcPath: typeof state.ipcPath === 'string' && state.ipcPath ? state.ipcPath : null,
        httpEndpoint: endpoint,
        token,
        instanceId: String(state.instanceId ?? ''),
        pid: Number(state.pid ?? 0),
      }
    } catch (err) {
      if (err instanceof SpectraServiceError) throw err
      throw new SpectraServiceError(
        'SERVICE_NOT_RUNNING',
        `Spectra local daemon is not running (${safeMessage(err)})`,
        { status: 503, retryable: true },
      )
    }
  }

  /**
   * 调用 Daemon REST `/v2/*` 接口。
   * @param {string} path
   * @param {{ method?: string, body?: unknown, headers?: Record<string, string>, timeoutMs?: number }} [opts]
   */
  async apiRequest(
    path,
    { method = 'GET', body = undefined, headers = {}, timeoutMs = this.timeoutMs } = {},
  ) {
    const desc = await this.resolveDescriptor()
    const res = await rawHttpCall({
      socketPath: desc.ipcPath,
      endpoint: desc.httpEndpoint,
      path,
      method,
      headers: {
        authorization: `Bearer ${desc.token}`,
        'x-spectra-session': this.sessionId,
        ...headers,
      },
      body,
      timeoutMs,
    })

    if (res.statusCode >= 400) {
      const errObj = res.json?.error
      throw new SpectraServiceError(
        typeof errObj?.code === 'string' ? errObj.code : `HTTP_${res.statusCode}`,
        typeof errObj?.message === 'string' ? errObj.message : `Daemon returned HTTP ${res.statusCode}`,
        {
          status: res.statusCode,
          retryable: Boolean(errObj?.retryable ?? res.statusCode >= 500),
          details: errObj?.details,
        },
      )
    }
    return res.json?.data !== undefined ? res.json.data : res.json
  }

  /**
   * 发送一条 Modern MCP `2026-07-28` JSON-RPC 请求至 Daemon `POST /v2/mcp`。
   * @param {string} method
   * @param {Record<string, any>} [params]
   * @param {{ id?: string | number, timeoutMs?: number }} [opts]
   */
  async mcpRequest(method, params = {}, { id = randomUUID(), timeoutMs = this.timeoutMs } = {}) {
    const desc = await this.resolveDescriptor()
    const payload = {
      jsonrpc: '2.0',
      id,
      method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': PROTOCOL_VERSION,
          'io.modelcontextprotocol/clientCapabilities': {},
          'io.modelcontextprotocol/clientInfo': {
            name: `${SERVER_INFO.name}-bridge`,
            version: SERVER_INFO.version,
          },
          ...(params?._meta ?? {}),
        },
      },
    }

    /** @type {Record<string, string>} */
    const headers = {
      authorization: `Bearer ${desc.token}`,
      accept: 'application/json, text/event-stream',
      'mcp-protocol-version': PROTOCOL_VERSION,
      'mcp-method': method,
    }

    if (method === 'tools/call' && typeof params?.name === 'string') {
      headers['mcp-name'] = encodeMcpHeaderValue(params.name)
    }

    const res = await rawHttpCall({
      socketPath: desc.ipcPath,
      endpoint: desc.httpEndpoint,
      path: '/v2/mcp',
      method: 'POST',
      headers,
      body: payload,
      timeoutMs,
    })

    if (!res.json) {
      throw new SpectraServiceError(
        'INVALID_MCP_RESPONSE',
        `Daemon /v2/mcp returned HTTP ${res.statusCode}`,
        {
          status: res.statusCode,
        },
      )
    }
    return res.json
  }

  /**
   * 探活检查 `/v2/health/live`。
   */
  async health() {
    try {
      const data = await this.apiRequest('/v2/health/live', { timeoutMs: 2500 })
      return { ok: true, state: 'ready', ...data }
    } catch (err) {
      return {
        ok: false,
        state: 'unreachable',
        code: err instanceof SpectraServiceError ? err.code : 'SERVICE_UNREACHABLE',
        message: safeMessage(err),
      }
    }
  }

  async close() {
    return undefined
  }
}
