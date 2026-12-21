/**
 * Spectra v2 Zero-Dependency CLI Command Registry & Executor (`node:util` parseArgs).
 * - 完整覆盖 24 组命令：
 *   service / profile / tab / nav / snapshot / click / type / press / form / pointer /
 *   dialog / wait / extract / find / screenshot / net / download / schedule / sync /
 *   kernels / extensions / audit / mcp-config / install-skill
 * - 严格退出码规范：0=成功, 1=业务错误, 2=参数校验失败, 3=权限/HITL拒绝, 4=服务不可达, 5=超时。
 */

import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { SpectraError, ValidationError } from '../../core/errors.mjs'
import { resolveDataDir } from '../../core/paths.mjs'
import { redactSensitiveText } from '../../core/redaction.mjs'
import { SpectraServiceConnection, SpectraServiceError } from '../../mcp/client.mjs'
import { SERVER_INFO } from '../../mcp/tools.mjs'

export const EXIT_CODES = Object.freeze({
  OK: 0,
  ERROR: 1,
  VALIDATION: 2,
  PERMISSION_DENIED: 3,
  UNREACHABLE: 4,
  TIMEOUT: 5,
})

export class CliValidationError extends ValidationError {
  /**
   * @param {string} message
   * @param {unknown} [details]
   */
  constructor(message, details = undefined) {
    super(message, details)
    this.name = 'CliValidationError'
  }
}

export const COMMAND_NAMES = Object.freeze([
  'service',
  'profile',
  'tab',
  'nav',
  'snapshot',
  'click',
  'type',
  'press',
  'form',
  'pointer',
  'dialog',
  'wait',
  'extract',
  'find',
  'screenshot',
  'net',
  'download',
  'schedule',
  'sync',
  'kernels',
  'extensions',
  'audit',
  'mcp-config',
  'install-skill',
])

const CLI_DIR = dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = resolve(CLI_DIR, '..', '..', '..')
const DEFAULT_SKILL_SOURCE = join(REPO_ROOT, 'skills', 'spectra-browser', 'SKILL.md')

/**
 * 将任意异常精准映射为规范退出码（0..5）。
 * @param {unknown} err
 * @returns {number}
 */
export function mapErrorToExitCode(err) {
  if (err instanceof CliValidationError || err instanceof ValidationError) {
    return EXIT_CODES.VALIDATION
  }
  const code = String(/** @type {any} */ (err)?.code ?? '').toUpperCase()
  const status = Number(/** @type {any} */ (err)?.status ?? 0)

  if (code.startsWith('ERR_PARSE_ARGS') || code === 'VALIDATION_ERROR' || code === 'INVALID_ARGS') {
    return EXIT_CODES.VALIDATION
  }
  if (code.includes('TIMEOUT') || code === 'ETIMEDOUT' || status === 504) {
    return EXIT_CODES.TIMEOUT
  }
  if (
    code.includes('PERMISSION') ||
    code.includes('FORBIDDEN') ||
    code.includes('DENIED') ||
    code.includes('BLOCKED') ||
    code.includes('HITL') ||
    code.includes('CAPABILITY') ||
    code.includes('UNAUTHORIZED') ||
    code === 'PROFILE_NOT_ALLOWED' ||
    code === 'PROFILE_CREATION_DISABLED' ||
    code === 'MCP_GLOBAL_DISABLED' ||
    status === 401 ||
    status === 403
  ) {
    return EXIT_CODES.PERMISSION_DENIED
  }
  if (
    code === 'SERVICE_UNREACHABLE' ||
    code === 'SERVICE_NOT_RUNNING' ||
    code === 'ECONNREFUSED' ||
    code === 'UNSAFE_STATE_FILE' ||
    code === 'INVALID_CONNECTION_STATE'
  ) {
    return EXIT_CODES.UNREACHABLE
  }
  return EXIT_CODES.ERROR
}

/**
 * 安全解析子命令参数。
 * @param {string[]} args
 * @param {Record<string, any>} options
 * @param {{ allowPositionals?: boolean }} [cfg]
 * @returns {{ values: Record<string, any>, positionals: string[] }}
 */
function parseSubArgs(args, options, { allowPositionals = true } = {}) {
  try {
    return parseArgs({
      args,
      options,
      allowPositionals,
      strict: true,
    })
  } catch (err) {
    throw new CliValidationError(err instanceof Error ? err.message : String(err))
  }
}

/**
 * @param {string | undefined} raw
 * @param {string} name
 */
function requireString(raw, name) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new CliValidationError(`Missing required argument: ${name}`)
  }
  return raw.trim()
}

/**
 * @param {string | undefined} raw
 * @param {string} name
 */
function parseOptionalInt(raw, name) {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isInteger(n)) {
    throw new CliValidationError(`Expected integer for ${name}, received "${raw}"`)
  }
  return n
}

/**
 * @param {string | undefined} raw
 * @param {string} name
 */
function parseOptionalNum(raw, name) {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isFinite(n)) {
    throw new CliValidationError(`Expected finite number for ${name}, received "${raw}"`)
  }
  return n
}

/**
 * @param {string | undefined} raw
 * @param {string} name
 */
function parseOptionalJson(raw, name) {
  if (raw === undefined) return undefined
  try {
    return JSON.parse(raw)
  } catch {
    throw new CliValidationError(`Invalid JSON for ${name}`)
  }
}

/**
 * @param {string | undefined} raw
 * @returns {string[] | undefined}
 */
function splitCsv(raw) {
  if (raw === undefined) return undefined
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

/**
 * 通过 MCP `tools/call` 调用后端工具，并解包结果或抛出对应领域异常。
 * @param {SpectraServiceConnection} client
 * @param {string} toolName
 * @param {Record<string, any>} args
 * @param {{ requestState?: string, approval?: boolean, scope?: string }} [hitlOpts]
 */
async function callMcpTool(client, toolName, args, hitlOpts = {}) {
  const params = {
    name: toolName,
    arguments: args,
    ...(hitlOpts.requestState ? { requestState: hitlOpts.requestState } : {}),
    ...(hitlOpts.requestState && hitlOpts.approval !== undefined
      ? {
          inputResponses: {
            approval: {
              action: hitlOpts.approval ? 'accept' : 'decline',
              content: {
                approved: Boolean(hitlOpts.approval),
                scope: hitlOpts.scope === 'session' ? 'session' : 'once',
              },
            },
          },
        }
      : {}),
  }

  const rpc = await client.mcpRequest('tools/call', params)
  if (rpc?.error) {
    throw new SpectraError(
      String(rpc.error.code ?? 'MCP_RPC_ERROR'),
      String(rpc.error.message ?? 'MCP RPC error'),
      { status: 400, details: rpc.error.data },
    )
  }
  const result = rpc?.result
  if (result?.resultType === 'input_required') {
    throw new SpectraError('HITL_REQUIRED', 'Operation requires HITL approval', {
      status: 403,
      details: {
        requestState: result.requestState,
        inputRequests: result.inputRequests,
      },
    })
  }
  if (result?.isError) {
    const errObj = result?.structuredContent?.error
    throw new SpectraError(
      String(errObj?.code ?? 'TOOL_ERROR'),
      String(errObj?.message ?? result?.content?.[0]?.text ?? 'Tool call failed'),
      { status: 400, retryable: Boolean(errObj?.retryable), details: errObj?.details },
    )
  }

  const imgBlock = Array.isArray(result?.content) ? result.content.find((b) => b?.type === 'image') : null
  if (imgBlock) {
    return {
      ...(result?.structuredContent ?? {}),
      data: imgBlock.data,
      mimeType: imgBlock.mimeType,
    }
  }
  return result?.structuredContent ?? {}
}

/**
 * 生成面向不同 Coding Agent / 客户端的 MCP 配置片段（纯 Spectra 品牌）。
 * @param {{ mode?: string, dataDir?: string, endpoint?: string }} opts
 */
function buildMcpConfigSnippet({
  mode = 'stdio',
  dataDir = undefined,
  endpoint = 'http://127.0.0.1:19222/v2/mcp',
}) {
  const entryPath = join(REPO_ROOT, 'packages', 'agent', 'mcp-entry.mjs')
  if (mode === 'http') {
    return {
      mcpServers: {
        spectra: {
          transport: 'streamable-http',
          protocolVersion: '2026-07-28',
          url: endpoint,
          headers: {
            Authorization: 'Bearer <SPECTRA_TOKEN>',
            'MCP-Protocol-Version': '2026-07-28',
          },
        },
      },
    }
  }
  return {
    mcpServers: {
      spectra: {
        command: 'node',
        args: [entryPath, '--transport', 'stdio', ...(dataDir ? ['--data-dir', dataDir] : [])],
        env: {
          ...(dataDir ? { SPECTRA_DATA_DIR: dataDir } : {}),
        },
      },
    },
  }
}

/**
 * 解析常见 Coding Agent 的默认技能目录。
 * @param {string} client
 */
function resolveSkillTargetDir(client) {
  const home = homedir()
  switch (client.toLowerCase()) {
    case 'claude':
      return join(home, '.claude', 'skills', 'spectra-browser')
    case 'cursor':
      return join(home, '.cursor', 'skills', 'spectra-browser')
    case 'codex':
      return join(home, '.codex', 'skills', 'spectra-browser')
    default:
      return join(home, '.agents', 'skills', 'spectra-browser')
  }
}

/**
 * 获取 CLI 总帮助文本。
 */
export function getCliHelpText() {
  return [
    `Spectra v2 CLI (${SERVER_INFO.name} ${SERVER_INFO.version})`,
    '',
    'Usage: spectra [global-options] <command> [subcommand] [options]',
    '',
    'Global Options:',
    '  --data-dir <path>      Override SPECTRA_DATA_DIR',
    '  --endpoint <url>       Override Daemon HTTP endpoint (127.0.0.1)',
    '  --token <token>        Override Bearer token',
    '  --timeout <ms>         Request timeout in ms (default: 30000)',
    '  --pretty               Pretty-print JSON output',
    '  --json                 JSON output (default)',
    '  -v, --version          Print version',
    '  -h, --help             Show help',
    '',
    'Commands:',
    '  service        status | start | stop | restart | emergency-stop | resume',
    '  profile        list | get | create | update | delete | restore | start | close | status',
    '  tab            list | open | select | close',
    '  nav            goto | back | forward | reload',
    '  snapshot       Read compact A11y tree / delta / schema',
    '  click          Click element ref or (x,y) coordinates',
    '  type           Type text into element ref',
    '  press          Press single key or key sequence',
    '  form           select | check | upload',
    '  pointer        hover | drag | scroll | scroll-into-view',
    '  dialog         handle | arm | inspect',
    '  wait           stable | element | text | url | page | sleep',
    '  extract        text | markdown | attribute | table | list | rect',
    '  find           Find elements by role / text / query',
    '  screenshot     Capture viewport / full-page / element PNG',
    '  net            list | get | har-start | har-stop | offline | clear',
    '  download       wait',
    '  schedule       list | create | update | remove | toggle | run-now',
    '  sync           status | start | stop | tile | uniform-size | bring-to-front | same-tabs | close-tabs | visit',
    '  kernels        list | remote | install | set-default | remove',
    '  extensions     list | install | remove | bind',
    '  audit          list | verify | anchor',
    '  mcp-config     show | snippet | policy | permissions | approvals | approve | deny',
    '  install-skill  Install skills/spectra-browser/SKILL.md for Coding Agents',
    '',
    'Exit Codes: 0=ok, 1=error, 2=validation, 3=permission/HITL, 4=unreachable, 5=timeout',
    '',
  ].join('\n')
}

/**
 * 执行具体子命令。
 * @param {string} command
 * @param {string[]} subArgs
 * @param {{
 *   client: SpectraServiceConnection,
 *   globalOpts: { dataDir?: string, endpoint?: string, token?: string, timeoutMs: number },
 * }} ctx
 */
export async function executeCommand(command, subArgs, { client, globalOpts }) {
  switch (command) {
    case 'service': {
      const { values, positionals } = parseSubArgs(subArgs, {
        reason: { type: 'string' },
        'close-browsers': { type: 'boolean', default: true },
        'operator-token': { type: 'string' },
        mode: { type: 'string', default: 'graceful' },
      })
      const sub = positionals[0] ?? 'status'
      if (sub === 'status') {
        const [live, ready, mcp] = await Promise.all([
          client.apiRequest('/v2/health/live'),
          client.apiRequest('/v2/health/ready').catch(() => null),
          client.apiRequest('/v2/mcp/status').catch(() => null),
        ])
        return { live, ready, mcp }
      }
      if (sub === 'stop') {
        return await client.apiRequest('/v2/daemon/shutdown', {
          method: 'POST',
          body: {
            mode: values.mode === 'force' ? 'force' : 'graceful',
            stopBrowsers: Boolean(values['close-browsers']),
            ...(values.reason ? { reason: values.reason } : {}),
          },
        })
      }
      if (sub === 'emergency-stop') {
        return await client.apiRequest('/v2/mcp/emergency-stop', {
          method: 'POST',
          body: {
            reason: values.reason ?? 'cli_emergency_stop',
            closeBrowsers: Boolean(values['close-browsers']),
          },
        })
      }
      if (sub === 'resume') {
        return await client.apiRequest('/v2/mcp/resume', {
          method: 'POST',
          body: values['operator-token'] ? { operatorToken: values['operator-token'] } : {},
        })
      }
      if (sub === 'start' || sub === 'restart') {
        return await callMcpTool(client, 'spectra_service', { action: sub })
      }
      throw new CliValidationError(`Unknown service subcommand: ${sub}`)
    }

    case 'profile': {
      const { values, positionals } = parseSubArgs(subArgs, {
        id: { type: 'string' },
        name: { type: 'string' },
        group: { type: 'string' },
        tag: { type: 'string' },
        tags: { type: 'string' },
        note: { type: 'string' },
        search: { type: 'string' },
        limit: { type: 'string' },
        offset: { type: 'string' },
        headless: { type: 'boolean' },
        'allow-geo-conflict': { type: 'boolean' },
        'skip-proxy-check': { type: 'boolean' },
        'grace-ms': { type: 'string' },
        'idempotency-key': { type: 'string' },
        data: { type: 'string' },
      })
      const sub = positionals[0] ?? 'list'
      const pid = values.id ?? positionals[1]

      if (sub === 'list') {
        const qs = new URLSearchParams()
        if (values.group) qs.set('group', values.group)
        if (values.tag) qs.set('tag', values.tag)
        if (values.search) qs.set('q', values.search)
        if (values.limit) qs.set('limit', String(parseOptionalInt(values.limit, '--limit')))
        if (values.offset) qs.set('offset', String(parseOptionalInt(values.offset, '--offset')))
        const suffix = qs.toString() ? `?${qs.toString()}` : ''
        return await client.apiRequest(`/v2/profiles${suffix}`)
      }
      if (sub === 'get') {
        return await client.apiRequest(`/v2/profiles/${encodeURIComponent(requireString(pid, 'profileId'))}`)
      }
      if (sub === 'create') {
        const extra = parseOptionalJson(values.data, '--data') ?? {}
        const body = {
          ...extra,
          ...(values.name ? { name: values.name } : {}),
          ...(values.group ? { group: values.group } : {}),
          ...(values.note ? { note: values.note } : {}),
          ...(values.tags ? { tags: splitCsv(values.tags) } : {}),
        }
        return await client.apiRequest('/v2/profiles', {
          method: 'POST',
          body,
          headers: values['idempotency-key'] ? { 'idempotency-key': values['idempotency-key'] } : {},
        })
      }
      if (sub === 'update') {
        const id = requireString(pid, 'profileId')
        const extra = parseOptionalJson(values.data, '--data') ?? {}
        const body = {
          ...extra,
          ...(values.name ? { name: values.name } : {}),
          ...(values.group ? { group: values.group } : {}),
          ...(values.note ? { note: values.note } : {}),
          ...(values.tags ? { tags: splitCsv(values.tags) } : {}),
        }
        return await client.apiRequest(`/v2/profiles/${encodeURIComponent(id)}`, {
          method: 'PATCH',
          body,
        })
      }
      if (sub === 'delete') {
        const id = requireString(pid, 'profileId')
        return await client.apiRequest(`/v2/profiles/${encodeURIComponent(id)}`, { method: 'DELETE' })
      }
      if (sub === 'restore') {
        const id = requireString(pid, 'profileId')
        return await client.apiRequest(`/v2/profiles/${encodeURIComponent(id)}/restore`, { method: 'POST' })
      }
      if (sub === 'start' || sub === 'close' || sub === 'status') {
        const id = requireString(pid, 'profileId')
        return await callMcpTool(client, 'spectra_profile_lifecycle', {
          profileId: id,
          action: sub,
          ...(values.headless !== undefined ? { headless: values.headless } : {}),
          ...(values['allow-geo-conflict'] !== undefined
            ? { allowGeoConflict: values['allow-geo-conflict'] }
            : {}),
          ...(values['skip-proxy-check'] !== undefined ? { skipProxyCheck: values['skip-proxy-check'] } : {}),
          ...(values['grace-ms'] !== undefined
            ? { graceMs: parseOptionalInt(values['grace-ms'], '--grace-ms') }
            : {}),
        })
      }
      throw new CliValidationError(`Unknown profile subcommand: ${sub}`)
    }

    case 'tab': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        target: { type: 'string' },
        url: { type: 'string' },
      })
      const action = requireString(positionals[0] ?? 'list', 'action')
      if (!['list', 'open', 'select', 'close'].includes(action)) {
        throw new CliValidationError(`Invalid tab action: ${action}`)
      }
      return await callMcpTool(client, 'spectra_tabs', {
        profileId: requireString(values.profile, '--profile'),
        action,
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...((values.target ?? positionals[1]) ? { targetId: values.target ?? positionals[1] } : {}),
        ...(values.url ? { url: values.url } : {}),
      })
    }

    case 'nav': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        url: { type: 'string' },
        'wait-until': { type: 'string' },
        'timeout-ms': { type: 'string' },
      })
      const action = requireString(positionals[0] ?? 'goto', 'action')
      if (!['goto', 'back', 'forward', 'reload'].includes(action)) {
        throw new CliValidationError(`Invalid nav action: ${action}`)
      }
      const url = values.url ?? positionals[1]
      if (action === 'goto') requireString(url, 'url')
      return await callMcpTool(client, 'spectra_navigate', {
        profileId: requireString(values.profile, '--profile'),
        action,
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(url ? { url } : {}),
        ...(values['wait-until'] ? { waitUntil: values['wait-until'] } : {}),
        ...(values['timeout-ms']
          ? { timeoutMs: parseOptionalInt(values['timeout-ms'], '--timeout-ms') }
          : {}),
      })
    }

    case 'snapshot': {
      const { values } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        mode: { type: 'string', default: 'a11y' },
        'max-depth': { type: 'string' },
        'include-iframes': { type: 'boolean' },
      })
      return await callMcpTool(client, 'spectra_snapshot', {
        profileId: requireString(values.profile, '--profile'),
        mode: values.mode,
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(values['max-depth'] ? { maxDepth: parseOptionalInt(values['max-depth'], '--max-depth') } : {}),
        ...(values['include-iframes'] !== undefined ? { includeIframes: values['include-iframes'] } : {}),
      })
    }

    case 'click': {
      const { values } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        ref: { type: 'string' },
        x: { type: 'string' },
        y: { type: 'string' },
        button: { type: 'string' },
        'click-count': { type: 'string' },
        'hold-ms': { type: 'string' },
        'wait-for-page': { type: 'boolean' },
        'timeout-ms': { type: 'string' },
      })
      const x = parseOptionalNum(values.x, '--x')
      const y = parseOptionalNum(values.y, '--y')
      if (!values.ref && (x === undefined || y === undefined)) {
        throw new CliValidationError('click requires --ref or both --x and --y')
      }
      return await callMcpTool(client, 'spectra_click', {
        profileId: requireString(values.profile, '--profile'),
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(values.ref ? { ref: values.ref } : {}),
        ...(x !== undefined ? { x } : {}),
        ...(y !== undefined ? { y } : {}),
        ...(values.button ? { button: values.button } : {}),
        ...(values['click-count']
          ? { clickCount: parseOptionalInt(values['click-count'], '--click-count') }
          : {}),
        ...(values['hold-ms'] ? { holdMs: parseOptionalInt(values['hold-ms'], '--hold-ms') } : {}),
        ...(values['wait-for-page'] ? { waitForPage: true } : {}),
        ...(values['timeout-ms']
          ? { timeoutMs: parseOptionalInt(values['timeout-ms'], '--timeout-ms') }
          : {}),
      })
    }

    case 'type': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        ref: { type: 'string' },
        text: { type: 'string' },
        clear: { type: 'boolean' },
        submit: { type: 'boolean' },
        'delay-ms': { type: 'string' },
      })
      const text = values.text ?? positionals[0]
      if (text === undefined) throw new CliValidationError('type requires --text or positional text')
      return await callMcpTool(client, 'spectra_type', {
        profileId: requireString(values.profile, '--profile'),
        ref: requireString(values.ref, '--ref'),
        text,
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(values.clear ? { clear: true } : {}),
        ...(values.submit ? { submit: true } : {}),
        ...(values['delay-ms'] ? { delayMs: parseOptionalInt(values['delay-ms'], '--delay-ms') } : {}),
      })
    }

    case 'press': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        key: { type: 'string' },
        keys: { type: 'string' },
        modifiers: { type: 'string' },
        ref: { type: 'string' },
      })
      const key = values.key ?? positionals[0]
      const keys = splitCsv(values.keys)
      if (!key && (!keys || keys.length === 0)) {
        throw new CliValidationError('press requires --key or --keys')
      }
      return await callMcpTool(client, 'spectra_press', {
        profileId: requireString(values.profile, '--profile'),
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(key ? { key } : {}),
        ...(keys ? { keys } : {}),
        ...(values.modifiers ? { modifiers: splitCsv(values.modifiers) } : {}),
        ...(values.ref ? { ref: values.ref } : {}),
      })
    }

    case 'form': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        ref: { type: 'string' },
        values: { type: 'string' },
        checked: { type: 'boolean' },
        files: { type: 'string' },
        'request-state': { type: 'string' },
      })
      const action = requireString(positionals[0], 'action (select|check|upload)')
      if (!['select', 'check', 'upload'].includes(action)) {
        throw new CliValidationError(`Invalid form action: ${action}`)
      }
      return await callMcpTool(
        client,
        'spectra_form',
        {
          profileId: requireString(values.profile, '--profile'),
          action,
          ref: requireString(values.ref, '--ref'),
          ...(values.session ? { taskSessionHandle: values.session } : {}),
          ...(values.values ? { values: splitCsv(values.values) } : {}),
          ...(values.checked !== undefined ? { checked: values.checked } : {}),
          ...(values.files ? { files: splitCsv(values.files) } : {}),
        },
        { requestState: values['request-state'] },
      )
    }

    case 'pointer': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        ref: { type: 'string' },
        'target-ref': { type: 'string' },
        'delta-x': { type: 'string' },
        'delta-y': { type: 'string' },
        steps: { type: 'string' },
      })
      const rawAction = requireString(positionals[0], 'action (hover|drag|scroll|scroll-into-view)')
      const action = rawAction === 'scroll-into-view' ? 'scroll_into_view' : rawAction
      if (!['hover', 'drag', 'scroll', 'scroll_into_view'].includes(action)) {
        throw new CliValidationError(`Invalid pointer action: ${rawAction}`)
      }
      return await callMcpTool(client, 'spectra_pointer', {
        profileId: requireString(values.profile, '--profile'),
        action,
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(values.ref ? { ref: values.ref } : {}),
        ...(values['target-ref'] ? { targetRef: values['target-ref'] } : {}),
        ...(values['delta-x'] ? { deltaX: parseOptionalNum(values['delta-x'], '--delta-x') } : {}),
        ...(values['delta-y'] ? { deltaY: parseOptionalNum(values['delta-y'], '--delta-y') } : {}),
        ...(values.steps ? { steps: parseOptionalInt(values.steps, '--steps') } : {}),
      })
    }

    case 'dialog': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        accept: { type: 'boolean' },
        dismiss: { type: 'boolean' },
        prompt: { type: 'string' },
      })
      const mode = positionals[0] ?? 'inspect'
      if (!['handle', 'arm', 'inspect'].includes(mode)) {
        throw new CliValidationError(`Invalid dialog mode: ${mode}`)
      }
      const accept = values.dismiss ? false : values.accept !== undefined ? values.accept : undefined
      return await callMcpTool(client, 'spectra_dialog', {
        profileId: requireString(values.profile, '--profile'),
        mode,
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(accept !== undefined ? { accept } : {}),
        ...(values.prompt !== undefined ? { promptText: values.prompt } : {}),
      })
    }

    case 'wait': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        selector: { type: 'string' },
        ref: { type: 'string' },
        text: { type: 'string' },
        url: { type: 'string' },
        ms: { type: 'string' },
        'timeout-ms': { type: 'string' },
      })
      const condition = requireString(positionals[0] ?? 'stable', 'condition')
      if (!['stable', 'element', 'text', 'url', 'page', 'sleep'].includes(condition)) {
        throw new CliValidationError(`Invalid wait condition: ${condition}`)
      }
      return await callMcpTool(client, 'spectra_wait', {
        condition,
        ...(condition !== 'sleep' ? { profileId: requireString(values.profile, '--profile') } : {}),
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(values.selector ? { selector: values.selector } : {}),
        ...(values.ref ? { ref: values.ref } : {}),
        ...(values.text ? { text: values.text } : {}),
        ...(values.url ? { url: values.url } : {}),
        ...((values.ms ?? positionals[1])
          ? { milliseconds: parseOptionalInt(values.ms ?? positionals[1], '--ms') }
          : {}),
        ...(values['timeout-ms']
          ? { timeoutMs: parseOptionalInt(values['timeout-ms'], '--timeout-ms') }
          : {}),
      })
    }

    case 'extract': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        ref: { type: 'string' },
        attribute: { type: 'string' },
        'max-length': { type: 'string' },
      })
      const format = requireString(positionals[0] ?? 'text', 'format')
      if (!['text', 'markdown', 'attribute', 'table', 'list', 'rect'].includes(format)) {
        throw new CliValidationError(`Invalid extract format: ${format}`)
      }
      return await callMcpTool(client, 'spectra_extract', {
        profileId: requireString(values.profile, '--profile'),
        format,
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(values.ref ? { ref: values.ref } : {}),
        ...(values.attribute ? { attribute: values.attribute } : {}),
        ...(values['max-length']
          ? { maxLength: parseOptionalInt(values['max-length'], '--max-length') }
          : {}),
      })
    }

    case 'find': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        query: { type: 'string' },
        role: { type: 'string' },
        text: { type: 'string' },
        limit: { type: 'string' },
      })
      return await callMcpTool(client, 'spectra_find', {
        profileId: requireString(values.profile, '--profile'),
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...((values.query ?? positionals[0]) ? { query: values.query ?? positionals[0] } : {}),
        ...(values.role ? { role: values.role } : {}),
        ...(values.text ? { text: values.text } : {}),
        ...(values.limit ? { limit: parseOptionalInt(values.limit, '--limit') } : {}),
      })
    }

    case 'screenshot': {
      const { values } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        'full-page': { type: 'boolean' },
        ref: { type: 'string' },
        'mask-sensitive': { type: 'boolean' },
        out: { type: 'string', short: 'o' },
      })
      const res = await callMcpTool(client, 'spectra_screenshot', {
        profileId: requireString(values.profile, '--profile'),
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(values['full-page'] ? { fullPage: true } : {}),
        ...(values.ref ? { ref: values.ref } : {}),
        ...(values['mask-sensitive'] !== undefined ? { maskSensitive: values['mask-sensitive'] } : {}),
      })
      if (values.out && typeof res?.data === 'string') {
        const outPath = resolve(values.out)
        mkdirSync(dirname(outPath), { recursive: true })
        writeFileSync(outPath, Buffer.from(res.data, 'base64'))
        const { data: _omitted, ...meta } = res
        return { ...meta, savedTo: outPath }
      }
      return res
    }

    case 'net': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        'request-id': { type: 'string' },
        limit: { type: 'string' },
        offline: { type: 'boolean' },
        'include-secrets': { type: 'boolean' },
        'request-state': { type: 'string' },
      })
      const sub = positionals[0] ?? 'list'
      if (sub === 'list' || sub === 'get') {
        return await callMcpTool(
          client,
          'spectra_network_inspect',
          {
            profileId: requireString(values.profile, '--profile'),
            action: sub,
            ...(values.session ? { taskSessionHandle: values.session } : {}),
            ...((values['request-id'] ?? positionals[1])
              ? { requestId: values['request-id'] ?? positionals[1] }
              : {}),
            ...(values.limit ? { limit: parseOptionalInt(values.limit, '--limit') } : {}),
            ...(values['include-secrets'] ? { includeSecrets: true } : {}),
          },
          { requestState: values['request-state'] },
        )
      }
      const actionMap = {
        'har-start': 'har_start',
        'har-stop': 'har_stop',
        offline: 'set_offline',
        clear: 'clear',
      }
      const mapped = actionMap[sub]
      if (!mapped) throw new CliValidationError(`Unknown net subcommand: ${sub}`)
      return await callMcpTool(
        client,
        'spectra_network_control',
        {
          profileId: requireString(values.profile, '--profile'),
          action: mapped,
          ...(values.session ? { taskSessionHandle: values.session } : {}),
          ...(values.offline !== undefined ? { offline: values.offline } : {}),
          ...(values['include-secrets'] ? { includeSecrets: true } : {}),
        },
        { requestState: values['request-state'] },
      )
    }

    case 'download': {
      const { values, positionals } = parseSubArgs(subArgs, {
        profile: { type: 'string', short: 'p' },
        session: { type: 'string' },
        pattern: { type: 'string' },
        'timeout-ms': { type: 'string' },
      })
      const sub = positionals[0] ?? 'wait'
      if (sub !== 'wait') throw new CliValidationError(`Unknown download subcommand: ${sub}`)
      return await callMcpTool(client, 'spectra_download_wait', {
        profileId: requireString(values.profile, '--profile'),
        ...(values.session ? { taskSessionHandle: values.session } : {}),
        ...(values.pattern ? { filenamePattern: values.pattern } : {}),
        ...(values['timeout-ms']
          ? { timeoutMs: parseOptionalInt(values['timeout-ms'], '--timeout-ms') }
          : {}),
      })
    }

    case 'schedule': {
      const { values, positionals } = parseSubArgs(subArgs, {
        id: { type: 'string' },
        profile: { type: 'string', short: 'p' },
        name: { type: 'string' },
        kind: { type: 'string' },
        expr: { type: 'string' },
        tz: { type: 'string' },
        enabled: { type: 'boolean' },
        payload: { type: 'string' },
        'request-state': { type: 'string' },
      })
      const rawSub = positionals[0] ?? 'list'
      const action = rawSub === 'run-now' ? 'run_now' : rawSub
      if (!['list', 'create', 'update', 'remove', 'toggle', 'run_now'].includes(action)) {
        throw new CliValidationError(`Unknown schedule subcommand: ${rawSub}`)
      }
      return await callMcpTool(
        client,
        'spectra_schedule',
        {
          action,
          ...((values.id ?? positionals[1]) ? { taskId: values.id ?? positionals[1] } : {}),
          ...(values.profile ? { profileId: values.profile } : {}),
          ...(values.name ? { name: values.name } : {}),
          ...(values.kind ? { taskKind: values.kind } : {}),
          ...(values.expr ? { scheduleExpr: values.expr } : {}),
          ...(values.tz ? { timezone: values.tz } : {}),
          ...(values.enabled !== undefined ? { enabled: values.enabled } : {}),
          ...(values.payload ? { payload: parseOptionalJson(values.payload, '--payload') } : {}),
        },
        { requestState: values['request-state'] },
      )
    }

    case 'sync': {
      const { values, positionals } = parseSubArgs(subArgs, {
        master: { type: 'string' },
        followers: { type: 'string' },
        profiles: { type: 'string' },
        url: { type: 'string' },
        bounds: { type: 'string' },
      })
      const sub = positionals[0] ?? 'status'
      if (sub === 'status' || sub === 'start' || sub === 'stop') {
        return await callMcpTool(client, 'spectra_sync_control', {
          action: sub,
          ...(values.master ? { masterProfileId: values.master } : {}),
          ...(values.followers ? { followerProfileIds: splitCsv(values.followers) } : {}),
        })
      }
      const layoutAction = sub.replace(/-/g, '_')
      if (
        !['tile', 'uniform_size', 'bring_to_front', 'same_tabs', 'close_tabs', 'visit'].includes(layoutAction)
      ) {
        throw new CliValidationError(`Unknown sync subcommand: ${sub}`)
      }
      return await callMcpTool(client, 'spectra_sync_layout', {
        action: layoutAction,
        ...(values.profiles ? { profileIds: splitCsv(values.profiles) } : {}),
        ...(values.url ? { url: values.url } : {}),
        ...(values.bounds ? { bounds: parseOptionalJson(values.bounds, '--bounds') } : {}),
      })
    }

    case 'kernels': {
      const { values, positionals } = parseSubArgs(subArgs, {
        archive: { type: 'string' },
        url: { type: 'string' },
        dir: { type: 'string' },
        version: { type: 'string' },
        kind: { type: 'string' },
        sha256: { type: 'string' },
        'set-default': { type: 'boolean' },
      })
      const sub = positionals[0] ?? 'list'
      if (sub === 'list') return await client.apiRequest('/v2/kernels')
      if (sub === 'remote') return await client.apiRequest('/v2/kernels/remote')
      if (sub === 'install') {
        return await client.apiRequest('/v2/kernels/install', {
          method: 'POST',
          body: {
            ...(values.archive ? { archivePath: values.archive } : {}),
            ...(values.url ? { url: values.url } : {}),
            ...(values.dir ? { dirPath: values.dir } : {}),
            ...(values.version ? { version: values.version } : {}),
            ...(values.kind ? { kind: values.kind } : {}),
            ...(values.sha256 ? { expectedSha256: values.sha256 } : {}),
            ...(values['set-default'] ? { setAsDefault: true } : {}),
          },
        })
      }
      if (sub === 'set-default') {
        const id = requireString(positionals[1], 'kernelId')
        return await client.apiRequest(`/v2/kernels/${encodeURIComponent(id)}/default`, { method: 'POST' })
      }
      if (sub === 'remove') {
        const id = requireString(positionals[1], 'kernelId')
        return await client.apiRequest(`/v2/kernels/${encodeURIComponent(id)}`, { method: 'DELETE' })
      }
      throw new CliValidationError(`Unknown kernels subcommand: ${sub}`)
    }

    case 'extensions': {
      const { values, positionals } = parseSubArgs(subArgs, {
        dir: { type: 'string' },
        zip: { type: 'string' },
        crx: { type: 'string' },
        name: { type: 'string' },
        global: { type: 'boolean' },
        profile: { type: 'string', short: 'p' },
        ids: { type: 'string' },
      })
      const sub = positionals[0] ?? 'list'
      if (sub === 'list') return await client.apiRequest('/v2/extensions')
      if (sub === 'install') {
        return await client.apiRequest('/v2/extensions', {
          method: 'POST',
          body: {
            ...(values.dir ? { dirPath: values.dir } : {}),
            ...(values.zip ? { zipPath: values.zip } : {}),
            ...(values.crx ? { crxPath: values.crx } : {}),
            ...(values.name ? { name: values.name } : {}),
            ...(values.global !== undefined ? { enabledGlobal: values.global } : {}),
          },
        })
      }
      if (sub === 'remove') {
        const id = requireString(positionals[1], 'extensionId')
        return await client.apiRequest(`/v2/extensions/${encodeURIComponent(id)}`, { method: 'DELETE' })
      }
      if (sub === 'bind') {
        const pid = requireString(values.profile ?? positionals[1], '--profile')
        const ids = splitCsv(values.ids) ?? []
        return await client.apiRequest(`/v2/profiles/${encodeURIComponent(pid)}/extensions`, {
          method: 'PUT',
          body: { extensionIds: ids },
        })
      }
      throw new CliValidationError(`Unknown extensions subcommand: ${sub}`)
    }

    case 'audit': {
      const { values, positionals } = parseSubArgs(subArgs, {
        limit: { type: 'string' },
        offset: { type: 'string' },
        category: { type: 'string' },
        action: { type: 'string' },
        outcome: { type: 'string' },
      })
      const sub = positionals[0] ?? 'list'
      if (sub === 'list') {
        const qs = new URLSearchParams()
        if (values.limit) qs.set('limit', String(parseOptionalInt(values.limit, '--limit')))
        if (values.offset) qs.set('offset', String(parseOptionalInt(values.offset, '--offset')))
        if (values.category) qs.set('category', values.category)
        if (values.action) qs.set('action', values.action)
        if (values.outcome) qs.set('outcome', values.outcome)
        const suffix = qs.toString() ? `?${qs.toString()}` : ''
        return await client.apiRequest(`/v2/audit${suffix}`)
      }
      if (sub === 'verify') return await client.apiRequest('/v2/audit/verify')
      if (sub === 'anchor') return await client.apiRequest('/v2/audit/anchor', { method: 'POST' })
      throw new CliValidationError(`Unknown audit subcommand: ${sub}`)
    }

    case 'mcp-config': {
      const { values, positionals } = parseSubArgs(subArgs, {
        transport: { type: 'string', default: 'stdio' },
        profile: { type: 'string', short: 'p' },
        enabled: { type: 'boolean' },
        capabilities: { type: 'string' },
        'domain-allow': { type: 'string' },
        'domain-block': { type: 'string' },
        'default-access': { type: 'string' },
        'allow-profile-creation': { type: 'boolean' },
        scope: { type: 'string', default: 'once' },
      })
      const sub = positionals[0] ?? 'snippet'
      if (sub === 'show' || sub === 'snippet') {
        const dataDir = globalOpts.dataDir ?? resolveDataDir()
        return {
          protocolVersion: '2026-07-28',
          dataDir,
          config: buildMcpConfigSnippet({
            mode: values.transport,
            dataDir: globalOpts.dataDir,
            endpoint: globalOpts.endpoint ? `${globalOpts.endpoint}/v2/mcp` : undefined,
          }),
        }
      }
      if (sub === 'policy') {
        const hasPatch =
          values.enabled !== undefined ||
          values['default-access'] !== undefined ||
          values['allow-profile-creation'] !== undefined
        if (!hasPatch) return await client.apiRequest('/v2/mcp/policy')
        return await client.apiRequest('/v2/mcp/policy', {
          method: 'PUT',
          body: {
            ...(values.enabled !== undefined ? { enabled: values.enabled } : {}),
            ...(values['default-access'] ? { defaultAccess: values['default-access'] } : {}),
            ...(values['allow-profile-creation'] !== undefined
              ? { allowProfileCreation: values['allow-profile-creation'] }
              : {}),
          },
        })
      }
      if (sub === 'permissions') {
        const pid = values.profile ?? positionals[1]
        if (!pid) return await client.apiRequest('/v2/mcp/permissions')
        const hasPatch =
          values.enabled !== undefined ||
          values.capabilities !== undefined ||
          values['domain-allow'] !== undefined ||
          values['domain-block'] !== undefined
        if (!hasPatch) return await client.apiRequest(`/v2/mcp/permissions/${encodeURIComponent(pid)}`)
        return await client.apiRequest(`/v2/mcp/permissions/${encodeURIComponent(pid)}`, {
          method: 'PUT',
          body: {
            ...(values.enabled !== undefined ? { enabled: values.enabled } : {}),
            ...(values.capabilities ? { capabilities: splitCsv(values.capabilities) } : {}),
            ...(values['domain-allow'] ? { domainAllow: splitCsv(values['domain-allow']) } : {}),
            ...(values['domain-block'] ? { domainBlock: splitCsv(values['domain-block']) } : {}),
          },
        })
      }
      if (sub === 'approvals') return await client.apiRequest('/v2/mcp/approvals')
      if (sub === 'approve' || sub === 'deny') {
        const id = requireString(positionals[1], 'approvalId')
        const decision =
          sub === 'deny' ? 'denied' : values.scope === 'session' ? 'approved_session' : 'approved_once'
        return await client.apiRequest(`/v2/mcp/approvals/${encodeURIComponent(id)}/decide`, {
          method: 'POST',
          body: { decision },
        })
      }
      throw new CliValidationError(`Unknown mcp-config subcommand: ${sub}`)
    }

    case 'install-skill': {
      const { values } = parseSubArgs(subArgs, {
        target: { type: 'string', short: 't' },
        client: { type: 'string', default: 'agents' },
        source: { type: 'string' },
        force: { type: 'boolean', default: false },
      })
      const sourcePath = resolve(values.source ?? DEFAULT_SKILL_SOURCE)
      if (!existsSync(sourcePath)) {
        throw new SpectraServiceError('SKILL_SOURCE_MISSING', `SKILL.md not found at ${sourcePath}`, {
          status: 404,
        })
      }
      const targetDir = resolve(values.target ?? resolveSkillTargetDir(String(values.client ?? 'agents')))
      const destFile = join(targetDir, 'SKILL.md')
      if (existsSync(destFile) && !values.force) {
        return {
          installed: false,
          alreadyExists: true,
          path: destFile,
          hint: 'Pass --force to overwrite existing SKILL.md',
        }
      }
      mkdirSync(targetDir, { recursive: true })
      copyFileSync(sourcePath, destFile)
      return {
        installed: true,
        source: sourcePath,
        destination: destFile,
      }
    }

    default:
      throw new CliValidationError(`Unknown command "${command}". Run "spectra --help" for usage.`)
  }
}

/**
 * 顶层 CLI 入口函数（供 `packages/cli/bin.mjs` 与单元测试直接调用）。
 * @param {string[]} [argv]
 * @param {{
 *   stdout?: { write: (s: string) => void },
 *   stderr?: { write: (s: string) => void },
 *   client?: SpectraServiceConnection,
 * }} [io]
 * @returns {Promise<{ exitCode: number, output?: unknown, error?: unknown }>}
 */
export async function runCli(
  argv = process.argv.slice(2),
  { stdout = process.stdout, stderr = process.stderr, client: injectedClient = null } = {},
) {
  // 手动剥离命令名之前的全局选项，让子命令自由使用各自的 --options
  const globalArgs = []
  let cmdIndex = -1
  const valueFlags = new Set(['--data-dir', '--endpoint', '--token', '--timeout'])
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--') {
      cmdIndex = i + 1
      break
    }
    if (arg.startsWith('-')) {
      globalArgs.push(arg)
      if (valueFlags.has(arg) && i + 1 < argv.length) {
        globalArgs.push(argv[i + 1])
        i += 1
      }
    } else {
      cmdIndex = i
      break
    }
  }

  let parsedGlobal
  try {
    parsedGlobal = parseArgs({
      args: globalArgs,
      options: {
        'data-dir': { type: 'string' },
        endpoint: { type: 'string' },
        token: { type: 'string' },
        timeout: { type: 'string', default: '30000' },
        json: { type: 'boolean', default: true },
        pretty: { type: 'boolean', default: false },
        version: { type: 'boolean', short: 'v', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
      strict: true,
      allowPositionals: false,
    }).values
  } catch (err) {
    const payload = {
      ok: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: err instanceof Error ? err.message : String(err),
      },
    }
    stderr.write(`${JSON.stringify(payload)}\n`)
    return { exitCode: EXIT_CODES.VALIDATION, error: payload.error }
  }

  if (parsedGlobal.version) {
    const payload = { name: SERVER_INFO.name, version: SERVER_INFO.version }
    stdout.write(`${JSON.stringify(payload, null, parsedGlobal.pretty ? 2 : 0)}\n`)
    return { exitCode: EXIT_CODES.OK, output: payload }
  }

  if (parsedGlobal.help || cmdIndex < 0 || cmdIndex >= argv.length) {
    stdout.write(getCliHelpText())
    return { exitCode: EXIT_CODES.OK, output: { help: true } }
  }

  const command = argv[cmdIndex]
  const subArgs = argv.slice(cmdIndex + 1)

  if (subArgs.includes('--help') || subArgs.includes('-h')) {
    stdout.write(getCliHelpText())
    return { exitCode: EXIT_CODES.OK, output: { help: true, command } }
  }

  const timeoutMs = Number(parsedGlobal.timeout ?? '30000')
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    const payload = { ok: false, error: { code: 'VALIDATION_ERROR', message: 'Invalid --timeout value' } }
    stderr.write(`${JSON.stringify(payload)}\n`)
    return { exitCode: EXIT_CODES.VALIDATION, error: payload.error }
  }

  const client =
    injectedClient ??
    new SpectraServiceConnection({
      endpoint: parsedGlobal.endpoint ?? process.env.SPECTRA_MCP_ENDPOINT ?? null,
      token: parsedGlobal.token ?? process.env.SPECTRA_MCP_TOKEN ?? null,
      dataDir: parsedGlobal['data-dir'] ?? process.env.SPECTRA_DATA_DIR ?? null,
      timeoutMs,
    })

  try {
    const data = await executeCommand(command, subArgs, {
      client,
      globalOpts: {
        dataDir: parsedGlobal['data-dir'],
        endpoint: parsedGlobal.endpoint,
        token: parsedGlobal.token,
        timeoutMs,
      },
    })
    const envelope = { ok: true, command, data }
    stdout.write(`${JSON.stringify(envelope, null, parsedGlobal.pretty ? 2 : 0)}\n`)
    return { exitCode: EXIT_CODES.OK, output: envelope }
  } catch (err) {
    const exitCode = mapErrorToExitCode(err)
    const code =
      err instanceof SpectraError
        ? err.code
        : typeof (/** @type {any} */ (err)?.code) === 'string'
          ? /** @type {any} */ (err).code
          : 'CLI_ERROR'
    const errorObj = {
      code,
      message: redactSensitiveText(err instanceof Error ? err.message : String(err)),
      exitCode,
      ...(err instanceof SpectraError && err.details !== undefined ? { details: err.details } : {}),
    }
    stderr.write(
      `${JSON.stringify({ ok: false, command, error: errorObj }, null, parsedGlobal.pretty ? 2 : 0)}\n`,
    )
    return { exitCode, error: errorObj }
  } finally {
    await client.close?.().catch(() => undefined)
  }
}
