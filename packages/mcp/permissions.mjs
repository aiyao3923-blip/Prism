/**
 * Spectra v2 MCP 权限控制矩阵（5 级 Capability × Profile × 域名白名单 + Scheme 硬防护）。
 * - 对接 SQLite `mcp_profile_permissions` 与 `settings.mcp_policy`（支持无 DB 内存兜底用于隔离单测）。
 * - 强制阻断 file:/chrome:/javascript:/data:/devtools:/view-source:/vbscript: 及恶意 blob: 协议。
 * - 支持逐 Profile 的 domainBlock（优先）与 domainAllow（支持精确匹配、*.example.com、*）及 requireHitl 覆写。
 */

import { ValidationError } from '../core/errors.mjs'
import { CAPABILITY_LEVELS } from './tools.mjs'

export const CAPABILITIES = CAPABILITY_LEVELS
const VALID_CAPABILITY_SET = new Set(CAPABILITY_LEVELS)

export const DEFAULT_POLICY = Object.freeze({
  enabled: true,
  defaultAccess: 'deny',
  allowProfileCreation: false,
})

const SAFE_PROFILE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/

/**
 * 强硬阻断的危险协议集合（含 data: / file: / chrome: / javascript:）。
 */
export const HARD_BLOCKED_SCHEMES = Object.freeze(
  new Set([
    'file:',
    'chrome:',
    'chrome-untrusted:',
    'javascript:',
    'data:',
    'devtools:',
    'view-source:',
    'vbscript:',
  ]),
)

const ALLOWED_NETWORK_SCHEMES = new Set(['http:', 'https:', 'ws:', 'wss:'])

/**
 * 校验并规范化 profileId。
 * @param {unknown} profileId
 * @returns {string}
 */
export function assertValidProfileId(profileId) {
  if (typeof profileId !== 'string') {
    throw new ValidationError('profileId must be a string')
  }
  const trimmed = profileId.trim()
  if (
    !trimmed ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('\0') ||
    !SAFE_PROFILE_ID_RE.test(trimmed)
  ) {
    throw new ValidationError(`Invalid profileId: ${trimmed}`)
  }
  return trimmed
}

/**
 * 校验并去重 Capability 列表。
 * @param {unknown} capabilities
 * @returns {string[]}
 */
export function normalizeCapabilities(capabilities) {
  if (!Array.isArray(capabilities)) {
    throw new ValidationError('capabilities must be an array')
  }
  const out = []
  for (const item of capabilities) {
    const cap = String(item).trim().toLowerCase()
    if (!VALID_CAPABILITY_SET.has(cap)) {
      throw new ValidationError(
        `Invalid capability "${String(item)}"; allowed: ${CAPABILITY_LEVELS.join(', ')}`,
      )
    }
    if (!out.includes(cap)) out.push(cap)
  }
  return out
}

/**
 * 规范化主机名或域名规则。
 * @param {unknown} raw
 * @returns {string}
 */
function normalizeHost(raw) {
  if (typeof raw !== 'string') return ''
  let s = raw.trim().toLowerCase()
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1)
  }
  while (s.endsWith('.')) {
    s = s.slice(0, -1)
  }
  return s
}

/**
 * 匹配主机名与域名规则（精确匹配、*.example.com、.example.com、*）。
 * @param {string} hostname
 * @param {string} pattern
 * @returns {boolean}
 */
export function matchDomainPattern(hostname, pattern) {
  const host = normalizeHost(hostname)
  const pat = normalizeHost(pattern)
  if (!host || !pat) return false
  if (pat === '*') return true

  if (pat.startsWith('*.')) {
    const base = pat.slice(2)
    if (!base) return false
    return host.length > base.length + 1 && host.endsWith(`.${base}`)
  }

  if (pat.startsWith('.')) {
    const base = pat.slice(1)
    if (!base) return false
    return host.length > base.length + 1 && host.endsWith(`.${base}`)
  }

  return host === pat
}

/**
 * 纯函数：评估 URL 是否满足 Scheme 硬防护与域名黑白名单策略。
 * @param {string} urlStr
 * @param {{ domainAllow?: string[], domainBlock?: string[] }} [policy]
 * @returns {{
 *   allowed: boolean,
 *   code?: string,
 *   reason: string,
 *   protocol?: string,
 *   hostname?: string,
 *   matchedRule?: string,
 * }}
 */
export function evaluateMcpUrlPolicy(urlStr, policy = {}) {
  if (typeof urlStr !== 'string' || urlStr.trim().length === 0) {
    return { allowed: false, code: 'INVALID_URL', reason: 'URL must be a non-empty string' }
  }

  const trimmed = urlStr.trim()
  let parsed
  try {
    parsed = new URL(trimmed)
  } catch {
    return { allowed: false, code: 'INVALID_URL', reason: 'Malformed URL' }
  }

  const protocol = parsed.protocol.toLowerCase()

  if (HARD_BLOCKED_SCHEMES.has(protocol)) {
    return {
      allowed: false,
      code: 'BLOCKED_SCHEME',
      reason: `Scheme "${protocol}" is hard-blocked by MCP security policy`,
      protocol,
    }
  }

  if (protocol === 'blob:') {
    const inner = trimmed.slice('blob:'.length)
    if (!inner || inner.toLowerCase().startsWith('blob:')) {
      return {
        allowed: false,
        code: 'BLOCKED_SCHEME',
        reason: 'Nested or empty blob: URL is blocked',
        protocol,
      }
    }
    return evaluateMcpUrlPolicy(inner, policy)
  }

  if (protocol === 'about:') {
    if (trimmed.toLowerCase() === 'about:blank') {
      return { allowed: true, reason: 'about_blank', protocol }
    }
    return {
      allowed: false,
      code: 'BLOCKED_SCHEME',
      reason: `Scheme "${trimmed}" is blocked`,
      protocol,
    }
  }

  if (!ALLOWED_NETWORK_SCHEMES.has(protocol)) {
    return {
      allowed: false,
      code: 'BLOCKED_SCHEME',
      reason: `Unsupported URL scheme "${protocol}"`,
      protocol,
    }
  }

  const hostname = normalizeHost(parsed.hostname)
  if (!hostname) {
    return { allowed: false, code: 'INVALID_URL', reason: 'URL missing hostname', protocol }
  }

  const blockList = Array.isArray(policy.domainBlock) ? policy.domainBlock : []
  for (const rule of blockList) {
    if (matchDomainPattern(hostname, rule)) {
      return {
        allowed: false,
        code: 'DOMAIN_BLOCKED',
        reason: `Domain "${hostname}" matches block rule "${rule}"`,
        protocol,
        hostname,
        matchedRule: rule,
      }
    }
  }

  const allowList = Array.isArray(policy.domainAllow) ? policy.domainAllow : []
  if (allowList.length > 0) {
    for (const rule of allowList) {
      if (matchDomainPattern(hostname, rule)) {
        return {
          allowed: true,
          reason: 'domain_allowed',
          protocol,
          hostname,
          matchedRule: rule,
        }
      }
    }
    return {
      allowed: false,
      code: 'DOMAIN_NOT_ALLOWED',
      reason: `Domain "${hostname}" is not in profile domainAllow list`,
      protocol,
      hostname,
    }
  }

  return { allowed: true, reason: 'allowed', protocol, hostname }
}

/**
 * 内存回退仓库（仅在未注入 SQLite storage.mcp 时用于隔离单测）。
 */
function createMemoryMcpRepo(now = () => new Date()) {
  let policy = { ...DEFAULT_POLICY }
  /** @type {Map<string, any>} */
  const perms = new Map()

  return {
    getPolicy() {
      return { ...policy }
    },
    setPolicy(patch = {}) {
      if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
        throw new ValidationError('Invalid MCP policy patch')
      }
      const next = { ...policy, ...patch }
      if (
        typeof next.enabled !== 'boolean' ||
        !['allow', 'deny'].includes(next.defaultAccess) ||
        typeof next.allowProfileCreation !== 'boolean'
      ) {
        throw new ValidationError('Invalid MCP policy fields')
      }
      policy = next
      return { ...policy }
    },
    listPermissions() {
      return [...perms.values()].sort((a, b) => a.profileId.localeCompare(b.profileId))
    },
    getPermission(profileId) {
      const row = perms.get(profileId)
      return row ? { ...row } : null
    },
    upsertPermission(profileId, patch = {}) {
      const prev = perms.get(profileId)
      const record = {
        profileId,
        enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : Boolean(prev?.enabled ?? false),
        capabilities: Array.isArray(patch.capabilities)
          ? [...new Set(patch.capabilities.map(String))]
          : (prev?.capabilities ?? ['read']),
        domainAllow: Array.isArray(patch.domainAllow)
          ? [...new Set(patch.domainAllow.map(String))]
          : (prev?.domainAllow ?? []),
        domainBlock: Array.isArray(patch.domainBlock)
          ? [...new Set(patch.domainBlock.map(String))]
          : (prev?.domainBlock ?? []),
        requireHitl: Array.isArray(patch.requireHitl)
          ? [...new Set(patch.requireHitl.map(String))]
          : (prev?.requireHitl ?? []),
        updatedAt: now().toISOString(),
      }
      perms.set(profileId, record)
      return { ...record }
    },
    deletePermission(profileId) {
      return { deleted: perms.delete(profileId), profileId }
    },
  }
}

/**
 * 创建 MCP 权限管理器（对接 SQLite `mcp_profile_permissions`）。
 * @param {{
 *   mcpRepo?: any,
 *   storage?: any,
 *   now?: () => Date,
 * }} [deps]
 */
export function createMcpPermissionManager({ mcpRepo = null, storage = null, now = () => new Date() } = {}) {
  const repo = mcpRepo ?? storage?.mcp ?? storage?.repos?.mcp ?? createMemoryMcpRepo(now)

  function getPolicy() {
    return repo.getPolicy()
  }

  /**
   * @param {Record<string, unknown>} patch
   */
  function setPolicy(patch) {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      throw new ValidationError('Policy patch must be an object')
    }
    const allowedKeys = new Set(['enabled', 'defaultAccess', 'allowProfileCreation'])
    for (const key of Object.keys(patch)) {
      if (!allowedKeys.has(key)) {
        throw new ValidationError(`Unrecognized MCP policy key: ${key}`)
      }
    }
    return repo.setPolicy(patch)
  }

  function listPermissions() {
    return repo.listPermissions()
  }

  /**
   * @param {string} profileId
   */
  function getPermission(profileId) {
    const id = assertValidProfileId(profileId)
    return repo.getPermission(id)
  }

  /**
   * 更新指定 Profile 的权限记录。
   * @param {string} profileId
   * @param {{
   *   enabled?: boolean,
   *   capabilities?: string[],
   *   domainAllow?: string[],
   *   domainBlock?: string[],
   *   requireHitl?: string[],
   * }} patch
   */
  function setPermission(profileId, patch = {}) {
    const id = assertValidProfileId(profileId)
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      throw new ValidationError('Permission patch must be an object')
    }
    const normalized = { ...patch }
    if (patch.capabilities !== undefined) {
      normalized.capabilities = normalizeCapabilities(patch.capabilities)
    }
    if (patch.domainAllow !== undefined) {
      if (!Array.isArray(patch.domainAllow)) {
        throw new ValidationError('domainAllow must be an array of domain strings')
      }
      normalized.domainAllow = patch.domainAllow.map((d) => String(d).trim()).filter(Boolean)
    }
    if (patch.domainBlock !== undefined) {
      if (!Array.isArray(patch.domainBlock)) {
        throw new ValidationError('domainBlock must be an array of domain strings')
      }
      normalized.domainBlock = patch.domainBlock.map((d) => String(d).trim()).filter(Boolean)
    }
    if (patch.requireHitl !== undefined) {
      if (!Array.isArray(patch.requireHitl)) {
        throw new ValidationError('requireHitl must be an array of tool or capability names')
      }
      normalized.requireHitl = patch.requireHitl.map((item) => String(item).trim()).filter(Boolean)
    }
    return repo.upsertPermission(id, normalized)
  }

  /**
   * 删除指定 Profile 的权限覆写记录。
   * @param {string} profileId
   */
  function deletePermission(profileId) {
    const id = assertValidProfileId(profileId)
    return repo.deletePermission(id)
  }

  /**
   * 检查指定 Profile 是否开启了 MCP 授权。
   * @param {string} profileId
   * @returns {boolean}
   */
  function isProfileEnabled(profileId) {
    const policy = getPolicy()
    if (!policy.enabled) return false
    const perm = getPermission(profileId)
    if (!perm) return policy.defaultAccess === 'allow'
    return perm.enabled === true
  }

  /**
   * 获取指定 Profile 的有效权限配置（结合全局 defaultAccess）。
   * @param {string} profileId
   */
  function resolveEffectivePermission(profileId) {
    const policy = getPolicy()
    const perm = getPermission(profileId)
    if (perm) {
      return {
        profileId,
        enabled: policy.enabled && perm.enabled === true,
        capabilities: Array.isArray(perm.capabilities) ? perm.capabilities : ['read'],
        domainAllow: Array.isArray(perm.domainAllow) ? perm.domainAllow : [],
        domainBlock: Array.isArray(perm.domainBlock) ? perm.domainBlock : [],
        requireHitl: Array.isArray(perm.requireHitl) ? perm.requireHitl : [],
      }
    }
    return {
      profileId,
      enabled: policy.enabled && policy.defaultAccess === 'allow',
      capabilities: policy.defaultAccess === 'allow' ? ['read'] : [],
      domainAllow: [],
      domainBlock: [],
      requireHitl: [],
    }
  }

  /**
   * 校验指定 Profile 对目标 URL 的访问权限。
   * @param {string | null | undefined} profileId
   * @param {string} url
   */
  function checkUrlAllowed(profileId, url) {
    const effective = profileId ? resolveEffectivePermission(profileId) : { domainAllow: [], domainBlock: [] }
    return evaluateMcpUrlPolicy(url, {
      domainAllow: effective.domainAllow,
      domainBlock: effective.domainBlock,
    })
  }

  /**
   * 全面鉴权：全局开关 -> Token/Principal 能力 -> Profile 授权与 5 级 Capability -> URL 白名单 -> Profile 级 HITL 覆写。
   * @param {{
   *   profileId?: string | null,
   *   toolName: string,
   *   capability: string,
   *   url?: string | null,
   *   principalCapabilities?: string[] | null,
   * }} req
   * @returns {{
   *   allowed: boolean,
   *   code?: string,
   *   reason?: string,
   *   requireHitl?: boolean,
   *   hitlReason?: string,
   * }}
   */
  function checkToolAccess({
    profileId = null,
    toolName,
    capability,
    url = null,
    principalCapabilities = null,
  }) {
    const policy = getPolicy()
    if (!policy.enabled) {
      return {
        allowed: false,
        code: 'MCP_GLOBAL_DISABLED',
        reason: 'MCP control is disabled by global policy',
      }
    }

    if (!VALID_CAPABILITY_SET.has(capability)) {
      return {
        allowed: false,
        code: 'INVALID_CAPABILITY',
        reason: `Unknown capability: ${capability}`,
      }
    }

    if (
      Array.isArray(principalCapabilities) &&
      principalCapabilities.length > 0 &&
      !principalCapabilities.includes('*') &&
      !principalCapabilities.includes(capability) &&
      !(capability === 'read' && principalCapabilities.includes('write'))
    ) {
      return {
        allowed: false,
        code: 'CAPABILITY_DENIED',
        reason: `Caller token lacks required capability "${capability}" for ${toolName}`,
      }
    }

    if (toolName === 'spectra_profile_create' && !policy.allowProfileCreation) {
      return {
        allowed: false,
        code: 'PROFILE_CREATION_DISABLED',
        reason: 'MCP profile creation is disabled by global policy (allowProfileCreation=false)',
      }
    }

    let profileRequireHitl = false
    let hitlReason = ''

    if (profileId) {
      const safeId = assertValidProfileId(profileId)
      const effective = resolveEffectivePermission(safeId)
      if (!effective.enabled) {
        return {
          allowed: false,
          code: 'PROFILE_NOT_ALLOWED',
          reason: `Profile "${safeId}" is not enabled for MCP control`,
        }
      }
      if (!effective.capabilities.includes(capability)) {
        return {
          allowed: false,
          code: 'CAPABILITY_DENIED',
          reason: `Profile "${safeId}" lacks "${capability}" capability for ${toolName}`,
        }
      }
      if (
        effective.requireHitl.includes('*') ||
        effective.requireHitl.includes(toolName) ||
        effective.requireHitl.includes(capability)
      ) {
        profileRequireHitl = true
        hitlReason = `Profile "${safeId}" policy requires HITL approval for ${toolName} (${capability})`
      }
    }

    if (url !== null && url !== undefined && String(url).length > 0) {
      const urlCheck = checkUrlAllowed(profileId, String(url))
      if (!urlCheck.allowed) {
        return {
          allowed: false,
          code: urlCheck.code ?? 'URL_BLOCKED',
          reason: urlCheck.reason,
        }
      }
    }

    return {
      allowed: true,
      requireHitl: profileRequireHitl,
      ...(hitlReason ? { hitlReason } : {}),
    }
  }

  return {
    getPolicy,
    setPolicy,
    listPermissions,
    getPermission,
    setPermission,
    deletePermission,
    isProfileEnabled,
    resolveEffectivePermission,
    checkUrlAllowed,
    checkToolAccess,
  }
}
