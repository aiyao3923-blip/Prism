const MAX_REDACT_DEPTH = 12

const SENSITIVE_KEY_NAMES = new Set([
  'password',
  'passwd',
  'secret',
  'token',
  'privatekey',
  'mnemonic',
  'seedphrase',
  'proxypassword',
  'accesstoken',
  'refreshtoken',
  'apikey',
  'authorization',
  'proxyauthorization',
  'cookie',
  'setcookie',
  'xapikey',
  'xauthtoken',
])

const JSON_SENSITIVE_KEY_PATTERN =
  'password|passwd|secret|token|private_?key|mnemonic|seed_?phrase|proxy_?password|' +
  'access_?token|refresh_?token|api_?key|authorization|proxy-authorization|cookie|' +
  'set-cookie|x-api-key|x-auth-token'

const RE_URL_CREDENTIALS = /([a-z][a-z\d+.-]*:\/\/)([^@\s/:]+):([^@\s/]+)@/gi
const RE_JSON_DOUBLE_QUOTED = new RegExp(
  `"(${JSON_SENSITIVE_KEY_PATTERN})"(\\s*:\\s*)"(?:\\\\.|[^"\\\\])*"`,
  'gi',
)
const RE_JSON_SINGLE_QUOTED = new RegExp(
  `'(${JSON_SENSITIVE_KEY_PATTERN})'(\\s*:\\s*)'(?:\\\\.|[^'\\\\])*'`,
  'gi',
)
const RE_HTTP_AUTH_SCHEME =
  /(?<!["'])\b((?:proxy-)?authorization\s*:\s*)(basic|bearer|digest|token|apikey)\s+\S+/gi
const RE_HTTP_AUTH_RAW =
  /(?<!["'])\b((?:proxy-)?authorization\s*:\s*)(?!(?:basic|bearer|digest|token|apikey)\s+\[REDACTED\])(?!\[REDACTED\])\S+/gi
const RE_HTTP_TOKEN_HEADER = /(?<!["'])\b(x-(?:api-key|auth-token)\s*:\s*)(?!\[REDACTED\])\S+/gi
const RE_HTTP_COOKIE_HEADER = /(?<!["'])\b((?:set-)?cookie\s*:\s*)(?!\[REDACTED\])[^\r\n]+/gi
const RE_QUERY_SENSITIVE =
  /([?&](?:password|passwd|secret|token|key|auth|sig|session|access_token|refresh_token|api_key)=)[^&\s#'"]+/gi
const RE_JWT = /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g
const RE_AI_SK_KEY = /\bsk-[A-Za-z0-9_-]{4,}\b/g
const RE_GH_PAT = /\bghp_[A-Za-z0-9_]{4,}\b/g
const RE_AWS_AKIA = /\bAKIA[0-9A-Z]{8,}\b/g
const RE_SLACK_TOKEN = /\bxox[baprs]-[A-Za-z0-9-]{4,}\b/g

/**
 * 归一化键名并判断是否为敏感字段。
 * @param {string} key
 * @returns {boolean}
 */
function isSensitiveKey(key) {
  const normalized = String(key).toLowerCase().replace(/[-_]/g, '')
  return SENSITIVE_KEY_NAMES.has(normalized)
}

/**
 * 对文本执行 6 类敏感信息统一脱敏：
 * (1) URL 凭据 (2) HTTP 敏感头 (3) JWT (4) Query 参数 (5) JSON 敏感键值 (6) 云/AI 密钥前缀。
 * @param {unknown} value
 * @returns {string}
 */
export function redactSensitiveText(value) {
  return String(value)
    .replace(RE_URL_CREDENTIALS, '$1***:***@')
    .replace(RE_JSON_DOUBLE_QUOTED, '"$1"$2"[REDACTED]"')
    .replace(RE_JSON_SINGLE_QUOTED, "'$1'$2'[REDACTED]'")
    .replace(RE_HTTP_AUTH_SCHEME, '$1$2 [REDACTED]')
    .replace(RE_HTTP_AUTH_RAW, '$1[REDACTED]')
    .replace(RE_HTTP_TOKEN_HEADER, '$1[REDACTED]')
    .replace(RE_HTTP_COOKIE_HEADER, '$1[REDACTED]')
    .replace(RE_QUERY_SENSITIVE, '$1[REDACTED]')
    .replace(RE_JWT, '[REDACTED]')
    .replace(RE_AI_SK_KEY, '[REDACTED]')
    .replace(RE_GH_PAT, '[REDACTED]')
    .replace(RE_AWS_AKIA, '[REDACTED]')
    .replace(RE_SLACK_TOKEN, '[REDACTED]')
}

/**
 * 内部递归脱敏，支持 WeakSet 循环引用检测与最大深度保护。
 * @param {unknown} value
 * @param {number} depth
 * @param {WeakSet<object>} seen
 * @returns {unknown}
 */
function redactObjectInternal(value, depth, seen) {
  if (value === null || value === undefined) return value
  if (typeof value === 'string') return redactSensitiveText(value)
  if (typeof value !== 'object') return value

  if (depth > MAX_REDACT_DEPTH) return '[MaxDepth]'
  if (seen.has(value)) return '[Circular]'

  if (value instanceof Date) return new Date(value.getTime())
  if (value instanceof RegExp) return new RegExp(value.source, value.flags)

  seen.add(value)
  try {
    if (value instanceof Error) {
      /** @type {Record<string, unknown>} */
      const out = {
        name: value.name,
        message: redactSensitiveText(value.message),
      }
      if ('code' in value && value.code !== undefined) {
        out.code = value.code
      }
      return out
    }

    if (Array.isArray(value)) {
      return value.map((item) => redactObjectInternal(item, depth + 1, seen))
    }

    /** @type {Record<string, unknown>} */
    const result = {}
    for (const [key, entry] of Object.entries(value)) {
      if (isSensitiveKey(key)) {
        result[key] = '[REDACTED]'
      } else {
        result[key] = redactObjectInternal(entry, depth + 1, seen)
      }
    }
    return result
  } finally {
    seen.delete(value)
  }
}

/**
 * 深度脱敏对象/数组，防循环引用（WeakSet）并限制最大递归深度为 12。
 * @param {unknown} obj
 * @param {number} [depth]
 * @returns {unknown}
 */
export function redactObject(obj, depth = 0) {
  const safeDepth = Number.isInteger(depth) && depth >= 0 ? depth : 0
  return redactObjectInternal(obj, safeDepth, new WeakSet())
}

/**
 * 提取并脱敏错误文本。
 * @param {unknown} err
 * @returns {string}
 */
export function safeErrorText(err) {
  return redactSensitiveText(err instanceof Error ? err.message : String(err))
}
