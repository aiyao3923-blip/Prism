import { ValidationError } from './errors.mjs'

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const IANA_TZ_REGEX = /^(?:UTC|GMT|[A-Za-z][A-Za-z0-9_-]*(?:\/[A-Za-z0-9_+-]+)+)$/
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype'])

/**
 * @param {unknown} value
 * @returns {string}
 */
function describeType(value) {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  if (typeof value === 'number' && !Number.isFinite(value)) return String(value)
  return typeof value
}

/**
 * 深拷贝默认值，避免对象/数组默认值在不同 parse 调用间共享引用。
 * @param {unknown} value
 * @returns {unknown}
 */
function cloneDefault(value) {
  if (value === null || typeof value !== 'object') return value
  return structuredClone(value)
}

/**
 * 安全格式化校验路径，确保 path 不是数组时也绝不崩溃。
 * @param {unknown} path
 * @returns {string}
 */
function formatPath(path) {
  if (!Array.isArray(path) || path.length === 0) return '(root)'
  return path.reduce((acc, segment) => {
    if (typeof segment === 'number') return `${acc}[${segment}]`
    const key = String(segment)
    return acc ? `${acc}.${key}` : key
  }, '')
}

/**
 * 将 refine 的 path 参数严格规范为 string[]。
 * @param {unknown} pathArg
 * @returns {string[]}
 */
function normalizeRefinePath(pathArg) {
  if (Array.isArray(pathArg)) return pathArg.map((seg) => String(seg))
  if (typeof pathArg === 'string' && pathArg.length > 0) return [pathArg]
  return []
}

/**
 * @param {Array<{ path: Array<string | number>, pathString: string, message: string, code: string }>} issues
 * @returns {string}
 */
function summarizeIssues(issues) {
  if (issues.length === 0) return 'Validation failed'
  const first = issues[0]
  const prefix = first.pathString && first.pathString !== '(root)' ? `${first.pathString}: ` : ''
  const extra = issues.length > 1 ? ` (+${issues.length - 1} more issue${issues.length > 2 ? 's' : ''})` : ''
  return `${prefix}${first.message}${extra}`
}

/**
 * 强校验 Schema 基类（所有链式修饰方法均不可变，返回克隆副本）。
 */
export class BaseSchema {
  constructor() {
    this._optional = false
    this._nullable = false
    this._hasDefault = false
    this._defaultValue = undefined
    this._description = undefined
    this._acceptsUndefined = false
    /** @type {Array<{ fn: (val: unknown) => boolean, path: string[], message: string }>} */
    this._refinements = []
  }

  /**
   * 克隆当前 schema 并合并补丁属性，保证链式调用无副作用。
   * @param {Record<string, unknown>} [patch]
   */
  _clone(patch = {}) {
    const copy = Object.assign(Object.create(Object.getPrototypeOf(this)), this)
    copy._refinements = [...this._refinements]
    Object.assign(copy, patch)
    return copy
  }

  optional() {
    return this._clone({ _optional: true })
  }

  nullable() {
    return this._clone({ _nullable: true })
  }

  /**
   * @param {unknown} value
   */
  default(value) {
    return this._clone({ _hasDefault: true, _defaultValue: value })
  }

  /**
   * @param {string} text
   */
  describe(text) {
    return this._clone({ _description: String(text) })
  }

  /**
   * 自定义精炼校验。强制校验 pathArray 规范为 string[]，防止 path.reduce 崩溃。
   * 支持 .refine(fn, pathArray, message) 以及 .refine(fn, message)。
   * @param {(val: unknown) => boolean} fn
   * @param {string[] | string} [pathArray]
   * @param {string} [message]
   */
  refine(fn, pathArray = [], message = undefined) {
    if (typeof fn !== 'function') {
      throw new TypeError('refine() requires a predicate function as the first argument')
    }
    let normalizedPath
    let normalizedMessage
    if (typeof pathArray === 'string' && message === undefined) {
      normalizedPath = []
      normalizedMessage = pathArray
    } else {
      normalizedPath = normalizeRefinePath(pathArray)
      normalizedMessage =
        typeof message === 'string' && message.length > 0 ? message : 'Refinement check failed'
    }
    return this._clone({
      _refinements: [...this._refinements, { fn, path: normalizedPath, message: normalizedMessage }],
    })
  }

  /**
   * @param {unknown} input
   * @param {Array<string | number>} path
   * @param {Array<{ path: Array<string | number>, message: string, code: string }>} issues
   * @returns {{ ok: boolean, value: unknown }}
   */
  _run(input, path, issues) {
    if (input === undefined) {
      if (this._hasDefault) {
        const val =
          typeof this._defaultValue === 'function' ? this._defaultValue() : cloneDefault(this._defaultValue)
        return { ok: true, value: val }
      }
      if (this._optional) {
        return { ok: true, value: undefined }
      }
      if (this._acceptsUndefined) {
        return this._runRefinements(undefined, path, issues)
      }
      issues.push({
        path: [...path],
        message: 'Required value is missing',
        code: 'REQUIRED',
      })
      return { ok: false, value: undefined }
    }

    if (input === null && this._nullable) {
      return { ok: true, value: null }
    }

    const parsed = this._parseValue(input, path, issues)
    if (!parsed.ok) return parsed
    return this._runRefinements(parsed.value, path, issues)
  }

  /**
   * @param {unknown} value
   * @param {Array<string | number>} path
   * @param {Array<{ path: Array<string | number>, message: string, code: string }>} issues
   * @returns {{ ok: boolean, value: unknown }}
   */
  _runRefinements(value, path, issues) {
    let failed = false
    for (const ref of this._refinements) {
      let passed = false
      try {
        passed = Boolean(ref.fn(value))
      } catch {
        passed = false
      }
      if (!passed) {
        failed = true
        const refPath = Array.isArray(ref.path) ? ref.path : []
        issues.push({
          path: [...path, ...refPath],
          message: ref.message,
          code: 'CUSTOM',
        })
      }
    }
    if (failed) return { ok: false, value: undefined }
    return { ok: true, value }
  }

  /**
   * 子类必须覆写此方法执行具体类型校验。
   * @param {unknown} _input
   * @param {Array<string | number>} _path
   * @param {Array<{ path: Array<string | number>, message: string, code: string }>} _issues
   * @returns {{ ok: boolean, value: unknown }}
   */
  _parseValue(_input, _path, _issues) {
    throw new Error('_parseValue() must be implemented by schema subclass')
  }

  /**
   * 子类覆写以输出基础 JSON Schema。
   * @returns {Record<string, unknown>}
   */
  _toBaseJsonSchema() {
    return {}
  }

  /**
   * 安全校验：不抛异常，返回结构化结果。
   * @param {unknown} input
   */
  safeParse(input) {
    /** @type {Array<{ path: Array<string | number>, message: string, code: string }>} */
    const rawIssues = []
    const res = this._run(input, [], rawIssues)
    if (rawIssues.length > 0 || !res.ok) {
      const issues = rawIssues.map((issue) => {
        const safePath = Array.isArray(issue.path) ? issue.path : []
        return {
          path: safePath,
          pathString: formatPath(safePath),
          message: issue.message,
          code: issue.code,
        }
      })
      const error = new ValidationError(summarizeIssues(issues), issues)
      return {
        success: false,
        ok: false,
        error,
        issues,
      }
    }
    return {
      success: true,
      ok: true,
      data: res.value,
      value: res.value,
    }
  }

  /**
   * 强校验：失败时抛出 ValidationError(msg, issues)。
   * @param {unknown} input
   */
  parse(input) {
    const result = this.safeParse(input)
    if (!result.success) throw result.error
    return result.data
  }

  /**
   * 生成合法的 JSON Schema 对象。
   * @returns {Record<string, unknown>}
   */
  toJsonSchema() {
    /** @type {Record<string, unknown>} */
    let schema = this._toBaseJsonSchema()
    if (this._nullable) {
      if (
        typeof schema.type === 'string' &&
        !('enum' in schema) &&
        !('const' in schema) &&
        !('anyOf' in schema)
      ) {
        schema = { ...schema, type: [schema.type, 'null'] }
      } else {
        schema = { anyOf: [schema, { type: 'null' }] }
      }
    }
    if (this._hasDefault && typeof this._defaultValue !== 'function') {
      schema = { ...schema, default: cloneDefault(this._defaultValue) }
    }
    if (this._description !== undefined) {
      schema = { ...schema, description: this._description }
    }
    return schema
  }
}

export class StringSchema extends BaseSchema {
  constructor() {
    super()
    this._trim = false
    this._min = undefined
    this._max = undefined
    /** @type {Array<{ regex: RegExp, message: string }>} */
    this._regexChecks = []
    this._uuid = false
    /** @type {{ protocols: string[] } | null} */
    this._urlOptions = null
    this._ianaTimezone = false
  }

  _clone(patch = {}) {
    const copy = super._clone(patch)
    copy._regexChecks = [...this._regexChecks]
    if (patch._regexChecks) copy._regexChecks = patch._regexChecks
    return copy
  }

  trim() {
    return this._clone({ _trim: true })
  }

  /**
   * @param {number} n
   */
  min(n) {
    return this._clone({ _min: n })
  }

  /**
   * @param {number} n
   */
  max(n) {
    return this._clone({ _max: n })
  }

  /**
   * @param {RegExp} re
   * @param {string} [msg]
   */
  regex(re, msg) {
    if (!(re instanceof RegExp)) {
      throw new TypeError('regex() requires a RegExp instance')
    }
    const check = {
      regex: re,
      message: msg ?? `String must match pattern /${re.source}/${re.flags}`,
    }
    return this._clone({ _regexChecks: [...this._regexChecks, check] })
  }

  uuid() {
    return this._clone({ _uuid: true })
  }

  /**
   * @param {{ protocols?: string[] }} [options]
   */
  url({ protocols = ['http:', 'https:'] } = {}) {
    return this._clone({ _urlOptions: { protocols: [...protocols] } })
  }

  ianaTimezone() {
    return this._clone({ _ianaTimezone: true })
  }

  _parseValue(input, path, issues) {
    if (typeof input !== 'string') {
      issues.push({
        path: [...path],
        message: `Expected string, received ${describeType(input)}`,
        code: 'INVALID_TYPE',
      })
      return { ok: false, value: undefined }
    }

    const text = this._trim ? input.trim() : input

    if (this._min !== undefined && text.length < this._min) {
      issues.push({
        path: [...path],
        message: `String must contain at least ${this._min} character(s)`,
        code: 'TOO_SMALL',
      })
      return { ok: false, value: undefined }
    }

    if (this._max !== undefined && text.length > this._max) {
      issues.push({
        path: [...path],
        message: `String must contain at most ${this._max} character(s)`,
        code: 'TOO_BIG',
      })
      return { ok: false, value: undefined }
    }

    if (this._uuid && !UUID_REGEX.test(text)) {
      issues.push({
        path: [...path],
        message: 'Invalid UUID format',
        code: 'INVALID_STRING',
      })
      return { ok: false, value: undefined }
    }

    if (this._urlOptions) {
      let parsedUrl
      try {
        parsedUrl = new URL(text)
      } catch {
        issues.push({
          path: [...path],
          message: 'Invalid URL format',
          code: 'INVALID_STRING',
        })
        return { ok: false, value: undefined }
      }
      const allowed = this._urlOptions.protocols
      if (allowed.length > 0 && !allowed.includes(parsedUrl.protocol)) {
        issues.push({
          path: [...path],
          message: `URL protocol must be one of: ${allowed.join(', ')}`,
          code: 'INVALID_STRING',
        })
        return { ok: false, value: undefined }
      }
    }

    if (this._ianaTimezone) {
      let validTz = IANA_TZ_REGEX.test(text)
      if (validTz) {
        try {
          new Intl.DateTimeFormat('en-US', { timeZone: text })
        } catch {
          validTz = false
        }
      }
      if (!validTz) {
        issues.push({
          path: [...path],
          message: `Invalid IANA timezone: "${text}"`,
          code: 'INVALID_STRING',
        })
        return { ok: false, value: undefined }
      }
    }

    for (const check of this._regexChecks) {
      check.regex.lastIndex = 0
      if (!check.regex.test(text)) {
        issues.push({
          path: [...path],
          message: check.message,
          code: 'INVALID_STRING',
        })
        return { ok: false, value: undefined }
      }
    }

    return { ok: true, value: text }
  }

  _toBaseJsonSchema() {
    /** @type {Record<string, unknown>} */
    const json = { type: 'string' }
    if (this._min !== undefined) json.minLength = this._min
    if (this._max !== undefined) json.maxLength = this._max
    if (this._uuid) json.format = 'uuid'
    else if (this._urlOptions) json.format = 'uri'
    if (this._regexChecks.length === 1) {
      json.pattern = this._regexChecks[0].regex.source
    }
    return json
  }
}

export class NumberSchema extends BaseSchema {
  constructor() {
    super()
    this._isInt = false
    this._min = undefined
    this._max = undefined
  }

  int() {
    return this._clone({ _isInt: true })
  }

  /**
   * @param {number} n
   */
  min(n) {
    return this._clone({ _min: n })
  }

  /**
   * @param {number} n
   */
  max(n) {
    return this._clone({ _max: n })
  }

  _parseValue(input, path, issues) {
    if (typeof input !== 'number' || !Number.isFinite(input)) {
      issues.push({
        path: [...path],
        message: `Expected finite number, received ${describeType(input)}`,
        code: 'INVALID_TYPE',
      })
      return { ok: false, value: undefined }
    }

    if (this._isInt && !Number.isInteger(input)) {
      issues.push({
        path: [...path],
        message: 'Expected integer, received float',
        code: 'INVALID_TYPE',
      })
      return { ok: false, value: undefined }
    }

    if (this._min !== undefined && input < this._min) {
      issues.push({
        path: [...path],
        message: `Number must be greater than or equal to ${this._min}`,
        code: 'TOO_SMALL',
      })
      return { ok: false, value: undefined }
    }

    if (this._max !== undefined && input > this._max) {
      issues.push({
        path: [...path],
        message: `Number must be less than or equal to ${this._max}`,
        code: 'TOO_BIG',
      })
      return { ok: false, value: undefined }
    }

    return { ok: true, value: input }
  }

  _toBaseJsonSchema() {
    /** @type {Record<string, unknown>} */
    const json = { type: this._isInt ? 'integer' : 'number' }
    if (this._min !== undefined) json.minimum = this._min
    if (this._max !== undefined) json.maximum = this._max
    return json
  }
}

export class BooleanSchema extends BaseSchema {
  _parseValue(input, path, issues) {
    if (typeof input !== 'boolean') {
      issues.push({
        path: [...path],
        message: `Expected boolean, received ${describeType(input)}`,
        code: 'INVALID_TYPE',
      })
      return { ok: false, value: undefined }
    }
    return { ok: true, value: input }
  }

  _toBaseJsonSchema() {
    return { type: 'boolean' }
  }
}

export class EnumSchema extends BaseSchema {
  /**
   * @param {readonly unknown[]} values
   */
  constructor(values) {
    super()
    if (!Array.isArray(values) || values.length === 0) {
      throw new TypeError('s.enum() requires a non-empty array of allowed values')
    }
    this._values = [...values]
  }

  _parseValue(input, path, issues) {
    if (!this._values.includes(input)) {
      issues.push({
        path: [...path],
        message: `Expected one of ${this._values.map((v) => JSON.stringify(v)).join(', ')}`,
        code: 'INVALID_ENUM',
      })
      return { ok: false, value: undefined }
    }
    return { ok: true, value: input }
  }

  _toBaseJsonSchema() {
    /** @type {Record<string, unknown>} */
    const json = { enum: [...this._values] }
    if (this._values.every((v) => typeof v === 'string')) {
      json.type = 'string'
    } else if (this._values.every((v) => typeof v === 'number')) {
      json.type = 'number'
    }
    return json
  }
}

export class LiteralSchema extends BaseSchema {
  /**
   * @param {unknown} value
   */
  constructor(value) {
    super()
    this._literal = value
  }

  _parseValue(input, path, issues) {
    if (!Object.is(input, this._literal)) {
      issues.push({
        path: [...path],
        message: `Expected literal ${JSON.stringify(this._literal)}`,
        code: 'INVALID_LITERAL',
      })
      return { ok: false, value: undefined }
    }
    return { ok: true, value: input }
  }

  _toBaseJsonSchema() {
    return { const: this._literal }
  }
}

export class ArraySchema extends BaseSchema {
  /**
   * @param {BaseSchema} itemSchema
   */
  constructor(itemSchema) {
    super()
    if (!(itemSchema instanceof BaseSchema)) {
      throw new TypeError('s.array() requires a schema instance for items')
    }
    this._itemSchema = itemSchema
    this._min = undefined
    this._max = undefined
  }

  /**
   * @param {number} n
   */
  min(n) {
    return this._clone({ _min: n })
  }

  /**
   * @param {number} n
   */
  max(n) {
    return this._clone({ _max: n })
  }

  _parseValue(input, path, issues) {
    if (!Array.isArray(input)) {
      issues.push({
        path: [...path],
        message: `Expected array, received ${describeType(input)}`,
        code: 'INVALID_TYPE',
      })
      return { ok: false, value: undefined }
    }

    if (this._min !== undefined && input.length < this._min) {
      issues.push({
        path: [...path],
        message: `Array must contain at least ${this._min} item(s)`,
        code: 'TOO_SMALL',
      })
      return { ok: false, value: undefined }
    }

    if (this._max !== undefined && input.length > this._max) {
      issues.push({
        path: [...path],
        message: `Array must contain at most ${this._max} item(s)`,
        code: 'TOO_BIG',
      })
      return { ok: false, value: undefined }
    }

    const out = []
    let failed = false
    for (let i = 0; i < input.length; i++) {
      const itemRes = this._itemSchema._run(input[i], [...path, i], issues)
      if (!itemRes.ok) {
        failed = true
      } else {
        out.push(itemRes.value)
      }
    }

    if (failed) return { ok: false, value: undefined }
    return { ok: true, value: out }
  }

  _toBaseJsonSchema() {
    /** @type {Record<string, unknown>} */
    const json = {
      type: 'array',
      items: this._itemSchema.toJsonSchema(),
    }
    if (this._min !== undefined) json.minItems = this._min
    if (this._max !== undefined) json.maxItems = this._max
    return json
  }
}

export class ObjectSchema extends BaseSchema {
  /**
   * @param {Record<string, BaseSchema>} shape
   * @param {{ strict?: boolean }} [options]
   */
  constructor(shape, { strict = true } = {}) {
    super()
    if (!shape || typeof shape !== 'object' || Array.isArray(shape)) {
      throw new TypeError('s.object() requires a plain shape object')
    }
    for (const [key, fieldSchema] of Object.entries(shape)) {
      if (!(fieldSchema instanceof BaseSchema)) {
        throw new TypeError(`s.object() field "${key}" must be a schema instance`)
      }
    }
    this._shape = { ...shape }
    this._strict = Boolean(strict)
  }

  _parseValue(input, path, issues) {
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      issues.push({
        path: [...path],
        message: `Expected object, received ${describeType(input)}`,
        code: 'INVALID_TYPE',
      })
      return { ok: false, value: undefined }
    }

    const source = /** @type {Record<string, unknown>} */ (input)
    /** @type {Record<string, unknown>} */
    const out = {}
    let failed = false

    for (const [key, fieldSchema] of Object.entries(this._shape)) {
      const hasOwn = Object.hasOwn(source, key)
      const rawVal = hasOwn ? source[key] : undefined

      if (!hasOwn || rawVal === undefined) {
        if (!fieldSchema._optional && !fieldSchema._hasDefault) {
          failed = true
          issues.push({
            path: [...path, key],
            message: `Required field "${key}" is missing`,
            code: 'REQUIRED',
          })
          continue
        }
        const fieldRes = fieldSchema._run(undefined, [...path, key], issues)
        if (!fieldRes.ok) {
          failed = true
        } else if (fieldRes.value !== undefined) {
          out[key] = fieldRes.value
        }
        continue
      }

      const fieldRes = fieldSchema._run(rawVal, [...path, key], issues)
      if (!fieldRes.ok) {
        failed = true
      } else if (fieldRes.value !== undefined) {
        out[key] = fieldRes.value
      }
    }

    for (const key of Object.keys(source)) {
      if (Object.hasOwn(this._shape, key)) continue
      if (this._strict) {
        failed = true
        issues.push({
          path: [...path, key],
          message: `Unrecognized key "${key}"`,
          code: 'UNRECOGNIZED_KEY',
        })
      } else if (!FORBIDDEN_KEYS.has(key)) {
        out[key] = source[key]
      }
    }

    if (failed) return { ok: false, value: undefined }
    return { ok: true, value: out }
  }

  _toBaseJsonSchema() {
    /** @type {Record<string, unknown>} */
    const properties = {}
    /** @type {string[]} */
    const required = []
    for (const [key, fieldSchema] of Object.entries(this._shape)) {
      properties[key] = fieldSchema.toJsonSchema()
      if (!fieldSchema._optional && !fieldSchema._hasDefault) {
        required.push(key)
      }
    }
    /** @type {Record<string, unknown>} */
    const json = {
      type: 'object',
      properties,
      additionalProperties: !this._strict,
    }
    if (required.length > 0) {
      json.required = required
    }
    return json
  }
}

export class RecordSchema extends BaseSchema {
  /**
   * @param {BaseSchema} valueSchema
   */
  constructor(valueSchema) {
    super()
    if (!(valueSchema instanceof BaseSchema)) {
      throw new TypeError('s.record() requires a schema instance for values')
    }
    this._valueSchema = valueSchema
  }

  _parseValue(input, path, issues) {
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      issues.push({
        path: [...path],
        message: `Expected object record, received ${describeType(input)}`,
        code: 'INVALID_TYPE',
      })
      return { ok: false, value: undefined }
    }

    /** @type {Record<string, unknown>} */
    const out = {}
    let failed = false
    for (const [key, val] of Object.entries(input)) {
      if (FORBIDDEN_KEYS.has(key)) continue
      const entryRes = this._valueSchema._run(val, [...path, key], issues)
      if (!entryRes.ok) {
        failed = true
      } else {
        out[key] = entryRes.value
      }
    }

    if (failed) return { ok: false, value: undefined }
    return { ok: true, value: out }
  }

  _toBaseJsonSchema() {
    return {
      type: 'object',
      additionalProperties: this._valueSchema.toJsonSchema(),
    }
  }
}

export class UnionSchema extends BaseSchema {
  /**
   * @param {readonly BaseSchema[]} variants
   */
  constructor(variants) {
    super()
    if (!Array.isArray(variants) || variants.length === 0) {
      throw new TypeError('s.union() requires a non-empty array of schema variants')
    }
    for (const variant of variants) {
      if (!(variant instanceof BaseSchema)) {
        throw new TypeError('s.union() variants must all be schema instances')
      }
    }
    this._variants = [...variants]
  }

  _parseValue(input, path, issues) {
    for (const variant of this._variants) {
      const attemptIssues = []
      const res = variant._run(input, path, attemptIssues)
      if (res.ok && attemptIssues.length === 0) {
        return { ok: true, value: res.value }
      }
    }
    issues.push({
      path: [...path],
      message: `Value did not match any union variant (received ${describeType(input)})`,
      code: 'INVALID_UNION',
    })
    return { ok: false, value: undefined }
  }

  _toBaseJsonSchema() {
    return {
      anyOf: this._variants.map((variant) => variant.toJsonSchema()),
    }
  }
}

export class AnySchema extends BaseSchema {
  constructor() {
    super()
    this._acceptsUndefined = true
  }

  _parseValue(input) {
    return { ok: true, value: input }
  }

  _toBaseJsonSchema() {
    return {}
  }
}

export const s = {
  string: () => new StringSchema(),
  number: () => new NumberSchema(),
  integer: () => new NumberSchema().int(),
  boolean: () => new BooleanSchema(),
  /**
   * @param {readonly unknown[]} values
   */
  enum: (values) => new EnumSchema(values),
  /**
   * @param {unknown} val
   */
  literal: (val) => new LiteralSchema(val),
  /**
   * @param {BaseSchema} itemSchema
   */
  array: (itemSchema) => new ArraySchema(itemSchema),
  /**
   * @param {Record<string, BaseSchema>} shape
   * @param {{ strict?: boolean }} [options]
   */
  object: (shape, options = { strict: true }) => new ObjectSchema(shape, options),
  /**
   * @param {BaseSchema} valueSchema
   */
  record: (valueSchema) => new RecordSchema(valueSchema),
  /**
   * @param {readonly BaseSchema[]} variants
   */
  union: (variants) => new UnionSchema(variants),
  any: () => new AnySchema(),
}
