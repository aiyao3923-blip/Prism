import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  RateLimitError,
  ServiceUnavailableError,
  SpectraError,
  toHttpError,
  UnauthorizedError,
  ValidationError,
} from '../../packages/core/errors.mjs'
import {
  atomicWriteFile,
  atomicWriteJson,
  resolveDataDir,
  resolveIpcPath,
  resolveLogsDir,
  resolveRuntimeDir,
  resolveVaultDir,
  restrictPathAcl,
} from '../../packages/core/paths.mjs'
import { redactObject, redactSensitiveText, safeErrorText } from '../../packages/core/redaction.mjs'
import { assertRuntimeCompatibility } from '../../packages/core/runtime-check.mjs'
import { BaseSchema, s } from '../../packages/core/schema.mjs'

describe('packages/core/runtime-check.mjs', () => {
  it('passes on current Node runtime and returns version metadata', () => {
    const res = assertRuntimeCompatibility()
    assert.equal(res.ok, true)
    assert.equal(res.nodeVersion, process.versions.node)
    assert.match(res.sqliteVersion, /^\d+\.\d+\.\d+/)
  })

  it('supports custom currentVersion with or without leading v/V', () => {
    const r1 = assertRuntimeCompatibility({ currentVersion: 'v22.13.0' })
    assert.equal(r1.ok, true)
    assert.equal(r1.nodeVersion, '22.13.0')

    const r2 = assertRuntimeCompatibility({ currentVersion: 'V24.1', minMajor: 22, minMinor: 13 })
    assert.equal(r2.ok, true)
    assert.equal(r2.nodeVersion, '24.1')

    const r3 = assertRuntimeCompatibility({ currentVersion: '23.0.0', minMajor: 22, minMinor: 13 })
    assert.equal(r3.ok, true)
  })

  it('throws on unsupported low Node versions', () => {
    assert.throws(
      () => assertRuntimeCompatibility({ currentVersion: '22.12.9' }),
      /Unsupported Node\.js version 22\.12\.9.*>= 22\.13\.0/,
    )
    assert.throws(
      () => assertRuntimeCompatibility({ currentVersion: 'v20.18.0' }),
      /Unsupported Node\.js version 20\.18\.0/,
    )
    assert.throws(
      () => assertRuntimeCompatibility({ minMajor: 99, minMinor: 0 }),
      /Unsupported Node\.js version/,
    )
  })

  it('throws on invalid currentVersion values', () => {
    assert.throws(
      () => assertRuntimeCompatibility({ currentVersion: 'not-a-version' }),
      /Invalid Node\.js version string/,
    )
    assert.throws(() => assertRuntimeCompatibility({ currentVersion: '' }), /Invalid Node\.js version string/)
    assert.throws(
      () => assertRuntimeCompatibility({ currentVersion: /** @type {any} */ (12345) }),
      /Invalid Node\.js version string/,
    )
  })
})

describe('packages/core/errors.mjs', () => {
  it('constructs SpectraError with defaults and custom options', () => {
    const defErr = new SpectraError('CUSTOM_CODE', 'Something failed')
    assert.ok(defErr instanceof Error)
    assert.ok(defErr instanceof SpectraError)
    assert.equal(defErr.name, 'SpectraError')
    assert.equal(defErr.code, 'CUSTOM_CODE')
    assert.equal(defErr.message, 'Something failed')
    assert.equal(defErr.status, 500)
    assert.equal(defErr.retryable, false)
    assert.equal(defErr.details, undefined)
    assert.equal(defErr.requestKey, undefined)
    assert.equal(defErr.suggestedTool, undefined)

    const custom = new SpectraError('CUSTOM_RETRY', 'Retry me', {
      status: 502,
      retryable: true,
      details: { attempt: 2 },
      requestKey: 'req-1',
      suggestedTool: 'profile_list',
    })
    assert.equal(custom.status, 502)
    assert.equal(custom.retryable, true)
    assert.deepEqual(custom.details, { attempt: 2 })
    assert.equal(custom.requestKey, 'req-1')
    assert.equal(custom.suggestedTool, 'profile_list')
  })

  it('constructs all 7 domain error subclasses with expected status, code, and retryable', () => {
    const vDefault = new ValidationError()
    assert.equal(vDefault.name, 'ValidationError')
    assert.equal(vDefault.status, 400)
    assert.equal(vDefault.code, 'VALIDATION_ERROR')
    assert.equal(vDefault.retryable, false)

    const vIssues = new ValidationError('Bad input', [{ path: ['name'], message: 'required' }], {
      requestKey: 'rk-1',
      suggestedTool: 'check_schema',
    })
    assert.deepEqual(vIssues.details, [{ path: ['name'], message: 'required' }])
    assert.equal(vIssues.requestKey, 'rk-1')
    assert.equal(vIssues.suggestedTool, 'check_schema')

    const vBag = new ValidationError('Bag opts', {
      details: { field: 'port' },
      retryable: true,
      requestKey: 'rk-2',
    })
    assert.deepEqual(vBag.details, { field: 'port' })
    assert.equal(vBag.retryable, true)
    assert.equal(vBag.requestKey, 'rk-2')

    const vEmptyBag = new ValidationError('Empty bag', {})
    assert.equal(vEmptyBag.details, undefined)

    const vNonBagObj = new ValidationError('Plain obj details', { foo: 'bar' })
    assert.deepEqual(vNonBagObj.details, { foo: 'bar' })

    const unauth = new UnauthorizedError()
    assert.equal(unauth.name, 'UnauthorizedError')
    assert.equal(unauth.status, 401)
    assert.equal(unauth.code, 'UNAUTHORIZED')
    assert.equal(unauth.retryable, false)

    const forbidden = new ForbiddenError('No access', { details: { scope: 'admin' } })
    assert.equal(forbidden.name, 'ForbiddenError')
    assert.equal(forbidden.status, 403)
    assert.equal(forbidden.code, 'FORBIDDEN')
    assert.equal(forbidden.retryable, false)
    assert.deepEqual(forbidden.details, { scope: 'admin' })

    const notFound = new NotFoundError()
    assert.equal(notFound.name, 'NotFoundError')
    assert.equal(notFound.status, 404)
    assert.equal(notFound.code, 'NOT_FOUND')
    assert.equal(notFound.retryable, false)

    const conflict = new ConflictError('Duplicate')
    assert.equal(conflict.name, 'ConflictError')
    assert.equal(conflict.status, 409)
    assert.equal(conflict.code, 'CONFLICT')
    assert.equal(conflict.retryable, false)

    const rlNum = new RateLimitError('Slow down', 45)
    assert.equal(rlNum.name, 'RateLimitError')
    assert.equal(rlNum.status, 429)
    assert.equal(rlNum.code, 'RATE_LIMITED')
    assert.equal(rlNum.retryable, true)
    assert.equal(rlNum.retryAfterSec, 45)

    const rlObj = new RateLimitError('Quota', { retryAfterSec: 10, retryable: false })
    assert.equal(rlObj.retryAfterSec, 10)
    assert.equal(rlObj.retryable, false)

    const rlDef = new RateLimitError()
    assert.equal(rlDef.retryAfterSec, undefined)
    assert.equal(rlDef.retryable, true)

    const unavail = new ServiceUnavailableError()
    assert.equal(unavail.name, 'ServiceUnavailableError')
    assert.equal(unavail.status, 503)
    assert.equal(unavail.code, 'SERVICE_UNAVAILABLE')
    assert.equal(unavail.retryable, true)

    const unavailNonRetry = new ServiceUnavailableError('Maintenance', { retryable: false })
    assert.equal(unavailNonRetry.retryable, false)
  })

  it('toHttpError preserves SpectraError fields and safely converges unknown errors to 500', () => {
    const httpRateLimit = toHttpError(
      new RateLimitError('Too fast', { retryAfterSec: 30, requestKey: 'k1', suggestedTool: 'wait' }),
    )
    assert.deepEqual(httpRateLimit, {
      status: 429,
      code: 'RATE_LIMITED',
      message: 'Too fast',
      retryable: true,
      details: undefined,
      requestKey: 'k1',
      suggestedTool: 'wait',
      retryAfterSec: 30,
    })

    const httpRateLimitNoRetryAfter = toHttpError(new RateLimitError('Limited'))
    assert.equal('retryAfterSec' in httpRateLimitNoRetryAfter, false)

    const httpNotFound = toHttpError(new NotFoundError('Profile missing', { details: { id: 'p1' } }))
    assert.equal(httpNotFound.status, 404)
    assert.equal(httpNotFound.code, 'NOT_FOUND')
    assert.deepEqual(httpNotFound.details, { id: 'p1' })

    const unknownErr = new Error('SQLITE_CANTOPEN: /secret/internal/path/spectra.db')
    const httpUnknown = toHttpError(unknownErr)
    assert.deepEqual(httpUnknown, {
      status: 500,
      code: 'INTERNAL_ERROR',
      message: 'Internal server error',
      retryable: false,
      details: undefined,
      requestKey: undefined,
      suggestedTool: undefined,
    })

    assert.equal(toHttpError('raw string error').code, 'INTERNAL_ERROR')
    assert.equal(toHttpError(null).status, 500)
  })
})

describe('packages/core/redaction.mjs', () => {
  it('redacts all 6 categories of sensitive information in text', () => {
    // 1. URL credentials
    const urlText = 'Connecting via socks5://alice:SuperSecret99@proxy.internal:1080/api'
    const redactedUrl = redactSensitiveText(urlText)
    assert.equal(redactedUrl, 'Connecting via socks5://***:***@proxy.internal:1080/api')
    assert.ok(!redactedUrl.includes('alice') && !redactedUrl.includes('SuperSecret99'))

    // 2. HTTP sensitive headers
    const headers = [
      'Authorization: Bearer my-secret-bearer-token',
      'Proxy-Authorization: Basic dXNlcjpwYXNz',
      'Authorization: RawOpaqueToken123',
      'X-Api-Key: secret-api-key-val',
      'X-Auth-Token: secret-auth-token-val',
      'Cookie: session_id=abc123; csrf=def456',
      'Set-Cookie: sid=xyz789; HttpOnly; Secure',
    ].join('\n')
    const redactedHeaders = redactSensitiveText(headers)
    assert.ok(redactedHeaders.includes('Authorization: Bearer [REDACTED]'))
    assert.ok(redactedHeaders.includes('Proxy-Authorization: Basic [REDACTED]'))
    assert.ok(redactedHeaders.includes('Authorization: [REDACTED]'))
    assert.ok(redactedHeaders.includes('X-Api-Key: [REDACTED]'))
    assert.ok(redactedHeaders.includes('X-Auth-Token: [REDACTED]'))
    assert.ok(redactedHeaders.includes('Cookie: [REDACTED]'))
    assert.ok(redactedHeaders.includes('Set-Cookie: [REDACTED]'))
    assert.ok(!redactedHeaders.includes('my-secret-bearer-token'))
    assert.ok(!redactedHeaders.includes('dXNlcjpwYXNz'))
    assert.ok(!redactedHeaders.includes('RawOpaqueToken123'))
    assert.ok(!redactedHeaders.includes('abc123'))
    assert.ok(!redactedHeaders.includes('xyz789'))

    // 3. JWT
    const jwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
    assert.equal(redactSensitiveText(`token=${jwt}`), 'token=[REDACTED]')
    assert.equal(redactSensitiveText(`jwt ${jwt} end`), 'jwt [REDACTED] end')

    // 4. Query parameters
    const qs = 'https://api.example.com/v1?password=p1&token=t2&api_key=k3&access_token=a4&sig=s5&page=2'
    const redactedQs = redactSensitiveText(qs)
    assert.ok(redactedQs.includes('password=[REDACTED]'))
    assert.ok(redactedQs.includes('token=[REDACTED]'))
    assert.ok(redactedQs.includes('api_key=[REDACTED]'))
    assert.ok(redactedQs.includes('access_token=[REDACTED]'))
    assert.ok(redactedQs.includes('sig=[REDACTED]'))
    assert.ok(redactedQs.includes('page=2'))

    // 5. JSON text (double-quoted & single-quoted)
    const jsonDouble =
      '{"password":"p1","proxy_password":"p2","private_key":"pk","mnemonic":"w1 w2","ok":"keep"}'
    const redactedJsonDouble = redactSensitiveText(jsonDouble)
    assert.equal(
      redactedJsonDouble,
      '{"password":"[REDACTED]","proxy_password":"[REDACTED]","private_key":"[REDACTED]","mnemonic":"[REDACTED]","ok":"keep"}',
    )
    const jsonSingle = "{'seed_phrase': 'twelve words', 'refresh_token': 'rt_99', 'name': 'demo'}"
    assert.equal(
      redactSensitiveText(jsonSingle),
      "{'seed_phrase': '[REDACTED]', 'refresh_token': '[REDACTED]', 'name': 'demo'}",
    )

    // 6. Cloud / AI key prefixes
    const cloudKeys = 'openai=sk-proj123456 gh=ghp_abcd123456 aws=AKIAIOSFODNN7EXAMPLE slack=xoxb-12345-67890'
    const redactedCloud = redactSensitiveText(cloudKeys)
    assert.equal(redactedCloud, 'openai=[REDACTED] gh=[REDACTED] aws=[REDACTED] slack=[REDACTED]')
  })

  it('deeply redacts objects, nested sensitive keys, Dates, RegExps, Errors, circular refs, and max depth', () => {
    const dt = new Date('2026-01-01T00:00:00.000Z')
    const re = /abc/gi
    const innerErr = Object.assign(new Error('Failed with sk-secret12345'), { code: 'E_TEST' })

    const input = {
      user: 'alice',
      password: 'plain-password',
      proxy_password: 'proxy-password',
      'X-Api-Key': 'api-key-123',
      nested: {
        refreshToken: 'rt-secret',
        authorization: 'Bearer tok',
        url: 'https://bob:pw123@host.local/test',
        items: ['sk-abcdef123', { seedPhrase: 'alpha beta', keep: 42 }],
      },
      when: dt,
      pattern: re,
      err: innerErr,
      empty: null,
      undef: undefined,
      flag: true,
    }

    const out = /** @type {any} */ (redactObject(input))
    assert.equal(out.user, 'alice')
    assert.equal(out.password, '[REDACTED]')
    assert.equal(out.proxy_password, '[REDACTED]')
    assert.equal(out['X-Api-Key'], '[REDACTED]')
    assert.equal(out.nested.refreshToken, '[REDACTED]')
    assert.equal(out.nested.authorization, '[REDACTED]')
    assert.equal(out.nested.url, 'https://***:***@host.local/test')
    assert.equal(out.nested.items[0], '[REDACTED]')
    assert.equal(out.nested.items[1].seedPhrase, '[REDACTED]')
    assert.equal(out.nested.items[1].keep, 42)
    assert.ok(out.when instanceof Date && out.when.getTime() === dt.getTime() && out.when !== dt)
    assert.ok(out.pattern instanceof RegExp && out.pattern.source === 'abc' && out.pattern !== re)
    assert.deepEqual(out.err, { name: 'Error', message: 'Failed with [REDACTED]', code: 'E_TEST' })
    assert.equal(out.empty, null)
    assert.equal(out.undef, undefined)
    assert.equal(out.flag, true)

    // Circular reference protection
    const circular = /** @type {any} */ ({ name: 'root' })
    circular.self = circular
    const redactedCirc = /** @type {any} */ (redactObject(circular))
    assert.equal(redactedCirc.name, 'root')
    assert.equal(redactedCirc.self, '[Circular]')

    // Max depth (> 12) protection
    let deep = /** @type {any} */ ({ leaf: 'bottom' })
    for (let i = 0; i < 16; i++) {
      deep = { level: i, child: deep }
    }
    const redactedDeep = /** @type {any} */ (redactObject(deep))
    let cursor = redactedDeep
    let hitMaxDepth = false
    for (let i = 0; i < 18; i++) {
      if (cursor === '[MaxDepth]') {
        hitMaxDepth = true
        break
      }
      cursor = cursor.child
    }
    assert.equal(hitMaxDepth, true)

    // Invalid depth argument safely falls back to 0
    assert.deepEqual(redactObject({ password: 'x' }, -5), { password: '[REDACTED]' })
  })

  it('safeErrorText extracts and redacts both Error and non-Error inputs', () => {
    const err = new Error('Proxy http://u:p@127.0.0.1:8080 failed with ghp_12345678')
    assert.equal(safeErrorText(err), 'Proxy http://***:***@127.0.0.1:8080 failed with [REDACTED]')
    assert.equal(safeErrorText('AKIAIOSFODNN7EXAMPLE leaked'), '[REDACTED] leaked')
  })
})

describe('packages/core/schema.mjs', () => {
  it('validates strings (trim, min, max, regex, uuid, url, ianaTimezone)', () => {
    const trimmed = s.string().trim().min(2).max(5)
    assert.equal(trimmed.parse('  abc  '), 'abc')
    assert.equal(trimmed.safeParse(' a ').success, false)
    assert.equal(trimmed.safeParse('abcdef').success, false)
    assert.equal(trimmed.safeParse(123).success, false)

    const reSchema = s.string().regex(/^[a-z]+$/g, 'letters only')
    assert.equal(reSchema.parse('hello'), 'hello')
    assert.equal(reSchema.parse('world'), 'world') // verifies lastIndex reset
    const reFail = reSchema.safeParse('123')
    assert.equal(reFail.success, false)
    assert.equal(reFail.issues[0].message, 'letters only')

    const reDefaultMsg = s.string().regex(/^\d+$/)
    assert.match(reDefaultMsg.safeParse('abc').issues[0].message, /must match pattern/)
    assert.throws(() => s.string().regex(/** @type {any} */ ('not-regex')), TypeError)

    const uuidSchema = s.string().uuid()
    assert.equal(
      uuidSchema.parse('550e8400-e29b-41d4-a716-446655440000'),
      '550e8400-e29b-41d4-a716-446655440000',
    )
    assert.equal(uuidSchema.safeParse('not-a-uuid').success, false)

    const urlSchema = s.string().url()
    assert.equal(urlSchema.parse('https://example.com/a'), 'https://example.com/a')
    assert.equal(urlSchema.safeParse('javascript:alert(1)').success, false)
    assert.equal(urlSchema.safeParse('ftp://example.com').success, false)
    assert.equal(urlSchema.safeParse('not a url').success, false)

    const customProtoUrl = s.string().url({ protocols: ['socks5:'] })
    assert.equal(customProtoUrl.parse('socks5://127.0.0.1:1080'), 'socks5://127.0.0.1:1080')
    assert.equal(customProtoUrl.safeParse('https://example.com').success, false)

    const tzSchema = s.string().ianaTimezone()
    assert.equal(tzSchema.parse('UTC'), 'UTC')
    assert.equal(tzSchema.parse('GMT'), 'GMT')
    assert.equal(tzSchema.parse('Asia/Shanghai'), 'Asia/Shanghai')
    assert.equal(tzSchema.safeParse('Mars/Olympus').success, false)
    assert.equal(tzSchema.safeParse('Invalid Zone').success, false)
  })

  it('validates number, integer, boolean, enum, literal, array, object, record, union, and any', () => {
    const num = s.number().min(0).max(10)
    assert.equal(num.parse(5.5), 5.5)
    assert.equal(num.safeParse(Number.NaN).success, false)
    assert.equal(num.safeParse(Number.POSITIVE_INFINITY).success, false)
    assert.equal(num.safeParse(Number.NEGATIVE_INFINITY).success, false)
    assert.equal(num.safeParse(-1).success, false)
    assert.equal(num.safeParse(11).success, false)
    assert.equal(num.safeParse('5').success, false)

    const intSchema = s.integer().min(1).max(100)
    assert.equal(intSchema.parse(42), 42)
    assert.equal(intSchema.safeParse(4.2).success, false)

    const boolSchema = s.boolean()
    assert.equal(boolSchema.parse(true), true)
    assert.equal(boolSchema.safeParse('true').success, false)

    const enumSchema = s.enum(['a', 'b'])
    assert.equal(enumSchema.parse('a'), 'a')
    assert.equal(enumSchema.safeParse('c').success, false)
    assert.throws(() => s.enum([]), TypeError)

    const litSchema = s.literal('fixed')
    assert.equal(litSchema.parse('fixed'), 'fixed')
    assert.equal(litSchema.safeParse('other').success, false)

    const arrSchema = s.array(s.integer()).min(1).max(3)
    assert.deepEqual(arrSchema.parse([1, 2]), [1, 2])
    assert.equal(arrSchema.safeParse('nope').success, false)
    assert.equal(arrSchema.safeParse([]).success, false)
    assert.equal(arrSchema.safeParse([1, 2, 3, 4]).success, false)
    const arrItemFail = arrSchema.safeParse([1, 'bad'])
    assert.equal(arrItemFail.success, false)
    assert.equal(arrItemFail.issues[0].pathString, '[1]')
    assert.throws(() => s.array(/** @type {any} */ ({})), TypeError)

    // Strict object rejects missing required keys and unrecognized keys
    const strictObj = s.object({
      name: s.string().min(1),
      port: s.integer().default(8080),
      note: s.string().optional(),
    })
    assert.deepEqual(strictObj.parse({ name: 'p1' }), { name: 'p1', port: 8080 })
    const missingRes = strictObj.safeParse({})
    assert.equal(missingRes.success, false)
    assert.equal(missingRes.issues[0].code, 'REQUIRED')
    assert.equal(missingRes.issues[0].pathString, 'name')

    const extraRes = strictObj.safeParse({ name: 'p1', unknownKey: 123 })
    assert.equal(extraRes.success, false)
    assert.equal(extraRes.issues[0].code, 'UNRECOGNIZED_KEY')
    assert.equal(strictObj.safeParse(null).success, false)
    assert.equal(strictObj.safeParse([]).success, false)

    // Non-strict object preserves extra keys except forbidden prototype keys
    const looseObj = s.object({ name: s.string() }, { strict: false })
    const looseInput = Object.assign(Object.create(null), { name: 'x', extra: 1, constructor: 'evil' })
    assert.deepEqual(looseObj.parse(looseInput), { name: 'x', extra: 1 })

    assert.throws(() => s.object(/** @type {any} */ (null)), TypeError)
    assert.throws(() => s.object({ bad: /** @type {any} */ (123) }), TypeError)

    // Record schema
    const recSchema = s.record(s.integer())
    assert.deepEqual(recSchema.parse({ a: 1, b: 2 }), { a: 1, b: 2 })
    assert.equal(recSchema.safeParse({ a: 'bad' }).success, false)
    assert.equal(recSchema.safeParse([]).success, false)
    assert.throws(() => s.record(/** @type {any} */ ('bad')), TypeError)

    // Union schema
    const unionSchema = s.union([s.string(), s.integer()])
    assert.equal(unionSchema.parse('hi'), 'hi')
    assert.equal(unionSchema.parse(9), 9)
    assert.equal(unionSchema.safeParse(false).success, false)
    assert.throws(() => s.union([]), TypeError)
    assert.throws(() => s.union([/** @type {any} */ (1)]), TypeError)

    // Any schema
    const anySchema = s.any()
    assert.equal(anySchema.parse(undefined), undefined)
    assert.equal(anySchema.parse(null), null)
    assert.deepEqual(anySchema.parse({ x: 1 }), { x: 1 })
  })

  it('supports optional, nullable, default (cloned & factory), refine with string or array path without path.reduce error', () => {
    const defaultObj = s.array(s.string()).default(['init'])
    const a1 = defaultObj.parse(undefined)
    a1.push('mutated')
    const a2 = defaultObj.parse(undefined)
    assert.deepEqual(a2, ['init'])

    let count = 0
    const fnDefault = s.integer().default(() => ++count)
    assert.equal(fnDefault.parse(undefined), 1)
    assert.equal(fnDefault.parse(undefined), 2)

    const optNull = s.string().optional().nullable()
    assert.equal(optNull.parse(undefined), undefined)
    assert.equal(optNull.parse(null), null)
    assert.equal(optNull.parse('ok'), 'ok')

    // refine with string message (2-arg form)
    const rStringMsg = s
      .object({ min: s.number(), max: s.number() })
      .refine((v) => v.min <= v.max, 'min must be <= max')
    const r1 = rStringMsg.safeParse({ min: 10, max: 2 })
    assert.equal(r1.success, false)
    assert.equal(r1.issues[0].pathString, '(root)')
    assert.equal(r1.issues[0].message, 'min must be <= max')

    // refine with string path + message (3-arg form)
    const rStringPath = s
      .object({ min: s.number(), max: s.number() })
      .refine((v) => v.min <= v.max, 'max', 'max too small')
    const r2 = rStringPath.safeParse({ min: 10, max: 2 })
    assert.equal(r2.success, false)
    assert.deepEqual(r2.issues[0].path, ['max'])
    assert.equal(r2.issues[0].pathString, 'max')
    assert.equal(r2.issues[0].message, 'max too small')

    // refine with array path + message
    const rArrayPath = s
      .object({ proxy: s.object({ port: s.integer() }) })
      .refine((v) => v.proxy.port > 0, ['proxy', 'port'], 'port must be positive')
    const r3 = rArrayPath.safeParse({ proxy: { port: 0 } })
    assert.equal(r3.success, false)
    assert.deepEqual(r3.issues[0].path, ['proxy', 'port'])
    assert.equal(r3.issues[0].pathString, 'proxy.port')

    // refine with throwing predicate & non-array pathArg
    const rThrow = s.string().refine(
      () => {
        throw new Error('boom')
      },
      /** @type {any} */ (42),
    )
    const r4 = rThrow.safeParse('abc')
    assert.equal(r4.success, false)
    assert.equal(r4.issues[0].message, 'Refinement check failed')

    assert.throws(() => s.string().refine(/** @type {any} */ ('not-fn')), TypeError)

    // parse() throws ValidationError with multiple issues summary
    const multi = s.object({ a: s.string(), b: s.integer(), c: s.boolean() })
    assert.throws(
      () => multi.parse({}),
      (err) => {
        assert.ok(err instanceof ValidationError)
        assert.match(err.message, /\(\+2 more issues\)/)
        assert.equal(Array.isArray(err.details), true)
        return true
      },
    )

    // BaseSchema direct _parseValue throws
    const base = new BaseSchema()
    assert.throws(() => base.parse('x'), /must be implemented/)
  })

  it('generates valid JSON Schema via toJsonSchema()', () => {
    const complex = s
      .object({
        id: s.string().uuid().describe('Profile UUID'),
        url: s.string().url().nullable(),
        tag: s
          .string()
          .min(1)
          .max(16)
          .regex(/^[a-z]+$/),
        count: s.integer().min(0).max(100).default(1),
        ratio: s.number(),
        active: s.boolean(),
        mode: s.enum(['fast', 'safe']).nullable(),
        level: s.enum([1, 2, 3]),
        kind: s.literal('v2'),
        tags: s.array(s.string()).min(0).max(5),
        meta: s.record(s.any()),
        choice: s.union([s.string(), s.integer()]),
        opt: s.string().optional(),
      })
      .describe('Root schema')

    const json = /** @type {any} */ (complex.toJsonSchema())
    assert.equal(json.type, 'object')
    assert.equal(json.description, 'Root schema')
    assert.equal(json.additionalProperties, false)
    assert.equal(json.properties.id.format, 'uuid')
    assert.equal(json.properties.id.description, 'Profile UUID')
    assert.deepEqual(json.properties.url.type, ['string', 'null'])
    assert.equal(json.properties.url.format, 'uri')
    assert.equal(json.properties.tag.pattern, '^[a-z]+$')
    assert.equal(json.properties.count.type, 'integer')
    assert.equal(json.properties.count.default, 1)
    assert.equal(json.properties.mode.anyOf.length, 2)
    assert.equal(json.properties.level.type, 'number')
    assert.equal(json.properties.kind.const, 'v2')
    assert.equal(json.properties.tags.minItems, 0)
    assert.equal(json.properties.tags.maxItems, 5)
    assert.deepEqual(json.properties.meta.additionalProperties, {})
    assert.equal(json.properties.choice.anyOf.length, 2)
    assert.ok(!json.required.includes('count'))
    assert.ok(!json.required.includes('opt'))
    assert.ok(json.required.includes('id'))
  })
})

describe('packages/core/paths.mjs', () => {
  it('resolves data/vault/runtime/logs/ipc paths across win32, darwin, and linux', () => {
    // SPECTRA_DATA_DIR override takes precedence
    const overrideWin = resolveDataDir({
      platform: 'win32',
      env: { SPECTRA_DATA_DIR: 'D:\\CustomSpectra', LOCALAPPDATA: 'C:\\Ignored' },
      homeDir: 'C:\\Users\\Alice',
    })
    assert.equal(overrideWin, 'D:\\CustomSpectra')

    const overrideLinux = resolveDataDir({
      platform: 'linux',
      env: { SPECTRA_DATA_DIR: '/srv/spectra' },
      homeDir: '/home/alice',
    })
    assert.equal(overrideLinux, '/srv/spectra')

    // Windows with LOCALAPPDATA and fallback
    assert.equal(
      resolveDataDir({
        platform: 'win32',
        env: { LOCALAPPDATA: 'C:\\Users\\Alice\\AppData\\Local' },
        homeDir: 'C:\\Users\\Alice',
      }),
      'C:\\Users\\Alice\\AppData\\Local\\Spectra',
    )
    assert.equal(
      resolveDataDir({ platform: 'win32', env: {}, homeDir: 'C:\\Users\\Alice' }),
      'C:\\Users\\Alice\\AppData\\Local\\Spectra',
    )

    // macOS
    assert.equal(
      resolveDataDir({ platform: 'darwin', env: {}, homeDir: '/Users/alice' }),
      '/Users/alice/Library/Application Support/Spectra',
    )

    // Linux with XDG_DATA_HOME and fallback
    assert.equal(
      resolveDataDir({ platform: 'linux', env: { XDG_DATA_HOME: '/data/xdg' }, homeDir: '/home/alice' }),
      '/data/xdg/spectra',
    )
    assert.equal(
      resolveDataDir({ platform: 'linux', env: {}, homeDir: '/home/alice' }),
      '/home/alice/.local/share/spectra',
    )

    // Subdirectories
    const linuxOpts = { platform: 'linux', env: {}, homeDir: '/home/alice' }
    assert.equal(resolveVaultDir(linuxOpts), '/home/alice/.local/share/spectra/vault')
    assert.equal(resolveRuntimeDir(linuxOpts), '/home/alice/.local/share/spectra/runtime')
    assert.equal(resolveLogsDir(linuxOpts), '/home/alice/.local/share/spectra/logs')
    assert.equal(resolveIpcPath(linuxOpts), '/home/alice/.local/share/spectra/runtime/daemon.sock')

    // Windows named pipe is deterministic and case-insensitive on dataDir
    const pipe1 = resolveIpcPath({
      platform: 'win32',
      env: { SPECTRA_DATA_DIR: 'C:\\Spectra\\Data' },
    })
    const pipe2 = resolveIpcPath({
      platform: 'win32',
      env: { SPECTRA_DATA_DIR: 'c:\\spectra\\data' },
    })
    assert.match(pipe1, /^\\\\\.\\pipe\\spectra-v2-[0-9a-f]{8}$/)
    assert.equal(pipe1, pipe2)
  })

  it('restrictPathAcl handles invalid, missing, file, and directory paths safely', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-paths-acl-'))
    try {
      assert.equal(restrictPathAcl('').ok, false)
      assert.equal(restrictPathAcl(/** @type {any} */ (null)).method, 'noop')
      assert.equal(restrictPathAcl(join(tmp, 'does-not-exist')).ok, false)

      const filePath = join(tmp, 'secret.txt')
      writeFileSync(filePath, 'top-secret', 'utf8')
      const fileAcl = restrictPathAcl(filePath)
      assert.equal(fileAcl.ok, true)
      assert.equal(fileAcl.method, process.platform === 'win32' ? 'icacls' : 'chmod')

      const dirPath = join(tmp, 'secure-dir')
      mkdirSync(dirPath)
      const dirAcl = restrictPathAcl(dirPath)
      assert.equal(dirAcl.ok, true)
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it('atomicWriteFile and atomicWriteJson write atomically without leaving .tmp files', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'spectra-atomic-'))
    try {
      const nestedFile = join(tmp, 'sub', 'config.txt')
      atomicWriteFile(nestedFile, 'hello-v1', { restrictAcl: true })
      assert.equal(readFileSync(nestedFile, 'utf8'), 'hello-v1')

      // Overwrite with Uint8Array
      atomicWriteFile(nestedFile, Buffer.from('hello-v2', 'utf8'))
      assert.equal(readFileSync(nestedFile, 'utf8'), 'hello-v2')

      // Atomic JSON write
      const jsonFile = join(tmp, 'sub', 'data.json')
      atomicWriteJson(jsonFile, { a: 1, b: 'ok' }, { restrictAcl: true })
      const rawJson = readFileSync(jsonFile, 'utf8')
      assert.ok(rawJson.endsWith('\n'))
      assert.deepEqual(JSON.parse(rawJson), { a: 1, b: 'ok' })

      atomicWriteJson(jsonFile, { compact: true }, { spaces: 0 })
      assert.equal(readFileSync(jsonFile, 'utf8'), '{"compact":true}\n')

      // Failure path (target is an existing directory) cleans up .tmp file
      const dirTarget = join(tmp, 'sub', 'existing-dir')
      mkdirSync(dirTarget)
      assert.throws(() => atomicWriteFile(dirTarget, 'should-fail'))

      // Verify zero .tmp residual files
      const entries = readdirSync(join(tmp, 'sub'))
      const leftovers = entries.filter((name) => name.includes('.tmp.'))
      assert.deepEqual(leftovers, [])
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
