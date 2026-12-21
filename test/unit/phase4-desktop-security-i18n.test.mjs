import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'
import vm from 'node:vm'
import { gzipSync } from 'node:zlib'

const ROOT = resolve(import.meta.dirname, '../..')
const APP_DIR = join(ROOT, 'app')
const appRequire = createRequire(join(APP_DIR, 'package.json'))
const esbuild = appRequire('esbuild')

/**
 * 使用 esbuild 将 TypeScript 模块打包到内存并以受控 mock electron 加载，用于真实行为测试。
 * @param {string} entryPath
 * @param {Record<string, unknown>} [moduleMocks]
 */
async function loadTsModuleInVm(entryPath, moduleMocks = {}) {
  const result = await esbuild.build({
    entryPoints: [entryPath],
    bundle: true,
    write: false,
    platform: 'node',
    format: 'cjs',
    target: 'node22',
    external: ['electron'],
  })
  const code = result.outputFiles[0].text
  const mod = { exports: {} }
  const customRequire = (specifier) => {
    if (Object.hasOwn(moduleMocks, specifier)) {
      return moduleMocks[specifier]
    }
    return appRequire(specifier)
  }
  const fn = new vm.Script(`(function (exports, require, module, __filename, __dirname) {\n${code}\n})`, {
    filename: entryPath,
  }).runInThisContext()
  fn(mod.exports, customRequire, mod, entryPath, resolve(entryPath, '..'))
  return mod.exports
}

/**
 * 解析 CSS 块中全部自定义属性（--token: value）。
 * @param {string} css
 * @param {RegExp} selectorRe
 */
function parseCssCustomProperties(css, selectorRe) {
  const tokens = new Map()
  const blockRe = /([^{}]+)\{([^{}]+)\}/g
  for (const match of css.matchAll(blockRe)) {
    const selector = match[1].trim()
    const body = match[2]
    if (!selectorRe.test(selector)) continue
    for (const propMatch of body.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
      tokens.set(propMatch[1].trim(), propMatch[2].trim())
    }
  }
  return tokens
}

/**
 * 将 CSP 策略串解析为 directive -> value 映射。
 * @param {string} policy
 */
function parseCspDirectives(policy) {
  const map = new Map()
  for (const part of policy.split(';')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const spaceIdx = trimmed.indexOf(' ')
    if (spaceIdx === -1) map.set(trimmed, '')
    else map.set(trimmed.slice(0, spaceIdx), trimmed.slice(spaceIdx + 1).trim())
  }
  return map
}

describe('Phase 4 Unit — 桌面端行为安全、IPC Zod 契约、i18n/Token 与真实产物审计', () => {
  it('中英文语言包 zh-CN.json 与 en-US.json 100% 键对称、无空值且插值占位符一致', () => {
    const zh = JSON.parse(readFileSync(join(APP_DIR, 'renderer/i18n/zh-CN.json'), 'utf8'))
    const en = JSON.parse(readFileSync(join(APP_DIR, 'renderer/i18n/en-US.json'), 'utf8'))

    const zhKeys = Object.keys(zh).sort()
    const enKeys = Object.keys(en).sort()
    assert.ok(zhKeys.length >= 60, `预期至少 60 个 i18n 键，实得 ${zhKeys.length}`)
    assert.deepEqual(zhKeys, enKeys, 'zh-CN 与 en-US 的 i18n 键必须 100% 对称')

    const extractPlaceholders = (text) => [...text.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort()

    for (const key of zhKeys) {
      assert.equal(typeof zh[key], 'string', `zh-CN[${key}] 必须为字符串`)
      assert.equal(typeof en[key], 'string', `en-US[${key}] 必须为字符串`)
      assert.ok(zh[key].trim().length > 0, `zh-CN[${key}] 不能为空`)
      assert.ok(en[key].trim().length > 0, `en-US[${key}] 不能为空`)
      assert.deepEqual(
        extractPlaceholders(zh[key]),
        extractPlaceholders(en[key]),
        `i18n[${key}] 中英文占位符必须一致`,
      )
    }
  })

  it('CSS Design Tokens 结构化解析：浅色与深色均定义全量核心变量且主题色值真实区分', () => {
    const css = readFileSync(join(APP_DIR, 'renderer/styles/tokens.css'), 'utf8')
    const lightTokens = parseCssCustomProperties(css, /:root\b/)
    const darkTokens = parseCssCustomProperties(css, /\[data-theme=['"]dark['"]\]/)

    const requiredTokens = [
      '--bg-canvas',
      '--bg-surface',
      '--bg-elevated',
      '--text-primary',
      '--text-secondary',
      '--accent',
      '--status-running',
      '--status-danger',
    ]

    for (const token of requiredTokens) {
      assert.ok(lightTokens.has(token), `浅色 :root 缺少必要变量 ${token}`)
      assert.ok(darkTokens.has(token), `深色 [data-theme="dark"] 缺少必要变量 ${token}`)
      assert.ok(lightTokens.get(token).length > 0, `浅色 ${token} 值不能为空`)
      assert.ok(darkTokens.get(token).length > 0, `深色 ${token} 值不能为空`)
    }

    assert.notEqual(
      lightTokens.get('--bg-canvas'),
      darkTokens.get('--bg-canvas'),
      '浅色与深色 --bg-canvas 必须不同',
    )
    assert.notEqual(
      lightTokens.get('--text-primary'),
      darkTokens.get('--text-primary'),
      '浅色与深色 --text-primary 必须不同',
    )
  })

  it('IPC_SCHEMAS 真实 Zod 行为校验：放行合法入参并严格拒绝空值/超长/未知字段/非法枚举', async () => {
    const contracts = await loadTsModuleInVm(join(APP_DIR, 'shared/ipc-contracts.ts'))
    const { IPC_CHANNELS, IPC_SCHEMAS } = contracts

    // 1. 合法入参全部通过
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_CREATE].safeParse({
        name: 'Shop-US-01',
        groupName: 'US',
        kernelId: null,
        proxy: { type: 'socks5', host: '127.0.0.1', port: 1080 },
        fingerprint: {
          platform: 'windows',
          platformVersion: '15.0.0',
          webrtcPolicy: 'proxy_only',
          browserDeviceMemoryGb: 8,
        },
        startUrls: ['https://example.com'],
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_UPDATE].safeParse({
        id: 'prof-1',
        patch: { favorite: true, groupName: 'VIP' },
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_CREATE].safeParse({
        name: 'Daily Run',
        profileId: 'prof-1',
        taskKind: 'launch',
        scheduleKind: 'cron',
        scheduleExpr: '0 9 * * *',
        timezone: 'Asia/Shanghai',
        enabled: true,
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_UPDATE].safeParse({
        id: 'task-1',
        patch: { enabled: false, maxRetries: 3 },
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.MCP_POLICY_UPDATE].safeParse({
        enabled: true,
        defaultAccess: 'deny',
        allowProfileCreation: false,
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.MCP_PERMISSIONS_SET].safeParse({
        profileId: 'prof-1',
        enabled: true,
        capabilities: ['read', 'interact'],
        domainAllow: ['example.com'],
        domainBlock: ['evil.test'],
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.MCP_EMERGENCY_STOP].safeParse({
        reason: 'operator_stop',
        closeBrowsers: true,
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_START].safeParse({
        masterProfileId: 'm1',
        followerProfileIds: ['f1', 'f2'],
        settings: { syncClicks: true, delayMinMs: 0, delayMaxMs: 80 },
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_LAYOUT].safeParse({
        action: 'tile',
        profileIds: ['m1', 'f1'],
        layout: 'grid',
      }).success,
      true,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_TABS].safeParse({
        action: 'same_tabs',
        masterProfileId: 'm1',
        followerProfileIds: ['f1'],
      }).success,
      true,
    )

    // 2. 恶意/越界/未知字段/非法类型入参必须被 Zod 拒绝
    assert.equal(IPC_SCHEMAS[IPC_CHANNELS.PROFILES_GET].safeParse({ id: '' }).success, false)
    assert.equal(IPC_SCHEMAS[IPC_CHANNELS.PROFILES_GET].safeParse({ id: 'a'.repeat(200) }).success, false)
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.PROFILES_UPDATE].safeParse({
        id: 'prof-1',
        patch: { injectedSql: 'DROP TABLE profiles' },
      }).success,
      false,
      'PROFILES_UPDATE patch 必须拒绝白名单外未知字段',
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_CREATE].safeParse({
        name: 'Evil',
        profileId: 'prof-1',
        scheduleExpr: '* * * * *',
        arbitraryCmd: 'calc.exe',
      }).success,
      false,
      'SCHEDULER_CREATE 必须拒绝未知字段',
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SCHEDULER_UPDATE].safeParse({
        id: 'task-1',
        patch: { unknownFlag: true },
      }).success,
      false,
      'SCHEDULER_UPDATE 必须拒绝未知字段',
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.MCP_POLICY_UPDATE].safeParse({
        defaultAccess: 'root_all',
      }).success,
      false,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.MCP_POLICY_UPDATE].safeParse({
        enabled: true,
        evilBypass: true,
      }).success,
      false,
      'MCP_POLICY_UPDATE 必须拒绝未知字段',
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.MCP_PERMISSIONS_SET].safeParse({
        profileId: 'prof-1',
        enabled: true,
        capabilities: ['super_root'],
        domainAllow: [],
        domainBlock: [],
      }).success,
      false,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_START].safeParse({
        masterProfileId: 'm1',
        followerProfileIds: ['f1'],
        settings: { delayMaxMs: 999999, shellInject: true },
      }).success,
      false,
      'SYNC_START settings 必须拒绝越界与未知字段',
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_LAYOUT].safeParse({
        action: 'tile',
        profileIds: ['m1'],
        extraField: 'bad',
      }).success,
      false,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.SYNC_TABS].safeParse({
        action: 'eval_js',
        url: 'javascript:alert(1)',
      }).success,
      false,
    )
    assert.equal(
      IPC_SCHEMAS[IPC_CHANNELS.MCP_EMERGENCY_STOP].safeParse({
        reason: 'x'.repeat(500),
      }).success,
      false,
    )
  })

  it('window.ts 与 ipc-guard.ts 真实行为测试：权限全拒、严格生产 CSP、精确 file:// 源帧与 webContents 绑定', async () => {
    let permissionReqHandler = null
    let permissionCheckHandler = null
    let headersHandler = null
    let windowOptions = null
    const webContentsListeners = new Map()
    let windowOpenHandler = null
    const ipcHandlers = new Map()

    class MockBrowserWindow {
      constructor(opts) {
        windowOptions = opts
        this.webContents = {
          on: (event, fn) => webContentsListeners.set(event, fn),
          setWindowOpenHandler: (fn) => {
            windowOpenHandler = fn
          },
        }
      }
      on() {}
      once() {}
      loadURL() {}
      loadFile() {}
      hide() {}
      show() {}
    }

    const mockElectron = {
      BrowserWindow: MockBrowserWindow,
      session: {
        defaultSession: {
          setPermissionRequestHandler: (fn) => {
            permissionReqHandler = fn
          },
          setPermissionCheckHandler: (fn) => {
            permissionCheckHandler = fn
          },
          webRequest: {
            onHeadersReceived: (fn) => {
              headersHandler = fn
            },
          },
        },
      },
      shell: { openExternal: async () => {} },
      ipcMain: {
        removeHandler: (ch) => ipcHandlers.delete(ch),
        handle: (ch, fn) => ipcHandlers.set(ch, fn),
      },
    }

    const windowMod = await loadTsModuleInVm(join(APP_DIR, 'main/window.ts'), { electron: mockElectron })
    const guardMod = await loadTsModuleInVm(join(APP_DIR, 'main/ipc-guard.ts'), { electron: mockElectron })
    const contracts = await loadTsModuleInVm(join(APP_DIR, 'shared/ipc-contracts.ts'))

    // 1. 生产态 CSP 策略解析验证
    const prodCsp = windowMod.buildCspPolicy()
    const directives = parseCspDirectives(prodCsp)
    assert.equal(directives.get('default-src'), "'self'")
    assert.equal(directives.get('script-src'), "'self'")
    assert.equal(directives.get('connect-src'), "'self'", '生产态 connect-src 必须严格为 self')
    assert.equal(directives.get('object-src'), "'none'")
    assert.equal(directives.get('base-uri'), "'none'")
    assert.equal(directives.get('frame-ancestors'), "'none'")
    assert.equal(directives.get('form-action'), "'none'")

    // 2. createMainWindow 安全配置与权限默认全拒验证
    const rendererPath = join(APP_DIR, 'dist/renderer/index.html')
    const { allowedOrigins } = windowMod.createMainWindow({
      preloadPath: join(APP_DIR, 'dist/preload/index.cjs'),
      rendererHtmlPath: rendererPath,
      onCloseToTray: () => false,
    })

    assert.equal(windowOptions.webPreferences.sandbox, true)
    assert.equal(windowOptions.webPreferences.contextIsolation, true)
    assert.equal(windowOptions.webPreferences.nodeIntegration, false)
    assert.equal(windowOptions.webPreferences.webSecurity, true)
    assert.equal(windowOptions.webPreferences.allowRunningInsecureContent, false)
    assert.equal(windowOptions.webPreferences.webviewTag, false)
    assert.equal(windowOptions.webPreferences.navigateOnDragDrop, false)

    assert.equal(typeof permissionReqHandler, 'function', '必须注册 setPermissionRequestHandler')
    assert.equal(typeof permissionCheckHandler, 'function', '必须注册 setPermissionCheckHandler')
    for (const perm of ['media', 'geolocation', 'notifications', 'clipboard-read']) {
      let granted = true
      permissionReqHandler(null, perm, (res) => {
        granted = res
      })
      assert.equal(granted, false, `权限请求 ${perm} 必须默认拒绝`)
    }
    assert.equal(permissionCheckHandler(), false, 'setPermissionCheckHandler 必须返回 false')

    // 校验 onHeadersReceived 注入生产 CSP
    let injectedHeaders = null
    headersHandler({ responseHeaders: {} }, (res) => {
      injectedHeaders = res.responseHeaders
    })
    assert.equal(injectedHeaders['Content-Security-Policy'][0], prodCsp)

    // 校验 will-navigate / will-redirect 拒绝同目录其它 HTML 与外域
    const fileUrl = allowedOrigins[0]
    for (const evName of ['will-navigate', 'will-redirect']) {
      const handler = webContentsListeners.get(evName)
      assert.equal(typeof handler, 'function')
      let preventedExternal = false
      handler({ preventDefault: () => (preventedExternal = true) }, 'https://evil.example.com')
      assert.equal(preventedExternal, true, `${evName} 必须阻止外域导航`)

      let preventedSibling = false
      handler({ preventDefault: () => (preventedSibling = true) }, `${fileUrl}.evil.html`)
      assert.equal(preventedSibling, true, `${evName} 必须阻止同前缀其它文件导航`)

      let preventedSelfHash = false
      handler({ preventDefault: () => (preventedSelfHash = true) }, `${fileUrl}#profiles`)
      assert.equal(preventedSelfHash, false, `${evName} 应放行同页 hash 路由`)
    }

    assert.deepEqual(windowOpenHandler({ url: 'https://evil.example.com' }), { action: 'deny' })

    // 3. validateSenderFrame 精确比对 file://（拒同前缀绕过、拒嵌套 iframe、拒已销毁帧）
    const okFrame = { isDestroyed: () => false, parent: null, url: fileUrl }
    assert.equal(guardMod.validateSenderFrame(okFrame, allowedOrigins), true)
    assert.equal(guardMod.validateSenderFrame({ ...okFrame, url: `${fileUrl}#sync` }, allowedOrigins), true)
    assert.equal(
      guardMod.validateSenderFrame({ ...okFrame, url: `${fileUrl}?lang=en` }, allowedOrigins),
      true,
    )
    assert.equal(
      guardMod.validateSenderFrame({ ...okFrame, url: `${fileUrl}.evil.html` }, allowedOrigins),
      false,
      '严禁裸 startsWith 放行同前缀其它 HTML',
    )
    assert.equal(
      guardMod.validateSenderFrame(
        { ...okFrame, url: fileUrl.replace('index.html', 'evil.html') },
        allowedOrigins,
      ),
      false,
    )
    assert.equal(
      guardMod.validateSenderFrame({ ...okFrame, parent: okFrame }, allowedOrigins),
      false,
      '必须拒绝嵌套 iframe',
    )
    assert.equal(guardMod.validateSenderFrame({ ...okFrame, isDestroyed: () => true }, allowedOrigins), false)

    // 4. registerSecureIpc 强制校验 expectedWebContents + Zod + 错误脱敏
    const expectedWc = { id: 1 }
    const foreignWc = { id: 2 }
    guardMod.registerSecureIpc(
      contracts.IPC_CHANNELS.PROFILES_GET,
      contracts.IPC_SCHEMAS[contracts.IPC_CHANNELS.PROFILES_GET],
      ({ id }) => {
        if (id === 'boom') {
          throw new Error('Auth failed: authorization: Bearer secret123 http://user:pass@1.2.3.4:8080')
        }
        return { id }
      },
      () => allowedOrigins,
      () => expectedWc,
    )

    const handler = ipcHandlers.get(contracts.IPC_CHANNELS.PROFILES_GET)
    const wrongSenderRes = await handler({ sender: foreignWc, senderFrame: okFrame }, { id: 'p1' })
    assert.equal(wrongSenderRes.ok, false)
    assert.equal(wrongSenderRes.code, 'FORBIDDEN_SENDER')

    const badPayloadRes = await handler({ sender: expectedWc, senderFrame: okFrame }, { id: '' })
    assert.equal(badPayloadRes.ok, false)
    assert.equal(badPayloadRes.code, 'VALIDATION_ERROR')

    const okRes = await handler({ sender: expectedWc, senderFrame: okFrame }, { id: 'p1' })
    assert.deepEqual(okRes, { ok: true, data: { id: 'p1' } })

    const errRes = await handler({ sender: expectedWc, senderFrame: okFrame }, { id: 'boom' })
    assert.equal(errRes.ok, false)
    assert.equal(errRes.message.includes('secret123'), false, '错误消息必须脱敏 Authorization')
    assert.equal(errRes.message.includes('user:pass'), false, '错误消息必须脱敏代理凭据')
  })

  it('after-pack.mjs 二进制缺失时必须抛错阻断打包（绝不静默跳过 Fuses）', async () => {
    const afterPackMod = await import(pathToFileURL(join(APP_DIR, 'scripts/after-pack.mjs')).href)
    await assert.rejects(
      () =>
        afterPackMod.default({
          appOutDir: join(APP_DIR, 'non-existent-out-dir-for-test'),
          electronPlatformName: 'darwin',
          packager: {
            executableName: 'spectra',
            appInfo: { productFilename: 'Spectra' },
          },
        }),
      /Electron binary not found/,
      'after-pack 找不到目标二进制时必须抛错阻断打包',
    )
  })

  it('真实构建产物行为与体积审计：Preload CJS 沙箱执行、Renderer HTML/CSP/gzip <= 300KB 与 ASAR 8 文件清单', async () => {
    const appPkg = JSON.parse(readFileSync(join(APP_DIR, 'package.json'), 'utf8'))
    assert.equal(appPkg.devDependencies.electron, '45.8.2', '必须精确锁定 electron@45.8.2')

    const mainBundle = join(APP_DIR, 'dist/main/index.cjs')
    const preloadBundle = join(APP_DIR, 'dist/preload/index.cjs')
    const rendererHtml = join(APP_DIR, 'dist/renderer/index.html')
    const assetsDir = join(APP_DIR, 'dist/renderer/assets')

    assert.ok(existsSync(mainBundle), '缺少 app/dist/main/index.cjs，请先运行 npm --prefix app run build')
    assert.ok(
      existsSync(preloadBundle),
      '缺少 app/dist/preload/index.cjs，请先运行 npm --prefix app run build',
    )
    assert.ok(
      existsSync(rendererHtml),
      '缺少 app/dist/renderer/index.html，请先运行 npm --prefix app run build',
    )
    assert.ok(existsSync(assetsDir), '缺少 app/dist/renderer/assets，请先运行 npm --prefix app run build')

    // 1. 验证 main/index.cjs 语法合法且可编译为 CJS Script
    const mainCode = readFileSync(mainBundle, 'utf8')
    assert.doesNotThrow(() => new vm.Script(mainCode, { filename: mainBundle }))

    // 2. 在受控沙箱中真实执行编译后的 dist/preload/index.cjs 验证桥接行为
    const exposed = new Map()
    const listeners = new Map()
    const invoked = []
    const mockElectron = {
      contextBridge: {
        exposeInMainWorld: (key, api) => exposed.set(key, api),
      },
      ipcRenderer: {
        invoke: async (ch, payload) => {
          invoked.push({ ch, payload })
          return { ok: true, data: { mocked: true } }
        },
        on: (ch, fn) => {
          if (!listeners.has(ch)) listeners.set(ch, new Set())
          listeners.get(ch).add(fn)
        },
        removeListener: (ch, fn) => {
          listeners.get(ch)?.delete(fn)
        },
      },
    }
    const preloadCode = readFileSync(preloadBundle, 'utf8')
    const preloadFn = new vm.Script(
      `(function (exports, require, module, __filename, __dirname) {\n${preloadCode}\n})`,
      { filename: preloadBundle },
    ).runInThisContext()
    const preloadMod = { exports: {} }
    preloadFn(
      preloadMod.exports,
      (id) => {
        if (id === 'electron') return mockElectron
        throw new Error(`Unexpected require in sandboxed preload: ${id}`)
      },
      preloadMod,
      preloadBundle,
      resolve(preloadBundle, '..'),
    )

    assert.deepEqual([...exposed.keys()], ['spectra'], 'Preload 仅允许暴露 spectra 全局对象')
    const bridge = exposed.get('spectra')
    const blockedRes = await bridge.invoke('evil:shell-exec', { cmd: 'calc' })
    assert.equal(blockedRes.ok, false)
    assert.equal(blockedRes.code, 'FORBIDDEN_CHANNEL')
    assert.equal(invoked.length, 0, '非法通道绝不能透传到 ipcRenderer.invoke')

    const allowedRes = await bridge.invoke('app:info')
    assert.equal(allowedRes.ok, true)
    assert.equal(invoked.length, 1)
    assert.equal(invoked[0].ch, 'app:info')

    // 验证事件订阅剥离原始 IpcRendererEvent 且退订有效
    const received = []
    const unsub = bridge.onMetricsBatch((payload) => received.push(payload))
    const rawListener = [...(listeners.get('spectra:metrics-batch') ?? [])][0]
    assert.equal(typeof rawListener, 'function')
    rawListener({ sender: 'SHOULD_NOT_LEAK' }, { ts: 123, profiles: {} })
    assert.deepEqual(received, [{ ts: 123, profiles: {} }])
    unsub()
    assert.equal(listeners.get('spectra:metrics-batch')?.size ?? 0, 0)

    // 3. 解析真实 app/dist/renderer/index.html 与首屏包体预算
    const html = readFileSync(rendererHtml, 'utf8')
    const cspMetaMatch = html.match(/http-equiv="Content-Security-Policy"[^>]*content="([^"]+)"/i)
    assert.ok(cspMetaMatch, 'dist/renderer/index.html 必须包含 Content-Security-Policy meta')
    const htmlCsp = parseCspDirectives(cspMetaMatch[1])
    assert.equal(htmlCsp.get('script-src'), "'self'")
    assert.equal(htmlCsp.get('object-src'), "'none'")

    // 禁止出现带执行体的内联 <script>
    for (const scriptMatch of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      assert.equal(scriptMatch[2].trim(), '', 'dist/renderer/index.html 不得包含内联可执行脚本')
    }

    // 所有引用的 ./assets/* 均真实存在
    for (const refMatch of html.matchAll(/(?:src|href)="\.\/assets\/([^"]+)"/g)) {
      assert.ok(existsSync(join(assetsDir, refMatch[1])), `HTML 引用的资源缺失: ${refMatch[1]}`)
    }

    let totalGzip = 0
    const assetFiles = readdirSync(assetsDir).filter((f) => /\.(js|css)$/.test(f))
    assert.ok(assetFiles.length >= 2, '应至少包含入口 JS 与 CSS 资源')
    for (const file of assetFiles) {
      totalGzip += gzipSync(readFileSync(join(assetsDir, file)), { level: 9 }).length
    }
    const maxBytes = 300 * 1024
    assert.ok(
      totalGzip <= maxBytes,
      `首屏入口 JS+CSS 合并 gzip 超预算：${(totalGzip / 1024).toFixed(2)} KB > 300 KB`,
    )

    // 4. 若 dist/win-unpacked/resources/app.asar 存在，精确验证 8 个文件清单、0 测试、0 node_modules
    const asarPath = join(ROOT, 'dist/win-unpacked/resources/app.asar')
    if (existsSync(asarPath)) {
      const asarBuf = readFileSync(asarPath)
      const headerLen = asarBuf.readUInt32LE(12)
      const header = JSON.parse(asarBuf.subarray(16, 16 + headerLen).toString('utf8'))
      const asarFiles = []
      const walk = (node, prefix = '') => {
        for (const [k, v] of Object.entries(node.files ?? {})) {
          const p = prefix ? `${prefix}/${k}` : k
          if (v.files) walk(v, p)
          else asarFiles.push(p)
        }
      }
      walk(header)
      assert.equal(
        asarFiles.length,
        8,
        `app.asar 文件数必须精确等于 8，实得 ${asarFiles.length}: ${asarFiles.join(', ')}`,
      )
      for (const reqFile of [
        'package.json',
        'dist/main/index.cjs',
        'dist/preload/index.cjs',
        'dist/renderer/index.html',
      ]) {
        assert.ok(asarFiles.includes(reqFile), `app.asar 缺少必选文件 ${reqFile}`)
      }
      for (const f of asarFiles) {
        assert.ok(!/\.(test|spec)\./i.test(f), `app.asar 不得含测试文件: ${f}`)
        assert.ok(!f.includes('node_modules/'), `app.asar 不得含 node_modules: ${f}`)
      }
    }
  })
})
