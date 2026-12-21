# Spectra 验证金字塔与严格退出码门禁

Spectra 建立四层自动化验证金字塔与统一严格退出码门禁（`scripts/verify-gate.mjs`），并在 `--phase 5 --strict` 下强制执行应用构建、全部单测、反作弊全分母覆盖率、全部 4 套集成测试（含零 Mock 真实 Daemon + Chrome E2E）、真实 HTTP Token 预算、桌面端首屏包体预算、`npm --prefix app run pack:dir` 打包与全部 4 套实机 E2E，杜绝静默跳过与过期 `dist` 掩盖回归。

## 退出码约定

| 退出码 | 含义 |
|---|---|
| `0` | 全部静态、卫生、构建、单测、覆盖率、集成、预算与 E2E 门禁通过 |
| `1` | 单元测试 / 集成测试 / E2E 测试失败 |
| `2` | `packages/` 全分母覆盖率 < 80%，或真实 MCP HTTP 上下文 / 桌面端首屏包体超预算 |
| `3` | 静态门禁（Biome / TypeScript / Hygiene）、应用构建或 `pack:dir` 打包失败 |
| `4` | 严格模式（`--strict`）下存在必选测试套件或 E2E 脚本缺失 |

## 类型检查与覆盖率口径（诚实说明）

- **静态类型检查**：`packages/**/*.mjs` 通过 `tsconfig.packages.json` 执行 TypeScript `checkJs` + JSDoc 检查（`strict: false`）；`app/`（TypeScript/React 源码）通过 `app/tsconfig.json` 执行 `strict: true` 严格 TypeScript 检查。
- **代码覆盖率**：`scripts/measure-coverage.mjs` 统计范围为全仓 `packages/**/*.mjs`（90/90 文件必须 100% 加载，未加载文件按 0% 计入分母并直接失败），门禁阈值 `>= 80%`；`app/` 另由 `tsc --strict`、`phase4-desktop-security-i18n.test.mjs` 行为测试与 `verify/e2e/desktop.e2e.mjs` 实机覆盖。

## 四层验证体系

1. **L0 静态、卫生与构建门禁**：`npm run lint:all` + `npm run typecheck:packages` + `npm run typecheck:app` + `npm run hygiene`（含 `packages/`、`app/`、`scripts/`、`test/`、`verify/`、`docs/`、`.github/` YAML、`README.md`、`SKILL.md`）+ `npm --prefix app run build`。
2. **L1 单元测试 + 反作弊全分母覆盖率**：8 个单元测试文件（116 个用例，含 Phase 4 基于 esbuild/VM 的真实行为安全测试）+ 全分母行覆盖率 ≥ 80%。
3. **L2 安全、并发与零 Mock 集成测试（固定必选清单，缺失即退出 4）**：
   - `test/integration/phase1-daemon-security.test.mjs`
   - `test/integration/phase2-proxy-stealth-live.test.mjs`（含 200ms 慢消费者 1MB 背压与实机 Chrome 启动参数校验）
   - `test/integration/phase3-mcp-concurrency-live.test.mjs`（含默认禁止客户端自批 HITL -> 控制面人工审批闭环）
   - `test/integration/r3-real-daemon-mcp-e2e.test.mjs`（零 Mock 真实 `startDaemon()` + 实机 Chrome 158 经真实 HTTP `POST /v2/mcp` 跑通全部 24 类工具与 CLI）
4. **L3 独立实机 E2E 与性能基准（`--phase 5 --strict` 自动必跑）**：
   - `verify/e2e/benchmark.mjs`（3 个真实本机 Chrome 158 实例 + 真实 `PageDriver` + MCP HTTP 并发加速比 ≥ 2.4×，及代理桥 1,000 请求 0% 错误率）
   - `verify/e2e/window-sync.e2e.mjs`（3 端插桩 1.2s 0 轮询、经真实 `windowSync` 采集→队列→重放的 100 次点击 ≤ 2 RTT / P95 ≤ 60ms / 三端 DOM 计数一致、B9 CDP 导航同步）
   - `verify/e2e/anti-detect.e2e.mjs`（拦截真实 `createBrowserPool` 生产启动参数与磁盘 WebRTC Preferences、`Error.stack` 陷阱 0 触发、父域规则拦子域 `sub.blocked.example.test`、密码脱敏与截图遮罩）
   - `verify/e2e/desktop.e2e.mjs`（Electron 45.8.2 安全+UX、3s ≥300 帧真实 ≥100Hz 注入下推送 2..4 次且覆盖 500 环境流速、精确 8 文件 ASAR、`@electron/fuses` 二进制 Fuse Wire 实读、无系统 Node 隔离环境下校验运行中 Daemon 可执行路径精确等于 `resources/runtime/node.exe` 且为 Node 24）
