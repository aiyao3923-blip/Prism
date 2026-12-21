# Spectra

> 面向 AI Agent 与自动化运维的本地优先多环境指纹浏览器平台与引擎。

![license](https://img.shields.io/badge/license-AGPL--3.0-blue)
![node](https://img.shields.io/badge/node-%E2%89%A522.13%20(Node%2024%20LTS)-brightgreen)
![electron](https://img.shields.io/badge/electron-45.8.2-47848F)
![mcp](https://img.shields.io/badge/MCP-2026--07--28%20%2B%20Legacy-6366f1)

Spectra 采用 **Core Daemon + Thin GUI + CLI/SKILL + Dual-Era MCP** 四层解耦架构：核心业务包 `packages/` 100% 零第三方运行时依赖（直用 Node 22.13+/24 内置 `node:sqlite` 与原生 `WebSocket`），桌面端随包内置独立 Node 24 运行时，确保在无系统 Node 的干净机器上开箱即用。

---

## 核心特性

- **SQLite WAL + AES-256-GCM 凭据保险库 + 防篡改审计链**：
  - 16 张核心关系表（含单调 `serial_number`、租约与 `fencing_token`、幂等键、迁移隔离表）。
  - 代理凭据等敏感字段全程 AES-256-GCM 加密，密钥托管于 OS 密钥环（Windows DPAPI / macOS Keychain / Linux `secret-tool`，永不明文落盘）。
  - 独立 HMAC-SHA256 密钥签名审计链 + 外部摘要锚点。
- **双轨内核（K0 / K1）+ 零 `Runtime.enable` 隐身 CDP + 防泄露代理桥**：
  - **K0（Fingerprint Chromium）**：原生指纹内核，支持完整私有指纹开关与 CLI 扩展加载。
  - **K1（标准 Chrome / Edge / CfT 兜底）**：显式标注为 `fallback_non_stealth`，自动通过 CDP `Extensions.loadUnpacked` 挂载扩展，绝不虚假宣传隐身等价性。
  - 全链路零 `Runtime.enable`（`Error.stack` 陷阱 0 触发）+ CDP `Fetch` 网络层域名白名单真实拦截 + `BufferedSocketReader` 代理桥 + DNS/DoH/WebRTC/IPv6/QUIC 泄露封堵。
- **AI 原生双形态接入（Dual-Era MCP + CLI & `SKILL.md`）**：
  - **MCP Dual-Era**：原生支持 `2026-07-28`（无状态、每请求 `_meta`、`server/discover`、`tools/list` 带 `ttlMs`/`cacheScope:'private'`、`subscriptions/listen` SSE、MRTR `InputRequiredResult`）并兼容 `2025-11-25` / `2025-06-18` / `2025-03-26` / `2024-11-05`。24 个高内聚 `spectra_*` 工具线上合并上下文仅 **13.2 KB**，Per-Profile Lane 并发加速比 **~2.9×**（实测 2.85–2.89×）。
  - **CLI + `SKILL.md`**：零依赖 `spectra` CLI 覆盖 24 组子命令，配合 `skills/spectra-browser/SKILL.md`（仅 **1.9 KB**），为 Coding Agent 节省 **96.7%** 首轮上下文。
  - **严格安全边界**：高敏系统管理面（内核安装、扩展装载、MCP 策略、审计查验）保留于本地控制面，不暴露给远端 Agent；可恢复急停 ≤ 100ms 生效且仅本地操作员令牌可恢复。
- **零轮询窗口同步 & 工业级调度器**：
  - 隔离世界 Long-Poll 事件驱动采集（静默轮询 **0 次/秒**）、持久 Session 重放（点击 ≤ 2 RTT，本机 P95 **~3.7ms**）、跨平台 CDP 地址栏导航同步。
  - 零依赖 5 段 IANA 时区/DST 安全 Cron 求解器、租约心跳与 `fencing_token`、失败任务进 `retry_wait` 立即释放并发槽位。
- **现代安全桌面端（Electron 45.8.2 + React 19 + TS + Tailwind v4）**：
  - `sandbox: true` + `contextIsolation: true` + `nodeIntegration: false` + 严格 CSP + 全 IPC `senderFrame` & Zod 校验 + `@electron/fuses` 禁用 `RunAsNode`。
  - 1 Hz 主进程指标聚合 + TanStack Table/Virtual + `React.memo` + `startTransition`，500 环境 100Hz 流量风暴下连续滚动 60fps 零掉帧（P95 **16.8ms**），首屏包体 gzip 仅 **134.9 KB**。

---

## 快速开始

前置：**Node ≥ 22.13.0**（推荐 Node 24 LTS）。

```bash
# 1. 安装桌面端依赖
npm run setup

# 2. 启动桌面控制面（自动连接或拉起 Core Daemon）
npm start

# 3. 无头启动 Core Daemon（独立于 GUI 运行）
npm run daemon

# 4. 使用零依赖 CLI
npm run cli -- --help
npm run cli -- service status
npm run cli -- profile list
```

打包独立分发版（Windows Tier 1，内置独立 Node 24 + Fuses + CLI PATH shim）：

```bash
npm --prefix app run pack:dir    # 输出至 dist/win-unpacked/
npm --prefix app run dist:win    # 输出 NSIS 安装包与 ZIP
```

---

## 平台支持矩阵

| 平台 | 支持级别 | 验证与分发范围 |
|---|---|---|
| **Windows x64** | **Tier 1（主力平台）** | 全静态门禁 + L1/L2 + L3 实机 E2E + Windows DPAPI + Named Pipe + `taskkill /T /F` 进程树强清 + `electron-builder` 打包与无 Node 冷启动实测 |
| **macOS (arm64/x64)** | **Tier 2（架构兼容）** | 全静态门禁 + L1/L2（Keychain Provider + UDS + 协议/安全集成） |
| **Linux (x64)** | **Tier 2（架构兼容）** | 全静态门禁 + L1/L2（`secret-tool`/`scrypt` Provider + UDS + 无头靶场） |

---

## 验证与质量门禁

```bash
npm run verify:gate     # 全静态门禁 + 反作弊全分母覆盖率 (>=80%) + L2 集成测试 + Token/包体预算 + 自动 pack:dir + 全 4 套实机 E2E
npm run verify:full     # 与 verify:gate 等价（显式携带 --e2e，保留给旧脚本/文档习惯）
```

详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)、[docs/KERNEL.md](docs/KERNEL.md) 与 [docs/VERIFICATION.md](docs/VERIFICATION.md)。

## 许可

[AGPL-3.0-or-later](LICENSE)
