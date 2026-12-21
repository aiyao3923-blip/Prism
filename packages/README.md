# Spectra 核心引擎包（`packages/`）

`packages/` 下全部 90 个 ESM 模块 **100% 零第三方运行时依赖**，仅使用 Node ≥ 22.13.0（推荐 Node 24 LTS）标准库（`node:sqlite`、原生 `WebSocket`、`node:crypto`、`node:http`、`node:net` 等），可独立于桌面壳在无头服务器、CLI 与测试环境中直接运行。

## 子模块索引

| 目录              | 职责                                                                                                                  |
| ----------------- | --------------------------------------------------------------------------------------------------------------------- |
| `core/`           | 运行时自检、结构化错误体系、脱敏引擎、Schema 校验、跨平台路径与 ACL、零 `Runtime.enable` 隐身 CDP、完整 PageDriver v2 |
| `storage/`        | `node:sqlite` WAL 存储（16 表）、OS 密钥环、AES-256-GCM 凭据保险库、HMAC-SHA256 审计链与外部锚点、加密迁移器          |
| `fingerprint/`    | 高熵指纹与 Win11 Client Hints 库、防泄露启动参数与 WebRTC 补丁、`BufferedSocketReader` 代理桥 v2、多源 GeoIP 冲突探测 |
| `kernels/`        | K0（Fingerprint Chromium）与 K1（标准 Chrome/Edge/CfT）双轨探测与双哈希校验安装                                       |
| `extensions/`     | 安全解包（防 Zip Slip / 符号链接 / 解压炸弹）与 Vault 托管，K0 CLI / K1 CDP `Extensions.loadUnpacked`                 |
| `launcher/`       | 浏览器进程池、Windows `taskkill /PID /T /F` 进程树强清 / POSIX 进程组 SIGKILL、`purgeProfileDataDir` 安全清盘         |
| `daemon/`         | Core Daemon 入口、单实例锁、双通道服务装配、5 阶段优雅关闭                                                            |
| `api/`            | Named Pipe / UDS + Loopback HTTP 控制面、`Host`/`Origin` 防重绑定、认证前置分桶限流、SSE 1Hz 聚合                     |
| `mcp/` & `agent/` | Dual-Era MCP（`2026-07-28` 原生 + Legacy 兼容）、24 高内聚工具、Per-Profile Lane 并发、MRTR HITL 审批、可恢复急停     |
| `scheduler/`      | 零依赖 5 段 IANA/DST Cron 求解、`retry_wait` 退避释槽、租约/心跳/`fencing_token`、禁 Shell 防 SSRF `agent_hook`       |
| `window-sync/`    | 零轮询隔离世界 Long-Poll 采集、持久 Session 重放、B9 跨平台 CDP 地址栏导航同步、多屏 DPI 平铺                         |
| `cli/`            | 零依赖 `spectra` CLI（24 组子命令 + 规范退出码 `0..5`）                                                               |

## 运行与接法

```bash
# 启动 Core Daemon
node packages/daemon/index.mjs

# 启动 stdio MCP 桥接（自动读取 runtime/daemon-state.json）
node packages/agent/mcp-entry.mjs --mcp

# 使用零依赖 CLI
node packages/cli/bin.mjs service status
node packages/cli/bin.mjs profile list
```
