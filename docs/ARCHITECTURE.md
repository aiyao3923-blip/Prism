# Spectra 系统架构

## 1. 四层解耦架构

```
┌──────────────────────┐   ┌───────────────────────────┐   ┌──────────────────────┐
│ Electron 45.8.2 GUI  │   │  AI Agents (Dual-Era MCP) │   │  Coding Agents / Ops │
│ React 19 + TS + TW4  │   │  2026-07-28 + Legacy HTTP │   │  spectra CLI + SKILL │
│ sandbox + Fuses      │   │  & stdio (24 tools)       │   │  (24 command groups) │
└──────────┬───────────┘   └─────────────┬─────────────┘   └──────────┬───────────┘
           │ Named Pipe / UDS            │ Loopback HTTP / IPC        │ IPC / HTTP
           ▼                             ▼                            ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                     Spectra Core Daemon (packages/daemon/)                       │
│  API v2 Server (IPC + HTTP, Host/Origin 校验, 认证前置分桶限流, SSE 1Hz 聚合)       │
├──────────────┬──────────────┬──────────────┬──────────────┬──────────────────────┤
│ PageDriver   │ MCP Broker   │ Scheduler v2 │ WindowSync   │ BrowserPool + K0/K1  │
│ AX/Delta/MD  │ Per-Profile  │ IANA Cron +  │ 0 轮询 Long-  │ ProxyBridge v2 +     │
│ WaitStable   │ Lane + HITL  │ Lease/Fence  │ Poll + B9 Nav│ Stealth CDP + Vault  │
├──────────────┴──────────────┴──────────────┴──────────────┴──────────────────────┤
│   SQLite WAL Storage (node:sqlite, 16 表) + OS Keyring (AES-256-GCM + HMAC 链)    │
└──────────────────────────────────────────────────────────────────────────────────┘
```

## 2. 目录职责划分

- `packages/core/`：运行时自检、结构化错误体系、脱敏引擎、Schema 校验、跨平台路径与 ACL、零 `Runtime.enable` 隐身 CDP 连接与会话路由、完整 PageDriver v2。
- `packages/storage/`：`node:sqlite` WAL 数据库、OS 密钥环托管（Windows DPAPI / macOS Keychain / Linux `secret-tool` / `scrypt`）、AES-256-GCM 凭据保险库、HMAC-SHA256 审计链与外部锚点、幂等 Legacy 加密迁移器。
- `packages/fingerprint/`：高熵硬件与 Win11 Client Hints 指纹库、双轨防泄露启动参数与 WebRTC Preferences 生成、`BufferedSocketReader` 代理桥 v2、多源 GeoIP 冲突探测。
- `packages/kernels/`：K0（Fingerprint Chromium）与 K1（标准 Chrome/Edge/CfT）双轨探测、本地 `known-hashes.json` 双重哈希校验安装、版本切换。
- `packages/extensions/`：安全解包（防 Zip Slip / 符号链接 / 炸弹）与 Vault 托管，K0 走 CLI 参数、K1 自动走 CDP `Extensions.loadUnpacked`。
- `packages/launcher/`：受控浏览器进程池、Windows `taskkill /PID /T /F` 进程树强清 / POSIX 进程组 SIGKILL、安全磁盘清盘 `purgeProfileDataDir`。
- `packages/api/`：双通道（IPC + Loopback HTTP）REST & SSE 控制面。
- `packages/mcp/` & `packages/agent/`：Dual-Era MCP 协议栈、24 工具目录、Per-Profile Lane 并发调度、5 级 Capability × 域名白名单、MRTR HITL 审批、可恢复急停。
- `packages/scheduler/`：零依赖 5 段 IANA/DST Cron 求解、`retry_wait` 退避释槽、租约/心跳/`fencing_token`、禁 Shell 防 SSRF 的 `agent_hook`。
- `packages/window-sync/`：零轮询隔离世界 Long-Poll 采集、持久 Session 重放、B9 跨平台 CDP 地址栏导航同步、多屏 DPI 平铺。
- `packages/cli/` & `skills/spectra-browser/SKILL.md`：零依赖 CLI 与轻量 Coding Agent 技能描述。
- `app/`：Electron 45.8.2 安全轻壳桌面端与独立 Node 24 打包脚本。
