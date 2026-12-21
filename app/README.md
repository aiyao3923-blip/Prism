# Spectra 现代桌面控制面（`app/`）

基于 **Electron 45.8.2 + React 19 + TypeScript (strict) + Vite 6 + Tailwind CSS v4 + TanStack Table/Virtual + Zustand** 构建的安全轻量化桌面控制面。

## 核心架构与安全基线

- **轻壳解耦**：`app/` 不再内嵌浏览器启动器或业务逻辑，而是通过本机权限隔离 IPC（Windows Named Pipe / POSIX UDS + 鉴权令牌）连接独立运行的 **Spectra Core Daemon**（`packages/daemon/`）。
- **独立 Node 运行时分发（B2 闭环）**：打包产物通过 `electron-builder` 在 ASAR 外部置入独立 Node 24 LTS 运行时（`resources/runtime/node.exe`）、核心业务（`resources/app-core/packages/`）、`SKILL.md` 及 CLI PATH shim（`bin/spectra.cmd`），并经 `@electron/fuses` 显式禁用 `RunAsNode` 与启用 `OnlyLoadAppFromAsar`。
- **零信任渲染器安全**：强制 `sandbox: true`、`contextIsolation: true`、`nodeIntegration: false`、单文件 CJS Preload、全链路 Zod + `senderFrame` IPC 校验、严格 CSP（零 `unsafe-inline` 脚本）、`will-navigate` / `will-redirect` / `setWindowOpenHandler` 拦截。
- **高性能虚拟化渲染**：1 Hz 主进程流量指标聚合 + 独立 `useMetricsStore` 切片订阅 + TanStack Table/Virtual 虚拟滚动，500+ Profile 在 100Hz 模拟流量下依然保持流畅。

## 常用命令

```bash
npm --prefix app run typecheck   # TypeScript 严格检查
npm --prefix app run build       # 构建渲染器 + 主进程 + 沙箱 Preload
npm --prefix app start           # 启动桌面应用
npm --prefix app run pack:dir    # 生成未打包安装目录（含 Fuses + 独立 Node 运行时 + CLI shim）
npm --prefix app run dist:win    # 构建 Windows NSIS 安装包与 ZIP 压缩包
```
