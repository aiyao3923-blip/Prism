# Spectra 双轨浏览器内核策略（K0 / K1）

Spectra 诚实区分两类 Chromium 内核轨道，并在 API、CLI 与桌面端徽章中显式呈现，绝不将普通 Chrome 兜底包装为完整反检测隐身：

| 轨道 | 内核来源 | `stealthLevel` 标记 | 指纹与反检测能力 | 扩展加载模式 |
|---|---|---|---|---|
| **K0（主轨）** | Fingerprint Chromium（`adryfish/fingerprint-chromium`，BSD-3-Clause，带私有 `--fingerprint*` 开关） | `full_k0` | 完整 C++ 层 Canvas/WebGL/Audio/Font/UA-CH 指纹覆盖 + 零 `Runtime.enable` CDP + 统一防泄露启动参数矩阵 | CLI（`--load-extension`） |
| **K1（兜底轨）** | 本机 Chrome / Edge / Chrome for Testing | `fallback_non_stealth` | 独立 `user-data-dir` + 代理隔离 + 零 `Runtime.enable` CDP + `k1-stealth-script.mjs` 首帧脚本 + `Emulation.setUserAgentOverride`（不输出未知 `--fingerprint*` 开关） | CDP（`Extensions.loadUnpacked`，Chrome 137+ 原生兼容） |

## 供应链双重哈希强校验（`packages/kernels/known-hashes.json`）

- 仓库内置 `packages/kernels/known-hashes.json`（快照日期 `2026-12-19`），收录上游官方真实 Release `144.0.7559.132`、`148.0.7778.215`、`150.0.7871.186` 的真实 `ungoogled-chromium` 资产文件名、下载地址、文件大小与 64 位小写 hex `sha256`（0 个 `null`；按上游真实发布矩阵如实收录，不虚构不存在的 macOS 资产，`148` 的 `_macos.dmg` 标记为 `darwin-universal` 兼容 `darwin-arm64`/`darwin-x64`）。
- **双重校验规则**：安装时 `KernelManager.installFromUrl` 同时比对本地固定哈希清单与远端 API `digest` / 调用方 `expectedSha256`——两者不一致时在发起任何下载前即抛出 `KERNEL_HASH_MISMATCH` 阻断安装；若既无本地固定哈希也无显式 `expectedSha256`，一律抛出 `MISSING_EXPECTED_SHA256` 拒绝安装；离线或仅传清单内 URL 时自动命中本地真实 64 位 `sha256` 完成校验。

## 环境变量与配置

- `SPECTRA_DATA_DIR`：覆盖数据根目录（默认 Windows `%LOCALAPPDATA%\Spectra`，macOS `~/Library/Application Support/Spectra`，Linux `$XDG_DATA_HOME/spectra`）。
- `SPECTRA_TEST_CHROME`：在无 K0 内核的测试环境中指定 K1 Chromium 可执行路径。
- 内核管理命令：`spectra kernels list` / `spectra kernels remote` / `spectra kernels install` / `spectra kernels set-default <id>`。
