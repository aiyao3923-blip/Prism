# 贡献指南

## 环境

- Node ≥ 22.13（推荐 24 LTS；`packages/` 用到 `node:sqlite`、原生 `WebSocket`、`import.meta.dirname`）
- 无运行时依赖：`packages/` 只 import Node 内建模块
- 想要真跑浏览器：自备一个带 `--fingerprint*` 开关的 Chromium 内核（见 [docs/KERNEL.md](docs/KERNEL.md)）

```bash
git clone <this-repo> spectra && cd spectra
npm run setup && npm start     # 安装桌面端依赖（含 Electron 二进制）并启动窗口
npm test                       # 全部单元 + 集成测试
npm run lint:all               # Biome 静态检查
npm run typecheck:packages && npm run typecheck:app
npm run verify:gate            # 全量门禁（自动构建 + pack:dir + 4 套实机 E2E）
```

## 三条硬约束

1. **`packages/` 零第三方运行时依赖。** 需要的能力先看 Node 内建有没有；确实要加依赖，
   先开 issue 说明为什么不能自写（历史决策：CDP 客户端自写 ~200 行，换来去掉自动化特征层）。
2. **每个模块必须能在纯 Node 下 `import`。** 一旦 `packages/` 里出现 `import 'electron'`，
   整套差分验证就跑不起来了。
3. **不提交制品。** 内核二进制、`app.asar` 解包产物、提取出的脚本载荷、`vault/` 里的
   环境数据与代理凭据，一律不进仓库（`.gitignore` 已覆盖，但 `git add -f` 能绕过它）。

## 改行为的流程

这个仓库的核心资产不是代码，是**「什么算做对了」**。所以顺序是：

```
先写清行为契约（docs/ 或对应模块注释）
        ↓
      实现
        ↓
在 test/ 或 verify/ 加对应断言/套件
        ↓
npm run verify:gate  → 退出码 0 才算完成
```

只改实现不给测试证据的 PR 不会合并。缺制品导致跑不了的套件必须明确失败，**不许**改成「通过」或静默 `skipped`。

## 代码风格

- ESM，`.mjs`；2 空格缩进；单引号；不写分号
- 注释写「为什么」，不写「这行在做什么」
- 导出优先具名，避免 default
- 错误信息用中文、面向用户，不要漏出内部路径

## 提交信息

Conventional Commits，描述用中文：

```
feat(scheduler): 支持 weekly 跨周推进
fix(mcp): 权限写入不是原子操作
docs(kernel): 补 K1 注入清单
test(window-sync): 平铺不重叠断言
chore: 更新 .gitignore
```

## PR 检查表

- [ ] `npm test` 通过
- [ ] `npm run lint:syntax` 通过
- [ ] 新增/修改的行为有对应义务与证据
- [ ] 没有引入第三方运行时依赖（或已在 issue 里说明）
- [ ] 没有把制品、凭据、`vault/` 数据带进来
- [ ] 文档里的路径与实际目录一致

## 不要做的事

- 不要提交上游产品的二进制、解包产物或提取载荷
- 不要在代码或文档里写「破解」「绕过授权」这类表述 —— 本项目是独立实现，不是破解
- 不要为了过用例而放宽 `languages` / `timezone` 这类跨平台断言；先查清是环境差异还是真 bug
