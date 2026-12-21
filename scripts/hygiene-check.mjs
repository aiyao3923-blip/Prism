#!/usr/bin/env node
/**
 * 静态卫生门禁脚本：扫描阻断历史品牌残留、通配远程来源开关、个人绝对路径、DOM HTML 注入赋值。
 * 默认覆盖 packages、app、scripts、verify、docs、README.md、skills/spectra-browser/SKILL.md、test、.github，
 * 排除 d/ 与 g/ 历史审计档案本身以免误报历史引用。
 * 用法：node scripts/hygiene-check.mjs [--paths packages,app,scripts,verify,docs,README.md,test,.github]
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'

const args = process.argv.slice(2)
const pathsIdx = args.indexOf('--paths')
const targetRoots =
  pathsIdx >= 0 && args[pathsIdx + 1]
    ? args[pathsIdx + 1]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : [
        'packages',
        'app',
        'scripts',
        'verify',
        'docs',
        'README.md',
        'skills/spectra-browser/SKILL.md',
        'test',
        '.github',
      ]

const EXCLUDED_ARCHIVE_ROOTS = new Set(['d', 'g'])
const SCANNABLE_EXT_RE = /\.(m?js|cjs|ts|tsx|json|html|md|ya?ml)$/i

const RULES = [
  {
    id: 'NO_LEGACY_BRAND',
    regex: new RegExp(
      [
        '\\bPrism\\s+Browser\\b',
        'prism-pro-agent',
        'prism-browser',
        'PRISM_INSTALL',
        'PRISM_KERNEL',
        'PRISM_MCP_',
      ].join('|'),
      'g',
    ),
    msg: '发现历史品牌或旧环境变量残留',
  },
  {
    id: 'NO_REMOTE_ALLOW_ORIGINS',
    regex: new RegExp('--remote-allow' + '-origins\\s*=\\s*\\*', 'g'),
    msg: '禁止使用通配远程调试来源开关',
    allowInTestNegativeAssertion: true,
  },
  {
    id: 'NO_PERSONAL_ABS_PATH',
    regex: /[A-Za-z]:[\\/]1Univers|[A-Za-z]:[\\/]Users[\\/]Administrator/gi,
    msg: '禁止硬编码个人本机绝对路径',
  },
  {
    id: 'NO_INNER_HTML',
    regex:
      /(?:\.\s*(?:innerHTML|outerHTML)\s*=|\[\s*['"](?:innerHTML|outerHTML)['"]\s*\]\s*=|\.\s*insertAdjacentHTML\s*\(|\bdangerouslySetInnerHTML\b)/g,
    msg: '禁止直接使用 innerHTML / outerHTML / insertAdjacentHTML / dangerouslySetInnerHTML',
  },
]

function isExcludedArchive(fullPath) {
  const rel = relative(process.cwd(), fullPath).replace(/\\/g, '/')
  const top = rel.split('/')[0]
  return EXCLUDED_ARCHIVE_ROOTS.has(top)
}

function collectFiles(entry, acc = []) {
  const full = resolve(entry)
  if (isExcludedArchive(full)) return acc
  const st = statSync(full, { throwIfNoEntry: false })
  if (!st) return acc
  if (st.isFile()) {
    if (SCANNABLE_EXT_RE.test(full)) acc.push(full)
    return acc
  }
  for (const name of readdirSync(full)) {
    if (name === 'node_modules' || name === 'dist') continue
    if (name.startsWith('.') && name !== '.github') continue
    collectFiles(join(full, name), acc)
  }
  return acc
}

function lineNumberAt(content, index) {
  let line = 1
  for (let i = 0; i < index; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1
  }
  return line
}

const files = [...new Set(targetRoots.flatMap((r) => collectFiles(r)))].sort()
const violations = []

for (const file of files) {
  const rel = relative(process.cwd(), file).replace(/\\/g, '/')
  if (rel === 'scripts/hygiene-check.mjs') continue
  const content = readFileSync(file, 'utf8')
  const lines = content.split(/\r?\n/)

  for (const rule of RULES) {
    rule.regex.lastIndex = 0
    for (const match of content.matchAll(rule.regex)) {
      const idx = match.index ?? 0
      const lineNo = lineNumberAt(content, idx)
      const lineText = (lines[lineNo - 1] ?? '').trim()

      // test/ 中的反例单测（专门断言该通配开关已被剥离）与纯注释行不误报
      if (rule.allowInTestNegativeAssertion && rel.startsWith('test/')) {
        if (lineText.startsWith('//') || rel === 'test/unit/phase2-cdp-fingerprint.test.mjs') {
          continue
        }
      }

      violations.push({
        file: rel,
        line: lineNo,
        rule: rule.id,
        message: rule.msg,
        snippet: lineText.slice(0, 120),
      })
    }
  }
}

console.log(
  JSON.stringify({ checkedFiles: files.length, violationsCount: violations.length, violations }, null, 2),
)
if (violations.length > 0) {
  process.exit(3)
}
