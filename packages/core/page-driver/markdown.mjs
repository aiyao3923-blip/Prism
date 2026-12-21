/**
 * Spectra v2 Zero-Dependency DOM AST -> GFM Markdown & Structured Data Extractor.
 * - Executes exclusively in isolated world via StealthExecutor (zero Runtime enable).
 * - Converts h1-h6, a[href], img[src], pre>code, inline code, GFM tables, nested ul/ol,
 *   blockquote, strong, em, hr while skipping script/style/noscript/hidden/aria-hidden.
 * - R2-05: Any input[type="password"] is ALWAYS rendered as `[REDACTED]`.
 * - Supports structured extraction formats: text | markdown | attribute | table | list | rect | find.
 */

import { ValidationError } from '../errors.mjs'
import { redactObject, redactSensitiveText } from '../redaction.mjs'

const DEFAULT_MAX_CHARS = 60_000
const DEFAULT_MAX_ITEMS = 200
const SUPPORTED_FORMATS = new Set(['text', 'markdown', 'attribute', 'table', 'list', 'rect', 'find'])

/**
 * Isolated-world DOM AST -> GFM Markdown converter function.
 * Executed inside the page's isolated world (must be self-contained, zero external closures).
 *
 * @param {{
 *   selector?: string | null,
 *   shadowChain?: string[] | null,
 *   mainContentOnly?: boolean,
 * }} opts
 */
function domToMarkdownInPage(opts) {
  const SKIP_TAGS = new Set([
    'SCRIPT',
    'STYLE',
    'NOSCRIPT',
    'TEMPLATE',
    'HEAD',
    'META',
    'LINK',
    'TITLE',
    'IFRAME',
    'OBJECT',
    'EMBED',
  ])

  const CHROME_TAGS = new Set(['NAV', 'HEADER', 'FOOTER', 'ASIDE'])

  /**
   * @param {Element} el
   * @returns {boolean}
   */
  function isHidden(el) {
    if (el?.nodeType !== 1) return false
    if (el.hasAttribute('hidden')) return true
    if (String(el.getAttribute('aria-hidden') || '').toLowerCase() === 'true') return true
    try {
      const style = window.getComputedStyle(el)
      if (style && (style.display === 'none' || style.visibility === 'hidden')) {
        return true
      }
    } catch {
      // ignore computed style errors on detached elements
    }
    return false
  }

  /**
   * @param {Element} el
   * @returns {boolean}
   */
  function isPasswordInput(el) {
    if (el?.nodeType !== 1) return false
    const tag = el.tagName.toUpperCase()
    if (tag !== 'INPUT') return false
    const typeAttr = String(el.getAttribute('type') || '').toLowerCase()
    const propType = String(/** @type {HTMLInputElement} */ (el).type || '').toLowerCase()
    const autocomplete = String(el.getAttribute('autocomplete') || '').toLowerCase()
    return (
      typeAttr === 'password' ||
      propType === 'password' ||
      autocomplete === 'current-password' ||
      autocomplete === 'new-password'
    )
  }

  /**
   * @param {string} raw
   * @returns {string}
   */
  function collapseInlineWs(raw) {
    return String(raw || '').replace(/[\r\n\t ]+/g, ' ')
  }

  /**
   * @param {string} code
   * @returns {string}
   */
  function formatInlineCode(code) {
    const clean = String(code || '').replace(/\r?\n/g, ' ')
    if (!clean) return ''
    if (clean.includes('`')) {
      return `\`\` ${clean} \`\``
    }
    return `\`${clean}\``
  }

  /**
   * @param {Element} preEl
   * @returns {string}
   */
  function renderCodeBlock(preEl) {
    const codeEl = preEl.querySelector('code')
    const target = codeEl || preEl
    const className = `${preEl.className || ''} ${codeEl?.className || ''}`
    const langMatch = className.match(/(?:language|lang)-([a-zA-Z0-9_+#-]+)/)
    const lang = langMatch ? langMatch[1] : ''
    const rawText = (target.textContent || '').replace(/\r\n/g, '\n').replace(/^\n+|\n+$/g, '')
    const fence = rawText.includes('```') ? '~~~~' : '```'
    return `\n\n${fence}${lang}\n${rawText}\n${fence}\n\n`
  }

  /**
   * @param {Element} tableEl
   * @returns {string}
   */
  function renderTable(tableEl) {
    /** @type {string[][]} */
    const rows = []
    const trList = tableEl.querySelectorAll('tr')
    let explicitHeaderRow = false

    for (const tr of trList) {
      if (isHidden(tr)) continue
      if (tr.closest('table') !== tableEl) continue
      const cells = Array.from(tr.children).filter(
        (c) => (c.tagName === 'TH' || c.tagName === 'TD') && !isHidden(c),
      )
      if (cells.length === 0) continue
      if (
        rows.length === 0 &&
        (tr.parentElement?.tagName === 'THEAD' || cells.every((c) => c.tagName === 'TH'))
      ) {
        explicitHeaderRow = true
      }
      const rowValues = cells.map((cell) =>
        renderChildren(cell, 0, true)
          .replace(/\r?\n+/g, ' ')
          .replace(/\|/g, '\\|')
          .replace(/\s+/g, ' ')
          .trim(),
      )
      rows.push(rowValues)
    }

    if (rows.length === 0) return ''
    const colCount = Math.max(...rows.map((r) => r.length))
    if (colCount === 0) return ''

    const padRow = (r) => {
      const padded = [...r]
      while (padded.length < colCount) padded.push('')
      return `| ${padded.join(' | ')} |`
    }

    const header = explicitHeaderRow ? rows[0] : rows[0]
    const bodyRows = rows.slice(1)
    const sep = `| ${Array.from({ length: colCount }, () => '---').join(' | ')} |`
    const out = [padRow(header), sep, ...bodyRows.map(padRow)]
    return `\n\n${out.join('\n')}\n\n`
  }

  /**
   * @param {Element} listEl
   * @param {number} listDepth
   * @returns {string}
   */
  function renderList(listEl, listDepth) {
    const isOrdered = listEl.tagName === 'OL'
    const startAttr = Number(listEl.getAttribute('start') || '1')
    let index = Number.isFinite(startAttr) && startAttr > 0 ? Math.floor(startAttr) : 1
    const indent = '  '.repeat(listDepth)
    /** @type {string[]} */
    const lines = []

    for (const child of Array.from(listEl.children)) {
      if (child.tagName !== 'LI' || isHidden(child)) continue
      const bullet = isOrdered ? `${index}. ` : '- '
      index += 1

      /** @type {string[]} */
      const inlineParts = []
      /** @type {string[]} */
      const nestedLists = []

      for (const node of Array.from(child.childNodes)) {
        if (node.nodeType === 1) {
          const childEl = /** @type {Element} */ (node)
          if (childEl.tagName === 'UL' || childEl.tagName === 'OL') {
            if (!isHidden(childEl)) {
              const sub = renderList(childEl, listDepth + 1).trimEnd()
              if (sub) nestedLists.push(sub)
            }
            continue
          }
        }
        inlineParts.push(renderNode(node, listDepth, false))
      }

      const itemText = inlineParts.join('').replace(/\n+/g, ' ').replace(/\s+/g, ' ').trim()

      if (itemText || nestedLists.length > 0) {
        lines.push(`${indent}${bullet}${itemText}`.trimEnd())
        for (const nested of nestedLists) {
          lines.push(nested)
        }
      }
    }

    if (lines.length === 0) return ''
    return listDepth === 0 ? `\n\n${lines.join('\n')}\n\n` : `\n${lines.join('\n')}`
  }

  /**
   * @param {Node} parent
   * @param {number} listDepth
   * @param {boolean} inCell
   * @returns {string}
   */
  function renderChildren(parent, listDepth, inCell) {
    let acc = ''
    for (const child of Array.from(parent.childNodes)) {
      acc += renderNode(child, listDepth, inCell)
    }
    return acc
  }

  /**
   * @param {Node} node
   * @param {number} listDepth
   * @param {boolean} inCell
   * @returns {string}
   */
  function renderNode(node, listDepth, inCell) {
    if (!node) return ''
    if (node.nodeType === 3) {
      return collapseInlineWs(node.nodeValue || '')
    }
    if (node.nodeType !== 1) return ''

    const el = /** @type {Element} */ (node)
    const tag = el.tagName.toUpperCase()
    if (SKIP_TAGS.has(tag) || isHidden(el)) return ''
    if (opts.mainContentOnly && CHROME_TAGS.has(tag)) return ''

    if (isPasswordInput(el)) {
      return '[REDACTED]'
    }

    if (tag === 'INPUT') {
      const type = String(el.getAttribute('type') || 'text').toLowerCase()
      if (type === 'hidden') return ''
      const inputEl = /** @type {HTMLInputElement} */ (el)
      if (type === 'checkbox' || type === 'radio') {
        return inputEl.checked ? '[x]' : '[ ]'
      }
      const val = inputEl.value || el.getAttribute('placeholder') || ''
      return val ? String(val) : ''
    }

    if (tag === 'TEXTAREA') {
      const val = /** @type {HTMLTextAreaElement} */ (el).value || el.textContent || ''
      return val.trim() ? `\n\n${val.trim()}\n\n` : ''
    }

    if (tag === 'SELECT') {
      const selEl = /** @type {HTMLSelectElement} */ (el)
      const selected = Array.from(selEl.selectedOptions || [])
        .map((o) => (o.textContent || o.value || '').trim())
        .filter(Boolean)
      return selected.join(', ')
    }

    if (tag === 'BR') return inCell ? ' ' : '  \n'
    if (tag === 'HR') return '\n\n---\n\n'

    if (/^H[1-6]$/.test(tag)) {
      const level = Number(tag.slice(1))
      const text = renderChildren(el, listDepth, true).replace(/\s+/g, ' ').trim()
      if (!text) return ''
      return `\n\n${'#'.repeat(level)} ${text}\n\n`
    }

    if (tag === 'PRE') {
      return renderCodeBlock(el)
    }

    if (tag === 'CODE') {
      if (el.parentElement?.tagName === 'PRE') {
        return el.textContent || ''
      }
      return formatInlineCode(el.textContent || '')
    }

    if (tag === 'STRONG' || tag === 'B') {
      const text = renderChildren(el, listDepth, inCell).trim()
      return text ? `**${text}**` : ''
    }

    if (tag === 'EM' || tag === 'I') {
      const text = renderChildren(el, listDepth, inCell).trim()
      return text ? `*${text}*` : ''
    }

    if (tag === 'DEL' || tag === 'S') {
      const text = renderChildren(el, listDepth, inCell).trim()
      return text ? `~~${text}~~` : ''
    }

    if (tag === 'A') {
      const href = (el.getAttribute('href') || '').trim()
      const text = renderChildren(el, listDepth, true).replace(/\s+/g, ' ').trim()
      if (!href || href.startsWith('javascript:')) return text
      const label = text || href
      return `[${label}](${href})`
    }

    if (tag === 'IMG') {
      const src = (el.getAttribute('src') || '').trim()
      const alt = (el.getAttribute('alt') || '').replace(/\s+/g, ' ').trim()
      if (!src) return alt
      return `![${alt}](${src})`
    }

    if (tag === 'BLOCKQUOTE') {
      const inner = renderChildren(el, listDepth, false).trim()
      if (!inner) return ''
      const quoted = inner
        .split('\n')
        .map((line) => (line.trim().length > 0 ? `> ${line}` : '>'))
        .join('\n')
      return `\n\n${quoted}\n\n`
    }

    if (tag === 'TABLE') {
      return renderTable(el)
    }

    if (tag === 'UL' || tag === 'OL') {
      return renderList(el, listDepth)
    }

    if (tag === 'SVG') {
      const label = (el.getAttribute('aria-label') || '').trim()
      return label || ''
    }

    const content = renderChildren(el, listDepth, inCell)
    if (
      !inCell &&
      (tag === 'P' ||
        tag === 'DIV' ||
        tag === 'SECTION' ||
        tag === 'ARTICLE' ||
        tag === 'MAIN' ||
        tag === 'FIGCAPTION' ||
        tag === 'FIGURE')
    ) {
      const trimmed = content.trim()
      return trimmed ? `\n\n${trimmed}\n\n` : ''
    }

    return content
  }

  /**
   * Locate target root element via shadowChain, selector, mainContentOnly heuristic, or document.body.
   */
  function resolveRoot() {
    if (Array.isArray(opts.shadowChain) && opts.shadowChain.length > 0) {
      /** @type {Document | ShadowRoot | Element} */
      let cur = document
      for (let i = 0; i < opts.shadowChain.length; i += 1) {
        const seg = opts.shadowChain[i]
        let next = null
        try {
          next = cur.querySelector(seg)
        } catch {
          next = null
        }
        if (!next) {
          cur = document
          break
        }
        if (i < opts.shadowChain.length - 1) {
          cur = next.shadowRoot || next
        } else {
          return next
        }
      }
    }

    if (opts.selector) {
      try {
        const matched = document.querySelector(opts.selector)
        if (matched) return matched
      } catch {
        // invalid selector handled by caller
      }
    }

    if (opts.mainContentOnly) {
      const mainEl = document.querySelector('main, [role="main"], article')
      if (mainEl) return mainEl
    }

    return document.body || document.documentElement
  }

  const root = resolveRoot()
  if (!root) {
    return {
      markdown: '',
      title: document.title || '',
      url: String(window.location?.href || ''),
    }
  }

  const rawMd = renderNode(root, 0, false)
  const normalized = rawMd
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim()

  return {
    markdown: normalized,
    title: document.title || '',
    url: String(window.location?.href || ''),
  }
}

/**
 * Extract page content as clean GFM Markdown in the isolated world (zero Runtime enable).
 *
 * @param {any} executor
 * @param {{
 *   sessionId?: string,
 *   frameId?: string,
 *   scopeRef?: string,
 *   selector?: string,
 *   shadowChain?: string[],
 *   mainContentOnly?: boolean,
 *   maxChars?: number,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 * }} [options]
 */
export async function extractPageMarkdown(
  executor,
  {
    sessionId,
    frameId,
    scopeRef,
    selector,
    shadowChain,
    mainContentOnly = false,
    maxChars = DEFAULT_MAX_CHARS,
    timeoutMs,
    signal,
  } = {},
) {
  if (!executor || typeof executor.evaluateInIsolatedWorld !== 'function') {
    throw new TypeError('extractPageMarkdown requires a valid StealthExecutor')
  }
  if (!sessionId || !frameId) {
    throw new ValidationError('extractPageMarkdown requires sessionId and frameId')
  }

  const safeMaxChars =
    typeof maxChars === 'number' && Number.isFinite(maxChars) && maxChars > 0
      ? Math.floor(maxChars)
      : DEFAULT_MAX_CHARS

  const result = await executor.evaluateInIsolatedWorld(sessionId, frameId, domToMarkdownInPage, {
    args: [
      {
        selector: selector ?? null,
        shadowChain: Array.isArray(shadowChain) ? shadowChain : null,
        mainContentOnly: Boolean(mainContentOnly),
      },
    ],
    timeoutMs,
    signal,
  })

  const fullMarkdown = redactSensitiveText(result?.markdown ?? '')
  const originalLength = fullMarkdown.length
  const truncated = originalLength > safeMaxChars
  const markdown = truncated ? `${fullMarkdown.slice(0, safeMaxChars)}\n\n... [truncated]` : fullMarkdown

  return {
    format: 'markdown',
    scopeRef: scopeRef ?? null,
    title: redactSensitiveText(result?.title ?? ''),
    url: redactSensitiveText(result?.url ?? ''),
    markdown,
    length: markdown.length,
    originalLength,
    truncated,
  }
}

/**
 * Extract structured page data across 7 formats:
 * text | markdown | attribute | table | list | rect | find.
 *
 * @param {any} executor
 * @param {{
 *   sessionId?: string,
 *   frameId?: string,
 *   format?: 'text' | 'markdown' | 'attribute' | 'table' | 'list' | 'rect' | 'find',
 *   ref?: string,
 *   selector?: string,
 *   shadowChain?: string[],
 *   attribute?: string,
 *   query?: string,
 *   role?: string,
 *   text?: string,
 *   mainContentOnly?: boolean,
 *   maxItems?: number,
 *   maxChars?: number,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 * }} [options]
 */
export async function extractStructuredData(
  executor,
  {
    sessionId,
    frameId,
    format = 'text',
    ref,
    selector,
    shadowChain,
    attribute,
    query,
    role,
    text,
    mainContentOnly = false,
    maxItems = DEFAULT_MAX_ITEMS,
    maxChars = DEFAULT_MAX_CHARS,
    timeoutMs,
    signal,
  } = {},
) {
  if (!executor || typeof executor.evaluateInIsolatedWorld !== 'function') {
    throw new TypeError('extractStructuredData requires a valid StealthExecutor')
  }
  if (!sessionId || !frameId) {
    throw new ValidationError('extractStructuredData requires sessionId and frameId')
  }
  if (!SUPPORTED_FORMATS.has(format)) {
    throw new ValidationError(`Unsupported extract format: ${String(format)}`, {
      details: { supportedFormats: [...SUPPORTED_FORMATS] },
    })
  }

  if (format === 'markdown') {
    return extractPageMarkdown(executor, {
      sessionId,
      frameId,
      scopeRef: ref,
      selector,
      shadowChain,
      mainContentOnly,
      maxChars,
      timeoutMs,
      signal,
    })
  }

  const safeMaxItems =
    typeof maxItems === 'number' && Number.isFinite(maxItems) && maxItems > 0
      ? Math.floor(maxItems)
      : DEFAULT_MAX_ITEMS
  const safeMaxChars =
    typeof maxChars === 'number' && Number.isFinite(maxChars) && maxChars > 0
      ? Math.floor(maxChars)
      : DEFAULT_MAX_CHARS

  const raw = await executor.evaluateInIsolatedWorld(
    sessionId,
    frameId,
    (params) => {
      const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'HEAD'])

      function isHidden(el) {
        if (el?.nodeType !== 1) return false
        if (el.hasAttribute('hidden')) return true
        if (String(el.getAttribute('aria-hidden') || '').toLowerCase() === 'true') return true
        try {
          const st = window.getComputedStyle(el)
          if (st && (st.display === 'none' || st.visibility === 'hidden')) return true
        } catch {
          // ignore
        }
        return false
      }

      function isPasswordEl(el) {
        if (el?.nodeType !== 1 || el.tagName !== 'INPUT') return false
        const t = String(
          el.getAttribute('type') || /** @type {HTMLInputElement} */ (el).type || '',
        ).toLowerCase()
        const ac = String(el.getAttribute('autocomplete') || '').toLowerCase()
        return t === 'password' || ac === 'current-password' || ac === 'new-password'
      }

      function safeTextFromNode(node) {
        if (!node) return ''
        if (node.nodeType === 3) return node.nodeValue || ''
        if (node.nodeType !== 1) return ''
        const el = /** @type {Element} */ (node)
        if (SKIP_TAGS.has(el.tagName) || isHidden(el)) return ''
        if (isPasswordEl(el)) return '[REDACTED]'
        let acc = ''
        for (const child of Array.from(el.childNodes)) {
          acc += safeTextFromNode(child)
        }
        return acc
      }

      function buildCssSelector(el) {
        if (el?.nodeType !== 1) return ''
        if (el.id) return `#${CSS.escape ? CSS.escape(el.id) : el.id}`
        const tag = el.tagName.toLowerCase()
        const name = el.getAttribute('name')
        if (name) return `${tag}[name=${JSON.stringify(name)}]`
        const aria = el.getAttribute('aria-label')
        if (aria) return `${tag}[aria-label=${JSON.stringify(aria)}]`
        const type = el.getAttribute('type')
        if (type) return `${tag}[type=${JSON.stringify(type)}]`
        return tag
      }

      function queryShadowChain(chain) {
        if (!Array.isArray(chain) || chain.length === 0) return null
        /** @type {Document | ShadowRoot | Element} */
        let cur = document
        for (let i = 0; i < chain.length; i += 1) {
          let next = null
          try {
            next = cur.querySelector(chain[i])
          } catch {
            return null
          }
          if (!next) return null
          if (i < chain.length - 1) {
            cur = next.shadowRoot || next
          } else {
            return next
          }
        }
        return null
      }

      function collectAllElements(root, chainPrefix, acc) {
        const list = root.querySelectorAll('*')
        for (const el of list) {
          const sel = buildCssSelector(el)
          const elChain = [...chainPrefix, sel]
          acc.push({ el, shadowChain: elChain })
          if (el.shadowRoot) {
            collectAllElements(el.shadowRoot, elChain, acc)
          }
        }
      }

      function resolveTargets() {
        const chained = queryShadowChain(params.shadowChain)
        if (chained) return [chained]
        if (params.selector) {
          try {
            const matched = Array.from(document.querySelectorAll(params.selector))
            if (matched.length > 0) return matched
          } catch {
            return []
          }
        }
        if (params.ref && document.activeElement && document.activeElement !== document.body) {
          return [document.activeElement]
        }
        return document.body ? [document.body] : []
      }

      if (params.format === 'text') {
        const targets = resolveTargets()
        const combined = targets
          .map((el) => safeTextFromNode(el))
          .join('\n')
          .replace(/[ \t]+/g, ' ')
          .replace(/\n{3,}/g, '\n\n')
          .trim()
        return { text: combined, matchCount: targets.length }
      }

      if (params.format === 'attribute') {
        const targets = resolveTargets().slice(0, params.maxItems)
        const attrName = params.attribute ? String(params.attribute) : null
        const items = targets.map((el, idx) => {
          const pw = isPasswordEl(el)
          if (attrName) {
            const lowerAttr = attrName.toLowerCase()
            let val
            if (pw && lowerAttr === 'value') {
              val = '[REDACTED]'
            } else if (lowerAttr === 'value' && 'value' in el) {
              val = /** @type {HTMLInputElement} */ (el).value
            } else {
              val = el.getAttribute(attrName)
            }
            return { index: idx, tag: el.tagName.toLowerCase(), attribute: attrName, value: val }
          }
          /** @type {Record<string, string>} */
          const attrs = {}
          for (const a of Array.from(el.attributes || [])) {
            attrs[a.name] = pw && a.name.toLowerCase() === 'value' ? '[REDACTED]' : a.value
          }
          return { index: idx, tag: el.tagName.toLowerCase(), attributes: attrs }
        })
        return { items, total: items.length }
      }

      if (params.format === 'table') {
        const scope = resolveTargets()[0] || document.body
        const tables =
          scope?.tagName === 'TABLE'
            ? [scope]
            : Array.from((scope || document).querySelectorAll('table')).slice(0, params.maxItems)
        const parsedTables = tables.map((tableEl, tIdx) => {
          /** @type {string[]} */
          let headers = []
          /** @type {string[][]} */
          const rows = []
          const trs = Array.from(tableEl.querySelectorAll('tr')).filter(
            (tr) => tr.closest('table') === tableEl && !isHidden(tr),
          )
          for (const tr of trs) {
            const cells = Array.from(tr.children).filter(
              (c) => (c.tagName === 'TH' || c.tagName === 'TD') && !isHidden(c),
            )
            if (cells.length === 0) continue
            const values = cells.map((c) => safeTextFromNode(c).replace(/\s+/g, ' ').trim())
            if (
              headers.length === 0 &&
              (tr.parentElement?.tagName === 'THEAD' || cells.every((c) => c.tagName === 'TH'))
            ) {
              headers = values
            } else {
              rows.push(values)
            }
          }
          if (headers.length === 0 && rows.length > 0) {
            headers = rows.shift() || []
          }
          const objects = rows.slice(0, params.maxItems).map((row) => {
            /** @type {Record<string, string>} */
            const obj = {}
            for (let c = 0; c < Math.max(headers.length, row.length); c += 1) {
              const key = headers[c] || `col_${c + 1}`
              obj[key] = row[c] ?? ''
            }
            return obj
          })
          return {
            index: tIdx,
            caption: (tableEl.querySelector('caption')?.textContent || '').trim(),
            headers,
            rows: rows.slice(0, params.maxItems),
            objects,
            rowCount: rows.length,
          }
        })
        return { tables: parsedTables, total: parsedTables.length }
      }

      if (params.format === 'list') {
        const targets = resolveTargets()
        /** @type {Array<{ text: string, href?: string, tag: string }>} */
        const items = []
        const first = targets[0]
        if (first && (first.tagName === 'UL' || first.tagName === 'OL')) {
          const lis = Array.from(first.querySelectorAll(':scope > li'))
          for (const li of lis) {
            if (items.length >= params.maxItems) break
            if (isHidden(li)) continue
            const link = li.querySelector('a[href]')
            items.push({
              tag: 'li',
              text: safeTextFromNode(li).replace(/\s+/g, ' ').trim(),
              ...(link ? { href: link.getAttribute('href') || '' } : {}),
            })
          }
        } else if (params.selector) {
          for (const el of targets) {
            if (items.length >= params.maxItems) break
            if (isHidden(el)) continue
            const link = el.tagName === 'A' ? el : el.querySelector('a[href]')
            items.push({
              tag: el.tagName.toLowerCase(),
              text: safeTextFromNode(el).replace(/\s+/g, ' ').trim(),
              ...(link?.getAttribute('href') ? { href: link.getAttribute('href') || '' } : {}),
            })
          }
        } else {
          const lis = Array.from(document.querySelectorAll('ul > li, ol > li'))
          for (const li of lis) {
            if (items.length >= params.maxItems) break
            if (isHidden(li)) continue
            const link = li.querySelector('a[href]')
            items.push({
              tag: 'li',
              text: safeTextFromNode(li).replace(/\s+/g, ' ').trim(),
              ...(link ? { href: link.getAttribute('href') || '' } : {}),
            })
          }
        }
        return { items, total: items.length }
      }

      if (params.format === 'rect') {
        const el = resolveTargets()[0]
        if (!el) return { found: false, rect: null }
        const r = el.getBoundingClientRect()
        return {
          found: true,
          tag: el.tagName.toLowerCase(),
          rect: {
            x: r.left,
            y: r.top,
            width: r.width,
            height: r.height,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
            left: r.left,
          },
          viewport: {
            width: window.innerWidth,
            height: window.innerHeight,
            scrollX: window.scrollX,
            scrollY: window.scrollY,
          },
          visible: !isHidden(el) && (r.width > 0 || r.height > 0),
        }
      }

      // format === 'find'
      /** @type {Array<{ el: Element, shadowChain: string[] }>} */
      const allNodes = []
      collectAllElements(document, [], allNodes)

      const qNeedle = String(params.query ?? params.text ?? '')
        .trim()
        .toLowerCase()
      const roleNeedle = String(params.role ?? '')
        .trim()
        .toLowerCase()
      const selFilter = params.selector ? String(params.selector) : ''

      /** @type {any[]} */
      const matches = []
      for (const { el, shadowChain: chain } of allNodes) {
        if (matches.length >= params.maxItems) break
        if (SKIP_TAGS.has(el.tagName) || isHidden(el)) continue

        if (selFilter) {
          let ok = false
          try {
            ok = el.matches(selFilter)
          } catch {
            ok = false
          }
          if (!ok) continue
        }

        const tag = el.tagName.toLowerCase()
        const explicitRole = (el.getAttribute('role') || '').toLowerCase()
        const pw = isPasswordEl(el)
        const inferredRole =
          explicitRole ||
          (pw
            ? 'password'
            : tag === 'button'
              ? 'button'
              : tag === 'a' && el.hasAttribute('href')
                ? 'link'
                : tag === 'textarea'
                  ? 'textbox'
                  : tag === 'select'
                    ? 'combobox'
                    : tag === 'input'
                      ? (el.getAttribute('type') || 'text').toLowerCase() === 'checkbox'
                        ? 'checkbox'
                        : (el.getAttribute('type') || 'text').toLowerCase() === 'radio'
                          ? 'radio'
                          : 'textbox'
                      : tag)

        if (roleNeedle && inferredRole !== roleNeedle && explicitRole !== roleNeedle) continue

        const labelText = (
          el.getAttribute('aria-label') ||
          el.getAttribute('placeholder') ||
          el.getAttribute('title') ||
          el.getAttribute('alt') ||
          ''
        )
          .replace(/\s+/g, ' ')
          .trim()
        const innerText = safeTextFromNode(el).replace(/\s+/g, ' ').trim().slice(0, 200)
        const name = labelText || innerText

        if (qNeedle) {
          const hay = `${name} ${innerText} ${el.getAttribute('href') || ''}`.toLowerCase()
          if (!hay.includes(qNeedle)) continue
        }

        const r = el.getBoundingClientRect()
        matches.push({
          index: matches.length,
          tag,
          role: inferredRole,
          name: name.slice(0, 160),
          text: innerText,
          selector: chain[chain.length - 1] || tag,
          shadowChain: chain,
          isPassword: pw,
          rect: { x: r.left, y: r.top, width: r.width, height: r.height },
          visible: r.width > 0 || r.height > 0,
        })
      }

      return { matches, total: matches.length }
    },
    {
      args: [
        {
          format,
          ref: ref ?? null,
          selector: selector ?? null,
          shadowChain: Array.isArray(shadowChain) ? shadowChain : null,
          attribute: attribute ?? null,
          query: query ?? null,
          role: role ?? null,
          text: text ?? null,
          maxItems: safeMaxItems,
        },
      ],
      timeoutMs,
      signal,
    },
  )

  if (format === 'text') {
    const fullText = redactSensitiveText(raw?.text ?? '')
    const truncated = fullText.length > safeMaxChars
    return {
      format: 'text',
      text: truncated ? `${fullText.slice(0, safeMaxChars)}...` : fullText,
      length: Math.min(fullText.length, safeMaxChars),
      originalLength: fullText.length,
      truncated,
      matchCount: raw?.matchCount ?? 0,
    }
  }

  return /** @type {Record<string, unknown>} */ (
    redactObject({
      format,
      ...(raw && typeof raw === 'object' ? raw : { value: raw }),
    })
  )
}
