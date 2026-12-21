/**
 * Spectra v2 Accessibility Snapshot & RefRegistry (Zero-dependency, zero Runtime enable).
 * - Uses Accessibility.getFullAXTree (lazy Accessibility.enable) with same-process iframe & OOPIF stitching.
 * - Prunes ignored nodes, collapses generic containers, assigns stable short refs (e1, e2, f2:e1...).
 * - R2-05 Password redaction: forces value="[REDACTED]" for every password input; never leaks plaintext.
 * - Three-tier ref resolution fallback: backendDOMNodeId -> shadowChain isolated world -> AX (role, name) rematch.
 * - Supports mode: 'a11y' | 'delta' | 'schema'.
 */

import { randomUUID } from 'node:crypto'
import { NotFoundError, SpectraError } from '../errors.mjs'
import { redactSensitiveText } from '../redaction.mjs'

const DEFAULT_MAX_NODES = 400
const MAX_SNAPSHOT_HISTORY = 20

const INTERACTIVE_ROLES = new Set([
  'button',
  'link',
  'textbox',
  'searchbox',
  'combobox',
  'listbox',
  'option',
  'checkbox',
  'radio',
  'switch',
  'slider',
  'spinbutton',
  'tab',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'treeitem',
  'gridcell',
  'columnheader',
  'rowheader',
  'password',
  'passwordfield',
  'passwordtext',
  'colorwell',
  'date',
  'time',
  'datetime',
  'file',
])

const KEY_SEMANTIC_ROLES = new Set([
  'heading',
  'img',
  'image',
  'dialog',
  'alertdialog',
  'alert',
  'status',
  'form',
  'region',
  'main',
  'navigation',
  'article',
  'table',
  'iframe',
  'tabpanel',
  'list',
  'listitem',
])

const COLLAPSIBLE_ROLES = new Set([
  'generic',
  'none',
  'presentation',
  'section',
  'div',
  'paragraph',
  'group',
  'layouttable',
  'layouttablecell',
  'layouttablerow',
  'inlinetextbox',
  'linebreak',
])

const TEXT_INPUT_ROLES = new Set(['textbox', 'searchbox', 'combobox', 'password', 'passwordfield'])

/** @type {WeakMap<object, Set<string>>} */
const enabledAccessibilitySessions = new WeakMap()

/**
 * Lazily enable Accessibility domain for a session without touching Runtime domain.
 * @param {any} cdp
 * @param {string} sessionId
 */
async function ensureAccessibilityEnabled(cdp, sessionId) {
  let set = enabledAccessibilitySessions.get(cdp)
  if (!set) {
    set = new Set()
    enabledAccessibilitySessions.set(cdp, set)
  }
  if (set.has(sessionId)) return
  try {
    await cdp.send('Accessibility.enable', {}, { sessionId })
  } catch {
    // Some lightweight mocks or Chromium builds allow getFullAXTree directly.
  }
  set.add(sessionId)
}

/**
 * Extract plain string value from CDP AXValue object.
 * @param {any} axVal
 * @returns {string}
 */
function readAxString(axVal) {
  if (axVal === null || axVal === undefined) return ''
  if (typeof axVal === 'string') return axVal
  if (typeof axVal === 'number' || typeof axVal === 'boolean') return String(axVal)
  if (typeof axVal === 'object' && 'value' in axVal && axVal.value !== undefined && axVal.value !== null) {
    return String(axVal.value)
  }
  return ''
}

/**
 * Extract raw JS primitive from CDP AXValue object.
 * @param {any} axVal
 * @returns {unknown}
 */
function readAxPrimitive(axVal) {
  if (axVal === null || axVal === undefined) return undefined
  if (typeof axVal === 'object' && 'value' in axVal) return axVal.value
  return axVal
}

/**
 * Convert AXNode.properties array into a lookup map.
 * @param {any} node
 * @returns {Map<string, unknown>}
 */
function buildPropertyMap(node) {
  /** @type {Map<string, unknown>} */
  const map = new Map()
  const props = Array.isArray(node?.properties) ? node.properties : []
  for (const prop of props) {
    if (!prop || typeof prop.name !== 'string') continue
    map.set(prop.name.toLowerCase(), readAxPrimitive(prop.value))
  }
  return map
}

/**
 * Parse flat CDP DOM attributes array ['type', 'password', 'name', 'pw'] into a lowercase map.
 * @param {string[] | undefined} attrs
 * @returns {Record<string, string>}
 */
function parseDomAttributes(attrs) {
  /** @type {Record<string, string>} */
  const out = {}
  if (!Array.isArray(attrs)) return out
  for (let i = 0; i + 1 < attrs.length; i += 2) {
    out[String(attrs[i]).toLowerCase()] = String(attrs[i + 1] ?? '')
  }
  return out
}

/**
 * Determine whether an AX node represents a password field based on AX metadata alone.
 * @param {string} roleLower
 * @param {Map<string, unknown>} props
 * @returns {boolean}
 */
function isAxPasswordNode(roleLower, props) {
  if (roleLower.includes('password')) return true
  if (props.get('protected') === true || props.get('ispassword') === true || props.get('secret') === true) {
    return true
  }
  const inputType = String(props.get('inputtype') ?? props.get('type') ?? props.get('textinputtype') ?? '')
    .trim()
    .toLowerCase()
  if (inputType === 'password') return true
  const autocomplete = String(props.get('autocomplete') ?? '')
    .trim()
    .toLowerCase()
  if (autocomplete.includes('password')) return true
  return false
}

/**
 * Inspect DOM node attributes via DOM.describeNode to detect input[type="password"] even when AXTree omits flags.
 * @param {any} cdp
 * @param {string} sessionId
 * @param {number} backendDOMNodeId
 * @returns {Promise<{ isPassword: boolean, tagName: string, inputType: string, shadowChain: string[] }>}
 */
async function inspectDomNodeMetadata(cdp, sessionId, backendDOMNodeId) {
  try {
    const described = await cdp.send(
      'DOM.describeNode',
      { backendNodeId: backendDOMNodeId, depth: 0 },
      { sessionId },
    )
    const domNode = described?.node
    const tagName = String(domNode?.localName || domNode?.nodeName || '').toLowerCase()
    const attrs = parseDomAttributes(domNode?.attributes)
    const inputType = (attrs.type ?? '').toLowerCase()
    const autocomplete = (attrs.autocomplete ?? '').toLowerCase()
    const isPassword =
      (tagName === 'input' && inputType === 'password') ||
      autocomplete === 'current-password' ||
      autocomplete === 'new-password'

    /** @type {string[]} */
    const shadowChain = []
    if (attrs.id) {
      shadowChain.push(`#${attrs.id}`)
    } else if (tagName) {
      let selector = tagName
      if (attrs.name) selector += `[name=${JSON.stringify(attrs.name)}]`
      else if (attrs['aria-label']) selector += `[aria-label=${JSON.stringify(attrs['aria-label'])}]`
      else if (attrs.type) selector += `[type=${JSON.stringify(attrs.type)}]`
      shadowChain.push(selector)
    }

    return { isPassword, tagName, inputType, shadowChain }
  } catch {
    return { isPassword: false, tagName: '', inputType: '', shadowChain: [] }
  }
}

/**
 * Compute center point & bounding rect from a CDP quad ([x1,y1,x2,y2,x3,y3,x4,y4]).
 * @param {number[]} quad
 */
function quadToGeometry(quad) {
  const xs = [quad[0], quad[2], quad[4], quad[6]]
  const ys = [quad[1], quad[3], quad[5], quad[7]]
  const minX = Math.min(...xs)
  const maxX = Math.max(...xs)
  const minY = Math.min(...ys)
  const maxY = Math.max(...ys)
  const width = Math.max(0, maxX - minX)
  const height = Math.max(0, maxY - minY)
  return {
    x: minX + width / 2,
    y: minY + height / 2,
    rect: { x: minX, y: minY, width, height },
  }
}

/**
 * Quote YAML attribute strings cleanly and concisely.
 * @param {string} raw
 * @param {number} [maxLen]
 * @returns {string}
 */
function quoteYamlValue(raw, maxLen = 120) {
  const cleaned = String(raw).replace(/\s+/g, ' ').trim()
  const sliced = cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned
  return JSON.stringify(sliced)
}

/**
 * Compute a concise line-level diff between two YAML snapshots using LCS dynamic programming.
 * @param {string[]} prevLines
 * @param {string[]} nextLines
 */
function computeLineDiff(prevLines, nextLines) {
  const m = prevLines.length
  const n = nextLines.length

  // Trim common prefix & suffix to keep DP matrix tiny.
  let start = 0
  while (start < m && start < n && prevLines[start] === nextLines[start]) {
    start += 1
  }
  let endPrev = m - 1
  let endNext = n - 1
  while (endPrev >= start && endNext >= start && prevLines[endPrev] === nextLines[endNext]) {
    endPrev -= 1
    endNext -= 1
  }

  const midPrev = prevLines.slice(start, endPrev + 1)
  const midNext = nextLines.slice(start, endNext + 1)

  // Guard against quadratic blowup on huge diffs: fallback to simple set/index diff if too large.
  if (midPrev.length * midNext.length > 250_000) {
    /** @type {string[]} */
    const out = []
    if (start > 0) out.push(`  ... (${start} unchanged lines)`)
    for (const line of midPrev) out.push(`- ${line}`)
    for (const line of midNext) out.push(`+ ${line}`)
    const suffixCount = m - 1 - endPrev
    if (suffixCount > 0) out.push(`  ... (${suffixCount} unchanged lines)`)
    return {
      diffText: out.join('\n'),
      added: midNext.length,
      removed: midPrev.length,
      unchanged: start + suffixCount,
    }
  }

  const pLen = midPrev.length
  const nLen = midNext.length
  const dp = Array.from({ length: pLen + 1 }, () => new Uint32Array(nLen + 1))

  for (let i = pLen - 1; i >= 0; i -= 1) {
    for (let j = nLen - 1; j >= 0; j -= 1) {
      if (midPrev[i] === midNext[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1])
      }
    }
  }

  /** @type {Array<{ op: '=' | '+' | '-', line: string }>} */
  const ops = []
  let i = 0
  let j = 0
  while (i < pLen && j < nLen) {
    if (midPrev[i] === midNext[j]) {
      ops.push({ op: '=', line: midPrev[i] })
      i += 1
      j += 1
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ op: '-', line: midPrev[i] })
      i += 1
    } else {
      ops.push({ op: '+', line: midNext[j] })
      j += 1
    }
  }
  while (i < pLen) {
    ops.push({ op: '-', line: midPrev[i] })
    i += 1
  }
  while (j < nLen) {
    ops.push({ op: '+', line: midNext[j] })
    j += 1
  }

  /** @type {string[]} */
  const lines = []
  let added = 0
  let removed = 0
  let unchanged = start + (m - 1 - endPrev)

  if (start > 0) lines.push(`  ... (${start} unchanged lines)`)
  let unchangedRun = 0
  const flushUnchanged = () => {
    if (unchangedRun > 0) {
      lines.push(`  ... (${unchangedRun} unchanged lines)`)
      unchangedRun = 0
    }
  }

  for (const item of ops) {
    if (item.op === '=') {
      unchanged += 1
      unchangedRun += 1
    } else {
      flushUnchanged()
      if (item.op === '+') added += 1
      else removed += 1
      lines.push(`${item.op} ${item.line}`)
    }
  }
  flushUnchanged()
  const suffixCount = m - 1 - endPrev
  if (suffixCount > 0) lines.push(`  ... (${suffixCount} unchanged lines)`)

  if (added === 0 && removed === 0) {
    return {
      diffText: '# No changes since previous snapshot',
      added: 0,
      removed: 0,
      unchanged: n,
    }
  }

  return {
    diffText: lines.join('\n'),
    added,
    removed,
    unchanged,
  }
}

/**
 * Resolve element via Tier 1 (backendDOMNodeId -> scrollIntoViewIfNeeded + getContentQuads).
 * @param {any} cdp
 * @param {string} sessionId
 * @param {number} backendDOMNodeId
 */
async function resolveViaBackendNodeId(cdp, sessionId, backendDOMNodeId) {
  if (typeof backendDOMNodeId !== 'number' || backendDOMNodeId <= 0) return null
  try {
    await cdp
      .send('DOM.scrollIntoViewIfNeeded', { backendNodeId: backendDOMNodeId }, { sessionId })
      .catch(() => undefined)

    const quadsRes = await cdp.send('DOM.getContentQuads', { backendNodeId: backendDOMNodeId }, { sessionId })
    const quads = Array.isArray(quadsRes?.quads) ? quadsRes.quads : []
    for (const quad of quads) {
      if (Array.isArray(quad) && quad.length >= 8) {
        const geom = quadToGeometry(quad)
        if (geom.rect.width > 0 || geom.rect.height > 0) {
          return geom
        }
      }
    }

    // Fallback to DOM.getBoxModel when getContentQuads returns empty.
    const boxRes = await cdp
      .send('DOM.getBoxModel', { backendNodeId: backendDOMNodeId }, { sessionId })
      .catch(() => null)
    const contentQuad = boxRes?.model?.content ?? boxRes?.model?.border
    if (Array.isArray(contentQuad) && contentQuad.length >= 8) {
      return quadToGeometry(contentQuad)
    }
    return null
  } catch {
    return null
  }
}

/**
 * Resolve element via Tier 2 (shadowChain CSS piercing inside isolated world).
 * @param {any} executor
 * @param {string} sessionId
 * @param {string} frameId
 * @param {string[]} shadowChain
 * @param {string} role
 * @param {string} name
 */
async function resolveViaShadowChain(executor, sessionId, frameId, shadowChain, role, name) {
  if (!executor || !sessionId || !frameId) return null
  const chain = Array.isArray(shadowChain) ? shadowChain.filter(Boolean) : []
  if (chain.length === 0 && !role && !name) return null

  try {
    const res = await executor.evaluateInIsolatedWorld(
      sessionId,
      frameId,
      (selChain, targetRole, targetName) => {
        /** @param {Document | ShadowRoot | Element} root */
        const queryByChain = (root, segments) => {
          let current = root
          for (let idx = 0; idx < segments.length; idx += 1) {
            const sel = segments[idx]
            let found = null
            try {
              found = current.querySelector(sel)
            } catch {
              return null
            }
            if (!found) return null
            if (idx < segments.length - 1) {
              current = found.shadowRoot ?? found
            } else {
              return found
            }
          }
          return null
        }

        /** @param {Document | ShadowRoot} root */
        const searchShadowTree = (root, predicate) => {
          const all = root.querySelectorAll('*')
          for (const el of all) {
            if (predicate(el)) return el
            if (el.shadowRoot) {
              const nested = searchShadowTree(el.shadowRoot, predicate)
              if (nested) return nested
            }
          }
          return null
        }

        let el = selChain.length > 0 ? queryByChain(document, selChain) : null

        if (!el && selChain.length === 1) {
          const singleSel = selChain[0]
          el = searchShadowTree(document, (candidate) => {
            try {
              return candidate.matches(singleSel)
            } catch {
              return false
            }
          })
        }

        if (!el && (targetRole || targetName)) {
          const normRole = String(targetRole || '').toLowerCase()
          const normName = String(targetName || '')
            .trim()
            .toLowerCase()
          el = searchShadowTree(document, (candidate) => {
            const tag = candidate.tagName.toLowerCase()
            const explicitRole = (candidate.getAttribute('role') || '').toLowerCase()
            const impliedRole =
              explicitRole ||
              (tag === 'button'
                ? 'button'
                : tag === 'a' && candidate.hasAttribute('href')
                  ? 'link'
                  : tag === 'textarea'
                    ? 'textbox'
                    : tag === 'select'
                      ? 'combobox'
                      : tag === 'input'
                        ? (candidate.getAttribute('type') || 'text').toLowerCase() === 'checkbox'
                          ? 'checkbox'
                          : (candidate.getAttribute('type') || 'text').toLowerCase() === 'radio'
                            ? 'radio'
                            : 'textbox'
                        : '')
            if (normRole && impliedRole !== normRole && !(normRole === 'password' && tag === 'input')) {
              return false
            }
            if (!normName) return true
            const candidateName = (
              candidate.getAttribute('aria-label') ||
              candidate.getAttribute('placeholder') ||
              candidate.getAttribute('title') ||
              candidate.textContent ||
              ''
            )
              .replace(/\s+/g, ' ')
              .trim()
              .toLowerCase()
            return candidateName === normName || candidateName.includes(normName)
          })
        }

        if (!el) return null
        el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' })
        const r = el.getBoundingClientRect()
        const tag = el.tagName.toLowerCase()
        const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : ''
        return {
          x: r.left + r.width / 2,
          y: r.top + r.height / 2,
          rect: { x: r.left, y: r.top, width: r.width, height: r.height },
          isPassword: tag === 'input' && inputType === 'password',
        }
      },
      { args: [chain, role, name] },
    )
    return res ?? null
  } catch {
    return null
  }
}

/**
 * Resolve element via Tier 3 (AX tree rematch by role + name).
 * @param {any} cdp
 * @param {string} sessionId
 * @param {string} frameId
 * @param {string} role
 * @param {string} name
 */
async function resolveViaAxRematch(cdp, sessionId, frameId, role, name) {
  if (!cdp || !sessionId || !role) return null
  try {
    await ensureAccessibilityEnabled(cdp, sessionId)
    const params = frameId ? { frameId } : {}
    let treeRes
    try {
      treeRes = await cdp.send('Accessibility.getFullAXTree', params, { sessionId })
    } catch {
      treeRes = await cdp.send('Accessibility.getFullAXTree', {}, { sessionId })
    }
    const nodes = Array.isArray(treeRes?.nodes) ? treeRes.nodes : []
    const wantRole = role.toLowerCase()
    const wantName = (name ?? '').trim().toLowerCase()

    for (const node of nodes) {
      if (node?.ignored) continue
      const nRole = readAxString(node?.role).toLowerCase()
      const nName = readAxString(node?.name).trim().toLowerCase()
      if (nRole !== wantRole) continue
      if (wantName && nName !== wantName) continue
      const backendId = node?.backendDOMNodeId
      if (typeof backendId === 'number' && backendId > 0) {
        const geom = await resolveViaBackendNodeId(cdp, sessionId, backendId)
        if (geom) {
          return { ...geom, backendDOMNodeId: backendId }
        }
      }
    }
    return null
  } catch {
    return null
  }
}

/**
 * Create a per-profile RefRegistry with generation tracking, snapshot history, and 3-tier ref resolution.
 */
export function createRefRegistry() {
  /** @type {Map<string, Map<string, any>>} */
  const refsByProfile = new Map()
  /** @type {Map<string, Map<string, number>>} */
  const generationsByProfile = new Map()
  /** @type {Map<string, Map<string, { snapshotId: string, profileId: string, targetId: string, generation: number, yaml: string, lines: string[], createdAt: number }>>} */
  const snapshotsByProfile = new Map()
  /** @type {Map<string, { cdp: any, router: any, executor: any }>} */
  const runtimeByProfile = new Map()

  /**
   * @param {string} profileId
   */
  function getProfileRefs(profileId) {
    let map = refsByProfile.get(profileId)
    if (!map) {
      map = new Map()
      refsByProfile.set(profileId, map)
    }
    return map
  }

  /**
   * @param {string} profileId
   */
  function getProfileGenerations(profileId) {
    let map = generationsByProfile.get(profileId)
    if (!map) {
      map = new Map()
      generationsByProfile.set(profileId, map)
    }
    return map
  }

  /**
   * @param {string} profileId
   */
  function getProfileSnapshots(profileId) {
    let map = snapshotsByProfile.get(profileId)
    if (!map) {
      map = new Map()
      snapshotsByProfile.set(profileId, map)
    }
    return map
  }

  /**
   * Bind runtime primitives for a profile so resolveRef(profileId, ref) works with 2 arguments.
   * @param {string} profileId
   * @param {{ cdp: any, router?: any, executor?: any }} runtime
   */
  function bindRuntime(profileId, runtime) {
    runtimeByProfile.set(profileId, {
      cdp: runtime?.cdp ?? null,
      router: runtime?.router ?? null,
      executor: runtime?.executor ?? null,
    })
  }

  /**
   * Increment and return the active generation for a profile target.
   * @param {string} profileId
   * @param {string} [targetId]
   * @returns {number}
   */
  function beginGeneration(profileId, targetId = 'default') {
    const gens = getProfileGenerations(profileId)
    const next = (gens.get(targetId) ?? 0) + 1
    gens.set(targetId, next)
    return next
  }

  /**
   * Return current generation for a profile target.
   * @param {string} profileId
   * @param {string} [targetId]
   * @returns {number}
   */
  function getGeneration(profileId, targetId = 'default') {
    return generationsByProfile.get(profileId)?.get(targetId) ?? 0
  }

  /**
   * Register a ref record in the registry.
   * @param {{
   *   ref: string,
   *   profileId: string,
   *   targetId: string,
   *   sessionId: string,
   *   frameId: string,
   *   generation: number,
   *   backendDOMNodeId: number | null,
   *   role: string,
   *   name: string,
   *   shadowChain?: string[],
   *   isPassword?: boolean,
   * }} record
   */
  function register(record) {
    const map = getProfileRefs(record.profileId)
    const normalized = {
      ref: record.ref,
      profileId: record.profileId,
      targetId: record.targetId,
      sessionId: record.sessionId,
      frameId: record.frameId,
      generation: record.generation,
      backendDOMNodeId: record.backendDOMNodeId ?? null,
      role: record.role ?? '',
      name: record.name ?? '',
      shadowChain: Array.isArray(record.shadowChain) ? [...record.shadowChain] : [],
      isPassword: Boolean(record.isPassword),
    }
    map.set(record.ref, normalized)
    return normalized
  }

  /**
   * Lookup a raw ref record without runtime resolution.
   * @param {string} profileId
   * @param {string} ref
   */
  function get(profileId, ref) {
    return refsByProfile.get(profileId)?.get(ref) ?? null
  }

  /**
   * List registered refs for a profile (optionally filtered by targetId).
   * @param {string} profileId
   * @param {string} [targetId]
   */
  function list(profileId, targetId) {
    const map = refsByProfile.get(profileId)
    if (!map) return []
    const all = [...map.values()]
    return targetId ? all.filter((entry) => entry.targetId === targetId) : all
  }

  /**
   * Persist snapshot text for subsequent mode='delta' comparisons (bounded LRU).
   * @param {string} profileId
   * @param {{ snapshotId: string, targetId: string, generation: number, yaml: string, lines: string[] }} record
   */
  function saveSnapshot(profileId, record) {
    const hist = getProfileSnapshots(profileId)
    hist.set(record.snapshotId, {
      ...record,
      profileId,
      createdAt: Date.now(),
    })
    while (hist.size > MAX_SNAPSHOT_HISTORY) {
      const oldestKey = hist.keys().next().value
      if (oldestKey === undefined) break
      hist.delete(oldestKey)
    }
  }

  /**
   * Retrieve a previously captured snapshot record by snapshotId.
   * @param {string} profileId
   * @param {string} snapshotId
   */
  function getSnapshot(profileId, snapshotId) {
    return snapshotsByProfile.get(profileId)?.get(snapshotId) ?? null
  }

  /**
   * Clear refs for a specific targetId within a profile.
   * @param {string} profileId
   * @param {string} targetId
   */
  function clearTarget(profileId, targetId) {
    const map = refsByProfile.get(profileId)
    if (map) {
      for (const [ref, entry] of map.entries()) {
        if (entry.targetId === targetId) map.delete(ref)
      }
    }
    generationsByProfile.get(profileId)?.delete(targetId)
  }

  /**
   * Release all refs, generations, snapshot history, and runtime bindings for a closed profile.
   * @param {string} profileId
   */
  function clearProfile(profileId) {
    refsByProfile.delete(profileId)
    generationsByProfile.delete(profileId)
    snapshotsByProfile.delete(profileId)
    runtimeByProfile.delete(profileId)
  }

  /**
   * Resolve a ref with generation staleness guard and three-tier fallback:
   *   Tier 1: backendDOMNodeId -> DOM.scrollIntoViewIfNeeded + DOM.getContentQuads
   *   Tier 2: shadowChain in isolated world
   *   Tier 3: AX (role, name) rematch
   * Throws SpectraError('STALE_REF', ...) when generation does not match or element cannot be resolved.
   *
   * @param {string} profileId
   * @param {string} ref
   * @param {{ cdp?: any, router?: any, executor?: any, checkStale?: boolean }} [runtimeOverride]
   */
  async function resolveRef(profileId, ref, runtimeOverride = {}) {
    const entry = get(profileId, ref)
    if (!entry) {
      throw new NotFoundError(`Unknown element ref: ${ref}`, {
        details: { reasonCode: 'REF_NOT_FOUND', profileId, ref },
      })
    }

    const checkStale = runtimeOverride.checkStale !== false
    if (checkStale) {
      const currentGen = getGeneration(profileId, entry.targetId)
      if (currentGen > 0 && entry.generation !== currentGen) {
        throw new SpectraError(
          'STALE_REF',
          `Element ref "${ref}" is stale (ref generation ${entry.generation} !== current generation ${currentGen}); capture a fresh snapshot`,
          {
            status: 409,
            retryable: true,
            details: {
              reasonCode: 'STALE_REF',
              profileId,
              ref,
              targetId: entry.targetId,
              refGeneration: entry.generation,
              currentGeneration: currentGen,
            },
          },
        )
      }
    }

    const bound = runtimeByProfile.get(profileId)
    const cdp = runtimeOverride.cdp ?? bound?.cdp ?? null
    const router = runtimeOverride.router ?? bound?.router ?? null
    const executor = runtimeOverride.executor ?? bound?.executor ?? null

    // Resolve live sessionId if OOPIF / router has updated mapping
    const frameHandle = router?.getFrameHandle?.(entry.targetId, entry.frameId)
    const sessionId = frameHandle?.sessionId ?? entry.sessionId
    const frameId = frameHandle?.frameId ?? entry.frameId

    if (!cdp) {
      return {
        ...entry,
        sessionId,
        frameId,
        resolvedBy: 'registry',
      }
    }

    // Tier 1: backendDOMNodeId -> DOM.scrollIntoViewIfNeeded + DOM.getContentQuads
    if (typeof entry.backendDOMNodeId === 'number' && entry.backendDOMNodeId > 0) {
      const tier1 = await resolveViaBackendNodeId(cdp, sessionId, entry.backendDOMNodeId)
      if (tier1) {
        return {
          ...entry,
          sessionId,
          frameId,
          x: tier1.x,
          y: tier1.y,
          rect: tier1.rect,
          resolvedBy: 'backendDOMNodeId',
        }
      }
    }

    // Tier 2: shadowChain isolated world fallback
    const tier2 = await resolveViaShadowChain(
      executor,
      sessionId,
      frameId,
      entry.shadowChain,
      entry.role,
      entry.name,
    )
    if (tier2) {
      return {
        ...entry,
        sessionId,
        frameId,
        x: tier2.x,
        y: tier2.y,
        rect: tier2.rect,
        isPassword: entry.isPassword || Boolean(tier2.isPassword),
        resolvedBy: 'shadowChain',
      }
    }

    // Tier 3: AX (role, name) rematch
    const tier3 = await resolveViaAxRematch(cdp, sessionId, frameId, entry.role, entry.name)
    if (tier3) {
      entry.backendDOMNodeId = tier3.backendDOMNodeId
      return {
        ...entry,
        sessionId,
        frameId,
        backendDOMNodeId: tier3.backendDOMNodeId,
        x: tier3.x,
        y: tier3.y,
        rect: tier3.rect,
        resolvedBy: 'axRematch',
      }
    }

    throw new SpectraError(
      'STALE_REF',
      `Element ref "${ref}" could not be located on current page; capture a fresh snapshot`,
      {
        status: 409,
        retryable: true,
        details: {
          reasonCode: 'STALE_REF',
          profileId,
          ref,
          targetId: entry.targetId,
          role: entry.role,
          name: entry.name,
        },
      },
    )
  }

  return {
    bindRuntime,
    beginGeneration,
    getGeneration,
    register,
    get,
    list,
    saveSnapshot,
    getSnapshot,
    clearTarget,
    clearProfile,
    resolveRef,
    size: (profileId) => (profileId ? (refsByProfile.get(profileId)?.size ?? 0) : refsByProfile.size),
  }
}

/**
 * Normalize raw CDP AX nodes into a pruned tree, assigning refs and enforcing R2-05 password redaction.
 * @param {any} cdp
 * @param {any[]} rawNodes
 * @param {{
 *   profileId: string,
 *   targetId: string,
 *   sessionId: string,
 *   frameId: string,
 *   generation: number,
 *   refPrefix: string,
 *   compact: boolean,
 *   refRegistry: ReturnType<typeof createRefRegistry>,
 *   nodeBudget: { remaining: number, truncated: boolean, droppedCount: number },
 * }} ctx
 */
async function buildNormalizedAxSubtree(cdp, rawNodes, ctx) {
  if (!Array.isArray(rawNodes) || rawNodes.length === 0) return []

  /** @type {Map<string, any>} */
  const byId = new Map()
  /** @type {Set<string>} */
  const childIdsSeen = new Set()

  for (const node of rawNodes) {
    if (!node?.nodeId) continue
    byId.set(String(node.nodeId), node)
    if (Array.isArray(node.childIds)) {
      for (const cid of node.childIds) childIdsSeen.add(String(cid))
    }
  }

  const roots = rawNodes.filter((n) => n?.nodeId && !childIdsSeen.has(String(n.nodeId)))
  if (roots.length === 0 && rawNodes[0]) roots.push(rawNodes[0])

  let refSeq = 0
  /** @type {Set<string>} */
  const visited = new Set()

  /**
   * @param {any} rawNode
   * @param {string} parentName
   * @returns {Promise<any[]>}
   */
  async function visit(rawNode, parentName) {
    if (!rawNode?.nodeId) return []
    const nodeId = String(rawNode.nodeId)
    if (visited.has(nodeId)) return []
    visited.add(nodeId)

    const childIds = Array.isArray(rawNode.childIds) ? rawNode.childIds : []
    const rawRole = readAxString(rawNode.role)
    const roleLower = rawRole.toLowerCase()
    const rawName = readAxString(rawNode.name).replace(/\s+/g, ' ').trim()
    const props = buildPropertyMap(rawNode)
    const backendDOMNodeId =
      typeof rawNode.backendDOMNodeId === 'number' && rawNode.backendDOMNodeId > 0
        ? rawNode.backendDOMNodeId
        : null

    // Prune ignored nodes while hoisting non-ignored descendants.
    if (rawNode.ignored) {
      const hoisted = []
      for (const cid of childIds) {
        const child = byId.get(String(cid))
        if (child) hoisted.push(...(await visit(child, parentName)))
      }
      return hoisted
    }

    // Deduplicate redundant StaticText matching parent accessible name.
    if (roleLower === 'statictext' && ctx.compact && rawName && rawName === parentName) {
      return []
    }

    const isNonInteractiveLeaf =
      roleLower === 'inlinetextbox' ||
      roleLower === 'statictext' ||
      roleLower === 'generic' ||
      roleLower === 'none' ||
      roleLower === 'presentation' ||
      roleLower === 'linebreak' ||
      roleLower === 'rootwebarea' ||
      roleLower === 'webarea' ||
      roleLower === 'document'
    const isFocusable = props.get('focusable') === true
    const isEditable = Boolean(props.get('editable'))
    const isInteractive =
      INTERACTIVE_ROLES.has(roleLower) || (!isNonInteractiveLeaf && (isFocusable || isEditable))
    const isKeySemantic = KEY_SEMANTIC_ROLES.has(roleLower)

    // Detect password fields via AX metadata + DOM.describeNode verification (R2-05).
    let isPassword = isAxPasswordNode(roleLower, props)
    /** @type {string[]} */
    let shadowChain = []
    let inputType = ''

    const rawValue = readAxString(rawNode.value)
    if (backendDOMNodeId && (isPassword || TEXT_INPUT_ROLES.has(roleLower) || isInteractive)) {
      const domMeta = await inspectDomNodeMetadata(cdp, ctx.sessionId, backendDOMNodeId)
      if (domMeta.isPassword) isPassword = true
      if (domMeta.inputType) inputType = domMeta.inputType
      shadowChain = domMeta.shadowChain
    }

    // R2-05: Password values are ALWAYS forced to "[REDACTED]", never plaintext.
    const safeValue = isPassword
      ? '[REDACTED]'
      : rawValue.length > 0
        ? redactSensitiveText(rawValue)
        : undefined
    const safeName = rawName.length > 0 ? redactSensitiveText(rawName) : ''

    const children = []
    for (const cid of childIds) {
      const child = byId.get(String(cid))
      if (child) {
        children.push(...(await visit(child, safeName || parentName)))
      }
    }

    // Collapse meaningless generic wrappers in compact mode.
    const hasUsefulMeta =
      safeName.length > 0 ||
      safeValue !== undefined ||
      isInteractive ||
      isKeySemantic ||
      roleLower === 'rootwebarea' ||
      roleLower === 'webarea' ||
      roleLower === 'document'

    if (ctx.compact && COLLAPSIBLE_ROLES.has(roleLower) && !hasUsefulMeta) {
      return children
    }

    if (ctx.compact && roleLower === 'statictext' && safeName.length === 0) {
      return []
    }

    if (ctx.nodeBudget.remaining <= 0) {
      ctx.nodeBudget.truncated = true
      ctx.nodeBudget.droppedCount += 1 + children.length
      return []
    }
    ctx.nodeBudget.remaining -= 1

    const displayRole =
      roleLower === 'rootwebarea' || roleLower === 'webarea'
        ? 'document'
        : isPassword
          ? 'password'
          : rawRole || 'generic'

    /** @type {string | null} */
    let assignedRef = null
    if (isInteractive || (isKeySemantic && (safeName.length > 0 || backendDOMNodeId !== null))) {
      refSeq += 1
      assignedRef = `${ctx.refPrefix}e${refSeq}`
      ctx.refRegistry.register({
        ref: assignedRef,
        profileId: ctx.profileId,
        targetId: ctx.targetId,
        sessionId: ctx.sessionId,
        frameId: ctx.frameId,
        generation: ctx.generation,
        backendDOMNodeId,
        role: isPassword ? 'password' : roleLower,
        name: safeName,
        shadowChain,
        isPassword,
      })
    }

    /** @type {Record<string, unknown>} */
    const attrs = {}
    if (assignedRef) attrs.ref = assignedRef
    if (isPassword) attrs.password = true
    if (safeValue !== undefined) attrs.value = safeValue
    if (inputType && inputType !== 'text' && !isPassword) attrs.type = inputType

    const urlProp = props.get('url')
    if (typeof urlProp === 'string' && urlProp.trim().length > 0) {
      attrs.url = redactSensitiveText(urlProp.trim())
    }
    const levelProp = props.get('level')
    if (typeof levelProp === 'number' && levelProp > 0) attrs.level = levelProp
    if (props.get('disabled') === true) attrs.disabled = true
    if (props.get('required') === true) attrs.required = true
    if (props.get('readonly') === true) attrs.readonly = true
    if (props.get('focused') === true) attrs.focused = true
    if (props.get('selected') === true) attrs.selected = true
    if (props.get('expanded') !== undefined) attrs.expanded = Boolean(props.get('expanded'))
    if (props.get('pressed') !== undefined && props.get('pressed') !== 'false') {
      attrs.pressed = props.get('pressed')
    }
    const checkedProp = props.get('checked')
    if (checkedProp !== undefined && checkedProp !== 'false' && checkedProp !== false) {
      attrs.checked = checkedProp === 'mixed' ? 'mixed' : true
    }

    return [
      {
        role: displayRole,
        roleLower: isPassword ? 'password' : roleLower,
        name: safeName,
        ref: assignedRef,
        isInteractive,
        isPassword,
        frameId: ctx.frameId,
        sessionId: ctx.sessionId,
        attrs,
        children,
      },
    ]
  }

  const normalizedRoots = []
  for (const root of roots) {
    normalizedRoots.push(...(await visit(root, '')))
  }
  return normalizedRoots
}

/**
 * Render normalized AX tree to compact Playwright-MCP YAML lines.
 * @param {any[]} nodes
 * @param {number} depth
 * @param {string[]} out
 */
function renderTreeToYamlLines(nodes, depth, out) {
  const indent = '  '.repeat(depth)
  for (const node of nodes) {
    const parts = [`- ${node.role}`]
    if (node.name) {
      parts.push(quoteYamlValue(node.name))
    }
    const attrs = node.attrs ?? {}
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === false) continue
      if (v === true) {
        parts.push(`[${k}]`)
      } else if (typeof v === 'number') {
        parts.push(`[${k}=${v}]`)
      } else if (k === 'ref') {
        parts.push(`[ref=${v}]`)
      } else {
        parts.push(`[${k}=${quoteYamlValue(String(v))}]`)
      }
    }
    const hasChildren = Array.isArray(node.children) && node.children.length > 0
    out.push(`${indent}${parts.join(' ')}${hasChildren ? ':' : ''}`)
    if (hasChildren) {
      renderTreeToYamlLines(node.children, depth + 1, out)
    }
  }
}

/**
 * Extract structured form and interactive control schema from normalized AX tree.
 * @param {any[]} nodes
 */
function buildPageSchemaSummary(nodes) {
  /** @type {any[]} */
  const forms = []
  /** @type {any[]} */
  const interactiveControls = []
  /** @type {Record<string, number>} */
  const countsByRole = {}

  /**
   * @param {any[]} list
   * @param {any | null} currentForm
   */
  function walk(list, currentForm) {
    for (const node of list) {
      let formRef = currentForm
      if (node.roleLower === 'form') {
        formRef = {
          ref: node.ref,
          name: node.name || '',
          frameId: node.frameId,
          fields: [],
        }
        forms.push(formRef)
      }

      if (node.isInteractive && node.ref) {
        countsByRole[node.roleLower] = (countsByRole[node.roleLower] ?? 0) + 1
        const control = {
          ref: node.ref,
          role: node.roleLower,
          name: node.name,
          frameId: node.frameId,
          isPassword: Boolean(node.isPassword),
          ...(node.attrs.value !== undefined
            ? { value: node.isPassword ? '[REDACTED]' : node.attrs.value }
            : {}),
          ...(node.attrs.type ? { type: node.attrs.type } : {}),
          ...(node.attrs.required ? { required: true } : {}),
          ...(node.attrs.disabled ? { disabled: true } : {}),
          ...(node.attrs.checked !== undefined ? { checked: node.attrs.checked } : {}),
          ...(node.attrs.url ? { url: node.attrs.url } : {}),
        }
        interactiveControls.push(control)
        if (formRef) {
          formRef.fields.push(control)
        }
      }

      if (Array.isArray(node.children) && node.children.length > 0) {
        walk(node.children, formRef)
      }
    }
  }

  walk(nodes, null)
  return {
    forms,
    interactiveControls,
    countsByRole,
    totalInteractive: interactiveControls.length,
  }
}

/**
 * Discover child frames (both same-process and OOPIF) for a target.
 * @param {any} cdp
 * @param {any} router
 * @param {string} targetId
 * @param {string} mainSessionId
 * @param {string} mainFrameId
 */
async function discoverSubframes(cdp, router, targetId, mainSessionId, mainFrameId) {
  /** @type {Map<string, { frameId: string, sessionId: string, url: string, name: string, isOopif: boolean }>} */
  const found = new Map()

  // 1. Router-tracked frames (includes OOPIFs)
  const routerFrames = router?.listFrames?.(targetId) ?? []
  for (const f of routerFrames) {
    if (!f?.frameId || f.frameId === mainFrameId) continue
    found.set(f.frameId, {
      frameId: f.frameId,
      sessionId: f.sessionId || mainSessionId,
      url: f.url ?? '',
      name: f.name ?? '',
      isOopif: Boolean(f.isOopif || (f.sessionId && f.sessionId !== mainSessionId)),
    })
  }

  // 2. Router-tracked OOPIF sessions directly linked to mainSessionId / targetId
  const oopifs = router?.listOopifSessions?.() ?? []
  for (const oopif of oopifs) {
    if (!oopif?.sessionId || oopif.sessionId === mainSessionId) continue
    if (oopif.rootTargetId && targetId && oopif.rootTargetId !== targetId) continue
    const fid = oopif.targetId || oopif.sessionId
    if (!found.has(fid)) {
      found.set(fid, {
        frameId: fid,
        sessionId: oopif.sessionId,
        url: oopif.url ?? '',
        name: oopif.title ?? '',
        isOopif: true,
      })
    }
  }

  // 3. Fallback Page.getFrameTree for same-process iframes not yet seen by events
  try {
    const frameTreeRes = await cdp.send('Page.getFrameTree', {}, { sessionId: mainSessionId })
    const walkFrameTree = (node) => {
      if (!node?.frame) return
      const fid = node.frame.id
      if (fid && fid !== mainFrameId && !found.has(fid)) {
        const handle = router?.getFrameHandle?.(targetId, fid)
        found.set(fid, {
          frameId: fid,
          sessionId: handle?.sessionId ?? mainSessionId,
          url: node.frame.url ?? '',
          name: node.frame.name ?? '',
          isOopif: Boolean(handle?.isOopif),
        })
      }
      if (Array.isArray(node.childFrames)) {
        for (const child of node.childFrames) walkFrameTree(child)
      }
    }
    walkFrameTree(frameTreeRes?.frameTree)
  } catch {
    // Page.getFrameTree optional on mocks
  }

  return [...found.values()]
}

/**
 * Capture an accessibility snapshot of the active target (with optional iframe/OOPIF stitching,
 * R2-05 password redaction, delta diffing, and schema extraction).
 *
 * @param {any} cdp
 * @param {any} router
 * @param {any} executor
 * @param {{
 *   profileId?: string,
 *   targetId?: string,
 *   sessionId?: string,
 *   frameId?: string,
 *   mode?: 'a11y' | 'delta' | 'schema',
 *   previousSnapshotId?: string,
 *   compact?: boolean,
 *   includeIframes?: boolean,
 *   maxNodes?: number,
 *   refRegistry?: ReturnType<typeof createRefRegistry>,
 * }} [options]
 */
export async function captureAccessibilitySnapshot(
  cdp,
  router,
  executor,
  {
    profileId = 'default',
    targetId = 'default',
    sessionId,
    frameId,
    mode = 'a11y',
    previousSnapshotId,
    compact = true,
    includeIframes = true,
    maxNodes = DEFAULT_MAX_NODES,
    refRegistry,
  } = {},
) {
  if (!cdp || typeof cdp.send !== 'function') {
    throw new TypeError('captureAccessibilitySnapshot requires a valid CdpConnection')
  }
  if (!sessionId) {
    throw new TypeError('captureAccessibilitySnapshot requires a non-empty sessionId')
  }

  const registry = refRegistry ?? createRefRegistry()
  registry.bindRuntime(profileId, { cdp, router, executor })

  const resolvedHandle = router?.getFrameHandle?.(targetId, frameId)
  const mainFrameId = frameId ?? resolvedHandle?.frameId ?? targetId
  const generation = registry.beginGeneration(profileId, targetId)
  const snapshotId = `snap_${randomUUID().replace(/-/g, '').slice(0, 12)}`
  const safeMaxNodes =
    typeof maxNodes === 'number' && Number.isFinite(maxNodes) && maxNodes > 0
      ? Math.floor(maxNodes)
      : DEFAULT_MAX_NODES

  const nodeBudget = { remaining: safeMaxNodes, truncated: false, droppedCount: 0 }

  await ensureAccessibilityEnabled(cdp, sessionId)
  const mainTreeRes = await cdp.send('Accessibility.getFullAXTree', {}, { sessionId })
  const mainRawNodes = Array.isArray(mainTreeRes?.nodes) ? mainTreeRes.nodes : []

  const normalizedRoots = await buildNormalizedAxSubtree(cdp, mainRawNodes, {
    profileId,
    targetId,
    sessionId,
    frameId: mainFrameId,
    generation,
    refPrefix: '',
    compact: Boolean(compact),
    refRegistry: registry,
    nodeBudget,
  })

  const stitchedFrames = [
    {
      frameIndex: 1,
      frameId: mainFrameId,
      sessionId,
      isOopif: false,
      refPrefix: '',
    },
  ]

  // Stitch same-process iframes and cross-origin OOPIFs with f2:e1, f3:e1... prefixes.
  if (includeIframes && nodeBudget.remaining > 0) {
    const subframes = await discoverSubframes(cdp, router, targetId, sessionId, mainFrameId)
    let frameIndex = 1
    for (const sf of subframes) {
      if (nodeBudget.remaining <= 0) {
        nodeBudget.truncated = true
        break
      }
      frameIndex += 1
      const refPrefix = `f${frameIndex}:`
      try {
        await ensureAccessibilityEnabled(cdp, sf.sessionId)
        const subParams = sf.isOopif ? {} : { frameId: sf.frameId }
        const subTreeRes = await cdp.send('Accessibility.getFullAXTree', subParams, {
          sessionId: sf.sessionId,
        })
        const subRawNodes = Array.isArray(subTreeRes?.nodes) ? subTreeRes.nodes : []
        if (subRawNodes.length === 0) continue

        const subNormalized = await buildNormalizedAxSubtree(cdp, subRawNodes, {
          profileId,
          targetId,
          sessionId: sf.sessionId,
          frameId: sf.frameId,
          generation,
          refPrefix,
          compact: Boolean(compact),
          refRegistry: registry,
          nodeBudget,
        })

        if (subNormalized.length > 0) {
          const iframeWrapper = {
            role: 'iframe',
            roleLower: 'iframe',
            name: sf.name ? redactSensitiveText(sf.name) : `frame-${frameIndex}`,
            ref: null,
            isInteractive: false,
            isPassword: false,
            frameId: sf.frameId,
            sessionId: sf.sessionId,
            attrs: {
              frame: `f${frameIndex}`,
              ...(sf.url ? { url: redactSensitiveText(sf.url) } : {}),
              ...(sf.isOopif ? { oopif: true } : {}),
            },
            children: subNormalized,
          }
          if (normalizedRoots.length > 0) {
            normalizedRoots[0].children.push(iframeWrapper)
          } else {
            normalizedRoots.push(iframeWrapper)
          }
          stitchedFrames.push({
            frameIndex,
            frameId: sf.frameId,
            sessionId: sf.sessionId,
            isOopif: sf.isOopif,
            refPrefix,
          })
        }
      } catch {
        // Detached or inaccessible cross-origin subframe: skip without failing whole snapshot.
      }
    }
  }

  /** @type {string[]} */
  const yamlLines = []
  renderTreeToYamlLines(normalizedRoots, 0, yamlLines)
  if (nodeBudget.truncated) {
    yamlLines.push(
      `# ... truncated (${nodeBudget.droppedCount} more nodes omitted, maxNodes=${safeMaxNodes})`,
    )
  }
  const yaml = yamlLines.join('\n')

  registry.saveSnapshot(profileId, {
    snapshotId,
    targetId,
    generation,
    yaml,
    lines: yamlLines,
  })

  const refs = registry
    .list(profileId, targetId)
    .filter((entry) => entry.generation === generation)
    .map((entry) => ({
      ref: entry.ref,
      role: entry.role,
      name: entry.name,
      frameId: entry.frameId,
      isPassword: entry.isPassword,
    }))

  const baseResult = {
    snapshotId,
    profileId,
    targetId,
    sessionId,
    frameId: mainFrameId,
    generation,
    mode,
    nodeCount: safeMaxNodes - nodeBudget.remaining,
    truncated: nodeBudget.truncated,
    frames: stitchedFrames,
    refs,
    refCount: refs.length,
  }

  if (mode === 'delta') {
    const prev = previousSnapshotId ? registry.getSnapshot(profileId, previousSnapshotId) : null
    if (!prev) {
      return {
        ...baseResult,
        yaml,
        delta: yaml,
        deltaStats: {
          baseSnapshotId: previousSnapshotId ?? null,
          fallbackFull: true,
          added: yamlLines.length,
          removed: 0,
          unchanged: 0,
        },
      }
    }
    const diff = computeLineDiff(prev.lines, yamlLines)
    return {
      ...baseResult,
      delta: diff.diffText,
      yaml: diff.diffText,
      deltaStats: {
        baseSnapshotId: prev.snapshotId,
        fallbackFull: false,
        added: diff.added,
        removed: diff.removed,
        unchanged: diff.unchanged,
      },
    }
  }

  if (mode === 'schema') {
    const schema = buildPageSchemaSummary(normalizedRoots)
    return {
      ...baseResult,
      schema,
      yaml,
    }
  }

  return {
    ...baseResult,
    yaml,
  }
}
