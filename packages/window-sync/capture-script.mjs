/**
 * Spectra v2 隔离世界纯事件采集脚本（零轮询、零 Runtime enable、支持 Open Shadow DOM 与中文 IME）。
 * - 严格禁止定时轮询：所有事件均由 DOM 捕获监听器入队并即时唤醒 __spectraPullEvents Promise
 * - click：校验 event.isTrusted，沿 event.composedPath()[0] 构建 Open Shadow DOM 穿透路径与比例坐标
 * - input/change/compositionstart/compositionend：中文 IME 拼写期暂缓，上屏后一次同步完整值
 * - keydown：跳过 isComposing 与纯修饰键，仅同步功能键与组合快捷键
 * - scroll：rAF + 32ms 合并节流，同时覆盖根文档与内嵌滚动容器
 * - visibilitychange：标签页切回可见时上报 activateTab
 */

import { DEFAULT_SYNC_WORLD_NAME } from '../core/cdp/stealth-exec.mjs'

export const SYNC_WORLD_NAME = DEFAULT_SYNC_WORLD_NAME

const VALID_ACTION_KINDS = new Set([
  'click',
  'input',
  'key',
  'scroll',
  'navigate',
  'openTab',
  'closeTab',
  'activateTab',
])

/**
 * 校验窗口同步动作载荷结构是否合法。
 * @param {unknown} action
 * @returns {boolean}
 */
export function validWindowSyncAction(action) {
  if (!action || typeof action !== 'object') return false
  const rec = /** @type {Record<string, unknown>} */ (action)
  if (typeof rec.kind !== 'string' || !VALID_ACTION_KINDS.has(rec.kind)) return false
  if (rec.kind === 'input') {
    const hasLocator =
      (typeof rec.selector === 'string' && rec.selector.length > 0) ||
      (Array.isArray(rec.shadowPath) && rec.shadowPath.length > 0)
    return hasLocator && (typeof rec.value === 'string' || typeof rec.checked === 'boolean')
  }
  if (rec.kind === 'navigate' || rec.kind === 'openTab') {
    return typeof rec.url === 'string' && rec.url.length > 0
  }
  return true
}

/**
 * 注入到隔离世界的纯事件采集脚本。
 * 通过 globalThis.__spectraPullEvents(heartbeatMs) 与 Node 侧 StealthExecutor.startLongPollPump 零轮询对接。
 */
export const WINDOW_SYNC_CAPTURE_SCRIPT = `(() => {
  if (globalThis.__spectraWindowSyncInstalled === true) return;
  Object.defineProperty(globalThis, '__spectraWindowSyncInstalled', {
    value: true,
    configurable: true,
  });

  const MAX_QUEUE = 256;
  const SCROLL_COALESCE_MS = 32;
  const MODIFIER_ONLY_KEYS = new Set([
    'Shift',
    'Control',
    'Alt',
    'Meta',
    'CapsLock',
    'NumLock',
    'ScrollLock',
    'Process',
  ]);
  const STABLE_ATTRS = [
    'data-testid',
    'data-test',
    'data-qa',
    'name',
    'aria-label',
    'autocomplete',
    'placeholder',
  ];

  const queue = [];
  let pendingResolve = null;
  let pendingTimer = null;
  let isComposing = false;

  const flushPending = (events) => {
    if (!pendingResolve) return false;
    const resolve = pendingResolve;
    pendingResolve = null;
    if (pendingTimer !== null) {
      clearTimeout(pendingTimer);
      pendingTimer = null;
    }
    resolve(events);
    return true;
  };

  const enqueue = (payload) => {
    if (!payload || typeof payload !== 'object') return;
    if (flushPending([payload])) return;

    const tail = queue.length > 0 ? queue[queue.length - 1] : null;
    if (
      tail &&
      tail.kind === 'scroll' &&
      payload.kind === 'scroll' &&
      tail.selector === payload.selector
    ) {
      queue[queue.length - 1] = payload;
      return;
    }
    if (
      tail &&
      tail.kind === 'input' &&
      payload.kind === 'input' &&
      tail.selector === payload.selector
    ) {
      queue[queue.length - 1] = payload;
      return;
    }

    if (queue.length >= MAX_QUEUE) {
      const scrollIdx = queue.findIndex((item) => item.kind === 'scroll');
      if (scrollIdx >= 0) queue.splice(scrollIdx, 1);
      else queue.shift();
    }
    queue.push(payload);
  };

  globalThis.__spectraPullEvents = (heartbeatMs = 25000) => {
    if (queue.length > 0) {
      return Promise.resolve(queue.splice(0, queue.length));
    }
    const waitMs =
      typeof heartbeatMs === 'number' && Number.isFinite(heartbeatMs) && heartbeatMs > 0
        ? Math.floor(heartbeatMs)
        : 25000;

    // 若上一次挂起的 pull 未结算，先清空避免 Promise 悬挂泄漏
    flushPending([]);

    return new Promise((resolve) => {
      pendingResolve = resolve;
      pendingTimer = setTimeout(() => {
        flushPending([]);
      }, waitMs);
    });
  };

  const clampRatio = (value, total) => {
    if (!Number.isFinite(value) || !Number.isFinite(total) || total <= 0) return 0;
    return Math.max(0, Math.min(1, value / total));
  };

  const escapeIdent = (str) => {
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
      return CSS.escape(String(str));
    }
    return String(str).replace(/[^a-zA-Z0-9_-]/g, '\\\\$&');
  };

  const selectorInRoot = (node, rootNode) => {
    if (!(node instanceof Element)) return '';
    if (node.id) return '#' + escapeIdent(node.id);
    const tag = node.tagName.toLowerCase();
    for (const attr of STABLE_ATTRS) {
      const val = node.getAttribute(attr);
      if (val && val.length < 160) {
        return tag + '[' + attr + '="' + escapeIdent(val) + '"]';
      }
    }
    const parts = [];
    let cur = node;
    while (cur && cur.nodeType === 1 && parts.length < 8) {
      let part = cur.tagName.toLowerCase();
      const parent = cur.parentElement;
      if (parent) {
        const siblings = Array.from(parent.children).filter((item) => item.tagName === cur.tagName);
        if (siblings.length > 1) {
          part += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
        }
      }
      parts.unshift(part);
      if (cur === document.body || cur.parentNode === rootNode) break;
      cur = parent;
    }
    return parts.join(' > ');
  };

  // 构建 Open Shadow DOM 穿透选择器数组：[host1, host2, ..., leaf]
  const buildShadowPath = (node) => {
    if (!(node instanceof Element)) return { selector: '', shadowPath: [] };
    const segments = [];
    let current = node;
    let depth = 0;
    while (current instanceof Element && depth < 12) {
      const root = typeof current.getRootNode === 'function' ? current.getRootNode() : document;
      const seg = selectorInRoot(current, root);
      if (!seg) break;
      segments.unshift(seg);
      if (typeof ShadowRoot !== 'undefined' && root instanceof ShadowRoot && root.host instanceof Element) {
        current = root.host;
        depth += 1;
      } else {
        break;
      }
    }
    return {
      selector: segments.length > 0 ? segments[segments.length - 1] : '',
      shadowPath: segments,
    };
  };

  const resolveEventTarget = (event) => {
    if (typeof event.composedPath === 'function') {
      const path = event.composedPath();
      if (Array.isArray(path) && path.length > 0) {
        for (const item of path) {
          if (item instanceof Element) return item;
        }
      }
    }
    return event.target instanceof Element ? event.target : null;
  };

  const isEditableElement = (el) => {
    if (!el) return false;
    if (el instanceof HTMLInputElement) {
      return !['button', 'file', 'hidden', 'image', 'reset', 'submit'].includes(el.type);
    }
    return (
      el instanceof HTMLTextAreaElement ||
      el instanceof HTMLSelectElement ||
      (el instanceof HTMLElement && el.isContentEditable)
    );
  };

  const emitEditableValue = (target, inputType) => {
    if (!isEditableElement(target)) return;
    const loc = buildShadowPath(target);
    if (!loc.selector && loc.shadowPath.length === 0) return;

    if (target instanceof HTMLInputElement && (target.type === 'checkbox' || target.type === 'radio')) {
      enqueue({
        kind: 'input',
        selector: loc.selector,
        shadowPath: loc.shadowPath,
        inputKind: target.type,
        checked: Boolean(target.checked),
        value: String(target.value ?? ''),
        inputType: inputType || 'change',
        ts: Date.now(),
      });
      return;
    }

    const rawValue =
      target instanceof HTMLElement && target.isContentEditable ? target.innerText : target.value;
    enqueue({
      kind: 'input',
      selector: loc.selector,
      shadowPath: loc.shadowPath,
      value: String(rawValue ?? '').slice(0, 16000),
      selectionStart: Number.isInteger(target.selectionStart) ? target.selectionStart : undefined,
      selectionEnd: Number.isInteger(target.selectionEnd) ? target.selectionEnd : undefined,
      inputType: inputType || '',
      ts: Date.now(),
    });
  };

  // 1. click：捕获阶段 + isTrusted + composedPath()[0] Open Shadow DOM + 比例坐标
  addEventListener(
    'click',
    (event) => {
      if (!event.isTrusted) return;
      const target = resolveEventTarget(event);
      const loc = target ? buildShadowPath(target) : { selector: '', shadowPath: [] };
      const buttons = ['left', 'middle', 'right'];
      enqueue({
        kind: 'click',
        xRatio: clampRatio(event.clientX, innerWidth),
        yRatio: clampRatio(event.clientY, innerHeight),
        selector: loc.selector,
        shadowPath: loc.shadowPath,
        button: buttons[event.button] || 'left',
        clickCount: Math.max(1, Math.min(3, event.detail || 1)),
        ts: Date.now(),
      });
    },
    true,
  );

  // 2. IME compositionstart / compositionend：中文拼写期暂缓，上屏后一次同步完整值
  addEventListener(
    'compositionstart',
    (event) => {
      if (!event.isTrusted) return;
      isComposing = true;
    },
    true,
  );

  addEventListener(
    'compositionend',
    (event) => {
      if (!event.isTrusted) return;
      isComposing = false;
      const target = resolveEventTarget(event);
      if (target) emitEditableValue(target, 'compositionend');
    },
    true,
  );

  // 3. input / change：非 IME 拼写期同步值变化
  addEventListener(
    'input',
    (event) => {
      if (!event.isTrusted || isComposing || event.isComposing) return;
      const target = resolveEventTarget(event);
      if (target) emitEditableValue(target, event.inputType || 'input');
    },
    true,
  );

  addEventListener(
    'change',
    (event) => {
      if (!event.isTrusted || isComposing) return;
      const target = resolveEventTarget(event);
      if (target) emitEditableValue(target, 'change');
    },
    true,
  );

  // 4. keydown：跳过 isComposing 与纯修饰键
  addEventListener(
    'keydown',
    (event) => {
      if (!event.isTrusted || isComposing || event.isComposing || event.keyCode === 229) return;
      if (MODIFIER_ONLY_KEYS.has(event.key)) return;
      const isSpecial = event.metaKey || event.ctrlKey || event.altKey || String(event.key).length > 1;
      if (!isSpecial) return;
      const modifiers =
        (event.altKey ? 1 : 0) |
        (event.ctrlKey ? 2 : 0) |
        (event.metaKey ? 4 : 0) |
        (event.shiftKey ? 8 : 0);
      enqueue({
        kind: 'key',
        key: event.key,
        code: event.code,
        modifiers,
        ts: Date.now(),
      });
    },
    true,
  );

  // 5. scroll：rAF + 32ms 合并节流，覆盖根文档与内嵌滚动容器
  const pendingScrolls = new Map();
  let scrollRafId = 0;
  let scrollDelayTimer = null;
  let lastScrollFlushAt = 0;

  const flushScrolls = () => {
    scrollRafId = 0;
    scrollDelayTimer = null;
    lastScrollFlushAt = Date.now();
    if (pendingScrolls.size === 0) return;
    for (const payload of pendingScrolls.values()) {
      enqueue(payload);
    }
    pendingScrolls.clear();
  };

  const scheduleScrollFlush = () => {
    const elapsed = Date.now() - lastScrollFlushAt;
    if (elapsed >= SCROLL_COALESCE_MS) {
      if (!scrollRafId) {
        if (typeof requestAnimationFrame === 'function') {
          scrollRafId = requestAnimationFrame(flushScrolls);
        } else {
          scrollRafId = 1;
          setTimeout(flushScrolls, 16);
        }
      }
      return;
    }
    if (scrollDelayTimer === null) {
      scrollDelayTimer = setTimeout(() => {
        scrollDelayTimer = null;
        if (!scrollRafId) {
          if (typeof requestAnimationFrame === 'function') {
            scrollRafId = requestAnimationFrame(flushScrolls);
          } else {
            flushScrolls();
          }
        }
      }, SCROLL_COALESCE_MS - elapsed);
    }
  };

  addEventListener(
    'scroll',
    (event) => {
      const root = document.scrollingElement || document.documentElement;
      const rawTarget =
        typeof event.composedPath === 'function' ? event.composedPath()[0] : event.target;
      const isRoot =
        rawTarget === document ||
        rawTarget === window ||
        rawTarget === document.documentElement ||
        rawTarget === document.body ||
        rawTarget === root ||
        !(rawTarget instanceof Element);

      if (isRoot) {
        const el = root || document.documentElement;
        if (!el) return;
        pendingScrolls.set('__root__', {
          kind: 'scroll',
          isRoot: true,
          selector: '',
          shadowPath: [],
          xRatio: clampRatio(el.scrollLeft, el.scrollWidth - el.clientWidth),
          yRatio: clampRatio(el.scrollTop, el.scrollHeight - el.clientHeight),
          ts: Date.now(),
        });
      } else {
        const loc = buildShadowPath(rawTarget);
        const key = loc.shadowPath.join(' >> ') || loc.selector || '__container__';
        pendingScrolls.set(key, {
          kind: 'scroll',
          isRoot: false,
          selector: loc.selector,
          shadowPath: loc.shadowPath,
          xRatio: clampRatio(rawTarget.scrollLeft, rawTarget.scrollWidth - rawTarget.clientWidth),
          yRatio: clampRatio(rawTarget.scrollTop, rawTarget.scrollHeight - rawTarget.clientHeight),
          ts: Date.now(),
        });
      }
      scheduleScrollFlush();
    },
    true,
  );

  // 6. visibilitychange：切回可见时同步激活标签页
  addEventListener(
    'visibilitychange',
    () => {
      if (document.visibilityState === 'visible') {
        enqueue({ kind: 'activateTab', ts: Date.now() });
      }
    },
    true,
  );
})();`
