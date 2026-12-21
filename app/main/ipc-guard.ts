import { type IpcMainInvokeEvent, ipcMain, type WebContents, type WebFrameMain } from 'electron'
import type { ZodTypeAny } from 'zod'
import type { IpcChannel, IpcResult } from '../shared/ipc-contracts'

export function redactMessage(raw: unknown): string {
  const text = raw instanceof Error ? raw.message : String(raw ?? 'Unknown error')
  return text
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^:\s/@]+):([^@\s/]+)@/gi, '$1[REDACTED]:[REDACTED]@')
    .replace(
      /(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*[:=]\s*[^\r\n;]+/gi,
      '$1: [REDACTED]',
    )
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, '[REDACTED_JWT]')
    .replace(
      /\b(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
      '[REDACTED_KEY]',
    )
}

export function validateSenderFrame(
  frame: WebFrameMain | null | undefined,
  allowedOrigins: readonly string[],
): boolean {
  if (!frame || frame.isDestroyed()) return false
  // 仅允许主窗口顶级帧，拒绝任何嵌套 iframe
  if (frame.parent !== null) return false
  const url = frame.url
  if (!url) return false
  return allowedOrigins.some((allowed) => {
    if (allowed.startsWith('file://')) {
      return url === allowed || url.startsWith(`${allowed}#`) || url.startsWith(`${allowed}?`)
    }
    try {
      return new URL(url).origin === new URL(allowed).origin
    } catch {
      return false
    }
  })
}

export function registerSecureIpc<TInput, TOutput>(
  channel: IpcChannel,
  schema: ZodTypeAny,
  handler: (input: TInput, event: IpcMainInvokeEvent) => Promise<TOutput> | TOutput,
  getAllowedOrigins: () => readonly string[],
  getExpectedWebContents?: () => WebContents | null,
): () => void {
  ipcMain.removeHandler(channel)
  ipcMain.handle(channel, async (event, rawInput): Promise<IpcResult<TOutput>> => {
    if (getExpectedWebContents) {
      const expectedWebContents = getExpectedWebContents()
      if (!expectedWebContents || event.sender !== expectedWebContents) {
        return {
          ok: false,
          code: 'FORBIDDEN_SENDER',
          message: 'IPC caller webContents is not authorized',
        }
      }
    }

    const allowed = getAllowedOrigins()
    if (!validateSenderFrame(event.senderFrame, allowed)) {
      return {
        ok: false,
        code: 'FORBIDDEN_SENDER',
        message: 'IPC caller frame is not authorized',
      }
    }

    const parsed = schema.safeParse(rawInput)
    if (!parsed.success) {
      const first = parsed.error.issues[0]
      const issuePath = first?.path?.length ? `${first.path.join('.')}: ` : ''
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: redactMessage(`${issuePath}${first?.message ?? 'Invalid IPC payload'}`),
      }
    }

    try {
      const data = await handler(parsed.data as TInput, event)
      return { ok: true, data }
    } catch (err) {
      const code =
        typeof err === 'object' &&
        err !== null &&
        'code' in err &&
        typeof (err as { code: unknown }).code === 'string'
          ? (err as { code: string }).code
          : 'INTERNAL_ERROR'
      return {
        ok: false,
        code,
        message: redactMessage(err),
      }
    }
  })

  return () => {
    ipcMain.removeHandler(channel)
  }
}
