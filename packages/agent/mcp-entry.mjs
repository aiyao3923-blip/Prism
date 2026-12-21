#!/usr/bin/env node
/**
 * Spectra v2 独立 MCP Agent 入口（支持 `--transport stdio|http` 与优雅退出）。
 * 严守 100% 零第三方运行时依赖（纯 Node >=22.13）。
 */

import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { assertRuntimeCompatibility } from '../core/runtime-check.mjs'
import { SpectraServiceConnection } from '../mcp/client.mjs'
import { createSpectraMcpServer, startStandaloneHttpMcpServer } from '../mcp/server.mjs'

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost'])

/**
 * 解析命令行参数。
 * @param {string[]} argv
 */
export function parseMcpEntryArgs(argv = process.argv.slice(2)) {
  const { values } = parseArgs({
    args: argv,
    options: {
      transport: { type: 'string', short: 't', default: 'stdio' },
      host: { type: 'string', default: '127.0.0.1' },
      port: { type: 'string', short: 'p', default: '0' },
      endpoint: { type: 'string' },
      token: { type: 'string' },
      'data-dir': { type: 'string' },
      'state-file': { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
    allowPositionals: false,
  })

  const transport = String(values.transport ?? 'stdio').toLowerCase()
  if (transport !== 'stdio' && transport !== 'http') {
    throw new Error(`Invalid --transport "${transport}"; expected "stdio" or "http"`)
  }

  const host = String(values.host ?? '127.0.0.1').trim()
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error(`Refusing to bind MCP HTTP transport to non-loopback host "${host}"`)
  }

  const port = Number(values.port ?? '0')
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid --port "${values.port}"; expected integer 0..65535`)
  }

  return {
    transport,
    host,
    port,
    endpoint: values.endpoint || process.env.SPECTRA_MCP_ENDPOINT || null,
    token: values.token || process.env.SPECTRA_MCP_TOKEN || null,
    dataDir: values['data-dir'] || process.env.SPECTRA_DATA_DIR || null,
    stateFile: values['state-file'] || process.env.SPECTRA_DAEMON_STATE_FILE || null,
    help: Boolean(values.help),
  }
}

/**
 * 启动 Spectra MCP Agent 入口。
 * @param {string[]} [argv]
 * @param {{
 *   input?: NodeJS.ReadableStream,
 *   output?: NodeJS.WritableStream,
 *   stderr?: NodeJS.WritableStream,
 *   registerSignals?: boolean,
 *   connection?: SpectraServiceConnection,
 * }} [io]
 */
export async function runMcpEntry(
  argv = process.argv.slice(2),
  {
    input = process.stdin,
    output = process.stdout,
    stderr = process.stderr,
    registerSignals = true,
    connection: injectedConnection = null,
  } = {},
) {
  assertRuntimeCompatibility()
  const opts = parseMcpEntryArgs(argv)

  if (opts.help) {
    stderr.write(
      [
        'Spectra v2 Dual-Era MCP Entry (2026-07-28 + Legacy)',
        '',
        'Usage: node packages/agent/mcp-entry.mjs [options]',
        '  -t, --transport <stdio|http>  Transport mode (default: stdio)',
        '      --host <127.0.0.1>        Loopback host for http mode',
        '  -p, --port <0..65535>         Loopback port for http mode (default: 0)',
        '      --endpoint <url>          Explicit Spectra Daemon HTTP endpoint',
        '      --token <token>           Explicit Spectra Daemon auth token',
        '      --data-dir <path>         Override SPECTRA_DATA_DIR',
        '      --state-file <path>       Override daemon-state.json path',
        '  -h, --help                    Show help',
        '',
      ].join('\n'),
    )
    return { mode: 'help', close: async () => undefined }
  }

  const connection =
    injectedConnection ??
    new SpectraServiceConnection({
      endpoint: opts.endpoint,
      token: opts.token,
      dataDir: opts.dataDir,
      statePath: opts.stateFile,
    })

  const mcpServer = createSpectraMcpServer({ connection })

  let closing = false
  /** @type {(() => Promise<void>) | null} */
  let closeTransport = null

  const shutdown = async () => {
    if (closing) return
    closing = true
    try {
      await closeTransport?.()
    } finally {
      mcpServer.close()
      await connection.close().catch(() => undefined)
    }
  }

  const onSignal = () => {
    void shutdown().finally(() => {
      process.exit(0)
    })
  }

  if (registerSignals) {
    process.once('SIGINT', onSignal)
    process.once('SIGTERM', onSignal)
  }

  if (opts.transport === 'http') {
    const httpSrv = await startStandaloneHttpMcpServer({
      server: mcpServer,
      host: opts.host,
      port: opts.port,
    })
    closeTransport = async () => {
      await httpSrv.close()
    }
    stderr.write(
      `${JSON.stringify({ event: 'spectra_mcp_ready', transport: 'http', endpoint: httpSrv.endpoint })}\n`,
    )
    return {
      mode: 'http',
      endpoint: httpSrv.endpoint,
      port: httpSrv.port,
      close: shutdown,
    }
  }

  const stdio = mcpServer.startStdio({ input, output })
  closeTransport = async () => {
    await stdio.close()
  }
  await stdio.done
  if (registerSignals) {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
  await shutdown()
  return {
    mode: 'stdio',
    close: shutdown,
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMain) {
  runMcpEntry().catch((err) => {
    process.stderr.write(`Spectra MCP entry failed: ${err instanceof Error ? err.message : String(err)}\n`)
    process.exit(1)
  })
}
