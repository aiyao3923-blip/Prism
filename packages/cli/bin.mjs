#!/usr/bin/env node
/**
 * Spectra v2 Zero-Dependency CLI Binary Entry (`spectra`).
 * Pure Node >=22.13 runtime; exits with standard codes 0..5.
 */

import { assertRuntimeCompatibility } from '../core/runtime-check.mjs'
import { EXIT_CODES, runCli } from './commands/index.mjs'

try {
  assertRuntimeCompatibility()
  const result = await runCli(process.argv.slice(2))
  process.exitCode = result.exitCode
} catch (err) {
  process.stderr.write(
    `${JSON.stringify({
      ok: false,
      error: {
        code: 'CLI_FATAL',
        message: err instanceof Error ? err.message : String(err),
        exitCode: EXIT_CODES.ERROR,
      },
    })}\n`,
  )
  process.exitCode = EXIT_CODES.ERROR
}
