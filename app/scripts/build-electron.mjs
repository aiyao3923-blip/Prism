import { mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const __dirname = dirname(fileURLToPath(import.meta.url))
const appRoot = resolve(__dirname, '..')

mkdirSync(resolve(appRoot, 'dist/main'), { recursive: true })
mkdirSync(resolve(appRoot, 'dist/preload'), { recursive: true })

await Promise.all([
  build({
    entryPoints: [resolve(appRoot, 'main/index.ts')],
    outfile: resolve(appRoot, 'dist/main/index.cjs'),
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node22',
    external: ['electron'],
    sourcemap: false,
    minify: true,
  }),
  // sandbox: true 下 preload 必须为单文件 CJS 产物
  build({
    entryPoints: [resolve(appRoot, 'preload/index.ts')],
    outfile: resolve(appRoot, 'dist/preload/index.cjs'),
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node22',
    external: ['electron'],
    sourcemap: false,
    minify: true,
  }),
])

console.log('Built Electron main & sandboxed preload bundles successfully.')
