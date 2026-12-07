#!/usr/bin/env node

const esbuild = require('esbuild')
const { nodeExternalsPlugin } = require('esbuild-node-externals')
const glob = require('fast-glob')
const minimist = require('minimist')
const fs = require('node:fs')
const path = require('node:path')

const {entry} = minimist(process.argv.slice(2), {
  default: {
    entry: './src/main/ts/index.ts'
  }
})

const esmConfig = {
  entryPoints: entry.split(':').map(e => e.includes('*') ? glob.sync(e, {absolute: false, onlyFiles: true, cwd: process.cwd()}) : path.normalize(path.join(process.cwd(), e))).flat(1),
  outdir: './target/esm',
  bundle: true,
  minify: true,
  sourcemap: true,
  sourcesContent: false,
  platform: 'node',
  target: 'ES2020',
  format: 'esm',
  outExtension: {
    '.js': '.mjs'
  },
  external: ['node:*'],               // https://github.com/evanw/esbuild/issues/1466
  plugins: [nodeExternalsPlugin()],   // https://github.com/evanw/esbuild/issues/619
  tsconfig: './tsconfig.json'
}

const cjsConfig = {
  ...esmConfig,
  outdir: './target/cjs',
  target: 'es6',
  format: 'cjs',
  outExtension: {
    '.js': '.cjs'
  }
}

const config = process.argv.includes('--cjs')
  ? cjsConfig
  : esmConfig

// esbuild records map sources relative to the bundle (`../../src/main/ts/cli.ts`),
// but the package ships the sources as `target/ts` (see `build:ts` + `files`), not
// `src`. Point every source there so the maps resolve inside the published tarball.
const srcRoot = path.resolve('src/main/ts')
const shippedRoot = path.resolve('target/ts')
const relinkSourceMaps = (outdir) => {
  const dir = path.resolve(outdir)
  for (const file of fs.readdirSync(dir).filter(f => f.endsWith('.map'))) {
    const mapFile = path.join(dir, file)
    const map = JSON.parse(fs.readFileSync(mapFile, 'utf8'))
    map.sources = map.sources.map(source => {
      const abs = path.resolve(dir, source)
      const rel = path.relative(srcRoot, abs)
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        throw new Error(`source map ${file}: ${source} is outside src/main/ts`)
      }
      return path.relative(dir, path.join(shippedRoot, rel)).split(path.sep).join('/')
    })
    fs.writeFileSync(mapFile, JSON.stringify(map))
  }
}

esbuild
  .build(config)
  .then(() => relinkSourceMaps(config.outdir))
  .catch((e) => {
    console.error(e)
    process.exit(1)
  })
