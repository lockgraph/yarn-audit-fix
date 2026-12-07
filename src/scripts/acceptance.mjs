#!/usr/bin/env node
/**
 * Consumer acceptance sweep: run yaf's real remediation path over every real-world
 * fixture against a given lockgraph build, so a lockgraph candidate is gated by its
 * most demanding consumer before it is published.
 *
 *   node src/scripts/acceptance.mjs --lockgraph <dir|tarball> [options]
 *
 *   --lockgraph <dir|tgz>  lockgraph build to test: a package dir (with dist/) or an
 *                          `npm pack` tarball. Default: the repo's node_modules/lockgraph.
 *   --label <name>         run label (default: the build's version)
 *   --only <a,b>           only fixtures whose name contains one of these
 *   --modes <list>         default,force (default: both)
 *   --record               fill registry-cache misses from the live npm registry
 *   --yarn-network         let yarn fetch (default: offline, cache only)
 *   --v1-install           run the write-enabled yarn v1 install (fetches everything)
 *   --no-yarn              skip every real-yarn check
 *   --cache <dir>          registry recordings + yarn caches (default: temp/acceptance-cache)
 *   --out <dir>            work dirs + results (default: <os tmp>/yaf-acceptance/<label>)
 *   --baseline <json>      gate mode: compare with a previous run's results.json (the
 *                          current release); exit 1 only on a check that regressed
 *
 * Needs a built yaf (`yarn build`): the sweep runs target/esm, the shipped code.
 *
 * Every leg is offline and reproducible by default:
 * - advisories come from src/test/fixtures/advisories.json through yaf's `ctx.fetch` seam;
 * - packuments / resolves / manifests / tarballs are replayed from --cache. A miss makes
 *   that run NOT-UNDER-TEST (never a silent pass); --record fills misses once.
 *
 * Legs per fixture:
 * - lib:   lockgraph parse (cwd discovery, no manifests) → stringify; entries and bytes
 *          must survive (this is how lockgraph 0.9.1's entry loss surfaced).
 * - anchored (yarn v1): yaf's own `parse` (normalized member manifests as anchors) →
 *          lockgraph strict stringify. Exact: every descriptor key comes back bound to the
 *          same version, none added/removed/doubled. No name is exempt (a root
 *          `resolutions` pin does not license an extra key).
 * - raw-member (yarn v1): the same, but lockgraph alone — the member set real yarn 1
 *          reports (`yarn workspaces info`), manifests as-is, no yaf normalization.
 * - workspace-set (own row, yarn v1): yaf's member set must equal yarn 1's; the row
 *          also names what yarn-4 semantics (negated globs honoured) would drop.
 * - src:   the real yarn checks on the UNMODIFIED input lock. A check that cannot pass
 *          there (environment, stale fixture) is not under test for that fixture.
 * - yaf:   `patchLockfile` (parse with manifests → audit → patch → refurbish → strict
 *          format → write) in `default` and `--force` mode, then on the result:
 *          entries (input entries gone without an upgrade to explain them), duplicate
 *          descriptors, lost/changed checksums, descriptors their entry no longer
 *          satisfies — each compared with the input — and the yarn checks:
 *          berry `install --immutable --mode=update-lockfile` + a write-enabled
 *          `install --mode=update-lockfile` that must leave the lock unchanged;
 *          yarn v1 `install --frozen-lockfile --offline` (resolution consistency, as far
 *          as v1 checks it offline) and, with --v1-install, a write-enabled install.
 *
 * Verdict per row: FAIL if any check fails; NUT (not under test) if the yaf leg could not
 * run for environment reasons or a yarn check was not under test; PASS otherwise. A
 * failure listed in KNOWN_FIXTURE_DEFECTS is `pre` (fixture-preexisting): shown with its
 * note, counted neither way, never a gate regression.
 * Exit code 1 when any row FAILs.
 */
import { execFileSync, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import minimist from 'minimist'
import semver from 'semver'

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const fixturesRoot = path.join(repo, 'src/test/fixtures')

const argv = minimist(process.argv.slice(2), {
  string: ['lockgraph', 'label', 'only', 'modes', 'cache', 'out', 'baseline'],
  boolean: ['record', 'yarn-network', 'v1-install', 'yarn'],
  default: { yarn: true, modes: 'default,force' },
})

// ---------------------------------------------------------------------------- runtime

const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'))

/** A node_modules holding the built yaf and the lockgraph build under test. */
const prepareRuntime = (lgSource, dir) => {
  fs.rmSync(dir, { recursive: true, force: true })
  const nm = path.join(dir, 'node_modules')
  fs.mkdirSync(nm, { recursive: true })

  let lgDir = lgSource
  if (lgSource.endsWith('.tgz')) {
    const x = path.join(dir, 'lockgraph-tgz')
    fs.mkdirSync(x)
    execFileSync('tar', ['xzf', lgSource, '-C', x])
    lgDir = path.join(x, 'package')
  }
  if (!fs.existsSync(path.join(lgDir, 'dist')))
    throw new Error(`--lockgraph ${lgSource}: no dist/ (build it or pass a tarball)`)
  fs.cpSync(lgDir, path.join(nm, 'lockgraph'), {
    recursive: true,
    filter: (src) => !/[\\/](node_modules|\.git)([\\/]|$)/.test(path.relative(lgDir, src)),
  })

  const yafEsm = path.join(repo, 'target/esm/index.mjs')
  if (!fs.existsSync(yafEsm)) throw new Error('target/esm missing: run `yarn build` first')
  const yafDir = path.join(nm, 'yarn-audit-fix')
  fs.cpSync(path.join(repo, 'target/esm'), path.join(yafDir, 'target/esm'), { recursive: true })
  fs.copyFileSync(path.join(repo, 'package.json'), path.join(yafDir, 'package.json'))

  // Everything else both packages import comes from the repo's own install.
  const yafPkg = readJson(path.join(repo, 'package.json'))
  const lgPkg = readJson(path.join(nm, 'lockgraph/package.json'))
  const deps = new Set([
    ...Object.keys(yafPkg.dependencies ?? {}),
    ...Object.keys(lgPkg.dependencies ?? {}),
    ...Object.keys(lgPkg.peerDependencies ?? {}),
  ])
  deps.delete('lockgraph')
  for (const name of deps) {
    const src = path.join(repo, 'node_modules', name)
    if (!fs.existsSync(src)) {
      if (lgPkg.peerDependenciesMeta?.[name]?.optional) continue
      throw new Error(`dependency ${name} is not installed in the repo`)
    }
    fs.mkdirSync(path.dirname(path.join(nm, name)), { recursive: true })
    fs.symlinkSync(src, path.join(nm, name), 'dir')
  }
  return { nm, yafDir, lgVersion: lgPkg.version }
}

const importLockgraph = async (nm) => {
  const dir = path.join(nm, 'lockgraph')
  const pkg = readJson(path.join(dir, 'package.json'))
  const exp = pkg.exports?.['.'] ?? pkg.exports ?? pkg.module ?? pkg.main
  const entry = typeof exp === 'string' ? exp : (exp.import?.default ?? exp.import ?? exp.default)
  return import(pathToFileURL(path.join(dir, entry)).href)
}

// ------------------------------------------------------------------- offline seams

const advisories = Object.fromEntries(
  Object.entries(readJson(path.join(fixturesRoot, 'advisories.json'))).filter(
    ([k]) => !k.startsWith('_'),
  ),
)

/** The npm bulk-advisory endpoint, answered from the local advisory cache. */
const auditFetch = async (_url, init) => {
  const asked = JSON.parse(init.body)
  const out = {}
  for (const name of Object.keys(asked)) {
    const a = advisories[name]
    if (a)
      out[name] = [
        {
          id: `acceptance:${name}`,
          title: `${name} ${a.vulnerable_versions}`,
          severity: a.severity,
          vulnerable_versions: a.vulnerable_versions,
          cves: a.refs ?? [],
        },
      ]
  }
  return { ok: true, status: 200, json: async () => out }
}

const safeName = (s) => s.replace(/[^a-zA-Z0-9._-]/g, '_')

/** Registry + tarball replay from --cache; --record fills misses from the live npm registry. */
const createReplay = (cacheDir, live) => {
  const dir = path.join(cacheDir, 'registry')
  fs.mkdirSync(path.join(dir, 'packuments'), { recursive: true })
  fs.mkdirSync(path.join(dir, 'tarballs'), { recursive: true })
  const mapFile = path.join(dir, 'lookups.json')
  const lookups = fs.existsSync(mapFile) ? readJson(mapFile) : { resolve: {}, manifest: {} }
  let dirty = false
  const misses = new Set()
  const sentinel = (v) => (v === null ? undefined : v)

  const cached = async (bucket, key, fetcher) => {
    if (key in lookups[bucket]) return sentinel(lookups[bucket][key])
    if (!live) return misses.add(`${bucket}:${key}`), undefined
    const v = await fetcher()
    lookups[bucket][key] = v ?? null
    dirty = true
    return v
  }

  const registry = {
    async packument(name) {
      const file = path.join(dir, 'packuments', `${safeName(name)}.json`)
      if (fs.existsSync(file)) return sentinel(readJson(file))
      if (!live) return misses.add(`packument:${name}`), undefined
      const p = await live.packument(name)
      fs.writeFileSync(file, JSON.stringify(p ?? null))
      return p
    },
    resolve: (name, range) => cached('resolve', `${name}\t${range}`, () => live.resolve(name, range)),
    manifest: (name, version) =>
      cached('manifest', `${name}@${version}`, () => live.manifest?.(name, version)),
  }

  const tarballs = {
    async tarball(name, version) {
      const file = path.join(dir, 'tarballs', `${safeName(name)}-${safeName(version)}.tgz`)
      const none = `${file}.none`
      if (fs.existsSync(file)) return new Uint8Array(fs.readFileSync(file))
      if (fs.existsSync(none)) return undefined
      if (!live) return misses.add(`tarball:${name}@${version}`), undefined
      const pv = await live.resolve(name, version)
      const res = pv?.tarball ? await fetch(pv.tarball) : undefined
      if (!res?.ok) return fs.writeFileSync(none, ''), undefined
      const bytes = new Uint8Array(await res.arrayBuffer())
      fs.writeFileSync(file, bytes)
      return bytes
    },
  }

  const flush = () => dirty && fs.writeFileSync(mapFile, JSON.stringify(lookups))
  return { registry, tarballs, misses, flush }
}

// ------------------------------------------------------------- lock structure checks

/** Entries of a yarn v1 or berry lock: descriptors, version, resolution key, checksum. */
const readEntries = (text) => {
  const entries = []
  let cur
  for (const line of text.split('\n')) {
    if (!line || line.startsWith('#')) continue
    if (!/^\s/.test(line)) {
      cur = undefined
      if (!line.endsWith(':') || line.startsWith('__metadata')) continue
      const descriptors = line
        .slice(0, -1)
        .split(',')
        .map((d) => d.trim().replace(/^"|"$/g, ''))
        .filter(Boolean)
      cur = { descriptors }
      entries.push(cur)
      continue
    }
    if (!cur) continue
    const m = /^ {2}(version|resolution|checksum|resolved):? "?([^"]*)"?$/.exec(line)
    if (m) cur[m[1]] = m[2]
  }
  for (const e of entries) {
    const first = e.descriptors[0] ?? ''
    const name = first.slice(0, first.indexOf('@', 1))
    e.name = name
    e.key = e.resolution ?? `${name}@${e.version}`
  }
  return entries
}

const duplicateDescriptors = (entries) => {
  const seen = new Set()
  const dups = new Set()
  for (const e of entries)
    for (const d of e.descriptors) (seen.has(d) ? dups : seen).add(d)
  return dups
}

/**
 * Descriptors whose plain semver range the entry's version does not satisfy. A name a
 * root `resolutions` entry pins (`lodash`, `**\/@types/node`, `a/b`) is exempt: the pin
 * binds every descriptor of that name to its target by design.
 */
const unsatisfied = (entries, pinned = new Set()) => {
  const out = new Set()
  for (const e of entries) {
    if (!semver.valid(e.version) || pinned.has(e.name)) continue
    for (const d of e.descriptors) {
      let range = d.slice(d.indexOf('@', 1) + 1)
      if (range.startsWith('npm:')) range = range.slice(4)
      if (range.includes('@') || !semver.validRange(range)) continue // alias, tag, url…
      if (!semver.satisfies(e.version, range, { includePrerelease: true })) out.add(d)
    }
  }
  return out
}

const minus = (a, b) => [...a].filter((x) => !b.has(x))

/** Package names a root `resolutions` block pins (the last segment of each key). */
const resolutionPinned = (dir) => {
  const file = path.join(dir, 'package.json')
  const res = fs.existsSync(file) ? readJson(file).resolutions ?? {} : {}
  return new Set(
    Object.keys(res).map((k) => {
      const segs = k.split('/')
      const last = segs.at(-1)
      return segs.at(-2)?.startsWith('@') ? `${segs.at(-2)}/${last}` : last
    }),
  )
}

const compareLocks = (input, output, upgradedNames, pinned = new Set()) => {
  const a = readEntries(input)
  const b = readEntries(output)
  const outKeys = new Set(b.map((e) => e.key))
  const gone = a.filter((e) => !outKeys.has(e.key))
  const unexplained = gone.filter((e) => !upgradedNames.has(e.name))
  const inSums = new Map(a.filter((e) => e.checksum).map((e) => [e.key, e.checksum]))
  const lost = []
  const changed = []
  for (const e of b) {
    const was = inSums.get(e.key)
    if (!was) continue
    if (!e.checksum) lost.push(e.key)
    else if (e.checksum !== was) changed.push(e.key)
  }
  return {
    entriesIn: a.length,
    entriesOut: b.length,
    goneUnexplained: unexplained.map((e) => e.key),
    newDuplicates: minus(duplicateDescriptors(b), duplicateDescriptors(a)),
    newUnsatisfied: minus(unsatisfied(b, pinned), unsatisfied(a, pinned)),
    lostChecksums: lost,
    changedChecksums: changed,
  }
}

/**
 * Exact round-trip comparison by descriptor: every key the input binds must come back
 * bound to the same version, none may be added or removed, none bound twice. No name is
 * exempt here — a root `resolutions` pin does not license an extra key (react's
 * `react-is@^19.3.0`). Byte identity is reported but not required.
 */
const exactRoundTrip = (input, output) => {
  const bind = (text) => {
    const m = new Map()
    for (const e of readEntries(text)) for (const d of e.descriptors) m.set(d, e.version)
    return m
  }
  const a = bind(input)
  const b = bind(output)
  const added = [...b.keys()].filter((k) => !a.has(k))
  const removed = [...a.keys()].filter((k) => !b.has(k))
  const rebound = [...a.keys()].filter((k) => b.has(k) && a.get(k) !== b.get(k))
  const dup = minus(duplicateDescriptors(readEntries(output)), duplicateDescriptors(readEntries(input)))
  const ok = !added.length && !removed.length && !rebound.length && !dup.length
  const show = (label, xs) => (xs.length ? `; ${label} ${xs.length}: ${xs.slice(0, 3).join(' ')}` : '')
  return {
    status: ok ? 'pass' : 'fail',
    detail: `keys ${a.size}→${b.size}${input === output ? ' (byte-identical)' : ''}${show('+', added)}${show('-', removed)}${show('rebound', rebound)}${show('dup', dup)}`,
  }
}

/** The workspace set real yarn 1 sees (`yarn workspaces info`, offline): location list. */
const yarn1Workspaces = (dir) => {
  const env = yarnEnv(os.tmpdir(), '1.22.22', false)
  const r = runYarn(dir, '1.22.22', ['workspaces', 'info', '--json', '--offline'], env)
  if (r.code !== 0) return undefined
  const json = r.out.slice(r.out.indexOf('{'), r.out.lastIndexOf('}') + 1)
  try {
    return Object.values(JSON.parse(json)).map((w) => w.location).sort()
  } catch {
    return undefined
  }
}

/**
 * Defects the fixture's own upstream lock carries. A matching failure is classified
 * `pre` (fixture-preexisting): kept in the table with its note, excluded from verdicts
 * and from the gate. A result that fails for any other reason is still a FAIL.
 */
const KNOWN_FIXTURE_DEFECTS = {
  'real-world/cypress-io-cypress-develop-1152c0d': [
    {
      checks: ['frozen'],
      match: /incorrect entry for "minimatch@9\.0\.3"/,
      note: 'upstream lock binds minimatch@9.0.3 (asked by @typescript-eslint/typescript-estree@7.2.0, no resolution glob covers it) to 9.0.7; yarn 1.22.22 rejects the input itself, and stops at this first error',
    },
  ],
}
const classifyKnown = (fixture, check, result) => {
  if (result?.status !== 'fail') return result
  const known = (KNOWN_FIXTURE_DEFECTS[fixture] ?? []).find(
    (k) => k.checks.includes(check) && k.match.test(result.detail),
  )
  return known ? { status: 'pre', detail: `fixture-preexisting: ${known.note}` } : result
}

// ------------------------------------------------------------------------ real yarn

const BERRY_BY_LOCK = { 4: '2.4.3', 5: '3.1.1', 6: '3.8.7', 8: '4.12.0', 10: '4.18.1' }

const yarnVersionOf = (dir, lockText) => {
  const pm = fs.existsSync(path.join(dir, 'package.json'))
    ? readJson(path.join(dir, 'package.json')).packageManager
    : undefined
  const pinned = /^yarn@([^+]+)/.exec(pm ?? '')?.[1]
  if (pinned) return pinned
  const v = /__metadata:\s+version: (\d+)/.exec(lockText)?.[1]
  return v ? (BERRY_BY_LOCK[v] ?? '4.18.1') : '1.22.22'
}

const yarnEnv = (cacheDir, version, writable) => {
  const env = { ...process.env }
  delete env.CI // berry turns --immutable on under CI
  for (const k of Object.keys(env)) if (k.startsWith('YARN_')) delete env[k]
  const base = { ...env, COREPACK_ENABLE_DOWNLOAD_PROMPT: '0', COREPACK_ENABLE_STRICT: '0' }
  if (version.startsWith('1.'))
    // A fresh cache per run: v1 corrupts a cache shared across runs ("There should only
    // be one folder in a package cache"). Offline nothing is fetched into it anyway.
    return { ...base, YARN_CACHE_FOLDER: fs.mkdtempSync(path.join(os.tmpdir(), 'yaf-acc-v1-')) }
  const major = semver.major(version)
  return {
    ...base,
    YARN_IGNORE_PATH: '1',
    YARN_ENABLE_TELEMETRY: '0',
    YARN_ENABLE_PROGRESS_BARS: '0',
    YARN_ENABLE_GLOBAL_CACHE: 'false',
    YARN_ENABLE_IMMUTABLE_INSTALLS: writable ? 'false' : 'true',
    YARN_ENABLE_NETWORK: argv['yarn-network'] ? '1' : '0',
    YARN_CACHE_FOLDER: path.join(cacheDir, 'yarn-berry'),
    // settings an older berry rejects as unknown
    ...(major >= 4 ? { YARN_ENABLE_HARDENED_MODE: '0' } : {}),
  }
}

const runYarn = (dir, version, args, env) => {
  const r = spawnSync('corepack', [`yarn@${version}`, ...args], {
    cwd: dir,
    env,
    encoding: 'utf8',
    timeout: 15 * 60_000,
    maxBuffer: 64 * 1024 * 1024,
  })
  return { code: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` }
}

const tail = (out) =>
  out
    .split('\n')
    .filter((l) => !/DeprecationWarning|trace-deprecation/.test(l))
    .filter(
      (l) =>
        /^error|incorrect entry|Usage Error|ERR!/i.test(l) ||
        // berry: any coded line but the routine ones (progress, peer/build/size notes)
        (/YN0\d{3}/.test(l) && !/YN00(00|02|07|08|13|60|85|86)\b/.test(l)),
    )
    .slice(-2)
    .join(' | ')
    .slice(0, 220)

/** `{ status: pass|fail|nut, detail }` for the frozen check and the write-enabled one. */
const yarnChecks = (dir, lockText, cacheDir) => {
  const version = yarnVersionOf(dir, lockText)
  const berry = !version.startsWith('1.')
  const lockFile = path.join(dir, 'yarn.lock')
  const res = { version }

  if (berry) {
    // A real immutable install (no build scripts): it fetches every package, so offline
    // it only runs where --cache already holds them (fill it once with --yarn-network).
    const f = runYarn(dir, version, ['install', '--immutable', '--mode=skip-build'], yarnEnv(cacheDir, version, false))
    res.frozen =
      f.code === 0
        ? { status: 'pass', detail: `yarn@${version} install --immutable --mode=skip-build` }
        : /YN0028|YN0018|would have been modified/.test(f.out)
          ? { status: 'fail', detail: tail(f.out) }
          : { status: 'nut', detail: `environment: ${tail(f.out)}` }
    const before = fs.readFileSync(lockFile)
    const w = runYarn(dir, version, ['install', '--mode=update-lockfile'], yarnEnv(cacheDir, version, true))
    const after = fs.readFileSync(lockFile)
    fs.writeFileSync(lockFile, before)
    res.write =
      w.code !== 0
        ? /YN0018/.test(w.out)
          ? { status: 'fail', detail: tail(w.out) }
          : { status: 'nut', detail: `environment: ${tail(w.out)}` }
        : before.equals(after)
          ? { status: 'pass', detail: `yarn@${version} install --mode=update-lockfile: lock unchanged` }
          : { status: 'fail', detail: `lock rewritten: ${lockDelta(before.toString(), after.toString())}` }
    return res
  }

  const f = runYarn(
    dir,
    version,
    ['install', '--frozen-lockfile', '--offline', '--ignore-scripts', '--ignore-engines', '--non-interactive', '--no-progress'],
    yarnEnv(cacheDir, version, false),
  )
  // v1 resolves from the lock before it fetches. An entry it rejects ("incorrect entry",
  // e.g. a descriptor bound to a version outside its range) or a descriptor the lock
  // cannot serve fails in that phase; offline, a consistent lock only fails later, at fetch.
  const fetchedOffline = /Fetching packages/.test(f.out) && /offline/i.test(f.out)
  const resolutionFailed =
    /Lockfile has incorrect entry|needs to be updated/.test(f.out) ||
    (/Couldn't find (any versions|package)/.test(f.out) && !/Fetching packages/.test(f.out))
  res.frozen =
    f.code === 0
      ? { status: 'pass', detail: `yarn@${version} install --frozen-lockfile` }
      : resolutionFailed
        ? { status: 'fail', detail: tail(f.out) }
        : fetchedOffline
          ? { status: 'pass', detail: `yarn@${version} --frozen-lockfile --offline: resolution consistent (fetch not run offline)` }
          : { status: 'nut', detail: `environment: ${tail(f.out)}` }

  if (!argv['v1-install']) {
    res.write = { status: 'nut', detail: 'not run: a write-enabled v1 install fetches everything (--v1-install)' }
    return res
  }
  const before = fs.readFileSync(lockFile)
  const w = runYarn(dir, version, ['install', '--ignore-scripts', '--ignore-engines', '--non-interactive', '--no-progress'], {
    ...yarnEnv(cacheDir, version, true),
  })
  const after = fs.readFileSync(lockFile)
  fs.writeFileSync(lockFile, before)
  res.write =
    w.code !== 0
      ? { status: 'nut', detail: `environment: ${tail(w.out)}` }
      : before.equals(after)
        ? { status: 'pass', detail: `yarn@${version} install: lock unchanged` }
        : { status: 'fail', detail: `lock rewritten: ${lockDelta(before.toString(), after.toString())}` }
  return res
}

const lockDelta = (a, b) => {
  const ka = new Set(readEntries(a).map((e) => e.descriptors.join(',')))
  const kb = new Set(readEntries(b).map((e) => e.descriptors.join(',')))
  return `${minus(ka, kb).length} entries removed/rekeyed, ${minus(kb, ka).length} added/rekeyed`
}

// ------------------------------------------------------------------------- fixtures

const discoverFixtures = () => {
  const list = []
  for (const group of ['real-world', 'vulnerable', 'lockfile']) {
    const base = path.join(fixturesRoot, group)
    for (const name of fs.readdirSync(base).sort()) {
      const dir = path.join(base, name)
      if (!fs.existsSync(path.join(dir, 'yarn.lock'))) continue
      const hasManifest = fs.existsSync(path.join(dir, 'package.json'))
      // lockfile/* are unit fixtures; only the ones with a project manifest are real cases
      if (group === 'lockfile' && !hasManifest) continue
      list.push({ id: `${group}/${name}`, dir, hasManifest })
    }
  }
  const only = argv.only?.split(',').filter(Boolean)
  return only ? list.filter((f) => only.some((o) => f.id.includes(o))) : list
}

/** Every check a row can carry, in table order. */
const CHECKS = ['lib', 'anch', 'rawm', 'ws', 'yaf', 'struct', 'frozen', 'write']
const CHECK_LABEL = { anch: 'anchored', rawm: 'raw-memb', struct: 'structure', ws: 'ws-set' }

const sha = (s) => crypto.createHash('sha1').update(s).digest('hex').slice(0, 12)

// ----------------------------------------------------------------------------- main

const main = async () => {
  const lgSource = path.resolve(argv.lockgraph ?? path.join(repo, 'node_modules/lockgraph'))
  const cacheDir = path.resolve(argv.cache ?? path.join(repo, 'temp/acceptance-cache'))
  fs.mkdirSync(cacheDir, { recursive: true })
  const probe = lgSource.endsWith('.tgz') ? undefined : readJson(path.join(lgSource, 'package.json'))
  const label0 = argv.label ?? probe?.version ?? path.basename(lgSource, '.tgz')
  const outDir = path.resolve(argv.out ?? path.join(os.tmpdir(), 'yaf-acceptance', label0))
  fs.mkdirSync(outDir, { recursive: true })

  const rt = prepareRuntime(lgSource, path.join(outDir, 'runtime'))
  const label = argv.label ?? rt.lgVersion
  const yaf = await import(pathToFileURL(path.join(rt.yafDir, 'target/esm/index.mjs')).href)
  const lg = await importLockgraph(rt.nm)
  const yafVersion = readJson(path.join(repo, 'package.json')).version
  const replay = createReplay(cacheDir, argv.record ? lg.liveRegistry() : undefined)
  const modes = argv.modes.split(',').filter(Boolean)

  console.log(`# yaf acceptance — lockgraph ${rt.lgVersion} (${lgSource})`)
  console.log(`yaf ${yafVersion} target/esm · node ${process.version} · cache ${cacheDir}`)
  console.log(`yarn checks: ${argv.yarn ? (argv['yarn-network'] ? 'network allowed' : 'offline') : 'skipped'} · registry: ${argv.record ? 'record misses' : 'replay only'}\n`)

  const sourceLegFile = path.join(cacheDir, 'source-leg.json')
  const sourceLegs = fs.existsSync(sourceLegFile) ? readJson(sourceLegFile) : {}
  const rows = []

  for (const fx of discoverFixtures()) {
    const raw = fs.readFileSync(path.join(fx.dir, 'yarn.lock'), 'utf8')
    const fmt = lg.detect(raw)

    // lib leg: parse with cwd discovery only, stringify.
    let lib
    try {
      const out = lg.stringify(lg.parse(raw, fmt, { cwd: fx.dir }), fmt)
      const c = compareLocks(raw, out, new Set())
      const ok = c.entriesOut === c.entriesIn && !c.newDuplicates.length && !c.lostChecksums.length
      lib = {
        status: ok ? 'pass' : 'fail',
        detail: `entries ${c.entriesIn}→${c.entriesOut}${out === raw ? ' (identical)' : ''}${c.newDuplicates.length ? `, dup ${c.newDuplicates.slice(0, 3)}` : ''}${c.lostChecksums.length ? `, lost checksums ${c.lostChecksums.length}` : ''}`,
      }
    } catch (e) {
      lib = { status: 'fail', detail: `throws: ${String(e.message).slice(0, 160)}` }
    }

    // anchored / raw legs (yarn v1 only: the one format yaf anchors with manifests).
    let anch
    let rawm
    if (fmt === 'yarn-classic' && fx.hasManifest) {
      const rootManifest = readJson(path.join(fx.dir, 'package.json'))
      // yaf's own anchors (normalized member manifests), then lockgraph's strict stringify
      try {
        anch = exactRoundTrip(raw, lg.stringify(yaf.parse(raw, fmt, fx.dir, rootManifest), fmt))
      } catch (e) {
        anch = { status: 'fail', detail: `throws: ${String(e.message).slice(0, 160)}` }
      }
      // lockgraph without yaf's normalization: the member set yarn 1 itself reports, as-is
      const members = yarn1Workspaces(fx.dir)
      if (!members) rawm = { status: 'nut', detail: 'yarn 1.22.22 `workspaces info` failed' }
      else
        try {
          const manifests = { '': rootManifest }
          for (const loc of members) manifests[loc] = readJson(path.join(fx.dir, loc, 'package.json'))
          rawm = exactRoundTrip(raw, lg.stringify(lg.parse(raw, fmt, { cwd: fx.dir, manifests }), fmt))
          rawm.detail = `${members.length} members (yarn 1 workspaces info); ${rawm.detail}`
        } catch (e) {
          rawm = { status: 'fail', detail: `throws: ${String(e.message).slice(0, 160)}` }
        }

      // workspace-set row: yaf must anchor exactly the members yarn 1 reports. A negated
      // glob (`!x`) is where yarn 1 (ignores it) and yarn 4 / fast-glob (honours it) part.
      if (members) {
        const rel = (fs_) => fs_.map((f) => path.relative(fx.dir, path.dirname(f))).sort()
        const yafSet = rel(yaf.getWorkspaces(fx.dir, rootManifest, { yarnClassic: true }))
        const berrySet = rel(yaf.getWorkspaces(fx.dir, rootManifest))
        const negated = (Array.isArray(rootManifest.workspaces) ? rootManifest.workspaces : rootManifest.workspaces?.packages ?? []).filter((g) => String(g).startsWith('!'))
        const missing = members.filter((m) => !yafSet.includes(m))
        const extra = yafSet.filter((m) => !members.includes(m))
        const berryDrops = members.filter((m) => !berrySet.includes(m))
        rows.push({
          fixture: fx.id,
          fmt,
          mode: 'workspace-set',
          ws: {
            status: missing.length || extra.length ? 'fail' : 'pass',
            detail: `yarn 1: ${members.length} members, yaf: ${yafSet.length}${missing.length ? `; yaf misses ${missing.slice(0, 3)}` : ''}${extra.length ? `; yaf adds ${extra.slice(0, 3)}` : ''}; negated globs ${negated.length ? negated.join(' ') : 'none'}; yarn-4 semantics would drop ${berryDrops.length ? berryDrops.join(' ') : 'none'}`,
          },
        })
      }
    }

    // src leg: the yarn checks on the untouched input (cached by lock + manifest hash).
    let src
    if (fx.hasManifest && argv.yarn) {
      const key = `${fx.id}#${sha(raw + fs.readFileSync(path.join(fx.dir, 'package.json')))}#${argv['yarn-network'] ? 'net' : 'offline'}#${argv['v1-install'] ? 'v1i' : ''}`
      if (!sourceLegs[key]) {
        const work = path.join(outDir, 'work', safeName(fx.id), 'src')
        fs.rmSync(work, { recursive: true, force: true })
        fs.cpSync(fx.dir, work, { recursive: true })
        sourceLegs[key] = yarnChecks(work, raw, cacheDir)
        fs.writeFileSync(sourceLegFile, JSON.stringify(sourceLegs, null, 1))
      }
      src = sourceLegs[key]
      src = { ...src, frozen: classifyKnown(fx.id, 'frozen', src.frozen), write: classifyKnown(fx.id, 'write', src.write) }
    }

    for (const mode of modes) {
      const row = { fixture: fx.id, fmt, mode, lib, anch, rawm }
      rows.push(row)
      if (!fx.hasManifest) {
        row.yaf = { status: 'nut', detail: 'no package.json: yaf requires the project manifest' }
        continue
      }
      const work = path.join(outDir, 'work', safeName(fx.id), mode)
      fs.rmSync(work, { recursive: true, force: true })
      fs.cpSync(fx.dir, work, { recursive: true })
      const ctx = yaf.getContext({ cwd: work, silent: true, force: mode === 'force' })
      ctx.fetch = auditFetch
      ctx.registry = replay.registry
      ctx.tarballSource = replay.tarballs
      const missesBefore = new Set(replay.misses)
      const t0 = Date.now()
      try {
        await yaf.patchLockfile(ctx)
        row.yaf = { status: 'pass', detail: `Done in ${((Date.now() - t0) / 1000).toFixed(1)}s, ${ctx.summary?.upgraded?.length ?? 0} upgraded` }
      } catch (e) {
        row.yaf = { status: 'fail', detail: `throws: ${String(e.message).slice(0, 160)}` }
      }
      const missed = minus(replay.misses, missesBefore)
      if (missed.length) {
        row.yaf = { status: 'nut', detail: `registry cache miss (${missed.length}, e.g. ${missed[0]}): rerun with --record` }
        continue
      }
      if (row.yaf.status !== 'pass') continue

      const out = fs.readFileSync(path.join(work, 'yarn.lock'), 'utf8')
      const upgraded = new Set((ctx.summary?.upgraded ?? []).map((u) => u.name))
      const c = compareLocks(raw, out, upgraded, resolutionPinned(fx.dir))
      const bad = []
      if (c.newDuplicates.length) bad.push(`dup ${c.newDuplicates.slice(0, 3).join(' ')}`)
      if (c.newUnsatisfied.length) bad.push(`unsatisfied ${c.newUnsatisfied.slice(0, 3).join(' ')}`)
      if (c.lostChecksums.length) bad.push(`lost checksums ${c.lostChecksums.length}`)
      if (c.changedChecksums.length) bad.push(`changed checksums ${c.changedChecksums.length}`)
      // Pruning the stranded closure of an upgrade is expected; losing a large share of
      // entries nothing upgraded is not.
      if (c.goneUnexplained.length > Math.max(50, c.entriesIn * 0.05))
        bad.push(`${c.goneUnexplained.length} entries gone without an upgrade`)
      row.struct = {
        status: bad.length ? 'fail' : 'pass',
        detail: `entries ${c.entriesIn}→${c.entriesOut} (gone w/o upgrade ${c.goneUnexplained.length})${bad.length ? `; ${bad.join('; ')}` : '; no new dup/unsatisfied, checksums kept'}`,
      }

      if (src) {
        const y = yarnChecks(work, out, cacheDir)
        const gate = (name) =>
          src[name].status === 'pre'
            ? // the input already fails this check: the result may only fail the same way
              classifyKnown(fx.id, name, y[name])
            : src[name].status !== 'pass'
              ? { status: 'nut', detail: `source leg ${src[name].status}: ${src[name].detail}` }
              : y[name]
        row.frozen = gate('frozen')
        row.write = gate('write')
      }
    }
  }
  replay.flush()

  // ----------------------------------------------------------------------- report
  const cell = (c) => (c ? { pass: 'PASS', fail: 'FAIL', nut: 'n/u/t', pre: 'pre' }[c.status] : '—')
  // `pre` (fixture-preexisting) counts neither for nor against a row.
  const settled = (c) => c && (c.status === 'pass' || c.status === 'pre')
  for (const r of rows) {
    const cells = CHECKS.map((k) => r[k]).filter(Boolean)
    r.verdict = cells.some((c) => c.status === 'fail')
      ? 'FAIL'
      : r.mode === 'workspace-set'
        ? settled(r.ws) ? 'PASS' : 'NUT'
        : r.yaf?.status !== 'pass' || [r.frozen, r.write].some((c) => !settled(c))
          ? 'NUT'
          : 'PASS'
  }
  console.log('| fixture | fmt | mode | lib rt | anchored rt | raw-member rt | ws set | yaf run | structure | yarn frozen | yarn write | verdict |')
  console.log('|---|---|---|---|---|---|---|---|---|---|---|---|')
  for (const r of rows)
    console.log(
      `| ${r.fixture} | ${r.fmt} | ${r.mode} | ${CHECKS.map((k) => cell(r[k])).join(' | ')} | **${r.verdict}** |`,
    )
  console.log('\n## What each check examined')
  for (const r of rows) {
    console.log(`\n${r.fixture} [${r.mode}] → ${r.verdict}`)
    for (const k of CHECKS) if (r[k]) console.log(`  ${(CHECK_LABEL[k] ?? k).padEnd(9)} ${cell(r[k]).padEnd(5)} ${r[k].detail}`)
  }
  const count = (v) => rows.filter((r) => r.verdict === v).length
  console.log(`\n${label}: ${count('PASS')} PASS · ${count('FAIL')} FAIL · ${count('NUT')} not under test (${rows.length} rows)`)
  const resultFile = path.join(outDir, 'results.json')
  fs.writeFileSync(resultFile, JSON.stringify({ label, lockgraph: rt.lgVersion, source: lgSource, yaf: yafVersion, rows }, null, 1))
  console.log(`results: ${resultFile}`)

  if (!argv.baseline) {
    process.exitCode = count('FAIL') ? 1 : 0
    return
  }
  // Gate mode: a candidate is judged against the current release, check by check. Some
  // rows fail by design on every version (e.g. --force binding a transitive descriptor
  // past its range on yarn v1), so only a check that passed there and fails here blocks.
  const base = readJson(path.resolve(argv.baseline))
  const byKey = new Map(base.rows.map((r) => [`${r.fixture}|${r.mode}`, r]))
  const regressions = []
  const fixed = []
  for (const r of rows) {
    const b = byKey.get(`${r.fixture}|${r.mode}`)
    if (!b) continue
    for (const k of CHECKS) {
      const was = b[k]?.status
      const now = r[k]?.status
      if (was === 'pass' && now === 'fail') regressions.push(`${r.fixture} [${r.mode}] ${k}: ${r[k].detail}`)
      if (was === 'fail' && now === 'pass') fixed.push(`${r.fixture} [${r.mode}] ${k}`)
    }
  }
  console.log(`\n## Gate: lockgraph ${label} vs baseline ${base.label ?? base.lockgraph}`)
  console.log(`regressions (${regressions.length}):${regressions.map((x) => `\n  ✗ ${x}`).join('') || ' none'}`)
  console.log(`fixed (${fixed.length}):${fixed.map((x) => `\n  ✓ ${x}`).join('') || ' none'}`)
  process.exitCode = regressions.length ? 1 : 0
}

main().catch((e) => {
  console.error(e)
  process.exit(2)
})
