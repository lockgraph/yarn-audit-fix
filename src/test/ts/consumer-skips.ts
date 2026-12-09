import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { liveRegistry } from 'lockgraph'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { printConsumerSkips } from '../../main/ts/audit/report-skips'
import { getContext } from '../../main/ts/runner'
import { patchLockfile } from '../../main/ts/stages'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const fixture = path.resolve(__dirname, '../fixtures/lockfile/issue-109')

// The skip report has to name a remedy that works. `--force` widens a direct package.json
// declaration and may raise a pinning parent across a major, but never crosses a
// published package's own range — so it is suggested only where it would apply the fix.
//
// The #109 project (yarn 1.22.22 output): `mkdirp@0.5.1` pins `minimist "0.0.8"`, and the
// root declares `mkdirp: "0.5.1"`. The registry serves real npm `dist` data through
// lockgraph's own client, offline. One dependency is made up: the real mkdirp@1 drops
// minimist, and a raise only counts a parent version that still admits the fix, so
// mkdirp@1.0.4 declares `minimist: "^0.2.4"` here to stand for a cross-major raise.
const dist = (name: string, version: string, shasum: string, sri: string) => ({
  shasum,
  integrity: `sha512-${sri}`,
  tarball: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
})
const manifests: Record<string, Record<string, object>> = {
  minimist: {
    '0.2.4': dist(
      'minimist',
      '0.2.4',
      '0085d5501e29033748a2f2a4da0180142697a475',
      'Pkrrm8NjyQ8yVt8Am9M+yUt74zE3iokhzbG1bFVNjLB92vwM71hf40RkEsryg98BujhVOncKm/C1xROxZ030LQ==',
    ),
    '1.2.6': dist(
      'minimist',
      '1.2.6',
      '8637a5b759ea0d6e98702cfb3a9283323c93af44',
      'Jsjnk4bw3YJqYzbdyBiNsPWHPfO++UGG749Cxs6peCu5Xg4nrena6OVxOYxrQTqww0Jmwt+Ref8rggumkTLz9Q==',
    ),
  },
  mkdirp: {
    '0.5.6': dist(
      'mkdirp',
      '0.5.6',
      '7def03d2432dcae4ba1d611445c48396062255f6',
      'FP+p8RB8OWpF3YZBCrP5gtADmtXApB5AMLn+vdyA+PyxCjrCs00mjyUozssO33cwDeT3wNGdLxJ5M//YqtHAJw==',
    ),
    '1.0.4': dist(
      'mkdirp',
      '1.0.4',
      '3eb5ed62622756d79a5f0e2a221dfebad75c2f7e',
      'vVqVZQyf3WLx2Shd0qJ9xuvqgAyKPLAiqITEtqW0oIUjzo3PePDd6fW9iFz30ef7Ysp/oiWqbhszeGWW2T6Gzw==',
    ),
  },
}
const dependencies: Record<string, Record<string, string>> = {
  'mkdirp@0.5.1': { minimist: '0.0.8' },
  'mkdirp@0.5.6': { minimist: '^1.2.6' },
  'mkdirp@1.0.4': { minimist: '^0.2.4' },
}
const versionOf = (name: string, version: string) => ({
  name,
  version,
  dependencies: dependencies[`${name}@${version}`] ?? {},
  dist: manifests[name]?.[version],
})
const json = (body: unknown) => ({
  ok: true,
  status: 200,
  json: async () => body,
})
const registryFetch = async (url: string) => {
  const [name = '', version] = url
    .slice('https://registry.npmjs.org/'.length)
    .split('/')
  const known = manifests[name]
  if (!known) return { ok: false, status: 404, json: async () => ({}) }
  if (version) return json(versionOf(name, version))
  const versions = Object.keys(known)
  return json({
    name,
    'dist-tags': { latest: versions.at(-1) },
    versions: Object.fromEntries(versions.map((v) => [v, versionOf(name, v)])),
  })
}

// GHSA-vh95-rmgr-6w4m: both minimist lines are vulnerable, with a fix on each.
const auditFetch = async (_url: string, init: { body: string }) => ({
  ok: true,
  status: 200,
  json: async () =>
    'minimist' in JSON.parse(init.body)
      ? {
          minimist: [
            {
              id: 'GHSA-vh95-rmgr-6w4m',
              severity: 'critical',
              vulnerable_versions: '<0.2.4 || >=1.0.0 <1.2.6',
            },
          ],
        }
      : {},
})

/** The fixture with `mkdirp`'s root declaration (and its lock key) set to `range`. */
const project = (mkdirp = '0.5.1', minimist = '^1.2.0'): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yaf-skips-'))
  const pkg = JSON.parse(
    fs.readFileSync(path.join(fixture, 'package.json'), 'utf-8'),
  )
  pkg.dependencies.mkdirp = mkdirp
  pkg.dependencies.minimist = minimist
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg, null, 2))
  fs.writeFileSync(
    path.join(dir, 'yarn.lock'),
    fs
      .readFileSync(path.join(fixture, 'yarn.lock'), 'utf-8')
      .replace(/^mkdirp@0\.5\.1:$/m, `mkdirp@${mkdirp}:`)
      .replace(/^minimist@\^1\.2\.0:$/m, `minimist@${minimist}:`),
  )
  return dir
}

/** Run the real `patchLockfile` stage and return what it printed. */
const run = async (dir: string, force: boolean): Promise<string> => {
  const ctx = getContext({ cwd: dir, force })
  ctx.fetch = auditFetch
  ctx.registry = liveRegistry({
    url: 'https://registry.npmjs.org',
    fetch: registryFetch as unknown as typeof globalThis.fetch,
  })
  ctx.tarballSource = {
    tarball: async () => {
      throw new Error('unexpected tarball call')
    },
  }
  const out: string[] = []
  const capture = (...a: unknown[]) => void out.push(a.map(String).join(' '))
  const log = vi.spyOn(console, 'log').mockImplementation(capture)
  const warn = vi.spyOn(console, 'warn').mockImplementation(capture)
  try {
    await patchLockfile(ctx)
  } finally {
    log.mockRestore()
    warn.mockRestore()
  }
  return out.join('\n')
}

const FORCE_HINT = 're-run with --force to apply'
const DEPENDENCY_PIN = "Skipped (a dependency's range excludes the fix"

describe('consumer skips name a remedy that works', () => {
  const dirs: string[] = []
  const fresh = (...a: Parameters<typeof project>) => {
    const d = project(...a)
    dirs.push(d)
    return d
  }
  afterEach(() => {
    for (const d of dirs.splice(0))
      fs.rmSync(d, { recursive: true, force: true })
  })

  it('default + direct: suggests --force, and --force applies it', async () => {
    const out = await run(fresh('0.5.1', '1.2.0'), false)
    expect(out).toContain(
      "Skipped (package.json pins these to a range the fix can't satisfy; re-run with --force to update package.json",
    )
    expect(out).toMatch(/minimist \(pinned → "1\.2\.0"\)/)

    const forced = fresh('0.5.1', '1.2.0')
    await run(forced, true)
    const pkg = JSON.parse(
      fs.readFileSync(path.join(forced, 'package.json'), 'utf-8'),
    )
    expect(pkg.dependencies.minimist).toBe('1.2.6')
  })

  it('default + transitive, a raise across a major clears it: suggests --force, and --force applies it', async () => {
    // The root accepts any mkdirp ≥0.5.1, so mkdirp@1.0.4 (which admits minimist@0.2.4)
    // can replace the pinning 0.5.1 — a major change only `--force` may make.
    const out = await run(fresh('>=0.5.1'), false)
    expect(out).toContain(FORCE_HINT)
    expect(out).toMatch(
      /minimist@0\.0\.8 → [\d.]+\n {4}- mkdirp@0\.5\.1 wants "0\.0\.8"/,
    )
    expect(out).not.toContain(DEPENDENCY_PIN)

    const forced = fresh('>=0.5.1')
    await run(forced, true)
    const lock = fs.readFileSync(path.join(forced, 'yarn.lock'), 'utf-8')
    expect(lock).toContain('version "1.0.4"')
    expect(lock).not.toContain('minimist@0.0.8')
    expect(lock).toContain('minimist@^0.2.4')
  })

  it('default + transitive, nothing clears it: names the remedy, not --force', async () => {
    // The root pins mkdirp to exactly 0.5.1, so no raise is possible, `--force` or not.
    const out = await run(fresh(), false)
    expect(out).toContain(DEPENDENCY_PIN)
    expect(out).toContain('add a `resolutions` entry')
    expect(out).toMatch(
      /minimist@0\.0\.8 → [\d.]+\n {4}- mkdirp@0\.5\.1 wants "0\.0\.8"/,
    )
    expect(out).not.toContain(FORCE_HINT)
  })

  it('--force + transitive: says why it is withheld, without suggesting --force', async () => {
    const out = await run(fresh(), true)
    expect(out).toContain(DEPENDENCY_PIN)
    expect(out).toContain("--force can't change that")
    expect(out).toMatch(
      /minimist@0\.0\.8 → [\d.]+\n {4}- mkdirp@0\.5\.1 wants "0\.0\.8"/,
    )
    expect(out).not.toContain(FORCE_HINT)
  })

  // A root/workspace edge left unrewritten (the manifest gate edits only semver ranges
  // that bind the vulnerable version) blocks with or without `--force`.
  it('groups lines by remedy, one header each', () => {
    const out: string[] = []
    printConsumerSkips(
      (s) => out.push(s),
      new Map([
        [
          'b@1.0.0 → 1.0.1',
          {
            consumers: new Set(['p@1.0.0 wants "1.0.0"']),
            remedy: 'dependency',
          },
        ],
        [
          'a@1.0.0 → 2.0.0',
          { consumers: new Set(['q@1.0.0 wants "^1.0.0"']), remedy: 'force' },
        ],
        [
          'c@1.0.0 → 1.0.1',
          {
            consumers: new Set(['root@workspace:. wants "link:../c"']),
            remedy: 'manifest',
          },
        ],
      ] as const),
    )
    expect(out).toEqual([
      "Skipped (fix breaks a consumer's declared range; re-run with --force to apply):",
      '  a@1.0.0 → 2.0.0',
      '    - q@1.0.0 wants "^1.0.0"',
      expect.stringContaining(DEPENDENCY_PIN),
      '  b@1.0.0 → 1.0.1',
      '    - p@1.0.0 wants "1.0.0"',
      "Skipped (a package.json range excludes the fix and yaf can't rewrite it; widen it yourself):",
      '  c@1.0.0 → 1.0.1',
      '    - root@workspace:. wants "link:../c"',
    ])
  })
})
