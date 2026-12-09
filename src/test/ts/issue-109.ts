import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { liveRegistry } from 'lockgraph'
import { afterEach, describe, expect, it } from 'vitest'

import { getContext } from '../../main/ts/runner'
import { patchLockfile } from '../../main/ts/stages'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const fixture = path.resolve(__dirname, '../fixtures/lockfile/issue-109')

// lockgraph/yarn-audit-fix#109. The old `yarn install`-based fix rewrote every
// `resolved` URL of a lock on `registry.npmjs.org` to `registry.yarnpkg.com`, the
// untouched entries included, so the diff was mostly host noise.
//
// The lock is yarn 1.22.22's own output (`--registry https://registry.npmjs.org`), with
// one change: the `minimist@1.2.0` key renamed to `minimist@^1.2.0`, so the fix is in
// range without `--force`. yarn 1 accepts it as is (frozen and write-mode installs leave
// it unchanged). The run goes through the real `patchLockfile` stage with the network
// seams stubbed offline; the registry serves minimist 1.2.6's real `dist`.
const SHASUM = '8637a5b759ea0d6e98702cfb3a9283323c93af44'
const INTEGRITY =
  'sha512-Jsjnk4bw3YJqYzbdyBiNsPWHPfO++UGG749Cxs6peCu5Xg4nrena6OVxOYxrQTqww0Jmwt+Ref8rggumkTLz9Q=='
const TARBALL = 'https://registry.npmjs.org/minimist/-/minimist-1.2.6.tgz'

describe('issue #109: resolved urls keep the lock registry', () => {
  let dir: string | undefined

  afterEach(() => {
    if (dir) fs.rmSync(dir, { recursive: true, force: true })
    dir = undefined
  })

  it('mints the upgrade on registry.npmjs.org and leaves every other entry byte-identical', async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yaf-109-'))
    for (const file of ['package.json', 'yarn.lock'])
      fs.copyFileSync(path.join(fixture, file), path.join(dir, file))
    const before = fs.readFileSync(path.join(dir, 'yarn.lock'), 'utf-8')

    const ctx = getContext({ cwd: dir, silent: true })
    // GHSA-xvch-5gv4-984h, narrowed to the 1.x line so the transitive
    // `minimist@0.0.8` (pinned exactly by mkdirp) stays out of the picture.
    ctx.fetch = async (_url: string, init: { body: string }) => ({
      ok: true,
      status: 200,
      json: async () =>
        'minimist' in JSON.parse(init.body)
          ? {
              minimist: [
                {
                  id: 'GHSA-xvch-5gv4-984h',
                  severity: 'critical',
                  vulnerable_versions: '>=1.0.0 <1.2.6',
                },
              ],
            }
          : {},
    })
    // The real registry client over a stubbed transport: it normalizes the raw npm
    // packument (`dist.shasum`, `dist.integrity`, `dist.tarball`) as it would live.
    const versionManifest = {
      name: 'minimist',
      version: '1.2.6',
      dist: { shasum: SHASUM, integrity: INTEGRITY, tarball: TARBALL },
    }
    const json = (body: unknown) => ({
      ok: true,
      status: 200,
      json: async () => body,
    })
    ctx.registry = liveRegistry({
      url: 'https://registry.npmjs.org',
      fetch: (async (url: string) => {
        if (url === 'https://registry.npmjs.org/minimist')
          return json({
            name: 'minimist',
            'dist-tags': { latest: '1.2.6' },
            versions: { '1.2.6': versionManifest },
          })
        if (url === 'https://registry.npmjs.org/minimist/1.2.6')
          return json(versionManifest)
        return { ok: false, status: 404, json: async () => ({}) }
      }) as unknown as typeof globalThis.fetch,
    })
    // yarn v1 carries the packument's own hashes; nothing needs a tarball.
    ctx.tarballSource = {
      tarball: async () => {
        throw new Error('unexpected tarball call')
      },
    }

    await patchLockfile(ctx)

    const after = fs.readFileSync(path.join(dir, 'yarn.lock'), 'utf-8')
    const old = [
      '  version "1.2.0"',
      '  resolved "https://registry.npmjs.org/minimist/-/minimist-1.2.0.tgz#a35008b20f41383eec1fb914f4cd5df79a264284"',
      '  integrity sha512-7Wl+Jz+IGWuSdgsQEJ4JunV0si/iMhg42MnQQG6h1R6TNeVenp4U9x5CC5v/gYqz/fENLQITAWXidNtVL0NNbw==',
    ].join('\n')
    const minted = [
      '  version "1.2.6"',
      `  resolved "${TARBALL}#${SHASUM}"`,
      `  integrity ${INTEGRITY}`,
    ].join('\n')
    expect(before).toContain(old)
    // Exactly the upgraded entry's three lines change; nothing moves to yarnpkg.com.
    expect(after).toBe(before.replace(old, minted))
    expect(after).not.toContain('registry.yarnpkg.com')
  })
})
