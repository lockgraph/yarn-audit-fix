import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import { manifestsByWorkspace } from '../../main/ts/audit/manifest'
import { format, getLockfileType, parse } from '../../main/ts/lockfile'
import { getWorkspaces, readJson } from '../../main/ts/util'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const realWorld = path.resolve(__dirname, '../fixtures/real-world')

// Every descriptor in a yarn v1 lock binds exactly one entry.
const duplicateDescriptors = (lock: string): string[] => {
  const seen = new Set<string>()
  const dups = new Set<string>()
  for (const line of lock.split('\n')) {
    if (!/^[^\s#].*:$/.test(line)) continue
    for (const raw of line.slice(0, -1).split(',')) {
      const d = raw.trim().replace(/^"|"$/g, '')
      if (seen.has(d)) dups.add(d)
      seen.add(d)
    }
  }
  return [...dups]
}

// yarn v1 lets any package.json carry `"workspaces": { "nohoist": [...] }` with no
// `packages` key — a workspace member tuning its own hoisting. It declares no
// workspace globs, and nohoist shapes node_modules, never the lock. yaf used to hand
// such a member manifest to lockgraph verbatim as a parse anchor, and lockgraph
// rejects any `workspaces` that is not `string[]` / `{ packages: string[] }`, so the
// whole run failed on monorepos like cypress and amplify-js.
describe('yarn v1 `workspaces.nohoist`', () => {
  describe('getWorkspaces', () => {
    it('reads a nohoist-only root as declaring no workspaces', () => {
      expect(
        getWorkspaces('/x', { workspaces: { nohoist: ['**/a'] } }),
      ).toEqual([])
    })

    it('still globs `packages` when nohoist rides along', () => {
      const cwd = path.resolve(__dirname, '../fixtures/regular-monorepo')
      const files = getWorkspaces(cwd, {
        workspaces: { packages: ['packages/*'], nohoist: ['**/a'] },
      })
      expect(files).toEqual(
        ['a', 'b'].map((p) => path.join(cwd, 'packages', p, 'package.json')),
      )
    })
  })

  describe('manifestsByWorkspace', () => {
    it('hands lockgraph `workspaces` as a plain glob list or not at all', () => {
      const dir = path.join(realWorld, 'cypress-io-cypress-develop-1152c0d')
      const anchors = manifestsByWorkspace(
        dir,
        readJson(path.join(dir, 'package.json')),
      )
      // the member that carries `{ nohoist }` is anchored, without the field
      expect(anchors['cli']).toBeDefined()
      expect(anchors['cli'].workspaces).toBeUndefined()
      expect(anchors['cli'].name).toBe('cypress')
      // `/` and `cli/` are both `cypress`; yarn v1 resolves the name to the member
      // (the root is no workspace), so the root anchor goes nameless.
      expect(anchors[''].name).toBeUndefined()
      expect(
        anchors[''].dependencies ?? anchors[''].devDependencies,
      ).toBeDefined()
      for (const m of Object.values(anchors))
        if (m.workspaces !== undefined)
          expect(
            Array.isArray(m.workspaces) &&
              m.workspaces.every((p: unknown) => typeof p === 'string'),
          ).toBe(true)
    })
  })

  // yarn v1 honours `resolutions` in the root manifest only. The fixture is real yarn
  // 1.22.22 output: member `b` pins `semver: ^7.0.0` in its own `resolutions`, while
  // member `a` reaches semver 5.x through normalize-package-data. yarn ignored the pin
  // and kept both majors. Anchoring b's `resolutions` made lockgraph write
  // `semver@^7.0.0` into the 5.7.3 entry (cypress `npm/grep` did the same to
  // `jiti@^2.4.2`).
  it('ignores a member `resolutions`, as yarn v1 does', () => {
    const dir = path.resolve(
      __dirname,
      '../fixtures/lockfile/v1-member-resolutions',
    )
    const raw = fs.readFileSync(path.join(dir, 'yarn.lock'), 'utf-8')
    const anchors = manifestsByWorkspace(
      dir,
      readJson(path.join(dir, 'package.json')),
    )
    expect(anchors['packages/b'].resolutions).toBeUndefined()
    const graph = parse(
      raw,
      'yarn-classic',
      dir,
      readJson(path.join(dir, 'package.json')),
    )
    expect(format(graph, 'yarn-classic')).toBe(raw)
  })

  it('keeps the root `resolutions`', () => {
    const anchors = manifestsByWorkspace('/nowhere', {
      resolutions: { 'left-pad': '1.1.0' },
    })
    expect(anchors[''].resolutions).toEqual({ 'left-pad': '1.1.0' })
  })

  // The real locks + manifests these were reported on, through yaf's anchored parse.
  // cypress still emits one double-bound descriptor that is lockgraph's, not yaf's: its
  // root's glob-scoped `graphql-config/minimatch: 3.1.3` resolution is applied to an
  // edge yarn left on the 3.0.4 entry (same on lockgraph 0.9.0 and 0.9.1). It is listed
  // so that anything new — like the `jiti@^2.4.2` a member `resolutions` caused — fails.
  for (const [handle, lockgraphPending] of [
    ['cypress-io-cypress-develop-1152c0d', ['minimatch@3.1.3']],
    ['aws-amplify-amplify-js-main-00713e1', []],
  ] as const)
    it(`parses ${handle} anchored to its workspace manifests`, () => {
      const dir = path.join(realWorld, handle)
      const raw = fs.readFileSync(path.join(dir, 'yarn.lock'), 'utf-8')
      const fmt = getLockfileType(raw)
      expect(fmt).toBe('yarn-classic')
      const graph = parse(
        raw,
        fmt,
        dir,
        readJson(path.join(dir, 'package.json')),
      )
      expect([...graph.nodes()].length).toBeGreaterThan(0)
      expect(duplicateDescriptors(format(graph, fmt))).toEqual(lockgraphPending)
    })
})
