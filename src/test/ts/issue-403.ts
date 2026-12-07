import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, describe, expect, it } from 'vitest'

import { getContext } from '../../main/ts/runner'
import { patchLockfile } from '../../main/ts/stages'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const fixture = path.resolve(__dirname, '../fixtures/lockfile/issue-403')

// lockgraph/yarn-audit-fix#403. A berry `resolutions` entry that pins a package to a
// DIFFERENTLY NAMED one (`@parcel/watcher` → `npm:empty-npm-package@1.0.0`) made
// every run fail at the strict format with "inherent-meaningful projection loss for
// completeness-output-graph-mismatch", even with zero advisories: the edges bound
// through the resolution carried no `overrideRange`, so the re-read could not tie
// `sass` to `empty-npm-package`. Fixed in lockgraph 0.9.1.
//
// The lock is yarn 4.18.1's own output for the reporter's package.json (not recorded
// from yaf), and the run goes through the real `patchLockfile` stage — parse with the
// manifest, audit, patch, refurbish, strict format, write — with the network seams
// stubbed offline.
describe('issue #403: resolution pinned to a differently named package', () => {
  let dir: string | undefined

  afterEach(() => {
    if (dir) fs.rmSync(dir, { recursive: true, force: true })
    dir = undefined
  })

  it('a run with no advisories leaves yarn.lock byte-identical', async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yaf-403-'))
    for (const file of ['package.json', 'yarn.lock'])
      fs.copyFileSync(path.join(fixture, file), path.join(dir, file))
    const before = fs.readFileSync(path.join(dir, 'yarn.lock'), 'utf-8')

    const ctx = getContext({ cwd: dir, silent: true })
    // The bulk advisory endpoint answers "nothing to report".
    ctx.fetch = async () => ({ ok: true, status: 200, json: async () => ({}) })
    // Nothing to fix → nothing to resolve or fetch; any call is a regression.
    const unexpected = (what: string) => async () => {
      throw new Error(`unexpected ${what} call`)
    }
    ctx.registry = {
      packument: unexpected('packument'),
      resolve: unexpected('resolve'),
    }
    ctx.tarballSource = { tarball: unexpected('tarball') }

    await patchLockfile(ctx)

    expect(fs.readFileSync(path.join(dir, 'yarn.lock'), 'utf-8')).toBe(before)
  })
})
