import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import sv from 'semver'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import type { TContext } from '../../main/ts/ifaces'
import { getContext } from '../../main/ts/runner'
import { patchLockfile } from '../../main/ts/stages'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const fixtures = path.resolve(__dirname, '../fixtures')
const cypress = path.join(
  fixtures,
  'real-world/cypress-io-cypress-develop-1152c0d',
)

// `--force` on cypress, through the real `patchLockfile` path (anchored parse →
// audit → remediate → retarget → strict format → write lock + package.json files).
// Offline: advisories from the local cache, a registry that serves each fix version.
const advisories: Record<string, any> = Object.fromEntries(
  Object.entries(
    JSON.parse(
      fs.readFileSync(path.join(fixtures, 'advisories.json'), 'utf-8'),
    ),
  ).filter(([k]) => !k.startsWith('_')),
)
const fixOf = (name: string) =>
  advisories[name]
    ? sv.minVersion(advisories[name].patched_versions)?.version
    : undefined
const registry = {
  packument: async (name: string) => {
    const fix = fixOf(name)
    return fix
      ? {
          name,
          distTags: { latest: fix },
          versions: { [fix]: { name, version: fix, dependencies: {} } },
        }
      : undefined
  },
  resolve: async (name: string, range: string) => {
    const fix = fixOf(name)
    return fix && (range === fix || sv.satisfies(fix, range))
      ? { name, version: fix, dependencies: {} }
      : undefined
  },
}
const auditFetch = async (_url: string, init: { body: string }) => {
  const out: Record<string, any[]> = {}
  for (const name of Object.keys(JSON.parse(init.body)))
    if (advisories[name])
      out[name] = [
        {
          id: name,
          severity: advisories[name].severity,
          vulnerable_versions: advisories[name].vulnerable_versions,
        },
      ]
  return { ok: true, status: 200, json: async () => out }
}

type Entry = { descriptors: string[]; version?: string }
const entriesOf = (lock: string): Entry[] => {
  const out: Entry[] = []
  for (const line of lock.split('\n')) {
    if (/^[^\s#].*:$/.test(line))
      out.push({
        descriptors: line
          .slice(0, -1)
          .split(',')
          .map((d) => d.trim().replace(/^"|"$/g, '')),
      })
    const v = /^ {2}version "([^"]+)"$/.exec(line)
    if (v && out.length) out[out.length - 1].version = v[1]
  }
  return out
}
/** Descriptors bound twice, and descriptors their entry's version does not satisfy. */
const defects = (lock: string) => {
  const seen = new Set<string>()
  const dup = new Set<string>()
  const unsatisfied = new Set<string>()
  for (const e of entriesOf(lock))
    for (const d of e.descriptors) {
      ;(seen.has(d) ? dup : seen).add(d)
      const range = d.slice(d.indexOf('@', 1) + 1)
      if (
        e.version &&
        sv.valid(e.version) &&
        sv.validRange(range) &&
        !sv.satisfies(e.version, range, { includePrerelease: true })
      )
        unsatisfied.add(d)
    }
  return { dup, unsatisfied }
}
const minus = (a: Set<string>, b: Set<string>) =>
  [...a].filter((x) => !b.has(x))

describe('--force on cypress (yarn v1 monorepo)', () => {
  let dir: string
  let ctx: TContext
  let error: unknown

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yaf-force-cypress-'))
    fs.cpSync(cypress, dir, { recursive: true })
    ctx = getContext({ cwd: dir, silent: true, force: true })
    ctx.fetch = auditFetch
    ctx.registry = registry
    try {
      await patchLockfile(ctx)
    } catch (e) {
      error = e
    }
  }, 120_000)
  afterAll(() => fs.rmSync(dir, { recursive: true, force: true }))

  // The strict format names an unreachable node an inherent-meaningful loss: retargeting
  // a declaration stranded the version it used to bind (rollup@3.30.0, ws@5.2.8, …).
  it('writes the lock: no orphan survives the retarget', () => {
    expect(error).toBeUndefined()
  })

  // Every declaration of a name used to be checked against every plan for that name, so
  // `debug ^4.3.4` "blocked" the 2.x node's fix 2.6.9 and was rewritten DOWN to ^2.6.9,
  // and a range bumped in round one was edited again from its original value.
  it('never lowers a declared range, and edits each declaration once', () => {
    const edits = ctx.manifestEdits ?? []
    expect(edits.length).toBeGreaterThan(0)
    for (const e of edits)
      expect(
        sv.gte(sv.minVersion(e.to)!, sv.minVersion(e.from)!),
        `${e.file}: ${e.name} ${e.from} → ${e.to}`,
      ).toBe(true)
    const keys = edits.map((e) => `${e.file}|${e.name}`)
    expect(keys.length).toBe(new Set(keys).size)
    // and what landed on disk matches the edit (the `from` guard held)
    for (const e of edits) {
      const m = JSON.parse(fs.readFileSync(e.file, 'utf-8'))
      const declared = [
        'dependencies',
        'devDependencies',
        'optionalDependencies',
      ]
        .map((f) => m[f]?.[e.name])
        .filter(Boolean)
      expect(declared, `${e.file}: ${e.name}`).toContain(e.to)
    }
  })

  // yarn v1 rejects an entry whose descriptor its version does not satisfy ("Lockfile
  // has incorrect entry … Ignoring it") and re-resolves, so `--force` may cross a range
  // only where it rewrites it (a package.json declaration), never a transitive one.
  it('binds no descriptor twice or outside its range', () => {
    expect(error).toBeUndefined() // otherwise the lock on disk is still the input
    const input = fs.readFileSync(path.join(cypress, 'yarn.lock'), 'utf-8')
    const output = fs.readFileSync(path.join(dir, 'yarn.lock'), 'utf-8')
    const before = defects(input)
    const after = defects(output)
    expect(minus(after.dup, before.dup)).toEqual([])
    expect(minus(after.unsatisfied, before.unsatisfied)).toEqual([])
  })
})
