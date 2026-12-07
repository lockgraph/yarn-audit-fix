import sv from 'semver'

import { complete, modify } from 'lockgraph'
import type { Graph, NodeId } from 'lockgraph'

import type { ApplyDeps } from './apply'
import type { Ledger, Plan } from './report'
import { workspaceKey } from './manifest'

import type { TContext, TManifestEdit } from '../ifaces'

/** Widen a declared range to admit `fix`, preserving the pin operator
 * (`^`/`~`/exact; anything else → caret): `4.17.11`→`4.18.0`, `~4.1`→`~4.18.0`. */
const widenRange = (declared: string, fix: string): string => {
  const t = declared.trim()
  const op = t.startsWith('^')
    ? '^'
    : t.startsWith('~')
      ? '~'
      : /^\d/.test(t)
        ? ''
        : '^'
  return op + fix
}

/**
 * A DIRECT dep whose declared package.json range can't admit the fix. Default →
 * flag + skip (surface it, the engineer widens the range); `--force` → rewrite the
 * range in each declaring manifest and let the bump proceed.
 */
export const gateByManifest = (
  plans: readonly Plan[],
  directRanges: Map<string, { range: string; file: string }[]>,
  flags: TContext['flags'],
  ledger: Ledger,
): Plan[] => {
  const { manifestPinned, manifestEdits } = ledger
  // Manifest gate: a DIRECT dep whose declared package.json range can't admit the
  // fix. Default → flag + skip (like `npm audit fix` without --force: surface it,
  // the engineer widens the range). --force → rewrite the range in package.json
  // (npm audit fix --force parity) + let the bump proceed. Works for EVERY format:
  // a yarn-classic lock has no root edge, so Pass 2's edge gate can't see direct
  // deps — this can. Non-semver ranges (workspace:/npm:alias/git/file) skip via the
  // validRange guard; `*` admits every fix so it never trips.
  const gatedPlans: Plan[] = []
  for (const p of plans) {
    // A declaration blocks THIS plan only if it is what binds one of the plan's
    // vulnerable versions — a package can be locked at several majors, and `debug ^4.3.4`
    // has nothing to do with the 2.x node's fix — and the fix falls outside it. A
    // declaration already above the fix never blocks: widening it would lower it.
    const blocking = (directRanges.get(p.name) ?? []).filter(
      (d) =>
        sv.validRange(d.range) &&
        p.froms.some((f) => sv.satisfies(f.version, d.range)) &&
        !sv.satisfies(p.fix, d.range) &&
        sv.gt(p.fix, sv.minVersion(d.range) ?? '0.0.0'),
    )
    if (blocking.length > 0) {
      if (!flags.force) {
        manifestPinned.set(p.name, blocking)
        continue
      }
      for (const d of blocking) recordEdit(manifestEdits, p.name, d, p.fix)
    }
    gatedPlans.push(p)
  }
  return gatedPlans
}

/**
 * One edit per declaration (file + name), from its ORIGINAL range to the highest fix any
 * plan needs. The rounds re-plan against the same manifest data, so without this a range
 * moved in round one (`^18` → `^20`) got a second edit (`^18` → `^21.2.20`) whose `from`
 * no longer matched what was written.
 */
const recordEdit = (
  edits: TManifestEdit[],
  name: string,
  d: { range: string; file: string },
  fix: string,
): void => {
  const to = widenRange(d.range, fix)
  const prev = edits.find((e) => e.file === d.file && e.name === name)
  if (!prev) {
    edits.push({ name, from: d.range, to, file: d.file })
    return
  }
  if (sv.gt(sv.minVersion(to) ?? '0.0.0', sv.minVersion(prev.to) ?? '0.0.0'))
    prev.to = to
}

/**
 * `--force` just rewrote a declared range in package.json; move the lockfile's own
 * declaration with it, or yarn re-resolves that dep, finds no entry for the new range
 * and rejects the lock under `--immutable` (YN0028). `replaceRange` is the modify op for
 * a DECLARED range, as `replaceVersion` is for a resolved version, and it takes the one
 * root/workspace node that declares it — so a rewrite in one workspace leaves its
 * siblings alone.
 *
 * Runs after the apply phase, over the edits whose bump actually landed. The bumped
 * version is in the graph by then, so the new range binds immediately and nothing is
 * left pending; a bump the apply phase withdrew never gets here, so there is nothing to
 * undo. `from` guards against rewriting a declaration that has since moved — lockgraph
 * ignores the optional `npm:` prefix on both sides, so the yarn spelling is safe.
 */
export const retargetDeclarations = async (
  graph: Graph,
  edits: readonly TManifestEdit[],
  deps: ApplyDeps,
  cwd: string | undefined,
): Promise<Graph> => {
  const { target, registry, overrideList, onCompletionDiag } = deps
  let next = graph
  const added = new Set<NodeId>()
  const orphaned = new Set<NodeId>()
  for (const edit of edits) {
    const parent = declaringNode(next, edit.file, cwd)
    if (parent === undefined) continue
    const res = await modify(
      next,
      {
        kind: 'replaceRange',
        parent,
        name: edit.name,
        to: edit.to,
        from: edit.from,
      },
      { target },
    )
    next = res.graph
    res.frontier.added.forEach((id) => added.add(id))
    res.frontier.orphaned.forEach((id) => orphaned.add(id))
  }
  // Moving a declaration can strand the node it used to bind; the apply phase already ran
  // its own prune, so sweep what retargeting left, as `modify`'s frontier documents.
  if (added.size === 0 && orphaned.size === 0) return next
  const completion = await complete(next, {
    target,
    sources: { packuments: [registry] },
    seed: { added, orphaned },
    overrides: overrideList,
    pruneOrphans: true,
    onDiagnostic: onCompletionDiag,
  })
  return completion.graph
}

/** The root/workspace node that owns a manifest file, found by its `workspacePath`. */
const declaringNode = (
  graph: Graph,
  file: string,
  cwd: string | undefined,
): NodeId | undefined => {
  const want = workspaceKey(file, cwd)
  for (const node of graph.nodes())
    if (node.workspacePath === want) return node.id as NodeId
  return undefined
}
