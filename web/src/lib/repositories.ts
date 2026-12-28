import type { BrowseRepo } from '~/api/packages'

/** What a repository of `format` holds, in the plural: "packages". */
export function contentsOf(format: string | undefined): 'packages' | 'images' | 'files' {
  return format === 'docker' ? 'images' : format === 'raw' ? 'files' : 'packages'
}

/**
 * An upstream as a reader knows it: the host of its URL
 * (`registry.npmjs.org`), or the text itself when it is no URL.
 */
export function upstreamHost(upstream: string): string {
  try {
    return new URL(upstream).host
  } catch {
    return upstream
  }
}

/** Formats whose packages a reader can have Forge fetch by their name. */
const LOOKED_UP = new Set(['npm', 'nuget'])

/**
 * Whether a package `repo` has not cached can be looked up at an upstream: a
 * proxy's, or that of an online proxy a group has among the members the user
 * may read (`repos`, their list). A nested group counts as one that might.
 */
export function canLookUp(repo: BrowseRepo, repos: BrowseRepo[]): boolean {
  if (!repo.online || !LOOKED_UP.has(repo.format)) return false
  if (repo.kind === 'proxy') return true
  return (
    repo.kind === 'group' &&
    (repo.members ?? []).some((name) => {
      const member = repos.find((r) => r.name === name)
      return member?.online === true && member.kind !== 'hosted'
    })
  )
}
