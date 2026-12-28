import { queryOptions } from '@tanstack/react-query'

import { ApiError, httpClient } from '~/lib/httpClient'

/**
 * Read-side browse / package-detail API.
 *
 * Types mirror the **real** Rust DTOs in `crates/server/src/browse.rs`:
 *
 *  - There are **no** `total_downloads` / per-version `downloads` fields:
 *    downloads are tracked server-side, but the browse API does not expose
 *    them. The UI therefore does not render download stats.
 *  - `delay_status` is `"available" | "delayed_until" | null` (snake_case enum).
 *  - `retention_status` is reserved and always `null`.
 *
 * Every `/browse/*` endpoint requires a signed-in user (401 otherwise); the
 * `_app` layout's login gate ensures these are only called with a session.
 * An offline hosted or group repository answers its package detail and its
 * per-repository search with 503 (see {@link isRepositoryOffline}).
 *
 * A proxy's and a group's package detail is what Forge has cached: the
 * request asks no upstream, says when the upstream last listed the package
 * (`cached_at`), and refreshes a stale listing in the background
 * (`refreshing`). A package the proxy holds nothing of is a 404 until a
 * client installs it or a reader refreshes it ({@link refreshPackage}).
 */

/** One readable repository (`GET /browse/repos` item) — a folder-view root. */
export interface BrowseRepo {
  /** Repository id, as a token's scope names repositories. */
  id: number
  /** Repository name. */
  name: string
  /** Repository kind: `hosted` | `proxy` | `group`. */
  kind: string
  /**
   * `false` while the repository is offline: a proxy still browses what it
   * cached, a hosted or group repository answers 503.
   */
  online: boolean
  /**
   * Repository format: `nuget`, `docker`, `npm`, `raw` or `apt`. A docker
   * repository holds images, browsed through `/browse/images` (see
   * `~/api/images`), not packages.
   */
  format: string
  /**
   * The address clients use for the repository (e.g.
   * `https://forge.example.com/repository/internal`), for the connect snippets.
   * Absent for a docker repository (its registry comes with its images) and
   * for a format this server does not have installed.
   */
  url?: string
  /**
   * The registry host a docker repository is logged in to (`docker login
   * <registry>`): the repository's own host, or the server's. Absent for
   * every other repository.
   */
  registry?: string
  /**
   * What a docker repository's image names start with (`<registry>/<repo>`,
   * or the repository's own host). Absent for every other repository.
   */
  pull_prefix?: string
  /** A proxy's upstream URL; only administrators are told. */
  upstream?: string
  /**
   * A group's direct members the user may read, by name, in the order they are
   * asked; one they may not read is left out. Absent for the other kinds.
   */
  members?: string[]
  /** The settings of its format's own (apt's `distribution`). */
  options?: Record<string, string>
}

/**
 * The 503 an offline hosted or group repository answers browse requests with
 * during a maintenance window (`repository is offline`, with `Retry-After`).
 * Other 503s, such as a busy database, are not this.
 */
export function isRepositoryOffline(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    error.status === 503 &&
    /offline/i.test(error.body)
  )
}

/** One cross-repository search hit (`GET /browse/packages` item). */
export interface BrowseItem {
  /** Repository the package lives in. */
  repo: string
  /** Repository kind: `hosted` | `proxy` | `group`. */
  repo_kind: string
  /** Lowercased package id (the search / normalize key). */
  id: string
  /** Package id with its original casing. */
  original_id: string
  /** Highest-precedence visible version. */
  latest_version: string
  /** Whether the latest version is listed. */
  listed: boolean
  /** The latest version's description, when its cached manifest has one. */
  description?: string
  /** How many versions the search finds of it. */
  versions: number
  /**
   * How many versions are stored here: published, or downloaded once through
   * a proxy, whose other versions Forge knows from the upstream's listing.
   */
  stored_versions: number
  /** When the last of them was stored. */
  stored_at?: string
  /** When a proxy's upstream last listed the package's versions. */
  cached_at?: string
  /** Through a group: the member the row is from. */
  source?: string
  /** The kind of `source`. */
  source_kind?: string
}

/** `GET /browse/packages` response (paginated). */
export interface BrowseResult {
  /** Total hits across all visible repositories (pre-paging). */
  total: number
  /** The requested page. */
  items: BrowseItem[]
  /**
   * A group's members that could not be searched, by name (only those the
   * user may read): their packages are missing here. Absent when all answered.
   */
  failed?: string[]
  /** Of a proxy: when its upstream last answered for any package. */
  upstream_answered_at?: string
}

/** Proxy package-delay status of a version on the detail view. */
export type DelayStatus = 'available' | 'delayed_until'

/** One version on the package-detail view (`DetailVersion`). */
export interface DetailVersion {
  /** Normalized version. */
  version: string
  /** Version as originally published. */
  version_original: string
  /** Whether the version is listed. */
  listed: boolean
  /** Package-asset byte size, if known (null when not cached). */
  size: number | null
  /**
   * When the version reached Forge (`component.created_at`), if known: the
   * push time on a hosted repository, the first download on a proxy; through
   * a group, that of the member serving the version.
   */
  published_at: string | null
  /** Proxy package-delay status (`null` for a version from a hosted repository). */
  delay_status: DelayStatus | null
  /** When a delayed proxy version becomes available (`first_seen + delay`). */
  delayed_until?: string | null
  /**
   * When an administrator released this proxy version from the package delay
   * early, if one did.
   */
  delay_released_at?: string | null
  /** Retention status — reserved; always `null`. */
  retention_status: string | null
  /** Through a group: the member the version is served from. */
  source?: string
}

/** Where a proxy package's delay comes from (`DelaySource`). */
export type DelaySource =
  | { kind: 'default' }
  | { kind: 'selector'; name: string }
  | { kind: 'pattern'; pattern: string }

/** A proxy package's delay, and what decides it (`AppliedDelay`). */
export interface AppliedDelay {
  /** Seconds new versions are held back (0: none). */
  delay_seconds: number
  /** An override (a content selector or a pattern), or the repository's default. */
  source: DelaySource
}

/** The override an applied delay comes from, as the UI names it; `null` for the default. */
export function delaySourceLabel(source: DelaySource | undefined): string | null {
  if (!source || source.kind === 'default') return null
  return source.kind === 'selector' ? source.name : source.pattern
}

/** One dependency within a dependency group. */
export interface DetailDependency {
  id: string
  range: string | null
}

/**
 * A dependency group for one version: per target framework (NuGet), or per
 * dependency kind (npm: `dependencies`, `optionalDependencies`,
 * `peerDependencies`).
 */
export interface DetailDependencyGroup {
  target_framework: string | null
  dependencies: DetailDependency[]
}

/** `GET /browse/packages/{repo}/{id}` response. */
export interface PackageDetail {
  repo: string
  repo_kind: string
  id: string
  original_id: string
  /** Ascending by version. */
  versions: DetailVersion[]
  /**
   * Dependency groups keyed by normalized version string: an empty list for a
   * version without dependencies, no entry for one whose metadata Forge does
   * not hold.
   */
  dependency_groups_by_version: Record<string, DetailDependencyGroup[]>
  /** The package's tags (npm's dist-tags), tag → version; absent when none. */
  tags?: Record<string, string>
  /** Version → its deprecation message; absent when none is deprecated. */
  deprecated?: Record<string, string>
  /** The latest version's description, when its manifest has one. */
  description?: string
  /** The latest version's README (Markdown), when its format reads one. */
  readme?: string
  /**
   * A proxy's package delay of this package; absent for other kinds and for
   * proxies of formats without one.
   */
  package_delay?: AppliedDelay
  /**
   * When the upstream last listed the package's versions: a proxy's, or the
   * oldest among the proxies a group serves it from. The page shows what
   * Forge held then, and what clients fetched since. Absent for a hosted
   * repository and when no time was recorded.
   */
  cached_at?: string
  /**
   * A refresh from the upstream is under way in the background: looking
   * again shortly shows what it found.
   */
  refreshing?: boolean
  /**
   * The proxies whose upstream did not answer for the package within the last
   * minute, by name: the page shows what Forge had cached of them. A refresh
   * that failed so still answers with the page. Absent when none failed.
   */
  upstream_failed?: string[]
}

/**
 * Whether a repository of `kind` shows what Forge has cached of an upstream
 * (a proxy, or a group, through its proxies): its package page can be
 * refreshed from the upstream.
 */
export function showsCache(kind: string | undefined): boolean {
  return kind === 'proxy' || kind === 'group'
}

/** Search parameters for the browse list (mirrors `BrowseQuery`). */
export interface SearchParams {
  /** Free-text query (matches package id substrings). Empty matches all. */
  q?: string
  /** Optional exact repository-name filter. */
  repo?: string
  /** Include prerelease versions in the latest-version computation. */
  prerelease?: boolean
  /** Pagination offset. */
  skip?: number
  /** Page size (backend clamps to [1, 100]; 0 / unset => 20). */
  take?: number
}

/**
 * Query-key factory for the package resource. Arrays from a single factory so
 * invalidation and `keepPreviousData` pagination share stable, structured keys.
 */
export const pkgKeys = {
  all: () => ['packages'] as const,
  repos: () => ['packages', 'repos'] as const,
  search: (params: SearchParams) =>
    ['packages', 'search', normalizeSearchKey(params)] as const,
  detail: (repo: string, id: string) =>
    ['packages', 'detail', repo, id] as const,
  files: (repo: string, q: string, skip: number) =>
    ['packages', 'files', repo, q, skip] as const,
}

/** Stable, serializable key fragment for a search (defaults applied). */
function normalizeSearchKey(params: SearchParams) {
  return {
    q: params.q ?? '',
    repo: params.repo ?? null,
    prerelease: params.prerelease ?? false,
    skip: params.skip ?? 0,
    take: params.take ?? 0,
  }
}

/** Fetch the repositories the signed-in user may browse (sorted by name). */
export function fetchBrowseRepos(signal?: AbortSignal): Promise<BrowseRepo[]> {
  return httpClient.get<BrowseRepo[]>('/browse/repos', { signal })
}

/**
 * Shared TanStack Query options for the browsable repositories. Reused by the
 * `useBrowseRepos` hook and the repository screen's loader (which needs a
 * repository's format before it renders), so both read one cache entry.
 */
export const browseReposQueryOptions = queryOptions<BrowseRepo[], ApiError>({
  queryKey: pkgKeys.repos(),
  queryFn: ({ signal }) => fetchBrowseRepos(signal),
})

/** Fetch a page of cross-repository search hits. */
export function fetchPackages(
  params: SearchParams,
  signal?: AbortSignal,
): Promise<BrowseResult> {
  return httpClient.get<BrowseResult>('/browse/packages', {
    query: {
      q: params.q || undefined,
      repo: params.repo || undefined,
      prerelease: params.prerelease || undefined,
      skip: params.skip || undefined,
      take: params.take || undefined,
    },
    signal,
  })
}

/** One upstream file an apt proxy keeps (`GET /browse/cached-files` item). */
export interface CachedPackageFile {
  path: string
  size: number
  /** When Forge first fetched it. */
  cached_at: string
  last_downloaded_at: string | null
}

/** `GET /browse/cached-files` response (paginated). */
export interface CachedPackageFiles {
  total: number
  items: CachedPackageFile[]
  /** The user may read only some of the packages, so no file is listed. */
  restricted?: boolean
}

/**
 * The files a proxy keeps of an upstream whose packages the package search
 * does not know: an apt proxy's `.deb` files.
 */
export function fetchCachedPackageFiles(
  params: { repo: string; q: string; suffix: string; skip: number; take: number },
  signal?: AbortSignal,
): Promise<CachedPackageFiles> {
  return httpClient.get<CachedPackageFiles>('/browse/cached-files', {
    query: {
      repo: params.repo,
      q: params.q || undefined,
      suffix: params.suffix,
      skip: params.skip || undefined,
      take: params.take,
    },
    signal,
  })
}

/** Fetch package detail (versions + dependency groups) for one package. */
export function fetchPackageDetail(
  repo: string,
  id: string,
  signal?: AbortSignal,
): Promise<PackageDetail> {
  return httpClient.get<PackageDetail>(
    `/browse/packages/${encodeURIComponent(repo)}/${encodeURIComponent(id)}`,
    { signal },
  )
}

/**
 * **Refresh from upstream**: ask the upstream for the package now (a group:
 * its proxies' upstreams), as a client's install does, and get the refreshed
 * detail. Any reader may. A 404 means the upstream does not have it either.
 */
export function refreshPackage(repo: string, id: string): Promise<PackageDetail> {
  return httpClient.post<PackageDetail>(
    `/browse/packages/${encodeURIComponent(repo)}/${encodeURIComponent(id)}/refresh`,
  )
}

/** Hard-delete a hosted package version (admin only). */
export function deletePackageVersion(
  repo: string,
  id: string,
  version: string,
): Promise<void> {
  return httpClient.delete<void>(
    `/admin/repositories/${encodeURIComponent(repo)}/packages/${encodeURIComponent(id)}/${encodeURIComponent(version)}`,
  )
}
