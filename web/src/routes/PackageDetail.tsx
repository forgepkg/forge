import { useState } from 'react'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'

import { ApiError } from '~/lib/httpClient'
import {
  delaySourceLabel,
  isRepositoryOffline,
  showsCache,
  type AppliedDelay,
  type DetailVersion,
  type PackageDetail,
} from '~/api/packages'
import { formatAge } from '~/lib/age'
import { formatDateTime } from '~/lib/oci'
import { useBrowseRepos } from '~/queries/useBrowseRepos'
import {
  useDeletePackageVersion,
  usePackageDetail,
  useRefreshPackage,
} from '~/queries/usePackageDetail'
import { useMe } from '~/queries/useMe'
import { useReleaseFromDelay } from '~/queries/useRepositories'
import { VersionTable } from '~/components/VersionTable'
import { formatDelay } from '~/components/DelayBadge'
import { DependencyGroups } from '~/components/DependencyGroups'
import { ErrorState, RepositoryOfflineState } from '~/components/ErrorState'
import { EmptyState } from '~/components/EmptyState'
import {
  Button,
  Code,
  CodeBlock,
  Columns,
  CommandSnippet,
  Dialog,
  FactList,
  Notice,
  Page,
  PageHeader,
  Panel,
  Skeleton,
  TextareaField,
  formatIcon,
  useToast,
} from '~/components/ui'

/** The version the page shows the install commands and dependencies of. */
interface PackageDetailSearch {
  version?: string
}

export const Route = createFileRoute('/_app/packages/$repo/$id')({
  validateSearch: (search: Record<string, unknown>): PackageDetailSearch => ({
    version:
      typeof search.version === 'string' && search.version !== '' ? search.version : undefined,
  }),
  component: PackageDetailRoute,
})

function PackageDetailRoute() {
  const { repo, id } = Route.useParams()
  return <PackageDetailPage key={JSON.stringify([repo, id])} />
}

/**
 * Package-detail view: versions with per-version metadata + delay/retention
 * badges, and for the one selected (`?version=`, else the latest) its install
 * commands and dependency groups; the package's tags (npm's
 * dist-tags), deprecations and README when its format has them. Loading /
 * empty / not-found / repository-offline / error states are all handled.
 * Reachable by any reader.
 *
 * A proxy's or group's page is what Forge has cached: it says how old that
 * is, follows a refresh the server runs in the background, and offers
 * **Refresh from upstream**, also for a package not cached yet.
 */
function PackageDetailPage() {
  const { repo, id } = Route.useParams()
  const { version: asked } = Route.useSearch()
  const navigate = useNavigate()
  const me = useMe()
  const detail = usePackageDetail(repo, id)
  const del = useDeletePackageVersion(repo, id)
  const [pendingDelete, setPendingDelete] = useState<DetailVersion | null>(null)
  const release = useReleaseFromDelay(repo)
  const [pendingRelease, setPendingRelease] = useState<DetailVersion | null>(null)
  const [reason, setReason] = useState('')
  const toast = useToast()
  const refresh = useRefreshPackage(repo, id)
  // The repository's format and kind, from the (cached) repository list.
  const repos = useBrowseRepos()
  const repoInfo = Array.isArray(repos.data)
    ? repos.data.find((r) => r.name === repo)
    : undefined
  const format = repoInfo?.format
  // Refreshing asks an upstream: an offline proxy asks none.
  const refreshable =
    showsCache(detail.data?.repo_kind ?? repoInfo?.kind) && repoInfo?.online !== false
  const askRefresh = () =>
    refresh.mutate(undefined, {
      onSuccess: (refreshed) => {
        // Answered from the cache, as the upstream did not: the page says so.
        if (refreshed.upstream_failed) return
        toast({ tone: 'ok', title: `Refreshed ${refreshed.original_id} from the upstream` })
      },
    })
  const crumbs = [
    { label: 'Repositories', to: '/' },
    { label: repo, to: '/repos/$repo', params: { repo } },
  ]

  if (detail.isLoading) {
    return (
      <Page>
        <PageHeader title={id} crumbs={[...crumbs, { label: id }]} />
        <Skeleton variant="table" label="Loading package…" />
      </Page>
    )
  }

  if (detail.isError) {
    // A 404 means the package (or repo) is not visible / does not exist; render
    // it as a not-found empty state rather than a scary error panel.
    const notFound =
      detail.error instanceof ApiError && detail.error.status === 404
    return (
      <Page>
        <PageHeader title={id} crumbs={[...crumbs, { label: id }]} />
        {notFound && refreshable ? (
          <NotCached
            repo={repo}
            id={id}
            group={repoInfo?.kind === 'group'}
            onRefresh={askRefresh}
            pending={refresh.isPending}
            error={refresh.error}
          />
        ) : notFound ? (
          <EmptyState title="Package not found">
            No readable package <Code>{id}</Code> in repository <Code>{repo}</Code>.
          </EmptyState>
        ) : isRepositoryOffline(detail.error) ? (
          <RepositoryOfflineState onRetry={() => void detail.refetch()} />
        ) : (
          <ErrorState
            title="Could not load package"
            message={detail.error?.message}
            onRetry={() => void detail.refetch()}
          />
        )}
      </Page>
    )
  }

  const pkg = detail.data
  if (!pkg) return null
  const npm = format === 'npm'
  const tags = pkg.tags ?? {}
  const latest = tags.latest
  const selected =
    pkg.versions.find((v) => v.version === asked || v.version_original === asked) ??
    defaultVersion(pkg.versions, latest)
  const dependencies = selected && pkg.dependency_groups_by_version[selected.version]

  return (
    <Page>
      <PageHeader
        title={pkg.original_id}
        icon={formatIcon(format ?? 'nuget')}
        crumbs={[
          { label: 'Repositories', to: '/' },
          { label: pkg.repo, to: '/repos/$repo', params: { repo: pkg.repo } },
          { label: pkg.original_id },
        ]}
        kind={pkg.repo_kind}
        format={format}
        meta={[
          pkg.versions.length === 1 ? '1 version' : `${pkg.versions.length} versions`,
          ...(latest ? [`latest ${latest}`] : []),
          cacheAge(pkg),
        ]}
        actions={
          refreshable && (
            <Button
              size="sm"
              icon="Refresh"
              disabled={refresh.isPending}
              onClick={askRefresh}
              title="Ask the upstream for this package now, as a client's install does"
            >
              {refresh.isPending ? 'Refreshing…' : 'Refresh from upstream'}
            </Button>
          )
        }
      />
      {refresh.isError && (
        <ErrorState
          title="Could not refresh from the upstream"
          message={refresh.error.body || refresh.error.message}
        />
      )}
      {pkg.upstream_failed && (
        <UpstreamFailed proxies={pkg.upstream_failed} kind={pkg.repo_kind} />
      )}
      <Columns
        aside={
          <>
            {selected && format && (
              <InstallPanel
                format={format}
                repo={pkg.repo}
                id={pkg.original_id}
                version={selected.version_original}
              />
            )}
            <Panel title="Details">
              <FactList
                items={[
                  { term: npm ? 'Package' : 'Package id', value: pkg.original_id, mono: true },
                  { term: 'Repository', value: pkg.repo, mono: true },
                  { term: 'Kind', value: pkg.repo_kind },
                  { term: 'Versions', value: pkg.versions.length },
                  ...(pkg.package_delay
                    ? [{ term: 'Package delay', value: describeDelay(pkg.package_delay) }]
                    : []),
                  ...(pkg.description ? [{ term: 'Description', value: pkg.description }] : []),
                ]}
              />
            </Panel>
            {Object.keys(tags).length > 0 && (
              <Panel
                title={npm ? 'Dist-tags' : 'Tags'}
                description={
                  npm ? (
                    <>
                      What <Code>npm install {pkg.original_id}@&lt;tag&gt;</Code> installs;{' '}
                      <Code>latest</Code> is the default.
                    </>
                  ) : undefined
                }
              >
                <FactList
                  items={Object.entries(tags).map(([tag, version]) => ({
                    term: tag,
                    value: version,
                    mono: true,
                  }))}
                />
              </Panel>
            )}
          </>
        }
        asideLabel="Install and details"
      >
        <Panel
          title="Versions"
          count={pkg.versions.length}
          flush
          description={
            npm
              ? 'Newest first. Pick one for its install command and dependencies. A deprecated version still installs, with a warning.'
              : 'Newest first. Pick one for its install command and dependencies. An unlisted version still restores, but searches and floating ranges skip it.'
          }
        >
          {pkg.versions.length === 0 ? (
            <EmptyState title="No visible versions" bordered={false} />
          ) : (
            <VersionTable
              versions={pkg.versions}
              repoKind={pkg.repo_kind}
              selected={selected?.version ?? ''}
              onSelect={(version) =>
                void navigate({
                  to: '/packages/$repo/$id',
                  params: { repo, id },
                  search: { version },
                  replace: true,
                  resetScroll: false,
                })
              }
              caption={`Versions of ${pkg.original_id}`}
              onDelete={
                me.data?.is_admin && pkg.repo_kind === 'hosted' && format !== 'docker'
                  ? (version) => {
                      del.reset()
                      setPendingDelete(version)
                    }
                  : undefined
              }
              deletePending={del.isPending}
              onRelease={
                me.data?.is_admin && pkg.repo_kind === 'proxy' && pkg.package_delay
                  ? (version) => {
                      release.reset()
                      setReason('')
                      setPendingRelease(version)
                    }
                  : undefined
              }
              releasePending={release.isPending}
              delay={pkg.package_delay}
              distTags={pkg.tags}
              deprecated={pkg.deprecated}
            />
          )}
        </Panel>

        {(npm || pkg.readme) && (
          <Panel title="README" description={latest ? `Of version ${latest}, as published.` : undefined}>
            {pkg.readme ? (
              <pre className="fg-readme" aria-label={`README of ${pkg.original_id}`}>
                {pkg.readme}
              </pre>
            ) : (
              <EmptyState title="No README" icon="File" bordered={false}>
                {showsCache(pkg.repo_kind)
                  ? 'Forge has cached no README of the latest version.'
                  : 'The latest version was published without one.'}
              </EmptyState>
            )}
          </Panel>
        )}

        {selected && (
          <Panel
            title="Dependencies"
            flush
            description={
              <>
                Of <Code>{selected.version_original}</Code>, as{' '}
                {npm ? 'its package.json declares them.' : 'declared in the package.'}
              </>
            }
          >
            {dependencies === undefined ? (
              <EmptyState title="Dependencies unknown" icon="Layers" bordered={false}>
                {selected.delay_status === 'delayed_until'
                  ? 'Forge reads a version’s metadata once its package delay is over.'
                  : 'Forge has not cached the metadata of this version.'}
              </EmptyState>
            ) : dependencies.length === 0 ? (
              <EmptyState title="No dependencies" icon="Layers" bordered={false} />
            ) : (
              <DependencyGroups
                repo={pkg.repo}
                groups={dependencies}
                caption={`Dependencies of ${pkg.original_id} ${selected.version_original}`}
                npm={npm}
              />
            )}
          </Panel>
        )}
      </Columns>
      <Dialog
        open={pendingDelete !== null}
        onClose={() => {
          if (!del.isPending) setPendingDelete(null)
        }}
        title={`Delete ${pkg.original_id} ${pendingDelete?.version_original ?? ''}?`}
        description={
          <>
            Permanently delete version <Code>{pendingDelete?.version_original}</Code> of{' '}
            <Code>{pkg.original_id}</Code> from repository <Code>{pkg.repo}</Code>.
            This cannot be undone. Clients that already downloaded this version keep their copy.
          </>
        }
        icon="Trash"
        tone="danger"
        confirmLabel={del.isPending ? 'Deleting…' : 'Delete version'}
        confirmVariant="danger-solid"
        confirmDisabled={del.isPending}
        onConfirm={() => pendingDelete && del.mutate(pendingDelete.version_original, {
          onSuccess: async () => {
            setPendingDelete(null)
            const remaining = await detail.refetch({ cancelRefetch: false })
            if (
              remaining.data?.versions.length === 0 ||
              (remaining.error instanceof ApiError && remaining.error.status === 404)
            ) {
              void navigate({ to: '/repos/$repo', params: { repo } })
            }
          },
        })}
      >
        {del.isError && (
          <ErrorState title="Could not delete version" message={del.error.body || del.error.message} />
        )}
      </Dialog>
      <Dialog
        open={pendingRelease !== null}
        onClose={() => {
          if (!release.isPending) setPendingRelease(null)
        }}
        title={`Release ${pkg.original_id} ${pendingRelease?.version_original ?? ''} now?`}
        description={
          <>
            Serve version <Code>{pendingRelease?.version_original}</Code> of{' '}
            <Code>{pkg.original_id}</Code> from <Code>{pkg.repo}</Code> now, before its
            package delay is over. The package&apos;s other versions keep their delay. The
            release and its reason are recorded in the audit log.
          </>
        }
        icon="Clock"
        confirmLabel={release.isPending ? 'Releasing…' : 'Release now'}
        confirmDisabled={release.isPending || reason.trim() === ''}
        onConfirm={() =>
          pendingRelease &&
          release.mutate(
            { id: pkg.id, version: pendingRelease.version, reason: reason.trim() },
            {
              onSuccess: (released) => {
                setPendingRelease(null)
                toast({ tone: 'ok', title: `Released ${pkg.original_id} ${released.version}` })
                void detail.refetch()
              },
            },
          )
        }
      >
        <TextareaField
          label="Reason"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          rows={3}
          maxLength={1000}
          placeholder="e.g. CVE-2026-1234: the fix must ship today"
          description="Why this version cannot wait. Required."
        />
        {release.isError && (
          <ErrorState
            title="Could not release the version"
            message={release.error.body || release.error.message}
          />
        )}
      </Dialog>
    </Page>
  )
}

/**
 * How old a proxy's or group's page is ("Cached 3 h ago", the time itself
 * on hover), and whether a refresh runs in the background; nothing for a
 * hosted repository.
 */
function cacheAge(pkg: PackageDetail) {
  const age = pkg.cached_at ? formatAge(pkg.cached_at) : null
  if (!age && !pkg.refreshing) return null
  return (
    <span
      title={pkg.cached_at ? `Listed by the upstream ${formatDateTime(pkg.cached_at)}` : undefined}
    >
      {age && `Cached ${age}`}
      {age && pkg.refreshing && ' · '}
      {pkg.refreshing && 'refreshing from the upstream…'}
    </span>
  )
}

/**
 * The upstream of `proxies` did not answer for the package (`upstream_failed`):
 * the page is what Forge had cached before.
 */
function UpstreamFailed({ proxies, kind }: { proxies: string[]; kind: string }) {
  return (
    <Notice
      tone="warn"
      title={
        kind === 'group'
          ? `The upstream of ${proxies.join(', ')} did not answer`
          : 'The upstream did not answer'
      }
    >
      It is unreachable, or it refused the proxy. The page shows what Forge has cached. Forge
      waits a minute before it asks the upstream again.
    </Notice>
  )
}

/**
 * A proxy's or group's 404: Forge holds nothing of the package there (the
 * page shows only what is cached), with **Refresh from upstream**. A refresh
 * that finds nothing either says so.
 */
function NotCached({
  repo,
  id,
  group,
  onRefresh,
  pending,
  error,
}: {
  repo: string
  id: string
  group: boolean
  onRefresh: () => void
  pending: boolean
  error: ApiError | null
}) {
  return (
    <>
      <EmptyState
        title="Package not cached"
        icon="Package"
        action={
          <Button variant="primary" icon="Refresh" disabled={pending} onClick={onRefresh}>
            {pending ? 'Refreshing…' : 'Refresh from upstream'}
          </Button>
        }
      >
        {group ? (
          <>
            No member of <Code>{repo}</Code> holds <Code>{id}</Code>.
          </>
        ) : (
          <>
            <Code>{repo}</Code> has not cached <Code>{id}</Code>.
          </>
        )}{' '}
        Browsing shows what Forge has cached; a package is cached once a client installs it.
        Refresh asks the upstream for it now.
      </EmptyState>
      {error?.status === 404 ? (
        <EmptyState title="Not found upstream either" icon="Search">
          {group ? "The group's upstreams do not have " : 'The upstream does not have '}
          <Code>{id}</Code>, or this account may not read it.
        </EmptyState>
      ) : (
        error && (
          <ErrorState
            title="Could not refresh from the upstream"
            message={error.body || error.message}
          />
        )
      )}
    </>
  )
}

/** "1 h (repository default)", "none (trusted-vendors)", "14 d (risky.*)". */
function describeDelay(delay: AppliedDelay): string {
  const length = delay.delay_seconds > 0 ? formatDelay(delay.delay_seconds) : 'none'
  return `${length} (${delaySourceLabel(delay.source) ?? 'repository default'})`
}

/**
 * The version the install commands start with: the one npm's `latest`
 * dist-tag names, else the last listed one that can be downloaded, a stable
 * one before a prerelease (as `dotnet add package` without `--version`
 * picks), else the last one. The detail API lists the versions oldest first.
 */
function defaultVersion(versions: DetailVersion[], latest?: string): DetailVersion | undefined {
  const tagged = latest ? versions.find((v) => v.version === latest) : undefined
  if (tagged) return tagged
  const ready = versions.filter((v) => v.listed && v.delay_status !== 'delayed_until')
  const stable = ready.filter((v) => !v.version_original.includes('-'))
  return stable.at(-1) ?? ready.at(-1) ?? versions.at(-1)
}

/**
 * The install commands of the selected version, for the formats Forge knows a
 * client command of (NuGet, npm). The source or registry is added once per
 * machine with the repository's Connect commands.
 */
function InstallPanel({
  format,
  repo,
  id,
  version,
}: {
  format: string
  repo: string
  id: string
  version: string
}) {
  if (format !== 'nuget' && format !== 'npm') return null
  const connect = (
    <Link to="/repos/$repo" params={{ repo }} search={{ view: 'connect' }} className="fg-link">
      Connect
    </Link>
  )
  return (
    <Panel
      title="Install"
      description={
        format === 'npm' ? (
          <>
            Point your client at the {repo} registry once: {connect}.
          </>
        ) : (
          <>
            Add the {repo} source once per machine: {connect}.
          </>
        )
      }
    >
      {format === 'npm' ? (
        npmInstallCommands(id, version).map((snippet) => (
          <CommandSnippet key={snippet.label} {...snippet} />
        ))
      ) : (
        <>
          <CommandSnippet
            label="dotnet CLI"
            command={`dotnet add package ${id} --version ${version}`}
            copyLabel="Copy add-package command"
          />
          <CodeBlock
            title="PackageReference"
            copyLabel="Copy PackageReference"
            code={`<PackageReference\n  Include="${id}"\n  Version="${version}" />`}
            placeholders={[]}
          />
        </>
      )}
    </Panel>
  )
}

/** The commands that add `id` at `version` to a project, per npm client. */
function npmInstallCommands(id: string, version: string) {
  const spec = `${id}@${version}`
  return [
    { label: 'npm', command: `npm install ${spec}`, copyLabel: 'Copy npm command' },
    { label: 'pnpm', command: `pnpm add ${spec}`, copyLabel: 'Copy pnpm command' },
    { label: 'Yarn', command: `yarn add ${spec}`, copyLabel: 'Copy Yarn command' },
    { label: 'Bun', command: `bun add ${spec}`, copyLabel: 'Copy Bun command' },
  ]
}
