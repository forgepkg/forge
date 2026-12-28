import type { ReactNode } from 'react'
import { Link } from '@tanstack/react-router'

import {
  isRepositoryOffline,
  type BrowseItem,
  type BrowseRepo,
  type BrowseResult,
} from '~/api/packages'
import { formatAge } from '~/lib/age'
import { formatDateTime } from '~/lib/oci'
import { canLookUp } from '~/lib/repositories'
import { usePackageSearch } from '~/queries/usePackageSearch'
import { EmptyState } from '~/components/EmptyState'
import { ErrorState, RepositoryOfflineState } from '~/components/ErrorState'
import { PastLastPage } from '~/components/PastLastPage'
import { UpstreamLookup } from '~/components/UpstreamLookup'
import {
  Button,
  CellStack,
  Icon,
  Notice,
  Paginator,
  Panel,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Toolbar,
  Version,
} from '~/components/ui'

const PAGE_SIZE = 20

interface PackageListProps {
  repo: string
  /** The repository; unknown when there is none of this name for the user. */
  info: BrowseRepo | undefined
  /** The repositories the user may read (a group's members are among them). */
  repos: BrowseRepo[]
  q: string
  prerelease: boolean
  skip: number
  onSkipChange: (next: number) => void
  onShowPrereleases: () => void
  /** Opens the connection commands: the way to the first package. */
  connect: ReactNode
  toolbar: ReactNode
}

/**
 * The packages of a repository, a page at a time. What the rows say depends
 * on the kind: a proxy's how much of a package is cached and how old that is,
 * a group's which member it comes from. Every empty result says why it is
 * empty and what to do next.
 */
export function PackageList(props: PackageListProps) {
  const { repo, info, q, prerelease, skip, toolbar } = props
  const search = usePackageSearch({ q, repo, prerelease, skip, take: PAGE_SIZE })
  const proxy = info?.kind === 'proxy'
  const answered = search.data?.upstream_answered_at
  return (
    <Panel
      title={proxy ? 'Cached packages' : 'Packages'}
      count={search.data ? search.data.total : undefined}
      description={
        answered && (
          <span title={formatDateTime(answered)}>
            The upstream last answered {formatAge(answered)}.
          </span>
        )
      }
      flush
    >
      <Toolbar>{toolbar}</Toolbar>
      {search.isError ? (
        <SearchFailed
          status={search.error.status}
          offline={isRepositoryOffline(search.error)}
          message={search.error.message}
          onRetry={() => void search.refetch()}
        />
      ) : search.data ? (
        <Results {...props} result={search.data} onRetry={() => void search.refetch()} />
      ) : (
        // First load (no previous page kept): the shape of the table.
        <Skeleton variant="table" label="Loading packages…" />
      )}
    </Panel>
  )
}

function SearchFailed({
  status,
  offline,
  message,
  onRetry,
}: {
  status: number
  offline: boolean
  message: string
  onRetry: () => void
}) {
  if (offline) return <RepositoryOfflineState onRetry={onRetry} />
  if (status === 404 || status === 403) {
    return (
      <EmptyState title="Repository not found" icon="Repository" bordered={false}>
        There is no repository of this name, or this account may not read it.
      </EmptyState>
    )
  }
  return <ErrorState title="Could not load packages" message={message} onRetry={onRetry} />
}

function Results({
  repo,
  info,
  repos,
  q,
  prerelease,
  skip,
  onSkipChange,
  onShowPrereleases,
  connect,
  result,
  onRetry,
}: PackageListProps & { result: BrowseResult; onRetry: () => void }) {
  const { total, items } = result
  const failed = result.failed ?? []
  const hidden = usePrereleaseOnly({ repo, info, q, prerelease, skip, total })
  const name = q.trim()
  const lookUp =
    info !== undefined &&
    name !== '' &&
    !/\s/.test(name) &&
    canLookUp(info, repos) &&
    !items.some((item) => item.id === name.toLowerCase())

  if (items.length === 0 && total > 0 && skip > 0) {
    return <PastLastPage noun="packages" total={total} />
  }

  const missing = failed.length > 0 && <MembersFailed members={failed} onRetry={onRetry} />
  const prereleases = hidden > 0 && (
    <p className="fg-list-note">
      {hidden} {items.length > 0 ? 'more ' : ''}
      {hidden === 1 ? 'package has' : 'packages have'} only prerelease versions.
      <Button size="sm" onClick={onShowPrereleases}>
        Include prereleases
      </Button>
    </p>
  )

  if (items.length === 0) {
    return (
      <>
        {missing}
        {name !== '' ? (
          <NothingFound info={info} name={name}>
            {lookUp && <UpstreamLookup key={`${repo}/${name}`} repo={repo} name={name} />}
          </NothingFound>
        ) : (
          // A member that failed, or prereleases left out, explain an empty
          // list; the repository is not known to be empty.
          !missing && !prereleases && <NothingYet info={info} connect={connect} />
        )}
        {prereleases}
      </>
    )
  }

  const kind = info?.kind
  return (
    <>
      {missing}
      <Table caption="Packages" stack>
        <TableHead>
          <TableHeader>Package</TableHeader>
          <TableHeader width="150px">Latest version</TableHeader>
          <TableHeader
            width="150px"
            hint={
              kind === 'hosted'
                ? undefined
                : 'The versions Forge knows, and how many of them it has downloaded'
            }
          >
            Versions
          </TableHeader>
          {kind === 'group' && (
            <TableHeader width="180px" hint="The first member that serves the package">
              From
            </TableHeader>
          )}
          {kind === 'proxy' ? (
            <TableHeader width="130px" hint="When the upstream last listed the package’s versions">
              Refreshed
            </TableHeader>
          ) : kind === 'group' ? (
            <TableHeader
              width="130px"
              hint="When the package was last published to a hosted member, or its versions listed by a proxy member’s upstream"
            >
              Updated
            </TableHeader>
          ) : (
            <TableHeader width="130px">Last published</TableHeader>
          )}
        </TableHead>
        <TableBody>
          {items.map((item) => (
            <PackageRow key={`${item.repo}/${item.id}`} item={item} group={kind === 'group'} />
          ))}
        </TableBody>
      </Table>
      <Paginator skip={skip} take={PAGE_SIZE} total={total} onSkipChange={onSkipChange} />
      {prereleases}
      {lookUp && (
        <p className="fg-list-note">
          Not the one you want? Only cached packages are searched.
          <UpstreamLookup key={`${repo}/${name}`} repo={repo} name={name} />
        </p>
      )}
    </>
  )
}

function PackageRow({ item, group }: { item: BrowseItem; group: boolean }) {
  // A group's row is its member's.
  const cached = (item.source_kind ?? item.repo_kind) === 'proxy'
  const at = cached ? item.cached_at : item.stored_at
  return (
    <TableRow>
      <TableCell lead>
        <CellStack
          sub={
            item.description && <span className="line-clamp-1">{item.description}</span>
          }
        >
          <Link
            to="/packages/$repo/$id"
            params={{ repo: item.repo, id: item.id }}
            className="fg-link-strong"
          >
            <Icon name="Package" size={16} />
            <span className="break-all">{item.original_id}</span>
          </Link>
        </CellStack>
      </TableCell>
      <TableCell label="Latest">
        <Version value={item.latest_version} listed={item.listed} />
      </TableCell>
      <TableCell label="Versions" nowrap>
        {cached ? `${item.versions} · ${item.stored_versions} cached` : item.versions}
      </TableCell>
      {group && (
        <TableCell label="From">
          {item.source && (
            <Link to="/repos/$repo" params={{ repo: item.source }} className="fg-link">
              {item.source}
            </Link>
          )}
        </TableCell>
      )}
      <TableCell label={cached ? 'Refreshed' : 'Published'} nowrap>
        {at ? <span title={formatDateTime(at)}>{formatAge(at)}</span> : '—'}
      </TableCell>
    </TableRow>
  )
}

/** A group's members whose search failed: their packages may be missing. */
function MembersFailed({ members, onRetry }: { members: string[]; onRetry: () => void }) {
  const one = members.length === 1
  return (
    <Notice
      tone="warn"
      title={`${members.join(', ')} could not be searched`}
      action={
        <Button size="sm" icon="Refresh" onClick={onRetry}>
          Retry
        </Button>
      }
    >
      {one ? 'This member is' : 'These members are'} offline or failed to answer. Packages only{' '}
      {one ? 'it has' : 'they have'} are missing here.
    </Notice>
  )
}

/** A search without a hit, and what it did not search. */
function NothingFound({
  info,
  name,
  children,
}: {
  info: BrowseRepo | undefined
  name: string
  children: ReactNode
}) {
  return (
    <EmptyState title="No packages found" bordered={false} action={children}>
      {info?.kind === 'proxy'
        ? `No cached package has “${name}” in its name. The upstream may have it.`
        : info?.kind === 'group'
          ? `No member holds a package with “${name}” in its name. Proxy members search only what they have cached.`
          : `No package has “${name}” in its name.`}
    </EmptyState>
  )
}

/** A repository without packages: why, by its kind, and the way to the first. */
function NothingYet({ info, connect }: { info: BrowseRepo | undefined; connect: ReactNode }) {
  if (info?.kind === 'proxy') {
    return (
      <EmptyState title="Nothing cached yet" bordered={false} action={connect}>
        {info.online
          ? 'This proxy fetches a package from its upstream when a client first asks for it, and lists it here from then on. Point a client at it, or search for a package by its name.'
          : 'This proxy is offline and has cached nothing, so it has nothing to serve.'}
      </EmptyState>
    )
  }
  if (info?.kind === 'group' && info.members?.length === 0) {
    return (
      <EmptyState title="No members" icon="Repository" bordered={false}>
        This group has no member you may read, so it has nothing to show you. An administrator
        can add members, or grant you access to them.
      </EmptyState>
    )
  }
  if (info?.kind === 'group') {
    return (
      <EmptyState title="No packages yet" bordered={false} action={connect}>
        None of its members holds a package. A proxy member lists one once a client has fetched
        it.
      </EmptyState>
    )
  }
  return (
    <EmptyState title="No packages yet" bordered={false} action={connect}>
      Nothing has been published to this repository.
    </EmptyState>
  )
}

/**
 * How many packages the list leaves out for having prerelease versions alone.
 * Asked with the first page only, and not of a format without prereleases.
 */
function usePrereleaseOnly({
  repo,
  info,
  q,
  prerelease,
  skip,
  total,
}: {
  repo: string
  info: BrowseRepo | undefined
  q: string
  prerelease: boolean
  skip: number
  total: number
}): number {
  const all = usePackageSearch(
    { q, repo, prerelease: true, take: 1 },
    info !== undefined && info.format !== 'apt' && !prerelease && skip === 0,
  )
  if (!all.data || all.isPlaceholderData || prerelease || skip > 0) return 0
  return Math.max(0, all.data.total - total)
}
