import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'

import type { BrowseRepo } from '~/api/packages'
import { upstreamHost } from '~/lib/repositories'
import { useBrowseRepos } from '~/queries/useBrowseRepos'
import { ErrorState } from '~/components/ErrorState'
import { EmptyState } from '~/components/EmptyState'
import {
  CellStack,
  FormatTag,
  Icon,
  KindBadge,
  Page,
  PageHeader,
  Panel,
  SearchField,
  SegmentedControl,
  Skeleton,
  StatusBadge,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Toolbar,
  formatIcon,
  formatLabel,
} from '~/components/ui'

/** The browse root's URL state: an optional format filter and name search. */
interface BrowseSearch {
  format?: string
  q?: string
}

export const Route = createFileRoute('/_app/')({
  validateSearch: (search: Record<string, unknown>): BrowseSearch => ({
    format:
      typeof search.format === 'string' && search.format.length > 0 ? search.format : undefined,
    q: typeof search.q === 'string' && search.q.length > 0 ? search.q : undefined,
  }),
  component: Browse,
})

/**
 * Browse root: the repositories the signed-in user may read, rendered as the
 * top level of the folder view (repository → packages → versions, or for a
 * docker repository: repository → images → tags). Each row shows the kind and
 * the format, and what is behind it: a proxy's upstream (administrators see
 * it) or a group's members. With repositories of several formats, a filter
 * keeps one format's, and with many, a search keeps those with the text in
 * their name (both in the URL, so shareable). Packages are searched per
 * repository, on the repository screen. An offline repository carries an
 * "offline" badge.
 */
function Browse() {
  const repos = useBrowseRepos()
  const { format, q = '' } = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  const all = repos.data ?? []
  const formats = [...new Set([...all.map((r) => r.format), ...(format ? [format] : [])])].sort()
  const shown = all.filter(
    (r) =>
      (!format || r.format === format) && r.name.toLowerCase().includes(q.trim().toLowerCase()),
  )

  return (
    <Page>
      <PageHeader
        title="Browse"
        description="The repositories you can read. Open one to browse and search its packages, images or files, and to get its connection commands."
      />

      {repos.isError ? (
        <ErrorState
          title="Could not load repositories"
          message={repos.error?.message}
          onRetry={() => void repos.refetch()}
        />
      ) : repos.isLoading ? (
        <Skeleton variant="table" rows={4} columns={4} label="Loading repositories…" />
      ) : all.length === 0 ? (
        <EmptyState title="No repositories" icon="Repository">
          You have no readable repositories yet. Ask an administrator to grant
          you access.
        </EmptyState>
      ) : (
        <Panel title="Repositories" count={shown.length} flush>
          {(formats.length > 1 || all.length > 10) && (
            <Toolbar>
              {(all.length > 10 || q !== '') && (
                <SearchField
                  label="Search repositories"
                  placeholder="Search repositories…"
                  value={q}
                  onChange={(next) =>
                    void navigate({
                      search: (prev) => ({ ...prev, q: next || undefined }),
                      replace: true,
                    })
                  }
                  className="min-w-0 flex-[1_1_220px]"
                />
              )}
              {formats.length > 1 && (
                <SegmentedControl
                  label="Filter by format"
                  value={format ?? ''}
                  onChange={(f) =>
                    void navigate({ search: (prev) => ({ ...prev, format: f || undefined }) })
                  }
                  items={[
                    { id: '', label: 'All', count: all.length },
                    ...formats.map((f) => ({
                      id: f,
                      label: formatLabel(f),
                      count: all.filter((r) => r.format === f).length,
                    })),
                  ]}
                />
              )}
            </Toolbar>
          )}
          {shown.length === 0 ? (
            <EmptyState
              title={format && q === '' ? `No ${formatLabel(format)} repositories` : 'No repositories found'}
              bordered={false}
            >
              {q !== ''
                ? `None of the repositories you may read here has “${q}” in its name.`
                : 'None of the repositories you may read has this format.'}
            </EmptyState>
          ) : (
            <Table caption="Repositories you can read" stack>
              <TableHead>
                <TableHeader>Repository</TableHeader>
                <TableHeader width="260px">Kind</TableHeader>
                <TableHeader width="120px">Format</TableHeader>
                <TableHeader width="140px">Status</TableHeader>
              </TableHead>
              <TableBody>
                {shown.map((repo) => (
                  <TableRow key={repo.name}>
                    <TableCell lead>
                      <CellStack sub={repo.url}>
                        <Link
                          to="/repos/$repo"
                          params={{ repo: repo.name }}
                          className="fg-link-strong"
                        >
                          <Icon name={formatIcon(repo.format)} size={16} />
                          <span>{repo.name}</span>
                        </Link>
                      </CellStack>
                    </TableCell>
                    <TableCell>
                      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <KindBadge kind={repo.kind} />
                        <span className="min-w-0 break-all text-[13px]">{behind(repo)}</span>
                      </span>
                    </TableCell>
                    <TableCell>
                      <FormatTag format={repo.format} />
                    </TableCell>
                    <TableCell>
                      {repo.online === false ? (
                        <StatusBadge
                          tone="neutral"
                          title={
                            repo.kind === 'proxy'
                              ? 'Offline: serves only what Forge has cached'
                              : 'Offline for maintenance'
                          }
                        >
                          offline
                        </StatusBadge>
                      ) : (
                        <StatusBadge tone="ok">online</StatusBadge>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Panel>
      )}
    </Page>
  )
}

/** What is behind a repository, next to its kind; nothing for a hosted one. */
function behind(repo: BrowseRepo): string | null {
  if (repo.kind === 'proxy') return repo.upstream ? `of ${upstreamHost(repo.upstream)}` : null
  if (repo.kind !== 'group' || !repo.members) return null
  return repo.members.length === 0 ? 'no members you may read' : `of ${repo.members.join(', ')}`
}
