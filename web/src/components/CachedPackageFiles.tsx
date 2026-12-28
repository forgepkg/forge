import type { ReactNode } from 'react'

import type { BrowseRepo } from '~/api/packages'
import { formatAge } from '~/lib/age'
import { formatBytes, formatDateTime } from '~/lib/oci'
import { useCachedPackageFiles } from '~/queries/useCachedPackageFiles'
import { EmptyState } from '~/components/EmptyState'
import { ErrorState } from '~/components/ErrorState'
import { PastLastPage } from '~/components/PastLastPage'
import {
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
} from '~/components/ui'

const PAGE_SIZE = 20

/**
 * What an apt proxy has cached: the `.deb` files clients downloaded through
 * it. They have no package pages, as the proxy keeps the upstream's files as
 * they are; each links to its download.
 */
export function CachedPackageFiles({
  info,
  q,
  skip,
  onSkipChange,
  connect,
  toolbar,
}: {
  info: BrowseRepo
  q: string
  skip: number
  onSkipChange: (next: number) => void
  connect: ReactNode
  toolbar: ReactNode
}) {
  const files = useCachedPackageFiles(info.name, q, skip, PAGE_SIZE)
  const { total, items, restricted } = files.data ?? { total: 0, items: [] }
  return (
    <Panel title="Cached packages" count={files.data && !restricted ? total : undefined} flush>
      <Toolbar>{toolbar}</Toolbar>
      {files.isError ? (
        <ErrorState
          title="Could not load the cached packages"
          message={files.error.message}
          onRetry={() => void files.refetch()}
        />
      ) : !files.data ? (
        <Skeleton variant="table" label="Loading packages…" />
      ) : restricted ? (
        <Notice title="Not listed for this account">
          This account may read only some of the packages, so the cached files are not listed.
          The ones it may read still install.
        </Notice>
      ) : items.length === 0 && total > 0 ? (
        <PastLastPage noun="packages" total={total} />
      ) : items.length === 0 && q !== '' ? (
        <EmptyState title="No packages found" bordered={false}>
          No cached package has “{q}” in its file name. apt caches one when a host installs it.
        </EmptyState>
      ) : items.length === 0 ? (
        <EmptyState title="Nothing cached yet" bordered={false} action={connect}>
          This proxy fetches a package from its upstream when a host first installs it, and lists
          it here from then on.
        </EmptyState>
      ) : (
        <>
          <Table caption="Cached packages" stack>
            <TableHead>
              <TableHeader>Package file</TableHeader>
              <TableHeader align="right" width="110px">
                Size
              </TableHeader>
              <TableHeader width="130px" hint="When Forge first fetched it from the upstream">
                Cached
              </TableHeader>
            </TableHead>
            <TableBody>
              {items.map((file) => {
                const slash = file.path.lastIndexOf('/') + 1
                return (
                  <TableRow key={file.path}>
                    <TableCell lead>
                      <CellStack sub={<span className="break-all">{file.path.slice(0, slash)}</span>}>
                        <a
                          href={`/repository/${encodeURIComponent(info.name)}/${file.path
                            .split('/')
                            .map(encodeURIComponent)
                            .join('/')}`}
                          download
                          className="fg-link-strong"
                        >
                          <Icon name="Package" size={16} />
                          <span className="break-all">{file.path.slice(slash)}</span>
                        </a>
                      </CellStack>
                    </TableCell>
                    <TableCell align="right" nowrap label="Size">
                      {formatBytes(file.size)}
                    </TableCell>
                    <TableCell nowrap label="Cached">
                      <span title={formatDateTime(file.cached_at)}>
                        {formatAge(file.cached_at)}
                      </span>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
          <Paginator skip={skip} take={PAGE_SIZE} total={total} onSkipChange={onSkipChange} />
        </>
      )}
    </Panel>
  )
}
