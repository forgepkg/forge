import type { ReactNode } from 'react'
import { Link } from '@tanstack/react-router'

import type { ImageItem, ImagesResult } from '~/api/images'
import { isRepositoryOffline, type BrowseRepo } from '~/api/packages'
import { formatDateTime } from '~/lib/oci'
import { useImageSearch } from '~/queries/useImageSearch'
import { EmptyState } from '~/components/EmptyState'
import { ErrorState, RepositoryOfflineState } from '~/components/ErrorState'
import { PastLastPage } from '~/components/PastLastPage'
import {
  Icon,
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

interface ImageListProps {
  info: BrowseRepo
  q: string
  skip: number
  onSkipChange: (next: number) => void
  /** Opens the connection commands: the way to the first image. */
  connect: ReactNode
  toolbar: ReactNode
}

/** A docker repository's images (`useImageSearch`), a page at a time. */
export function ImageList(props: ImageListProps) {
  const { info, q, skip, toolbar } = props
  const search = useImageSearch({ repo: info.name, q, skip, take: PAGE_SIZE })
  return (
    <Panel
      title={info.kind === 'proxy' ? 'Cached images' : 'Images'}
      count={search.data ? search.data.total : undefined}
      flush
    >
      <Toolbar>{toolbar}</Toolbar>
      {search.isError ? (
        isRepositoryOffline(search.error) ? (
          <RepositoryOfflineState onRetry={() => void search.refetch()} />
        ) : (
          <ErrorState
            title="Could not load images"
            message={search.error.message}
            onRetry={() => void search.refetch()}
          />
        )
      ) : search.data ? (
        <Results {...props} result={search.data} />
      ) : (
        <Skeleton variant="table" label="Loading images…" />
      )}
    </Panel>
  )
}

function Results({
  info,
  q,
  skip,
  onSkipChange,
  connect,
  result: { total, items },
}: ImageListProps & { result: ImagesResult }) {
  if (items.length === 0 && total > 0 && skip > 0) {
    return <PastLastPage noun="images" total={total} />
  }

  if (items.length === 0 && q !== '') {
    return (
      <EmptyState title="No images found" icon="Layers" bordered={false}>
        {info.kind === 'hosted'
          ? `No image has “${q}” in its name.`
          : `No cached image has “${q}” in its name. Pulling an image through this repository caches it.`}
      </EmptyState>
    )
  }

  if (items.length === 0) return <NothingYet info={info} connect={connect} />

  // A proxy's images carry their cache time, not a push (#248). A group's
  // merge its members' and name none of them, so its column says both (#562).
  const time =
    info.kind === 'proxy'
      ? {
          label: 'Last cached',
          hint: 'When Forge last cached a manifest of the image from the upstream',
        }
      : info.kind === 'group'
        ? {
            label: 'Last pushed / cached',
            hint: 'When a manifest of the image was last pushed to a hosted member, or cached from the upstream by a proxy member',
          }
        : { label: 'Last pushed', hint: undefined }

  return (
    <>
      <Table caption="Images" stack>
        <TableHead>
          <TableHeader>Image</TableHeader>
          <TableHeader align="right" width="90px">
            Tags
          </TableHeader>
          <TableHeader align="right" width="110px">
            Manifests
          </TableHeader>
          <TableHeader width="180px" hint={time.hint}>
            {time.label}
          </TableHeader>
        </TableHead>
        <TableBody>
          {items.map((item) => (
            <ImageRow key={item.image} repo={info.name} item={item} time={time.label} />
          ))}
        </TableBody>
      </Table>
      <Paginator skip={skip} take={PAGE_SIZE} total={total} onSkipChange={onSkipChange} />
    </>
  )
}

function ImageRow({ repo, item, time }: { repo: string; item: ImageItem; time: string }) {
  return (
    <TableRow>
      <TableCell lead>
        <Link
          to="/images/$repo/$"
          params={{ repo, _splat: item.image }}
          className="fg-link-strong"
        >
          <Icon name="Layers" size={16} />
          <span className="break-all">{item.image}</span>
        </Link>
      </TableCell>
      <TableCell align="right" label="Tags">
        {item.tag_count}
      </TableCell>
      <TableCell align="right" label="Manifests">
        {item.manifest_count}
      </TableCell>
      <TableCell nowrap label={time}>
        <span title={item.last_pushed_at}>{formatDateTime(item.last_pushed_at)}</span>
      </TableCell>
    </TableRow>
  )
}

/** A docker repository without images: why, by its kind, and what to do. */
function NothingYet({ info, connect }: { info: BrowseRepo; connect: ReactNode }) {
  if (info.kind === 'proxy') {
    return (
      <EmptyState title="Nothing cached yet" icon="Layers" bordered={false} action={connect}>
        {info.online
          ? 'This proxy fetches an image from its upstream when a client first pulls it, and lists it here from then on.'
          : 'This proxy is offline and has cached nothing, so it has nothing to serve.'}
      </EmptyState>
    )
  }
  if (info.kind === 'group' && info.members?.length === 0) {
    return (
      <EmptyState title="No members" icon="Repository" bordered={false}>
        This group has no member you may read, so it has nothing to show you. An administrator
        can add members, or grant you access to them.
      </EmptyState>
    )
  }
  return (
    <EmptyState title="No images yet" icon="Layers" bordered={false} action={connect}>
      {info.kind === 'group'
        ? 'None of its members holds an image. A proxy member lists one once a client has pulled it.'
        : 'Nothing has been pushed to this repository.'}
    </EmptyState>
  )
}
