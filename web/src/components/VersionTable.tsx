import { useState } from 'react'
import { Link } from '@tanstack/react-router'

import {
  delaySourceLabel,
  showsCache,
  type AppliedDelay,
  type DetailVersion,
} from '~/api/packages'
import {
  Button,
  CellActions,
  Checkbox,
  EmptyState,
  Icon,
  Paginator,
  SearchField,
  StatusBadge,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Toolbar,
  Version,
} from '~/components/ui'
import { DelayBadge } from './DelayBadge'
import { RetentionBadge } from './RetentionBadge'

const PAGE_SIZE = 25

/**
 * Per-version table for the package-detail view, newest first and a page at a
 * time: a proxy's package has every version its upstream lists, thousands for
 * some. A filter finds a version by its text and, where versions may not be
 * cached, keeps the cached ones.
 *
 * Columns: version, published time, size, and the listed / proxy delay /
 * retention badges; through a group, the member a version comes from.
 * Download counts are intentionally absent — the browse API does not expose
 * them (see `src/api/packages.ts`). A version is a button that selects it
 * (`onSelect`): the page's install commands and dependencies are its.
 *
 * `published_at` is when the version reached Forge. On a proxy that is when
 * Forge first downloaded it from the upstream, not when it was published
 * there (and "not cached" for versions not downloaded yet), so the column is
 * labelled "Cached" for a proxy repository, and says both for a group, whose
 * versions come from either.
 *
 * An npm package's versions also show the dist-tags that point at them and
 * whether they are deprecated (the message in the badge's title).
 *
 * On a proxy, the delay badge names the override that decides the package's
 * delay (`delay`), and an administrator gets **Release now** next to a
 * version still inside it (`onRelease`).
 */
export function VersionTable({
  versions,
  repoKind,
  caption,
  selected,
  onSelect,
  onDelete,
  deletePending,
  onRelease,
  releasePending,
  delay,
  distTags,
  deprecated,
}: {
  /** Ascending, as the API lists them. */
  versions: DetailVersion[]
  /** The selected version (`DetailVersion.version`). */
  selected: string
  onSelect: (version: string) => void
  /** The package's repository kind: `hosted` | `proxy` | `group`. */
  repoKind: string
  caption?: string
  onDelete?: (version: DetailVersion) => void
  deletePending?: boolean
  /** Proxy, for administrators: release a delayed version early. */
  onRelease?: (version: DetailVersion) => void
  releasePending?: boolean
  /** Proxy: the package's delay and what decides it. */
  delay?: AppliedDelay
  /** npm: tag → version. */
  distTags?: Record<string, string>
  /** npm: version → deprecation message. */
  deprecated?: Record<string, string>
}) {
  const [filter, setFilter] = useState('')
  const [cachedOnly, setCachedOnly] = useState(false)
  const [skip, setSkip] = useState(0)
  const cache = showsCache(repoKind)
  const group = repoKind === 'group'
  const actions =
    !!onDelete || (!!onRelease && versions.some((v) => v.delay_status === 'delayed_until'))
  const wanted = filter.trim().toLowerCase()
  const shown = versions
    .filter(
      (v) =>
        (wanted === '' ||
          v.version_original.toLowerCase().includes(wanted) ||
          v.version.toLowerCase().includes(wanted)) &&
        (!cachedOnly || isStored(v)),
    )
    .reverse()
  const time =
    repoKind === 'proxy' ? 'Cached' : group ? 'Published / cached' : 'Published'
  const tagsOf = (version: string) =>
    Object.entries(distTags ?? {})
      .filter(([, v]) => v === version)
      .map(([tag]) => tag)
  return (
    <>
      {(versions.length > PAGE_SIZE || (cache && versions.length > 1)) && (
        <Toolbar>
          <SearchField
            label="Filter versions"
            placeholder="Filter versions…"
            value={filter}
            onChange={(next) => {
              setFilter(next)
              setSkip(0)
            }}
            className="min-w-0 flex-[1_1_220px]"
          />
          {cache && (
            <Checkbox
              label="Only versions stored in Forge"
              checked={cachedOnly}
              onChange={(next) => {
                setCachedOnly(next)
                setSkip(0)
              }}
            />
          )}
        </Toolbar>
      )}
      {shown.length === 0 ? (
        <EmptyState title="No versions found" bordered={false}>
          {cachedOnly
            ? 'No version matching this is stored in Forge. It downloads one when a client installs it.'
            : 'No version contains this text.'}
        </EmptyState>
      ) : (
        <Table caption={caption} stack>
          <TableHead>
            <TableHeader>Version</TableHeader>
            {repoKind === 'proxy' ? (
              <TableHeader hint="When Forge first downloaded this version from the upstream">
                Cached
              </TableHeader>
            ) : repoKind === 'group' ? (
              <TableHeader hint="When this version was published to a hosted member, or first downloaded from the upstream by a proxy member">
                Published / cached
              </TableHeader>
            ) : (
              <TableHeader>Published</TableHeader>
            )}
            <TableHeader align="right" width="110px">
              Size
            </TableHeader>
            {group && <TableHeader hint="The first member that serves the version">From</TableHeader>}
            <TableHeader>Status</TableHeader>
            {actions && <TableHeader align="right">Actions</TableHeader>}
          </TableHead>
          <TableBody>
            {shown.slice(skip, skip + PAGE_SIZE).map((v) => (
              <TableRow key={v.version} selected={v.version === selected}>
                <TableCell lead>
                  <button
                    type="button"
                    aria-pressed={v.version === selected}
                    title="Show its install command and dependencies"
                    onClick={() => onSelect(v.version)}
                    className="fg-link-strong cursor-pointer border-0 bg-transparent p-0 text-left font-[inherit]"
                  >
                    <Version value={v.version_original} listed={v.listed} />
                    {v.version === selected && <Icon name="Check" size={14} />}
                  </button>
                </TableCell>
                <TableCell nowrap label={time}>
                  {!isStored(v) && v.delay_status === 'available'
                    ? 'not cached'
                    : formatDate(v.published_at)}
                </TableCell>
                <TableCell align="right" nowrap label="Size">
                  {formatSize(v.size)}
                </TableCell>
                {group && (
                  <TableCell label="From">
                    {v.source && (
                      <Link to="/repos/$repo" params={{ repo: v.source }} className="fg-link">
                        {v.source}
                      </Link>
                    )}
                  </TableCell>
                )}
                <TableCell>
                  <span className="fg-cell-badges">
                    {tagsOf(v.version).map((tag) => (
                      <StatusBadge key={tag} tone="ok" dot={false} title={`dist-tag ${tag}`}>
                        {tag}
                      </StatusBadge>
                    ))}
                    {deprecated?.[v.version] != null && (
                      <StatusBadge tone="warn" title={deprecated[v.version]}>
                        deprecated
                      </StatusBadge>
                    )}
                    {!v.listed && <StatusBadge>unlisted</StatusBadge>}
                    {/* Where no delay applies, every version is available: no news. */}
                    {(v.delay_status !== 'available' || v.delay_released_at || hasDelay(delay)) && (
                      <DelayBadge
                        status={v.delay_status}
                        delayedUntil={v.delayed_until}
                        releasedAt={v.delay_released_at}
                        delay={delay}
                      />
                    )}
                    <RetentionBadge status={v.retention_status} />
                  </span>
                </TableCell>
                {actions && (
                  <TableCell align="right">
                    <CellActions>
                      {onRelease && v.delay_status === 'delayed_until' && (
                        <Button
                          size="sm"
                          variant="secondary"
                          icon="Clock"
                          disabled={releasePending}
                          onClick={() => onRelease(v)}
                          aria-label={`Release ${v.version_original} now`}
                        >
                          Release now
                        </Button>
                      )}
                      {onDelete && (
                        <Button
                          size="sm"
                          variant="danger"
                          disabled={deletePending}
                          onClick={() => onDelete(v)}
                        >
                          Delete
                        </Button>
                      )}
                    </CellActions>
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {shown.length > PAGE_SIZE && (
        <Paginator skip={skip} take={PAGE_SIZE} total={shown.length} onSkipChange={setSkip} />
      )}
    </>
  )
}

/** Whether Forge holds the version itself, not only the upstream's word of it. */
function isStored(v: DetailVersion): boolean {
  return v.delay_status !== 'delayed_until' && v.published_at !== null
}

/** Whether a delay, or an override's exemption from one, applies. */
function hasDelay(delay: AppliedDelay | undefined): boolean {
  return delay !== undefined && (delay.delay_seconds > 0 || delaySourceLabel(delay.source) !== null)
}

function formatDate(iso: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime())
    ? '—'
    : d.toLocaleDateString(undefined, { dateStyle: 'medium' })
}

/** Binary units with one decimal (`4.2 MiB`), as the design system writes sizes. */
function formatSize(bytes: number | null): string {
  if (bytes == null) return '—'
  if (bytes < 1024) return `${bytes} B`
  const kib = bytes / 1024
  if (kib < 1024) return `${kib.toFixed(1)} KiB`
  return `${(kib / 1024).toFixed(1)} MiB`
}
