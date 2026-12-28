import { useEffect, useId, useState, type ReactNode } from 'react'
import { createFileRoute, useNavigate, useRouter } from '@tanstack/react-router'

import { browseReposQueryOptions, type BrowseRepo } from '~/api/packages'
import { useBrowseRepos } from '~/queries/useBrowseRepos'
import { contentsOf } from '~/lib/repositories'
import { searchFlag, searchInt } from '~/lib/search'
import { SearchBox } from '~/components/SearchBox'
import { ErrorState } from '~/components/ErrorState'
import { CachedPackageFiles } from '~/components/CachedPackageFiles'
import { DockerConnect } from '~/components/DockerConnect'
import { GroupMembers, repoDescription } from '~/components/RepoAbout'
import { ImageList } from '~/components/ImageList'
import { PackageConnect } from '~/components/PackageConnect'
import { PackageList } from '~/components/PackageList'
import { RawBrowser, RawConnect } from '~/components/RawBrowser'
import { AptIndex } from '~/components/AptIndex'
import {
  Button,
  Checkbox,
  Page,
  PageHeader,
  Skeleton,
  StatusBadge,
  Tabs,
  formatIcon,
} from '~/components/ui'
import { useMe } from '~/queries/useMe'

/**
 * Validated per-repo search params (shareable / deep-linkable URL state). All
 * keys are optional so links *to* the repo screen need not restate them; the
 * route component reads them with concrete defaults applied below.
 * (`prerelease` only applies to formats that have prereleases; `path` and
 * `after` — the directory and the page — to raw repositories.) `view` is the
 * open tab: the contents, or how to connect a client.
 */
interface RepoBrowseSearch {
  q?: string
  prerelease?: boolean
  skip?: number
  path?: string
  after?: string
  view?: 'connect'
}

export const Route = createFileRoute('/_app/repos/$repo')({
  validateSearch: (search: Record<string, unknown>): RepoBrowseSearch => {
    // Every key, undefined when absent or invalid: the router lays this over
    // the URL's own values, so a key left out would keep the URL's text, such
    // as the `prerelease=false&skip=0` the search box writes.
    const out: RepoBrowseSearch = {
      q: undefined,
      prerelease: undefined,
      skip: undefined,
      path: undefined,
      after: undefined,
      view: undefined,
    }
    if (typeof search.q === 'string' && search.q.length > 0) out.q = search.q
    if (searchFlag(search.prerelease)) out.prerelease = true
    const skip = searchInt(search.skip)
    if (skip !== undefined && skip > 0) out.skip = skip
    // A directory: no leading `/`, ending in `/`.
    if (typeof search.path === 'string' && search.path.length > 0) {
      const path = search.path.replace(/^\/+/, '')
      if (path !== '') out.path = path.endsWith('/') ? path : `${path}/`
    }
    if (typeof search.after === 'string' && search.after.length > 0) {
      out.after = search.after
    }
    if (search.view === 'connect') out.view = 'connect'
    return out
  },
  // The repository's format decides what this screen lists (NuGet packages or
  // docker images): have the (usually cached) repository list before the
  // first render instead of flashing the wrong screen, refreshed once when it
  // predates this repository or a repository change invalidated it (which
  // `ensureQueryData` alone would not refetch). Best effort — a failure is
  // shown, with a retry, by the component's own query.
  loader: async ({ context: { queryClient }, params }) => {
    try {
      const repos = await queryClient.ensureQueryData(browseReposQueryOptions)
      const invalidated =
        queryClient.getQueryState(browseReposQueryOptions.queryKey)?.isInvalidated === true
      if (invalidated || !repos.some((r) => r.name === params.repo)) {
        await queryClient.fetchQuery({ ...browseReposQueryOptions, staleTime: 0 })
      }
    } catch {
      // Rendered by the component (`useBrowseRepos`), with a retry.
    }
  },
  // A fresh screen for each repository: without it, moving from one straight to
  // another keeps the search box, the selected raw file and the queries'
  // previous data, and the file's actions then act on the new repository (#954).
  remountDeps: ({ params }) => params.repo,
  component: RepoBrowse,
})

/**
 * One repository: what it is (published to, a cache of an upstream, a group of
 * members), and under two tabs what it holds and how to connect a client. The
 * contents take the full width; the commands are needed once per machine, and
 * have a URL of their own (`?view=connect`).
 *
 * The list depends on the format: packages, images, files, or for an apt proxy
 * the package files it has cached. The search is debounced into the URL search
 * params (so it is shareable and survives reload).
 */
function RepoBrowse() {
  const { repo } = Route.useParams()
  const raw = Route.useSearch()
  const q = raw.q ?? ''
  const prerelease = raw.prerelease ?? false
  const skip = raw.skip ?? 0
  const view = raw.view ?? 'contents'
  const navigate = useNavigate({ from: Route.fullPath })
  const router = useRouter()
  const repos = useBrowseRepos()
  // Unknown here (not readable, or gone): its package search answers with the
  // server's verdict.
  const info = repos.data?.find((r) => r.name === repo)
  const me = useMe()
  const tabs = useId()

  // Local input mirrors the URL `q` but updates on every keystroke; a debounce
  // pushes it into the URL (and thus the query key) so we don't fetch per char.
  const [input, setInput] = useState(q)
  // The URL `q` the input was last synchronized with (or that we pushed).
  const [syncedQ, setSyncedQ] = useState(q)

  // The URL changed underneath the input — Back/Forward, a link, a reload of
  // another query: show that query. (Adjusting state while rendering, the
  // React-recommended way to reset state on a prop change.) Our own debounced
  // push records its value first, so it never clobbers newer keystrokes.
  // Without this the stale input re-pushed itself and Back got stuck.
  if (q !== syncedQ) {
    setSyncedQ(q)
    setInput(q)
  }

  // Debounce the text input into the URL search param. This synchronizes a
  // controlled input with router URL state (an external system), resets paging
  // to the first page on a new query, and cleans up its timer — a legitimate
  // effect rather than render-derived state. It *replaces* the history entry:
  // typing is one step, not one per pause, so Back leaves the search.
  useEffect(() => {
    if (input === q) return
    const t = setTimeout(() => {
      // Already on the way to another page, whose loader keeps this one on
      // screen: the search would land in that page's URL (#954).
      const here = router.matchRoute(
        { to: Route.fullPath, params: { repo } },
        { pending: router.state.status === 'pending', includeSearch: false },
      )
      if (!here) return
      setSyncedQ(input)
      void navigate({
        // Over the rest of the URL: the Connect tab may be open by now.
        search: (prev) => ({ ...prev, q: input, prerelease, skip: 0 }),
        replace: true,
      })
    }, 300)
    return () => clearTimeout(t)
  }, [input, q, prerelease, navigate, router, repo])

  function setSkip(nextSkip: number) {
    void navigate({ search: { q, prerelease, skip: nextSkip } })
  }

  function togglePrerelease(next: boolean) {
    void navigate({ search: { q, prerelease: next, skip: 0 } })
  }

  function open(next: 'contents' | 'connect') {
    // What is searched, or the directory, stays for the way back.
    void navigate({
      search: (prev) => ({ ...prev, view: next === 'connect' ? next : undefined }),
      // A tab is no step of its own: Back leaves the repository.
      replace: true,
    })
  }

  const isAdmin = me.data?.is_admin === true
  const contents = contentsOf(info?.format)
  const connect = info && (
    <Button size="sm" icon="Terminal" onClick={() => open('connect')}>
      How to connect
    </Button>
  )

  function contentsView(): ReactNode {
    if (info?.format === 'raw') {
      return (
        <RawBrowser
          repo={repo}
          kind={info.kind}
          url={info.url}
          path={raw.path ?? ''}
          after={raw.after}
          isAdmin={isAdmin}
          connect={connect}
          onNavigate={(path, after) =>
            void navigate({
              search: {
                ...(path !== '' ? { path } : {}),
                ...(after ? { after } : {}),
              },
            })
          }
        />
      )
    }
    const searchBox = (
      <SearchBox
        value={input}
        onChange={setInput}
        label={`Search ${contents}`}
        placeholder={
          info?.kind === 'proxy' ? `Search cached ${contents}…` : `Search ${contents}…`
        }
        className="min-w-0 flex-[1_1_280px]"
      />
    )
    if (info?.format === 'docker') {
      return (
        <ImageList
          info={info}
          q={q}
          skip={skip}
          onSkipChange={setSkip}
          connect={connect}
          toolbar={searchBox}
        />
      )
    }
    return (
      <>
        {info?.format === 'apt' && info.options?.distribution && (
          <AptIndex
            key={`${repo}:${info.options.distribution}`}
            repo={repo}
            kind={info.kind}
            distribution={info.options.distribution}
          />
        )}
        {info?.format === 'apt' && info.kind === 'proxy' ? (
          <CachedPackageFiles
            info={info}
            q={q}
            skip={skip}
            onSkipChange={setSkip}
            connect={connect}
            toolbar={searchBox}
          />
        ) : (
          <PackageList
            repo={repo}
            info={info}
            repos={repos.data ?? []}
            q={q}
            prerelease={prerelease}
            skip={skip}
            onSkipChange={setSkip}
            onShowPrereleases={() => togglePrerelease(true)}
            connect={connect}
            toolbar={
              <>
                {searchBox}
                {/* apt has no prereleases: a `-` starts the Debian revision. */}
                {info?.format !== 'apt' && (
                  <Checkbox
                    label="Include prerelease versions"
                    checked={prerelease}
                    onChange={(checked) => togglePrerelease(checked)}
                  />
                )}
              </>
            }
          />
        )}
      </>
    )
  }

  return (
    <Page>
      <PageHeader
        title={repo}
        icon={info ? formatIcon(info.format) : undefined}
        crumbs={[{ label: 'Repositories', to: '/' }, { label: repo }]}
        description={info && repoDescription(info)}
        kind={info?.kind}
        format={info?.format}
        actions={
          isAdmin &&
          info && (
            <Button
              href={`/manage/repositories/${encodeURIComponent(repo)}`}
              icon="Sliders"
            >
              Settings
            </Button>
          )
        }
      >
        {info?.online === false && (
          <StatusBadge
            title={
              info.kind === 'proxy'
                ? 'Offline: serves only what Forge has cached'
                : 'Offline for maintenance'
            }
          >
            offline
          </StatusBadge>
        )}
      </PageHeader>

      {repos.isError ? (
        <ErrorState
          title="Could not load repository"
          message={repos.error?.message}
          onRetry={() => void repos.refetch()}
        />
      ) : repos.isLoading ? (
        <Skeleton variant="table" label="Loading repository…" />
      ) : info ? (
        <>
          <GroupMembers repo={info} repos={repos.data ?? []} />
          <Tabs
            label="Repository views"
            idPrefix={tabs}
            value={view}
            onChange={open}
            items={[
              { id: 'contents', label: contents[0]!.toUpperCase() + contents.slice(1) },
              { id: 'connect', label: 'Connect' },
            ]}
          />
          <div
            role="tabpanel"
            id={`${tabs}-${view}`}
            aria-labelledby={`${tabs}-tab-${view}`}
            className="fg-page"
          >
            {view === 'connect' ? <Connect info={info} path={raw.path ?? ''} /> : contentsView()}
          </div>
        </>
      ) : (
        contentsView()
      )}
    </Page>
  )
}

/** The client commands of a repository, by its format. */
function Connect({ info, path }: { info: BrowseRepo; path: string }) {
  const canPush = info.kind === 'hosted'
  if (info.registry && info.pull_prefix) {
    return (
      <DockerConnect registry={info.registry} pullPrefix={info.pull_prefix} canPush={canPush} />
    )
  }
  if (!info.url) return null
  if (info.format === 'raw') return <RawConnect base={info.url} path={path} canUpload={canPush} />
  return (
    <PackageConnect
      format={info.format}
      repo={info.name}
      url={info.url}
      kind={info.kind}
      options={info.options}
      canPush={canPush}
    />
  )
}
