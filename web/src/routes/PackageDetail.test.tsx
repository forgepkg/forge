import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import userEvent from '@testing-library/user-event'
import {
  RouterProvider,
  createMemoryHistory,
  createRouter,
} from '@tanstack/react-router'

import { clearSession } from '~/lib/auth'
import { makeQueryClient } from '~/lib/queryClient'
import type { Me } from '~/api/me'
import { pkgKeys, type PackageDetail } from '~/api/packages'
import { routeTree } from '~/routeTree.gen'
import { textContent } from '~/test/text'
import { searchOptions } from '~/lib/search'

/**
 * Package-detail screen: renders versions + dependency groups; a delayed proxy
 * version shows the delay badge, and an administrator releases it early with
 * a reason; a proxy labels the time column "Cached" (when
 * Forge downloaded it), a hosted repository "Published"; a 404 renders the
 * not-found empty state; an offline repository's 503 says so (without
 * retrying); a proxy's page says how old its cache is, follows a background
 * refresh, and is refreshed from the upstream on request, also when the
 * package is not cached yet. Drives the real route tree + `usePackageDetail`.
 */

const anonMe: Me = {
  user: { id: 0, username: 'anonymous', is_admin: false, active: true },
  is_admin: false,
  capabilities: ['repo.read'],
}

const proxyDetail: PackageDetail = {
  repo: 'proxy',
  repo_kind: 'proxy',
  id: 'newtonsoft.json',
  original_id: 'Newtonsoft.Json',
  versions: [
    {
      version: '13.0.3',
      version_original: '13.0.3',
      listed: true,
      size: 700_416,
      published_at: '2024-01-01T00:00:00Z',
      delay_status: 'available',
      delayed_until: null,
      retention_status: null,
    },
    {
      version: '14.0.0-beta',
      version_original: '14.0.0-beta',
      listed: true,
      size: null,
      published_at: '2026-06-01T00:00:00Z',
      delay_status: 'delayed_until',
      delayed_until: '2999-01-01T00:00:00Z',
      retention_status: null,
    },
  ],
  dependency_groups_by_version: {
    '13.0.3': [
      {
        target_framework: 'net8.0',
        dependencies: [{ id: 'System.Text.Json', range: '[8.0.0, )' }],
      },
    ],
  },
}

/** A scoped npm package of a hosted repository. */
const npmDetail: PackageDetail = {
  repo: 'npm-hosted',
  repo_kind: 'hosted',
  id: '@acme/ui',
  original_id: '@acme/ui',
  versions: ['1.0.0', '1.1.0', '2.0.0-rc.1'].map((version) => ({
    version,
    version_original: version,
    listed: true,
    size: 2048,
    published_at: '2026-06-01T00:00:00Z',
    delay_status: null,
    delayed_until: null,
    retention_status: null,
  })),
  dependency_groups_by_version: {
    '1.1.0': [
      { target_framework: 'dependencies', dependencies: [{ id: '@acme/core', range: '^2.0.0' }] },
      { target_framework: 'peerDependencies', dependencies: [{ id: 'react', range: '>=18' }] },
    ],
  },
  tags: { latest: '1.1.0', next: '2.0.0-rc.1' },
  deprecated: { '1.0.0': 'use 1.1.0' },
  readme: '# @acme/ui\n\nButtons.',
  description: 'Acme UI components',
}

const fetchMock = vi.fn()
const adminMe: Me = {
  ...anonMe,
  user: { ...anonMe.user, id: 1, username: 'admin', is_admin: true },
  is_admin: true,
}
const hostedDetail: PackageDetail = {
  ...proxyDetail,
  repo: 'internal',
  repo_kind: 'hosted',
  versions: proxyDetail.versions.map((v) => ({ ...v, delay_status: null })),
}

function mockApi(
  detail: (repo: string, id: string) => Response,
  {
    me = anonMe,
    format = 'nuget',
    deleteVersion,
    release,
    refresh,
    repos = [{ name: 'internal', format }],
  }: {
    me?: Me
    format?: string
    deleteVersion?: () => Response | Promise<Response>
    /** `POST …/release-delay`: the path and the body. */
    release?: (path: string, body: unknown) => Response
    /** `POST /browse/packages/{repo}/{id}/refresh`. */
    refresh?: (repo: string, id: string) => Response
    repos?: { name: string; format: string; kind?: string; online?: boolean }[]
  } = {},
) {
  fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
    const raw = typeof input === 'string' ? input : input.toString()
    const url = new URL(raw, 'http://localhost')
    if (url.pathname.endsWith('/admin/me')) {
      return Promise.resolve(
        new Response(JSON.stringify(me), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      )
    }
    if (url.pathname.endsWith('/browse/repos')) {
      return Promise.resolve(
        jsonResponse(repos.map((r, i) => ({ id: i + 1, kind: 'hosted', online: true, ...r }))),
      )
    }
    if (init?.method === 'DELETE' && deleteVersion) {
      return Promise.resolve(deleteVersion())
    }
    if (init?.method === 'POST' && release && url.pathname.endsWith('/release-delay')) {
      return Promise.resolve(release(url.pathname, JSON.parse(init.body as string)))
    }
    const refreshed = url.pathname.match(/\/browse\/packages\/([^/]+)\/([^/]+)\/refresh$/)
    if (init?.method === 'POST' && refresh && refreshed) {
      return Promise.resolve(refresh(refreshed[1], refreshed[2]))
    }
    if (url.pathname.endsWith('/browse/packages')) {
      return Promise.resolve(jsonResponse({ total: 0, items: [] }))
    }
    const m = url.pathname.match(/\/browse\/packages\/([^/]+)\/([^/]+)$/)
    if (m) return Promise.resolve(detail(m[1], m[2]))
    return Promise.resolve(new Response('not found', { status: 404 }))
  })
}

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  })
}

/** Test query client with retries off so error/empty states resolve promptly. */
function testQueryClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
}

async function renderDetail(path: string, queryClient = testQueryClient()) {
  const router = createRouter({
    routeTree,
    ...searchOptions,
    context: { queryClient },
    history: createMemoryHistory({ initialEntries: [path] }),
  })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  await waitFor(() => expect(router.state.status).toBe('idle'))
  return router
}

describe('PackageDetail', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    fetchMock.mockReset()
    clearSession()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    clearSession()
  })

  it.each(['nuget', 'helm'])('confirms and deletes a hosted %s version, refreshing package queries', async (format) => {
    const user = userEvent.setup()
    const version = { ...hostedDetail.versions[0], version_original: '13.0.3+build.1' }
    let current = { ...hostedDetail, versions: [version, hostedDetail.versions[1]] }
    const deleteVersion = vi.fn(() => {
      current = { ...current, versions: [hostedDetail.versions[1]], dependency_groups_by_version: {} }
      return new Response(null, { status: 204 })
    })
    mockApi(() => jsonResponse(current), { me: adminMe, format, deleteVersion })
    const client = testQueryClient()
    const repoListKey = pkgKeys.search({ repo: 'internal' })
    const searchKey = pkgKeys.search({ q: 'newtonsoft' })
    client.setQueryData(repoListKey, { total: 1, items: [] })
    client.setQueryData(searchKey, { total: 1, items: [] })
    const router = await renderDetail('/packages/internal/newtonsoft.json', client)
    const table = await screen.findByRole('table', { name: 'Versions of Newtonsoft.Json' })
    expect(within(table).getAllByRole('button', { name: 'Delete' })).toHaveLength(2)
    // The older version is listed second, newest first.
    await user.click(within(table).getAllByRole('button', { name: 'Delete' })[1])
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('internal')
    expect(dialog).toHaveTextContent('Newtonsoft.Json')
    expect(dialog).toHaveTextContent('13.0.3+build.1')
    expect(dialog).toHaveTextContent('This cannot be undone')
    expect(dialog).toHaveTextContent('Clients that already downloaded this version keep their copy')
    expect(deleteVersion).not.toHaveBeenCalled()
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(deleteVersion).not.toHaveBeenCalled()
    // The older version is listed second, newest first.
    await user.click(within(table).getAllByRole('button', { name: 'Delete' })[1])
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete version' }))
    await waitFor(() => expect(within(table).queryByText('13.0.3+build.1')).not.toBeInTheDocument())
    expect(deleteVersion).toHaveBeenCalledTimes(1)
    expect(fetchMock).toHaveBeenCalledWith(
      '/admin/repositories/internal/packages/newtonsoft.json/13.0.3%2Bbuild.1',
      expect.objectContaining({ method: 'DELETE', credentials: 'same-origin' }),
    )
    expect(client.getQueryState(repoListKey)?.isInvalidated).toBe(true)
    expect(client.getQueryState(searchKey)?.isInvalidated).toBe(true)
    expect(router.state.location.pathname).toBe('/packages/internal/newtonsoft.json')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.queryByText('System.Text.Json')).not.toBeInTheDocument()
    if (format === 'nuget') {
      expect(screen.getByText('dotnet add package Newtonsoft.Json --version 14.0.0-beta')).toBeInTheDocument()
    }
  })

  it.each(['404', 'empty'])('returns to the repository after deleting the last version (%s)', async (result) => {
    const user = userEvent.setup()
    let deleted = false
    mockApi(
      () => deleted
        ? result === '404'
          ? new Response('package not found', { status: 404 })
          : jsonResponse({ ...hostedDetail, versions: [] })
        : jsonResponse({ ...hostedDetail, versions: [hostedDetail.versions[0]] }),
      {
        me: adminMe,
        deleteVersion: () => {
          deleted = true
          return new Response(null, { status: 204 })
        },
      },
    )
    const router = await renderDetail('/packages/internal/newtonsoft.json')
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete version' }))
    await waitFor(() => expect(router.state.location.pathname).toBe('/repos/internal'))
  })

  it('clears a pending deletion when browser navigation changes packages', async () => {
    const user = userEvent.setup()
    mockApi(
      (_repo, id) => {
        const version = id === 'other' ? '42.0.0' : '13.0.3'
        return jsonResponse({
          ...hostedDetail,
          id,
          original_id: id === 'other' ? 'Other.Package' : 'Newtonsoft.Json',
          versions: [{ ...hostedDetail.versions[0], version, version_original: version }],
        })
      },
      { me: adminMe, deleteVersion: () => new Response(null, { status: 204 }) },
    )
    const router = await renderDetail('/packages/internal/newtonsoft.json')
    await router.navigate({
      to: '/packages/$repo/$id',
      params: { repo: 'internal', id: 'other' },
    })
    await screen.findByRole('heading', { name: 'Other.Package' })
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    expect(screen.getByRole('dialog')).toHaveTextContent('42.0.0')

    router.history.back()

    await screen.findByRole('heading', { name: 'Newtonsoft.Json' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('13.0.3')
    expect(dialog).not.toHaveTextContent('42.0.0')
    await user.click(within(dialog).getByRole('button', { name: 'Delete version' }))
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/admin/repositories/internal/packages/newtonsoft.json/13.0.3',
        expect.objectContaining({ method: 'DELETE' }),
      ),
    )
  })

  it('keeps the version and reports a failed deletion, allowing a retry', async () => {
    const user = userEvent.setup()
    const deleteVersion = vi.fn()
      .mockReturnValueOnce(new Response('deletion failed', { status: 500 }))
      .mockReturnValue(new Response(null, { status: 204 }))
    mockApi(() => jsonResponse(hostedDetail), { me: adminMe, deleteVersion })
    await renderDetail('/packages/internal/newtonsoft.json')
    await user.click((await screen.findAllByRole('button', { name: 'Delete' }))[0])
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Delete version' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('deletion failed')
    expect(within(screen.getByRole('table', { name: 'Versions of Newtonsoft.Json' })).getByText('13.0.3')).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Delete version' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(deleteVersion).toHaveBeenCalledTimes(2)
  })

  it('disables duplicate deletion while a request is pending', async () => {
    const user = userEvent.setup()
    let finish!: (response: Response) => void
    const deleteVersion = vi.fn(() => new Promise<Response>((resolve) => { finish = resolve }))
    mockApi(() => jsonResponse(hostedDetail), { me: adminMe, deleteVersion })
    await renderDetail('/packages/internal/newtonsoft.json')
    await user.click((await screen.findAllByRole('button', { name: 'Delete' }))[0])
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Delete version' }))
    expect(within(dialog).getByRole('button', { name: 'Deleting…' })).toBeDisabled()
    for (const button of screen.getAllByRole('button', { name: 'Delete' })) {
      expect(button).toBeDisabled()
    }
    await user.keyboard('{Escape}')
    expect(dialog).toBeInTheDocument()
    expect(deleteVersion).toHaveBeenCalledTimes(1)
    finish(new Response(null, { status: 204 }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it.each([
    { me: anonMe, kind: 'hosted', format: 'nuget' },
    { me: adminMe, kind: 'proxy', format: 'nuget' },
    { me: adminMe, kind: 'group', format: 'nuget' },
    { me: adminMe, kind: 'hosted', format: 'docker' },
  ])('hides deletion for is_admin=$me.is_admin, $kind, $format', async ({ me, kind, format }) => {
    mockApi(() => jsonResponse({ ...hostedDetail, repo_kind: kind }), { me, format })
    await renderDetail('/packages/internal/newtonsoft.json')
    await screen.findByRole('table', { name: 'Versions of Newtonsoft.Json' })
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
    expect(screen.queryByRole('columnheader', { name: 'Actions' })).not.toBeInTheDocument()
  })

  it('renders versions and dependency groups', async () => {
    mockApi(() => jsonResponse(proxyDetail))

    await renderDetail('/packages/proxy/newtonsoft.json')

    expect(
      await screen.findByRole('heading', { name: 'Newtonsoft.Json' }),
    ).toBeInTheDocument()
    // Both versions appear in the versions table.
    const versionsTable = screen.getByRole('table', { name: 'Versions of Newtonsoft.Json' })
    expect(within(versionsTable).getByText('13.0.3')).toBeInTheDocument()
    expect(within(versionsTable).getByText(textContent('14.0.0-beta'))).toBeInTheDocument()
    // The dependency links to the same-repo package.
    const dep = screen.getByRole('link', { name: 'System.Text.Json' })
    expect(dep).toBeInTheDocument()
    expect(screen.getByText('[8.0.0, )')).toBeInTheDocument()
    expect(screen.getByText('net8.0')).toBeInTheDocument()
  })

  it('shows a delay badge for a still-delayed proxy version', async () => {
    mockApi(() => jsonResponse(proxyDetail))

    await renderDetail('/packages/proxy/newtonsoft.json')

    await screen.findByRole('heading', { name: 'Newtonsoft.Json' })
    const table = screen.getByRole('table', { name: 'Versions of Newtonsoft.Json' })
    const betaRow = within(table).getByText(textContent('14.0.0-beta')).closest('tr')
    expect(betaRow).not.toBeNull()
    expect(within(betaRow as HTMLElement).getByText(/delayed/)).toBeInTheDocument()

    // The version past the delay is no news where no delay applies.
    const stableRow = within(table).getByText('13.0.3').closest('tr') as HTMLElement
    expect(within(stableRow).queryByText(/delayed|available/)).toBeNull()
  })

  it('releases a delayed proxy version early, with a reason, for an administrator', async () => {
    const user = userEvent.setup()
    let current: PackageDetail = {
      ...proxyDetail,
      package_delay: { delay_seconds: 86400, source: { kind: 'pattern', pattern: 'newtonsoft.*' } },
    }
    const posts: [string, unknown][] = []
    mockApi(() => jsonResponse(current), {
      me: adminMe,
      repos: [{ name: 'proxy', format: 'nuget' }],
      release: (path, body) => {
        posts.push([path, body])
        current = {
          ...current,
          versions: current.versions.map((v) =>
            v.version === '14.0.0-beta'
              ? {
                  ...v,
                  delay_status: 'available' as const,
                  delayed_until: null,
                  delay_released_at: '2026-11-02T10:00:00Z',
                }
              : v,
          ),
        }
        return jsonResponse({
          package: 'newtonsoft.json',
          version: '14.0.0-beta',
          reason: 'CVE-2026-1234',
          released_by: 'user:1 session',
          released_at: '2026-11-02T10:00:00Z',
          seen: true,
        })
      },
    })

    await renderDetail('/packages/proxy/newtonsoft.json')
    await screen.findByRole('heading', { name: 'Newtonsoft.Json' })
    // The package's delay and the override that decides it.
    expect(screen.getByText('1 d (newtonsoft.*)')).toBeInTheDocument()
    // Only the delayed version offers the release.
    expect(screen.getAllByRole('button', { name: /^Release .* now$/ })).toHaveLength(1)
    await user.click(screen.getByRole('button', { name: 'Release 14.0.0-beta now' }))
    const dialog = await screen.findByRole('dialog')
    const confirm = within(dialog).getByRole('button', { name: 'Release now' })
    expect(confirm).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Reason'), 'CVE-2026-1234')
    await user.click(confirm)
    await waitFor(() => expect(posts).toHaveLength(1))
    expect(posts[0]).toEqual([
      '/admin/repositories/proxy/packages/newtonsoft.json/versions/14.0.0-beta/release-delay',
      { reason: 'CVE-2026-1234' },
    ])
    expect(await screen.findByText('released early')).toBeInTheDocument()
  })

  it('offers no early release to a reader', async () => {
    mockApi(() =>
      jsonResponse({
        ...proxyDetail,
        package_delay: { delay_seconds: 86400, source: { kind: 'default' } },
      }),
    )

    await renderDetail('/packages/proxy/newtonsoft.json')
    await screen.findByRole('heading', { name: 'Newtonsoft.Json' })
    expect(screen.getByText('1 d (repository default)')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Release .* now$/ })).toBeNull()
  })

  it('labels the time column "Cached" on a proxy', async () => {
    mockApi(() => jsonResponse(proxyDetail))

    await renderDetail('/packages/proxy/newtonsoft.json')

    await screen.findByRole('heading', { name: 'Newtonsoft.Json' })
    const cached = screen.getByRole('columnheader', { name: 'Cached' })
    expect(cached).toHaveAttribute(
      'title',
      'When Forge first downloaded this version from the upstream',
    )
    expect(screen.queryByRole('columnheader', { name: 'Published' })).toBeNull()
  })

  it('labels the time column for both kinds of members on a group', async () => {
    mockApi(() => jsonResponse({ ...proxyDetail, repo_kind: 'group' }))

    await renderDetail('/packages/proxy/newtonsoft.json')

    expect(
      await screen.findByRole('columnheader', { name: 'Published / cached' }),
    ).toBeInTheDocument()
  })

  it('labels the time column "Published" on a hosted repository', async () => {
    mockApi(() =>
      jsonResponse({
        ...proxyDetail,
        repo: 'internal',
        repo_kind: 'hosted',
        versions: proxyDetail.versions.map((v) => ({ ...v, delay_status: null })),
      }),
    )

    await renderDetail('/packages/internal/newtonsoft.json')

    await screen.findByRole('heading', { name: 'Newtonsoft.Json' })
    expect(
      screen.getByRole('columnheader', { name: 'Published' }),
    ).toBeInTheDocument()
    expect(screen.queryByRole('columnheader', { name: 'Cached' })).toBeNull()
  })

  it("says how old a proxy's page is and refreshes it from the upstream", async () => {
    const cachedAt = new Date(Date.now() - 3 * 3600_000).toISOString()
    const newer: PackageDetail = {
      ...proxyDetail,
      versions: [
        ...proxyDetail.versions,
        { ...proxyDetail.versions[0], version: '13.0.4', version_original: '13.0.4' },
      ],
      cached_at: new Date().toISOString(),
    }
    const refresh = vi.fn(() => jsonResponse(newer))
    mockApi(() => jsonResponse({ ...proxyDetail, cached_at: cachedAt }), {
      repos: [{ name: 'proxy', format: 'nuget', kind: 'proxy' }],
      refresh,
    })

    await renderDetail('/packages/proxy/newtonsoft.json')

    await screen.findByRole('heading', { name: 'Newtonsoft.Json' })
    expect(screen.getByText('Cached 3 h ago')).toBeInTheDocument()
    expect(screen.queryByRole('cell', { name: '13.0.4' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Refresh from upstream' }))

    expect(await screen.findByText('Cached just now')).toBeInTheDocument()
    expect(refresh).toHaveBeenCalledWith('proxy', 'newtonsoft.json')
    expect(screen.getAllByText('13.0.4').length).toBeGreaterThan(0)
  })

  it('looks again while the server refreshes the package in the background', async () => {
    let calls = 0
    mockApi(
      () => {
        calls += 1
        return jsonResponse(
          calls === 1
            ? { ...proxyDetail, cached_at: '2026-01-01T00:00:00Z', refreshing: true }
            : { ...proxyDetail, cached_at: new Date().toISOString() },
        )
      },
      { repos: [{ name: 'proxy', format: 'nuget', kind: 'proxy' }] },
    )

    await renderDetail('/packages/proxy/newtonsoft.json')

    expect(await screen.findByText(/refreshing from the upstream/)).toBeInTheDocument()
    expect(await screen.findByText('Cached just now', {}, { timeout: 5000 })).toBeInTheDocument()
    expect(screen.queryByText(/refreshing from the upstream/)).toBeNull()
  })

  it("offers to refresh a package a proxy has not cached, and says when the upstream lacks it", async () => {
    const refresh = vi
      .fn<(repo: string, id: string) => Response>()
      .mockReturnValueOnce(new Response('package not found', { status: 404 }))
      .mockReturnValueOnce(jsonResponse(proxyDetail))
    mockApi(() => new Response('package not found', { status: 404 }), {
      repos: [{ name: 'proxy', format: 'nuget', kind: 'proxy' }],
      refresh,
    })

    await renderDetail('/packages/proxy/newtonsoft.json')

    expect(await screen.findByText('Package not cached')).toBeInTheDocument()
    expect(screen.queryByText('Package not found')).toBeNull()
    const button = screen.getByRole('button', { name: 'Refresh from upstream' })
    await userEvent.click(button)
    expect(await screen.findByText('Not found upstream either')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: 'Refresh from upstream' }))
    expect(await screen.findByRole('heading', { name: 'Newtonsoft.Json' })).toBeInTheDocument()
    expect(refresh).toHaveBeenCalledTimes(2)
  })

  it('says when a refresh found the upstream failing, instead of claiming success', async () => {
    const refresh = vi.fn(() => jsonResponse({ ...proxyDetail, upstream_failed: ['proxy'] }))
    mockApi(() => jsonResponse(proxyDetail), {
      repos: [{ name: 'proxy', format: 'nuget', kind: 'proxy' }],
      refresh,
    })

    await renderDetail('/packages/proxy/newtonsoft.json')
    await userEvent.click(await screen.findByRole('button', { name: 'Refresh from upstream' }))

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('The upstream did not answer')).toBeInTheDocument()
    expect(alert).toHaveTextContent('The page shows what Forge has cached')
    expect(screen.queryByText(/^Refreshed /)).toBeNull()
  })

  it("names the members whose upstream failed on a group's page", async () => {
    mockApi(
      () =>
        jsonResponse({ ...proxyDetail, repo_kind: 'group', upstream_failed: ['npmjs', 'mirror'] }),
      { repos: [{ name: 'proxy', format: 'nuget', kind: 'group' }] },
    )

    await renderDetail('/packages/proxy/newtonsoft.json')

    expect(
      await screen.findByText('The upstream of npmjs, mirror did not answer'),
    ).toBeInTheDocument()
  })

  it('says that uncached dependencies and README are unknown, not absent', async () => {
    mockApi(
      () => jsonResponse({ ...proxyDetail, dependency_groups_by_version: {}, readme: undefined }),
      { repos: [{ name: 'proxy', format: 'npm', kind: 'proxy' }] },
    )

    await renderDetail('/packages/proxy/newtonsoft.json')

    expect(await screen.findByText('Dependencies unknown')).toBeInTheDocument()
    expect(
      screen.getByText('Forge has cached no README of the latest version.'),
    ).toBeInTheDocument()
  })

  it('lists thousands of versions newest first, a page at a time, and filters them', async () => {
    const versions = Array.from({ length: 3000 }, (_, i) => ({
      ...proxyDetail.versions[0]!,
      version: `1.0.${i}`,
      version_original: `1.0.${i}`,
      delay_status: 'available' as const,
      published_at: i === 7 ? '2026-10-21T10:58:44Z' : null,
      size: i === 7 ? 2048 : null,
    }))
    mockApi(() => jsonResponse({ ...proxyDetail, versions }))
    const user = userEvent.setup()

    await renderDetail('/packages/proxy/newtonsoft.json')

    const table = await screen.findByRole('table', { name: 'Versions of Newtonsoft.Json' })
    const shown = () =>
      within(screen.getByRole('table', { name: 'Versions of Newtonsoft.Json' }))
        .getAllByRole('row')
        .slice(1)
        .map((row) => row.querySelector('td')!.textContent)
    expect(shown()).toHaveLength(25)
    expect(shown()[0]).toBe('1.0.2999')
    expect(within(table).getAllByText('not cached')).toHaveLength(25)

    await user.click(screen.getByRole('button', { name: 'Next page' }))
    expect(shown()[0]).toBe('1.0.2974')

    await user.click(screen.getByRole('checkbox', { name: 'Only versions stored in Forge' }))
    expect(shown()).toEqual(['1.0.7'])
    await user.type(screen.getByLabelText('Filter versions'), '2999')
    expect(screen.getByText('No versions found')).toBeInTheDocument()
  })

  it('shows the install command and dependencies of the version picked, in the URL', async () => {
    mockApi(
      () =>
        jsonResponse({
          ...proxyDetail,
          dependency_groups_by_version: {
            '13.0.3': [
              { target_framework: 'net8.0', dependencies: [{ id: 'Old.Dep', range: '1.0.0' }] },
            ],
          },
        }),
      { repos: [{ name: 'proxy', format: 'nuget', kind: 'proxy' }] },
    )
    const user = userEvent.setup()

    const router = await renderDetail('/packages/proxy/newtonsoft.json')

    expect(await screen.findByRole('link', { name: 'Old.Dep' })).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'Versions of Newtonsoft.Json' })
    const beta = within(table)
      .getAllByRole('button')
      .find((b) => b.textContent === '14.0.0-beta')!
    await user.click(beta)
    expect(router.state.location.search).toMatchObject({ version: '14.0.0-beta' })
    expect(beta).toHaveAttribute('aria-pressed', 'true')
    expect(
      screen.getByText('dotnet add package Newtonsoft.Json --version 14.0.0-beta'),
    ).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Old.Dep' })).toBeNull()
    expect(screen.getByText('Dependencies unknown')).toBeInTheDocument()
  })

  it('answers a 404 at once, without retrying', async () => {
    mockApi(() => new Response('package not found', { status: 404 }))

    // The app's query client, so its retry policy applies.
    await renderDetail('/packages/nuget/missing', makeQueryClient())

    expect(await screen.findByText('Package not found')).toBeInTheDocument()
    expect(
      fetchMock.mock.calls.filter(([input]) => String(input).includes('/browse/packages/')),
    ).toHaveLength(1)
  })

  it('offers no refresh on a hosted repository, nor on an offline proxy', async () => {
    mockApi(() => new Response('package not found', { status: 404 }), {
      repos: [{ name: 'proxy', format: 'nuget', kind: 'proxy', online: false }],
    })

    await renderDetail('/packages/proxy/missing')

    expect(await screen.findByText('Package not found')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Refresh from upstream' })).toBeNull()
  })

  it('renders a not-found empty state on 404', async () => {
    mockApi(() => new Response('package not found', { status: 404 }))

    await renderDetail('/packages/nuget/missing')

    expect(await screen.findByText('Package not found')).toBeInTheDocument()
  })

  it('says the repository is offline on its 503, without retrying', async () => {
    mockApi(
      () =>
        new Response('repository is offline', {
          status: 503,
          headers: { 'retry-after': '60' },
        }),
    )

    // The app's query client, so its retry policy applies.
    await renderDetail('/packages/internal/acme.core', makeQueryClient())

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('Repository offline')).toBeInTheDocument()
    expect(alert).toHaveTextContent(
      'This repository is offline for maintenance. Try again later.',
    )
    expect(alert).not.toHaveTextContent('503')
    const detailCalls = fetchMock.mock.calls.filter(([input]) =>
      String(input).includes('/browse/packages/'),
    )
    expect(detailCalls).toHaveLength(1)
  })

  it('keeps the generic error for another 503', async () => {
    mockApi(() => new Response('temporarily unavailable', { status: 503 }))

    await renderDetail('/packages/internal/acme.core')

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('Could not load package')).toBeInTheDocument()
    expect(alert).not.toHaveTextContent('offline')
  })

  it('renders an error state on a server error', async () => {
    mockApi(() => new Response('boom', { status: 500 }))

    await renderDetail('/packages/nuget/whatever')

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('Could not load package')).toBeInTheDocument()
  })

  it('shows an npm package\'s dist-tags, deprecations, README and install commands', async () => {
    mockApi(() => jsonResponse(npmDetail), { repos: [{ name: 'npm-hosted', format: 'npm' }] })

    await renderDetail('/packages/npm-hosted/%40acme%2Fui')

    await screen.findByRole('heading', { name: '@acme/ui' })
    const detailCalls = fetchMock.mock.calls.map(([input]) => String(input))
    expect(detailCalls.some((u) => u.endsWith('/browse/packages/npm-hosted/%40acme%2Fui'))).toBe(
      true,
    )
    const table = screen.getByRole('table', { name: 'Versions of @acme/ui' })
    const row = (v: string) => within(table).getByText(textContent(v)).closest('tr') as HTMLElement
    expect(within(row('1.1.0')).getByText('latest')).toBeInTheDocument()
    expect(within(row('2.0.0-rc.1')).getByText('next')).toBeInTheDocument()
    expect(within(row('1.0.0')).getByText('deprecated')).toHaveAttribute('title', 'use 1.1.0')

    // The README, as text.
    expect(screen.getByLabelText('README of @acme/ui')).toHaveTextContent('# @acme/ui Buttons.')
    // Dependency kinds stand where target frameworks do; names stay exact.
    expect(screen.getByRole('columnheader', { name: 'Kind' })).toBeInTheDocument()
    expect(screen.getByText('peerDependencies')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: '@acme/core' })).toHaveAttribute(
      'href',
      '/packages/npm-hosted/%40acme%2Fcore',
    )
    // Install commands start at `latest`, not the newest prerelease.
    expect(await screen.findByText(textContent('npm install @acme/ui@1.1.0'))).toBeInTheDocument()
    expect(screen.getByText(textContent('pnpm add @acme/ui@1.1.0'))).toBeInTheDocument()
    // The dist-tags, and the latest version's description.
    expect(screen.getByRole('heading', { name: 'Dist-tags' })).toBeInTheDocument()
    expect(screen.getByText('Acme UI components')).toBeInTheDocument()
  })
})
