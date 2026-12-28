import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { clearSession } from '~/lib/auth'
import type { Me } from '~/api/me'
import { pkgKeys, type BrowseRepo, type BrowseResult } from '~/api/packages'
import type { ImagesResult } from '~/api/images'
import type { RawListing } from '~/api/raw'
import { renderApp } from '~/test/renderApp'

/**
 * Moving from one repository straight to another (#954): `/repos/$repo` is one
 * route, and nothing the screen holds for a repository (its rows, its pull
 * prefix, the selected raw file, a query not yet in the URL) may show up
 * under, or act on, the next one.
 */

const me: Me = {
  user: { id: 2, username: 'alice', is_admin: false, active: true },
  is_admin: false,
  capabilities: ['repo.read'],
}

const repos = [
  ['nuget', 'nuget'],
  ['internal', 'nuget'],
  ['docker-a', 'docker'],
  ['docker-b', 'docker'],
  ['raw-a', 'raw'],
  ['raw-b', 'raw'],
].map(
  ([name, format], i): BrowseRepo => ({
    id: i + 1,
    name: name!,
    kind: 'hosted',
    online: true,
    format: format!,
    ...(format === 'docker'
      ? { registry: 'forge.example.com', pull_prefix: `forge.example.com/${name}` }
      : {}),
    url: `https://forge.example.com/repository/${name}`,
  }),
)

function packages(repo: string): BrowseResult {
  return {
    total: 1,
    items: [
      {
        repo,
        repo_kind: 'hosted',
        id: `${repo}.package`,
        original_id: `${repo}.package`,
        latest_version: '1.0.0',
        listed: true,
      versions: 1,
      stored_versions: 1,
      },
    ],
  }
}

function images(repo: string): ImagesResult {
  return {
    total: 1,
    items: [
      {
        image: `${repo}/app`,
        tag_count: 1,
        manifest_count: 1,
        last_pushed_at: '2026-10-21T10:58:44Z',
      },
    ],
    registry: 'forge.example.com',
    pull_prefix: `forge.example.com/${repo}`,
  }
}

/** Both raw repositories hold a file at the same path. */
function files(repo: string): RawListing {
  return {
    repository: repo,
    path: '',
    entries: [
      {
        name: 'setup.exe',
        path: 'setup.exe',
        type: 'file',
        size: 2048,
        content_type: 'application/octet-stream',
        sha256: 'ab'.repeat(32),
        last_modified: '2026-10-21T10:58:44Z',
      },
    ],
    next: null,
  }
}

const fetchMock = vi.fn()
/** The path and query of every DELETE sent. */
const deletes: string[] = []
/** Answers held back until `release`, by the repository (or path) asked for. */
const held = new Map<string, { gate: Promise<void>; release: () => void }>()

/** Hold back every answer about `key` until `release(key)`. */
function hold(key: string) {
  let release = () => {}
  const gate = new Promise<void>((resolve) => {
    release = resolve
  })
  held.set(key, { gate, release })
}

async function release(key: string) {
  const { release: open } = held.get(key)!
  held.delete(key)
  await act(async () => open())
}

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    headers: { 'content-type': 'application/json' },
  })
}

async function answer(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = new URL(String(input), 'http://localhost')
  const repo = url.searchParams.get('repo') ?? url.pathname.split('/')[2]!
  if (init?.method === 'DELETE') {
    deletes.push(`${url.pathname}${url.search}`)
    return new Response(null, { status: 204 })
  }
  if (url.pathname === '/admin/me') return json(me)
  if (url.pathname === '/browse/repos') {
    await held.get('/browse/repos')?.gate
    return json(repos)
  }
  await held.get(repo)?.gate
  if (url.pathname === '/browse/packages') return json(packages(repo))
  if (url.pathname === '/browse/images') return json(images(repo))
  if (url.pathname === `/repository/${repo}/`) return json(files(repo))
  return new Response('not found', { status: 404 })
}

type Router = Awaited<ReturnType<typeof renderApp>>

/**
 * The two ways from one repository's screen straight to another's. No page
 * links there since the rail lists no repositories (#833), but the router may
 * be sent there.
 */
const WAYS = [
  {
    way: 'a navigation',
    open: (from: string, _to: string) => renderApp(`/repos/${from}`),
    move: async (router: Router, to: string) => {
      // Not awaited: the next screen may have to wait for its data.
      act(() => void router.navigate({ to: '/repos/$repo', params: { repo: to } }))
    },
  },
  {
    way: 'Back',
    open: async (from: string, to: string) => {
      const router = await renderApp(`/repos/${to}`)
      await act(() => router.navigate({ to: '/repos/$repo', params: { repo: from } }))
      return router
    },
    move: async (router: Router, _to: string) => {
      act(() => router.history.back())
    },
  },
]

/** Wait for `repo`'s page, by its title; its contents may still be loading. */
async function onScreenOf(repo: string) {
  expect(await screen.findByRole('heading', { level: 1, name: repo })).toBeInTheDocument()
}

/** Forget what the app cached, so that the next screen has to load. */
function dropCache(router: Router, key: string) {
  router.options.context.queryClient.removeQueries({
    predicate: (query) => JSON.stringify(query.queryKey).includes(`"${key}"`),
  })
}

describe.each(WAYS)('from one repository to another through $way', ({ open, move }) => {
  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    fetchMock.mockReset().mockImplementation(answer)
    deletes.length = 0
    held.clear()
    clearSession()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    clearSession()
  })

  it("shows a loading state, not the previous repository's packages", async () => {
    const router = await open('nuget', 'internal')
    await screen.findByRole('link', { name: /nuget\.package/ })

    dropCache(router, 'internal')
    hold('internal')
    await move(router, 'internal')
    await onScreenOf('internal')
    expect(screen.queryByText(/nuget\.package/)).toBeNull()
    expect(screen.getByRole('status', { name: 'Loading packages…' })).toBeInTheDocument()

    await release('internal')
    expect(await screen.findByRole('link', { name: /internal\.package/ })).toBeInTheDocument()
  })

  it("shows neither the previous repository's images nor its pull prefix", async () => {
    const router = await open('docker-a', 'docker-b')
    await screen.findByRole('link', { name: /docker-a\/app/ })
    await userEvent.click(screen.getByRole('tab', { name: 'Connect' }))
    expect(document.body).toHaveTextContent('docker pull forge.example.com/docker-a/')
    await userEvent.click(screen.getByRole('tab', { name: 'Images' }))

    dropCache(router, 'docker-b')
    hold('docker-b')
    await move(router, 'docker-b')
    await onScreenOf('docker-b')
    expect(screen.queryByText(/docker-a\/app/)).toBeNull()
    expect(document.body).not.toHaveTextContent('forge.example.com/docker-a')
    expect(screen.getByRole('status', { name: 'Loading images…' })).toBeInTheDocument()

    await release('docker-b')
    expect(await screen.findByRole('link', { name: /docker-b\/app/ })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('tab', { name: 'Connect' }))
    expect(document.body).toHaveTextContent('docker pull forge.example.com/docker-b/')
  })

  it('drops the selected raw file and its open delete dialog', async () => {
    const user = userEvent.setup()
    const router = await open('raw-a', 'raw-b')
    await user.click(await screen.findByRole('button', { name: 'setup.exe' }))
    const details = screen.getByRole('region', { name: 'setup.exe' })
    await user.click(within(details).getByRole('button', { name: 'Delete…' }))
    expect(screen.getByRole('dialog')).toBeInTheDocument()

    dropCache(router, 'raw-b')
    hold('raw-b')
    await move(router, 'raw-b')
    await onScreenOf('raw-b')
    expect(screen.queryByText('setup.exe')).toBeNull()
    expect(screen.queryByRole('region', { name: 'setup.exe' })).toBeNull()
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Delete…' })).toBeNull()
    expect(screen.getByRole('status', { name: 'Loading files…' })).toBeInTheDocument()

    // The file of the same path in the new repository is not selected either.
    await release('raw-b')
    expect(await screen.findByRole('button', { name: 'setup.exe' })).toHaveAttribute(
      'aria-pressed',
      'false',
    )
    expect(screen.queryByRole('button', { name: 'Delete…' })).toBeNull()
    expect(deletes).toEqual([])
  })

  it('does not carry over a query that is not in the URL yet', async () => {
    const user = userEvent.setup()
    const router = await open('nuget', 'internal')
    await user.type(await screen.findByLabelText('Search packages'), 'json')
    await move(router, 'internal')
    await onScreenOf('internal')
    expect(screen.getByLabelText('Search packages')).toHaveValue('')

    // Past the search box's debounce.
    await act(() => new Promise((resolve) => setTimeout(resolve, 400)))
    expect(router.state.location.pathname).toBe('/repos/internal')
    expect(router.state.location.search.q).toBeUndefined()
    expect(screen.getByLabelText('Search packages')).toHaveValue('')
  })

  it('does not carry it over while the next repository is still opening', async () => {
    const user = userEvent.setup()
    const router = await open('nuget', 'internal')
    const box = await screen.findByLabelText('Search packages')

    // An invalidated repository list: the route waits for a fresh one, with
    // the previous screen still mounted, for longer than the debounce.
    await router.options.context.queryClient.invalidateQueries({
      queryKey: pkgKeys.repos(),
      refetchType: 'none',
    })
    hold('/browse/repos')
    await user.type(box, 'json')
    await move(router, 'internal')
    await act(() => new Promise((resolve) => setTimeout(resolve, 400)))
    await release('/browse/repos')

    await onScreenOf('internal')
    await waitFor(() => expect(router.state.status).toBe('idle'))
    expect(router.state.location.pathname).toBe('/repos/internal')
    expect(router.state.location.search.q).toBeUndefined()
    expect(screen.getByLabelText('Search packages')).toHaveValue('')
  })
})
