import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClientProvider } from '@tanstack/react-query'
import {
  RouterProvider,
  createMemoryHistory,
  createRouter,
} from '@tanstack/react-router'

import { makeQueryClient } from '~/lib/queryClient'
import { clearSession, setSession } from '~/lib/auth'
import type { Me } from '~/api/me'
import type {
  DelayRelease,
  MemberView,
  RepoView,
  TrustedPublisherBody,
  TrustedPublisherView,
} from '~/api/repositories'
import type { RealmView } from '~/api/realms'
import { routeTree } from '~/routeTree.gen'
import { searchOptions } from '~/lib/search'

/**
 * Admin repositories screens, driven against the **real** route tree + query
 * hooks so the admin guard, routing, and mutations are all exercised:
 *  - the list renders repositories with their format;
 *  - create-hosted POSTs the right body to `/admin/repositories`, and a docker
 *    create sends the format and docker options (no NuGet-only fields);
 *  - the group members editor prevents a duplicate priority before any request,
 *    toggles a member's owner flag, asks before removing a member or
 *    unflagging the last owner, explains a refused owner removal, and offers
 *    other groups (of the same format) as (nested) members;
 *  - a proxy's edit screen invalidates its cache, of one package or of all,
 *    and a hosted one offers no such thing;
 *  - a proxy's package-delay overrides are edited in order (by content
 *    selector or by pattern), and a version is released from the delay
 *    early by name, with a reason;
 *  - a repository change refreshes the repositories Browse lists.
 */

const adminMe: Me = {
  user: { id: 1, username: 'root', is_admin: true, active: true },
  is_admin: true,
  capabilities: ['repo.read', 'repo.admin'],
}

function repo(over: Partial<RepoView>): RepoView {
  return {
    id: 1,
    name: 'hosted-1',
    format: 'nuget',
    kind: 'hosted',
    anonymous_read: false,
    online: true,
    remote_url: null,
    package_delay_seconds: 0,
    upstream_username: null,
    has_upstream_password: false,
    metadata_ttl_seconds: null,
    not_found_ttl_seconds: null,
    allow_redeploy: false,
    prefer_hosted: false,
    reserved_prefixes: [],
    host: null,
    immutable_tags: false,
    latest_mutable: false,
    mutable_tags: [],
    writable_member: null,
    max_upload_bytes: null,
    ...over,
  }
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

const fetchMock = vi.fn()

interface ApiHandlers {
  repositories?: RepoView[]
  /** `GET /browse/repos`: the repositories Browse lists. */
  browseRepos?: () => unknown[]
  /** `GET /admin/formats`; unanswered (404) when absent. */
  formats?: unknown[]
  members?: MemberView[]
  realms?: RealmView[]
  trustedPublishers?: TrustedPublisherView[]
  onCreate?: (body: unknown) => Response
  onCreateTrustedPublisher?: (
    repository: string,
    body: TrustedPublisherBody,
  ) => Response
  onRemoveTrustedPublisher?: (repository: string, id: number) => Response
  onUpdate?: (name: string, body: unknown) => Response
  onAddMember?: (body: unknown) => Response
  onPatchMember?: (member: string, body: unknown) => Response
  onRemoveMember?: (member: string) => Response
  onInvalidate?: (name: string, body: unknown) => Response
  /** `GET /admin/content-selectors`. */
  selectors?: { id: number; name: string }[]
  /** `GET /admin/repositories/{name}/delay-releases`. */
  delayReleases?: DelayRelease[]
  onRelease?: (name: string, id: string, version: string, body: unknown) => Response
}

/** Route the mock by method + pathname against the admin API. */
function mockApi(h: ApiHandlers) {
  fetchMock.mockImplementation(
    (input: RequestInfo | URL, init?: RequestInit) => {
      const raw = typeof input === 'string' ? input : input.toString()
      const url = new URL(raw, 'http://localhost')
      const method = (init?.method ?? 'GET').toUpperCase()
      const path = url.pathname

      if (path.endsWith('/admin/me')) return Promise.resolve(json(adminMe))
      if (path.endsWith('/browse/repos') && method === 'GET') {
        return Promise.resolve(json(h.browseRepos?.() ?? []))
      }

      if (path.endsWith('/admin/realms') && method === 'GET') {
        return Promise.resolve(json(h.realms ?? []))
      }
      const trustedPublishersMatch = path.match(
        /\/admin\/repositories\/([^/]+)\/trusted-publishers$/,
      )
      if (trustedPublishersMatch && method === 'GET') {
        return Promise.resolve(json(h.trustedPublishers ?? []))
      }
      if (trustedPublishersMatch && method === 'POST') {
        const body = init?.body
          ? (JSON.parse(init.body as string) as TrustedPublisherBody)
          : ({} as TrustedPublisherBody)
        return Promise.resolve(
          h.onCreateTrustedPublisher
            ? h.onCreateTrustedPublisher(
                decodeURIComponent(trustedPublishersMatch[1]),
                body,
              )
            : json(body, 201),
        )
      }
      const trustedPublisherMatch = path.match(
        /\/admin\/repositories\/([^/]+)\/trusted-publishers\/(\d+)$/,
      )
      if (trustedPublisherMatch && method === 'DELETE') {
        return Promise.resolve(
          h.onRemoveTrustedPublisher
            ? h.onRemoveTrustedPublisher(
                decodeURIComponent(trustedPublisherMatch[1]),
                Number(trustedPublisherMatch[2]),
              )
            : new Response(null, { status: 204 }),
        )
      }
      if (path.endsWith('/admin/formats') && h.formats) {
        return Promise.resolve(json(h.formats))
      }
      if (path.endsWith('/admin/repositories') && method === 'GET') {
        return Promise.resolve(json(h.repositories ?? []))
      }
      if (path.endsWith('/admin/repositories') && method === 'POST') {
        const body = init?.body ? JSON.parse(init.body as string) : {}
        return Promise.resolve(
          h.onCreate ? h.onCreate(body) : json(repo(body), 201),
        )
      }
      if (path.endsWith('/members') && method === 'GET') {
        return Promise.resolve(json(h.members ?? []))
      }
      if (path.endsWith('/members') && method === 'POST') {
        const body = init?.body ? JSON.parse(init.body as string) : {}
        return Promise.resolve(
          h.onAddMember ? h.onAddMember(body) : json(null, 201),
        )
      }
      const memberMatch = path.match(/\/members\/([^/]+)$/)
      if (memberMatch && method === 'PATCH') {
        const member = decodeURIComponent(memberMatch[1])
        const body = init?.body ? JSON.parse(init.body as string) : {}
        return Promise.resolve(
          h.onPatchMember
            ? h.onPatchMember(member, body)
            : new Response(null, { status: 204 }),
        )
      }
      if (memberMatch && method === 'DELETE') {
        const member = decodeURIComponent(memberMatch[1])
        return Promise.resolve(
          h.onRemoveMember
            ? h.onRemoveMember(member)
            : new Response(null, { status: 204 }),
        )
      }
      const invalidateMatch = path.match(
        /\/admin\/repositories\/([^/]+)\/proxy-cache\/invalidate$/,
      )
      if (invalidateMatch && method === 'POST' && h.onInvalidate) {
        const body = init?.body ? JSON.parse(init.body as string) : {}
        return Promise.resolve(
          h.onInvalidate(decodeURIComponent(invalidateMatch[1]), body),
        )
      }
      if (path.endsWith('/admin/content-selectors') && method === 'GET') {
        return Promise.resolve(json(h.selectors ?? []))
      }
      if (path.match(/\/admin\/repositories\/[^/]+\/delay-releases$/) && method === 'GET') {
        return Promise.resolve(json(h.delayReleases ?? []))
      }
      const releaseMatch = path.match(
        /\/admin\/repositories\/([^/]+)\/packages\/([^/]+)\/versions\/([^/]+)\/release-delay$/,
      )
      if (releaseMatch && method === 'POST') {
        const body = init?.body ? JSON.parse(init.body as string) : {}
        const [, name, id, version] = releaseMatch.map(decodeURIComponent)
        return Promise.resolve(
          h.onRelease ? h.onRelease(name, id, version, body) : json(body, 201),
        )
      }
      // A single repo GET (edit screen) — return the first repo.
      const m = path.match(/\/admin\/repositories\/([^/]+)$/)
      if (m && method === 'GET') {
        const name = decodeURIComponent(m[1])
        const found = (h.repositories ?? []).find((r) => r.name === name)
        return Promise.resolve(found ? json(found) : json('nope', 404))
      }
      if (m && method === 'PUT') {
        const name = decodeURIComponent(m[1])
        const body = init?.body ? JSON.parse(init.body as string) : {}
        const found = (h.repositories ?? []).find((r) => r.name === name)
        return Promise.resolve(
          h.onUpdate ? h.onUpdate(name, body) : json({ ...found, ...body }),
        )
      }
      return Promise.resolve(new Response('not found', { status: 404 }))
    },
  )
}

async function renderAt(initialPath: string) {
  const queryClient = makeQueryClient()
  const router = createRouter({
    routeTree,
    ...searchOptions,
    context: { queryClient },
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  await waitFor(() => expect(router.state.status).toBe('idle'))
  return router
}

describe('admin repositories', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    fetchMock.mockReset()
    setSession('admin-csrf')
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    clearSession()
  })

  it('lists repositories with their kind and status', async () => {
    mockApi({
      repositories: [
        repo({ id: 1, name: 'hosted-1', kind: 'hosted' }),
        repo({ id: 2, name: 'proxy-1', kind: 'proxy', online: false }),
      ],
    })

    await renderAt('/manage/repositories')

    expect(await screen.findByText('hosted-1')).toBeInTheDocument()
    expect(screen.getByText('proxy-1')).toBeInTheDocument()
    expect(screen.getByText('offline')).toBeInTheDocument()
  })

  it('create-hosted POSTs the right body', async () => {
    let posted: unknown = null
    mockApi({
      repositories: [],
      onCreate: (body) => {
        posted = body
        return json(repo({ name: (body as RepoView).name }), 201)
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/new')

    await user.type(await screen.findByLabelText('Name'), 'brand-new')
    await user.click(screen.getByRole('button', { name: 'Create repository' }))

    await waitFor(() => expect(posted).not.toBeNull())
    expect(posted).toMatchObject({ name: 'brand-new', kind: 'hosted' })
    expect(posted).not.toHaveProperty('remote_url')
  })

  it('creates a repository of another format', async () => {
    let posted: unknown = null
    mockApi({
      repositories: [],
      formats: [
        { id: 'nuget', name: 'NuGet', kinds: ['hosted', 'proxy', 'group'] },
        { id: 'acme', name: 'Acme packages', kinds: ['hosted', 'group'] },
      ],
      onCreate: (body) => {
        posted = body
        return json(repo({ name: (body as RepoView).name, format: 'acme' }), 201)
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/new')

    await user.type(await screen.findByLabelText('Name'), 'pkgs')
    await screen.findByRole('option', { name: 'Acme packages' })
    await user.selectOptions(screen.getByLabelText('Format'), 'acme')
    await user.click(screen.getByRole('button', { name: 'Create repository' }))

    await waitFor(() => expect(posted).not.toBeNull())
    expect(posted).toMatchObject({ name: 'pkgs', kind: 'hosted', format: 'acme' })
  })

  it('lists the format of each repository', async () => {
    mockApi({
      repositories: [
        repo({ id: 1, name: 'hosted-1', kind: 'hosted' }),
        repo({ id: 2, name: 'docker-hosted', kind: 'hosted', format: 'docker' }),
      ],
    })

    await renderAt('/manage/repositories')

    expect(
      await screen.findByRole('columnheader', { name: 'Format' }),
    ).toBeInTheDocument()
    const dockerRow = screen.getByText('docker-hosted').closest('tr') as HTMLElement
    expect(within(dockerRow).getByText('Docker')).toBeInTheDocument()
    const nugetRow = screen.getByText('hosted-1').closest('tr') as HTMLElement
    expect(within(nugetRow).getByText('NuGet')).toBeInTheDocument()
  })

  it('create-docker POSTs the format and docker options', async () => {
    let posted: Record<string, unknown> | null = null
    mockApi({
      repositories: [],
      formats: [
        { id: 'docker', name: 'Docker / OCI', kinds: ['hosted', 'proxy', 'group'] },
        { id: 'nuget', name: 'NuGet', kinds: ['hosted', 'proxy', 'group'] },
      ],
      onCreate: (body) => {
        posted = body as Record<string, unknown>
        return json(repo({ ...(body as Partial<RepoView>) }), 201)
      },
    })

    const user = userEvent.setup()
    const router = await renderAt('/manage/repositories/new')

    await screen.findByRole('option', { name: 'Docker / OCI' })
    await user.selectOptions(screen.getByLabelText('Format'), 'docker')
    await user.type(screen.getByLabelText('Name'), 'docker-hosted')
    await user.click(screen.getByLabelText(/Immutable tags/))
    await user.click(screen.getByRole('button', { name: 'Create repository' }))

    await waitFor(() => expect(posted).not.toBeNull())
    expect(posted).toEqual({
      name: 'docker-hosted',
      kind: 'hosted',
      format: 'docker',
      anonymous_read: false,
      online: true,
      immutable_tags: true,
      latest_mutable: false,
    })
    // On success the new repository's edit screen opens.
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(
        '/manage/repositories/docker-hosted',
      ),
    )
  })

  it.each([
    [409, 'another docker repository already answers on this host'],
    [
      400,
      'host nexus.example.com is an alias of the server (https://nexus.example.com, server.alias_base_urls): repositories are reachable there by path; choose another host name',
    ],
  ])('create-docker surfaces the server refusal (%i) inline', async (status, refusal) => {
    mockApi({
      repositories: [],
      formats: [
        { id: 'docker', name: 'Docker / OCI', kinds: ['hosted', 'proxy', 'group'] },
        { id: 'nuget', name: 'NuGet', kinds: ['hosted', 'proxy', 'group'] },
      ],
      onCreate: () => new Response(refusal, { status }),
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/new')

    await screen.findByRole('option', { name: 'Docker / OCI' })
    await user.selectOptions(screen.getByLabelText('Format'), 'docker')
    await user.type(screen.getByLabelText('Name'), 'docker-hosted')
    await user.type(screen.getByLabelText('Host'), 'nexus.example.com')
    await user.click(screen.getByRole('button', { name: 'Create repository' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(refusal)
  })

  it('create blocks an invalid repository name before requesting', async () => {
    let posted = false
    mockApi({
      repositories: [],
      onCreate: () => {
        posted = true
        return json(repo({}), 201)
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/new')

    await user.type(await screen.findByLabelText('Name'), 'Team Packages')
    await user.click(screen.getByRole('button', { name: 'Create repository' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(/no spaces/)
    expect(posted).toBe(false)
  })

  it.each([
    ['nuget', 512],
    ['docker', 1024],
  ])('edit loads the %s upload default and staging ceiling', async (format, defaultMib) => {
    const onUpdate = vi.fn((_name: string, body: unknown) =>
      json(repo({ ...(body as Partial<RepoView>) })),
    )
    mockApi({
      repositories: [repo({ format })],
      formats: [{
        id: format,
        name: format,
        kinds: ['hosted', 'proxy', 'group'],
        default_max_upload_bytes: defaultMib * 1024 * 1024,
        max_upload_bytes_limit: 2048 * 1024 * 1024,
      }],
      onUpdate,
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/hosted-1')

    const limit = await screen.findByPlaceholderText(`Default: ${defaultMib}`)
    expect(limit).toHaveValue(null)
    await user.type(limit, '2049')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(
      "At most 2048 MiB: larger pushes do not fit the server's staging space.",
    )
    expect(onUpdate).not.toHaveBeenCalled()

    await user.clear(limit)
    await user.type(limit, '2048')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() =>
      expect(onUpdate).toHaveBeenCalledWith('hosted-1', {
        max_upload_bytes: 2048 * 1024 * 1024,
      }),
    )
  })

  it('edit loads another format\'s name and shared feed prefix', async () => {
    mockApi({
      repositories: [repo({ format: 'helm' })],
      formats: [{
        id: 'helm',
        name: 'Helm charts',
        kinds: ['hosted', 'proxy', 'group'],
      }],
    })

    await renderAt('/manage/repositories/hosted-1')

    expect(await screen.findByDisplayValue('Helm charts')).toHaveAttribute('readonly')
    expect(screen.getByLabelText('Name')).toHaveAccessibleDescription(
      'Part of the feed URL (/repository/<name>/): letters, digits, ".", "_" and "-", up to 64 characters.',
    )
  })

  it('edit PUTs only what changed; "Remove stored credentials" sends explicit nulls', async () => {
    const stored = repo({
      id: 7,
      name: 'private-feed',
      kind: 'proxy',
      remote_url: 'https://pkgs.example.com/v3/index.json',
      upstream_username: 'svc',
      has_upstream_password: true,
      metadata_ttl_seconds: 600,
    })
    const puts: unknown[] = []
    mockApi({
      repositories: [stored],
      onUpdate: (_name, body) => {
        puts.push(body)
        const b = body as Record<string, unknown>
        const cleared = b.upstream_password === null
        return json({
          ...stored,
          upstream_username: cleared ? null : stored.upstream_username,
          has_upstream_password: !cleared && stored.has_upstream_password,
        })
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/private-feed')

    // An untouched save sends nothing that could clear stored values.
    await user.click(await screen.findByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0]).toEqual({})

    await user.click(
      await screen.findByRole('button', { name: 'Remove stored credentials' }),
    )
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(puts).toHaveLength(2))
    expect(puts[1]).toEqual({ upstream_username: null, upstream_password: null })

    // The form is re-seeded from the saved view: nothing left to remove.
    await waitFor(() =>
      expect(
        screen.queryByRole('button', { name: 'Remove stored credentials' }),
      ).toBeNull(),
    )
    expect(screen.getByLabelText('Upstream username')).toBeEnabled()
  })

  it('a rename refreshes the repositories Browse lists (#244)', async () => {
    let stored = repo({ id: 7, name: 'internal', kind: 'hosted' })
    mockApi({
      repositories: [stored],
      browseRepos: () => [
        { id: 7, name: stored.name, kind: 'hosted', online: true, format: 'nuget' },
      ],
      onUpdate: (_name, body) => {
        stored = { ...stored, ...(body as Partial<RepoView>) }
        return json(stored)
      },
    })

    const user = userEvent.setup()
    const router = await renderAt('/')
    const main = () => within(screen.getByRole('main'))
    expect(await main().findByRole('link', { name: /internal/ })).toHaveAttribute(
      'href',
      '/repos/internal',
    )

    // Renamed under Manage, well within the list's 30 s stale time.
    await router.navigate({ to: '/manage/repositories/$repo', params: { repo: 'internal' } })
    const name = await screen.findByLabelText('Name')
    await user.clear(name)
    await user.type(name, 'internal2')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(stored.name).toBe('internal2'))

    // Back in Browse, the list names the repository as it is now.
    await router.navigate({ to: '/' })
    expect(await main().findByRole('link', { name: /internal2/ })).toHaveAttribute(
      'href',
      '/repos/internal2',
    )
    expect(main().getAllByRole('link', { name: /internal/ })).toHaveLength(1)
  })

  it('invalidates a proxy cache, of one package or of the whole repository', async () => {
    const posts: [string, unknown][] = []
    mockApi({
      repositories: [
        repo({
          name: 'nuget-org',
          kind: 'proxy',
          remote_url: 'https://api.nuget.org/v3/index.json',
        }),
        repo({ name: 'hosted-1' }),
      ],
      onInvalidate: (name, body) => {
        posts.push([name, body])
        return json({
          not_found_cleared: posts.length,
          tags_expired: 0,
          documents_dropped: 3,
        })
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/nuget-org')

    await user.type(await screen.findByLabelText(/Package id/), ' Late.Pkg ')
    await user.click(screen.getByRole('button', { name: 'Invalidate cache' }))
    expect(
      await screen.findByText(
        /Invalidated Late\.Pkg: 1 “not found” answer forgotten, 3 stored upstream documents deleted/,
      ),
    ).toBeInTheDocument()

    await user.clear(screen.getByLabelText(/Package id/))
    await user.click(screen.getByRole('button', { name: 'Invalidate cache' }))
    expect(
      await screen.findByText(/Invalidated the whole cache: 2 “not found” answers/),
    ).toBeInTheDocument()
    expect(posts).toEqual([
      ['nuget-org', { package: 'Late.Pkg' }],
      ['nuget-org', {}],
    ])
  })

  it("edits a proxy's package-delay overrides, in order", async () => {
    const puts: unknown[] = []
    const proxy = repo({
      name: 'nuget-org',
      kind: 'proxy',
      remote_url: 'https://api.nuget.org/v3/index.json',
      package_delay_seconds: 3600,
      package_delay_overrides: [{ selector: 'trusted-vendors', delay_seconds: 0 }],
    })
    mockApi({
      repositories: [proxy],
      selectors: [
        { id: 1, name: 'trusted-vendors' },
        { id: 2, name: 'internal' },
      ],
      onUpdate: (_name, body) => {
        puts.push(body)
        return json({ ...proxy, ...(body as object) })
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/nuget-org')

    expect(await screen.findByLabelText('Override 1 selector')).toHaveValue('trusted-vendors')
    await user.click(screen.getByRole('button', { name: 'Add override' }))
    await user.selectOptions(screen.getByLabelText('Override 2 matches by'), 'pattern')
    // An empty pattern is refused before any request.
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByText(/Enter a pattern/)).toBeInTheDocument()
    expect(puts).toEqual([])

    await user.type(screen.getByLabelText('Override 2 pattern'), 'Risky.*')
    const delay = screen.getByLabelText('Override 2 delay')
    await user.clear(delay)
    await user.type(delay, '14')
    expect(screen.getByLabelText('Override 2 delay unit')).toHaveValue('days')
    await user.click(screen.getByRole('button', { name: 'Move override 2 up' }))
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0]).toEqual({
      package_delay_overrides: [
        { pattern: 'Risky.*', delay_seconds: 1209600 },
        { selector: 'trusted-vendors', delay_seconds: 0 },
      ],
    })
  })

  it('releases a version of a proxy from the package delay early, by name', async () => {
    const posts: [string, string, string, unknown][] = []
    mockApi({
      repositories: [
        repo({
          name: 'nuget-org',
          kind: 'proxy',
          remote_url: 'https://api.nuget.org/v3/index.json',
          package_delay_seconds: 86400,
        }),
      ],
      delayReleases: [
        {
          package: 'contoso.lib',
          version: '2.0.0',
          reason: 'vendor hotfix',
          released_by: 'user:1 session',
          released_at: '2026-11-02T10:00:00Z',
          seen: false,
        },
      ],
      onRelease: (name, id, version, body) => {
        posts.push([name, id, version, body])
        return json(
          {
            package: id.toLowerCase(),
            version,
            reason: (body as { reason: string }).reason,
            released_by: 'user:1 session',
            released_at: '2026-11-02T11:00:00Z',
            seen: true,
          },
          201,
        )
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/nuget-org')

    const list = await screen.findByRole('list', { name: 'Versions released early' })
    expect(within(list).getByText('contoso.lib 2.0.0')).toBeInTheDocument()
    expect(within(list).getByText('pending')).toBeInTheDocument()

    const release = screen.getByRole('button', { name: 'Release now' })
    expect(release).toBeDisabled()
    await user.type(screen.getByLabelText('Package'), 'Newtonsoft.Json')
    await user.type(screen.getByLabelText('Version'), '13.0.4')
    await user.type(screen.getByLabelText('Reason'), 'CVE-2026-1234')
    await user.click(release)
    expect(
      await screen.findByText(/Released newtonsoft\.json 13\.0\.4: it is served now/),
    ).toBeInTheDocument()
    expect(posts).toEqual([
      ['nuget-org', 'Newtonsoft.Json', '13.0.4', { reason: 'CVE-2026-1234' }],
    ])
  })

  it('a docker proxy invalidates the tags of an image', async () => {
    mockApi({
      repositories: [
        repo({
          name: 'dockerhub',
          kind: 'proxy',
          format: 'docker',
          remote_url: 'https://registry-1.docker.io',
        }),
      ],
      onInvalidate: () => json('package is not a valid image name', 400),
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/dockerhub')

    await user.type(await screen.findByLabelText(/Image/), 'Nginx')
    await user.click(screen.getByRole('button', { name: 'Invalidate cache' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'package is not a valid image name',
    )
  })

  it('a hosted repository has no proxy cache', async () => {
    mockApi({ repositories: [repo({ name: 'hosted-1' })] })

    await renderAt('/manage/repositories/hosted-1')

    expect(
      await screen.findByRole('button', { name: 'Save changes' }),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Invalidate cache' }),
    ).toBeNull()
  })

  it('creates a repository-scoped trusted publisher', async () => {
    const posted: [string, TrustedPublisherBody][] = []
    mockApi({
      repositories: [repo({ name: 'releases' })],
      realms: [
        {
          id: 9,
          kind: 'workload_identity',
          name: 'github-ci',
          enabled: true,
          priority: 1,
          config: {
            issuer: 'https://token.actions.githubusercontent.com',
            allowed_audiences: ['https://forge.example.com'],
            rules: [],
          },
          created_at: '',
          updated_at: '',
        },
      ],
      onCreateTrustedPublisher: (repository, body) => {
        posted.push([repository, body])
        return json({ ...body, id: 4, realm_id: 9, issuer: 'https://token.actions.githubusercontent.com' }, 201)
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/releases')
    await user.click(
      await screen.findByRole('button', { name: 'Add trusted publisher' }),
    )
    await user.type(screen.getByLabelText('Publisher name'), 'widgets-release')
    await user.type(
      screen.getByLabelText('Package includes (one glob per line)'),
      'Acme.Widgets.*',
    )
    fireEvent.change(screen.getByLabelText('Claim conditions (JSON array)'), {
      target: {
        value:
          '[{"claim":"repository_id","any_of":["1001"]},{"claim":"repository_owner_id","any_of":["2001"]}]',
      },
    })
    await user.click(screen.getByRole('button', { name: 'Create' }))

    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toEqual([
      'releases',
      {
        name: 'widgets-release',
        description: '',
        realm: 'github-ci',
        packages: { includes: ['Acme.Widgets.*'], excludes: [] },
        conditions: [
          { claim: 'repository_id', any_of: ['1001'] },
          { claim: 'repository_owner_id', any_of: ['2001'] },
        ],
        actions: ['write'],
      },
    ])
  })

  it('uses provider templates only for exact issuer hosts', async () => {
    mockApi({
      repositories: [repo({ name: 'releases' })],
      realms: [
        {
          id: 9,
          kind: 'workload_identity',
          name: 'untrusted',
          enabled: true,
          priority: 1,
          config: {
            issuer:
              'https://evil.example/gitlab.com/token.actions.githubusercontent.com',
            allowed_audiences: ['https://forge.example.com'],
            rules: [],
          },
          created_at: '',
          updated_at: '',
        },
      ],
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/releases')
    await user.click(
      await screen.findByRole('button', { name: 'Add trusted publisher' }),
    )

    expect(screen.getByLabelText('Claim conditions (JSON array)')).toHaveValue(
      '[\n  {\n    "claim": "sub",\n    "any_of": [\n      ""\n    ]\n  }\n]',
    )
  })

  it('shows a failed trusted-publisher deletion', async () => {
    const publisher: TrustedPublisherView = {
      id: 4,
      realm_id: 9,
      issuer: 'https://token.actions.githubusercontent.com',
      name: 'widgets-release',
      description: '',
      realm: 'github-ci',
      packages: { includes: ['widgets.*'], excludes: [] },
      conditions: [{ claim: 'repository_id', any_of: ['1001'] }],
      actions: ['write'],
    }
    mockApi({
      repositories: [repo({ name: 'releases' })],
      trustedPublishers: [publisher],
      onRemoveTrustedPublisher: () =>
        new Response('revocation failed', { status: 500 }),
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/releases')
    await user.click(await screen.findByRole('button', { name: 'Delete' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(
      /Could not delete trusted publisher\s*revocation failed/,
    )
  })

  it('group members editor blocks a duplicate priority before requesting', async () => {
    let addCalled = false
    mockApi({
      repositories: [
        repo({ id: 1, name: 'grp', kind: 'group' }),
        repo({ id: 2, name: 'inner', kind: 'hosted' }),
      ],
      members: [
        { name: 'existing', kind: 'hosted', priority: 100, owner: false, packages: [] },
        { name: 'releases', kind: 'hosted', priority: 50, owner: true, packages: [] },
      ],
      onAddMember: () => {
        addCalled = true
        return json(null, 201)
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    // The existing member is shown with its priority, and an owner is marked.
    expect(await screen.findByText('existing')).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: 'existing owner' })).not.toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'releases owner' })).toBeChecked()

    // Pick the candidate and reuse the existing priority (100) → blocked.
    await user.selectOptions(screen.getByLabelText('Repository'), 'inner')
    const priority = screen.getByLabelText('Priority')
    await user.clear(priority)
    await user.type(priority, '100')
    await user.click(screen.getByRole('button', { name: 'Add member' }))

    expect(
      await screen.findByText('Priority 100 is already used in this group.'),
    ).toBeInTheDocument()
    expect(addCalled).toBe(false)
  })

  it('group members editor adds a member with a unique priority', async () => {
    let posted: unknown = null
    mockApi({
      repositories: [
        repo({ id: 1, name: 'grp', kind: 'group' }),
        repo({ id: 2, name: 'inner', kind: 'hosted' }),
      ],
      members: [{ name: 'existing', kind: 'hosted', priority: 100, owner: false, packages: [] }],
      onAddMember: (body) => {
        posted = body
        return json(null, 201)
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    await user.selectOptions(
      await screen.findByLabelText('Repository'),
      'inner',
    )
    const priority = screen.getByLabelText('Priority')
    await user.clear(priority)
    await user.type(priority, '50')
    await user.click(screen.getByRole('button', { name: 'Add member' }))

    await waitFor(() => expect(posted).not.toBeNull())
    expect(posted).toEqual({ member: 'inner', priority: 50 })
  })

  it('the add form scopes a new member to the package patterns typed', async () => {
    let posted: unknown = null
    mockApi({
      repositories: [
        repo({ id: 1, name: 'grp', kind: 'group' }),
        repo({ id: 2, name: 'nexus-proxy', kind: 'proxy' }),
      ],
      members: [],
      onAddMember: (body) => {
        posted = body
        return json(null, 201)
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    await user.selectOptions(await screen.findByLabelText('Repository'), 'nexus-proxy')
    await user.type(screen.getByLabelText(/^Packages/), 'Envisia.*, Envisia.Tools')
    await user.click(screen.getByRole('button', { name: 'Add member' }))

    await waitFor(() => expect(posted).not.toBeNull())
    expect(posted).toEqual({
      member: 'nexus-proxy',
      priority: 100,
      packages: ['Envisia.*', 'Envisia.Tools'],
    })
  })

  it("a member's packages are shown and changed in a dialog", async () => {
    const patches: Array<{ member: string; body: unknown }> = []
    const members: MemberView[] = [
      { name: 'npmjs', kind: 'proxy', priority: 100, owner: false, packages: [] },
      {
        name: 'fontawesome',
        kind: 'proxy',
        priority: 50,
        owner: false,
        packages: ['@fortawesome/*'],
      },
    ]
    const handlers: ApiHandlers = {
      repositories: [repo({ id: 1, name: 'grp', kind: 'group', format: 'npm' })],
      members,
      onPatchMember: (member, body) => {
        patches.push({ member, body })
        mockApi({
          ...handlers,
          members: members.map((m) =>
            m.name === member ? { ...m, ...(body as { packages: string[] }) } : m,
          ),
        })
        return new Response(null, { status: 204 })
      },
    }
    mockApi(handlers)

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    const scopedRow = (await screen.findByText('fontawesome')).closest('li')!
    expect(scopedRow).toHaveTextContent('Asked only about @fortawesome/*')
    const openRow = screen.getByText('npmjs').closest('li')!
    expect(openRow).not.toHaveTextContent('Asked only about')

    // Scope the other proxy to its own packages.
    await user.click(within(openRow).getByRole('button', { name: 'Packages' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Patterns'), '@envisia/*{enter}@envisia-internal/*')
    await user.click(within(dialog).getByRole('button', { name: 'Save packages' }))
    await waitFor(() =>
      expect(patches).toEqual([
        { member: 'npmjs', body: { packages: ['@envisia/*', '@envisia-internal/*'] } },
      ]),
    )
    await waitFor(() =>
      expect(screen.getByText('npmjs').closest('li')!).toHaveTextContent(
        'Asked only about @envisia/*, @envisia-internal/*',
      ),
    )

    // Emptying the patterns asks the member about every package again.
    await user.click(within(scopedRow).getByRole('button', { name: 'Packages' }))
    const again = screen.getByRole('dialog')
    expect(within(again).getByLabelText('Patterns')).toHaveValue('@fortawesome/*')
    await user.clear(within(again).getByLabelText('Patterns'))
    await user.click(within(again).getByRole('button', { name: 'Save packages' }))
    await waitFor(() =>
      expect(patches[1]).toEqual({ member: 'fontawesome', body: { packages: [] } }),
    )
  })

  it('shows the server error when the packages are refused', async () => {
    mockApi({
      repositories: [repo({ id: 1, name: 'grp', kind: 'group', format: 'npm' })],
      members: [{ name: 'fontawesome', kind: 'proxy', priority: 50, owner: false, packages: [] }],
      onPatchMember: () =>
        new Response('packages: "@fortawesome" has no wildcard and is no package id', {
          status: 400,
        }),
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    const row = (await screen.findByText('fontawesome')).closest('li')!
    await user.click(within(row).getByRole('button', { name: 'Packages' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Patterns'), '@fortawesome')
    await user.click(within(dialog).getByRole('button', { name: 'Save packages' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Could not change the packages of fontawesome: packages: "@fortawesome" has no wildcard',
    )
  })

  it('a group of files offers no package scopes', async () => {
    mockApi({
      repositories: [
        repo({ id: 1, name: 'files', kind: 'group', format: 'raw' }),
        repo({ id: 2, name: 'github', kind: 'proxy', format: 'raw' }),
      ],
      members: [{ name: 'mirror', kind: 'proxy', priority: 50, owner: false, packages: [] }],
    })

    await renderAt('/manage/repositories/files/members')

    const row = (await screen.findByText('mirror')).closest('li')!
    expect(within(row).queryByRole('button', { name: 'Packages' })).toBeNull()
    expect(screen.queryByLabelText(/^Packages/)).toBeNull()
  })

  it('the owner toggle PATCHes the member and re-fetches the list', async () => {
    const patches: Array<{ member: string; body: unknown }> = []
    const members: MemberView[] = [
      { name: 'existing', kind: 'hosted', priority: 100, owner: false, packages: [] },
      { name: 'releases', kind: 'hosted', priority: 50, owner: true, packages: [] },
      { name: 'nuget-org', kind: 'proxy', priority: 10, owner: false, packages: [] },
    ]
    const handlers: ApiHandlers = {
      repositories: [repo({ id: 1, name: 'grp', kind: 'group' })],
      members,
      onPatchMember: (member, body) => {
        patches.push({ member, body })
        mockApi({
          ...handlers,
          members: members.map((m) =>
            m.name === member ? { ...m, ...(body as { owner: boolean }) } : m,
          ),
        })
        return new Response(null, { status: 204 })
      },
    }
    mockApi(handlers)

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    const toggle = await screen.findByRole('checkbox', { name: 'existing owner' })
    // A proxy cannot own package ids, so its toggle is off.
    expect(screen.getByRole('checkbox', { name: 'nuget-org owner' })).toBeDisabled()

    await user.click(toggle)
    await waitFor(() =>
      expect(patches).toEqual([{ member: 'existing', body: { owner: true } }]),
    )
    await waitFor(() => expect(toggle).toBeChecked())

    await user.click(screen.getByRole('checkbox', { name: 'releases owner' }))
    await waitFor(() =>
      expect(patches[1]).toEqual({ member: 'releases', body: { owner: false } }),
    )
  })

  it('shows the server error when the owner toggle is refused', async () => {
    mockApi({
      repositories: [repo({ id: 1, name: 'grp', kind: 'group' })],
      members: [{ name: 'existing', kind: 'hosted', priority: 100, owner: false, packages: [] }],
      onPatchMember: () => new Response('membership not found', { status: 404 }),
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    const toggle = await screen.findByRole('checkbox', { name: 'existing owner' })
    await user.click(toggle)

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Could not flag existing as owner: membership not found',
    )
    expect(toggle).not.toBeChecked()
  })

  it('removing an owner shows the 409 reason with a hint to unflag it', async () => {
    let removed: string | null = null
    mockApi({
      repositories: [repo({ id: 1, name: 'grp', kind: 'group' })],
      members: [{ name: 'releases', kind: 'hosted', priority: 50, owner: true, packages: [] }],
      onRemoveMember: (member) => {
        removed = member
        return new Response(
          "this member owns the group's package ids; unflag it as owner before removing it",
          { status: 409 },
        )
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    await user.click(await screen.findByRole('button', { name: 'Remove' }))
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove releases' }),
    )

    await waitFor(() => expect(removed).toBe('releases'))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      "this member owns the group's package ids; unflag it as owner before removing it Clear the owner box of releases first, then remove it.",
    )
    expect(screen.getByText('releases')).toBeInTheDocument()
  })

  it('removing the writable member shows the 409 reason and where to change it', async () => {
    mockApi({
      repositories: [
        repo({ id: 1, name: 'grp', kind: 'group', writable_member: 'releases' }),
      ],
      members: [{ name: 'releases', kind: 'hosted', priority: 50, owner: false, packages: [] }],
      onRemoveMember: () =>
        new Response("this member is the group's writable member", { status: 409 }),
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    expect(await screen.findByText(/^The group.s writable member\.$/)).toBeInTheDocument()
    expect(screen.queryByText(/is not one of its members/)).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Remove' }))
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove releases' }),
    )

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(
      /this member is the group's writable member Change the writable member in the group.s settings first, then remove it\./,
    )
    expect(alert).not.toHaveTextContent('owner box')
    expect(within(alert).getByRole('link')).toHaveAttribute(
      'href',
      '/manage/repositories/grp',
    )
  })

  it('points out a writable member that is not a member of the group', async () => {
    mockApi({
      repositories: [
        repo({ id: 1, name: 'grp', kind: 'group', writable_member: 'elsewhere' }),
      ],
      members: [{ name: 'releases', kind: 'hosted', priority: 50, owner: false, packages: [] }],
    })
    await renderAt('/manage/repositories/grp/members')

    expect(await screen.findByText(/is not one of its members/)).toHaveTextContent(
      'writable member elsewhere is not one of its members, and the group takes no changes into a repository it does not serve',
    )
    expect(screen.queryByText(/^The group.s writable member\.$/)).toBeNull()
  })

  it('asks before unflagging the last owner; sends nothing until confirmed', async () => {
    const patches: Array<{ member: string; body: unknown }> = []
    mockApi({
      repositories: [repo({ id: 1, name: 'grp', kind: 'group' })],
      members: [
        { name: 'existing', kind: 'hosted', priority: 100, owner: false, packages: [] },
        { name: 'releases', kind: 'hosted', priority: 50, owner: true, packages: [] },
      ],
      onPatchMember: (member, body) => {
        patches.push({ member, body })
        return new Response(null, { status: 204 })
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    const toggle = await screen.findByRole('checkbox', { name: 'releases owner' })
    await user.click(toggle)

    // The confirmation is a dialog naming the member.
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByText(/is the last owner/)).toHaveTextContent(
      'the group trusts every hosted member equally',
    )
    expect(toggle).toBeChecked()

    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(toggle).toBeChecked()
    expect(patches).toEqual([])

    await user.click(toggle)
    expect(patches).toEqual([])
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Unflag releases' }),
    )

    await waitFor(() =>
      expect(patches).toEqual([{ member: 'releases', body: { owner: false } }]),
    )
  })

  it('asks before removing a member; cancelling sends nothing', async () => {
    const removed: string[] = []
    mockApi({
      repositories: [repo({ id: 1, name: 'grp', kind: 'group' })],
      members: [
        { name: 'existing', kind: 'hosted', priority: 100, owner: false, packages: [] },
        { name: 'nuget-org', kind: 'proxy', priority: 10, owner: false, packages: [] },
      ],
      onRemoveMember: (member) => {
        removed.push(member)
        return new Response(null, { status: 204 })
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    const row = (await screen.findByText('nuget-org')).closest('li')!
    await user.click(within(row).getByRole('button', { name: 'Remove' }))
    expect(removed).toEqual([])

    // The confirmation is a dialog naming the member.
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(within(row).getByRole('button', { name: 'Remove' })).toBeInTheDocument()
    expect(removed).toEqual([])
    expect(
      fetchMock.mock.calls.some(
        ([, init]) => (init as RequestInit | undefined)?.method === 'DELETE',
      ),
    ).toBe(false)

    await user.click(within(row).getByRole('button', { name: 'Remove' }))
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove nuget-org' }),
    )

    await waitFor(() => expect(removed).toEqual(['nuget-org']))
  })

  it('offers other groups as members and shows a refused nesting', async () => {
    let posted: unknown = null
    mockApi({
      repositories: [
        repo({ id: 1, name: 'grp', kind: 'group' }),
        repo({ id: 2, name: 'inner', kind: 'hosted' }),
        repo({ id: 3, name: 'outer', kind: 'group' }),
      ],
      members: [],
      onAddMember: (body) => {
        posted = body
        return new Response(
          'adding this member would create a cycle in the group graph',
          { status: 409 },
        )
      },
    })

    const user = userEvent.setup()
    await renderAt('/manage/repositories/grp/members')

    const select = await screen.findByLabelText('Repository')
    await waitFor(() =>
      expect(
        Array.from((select as HTMLSelectElement).options).map((o) => o.value),
      ).toEqual(['', 'inner', 'outer']),
    )
    // The group itself is never a candidate.
    expect(screen.queryByRole('option', { name: 'grp (group)' })).toBeNull()

    await user.selectOptions(select, 'outer')
    await user.click(screen.getByRole('button', { name: 'Add member' }))

    await waitFor(() => expect(posted).toEqual({ member: 'outer', priority: 100 }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'adding this member would create a cycle in the group graph',
    )
  })

  it('offers only repositories of the group\'s format as members', async () => {
    mockApi({
      repositories: [
        repo({ id: 1, name: 'docker-group', kind: 'group', format: 'docker' }),
        repo({ id: 2, name: 'docker-hosted', kind: 'hosted', format: 'docker' }),
        repo({ id: 3, name: 'nuget-hosted', kind: 'hosted', format: 'nuget' }),
      ],
      members: [],
    })

    await renderAt('/manage/repositories/docker-group/members')

    const select = await screen.findByLabelText('Repository')
    await waitFor(() =>
      expect(
        Array.from((select as HTMLSelectElement).options).map((o) => o.value),
      ).toEqual(['', 'docker-hosted']),
    )
  })

  it('says why no repository can be added, without claiming groups cannot nest', async () => {
    mockApi({
      repositories: [
        repo({ id: 1, name: 'grp', kind: 'group' }),
        repo({ id: 2, name: 'inner', kind: 'hosted' }),
      ],
      members: [{ name: 'inner', kind: 'hosted', priority: 100, owner: false, packages: [] }],
    })

    await renderAt('/manage/repositories/grp/members')

    expect(
      await screen.findByText(/No eligible repositories to add/),
    ).not.toHaveTextContent(/nested/)
  })
})
