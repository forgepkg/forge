import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, within, type BoundFunctions, type queries } from '@testing-library/react'
import { QueryClientProvider } from '@tanstack/react-query'
import { createMemoryHistory, createRouter, RouterProvider } from '@tanstack/react-router'

import { routeTree } from '~/routeTree.gen'
import { makeQueryClient } from '~/lib/queryClient'

/**
 * The navigation rail (#833): it lists no repositories, and Browse is its
 * current entry on every screen reached from it.
 */

const fetchMock = vi.fn()

const REPOS = [
  { id: 1, name: 'npmjs', kind: 'proxy', online: true, format: 'npm', url: 'http://localhost/repository/npmjs' },
]

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

beforeEach(() => {
  window.localStorage.setItem('forge.session.csrf', 'csrf')
  fetchMock.mockImplementation((input: RequestInfo | URL) => {
    const path = new URL(String(input), 'http://localhost').pathname
    if (path === '/auth/me' || path === '/admin/me') {
      return Promise.resolve(
        json({
          user: { id: 1, username: 'admin@example.com', is_admin: true, active: true },
          is_admin: true,
          roles: [],
        }),
      )
    }
    if (path === '/browse/repos') return Promise.resolve(json(REPOS))
    return Promise.resolve(json({ total: 0, items: [] }, path.startsWith('/browse') ? 200 : 404))
  })
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  window.localStorage.clear()
})

async function railAt(path: string) {
  const queryClient = makeQueryClient()
  const router = createRouter({
    routeTree,
    context: { queryClient },
    history: createMemoryHistory({ initialEntries: [path] }),
  })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  return within(await screen.findByRole('navigation', { name: 'Main' }))
}

function current(rail: BoundFunctions<typeof queries>): string[] {
  return rail
    .getAllByRole('link')
    // Its entries, not the lockup, which links home as well.
    .filter((link) => link.closest('li') && link.getAttribute('aria-current') === 'page')
    .map((link) => link.textContent ?? '')
}

describe('AppRail', () => {
  it('lists no repositories', async () => {
    const rail = await railAt('/')
    // The page has them by now; the rail does not.
    await within(screen.getByRole('main')).findByRole('link', { name: 'npmjs' })
    expect(rail.queryByText('npmjs')).toBeNull()
    expect(
      rail.getAllByRole('link').some((link) => link.getAttribute('href')?.startsWith('/repos/')),
    ).toBe(false)
  })

  it.each(['/', '/repos/npmjs', '/packages/npmjs/react', '/images/mcr/dotnet/runtime'])(
    'marks Browse as current on %s',
    async (path) => {
      expect(current(await railAt(path))).toEqual(['Browse'])
    },
  )

  it.each([
    ['/tokens', 'Your tokens'],
    ['/manage/repositories', 'Repositories'],
    ['/manage/settings/email', 'Email'],
  ])('does not mark Browse as current on %s', async (path, label) => {
    expect(current(await railAt(path))).toEqual([label])
  })
})
