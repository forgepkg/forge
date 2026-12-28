import { expect, test } from '@playwright/test'

import {
  adminBasic,
  createRepo,
  facts,
  openFromRail,
  pushNupkg,
  readFixture,
  signInSession,
  waitForPackage,
} from '../helpers'

/**
 * Create-a-repo flow + push-then-see-package.
 *
 * An admin creates a hosted repo through the UI; it appears in the repositories
 * list and its V3 index advertises PackagePublish. A `.nupkg` pushed via the
 * NuGet API then shows up under that repository in the folder-view Browse and
 * in package detail with its version and dependency groups.
 */

test.beforeEach(async ({ page }) => {
  await signInSession(page)
})

/**
 * Navigate (client-side) from Browse to the admin repositories list, the way a
 * user does (hard loads of /manage/* are covered in admin-deeplink.spec.ts).
 */
async function gotoRepositoriesList(page: import('@playwright/test').Page) {
  await page.goto('/')
  await openFromRail(page, 'Repositories')
  await expect(page).toHaveURL(/\/manage\/repositories$/)
}

/** Create a hosted, anon-readable repo through the real UI form. */
async function createHostedViaUi(
  page: import('@playwright/test').Page,
  name: string,
) {
  await gotoRepositoriesList(page)
  await page.getByRole('link', { name: /new repository/i }).click()
  await expect(page).toHaveURL(/\/manage\/repositories\/new/)

  await page.getByLabel(/^name$/i).fill(name)
  await page.getByLabel(/^kind$/i).selectOption('hosted')
  await page.getByLabel(/allow anonymous read/i).check()
  await page.getByRole('button', { name: /create repository/i }).click()

  // On success we navigate (client-side) to the new repo's edit page.
  await expect(page).toHaveURL(new RegExp(`/manage/repositories/${name}`))
}

test('admin creates a hosted repo via the UI and it appears in the list', async ({
  page,
  request,
}) => {
  const f = facts()
  const name = `uihosted${Date.now()}`

  await createHostedViaUi(page, name)

  // It shows in the repositories list.
  await gotoRepositoriesList(page)
  await expect(page.getByRole('main').getByRole('link', { name, exact: true })).toBeVisible()

  // And the V3 service index advertises PackagePublish (verified via the API).
  const idx = await request.get(`${f.baseUrl}/repository/${name}/index.json`)
  expect(idx.ok()).toBeTruthy()
  expect(JSON.stringify(await idx.json())).toContain('PackagePublish')
})

test('a pushed package appears in the repo folder view and in package detail', async ({
  page,
}) => {
  const repo = `pushseen${Date.now()}`

  await createHostedViaUi(page, repo)

  // Push the fixture .nupkg (Sample.Lib) via the NuGet API, then wait for the
  // browse index to reflect it (outbox/indexing is async).
  const bytes = readFixture('nuget/sample.lib.1.0.0.nupkg')
  const res = await pushNupkg(repo, bytes)
  expect([200, 201, 202, 204]).toContain(res.status)
  await waitForPackage(repo, 'Sample.Lib')

  // Folder view: open the repository from the Browse root, then search within
  // it — search is per repository now, so there is no cross-repo ambiguity.
  await page.goto('/')
  await page
    .getByRole('main')
    .getByRole('link', { name: new RegExp(`\\b${repo}\\b`) })
    .click()
  await expect(page).toHaveURL(new RegExp(`/repos/${repo}`))
  await page.getByRole('searchbox').fill('Sample.Lib')
  const pkgLink = page.getByRole('link', { name: /Sample\.Lib/ })
  await expect(pkgLink).toBeVisible({ timeout: 15_000 })

  // Package detail shows the version + a dependency.
  await pkgLink.click()
  await expect(page).toHaveURL(/\/packages\//)
  await expect(page.getByText(/Sample\.Lib/).first()).toBeVisible()
  // The pushed version is listed as published (1.2.3 normalized).
  await expect(
    page.getByRole('table', { name: 'Versions of Sample.Lib' }).getByRole('button', {
      name: '1.02.3',
    }),
  ).toBeVisible()
  // A dependency from the nuspec is rendered.
  await expect(page.getByText(/Newtonsoft\.Json/).first()).toBeVisible()
})

test('the repository screen says what it lists, and how to connect, also on a phone', async ({
  page,
}) => {
  await signInSession(page)
  const suffix = Date.now()
  const hosted = `viewh${suffix}`
  const proxy = `viewp${suffix}`
  const group = `viewg${suffix}`
  const upstream = facts().upstreamIndexUrl
  for (const body of [
    { name: hosted, kind: 'hosted' },
    { name: proxy, kind: 'proxy', remote_url: upstream },
    { name: group, kind: 'group' },
  ]) {
    expect((await createRepo(body)).status).toBe(201)
  }
  for (const [member, priority] of [
    [hosted, 20],
    [proxy, 10],
  ] as const) {
    const res = await fetch(`${facts().baseUrl}/admin/repositories/${group}/members`, {
      method: 'POST',
      headers: { authorization: adminBasic(), 'content-type': 'application/json' },
      body: JSON.stringify({ member, priority }),
    })
    expect(res.status).toBe(201)
  }

  await page.setViewportSize({ width: 375, height: 812 })
  const fits = async () =>
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
    ).toBeLessThanOrEqual(0)

  // An empty proxy explains itself, and finds a package by its name upstream.
  await page.goto(`/repos/${proxy}`)
  await expect(page.getByText('Nothing cached yet')).toBeVisible()
  await expect(page.getByText(upstream)).toBeVisible()
  await fits()
  await page.getByLabel('Search packages').fill('Sample.Lib')
  await page.getByRole('button', { name: 'Look up “Sample.Lib” upstream' }).click()
  await expect(page).toHaveURL(new RegExp(`/packages/${proxy}/sample\\.lib`))
  await expect(page.getByRole('table', { name: /^Versions of/ })).toBeVisible()
  await fits()

  // The group lists its members in order, and the package with its member.
  await page.goto(`/repos/${group}`)
  const members = page.getByRole('list', { name: 'Members, in the order they are asked' })
  await expect(members.getByRole('link')).toHaveText([hosted, proxy])
  const row = page.getByRole('row').filter({ hasText: /sample\.lib/i })
  await expect(row.getByRole('link', { name: proxy })).toBeVisible()
  await fits()

  // The client commands are a tab of their own, with a URL.
  await page.getByRole('tab', { name: 'Connect' }).click()
  await expect(page).toHaveURL(/view=connect/)
  await expect(page.getByRole('button', { name: 'Copy add-source command' })).toBeVisible()
  await fits()
  await page.goto('/')
  await fits()
})
