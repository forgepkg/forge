/**
 * How the traffic views name what the statistics count: countries,
 * autonomous systems, repositories, areas, shares.
 */

import { INTERNAL, INTERNAL_ASN, type TrafficOverview } from '~/api/traffic'

const regions = (() => {
  try {
    return new Intl.DisplayNames(undefined, { type: 'region' })
  } catch {
    return null
  }
})()

/**
 * A country's name from its ISO code (`DE` → Germany); `Internal` for the
 * internal networks, `Unknown` for none.
 */
export function countryName(code: string): string {
  if (!code) return 'Unknown'
  if (code === INTERNAL) return 'Internal'
  try {
    return regions?.of(code) ?? code
  } catch {
    return code
  }
}

/**
 * An autonomous system: `AS3320 Deutsche Telekom AG`; `Internal` for the
 * internal networks, `Unknown` for none.
 */
export function asnLabel(asn: number, org = ''): string {
  if (!asn) return 'Unknown'
  if (asn === INTERNAL_ASN) return 'Internal'
  return org ? `AS${asn} ${org}` : `AS${asn}`
}

/** A repository's name; what `""` stands for: requests to no repository. */
export function repositoryLabel(name: string): string {
  return name || 'No repository (web UI, APIs, sign-in)'
}

/** The areas outside the repositories (`forge_traffic::Area`), by id. */
const AREAS: Record<string, { label: string; hint: string }> = {
  ui: { label: 'Web UI', hint: 'Pages and their files' },
  'api-admin': { label: 'Admin API', hint: '/admin, from the admin screens and scripts' },
  'api-browse': { label: 'Browse API', hint: '/browse, from the pages that show repositories' },
  'api-account': { label: 'Account API', hint: "A user's session, sign-out and API tokens" },
  'sign-in': { label: 'Sign-in: login page', hint: 'Which ways to sign in there are' },
  'sign-in-password': { label: 'Sign-in: password', hint: 'Passwords entered on the login page' },
  'sign-in-sso': { label: 'Sign-in: single sign-on', hint: 'To and back from an identity provider' },
  'sign-in-cli': { label: 'Sign-in: command line', hint: 'npm login and device codes' },
  'sign-in-docker': { label: 'Sign-in: Docker', hint: '/v2/ and its token service, before a pull or push' },
  'sign-in-ci': { label: 'Sign-in: CI', hint: 'Trusted publishing, a job token for an API key' },
  'sign-in-invitation': { label: 'Sign-in: invitation', hint: 'Invitations opened and accepted' },
  'oidc-issuer': { label: 'OIDC issuer', hint: "Forge's own keys, read by identity providers" },
  unresolved: {
    label: 'Unknown repository or refused',
    hint: 'No such repository, or credentials refused before it was looked up',
  },
}

/**
 * What an area is called; `""` stands for the requests counted before Forge
 * told the areas apart. An id this version does not know is shown as it is.
 */
export function areaLabel(area: string): string {
  return AREAS[area]?.label ?? (area || repositoryLabel(''))
}

/** What an area holds, in a few words. */
export function areaHint(area: string): string | undefined {
  return area ? AREAS[area]?.hint : 'Counted before Forge told them apart'
}

/**
 * What a client used: its repositories, then the areas its other requests
 * asked for.
 */
export function usedLabel(repositories: string[], areas: string[]): string {
  return [...repositories.filter(Boolean), ...areas.map(areaLabel)].join(', ')
}

/**
 * The requests to URLs outside the repositories that the list of URLs leaves
 * out: past its length, or not told apart by an instance. The ones counted
 * before Forge kept the URLs (area `""`) are not among them.
 */
export function otherPaths({ areas, paths }: Pick<TrafficOverview, 'areas' | 'paths'>): {
  requests: number
  bytes: number
} {
  const sum = (of: 'requests' | 'bytes') =>
    areas.filter((a) => a.area).reduce((n, a) => n + a[of], 0) - paths.reduce((n, p) => n + p[of], 0)
  return { requests: sum('requests'), bytes: sum('bytes') }
}

/** The tone of a status badge: errors stand out, the rest does not. */
export function statusTone(status: number): 'ok' | 'neutral' | 'warn' | 'danger' {
  if (status >= 500) return 'danger'
  if (status >= 400) return 'warn'
  return status >= 200 && status < 300 ? 'ok' : 'neutral'
}

const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 })

/** `part` of `whole` as a percentage; an em dash without a whole. */
export function share(part: number, whole: number): string {
  return whole > 0 ? percent.format(part / whole) : '—'
}

/** A `YYYY-MM-DD` day as the locale writes a date (`Oct 30, 2026`). */
export function dayLabel(day: string | null | undefined): string {
  if (!day) return '—'
  const d = new Date(`${day}T00:00:00Z`)
  return Number.isNaN(d.getTime())
    ? day
    : d.toLocaleDateString(undefined, { dateStyle: 'medium', timeZone: 'UTC' })
}
