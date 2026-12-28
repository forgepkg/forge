import { httpClient } from '~/lib/httpClient'

/**
 * Admin repository CRUD + group-membership API.
 *
 * Types mirror the **real** Rust DTOs:
 *
 *  - `RepoView` (`crates/server/src/admin/repositories.rs`) is the password-free
 *    response shape. `upstream_password` is **never** returned; the boolean
 *    `has_upstream_password` reports whether one is stored, so the edit form can
 *    show a "set new password" affordance without ever populating the value.
 *  - `GET /admin/repositories` returns a **bare array** of `RepoView` (no
 *    `{ total, items }` envelope — the admin list is unpaginated).
 *  - `CreateRepo` / `UpdateRepo` are the request bodies. On update an absent
 *    field keeps the stored value; the nullable proxy fields (credentials,
 *    TTLs) are cleared by an explicit `null`. `kind` / `format` are not
 *    updatable.
 *  - Docker repositories (`format: "docker"`, served at `/v2/`) carry their
 *    own options — `host`, `additional_names`, `immutable_tags`,
 *    `latest_mutable`, `mutable_tags`, `writable_member` — which the server
 *    refuses on a NuGet repository (and `package_delay_seconds` /
 *    `allow_redeploy` on a docker one). Raw
 *    repositories (`format: "raw"`, served at `/repository/`) likewise —
 *    `deployment_policy`, `content_disposition`, `max_age_seconds`. npm
 *    repositories (`format: "npm"`, served at `/repository/`) take a hosted
 *    repository's `deployment_policy` (not `allow_redeploy`) and a group's
 *    `writable_member`. Both bodies reject unknown fields.
 *  - `MemberView` / `AddMember` / `UpdateMember`
 *    (`crates/server/src/admin/members.rs`) drive the group editor; `priority`
 *    is unique within a group (a duplicate → 409). A member may itself be a
 *    group; an add that would create a cycle or nest too deep → 409.
 *
 * All endpoints are admin-gated by the server; the UI only reaches them after
 * the `_app/admin` route guard confirms `is_admin`.
 */

/** Repository kind discriminator. */
export type RepoKind = 'hosted' | 'proxy' | 'group'

/** Password-free repository view (`RepoView`). */
export interface RepoView {
  id: number
  name: string
  format: string
  kind: string
  anonymous_read: boolean
  online: boolean
  /** Proxy upstream URL (`null` for hosted / group). */
  remote_url: string | null
  /** Proxy package-delay window in seconds (0 = no delay). */
  package_delay_seconds: number
  /**
   * Proxy: packages with another delay than `package_delay_seconds`, in
   * order; the first entry that matches a package decides. Empty otherwise.
   */
  package_delay_overrides?: PackageDelayOverride[]
  /** Proxy upstream basic-auth username, if set. */
  upstream_username: string | null
  /** Whether an upstream password is stored (the value is never returned). */
  has_upstream_password: boolean
  /** Proxy metadata cache TTL in seconds (`null` = server default). */
  metadata_ttl_seconds: number | null
  /** Proxy not-found cache TTL in seconds (`null` = server default). */
  not_found_ttl_seconds: number | null
  /** Hosted: allow re-pushing an existing version. */
  allow_redeploy: boolean
  /**
   * Group: when a package id exists in a hosted member, hide proxy members'
   * versions of it (dependency-confusion guard). Always `false` for
   * non-groups.
   */
  prefer_hosted: boolean
  /**
   * Group: package id prefixes (lowercase, e.g. `acme.`) never served from a
   * proxy member, even before a hosted member has the id. Empty otherwise.
   * A docker group's prefixes may name namespaces (`acme/`).
   */
  reserved_prefixes: string[]
  /**
   * Docker: a DNS name (e.g. `docker.example.com`) the repository also
   * answers on at the root (`<host>/<image>`). `null` when unset / NuGet.
   */
  host: string | null
  /**
   * Docker: names its images are reachable under by path next to `name`
   * (`<server>/<additional name>/<image>`). Empty when none / NuGet.
   */
  additional_names?: string[]
  /** Hosted docker: a pushed tag may not be moved to another manifest. */
  immutable_tags: boolean
  /** Hosted docker with `immutable_tags`: `latest` may still be moved. */
  latest_mutable: boolean
  /**
   * Hosted docker with `immutable_tags`: the patterns of the other tags that
   * may still be moved: a tag of any image (`10.*`), or an image and a tag
   * (`team/*:*`).
   */
  mutable_tags: string[]
  /** Docker group: the hosted member a push to the group goes to. */
  writable_member: string | null
  /**
   * Hosted: the largest push it accepts in bytes (docker: the largest blob);
   * `null` for its format's default (`FormatView.default_max_upload_bytes`).
   */
  max_upload_bytes: number | null
  /** Hosted raw: what an upload to an existing path does. `null` otherwise. */
  deployment_policy?: DeploymentPolicy | null
  /** Raw: files download (`attachment`) or display (`inline`). */
  content_disposition?: 'attachment' | 'inline' | null
  /**
   * Raw proxy: seconds a cached file is served before the upstream is asked
   * whether it changed (`0`: never). `null` otherwise.
   */
  max_age_seconds?: number | null
  /**
   * The settings of its format's own (`FormatView.options`), by name: apt's
   * `distribution`. Empty for formats without any.
   */
  options?: Record<string, string>
}

/**
 * One entry of a proxy's `package_delay_overrides`: the packages it matches
 * get `delay_seconds` (0: no delay; longer than the default holds them back
 * longer). Exactly one of `selector` (a content selector's name, whose
 * include/exclude globs match) and `pattern` (a glob on the lowercased
 * package id, in the selectors' syntax) is set.
 */
export interface PackageDelayOverride {
  selector?: string
  pattern?: string
  delay_seconds: number
}

/**
 * A version released from a proxy's package delay early (`ReleaseView` of
 * `crates/server/src/admin/package_delay.rs`).
 */
export interface DelayRelease {
  /** The package id, lowercased as the proxy stores it. */
  package: string
  /** The normalized version. */
  version: string
  /** Why it was released early. */
  reason: string
  /** The administrator who released it (an audit label). */
  released_by: string
  released_at: string
  /**
   * Whether the proxy has seen the version upstream yet; a release of one it
   * has not seen applies once it does.
   */
  seen: boolean
}

/** A hosted raw repository's deployment policy, as Nexus'. */
export type DeploymentPolicy = 'allow_redeploy' | 'disable_redeploy' | 'read_only'

/** `POST /admin/repositories` request body (`CreateRepo`). */
export interface CreateRepo {
  name: string
  kind: RepoKind
  /** A format id of `GET /admin/formats`; defaults to `nuget` server-side. */
  format?: string
  anonymous_read?: boolean
  online?: boolean
  // Proxy fields:
  remote_url?: string | null
  package_delay_seconds?: number
  /** Proxy (with a package delay) only. */
  package_delay_overrides?: PackageDelayOverride[]
  upstream_username?: string | null
  upstream_password?: string | null
  metadata_ttl_seconds?: number | null
  not_found_ttl_seconds?: number | null
  // Hosted field:
  allow_redeploy?: boolean
  // Group fields:
  prefer_hosted?: boolean
  reserved_prefixes?: string[]
  // Docker fields (refused for NuGet repositories):
  /** Any docker kind: a DNS name the repository answers on by itself. */
  host?: string
  /** Any docker kind: names its images are reachable under next to `name`. */
  additional_names?: string[]
  /** Hosted docker only. */
  immutable_tags?: boolean
  /** Hosted docker only (meaningful with `immutable_tags`). */
  latest_mutable?: boolean
  /** Hosted docker only (meaningful with `immutable_tags`). */
  mutable_tags?: string[]
  /** Docker group only: name of a hosted docker repository pushes go to. */
  writable_member?: string
  /** Hosted only: the largest push it accepts, in bytes. Absent: the default. */
  max_upload_bytes?: number
  // Raw fields (refused for other formats):
  /** Hosted raw only. Absent: `disable_redeploy`. */
  deployment_policy?: DeploymentPolicy
  /** Raw only. Absent: `attachment`. */
  content_disposition?: 'attachment' | 'inline'
  /** Raw proxy only. Absent: a day. */
  max_age_seconds?: number
  /** The settings of the format's own (`FormatView.options`), by name. */
  options?: Record<string, string>
}

/**
 * `PUT /admin/repositories/{name}` request body (`UpdateRepo`). Every field is
 * optional; an absent field keeps the stored value. For `upstream_username`,
 * `upstream_password`, `metadata_ttl_seconds` and `not_found_ttl_seconds`:
 * absent = keep, `null` = clear (a TTL reverts to the server default), a value
 * = set. Changing `remote_url` to a different origin without a new
 * `upstream_password` makes the server drop the stored credentials. `kind` /
 * `format` are identity columns and are not updatable. The docker options
 * follow the same rules (`host` / `writable_member`: `null` clears) and are a
 * 400 on a NuGet repository.
 */
export interface UpdateRepo {
  name?: string
  anonymous_read?: boolean
  online?: boolean
  remote_url?: string | null
  package_delay_seconds?: number
  /** Proxy only; replaces the whole list (`[]` clears it). */
  package_delay_overrides?: PackageDelayOverride[]
  upstream_username?: string | null
  upstream_password?: string | null
  metadata_ttl_seconds?: number | null
  not_found_ttl_seconds?: number | null
  allow_redeploy?: boolean
  prefer_hosted?: boolean
  /** Replaces the whole list; `[]` clears it. */
  reserved_prefixes?: string[]
  /** Docker only; `null` clears it. */
  host?: string | null
  /** Docker only; replaces the whole list (`[]` clears it). */
  additional_names?: string[]
  /** Hosted docker only. */
  immutable_tags?: boolean
  /** Hosted docker only. */
  latest_mutable?: boolean
  /** Hosted docker only; replaces the whole list, `[]` clears it. */
  mutable_tags?: string[]
  /** Docker group only; `null` clears it (pushes to the group are refused). */
  writable_member?: string | null
  /** Hosted only; `null` clears it (the format's default applies). */
  max_upload_bytes?: number | null
  /** Hosted raw only. */
  deployment_policy?: DeploymentPolicy
  /** Raw only. */
  content_disposition?: 'attachment' | 'inline'
  /** Raw proxy only; `null` clears it (a day). */
  max_age_seconds?: number | null
  /** Each one given is set (`null` clears one that is not required). */
  options?: Record<string, string | null>
}

/**
 * A package format (`FormatView` of `GET /admin/formats`): apt, Docker / OCI,
 * NuGet, npm and raw, each as its crate describes it.
 */
export interface FormatView {
  /** The format id (`RepoView.format`). */
  id: string
  /** Display name. */
  name: string
  /** The repository kinds it supports (apt has no groups). */
  kinds: RepoKind[]
  /** One line on what the format serves. */
  description?: string
  /** The upload limit of its hosted repositories without one of their own. */
  default_max_upload_bytes?: number
  /** The largest upload limit a repository may be given; `null`: unbounded. */
  max_upload_bytes_limit?: number | null
  /** The settings of the format's own its repositories carry (apt's distribution). */
  options?: FormatOption[]
  /** Its hosted repositories keep indexes signed with keys of their own (apt). */
  signed_indexes?: boolean
}

/** A setting of a format's own (`OptionView`). */
export interface FormatOption {
  name: string
  label: string
  description: string
  /** The repository kinds that take it. */
  kinds: RepoKind[]
  /** Whether every repository of those kinds sets it. */
  required: boolean
  /** An example value, for the form's placeholder. */
  example: string
  /**
   * How the form takes it: a line of `text` (the default), or a `switch`,
   * whose value is `"true"` when it is on and absent when it is off.
   */
  input?: 'text' | 'switch'
}

/** The options of `format` a repository of `kind` takes. */
export function optionsFor(format: FormatView | undefined, kind: RepoKind): FormatOption[] {
  return (format?.options ?? []).filter((option) => option.kinds.includes(kind))
}

/**
 * An OpenPGP key that signs a repository's indexes (`KeyView` of
 * `/admin/repositories/{name}/signing-keys`); its secret is never returned.
 */
export interface SigningKey {
  /** The primary key's fingerprint, uppercase hex. */
  fingerprint: string
  algorithm: string
  user_id: string
  /** The ASCII-armored public key. */
  public_key: string
  /**
   * When the key stops signing, or stopped (an imported key may expire; a
   * generated one never does): `null` is never.
   */
  expires_at: string | null
  created_at: string
}

/** `POST …/signing-keys`: `{}` generates a key, `secret_key` imports one. */
export interface AddSigningKey {
  generate?: boolean
  /** An ASCII-armored OpenPGP secret key. */
  secret_key?: string
  passphrase?: string
}

/**
 * `POST /admin/repositories/{name}/proxy-cache/invalidate` request body
 * (`InvalidateBody`): without `package`, the whole proxy's cache.
 */
export interface InvalidateProxyCache {
  /** A package id (a docker proxy: an image name, e.g. `library/nginx`). */
  package?: string
}

/** What a proxy cache invalidation removed (`Invalidated`). */
export interface ProxyCacheInvalidated {
  /** Remembered upstream "not found" answers removed (NuGet). */
  not_found_cleared: number
  /** Cached tags due for re-validation against the upstream (docker). */
  tags_expired: number
  /** Cached files due for re-validation against the upstream (raw). */
  files_expired?: number
  /**
   * Upstream documents the proxy stored for every instance (npm packuments,
   * NuGet registrations and listings) that were deleted.
   */
  documents_dropped: number
}

/** A group member view (`MemberView`). */
export interface MemberView {
  name: string
  kind: string
  priority: number
  /**
   * Owns the group's package ids: once any member is an owner, only owners
   * hide proxy versions (`prefer_hosted`) and serve reserved prefixes. Set
   * with `PATCH .../members/{member}` (the members screen's owner toggle); a
   * proxy cannot be an owner (400), and an owner must be unflagged before
   * it can be removed (409).
   */
  owner: boolean
  /**
   * The package ids the group asks this member about: glob patterns
   * (`@fortawesome/*`, `Envisia.*`), a content selector's syntax, matched
   * case-insensitively. Empty: every id. A pattern without a wildcard must be
   * a package id of the group's format, and groups of files (raw) take none
   * (400 both).
   */
  packages: string[]
}

/** `POST /admin/repositories/{name}/members` request body (`AddMember`). */
export interface AddMember {
  member: string
  priority: number
  owner?: boolean
  packages?: string[]
}

/**
 * `PATCH /admin/repositories/{name}/members/{member}` body (`UpdateMember`):
 * each field given is changed, an absent one kept.
 */
export interface UpdateMember {
  owner?: boolean
  packages?: string[]
}

export interface TrustedPublisherCondition {
  claim: string
  any_of: string[]
}

export interface TrustedPublisherBody {
  name: string
  description: string
  realm: string
  packages: { includes: string[]; excludes: string[] }
  conditions: TrustedPublisherCondition[]
  actions: ('write' | 'delete')[]
}

export interface TrustedPublisherView extends TrustedPublisherBody {
  id: number
  realm_id: number
  issuer: string
}

/**
 * Query-key factory for the repository resource. Arrays from one factory so
 * list / detail / members invalidation share stable, structured keys.
 */
export const repoKeys = {
  all: () => ['repositories'] as const,
  list: () => ['repositories', 'list'] as const,
  detail: (name: string) => ['repositories', 'detail', name] as const,
  members: (name: string) => ['repositories', 'members', name] as const,
  signingKeys: (name: string) => ['repositories', 'signing-keys', name] as const,
  trustedPublishers: (name: string) =>
    ['repositories', 'trusted-publishers', name] as const,
  delayReleases: (name: string) => ['repositories', 'delay-releases', name] as const,
}

/** Query key of the installed formats. */
export const formatKeys = {
  list: () => ['formats'] as const,
}

/** `GET /admin/formats` — the formats repositories can be created with. */
export function fetchFormats(signal?: AbortSignal): Promise<FormatView[]> {
  return httpClient.get<FormatView[]>('/admin/formats', { signal })
}

/** `GET /admin/repositories` — bare array of all repositories. */
export function fetchRepositories(signal?: AbortSignal): Promise<RepoView[]> {
  return httpClient.get<RepoView[]>('/admin/repositories', { signal })
}

/** `GET /admin/repositories/{name}` — one repository's detail. */
export function fetchRepository(
  name: string,
  signal?: AbortSignal,
): Promise<RepoView> {
  return httpClient.get<RepoView>(
    `/admin/repositories/${encodeURIComponent(name)}`,
    { signal },
  )
}

/** `POST /admin/repositories` — create a repository (201 → the created view). */
export function createRepository(body: CreateRepo): Promise<RepoView> {
  return httpClient.post<RepoView>('/admin/repositories', body)
}

/** `PUT /admin/repositories/{name}` — partial update (→ the updated view). */
export function updateRepository(
  name: string,
  body: UpdateRepo,
): Promise<RepoView> {
  return httpClient.put<RepoView>(
    `/admin/repositories/${encodeURIComponent(name)}`,
    body,
  )
}

/** `DELETE /admin/repositories/{name}` — delete a repository (204). */
export function deleteRepository(name: string): Promise<void> {
  return httpClient.delete<void>(
    `/admin/repositories/${encodeURIComponent(name)}`,
  )
}

/**
 * `POST /admin/repositories/{name}/proxy-cache/invalidate` — make a proxy ask
 * its upstream again: forgets its "not found" answers (of one package, or of
 * all), its cached listings and documents, and re-validates docker tags.
 * Downloaded packages stay cached.
 */
export function invalidateProxyCache(
  name: string,
  body: InvalidateProxyCache,
): Promise<ProxyCacheInvalidated> {
  return httpClient.post<ProxyCacheInvalidated>(
    `/admin/repositories/${encodeURIComponent(name)}/proxy-cache/invalidate`,
    body,
  )
}

/**
 * `DELETE /admin/repositories/{name}/files?path=<path>` — evict a file a
 * proxy cached from its upstream (a path ending in `/`: a directory and
 * every file below it). The next download fetches it from the upstream
 * again.
 */
export function deleteCachedFiles(
  name: string,
  path: string,
): Promise<{ deleted: number }> {
  return httpClient.delete<{ deleted: number }>(
    `/admin/repositories/${encodeURIComponent(name)}/files`,
    { query: { path } },
  )
}

/** `GET /admin/repositories/{name}/delay-releases` — a proxy's early releases, newest first. */
export function fetchDelayReleases(
  name: string,
  signal?: AbortSignal,
): Promise<DelayRelease[]> {
  return httpClient.get<DelayRelease[]>(
    `/admin/repositories/${encodeURIComponent(name)}/delay-releases`,
    { signal },
  )
}

function releasePath(name: string, id: string, version: string): string {
  return `/admin/repositories/${encodeURIComponent(name)}/packages/${encodeURIComponent(
    id,
  )}/versions/${encodeURIComponent(version)}/release-delay`
}

/**
 * `POST …/packages/{id}/versions/{version}/release-delay` — release one
 * version from a proxy's package delay now (a reason is required). A version
 * the proxy has not seen yet can be released too; the release applies once
 * it does. Releasing a released version again keeps the first release.
 */
export function releaseFromDelay(
  name: string,
  id: string,
  version: string,
  reason: string,
): Promise<DelayRelease> {
  return httpClient.post<DelayRelease>(releasePath(name, id, version), { reason })
}

/** `DELETE …/release-delay` — withdraw a release: the version waits out its delay again. */
export function withdrawDelayRelease(
  name: string,
  id: string,
  version: string,
): Promise<void> {
  return httpClient.delete<void>(releasePath(name, id, version))
}

/** `GET /admin/repositories/{name}/members` — a group's ordered members. */
export function fetchMembers(
  name: string,
  signal?: AbortSignal,
): Promise<MemberView[]> {
  return httpClient.get<MemberView[]>(
    `/admin/repositories/${encodeURIComponent(name)}/members`,
    { signal },
  )
}

/** `POST /admin/repositories/{name}/members` — add a member (201, no body). */
export function addMember(name: string, body: AddMember): Promise<void> {
  return httpClient.post<void>(
    `/admin/repositories/${encodeURIComponent(name)}/members`,
    body,
  )
}

/** `DELETE /admin/repositories/{name}/members/{member}` — remove a member (204). */
export function removeMember(name: string, member: string): Promise<void> {
  return httpClient.delete<void>(
    `/admin/repositories/${encodeURIComponent(name)}/members/${encodeURIComponent(member)}`,
  )
}

/**
 * `PATCH /admin/repositories/{name}/members/{member}` — set `owner` and/or
 * `packages` (204).
 */
export function updateMember(
  name: string,
  member: string,
  body: UpdateMember,
): Promise<void> {
  return httpClient.patch<void>(
    `/admin/repositories/${encodeURIComponent(name)}/members/${encodeURIComponent(member)}`,
    body,
  )
}

export function fetchTrustedPublishers(
  name: string,
  signal?: AbortSignal,
): Promise<TrustedPublisherView[]> {
  return httpClient.get<TrustedPublisherView[]>(
    `/admin/repositories/${encodeURIComponent(name)}/trusted-publishers`,
    { signal },
  )
}

export function createTrustedPublisher(
  name: string,
  body: TrustedPublisherBody,
): Promise<TrustedPublisherView> {
  return httpClient.post<TrustedPublisherView>(
    `/admin/repositories/${encodeURIComponent(name)}/trusted-publishers`,
    body,
  )
}

export function updateTrustedPublisher(
  name: string,
  id: number,
  body: TrustedPublisherBody,
): Promise<TrustedPublisherView> {
  return httpClient.put<TrustedPublisherView>(
    `/admin/repositories/${encodeURIComponent(name)}/trusted-publishers/${id}`,
    body,
  )
}

export function deleteTrustedPublisher(name: string, id: number): Promise<void> {
  return httpClient.delete<void>(
    `/admin/repositories/${encodeURIComponent(name)}/trusted-publishers/${id}`,
  )
}

/** `GET /admin/repositories/{name}/signing-keys` — the keys that sign its indexes. */
export function fetchSigningKeys(name: string, signal?: AbortSignal): Promise<SigningKey[]> {
  return httpClient.get<SigningKey[]>(
    `/admin/repositories/${encodeURIComponent(name)}/signing-keys`,
    { signal },
  )
}

/** `POST /admin/repositories/{name}/signing-keys` — generate or import a key (201). */
export function addSigningKey(name: string, body: AddSigningKey): Promise<SigningKey> {
  return httpClient.post<SigningKey>(
    `/admin/repositories/${encodeURIComponent(name)}/signing-keys`,
    body,
  )
}

/** `DELETE /admin/repositories/{name}/signing-keys/{fingerprint}` (204; 409 for the last key). */
export function deleteSigningKey(name: string, fingerprint: string): Promise<void> {
  return httpClient.delete<void>(
    `/admin/repositories/${encodeURIComponent(name)}/signing-keys/${encodeURIComponent(fingerprint)}`,
  )
}
