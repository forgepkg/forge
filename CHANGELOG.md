# Changelog

All notable changes to Forge are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/): breaking changes come only in a
major release, and each one is called out under **Upgrade notes**.

The release workflow publishes the section whose heading matches the tag
(`## [1.0.0]` for `v1.0.0`) as the GitHub release notes. Entries for changes
not released yet are fragments under [docs/changes/](docs/changes/README.md)
until the release folds them in.

## [Unreleased]

## [2.2.0]

### Upgrade notes

- A version now records when it was unlisted (`component.unlisted_at`, kept
  by a database trigger on every path that unlists), for retention's
  `unlisted_for_days`. The upgrade gives versions that are unlisted already
  the time of their last change (`updated_at`): every way of unlisting set it
  then, so it is never earlier than the unlisting, and a version changed
  after it was unlisted counts from that later change. A content selector a
  retention rule names can no longer be deleted (409) until no rule names it.
  Policies stored before keep running as they did.
  ([#185](https://github.com/forgepkg/forge/issues/185))
- A `forge.toml` copied from `forge.toml.example` sets `max_entries = 10000`
  and `max_central_directory_bytes = 16777216` under `[nuget]`, which keep the
  old limits: delete the two lines, or raise them, to take the new defaults
  (1 000 000 entries, a 256 MiB zip directory).
  ([#619](https://github.com/forgepkg/forge/issues/619))
- Forge requires PostgreSQL 18 or newer; it asked for 15 or newer before. On
  PostgreSQL 15 to 17, upgrade PostgreSQL first (`pg_upgrade`, or a dump and
  restore), then Forge: Forge does not check the server's version, and on an
  older server a query that uses what 18 added fails. The in-cluster PostgreSQL
  of the Helm chart and of the kustomize component runs 18 already.
  ([#637](https://github.com/forgepkg/forge/issues/637))
- Imports drop the Nexus name. The `nexus_import` and `nexus_import_item`
  tables are `repository_import` and `repository_import_item`. In the admin
  API's import view, `url` is the source (a feed's service index or a
  registry), `nexus_version` is `source_server` (the `Server` header the
  source answered with), and `source_repository`, `registry_url` and the
  progress's `assets` and `size` are gone; `names` and `source_total` are new.
  The previous request, a Nexus `url` and `repository` (and `registry_url`),
  is still accepted. An import stored before the upgrade still lists; resumed,
  its scan starts again, because its cursor was a Nexus `continuationToken`,
  and what it copied already comes out `identical`. Nexus' REST API is no
  longer read, so a version's last download and uploader in Nexus are not
  carried over.
  ([#642](https://github.com/forgepkg/forge/issues/642))
- The **Accept passwords over HTTP Basic on the feeds** setting
  (`allow_password_basic` in `/admin/settings/auth`) is gone: the upgrade
  copies its value onto the local realm's new **Accept passwords from clients
  (HTTP Basic)** (`accept_client_passwords`, **Admin → Authentication**), and
  `PUT /admin/settings/auth` refuses the key. Credential-forwarding realms
  accept their users' passwords from clients, as before. With
  `allow_password_basic` off, the local realm's passwords were accepted over
  Basic anyway while a credential-forwarding realm was enabled; now they are
  not, and local users sign their clients in with tokens unless the local
  realm is set to accept passwords. Scripts that set `allow_password_basic`
  set the realm instead (`PATCH /admin/realms/{id}`).
  ([#647](https://github.com/forgepkg/forge/issues/647))
- Forge always serves the web UI: `web.enabled` was removed. A configuration
  that sets `enabled = false` under `[web]`, or `FORGE_WEB__ENABLED=false`,
  refuses to start: remove the setting. A leftover `enabled = true` changes
  nothing. A deployment without the web UI lacked the administration screens,
  the page on which an invited user chooses their password and the page that
  approves an `npm login` in the browser.
  ([#652](https://github.com/forgepkg/forge/issues/652))
- The upgrade gives the built-in `reader` role to every user who did not hold
  `writer`: they read every repository from then on. Administrators get it
  too, so one whose identity provider or upstream later takes `admin` away
  stays a reader, as an account created after the upgrade does. Service
  accounts keep only their own roles (Roles only). A role an administrator
  had named `reader` is renamed `reader-<id>`, its grants and members kept.
  `POST /admin/users` without a `role` now makes a user a reader and a
  service account roles only; `"role": "roles_only"` gives no built-in role.
  A realm that creates accounts makes them readers unless its **Access level
  of new accounts** is set to Roles only.
  ([#733](https://github.com/forgepkg/forge/issues/733))
- A workload-identity rule that named a role an administrator had named
  `reader` names it under its new name, `reader-<id>`, too, so the CI jobs it
  matches keep that role's grants instead of the built-in `reader`'s (every
  repository). The keys those realms' jobs exchanged before the upgrade stop
  working with the change; the jobs exchange their ID tokens again. A rule
  that names `reader` while no role of that name exists, for example because
  the role was deleted, refused the jobs it matched until now; from the
  upgrade on it grants the built-in `reader`, every repository. Before
  upgrading, check the rules of each workload-identity realm under **Admin →
  Authentication**, and point such a rule at a role that exists or remove it.
  ([#749](https://github.com/forgepkg/forge/issues/749))
- `POST /admin/users` with an explicit `"role": "reader"` now gives the new
  account the built-in `reader` role, read on every repository, private ones
  included. In 2.1 `reader` meant no built-in role, and the service-account
  form and API examples sent it: a provisioning script or Terraform module
  written for 2.1 that creates a service account with `"kind": "service"` and
  `"role": "reader"` succeeds as before, and the account now reads every
  repository instead of only what its own roles grant. The service accounts
  that exist at the upgrade are not widened, only the ones created after it.
  Change such requests to send `"role": "roles_only"`, or to leave `role` out,
  which means the same for a service account. Make the change together with
  the upgrade: 2.1 does not accept `roles_only`. `PATCH /admin/users/{id}`
  takes no `role`, so it is not affected.
  ([#755](https://github.com/forgepkg/forge/issues/755))
- From the upgrade on, every instance counts the requests it serves for
  **Admin → Traffic** and records the client address of each, without an
  administrator turning anything on. The addresses are personal data (under
  the GDPR, for one): an IPv6 client is kept by its /64 alone, and the
  statistics, addresses included, are kept 14 days by default. Turn
  **Client addresses** or **Count requests** off, or set another retention,
  under **Admin → Traffic → Settings** (`/admin/settings/traffic`); with
  addresses off, requests are still counted by repository, country and
  autonomous system.
  ([#758](https://github.com/forgepkg/forge/issues/758))
- Two of the upgrade's migrations reach the 2.1 instances that still serve
  during a rolling restart; upgrade in a quiet window. The migration that
  adds `component.unlisted_at` locks `component` (`ACCESS EXCLUSIVE`) and,
  before it commits, writes the column on every unlisted version: until then
  every query on `component` waits, from every instance, the 2.1 ones
  included. It is brief on most installs and takes longest where many
  versions are unlisted, as on a NuGet repository, where a client's delete
  unlists (`SELECT count(*) FROM component WHERE NOT listed` counts the rows
  it writes). The rename of `nexus_import` to `repository_import` takes the
  table away from the 2.1 instances: until the last one is replaced, its
  import worker logs `relation "nexus_import" does not exist` every few
  seconds and its import API fails with the same error, and an import running
  on it stops there. Let running imports finish, or cancel them, before the
  upgrade, and start none until every instance runs 2.2.0. An import caught
  by the upgrade stays `running` and is continued by a 2.2.0 instance once
  its lease has run out (two minutes), as a resumed one is.
  ([#764](https://github.com/forgepkg/forge/issues/764))
- **Stop every 2.1 instance before the first 2.2.0 instance starts**, rather
  than rolling the upgrade. The first 2.2.0 instance migrates the database,
  and 2.1 instances that still serve then go wrong in three ways. They sign
  no one in through a credential-forwarding realm: 2.2.0 writes the new
  `accept_client_passwords` setting into the realm of `[auth.upstream_basic]`
  when it first starts (and into any such realm it saves), 2.1 cannot read
  the realm then and skips it ("credential-forwarding realm skipped"), and
  its users get 401 from those instances. An image retention policy saved on
  2.2.0 with a glob in `protected_tags` deletes, when a 2.1 instance runs it,
  the old tags the glob protects, since 2.1 reads `release-*` as a tag's
  name; 2.1 also ignores the package delay's per-package overrides. And an
  account a 2.1 instance creates (an OIDC or trusted-header first sign-in) or
  sets to Reader gets no built-in `reader` role, which the upgrade gives only
  to the accounts that exist when it runs: on 2.2.0 it is Roles only and
  reads nothing. With the Helm chart, upgrade with
  `--set strategy.type=Recreate` or scale the deployment to zero first; with
  the Kubernetes manifests, scale the `forge` deployment to zero before
  applying 2.2.0. After an upgrade that rolled, look in **Admin → Users** for
  accounts created meanwhile whose access level is Roles only.
  ([#788](https://github.com/forgepkg/forge/issues/788))
- `yarn npm login` (Yarn 2+) and `npm login --auth-type=legacy` take a local
  account's password only while the local realm's **Accept passwords from
  clients (HTTP Basic)** is on, as the feeds do. In 2.1 these logins took it
  whatever `allow_password_basic` said. The upgrade sets the local realm's
  setting from `allow_password_basic`, which was off by default, so on such an
  install these logins answer 401 for every local account after the upgrade;
  accounts of a credential-forwarding realm sign in as before. Turn the
  setting on for the local realm under **Admin → Authentication**, or sign npm
  in with the browser (`npm login`) or a token from the web UI.
  ([#793](https://github.com/forgepkg/forge/issues/793))
- From the upgrade on, a request that names the role `reader` gets the
  built-in `reader`, which reads every repository, and no longer the role an
  administrator had named `reader`, now `reader-<id>`. Nothing errors:
  `PUT /admin/users/{id}/roles` with `{"role": "reader"}` succeeds and gives
  the account read on every repository, so a script, Terraform module or
  runbook written for 2.1 that assigns that role by name, or looks its id up
  by name in `GET /admin/roles`, widens what its accounts read. Creating a
  role named `reader` (`POST /admin/roles`) answers 409, since the built-in
  role holds the name; a script that takes the 409 for "the role exists"
  goes on with the built-in one. Before upgrading, change such requests to
  pass the role's `role_id`, which the upgrade keeps, or after it to name
  `reader-<id>`. `GET /admin/roles` and **Admin → Roles** list the renamed
  role under its new name.
  ([#822](https://github.com/forgepkg/forge/issues/822))
- `GET /admin/formats` no longer reports a `version` for each format: the
  formats are part of Forge and have its version, which `GET /version`
  reports.
- Upgrades to 2.2.0 are from 2.1.0 on. A 2.0.0 install upgrades to the latest
  2.1 release first.

### Features

- Once a token is created under **Your tokens** (or on an account's page under
  **Admin → Users** and **Admin → Service accounts**), the page shows how to
  use it, with the token and the account's username filled in, for a
  repository it reaches: `docker login` and `helm registry login`, `npm config
  set` with the `.npmrc` and `.yarnrc.yml` lines, `dotnet nuget add source`,
  `dotnet nuget push` and a `NuGet.config`, `curl` with the token as the
  password or as a Bearer token, and apt's `auth.conf.d` entry. The tokens a
  user creates or revokes in the web UI, and the sign-ins of the web UI
  (password and OIDC, also those refused), are audit-logged (`forge::audit`),
  like the client logins already were. A new page,
  [docs/nuget.md](docs/nuget.md), connects NuGet clients, and
  [docs/raw.md](docs/raw.md#logging-in) says how curl and other HTTP clients
  log in.
  ([#39](https://github.com/forgepkg/forge/issues/39))
- The login screen remembers the accounts signed in on a device and offers them
  the next time, like Microsoft's "Pick an account": one click continues at the
  password step, or at the identity provider, which now gets the account as
  `login_hint` and does not ask for it again (the email typed into the
  identifier-first form is passed the same way). **Use another account** shows
  the usual form, and an account can be forgotten. The browser keeps at most
  five, never a password or a session. Kiosks and shared computers turn it off
  with **Remember accounts on the login screen** under **Admin → Settings**
  (`remember_accounts` in `/admin/settings/auth`).
  ([#115](https://github.com/forgepkg/forge/issues/115))
- apt repositories for Debian and Ubuntu packages (`"format": "apt"`, served at
  `/repository/<name>/` like Nexus'): hosted repositories take `.deb` uploads
  (Nexus' `curl --data-binary` `POST`, a form or a `PUT`) and publish them as
  one distribution, the repository's `distribution` option, with `InRelease`,
  `Release.gpg` and `Packages` indexes (also `.gz`, `.xz` and `by-hash`) signed
  by Ed25519 keys of the repository's own, which **Admin → Repositories**
  generates, imports and rotates; proxies cache a Debian or Ubuntu mirror's
  distribution, passing its signed indexes on unchanged and checking packages
  against them. Each repository's page shows its `sources.list` line, its key
  and its `auth.conf.d` entry, and browses its distribution by component and
  architecture ([apt repositories](docs/apt.md)).
  ([#176](https://github.com/forgepkg/forge/issues/176))
- A proxy's package delay has per-package overrides and early releases.
  `package_delay_overrides`, edited under the proxy's **Package delay**, is an
  ordered list of other delays: the first entry that matches a package, by a
  content selector (`"selector": "trusted-vendors"`) or by a glob of its own
  (`"pattern": "Microsoft.*"`), decides its delay. `0` exempts trusted
  publishers, a longer value holds a package back longer, and every other
  package keeps `package_delay_seconds`. An administrator can also release one
  version early, with a reason, from **Release now** on the package's page or
  `POST /admin/repositories/{name}/packages/{id}/versions/{version}/release-delay`:
  it is served at once while the package's other versions keep their delay, a
  version the upstream has not published yet included. Listings,
  registration, search and downloads honour both, and a change applies at
  once, without waiting for the metadata TTL. A content selector an override
  names cannot be deleted. See [docs/package-delay.md](docs/package-delay.md).
  ([#184](https://github.com/forgepkg/forge/issues/184))
- Retention policies run on a cron schedule in a time zone (`schedule`,
  `schedule_timezone`: `0 3 * * *` in `Europe/Berlin` runs at 03:00 Berlin
  time, summer and winter), as an alternative to `min_run_interval_seconds`,
  and `max_run_seconds` stops a run at the end of its window, the next run
  going on with the rest; Run now still runs at once, and the Retention
  screen shows the schedule, the next run and a draft's next run times. This
  holds for package, raw file and image policies. Package rules gain the
  triggers `prerelease_superseded_for_days` (a prerelease once a release that
  comes after it has been out N days), `unlisted_for_days` (delete what was
  unlisted N days ago) and `max_versions_per_package` (a pure count, on proxy
  rules too), and the filters `version_pattern` / `exclude_version_pattern`
  (globs on the version), `selector` (a content selector, which cannot be
  deleted while a rule names it) and `release_type: snapshots`; image rules
  gain `tag_pattern` / `exclude_tag_pattern` and globs in `protected_tags`.
  Protections win over every trigger, the preview shows each decision's
  reason, and the Retention screen edits every field. The format contract
  gets retention hooks (`version_class`, `retention_partition`) so a format
  says what a prerelease, a snapshot and "the newest N" are; `docs/retention.md`
  lists every rule with examples.
  ([#185](https://github.com/forgepkg/forge/issues/185))
- Forge can be reached under further host names, such as the old Nexus host
  pointed at Forge, with URLs rendered for that host: `server.alias_base_urls`
  lists them (`["https://nexus.example.com"]`). A request whose `Host` names an
  alias gets the client protocols' URLs on it: a NuGet service index lists its
  resources there, an npm packument its tarballs, and the registry names
  `https://<alias>/v2/token` as its token realm and the alias as its service,
  so a client configured with the alias (`dotnet restore`, `docker login`,
  `helm pull`) never needs the public host. Any other `Host` keeps URLs on `public_base_url`. The
  web UI, sign-in, cookies and connect snippets stay on `public_base_url`, and
  a web UI page requested on an alias is redirected there. An alias counts as
  one of the server's own names for the trusted-header realms, and no docker
  repository may have it as its host (the admin API refuses one, startup fails
  while one does). **Admin → System** shows the public URL and the aliases.
  See [docs/deployment.md](docs/deployment.md#further-host-names-aliases).
  ([#312](https://github.com/forgepkg/forge/issues/312))
- Workload identity: a rule of a self-managed issuer can take every project of
  the issuer (`"issuer_wide": true`, **Every project of this issuer** in the
  realm's rules), so every CI job of a self-managed GitLab can restore without
  a list of namespace or project IDs to keep current. Such a rule needs no
  identity condition (conditions such as `ref_protected` may narrow it), must
  come after every other rule, and is refused for GitHub Actions and
  GitLab.com. A job it matched holds its role's grants capped at `read`, with
  the CI token, an exchanged key and registry tokens alike; a rule for a
  project ahead of it, or a trusted publisher, still lets a project publish.
  Realms without such a rule keep their keys on upgrade.
  ([#626](https://github.com/forgepkg/forge/issues/626))
- The rules of a workload-identity realm can be edited as JSON in the web UI:
  **Edit as JSON**, in the realm's **Rules**, shows them as the admin API takes
  them, to copy into another realm or another Forge, and replaces them with
  pasted ones: the rules, a realm's config or a whole realm (the guides'
  examples paste as they are), or one rule. JSON it cannot read is reported
  with where it is (`rules[2].conditions[0].any_of`) and changes nothing.
  Applying saves nothing: the rules are checked and saved with the realm, like
  typed ones.
  ([#627](https://github.com/forgepkg/forge/issues/627))
- Imports read the source through the format's own protocol instead of Nexus'
  REST API, so a hosted repository can import from any server that speaks it:
  a NuGet v3 feed (Nexus' `/repository/<name>/index.json`, Artifactory,
  ProGet, BaGet, another Forge) or a registry (Nexus, Harbor, a `distribution`
  registry, another Forge), through its catalog, tag lists and referrers API,
  or through the referrers tag schema where it has none. An import can name
  its package IDs or images instead (`names`), for a feed without a search, a
  package Nexus' search misses, or a registry without a catalog. A NuGet
  version is verified against the SHA-512 a feed's registration lists, and a
  second run downloads nothing Forge holds with it. An imported version counts
  as downloaded at its import, so retention's `not_downloaded_for_days` does
  not delete it right after; nuget.org's `1900-01-01` is no publish time. The
  import is named neutrally: **Import** in the web UI, `docs/import.md`.
  ([#642](https://github.com/forgepkg/forge/issues/642))
- An import copies an npm registry's packages into a hosted npm repository:
  Nexus' `/repository/<name>`, Verdaccio, Artifactory or another Forge. The
  packages come from the registry's search, or from its `/-/all` where the
  search lists nothing (Nexus, Verdaccio), or from the packages and scopes
  (`@acme`) the import names. Every version's tarball is downloaded from the
  import's URL, whatever host `dist.tarball` names, and checked against
  `dist.integrity` (or `dist.shasum` alone); its publish time comes from the
  packument's `time`, and its deprecation comes along. The dist-tags are set
  once their versions are in Forge. A second run downloads only what is new
  and moves the dist-tags the source moved; a dist-tag or deprecation changed
  in Forge follows `on_conflict`. The web UI offers the import on npm hosted
  repositories.
  ([#643](https://github.com/forgepkg/forge/issues/643))
- An import copies an apt repository's packages into a hosted apt repository:
  Nexus' `/repository/<name>`, a static repository a web server serves (made
  with `dpkg-scanpackages` or `apt-ftparchive`) or another Forge. The import
  takes the repository's base URL and a distribution (by default the hosted
  repository's own), and reads `dists/<distribution>/InRelease` (or
  `Release`); given the source's public key, only a `Release` that key signed.
  Each `Packages` index is checked against the SHA-256 `Release` lists for it,
  and each `.deb` against the size and SHA-256 its index lists, then written
  under the component the source lists it in. A package Forge holds with the
  same SHA-256 is skipped without a download, so a second run copies only
  what is new. The web UI offers the import on apt hosted repositories.
  ([#644](https://github.com/forgepkg/forge/issues/644))
- Whether a client may sign in with a password over HTTP Basic (a NuGet, raw
  or Helm feed, `docker login`, `npm login --auth-type=legacy`) is set per
  realm: **Accept passwords from clients (HTTP Basic)** on the local and
  credential-forwarding realms under **Admin → Authentication**
  (`accept_client_passwords`). A credential-forwarding realm accepts its
  users' passwords by default, as a Nexus that checks them does; the local
  realm accepts none by default, and its users sign their clients in with
  tokens. An enabled credential-forwarding realm no longer opens the local
  realm's passwords to every client as well, and a password a client sends
  for a local account while the local realm is closed is refused like a wrong
  one and never forwarded upstream. The browser login takes every realm's
  passwords, and an API token works as before.
  ([#647](https://github.com/forgepkg/forge/issues/647))
- Command-line clients sign in through the browser with the OAuth 2.0 device
  authorization grant (RFC 8628), the login Forge's coming helpers (`forge
  login`, `docker-credential-forge`, `nuget-plugin-forge`) use, OIDC and Entra
  sign-ins included: `POST /auth/device/code` gives the client a code, which
  its user enters on the web UI's new `/device` page (or arrives with it filled
  in), checks the client, scope, address and time shown there, and approves;
  the client polls `POST /auth/device/token` and receives an API token of that
  user, once. `GET /.well-known/oauth-authorization-server` names both
  endpoints. Only the helpers' client ids are accepted, a `scope` (`read`,
  `write`, `delete`, `repository:<name>`) narrows the token, and no refresh
  token is issued: the token lasts `cli_login.token_lifetime_days`, like npm's
  browser login's, and is listed and revocable on the user's tokens page.
  Wrong codes are limited per network and per session, and polls per network
  (`auth.device_polls_per_minute`, 600 a minute) and per code. **Admin →
  Settings → Device login** turns it off and sets the polling interval. See
  [docs/deployment.md](docs/deployment.md#device-login).
  ([#649](https://github.com/forgepkg/forge/issues/649))
- An administrator can accept an invited user's invitation for them, with a
  password they set: **Accept invitation** on the user's page under
  **Admin → Users**, or `POST /admin/users/{id}/invitation/accept`. It hands an
  account over ready to use (an install without email, a user without a
  mailbox) whether its invitation is still live or has expired: the password
  becomes the account's, the account is active, and the invitation link stops
  working. The password follows the invitation page's rules (at least 12
  characters); an account whose user chose a password already, an account of
  another realm, a service account and a deactivated account are refused. This
  is the only way an administrator sets another person's password.
  ([#653](https://github.com/forgepkg/forge/issues/653))
- An import copies a raw repository's files into a hosted raw repository.
  Raw has no listing of its own, so the import reads Nexus' asset listing
  (`/service/rest/v1/assets`) of a Nexus raw repository, another Forge's JSON
  listing, or the paths it names, for a plain web server, where a file is
  checked against its `.sha256` sidecar. A file is verified against its size
  and the checksums listed, and stored through the same rules as an upload
  (the administrator's selectors, the read-only policy, deduplication, the
  audit trail, with the uploader); one Forge holds with the listed SHA-256 is
  not downloaded again, and a changed file follows `on_conflict`. The source's
  content type is kept, its upload time (`blobCreated`, `last_modified`,
  `Last-Modified`) becomes the file's, and its last download too, or the
  import time where it names none, so retention does not delete it right
  after the import. A path Forge refuses fails as its own item. The web UI
  offers **Import** on raw hosted repositories.
  ([#656](https://github.com/forgepkg/forge/issues/656))
- Docker proxies serve a layer they do not hold yet while they download it,
  instead of after it is downloaded, verified and stored: `docker pull`
  receives the layer as it arrives from the upstream, and other pulls of it
  on the same instance meanwhile are served from that one download. A layer
  is still cached only once it matches its digest, and its last byte is sent
  only then: a layer that does not match ends the response short, an error
  the client retries. The download finishes and is cached also when its
  client goes away. The temp space it takes (`server.max_staging_bytes`,
  reserved whole when it starts) is given back once the layer is stored: a
  client still reading the layer goes on from the store, so one that reads
  slowly, or stops reading, does not hold it. Image configs (at most 1 MiB)
  and layers whose upstream sends no `Content-Length` are downloaded before
  they are served, as before.
  ([#679](https://github.com/forgepkg/forge/issues/679))
- **Admin → Traffic** shows how many requests each client made to each
  repository, day by day, over every instance, and the countries and
  autonomous systems they came from. Each list narrows the view: a repository
  shows where its requests came from, a country, network or client what it
  used. Every instance writes its daily counts to Forge's bucket once a
  minute, as Parquet files under `traffic/v1/` that DuckDB or pandas read too,
  so the page covers all instances without Redis. Countries and networks come
  from MaxMind's GeoLite2 databases, which Forge downloads every three days
  with a MaxMind account ID and license key set under **Admin → Traffic →
  Settings**, or which can be put in the bucket by hand. Recording, client
  addresses and the retention (14 days by default) are set there too.
  ([#709](https://github.com/forgepkg/forge/issues/709))
- The access level Reader is a role now: the built-in `reader` role reads
  every repository, ones created later included, as `writer` publishes to
  every one. The level without a built-in role, where only the account's
  other roles count, is **Roles only**. An OIDC or trusted-header realm that
  creates accounts gives them the level its **Access level of new accounts**
  names (`new_account_access`: `reader`, the default, or `roles_only`), on its
  page under **Admin → Authentication**.
  ([#733](https://github.com/forgepkg/forge/issues/733))
- A group member can be scoped to package ids: `"packages": ["@fortawesome/*"]`
  when adding it to a group, or `PATCH /admin/repositories/<group>/members/<member>`
  later, and the group asks it only about the ids those patterns match (globs,
  a content selector's syntax, matched case-insensitively; empty, the default,
  is every id). For any other id the member is not asked at all: no upstream
  request, no cached not-found. A proxy that passes a public registry through
  (GitLab's npm registry, npm.fontawesome.com, a Nexus proxying nuget.org) is
  then no longer asked about every public package the group serves. Scopes hold
  for search and for nested groups, apply to npm, NuGet and Docker / OCI groups
  (groups of files have none), and only narrow: prefer hosted, reserved prefixes
  and owners are decided as without them. The group's **Members** screen sets a
  scope when adding a member and changes it with **Packages** on its row
  ([npm](docs/npm.md#scoping-a-member-to-its-packages)).
  ([#743](https://github.com/forgepkg/forge/issues/743))
- Proxy repositories keep the upstream documents they read (npm packuments,
  NuGet registrations, version listings and service indexes) for every
  instance and across restarts: the bytes in the object store, like packages,
  and in PostgreSQL when the upstream last sent or confirmed each and its
  `ETag` / `Last-Modified`. Within the metadata TTL any instance serves the
  stored copy without asking the upstream; after it, the proxy asks whether
  the document changed (`If-None-Match`, `If-Modified-Since`) and a
  `304 Not Modified` downloads nothing. Before, each instance fetched every
  document itself, a restart forgot them all, and large packuments evicted
  each other from the in-process cache long before their TTL ended. The new
  `forge.proxy.upstream.documents` metric counts the documents served stored,
  revalidated or downloaded. Invalidating a proxy's cache, repointing it or
  deleting it deletes its stored documents; ones no request read for a week
  are removed.
  ([#745](https://github.com/forgepkg/forge/issues/745))
- A proxy's package delay, and each override's, is entered in the web UI as a
  number and a unit (days, hours, minutes or seconds) instead of in seconds
  alone, and a stored delay opens in the largest unit that holds it exactly:
  `604800` reads back as 7 days. The repository list shows such a delay as
  "7 d package delay", as a delayed version's badge does, not "168 h". The
  admin API still takes `package_delay_seconds` and `delay_seconds` in
  seconds.
  ([#948](https://github.com/forgepkg/forge/issues/948))
- An npm proxy or group can offer
  `npm config set replace-registry-host <package-lock.json-host>` in its
  **Connect** panel in the web UI, which has npm download the tarballs of a
  `package-lock.json` written against another registry through the repository
  instead. It is off by default: an administrator switches on **Show npm's
  replace-registry-host setting** in the repository's settings (admin API:
  the option `show_replace_registry_host`). A format option can now be such a
  switch (`OptionInput::Switch`).

### Fixed

- With the identifier-first login screen, an account with a password whose
  username is in an OIDC realm's login domain could not sign in from the
  browser: the screen sent it to the identity provider and never asked for
  the password. That locked out an administrator who added a realm with their
  own domain. While a password realm is enabled, the screen now offers **Sign
  in with a password instead**, for every username alike, and so does the
  notice of a sign-in the identity provider refused or failed. The routing by
  login domain and the combined screen are unchanged.
  ([#531](https://github.com/forgepkg/forge/issues/531))
- Browsing a NuGet group in the web UI loaded every version of each member's
  first 1,000 packages on every page, and listed no package past them: a
  member's 1,001st package was reachable only by browsing the member itself,
  and the group's total stopped there. A group now lists, counts and pages
  the ids of all its members' packages, and loads versions for the packages
  on the page alone. Its members are searched a few at a time rather than one
  after another. NuGet searches of a group over hosted members, or over an
  offline proxy, change the same way.
  ([#536](https://github.com/forgepkg/forge/issues/536))
- The web UI's package page looked for a README in the latest version's
  manifest for every format, although only npm's manifests carry one. For a
  NuGet package each page view read the stored manifest for nothing, and a
  refresh of a proxy's package from its upstream (off the request once the
  listing is stale, or with **Refresh from upstream**) asked the upstream for
  the `.nuspec` of a version nobody had downloaded, or downloaded the whole
  package where the upstream serves no manifest. The manifest is now read
  only for a format that shows a README. A group also loaded its memberships
  and the caller's grants again for each of the page's reads; a request now
  loads them once.
  ([#537](https://github.com/forgepkg/forge/issues/537))
- The web UI's confirmation of an image delete counted the rows the image page
  lists, at most the newest 1,000 tags and 1,000 manifests: an image of 50,000
  tags was announced as "1,000 tags and 1,000 manifests", a manifest's delete
  could leave out tags and referrers it takes and the warning that an index
  lists the manifest, and deleting a chart version did not say that the other
  tags of its manifest (`oras tag`, `crane tag`) go too. The whole image is now
  counted by its totals, and a manifest's or chart version's confirmation shows
  what the server would delete: every tag on the manifest, the manifests and
  referrers that go along, and the indexes that list it. The admin API answers
  that as `GET /admin/repositories/<name>/images/delete-preview`, with the
  delete's `image` and `reference`.
  ([#546](https://github.com/forgepkg/forge/issues/546))
- With telemetry off, two of its measurements still cost work: retention read
  each repository's size (a `SUM` over its assets, images or files) before
  every run and again after one that deleted something, and the connection
  pool emitted an event on every acquire for a metrics layer that recorded
  nothing. Both now happen only with `telemetry.metrics` on; a dry run and a
  disabled policy, which free nothing, no longer read the size either.
  ([#549](https://github.com/forgepkg/forge/issues/549))
- A Helm chart's page reads the chart archive as Helm does. To Helm (Go's
  `archive/tar`), a directory, a link, a device or a FIFO has no body, whatever
  size its header gives: the next entry starts right after its header. Forge
  skipped the size the header gave, so an archive could show on the chart page
  another README or `values.yaml` than Helm reads. Forge now reads those entries
  with no body, takes an old-style entry whose path ends in `/` for a
  directory, and reads a link or device named like the README or `values.yaml`
  as an empty file, as Helm loads it.
  ([#552](https://github.com/forgepkg/forge/issues/552))
- With an outbound proxy set for the proxy repositories (`HTTPS_PROXY`,
  `HTTP_PROXY` or `ALL_PROXY`) and no `NO_PROXY` entry for the Collector, the
  telemetry export went to that proxy, also for the default
  `http://localhost:4318`: the exports failed, and to a plain-HTTP endpoint the
  proxy was sent the telemetry and `OTEL_EXPORTER_OTLP_HEADERS` (a vendor's API
  key, say) in the clear. Forge now connects to the OTLP endpoint directly,
  whatever the proxy variables say. An installation that reached its telemetry
  backend through the outbound proxy exports to a Collector instead, which
  forwards through the proxy.
  ([#558](https://github.com/forgepkg/forge/issues/558))
- With `[telemetry]` on, the OpenTelemetry SDK's warnings about an `OTEL_*`
  value it cannot use were lost, because it reads them before the log is set
  up: a `telemetry.samplerArg: "10%"` in the Helm values, or any
  `OTEL_TRACES_SAMPLER_ARG` that is no number, silently sampled every trace.
  The warnings are now printed on the console. A start that fails (the
  database, the migrations, the bucket) was only printed to stderr and the
  telemetry was not flushed, so with `telemetry.logs` the log backend never
  showed why an instance was crash-looping; the failure is now logged as an
  error, `forge-server failed to start`, and exported before the process ends.
  ([#559](https://github.com/forgepkg/forge/issues/559))
- Deleting a manifest of an image from the web UI's image page or with
  `DELETE /admin/repositories/{name}/images` while a push added an index
  listing one of its platform manifests could delete that platform manifest:
  the new tag stayed, and pulling it failed for that platform. The delete now
  decides on the image as it is once it holds the image's locks, and a
  manifest pushed meanwhile stays with what it lists. A delete of a manifest
  or an image that deadlocked with a push answered 500; it is run once more.
  ([#560](https://github.com/forgepkg/forge/issues/560))
- The page of an image in the web UI (`GET /browse/images/{repo}/{image}`)
  lists at most its newest 1,000 tags and 1,000 manifests, but every request
  still read all of the image's manifests and tags from the database, with
  the tags and the children of each, before it kept those: work that grew
  with the image, for any reader of the repository, once per member of a
  group. The page now reads the manifests it lists, through a new index on
  `oci_manifest` (repository, image, push time) that the upgrade's migration
  builds, and counts the others. What it shows is unchanged.
  ([#561](https://github.com/forgepkg/forge/issues/561))
- A Docker group's pages labelled the times of manifests served by a proxy
  member "Pushed", though they are when Forge cached them from the upstream.
  An image's manifests now say "Cached" or "Pushed" by the member each comes
  from, and "Pushed / cached" with a label on each row where the members mix;
  a group's image list, which names no member, heads its column "Last pushed /
  cached".
  ([#562](https://github.com/forgepkg/forge/issues/562))
- Deleting a manifest or a whole image (from the web UI's image page, with
  `DELETE /admin/repositories/{name}/images`, or by image retention) while a
  push moved a tag of the same image, or while a tag of it was deleted, could
  deadlock: the delete locked the image's manifests and then its tags, the
  tag's writer the tag and then its manifest, and whichever Postgres aborted
  answered 500 (a retention run failed its batch). Every write to an image's
  manifests and tags now takes one lock on the image first, so they wait for
  each other instead.
  ([#575](https://github.com/forgepkg/forge/issues/575))
- A database pool that ran out of connections while checking a request's
  credentials (an API key, HTTP Basic, a Bearer token on a plugin route or a
  browser session) answered 503 but did not count the timeout in
  `db.client.connection.timeouts` (`db_client_connection_timeouts_total`), so
  the `ForgeDatabasePoolExhausted` alert stayed silent while every
  authenticated request failed. These timeouts now count like those on the
  other request paths.
  ([#578](https://github.com/forgepkg/forge/issues/578))
- The Helm chart set no `OTEL_*` variable for a telemetry signal turned on
  through the `config` pass-through (`config.telemetry.metrics: true`), so
  Forge exported to `http://localhost:4318` and ignored `telemetry.endpoint`,
  `telemetry.headersSecret`, the sampler and the resource attributes. Such a
  signal now gets the same `OTEL_*` environment as one turned on with
  `telemetry.metrics`, `traces` or `logs`.
  ([#579](https://github.com/forgepkg/forge/issues/579))
- With a few dozen to about a hundred proxy repositories, the per-repository
  metrics (`http.client.request.duration`, `forge.proxy.lookups`) passed the
  OpenTelemetry SDK's limit of 2,000 attribute sets per instrument: what was
  recorded with a further one, a proxy's first 429, landed in a single
  `otel.metric.overflow=true` series without repository or status, with
  nothing logged, so alerts and dashboard panels by `forge_repository` missed
  it. Every instrument that carries `forge.repository` now has room for 1,000
  repositories, Forge logs a warning once per instrument when an attribute set
  overflows all the same, and the deployment guide (Telemetry) names the
  threshold past which to turn `telemetry.per_repository` off.
  ([#580](https://github.com/forgepkg/forge/issues/580))
- Health probes (`/healthz`, `/readyz`) exported a span, with the readiness
  check's S3 call beneath it, unless the trace sampler was parent-based
  (`OTEL_TRACES_SAMPLER=always_on` or `traceidratio`, the chart's
  `telemetry.sampler`): a pod probed every few seconds flooded the trace
  backend. They make no spans now, whatever the sampler.
  ([#581](https://github.com/forgepkg/forge/issues/581))
- `forge.worker.interval` was recorded once, when a worker started, so with
  delta temporality (`OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE=delta`)
  only the first export carried it, and the `ForgeWorkerStalled` alert, which
  compares it with `forge.worker.last_success.time`, stopped matching. It is
  now reported on every export for every running worker, with the same name,
  unit and `forge.worker` attribute.
  ([#582](https://github.com/forgepkg/forge/issues/582))
- An `Authorization` scheme in another case than `Basic` / `basic`, such as
  `BASIC`, was no credential (schemes are case-insensitive): the request was
  anonymous, and behind a trusted-header realm's proxy the headers named the
  caller instead of the request's own password being checked. Every
  credential source now reads the scheme in any case, so a wrong password is
  a 401 there.
  ([#584](https://github.com/forgepkg/forge/issues/584))
- `PATCH /admin/users/{id}` applied a service account's `description` and
  `realm` in one transaction and `active` in another: `{"active": false,
  "realm": "lb"}` left the account active in its new realm for a moment, and
  a failure in the second step left the first applied. All of a request's
  fields are now applied in one transaction, or none. The service account
  page sent the realm with every save, so once the realm had been renamed or
  deleted since the page loaded, saving a new description alone failed with
  400; it now sends only what was changed. A description is also refused
  when it holds an invisible formatting character, such as a right-to-left
  override (U+202E) that made it read otherwise in the admin list than it
  is; zero-width joiners, which emoji and some scripts need, stay allowed.
  ([#585](https://github.com/forgepkg/forge/issues/585))
- **Admin → Service accounts** showed an account a trusted-header realm names
  as just used ("Last used") for every request the proxy's headers named it
  in, also the ones that ran as someone else: an npm request with its own
  Bearer token, or a docker request with a registry token. From a network the
  load balancer admits as a service account, the account so looked in use
  while nobody relied on it. A use is now recorded only for a request that
  runs as the account.
  ([#586](https://github.com/forgepkg/forge/issues/586))
- The admin image delete (`DELETE /admin/repositories/<name>/images`) refuses
  a query key other than `image` and `reference` with 400: a misspelt `tag=`,
  `digest=` or `ref=` named no reference and deleted the whole image.
  ([#595](https://github.com/forgepkg/forge/issues/595))
- The image list of a docker group in the web UI (`GET /browse/images` of a
  group, run again on every keystroke of a search) read each member's images
  in `OFFSET` pages of 1,000, each grouping every image before it again, so
  its database work grew with the square of a large proxy's images, and it
  also read every image of the group's owning hosted members. Members are now
  read a batch at a time by name, each batch costing only its own images,
  and whether an owner holds an image is asked only of the images a member
  that is no owner would list. A hosted or proxy repository listed to a
  caller with a content selector is read the same way.
  ([#596](https://github.com/forgepkg/forge/issues/596))
- A NuGet package whose `.nuspec` is in UTF-16 with a byte-order mark, as
  older packages on nuget.org hold it (`Microsoft.Web.Infrastructure` 1.0.0),
  was refused as a malformed manifest, on push and through a proxy of
  nuget.org. The manifest is decoded the way NuGet reads it (UTF-16 LE or BE,
  or UTF-8 with a byte-order mark), and every other check still applies.
  ([#597](https://github.com/forgepkg/forge/issues/597))
- A NuGet package whose zip directory holds more entries than its end record
  declares was stored and listed, though every NuGet client refuses it: .NET
  reads the directory's headers until one does not match, and refuses the
  package when it finds more than the record's count. Forge read the declared
  count only. Such a package is now refused when it is published, proxied or
  imported.
  ([#598](https://github.com/forgepkg/forge/issues/598))
- An npm tarball with data after the two zero blocks that end its archive, or
  after the zero byte that pads its gzip stream, was refused, though npm
  installs it; through a proxy repository such a package answered 502 for the
  not-found TTL. Forge now ignores that data where npm (node-tar and Node's
  zlib) ignores it. A block after a lone zero block, which npm reads as a
  header, is still refused.
  ([#599](https://github.com/forgepkg/forge/issues/599))
- An npm tarball's header blocks did not count toward `npm.max_unpacked_bytes`,
  so a tarball of very many empty entries, which inflates about a thousandfold,
  was bounded by the upload's size alone. The header blocks now have the same
  bound again, apart from the files' data: a package whose files fit the bound
  is accepted as before. `dist.unpackedSize` also counted what npm does not,
  the data of PAX headers and GNU long names and entries of types npm skips;
  it is now the size `npm pack` reports. Versions already published keep the
  value they were stored with.
  ([#600](https://github.com/forgepkg/forge/issues/600))
- One upstream operation of a proxy (a version listing, dating the package
  delay) keeps at most 4 × `proxy.max_metadata_bytes` of documents, but a
  document counted only once it had been downloaded, cached and decoded. With
  an upstream serving documents near the limit, the four fetches that run at
  once each held theirs and the copies made to cache it, beside what the
  operation kept already: about 19 × `proxy.max_metadata_bytes` (600 MiB by
  default) where the documentation said 4 ×. A document's bytes are now taken
  from the operation's budget before it is read into memory, and its download
  stops at what is left: one that does not fit is not read. An operation holds
  at most 4 × `proxy.max_metadata_bytes` of documents, the ones it is reading
  included, and 4/3 × more while it caches one: 5 1/3 × (171 MiB by default),
  which `docs/deployment.md` (Memory) now says.
  ([#601](https://github.com/forgepkg/forge/issues/601))
- A request that was cancelled (its client went away, or its deadline passed)
  while it waited for a database connection to begin a transaction kept its
  place in the pool's queue, and later took a connection to begin a transaction
  nobody used; under a saturated pool the requests still waiting queued behind
  it, which stretched the overload. Such a request now leaves the queue at once.
  ([#602](https://github.com/forgepkg/forge/issues/602))
- Deleting a whole image from the web UI (or `DELETE
  /admin/repositories/<name>/images` without a `reference`) locked every
  manifest and tag of the image and deleted the manifests one by one in a
  single transaction, about three statements each. For an image of tens of
  thousands of manifests, pulls waited on those locks, each holding a database
  connection, and a delete that ran past `server.request_timeout_seconds` was
  rolled back, so such an image could not be deleted at all. The image is now
  deleted 100 manifests at a time, the newest first, each batch in a
  transaction of its own with a few statements whatever its size. Deleting one
  manifest with what only it kept takes a few statements too.
  ([#612](https://github.com/forgepkg/forge/issues/612))
- A NuGet package of more than 10 000 entries was refused (`limit: … entries
  exceeds max 10000`), whether it was published, proxied or imported from
  Nexus, and the limit could not go much higher: to read the package's
  manifest, Forge kept an index of every entry in memory, about half a GiB for
  a million. It now reads the zip directory one entry at a time and inflates
  the manifest alone, in the same memory whatever the entry count, and the
  `[nuget]` defaults are far higher: `max_entries` 1 000 000 (was 10 000) and
  `max_central_directory_bytes` 256 MiB (was 16 MiB). The items of a Nexus
  import that failed on the limit are copied by **Retry failed items** on the
  import's page.
  ([#619](https://github.com/forgepkg/forge/issues/619))
- On **Admin → Repositories**, the "…" menu of the last rows was cut off at
  the table's bottom edge and made the table scroll; menus now open over the
  page, upward when there is no room below.
  ([#661](https://github.com/forgepkg/forge/issues/661))
- The proxy metadata refresh logged a warning, "Docker proxies have only image
  operations", for every Docker proxy on every pass, once a minute by default.
  The pass now skips Docker proxies, which keep no upstream index and
  revalidate each tag when it is pulled. Pulls were never affected.
  ([#664](https://github.com/forgepkg/forge/issues/664))
- A Docker proxy whose upstream lost the connection, or stalled past its
  timeouts, in the middle of a blob of at most 1 MiB (an image config) or of
  one sent without a `Content-Length` answered 500 and logged a storage
  error; it answers 503, `the upstream registry is unreachable`, and logs a
  warning. An image import's item that fails the same way names the source
  registry as unreachable instead of reading `internal error`.
  ([#689](https://github.com/forgepkg/forge/issues/689))
- A docker pull of an image a content selector of the caller's grant hides
  was refused with 403 (`DENIED`, 401 for an anonymous caller) when the
  selector was on the repository pulled from, a group's included; through a
  group's member it answered 404. Such an image is now not found on every
  endpoint (manifests, blobs, tags and referrers answer 404 `NAME_UNKNOWN`),
  as a package a selector hides is in the other formats. A request that sends
  no credentials of its own (anonymous, or an account a trusted-header realm
  names) still gets the 401 challenge, so a client that sends its credentials
  only then, as containerd and Kubernetes do, pulls such an image with them. A
  push or a delete outside the selector is still refused with 403.
  ([#703](https://github.com/forgepkg/forge/issues/703))
- Realms created at the same time (`POST /admin/realms`) could fail with 409
  "realm name already exists", although every name was free, or with 500: each
  create appended its realm at the same priority and retried only a few times
  when another took it first. Creates now take turns on a lock and each is
  appended after the realms before it.
  ([#735](https://github.com/forgepkg/forge/issues/735))
- An instance could fail to start while it imported a legacy `[oidc]` or
  `[auth.upstream_basic]` block into its realm. This happened when a realm
  created at the same time took the priority the import had read for the
  `oidc` realm, or when instances booting at once all inserted the missing
  realm. The import failed on the realm table's unique key, and the instance
  started only after a restart. The import now takes the lock realm creates
  take. It waits for them and appends after them, and it leaves alone a realm
  another instance imported in the meantime.
  ([#737](https://github.com/forgepkg/forge/issues/737))
- An instance could fail to start on every boot while it imported a legacy
  `[auth.upstream_basic]` block whose slot in `[auth] providers` another realm
  held, such as a realm created through the admin API before the block was
  added. The first import also failed when another realm held the slot the
  built-in `local` realm moves to. The import now puts the realm after the last
  one, leaves `local` where it is, and logs a warning that names the realm
  holding the slot.
  ([#739](https://github.com/forgepkg/forge/issues/739))
- A NuGet import brought every version in listed, also those the source
  feed had unlisted, and a version unlisted at the source after a first
  import stayed listed in Forge on every later run. A version the feed's
  registration lists as unlisted (nuget.org's `1900-01-01` publish time
  counts as unlisted) is now unlisted in Forge, and one the source unlists
  or relists later follows it on the next run. A listing changed in Forge
  since is a conflict, decided by the import's conflict policy.
  ([#751](https://github.com/forgepkg/forge/issues/751))
- An import's scan failed as a whole, and every resume failed again at the
  same place, when the source refused or failed on one package or image it
  listed: a registry's `tags/list` answering 401 for an image the import's user
  may not pull, or a NuGet feed or npm registry answering 403 or 500 for one
  package. That name is now an item that fails with the source's answer, after
  the retries of a failure that may pass, and the scan goes on with the next
  name. Only a failure of the listing itself (a catalog, a search, `/-/all`), or
  a source that cannot be reached at all, fails the import.
  ([#752](https://github.com/forgepkg/forge/issues/752))
- An import of an apt repository made with `dpkg-scanpackages ./pool` or
  `apt-ftparchive packages ./pool` failed every package with "is no path below
  the repository", because their index entries' `Filename` starts with `./`.
  The import now drops a `Filename`'s `.` segments before it checks and
  downloads the package, as apt does; a `..` is still refused.
  ([#754](https://github.com/forgepkg/forge/issues/754))
- Retention's `prerelease_superseded_for_days` counted only from the
  superseding release's publication, so a prerelease published after its
  release (a lagging CI version bump, a maintenance line's `1.9.1-rc.1` after
  `2.0.0`) was deleted on the next run. Its clock now starts at the later of
  the two publications: a prerelease always has its N days.
  ([#757](https://github.com/forgepkg/forge/issues/757))
- A long range on **Admin → Traffic** read every row of every day file of the
  range into memory before it summed them, enough on a busy instance to have
  it killed for want of memory. Each day file is now summed as it is read and
  its rows dropped, and one request sums 20,000 client networks at most: past
  them, the ones with the fewest requests drop out of the top clients, and the
  counts of clients turn into estimates (off by about 1 %), which the page
  marks. **Top clients** shows the requests of the networks it leaves out as
  **Other networks**.
  ([#759](https://github.com/forgepkg/forge/issues/759))
- An apt proxy kept every pool file and `by-hash` copy for good, never
  re-validated, even when it could not check it: a package no `Packages` index
  lists (Ubuntu's `_all` packages), one cached while the index could not be
  fetched, and `MD5Sum`, `SHA1` and `SHA512` `by-hash` copies, of which only
  `SHA256` ones were checked. A wrong copy, from an on-path attacker on a plain
  `http://` upstream or a package re-uploaded under its path, then gave every
  client "Hash Sum mismatch" until the proxy was recreated. A file is now kept
  for good only once its size and digest were checked (a `by-hash` copy against
  the digest its path names, for every hash type), and re-validated after the
  metadata TTL otherwise. **Invalidate cache** has the files kept for good
  fetched again and checked anew, and an administrator can evict one with
  **Delete cached file** on the repository's page
  (`DELETE /admin/repositories/{name}/files?path=<path>`).
  ([#760](https://github.com/forgepkg/forge/issues/760))
- A writer could break a hosted apt repository's indexes for every reader:
  packages of many components and made-up architectures took the index past
  the 10,000 files it may hold, and from then on `InRelease`, `Packages` and
  `key.asc` answered 500. An `Architecture` is now `all` or one dpkg knows
  (`dpkg-architecture -L`), and a repository holds at most 8 components: an
  upload of another architecture, or of a ninth component, answers 400
  naming the limit, and an import reports such a package as failed.
  ([#761](https://github.com/forgepkg/forge/issues/761))
- An apt repository kept the `by-hash/` copies of an index for a day from
  when that index was made, not from when a newer one replaced it: after a
  publish into a repository whose index was more than a day old, a client
  that had just fetched the previous `InRelease` got `404` for its by-hash
  files, fell back to the new `Packages`, and `apt-get update` failed with
  "Hash Sum mismatch" until it ran again. The copies now stay a day after a
  newer index replaces theirs, as documented. Copies that no index names
  when Forge is upgraded stay a day longer, once.
  ([#762](https://github.com/forgepkg/forge/issues/762))
- **Delete key** on an apt repository's signing keys deleted the key at once,
  on the first click, though a generated secret key cannot be restored. It now
  asks first, in a dialog that names the key's fingerprint, says that clients
  must trust the remaining key (by its fingerprint) before this one goes, and
  that the deletion cannot be undone.
  ([#767](https://github.com/forgepkg/forge/issues/767))
- An apt repository accepted an imported signing key that was expired or
  revoked, or whose signing subkey was, and signed `InRelease` and
  `Release.gpg` with it: `apt-get update` then failed for every client
  (`EXPKEYSIG`, `REVKEYSIG`). The import now refuses a key whose primary key is
  expired or revoked, with the reason, and skips an expired or revoked signing
  subkey (refusing the key when no key that may sign is left). A key that
  expires later is accepted, and **Signing keys** and
  `GET /admin/repositories/{name}/signing-keys` (`expires_at`) show when. Once
  it has expired it signs no longer: the repository's other keys sign the
  index, and when none is left the index is not made and its files answer 503
  with the reason until a key is added ([apt](docs/apt.md#signing-keys)).
  ([#768](https://github.com/forgepkg/forge/issues/768))
- Traffic: `traffic.maxmind_url` must be `https://`, since every download
  sends the MaxMind account ID and license key there. Forge no longer starts
  with an `http://` one, which sent them in clear, unless its host is loopback
  (a mirror on the same machine). And **Turn off** under **Admin → Traffic →
  Settings → Geolocation** is no longer undone by a download running at that
  moment: the download, on whichever instance it runs, is discarded instead of
  putting the databases back in the bucket, as is one that was started before
  the credentials were set again.
  ([#772](https://github.com/forgepkg/forge/issues/772))
- An import into a read-only hosted repository is refused (409, naming the
  deployment policy) for every format, not only raw: an npm, apt or NuGet import
  into a repository whose deployment policy is `read_only` replaced packages,
  moved dist-tags and set deprecations in it. An import queued before the
  repository was made read-only fails when it runs, writing nothing.
  ([#774](https://github.com/forgepkg/forge/issues/774))
- Creating an import from a registry that issues bearer tokens accepted a
  wrong password, or none, for ten minutes after an import from the same
  registry was created with the right one: the check reused the token the
  earlier one got, and the import failed only later, in the worker. Every
  check now authenticates with the credentials it was given.
  ([#775](https://github.com/forgepkg/forge/issues/775))
- An import reported a document larger than `proxy.max_metadata_bytes`, a
  link-local or cloud-metadata target and a redirect that does not end as "the
  source is unreachable": the preflight answered 502, and the worker downloaded
  the document four times before it failed. They fail at once, the preflight
  with 400, and say what to change: the limit and its setting (for a listing
  such as npm's `/-/all`, also naming the packages or scopes to import
  instead), or the URL.
  ([#777](https://github.com/forgepkg/forge/issues/777))
- An npm import stored a version the registry listed with neither
  `dist.integrity` nor `dist.shasum` without checking its tarball against
  anything. Such a version now fails as its item ("the registry lists no
  checksum for it"), and the rest of the import goes on.
  ([#778](https://github.com/forgepkg/forge/issues/778))
- When the traffic settings could not be read, for example while PostgreSQL
  failed over, the traffic statistics fell back to the defaults: an instance
  starting during the outage recorded client addresses an administrator had
  turned off, and its hourly pruning deleted the days past the default
  retention rather than the one set; an instance stopping wrote its last
  minute's client addresses the same way. An instance now keeps the settings
  it last read, and until it has read them once it writes no client address
  and prunes nothing. A failed read of the MaxMind state after a download
  no longer overwrites the stored account ID.
  ([#789](https://github.com/forgepkg/forge/issues/789))
- A Docker group whose proxy member's upstream broke off in the middle of a
  layer, or sent a layer that does not match its digest, failed the pull: the
  member serves the layer while it downloads it, so the failure only cut the
  response short, and every retry asked the same member again. A member whose
  download of a layer failed is now asked for that layer after the group's
  other members for the next 5 minutes, so the client's retry is served by the
  next member.
  ([#791](https://github.com/forgepkg/forge/issues/791))
- A local realm that accepts no passwords from clients counted each password
  a client still sent for one of its accounts (HTTP Basic on the feeds and
  `/v2/token`, `npm login --auth-type=legacy`) as a failed sign-in. A NuGet or
  docker client configured with the password before the upgrade therefore
  locked its owner out of the browser login (429) from the same network, the
  sign-in that gets them a token. Such a password is still refused like a
  wrong one, but no longer counts towards the lockout: nothing is checked on
  that path. Wrong passwords for realms that check them count as before.
  ([#795](https://github.com/forgepkg/forge/issues/795))
- A group member scoped to package patterns made every group search ask that
  proxy's upstream for 1,000 hits, where an unscoped proxy is asked for about
  32. A scoped member is asked for the same window of its upstream's hits as an
  unscoped one, and its count is estimated from the share of them its scope
  admits; a search whose `packageid:` names no id in the member's scope does
  not ask its upstream at all. A member with a content selector is still asked
  for every hit.
  ([#796](https://github.com/forgepkg/forge/issues/796))
- An apt package's `control` file could be 1 MiB, and an index generation
  held every list's text and copies at once, a few times each package's
  control file per architecture: a writer's few hundred tiny packages with
  large descriptions made every `apt-get update` OOM-kill the instance. A
  `control` file over 64 KiB is refused with `400`, on upload and on import;
  an index's size is checked before its lists are made, and they are made,
  stored and dropped one at a time. A package stored before with a larger
  `control` file is left out of the indexes (it stays in the pool) instead of
  failing them ([apt repositories](docs/apt.md#uploading-packages)).
  ([#797](https://github.com/forgepkg/forge/issues/797))
- An apt proxy of an upstream without `Acquire-By-Hash` (reprepro's and
  aptly's default, packagecloud, many vendor repositories) could serve an
  `InRelease` and a `Packages` from two different publishes after the
  upstream published, and `apt-get update` failed with "Hash Sum mismatch"
  until the metadata TTL passed. Each index was re-validated on its own
  clock. An index that the `InRelease` served lists with another size or
  SHA-256 is now re-validated before it is served, and once `InRelease` or
  `Release` is replaced, the distribution's other indexes (`Release.gpg`
  too) are re-validated on their next download. Debian and Ubuntu archives,
  which apt reads by hash, are served as before.
  ([#798](https://github.com/forgepkg/forge/issues/798))
- The Retention screen saves a cron-scheduled policy whose
  `min_run_interval_seconds` is 0, as the API and the e2e tests store it, and
  keeps the 0. It checked the minimum time between runs, a field it hides with
  a schedule, and refused the save with no field marked.
  ([#802](https://github.com/forgepkg/forge/issues/802))
- Ten wrong device login codes from one network, typed by one user or
  looked up by a malicious page opening `/device?code=…` for a signed-in
  victim, locked every user of that network (and, without
  `auth.trusted_proxy_cidrs`, every user of the install) out of the `/device`
  page for five minutes. A network may now enter a hundred wrong codes per
  five minutes, a session still ten, and a code filled in from the client's
  link is looked up only once the user clicks **Continue**.
  ([#803](https://github.com/forgepkg/forge/issues/803))
- An APT package whose control member held a second `control` file (a second
  `./control`, or `/control`) was read from the first one, while dpkg installs
  from the last one it extracts, so the index could name another package than
  the one installed. Such a package is refused. The control member is now read
  to its end, within the same 8 MiB bound.
  ([#807](https://github.com/forgepkg/forge/issues/807))
- An administrator made under **Admin → Users → New user** or through
  `POST /admin/users` with `"role": "admin"`, or switched to Admin on the
  user's page, now holds the built-in `reader` role as well, as the
  administrators the upgrade finds do. One whose identity provider or upstream
  later takes `admin` away stays a reader, instead of being left with no
  built-in role (Roles only) and losing all read access. Service accounts are
  never administrators and are not given `reader`.
  ([#812](https://github.com/forgepkg/forge/issues/812))
- An apt package whose relationship fields (`Depends`, `Pre-Depends`,
  `Recommends`, `Suggests`, `Enhances`, `Breaks`, `Conflicts`, `Replaces`,
  `Provides`, `Built-Using`) do not parse with dpkg's grammar, such as
  `Depends: libc6 libssl3`, was published and listed as it was, and `apt-get
  update` then failed on every client of the repository; its upload or import
  is refused with 400, naming the field.
  ([#814](https://github.com/forgepkg/forge/issues/814))
- The Retention screen split a protected tag glob with braces, such as
  `{latest,stable}`, at its comma, so an image policy holding one could not be
  saved from the screen: the server refused the halves with 400. The field now
  splits at commas and spaces outside `{…}` and `[…]` only, and keeps such a
  glob whole.
  ([#816](https://github.com/forgepkg/forge/issues/816))
- A NuGet package whose zip says it is one part of a split or spanned archive
  was stored and listed, though no NuGet client installs it ("Split or spanned
  archives are not supported"): an end record that names another disk for the
  start of its central directory or whose two entry counts differ, a ZIP64
  end record whose two entry counts differ, or a manifest whose entry starts
  on another disk than the archive's. A push or an import of such a package
  is now refused, and a proxy no longer stores or serves it from its
  upstream. 2.1 refused only the first of these, and a ZIP64 record with
  more entries on its disk than in all.
  ([#818](https://github.com/forgepkg/forge/issues/818))
- Reading an apt package's control file compared each of its fields with every
  field before it, so a writer could upload a `.deb` whose 1 MiB control file
  of about 129,000 short fields cost some 20 s of CPU, on the upload and again
  on every index generation of its repository while that held the index lock.
  Each field is now checked against the earlier ones in constant time, and a
  paragraph of more than 256 fields is refused: an upload with such a control
  file answers 400, and an apt import fails on such a `Release`. Real control
  files, `Packages` entries and `Release` files hold a few dozen fields.
  ([#820](https://github.com/forgepkg/forge/issues/820))
- An apt import kept every entry of the source's `Packages` index in memory,
  about 16 times the inflated index, so a hostile or compromised source could
  make it take tens of GiB and get the instance killed. The entries of an
  index may take at most 256 MiB, far above what a real index takes (Debian
  main for amd64, about 30 MiB); the import of a larger one fails, saying so.
  ([#821](https://github.com/forgepkg/forge/issues/821))
- An apt proxy asked for a pool file it had not cached yet searched the
  upstream's `Packages` index for the file's size and SHA-256 with no limit on
  the length of a line, so an index without line breaks, from a hostile
  upstream or from anyone on the path to an `http://` mirror, made each such
  request hold up to 1 GiB. The proxy now reads the index a line of at most
  256 KiB at a time, far above any real `Packages` line, and gives up on an
  index with a longer line: the file is then fetched unverified, as when the
  index does not list it.
  ([#823](https://github.com/forgepkg/forge/issues/823))
- On Kubernetes, the first start of a version whose migrations run longer than
  the startup probe allows (five minutes; 2.2.0's migration of `component` on
  a large install, or a migration waiting for a lock a `pg_dump` holds) never
  finished: the probe killed the pod, the migration rolled back, and the next
  pod waited for the killed one's locks and started it over. Forge now binds
  its port before it migrates and answers `/healthz` meanwhile, and `/readyz`
  and every other path with 503 until it has started, so no probe kills a
  migrating instance and none sends it traffic. The log says `migrations still
  running` every minute until they are done.
  ([#825](https://github.com/forgepkg/forge/issues/825))
- The web UI's package page of a proxy, or of a group with proxy members, asked
  the upstream on every view once the package's listing was older than the
  proxy's metadata TTL, one step and one member after another: the page was
  slow, often showed less than Forge had cached, and opening it added the
  package to the browse list. The page now answers from what Forge holds,
  without asking the upstream, and says how old that is ("Cached 3 h ago").
  Once that is past the metadata TTL, the page refreshes the package in the
  background and shows what it found when it is done. Any reader of the
  repository can also refresh the package with **Refresh from upstream**. A
  package the proxy holds nothing of shows as not cached, with the same
  button, instead of being fetched by looking at it.
  ([#836](https://github.com/forgepkg/forge/issues/836))
- `forge.worker.last_success.time` was recorded only when a worker's pass
  succeeded, so with delta temporality
  (`OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE=delta`) only the export
  right after a successful pass carried it. Between the passes of a slow worker
  the series went stale, and when a worker stalled it vanished, so the
  `ForgeWorkerStalled` alert could not fire. It is now reported on every export
  for every worker that has had a successful pass, with the same name, unit and
  `forge.worker` attribute.
  ([#874](https://github.com/forgepkg/forge/issues/874))
- An upload of content Forge already stored, smaller than
  `s3.multipart_threshold` (a file pushed again, a layer another image shares),
  could fail now and then with `internal error`, the server logging a
  `DispatchFailure` with `BrokenPipe`. The S3 backend answers the conditional
  PUT of such an upload before it has read the body and closes the connection
  (versitygw does, AWS S3 may), and the S3 client, still sending the body, saw
  the broken connection instead of the answer. Such an upload is now settled by
  looking for the object, and stores it only when it is not there.
  ([#945](https://github.com/forgepkg/forge/issues/945))

### Security

- Docker: the config and layers of a deleted image, manifest or tag stayed
  pullable by digest for as long as someone fetched them once within
  `docker.unreferenced_blob_ttl_seconds` (24 h), since every `GET` or `HEAD`
  of a blob no manifest references renewed its grace period: anyone who could
  read the repository and knew a digest kept the content of a deleted image
  alive. A fetch renews it only for a client that may push the image (a `HEAD`
  with a push token, as `docker push` sends before it uploads a layer), so the
  registry sweeper releases such a blob at most that TTL after it was last
  pushed or mounted, however often it is pulled. The image page's delete
  dialog and [docs/docker.md](docs/docker.md#retention-and-garbage-collection)
  say what stays pullable and for how long.
  ([#576](https://github.com/forgepkg/forge/issues/576))
- A raw listing named entries a content selector hid from the caller: a
  page's `next` (and its `Link` header and HTML link) was the last entry the
  page read, hidden or not, so following `after=` walked through every hidden
  name of a directory, in a hosted, proxy or group repository alike, and a
  directory of hidden files alone answered `301` or an empty page rather than
  `404` once it held more than a page of them. A page now reads on past
  hidden entries until it holds `limit` visible ones (up to 1,000 entries),
  its `next` is the last of them, and a directory with no visible entry is
  not found. `npm audit` through a group, or a proxy, sent the upstream the
  packages a selector of the caller's hid, with the proxy's credentials: an
  audit now leaves out the packages the caller's selectors hide on any
  repository on the way to the proxy, the proxy's own included, as it leaves
  out reserved prefixes.
  ([#648](https://github.com/forgepkg/forge/issues/648))
- `npm audit` through a group told the proxy's upstream about packages under
  reserved prefixes in three cases: the legacy audit requests (`audits/quick`
  and `audits`, sent by npm 6, by `pnpm audit` and by npm when a bulk request
  fails) went out unchanged, with the whole dependency tree; a nested group's
  reserved prefixes were not applied when auditing through an outer group; and
  a bulk request whose body was not a JSON object went out unchanged. An audit
  through a group now leaves out the packages under the reserved prefixes of
  every group on the way to the proxy, in a bulk request and at every depth of
  a legacy request's tree (aliases of such packages too), and a body that
  cannot be filtered is refused with 400, never passed on.
  ([#650](https://github.com/forgepkg/forge/issues/650))
- A credential-forwarding realm that accepts no passwords from clients
  (`accept_client_passwords: false`) let its users' passwords go to the next
  credential-forwarding realm's upstream: when one of its users signed a client
  in with their password (HTTP Basic on the feeds and `/v2/token`,
  `npm login --auth-type=legacy`), a credential-forwarding realm after it in the
  realm order forwarded the name and the password to its own upstream. The
  sign-in was refused, but the password had reached a server that is not its
  realm's. Such a realm now keeps its accounts' names in the clients' chain:
  their passwords are refused there like a wrong one, without counting towards
  the sign-in lockout, and never reach another realm's upstream, as a local
  realm's passwords never do.
  ([#756](https://github.com/forgepkg/forge/issues/756))
- An import accepted a source `url` or `registry_url` with credentials in it
  (`https://user:pw@apt.example.com/debian`, as `sources.list` may write it),
  and the import worked, since the credentials went to the source as Basic
  auth. The password was then never sealed nor deleted on completion: it was
  stored in plaintext with the import, returned by every view of it and shown
  in **Admin → Repositories → Import**, and logged in the import's log lines
  and the audit line of every imported package, file and image. Such a URL
  is now refused with 400, as a proxy's `remote_url` is; give the
  credentials as `username` / `password`. An import that already holds one
  keeps it until it is deleted: check `GET /admin/repositories/{name}/imports`
  for URLs with credentials in them, delete those imports, and change the
  password at the source.
  ([#790](https://github.com/forgepkg/forge/issues/790))
- An apt proxy served a pool file whose path names no package (a file name
  that is no `<name>_<version>_<arch>.deb` in a directory that is no package
  name) to every reader, whatever their package selector allowed, and an
  upstream behind Jetty or Tomcat (Nexus, Artifactory) answered such a path
  with a package by dropping its `;` path parameters
  (`pool/main/o/openssh;x/openssh-server_…_amd64.deb;x`). Such a pool file is
  now only served to a reader every package is visible to, others get 404,
  and a pool path with a `;` is not found at all.
  ([#799](https://github.com/forgepkg/forge/issues/799))
- A NuGet feed import now refuses a `.nupkg` that is not the id and version the
  feed listed, and reports the item as failed. Before, a compromised or
  misbehaving feed could serve another package's file for a version it listed:
  the import stored that other package, and with `on_conflict: overwrite`
  replaced a version Forge already held with the feed's bytes.
  ([#813](https://github.com/forgepkg/forge/issues/813))
- Forge's JSON parser, the `serde_json` crate, moves from 1.0.154 to 1.0.157
  (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659). The parser
  refuses a document nested deeper than 128 levels, so that a hostile one
  cannot overflow the stack, which ends the process; a document made for it
  got past that limit where it was read as free-form JSON, as Forge reads npm
  request bodies (publish, login, audit), the documents of npm upstreams and
  image manifests. The other two advisories are about uses Forge's own code
  does not have (a raw value taken from an already parsed map, and maps with
  boolean keys).
  ([#941](https://github.com/forgepkg/forge/issues/941))
- Outgoing mail: Forge's SMTP client, the `lettre` crate, moves from 0.11.25 to
  0.11.26 (RUSTSEC-2026-0665 to RUSTSEC-2026-0669), so that a scanner no
  longer reports it. Forge has none of the uses the five advisories are about:
  it sends its own short messages, sets no custom headers, greets the mail
  server with the machine's host name, and neither reads mail from files nor
  runs as WebAssembly. With the update, an email address is refused when the
  part after `@` is an address literal that is not an IP address, or an
  internationalized domain that is not a valid host name, in the email
  settings and as a user's address alike.
  ([#941](https://github.com/forgepkg/forge/issues/941))
- Outgoing mail: Forge's SMTP client, the `lettre` crate, moves from 0.11.23 to
  0.11.25 (RUSTSEC-2026-0560 to RUSTSEC-2026-0565). Before, someone between
  Forge and a mail server reached with `starttls` could forge the server's
  replies, so that a message the server refused looked sent; a malicious or
  impersonated server could exhaust Forge's memory with a reply that never
  ends, or make the task sending the message panic; and a message for an
  address with a quoted local part (`"d "@example.com`) went to another mailbox
  (`d@example.com`). The `url` crate moves from 2.5.8 to 2.5.9
  (RUSTSEC-2026-0592): taking the origin of a URL of thousands of nested
  `blob:` prefixes overflowed the stack, which ends the process. Forge takes
  the origin only of URLs an administrator enters (a proxy's remote URL, the
  mail service's OAuth issuer) and of its own base URL. A scanner may still
  report `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620), which apt's signing
  keys use: the faulty AVX-512 code is compiled by a nightly Rust compiler
  only, and Forge is built with a stable one.

### Documentation

- The documentation site, <https://forgepkg.github.io/forge/>, has the guides
  of the Helm chart, the Kubernetes manifests and the monitoring examples as
  pages under **Running Forge**, next to the deployment guide; they were only
  READMEs under `deploy/` on GitHub.
  ([#521](https://github.com/forgepkg/forge/issues/521))
- The deployment guide said a service account's name is never forwarded to a
  credential-forwarding realm's upstream. That holds only while the `local`
  realm is enabled and comes before every such realm: behind a forwarding
  realm, a login or Basic attempt as a service account sends the local part of
  its name and the typed password upstream, and is then refused. The guide now
  says so, for service accounts and invited users.
  ([#551](https://github.com/forgepkg/forge/issues/551))
- The comment on `server.allowed_hosts` in `forge.toml.example` advised adding
  the name a reverse proxy rewrites `Host` to. That turns off the
  trusted-header realms' DNS-rebinding guard, since every request then names an
  allowed host. The comment and the deployment guide now say that the proxy
  must forward the client's own `Host`, and that such a name must never be
  listed.
  ([#583](https://github.com/forgepkg/forge/issues/583))
- Two step-by-step guides connect GitLab CI to Forge's NuGet feeds.
  [GitLab CI with workload identity](docs/gitlab-ci.md) lets every job of a
  project restore with a read-only role, and only the release job, on a
  protected tag or environment, push the packages a trusted publisher names.
  [CI with service accounts](docs/ci-service-accounts.md) does the same with a
  read token and a release token for pipelines that cannot use workload
  identity, and says how both methods run side by side.
  ([#618](https://github.com/forgepkg/forge/issues/618))
- The guides, the README and the changelog are a site,
  <https://forgepkg.github.io/forge/>, with navigation and search, built from
  `main`. `cargo xtask docs` builds it with mdBook (see
  [DEVELOPMENT.md](DEVELOPMENT.md#documentation-site)), and CI checks that
  every link of its pages goes to a page, heading or file that exists.
  ([#622](https://github.com/forgepkg/forge/issues/622))
- The deployment guide's web UI paths for deactivating a user and for issuing
  an API token (**Admin → Users → \<user>**, **Admin → Service accounts →
  \<account>**) lost their placeholders when rendered: the bare `<user>` and
  `<account>` read as HTML tags and were dropped. The guide escapes them now.
  ([#624](https://github.com/forgepkg/forge/issues/624))
- The `docs/` folder on GitHub has an index, [docs/README.md](docs/README.md):
  the guides by part, with what each covers. `cargo xtask docs` checks its
  links and fails when it leaves out a page of the site.
  ([#628](https://github.com/forgepkg/forge/issues/628))
- [GitLab CI with workload identity](docs/gitlab-ci.md#every-project-on-a-runner)
  shows how a GitLab Runner of your own runs the token exchange once for every
  job it builds, so that the projects only ask for the ID token, and how a
  runner can carry a service account's read token instead. A job with a
  `before_script` of its own keeps the exchange with `!reference`.
  ([#630](https://github.com/forgepkg/forge/issues/630))
- [GitLab CI with workload identity](docs/gitlab-ci.md#the-runner-writes-the-nuget-configuration)
  shows a runner that writes the NuGet configuration itself, so that projects
  carry none: a job with an ID token gets Forge's feed and the exchanged key,
  any other job a `NuGet.Config` kept base64-encoded in a CI/CD variable.
  ([#632](https://github.com/forgepkg/forge/issues/632))
- [Trusted publishing](docs/trusted-publishing.md#docker--oci-images) shows
  how GitHub Actions and GitLab CI jobs push container images with workload
  identity: the trusted publisher of a docker repository, which names images,
  `docker login -u oidc` with the exchanged key, and `dotnet publish
  -t:PublishContainer`, which needs no Docker daemon, with the credentials the
  .NET SDK reads.
  ([#658](https://github.com/forgepkg/forge/issues/658))
- The guides were brought in line with the code. [CI with service
  accounts](docs/ci-service-accounts.md) gives the CI accounts **Roles only**,
  not **Reader**, which reads every repository. The [NuGet guide](docs/nuget.md)
  pushes and unlists through a source of the hosted repository, since a group
  takes no NuGet pushes. DEVELOPMENT.md lists the root key of the secret
  encryption among the settings a server needs to start. The README and the
  format-plugin guide describe every format as a plugin built into the server,
  not a preview of further formats, and the format lists name apt and npm
  where they were missing.

### Known limitations

- apt repositories have no groups yet, a hosted one serves one distribution,
  and retention does not evict an apt proxy's cached files.
  ([#176](https://github.com/forgepkg/forge/issues/176))
- An apt upload or import refuses a package whose control member dpkg-deb
  compressed with zstd level 20 or higher (`-Zzstd -z20`) and that is larger
  than about 128 KiB: it declares a window of 32 MiB or more, which the
  decoder would hold whole for each such upload. Levels up to 19 and xz at
  any level are read ([apt repositories](docs/apt.md#limitations)).
  ([#815](https://github.com/forgepkg/forge/issues/815))

## [2.1.2]

### Fixed

- A first pull of a large layer through a Docker proxy could fail with
  `internal error` while the layer was stored all the same, and the next pull
  served it: the server logged `registry: blob read` with `NoSuchKey`. When the
  answer to an upload's `CompleteMultipartUpload` (8 MiB and more,
  `s3.multipart_threshold`) was lost, the S3 client sent it again, and
  versitygw answers a complete that is still under way with success at once,
  before the object is in place; the proxy then read the layer back too early.
  An upload that completes counts as stored only once its object can be read,
  waited for as long as an answer from S3.
  ([#682](https://github.com/forgepkg/forge/issues/682))

## [2.1.1]

### Features

- The upstream metadata documents that proxies hold at once while reading them
  share one budget per instance, `proxy.max_metadata_memory_bytes` (256 MiB by
  default). A read that would go over it waits for others to finish, up to
  `proxy.metadata_timeout_seconds`, then answers 503 with `Retry-After`, where
  before a restore against a cold proxy could grow the process past its memory
  limit and have it killed. The deployment guide's
  [Memory](docs/deployment.md#memory) section relates it to the pod's limit.
  ([#668](https://github.com/forgepkg/forge/issues/668))
- forge-server allocates memory with jemalloc instead of glibc's `malloc`.
  Memory freed after a burst of requests, mostly large proxy metadata
  documents, goes back to the system after about 10 s. With glibc it mostly
  stayed with the process, whose resident memory climbed under load toward the
  pod's memory limit and hardly came down. jemalloc takes its run-time options
  from `_RJEM_MALLOC_CONF` (**Memory allocator** in the deployment guide);
  glibc's `MALLOC_*` variables no longer apply.
  ([#669](https://github.com/forgepkg/forge/issues/669))
- Forge can publish patch releases of an older line, from its maintenance
  branch, while `main` heads for the next minor version: 2.1.1 ships 2.1.0's
  fixes without 2.2.0's changes. The image's `:<major>.<minor>` tag follows a
  line's newest patch, and `:latest` the newest release of all.
  ([#674](https://github.com/forgepkg/forge/issues/674))

### Fixed

- An npm proxy parsed the whole upstream packument into memory for every
  operation of a packument read, several times its size each: reading the full
  packuments of `typescript`, `@types/node`, `react-dom`, `tailwindcss` and
  `vite` at once took over 600 MiB, and OOMKilled pods with a 1 GiB limit. Each
  operation now reads only what it needs of it, a quarter of that. A full
  packument larger than `proxy.max_metadata_bytes` (`vite`'s, 39 MB) no longer
  answers 500: the full packument Forge serves leaves out the upstream's publish
  times and the README, and a version's manifest comes from the version's own
  document. A document over that limit is not downloaded again until the
  metadata TTL has passed.
  ([#671](https://github.com/forgepkg/forge/issues/671))

### Security

- The web UI's router serializes its state with `seroval`, which before 1.6.11
  let serialized output inject code (GHSA-f86p-h4j2-7qgj, GHSA-9wx9-5pv9-3349);
  the web UI now gets 1.6.12.
  ([#677](https://github.com/forgepkg/forge/issues/677))

## [2.1.0]

### Upgrade notes

- The anonymous mode `allowlist` and its `anonymous_ip_allowlist` are removed;
  the anonymous modes are `off` and `all`. An instance whose stored mode is
  `allowlist` comes up with anonymous access `off`, and the settings API
  refuses `"anonymous_mode": "allowlist"` and `anonymous_ip_allowlist`. To keep
  letting a network read without credentials, admit it at the load balancer
  instead: create a service account under **Admin → Service accounts** in a
  trusted-header realm, give it read grants on the repositories the network
  read anonymously (those that allow anonymous reads, and those the
  `anonymous` role has grants on), and have the load balancer name that
  account for the networks that were on the allowlist. See the deployment
  guide, "Trusted-header realms".
  ([#507](https://github.com/forgepkg/forge/issues/507))
- **Stop every 2.0.0 instance before the first 2.1.0 instance starts**,
  rather than rolling the upgrade. The first 2.1.0 instance migrates the
  database. While 2.0.0 instances still serve, the migration can wait behind
  a 2.0.0 database connection left inside a transaction, and every sign-in
  and token check of every instance then waits behind it, for up to 30
  minutes. An OIDC sign-in on a 2.0.0 instance can also link its identity to
  an account of a trusted-header realm meanwhile. With the Helm chart,
  upgrade with `--set strategy.type=Recreate` or scale the deployment to zero
  first; with the Kubernetes manifests, scale the `forge` deployment to zero
  before applying 2.1.0.
  ([#615](https://github.com/forgepkg/forge/issues/615))

### Features

- OpenTelemetry metrics, traces and logs, exported over OTLP/HTTP with the
  official OpenTelemetry SDK. `[telemetry]` turns each signal on (all are off
  by default), and the standard `OTEL_*` variables say where they go. The
  metrics cover requests by surface, proxy lookups by outcome with the upstream
  requests and bytes, S3 operations and the circuit breaker, the blob cache's
  counters, staging space, the outbox backlog, cache hits, the connection pool,
  every background worker's passes and restarts, retention, sign-ins, and an
  inventory of repositories, versions and stored bytes; no attribute carries a
  package, version, image, user or path, and `telemetry.per_repository = false`
  takes the repository names off. A request is a trace, joining the caller's
  from its `traceparent`, with the proxy lookup, the upstream requests (which
  carry the trace on) and the S3 operations beneath it; each worker pass is a
  trace of its own. A span's URL holds no query string, and the secret in the
  path of an npm web login is recorded as `{secret}`. Exported log records
  carry the trace they were written in. The Helm chart (`telemetry.*`) and the
  kustomize component `components/opentelemetry` turn it on, and
  `deploy/monitoring` has an example Collector configuration, a Grafana
  dashboard and alerting rules. See the deployment guide's Telemetry section.
  ([#178](https://github.com/forgepkg/forge/issues/178))
- Trusted-header realms: a `trusted_header` realm (**Admin → Authentication**)
  authenticates a request as the account a header of the load balancer or SSO
  proxy in front of Forge names, when the proxy proves itself with the realm's
  secret in a second header. The headers count only from a peer in
  `auth.trusted_proxy_cidrs`, for a request naming one of Forge's own host
  names, and only when the request has no credential of its own. A realm names
  only its own accounts (created under **Admin → Users**, or on the first
  request with `auto_provision`) and never makes anyone an administrator: its
  accounts never hold the `admin` role. Headers with a wrong secret or a name
  it may not use (a deactivated account's) name nobody: the request is served
  as one without credentials, never anonymously, so its own credential and
  signing in still work. A load balancer can so admit a network as an account
  with its own grants. See the deployment guide,
  "Trusted-header realms".
  ([#506](https://github.com/forgepkg/forge/issues/506))
- Service accounts: an account for a machine or a network that nobody signs in
  to, such as a CI pipeline, a build agent or a network the load balancer
  admits (**Admin → Service accounts**, or `POST /admin/users` with
  `"kind": "service"`). A service account has a description, roles and grants,
  and no password, invitation or email. The login screen, password Basic,
  credential forwarding and OIDC all refuse it, and it never holds the `admin`
  role. It authenticates with the API tokens an administrator issues for it,
  and through the one trusted-header realm it may belong to, which alone may
  name it. Deactivating it stops both. `GET /admin/users` gains `kind`,
  `description`, `realm` and `last_used_at` in its views, and a `?kind=` filter.
  The accounts that exist are users. See the deployment guide, "Service
  accounts".
  ([#508](https://github.com/forgepkg/forge/issues/508))
- Administrators delete images from the web UI: on the image page of a hosted
  docker repository, the whole image, a tag, a manifest (with the platform
  manifests and referrers only it kept) or a Helm chart's version. The admin
  API has it as `DELETE /admin/repositories/<name>/images?image=<image>`, with
  `reference=<tag|digest>` for a tag or a manifest. A hosted docker
  repository, deleted only once it holds no image, can now be emptied without
  the registry API.
  ([#509](https://github.com/forgepkg/forge/issues/509))

### Fixed

- Of two first pushes of the same package version that arrived at the same
  moment (two CI jobs, or two replicas), the one that lost the race failed
  with 409 even where the repository allows redeploys. It now replaces the
  version, as it would have a moment later. This holds for NuGet, npm and
  the other package formats; a repository without redeploys still answers
  409.
  ([#226](https://github.com/forgepkg/forge/issues/226))
- The retention preview of a package or proxy repository evaluated its rules
  at the Forge host's clock, while a run evaluates them at the database's.
  With the two clocks apart, a version near an `older_than_days`,
  `not_downloaded_for_days` or `not_pulled_for_days` boundary could be shown
  as kept and then be deleted by the run. The preview now evaluates at the
  database's clock, as image and file previews already did.
  ([#227](https://github.com/forgepkg/forge/issues/227))
- A proxy operation that reads several upstream documents (a version listing,
  dating the package delay of a package with many versions) kept every
  document it read until it answered: up to 256 of them, each up to
  `proxy.max_metadata_bytes`. An upstream serving large pages could make a few
  such operations hold gigabytes. One operation now keeps at most 4 ×
  `proxy.max_metadata_bytes` of documents. The documents past that are not
  read, and the format answers with the others: NuGet leaves the versions of
  an unread registration page to the listing.
  ([#230](https://github.com/forgepkg/forge/issues/230))
- The page of an image with many tags and manifests (a CI that tags every
  build, or a proxy of an image with thousands of tags upstream) took seconds
  to answer and held a server thread all the while: it compared every tag
  with every manifest, 24 s for 50,000 of them. It now answers in
  milliseconds, and lists the newest 1,000 tags and 1,000 manifests, saying
  how many the image has (`tags_total` and `manifests_total` in
  `GET /browse/images/<repo>/<image>`).
  ([#240](https://github.com/forgepkg/forge/issues/240))
- The browse of a docker group listed the images and tags of every member the
  reader could read, ignoring the group's guards. An image a proxy member had
  cached under one of the group's `reserved_prefixes`, or of a name an owning
  hosted member has (`prefer_hosted`), was listed with a `docker pull`
  command that the group then refused, which is exactly the
  dependency-confusion image the guards keep out. The group's own content
  selector was not applied either. The images list, an image's page and a
  chart's page now show what a pull through the group serves. A manifest of
  a lower priority member no longer wears a tag that a higher priority
  member's manifest answers.
  ([#241](https://github.com/forgepkg/forge/issues/241))
- Browse kept listing repositories as they were for up to 30 seconds after an
  administrator created, renamed, deleted or took one offline, or changed a
  group's members, under **Manage**: a renamed repository was still listed
  under its old name, which then showed as empty. Those changes now refresh
  what Browse shows.
  ([#244](https://github.com/forgepkg/forge/issues/244))
- A docker proxy's images showed when Forge first cached them as "Pushed" (the
  manifests on an image's page) and "Last pushed" (the images of the
  repository), as if pushed to the upstream then. A proxy labels them
  "Cached" and "Last cached", as package versions already were.
  ([#248](https://github.com/forgepkg/forge/issues/248))
- The last run of a package or proxy repository's retention policy counted the
  versions it decided on as `evaluated` ("of N" on the Retention screen), not
  the versions it inspected. It now counts every candidate version, as the
  preview does and as docker and raw runs already did.
  ([#439](https://github.com/forgepkg/forge/issues/439))
- npm repositories read a package's tarball as npm unpacks it, contiguous-file
  entries (type `7`) included: a `package.json` of that type after a regular
  one is the version's manifest, as it is the one npm installs, and such
  entries count in `dist.fileCount`. Forge skipped them, so a tarball could
  show other dependencies and install scripts in Forge than run on install.
  ([#504](https://github.com/forgepkg/forge/issues/504))
- A NuGet package that repeats an entry name was refused, whether pushed or
  fetched through a proxy, though NuGet restores it. On nuget.org,
  `Microsoft.Extensions.Caching.Memory`, `Microsoft.Extensions.Hosting.Abstractions`
  and `Microsoft.Extensions.Logging.Abstractions` 3.1.0 hold `packageIcon.png`
  twice, so a restore that needed them failed with 502. Forge now reads every
  entry of the archive as NuGet does, and refuses only a repeated manifest,
  which NuGet refuses too.
  ([#533](https://github.com/forgepkg/forge/issues/533))
- A request or background task dropped while Forge began a database
  transaction (a client that went away, a request past its deadline) could
  leave a database connection inside an open transaction that Forge did not
  know of. What later ran on that connection was not committed and not seen
  by others, held its locks, and was rolled back when the connection closed
  10 to 30 minutes later: requests could hang that long, and writes made in
  between were lost, such as a resumed Nexus import's record of an item it
  had copied. Beginning a transaction is now safe against cancellation.
  ([#570](https://github.com/forgepkg/forge/issues/570))

### Security

- npm repositories read a tarball's directories as npm unpacks them. To npm, a
  directory entry (of type `5`, or of type `0` with a path ending in `/`) has no
  body, whatever size its header gives: the next entry starts right after its
  header. Forge skipped the size the header gave, so a tarball could hide from
  Forge the `package.json` npm installs, with other dependencies and install
  scripts than Forge showed, and Forge read an entry `package/package.json/` as
  the manifest npm takes for a directory. Such a directory is no longer read as
  a file, and a tarball whose directory entry has a body is refused.
  ([#540](https://github.com/forgepkg/forge/issues/540))
- A NuGet package whose entry carries the ZIP64 extra field twice is refused.
  The field can give where the entry's data starts, and NuGet reads the first
  one while Forge read the last: a package could so hold two manifests, Forge
  checking and showing one identity and its dependencies while NuGet installed
  another. Neither NuGet nor .NET writes the field twice.
  ([#541](https://github.com/forgepkg/forge/issues/541))
- npm repositories read a tarball as npm unpacks it in more ways, and refuse
  one they cannot follow. A tarball could still hold a `package.json` npm
  installs that Forge never read, with other dependencies and install scripts
  than Forge showed: after a single zero block, in the body of a header npm
  rejects (a checksum npm reads over 12 bytes, a link target on a file, an
  empty path, a base-256 number npm cannot read, a name that goes on past its
  end), in a second gzip member, or behind a PAX record npm reads otherwise.
  And a file such as `./package.json`, `package\package.json` or
  `package/PACKAGE.JSON` is `package.json` to npm, or to npm on another
  system, but was not to Forge. Forge now reads every gzip member, and refuses
  data after the end of the archive, such headers and records, and a file it
  cannot tell npm does not take for `package.json`. `npm pack` writes none of
  these.
  ([#554](https://github.com/forgepkg/forge/issues/554))
- `npm logout` sends the API token it revokes in the request's path, and the
  `forge::audit` line of the request recorded that path, so the console log
  held the token, and with telemetry on the request's span (`url.path`) and
  the exported log record did too. The token stays valid when the logout
  fails (another account's token, a workload key, a database error). Both now
  record it as `{secret}`.
  ([#557](https://github.com/forgepkg/forge/issues/557))
- npm repositories refuse a tarball holding a `package.json` behind a Windows
  root. npm (node-tar) strips a drive, a UNC root or a device root at the
  start of an entry's path, also on Linux and macOS: before the first
  component is stripped (npm 10), or after it (npm 11.20 and later). A file
  such as `package/c:package.json`, `package/\\server\share\package.json` or
  `C:C:package.json` is so the `package.json` npm installs, while Forge read
  the tarball's other one and showed other dependencies and install scripts
  than ran on install. `npm pack` writes no such path.
  ([#571](https://github.com/forgepkg/forge/issues/571))
- NuGet repositories refuse a package whose end-of-central-directory record
  NuGet reads otherwise than Forge: one marking ZIP64 in its central
  directory's size alone, or in its disk numbers alone, and a last record
  whose comment runs past the end of the file. Forge and NuGet then read
  different central directories, so a package could hold two manifests,
  Forge checking and showing one identity and its dependencies while NuGet
  (.NET 8 and .NET Framework, for the comment) installed the other. Neither
  NuGet nor .NET writes such a record.
  ([#572](https://github.com/forgepkg/forge/issues/572))
- A NuGet package whose entry carries a ZIP64 extra field of 28 bytes or more,
  with a value its header does not mark before one it does, is refused. .NET 8
  and later read each value of such a field at its fixed place, Forge one marked
  value after the other: a package could so point the two at different local
  headers and hold two manifests, Forge checking and showing one identity and
  its dependencies while NuGet (`dotnet restore`) installed the other. Neither
  NuGet nor .NET writes such a field.
  ([#592](https://github.com/forgepkg/forge/issues/592))

### Documentation

- The Docker guide says what deleting one of several tags of a digest leaves,
  by a retention rule or the registry API: the manifest stays under its other
  tags. It also says that a pull counts for every tag of its digest, so
  `tag_not_pulled_for_days` keeps a tag while another tag of the same digest
  is pulled, and that aliases such as `latest` take places among the
  `keep_last_n_tags` unless they are protected.
  ([#510](https://github.com/forgepkg/forge/issues/510))

## [2.0.0]

A new major release, installed fresh: 2.0.0 does not upgrade 1.0 or 1.1.
Install it on an empty PostgreSQL database and an object store of its own;
[docs/deployment.md](https://github.com/forgepkg/forge/blob/main/docs/deployment.md)
lists the required settings. It adds npm and raw (generic file)
repositories, serves every package repository at `/repository/<name>/`,
keeps Helm charts as OCI artifacts in docker repositories, invites users by
email, and manages roles, access levels and retention in the web UI. Every
format is built in: Docker / OCI, NuGet, npm and raw. Forge is licensed
under the MIT License (up to 1.1.0: the GNU AGPL v3 or a commercial
license), and is published as `ghcr.io/forgepkg/forge` for `linux/amd64`
and `linux/arm64`, with the Helm chart `oci://ghcr.io/forgepkg/charts/forge`.

### Upgrade notes

- **2.0.0 does not upgrade 1.0 or 1.1.** There is no upgrade path: 2.0.0 is
  installed fresh, with an empty PostgreSQL database and an object-store
  bucket (or prefix) of its own. Startup refuses a database created by 1.x or
  by a build before 2.0.0 ("the database was created by Forge 1.x or by a
  build before 2.0.0, and 2.0.0 does not upgrade it"). Upgrades are from 2.0.0
  on.
  ([#490](https://github.com/forgepkg/forge/issues/490),
  [#498](https://github.com/forgepkg/forge/issues/498))

### Features

- Credential forwarding: a realm can keep an argon2id hash of every password
  its upstream (e.g. a Nexus) accepts (**Keep a password hash of successful
  logins**, `capture_password_hash`, off by default; unchecking it deletes the
  hashes). Once the hashes are in place the realm can stop asking the upstream
  and sign its users in with them (`captured_password_only`), and its accounts
  can be switched to local accounts with the same password, one by one or all
  at once (`POST /admin/users/{id}/convert-to-local`,
  `POST /admin/realms/{id}/convert-to-local`), so the upstream can be retired
  without asking every user for a new password.
- **OIDC login without a client secret**: an `oidc` realm can authenticate
  at Microsoft Entra with a federated identity credential instead
  (`client_authentication = "federated_credential"`). Forge signs a
  short-lived client assertion itself, as an OpenID Connect issuer of its
  own (`server.public_base_url`), publishing
  `/.well-known/openid-configuration` and its keys at
  `/.well-known/jwks.json`. The keys are RSA-2048, shared by every instance
  through the database (sealed with `[crypto]`), and rotated every 30 days,
  each new key published two days before it signs. The realm shows the
  issuer, subject (`<client id>@<realm issuer>`) and audience to register.
  See [DEVELOPMENT.md](https://github.com/forgepkg/forge/blob/main/DEVELOPMENT.md#without-a-client-secret-a-federated-credential).
  ([#302](https://github.com/forgepkg/forge/pull/302))
- Helm: `extraObjects` can also be a map, whose keys only name its entries.
  Helm merges a map across values files, so each file can add its own
  objects, and a later one replaces an entry by its key or drops it with
  `null`; a list in a later file replaces the whole list. Lists keep
  working.
  ([#288](https://github.com/forgepkg/forge/pull/288))
- **Import from Nexus**: copy a Nexus 3 hosted repository into a Forge hosted
  repository of the same format, one repository at a time: NuGet packages,
  and Docker images with their digests, multi-platform indexes, signatures
  and SBOMs. In the web UI (a hosted repository's
  **Import from Nexus**) or the admin API
  (`/admin/repositories/{name}/imports`). The source is checked before an
  import starts; a dry run reports the counts, the size and the conflicts
  without writing. Packages are verified against Nexus' checksums and
  written through the normal push path, keep their publish dates, last
  downloads and uploaders, and are audited as imports. A version Forge has
  with other bytes is skipped and reported, overwritten, or fails the
  import, as chosen. An import resumes after a restart, a failure or a
  cancel, failed items can be retried on their own, and running it again
  copies only what is new. The Nexus password is sealed with the secret
  encryption and deleted when the import completes. See
  [docs/nexus-import.md](docs/nexus-import.md).
  ([#183](https://github.com/forgepkg/forge/issues/183))
- npm registries: repositories of `"format": "npm"`, served at
  `/repository/<repository>/` for npm, pnpm, Yarn and Bun. Hosted ones take
  `npm publish` (the tarball checked against the integrity the client claims
  and the version it names, under the repository's deployment policy),
  dist-tags and `npm deprecate` with the level `write`, and `npm unpublish`
  with `delete`. Proxies cache `registry.npmjs.org` or any registry, with
  Basic credentials or a token sent as `Authorization: Bearer` to its own
  origin only, and serve the upstream's dist-tags, deprecations and publish
  times, verified tarballs and the publication delay. Groups merge their
  members, take publishes into a writable member, keep reserved scopes
  (`@acme`) away from proxy members and pass `npm audit` on to their proxy
  without the reserved names. `npm login` is approved in the browser on a
  page of the web UI, or checks a password (`yarn npm login`), and mints an
  API token that `npm logout` revokes; npm clients send API tokens as
  `Authorization: Bearer`, which every format plugin's repositories now
  accept. Retention never deletes a version a dist-tag names. The web UI
  shows a package's dist-tags, deprecated versions and README, and a
  repository's `.npmrc` and `.yarnrc.yml` lines and install commands. npm is
  a built-in format plugin (`crates/formats/npm`). See
  [docs/npm.md](docs/npm.md).
  ([#41](https://github.com/forgepkg/forge/issues/41))
- Hosted NuGet repositories have a deployment policy, like raw and npm ones:
  allow redeploys, refuse them (the default), or read-only, which refuses
  every push, unlist and delete. `allow_redeploy` says the same and follows
  it. A NuGet group may have a writable member, a hosted member that pushes,
  unlists and deletes through the group go to. The web UI's repository form
  offers both.
  ([#41](https://github.com/forgepkg/forge/issues/41))
- Raw (generic file) repositories, like Nexus' raw-hosted, raw-proxy and
  raw-group: `"format": "raw"` repositories serve arbitrary files under
  arbitrary paths at `/repository/<repository>/<path>`. Uploads are a `PUT` with an
  API token or a multipart form (Nexus' `raw.directory` / `raw.assetN` fields
  work); downloads answer one `Range`, conditional requests, an `ETag` (the
  SHA-256) and `Last-Modified`, and `<file>.sha256`, `.sha512`, `.sha1` and
  `.md5` from the stored digests, so `sha256sum -c` checks a download.
  Directories list as HTML or JSON, a page at a time. A hosted repository's
  deployment policy allows redeploys, refuses them (the default) or makes it
  read-only; files download unless the repository displays them `inline`, and
  are sandboxed either way. Paths with `..`, `.`, empty segments, backslashes
  or encoded slashes are refused. A proxy fetches from any HTTP(S) base URL,
  following redirects (GitHub release assets) with its credentials sent to
  its own origin only, re-validates cached files after `max_age_seconds` (`0`:
  never), remembers misses, and serves its cached copy while the upstream is
  down; a group serves a path from its first member that has it. Content
  selectors match paths, retention deletes files by path prefix, age and
  downloads or keeps the newest per directory, and the web UI browses a
  repository's tree, uploads and deletes files and shows each file's URL and
  `curl` commands. See [docs/raw.md](docs/raw.md).
  ([#42](https://github.com/forgepkg/forge/issues/42))
- Helm charts pushed to a docker repository (`helm push`) have a page of their
  own in the web UI: the chart's versions, the `helm install` and `helm pull`
  commands of the selected one (the newest release by default) with the
  `helm registry login` to run first, its `Chart.yaml` facts (appVersion,
  description, home, sources, maintainers, dependencies), its README and its
  default values. The browse API serves them at
  `GET /browse/chart?repo=<name>&image=<image>&digest=<manifest digest>`; a
  proxy shows them once the chart has been pulled through it. See
  [docs/docker.md](docs/docker.md#helm-charts).
  ([#43](https://github.com/forgepkg/forge/issues/43))
- A proxy's retention rules (`scope: proxy_cached`) can keep a working set of
  each package: `keep_last_n` keeps the newest N cached versions the upstream
  lists, and `keep_n_most_downloaded` the N cached versions pulled most
  recently (by when they were last pulled, not how often). A version any proxy
  rule keeps is never evicted, however long nobody pulls it, so a quiet package
  no longer loses every cached version and stays restorable while the upstream
  is unreachable. The Retention screen offers both on proxy rules, and a new
  proxy policy starts by keeping the newest three versions of each package.
  ([#59](https://github.com/forgepkg/forge/issues/59))
- Forge runs on arm64: each release publishes `ghcr.io/forgepkg/forge` for
  `linux/amd64` and `linux/arm64` as one multi-platform image under the same
  tags, so arm64 nodes (AWS Graviton, Azure Cobalt, Ampere, Raspberry Pi) and
  Apple Silicon machines pull an image of their own platform, without
  emulation. Each platform's image carries its own SBOM and provenance
  attestations. The release signs the multi-platform index and each platform's
  image, so the release notes' `cosign verify` command passes for each of their
  digests, and the Helm chart pins the index digest. `cargo xtask docker-build
  --platform linux/arm64` builds the arm64 image from a checkout.
  ([#186](https://github.com/forgepkg/forge/issues/186))
- **Admin → Settings** (`/manage/settings`) sets who may read without signing
  in (the anonymous mode and its IP allowlist, next to the repositories that
  allow anonymous reads) and how people sign in (the login screen, password
  Basic on the feeds, the session lifetimes and the lockout), for every
  instance and without a restart: the instance that takes a change applies it
  at once, the others within `auth.realm_cache_ttl_seconds`. The admin API
  offers the same as `GET`/`PUT /admin/settings/auth`; a `PUT` changes the
  fields it names and refuses a wrong value with 400 and what is wrong. A
  repository's page shows the server-wide anonymous mode next to its own
  anonymous access.
  ([#294](https://github.com/forgepkg/forge/issues/294))
- Hosted repositories can grant package-scoped write and delete access to
  workload identities through trusted publishers, independently of their realm
  reader role. Manage trusted publishers through the admin API or the repository
  admin page; publisher changes revoke their rights from outstanding workload
  keys and registry tokens without revoking the realm's other keys.
  ([#306](https://github.com/forgepkg/forge/issues/306))
- A built-in `writer` role: `read` and `write` on every repository, no
  `delete` and no `admin`. A writer publishes NuGet packages, container images,
  Helm charts and raw files (new ones too) to every repository but cannot
  unlist or delete versions, delete tags, delete or replace raw files, or reach
  the admin API; `/admin/me` reports the
  `repo.write` capability. **Admin → Users** shows each user's access level
  (admin, writer or reader) from their roles, and the user's page switches it.
  `docs/deployment.md` describes the built-in roles.
  ([#318](https://github.com/forgepkg/forge/issues/318))
- Forge can send email: **Admin → Email** (`/manage/settings/email`) sets up
  the email service, starting with an SMTP server (STARTTLS or implicit TLS,
  with a username and password or as a relay), with a test send and the last
  failed send on the page. The settings live in the database only, with no
  `forge.toml` section or environment variable, apply on every instance
  without a restart, and the password is sealed at rest with secret
  encryption and never returned. The admin API is `/admin/settings/email`
  (`GET`, `PUT`, `DELETE`) and `POST /admin/settings/email/test`.
  ([#319](https://github.com/forgepkg/forge/issues/319))
- The email service can send through Microsoft 365: a **Microsoft 365 (Graph)**
  transport on **Admin → Email** signs in as an Entra app registration with
  the client credentials grant and sends with Graph's `sendMail`, so no mailbox
  password is stored and SMTP AUTH can stay off. The app authenticates with a
  client secret (sealed at rest, bound to the tenant and app) or with a
  federated credential: Forge signs the client assertion with the issuer keys
  federated OIDC realms use, and the page shows the issuer, subject and
  audience to register. `docs/deployment.md` walks through the setup, including
  limiting the app to the sender mailbox with RBAC for Applications.
  ([#320](https://github.com/forgepkg/forge/issues/320))
- The email service can send through an SMTP server that takes OAuth tokens
  (SASL `OAUTHBEARER`, or `XOAUTH2`), such as Stalwart: the **SMTP server with
  OAuth** transport on **Admin → Email** stores no mailbox password. Forge
  registers itself with the mail server's authorization server (RFC 7591,
  authenticated by an initial access token or an account, which are never
  stored) or uses a client entered by hand, and the mailbox authorizes it once,
  in the browser (the code flow with PKCE) or with a code on another device (RFC
  8628); the client credentials grant works too. Forge refreshes its access
  token, stores a rotated refresh token sealed at rest, and asks for a new
  authorization on the page when a refresh is refused. `docs/deployment.md`
  walks through the setup with Stalwart.
  ([#321](https://github.com/forgepkg/forge/issues/321))
- Users are invited instead of given a password: **Admin → Users → New user**
  creates the account with its email address and access level (reader, writer
  or admin), and Forge emails its user a single-use link,
  `/invite#<token>`, with which they choose their own password before signing
  in. The user's page resends the invitation, copies a new link (shown once,
  for an install without email) or revokes it, and the users list shows who is
  still invited. Only the token's hash is stored; the link expires after the
  lifetime set on the email settings page (72 hours by default), and
  deactivating or deleting the account revokes it. Until the password is
  chosen the account signs in by no path, and no credential-forwarding or OIDC
  realm can take its name.
  ([#322](https://github.com/forgepkg/forge/issues/322))
- The web UI manages RBAC without the `/admin` API: roles with their grants
  and members (deleting a role first names the users and grants it takes
  along), content selectors (with a box that tests a package name against the
  patterns, and a delete that first names the grants it removes), each user's
  roles and effective access, and token scopes, which a token gets when it is
  created and an administrator can change later. The user list shows each
  user's roles instead of `admin` or `reader`, a repository's page shows the
  anonymous role's grants on it next to its anonymous-read flag, and a
  workload-identity rule picks its role from a list. For these screens,
  `GET /admin/roles` counts each role's grants and users,
  `GET /admin/roles/{id}/users` lists its members,
  `GET /admin/content-selectors/{id}/grants` lists the grants a selector
  scopes, `POST /admin/content-selectors/match` tests a package name, a user
  lists its `roles`, and `GET /browse/repos` gives each repository's `id`.
  ([#369](https://github.com/forgepkg/forge/issues/369))
- Tokens created in the web UI now expire after 90 days by default, with 30-day,
  one-year, custom-date and no-expiry choices. Expiry is shown when the secret is
  created and in token lists; the API rejects an expiry that is not in the future.
  ([#371](https://github.com/forgepkg/forge/issues/371))
- A user's page (**Admin → Users → <user>**) deactivates, reactivates and signs
  the user out everywhere, each after a confirmation that says what happens,
  without the `/admin` API. Deactivating refuses every sign-in, ends the
  user's sessions and revokes a pending invitation; their tokens are refused
  but not revoked, so reactivating lets them work again, and the confirmation
  counts them. Deactivating the last active administrator is refused with the
  server's reason. Signing out everywhere ends the user's browser sessions;
  for a credential-forwarding account it also checks the password against the
  upstream again and revokes the tokens minted from a forwarded sign-in. The
  delete confirmation suggests deactivating an account that should be kept.
  ([#372](https://github.com/forgepkg/forge/issues/372))
- Each hosted or proxy repository has a Retention screen (**Repositories →
  <name> → Retention**): it edits the repository's policy rule by rule (package,
  proxy eviction, raw file or image rules, by the repository's format), previews
  what the policy in the form would remove before it is saved, asks before
  saving a policy whose runs delete and before removing one, starts a run, shows
  the last run, and lists the audit log, filtered to one run and paged back.
  `POST /admin/repositories/{name}/retention/preview` takes a draft `policy` to
  evaluate in place of the stored one: it is checked like a `PUT` of it,
  evaluated even when disabled, and never stored. Until now retention was
  managed through the admin API only.
  ([#373](https://github.com/forgepkg/forge/issues/373))
- Administrators can permanently delete a hosted package version from its package page after confirming the repository, package and version.
  ([#374](https://github.com/forgepkg/forge/issues/374))
- The web UI has a design of its own: Forge's design system replaces the
  Catalyst kit on every screen. A navigation rail takes the place of the top
  bar, with the places, the administration screens and the repositories you
  can read, each with its kind and format; on phones it opens as a drawer.
  Screens open with a header of breadcrumbs, title, badges and actions, lists
  are tables, and detail screens show their connect and install commands next
  to the content. The interface uses IBM Plex Sans and JetBrains Mono, served
  by Forge itself, and offers three themes (Light, Light with dark rail and
  Dark; System follows the operating system). Deleting files and revoking
  tokens ask for confirmation in a dialog.
  ([#397](https://github.com/forgepkg/forge/issues/397))
- Administration has a System screen: it lists the keys of the secret
  encryption at rest, rotates the data key or the key-encryption key and re-wraps the
  keys under the current root key after asking first, and shows the local blob
  cache of the instance that answered: its hit ratio, what it served, its size
  against the limit, its evictions and whether S3 is reachable. Until now these
  were `GET /admin/crypto/keys`, `POST /admin/crypto/rotate/{dek,kek,root}` and
  `GET /admin/blob-cache` only.
  ([#404](https://github.com/forgepkg/forge/issues/404))
- Grants and token scopes give ordered access levels, `read` < `write` <
  `delete`, each including the ones below it: one grant gives full access to a
  repository, a role can no longer push to a repository it cannot pull from,
  and a content selector on a `write` grant filters what its holder reads as
  well as what it publishes. A role holds one grant per repository and
  selector. The role page and the token dialogs pick one level, labelled with
  the Nexus actions it covers (`read`: browse, read; `write`: add, edit;
  `delete`: delete), and a token's admin opt-in is a checkbox of its own.
  `docs/deployment.md` describes the levels.
  ([#411](https://github.com/forgepkg/forge/issues/411))
- Retention policies can set a per-repository logical size budget. When a
  repository exceeds its maximum, retention evicts least-recently used eligible
  content toward a configurable target, while preserving rule protections. The
  Retention screen shows the current repository size and budget status.
  ([#417](https://github.com/forgepkg/forge/issues/417))
- **Admin → Retention** switches retention runs off and on for every repository
  and instance, and sets how long the retention audit log is kept. While runs
  are off no run starts, a run in progress stops before its next batch, Run now
  answers 409, and each repository's Retention screen says so; policies can still
  be edited and previewed. A failed run is retried after its policy's interval
  rather than the old global default.
  ([#429](https://github.com/forgepkg/forge/issues/429))
- Raw file repositories are a format plugin, `crates/formats/raw`, like
  NuGet: the plugin speaks the raw protocol (paths, checksum sidecars,
  listings, Nexus' form fields, a proxy's upstream URLs) and the server's new
  file store keeps the files. The plugin contract gains a second storage
  model for this: a format whose descriptor says `Storage::Files` asks the
  host for files and directories, stores and deletes files, and serves a file
  with `Action::ServeFile`; `render` may now answer with any action `handle`
  can. `GET /admin/formats`
  and the repositories API report what a repository holds (`storage`:
  `packages`, `files` or `images`). See
  [docs/format-plugins.md](docs/format-plugins.md#files-formats).
  ([#431](https://github.com/forgepkg/forge/issues/431))
- Docker / OCI is a format plugin, `crates/formats/docker`, like NuGet and
  raw: the plugin speaks the distribution-spec protocol (paths, names,
  manifests, error answers, Helm charts, an upstream registry's URLs), and the
  server's image store keeps the images, the registry tokens and the
  authorization. `/v2` answers as before. The plugin contract gains a third
  storage model for this, images: a plugin whose descriptor says
  `Storage::Images` asks the host for manifests, blobs, tags and referrers,
  runs upload sessions and stores manifests through it, and serves a blob or
  a manifest with `serve-blob` and `serve-manifest`; a proxy's plugin names
  the upstream's URLs and the host fetches them, exchanging the upstream's
  Bearer tokens. `GET /admin/formats` lists Docker from its descriptor, with
  its version and description. See
  [docs/format-plugins.md](docs/format-plugins.md#images-formats).
  ([#447](https://github.com/forgepkg/forge/issues/447))
- npm can publish from GitHub Actions and GitLab CI, including self-hosted
  GitLab, without a stored token through its native OIDC token exchange.
  Exchanged keys use the workload realm's lifetime, claim rules and repository
  permissions, including a group's writable member.
  ([#467](https://github.com/forgepkg/forge/issues/467))

### Fixed

- A database failure while checking a browser session or its CSRF token
  answered 500; it answers 503 with `Retry-After`, like the token and
  password checks, which now send `Retry-After` too.
  ([#205](https://github.com/forgepkg/forge/issues/205))
- Trusted publishing: a workload token answered 401 "invalid credentials"
  while its issuer's discovery document or keys could not be fetched and
  were not cached yet (after a restart, on a new replica, at the hourly key
  refresh), so CI jobs failed instead of retrying. It answers 503 with
  `Retry-After`, at the token exchange too.
  ([#202](https://github.com/forgepkg/forge/issues/202))
- Trusted publishing: after a realm edit, the other instances refused the
  workload keys the editing instance issued under the new configuration
  for up to `auth.realm_cache_ttl_seconds`, and could refuse an exchange
  with 401 "realm changed during the exchange". An instance now reloads
  the realms when a key names a configuration it does not have yet.
  ([#203](https://github.com/forgepkg/forge/issues/203))
- Trusted publishing: an instance whose clock ran behind the database's
  could exchange a CI token a second time just after the record of its
  first exchange was cleaned up. Whether a token has expired is decided on
  the database's clock, and the record is kept 15 minutes past the token's
  expiry. ([#204](https://github.com/forgepkg/forge/issues/204))
- Docker registry: a registry token got with a workload key
  (`docker login -u oidc`) worked again once the key's record was cleaned
  up, and one got with a CI token directly stopped working when a key
  exchanged from that CI token ended. A registry token stands and falls
  with the credential it was got with, and expires no later than it.
  ([#201](https://github.com/forgepkg/forge/issues/201))
- S3 `default_chain` credentials: an STS or container credentials endpoint
  that could not be reached counted as a refusal, so requests answered 500
  instead of 503, and with the blob cache an instance restarted during the
  outage failed to start instead of starting degraded.
  ([#208](https://github.com/forgepkg/forge/issues/208))
- Blob cache: making room deleted the evicted files while every cache hit
  on the instance waited, on the threads that serve requests, and each
  miss read the disk's free space. Evicted files are deleted in the
  background, and the free space is read once a minute.
  ([#212](https://github.com/forgepkg/forge/issues/212))
- Blob cache: after a restart, concurrent downloads of a cached blob each
  read and hashed the whole file before serving it; each file is checked
  once. ([#210](https://github.com/forgepkg/forge/issues/210))
- Blob cache: a blob garbage collection deleted stayed in the other
  instances' caches until it was evicted. Every instance drops such blobs
  at startup and every 10 minutes.
  ([#211](https://github.com/forgepkg/forge/issues/211))
- Docker registry: while S3 was unavailable, uncached pulls, pushes and the
  finish of a chunked upload answered 500 instead of 503 with
  `Retry-After`, and an upload whose body the client aborted answered 500
  instead of 400. ([#209](https://github.com/forgepkg/forge/issues/209))
- Blob cache: a docker blob pushed in several chunks was cached about twice:
  every chunk was written through to the cache next to the assembled blob,
  and evicted as much content that is downloaded. Only the blob is cached.
  ([#213](https://github.com/forgepkg/forge/issues/213))
- Blob cache: with several replicas, `GET /admin/blob-cache` answered with
  the statistics of whichever replica served the request, without saying
  which one. The response names it in `instance` (host name and start
  time), and the deployment guide says the numbers are per instance.
  ([#214](https://github.com/forgepkg/forge/issues/214))
- Docker image retention kept deleting what a run had decided after its
  policy was disabled, switched to dry run or changed, after the run lost
  its lease, and when the image changed meanwhile: it deleted a tag pulled
  since, older tags after the newest were deleted, and the signature of an
  image tagged again. Like package retention, a run now stops when its
  policy or lease changes, and applies an image's decisions only after
  evaluating its current state again.
  ([#215](https://github.com/forgepkg/forge/issues/215))
- Docker proxies: a tag list was cut short, without a link to the next
  page, when the upstream paged its tags (`Link: rel="next"`, as Quay
  does) or refused a large `n` (then only the cached tags were listed), so
  Renovate, Flux or `skopeo list-tags` missed tags; groups inherited it. A
  proxy follows the upstream's pages, asks again without `n` when one is
  refused, and links to its next page when the upstream has more. A group
  ends its page where a member left tags out.
  ([#216](https://github.com/forgepkg/forge/issues/216))
- Docker proxies: a fetch from the previous upstream that was still running
  when the proxy was pointed at another `remote_url` cached its tag,
  manifest or layer after the repoint had emptied the cache, so the
  previous upstream's tag was served for `metadata_ttl_seconds`. Such a
  fetch caches nothing; its client is asked to retry (503).
  ([#217](https://github.com/forgepkg/forge/issues/217))
- Docker registry: the sweeper could release a layer a client had just
  confirmed, so the manifest push answered `MANIFEST_BLOB_UNKNOWN`: a pull
  or `HEAD` of a blob recorded its use at most hourly, which with
  `docker.unreferenced_blob_ttl_seconds = 3600` left no time, and pushing
  or mounting a blob the image already had recorded none. Pushes and
  mounts record the use, and pulls record it every tenth of the TTL.
  ([#218](https://github.com/forgepkg/forge/issues/218))
- Docker groups named their `writable_member` by name: renaming that
  repository broke group pushes, and a repository created later under the
  old name silently became the push target. The member is stored by id, and
  the admin API and web UI show its current name.
  ([#219](https://github.com/forgepkg/forge/issues/219))
- Proxies of a format plugin (NuGet, npm): an upstream that refuses the
  proxy's credentials (401, 403), or serves a package the proxy does not take
  (too large, unreadable, not the version asked for, not matching the digest
  the upstream publishes), with nothing cached for the request, answered 500.
  It answers 502: the upstream or the proxy's settings need fixing, retrying
  does not help.
  ([#41](https://github.com/forgepkg/forge/issues/41))
- Proxies: `server.request_timeout_seconds` (900 s) cut off a first download
  long before `proxy.download_timeout_seconds` (1800 s), since a proxy stores
  the whole package or layer before it answers; a large layer from a slow
  upstream answered 408 and could never be cached. A download from the
  upstream extends its request's deadline to its own, and the request has
  `request_timeout_seconds` again after it.
  ([#220](https://github.com/forgepkg/forge/issues/220))
- NuGet proxies: a package id the upstream answered 404 for stayed hidden for
  `metadata_ttl_seconds`, whatever `not_found_ttl_seconds` said (0 included):
  the "unknown id" listing was cached for the metadata TTL on every instance.
  With a shorter not-found TTL, a package published upstream meanwhile
  answered 404 to restores, and with a package delay its downloads failed
  too. The cached answer now stands only while the id's not-found marker
  does.
  ([#222](https://github.com/forgepkg/forge/issues/222))
- Proxies: a failed upstream version listing was not remembered, so during an
  upstream outage every listing, registration or package-delay check waited
  for the upstream to time out (15–60 s) before serving the cached versions;
  a restore of hundreds of cached packages took many minutes or timed out.
  For a minute after the upstream was unavailable for a listing (no answer, a
  timeout, a 5xx or a 429), ids with cached versions are answered from the
  cache without asking the upstream; ids without still ask it. A listing that
  failed for one id alone (an unusable document) does not hold back the
  others.
  ([#223](https://github.com/forgepkg/forge/issues/223))
- A search through a group asked each proxy member's upstream for 1,000 hits,
  even for a page of 20: every search through a group that fronts nuget.org was
  as slow as a 1,000-hit one, and an answer over `proxy.max_metadata_bytes` sent
  the proxy's searches to its cache for a minute. The group asks an upstream for
  the hits its page needs (32 for a page of 20), and for more only while the
  proxy or the group's guards leave hits out. A group search lists its hosted
  members' packages first, then the upstreams' in the upstreams' own (relevance)
  order rather than by id, and its total is an estimate while an upstream has
  more hits than it returned.
  ([#224](https://github.com/forgepkg/forge/issues/224))
- Format plugins: a version several kilobytes long passed validation and
  failed its database insert, so a push answered 500 instead of 400, and so
  did a proxy asked for such a version. Every format plugin's ids are now at
  most 512 bytes and its versions at most 256: a longer one is refused with
  400 on push, answers 404 in a URL, and is left out of a proxy's upstream
  version listings.
  ([#231](https://github.com/forgepkg/forge/issues/231))
- Helm chart: `strategy.type: Recreate`, which a blob cache on a ReadWriteOnce
  volume needs, kept the default's `rollingUpdate`, so the API server refused
  the Deployment and `helm install` / `helm upgrade` failed. The chart leaves
  `rollingUpdate` out of a Recreate strategy.
  ([#235](https://github.com/forgepkg/forge/issues/235))
- Image listings now show accurate totals and allow paging through every image,
  including in repository groups and with content selectors, instead of stopping
  at 5,000 images per member. Image search is now case-insensitive.
  ([#242](https://github.com/forgepkg/forge/issues/242))
- The repository edit screen loads format metadata, restoring upload-size defaults
  and client-side staging-ceiling validation, and showing plugin format names and
  feed paths correctly.
  ([#243](https://github.com/forgepkg/forge/issues/243))
- The image page's pull commands started with the first tag by name: for a
  signed image a cosign `sha256-….sig` signature, otherwise often the oldest
  version. They start with `latest`, else the most recently pushed image tag,
  and skip signature, attestation and SBOM tags.
  ([#245](https://github.com/forgepkg/forge/issues/245))
- **Admin → Authentication**: one click on a workload-identity realm's
  *Enabled* switch disabled it at once, which revokes every API key its token
  exchange issued, for good. Disabling one now asks first, and so does saving
  an enabled one on its edit page, which revokes the keys too.
  ([#247](https://github.com/forgepkg/forge/issues/247))
- Proxies of a format plugin (NuGet): an upstream that could not be
  reached (connection refused, a name that does not resolve, a timeout) or
  answered a 5xx or 429, with nothing cached for the request, answered 500
  and logged an error, as if Forge were broken. It answers 503 with
  `Retry-After`, like the docker registry's proxy, and logs a warning naming
  the upstream. A group whose member failed this way answers the same.
  Credentials the upstream refuses answer 502.
  ([#283](https://github.com/forgepkg/forge/issues/283))
- Web UI: a link whose query value looked like a number or a boolean lost
  it, because the router read the value as JSON: `?tag=1.36` on an image page
  showed the pull commands of the default tag, `?tag=1.10` was even read as
  `1.1`, `?q=1.0` on a repository page searched for `1`, and `?path=2026`
  missed the directory `2026/` of a raw repository. Every query value is now
  read as the text it is. Links the web UI wrote before, such as
  `?tag=%221.36%22`, still work, and the links it writes are plain
  (`?tag=1.36`).
  ([#403](https://github.com/forgepkg/forge/issues/403))
- Widen the L1 cache TTL tests' timing windows to avoid spurious failures on busy CI runners while preserving their cache reuse and expiry checks.
  ([#471](https://github.com/forgepkg/forge/issues/471))
- Proxies: a version listing the upstream answered unusably (a document over
  `proxy.max_metadata_bytes`, or one without the versions) answered 500 when
  nothing was cached; it answers 502, like an upstream that refuses the proxy.
  ([#488](https://github.com/forgepkg/forge/issues/488))

### Security

- Proxy search no longer lets rejected search parameters disable upstream search
  for other callers for a minute. Only upstream outages trigger search backoff;
  NuGet search offsets above 3,000 use locally cached packages instead.
  ([#225](https://github.com/forgepkg/forge/issues/225))
- A proxy repository's format plugin could make Forge send a GET to any
  address Forge reaches, a loopback or private service included, and read the
  answer back into what the proxy serves. Forge now sends the requests a
  format asks for, and downloads its packages, only from the origin of the
  repository's `remote_url` and from origins that documents fetched from that
  upstream name (a NuGet service index's resources on other hosts); any other
  request is refused and logged as a warning.
  The documents an upstream serves still decide which hosts become reachable,
  so confine Forge's egress with network policy where internal services must
  stay out of reach.
  ([#233](https://github.com/forgepkg/forge/issues/233))
- The S3 client no longer compiles in SigV4a signing, and with it
  `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387): several of its operations meant
  to run in constant time did not. The AWS SDK used it only to derive SigV4a
  signing keys, which sign requests to AWS S3 Multi-Region Access Points (a
  bucket given as an `arn:aws:s3::…:accesspoint/….mrap` ARN), a setup Forge
  never documented or tested; requests to such a bucket now fail.
- The `ctutils` crate moves from 0.4.2 to 0.4.5 (RUSTSEC-2026-0385): 0.4.2
  generated its masks and compared `u128` values in non-constant time. Forge
  uses it through the AES-GCM encryption of stored secrets and the hash crates.

### Documentation

- `forge.toml.example` suggested `blob_cache.path = "/var/cache/forge"`, where
  the Kubernetes manifests mount the cache volume. A volume's mount root
  belongs to root, and startup refuses a cache directory Forge's user does not
  own. The example suggests `/var/cache/forge/blobs`, a directory Forge
  creates in the volume, like the deployment docs.
  ([#236](https://github.com/forgepkg/forge/issues/236))
- Contributions from outside the forgepkg organization now require signing the
  Contributor License Agreement (`CLA.md`) once, which grants forgepkg the
  rights to distribute them under the MIT License or other terms.
  `CONTRIBUTING.md` explains how to sign.

### Known limitations

- npm's password login (`npm login --auth-type=legacy`) refuses a username
  with an `@`, which every Forge account has: log in in the browser
  (`npm login`), with `yarn npm login`, or with an API token from the web UI.
  A publish with a provenance statement (`npm publish --provenance`) is
  refused, and `npm access`, `npm owner`, `npm team`, `npm org`, `npm star`
  and `npm token` are not served.
  ([#41](https://github.com/forgepkg/forge/issues/41))

## [1.1.0]

The Docker / OCI registry, format plugins (Helm built in, NuGet ported to
one), the trusted-publishing token exchange, short-lived S3 credentials and a
local blob cache, and the fixes for the findings of the 1.0.0 release review.
The 1.0.0 known limitations still apply, except where an entry below says
otherwise.

### Upgrade notes

- Startup refuses a `server.staging_dir` that does not belong to Forge's
  user, or that group or others can write unless it is sticky like `/tmp`.
  The container image and the Kubernetes manifests are not affected.
  ([#127](https://github.com/schmitch/forge/issues/127))
- Durations above 100 years (`outbox.grace_seconds`,
  `retention.default_run_interval_seconds`, `retention.lease_seconds`,
  `crypto.cache.unwrapped_key_ttl_secs`,
  `crypto.rotation.dek_max_age_days`, `crypto.rotation.kek_max_age_days`,
  and the new `docker.upload_ttl_seconds`,
  `docker.unreferenced_blob_ttl_seconds` and `docker.sweep_interval_seconds`)
  fail validation instead of panicking later.
  ([#128](https://github.com/schmitch/forge/issues/128))
- Migration 0032 deletes grants of the `admin` action on a single
  repository, which never had an effect, and the grants API refuses them
  with 400. Administration stays global.
  ([#124](https://github.com/schmitch/forge/issues/124))
- While a credential-forwarding realm is enabled, an account that an OIDC
  realm provisions is named `<claim>@<realm>`. Existing accounts keep their
  names. ([#123](https://github.com/schmitch/forge/issues/123))
- Proxy search now calls the upstream's search service, which may live on
  another host than the feed (on nuget.org, `azuresearch-*.nuget.org`).
  Where outbound traffic is restricted, allow that host, or proxy search
  keeps answering from the cache only.
  ([#112](https://github.com/schmitch/forge/issues/112))
- The production kustomize overlay adds a NetworkPolicy that admits only
  the ingress controller's namespace (set it in the overlay), and the Helm
  chart renders one as soon as `networkPolicy.from` lists a peer.
  ([#129](https://github.com/schmitch/forge/issues/129))
- Helm: the first upgrade rolls the Forge pods (when `secretEnv` is set)
  and restarts the in-cluster Redis once, because the checksum annotations
  are now salted. ([#133](https://github.com/schmitch/forge/issues/133))
- The published `cosign verify` commands also pin the tagged commit and the
  push trigger; use the commands of the release you verify.
  ([#130](https://github.com/schmitch/forge/issues/130))
- Migration 0033 adds the Docker / OCI registry's tables; it changes no
  existing data. To push images through a reverse proxy, allow request
  bodies of a docker repository's upload limit (1 GiB by default: docker
  sends a whole layer in one request) on `/v2`, and serve `/v2` at the root
  of the host. The shipped Ingress now allows 1 GiB. The default
  `server.max_staging_bytes` (four times the largest item) grows with it to
  4 GiB; size the staging volume for it.
  ([#40](https://github.com/schmitch/forge/issues/40))
- An explicit `server.max_staging_bytes` keeps working as it is. When it is
  below the new 1 GiB docker defaults, they shrink to fit it (less
  `nuget.max_nuspec_bytes`): docker repositories without an upload limit of
  their own accept layers up to that size, and so do docker proxy
  downloads unless `docker.max_blob_bytes` is set; startup logs a warning.
  Raise the budget for larger layers. A budget too small for the package
  limits is refused as before, with an error that names the setting that
  decides the minimum. ([#198](https://github.com/schmitch/forge/issues/198))
- The container image's baked `forge.toml` no longer holds the placeholder
  `minioadmin` S3 keys. An image started without `FORGE_S3__ACCESS_KEY` /
  `FORGE_S3__SECRET_KEY` (and without short-lived credentials) still
  refuses to start, now with an error that names the missing keys.
  ([#60](https://github.com/schmitch/forge/issues/60))
- `server.max_upload_bytes` is deprecated: upload limits are now set per
  hosted repository, in the web UI or the admin API. The setting still
  works as the default of package repositories without a limit of their own,
  and startup logs a warning while it is set; give the repositories that
  need it their own limit, then remove it. A repository's limit may be at
  most `server.max_staging_bytes` (less `nuget.max_nuspec_bytes`); raise the
  staging budget first if a repository needs more.
- A workload identity realm's `max_token_age_seconds` defaults to 39600
  (11 hours) instead of 3600, so GitLab jobs with a timeout over an hour
  can publish. Existing realms keep the value they were saved with; to
  use the new default, clear the field in the realm form (or drop the key
  from the config) and save.
- The username `oidc` is reserved for workload identity (trusted
  publishing), and 1.0.0 allowed it. An account named `oidc` can no longer
  sign in with its password, in the browser or over Basic, and its API
  tokens work only as `X-NuGet-ApiKey`, no longer as the Basic password;
  startup logs a warning that names it. A config with
  `auth.bootstrap_admin.username = "oidc"` refuses to start. Rename the
  account before upgrading; there is no API for it, so use SQL:
  `UPDATE app_user SET username = 'oidc-admin' WHERE username = 'oidc';`
  (the account keeps its id, password, roles and tokens). Then set
  `auth.bootstrap_admin.username` to the new name if it was `oidc`.
  ([#199](https://github.com/schmitch/forge/issues/199))
- Migration 0034 adds the `workload_api_key` table for the trusted-publishing
  token exchange; it changes no existing data. `/api/v2/token` is a new
  route, so a reverse proxy that only forwards known prefixes needs `/api`.
  ([#169](https://github.com/schmitch/forge/issues/169))
- `cache.l1_max_capacity` counts an entry over 16 KiB once per started
  16 KiB, so it bounds the in-process cache's memory as well as its entry
  count (about 160 MiB of large entries at the default 10000). Small
  entries count once, as before.

### Features

- **Format plugins** (preview): further package formats, served under
  `/repository/{repo}/` (or a mount the plugin names) with the same
  storage, RBAC and package selectors, hosted, proxy and group
  repositories, retention, ranged downloads and audit log as NuGet. A
  plugin is a crate implementing one contract (`forge-plugin-api`'s
  `FormatPlugin`, mirrored by the `forge:format@0.3.0` WIT package; a
  plugin's `upstream` side tells the host what to fetch for its proxies) and
  runs either built into the server or as a WebAssembly component run by
  Wasmtime. Components are loaded from `[plugins]` only when pinned by
  SHA-256, and each call runs with fuel, memory and time limits and no WASI
  capabilities. **Helm chart repositories** (`plugins/helm`) are built in:
  `index.yaml`, chart downloads and ChartMuseum-compatible push, delete and
  listing, and proxies of other chart repositories. The index lists chart
  metadata with the types Helm reads, so a Chart.yaml with `appVersion: 2`
  or an annotation `false` does not break it
  ([#206](https://github.com/schmitch/forge/issues/206)). A Helm proxy
  parses its upstream's index once while the upstream serves the same
  document, one parse at a time, instead of once per operation
  ([#207](https://github.com/schmitch/forge/issues/207)). Parsed indexes
  are kept up to 128 MiB per instance, shared by all Helm proxies: about
  60 MB of `index.yaml`, enough for every upstream of a typical group. Past
  that, the indexes in use stay kept and only the others are parsed again
  for each operation
  ([#279](https://github.com/schmitch/forge/issues/279),
  [#284](https://github.com/schmitch/forge/issues/284)). **NuGet** is a built-in plugin too (`plugins/nuget`), served at
  `/v3/{repo}/` by the same dispatcher with the same paths, responses and
  proxy behaviour as before; its proxies read the upstream feed through the
  plugin's upstream side. `GET /admin/formats` lists the installed
  formats; the web UI offers them when creating a repository. See
  [docs/format-plugins.md](https://github.com/schmitch/forge/blob/main/docs/format-plugins.md).
- **Docker / OCI registry** under `/v2/` (OCI Distribution Spec v1.1,
  passing its conformance suite), for container images, Helm charts and
  other OCI artifacts, as a native format next to NuGet (`"format":
  "docker"`, listed by `GET /admin/formats`) with all three repository
  kinds:
  - **hosted**: monolithic, chunked and cross-repository-mount pushes,
    deletes, the referrers API for cosign signatures and attestations, and
    optional immutable tags (with a `latest` exception);
  - **proxy**: a pull-through cache of Docker Hub (with its `library/`
    names), GHCR, Quay or any distribution-spec registry, with upstream
    credentials, tag re-validation by `HEAD` after `metadata_ttl_seconds`,
    and stale serving while the upstream is down or rate limits;
  - **group**: members by priority, pushes to a `writable_member`, and the
    `prefer_hosted` / `reserved_prefixes` / owner guards of NuGet groups.

  `docker login` goes through a Bearer token service (API tokens, passwords
  where allowed, or a workload OIDC token), anonymous pulls follow the
  repository's anonymous read, and repositories are addressed by path or by
  an optional host name of their own. Image retention rules (keep the last N
  tags, stale tags, untagged manifests; a `HEAD` of a manifest counts as a
  pull, [#197](https://github.com/schmitch/forge/issues/197)) and a sweeper
  release layers only when no image references them. The web UI lists images, tags, manifests,
  platforms and referrers. New `[docker]` settings; see
  [docs/docker.md](https://github.com/schmitch/forge/blob/main/docs/docker.md).
  ([#40](https://github.com/schmitch/forge/issues/40))
- **Per-repository upload limits**: every hosted repository (NuGet, Helm,
  docker or a WebAssembly plugin format) has its own upload limit, the
  largest push it accepts (docker: per blob), editable as *Maximum upload
  size* in the web UI and as `max_upload_bytes` in the admin API. Without
  one, a repository accepts 512 MiB (docker 1 GiB per blob).
  `docker.max_blob_bytes` now bounds proxy downloads only.
- **Browse by format**: `GET /browse/repos` takes `format` and names each
  repository's client URL; the web UI's *Browse* screen filters by format,
  and NuGet and Helm repositories show their `dotnet nuget` and `helm`
  commands (other plugin formats, their URL) like docker ones show theirs.
  ([#38](https://github.com/schmitch/forge/issues/38))
- **Short-lived S3 credentials** from the platform's workload identity, so
  no long-lived S3 key has to be stored or rotated. `s3.credentials`
  (`FORGE_S3__CREDENTIALS`) is `static` (the default, `s3.access_key` /
  `s3.secret_key` as before), `default_chain` (the AWS SDK chain: IRSA, EKS
  Pod Identity, ECS task roles, EC2 instance profiles, `AWS_*` variables),
  or `web_identity`: a token file exchanged with STS
  `AssumeRoleWithWebIdentity` against AWS or MinIO / Ceph RGW
  (`[s3.web_identity]`: `token_file`, `role_arn`, `sts_endpoint`,
  `session_name`, `duration_seconds`). Credentials are refreshed before they
  expire and the token file is read again on each refresh. A failed fetch
  names the credential source and the STS error code, never the token. The
  short-lived modes refuse S3 keys, and startup warns about a plain-http
  `sts_endpoint` (the token and the temporary keys would cross the network
  in clear text). The Helm chart has `s3.credentials` and
  `s3.webIdentity` (with an optional projected service-account token), and
  the kustomize component `s3-workload-identity` mounts one. See
  [docs/deployment.md](https://github.com/schmitch/forge/blob/main/docs/deployment.md#short-lived-s3-credentials).
  ([#60](https://github.com/schmitch/forge/issues/60))
- **Trusted-publishing token exchange**: `POST /api/v2/token` (nuget.org's
  path and request/response shape, so `NuGet/login` works with
  `token-service-url`) exchanges a CI job's OIDC token, validated by a
  `workload_identity` realm, for a short-lived workload API key
  (`forge_wif.…`). Each token is redeemed once (its `jti` is required), the
  key lives for the realm's new `api_key_ttl_seconds` (default an hour)
  whatever the token's lifetime, it authorizes and is audited as the
  token's workload, and any edit, disabling or deletion of the realm
  revokes its keys for good.
  `dotnet nuget push --source <feed>/v3/<repo>/package --no-service-endpoint
  --api-key <key>` publishes with the key alone; restore takes it as the
  Basic password of the username `oidc`.
  ([#169](https://github.com/schmitch/forge/issues/169))
- **Reserved account names**: `oidc` is the workload-identity Basic
  username. Basic `oidc:<secret>` is only ever checked as a workload
  credential (an OIDC token or a workload key), never as a user token or a
  password and never forwarded to a credential-forwarding upstream, and no
  account can be created, bootstrapped or provisioned under the name (an
  OIDC login whose username claim is `oidc` gets `oidc-2`).
  ([#169](https://github.com/schmitch/forge/issues/169))
- **Proxy cache invalidation**: `POST
  /admin/repositories/{name}/proxy-cache/invalidate`, and *Invalidate
  cache* on a proxy's page in the web UI, make a NuGet, Helm or docker proxy
  ask its upstream again before its TTLs run out, for example once a package
  it answered "not found" for is published upstream. The proxy forgets the
  upstream's "not found" answers (of one package with `{"package": "<id>"}`,
  or of all) and the listings and documents it cached from the upstream, on
  every instance; invalidating the whole repository also refreshes the
  upstream's service index, and a docker proxy re-validates its tags (of one
  image, or of all) on their next pull. Downloaded packages, blobs and
  manifests stay cached, and so does the package-delay clock.

- **Local blob cache** (optional, `[blob_cache]`): a copy of downloaded and
  pushed blobs on a local disk, sized from the disk (`max_bytes = "auto"`)
  or fixed, with FIFO eviction that survives a restart. Hot downloads skip
  S3, concurrent misses of one blob share a single S3 read, and cached
  packages keep resolving while S3 is unreachable: uncached downloads and
  pushes then answer 503 with `Retry-After` at once (a circuit breaker),
  `/readyz` stays 200 and reports the object store `degraded`, and an
  instance starts without S3. With the cache, package downloads also answer
  `Range` requests. Statistics at `GET /admin/blob-cache`; Kubernetes
  components `local-cache` (emptyDir) and `local-cache-persistent` (a
  PersistentVolume). The cache directory must belong to Forge's user and be
  writable by no one else (startup refuses it otherwise; a directory a
  Kubernetes `fsGroup` pass made group-writable is restored instead), and
  its entries are readable by that user alone. The kustomize base and the
  Helm chart set `fsGroupChangePolicy: OnRootMismatch`
  ([#195](https://github.com/schmitch/forge/issues/195)). See
  [docs/deployment.md](https://github.com/schmitch/forge/blob/main/docs/deployment.md#local-blob-cache).

### Fixed

- Proxy and group search find packages nobody has restored through Forge
  yet: a proxy forwards the search to its upstream's search service,
  applies the caller's package filter, not-found markers and the package
  delay, and answers from its cache when the upstream search fails. The
  browse UI keeps listing what Forge holds.
  ([#112](https://github.com/schmitch/forge/issues/112))
- A proxy pointed back to its previous upstream within the metadata TTL
  served empty version listings.
  ([#105](https://github.com/schmitch/forge/issues/105))
- A proxied package id's casing could flip between reads; it is the
  newest version's, as on nuget.org.
  ([#108](https://github.com/schmitch/forge/issues/108))
- The package delay held back old unlisted upstream versions, such as ones
  a lockfile pins, for the whole delay. They now count from when the
  upstream created them, and old versions of large packages are dated at
  their first sighting too.
  ([#111](https://github.com/schmitch/forge/issues/111))
- A push with a version longer than 64 characters answered 500; it is
  refused with 400. ([#134](https://github.com/schmitch/forge/issues/134))
- An offline nested group was still served through its outer group; it now
  fails like an offline hosted member.
  ([#106](https://github.com/schmitch/forge/issues/106))
- When a group was reachable along two paths, a guard on one path hid
  packages the other path admits.
  ([#107](https://github.com/schmitch/forge/issues/107))
- Downloads are counted in memory and written in batches every few
  seconds. A burst of downloads of one version no longer queues on its row
  and holds every database connection.
  ([#119](https://github.com/schmitch/forge/issues/119))
- Creating a missing S3 bucket failed on AWS outside us-east-1, and a
  bucket name owned by another account counted as created.
  ([#113](https://github.com/schmitch/forge/issues/113))
- Unknown paths under `/admin`, `/auth`, `/browse` and `/v3` answered 200
  with the web UI's page; they answer 404.
  ([#121](https://github.com/schmitch/forge/issues/121))
- `PUT /admin/realms/order` answered 500 when it raced another realm
  change; it answers 409. ([#117](https://github.com/schmitch/forge/issues/117))
- The browse API served offline hosted and group repositories; it answers
  503 like the feed, and the web UI says the repository is offline.
  ([#120](https://github.com/schmitch/forge/issues/120))
- A failed OIDC sign-in ended on a plain-text page; it returns to the
  login page with a message and a way to try again.
  ([#109](https://github.com/schmitch/forge/issues/109))
- Web UI: a proxy's version times are labelled "Cached", not "Published"
  ([#110](https://github.com/schmitch/forge/issues/110)); disabling a
  sign-in realm asks first
  ([#104](https://github.com/schmitch/forge/issues/104)); unflagging a
  group's last owner and removing a member ask first
  ([#122](https://github.com/schmitch/forge/issues/122)); the user list
  shows how each user signs in
  ([#123](https://github.com/schmitch/forge/issues/123)).

### Security

- Behind an outbound `HTTP(S)_PROXY`, a proxy refuses an upstream host
  name that resolves to a link-local or cloud-metadata address, and checks
  every redirect hop the same way.
  ([#125](https://github.com/schmitch/forge/issues/125))
- Forged Redis invalidations can no longer grow every instance's memory:
  the invalidation bookkeeping is bounded.
  ([#126](https://github.com/schmitch/forge/issues/126))
- The staging directory is private to Forge's user, and a staged package
  is parsed and uploaded from the file that was hashed, not reopened by
  name. ([#127](https://github.com/schmitch/forge/issues/127))
- An OIDC-provisioned account can no longer take a credential-forwarding
  user's username. ([#123](https://github.com/schmitch/forge/issues/123))
- Only the ingress proxies can reach Forge when it trusts
  `X-Forwarded-For` from a pod network (NetworkPolicy, see above).
  ([#129](https://github.com/schmitch/forge/issues/129))
- Release: every `cosign verify` pins the tagged commit
  ([#130](https://github.com/schmitch/forge/issues/130)); re-running a
  release reuses what it already pushed instead of moving the tags to a
  new build ([#131](https://github.com/schmitch/forge/issues/131)); the
  build helpers and the dependency images are pinned by digest
  ([#132](https://github.com/schmitch/forge/issues/132)); the Helm
  checksum annotations are salted
  ([#133](https://github.com/schmitch/forge/issues/133)).
- Docker registry tokens are HS256 JWTs bound to `public_base_url`, live
  for `docker.token_ttl_seconds` (5 minutes), grant only the scopes the
  caller held when they were issued, and are accepted under `/v2` only. A
  token request names at most 32 repositories
  ([#200](https://github.com/schmitch/forge/issues/200)).
  Every registry request is authorized again against current permissions
  and content selectors, the user and API token behind a token must still
  be active, and a browser session never pushes or deletes. The token
  endpoint takes the same Basic credentials as the feeds, so it adds no new
  password path. The signing key is `docker.token_secret`, or a generated
  key kept in the database, sealed when `[crypto]` is enabled and re-sealed
  by DEK rotation; an instance replaces it only when it can never be opened,
  and the others pick the new key up within 30 seconds
  ([#196](https://github.com/schmitch/forge/issues/196)).
- Registry digests are verified on every upload and every proxied blob and
  manifest. Blobs are linked per image: knowing a layer digest grants no
  read on another image's copy, and a mount needs read on the source image.
  A docker proxy sends upstream credentials only to its `remote_url` origin
  and the token realm the upstream's challenge names (over https when the
  upstream is https), and drops `Authorization` on a redirect to another
  host. Registry responses carry the feeds' hardening headers and
  `Vary: Authorization, Cookie, Accept`.

### Documentation

- The deployment guide lists the S3 permissions and the PostgreSQL role
  Forge needs, and an S3 delete that is denied names the missing
  `s3:DeleteObject`. ([#114](https://github.com/schmitch/forge/issues/114))

### Known limitations

- With a package delay, proxy search shows a version only once the proxy
  has recorded it and the delay has passed, because a search answer names
  no publish times. Totals of a proxy search are the upstream's, less the
  ids dropped from the returned page; for a caller whose content selectors
  hide packages, they count what it sees, plus one while more may follow.
- Behind an outbound proxy, a host name that resolves differently for the
  proxy than for Forge, or that only the proxy can resolve, still gets
  past the metadata guard; block those addresses on the proxy as well.
- Format plugins receive no request bodies other than the published
  package (which must be the whole body or one multipart part), accept only
  Basic credentials, and treat a version with a `-` as a prerelease; a
  response of a plugin may load at most 2,048 query answers. Helm refuses a
  `Chart.yaml` or `index.yaml` whose YAML aliases would add more than
  100,000 nodes, or that nests deeper than 64 levels. Their proxies
  read the upstream with plain GETs of whole documents (Basic credentials
  only, no token exchange).
- A docker proxy downloads a blob completely and verifies it before it
  answers, so a client waits for a large layer's first fetch; concurrent
  pulls of one layer share a download per instance only. A registry upload
  of several chunks is assembled into a new blob when it finishes (one-chunk
  uploads, what docker, podman and containerd send, are stored once). The
  registry has no catalog API (`/v2/_catalog`) and no per-repository
  connector ports.

## [1.0.0]

First production release. envisia-forge is dual-licensed under the GNU AGPL
v3 (`AGPL-3.0-only`, see `LICENSE`) or the envisia license, at the user's
choice. Install it on an empty PostgreSQL database;
[docs/deployment.md](https://github.com/schmitch/forge/blob/main/docs/deployment.md)
lists the required settings.

### Features

- **NuGet V3 registry** with three repository kinds:
  - **hosted**: push, restore, unlist/relist and delete your own packages;
  - **proxy**: on-demand caching of an upstream V3 feed (nuget.org or a
    private feed with Basic/PAT credentials), with an optional publication
    delay and negative caching;
  - **group**: one feed URL over several members, by priority. A failing
    member is tolerated, and a dependency-confusion guard keeps public feeds
    from shadowing internal package ids.
- **Storage**: content-addressed blobs on any S3-compatible store; metadata in
  PostgreSQL; race-free garbage collection with an outbox and a reconciler.
- **Access control**: fine-grained RBAC with users, nested groups, roles,
  repository grants, and package/content selectors, enforced on every read
  and publish path. Tokens can be scoped per repository.
- **Authentication**: ordered, web-managed auth realms (local passwords,
  OIDC / Microsoft Entra, and credential forwarding to an existing registry),
  an identifier-first login, and API keys.
- **Trusted publishing**: CI jobs on GitHub Actions, GitLab CI and compatible
  issuers publish with their workload OIDC token, with no stored API key. See
  [docs/trusted-publishing.md](https://github.com/schmitch/forge/blob/main/docs/trusted-publishing.md).
- **Retention**: policies with preview, run and audit, and download tracking.
- **Secret encryption at rest**: double-envelope encryption of upstream
  passwords and realm secrets, with key rotation.
- **Web UI**: browse, repository and package detail, self-service tokens, and
  administration of repositories, users, tokens and realms. It is served by
  the same process on the same origin.
- **Operations**: `/healthz`, `/readyz` and `/version`, graceful SIGTERM,
  supervised background workers, an audit log of every package change and
  admin action (the `forge::audit` log target), and an optional Redis L2
  cache with cross-instance invalidation.
- **Container image**: signed with cosign, with a provenance attestation and
  an SBOM that lists the Debian packages, Rust crates and npm packages it
  ships. The image carries `LICENSE` and the third-party notices in
  `/usr/share/doc/forge/`. Each release's notes print the exact
  verification command.
- **Kubernetes manifests** in `deploy/kubernetes`: a kustomize base for the
  server, components for an Ingress or Gateway API HTTPRoute, in-cluster
  Redis, PostgreSQL and S3 (versitygw), two replicas with a
  PodDisruptionBudget, and following `:latest`; plus a production and an
  evaluation overlay. The base pins the image to the release it is tagged
  with.
- **Helm chart** in `deploy/helm/forge`, published with every release to
  `oci://ghcr.io/schmitch/charts/forge` (same version as the image, signed
  with cosign, and attached to the GitHub release). The published chart pulls
  the release image by the digest the release workflow signed. Forge's whole
  configuration is settable as `config` (rendered to `forge.toml`), secrets
  through a chart-managed (`<fullname>-secret-env`) or existing Secret;
  routing through a Gateway API HTTPRoute and an optional ListenerSet (plus
  a cert-manager Certificate); PodDisruptionBudget, HorizontalPodAutoscaler,
  NetworkPolicy and `extraObjects`; and optional in-cluster PostgreSQL,
  Redis and versitygw dependencies.

### Security

**Signing in**

- Passwords are verified behind a bounded queue
  (`auth.password_verify_concurrency`). A memory-bounded login lockout
  refuses usernames over 256 bytes, keys IPv6 clients by their /64, and backs
  off a username guessed from many networks, except from networks it signed
  in from in the last 30 days. Unknown and federated usernames take the same
  time, so response timing does not reveal which accounts exist.
- Usernames are canonical (trimmed, Unicode NFC, lowercased) in every login
  path, the lockout, provisioning and admin user creation. Empty names,
  control characters and `:` are refused.
- Browser sessions: a CSRF token on every cookie-authenticated mutation, and
  cross-site browser mutations are refused (`Sec-Fetch-Site`/`Origin`),
  which also covers Basic credentials a browser cached from the feed's login
  prompt. On https the session and OIDC flow cookies carry the `__Host-`
  prefix, and a request that carries either cookie twice is not
  authenticated by it. An expired or revoked session cookie is cleared.
- OIDC login uses the authorization-code flow with PKCE (S256), a nonce and
  a flow bound to the browser. Only RSA signatures are accepted, and `iss`,
  `aud`, `exp` and `nbf` are checked. Discovery, key-set and token requests
  use https and follow no redirects. A realm can require claims
  (`required_claims`, e.g. a tenant id), an email claim becomes a username
  only with `email_verified`, `link_existing_by_username` never takes over
  an account another credential owns, and a realm's client secret is dropped
  when its `issuer` or `client_id` changes. Login starts are rate-limited per
  client network (`auth.oidc_login_starts_per_minute`).
- Credential forwarding requires https unless the upstream is a loopback
  address or the realm sets `allow_http`. It follows no redirects, ignores
  `HTTP(S)_PROXY`, holds no database connection during the upstream call,
  and is bounded per realm (`auth.credential_forward_max_concurrent`) and by
  the realm's timeouts. Set `identity_path` for upstreams that accept a
  secret under any username (GitHub, Azure DevOps or GitLab personal access
  tokens): without it, any token holder can sign in as any user. Forge sends
  the canonical, lowercased username, so an upstream that compares names
  case-sensitively (an htpasswd file, for example) must know its users in
  lowercase. Names that Unicode compatibility normalization (NFKC) would
  change, or that hold invisible characters, are never forwarded.
- The users of a deleted credential-forwarding realm are never adopted by
  another realm. Upstream and IdP admin-group verdicts apply in both
  directions, and a demotion ends the user's browser sessions.
- Users can be deactivated (`PATCH /admin/users/{id}` with
  `{"active": false}`): their sessions and cached verdicts are revoked and
  their tokens refused. A forced re-authentication
  (`POST /admin/users/{id}/reauth`) ends their sessions and revokes the
  tokens they minted from a credential-forwarding session. The last active
  administrator cannot be removed, and the last enabled realm people sign in
  with interactively cannot be disabled or deleted.
- The bootstrap admin is created once and stays deleted after removal. Boot
  logs a security warning while it still accepts the placeholder password.
  Startup refuses placeholder credentials, including a secret that still
  holds a `<…>` placeholder of the example env files, and warns about a
  non-https or loopback `public_base_url` and about disabled secret
  encryption.

**Tokens and the admin API**

- The admin API accepts a browser session or an admin-scoped token
  (`{"actions": ["admin"]}`), never a password sent over Basic, and minting
  tokens (`/admin/me/tokens`) takes a session. An unscoped token of an admin
  can push and restore but gets 403 on `/admin/*`, so a leaked CI token
  cannot mint tokens or create admins. An administrator's password still
  signs in through `/auth/login`: give administrators an OIDC realm, and
  NuGet clients tokens.
- An expired or revoked API token, or one of a deactivated user, sent as the
  Basic password is refused and never tried as a password. A token typed
  into the web login's password field is refused the same way, live or not.
- Admin request bodies refuse unknown fields (422 naming the field), and a
  realm's `config` refuses unknown keys (400), as do the `[oidc]` and
  `[auth.upstream_basic]` config sections that seed realms (at startup), so
  a typo never falls back to an unsafe default. Token listings show each
  token's scope.
- Every package change (push, redeploy, unlist, relist) and every admin
  change is logged at INFO under the `forge::audit` target with the
  principal's ids.

**Reading and publishing**

- RBAC applies on every feed, browse and admin path. A repository name that
  does not exist answers like one the caller may not read (401 or 403), so
  names cannot be enumerated.
- With `anonymous_mode = "all"`, signed-in users can also read what
  anonymous callers can; under `off` and `allowlist` they hold only their own
  grants. Under `allowlist`, the anonymous grant requires a `Host` that
  matches `public_base_url` or `server.allowed_hosts` (a DNS-rebinding
  guard), so the reverse proxy must preserve the `Host` header.
  `X-Forwarded-For` is honoured only from `auth.trusted_proxy_cidrs`, and a
  malformed hop leaves the client unknown, never allowlisted.
- With `allow_redeploy` on, replacing an existing version needs the delete
  permission as well as write, so a push-only token cannot overwrite a
  released version.
- Groups guard against dependency confusion: `prefer_hosted` decides over
  every hosted member, whatever the caller can read; ids under
  `reserved_prefixes` are never served from a proxy member; and once a group
  flags owner members, only owners claim ids. A nested group keeps its own
  guards when it is read through an outer group.
- Packages are read the way NuGet reads them: exactly one `.nuspec` at the
  package root, found with percent-decoded entry names and `\` as a
  separator, and one `<id>` and `<version>`. Archives with repeated entry
  names, Info-ZIP Unicode path fields, a `<!DOCTYPE>` manifest, inconsistent
  ZIP64 records, or a version NuGet clients cannot read are refused, so
  Forge and a NuGet client never see different identities for one package.
- Feed responses are inert in a browser (`Content-Security-Policy:
  default-src 'none'; sandbox`, `Content-Disposition: attachment`,
  `nosniff`). Package ids are validated against the NuGet id grammar on
  every route and before a proxy builds an upstream URL. Search `q` is
  capped at 256 bytes and 8 terms.

**Proxies, secrets and caches**

- A proxy refuses upstream redirects to, and resolutions of, link-local and
  cloud-metadata addresses, sends its credentials only to the origin of its
  `remote_url`, drops them when `remote_url` moves to another origin, and
  serves an upstream `.nuspec` only if it names the requested package.
  Inside the package-delay window it does not download a version at all.
- Encrypted secrets are bound to where they are sent: a proxy password to
  the origin of `remote_url`, an OIDC client secret to the realm's issuer and
  client id. Key rotations are serialized across instances, key material is
  wiped from memory after use, and an instance without `[crypto]` refuses to
  start on a database that holds encrypted secrets. Config errors and the
  `Debug` output of the configuration never contain secrets.
- Redis is a trust boundary: authorization sets, credential verdicts, OIDC
  discovery documents and signing keys, workload-identity verdicts and a
  proxy's upstream metadata are cached in each instance's memory only, and
  Redis only relays their invalidations. `rediss://` (TLS) URLs are
  supported.
- Trusted publishing: a rule for a custom issuer must pin a stable identity
  claim, or one the realm lists in `identity_claims`. Unlist, relist and
  delete by a workload pass the same checks as a publish and are recorded in
  `trusted_publish_audit`.

**HTTP and supply chain**

- Responses carry `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Content-Security-Policy: frame-ancestors 'none'` and
  `Referrer-Policy: same-origin`; an https deployment sends HSTS. The web UI
  has a strict Content Security Policy: scripts only from its own origin plus
  the hashed inline theme bootstrap, no `eval`, and fetches only to the same
  origin.
- API responses (`/admin`, `/auth`, `/browse`) and feed responses to a
  request with credentials are `Cache-Control: private, no-store`, and feed
  responses carry `Vary: Authorization, Cookie, X-NuGet-ApiKey` (for
  `anonymous_mode = "allowlist"` see Known limitations).
- Slow clients are bounded by a header-read timeout
  (`server.header_read_timeout_seconds`, 150 s), a request-body idle timeout
  (`body_idle_timeout_seconds`, 60 s) and a response timeout
  (`request_timeout_seconds`, 900 s). Connections are HTTP/1 only.
- Release images are signed by digest before any tag points at them, and
  the verification command pins the exact release workflow. Actions and base
  images are pinned by digest, CI audits the Rust and shipped web
  dependencies, and Dependabot keeps them current.

### Good to know

- Repository names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; `new` is
  reserved. In repository updates, an absent field keeps its value and JSON
  `null` clears it.
- The retention worker runs a repository automatically at most once a
  minute, whatever `default_run_interval_seconds` and a policy's
  `min_run_interval_seconds` say.

### Known limitations

- NuGet is the only package format.
- Trusted publishing uses the direct-token model: the workload token is
  accepted until it expires; there is no exchange for a short-lived Forge
  token and no single-use `jti` ledger.
- Browser OIDC login validates `iss`, `aud`, `exp`, `nbf`, signature and nonce
  but not `iat` or `azp`.
- Rate limiting is limited to a per-instance, in-memory lockout after failed
  passwords. There is no limit on `/auth/identify`, token creation or
  workload-token failures.
- Secret encryption is optional (plaintext without a `[crypto]` section).
  Only the env/file root-key providers exist; AWS KMS is not supported yet.
- A proxy fetches a new package version once per instance. Several instances
  that miss the same version at the same time each download it.
- The package delay is dated from the upstream publish time only for the
  versions in the newest 10 pages (640 versions on nuget.org) of a
  package's upstream registration; older versions, and versions of an
  upstream without a registration, count from the proxy's first sighting.
- A group's search is capped at 1,000 results per member, so totals and
  paging are exact only below that.
- A token whose scope lists a group's repository id reads through the group
  only from the members it lists as well: reading a group grants no read on
  its members.
- Retention has no per-run delete cap.
- No metrics endpoint, request IDs or JSON log output. Shutdown drains
  in-flight requests without a deadline.
- The web UI requires sign-in, even for repositories that allow anonymous
  reads; NuGet clients can still read those anonymously.
- There is no web console yet for RBAC roles and grants, retention, user
  deactivation or key rotation; use the `/admin` API.
- CI does not scan the container image for OS-package vulnerabilities.
- A proxy trusts its upstream: it follows the resource `@id`s and redirects
  the upstream names, also to private or plain-http addresses (credentials
  go only to the upstream's own origin), and parses its metadata documents
  (up to `proxy.max_metadata_bytes`, 32 MiB) in memory. Point proxies only
  at upstreams you trust. Behind an outbound proxy (`HTTP(S)_PROXY`) the
  proxy resolves host names, so Forge refuses only literal cloud-metadata
  addresses and the well-known metadata host names there.
- Unless a group flags owner members, it trusts all its hosted members
  equally: anyone who can push to any hosted member can publish under the
  group's `reserved_prefixes`, and with `prefer_hosted` can claim any
  public package id for the whole group. Flag the trusted members as owners
  when a group mixes feeds with different writers. Owners claim only the
  ids they have: an id no owner has is still served by every member, so
  reserve the internal prefixes as well.
- With `prefer_hosted`, a caller who cannot read a group's hosted members
  still learns whether one of them has a package id the upstream also has:
  they get 404 instead of the public package.
- A role grant of the `admin` action on one repository has no effect: every
  `/admin` operation needs a global administrator.
- An OIDC realm that provisions accounts can take a username before a
  credential-forwarding user of that name first signs in, where users choose
  their own username claim at the IdP. That user is then refused until an
  administrator removes the other account.
- Under `anonymous_mode = "allowlist"`, anonymous feed responses carry no
  `Cache-Control: no-store`, and whether one is served depends on the
  client's address, which a cache does not key on. A shared cache in front
  of Forge that stores responses without caching headers (Varnish's default
  does) can serve a package an allowlisted client fetched to a client
  outside the allowlist. Do not let such a cache store `/v3` responses.
- While Redis is unreachable, an instance hears no invalidations from the
  others and converges by TTL (60 s for authorization). Anything that can
  publish to Redis can grow every instance's memory: the invalidation
  bookkeeping is not bounded.
- Every `.nupkg` download updates its version's download counters in
  PostgreSQL, unthrottled. Hundreds of downloads of one version per second
  queue on those rows and can hold every database connection.
- Forge does not check the owner or permissions of `server.staging_dir`. On
  a host shared with other users, use a directory only Forge's user can
  write (the container image and the Kubernetes manifests are not affected).
- The Helm chart rolls the pods on a change of `secretEnv` (and of the
  in-cluster Redis `auth`) through an unsalted SHA-256 of the values in a pod
  annotation: whoever can read the Deployment can test guesses of a weak
  secret against it.
- The release build pulls the Dockerfile frontend, BuildKit and the SBOM
  scanner images by tag, not by digest.
- Login lockouts and failure counts are per instance and lost on restart
  (the networks a username signed in from are kept in the database).
- A first download through a proxy runs inside the request, so
  `server.request_timeout_seconds` (900) caps it below
  `proxy.download_timeout_seconds` (1800); NuGet clients give up far
  earlier anyway.

[Unreleased]: https://github.com/forgepkg/forge/compare/v2.2.0...HEAD
[2.2.0]: https://github.com/forgepkg/forge/releases/tag/v2.2.0
[2.1.2]: https://github.com/forgepkg/forge/releases/tag/v2.1.2
[2.1.1]: https://github.com/forgepkg/forge/releases/tag/v2.1.1
[2.1.0]: https://github.com/forgepkg/forge/releases/tag/v2.1.0
[2.0.0]: https://github.com/forgepkg/forge/releases/tag/v2.0.0
[1.1.0]: https://github.com/forgepkg/forge/releases/tag/v1.1.0
[1.0.0]: https://github.com/forgepkg/forge/releases/tag/v1.0.0
