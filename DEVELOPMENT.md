# Developing & running Forge locally

Forge is a NuGet, npm, Docker / OCI (Helm charts included), apt and raw file
registry written in Rust.
Locally it runs as a single `forge-server` process backed by **PostgreSQL**
(metadata) and an **S3-compatible** object store (blobs) — both provided by
`docker-compose.yml` (versitygw stands in for S3).

## Prerequisites

- **Docker** (for Postgres + versitygw, and for the test suites).
- **Rust** stable toolchain (`rustup`, pinned in `rust-toolchain.toml`).
- **Node 26 + pnpm 11** (for the web UI in `web/`; `corepack enable` activates the
  pinned `pnpm@11.5.0` from `web/package.json`. Node 25+ no longer bundles
  corepack: `npm install -g corepack` first).
- *Optional:* the **.NET SDK** (`dotnet`) to drive the feed with a real client.
- *Optional:* `sqlx-cli` (`cargo install sqlx-cli --no-default-features --features postgres,rustls`)
  only if you change SQL queries and need to regenerate the offline data.

## One command

```bash
cargo xtask dev
```

`cargo xtask dev` uses local Postgres on **:5432** by default, starts
versitygw (**:8422**), then runs both the Rust API (**:8421**) and Vite HMR
(**:8420**). Open the printed Vite portal URL. Press **Ctrl-C** to stop both
processes; `cargo xtask down` stops the containers.

> **Note on Ctrl-C.** Pressing Ctrl-C is the normal, supported way to stop
> `cargo xtask dev`. The terminal delivers the interrupt to the whole process
> group, so `pnpm`/Vite receives it directly and prints `[ELIFECYCLE] Command
> failed.` (and the command exits non-zero). This is harmless shutdown noise,
> **not** a real failure — all child processes (Rust API + Vite) are stopped.
> `xtask` is intentionally dependency-free and `std` offers no signal-handler
> API, so it does not trap the interrupt to suppress that message.

`xtask` is a plain Rust binary (in [`xtask/`](./xtask)), so there is nothing
extra to install (no `make`, no `just`).
The `cargo xtask` alias is wired up in [`.cargo/config.toml`](./.cargo/config.toml).

### Picking where Postgres comes from (`--db`)

```bash
cargo xtask dev                # --db local (default): host Postgres on :5432 (forge role+db auto-created)
cargo xtask dev --db docker    # self-contained docker-compose Postgres on :5433
cargo xtask dev --db none      # assume the DB is already up; don't start one
```

By default (`--db local`) the server points at a host Postgres on **:5432**
(creating the `forge` role + `forge` database if missing) via
`FORGE_DATABASE__URL`; versitygw (S3) still comes up via docker. Use `--db
docker` for a fully self-contained stack (Postgres on :5433) if you don't run a
local PostgreSQL. `--db none` starts no infra at all. Run `cargo xtask help` for
the full command list. Forge needs PostgreSQL 18 or newer, the host's too.

> First run compiles the workspace (a minute or two) and runs DB migrations
> automatically. A bootstrap admin **`admin@example.com` / `changeme`** is created (the server
> logs a warning while that seeded password is in use). These placeholder
> credentials (and the `minioadmin` S3 keys) are only accepted because the dev
> `forge.toml` sets `server.allow_insecure_defaults = true`; without it the
> server refuses to start with them.
>
> Secret encryption is required, also locally: the dev `forge.toml` reads the
> root key from `FORGE_ROOT_KEY`, and `cargo xtask run` / `dev` export a fixed
> development key there unless it is set (`docker-compose.app.yml` sets the
> same one). Keep using that key with your dev database: the secrets stored in
> it (proxy passwords, realm secrets, the email settings) are sealed with it.

### Add demo data (optional)

With the server running, in a second terminal:

```bash
cargo xtask seed
```

This turns anonymous reads on (**Admin → Settings**), has the local realm
accept passwords over HTTP Basic (**Admin → Authentication**), creates an anonymous-readable hosted repo `nuget`, mints a push token, and
pushes the bundled sample package. It prints the feed URL and the available
versions. The feed is then browsable without auth at
`http://localhost:8421/repository/nuget/index.json`.

## Web UI (admin + browse SPA)

The UI is a **TanStack Router SPA** in [`web/`](./web), built by Vite into
`web/dist/`. There is **no Node server in production**: the Rust `forge-server`
serves `web/dist/` directly (a `ServeDir` with an `index.html` SPA fallback,
mounted *after* `/admin`, `/browse`, `/repository`), and the browser calls the Rust HTTP
API on the **same origin** with relative URLs. `index.html` is served
`Cache-Control: no-cache`, the content-hashed `/assets/*` files
`public, max-age=31536000, immutable`, and a missing `/assets/*` file is a 404
(a tab left open across a deploy reloads once to pick up the new chunks). The SPA uses server-side
password/OIDC sessions and restores its identity through `/auth/me`. Repository
tokens remain credentials for NuGet clients; the browser does not use a pasted
token in `localStorage` as its primary login model.

The web project uses **pnpm** (pinned via `packageManager` in `web/package.json`)
with a 7-day `minimumReleaseAge` cooldown (`web/pnpm-workspace.yaml`): pnpm will
not install a dependency version published within the last week, a supply-chain
hardening measure against freshly compromised releases.

### Production-like run (single origin)

Build the UI first, then run the server — the build order matters because the
server serves the built directory:

```bash
cargo xtask web     # pnpm install --frozen-lockfile && pnpm run build  -> web/dist/
cargo xtask run     # forge-server serves web/dist at http://localhost:8421
```

For day-to-day development, `cargo xtask dev` runs Vite HMR in front of the Rust
API. Use **http://localhost:8420** for the UI and **http://localhost:8421** for
the API/feed.

### Frontend dev server (HMR)

For fast iteration on the UI, run Vite's dev server (assets + hot reload) against
a running `forge-server`:

```bash
cargo xtask up && cargo xtask run   # terminal 1: infra + API on :8421
cargo xtask web-dev                 # terminal 2: Vite on :8420
```

The Vite dev server proxies `/admin`, `/browse`, `/repository`, `/v2`, `/auth`
to the Rust origin (default `http://127.0.0.1:8421`, override with `FORGE_DEV_API_TARGET`)
so the same relative API URLs work in dev — this is a dev-only static route, not
a production API proxy.
`web-dev` binds Vite to IPv4 all-interfaces and prints local/network portal
URLs before handing off to Vite.

### Frontend tests

```bash
cargo xtask web-test           # Vitest + React Testing Library (unit/component)
cargo xtask web-e2e            # Playwright e2e (needs Docker; builds the UI first)
cd web && pnpm run tsc         # typecheck
cd web && pnpm run knip        # files, exports and dependencies nothing uses
cd web && pnpm run e2e:install # one-time: download the Playwright browser
```

The Playwright suite (`web/e2e/`) drives a **real `forge-server` serving the
built UI** against an isolated Postgres + versitygw stack (its own compose
project + ports, see `web/e2e/docker-compose.e2e.yml`), brought up automatically
in the suite's global setup. It covers single-origin serving, the SPA fallback,
token sign-in, admin gating, creating a repo, and push-then-see-package. If
Playwright can't download a browser in a restricted environment, `pnpm run
e2e:list` still enumerates the specs and `pnpm run e2e:tsc` typechecks them.

> **Admin UI paths:** the admin screens live under **`/manage/*`**
> (`/manage/repositories`, `/manage/users/<id>`, `/manage/realms`, ...);
> `/admin/*` belongs to the admin REST API, which is routed before the SPA
> fallback. Covered by `web/e2e/specs/admin-deeplink.spec.ts` and
> `crates/server/tests/web_ui.rs`. In Vite dev (`:8420`) `/manage/*` is served
> by Vite itself; `/admin` is still proxied to the API.

## Doing it by hand

```bash
cargo xtask up                # infra only
# The dev root key cargo xtask run sets (base64 of dev-root-key-for-local-forge-001).
FORGE_ROOT_KEY=ZGV2LXJvb3Qta2V5LWZvci1sb2NhbC1mb3JnZS0wMDE= \
  SQLX_OFFLINE=true cargo run -p forge-server   # or: cargo xtask run

# sign in: the admin API takes a session (or an admin-scoped token), never a
# password over HTTP Basic. Keep the cookie and echo the CSRF token.
CSRF=$(curl -sc /tmp/forge.jar localhost:8421/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin@example.com","password":"changeme"}' | sed 's/.*"csrf_token":"\([^"]*\)".*/\1/')

# create a hosted repo
curl -b /tmp/forge.jar -H "X-CSRF-Token: $CSRF" -X POST localhost:8421/admin/repositories \
  -H 'content-type: application/json' \
  -d '{"name":"nuget","kind":"hosted","anonymous_read":true}'

# mint a push token for yourself
curl -b /tmp/forge.jar -H "X-CSRF-Token: $CSRF" -X POST localhost:8421/admin/me/tokens \
  -H 'content-type: application/json' -d '{"name":"local"}'
# -> {"token":"<SECRET>", ...}   (shown once)
# For scripted administration, mint one with '{"name":"ops","scope":{"admin":true}}'
# and send it as the Basic password (curl -u admin@example.com:<SECRET>) or X-NuGet-ApiKey.

# push a package, then read it back
curl -X PUT localhost:8421/repository/nuget/package \
  -H "X-NuGet-ApiKey: <SECRET>" -F package=@fixtures/nuget/sample.lib.1.0.0.nupkg   # 201
curl localhost:8421/repository/nuget/index.json                          # service index
curl localhost:8421/repository/nuget/flat/sample.lib/index.json          # {"versions":["1.2.3"]}
```

### Use it from the `dotnet` client

```bash
dotnet nuget add source http://localhost:8421/repository/nuget/index.json -n forge
dotnet nuget push -s forge -k <SECRET> your.1.0.0.nupkg
# in a project:
dotnet add package <PackageId>
```

If the repo is **not** anonymous-readable, pass credentials to the source
(`--username admin --password <token> --store-password-in-clear-text`); the
password supplied to NuGet should be a **token**.

## Repository types

- **hosted** — `{"name":"nuget","kind":"hosted"}`; push/restore your own packages.
- **proxy** — `{"name":"nuget-proxy","kind":"proxy","remote_url":"https://api.nuget.org/v3/index.json","package_delay_seconds":0}`; caches on demand, with an optional package delay
  (per-package overrides and early releases of one version: [docs/package-delay.md](docs/package-delay.md)).
  Private / custom **NuGet V3** feeds (Azure Artifacts, GitHub Packages,
  Artifactory, Nexus, ProGet, MyGet, …) work too: set `upstream_username` and
  `upstream_password` (typically a PAT). The credentials are sent with every
  request to the `remote_url` host — never to a resource the service index
  points at on a different host — and must not be embedded in `remote_url`.
  NuGet V2-only feeds cannot be proxied. Version listings are refreshed at
  most once per `metadata_ttl_seconds`; a failing upstream degrades to what
  is already cached, and for a minute after it was unavailable for a
  listing (no answer, a timeout, a 5xx or a 429), ids with cached versions
  are answered from the cache without asking it again. A listing it answers
  unusably (over `proxy.max_metadata_bytes`, unreadable) fails that id
  alone: 502 when nothing is cached.
- **group** — `{"name":"all","kind":"group"}`, then
  `POST /admin/repositories/all/members` with `{"member":"nuget","priority":100}`
  (higher priority wins ties). A member that errors (e.g. an unreachable
  proxy) is skipped while the others answer. With `prefer_hosted` (default
  **on**, settable on create/update and in the UI), once a hosted member has a
  package id, proxy members are not consulted for it — so a same-named,
  higher-versioned package on a public feed cannot shadow an internal one
  (dependency confusion). Set `"prefer_hosted": false` for plain union
  semantics. That guard only knows names a hosted member already has; list
  your organization's id prefixes in `"reserved_prefixes": ["Acme."]` so ids
  under them never come from a proxy member, also before their first
  internal publish. Both guards trust every hosted member of the group; when
  some of them accept pushes from a wider audience (a developer or scratch
  feed), flag the trusted ones as owners — `"owner": true` when adding the
  member, or `PATCH /admin/repositories/all/members/releases`
  `{"owner": true}`. Once any member is flagged, only owners (and the hosted
  repositories inside an owning nested group) claim ids: an id an owner has
  is served by the owners alone (no proxy or other hosted member adds
  versions to it), and only owners serve reserved ids. Unflag an owner (`{"owner": false}`) before removing it from
  the group or deleting it; both are refused with 409 otherwise.
  A member that passes a public feed through (a Nexus proxying nuget.org
  next to its internal packages) is asked about every id the group is
  asked for; scope it to its own ids with `"packages": ["Acme.*"]` when
  adding it, or `PATCH /admin/repositories/all/members/nexus`
  `{"packages": ["Acme.*"]}` (`[]`: every id again), and the group asks it
  about those ids alone: no upstream request, no cached not-found for any
  other. Patterns are globs, a content selector's syntax, matched
  case-insensitively; a pattern without `*` is one package id, so `Acme.`
  is refused. A scope on a nested group's membership holds for every member
  below it, and it holds for search. It only narrows: the guards above are
  decided as without it, so an id an owner has outside the owner's scope is
  served by no member rather than by a proxy. The web UI's group
  **Members** screen sets it too ([npm](docs/npm.md#scoping-a-member-to-its-packages)
  has the full story).
  Reading a group grants no read on its members: a caller is served from
  the members it may read itself. The same holds for a token whose `scope`
  lists repositories: scoped to the group alone it sees an empty feed, so
  list the group **and** every member it should be served from, e.g.
  `{"scope": {"level": "read", "repositories": [<all>, <nuget>, <nuget-proxy>]}}`.

The same three types exist for container images with `"format":"docker"`
(`{"name":"docker-hosted","kind":"hosted","format":"docker"}`, a proxy with
`"remote_url":"https://registry-1.docker.io"`, a group with an optional
`"writable_member"`), served under `/v2/`. Log in with an API token as the
password: `docker login localhost:8421 -u admin@example.com`, then
`docker push localhost:8421/docker-hosted/team/app:1`. See
[docs/docker.md](docs/docker.md).

Raw repositories (`"format":"raw"`, the format crate `crates/formats/raw`)
hold files under arbitrary paths, served under `/repository/`: `curl -u
admin@example.com:<token> --upload-file x.tgz
localhost:8421/repository/binaries/tools/x.tgz`, a proxy of any HTTP(S) base URL
(`"remote_url":"https://github.com/<owner>/<repo>/releases/download/"`), and
groups. See [docs/raw.md](docs/raw.md).

### Repositories of other formats

Every format is a crate in
[`crates/formats/`](./crates/formats) linked into the server (see
[docs/format-plugins.md](./docs/format-plugins.md)): Docker / OCI, NuGet, npm,
raw and apt. A new format goes in `crates/formats/<id>` too, never in a
`crates/format-<id>` crate or the server. Docker / OCI is an images format,
served under `/v2` over the server's image store. A repository of a format
is created with `"format": "<id>"` (hosted, proxy or group, the kinds the
format's descriptor lists: apt has no groups) and served under
`/repository/<name>/`. Helm charts are pushed to docker repositories, see
[docs/docker.md](docs/docker.md#helm-charts).

npm repositories (`"format":"npm"`) are served under `/repository/`: `npm publish
--registry http://localhost:8421/repository/<name>/` with an API token in
`.npmrc` (`//localhost:8421/repository/<name>/:_authToken=<token>`), or after
`npm login --registry …`, which opens the web UI's approval page. See
[docs/npm.md](docs/npm.md).

apt repositories (`"format":"apt"`, hosted or proxy) need the `distribution`
option (`"options": {"distribution": "stable"}`) and are served under
`/repository/<name>/`: a hosted one takes `.deb` uploads with `curl
--upload-file` and signs its indexes with keys of its own. See
[docs/apt.md](docs/apt.md).

## Configuration

Deployment configuration is in [`forge.toml`](./forge.toml) (loaded by
default; override the path with `FORGE_CONFIG`, or override individual keys
with `FORGE_*` env vars using **double-underscore** nesting, e.g.
`FORGE_SERVER__BIND=0.0.0.0:8080`). Key knobs:

| Setting | Meaning |
| --- | --- |
| `auth.bootstrap_admin` | First-run admin username (a UPN, default `admin@example.com`) / password. No or a blank password means no bootstrap admin. |
| `server.allow_insecure_defaults` | Default `false`: startup fails while the bootstrap-admin password is `changeme` or the S3 keys are `minioadmin`. `true` only in dev configs (`forge.toml`, `.env.example`, `docker-compose.app.yml`). |
| `server.alias_base_urls` | Further base URLs, such as the old Nexus host pointed at Forge (`["https://nexus.example.com"]`): a request for an alias host is handed the client protocols' URLs on that alias instead of `public_base_url`. See [docs/deployment.md](./docs/deployment.md#further-host-names-aliases). |
| `[redis]` | Optional shared L2 cache + cross-instance invalidation. Omit for in-process cache only. `connect_timeout_ms` / `response_timeout_ms` (default 2000) bound every Redis call. |
| `[blob_cache]` | Optional local disk cache for blobs (`path`, `max_bytes` = `"auto"` or bytes, `min_free_bytes`): hot downloads skip S3 and cached packages keep resolving while S3 is down. See [docs/deployment.md](./docs/deployment.md#local-blob-cache). |
| `[telemetry]` | OpenTelemetry export over OTLP/HTTP: `metrics`, `traces`, `logs` (each off by default), sent where the `OTEL_*` variables say (`OTEL_EXPORTER_OTLP_ENDPOINT`, default `http://localhost:4318`). See [docs/deployment.md](./docs/deployment.md#telemetry). |
| repo `max_upload_bytes` | Largest accepted push to a hosted repository (docker: per blob), set in the web UI or admin API; streamed to disk, 413 above it. Unset: 512 MiB (docker 1 GiB). |
| `server.max_staging_bytes` | Temp space all staged pushes and proxy downloads may use at once (default 4 × the largest item, 4 GiB; `0` = no limit); 503 + `Retry-After` above it, and the ceiling of a repository's upload limit. `server.staging_dir` picks the directory. |
| `database.max_connections` / `database.acquire_timeout_seconds` | Pool size (default 20) and how long a request waits for a connection (default 10 s). |
| `[proxy]` | Upstream connect/read/metadata/download timeouts (15 s / 60 s / 60 s / 30 min), size caps (32 MiB metadata, 1 GiB packages) and the 2 MiB in-memory spool threshold — see `forge.toml.example`. |

### Health probes

`GET /healthz` is a dependency-free liveness probe; `GET /readyz` returns 200
only when PostgreSQL and the object store answer within 3 s (503 with
`{"checks":{"database":…,"object_store":…}}` otherwise). With `[blob_cache]`
an unreachable object store is not a failure: 200 with `"status":"degraded"`
and `"object_store":"degraded"`. While the server starts (migrations, the
startup checks) it already listens: `/healthz` answers 200, `/readyz` and
every other path 503 `{"status":"starting"}`. The server handles
SIGTERM (as sent by `docker stop` / Kubernetes): it stops accepting
connections, drains in-flight requests, then stops the background workers.

### Access and sign-in settings

Anonymous access, the login screen, the session lifetimes and the login
lockout are **not** in `forge.toml`: they are auth
settings kept in the database, set under **Admin → Settings**
(`/manage/settings`) or through `GET`/`PUT /admin/settings/auth`, and every
instance applies a change without a restart (the others within
`auth.realm_cache_ttl_seconds`). Startup refuses the `[auth]` keys that used
to set them. See
[docs/deployment.md](./docs/deployment.md#access-and-sign-in-settings).

| Setting | Meaning |
| --- | --- |
| `anonymous_mode` | `off` (default) / `all`. Makes unauthenticated requests an *anonymous principal*. |
| repo `anonymous_read` | **Also required** for anonymous reads — set it per repository. |
| `login_mode` | `identifier_first` (default) or `combined`. |
| `session_idle_ttl_seconds` / `session_absolute_ttl_seconds` | Browser-session lifetimes (default 8 h / 7 d). |
| `login_max_failures` / `login_failure_window_seconds` | Password-failure lockout per client IP + username for `/auth/login` and Basic password auth (default 10 per 300 s; `0` disables). |
| `device_login` / `device_poll_interval_seconds` | The device login (RFC 8628) of command-line clients, approved on the `/device` page (default on, polled every 5 s). See [docs/deployment.md](./docs/deployment.md#device-login). |

> **Anonymous reads need both** the anonymous mode *and* the repo's
> `anonymous_read=true` (authz = authenticated user **or**
> anonymous-and-repo-allows). For zero-auth local browsing, `cargo xtask seed`
> sets the anonymous mode to `all` (and has the local realm accept passwords
> over HTTP Basic) and creates an `anonymous_read` repository.
>
> Whether a client may send a password over HTTP Basic is a realm's setting
> (`accept_client_passwords`, **Admin → Authentication**): off for the local
> realm, on for a credential-forwarding one, until set. See
> [docs/deployment.md](./docs/deployment.md#passwords-from-clients).

## Authentication realms

Authentication is driven by ordered, web-managed **auth realms** stored in the
`auth_realm` table: the built-in `local` password realm, optional `oidc`
realms (interactive IdP login) and `credential_forwarding` realms (validate a
login by forwarding it to an upstream like a Nexus over HTTP Basic), plus
`workload_identity` realms for non-interactive, direct-token OIDC trusted
publishing. Manage
them under **Admin → Authentication** (`/manage/realms`) or via the `/admin/realms` API (CRUD +
`PUT /admin/realms/order`); changes apply at runtime — no redeploy. Secrets in
a realm config (`client_secret`, `key_pepper`) are write-only: responses carry
`<key>_set` markers, and an update that omits/blanks a secret keeps the stored
one. An `oidc` realm can do without a client secret, authenticating with a
[federated credential](#without-a-client-secret-a-federated-credential).

For trust-policy validation, direct-token replay/cache limits, and GitHub
Actions/GitLab CI examples, see
[Trusted publishing](./docs/trusted-publishing.md).

### Usernames and credential forwarding

Usernames are **canonical**: surrounding whitespace is trimmed, the name is
Unicode-NFC-normalized and lowercased, and names that are empty or contain
control characters are refused. `Alice`, `alice` and ` alice ` are one
account everywhere — login, the lockout, the credential cache, provisioning —
and the database enforces it with a unique index on the canonical form.
A name that signs in with a password must not contain `:`: HTTP Basic splits
at the first colon, so neither a feed client nor a forwarding realm's upstream
could carry it. Form login answers such a name with 401, and admin user
creation and the bootstrap admin refuse it. OIDC-provisioned names may still
contain one.

Every account is named by a UPN, `local-part@domain` (admin user creation,
the bootstrap admin, `oidc` realm provisioning, credential-forwarding
accounts). The rule is `is_upn` in `crates/db/src/username.rs` (mirrored by
`upnError` in `web/src/api/users.ts`); see
[docs/deployment.md](docs/deployment.md#usernames).

A `credential_forwarding` realm creates no accounts: an administrator creates
each one (`POST /admin/users` with `realm`, or **Admin → Users**), and a login
signs in only an active account of that realm. It forwards the **local part**
of the canonical username with the password (`alice` for `alice@example.com`)
and, on success, signs in the realm's account of that name; a name that is no
UPN is never forwarded. That is only safe when the upstream **binds the
username to the secret**. Many do not: GitHub, Azure DevOps and GitLab accept
a personal access token with *any* username, so anyone with a token could sign
in as any of the realm's accounts. For such an upstream, set `identity_path`
to where its JSON success response names the authenticated account (e.g.
`login` for GitHub's `/user`): that name, in canonical form, must equal the
forwarded local part, or the login is rejected; a success without it fails
closed.

Since the realm creates no accounts, deactivating one holds for every
spelling the directory accepts: `corp\mallory@example.com` or
`mallory@other.example` forward a name the directory may take for `mallory`,
but sign in no account unless an administrator created one of that name.
Names a directory could fold onto another account by Unicode alone
(full-width letters, a soft hyphen, zero-width characters) are never
forwarded.

Every login sends the user's password to the realm's `url`, so it must be
`https` — plain `http` only for a loopback sidecar, or with `"allow_http":
true` set explicitly. The forwarding client ignores `HTTP(S)_PROXY` (the
password goes straight to the configured host), follows no redirects and reads
at most 1 MiB of a success body for `groups_path` / `identity_path`. With the
`local` realm ordered before it, a name that belongs to a local password
account is never forwarded: a wrong password, or any password for a
deactivated local account, is refused locally.

### Retiring the upstream: kept password hashes

A `credential_forwarding` realm stores no password by default: its verdict
cache keeps only a peppered HMAC that expires with the TTL. To be able to
switch the upstream off later without asking every user for a new password,
check **Keep a password hash of successful logins** on the realm
(`"capture_password_hash": true`). Every login the upstream accepts then keeps
an argon2id hash of that password on the user's account. It
is refreshed whenever a login actually asks the upstream (once per
`positive_ttl_secs` per credential), never on a cache hit and never for a
rejected password, so it is the last password the upstream accepted. The hash
is not a local password while the realm forwards: the upstream stays in
charge, so a password changed or revoked upstream keeps or loses access as
before. Unchecking the option deletes the realm's kept hashes; deleting the
realm keeps them on its (then orphaned) accounts.

Two ways to stop depending on the upstream once the hashes are in place
(the realm page shows how many of its accounts keep one):

- **Stop forwarding: sign in with kept passwords only**
  (`"captured_password_only": true`, which requires `capture_password_hash`).
  The realm no longer contacts the upstream; it checks the password against
  the account's kept hash, through the same verdict cache. The accounts stay
  the realm's (same roles, tokens and admin flags). An account without a kept
  hash can no longer sign in through the realm.
- **Switch accounts to local passwords**: `POST
  /admin/realms/{id}/convert-to-local` (every account of the realm with a
  kept hash) or `POST /admin/users/{id}/convert-to-local` (one account, an
  orphan of a deleted realm too). The kept hash becomes the account's Forge
  password and the account becomes a `local` one with the same id, roles and
  tokens; the upstream is never asked about it again. The `local` realm must
  be enabled, and come before every realm that still forwards, for these
  users to sign in. `GET /admin/realms/{id}/captured-passwords` counts the
  realm's accounts and those that keep a hash.

Legacy config import: an existing `[oidc]` or `[auth.upstream_basic]` TOML
block is imported into realm rows on the first boot after the upgrade (one-shot,
recorded in `forge_setting`); afterwards the database is the authority.

The login screen is **identifier-first** by default (username → password
prompt, or a 302 to the IdP when the identifier's email domain matches an OIDC
realm's `login_domains`); set the `login_mode` setting to `combined` (Admin →
Settings) for a classic combined form with per-realm OIDC buttons.
`/auth/identify` routes by realm configuration alone, so a local account
whose domain is a login domain is sent to the IdP like any other name. While
a password realm is enabled (`password` in `/auth/login-options`), the
identifier-first form therefore offers **Sign in with a password instead**:
the password step for the entered username, without asking `/auth/identify`.
The notice of a refused or failed OIDC sign-in (`/login?error=not_permitted`
or `oidc_failed`) offers the same, as a username and password form. Both are
shown for every username, so neither reveals whether an account exists, and
`/auth/identify` stays as it is (`web/src/routes/Login.tsx`).

### Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/auth/login-options` | Public: `{mode, password, oidc: [{name,label,login_url}]}` for the login screen. |
| `POST` | `/auth/identify` | Identifier-first routing: `{mode: password\|oidc_redirect, realm, login_url?}`. Decided by realm config only (never reveals account existence). |
| `POST` | `/auth/login` | Username/password through the realm chain; mints the session cookie; uniform 401 on failure. |
| `GET` | `/auth/oidc/login?redirect_to=/path` | Start OIDC login; 302 → IdP. Writes an `oidc_flow` row (state/nonce/PKCE). |
| `GET` | `/auth/oidc/callback` | Complete login; sets the session cookie, 302 → validated relative target. |
| `GET` | `/.well-known/openid-configuration`, `/.well-known/jwks.json` | Public: Forge as the OIDC issuer of its own client assertions (a realm with a federated credential); 404 until it has keys. |
| `GET` | `/auth/me` | Who-am-I for the SPA: `{user_id, username, is_admin, csrf_token}`; 401 if no session. |
| `POST` | `/auth/logout` | Revoke the session + clear the cookie (CSRF-protected). |
| `GET`/`POST`/`DELETE` | `/auth/tokens[/{id}]` | List / mint / revoke the session user's repository tokens (unscoped; `/admin/me/tokens` also takes a `scope`). |
| `POST` | `/auth/device/code`, `/auth/device/token` | The device authorization grant (RFC 8628) of Forge's command-line helpers: start a login, poll it for the token. RFC 6749 JSON errors. |
| `GET` | `/.well-known/oauth-authorization-server` | Public: the RFC 8414 metadata naming those two endpoints. |
| `POST` | `/auth/device/lookup`, `/auth/device/decide` | The `/device` page (session + CSRF): look a user code up, approve or deny it; wrong codes are limited per network and session. |

State-changing cookie endpoints (`logout`, token mint/revoke) require a
**double-submit CSRF token**: read `csrf_token` from `/auth/me` (or the
`/auth/login` response) and echo it in the `X-CSRF-Token` header.

> **Security note.** There is no SSRF private-range guard: upstream URLs
> (proxy `remote_url`, credential-forwarding upstreams, OIDC issuers) are
> restricted to `http`/`https` only and **may point at internal addresses**.
> Realm/repository configuration is admin-only by design; credential-forwarding
> sends the user's password to its configured upstream, so treat realm admin
> rights accordingly. Configured hosts are logged on save.

## OIDC / Microsoft Entra login (optional)

Browser login uses the **OpenID Connect authorization-code flow with PKCE**.
A successful login creates a server-side **session** (an opaque cookie → a
`session` row; the DB stores only `sha256(cookie)`, like API tokens) and maps
the IdP identity to an `app_user`. The cookie is `__Host-forge_session`
(`Secure`, host-only) when `public_base_url` is `https://`, and plain
`forge_session` on an http development setup; a request carrying the session
cookie twice is treated as signed out. Ordinary NuGet clients authenticate
with a repository token through `X-NuGet-ApiKey` or Basic; humans mint those
keys after logging in (`POST /auth/tokens`). When the database cannot say
whether a presented token or session is valid, the request is answered `503`,
not `401`, and a Basic secret is then not tried as a password. A validated workload JWT may
instead be supplied as the Basic password, `X-NuGet-ApiKey`, or
`Authorization: Bearer` for the direct-token publishing flow.

Configure the provider as an `oidc` **auth realm** (Admin → Authentication), or
seed it via the legacy `[oidc]` TOML section / `FORGE_OIDC__*` env vars (see
[`forge.toml.example`](./forge.toml.example) / `.env.example`) — imported into
a realm row on first boot. With no enabled oidc realm the `/auth/oidc/*`
endpoints answer 404.

### Microsoft Entra setup

1. **App registration** (Entra admin center → *App registrations* → *New*):
   - *Redirect URI* (type **Web**): `https://forge.example.com/auth/oidc/callback`
     — must equal `server.public_base_url` host + the exact callback path.
   - Note the **Application (client) ID** and **Directory (tenant) ID**.
2. **Client secret**: *Certificates & secrets* → *New client secret*; copy the
   value (it is redacted from forge logs and never echoed by any API).
3. **Admin assignment (recommended: app roles, not raw groups)**: *App roles* →
   add e.g. `forge-admins`, then assign users/groups under *Enterprise
   applications* → *Users and roles*. App roles arrive in the `roles` claim and
   avoid the Entra "groups overage" Graph callout. Set `admin_groups =
   ["forge-admins"]` and `admin_claim = "roles"`. Empty `admin_groups` ⇒ OIDC
   never grants admin (admins stay locally managed).

```toml
[oidc]
enabled       = true
issuer        = "https://login.microsoftonline.com/<tenant-id>/v2.0"  # must be https
client_id     = "00000000-0000-0000-0000-000000000000"
client_secret = "<application-client-secret>"        # redacted from APIs/logs
redirect_url  = "https://forge.example.com/auth/oidc/callback"
scopes        = ["openid", "profile", "email"]
# admin via Entra app role:
admin_groups  = ["forge-admins"]
admin_claim   = "roles"
```

### Without a client secret: a federated credential

Instead of a client secret, Forge can authenticate at Entra with a client
assertion it signs itself: workload identity federation, the
[federated-credential case](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow#third-case-access-token-request-with-a-federated-credential)
of Entra's token request. Forge is then an OpenID Connect issuer of its own,
`server.public_base_url`: it publishes `/.well-known/openid-configuration` and
its signing keys at `/.well-known/jwks.json`, and nothing secret is configured
or stored besides those keys, which Forge generates and rotates itself.

1. Set the realm's **Client authentication** to *Federated credential*
   (admin API: `"client_authentication": "federated_credential"` and no
   `client_secret`; legacy block: `client_authentication =
   "federated_credential"`). Saving the realm publishes the issuer, and the
   realm form shows the **issuer**, **subject identifier** and **audience** to
   register (`federated_credential` in the API's realm view).
2. In the app registration: *Certificates & secrets* → *Federated
   credentials* → *Add credential* → scenario *Other issuer*, with those three
   values. The subject is `<client id>@<the realm's issuer>`, e.g.
   `00000000-0000-0000-0000-000000000000@https://login.microsoftonline.com/<tenant-id>/v2.0`:
   an assertion is only accepted for the IdP and client it was signed for, so
   pointing a realm at another issuer never yields one the real app
   registration accepts. The audience is `api://AzureADTokenExchange` unless
   the realm's `assertion_audience` says otherwise (sovereign clouds).
3. Entra fetches `<public_base_url>/.well-known/openid-configuration` and
   `/.well-known/jwks.json` from the internet over https. A Forge that is
   otherwise internal only needs these two paths exposed.

The keys are RSA-2048 (RS256, the only algorithm Entra accepts from another
issuer), shared by every instance through the database and sealed like the
other secrets. Forge creates them when such a realm is saved or
enabled, adds a new key every 30 days and publishes it two days before it
signs (Entra caches an issuer's keys for up to a day), and keeps the previous
keys published until the next rotation. An assertion is valid for five
minutes and carries its own `jti`. Before Forge has keys, both endpoints
answer 404.

```toml
[oidc]
issuer                = "https://login.microsoftonline.com/<tenant-id>/v2.0"
client_id             = "00000000-0000-0000-0000-000000000000"
client_authentication = "federated_credential"   # no client_secret
redirect_url          = "https://forge.example.com/auth/oidc/callback"
```

When `admin_groups` is set, admin is **recomputed on every login** from the
current claims: membership in the built-in `admin` role (a user
removed from the admin role loses admin on next login; existing sessions are not
downgraded mid-session). With an empty `admin_groups` OIDC never touches admin.
OIDC users are identified by the `(issuer, sub)` link. A first-time login
creates an `app_user` while the realm's **Auto-provision users on first
login** is on: it is set for each realm on its page under **Admin →
Authentication** (`auto_provision` in the realm's config), never in the
`[oidc]` block, and a realm the block seeds starts with it on.
`link_existing_by_username` is **off by default** — when enabled it links a new
identity to an existing user of the same name, but never to an account that has
a local password or is an admin, and an email claim is only used as the
username when `email_verified` is true.

The discovery document's token, JWKS and authorization endpoints must live on
the issuer's host. An IdP that serves them elsewhere needs those hosts in the
realm's `endpoint_hosts`: for Google (issuer `https://accounts.google.com`)
`["oauth2.googleapis.com", "www.googleapis.com"]`; restrict it to your
Workspace domain with `required_claims = {"hd": ["corp.example"]}`.

### Multi-instance / scale-out

All ephemeral flow state (`state`/`nonce`/PKCE verifier/redirect) and all
sessions live in **Postgres**, never process memory, so a callback can be
completed by a **different** instance than the one that began the login. The
`oidc_flow` row is single-use (`DELETE … RETURNING`). JWKS/discovery are cached
through the `cache` crate (no Postgres advisory locks); a background **auth
reaper** (one of the workers in `crates/server/src/workers.rs`) periodically
deletes expired/used flow rows and dead sessions on any instance.

### Local testing against the in-process mock IdP

The e2e suite (`cargo xtask e2e`) stands up an in-process mock OIDC provider
(discovery + JWKS + a token endpoint signing a test ID token) so OIDC login can
be exercised end-to-end without a real Entra tenant. For a real self-hosted IdP
on a private/dev network (e.g. Keycloak over plain `http`), set
`oidc.allow_private_issuer = true` to relax the https-issuer check. (There is
no SSRF private-range guard: outbound upstream/issuer URLs are only restricted
to http/https.)

## Tests

The integration/e2e suites use **testcontainers** — they start their own
Postgres/versitygw/Redis automatically, so you only need Docker running (you do
**not** need `cargo xtask up`). They pull these Docker Hub images through
Google's mirror, `mirror.gcr.io` (as do the compose files and CI), which serves
the same images without Docker Hub's pull rate limit; name a new one the same
way (`mirror.gcr.io/library/<name>` for an official image).

```bash
cargo xtask test    # unit + integration (cargo test --workspace)
cargo xtask e2e     # end-to-end suite (cargo test -p forge-e2e --features forge-e2e)
cargo xtask check   # cargo fmt --check + clippy -D warnings
```

The e2e suite includes an optional `dotnet` smoke test that is skipped when the
.NET SDK isn't installed.

The registry's end-to-end check with real clients (the OCI conformance suite,
docker buildx, crane, a `registry:2` upstream behind a proxy, cosign) is a
script that CI's `oci-e2e` job runs. It needs docker with buildx, go, crane,
cosign, curl and jq, a Postgres and an S3 endpoint (see the variables at the
top of the script):

```bash
cargo build -p forge-server
.github/scripts/oci-e2e.sh target/debug/forge-server target/oci-e2e
```

Raw repositories have one too, CI's `raw-e2e` job: curl against a live
server (uploads, ranges and resumed downloads, checksum sidecars with
`sha256sum -c`, path traversal sent with `--path-as-is`, a proxy of a mock
upstream that redirects to a second host, a group, and the pdfium example
against GitHub, skipped with `FORGE_E2E_SKIP_GITHUB=1`). It needs curl, jq
and python3, a Postgres and an S3 endpoint:

```bash
cargo build -p forge-server
.github/scripts/raw-e2e.sh target/debug/forge-server target/raw-e2e
```

apt repositories have theirs, CI's `apt-e2e` job: the real `apt-get` in a
`debian:bookworm` container against a live server (uploads of packages built
with `dpkg-deb`, Nexus' raw-body `POST` and a `PUT`; the redeploy refusal and
path traversal; `InRelease` and `Release.gpg` verified with `gpgv`;
`apt-get update` without a warning, an install and an upgrade with
`signed-by` and `auth.conf.d` credentials; a signing key rotation; a proxy
of a mock mirror, signed with its own key, installing again while the mirror
is down). It needs curl, jq, python3, docker, `dpkg-deb`,
`dpkg-scanpackages` (dpkg-dev), gpg and gpgv, a Postgres and an S3 endpoint:

```bash
cargo build -p forge-server
.github/scripts/apt-e2e.sh target/debug/forge-server target/apt-e2e
```

npm repositories have theirs, CI's `npm-e2e` job: the real clients against a
live server and a mock upstream registry (npm's browser login, approved
through the page's API, and Yarn's password login; logout; publishes with
npm and pnpm, also through a group; installs with npm, pnpm and, when it is
installed, Bun from a hosted repository, a proxy and a group; dist-tags,
deprecation, unpublishing; the group's dependency-confusion guard and
`npm audit`). It needs node with npm, pnpm, curl, jq, python3 and openssl
(Yarn is fetched with `npm pack`, or given as `YARN_BERRY`), a Postgres and
an S3 endpoint:

```bash
cargo build -p forge-server
.github/scripts/npm-e2e.sh target/debug/forge-server target/npm-e2e
```

The container image has a smoke test, which CI's `docker` job runs on the
image of each platform it built (#239). It starts the image the way the Kubernetes manifests
and the Helm chart run it: read-only root filesystem, `/tmp` a tmpfs, user
10001, every capability dropped, the baked `forge.toml` configured through
`FORGE_*` only, and a blob cache in a volume prepared like a new persistent
volume under `fsGroup`. PostgreSQL and versitygw run in containers of their
own. The test waits for `/readyz`, checks `/version` and the web UI, pushes
a NuGet package with an API token and downloads it, and pushes a container
image with `docker` to a docker repository and pulls it. Then it restarts the
container and checks that the package still downloads, from the cache. It
needs docker, curl and jq:

```bash
docker build -t forge:dev .
.github/scripts/image-smoke.sh forge:dev
```

**SMTP with OAuth against Stalwart** (#321) is a manual check: Stalwart 0.16
is set up through its web UI's first-run wizard, which no test can drive.
`crates/server/tests/email_oauth.rs` covers the protocol with a mock
authorization server and an SMTP server that checks the SASL token. To check
it against the real thing:

1. `docker run -d --name stalwart -p 8080:8080 -p 443:443 -p 587:587
   mirror.gcr.io/stalwartlabs/stalwart:v0.16.27`, and sign in at
   `http://localhost:8080/admin` with the temporary administrator that
   `docker logs stalwart` prints. Finish the setup with a host name and a
   certificate Forge trusts (the system roots, or `SSL_CERT_FILE` for a test
   CA), and create the account Forge sends as, allowed to send email.
2. In Forge, **Admin → Email**: *SMTP server with OAuth*, the host, port 587
   with STARTTLS, the mailbox, and Stalwart's https URL as the authorization
   server. Save.
3. **Register Forge** as *An account of the mail server* (Stalwart's
   administrator), then **Authorize on another device** and enter the code
   at Stalwart's `/device` page as the mailbox (or **Authorize in this
   browser**, when the browser reaches Forge's callback).
4. **Send test email**: it goes out with `OAUTHBEARER`.

**Without Docker**, point the db / storage / core / server suites at running
services instead (use a fresh database per crate run — suites share it):

```bash
export FORGE_TEST_DATABASE_URL=postgres://forge:forge@localhost:5432/forge_test
export FORGE_TEST_S3_ENDPOINT=http://127.0.0.1:7070   # versitygw --access test --secret test posix <dir>
export FORGE_TEST_REDIS_URL=redis://127.0.0.1:6379    # an empty, dedicated Redis
cargo test -p forge-server
```

**Test timings.** CI's `test` and `e2e` jobs put the slowest test binaries and
tests in their job summary. Every result line in the log carries its test's
duration (`test foo ... ok <1.234s>`). Locally, run any `cargo test` through
the same runner, then summarize:

```bash
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=$PWD/.github/scripts/test-timings-runner.sh
export FORGE_TEST_TIMINGS=$(mktemp -d)
cargo test --workspace
.github/scripts/test-timings-summary.sh "$FORGE_TEST_TIMINGS"
```

**Test binaries in parallel.** `cargo test` runs one test binary at a time,
and every integration-test binary starts its own containers, so CI's `test`
job runs them side by side with `.github/scripts/test-parallel.sh`, which
takes `cargo test`'s arguments:

```bash
.github/scripts/test-parallel.sh --workspace    # FORGE_TEST_JOBS=<n> binaries at a time, default: CPUs
```

It builds and runs the doc tests through `cargo test`, with itself as the
target runner recording how cargo would run each test binary (working
directory, environment, arguments). Then it runs the recorded binaries, each
through the runner set in `CARGO_TARGET_<triple>_RUNNER` if there is one (as
above, for the timings), prints each binary's output in one piece when it is
done and lists the failed binaries at the end. On CI's 4-CPU runner the test
binaries take about 150 s this way instead of about 260 s, and the CPUs are
then busy all the time; more binaries at a time than CPUs gains little. Running side by side loads the machine more, so
a test with a tight timing bound, or one whose test threads disturb each
other, fails more often than under plain `cargo test` (#345, #347): give it
slack rather than running fewer binaries at a time.

The test build leaves the workspace crates unoptimized but optimizes the
dependencies that are slow without it, `rsa` and `argon2` (`Cargo.toml`,
`[profile.dev.package.*]`): the mock IdPs generate RSA keys, and every test
server hashes its bootstrap admin password.

## Unused code and stale doc links

rustc warns about a private function nothing calls, but not about a `pub`
one, which another crate might call; neither Cargo nor `tsc` says when a
dependency is no longer imported; and a doc comment that links an item
renamed or removed since still compiles. Three checks catch what they leave,
and CI runs all three:

- **`cargo xtask unused`** (the `fmt` job) fails on a `pub` item (a function,
  type, trait, constant or static) whose name appears nowhere else in the
  workspace's Rust sources; a dependency its crate's sources never name
  (`name::…`, `use name`); a dev-dependency that repeats one of its crate's
  dependencies without adding a feature; and an entry of
  `[workspace.dependencies]` that no member inherits. It searches the sources
  as text and errs towards silence: a name that also appears elsewhere (in a
  comment, a string, as a local) counts as used. Delete what it reports. A dependency the code needs without naming it (one
  that only turns on a feature of another) goes, with the reason, into its
  crate's `Cargo.toml`:

  ```toml
  [package.metadata.unused]
  # <why the code needs it without naming it>
  ignore = ["<name>"]
  ```

- **`cd web && pnpm run knip`** (the `web` job) fails on a file of `web/`
  nothing imports, an export no other module imports, and a package of
  `package.json` nothing imports ([knip](https://knip.dev), configured in
  `web/knip.jsonc`). An export only its own module uses is left alone.

- **`cargo xtask doc-check`** (the `clippy` job) builds the crates' API docs
  (`cargo doc --workspace --all-features --no-deps --document-private-items`)
  with rustdoc's warnings denied, so a doc link (`` [`name`] ``) to an item
  that is gone fails, as does an ambiguous one. Links from public to private
  items are allowed, since the private items are documented too.

None of them knows whether a comment's prose is still true: that stays with
the review.

## Resetting & troubleshooting

- `cargo xtask down` stops the containers but **keeps** the Postgres volume. To
  wipe all state (start fresh): `docker compose down -v`.
- **An empty `--db docker` database after the move to PostgreSQL 18** — the
  compose PostgreSQL 18 keeps its data in the volume `forge-dev_postgresql`.
  The PostgreSQL 17 cluster in the earlier volume, `forge-dev_db_data`, is not
  used (18 cannot open it): `docker volume rm forge-dev_db_data` removes it.
- **`the database was created by Forge 1.x or by a build before 2.0.0`** — the
  schema started over at one migration in 2.0.0, and a database an earlier
  build migrated is refused (`cargo xtask migrate` and `prepare`, which run
  sqlx-cli, say "migration 1 was previously applied but has been modified").
  Start fresh: `docker compose down -v` with `--db docker`, or drop and
  recreate the `forge` database with `--db local`.
- **Port 5432 already in use / `role "forge" does not exist`** — you have another
  Postgres on 5432. The dev DB is intentionally mapped to **5433** to avoid this;
  if the server still connects to the wrong one, check `forge.toml`'s
  `database.url` points at `localhost:5433`.
- **Bucket** — the server auto-creates the S3 bucket on startup; no manual step.
- **`cargo xtask logs`** tails the container logs; **`cargo xtask psql`** opens a
  psql shell on the dev DB.

## Helper commands (`cargo xtask help`)

`up` · `down` · `dev` · `run` · `seed` · `test` · `e2e` · `check` · `fmt` ·
`clippy` · `build` · `migrate` · `prepare` (regenerate sqlx offline data) ·
`prepare-check` · `unused` · `doc-check` (both: see [Unused code and stale doc
links](#unused-code-and-stale-doc-links)) · `psql` · `logs` · `ps` · `clean`.

Web UI: `web` (build) · `web-install` · `web-dev` (Vite HMR) · `web-test`
(Vitest) · `web-e2e` (Playwright).

Docker image: `docker-build` · `docker-run` (wired to the `Dockerfile`).

Changelog: `changelog <milestone>` (fold a milestone's fragments into
`CHANGELOG.md`) · `changelog --check` (see [Changelog entries](#changelog-entries)).

Documentation site: `docs` (build it) · `docs --check` (its links only; see
[Documentation site](#documentation-site)).

Release: `release <version> [--no-tag]` (see [Releasing](#releasing)).

## Single-container Docker image

The root `Dockerfile` is a multi-stage build that packages the TanStack Router
SPA **and** the Rust `forge-server` into ONE image. The server serves the API
and the static SPA on a single port (no Node in prod):

1. **web** — Node 26 + pnpm (corepack): `pnpm install --frozen-lockfile` +
   `pnpm run build` → `web/dist`.
2. **builder** — `rust:1.99` with cargo-chef for dependency-layer caching;
   `cargo build --release -p forge-server` with `SQLX_OFFLINE=true` against the
   committed `.sqlx/` cache (no DB needed at build time).
3. **runtime** — `debian:bookworm-slim` (+ `ca-certificates`) running as an
   unprivileged `forge` user, with the binary, the built SPA at `/app/web/dist`,
   the `migrations/` dir, and a baked secret-free base config at `/app/forge.toml`
   (migrations are also embedded into the binary via `sqlx::migrate!`).

The runtime image carries `LICENSE` and the third-party notices of what it
redistributes in `/usr/share/doc/forge/`: `THIRD-PARTY-RUST.txt` for the
crates compiled into the binary (cargo-about, configured in
`docker/licenses/about.toml`; a crate under a license missing from its
`accepted` list fails the build) and `THIRD-PARTY-WEB.txt` for the npm
packages the SPA ships (`pnpm licenses list --prod`, rendered by
`docker/licenses/web-notices.mjs`). The binary is built with `cargo auditable`,
so it embeds its crate list for SBOM generators and image scanners, and the
`web` and `builder` stages declare `BUILDKIT_SBOM_SCAN_STAGE`, so the release's
SBOM attestation covers the npm packages and crates, not just Debian's.

Every image the build and the deployment use is pinned by digest
(`tag@sha256:…`): the base images, the Dockerfile frontend (`# syntax=`),
BuildKit and the SBOM generator in the workflows, and the PostgreSQL, Valkey
and versitygw images in `deploy/`. `.github/scripts/image-pin-check.sh` (CI)
fails on a reference without one; Forge's own image is exempt, since the
release pins it. `deploy/` pulls PostgreSQL, Valkey and versitygw from
byte-for-byte copies of their Docker Hub images on ghcr.io
(`ghcr.io/forgepkg/forge/<name>`, the same digests), which
`.github/workflows/mirror-images.yml` keeps in line with Docker Hub daily and
fills with every newly pinned digest once it lands on `main`. Dependabot
bumps the base images and the `deploy/` images (watching those ghcr.io tags);
the frontend, BuildKit, the SBOM generator and ci.yml's `postgres` service
are bumped by hand (tag and digest, from the registry's index of the tag).

```bash
cargo xtask docker-build       # docker build -t forge:latest .
cargo xtask docker-build --platform linux/arm64   # another platform's image (docker buildx build)
cargo xtask docker-run         # run the image against the compose db + s3 on :8421
```

The release publishes the image for `linux/amd64` and `linux/arm64`, and
nothing in the build is specific to either: every base image is a
multi-platform index pinned by digest, and cargo builds natively for the
platform it runs on. `--platform` builds the image of a platform other than
the host's; that needs a builder of that platform or QEMU emulation
(`docker run --privileged --rm mirror.gcr.io/tonistiigi/binfmt --install
arm64`), under which the Rust build takes several times as long.

`docker-run` composes `docker-compose.yml` (db + versitygw) with
`docker-compose.app.yml` (the `app` service) and serves API + SPA on
http://localhost:8421.

**Runtime configuration.** The baked `forge.toml` carries non-secret defaults
(`bind 0.0.0.0:8421`, SPA at `/app/web/dist`, no bootstrap admin — that
comes only from `FORGE_AUTH__BOOTSTRAP_ADMIN__*` env), and no S3 keys.
Anonymous access and the local realm's passwords from clients start off and
are set under **Admin → Settings** and **Admin → Authentication** (`cargo
xtask seed` turns both on for a dev stack). Placeholder
credentials (`minioadmin` S3 keys, a `changeme` password) are **refused at
startup**; only the dev compose stack sets
`FORGE_SERVER__ALLOW_INSECURE_DEFAULTS=true` (plus admin@example.com/changeme).
Override anything via `FORGE_*`
env vars (double-underscore nesting). Required at runtime (no safe default):

| Env var | Example |
| --- | --- |
| `FORGE_DATABASE__URL` | `postgres://forge:forge@db:5432/forge` |
| `FORGE_S3__ENDPOINT` | `http://s3:8422` |
| `FORGE_S3__BUCKET` | `forge` |
| `FORGE_S3__ACCESS_KEY` | `…` (or short-lived credentials: `FORGE_S3__CREDENTIALS`, see docs/deployment.md) |
| `FORGE_S3__SECRET_KEY` | `…` |
| `FORGE_CRYPTO__ROOT__PROVIDER` | `env` (or `file`, with `FORGE_CRYPTO__ROOT__ROOT_KEY_PATH`), the root key of the secret encryption |
| `FORGE_ROOT_KEY` | the base64 32-byte root key, with the provider `env`: `openssl rand -base64 32` |
| `FORGE_AUTH__BOOTSTRAP_ADMIN__PASSWORD` | first start only: a real password (the placeholder is refused; without it no bootstrap admin is created) |

Strongly recommended: `FORGE_SERVER__PUBLIC_BASE_URL` (absolute NuGet `@id`
URLs). For a production deployment (TLS, secret encryption, trusted proxies,
backups, upgrades) follow [docs/deployment.md](docs/deployment.md).

## CI and the merge queue

CI (`.github/workflows/ci.yml`) has the jobs `fmt`, `clippy`,
`test`, `docker`, `kubernetes`, `web`, `oci-e2e`, `raw-e2e`, `apt-e2e` and `npm-e2e`, and the slow
`e2e` and `web-e2e`, which pull requests skip: those two run in the merge
queue and on every push to `main`. It runs on pull requests that target
`main` or a maintenance branch (`release/*`, [Patch releases of an older
line](#patch-releases-of-an-older-line)) only; a stacked one waits (see
[Stacked pull requests](#stacked-pull-requests)).

`docker` builds and smoke-tests the image of every platform the release
publishes: the jobs `docker (amd64)` and `docker (arm64)` (`docker-platform`
in `ci.yml`) each build one natively, on an `ubuntu-latest` and an
`ubuntu-24.04-arm` runner, with a layer cache per platform, and `docker`
passes once both did. Require `docker`, which keeps its name whatever the
platforms are.

A job runs only when the change touches what it checks (#353, #361, #363). The
`changes` job (`.github/scripts/ci-changes.sh`) compares:

- a pull request with its base branch;
- a merge group with the commit it is built on: `main`, or the merge group
  ahead of it in the queue. A merge group therefore runs only the jobs its own
  pull request needs; the pull requests ahead of it are checked by their own
  groups, and the queue merges a group only once every group ahead of it
  passed too (see below);
- a push to `main` with `main`'s previous commit. With the merge queue, the
  pushed commit is the merge group's own, which already passed;
- a manual run given a `base` branch with the commit its branch forked off
  that one (see [Stacked pull requests](#stacked-pull-requests)).

It sorts the change into groups of paths:

| Group | Paths | Jobs |
|---|---|---|
| Rust | `crates/`, `xtask/`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/` (but `audit.toml`), `migrations/`, `.sqlx/`, `fixtures/`; the files the code or its tests read from outside the crates: `web/index.html`, `docker/forge.docker.toml`; and the scripts the jobs run: `test-parallel.sh`, `test-timings-runner.sh`, `test-timings-summary.sh`, `oci-e2e.sh`, `raw-e2e.sh`, `apt-e2e.sh`, `npm-e2e.sh` | `fmt`, `clippy`, `test`, `oci-e2e`, `raw-e2e`, `apt-e2e`, `npm-e2e`, `e2e`, `web-e2e` |
| Changelog | `docs/`, `README.md`, `CHANGELOG.md`, `deploy/`: the changelog fragments and the documentation site's pages, whose links `fmt` checks | `fmt` |
| Release | what xtask's tests read from outside `xtask/`: the version lines `cargo xtask release` sets (`web/package.json`, `deploy/kubernetes/base/kustomization.yaml`, `deploy/helm/forge/Chart.yaml`) and `release-channels.sh` | `fmt` (which runs xtask's tests) |
| Web | `web/` | `web`, `web-e2e` |
| Image | `Dockerfile`, `.dockerignore`, `docker/`, `LICENSE`, every `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/` (but `audit.toml`), `web/package.json`, `web/pnpm-lock.yaml`, `web/pnpm-workspace.yaml`, `web/.npmrc`; and what the smoke test reads: `image-smoke.sh`, `fixtures/nuget/sample.lib.1.0.0.nupkg` | `docker` (`docker-platform`) |
| Kubernetes | `deploy/` (the manifests and the chart), and what the digest-pin check reads besides: every Dockerfile, `.github/workflows/`, and the job's scripts (`image-pin-check.sh`, `kustomize-check.sh`, `helm-check.sh`) | `kubernetes` |

A change to `ci-changes.sh` counts for every group. A change to `ci.yml`
counts for the groups whose jobs it changes (#365): `fmt` is in Changelog;
`clippy`, `test`, `oci-e2e`, `raw-e2e`, `apt-e2e`, `npm-e2e` and `e2e` in Rust;
`web` and `web-e2e` in Web; `docker` and `docker-platform` in
Image and `kubernetes` in Kubernetes. A change outside the jobs (the triggers, the settings, the
`changes` job) or to a job missing from `CI_JOB_GROUP` in `ci-changes.sh`
counts for every group; blank and comment lines count for none. The
Kubernetes group's digest-pin check reads every workflow, so any change to
one runs `kubernetes`. A job left out is skipped, which passes a required
check. If the `changes` job fails, every job runs. A manual run without a
`base` (`gh workflow run ci.yml --ref main`) and the push of a release
commit, which sets a new workspace version, run every job, which the release
gate requires (see [Releasing](#releasing)). A file that Rust code or its
tests read from outside the crates belongs in the Rust group, one only
xtask's tests read in the Release group: add a new one to `ci-changes.sh`.
A new job of `ci.yml` goes in `CI_JOB_GROUP` too.

CI does not run `cargo audit`: not on a pull request, not in the merge queue,
and the release gate does not require it. A RustSec advisory can be published
any day, mostly for a dependency no change touches, and would fail whichever
pull request ran the check next. The `Audit` workflow
(`.github/workflows/audit.yml`) runs it instead: it audits the `Cargo.lock`
of `main` every day at 9:00 Berlin time, and on demand (**Actions → Audit →
Run workflow**). GitHub notifies the user who created the workflow, or who
last changed its `cron` line, of a failed scheduled run, on github.com and by
email as their notification settings for Actions say; to receive them
yourself, disable and re-enable the workflow (**Actions → Audit → ⋯**). Fix a
failure in a pull request of its own: update the crate (`cargo update -p
<crate>`), or accept the advisory in `.cargo/audit.toml` with a one-line
rationale. To check the fix before it merges, run `cargo audit` locally
(`cargo install cargo-audit --locked`), or run the workflow on the pull
request's branch (**Run workflow → Use workflow from**). Before a release,
look at the latest run: the release workflow does not wait for it.

The image is built only when its own inputs change: clippy, test and web
compile the Rust code and the SPA of every other change. A change that breaks
only the image build, such as an `include_str!` of a file `.dockerignore`
leaves out, therefore fails in the next run that builds the image, the
release's at the latest, rather than in the queue. The same holds for the
image's smoke test, which the `docker` job runs after the build (see
[Tests](#tests)): a change that breaks only the image at run time, such as a
file written outside `/tmp`, fails it in the next run that builds the image.

`main` can use a GitHub merge queue: CI runs on `merge_group`, so each queued
group is checked as the very commit that lands, with the jobs its changes
need, `e2e` and `web-e2e` included.
To turn it on, edit the ruleset (or branch protection rule) of `main`:

1. Enable **Require merge queue**. Keep its **status check timeout** above
   the run time of `e2e` and `web-e2e` (60 minutes by default).
2. Under **Require status checks to pass**, require `fmt`, `clippy`,
   `test`, `docker`, `kubernetes`, `web`, `oci-e2e`, `raw-e2e`, `apt-e2e`, `npm-e2e`,
   `e2e` and `web-e2e` from GitHub Actions: every job of `ci.yml` but
   `changes`, the jobs the release workflow requires of the tagged commit
   (`REQUIRED_JOBS` in `.github/workflows/release.yml`). A job left out here
   can fail on a pull request that merges anyway, and the release then
   refuses to tag until `main` is fixed. On a pull request, `e2e` and
   `web-e2e` are skipped, which counts as passed, so the pull request can
   join the queue; the queue runs them and merges only once they passed.
   Leave them out and the queue merges without waiting for them.
3. Keep **Only merge non-failing pull requests** enabled (the default). A
   merge group runs only the jobs its own pull request needs, so a pull
   request must not land on the strength of a later group that skipped the
   jobs its own change needed.

The push to `main` runs CI once more, for what it changed, and the release
workflow tags only commits whose CI run on `main` passed with every job (see
[Releasing](#releasing)).

### Stacked pull requests

A stacked pull request targets the branch of the pull request below it. It
must not be merged there, or its fix lands in that other pull request: a
pull request merges into `main` only.

The ruleset that enforces it is `.github/rulesets/merge-into-main-only.json`;
import it under **Settings → Rules → Rulesets → New ruleset → Import a
ruleset**. GitHub has no rule that limits the branches a pull request may
merge into, so the ruleset requires a status check that nothing reports,
`merge into main only`, on every branch except `main`, the maintenance
branches `release/<major>.<minor>` (a backport merges into one), the merge
queue's `gh-readonly-queue/` branches, Dependabot's, and `cla-signatures`,
where the `CLA` workflow (`.github/workflows/cla.yml`) commits the
contributors' signatures:

- A pull request into any of those branches shows `merge into main only` as
  expected, and its merge button stays blocked; auto-merge enabled on it does
  not merge it there either. Once the pull request below has merged and
  GitHub has retargeted the stacked one to `main`, the ruleset no longer
  applies and `main`'s own rules decide.
- A required status check guards pushes too: a branch only moves to a
  commit that already carries it. So repository admins, maintainers and
  writers, and organization owners, bypass the ruleset: their pushes to a
  pull request's branch go through, and they can still merge a pull request
  into another branch, but only by ticking **Merge without waiting for
  requirements to be met (bypass rules)**. A GitHub App pushing with its own
  token has to be added to the bypass list.
- The ruleset's exclusions end in `/**/*`, not `/**`. GitHub matches a
  pattern as Ruby's `File.fnmatch` with `FNM_PATHNAME` does, where a
  trailing `**` matches a single path segment: `refs/heads/dependabot/**`
  leaves out `dependabot/x` but not `dependabot/cargo/serde-1.0.0`, and
  every Dependabot branch is nested like that. The ruleset then guards
  Dependabot's branches, Dependabot cannot rebase its pull requests (it
  comments that the branch is protected), and one that conflicts with
  `main` stays that way. `gh api
  repos/forgepkg/forge/rules/branches/<branch>` lists the rules that apply
  to a branch.

CI runs only on pull requests that target `main` (or a maintenance branch),
so a stacked pull request runs none, and a fix merged up a stack does not
run CI on every pull request above it. A retarget to `main` starts no CI run either: the next push to the
pull request's branch does, such as the merge of its **Update branch**
button (a branch that already holds `main` has no such button and needs a
push of its own). A manual run's checks would not count: GitHub shows a pull
request only the checks of `pull_request`, `push` and a few other runs, and
only those satisfy its required checks.

To check a stacked branch before its retarget, run CI on it by hand:
**Actions → CI → Run workflow**, or
`gh workflow run ci.yml --ref <branch> -f base=main`. The run compares the
branch with the commit it forked off `main`, so it runs the jobs the pull
request's change needs; its results show under **Actions**, not on the pull
request.

## Code scanning (CodeQL)

CodeQL code scanning runs as an advanced setup, the `CodeQL` workflow
(`.github/workflows/codeql.yml`) with its configuration
`.github/codeql/codeql-config.yml`. GitHub's default setup has to stay off
(**CodeQL analysis** under code scanning in the repository's security
settings): while it is on, GitHub refuses the workflow's uploads.

The workflow analyzes three languages, each without a build, and a language
only when a change touches its code:

| Language | Paths |
|---|---|
| `rust` | `crates/`, `xtask/`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/`, `.sqlx/` |
| `javascript-typescript` | `web/`, and every `.js`, `.cjs`, `.mjs`, `.ts` and `.tsx` file |
| `actions` | `.github/workflows/`, and every `action.yml` and `action.yaml` |

A pull request that targets `main` is compared with its base branch, and a
push to `main` with `main`'s previous commit. A change to the workflow or to
`.github/codeql/` analyzes every language, and so do the weekly run and a
manual run (**Actions → CodeQL → Run workflow**), so that a newer CodeQL's
queries also look at code no change touched. A language a push to `main`
leaves out keeps the alerts of its last analysis there, which the Security
tab shows. The Rust analysis is by far the slowest, so a change to the web UI
or the docs no longer waits for it. CodeQL is not among `main`'s required
checks (see above), and the merge queue does not run it.

Tests are not analyzed. Their fixed passwords and keys and their plain-http
URLs to local test servers are on purpose, and an alert for each would only
be dismissed by hand. The configuration's `paths-ignore` leaves out the test
directories (`**/tests`, `crates/e2e`, `web/e2e`), the web UI's
`*.test.ts(x)` and test runner configuration, the `testing` helpers of
`crates/format-api`, and `fixtures/`. The unit tests
inside the Rust source files (`#[cfg(test)] mod tests`) cannot be left out by
path; the Rust extractor compiles the code with `cfg(test)` off instead
(`CODEQL_EXTRACTOR_RUST_OPTION_CARGO_CFG_OVERRIDES=-test`), as a release build
does. Add a new test directory or test helper outside these to `paths-ignore`.
The repository's one Python file, `fixtures/nuget/make_fixtures.py`, makes
test packages, so Python is not analyzed at all.

## Changelog entries

A change does not edit `CHANGELOG.md`. Its entry goes in a fragment of its
own, `docs/changes/<milestone>/<issue>.<kind>.md`, for example
`docs/changes/1.2.0/205.fixed.md`. Here `<milestone>` is the issue's GitHub
milestone and `<kind>` the section (`upgrade`, `feature`, `fixed`,
`security`, `docs`, `limitation`). The file holds the entry's text; the
release adds the `- ` and the issue's link. Pull requests merged side by side
therefore never conflict over the changelog, and an entry never lands under a
release it is not part of. [docs/changes/README.md](docs/changes/README.md)
describes the format.

`cargo xtask release <version>` folds `docs/changes/<version>/` into the
changelog (see [Releasing](#releasing)). To edit the notes before that, for
example to write the release's introduction, `cargo xtask changelog
<milestone>` folds the milestone's fragments into `[Unreleased]` and deletes
them; commit that in a pull request of its own. CI's `fmt` job runs `cargo
xtask changelog --check`. It refuses a file under `docs/changes` that is not a
fragment, and a fragment whose milestone is released already. When a pull
request written before a release merges after it, move its fragment to the
next milestone.

## Documentation site

The guides are also a site, https://forgepkg.github.io/forge/, built with
[mdBook](https://rust-lang.github.io/mdBook/) from the pages
[docs/SUMMARY.md](docs/SUMMARY.md) lists: the README (the start page), the
guides in `docs/`, the READMEs of the Helm chart, the Kubernetes manifests
and the monitoring examples under `deploy/`, and the changelog.
`docs/book.toml` configures it.

```bash
cargo install mdbook --version 0.5.4 --locked
cargo xtask docs
```

`cargo xtask docs` stages the pages into `target/docs/src` and builds the
site into `target/docs/book`; open `target/docs/book/index.html`. The pages
keep linking each other and the source tree relatively, as GitHub shows
them. The staging rewrites a link to another page into that page of the
site, and a link into the source tree (`../crates/…`) into the file on
GitHub, on `main`. A README other than the repository's is named after its
directory on the site: `deploy/kubernetes/README.md` is
`deploy-kubernetes.html`. The staging fails on a link to a file or heading
that does not exist, and on a Markdown file directly in `docs/` that
SUMMARY.md does not list: a new guide goes into SUMMARY.md, under its part,
and into [docs/README.md](docs/README.md), the index GitHub shows for the
folder. That index is no page of the site, but its links are checked as a
page's, and the staging fails when it does not link a page SUMMARY.md
lists. `cargo xtask docs --check` runs the staging without mdBook; CI's
`fmt` job runs it for a change to the pages, to `deploy/` or to the Rust
code, whose files the pages link.

The Pages workflow (`.github/workflows/pages.yml`) deploys the site when a
push to `main` changes a page, and builds it for a pull request that changes
the site's configuration. It needs **Settings → Pages → Source: GitHub
Actions** in the repository. mdBook's version is pinned in the workflow and
in `xtask/src/docs.rs`; change both together.

## Releasing

A `v<version>` tag on the default branch (or, for a patch release of an older
line, on that line's maintenance branch: [Patch releases of an older
line](#patch-releases-of-an-older-line)) publishes the release: the release
workflow (`.github/workflows/release.yml`) makes sure the dependency images
`deploy/` pins are on ghcr.io and public (`mirror-images.yml`), builds, signs
and pushes `ghcr.io/forgepkg/forge:<version>`, packages the Helm chart pinned
to that image's digest, pushes and signs it as
`oci://ghcr.io/forgepkg/charts/forge`
(version `<version>`), and creates the GitHub release from the matching
`CHANGELOG.md` section with the chart attached. The image is one for
`linux/amd64` and `linux/arm64`: the `build` job builds each platform's
natively, on an `ubuntu-latest` and an `ubuntu-24.04-arm` runner, and pushes
it by digest; the `publish` job pushes the index of both, by digest too,
signs the index and each platform's image, and only then tags the index and
pins the chart to its digest. It refuses a tag unless the
workspace version (`Cargo.toml`), `web/package.json`, the image tag of the
Kubernetes base (`deploy/kubernetes/base/kustomization.yaml`) and the chart's
`version` and `appVersion` (`deploy/helm/forge/Chart.yaml`) all equal it, and
unless the `[Unreleased]` section of `CHANGELOG.md` is empty and
`docs/changes/` holds no changelog fragments (entries left there would be
missing from the release notes).

`main` only accepts commits whose required checks passed, so the release
commit goes through a pull request and the tag goes on the merge commit; a
direct `git push origin main v1.0.1` of the release commit is refused.
`cargo xtask release <version>` does all of it through the GitHub CLI (`gh`,
logged in with `gh auth login`):

```bash
git switch main && git pull --ff-only   # HEAD must be origin/main, the tree clean
cargo xtask release 1.0.1
```

It commits `release: v1.0.1` on a new `release-1.0.1` branch, pushes it, opens
a pull request, waits for the pull request's CI run and merges the pull
request once that run passed; with a merge queue, it adds the pull request to
the queue and waits (up to 90 minutes) for it to land. Then it waits for the
merge commit's CI run on `main`, **including `e2e` and `web-e2e`**, which never
run on the pull request. A push run runs only the jobs of what the push
changed, but a release commit sets a new workspace version, so its push run
runs every job. Every push to `main` gets its own CI run,
which a later push never cancels. Once that run passed, it tags the merge
commit `v1.0.1` and pushes the tag, which starts the release workflow. The
release workflow checks CI as well: before it builds anything, it waits (up
to an hour) for the tagged commit's CI run on `main` and fails unless every
job of it passed.

When a step fails (the pull request's CI run, the merge, the CI run on
`main`), nothing is tagged, and the xtask says what is left. Once the release
pull request is merged (after a fix, or by hand), run it again on an
up-to-date `main`: `main` already carries the version, so it commits nothing.
`main`'s head may be a later commit whose push run skipped jobs, so the xtask
starts a manual CI run of `main`, which runs every job, waits for it and tags
that commit. If the release workflow refuses a tag because the commit's push
run skipped jobs, start such a run yourself while the commit is `main`'s head
(`gh workflow run ci.yml --ref main`) and re-run the release workflow.

Without `gh`, `cargo xtask release <version> --no-tag` only prepares the
commit, on the current branch, and says which branch its pull request goes
into; the rest is manual. It starts from the same commit as a full release,
the head of the version's base branch on origin, whatever the branch checked
out is called:

```bash
git switch -c release-1.0.1 origin/main   # clean and up to date
cargo xtask release 1.0.1 --no-tag        # commits `release: v1.0.1`
git push -u origin release-1.0.1          # open a pull request, merge it
# once the merge commit's CI run on main passed:
git fetch origin
git tag -a v1.0.1 -m v1.0.1 <merge commit>
git push origin v1.0.1
```

A Claude Code cloud session prepares a release this way: it has no
logged-in `gh`, pushes only its own branch, and cannot create a `v*` tag
(see Protect the release tags below). It starts its branch at the base
(`git switch -C <its branch> origin/main`), runs `cargo xtask release 1.0.1
--no-tag`, pushes the branch and opens the pull request into the base. Once
the pull request is merged, the maintainer cutting the release runs `cargo
xtask release 1.0.1` on the up-to-date base: the base carries the version
already, so it commits nothing, starts a CI run of the base and tags it once
that run passed.

The xtask sets the version in `Cargo.toml`, `Cargo.lock` (`cargo update
--workspace`), `web/package.json`, the Kubernetes base and the Helm chart. It
folds the changelog fragments of `docs/changes/1.0.1/` into `## [Unreleased]`
in `CHANGELOG.md` and deletes them (see [Changelog entries](#changelog-entries)).
It renames that section to `## [1.0.1]` under a new, empty `[Unreleased]`,
updates the links at its bottom, and commits `release: v1.0.1`. A `## [1.0.1]`
section drafted ahead of time is kept as it is, but only while `[Unreleased]`
and the fragments are empty; with entries in both, the release is refused. It
also refuses a changelog with a version section whose tag does not exist (a
section drafted for a release that then got another number): fold its
entries into `[Unreleased]` first. Fragments under another milestone are
refused too, because their changes are on `main` and ship in this release:
move them to `docs/changes/1.0.1/`.

### Patch releases of an older line

Once `main` carries the next minor version's changes, a patch of the released
line (2.1.1 while `main` heads for 2.2.0) is cut from the line's maintenance
branch, `release/<major>.<minor>`, so that it ships the fixes alone. CI runs
on its pull requests and pushes (e2e and web-e2e included), `cargo xtask
release` releases from it, and the release workflow accepts a tag whose commit
passed CI there. The image's `:<major>.<minor>` tag follows the line's newest
patch, and `:latest` the newest release of all.

1. **Make the branch** from the line's newest tag, once, and protect it like
   `main` (repository **Settings → Rules → Rulesets**: a ruleset for
   `refs/heads/release/*` with the same required status checks and pull
   requests, blocking force pushes and deletion):

   ```bash
   git fetch --tags origin
   git push origin 'v2.1.0^{commit}:refs/heads/release/2.1'
   ```

2. **Backport.** A fix merges into `main` first, with its fragment under the
   patch's milestone (`docs/changes/2.1.1/`). Then its commits are picked onto
   a branch off `release/2.1`, fragment included, and a pull request brings
   them in (`Backport of #<pull request>`, without `Fixes`):

   ```bash
   git switch -c backport-<issue>-2.1 origin/release/2.1
   git cherry-pick -x <commits>
   ```

3. **Release** from the branch: `cargo xtask release` releases a version
   from its line's maintenance branch whenever origin has one, and from the
   default branch otherwise. It starts at that branch's head on origin,
   whatever the branch checked out is called, and refuses any other commit,
   so 2.1.1 is never released from `main` by mistake. From a cloud session,
   the session's branch starts at `origin/release/2.1` and `--no-tag`
   prepares the pull request into `release/2.1`, as above.

   ```bash
   git switch release/2.1 && git pull --ff-only
   cargo xtask release 2.1.1
   ```

4. **Bring the release back to `main`** in a pull request: the `## [2.1.1]`
   section of the branch's `CHANGELOG.md` goes below `main`'s `[Unreleased]`,
   with its link at the bottom; the fragments the patch shipped are deleted,
   and the other fragments under `docs/changes/2.1.1/` move to the next
   milestone (`git mv docs/changes/2.1.1/<file> docs/changes/2.2.0/`), whose
   release would refuse them otherwise.

**A failed release run** can simply be re-run. It never builds a version
twice: a new build would have another digest, and pushing it would move the
version's tags and overwrite its chart. The image and chart that the failed
attempt already pushed are reused instead, once their signatures show that a
release run of the tagged commit made them. Until the image is tagged, the
platforms' images an earlier attempt of the run pushed are reused too (the
build jobs record their digests as artifacts of the run): **Re-run failed
jobs** builds only a platform whose build failed, and a failure after the
builds (in `publish`) builds nothing again. Anything else it finds under the
version (an image or chart not signed that way, a chart without its image)
stops the run with a message saying what to delete, and so does a version
that already has a GitHub release: publish further changes as a new version.

**Protect the release tags.** A release's signatures name the release
workflow at its tag and the commit the tag pointed to, and the published
`cosign verify` commands check both. A tag that can be moved, or deleted and
pushed again, would still start a release run of another commit under the
same name, so protect `refs/tags/v*` with tag rulesets (repository
**Settings → Rules → Rulesets**), which cannot be set from this repository's
files:

1. a ruleset targeting `refs/tags/v*` with **Restrict creations**, whose
   bypass list holds only the maintainers who cut releases;
2. a second ruleset targeting `refs/tags/v*` with **Restrict updates** and
   **Restrict deletions** and an empty bypass list, so nobody moves or
   deletes a release tag.

**First release under forgepkg only.** The repository moved from
`schmitch/forge` to `forgepkg/forge`, and the release publishes to the
packages of the repository's owner: from 2.0.0 on `ghcr.io/forgepkg/forge`
(the image) and `ghcr.io/forgepkg/charts/forge` (the chart), while the
releases up to 1.1.0 stay at `ghcr.io/schmitch/forge` and
`ghcr.io/schmitch/charts/forge`. GHCR creates a new package as **private**,
whatever the repository's visibility, and there is no REST API to change it.
After the first release run, open each package's settings (the
organization's **Packages** tab → the package → **Package settings**):

1. Under **Danger Zone → Change visibility**, make both **Public**.
2. On the chart, under **Manage Actions access**, give the `forgepkg/forge`
   repository the **Write** role if it is not listed. Without it the next
   release's `helm push` fails after the image tags have already moved.

The same goes for the dependency images' copies, which the first run of
`mirror-images.yml` on `main` creates: `ghcr.io/forgepkg/forge/postgres`,
`ghcr.io/forgepkg/forge/valkey` and `ghcr.io/forgepkg/forge/versitygw`. Make
them **Public** and check that `forgepkg/forge` has the **Write** role under
**Manage Actions access**; until then the mirror run warns, and the release
refuses to publish a chart that pulls them. They keep Docker Hub's
`org.opencontainers.image.source` (a byte-for-byte copy cannot change it),
so GHCR does not link them to the repository on its own.

Both packages name the repository in `org.opencontainers.image.source`: the
image through `docker/metadata-action`, the chart because `helm push` copies
the first `sources` entry of `Chart.yaml` into that annotation.

**After every release**, check that both can be pulled without credentials
(Helm keeps its own registry login, so log out of both):

```bash
docker logout ghcr.io; helm registry logout ghcr.io
docker pull ghcr.io/forgepkg/forge:<version> && helm pull oci://ghcr.io/forgepkg/charts/forge --version <version>
```
