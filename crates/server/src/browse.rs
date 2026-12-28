//! Read-side browse / search API.
//!
//! These endpoints back the SPA's browse + package-detail screens with plain
//! JSON DTOs (not the NuGet V3 protocol shapes). They reuse the feed's read
//! path:
//!
//! * browsing requires a **signed-in user**: every `/browse/*` endpoint rejects
//!   anonymous / unauthenticated callers with 401, regardless of any repo's
//!   `anonymous_read` flag (which continues to apply to repository feeds only);
//! * authorization on top of that is the
//!   [`Authz::can_read`](forge_core::auth::Authz::can_read) predicate,
//!   evaluated against the request's [`Principal`];
//! * version visibility, group member resolution, listed/prerelease filtering,
//!   and proxy **package-delay** gating all come for free from
//!   [`AppState::read_ops_for`] (the package detail's
//!   [`AppState::cached_read_ops_for`]) +
//!   [`RepoReadOps`] — the same ops the
//!   repository dispatcher uses, so browse can never surface a version the
//!   protocol would hide.
//!
//! ## Endpoints
//! * `GET /browse/repos` — the repositories the caller may read (the SPA's
//!   folder-view root), with their format and client URL (a docker
//!   repository's registry and image prefix); `format` keeps one format's.
//! * `GET /browse/packages` — package search, paginated
//!   (`q`, `repo`, `prerelease`, `skip`, `take`) → `{ total, items }`. The SPA
//!   always passes `repo` (search is per repository); the merged cross-repo
//!   mode remains for API callers.
//! * `GET /browse/cached-files` — the files a proxy keeps of an upstream
//!   whose packages the package search does not know (apt's).
//! * `GET /browse/packages/{repo}/{id}` — package detail: visible versions with
//!   per-version metadata + dependency groups parsed from the stored `.nuspec`.
//!   It reads what Forge holds: a proxy (a group's proxy members) asks its
//!   upstream nothing on the request, says when the upstream last listed the
//!   package, and refreshes it off the request once that is stale (#836).
//! * `POST /browse/packages/{repo}/{id}/refresh` — **Refresh from upstream**:
//!   the package asked of the upstream now, as a client's request does, then
//!   its detail.
//!
//! An offline hosted or group repository serves nothing here either: its
//! package search and detail answer 503 with `Retry-After`, as its feed does,
//! and a merged search leaves it out. An offline proxy still shows what it
//! cached.
//!
//! ## Download stats
//! Downloads are tracked ([`forge_db::download_dao`]; retention rules and the
//! feed search's download totals read them), but this API does not expose
//! them: the DTOs carry no `total_downloads` / `downloads` fields and there is
//! no `/stats` endpoint. The DTOs keep room for them to be added without
//! breaking the SPA. `published_at` maps to `component.created_at`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use axum::Router;
use chrono::{DateTime, Utc};
use forge_core::auth::principal::Principal;
use forge_core::authz::PackageFilter;
use forge_core::format::Format;
use forge_core::repo::delay::{AppliedDelay, PackageDelay, PackageGate};
use forge_core::repo::group::{GroupRepo, MemberVersions};
use forge_core::repo::proxy::ProxyRepo;
use forge_core::repo::{RegistrationEntry, RepoReadOps, SearchParams};
use forge_db::model::{RepoKind, Repository};
use forge_db::{component_dao, proxy_dao, raw_dao, repository_dao};
use forge_format_api::Storage;
use serde::{Deserialize, Serialize};

use crate::admin::db_error;
use crate::dispatch::{offline_response, offline_serves_nothing};
use crate::middleware::principal_of;
use crate::state::AppState;

/// Hard cap on the cross-repo browse page size.
const MAX_TAKE: usize = 100;
/// Default browse page size.
const DEFAULT_TAKE: usize = 20;

/// Browsing is for signed-in users only: returns the 401 response to send when
/// the principal is not an authenticated user, `None` when it is.
///
/// Per-repo `anonymous_read` still governs the repository feed; the web browse
/// surface deliberately requires a login (token-authenticated API callers count
/// — they are a user's credential).
fn require_user(principal: &Principal) -> Option<Response> {
    match principal {
        Principal::User { .. } => None,
        _ => Some((StatusCode::UNAUTHORIZED, "authentication required").into_response()),
    }
}

/// One repository on the browse root (`GET /browse/repos`).
#[derive(Debug, Serialize)]
pub struct BrowseRepo {
    /// Repository id, as a token's scope names repositories.
    pub id: i64,
    /// Repository name (the folder name).
    pub name: String,
    /// Repository kind (`hosted` | `proxy` | `group`).
    pub kind: String,
    /// Whether the repository serves requests. An offline hosted or group
    /// repository is listed, but its packages answer 503 like its feed; an
    /// offline proxy still shows what it cached.
    pub online: bool,
    /// Repository format (`nuget`, `docker`, or another format's id): docker repositories are
    /// browsed through `/browse/images`.
    pub format: String,
    /// The address clients use for the repository (`{public_base_url}/repository/{name}`),
    /// for the UI's client
    /// snippets. Absent for an images format's (Docker's) repositories, whose
    /// registry `/browse/images` names, and for a format not installed here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The registry host an images format's (Docker's) repository is logged
    /// in to (`docker login <registry>`): the repository's own host, or the
    /// server's. Absent for every other repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    /// What the image names of an images format's repository start with
    /// (`<registry>/<repo>`, or the repository's own host). Absent for every
    /// other repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pull_prefix: Option<String>,
    /// A proxy's upstream (its `remote_url`), for a global admin alone: it
    /// is configuration, which only the admin API shows, and can name an
    /// internal host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// A group's direct members the caller may read, by name, in the order
    /// they are asked. One they may not read is left out, as it is when they
    /// read the group. Absent for the other kinds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<String>>,
    /// What the repository holds: `packages`, `files` (a files format: raw,
    /// browsed through its listings) or `images` (docker).
    pub storage: &'static str,
    /// The settings of its format's own (apt's `distribution`), for the
    /// connect snippets.
    pub options: std::collections::BTreeMap<String, String>,
}

/// Query parameters for `GET /browse/repos`.
#[derive(Debug, Deserialize)]
pub struct ReposQuery {
    /// Only repositories of this format (`nuget`, `docker`, another
    /// format's id).
    #[serde(default)]
    pub format: Option<String>,
}

/// `GET /browse/repos` — the repositories the caller may read, sorted by name,
/// optionally only those of one `format`.
///
/// This is the root of the SPA's folder view: repositories are the top-level
/// folders, their packages the entries inside.
pub async fn list_repos(
    State(state): State<AppState>,
    Query(query): Query<ReposQuery>,
    req: axum::extract::Request,
) -> Response {
    let principal = principal_of(&req);
    if let Some(denied) = require_user(&principal) {
        return denied;
    }

    let repos = match repository_dao::list_repositories(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_error(e),
    };

    let admin = state.authz.is_global_admin(&principal).await;
    let mut readable: HashMap<i64, &str> = HashMap::new();
    for repo in &repos {
        if state.authz.can_read(&principal, repo).await {
            readable.insert(repo.id, repo.name.as_str());
        }
    }
    let mut members: HashMap<i64, Vec<String>> = HashMap::new();
    if repos.iter().any(|r| r.kind() == RepoKind::Group) {
        match repository_dao::all_group_members(&state.pool).await {
            Ok(memberships) => {
                for (group, member) in memberships {
                    if let Some(name) = readable.get(&member) {
                        members.entry(group).or_default().push(name.to_string());
                    }
                }
            }
            Err(e) => return db_error(e),
        }
    }

    let mut out = Vec::new();
    for repo in &repos {
        if query.format.as_ref().is_some_and(|f| *f != repo.format) {
            continue;
        }
        if readable.contains_key(&repo.id) {
            let images = state.formats.stores_images(&repo.format);
            let (registry, pull_prefix) = if images {
                let (registry, prefix) = crate::browse_images::pull_prefix(&state, repo);
                (Some(registry), Some(prefix))
            } else {
                (None, None)
            };
            out.push(BrowseRepo {
                id: repo.id,
                name: repo.name.clone(),
                kind: repo.kind.clone(),
                online: repo.online,
                format: repo.format.clone(),
                url: state
                    .formats
                    .spec(&repo.format)
                    .filter(|spec| spec.descriptor().storage != Storage::Images)
                    .map(|_| crate::formats::repository_url(&state, &repo.name)),
                registry,
                pull_prefix,
                upstream: repo.remote_url.clone().filter(|_| admin),
                members: (repo.kind() == RepoKind::Group)
                    .then(|| members.remove(&repo.id).unwrap_or_default()),
                storage: state.storage(&repo.format).as_str(),
                options: repo.format_options().into_iter().collect(),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Json(out).into_response()
}

/// Query parameters for `GET /browse/packages`.
#[derive(Debug, Deserialize)]
pub struct BrowseQuery {
    /// Free-text query (matches package id substrings). Empty matches all.
    #[serde(default)]
    pub q: String,
    /// Optional exact repository-name filter.
    #[serde(default)]
    pub repo: Option<String>,
    /// Include prerelease versions in the "latest version" computation.
    #[serde(default)]
    pub prerelease: bool,
    /// Pagination offset over the merged, sorted result set.
    #[serde(default)]
    pub skip: usize,
    /// Page size (clamped to `[1, MAX_TAKE]`; 0 ⇒ default).
    #[serde(default)]
    pub take: usize,
}

impl BrowseQuery {
    fn effective_take(&self) -> usize {
        match self.take {
            0 => DEFAULT_TAKE,
            n => n.min(MAX_TAKE),
        }
    }
}

/// One cross-repository search hit.
#[derive(Debug, Serialize)]
pub struct BrowseItem {
    /// Repository the package lives in.
    pub repo: String,
    /// Repository kind (`hosted` | `proxy` | `group`).
    pub repo_kind: String,
    /// Lowercased package id (the search/normalize key).
    pub id: String,
    /// Package id with its original casing.
    pub original_id: String,
    /// Highest-precedence visible version.
    pub latest_version: String,
    /// Whether the latest version is listed (always true for search hits, kept
    /// for forward-compatibility with unlisted-aware browse).
    pub listed: bool,
    /// The latest version's description, when its cached manifest has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// How many versions the search finds of it (without `prerelease`, the
    /// stable ones).
    pub versions: usize,
    /// How many versions are stored here: published to a hosted repository,
    /// or downloaded once through a proxy (whose other versions Forge knows
    /// from the upstream's listing).
    pub stored_versions: i64,
    /// When the last of them was stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_at: Option<DateTime<Utc>>,
    /// When a proxy's upstream last listed the package's versions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_at: Option<DateTime<Utc>>,
    /// Through a group, the member the row is from (which the caller may
    /// read): the first, by priority, that serves the package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The kind of `source`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<String>,
}

/// `GET /browse/packages` response.
#[derive(Debug, Serialize)]
pub struct BrowseResult {
    /// Total hits across all visible repositories (pre-paging).
    pub total: usize,
    /// The requested page.
    pub items: Vec<BrowseItem>,
    /// What could not be searched, by name: a group's members (those the
    /// caller may read), or, in a merged search, repositories. Its packages
    /// are missing from `items` and `total`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
    /// For the search of one proxy: when its upstream last answered for any
    /// package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_answered_at: Option<DateTime<Utc>>,
}

/// `GET /browse/packages` — cross-repository search.
///
/// Iterates every repository the principal may read (honoring
/// `anonymous_read`), runs
/// [`RepoReadOps::search`] on each, merges the hits,
/// then sorts + paginates the merged set. A `repo` filter restricts to a single
/// repository, which then pages in its backend. `total` is the sum of the
/// backends' `total_hits` (already filtered by the caller's package selector).
///
/// A merged page needs every repository's first `skip + take` hits, so the
/// merge is exact while that window stays within
/// [`SearchParams::MAX_TAKE`]; pass `repo` to page deeper.
///
/// A failure is never an empty list (#838): a search of one repository
/// answers its error, also when the caller may not read the repository or
/// there is none (as [`package_detail`] does), and a merged search or a
/// group's names in `failed` what it had to leave out.
pub async fn search_packages(
    State(state): State<AppState>,
    Query(query): Query<BrowseQuery>,
    req: axum::extract::Request,
) -> Response {
    let principal = principal_of(&req);
    if let Some(denied) = require_user(&principal) {
        return denied;
    }

    let repos = match repository_dao::list_repositories(&state.pool).await {
        Ok(r) => r,
        Err(e) => return db_error(e),
    };

    let mut readable: Vec<&Repository> = Vec::new();
    for repo in &repos {
        if let Some(filter) = &query.repo {
            if &repo.name != filter {
                continue;
            }
        }
        // Package search covers the package formats; images are listed by
        // /browse/images, files (raw) by their repository's listings.
        if state.storage(&repo.format) != Storage::Packages {
            continue;
        }
        if state.authz.can_read(&principal, repo).await {
            readable.push(repo);
        }
    }

    // An offline hosted or group repository serves nothing, here as on its
    // feed: a search of that repository alone answers 503, and a merged
    // search leaves it out. (Checked after authorization, so it reveals
    // nothing to a caller who may not read it.)
    if query.repo.is_some() && readable.iter().any(|r| offline_serves_nothing(r)) {
        return offline_response();
    }
    readable.retain(|r| !offline_serves_nothing(r));
    if query.repo.is_some() && readable.is_empty() {
        return no_such_repository(&state, &principal).await;
    }

    // A single repository pages in its backend, whose order (by lowered id)
    // is the browse order. A merge asks each repository for the window it
    // must fill (`skip + take`, always ≥ 1 because `effective_take()` is ≥ 1),
    // capped at the read ops' own MAX_TAKE so a single huge repo can't starve
    // it, then pages the merged set below.
    let merged = readable.len() > 1;
    let (skip, take) = if merged {
        let want = query.skip.saturating_add(query.effective_take());
        (0, want.min(SearchParams::MAX_TAKE))
    } else {
        (query.skip, query.effective_take())
    };

    let mut total = 0usize;
    // The proxy a search of one repository is of.
    let proxy = readable
        .first()
        .filter(|r| query.repo.is_some() && r.kind() == RepoKind::Proxy)
        .map(|r| r.id);
    // Each hit, with the id of the repository it comes from (a group's
    // member).
    let mut all: Vec<(i64, BrowseItem)> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    for repo in readable {
        // A merged search goes on without a repository that cannot be read
        // (a format that is not installed, say), and names it.
        let opened = match state.formats.for_repository(repo) {
            Ok(format) => state
                .read_ops_for(repo, principal.clone())
                .await
                .map(|ops| (format, ops)),
            Err(e) => Err(e),
        };
        let (format, ops) = match opened {
            Ok(opened) => opened,
            Err(e) if query.repo.is_some() => return read_err(e),
            Err(e) => {
                tracing::warn!(repo = %repo.name, error = %e, "browse: a repository could not be searched");
                failed.push(repo.name.clone());
                continue;
            }
        };
        let params = SearchParams {
            q: query.q.clone(),
            skip,
            take,
            // A format without prereleases (apt) shows every version.
            prerelease: query.prerelease || !format.has_prereleases(),
            // The web UI shows every version; only legacy NuGet clients
            // need SemVer 2.0.0 hidden.
            include_semver2: true,
            // Browse lists what Forge holds, not a proxy upstream's catalog.
            include_upstream: false,
        };
        match ops.search(&repo.name, &params).await {
            Ok(result) => {
                total = total.saturating_add(result.total_hits);
                for member in result.failed_members {
                    if !failed.contains(&member) {
                        failed.push(member);
                    }
                }
                for hit in result.hits {
                    let source = hit
                        .member
                        .and_then(|member| repos.iter().find(|r| r.id == member));
                    let description = description_of(
                        format.as_ref(),
                        hit.manifest_summary.as_ref(),
                        hit.nuspec_bytes.as_deref(),
                    );
                    all.push((
                        source.map_or(repo.id, |r| r.id),
                        BrowseItem {
                            repo: repo.name.clone(),
                            repo_kind: repo.kind.clone(),
                            id: format.lower_id(&hit.original_id),
                            original_id: hit.original_id,
                            latest_version: hit.latest_version,
                            listed: true,
                            description,
                            versions: hit.versions.len(),
                            stored_versions: 0,
                            stored_at: None,
                            cached_at: None,
                            source: source.map(|r| r.name.clone()),
                            source_kind: source.map(|r| r.kind.clone()),
                        },
                    ));
                }
            }
            Err(e) if query.repo.is_some() => return read_err(e),
            Err(e) => {
                tracing::warn!(repo = %repo.name, error = %e, "browse: a repository could not be searched");
                failed.push(repo.name.clone());
            }
        }
    }

    // Stable global ordering: by id, then repo.
    all.sort_by(|(_, a), (_, b)| a.id.cmp(&b.id).then_with(|| a.repo.cmp(&b.repo)));
    let page: Vec<(i64, BrowseItem)> = if merged {
        all.into_iter()
            .skip(query.skip)
            .take(query.effective_take())
            .collect()
    } else {
        all
    };
    let items = with_facts(&state, page).await;
    let upstream_answered_at = match proxy {
        Some(proxy) => proxy_dao::last_listed_at(&state.pool, proxy)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "browse: when the upstream last answered could not be read");
                None
            }),
        None => None,
    };
    Json(BrowseResult {
        total,
        items,
        failed,
        upstream_answered_at,
    })
    .into_response()
}

/// The page's items with what the repository each comes from holds of its
/// package. Best effort: a failure to read it leaves the rows without.
async fn with_facts(state: &AppState, page: Vec<(i64, BrowseItem)>) -> Vec<BrowseItem> {
    let (ids, mut items): (Vec<i64>, Vec<BrowseItem>) = page.into_iter().unzip();
    let names: Vec<String> = items.iter().map(|item| item.id.clone()).collect();
    match component_dao::package_facts(&state.pool, &ids, &names).await {
        Ok(facts) => {
            for (item, facts) in items.iter_mut().zip(facts) {
                item.stored_versions = facts.stored_versions;
                item.stored_at = facts.stored_at;
                item.cached_at = facts.listed_at;
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "browse: what is stored of the listed packages could not be read");
        }
    }
    items
}

/// The description in a version's stored manifest summary, or in the one
/// `format` makes of its `manifest`.
fn description_of(
    format: &dyn Format,
    summary: Option<&serde_json::Value>,
    manifest: Option<&[u8]>,
) -> Option<String> {
    let made = match (summary, manifest) {
        (None, Some(manifest)) => format.manifest_summary(manifest),
        _ => None,
    };
    let summary = summary.or(made.as_ref())?;
    // npm's is at the top, NuGet's among the `.nuspec`'s metadata.
    let description = summary
        .get("description")
        .and_then(serde_json::Value::as_str)
        .or_else(|| summary.pointer("/metadata/description")?.as_str())
        .filter(|d| !d.trim().is_empty())
        .map(str::to_string);
    description
}

/// Query parameters for `GET /browse/cached-files`.
#[derive(Debug, Deserialize)]
pub struct CachedFilesQuery {
    pub repo: String,
    /// Only files whose path contains this, in any case.
    #[serde(default)]
    pub q: String,
    /// Only files whose path ends in this (`.deb`).
    #[serde(default)]
    pub suffix: String,
    #[serde(default)]
    pub skip: usize,
    #[serde(default)]
    pub take: usize,
}

/// One file of `GET /browse/cached-files`.
#[derive(Debug, Serialize)]
pub struct CachedFile {
    pub path: String,
    pub size: i64,
    /// When Forge first fetched it from the upstream.
    pub cached_at: DateTime<Utc>,
    pub last_downloaded_at: Option<DateTime<Utc>>,
}

/// `GET /browse/cached-files` response.
#[derive(Debug, Serialize)]
pub struct CachedFiles {
    pub total: i64,
    pub items: Vec<CachedFile>,
    /// The caller may read only some of the repository's packages. Which
    /// package a file belongs to is its format's to say, so none is listed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub restricted: bool,
}

/// `GET /browse/cached-files?repo=…` — the upstream files a proxy of a
/// package format keeps as they are (apt's). They are no packages to the
/// package search, which finds none in such a proxy.
pub async fn cached_files(
    State(state): State<AppState>,
    Query(query): Query<CachedFilesQuery>,
    req: axum::extract::Request,
) -> Response {
    let principal = principal_of(&req);
    if let Some(denied) = require_user(&principal) {
        return denied;
    }
    let repo = match repository_dao::find_repository_by_name(&state.pool, &query.repo).await {
        Ok(Some(r))
            if state.storage(&r.format) == Storage::Packages
                && state.authz.can_read(&principal, &r).await =>
        {
            r
        }
        Ok(_) => return no_such_repository(&state, &principal).await,
        Err(e) => return db_error(e),
    };
    if repo.kind() != RepoKind::Proxy {
        return (StatusCode::BAD_REQUEST, "only a proxy caches files").into_response();
    }
    if !matches!(
        state.authz.package_filter(&principal, &repo).await,
        PackageFilter::AllowAll
    ) {
        return Json(CachedFiles {
            total: 0,
            items: Vec::new(),
            restricted: true,
        })
        .into_response();
    }
    let take = match query.take {
        0 => DEFAULT_TAKE,
        n => n.min(MAX_TAKE),
    };
    match raw_dao::search_files(
        &state.pool,
        repo.id,
        &query.q,
        &query.suffix,
        i64::try_from(query.skip).unwrap_or(i64::MAX),
        take as i64,
    )
    .await
    {
        Ok((total, files)) => Json(CachedFiles {
            total,
            items: files
                .into_iter()
                .map(|file| CachedFile {
                    path: file.path,
                    size: file.size,
                    cached_at: file.created_at,
                    last_downloaded_at: file.last_downloaded_at,
                })
                .collect(),
            restricted: false,
        })
        .into_response(),
        Err(e) => db_error(e),
    }
}

/// Delay status of a proxy version on the detail view.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DelayStatus {
    /// Past the package-delay window (or not a proxy): downloadable.
    Available,
    /// Discovered upstream but still inside the package-delay window.
    DelayedUntil,
}

/// One version on the package-detail view.
#[derive(Debug, Serialize)]
pub struct DetailVersion {
    /// Normalized version.
    pub version: String,
    /// Version as originally published.
    pub version_original: String,
    /// Whether the version is listed.
    pub listed: bool,
    /// `.nupkg` byte size, if a stored asset is known (None for not-yet-cached
    /// proxy versions). Through a group, of the member serving the version,
    /// as `published_at` and the delay are.
    pub size: Option<i64>,
    /// When the version was stored here (`component.created_at`), if it is:
    /// the push time on a hosted repository, and on a proxy the time Forge
    /// first downloaded it from the upstream (`None` until then), which the
    /// web UI labels "Cached" rather than "Published".
    pub published_at: Option<DateTime<Utc>>,
    /// Proxy package-delay status (`null` for a version served from a hosted
    /// repository).
    pub delay_status: Option<DelayStatus>,
    /// When a delayed proxy version becomes available (`first_seen_at + delay`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delayed_until: Option<DateTime<Utc>>,
    /// When an administrator released this proxy version from the package
    /// delay early, if one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_released_at: Option<DateTime<Utc>>,
    /// Retention status — reserved; always `null`.
    pub retention_status: Option<String>,
    /// Through a group, the member the version is served from, or whose
    /// upstream has it. The caller may read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// One dependency within a dependency group.
#[derive(Debug, Serialize)]
pub struct DetailDependency {
    pub id: String,
    pub range: Option<String>,
}

/// A dependency group (per target framework) for one version.
#[derive(Debug, Serialize)]
pub struct DetailDependencyGroup {
    pub target_framework: Option<String>,
    pub dependencies: Vec<DetailDependency>,
}

/// `GET /browse/packages/{repo}/{id}` response.
#[derive(Debug, Serialize)]
pub struct PackageDetail {
    pub repo: String,
    pub repo_kind: String,
    pub id: String,
    pub original_id: String,
    /// Ascending, the versions still inside the package delay among them.
    pub versions: Vec<DetailVersion>,
    /// Dependency groups keyed by normalized version string. A version
    /// without dependencies has an empty list; one whose metadata Forge does
    /// not hold (a proxy's that was only listed by the upstream) is absent.
    pub dependency_groups_by_version:
        std::collections::BTreeMap<String, Vec<DetailDependencyGroup>>,
    /// The package's tags (npm's dist-tags), tag → version.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tags: std::collections::BTreeMap<String, String>,
    /// The message of each deprecated version.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub deprecated: std::collections::BTreeMap<String, String>,
    /// The latest version's description, when its manifest has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The latest version's README, when its format reads one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readme: Option<String>,
    /// A proxy's package delay of this package: how long its new versions
    /// are held back, and whether an override (`source`: a content selector
    /// or a pattern) or the repository's default decides it. Absent for
    /// other kinds, and for proxies of formats without a package delay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_delay: Option<AppliedDelay>,
    /// When the upstream last listed the package's versions, for a proxy;
    /// for a group, the oldest such time among the proxies serving it. What
    /// the page shows is what Forge held then (and what clients fetched
    /// since). Absent for a hosted repository, and when no time was
    /// recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_at: Option<DateTime<Utc>>,
    /// Whether a refresh from the upstream is under way off a request, until
    /// it has stored all it fetches: a look again once it is gone shows what
    /// it found.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub refreshing: bool,
    /// The proxies (this one, or a group's that serve the package) whose
    /// upstream failed to answer for the package within the last minute, by
    /// name: what is shown of them is what Forge had cached before. A refresh
    /// that found the upstream unreachable says so here, not with an error.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstream_failed: Vec<String>,
}

/// The answer for a repository there is none of, or that holds something else
/// than packages: that of one the caller may not read (no name enumeration),
/// except to a global admin.
async fn no_such_repository(state: &AppState, principal: &Principal) -> Response {
    if state.authz.is_global_admin(principal).await {
        (StatusCode::NOT_FOUND, "repository not found").into_response()
    } else {
        (StatusCode::FORBIDDEN, "forbidden").into_response()
    }
}

/// The package a detail or refresh request names, once the caller may read
/// it: its repository, format and lowered id; else the response to send.
async fn package_target(
    state: &AppState,
    principal: &Principal,
    repo_name: &str,
    id: &str,
) -> Result<(Repository, Arc<dyn Format>, String), Response> {
    if let Some(denied) = require_user(principal) {
        return Err(denied);
    }

    let repo = match repository_dao::find_repository_by_name(&state.pool, repo_name).await {
        // An images (Docker) repository holds images (`/browse/images`) and
        // a files (raw) one files (its listings), not packages.
        Ok(Some(r)) if state.storage(&r.format) == Storage::Packages => r,
        Ok(_) => return Err(no_such_repository(state, principal).await),
        Err(e) => return Err(db_error(e)),
    };

    // Per-repo read authz; the caller is a signed-in user at this point, so a
    // denial is 403 (401 for anonymous callers was already returned above).
    if !state.authz.can_read(principal, &repo).await {
        return Err((StatusCode::FORBIDDEN, "forbidden").into_response());
    }
    // An offline hosted or group repository serves nothing, as on its feed.
    if offline_serves_nothing(&repo) {
        return Err(offline_response());
    }

    let format = state.formats.for_repository(&repo).map_err(read_err)?;
    let lower = format.lower_id(id);
    if !state
        .authz
        .package_filter(principal, &repo)
        .await
        .allows(&lower)
    {
        return Err((StatusCode::NOT_FOUND, "package not found").into_response());
    }
    Ok((repo, format, lower))
}

/// `GET /browse/packages/{repo}/{id}` — package detail, from what Forge holds
/// (#836).
///
/// A proxy, and a group's proxy members, are read
/// [cached only](ProxyRepo::cached_only): the request
/// asks no upstream, whatever the age of what is cached, and a package the
/// proxy holds nothing of is not found (and not discovered by looking). The
/// detail says when the upstream last listed the package (`cached_at`). Once
/// that is past the proxy's metadata TTL, or older than its last edit or
/// cache invalidation, the page starts a refresh off the request
/// ([`BackgroundRefreshes`]), and says so (`refreshing`) until that refresh
/// has ended: the next look then shows all the upstream answered.
pub async fn package_detail(
    State(state): State<AppState>,
    Path((repo_name, id)): Path<(String, String)>,
    req: axum::extract::Request,
) -> Response {
    let principal = principal_of(&req);
    let (repo, format, lower) = match package_target(&state, &principal, &repo_name, &id).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    let group = group_resolver(&state, &repo, &format, &principal);
    let listing = listing_of(&state, &repo, group.as_deref(), &format, &lower).await;
    let age = listing.age();
    let refreshing =
        state
            .browse_refreshes
            .start(&state, listing.due, &listing.holding, &principal, &lower);
    cached_detail(
        &state,
        &repo,
        &format,
        principal,
        &id,
        &lower,
        group.as_ref(),
        age,
        refreshing,
    )
    .await
}

/// `POST /browse/packages/{repo}/{id}/refresh` — **Refresh from upstream**:
/// ask the upstream for the package now, as a client's request does
/// ([`refresh_from_upstream`]), then answer its detail as
/// [`package_detail`] does. Every reader of the repository may: it costs
/// the upstream what a client's install does, and what is still within the
/// metadata TTL is not asked again. A package the proxy held nothing of is
/// discovered this way, when the upstream has it.
pub async fn refresh_package(
    State(state): State<AppState>,
    Path((repo_name, id)): Path<(String, String)>,
    req: axum::extract::Request,
) -> Response {
    let principal = principal_of(&req);
    let (repo, format, lower) = match package_target(&state, &principal, &repo_name, &id).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    if let Err(e) = refresh_from_upstream(&state, &repo, &format, principal.clone(), &lower).await {
        return read_err(e);
    }
    let group = group_resolver(&state, &repo, &format, &principal);
    let listing = listing_of(&state, &repo, group.as_deref(), &format, &lower).await;
    cached_detail(
        &state,
        &repo,
        &format,
        principal,
        &id,
        &lower,
        group.as_ref(),
        listing.age(),
        false,
    )
    .await
}

/// The detail of package `lower` (`id` as requested) of `repo`, read from
/// what Forge holds ([`AppState::cached_read_ops_for`]).
#[allow(clippy::too_many_arguments)]
async fn cached_detail(
    state: &AppState,
    repo: &Repository,
    format: &Arc<dyn Format>,
    principal: Principal,
    id: &str,
    lower: &str,
    group: Option<&Arc<GroupRepo>>,
    ListingAge {
        proxies,
        cached_at,
        upstream_failed,
    }: ListingAge,
    refreshing: bool,
) -> Response {
    // A group is read through the request's one resolver of it, which has
    // its graph already. (`package_target` checked the group's selector.)
    let ops: Arc<dyn RepoReadOps> = match group {
        Some(group) => group.clone(),
        None => match state.cached_read_ops_for(repo, principal).await {
            Ok(o) => o,
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
        },
    };

    // Visible versions (delay-gated + group-resolved by the read ops), and,
    // through a group, the member each is served from.
    let (versions, served_by) = match group {
        Some(group) => match group.versions_by_member(&repo.name, lower).await {
            Ok(members) => (group.merge_versions(&members), served_by(&members)),
            Err(e) => return read_err(e),
        },
        None => match ops.list_versions(&repo.name, lower).await {
            Ok(v) => (v, HashMap::new()),
            Err(e) => return read_err(e),
        },
    };
    let holder = |version: &str| served_by.get(version).unwrap_or(repo);

    // For a proxy, and a group's serving proxies, also gather versions
    // discovered upstream that are still inside the package-delay window. These are intentionally absent from
    // `list_versions` (which only returns downloadable versions); we surface them
    // so the UI can render a delay badge for content that exists but is not yet
    // downloadable. A package whose *only* versions are delayed is still a real
    // package, so we must not 404 it just because `versions` is empty.
    let (mut gates, delayed) = match delays_of(state, &proxies, group.is_some(), lower).await {
        Ok(delays) => delays,
        Err(e) => return db_error(e),
    };
    let visible: HashSet<&str> = versions.iter().map(|v| v.version.as_str()).collect();
    let delayed = earliest_delayed(format.as_ref(), delayed, &visible);

    if versions.is_empty() && delayed.is_empty() {
        return (StatusCode::NOT_FOUND, "package not found").into_response();
    }

    // Registration entries carry the stored manifest summary (or, for older
    // versions, the `.nuspec` bytes) for deps.
    let registration = match ops.registration(&repo.name, lower).await {
        Ok(r) => r,
        Err(e) => return read_err(e),
    };

    // Original-cased id from a visible version when there is one; for a
    // delayed-only proxy package we have no cached casing yet, so fall back to
    // the requested id.
    let original_id = versions
        .first()
        .map(|v| v.original_id.clone())
        .unwrap_or_else(|| id.to_string());

    let mut dependency_groups_by_version = std::collections::BTreeMap::new();
    let mut deprecated = std::collections::BTreeMap::new();
    for entry in &registration {
        // Deprecated here, or (a proxy's) upstream.
        let upstream_deprecation = entry
            .manifest_summary
            .as_ref()
            .and_then(|s| s.get("deprecated"))
            .and_then(serde_json::Value::as_str)
            .filter(|m| !m.is_empty());
        if let Some(message) = entry.deprecation.as_deref().or(upstream_deprecation) {
            deprecated.insert(entry.version.clone(), message.to_string());
        }
        // Nothing is known of the version but that the upstream lists it:
        // left out, not shown as one without dependencies.
        if entry.manifest_summary.is_none() && entry.nuspec_bytes.is_none() {
            continue;
        }
        let groups = forge_format_nuget::nuspec::summary_of(
            entry.manifest_summary.as_ref(),
            entry.nuspec_bytes.as_deref(),
        )
        .dependency_groups;
        let mapped: Vec<DetailDependencyGroup> = groups
            .into_iter()
            .map(|g| DetailDependencyGroup {
                target_framework: g.target_framework,
                dependencies: g
                    .dependencies
                    .into_iter()
                    .map(|d| DetailDependency {
                        id: d.id,
                        range: d.range,
                    })
                    .collect(),
            })
            .collect();
        dependency_groups_by_version.insert(entry.version.clone(), mapped);
    }

    // Per-version size / published_at from the component rows of the
    // repository that serves the version, when present (one query for every
    // version of a repository, not two per version).
    let holders: BTreeSet<i64> = versions.iter().map(|v| holder(&v.version).id).collect();
    let mut local: HashMap<(i64, String), (DateTime<Utc>, Option<i64>)> = HashMap::new();
    for id in holders {
        match component_dao::version_sizes(&state.pool, id, lower, format.package_asset_path())
            .await
        {
            Ok(rows) => local.extend(
                rows.into_iter()
                    .map(|(version, created_at, size)| ((id, version), (created_at, size))),
            ),
            Err(e) => tracing::warn!(error = %e, "browse: version sizes lookup failed"),
        }
    }
    let mut detail_versions = Vec::with_capacity(versions.len() + delayed.len());
    for v in &versions {
        let holder = holder(&v.version);
        let (size, published_at) = match local.get(&(holder.id, v.version.clone())) {
            Some((created_at, size)) => (*size, Some(*created_at)),
            None => (None, None),
        };

        // A version returned by `list_versions` on a proxy has already cleared
        // the delay window (the ops gate it), so it is `Available`. We still
        // report `delay_status` for proxies, a group's too, so the UI can
        // render the badge distinctly from hosted.
        let delay_status = (holder.kind() == RepoKind::Proxy).then_some(DelayStatus::Available);

        detail_versions.push(DetailVersion {
            version: v.version.clone(),
            version_original: v.version_original.clone(),
            listed: v.listed,
            size,
            published_at,
            delay_status,
            delayed_until: None,
            delay_released_at: gates
                .get(&holder.id)
                .and_then(|g| g.released.get(&v.version).copied()),
            retention_status: None,
            source: group.map(|_| holder.name.clone()),
        });
    }

    // Append the still-delayed proxy versions gathered above (with their ETA) so
    // the UI can render a delay badge alongside any downloadable versions.
    detail_versions.extend(delayed);
    detail_versions.sort_by(|a, b| format.compare_versions(&a.version, &b.version));

    let tags = ops.tags(&repo.name, lower).await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "browse: tags lookup failed");
        Default::default()
    });
    let latest = latest_entry(format.as_ref(), &tags, &registration);
    let description = latest.and_then(|entry| {
        description_of(
            format.as_ref(),
            entry.manifest_summary.as_ref(),
            entry.nuspec_bytes.as_deref(),
        )
    });
    // The manifest is read for its README alone, so only for a format that
    // has one (#537): a read of it is a blob read, and on a proxy the
    // upstream's listing again.
    let readme = match latest.filter(|_| format.has_readme()) {
        Some(entry) => match ops.resolve_nuspec(&repo.name, lower, &entry.version).await {
            Ok(Some(manifest)) => {
                let format = format.clone();
                tokio::task::spawn_blocking(move || format.readme(&manifest))
                    .await
                    .ok()
                    .flatten()
            }
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(error = %e, "browse: README lookup failed");
                None
            }
        },
        None => None,
    };

    Json(PackageDetail {
        repo: repo.name.clone(),
        repo_kind: repo.kind.clone(),
        id: lower.to_string(),
        original_id,
        versions: detail_versions,
        dependency_groups_by_version,
        tags,
        deprecated,
        description,
        readme,
        package_delay: gates
            .remove(&repo.id)
            .filter(|_| {
                crate::admin::repositories::without_package_delay(state, &repo.format).is_none()
            })
            .map(|g| g.applied),
        cached_at,
        refreshing,
        upstream_failed,
    })
    .into_response()
}

/// The resolver a request reads group `repo` through, for `principal` and
/// from what Forge holds: one for all its reads, which share its graph.
/// `None` for a repository of another kind.
fn group_resolver(
    state: &AppState,
    repo: &Repository,
    format: &Arc<dyn Format>,
    principal: &Principal,
) -> Option<Arc<GroupRepo>> {
    (repo.kind() == RepoKind::Group).then(|| {
        Arc::new(
            state
                .group_repo(principal.clone(), true)
                .with_format(format.clone()),
        )
    })
}

/// The member each version is served from through a group: the first, by
/// priority, that lists it.
fn served_by(members: &[MemberVersions]) -> HashMap<String, Repository> {
    let mut served_by = HashMap::new();
    for member in members {
        for entry in &member.versions {
            served_by
                .entry(entry.version.clone())
                .or_insert_with(|| member.repo.clone());
        }
    }
    served_by
}

/// The package delay of `lower` on each of `proxies`, by its id, and the
/// versions of it they still hold back (a version once per proxy).
async fn delays_of(
    state: &AppState,
    proxies: &[Repository],
    through_group: bool,
    lower: &str,
) -> Result<(HashMap<i64, PackageGate>, Vec<DetailVersion>), sqlx::Error> {
    let mut gates = HashMap::with_capacity(proxies.len());
    let mut delayed = Vec::new();
    for proxy in proxies {
        let gate = package_gate(state, proxy, lower).await?;
        let held_back = delayed_proxy_versions(state, proxy, lower, &gate).await?;
        delayed.extend(held_back.into_iter().map(|version| DetailVersion {
            source: through_group.then(|| proxy.name.clone()),
            ..version
        }));
        gates.insert(proxy.id, gate);
    }
    Ok((gates, delayed))
}

/// Of the versions proxies hold back (`delayed`), those the page does not
/// have as `visible` from another member already, each once: as the proxy
/// that serves it first has it. In the order of the versions.
fn earliest_delayed(
    format: &dyn Format,
    delayed: Vec<DetailVersion>,
    visible: &HashSet<&str>,
) -> Vec<DetailVersion> {
    let mut earliest: HashMap<String, DetailVersion> = HashMap::new();
    for version in delayed {
        if visible.contains(version.version.as_str()) {
            continue;
        }
        match earliest.entry(version.version.clone()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(version);
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if version.delayed_until < entry.get().delayed_until {
                    entry.insert(version);
                }
            }
        }
    }
    let mut delayed: Vec<DetailVersion> = earliest.into_values().collect();
    delayed.sort_by(|a, b| format.compare_versions(&a.version, &b.version));
    delayed
}

/// The latest of a package's `registration` entries: the one its `latest`
/// tag names, else the highest version.
fn latest_entry<'a>(
    format: &dyn Format,
    tags: &std::collections::BTreeMap<String, String>,
    registration: &'a [RegistrationEntry],
) -> Option<&'a RegistrationEntry> {
    tags.get("latest")
        .and_then(|l| registration.iter().find(|e| &e.version == l))
        .or_else(|| {
            registration
                .iter()
                .max_by(|a, b| format.compare_versions(&a.version, &b.version))
        })
}

/// Ask `repo`'s upstream (a group's: its serving members') for package
/// `lower`, through the read path a client's request takes, and keep what it
/// answers for the package page: the version listing, the versions'
/// metadata, the tags and, for a format that reads a README from it
/// ([`Format::has_readme`], npm), the latest version's manifest. What
/// is still within the metadata TTL is served from the cache, not asked
/// again, as for a client. Only the listing's failure is one: the rest is
/// best effort, as on the page.
async fn refresh_from_upstream(
    state: &AppState,
    repo: &Repository,
    format: &Arc<dyn Format>,
    principal: Principal,
    lower: &str,
) -> Result<(), forge_core::repo::RepoError> {
    let ops = state.read_ops_for(repo, principal).await?;
    ops.list_versions(&repo.name, lower).await?;
    let registration = ops
        .registration(&repo.name, lower)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(repo = %repo.name, id = %lower, error = %e, "browse: refreshing the registration failed");
            Vec::new()
        });
    let tags = ops.tags(&repo.name, lower).await.unwrap_or_else(|e| {
        tracing::warn!(repo = %repo.name, id = %lower, error = %e, "browse: refreshing the tags failed");
        Default::default()
    });
    // The page reads the manifest for its README alone: a format without
    // one (NuGet) asks its upstream for none, which could come to downloading
    // the package (#537).
    let latest =
        latest_entry(format.as_ref(), &tags, &registration).filter(|_| format.has_readme());
    if let Some(latest) = latest {
        if let Err(e) = ops.resolve_nuspec(&repo.name, lower, &latest.version).await {
            tracing::warn!(repo = %repo.name, id = %lower, error = %e, "browse: refreshing the latest manifest failed");
        }
    }
    Ok(())
}

/// How old what a proxy, or a group's serving proxies, hold of a package is
/// ([`listing_of`]).
#[derive(Default)]
struct Listing {
    /// When the upstream last listed the package's versions; for a group,
    /// the oldest such time among its serving proxies that hold the package.
    /// `None` when none of them recorded one.
    cached_at: Option<DateTime<Utc>>,
    /// The proxies the package is read from: this one, or a group's serving
    /// it to the caller, highest priority first.
    proxies: Vec<Repository>,
    /// The online proxies holding the package whose listing is due for a
    /// refresh: never recorded, past the proxy's metadata TTL, or older than
    /// its last edit or cache invalidation (`updated_at`).
    due: Vec<Repository>,
    /// The ids of the proxies holding the package, due or not: a refresh
    /// under way on one of them is one of the page's, also once it stored
    /// the listing and the proxy is no longer due.
    holding: Vec<i64>,
    /// The names of those `due` whose upstream failed to list the package
    /// within the last minute ([`ProxyRepo::listing_failed`]).
    failed: Vec<String>,
}

impl Listing {
    fn age(&self) -> ListingAge {
        ListingAge {
            proxies: self.proxies.clone(),
            cached_at: self.cached_at,
            upstream_failed: self.failed.clone(),
        }
    }
}

/// What a package page says of its [`Listing`].
struct ListingAge {
    proxies: Vec<Repository>,
    cached_at: Option<DateTime<Utc>>,
    upstream_failed: Vec<String>,
}

/// The [`Listing`] of package `lower` of `repo`: a proxy's own, a group's
/// over the proxies serving the package to the caller (`group`, the
/// request's resolver of it), nothing for a hosted
/// repository. A proxy that holds nothing of the package counts for neither:
/// looking at a page discovers nothing. Best effort: a failure to tell
/// leaves the page without an age, and refreshes nothing.
async fn listing_of(
    state: &AppState,
    repo: &Repository,
    group: Option<&GroupRepo>,
    format: &Arc<dyn Format>,
    lower: &str,
) -> Listing {
    let proxies: Vec<Repository> = match repo.kind() {
        RepoKind::Hosted => return Listing::default(),
        RepoKind::Proxy => vec![repo.clone()],
        RepoKind::Group => {
            let Some(group) = group else {
                return Listing::default();
            };
            match group.serving_leaves(&repo.name, lower).await {
                Ok(leaves) => leaves
                    .into_iter()
                    .filter(|leaf| leaf.kind() == RepoKind::Proxy)
                    .collect(),
                Err(e) => {
                    tracing::warn!(repo = %repo.name, id = %lower, error = %e, "browse: the group's serving members could not be resolved");
                    return Listing::default();
                }
            }
        }
    };
    if proxies.is_empty() {
        return Listing::default();
    }
    let ids: Vec<i64> = proxies.iter().map(|proxy| proxy.id).collect();
    let (states, now) = match tokio::try_join!(
        proxy_dao::listing_states(&state.pool, &ids, lower),
        forge_db::db_now(&state.pool),
    ) {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(repo = %repo.name, id = %lower, error = %e, "browse: when the upstream listed the package could not be read");
            return Listing {
                proxies,
                ..Listing::default()
            };
        }
    };
    let mut listing = Listing {
        proxies: proxies.clone(),
        ..Listing::default()
    };
    for (proxy, held) in proxies.into_iter().zip(states) {
        if !held.holds {
            continue;
        }
        listing.holding.push(proxy.id);
        if let Some(at) = held.listed_at {
            listing.cached_at = Some(listing.cached_at.map_or(at, |oldest| oldest.min(at)));
        }
        let due = held
            .listed_at
            .is_none_or(|at| at + ProxyRepo::metadata_ttl(&proxy) <= now || at < proxy.updated_at);
        if due && proxy.online {
            if state
                .proxy_repo(format.clone())
                .listing_failed(&proxy, lower)
                .await
            {
                listing.failed.push(proxy.name.clone());
            }
            listing.due.push(proxy);
        }
    }
    listing
}

/// At most this many package-page refreshes run off their requests at once
/// on an instance; a page that finds none free refreshes nothing.
const MAX_BACKGROUND_REFRESHES: usize = 4;
/// A proxy's package is refreshed off a page's request at most once within
/// this long, whatever the refresh found: a page left open, or an upstream
/// that keeps failing, costs one refresh a minute at most.
const BACKGROUND_REFRESH_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);
/// The refreshes remembered before those past their cooldown are let go.
const BACKGROUND_REFRESH_MEMORY: usize = 10_000;

/// The package pages' refreshes from the upstream off their requests
/// (#836), on one instance: one at a time per proxy and package, at most
/// [`MAX_BACKGROUND_REFRESHES`] at once, and none again within
/// [`BACKGROUND_REFRESH_COOLDOWN`] of the last one.
pub struct BackgroundRefreshes {
    /// Per (proxy id, package): `None` while its refresh runs, else when the
    /// last one ended.
    seen: std::sync::Mutex<HashMap<(i64, String), Option<std::time::Instant>>>,
    permits: Arc<tokio::sync::Semaphore>,
}

impl Default for BackgroundRefreshes {
    fn default() -> Self {
        BackgroundRefreshes {
            seen: Default::default(),
            permits: Arc::new(tokio::sync::Semaphore::new(MAX_BACKGROUND_REFRESHES)),
        }
    }
}

impl BackgroundRefreshes {
    /// Refresh package `lower` of each of the `due` proxies off the request
    /// ([`refresh_from_upstream`], for `principal`), unless its refresh is
    /// under way, one ended within the cooldown, or the instance runs as
    /// many as it may. Whether a refresh of the package is under way now on
    /// one of them or of the proxies `holding` it: a refresh stores the
    /// listing first, so a proxy is no longer due while its refresh still
    /// fetches the rest (the registration, the tags).
    pub fn start(
        self: &Arc<Self>,
        state: &AppState,
        due: Vec<Repository>,
        holding: &[i64],
        principal: &Principal,
        lower: &str,
    ) -> bool {
        let mut refreshing = {
            let seen = self.seen();
            holding
                .iter()
                .any(|&id| matches!(seen.get(&(id, lower.to_string())), Some(None)))
        };
        for proxy in due {
            let key = (proxy.id, lower.to_string());
            let permit = {
                let mut seen = self.seen();
                match seen.get(&key) {
                    Some(None) => {
                        refreshing = true;
                        continue;
                    }
                    Some(Some(ended)) if ended.elapsed() < BACKGROUND_REFRESH_COOLDOWN => continue,
                    _ => {}
                }
                let Ok(permit) = self.permits.clone().try_acquire_owned() else {
                    continue;
                };
                if seen.len() >= BACKGROUND_REFRESH_MEMORY {
                    seen.retain(|_, ended| {
                        ended.is_none_or(|ended| ended.elapsed() < BACKGROUND_REFRESH_COOLDOWN)
                    });
                }
                seen.insert(key.clone(), None);
                permit
            };
            refreshing = true;
            let ended = RefreshEnded {
                refreshes: self.clone(),
                key,
            };
            let (state, principal, lower) = (state.clone(), principal.clone(), lower.to_string());
            tokio::spawn(async move {
                let (_permit, _ended) = (permit, ended);
                let refreshed = match state.formats.for_repository(&proxy) {
                    Ok(format) => {
                        refresh_from_upstream(&state, &proxy, &format, principal, &lower).await
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = refreshed {
                    tracing::warn!(repo = %proxy.name, id = %lower, error = %e, "browse: refreshing the package from the upstream failed");
                }
            });
        }
        refreshing
    }

    fn seen(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<(i64, String), Option<std::time::Instant>>> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Marks a background refresh ended when its task does, however it ends.
struct RefreshEnded {
    refreshes: Arc<BackgroundRefreshes>,
    key: (i64, String),
}

impl Drop for RefreshEnded {
    fn drop(&mut self) {
        self.refreshes.seen().insert(
            std::mem::take(&mut self.key),
            Some(std::time::Instant::now()),
        );
    }
}

/// The package delay of proxy package `lower_id` and its versions released
/// early. A failure to resolve the delay is a database error.
async fn package_gate(
    state: &AppState,
    repo: &Repository,
    lower_id: &str,
) -> Result<PackageGate, sqlx::Error> {
    let delay = PackageDelay::load(&state.pool, repo).await?;
    PackageGate::load(&state.pool, repo.id, &delay, lower_id).await
}

/// Proxy versions still inside the package-delay window: discovered upstream but
/// not yet downloadable. Returned with `delay_status = delayed_until` and a
/// `delayed_until` ETA so the UI can render a delay badge.
async fn delayed_proxy_versions(
    state: &AppState,
    repo: &Repository,
    lower_id: &str,
    gate: &PackageGate,
) -> Result<Vec<DetailVersion>, sqlx::Error> {
    let rows = sqlx::query!(
        r#"
        SELECT version, listed, first_seen_at
        FROM proxy_cached_version
        WHERE repository_id = $1 AND name = $2 AND version <> '*' AND not_found = false
          AND confirmed AND NOT upstream_missing
        "#,
        repo.id,
        lower_id,
    )
    .fetch_all(&state.pool)
    .await?;

    // `first_seen_at` is on the database's clock.
    let now = forge_db::db_now(&state.pool).await?;
    // The package's own delay: an override may apply.
    let delay = gate.applied.duration();
    let mut out = Vec::new();
    for row in rows {
        let available_at = row.first_seen_at + delay;
        if available_at <= now || gate.released.contains_key(&row.version) {
            // Already available (past the delay, or released early) —
            // surfaced by `list_versions`, skip here.
            continue;
        }
        out.push(DetailVersion {
            version: row.version.clone(),
            version_original: row.version,
            listed: row.listed,
            size: None,
            published_at: Some(row.first_seen_at),
            delay_status: Some(DelayStatus::DelayedUntil),
            delayed_until: Some(available_at),
            delay_released_at: None,
            retention_status: None,
            source: None,
        });
    }
    Ok(out)
}

/// Map a [`forge_core::repo::RepoError`] from the read path to an HTTP response.
fn read_err(e: forge_core::repo::RepoError) -> Response {
    use forge_core::repo::RepoError;
    match e {
        RepoError::RepoNotFound(_) => {
            (StatusCode::NOT_FOUND, "repository not found").into_response()
        }
        RepoError::Busy(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable").into_response()
        }
        RepoError::Upstream(_) => {
            tracing::warn!(error = %e, "browse: proxy upstream unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "the upstream is unavailable, try again later",
            )
                .into_response()
        }
        RepoError::BadUpstream(_) => {
            tracing::warn!(error = %e, "browse: proxy upstream answered unusably");
            (
                StatusCode::BAD_GATEWAY,
                "the upstream refused this proxy (are its credentials right?) or served a package \
                 it does not take",
            )
                .into_response()
        }
        RepoError::FormatUnavailable(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "the repository's format is not installed on this server",
        )
            .into_response(),
        other => {
            tracing::error!(error = %other, "browse read error");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// Build the `/browse` router (mounted at the top level under the principal
/// middleware; every handler requires a signed-in user, then enforces per-repo
/// read authz).
pub fn browse_router() -> Router<AppState> {
    Router::new()
        .route("/browse/repos", get(list_repos))
        .route("/browse/packages", get(search_packages))
        .route("/browse/cached-files", get(cached_files))
        .route("/browse/packages/{repo}/{id}", get(package_detail))
        .route(
            "/browse/packages/{repo}/{id}/refresh",
            axum::routing::post(refresh_package),
        )
        .route("/browse/images", get(crate::browse_images::list_images))
        .route("/browse/chart", get(crate::browse_images::chart_detail))
        .route(
            "/browse/images/{repo}/{*image}",
            get(crate::browse_images::image_detail),
        )
        .route(
            "/browse/raw/{repo}/files",
            axum::routing::post(crate::files::web::browse_upload)
                .delete(crate::files::web::browse_delete),
        )
}
