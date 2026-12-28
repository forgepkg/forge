//! Admin group-membership management, including nested groups.
//!
//! Validation:
//! * The `{name}` repository must be a **group**.
//! * A member must exist. It **may** itself be a group (nested groups) —
//!   but the resulting group graph must stay an acyclic DAG of bounded depth.
//! * A member cannot be the group itself.
//! * Adding an edge that would create a **cycle** or exceed
//!   `groups.max_nesting_depth` is rejected with **409** (fail-closed; the check
//!   runs in the same transaction as the insert under a row lock, so concurrent
//!   edits cannot race a cycle into existence).
//! * `priority` is unique within a group; a duplicate → **409**.
//! * `owner` flags a member as owning the group's package ids (see
//!   `forge_core::repo::group`): once any member is flagged, only flagged
//!   members claim ids under `prefer_hosted` and serve `reserved_prefixes`.
//!   Set it when adding the member, or later with
//!   `PATCH /admin/repositories/{name}/members/{member}` `{"owner": bool}`.
//!   A proxy member cannot be an owner (**400**). An owner cannot be removed
//!   (**409**) until it is unflagged: removing a group's last owner would
//!   silently return the group to trusting every hosted member. The flag is
//!   set in the insert that adds the member, and the remove's owner check is
//!   part of its `DELETE`, so concurrent edits cannot slip between them.
//! * The group's `writable_member` cannot be removed either (**409**) until
//!   the group's settings name another or none: publishes through the group
//!   would silently stop.
//! * `packages` scopes the member to package ids (see
//!   `forge_core::repo::group::member_scope`): glob patterns, a content
//!   selector's syntax, such as `@fortawesome/*` or `Envisia.*`; the group
//!   then asks the member only about the ids one of them matches. Empty (the
//!   default) is every id. Set it when adding the member (in the same
//!   insert, so the group never asks it about other ids), or later with
//!   `PATCH … {"packages": [...]}`. A pattern without a wildcard must be a
//!   package id of the group's format, so `@fortawesome` (an npm scope, not
//!   a package) is refused (**400**). Groups of files (raw) have none
//!   (**400**).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use forge_core::authz::SelectorPatterns;
use forge_db::model::{RepoKind, Repository};
use forge_db::repository_dao::{self, AddMemberOutcome, RemoveMemberOutcome};
use serde::{Deserialize, Serialize};

use super::db_error;
use crate::state::AppState;

/// A group member view (member name, its priority, whether it owns the
/// group's package ids, and the package ids the group asks it about).
#[derive(Debug, Serialize)]
pub struct MemberView {
    pub name: String,
    pub kind: String,
    pub priority: i32,
    pub owner: bool,
    /// Glob patterns; empty: every id.
    pub packages: Vec<String>,
}

/// Add-member request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddMember {
    /// Member repository name.
    pub member: String,
    /// Priority within the group (higher wins ties; unique per group).
    pub priority: i32,
    /// Flag the member as an owner of the group's package ids (default
    /// `false`; see the module docs).
    #[serde(default)]
    pub owner: bool,
    /// The package id patterns the group asks the member about (default
    /// empty: every id; see the module docs).
    #[serde(default)]
    pub packages: Vec<String>,
}

/// Update-member request: each field present is changed, an absent one
/// kept.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMember {
    /// Whether the member owns the group's package ids.
    #[serde(default)]
    pub owner: Option<bool>,
    /// The package id patterns the group asks the member about; `[]`: every
    /// id.
    #[serde(default)]
    pub packages: Option<Vec<String>>,
}

/// Most package patterns one membership may carry.
const MAX_MEMBER_PACKAGES: usize = 100;

/// Longest accepted package pattern, in bytes.
const MAX_MEMBER_PACKAGE_LEN: usize = 200;

/// Validate and normalize a membership's package patterns for `group`: each
/// trimmed, 1-200 bytes, a glob that compiles (a content selector's syntax,
/// matched case-insensitively), deduplicated in the order given. A pattern
/// without a wildcard matches one id alone, so it must be a package id of
/// the group's format: an npm scope typed without `/*` would otherwise
/// match nothing. A group of files (raw) takes none.
fn normalize_packages(
    state: &AppState,
    group: &Repository,
    raw: &[String],
) -> Result<Vec<String>, Response> {
    let bad = |msg: String| (StatusCode::BAD_REQUEST, msg).into_response();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if state.formats.stores_files(&group.format) {
        return Err(bad(
            "groups of files (raw) have no package scopes: a path is served by the first member that has it"
                .into(),
        ));
    }
    if raw.len() > MAX_MEMBER_PACKAGES {
        return Err(bad(format!(
            "at most {MAX_MEMBER_PACKAGES} packages patterns are allowed"
        )));
    }
    let format = state.formats.get(&group.format);
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for pattern in raw {
        let pattern = pattern.trim();
        if pattern.is_empty() || pattern.len() > MAX_MEMBER_PACKAGE_LEN {
            return Err(bad(format!(
                "packages: {pattern:?} must be 1-{MAX_MEMBER_PACKAGE_LEN} bytes long"
            )));
        }
        let patterns = SelectorPatterns {
            includes: vec![pattern.to_string()],
            excludes: Vec::new(),
        };
        if let Err(e) = patterns.compile_check() {
            return Err(bad(format!(
                "packages: {pattern:?} is no valid pattern: {}",
                e.source
            )));
        }
        let literal = !pattern.contains(['*', '?', '[', ']', '{', '}', '\\']);
        if let (true, Some(format)) = (literal, format.as_deref()) {
            if let Err(e) = format.validate_id(pattern) {
                return Err(bad(format!(
                    "packages: {pattern:?} has no wildcard and is no package id, so it matches nothing ({e}); `@scope/*` or `Prefix.*` matches the ids under it"
                )));
            }
        }
        if !out.iter().any(|p| p == pattern) {
            out.push(pattern.to_string());
        }
    }
    Ok(out)
}

/// Refuse to flag a proxy as an owner: it would never own anything, and a
/// group whose only flagged member is a proxy would serve its reserved ids
/// from nowhere.
fn owner_kind_error(state: &AppState, member: &forge_db::model::Repository) -> Option<Response> {
    if state.formats.stores_files(&member.format) {
        // Owners guard package ids; a group of files (raw) serves a path
        // from its first member that has it.
        return Some(
            (
                StatusCode::BAD_REQUEST,
                "groups of files (raw) have no owner members: a path is served by the first member that has it",
            )
                .into_response(),
        );
    }
    (member.kind() == RepoKind::Proxy).then(|| {
        (
            StatusCode::BAD_REQUEST,
            "a proxy member cannot own package ids",
        )
            .into_response()
    })
}

/// Resolve the `{name}` path segment to a group repository, or an error
/// response (404 unknown / 400 not-a-group).
async fn group_or_err(
    state: &AppState,
    name: &str,
) -> Result<forge_db::model::Repository, Response> {
    match repository_dao::find_repository_by_name(&state.pool, name).await {
        Ok(Some(r)) if r.kind() == RepoKind::Group => Ok(r),
        Ok(Some(_)) => Err((StatusCode::BAD_REQUEST, "repository is not a group").into_response()),
        Ok(None) => Err((StatusCode::NOT_FOUND, "group not found").into_response()),
        Err(e) => Err(db_error(e)),
    }
}

/// `GET /admin/repositories/{name}/members`
pub async fn list(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    let group = match group_or_err(&state, &name).await {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    match repository_dao::group_memberships(&state.pool, group.id).await {
        Ok(members) => {
            let views: Vec<MemberView> = members
                .into_iter()
                .map(|membership| MemberView {
                    name: membership.repo.name,
                    kind: membership.repo.kind,
                    priority: membership.priority,
                    owner: membership.owner,
                    packages: membership.packages,
                })
                .collect();
            Json(views).into_response()
        }
        Err(e) => db_error(e),
    }
}

/// `POST /admin/repositories/{name}/members`
pub async fn add(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<AddMember>,
) -> Response {
    let group = match group_or_err(&state, &name).await {
        Ok(g) => g,
        Err(resp) => return resp,
    };

    let member = match repository_dao::find_repository_by_name(&state.pool, &body.member).await {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, "member repository not found").into_response(),
        Err(e) => return db_error(e),
    };

    if member.id == group.id {
        return (StatusCode::BAD_REQUEST, "a group cannot contain itself").into_response();
    }
    // A group serves one protocol: every member is of the group's format
    // (a repository's format never changes, so checking here suffices).
    if member.format != group.format {
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "member format {:?} differs from the group's format {:?}",
                member.format, group.format
            ),
        )
            .into_response();
    }
    if body.owner {
        if let Some(resp) = owner_kind_error(&state, &member) {
            return resp;
        }
    }
    let packages = match normalize_packages(&state, &group, &body.packages) {
        Ok(packages) => packages,
        Err(resp) => return resp,
    };
    // Nested groups are allowed; the checked insert runs the cycle + depth
    // guard in the same transaction.
    let max_depth = state.config.groups.max_nesting_depth;

    match repository_dao::add_group_member_checked(
        &state.pool,
        group.id,
        member.id,
        body.priority,
        body.owner,
        &packages,
        max_depth,
    )
    .await
    {
        Ok(AddMemberOutcome::Added) => StatusCode::CREATED.into_response(),
        Ok(AddMemberOutcome::WouldCycle) => (
            StatusCode::CONFLICT,
            "adding this member would create a cycle in the group graph",
        )
            .into_response(),
        Ok(AddMemberOutcome::TooDeep) => (
            StatusCode::CONFLICT,
            "adding this member would exceed the maximum group nesting depth",
        )
            .into_response(),
        Ok(AddMemberOutcome::Duplicate) => (
            StatusCode::CONFLICT,
            "duplicate member or priority in this group",
        )
            .into_response(),
        Err(e) => db_error(e),
    }
}

/// `PATCH /admin/repositories/{name}/members/{member}` — set `owner` and/or
/// `packages`.
pub async fn update(
    State(state): State<AppState>,
    Path((name, member_name)): Path<(String, String)>,
    Json(body): Json<UpdateMember>,
) -> Response {
    if body.owner.is_none() && body.packages.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            "nothing to change: give owner or packages",
        )
            .into_response();
    }
    let group = match group_or_err(&state, &name).await {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let member = match repository_dao::find_repository_by_name(&state.pool, &member_name).await {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, "member repository not found").into_response(),
        Err(e) => return db_error(e),
    };
    if body.owner == Some(true) {
        if let Some(resp) = owner_kind_error(&state, &member) {
            return resp;
        }
    }
    let packages = match body
        .packages
        .as_deref()
        .map(|packages| normalize_packages(&state, &group, packages))
        .transpose()
    {
        Ok(packages) => packages,
        Err(resp) => return resp,
    };
    match repository_dao::update_group_member(
        &state.pool,
        group.id,
        member.id,
        body.owner,
        packages.as_deref(),
    )
    .await
    {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "membership not found").into_response(),
        Err(e) => db_error(e),
    }
}

/// `DELETE /admin/repositories/{name}/members/{member}`
pub async fn remove(
    State(state): State<AppState>,
    Path((name, member_name)): Path<(String, String)>,
) -> Response {
    let group = match group_or_err(&state, &name).await {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let member = match repository_dao::find_repository_by_name(&state.pool, &member_name).await {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, "member repository not found").into_response(),
        Err(e) => return db_error(e),
    };

    match repository_dao::remove_group_member(&state.pool, group.id, member.id).await {
        Ok(RemoveMemberOutcome::Removed) => StatusCode::NO_CONTENT.into_response(),
        Ok(RemoveMemberOutcome::NotFound) => {
            (StatusCode::NOT_FOUND, "membership not found").into_response()
        }
        Ok(RemoveMemberOutcome::Owner) => (
            StatusCode::CONFLICT,
            "this member owns the group's package ids; unflag it as owner before removing it",
        )
            .into_response(),
        Ok(RemoveMemberOutcome::Writable) => (
            StatusCode::CONFLICT,
            "this member is the group's writable member; name another writable_member or clear it before removing it",
        )
            .into_response(),
        Err(e) => db_error(e),
    }
}
