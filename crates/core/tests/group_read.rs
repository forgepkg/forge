//! Integration tests for identity-aware group resolution.
//!
//! Seeds two hosted **member** repositories plus a **group** that federates
//! them, then drives [`forge_core::repo::group::GroupRepo`] through the
//! [`RepoReadOps`] trait. Members are built with real [`HostedRepo`] instances
//! (over the shared Postgres) via an in-memory [`MemberOpsFactory`], with a stub
//! [`BlobFetch`] so no S3 is needed.
//!
//! Coverage:
//! * two members share an overlapping version → the **highest-priority** member
//!   serves the `.nupkg`;
//! * `list_versions` returns the **union** of both members' versions;
//! * a **mixed-anonymity** group filters by principal: anonymous sees only
//!   `anonymous_read` members, authenticated sees all.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use forge_cache::Cache;
use forge_core::auth::authz::Authz;
use forge_core::auth::principal::Principal;
use forge_core::repo::group::{GroupRepo, MemberOpsFactory};
use forge_core::repo::hosted::{BlobFetch, HostedRepo};
use forge_core::repo::{
    NupkgLocation, RepoError, RepoReadOps, SearchParams, NUPKG_ASSET_PATH, NUSPEC_ASSET_PATH,
};
use forge_db::asset_dao::{self, NewAsset};
use forge_db::authz_dao::{self, WRITER_ROLE};
use forge_db::blob_dao;
use forge_db::component_dao::{self, NewComponent};
use forge_db::model::Repository;
use forge_db::repository_dao::{self, NewRepository};
use forge_db::user_dao::{self, NewUser};
use sqlx::PgPool;

/// The NuGet format, as the `Format` the repository code works with.
fn nuget() -> forge_core::format::SpecFormat {
    forge_core::format::SpecFormat::new(std::sync::Arc::new(forge_format_nuget::Nuget::default()))
}

/// In-memory blob byte store: maps `s3_key -> bytes`.
#[derive(Default, Clone)]
struct StubBlobs {
    map: HashMap<String, Vec<u8>>,
}

#[async_trait]
impl BlobFetch for StubBlobs {
    async fn fetch_all(&self, blob: &forge_db::model::Blob) -> Result<Vec<u8>, RepoError> {
        let s3_key = &blob.s3_key;
        self.map
            .get(s3_key)
            .cloned()
            .ok_or_else(|| RepoError::RepoNotFound(format!("missing blob {s3_key}")))
    }
}

/// A [`MemberOpsFactory`] that builds a [`HostedRepo`] for every member, sharing
/// the pool and the stub blob bytes. The leaf members the factory is asked for
/// are hosted or proxy repositories (nested groups are flattened by the
/// resolver); the tests only exercise hosted members, which is sufficient for
/// the resolution semantics (the factory seam is what the server swaps for
/// proxy support).
struct HostedFactory {
    pool: PgPool,
    blobs: StubBlobs,
}

impl MemberOpsFactory for HostedFactory {
    fn ops_for(&self, _member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        Ok(Arc::new(HostedRepo::new(
            self.pool.clone(),
            Arc::new(nuget()),
            Arc::new(self.blobs.clone()),
        )))
    }
}

/// Hosted factory that counts constructions. Since each returned hosted ops is
/// called once by a group method, this also detects path-count backend fan-out.
struct CountingHostedFactory {
    inner: HostedFactory,
    builds: Arc<AtomicUsize>,
}

impl MemberOpsFactory for CountingHostedFactory {
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        self.builds.fetch_add(1, Ordering::SeqCst);
        self.inner.ops_for(member)
    }
}

/// Default nesting depth bound used by the test resolver (generous; the
/// dedicated depth/cycle tests below pass a tighter bound or inject a cycle).
const TEST_MAX_DEPTH: u32 = 20;

/// Build a `GroupRepo` for `principal` over the pool + stub blobs.
fn group_repo(pool: &PgPool, blobs: StubBlobs, principal: Principal) -> GroupRepo {
    group_repo_depth(pool, blobs, principal, TEST_MAX_DEPTH)
}

/// Like [`group_repo`] but with an explicit nesting-depth bound.
fn group_repo_depth(
    pool: &PgPool,
    blobs: StubBlobs,
    principal: Principal,
    max_depth: u32,
) -> GroupRepo {
    let factory = Arc::new(HostedFactory {
        pool: pool.clone(),
        blobs,
    });
    let authz = Authz::new(pool.clone(), Cache::l1_only(16));
    GroupRepo::new(pool.clone(), principal, factory, authz, max_depth)
}

/// A real (non-admin) authenticated user holding the seeded `writer` role,
/// which carries read/write on every repository. This is what makes the
/// authenticated-sees-all assertions hold under fine-grained RBAC: visibility
/// flows through `can_read`, so the user must actually be granted read.
async fn user(pool: &PgPool) -> Principal {
    let u = user_dao::insert_user(
        pool,
        NewUser::local(
            format!("groupuser-{}@example.com", common::unique()),
            "x".into(),
            true,
        ),
    )
    .await
    .expect("insert user");
    let role = authz_dao::role_id_by_name(pool, WRITER_ROLE)
        .await
        .expect("query")
        .expect("writer role seeded");
    authz_dao::assign_role(pool, u.id, role)
        .await
        .expect("assign writer");
    Principal::User {
        user_id: u.id,
        token_id: None,
        method: forge_core::auth::AuthMethod::Password,
    }
}

fn anon() -> Principal {
    Principal::Anonymous {
        ip: "127.0.0.1".parse().unwrap(),
    }
}

/// Insert a committed blob (pending → commit_and_incref) and return nothing.
async fn seed_blob(pool: &PgPool, sha: &str, s3_key: &str, size: i64) {
    blob_dao::upsert_pending(pool, sha, size, s3_key)
        .await
        .expect("upsert_pending");
    let mut tx = pool.begin().await.expect("begin");
    blob_dao::commit_and_incref(&mut tx, sha)
        .await
        .expect("commit_and_incref");
    tx.commit().await.expect("commit");
}

/// Seed a hosted member repository. When `anonymous_read` is set, also grant the
/// built-in `anonymous` role `read` on it — under RBAC anonymous visibility
/// flows through that grant (what the RBAC data migration converted the
/// `anonymous_read` flag into), not the column. The column is still set for
/// parity but is not consulted by the seam.
async fn seed_member(pool: &PgPool, anonymous_read: bool) -> Repository {
    let name = format!("member-{}", common::unique());
    let new = NewRepository {
        anonymous_read,
        ..NewRepository::hosted(name)
    };
    let repo = repository_dao::insert_repository(pool, new)
        .await
        .expect("insert member");
    if anonymous_read {
        let anon_role = authz_dao::role_id_by_name(pool, authz_dao::ANONYMOUS_ROLE)
            .await
            .expect("query")
            .expect("anonymous role seeded");
        authz_dao::add_grant(pool, anon_role, Some(repo.id), "read", None)
            .await
            .expect("anon read grant");
    }
    repo
}

/// Seed a group repository.
async fn seed_group(pool: &PgPool) -> Repository {
    let name = format!("group-{}", common::unique());
    repository_dao::insert_repository(pool, NewRepository::group(name))
        .await
        .expect("insert group")
}

/// Seed a complete (component + nupkg asset + nuspec asset + blobs) package
/// version into a member repo. The `tag` lets the test tell which member served
/// a given `.nupkg` (it is embedded in the blob s3 key).
async fn seed_version(
    pool: &PgPool,
    blobs: &mut StubBlobs,
    repo_id: i64,
    id: &str,
    version: &str,
    tag: &str,
) {
    let lower = id.to_lowercase();
    let suffix = common::unique();
    // 64-hex-char shas that actually embed the unique suffix (a leading marker
    // plus the zero-padded counter); distinct per call so blobs never dedup
    // across tests sharing the pool.
    let nupkg_sha = format!("a{suffix:063}");
    let nuspec_sha = format!("b{suffix:063}");
    let nupkg_key = format!("blobs/{tag}/{nupkg_sha}");
    let nuspec_key = format!("blobs/{tag}/{nuspec_sha}");

    seed_blob(pool, &nupkg_sha, &nupkg_key, 1234).await;
    seed_blob(pool, &nuspec_sha, &nuspec_key, 256).await;

    blobs
        .map
        .insert(nuspec_key.clone(), format!("nuspec-{tag}").into_bytes());
    blobs
        .map
        .insert(nupkg_key.clone(), format!("nupkg-{tag}").into_bytes());

    let comp = component_dao::insert_component(
        pool,
        NewComponent {
            repository_id: repo_id,
            name: lower,
            original_id: id.to_string(),
            version: version.to_string(),
            version_original: version.to_string(),
            listed: true,
        },
    )
    .await
    .expect("insert_component");

    asset_dao::insert_asset(
        pool,
        NewAsset {
            component_id: comp.id,
            path: NUPKG_ASSET_PATH.to_string(),
            content_type: "application/octet-stream".to_string(),
            blob_sha256: nupkg_sha,
            size: 1234,
            sha512_base64: Some(format!("hash-{tag}")),
        },
    )
    .await
    .expect("insert nupkg asset");

    asset_dao::insert_asset(
        pool,
        NewAsset {
            component_id: comp.id,
            path: NUSPEC_ASSET_PATH.to_string(),
            content_type: "application/xml".to_string(),
            blob_sha256: nuspec_sha,
            size: 256,
            sha512_base64: None,
        },
    )
    .await
    .expect("insert nuspec asset");
}

/// Resolve the stub-blob bytes a `NupkgLocation` points at — the embedded `tag`
/// identifies which member produced it.
fn served_tag(blobs: &StubBlobs, loc: &NupkgLocation) -> String {
    let bytes = blobs
        .map
        .get(&loc.blob_s3_key)
        .cloned()
        .expect("resolved blob key present in stub");
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn highest_priority_member_serves_overlapping_version() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let high = seed_member(&pool, false).await;
    let low = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;

    // Both members have Sample 1.0.0; give `high` the higher priority.
    seed_version(&pool, &mut blobs, high.id, "Sample", "1.0.0", "nupkg-high").await;
    seed_version(&pool, &mut blobs, low.id, "Sample", "1.0.0", "nupkg-low").await;

    repository_dao::add_group_member(&pool, group.id, high.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, low.id, 10)
        .await
        .unwrap();

    let g = group_repo(&pool, blobs.clone(), user(&pool).await);
    let loc = g
        .resolve_nupkg(&group.name, "sample", "1.0.0")
        .await
        .unwrap()
        .expect("version resolved");
    // The highest-priority member (`high`) serves it.
    assert_eq!(served_tag(&blobs, &loc), "nupkg-nupkg-high");

    // Registration also dedups to the high-priority winner (one entry only).
    let reg = g.registration(&group.name, "sample").await.unwrap();
    assert_eq!(reg.len(), 1);
    assert_eq!(
        reg[0].package_hash_sha512_base64.as_deref(),
        Some("hash-nupkg-high")
    );
}

/// A resolver builds a group's graph once, on its first read, and answers
/// its later reads from it (#537): the package page's four reads
/// (`list_versions`, `registration`, `tags`, `resolve_nuspec`) load the
/// memberships and the caller's grants once, not once each. A member added
/// after the first read is therefore not in the graph of that resolver,
/// while the next request's resolver has it.
#[tokio::test]
async fn a_resolver_builds_its_graph_once() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let first = seed_member(&pool, false).await;
    let later = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, first.id, "Sample", "1.0.0", "f").await;
    seed_version(&pool, &mut blobs, later.id, "Sample", "2.0.0", "l").await;
    repository_dao::add_group_member(&pool, group.id, first.id, 100)
        .await
        .unwrap();

    let principal = user(&pool).await;
    let g = group_repo(&pool, blobs.clone(), principal.clone());
    let versions = |entries: Vec<forge_core::repo::VersionEntry>| -> Vec<String> {
        entries.into_iter().map(|v| v.version).collect()
    };
    let listed = g.list_versions(&group.name, "sample").await.unwrap();
    assert_eq!(versions(listed), ["1.0.0"]);

    // A graph built again for a read would have this member.
    repository_dao::add_group_member(&pool, group.id, later.id, 10)
        .await
        .unwrap();
    let listed = g.list_versions(&group.name, "sample").await.unwrap();
    assert_eq!(versions(listed), ["1.0.0"], "the listing built a graph");
    let registration = g.registration(&group.name, "sample").await.unwrap();
    assert_eq!(
        registration
            .iter()
            .map(|e| e.version.as_str())
            .collect::<Vec<_>>(),
        ["1.0.0"],
        "the registration built a graph"
    );
    g.tags(&group.name, "sample").await.unwrap();
    assert!(
        g.resolve_nuspec(&group.name, "sample", "2.0.0")
            .await
            .unwrap()
            .is_none(),
        "the manifest read built a graph"
    );
    assert!(g
        .resolve_nuspec(&group.name, "sample", "1.0.0")
        .await
        .unwrap()
        .is_some());

    // The next request's resolver reads the memberships as they are now.
    let next = group_repo(&pool, blobs, principal);
    let listed = next.list_versions(&group.name, "sample").await.unwrap();
    assert_eq!(versions(listed), ["1.0.0", "2.0.0"]);
    assert!(next
        .resolve_nuspec(&group.name, "sample", "2.0.0")
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn list_versions_is_union_across_members() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let high = seed_member(&pool, false).await;
    let low = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;

    // high: 1.0.0, 2.0.0 ; low: 1.0.0 (overlap), 1.5.0
    seed_version(&pool, &mut blobs, high.id, "Sample", "1.0.0", "h").await;
    seed_version(&pool, &mut blobs, high.id, "Sample", "2.0.0", "h").await;
    seed_version(&pool, &mut blobs, low.id, "Sample", "1.0.0", "l").await;
    seed_version(&pool, &mut blobs, low.id, "Sample", "1.5.0", "l").await;

    repository_dao::add_group_member(&pool, group.id, high.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, low.id, 10)
        .await
        .unwrap();

    let g = group_repo(&pool, blobs, user(&pool).await);
    let versions = g.list_versions(&group.name, "sample").await.unwrap();
    let mut vs: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
    vs.sort_unstable();
    // Union, deduped: 1.0.0 appears once.
    assert_eq!(vs, vec!["1.0.0", "1.5.0", "2.0.0"]);
}

#[tokio::test]
async fn mixed_anon_group_filters_by_principal() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    // public member is anonymous-readable; private is not.
    let public = seed_member(&pool, true).await;
    let private = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;

    seed_version(&pool, &mut blobs, public.id, "Pub", "1.0.0", "pub").await;
    seed_version(&pool, &mut blobs, private.id, "Priv", "1.0.0", "priv").await;

    repository_dao::add_group_member(&pool, group.id, public.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, private.id, 10)
        .await
        .unwrap();

    // Anonymous: only the public member is visible.
    let g_anon = group_repo(&pool, blobs.clone(), anon());
    assert!(
        g_anon
            .list_versions(&group.name, "pub")
            .await
            .unwrap()
            .len()
            == 1,
        "anon sees public member"
    );
    assert!(
        g_anon
            .list_versions(&group.name, "priv")
            .await
            .unwrap()
            .is_empty(),
        "anon cannot see private member"
    );
    assert!(g_anon
        .resolve_nupkg(&group.name, "priv", "1.0.0")
        .await
        .unwrap()
        .is_none());

    // Authenticated user: both members visible.
    let g_user = group_repo(&pool, blobs, user(&pool).await);
    assert_eq!(
        g_user
            .list_versions(&group.name, "priv")
            .await
            .unwrap()
            .len(),
        1,
        "user sees private member"
    );
    assert!(g_user
        .resolve_nupkg(&group.name, "priv", "1.0.0")
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn search_merges_and_dedups_highest_priority_wins() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let high = seed_member(&pool, false).await;
    let low = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;

    // Both members publish "Shared"; only `low` publishes "OnlyLow".
    seed_version(&pool, &mut blobs, high.id, "Shared", "2.0.0", "h").await;
    seed_version(&pool, &mut blobs, low.id, "Shared", "1.0.0", "l").await;
    seed_version(&pool, &mut blobs, low.id, "OnlyLow", "1.0.0", "l").await;

    repository_dao::add_group_member(&pool, group.id, high.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, low.id, 10)
        .await
        .unwrap();

    let g = group_repo(&pool, blobs, user(&pool).await);
    let res = g
        .search(&group.name, &SearchParams::default())
        .await
        .unwrap();
    // Two distinct ids: Shared (from high) + OnlyLow (from low).
    assert_eq!(res.total_hits, 2);
    let shared = res
        .hits
        .iter()
        .find(|h| h.original_id.eq_ignore_ascii_case("shared"))
        .expect("Shared present");
    // Highest-priority member wins the dedup → its latest version (2.0.0).
    assert_eq!(shared.latest_version, "2.0.0");
    assert!(res
        .hits
        .iter()
        .any(|h| h.original_id.eq_ignore_ascii_case("onlylow")));
}

// ── nested groups ───────────────────────────────────────────────────────────

#[tokio::test]
async fn nested_group_flattens_leaves_through_inner_group() {
    // g_outer -> g_inner -> { high, low }, plus g_outer -> direct.
    // A nested-group member is descended into; all leaves flatten out.
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let high = seed_member(&pool, false).await;
    let low = seed_member(&pool, false).await;
    let direct = seed_member(&pool, false).await;
    let inner = seed_group(&pool).await;
    let outer = seed_group(&pool).await;

    seed_version(&pool, &mut blobs, high.id, "Sample", "2.0.0", "high").await;
    seed_version(&pool, &mut blobs, low.id, "Sample", "1.0.0", "low").await;
    seed_version(&pool, &mut blobs, direct.id, "Other", "1.0.0", "direct").await;

    // inner: high (prio 100) > low (prio 10).
    repository_dao::add_group_member(&pool, inner.id, high.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, inner.id, low.id, 10)
        .await
        .unwrap();
    // outer: inner (prio 100) then direct (prio 10).
    repository_dao::add_group_member(&pool, outer.id, inner.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, direct.id, 10)
        .await
        .unwrap();

    let g = group_repo(&pool, blobs.clone(), user(&pool).await);

    // Sample 1.0.0 + 2.0.0 reachable via the inner group; Other via direct.
    let sample = g.list_versions(&outer.name, "sample").await.unwrap();
    let mut vs: Vec<&str> = sample.iter().map(|v| v.version.as_str()).collect();
    vs.sort_unstable();
    assert_eq!(vs, vec!["1.0.0", "2.0.0"], "both inner leaves flatten out");

    assert_eq!(
        g.list_versions(&outer.name, "other").await.unwrap().len(),
        1,
        "direct leaf also resolves"
    );

    // Priority across nesting: high (2.0.0) wins the overlap within inner.
    let loc = g
        .resolve_nupkg(&outer.name, "sample", "2.0.0")
        .await
        .unwrap()
        .expect("2.0.0 resolved");
    assert_eq!(served_tag(&blobs, &loc), "nupkg-high");
}

#[tokio::test]
async fn nested_group_filtering_honors_privileges_per_level() {
    // outer -> inner -> { pub (anon_read), priv }. Anonymous descends into the
    // inner group but only sees the anonymous-granted leaf; the private leaf is
    // hidden even though it is reachable through nesting.
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let public = seed_member(&pool, true).await;
    let private = seed_member(&pool, false).await;
    let inner = seed_group(&pool).await;
    let outer = seed_group(&pool).await;

    seed_version(&pool, &mut blobs, public.id, "Pub", "1.0.0", "pub").await;
    seed_version(&pool, &mut blobs, private.id, "Priv", "1.0.0", "priv").await;

    repository_dao::add_group_member(&pool, inner.id, public.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, inner.id, private.id, 10)
        .await
        .unwrap();
    // The inner group itself must be anon-readable for an anonymous caller to
    // descend into it (read on the outer/inner group != read on the leaves).
    let anon_role = authz_dao::role_id_by_name(&pool, authz_dao::ANONYMOUS_ROLE)
        .await
        .unwrap()
        .unwrap();
    authz_dao::add_grant(&pool, anon_role, Some(inner.id), "read", None)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, inner.id, 100)
        .await
        .unwrap();
    authz_dao::add_grant(&pool, anon_role, Some(outer.id), "read", None)
        .await
        .unwrap();

    // Anonymous: only the public leaf (reachable through two group levels).
    let g_anon = group_repo(&pool, blobs.clone(), anon());
    assert_eq!(
        g_anon
            .list_versions(&outer.name, "pub")
            .await
            .unwrap()
            .len(),
        1,
        "anon sees public leaf through nesting"
    );
    assert!(
        g_anon
            .list_versions(&outer.name, "priv")
            .await
            .unwrap()
            .is_empty(),
        "anon cannot see the private leaf inside the nested group"
    );

    // Authenticated user: both leaves visible.
    let g_user = group_repo(&pool, blobs, user(&pool).await);
    assert_eq!(
        g_user
            .list_versions(&outer.name, "priv")
            .await
            .unwrap()
            .len(),
        1,
        "authenticated user sees the private leaf through nesting"
    );
}

#[tokio::test]
async fn diamond_paths_preserve_each_paths_package_filter() {
    // outer -> company_path -> leaf
    //       -> middle
    //       -> other_path   -> leaf
    //
    // The higher-priority path only allows Company.*, while the second path
    // only allows Other.*. `middle` must still beat the shared leaf for an
    // Other.* package because that leaf is only visible through its lower-
    // priority path. Deduplicating or unioning at the first structural sighting
    // would respectively hide or incorrectly promote Other.Public.
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let leaf = seed_member(&pool, false).await;
    let middle = seed_member(&pool, false).await;
    let company_path = seed_group(&pool).await;
    let other_path = seed_group(&pool).await;
    let outer = seed_group(&pool).await;

    seed_version(
        &pool,
        &mut blobs,
        leaf.id,
        "Company.Tools",
        "1.0.0",
        "company",
    )
    .await;
    seed_version(
        &pool,
        &mut blobs,
        leaf.id,
        "Other.Public",
        "1.0.0",
        "other-low",
    )
    .await;
    seed_version(
        &pool,
        &mut blobs,
        leaf.id,
        "Other.Public",
        "2.0.0",
        "other-low",
    )
    .await;
    seed_version(
        &pool,
        &mut blobs,
        middle.id,
        "Other.Public",
        "1.0.0",
        "middle",
    )
    .await;

    repository_dao::add_group_member(&pool, company_path.id, leaf.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, other_path.id, leaf.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, company_path.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, middle.id, 50)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, other_path.id, 10)
        .await
        .unwrap();

    let suffix = common::unique();
    let account = user_dao::insert_user(
        &pool,
        NewUser::local(
            format!("diamond-user-{suffix}@example.com"),
            "x".into(),
            true,
        ),
    )
    .await
    .expect("insert user");
    let role = authz_dao::insert_role(
        &pool,
        &format!("diamond-reader-{suffix}"),
        "diamond path selector regression",
    )
    .await
    .expect("insert role");
    let company_selector = authz_dao::insert_content_selector(
        &pool,
        &format!("diamond-company-{suffix}"),
        &["company.*".to_string()],
        &[],
    )
    .await
    .expect("insert company selector");
    let other_selector = authz_dao::insert_content_selector(
        &pool,
        &format!("diamond-other-{suffix}"),
        &["other.*".to_string()],
        &[],
    )
    .await
    .expect("insert other selector");

    authz_dao::add_grant(&pool, role.id, Some(outer.id), "read", None)
        .await
        .expect("grant outer read");
    authz_dao::add_grant(
        &pool,
        role.id,
        Some(company_path.id),
        "read",
        Some(company_selector),
    )
    .await
    .expect("grant company path read");
    authz_dao::add_grant(
        &pool,
        role.id,
        Some(other_path.id),
        "read",
        Some(other_selector),
    )
    .await
    .expect("grant other path read");
    authz_dao::add_grant(&pool, role.id, Some(leaf.id), "read", None)
        .await
        .expect("grant leaf read");
    authz_dao::add_grant(&pool, role.id, Some(middle.id), "read", None)
        .await
        .expect("grant middle read");
    authz_dao::assign_role(&pool, account.id, role.id)
        .await
        .expect("assign role");

    let principal = Principal::User {
        user_id: account.id,
        token_id: None,
        method: forge_core::auth::AuthMethod::Password,
    };
    let g = group_repo(&pool, blobs.clone(), principal);

    assert_eq!(
        g.list_versions(&outer.name, "company.tools")
            .await
            .unwrap()
            .len(),
        1,
        "higher-priority path keeps its matching package"
    );
    let other_versions = g.list_versions(&outer.name, "other.public").await.unwrap();
    assert_eq!(
        other_versions
            .iter()
            .map(|entry| entry.version.as_str())
            .collect::<Vec<_>>(),
        vec!["1.0.0", "2.0.0"],
        "lower path contributes its additional version without duplicate reads"
    );

    let loc = g
        .resolve_nupkg(&outer.name, "other.public", "1.0.0")
        .await
        .unwrap()
        .expect("Other.Public 1.0.0 resolves");
    assert_eq!(
        served_tag(&blobs, &loc),
        "nupkg-middle",
        "the middle leaf beats the shared leaf's lower-priority visible path"
    );

    let registration = g.registration(&outer.name, "other.public").await.unwrap();
    assert_eq!(registration.len(), 2);
    assert_eq!(
        registration[0].package_hash_sha512_base64.as_deref(),
        Some("hash-middle"),
        "registration overlap uses the package-specific highest-priority leaf"
    );

    let search = g
        .search(
            &outer.name,
            &SearchParams {
                q: "other.public".to_string(),
                ..SearchParams::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(search.total_hits, 1);
    assert_eq!(
        search.hits[0].latest_version, "1.0.0",
        "search winner follows the package-specific path order"
    );
}

#[tokio::test]
async fn layered_diamond_queries_each_leaf_once_per_operation() {
    // Eight two-wide layers produce 256 root-to-leaf paths but only 17 group
    // nodes (including the root) and one leaf. Every read operation must
    // construct/query that leaf once, not once per path.
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let leaf = seed_member(&pool, false).await;
    let outer = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, leaf.id, "Dense.Graph", "1.0.0", "dense").await;

    let mut previous = vec![outer.clone()];
    for _ in 0..8 {
        let left = seed_group(&pool).await;
        let right = seed_group(&pool).await;
        for parent in &previous {
            repository_dao::add_group_member(&pool, parent.id, left.id, 100)
                .await
                .unwrap();
            repository_dao::add_group_member(&pool, parent.id, right.id, 90)
                .await
                .unwrap();
        }
        previous = vec![left, right];
    }
    for parent in &previous {
        repository_dao::add_group_member(&pool, parent.id, leaf.id, 100)
            .await
            .unwrap();
    }

    let builds = Arc::new(AtomicUsize::new(0));
    let factory = Arc::new(CountingHostedFactory {
        inner: HostedFactory {
            pool: pool.clone(),
            blobs,
        },
        builds: builds.clone(),
    });
    let authz = Authz::new(pool.clone(), Cache::l1_only(32));
    let g = GroupRepo::new(
        pool.clone(),
        user(&pool).await,
        factory,
        authz,
        TEST_MAX_DEPTH,
    );

    assert_eq!(
        g.list_versions(&outer.name, "dense.graph")
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(g
        .resolve_nupkg(&outer.name, "dense.graph", "1.0.0")
        .await
        .unwrap()
        .is_some());
    assert!(g
        .resolve_nuspec(&outer.name, "dense.graph", "1.0.0")
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        g.registration(&outer.name, "dense.graph")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        g.search(
            &outer.name,
            &SearchParams {
                q: "dense.graph".to_string(),
                ..SearchParams::default()
            }
        )
        .await
        .unwrap()
        .total_hits,
        1
    );
    assert_eq!(
        builds.load(Ordering::SeqCst),
        5,
        "five operations construct the unique leaf once each, not 256 times each"
    );
}

#[tokio::test]
async fn nested_group_inner_unreadable_blocks_descent() {
    // outer -> inner (NOT anon-readable) -> pub (anon-readable leaf). An
    // anonymous caller cannot read the inner group, so it must not descend and
    // therefore never reaches the public leaf: reading an outer group grants no
    // transitive read past an unreadable intermediate group.
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let public = seed_member(&pool, true).await;
    let inner = seed_group(&pool).await; // no anon grant
    let outer = seed_group(&pool).await;

    seed_version(&pool, &mut blobs, public.id, "Pub", "1.0.0", "pub").await;

    repository_dao::add_group_member(&pool, inner.id, public.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, inner.id, 100)
        .await
        .unwrap();
    let anon_role = authz_dao::role_id_by_name(&pool, authz_dao::ANONYMOUS_ROLE)
        .await
        .unwrap()
        .unwrap();
    authz_dao::add_grant(&pool, anon_role, Some(outer.id), "read", None)
        .await
        .unwrap();

    let g_anon = group_repo(&pool, blobs, anon());
    assert!(
        g_anon
            .list_versions(&outer.name, "pub")
            .await
            .unwrap()
            .is_empty(),
        "unreadable intermediate group blocks descent to its leaves"
    );
}

#[tokio::test]
async fn resolve_time_cycle_is_fail_closed_and_terminates() {
    // Inject a cycle directly via raw SQL (bypassing the config-time guard):
    // g_a -> g_b -> g_a, with a leaf hung off g_b. Resolution must terminate
    // (no hang) and serve the reachable leaf without looping.
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let leaf = seed_member(&pool, false).await;
    let g_a = seed_group(&pool).await;
    let g_b = seed_group(&pool).await;

    seed_version(&pool, &mut blobs, leaf.id, "Sample", "1.0.0", "leaf").await;

    // g_a -> g_b (raw, no guard), g_b -> leaf, g_b -> g_a (the back-edge).
    sqlx::query!(
        "INSERT INTO group_member (group_id, member_id, priority) VALUES ($1,$2,$3)",
        g_a.id,
        g_b.id,
        100
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query!(
        "INSERT INTO group_member (group_id, member_id, priority) VALUES ($1,$2,$3)",
        g_b.id,
        leaf.id,
        50
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query!(
        "INSERT INTO group_member (group_id, member_id, priority) VALUES ($1,$2,$3)",
        g_b.id,
        g_a.id,
        10
    )
    .execute(&pool)
    .await
    .unwrap();

    let g = group_repo(&pool, blobs, user(&pool).await);

    // The visited-set breaks the back-edge; the leaf still resolves. A 5s
    // timeout guards against a regression that would loop forever.
    let versions = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        g.list_versions(&g_a.name, "sample"),
    )
    .await
    .expect("resolution must terminate (no infinite loop)")
    .expect("ok");
    assert_eq!(versions.len(), 1, "reachable leaf still served once");
}

#[tokio::test]
async fn resolve_time_depth_bound_is_fail_closed() {
    // outer -> inner -> leaf, but with max_depth = 1 the resolver stops before
    // descending into `inner` (depth bound hit), serving nothing — fail-closed.
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();

    let leaf = seed_member(&pool, false).await;
    let inner = seed_group(&pool).await;
    let outer = seed_group(&pool).await;

    seed_version(&pool, &mut blobs, leaf.id, "Sample", "1.0.0", "leaf").await;
    repository_dao::add_group_member(&pool, inner.id, leaf.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, inner.id, 100)
        .await
        .unwrap();

    // depth bound 1: outer's direct members are walked at depth 0; descending
    // into `inner` would be depth 1 >= max ⇒ stop, fail-closed.
    let g = group_repo_depth(&pool, blobs, user(&pool).await, 1);
    assert!(
        g.list_versions(&outer.name, "sample")
            .await
            .unwrap()
            .is_empty(),
        "depth bound stops descent (fail-closed)"
    );
}

#[tokio::test]
async fn unknown_group_errors() {
    let pool = common::pool().await;
    let g = group_repo(&pool, StubBlobs::default(), user(&pool).await);
    let err = g.list_versions("no-such-group", "x").await.unwrap_err();
    assert!(matches!(err, RepoError::RepoNotFound(_)));
}

#[tokio::test]
async fn wrong_kind_errors() {
    let pool = common::pool().await;
    // A hosted repo is not a group → WrongKind.
    let hosted = seed_member(&pool, false).await;
    let g = group_repo(&pool, StubBlobs::default(), user(&pool).await);
    let err = g.list_versions(&hosted.name, "x").await.unwrap_err();
    assert!(matches!(err, RepoError::WrongKind { .. }));
}

// ── Proxy-kind members: failure tolerance, precedence, prefer-hosted ────────

/// A scripted stand-in for a proxy member: fixed versions, or a hard failure
/// (an unreachable upstream).
struct FakeProxy {
    versions: Vec<&'static str>,
    fail: bool,
}

impl FakeProxy {
    fn err() -> RepoError {
        RepoError::Storage("upstream unreachable".into())
    }

    fn entries(&self) -> Vec<forge_core::repo::VersionEntry> {
        self.versions
            .iter()
            .map(|v| forge_core::repo::VersionEntry {
                original_id: "Sample".into(),
                version: (*v).into(),
                version_original: (*v).into(),
                listed: true,
            })
            .collect()
    }
}

#[async_trait]
impl RepoReadOps for FakeProxy {
    async fn list_versions(
        &self,
        _repo: &str,
        _id: &str,
    ) -> Result<Vec<forge_core::repo::VersionEntry>, RepoError> {
        if self.fail {
            return Err(Self::err());
        }
        Ok(self.entries())
    }

    async fn resolve_nupkg(
        &self,
        _repo: &str,
        _id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        if self.fail {
            return Err(Self::err());
        }
        Ok(self.versions.contains(&version).then(|| NupkgLocation {
            blob_sha256: format!("proxy-{version}"),
            blob_s3_key: format!("proxy/{version}"),
            size: 1,
            content_type: "application/octet-stream".into(),
        }))
    }

    async fn resolve_nuspec(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        if self.fail {
            return Err(Self::err());
        }
        Ok(None)
    }

    async fn registration(
        &self,
        _repo: &str,
        _id: &str,
    ) -> Result<Vec<forge_core::repo::RegistrationEntry>, RepoError> {
        if self.fail {
            return Err(Self::err());
        }
        Ok(self
            .versions
            .iter()
            .map(|v| forge_core::repo::RegistrationEntry {
                original_id: "Sample".into(),
                version: (*v).into(),
                version_original: (*v).into(),
                listed: true,
                package_hash_sha512_base64: None,
                package_sha256: None,
                package_size: None,
                nuspec_bytes: None,
                manifest_summary: None,
                published: None,
                deprecation: None,
            })
            .collect())
    }

    async fn search(
        &self,
        _repo: &str,
        _params: &SearchParams,
    ) -> Result<forge_core::repo::SearchResult, RepoError> {
        if self.fail {
            return Err(Self::err());
        }
        let versions = self.entries();
        Ok(forge_core::repo::SearchResult {
            failed_members: Vec::new(),
            total_hits: 1,
            hits: vec![forge_core::repo::SearchHit {
                original_id: "Sample".into(),
                latest_version: versions
                    .last()
                    .map(|v| v.version.clone())
                    .unwrap_or_default(),
                versions,
                ..Default::default()
            }],
        })
    }
}

/// Hosted members are real; proxy-kind members are [`FakeProxy`] by id.
struct MixedFactory {
    hosted: HostedFactory,
    proxies: HashMap<i64, Arc<FakeProxy>>,
}

impl MemberOpsFactory for MixedFactory {
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        match self.proxies.get(&member.id) {
            Some(fake) => Ok(fake.clone()),
            None => self.hosted.ops_for(member),
        }
    }
}

async fn seed_proxy_member(pool: &PgPool) -> Repository {
    let mut new = NewRepository::proxy(format!("proxy-{}", common::unique()));
    new.remote_url = Some("https://upstream.invalid/v3/index.json".into());
    repository_dao::insert_repository(pool, new)
        .await
        .expect("insert proxy member")
}

async fn set_prefer_hosted(pool: &PgPool, group: &Repository, on: bool) {
    sqlx::query("UPDATE repository SET config = jsonb_build_object('prefer_hosted', $2::boolean) WHERE id = $1")
        .bind(group.id)
        .bind(on)
        .execute(pool)
        .await
        .expect("set prefer_hosted");
}

fn mixed_group_repo(
    pool: &PgPool,
    blobs: StubBlobs,
    principal: Principal,
    proxies: HashMap<i64, Arc<FakeProxy>>,
) -> GroupRepo {
    let factory = Arc::new(MixedFactory {
        hosted: HostedFactory {
            pool: pool.clone(),
            blobs,
        },
        proxies,
    });
    let authz = Authz::new(pool.clone(), Cache::l1_only(16));
    GroupRepo::new(pool.clone(), principal, factory, authz, TEST_MAX_DEPTH)
        .with_format(Arc::new(nuget()))
}

/// An unreachable proxy member must not break restores of packages another
/// member can serve; only an all-members failure is an error.
#[tokio::test]
async fn failing_member_is_skipped_while_others_answer() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, hosted.id, "Sample", "1.0.0", "h").await;
    // The broken proxy has the higher priority.
    repository_dao::add_group_member(&pool, group.id, proxy.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, hosted.id, 10)
        .await
        .unwrap();

    // Plain union semantics, so the proxy is consulted for this id at all.
    set_prefer_hosted(&pool, &group, false).await;
    let mut proxies = HashMap::new();
    proxies.insert(
        proxy.id,
        Arc::new(FakeProxy {
            versions: vec![],
            fail: true,
        }),
    );
    let g = mixed_group_repo(&pool, blobs, user(&pool).await, proxies);

    let versions = g.list_versions(&group.name, "sample").await.unwrap();
    assert_eq!(versions.len(), 1);
    assert!(g
        .resolve_nupkg(&group.name, "sample", "1.0.0")
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        g.registration(&group.name, "sample").await.unwrap().len(),
        1
    );
    assert!(g
        .registration_entry(&group.name, "sample", "1.0.0")
        .await
        .unwrap()
        .is_some());
    let params = SearchParams {
        q: "sample".into(),
        ..SearchParams::default()
    };
    assert_eq!(g.search(&group.name, &params).await.unwrap().total_hits, 1);

    // A version only the broken member could have is "unknown", not "absent".
    assert!(g
        .resolve_nupkg(&group.name, "sample", "9.9.9")
        .await
        .is_err());
    assert!(g
        .registration_entry(&group.name, "sample", "9.9.9")
        .await
        .is_err());
}

/// An id only the failing member could serve is "unknown", not "absent": the
/// group returns the member's error rather than an empty answer, which the
/// routes would turn into a 404 that clients and downstream proxies cache.
#[tokio::test]
async fn id_only_a_failing_member_could_serve_is_an_error() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    // The hosted member answers, but only has an internal package.
    seed_version(&pool, &mut blobs, hosted.id, "Internal", "1.0.0", "h").await;
    repository_dao::add_group_member(&pool, group.id, hosted.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    let mut proxies = HashMap::new();
    proxies.insert(
        proxy.id,
        Arc::new(FakeProxy {
            versions: vec![],
            fail: true,
        }),
    );
    let g = mixed_group_repo(&pool, blobs, user(&pool).await, proxies);

    let member_error = |result: Result<_, RepoError>| matches!(result, Err(RepoError::Storage(_)));
    assert!(member_error(
        g.list_versions(&group.name, "sample").await.map(|_| ())
    ));
    assert!(member_error(
        g.registration(&group.name, "sample").await.map(|_| ())
    ));
    assert!(member_error(
        g.registration_entry(&group.name, "sample", "1.0.0")
            .await
            .map(|_| ())
    ));
    assert!(member_error(
        g.resolve_nupkg(&group.name, "sample", "1.0.0")
            .await
            .map(|_| ())
    ));
    assert!(member_error(
        g.resolve_nuspec(&group.name, "sample", "1.0.0")
            .await
            .map(|_| ())
    ));

    // Search stays lenient: the hosted member answered (with no hits).
    let params = SearchParams {
        q: "sample".into(),
        ..SearchParams::default()
    };
    assert_eq!(g.search(&group.name, &params).await.unwrap().total_hits, 0);

    // The hosted member owns its id, so the failing proxy is not consulted.
    assert_eq!(
        g.list_versions(&group.name, "internal")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        g.registration(&group.name, "internal").await.unwrap().len(),
        1
    );
}

/// Merged versions follow NuGet precedence, not string order.
#[tokio::test]
async fn merged_versions_are_in_precedence_order() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let a = seed_member(&pool, false).await;
    let b = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, a.id, "Sample", "1.10.0", "a").await;
    seed_version(&pool, &mut blobs, b.id, "Sample", "1.9.0", "b").await;
    seed_version(&pool, &mut blobs, b.id, "Sample", "1.9.0-beta", "b").await;
    repository_dao::add_group_member(&pool, group.id, a.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, b.id, 10)
        .await
        .unwrap();

    let g = mixed_group_repo(&pool, blobs, user(&pool).await, HashMap::new());
    let listed: Vec<String> = g
        .list_versions(&group.name, "sample")
        .await
        .unwrap()
        .into_iter()
        .map(|v| v.version)
        .collect();
    assert_eq!(listed, ["1.9.0-beta", "1.9.0", "1.10.0"]);
    let reg: Vec<String> = g
        .registration(&group.name, "sample")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.version)
        .collect();
    assert_eq!(reg, ["1.9.0-beta", "1.9.0", "1.10.0"]);
}

/// Dependency confusion: once a hosted member owns an id, a public proxy's
/// higher version of the same id is not served (prefer_hosted, default on).
#[tokio::test]
async fn prefer_hosted_hides_proxy_versions_of_internal_ids() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, hosted.id, "Sample", "1.0.0", "h").await;
    repository_dao::add_group_member(&pool, group.id, proxy.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, hosted.id, 10)
        .await
        .unwrap();
    let mut proxies = HashMap::new();
    proxies.insert(
        proxy.id,
        Arc::new(FakeProxy {
            versions: vec!["99.0.0"],
            fail: false,
        }),
    );

    // Default (no config key): on.
    let g = mixed_group_repo(&pool, blobs.clone(), user(&pool).await, proxies.clone());
    let versions: Vec<String> = g
        .list_versions(&group.name, "sample")
        .await
        .unwrap()
        .into_iter()
        .map(|v| v.version)
        .collect();
    assert_eq!(versions, ["1.0.0"]);
    assert!(g
        .resolve_nupkg(&group.name, "sample", "99.0.0")
        .await
        .unwrap()
        .is_none());
    let params = SearchParams {
        q: "sample".into(),
        ..SearchParams::default()
    };
    let hits = g.search(&group.name, &params).await.unwrap().hits;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].latest_version, "1.0.0");

    // Ids the hosted members do not have still come from the proxy.
    assert_eq!(
        g.list_versions(&group.name, "other").await.unwrap().len(),
        1
    );

    // Opting out restores plain union semantics.
    set_prefer_hosted(&pool, &group, false).await;
    let g = mixed_group_repo(&pool, blobs, user(&pool).await, proxies);
    assert_eq!(
        g.list_versions(&group.name, "sample").await.unwrap().len(),
        2
    );
}

// ── prefer_hosted is decided over every hosted leaf (review B2) ─────────────

/// Grant the built-in `anonymous` role `read` on `repo`.
async fn grant_anon_read(pool: &PgPool, repo: &Repository) {
    let anon_role = authz_dao::role_id_by_name(pool, authz_dao::ANONYMOUS_ROLE)
        .await
        .expect("query")
        .expect("anonymous role seeded");
    authz_dao::add_grant(pool, anon_role, Some(repo.id), "read", None)
        .await
        .expect("anon read grant");
}

/// A [`FakeProxy`] serving the attacker's `99.0.0`, keyed by its member id.
fn shadowing_proxy(proxy: &Repository) -> HashMap<i64, Arc<FakeProxy>> {
    let mut proxies = HashMap::new();
    proxies.insert(
        proxy.id,
        Arc::new(FakeProxy {
            versions: vec!["99.0.0"],
            fail: false,
        }),
    );
    proxies
}

/// The caller can see the group and the public proxy but not the hosted copy
/// of `sample`: every read must look like an unknown package, never fall
/// through to the proxy's higher version.
async fn assert_internal_id_not_served(g: &GroupRepo, group: &str, who: &str) {
    assert!(
        g.list_versions(group, "sample").await.unwrap().is_empty(),
        "{who}: flat index must not list the proxy's versions of an internal id"
    );
    assert!(
        g.resolve_nupkg(group, "sample", "99.0.0")
            .await
            .unwrap()
            .is_none(),
        "{who}: the proxy's nupkg of an internal id must not be downloadable"
    );
    assert!(
        g.resolve_nuspec(group, "sample", "99.0.0")
            .await
            .unwrap()
            .is_none(),
        "{who}: the proxy's nuspec of an internal id must not be served"
    );
    assert!(
        g.registration(group, "sample").await.unwrap().is_empty(),
        "{who}: registration must not carry the proxy's versions"
    );
    let search = g
        .search(
            group,
            &SearchParams {
                q: "sample".into(),
                ..SearchParams::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (search.total_hits, search.hits.len()),
        (0, 0),
        "{who}: search must drop the proxy hit for an internal id"
    );
}

/// Mixed-anonymity group: anonymous group + anonymous proxy + private hosted
/// member owning the id. The anonymous caller cannot see the hosted copy, yet
/// must not be handed the proxy's (attacker's) version; ids the hosted members
/// do not own still come from the proxy, and an authenticated caller still
/// gets the hosted copy.
#[tokio::test]
async fn prefer_hosted_shields_internal_ids_from_anonymous_callers() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, hosted.id, "Sample", "1.0.0", "h").await;
    // The proxy even outranks the hosted member.
    repository_dao::add_group_member(&pool, group.id, proxy.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, hosted.id, 10)
        .await
        .unwrap();
    grant_anon_read(&pool, &group).await;
    grant_anon_read(&pool, &proxy).await;

    let g = mixed_group_repo(&pool, blobs.clone(), anon(), shadowing_proxy(&proxy));
    assert_internal_id_not_served(&g, &group.name, "anonymous").await;
    assert_eq!(
        g.list_versions(&group.name, "other").await.unwrap().len(),
        1,
        "ids no hosted leaf owns are still proxied for the anonymous caller"
    );

    let g = mixed_group_repo(&pool, blobs, user(&pool).await, shadowing_proxy(&proxy));
    let versions: Vec<String> = g
        .list_versions(&group.name, "sample")
        .await
        .unwrap()
        .into_iter()
        .map(|v| v.version)
        .collect();
    assert_eq!(
        versions,
        ["1.0.0"],
        "authenticated caller gets the hosted copy"
    );
}

/// A caller whose read grant on the hosted member is selector-scoped away from
/// the id is treated like one who cannot read the member at all.
#[tokio::test]
async fn prefer_hosted_shields_internal_ids_from_selector_scoped_callers() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, hosted.id, "Sample", "1.0.0", "h").await;
    repository_dao::add_group_member(&pool, group.id, proxy.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, hosted.id, 10)
        .await
        .unwrap();

    let suffix = common::unique();
    let account = user_dao::insert_user(
        &pool,
        NewUser::local(
            format!("scoped-user-{suffix}@example.com"),
            "x".into(),
            true,
        ),
    )
    .await
    .expect("insert user");
    let role = authz_dao::insert_role(&pool, &format!("scoped-{suffix}"), "B2 regression")
        .await
        .expect("insert role");
    let selector = authz_dao::insert_content_selector(
        &pool,
        &format!("scoped-other-{suffix}"),
        &["other.*".to_string()],
        &[],
    )
    .await
    .expect("insert selector");
    for (repo, selector) in [
        (group.id, None),
        (proxy.id, None),
        (hosted.id, Some(selector)),
    ] {
        authz_dao::add_grant(&pool, role.id, Some(repo), "read", selector)
            .await
            .expect("grant read");
    }
    authz_dao::assign_role(&pool, account.id, role.id)
        .await
        .expect("assign role");
    let principal = Principal::User {
        user_id: account.id,
        token_id: None,
        method: forge_core::auth::AuthMethod::Password,
    };

    let g = mixed_group_repo(&pool, blobs, principal, shadowing_proxy(&proxy));
    assert_internal_id_not_served(&g, &group.name, "selector-scoped").await;
}

/// The owning hosted leaf sits in a nested group the caller cannot read at
/// all; ownership is still decided over it.
#[tokio::test]
async fn prefer_hosted_counts_hosted_leaves_behind_unreadable_nested_groups() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let inner = seed_group(&pool).await; // no anonymous grant
    let outer = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, hosted.id, "Sample", "1.0.0", "h").await;
    repository_dao::add_group_member(&pool, inner.id, hosted.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, proxy.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, inner.id, 10)
        .await
        .unwrap();
    grant_anon_read(&pool, &outer).await;
    grant_anon_read(&pool, &proxy).await;
    // Even read on the hosted leaf itself does not help while the inner group
    // blocks descent — the leaf still owns the id.
    grant_anon_read(&pool, &hosted).await;

    let g = mixed_group_repo(&pool, blobs, anon(), shadowing_proxy(&proxy));
    assert_internal_id_not_served(&g, &outer.name, "anonymous (nested)").await;
}

/// Ownership counts unlisted versions too, and opting out of prefer_hosted
/// restores the proxy for callers who cannot see the hosted copy.
#[tokio::test]
async fn prefer_hosted_ownership_includes_unlisted_and_respects_opt_out() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, hosted.id, "Sample", "1.0.0", "h").await;
    assert!(
        component_dao::set_listed(&pool, hosted.id, "sample", "1.0.0", false)
            .await
            .unwrap()
    );
    repository_dao::add_group_member(&pool, group.id, proxy.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, hosted.id, 10)
        .await
        .unwrap();
    grant_anon_read(&pool, &group).await;
    grant_anon_read(&pool, &proxy).await;

    let g = mixed_group_repo(&pool, blobs.clone(), anon(), shadowing_proxy(&proxy));
    assert_internal_id_not_served(&g, &group.name, "anonymous (unlisted owner)").await;

    // An authenticated caller sees the hosted member, whose only version is
    // unlisted: search drops the proxy hit and has no hosted hit to show.
    let g = mixed_group_repo(
        &pool,
        blobs.clone(),
        user(&pool).await,
        shadowing_proxy(&proxy),
    );
    let params = SearchParams {
        q: "sample".into(),
        ..SearchParams::default()
    };
    assert_eq!(g.search(&group.name, &params).await.unwrap().total_hits, 0);

    set_prefer_hosted(&pool, &group, false).await;
    let g = mixed_group_repo(&pool, blobs, anon(), shadowing_proxy(&proxy));
    assert_eq!(
        g.list_versions(&group.name, "sample").await.unwrap().len(),
        1,
        "without prefer_hosted the proxy serves the id"
    );
}

/// Reserved prefixes: an internal name no hosted member has yet (before its
/// first publish, or after its last version was deleted) is still never served
/// from a proxy member, which prefer_hosted alone cannot ensure.
#[tokio::test]
async fn reserved_prefixes_keep_unpublished_internal_ids_off_proxies() {
    let pool = common::pool().await;
    let blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, proxy.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, hosted.id, 10)
        .await
        .unwrap();
    let set_prefixes = |prefixes: serde_json::Value| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "UPDATE repository SET config = jsonb_build_object(\
                 'prefer_hosted', true, 'reserved_prefixes', $2::jsonb) WHERE id = $1",
            )
            .bind(group.id)
            .bind(prefixes)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // No hosted copy and no reservation: the public package is served.
    let g = mixed_group_repo(
        &pool,
        blobs.clone(),
        user(&pool).await,
        shadowing_proxy(&proxy),
    );
    assert_eq!(
        g.list_versions(&group.name, "sample").await.unwrap().len(),
        1
    );

    // `Samp` is reserved: nothing under it comes from the proxy.
    set_prefixes(serde_json::json!(["samp"])).await;
    let g = mixed_group_repo(
        &pool,
        blobs.clone(),
        user(&pool).await,
        shadowing_proxy(&proxy),
    );
    assert_internal_id_not_served(&g, &group.name, "reserved prefix").await;

    // Another organization's prefix leaves the id alone.
    set_prefixes(serde_json::json!(["acme."])).await;
    let g = mixed_group_repo(&pool, blobs, user(&pool).await, shadowing_proxy(&proxy));
    assert_eq!(
        g.list_versions(&group.name, "sample").await.unwrap().len(),
        1
    );
}

// ── group search enriches only the final page (review M8) ───────────────────

/// [`StubBlobs`] that counts every blob read (the S3 manifest fetches search
/// enrichment performs).
#[derive(Clone)]
struct CountingBlobs {
    inner: StubBlobs,
    fetches: Arc<AtomicUsize>,
}

#[async_trait]
impl BlobFetch for CountingBlobs {
    async fn fetch_all(&self, blob: &forge_db::model::Blob) -> Result<Vec<u8>, RepoError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        self.inner.fetch_all(blob).await
    }
}

struct CountingBlobsFactory {
    pool: PgPool,
    blobs: CountingBlobs,
}

impl MemberOpsFactory for CountingBlobsFactory {
    fn ops_for(&self, _member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        Ok(Arc::new(HostedRepo::new(
            self.pool.clone(),
            Arc::new(nuget()),
            Arc::new(self.blobs.clone()),
        )))
    }
}

/// Two hosted members with 30 ids each (10 shared). A paged group search reads
/// manifests for the returned page only — not for every member's full result —
/// while totals, order, paging and the highest-priority winner are unchanged
/// and each hit's manifest comes from the member that won it.
#[tokio::test]
async fn group_search_enriches_only_the_final_page() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let high = seed_member(&pool, false).await;
    let low = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;
    let prefix = format!("Paged{}", common::unique());
    // high: ids 00..29, low: ids 20..49 → 50 distinct ids, 20..29 shared.
    for n in 0..30 {
        let id = format!("{prefix}.P{n:02}");
        seed_version(&pool, &mut blobs, high.id, &id, "2.0.0", "high").await;
    }
    for n in 20..50 {
        let id = format!("{prefix}.P{n:02}");
        seed_version(&pool, &mut blobs, low.id, &id, "1.0.0", "low").await;
    }
    repository_dao::add_group_member(&pool, group.id, high.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, low.id, 10)
        .await
        .unwrap();

    let fetches = Arc::new(AtomicUsize::new(0));
    let factory = Arc::new(CountingBlobsFactory {
        pool: pool.clone(),
        blobs: CountingBlobs {
            inner: blobs,
            fetches: fetches.clone(),
        },
    });
    let authz = Authz::new(pool.clone(), Cache::l1_only(16));
    let g = GroupRepo::new(
        pool.clone(),
        user(&pool).await,
        factory,
        authz,
        TEST_MAX_DEPTH,
    )
    .with_format(Arc::new(nuget()));

    let result = g
        .search(
            &group.name,
            &SearchParams {
                q: prefix.clone(),
                skip: 27,
                take: 5,
                prerelease: false,
                include_semver2: true,
                include_upstream: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(result.total_hits, 50, "totals count every merged id");
    let page: Vec<(String, String)> = result
        .hits
        .iter()
        .map(|h| (h.original_id.clone(), h.latest_version.clone()))
        .collect();
    let expected: Vec<(String, String)> = (27..32)
        .map(|n| {
            let version = if n < 30 { "2.0.0" } else { "1.0.0" };
            (format!("{prefix}.P{n:02}"), version.to_string())
        })
        .collect();
    assert_eq!(page, expected, "merged order, paging and winners unchanged");
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        5,
        "only the 5 returned hits read a manifest (not 30 + 30)"
    );
    for hit in &result.hits {
        let winner = if hit.latest_version == "2.0.0" {
            "high"
        } else {
            "low"
        };
        assert_eq!(
            hit.nuspec_bytes.as_deref(),
            Some(format!("nuspec-{winner}").as_bytes()),
            "{}: manifest comes from the winning member",
            hit.original_id
        );
        assert_eq!(hit.total_downloads, Some(0), "download totals attached");
    }
}

// ── owner members (review M-c) ───────────────────────────────────────────────

async fn sorted_versions(g: &GroupRepo, group: &str, id: &str) -> Vec<String> {
    let mut versions: Vec<String> = g
        .list_versions(group, id)
        .await
        .unwrap()
        .into_iter()
        .map(|v| v.version)
        .collect();
    versions.sort();
    versions
}

/// Once a group flags owner members, a writer of another hosted member (a
/// developer feed in the same group) can neither publish under a reserved
/// prefix nor take a public id away from the proxy; the owners, including
/// the hosted leaves of a flagged nested group, still can.
#[tokio::test]
async fn only_owner_members_claim_ids_and_serve_reserved_prefixes() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let releases = seed_member(&pool, false).await;
    let dev = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    for (member, priority) in [(&proxy, 100), (&releases, 50), (&dev, 10)] {
        repository_dao::add_group_member(&pool, group.id, member.id, priority)
            .await
            .unwrap();
    }
    sqlx::query(
        "UPDATE repository SET config = jsonb_build_object(\
         'prefer_hosted', true, 'reserved_prefixes', '[\"acme.\"]'::jsonb) WHERE id = $1",
    )
    .bind(group.id)
    .execute(&pool)
    .await
    .unwrap();
    seed_version(
        &pool,
        &mut blobs,
        releases.id,
        "Acme.Internal",
        "1.0.0",
        "rel",
    )
    .await;
    seed_version(&pool, &mut blobs, dev.id, "Acme.Internal", "99.0.0", "dev").await;
    seed_version(&pool, &mut blobs, dev.id, "Sample", "1.0.0", "dev-sample").await;
    seed_version(
        &pool,
        &mut blobs,
        releases.id,
        "Contoso.Lib",
        "1.0.0",
        "lib",
    )
    .await;
    seed_version(&pool, &mut blobs, dev.id, "Contoso.Lib", "9.0.0", "dev-lib").await;

    // No owner flagged: every hosted member is trusted (the old behaviour).
    let g = mixed_group_repo(
        &pool,
        blobs.clone(),
        user(&pool).await,
        shadowing_proxy(&proxy),
    );
    assert_eq!(
        sorted_versions(&g, &group.name, "acme.internal").await,
        ["1.0.0", "99.0.0"]
    );
    assert_eq!(
        sorted_versions(&g, &group.name, "sample").await,
        ["1.0.0"],
        "dev claims the public id"
    );
    assert_eq!(
        sorted_versions(&g, &group.name, "contoso.lib").await,
        ["1.0.0", "9.0.0"]
    );

    // `releases` owns the group's ids.
    assert!(
        repository_dao::set_group_member_owner(&pool, group.id, releases.id, true)
            .await
            .unwrap()
    );
    let g = mixed_group_repo(
        &pool,
        blobs.clone(),
        user(&pool).await,
        shadowing_proxy(&proxy),
    );
    assert_eq!(
        sorted_versions(&g, &group.name, "acme.internal").await,
        ["1.0.0"]
    );
    assert!(g
        .resolve_nupkg(&group.name, "acme.internal", "99.0.0")
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        sorted_versions(&g, &group.name, "sample").await,
        ["1.0.0", "99.0.0"],
        "dev's copy no longer hides the proxy's versions"
    );
    let hits = g
        .search(
            &group.name,
            &SearchParams {
                q: "acme".into(),
                ..SearchParams::default()
            },
        )
        .await
        .unwrap()
        .hits;
    let internal = hits
        .iter()
        .find(|hit| hit.original_id.eq_ignore_ascii_case("acme.internal"))
        .expect("the owner's package is found");
    assert_eq!(internal.latest_version, "1.0.0");
    // An id the owner has, outside the reserved prefixes: dev cannot add a
    // version to it either, in any read.
    assert_eq!(
        sorted_versions(&g, &group.name, "contoso.lib").await,
        ["1.0.0"]
    );
    assert!(g
        .resolve_nupkg(&group.name, "contoso.lib", "9.0.0")
        .await
        .unwrap()
        .is_none());
    let hits = g
        .search(
            &group.name,
            &SearchParams {
                q: "contoso".into(),
                ..SearchParams::default()
            },
        )
        .await
        .unwrap()
        .hits;
    let lib = hits
        .iter()
        .find(|hit| hit.original_id.eq_ignore_ascii_case("contoso.lib"))
        .expect("the owner's package is found");
    assert_eq!(lib.latest_version, "1.0.0");
    assert_eq!(lib.versions.len(), 1, "{lib:?}");

    // A flagged nested group: its hosted leaves own ids too.
    let inner = seed_group(&pool).await;
    let platform = seed_member(&pool, false).await;
    repository_dao::add_group_member(&pool, inner.id, platform.id, 10)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, inner.id, 40)
        .await
        .unwrap();
    seed_version(
        &pool,
        &mut blobs,
        platform.id,
        "Acme.Platform",
        "2.0.0",
        "plat",
    )
    .await;
    let g = mixed_group_repo(
        &pool,
        blobs.clone(),
        user(&pool).await,
        shadowing_proxy(&proxy),
    );
    assert!(
        sorted_versions(&g, &group.name, "acme.platform")
            .await
            .is_empty(),
        "not an owner yet"
    );
    repository_dao::set_group_member_owner(&pool, group.id, inner.id, true)
        .await
        .unwrap();
    let g = mixed_group_repo(&pool, blobs, user(&pool).await, shadowing_proxy(&proxy));
    assert_eq!(
        sorted_versions(&g, &group.name, "acme.platform").await,
        ["2.0.0"]
    );
}

/// A nested group keeps its own guards when it is read through an outer
/// group, whatever the outer group's settings: its reserved prefixes, its
/// owners and its prefer-hosted setting decide what its members serve, so
/// nesting is never less protective than reading the inner group directly.
#[tokio::test]
async fn a_nested_group_keeps_its_guards_when_read_through_an_outer_group() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let releases = seed_member(&pool, false).await;
    let dev = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let inner = seed_group(&pool).await;
    for (member, priority) in [(&proxy, 100), (&releases, 50), (&dev, 10)] {
        repository_dao::add_group_member(&pool, inner.id, member.id, priority)
            .await
            .unwrap();
    }
    repository_dao::set_group_member_owner(&pool, inner.id, releases.id, true)
        .await
        .unwrap();
    let outer = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, outer.id, inner.id, 10)
        .await
        .unwrap();
    for (group, config) in [
        (
            &inner,
            r#"{"prefer_hosted": true, "reserved_prefixes": ["acme."]}"#,
        ),
        // The most permissive outer group: no guard of its own at all.
        (&outer, r#"{"prefer_hosted": false}"#),
    ] {
        sqlx::query("UPDATE repository SET config = $2::jsonb WHERE id = $1")
            .bind(group.id)
            .bind(config)
            .execute(&pool)
            .await
            .unwrap();
    }
    seed_version(
        &pool,
        &mut blobs,
        releases.id,
        "Contoso.Lib",
        "1.0.0",
        "lib",
    )
    .await;
    seed_version(&pool, &mut blobs, dev.id, "Contoso.Lib", "9.0.0", "dev-lib").await;
    seed_version(&pool, &mut blobs, dev.id, "Sample", "1.0.0", "dev-sample").await;

    for flag_inner_as_owner in [false, true] {
        repository_dao::set_group_member_owner(&pool, outer.id, inner.id, flag_inner_as_owner)
            .await
            .unwrap();
        let g = mixed_group_repo(
            &pool,
            blobs.clone(),
            user(&pool).await,
            shadowing_proxy(&proxy),
        );
        for group in [&inner.name, &outer.name] {
            let why = format!("through {group}, inner flagged in outer: {flag_inner_as_owner}");
            // `dev` cannot add a version to the owner's package.
            assert_eq!(
                sorted_versions(&g, group, "contoso.lib").await,
                ["1.0.0"],
                "{why}"
            );
            assert!(
                g.resolve_nupkg(group, "contoso.lib", "9.0.0")
                    .await
                    .unwrap()
                    .is_none(),
                "{why}"
            );
            // The proxy cannot serve an id under the inner reserved prefix.
            assert!(
                sorted_versions(&g, group, "acme.new").await.is_empty(),
                "{why}"
            );
            assert!(
                g.resolve_nupkg(group, "acme.new", "99.0.0")
                    .await
                    .unwrap()
                    .is_none(),
                "{why}"
            );
            // `dev` cannot take a public id away from the proxy.
            assert_eq!(
                sorted_versions(&g, group, "sample").await,
                ["1.0.0", "99.0.0"],
                "{why}"
            );
            let hits = g
                .search(
                    group,
                    &SearchParams {
                        q: "contoso".into(),
                        ..SearchParams::default()
                    },
                )
                .await
                .unwrap()
                .hits;
            let lib = hits
                .iter()
                .find(|hit| hit.original_id.eq_ignore_ascii_case("contoso.lib"))
                .expect("the owner's package is found");
            assert_eq!(lib.latest_version, "1.0.0", "{why}");
            assert_eq!(lib.versions.len(), 1, "{why}: {lib:?}");
            let hits = g
                .search(
                    group,
                    &SearchParams {
                        q: "acme".into(),
                        ..SearchParams::default()
                    },
                )
                .await
                .unwrap()
                .hits;
            assert!(
                !hits
                    .iter()
                    .any(|hit| hit.original_id.to_ascii_lowercase().starts_with("acme.")),
                "{why}: {hits:?}"
            );
        }
    }
}

/// #73: an offline hosted member is a failing member: what only it could
/// serve is an error (clients retry), never a not-found; the other members
/// still answer.
#[tokio::test]
async fn an_offline_hosted_member_fails_instead_of_serving() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let a = seed_member(&pool, false).await;
    let b = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, a.id, 20)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, b.id, 10)
        .await
        .unwrap();
    seed_version(&pool, &mut blobs, a.id, "Only.In.A", "1.0.0", "a").await;
    seed_version(&pool, &mut blobs, b.id, "Only.In.B", "2.0.0", "b").await;
    sqlx::query("UPDATE repository SET online = false WHERE id = $1")
        .bind(a.id)
        .execute(&pool)
        .await
        .unwrap();
    let g = mixed_group_repo(&pool, blobs, user(&pool).await, HashMap::new());
    assert!(matches!(
        g.list_versions(&group.name, "only.in.a").await,
        Err(forge_core::repo::RepoError::Busy(_))
    ));
    assert!(g
        .resolve_nupkg(&group.name, "only.in.a", "1.0.0")
        .await
        .is_err());
    assert_eq!(
        sorted_versions(&g, &group.name, "only.in.b").await,
        ["2.0.0"]
    );
}

/// #106: an offline nested group is a failing member of its outer group, like
/// an offline hosted member: nothing below it is served through the outer
/// group (it is not descended into), what only it could serve is an error,
/// never a not-found, and the other members still answer. An id one of its
/// hosted leaves owns does not fall back to a public proxy meanwhile.
#[tokio::test]
async fn an_offline_nested_group_fails_instead_of_serving() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let inner_leaf = seed_member(&pool, false).await;
    let other = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let inner = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, inner.id, inner_leaf.id, 10)
        .await
        .unwrap();
    let outer = seed_group(&pool).await;
    for (member, priority) in [(&inner, 30), (&other, 20), (&proxy, 10)] {
        repository_dao::add_group_member(&pool, outer.id, member.id, priority)
            .await
            .unwrap();
    }
    set_prefer_hosted(&pool, &outer, true).await;
    seed_version(&pool, &mut blobs, inner_leaf.id, "Only.Inner", "1.0.0", "i").await;
    seed_version(&pool, &mut blobs, inner_leaf.id, "Sample", "1.0.0", "s").await;
    seed_version(&pool, &mut blobs, other.id, "Only.Other", "2.0.0", "o").await;

    let principal = user(&pool).await;
    let read = |blobs: StubBlobs| {
        mixed_group_repo(&pool, blobs, principal.clone(), shadowing_proxy(&proxy))
    };
    let g = read(blobs.clone());
    assert_eq!(
        sorted_versions(&g, &outer.name, "only.inner").await,
        ["1.0.0"],
        "online: served through the inner group"
    );

    sqlx::query("UPDATE repository SET online = false WHERE id = $1")
        .bind(inner.id)
        .execute(&pool)
        .await
        .unwrap();
    let g = read(blobs);
    assert!(matches!(
        g.list_versions(&outer.name, "only.inner").await,
        Err(forge_core::repo::RepoError::Busy(_))
    ));
    assert!(g
        .resolve_nupkg(&outer.name, "only.inner", "1.0.0")
        .await
        .is_err());
    assert!(g.registration(&outer.name, "only.inner").await.is_err());
    // The inner leaf's internal id is not handed to the public proxy.
    assert!(g.list_versions(&outer.name, "sample").await.is_err());
    assert!(g
        .resolve_nupkg(&outer.name, "sample", "99.0.0")
        .await
        .is_err());
    // The other members still answer.
    assert_eq!(
        sorted_versions(&g, &outer.name, "only.other").await,
        ["2.0.0"]
    );
    let hits = g
        .search(
            &outer.name,
            &SearchParams {
                q: "only".into(),
                ..SearchParams::default()
            },
        )
        .await
        .unwrap()
        .hits;
    let ids: Vec<String> = hits.iter().map(|h| h.original_id.to_lowercase()).collect();
    assert_eq!(ids, ["only.other"], "{hits:?}");
}

/// #107: a leaf is served when one visible path admits it, also when the
/// same inner group is reached along two paths of the same length and only
/// the first path's group guards the id. Root → {A, B} → N → hosted leaf;
/// A reserves `acme.` for its owners (which exclude N's leaf), B has no
/// guard: `Acme.Lib` is served through the root and through B, not through
/// A.
#[tokio::test]
async fn a_diamond_serves_what_its_unguarded_path_admits() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let leaf = seed_member(&pool, false).await;
    let a_owner = seed_member(&pool, false).await;
    let n = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, n.id, leaf.id, 10)
        .await
        .unwrap();
    let a = seed_group(&pool).await;
    let b = seed_group(&pool).await;
    for (group, members) in [(&a, vec![(&n, 20), (&a_owner, 10)]), (&b, vec![(&n, 10)])] {
        for (member, priority) in members {
            repository_dao::add_group_member(&pool, group.id, member.id, priority)
                .await
                .unwrap();
        }
    }
    repository_dao::set_group_member_owner(&pool, a.id, a_owner.id, true)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE repository SET config = jsonb_build_object(\
         'prefer_hosted', true, 'reserved_prefixes', '[\"acme.\"]'::jsonb) WHERE id = $1",
    )
    .bind(a.id)
    .execute(&pool)
    .await
    .unwrap();
    let root = seed_group(&pool).await;
    // A first, so the walk reaches N through the guarded path first.
    for (member, priority) in [(&a, 20), (&b, 10)] {
        repository_dao::add_group_member(&pool, root.id, member.id, priority)
            .await
            .unwrap();
    }
    seed_version(&pool, &mut blobs, leaf.id, "Acme.Lib", "1.0.0", "leaf").await;

    let g = group_repo(&pool, blobs, user(&pool).await);
    for group in [&root, &b] {
        assert_eq!(
            sorted_versions(&g, &group.name, "acme.lib").await,
            ["1.0.0"],
            "through {}",
            group.name
        );
        assert!(
            g.resolve_nupkg(&group.name, "acme.lib", "1.0.0")
                .await
                .unwrap()
                .is_some(),
            "through {}",
            group.name
        );
        let hits = g
            .search(
                &group.name,
                &SearchParams {
                    q: "acme".into(),
                    ..SearchParams::default()
                },
            )
            .await
            .unwrap()
            .hits;
        assert_eq!(hits.len(), 1, "through {}: {hits:?}", group.name);
    }
    assert!(
        sorted_versions(&g, &a.name, "acme.lib").await.is_empty(),
        "A's guard keeps it from its non-owner"
    );
}

// ── upstream search windows (#224) ──────────────────────────────────────────

/// A proxy member searching its upstream, which ranks `ids` in that order and
/// reports `total` hits: a search returns the first `take` ids but those in
/// `dropped`, which it takes off its total too, as a proxy leaves out a
/// version inside its package delay. It records every `take` asked. With a
/// `fallback`, a search for more than its `take` fails upstream and the
/// proxy answers from its cache: those ids.
struct RankedUpstream {
    ids: Vec<String>,
    total: usize,
    dropped: std::collections::HashSet<String>,
    fallback: Option<(usize, Vec<String>)>,
    takes: std::sync::Mutex<Vec<usize>>,
}

impl RankedUpstream {
    fn new(ids: Vec<String>, total: usize) -> Arc<Self> {
        Arc::new(RankedUpstream {
            ids,
            total,
            dropped: Default::default(),
            fallback: None,
            takes: Default::default(),
        })
    }

    fn takes(&self) -> Vec<usize> {
        self.takes.lock().unwrap().clone()
    }
}

#[async_trait]
impl RepoReadOps for RankedUpstream {
    async fn list_versions(
        &self,
        _repo: &str,
        _id: &str,
    ) -> Result<Vec<forge_core::repo::VersionEntry>, RepoError> {
        Ok(Vec::new())
    }

    async fn resolve_nupkg(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        Ok(None)
    }

    async fn resolve_nuspec(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        Ok(None)
    }

    async fn registration(
        &self,
        _repo: &str,
        _id: &str,
    ) -> Result<Vec<forge_core::repo::RegistrationEntry>, RepoError> {
        Ok(Vec::new())
    }

    async fn search(
        &self,
        _repo: &str,
        params: &SearchParams,
    ) -> Result<forge_core::repo::SearchResult, RepoError> {
        self.takes.lock().unwrap().push(params.take);
        if let Some((_, cached)) = self
            .fallback
            .as_ref()
            .filter(|(take, _)| params.take > *take)
        {
            return Ok(forge_core::repo::SearchResult {
                failed_members: Vec::new(),
                total_hits: cached.len(),
                hits: cached
                    .iter()
                    .map(|id| forge_core::repo::SearchHit {
                        original_id: id.clone(),
                        latest_version: "1.0.0".into(),
                        ..Default::default()
                    })
                    .collect(),
            });
        }
        let returned: Vec<&String> = self
            .ids
            .iter()
            .skip(params.skip)
            .take(params.effective_take())
            .collect();
        let hits: Vec<forge_core::repo::SearchHit> = returned
            .iter()
            .filter(|id| !self.dropped.contains(id.as_str()))
            .map(|id| forge_core::repo::SearchHit {
                original_id: (*id).clone(),
                latest_version: "9.9.9".into(),
                versions: vec![forge_core::repo::VersionEntry {
                    original_id: (*id).clone(),
                    version: "9.9.9".into(),
                    version_original: "9.9.9".into(),
                    listed: true,
                }],
                ..Default::default()
            })
            .collect();
        Ok(forge_core::repo::SearchResult {
            failed_members: Vec::new(),
            total_hits: self.total - (returned.len() - hits.len()),
            hits,
        })
    }
}

/// Hosted members are real; the proxy-kind members are [`RankedUpstream`]s.
struct UpstreamFactory {
    hosted: HostedFactory,
    upstreams: HashMap<i64, Arc<RankedUpstream>>,
}

impl MemberOpsFactory for UpstreamFactory {
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        match self.upstreams.get(&member.id) {
            Some(upstream) => Ok(upstream.clone()),
            None => self.hosted.ops_for(member),
        }
    }
}

fn upstream_group_repo(
    pool: &PgPool,
    blobs: StubBlobs,
    principal: Principal,
    upstreams: &[(&Repository, &Arc<RankedUpstream>)],
) -> GroupRepo {
    let factory = Arc::new(UpstreamFactory {
        hosted: HostedFactory {
            pool: pool.clone(),
            blobs,
        },
        upstreams: upstreams
            .iter()
            .map(|(proxy, upstream)| (proxy.id, Arc::clone(upstream)))
            .collect(),
    });
    let authz = Authz::new(pool.clone(), Cache::l1_only(16));
    GroupRepo::new(pool.clone(), principal, factory, authz, TEST_MAX_DEPTH)
        .with_format(Arc::new(nuget()))
}

/// The ids of every page of `take` of a search for `q`, page by page, and
/// the total each page reported.
async fn search_pages(
    g: &GroupRepo,
    group: &str,
    q: &str,
    take: usize,
    count: usize,
) -> (Vec<Vec<String>>, Vec<usize>) {
    let mut pages = Vec::new();
    let mut totals = Vec::new();
    for page in 0..count {
        let result = g
            .search(
                group,
                &SearchParams {
                    q: q.into(),
                    skip: page * take,
                    take,
                    ..SearchParams::default()
                },
            )
            .await
            .unwrap();
        pages.push(result.hits.into_iter().map(|hit| hit.original_id).collect());
        totals.push(result.total_hits);
    }
    (pages, totals)
}

fn ids(prefix: &str, range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|n| format!("{prefix}.{n:02}")).collect()
}

/// A prefer-hosted group (the default) with a hosted member asks its proxy's
/// upstream for the window the page needs, not for 1,000 hits. The hosted
/// ids come first; the upstream's follow in its own order, page after page,
/// none repeated or skipped, and the hosted copy of an id both have wins.
#[tokio::test]
async fn a_prefer_hosted_group_asks_its_upstream_for_the_page_window() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    let p = format!("Win{}", common::unique());
    seed_version(
        &pool,
        &mut blobs,
        hosted.id,
        &format!("{p}.Internal"),
        "1.0.0",
        "h",
    )
    .await;
    seed_version(
        &pool,
        &mut blobs,
        hosted.id,
        &format!("{p}.Shared"),
        "1.0.0",
        "h",
    )
    .await;
    repository_dao::add_group_member(&pool, group.id, hosted.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    // The upstream ranks its public ids last to first, the shared one first.
    let mut ranked = vec![format!("{p}.Shared")];
    ranked.extend(ids(&format!("{p}.Public"), 0..60).into_iter().rev());
    let upstream = RankedUpstream::new(ranked, 61);
    let g = upstream_group_repo(&pool, blobs, user(&pool).await, &[(&proxy, &upstream)]);

    let (pages, totals) = search_pages(&g, &group.name, &p, 20, 4).await;
    let mut expected = vec![format!("{p}.Internal"), format!("{p}.Shared")];
    expected.extend(ids(&format!("{p}.Public"), 0..60).into_iter().rev());
    assert_eq!(pages.concat(), expected);
    assert_eq!(
        upstream.takes(),
        [32, 64, 64, 128],
        "each page asks the upstream for its window, rounded up"
    );
    assert_eq!(totals[3], 62, "exact once the upstream returned every hit");

    let result = g
        .search(
            &group.name,
            &SearchParams {
                q: p.clone(),
                take: 2,
                ..SearchParams::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(result.hits[1].original_id, format!("{p}.Shared"));
    assert_eq!(
        result.hits[1].latest_version, "1.0.0",
        "the hosted copy wins"
    );
}

/// An anonymous caller who cannot read the hosted member does not get the
/// proxy's hits for the ids the member owns. The group asks the upstream for
/// more hits until the page is full, rather than answering it short.
#[tokio::test]
async fn hits_a_guard_drops_widen_the_upstream_window() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    let p = format!("Shield{}", common::unique());
    let internal = ids(&format!("{p}.Internal"), 0..20);
    for id in &internal {
        seed_version(&pool, &mut blobs, hosted.id, id, "1.0.0", "h").await;
    }
    repository_dao::add_group_member(&pool, group.id, hosted.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    grant_anon_read(&pool, &group).await;
    grant_anon_read(&pool, &proxy).await;
    // The upstream ranks the internal ids' public shadows first.
    let public = ids(&format!("{p}.Public"), 0..40);
    let upstream = RankedUpstream::new([internal.clone(), public.clone()].concat(), 60);
    let g = upstream_group_repo(&pool, blobs, anon(), &[(&proxy, &upstream)]);

    let (pages, totals) = search_pages(&g, &group.name, &p, 20, 2).await;
    assert_eq!(pages.concat(), public);
    assert_eq!(totals, [40, 40]);
    assert_eq!(
        upstream.takes(),
        [32, 128, 64],
        "12 of the first 32 hits are shown: four times the window"
    );

    // A window the group shows none of, here under a reserved prefix, is
    // followed by all the hits at once.
    sqlx::query(
        "UPDATE repository SET config = jsonb_build_object(\
         'reserved_prefixes', jsonb_build_array($2::text)) WHERE id = $1",
    )
    .bind(group.id)
    .bind(format!("{p}.reserved.").to_lowercase())
    .execute(&pool)
    .await
    .unwrap();
    let reserved = ids(&format!("{p}.Reserved"), 0..40);
    let upstream = RankedUpstream::new([reserved, public.clone()].concat(), 80);
    let g = upstream_group_repo(&pool, StubBlobs::default(), anon(), &[(&proxy, &upstream)]);
    let (pages, totals) = search_pages(&g, &group.name, &p, 20, 1).await;
    assert_eq!(pages[0], public[..20]);
    assert_eq!(totals, [40]);
    assert_eq!(upstream.takes(), [32, SearchParams::MAX_TAKE]);
}

/// A proxy leaves out hits (a package delay, a not-found marker) after its
/// upstream returned them: the group asks for more to fill the page.
#[tokio::test]
async fn hits_a_proxy_drops_widen_the_upstream_window() {
    let pool = common::pool().await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    let all = ids("Delayed", 0..100);
    let upstream = Arc::new(RankedUpstream {
        ids: all.clone(),
        total: 100,
        dropped: all.iter().skip(1).step_by(2).cloned().collect(),
        fallback: None,
        takes: Default::default(),
    });
    let g = upstream_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&proxy, &upstream)],
    );

    let (pages, totals) = search_pages(&g, &group.name, "Delayed", 20, 1).await;
    let shown: Vec<String> = all.iter().step_by(2).take(20).cloned().collect();
    assert_eq!(pages[0], shown);
    assert_eq!(totals[0], 50);
    assert_eq!(upstream.takes(), [32, 128]);
}

/// The total of an upstream search the group bounds is an estimate, never more
/// than the hits the group can page through: it reaches no further than the
/// upstream's first 1,000.
#[tokio::test]
async fn upstream_totals_stop_at_what_the_group_can_page() {
    let pool = common::pool().await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    let all: Vec<String> = (0..1500).map(|n| format!("Many.{n:04}")).collect();
    let upstream = RankedUpstream::new(all.clone(), 400_000);
    let g = upstream_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&proxy, &upstream)],
    );

    for (skip, hits, first) in [(0, 20, 0), (980, 20, 980), (1000, 0, 0)] {
        let result = g
            .search(
                &group.name,
                &SearchParams {
                    q: "Many".into(),
                    skip,
                    take: 20,
                    ..SearchParams::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(result.total_hits, SearchParams::MAX_TAKE, "skip={skip}");
        assert_eq!(result.hits.len(), hits, "skip={skip}");
        if hits > 0 {
            assert_eq!(result.hits[0].original_id, all[first]);
        }
    }
}

/// Two upstream searches are merged one hit of each in turn, in their own
/// order, and an id both return is counted once, also among the hits past
/// those returned.
#[tokio::test]
async fn upstream_searches_are_merged_in_turn() {
    let pool = common::pool().await;
    let first = seed_proxy_member(&pool).await;
    let second = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, first.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, second.id, 10)
        .await
        .unwrap();
    let a = RankedUpstream::new(ids("A", 0..100), 100);
    let b = RankedUpstream::new(ids("B", 0..100), 100);
    let g = upstream_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&first, &a), (&second, &b)],
    );
    let (pages, totals) = search_pages(&g, &group.name, "", 4, 1).await;
    assert_eq!(pages[0], ["A.00", "B.00", "A.01", "B.01"]);
    assert_eq!(totals[0], 200);

    // Two mirrors of one feed: their ids count once.
    let mirror = RankedUpstream::new(ids("A", 0..100), 100);
    let g = upstream_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&first, &a), (&second, &mirror)],
    );
    let (pages, totals) = search_pages(&g, &group.name, "", 4, 1).await;
    assert_eq!(pages[0], ["A.00", "A.01", "A.02", "A.03"]);
    assert_eq!(totals[0], 100);
}

/// An offline proxy searches its cache: the group asks it for all its ids
/// and counts them exactly, as it does a hosted member's, then for the hits
/// of its page. (The stub answers both through its search, unwindowed.)
#[tokio::test]
async fn an_offline_proxy_is_searched_like_a_local_member() {
    let pool = common::pool().await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    sqlx::query("UPDATE repository SET online = false WHERE id = $1")
        .bind(proxy.id)
        .execute(&pool)
        .await
        .unwrap();
    let upstream = RankedUpstream::new(ids("Cached", 0..60), 60);
    let g = upstream_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&proxy, &upstream)],
    );
    let (pages, totals) = search_pages(&g, &group.name, "Cached", 20, 1).await;
    assert_eq!(pages[0], ids("Cached", 0..20));
    assert_eq!(totals[0], 60);
    assert_eq!(
        upstream.takes(),
        [SearchParams::MAX_TAKE, SearchParams::MAX_TAKE]
    );
}

/// Only the upstream search whose hits hold the page back is widened: one
/// that shows a hit in 64 is asked for more, another whose first window
/// fills its share is not.
#[tokio::test]
async fn only_the_search_holding_the_page_back_is_widened() {
    let pool = common::pool().await;
    let sparse = seed_proxy_member(&pool).await;
    let full = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, sparse.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, full.id, 10)
        .await
        .unwrap();
    let delayed: Vec<String> = (0..1000).map(|n| format!("Sparse.{n:03}")).collect();
    let a = Arc::new(RankedUpstream {
        ids: delayed.clone(),
        total: 1000,
        dropped: delayed
            .iter()
            .enumerate()
            .filter(|(n, _)| n % 64 != 0)
            .map(|(_, id)| id.clone())
            .collect(),
        fallback: None,
        takes: Default::default(),
    });
    let b = RankedUpstream::new(ids("Full", 0..100), 100);
    let g = upstream_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&sparse, &a), (&full, &b)],
    );

    let (pages, _) = search_pages(&g, &group.name, "", 20, 1).await;
    assert_eq!(
        pages[0][..4],
        ["Sparse.000", "Full.00", "Sparse.064", "Full.01"]
    );
    assert_eq!(pages[0].len(), 20);
    assert_eq!(a.takes(), [32, 128, 512, SearchParams::MAX_TAKE]);
    assert_eq!(b.takes(), [32], "its first 32 hits fill its share");
}

/// A wider search whose upstream fails is answered from the proxy's cache,
/// with other hits: the group keeps the hits the upstream returned first.
#[tokio::test]
async fn a_cache_answer_to_a_wider_search_keeps_the_first_hits() {
    let pool = common::pool().await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE repository SET config = jsonb_build_object(\
         'reserved_prefixes', jsonb_build_array('fallback.reserved.')) WHERE id = $1",
    )
    .bind(group.id)
    .execute(&pool)
    .await
    .unwrap();
    let public = ids("Fallback.Public", 0..40);
    for cached in [Vec::new(), ids("Fallback.Cached", 0..3)] {
        let upstream = Arc::new(RankedUpstream {
            ids: [ids("Fallback.Reserved", 0..20), public.clone()].concat(),
            total: 60,
            dropped: Default::default(),
            fallback: Some((32, cached)),
            takes: Default::default(),
        });
        let g = upstream_group_repo(
            &pool,
            StubBlobs::default(),
            user(&pool).await,
            &[(&proxy, &upstream)],
        );
        let (pages, totals) = search_pages(&g, &group.name, "Fallback", 20, 1).await;
        assert_eq!(pages[0], public[..12], "the 12 public hits of the first 32");
        assert_eq!(upstream.takes(), [32, 128]);
        assert!(totals[0] > 12, "the hits past them are still estimated");
    }
}

/// An upstream search whose hits all repeat ids the group already has, a
/// mirror's first window say, may hold new ids past them: the total counts
/// one past the merged ids while it does, so a client paging by the total
/// asks for the page that shows them.
#[tokio::test]
async fn a_search_adding_no_id_keeps_the_total_past_the_merged_ids() {
    let pool = common::pool().await;
    let first = seed_proxy_member(&pool).await;
    let second = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, first.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, second.id, 10)
        .await
        .unwrap();
    let a = RankedUpstream::new(ids("Mirror", 0..32), 32);
    let b = RankedUpstream::new([ids("Mirror", 0..32), ids("More", 0..40)].concat(), 72);
    let g = upstream_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&first, &a), (&second, &b)],
    );
    let (pages, totals) = search_pages(&g, &group.name, "", 16, 3).await;
    assert_eq!(totals[..2], [33, 33], "one past the 32 merged ids");
    assert_eq!(pages[2], ids("More", 0..16));
}

/// Local hits fill the page, and the proxy left out every hit of its
/// upstream's first window: the total still counts one past the local ids.
#[tokio::test]
async fn an_upstream_window_the_proxy_emptied_keeps_the_total_past_the_page() {
    let pool = common::pool().await;
    let local = seed_proxy_member(&pool).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, local.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    sqlx::query("UPDATE repository SET online = false WHERE id = $1")
        .bind(local.id)
        .execute(&pool)
        .await
        .unwrap();
    let cached = RankedUpstream::new(ids("Local", 0..40), 40);
    let delayed = ids("Delayed", 0..100);
    let upstream = Arc::new(RankedUpstream {
        ids: delayed.clone(),
        total: 100,
        dropped: delayed[..32].iter().cloned().collect(),
        fallback: None,
        takes: Default::default(),
    });
    let g = upstream_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&local, &cached), (&proxy, &upstream)],
    );
    let (pages, totals) = search_pages(&g, &group.name, "", 20, 3).await;
    assert_eq!(totals[0], 41, "one past the 40 local ids");
    assert_eq!(pages[2], ids("Delayed", 32..52));
}

// ── local members merged on ids (#536) ──────────────────────────────────────

/// One search call a [`Recording`] member saw, with the member.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SearchCall {
    /// `search_ids`.
    Ids(String),
    /// `search_hits`, for these ids.
    Hits(String, Vec<String>),
    /// A search of hits with their versions (`search`, `search_unenriched`).
    Search(String),
}

/// A member's read ops that record every search call before passing it on.
struct Recording {
    inner: Arc<dyn RepoReadOps>,
    calls: Arc<std::sync::Mutex<Vec<SearchCall>>>,
}

#[async_trait]
impl RepoReadOps for Recording {
    async fn list_versions(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::VersionEntry>, RepoError> {
        self.inner.list_versions(repo, id).await
    }

    async fn resolve_nupkg(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        self.inner.resolve_nupkg(repo, id, version).await
    }

    async fn resolve_nuspec(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        self.inner.resolve_nuspec(repo, id, version).await
    }

    async fn registration(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::RegistrationEntry>, RepoError> {
        self.inner.registration(repo, id).await
    }

    async fn search(
        &self,
        repo: &str,
        params: &SearchParams,
    ) -> Result<forge_core::repo::SearchResult, RepoError> {
        self.calls
            .lock()
            .unwrap()
            .push(SearchCall::Search(repo.into()));
        self.inner.search(repo, params).await
    }

    async fn search_unenriched(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &forge_core::authz::PackageFilter,
    ) -> Result<forge_core::repo::SearchResult, RepoError> {
        self.calls
            .lock()
            .unwrap()
            .push(SearchCall::Search(repo.into()));
        self.inner.search_unenriched(repo, params, filter).await
    }

    async fn enrich_search_hits(
        &self,
        repo: &str,
        hits: &mut [forge_core::repo::SearchHit],
    ) -> Result<(), RepoError> {
        self.inner.enrich_search_hits(repo, hits).await
    }

    async fn search_ids(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &forge_core::authz::PackageFilter,
    ) -> Result<Vec<String>, RepoError> {
        self.calls
            .lock()
            .unwrap()
            .push(SearchCall::Ids(repo.into()));
        self.inner.search_ids(repo, params, filter).await
    }

    async fn search_hits(
        &self,
        repo: &str,
        params: &SearchParams,
        ids: &[String],
    ) -> Result<Vec<forge_core::repo::SearchHit>, RepoError> {
        self.calls
            .lock()
            .unwrap()
            .push(SearchCall::Hits(repo.into(), ids.to_vec()));
        self.inner.search_hits(repo, params, ids).await
    }
}

/// Hosted members, recorded ([`Recording`]); proxy-kind members are
/// [`RankedUpstream`]s by id, searched locally while offline.
struct RecordingFactory {
    hosted: HostedFactory,
    upstreams: HashMap<i64, Arc<RankedUpstream>>,
    calls: Arc<std::sync::Mutex<Vec<SearchCall>>>,
}

impl MemberOpsFactory for RecordingFactory {
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        if let Some(upstream) = self.upstreams.get(&member.id) {
            return Ok(upstream.clone());
        }
        Ok(Arc::new(Recording {
            inner: self.hosted.ops_for(member)?,
            calls: self.calls.clone(),
        }))
    }
}

fn recording_group_repo(
    pool: &PgPool,
    principal: Principal,
    upstreams: &[(&Repository, &Arc<RankedUpstream>)],
) -> (GroupRepo, Arc<std::sync::Mutex<Vec<SearchCall>>>) {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let factory = Arc::new(RecordingFactory {
        hosted: HostedFactory {
            pool: pool.clone(),
            blobs: StubBlobs::default(),
        },
        upstreams: upstreams
            .iter()
            .map(|(proxy, upstream)| (proxy.id, Arc::clone(upstream)))
            .collect(),
        calls: calls.clone(),
    });
    let authz = Authz::new(pool.clone(), Cache::l1_only(16));
    let g = GroupRepo::new(pool.clone(), principal, factory, authz, TEST_MAX_DEPTH)
        .with_format(Arc::new(nuget()));
    (g, calls)
}

/// Seed `<prefix>.<n>` (`n` zero-padded to four digits) for each `n` of
/// `range` into hosted `repo_id`, each in `versions`, `listed` or not: bare
/// component rows, all a search reads.
async fn seed_ids(
    pool: &PgPool,
    repo_id: i64,
    prefix: &str,
    range: std::ops::Range<i32>,
    versions: &[&str],
    listed: bool,
) {
    let versions: Vec<String> = versions.iter().map(|v| v.to_string()).collect();
    sqlx::query(
        "INSERT INTO component (repository_id, name, original_id, version, version_original, listed)
         SELECT $1, lower(id), id, v, v, $6
         FROM (SELECT $2 || '.' || lpad(n::text, 4, '0') AS id
               FROM generate_series($3, $4 - 1) AS n) AS ids,
              unnest($5::text[]) AS v",
    )
    .bind(repo_id)
    .bind(prefix)
    .bind(range.start)
    .bind(range.end)
    .bind(&versions)
    .bind(listed)
    .execute(pool)
    .await
    .unwrap();
}

fn padded(prefix: &str, range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|n| format!("{prefix}.{n:04}")).collect()
}

/// A group pages its local members' ids, and loads versions and casing for
/// its page alone, each hit through the member that won it (#536). It reads
/// past each member's first 1,000 ids, and counts every merged id.
#[tokio::test]
async fn a_group_pages_local_ids_and_loads_only_its_page() {
    let pool = common::pool().await;
    let high = seed_member(&pool, false).await;
    let low = seed_member(&pool, false).await;
    let group = seed_group(&pool).await;
    let p = format!("Local{}", common::unique());
    // high: 0000..1199 in three versions; low: 1100..1399 in two, so
    // 1100..1199 are shared and high's copy wins them.
    seed_ids(
        &pool,
        high.id,
        &p,
        0..1200,
        &["1.0.0", "1.1.0", "1.2.0"],
        true,
    )
    .await;
    seed_ids(&pool, low.id, &p, 1100..1400, &["2.0.0", "2.1.0"], true).await;
    repository_dao::add_group_member(&pool, group.id, high.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, low.id, 10)
        .await
        .unwrap();
    let (g, calls) = recording_group_repo(&pool, user(&pool).await, &[]);

    let search = |skip: usize| {
        let (g, group, q) = (&g, &group.name, p.clone());
        async move {
            g.search(
                group,
                &SearchParams {
                    q,
                    skip,
                    take: 20,
                    include_upstream: false,
                    ..SearchParams::default()
                },
            )
            .await
            .unwrap()
        }
    };

    let result = search(1190).await;
    assert_eq!(result.total_hits, 1400, "every merged id counts");
    let page: Vec<&str> = result.hits.iter().map(|h| h.original_id.as_str()).collect();
    assert_eq!(
        page,
        padded(&p, 1190..1210),
        "ids past 1,000, with their casing"
    );
    for hit in &result.hits {
        let n: usize = hit.original_id.rsplit('.').next().unwrap().parse().unwrap();
        let (versions, latest) = if n < 1200 {
            (vec!["1.0.0", "1.1.0", "1.2.0"], "1.2.0")
        } else {
            (vec!["2.0.0", "2.1.0"], "2.1.0")
        };
        let got: Vec<&str> = hit.versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(
            got, versions,
            "{}: the winning member's versions",
            hit.original_id
        );
        assert_eq!(hit.latest_version, latest);
    }
    let lower = |range| -> Vec<String> {
        padded(&p, range)
            .into_iter()
            .map(|id| id.to_lowercase())
            .collect()
    };
    let mut seen = calls.lock().unwrap().clone();
    seen.sort_by_key(|call| format!("{call:?}"));
    let mut expected = vec![
        SearchCall::Ids(high.name.clone()),
        SearchCall::Ids(low.name.clone()),
        SearchCall::Hits(high.name.clone(), lower(1190..1200)),
        SearchCall::Hits(low.name.clone(), lower(1200..1210)),
    ];
    expected.sort_by_key(|call| format!("{call:?}"));
    assert_eq!(
        seen, expected,
        "each member lists its ids once, and loads the hits it won on the page, no others"
    );

    let last = search(1390).await;
    assert_eq!(last.total_hits, 1400);
    let page: Vec<&str> = last.hits.iter().map(|h| h.original_id.as_str()).collect();
    assert_eq!(page, padded(&p, 1390..1400), "the last page is reached");
}

/// The total of a group over a local member past its first 1,000 ids is
/// exact under the dependency-confusion guard: ids an owner holds (here
/// unlisted only, so it lists none of them) are taken off a cache's hits,
/// wherever they sort.
#[tokio::test]
async fn a_guard_takes_ids_past_the_first_thousand_off_the_total() {
    let pool = common::pool().await;
    let hosted = seed_member(&pool, false).await;
    let proxy = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, hosted.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, proxy.id, 10)
        .await
        .unwrap();
    sqlx::query("UPDATE repository SET online = false WHERE id = $1")
        .bind(proxy.id)
        .execute(&pool)
        .await
        .unwrap();
    let p = format!("Owned{}", common::unique());
    seed_ids(&pool, hosted.id, &p, 1050..1060, &["1.0.0"], false).await;
    let cache = RankedUpstream::new(padded(&p, 0..1100), 1100);
    let (g, _) = recording_group_repo(&pool, user(&pool).await, &[(&proxy, &cache)]);

    let result = g
        .search(
            &group.name,
            &SearchParams {
                q: p.clone(),
                skip: 1040,
                take: 20,
                ..SearchParams::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(result.total_hits, 1090);
    let page: Vec<String> = result.hits.into_iter().map(|h| h.original_id).collect();
    assert_eq!(
        page,
        [padded(&p, 1040..1050), padded(&p, 1060..1070)].concat(),
        "the owned ids are left out"
    );
}

// ── Member scopes (#743) ─────────────────────────────────────────────────────

/// A proxy whose upstream passes every package through, as GitLab's npm
/// registry forwards unknown packages to npmjs and a Nexus proxies
/// nuget.org: it serves `1.0.0` of any id it is asked about, and records
/// the id. Its search returns `hits`, and records the `take` asked.
struct PassThrough {
    hits: Vec<&'static str>,
    asked: std::sync::Mutex<Vec<String>>,
    takes: std::sync::Mutex<Vec<usize>>,
}

impl PassThrough {
    fn new(hits: &[&'static str]) -> Arc<Self> {
        Arc::new(PassThrough {
            hits: hits.to_vec(),
            asked: Default::default(),
            takes: Default::default(),
        })
    }

    fn ask(&self, id: &str) {
        self.asked.lock().unwrap().push(id.to_string());
    }

    /// The ids asked about so far, each once, in order.
    fn asked(&self) -> Vec<String> {
        let mut asked: Vec<String> = Vec::new();
        for id in self.asked.lock().unwrap().iter() {
            if !asked.contains(id) {
                asked.push(id.clone());
            }
        }
        asked
    }

    fn takes(&self) -> Vec<usize> {
        self.takes.lock().unwrap().clone()
    }

    fn entry(id: &str) -> forge_core::repo::RegistrationEntry {
        forge_core::repo::RegistrationEntry {
            original_id: id.into(),
            version: "1.0.0".into(),
            version_original: "1.0.0".into(),
            listed: true,
            package_hash_sha512_base64: None,
            package_sha256: None,
            package_size: None,
            nuspec_bytes: None,
            manifest_summary: None,
            published: None,
            deprecation: None,
        }
    }
}

#[async_trait]
impl RepoReadOps for PassThrough {
    async fn list_versions(
        &self,
        _repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::VersionEntry>, RepoError> {
        self.ask(id);
        Ok(vec![forge_core::repo::VersionEntry {
            original_id: id.into(),
            version: "1.0.0".into(),
            version_original: "1.0.0".into(),
            listed: true,
        }])
    }

    async fn resolve_nupkg(
        &self,
        _repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        self.ask(id);
        Ok((version == "1.0.0").then(|| NupkgLocation {
            blob_sha256: format!("upstream-{id}"),
            blob_s3_key: format!("upstream/{id}"),
            size: 1,
            content_type: "application/octet-stream".into(),
        }))
    }

    async fn resolve_nuspec(
        &self,
        _repo: &str,
        id: &str,
        _version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        self.ask(id);
        Ok(Some(b"<package/>".to_vec()))
    }

    async fn registration(
        &self,
        _repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::RegistrationEntry>, RepoError> {
        self.ask(id);
        Ok(vec![Self::entry(id)])
    }

    async fn tags(
        &self,
        _repo: &str,
        id: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, RepoError> {
        self.ask(id);
        Ok([("latest".to_string(), "1.0.0".to_string())].into())
    }

    async fn search(
        &self,
        _repo: &str,
        params: &SearchParams,
    ) -> Result<forge_core::repo::SearchResult, RepoError> {
        self.takes.lock().unwrap().push(params.take);
        Ok(forge_core::repo::SearchResult {
            failed_members: Vec::new(),
            total_hits: self.hits.len(),
            hits: self
                .hits
                .iter()
                .skip(params.skip)
                .take(params.effective_take())
                .map(|id| forge_core::repo::SearchHit {
                    original_id: (*id).into(),
                    latest_version: "1.0.0".into(),
                    versions: vec![forge_core::repo::VersionEntry {
                        original_id: (*id).into(),
                        version: "1.0.0".into(),
                        version_original: "1.0.0".into(),
                        listed: true,
                    }],
                    ..Default::default()
                })
                .collect(),
        })
    }
}

/// Hosted members are real; proxy-kind members are [`PassThrough`]s by id.
struct PassThroughFactory {
    hosted: HostedFactory,
    proxies: HashMap<i64, Arc<PassThrough>>,
}

impl MemberOpsFactory for PassThroughFactory {
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        match self.proxies.get(&member.id) {
            Some(proxy) => Ok(proxy.clone()),
            None => self.hosted.ops_for(member),
        }
    }
}

fn pass_through_group_repo(
    pool: &PgPool,
    blobs: StubBlobs,
    principal: Principal,
    proxies: &[(&Repository, &Arc<PassThrough>)],
) -> GroupRepo {
    let factory = Arc::new(PassThroughFactory {
        hosted: HostedFactory {
            pool: pool.clone(),
            blobs,
        },
        proxies: proxies
            .iter()
            .map(|(proxy, ops)| (proxy.id, Arc::clone(ops)))
            .collect(),
    });
    let authz = Authz::new(pool.clone(), Cache::l1_only(16));
    GroupRepo::new(pool.clone(), principal, factory, authz, TEST_MAX_DEPTH)
        .with_format(Arc::new(nuget()))
}

/// Scope `member` of `group` to `packages` (`[]`: every id).
async fn scope(pool: &PgPool, group: &Repository, member: &Repository, packages: &[&str]) {
    let packages: Vec<String> = packages.iter().map(|p| p.to_string()).collect();
    assert!(
        repository_dao::update_group_member(pool, group.id, member.id, None, Some(&packages))
            .await
            .unwrap(),
        "membership exists"
    );
}

/// Every read of one id through `group`, as a client restoring it makes them.
async fn read_everything(g: &GroupRepo, group: &str, id: &str) {
    g.list_versions(group, id).await.unwrap();
    g.resolve_nupkg(group, id, "1.0.0").await.unwrap();
    g.resolve_nupkg_head(group, id, "1.0.0").await.unwrap();
    g.resolve_nuspec(group, id, "1.0.0").await.unwrap();
    g.registration(group, id).await.unwrap();
    g.dated_registration(group, id).await.unwrap();
    g.registration_versions(group, id).await.unwrap();
    g.registration_entries(group, id, &["1.0.0".to_string()])
        .await
        .unwrap();
    g.registration_entry(group, id, "1.0.0").await.unwrap();
    g.tags(group, id).await.unwrap();
}

/// The lowercase ids of a search through `group` for everything.
async fn searched_ids(g: &GroupRepo, group: &str) -> Vec<String> {
    let mut ids: Vec<String> = g
        .search(group, &SearchParams::default())
        .await
        .unwrap()
        .hits
        .into_iter()
        .map(|hit| hit.original_id.to_lowercase())
        .collect();
    ids.sort();
    ids
}

/// A member scoped to package ids is never asked about any other id, by any
/// read: the group leaves it out before calling it, so its upstream sees no
/// request for the id. Patterns match case-insensitively; a search drops the
/// scoped member's hits outside its scope, and still asks an unscoped proxy
/// for a window of its hits only.
#[tokio::test]
async fn a_scoped_member_is_never_asked_about_other_ids() {
    let pool = common::pool().await;
    // A Nexus holding the internal packages that also passes nuget.org
    // through, and nuget.org itself.
    let internal = seed_proxy_member(&pool).await;
    let public = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, internal.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, public.id, 10)
        .await
        .unwrap();
    scope(&pool, &group, &internal, &["Envisia.*"]).await;
    let internal_ops = PassThrough::new(&["Envisia.Lib", "Internal.Other"]);
    let public_ops = PassThrough::new(&["Newtonsoft.Json", "Serilog"]);
    let principal = user(&pool).await;
    let g = pass_through_group_repo(
        &pool,
        StubBlobs::default(),
        principal.clone(),
        &[(&internal, &internal_ops), (&public, &public_ops)],
    );

    // Public ids: the public proxy alone is asked, and serves them.
    for id in ["Newtonsoft.Json", "Internal.Other"] {
        read_everything(&g, &group.name, id).await;
        assert_eq!(
            g.list_versions(&group.name, id).await.unwrap().len(),
            1,
            "{id} is served"
        );
    }
    assert_eq!(internal_ops.asked(), Vec::<String>::new());
    assert_eq!(public_ops.asked(), ["Newtonsoft.Json", "Internal.Other"]);

    // An id in its scope, in any case, is asked of both, by priority.
    read_everything(&g, &group.name, "ENVISIA.Lib").await;
    assert_eq!(internal_ops.asked(), ["ENVISIA.Lib"]);
    assert!(public_ops.asked().contains(&"ENVISIA.Lib".to_string()));
    let loc = g
        .resolve_nupkg(&group.name, "Envisia.Lib", "1.0.0")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loc.blob_s3_key, "upstream/Envisia.Lib");

    // Search: the scoped member's hit outside its scope is dropped. Both
    // proxies are asked for a window of their hits, not for them all: the
    // scope does not cost the scoped member its window (#796).
    assert_eq!(
        searched_ids(&g, &group.name).await,
        ["envisia.lib", "newtonsoft.json", "serilog"]
    );
    assert!(
        public_ops
            .takes()
            .iter()
            .all(|take| *take < SearchParams::MAX_TAKE),
        "an unscoped proxy keeps its upstream window: {:?}",
        public_ops.takes()
    );
    assert!(
        !internal_ops.takes().is_empty()
            && internal_ops
                .takes()
                .iter()
                .all(|take| *take < SearchParams::MAX_TAKE),
        "a scoped proxy keeps its upstream window: {:?}",
        internal_ops.takes()
    );

    // A query no pattern can match does not reach the scoped member.
    let searched = internal_ops.takes().len();
    let result = g
        .search(
            &group.name,
            &SearchParams {
                q: "packageid:Newtonsoft.Json".into(),
                ..SearchParams::default()
            },
        )
        .await
        .unwrap();
    assert!(result
        .hits
        .iter()
        .all(|hit| !hit.original_id.eq_ignore_ascii_case("envisia.lib")));
    assert_eq!(
        internal_ops.takes().len(),
        searched,
        "packageid:Newtonsoft.Json is outside Envisia.*"
    );
    // One that a pattern matches does, in any case.
    let result = g
        .search(
            &group.name,
            &SearchParams {
                q: "packageid:ENVISIA.Lib".into(),
                ..SearchParams::default()
            },
        )
        .await
        .unwrap();
    assert!(result
        .hits
        .iter()
        .any(|hit| hit.original_id == "Envisia.Lib"));
    assert_eq!(internal_ops.takes().len(), searched + 1);

    // Without patterns the member is asked about every id again.
    scope(&pool, &group, &internal, &[]).await;
    // The next request's resolver: one keeps the graph it built.
    let g = pass_through_group_repo(
        &pool,
        StubBlobs::default(),
        principal,
        &[(&internal, &internal_ops), (&public, &public_ops)],
    );
    g.list_versions(&group.name, "Serilog").await.unwrap();
    assert!(internal_ops.asked().contains(&"Serilog".to_string()));
}

/// `count` ids, `prefix` followed by a zero-padded number, as the
/// `'static` hits a [`PassThrough`] returns.
fn numbered(prefix: &str, count: usize) -> Vec<&'static str> {
    (0..count)
        .map(|n| &*Box::leak(format!("{prefix}{n:03}").into_boxed_str()))
        .collect()
}

/// A scoped proxy's search is windowed like an unscoped one's (#796): it is
/// asked for the first hits the page needs, its count is estimated from the
/// share of them its scope admits, and a window its scope admits none of
/// grows like any other, never to every hit at once.
#[tokio::test]
async fn a_scoped_members_search_is_windowed_and_its_count_estimated() {
    let pool = common::pool().await;
    let internal = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, internal.id, 100)
        .await
        .unwrap();
    scope(&pool, &group, &internal, &["Envisia.*"]).await;

    // Every other hit in the scope: half of its 200.
    let interleaved: Vec<&'static str> = numbered("Envisia.P", 100)
        .into_iter()
        .zip(numbered("Other.P", 100))
        .flat_map(|(inside, outside)| [inside, outside])
        .collect();
    let internal_ops = PassThrough::new(&interleaved);
    let g = pass_through_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&internal, &internal_ops)],
    );
    let result = g
        .search(&group.name, &SearchParams::default())
        .await
        .unwrap();
    // The first window of 32 serves 16 ids, short of the page's 20; the
    // next, 128, serves 64, and the 72 hits past it count half.
    assert_eq!(internal_ops.takes(), [32, 128]);
    assert_eq!(result.total_hits, 64 + 36);
    assert_eq!(
        result
            .hits
            .iter()
            .map(|hit| hit.original_id.as_str())
            .collect::<Vec<_>>(),
        numbered("Envisia.P", 20),
        "only the ids in the scope, in the upstream's order"
    );

    // The scope admits none of the first window: the next is four times
    // as large, not every hit.
    let late: Vec<&'static str> = numbered("Other.P", 40)
        .into_iter()
        .chain(numbered("Envisia.P", 60))
        .collect();
    let internal_ops = PassThrough::new(&late);
    let g = pass_through_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&internal, &internal_ops)],
    );
    let result = g
        .search(&group.name, &SearchParams::default())
        .await
        .unwrap();
    assert_eq!(internal_ops.takes(), [32, 128]);
    assert_eq!(
        result.total_hits, 60,
        "the second window returned every hit"
    );
    assert_eq!(result.hits.len(), 20);
    assert!(result
        .hits
        .iter()
        .all(|hit| hit.original_id.starts_with("Envisia.")));
}

/// A member whose patterns do not compile admits no id: a group search does
/// not ask its upstream at all (#796).
#[tokio::test]
async fn a_member_whose_scope_admits_nothing_is_not_searched() {
    let pool = common::pool().await;
    let broken = seed_proxy_member(&pool).await;
    let public = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, group.id, broken.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, public.id, 10)
        .await
        .unwrap();
    // A database write past the admin API, which validates the patterns.
    scope(&pool, &group, &broken, &["Envisia.[x"]).await;
    let broken_ops = PassThrough::new(&["Envisia.Lib"]);
    let public_ops = PassThrough::new(&["Serilog"]);
    let g = pass_through_group_repo(
        &pool,
        StubBlobs::default(),
        user(&pool).await,
        &[(&broken, &broken_ops), (&public, &public_ops)],
    );
    assert_eq!(searched_ids(&g, &group.name).await, ["serilog"]);
    assert_eq!(broken_ops.takes(), Vec::<usize>::new());
}

/// A scope on a nested group's membership holds for every member below it,
/// together with the scopes inside the nested group. Reading the nested
/// group directly is not narrowed by the outer group's scope.
#[tokio::test]
async fn a_scope_on_a_nested_group_holds_for_every_member_below_it() {
    let pool = common::pool().await;
    let internal = seed_proxy_member(&pool).await;
    let public = seed_proxy_member(&pool).await;
    let inner = seed_group(&pool).await;
    let outer = seed_group(&pool).await;
    repository_dao::add_group_member(&pool, inner.id, internal.id, 10)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, inner.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, outer.id, public.id, 10)
        .await
        .unwrap();
    scope(&pool, &outer, &inner, &["Envisia.*"]).await;
    let internal_ops = PassThrough::new(&["Envisia.Lib", "Internal.Other"]);
    let public_ops = PassThrough::new(&["Newtonsoft.Json"]);
    let principal = user(&pool).await;
    let g = pass_through_group_repo(
        &pool,
        StubBlobs::default(),
        principal.clone(),
        &[(&internal, &internal_ops), (&public, &public_ops)],
    );

    read_everything(&g, &outer.name, "Newtonsoft.Json").await;
    assert_eq!(internal_ops.asked(), Vec::<String>::new());
    assert_eq!(
        searched_ids(&g, &outer.name).await,
        ["envisia.lib", "newtonsoft.json"],
        "the nested group's hit outside the scope is dropped"
    );
    read_everything(&g, &outer.name, "Envisia.Lib").await;
    assert_eq!(internal_ops.asked(), ["Envisia.Lib"]);

    // The inner group read directly asks its member about every id.
    g.list_versions(&inner.name, "Newtonsoft.Json")
        .await
        .unwrap();
    assert_eq!(internal_ops.asked(), ["Envisia.Lib", "Newtonsoft.Json"]);

    // A scope inside the nested group narrows further: an id must match
    // the scope of every membership on the way.
    scope(&pool, &inner, &internal, &["Envisia.Tools.*"]).await;
    // The next request's resolver: one keeps the graph it built.
    let g = pass_through_group_repo(
        &pool,
        StubBlobs::default(),
        principal,
        &[(&internal, &internal_ops), (&public, &public_ops)],
    );
    g.list_versions(&outer.name, "Envisia.Data").await.unwrap();
    g.list_versions(&outer.name, "Envisia.Tools.Cli")
        .await
        .unwrap();
    assert_eq!(
        internal_ops.asked(),
        ["Envisia.Lib", "Newtonsoft.Json", "Envisia.Tools.Cli"]
    );
}

/// Scopes only narrow: the dependency-confusion guards are decided as
/// without them. A proxy scoped to a reserved prefix still serves nothing
/// under it, and an id an owner has outside the owner's scope still keeps
/// the proxies out under prefer-hosted (the group serves it from no member)
/// rather than falling through to the public feed.
#[tokio::test]
async fn a_scope_never_widens_what_the_guards_allow() {
    let pool = common::pool().await;
    let mut blobs = StubBlobs::default();
    let hosted = seed_member(&pool, false).await;
    let public = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    seed_version(&pool, &mut blobs, hosted.id, "Envisia.Lib", "2.0.0", "h").await;
    seed_version(&pool, &mut blobs, hosted.id, "Sample", "2.0.0", "h").await;
    repository_dao::add_group_member(&pool, group.id, hosted.id, 100)
        .await
        .unwrap();
    repository_dao::add_group_member(&pool, group.id, public.id, 10)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE repository SET config = jsonb_build_object('reserved_prefixes', jsonb_build_array('envisia.')) WHERE id = $1",
    )
    .bind(group.id)
    .execute(&pool)
    .await
    .unwrap();
    scope(&pool, &group, &hosted, &["Envisia.*"]).await;
    scope(&pool, &group, &public, &["Envisia.*", "Sample", "Serilog"]).await;
    let public_ops = PassThrough::new(&["Envisia.Fake", "Sample", "Serilog"]);
    let principal = user(&pool).await;
    let g = pass_through_group_repo(
        &pool,
        blobs.clone(),
        principal.clone(),
        &[(&public, &public_ops)],
    );

    // The ids as NuGet clients ask for them: lowercase.
    // A reserved id: served by the owner alone, the proxy is not asked
    // although its scope matches.
    assert_eq!(
        sorted_versions(&g, &group.name, "envisia.lib").await,
        ["2.0.0"]
    );
    read_everything(&g, &group.name, "envisia.fake").await;
    assert!(g
        .list_versions(&group.name, "envisia.fake")
        .await
        .unwrap()
        .is_empty());
    // An id the owner has, outside its scope: no member serves it.
    read_everything(&g, &group.name, "sample").await;
    assert!(g
        .list_versions(&group.name, "sample")
        .await
        .unwrap()
        .is_empty());
    assert_eq!(public_ops.asked(), Vec::<String>::new());
    assert_eq!(
        searched_ids(&g, &group.name).await,
        ["envisia.lib", "serilog"],
        "search applies the same guards"
    );

    // A public id in the proxy's scope still comes from the proxy.
    assert_eq!(sorted_versions(&g, &group.name, "serilog").await, ["1.0.0"]);
    assert_eq!(public_ops.asked(), ["serilog"]);

    // With the owner's scope gone, it serves its id again.
    scope(&pool, &group, &hosted, &[]).await;
    // The next request's resolver: one keeps the graph it built.
    let g = pass_through_group_repo(&pool, blobs, principal, &[(&public, &public_ops)]);
    assert_eq!(sorted_versions(&g, &group.name, "sample").await, ["2.0.0"]);
}

/// A proxy member that answers a listing or a registration only once
/// another member was asked for it too.
struct WaitsForTheOther {
    versions: Vec<&'static str>,
    met: Arc<tokio::sync::Barrier>,
}

#[async_trait]
impl RepoReadOps for WaitsForTheOther {
    async fn list_versions(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::VersionEntry>, RepoError> {
        self.met.wait().await;
        self.answers().list_versions(repo, id).await
    }

    async fn resolve_nupkg(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        Ok(None)
    }

    async fn resolve_nuspec(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        Ok(None)
    }

    async fn registration(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::RegistrationEntry>, RepoError> {
        self.met.wait().await;
        self.answers().registration(repo, id).await
    }

    async fn search(
        &self,
        repo: &str,
        params: &SearchParams,
    ) -> Result<forge_core::repo::SearchResult, RepoError> {
        self.answers().search(repo, params).await
    }
}

impl WaitsForTheOther {
    fn answers(&self) -> FakeProxy {
        FakeProxy {
            versions: self.versions.clone(),
            fail: false,
        }
    }
}

struct WaitingFactory(HashMap<i64, Arc<WaitsForTheOther>>);

impl MemberOpsFactory for WaitingFactory {
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        Ok(self.0[&member.id].clone())
    }
}

/// A resolver told to asks the members for a package's versions and
/// registration at once (#837, the package page's cached reads): each of
/// these answers only when both are asked. The merge still goes by priority,
/// and says who has what.
#[tokio::test]
async fn members_are_asked_for_a_package_at_once() {
    let pool = common::pool().await;
    let first = seed_proxy_member(&pool).await;
    let second = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    for (member, priority) in [(&first, 100), (&second, 10)] {
        repository_dao::add_group_member(&pool, group.id, member.id, priority)
            .await
            .unwrap();
    }
    let met = Arc::new(tokio::sync::Barrier::new(2));
    let member = |versions: Vec<&'static str>| {
        Arc::new(WaitsForTheOther {
            versions,
            met: met.clone(),
        })
    };
    let factory = WaitingFactory(HashMap::from([
        (first.id, member(vec!["1.0.0", "2.0.0"])),
        (second.id, member(vec!["2.0.0", "3.0.0"])),
    ]));
    let authz = Authz::new(pool.clone(), Cache::l1_only(16));
    let g = GroupRepo::new(
        pool.clone(),
        user(&pool).await,
        Arc::new(factory),
        authz,
        TEST_MAX_DEPTH,
    )
    .with_format(Arc::new(nuget()))
    .members_at_once();

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let by_member = g.versions_by_member(&group.name, "sample").await.unwrap();
        let holders: Vec<(i64, usize)> = by_member
            .iter()
            .map(|m| (m.repo.id, m.versions.len()))
            .collect();
        assert_eq!(holders, [(first.id, 2), (second.id, 2)]);
        assert_eq!(
            sorted_versions(&g, &group.name, "sample").await,
            ["1.0.0", "2.0.0", "3.0.0"]
        );
        let registration = g.registration(&group.name, "sample").await.unwrap();
        assert_eq!(registration.len(), 3);
    })
    .await
    .expect("the members were asked one after another");
}

/// A proxy member that records when a read of it starts and ends, and
/// yields in between.
struct Recorded {
    name: &'static str,
    log: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Recorded {
    async fn read(&self) -> FakeProxy {
        self.log
            .lock()
            .unwrap()
            .push(format!("{} asked", self.name));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        self.log
            .lock()
            .unwrap()
            .push(format!("{} answered", self.name));
        FakeProxy {
            versions: vec!["1.0.0"],
            fail: false,
        }
    }
}

#[async_trait]
impl RepoReadOps for Recorded {
    async fn list_versions(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::VersionEntry>, RepoError> {
        self.read().await.list_versions(repo, id).await
    }

    async fn resolve_nupkg(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        Ok(None)
    }

    async fn resolve_nuspec(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        Ok(None)
    }

    async fn registration(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::RegistrationEntry>, RepoError> {
        self.read().await.registration(repo, id).await
    }

    async fn dated_registration(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<forge_core::repo::RegistrationEntry>, RepoError> {
        self.read().await.registration(repo, id).await
    }

    async fn search(
        &self,
        _repo: &str,
        _params: &SearchParams,
    ) -> Result<forge_core::repo::SearchResult, RepoError> {
        Err(FakeProxy::err())
    }
}

struct RecordedFactory(HashMap<i64, Arc<Recorded>>);

impl MemberOpsFactory for RecordedFactory {
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        Ok(self.0[&member.id].clone())
    }
}

/// A client's read asks a group's members one after another: the second is
/// not asked before the first has answered, so one request holds at most
/// one upstream conversation at a time.
#[tokio::test]
async fn a_client_read_asks_the_members_one_after_another() {
    let pool = common::pool().await;
    let first = seed_proxy_member(&pool).await;
    let second = seed_proxy_member(&pool).await;
    let group = seed_group(&pool).await;
    for (member, priority) in [(&first, 100), (&second, 10)] {
        repository_dao::add_group_member(&pool, group.id, member.id, priority)
            .await
            .unwrap();
    }
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let member = |name| {
        Arc::new(Recorded {
            name,
            log: log.clone(),
        })
    };
    let g = GroupRepo::new(
        pool.clone(),
        user(&pool).await,
        Arc::new(RecordedFactory(HashMap::from([
            (first.id, member("first")),
            (second.id, member("second")),
        ]))),
        Authz::new(pool.clone(), Cache::l1_only(16)),
        TEST_MAX_DEPTH,
    )
    .with_format(Arc::new(nuget()));

    let in_turn = [
        "first asked",
        "first answered",
        "second asked",
        "second answered",
    ];
    g.list_versions(&group.name, "sample").await.unwrap();
    assert_eq!(std::mem::take(&mut *log.lock().unwrap()), in_turn);
    g.registration(&group.name, "sample").await.unwrap();
    assert_eq!(std::mem::take(&mut *log.lock().unwrap()), in_turn);
    g.dated_registration(&group.name, "sample").await.unwrap();
    assert_eq!(std::mem::take(&mut *log.lock().unwrap()), in_turn);
}
