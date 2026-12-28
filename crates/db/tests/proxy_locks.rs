//! The locks of the writers of a proxy's cache. A write that changes which
//! versions of a package are listed locks the version, then the package's row
//! (`proxy_cached_package`, by trigger), and a finished download or a listing
//! drops the package's not-found marker (`version = '*'`) after that. Each
//! test holds the first locks of such a writer until an administrator's change
//! of the whole repository waits for one of them, then lets the writer go on:
//! an order of its own in that change would be a deadlock.

mod common;

use forge_db::proxy_dao;
use forge_db::repository_dao::{self, NewRepository};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::task::JoinHandle;

use common::{backend_pid, pool, unique, wait_for_lock_wait};

/// A proxy with package `lib` in the given versions, `(version, confirmed,
/// marked not found, downloaded)`, and its package-level marker.
async fn proxy_with(pool: &PgPool, versions: &[(&str, bool, bool, bool)]) -> i64 {
    let mut new = NewRepository::proxy(format!("locks-{}", unique()));
    new.remote_url = Some("https://upstream.invalid/v3/index.json".into());
    let repo = repository_dao::insert_repository(pool, new)
        .await
        .unwrap()
        .id;
    // The marker first: a lock taken in the order of the ids takes it first.
    for (version, confirmed, marked, downloaded) in
        [("*", false, true, false)].iter().chain(versions)
    {
        sqlx::query(
            "INSERT INTO proxy_cached_version (repository_id, name, version, confirmed, \
                 not_found, not_found_at, downloaded) \
             VALUES ($1, 'lib', $2, $3, $4, CASE WHEN $4 THEN now() END, $5)",
        )
        .bind(repo)
        .bind(version)
        .bind(confirmed)
        .bind(marked)
        .bind(downloaded)
        .execute(pool)
        .await
        .unwrap();
    }
    repo
}

/// A download of `version` up to its last step: it holds the version's row.
async fn downloading(
    pool: &PgPool,
    repo: i64,
    version: &str,
) -> (Transaction<'static, Postgres>, i64) {
    let mut tx = pool.begin().await.unwrap();
    let row = proxy_dao::lock_or_insert_cached_version(&mut tx, repo, "lib", version)
        .await
        .unwrap();
    (tx, row.id)
}

/// What an administrator does to a whole proxy.
#[derive(Clone, Copy)]
enum Change {
    /// `clear_not_found`: the cache invalidation.
    Invalidate,
    /// `reset_for_new_upstream`: another `remote_url`.
    Repoint,
}

/// Start `change` in a transaction of its own; return once it waits for a
/// lock.
async fn start_blocked(pool: &PgPool, repo: i64, change: Change) -> JoinHandle<sqlx::Result<u64>> {
    let mut tx = pool.begin().await.unwrap();
    let pid = backend_pid(&mut tx).await;
    let running = tokio::spawn(async move {
        let changed = match change {
            Change::Invalidate => proxy_dao::clear_not_found(&mut tx, repo, None).await?,
            Change::Repoint => proxy_dao::reset_for_new_upstream(&mut tx, repo).await?,
        };
        tx.commit().await?;
        Ok(changed)
    });
    wait_for_lock_wait(pool, pid).await;
    running
}

/// The versions left, with whether each is marked not found.
async fn left(pool: &PgPool, repo: i64) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT version, not_found FROM proxy_cached_version \
         WHERE repository_id = $1 ORDER BY version",
    )
    .bind(repo)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A download that holds its package's row drops the package's marker while
/// an invalidation waits for that row to clear another version's marker.
#[tokio::test]
async fn an_invalidation_takes_the_package_marker_after_the_package() {
    let pool = pool().await;
    let versions = [("1.0.0", true, true, false), ("2.0.0", true, false, false)];
    let repo = proxy_with(&pool, &versions).await;
    // The package's row changes with the version's first sighting.
    let (mut download, _) = downloading(&pool, repo, "2.0.0").await;
    sqlx::query(
        "UPDATE proxy_cached_version SET first_seen_at = now() - interval '9 days' \
         WHERE repository_id = $1 AND version = '2.0.0'",
    )
    .bind(repo)
    .execute(&mut *download)
    .await
    .unwrap();
    let invalidation = start_blocked(&pool, repo, Change::Invalidate).await;
    proxy_dao::clear_package_marker(&mut download, repo, "lib")
        .await
        .expect("the download goes on");
    download.commit().await.unwrap();
    let removed = invalidation.await.unwrap().expect("the invalidation too");
    assert_eq!(removed, 1, "the download dropped the package's marker");
    let expected = [("1.0.0".to_string(), false), ("2.0.0".to_string(), false)];
    assert_eq!(left(&pool, repo).await, expected);
}

/// A download confirms a version that was not found before, which an
/// invalidation wants to delete, while the package has another marked one.
#[tokio::test]
async fn an_invalidation_takes_unconfirmed_versions_before_the_package() {
    let pool = pool().await;
    let versions = [("1.0.0", true, true, false), ("2.0.0", false, true, false)];
    let repo = proxy_with(&pool, &versions).await;
    let (mut download, id) = downloading(&pool, repo, "2.0.0").await;
    let invalidation = start_blocked(&pool, repo, Change::Invalidate).await;
    proxy_dao::mark_downloaded(&mut download, id)
        .await
        .expect("the download goes on");
    proxy_dao::clear_package_marker(&mut download, repo, "lib")
        .await
        .expect("the download goes on");
    download.commit().await.unwrap();
    let removed = invalidation.await.unwrap().expect("the invalidation too");
    assert_eq!(removed, 1, "only 1.0.0's marker was left");
    let expected = [("1.0.0".to_string(), false), ("2.0.0".to_string(), false)];
    assert_eq!(left(&pool, repo).await, expected);
}

/// The markers an invalidation counts, of every kind, and what it keeps.
#[tokio::test]
async fn an_invalidation_counts_each_marker_once() {
    let pool = pool().await;
    let versions = [
        ("1.0.0", true, true, false),
        ("2.0.0", true, false, false),
        ("3.0.0", false, true, false),
        ("4.0.0", false, true, true),
        ("5.0.0", false, false, false),
    ];
    let repo = proxy_with(&pool, &versions).await;
    let mut tx = pool.begin().await.unwrap();
    let removed = proxy_dao::clear_not_found(&mut tx, repo, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(removed, 4, "`*`, 1.0.0, 3.0.0 and 4.0.0");
    let kept = ["1.0.0", "2.0.0", "4.0.0", "5.0.0"].map(|v| (v.to_string(), false));
    assert_eq!(left(&pool, repo).await, kept);
}

/// A download whose version's row is new, so that a change of the upstream
/// does not see it, holds the package's row and then drops the marker.
#[tokio::test]
async fn a_new_upstream_takes_the_package_marker_after_the_package() {
    let pool = pool().await;
    let repo = proxy_with(&pool, &[("1.0.0", true, false, false)]).await;
    let (mut download, id) = downloading(&pool, repo, "2.0.0").await;
    proxy_dao::mark_downloaded(&mut download, id).await.unwrap();
    let repointing = start_blocked(&pool, repo, Change::Repoint).await;
    proxy_dao::clear_package_marker(&mut download, repo, "lib")
        .await
        .expect("the download goes on");
    download.commit().await.unwrap();
    let deleted = repointing.await.unwrap().expect("the change too");
    assert_eq!(deleted, 1, "1.0.0; the download dropped the marker");
    assert_eq!(left(&pool, repo).await, [("2.0.0".to_string(), false)]);
}
