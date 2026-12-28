//! A search of what a proxy has cached answers from one row per package
//! (`proxy_cached_package`, #839), not from every cached version. These tests
//! compare it, over generated caches, with the answer read from the versions
//! themselves: the query the search used before, kept here as [`listed`].
//!
//! The caches mix what decides a listing: package delays with overrides,
//! versions released early, not-found markers live and lapsed, prereleases of
//! both SemVer kinds, unlisted, unconfirmed and retired versions, content
//! selectors, and a group's owners and reserved prefixes.

mod common;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use forge_cache::Cache;
use forge_core::auth::authz::Authz;
use forge_core::auth::principal::Principal;
use forge_core::authz::{PackageFilter, SelectorPatterns};
use forge_core::repo::group::{GroupRepo, MemberOpsFactory};
use forge_core::repo::hosted::{BlobFetch, HostedRepo};
use forge_core::repo::proxy::ProxyRepo;
use forge_core::repo::{RepoError, RepoReadOps, SearchParams, SearchQuery};
use forge_db::authz_dao::{self, WRITER_ROLE};
use forge_db::component_dao::{self, NewComponent};
use forge_db::model::{RepoKind, Repository};
use forge_db::proxy_dao;
use forge_db::repository_dao::{self, NewRepository};
use forge_db::user_dao::{self, NewUser};
use serde_json::json;
use sqlx::PgPool;

/// The delay of every package but those an override matches.
const DELAY: i64 = 24 * 3600;
const NOT_FOUND_TTL: i64 = 24 * 3600;

fn nuget() -> forge_core::format::SpecFormat {
    forge_core::format::SpecFormat::new(Arc::new(forge_format_nuget::Nuget::default()))
}

/// xorshift64*: the same data every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len() as u64) as usize]
    }
}

/// Names whose byte order is not the order a language's collation gives:
/// punctuation counts.
fn names() -> Vec<String> {
    let mut names = Vec::new();
    for prefix in ["fast.", "slow.", "acme.", "acme-", "a", "a.b", "a-b", "a_b"] {
        for word in ["json", "http", "jsonhttp", "core", "", "-core"] {
            for n in 1..4 {
                names.push(format!("{prefix}{word}{n}"));
            }
        }
    }
    names
}

const VERSIONS: [&str; 8] = [
    "1.0.0",
    "1.1.0",
    "2.0.0",
    "2.0.0-beta",
    "2.1.0-rc-1",
    "2.1.0-rc.1",
    "3.0.0-a.b.2",
    "3.0.0-alpha",
];

/// The package's delay in seconds, by the overrides [`insert_proxy`] sets.
fn delay_of(name: &str) -> i64 {
    if name.starts_with("fast.") {
        0
    } else if name.starts_with("slow.") {
        30 * 24 * 3600
    } else {
        DELAY
    }
}

async fn insert_proxy(pool: &PgPool) -> Repository {
    let mut new = NewRepository::proxy(format!("proxy{}", common::unique()));
    new.remote_url = Some("https://upstream.invalid/v3/index.json".into());
    new.package_delay_seconds = DELAY as i32;
    new.not_found_ttl_seconds = Some(NOT_FOUND_TTL as i32);
    new.online = false;
    let repo = repository_dao::insert_repository(pool, new).await.unwrap();
    sqlx::query("UPDATE repository SET config = config || $2 WHERE id = $1")
        .bind(repo.id)
        .bind(json!({"package_delay_overrides": [
            {"pattern": "fast.*", "delay_seconds": 0},
            {"pattern": "slow.*", "delay_seconds": 30 * 24 * 3600},
        ]}))
        .execute(pool)
        .await
        .unwrap();
    find(pool, &repo.name).await
}

async fn find(pool: &PgPool, name: &str) -> Repository {
    repository_dao::find_repository_by_name(pool, name)
        .await
        .unwrap()
        .unwrap()
}

/// Cache some versions of most names, in every state a cached
/// version can be in. Ages are half an hour off every limit, so the seconds
/// between two reads decide nothing.
async fn fill(pool: &PgPool, repo: i64, rng: &mut Rng) {
    let (mut name, mut version, mut hours, mut listed, mut confirmed, mut missing, mut marked) = (
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        Vec::<Option<i32>>::new(),
    );
    for n in names() {
        if rng.one_in(4) {
            continue;
        }
        for v in VERSIONS {
            if !rng.one_in(2) {
                continue;
            }
            name.push(n.clone());
            version.push(v.to_string());
            hours.push([1, 20, 30, 24 * 20, 24 * 40][rng.below(5) as usize]);
            listed.push(!rng.one_in(8));
            confirmed.push(!rng.one_in(8));
            missing.push(rng.one_in(8));
            marked.push(rng.one_in(5).then(|| if rng.one_in(2) { 1 } else { 48 }));
        }
        if rng.one_in(6) {
            name.push(n.clone());
            version.push("*".into());
            hours.push(1);
            listed.push(false);
            confirmed.push(false);
            missing.push(false);
            marked.push(Some(1));
        }
    }
    sqlx::query(
        r#"
        INSERT INTO proxy_cached_version (repository_id, name, version, first_seen_at,
            listed, confirmed, upstream_missing, not_found, not_found_at)
        SELECT $1, n, v, now() - make_interval(hours => h, mins => 30), l, c, m,
               k IS NOT NULL, now() - make_interval(hours => k, mins => 30)
        FROM unnest($2::text[], $3::text[], $4::int[], $5::bool[], $6::bool[], $7::bool[], $8::int[])
             AS t(n, v, h, l, c, m, k)
        "#,
    )
    .bind(repo)
    .bind(&name)
    .bind(&version)
    .bind(&hours)
    .bind(&listed)
    .bind(&confirmed)
    .bind(&missing)
    .bind(&marked)
    .execute(pool)
    .await
    .unwrap();
    for (n, v) in name.iter().zip(&version) {
        if v != "*" && rng.one_in(12) {
            release(pool, repo, n, v).await;
        }
    }
}

async fn release(pool: &PgPool, repo: i64, name: &str, version: &str) {
    sqlx::query(
        "INSERT INTO package_delay_release (repository_id, name, version, reason, released_by) \
         VALUES ($1, $2, $3, 'test', 'test') ON CONFLICT DO NOTHING",
    )
    .bind(repo)
    .bind(name)
    .bind(version)
    .execute(pool)
    .await
    .unwrap();
}

/// Change the cache as its writers do: each statement the shape of one of
/// `proxy_dao`'s.
async fn change(pool: &PgPool, repo: i64, rng: &mut Rng) {
    let name = rng
        .pick(&names().iter().map(String::as_str).collect::<Vec<_>>())
        .to_string();
    let some = |rng: &mut Rng| -> Vec<String> {
        VERSIONS
            .iter()
            .filter(|_| rng.one_in(3))
            .map(|v| v.to_string())
            .collect()
    };
    match rng.below(9) {
        0 => {
            let versions = some(rng);
            proxy_dao::upsert_cached_versions(pool, repo, &name, &versions)
                .await
                .unwrap();
        }
        1 => {
            // Twice: a version is retired by the second listing without it.
            let versions = some(rng);
            for _ in 0..2 {
                proxy_dao::reconcile_listing(pool, repo, &name, &versions, 0)
                    .await
                    .unwrap();
            }
        }
        2 => {
            let versions = some(rng);
            let listed: Vec<bool> = versions.iter().map(|_| rng.one_in(2)).collect();
            proxy_dao::set_listed(pool, repo, &name, &versions, &listed)
                .await
                .unwrap();
        }
        3 => {
            let versions = some(rng);
            let published: Vec<DateTime<Utc>> = versions
                .iter()
                .map(|_| Utc::now() - chrono::Duration::minutes(60 * 24 * 40 + 30))
                .collect();
            proxy_dao::backdate_first_seen(pool, repo, &name, &versions, &published)
                .await
                .unwrap();
        }
        4 => {
            sqlx::query(
                "UPDATE proxy_cached_version SET not_found = true, \
                     not_found_at = now() - make_interval(hours => $3, mins => 30) \
                 WHERE repository_id = $1 AND name = $2",
            )
            .bind(repo)
            .bind(&name)
            .bind(if rng.one_in(2) { 1 } else { 48 })
            .execute(pool)
            .await
            .unwrap();
        }
        5 => {
            let mut tx = pool.begin().await.unwrap();
            proxy_dao::clear_not_found(&mut tx, repo, Some(&name))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        6 => {
            let version = rng.pick(&VERSIONS);
            let mut tx = pool.begin().await.unwrap();
            let row = proxy_dao::lock_or_insert_cached_version(&mut tx, repo, &name, version)
                .await
                .unwrap();
            proxy_dao::mark_downloaded(&mut tx, row.id).await.unwrap();
            tx.commit().await.unwrap();
        }
        7 => {
            sqlx::query("DELETE FROM proxy_cached_version WHERE repository_id = $1 AND name = $2")
                .bind(repo)
                .bind(&name)
                .execute(pool)
                .await
                .unwrap();
        }
        _ => release(pool, repo, &name, rng.pick(&VERSIONS)).await,
    }
}

/// What a search of the cache lists, read from the versions: the query and
/// the filters it ran before `proxy_cached_package`.
async fn listed(
    pool: &PgPool,
    repo: i64,
    params: &SearchParams,
    filter: &PackageFilter,
) -> Vec<String> {
    let rows: Vec<(String, bool, f64)> = sqlx::query_as(
        r#"
        SELECT v.name, bool_or(r.version IS NOT NULL),
               extract(epoch FROM now() - min(v.first_seen_at))::float8
        FROM proxy_cached_version v
        LEFT JOIN package_delay_release r
          ON r.repository_id = v.repository_id AND r.name = v.name AND r.version = v.version
        WHERE v.repository_id = $1 AND v.version <> '*' AND v.confirmed
          AND NOT v.upstream_missing AND v.listed
          AND NOT (v.not_found AND v.not_found_at IS NOT NULL
                   AND v.not_found_at > now() - make_interval(secs => $2))
          AND ($3 OR strpos(v.version, '-') = 0)
          AND ($4 OR v.version !~ '-.*[.]')
        GROUP BY v.name
        "#,
    )
    .bind(repo)
    .bind(NOT_FOUND_TTL as f64)
    .bind(params.prerelease)
    .bind(params.include_semver2)
    .fetch_all(pool)
    .await
    .unwrap();
    let query = SearchQuery::parse(&params.q);
    let mut names: Vec<String> = rows
        .into_iter()
        .filter(|(name, released, age)| *released || *age >= delay_of(name) as f64)
        .map(|(name, _, _)| name)
        .filter(|name| filter.allows(name) && query.matches(name))
        .collect();
    names.sort_unstable();
    names
}

/// The searches compared: every query with and without prereleases and
/// SemVer 2.0.0.
fn searches() -> Vec<SearchParams> {
    let queries = [
        "",
        "json",
        "JSON http",
        "acme.",
        "a-b",
        "a_b",
        "packageid:acme.json1",
        "packageid:acme.json1 packageid:fast.core2",
        "%",
        "nothing",
    ];
    let mut searches = Vec::new();
    for q in queries {
        for (prerelease, include_semver2) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            searches.push(SearchParams {
                q: q.into(),
                skip: 0,
                take: SearchParams::MAX_TAKE,
                prerelease,
                include_semver2,
                include_upstream: false,
            });
        }
    }
    searches
}

fn selector() -> PackageFilter {
    let selector = SelectorPatterns {
        includes: vec!["a*".into(), "fast.*".into()],
        excludes: vec!["*http*".into()],
    };
    PackageFilter::Selectors(vec![Arc::new(selector.compile().unwrap())])
}

/// Ids, in order, and the total.
async fn page(
    ops: &dyn RepoReadOps,
    repo: &str,
    params: &SearchParams,
    filter: &PackageFilter,
) -> (Vec<String>, usize) {
    let result = ops
        .search_with_package_filter(repo, params, filter)
        .await
        .unwrap();
    let ids = result
        .hits
        .iter()
        .map(|hit| hit.original_id.to_lowercase())
        .collect();
    (ids, result.total_hits)
}

/// Every search of `ops` finds what the versions say, whole and by the page.
async fn assert_same(
    what: &str,
    ops: &dyn RepoReadOps,
    repo: &str,
    params: &SearchParams,
    filter: &PackageFilter,
    expected: &[String],
) {
    let (ids, total) = page(ops, repo, params, filter).await;
    assert_eq!(ids, expected, "{what}: {params:?}");
    assert_eq!(total, expected.len(), "{what}: {params:?}");
    let third = expected.len() / 3;
    for skip in [third, 2 * third + 1, expected.len()] {
        let params = SearchParams {
            skip,
            take: 5,
            ..params.clone()
        };
        let (ids, total) = page(ops, repo, &params, filter).await;
        let expected_page: Vec<&String> = expected.iter().skip(skip).take(5).collect();
        assert_eq!(
            ids.iter().collect::<Vec<_>>(),
            expected_page,
            "{what}: {params:?}"
        );
        assert_eq!(total, expected.len(), "{what}: {params:?}");
    }
}

/// The package rows of `repo` are what its versions make them.
async fn assert_rows_current(pool: &PgPool, repo: i64) {
    let differing: Vec<String> = sqlx::query_scalar(
        r#"
        WITH now AS (
            SELECT n.* FROM (
                SELECT array_agg($1::bigint) AS repositories, array_agg(name) AS names
                FROM (SELECT DISTINCT name FROM proxy_cached_version WHERE repository_id = $1) d
            ) a, proxy_cached_package_now(a.repositories, a.names) n
        ), kept AS (SELECT * FROM proxy_cached_package WHERE repository_id = $1)
        SELECT name FROM ((TABLE now EXCEPT TABLE kept) UNION ALL (TABLE kept EXCEPT TABLE now)) d
        "#,
    )
    .bind(repo)
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(differing.is_empty(), "stale package rows: {differing:?}");
}

fn proxy_ops(pool: &PgPool, cas: forge_storage::Cas) -> ProxyRepo {
    ProxyRepo::new(
        pool.clone(),
        Arc::new(nuget()),
        cas,
        Cache::l1_only(128),
        common::envelope(pool),
    )
}

#[tokio::test]
async fn a_cached_search_lists_what_the_versions_say() {
    let pool = common::pool().await;
    let ops = proxy_ops(&pool, common::cas(&pool).await);
    let repo = insert_proxy(&pool).await;
    // A neighbour, whose packages must not show.
    let other = insert_proxy(&pool).await;
    let mut rng = Rng(839);
    fill(&pool, repo.id, &mut rng).await;
    fill(&pool, other.id, &mut rng).await;

    let mut found = 0;
    for round in 0..6 {
        assert_rows_current(&pool, repo.id).await;
        for params in searches() {
            for filter in [PackageFilter::AllowAll, selector(), PackageFilter::DenyAll] {
                let expected = listed(&pool, repo.id, &params, &filter).await;
                found += expected.len();
                let what = format!("round {round}, {filter:?}");
                assert_same(&what, &ops, &repo.name, &params, &filter, &expected).await;
            }
        }
        for _ in 0..60 {
            change(&pool, repo.id, &mut rng).await;
        }
    }
    assert!(
        found > 2_000,
        "the data lists too little to compare: {found}"
    );

    // Another upstream forgets the versions not downloaded.
    let mut tx = pool.begin().await.unwrap();
    proxy_dao::reset_for_new_upstream(&mut tx, repo.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_rows_current(&pool, repo.id).await;
    let all = &searches()[3];
    let expected = listed(&pool, repo.id, all, &PackageFilter::AllowAll).await;
    assert!(!expected.is_empty(), "downloaded versions stay");
    assert_same(
        "reset",
        &ops,
        &repo.name,
        all,
        &PackageFilter::AllowAll,
        &expected,
    )
    .await;

    // Deleting the repository deletes its package rows with its versions.
    sqlx::query("DELETE FROM repository WHERE id = $1")
        .bind(repo.id)
        .execute(&pool)
        .await
        .unwrap();
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM proxy_cached_package WHERE repository_id = $1")
            .bind(repo.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

/// Writers of different versions of one package do not see each other's
/// changes until they commit; the package's row must count them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_leave_the_package_rows_current() {
    let pool = common::pool().await;
    let repo = insert_proxy(&pool).await;
    let packages = ["one", "two", "three"];
    for name in packages {
        let versions: Vec<String> = VERSIONS.iter().map(|v| v.to_string()).collect();
        proxy_dao::upsert_cached_versions(&pool, repo.id, name, &versions)
            .await
            .unwrap();
    }
    let writers: Vec<_> = VERSIONS
        .iter()
        .enumerate()
        .map(|(writer, version)| {
            let (pool, repo) = (pool.clone(), repo.id);
            tokio::spawn(async move {
                let mut rng = Rng(writer as u64 + 1);
                for _ in 0..40 {
                    // One version each, so no writer waits for another's.
                    sqlx::query(
                        "UPDATE proxy_cached_version \
                         SET listed = $4, first_seen_at = now() - make_interval(hours => $5) \
                         WHERE repository_id = $1 AND name = $2 AND version = $3",
                    )
                    .bind(repo)
                    .bind(rng.pick(&packages))
                    .bind(version)
                    .bind(rng.one_in(3))
                    .bind(rng.below(1000) as i32)
                    .execute(&pool)
                    .await
                    .unwrap();
                }
            })
        })
        .collect();
    for writer in writers {
        writer.await.unwrap();
    }
    assert_rows_current(&pool, repo.id).await;
}

struct NoBlobs;

#[async_trait::async_trait]
impl BlobFetch for NoBlobs {
    async fn fetch_all(&self, _: &forge_db::model::Blob) -> Result<Vec<u8>, RepoError> {
        Err(RepoError::Storage("no blobs here".into()))
    }
}

struct Members {
    pool: PgPool,
    cas: forge_storage::Cas,
}

impl MemberOpsFactory for Members {
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        Ok(match member.kind() {
            RepoKind::Proxy => Arc::new(proxy_ops(&self.pool, self.cas.clone())),
            _ => Arc::new(HostedRepo::new(
                self.pool.clone(),
                Arc::new(nuget()),
                Arc::new(NoBlobs),
            )),
        })
    }
}

async fn reader(pool: &PgPool) -> Principal {
    let name = format!("reader-{}@example.com", common::unique());
    let user = user_dao::insert_user(pool, NewUser::local(name, "x".into(), true))
        .await
        .unwrap();
    let role = authz_dao::role_id_by_name(pool, WRITER_ROLE)
        .await
        .unwrap()
        .unwrap();
    authz_dao::assign_role(pool, user.id, role).await.unwrap();
    Principal::User {
        user_id: user.id,
        token_id: None,
        method: forge_core::auth::AuthMethod::Password,
    }
}

/// A group lists an id once, from the first of the members serving it (its
/// guards and scopes applied, as for a package's versions) that lists it.
#[tokio::test]
async fn a_groups_cached_search_lists_what_its_serving_members_do() {
    let pool = common::pool().await;
    let cas = common::cas(&pool).await;
    let mut rng = Rng(963);
    let (high, low) = (insert_proxy(&pool).await, insert_proxy(&pool).await);
    fill(&pool, high.id, &mut rng).await;
    fill(&pool, low.id, &mut rng).await;
    let mut hosted = Vec::new();
    for kind in ["owner", "scratch"] {
        let new = NewRepository::hosted(format!("{kind}{}", common::unique()));
        let repo = repository_dao::insert_repository(&pool, new).await.unwrap();
        for name in names() {
            if !rng.one_in(6) {
                continue;
            }
            let version = rng.pick(&VERSIONS).to_string();
            component_dao::insert_component(
                &pool,
                NewComponent {
                    repository_id: repo.id,
                    name: name.clone(),
                    original_id: name,
                    version: version.clone(),
                    version_original: version,
                    listed: !rng.one_in(4),
                },
            )
            .await
            .unwrap();
        }
        hosted.push(repo);
    }
    let group = repository_dao::insert_repository(
        &pool,
        NewRepository::group(format!("group{}", common::unique())),
    )
    .await
    .unwrap();
    // The proxies' listings, below the owner and above the scratch feed.
    for (member, priority, owner, scope) in [
        (&hosted[0], 40, true, vec![]),
        (&high, 30, false, vec!["a*", "slow.*"]),
        (&low, 20, false, vec![]),
        (&hosted[1], 10, false, vec![]),
    ] {
        sqlx::query(
            "INSERT INTO group_member (group_id, member_id, priority, owner, packages) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(group.id)
        .bind(member.id)
        .bind(priority)
        .bind(owner)
        .bind(scope)
        .execute(&pool)
        .await
        .unwrap();
    }
    let principal = reader(&pool).await;
    let factory = Arc::new(Members {
        pool: pool.clone(),
        cas,
    });

    for config in [
        json!({"prefer_hosted": false}),
        json!({"prefer_hosted": true}),
        json!({"prefer_hosted": true, "reserved_prefixes": ["acme."]}),
    ] {
        sqlx::query("UPDATE repository SET config = $2 WHERE id = $1")
            .bind(group.id)
            .bind(&config)
            .execute(&pool)
            .await
            .unwrap();
        let ops = GroupRepo::new(
            pool.clone(),
            principal.clone(),
            factory.clone(),
            Authz::new(pool.clone(), Cache::l1_only(16)),
            20,
        )
        .with_format(Arc::new(nuget()));
        let mut serving: HashMap<String, Vec<i64>> = HashMap::new();
        for name in names() {
            let leaves = ops.serving_leaves(&group.name, &name).await.unwrap();
            serving.insert(name, leaves.iter().map(|leaf| leaf.id).collect());
        }
        for params in searches() {
            let mut lists: HashMap<i64, BTreeSet<String>> = HashMap::new();
            for proxy in [&high, &low] {
                let ids = listed(&pool, proxy.id, &params, &PackageFilter::AllowAll).await;
                lists.insert(proxy.id, ids.into_iter().collect());
            }
            for repo in &hosted {
                let ids = factory
                    .ops_for(repo)
                    .unwrap()
                    .search_ids(&repo.name, &params, &PackageFilter::AllowAll)
                    .await
                    .unwrap();
                lists.insert(repo.id, ids.into_iter().collect());
            }
            for filter in [PackageFilter::AllowAll, selector()] {
                let expected: Vec<(String, i64)> = names()
                    .into_iter()
                    .filter(|name| filter.allows(name))
                    .filter_map(|name| {
                        let from = serving[&name]
                            .iter()
                            .copied()
                            .find(|leaf| lists[leaf].contains(&name))?;
                        Some((name, from))
                    })
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let ids: Vec<String> = expected.iter().map(|(name, _)| name.clone()).collect();
                let what = format!("{config}, {filter:?}");
                assert_same(&what, &ops, &group.name, &params, &filter, &ids).await;
                let sources: Vec<(String, i64)> = ops
                    .search_with_package_filter(&group.name, &params, &filter)
                    .await
                    .unwrap()
                    .hits
                    .into_iter()
                    .map(|hit| (hit.original_id.to_lowercase(), hit.member.unwrap()))
                    .collect();
                assert_eq!(sources, expected, "{what}: {params:?}");
            }
        }
    }
}
