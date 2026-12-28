//! `user_dao::account_details` against a real Postgres: when accounts were
//! last used, without reading every token (#608).
//!
//! In a test binary of its own, and so in a database of its own: a plan
//! follows the table's statistics, and this fills the token table.

mod common;

use chrono::{DateTime, Utc};
use forge_db::user_dao;

use common::{pool, unique};

/// Index entries and table rows of `token` this transaction read.
async fn tokens_read(conn: &mut sqlx::PgConnection) -> i64 {
    sqlx::query_scalar(
        r#"
        SELECT coalesce(sum(pg_stat_get_xact_tuples_returned(i.indexrelid)), 0)::bigint
             + coalesce(pg_stat_get_xact_tuples_returned('token'::regclass), 0)
        FROM pg_index i
        WHERE i.indrelid = 'token'::regclass
        "#,
    )
    .fetch_one(conn)
    .await
    .unwrap()
}

/// Listing 100 accounts with 300 tokens each reads a few index entries per
/// account, and answers the latest use of each: of its tokens, or of the
/// account itself behind a trusted-header realm.
#[tokio::test]
async fn the_last_use_of_accounts_is_read_without_all_their_tokens() {
    let pool = pool().await;
    let n = unique();
    let at = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
    let ids: Vec<i64> = sqlx::query_scalar(
        r#"
        INSERT INTO app_user (username, auth_source, last_auth_source_at)
        SELECT 'details-' || $1 || '-' || a || '@example.com', 'upstream-basic',
               CASE a WHEN 1 THEN timestamptz '2026-03-01T00:00:00Z'
                      WHEN 2 THEN timestamptz '2025-01-01T00:00:00Z' END
        FROM generate_series(1, 102) AS a
        RETURNING id
        "#,
    )
    .bind(n.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    // The last two have no token, and one that was never used.
    let (busy, idle) = ids.split_at(100);
    sqlx::query(
        r#"
        INSERT INTO token (user_id, name, token_hash, last_used_at)
        SELECT u, 'npm login', 'details-' || u || '-' || t,
               CASE WHEN t > 1 THEN timestamptz '2026-02-01T00:00:00Z' - t * interval '1 hour' END
        FROM unnest($1::bigint[]) AS u, generate_series(1, 300) AS t
        UNION ALL
        SELECT $2, 'unused', 'details-' || $2, NULL
        "#,
    )
    .bind(busy)
    .bind(idle[1])
    .execute(&pool)
    .await
    .unwrap();
    for table in ["token", "app_user"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("ANALYZE {table}")))
            .execute(&pool)
            .await
            .unwrap();
    }

    let mut tx = pool.begin().await.unwrap();
    let before = tokens_read(&mut tx).await;
    let mut details = user_dao::account_details(&mut *tx, &ids).await.unwrap();
    let read = tokens_read(&mut tx).await - before;
    drop(tx);
    assert!(
        read < 1_000,
        "the last use of 102 accounts read {read} of 30,001 tokens"
    );

    details.sort_by_key(|d| d.id);
    assert_eq!(details.iter().map(|d| d.id).collect::<Vec<_>>(), ids);
    let latest_token = Some(at("2026-01-31T22:00:00Z"));
    assert_eq!(
        details[0].last_used_at,
        Some(at("2026-03-01T00:00:00Z")),
        "the realm named it after its tokens' last use"
    );
    assert!(details[1..100]
        .iter()
        .all(|d| d.last_used_at == latest_token));
    assert!(details[100..].iter().all(|d| d.last_used_at.is_none()));

    // Only the accounts asked for.
    let one = user_dao::account_details(&pool, &ids[1..2]).await.unwrap();
    assert_eq!(one, details[1..2]);

    // With `FORGE_TEST_DATABASE_URL` the suites share a database.
    sqlx::query("DELETE FROM app_user WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("VACUUM ANALYZE token")
        .execute(&pool)
        .await
        .unwrap();
}
