use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::PgPool;
use sqlx::AssertSqlSafe;

/// Connect to Postgres and build a connection pool (sqlx defaults).
pub async fn connect(url: &str) -> sqlx::Result<PgPool> {
    PgPool::connect(url).await
}

/// Connect with an explicit pool size and acquire deadline: a request that
/// cannot get a connection within `acquire_timeout` fails instead of queueing
/// indefinitely behind a saturated pool.
///
/// With the metrics on ([`forge_telemetry::enabled`], so connect after the
/// server installed them), every acquire emits a `TRACE` event (target
/// `sqlx::pool::acquire`, field `acquired_after_secs`), which the server's
/// metrics read. Without them no acquire emits one. A slow acquire (2 s) is
/// a `WARN` either way, as by default.
pub async fn connect_with(
    url: &str,
    max_connections: u32,
    acquire_timeout: std::time::Duration,
) -> sqlx::Result<PgPool> {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(acquire_timeout)
        .acquire_time_level(acquire_time_level())
        .connect(url)
        .await
}

/// The level of the event an acquire emits: `TRACE` for the metrics to read,
/// none (sqlx's default) when nothing records them.
fn acquire_time_level() -> log::LevelFilter {
    if forge_telemetry::enabled() {
        log::LevelFilter::Trace
    } else {
        log::LevelFilter::Off
    }
}

/// Begin a transaction on a connection of `pool`. Use this rather than
/// `Pool::begin`: it is safe against cancellation with every sqlx release.
///
/// sqlx up to 0.9.0 counted a transaction only once Postgres had answered its
/// `BEGIN`. A `pool.begin()` dropped while that answer was in flight (an
/// aborted task, a request whose client went away or whose deadline passed,
/// a `select!`) therefore queued no `ROLLBACK`, and the connection went back
/// to the pool inside an open transaction that sqlx did not know of. Every
/// statement run on it afterwards joined that transaction: its writes were
/// not committed and other connections did not see them, its row locks were
/// held, `now()` stood still; until a transaction later begun on the
/// connection committed it all, or rolled it all back, or the pool closed the
/// idle connection (10 to 20 minutes later) and Postgres rolled it back.
///
/// The `BEGIN` therefore runs in a task of its own, which finishes even when
/// the caller is dropped; the transaction nobody took is then dropped, and
/// rolled back, like any other. sqlx 0.9.1 counts the transaction before it
/// waits for the answer, so its own `Pool::begin` rolls back as well
/// (`tests/begin.rs` checks both).
///
/// The connection is acquired here, in the caller, before that task starts:
/// dropping an acquire is safe, and a caller dropped while it waits for a
/// connection of a saturated pool leaves the pool's queue, instead of taking
/// a connection later for a `BEGIN` nobody waits for (#602).
pub async fn begin(pool: &PgPool) -> sqlx::Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    use tracing::Instrument as _;
    let connection = pool.acquire().await?;
    // What `Pool::begin` does with the connection it acquired; sqlx has no
    // other way to an owned (`'static`) transaction on a pool's connection.
    let begin = sqlx::Transaction::begin(connection, None);
    match tokio::spawn(begin.in_current_span()).await {
        Ok(begun) => begun,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // The runtime is shutting down.
        Err(_) => Err(sqlx::Error::PoolClosed),
    }
}

/// Note a database error in the metrics: a pool acquire that timed out
/// counts in `db.client.connection.timeouts` (Prometheus
/// `db_client_connection_timeouts_total`, which the
/// `ForgeDatabasePoolExhausted` alert watches). Called where the request
/// paths turn a `sqlx::Error` into their own, the principal lookups
/// included.
pub fn observe_error(error: &sqlx::Error) {
    if matches!(error, sqlx::Error::PoolTimedOut) {
        forge_telemetry::db::acquire_timeout();
    }
}

/// The migrations, embedded at compile time from the workspace-level
/// `migrations/` directory.
static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// Run all pending migrations against the given pool.
///
/// A database created by Forge 1.x or by a build before 2.0.0 is refused
/// first, with a message that says so ([`refuse_earlier_build`]).
pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    refuse_earlier_build(pool, &MIGRATOR).await?;
    MIGRATOR.run(pool).await
}

/// Refuse a database whose schema an earlier build created.
///
/// 2.0.0 starts the schema over: `0001_init.sql` is a baseline that replaced
/// the migrations of 1.x and of the builds before 2.0.0, and nothing upgrades
/// a database they created. Such a database records versions this build does
/// not have, or a version 1 with another checksum; sqlx would refuse it as
/// "migration 1 was previously applied but has been modified", which does not
/// say why.
///
/// A database that records migrations is therefore refused unless this
/// baseline is among them, unchanged. One this baseline created is left to
/// sqlx: a version this build does not have then comes from a newer build,
/// and sqlx names it.
async fn refuse_earlier_build(pool: &PgPool, migrator: &Migrator) -> Result<(), MigrateError> {
    let table = migrator.table_name.as_ref();
    let recorded: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(table)
        .fetch_one(pool)
        .await?;
    if !recorded {
        return Ok(());
    }
    // The table name is sqlx's own (`_sqlx_migrations`), never input.
    let applied: Vec<(i64, Vec<u8>)> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT version, checksum FROM {table} ORDER BY version"
    )))
    .fetch_all(pool)
    .await?;
    let baseline = migrator.iter().find(|m| m.version == 1);
    let baseline_applied = applied.iter().any(|(version, checksum)| {
        *version == 1 && baseline.is_some_and(|m| *m.checksum == **checksum)
    });
    if applied.is_empty() || baseline_applied {
        return Ok(());
    }
    Err(MigrateError::Source(Box::new(EarlierBuildDatabase)))
}

/// The database was created by Forge 1.x or by a build before 2.0.0.
#[derive(Debug, thiserror::Error)]
#[error(
    "the database was created by Forge 1.x or by a build before 2.0.0, and \
     2.0.0 does not upgrade it: Forge 2.0.0 needs an empty database (point \
     database.url, FORGE_DATABASE__URL, at one)"
)]
struct EarlierBuildDatabase;

/// The database's clock (`now()`).
///
/// A timestamp the database compares with its own `now()` — a lease's or
/// backoff's end, a staleness cutoff — must be computed from this, not from
/// this process's clock: with the two minutes apart, failing outbox rows were
/// retried every poll, a retention run failed its own lease fence, and live
/// delete reservations looked stale.
pub async fn db_now<'e, E>(executor: E) -> sqlx::Result<chrono::DateTime<chrono::Utc>>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_scalar!(r#"SELECT now() AS "now!""#)
        .fetch_one(executor)
        .await
}
