//! `forge-server` entrypoint: load config, connect + migrate, ensure the
//! bootstrap admin, build the app, spawn background workers, and serve.

use std::path::PathBuf;

use anyhow::Context;
use forge_cache::Cache;
use forge_server::app::{
    build_router, ensure_auth_realms, ensure_bootstrap_admin, principal_layer,
};
use forge_server::config::Config;
use forge_server::state::AppState;
use forge_server::telemetry::{self, Telemetry};
use forge_server::workers;

/// jemalloc, not glibc's malloc: large buffers freed after a burst of proxy
/// traffic mostly stayed in glibc's per-thread arenas, so the resident memory
/// hardly came down from its peak. jemalloc's background threads hand freed
/// pages back to the system after `dirty_decay_ms` (10 s). Only the binary:
/// the tests keep the system allocator.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer;
    // Config: optional path from FORGE_CONFIG, else `forge.toml` if present.
    // Loaded with the console log only: `[telemetry]` says what else the
    // process's log is.
    let config_path = std::env::var_os("FORGE_CONFIG")
        .map(PathBuf::from)
        .or_else(|| {
            let default = PathBuf::from("forge.toml");
            default.exists().then_some(default)
        });
    let config = telemetry::with_console_log(|| Config::load(config_path.as_deref()))
        .context("load configuration")?;

    // OpenTelemetry: the signals `[telemetry]` turns on, exported over OTLP.
    // Built with the console log too: the SDK reads its `OTEL_*` variables
    // here and warns about the values it replaces with a default.
    let telemetry = telemetry::with_console_log(|| Telemetry::new(&config.telemetry))
        .context("set up OpenTelemetry")?;
    telemetry.install();
    forge_telemetry::set_per_repository(config.telemetry.per_repository);

    // The console log, filtered by RUST_LOG (default `info`); with the
    // metrics on, the connection pool's acquire events, which the metrics
    // read whatever RUST_LOG says; and the trace and log export.
    let console_filter = telemetry::console_log_filter();
    let log_level = console_filter.max_level_hint();
    let mut layers: Vec<telemetry::BoxedLayer> = vec![Box::new(
        tracing_subscriber::fmt::layer().with_filter(console_filter),
    )];
    if let Some(acquire_times) = telemetry::acquire_times() {
        layers.push(Box::new(acquire_times));
    }
    layers.extend(telemetry.layers());
    tracing_subscriber::registry().with(layers).init();
    // The acquire events are TRACE and raise the subscriber's level, and
    // `init` gives it to the `log` bridge too: keep dependencies' `log`
    // records at the level the log prints, so they are skipped as cheaply
    // as without the metrics.
    if let Some(level) = log_level {
        log::set_max_level(match level.into_level() {
            None => log::LevelFilter::Off,
            Some(tracing::Level::ERROR) => log::LevelFilter::Error,
            Some(tracing::Level::WARN) => log::LevelFilter::Warn,
            Some(tracing::Level::INFO) => log::LevelFilter::Info,
            Some(tracing::Level::DEBUG) => log::LevelFilter::Debug,
            Some(tracing::Level::TRACE) => log::LevelFilter::Trace,
        });
    }

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        revision = option_env!("FORGE_GIT_SHA").unwrap_or("unknown"),
        metrics = config.telemetry.metrics,
        traces = config.telemetry.traces,
        logs = config.telemetry.logs,
        "starting forge-server"
    );
    for warning in config.deployment_warnings() {
        tracing::warn!("{warning}");
    }

    // A failed start is logged before it is returned, which only prints it
    // to stderr: the exported log says why an instance does not come up.
    let result = run(config).await;
    if let Err(e) = &result {
        tracing::error!(error = %format_args!("{e:#}"), "forge-server failed to start");
    }
    // Export what the telemetry still buffers, that error included.
    let flushed = tokio::task::spawn_blocking(move || telemetry.shutdown())
        .await
        .context("flush the telemetry");
    result.and(flushed)
}

/// Start the server and serve until the shutdown signal. An error is a
/// failed start: nothing fails once the app serves.
async fn run(config: Config) -> anyhow::Result<()> {
    // The listener is bound first, and answers while the server starts:
    // `/healthz` 200 and everything else 503 (`health::starting_router`). A
    // first start that migrates a large database therefore does not count
    // against the startup probe; a pod killed in the middle of a migration
    // would leave the next one waiting for its locks, and start it over
    // (#825). The app takes over the same socket once it is built:
    // connections that arrive in between wait in the backlog.
    let bind_addr = config.server.bind_addr().context("parse server.bind")?;
    let listener =
        std::net::TcpListener::bind(bind_addr).with_context(|| format!("bind {bind_addr}"))?;
    listener
        .set_nonblocking(true)
        .context("set the listener non-blocking")?;
    let serve_options = forge_server::serve::ServeOptions::from_config(&config);
    let starting = Starting::serve(
        listener.try_clone().context("clone the listener")?,
        serve_options,
    )?;
    tracing::info!(%bind_addr, "forge-server listening (starting: /healthz only)");

    // Database.
    let pool = forge_db::connect_with(
        &config.database.url,
        config.database.max_connections,
        std::time::Duration::from_secs(config.database.acquire_timeout_seconds),
    )
    .await
    .context("connect database")?;
    migrate(&pool).await.context("run migrations")?;

    // Staging directory for pushes and proxy downloads: create it and remove
    // what killed processes left there. Each process stages in a locked
    // subdirectory of its own, so a dead one's goes at once and another
    // instance sharing the directory, with locks that reach it, is not
    // affected. Loose files from older versions, and the files in a
    // subdirectory whose lock cannot be tried, go once idle for an hour.
    // `AppState` builds the staging that requests use; this one is dropped
    // after the sweep.
    let staging = forge_storage::Staging::new(config.staging_dir(), config.staging_budget())
        .with_context(|| {
            format!(
                "create staging directory {}",
                config.staging_dir().display()
            )
        })?;
    match staging.sweep_stale(std::time::Duration::from_secs(3600)) {
        Ok(0) => {}
        Ok(removed) => tracing::info!(
            removed,
            dir = %staging.dir().display(),
            "removed staged files left by an earlier process"
        ),
        Err(e) => tracing::warn!(error = %e, "staging directory sweep failed"),
    }
    drop(staging);

    // Object store, with the local blob cache in front when configured, and
    // the bucket check. With the cache, an unreachable S3 does not stop the
    // start: the instance serves its cache and retries in the background.
    let blob_store = forge_server::object_store::open(&config)?;
    forge_server::object_store::ensure_bucket(&blob_store).await?;

    // Cache: L2 Redis when configured, else L1-only. Redis is connected
    // lazily: an unreachable Redis delays startup by a few seconds (the first
    // backplane subscription is awaited briefly) but does not prevent it.
    let cache = match &config.redis.url {
        Some(url) => {
            Cache::with_redis_timeouts(config.cache.l1_max_capacity, url, config.redis.timeouts())
                .await
                .context("configure redis cache")?
        }
        None => Cache::l1_only(config.cache.l1_max_capacity),
    };

    // Bootstrap admin (logs a warning while the seeded password is in use).
    ensure_bootstrap_admin(&config, &pool)
        .await
        .context("ensure bootstrap admin")?;

    // Secret encryption at rest. Building the envelope service reads the
    // root key (env/file) and FAILS STARTUP on a bad/missing key. Bootstrap
    // then idempotently creates the active KEK/DEK.
    let envelope = forge_server::crypto::build_envelope(&config, &pool)
        .context("build secret-encryption envelope service")?;
    forge_server::crypto::bootstrap(&pool, &envelope, &config.crypto)
        .await
        .context("bootstrap secret encryption")?;

    // Import of the legacy [oidc] / [auth.upstream_basic] blocks into
    // auth_realm rows (drift-detected); the DB is the authority. After the
    // crypto bootstrap so seeded realm secrets are encrypted at rest.
    ensure_auth_realms(&config, &pool, &envelope)
        .await
        .context("ensure auth realms")?;

    // Registry (`/v2`) tokens are signed with one key shared by every
    // instance: docker.token_secret, or the install's generated key.
    let registry_keys = forge_server::registry::load_token_keys(&config, &pool, &envelope)
        .await
        .context("load the registry token key")?;
    let state =
        AppState::new(pool, blob_store, cache, config, envelope).with_registry_keys(registry_keys);
    // Known before the first request: without the realms, a database lost
    // right after the start would refuse every request a trusted proxy
    // forwards, trusted-header realm or not (#607).
    state
        .realms
        .snapshot()
        .await
        .context("read the auth realms")?;
    // No docker repository may have the host of an alias base URL.
    forge_server::app::check_alias_hosts(&state).await?;
    let layer = principal_layer(&state)?;
    telemetry::install_live_source(&state);

    // Background workers (outbox / reconciler / proxy refresh / …), each
    // supervised: a panicking loop is logged and restarted.
    let workers = workers::spawn_all(&state);

    let downloads = state.downloads.clone();
    let (traffic, pool) = (state.traffic.clone(), state.pool.clone());
    let app = build_router(state, layer);

    // The app takes the socket over from the starting server.
    starting.stop().await;
    let listener = tokio::net::TcpListener::from_std(listener).context("register the listener")?;
    tracing::info!(%bind_addr, "forge-server listening");

    // The running import is released as soon as the shutdown starts: draining
    // may outlast the time the instance is given, and a killed one leaves a
    // lease that expires, which counts against the import.
    let import_stop = workers.import_stop.clone();
    let shutdown = async move {
        shutdown_signal().await;
        tokio::spawn(async move { import_stop.stop().await });
    };
    forge_server::serve::serve(listener, app, serve_options, shutdown).await;

    // In-flight requests have drained; stop the background loops. Every worker
    // step is idempotent / lease-fenced, so an interrupted pass is resumed by
    // the next instance.
    workers.import_stop.stop().await;
    workers.abort();
    // Download counts not written yet would be lost with the process.
    downloads.write_pending().await;
    // So would the traffic counted since the last minute's flush.
    forge_server::traffic::flush_on_shutdown(&traffic, &pool).await;
    tracing::info!("forge-server stopped");
    Ok(())
}

/// The server that answers on the listener while the app is not built yet.
struct Starting {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Starting {
    fn serve(
        listener: std::net::TcpListener,
        options: forge_server::serve::ServeOptions,
    ) -> anyhow::Result<Self> {
        let listener =
            tokio::net::TcpListener::from_std(listener).context("register the listener")?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(forge_server::serve::serve(
            listener,
            forge_server::health::starting_router(),
            options,
            async {
                let _ = stopped.await;
            },
        ));
        Ok(Starting { stop, task })
    }

    /// Stop accepting, and wait for the connections it serves to finish.
    async fn stop(self) {
        let _ = self.stop.send(());
        if let Err(error) = self.task.await {
            tracing::warn!(%error, "the starting server ended with an error");
        }
    }
}

/// Run the migrations, logging every minute while they are still running:
/// a migration that waits for a lock (a `pg_dump`, an instance of the
/// previous version) says so instead of looking hung.
async fn migrate(pool: &sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    let started = std::time::Instant::now();
    let migrate = forge_db::migrate(pool);
    let mut migrate = std::pin::pin!(migrate);
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
    tick.tick().await;
    loop {
        tokio::select! {
            result = &mut migrate => return result,
            _ = tick.tick() => tracing::info!(
                elapsed_seconds = started.elapsed().as_secs(),
                "migrations still running; /readyz answers 503 until they are done"
            ),
        }
    }
}

/// Resolve on Ctrl-C or SIGTERM for graceful shutdown. In a container the
/// server is PID 1 and `docker stop` / Kubernetes send SIGTERM; without
/// handling it every stop would end in SIGKILL mid-request.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received; draining in-flight requests");
}
